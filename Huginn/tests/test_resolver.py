import asyncio
import re
import time
import pytest
import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.exception
import dns.rrset
import dns.rcode
import dns.name
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnResolver import HuginnResolver, PendingName, ProbeRound
from Huginn.HuginnEngine import EngineResult, Outcome
from Huginn.HuginnResults import DNSRecord, ResolvedDomain, ResolverResult, WildcardParent, NameSource

# These tests never send DNS traffic: every HuginnResolver gets a FakeEngine instead of the real HuginnEngine.
# The fake builds real dnspython responses (outcome() below) and hands them over the way the engine does
# (an EngineResult with the parsed message), so the resolver sees what it would see from a real server.

A = dns.rdatatype.RdataType.A
AAAA = dns.rdatatype.RdataType.AAAA
CNAME = dns.rdatatype.RdataType.CNAME
MX = dns.rdatatype.RdataType.MX

# Resolving needs a scope: this one covers every name these tests resolve.
TEST_SCOPE = ["example.com", "example.net", "example.co.uk"]
# a rate so high the pacer never waits: one lookup per microsecond
FAST = 1_000_000

# Every test uses the default settings, unless it passes its own to make_resolver / resolve.
DEFAULTS = HuginnConfig(scope=TEST_SCOPE)
MAX = DEFAULTS.resolver_max_attempts
WORKERS = 20       # the tests run with a fixed number of workers: with the fake's instant answers, a worked-out number (rate x timeout) would be huge
PROBES = DEFAULTS.wildcard_probes
TARGET = "target.example.net"   # where every CNAME in these tests points
GONE = "gone.provider.test"     # where a dangling CNAME points: it doesn't exist


# --- Fake DNS ---

def make_response(name, rtype, rrsets):
    # rrsets: (owner, type, value) tuples, in the order they should appear in the answer section
    query = dns.message.make_query(name, rtype)
    response = dns.message.make_response(query)
    for owner, record_type, value in rrsets:
        rrset = dns.rrset.from_text(owner, 300, "IN", record_type, value)
        # find_rrset(create=True) registers the rrset in the message, so dnspython's
        # chain resolution (used by Answer) can find it; appending to .answer would not
        response.find_rrset(response.answer, rrset.name, rrset.rdclass, rrset.rdtype, create=True).update(rrset)
    return response


def value_for(rtype, last=1):
    if rtype == "A":
        return f"192.0.2.{last}"
    if rtype == "AAAA":
        return f"2001:db8::{last}"
    if rtype == "MX":
        return f"10 mail{last}.example.com."
    raise AssertionError(f"no test value for {rtype}")


def outcome(kind, name, rtype):
    """Return what resolve() should give back (an Answer) or raise (an exception) for one query."""
    fqdn = name if name.endswith(".") else name + "."
    target = TARGET + "."
    if kind == "hit":
        response = make_response(fqdn, rtype, [(fqdn, rtype, value_for(rtype))])
    elif kind == "other_hit":
        # a different IP than "hit", e.g. a real host under a wildcard
        response = make_response(fqdn, rtype, [(fqdn, rtype, value_for(rtype, 99))])
    elif kind == "multi_hit":
        response = make_response(fqdn, rtype, [(fqdn, rtype, value_for(rtype, 1)), (fqdn, rtype, value_for(rtype, 2))])
    elif kind == "chain_hit":
        response = make_response(fqdn, rtype, [(fqdn, "CNAME", target), (target, rtype, value_for(rtype))])
    elif kind == "noanswer":
        return dns.resolver.NoAnswer(response=make_response(fqdn, rtype, []))
    elif kind == "chain_noanswer":
        return dns.resolver.NoAnswer(response=make_response(fqdn, rtype, [(fqdn, "CNAME", target)]))
    elif kind == "nxdomain":
        return dns.resolver.NXDOMAIN()
    elif kind in ("dangling", "dangling_chain", "dangling_in_scope"):
        # NXDOMAIN with the CNAME chain in the answer, kept in the exception like dnspython does
        if kind == "dangling":
            chain = [(fqdn, "CNAME", GONE + ".")]
        elif kind == "dangling_chain":
            chain = [(fqdn, "CNAME", "mid.example.com."), ("mid.example.com.", "CNAME", GONE + ".")]
        else:
            chain = [(fqdn, "CNAME", "gone.example.com.")]
        response = make_response(fqdn, rtype, chain)
        response.set_rcode(dns.rcode.NXDOMAIN)
        qname = dns.name.from_text(fqdn)
        return dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: response})
    elif kind == "timeout":
        return dns.exception.Timeout()
    elif kind == "lifetime_timeout":
        return dns.resolver.LifetimeTimeout(timeout=5.0, errors=[])
    elif kind == "servfail":
        return dns.resolver.NoNameservers()
    elif kind == "bug":
        return ValueError("simulated bug")
    else:
        raise AssertionError(f"unknown outcome kind: {kind}")
    return dns.resolver.Answer(response.question[0].name, dns.rdatatype.from_text(rtype), dns.rdataclass.IN, response)


def to_engine_result(result, server="fake"):
    # what the engine would return for the outcome() above: an answer or "no such record" -> NOERROR with the message,
    # NXDOMAIN -> NXDOMAIN (with the message if it carries a chain), timeout -> TIMEOUT, SERVFAIL -> FAILED; a bug is raised
    if isinstance(result, dns.resolver.Answer):
        return EngineResult(Outcome.NOERROR, result.response, server)
    if isinstance(result, dns.resolver.NoAnswer):
        return EngineResult(Outcome.NOERROR, result.response(), server)
    if isinstance(result, dns.resolver.NXDOMAIN):
        responses = list(result.kwargs.get("responses", {}).values())
        return EngineResult(Outcome.NXDOMAIN, responses[0] if responses else None, server)
    if isinstance(result, dns.exception.Timeout):
        return EngineResult(Outcome.TIMEOUT, None, server)
    if isinstance(result, dns.resolver.NoNameservers):
        return EngineResult(Outcome.FAILED, None, server)
    raise result


class FakeEngine:
    """Stands in for HuginnEngine.

    plan maps a name to {type: outcome}, e.g. {"A": "hit", "AAAA": ["timeout", "hit"]}.
    An outcome can be one kind (the same every time) or a list with one kind per attempt;
    the last kind in a list repeats.
    wildcards maps a parent to {type: outcome}, like a real *.parent record: a name that is not in
    the plan gets that outcome when its closest existing ancestor is that parent, so a wildcard
    also answers two or more levels down. A name exists if it is in the plan or above a name in
    the plan (an empty non-terminal); a wildcard never answers for, or through, a name that exists.
    Every other name uses default.
    The default default is NXDOMAIN, so the random wildcard probe names find nothing unless a
    test sets up a wildcard (or a catch-all default, which is a wildcard by definition).
    A type missing from a name's plan fails the test if it is asked anyway.
    Every call is recorded in asked as (name, type text), so tests can check what was sent, and the engine's
    attempt hint in attempt_hints.
    """

    def __init__(self, plan=None, default=None, delay=0.0, wildcards=None):
        self.plan = plan or {}
        self.wildcards = wildcards or {}
        self.existing = set()       # every name in the plan, and every name above one
        for name in self.plan:
            while "." in name:
                self.existing.add(name)
                name = name.partition(".")[2]
        self.default = default if default is not None else {"A": "nxdomain"}
        self.delay = delay
        self.asked = []
        self.attempts = {}
        self.in_flight = 0
        self.max_in_flight = 0
        self.attempt_hints = []
        self.asked_at = []
        self.pool = None        # like the real engine without a resolver list
        self.servers_asked = []     # (name, type, server): server is None unless a named (trusted) resolver was asked
        self.trusted_plan = {}      # name -> {type: outcome}, what the trusted resolvers say where it differs from the plan

    async def query(self, name, rtype, attempt=0, server=None):
        rtype = dns.rdatatype.to_text(rtype) if isinstance(rtype, dns.rdatatype.RdataType) else rtype
        self.asked.append((name, rtype))
        self.attempt_hints.append((name, rtype, attempt))
        self.asked_at.append((name, rtype, time.monotonic()))
        self.servers_asked.append((name, rtype, server))
        attempt = self.attempts.get((name, rtype), 0)
        self.attempts[(name, rtype)] = attempt + 1
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            kinds = self.trusted_plan[name] if server is not None and name in self.trusted_plan else self.kinds_for(name)
            if rtype not in kinds:
                raise AssertionError(f"{rtype} for {name} should not have been asked")
            kind = kinds[rtype]
            if isinstance(kind, list):
                kind = kind[min(attempt, len(kind) - 1)]
            result = outcome(kind, name, rtype)
        finally:
            self.in_flight -= 1
        # like the real engine: the server that was asked (a named one), or "fake" for the pool / system resolvers
        return to_engine_result(result, server or "fake")

    async def close(self):
        pass

    def kinds_for(self, name):
        if name in self.plan:
            return self.plan[name]
        # walk up to the closest existing ancestor: its wildcard answers, or nothing does
        ancestor = name
        while "." in ancestor:
            ancestor = ancestor.partition(".")[2]
            if ancestor in self.wildcards:
                return self.wildcards[ancestor]
            if ancestor in self.existing:
                break
        return self.default


def make_resolver(plan=None, default=None, delay=0.0, wildcards=None, **settings):
    # settings are HuginnConfig fields, e.g. resolver_workers=1.
    settings.setdefault("scope", TEST_SCOPE)
    # so the pacer never makes a test wait in real time; tests about pacing pass their own rate
    settings.setdefault("resolver_rate", FAST)
    settings.setdefault("resolver_workers", WORKERS)
    resolver = HuginnResolver(HuginnConfig(**settings))
    resolver.engine = FakeEngine(plan, default, delay, wildcards)
    resolver.retry_cooldown = 0     # no waiting between retries; the tests about the cool-down set their own
    return resolver


def lookup(kinds, rtypes=(A, AAAA), name="x.example.com"):
    resolver = make_resolver({name: kinds})
    result = asyncio.run(resolver._lookup(name, list(rtypes)))
    return result, [rtype for _, rtype in resolver.engine.asked]


def resolve(plan, default=None, wildcards=None, **settings):
    resolver = make_resolver(plan, default, wildcards=wildcards, **settings)
    result = resolver.resolve_all(list(plan))
    return result, resolver.engine


def asked_for(fake, name):
    return [rtype for asked_name, rtype in fake.asked if asked_name == name]


def probes_asked(fake, names):
    # every asked name that is not one of the input names is a wildcard probe
    return [asked_name for asked_name, _ in fake.asked if asked_name not in names]


def probed_parents(fake, names):
    return {probe.partition(".")[2] for probe in probes_asked(fake, names)}


def all_hit(names):
    return {name: {"A": "hit", "AAAA": "noanswer"} for name in names}


def failed_set(result):
    return {(f.name, f.rtype, f.fails) for f in result.failed}


def rtypes(records):
    return [record.rtype for record in records]


def empty_results(wildcards=None):
    return ResolverResult(resolved=[], exist_without_ip=[], wildcards=dict(wildcards or {}), failed=[])


def pending(records=(), answered=False, given_up=None, name="x.example.com", source=NameSource.GENERATED):
    return PendingName(name=name, remaining_types={}, records=list(records),
                       given_up=dict(given_up or {}), answered=answered, source=source)


def ip_record(rtype=A, value="192.0.2.1", owner="x.example.com"):
    return DNSRecord(owner=owner, rtype=rtype, value=value)


def finalize(item, results):
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(item, results)


def fixed_probe_names(resolver, monkeypatch):
    # replaces the random probe labels with p0, p1, ... so a plan can give each probe its own answer
    monkeypatch.setattr(resolver, "_create_wildcard_probe_names",
                        lambda parent: [f"p{i}.{parent}" for i in range(resolver.config.wildcard_probes)])


# --- Setting up ---

# The limits on these settings (timeout above 0, at least one attempt, ...) are checked
# by HuginnConfig, see test_config.py. These tests check that the resolver uses the values.

def test_the_engine_gets_the_default_timeout():
    assert HuginnResolver(DEFAULTS).engine.timeout == DEFAULTS.resolver_timeout


def test_the_engine_gets_the_configured_timeout():
    # no make_resolver here: it swaps the engine for the fake, which has no timeout
    assert HuginnResolver(HuginnConfig(scope=TEST_SCOPE, resolver_timeout=1.5)).engine.timeout == 1.5


def test_the_engine_asks_the_system_resolvers_in_their_order():
    import dns.resolver as system
    assert HuginnResolver(DEFAULTS).engine.servers == system.Resolver().nameservers


def test_default_types_start_with_a_and_include_aaaa():
    # the first type is the existence check: if it fails, the others are skipped
    rtypes = HuginnResolver(DEFAULTS).rtypes
    assert rtypes[0] == A
    assert AAAA in rtypes


def test_types_are_converted_to_rdatatypes():
    # "A" == RdataType.A is False, so a string here would never match the types _lookup reports
    resolver = make_resolver(resolver_rtypes=["A", "AAAA", "MX"])
    assert resolver.rtypes == [A, AAAA, MX]
    assert all(isinstance(rtype, dns.rdatatype.RdataType) for rtype in resolver.rtypes)


def test_type_names_are_converted_whatever_their_case():
    assert make_resolver(resolver_rtypes=["aaaa", "a"]).rtypes == [AAAA, A]


def test_converting_the_types_leaves_the_config_alone():
    # the config stays plain strings (JSON and the CLI only know strings)
    config = HuginnConfig(scope=TEST_SCOPE, resolver_rtypes=["a", "AAAA"])
    HuginnResolver(config)
    assert config.resolver_rtypes == ["a", "AAAA"]


# --- _add_records ---

def test_add_records_reads_owner_type_and_value():
    resolver = make_resolver()
    records = []
    response = make_response("x.example.com.", "A", [("x.example.com.", "A", "192.0.2.1")])
    resolver._add_records(response, records)
    assert records == [DNSRecord(owner="x.example.com", rtype=A, value="192.0.2.1")]


def test_add_records_strips_trailing_dots_from_owner_and_value():
    resolver = make_resolver()
    records = []
    response = make_response("x.example.com.", "A", [("x.example.com.", "CNAME", "target.example.net.")])
    resolver._add_records(response, records)
    assert records == [DNSRecord(owner="x.example.com", rtype=CNAME, value="target.example.net")]


def test_add_records_keeps_the_chain_in_order():
    resolver = make_resolver()
    records = []
    response = make_response("x.example.com.", "A", [
        ("x.example.com.", "CNAME", "middle.example.net."),
        ("middle.example.net.", "CNAME", "target.example.net."),
        ("target.example.net.", "A", "192.0.2.1"),
    ])
    resolver._add_records(response, records)
    assert [(r.owner, r.rtype, r.value) for r in records] == [
        ("x.example.com", CNAME, "middle.example.net"),
        ("middle.example.net", CNAME, "target.example.net"),
        ("target.example.net", A, "192.0.2.1"),
    ]


def test_add_records_makes_one_record_per_value_in_an_rrset():
    resolver = make_resolver()
    records = []
    response = make_response("x.example.com.", "A", [("x.example.com.", "A", "192.0.2.1"), ("x.example.com.", "A", "192.0.2.2")])
    resolver._add_records(response, records)
    assert sorted(r.value for r in records) == ["192.0.2.1", "192.0.2.2"]


def test_add_records_skips_records_already_in_the_list():
    # the A and the AAAA response both carry the CNAME chain; it must end up in records only once
    resolver = make_resolver()
    records = []
    response = make_response("x.example.com.", "A", [("x.example.com.", "CNAME", "target.example.net.")])
    resolver._add_records(response, records)
    resolver._add_records(response, records)
    assert len(records) == 1


def test_add_records_appends_to_existing_records():
    resolver = make_resolver()
    existing = DNSRecord(owner="x.example.com", rtype=A, value="192.0.2.9")
    records = [existing]
    response = make_response("x.example.com.", "AAAA", [("x.example.com.", "AAAA", "2001:db8::1")])
    resolver._add_records(response, records)
    assert records == [existing, DNSRecord(owner="x.example.com", rtype=AAAA, value="2001:db8::1")]


def test_add_records_with_an_empty_answer_adds_nothing():
    resolver = make_resolver()
    records = []
    resolver._add_records(make_response("x.example.com.", "A", []), records)
    assert records == []


# --- _lookup: the A/AAAA table ---

# (A outcome, AAAA outcome, expected answered types, expected failed types, expected record types)
LOOKUP_TABLE = [
    ("hit",      "hit",      [A, AAAA], [],     [A, AAAA]),
    ("hit",      "noanswer", [A, AAAA], [],     [A]),
    ("hit",      "timeout",  [A],       [AAAA], [A]),
    ("hit",      "servfail", [A],       [AAAA], [A]),
    ("hit",      "nxdomain", [A, AAAA], [],     [A]),   # NXDOMAIN after an answer counts as answered
    ("noanswer", "hit",      [A, AAAA], [],     [AAAA]),
    ("noanswer", "noanswer", [A, AAAA], [],     []),
    ("noanswer", "timeout",  [A],       [AAAA], []),
    ("noanswer", "nxdomain", [A, AAAA], [],     []),
]


@pytest.mark.parametrize("a, aaaa, answered, failed, record_types", LOOKUP_TABLE)
def test_lookup_table(a, aaaa, answered, failed, record_types):
    result, asked = lookup({"A": a, "AAAA": aaaa})
    assert result.nxdomain is False
    assert result.answered_types == answered
    assert result.failed_types == failed
    assert rtypes(result.records) == record_types
    assert asked == ["A", "AAAA"]


def test_nxdomain_on_the_first_type_stops_and_skips_the_rest():
    # AAAA is missing from the plan, so the fake fails the test if it is asked anyway
    result, asked = lookup({"A": "nxdomain"})
    assert result.nxdomain is True
    assert (result.records, result.answered_types, result.failed_types) == ([], [], [])
    assert asked == ["A"]


@pytest.mark.parametrize("kind", ["timeout", "lifetime_timeout", "servfail"])
def test_failure_on_the_first_type_skips_the_rest(kind):
    result, asked = lookup({"A": kind})
    assert result.nxdomain is False
    assert result.failed_types == [A]
    assert result.answered_types == []
    assert result.records == []
    assert asked == ["A"]


def test_skipped_types_are_not_reported_as_failed():
    # AAAA was never sent, so it must not count as a failure
    result, _ = lookup({"A": "timeout"})
    assert AAAA not in result.failed_types


def test_failure_on_a_later_type_does_not_stop_the_loop():
    result, asked = lookup({"A": "hit", "AAAA": "servfail", "MX": "hit"}, rtypes=(A, AAAA, MX))
    assert asked == ["A", "AAAA", "MX"]
    assert result.answered_types == [A, MX]
    assert result.failed_types == [AAAA]


def test_lookup_only_asks_the_types_it_is_given():
    # a retry asks only what is still missing
    result, asked = lookup({"AAAA": "hit"}, rtypes=(AAAA,))
    assert asked == ["AAAA"]
    assert result.answered_types == [AAAA]


def test_lookup_asks_the_types_in_the_given_order():
    _, asked = lookup({"A": "hit", "AAAA": "hit", "MX": "hit"}, rtypes=(MX, AAAA, A))
    assert asked == ["MX", "AAAA", "A"]


def test_the_first_rule_applies_to_whatever_type_is_first():
    # on a retry AAAA can be first; if it fails, the types after it are skipped too
    result, asked = lookup({"AAAA": "timeout"}, rtypes=(AAAA, MX))
    assert asked == ["AAAA"]
    assert result.failed_types == [AAAA]


def test_first_type_failing_skips_every_later_type():
    result, asked = lookup({"A": "timeout"}, rtypes=(A, AAAA, MX))
    assert asked == ["A"]
    assert result.failed_types == [A]


def test_lookup_with_no_types_asks_nothing():
    result, asked = lookup({}, rtypes=())
    assert asked == []
    assert result.nxdomain is False
    assert (result.records, result.answered_types, result.failed_types) == ([], [], [])


def test_later_failure_does_not_throw_away_earlier_records():
    result, _ = lookup({"A": "hit", "AAAA": "timeout"})
    assert result.records == [DNSRecord(owner="x.example.com", rtype=A, value="192.0.2.1")]


def test_lookup_keeps_every_ip_of_a_name():
    result, _ = lookup({"A": "multi_hit", "AAAA": "noanswer"})
    assert sorted(r.value for r in result.records) == ["192.0.2.1", "192.0.2.2"]


def test_lookup_handles_other_record_types():
    result, _ = lookup({"MX": "hit"}, rtypes=(MX,))
    assert result.records == [DNSRecord(owner="x.example.com", rtype=MX, value="10 mail1.example.com")]


# --- _lookup: CNAME chains ---

def test_chain_hit_keeps_the_cname_before_the_ip():
    result, _ = lookup({"A": "chain_hit", "AAAA": "noanswer"})
    assert result.records == [
        DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET),
        DNSRecord(owner=TARGET, rtype=A, value="192.0.2.1"),
    ]


def test_chain_is_not_duplicated_when_a_and_aaaa_both_carry_it():
    result, _ = lookup({"A": "chain_hit", "AAAA": "chain_hit"})
    assert rtypes(result.records) == [CNAME, A, AAAA]


def test_chain_from_a_noanswer_is_kept_when_aaaa_fails():
    # here only the A response carries the chain, so it has to come out of the NoAnswer exception
    result, _ = lookup({"A": "chain_noanswer", "AAAA": "timeout"})
    assert result.records == [DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET)]
    assert result.answered_types == [A]
    assert result.failed_types == [AAAA]


def test_chain_from_aaaa_only_is_kept():
    result, _ = lookup({"A": "noanswer", "AAAA": "chain_hit"})
    assert rtypes(result.records) == [CNAME, AAAA]


# --- _lookup: only DNS exceptions are caught ---

def test_lookup_does_not_hide_unexpected_errors():
    # a bug must surface instead of quietly becoming a failed query for every name
    resolver = make_resolver({"x.example.com": {"A": "bug"}})
    with pytest.raises(ValueError):
        asyncio.run(resolver._lookup("x.example.com", [A, AAAA]))


# --- _finalize ---

def test_finalize_puts_a_name_with_an_a_record_in_resolved():
    results = empty_results()
    item = pending([ip_record(A)], answered=True)
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert results.resolved[0].records == [ip_record(A)]
    assert results.exist_without_ip == []


def test_finalize_counts_an_aaaa_record_as_an_ip():
    results = empty_results()
    item = pending([ip_record(AAAA, "2001:db8::1")], answered=True)
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.example.com"]


@pytest.mark.parametrize("records", [
    [],
    [DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET)],
    [DNSRecord(owner="x.example.com", rtype=MX, value="10 mail.example.com")],
])
def test_finalize_puts_an_answered_name_without_ip_in_exist_without_ip(records):
    # a CNAME (or any other record) is not an IP: records being non-empty must not make it a hit
    results = empty_results()
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(pending(records, answered=True), results)
    assert results.resolved == []
    assert [d.name for d in results.exist_without_ip] == ["x.example.com"]
    assert results.exist_without_ip[0].records == records


def test_finalize_puts_a_never_answered_name_in_neither_list():
    results = empty_results()
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(pending(given_up={A: MAX}), results)
    assert results.resolved == []
    assert results.exist_without_ip == []


def test_finalize_reports_each_given_up_type_with_its_own_count():
    results = empty_results()
    item = pending(given_up={A: MAX, AAAA: 1})
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(item, results)
    assert failed_set(results) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1)}


def test_finalize_reports_failures_for_resolved_names_too():
    results = empty_results()
    item = pending([ip_record(A)], answered=True, given_up={AAAA: MAX})
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert failed_set(results) == {("x.example.com", AAAA, MAX)}


def test_finalize_without_given_up_types_reports_no_failures():
    results = empty_results()
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(pending([ip_record(A)], answered=True), results)
    assert results.failed == []


# --- resolve_all: sorting the results ---

MIXED_PLAN = {
    "hit.example.com":      {"A": "hit", "AAAA": "hit"},
    "chain.example.com":    {"A": "chain_hit", "AAAA": "noanswer"},
    "noip.example.com":     {"A": "noanswer", "AAAA": "noanswer"},
    "gone.example.com":     {"A": "nxdomain"},
    "dead.example.com":     {"A": "timeout", "AAAA": "timeout"},
    "halfdead.example.com": {"A": "hit", "AAAA": "timeout"},
}


def resolve_mixed():
    result, _ = resolve(MIXED_PLAN)
    return result


def test_hits_go_to_resolved():
    result = resolve_mixed()
    assert {d.name for d in result.resolved} == {"hit.example.com", "chain.example.com", "halfdead.example.com"}


def test_names_without_ip_go_to_exist_without_ip():
    result = resolve_mixed()
    assert [d.name for d in result.exist_without_ip] == ["noip.example.com"]
    assert result.exist_without_ip[0].records == []


def test_nxdomain_names_appear_nowhere():
    result = resolve_mixed()
    everywhere = ([d.name for d in result.resolved] + [d.name for d in result.exist_without_ip]
                  + [f.name for f in result.failed])
    assert "gone.example.com" not in everywhere


def test_failed_queries_are_listed_per_name_and_type():
    result = resolve_mixed()
    assert failed_set(result) == {
        ("dead.example.com", A, MAX),
        ("dead.example.com", AAAA, 1),
        ("halfdead.example.com", AAAA, MAX),
    }


def test_a_name_can_be_resolved_and_failed_at_the_same_time():
    result = resolve_mixed()
    assert "halfdead.example.com" in {d.name for d in result.resolved}
    assert "halfdead.example.com" in {f.name for f in result.failed}


def test_every_name_lands_in_at_most_one_list():
    result = resolve_mixed()
    names = [d.name for d in result.resolved] + [d.name for d in result.exist_without_ip]
    assert len(names) == len(set(names))


def test_resolved_domain_carries_its_records():
    result = resolve_mixed()
    chain = next(d for d in result.resolved if d.name == "chain.example.com")
    assert rtypes(chain.records) == [CNAME, A]


def test_no_wildcards_when_every_probe_gets_nxdomain():
    assert resolve_mixed().wildcards == {}


# --- resolve_all: retries ---

def test_a_failing_type_is_retried_until_it_answers():
    plan = {"x.example.com": {"A": ["timeout"] * (MAX - 1) + ["hit"], "AAAA": "noanswer"}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A"] * MAX + ["AAAA"]
    assert [d.name for d in result.resolved] == ["x.example.com"]
    assert result.failed == []


def test_a_retry_only_asks_the_types_that_failed():
    # A answered on the first try, so only AAAA is asked again
    plan = {"x.example.com": {"A": "hit", "AAAA": ["timeout", "hit"]}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A", "AAAA", "AAAA"]
    assert rtypes(result.resolved[0].records) == [A, AAAA]
    assert result.failed == []


def test_a_type_that_keeps_failing_gives_up_after_max_attempts():
    plan = {"x.example.com": {"A": "hit", "AAAA": "timeout"}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com").count("AAAA") == MAX
    assert failed_set(result) == {("x.example.com", AAAA, MAX)}
    assert [d.name for d in result.resolved] == ["x.example.com"]


def test_servfail_is_retried_like_a_timeout():
    plan = {"x.example.com": {"A": "hit", "AAAA": ["servfail", "hit"]}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A", "AAAA", "AAAA"]
    assert result.failed == []


def test_records_from_several_attempts_are_merged_without_duplicates():
    # both responses carry the CNAME chain; the retry adds only the AAAA record
    plan = {"x.example.com": {"A": "chain_hit", "AAAA": ["timeout", "chain_hit"]}}
    result, _ = resolve(plan)
    assert rtypes(result.resolved[0].records) == [CNAME, A, AAAA]


def test_an_answer_from_an_earlier_attempt_is_remembered():
    # A said "exists, no IP" in attempt 1; AAAA then gives up. The name still exists.
    plan = {"x.example.com": {"A": "noanswer", "AAAA": "timeout"}}
    result, fake = resolve(plan)
    assert [d.name for d in result.exist_without_ip] == ["x.example.com"]
    assert failed_set(result) == {("x.example.com", AAAA, MAX)}
    # A answered, so this is not the last-round case: AAAA gets every attempt
    assert asked_for(fake, "x.example.com").count("AAAA") == MAX


def test_retries_go_to_the_back_of_the_queue():
    # with one worker the order of queries is the order of the queue
    plan = {
        "flaky.example.com": {"A": ["timeout", "hit"], "AAAA": "noanswer"},
        "b.example.com":     {"A": "hit", "AAAA": "noanswer"},
        "c.example.com":     {"A": "hit", "AAAA": "noanswer"},
    }
    _, fake = resolve(plan, resolver_workers=1)
    # the probes of example.com run first (see the wildcard tests); only the names' order matters here
    assert [q for q in fake.asked if q[0] in plan] == [
        ("flaky.example.com", "A"),
        ("b.example.com", "A"), ("b.example.com", "AAAA"),
        ("c.example.com", "A"), ("c.example.com", "AAAA"),
        ("flaky.example.com", "A"), ("flaky.example.com", "AAAA"),
    ]


# --- resolve_all: the last round (first type gave up) ---

def test_dead_name_tries_each_other_type_once():
    plan = {"x.example.com": {"A": "timeout", "AAAA": "timeout"}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A"] * MAX + ["AAAA"]
    assert failed_set(result) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1)}
    assert result.resolved == [] and result.exist_without_ip == []


def test_last_round_still_finds_a_name_whose_first_type_is_dead():
    # an IPv6-only name: A never answers, AAAA does on its one try
    plan = {"x.example.com": {"A": "timeout", "AAAA": "hit"}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A"] * MAX + ["AAAA"]
    assert [d.name for d in result.resolved] == ["x.example.com"]
    assert rtypes(result.resolved[0].records) == [AAAA]
    assert failed_set(result) == {("x.example.com", A, MAX)}


def test_last_round_gives_every_remaining_type_one_try():
    # AAAA fails first in the last round, which skips MX; MX must still get its own try
    plan = {"x.example.com": {"A": "timeout", "AAAA": "timeout", "MX": "timeout"}}
    result, fake = resolve(plan, resolver_rtypes=["A", "AAAA", "MX"])
    assert asked_for(fake, "x.example.com") == ["A"] * MAX + ["AAAA", "MX"]
    assert failed_set(result) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1), ("x.example.com", MX, 1)}


def test_an_answer_in_the_last_round_means_the_name_exists():
    plan = {"x.example.com": {"A": "timeout", "AAAA": "timeout", "MX": "hit"}}
    result, _ = resolve(plan, resolver_rtypes=["A", "AAAA", "MX"])
    assert [d.name for d in result.exist_without_ip] == ["x.example.com"]
    assert rtypes(result.exist_without_ip[0].records) == [MX]
    assert failed_set(result) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1)}


def test_last_round_only_starts_when_the_first_type_gives_up():
    # A answers, AAAA dies: MX must still be asked normally, and AAAA keeps all its attempts
    plan = {"x.example.com": {"A": "hit", "AAAA": "timeout", "MX": "noanswer"}}
    result, fake = resolve(plan, resolver_rtypes=["A", "AAAA", "MX"])
    asked = asked_for(fake, "x.example.com")
    assert asked.count("AAAA") == MAX
    assert asked.count("MX") == 1
    assert failed_set(result) == {("x.example.com", AAAA, MAX)}


def test_names_do_not_share_retry_state():
    # each name needs its own remaining_types dict; a shared one would mix up the counts
    plan = {}
    for i in range(WORKERS + 5):
        plan[f"dead{i}.example.com"] = {"A": "timeout", "AAAA": "timeout"}
        plan[f"ok{i}.example.com"] = {"A": "hit", "AAAA": "noanswer"}
    result, fake = resolve(plan)
    for name in plan:
        if name.startswith("dead"):
            assert asked_for(fake, name) == ["A"] * MAX + ["AAAA"], name
        else:
            assert asked_for(fake, name) == ["A", "AAAA"], name
    assert len(result.resolved) == WORKERS + 5
    assert len(result.failed) == 2 * (WORKERS + 5)


# --- resolve_all: NXDOMAIN on a retry ---

def test_nxdomain_on_a_retry_of_a_never_answered_name_drops_it():
    plan = {"x.example.com": {"A": ["timeout", "nxdomain"]}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A", "A"]
    assert (result.resolved, result.exist_without_ip, result.failed) == ([], [], [])


def test_nxdomain_on_a_retry_keeps_what_was_found_earlier():
    # A answered in attempt 1, then the AAAA retry says the name doesn't exist (broken DNS).
    # The earlier hit is real evidence, so the name is kept and nothing more is asked.
    plan = {"x.example.com": {"A": "hit", "AAAA": ["timeout", "nxdomain"]}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A", "AAAA", "AAAA"]
    assert [d.name for d in result.resolved] == ["x.example.com"]
    assert result.failed == []


# --- resolve_all: the queue and the workers ---

def test_every_name_is_looked_up_once():
    names = [f"n{i}.example.com" for i in range(WORKERS * 5 + 3)]
    resolver = make_resolver(all_hit(names))
    result = resolver.resolve_all(names)
    assert sorted(d.name for d in result.resolved) == sorted(names)
    asked_a = [name for name, rtype in resolver.engine.asked if rtype == "A" and name in names]
    assert sorted(asked_a) == sorted(names)


def test_empty_input_gives_an_empty_result():
    result = make_resolver().resolve_all([])
    assert (result.resolved, result.exist_without_ip, result.wildcards, result.failed) == ([], [], {}, [])


def test_accepts_any_iterable_of_names():
    # the Permutator hands over a set
    names = {"a.example.com", "b.example.com"}
    result = make_resolver(all_hit(names)).resolve_all(names)
    assert {d.name for d in result.resolved} == {"a.example.com", "b.example.com"}


def test_lookups_run_concurrently_but_never_above_the_worker_count():
    names = [f"n{i}.example.com" for i in range(WORKERS * 3)]
    resolver = make_resolver(all_hit(names), delay=0.01)
    resolver.resolve_all(names)
    assert resolver.engine.max_in_flight == WORKERS


def resolve_with_deadline(resolver, names, seconds=5):
    # same as resolve_all, but a hang (e.g. every worker died) fails the test instead of freezing pytest
    return asyncio.run(asyncio.wait_for(resolver._resolve_all_async(names), timeout=seconds))


def test_one_broken_name_does_not_stop_the_run(capsys):
    # the worker reports the bug and keeps going; without that, join() would hang once every worker died
    plan = {f"n{i}.example.com": {"A": "hit", "AAAA": "noanswer"} for i in range(WORKERS * 2)}
    plan["broken.example.com"] = {"A": "bug"}
    result = resolve_with_deadline(make_resolver(plan), list(plan))
    assert len(result.resolved) == len(plan) - 1
    assert "broken.example.com" in capsys.readouterr().err


def test_a_bug_on_every_name_still_finishes(capsys):
    # more broken names than workers: if a bug killed its worker, join() would hang here
    names = [f"n{i}.example.com" for i in range(WORKERS * 2)]
    plan = {name: {"A": "bug"} for name in names}
    result = resolve_with_deadline(make_resolver(plan), names)
    assert result.resolved == []
    lines = capsys.readouterr().err.splitlines()
    assert sum(line.startswith("worker failed") for line in lines) == len(names)


# --- wildcards: the probe names ---

def test_probe_names_count_and_parent():
    probes = make_resolver()._create_wildcard_probe_names("wild.example.com")
    assert len(probes) == PROBES
    assert all(probe.endswith(".wild.example.com") for probe in probes)


def test_probe_names_add_exactly_one_random_label():
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789")
    for probe in make_resolver()._create_wildcard_probe_names("wild.example.com"):
        label, _, parent = probe.partition(".")
        assert parent == "wild.example.com"
        assert len(label) == DEFAULTS.wildcard_probe_length
        assert set(label) <= allowed, label


def test_probe_names_differ_between_calls():
    # fixed labels could be guessed (or happen to exist); with 36**8 options a repeat means no randomness
    resolver = make_resolver()
    first = resolver._create_wildcard_probe_names("example.com")
    second = resolver._create_wildcard_probe_names("example.com")
    assert set(first).isdisjoint(second)


# --- wildcards: which parents are probed ---

def probe_run(names, plan=None):
    resolver = make_resolver(plan or {})
    resolver.resolve_all(names)
    return resolver.engine


def test_only_the_direct_parent_is_probed():
    names = ["a.b.c.example.com"]
    assert probed_parents(probe_run(names), names) == {"b.c.example.com"}


def test_an_apex_name_is_not_probed():
    # probing the parent of example.com would mean probing the public suffix com
    names = ["example.com"]
    assert probed_parents(probe_run(names), names) == set()


@pytest.mark.parametrize("name", ["x.gov.ph", "example.co.uk"])
def test_a_public_suffix_is_never_probed(name):
    # both are apexes (and here the scope entry); their parents gov.ph and co.uk are public suffixes (a whole registry, not a target)
    resolver = make_resolver({}, scope=[name])
    resolver.resolve_all([name])
    assert probed_parents(resolver.engine, [name]) == set()


@pytest.mark.parametrize("name", ["localhost", "gov.ph", "com", "not a domain"])
def test_names_that_are_not_valid_domains_are_refused_before_any_query(name):
    # none of these can be inside a scope, so the scope guard refuses the whole run
    resolver = make_resolver({})
    with pytest.raises(ValueError, match="outside the scope"):
        resolver.resolve_all(["a.example.com", name])
    assert resolver.engine.asked == []


def test_a_parent_shared_by_several_names_is_probed_once():
    names = ["a.example.com", "b.example.com", "c.example.com"]
    fake = probe_run(names)
    assert probed_parents(fake, names) == {"example.com"}
    assert len(set(probes_asked(fake, names))) == PROBES


def test_every_distinct_parent_is_probed():
    names = ["a.one.example.com", "b.two.example.com", "c.example.com", "example.com"]
    assert probed_parents(probe_run(names), names) == {"one.example.com", "two.example.com", "example.com"}


def test_every_probe_phase_lookup_happens_before_any_name_is_looked_up():
    # _finalize reads results.wildcards, so every parent must be probed before the first name finishes
    names = [f"n{i}.sub{i % 3}.example.com" for i in range(WORKERS * 2)]
    fake = probe_run(names, all_hit(names))
    order = [asked_name in names for asked_name, _ in fake.asked]
    first_name = order.index(True)
    assert all(order[first_name:])
    assert first_name == 3 * PROBES


# --- wildcards: _probe_parent ---

def probe(parent, plan, monkeypatch, **settings):
    resolver = make_resolver(plan, **settings)
    fixed_probe_names(resolver, monkeypatch)
    return asyncio.run(resolver._probe_parent(parent))


NO_WILDCARD = ProbeRound(ips=set(), answered=True)
FAILED_ROUND = ProbeRound(ips=set(), answered=False)


def test_no_wildcard_when_every_probe_is_nxdomain(monkeypatch):
    assert probe("example.com", {}, monkeypatch) == NO_WILDCARD


def test_no_wildcard_when_probes_exist_without_ip(monkeypatch):
    # known gap: a wildcard without A/AAAA (e.g. only TXT) is not detected
    plan = {f"p{i}.example.com": {"A": "noanswer", "AAAA": "noanswer"} for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch) == NO_WILDCARD


def test_a_round_where_every_probe_times_out_is_a_failed_round(monkeypatch):
    plan = {f"p{i}.example.com": {"A": "timeout"} for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch) == FAILED_ROUND


def test_one_nxdomain_among_timeouts_proves_there_is_no_wildcard(monkeypatch):
    plan = {f"p{i}.example.com": {"A": "timeout"} for i in range(PROBES)}
    plan["p1.example.com"] = {"A": "nxdomain"}
    assert probe("example.com", plan, monkeypatch) == NO_WILDCARD


@pytest.mark.parametrize("kinds", [{"A": "noanswer", "AAAA": "timeout"}, {"A": "noanswer", "AAAA": "servfail"}])
def test_an_a_answer_with_a_failed_aaaa_proves_nothing(monkeypatch, kinds):
    # an IPv6-only wildcard answers A with "no answer": only the AAAA answer would have shown it
    plan = {f"p{i}.example.com": kinds for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch) == FAILED_ROUND


def test_a_wildcard_is_returned_with_its_ip(monkeypatch):
    plan = {f"p{i}.example.com": {"A": "hit", "AAAA": "noanswer"} for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch) == ProbeRound(ips={"192.0.2.1"}, answered=True)


def test_one_answering_probe_is_enough(monkeypatch):
    plan = {"p0.example.com": {"A": "hit", "AAAA": "noanswer"}}
    wildcard = probe("example.com", plan, monkeypatch)
    assert wildcard is not None and wildcard.ips == {"192.0.2.1"}


def test_ips_from_every_probe_are_collected(monkeypatch):
    # a wildcard can rotate IPs, so one probe may see only part of the set
    plan = {
        "p0.example.com": {"A": "hit", "AAAA": "noanswer"},
        "p1.example.com": {"A": "multi_hit", "AAAA": "noanswer"},
        "p2.example.com": {"A": "noanswer", "AAAA": "hit"},
    }
    wildcard = probe("example.com", plan, monkeypatch, wildcard_probes=3)
    assert wildcard.ips == {"192.0.2.1", "192.0.2.2", "2001:db8::1"}


def test_an_ipv6_only_wildcard_is_found(monkeypatch):
    plan = {f"p{i}.example.com": {"A": "noanswer", "AAAA": "hit"} for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch).ips == {"2001:db8::1"}


def test_cname_targets_are_not_counted_as_wildcard_ips(monkeypatch):
    plan = {f"p{i}.example.com": {"A": "chain_hit", "AAAA": "noanswer"} for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch).ips == {"192.0.2.1"}


def test_probes_use_the_default_types(monkeypatch):
    plan = {f"p{i}.example.com": {"A": "hit", "AAAA": "noanswer"} for i in range(PROBES)}
    resolver = make_resolver(plan)
    fixed_probe_names(resolver, monkeypatch)
    asyncio.run(resolver._probe_parent("example.com"))
    assert asked_for(resolver.engine, "p0.example.com") == ["A", "AAAA"]


# --- wildcards: rejection in _finalize ---

def wildcard_results(ips=("192.0.2.1",), parent="example.com"):
    return empty_results({parent: WildcardParent(name=parent, ips=set(ips), rejected=0)})


def everywhere(results):
    return [d.name for d in results.resolved + results.exist_without_ip] + [f.name for f in results.failed]


def test_a_name_with_exactly_the_wildcard_ips_is_rejected():
    results = wildcard_results()
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True), results)
    assert everywhere(results) == []
    assert results.wildcards["example.com"].rejected == 1


def test_a_name_with_part_of_the_wildcard_ips_is_rejected():
    # a rotating wildcard may hand this name only one of its IPs
    results = wildcard_results(ips=("192.0.2.1", "192.0.2.2"))
    finalize(pending([ip_record(A, "192.0.2.2")], answered=True), results)
    assert everywhere(results) == []
    assert results.wildcards["example.com"].rejected == 1


def test_a_name_with_an_ip_outside_the_wildcard_is_kept():
    # one extra IP means the name has its own record: a real host under a wildcard
    results = wildcard_results()
    finalize(pending([ip_record(A, "192.0.2.1"), ip_record(A, "192.0.2.99")], answered=True), results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert results.wildcards["example.com"].rejected == 0


def test_a_name_with_a_different_ip_is_kept():
    results = wildcard_results()
    finalize(pending([ip_record(A, "192.0.2.99")], answered=True), results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert results.wildcards["example.com"].rejected == 0


@pytest.mark.parametrize("records", [
    [],
    [DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET)],
    [DNSRecord(owner="x.example.com", rtype=MX, value="10 mail.example.com")],
])
def test_a_name_without_ip_is_never_rejected(records):
    # the empty set is a subset of every set; a wildcard does not answer for names that exist
    results = wildcard_results()
    finalize(pending(records, answered=True), results)
    assert [d.name for d in results.exist_without_ip] == ["x.example.com"]
    assert results.wildcards["example.com"].rejected == 0


def test_a_name_without_a_wildcard_on_its_parent_is_kept():
    results = wildcard_results(parent="other.example.com")
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True), results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert results.wildcards["other.example.com"].rejected == 0


def test_only_the_direct_parent_wildcard_counts():
    # x.sub.example.com is checked against sub.example.com, not against a wildcard further up
    results = wildcard_results()
    item = pending([ip_record(A, "192.0.2.1", owner="x.sub.example.com")], answered=True, name="x.sub.example.com")
    finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.sub.example.com"]
    assert results.wildcards["example.com"].rejected == 0


def test_a_name_is_not_checked_against_a_wildcard_below_it():
    results = wildcard_results(parent="x.example.com")
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True), results)
    assert [d.name for d in results.resolved] == ["x.example.com"]


def test_an_ipv6_name_inside_an_ipv6_wildcard_is_rejected():
    results = wildcard_results(ips=("2001:db8::1",))
    finalize(pending([ip_record(AAAA, "2001:db8::1")], answered=True), results)
    assert everywhere(results) == []
    assert results.wildcards["example.com"].rejected == 1


def test_a_cname_in_front_of_a_wildcard_ip_does_not_save_the_name():
    # only A/AAAA values are compared; a CNAME target is not an IP
    results = wildcard_results()
    item = pending([DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET),
                    ip_record(A, "192.0.2.1", owner=TARGET)], answered=True)
    finalize(item, results)
    assert everywhere(results) == []
    assert results.wildcards["example.com"].rejected == 1


def test_a_rejected_name_drops_its_failed_queries_too():
    results = wildcard_results()
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True, given_up={AAAA: MAX}), results)
    assert results.failed == []


def test_rejected_counts_every_rejected_name():
    results = wildcard_results()
    for i in range(3):
        finalize(pending([ip_record(A, "192.0.2.1", owner=f"n{i}.example.com")], answered=True, name=f"n{i}.example.com"), results)
    assert results.wildcards["example.com"].rejected == 3


def test_rejection_only_counts_on_the_matching_parent():
    results = empty_results({
        "a.example.com": WildcardParent(name="a.example.com", ips={"192.0.2.1"}, rejected=0),
        "b.example.com": WildcardParent(name="b.example.com", ips={"192.0.2.1"}, rejected=0),
    })
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True, name="x.a.example.com"), results)
    assert results.wildcards["a.example.com"].rejected == 1
    assert results.wildcards["b.example.com"].rejected == 0


# --- wildcards: resolve_all end to end ---

# an offline copy of the teapot491 test zone: *.wild has 192.0.2.1, real.wild has its own IP
ZONE_PLAN = {
    "real.wild.example.com": {"A": "other_hit", "AAAA": "noanswer"},
    "same.wild.example.com": {"A": "hit", "AAAA": "noanswer"},
    "alias.example.com":     {"A": "chain_hit", "AAAA": "noanswer"},
    "sub1.example.com":      {"A": "hit", "AAAA": "noanswer"},
    "example.com":           {"A": "noanswer", "AAAA": "noanswer"},
    "gone.example.com":      {"A": "nxdomain"},
}
ZONE_WILDCARDS = {"wild.example.com": {"A": "hit", "AAAA": "noanswer"}}


def resolve_zone():
    return resolve(ZONE_PLAN, wildcards=ZONE_WILDCARDS)


def test_zone_finds_exactly_the_wildcard_parent():
    result, _ = resolve_zone()
    assert result.wildcards == {
        "wild.example.com": WildcardParent(name="wild.example.com", ips={"192.0.2.1"}, rejected=1),
    }


def test_zone_rejects_the_name_that_only_has_the_wildcard_ip():
    result, _ = resolve_zone()
    assert "same.wild.example.com" not in everywhere(result)


def test_zone_keeps_real_hosts():
    # real.wild has its own IP; alias and sub1 have the wildcard's IP, but their parent is not a wildcard
    result, _ = resolve_zone()
    assert {d.name for d in result.resolved} == {"real.wild.example.com", "alias.example.com", "sub1.example.com"}
    assert [d.name for d in result.exist_without_ip] == ["example.com"]
    assert result.failed == []


def test_zone_probes_each_parent():
    result, fake = resolve_zone()
    assert probed_parents(fake, ZONE_PLAN) == {"wild.example.com", "example.com"}


def test_a_candidate_not_in_the_zone_is_answered_by_the_wildcard_and_rejected():
    # the Permutator's guesses look exactly like this: the name doesn't exist, the wildcard answers
    plan = dict(ZONE_PLAN)
    names = list(plan) + ["guess.wild.example.com"]
    resolver = make_resolver(plan, wildcards=ZONE_WILDCARDS)
    result = resolver.resolve_all(names)
    assert "guess.wild.example.com" not in everywhere(result)
    assert result.wildcards["wild.example.com"].rejected == 2


def test_a_catch_all_default_is_a_wildcard():
    # the reason the queue tests use explicit plans: if every name answers, every probe does too
    names = ["a.example.com", "b.example.com"]
    result = make_resolver(default={"A": "hit", "AAAA": "noanswer"}).resolve_all(names)
    assert result.resolved == []
    assert result.wildcards["example.com"].rejected == 2


def test_wildcard_results_are_separate_per_run():
    # the resolver keeps no per-run state: a second run must not see the first run's wildcards
    resolver = make_resolver(ZONE_PLAN, wildcards=ZONE_WILDCARDS)
    resolver.resolve_all(list(ZONE_PLAN))
    second = resolver.resolve_all(["sub1.example.com"])
    assert second.wildcards == {}
    assert [d.name for d in second.resolved] == ["sub1.example.com"]


# --- wildcards: the probe workers ---

def test_a_broken_probe_is_reported_and_the_run_goes_on(capsys):
    plan = all_hit(["a.example.com"])
    resolver = make_resolver(plan, wildcards={"example.com": {"A": "bug"}})
    result = resolve_with_deadline(resolver, list(plan))
    # the parent is unknown (a bug proves nothing), so the generated name can't be confirmed
    assert [d.name for d in result.unverified] == ["a.example.com"]
    assert result.resolved == []
    assert result.wildcards == {}
    assert result.unknown_parents == {"example.com"}
    assert "probe worker failed on example.com" in capsys.readouterr().err


def test_a_bug_on_every_probe_still_finishes(capsys):
    # more broken parents than workers: if a bug killed its probe worker, join() would hang here
    names = [f"a.p{i}.example.com" for i in range(WORKERS * 2)]
    wildcards = {f"p{i}.example.com": {"A": "bug"} for i in range(WORKERS * 2)}
    result = resolve_with_deadline(make_resolver(all_hit(names), wildcards=wildcards), names)
    assert len(result.unverified) == len(names)
    lines = capsys.readouterr().err.splitlines()
    # every parent fails once while probing and once more in the re-probe
    assert sum(line.startswith("probe worker failed") for line in lines) == 2 * len(names)


def test_probing_never_runs_above_the_worker_count():
    names = [f"a.p{i}.example.com" for i in range(WORKERS * 3)]
    resolver = make_resolver({}, delay=0.01)
    resolver.resolve_all(names)
    assert resolver.engine.max_in_flight == WORKERS


# --- settings: every config value reaches the resolver ---

def test_worker_count_comes_from_the_config():
    names = [f"n{i}.example.com" for i in range(12)]
    resolver = make_resolver(all_hit(names), delay=0.01, resolver_workers=3)
    resolver.resolve_all(names)
    assert resolver.engine.max_in_flight == 3


def test_a_single_worker_handles_everything():
    names = [f"n{i}.example.com" for i in range(5)]
    result = make_resolver(all_hit(names), resolver_workers=1).resolve_all(names)
    assert len(result.resolved) == 5


@pytest.mark.parametrize("attempts", [1, 2, 5])
def test_max_attempts_comes_from_the_config(attempts):
    plan = {"x.example.com": {"A": "hit", "AAAA": "timeout"}}
    result, fake = resolve(plan, resolver_max_attempts=attempts)
    assert asked_for(fake, "x.example.com").count("AAAA") == attempts
    assert failed_set(result) == {("x.example.com", AAAA, attempts)}


def test_only_the_configured_types_are_asked():
    # the plan has no AAAA, so the fake fails the test if AAAA is asked anyway
    plan = {"x.example.com": {"A": "hit"}}
    result, fake = resolve(plan, resolver_rtypes=["A"])
    assert asked_for(fake, "x.example.com") == ["A"]
    assert [d.name for d in result.resolved] == ["x.example.com"]


def test_types_are_asked_in_the_configured_order():
    # the first configured type is the existence check
    plan = {"x.example.com": {"A": "hit", "AAAA": "hit", "MX": "hit"}}
    _, fake = resolve(plan, resolver_rtypes=["MX", "AAAA", "A"])
    assert asked_for(fake, "x.example.com") == ["MX", "AAAA", "A"]


def test_the_first_configured_type_is_the_existence_check():
    # AAAA first: when it dies, A only gets its one last-round try
    plan = {"x.example.com": {"A": "timeout", "AAAA": "timeout"}}
    _, fake = resolve(plan, resolver_rtypes=["AAAA", "A"])
    assert asked_for(fake, "x.example.com") == ["AAAA"] * MAX + ["A"]


@pytest.mark.parametrize("probes", [1, 5])
def test_probe_count_comes_from_the_config(probes):
    assert len(make_resolver(wildcard_probes=probes)._create_wildcard_probe_names("example.com")) == probes


@pytest.mark.parametrize("length", [1, 12, 63])
def test_probe_length_comes_from_the_config(length):
    for probe_name in make_resolver(wildcard_probe_length=length)._create_wildcard_probe_names("example.com"):
        assert len(probe_name.partition(".")[0]) == length


def test_every_parent_gets_the_configured_amount_of_probes():
    names = ["a.example.com"]
    resolver = make_resolver(wildcard_probes=5)
    resolver.resolve_all(names)
    assert len(set(probes_asked(resolver.engine, names))) == 5


# --- settings: wildcard_detection ---

def test_wildcard_detection_off_sends_no_probes():
    names = ["a.example.com", "b.sub.example.com"]
    resolver = make_resolver(all_hit(names), wildcard_detection=False)
    resolver.resolve_all(names)
    assert probes_asked(resolver.engine, names) == []


def test_wildcard_detection_off_keeps_names_a_wildcard_would_reject():
    # same zone as the end-to-end tests: with detection on, same.wild is rejected
    result, _ = resolve(ZONE_PLAN, wildcards=ZONE_WILDCARDS, wildcard_detection=False)
    assert "same.wild.example.com" in {d.name for d in result.resolved}
    assert result.wildcards == {}


def test_wildcard_detection_off_still_resolves_everything():
    result, _ = resolve(MIXED_PLAN, wildcard_detection=False)
    assert {d.name for d in result.resolved} == {"hit.example.com", "chain.example.com", "halfdead.example.com"}
    assert [d.name for d in result.exist_without_ip] == ["noip.example.com"]


# --- settings: which types the probes ask ---

def test_probes_skip_types_that_cannot_give_an_ip(monkeypatch):
    # only A/AAAA values are collected, so asking MX would be wasted traffic.
    # The plan has no MX, so the fake fails the test if a probe asks it.
    plan = {f"p{i}.example.com": {"A": "hit", "AAAA": "noanswer"} for i in range(PROBES)}
    resolver = make_resolver(plan, resolver_rtypes=["A", "AAAA", "MX"])
    fixed_probe_names(resolver, monkeypatch)
    wildcard = asyncio.run(resolver._probe_parent("example.com"))
    assert wildcard.ips == {"192.0.2.1"}
    assert [rtype for _, rtype in resolver.engine.asked] == ["A", "AAAA"] * PROBES


def test_probes_skip_other_types_in_a_full_run():
    names = ["a.example.com"]
    plan = {"a.example.com": {"A": "hit", "AAAA": "noanswer", "MX": "noanswer"}}
    resolver = make_resolver(plan, resolver_rtypes=["MX", "A", "AAAA"])
    resolver.resolve_all(names)
    probe_types = {rtype for name, rtype in resolver.engine.asked if name not in names}
    assert "MX" not in probe_types


@pytest.mark.parametrize("configured, probed", [(["A"], ["A"]), (["AAAA"], ["AAAA"]), (["AAAA", "MX", "A"], ["AAAA", "A"])])
def test_probes_ask_the_configured_ip_types_in_order(configured, probed, monkeypatch):
    plan = {f"p{i}.example.com": {"A": "noanswer", "AAAA": "noanswer"} for i in range(PROBES)}
    resolver = make_resolver(plan, resolver_rtypes=configured)
    fixed_probe_names(resolver, monkeypatch)
    asyncio.run(resolver._probe_parent("example.com"))
    assert asked_for(resolver.engine, "p0.example.com") == probed


def test_an_ipv6_only_config_still_finds_a_wildcard():
    plan = {"a.wild.example.com": {"AAAA": "hit"}}
    wildcards = {"wild.example.com": {"AAAA": "hit"}}
    result, _ = resolve(plan, wildcards=wildcards, resolver_rtypes=["AAAA"])
    assert result.wildcards["wild.example.com"].ips == {"2001:db8::1"}
    assert result.resolved == []


# --- sources: input, inferred and generated names ---

INPUT = NameSource.INPUT
INFERRED = NameSource.INFERRED
GENERATED = NameSource.GENERATED


def sources_of(result):
    found = {}
    for domain in result.resolved + result.exist_without_ip:
        found[domain.name] = domain.source
    for failed in result.failed:
        found[failed.name] = failed.source
    return found


@pytest.mark.parametrize("source", [INPUT, INFERRED])
def test_finalize_keeps_a_known_name_with_only_the_wildcard_ips(source):
    # a wildcard never answers for a name that exists, so its IP is the name's own
    results = wildcard_results()
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True, source=source), results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert results.wildcards["example.com"].rejected == 0


def test_finalize_still_rejects_a_generated_name_with_only_the_wildcard_ips():
    results = wildcard_results()
    finalize(pending([ip_record(A, "192.0.2.1")], answered=True, source=GENERATED), results)
    assert everywhere(results) == []
    assert results.wildcards["example.com"].rejected == 1


@pytest.mark.parametrize("source", [INPUT, INFERRED, GENERATED])
def test_finalize_puts_the_source_on_every_output_list(source):
    results = empty_results()
    finalize(pending([ip_record()], answered=True, source=source, name="hit.example.com"), results)
    finalize(pending([], answered=True, source=source, name="noip.example.com"), results)
    finalize(pending([], given_up={AAAA: MAX}, source=source, name="fail.example.com"), results)
    assert [(d.name, d.source) for d in results.resolved] == [("hit.example.com", source)]
    assert [(d.name, d.source) for d in results.exist_without_ip] == [("noip.example.com", source)]
    assert [(f.name, f.source) for f in results.failed] == [("fail.example.com", source)]


def test_resolve_all_with_only_names_counts_everything_as_generated():
    result, _ = resolve(all_hit(["a.example.com", "b.example.com"]))
    assert sources_of(result) == {"a.example.com": GENERATED, "b.example.com": GENERATED}


def test_resolve_all_gives_each_group_its_source():
    plan = {
        "gen.example.com":   {"A": "hit", "AAAA": "noanswer"},
        "eu.example.com":    {"A": "noanswer", "AAAA": "noanswer"},
        "shop.example.com":  {"A": "timeout", "AAAA": "noanswer"},
    }
    resolver = make_resolver(plan)
    result = resolver.resolve_all(["gen.example.com"], input_names=["shop.example.com"], inferred_names=["eu.example.com"])
    assert sources_of(result) == {"gen.example.com": GENERATED, "eu.example.com": INFERRED, "shop.example.com": INPUT}
    assert [f.source for f in result.failed] == [INPUT]


def test_resolve_all_accepts_generators_for_every_group():
    names = ["gen.example.com", "in.example.com", "inf.example.com"]
    resolver = make_resolver(all_hit(names))
    result = resolver.resolve_all((n for n in names[:1]), input_names=(n for n in names[1:2]), inferred_names=(n for n in names[2:]))
    assert sources_of(result) == {"gen.example.com": GENERATED, "in.example.com": INPUT, "inf.example.com": INFERRED}


@pytest.mark.parametrize("groups, expected", [
    ({"generated": True, "inferred_names": True}, INFERRED),
    ({"generated": True, "input_names": True}, INPUT),
    ({"inferred_names": True, "input_names": True}, INPUT),
    ({"generated": True, "inferred_names": True, "input_names": True}, INPUT),
])
def test_a_name_in_several_groups_is_resolved_once_with_the_strongest_source(groups, expected):
    name = "a.example.com"
    resolver = make_resolver(all_hit([name]))
    result = resolver.resolve_all(
        [name] if groups.get("generated") else [],
        input_names=[name] if groups.get("input_names") else [],
        inferred_names=[name] if groups.get("inferred_names") else [],
    )
    assert [(d.name, d.source) for d in result.resolved] == [(name, expected)]
    assert asked_for(resolver.engine, name) == ["A", "AAAA"]


def test_parents_of_input_and_inferred_names_are_probed_too():
    plan = all_hit(["a.in.example.com", "b.inf.example.com", "c.gen.example.com"])
    resolver = make_resolver(plan)
    resolver.resolve_all(["c.gen.example.com"], input_names=["a.in.example.com"], inferred_names=["b.inf.example.com"])
    assert probed_parents(resolver.engine, plan) == {"in.example.com", "inf.example.com", "gen.example.com"}


def test_zone_keeps_a_known_name_with_the_wildcard_ip_and_rejects_a_generated_guess():
    # same.wild only has the wildcard's IP: kept when it came from the known file, a guess with that IP is still dropped
    names = list(ZONE_PLAN)
    resolver = make_resolver(ZONE_PLAN, wildcards=ZONE_WILDCARDS)
    result = resolver.resolve_all(["guess.wild.example.com"], input_names=names)
    found = sources_of(result)
    assert found["same.wild.example.com"] == INPUT
    assert "guess.wild.example.com" not in found
    assert result.wildcards["wild.example.com"].rejected == 1


# --- scope guard ---

@pytest.mark.parametrize("group", ["generated", "input_names", "inferred_names"])
def test_a_name_outside_the_scope_is_refused_before_any_query(group):
    resolver = make_resolver(all_hit(["a.example.com"]), scope=["example.com"])
    groups = {"generated": ["a.example.com"], "input_names": [], "inferred_names": []}
    groups[group] = groups[group] + ["sub1.sandbox.messwithdns.com"]
    with pytest.raises(ValueError, match="outside the scope") as error:
        resolver.resolve_all(groups["generated"], input_names=groups["input_names"], inferred_names=groups["inferred_names"])
    assert "sub1.sandbox.messwithdns.com" in str(error.value)
    assert resolver.engine.asked == []


@pytest.mark.parametrize("name", ["corp.example.com", "vpn.corp.example.com"])
def test_an_excluded_name_is_refused_before_any_query(name):
    resolver = make_resolver(all_hit(["a.example.com"]), scope=["example.com"], scope_exclude=["corp.example.com"])
    with pytest.raises(ValueError, match="outside the scope"):
        resolver.resolve_all(["a.example.com"], input_names=[name])
    assert resolver.engine.asked == []


def test_the_error_counts_and_names_a_few_offenders():
    names = [f"n{i}.example.org" for i in range(8)]
    resolver = make_resolver({}, scope=["example.com"])
    with pytest.raises(ValueError, match="refusing to resolve 8 names") as error:
        resolver.resolve_all(names)
    assert "n0.example.org" in str(error.value)
    assert "n7.example.org" not in str(error.value)   # only the first five (sorted) are listed


def test_a_resolver_without_a_scope_refuses_to_run():
    # HuginnConfig refuses to be built without a scope (see test_config.py); this is the resolver's own guard behind it,
    # for a config whose scope was taken away after it was built
    config = HuginnConfig(scope=TEST_SCOPE)
    config.scope = None
    resolver = HuginnResolver(config)
    resolver.engine = FakeEngine(all_hit(["a.example.com"]))
    with pytest.raises(ValueError, match="needs a scope"):
        resolver.resolve_all(["a.example.com"])
    assert resolver.engine.asked == []


def test_names_inside_a_subdomain_scope_are_resolved():
    scope = ["teapot491.messwithdns.com"]
    names = ["sub1.teapot491.messwithdns.com", "teapot491.messwithdns.com"]
    result, _ = resolve(all_hit(names), scope=scope)
    assert {d.name for d in result.resolved} == set(names)


def test_the_scope_entry_itself_is_resolved_but_its_parent_never_probed():
    scope = ["teapot491.messwithdns.com"]
    names = ["teapot491.messwithdns.com", "sub1.teapot491.messwithdns.com"]
    resolver = make_resolver(all_hit(names), scope=scope)
    resolver.resolve_all(names)
    assert probed_parents(resolver.engine, names) == {"teapot491.messwithdns.com"}
    assert all(name == "teapot491.messwithdns.com" or name.endswith(".teapot491.messwithdns.com") for name, _ in resolver.engine.asked)


def test_the_probe_guard_stops_a_parent_outside_the_scope(monkeypatch):
    # in-scope names only have in-scope parents, so this guard only matters if the parent calculation breaks.
    # Simulate that: parse without the scope, so teapot491.messwithdns.com gets the parent messwithdns.com
    # the resolver imports parse_domain into its own namespace (from common.domains import parse_domain), so patch it there
    from Huginn import HuginnResolver as resolver_file
    real_parse = resolver_file.parse_domain
    monkeypatch.setattr(resolver_file, "parse_domain", lambda name, scope=None, exclude=None: real_parse(name))
    resolver = make_resolver({}, scope=["teapot491.messwithdns.com"])
    with pytest.raises(ValueError, match="outside the scope") as error:
        resolver.resolve_all(["teapot491.messwithdns.com"])
    assert "messwithdns.com" in str(error.value)
    assert resolver.engine.asked == []


# --- pacing: inside a resolver run ---

from Huginn import HuginnResolver as resolver_module
from Huginn.HuginnPacer import Pacer, PACE_WINDOW

class RecordingPacer(Pacer):
    """A real Pacer that also remembers every call, to check how the resolver uses it."""
    instances = []

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.turns = 0
        self.outcomes = []
        self.judged = []
        RecordingPacer.instances.append(self)

    async def wait_turn(self):
        self.turns += 1
        return await super().wait_turn()

    def record(self, got_answer, started_with, judge=True):
        self.outcomes.append(got_answer)
        self.judged.append(judge)
        super().record(got_answer, started_with, judge=judge)


@pytest.fixture
def recording_pacer(monkeypatch):
    RecordingPacer.instances = []
    monkeypatch.setattr(resolver_module, "Pacer", RecordingPacer)
    return RecordingPacer.instances


def test_every_query_waits_for_its_turn_probes_included(recording_pacer):
    plan = {"a.example.com": {"A": "hit", "AAAA": "noanswer"}, "b.example.com": {"A": "nxdomain"}}
    resolver = make_resolver(plan)
    resolver.resolve_all(list(plan))
    [pacer] = recording_pacer        # one pacer for the whole run
    assert pacer.turns == len(resolver.engine.asked)
    assert len(pacer.outcomes) == len(resolver.engine.asked)
    assert probes_asked(resolver.engine, plan)      # the probes were among them


@pytest.mark.parametrize("kind, got_answer", [
    ("hit", True), ("noanswer", True), ("nxdomain", True),
    ("timeout", False), ("lifetime_timeout", False), ("servfail", False),
])
def test_only_timeouts_and_servfail_count_as_no_answer(recording_pacer, kind, got_answer):
    resolver = make_resolver({"a.example.com": {"A": kind}}, resolver_rtypes=["A"], wildcard_detection=False, resolver_max_attempts=1)
    resolver.resolve_all(["a.example.com"])
    assert recording_pacer[0].outcomes == [got_answer]


def test_the_pacer_uses_the_configured_rates(recording_pacer):
    resolver = make_resolver(all_hit(["a.example.com"]), resolver_rate=40, resolver_min_rate=5)
    resolver.resolve_all(["a.example.com"])
    assert (recording_pacer[0].max_rate, recording_pacer[0].min_rate, recording_pacer[0].rate) == (40, 5, 40)


def test_each_run_gets_a_fresh_pacer(recording_pacer):
    resolver = make_resolver(all_hit(["a.example.com"]))
    resolver.resolve_all(["a.example.com"])
    resolver.resolve_all(["a.example.com"])
    assert len(recording_pacer) == 2


def test_the_pacer_is_told_which_phase_is_running(recording_pacer):
    resolver = make_resolver(all_hit(["a.example.com", "b.example.com"]))
    resolver.resolve_all(["a.example.com", "b.example.com"])
    # after the run the last phase is still the current one: resolving, both names done
    assert recording_pacer[0].context() == "resolving 0m00s, 2/2"


class RateChangingEngine:
    """Changes the pacer's rate while a lookup is out, like a decision made on other lookups in the meantime."""
    pool = None

    def __init__(self, pacer):
        self.pacer = pacer

    async def query(self, name, rtype, attempt=0, server=None):
        self.pacer.rate_changes += 1
        return EngineResult(Outcome.TIMEOUT, None, "192.0.2.53")


def test_a_lookup_out_during_a_rate_change_is_not_judged():
    resolver = make_resolver({})
    pacer = RecordingPacer(10, 1, report=lambda message: None)
    resolver.engine = RateChangingEngine(pacer)
    asyncio.run(resolver._lookup("a.example.com", [A], pacer))
    assert pacer.outcomes == [False]        # handed to the pacer ...
    assert pacer.window == []               # ... which knew it started before the change
    assert pacer.lookups == 1


def test_a_run_full_of_timeouts_slows_down_and_says_so(capsys):
    names = [f"n{i}.example.com" for i in range(PACE_WINDOW)]
    resolver = make_resolver({name: {"A": "timeout", "AAAA": "timeout"} for name in names}, wildcard_detection=False)
    resolver.resolve_all(names)
    # with the phase, how long it has run and how many names are done
    assert re.search(r"^slowing down \(resolving \dm\d\ds, \d+/100\): 1e\+06 -> 5e\+05 lookups/s", capsys.readouterr().err, re.MULTILINE)


def test_a_lookup_outside_a_run_is_not_paced():
    # _lookup without a pacer (as tests and the probe helper may call it) just asks
    result, asked = lookup({"A": "hit", "AAAA": "noanswer"})
    assert asked == ["A", "AAAA"]
    assert result.answered_types == [A, AAAA]


# --- progress, summary and silent ---

from types import SimpleNamespace
from Huginn.HuginnResolver import Progress, describe_phase_times


def err_lines(capsys):
    return capsys.readouterr().err.splitlines()


def test_each_phase_ends_with_its_final_status_line(capsys):
    plan = {"a.example.com": {"A": "hit", "AAAA": "noanswer"}, "b.example.com": {"A": "nxdomain"},
            "c.x.example.com": {"A": "noanswer", "AAAA": "noanswer"}}
    make_resolver(plan).resolve_all(list(plan))
    lines = err_lines(capsys)
    probing = [line for line in lines if line.startswith("probing parents:")]
    resolving = [line for line in lines if line.startswith("resolving names:")]
    assert probing[-1].startswith("probing parents: 2/2 (100%), wildcards: 0, ")
    assert resolving[-1].startswith("resolving names: 3/3 (100%), resolved: 1, without IP: 1, dangling: 0, failed: 0, ")
    assert lines.index(probing[-1]) < lines.index(resolving[-1])
    assert ", no answer: 0%, " in probing[-1] and ", no answer: 0%, " in resolving[-1]


def test_the_run_ends_with_a_summary(capsys):
    plan = dict(ZONE_PLAN)
    resolver = make_resolver(plan, wildcards=ZONE_WILDCARDS)
    resolver.resolve_all(list(plan) + ["guess.wild.example.com"])
    summary = err_lines(capsys)[-1]
    assert summary.startswith("done in 0m00s (0m00s wildcard probing, 0m00s resolving): ")
    # real.wild, alias and sub1 resolve; same.wild and guess.wild only got the wildcard IP; gone does not exist
    assert summary.endswith("3 of 7 names resolved, 1 without IP, 0 dangling, 0 failed; 1 wildcards (2 names rejected)")


def test_without_wildcard_detection_there_is_no_probing_line(capsys):
    make_resolver(all_hit(["a.example.com"]), wildcard_detection=False).resolve_all(["a.example.com"])
    lines = err_lines(capsys)
    assert not any(line.startswith("probing parents:") for line in lines)
    assert lines[-1].startswith("done in 0m00s (0m00s resolving): ")


class ClockedResolver(FakeEngine):
    """Every query moves a fake clock on: a probe (any name not in the plan) by a minute, a name lookup by 5 seconds."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.now = 0.0

    def clock(self):
        return self.now

    async def query(self, name, rtype, attempt=0, server=None):
        self.now += 5 if name in self.plan else 60
        return await super().query(name, rtype, attempt, server)


def test_each_phase_has_its_own_timer(capsys):
    # two parents with one A probe each (2 minutes), then two names with one A lookup each (10 seconds)
    names = ["a.p1.example.com", "a.p2.example.com"]
    resolver = make_resolver(all_hit(names), resolver_rtypes=["A"], wildcard_probes=1)
    resolver.engine = ClockedResolver(all_hit(names))
    resolver.clock = resolver.engine.clock
    resolver.resolve_all(names)
    lines = err_lines(capsys)
    probing = [line for line in lines if line.startswith("probing parents:")]
    resolving = [line for line in lines if line.startswith("resolving names:")]
    assert probing[-1].endswith(", 2m00s")
    assert resolving[-1].endswith(", 0m10s")          # the resolving timer starts at 0, not at the run's 2 minutes
    assert lines[-1].startswith("done in 2m10s (2m00s wildcard probing, 0m10s resolving): ")


def test_progress_elapsed_stops_when_the_phase_finishes():
    clock = StepClock()
    progress = Progress(total=1, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=clock)
    clock.now += 90
    assert progress.elapsed() == 90
    progress.finish()
    clock.now += 30
    assert progress.elapsed() == 90


def test_phase_times_are_listed_in_order():
    clock = StepClock()
    probing = Progress(total=1, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=clock)
    clock.now += 511
    probing.finish()
    resolving = Progress(total=1, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=clock)
    clock.now += 1583
    resolving.finish()
    assert describe_phase_times([("wildcard probing", probing), ("resolving", resolving)]) == "8m31s wildcard probing, 26m23s resolving"
    assert describe_phase_times([("resolving", resolving)]) == "26m23s resolving"


def test_the_moment_is_the_latest_phase_with_its_time_and_count():
    from Huginn.HuginnResolver import describe_moment
    clock = StepClock()
    probing = Progress(total=2_336, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=clock)
    clock.now += 172
    probing.finish()
    resolving = Progress(total=13_230, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=clock)
    resolving.done = 1_204
    clock.now += 151
    assert describe_moment([("wildcard probing", probing), ("resolving", resolving)]) == "resolving 2m31s, 1,204/13,230"
    assert describe_moment([]) == ""


def test_a_status_line_appears_every_interval(capsys, monkeypatch):
    # a slow fake resolver and one worker, so the run lasts several intervals
    names = [f"n{i}.example.com" for i in range(10)]
    resolver = make_resolver(all_hit(names), delay=0.01, resolver_workers=1, wildcard_detection=False, progress_interval=0.02)
    resolver.resolve_all(names)
    resolving = [line for line in err_lines(capsys) if line.startswith("resolving names:")]
    assert len(resolving) >= 3                       # several on the way, plus the final one
    counts = [int(line.split()[2].split("/")[0]) for line in resolving]
    assert counts == sorted(counts)                 # the count only goes up
    assert resolving[-1].startswith("resolving names: 10/10 (100%)")


def test_done_reaches_the_total_whatever_happens_to_the_names(capsys):
    plan = {
        "hit.example.com": {"A": "hit", "AAAA": "noanswer"},
        "gone.example.com": {"A": "nxdomain"},
        "dead.example.com": {"A": "timeout", "AAAA": "timeout"},
        "broken.example.com": {"A": "bug"},
        "late.example.com": {"A": "noanswer", "AAAA": "nxdomain"},
    }
    make_resolver(plan, wildcard_detection=False).resolve_all(list(plan))
    resolving = [line for line in err_lines(capsys) if line.startswith("resolving names:")]
    assert resolving[-1].startswith("resolving names: 5/5 (100%), ")


def test_failed_counts_names_not_record_types(capsys):
    # both types of one name are given up: one failed name, two FailedQuery entries
    plan = {"dead.example.com": {"A": "noanswer", "AAAA": "timeout", "MX": "timeout"}}
    result = make_resolver(plan, resolver_rtypes=["A", "AAAA", "MX"], wildcard_detection=False).resolve_all(list(plan))
    assert len(result.failed) == 2
    assert "failed: 1," in [line for line in err_lines(capsys) if line.startswith("resolving names:")][-1]


def test_the_probe_count_includes_broken_probes(capsys):
    names = ["a.p1.example.com", "a.p2.example.com"]
    resolver = make_resolver(all_hit(names), wildcards={"p1.example.com": {"A": "bug"}})
    resolver.resolve_all(names)
    assert any(line.startswith("probing parents: 2/2 (100%),") for line in err_lines(capsys))


class StepClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def test_progress_measures_lookups_per_second_since_the_last_line():
    # Progress only reads pacer.lookups, so a stand-in object is enough
    clock = StepClock()
    pacer = SimpleNamespace(lookups=0, unanswered=0)
    progress = Progress(total=10, pacer=pacer, clock=clock)
    clock.now += 2
    pacer.lookups += 30
    assert progress.lookups_per_second() == 15
    clock.now += 5
    pacer.lookups += 10
    assert progress.lookups_per_second() == 2


def test_the_pace_shows_the_share_without_an_answer_since_the_last_line():
    clock = StepClock()
    pacer = SimpleNamespace(lookups=0, unanswered=0)
    progress = Progress(total=10, pacer=pacer, clock=clock)
    clock.now += 2
    pacer.lookups, pacer.unanswered = 100, 25
    assert progress.pace() == "50.0 lookups/s, no answer: 25%"
    clock.now += 5
    pacer.lookups, pacer.unanswered = 110, 26         # 10 more, 1 of them unanswered
    assert progress.pace() == "2.0 lookups/s, no answer: 10%"
    clock.now += 5
    assert progress.pace() == "0.0 lookups/s, no answer: -"      # nothing finished in between


@pytest.mark.parametrize("done, total, shown", [
    (0, 1_590, "0/1,590 (0%)"),
    (795, 1_590, "795/1,590 (50%)"),
    (1_589, 1_590, "1,589/1,590 (99%)"),    # rounded down: 100% only when everything is done
    (1_590, 1_590, "1,590/1,590 (100%)"),
    (0, 0, "0/0 (100%)"),                   # nothing to do is done, and no division by zero
])
def test_progress_count_shows_the_percentage(done, total, shown):
    progress = Progress(total=total, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=StepClock())
    progress.done = done
    assert progress.count() == shown


def test_the_percentage_goes_up_on_the_status_lines(capsys, monkeypatch):
    # a slow run with one worker: the lines on the way show the percentage climbing
    names = [f"n{i}.example.com" for i in range(10)]
    make_resolver(all_hit(names), delay=0.01, resolver_workers=1, wildcard_detection=False, progress_interval=0.02).resolve_all(names)
    resolving = [line for line in err_lines(capsys) if line.startswith("resolving names:")]
    percents = [int(line.split("(")[1].split("%")[0]) for line in resolving]
    assert percents == sorted(percents) and percents[-1] == 100
    assert any(percent < 100 for percent in percents)


def test_progress_rate_without_time_passing_is_zero():
    assert Progress(total=1, pacer=SimpleNamespace(lookups=0, unanswered=0), clock=StepClock()).lookups_per_second() == 0.0


def test_silent_prints_nothing_for_a_normal_run(capsys):
    plan = dict(ZONE_PLAN)
    make_resolver(plan, wildcards=ZONE_WILDCARDS, silent=True).resolve_all(list(plan))
    assert capsys.readouterr().err == ""


def test_silent_hides_slow_down_messages(capsys):
    names = [f"n{i}.example.com" for i in range(PACE_WINDOW)]
    resolver = make_resolver({name: {"A": "timeout", "AAAA": "timeout"} for name in names}, wildcard_detection=False, silent=True)
    resolver.resolve_all(names)
    assert capsys.readouterr().err == ""


def test_silent_still_shows_errors(capsys):
    make_resolver({"broken.example.com": {"A": "bug"}}, silent=True).resolve_all(["broken.example.com"])
    assert err_lines(capsys) == ["worker failed on broken.example.com: ValueError('simulated bug')"]


def test_nothing_is_printed_on_stdout(capsys):
    plan = dict(ZONE_PLAN)
    make_resolver(plan, wildcards=ZONE_WILDCARDS).resolve_all(list(plan))
    assert capsys.readouterr().out == ""


# --- stopping: stalls and interruptions ---

import os
import signal
from Huginn.HuginnResults import StopReason


class InstantPacer(Pacer):
    """A real Pacer (same rate logic) on a fake clock, so it never waits in real time.
    The resolver used with it (YieldingResolver) hands control back at every lookup, like real network I/O."""

    def __init__(self, *args, **kwargs):
        now = [0.0]

        async def fake_sleep(seconds):
            now[0] += seconds

        kwargs.update(clock=lambda: now[0], sleep=fake_sleep)
        super().__init__(*args, **kwargs)


@pytest.fixture
def instant_pacer(monkeypatch):
    monkeypatch.setattr(resolver_module, "Pacer", InstantPacer)


class YieldingResolver(FakeEngine):
    """A FakeEngine whose answers hand control back to the event loop first, like real network I/O does."""

    async def query(self, name, rtype, attempt=0, server=None):
        await asyncio.sleep(0)
        return await super().query(name, rtype, attempt, server)


def make_yielding_resolver(plan, **settings):
    resolver = make_resolver(plan, **settings)
    old = resolver.engine
    resolver.engine = YieldingResolver(old.plan, old.default, old.delay, old.wildcards)
    return resolver


def all_timeouts(names):
    return {name: {"A": "timeout"} for name in names}


# decisions by time off (a window of 100 lookups only): these tests are about the stall rule, counted in windows of 100
STALL_SETTINGS = dict(resolver_rtypes=["A"], resolver_max_attempts=1, resolver_rate=2, resolver_min_rate=1, wildcard_detection=False,
                      pacer_window_seconds=1e9)


def test_a_complete_run_says_so():
    result, _ = resolve(all_hit(["a.example.com"]))
    assert (result.complete, result.stop_reason, result.unchecked) == (True, None, 0)


def test_a_target_that_stops_answering_stops_the_run(instant_pacer, capsys):
    # every lookup times out: 100 halve the rate from 2 to the minimum of 1, the next 100 stall the run
    names = [f"n{i}.example.com" for i in range(300)]
    resolver = make_yielding_resolver(all_timeouts(names), **STALL_SETTINGS)
    result = resolver.resolve_all(names)
    checked = len({failed.name for failed in result.failed})
    assert (result.complete, result.stop_reason) == (False, StopReason.STALLED)
    assert 200 <= checked < 300
    assert result.unchecked == len(names) - checked
    assert len(resolver.engine.asked) < len(names)      # the rest was never sent
    err = capsys.readouterr().err
    assert re.search(r"^stalled \(resolving \dm\d\ds, \d+/300\): 100% of the last 100 lookups got no answer, even at the minimum rate "
                     r"of 1 lookups/s; stopping and saving what was found so far$", err, re.MULTILINE)
    assert f"stopped (stalled) after 0m00s (0m00s resolving): {checked} of 300 names checked, {300 - checked} not checked; 0 resolved" in err


def test_a_stalled_run_keeps_what_it_found(instant_pacer):
    names = [f"n{i}.example.com" for i in range(300)]
    plan = all_timeouts(names)
    plan["found.example.com"] = {"A": "hit"}
    resolver = make_yielding_resolver(plan, **STALL_SETTINGS)
    result = resolver.resolve_all(["found.example.com"] + names)      # queued first, so checked before the stall
    assert result.stop_reason == StopReason.STALLED
    assert [d.name for d in result.resolved] == ["found.example.com"]


def test_a_stall_while_probing_never_starts_on_the_names(instant_pacer, capsys):
    # 300 parents whose probes all time out
    names = [f"a.p{i}.example.com" for i in range(300)]
    settings = dict(STALL_SETTINGS, wildcard_detection=True, wildcard_probes=1)
    resolver = make_yielding_resolver({}, default={"A": "timeout"}, **settings)
    result = resolver.resolve_all(names)
    assert result.stop_reason == StopReason.STALLED
    assert result.unchecked == len(names)
    assert not any(name in names for name, _ in resolver.engine.asked)
    # the summary only shows the phase that ran
    assert "stopped (stalled) after 0m00s (0m00s wildcard probing): 0 of 300 names checked, 300 not checked;" in capsys.readouterr().err


def test_the_stall_message_shows_even_when_silent(instant_pacer, capsys):
    names = [f"n{i}.example.com" for i in range(300)]
    make_yielding_resolver(all_timeouts(names), silent=True, **STALL_SETTINGS).resolve_all(names)
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 1 and lines[0].startswith("stalled (resolving ")


class SafetyNet(Exception):
    pass


@pytest.fixture
def signal_safety_net():
    # if Huginn failed to catch a signal, this handler turns it into a test failure instead of killing pytest
    def catch(signum, frame):
        raise SafetyNet(f"signal {signum} was not caught by the resolver")
    previous = {sig: signal.signal(sig, catch) for sig in (signal.SIGINT, signal.SIGTERM)}
    yield catch
    for sig, handler in previous.items():
        signal.signal(sig, handler)


class SignallingResolver(YieldingResolver):
    """Sends a signal to this very process on the nth query, like pressing Ctrl-C or running kill mid-run."""

    def __init__(self, *args, send=signal.SIGINT, at=30, **kwargs):
        super().__init__(*args, **kwargs)
        self.send = send
        self.at = at

    async def query(self, name, rtype, attempt=0, server=None):
        if len(self.asked) == self.at:
            os.kill(os.getpid(), self.send)
        return await super().query(name, rtype, attempt, server)


def make_signalling_resolver(plan, send, at=30, **settings):
    resolver = make_resolver(plan, **settings)
    resolver.engine = SignallingResolver(plan, send=send, at=at)
    return resolver


@pytest.mark.parametrize("send", [signal.SIGINT, signal.SIGTERM])
def test_ctrl_c_or_kill_stops_the_run_and_keeps_what_was_found(signal_safety_net, capsys, send):
    names = [f"n{i}.example.com" for i in range(200)]
    resolver = make_signalling_resolver(all_hit(names), send, wildcard_detection=False, resolver_rtypes=["A"])
    result = resolver.resolve_all(names)
    assert (result.complete, result.stop_reason) == (False, StopReason.INTERRUPTED)
    assert 30 <= len(result.resolved) < 200
    assert result.unchecked == len(names) - len(result.resolved)
    err = capsys.readouterr().err
    assert "interrupted: stopping and saving what was found so far" in err
    assert "stopped (interrupted) after" in err


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_the_previous_signal_handlers_are_put_back(signal_safety_net, sig):
    make_resolver(all_hit(["a.example.com"])).resolve_all(["a.example.com"])
    assert signal.getsignal(sig) is signal_safety_net


def test_the_first_stop_reason_counts():
    # e.g. Ctrl-C while the target is stalling: the run was interrupted, whatever comes after
    from Huginn.HuginnResolver import RunStop
    stop = RunStop()
    stop.request(StopReason.INTERRUPTED)
    stop.request(StopReason.STALLED)
    assert stop.reason == StopReason.INTERRUPTED
    assert stop.event.is_set()


def test_no_stop_requested_means_no_reason():
    from Huginn.HuginnResolver import RunStop
    stop = RunStop()
    assert stop.reason is None and not stop.event.is_set()


class CancellingEngine:
    pool = None

    async def query(self, name, rtype, attempt=0, server=None):
        raise asyncio.CancelledError()


def test_a_cancelled_lookup_is_not_counted_by_the_pacer():
    # when a run stops, lookups in flight are cancelled; that says nothing about the target
    resolver = make_resolver({})
    resolver.engine = CancellingEngine()
    pacer = RecordingPacer(10, 1, report=lambda message: None)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(resolver._lookup("a.example.com", [A], pacer))
    assert pacer.outcomes == []


def test_a_bug_in_a_lookup_is_not_counted_by_the_pacer(recording_pacer):
    resolver = make_resolver({"a.example.com": {"A": "bug"}}, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.resolve_all(["a.example.com"])
    assert recording_pacer[0].outcomes == []


# --- merging a wildcard seen at several levels ---

from Huginn.HuginnResolver import merge_wildcards, nearest_probed_ancestor, collapse_wildcards


def wc(name, *last_octets, rejected=0):
    return WildcardParent(name=name, ips={f"192.0.2.{last}" for last in last_octets}, rejected=rejected)


def wildcards_of(*entries):
    return {entry.name: entry for entry in entries}


def test_nearest_probed_ancestor_skips_names_that_were_not_probed():
    probed = {"wild.example.com", "example.com"}
    assert nearest_probed_ancestor("x.y.wild.example.com", probed) == "wild.example.com"
    assert nearest_probed_ancestor("wild.example.com", probed) == "example.com"
    assert nearest_probed_ancestor("example.com", probed) is None


def test_a_wildcard_seen_two_and_three_levels_down_merges_into_the_top():
    wildcards = wildcards_of(wc("wild.example.com", 1), wc("account.wild.example.com", 1), wc("x.account.wild.example.com", 1))
    probed = set(wildcards) | {"example.com"}
    assert merge_wildcards(wildcards, probed) == dict.fromkeys(wildcards, "wild.example.com")


def test_parents_that_were_not_probed_in_between_are_skipped():
    wildcards = wildcards_of(wc("wild.example.com", 1), wc("x.y.wild.example.com", 1))
    assert merge_wildcards(wildcards, set(wildcards))["x.y.wild.example.com"] == "wild.example.com"


def test_a_nested_wildcard_with_other_ips_stays_its_own_entry():
    # *.dev.wild points somewhere else: its children are compared against its own IPs, not the top's
    wildcards = wildcards_of(wc("wild.example.com", 1), wc("dev.wild.example.com", 99), wc("a.dev.wild.example.com", 99))
    assert merge_wildcards(wildcards, set(wildcards)) == {
        "wild.example.com": "wild.example.com",
        "dev.wild.example.com": "dev.wild.example.com",
        "a.dev.wild.example.com": "dev.wild.example.com",
    }


def test_a_deeper_wildcard_is_compared_against_the_top_entry_ips():
    # a.wild's probes only saw .1 and x.a.wild's only .2; both belong to the top, which saw both
    wildcards = wildcards_of(wc("wild.example.com", 1, 2), wc("a.wild.example.com", 1), wc("x.a.wild.example.com", 2))
    assert merge_wildcards(wildcards, set(wildcards))["x.a.wild.example.com"] == "wild.example.com"


def test_merging_needs_the_deeper_ips_to_be_a_subset():
    # the deeper probes saw part of a rotating wildcard: merge; they saw an IP the top never gave: don't
    part = wildcards_of(wc("wild.example.com", 1, 2), wc("a.wild.example.com", 1))
    more = wildcards_of(wc("wild.example.com", 1), wc("a.wild.example.com", 1, 2))
    assert merge_wildcards(part, set(part))["a.wild.example.com"] == "wild.example.com"
    assert merge_wildcards(more, set(more))["a.wild.example.com"] == "a.wild.example.com"


def test_no_merge_across_a_probed_name_that_is_not_a_wildcard():
    # y.wild was probed and gave nothing: it exists, so it blocks *.wild, and the wildcard below it is its own
    wildcards = wildcards_of(wc("wild.example.com", 1), wc("z.y.wild.example.com", 1))
    probed = set(wildcards) | {"y.wild.example.com"}
    assert merge_wildcards(wildcards, probed)["z.y.wild.example.com"] == "z.y.wild.example.com"


def test_finalize_rejects_against_the_entry_a_parent_was_merged_into():
    # account.wild's own probes only saw .1; the top entry saw .1 and .2, and that is what counts
    top = wc("wild.example.com", 1, 2)
    own = wc("account.wild.example.com", 1)
    results = empty_results({top.name: top, own.name: own})
    item = pending([ip_record(A, "192.0.2.2", owner="x.account.wild.example.com")], answered=True, name="x.account.wild.example.com")
    wildcard_for = {"wild.example.com": top, "account.wild.example.com": top}
    HuginnResolver(HuginnConfig(scope=TEST_SCOPE))._finalize(item, results, wildcard_for)
    assert results.resolved == []
    # counted on the name's own parent; collapse_wildcards adds it to the top at the end of the run
    assert (own.rejected, top.rejected) == (1, 0)


# AAAA timing out and then giving NXDOMAIN on the retry takes the worker's other way to _finalize
@pytest.mark.parametrize("aaaa", ["noanswer", ["timeout", "nxdomain"]])
def test_a_run_lists_one_wildcard_seen_at_three_levels_once(capsys, aaaa):
    # none of these names exist, so *.wild answers for all of them, and probing account.wild and b.account.wild finds it too
    names = ["guess.wild.example.com", "x.account.wild.example.com", "y.account.wild.example.com", "z.b.account.wild.example.com"]
    resolver = make_resolver({}, wildcards={"wild.example.com": {"A": "hit", "AAAA": aaaa}})
    result = resolver.resolve_all(names)
    assert result.wildcards == {"wild.example.com": wc("wild.example.com", 1, rejected=4)}
    assert result.resolved == []
    lines = err_lines(capsys)
    assert [line for line in lines if line.startswith("probing parents:")][-1].startswith("probing parents: 3/3 (100%), wildcards: 1, ")
    assert lines[-1].endswith("; 1 wildcards (4 names rejected)")


def test_a_run_keeps_a_nested_wildcard_with_other_ips_apart():
    names = ["guess.wild.example.com", "x.dev.wild.example.com", "y.dev.wild.example.com"]
    wildcards = {"wild.example.com": {"A": "hit", "AAAA": "noanswer"}, "dev.wild.example.com": {"A": "other_hit", "AAAA": "noanswer"}}
    result = make_resolver({}, wildcards=wildcards).resolve_all(names)
    assert result.wildcards == wildcards_of(wc("wild.example.com", 1, rejected=1), wc("dev.wild.example.com", 99, rejected=2))
    assert result.resolved == []


def test_a_run_does_not_merge_across_a_name_that_exists():
    # real.y.wild makes y.wild exist (an empty non-terminal), so *.wild stops there; *.z.y.wild is a wildcard of its own
    plan = {"real.y.wild.example.com": {"A": "other_hit", "AAAA": "noanswer"}}
    wildcards = {"wild.example.com": {"A": "hit", "AAAA": "noanswer"}, "z.y.wild.example.com": {"A": "hit", "AAAA": "noanswer"}}
    names = ["guess.wild.example.com", "a.z.y.wild.example.com", "real.y.wild.example.com"]
    result = make_resolver(plan, wildcards=wildcards).resolve_all(names)
    assert set(result.wildcards) == {"wild.example.com", "z.y.wild.example.com"}
    assert [d.name for d in result.resolved] == ["real.y.wild.example.com"]


class StopsWhileProbing(FakeEngine):
    """The probes under slow.example.com press Ctrl-C once every other parent has had time to be probed."""

    async def query(self, name, rtype, attempt=0, server=None):
        if name.endswith(".slow.example.com"):
            await asyncio.sleep(0.05)
            os.kill(os.getpid(), signal.SIGINT)
            await asyncio.sleep(10)     # cancelled when the run stops
        return await super().query(name, rtype, attempt, server)


def test_a_run_stopped_while_probing_still_merges(signal_safety_net):
    names = ["guess.wild.example.com", "x.account.wild.example.com", "a.slow.example.com"]
    resolver = make_resolver({})
    resolver.engine = StopsWhileProbing({}, wildcards={"wild.example.com": {"A": "hit", "AAAA": "noanswer"}})
    result = resolver.resolve_all(names)
    assert result.stop_reason == StopReason.INTERRUPTED
    assert result.wildcards == {"wild.example.com": wc("wild.example.com", 1)}


# --- probe failures: failed rounds, the back of the queue, unknown parents ---

class FlakyParents(FakeEngine):
    """Probes directly under a parent in failing time out: the first n probe queries, or all of them (None).
    Names passed to the run (names) are never treated as probes."""

    def __init__(self, *args, names=(), failing=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.names = set(names)
        self.failing = failing or {}
        self.probe_queries = {}

    async def query(self, name, rtype, attempt=0, server=None):
        parent = name.partition(".")[2]
        if name not in self.names and parent in self.failing:
            count = self.probe_queries.get(parent, 0)
            self.probe_queries[parent] = count + 1
            limit = self.failing[parent]
            if limit is None or count < limit:
                rtype_text = dns.rdatatype.to_text(rtype) if isinstance(rtype, dns.rdatatype.RdataType) else rtype
                self.asked.append((name, rtype))
                self.attempt_hints.append((name, rtype_text, attempt))
                self.asked_at.append((name, rtype_text, time.monotonic()))
                return to_engine_result(dns.exception.Timeout())
        return await super().query(name, rtype, attempt, server)


def run_flaky(names, failing, plan=None, wildcards=None, **settings):
    resolver = make_resolver(plan or {}, **settings)
    resolver.engine = FlakyParents(plan or {}, names=names, failing=failing, wildcards=wildcards)
    return resolver.resolve_all(names), resolver.engine


WILD = {"wild.example.com": {"A": "hit", "AAAA": "noanswer"}}


def test_a_parent_whose_first_round_fails_is_probed_again():
    # the first round: every probe times out (one A query each); the second round finds the wildcard
    names = ["guess.wild.example.com"]
    result, fake = run_flaky(names, failing={"wild.example.com": PROBES}, wildcards=WILD)
    assert set(result.wildcards) == {"wild.example.com"}
    assert result.unknown_parents == set()
    assert result.wildcards["wild.example.com"].rejected == 1


def test_a_parent_that_keeps_failing_is_unknown_after_the_limit():
    names = ["guess.wild.example.com"]
    result, fake = run_flaky(names, failing={"wild.example.com": None}, wildcards=WILD, resolver_max_attempts=2)
    assert result.unknown_parents == {"wild.example.com"}
    assert result.wildcards == {}
    assert fake.probe_queries["wild.example.com"] == 2 * 2 * PROBES     # two rounds while probing, two more in the re-probe


def test_a_failed_parent_goes_to_the_back_of_the_queue():
    # one worker: after p0's failed round, every other parent is probed before p0 again
    names = [f"a.p{i}.example.com" for i in range(5)]
    result, fake = run_flaky(names, failing={"p0.example.com": PROBES}, resolver_workers=1, resolver_rtypes=["A"])
    probe_parents = [asked.partition(".")[2] for asked, _ in fake.asked if asked not in names]
    p0_rounds = [i for i, parent in enumerate(probe_parents) if parent == "p0.example.com"]
    second_round_starts = p0_rounds[PROBES]
    others = {parent for parent in probe_parents[:second_round_starts] if parent != "p0.example.com"}
    assert others == {f"p{i}.example.com" for i in range(1, 5)}
    assert result.unknown_parents == set()


def test_a_bug_while_probing_makes_the_parent_unknown_without_a_retry(capsys):
    names = ["a.p1.example.com"]
    resolver = make_resolver(all_hit(names), wildcards={"p1.example.com": {"A": "bug"}})
    result = resolver.resolve_all(names)
    assert result.unknown_parents == {"p1.example.com"}
    assert len(probes_asked(resolver.engine, names)) == 2     # one round while probing, one in the re-probe
    assert "probe worker failed on p1.example.com" in capsys.readouterr().err


def test_merging_walks_past_an_unknown_parent():
    # account.wild's probes always fail: unknown is not "exists", so b.account.wild still merges into wild
    names = ["guess.wild.example.com", "y.account.wild.example.com", "a.b.account.wild.example.com"]
    result, _ = run_flaky(names, failing={"account.wild.example.com": None}, wildcards=WILD)
    assert result.unknown_parents == {"account.wild.example.com"}
    assert set(result.wildcards) == {"wild.example.com"}


def test_the_status_line_shows_unknown_parents_only_when_there_are_some(capsys):
    names = ["a.p1.example.com", "a.p2.example.com"]
    run_flaky(names, failing={"p1.example.com": None})
    probing = [line for line in err_lines(capsys) if line.startswith("probing parents:")]
    assert probing[-1].startswith("probing parents: 2/2 (100%), wildcards: 0, unknown parents: 1, ")
    run_flaky(names, failing={})
    probing = [line for line in err_lines(capsys) if line.startswith("probing parents:")]
    assert "unknown parents" not in probing[-1]


# --- probe failures: holding names back and the re-probe ---

MAX = 3                                 # resolver_max_attempts default
UNKNOWN_WHILE_PROBING = MAX * PROBES    # probe queries that time out: every round of the probe phase


def test_a_parent_that_answers_at_the_re_probe_as_a_wildcard_gets_its_held_names_rejected(capsys):
    names = ["guess.wild.example.com"]
    result, _ = run_flaky(names, failing={"wild.example.com": UNKNOWN_WHILE_PROBING}, wildcards=WILD)
    assert result.wildcards == {"wild.example.com": wc("wild.example.com", 1, rejected=1)}
    assert (result.resolved, result.unverified, result.unknown_parents) == ([], [], set())
    lines = err_lines(capsys)
    assert [line for line in lines if line.startswith("re-probing parents:")][-1].startswith("re-probing parents: 1/1 (100%), wildcards: 1, ")
    assert "re-probing): " in lines[-1]


def test_a_parent_that_answers_at_the_re_probe_without_a_wildcard_gets_its_held_names_kept():
    names = ["a.p1.example.com"]
    result, _ = run_flaky(names, failing={"p1.example.com": UNKNOWN_WHILE_PROBING}, plan=all_hit(names))
    assert [d.name for d in result.resolved] == ["a.p1.example.com"]
    assert (result.unverified, result.unknown_parents, result.wildcards) == ([], set(), {})


def test_a_parent_still_unknown_after_the_re_probe_puts_its_names_in_unverified():
    names = ["a.p1.example.com", "gone.p1.example.com", "noip.p1.example.com"]
    plan = all_hit(["a.p1.example.com"]) | {"gone.p1.example.com": {"A": "nxdomain"}, "noip.p1.example.com": {"A": "noanswer", "AAAA": "noanswer"}}
    result, _ = run_flaky(names, failing={"p1.example.com": None}, plan=plan)
    assert result.unknown_parents == {"p1.example.com"}
    assert [d.name for d in result.unverified] == ["a.p1.example.com"]
    # only names with an IP can be wildcard answers: without one, or gone, they end up where they always do
    assert [d.name for d in result.exist_without_ip] == ["noip.p1.example.com"]
    assert result.resolved == []


def test_known_names_under_an_unknown_parent_are_placed_as_usual():
    plan = all_hit(["a.p1.example.com"])
    resolver = make_resolver(plan)
    resolver.engine = FlakyParents(plan, names=list(plan), failing={"p1.example.com": None})
    result = resolver.resolve_all([], input_names=["a.p1.example.com"])
    assert [d.name for d in result.resolved] == ["a.p1.example.com"]
    assert result.unverified == []


def test_a_wildcard_found_at_the_re_probe_takes_in_the_entries_below_it():
    # wild is unknown while probing, so account.wild (seeing *.wild) is its own entry and rejects 2 names;
    # the re-probe finds wild, account.wild merges into it, and its count goes along
    names = ["guess.wild.example.com", "x.account.wild.example.com", "y.account.wild.example.com"]
    result, _ = run_flaky(names, failing={"wild.example.com": UNKNOWN_WHILE_PROBING}, wildcards=WILD)
    assert result.wildcards == {"wild.example.com": wc("wild.example.com", 1, rejected=3)}


def test_counts_follow_a_merge_that_comes_apart_after_the_re_probe():
    # u.wild exists (real.u.wild is in the plan) but is unknown while probing, so d.u.wild (its own *.d.u.wild,
    # same IP as *.wild) is merged into wild past it. The re-probe finds u.wild without a wildcard: it blocks *.wild,
    # so d.u.wild becomes its own entry, and the name rejected under it is counted there, not on wild
    plan = {"real.u.wild.example.com": {"A": "other_hit", "AAAA": "noanswer"}}
    wildcards = {"wild.example.com": {"A": "hit", "AAAA": "noanswer"}, "d.u.wild.example.com": {"A": "hit", "AAAA": "noanswer"}}
    names = ["guess.wild.example.com", "x.d.u.wild.example.com", "real.u.wild.example.com"]
    result, _ = run_flaky(names, failing={"u.wild.example.com": UNKNOWN_WHILE_PROBING}, plan=plan, wildcards=wildcards)
    assert result.wildcards == wildcards_of(wc("wild.example.com", 1, rejected=1), wc("d.u.wild.example.com", 1, rejected=1))
    assert [d.name for d in result.resolved] == ["real.u.wild.example.com"]     # held, then kept: u.wild has no wildcard


def test_collapse_adds_the_counts_into_the_top_entry_once():
    wildcards = wildcards_of(wc("wild.example.com", 1, rejected=2), wc("a.wild.example.com", 1, rejected=3), wc("b.a.wild.example.com", 1, rejected=4))
    top = merge_wildcards(wildcards, set(wildcards))
    assert collapse_wildcards(wildcards, top) == {"wild.example.com": wc("wild.example.com", 1, rejected=9)}


class StopsOnName(FlakyParents):
    """Presses Ctrl-C when stop_name is asked (a name), or on the nth probe query under stop_parent."""

    def __init__(self, *args, stop_name=None, stop_parent=None, stop_at=0, **kwargs):
        super().__init__(*args, **kwargs)
        self.stop_name, self.stop_parent, self.stop_at = stop_name, stop_parent, stop_at

    async def query(self, name, rtype, attempt=0, server=None):
        parent = name.partition(".")[2]
        if name == self.stop_name or (name not in self.names and parent == self.stop_parent
                                      and self.probe_queries.get(parent, 0) == self.stop_at):
            os.kill(os.getpid(), signal.SIGINT)
            await asyncio.sleep(10)     # cancelled when the run stops
        return await super().query(name, rtype, attempt, server)


def test_a_run_stopped_before_the_re_probe_puts_the_held_names_in_unverified(signal_safety_net, capsys):
    # one worker, so a.p1 is finished (and held) before stop.example.com is asked
    names = ["a.p1.example.com", "stop.example.com"]
    plan = all_hit(names)
    resolver = make_resolver(plan, resolver_workers=1)
    resolver.engine = StopsOnName(plan, names=names, failing={"p1.example.com": None}, stop_name="stop.example.com")
    result = resolver.resolve_all(names)
    assert result.stop_reason == StopReason.INTERRUPTED
    assert [d.name for d in result.unverified] == ["a.p1.example.com"]
    assert result.unknown_parents == {"p1.example.com"}
    assert not any(line.startswith("re-probing parents:") for line in err_lines(capsys))


def test_a_run_stopped_during_the_re_probe_keeps_unfinished_parents_unknown(signal_safety_net, capsys):
    # p1's probes fail throughout probing; the first re-probe query presses Ctrl-C
    names = ["a.p1.example.com"]
    plan = all_hit(names)
    resolver = make_resolver(plan)
    resolver.engine = StopsOnName(plan, names=names, failing={"p1.example.com": None},
                                    stop_parent="p1.example.com", stop_at=UNKNOWN_WHILE_PROBING)
    result = resolver.resolve_all(names)
    assert result.stop_reason == StopReason.INTERRUPTED
    assert result.unknown_parents == {"p1.example.com"}
    assert [d.name for d in result.unverified] == ["a.p1.example.com"]
    assert "re-probing): " in err_lines(capsys)[-1]


def test_there_is_no_re_probe_without_unknown_parents(capsys):
    names = ["a.p1.example.com"]
    run_flaky(names, failing={}, plan=all_hit(names))
    lines = err_lines(capsys)
    assert not any(line.startswith("re-probing parents:") for line in lines)
    assert "re-probing" not in lines[-1]


# --- probe failures: the summary line ---

def test_the_summary_reports_unknown_parents_and_unverified_names(capsys):
    names = ["a.p1.example.com", "b.p1.example.com", "a.p2.example.com"]
    run_flaky(names, failing={"p1.example.com": None, "p2.example.com": None}, plan=all_hit(names))
    assert err_lines(capsys)[-1].endswith("; 0 wildcards (0 names rejected); 2 parents unknown (3 names unverified)")


def test_the_summary_leaves_unknown_parents_out_when_there_are_none(capsys):
    names = ["a.p1.example.com"]
    run_flaky(names, failing={}, plan=all_hit(names))
    summary = err_lines(capsys)[-1]
    assert summary.endswith("; 0 wildcards (0 names rejected)")
    assert "unknown" not in summary


def test_a_stopped_summary_reports_unknown_parents_too(signal_safety_net, capsys):
    names = ["a.p1.example.com", "stop.example.com"]
    plan = all_hit(names)
    resolver = make_resolver(plan, resolver_workers=1)
    resolver.engine = StopsOnName(plan, names=names, failing={"p1.example.com": None}, stop_name="stop.example.com")
    resolver.resolve_all(names)
    summary = err_lines(capsys)[-1]
    assert summary.startswith("stopped (interrupted) after ")
    assert summary.endswith("; 1 parents unknown (1 names unverified)")


# --- dangling CNAMEs: names ---

from Huginn.HuginnResults import DanglingDomain
CNAME_TYPE = dns.rdatatype.RdataType.CNAME


def test_lookup_keeps_the_cname_of_a_dangling_name():
    result, asked = lookup({"A": "dangling"})
    assert result.dangling_target == GONE
    assert result.nxdomain is False             # the name exists: only its target doesn't
    assert result.records == [DNSRecord(owner="x.example.com", rtype=CNAME_TYPE, value=GONE)]
    assert asked == ["A"]                       # AAAA would get the same NXDOMAIN


def test_lookup_follows_a_chain_to_the_target_that_does_not_exist():
    result, _ = lookup({"A": "dangling_chain"})
    assert result.dangling_target == GONE
    assert [(r.owner, r.value) for r in result.records] == [("x.example.com", "mid.example.com"), ("mid.example.com", GONE)]


def test_a_plain_nxdomain_still_means_the_name_does_not_exist():
    result, _ = lookup({"A": "nxdomain"})
    assert (result.nxdomain, result.dangling_target, result.records) == (True, None, [])


def cname(owner, value):
    return DNSRecord(owner=owner, rtype=CNAME_TYPE, value=value)


@pytest.mark.parametrize("records, end", [
    ([cname("a.example.com", "b.example.com"), cname("b.example.com", "c.test")], "c.test"),
    ([cname("b.example.com", "c.test"), cname("a.example.com", "b.example.com")], "c.test"),    # order doesn't matter
    ([cname("other.example.com", "c.test")], None),                                             # no CNAME for the name itself
    ([], None),
    ([cname("a.example.com", "b.example.com"), cname("b.example.com", "a.example.com")], "b.example.com"),  # a loop ends
])
def test_chain_end_follows_owner_to_value(records, end):
    assert HuginnResolver._chain_end("a.example.com", records) == end


@pytest.mark.parametrize("group", ["generated", "input_names", "inferred_names"])
def test_a_dangling_name_of_any_source_is_reported(group):
    plan = {"shop.example.com": {"A": "dangling"}}
    resolver = make_resolver(plan)
    if group == "generated":
        result = resolver.resolve_all(["shop.example.com"])
    else:
        result = resolver.resolve_all([], **{group: ["shop.example.com"]})
    source = {"generated": NameSource.GENERATED, "input_names": NameSource.INPUT, "inferred_names": NameSource.INFERRED}[group]
    assert result.dangling == [DanglingDomain(name="shop.example.com", source=source,
                                              records=[cname("shop.example.com", GONE)], target=GONE)]
    assert everywhere(result) == []


def test_proteus_never_asks_about_the_target():
    # the recursive resolver followed the chain already; the target may be outside the scope, or not
    plan = {"a.example.com": {"A": "dangling"}, "b.example.com": {"A": "dangling_in_scope"}}
    result, fake = resolve(plan)
    assert {d.target for d in result.dangling} == {GONE, "gone.example.com"}
    assert not any(name in (GONE, "gone.example.com") for name, _ in fake.asked)


def test_a_name_that_dangles_after_a_timeout_is_still_found():
    plan = {"slow.example.com": {"A": ["timeout", "dangling"]}}
    result, _ = resolve(plan, wildcard_detection=False)
    assert [d.name for d in result.dangling] == ["slow.example.com"]
    assert result.failed == []


def test_a_dangling_name_counts_as_done_for_the_status_line(capsys):
    plan = {"a.example.com": {"A": "dangling"}, "b.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolve(plan, wildcard_detection=False)
    assert [line for line in err_lines(capsys) if line.startswith("resolving names:")][-1].startswith("resolving names: 2/2 (100%)")


# --- dangling CNAMEs: wildcards ---

from Huginn.HuginnResolver import same_wildcard, is_wildcard_answer

DWILD = {"dwild.example.com": {"A": "dangling"}}     # *.dwild CNAME gone.provider.test, which doesn't exist


def dw(name, *targets, ips=(), rejected=0):
    return WildcardParent(name=name, ips=set(ips), rejected=rejected, dangling_targets=set(targets))


def test_a_probe_that_dangles_is_a_wildcard_answer_not_proof_of_none(monkeypatch):
    # before step 9 this NXDOMAIN counted as "no wildcard here"
    plan = {f"p{i}.example.com": {"A": "dangling"} for i in range(PROBES)}
    assert probe("example.com", plan, monkeypatch) == ProbeRound(ips=set(), answered=True, dangling_targets={GONE})


def test_a_dangling_wildcard_rejects_generated_names_and_reports_known_ones():
    plan = {}
    resolver = make_resolver(plan, wildcards=DWILD)
    result = resolver.resolve_all(["guess.dwild.example.com", "x.dwild.example.com"], input_names=["app.dwild.example.com"])
    assert result.wildcards == {"dwild.example.com": dw("dwild.example.com", GONE, rejected=2)}
    assert result.dangling == [DanglingDomain(name="app.dwild.example.com", source=NameSource.INPUT,
                                              records=[cname("app.dwild.example.com", GONE)], target=GONE)]


def test_a_generated_name_dangling_somewhere_else_is_kept():
    # under *.dwild, but its own CNAME points elsewhere: a real record, not the wildcard's answer
    plan = {"own.dwild.example.com": {"A": "dangling_in_scope"}}
    result = make_resolver(plan, wildcards=DWILD).resolve_all(["guess.dwild.example.com", "own.dwild.example.com"])
    assert [(d.name, d.target) for d in result.dangling] == [("own.dwild.example.com", "gone.example.com")]
    assert result.wildcards["dwild.example.com"].rejected == 1


@pytest.mark.parametrize("ips, target, wildcard, expected", [
    ({"192.0.2.1"}, None, wc("w.example.com", 1), True),
    (set(), GONE, dw("w.example.com", GONE), True),
    (set(), "elsewhere.test", dw("w.example.com", GONE), False),
    (set(), GONE, wc("w.example.com", 1), False),               # dangling name under an IP wildcard
    ({"192.0.2.1"}, None, dw("w.example.com", GONE), False),    # name with an IP under a dangling wildcard
    (set(), None, wc("w.example.com", 1), False),               # no IP and not dangling: never a wildcard answer
])
def test_is_wildcard_answer(ips, target, wildcard, expected):
    assert is_wildcard_answer(ips, target, wildcard) is expected


@pytest.mark.parametrize("deeper, upper, expected", [
    (dw("a.w.example.com", GONE), dw("w.example.com", GONE), True),
    (dw("a.w.example.com", GONE), wc("w.example.com", 1), False),       # dangling under an IP wildcard
    (wc("a.w.example.com", 1), dw("w.example.com", GONE), False),       # IP under a dangling wildcard
    (dw("a.w.example.com", "other.test"), dw("w.example.com", GONE), False),
    (wc("a.w.example.com", 1), wc("w.example.com", 1, 2), True),
])
def test_same_wildcard_needs_both_kinds_of_answer_to_fit(deeper, upper, expected):
    assert same_wildcard(deeper, upper) is expected


def test_a_dangling_wildcard_seen_at_two_levels_is_one_entry():
    names = ["guess.dwild.example.com", "x.account.dwild.example.com", "y.account.dwild.example.com"]
    result = make_resolver({}, wildcards=DWILD).resolve_all(names)
    assert result.wildcards == {"dwild.example.com": dw("dwild.example.com", GONE, rejected=3)}
    assert result.dangling == []


def test_an_ip_wildcard_and_a_dangling_wildcard_below_it_stay_apart():
    # *.wild gives an IP; dev.wild has its own *.dev.wild CNAME into nothing
    wildcards = {"wild.example.com": {"A": "hit", "AAAA": "noanswer"}, "dev.wild.example.com": {"A": "dangling"}}
    names = ["guess.wild.example.com", "x.dev.wild.example.com"]
    result = make_resolver({}, wildcards=wildcards).resolve_all(names)
    assert result.wildcards == wildcards_of(wc("wild.example.com", 1, rejected=1), dw("dev.wild.example.com", GONE, rejected=1))


def test_a_dangling_generated_name_under_an_unknown_parent_is_unverified():
    names = ["guess.dwild.example.com"]
    result, _ = run_flaky(names, failing={"dwild.example.com": None}, wildcards=DWILD)
    assert result.unknown_parents == {"dwild.example.com"}
    assert [(d.name, d.records) for d in result.unverified] == [("guess.dwild.example.com", [cname("guess.dwild.example.com", GONE)])]
    assert result.dangling == []


def test_a_dangling_wildcard_found_at_the_re_probe_rejects_the_held_names():
    names = ["guess.dwild.example.com"]
    result, _ = run_flaky(names, failing={"dwild.example.com": UNKNOWN_WHILE_PROBING}, wildcards=DWILD)
    assert result.wildcards == {"dwild.example.com": dw("dwild.example.com", GONE, rejected=1)}
    assert (result.dangling, result.unverified) == ([], [])


# --- dangling CNAMEs: console ---

def test_dangling_names_and_wildcards_are_counted_on_the_console(capsys):
    plan = {"legacy.example.com": {"A": "dangling"}, "a.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolver = make_resolver(plan, wildcards=DWILD)
    resolver.resolve_all(["guess.dwild.example.com"], input_names=list(plan))
    lines = err_lines(capsys)
    resolving = [line for line in lines if line.startswith("resolving names:")][-1]
    assert ", dangling: 1, failed: 0, " in resolving
    assert lines[-1].endswith("1 of 3 names resolved, 0 without IP, 1 dangling, 0 failed; 1 wildcards (1 names rejected); 1 dangling wildcards")


def test_the_summary_leaves_dangling_wildcards_out_when_there_are_none(capsys):
    resolve_zone()
    assert "dangling wildcards" not in err_lines(capsys)[-1]


def test_a_stopped_summary_counts_dangling_names(signal_safety_net, capsys):
    names = ["legacy.example.com", "stop.example.com"]
    plan = {"legacy.example.com": {"A": "dangling"}, "stop.example.com": {"A": "hit"}}
    resolver = make_resolver(plan, resolver_workers=1, wildcard_detection=False)
    resolver.engine = StopsOnName(plan, names=names, stop_name="stop.example.com")
    resolver.resolve_all(names)
    assert "; 0 resolved, 0 without IP, 1 dangling, 0 failed; " in err_lines(capsys)[-1]


# --- the engine: attempts, the cool-down before a retry, lookups in flight ---

def test_a_retry_tells_the_engine_it_is_a_retry():
    # attempt 0 goes to the first server, a retry (attempt 1, 2) to the next one
    plan = {"slow.example.com": {"A": ["timeout", "timeout", "hit"], "AAAA": "noanswer"}}
    _, fake = resolve(plan, wildcard_detection=False)
    assert [attempt for name, rtype, attempt in fake.attempt_hints if rtype == "A"] == [0, 1, 2]


def test_a_failed_probe_round_tells_the_engine_too():
    names = ["guess.wild.example.com"]
    _, fake = run_flaky(names, failing={"wild.example.com": PROBES}, wildcards=WILD)
    probe_attempts = [attempt for name, rtype, attempt in fake.attempt_hints if name not in names]
    assert probe_attempts[:PROBES] == [0] * PROBES and set(probe_attempts[PROBES:]) == {1}


def asked_times(fake, name, rtype="A"):
    return [moment for asked, asked_type, moment in fake.asked_at if asked == name and asked_type == rtype]


def test_a_failed_name_cools_down_before_each_retry():
    # cool-down 0.1 s: the second try at least 0.1 s after the first, the third at least 0.2 s after the second
    plan = {"slow.example.com": {"A": ["timeout", "timeout", "hit"], "AAAA": "noanswer"}}
    resolver = make_resolver(plan, wildcard_detection=False)
    resolver.retry_cooldown = 0.1
    resolver.resolve_all(list(plan))
    first, second, third = asked_times(resolver.engine, "slow.example.com")
    assert second - first >= 0.1
    assert third - second >= 0.2


def test_a_failed_probe_parent_cools_down_too():
    names = ["guess.wild.example.com"]
    resolver = make_resolver({}, wildcards=WILD)
    resolver.engine = FlakyParents({}, names=names, failing={"wild.example.com": PROBES}, wildcards=WILD)
    resolver.retry_cooldown = 0.1
    resolver.resolve_all(names)
    probe_times = [moment for asked, rtype, moment in resolver.engine.asked_at if asked not in names]
    assert probe_times[PROBES] - probe_times[PROBES - 1] >= 0.1     # the second round waited


def test_a_name_that_answered_is_not_held_back():
    # only a failed attempt sets a cool-down: answered and NXDOMAIN names never wait
    plan = all_hit([f"n{i}.example.com" for i in range(30)])
    resolver = make_resolver(plan, wildcard_detection=False)
    resolver.retry_cooldown = 10     # would show as a 10-second test if anything waited
    start = time.monotonic()
    resolver.resolve_all(list(plan))
    assert time.monotonic() - start < 2


def test_cooldown_doubles_with_each_failure():
    resolver = make_resolver({})
    resolver.retry_cooldown = 2.0
    resolver.clock = lambda: 100.0
    assert [resolver._cooldown_until(failures) for failures in (1, 2, 3)] == [102.0, 104.0, 108.0]


def test_without_resolver_workers_the_number_in_flight_follows_the_rate():
    # rate 1000/s x timeout 0.1 s = 100 lookups in flight; the fake answers slowly, so they pile up to that number
    names = [f"n{i}.example.com" for i in range(200)]
    resolver = make_resolver(all_hit(names), delay=0.1, resolver_rate=1000, resolver_timeout=0.1, resolver_workers=None, wildcard_detection=False)
    resolver.resolve_all(names)
    assert resolver.engine.max_in_flight == 100


# --- the real engine, end to end, against the stub on 127.0.0.1 ---

def test_a_whole_run_on_the_real_engine():
    from Huginn.HuginnBench import StubServer, point_at_stub, DANGLING_TARGET
    names = ["hit-1.bench.example.com", "hit-2.bench.example.com", "nope.bench.example.com", "dangle-1.bench.example.com",
             "big-1.bench.example.com", "fail-1.bench.example.com", "forge-1.bench.example.com"]
    with StubServer() as stub:
        resolver = HuginnResolver(HuginnConfig(scope=["example.com"], silent=True, resolver_rate=FAST, resolver_workers=WORKERS, resolver_timeout=0.5))
        resolver.retry_cooldown = 0
        point_at_stub(resolver, stub.port)
        result = resolver.resolve_all(names)
    assert {d.name for d in result.resolved} == {"hit-1.bench.example.com", "hit-2.bench.example.com", "big-1.bench.example.com"}
    assert [(d.name, d.target) for d in result.dangling] == [("dangle-1.bench.example.com", DANGLING_TARGET)]
    # SERVFAIL every time: given up on A after 3 sends, then AAAA gets its one last try
    assert {(f.name, dns.rdatatype.to_text(f.rtype), f.fails) for f in result.failed} == \
        {("fail-1.bench.example.com", "A", 3), ("fail-1.bench.example.com", "AAAA", 1)}
    assert result.wildcards == {} and result.unknown_parents == set()
    assert stub.counts["tcp"] == 2      # big-1: its A over TCP, and its AAAA too (both truncated over UDP)


# --- trusted resolvers: probes and re-checks go through them; known names that don't exist are gone ---

from Huginn.HuginnResolverPool import ResolverPool, TrustedResolvers, NO_ANSWER

TRUSTED = "192.0.2.53"


def make_trusted_resolver(plan, trusted_plan=None, **settings):
    # a resolver as during a run with a resolver list: the trusted resolvers set (one, TRUSTED), the fake answering for both
    resolver = make_resolver(plan, **settings)
    resolver.engine.trusted_plan = trusted_plan or {}
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    return resolver


def servers_for(fake, name):
    return [server for asked, rtype, server in fake.servers_asked if asked == name]


def test_without_a_pool_a_known_name_that_does_not_exist_is_gone():
    plan = {"old.example.com": {"A": "nxdomain"}, "new.example.com": {"A": "nxdomain"}, "parent.example.com": {"A": "nxdomain"}}
    result = make_resolver(plan).resolve_all(["new.example.com"], input_names=["old.example.com"], inferred_names=["parent.example.com"])
    # only the known name: a generated miss is just a miss, and an inferred name was never known
    assert result.gone == ["old.example.com"]


def test_with_trusted_resolvers_the_probes_go_through_them():
    resolver = make_trusted_resolver(all_hit(["a.p1.example.com"]))
    resolver.resolve_all(["a.p1.example.com"])
    probes = [server for name, rtype, server in resolver.engine.servers_asked if name != "a.p1.example.com"]
    assert probes and set(probes) == {TRUSTED}


def test_every_positive_is_asked_again_through_the_trusted_resolvers():
    plan = {"api.example.com": {"A": "hit", "AAAA": "noanswer"}, "noip.example.com": {"A": "noanswer", "AAAA": "noanswer"},
            "shop.example.com": {"A": "dangling"}, "gone.example.com": {"A": "nxdomain"}}
    resolver = make_trusted_resolver(plan, wildcard_detection=False)
    result = resolver.resolve_all(list(plan))
    fake = resolver.engine
    for name in ("api.example.com", "noip.example.com", "shop.example.com"):
        assert servers_for(fake, name)[0] is None and TRUSTED in servers_for(fake, name)
    assert servers_for(fake, "gone.example.com") == [None]      # a generated miss is not asked again
    assert [d.name for d in result.resolved] == ["api.example.com"]
    assert [d.name for d in result.exist_without_ip] == ["noip.example.com"]
    assert [d.name for d in result.dangling] == ["shop.example.com"]


def test_the_trusted_answer_decides_where_a_name_ends_up():
    # the pool says the IP is .1, the trusted resolvers say .99: the trusted records are the ones written
    plan = {"api.example.com": {"A": "hit", "AAAA": "noanswer"}}
    result = make_trusted_resolver(plan, {"api.example.com": {"A": "other_hit", "AAAA": "noanswer"}}, wildcard_detection=False).resolve_all(list(plan))
    assert [r.value for r in result.resolved[0].records] == ["192.0.2.99"]


def test_a_positive_the_trusted_resolvers_deny_is_dropped_like_any_miss():
    # the pool said it exists, the trusted resolvers say it doesn't: the pool resolver lied (checkpoint G, decision G2)
    plan = {"lie.example.com": {"A": "hit", "AAAA": "noanswer"}}
    result = make_trusted_resolver(plan, {"lie.example.com": {"A": "nxdomain"}}, wildcard_detection=False).resolve_all(list(plan))
    assert (result.resolved, result.exist_without_ip, result.unverified) == ([], [], [])


def test_a_positive_the_trusted_resolvers_never_answer_for_is_unverified():
    plan = {"api.example.com": {"A": "hit", "AAAA": "noanswer"}}
    result = make_trusted_resolver(plan, {"api.example.com": {"A": "timeout", "AAAA": "timeout"}}, wildcard_detection=False).resolve_all(list(plan))
    assert (result.resolved, [d.name for d in result.unverified]) == ([], ["api.example.com"])


def test_a_known_name_the_pool_calls_gone_is_gone_only_when_the_trusted_resolvers_agree():
    plan = {"old.example.com": {"A": "nxdomain"}, "alive.example.com": {"A": "nxdomain"}}
    trusted = {"alive.example.com": {"A": "hit", "AAAA": "noanswer"}}       # the pool resolver lied about this one
    result = make_trusted_resolver(plan, trusted, wildcard_detection=False).resolve_all([], input_names=list(plan))
    assert result.gone == ["old.example.com"]
    assert [(d.name, d.source) for d in result.resolved] == [("alive.example.com", NameSource.INPUT)]


def test_a_known_name_the_pool_could_not_answer_for_is_asked_through_the_trusted_resolvers():
    plan = {"known.example.com": {"A": "timeout", "AAAA": "timeout"}}
    trusted = {"known.example.com": {"A": "hit", "AAAA": "noanswer"}}
    result = make_trusted_resolver(plan, trusted, wildcard_detection=False).resolve_all([], input_names=list(plan))
    assert [d.name for d in result.resolved] == ["known.example.com"]
    assert result.failed == []


def test_a_known_name_nobody_can_answer_for_stays_failed_with_the_trusted_counts():
    plan = {"known.example.com": {"A": "timeout", "AAAA": "timeout"}}
    result = make_trusted_resolver(plan, plan, wildcard_detection=False).resolve_all([], input_names=list(plan))
    assert {(f.name, dns.rdatatype.to_text(f.rtype)) for f in result.failed} == {("known.example.com", "A"), ("known.example.com", "AAAA")}
    assert result.gone == [] and result.unverified == []


def test_a_known_name_the_trusted_resolvers_deny_is_gone_even_if_the_pool_had_an_answer():
    plan = {"lie.example.com": {"A": "hit", "AAAA": "noanswer"}}
    result = make_trusted_resolver(plan, {"lie.example.com": {"A": "nxdomain"}}, wildcard_detection=False).resolve_all([], input_names=list(plan))
    assert (result.gone, result.resolved, result.unverified) == (["lie.example.com"], [], [])


def test_the_summary_mentions_unverified_and_gone_names(capsys):
    plan = {"lie.example.com": {"A": "hit", "AAAA": "noanswer"}, "old.example.com": {"A": "nxdomain"}}
    resolver = make_trusted_resolver(plan, {"lie.example.com": {"A": "nxdomain"}}, wildcard_detection=False)
    resolver.resolve_all(["lie.example.com"], input_names=["old.example.com"])
    summary = err_lines(capsys)[-1]
    assert summary.endswith("; 0 wildcards (0 names rejected); 1 known names gone")     # the lie is dropped, not unverified
    assert "trusted checks" not in summary      # confirmed straight away: no phase at the end


def test_without_unverified_or_gone_names_the_summary_says_nothing_about_them(capsys):
    resolve(all_hit(["a.example.com"]))
    summary = err_lines(capsys)[-1]
    assert "unverified" not in summary and "gone" not in summary


class StopsOnTrusted(FakeEngine):
    """Presses Ctrl-C at the first query through a trusted resolver, so the run stops before anything is confirmed."""

    async def query(self, name, rtype, attempt=0, server=None):
        if server is not None:
            os.kill(os.getpid(), signal.SIGINT)
            await asyncio.sleep(10)     # cancelled when the run stops
        return await super().query(name, rtype, attempt, server)


def test_a_run_stopped_before_the_trusted_checks_leaves_positives_unverified(signal_safety_net):
    plan = {"api.example.com": {"A": "hit", "AAAA": "noanswer"}, "slow.example.com": {"A": "timeout", "AAAA": "timeout"}}
    resolver = make_resolver(plan, wildcard_detection=False)
    resolver.engine = StopsOnTrusted(plan)
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    result = resolver.resolve_all(["api.example.com"], input_names=["slow.example.com"])
    assert result.stop_reason == StopReason.INTERRUPTED
    assert [d.name for d in result.unverified] == ["api.example.com"]       # the pool's word alone isn't enough
    assert {f.name for f in result.failed} == {"slow.example.com"}          # a known name keeps the pool's failures
    assert result.resolved == []
    assert result.unchecked == 0        # both names were checked: api's confirmation was cut off, not its lookups



# --- the referee: a pool failure is asked again through a trusted resolver ---

def make_refereed_resolver(plan, trusted_plan=None, **settings):
    # as during a run with a resolver list: a pool (one resolver, "fake": the fake engine answers as "fake" for the pool)
    # and the trusted resolvers
    resolver = make_trusted_resolver(plan, trusted_plan, **settings)
    resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
    return resolver


def test_a_pool_failure_the_referee_answers_takes_the_referees_answer():
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "hit"}}, resolver_rtypes=["A"], wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert [d.name for d in result.resolved] == ["a.example.com"] and result.failed == []
    # the pool once, the referee straight after, then the trusted check at the end
    assert servers_for(resolver.engine, "a.example.com") == [None, TRUSTED, TRUSTED]
    assert dict(pool.faults) == {NO_ANSWER: 1}
    assert resolver.refereed == 1


def test_an_error_answer_from_the_pool_gets_a_referee_too():
    plan = {"a.example.com": {"A": "servfail"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "nxdomain"}}, resolver_rtypes=["A"], wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert result.failed == [] and result.resolved == []        # the referee's NXDOMAIN: simply not there
    assert servers_for(resolver.engine, "a.example.com") == [None, TRUSTED]
    assert sum(pool.faults.values()) == 1


def test_when_the_referee_fails_too_the_lookup_failed_and_nobody_is_blamed():
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, plan, resolver_rtypes=["A"], wildcard_detection=False, resolver_max_attempts=2)
    pool = resolver.engine.pool
    result = resolver.resolve_all([], input_names=list(plan))
    # each of the 2 attempts: the pool, then the referee; then the trusted check of the known name (2 attempts)
    assert servers_for(resolver.engine, "a.example.com") == [None, TRUSTED, None, TRUSTED, TRUSTED, TRUSTED]
    assert pool.faults == {} and resolver.refereed == 2
    assert [(f.name, f.fails) for f in result.failed] == [("a.example.com", 2)]


def test_answers_from_the_pool_need_no_referee():
    plan = {"a.example.com": {"A": "nxdomain"}, "b.example.com": {"A": "hit"}}
    resolver = make_refereed_resolver(plan, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.resolve_all(list(plan))
    assert servers_for(resolver.engine, "a.example.com") == [None]
    assert servers_for(resolver.engine, "b.example.com") == [None, TRUSTED]       # only the trusted check of the positive
    assert resolver.refereed == 0


def test_lookups_through_the_trusted_resolvers_get_no_referee():
    resolver = make_refereed_resolver({}, {"a.example.com": {"A": "timeout"}})
    asyncio.run(resolver._lookup("a.example.com", [A], trusted=True))
    assert servers_for(resolver.engine, "a.example.com") == [TRUSTED]


def test_without_a_pool_there_is_no_referee():
    resolver = make_trusted_resolver({"a.example.com": {"A": "timeout"}}, {"a.example.com": {"A": "hit"}})
    asyncio.run(resolver._lookup("a.example.com", [A]))
    assert servers_for(resolver.engine, "a.example.com") == [None]


def test_the_pacer_hears_the_referees_result_not_the_pool_failure(recording_pacer):
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "hit"}}, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.resolve_all(list(plan))
    [pacer] = recording_pacer
    assert pacer.turns == 3                 # the pool, the referee and the trusted check each waited for a turn
    assert pacer.outcomes == [True, True]   # the referee's answer and the trusted check; the pool's timeout wasn't heard


class RateChangeInPool(FakeEngine):
    """Changes the pacer's rate while the pool's query is out, then times out; the referee answers."""

    def __init__(self, pacer):
        super().__init__({"a.example.com": {"A": "timeout"}})
        self.trusted_plan = {"a.example.com": {"A": "hit"}}
        self.pool = ResolverPool.fixed(["fake"], 1_000_000)
        self.pacer = pacer

    async def query(self, name, rtype, attempt=0, server=None):
        if server is None:
            self.pacer.rate_changes += 1
        return await super().query(name, rtype, attempt, server)


def test_the_referees_turn_is_the_one_the_pacer_judges():
    # the pool's query started before a rate change, the referee's after it: the referee's result counts
    resolver = make_trusted_resolver({})
    pacer = RecordingPacer(10, 1, report=lambda message: None)
    resolver.engine = RateChangeInPool(pacer)
    asyncio.run(resolver._lookup("a.example.com", [A], pacer))
    assert pacer.window == [True]


def test_the_summary_says_what_the_referee_did(capsys):
    # one worker, so the names go in this order: a timeout the referee answers (forgiven once), one it can't answer either,
    # then an error answer the referee answers, which drops the pool's only resolver
    plan = {"a.example.com": {"A": "timeout"}, "c.example.com": {"A": "timeout"}, "b.example.com": {"A": "servfail"}}
    trusted = {"a.example.com": {"A": "hit"}, "b.example.com": {"A": "nxdomain"}}      # c fails there too
    resolver = make_refereed_resolver(plan, trusted, resolver_rtypes=["A"], wildcard_detection=False, resolver_max_attempts=1,
                                      resolver_workers=1)
    resolver.resolve_all(list(plan))
    lines = err_lines(capsys)
    assert lines[-4] == ("referee: 3 pool failures asked again through the trusted resolvers: 2 answered there "
                         "(the pool resolver's fault: 1 no answer, 1 other failure; 1 resolvers dropped), 1 failed there too")
    assert lines[-3].startswith("confirmed: 1 names")       # a: the referee's answer, confirmed like any positive
    # the trusted resolver: 3 referee lookups (c's failed) and the trusted check of the positive a
    assert re.fullmatch(rf"trusted resolvers: {re.escape(TRUSTED)}: 4 lookups, 25% unanswered \(1 no answer\), average [\d.e+]+/s", lines[-2])
    assert lines[-1].startswith("done in ")


def test_no_referee_line_when_the_pool_never_failed(capsys):
    resolver = make_refereed_resolver({"a.example.com": {"A": "nxdomain"}}, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.resolve_all(["a.example.com"])
    assert not any(line.startswith("referee:") for line in err_lines(capsys))


def test_each_run_counts_its_own_referee_lookups():
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "hit"}}, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.resolve_all(list(plan))
    # a run ends by putting its pool and trusted resolvers away: a new run with a list sets them up again
    resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    resolver.resolve_all(list(plan))
    assert resolver.refereed == 1



def test_once_the_pool_is_empty_lookups_go_straight_to_the_trusted_resolvers():
    resolver = make_refereed_resolver({"a.example.com": {"A": "timeout"}}, {"a.example.com": {"A": "hit"}})
    resolver.engine.pool.at_fault(EngineResult(Outcome.FAILED, None, "fake", rcode=5))     # its only resolver dropped
    result = asyncio.run(resolver._lookup("a.example.com", [A]))
    assert servers_for(resolver.engine, "a.example.com") == [TRUSTED]      # no pool query, so no referee either
    assert result.answered_types == [A] and resolver.refereed == 0


def test_with_resolvers_left_lookups_still_go_through_the_pool():
    resolver = make_refereed_resolver({"a.example.com": {"A": "nxdomain"}})
    asyncio.run(resolver._lookup("a.example.com", [A]))
    assert servers_for(resolver.engine, "a.example.com") == [None]



# --- counting per trusted resolver ---

def test_every_lookup_through_the_trusted_resolvers_is_counted():
    # probes, the referee and the trusted check: every one that went to TRUSTED is counted for it
    plan = {"a.p1.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.p1.example.com": {"A": "hit"}}, resolver_rtypes=["A"])
    trusted = resolver.trusted
    resolver.resolve_all(list(plan))
    asked = sum(1 for _, _, server in resolver.engine.servers_asked if server == TRUSTED)
    assert asked > 3                        # probes, the referee, the trusted check
    assert trusted.states[TRUSTED].asked == asked


def test_lookups_once_the_pool_is_empty_are_counted_too():
    resolver = make_refereed_resolver({}, {"a.example.com": {"A": "timeout"}})
    resolver.engine.pool.at_fault(EngineResult(Outcome.FAILED, None, "fake", rcode=5))
    asyncio.run(resolver._lookup("a.example.com", [A]))
    state = resolver.trusted.states[TRUSTED]
    assert (state.asked, state.unanswered, dict(state.failure_kinds)) == (1, 1, {NO_ANSWER: 1})


def test_without_a_resolver_list_there_is_no_trusted_line(capsys):
    resolve(all_hit(["a.example.com"]))
    assert not any(line.startswith("trusted resolvers:") for line in err_lines(capsys))



# --- confirming right away (checkpoint G-b) ---

def asked_in_order(fake):
    return [(name, server) for name, _, server in fake.servers_asked]


def test_a_positive_is_confirmed_straight_away_by_the_same_worker():
    # one worker: a's confirmation comes before b's first lookup, not in a phase at the end
    plan = {"a.example.com": {"A": "hit"}, "b.example.com": {"A": "nxdomain"}}
    resolver = make_refereed_resolver(plan, resolver_rtypes=["A"], wildcard_detection=False, resolver_workers=1)
    result = resolver.resolve_all(list(plan))
    assert asked_in_order(resolver.engine) == [("a.example.com", None), ("a.example.com", TRUSTED), ("b.example.com", None)]
    assert [d.name for d in result.resolved] == ["a.example.com"]


def test_a_positive_the_trusted_resolvers_deny_drops_the_resolver_that_claimed_it():
    plan = {"lie.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolver = make_refereed_resolver(plan, {"lie.example.com": {"A": "nxdomain"}}, wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert (result.resolved, result.unverified) == ([], [])
    assert pool.liars == 1 and pool.states["fake"].dropped and pool.states["fake"].lies == 1
    assert resolver.confirmations == {"contradicted": 1}


def test_different_addresses_are_no_lie():
    # a CDN answers differently per resolver: the trusted records are used, nobody is blamed
    plan = {"cdn.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolver = make_refereed_resolver(plan, {"cdn.example.com": {"A": "other_hit", "AAAA": "noanswer"}}, wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert [r.value for r in result.resolved[0].records] == ["192.0.2.99"]
    assert pool.liars == 0 and resolver.confirmations == {"agreed": 1}


def test_a_known_name_hidden_behind_nxdomain_drops_the_resolver_and_is_found():
    plan = {"old.example.com": {"A": "nxdomain"}}
    resolver = make_refereed_resolver(plan, {"old.example.com": {"A": "hit", "AAAA": "noanswer"}}, wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all([], input_names=list(plan))
    assert [d.name for d in result.resolved] == ["old.example.com"] and result.gone == []
    assert pool.liars == 1 and resolver.confirmations == {"contradicted": 1}


def test_a_known_name_both_call_gone_is_gone_and_nobody_is_blamed():
    plan = {"old.example.com": {"A": "nxdomain"}}
    resolver = make_refereed_resolver(plan, wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all([], input_names=list(plan))
    assert result.gone == ["old.example.com"]
    assert pool.liars == 0 and resolver.confirmations == {"agreed": 1}


def test_a_dangling_name_the_trusted_resolvers_deny_is_a_lie_too():
    plan = {"shop.example.com": {"A": "dangling"}}
    resolver = make_refereed_resolver(plan, {"shop.example.com": {"A": "nxdomain"}}, wildcard_detection=False)
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert result.dangling == [] and pool.liars == 1


def test_a_known_wildcard_answer_is_rejected_without_a_confirmation():
    # the pool's answer is the wildcard's own address: rejected either way, so the trusted resolvers aren't asked
    names = ["guess.wild.example.com"]
    resolver = make_resolver({}, wildcards=WILD)
    resolver.engine.trusted_plan = {}
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
    result = resolver.resolve_all(names)
    assert result.wildcards["wild.example.com"].rejected == 1
    assert servers_for(resolver.engine, "guess.wild.example.com") == [None, None]      # A and AAAA through the pool only
    assert resolver.confirmations == {}


def test_a_confirmed_name_under_an_unknown_parent_is_judged_once():
    # p1's probes keep failing (unknown parent): x.p1 is confirmed first, then held, then placed after the re-probe
    plan = {"x.p1.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolver = make_resolver(plan, wildcards={"p1.example.com": {"A": "timeout", "AAAA": "timeout"}}, resolver_max_attempts=1)
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
    result = resolver.resolve_all(list(plan))
    assert result.unknown_parents == {"p1.example.com"}
    assert [d.name for d in result.unverified] == ["x.p1.example.com"]      # its parent is still unknown
    assert resolver.confirmations == {"agreed": 1}


def test_a_known_name_that_failed_everywhere_gets_one_late_try_at_the_end(capsys):
    # the pool and the referee both time out; minutes later the trusted resolvers answer (H2)
    plan = {"known.example.com": {"A": "timeout"}}
    # the fake counts attempts per name over all servers: 0 the pool, 1 the referee, 2 the late try
    resolver = make_refereed_resolver(plan, {"known.example.com": {"A": ["timeout", "timeout", "hit"]}}, resolver_rtypes=["A"],
                                      wildcard_detection=False, resolver_max_attempts=1)
    result = resolver.resolve_all([], input_names=list(plan))
    assert [d.name for d in result.resolved] == ["known.example.com"]
    assert "trusted checks" in err_lines(capsys)[-1]


def test_a_generated_name_that_failed_everywhere_gets_no_late_try():
    plan = {"guess.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, plan, resolver_rtypes=["A"], wildcard_detection=False, resolver_max_attempts=1)
    result = resolver.resolve_all(list(plan))
    assert [f.name for f in result.failed] == ["guess.example.com"]
    assert servers_for(resolver.engine, "guess.example.com") == [None, TRUSTED]     # the pool and the referee, nothing more


def test_the_confirmed_line_counts_unanswered_confirmations(capsys):
    plan = {"a.example.com": {"A": "hit"}, "b.example.com": {"A": "hit"}}
    resolver = make_refereed_resolver(plan, {"b.example.com": {"A": "timeout"}}, resolver_rtypes=["A"],
                                      wildcard_detection=False, resolver_max_attempts=1)
    result = resolver.resolve_all(list(plan))
    assert [d.name for d in result.unverified] == ["b.example.com"]        # the trusted resolvers never answered for it
    line = next(line for line in err_lines(capsys) if line.startswith("confirmed: "))
    assert line == ("confirmed: 2 names the pool said exist or are gone, asked through the trusted resolvers: 1 agreed, "
                    "0 contradicted (0 resolvers dropped for lying), 1 unanswered")


# --- who said what ---

def test_a_pool_answer_says_who_claimed_the_name_exists():
    resolver = make_refereed_resolver({"a.example.com": {"A": "hit"}})
    result = asyncio.run(resolver._lookup("a.example.com", [A]))
    assert (result.claimed_by, result.denied_by) == ({"fake"}, None)


def test_a_pool_nxdomain_says_who_denied_it():
    resolver = make_refereed_resolver({"a.example.com": {"A": "nxdomain"}})
    result = asyncio.run(resolver._lookup("a.example.com", [A]))
    assert (result.claimed_by, result.denied_by) == (set(), "fake")


def test_a_pool_dangling_answer_is_a_claim_too():
    resolver = make_refereed_resolver({"a.example.com": {"A": "dangling"}})
    result = asyncio.run(resolver._lookup("a.example.com", [A]))
    assert result.dangling_target is not None and result.claimed_by == {"fake"}


def test_answers_from_the_referee_or_the_trusted_resolvers_claim_nothing_for_the_pool():
    resolver = make_refereed_resolver({"a.example.com": {"A": "timeout"}}, {"a.example.com": {"A": "hit"}})
    refereed = asyncio.run(resolver._lookup("a.example.com", [A]))
    trusted = asyncio.run(resolver._lookup("a.example.com", [A], trusted=True))
    assert refereed.answered_types == [A] and (refereed.claimed_by, trusted.claimed_by) == (set(), set())


def test_without_a_pool_nothing_is_claimed():
    resolver = make_resolver({"a.example.com": {"A": "nxdomain"}, "b.example.com": {"A": "hit"}})
    a = asyncio.run(resolver._lookup("a.example.com", [A]))
    b = asyncio.run(resolver._lookup("b.example.com", [A]))
    assert (a.denied_by, b.claimed_by) == (None, set())



# --- NXDOMAINs under known wildcards (checkpoint G-c) ---

DWILD = {"dwild.example.com": {"A": "dangling"}}       # *.dwild: a CNAME into a name that doesn't exist


def make_wildcard_checked_resolver(plan, trusted_plan=None, **settings):
    # a run with a pool (one resolver, "fake") and the trusted resolvers, and *.dwild as a dangling wildcard
    settings.setdefault("resolver_rtypes", ["A"])
    resolver = make_resolver(plan, wildcards=DWILD, **settings)
    resolver.engine.trusted_plan = trusted_plan or {}
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
    return resolver


def test_a_pool_nxdomain_under_a_known_wildcard_is_checked_and_a_hidden_name_drops_the_resolver():
    # the pool says guess.dwild doesn't exist (a resolver that drops CNAME chains); the trusted resolver gives the chain
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "dangling"}})
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert servers_for(resolver.engine, "guess.dwild.example.com") == [None, TRUSTED]
    assert result.wildcards["dwild.example.com"].rejected == 1      # the trusted answer is the wildcard's: rejected, not lost
    assert pool.liars == 1 and pool.states["fake"].dropped
    assert resolver.wildcard_checks == {"contradicted": 1} and resolver.confirmations == {}


def test_when_the_trusted_resolvers_agree_on_nxdomain_nobody_is_blamed():
    # the zone may have changed since the probes: only the trusted answer gives a verdict
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "nxdomain"}})
    pool = resolver.engine.pool
    result = resolver.resolve_all(list(plan))
    assert result.wildcards["dwild.example.com"].rejected == 0 and result.dangling == []
    assert pool.liars == 0 and resolver.wildcard_checks == {"agreed": 1}


def test_below_a_name_that_exists_under_a_wildcard_nxdomain_is_right_and_not_checked():
    # *.dwild and a real arecord.dwild: the wildcard stops at arecord.dwild, so noexist.arecord.dwild is rightly NXDOMAIN.
    # Its direct parent (arecord.dwild) found no wildcard with its own probes, so the check doesn't even fire
    plan = {"arecord.dwild.example.com": {"A": "hit"}, "noexist.arecord.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan)
    result = resolver.resolve_all(["noexist.arecord.dwild.example.com"], input_names=["arecord.dwild.example.com"])
    assert "arecord.dwild.example.com" not in result.wildcards
    assert servers_for(resolver.engine, "noexist.arecord.dwild.example.com") == [None]
    assert resolver.wildcard_checks == {}


def test_an_nxdomain_from_the_referee_is_not_checked_again():
    # the pool timed out and the referee (a trusted resolver) said NXDOMAIN: asking a trusted resolver again adds nothing
    plan = {"guess.dwild.example.com": {"A": "timeout"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "nxdomain"}})
    resolver.resolve_all(list(plan))
    assert servers_for(resolver.engine, "guess.dwild.example.com") == [None, TRUSTED]
    assert resolver.wildcard_checks == {}


def test_an_nxdomain_outside_any_wildcard_is_not_checked():
    plan = {"guess.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan)
    resolver.resolve_all(list(plan))
    assert servers_for(resolver.engine, "guess.example.com") == [None]
    assert resolver.wildcard_checks == {}


def test_the_wildcard_checks_have_their_own_summary_line(capsys):
    # one agreed (the trusted resolver says NXDOMAIN too), one it never answers: nobody lied, the pool resolver stays
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}, "other.dwild.example.com": {"A": "nxdomain"}}
    trusted = {"guess.dwild.example.com": {"A": "nxdomain"}, "other.dwild.example.com": {"A": "timeout"}}
    resolver = make_wildcard_checked_resolver(plan, trusted, resolver_max_attempts=1)
    resolver.resolve_all(list(plan))
    lines = err_lines(capsys)
    assert lines[-3] == ("under known wildcards: 2 pool NXDOMAINs asked again through the trusted resolvers: 1 agreed, "
                         "0 contradicted, 1 unanswered")
    assert lines[-4] == ("confirmed: 0 names the pool said exist or are gone, asked through the trusted resolvers: 0 agreed, "
                         "0 contradicted (0 resolvers dropped for lying)")


def test_resolvers_caught_by_a_wildcard_check_count_as_dropped_for_lying(capsys):
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "dangling"}})
    resolver.resolve_all(list(plan))
    lines = err_lines(capsys)
    assert lines[-4] == "under known wildcards: 1 pool NXDOMAINs asked again through the trusted resolvers: 0 agreed, 1 contradicted"
    assert lines[-5].endswith("(1 resolvers dropped for lying)")
    assert lines[-3] == "liars by network: fake: 1"


def test_each_run_counts_its_own_confirmations_and_wildcard_checks():
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}, "api.example.com": {"A": "hit"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "nxdomain"}})
    for _ in range(2):
        # a run ends by putting its pool and trusted resolvers away: a new run with a list sets them up again
        resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
        resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
        resolver.resolve_all(list(plan))
    assert (resolver.confirmations, resolver.wildcard_checks) == ({"agreed": 1}, {"agreed": 1})



# --- the trusted resolvers' pacers (checkpoint G-d) ---

def test_every_trusted_lookup_is_told_to_that_resolvers_pacer():
    plan = {"a.p1.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.p1.example.com": {"A": "hit"}}, resolver_rtypes=["A"])
    trusted = resolver.trusted
    resolver.resolve_all(list(plan))
    asked = sum(1 for _, _, server in resolver.engine.servers_asked if server == TRUSTED)
    assert trusted.pacers[TRUSTED].lookups == asked > 3


def test_a_run_with_a_list_gives_the_trusted_resolvers_their_pacers(tmp_path):
    # set up the way a real run does it (no stubs needed: the canary phase is replaced)
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("192.0.2.10\n")
    resolver = HuginnResolver(HuginnConfig(scope=["example.com"], resolvers_path=resolvers, trusted_resolvers=["192.0.2.53", "192.0.2.54"],
                                           trusted_rate=30, resolver_workers=WORKERS))

    async def passes(self, on_checked=None):
        self.active, self.passed = list(self.states), len(self.states)
        return self.passed

    async def prepare():
        from unittest import mock
        from common.display import PlainDisplay
        from Huginn.HuginnResolver import RunStop
        with mock.patch.object(ResolverPool, "check_all", passes):
            await resolver._prepare_pool(PlainDisplay(silent=True), RunStop(), [])
        return resolver.trusted

    trusted = asyncio.run(prepare())
    assert isinstance(trusted, TrustedResolvers) and list(trusted.pacers) == ["192.0.2.53", "192.0.2.54"]
    assert {p.max_rate for p in trusted.pacers.values()} == {30}


def test_a_run_with_a_list_passes_the_tuning_settings_to_the_pool_and_the_trusted_resolvers(tmp_path):
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("192.0.2.10\n")
    resolver = HuginnResolver(HuginnConfig(scope=["example.com"], resolvers_path=resolvers, trusted_resolvers=["192.0.2.53"],
                                           resolver_workers=WORKERS, canary_in_flight=7, pool_timeouts_in_a_row=3, pool_low_share=0.25,
                                           trusted_min_rate=4, pacer_window=30, pacer_stall_share=0.7))

    async def passes(self, on_checked=None):
        self.active, self.passed = list(self.states), len(self.states)
        return self.passed

    async def prepare():
        from unittest import mock
        from common.display import PlainDisplay
        from Huginn.HuginnResolver import RunStop
        with mock.patch.object(ResolverPool, "check_all", passes):
            await resolver._prepare_pool(PlainDisplay(silent=True), RunStop(), [])
        return resolver.engine.pool, resolver.trusted

    pool, trusted = asyncio.run(prepare())
    assert (pool.canary_in_flight, pool.timeouts_in_a_row, pool.low_share) == (7, 3, 0.25)
    pacer = trusted.pacers["192.0.2.53"]
    assert (pacer.min_rate, pacer.window_size, pacer.stall_share) == (4, 30, 0.7)


def test_the_runs_pacer_gets_the_tuning_settings(recording_pacer):
    resolver = make_resolver(all_hit(["a.example.com"]), pacer_window=40, pacer_slow_down_share=0.3, pacer_speed_up_share=0.1,
                             pacer_speed_up_step=0.2, pacer_stall_share=0.6)
    resolver.resolve_all(["a.example.com"])
    pacer = recording_pacer[0]
    assert (pacer.window_size, pacer.slow_down_share, pacer.speed_up_share, pacer.speed_up_step, pacer.stall_share) == (40, 0.3, 0.1, 0.2, 0.6)


def test_the_retry_cooldown_comes_from_the_settings():
    assert make_resolver({}, retry_cooldown=0.5).config.retry_cooldown == 0.5
    assert HuginnResolver(HuginnConfig(scope=TEST_SCOPE, retry_cooldown=0.5)).retry_cooldown == 0.5



# --- the feeder: names handed out as the queue drains (checkpoint H) ---

class QueueSpy(asyncio.Queue):
    """An asyncio.Queue that remembers the most items it ever held."""
    most = 0

    def put_nowait(self, item):
        super().put_nowait(item)
        QueueSpy.most = max(QueueSpy.most, self.qsize())


@pytest.fixture
def queue_spy(monkeypatch):
    QueueSpy.most = 0
    monkeypatch.setattr(resolver_module.asyncio, "Queue", QueueSpy)
    return QueueSpy


def test_the_queue_holds_only_a_few_names_ahead_whatever_the_total(queue_spy, monkeypatch):
    # 3,000 names, 20 workers, at least 50 waiting: never more than 50 plus a retry per worker in the queue
    monkeypatch.setattr(resolver_module, "FEED_AHEAD_MIN", 50)
    names = [f"n{i}.example.com" for i in range(3_000)]
    resolver = make_resolver({}, wildcard_detection=False, resolver_rtypes=["A"])
    resolver.resolve_all(names)
    assert 50 <= queue_spy.most <= 50 + WORKERS
    assert len(resolver.engine.asked) == len(names)       # every name was still asked


def test_the_feeder_keeps_twice_the_lookups_in_flight_waiting(queue_spy):
    # 20 workers: twice that is 40, below the minimum of 1,000: the minimum counts
    names = [f"n{i}.example.com" for i in range(1_500)]
    make_resolver({}, wildcard_detection=False, resolver_rtypes=["A"]).resolve_all(names)
    assert queue_spy.most == resolver_module.FEED_AHEAD_MIN


def test_more_lookups_in_flight_keep_more_waiting(queue_spy, monkeypatch):
    monkeypatch.setattr(resolver_module, "FEED_AHEAD_MIN", 10)
    names = [f"n{i}.example.com" for i in range(500)]
    make_resolver({}, wildcard_detection=False, resolver_rtypes=["A"], resolver_workers=60).resolve_all(names)
    assert queue_spy.most >= 2 * 60


def test_the_phase_does_not_end_while_the_feeder_still_has_names(monkeypatch):
    # with only 5 waiting and slow answers, the queue runs empty again and again before the feeder is done: every name is
    # still checked, and the count reaches the total
    monkeypatch.setattr(resolver_module, "FEED_AHEAD_MIN", 5)
    names = [f"n{i}.example.com" for i in range(300)]
    resolver = make_resolver({}, delay=0.001, wildcard_detection=False, resolver_rtypes=["A"])
    result = resolver.resolve_all(names)
    assert len(resolver.engine.asked) == len(names)
    assert result.complete and result.unchecked == 0


def test_names_are_handed_out_in_their_order(monkeypatch):
    monkeypatch.setattr(resolver_module, "FEED_AHEAD_MIN", 5)
    names = [f"n{i}.example.com" for i in range(200)]
    resolver = make_resolver({}, wildcard_detection=False, resolver_rtypes=["A"], resolver_workers=1)
    resolver.resolve_all(names)
    assert [name for name, _ in resolver.engine.asked] == names


def test_retries_still_go_through_the_queue_with_the_feeder(monkeypatch):
    monkeypatch.setattr(resolver_module, "FEED_AHEAD_MIN", 5)
    names = [f"n{i}.example.com" for i in range(100)]
    plan = {name: {"A": ["timeout", "nxdomain"]} for name in names}      # every name fails once, then answers
    resolver = make_resolver(plan, wildcard_detection=False, resolver_rtypes=["A"])
    result = resolver.resolve_all(names)
    assert len(resolver.engine.asked) == 2 * len(names) and result.failed == []


def test_a_bug_in_the_feeder_is_not_swallowed(monkeypatch):
    async def broken_feed(self, queue, sources):
        raise ValueError("feeder bug")
    monkeypatch.setattr(HuginnResolver, "_feed", broken_feed)
    resolver = make_resolver({}, wildcard_detection=False, resolver_rtypes=["A"])
    with pytest.raises(ValueError, match="feeder bug"):
        resolver.resolve_all(["a.example.com"])


def test_a_stop_ends_the_feeder_with_the_workers():
    # the phase returns with the feeder already ended, not left waiting on a queue nobody reads any more
    from Huginn.HuginnResolver import RunStop
    resolver = make_resolver({})

    async def scenario():
        ended = []

        async def endless_feed():
            try:
                while True:
                    await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                ended.append("feeder")
                raise

        async def idle_worker(queue):
            await asyncio.sleep(3600)

        stop = RunStop()
        phase = asyncio.create_task(resolver._run_workers(asyncio.Queue(), idle_worker, stop, feeder=endless_feed()))
        await asyncio.sleep(0.05)
        stop.request(StopReason.INTERRUPTED)
        await phase
        return list(ended)      # a copy: what had ended when the phase returned (asyncio.run cancels leftovers later)

    assert asyncio.run(scenario()) == ["feeder"]



# --- the display: what the resolver tells it (checkpoint J) ---

class RecordingDisplay:
    """Stands in for a display and remembers everything the resolver tells it."""
    def __init__(self):
        self.events, self.infos, self.errors, self.phases, self.ended = [], [], [], [], 0
        self.title, self.panels, self.reported, self.closed = None, None, None, 0

    def set_title(self, title): self.title = title
    def set_panels(self, panels): self.panels = panels
    def info(self, message): self.infos.append(message)
    def error(self, message): self.errors.append(message)
    def event(self, kind, message, level=1): self.events.append((kind, message, level))
    def start_phase(self, label, progress, describe, note=None): self.phases.append((label, progress, describe, note))
    def tick(self): pass
    def end_phase(self): self.ended += 1
    def report(self, headline, lines, sections): self.reported = (headline, lines, sections)
    def close(self): self.closed += 1


@pytest.fixture
def recording_display(monkeypatch):
    made = []

    def fake_make_display(style, verbose, silent):
        display = RecordingDisplay()
        made.append(((style, verbose, silent), display))
        return display

    monkeypatch.setattr(resolver_module, "make_display", fake_make_display)
    return made


def test_the_display_is_made_from_the_output_settings(recording_display):
    make_resolver(all_hit(["a.example.com"]), output="plain", verbose=2, silent=True).resolve_all(["a.example.com"])
    assert recording_display[0][0] == ("plain", 2, True)


def test_the_resolver_tells_the_display_its_phases_events_and_report(recording_display):
    plan = {"real.wild.example.com": {"A": "other_hit", "AAAA": "noanswer"}, "shop.example.com": {"A": "dangling"},
            "noip.example.com": {"A": "noanswer", "AAAA": "noanswer"}}
    names = list(plan) + ["guess.wild.example.com"]
    make_resolver(plan, wildcards=WILD).resolve_all(names)
    _, display = recording_display[0]
    assert display.title == f"Huginn · {', '.join(TEST_SCOPE)} · 4 names · {FAST:,}/s"
    assert [label for label, *_ in display.phases] == ["wildcard probing", "resolving"] and display.ended == 2
    events = [(kind, message) for kind, message, level in display.events]
    assert ("wildcard", "wildcard: *.wild.example.com → 192.0.2.1", 2) in display.events   # only with -vv: a run can have hundreds
    assert ("found", "resolved: real.wild.example.com → 192.0.2.99") in events
    assert ("found", f"dangling: shop.example.com → {GONE} (doesn't exist)") in events
    assert ("found", "exists without IP: noip.example.com") in events
    headline, lines, sections = display.reported
    assert headline.startswith("done in ") and lines[-1].startswith("done in ")
    assert [section.title for section in sections] == ["Results", "Time"]
    results = dict((row[0], row[1]) for row in sections[0].rows)
    assert (results["resolved"], results["dangling"], results["wildcards"]) == ("1", "1", "1")
    assert display.closed == 1


def test_a_phase_note_says_how_far_it_is(recording_display):
    make_resolver(all_hit(["a.example.com"]), wildcard_detection=False).resolve_all(["a.example.com"])
    _, display = recording_display[0]
    label, progress, describe, note = display.phases[0]
    assert (label, note()) == ("resolving", "resolved 1 · dangling 0")
    assert describe().startswith("resolving names: 1/1 (100%)")


def test_the_display_is_closed_even_when_the_run_breaks(recording_display, monkeypatch):
    async def broken(*args, **kwargs):
        raise RuntimeError("broken run")
    monkeypatch.setattr(HuginnResolver, "_run_phases", broken)
    with pytest.raises(RuntimeError):
        make_resolver({}).resolve_all(["a.example.com"])
    assert recording_display[0][1].closed == 1


def test_rate_changes_are_rate_events(recording_display):
    names = [f"n{i}.example.com" for i in range(PACE_WINDOW)]
    make_resolver({name: {"A": "timeout", "AAAA": "timeout"} for name in names}, wildcard_detection=False).resolve_all(names)
    _, display = recording_display[0]
    assert any(kind == "rate" and message.startswith("slowing down (resolving ") for kind, message, _ in display.events)


def test_a_liar_is_an_event_and_so_is_a_contradiction_nobody_can_be_blamed_for(recording_display):
    plan = {"lie.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolver = make_refereed_resolver(plan, {"lie.example.com": {"A": "nxdomain"}}, wildcard_detection=False)
    resolver.resolve_all(list(plan))
    _, display = recording_display[0]
    assert ("lie", "lie: fake said lie.example.com exists; the trusted resolvers say otherwise: dropped", 1) in display.events


def test_contradicted_answers_from_the_referee_are_only_shown_with_vv(recording_display):
    # the pool timed out, the referee answered (so nobody in the pool claimed anything), and the confirmation contradicts it
    plan = {"a.example.com": {"A": "timeout"}}
    # the fake counts attempts per name over all servers: 0 the pool, 1 the referee, 2 the confirmation
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": ["timeout", "hit", "nxdomain"]}}, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.resolve_all(list(plan))
    _, display = recording_display[0]
    assert any(kind == "lie" and message.startswith("contradicted: the pool said a.example.com exists") and level == 2
               for kind, message, level in display.events)


class DropCountingPool:
    def __init__(self):
        self.count = 0

    def dropped(self):
        return self.count


def test_pool_drops_are_events_first_and_every_thousandth_with_v_each_with_vv():
    resolver = make_resolver({})
    resolver.display = RecordingDisplay()
    resolver.engine.pool = DropCountingPool()
    for count, server in [(1, "192.0.2.1"), (2, "192.0.2.2"), (1_000, "192.0.2.3")]:
        resolver.engine.pool.count = count
        resolver._on_drop(server, "refused")
    resolver._on_drop("192.0.2.9", "lied")          # told where it's found (_verdict), not here
    assert [(message, level) for _, message, level in resolver.display.events] == [
        ("first pool resolver dropped: 192.0.2.1 (refused, and the trusted resolvers could answer)", 1),
        ("dropped 192.0.2.1: refused, and the trusted resolvers could answer", 2),
        ("dropped 192.0.2.2: refused, and the trusted resolvers could answer", 2),
        ("1,000 pool resolvers dropped so far", 1),
        ("dropped 192.0.2.3: refused, and the trusted resolvers could answer", 2),
    ]


def test_no_events_outside_a_run():
    resolver = make_resolver({"a.example.com": {"A": "hit"}})
    resolver._event("found", "anything")        # no display: nothing happens, nothing breaks
    assert resolver.display is None


def test_the_panels_show_now_the_trusted_resolvers_and_what_was_found():
    from Huginn.HuginnResults import ResolverResult
    resolver = make_refereed_resolver({})
    pacer = Pacer(200, 1, report=lambda message: None)
    pacer._change_rate(100, "slowing down", 0.5)
    pacer.recent.extend([True, False, True, True])
    results = ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[])
    now, trusted, found = resolver._panels(pacer, results)
    rows = {row[0]: row[1] for row in now.rows}
    assert (rows["rate"], rows["history"], rows["no answer"]) == ("0/s of 100/s", "200 → 100", "25% of the last 4")     # nothing started yet
    assert rows["pool"] == "1 in use · 0 dropped · 0 liars"
    assert trusted.title == "trusted resolvers" and trusted.rows[0][0] == TRUSTED
    assert dict((row[0], row[1]) for row in found.rows)["dangling"] == "0"


def test_the_report_sections_cover_the_pool_and_the_trusted_resolvers(recording_display):
    plan = {"lie.example.com": {"A": "hit", "AAAA": "noanswer"}}
    resolver = make_refereed_resolver(plan, {"lie.example.com": {"A": "nxdomain"}}, wildcard_detection=False)
    resolver.resolve_all(list(plan))
    _, display = recording_display[0]
    sections = {section.title: section for section in display.reported[2]}
    assert list(sections) == ["Results", "Resolver pool", "Trusted resolvers", "Time"]
    pool = {row[0]: row for row in sections["Resolver pool"].rows}
    assert pool["dropped for lying"][1] == "1" and pool["confirmed"][2] == "0 agreed · 1 contradicted"
    assert pool["liars by network"] == ("liars by network", "", "fake: 1")       # decision P1
    assert display.reported[0].startswith("done in ") and "(" not in display.reported[0]      # the times are in the Time table
    assert sections["Trusted resolvers"].header == ("", "lookups", "unanswered", "average", "failures")
    assert sections["Trusted resolvers"].rows[0][0] == TRUSTED


def test_a_stopped_run_says_so_in_its_headline(recording_display, signal_safety_net):
    plan = {"api.example.com": {"A": "hit", "AAAA": "noanswer"}, "slow.example.com": {"A": "timeout", "AAAA": "timeout"}}
    resolver = make_resolver(plan, wildcard_detection=False)
    resolver.engine = StopsOnTrusted(plan)
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    resolver.resolve_all(["api.example.com"], input_names=["slow.example.com"])
    headline = recording_display[0][1].reported[0]
    assert headline.startswith("stopped (interrupted) after ")


def test_the_no_answer_row_rolls_over_the_last_window_and_survives_a_decision():
    from Huginn.HuginnResults import ResolverResult
    resolver = make_refereed_resolver({})
    pacer = Pacer(200, 1, report=lambda message: None, window_size=10)
    results = ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[])
    for got_answer in [False] * 5 + [True] * 7:
        pacer.record(got_answer, pacer.rate_changes)
    assert pacer.window == [True, True]     # the decision window emptied at 10 ...
    rows = {row[0]: row[1] for row in resolver._panels(pacer, results)[0].rows}
    assert rows["no answer"] == "30% of the last 10"    # ... the row still shows the last 10: 3 unanswered, 7 answered


def test_the_pacer_keeps_its_rate_history():
    pacer = Pacer(50, 1, report=lambda message: None)
    pacer._change_rate(25, "slowing down", 0.5)
    pacer._change_rate(30, "speeding up", 0.0)
    assert pacer.rate_history == [50, 25, 30]


# --- fixes from the first real-target run (2026-12-18) ---

def test_a_cname_chain_is_followed_whatever_the_case_of_its_names():
    # names are case-insensitive: a chain written as "MyBucket..." in one record and "mybucket..." in the next is one chain
    response = dns.message.make_response(dns.message.make_query("shop.example.com", "A"))
    response.answer.append(dns.rrset.from_text("Shop.Example.com.", 60, "IN", "CNAME", "MyBucket.S3.Amazonaws.com."))
    response.answer.append(dns.rrset.from_text("mybucket.s3.amazonaws.com.", 60, "IN", "A", "192.0.2.10"))
    records = []
    make_resolver({})._add_records(response, records)
    assert [(r.owner, r.value) for r in records] == [("shop.example.com", "mybucket.s3.amazonaws.com"), ("mybucket.s3.amazonaws.com", "192.0.2.10")]
    assert HuginnResolver._chain_end("shop.example.com", records) == "mybucket.s3.amazonaws.com"


def test_other_record_values_keep_their_case():
    response = dns.message.make_response(dns.message.make_query("txt.example.com", "TXT"))
    response.answer.append(dns.rrset.from_text("txt.example.com.", 60, "IN", "TXT", '"Hello World"'))
    records = []
    make_resolver({})._add_records(response, records)
    assert records[0].value == '"Hello World"'


def test_with_every_pool_resolver_dropped_a_positive_is_not_asked_twice():
    # the lookups already go through the trusted resolvers, so there's nothing to confirm, and nothing the pool said
    plan = {"a.example.com": {"A": "hit"}}
    resolver = make_refereed_resolver(plan, plan, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.engine.pool.active.clear()
    result = resolver.resolve_all(list(plan))
    assert [d.name for d in result.resolved] == ["a.example.com"]
    assert servers_for(resolver.engine, "a.example.com") == [TRUSTED]
    assert not resolver.confirmations


def test_with_every_pool_resolver_dropped_a_known_name_is_gone_after_one_trusted_answer():
    plan = {"old.example.com": {"A": "nxdomain"}}
    resolver = make_refereed_resolver(plan, plan, resolver_rtypes=["A"], wildcard_detection=False)
    resolver.engine.pool.active.clear()
    result = resolver.resolve_all([], input_names=["old.example.com"])
    assert result.gone == ["old.example.com"]
    assert servers_for(resolver.engine, "old.example.com") == [TRUSTED]
    assert not resolver.confirmations


# --- the first real-target run, replayed (checkpoint L3, decisions K2 and K4) ---

@pytest.fixture
def tracked_pacers(monkeypatch):
    # InstantPacers (a fake clock, never waiting) that are kept, so a test can look at a run's pacer afterwards
    made = []

    class Tracked(InstantPacer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            made.append(self)
    monkeypatch.setattr(resolver_module, "Pacer", Tracked)
    return made


def broken_corner_run(broken_parents=5, good_parents=60, **settings):
    # like canterbury.ac.nz's api-uat: everything under broken.example.com times out, probes included, at every resolver;
    # the rest of the zone answers. Many retries per parent, so the end of each phase is retries only
    names = [f"n.p{j}.example.com" for j in range(good_parents)] + [f"n.b{j}.broken.example.com" for j in range(broken_parents)]
    settings = {"resolver_rtypes": ["A"], "resolver_rate": 20, "resolver_min_rate": 1, "resolver_max_attempts": 10,
                "pacer_window_seconds": 1e9, **settings}
    resolver = make_yielding_resolver({}, wildcards={"broken.example.com": {"A": "timeout"}}, **settings)
    return resolver.resolve_all(names), names


def test_a_broken_corner_of_the_zone_neither_drags_the_rate_down_nor_stalls_the_run(tracked_pacers):
    # before the fix: the retries at the end of probing were all failures, so the rate halved down to 1/s; the re-probe
    # phase started there, failed again, and the stall rule stopped the run although every name had been checked
    result, names = broken_corner_run()
    assert result.stop_reason is None and result.complete
    assert result.unknown_parents == {f"b{j}.broken.example.com" for j in range(5)}
    pacer = tracked_pacers[0]
    assert min(pacer.rate_history) == 20        # never slowed down: the retries were counted, not judged
    assert pacer.lookups > pacer.window_size    # ... and there were plenty of them


def test_a_new_phase_starts_at_the_full_rate(tracked_pacers, capsys):
    # most parents broken: the first probes (judged) fail, so probing slows down; resolving starts at the full rate again
    result, names = broken_corner_run(broken_parents=60, good_parents=5, resolver_max_attempts=1)
    pacer = tracked_pacers[0]
    assert min(pacer.rate_history) < 20
    lowest = pacer.rate_history.index(min(pacer.rate_history))
    assert 20 in pacer.rate_history[lowest:]    # back to the full rate after the slowdown


def test_a_referee_failure_on_a_name_the_pool_failed_on_isnt_judged_against_the_trusted_resolver():
    # the pool and the referee both fail: the target's zone is the likely cause, not the trusted resolver
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "timeout"}}, resolver_rtypes=["A"], wildcard_detection=False,
                                      resolver_max_attempts=1)
    trusted_pacer = resolver.trusted.pacers[TRUSTED]       # the run clears resolver.trusted when it ends
    resolver.resolve_all(list(plan))
    assert trusted_pacer.lookups == 1 and trusted_pacer.unanswered == 1 and trusted_pacer.window == []


def test_a_referee_answer_is_judged_for_the_trusted_resolver():
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "nxdomain"}}, resolver_rtypes=["A"], wildcard_detection=False)
    trusted_pacer = resolver.trusted.pacers[TRUSTED]
    resolver.resolve_all(list(plan))
    assert trusted_pacer.window == [True]


def test_a_retry_isnt_judged_by_the_runs_pacer(tracked_pacers):
    plan = {"a.example.com": {"A": ["timeout", "timeout", "hit"]}}
    resolver = make_yielding_resolver(plan, resolver_rtypes=["A"], wildcard_detection=False, resolver_rate=20, pacer_window_seconds=1e9)
    resolver.resolve_all(list(plan))
    pacer = tracked_pacers[0]
    assert pacer.lookups == 3 and pacer.window == [False]       # the first try is judged; the two retries aren't


def test_every_phase_restarts_the_pacers(monkeypatch):
    restarts = []
    monkeypatch.setattr(Pacer, "restart", lambda self: restarts.append(self))
    resolver = make_resolver({"a.example.com": {"A": "hit"}}, resolver_rtypes=["A"])
    resolver.resolve_all(["a.example.com"])
    assert len(restarts) == 2       # probing, resolving



# --- results the review found wrong (checkpoint L4, decisions K6 and K7) ---

def test_a_wildcard_check_the_trusted_resolvers_never_answer_is_failed_not_unverified():
    # the pool says guess.dwild doesn't exist, the trusted resolvers never answer: nothing said it exists, so it isn't
    # unverified (before the fix it was, with no records)
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "timeout"}})
    result = resolver.resolve_all(list(plan))
    assert result.unverified == []
    assert [(f.name, dns.rdatatype.to_text(f.rtype)) for f in result.failed] == [("guess.dwild.example.com", "A")]
    assert resolver.wildcard_checks == {"unanswered": 1}


def test_a_positive_the_trusted_resolvers_never_answer_is_still_unverified():
    plan = {"api.example.com": {"A": "hit"}}
    resolver = make_refereed_resolver(plan, {"api.example.com": {"A": "timeout"}}, resolver_rtypes=["A"], wildcard_detection=False)
    result = resolver.resolve_all(list(plan))
    assert [d.name for d in result.unverified] == ["api.example.com"] and result.failed == []


def test_a_stop_before_a_known_names_trusted_check_leaves_it_unchecked(signal_safety_net):
    # the pool says the known name is gone; the run stops at the first trusted query, before the check. Before the fix it was
    # counted as checked and ended up in no list at all
    plan = {"old.example.com": {"A": "nxdomain", "AAAA": "nxdomain"}}
    resolver = make_resolver(plan, wildcard_detection=False)
    resolver.engine = StopsOnTrusted(plan)
    resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
    resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
    result = resolver.resolve_all([], input_names=["old.example.com"])
    assert result.stop_reason == StopReason.INTERRUPTED
    assert (result.gone, result.failed, result.unverified, result.unchecked) == ([], [], [], 1)



def test_a_re_probe_is_not_judged_by_the_pacer():
    # the re-probe phase probes parents whose every round failed before: their lookups are counted, not decided on
    RecordingPacer.instances.clear()
    resolver = make_resolver({}, wildcards={"broken.example.com": {"A": "timeout"}}, resolver_rtypes=["A"])
    pacer = RecordingPacer(20, 1, report=lambda message: None)
    asyncio.run(resolver._probe_parent("b.broken.example.com", pacer, attempt=0, again=True))
    assert pacer.judged and not any(pacer.judged)
    asyncio.run(resolver._probe_parent("b.broken.example.com", pacer, attempt=0))      # a first probe is
    assert pacer.judged[-1] is True


def test_the_late_trusted_checks_are_marked_as_another_round():
    seen = []
    resolver = make_trusted_resolver({"known.example.com": {"A": "timeout"}}, {"known.example.com": {"A": "timeout"}},
                                     resolver_rtypes=["A"], wildcard_detection=False, resolver_max_attempts=1)
    real_round = resolver._name_round

    async def watching_round(item, *args):
        seen.append((item.confirming, item.again))
        return await real_round(item, *args)
    resolver._name_round = watching_round
    resolver.resolve_all([], input_names=["known.example.com"])
    assert (True, True) in seen         # the late check: through the trusted resolvers, and not judged


def test_the_re_probe_phase_marks_its_parents_as_another_round(tracked_pacers):
    calls = []
    real_probe = HuginnResolver._probe_parent

    async def watching_probe(self, parent, pacer=None, attempt=0, again=False):
        calls.append((parent, again))
        return await real_probe(self, parent, pacer, attempt=attempt, again=again)
    HuginnResolver._probe_parent = watching_probe
    try:
        broken_corner_run(broken_parents=2, good_parents=3, resolver_max_attempts=2)
    finally:
        HuginnResolver._probe_parent = real_probe
    assert ("b0.broken.example.com", True) in calls      # the re-probe
    assert ("p0.example.com", False) in calls            # the first probing
    assert ("p0.example.com", True) not in calls         # a parent that answered isn't probed again


def test_every_phase_restarts_the_trusted_resolvers_pacers_too(monkeypatch):
    restarts = []
    monkeypatch.setattr(TrustedResolvers, "restart", lambda self: restarts.append(self))
    resolver = make_trusted_resolver(all_hit(["a.p1.example.com"]), resolver_rtypes=["A"])
    resolver.resolve_all(["a.p1.example.com"])
    assert len(restarts) == 2       # probing, resolving



def test_a_name_that_had_a_pool_round_is_confirmed_even_if_its_last_round_went_straight_to_the_trusted_resolvers():
    # the name's earlier round came from the pool (only_trusted already False); the pool then emptied, so this round went
    # straight through the trusted resolvers. The earlier answer is still the pool's word: the name needs its confirmation
    from Huginn.HuginnResolver import LookupResult
    resolver = make_trusted_resolver({}, resolver_rtypes=["A"])

    async def straight_lookup(*args, **kwargs):
        return LookupResult(nxdomain=False, records=[DNSRecord("a.example.com", A, "192.0.2.1")], answered_types=[A], failed_types=[],
                            straight_from_trusted=True)
    resolver._lookup = straight_lookup
    item = PendingName(name="a.example.com", remaining_types={A: 1}, records=[], given_up={}, source=NameSource.GENERATED, only_trusted=False)
    results = ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[])
    progress = Progress(total=1, pacer=SimpleNamespace(lookups=0, unanswered=0))
    follow_up = asyncio.run(resolver._name_round(item, asyncio.Queue(), results, None, progress, None, None, None, None))
    assert follow_up is not None and follow_up.confirming
    assert item.only_trusted is False





# --- recording the liars (decision P1) ---

def test_every_contradicted_claim_is_recorded_as_a_lie():
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "dangling"}})
    result = resolver.resolve_all(list(plan))
    assert [(lie.server, lie.name, lie.claim) for lie in result.liars] == [("fake", "guess.dwild.example.com", "doesn't exist")]


def test_liars_are_counted_per_network_block_biggest_first():
    from Huginn.HuginnResolver import describe_liar_networks, network_block
    from Huginn.HuginnResults import Lie
    assert (network_block("162.159.45.254"), network_block("2001:db8:1::53"), network_block("fake")) == ("162.159.0.0/16", "2001:db8::/32", "fake")
    lies = [Lie("162.159.45.254", "a.example.com", "exists"), Lie("162.159.50.4", "b.example.com", "exists"),
            Lie("162.159.50.4", "c.example.com", "exists"),     # the same resolver twice: one liar
            Lie("172.64.38.14", "d.example.com", "exists")] + [Lie(f"192.0.{i}.1", "e.example.com", "exists") for i in range(6)]
    assert describe_liar_networks(lies) == "192.0.0.0/16: 6, 162.159.0.0/16: 2, 172.64.0.0/16: 1"
    assert describe_liar_networks(lies, top=2) == "192.0.0.0/16: 6, 162.159.0.0/16: 2 (and 1 more networks)"



def test_each_run_records_only_its_own_liars():
    plan = {"guess.dwild.example.com": {"A": "nxdomain"}}
    resolver = make_wildcard_checked_resolver(plan, {"guess.dwild.example.com": {"A": "dangling"}})
    results = []
    for _ in range(2):
        resolver.trusted = TrustedResolvers([TRUSTED], 1_000_000)
        resolver.engine.pool = ResolverPool.fixed(["fake"], 1_000_000)
        results.append(resolver.resolve_all(list(plan)))
    assert [len(result.liars) for result in results] == [1, 1]


# --- failures in unreachable zones (checkpoint Q1) ---

@pytest.mark.parametrize("unreachable, outcome, judged", [
    (True, "timeout", False),       # the zone answers nobody: its failure isn't judged
    (True, "hit", True),            # an answer from it still counts
    (False, "timeout", True),       # elsewhere a first try's failure is judged as before
])
def test_failures_under_an_unknown_parent_are_not_judged(unreachable, outcome, judged):
    plan = {"x.example.com": {"A": outcome}}
    resolver = make_trusted_resolver(plan, plan, resolver_rtypes=["A"])
    trusted_pacer = resolver.trusted.pacers[TRUSTED]
    pacer = RecordingPacer(20, 1, report=lambda message: None)
    asyncio.run(resolver._lookup("x.example.com", [A], pacer, trusted=True, unreachable=unreachable))
    assert pacer.judged == [judged]
    assert trusted_pacer.lookups == 1 and len(trusted_pacer.window) == (1 if judged else 0)


def test_a_run_marks_names_under_unknown_parents_as_unreachable(monkeypatch):
    seen = {}
    real_lookup = HuginnResolver._lookup

    async def watching_lookup(self, name, rtypes, pacer=None, attempt=0, trusted=False, again=False, unreachable=False):
        seen.setdefault(name, unreachable)
        return await real_lookup(self, name, rtypes, pacer, attempt, trusted, again, unreachable)
    monkeypatch.setattr(HuginnResolver, "_lookup", watching_lookup)
    resolver = make_resolver({"n.p0.example.com": {"A": "hit"}}, wildcards={"broken.example.com": {"A": "timeout"}}, resolver_rtypes=["A"],
                             resolver_max_attempts=1)
    resolver.resolve_all(["n.p0.example.com", "n.b0.broken.example.com"])
    assert seen["n.b0.broken.example.com"] is True and seen["n.p0.example.com"] is False


# --- unconfirmable claims in a run (checkpoints Q3 and D2) ---

def broken_zone_claims(names, threshold=3):
    # the pool ("fake") says each name exists; the trusted resolver never answers for them (an unreachable zone). The test's
    # pool is made here, not by the run, so the threshold is set on it directly
    plan = {name: {"A": "hit"} for name in names}
    resolver = make_refereed_resolver(plan, {name: {"A": "timeout"} for name in names}, resolver_rtypes=["A"], wildcard_detection=False,
                                      resolver_max_attempts=1)
    pool = resolver.engine.pool
    pool.unconfirmed_claims = threshold
    return resolver.resolve_all(names), resolver, pool


def test_a_resolver_whose_claims_nobody_can_confirm_is_dropped_and_its_names_discarded(capsys):
    names = [f"n{i}.example.com" for i in range(3)]
    result, resolver, pool = broken_zone_claims(names)
    assert pool.states["fake"].dropped_for == "unconfirmable"
    assert result.unverified == [] and resolver.discarded == 3
    assert ("unconfirmable: 1 resolvers dropped for 3 claims each that nobody could confirm; 3 unverified names discarded "
            "(only dropped resolvers vouched for them)") in capsys.readouterr().err


def test_names_a_resolver_still_in_the_pool_vouched_for_stay_unverified():
    names = [f"n{i}.example.com" for i in range(3)]
    result, resolver, pool = broken_zone_claims(names, threshold=5)
    assert not pool.states["fake"].dropped
    assert sorted(d.name for d in result.unverified) == names and resolver.discarded == 0



def test_a_run_gives_its_pool_the_unconfirmed_claims_setting(tmp_path, monkeypatch):
    from Huginn import HuginnResolver as module
    made = []
    real_pool = module.ResolverPool

    class Recording(real_pool):
        def __init__(self, *args, **kwargs):
            made.append(kwargs.get("unconfirmed_claims"))
            raise RuntimeError("stop here: only the construction matters")
    monkeypatch.setattr(module, "ResolverPool", Recording)
    path = tmp_path / "resolvers.txt"
    path.write_text("192.0.2.53\n")
    resolver = make_resolver({}, resolvers_path=path, pool_unconfirmed_claims=7)
    with pytest.raises(RuntimeError, match="stop here"):
        resolver.resolve_all(["a.example.com"])
    assert made == [7]


def test_a_name_with_one_claimant_still_trusted_stays_unverified():
    # two pool resolvers said it exists; only one of them was dropped (as unconfirmable): the other's word keeps it
    resolver = make_resolver({})
    pool = ResolverPool.fixed(["192.0.2.1", "192.0.2.2"], 10)
    pool.unconfirmed_claims = 1
    pool.unconfirmed("192.0.2.1")
    resolver.engine.pool = pool
    resolver.unconfirmed_claims = {"a.example.com": {"192.0.2.1", "192.0.2.2"}, "b.example.com": {"192.0.2.1"}}
    resolver.discarded = 0
    results = ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[],
                             unverified=[ResolvedDomain("a.example.com", NameSource.GENERATED, []), ResolvedDomain("b.example.com", NameSource.GENERATED, [])])
    resolver._discard_discredited_claims(results)
    assert [d.name for d in results.unverified] == ["a.example.com"] and resolver.discarded == 1


def test_the_trusted_resolvers_table_shows_their_failures_by_kind(recording_display):
    plan = {"a.example.com": {"A": "timeout"}}
    resolver = make_refereed_resolver(plan, {"a.example.com": {"A": "timeout"}}, resolver_rtypes=["A"], wildcard_detection=False,
                                      resolver_max_attempts=1)
    resolver.resolve_all(list(plan))
    sections = {section.title: section for section in recording_display[0][1].reported[2]}
    row = sections["Trusted resolvers"].rows[0]
    assert row[0] == TRUSTED and row[-1] == "1 no answer"
