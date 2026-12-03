import asyncio
import pytest
import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.exception
import dns.rrset
import ProteusResolver as resolver_module
from ProteusConfig import ProteusConfig
from ProteusResolver import ProteusResolver, DNSRecord, PendingName, ResolverResult

# These tests never send DNS traffic: every ProteusResolver gets a FakeResolver instead of
# the real dns.asyncresolver.Resolver. The fake builds the same objects dnspython would
# (a real dns.resolver.Answer, real exceptions carrying a real response).

A = dns.rdatatype.RdataType.A
AAAA = dns.rdatatype.RdataType.AAAA
CNAME = dns.rdatatype.RdataType.CNAME
MX = dns.rdatatype.RdataType.MX

MAX = resolver_module.MAX_ATTEMPTS
TARGET = "target.example.net"   # where every CNAME in these tests points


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


class FakeResolver:
    """Stands in for dns.asyncresolver.Resolver.

    plan maps a name to {type: outcome}, e.g. {"A": "hit", "AAAA": ["timeout", "hit"]}.
    An outcome can be one kind (the same every time) or a list with one kind per attempt;
    the last kind in a list repeats. Names not in the plan use default.
    A type missing from a name's plan fails the test if it is asked anyway.
    Every call is recorded in asked as (name, type text), so tests can check what was sent.
    """

    def __init__(self, plan=None, default=None, delay=0.0):
        self.plan = plan or {}
        self.default = default if default is not None else {"A": "nxdomain"}
        self.delay = delay
        self.asked = []
        self.attempts = {}
        self.in_flight = 0
        self.max_in_flight = 0

    async def resolve(self, name, rtype):
        rtype = dns.rdatatype.to_text(rtype) if isinstance(rtype, dns.rdatatype.RdataType) else rtype
        self.asked.append((name, rtype))
        attempt = self.attempts.get((name, rtype), 0)
        self.attempts[(name, rtype)] = attempt + 1
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            kinds = self.plan.get(name, self.default)
            if rtype not in kinds:
                raise AssertionError(f"{rtype} for {name} should not have been asked")
            kind = kinds[rtype]
            if isinstance(kind, list):
                kind = kind[min(attempt, len(kind) - 1)]
            result = outcome(kind, name, rtype)
        finally:
            self.in_flight -= 1
        if isinstance(result, Exception):
            raise result
        return result


def make_resolver(plan=None, default=None, delay=0.0):
    # known_path is required by the config, but the resolver never reads it
    resolver = ProteusResolver(ProteusConfig(known_path="unused"))
    resolver.resolver = FakeResolver(plan, default, delay)
    return resolver


def lookup(kinds, rtypes=(A, AAAA), name="x.example.com"):
    resolver = make_resolver({name: kinds})
    result = asyncio.run(resolver._lookup(name, list(rtypes)))
    return result, [rtype for _, rtype in resolver.resolver.asked]


def resolve(plan, default=None):
    resolver = make_resolver(plan, default)
    result = resolver.resolve_all(list(plan))
    return result, resolver.resolver


def asked_for(fake, name):
    return [rtype for asked_name, rtype in fake.asked if asked_name == name]


def failed_set(result):
    return {(f.name, f.rtype, f.fails) for f in result.failed}


def rtypes(records):
    return [record.rtype for record in records]


def empty_results():
    return ResolverResult(resolved=[], exist_without_ip=[], wildcards=[], failed=[])


def pending(records=(), answered=False, given_up=None, name="x.example.com"):
    return PendingName(name=name, remaining_types={}, records=list(records),
                       given_up=dict(given_up or {}), answered=answered)


def ip_record(rtype=A, value="192.0.2.1"):
    return DNSRecord(owner="x.example.com", rtype=rtype, value=value)


# --- Setting up ---

def test_resolver_gets_the_timeout_settings():
    resolver = ProteusResolver(ProteusConfig(known_path="unused"))
    assert resolver.resolver.timeout == resolver_module.TIMEOUT
    assert resolver.resolver.lifetime == resolver_module.LIFETIME


def test_lifetime_is_not_shorter_than_one_timeout():
    # lifetime caps the whole resolve() call, so a lifetime below one timeout would cut every retry short
    assert resolver_module.LIFETIME >= resolver_module.TIMEOUT


def test_default_types_start_with_a_and_include_aaaa():
    # the first type is the existence check: if it fails, the others are skipped
    assert resolver_module.DEFAULT_RTYPES[0] == A
    assert AAAA in resolver_module.DEFAULT_RTYPES


def test_default_types_are_rdatatypes_not_strings():
    # "A" == RdataType.A is False, so a string here would never match the types _lookup reports
    assert all(isinstance(rtype, dns.rdatatype.RdataType) for rtype in resolver_module.DEFAULT_RTYPES)


def test_every_type_gets_at_least_one_attempt():
    assert MAX >= 1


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
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert results.resolved[0].records == [ip_record(A)]
    assert results.exist_without_ip == []


def test_finalize_counts_an_aaaa_record_as_an_ip():
    results = empty_results()
    item = pending([ip_record(AAAA, "2001:db8::1")], answered=True)
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.example.com"]


@pytest.mark.parametrize("records", [
    [],
    [DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET)],
    [DNSRecord(owner="x.example.com", rtype=MX, value="10 mail.example.com")],
])
def test_finalize_puts_an_answered_name_without_ip_in_exist_without_ip(records):
    # a CNAME (or any other record) is not an IP: records being non-empty must not make it a hit
    results = empty_results()
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(pending(records, answered=True), results)
    assert results.resolved == []
    assert [d.name for d in results.exist_without_ip] == ["x.example.com"]
    assert results.exist_without_ip[0].records == records


def test_finalize_puts_a_never_answered_name_in_neither_list():
    results = empty_results()
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(pending(given_up={A: MAX}), results)
    assert results.resolved == []
    assert results.exist_without_ip == []


def test_finalize_reports_each_given_up_type_with_its_own_count():
    results = empty_results()
    item = pending(given_up={A: MAX, AAAA: 1})
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(item, results)
    assert failed_set(results) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1)}


def test_finalize_reports_failures_for_resolved_names_too():
    results = empty_results()
    item = pending([ip_record(A)], answered=True, given_up={AAAA: MAX})
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(item, results)
    assert [d.name for d in results.resolved] == ["x.example.com"]
    assert failed_set(results) == {("x.example.com", AAAA, MAX)}


def test_finalize_without_given_up_types_reports_no_failures():
    results = empty_results()
    ProteusResolver(ProteusConfig(known_path="unused"))._finalize(pending([ip_record(A)], answered=True), results)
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


def test_wildcards_stay_empty_until_wildcard_detection_exists():
    assert resolve_mixed().wildcards == []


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


def test_retries_go_to_the_back_of_the_queue(monkeypatch):
    # with one worker the order of queries is the order of the queue
    monkeypatch.setattr(resolver_module, "WORKERS", 1)
    plan = {
        "flaky.example.com": {"A": ["timeout", "hit"], "AAAA": "noanswer"},
        "b.example.com":     {"A": "hit", "AAAA": "noanswer"},
        "c.example.com":     {"A": "hit", "AAAA": "noanswer"},
    }
    _, fake = resolve(plan)
    assert fake.asked == [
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


def test_last_round_gives_every_remaining_type_one_try(monkeypatch):
    # AAAA fails first in the last round, which skips MX; MX must still get its own try
    monkeypatch.setattr(resolver_module, "DEFAULT_RTYPES", [A, AAAA, MX])
    plan = {"x.example.com": {"A": "timeout", "AAAA": "timeout", "MX": "timeout"}}
    result, fake = resolve(plan)
    assert asked_for(fake, "x.example.com") == ["A"] * MAX + ["AAAA", "MX"]
    assert failed_set(result) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1), ("x.example.com", MX, 1)}


def test_an_answer_in_the_last_round_means_the_name_exists(monkeypatch):
    monkeypatch.setattr(resolver_module, "DEFAULT_RTYPES", [A, AAAA, MX])
    plan = {"x.example.com": {"A": "timeout", "AAAA": "timeout", "MX": "hit"}}
    result, _ = resolve(plan)
    assert [d.name for d in result.exist_without_ip] == ["x.example.com"]
    assert rtypes(result.exist_without_ip[0].records) == [MX]
    assert failed_set(result) == {("x.example.com", A, MAX), ("x.example.com", AAAA, 1)}


def test_last_round_only_starts_when_the_first_type_gives_up(monkeypatch):
    # A answers, AAAA dies: MX must still be asked normally, and AAAA keeps all its attempts
    monkeypatch.setattr(resolver_module, "DEFAULT_RTYPES", [A, AAAA, MX])
    plan = {"x.example.com": {"A": "hit", "AAAA": "timeout", "MX": "noanswer"}}
    result, fake = resolve(plan)
    asked = asked_for(fake, "x.example.com")
    assert asked.count("AAAA") == MAX
    assert asked.count("MX") == 1
    assert failed_set(result) == {("x.example.com", AAAA, MAX)}


def test_names_do_not_share_retry_state():
    # each name needs its own remaining_types dict; a shared one would mix up the counts
    plan = {}
    for i in range(resolver_module.WORKERS + 5):
        plan[f"dead{i}.example.com"] = {"A": "timeout", "AAAA": "timeout"}
        plan[f"ok{i}.example.com"] = {"A": "hit", "AAAA": "noanswer"}
    result, fake = resolve(plan)
    for name in plan:
        if name.startswith("dead"):
            assert asked_for(fake, name) == ["A"] * MAX + ["AAAA"], name
        else:
            assert asked_for(fake, name) == ["A", "AAAA"], name
    assert len(result.resolved) == resolver_module.WORKERS + 5
    assert len(result.failed) == 2 * (resolver_module.WORKERS + 5)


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
    names = [f"n{i}.example.com" for i in range(resolver_module.WORKERS * 5 + 3)]
    resolver = make_resolver(default={"A": "hit", "AAAA": "noanswer"})
    result = resolver.resolve_all(names)
    assert sorted(d.name for d in result.resolved) == sorted(names)
    asked_a = [name for name, rtype in resolver.resolver.asked if rtype == "A"]
    assert sorted(asked_a) == sorted(names)


def test_empty_input_gives_an_empty_result():
    result = make_resolver().resolve_all([])
    assert (result.resolved, result.exist_without_ip, result.wildcards, result.failed) == ([], [], [], [])


def test_accepts_any_iterable_of_names():
    # the Permutator hands over a set
    result = make_resolver(default={"A": "hit", "AAAA": "noanswer"}).resolve_all({"a.example.com", "b.example.com"})
    assert {d.name for d in result.resolved} == {"a.example.com", "b.example.com"}


def test_lookups_run_concurrently_but_never_above_the_worker_count():
    names = [f"n{i}.example.com" for i in range(resolver_module.WORKERS * 3)]
    resolver = make_resolver(default={"A": "hit", "AAAA": "noanswer"}, delay=0.01)
    resolver.resolve_all(names)
    assert resolver.resolver.max_in_flight == resolver_module.WORKERS


def resolve_with_deadline(resolver, names, seconds=5):
    # same as resolve_all, but a hang (e.g. every worker died) fails the test instead of freezing pytest
    return asyncio.run(asyncio.wait_for(resolver._resolve_all_async(names), timeout=seconds))


def test_one_broken_name_does_not_stop_the_run(capsys):
    # the worker reports the bug and keeps going; without that, join() would hang once every worker died
    plan = {f"n{i}.example.com": {"A": "hit", "AAAA": "noanswer"} for i in range(resolver_module.WORKERS * 2)}
    plan["broken.example.com"] = {"A": "bug"}
    result = resolve_with_deadline(make_resolver(plan), list(plan))
    assert len(result.resolved) == len(plan) - 1
    assert "broken.example.com" in capsys.readouterr().out


def test_a_bug_on_every_name_still_finishes(capsys):
    # more broken names than workers: if a bug killed its worker, join() would hang here
    names = [f"n{i}.example.com" for i in range(resolver_module.WORKERS * 2)]
    result = resolve_with_deadline(make_resolver(default={"A": "bug"}), names)
    assert result.resolved == []
    assert capsys.readouterr().out.count("worker failed") == len(names)
