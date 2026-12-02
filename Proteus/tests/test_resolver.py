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
from ProteusResolver import ProteusResolver, DNSRecord, LookupStatus

# These tests never send DNS traffic: every ProteusResolver gets a FakeResolver instead of
# the real dns.asyncresolver.Resolver. The fake builds the same objects dnspython would
# (a real dns.resolver.Answer, real exceptions carrying a real response).

A = dns.rdatatype.RdataType.A
AAAA = dns.rdatatype.RdataType.AAAA
CNAME = dns.rdatatype.RdataType.CNAME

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


def ip_for(rtype, last=1):
    return f"192.0.2.{last}" if rtype == "A" else f"2001:db8::{last}"


def outcome(kind, name, rtype):
    """Return what resolve() should give back (an Answer) or raise (an exception) for one query."""
    fqdn = name if name.endswith(".") else name + "."
    target = TARGET + "."
    if kind == "hit":
        response = make_response(fqdn, rtype, [(fqdn, rtype, ip_for(rtype))])
    elif kind == "multi_hit":
        response = make_response(fqdn, rtype, [(fqdn, rtype, ip_for(rtype, 1)), (fqdn, rtype, ip_for(rtype, 2))])
    elif kind == "chain_hit":
        response = make_response(fqdn, rtype, [(fqdn, "CNAME", target), (target, rtype, ip_for(rtype))])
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

    plan maps a name to (A outcome, AAAA outcome). Names not in the plan use default.
    Every call is recorded in asked, so tests can check which queries were sent.
    """

    def __init__(self, plan=None, default=("nxdomain", None), delay=0.0):
        self.plan = plan or {}
        self.default = default
        self.delay = delay
        self.asked = []
        self.in_flight = 0
        self.max_in_flight = 0

    async def resolve(self, name, rtype):
        self.asked.append((name, rtype))
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            a_kind, aaaa_kind = self.plan.get(name, self.default)
            kind = a_kind if rtype == "A" else aaaa_kind
            if kind is None:
                raise AssertionError(f"{rtype} for {name} should not have been asked")
            result = outcome(kind, name, rtype)
        finally:
            self.in_flight -= 1
        if isinstance(result, Exception):
            raise result
        return result


def make_resolver(plan=None, default=("nxdomain", None), delay=0.0):
    # known_path is required by the config, but the resolver never reads it
    resolver = ProteusResolver(ProteusConfig(known_path="unused"))
    resolver.resolver = FakeResolver(plan, default, delay)
    return resolver


def lookup(plan_a, plan_aaaa, name="x.example.com"):
    resolver = make_resolver({name: (plan_a, plan_aaaa)})
    result = asyncio.run(resolver._lookup(name))
    return result, resolver.resolver.asked


def rtypes(records):
    return [record.rtype for record in records]


# --- Setting up ---

def test_resolver_gets_the_timeout_settings():
    resolver = ProteusResolver(ProteusConfig(known_path="unused"))
    assert resolver.resolver.timeout == resolver_module.TIMEOUT
    assert resolver.resolver.lifetime == resolver_module.LIFETIME


def test_lifetime_is_not_shorter_than_one_timeout():
    # lifetime caps the whole resolve() call, so a lifetime below one timeout would cut every retry short
    assert resolver_module.LIFETIME >= resolver_module.TIMEOUT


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

# (A outcome, AAAA outcome, expected status, expected failed types, expected record types)
LOOKUP_TABLE = [
    ("hit",      "hit",      LookupStatus.HIT,      [],     [A, AAAA]),
    ("hit",      "noanswer", LookupStatus.HIT,      [],     [A]),
    ("hit",      "timeout",  LookupStatus.HIT,      [AAAA], [A]),
    ("hit",      "servfail", LookupStatus.HIT,      [AAAA], [A]),
    ("hit",      "nxdomain", LookupStatus.HIT,      [],     [A]),
    ("noanswer", "hit",      LookupStatus.HIT,      [],     [AAAA]),
    ("noanswer", "noanswer", LookupStatus.NO_IP,    [],     []),
    ("noanswer", "timeout",  LookupStatus.NO_IP,    [AAAA], []),
    ("noanswer", "nxdomain", LookupStatus.NO_IP,    [],     []),
]


@pytest.mark.parametrize("a, aaaa, status, failed, record_types", LOOKUP_TABLE)
def test_lookup_table(a, aaaa, status, failed, record_types):
    result, asked = lookup(a, aaaa)
    assert result.status == status
    assert result.failed_types == failed
    assert rtypes(result.records) == record_types
    assert [rtype for _, rtype in asked] == ["A", "AAAA"]


def test_nxdomain_on_a_skips_aaaa():
    # None as the AAAA outcome makes the fake fail the test if AAAA is asked anyway
    result, asked = lookup("nxdomain", None)
    assert result.status == LookupStatus.NXDOMAIN
    assert result.records == []
    assert result.failed_types == []
    assert [rtype for _, rtype in asked] == ["A"]


@pytest.mark.parametrize("a", ["timeout", "lifetime_timeout", "servfail"])
def test_failure_on_a_gives_failed_and_skips_aaaa(a):
    result, asked = lookup(a, None)
    assert result.status == LookupStatus.FAILED
    assert result.records == []
    assert result.failed_types == [A]
    assert [rtype for _, rtype in asked] == ["A"]


def test_aaaa_failure_does_not_throw_away_the_a_records():
    result, _ = lookup("hit", "timeout")
    assert result.records == [DNSRecord(owner="x.example.com", rtype=A, value="192.0.2.1")]


def test_lookup_keeps_every_ip_of_a_name():
    result, _ = lookup("multi_hit", "noanswer")
    assert sorted(r.value for r in result.records) == ["192.0.2.1", "192.0.2.2"]


# --- _lookup: CNAME chains ---

def test_chain_hit_keeps_the_cname_before_the_ip():
    result, _ = lookup("chain_hit", "noanswer")
    assert result.status == LookupStatus.HIT
    assert result.records == [
        DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET),
        DNSRecord(owner=TARGET, rtype=A, value="192.0.2.1"),
    ]


def test_chain_is_not_duplicated_when_a_and_aaaa_both_carry_it():
    result, _ = lookup("chain_hit", "chain_hit")
    assert rtypes(result.records) == [CNAME, A, AAAA]


def test_chain_without_an_ip_is_no_ip_not_hit():
    # a CNAME to a name without A/AAAA must not count as a hit just because records isn't empty
    result, _ = lookup("chain_noanswer", "chain_noanswer")
    assert result.status == LookupStatus.NO_IP
    assert result.records == [DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET)]


def test_chain_from_a_noanswer_is_kept_when_aaaa_fails():
    # here only the A response carries the chain, so it has to come out of the NoAnswer exception
    result, _ = lookup("chain_noanswer", "timeout")
    assert result.status == LookupStatus.NO_IP
    assert result.records == [DNSRecord(owner="x.example.com", rtype=CNAME, value=TARGET)]
    assert result.failed_types == [AAAA]


def test_chain_from_aaaa_only_is_kept():
    result, _ = lookup("noanswer", "chain_hit")
    assert result.status == LookupStatus.HIT
    assert rtypes(result.records) == [CNAME, AAAA]


# --- _lookup: only DNS exceptions are caught ---

def test_lookup_does_not_hide_unexpected_errors():
    # a bug must surface instead of quietly becoming FAILED for every name
    resolver = make_resolver({"x.example.com": ("bug", None)})
    with pytest.raises(ValueError):
        asyncio.run(resolver._lookup("x.example.com"))


# --- resolve_all: sorting the results ---

MIXED_PLAN = {
    "hit.example.com":     ("hit", "hit"),
    "chain.example.com":   ("chain_hit", "noanswer"),
    "noip.example.com":    ("noanswer", "noanswer"),
    "gone.example.com":    ("nxdomain", None),
    "dead.example.com":    ("timeout", None),
    "halfdead.example.com": ("hit", "timeout"),
}


def resolve_mixed():
    resolver = make_resolver(MIXED_PLAN)
    return resolver.resolve_all(list(MIXED_PLAN))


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
    assert {(f.name, f.rtype, f.fails) for f in result.failed} == {
        ("dead.example.com", A, 1),
        ("halfdead.example.com", AAAA, 1),
    }


def test_a_name_can_be_resolved_and_failed_at_the_same_time():
    # A hit + AAAA timeout: the name is a hit, and the AAAA query still needs a retry later
    result = resolve_mixed()
    assert "halfdead.example.com" in {d.name for d in result.resolved}
    assert "halfdead.example.com" in {f.name for f in result.failed}


def test_resolved_domain_carries_its_records():
    result = resolve_mixed()
    chain = next(d for d in result.resolved if d.name == "chain.example.com")
    assert rtypes(chain.records) == [CNAME, A]


def test_wildcards_stay_empty_until_wildcard_detection_exists():
    assert resolve_mixed().wildcards == []


# --- resolve_all: the queue and the workers ---

def test_every_name_is_looked_up_once():
    names = [f"n{i}.example.com" for i in range(resolver_module.WORKERS * 5 + 3)]
    resolver = make_resolver(default=("hit", "noanswer"))
    result = resolver.resolve_all(names)
    assert sorted(d.name for d in result.resolved) == sorted(names)
    asked_a = [name for name, rtype in resolver.resolver.asked if rtype == "A"]
    assert sorted(asked_a) == sorted(names)


def test_empty_input_gives_an_empty_result():
    result = make_resolver().resolve_all([])
    assert (result.resolved, result.exist_without_ip, result.wildcards, result.failed) == ([], [], [], [])


def test_accepts_any_iterable_of_names():
    # the Permutator hands over a set
    result = make_resolver(default=("hit", "noanswer")).resolve_all({"a.example.com", "b.example.com"})
    assert {d.name for d in result.resolved} == {"a.example.com", "b.example.com"}


def test_lookups_run_concurrently_but_never_above_the_worker_count():
    names = [f"n{i}.example.com" for i in range(resolver_module.WORKERS * 3)]
    resolver = make_resolver(default=("hit", "noanswer"), delay=0.01)
    resolver.resolve_all(names)
    assert resolver.resolver.max_in_flight == resolver_module.WORKERS


def resolve_with_deadline(resolver, names, seconds=5):
    # same as resolve_all, but a hang (e.g. every worker died) fails the test instead of freezing pytest
    return asyncio.run(asyncio.wait_for(resolver._resolve_all_async(names), timeout=seconds))


def test_one_broken_name_does_not_stop_the_run(capsys):
    # the worker reports the bug and keeps going; without that, join() would hang once every worker died
    plan = {f"n{i}.example.com": ("hit", "noanswer") for i in range(resolver_module.WORKERS * 2)}
    plan["broken.example.com"] = ("bug", None)
    result = resolve_with_deadline(make_resolver(plan), list(plan))
    assert len(result.resolved) == len(plan) - 1
    assert "broken.example.com" in capsys.readouterr().out


def test_a_bug_on_every_name_still_finishes(capsys):
    # more broken names than workers: if a bug killed its worker, join() would hang here
    names = [f"n{i}.example.com" for i in range(resolver_module.WORKERS * 2)]
    result = resolve_with_deadline(make_resolver(default=("bug", None)), names)
    assert result.resolved == []
    assert capsys.readouterr().out.count("worker failed") == len(names)
