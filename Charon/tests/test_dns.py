import asyncio
import time
import dns.message
import dns.rcode
import dns.rrset
import pytest
from Charon import CharonDNS
from Charon.CharonDNS import DnsChecker, in_own_zone, lookup, registrable_domain
from Charon.CharonResults import Candidate, Finding, Kind, Record

SCOPE = ["example.com"]


# --- names ---

@pytest.mark.parametrize("name, expected", [
    ("x.oldcdn-company.net", "oldcdn-company.net"),
    ("a.b.example.co.uk", "example.co.uk"),
    ("bucket.s3.amazonaws.com", "amazonaws.com"),
    ("co.uk", None),
])
def test_registrable_domain(name, expected):
    assert registrable_domain(name) == expected


def dangling(name, target, kind=Kind.DANGLING):
    records = [] if kind == Kind.DANGLING_WILDCARD else [Record(name, "CNAME", target)]
    return Candidate(name=name, source="input", kind=kind, records=records, target=target)


@pytest.mark.parametrize("candidate, scope, expected", [
    (dangling("shop.example.com", "gone.example.com"), SCOPE, True),                 # inside the scope
    (dangling("shop.example.com", "gone.example.net"), SCOPE, False),                # someone else's domain
    (dangling("shop.dev.example.com", "x.example.com", ), ["dev.example.com"], True),  # outside the scope, but the same registrable domain
    (dangling("*.dwild.example.com", "nothing.example.com", Kind.DANGLING_WILDCARD), SCOPE, True),
    (dangling("shop.example.com", "x.azurewebsites.net"), SCOPE, False),
    (dangling("shop.example.com", "x.example-cdn.net"), ["example.com", "example-cdn.net"], True),   # another domain, but in the scope
])
def test_own_zone(candidate, scope, expected):
    assert in_own_zone(candidate, scope) is expected


# --- the checks, with a stand-in for the lookups ---

def checker(answers, resolvers=("192.0.2.1",), concurrency=10):
    # answers: (name, type) -> "exists" / "failed"; everything else NXDOMAIN. Never sends a query
    checker = DnsChecker(list(resolvers), timeout=1, concurrency=concurrency, scope=SCOPE)
    checker.asked = []

    async def fake_lookup(name, rtype, resolver_ip, timeout, port=53):
        checker.asked.append((name, rtype, resolver_ip))
        return answers.get((name, rtype, resolver_ip), answers.get((name, rtype), "nxdomain"))
    return checker, fake_lookup


def run_check(monkeypatch, candidate, answers, **settings):
    dns_checker, fake = checker(answers, **settings)
    monkeypatch.setattr(CharonDNS, "lookup", fake)
    return asyncio.run(dns_checker.check(candidate)), dns_checker


def test_a_target_still_missing_under_a_free_domain(monkeypatch):
    check, used = run_check(monkeypatch, dangling("cdn.example.com", "x.oldcdn-company.net"), {})
    assert (check.target, check.domain, check.domain_status, check.own_zone) == ("nxdomain", "oldcdn-company.net", "unregistered", False)
    assert used.asked == [("x.oldcdn-company.net", "A", "192.0.2.1"), ("oldcdn-company.net", "NS", "192.0.2.1")]


def test_a_target_under_a_registered_domain(monkeypatch):
    check, _ = run_check(monkeypatch, dangling("app.example.com", "app.azurewebsites.net"), {("azurewebsites.net", "NS"): "exists"})
    assert check.domain_status == "registered"


def test_a_target_that_exists_now_needs_no_domain_check(monkeypatch):
    check, used = run_check(monkeypatch, dangling("app.example.com", "app.azurewebsites.net"), {("app.azurewebsites.net", "A"): "exists"})
    assert (check.target, check.domain_status) == ("exists", None)
    assert len(used.asked) == 1


def test_a_target_in_the_own_zone_needs_no_domain_check(monkeypatch):
    check, used = run_check(monkeypatch, dangling("dangling.example.com", "gone.example.com"), {})
    assert (check.target, check.own_zone, check.domain, check.domain_status) == ("nxdomain", True, "example.com", None)
    assert used.asked == [("gone.example.com", "A", "192.0.2.1")]


def test_a_failed_domain_lookup_is_failed_not_unregistered(monkeypatch):
    check, _ = run_check(monkeypatch, dangling("cdn.example.com", "x.oldcdn-company.net"), {("oldcdn-company.net", "NS"): "failed"})
    assert check.domain_status == "failed"


def test_a_failed_target_lookup_asks_nothing_more(monkeypatch):
    check, used = run_check(monkeypatch, dangling("cdn.example.com", "x.oldcdn-company.net"), {("x.oldcdn-company.net", "A"): "failed"})
    assert (check.target, check.domain_status) == ("failed", None)
    assert len(used.asked) == 1


def test_each_resolver_is_tried_in_turn_until_one_answers(monkeypatch):
    answers = {("x.provider.net", "A", "192.0.2.1"): "failed", ("x.provider.net", "A", "192.0.2.2"): "exists"}
    check, used = run_check(monkeypatch, dangling("cdn.example.com", "x.provider.net"), answers, resolvers=("192.0.2.1", "192.0.2.2", "192.0.2.3"))
    assert check.target == "exists"
    assert [resolver for _, _, resolver in used.asked] == ["192.0.2.1", "192.0.2.2"]


def test_when_every_resolver_fails_the_lookup_failed(monkeypatch):
    check, used = run_check(monkeypatch, dangling("cdn.example.com", "x.provider.net"), {("x.provider.net", "A"): "failed"}, resolvers=("192.0.2.1", "192.0.2.2"))
    assert check.target == "failed" and used.lookups == 2


def test_check_all_fills_in_dangling_candidates_only(monkeypatch):
    dns_checker, fake = checker({})
    monkeypatch.setattr(CharonDNS, "lookup", fake)
    resolves = Candidate(name="docs.example.com", source="input", kind=Kind.RESOLVES, records=[Record("docs.example.com", "CNAME", "x.github.io")], target="x.github.io")
    findings = [Finding(candidate=dangling("a.example.com", "x.provider.net")), Finding(candidate=resolves),
                Finding(candidate=dangling("*.dwild.example.com", "y.provider.net", Kind.DANGLING_WILDCARD))]
    dns_checker.run(findings)
    assert [f.dns is not None for f in findings] == [True, False, True]


def test_at_most_dns_concurrency_lookups_wait_at_once(monkeypatch):
    dns_checker = DnsChecker(["192.0.2.1"], timeout=1, concurrency=3, scope=SCOPE)
    waiting = []
    most = []

    async def slow_lookup(name, rtype, resolver_ip, timeout, port=53):
        waiting.append(name)
        most.append(len(waiting))
        await asyncio.sleep(0.01)
        waiting.remove(name)
        return "exists"

    monkeypatch.setattr(CharonDNS, "lookup", slow_lookup)
    dns_checker.run([Finding(candidate=dangling(f"n{i}.example.com", f"t{i}.provider.net")) for i in range(10)])
    assert max(most) == 3


# --- lookup itself, against a stub DNS server on this machine ---

class StubDns(asyncio.DatagramProtocol):
    """Answers on 127.0.0.1 (a random port, never 53) by name: "nxdomain", "noanswer" (the name exists, no records of
    the type), "servfail", "silent" (no answer at all), anything else: an A record 192.0.2.1 or an NS record."""

    def __init__(self, behaviour):
        self.behaviour = behaviour

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        query = dns.message.from_wire(data)
        question = query.question[0]
        what = self.behaviour.get(question.name.to_text().rstrip("."), "answer")
        if what == "silent":
            return
        response = dns.message.make_response(query)
        if what == "nxdomain":
            response.set_rcode(dns.rcode.NXDOMAIN)
        elif what == "servfail":
            response.set_rcode(dns.rcode.SERVFAIL)
        elif what == "answer":
            value = "ns1.provider.net." if question.rdtype == dns.rdatatype.NS else "192.0.2.1"
            response.answer.append(dns.rrset.from_text(question.name, 60, "IN", question.rdtype, value))
        self.transport.sendto(response.to_wire(), address)


def ask_stub(behaviour, name, rtype="A", timeout=0.5):
    async def go():
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: StubDns(behaviour), local_addr=("127.0.0.1", 0))
        try:
            port = transport.get_extra_info("sockname")[1]
            return await lookup(name, rtype, "127.0.0.1", timeout, port=port)
        finally:
            transport.close()
    return asyncio.run(go())


@pytest.mark.parametrize("what, expected", [("nxdomain", "nxdomain"), ("noanswer", "exists"), ("answer", "exists"), ("servfail", "failed")])
def test_lookup_reads_each_kind_of_answer(what, expected):
    assert ask_stub({"x.provider.net": what}, "x.provider.net") == expected


def test_a_resolver_that_never_answers_fails_after_the_timeout():
    started = time.monotonic()
    assert ask_stub({"x.provider.net": "silent"}, "x.provider.net", timeout=0.3) == "failed"
    assert time.monotonic() - started < 2


def test_lookup_asks_ns_records_too():
    assert ask_stub({}, "provider.net", "NS") == "exists"


def test_the_test_guard_is_not_swallowed_as_a_failed_lookup():
    # a real resolver would be off this machine: the guard (conftest.py) refuses it, and lookup lets that through
    # instead of reporting "failed", so a test can never quietly depend on real DNS. 192.0.2.53 reaches nothing anyway
    with pytest.raises(AssertionError, match="a test tried to send a real DNS query"):
        asyncio.run(lookup("guard-check.invalid", "A", "192.0.2.53", 0.5))
