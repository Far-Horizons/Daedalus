import re
import asyncio
import struct
import time
import dns.asyncresolver
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import pytest
from Huginn import HuginnBench
from Huginn.HuginnBench import (StubServer, build_response, bench_names, bench_huginn, bench_dnspython, point_at_stub,
                                format_table, BenchResult, BENCH_PARENT, HIT_PREFIX)
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnResolver import HuginnResolver

# Everything here talks to a stub DNS server on 127.0.0.1 (allowed by the guard in conftest.py: it never leaves the machine).


# --- build_response: the stub's answers, checked by parsing them with dnspython ---

def respond(name, rtype="A", query_id=4242):
    query = dns.message.make_query(name, rtype)
    query.id = query_id
    return dns.message.from_wire(build_response(query.to_wire()))


def test_an_unknown_name_gets_nxdomain_with_the_question_echoed():
    response = respond("nope.example.com")
    assert response.rcode() == dns.rcode.NXDOMAIN
    assert response.id == 4242
    assert [q.to_text() for q in response.question] == ["nope.example.com. IN A"]
    assert response.answer == []


def test_a_hit_gets_its_a_record():
    response = respond(f"{HIT_PREFIX}7.example.com")
    assert response.rcode() == dns.rcode.NOERROR
    assert [(rrset.name.to_text(), rrset.rdtype, [r.to_text() for r in rrset]) for rrset in response.answer] == \
        [(f"{HIT_PREFIX}7.example.com.", dns.rdatatype.A, ["192.0.2.1"])]


def test_a_hit_has_no_aaaa():
    response = respond(f"{HIT_PREFIX}7.example.com", "AAAA")
    assert (response.rcode(), response.answer) == (dns.rcode.NOERROR, [])


def test_the_response_is_marked_as_an_answer_and_keeps_recursion_desired():
    flags = struct.unpack("!H", build_response(dns.message.make_query("x.example.com", "A").to_wire())[2:4])[0]
    assert flags & 0x8000 and flags & 0x0100     # QR and RD


@pytest.mark.parametrize("junk", [b"", b"\x00" * 11, b"\x00" * 12, b"\x00" * 12 + b"\x05abc"])
def test_junk_gets_no_answer(junk):
    assert build_response(junk) is None


# --- StubServer: real round trips over UDP ---

def ask(port, name, rtype="A", timeout=2.0):
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.port = port
    resolver.timeout = resolver.lifetime = timeout
    return asyncio.run(resolver.resolve(name, rtype))


def test_the_stub_answers_and_counts():
    with StubServer() as stub:
        assert [r.to_text() for r in ask(stub.port, f"{HIT_PREFIX}1.example.com")] == ["192.0.2.1"]
        with pytest.raises(dns.resolver.NXDOMAIN):
            ask(stub.port, "nope.example.com")
    assert stub.counts == {"received": 2, "answered": 2, "dropped": 0, "tcp": 0}


def test_a_stub_with_full_loss_answers_nothing():
    with StubServer(loss=1.0) as stub:
        with pytest.raises(dns.exception.Timeout):
            ask(stub.port, "nope.example.com", timeout=0.2)
    assert stub.counts["dropped"] >= 1 and stub.counts["answered"] == 0


def test_a_stub_with_a_delay_answers_late():
    with StubServer(delay=0.3) as stub:
        start = time.perf_counter()
        with pytest.raises(dns.resolver.NXDOMAIN):
            ask(stub.port, "nope.example.com")
        assert time.perf_counter() - start >= 0.3


# --- the names ---

def test_bench_names_has_the_right_count_and_hits():
    names, expected = bench_names(1000, 0.05)
    assert len(names) == len(set(names)) == 1000
    assert len(expected) == 50 and expected <= set(names)
    assert all(name.endswith("." + BENCH_PARENT) for name in names)


def test_bench_names_are_the_same_every_time():
    assert bench_names(100, 0.1) == bench_names(100, 0.1)


# --- point_at_stub ---

def test_point_at_stub_asks_only_the_stub_with_the_configs_timeout():
    resolver = HuginnResolver(HuginnConfig(scope=["example.com"], resolver_timeout=1.5))
    point_at_stub(resolver, 5300)
    assert (resolver.engine.servers, resolver.engine.port, resolver.engine.timeout) == (["127.0.0.1"], 5300, 1.5)


def test_point_at_stub_refuses_port_53():
    with pytest.raises(RuntimeError, match="other than 53"):
        point_at_stub(HuginnResolver(HuginnConfig(scope=["example.com"])), 53)


# --- the benchmarks themselves (small) ---

@pytest.fixture(scope="module")
def small_names():
    return bench_names(300, 0.1)


def test_bench_huginn_finds_every_hit(small_names):
    names, expected = small_names
    result = bench_huginn(names, expected, workers=20)
    assert (result.mode, result.names, result.found, result.expected, result.failed) == ("huginn", 300, 30, 30, 0)
    # every name is asked at least once (a hit twice: A and AAAA), plus the wildcard probes of the one parent
    assert result.queries >= 300 + 30
    assert result.names_per_second > 0


def test_bench_dnspython_finds_every_hit(small_names):
    names, expected = small_names
    result = bench_dnspython(names, expected, concurrency=20)
    assert (result.mode, result.found, result.failed, result.queries) == ("dnspython", 30, 0, 300)


def test_bench_huginn_reports_failures_under_full_loss():
    # short timeouts, or every lookup would wait the full 2 seconds
    names, expected = bench_names(5, 0.0)
    result = bench_huginn(names, expected, workers=5, loss=1.0, wildcard_detection=False, resolver_timeout=0.05, retry_cooldown=0)
    assert (result.found, result.failed) == (0, 5)
    # every name: A asked resolver_max_attempts (3) times, then the last round gives AAAA one try
    assert result.queries == 5 * (3 + 1)


def test_format_table_has_a_header_and_a_row_per_result():
    rows = [BenchResult("huginn", 20, 0, 0.0, 100, 0.5, 120, 1, 1, 0), BenchResult("dnspython", 20, 20, 0.1, 100, 0.25, 100, 1, 1, 0)]
    lines = format_table(rows).splitlines()
    assert lines[0].split()[:3] == ["mode", "in", "flight"]
    assert len(lines) == 4
    assert lines[2].split()[0] == "huginn" and "200" in lines[2].split()     # 100 names in 0.5 s
    assert "10%" in lines[3]


def test_main_runs_and_prints_the_table(capsys):
    HuginnBench.main(["--names", "100", "--in-flight", "10", "--delay-ms", "0", "--modes", "dnspython"])
    out = capsys.readouterr().out
    assert "100 names, 1 of them exist" in out
    lines = out.strip().splitlines()
    assert lines[-2].split()[0] == "dnspython"
    assert re.fullmatch(r"peak memory of this benchmark: [\d,]+ MB \(the whole process, every row; run one --names size at a time for a clear number\)", lines[-1])


def test_peak_memory_is_this_processs_peak_in_mb():
    import resource
    assert HuginnBench.peak_memory_mb() == resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024 > 10
