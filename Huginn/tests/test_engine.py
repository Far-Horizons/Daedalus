import asyncio
import time
import dns.message
import dns.rdatatype
import dns.resolver
import pytest
from Huginn.HuginnBench import StubServer, DANGLING_TARGET
from Huginn.HuginnEngine import HuginnEngine, Outcome, EngineResult

# The engine against the stub DNS server on 127.0.0.1 (allowed by the guard in conftest.py: it never leaves the machine).
# The stub's names: hit-* exists (A 192.0.2.1), fail-* SERVFAIL, dangle-* a CNAME into nothing, big-* truncated over
# UDP and whole over TCP, forge-* first a forged answer then the real NXDOMAIN, anything else NXDOMAIN.

A, AAAA = dns.rdatatype.A, dns.rdatatype.AAAA


@pytest.fixture(scope="module")
def stub():
    with StubServer() as server:
        yield server


def ask(engine, name, rtype=A, attempt=0):
    return asyncio.run(engine.query(name, rtype, attempt))


def engine_for(*ports_or_stubs, timeout=1.0):
    port = ports_or_stubs[0].port if ports_or_stubs else 0
    return HuginnEngine(["127.0.0.1"], timeout=timeout, port=port)


def answer_values(result):
    return [(rrset.name.to_text(), rrset.rdtype, [r.to_text() for r in rrset]) for rrset in result.message.answer]


# --- outcomes ---

def test_a_name_that_does_not_exist_is_nxdomain_without_parsing(stub):
    result = ask(engine_for(stub), "nope.example.com")
    assert (result.outcome, result.message, result.server) == (Outcome.NXDOMAIN, None, "127.0.0.1")


def test_a_hit_is_noerror_with_its_record(stub):
    result = ask(engine_for(stub), "hit-1.example.com")
    assert result.outcome == Outcome.NOERROR
    assert answer_values(result) == [("hit-1.example.com.", A, ["192.0.2.1"])]


def test_a_hit_without_the_asked_type_is_noerror_with_an_empty_answer(stub):
    result = ask(engine_for(stub), "hit-1.example.com", AAAA)
    assert result.outcome == Outcome.NOERROR and result.message is not None and result.message.answer == []


def test_servfail_is_failed(stub):
    result = ask(engine_for(stub), "fail-1.example.com")
    assert (result.outcome, result.rcode, result.ede) == (Outcome.FAILED, 2, None)


@pytest.mark.parametrize("name, rcode, ede", [
    ("refused-1.example.com", 5, 15),       # REFUSED, "blocked"
    ("noauth-1.example.com", 2, 22),        # SERVFAIL, "no reachable authority"
])
def test_an_error_answer_keeps_its_code_and_the_reason_given(stub, name, rcode, ede):
    result = ask(engine_for(stub), name)
    assert (result.outcome, result.message, result.rcode, result.ede) == (Outcome.FAILED, None, rcode, ede)


@pytest.mark.parametrize("name, rcode", [("nope.example.com", 3), ("hit-1.example.com", 0), ("dangle-1.example.com", 3)])
def test_answers_keep_their_code_without_a_reason(stub, name, rcode):
    result = ask(engine_for(stub), name)
    assert (result.rcode, result.ede) == (rcode, None)


def test_a_timeout_has_no_code(stub):
    dead = HuginnEngine(["127.0.0.1"], timeout=0.2, port=stub.port)
    dead._send_udp = lambda transport, packet, address: None      # sent nowhere: nothing comes back
    result = ask(dead, "nope.example.com")
    assert (result.outcome, result.rcode, result.ede) == (Outcome.TIMEOUT, None, None)


def test_a_dangling_cname_is_nxdomain_with_the_chain(stub):
    result = ask(engine_for(stub), "dangle-1.example.com")
    assert result.outcome == Outcome.NXDOMAIN
    assert answer_values(result) == [("dangle-1.example.com.", dns.rdatatype.CNAME, [DANGLING_TARGET + "."])]


def test_no_answer_at_all_is_a_timeout_after_the_timeout():
    with StubServer(loss=1.0) as lossy:
        start = time.perf_counter()
        result = ask(engine_for(lossy, timeout=0.2), "nope.example.com")
        took = time.perf_counter() - start
    assert result.outcome == Outcome.TIMEOUT
    assert 0.2 <= took < 1.0


# --- truncated answers: asked again over TCP ---

def test_a_truncated_answer_is_asked_again_over_tcp():
    with StubServer() as server:
        result = ask(engine_for(server), "big-1.example.com")
    assert result.outcome == Outcome.NOERROR
    assert answer_values(result) == [("big-1.example.com.", A, ["192.0.2.1"])]
    assert (server.counts["received"], server.counts["tcp"]) == (1, 1)


@pytest.mark.parametrize("error", [ConnectionRefusedError(), asyncio.IncompleteReadError(b"", 2)])
def test_a_tcp_exchange_that_fails_is_a_failure(error):
    # refused or cut off: the server answered, just not with DNS (since 2026-12-18; before, it counted as a timeout,
    # so a resolver at fault needed two in a row to be dropped instead of one)
    with StubServer() as server:
        engine = engine_for(server)

        async def broken_tcp(packet, address):
            raise error

        engine._tcp_exchange = broken_tcp
        assert ask(engine, "big-1.example.com").outcome == Outcome.FAILED


def test_a_tcp_exchange_that_takes_too_long_is_a_timeout():
    with StubServer() as server:
        engine = engine_for(server)

        async def slow_tcp(packet, address):
            await asyncio.sleep(10)

        engine._tcp_exchange = slow_tcp
        engine.timeout = 0.2
        assert ask(engine, "big-1.example.com").outcome == Outcome.TIMEOUT


# --- matching answers to questions ---

def test_a_forged_answer_with_the_right_id_but_another_question_is_ignored(stub):
    # the stub first sends "other.example.com has 192.0.2.1" with our ID; only the real answer (NXDOMAIN) may count
    result = ask(engine_for(stub), "forge-1.example.com")
    assert (result.outcome, result.message) == (Outcome.NXDOMAIN, None)


def test_many_queries_in_flight_each_get_their_own_answer(stub):
    engine = engine_for(stub, timeout=5.0)
    names = [f"hit-{i}.example.com" if i % 3 == 0 else f"n{i}.example.com" for i in range(2000)]

    async def ask_all():
        return await asyncio.gather(*(engine.query(name, A) for name in names))

    results = asyncio.run(ask_all())
    for name, result in zip(names, results):
        if name.startswith("hit-"):
            assert result.outcome == Outcome.NOERROR and answer_values(result)[0][0] == name + "."
        else:
            assert result.outcome == Outcome.NXDOMAIN
    assert engine._in_flight == {}      # every query was cleaned up


# --- which server ---

def test_attempt_n_goes_to_server_n_in_turn():
    # two stubs on two loopback addresses with the same port, so one engine can reach both, like two real servers on 53
    with StubServer(host="127.0.0.1") as first:
        with StubServer(host="127.0.0.2", port=first.port) as second:
            engine = HuginnEngine(["127.0.0.1", "127.0.0.2"], timeout=1.0, port=first.port)
            servers = [ask(engine, "nope.example.com", attempt=attempt).server for attempt in range(5)]
    assert servers == ["127.0.0.1", "127.0.0.2", "127.0.0.1", "127.0.0.2", "127.0.0.1"]
    assert (first.counts["received"], second.counts["received"]) == (3, 2)


def test_an_answer_from_another_server_than_the_one_asked_is_ignored():
    # the engine asks 127.0.0.2, but the answer comes from 127.0.0.1 (as a spoofer elsewhere would): not accepted
    with StubServer(host="127.0.0.1") as real:
        engine = HuginnEngine(["127.0.0.2"], timeout=0.3, port=real.port)
        loop_result = {}

        async def run():
            # ask 127.0.0.2 (nobody listens there), then hand the engine a correct-looking answer from 127.0.0.1
            task = asyncio.create_task(engine.query("nope.example.com", A))
            await asyncio.sleep(0.05)
            (family, socket_index, server, query_id), waiting = next(iter(engine._in_flight.items()))
            from Huginn.HuginnWire import encode_query
            from Huginn.HuginnBench import build_response
            answer = build_response(encode_query(query_id, waiting.question))
            engine._answer_arrived(socket_index, answer, ("127.0.0.1", real.port))
            loop_result["result"] = await task

        asyncio.run(run())
    assert loop_result["result"].outcome == Outcome.TIMEOUT


def test_the_system_servers_are_read_in_their_order():
    assert HuginnEngine.from_system(timeout=2.0).servers == dns.resolver.Resolver().nameservers


def test_an_engine_needs_a_server():
    with pytest.raises(ValueError):
        HuginnEngine([], timeout=1.0)


# --- failures before anything is sent ---

def test_a_server_that_is_not_an_ip_address_fails_without_any_dns_lookup():
    # AI_NUMERICHOST: the engine never asks DNS where a DNS server is
    assert ask(HuginnEngine(["dns.example.com"], timeout=1.0, port=5300), "nope.example.com").outcome == Outcome.FAILED


def test_an_error_while_sending_is_failed(stub):
    engine = engine_for(stub)

    def broken_send(transport, packet, address):
        raise OSError("network is unreachable")

    engine._send_udp = broken_send
    result = ask(engine, "nope.example.com")
    assert (result.outcome, result.rcode) == (Outcome.FAILED, None)     # no answer, so no code: an "other failure"
    assert engine._in_flight == {}


# --- sockets and event loops ---

def test_the_engine_works_across_runs(stub):
    # every resolve_all is its own asyncio.run with its own event loop; the engine opens fresh sockets for each
    engine = engine_for(stub)
    assert ask(engine, "nope.example.com").outcome == Outcome.NXDOMAIN
    assert ask(engine, "hit-2.example.com").outcome == Outcome.NOERROR


def test_close_and_ask_again(stub):
    engine = engine_for(stub)

    async def run():
        first = await engine.query("nope.example.com", A)
        await engine.close()
        second = await engine.query("nope.example.com", A)
        await engine.close()
        return first.outcome, second.outcome

    assert asyncio.run(run()) == (Outcome.NXDOMAIN, Outcome.NXDOMAIN)


def test_query_ids_are_random(stub):
    engine = engine_for(stub)
    ids = [engine._free_id(2, 0, ("127.0.0.1", stub.port)) for _ in range(200)]
    assert len(set(ids)) > 190      # 16-bit random IDs: a handful of repeats at most


def test_a_packet_that_is_not_a_response_is_ignored():
    # our own query coming back (QR bit 0: a query, not an answer), from the right server, with the right ID and question:
    # it says nothing about the name, so the engine keeps waiting and times out
    with StubServer(loss=1.0) as silent:
        engine = HuginnEngine(["127.0.0.1"], timeout=0.3, port=silent.port)
        outcome = {}

        async def run():
            task = asyncio.create_task(engine.query("nope.example.com", A))
            await asyncio.sleep(0.05)
            (family, socket_index, server, query_id), waiting = next(iter(engine._in_flight.items()))
            from Huginn.HuginnWire import encode_query
            engine._answer_arrived(socket_index, encode_query(query_id, waiting.question), ("127.0.0.1", silent.port))
            outcome["result"] = await task

        asyncio.run(run())
    assert outcome["result"].outcome == Outcome.TIMEOUT


# --- with a pool ---

class RecordingPool:
    def __init__(self, server):
        self.server = server
        self.recorded = []

    async def pick(self):
        return self.server

    def record(self, result):
        self.recorded.append((result.server, result.outcome))


def test_with_a_pool_the_pool_chooses_and_hears_how_it_went(stub):
    engine = HuginnEngine(["192.0.2.53"], timeout=0.3, port=stub.port)     # the engine's own list is not used
    engine.pool = RecordingPool("127.0.0.1")
    assert ask(engine, "nope.example.com").server == "127.0.0.1"
    assert ask(engine, "fail-1.example.com").outcome == Outcome.FAILED
    assert engine.pool.recorded == [("127.0.0.1", Outcome.NXDOMAIN), ("127.0.0.1", Outcome.FAILED)]


def test_a_named_server_is_asked_directly_and_not_recorded(stub):
    engine = HuginnEngine(["192.0.2.53"], timeout=0.3, port=stub.port)
    engine.pool = RecordingPool("192.0.2.53")
    assert asyncio.run(engine.query("nope.example.com", A, server="127.0.0.1")).outcome == Outcome.NXDOMAIN
    assert engine.pool.recorded == []



# --- the recursion flag ---

def test_a_resolver_says_it_resolves(stub):
    assert ask(engine_for(stub), "nope.example.com").recursive is True      # a plain NXDOMAIN carries it too
    assert ask(engine_for(stub), "hit-1.example.com").recursive is True


def test_a_server_that_only_answers_for_its_own_zones_says_so():
    with StubServer(behaviour="not_recursive") as server:
        result = ask(engine_for(server), "nope.example.com")
    assert (result.outcome, result.recursive) == (Outcome.NOERROR, False)


def test_a_plain_nxdomain_keeps_the_flag_too():
    # a plain NXDOMAIN is never parsed, so the flag has to come from the header: a referral-style server sends RA off
    from Huginn.HuginnBench import build_response
    from Huginn.HuginnWire import encode_query, encode_question, FLAG_RA
    packet = bytearray(build_response(encode_query(7, encode_question("nope.example.com", A))))
    flags = int.from_bytes(packet[2:4], "big") & ~FLAG_RA
    packet[2:4] = flags.to_bytes(2, "big")
    result = HuginnEngine(["127.0.0.1"], timeout=1.0)._classify(bytes(packet), "127.0.0.1")
    assert (result.outcome, result.message, result.recursive) == (Outcome.NXDOMAIN, None, False)



# --- compact denial (a zone hosted like Cloudflare's: NOERROR + NSEC with NXNAME instead of NXDOMAIN) ---

@pytest.fixture(scope="module")
def compact():
    with StubServer(behaviour="compact") as server:
        yield server


def test_a_name_that_does_not_exist_in_a_compact_zone_is_nxdomain(compact):
    result = ask(engine_for(compact), "nope.example.com")
    assert (result.outcome, result.message) == (Outcome.NXDOMAIN, None)


def test_a_name_that_exists_without_an_address_in_a_compact_zone_still_exists(compact):
    result = ask(engine_for(compact), "txt-1.example.com")
    assert result.outcome == Outcome.NOERROR and result.message.answer == []


def test_a_hit_in_a_compact_zone_is_a_hit_and_its_other_types_exist(compact):
    assert answer_values(ask(engine_for(compact), "hit-1.example.com")) == [("hit-1.example.com.", A, ["192.0.2.1"])]
    assert ask(engine_for(compact), "hit-1.example.com", AAAA).outcome == Outcome.NOERROR


def test_a_dangling_cname_into_a_compact_zone_is_nxdomain_with_the_chain(compact):
    result = ask(engine_for(compact), "dangle-1.example.com")
    assert result.outcome == Outcome.NXDOMAIN
    assert answer_values(result) == [("dangle-1.example.com.", dns.rdatatype.CNAME, ["gone.compact.test."])]



def test_a_name_under_a_dwild_parent_is_a_dangling_cname_like_a_dangling_wildcard(stub):
    result = ask(engine_for(stub), "x1.dwild.bench.example.com")
    assert result.outcome == Outcome.NXDOMAIN
    assert answer_values(result) == [("x1.dwild.bench.example.com.", dns.rdatatype.CNAME, [DANGLING_TARGET + "."])]


@pytest.mark.parametrize("name", ["x1.dwild.bench.example.com", "dangle-1.example.com"])
def test_a_resolver_that_strips_chains_answers_a_plain_nxdomain(name):
    with StubServer(behaviour="strip_chains") as stripper:
        result = ask(engine_for(stripper), name)
        hit = ask(engine_for(stripper), "hit-1.example.com")
    assert (result.outcome, result.message) == (Outcome.NXDOMAIN, None)
    assert hit.outcome == Outcome.NOERROR       # everything else honestly


def test_lookups_arriving_together_share_one_set_of_sockets(monkeypatch):
    # opening a socket awaits; without the lock every lookup arriving at once opened its own set (the canary checks start
    # hundreds together), and only the last set was kept and closed. Socket creation is faked: nothing is opened
    from Huginn.HuginnEngine import SOCKETS_PER_FAMILY
    created = []

    class FakeTransport:
        def get_extra_info(self, what):
            return FakeSocket()

        def close(self):
            pass

    class FakeSocket:
        def setsockopt(self, *args):
            pass

    async def run():
        loop = asyncio.get_running_loop()

        async def fake_endpoint(factory, local_addr=None, family=None):
            await asyncio.sleep(0)      # creating a socket awaits: this is where the others came in
            created.append(family)
            return FakeTransport(), None
        monkeypatch.setattr(loop, "create_datagram_endpoint", fake_endpoint)
        engine = HuginnEngine(["192.0.2.53"], timeout=1)
        import socket
        sets = await asyncio.gather(*(engine._open(socket.AF_INET) for _ in range(50)))
        return sets
    sets = asyncio.run(run())
    assert len(created) == SOCKETS_PER_FAMILY
    assert all(s is sets[0] for s in sets)


def test_a_tcp_answer_to_another_question_is_a_failure():
    # over TCP the answer must still be about what was asked, with our ID; anything else is not trusted
    with StubServer() as server:
        engine = engine_for(server)

        async def wrong_tcp(packet, address):
            query = dns.message.from_wire(packet)
            other = dns.message.make_response(dns.message.make_query("other.example.com", "A"))
            other.id = query.id
            return other.to_wire()

        engine._tcp_exchange = wrong_tcp
        assert ask(engine, "big-1.example.com").outcome == Outcome.FAILED
