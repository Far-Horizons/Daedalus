import asyncio
import os
import time
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from Huginn import HuginnResolverPool as pool_module
from Huginn.HuginnResolverPool import (ResolverPool, CANARY_PARENT, CANARY_LABEL_LENGTH, KNOWN_NAME, HEALTH_WINDOW,
                                       BENCH_FIRST, BENCH_MAX, EMPTY_POOL_LIMIT)
from Huginn.HuginnEngine import EngineResult, Outcome

A = dns.rdatatype.A


# --- a fake way of asking, and a fake clock ---

def message(name, ips=(), rcode=dns.rcode.NOERROR, cname=None):
    query = dns.message.make_query(name, "A")
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if cname:
        response.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", cname))
    if ips:
        response.answer.append(dns.rrset.from_text(name, 60, "IN", "A", *ips))
    return response


class FakeResolvers:
    """ask(server, name, rtype) for a pool: each server behaves as its kind says.
    honest: the made-up name is NXDOMAIN, the known name 1.1.1.1 + 1.0.0.1. hijack: an IP for the made-up name.
    wrong: a wrong IP for the known name. only_one: just 1.1.1.1 for the known name. timeout, bug, chain, extra, empty."""

    def __init__(self, kinds):
        self.kinds = dict(kinds)
        self.asked = []

    async def ask(self, server, name, rtype):
        self.asked.append((server, name))
        await asyncio.sleep(0)
        kind = self.kinds[server]
        if kind == "timeout":
            return EngineResult(Outcome.TIMEOUT, None, server)
        if kind == "bug":
            raise ValueError("simulated bug")
        if name == KNOWN_NAME:
            ips = {"wrong": ["203.0.113.9"], "only_one": ["1.1.1.1"], "extra": ["1.1.1.1", "1.0.0.1", "203.0.113.9"], "empty": []}.get(kind, ["1.1.1.1", "1.0.0.1"])
            return EngineResult(Outcome.NOERROR, message(name, ips), server)
        if kind == "hijack":
            return EngineResult(Outcome.NOERROR, message(name, ["198.51.100.7"]), server)
        if kind == "chain":
            return EngineResult(Outcome.NXDOMAIN, message(name, rcode=dns.rcode.NXDOMAIN, cname="gone.test."), server)
        return EngineResult(Outcome.NXDOMAIN, None, server)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.now += seconds
        await asyncio.sleep(0)


def make_pool(kinds, rate=10, **kwargs):
    fake = FakeResolvers(kinds)
    clock = FakeClock()
    pool = ResolverPool(list(kinds), rate, ask=fake.ask, clock=clock, sleep=clock.sleep, **kwargs)
    return pool, fake, clock


def run(coroutine):
    return asyncio.run(coroutine)


# --- the canaries ---

@pytest.mark.parametrize("kind, passes", [
    ("honest", True),
    ("only_one", True),     # one of the two known addresses is enough
    ("hijack", False),      # invents an address for a name that doesn't exist
    ("chain", False),       # a CNAME for the made-up name: no wildcard there, so that's made up too
    ("wrong", False),       # the known name with a wrong address
    ("extra", False),       # the right addresses plus one that isn't
    ("empty", False),       # the known name without any address
    ("timeout", False),
    ("bug", False),
])
def test_canaries(kind, passes):
    pool, _, _ = make_pool({"192.0.2.1": kind})
    assert run(pool.passes_canaries("192.0.2.1")) is passes


def test_the_canaries_ask_only_a_made_up_name_under_example_com_and_the_known_name():
    pool, fake, _ = make_pool({"192.0.2.1": "honest"})
    run(pool.passes_canaries("192.0.2.1"))
    names = [name for _, name in fake.asked]
    assert KNOWN_NAME in names and len(names) == 2
    other = next(name for name in names if name != KNOWN_NAME)
    label, _, parent = other.partition(".")
    assert parent == CANARY_PARENT and len(label) == CANARY_LABEL_LENGTH


def test_each_check_makes_up_a_new_name():
    pool, fake, _ = make_pool({"192.0.2.1": "honest"})
    run(pool.passes_canaries("192.0.2.1"))
    run(pool.passes_canaries("192.0.2.1"))
    made_up = [name for _, name in fake.asked if name != KNOWN_NAME]
    assert len(set(made_up)) == 2


def test_check_all_keeps_the_ones_that_pass_in_list_order():
    kinds = {"192.0.2.1": "honest", "192.0.2.2": "hijack", "192.0.2.3": "honest", "192.0.2.4": "timeout"}
    pool, _, _ = make_pool(kinds)
    checked = []
    assert run(pool.check_all(on_checked=checked.append)) == 2
    assert pool.active == ["192.0.2.1", "192.0.2.3"]
    assert set(pool.states) == {"192.0.2.1", "192.0.2.3"}     # the failing ones are gone for good
    assert sorted(checked) == [False, False, True, True]


# --- taking turns ---

def test_resolvers_take_turns():
    pool, _, _ = make_pool({"192.0.2.1": "honest", "192.0.2.2": "honest", "192.0.2.3": "honest"}, rate=1000)
    run(pool.check_all())

    async def picks():
        return [await pool.pick() for _ in range(7)]

    assert run(picks()) == ["192.0.2.1", "192.0.2.2", "192.0.2.3"] * 2 + ["192.0.2.1"]


def test_a_resolver_gets_at_most_its_rate():
    # rate 10/s: once every resolver had its turn, the next turn waits until the first one may be asked again (0.1 s later)
    pool, _, clock = make_pool({"192.0.2.1": "honest", "192.0.2.2": "honest"}, rate=10)
    run(pool.check_all())
    start = clock.now

    async def picks():
        return [(await pool.pick(), clock.now - start) for _ in range(5)]

    assert [(server, round(moment, 3)) for server, moment in run(picks())] == \
        [("192.0.2.1", 0.0), ("192.0.2.2", 0.0), ("192.0.2.1", 0.1), ("192.0.2.2", 0.1), ("192.0.2.1", 0.2)]


# --- health: benching ---

def checked_pool(count=2, **kwargs):
    pool, fake, clock = make_pool({f"192.0.2.{i}": "honest" for i in range(1, count + 1)}, **kwargs)
    run(pool.check_all())
    return pool, fake, clock


def test_half_of_the_last_queries_unanswered_benches_a_resolver():
    pool, _, clock = checked_pool()
    for answered in [True] * (HEALTH_WINDOW // 2) + [False] * (HEALTH_WINDOW // 2):
        pool.record("192.0.2.1", answered)
    assert pool.active == ["192.0.2.2"]
    assert pool.states["192.0.2.1"].benched_until == clock.now + BENCH_FIRST
    assert pool.benched() == 1


def test_just_under_half_keeps_it():
    pool, _, _ = checked_pool()
    for answered in [True] * (HEALTH_WINDOW // 2 + 1) + [False] * (HEALTH_WINDOW // 2 - 1):
        pool.record("192.0.2.1", answered)
    assert "192.0.2.1" in pool.active


def test_a_resolver_is_only_judged_on_a_full_window():
    pool, _, _ = checked_pool()
    for _ in range(HEALTH_WINDOW - 1):
        pool.record("192.0.2.1", False)
    assert "192.0.2.1" in pool.active
    pool.record("192.0.2.1", False)
    assert "192.0.2.1" not in pool.active


def test_answers_for_a_resolver_not_in_the_pool_are_ignored():
    pool, _, _ = checked_pool()
    pool.record("203.0.113.1", False)       # not on the list
    assert pool.active == ["192.0.2.1", "192.0.2.2"]


def test_a_warning_when_fewer_than_a_tenth_are_left():
    warnings = []
    pool, _, _ = checked_pool(count=20, warn=warnings.append)
    for server in [f"192.0.2.{i}" for i in range(1, 19)]:       # 18 benched, 2 left: 10%, not fewer yet
        for _ in range(HEALTH_WINDOW):
            pool.record(server, False)
    assert warnings == []
    for _ in range(HEALTH_WINDOW):
        pool.record("192.0.2.19", False)                       # 1 left
    assert len(warnings) == 1 and "only 1 of the 20" in warnings[0]
    for _ in range(HEALTH_WINDOW):
        pool.record("192.0.2.20", False)
    assert len(warnings) == 1                                   # once


# --- re-checks ---

def bench(pool, server):
    for _ in range(HEALTH_WINDOW):
        pool.record(server, False)


def test_a_benched_resolver_that_passes_its_recheck_is_back_with_a_clean_slate():
    pool, fake, clock = checked_pool()
    bench(pool, "192.0.2.1")
    run(pool._recheck(pool.states["192.0.2.1"]))
    state = pool.states["192.0.2.1"]
    assert pool.active == ["192.0.2.2", "192.0.2.1"]
    assert (state.benched_until, state.bench_time, len(state.recent)) == (None, BENCH_FIRST, 0)


def test_a_failed_recheck_doubles_the_wait_up_to_the_maximum():
    pool, fake, clock = checked_pool()
    bench(pool, "192.0.2.1")
    fake.kinds["192.0.2.1"] = "timeout"
    waits = []
    for _ in range(8):
        run(pool._recheck(pool.states["192.0.2.1"]))
        state = pool.states["192.0.2.1"]
        waits.append(state.benched_until - clock.now)
    assert waits == [20, 40, 80, 160, 300, 300, 300, 300]
    assert BENCH_MAX == 300 and "192.0.2.1" not in pool.active


def test_the_recheck_loop_rechecks_only_when_the_bench_is_over():
    pool, fake, clock = checked_pool()
    bench(pool, "192.0.2.1")
    asked_before = len(fake.asked)

    async def loop_until(seconds_or_back):
        # the fake loop advances the clock 1 s per round; stop at that clock time, or once the resolver is back
        pool.start_rechecks()
        end = clock.now + seconds_or_back
        for _ in range(10_000):
            await asyncio.sleep(0)
            if "192.0.2.1" in pool.active or (clock.now >= end and not pool.states["192.0.2.1"].rechecking):
                break
        await pool.stop()

    run(loop_until(BENCH_FIRST - 2))        # too early: nothing asked
    assert len(fake.asked) == asked_before
    run(loop_until(30))
    assert "192.0.2.1" in pool.active
    # a re-check only ever uses the canaries
    assert {name for _, name in fake.asked[asked_before:]} - {KNOWN_NAME} and \
        all(name == KNOWN_NAME or name.endswith("." + CANARY_PARENT) for _, name in fake.asked[asked_before:])


# --- an empty pool ---

def test_with_every_resolver_benched_a_query_waits_and_the_run_is_stopped_after_two_minutes():
    stops = []
    pool, fake, clock = checked_pool(count=1, on_exhausted=stops.append)
    bench(pool, "192.0.2.1")
    start = clock.now

    async def pick_until_stopped():
        task = asyncio.create_task(pool.pick())
        for _ in range(100_000):        # a limit, so a regression fails instead of hanging
            if stops:
                break
            await asyncio.sleep(0)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    run(pick_until_stopped())
    assert len(stops) == 1 and "no resolver in the pool" in stops[0]
    assert clock.now - start >= EMPTY_POOL_LIMIT


def test_a_waiting_query_goes_on_when_a_resolver_comes_back():
    pool, fake, clock = checked_pool(count=1)
    bench(pool, "192.0.2.1")

    async def pick_after_comeback():
        task = asyncio.create_task(pool.pick())
        for _ in range(5):
            await asyncio.sleep(0)
        assert not task.done()
        await pool._recheck(pool.states["192.0.2.1"])
        return await task

    assert run(pick_after_comeback()) == "192.0.2.1"


# --- whole runs with a resolver list, on real sockets against stubs on 127.0.0.x (all on one port) ---

from contextlib import ExitStack
from Huginn.HuginnBench import StubServer, DANGLING_TARGET
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnResolver import HuginnResolver


def stubs(stack, behaviours):
    # behaviours: one per stub, on 127.0.0.1, 127.0.0.2, ...; "dead" drops everything
    first = None
    for index, behaviour in enumerate(behaviours, start=1):
        loss = 1.0 if behaviour == "dead" else 0.0
        stub = stack.enter_context(StubServer(host=f"127.0.0.{index}", port=first.port if first else 0, loss=loss,
                                              behaviour="honest" if behaviour == "dead" else behaviour))
        first = first or stub
        yield stub


def pool_run(tmp_path, behaviours, names, extra_lines=(), **settings):
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("\n".join(list(extra_lines) + [f"127.0.0.{i}" for i in range(1, len(behaviours) + 1)]) + "\n")
    with ExitStack() as stack:
        servers = list(stubs(stack, behaviours))
        settings = {"scope": ["example.com"], "resolvers_path": resolvers, "resolver_rate": 1_000_000, "resolver_workers": 20,
                    "per_resolver_rate": 10_000, "resolver_timeout": 0.3, **settings}
        resolver = HuginnResolver(HuginnConfig(**settings))
        resolver.engine.port = servers[0].port      # the stubs listen on a high port, not 53
        resolver.retry_cooldown = 0
        try:
            result = resolver.resolve_all(names)
        finally:
            pass
    return result, servers


NAMES = [f"hit-{i}.bench.example.com" for i in range(3)] + [f"n{i}.bench.example.com" for i in range(20)] + ["dangle-1.bench.example.com"]


def test_a_run_through_a_pool_uses_only_resolvers_that_passed(tmp_path, capsys):
    result, servers = pool_run(tmp_path, ["honest", "hijack", "honest", "wrong_known", "dead"], NAMES)
    honest_1, hijack, honest_2, wrong, dead = servers
    # the bad ones got their two canary questions and nothing else; the honest ones shared the work
    assert (hijack.counts["received"], wrong.counts["received"], dead.counts["received"]) == (2, 2, 2)
    assert honest_1.counts["received"] > 10 and honest_2.counts["received"] > 10
    # and the results are the honest ones: no hijacked address turned a made-up name into a hit
    assert {d.name for d in result.resolved} == {f"hit-{i}.bench.example.com" for i in range(3)}
    assert [(d.name, d.target) for d in result.dangling] == [("dangle-1.bench.example.com", DANGLING_TARGET)]
    err = capsys.readouterr().err
    assert "2 of 5 resolvers passed the canary checks" in err
    assert "warning: 60% of the resolvers failed the canary checks" in err      # more than 30%: the list may be stale
    assert "resolvers: 2 in use, 0 benched" in err
    assert "resolver checks" in err.splitlines()[-1]                           # its own timer in the summary brackets


def test_a_run_where_no_resolver_passes_stops_before_the_target_hears_anything(tmp_path):
    with pytest.raises(RuntimeError, match="none of the 2 resolvers"):
        pool_run(tmp_path, ["hijack", "dead"], NAMES)


def test_lines_that_are_not_an_address_are_skipped_and_counted(tmp_path, capsys):
    pool_run(tmp_path, ["honest"], NAMES[:3], extra_lines=["# public resolvers", "", "not-an-ip", "dns.example.com"])
    assert "Skipped 2 lines in" in capsys.readouterr().err


def test_an_old_list_gets_a_warning(tmp_path, capsys):
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("127.0.0.1\n")
    ten_days_ago = time.time() - 10 * 86400
    os.utime(resolvers, (ten_days_ago, ten_days_ago))
    with StubServer() as stub:
        resolver = HuginnResolver(HuginnConfig(scope=["example.com"], resolvers_path=resolvers, resolver_rate=1_000_000,
                                               resolver_workers=20, per_resolver_rate=10_000, resolver_timeout=0.3))
        resolver.engine.port = stub.port
        resolver.resolve_all(NAMES[:2])
    assert "is 10 days old; public resolver lists go stale quickly" in capsys.readouterr().err


def test_a_fresh_list_that_mostly_passes_gets_no_warning(tmp_path, capsys):
    pool_run(tmp_path, ["honest", "honest", "honest"], NAMES[:3])
    assert "warning" not in capsys.readouterr().err


def test_a_list_without_any_address_is_refused_at_startup(tmp_path):
    resolvers = tmp_path / "resolvers.txt"
    resolvers.write_text("# nothing here\nnot-an-ip\n")
    with pytest.raises(ValueError, match="holds no resolver IP addresses"):
        HuginnResolver(HuginnConfig(scope=["example.com"], resolvers_path=resolvers))
