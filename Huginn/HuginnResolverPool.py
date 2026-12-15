# The resolver pool: many public DNS resolvers, each asked only a little, so none of them throttles a fast run.
#
# - Before the run, every resolver on the list gets two canary questions; only the ones that answer both right join:
#     a random label under example.com (no wildcard there) must be NXDOMAIN: catches resolvers that invent IPs for names
#     that don't exist (NXDOMAIN hijacking), which would make every candidate look real;
#     one.one.one.one must answer 1.1.1.1 and/or 1.0.0.1 and nothing else: catches broken, filtering or poisoned ones.
# - Each query takes the next healthy resolver in turn, but no resolver more than per_resolver_rate times a second.
# - A resolver that leaves at least half of its last 20 queries unanswered is benched. After a wait it gets the canaries
#   again: passes -> back in turn; fails -> twice the wait (10 s, 20 s, ... at most 5 minutes).
# - If every resolver is benched, queries wait for one to come back; if none does within 2 minutes, the run is stopped.
# The canaries go to the resolvers and are about example.com and one.one.one.one: never about the target.
from collections import deque
from dataclasses import dataclass, field
from Huginn.HuginnEngine import Outcome
import asyncio
import random
import string
import time
import dns.rdatatype

CANARY_PARENT = "example.com"           # reserved by IANA for examples; has no wildcard, so a random name under it doesn't exist
CANARY_LABEL_LENGTH = 12
KNOWN_NAME = "one.one.one.one"          # Cloudflare keeps this name's addresses fixed on purpose
KNOWN_IPS = {"1.1.1.1", "1.0.0.1"}
CANARY_IN_FLIGHT = 200                  # resolvers checked at the same time

HEALTH_WINDOW = 20                      # a resolver is judged on its last 20 queries
HEALTH_FAIL_SHARE = 0.5                 # ... and benched when at least half of them got no answer
BENCH_FIRST = 10.0                      # seconds benched before the first re-check
BENCH_MAX = 300.0                       # the wait doubles after each failed re-check, up to 5 minutes
RECHECK_INTERVAL = 1.0                  # how often the benched resolvers are looked at
LOW_POOL_SHARE = 0.10                   # warn when fewer than 10% of the resolvers that passed are left
EMPTY_POOL_LIMIT = 120.0                # seconds with no resolver left before the run is stopped
EMPTY_POOL_POLL = 0.1                   # how often a waiting query looks for a resolver that came back

A = dns.rdatatype.RdataType.A


@dataclass
class ResolverState:
    server: str
    recent: deque = field(default_factory=lambda: deque(maxlen=HEALTH_WINDOW))    # answered or not, for its last queries
    next_free: float = 0.0              # the earliest time it may get its next query (per_resolver_rate)
    benched_until: float | None = None  # None while it's in the pool
    bench_time: float = BENCH_FIRST     # how long the current (or next) bench lasts
    rechecking: bool = False


class ResolverPool:
    def __init__(self, servers: list[str], per_resolver_rate: int, ask, clock=time.monotonic, sleep=asyncio.sleep,
                 report=None, warn=None, on_exhausted=None):
        # ask(server, name, rtype) -> EngineResult: one query to that very server (the engine, for the canaries)
        self.states = {server: ResolverState(server) for server in servers}
        self.active: list[str] = []         # the healthy ones, in the order they take turns
        self.cursor = 0
        self.spacing = 1 / per_resolver_rate
        self.ask = ask
        self.clock, self.sleep = clock, sleep
        self.report = report if report is not None else (lambda message: None)
        self.warn = warn if warn is not None else self.report
        self.on_exhausted = on_exhausted
        self.passed = 0                     # how many passed the canaries at the start
        self.low_warned = False
        self.empty_since: float | None = None
        self.exhausted = False
        self._recheck_task = None
        self._rechecks: set[asyncio.Task] = set()

    # --- the canaries ---

    async def passes_canaries(self, server: str) -> bool:
        label = "".join(random.choices(string.ascii_lowercase + string.digits, k=CANARY_LABEL_LENGTH))
        try:
            missing, known = await asyncio.gather(self.ask(server, f"{label}.{CANARY_PARENT}", A), self.ask(server, KNOWN_NAME, A))
        except Exception:
            return False        # something broke while asking: no reason to trust this resolver
        # the made-up name: a plain NXDOMAIN, nothing else
        if missing.outcome != Outcome.NXDOMAIN or missing.message is not None:
            return False
        # the known name: its addresses, and only those
        if known.outcome != Outcome.NOERROR or known.message is None:
            return False
        ips = {rdata.to_text() for rrset in known.message.answer if rrset.rdtype == A for rdata in rrset}
        return bool(ips) and ips <= KNOWN_IPS

    async def check_all(self, on_checked=None) -> int:
        # every resolver on the list, CANARY_IN_FLIGHT at a time; the ones that pass take turns from now on, the others are dropped.
        # on_checked(passed: bool) is called after each one (for the status line)
        limit = asyncio.Semaphore(CANARY_IN_FLIGHT)

        async def check(server: str) -> tuple[str, bool]:
            async with limit:
                result = await self.passes_canaries(server)
            if on_checked is not None:
                on_checked(result)
            return server, result

        outcomes = await asyncio.gather(*(check(server) for server in self.states))
        passing = [server for server, ok in outcomes if ok]
        self.states = {server: self.states[server] for server in passing}
        self.active = list(passing)
        self.passed = len(passing)
        return self.passed

    # --- taking turns ---

    async def pick(self) -> str:
        # the next healthy resolver in turn, waiting until it may get another query
        while True:
            if self.active:
                self.empty_since = None
                self.cursor %= len(self.active)
                server = self.active[self.cursor]
                self.cursor += 1
                state = self.states[server]
                now = self.clock()
                start = max(now, state.next_free)
                state.next_free = start + self.spacing     # claimed before waiting, so no other query can take the same turn
                if start > now:
                    await self.sleep(start - now)
                return server
            # nobody left: wait for a re-check to bring one back, and give up after EMPTY_POOL_LIMIT
            now = self.clock()
            if self.empty_since is None:
                self.empty_since = now
            elif now - self.empty_since >= EMPTY_POOL_LIMIT and not self.exhausted:
                self.exhausted = True
                if self.on_exhausted is not None:
                    self.on_exhausted(f"no resolver in the pool for {EMPTY_POOL_LIMIT:.0f} s: every one is benched and none passed its re-check")
            await self.sleep(EMPTY_POOL_POLL)

    # --- health ---

    def record(self, server: str, answered: bool) -> None:
        state = self.states.get(server)
        if state is None or state.benched_until is not None:
            return
        state.recent.append(answered)
        if len(state.recent) == HEALTH_WINDOW and state.recent.count(False) >= HEALTH_WINDOW * HEALTH_FAIL_SHARE:
            self._bench(state)

    def _bench(self, state: ResolverState) -> None:
        self.active.remove(state.server)
        state.benched_until = self.clock() + state.bench_time
        state.recent.clear()
        if not self.low_warned and len(self.active) < self.passed * LOW_POOL_SHARE:
            self.low_warned = True
            self.warn(f"only {len(self.active)} of the {self.passed} resolvers that passed the canaries are left in the pool; the rest are benched")

    def benched(self) -> int:
        return len(self.states) - len(self.active)

    # --- re-checks of benched resolvers ---

    def start_rechecks(self) -> None:
        self._recheck_task = asyncio.create_task(self._recheck_loop())

    async def stop(self) -> None:
        for task in [self._recheck_task, *self._rechecks]:
            if task is not None:
                task.cancel()
        await asyncio.gather(*[task for task in [self._recheck_task, *self._rechecks] if task is not None], return_exceptions=True)
        self._recheck_task = None
        self._rechecks = set()

    async def _recheck_loop(self) -> None:
        while True:
            now = self.clock()
            for state in self.states.values():
                if state.benched_until is not None and not state.rechecking and state.benched_until <= now:
                    state.rechecking = True
                    task = asyncio.create_task(self._recheck(state))
                    self._rechecks.add(task)
                    task.add_done_callback(self._rechecks.discard)
            await self.sleep(RECHECK_INTERVAL)

    async def _recheck(self, state: ResolverState) -> None:
        try:
            healthy = await self.passes_canaries(state.server)
        finally:
            state.rechecking = False
        if healthy:
            state.benched_until = None
            state.bench_time = BENCH_FIRST
            state.recent.clear()
            self.active.append(state.server)
        else:
            state.bench_time = min(state.bench_time * 2, BENCH_MAX)
            state.benched_until = self.clock() + state.bench_time
