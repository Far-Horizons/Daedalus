# The resolver pool: many public DNS resolvers, each asked only a little, so none of them throttles a fast run.
#
# - Before the run, every resolver on the list gets two canary questions; only the ones that answer both right join:
#     a random label under example.com (no wildcard there) must be NXDOMAIN: catches resolvers that invent IPs for names
#     that don't exist (NXDOMAIN hijacking), which would make every candidate look real;
#     one.one.one.one must answer 1.1.1.1 and/or 1.0.0.1 and nothing else: catches broken, filtering or poisoned ones.
# - Each query takes the next healthy resolver in turn, but no resolver more than per_resolver_rate times a second. The turn
#   order is shuffled once after the canaries: public lists are often sorted by address, so in list order a run would go
#   through one network after another, and a bad network would show up as a burst of failures.
# - When a resolver fails a query, the resolver asks a trusted resolver the same (the referee, see HuginnResolver). If that
#   one answers, the failure was this resolver's (at_fault): an error answer (refused, server failure, ...) drops it for the
#   rest of the run, a timeout after 2 in a row (an answered query in between resets the count; a lost packet happens).
#   Dropped resolvers don't come back: the canaries can't tell a resolver that refuses this target's domain from a good one.
# - When the trusted resolvers contradict what a resolver said about whether a name exists (a made-up address or "exists",
#   or a name hidden behind NXDOMAIN), it lied (lied) and is dropped at once.
# - If every resolver is dropped, the resolver carries on through the trusted resolvers alone (with a warning).
# - Every query through the pool is counted per resolver; at the end of a run, describe_usage() tells whether the unanswered
#   ones sit with a few resolvers that never answer (bad resolvers) or are spread over most of them (more likely the target),
#   which kind they were (no answer, refused, server failure, other failure), and the reasons resolvers gave for their errors
#   (Extended DNS Errors, e.g. "blocked").
# The canaries go to the resolvers and are about example.com and one.one.one.one: never about the target.
#
# TrustedResolvers, at the bottom: the few trusted resolvers (probes, the referee, confirmations). No canaries, never dropped;
# each has its own pacer, because each can have its own limit (9.9.9.9 drops our queries past roughly 20-30/s, while
# 1.1.1.1 and 8.8.8.8 carry 50/s), and a lookup goes to whichever can go soonest.
from collections import Counter
from dataclasses import dataclass, field
from Huginn.HuginnEngine import EngineResult, Outcome
from Huginn.HuginnPacer import Pacer
from Huginn.HuginnWire import RCODE_REFUSED, RCODE_SERVFAIL, extended_error_name
import asyncio
import ipaddress
import random
import string
import time
import dns.rdatatype

CANARY_PARENT = "example.com"           # reserved by IANA for examples; has no wildcard, so a random name under it doesn't exist
CANARY_LABEL_LENGTH = 12
KNOWN_NAME = "one.one.one.one"          # Cloudflare keeps this name's addresses fixed on purpose
KNOWN_IPS = {"1.1.1.1", "1.0.0.1"}
# The defaults for CANARY_IN_FLIGHT, TIMEOUTS_IN_A_ROW, LOW_POOL_SHARE and TRUSTED_MIN_RATE are used when no setting is
# given (tests); a run passes HuginnConfig's canary_in_flight, pool_timeouts_in_a_row, pool_low_share and trusted_min_rate
CANARY_IN_FLIGHT = 200                  # resolvers checked at the same time

TIMEOUTS_IN_A_ROW = 2                   # timeouts the referee answered, with no answered query between, that drop a resolver
LOW_POOL_SHARE = 0.10                   # warn when fewer than 10% of the resolvers that passed are left
UNCONFIRMED_CLAIMS = 3                  # claims the trusted resolvers could never confirm, before a resolver is dropped

A = dns.rdatatype.RdataType.A

# Why a resolver failed its canaries, in the order they're checked (the first that applies is the reason). These only
# label a failure: a resolver passes when both canaries are answered right, whatever the labels below would say
ERROR = "error"                             # something broke while asking
NO_ANSWER = "no answer"                     # a canary timed out
REFUSED = "refused"                         # REFUSED: won't answer this (policy: not for strangers, or the domain is blocked)
SERVER_FAILURE = "server failure"           # SERVFAIL: tried and couldn't (the zone's servers unreachable, DNSSEC failed, ...)
OTHER_FAILURE = "other failure"             # any other error code, an unreadable answer, or the server unreachable
NOT_RECURSIVE = "not recursive"             # an answer with RA off: a server that only answers for its own zones
CLAIMS_EXISTS = "said a made-up name exists"    # NOERROR without records for the made-up name
INVENTED = "invented an answer"             # records for the made-up name (NXDOMAIN hijacking)
WRONG_KNOWN = "wrong known answer"          # one.one.one.one wrong, or without an address
FAILURE_REASONS = [NO_ANSWER, REFUSED, SERVER_FAILURE, OTHER_FAILURE, NOT_RECURSIVE, CLAIMS_EXISTS, INVENTED, WRONG_KNOWN, ERROR]   # the summary's order
ERROR_ANSWERS = [REFUSED, SERVER_FAILURE, OTHER_FAILURE]   # the failures that are an answer (with an error code)


def split_by_networks(servers: list[str], networks: list[str]) -> tuple[list[str], list[str]]:
    # (kept, left out): the servers outside every one of the networks, and the ones inside one (decision P2 A)
    parsed = [ipaddress.ip_network(network) for network in networks]
    kept, left_out = [], []
    for server in servers:
        address = ipaddress.ip_address(server)
        (left_out if any(address in network for network in parsed if network.version == address.version) else kept).append(server)
    return kept, left_out


def failure_kind(result: EngineResult) -> str | None:
    # which kind of failure a query was, labelled as in the summaries; None when it was answered (NOERROR or NXDOMAIN)
    if result.outcome == Outcome.TIMEOUT:
        return NO_ANSWER
    if result.outcome != Outcome.FAILED:
        return None
    if result.rcode == RCODE_REFUSED:
        return REFUSED
    if result.rcode == RCODE_SERVFAIL:
        return SERVER_FAILURE
    return OTHER_FAILURE


@dataclass
class ResolverState:
    server: str
    next_free: float = 0.0              # the earliest time it may get its next query (per_resolver_rate)
    dropped: bool = False               # out of the pool for the rest of the run (see at_fault)
    faults: int = 0                     # failures the referee (a trusted resolver) answered: this resolver's fault, not the target's
    timeouts_in_a_row: int = 0          # timeouts the referee answered since its last answered query
    lies: int = 0                       # answers the trusted resolvers contradicted on whether a name exists (see lied)
    unconfirmed: int = 0                # claims that a name exists the trusted resolvers could never confirm (see unconfirmed)
    dropped_for: str | None = None      # why it was dropped: a failure kind, "lied" or "unconfirmable"
    asked: int = 0                      # queries through the pool, for the usage summary (dropped or not)
    unanswered: int = 0                 # ... of which got no answer or an error
    failure_kinds: Counter = field(default_factory=Counter)    # those by kind (failure_kind), for describe_each


class ResolverPool:
    def __init__(self, servers: list[str], per_resolver_rate: int, ask, clock=time.monotonic, sleep=asyncio.sleep,
                 report=None, warn=None, shuffle=random.shuffle, canary_in_flight: int = CANARY_IN_FLIGHT,
                 timeouts_in_a_row: int = TIMEOUTS_IN_A_ROW, low_share: float = LOW_POOL_SHARE, on_drop=None,
                 unconfirmed_claims: int = UNCONFIRMED_CLAIMS):
        # ask(server, name, rtype) -> EngineResult: one query to that very server (the engine, for the canaries)
        self.canary_in_flight = canary_in_flight    # resolvers checked at the same time
        self.timeouts_in_a_row = timeouts_in_a_row  # timeouts the referee answered, in a row, that drop a resolver
        self.low_share = low_share                  # warn when fewer than this share of the resolvers that passed are left
        self.unconfirmed_claims = unconfirmed_claims    # claims the trusted resolvers could never confirm, before a resolver is dropped
        self.on_drop = on_drop                      # on_drop(server, why): told of every drop (why: a failure kind, or "lied")
        self.states = {server: ResolverState(server) for server in servers}
        self.active: list[str] = []         # the ones in use, in the order they take turns
        self.cursor = 0
        self.spacing = 1 / per_resolver_rate
        self.ask = ask
        self.clock, self.sleep = clock, sleep
        self.report = report if report is not None else (lambda message: None)
        self.warn = warn if warn is not None else self.report
        self.shuffle = shuffle              # shuffles the turn order after the canaries (replaceable for tests)
        self.passed = 0                     # how many passed the canaries at the start
        self.failures: Counter = Counter()  # why the others failed: reason -> how many
        self.unanswered: Counter = Counter()        # queries through the pool that failed, by kind (failure_kind)
        self.reasons_given: Counter = Counter()     # error answers by (kind, Extended DNS Error code or None)
        self.faults: Counter = Counter()            # failures the referee answered, by kind (see at_fault)
        self.liars = 0                              # resolvers dropped for lying (see lied)
        self.unconfirmable = 0                      # resolvers dropped for claims nobody could confirm (see unconfirmed)
        self.low_warned = False

    @classmethod
    def fixed(cls, servers: list[str], per_resolver_rate: int, clock=time.monotonic, sleep=asyncio.sleep) -> "ResolverPool":
        # resolvers trusted as they are (the trusted resolvers): no canaries, never dropped, only taking turns at a rate
        pool = cls(servers, per_resolver_rate, ask=None, clock=clock, sleep=sleep)
        pool.active = list(pool.states)
        pool.passed = len(pool.active)
        return pool

    # --- the canaries ---

    async def canary_failure(self, server: str) -> str | None:
        # None if the resolver passes both canaries, otherwise why it failed (one of FAILURE_REASONS)
        label = "".join(random.choices(string.ascii_lowercase + string.digits, k=CANARY_LABEL_LENGTH))
        try:
            missing, known = await asyncio.gather(self.ask(server, f"{label}.{CANARY_PARENT}", A), self.ask(server, KNOWN_NAME, A))
        except Exception:
            return ERROR        # something broke while asking: no reason to trust this resolver
        if Outcome.TIMEOUT in (missing.outcome, known.outcome):
            return NO_ANSWER
        for result in (missing, known):
            if result.outcome == Outcome.FAILED:
                return failure_kind(result)     # refused, server failure or other failure
        # the made-up name: a plain NXDOMAIN, nothing else
        missing_right = missing.outcome == Outcome.NXDOMAIN and missing.message is None
        # the known name: its addresses, and only those
        known_ips = set()
        if known.outcome == Outcome.NOERROR and known.message is not None:
            known_ips = {rdata.to_text() for rrset in known.message.answer if rrset.rdtype == A for rdata in rrset}
        known_right = bool(known_ips) and known_ips <= KNOWN_IPS
        if missing_right and known_right:
            return None
        # failed: find the best label for why
        if not (missing.recursive and known.recursive):
            return NOT_RECURSIVE
        if not missing_right:
            has_records = missing.message is not None and any(len(rrset) for rrset in missing.message.answer)
            return INVENTED if has_records else CLAIMS_EXISTS
        return WRONG_KNOWN

    async def check_all(self, on_checked=None) -> int:
        # every resolver on the list, canary_in_flight at a time; the ones that pass take turns from now on, the others are dropped
        # and counted by reason (self.failures). on_checked(reason) is called after each one, None for a pass (for the status line)
        limit = asyncio.Semaphore(self.canary_in_flight)

        async def check(server: str) -> tuple[str, str | None]:
            async with limit:
                reason = await self.canary_failure(server)
            if on_checked is not None:
                on_checked(reason)
            return server, reason

        outcomes = await asyncio.gather(*(check(server) for server in self.states))
        self.failures = Counter(reason for _, reason in outcomes if reason is not None)
        passing = [server for server, reason in outcomes if reason is None]
        self.states = {server: self.states[server] for server in passing}
        self.active = list(passing)
        self.shuffle(self.active)
        self.passed = len(passing)
        return self.passed

    # --- taking turns ---

    async def pick(self) -> str:
        # the next resolver in turn, waiting until it may get another query. With nobody left the resolver asks the trusted
        # resolvers instead (it checks `active` first), so an empty pool here is a bug
        if not self.active:
            raise RuntimeError("no resolver left in the pool")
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

    # --- health ---

    def record(self, result: EngineResult) -> None:
        # how a query through the pool went: counted for the usage summary; an answer ends a run of timeouts
        state = self.states.get(result.server)
        if state is None:
            return
        state.asked += 1
        kind = failure_kind(result)
        if kind is not None:
            state.unanswered += 1
            state.failure_kinds[kind] += 1
            self.unanswered[kind] += 1
            if kind in ERROR_ANSWERS:
                self.reasons_given[(kind, result.ede)] += 1
        else:
            state.timeouts_in_a_row = 0

    def at_fault(self, result: EngineResult) -> None:
        # the referee: a trusted resolver answered the question this resolver failed (result), so the failure was the
        # resolver's, not the target's. An error answer drops it at once: it won't or can't resolve this target. A timeout
        # may be a lost packet, so only timeouts_in_a_row of them drop it
        state = self.states.get(result.server)
        if state is None:
            return
        state.faults += 1
        self.faults[failure_kind(result)] += 1
        if state.dropped:
            return      # an answer still on its way when it was dropped
        if result.outcome == Outcome.TIMEOUT:
            state.timeouts_in_a_row += 1
            if state.timeouts_in_a_row < self.timeouts_in_a_row:
                return
        self._drop(state, failure_kind(result))

    def lied(self, server: str) -> None:
        # the trusted resolvers contradicted what this resolver said about whether a name exists: a made-up address or
        # "exists" (a block page), or a name that exists hidden behind NXDOMAIN. Different addresses are no lie (CDNs answer
        # differently per resolver), so the resolver only hears this for a contradiction on existence. Dropped at once
        state = self.states.get(server)
        if state is None:
            return
        state.lies += 1
        if not state.dropped:
            self.liars += 1
            self._drop(state, "lied")

    def describe_faults(self) -> str:
        # e.g. "3,500 refused, 250 no answer": the failures the referee answered, by kind, in the summary's order
        return ", ".join(f"{self.faults[kind]:,} {kind}" for kind in [NO_ANSWER, *ERROR_ANSWERS] if self.faults[kind])

    def unconfirmed(self, server: str) -> None:
        # a claim of this resolver that a name exists, which the trusted resolvers could never confirm (they got no answer):
        # the name is in a part of the zone nobody can reach. An honest resolver fails there too (SERVFAIL, a timeout);
        # "exists" there is a lie that can't be caught by contradiction (decision P2 B: on canterbury.ac.nz most of the
        # 1,225 unverified names were such claims). A few are allowed (an old cache can answer for a zone that broke since)
        state = self.states.get(server)
        if state is None:
            return
        state.unconfirmed += 1
        if state.unconfirmed >= self.unconfirmed_claims and not state.dropped:
            self.unconfirmable += 1
            self._drop(state, "unconfirmable")

    def discredited(self, server: str) -> bool:
        # dropped for what it claimed (a lie, or too many claims nobody could confirm), not for failing
        state = self.states.get(server)
        return state is not None and state.dropped_for in ("lied", "unconfirmable")

    def _drop(self, state: ResolverState, why: str) -> None:
        state.dropped = True
        state.dropped_for = why
        self.active.remove(state.server)
        if self.on_drop is not None:
            self.on_drop(state.server, why)
        if not self.active:
            self.warn(f"every one of the {self.passed:,} resolvers that passed the canaries has been dropped (failures the trusted "
                      f"resolvers could answer, or lies); carrying on through the trusted resolvers alone")
        elif not self.low_warned and len(self.active) < self.passed * self.low_share:
            self.low_warned = True
            self.warn(f"only {len(self.active):,} of the {self.passed:,} resolvers that passed the canaries are left in the pool; "
                      f"the rest were dropped (failures the trusted resolvers could answer, or lies)")

    def describe_failures(self) -> str:
        # e.g. "7,912 no answer, 301 invented an answer"; only the reasons that occurred, in a fixed order
        return ", ".join(f"{self.failures[reason]:,} {reason}" for reason in FAILURE_REASONS if self.failures[reason])

    def describe_usage(self) -> list[str]:
        # for the end of a run: how the queries through the pool went, and where the unanswered ones are. Bad resolvers show
        # up as "never answered"; a target (or network) that drops queries shows up as unanswered spread over "answered some"
        asked = [state for state in self.states.values() if state.asked]
        if not asked:
            return []
        lookups = sum(state.asked for state in asked)
        unanswered = sum(state.unanswered for state in asked)
        kinds = ", ".join(f"{self.unanswered[kind]:,} {kind}" for kind in [NO_ANSWER, *ERROR_ANSWERS])
        lines = [f"resolver pool: {lookups:,} lookups to {len(asked):,} resolvers (about {lookups / len(asked):.1f} each); "
                 f"{unanswered:,} unanswered ({unanswered / lookups:.0%}: {kinds})"]
        if unanswered:
            never = [state for state in asked if state.unanswered == state.asked]
            some = [state for state in asked if 0 < state.unanswered < state.asked]
            every = len(asked) - len(never) - len(some)
            lines.append(f"resolver pool: {len(never):,} resolvers never answered "
                         f"({sum(state.asked for state in never):,} of the unanswered), "
                         f"{len(some):,} answered some ({sum(state.unanswered for state in some):,}), "
                         f"{every:,} answered every lookup")
        if self.reasons_given:
            lines.append(f"resolver pool: reasons given: {self.describe_reasons()}")
        return lines

    def describe_reasons(self) -> str:
        # the Extended DNS Errors that came with the error answers, per kind, most first; "none" for answers without one.
        # e.g. "refused: 3,100 blocked, 400 none; server failure: 200 no reachable authority, 80 none"
        parts = []
        for kind in ERROR_ANSWERS:
            counts = Counter({("none" if ede is None else extended_error_name(ede)): count
                              for (each_kind, ede), count in self.reasons_given.items() if each_kind == kind})
            if counts:
                listed = ", ".join(f"{count:,} {reason}" for reason, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])))
                parts.append(f"{kind}: {listed}")
        return "; ".join(parts)

    def describe_each(self) -> str:
        # every resolver on its own, in list order: for the few trusted resolvers, to see which one has trouble. e.g.
        # "1.1.1.1: 4,210 lookups, 0% unanswered; 9.9.9.9: 4,200 lookups, 31% unanswered (1,250 server failure, 50 no answer)"
        return "; ".join(self._describe_one(state) for state in self.states.values())

    def describe_failure_kinds(self, server: str) -> str:
        # e.g. "1,200 no answer, 300 server failure": this resolver's failures by kind, in a fixed order; empty without any
        state = self.states[server]
        return ", ".join(f"{state.failure_kinds[kind]:,} {kind}" for kind in [NO_ANSWER, *ERROR_ANSWERS] if state.failure_kinds[kind])

    def _describe_one(self, state: ResolverState) -> str:
        part = f"{state.server}: {state.asked:,} lookups"
        if state.asked:
            part += f", {state.unanswered / state.asked:.0%} unanswered"
        kinds = self.describe_failure_kinds(state.server)
        if kinds:
            part += f" ({kinds})"
        return part

    def dropped(self) -> int:
        return len(self.states) - len(self.active)


TRUSTED_MIN_RATE = 1        # the slowest a trusted resolver's pacer goes; one that stops answering then gets almost nothing


class TrustedResolvers(ResolverPool):
    """The trusted resolvers: taken as they are (no canaries, never dropped), counted like the pool (record, describe_each).
    Each has its own Pacer, from max_rate down to min_rate: it slows down on its own failures and speeds up again,
    like the run's pacer. A lookup goes to whichever can go soonest (take_turn), so one that has to go slowly doesn't hold
    the others back, and takes most of the work off it."""

    def __init__(self, servers: list[str], max_rate: float, report=None, context=None, clock=time.monotonic, sleep=asyncio.sleep,
                 min_rate: float = TRUSTED_MIN_RATE, pacer_settings: dict | None = None):
        # report(message): where the pacers' rate changes go, each prefixed with its resolver; context(): where the run is.
        # pacer_settings: the pacer thresholds (window_size, slow_down_share, ...), the same as the run's pacer
        super().__init__(servers, max_rate, ask=None, clock=clock, sleep=sleep)
        self.active = list(self.states)
        self.passed = len(self.active)
        report = report if report is not None else (lambda message: None)
        self.since = clock()      # when they were set up, for average_rate
        self.pacers = {server: Pacer(max_rate, min_rate, report=self._prefixed(report, server), context=context,
                                     clock=clock, sleep=sleep, **(pacer_settings or {}))
                       for server in self.states}

    @staticmethod
    def _prefixed(report, server: str):
        return lambda message: report(f"trusted {server}: {message}")

    async def take_turn(self) -> tuple[str, int]:
        # the trusted resolver whose next free slot comes first (the first in list order on a tie), and its turn: waits for
        # it, and returns the server with what its pacer's wait_turn returned (hand that back to record). No await between
        # choosing and claiming the slot, so two lookups can't both count on the same free slot
        server = min(self.active, key=lambda each: self.pacers[each].next_start)
        started_with = await self.pacers[server].wait_turn()
        return server, started_with

    def record(self, result: EngineResult, started_with: int | None = None, judge: bool = True) -> None:
        # counted like the pool's, and told to that resolver's pacer: an answer (NOERROR, NXDOMAIN) or not.
        # judge False: counted, but not part of its rate decisions (see Pacer.record)
        super().record(result)
        pacer = self.pacers.get(result.server)
        if pacer is not None and started_with is not None:
            pacer.record(failure_kind(result) is None, started_with, judge=judge)

    def restart(self) -> None:
        # a new phase: every trusted resolver's pacer back to its full rate (decision K4)
        for pacer in self.pacers.values():
            pacer.restart()

    def average_rate(self, server: str) -> float:
        # lookups per second this resolver handled on average, since the trusted resolvers were set up (decision Q4: the
        # rate it "ended at" said little, the last phase restarts every pacer at the full rate)
        seconds = self.clock() - self.since
        return self.states[server].asked / seconds if seconds > 0 else 0.0

    def _describe_one(self, state: ResolverState) -> str:
        # e.g. "9.9.9.9: 3,987 lookups, 3% unanswered (120 no answer), average 12.3/s"
        return f"{super()._describe_one(state)}, average {self.average_rate(state.server):.3g}/s"
