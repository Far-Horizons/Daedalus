from dataclasses import dataclass, field
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnEngine import EngineResult, HuginnEngine, Outcome
from Huginn.HuginnIO import load_resolver_list, file_age_days
from Huginn.HuginnPacer import Pacer
from Huginn.HuginnResolverPool import ResolverPool, TrustedResolvers, failure_kind, split_by_networks
from Huginn.HuginnResults import Lie, NameSource, DNSRecord, FailedQuery, ResolvedDomain, DanglingDomain, WildcardParent, ResolverResult, StopReason
from collections import Counter
from collections.abc import Iterable
from common.console import format_duration
from common.display import PanelData, Section, make_display, rate_text
from common.domains import parse_domain
from common.scope import in_scope
import pathlib
import random
import string
import asyncio
import ipaddress
import signal
import time
import dns.rdatatype, dns.message

FEED_AHEAD_MIN = 1_000      # the name phase keeps twice the lookups in flight waiting in its queue, and at least this many
FEED_INTERVAL = 0.01        # how often the feeder tops the queue up again (seconds)


class RunStop:
    """Whether, and why, a run has to stop early. Set by Ctrl-C, SIGTERM or a stall; the first reason counts."""

    def __init__(self):
        self.reason: StopReason | None = None
        self.event = asyncio.Event()

    def request(self, reason: StopReason) -> None:
        if self.reason is None:
            self.reason = reason
            self.event.set()


class Progress:
    """How far one phase (probing parents, or resolving names) is, for the status line."""

    def __init__(self, total: int, pacer, clock=time.monotonic):
        # pacer: anything with `lookups` and `unanswered` counts (the run's Pacer; for the canary checks a plain counter)
        self.total = total
        self.done = 0       # parents probed, or names finished (found, gone, or given up)
        self.pacer = pacer
        self.clock = clock
        self.started = clock()      # each phase has its own timer
        self.ended: float | None = None
        self.last_time = self.started
        self.last_lookups = pacer.lookups
        self.last_unanswered = pacer.unanswered

    def count(self) -> str:
        # e.g. "795/1,590 (50%)". Rounded down, so 100% only shows when everything is done; an empty phase is complete
        percent = self.done * 100 // self.total if self.total else 100
        return f"{self.done:,}/{self.total:,} ({percent}%)"

    def finish(self) -> None:
        self.ended = self.clock()

    def elapsed(self) -> float:
        # seconds since the phase started; frozen once it has finished
        end = self.ended if self.ended is not None else self.clock()
        return end - self.started

    def lookups_per_second(self) -> float:
        # measured since the previous status line, so it shows what is happening now, not an average of the whole run
        now = self.clock()
        elapsed = now - self.last_time
        rate = (self.pacer.lookups - self.last_lookups) / elapsed if elapsed > 0 else 0.0
        self.last_time = now
        self.last_lookups = self.pacer.lookups
        return rate

    def pace(self) -> str:
        # for the status lines of the paced phases, e.g. "48.2 lookups/s, no answer: 12%": both since the previous status
        # line, so they show what is happening now. "-" when no lookup finished in that time
        lookups = self.pacer.lookups - self.last_lookups
        unanswered = self.pacer.unanswered - self.last_unanswered
        self.last_unanswered = self.pacer.unanswered
        share = f"{unanswered / lookups:.0%}" if lookups else "-"
        return f"{self.lookups_per_second():.1f} lookups/s, no answer: {share}"


def describe_moment(phases: list[tuple[str, Progress]]) -> str:
    # where a run is, for the pacer's messages: the phase running now, how long it has run and how far it is,
    # e.g. "resolving 2m31s, 1,204/13,230"; empty before the first phase
    if not phases:
        return ""
    label, progress = phases[-1]
    return f"{label} {format_duration(progress.elapsed())}, {progress.done:,}/{progress.total:,}"


def network_block(address: str) -> str:
    # the network an address belongs to, for grouping: its /16 for IPv4, its /32 for IPv6 (roughly one provider's block).
    # Anything that isn't an address is a group of its own
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    return str(ipaddress.ip_network(f"{address}/{16 if ip.version == 4 else 32}", strict=False))


def describe_liar_networks(lies: list, top: int = 5) -> str:
    # e.g. "162.159.0.0/16: 812, 172.64.0.0/16: 400, 104.16.0.0/16: 12 (and 31 more networks)": distinct lying resolvers
    # per network block, the biggest first (decision P1: to see whether the liars come from one provider)
    blocks = Counter(network_block(server) for server in {lie.server for lie in lies})
    biggest = blocks.most_common(top)
    text = ", ".join(f"{block}: {count:,}" for block, count in biggest)
    if len(blocks) > top:
        text += f" (and {len(blocks) - top:,} more networks)"
    return text


def describe_phase_times(phases: list[tuple[str, Progress]]) -> str:
    # e.g. "8m31s wildcard probing, 26m23s resolving"; a phase that didn't run isn't in the list
    return ", ".join(f"{format_duration(progress.elapsed())} {label}" for label, progress in phases)


def nearest_probed_ancestor(name: str, probed: set[str]) -> str | None:
    # the closest name above name that was probed, skipping the ones that weren't
    ancestor = name
    while "." in ancestor:
        ancestor = ancestor.partition(".")[2]
        if ancestor in probed:
            return ancestor
    return None


def same_wildcard(deeper: WildcardParent, upper: WildcardParent) -> bool:
    # both kinds of answer must fit: an IP wildcard and a dangling one are different wildcards, even though an empty set fits anywhere
    return deeper.ips.issubset(upper.ips) and deeper.dangling_targets.issubset(upper.dangling_targets)


def is_wildcard_answer(ips: set[str], dangling_target: str | None, wildcard: WildcardParent) -> bool:
    # a dangling name is a wildcard answer when it points where the wildcard points; a name with IPs when they all belong to the wildcard
    if dangling_target is not None:
        return dangling_target in wildcard.dangling_targets
    return bool(ips) and ips.issubset(wildcard.ips)


def merge_wildcards(wildcards: dict[str, WildcardParent], probed: set[str]) -> dict[str, str]:
    """For every wildcard parent: the parent of the entry it belongs to, which is itself or a wildcard higher up.

    A wildcard answers for every name below it that doesn't exist, at any depth, so a parent that doesn't exist
    (account.wild under *.wild) looks like a wildcard of its own when probed. A wildcard parent is merged into its
    nearest probed ancestor when that ancestor is a wildcard and every IP (and dangling target) the deeper probes saw
    is one of its own.
    A probed ancestor that isn't a wildcard exists, and a name that exists blocks the wildcard above it: no merge.
    """
    top: dict[str, str] = {}
    # shallowest first, so a wildcard's ancestors already know where they belong
    for parent in sorted(wildcards, key=lambda name: name.count(".")):
        ancestor = nearest_probed_ancestor(parent, probed)
        # ancestor in top: the nearest probed ancestor is a wildcard (every shallower wildcard is already in top)
        if ancestor is not None and ancestor in top and same_wildcard(wildcards[parent], wildcards[top[ancestor]]):
            top[parent] = top[ancestor]
        else:
            top[parent] = parent
    return top


def collapse_wildcards(wildcards: dict[str, WildcardParent], top: dict[str, str]) -> dict[str, WildcardParent]:
    """Only the top entries, each with the names rejected under every parent merged into it added to its count.
    Run once, at the end: until then every rejection is counted on the name's own parent, so a merge that changes
    later (after the re-probe) never moves a count to the wrong entry."""
    for parent, top_parent in top.items():
        if top_parent != parent:
            wildcards[top_parent].rejected += wildcards[parent].rejected
    return {top_parent: wildcards[top_parent] for top_parent in set(top.values())}


@dataclass
class LookupResult:
    nxdomain: bool
    records: list[DNSRecord]
    answered_types: list[dns.rdatatype.RdataType]
    failed_types: list[dns.rdatatype.RdataType]
    dangling_target: str | None = None      # the name is a CNAME chain that ends in this name, which doesn't exist
    claimed_by: set[str] = field(default_factory=set)   # pool resolvers whose answers say the name exists (not the referee's)
    denied_by: str | None = None            # the pool resolver behind a plain NXDOMAIN (not the referee's)
    straight_from_trusted: bool = False     # every type was asked straight through the trusted resolvers (no pool, no referee)

@dataclass
class ProbeRound:
    """What one round of wildcard probes (wildcard_probes random names under a parent) found out."""
    ips: set[str]       # every A/AAAA value the probes got; any IP means a wildcard
    answered: bool      # at least one probe got a clean answer: NXDOMAIN, or every type answered
    dangling_targets: set[str] = field(default_factory=set)    # probes that got a dangling CNAME: a wildcard too


@dataclass
class _QueryCount:
    lookups: int = 0        # stands in for the pacer's count on the canary checks' status line (they aren't paced)
    unanswered: int = 0     # not counted for the canaries: their status line shows how many passed instead


@dataclass
class PendingParent:
    name: str
    failed_rounds: int = 0      # rounds in which every probe failed (timeout, SERVFAIL)
    finished: bool = False      # has an outcome: wildcard, no wildcard, or unknown
    retry_at: float = 0.0       # not before this time (the resolver's clock): the cool-down after a failed round
    again: bool = False         # a re-probe: every round failed before, so no round is judged by the pacers (decision K2)


@dataclass
class PendingName:
    name: str
    remaining_types: dict[dns.rdatatype.RdataType, int] # dict key is record type, value is how many times it has failed
    records: list[DNSRecord]
    given_up: dict[dns.rdatatype.RdataType, int]
    source: NameSource
    answered: bool = False
    dangling_target: str | None = None
    last_round: bool = False # if the first type repeatedly fails (NoNameservers, Timeout) the other types all get 1 try if they have not been tried yet
    retry_at: float = 0.0       # not before this time (the resolver's clock): the cool-down after a failed attempt
    confirming: bool = False    # asked through the trusted resolvers, to confirm what the pool said (see _conclude)
    claimed_records: list[DNSRecord] = field(default_factory=list)  # what the pool answered, kept for unverified
    vouched_by: set[str] = field(default_factory=set)    # pool resolvers whose answers say this name exists
    pool_claim: bool | None = None  # confirming: the pool said it exists (True) or doesn't (False); None: no claim to judge
    claimed_by: set[str] = field(default_factory=set)    # confirming: the pool resolvers behind that claim
    wildcard_check: bool = False    # confirming a pool NXDOMAIN for a name right under a known wildcard (see _conclude_not_found)
    again: bool = False         # a late trusted check: it failed before, so no lookup is judged by the pacers (decision K2)
    only_trusted: bool = True   # every round so far went straight through the trusted resolvers (the pool was empty)
    done: bool = False          # has its place in the results (or is dropped): set by the worker

class HuginnResolver:
    def __init__(self, config: HuginnConfig):
        self.config = config
        # the engine sends the queries: with a resolver list through a pool of them (built per run, see _prepare_pool),
        # without one to this machine's DNS servers, in their order
        self.pool_servers: list[str] | None = None
        self.skipped_resolver_lines = 0
        self.excluded_resolvers: list[str] = []     # on the list, but in pool_exclude_networks
        if self.config.resolvers_path is not None:
            listed, self.skipped_resolver_lines = load_resolver_list(self.config.resolvers_path)
            # resolvers in pool_exclude_networks never enter the pool, so they get no canary checks either (decision P2 A)
            self.pool_servers, self.excluded_resolvers = split_by_networks(listed, self.config.pool_exclude_networks)
            if not self.pool_servers and self.excluded_resolvers:
                raise ValueError(f"every resolver in resolvers_path ({self.config.resolvers_path!r}) is in pool_exclude_networks; "
                                 f"pass --pool-exclude-networks with nothing after it to use them anyway")
            if not self.pool_servers:
                raise ValueError(f"resolvers_path ({self.config.resolvers_path!r}) holds no resolver IP addresses")
            self.engine = HuginnEngine(self.pool_servers, timeout=self.config.resolver_timeout)
        else:
            self.engine = HuginnEngine.from_system(timeout=self.config.resolver_timeout)
        self.rtypes = [dns.rdatatype.from_text(rtype_string) for rtype_string in self.config.resolver_rtypes]
        self.trusted: TrustedResolvers | None = None    # the trusted resolvers during a run with a resolver list (see _prepare_pool)
        self.refereed = 0                           # pool failures asked again through the trusted resolvers, this run (_referee)
        self.confirmations: Counter = Counter()     # the pool's claims the trusted resolvers judged: agreed, contradicted, unanswered
        self.display = None                         # the run's display, during a run (see _event)
        self.wildcard_checks: Counter = Counter()   # the same for pool NXDOMAINs right under a known wildcard
        self.clock = time.monotonic     # for the run's timers and the retry cool-downs; tests swap it for a fake clock
        self.retry_cooldown = self.config.retry_cooldown    # tests set it to 0, so a retry doesn't make them wait

    def resolve_all(self, generated: Iterable[str], input_names: Iterable[str] = (), inferred_names: Iterable[str] = ()) -> ResolverResult:
        return asyncio.run(self._resolve_all_async(generated, input_names, inferred_names))

    async def _resolve_all_async(self, generated: Iterable[str], input_names: Iterable[str] = (), inferred_names: Iterable[str] = ()) -> ResolverResult:
        results = ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[])
        # every name is resolved once; if it was passed in more than one group, input wins over inferred, and inferred over generated
        sources: dict[str, NameSource] = {}
        for name in generated:
            sources[name] = NameSource.GENERATED
        for name in inferred_names:
            sources[name] = NameSource.INFERRED
        for name in input_names:
            sources[name] = NameSource.INPUT
        self._check_scope(sources)
        display = make_display(self.config.output, self.config.verbose, self.config.silent)
        started = self.clock()
        self.refereed = 0
        self.confirmations = Counter()
        self.wildcard_checks = Counter()
        self.lies: list[Lie] = []    # every contradicted claim of this run, for the result (decision P1)
        self.unconfirmed_claims: dict[str, set[str]] = {}  # unverified names nobody could confirm -> the pool resolvers behind them
        self.discarded = 0          # of those, the names every claimant of was dropped for what it claimed (decision D2)
        self.display = display      # for events from deep inside the run (_event); put away at the end

        def elapsed() -> str:
            return format_duration(self.clock() - started)

        stop = RunStop()

        def on_stall(message: str) -> None:
            display.error(message + "; stopping and saving what was found so far")
            stop.request(StopReason.STALLED)

        # one pacer for the whole run: probes and names share the same rate
        pacer = Pacer(max_rate=self.config.resolver_rate, min_rate=self.config.resolver_min_rate, report=lambda message: display.event("rate", message), on_stall=on_stall,
                      **self.config.pacer_settings())
        display.set_title(self._title(len(sources)))
        display.set_panels(lambda: self._panels(pacer, results))
        restore_signals = self._catch_stop_signals(stop, display)
        try:
            return await self._run_phases(sources, results, pacer, stop, display, elapsed)
        finally:
            display.close()     # the dashboard gives the terminal back, also after an error
            restore_signals()
            self.engine.pool = None
            self.trusted = None
            self.display = None
            await self.engine.close()

    def _catch_stop_signals(self, stop: RunStop, display):
        # Ctrl-C (SIGINT) and kill (SIGTERM) stop the run cleanly instead of killing it, so what was found is kept.
        # Returns a function that puts the previous handlers back.
        loop = asyncio.get_running_loop()
        previous = {}

        def interrupted() -> None:
            display.error("interrupted: stopping and saving what was found so far")
            stop.request(StopReason.INTERRUPTED)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                handler = signal.getsignal(sig)
                loop.add_signal_handler(sig, interrupted)
                previous[sig] = handler
            except (NotImplementedError, RuntimeError, ValueError):
                pass    # signals can't be caught here (e.g. not in the main thread): Ctrl-C works as it normally does

        def restore() -> None:
            for sig, handler in previous.items():
                loop.remove_signal_handler(sig)
                signal.signal(sig, handler)
        return restore

    async def _run_phases(self, sources: dict[str, NameSource], results: ResolverResult, pacer: Pacer, stop: RunStop,
                          display, elapsed) -> ResolverResult:
        phases: list[tuple[str, Progress]] = []     # the phases that ran, in order, for the summary line
        pacer.context = lambda: describe_moment(phases)     # rate changes say in which phase, when and how far they happened
        if self.pool_servers is not None:
            await self._prepare_pool(display, stop, phases)
        parents: set[str] = set()
        top: dict[str, str] = {}                        # every wildcard parent -> the parent of the entry it belongs to
        wildcard_for: dict[str, WildcardParent] = {}    # the same, pointing at the entry itself
        held: list[PendingName] = []                    # generated names with an IP under an unknown parent, decided after the re-probe
        # with a pool: known names the pool and the referee couldn't answer for, tried once more through the trusted resolvers
        # at the end; and every confirmation started (the pool's answer, its confirmation), for a run that stops before it's done
        late_checks: list[PendingName] | None = [] if self.trusted is not None else None
        awaiting: list[tuple[PendingName, PendingName]] = []
        if self.config.wildcard_detection and stop.reason is None:     # a run stopped during the resolver checks goes no further
            parents = self._parents_to_probe(sources)
            await self._run_probe_phase(sorted(parents), parents, "probing parents", "wildcard probing", phases, results, pacer, stop, display)
            # one wildcard seen at several levels becomes one entry; the rest point to it.
            # Unknown parents are left out: nothing is known about them, so they don't block a merge like a name that exists
            top = merge_wildcards(results.wildcards, parents - results.unknown_parents)
            wildcard_for = {parent: results.wildcards[top_parent] for parent, top_parent in top.items()}

        names_checked = 0
        if stop.reason is None:     # a run stopped while probing never starts on the names
            # the queue starts empty: the feeder hands out the names as it drains, so only a few thousand PendingNames are
            # alive at once, however many names there are (each one is ~1 KB; all at once, 5 million names took 5.9 GB)
            name_queue = asyncio.Queue()
            feeder = self._feed(name_queue, sources)
            name_progress = Progress(total=len(sources), pacer=pacer, clock=self.clock)
            phases.append(("resolving", name_progress))

            def describe_resolving() -> str:
                return (f"resolving names: {name_progress.count()}, resolved: {len(results.resolved):,}, "
                        f"without IP: {len(results.exist_without_ip):,}, dangling: {len(results.dangling):,}, failed: {self._failed_names(results):,}, "
                        f"{self._pool_status()}{name_progress.pace()}, {format_duration(name_progress.elapsed())}")

            await self._run_phase(name_queue, self._worker, describe_resolving, name_progress, display, stop, results, pacer,
                                  name_progress, display, wildcard_for, held, late_checks, awaiting, feeder=feeder, label="resolving",
                                  note=lambda: f"resolved {len(results.resolved):,} · dangling {len(results.dangling):,}")
            # a stop before a confirmation was done: what the pool said can't be trusted on its own. A name the pool said
            # exists was checked (unverified, or the pool's failures). A name the pool said doesn't exist is left unchecked
            # (decision K7): nothing trustworthy is known, and before this it ended up in no list at all
            for pending, confirmation in awaiting:
                if not confirmation.done and confirmation.pool_claim is not False:
                    self._unconfirmed(pending, results)
                    name_progress.done += 1
            names_checked = name_progress.done

        if stop.reason is None and results.unknown_parents:
            # a second chance for the parents nobody answered for, long after their first rounds
            again = sorted(results.unknown_parents)
            results.unknown_parents = set()     # the probe workers add back the ones that fail again
            items = await self._run_probe_phase(again, parents, "re-probing parents", "re-probing", phases, results, pacer, stop, display,
                                                again=True)
            for item in items:
                if not item.finished:           # the run stopped before this parent had an outcome
                    results.unknown_parents.add(item.name)
            top = merge_wildcards(results.wildcards, parents - results.unknown_parents)
            wildcard_for = {parent: results.wildcards[top_parent] for parent, top_parent in top.items()}

        # the held names: rejected, kept, or (parent still unknown, or no re-probe because the run stopped) unverified
        for item in held:
            self._finalize(item=item, results=results, wildcard_for=wildcard_for)
        if late_checks:
            await self._run_trusted_checks(late_checks, phases, results, pacer, stop, display, wildcard_for)
        results.wildcards = collapse_wildcards(results.wildcards, top)
        results.liars = list(self.lies)
        self._discard_discredited_claims(results)

        results.complete = stop.reason is None
        results.stop_reason = stop.reason
        results.unchecked = len(sources) - names_checked
        rejected = sum(wildcard.rejected for wildcard in results.wildcards.values())
        took = f"{elapsed()} ({describe_phase_times(phases)})"
        wildcards = f"{len(results.wildcards):,} wildcards ({rejected:,} names rejected)"
        dangling_wildcards = sum(1 for wildcard in results.wildcards.values() if wildcard.dangling_targets)
        if dangling_wildcards:          # only mentioned when there is something to report
            wildcards += f"; {dangling_wildcards:,} dangling wildcards"
        if results.unknown_parents:     # only mentioned when there is something to report
            wildcards += f"; {len(results.unknown_parents):,} parents unknown ({len(results.unverified):,} names unverified)"
        elif results.unverified:
            wildcards += f"; {len(results.unverified):,} names unverified"
        if results.gone:
            wildcards += f"; {len(results.gone):,} known names gone"
        # the report: as lines (the plain style) and as sections (the dashboard's tables), from the same numbers
        lines = []
        if self.engine.pool is not None:
            lines += self.engine.pool.describe_usage()
            if self.refereed:
                lines.append(self._describe_referee())
            if self.confirmations or self.wildcard_checks:
                lines.append(self._describe_confirmations())
            if self.wildcard_checks:
                lines.append(self._describe_wildcard_checks())
            if self.lies:
                lines.append(f"liars by network: {describe_liar_networks(self.lies)}")
            if pool_line := self._describe_unconfirmable():
                lines.append(pool_line)
        if self.trusted is not None:
            lines.append(f"trusted resolvers: {self.trusted.describe_each()}")
        if results.stop_reason is None:
            headline = f"done in {elapsed()}"
            lines.append(f"done in {took}: {len(results.resolved):,} of {len(sources):,} names resolved, "
                         f"{len(results.exist_without_ip):,} without IP, {len(results.dangling):,} dangling, {self._failed_names(results):,} failed; {wildcards}")
        else:
            headline = f"stopped ({results.stop_reason.value}) after {elapsed()}: {results.unchecked:,} of {len(sources):,} names not checked"
            lines.append(f"stopped ({results.stop_reason.value}) after {took}: {names_checked:,} of {len(sources):,} names checked, "
                         f"{results.unchecked:,} not checked; {len(results.resolved):,} resolved, {len(results.exist_without_ip):,} without IP, "
                         f"{len(results.dangling):,} dangling, {self._failed_names(results):,} failed; {wildcards}")
        display.report(headline, lines, self._report_sections(results, phases, elapsed(), rejected))
        return results

    async def _run_trusted_checks(self, late_checks: list[PendingName], phases: list[tuple[str, Progress]], results: ResolverResult,
                                  pacer: Pacer, stop: RunStop, display, wildcard_for: dict[str, WildcardParent]) -> None:
        # Known names that neither the pool nor the referee could answer for get one more try through the trusted resolvers,
        # minutes after their last one: a temporary problem may be over by now. (Everything the pool did answer was
        # confirmed straight away, see _conclude.) Paced like everything else: it reaches the target too
        items = [PendingName(name=pending.name, remaining_types=dict.fromkeys(self.rtypes, 0), records=[], given_up={},
                             source=pending.source, confirming=True, claimed_records=pending.records, again=True)
                 for pending in late_checks]
        if stop.reason is None:
            queue = asyncio.Queue()
            for item in items:
                queue.put_nowait(item)
            progress = Progress(total=len(items), pacer=pacer, clock=self.clock)
            phases.append(("trusted checks", progress))

            def describe() -> str:
                return (f"confirming with trusted resolvers: {progress.count()}, unverified: {len(results.unverified):,}, "
                        f"known names gone: {len(results.gone):,}, {progress.pace()}, {format_duration(progress.elapsed())}")

            await self._run_phase(queue, self._worker, describe, progress, display, stop, results, pacer, progress, display, wildcard_for,
                                  label="trusted checks", note=lambda: f"known names gone {len(results.gone):,}")
        # a stop before a name was tried again: it keeps the pool's failures
        for pending, item in zip(late_checks, items):
            if not item.done:
                self._unconfirmed(pending, results)

    def _unconfirmed(self, pending: PendingName, results: ResolverResult) -> None:
        # a name the trusted resolvers never got to answer: a positive becomes unverified, a known name keeps its failures
        exists = pending.dangling_target is not None or pending.answered
        if exists:
            results.unverified.append(ResolvedDomain(name=pending.name, source=pending.source, records=pending.records))
        for fail, count in pending.given_up.items():
            results.failed.append(FailedQuery(name=pending.name, source=pending.source, rtype=fail, fails=count))

    async def _prepare_pool(self, display, stop: RunStop, phases: list[tuple[str, Progress]]) -> None:
        # the canary checks on every resolver on the list (a phase of its own, with a status line and a timer), then the
        # ones that passed take turns for the rest of the run (until the referee finds one at fault, see _lookup)
        path = self.config.resolvers_path
        if self.skipped_resolver_lines:
            display.info(f"Skipped {self.skipped_resolver_lines:,} lines in {path} that aren't an IP address")
        if self.excluded_resolvers:
            display.info(f"Left out {len(self.excluded_resolvers):,} resolvers in pool_exclude_networks (by default Cloudflare's ranges, "
                         f"where most pool resolvers caught lying were)")
        age = file_age_days(path)
        if age > self.config.resolver_list_stale_days:
            display.error(f"warning: {path} is {age:.0f} days old; public resolver lists go stale quickly, a fresh one finds more")

        pool = ResolverPool(self.pool_servers, self.config.per_resolver_rate,
                            ask=lambda server, name, rtype: self.engine.query(name, rtype, server=server),
                            report=display.info, warn=lambda message: display.error("warning: " + message),
                            canary_in_flight=self.config.canary_in_flight, timeouts_in_a_row=self.config.pool_timeouts_in_a_row,
                            low_share=self.config.pool_low_share, on_drop=self._on_drop,
                            unconfirmed_claims=self.config.pool_unconfirmed_claims)
        canary_queries = _QueryCount()
        progress = Progress(total=len(self.pool_servers), pacer=canary_queries, clock=self.clock)
        phases.append(("resolver checks", progress))
        passed = 0

        def on_checked(reason: str | None) -> None:
            nonlocal passed
            progress.done += 1
            canary_queries.lookups += 2
            passed += reason is None

        def describe() -> str:
            return (f"checking resolvers: {progress.count()}, passed: {passed:,}, "
                    f"{progress.lookups_per_second():.1f} lookups/s, {format_duration(progress.elapsed())}")

        display.start_phase("resolver checks", progress, describe, note=lambda: f"passed {passed:,}")
        reporter = asyncio.create_task(self._report_progress(display))
        checking = asyncio.create_task(pool.check_all(on_checked))
        stopped = asyncio.create_task(stop.event.wait())
        try:
            await asyncio.wait({checking, stopped}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (reporter, checking, stopped):
                task.cancel()
            await asyncio.gather(reporter, checking, stopped, return_exceptions=True)
            progress.finish()
        display.end_phase()
        if stop.reason is not None:
            return
        failed = f"; failed: {pool.describe_failures()}" if pool.failures else ""
        display.info(f"{pool.passed:,} of {len(self.pool_servers):,} resolvers passed the canary checks{failed}")
        if pool.passed == 0:
            raise RuntimeError(f"none of the {len(self.pool_servers):,} resolvers in {path} passed the canary checks; nothing was sent to the target")
        # what limits the run: the resolvers that passed, each at per_resolver_rate, together below the rate asked for.
        # (A share of failures says little: from a home connection most public lists lose well over half to the canaries)
        capacity = pool.passed * self.config.per_resolver_rate
        if capacity < self.config.resolver_rate:
            display.error(f"warning: the {pool.passed:,} resolvers that passed can carry at most {capacity:,} lookups/s "
                          f"({self.config.per_resolver_rate:,} each), less than resolver_rate ({self.config.resolver_rate:,}); "
                          f"a bigger or fresher list, or a higher per_resolver_rate, would help")
        self.engine.pool = pool
        # the trusted resolvers: probes and re-checks go through them, taking turns at trusted_rate
        # each with its own pacer, from trusted_rate down; their rate changes are printed like the run's
        self.trusted = TrustedResolvers(self.config.trusted_resolvers, self.config.trusted_rate, report=lambda message: display.event("rate", message),
                                        context=lambda: describe_moment(phases), clock=self.clock,
                                        min_rate=self.config.trusted_min_rate, pacer_settings=self.config.pacer_settings())

    # --- events: what happens during a run, for -v / -vv in the rich style ---

    def _event(self, kind: str, message: str, level: int = 1) -> None:
        # told to the run's display; nothing outside a run (e.g. a single _lookup in a test)
        if self.display is not None:
            self.display.event(kind, message, level)

    def _on_drop(self, server: str, why: str) -> None:
        # the pool dropped a resolver. Lies are told where they're found (_verdict); for the rest: the first drop and
        # every 1,000th with -v, every single one with -vv
        if why == "lied":
            return
        if why == "unconfirmable":
            self._event("lie", f"dropped {server}: {self.config.pool_unconfirmed_claims} claims that names exist, none of which the trusted "
                               f"resolvers could confirm")
            return
        dropped = self.engine.pool.dropped() if self.engine.pool is not None else 0
        if dropped == 1:
            self._event("pool", f"first pool resolver dropped: {server} ({why}, and the trusted resolvers could answer)")
        elif dropped % 1_000 == 0:
            self._event("pool", f"{dropped:,} pool resolvers dropped so far")
        self._event("pool", f"dropped {server}: {why}, and the trusted resolvers could answer", level=2)

    # --- for the dashboard and the report's tables (the rich style; the plain style uses the lines) ---

    def _title(self, names: int) -> str:
        # e.g. "Huginn · worm355.messwithdns.com · 13,230 names · 200/s · resolvers.txt (12,123 resolvers)"
        title = f"Huginn · {', '.join(self.config.scope)} · {names:,} names · {self.config.resolver_rate:,}/s"
        if self.pool_servers is not None:
            title += f" · {pathlib.Path(self.config.resolvers_path).name} ({len(self.pool_servers):,} resolvers)"
        return title

    def _panels(self, pacer: Pacer, results: ResolverResult) -> list[PanelData]:
        # what's happening now, the trusted resolvers, and what has been found so far
        recent = pacer.recent    # rolling: the last pacer_window lookups (pacer.window empties at every decision, so it jumps)
        share = recent.count(False) / len(recent) if recent else 0.0
        colour = "green" if share < pacer.speed_up_share + 0.001 else "yellow" if share < pacer.slow_down_share else "red"
        # the actual rate first, then the most the pacer allows (decision Q4): during the first Canterbury run the panel said
        # 300/s while far fewer lookups started
        now = [("rate", f"{rate_text(pacer.actual_rate())}/s of {rate_text(pacer.rate)}/s"),
               ("history", " → ".join(rate_text(rate) for rate in pacer.rate_history[-6:])),
               ("no answer", f"{share:.0%} of the last {len(recent):,}" if recent else "-", colour)]
        pool = self.engine.pool
        if pool is not None:
            now.append(("pool", f"{len(pool.active):,} in use · {pool.dropped():,} dropped · {pool.liars:,} liars"))
        panels = [PanelData("now", now)]
        if self.trusted is not None:
            rows = []
            for server, state in self.trusted.states.items():
                trusted_pacer = self.trusted.pacers[server]
                rate = trusted_pacer.rate
                unanswered = f"{state.unanswered / state.asked:.0%}" if state.asked else "-"
                rows.append((server, f"{rate_text(trusted_pacer.actual_rate())}/s of {rate_text(rate)}/s · {unanswered} unanswered",
                             "" if rate >= self.config.trusted_rate else "yellow"))
            panels.append(PanelData("trusted resolvers", rows, border="magenta"))
        found = [("wildcards", f"{len(results.wildcards):,}"), ("resolved", f"{len(results.resolved):,}"),
                 ("without IP", f"{len(results.exist_without_ip):,}"),
                 ("dangling", f"{len(results.dangling):,}", "bold red" if results.dangling else ""),
                 ("failed", f"{self._failed_names(results):,}")]
        if results.unverified:
            found.append(("unverified", f"{len(results.unverified):,}"))
        panels.append(PanelData("found", found, border="green"))
        return panels

    def _report_sections(self, results: ResolverResult, phases: list[tuple[str, Progress]], took: str, rejected: int) -> list[Section]:
        dangling_wildcards = sum(1 for wildcard in results.wildcards.values() if wildcard.dangling_targets)
        found = [("resolved", f"{len(results.resolved):,}", ""), ("without IP", f"{len(results.exist_without_ip):,}", ""),
                 ("dangling", f"{len(results.dangling):,}", "takeover candidates" if results.dangling else ""),
                 ("failed", f"{self._failed_names(results):,}", ""), ("unverified", f"{len(results.unverified):,}", ""),
                 ("known names gone", f"{len(results.gone):,}", ""),
                 ("wildcards", f"{len(results.wildcards):,}", f"{rejected:,} names rejected" + (f" · {dangling_wildcards:,} dangling" if dangling_wildcards else ""))]
        if results.unknown_parents:
            found.append(("parents unknown", f"{len(results.unknown_parents):,}", ""))
        if results.unchecked:
            found.append(("not checked", f"{results.unchecked:,}", "the run stopped first"))
        sections = [Section("Results", found)]
        pool = self.engine.pool
        if pool is not None:
            answered = sum(pool.faults.values())
            listed = len(self.pool_servers) if self.pool_servers is not None else pool.passed
            rows = [("passed the canaries", f"{pool.passed:,}", f"of {listed:,}" + (f" (and {len(self.excluded_resolvers):,} left out: pool_exclude_networks)" if self.excluded_resolvers else "")),
                    ("dropped at fault", f"{pool.dropped() - pool.liars - pool.unconfirmable:,}",
                     f"after failures the trusted resolvers could answer: {pool.describe_faults()}" if pool.faults else ""),
                    ("dropped for lying", f"{pool.liars:,}", ""),
                    ("dropped as unconfirmable", f"{pool.unconfirmable:,}",
                     f"{self.config.pool_unconfirmed_claims} claims nobody could confirm" if pool.unconfirmable else ""),
                    ("left at the end", f"{len(pool.active):,}", "")]
            if self.refereed:
                rows.append(("referee", f"{self.refereed:,}", f"{answered:,} answered there · {self.refereed - answered:,} failed there too"))
            if self.confirmations:
                rows.append(("confirmed", f"{sum(self.confirmations.values()):,}",
                             f"{self.confirmations['agreed']:,} agreed · {self.confirmations['contradicted']:,} contradicted"))
            if self.wildcard_checks:
                rows.append(("under known wildcards", f"{sum(self.wildcard_checks.values()):,}",
                             f"{self.wildcard_checks['contradicted']:,} contradicted"))
            if pool.reasons_given:
                rows.append(("reasons given", "", pool.describe_reasons()))
            if self.lies:
                rows.append(("liars by network", "", describe_liar_networks(self.lies)))
            if self.discarded:
                rows.append(("claims discarded", f"{self.discarded:,}", "unverified names only dropped resolvers vouched for"))
            sections.append(Section("Resolver pool", rows))
        if self.trusted is not None:
            rows = []
            for server, state in self.trusted.states.items():
                unanswered = f"{state.unanswered / state.asked:.0%}" if state.asked else "-"
                # the failures by kind: a timeout ("no answer") is a resolver that's slow or dropping queries, a server
                # failure one that got no good answer from the target (or failed to validate it)
                rows.append((server, f"{state.asked:,}", unanswered, f"{rate_text(self.trusted.average_rate(server))}/s",
                             self.trusted.describe_failure_kinds(server) or "-"))
            sections.append(Section("Trusted resolvers", rows, header=("", "lookups", "unanswered", "average", "failures")))
        sections.append(Section("Time", [(label, format_duration(progress.elapsed())) for label, progress in phases] + [("total", took)]))
        return sections

    def _describe_referee(self) -> str:
        # e.g. "referee: 4,100 pool failures asked again through the trusted resolvers: 4,050 answered there (the pool
        # resolver's fault: 3,500 refused, 550 no answer; 3,600 resolvers dropped), 50 failed there too"
        pool = self.engine.pool
        answered = sum(pool.faults.values())
        fault = f" (the pool resolver's fault: {pool.describe_faults()}; {pool.dropped():,} resolvers dropped)" if answered else ""
        return (f"referee: {self.refereed:,} pool failures asked again through the trusted resolvers: "
                f"{answered:,} answered there{fault}, {self.refereed - answered:,} failed there too")

    def _describe_confirmations(self) -> str:
        # e.g. "confirmed: 119 names the pool said exist or are gone, asked through the trusted resolvers: 72 agreed,
        # 47 contradicted (45 resolvers dropped for lying)"; ", 2 unanswered" when the trusted resolvers never answered some.
        # The resolvers dropped for lying are all of them, the wildcard checks' catches included
        agreed, contradicted, unanswered = (self.confirmations[key] for key in ("agreed", "contradicted", "unanswered"))
        line = (f"confirmed: {agreed + contradicted + unanswered:,} names the pool said exist or are gone, asked through the trusted "
                f"resolvers: {agreed:,} agreed, {contradicted:,} contradicted ({self.engine.pool.liars:,} resolvers dropped for lying)")
        if unanswered:
            line += f", {unanswered:,} unanswered"
        return line

    def _describe_unconfirmable(self) -> str:
        # e.g. "unconfirmable: 310 resolvers dropped for 3 claims each that nobody could confirm; 1,180 unverified names
        # discarded (only dropped resolvers vouched for them)". Empty when there was nothing of the kind
        pool = self.engine.pool
        if not pool.unconfirmable and not self.discarded:
            return ""
        return (f"unconfirmable: {pool.unconfirmable:,} resolvers dropped for {self.config.pool_unconfirmed_claims} claims each that nobody "
                f"could confirm; {self.discarded:,} unverified names discarded (only dropped resolvers vouched for them)")

    def _describe_wildcard_checks(self) -> str:
        # e.g. "under known wildcards: 3 pool NXDOMAINs asked again through the trusted resolvers: 0 agreed, 3 contradicted"
        agreed, contradicted, unanswered = (self.wildcard_checks[key] for key in ("agreed", "contradicted", "unanswered"))
        line = (f"under known wildcards: {agreed + contradicted + unanswered:,} pool NXDOMAINs asked again through the trusted "
                f"resolvers: {agreed:,} agreed, {contradicted:,} contradicted")
        if unanswered:
            line += f", {unanswered:,} unanswered"
        return line

    def _pool_status(self) -> str:
        # for the status lines: how many resolvers are taking turns, and how many the referee has dropped
        pool = self.engine.pool
        if pool is None:
            return ""
        return f"resolvers: {len(pool.active):,} in use, {pool.dropped():,} dropped, "

    def _parents_to_probe(self, sources: dict[str, NameSource]) -> set[str]:
        parents: set[str] = set()
        for name in sources:
            # a name with no labels is the scope entry itself: its parent is outside the scope
            parsed_name = parse_domain(name, scope=self.config.scope, exclude=self.config.scope_exclude)
            if parsed_name is None or not parsed_name.labels:
                continue
            parents.add(name.split(".", 1)[1])
        self._check_scope(parents)
        return parents

    async def _run_probe_phase(self, to_probe: list[str], parents: set[str], status: str, label: str, phases: list[tuple[str, Progress]],
                               results: ResolverResult, pacer: Pacer, stop: RunStop, display, again: bool = False) -> list[PendingParent]:
        # probes to_probe (all parents, or the unknown ones again); parents is every parent of the run, for the merged wildcard count.
        # again: the re-probe, whose parents all failed before (not judged by the pacers)
        items = [PendingParent(name=parent, again=again) for parent in to_probe]
        queue = asyncio.Queue()
        for item in items:
            queue.put_nowait(item)
        progress = Progress(total=len(items), pacer=pacer, clock=self.clock)
        phases.append((label, progress))

        def describe() -> str:
            merged = len(set(merge_wildcards(results.wildcards, parents - results.unknown_parents).values()))
            unknown = f"unknown parents: {len(results.unknown_parents):,}, " if results.unknown_parents else ""
            return (f"{status}: {progress.count()}, wildcards: {merged:,}, {unknown}"
                    f"{self._pool_status()}{progress.pace()}, {format_duration(progress.elapsed())}")

        await self._run_phase(queue, self._probe_worker, describe, progress, display, stop, results, pacer, progress, display,
                              label=label, note=lambda: f"wildcards {len(results.wildcards):,}")
        return items

    @staticmethod
    def _failed_names(results: ResolverResult) -> int:
        # failed holds one entry per record type that was given up, so count names, not entries
        return len({failed.name for failed in results.failed})

    async def _run_phase(self, queue: asyncio.Queue, worker, describe, progress: Progress, display, stop: RunStop, *worker_args,
                         feeder=None, label: str = "", note=None) -> None:
        # feeder: a coroutine that fills the queue while the workers run (the name phase); without one, it's full already.
        # label and note: the phase's name and a short note (note() -> text) for the dashboard.
        # Every phase starts at the full rate, for the run's pacer and the trusted resolvers' (decision K4)
        progress.pacer.restart()
        if self.trusted is not None:
            self.trusted.restart()
        display.start_phase(label, progress, describe, note=note)
        reporter = asyncio.create_task(self._report_progress(display))
        try:
            await self._run_workers(queue, worker, stop, *worker_args, feeder=feeder)
        finally:
            reporter.cancel()
            progress.finish()
        # the final state of the phase stays on screen
        display.end_phase()

    async def _feed(self, queue: asyncio.Queue, sources: dict[str, NameSource]) -> None:
        # hands out the names in order, a PendingName each, keeping twice the lookups in flight (at least FEED_AHEAD_MIN)
        # waiting in the queue; when that many wait, it looks again every FEED_INTERVAL. Retries go to the same queue, from
        # the workers, so it can hold a few more than that
        ahead = max(FEED_AHEAD_MIN, 2 * self.config.lookups_in_flight())
        for name, source in sources.items():
            while queue.qsize() >= ahead:
                await asyncio.sleep(FEED_INTERVAL)
            queue.put_nowait(PendingName(name=name, remaining_types=dict.fromkeys(self.rtypes, 0), records=[], given_up={}, source=source))

    async def _report_progress(self, display) -> None:
        # every progress_interval: the plain style's status line (the dashboard redraws itself)
        while True:
            await asyncio.sleep(self.config.progress_interval)
            display.tick()

    def _check_scope(self, names: Iterable[str]) -> None:
        # The last line of defence: with the scope entry as apex, no name outside the scope should get this far.
        # Reaching it means a bug upstream or a caller passing such names, and raising before the first query means nothing was sent.
        if self.config.scope is None:
            raise ValueError("the resolver needs a scope (config.scope), so no DNS traffic goes outside the target")
        outside = sorted(name for name in names if not in_scope(name, self.config.scope, self.config.scope_exclude))
        if outside:
            raise ValueError(f"refusing to resolve {len(outside)} names outside the scope {self.config.scope} (excluded: {self.config.scope_exclude}), for example {outside[:5]}")

    async def _worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer, progress: Progress, display,
                      wildcard_for: dict[str, WildcardParent] | None = None, held: list[PendingName] | None = None,
                      late_checks: list[PendingName] | None = None, awaiting: list | None = None) -> None:
        # one name at a time. A round can hand back a follow-up for the same name (its confirmation through the trusted
        # resolvers), which this worker does straight away, while it still knows which pool resolvers said what
        while True:
            item = await queue.get()
            try:
                while item is not None:
                    item = await self._name_round(item, queue, results, pacer, progress, wildcard_for, held, late_checks, awaiting)
            except Exception as e:
                self._finish(item, progress)    # the name is lost, but the count has to reach the total
                display.error(f"worker failed on {item.name}: {e!r}")
            finally:
                queue.task_done()

    async def _name_round(self, item: PendingName, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer, progress: Progress,
                          wildcard_for: dict[str, WildcardParent] | None, held: list[PendingName] | None,
                          late_checks: list[PendingName] | None, awaiting: list | None) -> PendingName | None:
        # one round of lookups for a name. Returns its confirmation to do right away, or None (done, or back in the queue)
        await self._wait_until(item.retry_at)
        rtypes = list(item.remaining_types)
        attempt = max(item.remaining_types.values())     # how many times this name failed so far: a retry goes to the next server
        unreachable = item.name.partition(".")[2] in results.unknown_parents
        result = await self._lookup(name=item.name, rtypes=rtypes, pacer=pacer, attempt=attempt, trusted=item.confirming, again=item.again,
                                    unreachable=unreachable)
        item.vouched_by |= result.claimed_by
        item.only_trusted = item.only_trusted and result.straight_from_trusted
        if result.dangling_target is not None:
            # the rest of the types would get the same NXDOMAIN, so the name is done
            for record in result.records:
                if record not in item.records:
                    item.records.append(record)
            item.dangling_target = result.dangling_target
            return self._conclude(item, results, progress, wildcard_for, held, late_checks, awaiting)
        if result.nxdomain and not item.answered:
            return self._conclude_not_found(item, result, results, progress, wildcard_for, awaiting)
        if result.nxdomain:
            return self._conclude(item, results, progress, wildcard_for, held, late_checks, awaiting)
        for record in result.records:
            if record not in item.records:
                item.records.append(record)
        if result.answered_types:
            item.answered = True
        for rtype in result.answered_types:
            del item.remaining_types[rtype]
        for rtype in result.failed_types:
            item.remaining_types[rtype] += 1
            if item.remaining_types[rtype] >= self.config.resolver_max_attempts or item.last_round:
                item.given_up[rtype] = item.remaining_types[rtype]
                del item.remaining_types[rtype]
        if rtypes[0] in item.given_up:
            item.last_round = True
        if item.remaining_types:
            if result.failed_types:
                item.retry_at = self._cooldown_until(max(item.remaining_types.values(), default=1))
            queue.put_nowait(item=item)
            return None
        return self._conclude(item, results, progress, wildcard_for, held, late_checks, awaiting)

    @staticmethod
    def _finish(item: PendingName, progress: Progress) -> None:
        item.done = True
        progress.done += 1

    def _conclude(self, item: PendingName, results: ResolverResult, progress: Progress, wildcard_for: dict[str, WildcardParent] | None,
                  held: list[PendingName] | None, late_checks: list[PendingName] | None, awaiting: list | None) -> PendingName | None:
        # the name's lookups are over. With a pool, what it said may need the trusted resolvers first: a name it says exists
        # is confirmed right away (unless it's an answer of a known wildcard, rejected either way); a known name it couldn't
        # answer for gets one more try at the end (late_checks). Everything else is placed now
        if self._needs_confirmation(item):
            exists = item.dangling_target is not None or item.answered
            if exists and not self._known_wildcard_answer(item, results, wildcard_for):
                return self._confirmation(item, pool_claim=True, claimed_by=item.vouched_by, awaiting=awaiting)
            if not exists and item.source == NameSource.INPUT and item.given_up and late_checks is not None:
                late_checks.append(item)
                self._finish(item, progress)
                return None
        self._finalize(item=item, results=results, wildcard_for=wildcard_for, held=held)
        self._finish(item, progress)
        return None

    def _conclude_not_found(self, item: PendingName, result: LookupResult, results: ResolverResult, progress: Progress,
                            wildcard_for: dict[str, WildcardParent] | None, awaiting: list | None) -> PendingName | None:
        # NXDOMAIN, with nothing answered before. With a pool, the trusted resolvers confirm it first for a known name (only
        # gone once they agree), and for a name right under a known wildcard: there a name can't be NXDOMAIN (it exists, or
        # the wildcard answers for it), so a pool resolver saying so may hide a name, e.g. by dropping a CNAME chain. Only
        # the trusted answer gives the verdict: a wildcard stops at names that exist, so NXDOMAIN can still be right
        if self._needs_confirmation(item):
            denied_by = {result.denied_by} if result.denied_by is not None else set()
            if item.source == NameSource.INPUT:
                return self._confirmation(item, pool_claim=False, claimed_by=denied_by, awaiting=awaiting)
            if result.denied_by is not None and self._under_known_wildcard(item, results, wildcard_for):
                confirmation = self._confirmation(item, pool_claim=False, claimed_by=denied_by, awaiting=awaiting)
                confirmation.wildcard_check = True
                return confirmation
        self._not_found(item, results)
        self._finish(item, progress)
        return None

    def _discard_discredited_claims(self, results: ResolverResult) -> None:
        # decision D2: an unverified name whose every claimant was dropped for lying or as unconfirmable is discarded, like a
        # refuted lie; a name with even one claimant still trusted stays unverified. Counted for the report
        pool = self.engine.pool
        if pool is None:
            return
        kept = []
        for domain in results.unverified:
            claimants = self.unconfirmed_claims.get(domain.name)
            if claimants and all(pool.discredited(server) for server in claimants):
                self.discarded += 1
            else:
                kept.append(domain)
        results.unverified = kept

    def _needs_confirmation(self, item: PendingName) -> bool:
        # does what this name got need the trusted resolvers' confirmation? Yes with trusted resolvers, unless every round
        # of it went straight through them already: once the referee has dropped every pool resolver, lookups go through
        # the trusted resolvers (_lookup), and asking them again would only spend their capacity twice, and count as "the
        # pool said" what the pool never said. Per name, not "is the pool empty now": a name whose answer came from the
        # last pool resolver a moment before it was dropped still needs its check
        return self.trusted is not None and not item.confirming and not item.only_trusted

    def _confirmation(self, item: PendingName, pool_claim: bool, claimed_by: set[str], awaiting: list | None) -> PendingName:
        # the same name again, through the trusted resolvers, remembering what the pool claimed and who claimed it
        confirmation = PendingName(name=item.name, remaining_types=dict.fromkeys(self.rtypes, 0), records=[], given_up={},
                                   source=item.source, confirming=True, claimed_records=list(item.records),
                                   pool_claim=pool_claim, claimed_by=set(claimed_by))
        if awaiting is not None:
            awaiting.append((item, confirmation))
        return confirmation

    def _verdict(self, item: PendingName, exists: bool) -> None:
        # the trusted resolvers' answer on a name the pool made a claim about. A contradiction on whether it exists means the
        # pool resolvers behind the claim lied; different records are no lie (CDNs answer differently per resolver)
        if item.pool_claim is None:
            return
        counts = self.wildcard_checks if item.wildcard_check else self.confirmations
        if exists == item.pool_claim:
            counts["agreed"] += 1
        else:
            counts["contradicted"] += 1
            claim = "exists" if item.pool_claim else "doesn't exist"
            if self.engine.pool is not None:
                for server in item.claimed_by:
                    self.engine.pool.lied(server)
                    self.lies.append(Lie(server=server, name=item.name, claim=claim))
                    self._event("lie", f"lie: {server} said {item.name} {claim}; the trusted resolvers say otherwise: dropped")
            if not item.claimed_by:
                self._event("lie", f"contradicted: the pool said {item.name} {claim}, the trusted resolvers say otherwise "
                                   f"(the answer came from a trusted resolver: nobody to drop)", level=2)
        item.pool_claim = None      # judged once: a held name is placed again after the re-probe

    async def _probe_worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer, progress: Progress, display) -> None:
        while True:
            item = await queue.get()
            try:
                await self._wait_until(item.retry_at)
                probe_round = await self._probe_parent(item.name, pacer, attempt=item.failed_rounds, again=item.again)
                if probe_round.ips or probe_round.dangling_targets:
                    results.wildcards[item.name] = WildcardParent(name=item.name, ips=probe_round.ips, rejected=0,
                                                                  dangling_targets=probe_round.dangling_targets)
                    answers = sorted(probe_round.ips) + [f"dangling CNAME to {target}" for target in sorted(probe_round.dangling_targets)]
                    self._event("wildcard", f"wildcard: *.{item.name} → {', '.join(answers)}", level=2)
                    item.finished = True
                elif probe_round.answered:
                    item.finished = True    # no wildcard
                else:
                    # every probe failed: try again later from the back of the queue, or give up at the limit
                    item.failed_rounds += 1
                    if item.failed_rounds >= self.config.resolver_max_attempts:
                        results.unknown_parents.add(item.name)
                        item.finished = True
                    else:
                        item.retry_at = self._cooldown_until(item.failed_rounds)
                        queue.put_nowait(item)
            except Exception as e:
                # a bug won't go away by waiting, so no retry: the parent is unknown
                results.unknown_parents.add(item.name)
                item.finished = True
                display.error(f"probe worker failed on {item.name}: {e!r}")
            finally:
                if item.finished:
                    progress.done += 1
                queue.task_done()

    def _cooldown_until(self, failures: int) -> float:
        # after the first failure retry_cooldown, after the second twice that, and so on. Only matters at the end of a
        # phase, where the failing names pile up: anywhere else the rest of the queue takes longer than this anyway
        return self.clock() + self.retry_cooldown * 2 ** (failures - 1)

    async def _wait_until(self, moment: float) -> None:
        # a worker that picks up a name still cooling down waits for it; the other workers carry on with the rest
        wait = moment - self.clock()
        if wait > 0:
            await asyncio.sleep(wait)

    async def _run_workers(self, queue: asyncio.Queue, worker, stop: RunStop, *args, feeder=None) -> None:
        tasks = []
        # as many workers as lookups may be in flight: resolver_workers, or worked out from the rate (see HuginnConfig)
        for _ in range(self.config.lookups_in_flight()):
            tasks.append(asyncio.create_task(worker(queue, *args)))
        feeding = asyncio.create_task(feeder) if feeder is not None else None

        async def everything_done() -> None:
            # with a feeder, the queue can be empty for a moment while it still has names to hand out: done only once the
            # feeder has handed out the last one and the queue is empty
            if feeding is not None:
                await feeding
            await queue.join()

        # the phase ends when everything is done, or earlier when the run has to stop
        all_done = asyncio.create_task(everything_done())
        stopped = asyncio.create_task(stop.event.wait())
        await asyncio.wait({all_done, stopped}, return_when=asyncio.FIRST_COMPLETED)
        running = tasks + [all_done, stopped] + ([feeding] if feeding is not None else [])
        for task in running:
            task.cancel()
        # wait until the cancelled tasks have really stopped, so nothing is still running when the results are read
        await asyncio.gather(*running, return_exceptions=True)
        if all_done.done() and not all_done.cancelled():
            all_done.result()       # a bug in the feeder shows up instead of ending the phase quietly

    def _add_records(self, response:dns.message.Message, records: list[DNSRecord]) -> None:
        # names are case-insensitive in DNS, so an owner and a CNAME's or DNAME's target are kept in lower case: a chain
        # written as "MyBucket.s3..." in one record and "mybucket.s3..." in the next is still one chain (_chain_end).
        # Other values (an IP, a TXT text) are kept as they are
        for rrset in response.answer:
            record_type = rrset.rdtype
            owner = rrset.name.to_text().rstrip(".").lower()     # no trailing dot: the rest of Daedalus expects none
            for rdata in rrset:
                value = rdata.to_text().rstrip(".")
                if record_type in (dns.rdatatype.RdataType.CNAME, dns.rdatatype.RdataType.DNAME):
                    value = value.lower()
                record = DNSRecord(owner=owner, rtype=record_type, value=value)
                if record not in records:
                    records.append(record)

    async def _lookup(self, name: str, rtypes: list[dns.rdatatype.RdataType], pacer: Pacer | None = None, attempt: int = 0,
                      trusted: bool = False, again: bool = False, unreachable: bool = False) -> LookupResult:
        # asks the types in order through the engine. pacer None means no pacing, for calls outside a run.
        # attempt: how many times this name failed before, so the engine can send a retry to the next server.
        # Only a first try is judged by the pacers (decision K2): a retry (attempt > 0) or another round for a name that
        # failed before (again: a re-probe, a late trusted check) is counted, but takes no part in their rate decisions;
        # otherwise a broken corner of the zone, retried at the end of a phase, halves the rate down to the minimum
        judge = attempt == 0 and not again
        # unreachable: the name's parent never answered its wildcard probes, so that part of the zone answers nobody. Its
        # failures say nothing about how fast we ask (decision Q1: on canterbury.ac.nz, confirmations into the broken
        # api-uat kept the trusted resolvers between 1 and 8/s); its answers still count
        judge_failures = not unreachable
        records: list[DNSRecord] = []
        answered_types: list[dns.rdatatype.RdataType] = []
        failed_types: list[dns.rdatatype.RdataType] = []
        claimed_by: set[str] = set()    # pool resolvers whose answers say the name exists
        straight = True                 # every type so far went straight through the trusted resolvers

        for i, rtype in enumerate(rtypes):
            if pacer is not None:
                started_with = await pacer.wait_turn()
            got_answer = None   # stays None if the lookup is cancelled (the run stopped) or hits a bug: that says nothing about the target
            try:
                pool = self.engine.pool
                from_pool = False   # the answer came from a pool resolver (not a trusted one, not the referee)
                if self.trusted is not None and (trusted or (pool is not None and not pool.active)):
                    # through the trusted resolvers (probes, re-checks; or everything once the referee has dropped every
                    # resolver in the pool), taking turns among them. No await between this check and the pool's pick()
                    # below, so the pool can't empty in between
                    result = await self._ask_trusted(name, rtype, judge=judge, judge_failures=judge_failures)
                else:
                    straight = False
                    result = await self.engine.query(name, rtype, attempt)
                    from_pool = self.engine.pool is not None
                    if result.outcome in (Outcome.FAILED, Outcome.TIMEOUT) and self.engine.pool is not None and self.trusted is not None:
                        # a pool resolver failed: that alone says nothing about the target. The referee (a trusted resolver)
                        # gets the same question; it reaches the target too, so it waits for a turn of its own. From here on
                        # the lookup is the referee's: its result is used, and it's what the pacer hears
                        if pacer is not None:
                            started_with = await pacer.wait_turn()
                        result = await self._referee(name, rtype, failed=result, judge=judge)
                        from_pool = False
                if result.outcome == Outcome.NOERROR:
                    # the name exists: with records of this type, or without (a CNAME elsewhere, or "no such record")
                    got_answer = True
                    if from_pool:
                        claimed_by.add(result.server)
                    self._add_records(response=result.message, records=records)
                    answered_types.append(rtype)
                elif result.outcome == Outcome.NXDOMAIN:
                    got_answer = True
                    if not answered_types:
                        # NXDOMAIN is about the end of the chain: with a CNAME in the answer, the name exists and points at nothing
                        if result.message is not None:
                            self._add_records(response=result.message, records=records)
                        target = self._chain_end(name, records)
                        if target is not None:
                            if from_pool:
                                claimed_by.add(result.server)
                            return LookupResult(nxdomain=False, records=records, answered_types=[], failed_types=[], dangling_target=target,
                                                claimed_by=claimed_by, straight_from_trusted=straight)
                        return LookupResult(nxdomain=True, records=[], answered_types=[], failed_types=[],
                                            denied_by=result.server if from_pool else None, straight_from_trusted=straight)
                    answered_types.append(rtype)
                else:
                    # FAILED or TIMEOUT: no information about the name
                    got_answer = False
                    failed_types.append(rtype)
                    if i == 0:
                        break
            finally:
                # runs on every way out of the try, the early NXDOMAIN return included. NXDOMAIN is an answer too
                if pacer is not None and got_answer is not None:
                    pacer.record(got_answer, started_with, judge=judge and (got_answer or judge_failures))
        return LookupResult(nxdomain=False, records=records, answered_types=answered_types, failed_types=failed_types,
                            claimed_by=claimed_by, straight_from_trusted=straight)

    async def _ask_trusted(self, name: str, rtype: dns.rdatatype.RdataType, judge: bool = True, judge_failures: bool = True) -> EngineResult:
        # one lookup through the trusted resolvers: whichever can go soonest, at its own pacer's rate. Counted per resolver
        # for the summary, and told to its pacer (judged as the lookup is; judge_failures False: a failure isn't judged)
        server, started_with = await self.trusted.take_turn()
        result = await self.engine.query(name, rtype, server=server)
        answered = failure_kind(result) is None
        self.trusted.record(result, started_with, judge=judge and (answered or judge_failures))
        return result

    async def _referee(self, name: str, rtype: dns.rdatatype.RdataType, failed: EngineResult, judge: bool = True) -> EngineResult:
        # asks a trusted resolver what a pool resolver failed to answer (failed). If it answers, the failure was the pool
        # resolver's, and the pool hears so (at_fault); if it fails too, the target (or the way to it) is the likely cause,
        # so that failure isn't judged by the trusted resolver's pacer: two resolvers failing on one name point at the
        # target's zone, not at the trusted resolver (decision K2)
        result = await self._ask_trusted(name, rtype, judge=judge, judge_failures=False)
        self.refereed += 1
        if result.outcome in (Outcome.NOERROR, Outcome.NXDOMAIN):
            self.engine.pool.at_fault(failed)
        return result

    @staticmethod
    def _chain_end(name: str, records: list[DNSRecord]) -> str | None:
        # follows the CNAMEs from name (owner -> value) and returns the last value; None if name has no CNAME
        aliases = {record.owner: record.value for record in records if record.rtype == dns.rdatatype.RdataType.CNAME}
        if name not in aliases:
            return None
        current = name
        seen = {name}
        while current in aliases and aliases[current] not in seen:     # seen: a CNAME loop can't make this run forever
            current = aliases[current]
            seen.add(current)
        return current

    def _not_found(self, item: PendingName, results: ResolverResult) -> None:
        # NXDOMAIN, with nothing answered before. Generated and inferred names are simply dropped: also when the pool said
        # they exist and the trusted resolvers deny it (the pool resolver lied). A known name is gone (with a pool, the
        # worker has had the trusted resolvers confirm that first)
        if item.confirming:
            self._verdict(item, exists=False)
        if item.source == NameSource.INPUT:
            results.gone.append(item.name)

    @staticmethod
    def _ips(item: PendingName) -> set[str]:
        return {record.value for record in item.records if record.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA)}

    @staticmethod
    def _under_known_wildcard(item: PendingName, results: ResolverResult, wildcard_for: dict[str, WildcardParent] | None) -> bool:
        # the name's direct parent found a wildcard with its own probes (an unknown parent never did)
        wildcards = results.wildcards if wildcard_for is None else wildcard_for
        return item.name.partition(".")[2] in wildcards

    @staticmethod
    def _known_wildcard_answer(item: PendingName, results: ResolverResult, wildcard_for: dict[str, WildcardParent] | None) -> bool:
        # a generated name whose answer is what its parent's known wildcard answers for anything: rejected, nothing to confirm.
        # A wildcard never answers for a name that exists, so only generated names can be wildcard answers
        wildcards = results.wildcards if wildcard_for is None else wildcard_for
        ips = HuginnResolver._ips(item)
        if item.source != NameSource.GENERATED or not (ips or item.dangling_target is not None):
            return False
        parent = item.name.partition(".")[2]
        if parent in results.unknown_parents:
            return False
        wildcard = wildcards.get(parent)
        return wildcard is not None and is_wildcard_answer(ips, item.dangling_target, wildcard)

    def _finalize(self, item: PendingName, results: ResolverResult, wildcard_for: dict[str, WildcardParent] | None = None,
                  held: list[PendingName] | None = None) -> None:
        # wildcard_for maps every wildcard parent to the merged entry it belongs to; without it, results.wildcards is used as is.
        # held collects names whose parent is unknown, to be decided after the re-probe; without it, they go to unverified
        exists = item.dangling_target is not None or item.answered
        if item.confirming and not exists:
            # the trusted resolvers never answered: a known name keeps their failures, a positive from the pool stays
            # unverified. A name the pool said doesn't exist (a wildcard check) is failed, not unverified: unverified is
            # for names something said exist (decision K6)
            pool_said_gone = item.pool_claim is False
            if item.pool_claim is True and self.engine.pool is not None:
                # the pool said it exists, nobody could confirm it: each resolver behind the claim counts one (decision P2 B)
                for server in item.claimed_by:
                    self.engine.pool.unconfirmed(server)
                self.unconfirmed_claims[item.name] = set(item.claimed_by)
            if item.pool_claim is not None:
                (self.wildcard_checks if item.wildcard_check else self.confirmations)["unanswered"] += 1
                item.pool_claim = None
            if item.source == NameSource.INPUT or pool_said_gone:
                for fail, count in item.given_up.items():
                    results.failed.append(FailedQuery(name=item.name, source=item.source, rtype=fail, fails=count))
            else:
                results.unverified.append(ResolvedDomain(name=item.name, source=item.source, records=item.claimed_records))
            return
        if item.confirming:
            self._verdict(item, exists=True)
        unverified = False
        if item.source == NameSource.GENERATED and (self._ips(item) or item.dangling_target is not None):
            parent = item.name.partition(".")[2]
            if parent in results.unknown_parents:
                if held is not None:
                    held.append(item)
                    return
                unverified = True
            elif self._known_wildcard_answer(item, results, wildcard_for):
                # compared against the merged entry, counted on the name's own parent (added up in collapse_wildcards)
                results.wildcards[parent].rejected += 1
                return
        if unverified:
            # a dangling name under an unknown parent too: its records hold the chain
            results.unverified.append(ResolvedDomain(name=item.name, source=item.source, records=item.records))
            self._event("found", f"unverified: {item.name} (its parent's wildcard check never answered)")
        elif item.dangling_target is not None:
            results.dangling.append(DanglingDomain(name=item.name, source=item.source, records=item.records, target=item.dangling_target))
            self._event("found", f"dangling: {item.name} → {item.dangling_target} (doesn't exist)")
        elif any(r.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA) for r in item.records):
            results.resolved.append(ResolvedDomain(name=item.name, source=item.source, records=item.records))
            self._event("found", f"resolved: {item.name} → {', '.join(sorted(self._ips(item)))}")
        elif item.answered:
            results.exist_without_ip.append(ResolvedDomain(name=item.name, source=item.source, records=item.records))
            self._event("found", f"exists without IP: {item.name}")
        for fail, count in item.given_up.items():
            results.failed.append(FailedQuery(name=item.name, source=item.source, rtype=fail, fails=count))

    def _create_wildcard_probe_names(self, parent: str) -> list[str]:
        probe_names: list[str] = []
        chars = string.ascii_lowercase + string.digits
        for _ in range(self.config.wildcard_probes):
            probe_names.append(f"{''.join(random.choices(chars, k=self.config.wildcard_probe_length))}.{parent}")
        return probe_names

    async def _probe_parent(self, parent: str, pacer: Pacer | None = None, attempt: int = 0, again: bool = False) -> ProbeRound:
        # one round: fresh random names, every IP collected, and whether any probe got a clean answer
        probe_names = self._create_wildcard_probe_names(parent)
        ips: set[str] = set()
        dangling_targets: set[str] = set()
        answered = False
        probe_types = [probe_type for probe_type in self.rtypes if probe_type in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA)]
        for probe_name in probe_names:
            # with a resolver pool, probes go through the trusted resolvers: a lying resolver could otherwise fake a wildcard
            result = await self._lookup(probe_name, probe_types, pacer, attempt=attempt, trusted=True, again=again)
            for record in result.records:
                if record.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA):
                    ips.add(record.value)
            # a random name that dangles: the wildcard is a CNAME into a name that doesn't exist
            if result.dangling_target is not None:
                dangling_targets.add(result.dangling_target)
            # NXDOMAIN proves there is no wildcard (a dangling answer is not an NXDOMAIN here, see _lookup). Without it, every type has to be answered: an IPv6-only
            # wildcard answers A with "no answer", so an A answer with a failed AAAA proves nothing
            if result.nxdomain or not result.failed_types:
                answered = True
        return ProbeRound(ips=ips, answered=answered, dangling_targets=dangling_targets)
