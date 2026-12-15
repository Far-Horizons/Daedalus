from dataclasses import dataclass
from ProteusConfig import ProteusConfig
from ProteusPacer import Pacer
from ProteusResults import NameSource, DNSRecord, FailedQuery, ResolvedDomain, WildcardParent, ResolverResult, StopReason
from collections.abc import Iterable
import ProteusConsole
import ProteusHelpers
import ProteusScope
import random
import string
import asyncio
import signal
import time
import dns.asyncresolver, dns.rdatatype, dns.resolver, dns.exception, dns.message

PROGRESS_INTERVAL = 5.0     # seconds between status lines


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

    def __init__(self, total: int, pacer: Pacer, clock=time.monotonic):
        self.total = total
        self.done = 0       # parents probed, or names finished (found, gone, or given up)
        self.pacer = pacer
        self.clock = clock
        self.started = clock()      # each phase has its own timer
        self.ended: float | None = None
        self.last_time = self.started
        self.last_lookups = pacer.lookups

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


def describe_phase_times(phases: list[tuple[str, Progress]]) -> str:
    # e.g. "8m31s wildcard probing, 26m23s resolving"; a phase that didn't run isn't in the list
    return ", ".join(f"{ProteusConsole.format_duration(progress.elapsed())} {label}" for label, progress in phases)


def nearest_probed_ancestor(name: str, probed: set[str]) -> str | None:
    # the closest name above name that was probed, skipping the ones that weren't
    ancestor = name
    while "." in ancestor:
        ancestor = ancestor.partition(".")[2]
        if ancestor in probed:
            return ancestor
    return None


def merge_wildcards(wildcards: dict[str, WildcardParent], probed: set[str]) -> dict[str, str]:
    """For every wildcard parent: the parent of the entry it belongs to, which is itself or a wildcard higher up.

    A wildcard answers for every name below it that doesn't exist, at any depth, so a parent that doesn't exist
    (account.wild under *.wild) looks like a wildcard of its own when probed. A wildcard parent is merged into its
    nearest probed ancestor when that ancestor is a wildcard and every IP the deeper probes saw is one of its IPs.
    A probed ancestor that isn't a wildcard exists, and a name that exists blocks the wildcard above it: no merge.
    """
    top: dict[str, str] = {}
    # shallowest first, so a wildcard's ancestors already know where they belong
    for parent in sorted(wildcards, key=lambda name: name.count(".")):
        ancestor = nearest_probed_ancestor(parent, probed)
        # ancestor in top: the nearest probed ancestor is a wildcard (every shallower wildcard is already in top)
        if ancestor is not None and ancestor in top and wildcards[parent].ips.issubset(wildcards[top[ancestor]].ips):
            top[parent] = top[ancestor]
        else:
            top[parent] = parent
    return top


@dataclass
class LookupResult:
    nxdomain: bool
    records: list[DNSRecord]
    answered_types: list[dns.rdatatype.RdataType]
    failed_types: list[dns.rdatatype.RdataType]

@dataclass
class PendingName:
    name: str
    remaining_types: dict[dns.rdatatype.RdataType, int] # dict key is record type, value is how many times it has failed
    records: list[DNSRecord]
    given_up: dict[dns.rdatatype.RdataType, int]
    source: NameSource
    answered: bool = False
    last_round: bool = False # if the first type repeatedly fails (NoNameservers, Timeout) the other types all get 1 try if they have not been tried yet

class ProteusResolver:
    def __init__(self, config: ProteusConfig):
        self.config = config
        self.resolver = dns.asyncresolver.Resolver()
        self.resolver.timeout = self.config.resolver_timeout
        self.resolver.lifetime = self.config.resolver_lifetime
        self.rtypes = [dns.rdatatype.from_text(rtype_string) for rtype_string in self.config.resolver_rtypes]
        self.clock = time.monotonic     # for the run's timers; tests swap it for a fake clock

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
        console = ProteusConsole.Console(silent=self.config.silent)
        started = self.clock()

        def elapsed() -> str:
            return ProteusConsole.format_duration(self.clock() - started)

        stop = RunStop()

        def on_stall(message: str) -> None:
            console.error(message + "; stopping and saving what was found so far")
            stop.request(StopReason.STALLED)

        # one pacer for the whole run: probes and names share the same rate
        pacer = Pacer(max_rate=self.config.resolver_rate, min_rate=self.config.resolver_min_rate, report=console.info, on_stall=on_stall)
        restore_signals = self._catch_stop_signals(stop, console)
        try:
            return await self._run_phases(sources, results, pacer, stop, console, elapsed)
        finally:
            restore_signals()

    def _catch_stop_signals(self, stop: RunStop, console: ProteusConsole.Console):
        # Ctrl-C (SIGINT) and kill (SIGTERM) stop the run cleanly instead of killing it, so what was found is kept.
        # Returns a function that puts the previous handlers back.
        loop = asyncio.get_running_loop()
        previous = {}

        def interrupted() -> None:
            console.error("interrupted: stopping and saving what was found so far")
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
                          console: ProteusConsole.Console, elapsed) -> ResolverResult:
        phases: list[tuple[str, Progress]] = []     # the phases that ran, in order, for the summary line
        wildcard_for: dict[str, WildcardParent] = {}    # every wildcard parent -> the (merged) entry it belongs to
        if self.config.wildcard_detection:
            parents: set[str] = set()
            for name in sources:
                # a name with no labels is the scope entry itself: its parent is outside the scope
                parsed_name = ProteusHelpers.parse_domain(name, scope=self.config.scope, exclude=self.config.scope_exclude)
                if parsed_name is None or not parsed_name.labels:
                    continue
                parents.add(name.split(".", 1)[1])
            self._check_scope(parents)
            probe_queue = asyncio.Queue()
            for parent in parents:
                probe_queue.put_nowait(parent)
            probe_progress = Progress(total=len(parents), pacer=pacer, clock=self.clock)
            phases.append(("wildcard probing", probe_progress))

            def describe_probing() -> str:
                merged = len(set(merge_wildcards(results.wildcards, parents).values()))
                return (f"probing parents: {probe_progress.done:,}/{probe_progress.total:,}, wildcards: {merged:,}, "
                        f"{probe_progress.lookups_per_second():.1f} lookups/s, {ProteusConsole.format_duration(probe_progress.elapsed())}")

            await self._run_phase(probe_queue, self._probe_worker, describe_probing, probe_progress, console, stop, results, pacer, probe_progress, console)
            # one wildcard seen at several levels becomes one entry; the rest point to it
            top = merge_wildcards(results.wildcards, parents)
            wildcard_for = {parent: results.wildcards[top_parent] for parent, top_parent in top.items()}
            results.wildcards = {top_parent: results.wildcards[top_parent] for top_parent in set(top.values())}

        names_checked = 0
        if stop.reason is None:     # a run stopped while probing never starts on the names
            name_queue = asyncio.Queue()
            for name, source in sources.items():
                name_queue.put_nowait(PendingName(name=name, remaining_types=dict.fromkeys(self.rtypes, 0), records=[], given_up={}, source=source))
            name_progress = Progress(total=len(sources), pacer=pacer, clock=self.clock)
            phases.append(("resolving", name_progress))

            def describe_resolving() -> str:
                return (f"resolving names: {name_progress.done:,}/{name_progress.total:,}, resolved: {len(results.resolved):,}, "
                        f"without IP: {len(results.exist_without_ip):,}, failed: {self._failed_names(results):,}, "
                        f"{name_progress.lookups_per_second():.1f} lookups/s, {ProteusConsole.format_duration(name_progress.elapsed())}")

            await self._run_phase(name_queue, self._worker, describe_resolving, name_progress, console, stop, results, pacer, name_progress, console, wildcard_for)
            names_checked = name_progress.done

        results.complete = stop.reason is None
        results.stop_reason = stop.reason
        results.unchecked = len(sources) - names_checked
        rejected = sum(wildcard.rejected for wildcard in results.wildcards.values())
        took = f"{elapsed()} ({describe_phase_times(phases)})"
        if results.stop_reason is None:
            console.info(f"done in {took}: {len(results.resolved):,} of {len(sources):,} names resolved, "
                         f"{len(results.exist_without_ip):,} without IP, {self._failed_names(results):,} failed; "
                         f"{len(results.wildcards):,} wildcards ({rejected:,} names rejected)")
        else:
            console.info(f"stopped ({results.stop_reason.value}) after {took}: {names_checked:,} of {len(sources):,} names checked, "
                         f"{results.unchecked:,} not checked; {len(results.resolved):,} resolved, {len(results.exist_without_ip):,} without IP, "
                         f"{self._failed_names(results):,} failed; {len(results.wildcards):,} wildcards ({rejected:,} names rejected)")
        return results

    @staticmethod
    def _failed_names(results: ResolverResult) -> int:
        # failed holds one entry per record type that was given up, so count names, not entries
        return len({failed.name for failed in results.failed})

    async def _run_phase(self, queue: asyncio.Queue, worker, describe, progress: Progress, console: ProteusConsole.Console, stop: RunStop, *worker_args) -> None:
        reporter = asyncio.create_task(self._report_progress(describe, console))
        try:
            await self._run_workers(queue, worker, stop, *worker_args)
        finally:
            reporter.cancel()
            progress.finish()
        # the final state of the phase stays on screen
        console.status(describe())
        console.end_status()

    async def _report_progress(self, describe, console: ProteusConsole.Console) -> None:
        while True:
            await asyncio.sleep(PROGRESS_INTERVAL)
            console.status(describe())

    def _check_scope(self, names: Iterable[str]) -> None:
        # The last line of defence: with the scope entry as apex, no name outside the scope should get this far.
        # Reaching it means a bug upstream or a caller passing such names, and raising before the first query means nothing was sent.
        if self.config.scope is None:
            raise ValueError("the resolver needs a scope (config.scope), so no DNS traffic goes outside the target")
        outside = sorted(name for name in names if not ProteusScope.in_scope(name, self.config.scope, self.config.scope_exclude))
        if outside:
            raise ValueError(f"refusing to resolve {len(outside)} names outside the scope {self.config.scope} (excluded: {self.config.scope_exclude}), for example {outside[:5]}")

    async def _worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer, progress: Progress, console: ProteusConsole.Console,
                      wildcard_for: dict[str, WildcardParent] | None = None) -> None:
        while True:
            item = await queue.get()
            try:
                rtypes = list(item.remaining_types)
                result = await self._lookup(name=item.name, rtypes=rtypes, pacer=pacer)
                if result.nxdomain:
                    if not item.answered:
                        progress.done += 1
                        continue
                    self._finalize(item=item, results=results, wildcard_for=wildcard_for)
                    progress.done += 1
                    continue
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
                    queue.put_nowait(item=item)
                else:
                    self._finalize(item=item, results=results, wildcard_for=wildcard_for)
                    progress.done += 1
            except Exception as e:
                progress.done += 1      # the name is lost, but the count has to reach the total
                console.error(f"worker failed on {item.name}: {e!r}")
            finally:
                queue.task_done()

    async def _probe_worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer, progress: Progress, console: ProteusConsole.Console) -> None:
        while True:
            parent = await queue.get()
            try:
                wildcard = await self._probe_parent(parent, pacer)
                if wildcard is not None:
                    results.wildcards[parent] = wildcard
            except Exception as e:
                console.error(f"probe worker failed on {parent}: {e!r}")
            finally:
                progress.done += 1
                queue.task_done()

    async def _run_workers(self, queue: asyncio.Queue, worker, stop: RunStop, *args) -> None:
        tasks = []
        for _ in range(self.config.resolver_workers):
            tasks.append(asyncio.create_task(worker(queue, *args)))
        # the phase ends when the queue is empty, or earlier when the run has to stop
        all_done = asyncio.create_task(queue.join())
        stopped = asyncio.create_task(stop.event.wait())
        await asyncio.wait({all_done, stopped}, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks + [all_done, stopped]:
            task.cancel()
        # wait until the cancelled workers have really stopped, so nothing is still running when the results are read
        await asyncio.gather(*tasks, return_exceptions=True)

    def _add_records(self, response:dns.message.Message, records: list[DNSRecord]) -> None:
        for rrset in response.answer:
            record_type = rrset.rdtype
            for rdata in rrset:
                record = DNSRecord(owner=rrset.name.to_text().rstrip("."), rtype=record_type, value=rdata.to_text().rstrip(".")) # strip trailing dot as the rest of Proteus expects no trailing dots
                if record not in records:
                    records.append(record)

    async def _lookup(self, name: str, rtypes: list[dns.rdatatype.RdataType], pacer: Pacer | None = None) -> LookupResult:
        # pacer None means no pacing, for calls outside a run
        records: list[DNSRecord] = []
        answered_types: list[dns.rdatatype.RdataType] = []
        failed_types: list[dns.rdatatype.RdataType] = []

        for i, rtype in enumerate(rtypes):
            if pacer is not None:
                await pacer.wait_turn()
            got_answer = None   # stays None if the lookup is cancelled (the run stopped) or hits a bug: that says nothing about the target
            try:
                answer = await self.resolver.resolve(name, rtype)
                got_answer = True
                self._add_records(response=answer.response, records=records)
                answered_types.append(rtype)
            except dns.resolver.NoAnswer as e:
                got_answer = True
                self._add_records(response=e.response(), records=records)
                answered_types.append(rtype)
            except dns.resolver.NXDOMAIN:
                got_answer = True
                if not answered_types:
                    return LookupResult(nxdomain=True, records=[], answered_types=[], failed_types=[])
                answered_types.append(rtype)
            except (dns.resolver.NoNameservers, dns.exception.Timeout):
                got_answer = False
                failed_types.append(rtype)
                if i == 0:
                    break
            finally:
                # runs on every way out of the try, the early NXDOMAIN return included. NXDOMAIN is an answer too
                if pacer is not None and got_answer is not None:
                    pacer.record(got_answer)
        return LookupResult(nxdomain=False, records=records, answered_types=answered_types, failed_types=failed_types)

    def _finalize(self, item: PendingName, results: ResolverResult, wildcard_for: dict[str, WildcardParent] | None = None) -> None:
        # wildcard_for maps every wildcard parent to the merged entry it belongs to; without it, results.wildcards is used as is
        wildcards = results.wildcards if wildcard_for is None else wildcard_for
        ips = set()
        for record in item.records:
            if record.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA):
                ips.add(record.value)
        # a wildcard never answers for a name that exists, so only generated names can be wildcard answers
        if item.source == NameSource.GENERATED:
            parent = item.name.partition(".")[2]
            wildcard = wildcards.get(parent)
            if wildcard is not None and ips and ips.issubset(wildcard.ips):
                wildcard.rejected += 1
                return
        if any(r.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA) for r in item.records):
            results.resolved.append(ResolvedDomain(name=item.name, source=item.source, records=item.records))
        elif item.answered:
            results.exist_without_ip.append(ResolvedDomain(name=item.name, source=item.source, records=item.records))
        for fail, count in item.given_up.items():
            results.failed.append(FailedQuery(name=item.name, source=item.source, rtype=fail, fails=count))

    def _create_wildcard_probe_names(self, parent: str) -> list[str]:
        probe_names: list[str] = []
        chars = string.ascii_lowercase + string.digits
        for _ in range(self.config.wildcard_probes):
            probe_names.append(f"{''.join(random.choices(chars, k=self.config.wildcard_probe_length))}.{parent}")
        return probe_names

    async def _probe_parent(self, parent: str, pacer: Pacer | None = None) -> WildcardParent | None:
        probe_names = self._create_wildcard_probe_names(parent)
        ips: set[str] = set()
        probe_types = [probe_type for probe_type in self.rtypes if probe_type in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA)]
        for probe_name in probe_names:
            result = await self._lookup(probe_name, probe_types, pacer)
            for record in result.records:
                if record.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA):
                    ips.add(record.value)
        if ips:
            return WildcardParent(name=parent, ips=ips, rejected=0)
        return None
