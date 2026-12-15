from dataclasses import dataclass
from ProteusConfig import ProteusConfig
from ProteusPacer import Pacer
from ProteusResults import NameSource, DNSRecord, FailedQuery, ResolvedDomain, WildcardParent, ResolverResult
from collections.abc import Iterable
import ProteusConsole
import ProteusHelpers
import ProteusScope
import random
import string
import asyncio
import time
import dns.asyncresolver, dns.rdatatype, dns.resolver, dns.exception, dns.message

PROGRESS_INTERVAL = 5.0     # seconds between status lines


class Progress:
    """How far one phase (probing parents, or resolving names) is, for the status line."""

    def __init__(self, total: int, pacer: Pacer, clock=time.monotonic):
        self.total = total
        self.done = 0       # parents probed, or names finished (found, gone, or given up)
        self.pacer = pacer
        self.clock = clock
        self.last_time = clock()
        self.last_lookups = pacer.lookups

    def lookups_per_second(self) -> float:
        # measured since the previous status line, so it shows what is happening now, not an average of the whole run
        now = self.clock()
        elapsed = now - self.last_time
        rate = (self.pacer.lookups - self.last_lookups) / elapsed if elapsed > 0 else 0.0
        self.last_time = now
        self.last_lookups = self.pacer.lookups
        return rate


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
        started = time.monotonic()

        def elapsed() -> str:
            return ProteusConsole.format_duration(time.monotonic() - started)

        # one pacer for the whole run: probes and names share the same rate
        pacer = Pacer(max_rate=self.config.resolver_rate, min_rate=self.config.resolver_min_rate, report=console.info)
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
            probe_progress = Progress(total=len(parents), pacer=pacer)

            def describe_probing() -> str:
                return (f"probing parents: {probe_progress.done:,}/{probe_progress.total:,}, wildcards: {len(results.wildcards):,}, "
                        f"{probe_progress.lookups_per_second():.1f} lookups/s, {elapsed()}")

            await self._run_phase(probe_queue, self._probe_worker, describe_probing, console, results, pacer, probe_progress, console)
        
        name_queue = asyncio.Queue()
        for name, source in sources.items():
            name_queue.put_nowait(PendingName(name=name, remaining_types=dict.fromkeys(self.rtypes, 0), records=[], given_up={}, source=source))
        name_progress = Progress(total=len(sources), pacer=pacer)

        def describe_resolving() -> str:
            return (f"resolving names: {name_progress.done:,}/{name_progress.total:,}, resolved: {len(results.resolved):,}, "
                    f"without IP: {len(results.exist_without_ip):,}, failed: {self._failed_names(results):,}, "
                    f"{name_progress.lookups_per_second():.1f} lookups/s, {elapsed()}")

        await self._run_phase(name_queue, self._worker, describe_resolving, console, results, pacer, name_progress, console)
        rejected = sum(wildcard.rejected for wildcard in results.wildcards.values())
        console.info(f"done in {elapsed()}: {len(results.resolved):,} of {len(sources):,} names resolved, "
                     f"{len(results.exist_without_ip):,} without IP, {self._failed_names(results):,} failed; "
                     f"{len(results.wildcards):,} wildcards ({rejected:,} names rejected)")
        return results

    @staticmethod
    def _failed_names(results: ResolverResult) -> int:
        # failed holds one entry per record type that was given up, so count names, not entries
        return len({failed.name for failed in results.failed})

    async def _run_phase(self, queue: asyncio.Queue, worker, describe, console: ProteusConsole.Console, *worker_args) -> None:
        reporter = asyncio.create_task(self._report_progress(describe, console))
        try:
            await self._run_workers(queue, worker, *worker_args)
        finally:
            reporter.cancel()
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

    async def _worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer, progress: Progress, console: ProteusConsole.Console) -> None:
        while True:
            item = await queue.get()
            try:
                rtypes = list(item.remaining_types)
                result = await self._lookup(name=item.name, rtypes=rtypes, pacer=pacer)
                if result.nxdomain:
                    if not item.answered:
                        progress.done += 1
                        continue
                    self._finalize(item=item, results=results)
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
                    self._finalize(item=item, results=results)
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

    async def _run_workers(self, queue: asyncio.Queue, worker, *args) -> None:
        tasks = []
        for _ in range(self.config.resolver_workers):
            tasks.append(asyncio.create_task(worker(queue, *args)))
        await queue.join()
        for task in tasks:
            task.cancel()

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
            got_answer = True
            try:
                answer = await self.resolver.resolve(name, rtype)
                self._add_records(response=answer.response, records=records)
                answered_types.append(rtype)
            except dns.resolver.NoAnswer as e:
                self._add_records(response=e.response(), records=records)
                answered_types.append(rtype)
            except dns.resolver.NXDOMAIN:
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
                if pacer is not None:
                    pacer.record(got_answer)
        return LookupResult(nxdomain=False, records=records, answered_types=answered_types, failed_types=failed_types)

    def _finalize(self, item: PendingName, results: ResolverResult) -> None:
        ips = set()
        for record in item.records:
            if record.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA):
                ips.add(record.value)
        # a wildcard never answers for a name that exists, so only generated names can be wildcard answers
        if item.source == NameSource.GENERATED:
            parent = item.name.partition(".")[2]
            wildcard = results.wildcards.get(parent)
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
