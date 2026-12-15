from dataclasses import dataclass
from enum import Enum
from ProteusConfig import ProteusConfig
from collections.abc import Iterable
import ProteusHelpers
import random
import string
import asyncio
import sys
import time
import dns.asyncresolver, dns.rdatatype, dns.resolver, dns.exception, dns.message

# Pacing (AIMD: additive increase, multiplicative decrease). Every PACE_WINDOW finished lookups, the pacer looks at how many got no answer
PACE_WINDOW = 100           # lookups per decision
SLOW_DOWN_SHARE = 0.20      # this share or more got no answer: halve the rate
SPEED_UP_SHARE = 0.05       # this share or less got no answer: raise the rate
SPEED_UP_STEP = 0.10        # raise it by this share of the maximum rate


def report_info(message: str) -> None:
    # informational output goes to stderr, so stdout stays clean for piping
    print(message, file=sys.stderr)


class Pacer:
    """Lets at most `rate` lookups start per second, and adapts the rate to how many recent lookups got no answer:
    halve it when many did (a quick, strong reaction), raise it by a small step when (almost) none did (a slow recovery).
    One Pacer per run, so the resolver object itself keeps no per-run state."""

    def __init__(self, max_rate: float, min_rate: float, report=report_info, clock=time.monotonic, sleep=asyncio.sleep):
        self.max_rate = max_rate
        self.min_rate = min_rate
        self.rate = max_rate
        self.report = report
        self.clock = clock          # clock and sleep can be replaced, so tests don't have to wait in real time
        self.sleep = sleep
        self.next_start = 0.0       # the earliest moment the next lookup may start
        self.window: list[bool] = []    # one entry per finished lookup: did it get an answer?

    async def wait_turn(self) -> None:
        # claim the next free start time, then wait for it. There is no await between reading and updating
        # next_start, so two workers can never claim the same start time
        now = self.clock()
        start = max(now, self.next_start)
        self.next_start = start + 1 / self.rate
        if start > now:
            await self.sleep(start - now)

    def record(self, got_answer: bool) -> None:
        self.window.append(got_answer)
        if len(self.window) < PACE_WINDOW:
            return
        no_answer_share = self.window.count(False) / len(self.window)
        self.window = []    # the next decision only looks at lookups made after this one
        if no_answer_share >= SLOW_DOWN_SHARE and self.rate > self.min_rate:
            self._change_rate(max(self.min_rate, self.rate / 2), "slowing down", no_answer_share)
        elif no_answer_share <= SPEED_UP_SHARE and self.rate < self.max_rate:
            self._change_rate(min(self.max_rate, self.rate + SPEED_UP_STEP * self.max_rate), "speeding up", no_answer_share)

    def _change_rate(self, new_rate: float, what: str, no_answer_share: float) -> None:
        self.report(f"{what}: {self.rate:.3g} -> {new_rate:.3g} lookups/s ({no_answer_share:.0%} of the last {PACE_WINDOW} lookups got no answer)")
        self.rate = new_rate


class NameSource(Enum):
    INPUT = "input"            # in the known domains file
    INFERRED = "inferred"      # a parent of a known domain, added by the harvester
    GENERATED = "generated"    # made by the permutator; the only source a wildcard can reject

@dataclass(frozen=True)
class DNSRecord:
    owner: str
    rtype: dns.rdatatype.RdataType
    value: str   # an IP for A/AAAA, a target name for CNAME/DNAME

@dataclass
class FailedQuery:
    name: str
    source: NameSource
    rtype: dns.rdatatype.RdataType
    fails: int

@dataclass
class ResolvedDomain:
    name: str
    source: NameSource
    records: list[DNSRecord]

@dataclass
class LookupResult:
    nxdomain: bool
    records: list[DNSRecord]
    answered_types: list[dns.rdatatype.RdataType]
    failed_types: list[dns.rdatatype.RdataType]

@dataclass
class WildcardParent:
    name: str        
    ips: set[str]   # every IP seen across all probes
    rejected: int   # how many candidates were dropped because of it

@dataclass
class ResolverResult:
    resolved: list[ResolvedDomain]
    exist_without_ip: list[ResolvedDomain]
    wildcards: dict[str, WildcardParent]
    failed: list[FailedQuery]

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

    def _report(self, message: str) -> None:
        report_info(message)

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
        # one pacer for the whole run: probes and names share the same rate
        pacer = Pacer(max_rate=self.config.resolver_rate, min_rate=self.config.resolver_min_rate, report=self._report)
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
            await self._run_workers(probe_queue, self._probe_worker, results, pacer)
        
        name_queue = asyncio.Queue()
        for name, source in sources.items():
            name_queue.put_nowait(PendingName(name=name, remaining_types=dict.fromkeys(self.rtypes, 0), records=[], given_up={}, source=source))
        await self._run_workers(name_queue, self._worker, results, pacer)
        return results

    def _check_scope(self, names: Iterable[str]) -> None:
        # The last line of defence: with the scope entry as apex, no name outside the scope should get this far.
        # Reaching it means a bug upstream or a caller passing such names, and raising before the first query means nothing was sent.
        if self.config.scope is None:
            raise ValueError("the resolver needs a scope (config.scope), so no DNS traffic goes outside the target")
        outside = sorted(name for name in names if not ProteusHelpers.in_scope(name, self.config.scope, self.config.scope_exclude))
        if outside:
            raise ValueError(f"refusing to resolve {len(outside)} names outside the scope {self.config.scope} (excluded: {self.config.scope_exclude}), for example {outside[:5]}")

    async def _worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer) -> None:
        while True:
            item = await queue.get()
            try:
                rtypes = list(item.remaining_types)
                result = await self._lookup(name=item.name, rtypes=rtypes, pacer=pacer)
                if result.nxdomain:
                    if not item.answered:
                        continue
                    self._finalize(item=item, results=results)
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
            except Exception as e:
                print(f"worker failed on {item.name}: {e!r}")
            finally:
                queue.task_done()

    async def _probe_worker(self, queue: asyncio.Queue, results: ResolverResult, pacer: Pacer) -> None:
        while True:
            parent = await queue.get()
            try:
                wildcard = await self._probe_parent(parent, pacer)
                if wildcard is not None:
                    results.wildcards[parent] = wildcard
            except Exception as e:
                print(f"probe worker failed on {parent}: {e!r}")
            finally:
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
