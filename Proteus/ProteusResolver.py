from dataclasses import dataclass
from ProteusConfig import ProteusConfig
from collections.abc import Iterable
import asyncio
import dns.asyncresolver, dns.rdatatype, dns.resolver, dns.exception, dns.message

# TODO: make these constants config options
WORKERS         = 20
TIMEOUT         = 2
LIFETIME        = 5
MAX_ATTEMPTS    = 3
DEFAULT_RTYPES  = [dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA]

@dataclass(frozen=True)
class DNSRecord:
    owner: str
    rtype: dns.rdatatype.RdataType
    value: str   # an IP for A/AAAA, a target name for CNAME/DNAME

@dataclass
class FailedQuery:
    name: str
    rtype: dns.rdatatype.RdataType
    fails: int

@dataclass
class ResolvedDomain:
    name: str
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
    wildcards: list[WildcardParent]
    failed: list[FailedQuery]

@dataclass
class PendingName:
    name: str
    remaining_types: dict[dns.rdatatype.RdataType, int] # dict key is record type, value is how many times it has failed
    records: list[DNSRecord]
    given_up: dict[dns.rdatatype.RdataType, int]
    answered: bool = False
    last_round: bool = False # if the first type repeatedly fails (NoNameservers, Timeout) the other types all get 1 try if they have not been tried yet

class ProteusResolver:
    def __init__(self, config: ProteusConfig | None): # TODO: Remove None, this is only here for testing purposes
        self.config = config
        self.resolver = dns.asyncresolver.Resolver()
        self.resolver.timeout = TIMEOUT
        self.resolver.lifetime = LIFETIME

    def resolve_all(self, names: Iterable[str]) -> ResolverResult:
        return asyncio.run(self._resolve_all_async(names))

    async def _resolve_all_async(self, names: Iterable[str]) -> ResolverResult:
        results = ResolverResult(resolved=[], exist_without_ip=[], wildcards=[], failed=[])
        queue = asyncio.Queue()
        for name in names:
            queue.put_nowait(PendingName(name=name, remaining_types=dict.fromkeys(DEFAULT_RTYPES, 0), records=[], given_up={}))
        tasks = []
        for _ in range(WORKERS):
            tasks.append(asyncio.create_task(self._worker(queue=queue, results=results)))
        await queue.join()
        for task in tasks:
            task.cancel()
        return results

    async def _worker(self, queue: asyncio.Queue, results: ResolverResult) -> None:
        while True:
            item = await queue.get()
            try:
                rtypes = list(item.remaining_types)
                result = await self._lookup(name=item.name, rtypes=rtypes)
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
                    if item.remaining_types[rtype] >= MAX_ATTEMPTS or item.last_round:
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
            
    def _add_records(self, response:dns.message.Message, records: list[DNSRecord]) -> None:
        for rrset in response.answer:
            record_type = rrset.rdtype
            for rdata in rrset:
                record = DNSRecord(owner=rrset.name.to_text().rstrip("."), rtype=record_type, value=rdata.to_text().rstrip(".")) # strip trailing dot as the rest of Proteus expects no trailing dots
                if record not in records:
                    records.append(record)

    async def _lookup(self, name: str, rtypes: list[dns.rdatatype.RdataType]) -> LookupResult:
        records: list[DNSRecord] = []
        answered_types: list[dns.rdatatype.RdataType] = []
        failed_types: list[dns.rdatatype.RdataType] = []

        for i, rtype in enumerate(rtypes):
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
                failed_types.append(rtype)
                if i == 0:
                    break
        return LookupResult(nxdomain=False, records=records, answered_types=answered_types, failed_types=failed_types)

    def _finalize(self, item: PendingName, results: ResolverResult) -> None:
        if any(r.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA) for r in item.records):
            results.resolved.append(ResolvedDomain(name=item.name, records=item.records))
        elif item.answered:
            results.exist_without_ip.append(ResolvedDomain(name=item.name, records=item.records))
        for fail, count in item.given_up.items():
            results.failed.append(FailedQuery(name=item.name, rtype=fail, fails=count))