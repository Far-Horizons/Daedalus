from dataclasses import dataclass
from ProteusConfig import ProteusConfig
from enum import Enum
from collections.abc import Iterable
import asyncio
import dns.asyncresolver, dns.rdatatype, dns.resolver, dns.exception, dns.message

# TODO: make these constants config options
WORKERS = 20
TIMEOUT = 2
LIFETIME= 5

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

class LookupStatus(Enum):
    HIT = "hit"
    NO_IP = "no_ip"
    NXDOMAIN = "nxdomain"
    FAILED = "failed"

@dataclass
class LookupResult:
    status: LookupStatus
    records: list[DNSRecord]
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
            queue.put_nowait(name)
        tasks = []
        for _ in range(WORKERS):
            tasks.append(asyncio.create_task(self._worker(queue=queue, results=results)))
        await queue.join()
        for task in tasks:
            task.cancel()
        return results

    async def _worker(self, queue: asyncio.Queue, results: ResolverResult) -> None:
        while True:
            name = await queue.get()
            try:
                lookup = await self._lookup(name)
                if lookup.status == LookupStatus.HIT:
                    results.resolved.append(ResolvedDomain(name=name, records=lookup.records))
                elif lookup.status == LookupStatus.NO_IP:
                    results.exist_without_ip.append(ResolvedDomain(name=name, records=lookup.records))

                for failure in lookup.failed_types:
                    results.failed.append(FailedQuery(name=name, rtype=failure, fails=1))
            except Exception as e:
                print(f"worker failed on {name}: {e!r}")
            finally:
                queue.task_done()

    def _add_records(self, response:dns.message.Message, records: list[DNSRecord]) -> None:
        for rrset in response.answer:
            record_type = rrset.rdtype
            for rdata in rrset:
                record = DNSRecord(owner=rrset.name.to_text().rstrip("."), rtype=record_type, value=rdata.to_text().rstrip(".")) # strip trailing dot as the rest of Proteus expects no trailing dots
                if record not in records:
                    records.append(record)

    async def _lookup(self, name: str) -> LookupResult:
        records: list[DNSRecord] = []
        failed_types: list[dns.rdatatype.RdataType] = []
        
        # try A record lookup
        try:
            answer = await self.resolver.resolve(name, "A")
            self._add_records(response=answer.response, records=records)
        except dns.resolver.NoAnswer as e:
            self._add_records(response=e.response(), records=records)
        except dns.resolver.NXDOMAIN:
            return LookupResult(status=LookupStatus.NXDOMAIN, records=[], failed_types=[])
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            return LookupResult(status=LookupStatus.FAILED, records=[], failed_types=[dns.rdatatype.RdataType.A])

        # try AAAA record lookup
        try:
            answer = await self.resolver.resolve(name, "AAAA")
            self._add_records(response=answer.response, records=records)
        except dns.resolver.NoAnswer as e:
            self._add_records(response=e.response(), records=records)
        except dns.resolver.NXDOMAIN:
            pass
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            failed_types.append(dns.rdatatype.RdataType.AAAA)

        if any(r.rtype in (dns.rdatatype.RdataType.A, dns.rdatatype.RdataType.AAAA) for r in records):
            status = LookupStatus.HIT
        else:
            status = LookupStatus.NO_IP
        return LookupResult(status=status, records=records, failed_types=failed_types)