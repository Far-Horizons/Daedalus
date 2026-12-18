# The DNS checks for dangling candidates (checkpoint C): is the target still missing, is it the target's own name,
# and is the domain it belongs to registered at all? A few dozen lookups per run, through public resolvers (decision T6).
from Charon.CharonResults import (EXISTS, FAILED, NXDOMAIN, REGISTERED, UNREGISTERED, Candidate, DnsCheck, Finding, Kind)
from common.domains import parse_domain
from common.scope import in_scope
import asyncio
import dns.asyncresolver
import dns.exception
import dns.resolver


def registrable_domain(name: str) -> str | None:
    # "x.oldcdn-company.co.uk" -> "oldcdn-company.co.uk", from the public suffix list; None for a bare suffix or an odd name
    parsed = parse_domain(name)
    return parsed.apex if parsed is not None else None


def in_own_zone(candidate: Candidate, scope: list[str]) -> bool:
    # decision N2: only the target can create a name under its own registrable domain or anywhere inside the scope
    # (the exclusions don't count here: an excluded part of the target's domains is still the target's)
    name_domain = registrable_domain(candidate.checked_name())
    target_domain = registrable_domain(candidate.target)
    same_domain = name_domain is not None and name_domain == target_domain
    return same_domain or in_scope(candidate.target, scope)


async def lookup(name: str, rtype: str, resolver_ip: str, timeout: float, port: int = 53) -> str:
    # one question to one resolver: NXDOMAIN, EXISTS (an answer, or "no records of this type": the name is there) or FAILED.
    # Only DNS errors and network errors count as FAILED; anything else (like the test guard) is let through
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [resolver_ip]
    resolver.port = port            # only tests change this, to reach a stub on this machine
    resolver.lifetime = timeout
    try:
        await resolver.resolve(name, rtype)
        return EXISTS
    except dns.resolver.NXDOMAIN:
        return NXDOMAIN
    except dns.resolver.NoAnswer:
        return EXISTS
    except (dns.exception.DNSException, OSError):
        return FAILED    # a timeout, SERVFAIL or REFUSED from every try, or no network


class DnsChecker:
    """Runs the DNS checks for a list of findings, with at most `concurrency` lookups waiting at once.
    ask(name, rtype) -> NXDOMAIN / EXISTS / FAILED can be replaced, so tests never send real queries."""

    def __init__(self, resolvers: list[str], timeout: float, concurrency: int, scope: list[str], port: int = 53):
        self.resolvers, self.timeout, self.scope, self.port = resolvers, timeout, scope, port
        self._slots = asyncio.Semaphore(concurrency)    # a lookup takes a slot while it waits for its answer
        self.lookups = 0        # lookups sent, for the summary

    async def ask(self, name: str, rtype: str) -> str:
        # every resolver in turn, until one answers
        for resolver_ip in self.resolvers:
            async with self._slots:
                self.lookups += 1
                answer = await lookup(name, rtype, resolver_ip, self.timeout, self.port)
            if answer != FAILED:
                return answer
        return FAILED

    async def check(self, candidate: Candidate) -> DnsCheck:
        own_zone = in_own_zone(candidate, self.scope)
        target = await self.ask(candidate.target, "A")
        domain = registrable_domain(candidate.target)
        domain_status = None
        # only worth asking when the target is gone and someone else could own its domain
        if target == NXDOMAIN and not own_zone and domain is not None:
            answer = await self.ask(domain, "NS")
            domain_status = {NXDOMAIN: UNREGISTERED, EXISTS: REGISTERED, FAILED: FAILED}[answer]
        return DnsCheck(target=target, domain=domain, domain_status=domain_status, own_zone=own_zone)

    async def check_all(self, findings: list[Finding], on_done=None) -> None:
        # fills in finding.dns for the dangling candidates; resolves candidates are left to the HTTP checks.
        # on_done(finding), when given, is called as each one finishes (the display follows the run with it)
        async def one(finding):
            finding.dns = await self.check(finding.candidate)
            if on_done is not None:
                on_done(finding)
        await asyncio.gather(*(one(f) for f in findings if f.candidate.kind in (Kind.DANGLING, Kind.DANGLING_WILDCARD)))

    def run(self, findings: list[Finding], on_done=None) -> None:
        asyncio.run(self.check_all(findings, on_done))
