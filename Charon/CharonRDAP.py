# RDAP (decision N1): asking a domain's registry whether a domain DNS calls unregistered really is. RDAP is the registries'
# own lookup service (the successor of WHOIS), over HTTPS with JSON answers. Which registry serves which top-level domain
# comes from IANA's bootstrap file, downloaded when a run needs it (decision H4). These are requests to registries,
# never to the target.
from Charon.CharonResults import FAILED, RDAP_FOUND, RDAP_NO_SERVER, RDAP_NOT_FOUND, UNREGISTERED, Finding
import asyncio
import httpx

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
USER_AGENT = "Mozilla/5.0 (compatible; Daedalus)"


def rdap_base(bootstrap: dict, domain: str) -> str | None:
    # the RDAP service for a domain: the bootstrap entry with the longest matching suffix ("example.co.uk" -> the "uk"
    # registry), https preferred. None when no registry lists one
    best, best_length = None, 0
    for suffixes, urls in bootstrap.get("services", []):
        for suffix in suffixes:
            suffix = suffix.lower()
            if (domain == suffix or domain.endswith("." + suffix)) and len(suffix) > best_length and urls:
                best = next((url for url in urls if url.startswith("https://")), urls[0])
                best_length = len(suffix)
    return best


class RdapChecker:
    """Fills in dns.rdap for every finding whose domain DNS calls unregistered. `transport` can be replaced (tests)."""

    def __init__(self, timeout: float, transport: httpx.AsyncBaseTransport | None = None):
        self.timeout, self.transport = timeout, transport
        self.requests = 0

    async def ask(self, client: httpx.AsyncClient, base: str, domain: str) -> str:
        # 404: the registry doesn't know the domain; 200: it does; anything else: no answer
        self.requests += 1
        try:
            response = await client.get(f"{base.rstrip('/')}/domain/{domain}", headers={"Accept": "application/rdap+json"})
        except httpx.HTTPError:
            return FAILED
        return {404: RDAP_NOT_FOUND, 200: RDAP_FOUND}.get(response.status_code, FAILED)

    @staticmethod
    def domains(findings: list[Finding]) -> list[str]:
        # the domains to ask about: DNS calls them unregistered. Each once, even when several targets share one
        return sorted({f.dns.domain for f in findings if f.dns is not None and f.dns.domain_status == UNREGISTERED})

    async def check_all(self, findings: list[Finding], on_done=None) -> None:
        # on_done(domain, answer), when given, is called as each domain is answered
        checks = [f.dns for f in findings if f.dns is not None and f.dns.domain_status == UNREGISTERED]
        if not checks:
            return      # nothing to confirm: not even the bootstrap file is asked for
        # registries may redirect to their current address, so redirects are followed here (unlike the HTTP checks)
        async with httpx.AsyncClient(timeout=self.timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True,
                                     transport=self.transport) as client:
            try:
                self.requests += 1
                bootstrap = (await client.get(BOOTSTRAP_URL)).raise_for_status().json()
            except (httpx.HTTPError, ValueError):
                bootstrap = None
            answers = {}
            for domain in self.domains(findings):
                base = rdap_base(bootstrap, domain) if bootstrap is not None else None
                if bootstrap is None:
                    answers[domain] = FAILED
                elif base is None:
                    answers[domain] = RDAP_NO_SERVER
                else:
                    answers[domain] = await self.ask(client, base, domain)
                if on_done is not None:
                    on_done(domain, answers[domain])
        for check in checks:
            check.rdap = answers[check.domain]

    def run(self, findings: list[Finding], on_done=None) -> None:
        asyncio.run(self.check_all(findings, on_done))
