# The HTTP checks (checkpoint D): for each name that points at a known service, ask for its page over https and http and
# look for the service's "nothing here" fingerprint in it. The service picks the site by the Host header, so the request
# goes to the name itself, never to the service's own hostname (decision H1).
from Charon.CharonResults import COMMUNITY, Finding, HttpResult, Kind, Provider, ProviderMatch
import asyncio
import ssl
import httpx

USER_AGENT = "Mozilla/5.0 (compatible; Daedalus)"    # honest about what's asking (decision T9); a --header can replace it
MAX_BODY = 64 * 1024     # the most of a page that is read: fingerprints sit near the top of an error page
MAX_TEXT = 200           # the most of an error or a found fingerprint that is kept

# Ordinary error pages, as common web servers send them. A fingerprint found in one of these can't tell a service apart from
# any server answering "not found", so it isn't used to recognise a service by its page alone (decision CH2: on
# canterbury.ac.nz-style names, nginx's 404 was "recognised" as Cargo Collective, whose fingerprint is "404 Not Found")
ORDINARY_PAGES = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>",
    '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n'
    '<p>The requested URL was not found on this server.</p>\n<hr>\n<address>Apache Server at example.com Port 443</address>\n</body></html>',
    "<h2>404 - File or directory not found.</h2>\n<h3>The resource you are looking for might have been removed, had its name changed, "
    "or is temporarily unavailable.</h3>",
    "<html><head><title>404 Page Not Found</title></head><body><h1>Page Not Found</h1><p>Not Found</p></body></html>",
)


def is_generic(provider: Provider) -> bool:
    # does one of the provider's fingerprints show up on an ordinary error page?
    return any(pattern.search(page) for pattern in provider.body_patterns for page in ORDINARY_PAGES)


def certificate_problem(error: BaseException) -> str | None:
    # why the certificate was refused, if that's what went wrong; None for any other connection problem.
    # httpx wraps the ssl error, so the chain of causes is followed
    seen = set()
    current = error
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLCertVerificationError):
            return (getattr(current, "verify_message", None) or str(current))[:MAX_TEXT]
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def fingerprint_hit(provider: Provider, status: int | None, body: str) -> str | None:
    # the fingerprint text found in the page, or None. When the fingerprint has a status code, the response must have it too
    if status is None or not provider.body_patterns:
        return None
    if provider.http_status is not None and status != provider.http_status:
        return None
    for pattern in provider.body_patterns:
        found = pattern.search(body)
        if found:
            return found.group(0)[:MAX_TEXT]
    return None


class HttpChecker:
    """Runs the HTTP checks for a list of findings, with at most `concurrency` requests waiting at once.
    `transport` can be replaced (an httpx.MockTransport), so tests never send real requests."""

    def __init__(self, timeout: float, concurrency: int, headers: dict[str, str], sources: list[str],
                 community: list[Provider], transport: httpx.AsyncBaseTransport | None = None):
        self.timeout, self.sources, self.transport = timeout, sources, transport
        self.headers = {"User-Agent": USER_AGENT, **headers}
        self._slots = asyncio.Semaphore(concurrency)
        # community entries without CNAME patterns can only be recognised by their page (decision H2), except the ones whose
        # fingerprint an ordinary error page has too (decision CH2)
        self.by_page = [p for p in community if not p.cname_patterns and p.body_patterns and not is_generic(p)]
        self.requests = 0       # requests sent, for the summary

    def _client(self, verify: bool) -> httpx.AsyncClient:
        # redirects are recorded, not followed: a redirect says something about the name, the page behind it doesn't
        return httpx.AsyncClient(verify=verify, timeout=self.timeout, headers=self.headers, follow_redirects=False,
                                 transport=self.transport)

    async def _get(self, client: httpx.AsyncClient, url: str) -> HttpResult:
        # one GET; reads at most MAX_BODY of the page
        try:
            async with client.stream("GET", url) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) >= MAX_BODY:
                        break
                # httpx falls back to utf-8 itself for a charset Python doesn't know
                text = bytes(body[:MAX_BODY]).decode(response.encoding or "utf-8", errors="replace")
                redirect = response.headers.get("location") if response.is_redirect else None
                return HttpResult(url=url, status=response.status_code, redirect=redirect, body=text)
        except httpx.TimeoutException:
            return HttpResult(url=url, error="timeout")
        except httpx.HTTPError as error:
            # a refused certificate is kept apart from the other errors: request() reads the page again without it
            return HttpResult(url=url, error=f"{type(error).__name__}: {error}"[:MAX_TEXT], tls_error=certificate_problem(error))

    async def request(self, url: str) -> HttpResult:
        async with self._slots:
            self.requests += 1
            result = await self._get(self.verified, url)
            if result.tls_error is None:
                return result
            # a certificate that doesn't fit the name is common on an unclaimed name (the service's own certificate
            # answers): it's recorded, and the page is read anyway without checking the certificate
            self.requests += 1
            retried = await self._get(self.unverified, url)
            retried.tls_error = result.tls_error
            return retried

    def _match(self, finding: Finding, result: HttpResult) -> None:
        # per list: the fingerprint found in this page, of the service the name points at; the community list can also
        # recognise a service by its page alone (decision H2), which then becomes its match, marked "fingerprint"
        for source in self.sources:
            match = finding.matches.get(source)
            if match is not None:
                result.matched[source] = fingerprint_hit(match.provider, result.status, result.body)
                continue
            result.matched[source] = None
            if source == COMMUNITY:
                for provider in self.by_page:
                    hit = fingerprint_hit(provider, result.status, result.body)
                    if hit is not None:
                        result.matched[source] = hit
                        finding.matches[source] = ProviderMatch(provider=provider, host=finding.candidate.name, pattern=None,
                                                                matched_by="fingerprint")
                        break

    async def check(self, finding: Finding) -> None:
        # https first, then http, one after the other: a service recognised by the first page is checked on the second
        finding.http = []
        for scheme in ("https", "http"):
            result = await self.request(f"{scheme}://{finding.candidate.name}/")
            self._match(finding, result)
            finding.http.append(result)

    async def check_all(self, findings: list[Finding], on_done=None) -> None:
        # resolves candidates only: a dangling name doesn't resolve, so there's no page to ask for.
        # on_done(finding), when given, is called as each one finishes
        async def one(finding):
            await self.check(finding)
            if on_done is not None:
                on_done(finding)
        async with self._client(verify=True) as self.verified, self._client(verify=False) as self.unverified:
            await asyncio.gather(*(one(f) for f in findings if f.candidate.kind == Kind.RESOLVES))

    def run(self, findings: list[Finding], on_done=None) -> None:
        asyncio.run(self.check_all(findings, on_done))
