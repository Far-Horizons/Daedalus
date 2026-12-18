import asyncio
import re
import shutil
import ssl
import subprocess
import httpx
import pytest
from Charon.CharonHTTP import MAX_BODY, HttpChecker, certificate_problem, fingerprint_hit
from Charon.CharonResults import Candidate, Finding, Kind, Provider, ProviderMatch, Record

# Every test hands the checker an httpx.MockTransport (nothing is sent), except the last ones, which use a server on
# 127.0.0.1. Names are under example.com: nothing here is real.


def provider(name, *texts, status=None, patterns=("provider.net",), source="curated"):
    return Provider(name=name, source=source, cname_patterns=patterns, takeover="http", status="vulnerable",
                    body_patterns=tuple(re.compile(re.escape(t)) for t in texts), http_status=status, how_to_claim="...",
                    sources=("https://example.com/",))


def finding(name="shop.example.com", curated=None, community=None, kind=Kind.RESOLVES):
    candidate = Candidate(name=name, source="input", kind=kind, records=[Record(name, "CNAME", "x.provider.net")], target="x.provider.net")
    matches = {}
    if curated:
        matches["curated"] = ProviderMatch(provider=curated, host="x.provider.net", pattern="provider.net")
    if community:
        matches["community"] = ProviderMatch(provider=community, host="x.provider.net", pattern="provider.net")
    return Finding(candidate=candidate, matches=matches)


def checker(handler, sources=("curated", "community"), community=(), concurrency=10, headers=None):
    return HttpChecker(timeout=1, concurrency=concurrency, headers=headers or {}, sources=list(sources), community=list(community),
                       transport=httpx.MockTransport(handler))


def pages(table):
    # url -> (status, body, headers); anything else 404 with an empty page
    asked = []

    def handler(request):
        asked.append(str(request.url))
        status, body, headers = table.get(str(request.url), (404, "", {}))
        return httpx.Response(status, text=body, headers=headers)
    handler.asked = asked
    return handler


# --- fingerprints ---

def test_a_fingerprint_is_found_in_the_page():
    assert fingerprint_hit(provider("S3", "NoSuchBucket"), 404, "<Code>NoSuchBucket</Code>") == "NoSuchBucket"


def test_a_fingerprint_with_a_status_needs_that_status():
    s3 = provider("S3", "NoSuchBucket", status=404)
    assert fingerprint_hit(s3, 200, "NoSuchBucket") is None
    assert fingerprint_hit(s3, 404, "NoSuchBucket") == "NoSuchBucket"


def test_no_response_or_no_fingerprint_finds_nothing():
    assert fingerprint_hit(provider("S3", "NoSuchBucket"), None, "NoSuchBucket") is None
    assert fingerprint_hit(provider("Empty"), 404, "anything") is None


# --- requests ---

def test_https_then_http_are_asked_and_their_pages_matched():
    handler = pages({"https://shop.example.com/": (404, "<Code>NoSuchBucket</Code>", {})})
    found = finding(curated=provider("S3", "NoSuchBucket"))
    checker(handler, sources=["curated"]).run([found])
    assert handler.asked == ["https://shop.example.com/", "http://shop.example.com/"]
    assert [(r.status, r.matched) for r in found.http] == [(404, {"curated": "NoSuchBucket"}), (404, {"curated": None})]


def test_only_resolves_candidates_are_asked():
    handler = pages({})
    findings = [finding(kind=Kind.DANGLING), finding(kind=Kind.DANGLING_WILDCARD), finding()]
    checker(handler).run(findings)
    assert [f.http is not None for f in findings] == [False, False, True]


def test_a_redirect_is_recorded_not_followed():
    handler = pages({"https://shop.example.com/": (301, "", {"Location": "https://elsewhere.example.org/"})})
    found = finding()
    checker(handler).run([found])
    assert (found.http[0].status, found.http[0].redirect) == (301, "https://elsewhere.example.org/")
    assert "https://elsewhere.example.org/" not in handler.asked


def test_at_most_max_body_of_a_page_is_read():
    late = "x" * (MAX_BODY + 10) + "NoSuchBucket"
    handler = pages({"https://shop.example.com/": (404, late, {})})
    found = finding(curated=provider("S3", "NoSuchBucket"))
    checker(handler).run([found])
    assert len(found.http[0].body) == MAX_BODY and found.http[0].matched["curated"] is None


def test_reading_stops_after_max_body():
    # the cap is about not downloading a huge page, so it's counted in chunks pulled from the server
    pulled = []

    async def chunks():
        for i in range(1000):
            pulled.append(i)
            yield b"x" * 1024

    checker(lambda request: httpx.Response(200, content=chunks())).run([finding()])
    assert len(pulled) <= 2 * (MAX_BODY // 1024 + 1)    # two requests (https and http), each stops at MAX_BODY, far from 2 x 1000


def test_an_unknown_charset_is_read_as_utf8():
    def handler(request):
        return httpx.Response(404, content="Repository not found".encode(), headers={"Content-Type": "text/html; charset=no-such-charset"})
    found = finding(curated=provider("Bitbucket", "Repository not found"))
    checker(handler).run([found])
    assert found.http[0].matched["curated"] == "Repository not found"


@pytest.mark.parametrize("error, expected", [(httpx.ReadTimeout("slow"), "timeout"), (httpx.ConnectError("refused"), "ConnectError: refused")])
def test_no_response_is_an_error(error, expected):
    def handler(request):
        raise error
    found = finding(curated=provider("S3", "NoSuchBucket"))
    checker(handler).run([found])
    assert [(r.status, r.error, r.tls_error, r.matched["curated"]) for r in found.http] == [(None, expected, None, None)] * 2


def test_the_headers_are_sent_and_the_user_agent_can_be_replaced():
    seen = []

    def handler(request):
        seen.append(request.headers)
        return httpx.Response(404)
    checker(handler, headers={"X-Bug-Bounty": "me"}).run([finding()])
    assert seen[0]["user-agent"] == "Mozilla/5.0 (compatible; Daedalus)" and seen[0]["x-bug-bounty"] == "me"
    checker(handler, headers={"User-Agent": "research"}).run([finding()])
    assert seen[-1]["user-agent"] == "research"


def test_at_most_http_concurrency_requests_wait_at_once():
    waiting, most = [], []

    async def handler(request):
        waiting.append(request)
        most.append(len(waiting))
        await asyncio.sleep(0.01)
        waiting.remove(request)
        return httpx.Response(404)
    checker(handler, concurrency=3).run([finding(f"n{i}.example.com") for i in range(8)])
    assert max(most) == 3


# --- recognising a service by its page alone (decision H2) ---

GITHUB = provider("Github", "There isn't a GitHub Pages site here.", patterns=(), source="community")


def test_the_community_list_recognises_a_service_by_its_page():
    handler = pages({"https://shop.example.com/": (404, "There isn't a GitHub Pages site here.", {})})
    found = finding()
    checker(handler, community=[GITHUB]).run([found])
    match = found.matches["community"]
    assert (match.provider.name, match.matched_by, match.host, match.pattern) == ("Github", "fingerprint", "shop.example.com", None)
    # recognised on the https page, the http page is checked against the same service
    assert [r.matched["community"] for r in found.http] == ["There isn't a GitHub Pages site here.", None]


def test_a_community_match_by_cname_is_not_replaced_by_the_page():
    handler = pages({"https://shop.example.com/": (404, "There isn't a GitHub Pages site here.", {})})
    by_cname = provider("Other", "Nothing here", source="community")
    found = finding(community=by_cname)
    checker(handler, community=[GITHUB]).run([found])
    assert found.matches["community"].provider.name == "Other" and found.http[0].matched["community"] is None


def test_entries_with_cname_patterns_never_match_by_page():
    handler = pages({"https://shop.example.com/": (404, "NoSuchBucket", {})})
    found = finding()
    checker(handler, community=[provider("AWS/S3", "NoSuchBucket", source="community")]).run([found])
    assert "community" not in found.matches


def test_no_page_matching_when_the_community_list_isnt_used():
    handler = pages({"https://shop.example.com/": (404, "There isn't a GitHub Pages site here.", {})})
    found = finding()
    checker(handler, sources=["curated"], community=[GITHUB]).run([found])
    assert found.matches == {} and found.http[0].matched == {"curated": None}


# --- against servers on this machine ---

async def serve(handle, ssl_context=None):
    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ssl_context)
    return server, server.sockets[0].getsockname()[1]


def page_writer(status_line, body):
    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(f"HTTP/1.1 {status_line}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
        await writer.drain()
        writer.close()
    return handle


def real_checker():
    # no transport: the real httpx stack, which the guard allows for 127.0.0.1 only
    return HttpChecker(timeout=2, concurrency=2, headers={}, sources=["curated"], community=[])


def request_once(url_for, handle, ssl_context=None):
    async def go():
        server, port = await serve(handle, ssl_context)
        checker = real_checker()
        try:
            async with checker._client(True) as checker.verified, checker._client(False) as checker.unverified:
                return await checker.request(url_for(port)), checker.requests
        finally:
            server.close()
            await server.wait_closed()
    return asyncio.run(go())


def test_a_real_page_over_http():
    result, requests = request_once(lambda port: f"http://127.0.0.1:{port}/", page_writer("404 Not Found", "NoSuchBucket"))
    assert (result.status, result.body, result.error, requests) == (404, "NoSuchBucket", None, 1)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl to make a test certificate")
def test_a_certificate_for_another_name_is_recorded_and_the_page_still_read(tmp_path):
    # the server shows a certificate for another name, like a service's own certificate on an unclaimed name
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=someone-else.invalid"], check=True, capture_output=True)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)
    result, requests = request_once(lambda port: f"https://127.0.0.1:{port}/", page_writer("404 Not Found", "There isn't a GitHub Pages site here."), context)
    assert result.tls_error and result.status == 404 and "GitHub Pages" in result.body and result.error is None
    assert requests == 2    # once checking the certificate, once without


def test_certificate_problem_ignores_other_errors():
    assert certificate_problem(httpx.ConnectError("refused")) is None
    wrapped = httpx.ConnectError("tls")
    wrapped.__cause__ = ssl.SSLCertVerificationError("certificate verify failed")
    assert certificate_problem(wrapped)


# --- generic fingerprints (checkpoint M1, decision CH2) ---

NGINX_404 = "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>"


def test_an_ordinary_404_page_is_not_recognised_as_a_service():
    # before CH2: Cargo Collective's fingerprint is "404 Not Found", so nginx's 404 "was" Cargo Collective, vulnerable
    cargo = provider("Cargo Collective", "404 Not Found", patterns=(), source="community")
    handler = pages({"https://shop.example.com/": (404, NGINX_404, {})})
    found = finding()
    checker(handler, community=[cargo]).run([found])
    assert "community" not in found.matches


def test_a_specific_fingerprint_is_still_recognised_next_to_a_generic_one():
    cargo = provider("Cargo Collective", "404 Not Found", patterns=(), source="community")
    handler = pages({"https://shop.example.com/": (404, "<title>404 Not Found</title> There isn't a GitHub Pages site here.", {})})
    found = finding()
    checker(handler, community=[cargo, GITHUB]).run([found])
    assert found.matches["community"].provider.name == "Github"


def test_the_shipped_community_list_has_three_generic_page_fingerprints():
    from Charon.CharonConfig import CharonConfig
    from Charon.CharonHTTP import is_generic
    from Charon.CharonProviders import load_community
    community = load_community(CharonConfig(scope=["example.com"]).community_path)
    generic = {p.name for p in community if not p.cname_patterns and p.body_patterns and is_generic(p)}
    assert generic == {"Cargo Collective", "Fly.io", "Unbounce"}
