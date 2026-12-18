import json
import pathlib
import subprocess
import sys
import httpx
import pytest
from Charon import Charon
from Charon import CharonDNS
from Charon.CharonConfig import CharonConfig
from Charon.CharonProviders import load_community, load_curated
from Charon.tests.helpers import a, cname, dangling, entry, wildcard, write_huginn_json

REPO_ROOT = pathlib.Path(Charon.__file__).parent.parent
# the shipped lists' sizes; the community list changes when it's updated, so it's read, not written down
CURATED_SIZE = len(load_curated(CharonConfig(scope=["example.com"]).curated_path))
COMMUNITY_SIZE = len(load_community(CharonConfig(scope=["example.com"]).community_path))


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    # every run here gets a stand-in for CharonDNS.lookup: no test sends a real DNS query. Names in `answers` get that
    # answer ("exists", "failed"); every other name is NXDOMAIN. `asked` records (name, type, resolver)
    class FakeDns:
        answers: dict = {}
        asked: list = []

    fake = FakeDns()
    fake.answers, fake.asked = {}, []

    async def fake_lookup(name, rtype, resolver_ip, timeout, port=53):
        fake.asked.append((name, rtype, resolver_ip))
        return fake.answers.get((name, rtype), "nxdomain")

    monkeypatch.setattr(CharonDNS, "lookup", fake_lookup)
    return fake


@pytest.fixture(autouse=True)
def fake_http(monkeypatch):
    # every run here gets an httpx.MockTransport for the HTTP checks and RDAP: no test sends a real request.
    # `pages`: url -> (status, body); anything else answers 404 with an empty page. `rdap`: domain -> status code
    # (default 404); the bootstrap file knows .net and .com. `asked` records every URL
    class FakeHttp:
        pass

    fake = FakeHttp()
    fake.pages, fake.rdap, fake.asked = {}, {}, []

    def handler(request):
        url = str(request.url)
        fake.asked.append(url)
        if url == "https://data.iana.org/rdap/dns.json":
            return httpx.Response(200, json={"services": [[["com", "net"], ["https://rdap.example/"]]]})
        if url.startswith("https://rdap.example/domain/"):
            return httpx.Response(fake.rdap.get(url.rsplit("/", 1)[1], 404))
        status, body = fake.pages.get(url, (404, ""))
        return httpx.Response(status, text=body)

    monkeypatch.setattr(Charon, "HTTP_TRANSPORT", httpx.MockTransport(handler))
    return fake


def make_config(tmp_path, **settings):
    settings.setdefault("scope", ["example.com"])
    settings.setdefault("output_path", tmp_path / "takeover.json")
    return CharonConfig(**settings)


def worm_like_input(tmp_path):
    # the shape of a real run: two dangling names, a dangling wildcard, a name pointing at a provider, plain names
    return write_huginn_json(
        tmp_path / "resolved.json",
        dangling=[dangling("dangling.example.com", "gone.example.com"), dangling("app.dwild.example.com", "nothing.example.com")],
        wildcards=[wildcard("dwild.example.com", dangling_targets=["nothing.example.com"], rejected=865),
                   wildcard("wild.example.com", ips=["192.0.2.100"], rejected=1366)],
        resolved=[entry("www.example.com", a("www.example.com", "192.0.2.1")),
                  # a chain to a known service (GitHub Pages, in both lists' terms) and one to a service nobody lists
                  entry("docs.example.com", cname("docs.example.com", "someone.github.io"), a("someone.github.io", "192.0.2.9")),
                  entry("alias.example.com", cname("alias.example.com", "www.example.com"), a("www.example.com", "192.0.2.1"))])


def test_run_reads_the_candidates_and_judges_every_one(tmp_path):
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    assert [(f.candidate.name, f.candidate.kind.value) for f in result.findings] == [
        ("app.dwild.example.com", "dangling"), ("dangling.example.com", "dangling"),
        ("*.dwild.example.com", "dangling_wildcard"), ("docs.example.com", "resolves")]
    written = json.loads((tmp_path / "takeover.json").read_text())
    assert written["summary"] == {"candidates": 4, "claimable": 0, "edge_case": 0, "needs_review": 0, "not_claimable": 4}
    assert all(f["verdict"] is not None and f["score"] is not None for f in written["findings"])


def test_run_tells_what_it_read(tmp_path, capsys):
    Charon.run(make_config(tmp_path), worm_like_input(tmp_path))
    err = capsys.readouterr().err
    assert "Skipped 1 names whose CNAME chain points at no service the provider lists know" in err
    assert f"4 candidates: 2 dangling, 1 dangling wildcards, 1 pointing at a known service; 1 matched a service (services listed: curated {CURATED_SIZE}, community {COMMUNITY_SIZE})" in err


def test_names_outside_the_scope_are_never_checked(tmp_path, capsys):
    path = write_huginn_json(tmp_path / "resolved.json",
                             dangling=[dangling("a.example.com", "gone.provider.net"), dangling("a.other.org", "gone.provider.net"),
                                       dangling("vpn.corp.example.com", "gone.provider.net")],
                             wildcards=[wildcard("corp.example.com", dangling_targets=["nothing.provider.net"])])
    result = Charon.run(make_config(tmp_path, scope_exclude=["corp.example.com"]), path)
    assert [f.candidate.name for f in result.findings] == ["a.example.com"]
    assert result.out_of_scope == 3
    assert "Skipped 3 candidates outside the scope" in capsys.readouterr().err
    assert json.loads((tmp_path / "takeover.json").read_text())["input"]["out_of_scope"] == 3


def test_a_stopped_huginn_run_and_unverified_names_are_mentioned(tmp_path, capsys):
    path = write_huginn_json(tmp_path / "resolved.json", complete=False, stop_reason="interrupted",
                             unverified=[entry("g.example.com", a("g.example.com", "192.0.2.3"), source="generated")])
    Charon.run(make_config(tmp_path), path)
    err = capsys.readouterr().err
    assert "was stopped (interrupted)" in err
    assert "Not checked: 1 unverified names" in err


def test_silent_prints_nothing(tmp_path, capsys):
    Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    assert capsys.readouterr().err == ""


def test_no_output_path_writes_no_file(tmp_path):
    input_path = worm_like_input(tmp_path)
    Charon.run(make_config(tmp_path, output_path=None, silent=True), input_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["resolved.json"]


def test_python_dash_m_charon_runs_from_the_command_line(tmp_path):
    # a separate process has no test guard, so its input holds nothing that would be checked: every candidate is outside
    # the scope. This tests the command line, not the checks
    input_path = worm_like_input(tmp_path)
    output = tmp_path / "out" / "takeover.json"
    completed = subprocess.run([sys.executable, "-m", "Charon", str(input_path), "--scope", "example.org", "--output-path", str(output), "-s"],
                               cwd=REPO_ROOT, capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr
    written = json.loads(output.read_text())
    assert (written["summary"]["candidates"], written["input"]["out_of_scope"]) == (0, 5)


def test_a_name_that_resolves_is_only_kept_when_it_points_at_a_known_service(tmp_path):
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    assert "alias.example.com" not in [f.candidate.name for f in result.findings]
    assert result.no_known_service == 1
    assert json.loads((tmp_path / "takeover.json").read_text())["input"]["no_known_service"] == 1


def test_dangling_names_stay_even_without_a_known_service(tmp_path):
    # gone.example.com is nobody's service, but an unknown target can still be an unregistered domain (checkpoint C)
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    dangling_name = next(f for f in result.findings if f.candidate.name == "dangling.example.com")
    assert dangling_name.matches == {}


def test_each_list_gives_its_own_match(tmp_path):
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    docs = next(f for f in result.findings if f.candidate.name == "docs.example.com")
    assert docs.matches["curated"].provider.name == "GitHub Pages"
    assert "community" not in docs.matches     # the community list's GitHub entry has no CNAME patterns: it can't match by name
    written = next(f for f in json.loads((tmp_path / "takeover.json").read_text())["findings"] if f["name"] == "docs.example.com")
    assert written["providers"]["curated"]["service"] == "GitHub Pages" and written["providers"]["community"] is None


def test_only_the_chosen_list_is_used(tmp_path):
    result = Charon.run(make_config(tmp_path, silent=True, fingerprint_sources="community"), worm_like_input(tmp_path))
    assert "docs.example.com" not in [f.candidate.name for f in result.findings]     # only the curated list knows github.io by name
    assert result.providers == {"community": COMMUNITY_SIZE}


# --- the DNS checks in a run ---

def test_only_dangling_candidates_get_dns_checks(tmp_path, fake_dns):
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    checked = {f.candidate.name: f.dns for f in result.findings}
    assert checked["docs.example.com"] is None
    assert checked["dangling.example.com"].target == "nxdomain" and checked["dangling.example.com"].own_zone
    assert checked["*.dwild.example.com"].own_zone
    assert {name for name, rtype, _ in fake_dns.asked} == {"gone.example.com", "nothing.example.com"}     # own zone: no domain lookup


def test_a_dangling_target_elsewhere_gets_its_domain_checked(tmp_path, fake_dns, capsys):
    path = write_huginn_json(tmp_path / "resolved.json", dangling=[dangling("cdn.example.com", "x.oldcdn-company.net"),
                                                                   dangling("app.example.com", "app.azurewebsites.net")])
    fake_dns.answers[("azurewebsites.net", "NS")] = "exists"
    result = Charon.run(make_config(tmp_path), path)
    checks = {f.candidate.name: f.dns for f in result.findings}
    assert (checks["cdn.example.com"].domain, checks["cdn.example.com"].domain_status) == ("oldcdn-company.net", "unregistered")
    assert (checks["app.example.com"].domain, checks["app.example.com"].domain_status) == ("azurewebsites.net", "registered")
    assert "DNS checks (4 lookups): of 2 dangling targets, 2 still don't exist, 0 exist now, 0 failed; 0 in the target's own zone, " \
           "1 under a domain that seems unregistered" in capsys.readouterr().err
    written = {f["name"]: f["dns"] for f in json.loads((tmp_path / "takeover.json").read_text())["findings"]}
    assert written["cdn.example.com"] == {"target": "nxdomain", "domain": "oldcdn-company.net", "domain_status": "unregistered", "own_zone": False,
                                         "rdap": "not_found"}


def test_the_dns_settings_are_used(tmp_path, fake_dns):
    path = write_huginn_json(tmp_path / "resolved.json", dangling=[dangling("cdn.example.com", "x.provider.net")])
    fake_dns.answers[("x.provider.net", "A")] = "failed"
    Charon.run(make_config(tmp_path, silent=True, resolvers=["192.0.2.1", "192.0.2.2"]), path)
    assert fake_dns.asked == [("x.provider.net", "A", "192.0.2.1"), ("x.provider.net", "A", "192.0.2.2")]


# --- RDAP and the HTTP checks in a run ---

def test_a_domain_dns_calls_unregistered_is_confirmed_through_rdap(tmp_path, fake_dns, fake_http, capsys):
    path = write_huginn_json(tmp_path / "resolved.json", dangling=[dangling("cdn.example.com", "x.oldcdn-company.net"),
                                                                   dangling("img.example.com", "y.oldcdn-company.net"),
                                                                   dangling("old.example.com", "z.expired-on-hold.com")])
    fake_http.rdap["expired-on-hold.com"] = 200
    result = Charon.run(make_config(tmp_path), path)
    rdap = {f.candidate.name: f.dns.rdap for f in result.findings}
    assert rdap == {"cdn.example.com": "not_found", "img.example.com": "not_found", "old.example.com": "found"}
    # the bootstrap file once, each domain once
    assert fake_http.asked == ["https://data.iana.org/rdap/dns.json", "https://rdap.example/domain/expired-on-hold.com",
                               "https://rdap.example/domain/oldcdn-company.net"]
    assert "RDAP (3 requests): of 3 domains DNS calls unregistered, 2 confirmed, 1 registered after all, 0 without RDAP, 0 failed" in capsys.readouterr().err


def test_no_rdap_request_when_nothing_seems_unregistered(tmp_path, fake_http):
    Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    assert not [url for url in fake_http.asked if "rdap" in url]


def test_a_name_on_a_known_service_gets_its_pages_checked(tmp_path, fake_http, capsys):
    fake_http.pages["https://docs.example.com/"] = (404, "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>")
    result = Charon.run(make_config(tmp_path), worm_like_input(tmp_path))
    docs = next(f for f in result.findings if f.candidate.name == "docs.example.com")
    assert [(r.url, r.status, r.matched["curated"]) for r in docs.http] == [
        ("https://docs.example.com/", 404, "There isn't a GitHub Pages site here."), ("http://docs.example.com/", 404, None)]
    # the community list's GitHub entry has no CNAME patterns: it recognises the page by itself
    assert (docs.matches["community"].provider.name, docs.matches["community"].matched_by) == ("Github", "fingerprint")
    assert docs.http[0].matched["community"] == "There isn't a GitHub Pages site here."
    err = capsys.readouterr().err
    assert "HTTP checks (2 requests): of 1 names, 1 answered, 0 never did; a fingerprint found: curated 1, community 1 (1 recognised by the page alone)" in err
    written = next(f for f in json.loads((tmp_path / "takeover.json").read_text())["findings"] if f["name"] == "docs.example.com")
    assert written["http"][0] == {"url": "https://docs.example.com/", "status": 404, "redirect": None, "tls_error": None, "error": None,
                                  "matched": {"curated": "There isn't a GitHub Pages site here.", "community": "There isn't a GitHub Pages site here."}}
    assert written["providers"]["community"]["matched_by"] == "fingerprint"


def test_dangling_names_get_no_http_requests(tmp_path, fake_http):
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    assert {url.split("/")[2] for url in fake_http.asked} == {"docs.example.com"}
    assert all(f.http is None for f in result.findings if f.candidate.name != "docs.example.com")


def test_the_headers_setting_is_sent(tmp_path, monkeypatch):
    seen = []

    def handler(request):
        seen.append(dict(request.headers))
        return httpx.Response(404)

    monkeypatch.setattr(Charon, "HTTP_TRANSPORT", httpx.MockTransport(handler))
    Charon.run(make_config(tmp_path, silent=True, headers=["X-Bug-Bounty: researcher-handle"]), worm_like_input(tmp_path))
    assert seen and all(h["x-bug-bounty"] == "researcher-handle" and h["user-agent"] == "Mozilla/5.0 (compatible; Daedalus)" for h in seen)


# --- the display ---

class RecordingDisplay:
    """Stands in for common.display's displays: records what the run tells it."""

    def __init__(self):
        self.title, self.panels, self.infos, self.events, self.phases, self.ended, self.reported = None, None, [], [], [], 0, None

    def set_title(self, title):
        self.title = title

    def set_panels(self, panels):
        self.panels = panels

    def info(self, message):
        self.infos.append(message)

    def error(self, message):
        self.infos.append(message)

    def event(self, kind, message, level=1):
        self.events.append((kind, message, level))

    def start_phase(self, label, progress, describe, note=None):
        self.phases.append((label, progress, describe))

    def tick(self):
        pass

    def end_phase(self):
        self.ended += 1

    def report(self, headline, lines, sections):
        self.reported = (headline, lines, sections)

    def close(self):
        self.closed = True


@pytest.fixture
def recording_display(monkeypatch):
    made = []

    def make(style, verbose, silent):
        display = RecordingDisplay()
        made.append(((style, verbose, silent), display))
        return display
    monkeypatch.setattr(Charon, "make_display", make)
    return made


# an S3 error page as S3 sends it: the curated list looks for the code, the community list for the message
S3_PAGE = "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>files.example.com</BucketName></Error>"


def lab_input(tmp_path):
    # one of each: an unregistered domain, an own-zone target, an S3 name with its unclaimed page
    return write_huginn_json(tmp_path / "resolved.json",
                             dangling=[dangling("cdn.example.com", "x.oldcdn-company.net"), dangling("dangling.example.com", "gone.example.com")],
                             resolved=[entry("files.example.com", cname("files.example.com", "files.example.com.s3.amazonaws.com"),
                                             a("files.example.com.s3.amazonaws.com", "192.0.2.10"))])


def test_the_display_is_made_from_the_output_settings(tmp_path, recording_display):
    Charon.run(make_config(tmp_path, output="plain", verbose=2, silent=True), worm_like_input(tmp_path))
    settings, display = recording_display[0]
    assert settings == ("plain", 2, True) and display.closed


def test_the_run_shows_its_phases_events_and_report(tmp_path, recording_display, fake_http):
    fake_http.pages["https://files.example.com/"] = (404, S3_PAGE)
    Charon.run(make_config(tmp_path), lab_input(tmp_path))
    _, display = recording_display[0]
    assert display.title.startswith("Charon · example.com · 3 candidates · curated ")
    assert [(label, progress.done, progress.total) for label, progress, _ in display.phases] == [("DNS checks", 2, 2), ("RDAP", 1, 1), ("HTTP checks", 1, 1)]
    assert display.ended == 3
    assert display.phases[0][2]().startswith("DNS checks (3 lookups): of 2 dangling targets")
    assert ("dns", "oldcdn-company.net isn't in DNS: cdn.example.com → x.oldcdn-company.net", 1) in display.events
    assert ("rdap", "oldcdn-company.net: unregistered, confirmed by the registry", 1) in display.events
    assert ("http", "files.example.com: AWS S3's unclaimed page (curated list)", 1) in display.events
    assert ("http", "https://files.example.com/: 404", 2) in display.events
    assert ("dns", "gone.example.com: nxdomain, own zone", 2) in display.events
    headline, lines, sections = display.reported
    assert headline.startswith("done in ") and headline.endswith("3 candidates, 2 claimable, 0 edge cases, 0 to review, 1 not claimable")
    assert lines[1] == "claimable (100): cdn.example.com → x.oldcdn-company.net [no list knows the service]"
    assert lines[2].startswith("    next: Register oldcdn-company.net")
    assert lines[3] == "claimable (80): files.example.com → files.example.com.s3.amazonaws.com [curated: claimable 80, AWS S3; community: claimable 80, AWS/S3]"
    assert lines[-1] == "not_claimable (0): dangling.example.com → gone.example.com [no list knows the service]"     # no next step for not claimable
    assert [section.title for section in sections] == ["Findings", "Checks", "Input"]      # no "!" note without a disagreement
    # one column per list: each list's own verdict, score and service, "-" when it doesn't know the service
    assert sections[0].header == ("verdict", "score", "name", "points at", "curated", "community")
    assert sections[0].rows[0] == ("claimable", 100, "cdn.example.com", "x.oldcdn-company.net", "-", "-")
    assert sections[0].rows[1][4:] == ("claimable 80 · AWS S3", "claimable 80 · AWS/S3")
    assert display.infos[-1] == f"Findings written to {tmp_path / 'takeover.json'}"


def test_the_panels_follow_the_run(tmp_path, recording_display, fake_http):
    fake_http.pages["https://files.example.com/"] = (404, S3_PAGE)
    Charon.run(make_config(tmp_path), lab_input(tmp_path))
    _, display = recording_display[0]
    panels = {panel.title: dict((row[0], row[1]) for row in panel.rows) for panel in display.panels()}
    assert panels["candidates"] == {"dangling": "2", "dangling wildcards": "0", "on a known service": "1"}
    assert panels["sent"] == {"DNS lookups": "3", "RDAP requests": "2", "HTTP requests": "2"}
    assert panels["seen so far"] == {"domains not in DNS": "1", "unclaimed pages": "1"}


def test_phases_with_nothing_to_do_are_left_out(tmp_path, recording_display):
    path = write_huginn_json(tmp_path / "resolved.json", dangling=[dangling("dangling.example.com", "gone.example.com")])
    Charon.run(make_config(tmp_path), path)
    assert [label for label, _, _ in recording_display[0][1].phases] == ["DNS checks"]


def test_a_disagreement_is_shown_in_the_report(tmp_path, recording_display, fake_http):
    # Fastly: the curated list says edge case, the community list (which knows Fastly by its page) not vulnerable
    path = write_huginn_json(tmp_path / "resolved.json",
                             resolved=[entry("cdn.example.com", cname("cdn.example.com", "x.global.ssl.fastly.net"), a("x.global.ssl.fastly.net", "192.0.2.20"))])
    fake_http.pages["https://cdn.example.com/"] = (500, "Fastly error: unknown domain: cdn.example.com")
    result = Charon.run(make_config(tmp_path), path)
    [found] = result.findings
    assert (found.verdict, found.verdict_from, found.disagreement) == ("edge_case", "curated", True)
    assert found.opinions["community"].verdict == "not_claimable"
    lines = recording_display[0][1].reported[1]
    assert lines[1] == "edge_case ! (60): cdn.example.com → x.global.ssl.fastly.net [curated: edge case 60, Fastly; community: not claimable 0, Fastly]"
    assert lines[-1] == "! = the lists disagree; the verdict is the curated list's"
    sections = recording_display[0][1].reported[2]
    assert sections[0].title == "Findings (! = the lists disagree; the verdict is the curated list's)"
    assert sections[0].rows[0] == ("edge_case !", 60, "cdn.example.com", "x.global.ssl.fastly.net", "edge case 60 · Fastly", "not claimable 0 · Fastly")


def test_plain_output_on_a_pipe(tmp_path, fake_http, capsys):
    # capsys isn't a terminal, so the plain style: the info lines, each phase's line, the report lines
    fake_http.pages["https://files.example.com/"] = (404, S3_PAGE)
    Charon.run(make_config(tmp_path), lab_input(tmp_path))
    err = capsys.readouterr().err
    assert "DNS checks (3 lookups): of 2 dangling targets, 2 still don't exist" in err
    assert "RDAP (2 requests): of 1 domains DNS calls unregistered, 1 confirmed" in err
    assert "HTTP checks (2 requests): of 1 names, 1 answered" in err
    assert "claimable (100): cdn.example.com → x.oldcdn-company.net [no list knows the service]" in err
    assert err.rstrip().endswith(f"Findings written to {tmp_path / 'takeover.json'}")


def test_only_the_lists_in_use_get_a_column(tmp_path, recording_display, fake_http):
    fake_http.pages["https://files.example.com/"] = (404, S3_PAGE)
    Charon.run(make_config(tmp_path, fingerprint_sources="curated"), lab_input(tmp_path))
    findings = recording_display[0][1].reported[2][0]
    assert findings.header == ("verdict", "score", "name", "points at", "curated")
    assert all(len(row) == len(findings.header) for row in findings.rows)
    assert recording_display[0][1].reported[1][3] == "claimable (80): files.example.com → files.example.com.s3.amazonaws.com [curated: claimable 80, AWS S3]"


def test_the_report_shows_the_hop_the_service_was_recognised_on(tmp_path, recording_display, fake_http):
    # Q5: www -> cdn.adobeaemcloud.com -> adobe-aem.map.fastly.net: the service is Adobe's, so the report says
    # cdn.adobeaemcloud.com, not the end of the chain inside Adobe's own CDN
    path = write_huginn_json(tmp_path / "resolved.json",
                             resolved=[entry("www.example.com", cname("www.example.com", "cdn.adobeaemcloud.com"),
                                             cname("cdn.adobeaemcloud.com", "adobe-aem.map.fastly.net"), a("adobe-aem.map.fastly.net", "192.0.2.30"))])
    Charon.run(make_config(tmp_path), path)
    headline, lines, sections = recording_display[0][1].reported
    assert lines[1].startswith("not_claimable (0): www.example.com → cdn.adobeaemcloud.com [curated: not claimable 0, Adobe Experience Manager")
    assert sections[0].rows[0][3] == "cdn.adobeaemcloud.com"
