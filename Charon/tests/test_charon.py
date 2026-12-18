import json
import pathlib
import subprocess
import sys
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


def test_run_reads_the_candidates_and_writes_them_unjudged(tmp_path):
    result = Charon.run(make_config(tmp_path, silent=True), worm_like_input(tmp_path))
    assert [(f.candidate.name, f.candidate.kind.value) for f in result.findings] == [
        ("app.dwild.example.com", "dangling"), ("dangling.example.com", "dangling"),
        ("*.dwild.example.com", "dangling_wildcard"), ("docs.example.com", "resolves")]
    written = json.loads((tmp_path / "takeover.json").read_text())
    assert written["summary"]["candidates"] == 4
    assert all(f["verdict"] is None and f["score"] is None for f in written["findings"])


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
    assert written["cdn.example.com"] == {"target": "nxdomain", "domain": "oldcdn-company.net", "domain_status": "unregistered", "own_zone": False}


def test_the_dns_settings_are_used(tmp_path, fake_dns):
    path = write_huginn_json(tmp_path / "resolved.json", dangling=[dangling("cdn.example.com", "x.provider.net")])
    fake_dns.answers[("x.provider.net", "A")] = "failed"
    Charon.run(make_config(tmp_path, silent=True, resolvers=["192.0.2.1", "192.0.2.2"]), path)
    assert fake_dns.asked == [("x.provider.net", "A", "192.0.2.1"), ("x.provider.net", "A", "192.0.2.2")]
