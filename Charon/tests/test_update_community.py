import json
import pytest
from Charon import update_community
from Charon.update_community import COMMIT_URL, LIST_URL, compare, update

# update() gets a stand-in for the download in every test: nothing here goes over the network


def entry(service, status="Vulnerable", fingerprint="No such site", cname=("x.net",)):
    return {"service": service, "status": status, "fingerprint": fingerprint, "cname": list(cname), "nxdomain": False, "http_status": None,
            "discussion": "", "documentation": "", "cicd_pass": True, "vulnerable": True}


ATTRIBUTION = "# community.json\n\n- Copied from commit: old (2026-01-01T00:00:00Z)\n- Retrieved: 2026-01-02\n- Changes: none.\n"


def files(tmp_path, old):
    community = tmp_path / "community.json"
    community.write_text(json.dumps(old))
    attribution = tmp_path / "COMMUNITY_ATTRIBUTION.md"
    attribution.write_text(ATTRIBUTION)
    return community, attribution


def fake_fetch(new, asked):
    def fetch(url):
        asked.append(url)
        if url == LIST_URL:
            return json.dumps(new).encode()
        assert url == COMMIT_URL
        return json.dumps({"sha": "abc123", "commit": {"committer": {"date": "2026-12-17T09:00:00Z"}}}).encode()
    return fetch


def test_compare_names_every_kind_of_change():
    old = [entry("Kept"), entry("Gone"), entry("Changed")]
    new = [entry("Kept"), entry("New", status="Edge case"), entry("Changed", status="Not vulnerable", fingerprint="Other text")]
    assert compare(old, new) == ["added: New (Edge case)", "removed: Gone",
                                 "changed: Changed: status 'Vulnerable' -> 'Not vulnerable'",
                                 "changed: Changed: fingerprint 'No such site' -> 'Other text'"]


def test_update_replaces_the_list_and_the_attribution(tmp_path):
    community, attribution = files(tmp_path, [entry("Old")])
    new = [entry("Old"), entry("New")]
    asked = []
    changes = update(community, attribution, fetch=fake_fetch(new, asked), today="2026-12-18")
    assert changes == ["added: New (Vulnerable)"]
    assert json.loads(community.read_text()) == new
    text = attribution.read_text()
    assert "- Copied from commit: abc123 (2026-12-17T09:00:00Z)\n- Retrieved: 2026-12-18\n- Changes: none." in text
    assert asked == [LIST_URL, COMMIT_URL]


def test_check_only_reports(tmp_path):
    community, attribution = files(tmp_path, [entry("Old")])
    changes = update(community, attribution, fetch=fake_fetch([entry("New")], []), write=False)
    assert changes == ["added: New (Vulnerable)", "removed: Old"]
    assert json.loads(community.read_text()) == [entry("Old")] and attribution.read_text() == ATTRIBUTION


def test_a_download_charon_cant_read_replaces_nothing(tmp_path):
    community, attribution = files(tmp_path, [entry("Old")])
    with pytest.raises(ValueError, match="unknown status"):
        update(community, attribution, fetch=fake_fetch([entry("Odd", status="Maybe")], []))
    assert json.loads(community.read_text()) == [entry("Old")] and attribution.read_text() == ATTRIBUTION


def test_an_unchanged_list_leaves_the_files_alone(tmp_path):
    community, attribution = files(tmp_path, [entry("Old")])
    community.write_bytes(json.dumps([entry("Old")]).encode())
    asked = []
    assert update(community, attribution, fetch=fake_fetch([entry("Old")], asked)) == []
    assert asked == [LIST_URL] and attribution.read_text() == ATTRIBUTION


def test_main_prints_the_changes(monkeypatch, capsys):
    monkeypatch.setattr(update_community, "update", lambda write: ["added: New (Vulnerable)"] if not write else [])
    update_community.main(["--check"])
    assert capsys.readouterr().out == "added: New (Vulnerable)\n"
