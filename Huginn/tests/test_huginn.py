import json
import os
import pathlib
import subprocess
import sys
from types import SimpleNamespace
import dns.rdatatype
import pytest
from Huginn import Huginn
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnResolver import HuginnResolver, LookupResult
from Huginn.HuginnResults import DNSRecord, NameSource, ResolverResult, StopReason

REPO_ROOT = pathlib.Path(Huginn.__file__).parent.parent


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    # every test here: HuginnResolver._lookup (the only place that asks dnspython) is replaced.
    # Every name is NXDOMAIN unless a test puts it in fake_dns.hits (name -> IP); fake_dns.asked records the lookups
    fake = SimpleNamespace(hits={}, asked=[])

    async def fake_lookup(self, name, rtypes, pacer=None, attempt=0, trusted=False, again=False, unreachable=False):
        fake.asked.append(name)
        ip = fake.hits.get(name)
        if ip is None:
            return LookupResult(nxdomain=True, records=[], answered_types=[], failed_types=[])
        record = DNSRecord(owner=name, rtype=dns.rdatatype.RdataType.A, value=ip)
        return LookupResult(nxdomain=False, records=[record], answered_types=list(rtypes), failed_types=[])

    monkeypatch.setattr(HuginnResolver, "_lookup", fake_lookup)
    return fake


def write_lines(path, lines):
    path.write_text("".join(line + "\n" for line in lines))
    return path


def make_config(tmp_path, **settings):
    settings.setdefault("scope", ["example.com"])
    settings.setdefault("resolved_path", tmp_path / "resolved.json")
    settings.setdefault("resolver_rate", 1_000_000)     # the fake answers instantly; pacing would only slow the tests
    settings.setdefault("resolver_workers", 20)          # and a fixed number of workers, not rate x timeout (2 million)
    return HuginnConfig(**settings)


def read_resolved(tmp_path):
    return json.loads((tmp_path / "resolved.json").read_text())


# --- run() ---

def test_run_resolves_known_names_as_input_and_candidates_as_generated(tmp_path, fake_dns):
    fake_dns.hits.update({"api.example.com": "192.0.2.1", "dev.example.com": "192.0.2.2"})
    known = write_lines(tmp_path / "known.txt", ["api.example.com"])
    candidates = write_lines(tmp_path / "candidates.txt", ["dev.example.com", "nope.example.com"])
    result = Huginn.run(make_config(tmp_path), known_path=known, candidates_path=candidates)
    assert {(d.name, d.source) for d in result.resolved} == {("api.example.com", NameSource.INPUT), ("dev.example.com", NameSource.GENERATED)}
    assert {d["name"] for d in read_resolved(tmp_path)["resolved"]} == {"api.example.com", "dev.example.com"}


def test_a_name_in_both_files_counts_as_known(tmp_path, fake_dns):
    fake_dns.hits["api.example.com"] = "192.0.2.1"
    both = ["api.example.com"]
    result = Huginn.run(make_config(tmp_path), known_path=write_lines(tmp_path / "k.txt", both),
                        candidates_path=write_lines(tmp_path / "c.txt", both))
    assert [(d.name, d.source) for d in result.resolved] == [("api.example.com", NameSource.INPUT)]


@pytest.mark.parametrize("which", ["known_path", "candidates_path"])
def test_either_file_alone_is_enough(tmp_path, fake_dns, which):
    fake_dns.hits["api.example.com"] = "192.0.2.1"
    result = Huginn.run(make_config(tmp_path), **{which: write_lines(tmp_path / "names.txt", ["api.example.com"])})
    assert [d.name for d in result.resolved] == ["api.example.com"]


def test_names_outside_the_scope_or_invalid_are_skipped_and_counted(tmp_path, fake_dns, capsys):
    known = write_lines(tmp_path / "known.txt", ["api.example.com", "api.example.org", "not a domain", "corp.example.com"])
    Huginn.run(make_config(tmp_path, scope_exclude=["corp.example.com"]), known_path=known)
    assert "Skipped 3 known names outside the scope or not a valid domain name" in capsys.readouterr().err
    # nothing outside the scope was ever looked up (probes included)
    assert all(name == "example.com" or name.endswith(".example.com") for name in fake_dns.asked)
    assert not any(name.endswith("corp.example.com") for name in fake_dns.asked)


def test_nothing_skipped_means_no_skip_message(tmp_path, capsys):
    Huginn.run(make_config(tmp_path), candidates_path=write_lines(tmp_path / "c.txt", ["api.example.com"]))
    assert "Skipped" not in capsys.readouterr().err


def test_resolved_path_none_writes_no_json(tmp_path):
    Huginn.run(make_config(tmp_path, resolved_path=None), candidates_path=write_lines(tmp_path / "c.txt", ["api.example.com"]))
    assert not (tmp_path / "resolved.json").exists()


# --- main() ---

def stopped_result(reason):
    return ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[], complete=reason is None, stop_reason=reason)


def set_command_line(monkeypatch, tmp_path):
    names = write_lines(tmp_path / "c.txt", ["api.example.com"])
    monkeypatch.setattr(sys, "argv", ["huginn", "--candidates", str(names), "--scope", "example.com", "--resolved-path", str(tmp_path / "resolved.json")])


@pytest.mark.parametrize("reason, code", [(StopReason.STALLED, 1), (StopReason.INTERRUPTED, 130)])
def test_main_exit_code_after_a_stopped_run(tmp_path, monkeypatch, reason, code):
    set_command_line(monkeypatch, tmp_path)
    monkeypatch.setattr(Huginn, "run", lambda config, known_path, candidates_path: stopped_result(reason))
    with pytest.raises(SystemExit) as exit_info:
        Huginn.main()
    assert exit_info.value.code == code


def test_main_returns_normally_after_a_complete_run(tmp_path, monkeypatch):
    set_command_line(monkeypatch, tmp_path)
    monkeypatch.setattr(Huginn, "run", lambda config, known_path, candidates_path: stopped_result(None))
    Huginn.main()


def test_main_runs_the_whole_thing(tmp_path, monkeypatch, fake_dns):
    fake_dns.hits["api.example.com"] = "192.0.2.1"
    set_command_line(monkeypatch, tmp_path)
    Huginn.main()
    assert [d["name"] for d in read_resolved(tmp_path)["resolved"]] == ["api.example.com"]


# --- running Huginn as a command ---
# A separate process, like a terminal (`python -m Huginn`, which is what the `huginn` command runs too). No names are
# resolved here: the fake DNS doesn't exist in that process, so these only use --help and a missing-arguments error.

def run_command(tmp_path, *arguments):
    env = os.environ | {"PYTHONPATH": str(REPO_ROOT)}     # stands in for the editable install
    return subprocess.run([sys.executable, "-m", "Huginn", *arguments], cwd=tmp_path, capture_output=True, text=True, timeout=60, env=env)


def test_command_help(tmp_path):
    result = run_command(tmp_path, "--help")
    assert result.returncode == 0
    assert result.stdout.startswith("usage: huginn ")
    assert "--candidates" in result.stdout and "--resolver-rate" in result.stdout


def test_command_without_names_fails(tmp_path):
    result = run_command(tmp_path, "--scope", "example.com")
    assert result.returncode == 2
    assert "--known FILE, --candidates FILE, or both" in result.stderr
