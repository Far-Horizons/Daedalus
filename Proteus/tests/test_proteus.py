import asyncio
import json
import pathlib
import subprocess
import sys
from types import SimpleNamespace
import dns.rdatatype
import pytest
from Proteus import Proteus
from Proteus import ProteusConfig as config_module
from Proteus.ProteusConfig import ProteusConfig
from Huginn.HuginnResolver import HuginnResolver, LookupResult
from Huginn.HuginnResults import ResolverResult, DNSRecord, NameSource

# Importing Proteus above is a test of its own: if Proteus.py called main() at the bottom
# without the `if __name__ == "__main__":` guard, the import would already run the tool.

REPO_ROOT = pathlib.Path(Proteus.__file__).parent.parent     # the folder that holds Proteus/ and common/

# switches off every strategy except prepend, so a test can list its expected output in full
ONLY_PREPEND = {
    "enable_insert": False,
    "enable_hyphenate": False,
    "enable_concat": False,
    "enable_replace": False,
    "enable_add_numbers": False,
    "enable_replace_numbers": False,
}

# what prepend makes of known domain api.example.com and common word dev.
# The words are dev (common) plus api and example (harvested); the domains are
# api.example.com and its parent example.com. api.example.com itself is known, so it is left out.
API_EXAMPLE_PREPENDED = {
    "dev.example.com",
    "example.example.com",
    "dev.api.example.com",
    "api.api.example.com",
    "example.api.example.com",
}


@pytest.fixture(autouse=True)
def no_default_json(tmp_path, monkeypatch):
    # runs before every test in this file: the real proteus_config.json must never affect a test here
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", tmp_path / "no_default_config.json")


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    # runs before every test in this file: run() resolves by default (through Huginn), so HuginnResolver._lookup
    # (the only place that asks dnspython) is replaced. Every name is NXDOMAIN unless a test adds it:
    #   fake_dns.hits[name] = ip          the name has an A record with that IP
    #   fake_dns.wildcards[parent] = ip   *.parent answers with that IP for names that are not in hits
    # fake_dns.asked records every (name, record types) that was looked up, wildcard probes included.
    fake = SimpleNamespace(hits={}, wildcards={}, asked=[])

    async def fake_lookup(self, name, rtypes, pacer=None, attempt=0, trusted=False, again=False, unreachable=False):
        fake.asked.append((name, [dns.rdatatype.to_text(rtype) for rtype in rtypes]))
        ip = fake.hits.get(name)
        if ip is None:
            ip = fake.wildcards.get(name.partition(".")[2])
        if ip is None:
            return LookupResult(nxdomain=True, records=[], answered_types=[], failed_types=[])
        record = DNSRecord(owner=name, rtype=dns.rdatatype.RdataType.A, value=ip)
        return LookupResult(nxdomain=False, records=[record], answered_types=list(rtypes), failed_types=[])

    monkeypatch.setattr(HuginnResolver, "_lookup", fake_lookup)
    return fake


def write_lines(path, lines):
    path.write_text("".join(line + "\n" for line in lines))
    return path


def make_config(tmp_path, known_lines, common_lines=(), **settings):
    # every path is inside tmp_path, so a test can never write into the real Proteus/outputs folder
    settings.setdefault("gen_domains_path", tmp_path / "out.txt")
    settings.setdefault("resolved_path", tmp_path / "resolved.json")
    # resolving needs a scope; every known domain in these tests is under example.com
    settings.setdefault("scope", ["example.com"])
    # the fake DNS answers instantly, so pacing would only slow the tests down
    settings.setdefault("resolver_rate", 1_000_000)
    settings.setdefault("resolver_workers", 20)      # a fixed number, not worked out from that rate (rate x timeout)
    # build() takes the settings as one flat list, like the JSON file: resolver_rate and friends go to Huginn
    return ProteusConfig.build(
        known_path=write_lines(tmp_path / "known.txt", known_lines),
        common_path=write_lines(tmp_path / "common.txt", common_lines),
        **settings,
    )


def read_output(path):
    return path.read_text().splitlines()


# --- run: the whole pipeline ---

def test_run_writes_the_generated_domains(tmp_path):
    config = make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    assert set(read_output(tmp_path / "out.txt")) == API_EXAMPLE_PREPENDED


def test_run_writes_every_domain_only_once(tmp_path):
    # default settings: all strategies on, and several of them can arrive at the same domain
    config = make_config(tmp_path, ["api1.main.example.com", "dev-api.example.com"], ["dev", "api"])
    Proteus.run(config)
    lines = read_output(tmp_path / "out.txt")
    assert len(lines) == len(set(lines))
    assert len(lines) > 0


def test_run_does_not_write_known_domains(tmp_path):
    known = ["api.example.com", "dev.example.com", "dev.api.example.com"]
    config = make_config(tmp_path, known, ["dev", "api"])
    Proteus.run(config)
    output = set(read_output(tmp_path / "out.txt"))
    assert output.isdisjoint(known)
    # the parent domain was never in the file, but the harvester knows it, so it is not a new find either
    assert "example.com" not in output


def test_run_uses_the_common_words(tmp_path):
    config = make_config(tmp_path, ["api.example.com"], ["staging"], **ONLY_PREPEND)
    Proteus.run(config)
    assert "staging.example.com" in read_output(tmp_path / "out.txt")


def test_run_uses_the_harvested_words(tmp_path):
    # no common words at all, so every word has to come from the known domains
    config = make_config(tmp_path, ["api.example.com", "mail.example.com"], [], **ONLY_PREPEND)
    Proteus.run(config)
    output = read_output(tmp_path / "out.txt")
    assert "api.mail.example.com" in output
    assert "mail.api.example.com" in output


def test_run_uses_the_parent_domains_from_the_harvester(tmp_path):
    # main.example.com is not in the known file, only its child is
    config = make_config(tmp_path, ["api.main.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    assert "dev.main.example.com" in read_output(tmp_path / "out.txt")


def test_run_cleans_up_messy_input(tmp_path):
    # capitals, spaces, a trailing dot, a blank line, a repeated line and a line that is not a domain
    messy = ["  API.Example.com.  ", "", "api.example.com", "not a domain"]
    config = make_config(tmp_path, messy, ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    assert set(read_output(tmp_path / "out.txt")) == API_EXAMPLE_PREPENDED


def test_run_with_no_known_domains_writes_an_empty_file(tmp_path):
    config = make_config(tmp_path, [], ["dev"])
    Proteus.run(config)
    assert (tmp_path / "out.txt").read_text() == ""


def test_run_replaces_the_output_of_an_earlier_run(tmp_path):
    out = tmp_path / "out.txt"
    out.write_text("left.over.example.com\n")
    config = make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    assert set(read_output(out)) == API_EXAMPLE_PREPENDED


def test_run_creates_the_output_folder(tmp_path):
    out = tmp_path / "outputs" / "example" / "out.txt"
    config = make_config(tmp_path, ["api.example.com"], ["dev"], gen_domains_path=out, **ONLY_PREPEND)
    Proteus.run(config)
    assert set(read_output(out)) == API_EXAMPLE_PREPENDED


def test_run_without_output_paths_writes_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = make_config(tmp_path, ["api.example.com"], ["dev"], gen_domains_path=None, resolved_path=None)
    Proteus.run(config)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["common.txt", "known.txt"]


def test_run_with_missing_known_file_raises_and_writes_nothing(tmp_path):
    config = make_config(tmp_path, ["api.example.com"], ["dev"])
    (tmp_path / "known.txt").unlink()
    with pytest.raises(FileNotFoundError):
        Proteus.run(config)
    assert not (tmp_path / "out.txt").exists()


def test_run_with_missing_common_file_raises(tmp_path):
    config = make_config(tmp_path, ["api.example.com"], ["dev"])
    (tmp_path / "common.txt").unlink()
    with pytest.raises(FileNotFoundError):
        Proteus.run(config)


# --- run: each setting reaches the stage it belongs to ---

def test_run_passes_the_common_word_limit_to_the_loader(tmp_path):
    config = make_config(tmp_path, ["api.example.com"], ["dev", "staging"], max_common_words=1, **ONLY_PREPEND)
    Proteus.run(config)
    output = read_output(tmp_path / "out.txt")
    assert "dev.example.com" in output
    assert "staging.example.com" not in output


@pytest.mark.parametrize("split, expected", [(True, True), (False, False)])
def test_run_passes_the_hyphen_setting_to_the_harvester(tmp_path, split, expected):
    # "dev" only exists as a part of dev-api, so it is only a word when the harvester splits on hyphens
    config = make_config(tmp_path, ["dev-api.example.com"], [], harvest_split_hyphens=split, **ONLY_PREPEND)
    Proteus.run(config)
    assert ("dev.example.com" in read_output(tmp_path / "out.txt")) is expected


def test_run_passes_the_strategy_toggles_to_the_permutator(tmp_path):
    every_strategy_off = dict(ONLY_PREPEND, enable_prepend=False)
    config = make_config(tmp_path, ["api1.main.example.com"], ["dev"], **every_strategy_off)
    Proteus.run(config)
    assert (tmp_path / "out.txt").read_text() == ""


def test_run_passes_the_word_limit_to_the_permutator(tmp_path):
    # room for one word, and common words go first, so the harvested words api and example are left out
    config = make_config(tmp_path, ["api.example.com"], ["dev"], max_permutation_words=1, **ONLY_PREPEND)
    Proteus.run(config)
    assert set(read_output(tmp_path / "out.txt")) == {"dev.example.com", "dev.api.example.com"}


# --- run: resolving ---

def read_resolved(tmp_path):
    return json.loads((tmp_path / "resolved.json").read_text())


def resolved_names(data):
    return {d["name"]: d["source"] for d in data["resolved"]}


def test_run_with_resolve_off_returns_none_and_sends_nothing(tmp_path, fake_dns):
    config = make_config(tmp_path, ["api.example.com"], ["dev"], resolve=False, **ONLY_PREPEND)
    assert Proteus.run(config) is None
    assert fake_dns.asked == []
    assert not (tmp_path / "resolved.json").exists()
    # generating is not affected
    assert set(read_output(tmp_path / "out.txt")) == API_EXAMPLE_PREPENDED


def test_run_with_resolve_on_returns_the_result_and_writes_it(tmp_path, fake_dns):
    fake_dns.hits["dev.api.example.com"] = "192.0.2.7"
    config = make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND)
    result = Proteus.run(config)
    assert isinstance(result, ResolverResult)
    assert [d.name for d in result.resolved] == ["dev.api.example.com"]
    data = read_resolved(tmp_path)
    assert resolved_names(data) == {"dev.api.example.com": "generated"}
    assert data["resolved"][0]["records"] == [{"owner": "dev.api.example.com", "rtype": "A", "value": "192.0.2.7"}]


def test_run_resolves_generated_input_and_inferred_names_with_their_source(tmp_path, fake_dns):
    # api.main.example.com is in the file; main.example.com and example.com are parents the harvester adds
    for name in ["api.main.example.com", "main.example.com", "example.com", "dev.main.example.com"]:
        fake_dns.hits[name] = "192.0.2.1"
    config = make_config(tmp_path, ["api.main.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    assert resolved_names(read_resolved(tmp_path)) == {
        "api.main.example.com": "input",
        "main.example.com": "inferred",
        "example.com": "inferred",
        "dev.main.example.com": "generated",
    }


def test_run_looks_up_every_generated_and_harvested_name(tmp_path, fake_dns):
    config = make_config(tmp_path, ["api.example.com"], ["dev"], wildcard_detection=False, **ONLY_PREPEND)
    Proteus.run(config)
    asked = {name for name, _ in fake_dns.asked}
    assert asked == API_EXAMPLE_PREPENDED | {"api.example.com", "example.com"}


def test_run_never_resolves_input_lines_the_harvester_skipped(tmp_path, fake_dns):
    # co.uk passes the domain pattern, but has no registrable domain: it ends up in seen_domains only
    config = make_config(tmp_path, ["co.uk", "api.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    assert not any(name == "co.uk" or name.endswith(".co.uk") for name, _ in fake_dns.asked)


def test_run_keeps_a_known_name_with_the_wildcard_ip_and_rejects_a_generated_one(tmp_path, fake_dns):
    # *.example.com answers 192.0.2.1; api.example.com really has that IP too
    fake_dns.wildcards["example.com"] = "192.0.2.1"
    fake_dns.hits["api.example.com"] = "192.0.2.1"
    config = make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    data = read_resolved(tmp_path)
    assert resolved_names(data) == {"api.example.com": "input"}
    # dev.example.com and example.example.com are generated and only got the wildcard's answer
    assert data["wildcards"] == [{"name": "example.com", "ips": ["192.0.2.1"], "dangling_targets": [], "rejected": 2}]
    # every probe got an answer, so the probe-failure lists are written, and empty
    assert (data["unknown_parents"], data["unverified"]) == ([], [])


def test_run_writes_the_generated_domains_before_resolving(tmp_path, fake_dns, monkeypatch):
    out = tmp_path / "out.txt"
    file_there = []

    async def checking_lookup(self, name, rtypes, pacer=None, attempt=0, trusted=False, again=False, unreachable=False):
        file_there.append(out.exists() and set(read_output(out)) == API_EXAMPLE_PREPENDED)
        return LookupResult(nxdomain=True, records=[], answered_types=[], failed_types=[])

    monkeypatch.setattr(HuginnResolver, "_lookup", checking_lookup)
    Proteus.run(make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND))
    assert file_there and all(file_there)


def test_run_with_resolved_path_none_resolves_but_writes_no_json(tmp_path, fake_dns):
    fake_dns.hits["dev.example.com"] = "192.0.2.1"
    config = make_config(tmp_path, ["api.example.com"], ["dev"], resolved_path=None, **ONLY_PREPEND)
    result = Proteus.run(config)
    assert [d.name for d in result.resolved] == ["dev.example.com"]
    assert not list(tmp_path.glob("*.json"))


def test_run_passes_the_resolver_settings_to_the_resolver(tmp_path, fake_dns):
    config = make_config(tmp_path, ["api.example.com"], ["dev"], resolver_rtypes=["AAAA"], wildcard_detection=False, **ONLY_PREPEND)
    Proteus.run(config)
    assert fake_dns.asked
    assert all(rtypes == ["AAAA"] for _, rtypes in fake_dns.asked)


def test_run_probes_parents_when_wildcard_detection_is_on(tmp_path, fake_dns):
    config = make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND)
    Proteus.run(config)
    names = API_EXAMPLE_PREPENDED | {"api.example.com", "example.com"}
    probes = [name for name, _ in fake_dns.asked if name not in names]
    assert probes
    assert {probe.partition(".")[2] for probe in probes} == {"example.com", "api.example.com"}


# --- run: scope ---

# an offline copy of my messwithdns test zone, the input that showed the scope problem
MESSWITHDNS_KNOWN = ["alias.teapot491.messwithdns.com", "real.wild.teapot491.messwithdns.com",
                     "sub1.teapot491.messwithdns.com", "sub2.teapot491.messwithdns.com"]
TEAPOT = "teapot491.messwithdns.com"


def test_run_with_a_subdomain_scope_generates_nothing_outside_it(tmp_path, fake_dns):
    # default strategies (replace and insert included), the settings that leaked into other zones
    config = make_config(tmp_path, MESSWITHDNS_KNOWN, ["dev", "sandbox", "api"], scope=[TEAPOT])
    Proteus.run(config)
    generated = read_output(tmp_path / "out.txt")
    assert generated
    assert all(name.endswith("." + TEAPOT) for name in generated)


def test_run_with_a_subdomain_scope_asks_nothing_outside_it(tmp_path, fake_dns):
    config = make_config(tmp_path, MESSWITHDNS_KNOWN, ["dev", "sandbox", "api"], scope=[TEAPOT])
    Proteus.run(config)
    assert fake_dns.asked
    # probes included: nothing above the scope entry, so never messwithdns.com or another user's zone
    assert all(name == TEAPOT or name.endswith("." + TEAPOT) for name, _ in fake_dns.asked)


def test_run_with_a_subdomain_scope_resolves_the_scope_entry_as_inferred(tmp_path, fake_dns):
    fake_dns.hits[TEAPOT] = "192.0.2.1"
    fake_dns.hits["sub1." + TEAPOT] = "192.0.2.2"
    config = make_config(tmp_path, MESSWITHDNS_KNOWN, [], scope=[TEAPOT], **ONLY_PREPEND)
    Proteus.run(config)
    assert resolved_names(read_resolved(tmp_path)) == {TEAPOT: "inferred", "sub1." + TEAPOT: "input"}


def test_run_skips_and_reports_known_domains_outside_the_scope(tmp_path, fake_dns, capsys):
    known = MESSWITHDNS_KNOWN + ["sub1.sandbox.messwithdns.com", "messwithdns.com", "co.uk"]
    config = make_config(tmp_path, known, ["dev"], scope=[TEAPOT], **ONLY_PREPEND)
    Proteus.run(config)
    asked = {name for name, _ in fake_dns.asked}
    assert not asked & {"sub1.sandbox.messwithdns.com", "messwithdns.com", "co.uk"}
    assert "Skipped 3 known domains" in capsys.readouterr().err


def test_run_reports_nothing_when_every_known_domain_is_in_scope(tmp_path, fake_dns, capsys):
    config = make_config(tmp_path, MESSWITHDNS_KNOWN, ["dev"], scope=[TEAPOT], **ONLY_PREPEND)
    Proteus.run(config)
    assert "Skipped" not in capsys.readouterr().err


def test_run_respects_exclusions_everywhere(tmp_path, fake_dns, capsys):
    # corp.example.com is known, would be inferred from vpn.corp.example.com, and insert/prepend would generate under it
    known = ["api.example.com", "corp.example.com", "vpn.corp.example.com"]
    config = make_config(tmp_path, known, ["corp", "dev"], scope=["example.com"], scope_exclude=["corp.example.com"])
    Proteus.run(config)
    excluded = [name for name in read_output(tmp_path / "out.txt") if name == "corp.example.com" or name.endswith(".corp.example.com")]
    assert excluded == []
    assert not any(name == "corp.example.com" or name.endswith(".corp.example.com") for name, _ in fake_dns.asked)
    assert "Skipped 2 known domains" in capsys.readouterr().err


def test_run_without_resolving_works_without_a_scope(tmp_path, fake_dns):
    config = make_config(tmp_path, ["api.example.com"], ["dev"], resolve=False, scope=None, **ONLY_PREPEND)
    Proteus.run(config)
    assert set(read_output(tmp_path / "out.txt")) == API_EXAMPLE_PREPENDED


def test_main_without_scope_stops_before_anything_is_written_or_sent(tmp_path, monkeypatch, fake_dns):
    known = write_lines(tmp_path / "known.txt", ["api.example.com"])
    monkeypatch.setattr(sys, "argv", ["Proteus.py", str(known), "--gen-domains-path", str(tmp_path / "out.txt"),
                                      "--resolved-path", str(tmp_path / "resolved.json")])
    with pytest.raises(ValueError, match="scope is required"):
        Proteus.main()
    assert fake_dns.asked == []
    assert not (tmp_path / "out.txt").exists()


# --- main: from command line arguments to an output file ---

def write_config_json(tmp_path, data):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data))
    return path


def set_command_line(monkeypatch, tmp_path, *extra):
    # sys.argv is what parse_args reads when main() calls it without arguments.
    # The first item is the script name, which argparse skips.
    known = write_lines(tmp_path / "known.txt", ["api.example.com"])
    common = write_lines(tmp_path / "common.txt", ["dev"])
    argv = ["Proteus.py", str(known), "--common-path", str(common), "--gen-domains-path", str(tmp_path / "out.txt"),
            "--resolved-path", str(tmp_path / "resolved.json"), "--scope", "example.com", "--resolver-rate", "1000000", "--resolver-workers", "20"]
    monkeypatch.setattr(sys, "argv", argv + [str(item) for item in extra])


def test_main_runs_the_pipeline(tmp_path, monkeypatch):
    config_json = write_config_json(tmp_path, ONLY_PREPEND)
    set_command_line(monkeypatch, tmp_path, "--config", config_json)
    Proteus.main()
    assert set(read_output(tmp_path / "out.txt")) == API_EXAMPLE_PREPENDED


def test_main_lets_a_flag_override_the_json(tmp_path, monkeypatch):
    # the JSON switches every strategy off, the flag switches prepend back on
    config_json = write_config_json(tmp_path, dict(ONLY_PREPEND, enable_prepend=False))
    set_command_line(monkeypatch, tmp_path, "--config", config_json, "--enable-prepend")
    Proteus.main()
    assert set(read_output(tmp_path / "out.txt")) == API_EXAMPLE_PREPENDED


def test_main_without_config_flag_uses_the_defaults(tmp_path, monkeypatch):
    # no --config, and the default JSON is pointed at a missing file by the fixture at the top
    set_command_line(monkeypatch, tmp_path)
    Proteus.main()
    output = read_output(tmp_path / "out.txt")
    # with every strategy on by default, there is far more than the five prepend results
    assert API_EXAMPLE_PREPENDED < set(output)
    assert "api1.example.com" in output


def test_main_resolves_and_writes_the_json(tmp_path, monkeypatch, fake_dns):
    fake_dns.hits["dev.example.com"] = "192.0.2.1"
    config_json = write_config_json(tmp_path, ONLY_PREPEND)
    set_command_line(monkeypatch, tmp_path, "--config", config_json)
    Proteus.main()
    assert resolved_names(read_resolved(tmp_path)) == {"dev.example.com": "generated"}


def test_main_no_resolve_flag_skips_resolving(tmp_path, monkeypatch, fake_dns):
    set_command_line(monkeypatch, tmp_path, "--no-resolve")
    Proteus.main()
    assert fake_dns.asked == []
    assert not (tmp_path / "resolved.json").exists()


def test_main_without_arguments_exits_with_a_usage_error(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["Proteus.py"])
    with pytest.raises(SystemExit) as exit_info:
        Proteus.main()
    assert exit_info.value.code == 2


# --- running Proteus as a command ---
# These start a separate Python process, the same way a terminal does (`python -m Proteus`, which is what the
# `proteus` command runs too). They are the only tests that notice a missing or broken Proteus/__main__.py.

def run_script(tmp_path, *arguments):
    # run from tmp_path on purpose: it has to work from any folder. PYTHONPATH stands in for the editable install,
    # so these tests pass on a machine where `pip install -e .` hasn't been run
    command = [sys.executable, "-m", "Proteus"] + [str(argument) for argument in arguments]
    env = os.environ | {"PYTHONPATH": str(REPO_ROOT)}
    return subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=60, env=env)


def test_script_runs_the_pipeline(tmp_path):
    known = write_lines(tmp_path / "known.txt", ["api.example.com"])
    common = write_lines(tmp_path / "common.txt", ["dev"])
    # an explicit --config, because the fixture above can't reach into a separate process.
    # --no-resolve for the same reason: the fake DNS doesn't exist in that process, so resolving would send real queries
    config_json = write_config_json(tmp_path, ONLY_PREPEND)
    out = tmp_path / "out.txt"
    result = run_script(tmp_path, known, "--config", config_json, "--common-path", common, "--gen-domains-path", out, "--no-resolve")
    assert result.returncode == 0, result.stderr
    assert set(read_output(out)) == API_EXAMPLE_PREPENDED
    assert not (tmp_path / "resolved.json").exists()


def test_script_without_arguments_prints_usage_and_fails(tmp_path):
    result = run_script(tmp_path)
    assert result.returncode == 2
    assert "known_path" in result.stderr


def test_script_help_explains_the_arguments(tmp_path):
    result = run_script(tmp_path, "--help")
    assert result.returncode == 0
    assert "known_path" in result.stdout
    assert "--config" in result.stdout
    assert result.stdout.startswith("usage: proteus ")


# --- output: summary and silent ---

def test_run_prints_progress_and_a_summary_on_stderr(tmp_path, fake_dns, capsys):
    fake_dns.hits["dev.example.com"] = "192.0.2.1"
    Proteus.run(make_config(tmp_path, ["api.example.com"], ["dev"], **ONLY_PREPEND))
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "resolving names: 7/7 (100%)" in captured.err
    assert "1 of 7 names resolved" in captured.err


def test_run_silent_prints_nothing(tmp_path, fake_dns, capsys):
    known = ["api.example.com", "co.uk"]     # co.uk would normally give the "Skipped" message
    Proteus.run(make_config(tmp_path, known, ["dev"], silent=True, **ONLY_PREPEND))
    assert capsys.readouterr().err == ""


def test_main_short_silent_flag(tmp_path, monkeypatch, fake_dns, capsys):
    set_command_line(monkeypatch, tmp_path, "-s")
    Proteus.main()
    assert capsys.readouterr().err == ""
    assert (tmp_path / "resolved.json").exists()


# --- stopping: exit codes and a kill mid-run ---

import os
import signal
from Huginn.HuginnResults import StopReason


def stopped_result(reason):
    return ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[], complete=reason is None, stop_reason=reason)


@pytest.mark.parametrize("reason, code", [(StopReason.STALLED, 1), (StopReason.INTERRUPTED, 130)])
def test_main_exit_code_after_a_stopped_run(tmp_path, monkeypatch, reason, code):
    set_command_line(monkeypatch, tmp_path)
    monkeypatch.setattr(Proteus, "run", lambda config: stopped_result(reason))
    with pytest.raises(SystemExit) as exit_info:
        Proteus.main()
    assert exit_info.value.code == code


@pytest.mark.parametrize("returned", [stopped_result(None), None])
def test_main_returns_normally_after_a_complete_run_or_without_resolving(tmp_path, monkeypatch, returned):
    set_command_line(monkeypatch, tmp_path)
    monkeypatch.setattr(Proteus, "run", lambda config: returned)
    Proteus.main()      # no SystemExit: exit code 0


class SafetyNet(Exception):
    pass


@pytest.fixture
def signal_safety_net():
    # if Proteus (Huginn, really) failed to catch the signal, this turns it into a test failure instead of killing pytest
    def catch(signum, frame):
        raise SafetyNet(f"signal {signum} was not caught")
    previous = signal.signal(signal.SIGTERM, catch)
    yield
    signal.signal(signal.SIGTERM, previous)


def test_main_killed_mid_run_writes_what_it_found_and_exits_130(tmp_path, monkeypatch, fake_dns, signal_safety_net, capsys):
    fake_dns.hits["dev.example.com"] = "192.0.2.1"
    calls = []

    async def lookup_then_kill(self, name, rtypes, pacer=None, attempt=0, trusted=False, again=False, unreachable=False):
        calls.append(name)
        if len(calls) == 3:
            os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.sleep(0)      # like real network I/O, give the event loop a turn
        return LookupResult(nxdomain=name != "dev.example.com",
                            records=[DNSRecord(owner=name, rtype=dns.rdatatype.RdataType.A, value="192.0.2.1")] if name == "dev.example.com" else [],
                            answered_types=list(rtypes), failed_types=[])

    monkeypatch.setattr(HuginnResolver, "_lookup", lookup_then_kill)
    # lots of names, so the run is still busy when the kill arrives
    set_command_line(monkeypatch, tmp_path, "--resolver-workers", "1")
    with pytest.raises(SystemExit) as exit_info:
        Proteus.main()
    assert exit_info.value.code == 130
    data = json.loads((tmp_path / "resolved.json").read_text())
    assert (data["complete"], data["stop_reason"]) == (False, "interrupted")
    assert data["unchecked"] > 0
    assert (tmp_path / "out.txt").read_text()       # the generated names were written before resolving
    assert "interrupted: stopping and saving what was found so far" in capsys.readouterr().err
