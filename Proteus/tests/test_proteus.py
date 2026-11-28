import json
import pathlib
import subprocess
import sys
import pytest
import Proteus
import ProteusConfig as config_module
from ProteusConfig import ProteusConfig

# Importing Proteus above is a test of its own: if Proteus.py called main() at the bottom
# without the `if __name__ == "__main__":` guard, the import would already run the tool.

PROTEUS_SCRIPT = pathlib.Path(Proteus.__file__)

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


def write_lines(path, lines):
    path.write_text("".join(line + "\n" for line in lines))
    return path


def make_config(tmp_path, known_lines, common_lines=(), **settings):
    # every path is inside tmp_path, so a test can never write into the real Proteus/outputs folder
    settings.setdefault("gen_domains_path", tmp_path / "out.txt")
    return ProteusConfig(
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


def test_run_without_output_path_writes_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = make_config(tmp_path, ["api.example.com"], ["dev"], gen_domains_path=None)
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
    argv = ["Proteus.py", str(known), "--common-path", str(common), "--gen-domains-path", str(tmp_path / "out.txt")]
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


def test_main_without_arguments_exits_with_a_usage_error(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["Proteus.py"])
    with pytest.raises(SystemExit) as exit_info:
        Proteus.main()
    assert exit_info.value.code == 2


# --- running Proteus.py as a script ---
# These start a separate Python process, the same way a terminal does. They are the only tests that
# notice a missing `if __name__ == "__main__": main()` at the bottom of Proteus.py.

def run_script(tmp_path, *arguments):
    # run from tmp_path on purpose: the script has to work from any folder, not only from Proteus/
    command = [sys.executable, str(PROTEUS_SCRIPT)] + [str(argument) for argument in arguments]
    return subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=60)


def test_script_runs_the_pipeline(tmp_path):
    known = write_lines(tmp_path / "known.txt", ["api.example.com"])
    common = write_lines(tmp_path / "common.txt", ["dev"])
    # an explicit --config, because the fixture above can't reach into a separate process
    config_json = write_config_json(tmp_path, ONLY_PREPEND)
    out = tmp_path / "out.txt"
    result = run_script(tmp_path, known, "--config", config_json, "--common-path", common, "--gen-domains-path", out)
    assert result.returncode == 0, result.stderr
    assert set(read_output(out)) == API_EXAMPLE_PREPENDED


def test_script_without_arguments_prints_usage_and_fails(tmp_path):
    result = run_script(tmp_path)
    assert result.returncode == 2
    assert "known_path" in result.stderr


def test_script_help_explains_the_arguments(tmp_path):
    result = run_script(tmp_path, "--help")
    assert result.returncode == 0
    assert "known_path" in result.stdout
    assert "--config" in result.stdout
