import dataclasses
import json
import pytest
from Huginn import HuginnConfig as config_module
from Huginn.HuginnConfig import HuginnConfig, RESOLVER_SETTINGS
from Huginn.HuginnCLI import parse_args, build_config
from Proteus.ProteusCLI import parse_args as proteus_parse_args

NOT_SETTINGS = {"known_path", "candidates_path", "cfg_path"}


@pytest.fixture(autouse=True)
def no_default_json(tmp_path, monkeypatch):
    # the real huginn_config.json can never change the outcome of a test here
    monkeypatch.setattr(config_module, "HUGINN_CONFIG", tmp_path / "no_default_config.json")


def config_from(argv):
    # the same two steps main() does; --scope comes last, so it also ends a list flag like --resolver-rtypes before it
    return build_config(parse_args(["--known", "known.txt"] + argv + ["--scope", "example.com"]))


# --- the names to resolve ---

def test_known_and_candidates_are_read():
    args = parse_args(["--known", "k.txt", "--candidates", "c.txt", "--scope", "example.com"])
    assert (args.known_path, args.candidates_path) == ("k.txt", "c.txt")


@pytest.mark.parametrize("argv", [["--known", "k.txt"], ["--candidates", "c.txt"]])
def test_one_of_the_two_is_enough(argv):
    parse_args(argv + ["--scope", "example.com"])


def test_neither_known_nor_candidates_exits_and_says_why(capsys):
    with pytest.raises(SystemExit) as exit_info:
        parse_args(["--scope", "example.com"])
    assert exit_info.value.code == 2
    assert "--known FILE, --candidates FILE, or both" in capsys.readouterr().err


def test_usage_line_says_huginn(capsys):
    with pytest.raises(SystemExit):
        parse_args(["--help"])
    assert capsys.readouterr().out.startswith("usage: huginn ")


# --- the settings ---

def test_every_config_setting_has_an_argument():
    # fails when a setting is added to HuginnConfig but not to the CLI, or the other way round
    config_settings = {field.name for field in dataclasses.fields(HuginnConfig)}
    cli_arguments = set(vars(parse_args(["--known", "k.txt"])))
    assert cli_arguments - NOT_SETTINGS == config_settings


def test_every_setting_is_none_when_not_given():
    # None is the "not given" marker build_config relies on; a real default here would overwrite the JSON
    args = vars(parse_args(["--known", "k.txt"]))
    assert all(value is None for name, value in args.items() if name not in NOT_SETTINGS)


def test_proteus_takes_exactly_the_same_resolver_flags():
    # both CLIs get them from add_resolver_arguments, so a new resolver flag shows up in both
    proteus_arguments = set(vars(proteus_parse_args(["known.txt"])))
    assert RESOLVER_SETTINGS <= proteus_arguments


def test_names_and_config_path_are_not_passed_on_as_settings(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"resolver_rate": 10}))
    config = build_config(parse_args(["--known", "k.txt", "--candidates", "c.txt", "-c", str(path), "--scope", "example.com"]))
    assert config.resolver_rate == 10


def test_flags_end_up_in_the_config():
    config = config_from(["--resolver-rate", "20", "--no-wildcard-detection", "--resolver-rtypes", "AAAA", "A", "-s"])
    assert (config.resolver_rate, config.wildcard_detection, config.resolver_rtypes, config.silent) == (20, False, ["AAAA", "A"], True)


def test_flag_beats_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"resolver_rate": 10, "wildcard_probes": 5}))
    config = config_from(["-c", str(path), "--resolver-rate", "20"])
    assert (config.resolver_rate, config.wildcard_probes) == (20, 5)


def test_scope_flags_end_up_cleaned():
    config = build_config(parse_args(["--known", "k.txt", "--scope", "*.Example.com", "--scope-exclude", "corp.example.com"]))
    assert (config.scope, config.scope_exclude) == (["example.com"], ["corp.example.com"])


def test_no_scope_raises():
    with pytest.raises(ValueError, match="scope is required"):
        build_config(parse_args(["--known", "k.txt"]))


def test_resolved_path_flag(tmp_path):
    path = str(tmp_path / "out.json")
    assert config_from(["--resolved-path", path]).resolved_path == path


def test_bad_flag_value_is_rejected_by_the_config():
    with pytest.raises(ValueError, match="resolver_min_rate"):
        config_from(["--resolver-rate", "3", "--resolver-min-rate", "5"])


def test_there_is_no_lifetime_flag_anymore():
    with pytest.raises(SystemExit):
        parse_args(["--known", "k.txt", "--resolver-lifetime", "5"])



def test_the_tuning_flags_have_their_own_section_in_the_help(capsys):
    with pytest.raises(SystemExit):
        parse_args(["--help"])
    help_text = capsys.readouterr().out
    section = help_text[help_text.index("Advanced tuning (Huginn)"):]
    for flag in ("--pacer-window", "--pacer-stall-share", "--retry-cooldown", "--canary-in-flight", "--pool-timeouts-in-a-row",
                 "--pool-low-share", "--trusted-min-rate", "--resolver-list-stale-days", "--progress-interval"):
        assert flag in section
    assert "--resolver-rate" not in section


def test_tuning_flags_end_up_in_the_config():
    config = config_from(["--pacer-window", "50", "--retry-cooldown", "0.5", "--canary-in-flight", "20", "--pool-low-share", "0.3"])
    assert (config.pacer_window, config.retry_cooldown, config.canary_in_flight, config.pool_low_share) == (50, 0.5, 20, 0.3)



# --- output and verbose (checkpoint J) ---

@pytest.mark.parametrize("argv, output, verbose", [
    ([], None, None), (["--output", "plain"], "plain", None), (["--output", "rich", "-v"], "rich", 1), (["-vv"], None, 2),
    (["-v", "--verbose"], None, 2),
])
def test_output_and_verbose_flags(argv, output, verbose):
    args = parse_args(["--known", "k.txt"] + argv)
    assert (args.output, args.verbose) == (output, verbose)


def test_an_unknown_output_style_exits():
    with pytest.raises(SystemExit):
        parse_args(["--known", "k.txt"] + ["--output", "fancy"])
