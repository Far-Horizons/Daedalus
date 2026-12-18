import dataclasses
import json
import pytest
from Charon import CharonConfig as config_module
from Charon.CharonCLI import NOT_SETTINGS, build_config, parse_args
from Charon.CharonConfig import CharonConfig


@pytest.fixture(autouse=True)
def no_default_json(tmp_path, monkeypatch):
    # the real charon_config.json can never change the outcome of a test here
    monkeypatch.setattr(config_module, "CHARON_CONFIG", tmp_path / "no_default_config.json")


def config_from(argv):
    # the same two steps main() does
    return build_config(parse_args(["resolved.json"] + argv + ["--scope", "example.com"]))


def test_the_input_file_is_read():
    assert parse_args(["resolved.json", "--scope", "example.com"]).input_path == "resolved.json"


def test_no_input_file_exits(capsys):
    with pytest.raises(SystemExit) as exit_info:
        parse_args(["--scope", "example.com"])
    assert exit_info.value.code == 2
    assert "RESOLVED_JSON" in capsys.readouterr().err


def test_usage_line_says_charon(capsys):
    with pytest.raises(SystemExit):
        parse_args(["--help"])
    assert capsys.readouterr().out.startswith("usage: charon ")


def test_every_config_setting_has_an_argument():
    # fails when a setting is added to CharonConfig but not to the CLI, or the other way round
    config_settings = {field.name for field in dataclasses.fields(CharonConfig)}
    cli_arguments = set(vars(parse_args(["resolved.json"])))
    assert cli_arguments - set(NOT_SETTINGS) == config_settings


def test_every_setting_is_none_when_not_given():
    # None is the "not given" marker build_config relies on; a real default here would overwrite the JSON
    args = vars(parse_args(["resolved.json"]))
    assert all(value is None for name, value in args.items() if name not in NOT_SETTINGS)


def test_flags_end_up_in_the_config(tmp_path):
    config = config_from(["--output-path", str(tmp_path / "out.json"), "--output", "plain", "-vv", "-s",
                          "--scope-exclude", "corp.example.com"])
    assert (config.output_path, config.output, config.verbose, config.silent) == (str(tmp_path / "out.json"), "plain", 2, True)
    assert config.scope_exclude == ["corp.example.com"]


def test_the_input_and_config_path_are_not_passed_on_as_settings(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"output": "plain"}))
    config = build_config(parse_args(["resolved.json", "-c", str(path), "--scope", "example.com"]))
    assert config.output == "plain"


def test_a_bad_flag_value_is_refused():
    with pytest.raises(SystemExit):
        parse_args(["resolved.json", "--output", "fancy"])


def test_provider_list_flags_end_up_in_the_config(tmp_path):
    curated = tmp_path / "mine.json"
    curated.write_text("{}")
    config = config_from(["--curated-path", str(curated), "--fingerprint-sources", "curated"])
    assert (config.curated_path, config.fingerprint_sources) == (str(curated), "curated")


def test_an_unknown_fingerprint_source_flag_is_refused():
    with pytest.raises(SystemExit):
        parse_args(["resolved.json", "--fingerprint-sources", "ours"])


def test_dns_flags_end_up_in_the_config():
    config = config_from(["--dns-timeout", "1.5", "--dns-concurrency", "3", "--resolvers", "192.0.2.1", "192.0.2.2"])
    assert (config.dns_timeout, config.dns_concurrency, config.resolvers) == (1.5, 3, ["192.0.2.1", "192.0.2.2"])


def test_http_flags_end_up_in_the_config():
    config = config_from(["--http-timeout", "3", "--http-concurrency", "2", "--header", "X-A: 1", "--header", "X-B: 2"])
    assert (config.http_timeout, config.http_concurrency, config.headers) == (3.0, 2, ["X-A: 1", "X-B: 2"])
