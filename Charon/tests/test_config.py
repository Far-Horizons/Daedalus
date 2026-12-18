import dataclasses
import json
import pathlib
import pytest
from Charon import CharonConfig as config_module
from Charon.CharonConfig import CharonConfig

# Charon always needs a scope: every config here gets this one, unless a test is about scope itself.
SCOPE = ["example.com"]


@pytest.fixture(autouse=True)
def no_default_json(tmp_path, monkeypatch):
    # the real charon_config.json can never change the outcome of a test here
    monkeypatch.setattr(config_module, "CHARON_CONFIG", tmp_path / "no_default_config.json")


# --- defaults ---

# What every setting is when nothing is passed, as documented in CharonConfig. If you change a default on purpose,
# change it here too. A new setting needs four things: the field in CharonConfig, a check in enforce_consistency
# if it can be invalid, a flag in CharonCLI, and its default here; the guard tests fail until all four are done.
EXPECTED_DEFAULTS = {
    "scope_exclude": None,
    "silent": False,
    "output": "rich",
    "verbose": 0,
    "fingerprint_sources": "both",
    "resolvers": ["1.1.1.1", "8.8.8.8"],
    "dns_timeout": 2.0,
    "dns_concurrency": 10,
    "http_timeout": 10.0,
    "http_concurrency": 10,
    "headers": [],
}

# scope has no usable default (it's required); the paths are checked separately below
NO_PLAIN_DEFAULT = {"scope", "output_path", "curated_path", "community_path"}


@pytest.mark.parametrize("setting, expected", EXPECTED_DEFAULTS.items())
def test_default_value(setting, expected):
    assert getattr(CharonConfig(scope=SCOPE), setting) == expected


def test_every_setting_has_an_expected_default():
    # fails when a setting is added to CharonConfig without adding its default to the table above
    all_settings = {field.name for field in dataclasses.fields(CharonConfig)}
    assert set(EXPECTED_DEFAULTS) | NO_PLAIN_DEFAULT == all_settings


def test_default_output_path_is_in_charon_and_does_not_depend_on_the_current_folder(tmp_path, monkeypatch):
    before = CharonConfig(scope=SCOPE)
    monkeypatch.chdir(tmp_path)
    after = CharonConfig(scope=SCOPE)
    assert after.output_path == before.output_path
    path = pathlib.Path(after.output_path)
    assert path.is_absolute() and path.name == "takeover.json" and path.parent.parent.name == "Charon"


# --- scope (always required) ---

def test_no_scope_raises_and_says_what_to_do():
    with pytest.raises(ValueError, match="scope is required") as error:
        CharonConfig()
    assert "--scope" in str(error.value)


def test_scope_entries_are_cleaned():
    config = CharonConfig(scope=[" *.Example.COM. ", "example.com"], scope_exclude=["*.corp.example.com"])
    assert (config.scope, config.scope_exclude) == (["example.com"], ["corp.example.com"])


@pytest.mark.parametrize("scope, exclude, message", [
    (["com"], None, "not a domain with a registrable part"),
    (["example.com"], ["example.com"], "entirely"),
    (["example.com"], ["example.net"], "not inside any scope entry"),
])
def test_bad_scope_settings_raise(scope, exclude, message):
    # the shared checks in common/scope_settings.py; Proteus's tests cover them in full
    with pytest.raises(ValueError, match=message):
        CharonConfig(scope=scope, scope_exclude=exclude)


# --- output ---

def test_output_path_none_is_accepted():
    assert CharonConfig(scope=SCOPE, output_path=None).output_path is None


def test_output_path_folder_raises(tmp_path):
    with pytest.raises(ValueError, match="is a directory"):
        CharonConfig(scope=SCOPE, output_path=tmp_path)


def test_output_path_in_missing_folder_is_accepted(tmp_path):
    CharonConfig(scope=SCOPE, output_path=tmp_path / "new" / "takeover.json")


@pytest.mark.parametrize("settings, message", [
    ({"output": "fancy"}, "output"),
    ({"verbose": 3}, "verbose"),
    ({"verbose": True}, "verbose"),
])
def test_bad_output_settings_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        CharonConfig(scope=SCOPE, **settings)


# --- from_json ---

def write_json(tmp_path, data):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"scope": SCOPE, **data}))
    return path


def test_json_overrides_defaults_and_override_beats_json(tmp_path):
    path = write_json(tmp_path, {"output": "plain", "verbose": 1})
    config = CharonConfig.from_json(path, override={"verbose": 2})
    assert (config.output, config.verbose) == ("plain", 2)


def test_json_unknown_setting_raises(tmp_path):
    with pytest.raises(TypeError):
        CharonConfig.from_json(write_json(tmp_path, {"no_such_setting": 1}))


def test_missing_explicit_json_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        CharonConfig.from_json(tmp_path / "missing.json", override={"scope": SCOPE})


def test_missing_default_json_falls_back_to_defaults():
    # the fixture points the default at a file that doesn't exist
    assert CharonConfig.from_json(override={"scope": SCOPE}).output == "rich"


def test_shipped_default_json_gives_a_valid_config(monkeypatch):
    monkeypatch.setattr(config_module, "CHARON_CONFIG", pathlib.Path(config_module.__file__).parent / "charon_config.json")
    assert CharonConfig.from_json(override={"scope": SCOPE}).scope == SCOPE


# --- provider lists ---

def test_the_default_provider_lists_are_the_shipped_files():
    config = CharonConfig(scope=SCOPE)
    for path, name in ((config.curated_path, "curated.json"), (config.community_path, "community.json")):
        path = pathlib.Path(path)
        assert path.is_absolute() and path.name == name and path.parent.name == "providers" and path.is_file()


@pytest.mark.parametrize("value, expected", [("both", ["curated", "community"]), ("curated", ["curated"]), ("community", ["community"])])
def test_fingerprint_sources_says_which_lists_are_used(value, expected):
    assert CharonConfig(scope=SCOPE, fingerprint_sources=value).sources() == expected


def test_an_unknown_fingerprint_source_is_rejected():
    with pytest.raises(ValueError, match="fingerprint_sources"):
        CharonConfig(scope=SCOPE, fingerprint_sources="ours")


@pytest.mark.parametrize("setting", ["curated_path", "community_path"])
def test_a_provider_list_in_use_must_be_a_file(tmp_path, setting):
    with pytest.raises(ValueError, match=f"{setting}.*is not a file"):
        CharonConfig(scope=SCOPE, **{setting: tmp_path / "missing.json"})


def test_a_provider_list_that_isnt_used_is_not_checked(tmp_path):
    CharonConfig(scope=SCOPE, fingerprint_sources="curated", community_path=tmp_path / "missing.json")


# --- DNS checks ---

@pytest.mark.parametrize("settings, message", [
    ({"resolvers": []}, "at least one resolver"),
    ({"resolvers": "1.1.1.1"}, "at least one resolver"),
    ({"resolvers": ["1.1.1.1", "dns.google"]}, "aren't an IP address: \\['dns.google'\\]"),
    ({"dns_timeout": 0}, "dns_timeout"),
    ({"dns_concurrency": 0}, "dns_concurrency"),
    ({"dns_concurrency": 2.5}, "dns_concurrency"),
    ({"dns_concurrency": True}, "dns_concurrency"),
])
def test_bad_dns_settings_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        CharonConfig(scope=SCOPE, **settings)


def test_dns_settings_at_their_edges_are_accepted():
    CharonConfig(scope=SCOPE, resolvers=["2001:db8::53"], dns_timeout=0.1, dns_concurrency=1)


def test_configs_do_not_share_their_resolver_list():
    first = CharonConfig(scope=SCOPE)
    first.resolvers.append("192.0.2.1")
    assert CharonConfig(scope=SCOPE).resolvers == ["1.1.1.1", "8.8.8.8"]


# --- HTTP checks ---

@pytest.mark.parametrize("settings, message", [
    ({"http_timeout": 0}, "http_timeout"),
    ({"http_concurrency": 0}, "http_concurrency"),
    ({"http_concurrency": True}, "http_concurrency"),
    ({"headers": "X-A: b"}, "must be a list"),
    ({"headers": ["no colon"]}, "aren't \"Name: value\""),
    ({"headers": ["Bad Name: x"]}, "aren't \"Name: value\""),
    ({"headers": ["X-A: b\r\nX-Injected: c"]}, "aren't \"Name: value\""),
    ({"headers": ["X-A: b\rX-Injected: c"]}, "aren't \"Name: value\""),
])
def test_bad_http_settings_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        CharonConfig(scope=SCOPE, **settings)


def test_headers_become_a_dict_and_a_later_one_wins():
    config = CharonConfig(scope=SCOPE, headers=["X-Bug-Bounty: me", "User-Agent: research", "X-Bug-Bounty:  again", "X-Empty:"])
    assert config.header_dict() == {"X-Bug-Bounty": "again", "User-Agent": "research", "X-Empty": ""}
