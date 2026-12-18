import dataclasses
import json
import pathlib
import pytest
from Huginn import HuginnConfig as config_module
from Huginn.HuginnConfig import HuginnConfig, RESOLVER_SETTINGS, SET_BY_CALLER


# Huginn always resolves, so it always needs a scope: every config here gets this one (write_json adds it to the JSON
# as well), unless a test is about scope itself.
SCOPE = ["example.com"]


# --- defaults ---

# What every setting is when nothing is passed, as documented in HuginnConfig. If you change a default on purpose,
# change it here too. A new setting needs four things: the field in HuginnConfig, a check in enforce_consistency
# if it can be invalid, a flag in HuginnCLI, and its default here; the guard tests fail until all four are done.
EXPECTED_DEFAULTS = {
    "scope_exclude": None,
    "silent": False,
    "output": "rich",
    "verbose": 0,
    "resolver_workers": None,       # worked out from the rate, see lookups_in_flight below
    "resolver_timeout": 2.0,
    "resolver_max_attempts": 3,
    "resolver_rate": 50,
    "resolver_min_rate": 1,
    "resolver_rtypes": ["A", "AAAA"],
    "wildcard_detection": True,
    "wildcard_probes": 3,
    "wildcard_probe_length": 8,
    "resolvers_path": None,         # no list: this machine's DNS servers, no pool
    "per_resolver_rate": 10,
    "pool_exclude_networks": config_module.CLOUDFLARE_NETWORKS,
    "pool_unconfirmed_claims": 3,
    "trusted_resolvers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"],
    "trusted_rate": 50,
    "pacer_window": 100,
    "pacer_window_seconds": 10.0,
    "pacer_slow_down_share": 0.20,
    "pacer_speed_up_share": 0.05,
    "pacer_speed_up_step": 0.10,
    "pacer_stall_share": 0.50,
    "pacer_low_rate_share": 0.10,
    "retry_cooldown": 2.0,
    "canary_in_flight": 200,
    "pool_timeouts_in_a_row": 2,
    "pool_low_share": 0.10,
    "trusted_min_rate": 1,
    "resolver_list_stale_days": 7,
    "progress_interval": 5.0,
}

# scope has no usable default (it's required), and resolved_path is checked separately below
NO_PLAIN_DEFAULT = {"scope", "resolved_path"}


@pytest.mark.parametrize("setting, expected", EXPECTED_DEFAULTS.items())
def test_default_value(setting, expected):
    assert getattr(HuginnConfig(scope=SCOPE), setting) == expected


def test_every_setting_has_an_expected_default():
    # fails when a setting is added to HuginnConfig without adding its default to the table above
    all_settings = {field.name for field in dataclasses.fields(HuginnConfig)}
    assert set(EXPECTED_DEFAULTS) | NO_PLAIN_DEFAULT == all_settings


def test_default_resolved_path_is_in_huginn_and_does_not_depend_on_the_current_folder(tmp_path, monkeypatch):
    before = HuginnConfig(scope=SCOPE)
    monkeypatch.chdir(tmp_path)
    after = HuginnConfig(scope=SCOPE)
    assert after.resolved_path == before.resolved_path
    assert pathlib.Path(after.resolved_path).is_absolute()
    assert pathlib.Path(after.resolved_path).parent.parent.name == "Huginn"


def test_the_settings_a_caller_passes_on_are_the_resolver_settings():
    # Proteus routes these to Huginn; the other six it has its own versions of
    assert SET_BY_CALLER == {"scope", "scope_exclude", "silent", "output", "verbose", "resolved_path"}
    assert RESOLVER_SETTINGS == set(EXPECTED_DEFAULTS) - {"scope_exclude", "silent", "output", "verbose"}


# --- scope (always required) ---

def test_no_scope_raises_and_says_what_to_do():
    with pytest.raises(ValueError, match="scope is required") as error:
        HuginnConfig()
    assert "--scope" in str(error.value)


def test_scope_entries_are_cleaned():
    config = HuginnConfig(scope=[" *.Example.COM. ", "example.com"], scope_exclude=["*.corp.example.com"])
    assert (config.scope, config.scope_exclude) == (["example.com"], ["corp.example.com"])


@pytest.mark.parametrize("scope, exclude, message", [
    (["com"], None, "not a domain with a registrable part"),
    (["example.com"], ["example.com"], "entirely"),
    (["example.com"], ["example.net"], "not inside any scope entry"),
])
def test_bad_scope_settings_raise(scope, exclude, message):
    # the same checks as Proteus's scope (common/scope_settings.py); Proteus's tests cover them in full
    with pytest.raises(ValueError, match=message):
        HuginnConfig(scope=scope, scope_exclude=exclude)


# --- from_json ---

def write_json(tmp_path, data):
    path = tmp_path / "config.json"
    if isinstance(data, dict) and "scope" not in data:
        data = {"scope": SCOPE, **data}
    path.write_text(json.dumps(data))
    return path


def test_json_overrides_defaults_and_override_beats_json(tmp_path):
    path = write_json(tmp_path, {"resolver_rate": 10, "wildcard_probes": 5})
    config = HuginnConfig.from_json(path, override={"resolver_rate": 20})
    assert (config.resolver_rate, config.wildcard_probes) == (20, 5)


def test_json_unknown_setting_raises(tmp_path):
    with pytest.raises(TypeError):
        HuginnConfig.from_json(write_json(tmp_path, {"no_such_setting": 1}))


def test_missing_explicit_json_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        HuginnConfig.from_json(tmp_path / "missing.json")


def test_missing_default_json_falls_back_to_defaults(tmp_path, monkeypatch):
    monkeypatch.setattr(config_module, "HUGINN_CONFIG", tmp_path / "missing.json")
    assert HuginnConfig.from_json(override={"scope": SCOPE}).resolver_rate == 50


def test_shipped_default_json_gives_a_valid_config():
    assert HuginnConfig.from_json(override={"scope": SCOPE}) == HuginnConfig(scope=SCOPE)


# --- resolver settings checks (part of enforce_consistency) ---
# match= checks that the error names the setting, so a test can't pass because a different check fired

def resolver_config(**settings):
    return HuginnConfig(scope=SCOPE, **settings)


@pytest.mark.parametrize("setting, bad_value", [
    ("resolver_workers", 0),        # nobody takes from the queue: queue.join() waits forever
    ("resolver_workers", -1),
    ("resolver_timeout", 0),        # every query would time out at once
    ("resolver_timeout", -1.5),
    ("resolver_max_attempts", 0),
    ("resolver_max_attempts", -1),
    ("wildcard_probes", 0),         # detection would quietly do nothing
    ("wildcard_probes", -1),
    ("wildcard_probe_length", 0),   # "" + ".parent" is not a valid name
    ("wildcard_probe_length", 64),  # one above the DNS label limit of 63
])
def test_resolver_number_below_its_limit_raises(setting, bad_value):
    with pytest.raises(ValueError, match=setting):
        resolver_config(**{setting: bad_value})


@pytest.mark.parametrize("setting, edge_value", [
    ("resolver_workers", 1),
    ("resolver_timeout", 0.1),
    ("resolver_max_attempts", 1),
    ("wildcard_probes", 1),
    ("wildcard_probe_length", 1),
    ("wildcard_probe_length", 63),  # the DNS label limit itself is allowed
])
def test_resolver_number_at_its_limit_is_accepted(setting, edge_value):
    # the closest allowed value to each check above, so "< 1" can't quietly become "<= 1"
    assert getattr(resolver_config(**{setting: edge_value}), setting) == edge_value


def test_whole_numbers_are_accepted_as_timeouts():
    # JSON and Python users may write 3 instead of 3.0
    assert resolver_config(resolver_timeout=3).resolver_timeout == 3


def test_resolver_lifetime_is_gone():
    # removed in checkpoint C: one send per attempt, waiting resolver_timeout; a config or JSON that still has it fails at startup
    with pytest.raises(TypeError):
        resolver_config(resolver_lifetime=5.0)


# --- lookups in flight: worked out from the rate, or resolver_workers ---

@pytest.mark.parametrize("rate, timeout, expected", [
    (50, 2.0, 100),         # the defaults: 50 lookups/s that may each wait 2 s
    (1000, 2.0, 2000),
    (1000, 0.5, 500),
    (5, 2.0, 20),           # never fewer than 20
    (10, 1.0, 20),
    (333, 1.5, 500),        # 499.5, rounded up
    (100_000, 2.0, 50_000), # never more than the safety ceiling
])
def test_lookups_in_flight_is_rate_times_timeout(rate, timeout, expected):
    assert resolver_config(resolver_rate=rate, resolver_timeout=timeout).lookups_in_flight() == expected


def test_resolver_workers_caps_lookups_in_flight_as_it_is():
    assert resolver_config(resolver_rate=1000, resolver_workers=7).lookups_in_flight() == 7
    assert resolver_config(resolver_rate=5, resolver_workers=100_000).lookups_in_flight() == 100_000


# --- resolver_rtypes checks ---

@pytest.mark.parametrize("rtypes", [["A"], ["AAAA"], ["A", "AAAA"], ["AAAA", "A"], ["A", "AAAA", "MX"], ["mx", "aaaa"], ["TXT", "A"]])
def test_valid_record_types_are_accepted(rtypes):
    assert resolver_config(resolver_rtypes=rtypes).resolver_rtypes == rtypes


def test_record_types_stay_strings_in_the_config():
    # the check converts them to test them, but the config keeps what the user wrote (JSON only knows strings)
    config = resolver_config(resolver_rtypes=["a", "AAAA"])
    assert config.resolver_rtypes == ["a", "AAAA"]


def test_empty_record_types_raise_with_their_own_message():
    # [] would also fail the A/AAAA check further down, but "at least 1 record type" says what is wrong
    with pytest.raises(ValueError, match="at least 1 record type"):
        resolver_config(resolver_rtypes=[])


@pytest.mark.parametrize("not_a_list", ["AAAA", "A", ("A", "AAAA"), {"A"}])
def test_record_types_that_are_not_a_list_raise(not_a_list):
    # "AAAA" from a JSON file would otherwise be read letter by letter
    with pytest.raises(ValueError, match="must be a list"):
        resolver_config(resolver_rtypes=not_a_list)


@pytest.mark.parametrize("rtypes, unknown", [(["AAAAA"], "AAAAA"), (["A", "B"], "B"), (["A", ""], "''")])
def test_unknown_record_type_raises_and_is_named(rtypes, unknown):
    with pytest.raises(ValueError, match="unknown") as error:
        resolver_config(resolver_rtypes=rtypes)
    assert unknown in str(error.value)


def test_every_unknown_record_type_is_named_at_once():
    # the user can fix all of them in one go instead of one per run
    with pytest.raises(ValueError) as error:
        resolver_config(resolver_rtypes=["A", "FOO", "BAR"])
    message = str(error.value).split("unknown record types:")[1]
    assert "FOO" in message and "BAR" in message


@pytest.mark.parametrize("rtypes", [["A", "A"], ["A", "a"], ["A", "TYPE1"], ["A", "AAAA", "aaaa"]])
def test_duplicate_record_types_raise(rtypes):
    # compared after conversion: "a" and "TYPE1" are both A
    with pytest.raises(ValueError, match="multiple times"):
        resolver_config(resolver_rtypes=rtypes)


@pytest.mark.parametrize("rtypes", [["MX"], ["TXT", "CNAME"], ["mx"]])
def test_record_types_without_a_or_aaaa_raise(rtypes):
    # wildcard detection and the resolved list both depend on IPs
    with pytest.raises(ValueError, match="A or AAAA"):
        resolver_config(resolver_rtypes=rtypes)


# --- resolved_path check ---

def test_default_resolved_path_is_accepted():
    assert resolver_config().resolved_path is not None


def test_resolved_path_none_is_accepted():
    # None means "don't write the resolver results to a file"
    assert resolver_config(resolved_path=None).resolved_path is None


@pytest.mark.parametrize("path", ["", ".", pathlib.Path(".")])
def test_resolved_path_current_folder_raises(path):
    with pytest.raises(ValueError, match="resolved_path"):
        resolver_config(resolved_path=path)


def test_resolved_path_existing_folder_raises(tmp_path):
    with pytest.raises(ValueError, match="resolved_path"):
        resolver_config(resolved_path=tmp_path)


def test_resolved_path_in_missing_folder_is_accepted(tmp_path):
    path = tmp_path / "outputs" / "resolved.json"
    assert resolver_config(resolved_path=path).resolved_path == path


def test_resolved_path_is_not_changed_by_the_check():
    assert resolver_config(resolved_path="resolved.json").resolved_path == "resolved.json"


# --- the wildcard_detection toggle ---

@pytest.mark.parametrize("setting, bad_value", [("wildcard_probes", 0), ("wildcard_probe_length", 0), ("wildcard_probe_length", 64)])
def test_wildcard_detection_off_skips_the_probe_checks(setting, bad_value):
    config = resolver_config(wildcard_detection=False, **{setting: bad_value})
    assert getattr(config, setting) == bad_value


@pytest.mark.parametrize("setting, bad_value", [
    ("resolver_workers", 0), ("resolver_timeout", 0), ("resolver_max_attempts", 0),
    ("resolver_rtypes", ["MX"]), ("resolved_path", "."),
])
def test_wildcard_detection_off_keeps_the_other_resolver_checks(setting, bad_value):
    # wildcard_detection only covers the probe settings; resolving still needs valid settings
    with pytest.raises(ValueError, match=setting):
        resolver_config(wildcard_detection=False, **{setting: bad_value})


def test_probe_error_says_how_to_turn_detection_off():
    with pytest.raises(ValueError, match="set wildcard_detection to False"):
        resolver_config(wildcard_probes=0)


# --- resolver settings from JSON ---

def test_json_sets_resolver_settings(tmp_path):
    path = write_json(tmp_path, {"resolver_workers": 5, "resolver_timeout": 1.5, "resolver_rtypes": ["AAAA", "A"],
                                 "wildcard_detection": False, "resolved_path": None})
    config = HuginnConfig.from_json(path)
    assert (config.resolver_workers, config.resolver_timeout, config.resolver_rtypes) == (5, 1.5, ["AAAA", "A"])
    assert config.wildcard_detection is False
    assert config.resolved_path is None


@pytest.mark.parametrize("bad", [{"resolver_rtypes": "AAAA"}, {"resolver_rtypes": ["MX"]}, {"resolver_workers": 0}])
def test_json_bad_resolver_settings_raise_at_startup(tmp_path, bad):
    # the check runs when the config is built, before any DNS traffic
    path = write_json(tmp_path, bad)
    with pytest.raises(ValueError):
        HuginnConfig.from_json(path)


def test_configs_do_not_share_their_record_type_list():
    # a plain list default would be one list shared by every config (that's why field(default_factory=...) is used)
    first = resolver_config()
    second = resolver_config()
    first.resolver_rtypes.append("MX")
    assert second.resolver_rtypes == ["A", "AAAA"]


# --- pacing settings checks ---

@pytest.mark.parametrize("rate", [0, -5])
def test_rate_below_one_raises(rate):
    # anchored: the min > max message mentions resolver_rate too, so this makes sure the rate check itself fired
    with pytest.raises(ValueError, match=r"^resolver_rate \("):
        resolver_config(resolver_rate=rate, resolver_min_rate=1)


@pytest.mark.parametrize("min_rate", [0, -1])
def test_min_rate_below_one_raises(min_rate):
    with pytest.raises(ValueError, match=r"^resolver_min_rate \(-?\d+\) needs to be at least 1"):
        resolver_config(resolver_min_rate=min_rate)


def test_min_rate_above_rate_raises():
    with pytest.raises(ValueError, match="can't be larger than resolver_rate"):
        resolver_config(resolver_rate=10, resolver_min_rate=11)


@pytest.mark.parametrize("rate, min_rate", [(1, 1), (10, 10), (10, 1), (1000, 50)])
def test_valid_rates_are_accepted(rate, min_rate):
    config = resolver_config(resolver_rate=rate, resolver_min_rate=min_rate)
    assert (config.resolver_rate, config.resolver_min_rate) == (rate, min_rate)


def test_json_sets_the_rates(tmp_path):
    path = write_json(tmp_path, {"resolver_rate": 10, "resolver_min_rate": 2})
    config = HuginnConfig.from_json(path)
    assert (config.resolver_rate, config.resolver_min_rate) == (10, 2)


# --- the resolver pool settings ---

def test_resolvers_path_must_be_a_file(tmp_path):
    with pytest.raises(ValueError, match="resolvers_path"):
        resolver_config(resolvers_path=tmp_path / "missing.txt")
    with pytest.raises(ValueError, match="resolvers_path"):
        resolver_config(resolvers_path=tmp_path)
    existing = tmp_path / "resolvers.txt"
    existing.write_text("192.0.2.53\n")
    assert resolver_config(resolvers_path=existing).resolvers_path == existing


@pytest.mark.parametrize("rate", [0, -1])
def test_per_resolver_rate_below_one_raises(rate):
    with pytest.raises(ValueError, match="per_resolver_rate"):
        resolver_config(per_resolver_rate=rate)



# --- advanced tuning (checkpoint I) ---

@pytest.mark.parametrize("settings, message", [
    ({"pacer_window": 0}, "pacer_window"),
    ({"pacer_window_seconds": 0}, "pacer_window_seconds"),
    ({"pacer_slow_down_share": 1.1}, "is a share"),
    ({"pacer_speed_up_share": -0.1}, "is a share"),
    ({"pacer_stall_share": 1.5}, "is a share"),
    ({"pool_low_share": -0.5}, "is a share"),
    ({"pacer_low_rate_share": 1.5}, "is a share"),
    ({"pacer_speed_up_step": 0}, "could never recover"),
    ({"pacer_speed_up_step": 1.2}, "is a share"),
    ({"pacer_speed_up_share": 0.3}, "speeding up must take fewer failures"),       # above the slow-down share (0.20)
    ({"pacer_speed_up_share": 0.2}, "speeding up must take fewer failures"),       # equal to it
    ({"pacer_slow_down_share": 0.6}, "speeding up must take fewer failures"),      # above the stall share (0.50)
    ({"retry_cooldown": -1}, "retry_cooldown"),
    ({"canary_in_flight": 0}, "canary_in_flight"),
    ({"pool_timeouts_in_a_row": 0}, "pool_timeouts_in_a_row"),
    ({"trusted_min_rate": 0}, "trusted_min_rate"),
    ({"trusted_min_rate": 60}, "trusted_min_rate"),                                # above trusted_rate (50)
    ({"resolver_list_stale_days": -1}, "resolver_list_stale_days"),
    ({"progress_interval": 0}, "progress_interval"),
])
def test_bad_tuning_values_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        HuginnConfig(scope=SCOPE, **settings)


@pytest.mark.parametrize("settings", [
    {"retry_cooldown": 0}, {"resolver_list_stale_days": 0}, {"pacer_slow_down_share": 0.5},      # slow-down may equal the stall share
    {"trusted_min_rate": 50}, {"pacer_window": 1}, {"pool_low_share": 0}, {"pacer_speed_up_share": 0},
])
def test_tuning_values_at_their_edges_are_accepted(settings):
    HuginnConfig(scope=SCOPE, **settings)


def test_pacer_settings_are_what_the_pacer_takes():
    config = HuginnConfig(scope=SCOPE, pacer_window=50, pacer_window_seconds=4.0, pacer_slow_down_share=0.3, pacer_speed_up_share=0.1,
                          pacer_speed_up_step=0.2, pacer_stall_share=0.6)
    assert config.pacer_settings() == {"window_size": 50, "window_seconds": 4.0, "slow_down_share": 0.3, "speed_up_share": 0.1,
                                       "speed_up_step": 0.2, "stall_share": 0.6, "low_rate_share": 0.10}


def test_the_defaults_are_the_components_own_defaults():
    # the pacer and the pool keep their constants as defaults for use outside a run; a run's defaults must be the same
    from Huginn import HuginnPacer, HuginnResolverPool
    config = HuginnConfig(scope=SCOPE)
    assert config.pacer_settings() == {"window_size": HuginnPacer.PACE_WINDOW, "window_seconds": HuginnPacer.WINDOW_SECONDS,
                                       "slow_down_share": HuginnPacer.SLOW_DOWN_SHARE,
                                       "speed_up_share": HuginnPacer.SPEED_UP_SHARE, "speed_up_step": HuginnPacer.SPEED_UP_STEP,
                                       "stall_share": HuginnPacer.STALL_SHARE, "low_rate_share": HuginnPacer.LOW_RATE_SHARE}
    assert (config.canary_in_flight, config.pool_timeouts_in_a_row, config.pool_low_share, config.trusted_min_rate) == \
        (HuginnResolverPool.CANARY_IN_FLIGHT, HuginnResolverPool.TIMEOUTS_IN_A_ROW, HuginnResolverPool.LOW_POOL_SHARE,
         HuginnResolverPool.TRUSTED_MIN_RATE)



@pytest.mark.parametrize("settings, message", [({"output": "fancy"}, "output"), ({"verbose": 3}, "verbose"), ({"verbose": True}, "verbose")])
def test_bad_output_settings_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        HuginnConfig(scope=SCOPE, **settings)



# --- the pool's filters (checkpoints Q2 and Q3) ---

def test_the_default_exclusions_are_cloudflares_published_ranges():
    config = HuginnConfig(scope=SCOPE)
    assert "162.158.0.0/15" in config.pool_exclude_networks and "2606:4700::/32" in config.pool_exclude_networks
    assert len(config.pool_exclude_networks) == 22


@pytest.mark.parametrize("settings, message", [
    ({"pool_exclude_networks": "162.158.0.0/15"}, "must be a list"),
    ({"pool_exclude_networks": ["162.158.0.0/15", "cloudflare"]}, "aren't a network.*cloudflare"),
    ({"pool_exclude_networks": ["162.158.0.1/15"]}, "aren't a network"),      # host bits set: a typo
    ({"pool_unconfirmed_claims": 0}, "pool_unconfirmed_claims"),
])
def test_bad_pool_filter_settings_are_rejected(settings, message):
    with pytest.raises(ValueError, match=message):
        HuginnConfig(scope=SCOPE, **settings)


def test_no_exclusions_is_allowed():
    assert HuginnConfig(scope=SCOPE, pool_exclude_networks=[]).pool_exclude_networks == []
