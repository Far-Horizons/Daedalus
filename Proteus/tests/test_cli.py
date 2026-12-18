import dataclasses
import json
import pytest
from Proteus import ProteusConfig as config_module
from Proteus.ProteusConfig import ProteusConfig
from Proteus.ProteusCLI import parse_args, build_config
from Huginn.HuginnConfig import RESOLVER_SETTINGS


# Every on/off setting, as (flag, name of the setting). Each one also has a --no- form.
BOOL_FLAGS = [
    ("--silent", "silent"),
    ("--harvest-split-hyphens", "harvest_split_hyphens"),
    ("--common-word-priority", "common_word_priority"),
    ("--enable-prepend", "enable_prepend"),
    ("--enable-insert", "enable_insert"),
    ("--enable-hyphenate", "enable_hyphenate"),
    ("--enable-concat", "enable_concat"),
    ("--enable-replace", "enable_replace"),
    ("--enable-add-numbers", "enable_add_numbers"),
    ("--enable-replace-numbers", "enable_replace_numbers"),
    ("--deep-all", "deep_all"),
    ("--deep-hyphenate", "deep_hyphenate"),
    ("--deep-concat", "deep_concat"),
    ("--deep-add-numbers", "deep_add_numbers"),
    ("--numbers-zero-padding", "numbers_zero_padding"),
    ("--resolve", "resolve"),
    ("--wildcard-detection", "wildcard_detection"),
]

# Every setting that takes a whole number.
INT_FLAGS = [
    ("--max-common-words", "max_common_words"),
    ("--max-permutation-words", "max_permutation_words"),
    ("--min-word-occurrence", "min_word_occurrence"),
    ("--numbers-floor", "numbers_floor"),
    ("--numbers-ceiling", "numbers_ceiling"),
    ("--numbers-zero-padding-depth", "numbers_zero_padding_depth"),
    ("--resolver-workers", "resolver_workers"),
    ("--resolver-max-attempts", "resolver_max_attempts"),
    ("--resolver-rate", "resolver_rate"),
    ("--resolver-min-rate", "resolver_min_rate"),
    ("--wildcard-probes", "wildcard_probes"),
    ("--wildcard-probe-length", "wildcard_probe_length"),
    ("--per-resolver-rate", "per_resolver_rate"),
    ("--pool-unconfirmed-claims", "pool_unconfirmed_claims"),
    ("--trusted-rate", "trusted_rate"),
    ("--pacer-window", "pacer_window"),
    ("--canary-in-flight", "canary_in_flight"),
    ("--pool-timeouts-in-a-row", "pool_timeouts_in_a_row"),
    ("--trusted-min-rate", "trusted_min_rate"),
    ("--resolver-list-stale-days", "resolver_list_stale_days"),
]

# Every setting that takes a number with a fraction (seconds).
FLOAT_FLAGS = [
    ("--resolver-timeout", "resolver_timeout"),
    ("--pacer-window-seconds", "pacer_window_seconds"),
    ("--pacer-slow-down-share", "pacer_slow_down_share"),
    ("--pacer-speed-up-share", "pacer_speed_up_share"),
    ("--pacer-speed-up-step", "pacer_speed_up_step"),
    ("--pacer-stall-share", "pacer_stall_share"),
    ("--pacer-low-rate-share", "pacer_low_rate_share"),
    ("--retry-cooldown", "retry_cooldown"),
    ("--pool-low-share", "pool_low_share"),
    ("--progress-interval", "progress_interval"),
]

# Every setting that takes one or more values.
LIST_FLAGS = [
    ("--resolver-rtypes", "resolver_rtypes"),
    ("--trusted-resolvers", "trusted_resolvers"),
    ("--pool-exclude-networks", "pool_exclude_networks"),
    ("--scope", "scope"),
    ("--scope-exclude", "scope_exclude"),
]

# Every setting that takes a path.
PATH_FLAGS = [
    ("--common-path", "common_path"),
    ("--resolvers-path", "resolvers_path"),
    ("--gen-domains-path", "gen_domains_path"),
    ("--resolved-path", "resolved_path"),
]

CHOICE_FLAGS = [
    ("--output", "output"),
]
COUNT_FLAGS = [
    ("--verbose", "verbose"),
]
ALL_FLAGS = BOOL_FLAGS + INT_FLAGS + FLOAT_FLAGS + LIST_FLAGS + PATH_FLAGS + CHOICE_FLAGS + COUNT_FLAGS
FLOAT_VALUES = {"pacer_slow_down_share": 0.3, "pacer_speed_up_share": 0.1, "pacer_speed_up_step": 0.25, "pacer_stall_share": 0.6, "pacer_low_rate_share": 0.2,
                "pool_low_share": 0.25}


@pytest.fixture(autouse=True)
def no_default_json(tmp_path, monkeypatch):
    # autouse: this runs before every test in this file without being asked for.
    # It points the default config at a file that doesn't exist, so the real
    # proteus_config.json can never change the outcome of a test here.
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", tmp_path / "no_default_config.json")


def write_json(tmp_path, data):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data))
    return path


def setting_value(config, setting):
    # Huginn's resolver settings end up in the HuginnConfig that ProteusConfig builds; the rest in ProteusConfig itself
    return getattr(config.huginn if setting in RESOLVER_SETTINGS else config, setting)


def config_settings():
    # what the command line can set: Proteus's own settings (huginn is built, huginn_settings is filled by the routing)
    # plus Huginn's resolver settings
    proteus_settings = {field.name for field in dataclasses.fields(ProteusConfig)} - {"huginn", "huginn_settings"}
    return proteus_settings | RESOLVER_SETTINGS


def config_from(argv):
    # the same two steps main() does. Resolving (on by default) needs a scope, so one is added at the end;
    # --scope is a flag, so it also ends a list flag like --resolver-rtypes that comes before it
    return build_config(parse_args(argv + ["--scope", "example.com"]))


# --- parse_args: the two arguments that are not settings ---

def test_known_path_is_read():
    args = parse_args(["known.txt"])
    assert args.known_path == "known.txt"


def test_known_path_is_required():
    # argparse prints a usage message and exits, which shows up in a test as SystemExit.
    # Exit code 2 is the convention for "the command was used wrongly".
    with pytest.raises(SystemExit) as exit_info:
        parse_args([])
    assert exit_info.value.code == 2


def test_help_exits_without_an_error(capsys):
    # capsys is a pytest fixture that catches what was printed
    with pytest.raises(SystemExit) as exit_info:
        parse_args(["--help"])
    assert exit_info.value.code == 0
    printed = capsys.readouterr().out
    assert "known_path" in printed
    assert "--max-permutation-words" in printed
    assert "--no-deep-all" in printed
    assert "--no-resolve" in printed
    assert "--resolver-rtypes" in printed


def test_config_path_is_none_when_not_given():
    # None is what from_json takes as "use the default JSON"
    args = parse_args(["known.txt"])
    assert args.cfg_path is None


@pytest.mark.parametrize("flag", ["-c", "--config"])
def test_config_path_is_read(flag):
    args = parse_args(["known.txt", flag, "my_config.json"])
    assert args.cfg_path == "my_config.json"


def test_flags_may_come_before_known_path():
    args = parse_args(["--max-permutation-words", "50", "known.txt"])
    assert args.known_path == "known.txt"
    assert args.max_permutation_words == 50


def test_unknown_flag_exits():
    with pytest.raises(SystemExit):
        parse_args(["known.txt", "--max-permutation-wordz", "50"])


# --- parse_args: the settings ---

def test_every_config_setting_has_an_argument():
    # fails when a setting is added to ProteusConfig (or a resolver setting to HuginnConfig) but not to the CLI,
    # or the other way round. An argument that is not a setting would also make from_json raise a TypeError.
    cli_arguments = set(vars(parse_args(["known.txt"])))
    assert cli_arguments - {"cfg_path"} == config_settings()


def test_flag_lists_in_this_file_cover_every_setting():
    # the flag lists above drive most tests here, so a new setting has to be added to one of them
    listed = [setting for flag, setting in ALL_FLAGS]
    assert len(listed) == len(set(listed))
    assert set(listed) == config_settings() - {"known_path"}


@pytest.mark.parametrize("flag, setting", ALL_FLAGS)
def test_flag_is_spelled_like_its_setting(flag, setting):
    # --max-common-words belongs to max_common_words: same words, dashes for underscores
    assert flag == "--" + setting.replace("_", "-")


def test_every_setting_is_none_when_not_given():
    # None is the "not given" marker build_config relies on; a real default here would overwrite the JSON
    args = vars(parse_args(["known.txt"]))
    del args["known_path"]
    assert all(value is None for value in args.values())


@pytest.mark.parametrize("flag, setting", BOOL_FLAGS)
def test_bool_flag_turns_setting_on(flag, setting):
    args = parse_args(["known.txt", flag])
    assert getattr(args, setting) is True


@pytest.mark.parametrize("flag, setting", BOOL_FLAGS)
def test_bool_no_flag_turns_setting_off(flag, setting):
    # "--deep-all" becomes "--no-deep-all"
    no_flag = "--no-" + flag[2:]
    args = parse_args(["known.txt", no_flag])
    assert getattr(args, setting) is False


@pytest.mark.parametrize("flag, setting", INT_FLAGS)
def test_int_flag_is_read_as_a_number(flag, setting):
    # the command line only delivers text, so "7" has to be turned into 7
    args = parse_args(["known.txt", flag, "7"])
    assert getattr(args, setting) == 7
    assert isinstance(getattr(args, setting), int)


@pytest.mark.parametrize("flag, setting", INT_FLAGS)
def test_int_flag_rejects_text(flag, setting):
    with pytest.raises(SystemExit):
        parse_args(["known.txt", flag, "many"])


@pytest.mark.parametrize("flag, setting", INT_FLAGS)
def test_int_flag_needs_a_value(flag, setting):
    with pytest.raises(SystemExit):
        parse_args(["known.txt", flag])


@pytest.mark.parametrize("flag, setting", PATH_FLAGS)
def test_path_flag_is_read(flag, setting):
    args = parse_args(["known.txt", flag, "some/file.txt"])
    assert getattr(args, setting) == "some/file.txt"


# --- build_config: where the values come from ---

def test_no_flags_gives_the_default_config():
    assert config_from(["known.txt"]) == ProteusConfig(known_path="known.txt", scope=["example.com"])


def test_known_path_ends_up_in_the_config():
    assert config_from(["domains/known.txt"]).known_path == "domains/known.txt"


def test_known_path_and_cfg_path_are_not_passed_on_as_settings(tmp_path):
    # both are in vars(args), but passing them on as overrides would make ProteusConfig raise:
    # known_path would be given twice, and cfg_path is not a setting at all
    path = write_json(tmp_path, {})
    config = config_from(["known.txt", "--config", str(path)])
    assert config.known_path == "known.txt"
    assert not hasattr(config, "cfg_path")


def test_flag_beats_default():
    assert config_from(["known.txt", "--max-permutation-words", "50"]).max_permutation_words == 50


def test_json_from_config_flag_is_used(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 100})
    assert config_from(["known.txt", "--config", str(path)]).max_permutation_words == 100


def test_flag_beats_json(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 100})
    config = config_from(["known.txt", "--config", str(path), "--max-permutation-words", "50"])
    assert config.max_permutation_words == 50


def test_flag_that_is_not_given_leaves_json_value_alone(tmp_path):
    # a flag that was left out is None, and that None must not overwrite the JSON value
    path = write_json(tmp_path, {"max_permutation_words": 100, "common_word_priority": False, "enable_insert": False})
    config = config_from(["known.txt", "--config", str(path), "--max-permutation-words", "50"])
    assert config.common_word_priority is False
    assert config.enable_insert is False


def test_default_json_is_used_without_config_flag(tmp_path, monkeypatch):
    path = write_json(tmp_path, {"max_permutation_words": 100, "common_word_priority": False})
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", path)
    config = config_from(["known.txt", "--max-permutation-words", "50"])
    assert config.max_permutation_words == 50
    assert config.common_word_priority is False


def test_missing_config_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        config_from(["known.txt", "--config", str(tmp_path / "does_not_exist.json")])


# --- build_config: values that are easy to lose ---

def test_off_flag_is_not_mistaken_for_not_given():
    # False is a real choice. A truthiness filter (if value:) would drop it and leave the setting on.
    assert config_from(["known.txt", "--no-enable-prepend"]).enable_prepend is False


def test_off_flag_beats_json_that_turns_it_on(tmp_path):
    path = write_json(tmp_path, {"enable_prepend": True})
    assert config_from(["known.txt", "--config", str(path), "--no-enable-prepend"]).enable_prepend is False


def test_on_flag_beats_json_that_turns_it_off(tmp_path):
    path = write_json(tmp_path, {"enable_prepend": False})
    assert config_from(["known.txt", "--config", str(path), "--enable-prepend"]).enable_prepend is True


def test_last_flag_wins_when_a_setting_is_given_twice():
    assert config_from(["known.txt", "--enable-prepend", "--no-enable-prepend"]).enable_prepend is False
    assert config_from(["known.txt", "--max-permutation-words", "5", "--max-permutation-words", "7"]).max_permutation_words == 7


def test_zero_is_not_mistaken_for_not_given():
    # 0 is a real value too, for the same reason as False above
    config = config_from(["known.txt", "--max-permutation-words", "0"])
    assert config.max_permutation_words == 0


def test_negative_number_is_read_as_a_value_by_the_parser():
    # "-3" starts with a dash like a flag does, but must be taken as the number for --numbers-floor.
    # Checked on parse_args alone: the parser only reads the value, judging it is the config's job.
    assert parse_args(["known.txt", "--numbers-floor", "-3"]).numbers_floor == -3


def test_negative_floor_is_rejected_by_the_config():
    # the value gets through the parser (see the test above) and is then refused by enforce_consistency
    with pytest.raises(ValueError, match="numbers_floor"):
        config_from(["known.txt", "--numbers-floor", "-3"])


@pytest.mark.parametrize("flag, setting", BOOL_FLAGS)
def test_every_bool_setting_can_be_turned_off_from_the_command_line(flag, setting):
    no_flag = "--no-" + flag[2:]
    assert setting_value(config_from(["known.txt", no_flag]), setting) is False


@pytest.mark.parametrize("flag, setting", INT_FLAGS)
def test_every_int_setting_can_be_set_from_the_command_line(flag, setting):
    # 1 is a value every one of these settings accepts on its own
    assert setting_value(config_from(["known.txt", flag, "1"]), setting) == 1


@pytest.mark.parametrize("flag, setting", PATH_FLAGS)
def test_every_path_setting_can_be_set_from_the_command_line(tmp_path, flag, setting):
    path = tmp_path / "some_file.txt"
    path.write_text("192.0.2.53\n")     # resolvers_path has to exist; for the output paths an existing file is fine too
    assert setting_value(config_from(["known.txt", flag, str(path)]), setting) == str(path)


# --- build_config: the config's own checks see the final values ---

def test_flag_is_applied_before_the_consistency_check():
    # the cap on max_common_words must follow the flag, not the default of 500
    config = config_from(["known.txt", "--max-permutation-words", "50"])
    assert config.max_common_words == 50


def test_no_deep_all_turns_every_depth_off():
    config = config_from(["known.txt", "--no-deep-all"])
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (False, False, False)


def test_single_depth_flag_wins_over_deep_all():
    config = config_from(["known.txt", "--no-deep-all", "--deep-concat"])
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (False, True, False)


def test_no_deep_all_flag_beats_json_deep_all(tmp_path):
    path = write_json(tmp_path, {"deep_all": True})
    config = config_from(["known.txt", "--config", str(path), "--no-deep-all"])
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (False, False, False)


def test_floor_flag_above_ceiling_flag_raises():
    with pytest.raises(ValueError, match="numbers_ceiling"):
        config_from(["known.txt", "--numbers-floor", "5", "--numbers-ceiling", "2"])


def test_floor_flag_above_json_ceiling_raises(tmp_path):
    path = write_json(tmp_path, {"numbers_ceiling": 3})
    with pytest.raises(ValueError, match="numbers_ceiling"):
        config_from(["known.txt", "--config", str(path), "--numbers-floor", "5"])


def test_ceiling_flag_can_make_room_for_a_json_floor(tmp_path):
    # floor 20 from JSON is above the default ceiling of 9, and fine once the flag raises the ceiling
    path = write_json(tmp_path, {"numbers_floor": 20})
    config = config_from(["known.txt", "--config", str(path), "--numbers-ceiling", "30"])
    assert (config.numbers_floor, config.numbers_ceiling) == (20, 30)


@pytest.mark.parametrize("depth", ["0", "-1"])
def test_padding_depth_flag_below_one_raises(depth):
    with pytest.raises(ValueError, match="numbers_zero_padding_depth"):
        config_from(["known.txt", "--numbers-zero-padding-depth", depth])


def test_padding_depth_flag_below_one_raises_even_with_padding_off():
    with pytest.raises(ValueError, match="numbers_zero_padding_depth"):
        config_from(["known.txt", "--numbers-zero-padding-depth", "0", "--no-numbers-zero-padding"])


def test_flags_that_contradict_each_other_raise():
    with pytest.raises(ValueError):
        config_from(["known.txt", "--max-permutation-words", "5", "--max-common-words", "9"])


def test_flag_that_contradicts_json_raises(tmp_path):
    path = write_json(tmp_path, {"max_common_words": 100})
    with pytest.raises(ValueError):
        config_from(["known.txt", "--config", str(path), "--max-permutation-words", "50"])


def test_gen_domains_path_flag_pointing_at_a_folder_raises(tmp_path):
    with pytest.raises(ValueError):
        config_from(["known.txt", "--gen-domains-path", str(tmp_path)])


# --- the resolver flags ---

@pytest.mark.parametrize("flag, setting", FLOAT_FLAGS)
def test_float_flag_is_read_as_a_number(flag, setting):
    # without type=float, "2.5" would stay text, and timeout > 0 would compare text with a number
    args = parse_args(["known.txt", flag, "2.5"])
    assert getattr(args, setting) == 2.5
    assert isinstance(getattr(args, setting), float)


@pytest.mark.parametrize("flag, setting", FLOAT_FLAGS)
def test_float_flag_accepts_a_whole_number(flag, setting):
    assert getattr(parse_args(["known.txt", flag, "3"]), setting) == 3.0


@pytest.mark.parametrize("flag, setting", FLOAT_FLAGS)
def test_float_flag_rejects_text(flag, setting):
    with pytest.raises(SystemExit):
        parse_args(["known.txt", flag, "slow"])


@pytest.mark.parametrize("flag, setting", FLOAT_FLAGS)
def test_float_flag_needs_a_value(flag, setting):
    with pytest.raises(SystemExit):
        parse_args(["known.txt", flag])


@pytest.mark.parametrize("flag, setting", FLOAT_FLAGS)
def test_every_float_setting_can_be_set_from_the_command_line(flag, setting):
    # a value each one accepts on its own: 2.5 seconds, or for a share one that fits the other shares' defaults
    # (speed-up 0.05 < slow-down 0.20 <= stall 0.50)
    value = FLOAT_VALUES.get(setting, 2.5)
    assert setting_value(config_from(["known.txt", flag, str(value)]), setting) == value


def test_rtypes_flag_reads_several_values():
    assert parse_args(["known.txt", "--resolver-rtypes", "A", "AAAA", "MX"]).resolver_rtypes == ["A", "AAAA", "MX"]


def test_rtypes_flag_with_one_value_is_still_a_list():
    # the config check refuses anything that is not a list
    assert parse_args(["known.txt", "--resolver-rtypes", "AAAA"]).resolver_rtypes == ["AAAA"]


def test_rtypes_flag_needs_at_least_one_value():
    with pytest.raises(SystemExit):
        parse_args(["known.txt", "--resolver-rtypes"])


def test_rtypes_flag_stops_at_the_next_flag():
    args = parse_args(["known.txt", "--resolver-rtypes", "A", "MX", "--resolver-workers", "3"])
    assert args.resolver_rtypes == ["A", "MX"]
    assert args.resolver_workers == 3


def test_rtypes_flag_before_known_path_swallows_it():
    # documents the nargs="+" trap from the help text: known.txt is read as a record type
    with pytest.raises(SystemExit):
        parse_args(["--resolver-rtypes", "A", "MX", "known.txt"])


def test_rtypes_flag_ends_up_in_the_config():
    assert config_from(["known.txt", "--resolver-rtypes", "AAAA", "A"]).huginn.resolver_rtypes == ["AAAA", "A"]


def test_rtypes_flag_beats_json(tmp_path):
    path = write_json(tmp_path, {"resolver_rtypes": ["A", "AAAA", "MX"]})
    assert config_from(["known.txt", "--config", str(path), "--resolver-rtypes", "A"]).huginn.resolver_rtypes == ["A"]


def test_rtypes_from_json_stay_when_the_flag_is_not_given(tmp_path):
    path = write_json(tmp_path, {"resolver_rtypes": ["AAAA"]})
    assert config_from(["known.txt", "--config", str(path)]).huginn.resolver_rtypes == ["AAAA"]


@pytest.mark.parametrize("rtypes", [["MX"], ["A", "FOO"], ["A", "a"]])
def test_bad_rtypes_flag_is_rejected_by_the_config(rtypes):
    with pytest.raises(ValueError, match="resolver_rtypes"):
        config_from(["known.txt", "--resolver-rtypes", *rtypes])


def test_no_resolve_lets_resolver_settings_be_anything():
    config = config_from(["known.txt", "--no-resolve", "--resolver-workers", "0", "--resolver-rtypes", "MX"])
    assert config.resolve is False


def test_no_wildcard_detection_lets_probe_settings_be_anything():
    config = config_from(["known.txt", "--no-wildcard-detection", "--wildcard-probes", "0"])
    assert config.huginn.wildcard_detection is False


def test_resolved_path_flag_pointing_at_a_folder_raises(tmp_path):
    with pytest.raises(ValueError, match="resolved_path"):
        config_from(["known.txt", "--resolved-path", str(tmp_path)])


def test_no_resolve_flag_beats_json(tmp_path):
    path = write_json(tmp_path, {"resolve": True})
    assert config_from(["known.txt", "--config", str(path), "--no-resolve"]).resolve is False


# --- scope flags ---
# these build the config themselves: config_from adds its own --scope at the end

def test_scope_flag_reads_several_values():
    assert parse_args(["known.txt", "--scope", "example.com", "*.shop.example.org"]).scope == ["example.com", "*.shop.example.org"]


def test_scope_exclude_flag_reads_several_values():
    args = parse_args(["known.txt", "--scope-exclude", "corp.example.com", "vpn.example.com"])
    assert args.scope_exclude == ["corp.example.com", "vpn.example.com"]


def test_scope_flags_end_up_cleaned_in_the_config():
    config = build_config(parse_args(["known.txt", "--scope", "*.Example.com", "--scope-exclude", "*.corp.example.com"]))
    assert config.scope == ["example.com"]
    assert config.scope_exclude == ["corp.example.com"]


def test_no_scope_flag_raises_when_resolving():
    with pytest.raises(ValueError, match="scope is required"):
        build_config(parse_args(["known.txt"]))


def test_no_scope_flag_is_fine_with_no_resolve():
    assert build_config(parse_args(["known.txt", "--no-resolve"])).scope is None


def test_scope_flag_beats_json(tmp_path):
    path = write_json(tmp_path, {"scope": ["example.org"]})
    config = build_config(parse_args(["known.txt", "--config", str(path), "--scope", "example.com"]))
    assert config.scope == ["example.com"]


def test_scope_from_json_stays_when_the_flag_is_not_given(tmp_path):
    path = write_json(tmp_path, {"scope": ["example.org"]})
    assert build_config(parse_args(["known.txt", "--config", str(path)])).scope == ["example.org"]


# --- rate flags ---

def test_rate_flags_end_up_in_the_config():
    config = config_from(["known.txt", "--resolver-rate", "10", "--resolver-min-rate", "2"])
    assert (config.huginn.resolver_rate, config.huginn.resolver_min_rate) == (10, 2)


def test_rate_flag_below_min_rate_from_json_raises(tmp_path):
    path = write_json(tmp_path, {"resolver_min_rate": 20})
    with pytest.raises(ValueError, match="resolver_min_rate"):
        config_from(["known.txt", "--config", str(path), "--resolver-rate", "10"])


# --- silent flag ---

@pytest.mark.parametrize("argv, expected", [([], None), (["-s"], True), (["--silent"], True), (["--no-silent"], False)])
def test_silent_flag(argv, expected):
    assert parse_args(["known.txt"] + argv).silent is expected


def test_silent_flag_ends_up_in_the_config():
    assert config_from(["known.txt", "-s"]).silent is True


def test_help_shows_the_short_silent_flag(capsys):
    with pytest.raises(SystemExit):
        parse_args(["--help"])
    assert "-s, --silent" in capsys.readouterr().out



# --- output and verbose (checkpoint J) ---

@pytest.mark.parametrize("argv, output, verbose", [
    ([], None, None), (["--output", "plain"], "plain", None), (["--output", "rich", "-v"], "rich", 1), (["-vv"], None, 2),
    (["-v", "--verbose"], None, 2),
])
def test_output_and_verbose_flags(argv, output, verbose):
    args = parse_args(["known.txt"] + argv)
    assert (args.output, args.verbose) == (output, verbose)


def test_an_unknown_output_style_exits():
    with pytest.raises(SystemExit):
        parse_args(["known.txt"] + ["--output", "fancy"])
