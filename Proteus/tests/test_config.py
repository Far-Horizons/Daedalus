import dataclasses
import json
import pathlib
import pytest
import ProteusConfig as config_module
from ProteusConfig import ProteusConfig


# --- defaults ---

# What every setting is when nothing is passed, as documented in ProteusConfig.
# If you change a default on purpose, change it here too.
# max_common_words and the three deep_* settings are None in the class itself;
# the values here are what __post_init__ turns them into.
EXPECTED_DEFAULTS = {
    "max_common_words": 500,
    "harvest_split_hyphens": True,
    "max_permutation_words": 500,
    "common_word_priority": True,
    "min_word_occurrence": None,
    "enable_prepend": True,
    "enable_insert": True,
    "enable_hyphenate": True,
    "enable_concat": True,
    "enable_replace": True,
    "enable_add_numbers": True,
    "enable_replace_numbers": True,
    "deep_all": True,
    "deep_hyphenate": True,
    "deep_concat": True,
    "deep_add_numbers": True,
    "numbers_floor": 0,
    "numbers_ceiling": 9,
    "numbers_zero_padding": True,
    "numbers_zero_padding_depth": 2,
}

# the three path settings are checked separately below
PATH_SETTINGS = {"known_path", "common_path", "gen_domains_path"}


@pytest.mark.parametrize("setting, expected", EXPECTED_DEFAULTS.items())
def test_default_value(setting, expected):
    config = ProteusConfig(known_path="unused")
    assert getattr(config, setting) == expected


def test_every_setting_has_an_expected_default():
    # fails when a setting is added to ProteusConfig without adding its default to the table above
    all_settings = {field.name for field in dataclasses.fields(ProteusConfig)}
    assert set(EXPECTED_DEFAULTS) | PATH_SETTINGS == all_settings


def test_known_path_is_required():
    with pytest.raises(TypeError):
        ProteusConfig()


def test_default_common_path_is_the_shipped_word_list():
    config = ProteusConfig(known_path="unused")
    assert pathlib.Path(config.common_path).is_file()


def test_default_paths_do_not_depend_on_the_current_folder(tmp_path, monkeypatch):
    # both defaults are anchored to the Proteus folder, so running from somewhere else must not move them
    before = ProteusConfig(known_path="unused")
    monkeypatch.chdir(tmp_path)
    after = ProteusConfig(known_path="unused")
    assert after.common_path == before.common_path
    assert after.gen_domains_path == before.gen_domains_path
    assert pathlib.Path(after.gen_domains_path).is_absolute()


# --- enforce_consistency (runs automatically through __post_init__) ---
# These tests only build the config and never call enforce_consistency() themselves,
# so they also fail if __post_init__ stops calling it.

def test_common_words_above_max_raises():
    with pytest.raises(ValueError):
        ProteusConfig(known_path="unused", max_common_words=600, max_permutation_words=500)


def test_common_words_equal_to_max_is_allowed():
    config = ProteusConfig(known_path="unused", max_common_words=500, max_permutation_words=500)
    assert config.max_common_words == 500


def test_common_words_below_max_is_kept():
    config = ProteusConfig(known_path="unused", max_common_words=100, max_permutation_words=500)
    assert config.max_common_words == 100


def test_unset_common_words_is_capped_at_max():
    config = ProteusConfig(known_path="unused", max_common_words=None, max_permutation_words=500)
    assert config.max_common_words == 500


def test_no_limits_stays_unlimited():
    config = ProteusConfig(known_path="unused", max_common_words=None, max_permutation_words=None)
    assert config.max_common_words is None


def test_common_limit_without_max_is_kept():
    config = ProteusConfig(known_path="unused", max_common_words=100, max_permutation_words=None)
    assert config.max_common_words == 100


def test_max_of_zero_caps_common_words_at_zero():
    # 0 is a real limit, not "no limit"; a truthiness check (if max_permutation_words:) would get this wrong
    config = ProteusConfig(known_path="unused", max_permutation_words=0)
    assert config.max_common_words == 0


# --- gen_domains_path check (also part of enforce_consistency) ---

def test_default_gen_domains_path_is_accepted():
    # catches a check that always raises, like is_dir without the brackets
    config = ProteusConfig(known_path="unused")
    assert config.gen_domains_path is not None


def test_gen_domains_path_none_is_accepted():
    # None means "don't write the generated domains to a file"
    config = ProteusConfig(known_path="unused", gen_domains_path=None)
    assert config.gen_domains_path is None


@pytest.mark.parametrize("path", ["", ".", "./", "./.", pathlib.Path(""), pathlib.Path(".")])
def test_gen_domains_path_current_folder_raises(path):
    # every one of these is a spelling of the current folder
    with pytest.raises(ValueError):
        ProteusConfig(known_path="unused", gen_domains_path=path)


def test_gen_domains_path_existing_folder_raises(tmp_path):
    with pytest.raises(ValueError):
        ProteusConfig(known_path="unused", gen_domains_path=tmp_path)


def test_gen_domains_path_existing_folder_as_string_raises(tmp_path):
    with pytest.raises(ValueError):
        ProteusConfig(known_path="unused", gen_domains_path=str(tmp_path))


def test_gen_domains_path_new_file_is_accepted(tmp_path):
    path = tmp_path / "gen_domains.txt"
    config = ProteusConfig(known_path="unused", gen_domains_path=path)
    assert config.gen_domains_path == path


def test_gen_domains_path_existing_file_is_accepted(tmp_path):
    # an existing file gets overwritten, it is not an error
    path = tmp_path / "gen_domains.txt"
    path.write_text("old.example.com\n")
    config = ProteusConfig(known_path="unused", gen_domains_path=path)
    assert config.gen_domains_path == path


def test_gen_domains_path_in_missing_folder_is_accepted(tmp_path):
    # the folder is created when the file is written, so it doesn't have to exist yet
    path = tmp_path / "outputs" / "gen_domains.txt"
    config = ProteusConfig(known_path="unused", gen_domains_path=path)
    assert config.gen_domains_path == path


def test_gen_domains_path_is_not_changed_by_the_check():
    # the check converts to a Path to test it, but must leave the setting itself as it was given
    config = ProteusConfig(known_path="unused", gen_domains_path="gen_domains.txt")
    assert config.gen_domains_path == "gen_domains.txt"


# --- number settings checks (also part of enforce_consistency) ---
# match= checks that the error message names the setting, so a test can't pass because a different check fired

def test_floor_above_ceiling_raises():
    with pytest.raises(ValueError, match="numbers_ceiling"):
        ProteusConfig(known_path="unused", numbers_floor=5, numbers_ceiling=2)


def test_floor_one_above_ceiling_raises():
    # the closest wrong value to the allowed "equal" case below
    with pytest.raises(ValueError, match="numbers_ceiling"):
        ProteusConfig(known_path="unused", numbers_floor=3, numbers_ceiling=2)


def test_floor_equal_to_ceiling_is_accepted():
    # a range of exactly one number is a real choice
    config = ProteusConfig(known_path="unused", numbers_floor=5, numbers_ceiling=5)
    assert (config.numbers_floor, config.numbers_ceiling) == (5, 5)


def test_floor_below_ceiling_is_accepted():
    config = ProteusConfig(known_path="unused", numbers_floor=2, numbers_ceiling=50)
    assert (config.numbers_floor, config.numbers_ceiling) == (2, 50)


def test_floor_above_default_ceiling_raises():
    # only the floor is passed, so it is compared with the default ceiling of 9
    with pytest.raises(ValueError, match="numbers_ceiling"):
        ProteusConfig(known_path="unused", numbers_floor=10)


def test_negative_floor_raises():
    with pytest.raises(ValueError, match="numbers_floor"):
        ProteusConfig(known_path="unused", numbers_floor=-1)


def test_negative_floor_raises_even_below_a_negative_ceiling():
    # -5 to -1 is a valid range as far as "floor not above ceiling" goes, so only the negative check can stop it
    with pytest.raises(ValueError, match="numbers_floor"):
        ProteusConfig(known_path="unused", numbers_floor=-5, numbers_ceiling=-1)


def test_floor_of_zero_is_accepted():
    # 0 is the lowest allowed floor (and the default); "< 0" must not become "<= 0"
    config = ProteusConfig(known_path="unused", numbers_floor=0, numbers_ceiling=3)
    assert config.numbers_floor == 0


def test_negative_ceiling_raises():
    # there is no separate check for the ceiling: it can't be below a floor that is at least 0
    with pytest.raises(ValueError):
        ProteusConfig(known_path="unused", numbers_ceiling=-1)


def test_floor_and_ceiling_both_zero_is_accepted():
    config = ProteusConfig(known_path="unused", numbers_floor=0, numbers_ceiling=0)
    assert (config.numbers_floor, config.numbers_ceiling) == (0, 0)


@pytest.mark.parametrize("depth", [0, -1, -10])
def test_padding_depth_below_one_raises(depth):
    with pytest.raises(ValueError, match="numbers_zero_padding_depth"):
        ProteusConfig(known_path="unused", numbers_zero_padding_depth=depth)


def test_padding_depth_of_one_is_accepted():
    # 1 is the lowest depth that means something: one digit, so no extra zeros
    config = ProteusConfig(known_path="unused", numbers_zero_padding_depth=1)
    assert config.numbers_zero_padding_depth == 1


def test_large_padding_depth_is_accepted():
    config = ProteusConfig(known_path="unused", numbers_zero_padding_depth=6)
    assert config.numbers_zero_padding_depth == 6


@pytest.mark.parametrize("other_setting", [
    {"numbers_zero_padding": False},   # padding is off, so the depth would not even be used
    {"enable_add_numbers": False},     # the only strategy that reads the depth is off
    {"numbers_zero_padding": False, "enable_add_numbers": False},
])
def test_padding_depth_below_one_raises_whatever_the_other_settings_are(other_setting):
    # the depth is judged on its own, so a config can't turn invalid later by flipping an unrelated toggle
    with pytest.raises(ValueError, match="numbers_zero_padding_depth"):
        ProteusConfig(known_path="unused", numbers_zero_padding_depth=0, **other_setting)


def test_padding_depth_error_says_how_to_turn_padding_off():
    # someone who tries depth 0 probably wants no padding, so the message should point at the setting for that
    with pytest.raises(ValueError, match="numbers_zero_padding to False"):
        ProteusConfig(known_path="unused", numbers_zero_padding_depth=0)


# --- configure_depth (deep_all and the deep_* overrides) ---

def test_deep_all_on_by_default():
    config = ProteusConfig(known_path="unused")
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (True, True, True)


def test_deep_all_off_turns_every_depth_off():
    config = ProteusConfig(known_path="unused", deep_all=False)
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (False, False, False)


def test_override_on_while_deep_all_off():
    config = ProteusConfig(known_path="unused", deep_all=False, deep_hyphenate=True)
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (True, False, False)


def test_override_off_while_deep_all_on():
    config = ProteusConfig(known_path="unused", deep_all=True, deep_concat=False)
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (True, False, True)


# --- from_json ---

def write_json(tmp_path, data):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data))
    return path


def test_json_overrides_defaults(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 10, "common_word_priority": False})
    config = ProteusConfig.from_json("known.txt", path)
    assert config.max_permutation_words == 10
    assert config.common_word_priority is False


def test_json_leaves_unlisted_settings_at_default(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 10})
    config = ProteusConfig.from_json("known.txt", path)
    assert config.min_word_occurrence is None
    assert config.enable_prepend is True


def test_json_config_goes_through_post_init(tmp_path):
    # values from JSON must get the same consistency check and depth resolution as values passed directly
    path = write_json(tmp_path, {"max_permutation_words": 10, "deep_all": False})
    config = ProteusConfig.from_json("known.txt", path)
    assert config.max_common_words == 10
    assert config.deep_hyphenate is False


def test_json_inconsistent_values_raise(tmp_path):
    path = write_json(tmp_path, {"max_common_words": 600, "max_permutation_words": 500})
    with pytest.raises(ValueError):
        ProteusConfig.from_json("known.txt", path)


@pytest.mark.parametrize("bad_numbers", [
    {"numbers_floor": 5, "numbers_ceiling": 2},
    {"numbers_floor": -1},
    {"numbers_zero_padding_depth": 0},
])
def test_json_bad_number_settings_raise(tmp_path, bad_numbers):
    # the number checks apply to values from a JSON file just like values passed directly
    path = write_json(tmp_path, bad_numbers)
    with pytest.raises(ValueError):
        ProteusConfig.from_json("known.txt", path)


def test_json_null_gen_domains_path_means_no_output(tmp_path):
    # null in JSON is how a user turns the output file off
    path = write_json(tmp_path, {"gen_domains_path": None})
    config = ProteusConfig.from_json("known.txt", path)
    assert config.gen_domains_path is None


def test_json_empty_gen_domains_path_raises(tmp_path):
    # an empty string is not the same as null: it would point at the current folder
    path = write_json(tmp_path, {"gen_domains_path": ""})
    with pytest.raises(ValueError):
        ProteusConfig.from_json("known.txt", path)


def test_json_unknown_setting_raises(tmp_path):
    # a typo in the JSON (like the old "min_word_occurence") must fail loudly, not be silently ignored
    path = write_json(tmp_path, {"min_word_occurence": 2})
    with pytest.raises(TypeError):
        ProteusConfig.from_json("known.txt", path)


def test_json_sets_known_path(tmp_path):
    path = write_json(tmp_path, {})
    config = ProteusConfig.from_json("known.txt", path)
    assert config.known_path == "known.txt"


def test_malformed_json_raises(tmp_path):
    # a broken config file must stop the run, not quietly fall back to the defaults
    path = tmp_path / "config.json"
    path.write_text('{"max_permutation_words": 10,')
    with pytest.raises(json.JSONDecodeError):
        ProteusConfig.from_json("known.txt", path)


def test_malformed_default_json_raises(tmp_path, monkeypatch):
    # only a MISSING default file is forgiven; a broken one is still an error
    path = tmp_path / "config.json"
    path.write_text("not json at all")
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", path)
    with pytest.raises(json.JSONDecodeError):
        ProteusConfig.from_json("known.txt")


def test_shipped_default_json_gives_a_valid_config():
    # the only test that reads the real proteus_config.json, on purpose:
    # a typo or an inconsistent value in that file would break every normal run
    assert config_module.PROTEUS_CONFIG.is_file()
    ProteusConfig.from_json("known.txt")


def test_missing_explicit_json_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        ProteusConfig.from_json("known.txt", tmp_path / "does_not_exist.json")


# --- from_json with override ---
# Priority, lowest to highest: dataclass defaults, the JSON, the override.

def test_override_beats_json(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 100})
    config = ProteusConfig.from_json("known.txt", path, {"max_permutation_words": 50})
    assert config.max_permutation_words == 50


def test_override_beats_default(tmp_path):
    path = write_json(tmp_path, {})
    config = ProteusConfig.from_json("known.txt", path, {"common_word_priority": False})
    assert config.common_word_priority is False


def test_override_leaves_other_json_settings_alone(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 100, "common_word_priority": False})
    config = ProteusConfig.from_json("known.txt", path, {"max_permutation_words": 50})
    assert config.common_word_priority is False


def test_override_leaves_unlisted_settings_at_default(tmp_path):
    path = write_json(tmp_path, {})
    config = ProteusConfig.from_json("known.txt", path, {"max_permutation_words": 50})
    assert config.enable_prepend is True
    assert config.numbers_ceiling == 9


def test_no_override_and_empty_override_change_nothing(tmp_path):
    path = write_json(tmp_path, {"max_permutation_words": 100})
    plain = ProteusConfig.from_json("known.txt", path)
    assert ProteusConfig.from_json("known.txt", path, None) == plain
    assert ProteusConfig.from_json("known.txt", path, {}) == plain


def test_override_is_applied_before_the_consistency_check(tmp_path):
    # the cap on max_common_words must use the overridden max, not the JSON one.
    # Building the config from JSON first and changing it afterwards would leave this at 100.
    path = write_json(tmp_path, {"max_permutation_words": 100})
    config = ProteusConfig.from_json("known.txt", path, {"max_permutation_words": 50})
    assert config.max_common_words == 50


def test_override_is_applied_before_depth_is_resolved(tmp_path):
    # the deep_* settings must follow the overridden deep_all, not the one from JSON
    path = write_json(tmp_path, {"deep_all": True})
    config = ProteusConfig.from_json("known.txt", path, {"deep_all": False})
    assert (config.deep_hyphenate, config.deep_concat, config.deep_add_numbers) == (False, False, False)


def test_override_that_conflicts_with_json_raises(tmp_path):
    # each source is fine on its own, the combination is not
    path = write_json(tmp_path, {"max_common_words": 100})
    with pytest.raises(ValueError):
        ProteusConfig.from_json("known.txt", path, {"max_permutation_words": 50})


def test_override_floor_above_json_ceiling_raises(tmp_path):
    # each source is fine on its own (the default ceiling is 9), the combination is not
    path = write_json(tmp_path, {"numbers_ceiling": 3})
    with pytest.raises(ValueError, match="numbers_ceiling"):
        ProteusConfig.from_json("known.txt", path, {"numbers_floor": 5})


def test_override_can_repair_a_bad_padding_depth_in_json(tmp_path):
    path = write_json(tmp_path, {"numbers_zero_padding_depth": 0})
    config = ProteusConfig.from_json("known.txt", path, {"numbers_zero_padding_depth": 2})
    assert config.numbers_zero_padding_depth == 2


def test_override_can_repair_an_inconsistent_json(tmp_path):
    # only the combined result is checked, so the JSON is never judged on its own
    path = write_json(tmp_path, {"max_common_words": 600, "max_permutation_words": 500})
    config = ProteusConfig.from_json("known.txt", path, {"max_common_words": 100})
    assert config.max_common_words == 100


def test_override_with_none_sets_the_setting_to_none(tmp_path):
    # from_json applies whatever it is handed; leaving out "not given" values is the caller's job
    path = write_json(tmp_path, {"gen_domains_path": "out.txt"})
    config = ProteusConfig.from_json("known.txt", path, {"gen_domains_path": None})
    assert config.gen_domains_path is None


def test_override_unknown_setting_raises(tmp_path):
    path = write_json(tmp_path, {})
    with pytest.raises(TypeError):
        ProteusConfig.from_json("known.txt", path, {"max_permutation_wordz": 50})


def test_override_is_not_changed_by_from_json(tmp_path):
    # the caller's dictionary must come back as it went in
    path = write_json(tmp_path, {"max_permutation_words": 100, "common_word_priority": False})
    override = {"max_permutation_words": 50}
    ProteusConfig.from_json("known.txt", path, override)
    assert override == {"max_permutation_words": 50}


def test_override_applies_on_top_of_the_default_json(tmp_path, monkeypatch):
    path = write_json(tmp_path, {"max_permutation_words": 100, "common_word_priority": False})
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", path)
    config = ProteusConfig.from_json("known.txt", override={"max_permutation_words": 50})
    assert config.max_permutation_words == 50
    assert config.common_word_priority is False


def test_override_applies_when_default_json_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", tmp_path / "does_not_exist.json")
    config = ProteusConfig.from_json("known.txt", override={"max_permutation_words": 50})
    assert config.max_permutation_words == 50


def test_missing_default_json_falls_back_to_defaults(tmp_path, monkeypatch):
    # point the default config path at a file that doesn't exist, so the real proteus_config.json can't affect this test
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", tmp_path / "does_not_exist.json")
    config = ProteusConfig.from_json("known.txt")
    assert config.max_permutation_words == 500


def test_default_json_is_used_when_no_path_given(tmp_path, monkeypatch):
    path = write_json(tmp_path, {"max_permutation_words": 10})
    monkeypatch.setattr(config_module, "PROTEUS_CONFIG", path)
    config = ProteusConfig.from_json("known.txt")
    assert config.max_permutation_words == 10
