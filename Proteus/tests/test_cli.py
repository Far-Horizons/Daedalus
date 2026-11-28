import dataclasses
import json
import pytest
import ProteusConfig as config_module
from ProteusConfig import ProteusConfig
from ProteusCLI import parse_args, build_config


# Every on/off setting, as (flag, name of the setting). Each one also has a --no- form.
BOOL_FLAGS = [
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
]

# Every setting that takes a whole number.
INT_FLAGS = [
    ("--max-common-words", "max_common_words"),
    ("--max-permutation-words", "max_permutation_words"),
    ("--min-word-occurrence", "min_word_occurrence"),
    ("--numbers-floor", "numbers_floor"),
    ("--numbers-ceiling", "numbers_ceiling"),
    ("--numbers-zero-padding-depth", "numbers_zero_padding_depth"),
]

# Every setting that takes a path.
PATH_FLAGS = [
    ("--common-path", "common_path"),
    ("--gen-domains-path", "gen_domains_path"),
]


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


def config_from(argv):
    # the same two steps main() does
    return build_config(parse_args(argv))


# --- parse_args: the two arguments that are not settings ---

def test_known_path_is_read():
    args = parse_args(["known.txt"])
    assert args.known_path == "known.txt"


def test_known_path_is_required():
    # argparse prints a usage message and exits, which shows up in a test as SystemExit
    with pytest.raises(SystemExit):
        parse_args([])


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
    # fails when a setting is added to ProteusConfig but not to the CLI, or the other way round.
    # An argument that is not a config setting would also make from_json raise a TypeError.
    config_settings = {field.name for field in dataclasses.fields(ProteusConfig)}
    cli_arguments = set(vars(parse_args(["known.txt"])))
    assert cli_arguments - {"cfg_path"} == config_settings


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
    assert config_from(["known.txt"]) == ProteusConfig(known_path="known.txt")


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


def test_zero_is_not_mistaken_for_not_given():
    # 0 is a real value too, for the same reason as False above
    config = config_from(["known.txt", "--max-permutation-words", "0"])
    assert config.max_permutation_words == 0


def test_negative_number_is_read_as_a_value():
    # "-3" starts with a dash like a flag does, but must be taken as the number for --numbers-floor
    assert config_from(["known.txt", "--numbers-floor", "-3"]).numbers_floor == -3


@pytest.mark.parametrize("flag, setting", BOOL_FLAGS)
def test_every_bool_setting_can_be_turned_off_from_the_command_line(flag, setting):
    no_flag = "--no-" + flag[2:]
    assert getattr(config_from(["known.txt", no_flag]), setting) is False


@pytest.mark.parametrize("flag, setting", INT_FLAGS)
def test_every_int_setting_can_be_set_from_the_command_line(flag, setting):
    # 1 is a value every one of these settings accepts on its own
    assert getattr(config_from(["known.txt", flag, "1"]), setting) == 1


@pytest.mark.parametrize("flag, setting", PATH_FLAGS)
def test_every_path_setting_can_be_set_from_the_command_line(tmp_path, flag, setting):
    path = str(tmp_path / "some_file.txt")
    assert getattr(config_from(["known.txt", flag, path]), setting) == path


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
