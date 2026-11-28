import pytest
from ProteusConfig import ProteusConfig
from ProteusIO import ProteusIO


def make_io(tmp_path, known_lines=None, common_lines=None, common_max_count=None, max_permutation_words=500):
    # tmp_path is a fresh, empty folder that pytest creates for each test
    known_file = tmp_path / "known.txt"
    common_file = tmp_path / "common.txt"
    known_file.write_text("\n".join(known_lines or []) + "\n")
    common_file.write_text("\n".join(common_lines or []) + "\n")

    config = ProteusConfig(
        known_path=known_file,
        common_path=common_file,
        max_common_words=common_max_count,
        # passed explicitly: with a max set, enforce_consistency turns an unset common_max_count into that max
        max_permutation_words=max_permutation_words,
    )
    return ProteusIO(config)


# --- load_known ---

def test_known_strips_and_lowercases(tmp_path):
    io = make_io(tmp_path, known_lines=["  API.Example.com  ", "dev.example.com"])
    assert io.load_known() == ["api.example.com", "dev.example.com"]


def test_known_skips_blank_lines(tmp_path):
    io = make_io(tmp_path, known_lines=["api.example.com", "", "   ", "dev.example.com"])
    assert io.load_known() == ["api.example.com", "dev.example.com"]


def test_known_removes_duplicates(tmp_path):
    io = make_io(tmp_path, known_lines=["api.example.com", "API.example.com"])
    assert io.load_known() == ["api.example.com"]


def test_known_does_not_validate(tmp_path):
    # validation is the harvester's job; IO must not drop lines the harvester
    # would accept after normalising (like a trailing dot)
    io = make_io(tmp_path, known_lines=["example.com.", "foo_bar"])
    assert io.load_known() == ["example.com.", "foo_bar"]


def test_known_keeps_file_order(tmp_path):
    io = make_io(tmp_path, known_lines=["zeta.example.com", "alpha.example.com", "mid.example.com"])
    assert io.load_known() == ["zeta.example.com", "alpha.example.com", "mid.example.com"]


# --- load_common ---

def test_common_filters_by_pattern(tmp_path):
    io = make_io(tmp_path, common_lines=["api", "dev-test", "foo_bar", "a.b", "-bad", "bad-"])
    assert io.load_common() == ["api", "dev-test"]


def test_common_skips_blank_lines(tmp_path):
    io = make_io(tmp_path, common_lines=["api", "", "   ", "dev"])
    assert io.load_common() == ["api", "dev"]


def test_common_no_limit_loads_everything(tmp_path):
    # both limits off, otherwise max_common_words silently becomes max_permutation_words
    io = make_io(tmp_path, common_lines=["a", "b", "c", "d"], common_max_count=None, max_permutation_words=None)
    assert io.config.max_common_words is None
    assert io.load_common() == ["a", "b", "c", "d"]


def test_common_limit_of_zero_loads_nothing(tmp_path):
    # 0 is a real limit, not "no limit"; a truthiness check (if line_limit:) would load everything
    io = make_io(tmp_path, common_lines=["a", "b"], common_max_count=0, max_permutation_words=0)
    assert io.load_common() == []


def test_common_limit(tmp_path):
    io = make_io(tmp_path, common_lines=["a", "b", "c", "d"], common_max_count=2)
    assert io.load_common() == ["a", "b"]


def test_common_limit_ignores_skipped_lines(tmp_path):
    # blank, invalid and duplicate lines must not use up the limit
    io = make_io(tmp_path, common_lines=["a", "", "foo_bar", "a", "b", "c"], common_max_count=2)
    assert io.load_common() == ["a", "b"]


def test_common_keeps_file_order(tmp_path):
    # the file is ordered most common first, so that order must survive loading
    io = make_io(tmp_path, common_lines=["www", "api", "mail", "dev"])
    assert io.load_common() == ["www", "api", "mail", "dev"]


def test_common_duplicate_keeps_first_position(tmp_path):
    io = make_io(tmp_path, common_lines=["www", "api", "www", "dev"])
    assert io.load_common() == ["www", "api", "dev"]


def test_common_limit_keeps_top_of_file(tmp_path):
    # not alphabetical on purpose: the limit must keep the first lines, not the "smallest"
    io = make_io(tmp_path, common_lines=["www", "mail", "api", "dev"], common_max_count=2)
    assert io.load_common() == ["www", "mail"]


# --- errors ---

def test_missing_file_raises(tmp_path):
    config = ProteusConfig(known_path=tmp_path / "does_not_exist.txt")
    with pytest.raises(FileNotFoundError):
        ProteusIO(config).load_known()


def test_missing_common_file_raises(tmp_path):
    config = ProteusConfig(known_path=tmp_path / "known.txt", common_path=tmp_path / "does_not_exist.txt")
    with pytest.raises(FileNotFoundError):
        ProteusIO(config).load_common()


# --- _write_lines ---

def test_write_lines_puts_each_line_on_its_own_line(tmp_path):
    path = tmp_path / "out.txt"
    ProteusIO._write_lines(path, ["a.example.com", "b.example.com"])
    # every line ends with a newline, including the last one
    assert path.read_text() == "a.example.com\nb.example.com\n"


def test_write_lines_keeps_the_order_it_is_given(tmp_path):
    path = tmp_path / "out.txt"
    ProteusIO._write_lines(path, ["zeta", "alpha", "mid"])
    assert path.read_text() == "zeta\nalpha\nmid\n"


def test_write_lines_accepts_a_generator(tmp_path):
    # the hint is Iterable, so anything that can be looped over once must work
    path = tmp_path / "out.txt"
    ProteusIO._write_lines(path, (word for word in ["a", "b"]))
    assert path.read_text() == "a\nb\n"


def test_write_lines_with_nothing_to_write_makes_an_empty_file(tmp_path):
    path = tmp_path / "out.txt"
    ProteusIO._write_lines(path, [])
    assert path.read_text() == ""


def test_write_lines_accepts_a_string_path(tmp_path):
    path = tmp_path / "out.txt"
    ProteusIO._write_lines(str(path), ["a"])
    assert path.read_text() == "a\n"


def test_write_lines_creates_missing_folders(tmp_path):
    path = tmp_path / "outputs" / "example" / "out.txt"
    ProteusIO._write_lines(path, ["a"])
    assert path.read_text() == "a\n"


def test_write_lines_works_when_the_folder_already_exists(tmp_path):
    # mkdir without exist_ok=True would raise on every run after the first
    path = tmp_path / "outputs" / "out.txt"
    ProteusIO._write_lines(path, ["a"])
    ProteusIO._write_lines(path, ["b"])
    assert path.read_text() == "b\n"


def test_write_lines_overwrites_an_existing_file(tmp_path):
    path = tmp_path / "out.txt"
    path.write_text("old.example.com\nolder.example.com\n")
    ProteusIO._write_lines(path, ["new.example.com"])
    assert path.read_text() == "new.example.com\n"


def test_write_lines_bare_file_name_lands_in_the_current_folder(tmp_path, monkeypatch):
    # a path without a folder has "." as its parent, which must not trip up the mkdir
    monkeypatch.chdir(tmp_path)
    ProteusIO._write_lines("out.txt", ["a"])
    assert (tmp_path / "out.txt").read_text() == "a\n"


def test_write_lines_output_can_be_read_back(tmp_path):
    path = tmp_path / "out.txt"
    ProteusIO._write_lines(path, ["a.example.com", "b.example.com"])
    assert ProteusIO._load_lines(path) == ["a.example.com", "b.example.com"]


# --- write_generated_domains ---

def make_write_io(gen_domains_path):
    # always given an explicit path, so these tests can never write into the real Proteus/outputs folder
    return ProteusIO(ProteusConfig(known_path="unused", gen_domains_path=gen_domains_path))


def test_generated_domains_are_all_written(tmp_path):
    path = tmp_path / "gen_domains.txt"
    domains = {"dev.example.com", "api.example.com", "dev-api.example.com"}
    make_write_io(path).write_generated_domains(domains)
    # a set has no order, so compare the lines as a sorted list: this still catches missing and duplicated lines
    assert sorted(path.read_text().splitlines()) == sorted(domains)


def test_generated_domains_go_to_the_configured_path(tmp_path):
    path = tmp_path / "custom" / "candidates.txt"
    make_write_io(path).write_generated_domains({"dev.example.com"})
    assert path.read_text() == "dev.example.com\n"


def test_generated_domains_accepts_a_string_path(tmp_path):
    # a path that comes from the JSON config is a plain string
    path = tmp_path / "gen_domains.txt"
    make_write_io(str(path)).write_generated_domains({"dev.example.com"})
    assert path.read_text() == "dev.example.com\n"


def test_generated_domains_path_none_writes_nothing(tmp_path, monkeypatch):
    # run from an empty folder, so a file written to any relative path would show up
    monkeypatch.chdir(tmp_path)
    make_write_io(None).write_generated_domains({"dev.example.com"})
    assert list(tmp_path.iterdir()) == []


def test_generated_domains_empty_set_makes_an_empty_file(tmp_path):
    path = tmp_path / "gen_domains.txt"
    make_write_io(path).write_generated_domains(set())
    assert path.read_text() == ""


def test_generated_domains_second_run_replaces_the_first(tmp_path):
    path = tmp_path / "gen_domains.txt"
    io = make_write_io(path)
    io.write_generated_domains({"first.example.com"})
    io.write_generated_domains({"second.example.com"})
    assert path.read_text() == "second.example.com\n"
