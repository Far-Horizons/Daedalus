import json
import re
from datetime import datetime, timezone, timedelta
import dns.rdatatype
import pytest
from ProteusConfig import ProteusConfig
from ProteusIO import ProteusIO
from ProteusResults import ResolverResult, ResolvedDomain, FailedQuery, WildcardParent, DNSRecord, NameSource, DanglingDomain

# Configs in this file use resolve=False: resolving needs a scope, and nothing here resolves.


def make_io(tmp_path, known_lines=None, common_lines=None, max_common_words=None, max_permutation_words=500):
    # tmp_path is a fresh, empty folder that pytest creates for each test
    known_file = tmp_path / "known.txt"
    common_file = tmp_path / "common.txt"
    known_file.write_text("\n".join(known_lines or []) + "\n")
    common_file.write_text("\n".join(common_lines or []) + "\n")

    config = ProteusConfig(
        resolve=False, known_path=known_file,
        common_path=common_file,
        max_common_words=max_common_words,
        # passed explicitly: with a max set, enforce_consistency turns an unset max_common_words into that max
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


def test_common_strips_and_lowercases_before_filtering(tmp_path):
    # "WWW" only matches the label pattern after lowercasing, so the clean-up has to come first
    io = make_io(tmp_path, common_lines=["  WWW  ", "Api"])
    assert io.load_common() == ["www", "api"]


def test_common_removes_duplicates(tmp_path):
    io = make_io(tmp_path, common_lines=["www", "WWW", "api"])
    assert io.load_common() == ["www", "api"]


def test_common_skips_blank_lines(tmp_path):
    io = make_io(tmp_path, common_lines=["api", "", "   ", "dev"])
    assert io.load_common() == ["api", "dev"]


def test_common_no_limit_loads_everything(tmp_path):
    # both limits off, otherwise max_common_words silently becomes max_permutation_words
    io = make_io(tmp_path, common_lines=["a", "b", "c", "d"], max_common_words=None, max_permutation_words=None)
    assert io.config.max_common_words is None
    assert io.load_common() == ["a", "b", "c", "d"]


def test_common_limit_of_zero_loads_nothing(tmp_path):
    # 0 is a real limit, not "no limit"; a truthiness check (if line_limit:) would load everything
    io = make_io(tmp_path, common_lines=["a", "b"], max_common_words=0, max_permutation_words=0)
    assert io.load_common() == []


def test_common_limit(tmp_path):
    io = make_io(tmp_path, common_lines=["a", "b", "c", "d"], max_common_words=2)
    assert io.load_common() == ["a", "b"]


def test_common_limit_ignores_skipped_lines(tmp_path):
    # blank, invalid and duplicate lines must not use up the limit
    io = make_io(tmp_path, common_lines=["a", "", "foo_bar", "a", "b", "c"], max_common_words=2)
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
    io = make_io(tmp_path, common_lines=["www", "mail", "api", "dev"], max_common_words=2)
    assert io.load_common() == ["www", "mail"]


def test_shipped_common_word_list_loads_completely():
    # the real common_words/most_common.txt: every line must be a usable word.
    # A line that is not a valid label, or a repeated word, would be dropped without any warning.
    config = ProteusConfig(resolve=False, known_path="unused", max_permutation_words=None)
    words = ProteusIO(config).load_common()
    with open(config.common_path) as f:
        lines_in_file = [line for line in f if line.strip()]
    assert len(words) > 0
    assert len(words) == len(lines_in_file)


def test_empty_files_load_as_empty_lists(tmp_path):
    io = make_io(tmp_path, known_lines=[], common_lines=[])
    assert io.load_known() == []
    assert io.load_common() == []


def test_file_without_final_newline_keeps_its_last_line(tmp_path):
    io = make_io(tmp_path)
    (tmp_path / "known.txt").write_text("api.example.com\ndev.example.com")
    assert io.load_known() == ["api.example.com", "dev.example.com"]


def test_windows_line_endings_are_stripped(tmp_path):
    # written as bytes so the \r\n really ends up in the file
    io = make_io(tmp_path)
    (tmp_path / "known.txt").write_bytes(b"api.example.com\r\ndev.example.com\r\n")
    assert io.load_known() == ["api.example.com", "dev.example.com"]


# --- errors ---

def test_missing_file_raises(tmp_path):
    config = ProteusConfig(resolve=False, known_path=tmp_path / "does_not_exist.txt")
    with pytest.raises(FileNotFoundError):
        ProteusIO(config).load_known()


def test_missing_common_file_raises(tmp_path):
    config = ProteusConfig(resolve=False, known_path=tmp_path / "known.txt", common_path=tmp_path / "does_not_exist.txt")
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
    return ProteusIO(ProteusConfig(resolve=False, known_path="unused", gen_domains_path=gen_domains_path))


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


def test_generated_domains_accepts_a_list(tmp_path):
    # the hint is Iterable, so a sorted list of domains must work as well as a set
    path = tmp_path / "gen_domains.txt"
    make_write_io(path).write_generated_domains(["b.example.com", "a.example.com"])
    assert path.read_text() == "b.example.com\na.example.com\n"


def test_generated_domains_second_run_replaces_the_first(tmp_path):
    path = tmp_path / "gen_domains.txt"
    io = make_write_io(path)
    io.write_generated_domains({"first.example.com"})
    io.write_generated_domains({"second.example.com"})
    assert path.read_text() == "second.example.com\n"


# --- write_resolver_result ---

A = dns.rdatatype.RdataType.A
AAAA = dns.rdatatype.RdataType.AAAA
CNAME = dns.rdatatype.RdataType.CNAME


def make_result_io(resolved_path):
    # always given an explicit path, so these tests can never write into the real Proteus/outputs folder
    return ProteusIO(ProteusConfig(resolve=False, known_path="unused", resolved_path=resolved_path))


def domain(name, source=NameSource.GENERATED, records=None):
    if records is None:
        records = [DNSRecord(owner=name, rtype=A, value="192.0.2.1")]
    return ResolvedDomain(name=name, source=source, records=records)


def full_result():
    # one of everything, including a wildcard: its ips set is what makes a plain json.dumps crash
    return ResolverResult(
        resolved=[
            domain("shop.example.com", records=[
                DNSRecord(owner="shop.example.com", rtype=CNAME, value="shops.myshopify.com"),
                DNSRecord(owner="shops.myshopify.com", rtype=A, value="203.0.113.7"),
            ]),
            domain("api.example.com", source=NameSource.INPUT, records=[
                DNSRecord(owner="api.example.com", rtype=AAAA, value="2001:db8::1"),
            ]),
        ],
        exist_without_ip=[domain("eu.example.com", source=NameSource.INFERRED, records=[])],
        failed=[FailedQuery(name="slow.example.com", source=NameSource.INPUT, rtype=AAAA, fails=3)],
        wildcards={"dev.example.com": WildcardParent(name="dev.example.com", ips={"192.0.2.9", "192.0.2.1"}, rejected=412),
                   "old.example.com": WildcardParent(name="old.example.com", ips=set(), rejected=7,
                                                     dangling_targets={"gone.azurewebsites.net"})},
        dangling=[DanglingDomain(name="legacy.example.com", source=NameSource.INPUT,
                                 records=[DNSRecord(owner="legacy.example.com", rtype=CNAME, value="legacy-app.azurewebsites.net")],
                                 target="legacy-app.azurewebsites.net")],
        unknown_parents={"slow.example.com"},
        unverified=[domain("app.slow.example.com")],
    )


def write_and_read(tmp_path, result):
    path = tmp_path / "resolved.json"
    make_result_io(path).write_resolver_result(result)
    return json.loads(path.read_text())


def without_time(data):
    return {key: value for key, value in data.items() if key != "generated_at"}


def test_resolver_result_full_shape(tmp_path):
    data = write_and_read(tmp_path, full_result())
    assert without_time(data) == {
        "complete": True,
        "stop_reason": None,
        "unchecked": 0,
        "resolved": [
            {"name": "api.example.com", "source": "input",
             "records": [{"owner": "api.example.com", "rtype": "AAAA", "value": "2001:db8::1"}]},
            {"name": "shop.example.com", "source": "generated",
             "records": [{"owner": "shop.example.com", "rtype": "CNAME", "value": "shops.myshopify.com"},
                         {"owner": "shops.myshopify.com", "rtype": "A", "value": "203.0.113.7"}]},
        ],
        "exist_without_ip": [{"name": "eu.example.com", "source": "inferred", "records": []}],
        "dangling": [{"name": "legacy.example.com", "source": "input",
                      "records": [{"owner": "legacy.example.com", "rtype": "CNAME", "value": "legacy-app.azurewebsites.net"}],
                      "target": "legacy-app.azurewebsites.net"}],
        "failed": [{"name": "slow.example.com", "source": "input", "rtype": "AAAA", "fails": 3}],
        "wildcards": [{"name": "dev.example.com", "ips": ["192.0.2.1", "192.0.2.9"], "dangling_targets": [], "rejected": 412},
                      {"name": "old.example.com", "ips": [], "dangling_targets": ["gone.azurewebsites.net"], "rejected": 7}],
        "unknown_parents": ["slow.example.com"],
        "unverified": [{"name": "app.slow.example.com", "source": "generated",
                        "records": [{"owner": "app.slow.example.com", "rtype": "A", "value": "192.0.2.1"}]}],
    }


def test_resolver_result_keys_in_agreed_order(tmp_path):
    data = write_and_read(tmp_path, full_result())
    assert list(data) == ["generated_at", "complete", "stop_reason", "unchecked", "resolved", "exist_without_ip", "dangling", "failed",
                          "wildcards", "unknown_parents", "unverified"]
    assert list(data["dangling"][0]) == ["name", "source", "records", "target"]
    assert list(data["wildcards"][0]) == ["name", "ips", "dangling_targets", "rejected"]


def test_resolver_result_rtype_is_text_not_a_number(tmp_path):
    # RdataType is an integer enum: without conversion json writes A as 1
    data = write_and_read(tmp_path, full_result())
    rtypes = [r["rtype"] for d in data["resolved"] for r in d["records"]] + [f["rtype"] for f in data["failed"]]
    assert rtypes == ["AAAA", "CNAME", "A", "AAAA"]


def test_resolver_result_keeps_the_cname_chain_order(tmp_path):
    # sorting is only for lists of names; inside a name the records keep their order, so the chain reads top to bottom
    data = write_and_read(tmp_path, full_result())
    shop = next(d for d in data["resolved"] if d["name"] == "shop.example.com")
    assert [r["rtype"] for r in shop["records"]] == ["CNAME", "A"]


def test_resolver_result_lists_are_sorted(tmp_path):
    result = ResolverResult(
        resolved=[domain("c.example.com"), domain("a.example.com"), domain("b.example.com")],
        exist_without_ip=[domain("z.example.com", records=[]), domain("y.example.com", records=[])],
        failed=[FailedQuery(name="b.example.com", source=NameSource.GENERATED, rtype=AAAA, fails=3),
                FailedQuery(name="b.example.com", source=NameSource.GENERATED, rtype=A, fails=3),
                FailedQuery(name="a.example.com", source=NameSource.GENERATED, rtype=AAAA, fails=3)],
        wildcards={"y.example.com": WildcardParent(name="y.example.com", ips={"192.0.2.2", "192.0.2.1"}, rejected=1),
                   "x.example.com": WildcardParent(name="x.example.com", ips={"192.0.2.1"}, rejected=1,
                                                   dangling_targets={"z.gone.test", "a.gone.test", "m.gone.test"})},
        unknown_parents={"q.example.com", "p.example.com", "r.example.com"},
        dangling=[DanglingDomain(name=n, source=NameSource.GENERATED, records=[], target="gone.test") for n in ("d2.example.com", "d1.example.com")],
        unverified=[domain("b.q.example.com"), domain("a.q.example.com")],
    )
    data = write_and_read(tmp_path, result)
    assert [d["name"] for d in data["resolved"]] == ["a.example.com", "b.example.com", "c.example.com"]
    assert [d["name"] for d in data["exist_without_ip"]] == ["y.example.com", "z.example.com"]
    assert [(f["name"], f["rtype"]) for f in data["failed"]] == [("a.example.com", "AAAA"), ("b.example.com", "A"), ("b.example.com", "AAAA")]
    assert [w["name"] for w in data["wildcards"]] == ["x.example.com", "y.example.com"]
    assert data["wildcards"][1]["ips"] == ["192.0.2.1", "192.0.2.2"]
    assert data["wildcards"][0]["dangling_targets"] == ["a.gone.test", "m.gone.test", "z.gone.test"]
    assert data["unknown_parents"] == ["p.example.com", "q.example.com", "r.example.com"]
    assert [d["name"] for d in data["dangling"]] == ["d1.example.com", "d2.example.com"]
    assert [d["name"] for d in data["unverified"]] == ["a.q.example.com", "b.q.example.com"]


def test_resolver_result_same_result_in_another_order_gives_the_same_file(tmp_path):
    first = full_result()
    second = full_result()
    second.resolved.reverse()
    second.wildcards = dict(reversed(list(second.wildcards.items())))
    second.unverified.append(domain("other.slow.example.com"))
    first.unverified.insert(0, domain("other.slow.example.com"))
    assert without_time(write_and_read(tmp_path, first)) == without_time(write_and_read(tmp_path, second))


def test_resolver_result_does_not_change_the_result(tmp_path):
    # other tools get the Python objects back from run(): writing must not sort or convert them in place
    result = full_result()
    write_and_read(tmp_path, result)
    assert result == full_result()


def test_resolver_result_generated_at_is_utc_now(tmp_path):
    before = datetime.now(timezone.utc).replace(microsecond=0)
    data = write_and_read(tmp_path, full_result())
    after = datetime.now(timezone.utc)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", data["generated_at"])
    written = datetime.strptime(data["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert before <= written <= after + timedelta(seconds=1)


def test_resolver_result_empty_result(tmp_path):
    data = write_and_read(tmp_path, ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[]))
    assert without_time(data) == {"complete": True, "stop_reason": None, "unchecked": 0,
                                  "resolved": [], "exist_without_ip": [], "dangling": [], "failed": [], "wildcards": [],
                                  "unknown_parents": [], "unverified": []}


def test_resolver_result_creates_missing_folders(tmp_path):
    path = tmp_path / "deeper" / "still" / "resolved.json"
    make_result_io(path).write_resolver_result(full_result())
    assert json.loads(path.read_text())["resolved"]


def test_resolver_result_accepts_a_string_path(tmp_path):
    path = tmp_path / "resolved.json"
    make_result_io(str(path)).write_resolver_result(full_result())
    assert path.exists()


def test_resolver_result_second_run_replaces_the_first(tmp_path):
    path = tmp_path / "resolved.json"
    io = make_result_io(path)
    io.write_resolver_result(full_result())
    io.write_resolver_result(ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[]))
    assert json.loads(path.read_text())["resolved"] == []


def test_resolver_result_ends_with_a_newline(tmp_path):
    path = tmp_path / "resolved.json"
    make_result_io(path).write_resolver_result(full_result())
    assert path.read_text().endswith("}\n")


def test_resolver_result_path_none_writes_nothing(tmp_path, monkeypatch):
    # run from an empty folder, so a file written to any relative path would show up
    monkeypatch.chdir(tmp_path)
    make_result_io(None).write_resolver_result(full_result())
    assert list(tmp_path.iterdir()) == []


# --- a stopped run ---

from ProteusResults import StopReason


@pytest.mark.parametrize("reason, text", [(StopReason.STALLED, "stalled"), (StopReason.INTERRUPTED, "interrupted")])
def test_resolver_result_of_a_stopped_run(tmp_path, reason, text):
    result = full_result()
    result.complete, result.stop_reason, result.unchecked = False, reason, 8113
    data = write_and_read(tmp_path, result)
    assert (data["complete"], data["stop_reason"], data["unchecked"]) == (False, text, 8113)
    assert len(data["resolved"]) == 2       # what was found is still written
