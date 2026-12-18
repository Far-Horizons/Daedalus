import json
import re
from datetime import datetime, timezone, timedelta
import dns.rdatatype
import pytest
from Huginn.HuginnIO import load_names, write_result
from Huginn.HuginnResults import Lie, ResolverResult, ResolvedDomain, FailedQuery, WildcardParent, DNSRecord, NameSource, DanglingDomain

# Every test writes inside tmp_path, so none can ever write into the real Huginn/outputs or Proteus/outputs folder.


# --- load_names ---

def write_lines(path, lines):
    path.write_text("".join(line + "\n" for line in lines))
    return path


def test_load_names_cleans_each_line(tmp_path):
    path = write_lines(tmp_path / "names.txt", ["  API.Example.com  ", "www.example.com.", "", "   ", "api.example.com"])
    assert load_names(path) == {"api.example.com", "www.example.com"}


def test_load_names_keeps_lines_it_cannot_judge(tmp_path):
    # checking names (valid, in scope) is the caller's job, so nothing is dropped here
    path = write_lines(tmp_path / "names.txt", ["not a domain", "other.org"])
    assert load_names(path) == {"not a domain", "other.org"}


def test_load_names_of_an_empty_file(tmp_path):
    assert load_names(write_lines(tmp_path / "names.txt", [])) == set()


def test_load_names_of_a_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_names(tmp_path / "missing.txt")


# --- write_result ---

A = dns.rdatatype.RdataType.A
AAAA = dns.rdatatype.RdataType.AAAA
CNAME = dns.rdatatype.RdataType.CNAME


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
        gone=["old.example.com", "legacy-api.example.com"],
        liars=[Lie("198.51.100.7", "old.example.com", "doesn't exist"), Lie("192.0.2.53", "ghost.example.com", "exists")],   # sorted when written
    )


def write_and_read(tmp_path, result):
    path = tmp_path / "resolved.json"
    write_result(result, path)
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
        "gone": ["legacy-api.example.com", "old.example.com"],
        "failed": [{"name": "slow.example.com", "source": "input", "rtype": "AAAA", "fails": 3}],
        "wildcards": [{"name": "dev.example.com", "ips": ["192.0.2.1", "192.0.2.9"], "dangling_targets": [], "rejected": 412},
                      {"name": "old.example.com", "ips": [], "dangling_targets": ["gone.azurewebsites.net"], "rejected": 7}],
        "unknown_parents": ["slow.example.com"],
        "unverified": [{"name": "app.slow.example.com", "source": "generated",
                        "records": [{"owner": "app.slow.example.com", "rtype": "A", "value": "192.0.2.1"}]}],
        "liars": [{"server": "192.0.2.53", "name": "ghost.example.com", "claim": "exists"},
                  {"server": "198.51.100.7", "name": "old.example.com", "claim": "doesn't exist"}],
    }


def test_resolver_result_keys_in_agreed_order(tmp_path):
    data = write_and_read(tmp_path, full_result())
    assert list(data) == ["generated_at", "complete", "stop_reason", "unchecked", "resolved", "exist_without_ip", "dangling", "gone",
                          "failed", "wildcards", "unknown_parents", "unverified", "liars"]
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
                                  "resolved": [], "exist_without_ip": [], "dangling": [], "gone": [], "failed": [], "wildcards": [],
                                  "unknown_parents": [], "unverified": [], "liars": []}


def test_resolver_result_creates_missing_folders(tmp_path):
    path = tmp_path / "deeper" / "still" / "resolved.json"
    write_result(full_result(), path)
    assert json.loads(path.read_text())["resolved"]


def test_resolver_result_accepts_a_string_path(tmp_path):
    path = tmp_path / "resolved.json"
    write_result(full_result(), str(path))
    assert path.exists()


def test_resolver_result_second_run_replaces_the_first(tmp_path):
    path = tmp_path / "resolved.json"
    write_result(full_result(), path)
    write_result(ResolverResult(resolved=[], exist_without_ip=[], wildcards={}, failed=[]), path)
    assert json.loads(path.read_text())["resolved"] == []


def test_resolver_result_ends_with_a_newline(tmp_path):
    path = tmp_path / "resolved.json"
    write_result(full_result(), path)
    assert path.read_text().endswith("}\n")


def test_resolver_result_path_none_writes_nothing(tmp_path, monkeypatch):
    # run from an empty folder, so a file written to any relative path would show up
    monkeypatch.chdir(tmp_path)
    write_result(full_result(), None)
    assert list(tmp_path.iterdir()) == []


# --- a stopped run ---

from Huginn.HuginnResults import StopReason


@pytest.mark.parametrize("reason, text", [(StopReason.STALLED, "stalled"), (StopReason.INTERRUPTED, "interrupted")])
def test_resolver_result_of_a_stopped_run(tmp_path, reason, text):
    result = full_result()
    result.complete, result.stop_reason, result.unchecked = False, reason, 8113
    data = write_and_read(tmp_path, result)
    assert (data["complete"], data["stop_reason"], data["unchecked"]) == (False, text, 8113)
    assert len(data["resolved"]) == 2       # what was found is still written


# --- load_resolver_list and file_age_days ---

from Huginn.HuginnIO import load_resolver_list, file_age_days
import os
import time


def test_load_resolver_list_reads_addresses_and_counts_the_rest(tmp_path):
    path = write_lines(tmp_path / "resolvers.txt", [
        "# public resolvers", "8.8.8.8", "  1.1.1.1  ", "", "2606:4700:4700::1111", "9.9.9.9 # Quad9",
        "not-an-ip", "dns.example.com", "8.8.8.8", "300.1.1.1",
    ])
    assert load_resolver_list(path) == (["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "9.9.9.9"], 3)


def test_load_resolver_list_writes_ipv6_the_standard_way(tmp_path):
    path = write_lines(tmp_path / "resolvers.txt", ["2001:DB8:0:0::53"])
    assert load_resolver_list(path) == (["2001:db8::53"], 0)


def test_file_age_days(tmp_path):
    path = write_lines(tmp_path / "resolvers.txt", ["8.8.8.8"])
    three_days_ago = time.time() - 3 * 86400
    os.utime(path, (three_days_ago, three_days_ago))
    assert round(file_age_days(path), 2) == 3.0
