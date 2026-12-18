import json
import re
import pytest
from Charon.CharonIO import chain_end, read_huginn_result, result_to_json, write_result
from Charon.CharonResults import (CLAIMABLE, EDGE_CASE, NEEDS_REVIEW, NOT_CLAIMABLE, Candidate, CharonResult, Evidence, Finding,
                                  HuginnInput, Kind, Opinion, Record)
from Charon.tests.helpers import a, cname, dangling, entry, huginn_json, wildcard, write_huginn_json

# Every test writes inside tmp_path, so none can ever write into the real Charon/outputs folder.


# --- chain_end ---

def records(*pairs):
    return [Record(owner, "CNAME", value) for owner, value in pairs]


def test_chain_end_follows_every_cname_from_the_name():
    chain = records(("b.example.com", "c.provider.net"), ("a.example.com", "b.example.com"))     # order doesn't matter
    assert chain_end("a.example.com", chain + [Record("c.provider.net", "A", "192.0.2.1")]) == "c.provider.net"


def test_chain_end_without_a_cname_is_none():
    assert chain_end("a.example.com", [Record("a.example.com", "A", "192.0.2.1")]) is None


def test_chain_end_stops_on_a_loop():
    assert chain_end("a.example.com", records(("a.example.com", "b.example.com"), ("b.example.com", "a.example.com"))) == "b.example.com"


# --- reading the candidates ---

def read(tmp_path, **lists):
    return read_huginn_result(write_huginn_json(tmp_path / "resolved.json", **lists))


def test_dangling_names_are_candidates_with_their_chain_and_target(tmp_path):
    result = read(tmp_path, dangling=[dangling("shop.example.com", "gone.provider.net", source="generated")])
    [candidate] = result.candidates
    assert candidate == Candidate(name="shop.example.com", source="generated", kind=Kind.DANGLING,
                                  records=[Record("shop.example.com", "CNAME", "gone.provider.net")], target="gone.provider.net")


def test_a_dangling_wildcard_gives_one_candidate_per_target(tmp_path):
    result = read(tmp_path, wildcards=[wildcard("dwild.example.com", dangling_targets=["one.provider.net", "two.provider.net"]),
                                       wildcard("wild.example.com", ips=["192.0.2.100"])])    # an IP wildcard isn't a candidate
    assert [(c.name, c.source, c.kind, c.target, c.records) for c in result.candidates] == [
        ("*.dwild.example.com", "wildcard", Kind.DANGLING_WILDCARD, "one.provider.net", []),
        ("*.dwild.example.com", "wildcard", Kind.DANGLING_WILDCARD, "two.provider.net", []),
    ]


def test_resolved_names_with_a_cname_chain_are_candidates_at_its_end(tmp_path):
    shop = entry("shop.example.com", cname("shop.example.com", "edge.example.com"), cname("edge.example.com", "bucket.provider.net"),
                 a("bucket.provider.net", "192.0.2.5"))
    plain = entry("www.example.com", a("www.example.com", "192.0.2.1"))     # no CNAME: nothing to take over
    result = read(tmp_path, resolved=[shop, plain])
    [candidate] = result.candidates
    assert (candidate.name, candidate.kind, candidate.target, len(candidate.records)) == ("shop.example.com", Kind.RESOLVES, "bucket.provider.net", 3)


def test_names_without_an_address_but_with_a_chain_are_candidates_too(tmp_path):
    result = read(tmp_path, exist_without_ip=[entry("txt.example.com", cname("txt.example.com", "x.provider.net"))])
    assert [(c.name, c.kind) for c in result.candidates] == [("txt.example.com", Kind.RESOLVES)]


def test_unverified_names_are_only_counted(tmp_path):
    result = read(tmp_path, unverified=[entry("guess.example.com", cname("guess.example.com", "x.provider.net"), source="generated")])
    assert (result.candidates, result.unverified) == ([], 1)


def test_candidates_come_in_a_fixed_order(tmp_path):
    result = read(tmp_path,
                  resolved=[entry("b.example.com", cname("b.example.com", "x.provider.net")),
                            entry("a.example.com", cname("a.example.com", "x.provider.net"))],
                  dangling=[dangling("z.example.com", "gone.provider.net")],
                  wildcards=[wildcard("dwild.example.com", dangling_targets=["nothing.example.com"])])
    assert [c.name for c in result.candidates] == ["z.example.com", "*.dwild.example.com", "a.example.com", "b.example.com"]


def test_the_run_behind_the_file_is_read(tmp_path):
    path = tmp_path / "resolved.json"
    path.write_text(json.dumps(huginn_json(complete=False, stop_reason="interrupted")))
    result = read_huginn_result(path)
    assert (result.path, result.generated_at, result.complete, result.stop_reason) == (str(path), "2026-12-18T10:00:00Z", False, "interrupted")


def test_a_file_that_isnt_json_is_refused_with_a_clear_message(tmp_path):
    path = tmp_path / "resolved.json"
    path.write_text("not json")
    with pytest.raises(ValueError, match="isn't valid JSON.*resolved.json Huginn or Proteus writes"):
        read_huginn_result(path)


@pytest.mark.parametrize("data", [[], {"resolved": []}, {"resolved": [], "exist_without_ip": [], "dangling": [], "wildcards": {}}])
def test_json_that_isnt_a_huginn_result_is_refused(tmp_path, data):
    path = tmp_path / "other.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="doesn't look like the resolved.json"):
        read_huginn_result(path)


def test_a_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_huginn_result(tmp_path / "missing.json")


# --- writing the findings ---

def finding(name, verdict=None, score=None, kind=Kind.DANGLING):
    candidate = Candidate(name=name, source="input", kind=kind, records=[Record(name, "CNAME", "x.provider.net")], target="x.provider.net")
    return Finding(candidate=candidate, verdict=verdict, score=score, evidence=[Evidence("something seen", 30)] if verdict else [])


def charon_result(findings, out_of_scope=0, no_known_service=0, providers=None):
    huginn_input = HuginnInput(path="in/resolved.json", candidates=[], generated_at="2026-12-18T10:00:00Z", complete=True, stop_reason=None, unverified=2)
    return CharonResult(input=huginn_input, findings=findings, out_of_scope=out_of_scope, no_known_service=no_known_service,
                        providers=providers if providers is not None else {"curated": 14, "community": 76})


def test_a_finding_is_written_with_its_candidate_and_verdict():
    found = finding("shop.example.com", CLAIMABLE, 90)
    found.verdict_from, found.next_step = "curated", "Create the bucket."
    found.opinions["curated"] = Opinion(source="curated", verdict=CLAIMABLE, score=90, evidence=[Evidence("something seen", 30)], next_step="Create the bucket.")
    [written] = result_to_json(charon_result([found]))["findings"]
    assert written == {"name": "shop.example.com", "source": "input", "kind": "dangling", "target": "x.provider.net",
                       "verdict": "claimable", "score": 90, "verdict_from": "curated", "disagreement": False, "next_step": "Create the bucket.",
                       "evidence": [{"text": "something seen", "points": 30}],
                       "opinions": {"curated": {"verdict": "claimable", "score": 90, "evidence": [{"text": "something seen", "points": 30}],
                                                "next_step": "Create the bucket."},
                                    "community": None},
                       "chain": [{"owner": "shop.example.com", "rtype": "CNAME", "value": "x.provider.net"}],
                       "providers": {"curated": None, "community": None},
                       "dns": None, "http": None}
    assert list(written)[:5] == ["name", "source", "kind", "target", "verdict"]     # the headline near the top


def test_findings_are_sorted_most_serious_first_then_by_score_then_name():
    # the verdict decides first (decision T8): an edge case scoring 99 still comes after a claimable one scoring 80
    findings = [finding("n.example.com"), finding("c.example.com", NOT_CLAIMABLE, 0), finding("b.example.com", CLAIMABLE, 80),
                finding("a.example.com", CLAIMABLE, 80), finding("d.example.com", CLAIMABLE, 95), finding("e.example.com", EDGE_CASE, 99),
                finding("r.example.com", NEEDS_REVIEW, 10)]
    names = [f["name"] for f in result_to_json(charon_result(findings))["findings"]]
    assert names == ["d.example.com", "a.example.com", "b.example.com", "e.example.com", "r.example.com", "c.example.com", "n.example.com"]


def test_the_summary_counts_every_verdict_and_the_input_is_described():
    data = result_to_json(charon_result([finding("a.example.com", CLAIMABLE, 90), finding("b.example.com"), finding("c.example.com", CLAIMABLE, 85)],
                                        out_of_scope=3, no_known_service=4))
    assert data["summary"] == {"candidates": 3, "claimable": 2, "edge_case": 0, "needs_review": 0, "not_claimable": 0}
    assert data["input"] == {"path": "in/resolved.json", "generated_at": "2026-12-18T10:00:00Z", "complete": True, "stop_reason": None,
                             "out_of_scope": 3, "no_known_service": 4, "unverified_not_checked": 2}
    assert data["providers"] == {"curated": 14, "community": 76}
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", data["generated_at"])
    assert list(data) == ["generated_at", "input", "providers", "summary", "findings"]


def test_write_result_creates_the_folder_and_ends_with_a_newline(tmp_path):
    path = tmp_path / "new" / "takeover.json"
    write_result(charon_result([finding("a.example.com")]), path)
    text = path.read_text()
    assert text.endswith("}\n") and json.loads(text)["summary"]["candidates"] == 1


def test_write_result_with_no_path_writes_nothing(tmp_path):
    write_result(charon_result([]), None)
    assert list(tmp_path.iterdir()) == []


def test_each_list_used_gets_its_own_opinion_and_an_unused_list_none():
    from Charon.CharonResults import Provider, ProviderMatch
    provider = Provider(name="AWS S3", source="curated", cname_patterns=("s3.amazonaws.com",), takeover="http", status="vulnerable",
                        body_patterns=(), http_status=404, how_to_claim="...", sources=("https://example.com/s3",))
    found = finding("shop.example.com")
    found.matches["curated"] = ProviderMatch(provider=provider, host="shop.s3.amazonaws.com", pattern="s3.amazonaws.com")
    [written] = result_to_json(charon_result([found], providers={"curated": 14}))["findings"]
    assert written["providers"] == {"curated": {"service": "AWS S3", "status": "vulnerable", "takeover": "http",
                                                "host": "shop.s3.amazonaws.com", "pattern": "s3.amazonaws.com", "matched_by": "cname"}}


def test_chain_hops_lists_every_name_the_chain_leads_through():
    from Charon.CharonIO import chain_hops
    chain = records(("a.example.com", "b.example.com"), ("b.example.com", "c.provider.net"))
    assert chain_hops("a.example.com", chain) == ["b.example.com", "c.provider.net"]
    assert chain_hops("a.example.com", []) == []


def test_a_disagreement_is_written():
    found = finding("cdn.example.com", "edge_case", 60)
    found.disagreement = True
    [written] = result_to_json(charon_result([found]))["findings"]
    assert written["disagreement"] is True
