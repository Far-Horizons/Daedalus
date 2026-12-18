import re
import pytest
from Charon.CharonJudge import POINTS, judge
from Charon.CharonResults import (Candidate, DnsCheck, Finding, HttpResult, Kind, Provider, ProviderMatch, Record)

# The judge only reads what the checks found, so every test builds a finding by hand: nothing is sent.


def provider(name="AWS S3", status="vulnerable", takeover="http", source="curated", how="Create the bucket."):
    return Provider(name=name, source=source, cname_patterns=("provider.net",), takeover=takeover, status=status,
                    body_patterns=(re.compile("NoSuchBucket"),), http_status=None, how_to_claim=how if source == "curated" else None,
                    sources=("https://github.com/EdOverflow/can-i-take-over-xyz/issues/36",))


def match(p, by="cname"):
    return ProviderMatch(provider=p, host="x.provider.net", pattern="provider.net" if by == "cname" else None, matched_by=by)


def dangling(target="x.provider.net", dns=None, matches=None, kind=Kind.DANGLING):
    name = "*.dwild.example.com" if kind == Kind.DANGLING_WILDCARD else "shop.example.com"
    candidate = Candidate(name=name, source="input", kind=kind, records=[] if kind == Kind.DANGLING_WILDCARD else [Record(name, "CNAME", target)], target=target)
    return Finding(candidate=candidate, matches=matches or {}, dns=dns)


def dns(target="nxdomain", domain="provider.net", status="registered", own_zone=False, rdap=None):
    return DnsCheck(target=target, domain=domain, domain_status=status, own_zone=own_zone, rdap=rdap)


def resolves(matches, http):
    candidate = Candidate(name="shop.example.com", source="input", kind=Kind.RESOLVES, records=[Record("shop.example.com", "CNAME", "x.provider.net")],
                          target="x.provider.net")
    return Finding(candidate=candidate, matches=matches, http=http)


def page(url="https://shop.example.com/", status=404, curated=None, community=None, tls=None):
    return HttpResult(url=url, status=status, tls_error=tls, matched={"curated": curated, "community": community})


def judged(finding, sources=("curated", "community")):
    judge(finding, list(sources))
    return finding


def points(finding):
    return [e.points for e in finding.evidence]


# --- dangling: the rules in order ---

def test_a_target_in_the_own_zone_is_not_claimable_whatever_else():
    found = judged(dangling(target="gone.example.com", dns=dns(own_zone=True, status=None), matches={"curated": match(provider(takeover="nxdomain"))}))
    assert (found.verdict, found.score) == ("not_claimable", 0)
    assert "own zone" in found.evidence[0].text and "broken record" in found.next_step


def test_a_target_that_failed_to_recheck_needs_review():
    found = judged(dangling(dns=dns(target="failed", status=None)))
    assert (found.verdict, found.score, found.verdict_from) == ("needs_review", 0, None)


def test_a_target_that_exists_now_needs_review():
    found = judged(dangling(dns=dns(target="exists", status=None)))
    assert found.verdict == "needs_review" and "exists now" in found.evidence[0].text


def test_an_unregistered_domain_confirmed_by_rdap_is_claimable_whatever_the_service():
    # even a service the curated list calls not vulnerable: the whole domain is free
    found = judged(dangling(target="x.oldcdn-company.net", dns=dns(domain="oldcdn-company.net", status="unregistered", rdap="not_found"),
                            matches={"curated": match(provider(status="not_vulnerable"))}))
    assert (found.verdict, found.score) == ("claimable", 100)
    assert points(found) == [POINTS["target_missing"], POINTS["domain_not_in_dns"], POINTS["domain_rdap_free"]]
    assert found.next_step.startswith("Register oldcdn-company.net")


def test_an_unregistered_domain_confirmed_without_a_known_service_is_claimable():
    found = judged(dangling(target="x.oldcdn-company.net", dns=dns(domain="oldcdn-company.net", status="unregistered", rdap="not_found")))
    assert (found.verdict, found.verdict_from, found.opinions) == ("claimable", None, {})


@pytest.mark.parametrize("rdap", ["no_server", "failed"])
def test_dns_says_unregistered_but_the_registry_cant_confirm(rdap):
    found = judged(dangling(dns=dns(status="unregistered", rdap=rdap)))
    assert (found.verdict, found.score) == ("needs_review", POINTS["target_missing"] + POINTS["domain_not_in_dns"])
    assert "registrar" in found.next_step


def test_registered_after_all_and_no_known_service_means_watch_the_domain():
    found = judged(dangling(dns=dns(status="unregistered", rdap="found")))
    assert found.verdict == "needs_review" and found.next_step.startswith("Watch provider.net")


def test_registered_after_all_falls_through_to_the_service():
    found = judged(dangling(dns=dns(status="unregistered", rdap="found"), matches={"curated": match(provider(takeover="nxdomain"))}))
    assert found.verdict == "claimable"


def test_no_known_service_needs_review():
    found = judged(dangling(dns=dns()))
    assert (found.verdict, found.score) == ("needs_review", POINTS["target_missing"])
    assert "No provider list knows" in found.next_step


@pytest.mark.parametrize("status, verdict, extra", [("vulnerable", "claimable", POINTS["status_vulnerable"]),
                                                    ("edge_case", "edge_case", POINTS["status_edge_case"]),
                                                    ("not_vulnerable", "not_claimable", 0)])
def test_an_nxdomain_service_follows_its_status(status, verdict, extra):
    found = judged(dangling(dns=dns(), matches={"curated": match(provider(status=status, takeover="nxdomain"))}))
    assert (found.verdict, found.score, found.next_step) == (verdict, POINTS["target_missing"] + extra, "Create the bucket.")


def test_a_page_service_whose_target_doesnt_exist_needs_review():
    found = judged(dangling(dns=dns(), matches={"curated": match(provider(takeover="http"))}))
    assert found.verdict == "needs_review" and "no page to check" in found.evidence[-1].text


def test_a_failed_domain_check_is_said_and_scores_nothing():
    found = judged(dangling(dns=dns(status="failed")))
    assert found.evidence[1].text.startswith("whether provider.net is registered is unknown") and found.evidence[1].points == 0


def test_a_dangling_wildcard_is_judged_like_a_dangling_name():
    found = judged(dangling(dns=dns(), matches={"curated": match(provider(takeover="nxdomain"))}, kind=Kind.DANGLING_WILDCARD))
    assert found.verdict == "claimable"


# --- resolves ---

def test_a_fingerprint_of_a_vulnerable_service_is_claimable():
    found = judged(resolves({"curated": match(provider())}, [page(curated="NoSuchBucket"), page(url="http://shop.example.com/")]))
    assert (found.verdict, found.score) == ("claimable", POINTS["status_vulnerable"] + POINTS["fingerprint_cname"])
    assert 'shows AWS S3\'s unclaimed page: "NoSuchBucket"' in found.evidence[1].text


def test_more_evidence_scores_higher_but_keeps_the_verdict():
    found = judged(resolves({"curated": match(provider())}, [page(curated="NoSuchBucket", tls="hostname mismatch"),
                                                             page(url="http://shop.example.com/", curated="NoSuchBucket")]))
    assert (found.verdict, found.score) == ("claimable", 40 + 40 + POINTS["fingerprint_both"] + POINTS["certificate_mismatch"])


def test_a_fingerprint_of_an_edge_case_is_an_edge_case():
    found = judged(resolves({"curated": match(provider(status="edge_case"))}, [page(curated="NoSuchBucket")]))
    assert found.verdict == "edge_case"


def test_a_service_that_isnt_vulnerable_is_not_claimable_even_with_its_fingerprint():
    found = judged(resolves({"curated": match(provider(status="not_vulnerable"))}, [page(curated="NoSuchBucket")]))
    assert found.verdict == "not_claimable"


def test_a_service_that_isnt_vulnerable_is_not_claimable_even_without_a_page():
    found = judged(resolves({"curated": match(provider(status="not_vulnerable"))}, [page(status=None)]))
    assert found.verdict == "not_claimable"


def test_a_name_on_an_nxdomain_service_that_resolves_is_not_claimable():
    found = judged(resolves({"curated": match(provider(takeover="nxdomain"))}, [page()]))
    assert found.verdict == "not_claimable" and "exists" in found.evidence[-1].text


def test_no_page_at_all_needs_review():
    found = judged(resolves({"curated": match(provider())}, [page(status=None), page(url="http://shop.example.com/", status=None)]))
    assert found.verdict == "needs_review" and "no page came back" in found.evidence[-1].text


def test_a_page_without_the_fingerprint_looks_claimed():
    found = judged(resolves({"curated": match(provider())}, [page(status=200)]))
    assert (found.verdict, found.score) == ("not_claimable", POINTS["status_vulnerable"])


def test_a_service_recognised_by_its_page_alone_scores_less():
    community = provider(name="Github", status="edge_case", source="community")
    found = judged(resolves({"community": match(community, by="fingerprint")}, [page(community="There isn't a GitHub Pages site here.")]))
    assert (found.verdict, found.score, found.verdict_from) == ("edge_case", POINTS["status_edge_case"] + POINTS["fingerprint_page"], "community")
    assert "recognised by the page alone" in found.evidence[1].text
    assert found.next_step.startswith("See https://github.com/EdOverflow/can-i-take-over-xyz/issues/36")     # the community list has no how-to


# --- the headline and the two lists ---

def test_the_curated_opinion_is_the_headline_and_a_disagreement_is_flagged():
    # the Fastly case: curated says edge case, the community list says not vulnerable
    curated, community = provider(name="Fastly", status="edge_case"), provider(name="Fastly", status="not_vulnerable", source="community")
    found = judged(resolves({"curated": match(curated), "community": match(community)}, [page(curated="NoSuchBucket", community="NoSuchBucket")]))
    assert (found.verdict, found.verdict_from, found.disagreement) == ("edge_case", "curated", True)
    assert (found.opinions["curated"].verdict, found.opinions["community"].verdict) == ("edge_case", "not_claimable")


def test_agreeing_lists_are_no_disagreement():
    found = judged(resolves({"curated": match(provider()), "community": match(provider(source="community"))},
                            [page(curated="NoSuchBucket", community="NoSuchBucket")]))
    assert (found.verdict, found.disagreement) == ("claimable", False)


def test_the_community_opinion_is_the_headline_when_the_curated_list_doesnt_know_the_service():
    found = judged(resolves({"community": match(provider(source="community"))}, [page(community="NoSuchBucket")]))
    assert (found.verdict_from, list(found.opinions)) == ("community", ["community"])


def test_only_the_lists_in_use_give_an_opinion():
    found = judged(resolves({"curated": match(provider()), "community": match(provider(source="community"))}, [page(curated="NoSuchBucket")]),
                   sources=["community"])
    assert list(found.opinions) == ["community"] and found.verdict_from == "community"


def test_the_score_stays_between_0_and_100():
    # today's rules can't pass 100 (an unregistered domain: exactly 100), so the bound is checked on its own
    from Charon.CharonJudge import _opinion
    from Charon.CharonResults import Evidence
    assert _opinion("curated", "claimable", [Evidence("a", 80), Evidence("b", 80)], "...").score == 100
    assert _opinion("curated", "not_claimable", [Evidence("a", -10)], "...").score == 0
