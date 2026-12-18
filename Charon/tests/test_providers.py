import copy
import json
import pytest
from Charon.CharonConfig import CharonConfig
from Charon.CharonProviders import community_pattern, host_matches, label_matches, load_community, load_curated, match
from Charon.CharonResults import Candidate, Kind, Provider, Record

SHIPPED = CharonConfig(scope=["example.com"])


# --- patterns ---

@pytest.mark.parametrize("pattern_label, label, expected", [
    ("s3", "s3", True),
    ("*", "eu-west-2", True),
    ("s3-website-*", "s3-website-us-east-1", True),
    ("s3-*", "s3-website-us-east-1", True),
    ("s3-*", "s3", False),               # "s3-" has to be there
    ("*", "", True),
    ("s3.x", "s3x", False),              # a dot in a pattern is a dot, never "any character"
])
def test_a_star_stands_for_any_part_of_one_label(pattern_label, label, expected):
    assert label_matches(pattern_label, label) is expected


@pytest.mark.parametrize("host", [
    "bucket.s3.amazonaws.com",
    "bucket.s3.eu-west-2.amazonaws.com",
    "bucket.s3-website-us-east-1.amazonaws.com",
    "bucket.s3-website.eu-central-1.amazonaws.com",
    "shop.example.com.s3.amazonaws.com",            # bucket names can have dots: any number of labels in front
    "BUCKET.S3.AMAZONAWS.COM.",
])
def test_the_shipped_s3_patterns_cover_every_hostname_shape(host):
    [s3] = [p for p in load_curated(SHIPPED.curated_path) if p.name == "AWS S3"]
    assert any(host_matches(pattern, host) for pattern in s3.cname_patterns)


@pytest.mark.parametrize("host", ["s3.amazonaws.com", "my-elb.eu-west-1.elb.amazonaws.com", "x.execute-api.eu-west-1.amazonaws.com", "s3.amazonaws.com.evil.example"])
def test_the_shipped_s3_patterns_leave_other_aws_names_alone(host):
    [s3] = [p for p in load_curated(SHIPPED.curated_path) if p.name == "AWS S3"]
    assert not any(host_matches(pattern, host) for pattern in s3.cname_patterns)


def test_a_star_never_crosses_a_dot():
    # "*" can't stand for "dualstack.eu-west-2": that's two labels (the shipped list has its own pattern for dualstack)
    assert not host_matches("s3.*.amazonaws.com", "bucket.s3.dualstack.eu-west-2.amazonaws.com")
    assert host_matches("s3.dualstack.*.amazonaws.com", "bucket.s3.dualstack.eu-west-2.amazonaws.com")


# --- the curated list ---

def shipped_curated_data():
    return json.loads(open(SHIPPED.curated_path).read())


def test_the_shipped_curated_list_loads_with_the_planned_services():
    providers = load_curated(SHIPPED.curated_path)
    assert {p.name for p in providers} == {"AWS S3", "AWS Elastic Beanstalk", "Azure App Service", "Azure Cloud Services", "Azure Traffic Manager",
                                           "GitHub Pages", "Heroku", "Netlify", "Shopify", "Fastly", "Bitbucket", "Ghost", "Surge.sh", "AWS CloudFront",
                                           "Azure Static Web Apps", "Adobe Experience Manager"}
    assert all(p.source == "curated" and p.how_to_claim and p.sources for p in providers)


def test_curated_fingerprints_are_plain_text():
    [ghost] = [p for p in load_curated(SHIPPED.curated_path) if p.name == "Ghost"]
    assert ghost.body_patterns[0].search("<h1>Site unavailable.</h1>")
    assert not ghost.body_patterns[0].search("Site unavailableX")     # the "." is a full stop, not "any character"


def write_curated(tmp_path, change):
    data = shipped_curated_data()
    change(data)
    path = tmp_path / "curated.json"
    path.write_text(json.dumps(data))
    return path


def first(data):
    return data["providers"][0]


@pytest.mark.parametrize("change, message", [
    (lambda d: d.pop("providers"), "providers"),
    (lambda d: first(d).pop("status"), "missing keys \\['status'\\]"),
    (lambda d: first(d).update(extra=1), "unknown keys \\['extra'\\]"),
    (lambda d: first(d).update(status="maybe"), "status must be one of"),
    (lambda d: first(d).update(takeover="dns"), "takeover must be one of"),
    (lambda d: first(d).update(cname_patterns=[]), "cname_patterns"),
    (lambda d: first(d).update(cname_patterns=["s3..amazonaws.com"]), "cname_patterns"),
    (lambda d: first(d).update(fingerprint=None), "an http service needs a fingerprint"),       # S3 is vulnerable: it needs one
    (lambda d: first(d).update(fingerprint={"body": [], "status": None}), "fingerprint body"),
    (lambda d: first(d).update(fingerprint={"body": ["x"], "status": 42}), "fingerprint status"),
    (lambda d: first(d).update(fingerprint={"body": ["x"], "status": True}), "fingerprint status"),
    (lambda d: first(d).update(sources=[]), "sources"),
    (lambda d: first(d).update(sources=["see issue 36"]), "sources"),
    (lambda d: first(d).update(how_to_claim=""), "how_to_claim"),
    (lambda d: first(d).update(checked="yesterday"), "checked must be a date"),
    (lambda d: d["providers"].append(copy.deepcopy(first(d))), "more than once"),
])
def test_a_broken_curated_list_is_refused_with_what_and_where(tmp_path, change, message):
    with pytest.raises(ValueError, match=message):
        load_curated(write_curated(tmp_path, change))


def test_an_nxdomain_service_has_no_fingerprint(tmp_path):
    def give_beanstalk_a_fingerprint(data):
        next(p for p in data["providers"] if p["name"] == "AWS Elastic Beanstalk")["fingerprint"] = {"body": ["x"], "status": None}
    with pytest.raises(ValueError, match="AWS Elastic Beanstalk.*fingerprint must be null"):
        load_curated(write_curated(tmp_path, give_beanstalk_a_fingerprint))


# --- the community list ---

def community_entry(**changes):
    entry = {"cicd_pass": True, "cname": ["example-service.net"], "discussion": "[Issue #1](https://github.com/EdOverflow/can-i-take-over-xyz/issues/1)",
             "documentation": "", "fingerprint": "No such site", "http_status": None, "nxdomain": False, "service": "Example", "status": "Vulnerable",
             "vulnerable": True}
    entry.update(changes)
    return entry


def load_entries(tmp_path, *entries):
    path = tmp_path / "community.json"
    path.write_text(json.dumps(list(entries)))
    return load_community(path)


def test_a_community_entry_becomes_a_provider(tmp_path):
    [provider] = load_entries(tmp_path, community_entry(http_status=404, documentation="[Docs](https://docs.example-service.net/domains)"))
    assert (provider.name, provider.source, provider.cname_patterns, provider.takeover, provider.status, provider.http_status, provider.how_to_claim) == \
           ("Example", "community", ("example-service.net",), "http", "vulnerable", 404, None)
    assert provider.sources == ("https://github.com/EdOverflow/can-i-take-over-xyz/issues/1", "https://docs.example-service.net/domains")
    assert provider.body_patterns[0].search("<p>No such site</p>")


@pytest.mark.parametrize("status, expected", [("Vulnerable", "vulnerable"), ("Edge case", "edge_case"), ("Not vulnerable", "not_vulnerable")])
def test_community_statuses_are_translated(tmp_path, status, expected):
    assert load_entries(tmp_path, community_entry(status=status))[0].status == expected


def test_an_unknown_community_status_is_refused(tmp_path):
    with pytest.raises(ValueError, match="Example.*unknown status 'Maybe'"):
        load_entries(tmp_path, community_entry(status="Maybe"))


def test_an_nxdomain_community_entry_has_no_fingerprint(tmp_path):
    [provider] = load_entries(tmp_path, community_entry(fingerprint="NXDOMAIN", nxdomain=True))
    assert (provider.takeover, provider.body_patterns) == ("nxdomain", ())


def test_a_community_entry_without_a_fingerprint_or_cname_still_loads(tmp_path):
    [provider] = load_entries(tmp_path, community_entry(fingerprint="", cname=[]))
    assert (provider.body_patterns, provider.cname_patterns) == ((), ())


def test_duplicate_community_cnames_are_kept_once(tmp_path):
    [provider] = load_entries(tmp_path, community_entry(cname=["a.net", "b.net", "a.net"]))
    assert provider.cname_patterns == ("a.net", "b.net")


def test_community_fingerprints_are_regular_expressions_after_unescaping():
    ghost = community_pattern("Site unavailable\\.&#124;Failed to resolve DNS path for this host")    # as in the real list
    assert ghost.search("Failed to resolve DNS path for this host") and ghost.search("Site unavailable.")
    assert community_pattern("Tunnel .*.ngrok.io not found").search("Tunnel abc.ngrok.io not found")
    assert community_pattern("doesn&rsquo;t exist").search("doesn’t exist")


def test_a_community_fingerprint_that_isnt_a_valid_expression_is_plain_text():
    assert community_pattern("price (in $").search("the price (in $) is")


def test_a_community_file_that_isnt_a_list_is_refused(tmp_path):
    path = tmp_path / "community.json"
    path.write_text("{}")
    with pytest.raises(ValueError, match="needs a list of services"):
        load_community(path)


def test_the_shipped_community_list_loads():
    providers = load_community(SHIPPED.community_path)
    assert len(providers) > 50 and all(p.source == "community" for p in providers)
    [s3] = [p for p in providers if p.name == "AWS/S3"]
    assert (s3.cname_patterns, s3.status) == (("s3.amazonaws.com",), "vulnerable")


# --- matching ---

def provider(name, *patterns):
    return Provider(name=name, source="curated", cname_patterns=patterns, takeover="http", status="vulnerable", body_patterns=(),
                    http_status=None, how_to_claim="...", sources=("https://example.com",))


def candidate(name, *chain, kind=Kind.RESOLVES):
    hops = [name, *chain]
    records = [Record(owner, "CNAME", value) for owner, value in zip(hops, hops[1:])]
    return Candidate(name=name, source="input", kind=kind, records=records, target=hops[-1])


SCOPE = ["example.com"]


def test_the_first_hop_outside_the_targets_names_is_the_service():
    # shop -> edge.cdn.net -> origin.host.net: the CDN is what the name points at; the host behind it is the CDN's business
    providers = [provider("Host", "host.net"), provider("CDN", "cdn.net")]
    found = match(candidate("shop.example.com", "edge.cdn.net", "origin.host.net"), providers, SCOPE)
    assert (found.provider.name, found.host, found.pattern) == ("CDN", "edge.cdn.net", "cdn.net")


def test_a_service_further_down_the_chain_is_not_the_service():
    # canterbury.ac.nz, 2026-12-18: mta-sts -> witty-ocean-....azurestaticapps.net (the customer's Static Web App, which this
    # list doesn't know) -> azurestaticapps3.trafficmanager.net (Microsoft's own Traffic Manager). Before CH1 the second hop
    # matched "Azure Traffic Manager"; the resource a takeover would need is the first one, so the service is unknown
    curated = load_curated(SHIPPED.curated_path)
    chain = candidate("mta-sts.example.com", "witty-ocean-0d3105f0f.3.azurestaticapps.net", "azurestaticapps3.trafficmanager.net",
                      "msha-slice-3-hk1-1.msha-slice-3-hk1-1-ase.p.azurewebsites.net")
    assert match(chain, [p for p in curated if p.name != "Azure Static Web Apps"], SCOPE) is None
    # with Azure Static Web Apps in the curated list (checkpoint M2), the first hop is known: not claimable, random names
    assert match(chain, curated, SCOPE).provider.name == "Azure Static Web Apps"
    # and www -> cdn.adobeaemcloud.com (Adobe) -> adobe-aem.map.fastly.net (Adobe's Fastly): not Fastly
    adobe = candidate("www.example.com", "cdn.adobeaemcloud.com", "adobe-aem.map.fastly.net")
    assert match(adobe, [provider("Fastly", "fastly.net")], SCOPE) is None
    # with Adobe Experience Manager in the curated list (decision A1), the first hop is known: not claimable
    assert match(adobe, curated, SCOPE).provider.name == "Adobe Experience Manager"


def test_hops_inside_the_targets_own_names_are_passed_over():
    # shop -> shop.edge.example.com (still the target's) -> shop.provider.net: the provider's name is the first outside
    chain = candidate("shop.example.com", "shop.edge.example.com", "shop.provider.net")
    assert match(chain, [provider("Provider", "provider.net")], SCOPE).host == "shop.provider.net"
    # a second domain of the target's in the scope counts as its own too
    chain = candidate("shop.example.com", "shop.example-cdn.net", "shop.provider.net")
    assert match(chain, [provider("Provider", "provider.net"), provider("Own CDN", "example-cdn.net")], ["example.com", "example-cdn.net"]).host == "shop.provider.net"


def test_a_chain_that_never_leaves_the_targets_names_has_no_service():
    assert match(candidate("alias.example.com", "www.example.com"), [provider("Anything", "com")], SCOPE) is None


def test_within_one_name_the_list_order_counts():
    providers = [provider("First", "net"), provider("Second", "cdn.net")]
    assert match(candidate("shop.example.com", "edge.cdn.net"), providers, SCOPE).provider.name == "First"


def test_the_candidates_own_name_is_never_matched():
    assert match(candidate("shop.cdn.net", "elsewhere.example.org"), [provider("CDN", "cdn.net")], ["cdn.net"]) is None


def test_a_dangling_wildcard_is_matched_on_its_target():
    wildcard = Candidate(name="*.dwild.example.com", source="wildcard", kind=Kind.DANGLING_WILDCARD, records=[], target="gone.azurewebsites.net")
    found = match(wildcard, load_curated(SHIPPED.curated_path), SCOPE)
    assert (found.provider.name, found.host) == ("Azure App Service", "gone.azurewebsites.net")


def test_no_match_is_none():
    assert match(candidate("shop.example.com", "x.unknown.net"), [provider("CDN", "cdn.net")], SCOPE) is None


def test_a_service_that_isnt_vulnerable_needs_no_fingerprint(tmp_path):
    # decision A1: its status decides, its page is never looked at
    def no_fingerprint_for_cloudfront(data):
        next(p for p in data["providers"] if p["name"] == "AWS CloudFront")["fingerprint"] = None
    [cloudfront] = [p for p in load_curated(write_curated(tmp_path, no_fingerprint_for_cloudfront)) if p.name == "AWS CloudFront"]
    assert (cloudfront.body_patterns, cloudfront.http_status, cloudfront.status) == ((), None, "not_vulnerable")


def test_an_edge_case_service_still_needs_a_fingerprint(tmp_path):
    def no_fingerprint_for_github(data):
        next(p for p in data["providers"] if p["name"] == "GitHub Pages")["fingerprint"] = None
    with pytest.raises(ValueError, match="GitHub Pages.*unless it's not_vulnerable"):
        load_curated(write_curated(tmp_path, no_fingerprint_for_github))
