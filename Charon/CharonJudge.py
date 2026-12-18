# The judge (checkpoint E, decision T8): from what the checks found to a verdict, a score, the evidence behind them and
# a next step. The verdict comes from explicit rules; the score adds up evidence points and only sorts the findings.
# Each provider list that knows the service gets its own opinion (decision T4b); the headline is the curated list's
# when it has one, otherwise the community list's, otherwise a judgement on DNS alone.
from Charon.CharonResults import (CLAIMABLE, COMMUNITY, CURATED, EDGE_CASE, EXISTS, FAILED, NEEDS_REVIEW, NOT_CLAIMABLE, NOT_VULNERABLE,
                                  NXDOMAIN, RDAP_FOUND, RDAP_NOT_FOUND, UNREGISTERED, VULNERABLE, Evidence, Finding, Kind, Opinion,
                                  ProviderMatch)

# The evidence points. Written into the vault (CharonJudge) too; change both together.
POINTS = {
    "status_vulnerable": 40,        # the list says the service can be taken over
    "status_edge_case": 20,         # ... only in some setups
    "fingerprint_cname": 40,        # the page shows the unclaimed fingerprint of the service the chain points at
    "fingerprint_page": 25,         # ... of a service recognised by its page alone (decision H2: weaker evidence)
    "fingerprint_both": 5,          # the fingerprint showed over https and http
    "certificate_mismatch": 5,      # https answered with a certificate for another name
    "target_missing": 30,           # the dangling target still doesn't exist (rechecked)
    "domain_not_in_dns": 30,        # the target's domain isn't in DNS
    "domain_rdap_free": 40,         # the registry confirms the domain is unregistered
}
STATUS_VERDICT = {VULNERABLE: CLAIMABLE, "edge_case": EDGE_CASE, NOT_VULNERABLE: NOT_CLAIMABLE}
STATUS_POINTS = {VULNERABLE: POINTS["status_vulnerable"], "edge_case": POINTS["status_edge_case"], NOT_VULNERABLE: 0}


def _opinion(source, verdict, evidence, next_step) -> Opinion:
    score = max(0, min(100, sum(e.points for e in evidence)))
    return Opinion(source=source, verdict=verdict, score=score, evidence=evidence, next_step=next_step)


def _how_to_claim(match: ProviderMatch) -> str:
    # the curated list says how; the community list only links its discussion
    provider = match.provider
    if provider.how_to_claim:
        return provider.how_to_claim
    where = provider.sources[0] if provider.sources else "can-i-take-over-xyz"
    return f"See {where} for how a {provider.name} name can be claimed, and verify by hand within the program's rules."


def _status(match: ProviderMatch, source: str) -> Evidence:
    provider = match.provider
    return Evidence(f"{provider.name} is {provider.status.replace('_', ' ')} according to the {source} list", STATUS_POINTS[provider.status])


def judge_dangling(finding: Finding, source: str | None, match: ProviderMatch | None) -> Opinion:
    # a CNAME chain that ends in a name that doesn't exist (or a wildcard that does). The order of the rules matters:
    # the first that applies decides
    target, check = finding.candidate.target, finding.dns
    evidence = []
    if check.own_zone:
        evidence.append(Evidence(f"{target} is in the target's own zone: only its owner can create it", 0))
        return _opinion(source, NOT_CLAIMABLE, evidence, "Not a takeover. A broken record, worth reporting only if the program accepts those.")
    if check.target == FAILED:
        evidence.append(Evidence(f"the recheck of {target} got no answer", 0))
        return _opinion(source, NEEDS_REVIEW, evidence, f"Check by hand whether {target} exists (dig {target}).")
    if check.target == EXISTS:
        evidence.append(Evidence(f"{target} exists now, though it didn't in Huginn's run: fixed by its owner, or claimed by someone else", 0))
        return _opinion(source, NEEDS_REVIEW, evidence, f"Find out who serves {target} now.")
    evidence.append(Evidence(f"{target} still doesn't exist (rechecked)", POINTS["target_missing"]))

    domain = check.domain
    if check.domain_status == UNREGISTERED:
        if check.rdap == RDAP_NOT_FOUND:
            # kind 3: the whole domain is free. That decides it, whatever service the name points at
            evidence.append(Evidence(f"{domain} isn't in DNS", POINTS["domain_not_in_dns"]))
            evidence.append(Evidence(f"the registry confirms {domain} is unregistered (RDAP)", POINTS["domain_rdap_free"]))
            return _opinion(source, CLAIMABLE, evidence,
                            f"Register {domain} at a registrar and serve a harmless proof page on {target}, within the program's rules.")
        if check.rdap == RDAP_FOUND:
            evidence.append(Evidence(f"{domain} isn't in DNS, but the registry says it's registered (on hold, or expiring)", 0))
        else:
            evidence.append(Evidence(f"{domain} isn't in DNS; the registry couldn't confirm it's free (RDAP: {check.rdap})", POINTS["domain_not_in_dns"]))
            return _opinion(source, NEEDS_REVIEW, evidence, f"Check at a registrar whether {domain} can be registered.")
    elif check.domain_status == FAILED:
        evidence.append(Evidence(f"whether {domain} is registered is unknown (no answer)", 0))

    if match is None:
        if check.rdap == RDAP_FOUND:
            return _opinion(source, NEEDS_REVIEW, evidence, f"Watch {domain}: if it isn't renewed, it becomes free to register.")
        return _opinion(source, NEEDS_REVIEW, evidence,
                        f"No provider list knows {target}: find out which service it belongs to, and whether anyone can create that name there.")
    evidence.append(_status(match, source))
    provider = match.provider
    if provider.takeover == NXDOMAIN:
        # a service whose names disappear with the resource: whoever creates one with the same name gets it
        return _opinion(source, STATUS_VERDICT[provider.status], evidence, _how_to_claim(match))
    evidence.append(Evidence(f"{provider.name} is claimed through its page, but {target} doesn't exist, so there's no page to check", 0))
    verdict = NOT_CLAIMABLE if provider.status == NOT_VULNERABLE else NEEDS_REVIEW
    return _opinion(source, verdict, evidence, _how_to_claim(match))


def judge_resolves(finding: Finding, source: str, match: ProviderMatch) -> Opinion:
    # a CNAME chain that ends at a known service and resolves: the page decides
    provider = match.provider
    evidence = [_status(match, source)]
    if provider.status == NOT_VULNERABLE:
        return _opinion(source, NOT_CLAIMABLE, evidence, _how_to_claim(match))
    if provider.takeover == NXDOMAIN:
        evidence.append(Evidence(f"the name resolves, so the {provider.name} resource behind it exists", 0))
        return _opinion(source, NOT_CLAIMABLE, evidence, "Nothing to claim: the resource exists.")

    results = finding.http or []
    hits = [r for r in results if r.matched.get(source)]
    if hits:
        points = POINTS["fingerprint_cname"] if match.matched_by == "cname" else POINTS["fingerprint_page"]
        how = "" if match.matched_by == "cname" else ", recognised by the page alone"
        evidence.append(Evidence(f"{hits[0].url} shows {provider.name}'s unclaimed page: \"{hits[0].matched[source]}\"{how}", points))
        if len(hits) > 1:
            evidence.append(Evidence("the same over https and http", POINTS["fingerprint_both"]))
        if any(r.tls_error for r in results):
            evidence.append(Evidence("https answered with a certificate for another name", POINTS["certificate_mismatch"]))
        return _opinion(source, STATUS_VERDICT[provider.status], evidence, _how_to_claim(match))
    if not any(r.status is not None for r in results):
        evidence.append(Evidence("no page came back over https or http", 0))
        return _opinion(source, NEEDS_REVIEW, evidence, f"Request {finding.candidate.name} by hand: it may be down, or block automated requests.")
    evidence.append(Evidence(f"the page doesn't show {provider.name}'s unclaimed fingerprint: the name looks claimed", 0))
    return _opinion(source, NOT_CLAIMABLE, evidence,
                    "Nothing to claim, unless the service changed its error page: look at the page if the name seems unused.")


def judge(finding: Finding, sources: list[str]) -> None:
    # fills in the opinions and the headline
    kind = finding.candidate.kind
    for source in sources:
        match = finding.matches.get(source)
        if match is None:
            continue        # this list doesn't know the service: no opinion
        if kind == Kind.RESOLVES:
            finding.opinions[source] = judge_resolves(finding, source, match)
        else:
            finding.opinions[source] = judge_dangling(finding, source, match)

    headline_source = next((s for s in (CURATED, COMMUNITY) if s in finding.opinions), None)
    if headline_source is not None:
        headline = finding.opinions[headline_source]
    else:
        headline = judge_dangling(finding, None, None)      # no list knows the service: DNS alone (only dangling candidates get here)
    finding.verdict, finding.score, finding.evidence, finding.next_step = headline.verdict, headline.score, headline.evidence, headline.next_step
    finding.verdict_from = headline_source
    verdicts = {opinion.verdict for opinion in finding.opinions.values()}
    finding.disagreement = len(finding.opinions) > 1 and len(verdicts) > 1
