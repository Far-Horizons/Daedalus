# Running Charon: `charon RESOLVED_JSON --scope DOMAIN ...`.
from Charon.CharonConfig import CharonConfig
from Charon.CharonDNS import DnsChecker
from Charon.CharonHTTP import HttpChecker
from Charon.CharonRDAP import RdapChecker
from Charon.CharonIO import read_huginn_result, write_result
from Charon.CharonProviders import load_community, load_curated, match
from Charon.CharonResults import (COMMUNITY, CURATED, EXISTS, FAILED, NXDOMAIN, RDAP_FOUND, RDAP_NO_SERVER, RDAP_NOT_FOUND,
                                  UNREGISTERED, CharonResult, Finding, Kind)
from Charon import CharonCLI
from common.console import Console
from common.scope import in_scope
import pathlib

# the HTTP transport the HTTP checks and RDAP use: None is the real network. Only tests set it (to an httpx.MockTransport)
HTTP_TRANSPORT = None


def run(config: CharonConfig, input_path: str | pathlib.Path) -> CharonResult:
    console = Console(silent=config.silent)
    huginn_input = read_huginn_result(input_path)
    if not huginn_input.complete:
        console.info(f"The Huginn run behind {input_path} was stopped ({huginn_input.stop_reason}): names it didn't check aren't in it")

    # decision T11: nothing outside the scope is ever checked, whatever the file says
    in_reach = [c for c in huginn_input.candidates if in_scope(c.checked_name(), config.scope, config.scope_exclude)]
    out_of_scope = len(huginn_input.candidates) - len(in_reach)
    if out_of_scope:
        console.info(f"Skipped {out_of_scope} candidates outside the scope")
    if huginn_input.unverified:
        console.info(f"Not checked: {huginn_input.unverified} unverified names (their parent's wildcard check never got an answer)")

    # which service each candidate points at, per provider list (decision T4: the lists are kept apart)
    lists = {source: load_curated(config.curated_path) if source == CURATED else load_community(config.community_path)
             for source in config.sources()}
    findings = []
    no_known_service = 0
    for candidate in in_reach:
        matches = {source: m for source, providers in lists.items() if (m := match(candidate, providers)) is not None}
        # a name that resolves is only worth checking when it points at a known service (decision T3); a dangling name
        # always is, known service or not: an unknown target can still be an unregistered domain (checkpoint C)
        if candidate.kind == Kind.RESOLVES and not matches:
            no_known_service += 1
            continue
        findings.append(Finding(candidate=candidate, matches=matches))
    if no_known_service:
        console.info(f"Skipped {no_known_service} names whose CNAME chain points at no service the provider lists know")

    counts = {kind: sum(f.candidate.kind == kind for f in findings) for kind in Kind}
    known = sum(bool(f.matches) for f in findings)
    list_sizes = ", ".join(f"{source} {len(providers)}" for source, providers in lists.items())
    console.info(f"{len(findings)} candidates: {counts[Kind.DANGLING]} dangling, {counts[Kind.DANGLING_WILDCARD]} dangling wildcards, "
                 f"{counts[Kind.RESOLVES]} pointing at a known service; {known} matched a service (services listed: {list_sizes})")

    # the DNS checks for the dangling candidates (checkpoint C)
    checker = DnsChecker(config.resolvers, config.dns_timeout, config.dns_concurrency, config.scope)
    checker.run(findings)
    checked = [f.dns for f in findings if f.dns is not None]
    if checked:
        def count(test):
            return sum(1 for check in checked if test(check))
        console.info(f"DNS checks ({checker.lookups} lookups): of {len(checked)} dangling targets, {count(lambda c: c.target == NXDOMAIN)} still don't exist, "
                     f"{count(lambda c: c.target == EXISTS)} exist now, {count(lambda c: c.target == FAILED)} failed; "
                     f"{count(lambda c: c.own_zone)} in the target's own zone, {count(lambda c: c.domain_status == UNREGISTERED)} under a domain that seems unregistered")

    # RDAP: does the registry confirm what DNS says, that a domain is unregistered? (decision N1)
    rdap = RdapChecker(config.http_timeout, transport=HTTP_TRANSPORT)
    rdap.run(findings)
    confirmed = [f.dns.rdap for f in findings if f.dns is not None and f.dns.rdap is not None]
    if confirmed:
        console.info(f"RDAP ({rdap.requests} requests): of {len(confirmed)} domains DNS calls unregistered, {confirmed.count(RDAP_NOT_FOUND)} confirmed, "
                     f"{confirmed.count(RDAP_FOUND)} registered after all, {confirmed.count(RDAP_NO_SERVER)} without RDAP, {confirmed.count(FAILED)} failed")

    # the HTTP checks for the names that point at a known service (checkpoint D)
    http = HttpChecker(config.http_timeout, config.http_concurrency, config.header_dict(), config.sources(), lists.get(COMMUNITY, []),
                       transport=HTTP_TRANSPORT)
    http.run(findings)
    pages = [f for f in findings if f.http is not None]
    if pages:
        answered = sum(1 for f in pages if any(r.status is not None for r in f.http))
        found = {source: sum(1 for f in pages if any(r.matched.get(source) for r in f.http)) for source in config.sources()}
        by_page = sum(1 for f in pages if COMMUNITY in f.matches and f.matches[COMMUNITY].matched_by == "fingerprint")
        found_text = ", ".join(f"{source} {count}" for source, count in found.items())
        console.info(f"HTTP checks ({http.requests} requests): of {len(pages)} names, {answered} answered, {len(pages) - answered} never did; "
                     f"a fingerprint found: {found_text} ({by_page} recognised by the page alone)")

    # the verdicts come in checkpoint E; until then every finding is unjudged
    result = CharonResult(input=huginn_input, findings=findings, out_of_scope=out_of_scope, no_known_service=no_known_service,
                          providers={source: len(providers) for source, providers in lists.items()})
    write_result(result, config.output_path)
    return result


def main() -> None:
    args = CharonCLI.parse_args()
    run(CharonCLI.build_config(args), args.input_path)


if __name__ == "__main__":
    # `python -m Charon.Charon`; the usual ways in are `charon` and `python -m Charon` (__main__.py)
    main()
