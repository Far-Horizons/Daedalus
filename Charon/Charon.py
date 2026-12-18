# Running Charon: `charon RESOLVED_JSON --scope DOMAIN ...`.
# The run: read the candidates, keep those in scope, match them to services, check them (DNS, RDAP, HTTP), judge them,
# and write and show the findings. What it shows goes through a display (common.display): a dashboard or plain lines.
from Charon.CharonConfig import CharonConfig
from Charon.CharonDNS import DnsChecker
from Charon.CharonHTTP import HttpChecker
from Charon.CharonIO import read_huginn_result, write_result
from Charon.CharonJudge import judge
from Charon.CharonProviders import load_community, load_curated, match
from Charon.CharonRDAP import RdapChecker
from Charon.CharonResults import (CLAIMABLE, COMMUNITY, CURATED, EDGE_CASE, EXISTS, FAILED, NEEDS_REVIEW, NOT_CLAIMABLE, NXDOMAIN,
                                  RDAP_FOUND, RDAP_NO_SERVER, RDAP_NOT_FOUND, UNREGISTERED, VERDICTS, CharonResult, Finding, Kind)
from Charon import CharonCLI
from common.console import format_duration
from common.display import PanelData, Section, make_display
from common.scope import in_scope
import pathlib
import time

# the HTTP transport the HTTP checks and RDAP use: None is the real network. Only tests set it (to an httpx.MockTransport)
HTTP_TRANSPORT = None
VERDICT_WORDS = {CLAIMABLE: "claimable", EDGE_CASE: "edge cases", NEEDS_REVIEW: "to review", NOT_CLAIMABLE: "not claimable"}


class Progress:
    """How far one phase is, for the display: done out of total, and its own timer."""

    def __init__(self, total: int, clock=time.monotonic):
        self.total, self.done, self.clock = total, 0, clock
        self.started = clock()
        self.ended = None

    def step(self) -> None:
        self.done += 1

    def finish(self) -> None:
        self.ended = self.clock()

    def elapsed(self) -> float:
        return (self.ended if self.ended is not None else self.clock()) - self.started


def _phase(display, label: str, total: int, describe, work, times: dict) -> None:
    # one phase on the display: work(progress) does it, describe() is its one-line summary (the plain style's status line)
    progress = Progress(total)
    display.start_phase(label, progress, describe)
    try:
        work(progress)
    finally:
        progress.finish()
        display.end_phase()
        times[label] = progress.elapsed()


def run(config: CharonConfig, input_path: str | pathlib.Path) -> CharonResult:
    display = make_display(config.output, config.verbose, config.silent)
    try:
        return _run(config, input_path, display)
    finally:
        display.close()


def _run(config: CharonConfig, input_path, display) -> CharonResult:
    started = time.monotonic()
    huginn_input = read_huginn_result(input_path)
    if not huginn_input.complete:
        display.info(f"The Huginn run behind {input_path} was stopped ({huginn_input.stop_reason}): names it didn't check aren't in it")

    # decision T11: nothing outside the scope is ever checked, whatever the file says
    in_reach = [c for c in huginn_input.candidates if in_scope(c.checked_name(), config.scope, config.scope_exclude)]
    out_of_scope = len(huginn_input.candidates) - len(in_reach)
    if out_of_scope:
        display.info(f"Skipped {out_of_scope} candidates outside the scope")
    if huginn_input.unverified:
        display.info(f"Not checked: {huginn_input.unverified} unverified names (their parent's wildcard check never got an answer)")

    # which service each candidate points at, per provider list (decision T4: the lists are kept apart)
    lists = {source: load_curated(config.curated_path) if source == CURATED else load_community(config.community_path)
             for source in config.sources()}
    findings = []
    no_known_service = 0
    for candidate in in_reach:
        matches = {source: m for source, providers in lists.items() if (m := match(candidate, providers, config.scope)) is not None}
        # a name that resolves is only worth checking when it points at a known service (decision T3); a dangling name
        # always is, known service or not: an unknown target can still be an unregistered domain (checkpoint C)
        if candidate.kind == Kind.RESOLVES and not matches:
            no_known_service += 1
            continue
        findings.append(Finding(candidate=candidate, matches=matches))
    if no_known_service:
        display.info(f"Skipped {no_known_service} names whose CNAME chain points at no service the provider lists know")

    counts = {kind: sum(f.candidate.kind == kind for f in findings) for kind in Kind}
    known = sum(bool(f.matches) for f in findings)
    list_sizes = ", ".join(f"{source} {len(providers)}" for source, providers in lists.items())
    display.info(f"{len(findings)} candidates: {counts[Kind.DANGLING]} dangling, {counts[Kind.DANGLING_WILDCARD]} dangling wildcards, "
                 f"{counts[Kind.RESOLVES]} pointing at a known service; {known} matched a service (services listed: {list_sizes})")

    dns = DnsChecker(config.resolvers, config.dns_timeout, config.dns_concurrency, config.scope)
    rdap = RdapChecker(config.http_timeout, transport=HTTP_TRANSPORT)
    http = HttpChecker(config.http_timeout, config.http_concurrency, config.header_dict(), config.sources(), lists.get(COMMUNITY, []),
                       transport=HTTP_TRANSPORT)
    display.set_title(f"Charon · {', '.join(config.scope)} · {len(findings)} candidates · {list_sizes}")
    display.set_panels(lambda: _panels(findings, dns, rdap, http))
    times = {}

    # 1. DNS checks for the dangling candidates (checkpoint C)
    def dns_work(progress):
        def done(finding):
            progress.step()
            check = finding.dns
            if check.domain_status == UNREGISTERED:
                display.event("dns", f"{check.domain} isn't in DNS: {finding.candidate.name} → {finding.candidate.target}")
            display.event("dns", f"{finding.candidate.target}: {check.target}{', own zone' if check.own_zone else ''}", level=2)
        dns.run(findings, on_done=done)

    def dns_line():
        checked = [f.dns for f in findings if f.dns is not None]

        def count(test):
            return sum(1 for check in checked if test(check))
        return (f"DNS checks ({dns.lookups} lookups): of {len(checked)} dangling targets, {count(lambda c: c.target == NXDOMAIN)} still don't exist, "
                f"{count(lambda c: c.target == EXISTS)} exist now, {count(lambda c: c.target == FAILED)} failed; "
                f"{count(lambda c: c.own_zone)} in the target's own zone, {count(lambda c: c.domain_status == UNREGISTERED)} under a domain that seems unregistered")

    dangling = [f for f in findings if f.candidate.kind != Kind.RESOLVES]
    if dangling:
        _phase(display, "DNS checks", len(dangling), dns_line, dns_work, times)

    # 2. RDAP: does the registry confirm what DNS says, that a domain is unregistered? (decision N1)
    def rdap_work(progress):
        def done(domain, answer):
            progress.step()
            display.event("rdap", f"{domain}: {'unregistered, confirmed by the registry' if answer == RDAP_NOT_FOUND else answer.replace('_', ' ')}")
        rdap.run(findings, on_done=done)

    def rdap_line():
        answers = [f.dns.rdap for f in findings if f.dns is not None and f.dns.rdap is not None]
        return (f"RDAP ({rdap.requests} requests): of {len(answers)} domains DNS calls unregistered, {answers.count(RDAP_NOT_FOUND)} confirmed, "
                f"{answers.count(RDAP_FOUND)} registered after all, {answers.count(RDAP_NO_SERVER)} without RDAP, {answers.count(FAILED)} failed")

    domains = RdapChecker.domains(findings)
    if domains:
        _phase(display, "RDAP", len(domains), rdap_line, rdap_work, times)

    # 3. HTTP checks for the names that point at a known service (checkpoint D)
    def http_work(progress):
        def done(finding):
            progress.step()
            for source in config.sources():
                if any(r.matched.get(source) for r in finding.http):
                    display.event("http", f"{finding.candidate.name}: {finding.matches[source].provider.name}'s unclaimed page ({source} list)")
            for result in finding.http:
                display.event("http", f"{result.url}: {result.status if result.status is not None else result.error}", level=2)
        http.run(findings, on_done=done)

    def http_line():
        pages = [f for f in findings if f.http is not None]
        answered = sum(1 for f in pages if any(r.status is not None for r in f.http))
        found = {source: sum(1 for f in pages if any(r.matched.get(source) for r in f.http)) for source in config.sources()}
        by_page = sum(1 for f in pages if COMMUNITY in f.matches and f.matches[COMMUNITY].matched_by == "fingerprint")
        found_text = ", ".join(f"{source} {count}" for source, count in found.items())
        return (f"HTTP checks ({http.requests} requests): of {len(pages)} names, {answered} answered, {len(pages) - answered} never did; "
                f"a fingerprint found: {found_text} ({by_page} recognised by the page alone)")

    resolves = [f for f in findings if f.candidate.kind == Kind.RESOLVES]
    if resolves:
        _phase(display, "HTTP checks", len(resolves), http_line, http_work, times)

    # 4. the verdicts (checkpoint E)
    for finding in findings:
        judge(finding, config.sources())

    result = CharonResult(input=huginn_input, findings=findings, out_of_scope=out_of_scope, no_known_service=no_known_service,
                          providers={source: len(providers) for source, providers in lists.items()})
    write_result(result, config.output_path)
    _report(display, result, times, time.monotonic() - started, dns, rdap, http, config.output_path)
    return result


# --- what the display shows ---

def _panels(findings: list[Finding], dns: DnsChecker, rdap: RdapChecker, http: HttpChecker) -> list[PanelData]:
    counts = {kind: sum(f.candidate.kind == kind for f in findings) for kind in Kind}
    candidates = PanelData("candidates", [("dangling", f"{counts[Kind.DANGLING]:,}"), ("dangling wildcards", f"{counts[Kind.DANGLING_WILDCARD]:,}"),
                                          ("on a known service", f"{counts[Kind.RESOLVES]:,}")])
    sent = PanelData("sent", [("DNS lookups", f"{dns.lookups:,}"), ("RDAP requests", f"{rdap.requests:,}"), ("HTTP requests", f"{http.requests:,}")])
    unregistered = sum(1 for f in findings if f.dns is not None and f.dns.domain_status == UNREGISTERED)
    fingerprints = sum(1 for f in findings if f.http and any(any(r.matched.values()) for r in f.http))
    seen = PanelData("seen so far", [("domains not in DNS", f"{unregistered:,}"), ("unclaimed pages", f"{fingerprints:,}")],
                     border="green" if unregistered or fingerprints else "cyan")
    return [candidates, sent, seen]


def _points_at(finding: Finding) -> str:
    # what the name points at, for the report: the hop the service was recognised on (Q5: "cdn.adobeaemcloud.com" next to
    # Adobe Experience Manager, not the end of the chain inside Adobe's own CDN), or the chain's end when no list knows it
    if finding.verdict_from is not None:
        return finding.matches[finding.verdict_from].host
    return finding.candidate.target


def _opinion_text(finding: Finding, source: str) -> str:
    # one list's view for the report: "edge case 50 · Azure App Service", or "-" when that list doesn't know the service
    opinion = finding.opinions.get(source)
    if opinion is None:
        return "-"
    return f"{opinion.verdict.replace('_', ' ')} {opinion.score} · {finding.matches[source].provider.name}"


def _report(display, result: CharonResult, times: dict, elapsed: float, dns, rdap, http, output_path) -> None:
    findings = sorted(result.findings, key=lambda f: (VERDICTS.index(f.verdict), -f.score, f.candidate.name))
    counts = {verdict: sum(f.verdict == verdict for f in findings) for verdict in VERDICTS}
    summary = ", ".join(f"{counts[v]} {VERDICT_WORDS[v]}" for v in VERDICTS)
    headline = f"done in {format_duration(elapsed)}: {len(findings)} candidates, {summary}"

    # each list's own view next to the headline, so a disagreement shows what each list thinks
    sources = list(result.providers)
    lines = [headline]
    for finding in findings:
        flag = " !" if finding.disagreement else ""
        views = "; ".join(f"{source}: {_opinion_text(finding, source).replace(' · ', ', ')}" for source in sources if source in finding.opinions)
        lines.append(f"{finding.verdict}{flag} ({finding.score}): {finding.candidate.name} → {_points_at(finding)} [{views or 'no list knows the service'}]")
        if finding.verdict != NOT_CLAIMABLE:
            lines.append(f"    next: {finding.next_step}")
    if any(f.disagreement for f in findings):
        lines.append("! = the lists disagree; the verdict is the curated list's")

    rows = [(f.verdict + (" !" if f.disagreement else ""), f.score, f.candidate.name, _points_at(f), *(_opinion_text(f, source) for source in sources))
            for f in findings]
    title = "Findings (! = the lists disagree; the verdict is the curated list's)" if any(f.disagreement for f in findings) else "Findings"
    sections = [Section(title, rows, header=("verdict", "score", "name", "points at", *sources))] if rows else []
    sections.append(Section("Checks", [("DNS lookups", f"{dns.lookups:,}"), ("RDAP requests", f"{rdap.requests:,}"), ("HTTP requests", f"{http.requests:,}")]
                            + [(label, format_duration(seconds)) for label, seconds in times.items()] + [("total", format_duration(elapsed))]))
    sections.append(Section("Input", [("file", result.input.path), ("complete", "yes" if result.input.complete else f"no ({result.input.stop_reason})"),
                                      ("outside the scope", f"{result.out_of_scope:,}"), ("no known service", f"{result.no_known_service:,}"),
                                      ("unverified, not checked", f"{result.input.unverified:,}")]))
    display.report(headline, lines, sections)
    if output_path is not None:
        display.info(f"Findings written to {output_path}")


def main() -> None:
    args = CharonCLI.parse_args()
    run(CharonCLI.build_config(args), args.input_path)


if __name__ == "__main__":
    # `python -m Charon.Charon`; the usual ways in are `charon` and `python -m Charon` (__main__.py)
    main()
