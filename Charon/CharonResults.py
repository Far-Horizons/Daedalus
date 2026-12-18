# The data Charon works with: the candidates it reads from Huginn's JSON, and the findings it writes.
# Plain data, no logic, so every other part of Charon can use it.
from dataclasses import dataclass, field
from enum import Enum
import re


class Kind(Enum):
    DANGLING = "dangling"                     # the CNAME chain ends in a name that doesn't exist (Huginn's `dangling`)
    DANGLING_WILDCARD = "dangling_wildcard"   # a wildcard that is a CNAME into a name that doesn't exist: every name below it dangles
    RESOLVES = "resolves"                     # the CNAME chain ends in a name that exists; only HTTP can tell whether it's claimable


# The verdicts, most serious first (decision T8). A finding without one hasn't been judged yet.
CLAIMABLE = "claimable"
EDGE_CASE = "edge_case"
NEEDS_REVIEW = "needs_review"
NOT_CLAIMABLE = "not_claimable"
VERDICTS = (CLAIMABLE, EDGE_CASE, NEEDS_REVIEW, NOT_CLAIMABLE)


# The two provider lists (decision T4) and what they say about a service
CURATED = "curated"         # our own list, Charon/providers/curated.json
COMMUNITY = "community"     # can-i-take-over-xyz's list, Charon/providers/community.json
SOURCES = (CURATED, COMMUNITY)
VULNERABLE = "vulnerable"
NOT_VULNERABLE = "not_vulnerable"
STATUSES = (VULNERABLE, "edge_case", NOT_VULNERABLE)    # "edge_case": possible, but only in some setups
HTTP = "http"           # the target still resolves; the service's page shows whether the name is unclaimed
NXDOMAIN = "nxdomain"   # the name disappears with the resource; whoever creates one with that name gets it
TAKEOVER_KINDS = (HTTP, NXDOMAIN)


@dataclass(frozen=True)
class Record:
    owner: str
    rtype: str      # as text ("CNAME", "A"): Charon reads it from JSON and only compares it
    value: str


@dataclass
class Candidate:
    """A name that might be claimable, as read from Huginn's JSON."""
    name: str               # for a dangling wildcard: "*.dwild.example.com"
    source: str             # Huginn's source ("input", "inferred", "generated"), or "wildcard"
    kind: Kind
    records: list[Record]   # the CNAME chain (and any addresses at its end); empty for a dangling wildcard
    target: str             # the end of the CNAME chain

    def checked_name(self) -> str:
        # the name the scope applies to: a wildcard's own parent
        return self.name.removeprefix("*.")


@dataclass(frozen=True)
class Provider:
    """A service as one of the provider lists describes it."""
    name: str
    source: str                     # CURATED or COMMUNITY
    cname_patterns: tuple[str, ...] # e.g. "s3.*.amazonaws.com": `*` stands for any part of one label (empty: never matched by name)
    takeover: str                   # HTTP or NXDOMAIN
    status: str                     # one of STATUSES
    body_patterns: tuple[re.Pattern, ...]   # the fingerprint: any one found in the page body counts
    http_status: int | None         # the fingerprint's status code, when it has one
    how_to_claim: str | None        # becomes the finding's next step (the community list has none)
    sources: tuple[str, ...]        # links that back the entry up


@dataclass(frozen=True)
class ProviderMatch:
    provider: Provider
    host: str               # the name in the CNAME chain that matched (by fingerprint: the candidate's name)
    pattern: str | None     # the pattern it matched (by fingerprint: None)
    matched_by: str = "cname"   # "cname", or "fingerprint": recognised by its page alone (decision H2), weaker evidence


# What the DNS checks (checkpoint C) can say about a lookup
EXISTS = "exists"               # the name exists (with or without records of the type asked)
FAILED = "failed"               # no resolver gave an answer: nothing is known
REGISTERED = "registered"       # the registrable domain is delegated (it has NS records)
UNREGISTERED = "unregistered"   # the registrable domain doesn't exist in DNS: probably free to register (RDAP confirms, checkpoint D)


@dataclass
class DnsCheck:
    """What the DNS checks found for a dangling candidate. resolves candidates get none: their check is HTTP."""
    target: str                 # NXDOMAIN (still doesn't exist), EXISTS (fixed, or claimed since Huginn's run) or FAILED
    domain: str | None          # the target's registrable domain ("oldcdn-company.com"); None if it has none
    domain_status: str | None   # REGISTERED, UNREGISTERED or FAILED; None when there was nothing to ask
    own_zone: bool              # the target is the target's own (same registrable domain as the name, or inside the scope)
    rdap: str | None = None     # when DNS says unregistered, the registry's answer (checkpoint D): one of RDAP_ANSWERS


# The registry's answer through RDAP (decision N1), for a domain DNS calls unregistered
RDAP_NOT_FOUND = "not_found"    # the registry doesn't know it: unregistered, confirmed
RDAP_FOUND = "found"            # registered after all (on hold, or in a grace period after expiring)
RDAP_NO_SERVER = "no_server"    # the domain's registry has no RDAP service
RDAP_ANSWERS = (RDAP_NOT_FOUND, RDAP_FOUND, RDAP_NO_SERVER, FAILED)


@dataclass
class HttpResult:
    """One request of the HTTP checks (checkpoint D)."""
    url: str
    status: int | None = None           # None when no response came
    redirect: str | None = None         # the Location of a redirect (recorded, not followed)
    tls_error: str | None = None        # a certificate problem; the page was then read without checking the certificate
    error: str | None = None            # why no response came (timeout, refused, ...)
    body: str = ""                      # the first part of the page, for the fingerprints; not written to the output
    matched: dict[str, str | None] = field(default_factory=dict)   # per provider list: the fingerprint text found, or None


@dataclass(frozen=True)
class Evidence:
    """One thing seen, and the points it adds to the score (0 when it explains a verdict without counting toward a takeover)."""
    text: str
    points: int


@dataclass
class Opinion:
    """What one provider list's view of the service leads to (decision T4b), or, when no list knows it, DNS alone."""
    source: str | None              # CURATED, COMMUNITY, or None for a judgement without a known service
    verdict: str                    # one of VERDICTS, decided by the rules in CharonJudge (decision T8)
    score: int                      # 0-100: the evidence points added up
    evidence: list[Evidence]
    next_step: str                  # how to verify it by hand (decision T7: Charon never claims anything)


@dataclass
class Finding:
    """A candidate with what Charon concluded about it. The checks fill in the rest (checkpoints B to E)."""
    candidate: Candidate
    verdict: str | None = None      # one of VERDICTS; None until judged. The headline: from verdict_from's opinion
    score: int | None = None        # 0-100, the evidence points added up; None until judged
    evidence: list[Evidence] = field(default_factory=list)
    opinions: dict[str, Opinion] = field(default_factory=dict)  # per list that knows the service (checkpoint E)
    verdict_from: str | None = None     # the list whose opinion is the headline; None when no list knows the service
    disagreement: bool = False      # both lists know the service and reach different verdicts
    next_step: str | None = None
    matches: dict[str, ProviderMatch] = field(default_factory=dict)   # per provider list (CURATED / COMMUNITY): the service it points at
    dns: DnsCheck | None = None     # dangling candidates only (checkpoint C)
    http: list[HttpResult] | None = None    # resolves candidates only: https and http (checkpoint D)


@dataclass
class HuginnInput:
    """What Charon read from a resolved.json."""
    path: str
    candidates: list[Candidate]
    generated_at: str | None    # when Huginn wrote the file
    complete: bool              # False when the Huginn run was stopped: names it didn't check aren't in the file
    stop_reason: str | None
    unverified: int             # names in Huginn's `unverified` list (real or a wildcard's answer, no telling): not checked


@dataclass
class CharonResult:
    input: HuginnInput
    findings: list[Finding]
    out_of_scope: int = 0       # candidates dropped because their name is outside the scope
    no_known_service: int = 0   # names with a CNAME chain that points at no service either list knows: not checked
    providers: dict[str, int] = field(default_factory=dict)    # per provider list used: how many services it has
