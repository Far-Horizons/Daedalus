# The data Charon works with: the candidates it reads from Huginn's JSON, and the findings it writes.
# Plain data, no logic, so every other part of Charon can use it.
from dataclasses import dataclass, field
from enum import Enum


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


@dataclass
class Finding:
    """A candidate with what Charon concluded about it. The checks fill in the rest (checkpoints B to E)."""
    candidate: Candidate
    verdict: str | None = None      # one of VERDICTS; None until judged
    score: int | None = None        # 0-100, the evidence points added up; None until judged
    evidence: list[str] = field(default_factory=list)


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
