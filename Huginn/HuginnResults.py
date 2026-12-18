from dataclasses import dataclass, field
from enum import Enum
import dns.rdatatype


class NameSource(Enum):
    INPUT = "input"            # in the known domains file
    INFERRED = "inferred"      # a parent of a known domain, added by the harvester
    GENERATED = "generated"    # made by the permutator; the only source a wildcard can reject

class StopReason(Enum):
    INTERRUPTED = "interrupted"    # Ctrl-C or kill (SIGINT / SIGTERM)
    STALLED = "stalled"            # the target stopped answering, even at the minimum rate

@dataclass(frozen=True)
class DNSRecord:
    owner: str
    rtype: dns.rdatatype.RdataType
    value: str   # an IP for A/AAAA, a target name for CNAME/DNAME

@dataclass
class FailedQuery:
    name: str
    source: NameSource
    rtype: dns.rdatatype.RdataType
    fails: int

@dataclass
class ResolvedDomain:
    name: str
    source: NameSource
    records: list[DNSRecord]

@dataclass
class DanglingDomain:
    """A name whose CNAME chain ends in a name that doesn't exist: a subdomain-takeover candidate."""
    name: str
    source: NameSource
    records: list[DNSRecord]    # the CNAME chain
    target: str                 # the end of the chain, which doesn't exist

@dataclass
class WildcardParent:
    name: str
    ips: set[str]   # every IP seen across all probes
    rejected: int   # how many candidates were dropped because of it
    dangling_targets: set[str] = field(default_factory=set)    # a wildcard CNAME into a name that doesn't exist: where it points

@dataclass(frozen=True)
class Lie:
    """A pool resolver's claim the trusted resolvers contradicted (decision P1: recorded, to see who lies)."""
    server: str
    name: str
    claim: str      # "exists" or "doesn't exist"


@dataclass
class ResolverResult:
    resolved: list[ResolvedDomain]
    exist_without_ip: list[ResolvedDomain]
    wildcards: dict[str, WildcardParent]
    failed: list[FailedQuery]
    complete: bool = True                   # False when the run was stopped before every name was checked
    stop_reason: StopReason | None = None
    unchecked: int = 0                      # names never finished because the run stopped
    unknown_parents: set[str] = field(default_factory=set)    # parents whose wildcard probes never got an answer
    dangling: list[DanglingDomain] = field(default_factory=list)
    gone: list[str] = field(default_factory=list)   # known names that don't exist (confirmed by the trusted resolvers, when there's a pool)
    unverified: list[ResolvedDomain] = field(default_factory=list)  # generated names with an IP under an unknown parent: real or wildcard, can't tell
    liars: list[Lie] = field(default_factory=list)  # every claim a pool resolver made that the trusted resolvers contradicted


# the exit code a run ends with: 0 when it checked everything, otherwise why it stopped (130 is the usual code for Ctrl-C)
EXIT_CODES = {None: 0, StopReason.STALLED: 1, StopReason.INTERRUPTED: 130}
