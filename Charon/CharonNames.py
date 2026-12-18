# Whose names are whose: the target's own names, and the first name in a CNAME chain that leaves them. One rule, used by the
# DNS checks (is a dangling target the target's own?) and by the provider matching (which hop is the service?)
from Charon.CharonIO import chain_hops
from Charon.CharonResults import Candidate
from common.domains import parse_domain
from common.scope import in_scope


def registrable_domain(name: str) -> str | None:
    # "x.oldcdn-company.co.uk" -> "oldcdn-company.co.uk", from the public suffix list; None for a bare suffix or an odd name
    parsed = parse_domain(name)
    return parsed.apex if parsed is not None else None


def is_own_name(host: str, candidate: Candidate, scope: list[str]) -> bool:
    # decision N2: only the target can create a name under its own registrable domain or anywhere inside the scope
    # (the exclusions don't count here: an excluded part of the target's domains is still the target's)
    name_domain = registrable_domain(candidate.checked_name())
    same_domain = name_domain is not None and name_domain == registrable_domain(host)
    return same_domain or in_scope(host, scope)


def first_outside_hop(candidate: Candidate, scope: list[str]) -> str | None:
    # the first name the CNAME chain leads to outside the target's own names (decision CH1): the resource a takeover would
    # need, typically the customer's name at a service (x.azurestaticapps.net). What comes after it belongs to the service
    # (its load balancers, CDNs, other services it runs on). None when the chain never leaves the target's names.
    # A dangling wildcard has no chain, only its target
    hops = chain_hops(candidate.name, candidate.records) or [candidate.target]
    return next((host for host in hops if not is_own_name(host, candidate, scope)), None)
