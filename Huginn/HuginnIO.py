# All of Huginn's file access: reading name lists, and writing a run's result as JSON.
# The JSON writer takes the path as an argument, so Proteus (with its own resolved_path) and Huginn on its own both use it.
from Huginn.HuginnResults import ResolverResult, ResolvedDomain, DanglingDomain
from datetime import datetime, timezone
import dns.rdatatype
import ipaddress
import json
import pathlib
import time


def load_names(path: str | pathlib.Path) -> set[str]:
    # one name per line; stripped, lowercased, a trailing dot removed, empty lines skipped. Checking the names is up to the caller
    names = set()
    with open(path, "r") as f:
        for line in f:
            name = line.strip().lower().rstrip(".")
            if name:
                names.add(name)
    return names


def load_resolver_list(path: str | pathlib.Path) -> tuple[list[str], int]:
    # one IP address per line (IPv4 or IPv6), the format of the common public lists; blank lines and # comments are
    # allowed. Returns the addresses (in file order, each once) and how many lines were skipped because they weren't one
    servers: list[str] = []
    seen: set[str] = set()      # a set to look up in, so a list of tens of thousands stays fast
    skipped = 0
    with open(path, "r") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                address = str(ipaddress.ip_address(line))
            except ValueError:
                skipped += 1
                continue
            if address not in seen:
                seen.add(address)
                servers.append(address)
    return servers, skipped


def file_age_days(path: str | pathlib.Path, now: float | None = None) -> float:
    # how long ago the file was last changed, in days
    now = time.time() if now is None else now
    return (now - pathlib.Path(path).stat().st_mtime) / 86400


def _domain_to_json(domain: ResolvedDomain | DanglingDomain) -> dict:
    return {
        "name": domain.name,
        "source": domain.source.value,
        # records keep the order dnspython gave them, so a CNAME chain reads top to bottom (the chain itself follows from owner -> value)
        "records": [{"owner": r.owner, "rtype": dns.rdatatype.to_text(r.rtype), "value": r.value} for r in domain.records],
    }


def result_to_json(result: ResolverResult) -> dict:
    # JSON has no sets and no enums: ips becomes a sorted list, rtype its text ("A" instead of 1), source its value.
    # Every list is sorted, because the workers finish in a random order and identical runs should give identical files.
    resolved = sorted(result.resolved, key=lambda d: d.name)
    exist_without_ip = sorted(result.exist_without_ip, key=lambda d: d.name)
    dangling = sorted(result.dangling, key=lambda d: d.name)
    failed = sorted(result.failed, key=lambda f: (f.name, dns.rdatatype.to_text(f.rtype)))
    wildcards = sorted(result.wildcards.values(), key=lambda w: w.name)
    unverified = sorted(result.unverified, key=lambda d: d.name)
    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # a stopped run still writes what it found; these say whether it is everything
        "complete": result.complete,
        "stop_reason": result.stop_reason.value if result.stop_reason is not None else None,
        "unchecked": result.unchecked,
        "resolved": [_domain_to_json(d) for d in resolved],
        "exist_without_ip": [_domain_to_json(d) for d in exist_without_ip],
        # CNAME chains that end in a name that doesn't exist: subdomain-takeover candidates
        "dangling": [_domain_to_json(d) | {"target": d.target} for d in dangling],
        # known names that don't exist (anymore): with a resolver pool, confirmed by the trusted resolvers
        "gone": sorted(result.gone),
        "failed": [{"name": f.name, "source": f.source.value, "rtype": dns.rdatatype.to_text(f.rtype), "fails": f.fails} for f in failed],
        # dangling_targets: a wildcard that is itself a CNAME into a name that doesn't exist
        "wildcards": [{"name": w.name, "ips": sorted(w.ips), "dangling_targets": sorted(w.dangling_targets), "rejected": w.rejected}
                      for w in wildcards],
        # parents whose wildcard check never got an answer, and the generated names under them that resolved:
        # real or a wildcard answer, there is no telling
        "unknown_parents": sorted(result.unknown_parents),
        "unverified": [_domain_to_json(d) for d in unverified],
        # every claim a pool resolver made that the trusted resolvers contradicted (decision P1), by address, then name
        "liars": [{"server": lie.server, "name": lie.name, "claim": lie.claim} for lie in sorted(result.liars, key=lambda lie: (lie.server, lie.name))],
    }


def write_result(result: ResolverResult, path: str | pathlib.Path | None) -> None:
    # None means "don't write a file"
    if path is None:
        return
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(result_to_json(result), f, indent=2)
        f.write("\n")
