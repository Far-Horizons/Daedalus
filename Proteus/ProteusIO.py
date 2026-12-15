from ProteusConfig import ProteusConfig
from ProteusConstants import LABEL_RE
from ProteusResults import ResolverResult, ResolvedDomain, DanglingDomain
from collections.abc import Iterable
from datetime import datetime, timezone
import dns.rdatatype
import json
import re
import pathlib


class ProteusIO:
    def __init__(self, config: ProteusConfig):
        self.config = config

    @staticmethod
    def _load_lines(path, pattern: re.Pattern[str] | str | None = None, line_limit=None) -> list[str]:
        lines = []
        seen = set()
        with open(path, "r") as f:
            for line in f:
                if line_limit is not None and len(lines) >= line_limit:
                    break
                line = line.strip().lower()
                if not line:
                    continue
                if pattern is None or re.fullmatch(pattern, line):
                    if line not in seen:
                        seen.add(line)
                        lines.append(line)
        return lines

    def load_known(self) -> list[str]:
        return self._load_lines(self.config.known_path) # regex validation handled by harvester

    def load_common(self) -> list[str]:
        return self._load_lines(self.config.common_path, LABEL_RE, line_limit=self.config.max_common_words)

    @staticmethod
    def _write_lines(path: str | pathlib.Path, lines: Iterable[str]) -> None:
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            for line in lines:
                f.write(line + "\n")
                

    def write_generated_domains(self, gen_domains: Iterable[str]) -> None:
        if self.config.gen_domains_path is None:
            return
        self._write_lines(self.config.gen_domains_path, gen_domains)

    @staticmethod
    def _domain_to_json(domain: ResolvedDomain | DanglingDomain) -> dict:
        return {
            "name": domain.name,
            "source": domain.source.value,
            # records keep the order dnspython gave them, so a CNAME chain reads top to bottom (the chain itself follows from owner -> value)
            "records": [{"owner": r.owner, "rtype": dns.rdatatype.to_text(r.rtype), "value": r.value} for r in domain.records],
        }

    @staticmethod
    def _result_to_json(result: ResolverResult) -> dict:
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
            "resolved": [ProteusIO._domain_to_json(d) for d in resolved],
            "exist_without_ip": [ProteusIO._domain_to_json(d) for d in exist_without_ip],
            # CNAME chains that end in a name that doesn't exist: subdomain-takeover candidates
            "dangling": [ProteusIO._domain_to_json(d) | {"target": d.target} for d in dangling],
            "failed": [{"name": f.name, "source": f.source.value, "rtype": dns.rdatatype.to_text(f.rtype), "fails": f.fails} for f in failed],
            # dangling_targets: a wildcard that is itself a CNAME into a name that doesn't exist
            "wildcards": [{"name": w.name, "ips": sorted(w.ips), "dangling_targets": sorted(w.dangling_targets), "rejected": w.rejected}
                          for w in wildcards],
            # parents whose wildcard check never got an answer, and the generated names under them that resolved:
            # real or a wildcard answer, there is no telling
            "unknown_parents": sorted(result.unknown_parents),
            "unverified": [ProteusIO._domain_to_json(d) for d in unverified],
        }

    def write_resolver_result(self, result: ResolverResult) -> None:
        if self.config.resolved_path is None:
            return
        path = pathlib.Path(self.config.resolved_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self._result_to_json(result), f, indent=2)
            f.write("\n")
