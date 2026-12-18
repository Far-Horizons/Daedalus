# The provider lists: which service a name points at, and what that service's list says about taking it over.
# Two lists, kept apart (decision T4): our own curated.json and can-i-take-over-xyz's fingerprints.json (community.json).
# Both are turned into the same Provider objects; matching a candidate happens per list, so each keeps its own opinion.
from Charon.CharonNames import first_outside_hop
from Charon.CharonResults import (COMMUNITY, CURATED, HTTP, NOT_VULNERABLE, NXDOMAIN, STATUSES, TAKEOVER_KINDS, Candidate, Provider,
                                  ProviderMatch)
import html
import json
import pathlib
import re

CURATED_KEYS = {"name", "cname_patterns", "takeover", "status", "fingerprint", "how_to_claim", "sources", "checked"}
COMMUNITY_STATUSES = {"Vulnerable": "vulnerable", "Edge case": "edge_case", "Not vulnerable": "not_vulnerable"}
MARKDOWN_LINK = re.compile(r"\]\((https?://[^)\s]+)\)")    # the URL in "[Issue #36](https://...)"


# --- patterns ---

def label_matches(pattern_label: str, label: str) -> bool:
    # one label against one pattern label: `*` stands for any run of characters inside the label (also none)
    parts = [re.escape(part) for part in pattern_label.split("*")]
    return re.fullmatch("[^.]*".join(parts), label) is not None


def host_matches(pattern: str, host: str) -> bool:
    # does host lie below the pattern? "s3.*.amazonaws.com" covers "bucket.s3.eu-west-2.amazonaws.com": the pattern is
    # compared label by label with the end of the host, and the host needs at least one label of its own in front
    # (the customer's part: "s3.amazonaws.com" itself belongs to nobody)
    pattern_labels = pattern.lower().split(".")
    host_labels = host.lower().rstrip(".").split(".")
    if len(host_labels) <= len(pattern_labels):
        return False
    tail = host_labels[-len(pattern_labels):]
    return all(label_matches(p, h) for p, h in zip(pattern_labels, tail))


# --- the curated list ---

def _fail(path, where: str, problem: str):
    raise ValueError(f"{path}: {where}: {problem}")


def _curated_provider(path, index: int, entry) -> Provider:
    where = f"entry {index + 1}" + (f" ({entry.get('name')})" if isinstance(entry, dict) and entry.get("name") else "")
    if not isinstance(entry, dict):
        _fail(path, where, "is not an object")
    missing, unknown = CURATED_KEYS - set(entry), set(entry) - CURATED_KEYS
    if missing or unknown:
        _fail(path, where, f"missing keys {sorted(missing)}, unknown keys {sorted(unknown)}")
    if not isinstance(entry["name"], str) or not entry["name"]:
        _fail(path, where, "name must be a text")
    patterns = entry["cname_patterns"]
    if not isinstance(patterns, list) or not patterns or not all(isinstance(p, str) and p and "" not in p.split(".") for p in patterns):
        _fail(path, where, "cname_patterns must be a list of at least one pattern like \"s3.*.amazonaws.com\"")
    if entry["takeover"] not in TAKEOVER_KINDS:
        _fail(path, where, f"takeover must be one of {list(TAKEOVER_KINDS)}")
    if entry["status"] not in STATUSES:
        _fail(path, where, f"status must be one of {list(STATUSES)}")

    fingerprint = entry["fingerprint"]
    if entry["takeover"] == NXDOMAIN:
        if fingerprint is not None:
            _fail(path, where, "an nxdomain service has no page to fingerprint: fingerprint must be null")
        body, status = [], None
    elif fingerprint is None and entry["status"] == NOT_VULNERABLE:
        # a service that can't be taken over needs no fingerprint: its status decides, its page is never looked at
        # (decision A1, for services like Adobe AEM whose unclaimed page isn't known)
        body, status = [], None
    else:
        if not isinstance(fingerprint, dict) or set(fingerprint) != {"body", "status"}:
            _fail(path, where, "an http service needs a fingerprint {\"body\": [...], \"status\": code or null}, unless it's not_vulnerable")
        body, status = fingerprint["body"], fingerprint["status"]
        if not isinstance(body, list) or not body or not all(isinstance(text, str) and text for text in body):
            _fail(path, where, "fingerprint body must be a list of at least one text")
        if status is not None and (isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599):
            _fail(path, where, "fingerprint status must be an HTTP status code or null")

    if not isinstance(entry["how_to_claim"], str) or not entry["how_to_claim"]:
        _fail(path, where, "how_to_claim must be a text")
    if not isinstance(entry["sources"], list) or not entry["sources"] or not all(isinstance(s, str) and s.startswith("http") for s in entry["sources"]):
        _fail(path, where, "sources must be a list of at least one link")
    if not isinstance(entry["checked"], str) or not re.fullmatch(r"\d{4}-\d\d-\d\d", entry["checked"]):
        _fail(path, where, "checked must be a date like 2026-12-18")

    return Provider(name=entry["name"], source=CURATED, cname_patterns=tuple(p.lower() for p in patterns), takeover=entry["takeover"],
                    status=entry["status"], body_patterns=tuple(re.compile(re.escape(text)) for text in body),    # plain text, matched as it is
                    http_status=status, how_to_claim=entry["how_to_claim"], sources=tuple(entry["sources"]))


def load_curated(path: str | pathlib.Path) -> list[Provider]:
    # our own list (format decided in B2); anything wrong in it stops the run with what and where
    with open(path, "r") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("providers"), list):
        raise ValueError(f"{path}: needs an object with a \"providers\" list")
    providers = [_curated_provider(path, i, entry) for i, entry in enumerate(data["providers"])]
    names = [p.name for p in providers]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f"{path}: services listed more than once: {duplicates}")
    return providers


# --- the community list ---

def community_pattern(fingerprint: str) -> re.Pattern:
    # can-i-take-over-xyz's fingerprints are regular expressions taken from a Markdown table, so some are HTML-escaped
    # ("&#124;" for "|", "&rsquo;"). Unescaped first; one that still isn't a valid regular expression is matched as plain text
    text = html.unescape(fingerprint)
    try:
        return re.compile(text)
    except re.error:
        return re.compile(re.escape(text))


def _community_provider(path, index: int, entry) -> Provider:
    where = f"entry {index + 1}"
    if not isinstance(entry, dict) or not isinstance(entry.get("service"), str):
        _fail(path, where, "is not an object with a service name")
    where += f" ({entry['service']})"
    if entry.get("status") not in COMMUNITY_STATUSES:
        _fail(path, where, f"unknown status {entry.get('status')!r}; Charon knows {list(COMMUNITY_STATUSES)}")
    cnames = entry.get("cname") or []
    fingerprint = entry.get("fingerprint") or ""
    if not isinstance(cnames, list) or not all(isinstance(c, str) for c in cnames) or not isinstance(fingerprint, str):
        _fail(path, where, "cname must be a list of domains and fingerprint a text")
    nxdomain = bool(entry.get("nxdomain")) or fingerprint == "NXDOMAIN"
    http_status = entry.get("http_status")
    if http_status is not None and (isinstance(http_status, bool) or not isinstance(http_status, int)):
        _fail(path, where, "http_status must be a whole number or null")
    links = MARKDOWN_LINK.findall(f"{entry.get('discussion') or ''} {entry.get('documentation') or ''}")
    patterns = tuple(dict.fromkeys(c.strip().lower() for c in cnames if c.strip()))     # in order, each once (Azure lists some twice)
    body = () if nxdomain or not fingerprint else (community_pattern(fingerprint),)
    return Provider(name=entry["service"], source=COMMUNITY, cname_patterns=patterns, takeover=NXDOMAIN if nxdomain else HTTP,
                    status=COMMUNITY_STATUSES[entry["status"]], body_patterns=body, http_status=None if nxdomain else http_status,
                    how_to_claim=None, sources=tuple(links))


def community_providers(data, where: str) -> list[Provider]:
    # converts the list's entries; `where` names the file (or download) in error messages
    if not isinstance(data, list):
        raise ValueError(f"{where}: needs a list of services, like can-i-take-over-xyz's fingerprints.json")
    return [_community_provider(where, i, entry) for i, entry in enumerate(data)]


def load_community(path: str | pathlib.Path) -> list[Provider]:
    # the pinned copy of can-i-take-over-xyz's fingerprints.json, stored unchanged (B3) and converted here
    with open(path, "r") as f:
        return community_providers(json.load(f), str(path))


# --- matching a candidate ---

def match(candidate: Candidate, providers: list[Provider], scope: list[str]) -> ProviderMatch | None:
    # the service the candidate points at, according to one list: the service of the first name the CNAME chain leads to
    # outside the target's own names (decision CH1, CharonNames.first_outside_hop). If the list doesn't know that name,
    # the service is unknown, even if it knows a name further down the chain: those belong to the service itself (on
    # canterbury.ac.nz, x.azurestaticapps.net led on to Microsoft's own Traffic Manager, and Adobe's AEM to its Fastly).
    # Within that name, the list's order counts
    host = first_outside_hop(candidate, scope)
    if host is None:
        return None
    for provider in providers:
        for pattern in provider.cname_patterns:
            if host_matches(pattern, host):
                return ProviderMatch(provider=provider, host=host, pattern=pattern)
    return None
