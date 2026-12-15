# Checking the scope settings (scope and scope_exclude) of a module's config. Every module that takes a scope uses these,
# so a scope is cleaned and checked the same way everywhere. Separate from scope.py, which stays free of imports.
from common.domains import is_valid_domain, parse_domain
from common.scope import covers, clean_scope_entry


def clean_scope_entries(setting: str, entries: list[str]) -> list[str]:
    # each entry cleaned ("*.Example.com." -> "example.com"), duplicates dropped; anything that isn't a domain with a registrable part raises
    if not isinstance(entries, list):
        raise ValueError(f"{setting} ({entries!r}) must be a list")
    if not entries:
        raise ValueError(f"{setting} must contain at least one domain")
    cleaned = []
    rejected = []
    for entry in entries:
        if not isinstance(entry, str):
            rejected.append(entry)
            continue
        clean = clean_scope_entry(entry)
        # parse_domain without a scope is None for a bare public suffix like "com" or "co.uk"
        if not is_valid_domain(clean) or parse_domain(clean) is None:
            rejected.append(entry)
        elif clean not in cleaned:
            cleaned.append(clean)
    if rejected:
        raise ValueError(f"{setting} ({entries}) contains entries that are not a domain with a registrable part (a bare public suffix like 'com' is not allowed): {rejected}")
    return cleaned


def check_exclusions(scope: list[str], scope_exclude: list[str]) -> None:
    # every exclusion must sit strictly inside a scope entry: anything else is a typo, or excludes a whole scope entry
    for entry in scope_exclude:
        inside = [scope_entry for scope_entry in scope if entry != scope_entry and covers(scope_entry, entry)]
        if inside:
            continue
        covered = [scope_entry for scope_entry in scope if covers(entry, scope_entry)]
        if covered:
            raise ValueError(f"scope_exclude entry {entry!r} removes the scope entries {covered} entirely; remove them from scope instead")
        raise ValueError(f"scope_exclude entry {entry!r} is not inside any scope entry ({scope})")
