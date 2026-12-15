# A scope entry (like a "*.example.com" line on a program page) covers itself and everything below it.
# Exclusions work the same way: an excluded entry and everything below it are out of scope.


def clean_scope_entry(entry: str) -> str:
    # so entries can be pasted as written on a program page: " *.Example.com. " -> "example.com"
    return entry.strip().lower().rstrip(".").removeprefix("*.")


def covers(entry: str, name: str) -> bool:
    return name == entry or name.endswith("." + entry)


def scope_apex(name: str, scope: list[str]) -> str | None:
    # the broadest scope entry that covers name: everything below it is in scope anyway
    matches = [entry for entry in scope if covers(entry, name)]
    if not matches:
        return None
    return min(matches, key=len)


def is_excluded(name: str, exclude: list[str] | None) -> bool:
    return exclude is not None and any(covers(entry, name) for entry in exclude)


def in_scope(name: str, scope: list[str] | None = None, exclude: list[str] | None = None) -> bool:
    # scope None means no scope was given: only the exclusions count
    if is_excluded(name, exclude):
        return False
    return scope is None or scope_apex(name, scope) is not None
