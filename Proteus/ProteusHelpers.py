from ProteusConstants import DOMAIN_RE, LABEL_CHAR_LIMIT, DOMAIN_CHAR_LIMIT
from dataclasses import dataclass
import tldextract

def is_valid_domain(domain: str) -> bool:
    if len(domain) > DOMAIN_CHAR_LIMIT:
        return False
    for label in domain.split("."):
        if len(label) > LABEL_CHAR_LIMIT:
            return False
    return DOMAIN_RE.fullmatch(domain) is not None

@dataclass(frozen=True)
class Domain:
    labels: tuple[str, ...] 
    domain: str
    suffix: str

    @property
    def fqdn(self) -> str:
        return ".".join(self.labels + (self.domain, self.suffix))

    @property
    def apex(self) -> str:
        return ".".join((self.domain, self.suffix))

_extract = tldextract.TLDExtract(suffix_list_urls=())

# --- scope ---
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

def parse_domain(domain: str, scope: list[str] | None = None, exclude: list[str] | None = None) -> Domain | None:
    if is_excluded(domain, exclude):
        return None
    if scope is None:
        # no scope: the apex is the registrable domain from the public suffix list
        ext = _extract(domain)
        if not ext.suffix or not ext.domain:
            return None
        if ext.subdomain:
            labels = tuple(ext.subdomain.split("."))
        else:
            labels = tuple()
        return Domain(labels=labels, domain=ext.domain, suffix=ext.suffix)

    # with a scope, the scope entry is the apex, so nothing above it is ever permuted or probed.
    # Its first label goes in domain and the rest in suffix, so apex and fqdn work as usual;
    # suffix is then not always a public suffix (scope teapot491.messwithdns.com: suffix messwithdns.com)
    apex = scope_apex(domain, scope)
    if apex is None:
        return None
    if domain == apex:
        labels = tuple()
    else:
        labels = tuple(domain[:-len("." + apex)].split("."))
    first_label, _, rest = apex.partition(".")
    return Domain(labels=labels, domain=first_label, suffix=rest)

def parse_domain_set(domains: set[str], scope: list[str] | None = None, exclude: list[str] | None = None) -> set[Domain]:
    parsed_domains = set()
    for domain in domains:
        pd = parse_domain(domain, scope=scope, exclude=exclude)
        if pd is not None:
            parsed_domains.add(pd)
    return parsed_domains
