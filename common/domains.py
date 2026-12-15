# Domain names: what a valid name looks like, and splitting a name into its labels, its registrable domain and suffix.
# Used by every module that handles names (Proteus, Huginn).
import re
from common.scope import scope_apex, is_excluded
from dataclasses import dataclass
import tldextract

LABEL = r'[a-z0-9]([a-z0-9-]*[a-z0-9])?'
LABEL_RE = re.compile(LABEL)
DOMAIN_RE = re.compile(rf'{LABEL}(\.{LABEL})*')

PUNYCODE_PREFIX = "xn--"

DOMAIN_CHAR_LIMIT = 253
LABEL_CHAR_LIMIT = 63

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
