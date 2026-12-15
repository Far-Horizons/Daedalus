from dataclasses import dataclass, field
from ProteusConstants import LABEL_CHAR_LIMIT
import ProteusHelpers
import ProteusScope
from collections import Counter
import dns.rdatatype
import pathlib
import json

PROTEUS_CONFIG = pathlib.Path(__file__).parent / "proteus_config.json"

@dataclass # defaults are determined here
class ProteusConfig:
    # IO settings
    known_path      : str | pathlib.Path
    common_path     : str | pathlib.Path        = pathlib.Path(__file__).parent / "common_words/most_common.txt"
    max_common_words: int | None                = None  # Maximum amount of common words used in the word list for the permutator. None means limit is set equal to max permutation words.
    gen_domains_path: str | pathlib.Path | None = pathlib.Path(__file__).parent / "outputs/gen_domains.txt" # default file name for generated domains. None means generated domains are not outputted to a file
    resolved_path   : str | pathlib.Path | None = pathlib.Path(__file__).parent / "outputs/resolved.json"

    # Scope settings: each entry covers itself and everything below it ("*.example.com" is accepted and means example.com)
    scope           : list[str] | None = None   # required when resolve is on. None means no scope: the apex comes from the public suffix list
    scope_exclude   : list[str] | None = None   # out of scope, even inside a scope entry

    # Output settings
    silent          : bool = False   # no progress, summary or other information on stderr; errors still show

    # Harvester settings
    harvest_split_hyphens: bool = True

    # Permutator word list settings
    max_permutation_words:  int | None  = 500   # Maximum amount of words used by the permutator
    common_word_priority:   bool        = True  # Should the common word list have priority over harvested words?
    min_word_occurrence:    int | None  = None  # Minimum amount of times a word needs to be harvested before being used in the permutator

    # Permutation Strategy toggles
    enable_prepend          : bool = True
    enable_insert           : bool = True
    enable_hyphenate        : bool = True
    enable_concat           : bool = True
    enable_replace          : bool = True
    enable_add_numbers      : bool = True
    enable_replace_numbers  : bool = True

    # Permutation Strategy depth toggles
    # If deep_all is set to True, the other depth toggles default to True. They can be individually set to False.
    # If deep_all is set to False, the other depth toggles default to False. They can be individually set to True.
    deep_all            : bool        = True
    deep_hyphenate      : bool | None = None
    deep_concat         : bool | None = None
    deep_add_numbers    : bool | None = None

    # Permutation Strategy customization
    numbers_floor               : int   = 0     # inclusive
    numbers_ceiling             : int   = 9     # inclusive
    numbers_zero_padding        : bool  = True  # This causes the permutator to also do zero padding, without zero padding will still be done
    numbers_zero_padding_depth  : int   = 2     # The maximum digits a number will be padded to. For example, with depth 3, and number 1, the following will be generated: 1, 01, 001.

    # Resolver Settings
    resolve                 : bool      = True
    resolver_workers        : int       = 20
    resolver_timeout        : float     = 2.0
    resolver_lifetime       : float     = 5.0
    resolver_max_attempts   : int       = 3
    resolver_rate           : int       = 50    # lookups per second at the start, and the most it will speed up to
    resolver_min_rate       : int       = 1     # the least it will slow down to when lookups get no answer
    resolver_rtypes         : list[str] = field(default_factory=lambda: ["A", "AAAA"])
    wildcard_detection      : bool      = True
    wildcard_probes         : int       = 3
    wildcard_probe_length   : int       = 8

    def __post_init__(self):
        # consistency checks
        self.enforce_consistency()
        # ensure depth is set correctly
        self.configure_depth()

    @classmethod # any setting in the JSON will override the default. arguments can override the JSON settings and defaults
    def from_json(cls, known_path: str| pathlib.Path, cfg_path: str | pathlib.Path | None = None, override: dict[str, str | int | bool] | None = None) -> "ProteusConfig":
        use_default = cfg_path is None
        if use_default:
            cfg_path = PROTEUS_CONFIG

        try:
            with open(cfg_path, "r") as f:
                cfg = json.load(f)
        except FileNotFoundError:
            if not use_default:
                raise
            cfg = {}

        if override is not None:
            cfg.update(override)

        return cls(known_path=known_path, **cfg)

    def configure_depth(self):
        if self.deep_hyphenate is None:
            self.deep_hyphenate = self.deep_all
        if self.deep_concat is None:
            self.deep_concat = self.deep_all
        if self.deep_add_numbers is None:
            self.deep_add_numbers = self.deep_all

    def enforce_consistency(self):
        # max common words can't be more than the max permutation words
        if self.max_common_words is not None and self.max_permutation_words is not None and self.max_common_words > self.max_permutation_words:
            raise ValueError(f"max_common_words ({self.max_common_words}) can't be more than max_permutation_words ({self.max_permutation_words})")
        
        # if a max permutation words is set, but no max common words, cap max common words at max permutation words
        if self.max_common_words is None and self.max_permutation_words is not None:
            self.max_common_words = self.max_permutation_words

        # ensure gen_domains_path is not a directory
        if self.gen_domains_path is not None:
            test_path = pathlib.Path(self.gen_domains_path)
            if test_path.is_dir():
                raise ValueError(f"gen_domains_path ({self.gen_domains_path!r}) is a directory, this output should be a file")

        # ensure numbers_floor is not above numbers_ceiling
        if self.numbers_floor > self.numbers_ceiling:
            raise ValueError(f"numbers_floor ({self.numbers_floor}) can't be larger than numbers_ceiling ({self.numbers_ceiling})")

        # ensure numbers_floor is not negative, as this leads to cases like `api--1`
        if self.numbers_floor < 0:
            raise ValueError(f"numbers_floor ({self.numbers_floor}) can't be smaller than 0")

        # ensure numbers_zero_padding_depth is never smaller than 1, as this is not a meaningful value
        if self.numbers_zero_padding_depth <= 0:
            raise ValueError(f"numbers_zero_padding_depth ({self.numbers_zero_padding_depth}) can't be smaller than 1. To turn padding off, set numbers_zero_padding to False")

        # scope checks
        if self.scope is not None:
            self.scope = self._clean_scope_entries("scope", self.scope)
        if self.scope_exclude is not None:
            self.scope_exclude = self._clean_scope_entries("scope_exclude", self.scope_exclude)
        if self.scope is not None and self.scope_exclude is not None:
            for entry in self.scope_exclude:
                # strictly inside a scope entry: anything else is a typo or excludes a whole scope entry
                inside = [scope_entry for scope_entry in self.scope if entry != scope_entry and ProteusScope.covers(scope_entry, entry)]
                if inside:
                    continue
                covered = [scope_entry for scope_entry in self.scope if ProteusScope.covers(entry, scope_entry)]
                if covered:
                    raise ValueError(f"scope_exclude entry {entry!r} removes the scope entries {covered} entirely; remove them from scope instead")
                raise ValueError(f"scope_exclude entry {entry!r} is not inside any scope entry ({self.scope})")

        # resolver setting checks
        if self.resolve:
            if self.scope is None:
                raise ValueError("scope is required when resolve is enabled, so no DNS traffic goes outside the target. Set it with --scope DOMAIN, or turn resolving off with --no-resolve")

            if self.resolved_path is not None:
                test_path = pathlib.Path(self.resolved_path)
                if test_path.is_dir():
                    raise ValueError(f"resolved_path ({self.resolved_path!r}) is a directory, this output should be a file")
            
            if self.resolver_workers < 1:
                raise ValueError(f"resolver_workers ({self.resolver_workers}) needs to be at least 1 when resolve is enabled. To turn off the resolve, set resolve to False")

            if self.resolver_timeout <= 0:
                raise ValueError(f"resolver_timeout ({self.resolver_timeout}) needs to be larger than 0, as 0 would instantaneously time out any attempt to resolve a domain")

            if self.resolver_lifetime < self.resolver_timeout:
                raise ValueError(f"resolver_lifetime ({self.resolver_lifetime}) needs to be equal to or larger than resolver_timeout ({self.resolver_timeout}), as the lifetime may otherwise cut short the resolver attempts")

            if self.resolver_max_attempts < 1:
                raise ValueError(f"resolver_max_attempts ({self.resolver_max_attempts}) needs to be at least 1 when resolve is enabled. To turn off the resolve, set resolve to False")

            if self.resolver_rate < 1:
                raise ValueError(f"resolver_rate ({self.resolver_rate}) needs to be at least 1 lookup per second when resolve is enabled. To turn off the resolve, set resolve to False")

            if self.resolver_min_rate < 1:
                raise ValueError(f"resolver_min_rate ({self.resolver_min_rate}) needs to be at least 1 lookup per second")

            if self.resolver_min_rate > self.resolver_rate:
                raise ValueError(f"resolver_min_rate ({self.resolver_min_rate}) can't be larger than resolver_rate ({self.resolver_rate}), the rate it starts at and never goes above")

            if not self.resolver_rtypes:
                raise ValueError(f"resolver_rtypes ({self.resolver_rtypes}) needs to contain at least 1 record type when resolve is enabled. To turn off the resolve, set resolve to False")

            rejected_rtypes = []
            rtype_counter = Counter()
            if not isinstance(self.resolver_rtypes, list):
                raise ValueError(f"resolver_rtypes ({self.resolver_rtypes}) must be a list")
            for rtype in self.resolver_rtypes:
                try:
                    rtype_counter[dns.rdatatype.from_text(rtype)] += 1
                except dns.rdatatype.UnknownRdatatype:
                    rejected_rtypes.append(rtype)
            if rejected_rtypes:
                raise ValueError(f"resolver_rtypes ({self.resolver_rtypes}) contains the following unknown record types: {rejected_rtypes}")
            if dns.rdatatype.RdataType.A not in rtype_counter and dns.rdatatype.RdataType.AAAA not in rtype_counter:
                raise ValueError(f"resolver_rtypes ({self.resolver_rtypes}) must contain at least A or AAAA records")
            duplicated_rtypes = [rtype for rtype, count in rtype_counter.items() if count > 1]
            if duplicated_rtypes:
                raise ValueError(f"resolver_rtypes ({self.resolver_rtypes}) contains the following record types multiple times: {duplicated_rtypes}")
            
            if self.wildcard_detection:
                if self.wildcard_probes < 1:
                    raise ValueError(f"wildcard_probes ({self.wildcard_probes}) needs to be at least 1 when wildcard detection is enabled. To turn off the wildcard detection, set wildcard_detection to False")

                if self.wildcard_probe_length < 1 or self.wildcard_probe_length > LABEL_CHAR_LIMIT:
                    raise ValueError(f"wildcard_probe_length ({self.wildcard_probe_length}) needs to be between 1 and {LABEL_CHAR_LIMIT}")

    @staticmethod
    def _clean_scope_entries(setting: str, entries: list[str]) -> list[str]:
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
            clean = ProteusScope.clean_scope_entry(entry)
            # parse_domain without a scope is None for a bare public suffix like "com" or "co.uk"
            if not ProteusHelpers.is_valid_domain(clean) or ProteusHelpers.parse_domain(clean) is None:
                rejected.append(entry)
            elif clean not in cleaned:
                cleaned.append(clean)
        if rejected:
            raise ValueError(f"{setting} ({entries}) contains entries that are not a domain with a registrable part (a bare public suffix like 'com' is not allowed): {rejected}")
        return cleaned
