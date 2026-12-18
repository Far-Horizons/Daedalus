from dataclasses import dataclass, field, fields
from common.display import check_output_settings
from common.domains import LABEL_CHAR_LIMIT
from common.scope_settings import clean_scope_entries, check_exclusions
from collections import Counter
import dns.rdatatype
import ipaddress
import pathlib
import json
import math

HUGINN_CONFIG = pathlib.Path(__file__).parent / "huginn_config.json"
MIN_IN_FLIGHT = 20          # the fewest lookups in flight when it's worked out from the rate
MAX_IN_FLIGHT = 50_000      # and the most: a safety ceiling, so an extreme rate can't start millions of workers
# Cloudflare's published IPv4 and IPv6 ranges (www.cloudflare.com/ips-v4 and /ips-v6, fetched 2026-12-18), the default for
# pool_exclude_networks: on canterbury.ac.nz, 93% of the pool resolvers caught lying (2,679 of 2,875) were in them.
# Refreshed by hand (decision D3)
CLOUDFLARE_NETWORKS = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
                       "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
                       "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
                       "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"]


@dataclass # defaults are determined here
class HuginnConfig:
    # Scope settings: each entry covers itself and everything below it ("*.example.com" is accepted and means example.com)
    scope           : list[str] | None = None   # required: Huginn never sends a query outside the scope
    scope_exclude   : list[str] | None = None   # out of scope, even inside a scope entry

    # Output settings
    resolved_path   : str | pathlib.Path | None = pathlib.Path(__file__).parent / "outputs/resolved.json"  # where a run on its own writes its JSON. None means no file
    silent          : bool = False   # no progress, summary or other information on stderr; errors still show
    output          : str = "rich"   # "rich": a live dashboard in a terminal; "plain": lines of text (used anyway when stderr isn't a terminal)
    verbose         : int = 0        # with the rich style: 1 prints events (rate changes, liars, finds) above the dashboard, 2 also every dropped pool resolver

    # Resolver settings
    resolver_workers        : int | None = None  # the most lookups in flight at once. None: worked out from the rate (see lookups_in_flight)
    resolver_timeout        : float     = 2.0   # how long one sent query waits for its answer
    resolver_max_attempts   : int       = 3     # how often a record type is sent before giving up on it
    resolver_rate           : int       = 50    # lookups per second at the start, and the most it will speed up to
    resolver_min_rate       : int       = 1     # the least it will slow down to when lookups get no answer
    resolver_rtypes         : list[str] = field(default_factory=lambda: ["A", "AAAA"])
    wildcard_detection      : bool      = True
    wildcard_probes         : int       = 3
    wildcard_probe_length   : int       = 8

    # Resolver pool: public DNS resolvers to spread the queries over (see HuginnResolverPool)
    resolvers_path          : str | pathlib.Path | None = None  # a file with one resolver IP per line. None: this machine's DNS servers, no pool
    per_resolver_rate       : int       = 10    # the most lookups per second any one resolver in the pool gets
    pool_exclude_networks   : list[str] = field(default_factory=lambda: list(CLOUDFLARE_NETWORKS))  # resolvers on the list inside these never enter the pool
    pool_unconfirmed_claims : int       = 3     # claims that a name exists the trusted resolvers could never confirm, before a pool resolver is dropped
    # Trusted resolvers: only used with a resolver list. Wildcard probes go through them, and every positive from the pool
    # (and every known name the pool says is gone) is asked again through them; their answer is the one that counts.
    # Only unfiltered resolvers: a filtering one (like Quad9's 9.9.9.9) answers NXDOMAIN for names on its blocklists, which
    # would drop real names and blame honest pool resolvers for lying. Two addresses each of Cloudflare and Google. Not
    # Quad9: twice now (9.9.9.9, then the unfiltered 9.9.9.10 / 149.112.112.10) it blocked our whole address for about a
    # minute at a time during wildcard probing, and slowing down doesn't end such a block
    trusted_resolvers       : list[str] = field(default_factory=lambda: ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"])
    trusted_rate            : int       = 50    # the most lookups per second any one trusted resolver gets

    # Advanced tuning: how the run reacts and how it reports. The defaults come from real runs; change them with care
    pacer_window            : int       = 100   # lookups per rate decision (the run's pacer and each trusted resolver's)
    pacer_window_seconds    : float     = 10.0  # ... or seconds per decision, whichever comes first (with at least 20 lookups)
    pacer_slow_down_share   : float     = 0.20  # this share or more of a window unanswered: halve the rate
    pacer_speed_up_share    : float     = 0.05  # this share or less unanswered: raise the rate
    pacer_speed_up_step     : float     = 0.10  # raise it by this share of the maximum rate
    pacer_stall_share       : float     = 0.50  # this share or more unanswered while already at the minimum rate: the run stops
    pacer_low_rate_share    : float     = 0.10  # at or below this share of the maximum rate, any window under the slow-down share speeds up
    retry_cooldown          : float     = 2.0   # seconds a failed name (or probe parent) waits before its next try, doubled each time
    canary_in_flight        : int       = 200   # resolvers on the list checked with the canaries at the same time
    pool_timeouts_in_a_row  : int       = 2     # timeouts the trusted resolvers could answer, in a row, that drop a pool resolver
    pool_low_share          : float     = 0.10  # warn when fewer than this share of the resolvers that passed are left
    trusted_min_rate        : int       = 1     # the slowest a trusted resolver's pacer goes, in lookups per second
    resolver_list_stale_days: int       = 7     # a resolver list older than this many days gets a warning
    progress_interval       : float     = 5.0   # seconds between status lines

    def __post_init__(self):
        self.enforce_consistency()

    @classmethod # any setting in the JSON overrides the default; override (the command-line flags) overrides both
    def from_json(cls, cfg_path: str | pathlib.Path | None = None, override: dict | None = None) -> "HuginnConfig":
        use_default = cfg_path is None
        if use_default:
            cfg_path = HUGINN_CONFIG
        try:
            with open(cfg_path, "r") as f:
                cfg = json.load(f)
        except FileNotFoundError:
            if not use_default:
                raise
            cfg = {}
        if override is not None:
            cfg.update(override)
        return cls(**cfg)

    def enforce_consistency(self):
        # scope checks: Huginn always resolves, so a scope is always required
        if self.scope is None:
            raise ValueError("scope is required, so no DNS traffic goes outside the target. Set it with --scope DOMAIN")
        self.scope = clean_scope_entries("scope", self.scope)
        if self.scope_exclude is not None:
            self.scope_exclude = clean_scope_entries("scope_exclude", self.scope_exclude)
            check_exclusions(self.scope, self.scope_exclude)

        if self.resolved_path is not None:
            test_path = pathlib.Path(self.resolved_path)
            if test_path.is_dir():
                raise ValueError(f"resolved_path ({self.resolved_path!r}) is a directory, this output should be a file")

        check_output_settings(self)

        if self.resolver_workers is not None and self.resolver_workers < 1:
            raise ValueError(f"resolver_workers ({self.resolver_workers}) needs to be at least 1, or None to work it out from the rate")

        if self.resolver_timeout <= 0:
            raise ValueError(f"resolver_timeout ({self.resolver_timeout}) needs to be larger than 0, as 0 would instantaneously time out any attempt to resolve a domain")

        if self.resolver_max_attempts < 1:
            raise ValueError(f"resolver_max_attempts ({self.resolver_max_attempts}) needs to be at least 1")

        if self.resolver_rate < 1:
            raise ValueError(f"resolver_rate ({self.resolver_rate}) needs to be at least 1 lookup per second")

        if self.resolver_min_rate < 1:
            raise ValueError(f"resolver_min_rate ({self.resolver_min_rate}) needs to be at least 1 lookup per second")

        if self.resolver_min_rate > self.resolver_rate:
            raise ValueError(f"resolver_min_rate ({self.resolver_min_rate}) can't be larger than resolver_rate ({self.resolver_rate}), the rate it starts at and never goes above")

        if not self.resolver_rtypes:
            raise ValueError(f"resolver_rtypes ({self.resolver_rtypes}) needs to contain at least 1 record type")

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

        if self.resolvers_path is not None and not pathlib.Path(self.resolvers_path).is_file():
            raise ValueError(f"resolvers_path ({self.resolvers_path!r}) is not a file; it should list one resolver IP address per line")

        if self.per_resolver_rate < 1:
            raise ValueError(f"per_resolver_rate ({self.per_resolver_rate}) needs to be at least 1 lookup per second")

        if not isinstance(self.pool_exclude_networks, list):
            raise ValueError(f"pool_exclude_networks ({self.pool_exclude_networks!r}) must be a list of networks like \"162.158.0.0/15\" (empty: none)")
        not_networks = []
        for network in self.pool_exclude_networks:
            try:
                ipaddress.ip_network(network)
            except (ValueError, TypeError):
                not_networks.append(network)
        if not_networks:
            raise ValueError(f"pool_exclude_networks contains entries that aren't a network like \"162.158.0.0/15\": {not_networks}")

        if self.pool_unconfirmed_claims < 1:
            raise ValueError(f"pool_unconfirmed_claims ({self.pool_unconfirmed_claims}) needs to be at least 1")

        if not isinstance(self.trusted_resolvers, list) or not self.trusted_resolvers:
            raise ValueError(f"trusted_resolvers ({self.trusted_resolvers!r}) needs to be a list of at least one resolver IP address")
        not_addresses = []
        for address in self.trusted_resolvers:
            try:
                ipaddress.ip_address(address)
            except (ValueError, TypeError):
                not_addresses.append(address)
        if not_addresses:
            raise ValueError(f"trusted_resolvers ({self.trusted_resolvers}) contains entries that aren't an IP address: {not_addresses}")

        if self.trusted_rate < 1:
            raise ValueError(f"trusted_rate ({self.trusted_rate}) needs to be at least 1 lookup per second")

        self.check_tuning()

        if self.wildcard_detection:
            if self.wildcard_probes < 1:
                raise ValueError(f"wildcard_probes ({self.wildcard_probes}) needs to be at least 1 when wildcard detection is enabled. To turn off the wildcard detection, set wildcard_detection to False")

            if self.wildcard_probe_length < 1 or self.wildcard_probe_length > LABEL_CHAR_LIMIT:
                raise ValueError(f"wildcard_probe_length ({self.wildcard_probe_length}) needs to be between 1 and {LABEL_CHAR_LIMIT}")


    def check_tuning(self) -> None:
        # the advanced tuning settings
        if self.pacer_window < 1:
            raise ValueError(f"pacer_window ({self.pacer_window}) needs to be at least 1 lookup")
        if self.pacer_window_seconds <= 0:
            raise ValueError(f"pacer_window_seconds ({self.pacer_window_seconds}) needs to be larger than 0 seconds")
        for name in ("pacer_slow_down_share", "pacer_speed_up_share", "pacer_speed_up_step", "pacer_stall_share", "pacer_low_rate_share", "pool_low_share"):
            value = getattr(self, name)
            if not 0 <= value <= 1:
                raise ValueError(f"{name} ({value}) is a share: it needs to be between 0 and 1")
        if self.pacer_speed_up_step == 0:
            raise ValueError("pacer_speed_up_step (0) needs to be larger than 0, or the rate could never recover after slowing down")
        if not self.pacer_speed_up_share < self.pacer_slow_down_share <= self.pacer_stall_share:
            raise ValueError(f"the pacer shares need pacer_speed_up_share ({self.pacer_speed_up_share}) < pacer_slow_down_share "
                             f"({self.pacer_slow_down_share}) <= pacer_stall_share ({self.pacer_stall_share}): speeding up must take "
                             f"fewer failures than slowing down, and a stall at least as many")
        if self.retry_cooldown < 0:
            raise ValueError(f"retry_cooldown ({self.retry_cooldown}) can't be negative")
        if self.canary_in_flight < 1:
            raise ValueError(f"canary_in_flight ({self.canary_in_flight}) needs to be at least 1")
        if self.pool_timeouts_in_a_row < 1:
            raise ValueError(f"pool_timeouts_in_a_row ({self.pool_timeouts_in_a_row}) needs to be at least 1")
        if not 1 <= self.trusted_min_rate <= self.trusted_rate:
            raise ValueError(f"trusted_min_rate ({self.trusted_min_rate}) needs to be between 1 and trusted_rate ({self.trusted_rate}) lookups per second")
        if self.resolver_list_stale_days < 0:
            raise ValueError(f"resolver_list_stale_days ({self.resolver_list_stale_days}) can't be negative")
        if self.progress_interval <= 0:
            raise ValueError(f"progress_interval ({self.progress_interval}) needs to be larger than 0 seconds")

    def pacer_settings(self) -> dict:
        # the pacer thresholds as the Pacer takes them, for the run's pacer and each trusted resolver's
        return {"window_size": self.pacer_window, "window_seconds": self.pacer_window_seconds, "slow_down_share": self.pacer_slow_down_share, "speed_up_share": self.pacer_speed_up_share,
                "speed_up_step": self.pacer_speed_up_step, "stall_share": self.pacer_stall_share, "low_rate_share": self.pacer_low_rate_share}

    def lookups_in_flight(self) -> int:
        # How many lookups may wait for an answer at once. The rate says how many start per second, and in the worst case
        # each one waits the full timeout, so rate x timeout keeps the rate reachable even when everything is slow.
        # At least 20, as before, and at most MAX_IN_FLIGHT. resolver_workers, when set, is used as it is.
        if self.resolver_workers is not None:
            return self.resolver_workers
        return min(MAX_IN_FLIGHT, max(MIN_IN_FLIGHT, math.ceil(self.resolver_rate * self.resolver_timeout)))


# The settings a module that calls Huginn (Proteus) passes through as they are. The other six (scope, scope_exclude, silent,
# output, verbose, resolved_path) the caller has its own versions of: it hands over its scope and how to show the run, and
# writes its own JSON.
SET_BY_CALLER = {"scope", "scope_exclude", "silent", "output", "verbose", "resolved_path"}
RESOLVER_SETTINGS = {setting.name for setting in fields(HuginnConfig)} - SET_BY_CALLER
