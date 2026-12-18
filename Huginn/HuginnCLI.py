import argparse
from Huginn.HuginnConfig import HuginnConfig

# Every flag is named after the HuginnConfig setting it belongs to (argparse turns "--resolver-rate" into args.resolver_rate),
# and none has a default here: None means "not given", so build_config() can tell a real value apart from a flag left out.
# The on/off settings use BooleanOptionalAction (--wildcard-detection / --no-wildcard-detection), also None when not given.


def add_resolver_arguments(parser: argparse.ArgumentParser) -> None:
    # the resolver settings, on Huginn's own command line and on Proteus's (Proteus passes them on to Huginn)
    resolver = parser.add_argument_group("Resolver settings (Huginn)")
    resolver.add_argument("--resolver-workers", type=int, metavar="N", help="maximum amount of DNS lookups waiting for an answer at the same time (default: worked out from the rate, rate x timeout, at least 20)")
    resolver.add_argument("--resolver-timeout", type=float, metavar="SECONDS", help="how long one sent query waits for its answer")
    resolver.add_argument("--resolver-max-attempts", type=int, metavar="N", help="how often a record type is sent before giving up on it")
    resolver.add_argument("--resolver-rate", type=int, metavar="N", help="lookups per second at the start, and the most it speeds up to; it slows down when lookups get no answer")
    resolver.add_argument("--resolver-min-rate", type=int, metavar="N", help="the least it slows down to, in lookups per second")
    # nargs="+" takes every following argument that isn't a flag, so a positional argument has to come before this flag
    resolver.add_argument("--resolver-rtypes", nargs="+", metavar="TYPE", help="record types to look up, e.g. A AAAA MX; must include A or AAAA")
    resolver.add_argument("--wildcard-detection", action=argparse.BooleanOptionalAction, help="probe each parent with random names and drop candidates that only get the wildcard's answer")
    resolver.add_argument("--wildcard-probes", type=int, metavar="N", help="amount of random names probed per parent")
    resolver.add_argument("--wildcard-probe-length", type=int, metavar="N", help="length of the random label of each probe name")
    resolver.add_argument("--resolvers-path", metavar="PATH", help="file with public DNS resolvers to spread the queries over, one IP address per line (default: this machine's DNS servers)")
    resolver.add_argument("--per-resolver-rate", type=int, metavar="N", help="the most lookups per second any one resolver on that list gets (default 10)")
    # nargs="*": the flag with no networks after it means none (the filter is off)
    resolver.add_argument("--pool-exclude-networks", nargs="*", metavar="NETWORK", help="resolvers on the list inside these networks never enter the pool (default: Cloudflare's published ranges; give the flag with nothing after it for none)")
    resolver.add_argument("--pool-unconfirmed-claims", type=int, metavar="N", help="claims a pool resolver makes that the trusted resolvers can never confirm, before it is dropped (default 3)")
    # nargs="+" takes every following argument that isn't a flag, so a positional argument has to come before this flag
    resolver.add_argument("--trusted-resolvers", nargs="+", metavar="IP", help="with a resolver list: the resolvers whose answer counts (wildcard probes, re-checks); default 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 (Cloudflare and Google, both unfiltered)")
    resolver.add_argument("--trusted-rate", type=int, metavar="N", help="the most lookups per second any one trusted resolver gets (default 50)")

    tuning = parser.add_argument_group("Advanced tuning (Huginn)", "how the run reacts and reports; the defaults come from real runs, change them with care")
    tuning.add_argument("--pacer-window", type=int, metavar="N", help="lookups per rate decision (default 100)")
    tuning.add_argument("--pacer-window-seconds", type=float, metavar="SECONDS", help="or seconds per rate decision, whichever comes first, with at least 20 lookups (default 10.0)")
    tuning.add_argument("--pacer-slow-down-share", type=float, metavar="SHARE", help="share of a window unanswered that halves the rate (default 0.20)")
    tuning.add_argument("--pacer-speed-up-share", type=float, metavar="SHARE", help="share of a window unanswered at or below which the rate goes up (default 0.05)")
    tuning.add_argument("--pacer-speed-up-step", type=float, metavar="SHARE", help="how much each speed-up adds, as a share of the maximum rate (default 0.10)")
    tuning.add_argument("--pacer-stall-share", type=float, metavar="SHARE", help="share unanswered at the minimum rate that stops the run as stalled (default 0.50)")
    tuning.add_argument("--pacer-low-rate-share", type=float, metavar="SHARE", help="at or below this share of the maximum rate, any window under the slow-down share speeds up (default 0.10)")
    tuning.add_argument("--retry-cooldown", type=float, metavar="SECONDS", help="wait before a failed name is tried again, doubled each time (default 2.0)")
    tuning.add_argument("--canary-in-flight", type=int, metavar="N", help="resolvers on the list checked with the canaries at the same time (default 200)")
    tuning.add_argument("--pool-timeouts-in-a-row", type=int, metavar="N", help="timeouts in a row the trusted resolvers could answer that drop a pool resolver (default 2)")
    tuning.add_argument("--pool-low-share", type=float, metavar="SHARE", help="warn when fewer than this share of the resolvers that passed are left (default 0.10)")
    tuning.add_argument("--trusted-min-rate", type=int, metavar="N", help="the slowest a trusted resolver's pacer goes, in lookups per second (default 1)")
    tuning.add_argument("--resolver-list-stale-days", type=int, metavar="DAYS", help="a resolver list older than this gets a warning (default 7)")
    tuning.add_argument("--progress-interval", type=float, metavar="SECONDS", help="seconds between status lines (default 5.0)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="huginn", description="Huginn: resolves lists of names inside a scope, with wildcard filtering and dangling CNAME detection")

    names = parser.add_argument_group("Names to resolve (at least one)")
    names.add_argument("--known", dest="known_path", metavar="FILE", help="known names, one per line: never rejected as wildcard answers")
    names.add_argument("--candidates", dest="candidates_path", metavar="FILE", help="guessed names, one per line: rejected when they only get a wildcard's answer")
    parser.add_argument("-c", "--config", dest="cfg_path", metavar="PATH", help="JSON config file to use instead of the default huginn_config.json")

    scope = parser.add_argument_group("Scope settings")
    scope.add_argument("--scope", nargs="+", metavar="DOMAIN", help="in-scope domains, each including everything below it (*.example.com is accepted); required")
    scope.add_argument("--scope-exclude", nargs="+", metavar="DOMAIN", help="out-of-scope domains, each including everything below it, even inside a scope entry")

    output = parser.add_argument_group("Output settings")
    output.add_argument("--resolved-path", metavar="PATH", help="JSON file the results are written to")
    output.add_argument("-s", "--silent", action=argparse.BooleanOptionalAction, help="no progress, summary or other information on stderr; errors still show")
    output.add_argument("--output", choices=["rich", "plain"], help="rich: a live dashboard (default; plain lines anyway when stderr isn't a terminal); plain: lines of text, as before")
    output.add_argument("-v", "--verbose", action="count", help="with the rich style: -v prints events above the dashboard (rate changes, liars, finds), -vv also every dropped pool resolver")

    add_resolver_arguments(parser)

    args = parser.parse_args(argv)
    if args.known_path is None and args.candidates_path is None:
        parser.error("give --known FILE, --candidates FILE, or both")
    return args


def build_config(args: argparse.Namespace) -> HuginnConfig:
    not_settings = ("known_path", "candidates_path", "cfg_path")
    overrides = {key: value for key, value in vars(args).items() if key not in not_settings and value is not None}
    return HuginnConfig.from_json(cfg_path=args.cfg_path, override=overrides)
