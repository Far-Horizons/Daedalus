import argparse
from Charon.CharonConfig import CharonConfig

# Every flag is named after the CharonConfig setting it belongs to (argparse turns "--output-path" into args.output_path),
# and none has a default here: None means "not given", so build_config() can tell a real value apart from a flag left out.

NOT_SETTINGS = ("input_path", "cfg_path")   # arguments that aren't settings in CharonConfig


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="charon", description="Charon: judges whether names that point at something abandoned can be claimed (subdomain takeover checks)")
    parser.add_argument("input_path", metavar="RESOLVED_JSON", help="the resolved.json Huginn or Proteus wrote")
    parser.add_argument("-c", "--config", dest="cfg_path", metavar="PATH", help="JSON config file to use instead of the default charon_config.json")

    scope = parser.add_argument_group("Scope settings")
    # nargs="+" takes every following argument that isn't a flag, so RESOLVED_JSON has to come before these flags
    scope.add_argument("--scope", nargs="+", metavar="DOMAIN", help="in-scope domains, each including everything below it (*.example.com is accepted); required. Put RESOLVED_JSON before this flag")
    scope.add_argument("--scope-exclude", nargs="+", metavar="DOMAIN", help="out-of-scope domains, each including everything below it, even inside a scope entry")

    output = parser.add_argument_group("Output settings")
    output.add_argument("--output-path", metavar="PATH", help="JSON file the findings are written to (default Charon/outputs/takeover.json)")
    output.add_argument("-s", "--silent", action=argparse.BooleanOptionalAction, help="no progress, summary or other information on stderr; errors still show")
    output.add_argument("--output", choices=["rich", "plain"], help="rich: a live dashboard (default; plain lines anyway when stderr isn't a terminal); plain: lines of text")
    output.add_argument("-v", "--verbose", action="count", help="with the rich style: -v prints events above the dashboard, -vv even more")

    providers = parser.add_argument_group("Provider lists")
    providers.add_argument("--curated-path", metavar="PATH", help="our own provider list (default Charon/providers/curated.json)")
    providers.add_argument("--community-path", metavar="PATH", help="the pinned copy of can-i-take-over-xyz's list (default Charon/providers/community.json)")
    providers.add_argument("--fingerprint-sources", choices=["curated", "community", "both"], help="which provider lists to use; each keeps its own opinion (default both)")

    dns = parser.add_argument_group("DNS checks")
    # nargs="+" takes every following argument that isn't a flag, so RESOLVED_JSON has to come before this flag
    dns.add_argument("--resolvers", nargs="+", metavar="IP", help="DNS resolvers for the checks, tried in order until one answers (default 1.1.1.1 8.8.8.8)")
    dns.add_argument("--dns-timeout", type=float, metavar="SECONDS", help="how long one lookup waits for one resolver's answer (default 2.0)")
    dns.add_argument("--dns-concurrency", type=int, metavar="N", help="the most lookups waiting for an answer at the same time (default 10)")

    http = parser.add_argument_group("HTTP checks")
    http.add_argument("--http-timeout", type=float, metavar="SECONDS", help="how long one request may take (default 10.0)")
    http.add_argument("--http-concurrency", type=int, metavar="N", help="the most requests waiting for an answer at the same time (default 10)")
    # action="append": --header can be given more than once, each adds one
    http.add_argument("--header", dest="headers", action="append", metavar="'NAME: VALUE'", help="an extra header on every request, e.g. a program's research header; can be repeated")

    return parser.parse_args(argv)


def build_config(args: argparse.Namespace) -> CharonConfig:
    overrides = {key: value for key, value in vars(args).items() if key not in NOT_SETTINGS and value is not None}
    return CharonConfig.from_json(cfg_path=args.cfg_path, override=overrides)
