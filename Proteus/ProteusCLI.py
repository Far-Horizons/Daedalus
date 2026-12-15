import argparse
from ProteusConfig import ProteusConfig

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Proteus (description TODO)")
    parser.add_argument("known_path", help="file with known (sub)domains, one per line")
    parser.add_argument("-c", "--config", dest="cfg_path", metavar="PATH", help="JSON config file to use instead of the default proteus_config.json")

    # Every argument below is named after the ProteusConfig setting it belongs to:
    # argparse turns "--max-common-words" into args.max_common_words.
    #
    # None of them has a default here, so each one is None when the user did not pass it.
    # That is on purpose: None means "not given", which is how the priority logic
    # in build_config() can tell a real value apart from a flag that was left out.
    #
    # The on/off settings use BooleanOptionalAction, which creates a pair of flags
    # (--deep-all / --no-deep-all) and is also None when neither was passed.

    io = parser.add_argument_group("IO settings")
    io.add_argument("--common-path", metavar="PATH", help="file with common words, one per line, most common first")
    io.add_argument("--max-common-words", type=int, metavar="N", help="maximum amount of common words to load")
    io.add_argument("--gen-domains-path", metavar="PATH", help="file the generated domains are written to")
    io.add_argument("--resolved-path", metavar="PATH", help="JSON file the resolver results are written to")

    scope = parser.add_argument_group("Scope settings")
    # nargs="+" takes every following argument that isn't a flag, so known_path has to come before these flags
    scope.add_argument("--scope", nargs="+", metavar="DOMAIN", help="in-scope domains, each including everything below it (*.example.com is accepted); required when resolving. Put known_path before this flag")
    scope.add_argument("--scope-exclude", nargs="+", metavar="DOMAIN", help="out-of-scope domains, each including everything below it, even inside a scope entry. Put known_path before this flag")

    output = parser.add_argument_group("Output settings")
    output.add_argument("-s", "--silent", action=argparse.BooleanOptionalAction, help="no progress, summary or other information on stderr; errors still show")

    harvester = parser.add_argument_group("Harvester settings")
    harvester.add_argument("--harvest-split-hyphens", action=argparse.BooleanOptionalAction, help="also harvest the separate words of a hyphenated label")

    wordlist = parser.add_argument_group("Permutator word list settings")
    wordlist.add_argument("--max-permutation-words", type=int, metavar="N", help="maximum amount of words used by the permutator")
    wordlist.add_argument("--common-word-priority", action=argparse.BooleanOptionalAction, help="fill the word list with common words before harvested words")
    wordlist.add_argument("--min-word-occurrence", type=int, metavar="N", help="minimum amount of times a word must be harvested before it is used")

    toggles = parser.add_argument_group("Permutation strategy toggles")
    toggles.add_argument("--enable-prepend", action=argparse.BooleanOptionalAction, help="add a word as a new first label")
    toggles.add_argument("--enable-insert", action=argparse.BooleanOptionalAction, help="add a word as a new label between existing labels")
    toggles.add_argument("--enable-hyphenate", action=argparse.BooleanOptionalAction, help="attach a word to a label with a hyphen")
    toggles.add_argument("--enable-concat", action=argparse.BooleanOptionalAction, help="attach a word to a label without a separator")
    toggles.add_argument("--enable-replace", action=argparse.BooleanOptionalAction, help="replace a label with a word")
    toggles.add_argument("--enable-add-numbers", action=argparse.BooleanOptionalAction, help="add numbers to the end of a label")
    toggles.add_argument("--enable-replace-numbers", action=argparse.BooleanOptionalAction, help="replace the numbers that are already in a label")

    depth = parser.add_argument_group("Permutation strategy depth toggles")
    depth.add_argument("--deep-all", action=argparse.BooleanOptionalAction, help="apply strategies to every label instead of only the first; the three flags below follow this unless set themselves")
    depth.add_argument("--deep-hyphenate", action=argparse.BooleanOptionalAction, help="hyphenate every label")
    depth.add_argument("--deep-concat", action=argparse.BooleanOptionalAction, help="concat on every label")
    depth.add_argument("--deep-add-numbers", action=argparse.BooleanOptionalAction, help="add numbers to every label")

    numbers = parser.add_argument_group("Permutation strategy customization")
    numbers.add_argument("--numbers-floor", type=int, metavar="N", help="lowest number used by the number strategies (inclusive)")
    numbers.add_argument("--numbers-ceiling", type=int, metavar="N", help="highest number used by the number strategies (inclusive)")
    numbers.add_argument("--numbers-zero-padding", action=argparse.BooleanOptionalAction, help="also generate zero-padded numbers (1, 01, 001)")
    numbers.add_argument("--numbers-zero-padding-depth", type=int, metavar="N", help="maximum amount of digits a number is padded to")

    resolver = parser.add_argument_group("Resolver settings")
    resolver.add_argument("--resolve", action=argparse.BooleanOptionalAction, help="resolve the generated domains (sends DNS traffic)")
    resolver.add_argument("--resolver-workers", type=int, metavar="N", help="maximum amount of DNS lookups running at the same time")
    resolver.add_argument("--resolver-timeout", type=float, metavar="SECONDS", help="how long to wait for one DNS server to answer")
    resolver.add_argument("--resolver-lifetime", type=float, metavar="SECONDS", help="how long one lookup may take in total, across all DNS servers")
    resolver.add_argument("--resolver-max-attempts", type=int, metavar="N", help="how often a record type is tried before giving up on it")
    resolver.add_argument("--resolver-rate", type=int, metavar="N", help="lookups per second at the start, and the most it speeds up to; it slows down when lookups get no answer")
    resolver.add_argument("--resolver-min-rate", type=int, metavar="N", help="the least it slows down to, in lookups per second")
    # nargs="+" takes every following argument that isn't a flag, so known_path has to come before this flag
    resolver.add_argument("--resolver-rtypes", nargs="+", metavar="TYPE", help="record types to look up, e.g. A AAAA MX; must include A or AAAA. Put known_path before this flag")
    resolver.add_argument("--wildcard-detection", action=argparse.BooleanOptionalAction, help="probe each parent with random names and drop candidates that only get the wildcard's answer")
    resolver.add_argument("--wildcard-probes", type=int, metavar="N", help="amount of random names probed per parent")
    resolver.add_argument("--wildcard-probe-length", type=int, metavar="N", help="length of the random label of each probe name")

    # NOT DECIDED YET: five settings use None as a real value in the config
    # (max_common_words, max_permutation_words, min_word_occurrence, gen_domains_path, resolved_path).
    # Because None here means "not given", there is currently no way to ask for that
    # None from the command line, for example "do not write an output file".

    return parser.parse_args(argv)


def build_config(args: argparse.Namespace) -> ProteusConfig:
    overrides = {key: value for key, value in vars(args).items() if key not in ("known_path", "cfg_path") and value is not None}
    return ProteusConfig.from_json(known_path=args.known_path, cfg_path=args.cfg_path, override=overrides)
