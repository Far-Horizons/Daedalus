# Running Huginn on its own: `huginn --known FILE --candidates FILE --scope DOMAIN ...`.
# Other modules (Proteus) don't go through here: they use HuginnResolver and HuginnIO directly.
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnIO import load_names, write_result
from Huginn.HuginnResolver import HuginnResolver
from Huginn.HuginnResults import ResolverResult, EXIT_CODES
from Huginn import HuginnCLI
from common.console import Console
from common.domains import is_valid_domain
from common.scope import in_scope
import pathlib
import sys


def usable_names(names: set[str], config: HuginnConfig, console: Console, what: str) -> set[str]:
    # names that aren't a valid domain or lie outside the scope are skipped and counted, not an error:
    # one stray line from a passive source shouldn't block a run (the resolver itself would refuse the whole list)
    usable = {name for name in names if is_valid_domain(name) and in_scope(name, config.scope, config.scope_exclude)}
    skipped = len(names) - len(usable)
    if skipped:
        console.info(f"Skipped {skipped} {what} names outside the scope or not a valid domain name")
    return usable


def run(config: HuginnConfig, known_path: str | pathlib.Path | None = None, candidates_path: str | pathlib.Path | None = None) -> ResolverResult:
    console = Console(silent=config.silent)
    known = usable_names(load_names(known_path), config, console, "known") if known_path is not None else set()
    candidates = usable_names(load_names(candidates_path), config, console, "candidate") if candidates_path is not None else set()
    # a name in both files counts as known (the resolver gives input the strongest source)
    result = HuginnResolver(config).resolve_all(candidates, input_names=known)
    write_result(result, config.resolved_path)
    return result


def main() -> None:
    args = HuginnCLI.parse_args()
    result = run(HuginnCLI.build_config(args), known_path=args.known_path, candidates_path=args.candidates_path)
    if result.stop_reason is not None:
        sys.exit(EXIT_CODES[result.stop_reason])


if __name__ == "__main__":
    # `python -m Huginn.Huginn`; the usual ways in are `huginn` and `python -m Huginn` (__main__.py)
    main()
