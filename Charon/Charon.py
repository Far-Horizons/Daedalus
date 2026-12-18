# Running Charon: `charon RESOLVED_JSON --scope DOMAIN ...`.
from Charon.CharonConfig import CharonConfig
from Charon.CharonIO import read_huginn_result, write_result
from Charon.CharonResults import CharonResult, Finding, Kind
from Charon import CharonCLI
from common.console import Console
from common.scope import in_scope
import pathlib


def run(config: CharonConfig, input_path: str | pathlib.Path) -> CharonResult:
    console = Console(silent=config.silent)
    huginn_input = read_huginn_result(input_path)
    if not huginn_input.complete:
        console.info(f"The Huginn run behind {input_path} was stopped ({huginn_input.stop_reason}): names it didn't check aren't in it")

    # decision T11: nothing outside the scope is ever checked, whatever the file says
    in_reach = [c for c in huginn_input.candidates if in_scope(c.checked_name(), config.scope, config.scope_exclude)]
    out_of_scope = len(huginn_input.candidates) - len(in_reach)
    if out_of_scope:
        console.info(f"Skipped {out_of_scope} candidates outside the scope")
    if huginn_input.unverified:
        console.info(f"Not checked: {huginn_input.unverified} unverified names (their parent's wildcard check never got an answer)")

    counts = {kind: sum(c.kind == kind for c in in_reach) for kind in Kind}
    console.info(f"{len(in_reach)} candidates: {counts[Kind.DANGLING]} dangling, {counts[Kind.DANGLING_WILDCARD]} dangling wildcards, "
                 f"{counts[Kind.RESOLVES]} with a CNAME chain")

    # the checks and the verdicts come in checkpoints B to E; until then every finding is unjudged
    findings = [Finding(candidate=c) for c in in_reach]
    result = CharonResult(input=huginn_input, findings=findings, out_of_scope=out_of_scope)
    write_result(result, config.output_path)
    return result


def main() -> None:
    args = CharonCLI.parse_args()
    run(CharonCLI.build_config(args), args.input_path)


if __name__ == "__main__":
    # `python -m Charon.Charon`; the usual ways in are `charon` and `python -m Charon` (__main__.py)
    main()
