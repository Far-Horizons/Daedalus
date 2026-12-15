from ProteusConfig import ProteusConfig
from ProteusHarvester import ProteusHarvester
from ProteusIO import ProteusIO
from ProteusPermutator import ProteusPermutator
from ProteusResolver import ProteusResolver
from ProteusResults import ResolverResult, StopReason
import ProteusCLI
import ProteusConsole
import sys

# exit codes, so a script calling Proteus can tell what happened. 130 is the usual code after Ctrl-C
EXIT_CODES = {None: 0, StopReason.STALLED: 1, StopReason.INTERRUPTED: 130}

def run(config: ProteusConfig) -> ResolverResult | None:
    io = ProteusIO(config=config)
    harvester = ProteusHarvester(config=config)
    harvester.harvest(io.load_known())
    # seen_domains holds every valid known domain; the ones the harvester didn't keep are outside the scope, excluded, or have no registrable domain
    skipped = harvester.seen_domains - harvester.harvested_domains
    if skipped:
        ProteusConsole.Console(silent=config.silent).info(f"Skipped {len(skipped)} known domains outside the scope (or without a registrable domain)")
    permutator = ProteusPermutator(config=config, harvested_domains=harvester.harvested_domains, common_words=io.load_common(), harvested_words=harvester.harvested_words)
    permutator.generate()
    # written before resolving, so a crash or Ctrl-C during a long resolve doesn't lose the list
    io.write_generated_domains(permutator.generated_domains)

    if not config.resolve:
        return None
    # seen_domains also holds the skipped names above; only the ones that made it into harvested_domains are in scope
    input_names = harvester.harvested_domains & harvester.seen_domains
    # parents the harvester added, like main.example.com for api.main.example.com
    inferred_names = harvester.harvested_domains - harvester.seen_domains
    resolver = ProteusResolver(config=config)
    result = resolver.resolve_all(permutator.generated_domains, input_names=input_names, inferred_names=inferred_names)
    io.write_resolver_result(result)
    return result

def main() -> None:
    result = run(ProteusCLI.build_config(ProteusCLI.parse_args()))
    if result is not None and result.stop_reason is not None:
        sys.exit(EXIT_CODES[result.stop_reason])

if __name__ == "__main__":
    main()
