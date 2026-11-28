from ProteusConfig import ProteusConfig
from ProteusHarvester import ProteusHarvester
from ProteusIO import ProteusIO
from ProteusPermutator import ProteusPermutator
import ProteusCLI

def run(config: ProteusConfig):
    io = ProteusIO(config=config)
    harvester = ProteusHarvester(config=config)
    harvester.harvest(io.load_known())
    permutator = ProteusPermutator(config=config, harvested_domains=harvester.harvested_domains, common_words=io.load_common(), harvested_words=harvester.harvested_words)
    permutator.generate()
    io.write_generated_domains(permutator.generated_domains)

def main() -> None:
    run(ProteusCLI.build_config(ProteusCLI.parse_args()))

if __name__ == "__main__":
    main()