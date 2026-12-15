from Proteus.ProteusConfig import ProteusConfig
from common.domains import LABEL_RE
from collections.abc import Iterable
import re
import pathlib


class ProteusIO:
    def __init__(self, config: ProteusConfig):
        self.config = config

    @staticmethod
    def _load_lines(path, pattern: re.Pattern[str] | str | None = None, line_limit=None) -> list[str]:
        lines = []
        seen = set()
        with open(path, "r") as f:
            for line in f:
                if line_limit is not None and len(lines) >= line_limit:
                    break
                line = line.strip().lower()
                if not line:
                    continue
                if pattern is None or re.fullmatch(pattern, line):
                    if line not in seen:
                        seen.add(line)
                        lines.append(line)
        return lines

    def load_known(self) -> list[str]:
        return self._load_lines(self.config.known_path) # regex validation handled by harvester

    def load_common(self) -> list[str]:
        return self._load_lines(self.config.common_path, LABEL_RE, line_limit=self.config.max_common_words)

    @staticmethod
    def _write_lines(path: str | pathlib.Path, lines: Iterable[str]) -> None:
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            for line in lines:
                f.write(line + "\n")
                

    def write_generated_domains(self, gen_domains: Iterable[str]) -> None:
        if self.config.gen_domains_path is None:
            return
        self._write_lines(self.config.gen_domains_path, gen_domains)
