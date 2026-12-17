# What a run shows its user, in one of two styles. The module doing the work (Huginn's resolver) doesn't format output
# itself; it tells a display what happens, and the display decides how it looks:
#   - a phase starts and ends (with an object that knows how far it is, and a function that describes it in one line)
#   - an event happens (a rate change, a liar dropped, a find), with a kind and a verbosity level
#   - information and errors (errors and warnings always show, even with silent)
#   - the run ends: a report, as plain lines and as sections for tables
#
# PlainDisplay: lines of text, as Daedalus has always printed them (common.console.Console underneath).
# RichDisplay: a live dashboard (rich): the phases as progress bars, panels with what's happening now, and at the end a
#   report in tables. With verbose 1 or 2, events are printed above the dashboard with the time into the run.
# make_display() picks one: rich only on a terminal; anywhere else (a log file, a pipe) the plain lines, so logs keep
# everything. Everything goes to stderr, so stdout stays clean for piping.
from dataclasses import dataclass, field
from common.console import Console, format_duration
import sys
import time

PLAIN = "plain"
RICH = "rich"
STYLES = (RICH, PLAIN)
VERBOSE_MAX = 2
PLAIN_EVENTS = {"rate"}     # the events the plain style prints (the rate changes it has always printed); others only in rich with -v


@dataclass
class PanelData:
    """A small box on the dashboard: a title and (label, value) rows; a row can add a rich style for its value."""
    title: str
    rows: list[tuple] = field(default_factory=list)
    border: str = "cyan"


@dataclass
class Section:
    """A part of the report at the end: a title and rows; with a header, the rows become a table with those columns."""
    title: str
    rows: list[tuple] = field(default_factory=list)
    header: tuple | None = None


def rate_text(rate: float) -> str:
    # a rate for the dashboard: "4,000", "50", "12.5", "1.56" (not "4e+03")
    return f"{rate:,.0f}" if rate >= 100 or rate == int(rate) else f"{rate:.3g}"


def run_clock(seconds: float) -> str:
    # the time into the run for event lines, e.g. "2:05" (or "1:02:05" past an hour)
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return f"{hours}:{minutes:02d}:{seconds:02d}" if hours else f"{minutes}:{seconds:02d}"


class PlainDisplay:
    """Today's output: a status line per phase that updates in place (in a terminal), information lines, the rate
    changes, and the report as lines. Verbosity changes nothing here: the plain style stays as it has always been."""

    def __init__(self, silent: bool = False, stream=None):
        self.console = Console(silent=silent, stream=stream)
        self.describe = None        # the current phase's one-line description

    def set_title(self, title: str) -> None:
        pass                        # the plain style has no header

    def set_panels(self, panels) -> None:
        pass                        # nor panels

    def info(self, message: str) -> None:
        self.console.info(message)

    def error(self, message: str) -> None:
        self.console.error(message)

    def event(self, kind: str, message: str, level: int = 1) -> None:
        if kind in PLAIN_EVENTS:
            self.console.info(message)

    def start_phase(self, label: str, progress, describe, note=None) -> None:
        self.describe = describe

    def tick(self) -> None:
        # every progress_interval: the status line
        if self.describe is not None:
            self.console.status(self.describe())

    def end_phase(self) -> None:
        # the final state of the phase stays on screen
        if self.describe is not None:
            self.console.status(self.describe())
            self.console.end_status()
        self.describe = None

    def report(self, headline: str, lines: list[str], sections: list[Section]) -> None:
        for line in lines:
            self.console.info(line)

    def close(self) -> None:
        pass


@dataclass
class _Phase:
    label: str
    progress: object            # anything with done, total and elapsed()
    note: object = None         # note() -> a short text after the bar, e.g. "wildcards 2"
    done: bool = False
    spinner: object = None


class RichDisplay:
    """The dashboard: a header with the run's title and one progress bar per phase (a finished one keeps its line with a
    check mark), the panels the caller supplies (set_panels), and the latest event in a dim line. Redrawn a few times a
    second; information, errors and (with verbose) events are printed above it. At the end the live view is replaced by
    the phases and the report in tables."""

    def __init__(self, verbose: int = 0, console=None, clock=time.monotonic, refresh_per_second: float = 4):
        # rich is only imported here, so the plain style works without it being loaded
        from rich.console import Console as RichConsole
        self.console = console if console is not None else RichConsole(stderr=True)
        self.verbose = verbose
        self.clock = clock
        self.started = clock()
        self.refresh_per_second = refresh_per_second
        self.title = ""
        self.phases: list[_Phase] = []
        self.panels = None          # panels() -> list[PanelData]
        self.last_event = ""
        self.live = None

    # --- what the run tells it ---

    def set_title(self, title: str) -> None:
        self.title = title

    def set_panels(self, panels) -> None:
        self.panels = panels

    def info(self, message: str) -> None:
        from rich.text import Text
        self.console.print(Text(message))

    def error(self, message: str) -> None:
        from rich.text import Text
        self.console.print(Text(message, style="yellow"))

    def event(self, kind: str, message: str, level: int = 1) -> None:
        from rich.text import Text
        clock = run_clock(self.clock() - self.started)
        if level <= max(1, self.verbose):      # the line under the dashboard: what this verbosity shows (at 0: what -v would)
            self.last_event = f"{clock}  {message}"
        if self.verbose >= level:
            self.console.print(Text.assemble((clock, "dim"), "  ", message))

    def start_phase(self, label: str, progress, describe, note=None) -> None:
        from rich.spinner import Spinner
        self.phases.append(_Phase(label, progress, note, spinner=Spinner("dots", style="cyan")))
        if self.live is None:
            from rich.live import Live
            self.live = Live(console=self.console, get_renderable=self.render, refresh_per_second=self.refresh_per_second,
                             transient=True)
            self.live.start()

    def tick(self) -> None:
        pass                        # the live view redraws itself

    def end_phase(self) -> None:
        if self.phases:
            self.phases[-1].done = True

    def report(self, headline: str, lines: list[str], sections: list[Section]) -> None:
        from rich import box
        from rich.columns import Columns
        from rich.panel import Panel
        self.close()
        if self.phases:
            self.console.print(Panel(self._phase_table(), title=headline, border_style="green", box=box.ROUNDED))
        else:
            self.console.print(headline)
        tables = [self._section_table(section) for section in sections]
        for start in range(0, len(tables), 2):      # two side by side
            self.console.print(Columns(tables[start:start + 2]))

    def close(self) -> None:
        if self.live is not None:
            self.live.stop()
            self.live = None

    # --- drawing ---

    def render(self):
        from rich import box
        from rich.columns import Columns
        from rich.console import Group
        from rich.panel import Panel
        from rich.text import Text
        parts = [Panel(Group(Text(self.title, style="bold"), Text(""), self._phase_table()), border_style="blue", box=box.ROUNDED)]
        if self.panels is not None:
            parts.append(Columns([self._panel(data) for data in self.panels()]))
        parts.append(Text(f"  {self.last_event}", style="dim"))
        return Group(*parts)

    def _phase_table(self):
        from rich.progress_bar import ProgressBar
        from rich.table import Table
        from rich.text import Text
        table = Table.grid(padding=(0, 1))
        for column in ("status", "label", "bar", "count", "percent", "time", "note"):
            table.add_column(justify="right" if column in ("count", "percent", "time") else "left")
        for phase in self.phases:
            done, total = phase.progress.done, phase.progress.total
            percent = done * 100 // total if total else 100
            status = Text("✔", style="green") if phase.done else phase.spinner
            note = phase.note() if phase.note is not None else ""
            table.add_row(status, Text(phase.label, style="bold"), ProgressBar(total=max(total, 1), completed=done if total else 1, width=32),
                          f"{done:,}/{total:,}", f"{percent}%", format_duration(phase.progress.elapsed()), Text(note, style="dim"))
        return table

    @staticmethod
    def _panel(data: PanelData):
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
        table = Table.grid(padding=(0, 2))
        table.add_column(style="dim")
        table.add_column()
        for row in data.rows:
            label, value = row[0], row[1]
            style = row[2] if len(row) > 2 else ""
            table.add_row(Text(label), Text(value, style=style or ""))
        return Panel(table, title=data.title, border_style=data.border)

    @staticmethod
    def _section_table(section: Section):
        from rich import box
        from rich.table import Table
        from rich.text import Text
        table = Table(title=section.title, title_style="bold", box=box.SIMPLE_HEAD, show_header=section.header is not None)
        columns = section.header if section.header is not None else tuple("" for _ in section.rows[0]) if section.rows else ("",)
        for index, column in enumerate(columns):
            table.add_column(column, style="dim" if index == 0 and section.header is None else None, justify="left" if index == 0 else "right")
        for row in section.rows:
            table.add_row(*(Text(str(cell)) for cell in row))
        return table


def make_display(style: str = RICH, verbose: int = 0, silent: bool = False, stream=None):
    # silent: only errors, so plain (nothing to redraw). Rich only when the output goes to a terminal; anywhere else the
    # plain lines, so a log file gets every line instead of only the final report
    stream = stream if stream is not None else sys.stderr
    if silent or style == PLAIN or not stream.isatty():
        return PlainDisplay(silent=silent, stream=stream)
    return RichDisplay(verbose=verbose)

def check_output_settings(config) -> None:
    # output and verbose, the same in Huginn and Proteus
    if config.output not in STYLES:
        raise ValueError(f"output ({config.output!r}) needs to be one of {list(STYLES)}")
    if isinstance(config.verbose, bool) or not isinstance(config.verbose, int) or not 0 <= config.verbose <= VERBOSE_MAX:
        raise ValueError(f"verbose ({config.verbose!r}) needs to be a whole number from 0 to {VERBOSE_MAX}")
