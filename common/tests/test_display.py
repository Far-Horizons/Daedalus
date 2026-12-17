import io
import pytest
from rich.console import Console as RichConsole
from common.display import (PlainDisplay, RichDisplay, PanelData, Section, make_display, run_clock, rate_text, check_output_settings,
                            PLAIN_EVENTS, STYLES, VERBOSE_MAX)


class FakeProgress:
    def __init__(self, done, total, seconds):
        self.done, self.total, self.seconds = done, total, seconds

    def elapsed(self):
        return self.seconds


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class TTY(io.StringIO):
    def isatty(self):
        return True


def rich_console(width=150):
    return RichConsole(file=io.StringIO(), force_terminal=True, width=width, color_system=None)


def rendered(renderable, width=150):
    capture = rich_console(width)
    capture.print(renderable)
    return capture.file.getvalue()


# --- the plain style: today's output ---

def test_plain_prints_information_errors_and_rate_changes_only():
    stream = io.StringIO()
    display = PlainDisplay(stream=stream)
    display.info("information")
    display.error("warning: something")
    display.event("rate", "slowing down: 50 -> 25 lookups/s")
    display.event("found", "resolved: a.example.com → 192.0.2.1")      # only for the rich style's -v
    assert stream.getvalue().splitlines() == ["information", "warning: something", "slowing down: 50 -> 25 lookups/s"]
    assert PLAIN_EVENTS == {"rate"}


def test_plain_phases_are_status_lines_and_the_last_one_stays():
    stream = io.StringIO()      # not a terminal: every status is a line of its own
    display = PlainDisplay(stream=stream)
    count = iter(range(1, 10))
    display.start_phase("resolving", FakeProgress(0, 10, 0), lambda: f"resolving names: {next(count)}/10")
    display.tick()
    display.end_phase()
    display.tick()              # no phase running: nothing
    assert stream.getvalue().splitlines() == ["resolving names: 1/10", "resolving names: 2/10"]


def test_plain_report_is_its_lines():
    stream = io.StringIO()
    PlainDisplay(stream=stream).report("done in 1m00s", ["line one", "done in 1m00s: ..."], [Section("Results", [("resolved", "1")])])
    assert stream.getvalue().splitlines() == ["line one", "done in 1m00s: ..."]


def test_plain_silent_keeps_only_errors():
    stream = io.StringIO()
    display = PlainDisplay(silent=True, stream=stream)
    display.info("information")
    display.event("rate", "slowing down")
    display.start_phase("resolving", FakeProgress(0, 1, 0), lambda: "status")
    display.end_phase()
    display.report("done", ["summary"], [])
    display.error("stalled: ...")
    assert stream.getvalue().splitlines() == ["stalled: ..."]


# --- which style ---

@pytest.mark.parametrize("style, silent, stream, expected", [
    ("rich", False, TTY(), RichDisplay),
    ("rich", False, io.StringIO(), PlainDisplay),       # not a terminal: the plain lines, so a log file keeps everything
    ("plain", False, TTY(), PlainDisplay),
    ("rich", True, TTY(), PlainDisplay),                # silent: only errors, nothing to redraw
])
def test_make_display_picks_the_style(style, silent, stream, expected):
    assert type(make_display(style, 0, silent, stream=stream)) is expected


def test_make_display_hands_on_the_verbosity():
    assert make_display("rich", 2, False, stream=TTY()).verbose == 2


# --- the rich style: the dashboard ---

def make_rich(verbose=0):
    clock = FakeClock()
    display = RichDisplay(verbose=verbose, console=rich_console(), clock=clock, refresh_per_second=1)
    return display, clock


def test_the_dashboard_shows_the_title_the_phases_and_the_panels():
    display, _ = make_rich()
    display.set_title("Huginn · worm355.messwithdns.com · 13,230 names · 200/s")
    display.set_panels(lambda: [PanelData("now", [("rate", "200/s"), ("no answer", "3%", "green")]),
                                PanelData("found", [("dangling", "2", "bold red")])])
    display.start_phase("resolver checks", FakeProgress(12_123, 12_123, 39), lambda: "", note=lambda: "passed 7,128")
    display.end_phase()
    display.start_phase("wildcard probing", FakeProgress(1_047, 2_336, 21), lambda: "", note=lambda: "wildcards 1")
    try:
        text = rendered(display.render())
    finally:
        display.close()
    assert "Huginn · worm355.messwithdns.com · 13,230 names · 200/s" in text
    checks = next(line for line in text.splitlines() if "resolver checks" in line)
    assert "✔" in checks and "12,123/12,123" in checks and "100%" in checks and "0m39s" in checks and "passed 7,128" in checks
    probing = next(line for line in text.splitlines() if "wildcard probing" in line)
    assert "✔" not in probing and "1,047/2,336" in probing and "44%" in probing and "0m21s" in probing and "wildcards 1" in probing
    for piece in ("now", "rate", "200/s", "no answer", "3%", "found", "dangling"):
        assert piece in text


def test_a_phase_with_nothing_to_do_is_complete():
    display, _ = make_rich()
    display.start_phase("re-probing", FakeProgress(0, 0, 0), lambda: "")
    try:
        assert "0/0" in rendered(display.render()) and "100%" in rendered(display.render())
    finally:
        display.close()


def test_the_latest_event_shows_under_the_dashboard_and_only_verbose_prints_it_above():
    display, clock = make_rich(verbose=0)
    clock.now += 125
    display.event("rate", "rate 200 → 100/s")
    assert display.last_event == "2:05  rate 200 → 100/s"
    assert "rate 200 → 100/s" in rendered(display.render())
    assert "rate 200 → 100/s" not in display.console.file.getvalue()     # not printed above at verbose 0


@pytest.mark.parametrize("verbose, level, printed", [(1, 1, True), (1, 2, False), (2, 2, True), (0, 1, False)])
def test_events_are_printed_above_from_their_level(verbose, level, printed):
    display, clock = make_rich(verbose=verbose)
    clock.now += 5
    display.event("pool", "dropped 192.0.2.7: refused", level=level)
    output = display.console.file.getvalue()
    assert ("0:05  dropped 192.0.2.7: refused" in output) is printed


def test_information_and_errors_are_printed_above():
    display, _ = make_rich()
    display.info("7,128 of 12,123 resolvers passed the canary checks")
    display.error("warning: the list is 10 days old")
    output = display.console.file.getvalue()
    assert "7,128 of 12,123 resolvers passed the canary checks" in output and "warning: the list is 10 days old" in output


def test_the_report_replaces_the_live_view_with_the_phases_and_tables():
    display, _ = make_rich()
    display.start_phase("resolving", FakeProgress(13_230, 13_230, 99), lambda: "")
    display.end_phase()
    display.report("done in 3m03s", ["plain line, not shown here"], [
        Section("Results", [("resolved", "11", ""), ("dangling", "2", "takeover candidates")]),
        Section("Trusted resolvers", [("1.1.1.1", "2,755", "1%", "50/s")], header=("", "lookups", "unanswered", "ended at")),
        Section("Time", [("resolving", "1m39s"), ("total", "3m03s")]),
    ])
    assert display.live is None                     # the live view is gone
    output = display.console.file.getvalue()
    for piece in ("done in 3m03s", "resolving", "Results", "takeover candidates", "Trusted resolvers", "lookups", "unanswered",
                  "2,755", "50/s", "Time", "3m03s"):
        assert piece in output
    assert "plain line, not shown here" not in output


def test_closing_twice_is_fine():
    display, _ = make_rich()
    display.start_phase("resolving", FakeProgress(0, 1, 0), lambda: "")
    display.close()
    display.close()
    assert display.live is None


def test_a_report_without_phases_is_its_headline_and_tables():
    display, _ = make_rich()
    display.report("stopped (interrupted) after 0m01s", [], [Section("Results", [("resolved", "0", "")])])
    output = display.console.file.getvalue()
    assert "stopped (interrupted) after 0m01s" in output and "Results" in output


# --- helpers and the settings' check ---

@pytest.mark.parametrize("seconds, shown", [(0, "0:00"), (65, "1:05"), (3_725, "1:02:05")])
def test_run_clock(seconds, shown):
    assert run_clock(seconds) == shown


class Settings:
    def __init__(self, output="rich", verbose=0):
        self.output, self.verbose = output, verbose


@pytest.mark.parametrize("output, verbose, message", [
    ("fancy", 0, "output"), ("rich", 3, "verbose"), ("rich", -1, "verbose"), ("rich", True, "verbose"), ("plain", "2", "verbose"),
])
def test_bad_output_settings_are_rejected(output, verbose, message):
    with pytest.raises(ValueError, match=message):
        check_output_settings(Settings(output, verbose))


@pytest.mark.parametrize("output, verbose", [("rich", 0), ("plain", 2), ("rich", 1)])
def test_good_output_settings_pass(output, verbose):
    check_output_settings(Settings(output, verbose))
    assert STYLES == ("rich", "plain") and VERBOSE_MAX == 2



@pytest.mark.parametrize("rate, shown", [(4_000, "4,000"), (200, "200"), (50, "50"), (12.5, "12.5"), (1.5625, "1.56"), (1, "1")])
def test_rates_read_as_numbers(rate, shown):
    assert rate_text(rate) == shown


@pytest.mark.parametrize("verbose, level, shown", [(0, 1, True), (0, 2, False), (1, 2, False), (2, 2, True)])
def test_the_line_under_the_dashboard_follows_the_verbosity(verbose, level, shown):
    display, _ = make_rich(verbose=verbose)
    display.event("pool", "dropped 192.0.2.7: refused", level=level)
    assert ("dropped 192.0.2.7" in display.last_event) is shown
