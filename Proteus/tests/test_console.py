import io
import pytest
from ProteusConsole import format_duration, Console


# --- format_duration ---

@pytest.mark.parametrize("seconds, text", [
    (0, "0m00s"), (5.9, "0m05s"), (65, "1m05s"), (599, "9m59s"), (3600, "1h00m00s"), (3725, "1h02m05s"), (90061, "25h01m01s"),
])
def test_format_duration(seconds, text):
    assert format_duration(seconds) == text


# --- Console ---

class FakeTerminal(io.StringIO):
    def isatty(self):
        return True


def test_console_in_a_log_prints_every_status_as_a_line():
    stream = io.StringIO()
    console = Console(stream=stream)
    console.status("step 1")
    console.status("step 2")
    console.end_status()
    assert stream.getvalue() == "step 1\nstep 2\n"


def test_console_in_a_terminal_updates_the_status_line_in_place():
    stream = FakeTerminal()
    console = Console(stream=stream)
    console.status("step 1")
    console.status("step 2")
    console.end_status()
    assert stream.getvalue() == "\r\033[Kstep 1\r\033[Kstep 2\n"


def test_console_in_a_terminal_prints_a_message_above_the_status_line():
    stream = FakeTerminal()
    console = Console(stream=stream)
    console.status("step 1")
    console.info("slowing down")
    # the message replaces the status line, and the status line is drawn again below it
    assert stream.getvalue() == "\r\033[Kstep 1\r\033[Kslowing down\nstep 1"


def test_console_end_status_without_a_status_prints_nothing():
    stream = FakeTerminal()
    Console(stream=stream).end_status()
    assert stream.getvalue() == ""


def test_console_after_end_status_messages_are_plain_lines_again():
    stream = FakeTerminal()
    console = Console(stream=stream)
    console.status("done")
    console.end_status()
    console.info("next")
    assert stream.getvalue() == "\r\033[Kdone\nnext\n"


def test_silent_console_prints_no_info_or_status():
    stream = FakeTerminal()
    console = Console(silent=True, stream=stream)
    console.status("step 1")
    console.info("slowing down")
    console.end_status()
    assert stream.getvalue() == ""


def test_silent_console_still_prints_errors():
    stream = io.StringIO()
    Console(silent=True, stream=stream).error("worker failed")
    assert stream.getvalue() == "worker failed\n"


def test_console_writes_to_stderr_by_default(capsys):
    Console().info("hello")
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "hello\n")
