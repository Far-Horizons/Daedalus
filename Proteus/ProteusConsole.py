import sys


def format_duration(seconds: float) -> str:
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    if hours:
        return f"{hours}h{minutes:02d}m{seconds:02d}s"
    return f"{minutes}m{seconds:02d}s"


class Console:
    """All terminal output of a run goes through here, on stderr, so stdout stays clean for piping.
    In a terminal the status line updates in place; anywhere else (a log file) every status is a line of its own.
    silent turns off info and status lines, but never errors."""

    CLEAR_LINE = "\r\033[K"    # back to the start of the line, and erase it

    def __init__(self, silent: bool = False, stream=None):
        self.silent = silent
        self.stream = stream if stream is not None else sys.stderr
        self.live = self.stream.isatty()
        self.status_line = None     # the status line on screen right now (only in a terminal)

    def error(self, message: str) -> None:
        self._print_line(message)

    def info(self, message: str) -> None:
        if not self.silent:
            self._print_line(message)

    def status(self, message: str) -> None:
        if self.silent:
            return
        if self.live:
            self.stream.write(self.CLEAR_LINE + message)
            self.stream.flush()
            self.status_line = message
        else:
            self._print_line(message)

    def end_status(self) -> None:
        # keep the last status on screen and move to the next line, so the next status starts a new line
        if self.status_line is not None:
            self.stream.write("\n")
            self.stream.flush()
            self.status_line = None

    def _print_line(self, message: str) -> None:
        if self.status_line is not None:
            # put the message where the status line was, and draw the status line again below it
            self.stream.write(self.CLEAR_LINE + message + "\n" + self.status_line)
        else:
            self.stream.write(message + "\n")
        self.stream.flush()
