from common.console import Console
import asyncio
import collections
import time

# Pacing (AIMD: additive increase, multiplicative decrease). Every window_size finished lookups, the pacer looks at how many got no answer.
# The defaults below are used when no setting is given (outside a run, in tests); a run passes HuginnConfig's pacer_* settings
PACE_WINDOW = 100           # lookups per decision
SLOW_DOWN_SHARE = 0.20      # this share or more got no answer: halve the rate
SPEED_UP_SHARE = 0.05       # this share or less got no answer: raise the rate
SPEED_UP_STEP = 0.10        # raise it by this share of the maximum rate
STALL_SHARE = 0.50          # this share or more got no answer while already at the minimum rate: the target has stalled


class Pacer:
    """Lets at most `rate` lookups start per second, and adapts the rate to how many recent lookups got no answer:
    halve it when many did (a quick, strong reaction), raise it by a small step when (almost) none did (a slow recovery).
    One Pacer per run, so the resolver object itself keeps no per-run state.
    Only lookups that started after the last rate change count: the ones started before it tell how the old rate went,
    and that has already been acted on (with a 2 s timeout, their failures would otherwise arrive seconds after the change
    and halve the new rate for the same trouble)."""

    def __init__(self, max_rate: float, min_rate: float, report=None, on_stall=None, clock=time.monotonic, sleep=asyncio.sleep,
                 context=None, window_size: int = PACE_WINDOW, slow_down_share: float = SLOW_DOWN_SHARE,
                 speed_up_share: float = SPEED_UP_SHARE, speed_up_step: float = SPEED_UP_STEP, stall_share: float = STALL_SHARE):
        self.max_rate = max_rate
        self.min_rate = min_rate
        self.window_size = window_size          # lookups per decision
        self.slow_down_share = slow_down_share  # this share or more got no answer: halve the rate
        self.speed_up_share = speed_up_share    # this share or less got no answer: raise the rate
        self.speed_up_step = speed_up_step      # raise it by this share of the maximum rate
        self.stall_share = stall_share          # this share or more got no answer while already at the minimum rate: stalled
        self.rate = max_rate
        self.report = report if report is not None else Console().info   # report is where rate changes are told
        self.on_stall = on_stall    # called with a message when the target has stalled; the caller decides what to do
        self.context = context      # context() -> where the run is (e.g. "resolving 2m31s, 1,204/13,230"), put in the messages
        self.stalled = False
        self.clock = clock          # clock and sleep can be replaced, so tests don't have to wait in real time
        self.sleep = sleep
        self.next_start = 0.0       # the earliest moment the next lookup may start
        self.window: list[bool] = []    # one entry per finished lookup: did it get an answer?
        self.recent = collections.deque(maxlen=window_size)   # the last window_size finished lookups, rolling, for the dashboard
        self.lookups = 0                # finished lookups in this run, for the status line
        self.unanswered = 0             # ... of which got no answer, for the status line too
        self.rate_changes = 0           # how many times the rate changed, to tell which lookups started at the current rate
        self.rate_history = [max_rate]  # every rate it has had, in order, for the dashboard

    async def wait_turn(self) -> int:
        # claim the next free start time, then wait for it. There is no await between reading and updating
        # next_start, so two workers can never claim the same start time.
        # Returns rate_changes at the start: hand it back to record() when the lookup has finished
        now = self.clock()
        start = max(now, self.next_start)
        self.next_start = start + 1 / self.rate
        if start > now:
            await self.sleep(start - now)
        return self.rate_changes

    def record(self, got_answer: bool, started_with: int) -> None:
        # started_with: what wait_turn returned for this lookup
        self.lookups += 1
        self.unanswered += not got_answer
        self.recent.append(got_answer)     # every finished lookup, also ones from before a rate change: the dashboard shows what's happening
        if started_with != self.rate_changes:
            return      # started before the last rate change: about the old rate, which has already been acted on
        self.window.append(got_answer)
        if len(self.window) < self.window_size:
            return
        no_answer_share = self.window.count(False) / len(self.window)
        self.window = []    # the next decision only looks at lookups that finish after this one
        if no_answer_share >= self.slow_down_share:
            if self.rate > self.min_rate:
                self._change_rate(max(self.min_rate, self.rate / 2), "slowing down", no_answer_share)
            elif no_answer_share >= self.stall_share and not self.stalled:
                # already as slow as allowed, and still most lookups get no answer
                self.stalled = True
                if self.on_stall is not None:
                    self.on_stall(f"stalled{self._where()}: {no_answer_share:.0%} of the last {self.window_size} lookups got no answer, "
                                  f"even at the minimum rate of {self.min_rate:.3g} lookups/s")
        elif no_answer_share <= self.speed_up_share and self.rate < self.max_rate:
            self._change_rate(min(self.max_rate, self.rate + self.speed_up_step * self.max_rate), "speeding up", no_answer_share)

    def _where(self) -> str:
        # " (resolving 2m31s, 1,204/13,230)" for the messages, or nothing without a context
        where = self.context() if self.context is not None else ""
        return f" ({where})" if where else ""

    def _change_rate(self, new_rate: float, what: str, no_answer_share: float) -> None:
        self.report(f"{what}{self._where()}: {self.rate:.3g} -> {new_rate:.3g} lookups/s ({no_answer_share:.0%} of the last {self.window_size} lookups got no answer)")
        self.rate = new_rate
        self.rate_changes += 1
        self.rate_history.append(new_rate)
