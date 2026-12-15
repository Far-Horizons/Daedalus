import ProteusConsole
import asyncio
import time

# Pacing (AIMD: additive increase, multiplicative decrease). Every PACE_WINDOW finished lookups, the pacer looks at how many got no answer
PACE_WINDOW = 100           # lookups per decision
SLOW_DOWN_SHARE = 0.20      # this share or more got no answer: halve the rate
SPEED_UP_SHARE = 0.05       # this share or less got no answer: raise the rate
SPEED_UP_STEP = 0.10        # raise it by this share of the maximum rate
STALL_SHARE = 0.50          # this share or more got no answer while already at the minimum rate: the target has stalled


class Pacer:
    """Lets at most `rate` lookups start per second, and adapts the rate to how many recent lookups got no answer:
    halve it when many did (a quick, strong reaction), raise it by a small step when (almost) none did (a slow recovery).
    One Pacer per run, so the resolver object itself keeps no per-run state."""

    def __init__(self, max_rate: float, min_rate: float, report=None, on_stall=None, clock=time.monotonic, sleep=asyncio.sleep):
        self.max_rate = max_rate
        self.min_rate = min_rate
        self.rate = max_rate
        self.report = report if report is not None else ProteusConsole.Console().info   # report is where rate changes are told
        self.on_stall = on_stall    # called with a message when the target has stalled; the caller decides what to do
        self.stalled = False
        self.clock = clock          # clock and sleep can be replaced, so tests don't have to wait in real time
        self.sleep = sleep
        self.next_start = 0.0       # the earliest moment the next lookup may start
        self.window: list[bool] = []    # one entry per finished lookup: did it get an answer?
        self.lookups = 0                # finished lookups in this run, for the status line

    async def wait_turn(self) -> None:
        # claim the next free start time, then wait for it. There is no await between reading and updating
        # next_start, so two workers can never claim the same start time
        now = self.clock()
        start = max(now, self.next_start)
        self.next_start = start + 1 / self.rate
        if start > now:
            await self.sleep(start - now)

    def record(self, got_answer: bool) -> None:
        self.lookups += 1
        self.window.append(got_answer)
        if len(self.window) < PACE_WINDOW:
            return
        no_answer_share = self.window.count(False) / len(self.window)
        self.window = []    # the next decision only looks at lookups made after this one
        if no_answer_share >= SLOW_DOWN_SHARE:
            if self.rate > self.min_rate:
                self._change_rate(max(self.min_rate, self.rate / 2), "slowing down", no_answer_share)
            elif no_answer_share >= STALL_SHARE and not self.stalled:
                # already as slow as allowed, and still most lookups get no answer
                self.stalled = True
                if self.on_stall is not None:
                    self.on_stall(f"stalled: {no_answer_share:.0%} of the last {PACE_WINDOW} lookups got no answer, "
                                  f"even at the minimum rate of {self.min_rate:.3g} lookups/s")
        elif no_answer_share <= SPEED_UP_SHARE and self.rate < self.max_rate:
            self._change_rate(min(self.max_rate, self.rate + SPEED_UP_STEP * self.max_rate), "speeding up", no_answer_share)

    def _change_rate(self, new_rate: float, what: str, no_answer_share: float) -> None:
        self.report(f"{what}: {self.rate:.3g} -> {new_rate:.3g} lookups/s ({no_answer_share:.0%} of the last {PACE_WINDOW} lookups got no answer)")
        self.rate = new_rate
