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
LOW_RATE_SHARE = 0.10       # at or below this share of the maximum rate, any window under SLOW_DOWN_SHARE speeds up
WINDOW_SECONDS = 10.0       # or decide after this many seconds, when the window has at least MIN_TIMED_WINDOW lookups
MIN_TIMED_WINDOW = 20       # the fewest lookups a decision by time looks at (fewer say too little)
RECHECK_EVERY = 0.5         # a lookup waiting for its turn checks this often whether the rate changed (then it claims a new turn)
MEASURE_SECONDS = 5.0       # the actual rate: lookups started over this many seconds, per second (for the dashboard)


class Pacer:
    """Lets at most `rate` lookups start per second, and adapts the rate to how many recent lookups got no answer:
    halve it when many did (a quick, strong reaction), raise it by a small step when (almost) none did (a slow recovery).
    One Pacer per run, so the resolver object itself keeps no per-run state.
    Only lookups that started after the last rate change count: the ones started before it tell how the old rate went,
    and that has already been acted on (with a 2 s timeout, their failures would otherwise arrive seconds after the change
    and halve the new rate for the same trouble)."""

    def __init__(self, max_rate: float, min_rate: float, report=None, on_stall=None, clock=time.monotonic, sleep=asyncio.sleep,
                 context=None, window_size: int = PACE_WINDOW, slow_down_share: float = SLOW_DOWN_SHARE,
                 speed_up_share: float = SPEED_UP_SHARE, speed_up_step: float = SPEED_UP_STEP, stall_share: float = STALL_SHARE,
                 window_seconds: float | None = WINDOW_SECONDS, low_rate_share: float = LOW_RATE_SHARE):
        self.max_rate = max_rate
        self.min_rate = min_rate
        self.window_size = window_size          # lookups per decision
        self.window_seconds = window_seconds    # ... or seconds per decision, whichever comes first (None: lookups only)
        self.slow_down_share = slow_down_share  # this share or more got no answer: halve the rate
        self.speed_up_share = speed_up_share    # this share or less got no answer: raise the rate
        self.speed_up_step = speed_up_step      # raise it by this share of the maximum rate
        self.stall_share = stall_share          # this share or more got no answer while already at the minimum rate: stalled
        self.low_rate_share = low_rate_share    # at or below this share of max_rate, a window under slow_down_share speeds up
        self.rate = max_rate
        self.report = report if report is not None else Console().info   # report is where rate changes are told
        self.on_stall = on_stall    # called with a message when the target has stalled; the caller decides what to do
        self.context = context      # context() -> where the run is (e.g. "resolving 2m31s, 1,204/13,230"), put in the messages
        self.stalled = False
        self.clock = clock          # clock and sleep can be replaced, so tests don't have to wait in real time
        self.sleep = sleep
        self.next_start = 0.0       # the earliest moment the next lookup may start
        self.window: list[bool] = []    # one entry per finished lookup: did it get an answer?
        self.window_started = 0.0       # when the current window's first lookup was recorded
        self.recent = collections.deque(maxlen=window_size)   # the last window_size finished lookups, rolling, for the dashboard
        self.lookups = 0                # finished lookups in this run, for the status line
        self.unanswered = 0             # ... of which got no answer, for the status line too
        self.rate_changes = 0           # how many times the rate changed, to tell which lookups started at the current rate
        self.rate_history = [max_rate]  # every rate it has had, in order, for the dashboard
        self.started = collections.deque()  # when recent lookups started, for actual_rate (the last MEASURE_SECONDS only)

    async def wait_turn(self) -> int:
        # claim the next free start time, then wait for it. There is no await between reading and updating
        # next_start, so two workers can never claim the same start time.
        # Returns rate_changes as it was when the turn was claimed: hand it back to record() when the lookup has finished.
        # A rate change during the wait cancels the turn: the lookup claims a new one, spaced at the new rate. Without
        # that, turns claimed at a slow rate kept their slow spacing after a speed-up (600 lookups in flight at 1/s: ten
        # minutes), and turns claimed at a fast rate still went fast after a slowdown (decision K1). A long wait is slept
        # in steps of RECHECK_EVERY, checking for a change after each, so a change reaches every waiting lookup within
        # half a second
        while True:
            now = self.clock()
            start = max(now, self.next_start)
            self.next_start = start + 1 / self.rate
            # the rate this turn was claimed at: read now, before waiting. A slowdown during the wait must not tag this
            # lookup as one of the new rate's, or the same trouble would count again and halve the rate twice
            claimed_at = self.rate_changes
            while start > now:
                await self.sleep(min(start - now, RECHECK_EVERY))
                if self.rate_changes != claimed_at:
                    break       # the rate changed: this turn was spaced for the old rate, claim a new one
                now = self.clock()
            else:
                self.started.append(self.clock())
                return claimed_at

    def actual_rate(self) -> float:
        # how many lookups per second really start, over the last MEASURE_SECONDS: the rate is only an upper limit, the run
        # can go slower (waiting for trusted resolvers, the feeder, answers). Shown next to the rate on the dashboard (Q4)
        now = self.clock()
        while self.started and self.started[0] < now - MEASURE_SECONDS:
            self.started.popleft()
        return len(self.started) / MEASURE_SECONDS

    def record(self, got_answer: bool, started_with: int, judge: bool = True) -> None:
        # started_with: what wait_turn returned for this lookup. judge False: counted, but not part of a rate decision
        # (a retry of a name that already failed, or a failure the target's own zone is to blame for; decision K2)
        self.lookups += 1
        self.unanswered += not got_answer
        self.recent.append(got_answer)     # every finished lookup, also ones from before a rate change: the dashboard shows what's happening
        if not judge:
            return      # a name failing again and again says something about that name, not about how fast we ask
        if started_with != self.rate_changes:
            return      # started before the last rate change: about the old rate, which has already been acted on
        if not self.window:
            self.window_started = self.clock()
        self.window.append(got_answer)
        # a decision after window_size lookups, or after window_seconds when there are enough lookups to say something:
        # at a low rate, 100 lookups would take minutes (decision K5)
        full = len(self.window) >= self.window_size
        timed = (self.window_seconds is not None and len(self.window) >= MIN_TIMED_WINDOW
                 and self.clock() - self.window_started >= self.window_seconds)
        if not (full or timed):
            return
        looked_at = len(self.window)
        no_answer_share = self.window.count(False) / looked_at
        self.window = []    # the next decision only looks at lookups that finish after this one
        if no_answer_share >= self.slow_down_share:
            if self.rate > self.min_rate:
                self._change_rate(max(self.min_rate, self.rate / 2), "slowing down", no_answer_share, looked_at)
            elif no_answer_share >= self.stall_share and not self.stalled:
                # already as slow as allowed, and still most lookups get no answer
                self.stalled = True
                if self.on_stall is not None:
                    self.on_stall(f"stalled{self._where()}: {no_answer_share:.0%} of the last {looked_at} lookups got no answer, "
                                  f"even at the minimum rate of {self.min_rate:.3g} lookups/s")
        elif self.rate < self.max_rate and (no_answer_share <= self.speed_up_share or self._low_and_not_failing(no_answer_share)):
            self._change_rate(min(self.max_rate, self.rate + self.speed_up_step * self.max_rate), "speeding up", no_answer_share, looked_at)

    def _low_and_not_failing(self, no_answer_share: float) -> bool:
        # decision K3: between speed_up_share and slow_down_share nothing changes, which at a low rate meant staying there
        # for good (the trusted resolvers sat at 1/s with 10-15% unanswered for an hour). Low down, going faster costs the
        # target little and staying slow costs a lot, so anything short of slow_down_share speeds up. (Only asked once
        # record() has seen that the window is under slow_down_share: a slowdown is checked first)
        return self.rate <= self.low_rate_share * self.max_rate

    def restart(self) -> None:
        # a new phase starts at the full rate with a fresh window (decision K4): a slowdown in one phase (probing a
        # broken corner of the zone) said nothing about the next. If the target really is overloaded, one window halves it again
        self.window = []
        self.stalled = False
        self.next_start = self.clock()
        if self.rate < self.max_rate:
            self.report(f"new phase{self._where()}: back to {self.max_rate:.3g} lookups/s")
            self.rate = self.max_rate
            self.rate_changes += 1
            self.rate_history.append(self.max_rate)

    def _where(self) -> str:
        # " (resolving 2m31s, 1,204/13,230)" for the messages, or nothing without a context
        where = self.context() if self.context is not None else ""
        return f" ({where})" if where else ""

    def _change_rate(self, new_rate: float, what: str, no_answer_share: float, looked_at: int | None = None) -> None:
        looked_at = looked_at if looked_at is not None else self.window_size
        self.report(f"{what}{self._where()}: {self.rate:.3g} -> {new_rate:.3g} lookups/s ({no_answer_share:.0%} of the last {looked_at} lookups got no answer)")
        self.rate = new_rate
        self.rate_changes += 1
        self.rate_history.append(new_rate)
        # turns are spaced again from now, at the new rate (the lookups waiting for a turn claim new ones, see wait_turn)
        self.next_start = self.clock()
