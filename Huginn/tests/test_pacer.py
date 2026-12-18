import pytest
import asyncio
import time
from Huginn.HuginnPacer import Pacer, PACE_WINDOW, SLOW_DOWN_SHARE, SPEED_UP_SHARE, SPEED_UP_STEP


class FakeClock:
    """A clock that only moves when the pacer sleeps, so tests never wait in real time."""

    def __init__(self):
        self.now = 100.0
        self.sleeps = []

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def make_pacer(max_rate=50, min_rate=1, messages=None):
    clock = FakeClock()
    report = messages.append if messages is not None else (lambda message: None)
    return Pacer(max_rate, min_rate, report=report, clock=clock, sleep=clock.sleep), clock


def start_times(pacer, clock, count):
    async def run():
        times = []
        for _ in range(count):
            await pacer.wait_turn()
            times.append(clock.now)
        return times
    return asyncio.run(run())


def feed(pacer, answered, unanswered):
    # lookups that started at the current rate
    for _ in range(answered):
        pacer.record(True, pacer.rate_changes)
    for _ in range(unanswered):
        pacer.record(False, pacer.rate_changes)


def test_the_first_lookup_starts_straight_away():
    pacer, clock = make_pacer(max_rate=10)
    assert start_times(pacer, clock, 1) == [100.0]
    assert clock.sleeps == []


def test_lookups_are_spaced_by_one_over_the_rate():
    pacer, clock = make_pacer(max_rate=10)
    times = start_times(pacer, clock, 5)
    assert [round(b - a, 9) for a, b in zip(times, times[1:])] == [0.1] * 4


def test_an_idle_pacer_does_not_save_up_turns():
    # after a quiet spell the next lookup starts at once, but the one after it still waits its turn
    pacer, clock = make_pacer(max_rate=10)
    start_times(pacer, clock, 1)
    clock.now += 60
    times = start_times(pacer, clock, 2)
    assert times == [160.0, 160.1]


def test_concurrent_lookups_get_different_start_times():
    # 20 workers asking at the same moment each claim their own slot
    pacer, clock = make_pacer(max_rate=10)

    async def worker():
        await pacer.wait_turn()
        return clock.now

    async def run():
        return await asyncio.gather(*(worker() for _ in range(20)))

    starts = asyncio.run(run())
    assert sorted(round(s, 9) for s in starts) == [round(100 + 0.1 * i, 9) for i in range(20)]


def test_the_rate_holds_in_real_time():
    # the one test with a real clock: 20 workers, 11 lookups at 100/s take at least 0.1 s
    pacer = Pacer(100, 1, report=lambda message: None)

    async def run():
        begin = time.monotonic()
        await asyncio.gather(*(pacer.wait_turn() for _ in range(11)))
        return time.monotonic() - begin

    assert asyncio.run(run()) >= 0.095


def test_nothing_changes_before_a_full_window():
    pacer, _ = make_pacer(max_rate=50)
    feed(pacer, 0, PACE_WINDOW - 1)
    assert pacer.rate == 50


def test_many_unanswered_lookups_halve_the_rate():
    messages = []
    pacer, _ = make_pacer(max_rate=50, messages=messages)
    unanswered = int(PACE_WINDOW * SLOW_DOWN_SHARE)
    feed(pacer, PACE_WINDOW - unanswered, unanswered)
    assert pacer.rate == 25
    assert messages == ["slowing down: 50 -> 25 lookups/s (20% of the last 100 lookups got no answer)"]


def test_just_below_the_slow_down_share_changes_nothing():
    pacer, _ = make_pacer(max_rate=50)
    unanswered = int(PACE_WINDOW * SLOW_DOWN_SHARE) - 1
    pacer.rate = 25
    feed(pacer, PACE_WINDOW - unanswered, unanswered)
    assert pacer.rate == 25


def test_the_rate_is_halved_again_and_again_but_not_below_the_minimum():
    pacer, _ = make_pacer(max_rate=50, min_rate=4)
    rates = []
    for _ in range(6):
        feed(pacer, 0, PACE_WINDOW)
        rates.append(pacer.rate)
    assert rates == [25, 12.5, 6.25, 4, 4, 4]


def test_at_the_minimum_no_more_slow_down_messages():
    messages = []
    pacer, _ = make_pacer(max_rate=2, min_rate=1, messages=messages)
    for _ in range(3):
        feed(pacer, 0, PACE_WINDOW)
    assert len(messages) == 1


def test_healthy_lookups_raise_the_rate_by_a_step_of_the_maximum():
    messages = []
    pacer, _ = make_pacer(max_rate=50, messages=messages)
    pacer.rate = 12.5
    unanswered = int(PACE_WINDOW * SPEED_UP_SHARE)
    feed(pacer, PACE_WINDOW - unanswered, unanswered)
    assert pacer.rate == 12.5 + SPEED_UP_STEP * 50
    assert messages == ["speeding up: 12.5 -> 17.5 lookups/s (5% of the last 100 lookups got no answer)"]


def test_the_rate_never_rises_above_the_maximum():
    pacer, _ = make_pacer(max_rate=50)
    pacer.rate = 48
    feed(pacer, PACE_WINDOW, 0)
    assert pacer.rate == 50
    feed(pacer, PACE_WINDOW, 0)
    assert pacer.rate == 50


def test_between_the_two_shares_nothing_changes():
    pacer, _ = make_pacer(max_rate=50)
    pacer.rate = 25
    feed(pacer, PACE_WINDOW - 10, 10)
    assert pacer.rate == 25


def test_each_decision_starts_a_new_window():
    # 100 bad lookups halve the rate; the next 99 good ones are not judged together with them
    pacer, _ = make_pacer(max_rate=50)
    feed(pacer, 0, PACE_WINDOW)
    feed(pacer, PACE_WINDOW - 1, 0)
    assert pacer.rate == 25
    assert len(pacer.window) == PACE_WINDOW - 1


def test_a_lower_rate_spaces_lookups_further_apart():
    pacer, clock = make_pacer(max_rate=10)
    feed(pacer, 0, PACE_WINDOW)     # 10 -> 5 per second
    times = start_times(pacer, clock, 3)
    assert round(times[2] - times[1], 9) == 0.2


def test_the_pacer_counts_finished_lookups():
    pacer, _ = make_pacer()
    feed(pacer, 3, 2)
    assert pacer.lookups == 5
    assert pacer.unanswered == 2


def test_unanswered_lookups_started_before_a_change_still_count_for_the_status_line():
    pacer, _ = make_pacer(max_rate=50)
    feed(pacer, 0, PACE_WINDOW)                 # 50 -> 25
    pacer.record(False, 0)
    assert (pacer.lookups, pacer.unanswered) == (PACE_WINDOW + 1, PACE_WINDOW + 1)


# --- lookups started before a rate change ---

def test_wait_turn_hands_out_the_number_of_rate_changes_so_far():
    pacer, clock = make_pacer(max_rate=50)
    assert asyncio.run(pacer.wait_turn()) == 0
    feed(pacer, 0, PACE_WINDOW)                 # 50 -> 25
    feed(pacer, PACE_WINDOW, 0)                 # 25 -> 30
    assert pacer.rate_changes == 2
    assert asyncio.run(pacer.wait_turn()) == 2


def test_lookups_started_before_a_rate_change_are_not_judged_again():
    # the timeouts of lookups still in flight when the rate was halved arrive after it: they don't halve it a second time
    messages = []
    pacer, _ = make_pacer(max_rate=50, messages=messages)
    feed(pacer, 0, PACE_WINDOW)                 # 50 -> 25: rate_changes is now 1
    for _ in range(PACE_WINDOW):
        pacer.record(False, 0)                  # started at 50/s, finished after the change
    assert pacer.rate == 25 and len(messages) == 1
    assert pacer.window == []
    assert pacer.lookups == 2 * PACE_WINDOW     # still counted for the status line


def test_lookups_started_after_the_change_are_judged():
    pacer, _ = make_pacer(max_rate=50)
    feed(pacer, 0, PACE_WINDOW)                 # 50 -> 25
    for _ in range(PACE_WINDOW):
        pacer.record(False, 1)
    assert pacer.rate == 12.5


def test_a_decision_without_a_change_keeps_counting_earlier_lookups():
    # only a rate change makes earlier lookups stale: a window that changed nothing was about the same rate
    pacer, _ = make_pacer(max_rate=50)
    pacer.rate = 25
    feed(pacer, PACE_WINDOW - 10, 10)           # between the shares: no change
    assert pacer.rate_changes == 0
    for _ in range(PACE_WINDOW):
        pacer.record(False, 0)
    assert pacer.rate == 12.5


# --- where the run is, in the messages ---

def test_rate_changes_say_where_the_run_is():
    messages = []
    pacer, _ = make_pacer(max_rate=50, messages=messages)
    pacer.context = lambda: "resolving 2m31s, 1,204/13,230"
    feed(pacer, 0, PACE_WINDOW)
    feed(pacer, PACE_WINDOW, 0)
    assert messages == ["slowing down (resolving 2m31s, 1,204/13,230): 50 -> 25 lookups/s (100% of the last 100 lookups got no answer)",
                        "speeding up (resolving 2m31s, 1,204/13,230): 25 -> 30 lookups/s (0% of the last 100 lookups got no answer)"]


def test_an_empty_context_leaves_the_message_as_it_was():
    messages = []
    pacer, _ = make_pacer(max_rate=50, messages=messages)
    pacer.context = lambda: ""
    feed(pacer, 0, PACE_WINDOW)
    assert messages == ["slowing down: 50 -> 25 lookups/s (100% of the last 100 lookups got no answer)"]


# --- stalling ---

from Huginn.HuginnPacer import STALL_SHARE


def make_stalling_pacer(max_rate=2, min_rate=1):
    stalls = []
    pacer, _ = make_pacer(max_rate=max_rate, min_rate=min_rate)
    pacer.on_stall = stalls.append
    return pacer, stalls


def test_no_answers_at_the_minimum_rate_is_a_stall():
    pacer, stalls = make_stalling_pacer()
    feed(pacer, 0, PACE_WINDOW)     # 2 -> 1, the minimum
    assert stalls == [] and pacer.rate == 1
    feed(pacer, 0, PACE_WINDOW)     # still nothing, and it can't slow down any more
    assert pacer.stalled
    assert stalls == ["stalled: 100% of the last 100 lookups got no answer, even at the minimum rate of 1 lookups/s"]


def test_a_stall_says_where_the_run_is():
    pacer, stalls = make_stalling_pacer()
    pacer.context = lambda: "resolving 9m02s, 500/900"
    feed(pacer, 0, PACE_WINDOW)
    feed(pacer, 0, PACE_WINDOW)
    assert stalls == ["stalled (resolving 9m02s, 500/900): 100% of the last 100 lookups got no answer, even at the minimum rate of 1 lookups/s"]


def test_exactly_the_stall_share_at_the_minimum_is_a_stall():
    pacer, stalls = make_stalling_pacer(max_rate=1)
    unanswered = int(PACE_WINDOW * STALL_SHARE)
    feed(pacer, PACE_WINDOW - unanswered, unanswered)
    assert pacer.stalled and len(stalls) == 1


def test_just_below_the_stall_share_at_the_minimum_is_no_stall():
    pacer, stalls = make_stalling_pacer(max_rate=1)
    unanswered = int(PACE_WINDOW * STALL_SHARE) - 1
    feed(pacer, PACE_WINDOW - unanswered, unanswered)
    assert not pacer.stalled and stalls == []


def test_no_answers_above_the_minimum_slows_down_instead_of_stalling():
    pacer, stalls = make_stalling_pacer(max_rate=50)
    feed(pacer, 0, PACE_WINDOW)
    assert pacer.rate == 25 and not pacer.stalled and stalls == []


def test_a_stall_is_reported_only_once():
    pacer, stalls = make_stalling_pacer(max_rate=1)
    for _ in range(3):
        feed(pacer, 0, PACE_WINDOW)
    assert len(stalls) == 1


def test_a_stall_without_a_callback_only_sets_the_flag():
    pacer, _ = make_pacer(max_rate=1)
    feed(pacer, 0, PACE_WINDOW)
    assert pacer.stalled



# --- thresholds as parameters (checkpoint I) ---

def test_the_window_and_shares_can_be_set():
    messages = []
    clock = FakeClock()
    pacer = Pacer(50, 1, report=messages.append, clock=clock, sleep=clock.sleep, window_size=10, slow_down_share=0.5,
                  speed_up_share=0.2, speed_up_step=0.5)
    for _ in range(5):                       # 5 of 10 unanswered: 50%, at the slow-down share
        pacer.record(False, pacer.rate_changes)
    for _ in range(5):
        pacer.record(True, pacer.rate_changes)
    assert pacer.rate == 25 and messages == ["slowing down: 50 -> 25 lookups/s (50% of the last 10 lookups got no answer)"]
    for _ in range(8):                       # 2 of 10: 20%, at the speed-up share: + half the maximum
        pacer.record(True, pacer.rate_changes)
    for _ in range(2):
        pacer.record(False, pacer.rate_changes)
    assert pacer.rate == 50


def test_the_stall_share_can_be_set():
    stalls = []
    clock = FakeClock()
    pacer = Pacer(1, 1, report=lambda message: None, on_stall=stalls.append, clock=clock, sleep=clock.sleep, window_size=10,
                  slow_down_share=0.2, stall_share=0.3)
    for _ in range(3):
        pacer.record(False, pacer.rate_changes)
    for _ in range(7):
        pacer.record(True, pacer.rate_changes)
    assert stalls == ["stalled: 30% of the last 10 lookups got no answer, even at the minimum rate of 1 lookups/s"]


def test_recent_holds_the_last_window_of_lookups_whatever_was_decided():
    clock = FakeClock()
    pacer = Pacer(50, 1, report=lambda message: None, clock=clock, sleep=clock.sleep, window_size=10)
    stale = pacer.rate_changes
    for _ in range(10):
        pacer.record(False, stale)              # a full window of failures: the rate halves
    pacer.record(True, stale)                   # started before that change: not in the decision window ...
    assert pacer.rate == 25 and pacer.window == []
    assert list(pacer.recent) == [False] * 9 + [True]    # ... but it is a finished lookup, so the dashboard counts it


# --- turns and rate changes (checkpoint L2, 2026-12-18) ---

class VirtualClock:
    """Time that only moves when the test moves it (advance_to), with sleeps that really wait until then. Unlike FakeClock,
    lookups waiting at the same time stay waiting together, so a rate change can fall inside their waits."""

    def __init__(self, now=100.0):
        self.now = now
        self.sleepers = []      # (wake-up time, future)

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        future = asyncio.get_running_loop().create_future()
        self.sleepers.append((self.now + seconds, future))
        await future

    async def advance_to(self, until, step=0.01):
        # moves time forward in small steps, waking every sleeper whose time has come, and lets them run
        while self.now < until - 1e-9:
            self.now = round(min(until, self.now + step), 9)
            for wake_at, future in list(self.sleepers):
                if wake_at <= self.now + 1e-9 and not future.done():
                    self.sleepers.remove((wake_at, future))
                    future.set_result(None)
            for _ in range(5):
                await asyncio.sleep(0)


def waiting_lookups(pacer, clock, count, change=None, until=10.0):
    # count lookups wait for turns at the same time; change(pacer) runs at clock 100.05; returns (start time, rate count)
    async def run():
        starts = []

        async def lookup():
            claimed = await pacer.wait_turn()
            starts.append((round(clock.now, 2), claimed))
        tasks = [asyncio.ensure_future(lookup()) for _ in range(count)]
        await asyncio.sleep(0)
        await clock.advance_to(100.05)
        if change is not None:
            change(pacer)
        await clock.advance_to(100 + until)
        await asyncio.gather(*tasks)
        return sorted(starts)
    return asyncio.run(run())


def virtual_pacer(rate, max_rate=100, **settings):
    clock = VirtualClock()
    pacer = Pacer(max_rate, 1, report=lambda message: None, clock=clock, sleep=clock.sleep, **settings)
    pacer.rate = rate
    return pacer, clock


def test_without_a_change_the_turns_keep_their_spacing():
    pacer, clock = virtual_pacer(rate=1)
    assert waiting_lookups(pacer, clock, 4) == [(100.0, 0), (101.0, 0), (102.0, 0), (103.0, 0)]


def test_a_speed_up_reaches_the_lookups_already_waiting():
    # at 1/s the waiting lookups hold turns at 101, 102, 103; after the change to 50/s they claim new ones within half a
    # second (RECHECK_EVERY), spaced 0.02 s apart. Before the fix they kept their old turns: one per second
    pacer, clock = virtual_pacer(rate=1)
    starts = waiting_lookups(pacer, clock, 4, change=lambda p: p._change_rate(50, "speeding up", 0.0))
    assert starts[0] == (100.0, 0)              # started before the change
    later = [time for time, _ in starts[1:]]
    assert max(later) <= 100.6 and all(count == 1 for _, count in starts[1:])


def test_a_slowdown_reaches_the_lookups_already_waiting():
    # at 10/s the turns are 0.1 s apart; after halving to 5/s the waiting lookups are spaced 0.2 s apart from the change on
    pacer, clock = virtual_pacer(rate=10, max_rate=10)
    starts = waiting_lookups(pacer, clock, 4, change=lambda p: p._change_rate(5, "slowing down", 0.5))
    times = [time for time, _ in starts]
    assert times[0] == 100.0
    gaps = [round(b - a, 2) for a, b in zip(times[1:], times[2:])]
    assert gaps == [0.2, 0.2] and all(count == 1 for _, count in starts[1:])


def test_a_lookup_that_started_before_a_change_still_counts_as_the_old_rate():
    # the first lookup started at 100.0, before the change: its count is the old one, so record() leaves it out
    pacer, clock = virtual_pacer(rate=1)
    starts = waiting_lookups(pacer, clock, 2, change=lambda p: p._change_rate(50, "speeding up", 0.0))
    pacer.record(False, starts[0][1])
    assert pacer.window == []


# --- decisions by time (checkpoint L2, decision K5) ---

def test_a_decision_comes_after_window_seconds_with_enough_lookups():
    messages = []
    pacer, clock = make_pacer(max_rate=50, messages=messages)
    pacer.rate = 10
    for _ in range(25):                         # 25 answered lookups over 12.5 s: fewer than 100, but past 10 s
        pacer.record(True, pacer.rate_changes)
        clock.now += 0.5
    assert pacer.rate == 15 and "(0% of the last 21 lookups got no answer)" in messages[-1]


def test_no_decision_by_time_with_too_few_lookups():
    pacer, clock = make_pacer(max_rate=50)
    pacer.rate = 1
    for _ in range(19):                         # 19 lookups over 38 s: too few to say anything
        pacer.record(True, pacer.rate_changes)
        clock.now += 2
    assert pacer.rate == 1 and len(pacer.window) == 19
    pacer.record(True, pacer.rate_changes)      # the 20th decides
    assert pacer.rate > 1


def test_a_full_window_decides_however_little_time_passed():
    pacer, clock = make_pacer(max_rate=50)
    pacer.rate = 10
    feed(pacer, answered=100, unanswered=0)     # 100 lookups at once, no time passing
    assert pacer.rate == 15


def test_decisions_by_time_can_be_turned_off():
    pacer = Pacer(50, 1, report=lambda message: None, clock=lambda: 0.0, window_seconds=None)
    clock_value = [0.0]
    pacer.clock = lambda: clock_value[0]
    pacer.rate = 10
    for _ in range(50):
        pacer.record(True, pacer.rate_changes)
        clock_value[0] += 1
    assert pacer.rate == 10


def test_the_window_clock_starts_with_its_first_lookup():
    # time before a window's first lookup doesn't count toward it
    pacer, clock = make_pacer(max_rate=50)
    pacer.rate = 10
    clock.now += 60
    for _ in range(25):
        pacer.record(True, pacer.rate_changes)
        clock.now += 0.1                        # 25 lookups in 2.5 s: not yet 10 s since the first
    assert pacer.rate == 10


def test_the_next_window_starts_its_own_clock_after_a_decision():
    pacer, clock = make_pacer(max_rate=50)
    pacer.rate = 10
    for _ in range(25):                         # the first window: decided by time (10 s with 21 lookups)
        pacer.record(True, pacer.rate_changes)
        clock.now += 0.5
    assert pacer.rate == 15
    for _ in range(25):                         # the next window: 25 lookups in 2.5 s, far from 10 s since its own start
        pacer.record(True, pacer.rate_changes)
        clock.now += 0.1
    assert pacer.rate == 15


# --- what counts, and low rates (checkpoint L3, decisions K2 and K3) ---

def test_a_lookup_that_isnt_judged_is_counted_but_not_decided_on():
    pacer, clock = make_pacer(max_rate=50)
    for _ in range(150):
        pacer.record(False, pacer.rate_changes, judge=False)    # a broken corner of the zone, retried again and again
    assert (pacer.lookups, pacer.unanswered, pacer.window, pacer.rate) == (150, 150, [], 50)
    assert list(pacer.recent).count(False) == 100              # the dashboard still sees what's happening


@pytest.mark.parametrize("rate, unanswered, expected", [
    (5, 10, 10),        # 10% of the maximum (50): 10% unanswered speeds up
    (1, 15, 6),         # at the minimum too: 15% unanswered speeds up (the trusted resolvers sat here for an hour)
    (5, 25, 2.5),       # 25%: still too many, it slows down
    (20, 10, 20),       # above 10% of the maximum the careful rule stays: 10% unanswered changes nothing
    (20, 4, 25),        # ... and 4% speeds up there as before
])
def test_low_rates_speed_up_unless_failing(rate, unanswered, expected):
    pacer, clock = make_pacer(max_rate=50)
    pacer.rate = rate
    feed(pacer, answered=100 - unanswered, unanswered=unanswered)
    assert pacer.rate == expected


def test_the_low_rate_share_can_be_set():
    clock = FakeClock()
    pacer = Pacer(50, 1, report=lambda message: None, clock=clock, sleep=clock.sleep, low_rate_share=0.5)
    pacer.rate = 20
    feed(pacer, answered=90, unanswered=10)
    assert pacer.rate == 25


# --- a fresh start per phase (checkpoint L3, decision K4) ---

def test_a_restart_goes_back_to_the_full_rate_with_a_fresh_window():
    messages = []
    pacer, clock = make_pacer(max_rate=50, messages=messages)
    pacer.rate, pacer.stalled = 1, True
    pacer.window = [False] * 30
    changes = pacer.rate_changes
    pacer.restart()
    assert (pacer.rate, pacer.window, pacer.stalled, pacer.rate_changes) == (50, [], False, changes + 1)
    assert pacer.rate_history[-1] == 50 and messages[-1] == "new phase: back to 50 lookups/s"


def test_a_restart_at_the_full_rate_changes_nothing_but_the_window():
    messages = []
    pacer, clock = make_pacer(max_rate=50, messages=messages)
    pacer.window = [True] * 30
    changes = pacer.rate_changes
    pacer.restart()
    assert (pacer.rate, pacer.window, pacer.rate_changes, messages) == (50, [], changes, [])


# --- the actual rate (checkpoint Q4) ---

def test_the_actual_rate_counts_the_lookups_that_started_over_the_last_seconds():
    pacer, clock = make_pacer(max_rate=10)
    start_times(pacer, clock, 50)               # 50 lookups at 10/s: 4.9 seconds
    assert pacer.actual_rate() == 10
    clock.now += 2.5                            # half of them are older than 5 seconds now
    assert 4 <= pacer.actual_rate() <= 6
    clock.now += 10                             # nothing started for a while
    assert pacer.actual_rate() == 0 and not pacer.started


def test_the_actual_rate_can_be_far_below_the_allowed_rate():
    pacer, clock = make_pacer(max_rate=300)
    for _ in range(5):                          # the run only manages one lookup a second
        start_times(pacer, clock, 1)
        clock.now += 1
    assert pacer.rate == 300 and pacer.actual_rate() == 1
