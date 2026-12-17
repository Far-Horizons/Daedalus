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
