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
    for _ in range(answered):
        pacer.record(True)
    for _ in range(unanswered):
        pacer.record(False)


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
