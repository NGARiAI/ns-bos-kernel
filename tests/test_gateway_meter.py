"""The gateway's meter (docs/GATEWAY.md, Budgets and rate limits): the counts
of tokens and requests for each agent, the reservation made before an engine
is asked and its settling after, the rate window, the file the counts live in
and what the audit log says of it. These tests build a Meter on a plain
directory; the proxy's use of it is tested in test_gateway_meter_proxy.py."""

import contextlib
import errno
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

import core.kernel.gateway.meter as meter_mod
from core.kernel.data_plane import append_audit
from core.kernel.gateway.meter import (
    BUDGET,
    METER_FAILED,
    RATE,
    Meter,
    MeterError,
    Refused,
    Reservation,
    charge_for,
    floor_tokens,
    reserve_tokens,
    state_of,
)

DAY = 86400


def noon() -> float:
    """12:00 UTC of today: a clock far from either edge of a day."""
    now = datetime.now(timezone.utc)
    return now.replace(hour=12, minute=0, second=0, microsecond=0).timestamp()


class Clock:
    """The wall clock and the monotonic clock of a meter, set by a test."""

    def __init__(self, wall: float | None = None):
        self.w = noon() if wall is None else wall
        self.m = 1000.0

    def wall(self) -> float:
        return self.w

    def mono(self) -> float:
        return self.m

    def make(self, store) -> Meter:
        """A meter on store, as a restart makes one: the meter made on the
        store before is closed first, since a store has one meter at a time."""
        before = LIVE.pop(str(store), None)
        if before is not None:
            before.close()
        LIVE[str(store)] = meter = Meter(store, wall=self.wall, mono=self.mono)
        return meter


# The meter each store has now, from Clock.make.
LIVE: dict[str, Meter] = {}


@pytest.fixture(autouse=True)
def _meters_end_with_their_test():
    yield
    while LIVE:
        LIVE.popitem()[1].close()


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "sovereign"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def never_hangs():
    def stuck(*_):
        raise AssertionError("a read waited")

    old = signal.signal(signal.SIGALRM, stuck)
    signal.alarm(10)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


def grant(tpd=None, rpm=None, model_tpd=None, model_rpm=None) -> dict:
    agent = {
        k: v for k, v in (("tokens_per_day", tpd), ("requests_per_minute", rpm)) if v
    }
    model = {
        k: v
        for k, v in (("tokens_per_day", model_tpd), ("requests_per_minute", model_rpm))
        if v
    }
    return {"agent": agent, "model": model}


def usage_file(store) -> dict:
    return json.loads((store / "gateway" / "usage.json").read_text())


def tokens(store, agent="CEO") -> int:
    return usage_file(store)["agents"][agent]["tokens"]


def log_path(store):
    return store / "audit" / "sovereign_audit.log"


@contextlib.contextmanager
def stamped(when: float):
    """Audit entries written inside carry the time `when`."""
    import core.kernel.data_plane as plane

    real = plane.datetime

    class At(real):
        @classmethod
        def now(cls, tz=None):
            return real.fromtimestamp(when, tz)

    plane.datetime = At
    try:
        yield
    finally:
        plane.datetime = real


def request(
    m: Meter, store, agent="CEO", model="m", amount=100, charged=None, ident=None
):
    """What the proxy does for one request: reserve, write the start entry,
    and, with `charged`, settle and write the call entry. The entries are
    stamped by the wall clock of the test, which is not the meter's."""
    ident = ident or os.urandom(8).hex()
    held, fields = m.reserve(agent, model, grant(), amount)
    append_audit(
        log_path(store), "gateway_request", f"agent:{agent}", agent,
        {"id": ident, "model": model, **fields},
    )  # fmt: skip
    if charged is not None:
        ended = m.settle(held, charged)
        append_audit(
            log_path(store), "gateway_call", f"agent:{agent}", agent,
            {"id": ident, **ended},
        )  # fmt: skip
    return held


# -- the sums ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("max_tokens", "prompt_bytes", "messages", "wanted"),
    [
        (100, 0, 1, 100 + 512 + 32),
        (100, 1, 1, 100 + 1 + 512 + 32),
        (100, 1000, 3, 100 + 1000 + 512 + 96),
        (1, 40000, 2, 1 + 40000 + 512 + 64),
        (100, 7, 0, 100 + 7 + 512),
    ],
)
def test_a_request_reserves_its_output_tokens_a_token_a_byte_and_the_allowances(
    max_tokens, prompt_bytes, messages, wanted
):
    assert reserve_tokens(max_tokens, prompt_bytes, messages) == wanted
    assert (meter_mod.BYTES_PER_TOKEN, meter_mod.REQUEST_ALLOWANCE) == (1, 512)
    assert meter_mod.MESSAGE_ALLOWANCE == 32


def test_a_request_with_no_count_of_messages_is_one_message():
    assert reserve_tokens(10, 10) == reserve_tokens(10, 10, 1)


def test_a_byte_level_tokenizer_cannot_make_more_tokens_than_the_reservation_holds():
    # One token a byte, as digit runs are on some tokenizers.
    assert reserve_tokens(100, 40000, 2) > 100 + 40000


@pytest.mark.parametrize(
    ("bytes_in", "bytes_out", "wanted"),
    [(0, 0, 0), (1, 0, 1), (8, 0, 1), (9, 0, 2), (8, 8, 2), (9, 9, 4), (0, 1, 1)],
)
def test_the_byte_floor_is_an_eighth_of_the_bytes_sent_and_of_the_text_received(
    bytes_in, bytes_out, wanted
):
    assert floor_tokens(bytes_in, bytes_out) == wanted
    assert meter_mod.FLOOR_BYTES_PER_TOKEN == 8


def test_a_request_that_finished_with_counts_is_charged_the_counts_or_the_floor_if_more():
    assert charge_for(1000, True, 10, 5, 8, 8) == 15
    assert charge_for(1000, True, 0, 0, 80, 80) == 20  # an engine that says 0
    assert charge_for(1000, True, 1, 0, 80, 0) == 10
    assert charge_for(100, True, 90, 90, 8, 8) == 100  # never more than reserved
    assert charge_for(100, True, 2**53 - 1, 2**53 - 1, 8, 8) == 100
    assert charge_for(100, True, 0, 0, 8000, 8000) == 100  # nor does the floor pass it
    assert charge_for(100, True, 60, 40, 8, 8) == 100


@pytest.mark.parametrize(
    ("finished", "prompt", "output"),
    [(False, 10, 5), (True, None, 5), (True, 10, None), (True, None, None)],
)
def test_a_request_that_did_not_finish_or_has_no_counts_is_charged_its_reservation(
    finished, prompt, output
):
    assert charge_for(1000, finished, prompt, output, 8, 8) == 1000


def test_a_boolean_is_not_a_count():
    assert charge_for(1000, True, True, True, 8, 8) == 1000


# -- reserving -------------------------------------------------------------------------


def test_a_reservation_is_on_disk_before_reserve_returns(store, clock):
    m = clock.make(store)
    held, fields = m.reserve("CEO", "m", grant(), 100)
    file = usage_file(store)
    assert file["agents"]["CEO"] == {
        "day": meter_mod.day_of(clock.w), "tokens": 100, "requests": 1,
        "models": {"m": {"tokens": 100, "requests": 1}},
    }  # fmt: skip
    assert held == Reservation("CEO", "m", meter_mod.day_of(clock.w), 100)
    assert fields == {
        "reserved": 100, "epoch": file["epoch"], "seq": file["seq"],
        "state": state_of(file["agents"]), "at": file["high"],
        "day": meter_mod.day_of(clock.w),
    }  # fmt: skip


def test_the_file_and_its_directory_are_private(store, clock):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    assert (store / "gateway").stat().st_mode & 0o777 == 0o700
    assert (store / "gateway" / "usage.json").stat().st_mode & 0o777 == 0o600


def test_each_change_takes_the_next_sequence_number(store, clock):
    m = clock.make(store)
    first = m.reserve("CEO", "m", grant(), 10)[1]["seq"]
    held, second = m.reserve("CEO", "m", grant(), 10)
    third = m.settle(held, 5)["seq"]
    assert (second["seq"], third) == (first + 1, first + 2)
    assert usage_file(store)["seq"] == third


def test_a_budget_is_held_to_exactly_and_one_token_over_is_refused(store, clock):
    m = clock.make(store)
    limits = grant(tpd=1000)
    m.reserve("CEO", "m", limits, 600)
    m.reserve("CEO", "m", limits, 400)  # exactly the budget
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", limits, 1)
    assert caught.value.reason == BUDGET
    assert tokens(store) == 1000


def test_a_reservation_over_the_whole_budget_is_refused_for_good_with_no_time_to_wait(
    store, clock
):
    m = clock.make(store)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(tpd=1000), 1001)
    assert (caught.value.reason, caught.value.retry_after) == (meter_mod.TOO_BIG, None)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(tpd=1000, model_tpd=500), 501)
    assert caught.value.reason == meter_mod.TOO_BIG
    assert not (store / "gateway" / "usage.json").exists()
    m.reserve("CEO", "m", grant(tpd=1000), 1000)


def test_a_request_over_the_whole_budget_of_any_scope_is_too_big_before_anything_else(
    store, clock
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=1000, model_tpd=500, rpm=1), 400)
    # Over the model's whole budget, the agent's budget short, the rate used.
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(tpd=1000, model_tpd=500, rpm=1), 501)
    assert (caught.value.reason, caught.value.retry_after) == (meter_mod.TOO_BIG, None)
    with pytest.raises(Refused) as caught:
        m.check("CEO", "m", grant(tpd=1000, model_tpd=500, rpm=1), 501)
    assert caught.value.reason == meter_mod.TOO_BIG
    # The agent's own whole budget, with the model's room left.
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(tpd=600, model_tpd=500, rpm=1), 601)
    assert caught.value.reason == meter_mod.TOO_BIG


def test_check_refuses_as_reserve_does_and_changes_nothing(store, clock):
    m = clock.make(store)
    m.check("CEO", "m", grant(tpd=1000), 1000)
    assert not (store / "gateway" / "usage.json").exists()
    m.reserve("CEO", "m", grant(tpd=1000), 1000)
    seq = usage_file(store)["seq"]
    with pytest.raises(Refused) as caught:
        m.check("CEO", "m", grant(tpd=1000), 1)
    assert caught.value.reason == BUDGET
    assert usage_file(store)["seq"] == seq


def test_an_agent_with_no_budget_is_counted_and_never_refused_for_one(store, clock):
    m = clock.make(store)
    for _ in range(5):
        m.reserve("CEO", "m", grant(), 10**9)
    assert tokens(store) == 5 * 10**9


def test_the_budgets_of_the_agent_and_of_a_model_both_hold(store, clock):
    m = clock.make(store)
    limits = grant(tpd=1000, model_tpd=300)
    m.reserve("CEO", "a", limits, 300)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "a", limits, 1)  # the model's budget
    assert caught.value.reason == BUDGET
    m.reserve("CEO", "b", grant(tpd=1000), 700)  # another model, up to the agent's
    with pytest.raises(Refused):
        m.reserve("CEO", "b", grant(tpd=1000), 1)  # the agent's budget
    assert usage_file(store)["agents"]["CEO"]["models"]["a"]["tokens"] == 300


def test_one_agent_does_not_spend_anothers_budget(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=100), 100)
    m.reserve("COO", "m", grant(tpd=100), 100)
    assert tokens(store, "COO") == 100


def test_parallel_requests_cannot_overspend_the_budget(store, clock):
    m = clock.make(store)
    limits = grant(tpd=1000)
    start = threading.Barrier(40)
    results: list[str] = []

    def one():
        start.wait()
        try:
            m.reserve("CEO", "m", limits, 100)
            results.append("held")
        except Refused as exc:
            results.append(exc.reason)

    threads = [threading.Thread(target=one) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert results.count("held") == 10 and results.count(BUDGET) == 30
    assert tokens(store) == 1000
    assert usage_file(store)["agents"]["CEO"]["requests"] == 10


def test_a_failed_write_refuses_the_request_and_holds_nothing(
    store, clock, monkeypatch
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 100)
    real = meter_mod._replace_file

    def full(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(meter_mod, "_replace_file", full)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(), 50)
    assert (caught.value.reason, caught.value.retry_after) == (METER_FAILED, None)
    assert m.usage()["CEO"]["tokens"] == 100 and tokens(store) == 100
    monkeypatch.setattr(meter_mod, "_replace_file", real)
    m.reserve("CEO", "m", grant(), 50)
    assert tokens(store) == 150
    assert usage_file(store)["seq"] == 2  # the failed write took no number


def test_a_request_the_meter_holds_nothing_for_leaves_no_agent_when_the_first_write_fails(
    store, clock, monkeypatch
):
    m = clock.make(store)
    monkeypatch.setattr(
        meter_mod, "_replace_file", lambda *a: (_ for _ in ()).throw(OSError(5, "io"))
    )
    with pytest.raises(Refused):
        m.reserve("CEO", "m", grant(), 50)
    assert m.usage() == {}


# -- the rate -------------------------------------------------------------------------


def test_a_rate_limit_admits_the_limit_and_refuses_one_over_until_the_window_ends(
    store, clock
):
    m = clock.make(store)
    limits = grant(rpm=3)
    for _ in range(3):
        m.reserve("CEO", "m", limits, 1)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", limits, 1)
    assert (caught.value.reason, caught.value.retry_after) == (RATE, 60)
    clock.m += 59.999
    with pytest.raises(Refused):
        m.reserve("CEO", "m", limits, 1)
    clock.m += 0.001  # exactly 60 seconds after the first request of the window
    m.reserve("CEO", "m", limits, 1)
    assert usage_file(store)["agents"]["CEO"]["requests"] == 4


def test_a_new_window_starts_at_the_first_request_after_the_last_ended(store, clock):
    m = clock.make(store)
    limits = grant(rpm=1)
    m.reserve("CEO", "m", limits, 1)
    clock.m += 100
    m.reserve("CEO", "m", limits, 1)  # a new window begins here
    clock.m += 59
    with pytest.raises(Refused):
        m.reserve("CEO", "m", limits, 1)
    clock.m += 1
    m.reserve("CEO", "m", limits, 1)


def test_the_rate_of_a_model_and_of_the_agent_both_hold(store, clock):
    m = clock.make(store)
    limits = grant(rpm=10, model_rpm=1)
    m.reserve("CEO", "a", limits, 1)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "a", limits, 1)
    assert caught.value.reason == RATE
    m.reserve("CEO", "b", grant(rpm=10), 1)  # another model has no limit of its own
    for _ in range(8):
        m.reserve("CEO", "b", grant(rpm=10), 1)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "b", grant(rpm=10), 1)  # the agent's rate: 10 in all
    assert caught.value.reason == RATE


def test_the_rate_is_looked_at_before_the_budget(store, clock):
    m = clock.make(store)
    limits = grant(tpd=10, rpm=1)
    m.reserve("CEO", "m", limits, 10)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", limits, 10)
    assert caught.value.reason == RATE


def test_a_request_refused_for_its_budget_does_not_use_up_the_rate(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=10, rpm=3), 10)
    for _ in range(5):
        with pytest.raises(Refused) as caught:
            m.reserve("CEO", "m", grant(tpd=10, rpm=3), 1)
        assert caught.value.reason == BUDGET
    m.reserve("CEO", "m", grant(rpm=3), 1)
    m.reserve("CEO", "m", grant(rpm=3), 1)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(rpm=3), 1)
    assert caught.value.reason == RATE


def test_the_rate_is_per_agent(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(rpm=1), 1)
    m.reserve("COO", "m", grant(rpm=1), 1)


def test_the_wait_a_budget_refusal_names_is_the_time_left_in_the_day(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=10), 10)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(tpd=10), 1)
    assert caught.value.retry_after == DAY // 2  # from noon
    clock.m += 100.5
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(tpd=10), 1)
    assert caught.value.retry_after == DAY // 2 - 100  # rounded up, at least 1


# -- settling and releasing -------------------------------------------------------------


def test_settling_to_less_gives_the_difference_back_and_keeps_the_request(store, clock):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 500)
    ended = m.settle(held, 120)
    rec = usage_file(store)["agents"]["CEO"]
    assert (rec["tokens"], rec["requests"]) == (120, 1)
    assert rec["models"]["m"] == {"tokens": 120, "requests": 1}
    assert (ended["reserved"], ended["charged"]) == (500, 120)
    assert ended["seq"] == usage_file(store)["seq"]
    assert ended["state"] == state_of(usage_file(store)["agents"])


def test_settling_to_more_charges_the_more(store, clock):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    assert m.settle(held, 150)["charged"] == 150
    assert tokens(store) == 150


def test_settling_to_the_reservation_writes_nothing(store, clock):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    seq = usage_file(store)["seq"]
    ended = m.settle(held, 100)
    assert (usage_file(store)["seq"], ended["seq"]) == (seq, seq)


def test_a_settle_that_cannot_be_written_keeps_the_whole_reservation(
    store, clock, monkeypatch
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    monkeypatch.setattr(
        meter_mod,
        "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )
    ended = m.settle(held, 10)
    assert ended["charged"] == 100
    assert m.usage()["CEO"]["tokens"] == 100 and tokens(store) == 100


def test_a_charge_above_the_reservation_stands_when_the_file_cannot_be_written(
    store, clock, monkeypatch
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    real = meter_mod._replace_file
    monkeypatch.setattr(
        meter_mod,
        "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )
    assert m.settle(held, 180)["charged"] == 180
    assert m.usage()["CEO"]["tokens"] == 180 and tokens(store) == 100
    monkeypatch.setattr(meter_mod, "_replace_file", real)
    m.reserve("CEO", "m", grant(), 1)  # the next change writes it
    assert tokens(store) == 181


def test_a_request_settled_after_its_day_ended_changes_no_later_count(store, clock):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    clock.m += DAY
    m.reserve("CEO", "m", grant(), 7)
    m.settle(held, 3)
    assert tokens(store) == 7


def test_a_reservation_given_back_takes_the_request_with_it(store, clock):
    m = clock.make(store)
    kept, _ = m.reserve("CEO", "m", grant(), 40)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    m.release(held)
    rec = usage_file(store)["agents"]["CEO"]
    assert (rec["tokens"], rec["requests"]) == (40, 1)
    assert rec["models"]["m"] == {"tokens": 40, "requests": 1}
    m.release(kept)
    assert tokens(store) == 0


def test_a_release_that_cannot_be_written_leaves_the_reservation_charged(
    store, clock, monkeypatch
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    monkeypatch.setattr(
        meter_mod,
        "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )
    m.release(held)
    assert m.usage()["CEO"]["tokens"] == 100 and tokens(store) == 100


def test_a_release_after_the_day_ended_changes_nothing(store, clock):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    clock.m += DAY
    m.release(held)
    assert m.usage() == {}


# -- the clock ----------------------------------------------------------------------------


def test_a_step_of_the_wall_clock_in_a_run_moves_no_day(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=100), 100)
    for step in (-3 * DAY, 5 * DAY, -DAY, DAY):
        clock.w += step
        with pytest.raises(Refused) as caught:
            m.reserve("CEO", "m", grant(tpd=100), 1)
        assert caught.value.reason == BUDGET
    assert tokens(store) == 100


def test_a_day_ends_by_the_monotonic_clock_alone(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=100), 100)
    clock.m += DAY // 2 - 1  # one second before midnight
    with pytest.raises(Refused):
        m.reserve("CEO", "m", grant(tpd=100), 1)
    clock.m += 1
    m.reserve("CEO", "m", grant(tpd=100), 100)
    assert tokens(store) == 100
    assert usage_file(store)["agents"]["CEO"]["day"] == meter_mod.day_of(clock.w + DAY)


def test_a_start_with_the_clock_a_little_behind_the_latest_time_keeps_the_later_day(
    store, clock
):
    m = clock.make(store)
    clock.m += DAY // 2 + 300  # five minutes into the next day
    request(m, store, amount=100)
    later = Clock(clock.w + DAY // 2 - 900)  # the wall clock is 20 minutes behind
    again = later.make(store)
    assert again.usage()["CEO"]["tokens"] == 100


def test_a_start_with_the_clock_a_day_behind_keeps_the_later_day(store, clock):
    m = clock.make(store)
    request(m, store, amount=100)
    high = usage_file(store)["high"]
    again = Clock(high - DAY).make(store)
    assert again.usage()["CEO"]["tokens"] == 100


def test_a_start_with_the_clock_further_behind_is_refused_and_nothing_is_changed(
    store, clock
):
    request(clock.make(store), store, amount=100)
    before = (store / "gateway" / "usage.json").read_bytes()
    high = usage_file(store)["high"]
    with pytest.raises(MeterError) as caught:
        Clock(high - DAY - 1).make(store)
    assert caught.value.reason == "clock"
    assert (store / "gateway" / "usage.json").read_bytes() == before


def test_a_start_with_the_clock_before_the_floor_is_refused(store):
    assert (
        meter_mod.CLOCK_FLOOR == datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    )
    for wall in (0, 86400.0, meter_mod.CLOCK_FLOOR - 1):
        with pytest.raises(MeterError) as caught:
            Clock(wall).make(store)
        assert caught.value.reason == "clock"
    Clock(meter_mod.CLOCK_FLOOR).make(store)


def test_a_refused_clock_says_what_to_do(store, caplog):
    with pytest.raises(MeterError):
        Clock(0).make(store)
    assert "set the clock, then start the gateway" in caplog.text


def test_a_refused_clock_leaves_the_store_free_for_the_next_start(store, clock):
    with pytest.raises(MeterError):
        Clock(0).make(store)
    clock.make(store)


def test_a_start_on_a_later_day_begins_the_day_with_no_counts_and_drops_the_old(
    store, clock
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(tpd=100), 100)
    later = Clock(clock.w + DAY)
    again = later.make(store)
    assert again.usage() == {}
    again.reserve("CEO", "m", grant(tpd=100), 100)
    assert list(usage_file(store)["agents"]) == ["CEO"]
    assert usage_file(store)["agents"]["CEO"]["day"] == meter_mod.day_of(later.w)


def test_the_latest_time_is_kept_in_the_file(store, clock):
    m = clock.make(store)
    clock.m += 600
    m.reserve("CEO", "m", grant(), 1)
    assert usage_file(store)["high"] == clock.w + 600


# -- the file ------------------------------------------------------------------------------


def test_a_meter_on_a_store_with_no_file_starts_with_no_counts(store, clock):
    m = clock.make(store)
    assert m.usage() == {} and m.replayed is None


def test_a_restart_reads_the_counts_back(store, clock):
    request(clock.make(store), store, amount=100)
    again = clock.make(store)
    assert again.usage()["CEO"]["tokens"] == 100
    assert again.replayed is None


def test_a_file_that_is_a_link_is_refused(store, clock):
    (store / "gateway").mkdir(mode=0o700)
    (store / "elsewhere.json").write_text("{}")
    (store / "gateway" / "usage.json").symlink_to(store / "elsewhere.json")
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "store unusable"


def test_a_directory_that_is_a_link_is_refused(store, clock, tmp_path):
    (tmp_path / "real").mkdir(mode=0o700)
    (store / "gateway").symlink_to(tmp_path / "real")
    with pytest.raises(MeterError):
        clock.make(store)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_a_file_open_to_others_is_refused(store, clock, mode):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    (store / "gateway" / "usage.json").chmod(mode)
    with pytest.raises(MeterError):
        clock.make(store)


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o705])
def test_a_directory_open_to_others_is_refused(store, clock, mode):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    (store / "gateway").chmod(mode)
    with pytest.raises(MeterError):
        clock.make(store)


def test_a_file_of_another_user_is_refused(store, clock, monkeypatch):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(store).st_uid + 1)
    with pytest.raises(MeterError):
        clock.make(store)


def test_a_file_that_is_a_pipe_is_refused_and_never_waited_on(
    store, clock, never_hangs
):
    (store / "gateway").mkdir(mode=0o700)
    os.mkfifo(store / "gateway" / "usage.json", 0o600)
    with pytest.raises(MeterError):
        clock.make(store)


def test_a_file_over_the_limit_is_refused(store, clock, monkeypatch):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    monkeypatch.setattr(meter_mod, "FILE_LIMIT", 10)
    with pytest.raises(MeterError):
        clock.make(store)


def good_file() -> dict:
    return {
        "version": 1, "epoch": "a" * 16, "seq": 3, "high": 1.5, "pending": None,
        "agents": {"CEO": {"day": "2026-12-08", "tokens": 5, "requests": 1,
                           "models": {"m": {"tokens": 5, "requests": 1}}}},
    }  # fmt: skip


def broken(**changes):
    value = good_file()
    for path, new in changes.items():
        target = value
        *parents, last = path.split("/")
        for part in parents:
            target = target[part]
        target[last] = new
    return value


BAD_FILES = [
    b"",
    b"[]",
    b"not json",
    b'{"version":1,"version":1}',
    json.dumps({**good_file(), "extra": 1}).encode(),
    json.dumps(broken(version=2)).encode(),
    json.dumps(broken(version=True)).encode(),
    json.dumps(broken(epoch="xyz")).encode(),
    json.dumps(broken(epoch="1" + "a" * 15)).encode(),
    json.dumps(broken(epoch="0" * 16)).encode(),
    json.dumps(broken(pending="because")).encode(),
    json.dumps(broken(pending=3)).encode(),
    json.dumps(broken(pending=["older"])).encode(),
    json.dumps({k: v for k, v in good_file().items() if k != "pending"}).encode(),
    json.dumps(broken(epoch="A" * 16)).encode(),
    json.dumps(broken(seq=-1)).encode(),
    json.dumps(broken(seq=True)).encode(),
    json.dumps(broken(seq=1.5)).encode(),
    json.dumps(broken(high="1")).encode(),
    json.dumps(broken(high=-1)).encode(),
    json.dumps(broken(agents=[])).encode(),
    json.dumps(broken(**{"agents/CEO/day": "yesterday"})).encode(),
    json.dumps(broken(**{"agents/CEO/tokens": -1})).encode(),
    json.dumps(broken(**{"agents/CEO/tokens": True})).encode(),
    json.dumps(broken(**{"agents/CEO/tokens": 2**53})).encode(),
    json.dumps(broken(**{"agents/CEO/requests": "1"})).encode(),
    json.dumps(broken(**{"agents/CEO/models": []})).encode(),
    json.dumps(broken(**{"agents/CEO/models": {"m": {"tokens": 1}}})).encode(),
    json.dumps(
        broken(**{"agents/CEO/models": {"": {"tokens": 1, "requests": 1}}})
    ).encode(),
    json.dumps(broken(agents={"": good_file()["agents"]["CEO"]})).encode(),
    json.dumps(broken(agents={"x" * 257: good_file()["agents"]["CEO"]})).encode(),
]


@pytest.mark.parametrize("data", BAD_FILES)
def test_a_file_that_is_not_a_record_of_the_form_is_refused(store, clock, data):
    (store / "gateway").mkdir(mode=0o700)
    path = store / "gateway" / "usage.json"
    path.write_bytes(data)
    path.chmod(0o600)
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "store unusable"


def test_a_file_of_the_form_is_read(store):
    (store / "gateway").mkdir(mode=0o700)
    path = store / "gateway" / "usage.json"
    path.write_text(json.dumps(good_file()))
    path.chmod(0o600)
    assert meter_mod.read_store(store)["seq"] == 3


def test_the_models_and_agents_a_file_may_hold_are_bounded(store, monkeypatch):
    (store / "gateway").mkdir(mode=0o700)
    path = store / "gateway" / "usage.json"
    one = good_file()["agents"]["CEO"]
    path.write_text(json.dumps(broken(agents={"a": one, "b": one})))
    path.chmod(0o600)
    monkeypatch.setattr(meter_mod, "MAX_AGENTS", 1)
    with pytest.raises(MeterError):
        meter_mod.read_store(store)
    monkeypatch.setattr(meter_mod, "MAX_AGENTS", 4096)
    monkeypatch.setattr(meter_mod, "MAX_MODELS", 0)
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


def test_the_temporary_files_a_stopped_write_left_are_removed_at_the_next_start(
    store, clock
):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    left = store / "gateway" / ".usage.json.abcdef.tmp"
    left.write_text("{}")
    other = store / "gateway" / "keys.json"
    other.write_text("{}")
    clock.make(store)
    assert not left.exists() and other.exists()


def test_no_count_is_in_a_file_but_the_counts_and_names(store, clock):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    assert set(usage_file(store)) == {
        "version",
        "epoch",
        "seq",
        "high",
        "pending",
        "agents",
    }


# -- the audit log: a file that is not the log's ----------------------------------------------


def test_a_file_that_agrees_with_the_log_is_trusted(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    request(m, store, amount=50)
    again = clock.make(store)
    assert again.replayed is None
    assert again.usage()["CEO"]["tokens"] == 90


def test_a_file_ahead_of_the_log_is_trusted_and_keeps_what_it_holds(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    m.reserve("CEO", "m", grant(), 70)  # the file has it; the log does not
    again = clock.make(store)
    assert again.replayed is None
    assert again.usage()["CEO"]["tokens"] == 110


def test_a_file_kept_with_no_meter_entry_is_recorded_in_its_own_epoch(
    store, clock, caplog
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)  # the log holds nothing of it
    before = usage_file(store)
    again = clock.make(store)
    assert again.replayed == meter_mod.NOT_IN_LOG
    assert again.usage()["CEO"]["tokens"] == 70
    after = usage_file(store)
    assert after["pending"] == meter_mod.NOT_IN_LOG
    assert after["epoch"] == before["epoch"] and after["seq"] == before["seq"] + 1
    assert after["agents"] == before["agents"]
    assert "holds no meter entry" in caplog.text
    assert caplog.text.count("holds no meter entry") == 1


def test_a_file_with_higher_counts_and_no_entry_is_not_lowered(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    path = store / "gateway" / "usage.json"
    held = json.loads(path.read_text())
    held["agents"]["CEO"]["tokens"] = 5000
    held["agents"]["CEO"]["models"]["m"]["tokens"] = 5000
    path.write_text(json.dumps(held))
    again = clock.make(store)
    assert again.replayed == meter_mod.NOT_IN_LOG
    assert again.usage()["CEO"]["tokens"] == 5000


def test_only_the_counts_of_the_day_are_kept_for_a_file_with_no_entry(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    later = Clock(clock.w + 2 * DAY)
    again = later.make(store)
    assert again.replayed == meter_mod.NOT_IN_LOG
    assert again.usage() == {}


def test_a_file_that_names_an_older_start_with_no_entry_records_not_in_the_log(
    store, clock
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    path = store / "gateway" / "usage.json"
    held = json.loads(path.read_text())
    held["pending"] = meter_mod.OLDER
    path.write_text(json.dumps(held))
    assert clock.make(store).replayed == meter_mod.NOT_IN_LOG
    assert usage_file(store)["pending"] == meter_mod.NOT_IN_LOG


def test_a_file_at_the_sequence_limit_with_no_log_is_still_foreign(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    path = store / "gateway" / "usage.json"
    held = json.loads(path.read_text())
    held["seq"] = meter_mod.SEQ_LIMIT
    path.write_text(json.dumps(held))
    assert clock.make(store).replayed == meter_mod.FOREIGN


def test_a_recorded_adoption_is_not_asked_for_again_and_keeps_the_counts(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    again = clock.make(store)
    epoch, seq = usage_file(store)["epoch"], usage_file(store)["seq"]
    append_audit(
        log_path(store), "gateway_meter_rebuilt", "gateway", "gateway",
        {"reason": meter_mod.NOT_IN_LOG, "epoch": epoch, "seq": seq,
         "state": meter_mod.state_of(usage_file(store)["agents"])},
    )  # fmt: skip
    again.recorded()
    assert meter_mod.listing(store)[-1] == "the audit log agrees with the file"
    third = clock.make(store)
    assert third.replayed is None
    assert third.usage()["CEO"]["tokens"] == 70


def test_a_file_moved_aside_after_the_adoption_is_recorded_gives_zero_counts(
    store, clock
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    again = clock.make(store)
    epoch, seq = usage_file(store)["epoch"], usage_file(store)["seq"]
    append_audit(
        log_path(store), "gateway_meter_rebuilt", "gateway", "gateway",
        {"reason": meter_mod.NOT_IN_LOG, "epoch": epoch, "seq": seq,
         "state": meter_mod.state_of(usage_file(store)["agents"])},
    )  # fmt: skip
    again.recorded()
    LIVE.pop(str(store)).close()
    (store / "gateway" / "usage.json").unlink()
    gone = clock.make(store)
    assert gone.replayed == meter_mod.MISSING
    assert gone.usage() == {}


def test_an_older_copy_of_the_log_put_back_after_an_adoption_keeps_the_greater_counts(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    copy = log_path(store).read_bytes()
    request(m, store, amount=50, charged=50)
    LIVE.pop(str(store)).close()
    log_path(store).unlink()  # the log is lost
    again = clock.make(store)
    assert again.replayed == meter_mod.NOT_IN_LOG
    epoch, seq = usage_file(store)["epoch"], usage_file(store)["seq"]
    append_audit(
        log_path(store), "gateway_meter_rebuilt", "gateway", "gateway",
        {"reason": meter_mod.NOT_IN_LOG, "epoch": epoch, "seq": seq,
         "state": meter_mod.state_of(usage_file(store)["agents"])},
    )  # fmt: skip
    again.recorded()
    request(again, store, amount=10, charged=10)
    LIVE.pop(str(store)).close()
    log_path(store).write_bytes(copy)  # the copy taken before the loss
    last = clock.make(store)
    assert last.replayed in (None, meter_mod.AHEAD)
    assert last.usage()["CEO"]["tokens"] == 100


def test_a_rewrite_that_fails_at_a_start_with_no_meter_entry_is_a_store_unusable(
    store, clock, monkeypatch
):
    clock.make(store).reserve("CEO", "m", grant(), 70)
    LIVE.pop(str(store)).close()
    monkeypatch.setattr(
        meter_mod, "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(5, "io")),
    )  # fmt: skip
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "store unusable"


def test_the_listing_says_when_the_log_holds_no_meter_entry(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 70)
    assert meter_mod.listing(store)[-1] == (
        "the audit log holds no meter entry (not in the log): the gateway "
        "keeps the file's counts for the day the start is on and records them"
    )


def test_a_file_put_back_from_before_is_found_and_the_day_counted_again(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    older = (store / "gateway" / "usage.json").read_bytes()
    request(m, store, amount=200, charged=150)
    request(m, store, amount=30)
    (store / "gateway" / "usage.json").write_bytes(older)
    again = clock.make(store)
    assert again.replayed == meter_mod.OLDER
    assert again.usage()["CEO"] == {
        "day": meter_mod.day_of(clock.w), "tokens": 40 + 150 + 30, "requests": 3,
        "models": {"m": {"tokens": 220, "requests": 3}},
    }  # fmt: skip
    again.recorded()
    assert clock.make(store).replayed is None  # the file was written again


def test_a_file_from_another_store_is_found_and_the_day_counted_again(
    store, clock, tmp_path
):
    other = tmp_path / "other" / "sovereign"
    other.mkdir(parents=True, mode=0o700)
    foreign = clock.make(other)
    request(foreign, other, amount=999999)
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    (store / "gateway" / "usage.json").write_bytes(
        (other / "gateway" / "usage.json").read_bytes()
    )
    again = clock.make(store)
    assert again.replayed == meter_mod.FOREIGN
    assert again.usage()["CEO"]["tokens"] == 40


def test_a_file_with_counts_lowered_by_hand_is_found(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=60)
    path = store / "gateway" / "usage.json"
    held = json.loads(path.read_text())
    held["agents"]["CEO"]["tokens"] = 1
    path.write_text(json.dumps(held))
    again = clock.make(store)
    assert again.replayed == meter_mod.EDITED
    assert again.usage()["CEO"]["tokens"] == 60


def test_a_file_that_is_gone_is_counted_again_from_the_log(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=60)
    request(m, store, amount=25)
    (store / "gateway" / "usage.json").unlink()
    again = clock.make(store)
    assert again.replayed == meter_mod.MISSING
    assert again.usage()["CEO"]["tokens"] == 85


def test_a_rebuild_charges_a_request_with_no_call_its_whole_reservation(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=10)
    request(m, store, amount=500)  # no call: it never ended
    (store / "gateway" / "usage.json").unlink()
    assert clock.make(store).usage()["CEO"]["tokens"] == 510


def test_a_rebuild_counts_each_agent_and_model_apart(store, clock):
    m = clock.make(store)
    request(m, store, "CEO", "a", 10, 10)
    request(m, store, "CEO", "b", 20, 20)
    request(m, store, "COO", "a", 30, 30)
    (store / "gateway" / "usage.json").unlink()
    usage = clock.make(store).usage()
    assert usage["CEO"]["models"] == {
        "a": {"tokens": 10, "requests": 1},
        "b": {"tokens": 20, "requests": 1},
    }
    assert usage["COO"]["tokens"] == 30


def test_a_rebuild_counts_only_the_requests_of_the_day(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    (store / "gateway" / "usage.json").unlink()
    later = Clock(clock.w + 2 * DAY)
    assert later.make(store).usage() == {}


def test_a_rebuild_goes_on_in_the_epoch_and_the_numbers_of_the_log(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    top = usage_file(store)
    (store / "gateway" / "usage.json").unlink()
    clock.make(store)
    rebuilt = usage_file(store)
    assert rebuilt["epoch"] == top["epoch"] and rebuilt["seq"] == top["seq"] + 1


def test_a_rebuilt_file_is_the_one_the_next_entries_agree_with(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    (store / "gateway" / "usage.json").unlink()
    again = clock.make(store)
    again.recorded()
    request(again, store, amount=10, charged=10)
    third = clock.make(store)
    assert third.replayed is None and third.usage()["CEO"]["tokens"] == 50


def test_what_a_rebuild_does_not_hold_is_a_reservation_the_log_never_took(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    m.reserve("CEO", "m", grant(), 70)  # not in the log
    (store / "gateway" / "usage.json").unlink()
    assert clock.make(store).usage()["CEO"]["tokens"] == 40


def test_entries_that_are_not_the_meters_are_not_read(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    append_audit(
        log_path(store), "gateway_models_listed", "agent:CEO", "CEO",
        {"id": "x", "reserved": 5, "charged": 5, "epoch": "1" * 16, "seq": 99,
         "state": "0" * 64},
    )  # fmt: skip
    assert clock.make(store).replayed is None


def test_an_entry_with_a_count_that_is_not_one_is_not_counted(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    append_audit(
        log_path(store), "gateway_request", "agent:CEO", "CEO",
        {"id": "z1", "model": "m", "reserved": -5}
    )  # fmt: skip
    append_audit(
        log_path(store), "gateway_request", "agent:CEO", "CEO",
        {"id": "z2", "model": "m", "reserved": True}
    )  # fmt: skip
    (store / "gateway" / "usage.json").unlink()
    assert clock.make(store).usage()["CEO"]["tokens"] == 40


def test_a_log_over_the_limit_is_not_read_and_no_meter_is_built(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    monkeypatch.setattr(meter_mod, "LOG_MAX_BYTES", 10)
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "log unreadable"


def test_a_line_of_the_log_over_the_limit_is_not_read(store, clock, monkeypatch):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    monkeypatch.setattr(meter_mod, "LOG_LINE_BYTES", 10)
    with pytest.raises(MeterError):
        clock.make(store)


def test_a_log_that_is_a_pipe_is_refused_and_never_waited_on(store, clock, never_hangs):
    (store / "audit").mkdir()
    os.mkfifo(log_path(store))
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "log unreadable"


def test_the_last_epoch_of_the_log_is_the_one_a_file_must_have(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    append_audit(
        log_path(store), "gateway_call", "agent:CEO", "CEO",
        {"id": "q", "charged": 1, "epoch": "f" * 16, "seq": 1, "state": "0" * 64},
    )  # fmt: skip
    assert clock.make(store).replayed == meter_mod.FOREIGN


# -- what `gateway usage` prints ----------------------------------------------------------------


def test_the_listing_names_each_agent_and_model_and_whether_the_log_agrees(
    store, clock
):
    m = clock.make(store)
    request(m, store, "CEO", "a", 10, 10)
    request(m, store, "COO", "b", 20, 20)
    assert meter_mod.listing(store) == [
        f"usage for {meter_mod.day_of(clock.w)} (UTC)",
        "CEO: tokens 10, requests 1",
        "  a: tokens 10, requests 1",
        "COO: tokens 20, requests 1",
        "  b: tokens 20, requests 1",
        "the audit log agrees with the file",
    ]


def test_the_listing_says_when_the_log_does_not_agree(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    older = (store / "gateway" / "usage.json").read_bytes()
    request(m, store, amount=100, charged=40)
    (store / "gateway" / "usage.json").write_bytes(older)
    assert meter_mod.listing(store)[-1] == (
        "the audit log does not agree with the file (older): "
        "the gateway counts the day again from the log at its next start"
    )


def test_the_listing_of_a_store_with_no_usage_says_so(store):
    assert meter_mod.listing(store) == [
        "no usage recorded",
        "the audit log agrees with the file",
    ]


def test_the_listing_changes_nothing(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    (store / "gateway" / "usage.json").unlink()
    meter_mod.listing(store)
    assert not (store / "gateway" / "usage.json").exists()


# -- the command -------------------------------------------------------------------------------


def run_usage(store, capsys, *more) -> tuple[int, str, str]:
    from core.kernel.data_plane import gateway_cli

    code = gateway_cli.cli(
        ["--data-dir", str(store.parent), "usage", *more],
        {"NGARI_DATA_DIR": str(store.parent)},
    )
    out = capsys.readouterr()
    return code, out.out, out.err


def test_the_command_lists_the_day_and_needs_no_key_or_card(store, clock, capsys):
    m = clock.make(store)
    request(m, store, "CEO", "a", 10, 10)
    code, out, err = run_usage(store, capsys)
    assert (code, err) == (0, "")
    assert out.splitlines() == meter_mod.listing(store)
    assert "CEO: tokens 10, requests 1" in out.splitlines()


def test_the_command_writes_nothing_and_works_while_a_meter_runs(store, clock, capsys):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    before = {p: p.read_bytes() for p in store.rglob("*") if p.is_file()}
    run_usage(store, capsys)
    run_usage(store, capsys)
    after = {p: p.read_bytes() for p in store.rglob("*") if p.is_file()}
    assert before == after
    request(m, store, amount=5, charged=5)
    assert "tokens 15" in run_usage(store, capsys)[1]


def test_the_command_on_a_store_with_no_usage_says_so(store, capsys):
    code, out, _ = run_usage(store, capsys)
    assert code == 0 and out.splitlines()[0] == "no usage recorded"


def test_the_command_says_when_the_log_does_not_agree(store, clock, capsys):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    older = (store / "gateway" / "usage.json").read_bytes()
    request(m, store, amount=100, charged=40)
    (store / "gateway" / "usage.json").write_bytes(older)
    code, out, _ = run_usage(store, capsys)
    assert code == 0
    assert "does not agree with the file (older)" in out


def test_the_command_refuses_a_file_it_cannot_read_and_prints_no_count(
    store, clock, capsys
):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    (store / "gateway" / "usage.json").chmod(0o644)
    code, out, err = run_usage(store, capsys)
    assert (code, out, err) == (1, "", "usage: store unusable\n")


def test_the_command_refuses_a_log_it_cannot_read(store, clock, capsys, monkeypatch):
    import importlib

    request(clock.make(store), store, amount=1, charged=1)
    # The command imports the module under the name the kernel's own files use.
    monkeypatch.setattr(importlib.import_module("gateway.meter"), "LOG_MAX_BYTES", 10)
    code, out, err = run_usage(store, capsys)
    assert (code, out, err) == (1, "", "usage: log unreadable\n")


def test_the_command_is_one_of_the_gateway_commands():
    from core.kernel import USAGE

    assert "each agent's usage for the day" in USAGE


# -- the page says what the code does -----------------------------------------------------------


def _page() -> str:
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    return " ".join((root / "docs" / "GATEWAY.md").read_text().split())


def test_the_limits_the_page_gives_for_the_meter_are_the_ones_in_the_code():
    page = _page()
    for text in (
        "| Bytes of a prompt taken as one token, for a reservation | 1 |",
        "| Allowance for a request, and for each message | 512 and 32 tokens |",
        "| The earliest clock a start accepts | 1767225600 (2026-01-01 UTC) |",
        "| Seconds past the greatest time of the log's meter entries that a file's latest time is believed | 300 |",
        "| The least sequence number a file may not hold | 9007199254739968 |",
        "| Bytes taken as one token, for the floor of a charge | 8 |",
        "| Window of the rate | 60 seconds |",
        "| A clock behind the latest time seen that a start keeps | 86400 seconds |",
        "| The file | 4194304 bytes, 4096 agents, 256 models for each |",
        "| The audit log read at a start | 1073741824 bytes, a line of 1048576 |",
    ):
        assert text in page, text
    assert (meter_mod.BYTES_PER_TOKEN, meter_mod.FLOOR_BYTES_PER_TOKEN) == (1, 8)
    assert (meter_mod.REQUEST_ALLOWANCE, meter_mod.MESSAGE_ALLOWANCE) == (512, 32)
    assert meter_mod.CLOCK_FLOOR == 1767225600
    assert (meter_mod.HIGH_SLACK, meter_mod.SEQ_LIMIT) == (300, 2**53 - 1024)
    assert (meter_mod.RATE_WINDOW, meter_mod.MAX_BACK) == (60.0, 86400)
    assert (meter_mod.FILE_LIMIT, meter_mod.MAX_AGENTS, meter_mod.MAX_MODELS) == (
        4194304, 4096, 256,
    )  # fmt: skip
    assert (meter_mod.LOG_MAX_BYTES, meter_mod.LOG_LINE_BYTES) == (1073741824, 1048576)


def test_the_refusals_the_page_gives_are_the_ones_the_proxy_sends():
    import core.kernel.gateway.proxy as proxy_mod

    page = _page()
    for reason, retry in (("rate", "60"), ("budget", "The seconds left in the day, at least 1"),
                          ("over budget", "None"), ("name", "None"),
                          ("meter failed", "None")):  # fmt: skip
        status, words = proxy_mod.REPLIES[reason]
        assert f"| `{reason}` | {status} | `{words}` | {retry} |" in page
    assert proxy_mod.REPLIES["no place"] == (429, "too many requests")


def test_the_reasons_a_file_is_counted_again_are_the_ones_the_page_names():
    page = _page()
    for reason in meter_mod.REPLAY_REASONS:
        assert f"| `{reason}` |" in page, reason
    assert "`gateway_meter_rebuilt`" in page


def test_the_page_names_the_charge_of_each_way_a_request_ends():
    import core.kernel.gateway.proxy as proxy_mod

    page = _page()
    for outcome in (proxy_mod.ENGINE_FAILED, proxy_mod.TIMEOUT, proxy_mod.CLIENT_GONE,
                    proxy_mod.REFUSED_OUTCOME):  # fmt: skip
        assert (
            f"`{outcome}`"
            in page.split("### Reserve, then settle", 1)[1].split("### The rate", 1)[0]
        )
        assert charge_for(500, False, 1, 1, 8, 8) == 500
    assert (
        "| `ok`, and the engine reported both the prompt and the output tokens |"
        in page
    )
    assert (
        "| `ok`, and the engine reported one count or none | The whole reservation |"
        in page
    )


# -- the edges of what a file may hold ------------------------------------------------------


def _put(store, text: str) -> None:
    (store / "gateway").mkdir(mode=0o700, exist_ok=True)
    path = store / "gateway" / "usage.json"
    path.write_text(text)
    path.chmod(0o600)


def test_a_key_twice_in_the_file_is_refused(store):
    text = json.dumps(good_file()).replace('"seq": 3', '"seq": 3, "seq": 3')
    assert text.count('"seq"') == 2
    _put(store, text)
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


def test_a_name_of_the_longest_length_is_read_and_one_longer_or_empty_is_not(store):
    one = good_file()["agents"]["CEO"]
    _put(store, json.dumps(broken(agents={"x" * 64: one})))
    assert list(meter_mod.read_store(store)["agents"]) == ["x" * 64]
    for name in ("", "x" * 65):
        _put(store, json.dumps(broken(agents={name: one})))
        with pytest.raises(MeterError):
            meter_mod.read_store(store)
    models = {"m" * 128: {"tokens": 1, "requests": 1}}
    _put(store, json.dumps(broken(**{"agents/CEO/models": models})))
    assert meter_mod.read_store(store)
    models = {"m" * 129: {"tokens": 1, "requests": 1}}
    _put(store, json.dumps(broken(**{"agents/CEO/models": models})))
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


@pytest.mark.parametrize(
    "name",
    ["\x1b[2J", "a b", "a\nb", "\x1b]0;x\x07", "é", "-a", "a/b", "[phone]", "415-555-0132",
     "5555555555554444"],
)  # fmt: skip
def test_a_name_a_screen_could_take_for_a_command_or_the_log_masks_is_refused(
    store, name
):
    one = good_file()["agents"]["CEO"]
    _put(store, json.dumps(broken(agents={name: one})))
    with pytest.raises(MeterError):
        meter_mod.read_store(store)
    if name == "a/b":  # a model may be named so
        return
    models = {name: {"tokens": 1, "requests": 1}}
    _put(store, json.dumps(broken(**{"agents/CEO/models": models})))
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


def test_the_command_prints_no_name_that_is_not_a_name(store, capsys):
    one = good_file()["agents"]["CEO"]
    _put(store, json.dumps(broken(agents={"\x1b[2Jevil": one})))
    code, out, err = run_usage(store, capsys)
    assert (code, out) == (1, "")
    assert "\x1b" not in err


def test_as_many_agents_and_models_as_the_limit_allows_are_read(store, monkeypatch):
    one = good_file()["agents"]["CEO"]
    monkeypatch.setattr(meter_mod, "MAX_AGENTS", 2)
    _put(store, json.dumps(broken(agents={"a": one, "b": one})))
    assert len(meter_mod.read_store(store)["agents"]) == 2
    monkeypatch.setattr(meter_mod, "MAX_MODELS", 1)
    assert meter_mod.read_store(store)


def test_a_count_of_zero_and_of_the_largest_size_are_read_and_the_next_is_not(store):
    zero = {"tokens": 0, "requests": 0}
    _put(store, json.dumps(broken(**{"agents/CEO/models": {"m": zero},
                                      "agents/CEO/tokens": 0, "agents/CEO/requests": 0,
                                      "seq": 0})))  # fmt: skip
    assert meter_mod.read_store(store)["seq"] == 0
    top = 2**53 - 1
    _put(store, json.dumps(broken(seq=top)))
    assert meter_mod.read_store(store)["seq"] == top
    _put(store, json.dumps(broken(seq=top + 1)))
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


def test_the_latest_time_of_a_file_may_be_a_whole_number_or_a_fraction_below_the_limit(
    store,
):
    for high in (0, 0.5, 2**40 - 1):
        _put(store, json.dumps(broken(high=high)))
        assert meter_mod.read_store(store)["high"] == high
    for high in (2**40, float("inf"), float("nan"), -0.5):
        _put(store, json.dumps(broken(high=high)))
        with pytest.raises(MeterError):
            meter_mod.read_store(store)


def test_counts_do_not_pass_what_a_file_may_hold(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 2**53 - 2)
    m.reserve("CEO", "m", grant(), 100)
    assert meter_mod.read_store(store)["agents"]["CEO"]["tokens"] == 2**53 - 1


def test_a_file_of_the_limit_size_is_read_and_one_byte_more_is_not(store, monkeypatch):
    text = json.dumps(good_file())
    _put(store, text)
    monkeypatch.setattr(meter_mod, "FILE_LIMIT", len(text.encode()))
    assert meter_mod.read_store(store)
    monkeypatch.setattr(meter_mod, "FILE_LIMIT", len(text.encode()) - 1)
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


# -- each check of the file and the log on its own ---------------------------------------------


def _uid_after(calls_real: int, store):
    """A geteuid that tells the truth for `calls_real` calls and then names
    another user, so that a test can make one check fail and the others not."""
    real = os.geteuid()
    seen = []

    def fake():
        seen.append(1)
        return real if len(seen) <= calls_real else real + 1

    return fake


def test_a_directory_of_another_user_is_refused_though_the_file_is_the_users(
    store, clock, monkeypatch
):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(store).st_uid + 1)
    seen = []
    real_open = os.open

    # The file is read only if the directory was let through: say it was not.
    def watch(path, *a, **k):
        seen.append(path)
        return real_open(path, *a, **k)

    monkeypatch.setattr(os, "open", watch)
    with pytest.raises(MeterError):
        meter_mod.read_store(store)
    assert "usage.json" not in seen


def test_a_file_of_another_user_is_refused_though_the_directory_is_the_users(
    store, clock, monkeypatch
):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    monkeypatch.setattr(os, "geteuid", _uid_after(1, store))
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


def test_a_directory_open_to_others_is_refused_though_the_user_is_the_same(
    store, clock
):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    (store / "gateway").chmod(0o750)
    with pytest.raises(OSError):
        os.close(meter_mod._owned_dir(store / "gateway"))


def test_a_file_with_trailing_space_up_to_the_limit_is_read_and_over_it_is_not(
    store, monkeypatch
):
    text = json.dumps(good_file())
    _put(store, text + " " * 5)
    monkeypatch.setattr(meter_mod, "FILE_LIMIT", len(text) + 5)
    assert meter_mod.read_store(store)
    monkeypatch.setattr(meter_mod, "FILE_LIMIT", len(text))
    with pytest.raises(MeterError):
        meter_mod.read_store(store)


def test_a_count_with_a_field_more_is_refused(store):
    for path, value in (
        ("agents/CEO/models", {"m": {"tokens": 1, "requests": 1, "x": 1}}),
        ("agents/CEO", {**good_file()["agents"]["CEO"], "x": 1}),
    ):
        _put(store, json.dumps(broken(**{path: value})))
        with pytest.raises(MeterError):
            meter_mod.read_store(store)


def _log_entry(store, action, resource, details):
    append_audit(log_path(store), action, f"agent:{resource}", resource, details)


def _good(epoch="a" * 16, seq=1, state="b" * 64):
    return {"epoch": epoch, "seq": seq, "state": state}


def test_a_log_line_that_does_not_name_a_request_or_a_call_is_not_parsed(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    for n in range(5):
        _log_entry(store, "gateway_models_listed", "CEO", {"key": "k", "n": n})
    parsed = []
    real = meter_mod._parse_entry
    monkeypatch.setattr(
        meter_mod, "_parse_entry", lambda line: parsed.append(1) or real(line)
    )
    meter_mod.scan_log(store, None)
    assert len(parsed) == 2  # the request and the call, no more


def test_an_entry_of_another_action_that_holds_the_words_is_not_the_meters(store):
    _log_entry(
        store, "gateway_models_listed", "CEO",
        {"id": "gateway_call", "note": "gateway_request", **_good(), "reserved": 9},
    )  # fmt: skip
    found = meter_mod.scan_log(store, meter_mod.day_of(noon()))
    assert found.last_epoch is None and found.top == {} and found.requests == {}


@pytest.mark.parametrize(
    "bad",
    [
        {"epoch": "xyz", "seq": 1, "state": "b" * 64},
        {"epoch": "A" * 16, "seq": 1, "state": "b" * 64},
        {"epoch": "a" * 16, "seq": 1, "state": "short"},
        {"epoch": "a" * 16, "seq": 1, "state": "B" * 64},
        {"epoch": "a" * 16, "seq": -1, "state": "b" * 64},
        {"epoch": "a" * 16, "seq": "1", "state": "b" * 64},
        {"epoch": "a" * 16, "state": "b" * 64},
    ],
)
def test_an_entry_whose_epoch_number_or_state_is_not_of_the_form_names_no_epoch(
    store, bad
):
    _log_entry(store, "gateway_call", "CEO", {"id": "x", **bad})
    assert meter_mod.scan_log(store, None).last_epoch is None


def test_the_highest_number_of_an_epoch_is_kept_whatever_order_the_entries_came_in(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=10, charged=5)
    request(m, store, amount=10, charged=5)
    top = usage_file(store)["seq"]
    epoch = usage_file(store)["epoch"]
    # An entry written late, after a higher number, with an old number.
    _log_entry(store, "gateway_call", "CEO", {"id": "late", **_good(epoch, 1)})
    assert meter_mod.scan_log(store, None).top[epoch][0] == top
    older = Clock().make(store)
    assert older.replayed is None


def test_a_file_behind_the_highest_number_is_older_though_a_late_entry_has_a_low_one(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=10, charged=5)
    early = (store / "gateway" / "usage.json").read_bytes()
    request(m, store, amount=10, charged=5)
    epoch = usage_file(store)["epoch"]
    _log_entry(store, "gateway_call", "CEO", {"id": "late", **_good(epoch, 1)})
    (store / "gateway" / "usage.json").write_bytes(early)
    assert clock.make(store).replayed == meter_mod.OLDER


def test_the_requests_of_a_scan_with_no_day_are_not_kept(store, clock):
    request(clock.make(store), store, amount=10, charged=10)
    found = meter_mod.scan_log(store, None)
    assert found.requests == {} and found.charged == {}
    assert meter_mod.scan_log(store, meter_mod.day_of(clock.w)).requests


def test_a_request_with_no_agent_or_model_of_the_form_is_not_counted(store, clock):
    day = meter_mod.day_of(clock.w)
    _log_entry(
        store, "gateway_request", "x" * 300,
        {"id": "a", "model": "m", "reserved": 5, "day": day},
    )  # fmt: skip
    _log_entry(
        store,
        "gateway_request",
        "CEO",
        {"id": "b", "model": "", "reserved": 5, "day": day},
    )
    _log_entry(
        store, "gateway_request", "CEO",
        {"id": "c", "model": "m" * 300, "reserved": 5, "day": day},
    )  # fmt: skip
    _log_entry(
        store,
        "gateway_request",
        "CEO",
        {"id": "d", "model": "m", "reserved": 5, "day": day},
    )
    found = meter_mod.scan_log(store, day)
    assert list(found.requests) == ["d"]


def test_a_call_with_a_charge_that_is_not_a_count_is_not_taken(store, clock):
    day = meter_mod.day_of(clock.w)
    _log_entry(
        store,
        "gateway_request",
        "CEO",
        {"id": "a", "model": "m", "reserved": 5, "day": day},
    )
    for n, bad in enumerate((-1, True, "5", 1.5, None)):
        _log_entry(store, "gateway_call", "CEO", {"id": "a", "charged": bad})
    found = meter_mod.scan_log(store, day)
    assert found.charged == {}
    _log_entry(store, "gateway_call", "CEO", {"id": "a", "charged": 3})
    assert meter_mod.scan_log(store, day).charged == {"a": 3}


def test_the_sweep_removes_only_the_temporary_files_of_the_usage_file(store, clock):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    keep = [".keys.json.abcd.tmp", "usage.json.tmp", ".usage.json.abcd.keep"]
    for name in keep:
        (store / "gateway" / name).write_text("x")
    (store / "gateway" / ".usage.json.abcd.tmp").write_text("x")
    clock.make(store)
    assert sorted(p.name for p in (store / "gateway").glob("*")) == sorted(
        [*keep, "usage.json", "usage.lock"]
    )


def test_a_write_drops_the_counts_of_an_earlier_day_from_the_file(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 10)
    clock.m += DAY
    m.reserve("COO", "m", grant(), 20)
    assert list(usage_file(store)["agents"]) == ["COO"]


def test_a_write_checks_the_directory_is_still_private(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 10)
    (store / "gateway").chmod(0o755)
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(), 10)
    assert caught.value.reason == METER_FAILED
    assert m.usage()["CEO"]["tokens"] == 10


def test_a_count_of_requests_stops_at_the_most_a_file_may_hold():
    full = {"tokens": 0, "requests": 2**53 - 2}
    rec = {"day": "d", "tokens": 0, "requests": 2**53 - 2, "models": {"m": full}}
    Meter._add(rec, "m", 0, 100)
    assert rec["requests"] == 2**53 - 1 == rec["models"]["m"]["requests"]


def test_a_reservation_of_an_earlier_day_given_back_takes_nothing_from_the_day_that_is_on(
    store, clock
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    clock.m += DAY
    m.reserve("CEO", "m", grant(), 7)
    m.release(held)
    assert tokens(store) == 7
    assert usage_file(store)["agents"]["CEO"]["requests"] == 1


# -- the reply that asks a caller to wait --------------------------------------------------------


def test_a_reply_may_ask_the_caller_to_wait_from_one_second_to_a_day():
    from core.kernel.gateway.http import MAX_RETRY, Response, render

    assert MAX_RETRY == 86400
    for seconds in (1, 60, 86400):
        sent = render(Response(429, b"{}", retry_after=seconds))
        assert f"\r\nRetry-After: {seconds}\r\n".encode() in sent
    assert b"Retry-After" not in render(Response(429, b"{}"))
    for bad in (0, -1, 86401, True, "5", 1.5):
        with pytest.raises(ValueError):
            Response(429, b"{}", retry_after=bad)


# -- a file ahead of the log ----------------------------------------------------------------------


def _forge(store, **changes) -> None:
    path = store / "gateway" / "usage.json"
    held = json.loads(path.read_text())
    held.update(changes)
    path.write_text(json.dumps(held))


def _two_requests(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    request(m, store, amount=100, charged=60)
    return m


def test_a_file_made_to_claim_a_higher_number_with_low_counts_is_kept_at_the_logs(
    store, clock
):
    _two_requests(store, clock).close()
    top = usage_file(store)["seq"]
    low = {"CEO": {"day": meter_mod.day_of(clock.w), "tokens": 1, "requests": 1,
                   "models": {"m": {"tokens": 1, "requests": 1}}}}  # fmt: skip
    _forge(store, seq=top + 1, agents=low)
    again = clock.make(store)
    assert again.replayed == meter_mod.AHEAD
    rec = again.usage()["CEO"]
    assert (rec["tokens"], rec["requests"]) == (100, 2)
    assert rec["models"]["m"] == {"tokens": 100, "requests": 2}


def test_a_file_ahead_by_a_kill_keeps_its_own_counts_where_they_are_the_greater(
    store, clock
):
    m = _two_requests(store, clock)
    m.reserve("CEO", "m", grant(), 70)  # in the file, never in the log
    m.close()
    again = clock.make(store)
    assert again.replayed is None
    assert again.usage()["CEO"]["tokens"] == 170


def test_a_file_ahead_keeps_each_agent_and_model_at_the_greater_of_the_two(
    store, clock
):
    m = clock.make(store)
    request(m, store, "CEO", "a", 10, 10)
    request(m, store, "COO", "b", 20, 20)
    m.reserve("CEO", "a", grant(), 5)  # file only
    top = usage_file(store)["seq"]
    m.close()
    held = json.loads((store / "gateway" / "usage.json").read_text())
    held["agents"]["COO"]["tokens"] = 3  # lower than the log's 20
    held["agents"]["COO"]["models"]["b"]["tokens"] = 3
    _forge(store, agents=held["agents"], seq=top + 1)
    again = clock.make(store)
    assert again.replayed == meter_mod.AHEAD
    usage = again.usage()
    assert usage["CEO"]["tokens"] == 15 and usage["CEO"]["models"]["a"]["tokens"] == 15
    assert usage["COO"]["tokens"] == 20 and usage["COO"]["models"]["b"]["tokens"] == 20


@pytest.mark.parametrize("ahead", [1, 2, 17, 18, 500, 10**6])
def test_a_file_ahead_by_any_number_of_changes_is_kept_at_the_greater_of_the_two(
    store, clock, ahead
):
    _two_requests(store, clock).close()
    top = usage_file(store)["seq"]
    low = {"CEO": {"day": meter_mod.day_of(clock.w), "tokens": 1, "requests": 1,
                   "models": {"m": {"tokens": 1, "requests": 1}}}}  # fmt: skip
    _forge(store, seq=top + ahead, agents=low)
    again = clock.make(store)
    assert again.replayed == meter_mod.AHEAD  # and never foreign
    assert again.usage()["CEO"]["tokens"] == 100


@pytest.mark.parametrize("ahead", [1, 18, 10**6])
def test_a_file_ahead_by_any_number_of_changes_with_counts_at_the_logs_is_kept_as_it_is(
    store, clock, ahead
):
    _two_requests(store, clock).close()
    top = usage_file(store)["seq"]
    held = json.loads((store / "gateway" / "usage.json").read_text())
    held["agents"]["CEO"]["tokens"] += 70
    held["agents"]["CEO"]["models"]["m"]["tokens"] += 70
    _forge(store, seq=top + ahead, agents=held["agents"])
    again = clock.make(store)
    assert again.replayed is None
    assert again.usage()["CEO"]["tokens"] == 170


def test_the_entry_of_a_rebuild_is_one_the_log_numbers_the_file_by(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    m.close()
    (store / "gateway" / "usage.json").unlink()
    again = clock.make(store)
    fields = again.entry_fields()
    _log_entry(
        store, "gateway_meter_rebuilt", "gateway", {"reason": "file missing", **fields}
    )
    found = meter_mod.scan_log(store, meter_mod.day_of(clock.w))
    assert found.top[fields["epoch"]] == (fields["seq"], fields["state"])
    assert fields["seq"] > 2  # past the request and the call
    # It names no request and no call.
    assert len(found.requests) == 1 and len(found.charged) == 1
    again.recorded()  # one change more than the entry, which is ahead
    again.close()
    assert clock.make(store).replayed is None


def test_a_listing_does_not_call_a_file_a_few_changes_ahead_a_disagreement(
    store, clock
):
    m = _two_requests(store, clock)
    m.reserve("CEO", "m", grant(), 70)
    assert meter_mod.listing(store)[-1] == "the audit log agrees with the file"


# -- the lock of the store --------------------------------------------------------------------------


def _try_in_another_process(store) -> str:
    import subprocess
    import sys
    from pathlib import Path

    root = Path(meter_mod.__file__).resolve().parents[3]
    code = (
        "import sys\n"
        "from core.kernel.gateway.meter import Meter, MeterError\n"
        "try:\n"
        "    Meter(sys.argv[1]).close()\n"
        "except MeterError as exc:\n"
        "    print(exc.reason)\n"
        "else:\n"
        "    print('built')\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", code, str(store)],
        cwd=root, env={**os.environ, "PYTHONPATH": str(root)},
        capture_output=True, text=True, timeout=60, check=True,
    )  # fmt: skip
    return done.stdout.strip()


def test_a_second_process_cannot_count_for_a_store_while_a_meter_holds_it(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 10)
    leftover = store / "gateway" / ".usage.json.abcdef.tmp"
    leftover.write_text("x")  # the other process must not sweep it
    assert _try_in_another_process(store) == "store unusable"
    assert leftover.exists()
    assert tokens(store) == 10


def test_a_store_is_free_again_when_its_meter_lets_go(store, clock):
    m = clock.make(store)
    assert _try_in_another_process(store) == "store unusable"
    m.close()
    assert _try_in_another_process(store) == "built"
    m.close()  # twice is no harm


def test_a_meter_that_did_not_start_does_not_hold_the_store(store, clock):
    with pytest.raises(MeterError):
        Clock(0).make(store)
    assert _try_in_another_process(store) == "built"


def test_a_second_meter_of_a_store_is_refused_in_the_same_process_and_the_first_keeps_it(
    store, clock
):
    first = clock.make(store)
    first.reserve("CEO", "m", grant(), 10)
    with pytest.raises(MeterError) as caught:
        Meter(store, wall=clock.wall, mono=clock.mono)
    assert caught.value.reason == "store unusable"
    # The refused meter closed what it had; the first still holds the store.
    assert _try_in_another_process(store) == "store unusable"
    first.reserve("CEO", "m", grant(), 10)
    assert tokens(store) == 20


def test_a_second_meter_that_is_refused_for_its_clock_does_not_let_the_first_go(
    store, clock
):
    first = clock.make(store)
    assert _try_in_another_process(store) == "store unusable"
    with pytest.raises(MeterError):
        Meter(store, wall=lambda: 0.0, mono=clock.mono)
    assert _try_in_another_process(store) == "store unusable"
    first.close()
    assert _try_in_another_process(store) == "built"


def test_a_second_meter_that_is_refused_and_dropped_does_not_let_the_first_go(
    store, clock
):
    import gc

    first = clock.make(store)
    for _ in range(3):
        with pytest.raises(MeterError):
            Meter(store, wall=clock.wall, mono=clock.mono)
    gc.collect()
    assert _try_in_another_process(store) == "store unusable"
    first.close()


def test_a_meter_that_is_closed_lets_a_later_one_in_the_same_process_take_the_store(
    store, clock
):
    first = Meter(store, wall=clock.wall, mono=clock.mono)
    first.close()
    Meter(store, wall=clock.wall, mono=clock.mono).close()


def test_a_meter_that_is_dropped_lets_go_of_the_store(store, clock):
    import gc

    Meter(store, wall=clock.wall, mono=clock.mono)
    gc.collect()
    assert _try_in_another_process(store) == "built"


def test_a_system_with_no_open_file_description_locks_builds_no_meter(
    store, clock, monkeypatch
):
    monkeypatch.setattr(meter_mod, "OFD_SETLK", None)
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "store unusable"
    monkeypatch.undo()
    assert _try_in_another_process(store) == "built"


def test_the_lock_of_a_store_is_an_open_file_description_lock():
    import fcntl

    assert meter_mod.OFD_SETLK == getattr(fcntl, "F_OFD_SETLK", 37) == 37
    assert "lockf" not in Path(meter_mod.__file__).read_text()


def test_the_lock_file_is_the_users_and_private(store, clock):
    clock.make(store)
    assert (store / "gateway" / "usage.lock").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("how", ["link", "open", "pipe"])
def test_a_lock_file_that_is_a_link_open_to_others_or_a_pipe_refuses_the_start(
    store, clock, how, never_hangs
):
    (store / "gateway").mkdir(mode=0o700)
    path = store / "gateway" / "usage.lock"
    if how == "link":
        (store / "elsewhere").write_text("")
        (store / "elsewhere").chmod(0o600)
        path.symlink_to(store / "elsewhere")
    elif how == "open":
        path.write_text("")
        path.chmod(0o666)
    else:
        os.mkfifo(path, 0o600)
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "store unusable"


# -- names and identifiers the audit log cannot mask -------------------------------------------------


def test_an_identifier_and_an_epoch_always_have_a_letter_in_them():
    seen = {meter_mod.new_token() for _ in range(3000)}
    assert len(seen) == 3000
    for token in seen:
        assert re.fullmatch(r"[a-f][0-9a-f]{15}", token), token
        assert not token.isdigit()


def test_an_epoch_is_such_an_identifier(store, clock):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    assert re.fullmatch(r"[a-f][0-9a-f]{15}", usage_file(store)["epoch"])


@pytest.mark.parametrize("name", ["415-555-0132", "5555555555554444", "123-45-6789"])
def test_an_agent_the_log_would_mask_is_refused_before_anything_is_held(
    store, clock, name
):
    m = clock.make(store)
    for call in (m.check, lambda *a: m.reserve(*a)):
        with pytest.raises(Refused) as caught:
            call(name, "m", grant(), 1)
        assert caught.value.reason == meter_mod.NAME
    assert not (store / "gateway" / "usage.json").exists()


def test_a_model_the_log_would_mask_is_refused(store, clock):
    with pytest.raises(Refused) as caught:
        clock.make(store).reserve("CEO", "415-555-0132", grant(), 1)
    assert caught.value.reason == meter_mod.NAME


def test_the_name_of_an_agent_the_manifest_takes_is_one_the_log_keeps():
    from core.kernel.data_plane.agent_manifest import agent_name_problem
    from core.kernel.data_plane.redact import redact

    for name in ("CEO", "agent-7", "a.b_c", "4111", "x" * 64):
        assert agent_name_problem(name) is None and redact(name) == name
    for name in ("415-555-0132", "5555555555554444"):
        assert agent_name_problem(name) is not None


# -- a rebuild the log has not been told of ---------------------------------------------------------------


def test_a_rebuild_is_asked_for_again_until_it_has_been_recorded(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    m.close()
    (store / "gateway" / "usage.json").unlink()
    first = clock.make(store)
    assert first.replayed == meter_mod.MISSING
    assert usage_file(store)["pending"] == meter_mod.MISSING
    first.close()
    second = clock.make(store)  # the entry was never written
    assert second.replayed == meter_mod.MISSING
    second.recorded()
    assert usage_file(store)["pending"] is None
    second.close()
    assert clock.make(store).replayed is None


def test_a_rebuild_whose_record_cannot_be_cleared_is_asked_for_again(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    m.close()
    (store / "gateway" / "usage.json").unlink()
    again = clock.make(store)
    monkeypatch.setattr(
        meter_mod,
        "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )
    again.recorded()
    assert again._pending == meter_mod.MISSING
    assert usage_file(store)["pending"] == meter_mod.MISSING


def test_recorded_with_nothing_pending_writes_nothing(store, clock):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 1)
    seq = usage_file(store)["seq"]
    m.recorded()
    assert usage_file(store)["seq"] == seq


def test_a_pending_reason_is_kept_through_the_changes_that_follow(store, clock):
    m = clock.make(store)
    request(m, store, amount=100, charged=40)
    m.close()
    (store / "gateway" / "usage.json").unlink()
    again = clock.make(store)
    again.reserve("CEO", "m", grant(), 1)
    assert usage_file(store)["pending"] == meter_mod.MISSING


def test_a_meter_that_cannot_read_its_file_does_not_hold_the_store(store, clock):
    (store / "gateway").mkdir(mode=0o700)
    path = store / "gateway" / "usage.json"
    path.write_text("not json")
    path.chmod(0o600)
    with pytest.raises(MeterError):
        clock.make(store)
    path.unlink()
    assert _try_in_another_process(store) == "built"


def test_a_meter_that_is_refused_for_its_log_does_not_hold_the_store(
    store, clock, monkeypatch
):
    request(clock.make(store), store, amount=1, charged=1)
    monkeypatch.setattr(meter_mod, "LOG_MAX_BYTES", 10)
    with pytest.raises(MeterError):
        clock.make(store)
    monkeypatch.setattr(meter_mod, "LOG_MAX_BYTES", 1024**3)
    assert _try_in_another_process(store) == "built"


# -- the edges of a start --------------------------------------------------------------------------------


def test_a_start_reads_the_log_once_and_a_file_that_agrees_with_it_is_not_rebuilt(
    store, clock, monkeypatch
):
    m = _two_requests(store, clock)
    m.close()
    scans = []
    real = meter_mod.scan_log
    monkeypatch.setattr(meter_mod, "scan_log", lambda *a: scans.append(a) or real(*a))
    assert clock.make(store).replayed is None
    assert len(scans) == 1
    # A file a change ahead is counted from the log too, and still read once.
    again = clock.make(store)
    again.reserve("CEO", "m", grant(), 1)
    again.close()
    assert clock.make(store).replayed is None
    assert len(scans) == 3


def test_a_file_ahead_does_not_mix_the_counts_of_an_earlier_day_with_the_logs(
    store, clock
):
    _two_requests(store, clock).close()
    top = usage_file(store)["seq"]
    stale = {"CEO": {"day": "2020-01-01", "tokens": 5, "requests": 1,
                     "models": {"m": {"tokens": 5, "requests": 1}}}}  # fmt: skip
    _forge(store, seq=top + 1, agents=stale)
    again = clock.make(store)
    assert again.replayed == meter_mod.AHEAD
    assert again.usage()["CEO"]["tokens"] == 100
    assert usage_file(store)["agents"]["CEO"]["tokens"] == 100


def test_a_rebuild_of_a_file_ahead_goes_on_from_the_files_number(store, clock):
    _two_requests(store, clock).close()
    top = usage_file(store)["seq"]
    low = {"CEO": {"day": meter_mod.day_of(clock.w), "tokens": 1, "requests": 1,
                   "models": {"m": {"tokens": 1, "requests": 1}}}}  # fmt: skip
    _forge(store, seq=top + 5, agents=low)
    clock.make(store)
    assert usage_file(store)["seq"] == top + 6


def test_a_lock_file_of_another_user_refuses_the_start_though_the_directory_is_the_users(
    store, clock, monkeypatch
):
    (store / "gateway").mkdir(mode=0o700)
    real = os.fstat

    class Other:
        def __init__(self, held):
            self.st_mode, self.st_uid = held.st_mode, held.st_uid + 1

    def fstat(fd):
        held = real(fd)
        try:
            name = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            return held
        return Other(held) if name.endswith("usage.lock") else held

    monkeypatch.setattr(os, "fstat", fstat)
    with pytest.raises(MeterError) as caught:
        clock.make(store)
    assert caught.value.reason == "store unusable"


def test_a_start_that_fails_on_the_directory_listing_does_not_hold_the_store(
    store, clock, monkeypatch
):
    real = os.listdir

    def broken(path):
        if str(path).endswith("gateway"):
            raise OSError(5, "input/output error")
        return real(path)

    monkeypatch.setattr(os, "listdir", broken)
    with pytest.raises(MeterError):
        clock.make(store)
    monkeypatch.setattr(os, "listdir", real)
    assert _try_in_another_process(store) == "built"


# -- a meter that is closed writes nothing ------------------------------------------------------------


def test_a_closed_meter_does_not_write_over_the_file_of_the_meter_that_took_its_place(
    store, clock
):
    first = Meter(store, wall=clock.wall, mono=clock.mono)
    held, _ = first.reserve("CEO", "m", grant(), 5000)
    first.close()
    second = Meter(store, wall=clock.wall, mono=clock.mono)
    second.reserve("CEO", "m", grant(), 7000)
    before = (store / "gateway" / "usage.json").read_bytes()
    ended = first.settle(held, 100)  # a request that ended late
    assert (ended["reserved"], ended["charged"]) == (5000, 5000)
    assert (store / "gateway" / "usage.json").read_bytes() == before
    assert tokens(store) == 12000
    first.release(held)
    assert (store / "gateway" / "usage.json").read_bytes() == before
    second.close()


def test_a_closed_meter_admits_nothing_and_keeps_every_reservation_charged(
    store, clock
):
    m = Meter(store, wall=clock.wall, mono=clock.mono)
    held, _ = m.reserve("CEO", "m", grant(), 50)
    m.close()
    for call in (m.check, m.reserve):
        with pytest.raises(Refused) as caught:
            call("CEO", "m", grant(), 1)
        assert (caught.value.reason, caught.value.retry_after) == (METER_FAILED, None)
    assert m.settle(held, 10)["charged"] == 50
    m.release(held)
    assert m.usage()["CEO"]["tokens"] == 50
    assert tokens(store) == 50


def test_a_closed_meter_cannot_clear_a_rebuild_it_asked_to_have_recorded(store, clock):
    request(clock.make(store), store, amount=10, charged=10)
    (store / "gateway" / "usage.json").unlink()
    m = clock.make(store)
    m.close()
    m.recorded()
    assert usage_file(store)["pending"] == meter_mod.MISSING


def test_two_threads_that_close_a_meter_together_close_its_lock_once(
    store, clock, monkeypatch
):
    m = Meter(store, wall=clock.wall, mono=clock.mono)
    fd = m._lock_fd
    closed = []
    real = os.close
    monkeypatch.setattr(
        os, "close", lambda n: (closed.append(n) if n == fd else None, real(n))[1]
    )
    start = threading.Barrier(8)

    def one():
        start.wait()
        m.close()

    threads = [threading.Thread(target=one) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert closed == [fd]


# -- the time a file names ----------------------------------------------------------------------------


def test_a_file_edited_to_name_a_later_time_does_not_give_the_agent_a_new_day(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=900, charged=900)
    _forge(store, high=clock.w + DAY - 60)  # a minute short of the refusal's edge
    again = clock.make(store)
    assert again.replayed is None
    assert again.usage()["CEO"]["tokens"] == 900
    with pytest.raises(Refused) as caught:
        again.reserve("CEO", "m", grant(tpd=1000), 900)
    assert caught.value.reason == BUDGET


def test_a_file_edited_to_name_a_later_time_with_no_entry_in_the_log_is_not_believed(
    store, clock
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 900)  # the log holds nothing of it
    _forge(store, high=clock.w + DAY - 60)
    again = clock.make(store)
    assert again.replayed == meter_mod.NOT_IN_LOG
    assert again.usage()["CEO"]["tokens"] == 900
    assert usage_file(store)["agents"]["CEO"]["day"] == meter_mod.day_of(clock.w)


def test_a_time_up_to_the_slack_past_the_greatest_time_of_the_entries_is_believed_and_no_further(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    epoch = usage_file(store)["epoch"]
    latest = meter_mod.scan_log(store).latest[epoch]
    assert latest == pytest.approx(clock.w, abs=1)
    for high, believed in (
        (latest + meter_mod.HIGH_SLACK - 1, latest + meter_mod.HIGH_SLACK - 1),
        (latest + meter_mod.HIGH_SLACK + 3600, latest + meter_mod.HIGH_SLACK),
    ):
        _forge(store, high=high)
        later = Clock(clock.w - 1800)  # the clock is half an hour behind it
        again = later.make(store)
        assert again._base == pytest.approx(believed, abs=0.01)
        LIVE.pop(str(store)).close()
    assert meter_mod.HIGH_SLACK == 300


def test_the_greatest_time_of_the_entries_is_kept_for_each_epoch_and_only_when_it_is_a_time(
    store,
):
    for epoch, at in (
        ("a" * 16, 1000.0),
        ("a" * 16, 500),
        ("b" * 16, 7),
        ("c" * 16, 0),
    ):
        _log_entry(
            store, "gateway_call", "CEO",
            {"id": "x", "epoch": epoch, "seq": 1, "state": "c" * 64, "at": at},
        )  # fmt: skip
    for bad in (-1, 2**40, "9", True, None, float("nan")):
        _log_entry(
            store, "gateway_call", "CEO",
            {"id": "y", "epoch": "a" * 16, "seq": 2, "state": "c" * 64, "at": bad},
        )  # fmt: skip
    _log_entry(
        store, "gateway_call", "CEO",
        {"id": "z", "epoch": "a" * 16, "seq": 3, "state": "c" * 64},
    )  # fmt: skip
    assert meter_mod.scan_log(store).latest == {
        "a" * 16: 1000.0,
        "b" * 16: 7.0,
        "c" * 16: 0.0,
    }


def test_an_entry_of_the_kernel_stamped_by_a_clock_that_is_wrong_changes_no_time_of_the_meter(
    store, clock
):
    request(clock.make(store), store, amount=10, charged=10)
    epoch = usage_file(store)["epoch"]
    before = meter_mod.scan_log(store).latest[epoch]
    with stamped(clock.w - 30 * DAY):
        _log_entry(store, "gateway_models_listed", "CEO", {"key": "k"})
    assert meter_mod.scan_log(store).latest[epoch] == before


def test_the_entries_of_a_request_carry_the_time_of_the_file_and_the_day_of_the_request(
    store, clock
):
    m = clock.make(store)
    clock.m += 600
    held, fields = m.reserve("CEO", "m", grant(), 100)
    assert fields["at"] == usage_file(store)["high"] == clock.w + 600
    assert fields["day"] == held.day == meter_mod.day_of(clock.w)
    clock.m += 60
    ended = m.settle(held, 40)
    assert ended["at"] == usage_file(store)["high"] == clock.w + 660
    again = m.settle(held, 40)  # nothing changes, the time is the file's
    assert again["at"] == clock.w + 660 and again["day"] == held.day
    assert m.entry_fields()["at"] == clock.w + 660
    assert m.entry_fields()["day"] == meter_mod.day_of(clock.w)


def test_the_time_an_entry_is_written_at_is_not_the_time_the_meter_is_at(store, clock):
    """The wall clock of a set-back machine is not the meter's."""
    m = clock.make(store)
    clock.m += DAY // 2 + 300  # the meter is five minutes into the next day
    request(m, store, amount=10, charged=10)
    entries = [json.loads(line) for line in log_path(store).read_text().splitlines()]
    stamps = {e["timestamp"][:10] for e in entries}
    days = {e["details"]["day"] for e in entries}
    assert days == {meter_mod.day_of(clock.w + DAY)}
    assert meter_mod.day_of(clock.w + DAY) not in stamps  # stamped by the wall clock


# -- a clock that is set back, and the log's stamps ---------------------------------------------------


def test_a_restart_with_the_clock_still_behind_keeps_the_day_the_meter_was_on(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=100, charged=100)  # the budget of day D, at noon
    clock.m += DAY // 2 + 300  # the clock is set back, the meter is on D+1
    request(m, store, amount=100, charged=100)  # the budget of D+1
    m.close()
    again = Clock(clock.w + DAY // 2 - 900).make(
        store
    )  # the clock is 20 minutes behind
    assert again._day == meter_mod.day_of(clock.w + DAY)
    assert again.usage()["CEO"]["tokens"] == 100
    with pytest.raises(Refused) as caught:
        again.reserve("CEO", "m", grant(tpd=100), 100)
    assert caught.value.reason == BUDGET


def test_a_kernel_entry_written_by_a_clock_far_behind_does_not_end_the_refusal_of_the_clock(
    store, clock
):
    request(clock.make(store), store, amount=100, charged=100)
    with stamped(clock.w - 30 * DAY):
        _log_entry(store, "gateway_models_listed", "CEO", {"key": "k"})
    with pytest.raises(MeterError) as caught:
        Clock(clock.w - 30 * DAY).make(store)
    assert caught.value.reason == "clock"


def test_a_rebuild_on_the_meters_day_counts_the_requests_made_on_it_whatever_they_were_stamped(
    store, clock
):
    m = clock.make(store)
    clock.m += (
        DAY // 2 + 300
    )  # the meter is on D+1; the entries are stamped by the wall clock
    request(m, store, amount=100, charged=70)
    m.close()
    (store / "gateway" / "usage.json").unlink()
    again = Clock(clock.w + DAY // 2 + 600).make(store)  # a start on D+1
    assert again.replayed == meter_mod.MISSING
    assert again.usage()["CEO"]["tokens"] == 70
    assert usage_file(store)["agents"]["CEO"]["day"] == meter_mod.day_of(clock.w + DAY)


def test_a_request_that_names_no_day_is_not_counted(store, clock):
    day = meter_mod.day_of(clock.w)
    _log_entry(
        store, "gateway_request", "CEO", {"id": "a", "model": "m", "reserved": 5}
    )
    _log_entry(
        store, "gateway_request", "CEO",
        {"id": "b", "model": "m", "reserved": 5, "day": 7},
    )  # fmt: skip
    _log_entry(
        store, "gateway_request", "CEO",
        {"id": "c", "model": "m", "reserved": 5, "day": ["x"]},
    )  # fmt: skip
    assert meter_mod.scan_log(store, day).requests == {}


def test_a_log_of_days_keeps_the_requests_of_each_day_asked_for_and_counts_one(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    request(m, store, amount=20, charged=20)
    m.close()
    both = (meter_mod.day_of(clock.w), meter_mod.day_of(clock.w + DAY))
    found = meter_mod.scan_log(store, both)
    assert len(found.requests) == 2
    assert meter_mod._count_log(found, both[0])["CEO"]["tokens"] == 10
    assert meter_mod._count_log(found, both[1])["CEO"]["tokens"] == 20
    assert len(meter_mod.scan_log(store, both[1]).requests) == 1


# -- a number a file cannot honestly hold -------------------------------------------------------------


@pytest.mark.parametrize("with_log", [True, False])
def test_a_file_with_a_number_at_the_most_a_file_may_hold_is_foreign_and_is_replaced(
    store, clock, with_log
):
    m = clock.make(store)
    if with_log:
        request(m, store, amount=10, charged=10)
    else:
        m.reserve("CEO", "m", grant(), 10)
    _forge(store, seq=2**53 - 1)
    again = clock.make(store)
    assert again.replayed == meter_mod.FOREIGN
    again.reserve("CEO", "m", grant(), 1)
    assert usage_file(store)["seq"] < meter_mod.SEQ_LIMIT
    clock.make(store)  # and it starts again


def test_a_number_just_under_the_limit_is_an_honest_number(store, clock):
    request(clock.make(store), store, amount=10, charged=10)
    _forge(store, seq=meter_mod.SEQ_LIMIT - 1)
    assert clock.make(store).replayed in (None, meter_mod.AHEAD)
    _forge(store, seq=meter_mod.SEQ_LIMIT)
    assert clock.make(store).replayed == meter_mod.FOREIGN


# -- the lock call and the listing ---------------------------------------------------------------------------


def test_the_lock_is_asked_for_with_the_whole_struct_flock(store, clock, monkeypatch):
    import struct

    seen = []
    real = meter_mod.fcntl.fcntl
    monkeypatch.setattr(
        meter_mod.fcntl,
        "fcntl",
        lambda fd, cmd, arg: (seen.append(arg), real(fd, cmd, arg))[1],
    )
    clock.make(store)
    (arg,) = seen
    assert len(arg) == struct.calcsize("hhqqi4x") == 32


def test_a_listing_says_when_a_file_ahead_holds_less_than_the_log(store, clock):
    m = _two_requests(store, clock)
    m.close()
    top = usage_file(store)["seq"]
    low = {"CEO": {"day": meter_mod.day_of(clock.w), "tokens": 1, "requests": 1,
                   "models": {"m": {"tokens": 1, "requests": 1}}}}  # fmt: skip
    _forge(store, seq=top + 3, agents=low)
    assert "does not agree with the file (ahead)" in meter_mod.listing(store)[-1]
    # The next start counts it again, and the listing then agrees.
    clock.make(store)
    assert meter_mod.listing(store)[-1] == "the audit log agrees with the file"


def test_a_listing_of_a_file_ahead_with_more_than_the_log_agrees(store, clock):
    m = _two_requests(store, clock)
    m.reserve("CEO", "m", grant(), 70)  # the file only
    assert meter_mod.listing(store)[-1] == "the audit log agrees with the file"


def test_a_meter_is_not_closed_while_a_change_of_its_file_is_under_way(
    store, clock, monkeypatch
):
    import time

    m = Meter(store, wall=clock.wall, mono=clock.mono)
    held, _ = m.reserve("CEO", "m", grant(), 50)
    entered, let_go = threading.Event(), threading.Event()
    real = meter_mod._replace_file

    def slow(path, data):
        entered.set()
        let_go.wait(10)
        real(path, data)

    monkeypatch.setattr(meter_mod, "_replace_file", slow)
    settling = threading.Thread(target=m.settle, args=(held, 10))
    settling.start()
    assert entered.wait(10)
    closing = threading.Thread(target=m.close)
    closing.start()
    time.sleep(0.3)
    assert closing.is_alive()  # it waits for the change to end
    let_go.set()
    settling.join(10)
    closing.join(10)
    assert not closing.is_alive() and not settling.is_alive()
    assert tokens(store) == 10  # the change that was under way is whole


def test_a_rebuild_on_a_day_after_the_clock_counts_the_requests_of_that_day(
    store, clock
):
    m = clock.make(store)
    clock.m += DAY // 2 + 300  # five minutes into the next day
    request(m, store, amount=100, charged=100)
    m.close()
    next_day = meter_mod.day_of(clock.w + DAY)
    held = json.loads((store / "gateway" / "usage.json").read_text())
    assert held["agents"]["CEO"]["day"] == next_day
    held["agents"]["CEO"]["tokens"] = 1  # edited, the number and epoch as they were
    held["agents"]["CEO"]["models"]["m"]["tokens"] = 1
    _forge(store, agents=held["agents"])
    again = Clock(clock.w + DAY // 2 - 900).make(store)  # twenty minutes behind it
    assert again.replayed == meter_mod.EDITED
    assert again.usage()["CEO"]["tokens"] == 100
    assert usage_file(store)["agents"]["CEO"]["day"] == next_day


def test_a_request_settled_after_its_day_ended_names_the_day_it_was_made_on(
    store, clock
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    clock.m += DAY
    m.reserve("CEO", "m", grant(), 7)
    ended = m.settle(held, 3)
    assert ended["day"] == held.day == meter_mod.day_of(clock.w)
    assert m.entry_fields()["day"] == meter_mod.day_of(clock.w + DAY)


# -- a start with no file, with the clock still wrong ----------------------------------------------------


def test_a_start_with_the_file_moved_aside_and_the_clock_still_behind_counts_the_day_it_rolls_into(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=100, charged=100)  # the budget of day D
    clock.m += DAY // 2 + 300  # the clock is set back, the meter is on D+1
    request(m, store, amount=100, charged=100)  # the budget of D+1
    m.close()
    (store / "gateway" / "usage.json").rename(store / "usage.json.aside")
    behind = Clock(clock.w + DAY // 2 - 900)  # still 20 minutes behind
    again = behind.make(store)
    assert again.replayed == meter_mod.MISSING
    assert again._day == meter_mod.day_of(clock.w)  # the start follows the clock
    behind.m += 1200  # twenty minutes on: the meter is in D+1
    with pytest.raises(Refused) as caught:
        again.reserve("CEO", "m", grant(tpd=100), 100)
    assert caught.value.reason == BUDGET
    assert again.usage()["CEO"]["tokens"] == 100


def test_a_start_with_the_file_moved_aside_clears_a_clock_that_was_a_year_ahead(
    store, clock
):
    ahead = Clock(clock.w + 365 * DAY)
    request(ahead.make(store), store, amount=100, charged=100)
    with pytest.raises(MeterError) as caught:  # the file names a time a year ahead
        clock.make(store)
    assert caught.value.reason == "clock"
    LIVE.clear()
    (store / "gateway" / "usage.json").rename(store / "usage.json.aside")
    again = clock.make(store)
    assert again.replayed == meter_mod.MISSING
    assert again._base == pytest.approx(clock.w, abs=0.01)
    assert again.usage() == {}  # those requests carry a day a year ahead
    again.reserve("CEO", "m", grant(tpd=100), 100)  # and are not counted today


def test_a_clock_more_than_a_day_behind_with_the_file_moved_aside_counts_the_day_it_rolls_into(
    store, clock
):
    request(clock.make(store), store, amount=100, charged=100)  # the budget of day D
    LIVE.pop(str(store)).close()
    late = Clock(clock.w - 25 * 3600)
    with pytest.raises(MeterError) as caught:  # with the file, the clock is refused
        late.make(store)
    assert caught.value.reason == "clock"
    (store / "gateway" / "usage.json").rename(store / "usage.json.aside")
    again = late.make(store)  # moved aside, it starts, on the day the clock says
    assert again._day == meter_mod.day_of(clock.w - 25 * 3600)
    late.m += 25 * 3600  # the meter is on day D again
    with pytest.raises(Refused) as caught:
        again.reserve("CEO", "m", grant(tpd=100), 100)
    assert caught.value.reason == BUDGET


def test_an_older_file_of_the_same_epoch_with_the_clock_behind_counts_the_day_it_rolls_into(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=100, charged=100)  # the budget of day D
    backup = (store / "gateway" / "usage.json").read_bytes()
    clock.m += DAY // 2 + 300
    request(m, store, amount=100, charged=100)  # the budget of D+1
    m.close()
    (store / "gateway" / "usage.json").write_bytes(backup)
    behind = Clock(clock.w + DAY // 2 - 900)  # 20 minutes behind midnight
    again = behind.make(store)
    assert again.replayed == meter_mod.OLDER
    assert again._day == meter_mod.day_of(clock.w)
    behind.m += 1200
    with pytest.raises(Refused) as caught:
        again.reserve("CEO", "m", grant(tpd=100), 100)
    assert caught.value.reason == BUDGET


def test_a_file_of_another_epoch_has_its_own_time_ignored_and_the_logs_used(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    m.close()
    _forge(store, epoch="b" * 16, high=clock.w + DAY - 60)
    again = clock.make(store)
    assert again.replayed == meter_mod.FOREIGN
    # The time the log shows, not the file's, and not that plus the slack.
    assert again._base == pytest.approx(clock.w, abs=0.01)


# -- an interrupt in the middle of a change of the file ---------------------------------------------------


def _interrupted(monkeypatch):
    def write(path, data):
        raise KeyboardInterrupt

    monkeypatch.setattr(meter_mod, "_replace_file", write)


def test_an_interrupt_in_the_write_of_a_reservation_restores_the_counts_and_is_raised(
    store, clock, monkeypatch
):
    m = clock.make(store)
    m.reserve("CEO", "m", grant(), 10)
    _interrupted(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        m.reserve("CEO", "m", grant(), 5)
    assert m.usage()["CEO"]["tokens"] == 10


def test_an_interrupt_in_the_write_of_a_settling_keeps_the_whole_reservation_and_is_raised(
    store, clock, monkeypatch
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    _interrupted(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        m.settle(held, 10)
    assert m.usage()["CEO"]["tokens"] == 100
    assert tokens(store) == 100


def test_an_interrupt_in_the_write_of_a_release_keeps_the_reservation_and_is_raised(
    store, clock, monkeypatch
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    _interrupted(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        m.release(held)
    assert m.usage()["CEO"]["tokens"] == 100


# -- a day the meter enters later is counted from the log --------------------------------------------------


def _counting(monkeypatch):
    scans = []
    real = meter_mod.scan_log
    monkeypatch.setattr(meter_mod, "scan_log", lambda *a: scans.append(a) or real(*a))
    return scans


def test_a_day_the_meter_rolls_into_starts_from_what_the_log_holds_and_is_read_once(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=100, charged=100)  # the budget of D
    scans = _counting(monkeypatch)
    m.reserve("CEO", "m", grant(), 1)
    m.check("CEO", "m", grant(), 1)
    assert scans == []  # the day of the start was counted at the start
    clock.m += DAY  # the next day on a healthy clock; the log holds nothing for it
    for _ in range(10):
        m.reserve("CEO", "m", grant(tpd=100), 10)
    assert len(scans) == 1  # once for the day, not for each request
    assert scans[0][1] == (meter_mod.day_of(clock.w + DAY),)
    assert m.usage()["CEO"]["tokens"] == 100
    with pytest.raises(Refused):
        m.reserve("CEO", "m", grant(tpd=100), 1)
    clock.m += DAY
    m.check("CEO", "m", grant(), 1)
    m.check("CEO", "m", grant(), 1)
    assert len(scans) == 2  # one more for the day after


def test_the_requests_a_day_holds_in_the_log_are_not_granted_again_by_a_rollover(
    store, clock
):
    first = clock.make(store)
    clock.m += DAY // 2 + 300
    request(first, store, amount=100, charged=100)  # D+1 spent, meter day D+1
    first.close()
    (store / "gateway" / "usage.json").rename(store / "usage.json.aside")
    behind = Clock(clock.w + DAY // 2 - 900)
    again = behind.make(store)
    behind.m += 1200
    with pytest.raises(Refused):
        again.check("CEO", "m", grant(tpd=100), 100)


def test_a_rollover_keeps_the_greater_of_the_counts_in_memory_and_in_the_log(
    store, clock
):
    m = clock.make(store)
    clock.m += DAY // 2 + 300
    request(m, store, amount=60, charged=60)  # on D+1, in the log
    m.close()
    (store / "gateway" / "usage.json").rename(store / "usage.json.aside")
    behind = Clock(clock.w + DAY // 2 - 900)
    again = behind.make(store)
    again.reserve("CEO", "m", grant(), 80)  # on D, in memory and the file
    behind.m += 1200  # on D+1: the log's 60 are begun from
    again.reserve("CEO", "m", grant(), 10)
    assert again.usage()["CEO"]["tokens"] == 70
    assert again.usage()["CEO"]["requests"] == 2


def test_a_log_that_cannot_be_read_at_a_rollover_refuses_until_it_can_be(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    monkeypatch.setattr(meter_mod, "LOG_MAX_BYTES", 10)
    for call in (m.reserve, m.check):
        with pytest.raises(Refused) as caught:
            call("CEO", "m", grant(), 1)
        assert (caught.value.reason, caught.value.retry_after) == (METER_FAILED, None)
    assert m.usage() == {}
    assert not any(
        r["day"] == meter_mod.day_of(clock.w + DAY) for r in m._agents.values()
    )
    monkeypatch.setattr(meter_mod, "LOG_MAX_BYTES", 1024**3)
    with pytest.raises(Refused):  # the failure is held against what follows it
        m.reserve("CEO", "m", grant(), 1)
    clock.m += meter_mod.FAILURE_MEMORY + 1
    m.reserve("CEO", "m", grant(), 1)  # the day is counted now
    assert m.usage()["CEO"]["tokens"] == 1


def test_a_closed_meter_counts_no_day_and_admits_nothing_at_a_rollover(store, clock):
    m = clock.make(store)
    clock.m += DAY
    m.close()
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(), 1)
    assert caught.value.reason == METER_FAILED


def test_requests_that_come_with_a_rollover_wait_for_the_day_and_it_is_read_once(
    store, clock, monkeypatch
):
    import time

    first = clock.make(store)
    clock.m += DAY // 2 + 300
    request(first, store, amount=50, charged=50)  # D+1 holds 50 in the log
    first.close()
    (store / "gateway" / "usage.json").rename(store / "usage.json.aside")
    behind = Clock(clock.w + DAY // 2 - 900)
    again = behind.make(store)
    scans = []
    real = meter_mod.scan_log

    def slow(*a):
        scans.append(a)
        time.sleep(0.3)
        return real(*a)

    monkeypatch.setattr(meter_mod, "scan_log", slow)
    behind.m += 1200  # the meter is on D+1 and none of it has been counted yet
    results = []
    start = threading.Barrier(8)

    def one():
        start.wait()
        try:
            again.reserve("CEO", "m", grant(tpd=100), 10)
            results.append("held")
        except Refused as exc:
            results.append(exc.reason)

    threads = [threading.Thread(target=one) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(scans) == 1
    assert results.count("held") == 5 and results.count(BUDGET) == 3  # 50 + 5 * 10


def test_a_request_that_finds_the_day_changed_again_looks_again_and_then_gives_up(
    store, clock, monkeypatch
):
    m = clock.make(store)
    clock.m += DAY
    monkeypatch.setattr(m, "_enter", lambda: None)  # never counts the day
    for call in (m.reserve, m.check):
        with pytest.raises(Refused) as caught:
            call("CEO", "m", grant(), 1)
        assert caught.value.reason == METER_FAILED
    monkeypatch.undo()
    m.reserve("CEO", "m", grant(), 1)


def test_a_failed_write_is_logged_after_the_counts_are_back_as_they_were(
    store, clock, monkeypatch
):
    m = clock.make(store)
    held, _ = m.reserve("CEO", "m", grant(), 100)
    seen = []
    monkeypatch.setattr(
        meter_mod.logger,
        "error",
        lambda *a, **k: seen.append(m._agents["CEO"]["tokens"]),
    )
    monkeypatch.setattr(
        meter_mod,
        "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )
    with pytest.raises(Refused):
        m.reserve("CEO", "m", grant(), 50)
    m.settle(held, 10)
    m.release(held)
    assert seen == [100, 100, 100]


def test_a_file_that_is_trusted_has_the_log_s_counts_for_the_day_of_the_start_added(
    store, clock
):
    import json

    m = clock.make(store)
    request(m, store, amount=100, charged=100)  # day D, in the log
    clock.m += DAY // 2 + 300
    request(m, store, amount=100, charged=100)  # D+1: the file keeps no day D
    m.close()
    lines, prev = [], None
    for line in log_path(store).read_text().splitlines():  # no time to believe
        entry = json.loads(line)
        entry.get("details", {}).pop("at", None)
        if prev is not None:
            entry["prev_hash"] = prev
        entry["hash"] = prev = meter_mod.SovereignDataPlane._entry_hash(entry)
        lines.append(json.dumps(entry))
    log_path(store).write_text("\n".join(lines) + "\n")
    behind = Clock(clock.w + DAY // 2 - 900)  # the start is on D
    again = behind.make(store)
    assert again.replayed is None  # the file agrees with the log
    assert again._day == meter_mod.day_of(clock.w)
    assert again.usage()["CEO"]["tokens"] == 100  # day D's, from the log


def test_a_request_on_a_counted_day_does_not_wait_for_the_reading_of_the_log(
    store, clock
):
    import time

    m = clock.make(store)
    m._scan_lock.acquire()  # a day is being read
    done = []

    def one():
        m.reserve("CEO", "m", grant(), 1)
        done.append(1)

    worker = threading.Thread(target=one)
    worker.start()
    worker.join(5)
    m._scan_lock.release()
    assert done == [1] and not worker.is_alive()
    time.sleep(0)


def test_a_closed_meter_does_not_read_the_log_for_a_day(store, clock, monkeypatch):
    m = clock.make(store)
    clock.m += DAY
    m.close()
    scans = _counting(monkeypatch)
    with pytest.raises(Refused):
        m.reserve("CEO", "m", grant(), 1)
    assert scans == []


def test_a_log_that_cannot_be_read_is_tried_once_for_a_request_and_not_three_times(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    monkeypatch.setattr(meter_mod, "LOG_MAX_BYTES", 10)
    scans = _counting(monkeypatch)
    with pytest.raises(Refused):
        m.reserve("CEO", "m", grant(), 1)
    assert len(scans) == 1
    with pytest.raises(Refused):
        m.check("CEO", "m", grant(), 1)
    assert len(scans) == 1  # the failure of the reading is held against it
    clock.m += meter_mod.FAILURE_MEMORY + 1
    with pytest.raises(Refused):
        m.check("CEO", "m", grant(), 1)
    assert len(scans) == 2


@pytest.mark.parametrize("call", ["reserve", "check"])
def test_a_request_to_which_a_midnight_comes_between_the_counting_and_the_lock_counts_again(
    store, clock, monkeypatch, call
):
    m = clock.make(store)
    real = m._enter
    passed = []

    def enter():
        entered = real()
        if not passed:
            passed.append(1)
            clock.m += DAY  # midnight, after the day was counted
        return entered

    monkeypatch.setattr(m, "_enter", enter)
    getattr(m, call)("CEO", "m", grant(tpd=100), 10)
    assert len(passed) == 1
    if call == "reserve":
        assert m.usage()["CEO"]["tokens"] == 10
        assert m._counted == meter_mod.day_of(clock.w + DAY)


# -- one midnight, one day, for a whole decision --------------------------------------------------------------


def test_a_midnight_between_the_reads_of_the_day_does_not_put_a_request_on_a_day_not_counted(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=90, charged=90)  # the log and memory hold 90 for D
    real = m._enter
    reads = []

    def enter():
        entered = real()
        base = m._now
        # After the day is counted, every read of the time is past midnight.
        monkeypatch.setattr(
            m,
            "_now",
            lambda: base() + DAY + 3600 if reads else (reads.append(1) or base()),
        )
        return entered

    monkeypatch.setattr(m, "_enter", enter)
    for call in (m.reserve, m.check):
        reads.clear()
        with pytest.raises(Refused) as caught:
            call("CEO", "m", grant(tpd=100), 50)
        assert caught.value.reason == BUDGET
        assert caught.value.retry_after == DAY // 2  # from noon of D, as read once
        monkeypatch.undo()
        monkeypatch.setattr(m, "_enter", enter)
    assert m.usage()["CEO"]["tokens"] == 90


def test_a_midnight_between_the_reads_gives_a_reservation_the_day_that_was_counted(
    store, clock, monkeypatch
):
    m = clock.make(store)
    reads = []
    real = m._enter

    def enter():
        entered = real()
        base = m._now
        monkeypatch.setattr(
            m, "_now", lambda: base() + DAY if reads else (reads.append(1) or base())
        )
        return entered

    monkeypatch.setattr(m, "_enter", enter)
    held, fields = m.reserve("CEO", "m", grant(), 10)
    assert held.day == fields["day"] == meter_mod.day_of(clock.w)


# -- a day read long ago ----------------------------------------------------------------------------------------


def test_a_request_that_waited_past_another_midnight_does_not_take_the_counted_day_back(
    store, clock, monkeypatch
):
    m = clock.make(store)
    clock.m += DAY
    m.reserve("CEO", "m", grant(), 40)  # on D+1, not in the log, counted
    counted = m._counted
    days = iter([meter_mod.day_of(clock.w)])  # the stale read is of D
    real = m._today
    monkeypatch.setattr(m, "_today", lambda: next(days, None) or real())
    # An earlier day than the counted one is no day to wait for a reading of.
    monkeypatch.setattr(meter_mod, "SCAN_WAIT", 0.2)
    m._scan_lock.acquire()
    try:
        assert m._enter() is None
    finally:
        m._scan_lock.release()
    monkeypatch.undo()
    assert m._counted == counted == meter_mod.day_of(clock.w + DAY)
    assert m.usage()["CEO"]["tokens"] == 40


def test_the_counts_of_a_later_day_are_not_replaced_by_those_of_an_earlier_one(
    store, clock
):
    m = clock.make(store)
    clock.m += DAY
    m.reserve("CEO", "m", grant(), 40)
    earlier = {"CEO": {"day": meter_mod.day_of(clock.w), "tokens": 9, "requests": 9,
                       "models": {"m": {"tokens": 9, "requests": 9}}}}  # fmt: skip
    m._merge_day(meter_mod.day_of(clock.w), earlier)
    assert m.usage()["CEO"]["tokens"] == 40


def test_the_counts_of_the_same_day_are_taken_at_the_greater_of_memory_and_the_log_per_key(
    store, clock
):
    m = clock.make(store)
    day = meter_mod.day_of(clock.w)
    m._agents["CEO"] = {"day": day, "tokens": 100, "requests": 1,
                        "models": {"a": {"tokens": 100, "requests": 1},
                                   "b": {"tokens": 5, "requests": 5}}}  # fmt: skip
    log = {"CEO": {"day": day, "tokens": 50, "requests": 3,
                   "models": {"a": {"tokens": 50, "requests": 3},
                              "b": {"tokens": 9, "requests": 1},
                              "c": {"tokens": 2, "requests": 2}}}}  # fmt: skip
    m._merge_day(day, log)
    got = m._agents["CEO"]
    assert (got["tokens"], got["requests"]) == (100, 3)
    assert got["models"] == {
        "a": {"tokens": 100, "requests": 3},
        "b": {"tokens": 9, "requests": 5},
        "c": {"tokens": 2, "requests": 2},
    }


# -- the wait for a day to be read -----------------------------------------------------------------------------------


def test_requests_that_wait_for_a_reading_that_fails_inherit_its_failure_and_read_nothing(
    store, clock, monkeypatch
):
    import time

    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    scans = []

    def failing(*a):
        scans.append(1)
        time.sleep(0.3)
        raise MeterError("log unreadable")

    monkeypatch.setattr(meter_mod, "scan_log", failing)
    results = []
    start = threading.Barrier(8)

    def one():
        start.wait()
        try:
            m.reserve("CEO", "m", grant(), 1)
            results.append("held")
        except Refused as exc:
            results.append(exc.reason)

    threads = [threading.Thread(target=one) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(scans) == 1
    assert results == [METER_FAILED] * 8


def test_a_request_that_waits_longer_than_the_deadline_for_a_reading_is_refused(
    store, clock, monkeypatch
):
    import time

    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    let_go, inside = threading.Event(), threading.Event()
    real = meter_mod.scan_log

    def slow(*a):
        inside.set()
        let_go.wait(10)
        return real(*a)

    monkeypatch.setattr(meter_mod, "scan_log", slow)
    monkeypatch.setattr(meter_mod, "SCAN_WAIT", 0.3)
    reader = threading.Thread(target=lambda: m.check("CEO", "m", grant(), 1))
    reader.start()
    assert inside.wait(10)
    started = time.monotonic()
    with pytest.raises(Refused) as caught:
        m.reserve("CEO", "m", grant(), 1)
    assert caught.value.reason == METER_FAILED
    assert 0.25 < time.monotonic() - started < 5
    let_go.set()
    reader.join(10)
    assert meter_mod.SCAN_WAIT == 0.3 and meter_mod.FAILURE_MEMORY == 5.0
    monkeypatch.undo()
    m.reserve("CEO", "m", grant(), 1)  # the day is counted by the reader


def test_a_scan_collects_the_charges_of_the_requests_of_the_days_asked_for_only(
    store, clock
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    request(m, store, amount=20, charged=20)
    m.close()
    both = meter_mod.scan_log(
        store, (meter_mod.day_of(clock.w), meter_mod.day_of(clock.w + DAY))
    )
    assert len(both.charged) == 2
    one = meter_mod.scan_log(store, meter_mod.day_of(clock.w + DAY))
    assert len(one.requests) == 1 and len(one.charged) == 1
    assert meter_mod.scan_log(store, "2020-01-01").charged == {}


def _days_read(m, monkeypatch, *days):
    """The meter reads these days one after another and then the real one."""
    queue = iter(days)
    real = m._today
    monkeypatch.setattr(m, "_today", lambda: next(queue, None) or real())


def test_a_day_read_again_after_the_wait_that_is_not_after_the_counted_day_counts_nothing(
    store, clock, monkeypatch
):
    m = clock.make(store)
    clock.m += DAY
    m.reserve("CEO", "m", grant(), 40)  # counted on D+1
    counted = m._counted
    scans = _counting(monkeypatch)
    # The first read is of a day after the counted one, the read made once the
    # scan lock is held is of an earlier day.
    _days_read(
        m, monkeypatch, meter_mod.day_of(clock.w + 2 * DAY), meter_mod.day_of(clock.w)
    )
    assert m._enter() is None
    assert scans == []
    assert m._counted == counted
    assert m.usage()["CEO"]["tokens"] == 40


def test_a_day_read_again_after_the_wait_is_the_day_that_is_counted(
    store, clock, monkeypatch
):
    m = clock.make(store)
    scans = _counting(monkeypatch)
    later = meter_mod.day_of(clock.w + 2 * DAY)
    _days_read(m, monkeypatch, meter_mod.day_of(clock.w + DAY), later)
    assert m._enter() is None
    assert m._counted == later
    assert len(scans) == 1


def test_a_read_of_the_log_that_fails_in_an_unexpected_way_is_held_against_the_requests_after_it(
    store, clock, monkeypatch
):
    m = clock.make(store)
    request(m, store, amount=10, charged=10)
    clock.m += DAY
    scans = []

    def failing(*a):
        scans.append(1)
        raise MemoryError

    monkeypatch.setattr(meter_mod, "scan_log", failing)
    for _ in range(3):
        with pytest.raises(Refused) as caught:
            m.reserve("CEO", "m", grant(), 1)
        assert caught.value.reason == METER_FAILED
    assert len(scans) == 1


ROOT = Path(__file__).resolve().parent.parent


def test_the_meter_constructor_is_restored_after_every_test(tmp_path):
    """Nothing of the recording wrapper outlives a test: the constructor is
    the original between tests, for both names the class is loaded under."""
    (tmp_path / "probe.py").write_text(
        "import sys\n"
        "def pytest_runtest_logstart(nodeid, location):\n"
        "    for name in ('gateway.meter', 'core.kernel.gateway.meter'):\n"
        "        cls = getattr(sys.modules.get(name), 'Meter', None)\n"
        "        if cls is not None:\n"
        "            print('PROBE', nodeid, name,\n"
        "                  getattr(cls.__init__, 'records_meters', False))\n"
    )
    (tmp_path / "test_two.py").write_text(
        "from core.kernel.gateway.meter import Meter\n"
        "def test_a(tmp_path):\n"
        "    assert Meter.__init__.records_meters\n"
        "    Meter(tmp_path).close()\n"
        "def test_b(tmp_path):\n"
        "    assert Meter.__init__.records_meters\n"
        "    Meter(tmp_path).close()\n"
    )
    run, lines = _suite(tmp_path, "test_two.py", "-p", "probe")
    assert run.returncode == 0, run.stdout + run.stderr
    probes = [ln.split() for ln in lines]
    assert len(probes) >= 2 and {p[-1] for p in probes} == {"False"}


def _suite(directory, name, *plugins):
    """Run the tests in directory/name under the shared conftest in a fresh
    pytest; returns the process and its PROBE lines."""
    shutil.copy(Path(__file__).with_name("conftest.py"), directory / "conftest.py")
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-s", "-p", "no:cacheprovider", *plugins,
         "-c", os.devnull, "--rootdir", str(directory),
         "--basetemp", str(directory / "bt"), str(directory / name)],
        cwd=directory,
        env={
            **{k: v for k, v in os.environ.items()
               if k not in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS")},
            "PYTHONPATH": f"{directory}:{ROOT}",
        },
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )  # fmt: skip
    return run, [ln for ln in run.stdout.splitlines() if "PROBE" in ln]


def test_a_meter_left_open_fails_a_test_outside_the_gateway_modules(tmp_path):
    (tmp_path / "test_other.py").write_text(
        "from core.kernel.gateway.meter import Meter\n"
        "KEPT = []\n"
        "def test_leak(tmp_path):\n"
        "    KEPT.append(Meter(tmp_path))\n"
    )
    run, _ = _suite(tmp_path, "test_other.py")
    assert run.returncode != 0 and "left open by this test" in run.stdout


def test_a_skipped_test_leaves_a_meter_of_a_wider_fixture_open(tmp_path):
    """A test whose setup never reached the fixture closes and checks
    nothing: the meter a module-scoped fixture holds stays usable by the
    tests after it."""
    (tmp_path / "test_wide.py").write_text(
        "import pytest\n"
        "from core.kernel.gateway.meter import Meter\n"
        "@pytest.fixture(scope='module')\n"
        "def wide(tmp_path_factory):\n"
        "    meter = Meter(tmp_path_factory.mktemp('w'))\n"
        "    yield meter\n"
        "    meter.close()\n"
        "def test_a(wide):\n"
        "    assert wide._lock_fd >= 0\n"
        "@pytest.mark.skip\n"
        "def test_b(wide):\n"
        "    pass\n"
        "def test_c(wide):\n"
        "    assert wide._lock_fd >= 0\n"
    )
    run, _ = _suite(tmp_path, "test_wide.py")
    assert run.returncode == 0, run.stdout + run.stderr
    assert "2 passed, 1 skipped" in run.stdout


def test_a_fixture_that_fails_in_teardown_leaves_no_wrapper_behind(tmp_path):
    (tmp_path / "probe.py").write_text(
        "import sys\n"
        "def pytest_runtest_logstart(nodeid, location):\n"
        "    cls = getattr(sys.modules.get('core.kernel.gateway.meter'), 'Meter', None)\n"
        "    if cls is not None:\n"
        "        print('PROBE', nodeid, getattr(cls.__init__, 'records_meters', False))\n"
    )
    (tmp_path / "test_boom.py").write_text(
        "import pytest\n"
        "from core.kernel.gateway.meter import Meter\n"
        "@pytest.fixture\n"
        "def boom():\n"
        "    yield\n"
        "    raise RuntimeError('teardown')\n"
        "def test_a(boom, tmp_path):\n"
        "    Meter(tmp_path).close()\n"
        "def test_b(tmp_path):\n"
        "    Meter(tmp_path).close()\n"
    )
    run, lines = _suite(tmp_path, "test_boom.py", "-p", "probe")
    assert "1 error" in run.stdout, run.stdout + run.stderr
    probes = [ln.split() for ln in lines]
    assert len(probes) == 2 and {p[-1] for p in probes} == {"False"}


def test_the_command_refuses_when_fips_is_required_and_the_libraries_are_not_fips_only(
    store, clock, capsys, monkeypatch
):
    from core.kernel.data_plane import fips, gateway_cli

    clock.make(store).reserve("CEO", "m", grant(), 1)
    before = (store / "gateway" / "usage.json").read_bytes()
    monkeypatch.setattr(
        fips,
        "_hashlib_state",
        lambda: {"openssl": "test", "fips_property": False,
                 "approved_works": True, "unapproved_refused": False},
    )  # fmt: skip
    code = gateway_cli.cli(
        ["--data-dir", str(store.parent), "usage"],
        {"NGARI_DATA_DIR": str(store.parent), fips.FIPS_ENV: "1"},
    )
    out = capsys.readouterr()
    assert (code, out.out) == (1, "")
    assert out.err.startswith(
        f"usage: {fips.FIPS_ENV} is set and the cryptographic libraries are not "
        "FIPS-only: "
    )
    assert (store / "gateway" / "usage.json").read_bytes() == before


# -- a store or a log the system will not read --------------------------------------------


def test_a_store_that_fails_while_it_is_read_is_unusable_and_is_not_changed(
    store, clock, monkeypatch
):
    clock.make(store).reserve("CEO", "m", grant(), 1)
    path = store / "gateway" / "usage.json"
    before = path.read_bytes()

    def failing(fd, size):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(meter_mod.os, "read", failing)
    with pytest.raises(MeterError) as caught:
        meter_mod.read_store(store)
    assert (str(caught.value), caught.value.reason) == (
        "store unusable",
        "store unusable",
    )
    monkeypatch.undo()
    assert path.read_bytes() == before


def test_a_log_that_fails_while_it_is_read_is_unreadable_and_is_not_changed(
    store, clock, monkeypatch
):
    request(clock.make(store), store, amount=1, charged=1)
    before = log_path(store).read_bytes()

    def failing(path):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(meter_mod, "_reading", failing)
    with pytest.raises(MeterError) as caught:
        meter_mod.scan_log(store, None)
    assert caught.value.reason == "log unreadable"
    monkeypatch.undo()
    assert log_path(store).read_bytes() == before


def test_a_line_that_names_a_request_and_is_not_an_entry_before_a_later_entry_is_refused(
    store, clock
):
    day = meter_mod.day_of(clock.w)
    for ident in ("a", "b"):
        _log_entry(
            store, "gateway_request", "CEO",
            {"id": ident, "model": "m", "reserved": 5, "day": day},
        )  # fmt: skip
    first, second = log_path(store).read_bytes().splitlines(keepends=True)
    torn = b'{"action": "gateway_request", "details": {"id": "x", "reserved": 99\n'
    log_path(store).write_bytes(first + torn + second)
    with pytest.raises(MeterError) as caught:
        meter_mod.scan_log(store, day)
    assert caught.value.reason == "log unreadable"
    with pytest.raises(MeterError):
        meter_mod.scan_log(store, None)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b'"reserved": 5', b'"reserved": "5"'),  # a count that is not a count
        (b'"reserved": 5', b'"reserved": 500'),
    ],
)
def test_an_entry_that_parses_and_does_not_match_its_hash_is_refused(
    store, clock, old, new
):
    day = meter_mod.day_of(clock.w)
    for ident in ("a", "b"):
        _log_entry(
            store, "gateway_request", "CEO",
            {"id": ident, "model": "m", "reserved": 5, "day": day},
        )  # fmt: skip
    data = log_path(store).read_bytes()
    assert data.count(old) == 2
    log_path(store).write_bytes(data.replace(old, new, 1))
    with pytest.raises(MeterError) as caught:
        meter_mod.scan_log(store, day)
    assert caught.value.reason == "log unreadable"


def test_an_entry_whose_day_was_changed_is_refused(store, clock):
    day = meter_mod.day_of(clock.w)
    for ident in ("a", "b"):
        _log_entry(
            store, "gateway_request", "CEO",
            {"id": ident, "model": "m", "reserved": 5, "day": day},
        )  # fmt: skip
    data = log_path(store).read_bytes()
    other = day[:-1] + str((int(day[-1]) + 1) % 10)
    log_path(store).write_bytes(data.replace(day.encode(), other.encode(), 1))
    with pytest.raises(MeterError):
        meter_mod.scan_log(store, day)


def test_a_torn_tail_after_the_last_entry_is_not_read_and_counts_for_nothing(
    store, clock
):
    day = meter_mod.day_of(clock.w)
    for ident in ("a", "b"):
        _log_entry(
            store, "gateway_request", "CEO",
            {"id": ident, "model": "m", "reserved": 5, "day": day},
        )  # fmt: skip
    torn = b'{"action": "gateway_request", "details": {"id": "x", "reserved": 99'
    with log_path(store).open("ab") as f:
        f.write(torn)
    assert list(meter_mod.scan_log(store, day).requests) == ["a", "b"]
    with log_path(store).open("ab") as f:
        f.write(b"\n")
    assert list(meter_mod.scan_log(store, day).requests) == ["a", "b"]
