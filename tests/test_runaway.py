"""The runaway guard (core/kernel/inference/runaway.py) and its hook in the
tool loop: each rule at its limit and not one earlier, the ceilings, the
trip, the audit entry, and docs/RUNAWAY.md against the code."""

import ast
import hashlib
import json
import logging
import os
import pickle
import threading
import time
from pathlib import Path

import pytest
import requests
from cryptography.fernet import Fernet

from core.kernel import inference
from core.kernel.inference import InferenceEngine, OllamaInterface
from core.kernel.inference import runaway as rw
from core.kernel.inference.runaway import Guard, RunawayTripped, Trip

ROOT = Path(__file__).resolve().parent.parent
SECRET = "hunter2-SECRET-VALUE"


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def _guard(clock=None, **limits):
    return Guard(limits, clock=clock or Clock())


def _run(guard, name, arguments, result, failed=False):
    """Ask ahead of a call and, when allowed, record its result."""
    trip = guard.before_dispatch(name, arguments)
    if trip is None:
        guard.after_result(name, arguments, result, failed)
    return trip


# -- limits ------------------------------------------------------------------------------


def test_the_limits_and_defaults_are_the_manifests():
    from core.kernel.data_plane import agent_manifest

    assert rw.TASK_LIMITS == agent_manifest.TASK_LIMITS
    assert rw.TASK_DEFAULTS == agent_manifest.TASK_DEFAULTS
    assert set(rw.REASONS.values()) == set(rw.TASK_LIMITS) - {"tasks_per_day"} | {"-"}
    assert rw.FAULT == Trip("fault", "-", 0, 0) and rw.REASONS["fault"] == "-"
    assert Guard().limits == rw.TASK_DEFAULTS
    assert Guard({"task_steps": 7}).limits == {**rw.TASK_DEFAULTS, "task_steps": 7}


@pytest.mark.parametrize("key", sorted(rw.TASK_LIMITS))
def test_each_limit_takes_its_range_and_nothing_else(key):
    least, most = rw.TASK_LIMITS[key]
    assert Guard({key: least}).limits[key] == least
    assert Guard({key: most}).limits[key] == most
    for bad in (least - 1, most + 1, 0, None, True, float(least), str(least), -1):
        with pytest.raises(ValueError, match=f"^{key} must be a whole number from"):
            Guard({key: bad})


def test_a_key_that_is_not_a_task_limit_or_not_a_mapping_is_refused():
    class Key(str):
        pass

    for bad in ({"tokens_per_day": 5}, {SECRET: 1}, {1: 1}, {Key("task_steps"): 5}):
        with pytest.raises(
            ValueError, match="^limits may hold only task_steps"
        ) as raised:
            Guard(bad)
        assert SECRET not in str(raised.value)
    with pytest.raises(TypeError):
        Guard([("task_steps", 3)])
    with pytest.raises(TypeError):
        Guard(clock=5)
    for bad in (lambda: float("nan"), lambda: "now", lambda: True, lambda: 1 / 0,
                lambda: 10**400):  # fmt: skip
        with pytest.raises(ValueError, match="^clock must give a finite number$"):
            Guard(clock=bad)


# -- fingerprints ------------------------------------------------------------------------


def test_the_fingerprint_is_the_name_and_canonical_json():
    from core.kernel.data_plane.agent_manifest import canonical

    for args in [{"b": [1, 2.5, {"z": None, "a": True}], "a": "xé\U0001f600" * 9000},
                 {}, {"k": '"\\\n\0'}, {"n": -(10**30)}, {"f": [False, 0.5]}]:  # fmt: skip
        expected = hashlib.sha256(b'"get"' + b"\0" + canonical(args)).digest()
        assert rw.fingerprint("get", args) == expected
    expected = hashlib.sha256(canonical({"a": [1, {"b": "c"}]})).digest()
    assert rw.result_digest({"a": [1, {"b": "c"}]}) == expected
    # A tuple is written as the array it would be in JSON.
    assert rw.result_digest({"a": (1, {"b": "c"})}) == expected


class Loud(int):
    def __repr__(self):
        raise RuntimeError(SECRET)


def test_a_name_or_number_that_is_not_plain_is_read_as_json_or_a_marker():
    marker = hashlib.sha256(b"\0not-json\0{}").digest()
    assert rw.fingerprint(object(), {}) == rw.fingerprint(5, {}) == marker
    assert rw.fingerprint(None, {}) == marker
    # A subclass of a JSON type is not plain JSON, whatever its methods do.
    assert (
        rw.result_digest(Loud(1))
        == rw.result_digest(Loud(2))
        == hashlib.sha256(b"\0not-json").digest()
    )
    assert rw.result_digest(1) != rw.result_digest(Loud(1))
    # JSON text longer than the cap is not read as JSON.
    long = json.dumps(["x" * rw.MAX_DIGEST_CHARS])
    assert rw.result_digest(long) != rw.result_digest(json.loads(long))
    # Text exactly at the cap is hashed whole.
    text = "a" * (rw.MAX_DIGEST_CHARS - 2)
    whole = hashlib.sha256(b"\0text" + json.dumps(text).encode()).digest()
    assert rw.result_digest(text) == whole


def test_key_order_and_spacing_do_not_change_the_fingerprint():
    one = rw.fingerprint("t", {"a": 1, "b": {"x": 1, "y": [2, 3]}})
    assert one == rw.fingerprint("t", {"b": {"y": [2, 3], "x": 1}, "a": 1})
    assert one == rw.fingerprint("t", '{ "b" : {"y":[2, 3],"x":1}, "a":1 }')
    assert one != rw.fingerprint("t", {"a": 2, "b": {"x": 1, "y": [2, 3]}})
    assert one != rw.fingerprint("u", {"a": 1, "b": {"x": 1, "y": [2, 3]}})
    # Text that does not read as JSON is hashed as text, apart from a string.
    assert rw.fingerprint("t", "{oops") != rw.fingerprint("t", '"{oops"')
    assert rw.fingerprint("t", "{oops") == rw.fingerprint("t", "{oops")
    # A NUL in the name cannot move bytes between the name and the arguments.
    assert rw.fingerprint("a\0", {}) != rw.fingerprint("a", "\0{}")


class Hostile:
    def __eq__(self, other):
        raise RuntimeError(SECRET)

    __hash__ = object.__hash__

    def __repr__(self):
        raise RuntimeError(SECRET)


def _deep(depth):
    value = []
    for _ in range(depth):
        value = [value]
    return value


def _cyclic():
    value = []
    value.append(value)
    return value


HOSTILE = [
    "x" * (rw.MAX_DIGEST_CHARS * 3),
    _deep(200_000),
    _cyclic(),
    {f"k{i}": i for i in range(rw.MAX_DIGEST_NODES * 20)},
    [0] * (rw.MAX_DIGEST_NODES * 50),
    [[0] * 1000] * 1000,
    ["x" * 1000] * 100_000,
    float("nan"),
    float("inf"),
    10**5000,
    {1: 2},
    {"a": object()},
    b"bytes",
    {1, 2},
    Hostile(),
    "[" * 100_000,
    # The text json.dumps gives for _deep(5000), built without the encoder,
    # which Python 3.10 stops at its recursion limit.
    "[" * 5001 + "]" * 5001,
    "\ud800",
]


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_a_hostile_value_gives_a_digest_in_bounded_time(value):
    guard = _guard(repeat_calls=2)
    started = time.monotonic()
    assert len(rw.fingerprint("t", value)) == 32
    assert len(rw.result_digest(value)) == 32
    assert _run(guard, "t", value, value) is None
    assert _run(guard, value, value, value) is None
    assert time.monotonic() - started < 15


class Endless(str):
    def __len__(self):
        return 10**18

    def __getitem__(self, key):
        return Endless("x")


class Keys(dict):
    def __iter__(self):
        while True:
            yield "k"


def test_a_subclass_of_a_json_type_is_the_fixed_marker_and_is_not_walked():
    marker = hashlib.sha256(b"\0not-json").digest()
    started = time.monotonic()
    for value in (Endless("a"), Keys(a=1), type("L", (list,), {})([1]), [Endless("a")]):
        assert rw.result_digest(value) == marker
    assert (
        rw.fingerprint(Endless("t"), {}) == hashlib.sha256(b"\0not-json\0{}").digest()
    )
    assert time.monotonic() - started < 1


def test_the_digest_reads_a_value_up_to_the_cap_only():
    cap = rw.MAX_DIGEST_CHARS
    # Values that agree in their first characters up to the cap share a digest.
    assert rw.result_digest("a" * cap + "b") == rw.result_digest("a" * cap + "c")
    assert rw.result_digest("a" * (cap - 3) + "b") != rw.result_digest(
        "a" * (cap - 3) + "c"
    )
    assert rw.result_digest(["a" * 9] * 9) != rw.result_digest(["a" * 9] * 8)
    # A value that cannot be read gives the fixed marker for its prefix.
    marker = hashlib.sha256(b"\0not-json").digest()
    assert rw.result_digest({1: 2}) == rw.result_digest(object()) == marker


def test_a_long_string_is_written_in_chunks():
    pieces = [len(p) for p in rw._pieces("a" * (2 * rw._CHUNK + 1))]
    assert pieces == [1, rw._CHUNK, rw._CHUNK, 1, 1]


def test_long_strings_and_containers_are_written_whole_below_the_caps():
    text = "\u00e9" * (rw._CHUNK * 2 + 5)
    # Text that does not read as JSON is hashed as text.
    expected = hashlib.sha256(b"\0text" + json.dumps(text).encode()).digest()
    assert rw.result_digest(text) == expected
    assert rw.result_digest([text]) != rw.result_digest(text)
    whole = list(range(rw.MAX_DIGEST_NODES))
    expected = json.dumps(whole, separators=(",", ":")).encode()
    assert rw.result_digest(whole) == hashlib.sha256(expected).digest()
    # Past the values cap a container is cut where it opens.
    nested = {"a": 1, "b": [0] * (rw.MAX_DIGEST_NODES - 1)}
    assert rw.result_digest(nested) == hashlib.sha256(b'{"a":1,"b":\0cut').digest()
    assert rw.result_digest(whole + [0]) == hashlib.sha256(b"\0cut").digest()
    # Past the text cap the text is cut where it reaches it.
    long = "ab" * rw.MAX_DIGEST_CHARS
    cut = b'\0text"' + long.encode()[: rw.MAX_DIGEST_CHARS - 1] + b"\0cut"
    assert rw.result_digest(["x", long]) != rw.result_digest(long)
    assert rw.result_digest(long[:-1] + "z") == hashlib.sha256(cut).digest()


# -- the repeat rule ---------------------------------------------------------------------


@pytest.mark.parametrize("limit", [2, 3, 5])
def test_the_same_call_with_the_same_result_trips_after_repeat_calls(limit):
    guard = _guard(repeat_calls=limit, idle_calls=1000)
    for _ in range(limit):
        assert _run(guard, "get", {"city": "Oslo"}, {"t": 1}) is None
    trip = guard.before_dispatch("get", {"city": "Oslo"})
    assert trip == Trip("repeat", "repeat_calls", limit, limit)
    assert guard.tool_calls == limit


def test_a_poll_whose_answer_changes_never_trips():
    guard = _guard(repeat_calls=2, idle_calls=2, task_tool_calls=10_000)
    for n in range(500):
        assert _run(guard, "poll", {"job": 1}, {"state": n}) is None
    assert guard.trip is None and guard.idle == 0


def test_a_changed_result_starts_the_run_again():
    guard = _guard(repeat_calls=3, idle_calls=1000)
    for result in ["a", "a", "b", "b", "b"]:
        assert _run(guard, "get", {}, result) is None
    assert guard.before_dispatch("get", {}).reason == "repeat"
    guard = _guard(repeat_calls=3, idle_calls=1000)
    for result in ["a", "a", "b", "a", "a"]:
        assert _run(guard, "get", {}, result) is None
    assert guard.before_dispatch("get", {}) is None


def test_other_arguments_are_another_call():
    guard = _guard(repeat_calls=2, idle_calls=1000)
    for _ in range(2):
        assert _run(guard, "get", {"city": "Oslo"}, 1) is None
    assert guard.before_dispatch("get", {"city": "Bergen"}) is None
    assert guard.before_dispatch("get", {"city": "Oslo"}).reason == "repeat"


# -- calls in one round ------------------------------------------------------------------

OSLO = ("get_weather", {"city": "Oslo"})


def test_identical_calls_in_one_round_count_as_identical_results():
    guard = _guard()
    assert guard.before_round([OSLO] * 16) == Trip("repeat", "repeat_calls", 3, 3)
    assert guard.tool_calls == 0
    guard = _guard()
    assert guard.before_round([OSLO] * 3) is None and guard.tool_calls == 3
    guard = _guard()
    assert guard.before_round([OSLO] * 4) == Trip("repeat", "repeat_calls", 3, 3)


def test_a_round_of_different_calls_runs():
    guard = _guard(idle_calls=2)
    calls = [("get_weather", {"city": c}) for c in ("Oslo", "Rome", "Lima")]
    assert guard.before_round(calls) is None and guard.tool_calls == 3


def test_the_round_composes_with_earlier_rounds():
    guard = _guard(idle_calls=1000)
    for _ in range(2):
        assert _run(guard, *OSLO, {"t": 1}) is None
    assert guard.before_round([("x", {}), OSLO]) is None
    guard.after_result("x", {}, 1, False)
    guard.after_result(*OSLO, {"t": 1}, False)
    assert guard.before_round([OSLO]) == Trip("repeat", "repeat_calls", 3, 3)
    guard = _guard(idle_calls=1000)
    for _ in range(2):
        assert _run(guard, *OSLO, {"t": 1}) is None
    assert guard.before_round([("x", {}), OSLO, OSLO]) == Trip(
        "repeat", "repeat_calls", 3, 3
    )
    assert guard.tool_calls == 2


def test_a_round_larger_than_the_calls_left_runs_none():
    guard = _guard(task_tool_calls=5, repeat_calls=100)
    calls = [("t", {"n": n}) for n in range(6)]
    assert guard.before_round(calls) == Trip("tool_calls", "task_tool_calls", 6, 5)
    assert guard.tool_calls == 0
    guard = _guard(task_tool_calls=5, repeat_calls=100)
    assert guard.before_round(calls[:5]) is None and guard.tool_calls == 5


def test_calls_seen_before_count_toward_no_progress_in_the_round():
    guard = _guard(repeat_calls=100, idle_calls=2)
    assert guard.before_round([OSLO] * 3) is None
    guard = _guard(repeat_calls=100, idle_calls=2)
    assert guard.before_round([OSLO] * 4) == Trip("no_progress", "idle_calls", 2, 2)
    guard = _guard(repeat_calls=100, idle_calls=2)
    guard.after_result("a", {}, 1, False)
    guard.after_result("b", {}, 1, False)
    # Each seen before: the third is held.
    assert guard.before_round([("a", {}), ("b", {}), ("c", {})]).reason == "no_progress"
    guard = _guard(repeat_calls=100, idle_calls=2)
    guard.after_result("a", {}, 1, False)
    # A new call ahead in the round starts the count again.
    assert guard.before_round([("a", {}), ("n", {}), ("a", {}), ("m", {})]) is None


def test_a_round_that_is_not_a_list_of_pairs_is_a_fault():
    for junk in (None, 5, [("a",)], [("a", {}, 1)], Hostile()):
        guard = _guard()
        assert guard.before_round(junk) == rw.FAULT and guard.trip == rw.FAULT


# -- the no progress rule ----------------------------------------------------------------


@pytest.mark.parametrize("limit", [2, 8])
def test_a_cycle_trips_at_idle_calls(limit):
    guard = _guard(repeat_calls=100, idle_calls=limit)
    calls = [("a", {"n": 1}, "A"), ("b", {"n": 2}, "B")]
    for n in range(2 + limit):
        assert _run(guard, *calls[n % 2]) is None
    assert guard.idle == limit
    assert guard.before_dispatch("c", {}) == Trip(
        "no_progress", "idle_calls", limit, limit
    )


def test_a_new_result_starts_the_idle_count_again():
    guard = _guard(repeat_calls=100, idle_calls=3)
    for result in ["A", "A", "A", "B", "A", "A", "B"]:
        assert _run(guard, "a", {}, result) is None
    assert guard.idle == 3 and guard.before_dispatch("a", {}).reason == "no_progress"


def test_the_pairs_kept_are_bounded_and_the_oldest_goes_first():
    guard = _guard(repeat_calls=100, idle_calls=1000, task_tool_calls=10_000)
    for n in range(rw.MAX_PAIRS + 1):
        guard.after_result("t", {"n": n}, n, False)
    assert len(guard._pairs) == rw.MAX_PAIRS and len(guard._runs) == rw.MAX_PAIRS
    first = (rw.fingerprint("t", {"n": 0}), rw.result_digest(0))
    last = (rw.fingerprint("t", {"n": rw.MAX_PAIRS}), rw.result_digest(rw.MAX_PAIRS))
    assert first not in guard._pairs and last in guard._pairs
    assert first[0] not in guard._runs and last[0] in guard._runs
    # The forgotten pair counts as new when it comes again.
    guard.after_result("t", {"n": 0}, 0, False)
    assert guard.idle == 0


def test_a_repeated_pair_keeps_its_place_in_the_runs():
    guard = _guard(repeat_calls=100, idle_calls=1000)
    guard.after_result("t", {"n": 0}, 0, False)
    for n in range(1, rw.MAX_PAIRS):
        guard.after_result("t", {"n": n}, n, False)
    guard.after_result("t", {"n": 0}, 0, False)  # used again, so kept
    guard.after_result("t", {"n": rw.MAX_PAIRS}, 0, False)
    assert rw.fingerprint("t", {"n": 0}) in guard._runs
    assert rw.fingerprint("t", {"n": 1}) not in guard._runs


# -- the errors rule ---------------------------------------------------------------------


@pytest.mark.parametrize("limit", [1, 3])
def test_failures_in_a_row_trip_at_tool_errors(limit):
    guard = _guard(tool_errors=limit, repeat_calls=100)
    for n in range(limit - 1):
        assert _run(guard, "t", {"n": n}, {"error": True}, failed=True) is None
    assert guard.before_dispatch("t", {"n": -1}) is None
    guard.after_result("t", {"n": -1}, {"error": True}, True)
    assert guard.errors == limit
    trip = Trip("errors", "tool_errors", limit, limit)
    assert guard.before_dispatch("t", {"n": -2}) == trip


def test_a_refused_call_is_an_error_and_a_good_result_ends_the_run():
    guard = _guard(tool_errors=3)
    guard.error()
    guard.error()
    assert isinstance(guard.before_request(0, 1), float)
    guard.after_reply(0, 1, 0)
    assert _run(guard, "t", {}, {"ok": 1}) is None
    assert guard.errors == 0
    guard.error()
    guard.error()
    guard.error()
    assert guard.before_request(0, 1) == Trip("errors", "tool_errors", 3, 3)


def test_anything_but_false_counts_as_a_failure():
    for failed in (True, None, 1, "no"):
        guard = _guard(tool_errors=1)
        guard.after_result("t", {}, 1, failed)
        assert guard.errors == 1
    guard = _guard(tool_errors=1)
    guard.after_result("t", {}, 1, False)
    assert guard.errors == 0


# -- the ceilings ------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [1, 4, 25])
def test_requests_past_task_steps_are_not_allowed(limit):
    guard = _guard(task_steps=limit)
    for _ in range(limit):
        assert isinstance(guard.before_request(0, 1), float)
        guard.after_reply(0, 1, 0)
    assert guard.before_request(0, 1) == Trip("steps", "task_steps", limit + 1, limit)
    assert guard.steps == limit


@pytest.mark.parametrize("limit", [1, 5])
def test_calls_past_task_tool_calls_are_not_dispatched(limit):
    guard = _guard(task_tool_calls=limit, repeat_calls=100, idle_calls=1000)
    for n in range(limit):
        assert _run(guard, "t", {"n": n}, n) is None
    trip = guard.before_dispatch("t", {"n": -1})
    assert trip == Trip("tool_calls", "task_tool_calls", limit + 1, limit)


def test_a_reservation_that_would_pass_task_tokens_is_refused():
    guard = _guard(task_tokens=1000)
    # max_tokens plus prompt bytes / 2: exactly the limit is allowed.
    assert isinstance(guard.before_request(201, 900), float)
    guard.after_reply(0, 400, 0)
    assert guard.tokens == 400
    assert isinstance(guard.before_request(0, 600), float)
    guard.after_reply(0, 0, 0)
    assert guard.tokens == 400
    assert guard.before_request(3, 600) == Trip("tokens", "task_tokens", 1001, 1000)
    assert guard.steps == 2


def _settled(prompt_bytes, max_tokens, *reply):
    guard = _guard()
    assert isinstance(guard.before_request(prompt_bytes, max_tokens), float)
    guard.after_reply(*reply)
    return guard.tokens


def test_tokens_settle_from_each_half_the_reservation_and_the_floor():
    # No report: the whole reservation, max_tokens plus prompt bytes / 2.
    assert _settled(1000, 50, None, None, 0) == 550
    # Both reported: the report, when above (prompt + reply bytes) / 8.
    assert _settled(80, 50, 10, 20, 48) == 30
    # 0 and 0 for a large prompt: the bytes floor of the prompt and reply.
    assert _settled(180_000, 50, 0, 0, 800) == (180_000 + 800) // 8
    # Only eval_count: the prompt is charged its share of the reservation.
    assert _settled(1000, 50, None, 7, 0) == 500 + 7
    # Only prompt_eval_count: the output is charged max_tokens.
    assert _settled(100, 50, 9, None, 0) == 9 + 50
    for bad in (-1, True, 2.5, "9"):
        assert _settled(100, 50, bad, bad, 0) == 100
    for size in (None, -800, 2.5, "800"):
        assert _settled(100, 50, 1, 1, size) == 100 // 8


def test_a_huge_report_is_held_to_one_past_task_tokens():
    assert _settled(0, 50, 10**4000, 0, 0) == 200_001
    assert _settled(0, 50, 0, 10**4000, 0) == 200_001
    assert _settled(0, 50, 10**4000, 10**4000, 0) == 400_002


def test_a_count_too_large_to_print_is_held_in_a_trip():
    assert rw.fixed_trip(("steps", "x", 10**5000, 10**5000)) == Trip(
        "steps", "task_steps", rw.MAX_COUNT, rw.MAX_COUNT
    )
    assert rw.fixed_trip(("steps", "x", -4, -1)) == Trip("steps", "task_steps", 0, 0)
    assert rw.MAX_COUNT == 10**15


def test_a_settled_step_leaves_no_prompt_for_the_next():
    guard = _guard()
    guard.before_request(8000, 50)
    guard.after_reply(1, 1, 0)
    assert guard.tokens == 1000
    guard.after_reply(1, 1, 0)  # nothing reserved: only what is reported
    assert guard.tokens == 1002


def test_an_unsettled_reservation_is_charged_in_full():
    guard = _guard(task_tokens=100)
    assert isinstance(guard.before_request(0, 60), float)
    assert guard.before_request(0, 41) == Trip("tokens", "task_tokens", 101, 100)
    assert guard.tokens == 60


def test_a_size_that_is_not_a_count_passes_the_token_limit():
    for prompt, most in [(-1, 1), (1, -1), (None, 1), (1, 2.0), (True, 1)]:
        guard = _guard(task_tokens=500)
        assert guard.before_request(prompt, most) == Trip(
            "tokens", "task_tokens", 501, 500
        )


def test_a_reply_that_goes_past_task_tokens_runs_none_of_its_calls():
    guard = _guard(task_tokens=100)
    guard.before_request(0, 10)
    guard.after_reply(0, 100, 0)
    assert guard.before_dispatch("t", {}) is None
    guard.after_result("t", {}, 1, False)
    guard.before_request(0, 0)
    guard.after_reply(0, 101, 0)
    assert guard.before_dispatch("t", {"n": 2}) == Trip(
        "tokens", "task_tokens", 201, 100
    )


def test_time_is_the_injected_clock_and_the_timeout_is_the_time_left():
    clock = Clock(50.0)
    guard = Guard({"task_seconds": 400}, clock=clock)
    assert guard.before_request(0, 1) == 300.0
    guard.after_reply(0, 1, 0)
    clock.now += 150.5
    assert guard.before_request(0, 1) == 249.5
    guard.after_reply(0, 1, 0)
    clock.now = 50.0 + 399.75
    assert guard.before_dispatch("t", {}) is None
    assert guard.before_request(0, 1) == 0.25
    guard.after_reply(0, 1, 0)
    clock.now = 50.0 + 400
    assert guard.before_request(0, 1) == Trip("seconds", "task_seconds", 400, 400)


def test_a_tool_call_past_task_seconds_is_not_dispatched():
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 10}, clock=clock)
    assert guard.before_dispatch("t", {}) is None
    clock.now = 10.9
    assert guard.before_dispatch("t", {"n": 1}) == Trip(
        "seconds", "task_seconds", 10, 10
    )


def test_a_clock_that_goes_back_or_fails_gives_no_time_back():
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 100}, clock=clock)
    clock.now = 60.0
    assert guard.before_request(0, 1) == 40.0
    guard.after_reply(0, 1, 0)
    clock.now = 10.0
    assert guard.before_request(0, 1) == 40.0
    guard.after_reply(0, 1, 0)
    clock.now = float("nan")
    assert guard.before_request(0, 1) == Trip("seconds", "task_seconds", 100, 100)

    def broken():
        raise OSError(SECRET)

    guard = Guard({"task_seconds": 100}, clock=Clock(0.0))
    guard._clock = broken
    assert guard.before_dispatch("t", {}).reason == "seconds"


# -- a trip ------------------------------------------------------------------------------


def test_a_tripped_guard_stays_tripped_and_spends_nothing():
    guard = _guard(task_steps=1)
    guard.before_request(10, 10)
    guard.after_reply(0, 10, 0)
    trip = guard.before_request(10, 10)
    before = (guard.steps, guard.tokens, guard.tool_calls, guard.errors, guard.idle)
    pairs = dict(guard._pairs)
    assert guard.before_request(0, 0) is trip
    assert guard.before_dispatch("t", {}) is trip
    guard.after_reply(0, 10**6, 10**9)
    guard.after_result("t", {}, 1, True)
    guard.error()
    assert guard.before_dispatch("u", {}) is trip and guard.trip is trip
    assert guard.time_left() is trip and guard.before_round([("v", {})]) is trip
    after = (guard.steps, guard.tokens, guard.tool_calls, guard.errors, guard.idle)
    assert after == before and guard._pairs == pairs


def test_a_trip_holds_fixed_words_and_whole_numbers_only():
    trip = Trip("repeat", "repeat_calls", 3, 3)
    stop = RunawayTripped(trip, [{"name": "t"}])
    assert str(stop) == "repeat" and stop.args == ("repeat",)
    assert (stop.reason, stop.limit, stop.count, stop.value) == trip
    assert stop.trip == trip and stop.tool_calls == [{"name": "t"}]
    assert isinstance(stop, RuntimeError)
    assert RunawayTripped.__module__ == rw.CANONICAL_MODULE == Trip.__module__
    back = pickle.loads(pickle.dumps(stop))
    assert type(back) is RunawayTripped and back.trip == trip
    assert back.tool_calls == [{"name": "t"}]
    for junk in [None, (SECRET, SECRET, SECRET, SECRET), ("seconds", SECRET, 2.5, True),
                 "abcd", Hostile(), ("seconds", "x", 4, 5, 6), ([SECRET], "x", 1, 1)]:  # fmt: skip
        fixed = rw.fixed_trip(junk)
        assert fixed.reason in rw.REASONS and fixed.limit == rw.REASONS[fixed.reason]
        assert type(fixed.count) is int and type(fixed.value) is int
        assert SECRET not in repr(fixed) and SECRET not in str(RunawayTripped(junk))
    assert rw.fixed_trip(("seconds", SECRET, 2.5, True)) == Trip(
        "seconds", "task_seconds", 0, 0
    )
    assert rw.fixed_trip(("steps", "x", 4, 5)) == Trip("steps", "task_steps", 4, 5)


def test_the_guard_reads_nothing_outside_the_standard_library_and_does_no_io():
    tree = ast.parse(Path(rw.__file__).read_text())
    imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import)
               for a in n.names}  # fmt: skip
    imports |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imports == {"contextvars", "functools", "hashlib", "json", "math",
                       "threading", "time", "collections.abc", "typing"}  # fmt: skip
    called = {getattr(n.func, "id", None) or getattr(n.func, "attr", None)
              for n in ast.walk(tree) if isinstance(n, ast.Call)}  # fmt: skip
    assert not called & {"open", "print", "monotonic", "time", "write", "warning"}


# -- the hook in the tool loop -----------------------------------------------------------

WEATHER = {
    "type": "function",
    "function": {
        "name": "get_weather",
        "parameters": {
            "type": "object",
            "properties": {"city": {"type": "string"}, "n": {"type": "integer"}},
            "required": ["city"],
        },
    },
}
TOOLS = [WEATHER]


def _fn(name, args):
    return {"function": {"name": name, "arguments": args}}


def _reply(*calls, **counts):
    return {"message": {"content": "", "tool_calls": list(calls)}, **counts}


DONE = {"message": {"content": "done"}}
GOOD = _fn("get_weather", {"city": "Oslo"})


class Sock:
    def __init__(self, timeouts):
        self.timeouts = timeouts
        self.shutdowns = 0

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def shutdown(self, how):
        self.shutdowns += 1


class Raw:
    """A streamed body: each read gives the next piece; before each, step()."""

    def __init__(self, pieces, step=None, timeouts=None):
        self.pieces = list(pieces)
        self.step = step or (lambda: None)
        self.connection = type(
            "Conn", (), {"sock": Sock(timeouts if timeouts is not None else [])}
        )()

    def read1(self, amt):
        self.step()
        return self.pieces.pop(0)[:amt] if self.pieces else b""


class Response:
    status_code = 200

    def __init__(self, body, pieces=None, step=None, timeouts=None):
        self._body = body
        data = json.dumps(body).encode()
        self.raw = Raw(pieces if pieces is not None else [data], step, timeouts)
        self.closed = False

    def json(self):
        return self._body

    def close(self):
        self.closed = True

    def iter_content(self, chunk_size=1):
        while self.raw.pieces:
            yield self.raw.pieces.pop(0)


@pytest.fixture
def loop(monkeypatch, tmp_path):
    """Ollama on loopback answering /api/chat with the replies a test sets;
    every request body and timeout is kept, and the dispatcher records what
    it runs and answers with the results a test sets, else {"ok": true}."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    state = {"replies": [], "bodies": [], "timeouts": [], "ran": [], "results": [],
             "streamed": [], "responses": [], "headers": []}  # fmt: skip

    def get(url, **kwargs):
        if url.endswith("/api/tags"):
            return Response({"models": []})
        raise requests.ConnectionError("nothing there")

    def post(url, json=None, **kwargs):
        state["bodies"].append(json)
        state["timeouts"].append(kwargs.get("timeout"))
        state["streamed"].append(kwargs.get("stream", False))
        state["headers"].append(kwargs.get("headers"))
        reply = state["replies"].pop(0)
        if isinstance(reply, Exception):
            raise reply
        response = Response(reply) if isinstance(reply, dict) else reply
        state["responses"].append(response)
        return response

    monkeypatch.setattr(inference.requests, "get", get)
    monkeypatch.setattr(inference.requests, "post", post)

    def dispatcher(calls):
        state["ran"].extend(calls)
        out = []
        for _ in calls:
            given = state["results"].pop(0) if state["results"] else {"ok": True}
            out.append({"role": "tool", "content": json.dumps(given)})
        return out

    inference.set_tool_dispatcher(dispatcher)
    yield state
    inference.set_tool_dispatcher(None)
    for held in HELD:
        held.set()
    HELD.clear()


def test_with_no_guard_the_request_is_as_it_was(loop):
    loop["replies"] = [_reply(GOOD), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert out["content"] == "done" and len(loop["ran"]) == 1
    assert loop["timeouts"] == [300, 300] and loop["streamed"] == [False, False]
    assert all("options" not in body for body in loop["bodies"])


def test_a_refused_reservation_sends_no_request(loop):
    guard = _guard(task_steps=2, repeat_calls=100)
    loop["replies"] = [_reply(GOOD), _reply(_fn("get_weather", {"city": "Rome"})), DONE]
    with pytest.raises(RunawayTripped) as raised:
        OllamaInterface().chat_with_tools(
            "m", [], TOOLS, max_iterations=10, guard=guard
        )
    assert len(loop["bodies"]) == 2 and len(loop["ran"]) == 2
    assert raised.value.trip == Trip("steps", "task_steps", 3, 2)
    assert [c["arguments"]["city"] for c in raised.value.tool_calls] == ["Oslo", "Rome"]
    # A guard already tripped sends nothing on the next loop either.
    loop["replies"] = [DONE]
    with pytest.raises(RunawayTripped, match="^steps$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert len(loop["bodies"]) == 2


def test_each_request_asks_for_at_most_the_reply_tokens_it_reserves(loop):
    guard = _guard()
    loop["replies"] = [DONE]
    OllamaInterface().chat_with_tools("m", [{"role": "user", "content": "hi"}], TOOLS,
                                      guard=guard)  # fmt: skip
    body = loop["bodies"][0]
    assert body["options"] == {"num_predict": inference.GUARDED_REPLY_TOKENS}
    assert guard.steps == 1
    # No report: the reservation, max_tokens plus the body's bytes / 2.
    size = len(json.dumps(body).encode())
    assert guard.tokens == inference.GUARDED_REPLY_TOKENS + size // 2
    assert loop["streamed"] == [True] and loop["responses"][0].closed


def test_the_reply_is_settled_from_ollamas_counts(loop):
    guard = _guard()
    loop["replies"] = [{**DONE, "prompt_eval_count": 120, "eval_count": 30}]
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert guard.tokens == 150
    # A prompt count that is not a count: the prompt's share of the reservation.
    guard = _guard()
    loop["replies"] = [{**DONE, "eval_count": 30, "prompt_eval_count": "x"}]
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert guard.tokens == len(json.dumps(loop["bodies"][1]).encode()) // 2 + 30
    # A request and reply larger than the report are charged their bytes / 8.
    guard = _guard()
    big = {"message": {"content": "x" * 8000}, "eval_count": 1, "prompt_eval_count": 0}
    loop["replies"] = [big]
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    sent = len(json.dumps(loop["bodies"][2]).encode())
    assert guard.tokens == (sent + len(json.dumps(big).encode())) // 8


def test_a_count_ollama_gives_is_taken_only_as_a_whole_number(loop):
    guard = _guard()
    loop["replies"] = [{**DONE, "eval_count": -500, "prompt_eval_count": 900}]
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert guard.tokens == 900 + inference.GUARDED_REPLY_TOKENS
    assert inference._reported_tokens({"eval_count": True}) == (None, None)
    assert inference._reported_tokens({"eval_count": 3}) == (None, 3)
    assert inference._reported_tokens({"prompt_eval_count": 0}) == (0, None)
    assert inference._reported_tokens(["eval_count"]) == (None, None)
    assert inference._reported_tokens({"eval_count": -5, "prompt_eval_count": -1}) == (
        None, None,
    )  # fmt: skip
    assert inference._size({"a": object()}) == 0
    assert inference._size(_cyclic()) == 0
    assert inference._size({"a": "\u00e9"}) == len('{"a": "\\u00e9"}')


def test_a_huge_count_from_the_engine_trips_and_is_recorded(loop, caplog):
    recorded = []
    loop["replies"] = [{**_reply(GOOD), "eval_count": 10**4000}, DONE]
    with pytest.raises(RunawayTripped, match="^tokens$") as raised:
        _manager(recorded).chat_with_tools("m", [], TOOLS, guard=_guard())
    assert loop["ran"] == [] and raised.value.count < 10**7
    assert [d["reason"] for _, _, d in recorded] == ["tokens"]
    assert any(
        m.startswith("Runaway guard tripped: reason=tokens") for m in caplog.messages
    )


def test_a_request_that_fails_is_charged_its_reservation(loop, monkeypatch):
    def post(url, json=None, **kwargs):
        loop["bodies"].append(json)
        raise requests.ConnectionError("down")

    monkeypatch.setattr(inference.requests, "post", post)
    guard = _guard()
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out == {"content": "", "tool_calls": []} and guard.trip is None
    size = len(json.dumps(loop["bodies"][0]).encode())
    assert guard.tokens == inference.GUARDED_REPLY_TOKENS + size // 2


def test_the_timeout_is_cut_to_the_time_left(loop):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 1000}, clock=clock)
    loop["replies"] = [_reply(GOOD), DONE]
    loop["results"] = []

    def dispatcher(calls):
        clock.now += 870.5
        return [{"role": "tool", "content": "{}"} for _ in calls]

    inference.set_tool_dispatcher(dispatcher)
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert loop["timeouts"] == [300.0, 129.5]


def test_sixteen_identical_calls_in_one_reply_run_none(loop):
    guard = _guard()
    loop["replies"] = [_reply(*[GOOD] * 16), DONE]
    with pytest.raises(RunawayTripped, match="^repeat$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert loop["ran"] == [] and raised.value.count == 3
    guard = _guard()
    loop["replies"] = [_reply(*[GOOD] * 3), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert len(loop["ran"]) == 3


def _trickling(clock, data, every):
    """A reply that sends one byte a read, the clock going on every seconds."""

    def step():
        clock.now += every

    return Response(None, pieces=[bytes([b]) for b in data], step=step)


# Events a held fake exchange waits on; each test's loop fixture sets them.
HELD: list = []


def _held(clock, seconds):
    """A reply whose first read moves the clock on by seconds and then waits
    until the test lets it go: an engine that is still sending."""
    release = threading.Event()
    HELD.append(release)

    def step():
        clock.now += seconds
        release.wait(30)

    return Response(DONE, step=step), release


def _gone(limit=10.0):
    """Wait, at most limit seconds, until no exchange's worker is alive."""
    ends = time.monotonic() + limit
    while inference.live_exchanges() and time.monotonic() < ends:
        time.sleep(0.02)
    return inference.live_exchanges()


def test_an_exchange_still_going_at_the_deadline_is_cut_and_abandoned(loop):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)
    response, release = _held(clock, 1000.0)
    loop["replies"] = [response, DONE]
    with pytest.raises(RunawayTripped, match="^seconds$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert raised.value.trip == Trip("seconds", "task_seconds", 1000, 900)
    assert raised.value.__context__ is None and raised.value.__cause__ is None
    assert loop["ran"] == [] and len(loop["bodies"]) == 1
    assert inference.abandoned_exchanges() == 1
    # The loop shut the exchange's socket down as it left it; only the
    # worker closes the response, when it ends.
    assert response.raw.connection.sock.shutdowns == 1 and not response.closed
    release.set()
    assert _gone() == 0 and response.closed and inference._live == {}


def test_abandoned_exchanges_are_bounded(loop, caplog):
    clock = Clock(0.0)
    releases = []
    for _ in range(inference.MAX_EXCHANGES):
        guard = Guard({"task_seconds": 900}, clock=clock)
        response, release = _held(clock, 1000.0)
        releases.append(release)
        loop["replies"] = [response]
        with pytest.raises(RunawayTripped, match="^seconds$"):
            OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
        clock.now = 0.0
    assert inference.abandoned_exchanges() == inference.MAX_EXCHANGES
    sent = len(loop["bodies"])
    guard = Guard({"task_seconds": 900}, clock=clock)
    loop["replies"] = [DONE]
    with pytest.raises(RunawayTripped, match="^fault$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert len(loop["bodies"]) == sent and guard.steps == 0
    assert "Runaway guard: too many guarded requests are alive" in caplog.messages
    for release in releases[:3]:
        release.set()
    ends = time.monotonic() + 10
    while inference.abandoned_exchanges() > 5 and time.monotonic() < ends:
        time.sleep(0.02)
    assert inference.abandoned_exchanges() == 5
    # With fewer alive, a request goes out again.
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out["content"] == "done"
    for release in releases:
        release.set()
    assert _gone() == 0


def _hold_on(loop, base_url, count):
    """count exchanges with base_url, each cut at its deadline and held."""
    clock, releases = Clock(0.0), []
    for _ in range(count):
        response, release = _held(clock, 1000.0)
        releases.append(release)
        loop["replies"].append(response)
        with pytest.raises(RunawayTripped, match="^seconds$"):
            OllamaInterface(base_url=base_url).chat_with_tools(
                "m", [], TOOLS, guard=Guard({"task_seconds": 900}, clock=clock)
            )
        clock.now = 0.0
    return releases


def test_one_engine_held_does_not_stop_another(loop):
    a, b = "http://127.0.0.1:11434", "http://127.0.0.1:11435"
    releases = _hold_on(loop, a, inference.MAX_EXCHANGES)
    assert inference.abandoned_exchanges(inference._endpoint(a)) == 8
    assert inference.abandoned_exchanges(inference._endpoint(b)) == 0
    assert inference.live_exchanges(inference._endpoint(a)) == 8
    with pytest.raises(RunawayTripped, match="^fault$"):
        OllamaInterface(base_url=a).chat_with_tools("m", [], TOOLS, guard=_guard())
    loop["replies"] = [DONE]
    out = OllamaInterface(base_url=b).chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out["content"] == "done"
    for release in releases:
        release.set()
    assert _gone() == 0 and inference._live == {}


def test_the_process_cap_holds_across_engines(loop, monkeypatch):
    monkeypatch.setattr(inference, "MAX_EXCHANGES_IN_ALL", 3)
    releases = _hold_on(loop, "http://127.0.0.1:11434", 2)
    releases += _hold_on(loop, "http://127.0.0.1:11435", 1)
    assert inference.live_exchanges() == 3 and len(inference._live) == 2
    assert inference.live_exchanges(inference._endpoint("http://127.0.0.1:11434")) == 2
    loop["replies"] = [DONE]
    with pytest.raises(RunawayTripped, match="^fault$"):
        OllamaInterface(base_url="http://127.0.0.1:11436").chat_with_tools(
            "m", [], TOOLS, guard=_guard()
        )
    for release in releases:
        release.set()
    assert _gone() == 0 and inference._live == {}


def test_a_failing_clock_read_leaves_the_worker_stopped_and_counted(loop):
    clock = Clock(0.0)
    response, release = _held(clock, 0.0)
    data = json.dumps(DONE).encode()
    response.raw.pieces = [data[:5], data[5:]]
    loop["replies"] = [response]

    class Breaks(Guard):
        def time_left(self):
            raise OSError(SECRET)

    with pytest.raises(RunawayTripped, match="^fault$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=Breaks(clock=clock))
    assert SECRET not in repr(raised.value) and raised.value.__context__ is None
    assert inference.abandoned_exchanges() == 1
    assert response.raw.connection.sock.shutdowns == 1
    release.set()
    assert _gone() == 0
    # Told to stop, the worker read nothing past the read it was in.
    assert response.raw.pieces == [data[5:]]


def test_an_interrupt_in_the_wait_leaves_the_worker_stopped_and_counted(
    loop, monkeypatch
):
    clock = Clock(0.0)
    response, release = _held(clock, 0.0)
    loop["replies"] = [response]
    real = threading.Event

    class Interrupted(real):
        def wait(self, timeout=None):
            # The loop's wait has a timeout; Thread.start's has none.
            if (
                timeout is not None
                and threading.current_thread() is threading.main_thread()
            ):
                raise KeyboardInterrupt
            return super().wait(timeout)

    monkeypatch.setattr(inference.threading, "Event", Interrupted)
    with pytest.raises(KeyboardInterrupt):
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard(clock=clock))
    monkeypatch.setattr(inference.threading, "Event", real)
    assert inference.abandoned_exchanges() == 1
    release.set()
    assert _gone() == 0


def test_a_close_that_blocks_does_not_hold_the_loop(loop):
    clock = Clock(0.0)
    response, release = _held(clock, 1000.0)
    response.raw.connection = None  # the socket cannot be reached
    unblock = threading.Event()
    HELD.append(unblock)
    response.close = lambda: unblock.wait(30)
    loop["replies"] = [response]
    started = time.monotonic()
    with pytest.raises(RunawayTripped, match="^seconds$"):
        OllamaInterface().chat_with_tools(
            "m", [], TOOLS, guard=Guard({"task_seconds": 900}, clock=clock)
        )
    assert time.monotonic() - started < 2
    release.set()
    unblock.set()
    assert _gone() == 0


def test_a_clock_that_stands_still_cannot_hold_the_loop(loop, caplog):
    clock = Clock(0.0)
    release = threading.Event()
    HELD.append(release)
    loop["replies"] = [Response(DONE, step=lambda: release.wait(30))]
    started = time.monotonic()
    with pytest.raises(RunawayTripped, match="^fault$"):
        OllamaInterface().chat_with_tools(
            "m", [], TOOLS, guard=Guard({"task_seconds": 1}, clock=clock)
        )
    assert 1.0 <= time.monotonic() - started < 2.5
    assert "Runaway guard: the guard's clock did not move" in caplog.messages
    release.set()
    assert _gone() == 0


def test_a_clock_with_no_time_left_does_not_spin_the_loop(loop):
    release = threading.Event()
    HELD.append(release)
    loop["replies"] = [Response(DONE, step=lambda: release.wait(30))]

    class Zero(Guard):
        calls = 0

        def time_left(self):
            Zero.calls += 1
            return 0.0  # a float, so not a trip, and no time at all

    with pytest.raises(RunawayTripped, match="^fault$"):
        OllamaInterface().chat_with_tools(
            "m", [], TOOLS, guard=Zero({"task_seconds": 1}, clock=Clock(0.0))
        )
    # Each wait is at least 1 ms: about 1,000 readings in the second allowed.
    assert 100 < Zero.calls < 3000
    release.set()
    assert _gone() == 0


def test_a_later_different_trip_of_a_guard_is_recorded(loop):
    recorded = []
    manager = _manager(recorded)

    class Tripping:
        trip = None

    guard = Tripping()
    first, second = (
        Trip("steps", "task_steps", 26, 25),
        Trip("tokens", "task_tokens", 9, 8),
    )
    for trip in (first, first, second, second):
        guard.trip = trip
        manager._record_trip(RunawayTripped(trip), guard)
    assert [d["reason"] for _, _, d in recorded] == ["steps", "tokens"]


def test_a_request_thread_that_cannot_start_is_a_fault(loop, monkeypatch, caplog):
    def refuse(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(inference.threading.Thread, "start", refuse)
    loop["replies"] = [DONE]
    with pytest.raises(RunawayTripped, match="^fault$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert raised.value.__context__ is None
    assert "Runaway guard: a request thread could not start" in caplog.messages
    assert inference.live_exchanges() == 0 and inference._live == {}


def test_a_late_result_of_an_abandoned_exchange_reaches_no_later_request(loop):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)
    data = json.dumps(_reply(GOOD)).encode()
    late = Response(None, pieces=[data[:9], data[9:]])
    release = threading.Event()
    HELD.append(release)
    late.raw.step = lambda: (clock.__setattr__("now", 1000.0), release.wait(30))
    loop["replies"] = [late]
    with pytest.raises(RunawayTripped, match="^seconds$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    release.set()
    assert _gone() == 0
    # Told to stop, the worker read no further than the read it was in.
    assert late.raw.pieces == [data[9:]]
    loop["replies"] = [DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out == {"content": "done", "tool_calls": []} and loop["ran"] == []


def test_each_read_is_bounded_by_the_time_that_was_left(loop, monkeypatch):
    # A long poll, so the worker reads on past its deadline while it is
    # still waited for.
    monkeypatch.setattr(inference, "_POLL", 5.0)
    guard = Guard({"task_seconds": 10}, clock=Clock(0.0))
    data = json.dumps(DONE).encode()
    slow = iter([0.0, 1.2])

    def step():
        time.sleep(next(slow, 0.0))

    guard.limits = {**guard.limits, "task_seconds": 1}
    loop["replies"] = [Response(None, pieces=[data[:5], data[5:]], step=step)]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    timeouts = loop["responses"][0].raw.connection.sock.timeouts
    assert out["content"] == "done"
    assert 0.5 < timeouts[0] <= 1.0 and timeouts[-1] == 0.001


def test_an_empty_json_reply_is_a_reply_not_a_failed_request(loop):
    # After a refused round a failed request is a stop; an empty reply is not.
    loop["replies"] = [_reply(_fn("nope", {})), {}]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out == {"content": "", "tool_calls": []}


def test_a_guarded_error_status_is_a_failed_request(loop, caplog):
    response = Response(DONE)
    response.status_code = 500
    loop["replies"] = [response]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out == {"content": "", "tool_calls": []}
    assert "Ollama chat_with_tools HTTP 500" in caplog.messages and response.closed


def test_a_worker_that_fails_is_a_failed_request(loop, caplog):
    class NoRaw:
        status_code = 200

        def close(self):
            pass

    loop["replies"] = [NoRaw()]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out == {"content": "", "tool_calls": []}
    assert "Ollama chat_with_tools failed: AttributeError" in caplog.messages


def test_a_guarded_request_asks_for_no_compression(loop):
    loop["replies"] = [DONE, DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["headers"] == [{"Accept-Encoding": "identity"}, None]


@pytest.fixture
def slow_engine(tmp_path, monkeypatch):
    """An engine on 127.0.0.1. /api/tags answers; /api/chat, after reading
    the request, behaves as mode["how"] says, for at most 20 s or until
    mode["end"] is set: header (the status line, then one header byte every
    0.2 s), continue (a 100 Continue every 0.2 s), chunk (chunked, then a
    chunk-size line one digit every 0.2 s), body (headers, then one body
    byte every 0.2 s), stall (headers, then nothing), gzip (a whole reply,
    compressed only when the request asks for gzip)."""
    import socketserver

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    mode = {"how": "body", "end": threading.Event()}

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                self._handle()
            except OSError:
                pass

        def _slowly(self, first, byte):
            self.wfile.write(first)
            self.wfile.flush()
            ends = time.monotonic() + 20
            while time.monotonic() < ends and not mode["end"].is_set():
                time.sleep(0.2)
                self.wfile.write(byte)
                self.wfile.flush()

        def _handle(self):
            line = self.rfile.readline()
            headers = {}
            while True:
                header = self.rfile.readline().strip()
                if not header:
                    break
                name, _, value = header.decode().partition(":")
                headers[name.lower()] = value.strip()
            self.rfile.read(int(headers.get("content-length", 0)))
            if line.startswith(b"GET"):
                body = b'{"models": []}'
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                                 b"Connection: close\r\n\r\n%s" % (len(body), body))  # fmt: skip
                return
            how = mode["how"]
            if how == "header":
                self._slowly(b"HTTP/1.1 200 OK\r\nX-Slow: ", b"a")
            elif how == "continue":
                self._slowly(b"", b"HTTP/1.1 100 Continue\r\n\r\n")
            elif how == "chunk":
                self._slowly(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                             b"0")  # fmt: skip
            elif how == "body":
                self._slowly(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n", b" ")
            elif how == "stall":
                self._slowly(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n", b"")
            elif how == "gzip":
                body = json.dumps(DONE).encode()
                extra = b""
                if "gzip" in headers.get("accept-encoding", ""):
                    import gzip

                    body, extra = gzip.compress(body), b"Content-Encoding: gzip\r\n"
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s"
                                 b"Connection: close\r\n\r\n%s" % (len(body), extra, body))  # fmt: skip

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", mode
    mode["end"].set()
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("how", ["header", "continue", "chunk", "body", "stall"])
def test_a_real_slow_engine_is_cut_at_task_seconds(slow_engine, how):
    url, mode = slow_engine
    mode["how"] = how
    guard = Guard({"task_seconds": 2})
    ran = []
    inference.set_tool_dispatcher(lambda calls: ran.extend(calls) or [])
    started = time.monotonic()
    try:
        with pytest.raises(RunawayTripped, match="^seconds$"):
            OllamaInterface(base_url=url).chat_with_tools("m", [], TOOLS, guard=guard)
    finally:
        inference.set_tool_dispatcher(None)
    assert 1.9 < time.monotonic() - started < 3 and ran == []
    assert 0 <= inference.abandoned_exchanges() <= 1
    # The engine stops: the abandoned exchange ends on its own.
    mode["end"].set()
    assert _gone() == 0


def test_a_real_engine_that_would_compress_answers_plainly(slow_engine):
    url, mode = slow_engine
    mode["how"] = "gzip"
    out = OllamaInterface(base_url=url).chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out["content"] == "done"


def test_a_reply_that_arrives_in_time_is_read_whole(loop):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)
    data = json.dumps(_reply(GOOD)).encode()
    loop["replies"] = [_trickling(clock, data, 0.01), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out["content"] == "done" and len(loop["ran"]) == 1


def test_a_whole_reply_is_taken_though_the_time_ends_as_it_closes(loop, monkeypatch):
    # The loop reads the clock only while it waits: a reply that is complete
    # when the wait ends is taken.
    monkeypatch.setattr(inference, "_POLL", 30.0)
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)
    data = json.dumps(DONE).encode()
    steps = iter([0.0, 901.0])  # the read that finds the end takes the time

    def step():
        clock.now += next(steps, 0.0)

    loop["replies"] = [Response(None, pieces=[data], step=step)]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out["content"] == "done" and clock.now == 901.0
    assert guard.trip is None


def test_a_stream_with_no_read1_is_read_in_the_responses_own_chunks(loop):
    response = Response(DONE)
    response.raw.read1 = 5  # not a method: the response's chunks are read
    loop["replies"] = [response]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out["content"] == "done"


def test_a_reply_too_large_is_a_failed_request(loop, monkeypatch, caplog):
    monkeypatch.setattr(inference, "MAX_REPLY_BYTES", 100)
    guard = _guard()
    big = {"message": {"content": "x" * 200}}
    loop["replies"] = [Response(big, pieces=[json.dumps(big).encode()[i : i + 40]
                                             for i in range(0, 260, 40)])]  # fmt: skip
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out == {"content": "", "tool_calls": []}
    assert "Ollama chat_with_tools reply too large" in caplog.messages
    assert loop["responses"][0].raw.pieces  # not read to the end
    # A reply of exactly the most bytes is read.
    data = json.dumps(DONE).encode()
    monkeypatch.setattr(inference, "MAX_REPLY_BYTES", len(data))
    loop["replies"] = [Response(DONE, pieces=[data[:5], data[5:]])]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=_guard())
    assert out["content"] == "done"


def test_a_request_cut_by_the_time_left_is_a_trip(loop, monkeypatch):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)

    def post(url, json=None, **kwargs):
        loop["timeouts"].append(kwargs.get("timeout"))
        clock.now += kwargs["timeout"]
        raise requests.ReadTimeout("slow")

    clock.now = 880.0
    monkeypatch.setattr(inference.requests, "post", post)
    recorded = []
    with pytest.raises(RunawayTripped, match="^seconds$") as raised:
        _manager(recorded).chat_with_tools("m", [], TOOLS, guard=guard)
    assert loop["timeouts"] == [20.0] and raised.value.count == 900
    assert [a for a, _, _ in recorded] == ["runaway_tripped"]


def test_a_request_that_fails_with_time_left_is_the_empty_answer(loop, monkeypatch):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)

    def post(url, json=None, **kwargs):
        clock.now += 5
        raise requests.ConnectionError("down")

    monkeypatch.setattr(inference.requests, "post", post)
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out == {"content": "", "tool_calls": []} and guard.trip is None


def test_the_dispatcher_is_not_bounded_by_the_guards_clock(loop):
    clock = Clock(0.0)
    guard = Guard({"task_seconds": 900}, clock=clock)
    loop["replies"] = [_reply(GOOD), DONE]

    def dispatcher(calls):
        clock.now += 5000  # a tool that runs far past task_seconds still returns
        return [{"role": "tool", "content": "{}"} for _ in calls]

    inference.set_tool_dispatcher(dispatcher)
    with pytest.raises(RunawayTripped, match="^seconds$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    # The tool ran to its end; the time is checked at the next request.
    assert len(raised.value.tool_calls) == 1 and len(loop["bodies"]) == 1


def test_a_trip_runs_no_call_of_its_round(loop):
    guard = _guard(repeat_calls=2, idle_calls=1000)
    other = _fn("get_weather", {"city": "Rome"})
    loop["replies"] = [_reply(GOOD), _reply(GOOD), _reply(other, GOOD), DONE]
    with pytest.raises(RunawayTripped, match="^repeat$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert [c["function"]["arguments"]["city"] for c in loop["ran"]] == ["Oslo", "Oslo"]
    assert raised.value.trip == Trip("repeat", "repeat_calls", 2, 2)
    assert len(raised.value.tool_calls) == 2 and len(loop["bodies"]) == 3


def test_the_fourth_identical_call_is_not_dispatched(loop):
    guard = _guard()
    loop["replies"] = [_reply(GOOD)] * 4 + [DONE]
    with pytest.raises(RunawayTripped, match="^repeat$"):
        OllamaInterface().chat_with_tools(
            "m", [], TOOLS, max_iterations=10, guard=guard
        )
    assert len(loop["ran"]) == 3


def test_a_changing_result_runs_on_to_the_ceiling(loop):
    guard = _guard(task_tool_calls=6)
    loop["replies"] = [_reply(GOOD)] * 7 + [DONE]
    loop["results"] = [{"state": n} for n in range(10)]
    with pytest.raises(RunawayTripped, match="^tool_calls$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS, max_iterations=10,
                                          max_tool_calls=100, guard=guard)  # fmt: skip
    assert len(loop["ran"]) == 6


def test_three_undeclared_calls_trip(loop):
    guard = _guard()
    undeclared = [_fn(f"tool_{n}", {}) for n in range(3)]
    loop["replies"] = [_reply(*undeclared), DONE]
    with pytest.raises(RunawayTripped, match="^errors$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert raised.value.trip == Trip("errors", "tool_errors", 3, 3)
    assert len(loop["bodies"]) == 1 and loop["ran"] == []


def test_two_undeclared_calls_do_not_trip(loop):
    guard = _guard()
    loop["replies"] = [_reply(_fn("a", {}), _fn("b", {})), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)
    assert out["content"] == "done" and guard.errors == 2 and guard.trip is None


def test_results_marked_as_errors_trip_at_tool_errors(loop):
    guard = _guard(repeat_calls=100)
    calls = [_reply(_fn("get_weather", {"city": "Oslo", "n": n})) for n in range(4)]
    loop["replies"] = [*calls, DONE]
    loop["results"] = [{"error": True, "why": SECRET}] * 4
    with pytest.raises(RunawayTripped, match="^errors$") as raised:
        OllamaInterface().chat_with_tools(
            "m", [], TOOLS, max_iterations=10, guard=guard
        )
    assert len(loop["ran"]) == 3 and len(loop["bodies"]) == 3
    assert raised.value.count == 3


def test_a_call_with_no_result_counts_as_failed(loop):
    guard = _guard(tool_errors=1)

    def dispatcher(calls):
        return []

    inference.set_tool_dispatcher(dispatcher)
    loop["replies"] = [_reply(GOOD), DONE]
    with pytest.raises(RunawayTripped, match="^errors$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=guard)


def test_a_result_is_failed_only_when_its_error_member_is_true():
    assert inference._failed({"error": True})
    for result in [{"error": 1}, {"error": "yes"}, {"ok": True}, [True], "error", None]:
        assert not inference._failed(result)


class Faulty(Guard):
    """A guard whose method named in fail raises, or answers junk."""

    def __init__(self, fail, junk=False, **limits):
        self.fail, self.junk = fail, junk
        super().__init__(limits, clock=Clock())

    def __getattribute__(self, name):
        if name != "fail" and name == object.__getattribute__(self, "fail"):
            if object.__getattribute__(self, "junk"):
                return lambda *args: "junk"

            def broken(*args):
                raise KeyError(SECRET)

            return broken
        return object.__getattribute__(self, name)


@pytest.mark.parametrize("method", ["before_request", "time_left", "after_reply",
                                    "before_round", "after_result", "error"])  # fmt: skip
def test_a_guard_that_fails_stops_the_loop_as_a_fault(loop, method, caplog):
    loop["replies"] = [_reply(_fn("nope", {})), _reply(GOOD), DONE]
    if method == "time_left":  # asked when a request fails
        loop["replies"] = [requests.ConnectionError("down")]
    with pytest.raises(RunawayTripped, match="^fault$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=Faulty(method))
    assert raised.value.trip == rw.FAULT
    assert SECRET not in caplog.text and SECRET not in repr(raised.value)
    assert f"Runaway guard failed: {method} KeyError" in caplog.messages
    # Nothing runs after the guard fails.
    ran = {"before_request": 0, "time_left": 0, "after_reply": 0, "error": 0,
           "before_round": 0, "after_result": 1}[method]  # fmt: skip
    assert len(loop["ran"]) == ran
    # The stop carries the history of what ran.
    assert len(raised.value.tool_calls) == ran
    # The guard's own exception is in no part of the chain.
    assert raised.value.__context__ is None and raised.value.__cause__ is None


@pytest.mark.parametrize("method", ["before_request", "time_left", "before_round"])
def test_a_guard_that_answers_junk_stops_the_loop(loop, method):
    loop["replies"] = [_reply(GOOD), DONE]
    if method == "time_left":  # asked when a request fails
        loop["replies"] = [requests.ConnectionError("down")]
    with pytest.raises(RunawayTripped, match="^fault$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS,
                                          guard=Faulty(method, junk=True))  # fmt: skip
    assert loop["ran"] == []


class Inert:
    """Every name a guard has, none of them callable."""

    before_request = time_left = after_reply = before_round = 5
    after_result = error = 5


class Unaskable:
    def __getattribute__(self, name):
        raise RuntimeError(SECRET)


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize(
    "make",
    [lambda: {"task_steps": 3}, object, lambda: "guard", Hostile, Inert, Unaskable],
    ids=["mapping", "object", "text", "hostile", "inert", "unaskable"],
)
def test_what_is_not_a_guard_is_refused_ahead_of_any_request(loop, named, make):
    junk = make()
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(ValueError, match="^guard must have the methods of"):
        _manager([]).chat_with_tools("m", [], TOOLS, guard=junk, **kwargs)
    with pytest.raises(ValueError, match="^guard must have the methods of"):
        OllamaInterface().chat_with_tools("m", [], TOOLS, guard=junk)
    assert loop["bodies"] == []


@pytest.mark.parametrize("named", [True, False])
def test_a_guard_fault_through_the_manager_is_a_trip_and_an_entry(loop, named):
    recorded = []
    loop["replies"] = [_reply(GOOD), DONE]
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(RunawayTripped, match="^fault$"):
        _manager(recorded).chat_with_tools("m", [], TOOLS, guard=Faulty("before_round"),
                                           **kwargs)  # fmt: skip
    assert recorded == [("runaway_tripped", "-",
                         {"reason": "fault", "limit": "-", "count": 0, "value": 0})]  # fmt: skip


# -- the manager and the audit entry -----------------------------------------------------


def _manager(recorded):
    return inference.InferenceEngineManager(
        audit=lambda action, resource, details: recorded.append(
            (action, resource, details)
        )
    )


@pytest.mark.parametrize("named", [True, False])
def test_a_trip_is_one_audit_entry_and_reaches_the_caller(loop, named):
    recorded = []
    guard = _guard(repeat_calls=2)
    loop["replies"] = [_reply(GOOD)] * 3
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(RunawayTripped) as raised:
        _manager(recorded).chat_with_tools("m", [], TOOLS, guard=guard, **kwargs)
    assert type(raised.value) is RunawayTripped
    assert recorded == [
        ("runaway_tripped", "-",
         {"reason": "repeat", "limit": "repeat_calls", "count": 2, "value": 2}),
    ]  # fmt: skip


def test_a_trip_is_recorded_once_however_often_it_is_raised(loop):
    recorded = []
    manager = _manager(recorded)
    guard = _guard(repeat_calls=2)
    loop["replies"] = [_reply(GOOD)] * 3
    with pytest.raises(RunawayTripped):
        manager.chat_with_tools("m", [], TOOLS, guard=guard)
    second = _manager(recorded)
    for _ in range(5):
        with pytest.raises(RunawayTripped, match="^repeat$"):
            manager.chat_with_tools("m", [], TOOLS, guard=guard)
        with pytest.raises(RunawayTripped, match="^repeat$"):
            second.chat_with_tools(
                "m", [], TOOLS, guard=guard, engine=InferenceEngine.OLLAMA
            )
    # One entry from the first manager, one from the second: each records a
    # trip once.
    assert [a for a, _, _ in recorded] == ["runaway_tripped"] * 2
    assert len(loop["bodies"]) == 3
    # Another guard's trip is its own entry.
    loop["replies"] = [_reply(GOOD)] * 3
    with pytest.raises(RunawayTripped):
        manager.chat_with_tools("m", [], TOOLS, guard=_guard(repeat_calls=2))
    assert len(recorded) == 3


def test_a_fault_before_a_trip_does_not_hide_the_trip(loop):
    recorded = []
    manager = _manager(recorded)
    guard = _guard(repeat_calls=2)
    releases = _hold_on(loop, "http://localhost:11434", inference.MAX_EXCHANGES)
    with pytest.raises(RunawayTripped, match="^fault$"):
        manager.chat_with_tools("m", [], TOOLS, guard=guard)
    assert guard.trip is None
    for release in releases:
        release.set()
    assert _gone() == 0
    loop["replies"] = [_reply(GOOD)] * 3
    with pytest.raises(RunawayTripped, match="^repeat$"):
        manager.chat_with_tools("m", [], TOOLS, guard=guard)
    assert [d["reason"] for _, _, d in recorded] == ["fault", "repeat"]
    with pytest.raises(RunawayTripped, match="^repeat$"):
        manager.chat_with_tools("m", [], TOOLS, guard=guard)
    assert len(recorded) == 2


def test_a_mark_on_the_guard_does_not_stop_the_entry(loop):
    recorded = []
    guard = _guard(repeat_calls=2)
    guard.recorded = True
    loop["replies"] = [_reply(GOOD)] * 3
    with pytest.raises(RunawayTripped):
        _manager(recorded).chat_with_tools("m", [], TOOLS, guard=guard)
    assert [a for a, _, _ in recorded] == ["runaway_tripped"]


def test_the_manager_passes_the_guard_on_only_when_given(loop):
    seen = []

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            seen.append(kwargs)
            return {"content": "", "tool_calls": []}

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    guard = _guard()
    manager.chat_with_tools("m", [], TOOLS)
    manager.chat_with_tools("m", [], TOOLS, guard=guard)
    manager.chat_with_tools("m", [], TOOLS, engine=InferenceEngine.OLLAMA, guard=guard)
    assert "guard" not in seen[0]
    assert seen[1]["guard"] is guard and seen[2]["guard"] is guard


@pytest.mark.parametrize("module", ["inference.runaway", rw.CANONICAL_MODULE])
@pytest.mark.parametrize("named", [True, False])
def test_a_trip_from_another_copy_is_recorded_and_not_rewrapped(loop, module, named):
    class RunawayTripped(RuntimeError):  # what the other copy defines
        reason, limit, count, value = "seconds", "task_seconds", 900, 900

    RunawayTripped.__module__ = module

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise RunawayTripped("seconds")

    recorded = []
    manager = _manager(recorded)
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(RunawayTripped, match="^seconds$"):
        manager.chat_with_tools("m", [], TOOLS, **kwargs)
    assert recorded == [("runaway_tripped", "-", {"reason": "seconds",
                         "limit": "task_seconds", "count": 900, "value": 900})]  # fmt: skip


@pytest.mark.parametrize("named", [True, False])
def test_a_subclass_of_the_trip_is_recorded_and_passed_on(loop, named):
    class Held(RunawayTripped):
        pass

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise Held(Trip("steps", "task_steps", 26, 25))

    recorded = []
    manager = _manager(recorded)
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(Held):
        manager.chat_with_tools("m", [], TOOLS, **kwargs)
    assert [d["count"] for _, _, d in recorded] == [26]


def test_a_class_of_that_name_from_another_module_is_not_a_trip(loop):
    class RunawayTripped(RuntimeError):  # an application's own class
        reason = "seconds"

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise RunawayTripped("seconds")

    recorded = []
    manager = _manager(recorded)
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(RuntimeError, match="No available inference engine"):
        manager.chat_with_tools("m", [], TOOLS)
    assert recorded == []
    with pytest.raises(RunawayTripped):
        manager.chat_with_tools("m", [], TOOLS, engine=InferenceEngine.OLLAMA)
    assert recorded == []


def test_another_class_from_the_runaway_module_is_not_a_trip(loop):
    class Other(RuntimeError):
        reason = "seconds"

    Other.__module__ = rw.CANONICAL_MODULE

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise Other("seconds")

    recorded = []
    manager = _manager(recorded)
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(RuntimeError, match="No available inference engine"):
        manager.chat_with_tools("m", [], TOOLS)
    assert recorded == []


def test_a_trip_with_hostile_fields_is_recorded_as_fixed_words(loop):
    class RunawayTripped(RuntimeError):
        reason, limit, count, value = SECRET, SECRET, SECRET, 2.5

    RunawayTripped.__module__ = rw.CANONICAL_MODULE

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise RunawayTripped("x")

    recorded = []
    manager = _manager(recorded)
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(RunawayTripped):
        manager.chat_with_tools("m", [], TOOLS)
    assert recorded == [("runaway_tripped", "-", {"reason": "fault",
                         "limit": "-", "count": 0, "value": 0})]  # fmt: skip


def test_a_failing_audit_hook_leaves_the_trip_raised(loop, caplog):
    def hook(action, resource, details):
        raise OSError("disk full")

    loop["replies"] = [_reply(GOOD)] * 3
    manager = inference.InferenceEngineManager(audit=hook)
    with pytest.raises(RunawayTripped):
        manager.chat_with_tools("m", [], TOOLS, guard=_guard(repeat_calls=2))
    assert "runaway_tripped could not be recorded" in caplog.messages


def test_no_name_argument_result_or_text_reaches_an_entry_a_line_or_the_error(
    loop, caplog
):
    caplog.set_level(logging.DEBUG)
    tools = TOOLS + [{"type": "function", "function": {"name": SECRET + "_tool"}}]
    call = _fn(SECRET + "_tool", {})
    loop["replies"] = [{"message": {"content": SECRET, "tool_calls": [call]}}] * 4
    loop["results"] = [{"secret": SECRET}] * 4
    recorded = []
    with pytest.raises(RunawayTripped) as raised:
        _manager(recorded).chat_with_tools("m", [], tools, max_iterations=10,
                                           guard=_guard(repeat_calls=2))  # fmt: skip
    assert [a for a, _, _ in recorded] == ["runaway_tripped"]
    assert SECRET not in repr(recorded)
    assert SECRET not in caplog.text
    assert SECRET not in str(raised.value) and SECRET not in repr(raised.value)
    assert SECRET not in repr(raised.value.trip)
    logged = [r for r in caplog.records if r.getMessage().startswith("Runaway guard")]
    assert [(r.levelname, r.getMessage()) for r in logged] == [
        (
            "WARNING",
            "Runaway guard tripped: reason=repeat limit=repeat_calls count=2 value=2",
        )
    ]


def test_the_kernels_manager_records_the_trip_in_the_chain(loop, tmp_path, monkeypatch):
    from core.kernel import NSBOSKernel

    data = tmp_path / "data"
    (data / "sovereign" / "keys").mkdir(parents=True)
    master = data / "sovereign" / "keys" / "master.key"
    master.write_bytes(Fernet.generate_key())
    master.chmod(0o600)
    monkeypatch.delenv("NGARI_REQUIRE_SIGNED_MODELS", raising=False)
    kernel = NSBOSKernel(data_dir=str(data))
    manager = kernel.inference_manager()
    assert type(manager).__module__ == "inference"
    import inference as flat  # the kernel put core/kernel on sys.path

    loop["replies"] = [_reply(_fn("get_weather", {"city": SECRET}))] * 3
    # The kernel's copy of the package has a dispatcher setting of its own.
    flat.set_tool_dispatcher(
        lambda calls: [{"role": "tool", "content": "{}"}] * len(calls)
    )
    try:
        manager.chat_with_tools("m", [], TOOLS, guard=_guard(repeat_calls=2))
    except inference.RunawayTripped as stop:
        assert stop.reason == "repeat" and len(stop.tool_calls) == 2
    else:
        raise AssertionError("no trip")
    finally:
        flat.set_tool_dispatcher(None)

    assert flat.RunawayTripped is inference.RunawayTripped
    assert flat.runaway is rw
    entries = [json.loads(line)
               for line in kernel.data_plane.audit_log.read_text().splitlines()]  # fmt: skip
    tripped = [e for e in entries if e["action"] == "runaway_tripped"]
    assert len(tripped) == 1
    assert tripped[0]["actor"] == "kernel" and tripped[0]["resource"] == "-"
    assert tripped[0]["details"] == {
        "reason": "repeat", "limit": "repeat_calls", "count": 2, "value": 2
    }  # fmt: skip
    assert kernel.audited_actions["runaway_tripped"] == 1
    assert SECRET not in kernel.data_plane.audit_log.read_text()
    assert kernel.data_plane.verify_audit_integrity()


# -- one class under both names ----------------------------------------------------------


@pytest.mark.parametrize("first", ["inference", "core.kernel.inference"])
def test_the_trip_is_one_class_whichever_name_loads_first(first):
    import subprocess
    import sys

    code = (
        "import importlib, sys\n"
        f"sys.path.insert(0, {str(ROOT / 'core' / 'kernel')!r})\n"
        f"a = importlib.import_module({first!r})\n"
        "other = 'core.kernel.inference' if a.__name__ == 'inference' else 'inference'\n"
        "b = importlib.import_module(other)\n"
        "assert a is not b\n"
        "assert a.RunawayTripped is b.RunawayTripped and a.Guard is b.Guard\n"
        "assert a.runaway is b.runaway\n"
        "print('one class')\n"
    )
    run = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
        timeout=120, check=False,
    )  # fmt: skip
    assert run.stdout.strip() == "one class", run.stderr[-800:]


def _load_package(name, sys_modules_extra=(), drop=()):
    """Execute this package's __init__ under name, with sys.modules restored
    after; returns the module."""
    import importlib.util
    import sys

    path = Path(inference.__file__)
    saved = dict(sys.modules)
    try:
        for key in [n for n in sys.modules if n.split(".")[0] in ("inference", name)]:
            del sys.modules[key]
        for key in drop:
            sys.modules.pop(key, None)
        sys.modules.update(dict(sys_modules_extra))
        spec = importlib.util.spec_from_file_location(
            name, path, submodule_search_locations=[str(path.parent)]
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        sys.modules.clear()
        sys.modules.update(saved)
    return module


def test_the_runaway_module_is_shared_from_this_package_only():
    import types

    assert _load_package("inference", [(rw.CANONICAL_MODULE, rw)]).runaway is rw
    stranger = types.ModuleType(rw.CANONICAL_MODULE)
    stranger.__file__ = "/elsewhere/runaway.py"
    stranger.RunawayTripped = RunawayTripped
    module = _load_package("inference", [(rw.CANONICAL_MODULE, stranger)])
    assert module.runaway is not stranger and module.runaway is not rw
    assert Path(module.runaway.__file__) == Path(rw.__file__)
    half = types.ModuleType(rw.CANONICAL_MODULE)
    half.__file__ = rw.__file__
    assert _load_package("inference", [(rw.CANONICAL_MODULE, half)]).runaway is not half
    assert _load_package("inference", drop=[rw.CANONICAL_MODULE]).runaway is not rw
    third = _load_package("third_copy")
    assert third.runaway is not rw and third.RunawayTripped is not RunawayTripped
    assert third.RunawayTripped.__module__ == rw.CANONICAL_MODULE


def test_the_shared_module_is_matched_by_its_own_name():
    import types

    here = str(Path(inference.__file__).parent)
    module = types.ModuleType("m")
    module.__file__ = here + "/runaway.py"
    assert inference._same_module(module, "runaway") is True
    assert inference._same_module(module, "schema_check") is False
    module.__file__ = here + "/schema_check.py"
    assert inference._same_module(module, "runaway") is False


# -- the pages ---------------------------------------------------------------------------

PAGE = " ".join((ROOT / "docs" / "RUNAWAY.md").read_text().split())


def test_the_page_states_each_limit_its_default_and_range():
    for key, (least, most) in rw.TASK_LIMITS.items():
        row = f"| `{key}` | "
        line = next(line for line in (ROOT / "docs" / "RUNAWAY.md").read_text()
                    .splitlines() if line.startswith(row))  # fmt: skip
        cells = [c.strip() for c in line.strip("|").split("|")]
        assert cells[2] == f"{rw.TASK_DEFAULTS[key]:,}", key
        assert cells[3] == f"{least:,} to {most:,}", key


def test_the_page_states_the_reasons_and_the_constants():
    for reason, limit in rw.REASONS.items():
        assert f"`{reason}` | `{limit}`" in PAGE
    assert f"min({rw.MAX_TIMEOUT}, seconds left)" in PAGE
    assert f"{rw.MAX_PAIRS:,} pairs" in PAGE
    assert rw.MAX_DIGEST_CHARS == 4 * 1024 * 1024 and "4 MiB" in PAGE
    assert f"at most {rw.MAX_DIGEST_NODES:,} values" in PAGE
    assert f"{inference.GUARDED_REPLY_TOKENS:,} output tokens" in PAGE
    assert "it does not make a model right" in PAGE
    assert inference.MAX_REPLY_BYTES == 32 * 1024 * 1024 and "at most 32 MiB" in PAGE
    named = ", ".join(f"`{m}`" for m in rw.METHODS[:-1]) + f" and `{rw.METHODS[-1]}`"
    assert f"({named})" in PAGE
    assert "a tool that never returns holds the loop" in PAGE
    assert inference.MAX_EXCHANGES == 8 and inference.MAX_EXCHANGES_IN_ALL == 32
    assert "at most 8 with one engine and 32 in the process" in PAGE
    assert "to within one poll (0.05 s)" in PAGE
    assert inference._POLL == 0.05 and "every 0.05 s" in PAGE
    assert "`Accept-Encoding: identity`" in PAGE and "urllib3 2.8.0" in PAGE
    lock = (ROOT / "core" / "kernel" / "requirements.txt").read_text()
    assert "\nurllib3==2.8.0 " in lock
    assert "identical calls in one reply count as identical results" in PAGE
    for unseen in ("a timestamp", "results that always differ", "semantic repetition"):
        assert unseen in PAGE.lower()


def test_the_audit_page_lists_the_entry_with_its_details():
    audit = (ROOT / "docs" / "AUDIT_LOG.md").read_text()
    section = audit.split("## Tool call entries", 1)[1].split("\n## ", 1)[0]
    assert (
        "| `runaway_tripped` | the task id, or `-` | `reason`, `limit`, `count`, "
        "`value`, `trip`, `agent` |" in section
    )
    text = " ".join(section.split())
    assert all(f"`{reason}`" in text for reason in rw.REASONS)


@pytest.mark.parametrize("path", ["core.kernel.inference", "inference"])
def test_the_dispatcher_set_through_either_import_reaches_the_kernels_manager(
    loop, tmp_path, monkeypatch, path
):
    import importlib

    from core.kernel import NSBOSKernel

    data = tmp_path / "data"
    (data / "sovereign" / "keys").mkdir(parents=True)
    master = data / "sovereign" / "keys" / "master.key"
    master.write_bytes(Fernet.generate_key())
    master.chmod(0o600)
    monkeypatch.delenv("NGARI_REQUIRE_SIGNED_MODELS", raising=False)
    manager = NSBOSKernel(data_dir=str(data)).inference_manager()
    assert type(manager).__module__ == "inference"
    ran = []

    def dispatcher(calls):
        ran.extend(calls)
        return [{"role": "tool", "content": "{}"} for _ in calls]

    loop["replies"] = [
        _reply(_fn("get_weather", {"city": f"city{n}"})) for n in range(6)
    ]
    importlib.import_module(path).set_tool_dispatcher(dispatcher)
    try:
        with pytest.raises(RunawayTripped) as raised:
            manager.chat_with_tools("m", [], TOOLS, guard=_guard(task_steps=2))
    finally:
        importlib.import_module(path).set_tool_dispatcher(None)
    assert raised.value.trip.limit == "task_steps"
    assert len(loop["bodies"]) == 2 and len(ran) == 2


def test_a_kernel_built_by_an_application_does_not_take_the_instance_lock(
    tmp_path, monkeypatch
):
    """docs/RUNAWAY.md tells the application's author to stop a running
    `python -m core.kernel` first: only main() takes kernel.lock."""
    from core.kernel import NSBOSKernel, _hold_instance_lock

    data = tmp_path / "data"
    (data / "sovereign" / "keys").mkdir(parents=True)
    master = data / "sovereign" / "keys" / "master.key"
    master.write_bytes(Fernet.generate_key())
    master.chmod(0o600)
    monkeypatch.delenv("NGARI_REQUIRE_SIGNED_MODELS", raising=False)
    held = _hold_instance_lock(data)
    assert held is not None
    try:
        kernel = NSBOSKernel(data_dir=str(data))  # builds beside a running kernel
        kernel.start()
        kernel.stop()
        assert _hold_instance_lock(data) is None  # still the first holder's
        assert (data / "kernel.lock").read_text().strip() == str(os.getpid())
    finally:
        held.close()


# -- a pause between the rounds of a running loop ----------------------------------------


class _Paused(Exception):
    pass


def _pausable(loop):
    """A manager whose paused hook refuses once the test sets state['on'], and
    a dispatcher that sets it after the first round runs."""
    state = {"on": False, "asked": []}

    def paused(task_id):
        state["asked"].append(task_id)
        if state["on"]:
            raise _Paused("paused")

    def dispatcher(calls):
        loop["ran"].extend(calls)
        state["on"] = state["on"] or state.get("pause_after", True)
        return [{"role": "tool", "content": json.dumps({"ok": True})} for _ in calls]

    inference.set_tool_dispatcher(dispatcher)
    return inference.InferenceEngineManager(paused=paused), state


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("guarded", [True, False])
def test_a_pause_stops_a_running_loop_at_its_next_round(loop, named, guarded):
    manager, state = _pausable(loop)
    loop["replies"] = [_reply(GOOD), _reply(GOOD), DONE]
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    if guarded:
        kwargs["guard"] = _guard()
    token = rw.TASK_SCOPE.set(("task-1", None))
    try:
        with pytest.raises(_Paused, match="^paused$"):
            manager.chat_with_tools("m", [], TOOLS, max_iterations=5, **kwargs)
    finally:
        rw.TASK_SCOPE.reset(token)
    # One request went out; the round after the pause sent nothing.
    assert len(loop["bodies"]) == 1 and len(loop["ran"]) == 1
    # Entry, then each round: the loop top, a guarded request after its turn,
    # and the reply before its tools run.
    assert state["asked"] == ["task-1"] * (4 + guarded)


@pytest.mark.parametrize("named", [True, False])
def test_a_pause_ends_a_loop_as_a_call_refused_at_entry_ends(loop, named):
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    outcomes = []
    for at_entry in (True, False):
        manager, state = _pausable(loop)
        state["on"] = at_entry
        loop["replies"] = [_reply(GOOD), DONE]
        loop["bodies"].clear()
        token = rw.TASK_SCOPE.set(("task-1", None))
        try:
            with pytest.raises(_Paused) as raised:
                manager.chat_with_tools("m", [], TOOLS, **kwargs)
        finally:
            rw.TASK_SCOPE.reset(token)
        outcomes.append((type(raised.value), raised.value.args))
    assert outcomes[0] == outcomes[1]


def test_a_loop_of_an_agent_that_is_not_paused_runs_to_its_end(loop):
    manager, state = _pausable(loop)
    state["pause_after"] = False
    loop["replies"] = [_reply(GOOD), _reply(GOOD), DONE]
    token = rw.TASK_SCOPE.set(("task-1", None))
    try:
        out = manager.chat_with_tools("m", [], TOOLS, max_iterations=5)
    finally:
        rw.TASK_SCOPE.reset(token)
    assert out["content"] == "done" and len(out["tool_calls"]) == 2
    assert len(loop["bodies"]) == 3 and len(loop["ran"]) == 2


def test_a_loop_outside_a_task_asks_no_one(loop):
    manager, state = _pausable(loop)
    loop["replies"] = [_reply(GOOD), DONE]
    assert manager.chat_with_tools("m", [], TOOLS)["content"] == "done"
    assert state["asked"] == []
