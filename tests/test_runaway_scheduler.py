"""The runaway guard in the task scheduler: a task the scheduler runs is held
to its agent's task limits with no guard passed, its counters are kept in
tasks.json before each model request and survive a restart, a trip holds the
task, and create_task refuses a delegation too deep and tasks past
tasks_per_day."""

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from test_agent_manifest_v2 import _sponsor, site  # noqa: F401 - fixture used below
from test_runaway import (  # noqa: F401
    DONE,
    GOOD,
    SECRET,
    TOOLS,
    Clock,
    _fn,
    _reply,
    loop,
)

from core.kernel import inference
from core.kernel.agent_runtime import (
    DELEGATION_TOO_DEEP,
    MAX_DELEGATION,
    TASK_REFUSED,
    TASKS_PER_DAY,
    KernelRefusal,
    Task,
    TaskScheduler,
    TaskStatus,
)
from core.kernel.inference import runaway as rw
from core.kernel.inference.runaway import Guard, RunawayTripped

ROOT = Path(__file__).resolve().parent.parent


class Killed(BaseException):
    """The process stopped where nothing in the kernel catches it."""


@pytest.fixture
def engine(loop):  # noqa: F811 - the imported fixture
    """Ollama on loopback with the replies a test sets (test_runaway.loop)."""
    return loop


def _manager(recorded):
    return inference.InferenceEngineManager(
        audit=lambda action, resource, details: recorded.append(
            (action, resource, details)
        )
    )


def _calls(n, start=0):
    """n replies, each one call with arguments of its own, and a few tokens."""
    return [
        _reply(_fn("get_weather", {"city": f"c{i}"}), prompt_eval_count=1, eval_count=1)
        for i in range(start, start + n)
    ]


def _scheduler(path, limits=None, **hooks):
    return TaskScheduler(str(path), limits=(lambda agent: dict(limits or {})), **hooks)


def _chatting(manager, **kwargs):
    """A handler that runs the tool loop through manager with no guard."""

    def handler(payload):
        return manager.chat_with_tools("m", [], TOOLS, max_iterations=1000, **kwargs)

    return handler


def _run(scheduler, task_id):
    return asyncio.run(scheduler.execute_task(scheduler.tasks[task_id]))


def _saved(path):
    return json.loads((path / "tasks.json").read_text())


# -- snapshot and restore ----------------------------------------------------------------


def test_a_snapshot_counts_a_reservation_in_full():
    clock = Clock()
    guard = Guard({"task_seconds": 900}, clock=clock)
    assert guard.snapshot() == {
        "steps": 0,
        "tool_calls": 0,
        "tokens": 0,
        "seconds": 0.0,
    }
    clock.now += 10
    timeout = guard.before_request(100, 1000)
    assert timeout == 300.0
    # Before the reply: the step, its whole reservation and its timeout.
    assert guard.snapshot() == {
        "steps": 1, "tool_calls": 0, "tokens": 1050, "seconds": 310.0,
    }  # fmt: skip
    clock.now += 2
    guard.after_reply(10, 20, 0)
    assert guard.snapshot() == {
        "steps": 1,
        "tool_calls": 0,
        "tokens": 30,
        "seconds": 12.0,
    }
    assert guard.before_round([("a", {})]) is None
    assert guard.snapshot()["tool_calls"] == 1


def test_a_restored_guard_keeps_the_counters_and_the_ceiling():
    clock = Clock()
    first = Guard({"task_steps": 3}, clock=clock)
    for _ in range(2):
        first.before_request(0, 10)
        first.after_reply(1, 1, 0)
    clock.now += 50
    kept = json.loads(json.dumps(first.snapshot()))
    again = Guard({"task_steps": 3}, clock=Clock(5.0))
    again.restore(kept)
    assert again.snapshot() == kept and again.elapsed() == 50.0
    assert isinstance(again.before_request(0, 10), float)
    assert again.before_request(0, 10).reason == "steps"


def test_a_restore_never_gives_budget_back():
    guard = Guard(clock=Clock())
    for _ in range(4):
        guard.before_request(0, 10)
    guard.after_reply(100, 100, 0)
    assert guard.before_round([("a", {}), ("b", {})]) is None
    before = guard.snapshot()
    guard.restore({"steps": 1, "tool_calls": 0, "tokens": 0, "seconds": 0})
    assert guard.snapshot() == before
    guard.restore({"steps": 9, "tool_calls": 7, "tokens": 5000, "seconds": 30.5})
    assert guard.snapshot() == {
        "steps": 9, "tool_calls": 7, "tokens": 5000, "seconds": 30.5,
    }  # fmt: skip


def test_restored_seconds_count_toward_task_seconds():
    clock = Clock()
    guard = Guard({"task_seconds": 900}, clock=clock)
    guard.restore({"steps": 0, "tool_calls": 0, "tokens": 0, "seconds": 899.5})
    assert guard.time_left() == 0.5
    clock.now += 1
    assert guard.time_left().reason == "seconds"


GOOD_COUNTERS = {"steps": 1, "tool_calls": 2, "tokens": 3, "seconds": 4.0}


@pytest.mark.parametrize(
    "junk",
    [
        None, [], "x", {}, {**GOOD_COUNTERS, "extra": 0},
        {k: v for k, v in GOOD_COUNTERS.items() if k != "tokens"},
        {**GOOD_COUNTERS, "steps": -1}, {**GOOD_COUNTERS, "steps": True},
        {**GOOD_COUNTERS, "steps": 1.0}, {**GOOD_COUNTERS, "tokens": "3"},
        {**GOOD_COUNTERS, "tool_calls": rw.MAX_COUNT + 1},
        {**GOOD_COUNTERS, "seconds": float("nan")},
        {**GOOD_COUNTERS, "seconds": float("inf")},
        {**GOOD_COUNTERS, "seconds": -0.5}, {**GOOD_COUNTERS, "seconds": False},
        {**GOOD_COUNTERS, "seconds": float(rw.MAX_COUNT) * 2},
        {**GOOD_COUNTERS, "seconds": None},
    ],
)  # fmt: skip
def test_counters_that_do_not_read_are_refused_and_change_nothing(junk):
    guard = Guard(clock=Clock())
    guard.before_request(0, 10)
    before = guard.snapshot()
    with pytest.raises(ValueError, match="^the counters do not read$"):
        guard.restore(junk)
    assert guard.snapshot() == before
    guard.restore(GOOD_COUNTERS)  # the good ones are taken
    assert guard.snapshot()["tool_calls"] == 2


def test_a_tripped_guard_takes_up_nothing():
    guard = Guard({"task_steps": 1}, clock=Clock())
    guard.before_request(0, 10)
    assert guard.before_request(0, 10).reason == "steps"
    guard.restore({"steps": 50, "tool_calls": 50, "tokens": 50, "seconds": 50})
    assert guard.steps == 1 and guard.tool_calls == 0


# -- a task held at its ceilings ---------------------------------------------------------


def test_a_task_is_held_at_task_steps_and_not_failed(engine, tmp_path, caplog):
    recorded = []
    scheduler = _scheduler(tmp_path, {"task_steps": 5})
    scheduler.register_handler("work", _chatting(_manager(recorded)))
    engine["replies"] = _calls(20)
    task_id = scheduler.create_task("agent-1", "work", {})
    with caplog.at_level(logging.WARNING):
        assert _run(scheduler, task_id) is None
    task = scheduler.tasks[task_id]
    assert len(engine["bodies"]) == 5  # the sixth request is not sent
    assert task.status == TaskStatus.HELD.value == "held"
    assert task.held == {
        "reason": "steps",
        "limit": "task_steps",
        "count": 6,
        "value": 5,
    }
    assert task.error is None and task.result is None and task.completed_at is None
    assert task.counters["steps"] == 5 and task.counters["tool_calls"] == 5
    saved = _saved(tmp_path)[task_id]
    assert saved["status"] == "held" and saved["held"] == task.held
    # One entry for the trip, with the task's id, written by the manager.
    assert recorded == [
        ("runaway_tripped", task_id,
         {"reason": "steps", "limit": "task_steps", "count": 6, "value": 5}),
    ]  # fmt: skip
    assert "held: reason=steps limit=task_steps count=6 value=5" in caplog.text


def test_a_task_is_held_at_task_tool_calls(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_tool_calls": 3})
    scheduler.register_handler("work", _chatting(_manager([])))
    two = [
        _reply(
            _fn("get_weather", {"city": f"a{i}"}), _fn("get_weather", {"city": f"b{i}"})
        )
        for i in range(5)
    ]
    engine["replies"] = two
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert len(engine["ran"]) == 2 and task.status == "held"
    assert task.held == {
        "reason": "tool_calls", "limit": "task_tool_calls", "count": 4, "value": 3,
    }  # fmt: skip


def test_a_task_is_held_at_task_tokens_from_the_engines_counts(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_tokens": 20_000})
    scheduler.register_handler("work", _chatting(_manager([])))
    first = _reply(GOOD, prompt_eval_count=10_000, eval_count=5_000)
    engine["replies"] = [first, *_calls(5)]
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert len(engine["bodies"]) == 1 and task.status == "held"
    assert task.held["reason"] == "tokens" and task.held["value"] == 20_000
    assert task.counters["tokens"] == 15_000


def test_a_task_is_held_at_task_seconds_on_the_injected_clock(engine, tmp_path):
    clock = Clock()
    scheduler = _scheduler(tmp_path, {"task_seconds": 60}, clock=clock)
    manager = _manager([])

    def handler(payload):
        def slow(calls):
            clock.now += 61  # the tools take longer than the task may
            return [{"role": "tool", "content": "{}"}] * len(calls)

        inference.set_tool_dispatcher(slow)
        return manager.chat_with_tools("m", [], TOOLS, max_iterations=10)

    scheduler.register_handler("work", handler)
    engine["replies"] = _calls(5)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert len(engine["bodies"]) == 1 and task.status == "held"
    assert task.held == {"reason": "seconds", "limit": "task_seconds", "count": 61,
                         "value": 60}  # fmt: skip
    assert task.counters["seconds"] == 61.0


def test_a_task_is_held_at_the_fourth_identical_call(engine, tmp_path):
    scheduler = _scheduler(tmp_path)
    scheduler.register_handler("work", _chatting(_manager([])))
    engine["replies"] = [_reply(GOOD)] * 6
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert len(engine["ran"]) == 3  # the spy dispatcher ran three, not the fourth
    assert task.held == {"reason": "repeat", "limit": "repeat_calls", "count": 3,
                         "value": 3}  # fmt: skip


def test_a_trip_the_handler_catches_still_holds_the_task(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 1})
    manager = _manager([])

    def handler(payload):
        try:
            manager.chat_with_tools("m", [], TOOLS)
        except RunawayTripped:
            return "carried on"

    scheduler.register_handler("work", handler)
    engine["replies"] = _calls(3)
    task_id = scheduler.create_task("agent-1", "work", {})
    assert _run(scheduler, task_id) is None
    task = scheduler.tasks[task_id]
    assert task.status == "held" and task.result is None
    assert task.held["reason"] == "steps"


def test_a_trip_from_another_class_of_that_name_and_module_holds_the_task(tmp_path):
    scheduler = _scheduler(tmp_path)

    Copy = type("RunawayTripped", (RuntimeError,), {"__module__": "inference.runaway"})

    def handler(payload):
        stop = Copy("repeat")
        stop.reason, stop.limit, stop.count, stop.value = "repeat", "repeat_calls", 3, 3
        raise stop

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert scheduler.tasks[task_id].held == {
        "reason": "repeat", "limit": "repeat_calls", "count": 3, "value": 3,
    }  # fmt: skip


@pytest.mark.parametrize(
    "module,reason",
    [("elsewhere", True), ("inference.runaway", False)],
)
def test_an_error_that_only_looks_like_a_trip_fails_the_task(tmp_path, module, reason):
    scheduler = _scheduler(tmp_path)
    Other = type("RunawayTripped", (RuntimeError,), {"__module__": module})

    def handler(payload):
        stop = Other("x")
        if reason:
            stop.reason = "repeat"
        raise stop

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert task.status == "error" and task.held is None


def test_a_trip_with_hostile_fields_is_held_as_fixed_words(tmp_path):
    scheduler = _scheduler(tmp_path)

    def handler(payload):
        stop = RunawayTripped(rw.Trip("repeat", "x", 1, 1))
        stop.reason, stop.limit, stop.count = SECRET, SECRET, SECRET
        raise stop

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert scheduler.tasks[task_id].held == {
        "reason": "fault", "limit": "-", "count": 0, "value": 0,
    }  # fmt: skip
    assert SECRET not in (tmp_path / "tasks.json").read_text()


def test_nothing_of_a_call_reaches_the_task_the_entries_the_log_or_the_error(
    engine, tmp_path, caplog
):
    recorded = []
    scheduler = _scheduler(tmp_path)
    scheduler.register_handler("work", _chatting(_manager(recorded)))
    engine["replies"] = [_reply(_fn("get_weather", {"city": SECRET}))] * 5
    engine["results"] = [{"secret": SECRET}] * 5
    task_id = scheduler.create_task("agent-1", "work", {})
    with caplog.at_level(logging.DEBUG):
        _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert task.status == "held"
    assert SECRET not in (tmp_path / "tasks.json").read_text()
    assert SECRET not in repr(recorded) and SECRET not in caplog.text
    assert "get_weather" not in json.dumps(task.held)
    assert task.error is None and task.result is None


# -- the guard in the scope ---------------------------------------------------------------


def test_outside_a_task_nothing_is_guarded(engine):
    engine["replies"] = [_reply(GOOD), DONE]
    assert inference._in_task() is None and rw.TASK_SCOPE.get() is None
    _manager([]).chat_with_tools("m", [], TOOLS)
    assert all("options" not in body for body in engine["bodies"])  # unguarded


def test_an_explicit_guard_wins_over_the_tasks(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 5})
    manager = _manager([])
    own = Guard({"task_steps": 1, "repeat_calls": 100})
    scheduler.register_handler(
        "work", lambda p: manager.chat_with_tools("m", [], TOOLS, guard=own)
    )
    engine["replies"] = _calls(5)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert own.steps == 1 and len(engine["bodies"]) == 1
    assert task.held["value"] == 1  # the given guard's trip
    assert task.counters["steps"] == 0  # the task's own guard spent nothing


def test_the_scope_is_reset_after_the_handler_and_on_an_error(tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 7})
    seen = []

    def look(payload):
        task_id, guard = inference._in_task()
        seen.append((task_id, guard.guard.limits["task_steps"], guard))
        if payload.get("fail"):
            raise ValueError(SECRET)
        return 1

    scheduler.register_handler("look", look)
    one = scheduler.create_task("agent-1", "look", {"fail": True})
    two = scheduler.create_task("agent-1", "look", {})
    _run(scheduler, one)
    assert rw.TASK_SCOPE.get() is None and inference._in_task() is None
    _run(scheduler, two)
    assert rw.TASK_SCOPE.get() is None
    assert [s[:2] for s in seen] == [(one, 7), (two, 7)]
    assert seen[0][2] is not seen[1][2]
    assert scheduler.tasks[one].status == "error"
    assert scheduler.tasks[one].error == "ValueError"
    assert scheduler.tasks[two].status == "completed"


def test_the_scope_follows_the_task_into_a_thread_with_its_context(tmp_path):
    scheduler = _scheduler(tmp_path)
    seen = []

    async def handler(payload):
        await asyncio.to_thread(lambda: seen.append(inference._in_task()[0]))

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert seen == [task_id]


def test_two_tasks_at_once_have_a_guard_each(engine, tmp_path):
    limits = {"a": {"task_steps": 1}, "b": {"task_steps": 3}}
    scheduler = TaskScheduler(str(tmp_path), limits=lambda agent: limits[agent])
    manager = _manager([])
    started = []

    async def handler(payload):
        started.append(payload["n"])
        while len(started) < 2:  # both are running before either asks
            await asyncio.sleep(0.01)
        await asyncio.to_thread(
            manager.chat_with_tools, "m", [], TOOLS, max_iterations=100
        )

    scheduler.register_handler("work", handler)
    engine["replies"] = _calls(50)
    a = scheduler.create_task("a", "work", {"n": 1})
    b = scheduler.create_task("b", "work", {"n": 2})

    async def both():
        await asyncio.wait_for(
            asyncio.gather(
                scheduler.execute_task(scheduler.tasks[a]),
                scheduler.execute_task(scheduler.tasks[b]),
            ),
            120,
        )

    asyncio.run(both())
    held_a, held_b = scheduler.tasks[a], scheduler.tasks[b]
    assert held_a.held["value"] == 1 and held_a.counters["steps"] == 1
    assert held_b.held["value"] == 3 and held_b.counters["steps"] == 3
    assert len(engine["bodies"]) == 4
    saved = _saved(tmp_path)
    assert saved[a]["counters"]["steps"] == 1 and saved[b]["counters"]["steps"] == 3


def test_limits_that_cannot_be_had_refuse_the_task(tmp_path, caplog):
    ran = []
    for limits in (
        lambda agent: (_ for _ in ()).throw(OSError(SECRET)),
        lambda agent: {"task_steps": 0},
        lambda agent: {"tokens_per_day": 5},
        lambda agent: "junk",
    ):
        scheduler = TaskScheduler(str(tmp_path / str(len(ran))), limits=limits)
        scheduler.register_handler("work", lambda p: ran.append(p))
        task_id = scheduler.create_task("agent-1", "work", {})
        with caplog.at_level(logging.ERROR):
            assert _run(scheduler, task_id) is None
        task = scheduler.tasks[task_id]
        assert task.status == "error" and task.error == TASK_REFUSED
        ran.append(None)
    assert ran == [None] * 4  # no handler ran
    assert SECRET not in caplog.text


def test_a_scheduler_built_alone_uses_the_kernel_defaults(engine, tmp_path):
    scheduler = TaskScheduler(str(tmp_path))
    scheduler.register_handler("work", _chatting(_manager([]), max_tool_calls=100))
    engine["replies"] = _calls(40)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert len(engine["bodies"]) == rw.TASK_DEFAULTS["task_steps"] == 25
    assert task.held["value"] == 25


# -- counters across a restart ------------------------------------------------------------


def test_counters_are_saved_before_each_request(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 3})
    engine["replies"] = _calls(5)
    scheduler.register_handler("work", _chatting(_manager([])))
    task_id = scheduler.create_task("agent-1", "work", {})

    def post_seen(url, json=None, **kwargs):  # what was on disk as each request went
        steps.append(_saved(tmp_path)[task_id]["counters"]["steps"])
        return original(url, json=json, **kwargs)

    steps = []
    original = inference.requests.post
    inference.requests.post = post_seen
    try:
        _run(scheduler, task_id)
    finally:
        inference.requests.post = original
    assert steps == [1, 2, 3]


@pytest.mark.parametrize("where", ["after a round", "after the save of a request"])
def test_a_task_killed_and_restarted_never_passes_its_ceiling(engine, tmp_path, where):
    limit = 5
    engine["replies"] = _calls(200)
    first = _scheduler(tmp_path, {"task_steps": limit})
    task_id = first.create_task("agent-1", "work", {})

    def killing_dispatcher(calls):
        engine["ran"].extend(calls)
        raise Killed

    for _ in range(100):
        scheduler = _scheduler(tmp_path, {"task_steps": limit})
        scheduler.register_handler("work", _chatting(_manager([])))
        if where == "after a round":
            inference.set_tool_dispatcher(killing_dispatcher)
        else:
            real = scheduler.save_tasks
            start = (scheduler.tasks[task_id].counters or {}).get("steps", 0)

            def save(real=real, scheduler=scheduler, start=start):
                real()
                task = scheduler.tasks[task_id]
                if (
                    task.status == "running"
                    and (task.counters or {}).get("steps", 0) > start
                ):
                    raise Killed  # the counters are on disk, the request not sent

            scheduler.save_tasks = save
        try:
            _run(scheduler, task_id)
        except Killed:
            pass
    assert len(engine["bodies"]) <= limit
    final = _scheduler(tmp_path, {"task_steps": limit})
    task = final.tasks[task_id]
    assert task.status == "held"
    if where == "after a round":
        assert task.held["reason"] == "steps" and task.counters["steps"] == limit
        assert task.counters["tool_calls"] == limit  # each round was saved first
        assert len(engine["bodies"]) == limit  # each restart spent one request
    else:
        # Each kill keeps the request in full, its timeout of 300 s included,
        # though none was sent: the third restart finds 900 s used.
        assert len(engine["bodies"]) == 0
        assert task.held["reason"] == "seconds" and task.counters["steps"] == 3


def test_seconds_used_are_kept_across_a_restart(engine, tmp_path):
    clock = Clock()
    scheduler = _scheduler(tmp_path, {"task_seconds": 100}, clock=clock)

    def handler(payload):
        clock.now += 70
        return 1

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert _saved(tmp_path)[task_id]["counters"]["seconds"] == 70.0
    # Run again on a new clock, from the file: 70 of 100 are gone.
    later = Clock(5.0)
    again = _scheduler(tmp_path, {"task_seconds": 100}, clock=later)
    again.tasks[task_id].status = "pending"
    manager = _manager([])

    def handler_again(payload):
        later.now += 31  # 31 more seconds: past the 100
        return manager.chat_with_tools("m", [], TOOLS)

    again.register_handler("work", handler_again)
    engine["replies"] = _calls(3)
    _run(again, task_id)
    task = again.tasks[task_id]
    assert task.status == "held" and task.held["reason"] == "seconds"
    assert task.held["count"] == 101 and len(engine["bodies"]) == 0


def _hold_without_trip(task):
    """The fields of a hold that is no trip's, with its time checked to be
    a UTC time of the day (the time itself is not compared)."""
    held = dict(task.held)
    since = held.pop("since")
    assert set(held) == {"reason", "limit", "count", "value"}
    assert datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return tuple(held[k] for k in ("reason", "limit", "count", "value"))


@pytest.mark.parametrize(
    "junk",
    ["x", [1], {"steps": -5, "tool_calls": 0, "tokens": 0, "seconds": 0},
     {"steps": 0}, {"steps": 0, "tool_calls": 0, "tokens": 0, "seconds": "NaN"}],
)  # fmt: skip
def test_a_task_whose_counters_do_not_read_is_held_and_not_run(tmp_path, junk):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["counters"] = junk
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    moved = []
    again = TaskScheduler(
        str(tmp_path), audit=lambda action, resource, details: moved.append(details)
    )
    ran = []
    again.register_handler("work", lambda p: ran.append(p))
    assert asyncio.run(again.process_queue()) == [None]
    task = again.tasks[task_id]
    assert ran == [] and task.status == "held"
    assert _hold_without_trip(task) == ("counters", "-", 0, 0)
    assert task.counters == junk  # kept as found, for a person to look at
    assert moved == [{"from": "pending", "to": "held"}]
    assert _saved(tmp_path)[task_id]["status"] == "held"


def test_a_held_task_is_not_run_and_stays_held_across_a_restart(tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 1})
    ran = []

    def handler(payload):
        ran.append(1)
        raise RunawayTripped(rw.Trip("steps", "task_steps", 2, 1))

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    asyncio.run(scheduler.process_queue())
    assert ran == [1] and scheduler.tasks[task_id].status == "held"
    assert scheduler.get_pending_tasks() == []
    assert asyncio.run(scheduler.process_queue()) == []
    assert _run(scheduler, task_id) is None  # asked directly, it is not run either
    again = _scheduler(tmp_path)
    again.register_handler("work", handler)
    assert again.tasks[task_id].status == "held"
    assert asyncio.run(again.process_queue()) == [] and ran == [1]
    from core.kernel.agent_runtime import AgentRuntime

    runtime = AgentRuntime(str(tmp_path / "rt"))
    runtime.scheduler.tasks[task_id] = again.tasks[task_id]
    assert runtime.get_status()["held_tasks"] == 1


# A tasks.json as the scheduler wrote it before tasks kept counters.
OLD_FILE = {
    "6c5bdb7e-5a1f-4b0e-9a6f-0d1c2b3a4f5e": {
        "task_id": "6c5bdb7e-5a1f-4b0e-9a6f-0d1c2b3a4f5e",
        "agent_id": "agent-1",
        "action": "work",
        "payload": {"n": 1},
        "priority": 1,
        "status": "pending",
        "created_at": "2026-11-20T10:00:00+00:00",
        "started_at": None,
        "completed_at": None,
        "result": None,
        "error": None,
        "delegated_by": ["agent-0"],
    },
    "0b4c6d1e-2f3a-4b5c-8d9e-1a2b3c4d5e6f": {
        "task_id": "0b4c6d1e-2f3a-4b5c-8d9e-1a2b3c4d5e6f",
        "agent_id": "agent-1",
        "action": "work",
        "payload": {},
        "priority": 2,
        "status": "completed",
        "created_at": "2026-11-20T09:00:00+00:00",
        "started_at": "2026-11-20T09:00:01+00:00",
        "completed_at": "2026-11-20T09:00:02+00:00",
        "result": 5,
        "error": None,
        "delegated_by": [],
    },
}


def test_a_task_file_written_before_counters_loads_and_runs(tmp_path):
    (tmp_path / "tasks.json").write_text(json.dumps(OLD_FILE, indent=2))
    scheduler = _scheduler(tmp_path)
    assert set(scheduler.tasks) == set(OLD_FILE)
    pending = "6c5bdb7e-5a1f-4b0e-9a6f-0d1c2b3a4f5e"
    task = scheduler.tasks[pending]
    assert (task.counters, task.held, task.created_by, task.extended) == (None,) * 4
    scheduler.register_handler("work", lambda p: p["n"] + 1)
    assert asyncio.run(scheduler.process_queue()) == [2]
    assert scheduler.tasks[pending].status == "completed"
    assert _saved(tmp_path)[pending]["counters"]["steps"] == 0
    assert list(TaskStatus) == [
        "pending", "running", "completed", "error", "held", "ended",
    ]  # fmt: skip


# -- create_task: delegation depth and tasks_per_day ---------------------------------------


def test_a_delegation_of_four_is_created_and_of_five_refused(tmp_path):
    refused = []
    chain = []
    scheduler = TaskScheduler(
        str(tmp_path), delegation=lambda: list(chain), refused=refused.append
    )
    chain[:] = ["a", "b", "c", "d"]
    assert MAX_DELEGATION == 4
    task_id = scheduler.create_task("e", "work", {})
    assert scheduler.tasks[task_id].delegated_by == ["a", "b", "c", "d"]
    chain.append("e")
    with pytest.raises(KernelRefusal, match="^Refused: delegation too deep$"):
        scheduler.create_task("f", "work", {})
    assert refused == [DELEGATION_TOO_DEEP] and len(scheduler.tasks) == 1
    assert len(_saved(tmp_path)) == 1


def test_a_refusal_whose_record_fails_still_refuses(tmp_path):
    def failing(reason):
        raise OSError("disk full")

    scheduler = TaskScheduler(
        str(tmp_path), delegation=lambda: list("abcde"), refused=failing
    )
    with pytest.raises(KernelRefusal):
        scheduler.create_task("f", "work", {})
    assert scheduler.tasks == {}


class Now:
    def __init__(self, when):
        self.when = when

    def __call__(self):
        return self.when


def _counting(path, now, refused, per_day=3, creator="maker"):
    return TaskScheduler(
        str(path), limits=lambda agent: {"tasks_per_day": per_day},
        creator=lambda: creator, refused=refused.append, now=now,
    )  # fmt: skip


def test_tasks_per_day_holds_across_a_restart_and_starts_again_at_midnight(tmp_path):
    refused = []
    now = Now(datetime(2026, 11, 26, 23, 59, 58, tzinfo=timezone.utc))
    scheduler = _counting(tmp_path, now, refused)
    for _ in range(3):
        scheduler.create_task("agent-1", "work", {})
    with pytest.raises(KernelRefusal, match="^Refused: tasks per day$"):
        scheduler.create_task("agent-1", "work", {})
    assert refused == [TASKS_PER_DAY]
    # A restart counts from the tasks on disk.
    again = _counting(tmp_path, now, refused)
    with pytest.raises(KernelRefusal):
        again.create_task("agent-1", "work", {})
    assert [t.created_by for t in again.tasks.values()] == ["maker"] * 3
    # Past midnight UTC the count starts again.
    now.when += timedelta(seconds=3)
    for _ in range(3):
        again.create_task("agent-1", "work", {})
    with pytest.raises(KernelRefusal):
        again.create_task("agent-1", "work", {})
    # A clock set back counts in the latest day seen, after a restart too.
    now.when -= timedelta(days=1)
    with pytest.raises(KernelRefusal):
        again.create_task("agent-1", "work", {})
    with pytest.raises(KernelRefusal):
        _counting(tmp_path, now, refused).create_task("agent-1", "work", {})
    assert len(refused) == 5


def test_a_task_created_with_no_agent_is_not_counted(tmp_path):
    refused = []
    now = Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc))
    scheduler = _counting(tmp_path, now, refused, per_day=1, creator=None)
    for _ in range(5):
        scheduler.create_task("agent-1", "work", {})
    assert refused == [] and len(scheduler.tasks) == 5


def test_a_task_past_the_day_uses_no_approval_and_saves_nothing(tmp_path):
    refused, asked = [], []
    now = Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc))
    scheduler = TaskScheduler(
        str(tmp_path), limits=lambda agent: {"tasks_per_day": 1},
        creator=lambda: "maker", refused=refused.append, now=now,
        permit=lambda kind, target: asked.append(kind),
    )  # fmt: skip
    scheduler.create_task("agent-1", "work", {})
    with pytest.raises(KernelRefusal):
        scheduler.create_task("agent-1", "work", {})
    assert asked == ["tasks_for"] and len(_saved(tmp_path)) == 1


def test_a_task_that_does_not_save_is_not_counted(tmp_path, monkeypatch):
    refused = []
    now = Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc))
    scheduler = _counting(tmp_path, now, refused, per_day=1)

    def full():
        raise OSError("disk full")

    monkeypatch.setattr(scheduler, "save_tasks", full)
    with pytest.raises(OSError):
        scheduler.create_task("agent-1", "work", {})
    monkeypatch.undo()
    scheduler.create_task("agent-1", "work", {})
    assert refused == []


def test_limits_of_the_creator_that_cannot_be_had_refuse_the_task(tmp_path):
    def none(agent):
        raise PermissionError("may not act")

    scheduler = TaskScheduler(str(tmp_path), limits=none, creator=lambda: "maker")
    with pytest.raises(PermissionError):
        scheduler.create_task("agent-1", "work", {})
    bad = TaskScheduler(
        str(tmp_path), limits=lambda agent: {"tasks_per_day": 0}, creator=lambda: "m"
    )
    with pytest.raises(ValueError):
        bad.create_task("agent-1", "work", {})
    assert _saved_or_empty(tmp_path) == {}


def _saved_or_empty(path):
    return _saved(path) if (path / "tasks.json").exists() else {}


def test_a_clock_with_no_time_zone_refuses(tmp_path):
    naive = datetime(2026, 11, 26, 12)  # noqa: DTZ001 - no time zone on purpose
    scheduler = _counting(tmp_path, Now(naive), [])
    with pytest.raises(KernelRefusal, match="no UTC time"):
        scheduler.create_task("agent-1", "work", {})


# -- the kernel --------------------------------------------------------------------------


@pytest.fixture
def kernel(tmp_path, monkeypatch):
    from core.kernel import NSBOSKernel

    data = tmp_path / "data"
    (data / "sovereign" / "keys").mkdir(parents=True)
    master = data / "sovereign" / "keys" / "master.key"
    master.write_bytes(Fernet.generate_key())
    master.chmod(0o600)
    monkeypatch.setenv("NGARI_DATA_DIR", str(data))
    monkeypatch.setenv("NGARI_RETENTION_DAYS", "never")
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    monkeypatch.delenv("NGARI_REQUIRE_SIGNED_MODELS", raising=False)
    return NSBOSKernel(data_dir=str(data))


def _entries(kernel, action):
    return [e for e in kernel.data_plane.get_audit_log(10**6) if e["action"] == action]


def _limits_seen(kernel, agent_id, by=None):
    seen = []

    def look(payload):
        seen.append(inference._in_task()[1].guard.limits)

    kernel.agent_runtime.scheduler.register_handler("look", look)
    task_id = kernel.create_task(agent_id, "look", {}, by=by)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert kernel.agent_runtime.scheduler.tasks[task_id].status == "completed"
    return seen[0]


def test_an_unsponsored_agent_and_an_unknown_id_run_with_the_defaults(kernel):
    agent_id = kernel.register_agent("Helper", "worker")
    assert _limits_seen(kernel, agent_id) == rw.TASK_DEFAULTS
    assert _limits_seen(kernel, "no-such-agent") == rw.TASK_DEFAULTS


@pytest.mark.parametrize("reason", ["unreadable", "bad roles file", "suspended"])
def test_limits_whose_check_cannot_run_refuse_the_task(kernel, monkeypatch, reason):
    import sys

    import core.kernel as kernel_mod

    ManifestError = sys.modules["data_plane.agent_manifest"].ManifestError

    agent_id = kernel.register_agent("Helper", "worker")

    def refuse(store, agent):
        raise ManifestError(SECRET, reason)

    import core.kernel as flat

    monkeypatch.setattr(flat, "task_limits", refuse)
    ran = []
    kernel.agent_runtime.scheduler.register_handler("work", ran.append)
    task_id = kernel.create_task(agent_id, "work", {})
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert ran == [] and task.error == TASK_REFUSED
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    expected = "suspended" if reason == "suspended" else kernel_mod.CHECK_FAILED
    assert [e["details"]["reason"] for e in denied] == [expected]
    assert denied[0]["actor"] == "agent:Helper"
    assert SECRET not in kernel.data_plane.audit_log.read_text()


def test_a_manifest_problem_the_run_let_through_gets_the_defaults(kernel, monkeypatch):
    import sys

    ManifestError = sys.modules["data_plane.agent_manifest"].ManifestError

    agent_id = kernel.register_agent("Helper", "worker")

    def expired(store, agent):
        raise ManifestError("old", "expired")

    import core.kernel as flat

    monkeypatch.setattr(flat, "task_limits", expired)
    assert _limits_seen(kernel, agent_id) == rw.TASK_DEFAULTS


def test_an_error_in_the_limits_check_refuses_the_task(kernel, monkeypatch):
    agent_id = kernel.register_agent("Helper", "worker")

    def broken(store, agent):
        raise RuntimeError(SECRET)

    import core.kernel as flat

    monkeypatch.setattr(flat, "task_limits", broken)
    kernel.agent_runtime.scheduler.register_handler("work", lambda p: 1)
    task_id = kernel.create_task(agent_id, "work", {})
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert kernel.agent_runtime.scheduler.tasks[task_id].error == TASK_REFUSED


def test_the_kernel_holds_a_task_at_its_ceiling_and_records_the_trip_once(
    kernel, engine, monkeypatch
):
    import core.kernel as flat

    monkeypatch.setattr(flat, "task_limits", lambda store, agent: {"task_steps": 2})
    import inference as flat_inference

    agent_id = kernel.register_agent("Helper", "worker")
    manager = kernel.inference_manager()
    flat_inference.set_tool_dispatcher(
        lambda calls: [{"role": "tool", "content": "{}"}] * len(calls)
    )
    try:
        kernel.agent_runtime.scheduler.register_handler("work", _chatting(manager))
        engine["replies"] = _calls(5)
        task_id = kernel.create_task(agent_id, "work", {}, by=agent_id)
        asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    finally:
        flat_inference.set_tool_dispatcher(None)
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert task.status == "held" and task.held["value"] == 2
    assert len(engine["bodies"]) == 2
    tripped = _entries(kernel, "runaway_tripped")
    assert len(tripped) == 1 and tripped[0]["resource"] == task_id
    assert tripped[0]["details"] == {
        "reason": "steps", "limit": "task_steps", "count": 3, "value": 2,
        "trip": task.held["trip"], "agent": "Helper",
    }  # fmt: skip
    moved = [
        e for e in _entries(kernel, "task_state_changed") if e["resource"] == task_id
    ]
    assert [e["details"]["to"] for e in moved] == ["running", "held"]
    assert task.created_by == agent_id
    assert kernel.agent_runtime.get_status()["held_tasks"] == 1


def test_the_kernel_refuses_a_delegation_of_five_and_records_it_once(kernel):
    ids = [kernel.register_agent(name, "worker") for name in "ABCDEF"]
    sched = kernel.agent_runtime.scheduler
    made = []

    def delegate(payload):
        nxt = payload["next"]
        try:
            made.append(kernel.create_task(ids[nxt], "delegate", {"next": nxt + 1},
                                           by=ids[nxt - 1]))  # fmt: skip
        except PermissionError as refusal:  # the kernel's copy of KernelRefusal
            made.append(str(refusal))

    sched.register_handler("delegate", delegate)
    made.append(kernel.create_task(ids[1], "delegate", {"next": 2}, by=ids[0]))
    for _ in range(6):
        asyncio.run(sched.process_queue())
    chains = [len(sched.tasks[t].delegated_by) for t in made if t in sched.tasks]
    assert chains == [1, 2, 3, 4]
    assert made[-1] == "Refused: delegation too deep"
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "task"]
    assert len(denied) == 1
    assert denied[0]["details"]["reason"] == "delegation too deep"
    assert denied[0]["details"]["target"] == "E"
    assert denied[0]["actor"] == "agent:E"


def test_the_kernel_refuses_tasks_past_the_signed_day_and_records_them(
    kernel, monkeypatch
):
    import core.kernel as flat

    monkeypatch.setattr(flat, "task_limits", lambda store, agent: {"tasks_per_day": 2})
    maker = kernel.register_agent("Maker", "worker")
    other = kernel.register_agent("Other", "worker")
    for _ in range(2):
        kernel.create_task(other, "work", {}, by=maker)
    for _ in range(3):
        with pytest.raises(PermissionError, match="tasks per day"):
            kernel.create_task(other, "work", {}, by=maker)
    kernel.create_task(other, "work", {})  # the application's own: not counted
    kernel.create_task(maker, "work", {}, by=other)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "task"]
    # The same refusal again within the minute is counted, not written again.
    assert [(e["actor"], e["details"]["reason"]) for e in denied] == [
        ("agent:Maker", "tasks per day"),
        ("kernel", "counted"),
    ]
    assert denied[0]["details"]["target"] == "Maker"
    assert len(kernel.agent_runtime.scheduler.tasks) == 4


def test_the_kernel_takes_the_signed_task_steps(site, tmp_path):  # noqa: F811
    from core.kernel import NSBOSKernel

    _store, env = site
    assert _sponsor(tmp_path, env, "--task-steps", "5", "--task-for", "CEO") == 0
    # Version 1: the defaults.
    assert _sponsor(tmp_path, env, "--task-for", "Plain", agent="Plain") == 0
    kernel = NSBOSKernel(data_dir=env["NGARI_DATA_DIR"])
    ceo = kernel.register_agent("CEO", "strategic")
    plain = kernel.register_agent("Plain", "strategic")
    assert _limits_seen(kernel, ceo, ceo) == {**rw.TASK_DEFAULTS, "task_steps": 5}
    assert _limits_seen(kernel, plain, plain) == rw.TASK_DEFAULTS


def test_a_task_record_has_the_new_fields():
    fields = Task.__dataclass_fields__
    assert {"created_by", "counters", "held"} <= set(fields)
    assert TaskStatus.HELD.value == "held"


# -- the edges ---------------------------------------------------------------------------


def test_a_reservation_charged_at_a_trip_is_counted_once():
    guard = Guard({"task_steps": 1}, clock=Clock())
    guard.before_request(0, 10)  # never settled
    assert guard.before_request(0, 10).reason == "steps"
    assert guard.snapshot()["tokens"] == 10


def test_the_ollama_client_called_directly_in_a_task_takes_its_guard(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 2})
    scheduler.register_handler(
        "work",
        lambda p: inference.OllamaInterface().chat_with_tools(
            "m", [], TOOLS, max_iterations=100
        ),
    )
    engine["replies"] = _calls(5)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert scheduler.tasks[task_id].held["value"] == 2
    assert len(engine["bodies"]) == 2


def test_a_subclass_of_the_trip_holds_the_task(tmp_path):
    class Sub(RunawayTripped):
        pass

    scheduler = _scheduler(tmp_path)

    def handler(payload):
        raise Sub(rw.Trip("errors", "tool_errors", 3, 3))

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert scheduler.tasks[task_id].held["reason"] == "errors"


def test_counters_that_cannot_be_saved_stop_the_request(engine, tmp_path, caplog):
    scheduler = _scheduler(tmp_path)
    scheduler.register_handler("work", _chatting(_manager([])))
    engine["replies"] = _calls(5)
    task_id = scheduler.create_task("agent-1", "work", {})
    real = scheduler.save_tasks
    failed = []

    def save():
        task = scheduler.tasks[task_id]
        if task.status == "running" and task.counters and not failed:
            failed.append(1)
            raise OSError(SECRET)
        real()

    scheduler.save_tasks = save
    with caplog.at_level(logging.ERROR):
        _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert failed == [1] and len(engine["bodies"]) == 0
    assert task.status == "held" and task.held["reason"] == "fault"
    assert "the task's counters could not be saved" in caplog.text
    assert SECRET not in caplog.text


def test_a_round_is_saved_before_its_tools_run(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 1})
    task_id = scheduler.create_task("agent-1", "work", {})
    on_disk = []

    def dispatcher(calls):
        on_disk.append(_saved(tmp_path)[task_id]["counters"]["tool_calls"])
        return [{"role": "tool", "content": "{}"}] * len(calls)

    inference.set_tool_dispatcher(dispatcher)
    scheduler.register_handler("work", _chatting(_manager([])))
    engine["replies"] = [
        _reply(_fn("get_weather", {"city": "a"}), _fn("get_weather", {"city": "b"}))
    ]
    _run(scheduler, task_id)
    assert on_disk == [2]


def test_two_saves_at_once_are_one_after_the_other(tmp_path, monkeypatch):
    import threading
    import time

    from core.kernel import agent_runtime

    scheduler = _scheduler(tmp_path)
    inside, most = [0], [0]
    real = agent_runtime._write_state

    def slow(*args):
        inside[0] += 1
        most[0] = max(most[0], inside[0])
        time.sleep(0.05)
        real(*args)
        inside[0] -= 1

    monkeypatch.setattr(agent_runtime, "_write_state", slow)
    threads = [threading.Thread(target=scheduler.save_tasks) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert most == [1]


def test_two_creates_at_once_do_not_pass_tasks_per_day(tmp_path, monkeypatch):
    import threading
    import time

    from core.kernel import agent_runtime

    refused = []
    now = Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc))
    scheduler = _counting(tmp_path, now, refused, per_day=1)
    real = agent_runtime._write_state

    def slow(*args):
        time.sleep(0.1)
        real(*args)

    monkeypatch.setattr(agent_runtime, "_write_state", slow)
    errors = []

    def create():
        try:
            scheduler.create_task("agent-1", "work", {})
        except KernelRefusal as refusal:
            errors.append(str(refusal))

    threads = [threading.Thread(target=create) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert len(scheduler.tasks) == 1 and errors == ["Refused: tasks per day"] * 2


@pytest.mark.parametrize("creator", [5, "", ["maker"]])
def test_a_creator_that_is_not_an_agent_id_is_not_counted(tmp_path, creator):
    refused = []
    now = Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc))
    scheduler = _counting(tmp_path, now, refused, per_day=1, creator=creator)
    for _ in range(3):
        task_id = scheduler.create_task("agent-1", "work", {})
    assert scheduler.tasks[task_id].created_by is None and refused == []


def test_the_kernel_records_a_refusal_with_no_agent_under_the_kernel(kernel):
    ids = [kernel.register_agent(name, "worker") for name in "ABCDE"]
    token = kernel._delegators.set(tuple(ids))
    try:
        with pytest.raises(PermissionError, match="delegation too deep"):
            kernel.create_task(ids[0], "work", {})
    finally:
        kernel._delegators.reset(token)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "task"]
    assert [(e["actor"], e["details"]["target"]) for e in denied] == [("kernel", "-")]


def test_each_agent_refused_a_task_has_its_own_budget(kernel, monkeypatch):
    import core.kernel as flat

    monkeypatch.setattr(flat, "task_limits", lambda store, agent: {"tasks_per_day": 1})
    monkeypatch.setattr(flat, "REFUSALS_PER_MINUTE", 1)
    makers = [kernel.register_agent(name, "worker") for name in ("M1", "M2", "M3")]
    for maker in makers:
        kernel.create_task(maker, "work", {}, by=maker)
        with pytest.raises(PermissionError):
            kernel.create_task(maker, "work", {}, by=maker)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "task"]
    assert [e["details"]["target"] for e in denied] == ["M1", "M2", "M3"]


def test_a_class_of_another_name_from_the_runaway_module_fails_the_task(tmp_path):
    scheduler = _scheduler(tmp_path)
    Other = type("Other", (RuntimeError,), {"__module__": "inference.runaway"})

    def handler(payload):
        stop = Other("x")
        stop.reason = "repeat"
        raise stop

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert scheduler.tasks[task_id].status == "error"


def test_a_request_the_guard_refuses_saves_nothing(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 2})
    scheduler.register_handler("work", _chatting(_manager([])))
    engine["replies"] = _calls(5)
    task_id = scheduler.create_task("agent-1", "work", {})
    saves = []
    real = scheduler.save_tasks

    def save():
        saves.append(scheduler.tasks[task_id].status)
        real()

    scheduler.save_tasks = save
    _run(scheduler, task_id)
    # Running, then a request and a round twice, then held: not the third request.
    assert saves == ["running"] * 5 + ["held"]


def test_the_day_on_disk_holds_after_a_restart_with_the_clock_set_back(tmp_path):
    refused = []
    later = Now(datetime(2026, 11, 27, 9, tzinfo=timezone.utc))
    _counting(tmp_path, later, refused, per_day=1).create_task("agent-1", "work", {})
    earlier = Now(datetime(2026, 11, 26, 9, tzinfo=timezone.utc))
    with pytest.raises(KernelRefusal):
        _counting(tmp_path, earlier, refused, per_day=1).create_task("a", "w", {})
    assert refused == [TASKS_PER_DAY]


def test_a_creator_on_disk_that_is_not_text_is_not_counted(tmp_path):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["created_by"] = ["not", "an", "id"]
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    now = Now(datetime.now(timezone.utc))
    again = _counting(tmp_path, now, [], per_day=1)
    assert again.tasks[task_id].created_by == ["not", "an", "id"]
    again.create_task("agent-1", "work", {})  # the maker's first today


def test_the_scope_is_reset_in_the_context_that_ran_the_task(tmp_path):
    scheduler = _scheduler(tmp_path)
    scheduler.register_handler("work", lambda p: 1)
    task_id = scheduler.create_task("agent-1", "work", {})

    async def run_then_look():
        await scheduler.execute_task(scheduler.tasks[task_id])
        return inference._in_task()

    assert asyncio.run(run_then_look()) is None


def test_a_task_guard_asked_again_after_its_trip_is_recorded_once(engine, tmp_path):
    recorded = []
    scheduler = _scheduler(tmp_path, {"task_steps": 1})
    manager = _manager(recorded)

    def handler(payload):
        for _ in range(3):
            try:
                manager.chat_with_tools("m", [], TOOLS)
            except RunawayTripped:
                pass

    scheduler.register_handler("work", handler)
    engine["replies"] = _calls(5)
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert [r[0] for r in recorded] == ["runaway_tripped"]


def test_restoring_fewer_seconds_takes_no_time_back():
    clock = Clock()
    guard = Guard(clock=clock)
    clock.now += 50
    guard.restore({"steps": 0, "tool_calls": 0, "tokens": 0, "seconds": 10})
    clock.now += 10
    assert guard.elapsed() == 60.0


# -- threads and the task scope ---------------------------------------------------------


def _patterns():
    """Each way a handler can hand work on, as the page names it, with a
    function that runs fn that way from inside a coroutine handler."""
    import concurrent.futures
    import contextvars
    import threading

    def thread(fn):
        out = []
        worker = threading.Thread(target=lambda: out.append(fn()))
        worker.start()
        worker.join(60)
        return out[0]

    def pool(fn):
        with concurrent.futures.ThreadPoolExecutor(1) as executor:
            return executor.submit(fn).result(60)

    async def executor(fn):
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def task(fn):
        async def inner():
            return fn()

        return await asyncio.create_task(inner())

    return {
        "asyncio.to_thread(fn)": (lambda fn: asyncio.to_thread(fn), True),
        "asyncio.create_task(coroutine)": (task, True),
        "contextvars.copy_context().run(fn)": (
            lambda fn: contextvars.copy_context().run(fn), True),
        "runaway.in_task_context(fn) in a thread": (
            lambda fn: thread(rw.in_task_context(fn)), True),
        "runaway.in_task_context(fn) in a ThreadPoolExecutor": (
            lambda fn: pool(rw.in_task_context(fn)), True),
        "loop.run_in_executor(None, runaway.in_task_context(fn))": (
            lambda fn: executor(rw.in_task_context(fn)), True),
        "threading.Thread(target=fn)": (thread, False),
        "ThreadPoolExecutor.submit(fn)": (pool, False),
        "loop.run_in_executor(None, fn)": (executor, False),
        "contextvars.Context().run(fn)": (lambda fn: contextvars.Context().run(fn), False),
    }  # fmt: skip


def _page_rows():
    page = (ROOT / "docs" / "RUNAWAY.md").read_text()
    section = page.split("### Threads", 1)[1].split("\n#", 1)[0]
    import re

    return dict(re.findall(r"^\| `([^`]+)` \| (kept|lost) \|$", section, re.MULTILINE))


def test_the_page_names_each_way_and_whether_it_keeps_the_guard():
    rows = _page_rows()
    assert rows == {
        name: ("kept" if kept else "lost") for name, (_, kept) in _patterns().items()
    }


@pytest.mark.parametrize("name", sorted(_patterns()))
def test_each_way_keeps_or_loses_the_guard_as_the_page_says(engine, tmp_path, name):
    run, kept = _patterns()[name]
    scheduler = _scheduler(tmp_path)
    manager = _manager([])

    async def handler(payload):
        result = run(lambda: manager.chat_with_tools("m", [], TOOLS))
        if asyncio.iscoroutine(result) or asyncio.isfuture(result):
            await result

    scheduler.register_handler("work", handler)
    engine["replies"] = [DONE]
    task_id = scheduler.create_task("agent-1", "work", {})
    _run(scheduler, task_id)
    assert scheduler.tasks[task_id].status == "completed"
    guarded = "options" in engine["bodies"][0]  # a guarded request caps its tokens
    assert guarded is kept
    assert (scheduler.tasks[task_id].counters["steps"] == 1) is kept


def test_a_bound_callable_runs_at_once_in_many_threads():
    import concurrent.futures
    import threading

    together = threading.Barrier(4, timeout=30)

    def look(n):
        together.wait()  # all four are inside at once
        return rw.TASK_SCOPE.get(), n

    token = rw.TASK_SCOPE.set(("t", "g"))
    try:
        bound = rw.in_task_context(look)
    finally:
        rw.TASK_SCOPE.reset(token)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        out = list(pool.map(bound, range(4)))
    assert out == [(("t", "g"), n) for n in range(4)]
    assert rw.TASK_SCOPE.get() is None
    with pytest.raises(TypeError):
        rw.in_task_context(5)


# -- one run of a task at a time ----------------------------------------------------------


def _slow_counting(scheduler, ran, seconds=0.05):
    async def handler(payload):
        ran.append(1)
        await asyncio.sleep(seconds)
        return len(ran)

    scheduler.register_handler("work", handler)


def test_two_queue_runs_at_once_run_each_task_once(tmp_path):
    scheduler = _scheduler(tmp_path)
    ran = []
    _slow_counting(scheduler, ran)
    ids = [scheduler.create_task("agent-1", "work", {}) for _ in range(3)]

    async def both():
        return await asyncio.gather(
            scheduler.process_queue(), scheduler.process_queue()
        )

    first, second = asyncio.run(both())
    assert len(ran) == 3 and len(first) + len(second) == 3
    assert {scheduler.tasks[t].status for t in ids} == {"completed"}


def test_a_second_run_of_a_running_task_is_refused_and_recorded(tmp_path):
    refused = []
    scheduler = TaskScheduler(str(tmp_path), refused=lambda *args: refused.append(args))
    ran = []
    _slow_counting(scheduler, ran)
    task_id = scheduler.create_task("agent-1", "work", {})
    task = scheduler.tasks[task_id]

    async def twice():
        return await asyncio.gather(
            scheduler.execute_task(task), scheduler.execute_task(task),
            return_exceptions=True,
        )  # fmt: skip

    one, two = asyncio.run(twice())
    assert ran == [1] and one == 1
    assert isinstance(two, KernelRefusal) and str(two) == "Refused: already running"
    assert refused == [("already running", "run", "agent-1")]
    assert task.status == "completed"


def test_a_handler_that_runs_its_own_task_again_is_refused(tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 3})
    seen = []

    async def handler(payload):
        task = scheduler.tasks[payload["me"]]
        try:
            await scheduler.execute_task(task)
        except KernelRefusal as refusal:
            seen.append(str(refusal))
        return "outer"

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    scheduler.tasks[task_id].payload["me"] = task_id
    assert _run(scheduler, task_id) == "outer"
    assert seen == ["Refused: already running"]
    assert scheduler.tasks[task_id].status == "completed"


def test_a_failed_record_of_a_second_run_still_refuses(tmp_path):
    def failing(*args):
        raise OSError("disk full")

    scheduler = TaskScheduler(str(tmp_path), refused=failing)
    _slow_counting(scheduler, [])
    task = scheduler.tasks[scheduler.create_task("agent-1", "work", {})]

    async def twice():
        return await asyncio.gather(
            scheduler.execute_task(task), scheduler.execute_task(task),
            return_exceptions=True,
        )  # fmt: skip

    assert isinstance(asyncio.run(twice())[1], KernelRefusal)


@pytest.mark.parametrize("status", ["completed", "error"])
def test_a_finished_task_run_directly_is_not_run_again(tmp_path, status):
    scheduler = _scheduler(tmp_path)
    ran = []
    scheduler.register_handler("work", lambda p: ran.append(1))
    task_id = scheduler.create_task("agent-1", "work", {})
    scheduler.tasks[task_id].status = status
    assert _run(scheduler, task_id) is None and ran == []
    assert scheduler.tasks[task_id].status == status


def test_a_task_left_running_by_a_stop_runs_when_asked_directly(tmp_path):
    scheduler = _scheduler(tmp_path)
    scheduler.register_handler("work", lambda p: 7)
    task_id = scheduler.create_task("agent-1", "work", {})
    scheduler.tasks[task_id].status = "running"
    assert asyncio.run(scheduler.process_queue()) == []  # the queue passes it over
    assert _run(scheduler, task_id) == 7


def test_a_hold_set_while_the_handler_runs_stands(tmp_path):
    scheduler = _scheduler(tmp_path)
    hold = {"reason": "steps", "limit": "task_steps", "count": 2, "value": 1}

    def handler(payload):
        task = scheduler.tasks[payload["me"]]
        task.status, task.held = "held", dict(hold)
        return "done"

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    scheduler.tasks[task_id].payload["me"] = task_id
    assert _run(scheduler, task_id) is None
    task = scheduler.tasks[task_id]
    assert task.status == "held" and task.held == hold and task.result is None


def test_a_trip_then_a_cancellation_holds_the_task(engine, tmp_path):
    scheduler = _scheduler(tmp_path, {"task_steps": 1})
    manager = _manager([])

    def handler(payload):
        try:
            manager.chat_with_tools("m", [], TOOLS)
        except RunawayTripped:
            raise asyncio.CancelledError from None

    scheduler.register_handler("work", handler)
    engine["replies"] = _calls(3)
    task_id = scheduler.create_task("agent-1", "work", {})
    with pytest.raises(asyncio.CancelledError):
        _run(scheduler, task_id)
    task = scheduler.tasks[task_id]
    assert task.status == "held" and task.held["reason"] == "steps"
    assert _saved(tmp_path)[task_id]["status"] == "held"
    assert _saved(tmp_path)[task_id]["counters"]["steps"] == 1
    assert _run(scheduler, task_id) is None  # not run again


def test_a_cancellation_with_no_trip_keeps_the_counters_and_running(engine, tmp_path):
    clock = Clock()
    scheduler = _scheduler(tmp_path, clock=clock)
    manager = _manager([])

    def handler(payload):
        manager.chat_with_tools("m", [], TOOLS)
        clock.now += 50
        raise KeyboardInterrupt

    scheduler.register_handler("work", handler)
    engine["replies"] = [DONE]
    task_id = scheduler.create_task("agent-1", "work", {})
    with pytest.raises(KeyboardInterrupt):
        _run(scheduler, task_id)
    saved = _saved(tmp_path)[task_id]
    assert saved["status"] == "running" and saved["counters"]["steps"] == 1
    assert saved["counters"]["seconds"] == 50.0  # settled as it ended


def test_a_save_from_a_thread_while_tasks_are_created(tmp_path, monkeypatch):
    import threading
    import time

    from core.kernel import agent_runtime

    scheduler = _scheduler(tmp_path)
    for _ in range(100):
        scheduler.create_task("agent-1", "work", {})
    real = agent_runtime.asdict

    def slow(task):
        time.sleep(0)  # lets the other thread in while the save reads the tasks
        return real(task)

    monkeypatch.setattr(agent_runtime, "asdict", slow)
    monkeypatch.setattr(agent_runtime, "_write_state", lambda *args: None)
    errors, done, started = [], threading.Event(), threading.Event()

    def saver():
        started.wait(10)  # the first task is made before the saves begin
        for _ in range(20):
            try:
                scheduler.save_tasks()
            except Exception as exc:  # noqa: BLE001 - what the test looks for
                errors.append(type(exc).__name__)
        done.set()

    worker = threading.Thread(target=saver)
    worker.start()
    made = 0
    while not done.is_set() and made < 5000:
        scheduler.create_task("agent-1", "work", {})
        made += 1
        started.set()
    worker.join(60)
    assert errors == [] and made > 0


# -- what a task file can hold -----------------------------------------------------------


@pytest.mark.parametrize("status", ["HELD", "paused", 5, None])
def test_a_status_this_scheduler_does_not_set_is_held_and_not_run(tmp_path, status):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["status"] = status
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    again = _scheduler(tmp_path)
    ran = []
    again.register_handler("work", lambda p: ran.append(1))
    task = again.tasks[task_id]
    assert task.status == "held"
    assert _hold_without_trip(task) == ("status", "-", 0, 0)
    assert _run(again, task_id) is None and ran == []


def test_a_creation_time_with_no_utc_day_is_not_counted(tmp_path):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["created_by"] = "maker"
    data[task_id]["created_at"] = "9999-12-31T23:59:59-01:00"
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    now = Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc))
    again = _counting(tmp_path, now, [], per_day=1)
    again.create_task("agent-1", "work", {})  # starts, and the odd task is not counted


@pytest.mark.parametrize("ahead,counted", [(1, True), (2, False), (3000, False)])
def test_a_task_dated_ahead_counts_only_up_to_a_day_ahead(tmp_path, ahead, counted):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    now = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
    data = _saved(tmp_path)
    data[task_id]["created_by"] = "maker"
    data[task_id]["created_at"] = (now + timedelta(days=ahead)).isoformat()
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    refused = []
    again = _counting(tmp_path, Now(now), refused, per_day=1)
    if counted:
        with pytest.raises(KernelRefusal):
            again.create_task("agent-1", "work", {})
    else:
        again.create_task("agent-1", "work", {})
    assert refused == ([TASKS_PER_DAY] if counted else [])


@pytest.mark.parametrize(
    "written,counted",
    [
        ("2026-11-26T09:00:00Z", True),
        ("2026-11-26T09:00:00.500Z", True),
        ("2026-11-26T09:00:00ZZ", False),
        ("2026-11-26Z", False),
        ("20261126T090000Z", False),
        ("2026-11-26T09:00:00+0000", False),
        ("2026-11-26T09:00:00z", False),
        ("2026-11-26T09:00:00", False),
    ],
)
def test_a_creation_time_written_with_z_counts_as_utc(tmp_path, written, counted):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["created_by"] = "maker"
    data[task_id]["created_at"] = written
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    refused = []
    again = _counting(
        tmp_path, Now(datetime(2026, 11, 26, 12, tzinfo=timezone.utc)), refused, 1
    )
    if counted:
        with pytest.raises(KernelRefusal):
            again.create_task("agent-1", "work", {})
    else:
        again.create_task("agent-1", "work", {})
    assert refused == ([TASKS_PER_DAY] if counted else [])


def test_a_creator_whose_limits_are_refused_is_recorded_as_a_task(kernel, monkeypatch):
    import sys

    import core.kernel as flat

    ManifestError = sys.modules["data_plane.agent_manifest"].ManifestError
    maker = kernel.register_agent("Maker", "worker")

    def suspended(store, agent):
        raise ManifestError("x", "suspended")

    monkeypatch.setattr(flat, "task_limits", suspended)
    with pytest.raises(PermissionError):
        kernel.create_task(maker, "work", {}, by=maker)
    denied = _entries(kernel, "agent_denied")
    assert [(e["resource"], e["details"]["reason"]) for e in denied] == [
        ("task", "suspended")
    ]


def test_the_kernel_records_a_second_run_under_the_tasks_agent(kernel):
    agent_id = kernel.register_agent("Helper", "worker")
    sched = kernel.agent_runtime.scheduler
    _slow_counting(sched, [])
    task = sched.tasks[kernel.create_task(agent_id, "work", {})]

    async def twice():
        return await asyncio.gather(
            sched.execute_task(task), sched.execute_task(task), return_exceptions=True
        )

    assert isinstance(asyncio.run(twice())[1], PermissionError)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    assert [(e["actor"], e["details"]["reason"]) for e in denied] == [
        ("agent:Helper", "already running")
    ]


@pytest.mark.parametrize(
    "task_id,resource",
    [("6c5bdb7e-5a1f-4b0e-9a6f-0d1c2b3a4f5e",) * 2, ("evil\nid", "(not a name)"),
     ("", "(not a name)"), ("6C5BDB7E-5A1F-4B0E-9A6F-0D1C2B3A4F5E", "(not a name)")],
)  # fmt: skip
def test_the_trip_entry_names_a_task_by_its_id_only(engine, task_id, resource):
    recorded = []
    guard = Guard({"task_steps": 1})
    token = rw.TASK_SCOPE.set((task_id, guard))
    try:
        engine["replies"] = _calls(3)
        with pytest.raises(RunawayTripped):
            _manager(recorded).chat_with_tools("m", [], TOOLS)
    finally:
        rw.TASK_SCOPE.reset(token)
    assert [r[1] for r in recorded] == [resource]


def test_the_queue_passes_over_a_task_another_run_took_meanwhile(tmp_path):
    scheduler = _scheduler(tmp_path)
    ran = []

    def first(payload):
        ran.append("first")
        scheduler.tasks[payload["other"]].status = "running"  # taken elsewhere

    scheduler.register_handler("first", first)
    scheduler.register_handler("second", lambda p: ran.append("second"))
    other = scheduler.create_task("agent-1", "second", {})
    scheduler.create_task("agent-1", "first", {"other": other}, priority=2)
    asyncio.run(scheduler.process_queue())
    assert ran == ["first"]


def _two_runs(sched, task):
    async def twice():
        return await asyncio.gather(
            sched.execute_task(task), sched.execute_task(task), return_exceptions=True
        )

    return asyncio.run(twice())


def test_a_second_run_of_a_task_for_no_agent_is_recorded_under_the_kernel(kernel):
    sched = kernel.agent_runtime.scheduler
    _slow_counting(sched, [])
    task = sched.tasks[kernel.create_task("no-such-agent", "work", {})]
    assert isinstance(_two_runs(sched, task)[1], PermissionError)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    assert [(e["actor"], e["details"]["target"]) for e in denied] == [("kernel", "-")]


def test_each_agent_refused_a_second_run_has_its_own_budget(kernel, monkeypatch):
    import core.kernel as flat

    monkeypatch.setattr(flat, "REFUSALS_PER_MINUTE", 1)
    sched = kernel.agent_runtime.scheduler
    _slow_counting(sched, [])
    for name in ("R1", "R2", "R3"):
        agent_id = kernel.register_agent(name, "worker")
        _two_runs(sched, sched.tasks[kernel.create_task(agent_id, "work", {})])
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    assert [e["details"]["target"] for e in denied] == ["R1", "R2", "R3"]


# -- one guard, several threads ----------------------------------------------------------


def test_a_question_waits_while_another_thread_is_inside_the_guard():
    import threading

    inside, go, done = threading.Event(), threading.Event(), threading.Event()
    blocking = threading.local()

    def clock():
        if getattr(blocking, "on", False):
            blocking.on = False
            inside.set()
            go.wait(30)
        return 0.0

    guard = Guard(clock=clock)

    def ask():
        blocking.on = True
        guard.before_request(0, 10)  # its clock read blocks inside the guard

    asker = threading.Thread(target=ask, daemon=True)
    asker.start()
    assert inside.wait(30)
    other = threading.Thread(target=lambda: (guard.error(), done.set()), daemon=True)
    other.start()
    assert not done.wait(0.3)  # held until the first question ends
    go.set()
    asker.join(30)
    other.join(30)
    assert done.is_set() and guard.errors == 1 and guard.steps == 1


def test_no_count_is_lost_from_eight_threads():
    import sys
    import threading

    guard = Guard(
        {"task_steps": 1000, "task_tool_calls": 10_000, "task_tokens": 10**8},
        clock=Clock(),
    )

    def work(n):
        for i in range(100):
            assert isinstance(guard.before_request(16, 10), float)
            guard.after_reply(None, None, 0)
        for i in range(200):
            args = {"n": n, "i": i}
            assert guard.before_round([("t", args)]) is None
            guard.after_result("t", args, {"n": n, "i": i}, False)

    switch = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
    finally:
        sys.setswitchinterval(switch)
    assert guard.steps == 800 and guard.tool_calls == 1600
    assert guard.tokens == 800 * (10 + 8)  # each settles its own reservation
    assert guard.trip is None


def test_two_requests_of_one_guard_go_one_at_a_time(engine, tmp_path):
    import threading

    first_in, release = threading.Event(), threading.Event()
    sent = []
    original = inference.requests.post

    def post(url, json=None, **kwargs):
        sent.append(1)
        if len(sent) == 1:
            first_in.set()
            release.wait(30)
        return original(url, json=json, **kwargs)

    inference.requests.post = post
    try:
        guard = Guard({"task_steps": 10})
        manager = _manager([])
        engine["replies"] = [DONE, DONE]
        threads = [
            threading.Thread(
                target=lambda: manager.chat_with_tools("m", [], TOOLS, guard=guard),
                daemon=True,
            )
            for _ in range(2)
        ]
        threads[0].start()
        assert first_in.wait(30)
        threads[1].start()
        assert not _until(lambda: len(sent) > 1, 0.5)  # the second waits its turn
        assert guard.steps == 1
        release.set()
        for thread in threads:
            thread.join(60)
    finally:
        inference.requests.post = original
        release.set()
    assert len(sent) == 2 and guard.steps == 2


def _until(check, seconds):
    import time

    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.01)
    return check()


def test_the_wait_for_a_turn_counts_against_task_seconds(engine):
    import threading

    clock = Clock()
    guard = Guard({"task_seconds": 60}, clock=clock)
    turn = inference._request_lock(guard)
    turn.acquire()
    out = []

    def ask():
        try:
            _manager([]).chat_with_tools("m", [], TOOLS, guard=guard)
        except RunawayTripped as stop:
            out.append(stop.reason)

    asker = threading.Thread(target=ask, daemon=True)
    try:
        asker.start()
        assert not _until(lambda: out, 0.3)  # waiting, with time left
        clock.now += 61
        asker.join(30)
    finally:
        turn.release()
    assert out == ["seconds"] and engine["bodies"] == []


def test_a_wait_for_a_turn_with_a_clock_that_stands_still_ends(engine, caplog):
    import threading
    import time

    guard = Guard({"task_seconds": 1}, clock=Clock())
    turn = inference._request_lock(guard)
    turn.acquire()
    out = []

    def ask():
        try:
            _manager([]).chat_with_tools("m", [], TOOLS, guard=guard)
        except RunawayTripped as stop:
            out.append(stop.reason)

    began = time.monotonic()
    asker = threading.Thread(target=ask, daemon=True)
    try:
        asker.start()
        asker.join(60)
    finally:
        turn.release()
    # The time left was 1 s: the wait ends after about that, well within 60.
    assert out == ["fault"] and time.monotonic() - began < 60
    assert engine["bodies"] == []
    assert "the guard's clock did not move" in caplog.text


class Slotted:
    """A guard with no weak reference: its methods are a Guard's."""

    __slots__ = ("inner",)

    def __init__(self):
        self.inner = Guard()

    def before_request(self, *args):
        return self.inner.before_request(*args)

    def time_left(self):
        return self.inner.time_left()

    def after_reply(self, *args):
        return self.inner.after_reply(*args)

    def before_round(self, *args):
        return self.inner.before_round(*args)

    def after_result(self, *args):
        return self.inner.after_result(*args)

    def error(self):
        return self.inner.error()


def test_a_guard_that_cannot_be_held_to_one_request_is_a_fault(engine):
    with pytest.raises(RunawayTripped) as stop:
        inference.OllamaInterface().chat_with_tools("m", [], TOOLS, guard=Slotted())
    assert stop.value.reason == "fault" and engine["bodies"] == []


def test_the_bound_callable_keeps_the_name_of_fn():
    def fetch():
        """Fetch."""

    bound = rw.in_task_context(fetch)
    assert bound.__name__ == "fetch" and bound.__doc__ == "Fetch."


# -- a task file entry, and what never overwrites a hold ----------------------------------


@pytest.mark.parametrize(
    "status", [["pending"], {"a": 1}, [{"b": [1]}], 1.5, True, False]
)
def test_a_status_of_any_json_type_holds_that_task_alone(tmp_path, status):
    scheduler = _scheduler(tmp_path)
    bad = scheduler.create_task("agent-1", "work", {})
    good = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[bad]["status"] = status
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    again = _scheduler(tmp_path)
    again.register_handler("work", lambda p: 3)
    assert set(again.tasks) == {bad, good}  # nothing set aside
    assert again.tasks[bad].status == "held"
    assert again.tasks[bad].held["reason"] == "status"
    assert asyncio.run(again.process_queue()) == [3]
    assert again.tasks[good].status == "completed"


def _held_by_permit(tmp_path, refuse):
    task_ref = {}
    hold = {"reason": "steps", "limit": "task_steps", "count": 2, "value": 1}

    def permit(kind, target):
        if kind == "run":
            task = task_ref["task"]
            task.status, task.held = "held", dict(hold)
            if refuse:
                raise PermissionError("no")

    scheduler = TaskScheduler(str(tmp_path), permit=permit)
    ran = []
    scheduler.register_handler("work", lambda p: ran.append(1))
    task_id = scheduler.create_task("agent-1", "work", {})
    task_ref["task"] = scheduler.tasks[task_id]
    _run(scheduler, task_id)
    return scheduler.tasks[task_id], ran, hold


@pytest.mark.parametrize("refuse", [True, False])
def test_a_hold_set_before_the_handler_runs_is_never_overwritten(tmp_path, refuse):
    task, ran, hold = _held_by_permit(tmp_path, refuse)
    assert ran == [] and task.status == "held" and task.held == hold
    assert task.error is None


def test_a_hold_set_while_the_start_is_recorded_stands(tmp_path):
    hold = {"reason": "steps", "limit": "task_steps", "count": 2, "value": 1}
    ref = {}

    def audit(action, resource, details):
        if action == "task_state_changed" and details.get("to") == "running":
            task = ref["task"]
            task.status, task.held = "held", dict(hold)
            raise OSError("audit full")

    scheduler = TaskScheduler(str(tmp_path), audit=audit)
    scheduler.register_handler("work", lambda p: 1)
    task_id = scheduler.create_task("agent-1", "work", {})
    ref["task"] = scheduler.tasks[task_id]
    with pytest.raises(OSError):
        _run(scheduler, task_id)
    assert ref["task"].status == "held" and ref["task"].held == hold


def test_a_hold_set_before_the_handler_check_stands(tmp_path):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "nobody", {})
    task = scheduler.tasks[task_id]
    task.status = "running"  # a stop left it running

    def permit_hold():
        task.status, task.held = "held", {"reason": "x"}

    # Held between the claim and the check for a handler: it stays held.
    real = scheduler._claim

    def claim(t, statuses):
        got = real(t, statuses)
        permit_hold()
        return got

    scheduler._claim = claim
    _run(scheduler, task_id)
    assert task.status == "held" and task.error is None


@pytest.mark.parametrize("where", ["create", "run"])
def test_an_interrupt_in_the_refusal_record_goes_on(tmp_path, where):
    def interrupted(*args):
        raise KeyboardInterrupt

    if where == "create":
        scheduler = TaskScheduler(
            str(tmp_path), delegation=lambda: list("abcde"), refused=interrupted
        )
        with pytest.raises(KeyboardInterrupt):
            scheduler.create_task("f", "work", {})
        return
    scheduler = TaskScheduler(str(tmp_path), refused=interrupted)
    _slow_counting(scheduler, [])
    task = scheduler.tasks[scheduler.create_task("agent-1", "work", {})]

    async def twice():
        return await asyncio.gather(
            scheduler.execute_task(task), scheduler.execute_task(task),
            return_exceptions=True,
        )  # fmt: skip

    with pytest.raises(KeyboardInterrupt):
        asyncio.run(twice())


def test_a_failed_refusal_record_is_logged_by_its_type(tmp_path, caplog):
    def failing(*args):
        raise OSError(SECRET)

    scheduler = TaskScheduler(
        str(tmp_path), delegation=lambda: list("abcde"), refused=failing
    )
    with caplog.at_level(logging.ERROR), pytest.raises(KernelRefusal):
        scheduler.create_task("f", "work", {})
    assert "A refusal could not be recorded: OSError" in caplog.text
    assert SECRET not in caplog.text


def test_a_failure_as_a_cancelled_task_stops_is_logged_and_the_stop_goes_on(
    engine, tmp_path, caplog, monkeypatch
):
    scheduler = _scheduler(tmp_path, {"task_steps": 1})
    manager = _manager([])
    stopping = []

    def handler(payload):
        try:
            manager.chat_with_tools("m", [], TOOLS)
        except RunawayTripped:
            stopping.append(1)
            raise asyncio.CancelledError from None

    real_save = scheduler.save_tasks

    def save():
        if stopping:
            raise OSError(SECRET)
        real_save()

    scheduler.save_tasks = save
    real_snapshot = Guard.snapshot

    def snapshot(self):
        if stopping:
            raise ValueError(SECRET)
        return real_snapshot(self)

    monkeypatch.setattr(Guard, "snapshot", snapshot)
    scheduler.register_handler("work", handler)
    engine["replies"] = _calls(3)
    task_id = scheduler.create_task("agent-1", "work", {})
    with caplog.at_level(logging.ERROR), pytest.raises(asyncio.CancelledError):
        _run(scheduler, task_id)
    assert "Task counters could not be read: ValueError" in caplog.text
    assert "Task could not be saved as it stopped: OSError" in caplog.text
    assert SECRET not in caplog.text
    assert scheduler.tasks[task_id].status == "held"  # in memory, not on disk


def test_the_refused_run_entry_carries_the_agents_sponsor_facts(kernel):
    agent_id = kernel.register_agent("Helper", "worker")
    sched = kernel.agent_runtime.scheduler
    _slow_counting(sched, [])
    task = sched.tasks[kernel.create_task(agent_id, "work", {})]
    _two_runs(sched, task)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    assert denied[0]["details"]["unsponsored"] == "missing"
    assert {"sponsor", "manifest"} <= set(denied[0]["details"])


def test_a_trip_after_the_task_ended_pauses_the_agent_and_holds_no_task(
    kernel, engine, monkeypatch
):
    import inference as flat_inference

    import core.kernel as flat
    from core.kernel.data_plane.agent_manifest import pause

    monkeypatch.setattr(flat, "task_limits", lambda store, agent: {"task_steps": 2})
    agent_id = kernel.register_agent("Helper", "worker")
    manager = kernel.inference_manager()
    flat_inference.set_tool_dispatcher(
        lambda calls: [{"role": "tool", "content": "{}"}] * len(calls)
    )
    sched = kernel.agent_runtime.scheduler
    seen = {}

    async def handler(payload):
        gate = seen["gate"] = asyncio.Event()

        async def late():
            await gate.wait()
            manager.chat_with_tools("m", [], TOOLS, max_iterations=1000)

        seen["late"] = asyncio.create_task(late())

    async def main():
        await sched.process_queue()
        task_id = next(iter(sched.tasks))
        assert sched.tasks[task_id].status == "completed"
        seen["gate"].set()
        try:
            await seen["late"]
        except RunawayTripped:
            seen["tripped"] = True
        return task_id

    sched.register_handler("work", handler)
    engine["replies"] = _calls(5)
    try:
        kernel.create_task(agent_id, "work", {}, by=agent_id)
        task_id = asyncio.run(main())
    finally:
        flat_inference.set_tool_dispatcher(None)
    assert seen["tripped"] and len(engine["bodies"]) == 2
    # The task had ended: it holds nothing, and the agent is paused all the same.
    assert (
        sched.tasks[task_id].status == "completed" and sched.tasks[task_id].held is None
    )
    assert kernel.agent_runtime.get_status()["held_tasks"] == 0
    tripped = _entries(kernel, "runaway_tripped")
    assert len(tripped) == 1 and tripped[0]["resource"] == task_id
    assert tripped[0]["details"]["agent"] == "Helper"
    record = pause(kernel.data_plane.data_dir, "Helper")
    assert record is not None and record["trip"] == tripped[0]["details"]["trip"]


def test_a_trip_held_task_with_a_long_delegated_by_is_held_again_after_a_release(
    tmp_path,
):
    ran = []
    released = []
    scheduler = TaskScheduler(
        str(tmp_path), release=lambda task: {"outcome": "resumed"} if released else None
    )
    scheduler.register_handler("work", ran.append)
    task_id = scheduler.create_task("e", "work", {})
    task = scheduler.tasks[task_id]
    task.delegated_by = list("abcdef")
    task.status = "held"
    task.held = {"reason": "steps", "trip": "a" * 16, "limit": "task_steps",
                 "count": 6, "value": 5}  # fmt: skip
    asyncio.run(scheduler.process_queue())
    assert task.status == "held" and task.held["trip"] == "a" * 16
    released.append(True)
    asyncio.run(scheduler.process_queue())
    assert ran == [] and task.status == "held"
    assert _hold_without_trip(task) == ("delegation", "-", 0, 0)
    assert _saved(tmp_path)[task_id]["held"]["reason"] == "delegation"


# -- a hold set at load is saved, with its time, and recorded once ---------------------


AT = datetime(2026, 12, 1, 12, 30, tzinfo=timezone.utc)


def _loaded_with(tmp_path, change, **hooks):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    change(data[task_id])
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    seen = []
    again = TaskScheduler(
        str(tmp_path),
        audit=lambda action, resource, details: seen.append(
            (action, resource, details)
        ),
        now=lambda: AT,
        **hooks,
    )
    return again, task_id, seen


@pytest.mark.parametrize(
    "change,reason,before",
    [
        (lambda t: t.update(status="paused"), "status", "(not a status)"),
        (lambda t: t.update(status=["x"]), "status", "(not a status)"),
        (lambda t: t.update(delegated_by="CEO"), "delegation", "pending"),
        (lambda t: t.update(delegated_by="CEO", status="running"), "delegation",
         "running"),
    ],
)  # fmt: skip
def test_a_hold_set_at_load_is_saved_with_its_time_and_recorded_once(
    tmp_path, change, reason, before
):
    again, task_id, seen = _loaded_with(tmp_path, change)
    held = {"reason": reason, "limit": "-", "count": 0, "value": 0,
            "since": "2026-12-01T12:30:00Z"}  # fmt: skip
    assert again.tasks[task_id].held == held
    saved = _saved(tmp_path)[task_id]
    assert saved["status"] == "held" and saved["held"] == held
    assert seen == [("task_state_changed", task_id, {"from": before, "to": "held"})]
    TaskScheduler(str(tmp_path), audit=lambda *entry: seen.append(entry))
    assert len(seen) == 1  # held already: nothing is held or recorded again


def test_a_hold_at_load_that_cannot_be_saved_is_logged_by_type_and_still_recorded(
    tmp_path, monkeypatch, caplog
):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["delegated_by"] = "CEO"
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    seen = []

    def fail(self):
        raise OSError("disk detail that is not logged")

    monkeypatch.setattr(TaskScheduler, "save_tasks", fail)
    with caplog.at_level(logging.ERROR):
        again = TaskScheduler(str(tmp_path), audit=lambda *entry: seen.append(entry))
    assert again.tasks[task_id].status == "held"
    assert seen == [  # recorded once, though the save failed
        ("task_state_changed", task_id, {"from": "pending", "to": "held"})
    ]
    assert "OSError" in caplog.text and "disk detail" not in caplog.text


def test_a_hold_at_load_whose_entry_cannot_be_written_does_not_stop_the_start(
    tmp_path, caplog
):
    scheduler = _scheduler(tmp_path)
    task_id = scheduler.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["status"] = "paused"
    (tmp_path / "tasks.json").write_text(json.dumps(data))

    def failing(action, resource, details):
        raise OSError("log detail that is not logged")

    with caplog.at_level(logging.ERROR):
        again = TaskScheduler(str(tmp_path), audit=failing)
    assert again.tasks[task_id].status == "held"
    assert _saved(tmp_path)[task_id]["status"] == "held"
    assert "OSError" in caplog.text and "log detail" not in caplog.text


def test_a_counters_hold_at_a_run_carries_the_time_of_the_clock_given(tmp_path):
    scheduler = TaskScheduler(str(tmp_path), now=lambda: AT)
    scheduler.register_handler("work", lambda p: None)
    task_id = scheduler.create_task("agent-1", "work", {})
    scheduler.tasks[task_id].counters = "x"
    asyncio.run(scheduler.process_queue())
    assert scheduler.tasks[task_id].held["since"] == "2026-12-01T12:30:00Z"
