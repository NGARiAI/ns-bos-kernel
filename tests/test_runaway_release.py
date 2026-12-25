"""The pause and the release of a runaway trip (docs/RUNAWAY.md): a trip of
an agent's task pauses the agent, file first and then one keyed entry; the
kernel refuses the paused agent in every mode, keeps its queued tasks
pending and lets other agents run; `agents trips` lists the trip, and
`agents release` resumes or ends the held task with an operator's card,
within the approval-fatigue rules; posture and the AI bill of materials
show the pause."""

import asyncio
import io
import json
import logging
import os
import signal
import stat
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet
from test_agent_manifest_v2 import _sponsor, site  # noqa: F401 - fixture used below
from test_runaway import DONE, SECRET, TOOLS, _fn, _reply, loop  # noqa: F401

from core.kernel import inference
from core.kernel.agent_runtime import TaskScheduler, TaskStatus, _extended
from core.kernel.data_plane import agent_trips, agents_cli, append_audit
from core.kernel.data_plane.agent_manifest import (
    CEILINGS,
    PAUSED,
    TRIP_REASONS,
    ManifestError,
    check_agent,
    file_pause,
    pause,
    pause_path,
    release_path,
)
from core.kernel.data_plane.operator_auth import OperatorAuthError
from core.kernel.data_plane.roles import roles_bytes
from core.kernel.inference import runaway as rw

TRIP_FIELDS = {
    "version", "trip", "agent", "task", "reason", "limit", "count", "value",
    "source", "paused_at",
}  # fmt: skip
PIN = "123456"


class Killed(BaseException):
    """The process stopped where nothing in the kernel catches it."""


class Terminal(io.StringIO):
    """Standard input as a terminal a person types at."""

    def isatty(self):
        return True


def _calls(n, start=0):
    return [
        _reply(_fn("get_weather", {"city": f"c{i}"}), prompt_eval_count=1, eval_count=1)
        for i in range(start, start + n)
    ]


def _flat_dispatch():
    import inference as flat

    flat.set_tool_dispatcher(
        lambda calls: [{"role": "tool", "content": "{}"}] * len(calls)
    )
    return flat


def _chatting(manager):
    def handler(payload):
        return manager.chat_with_tools("m", [], TOOLS, max_iterations=1000)

    return handler


def _log(store):
    path = store / "audit" / "sovereign_audit.log"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _entries(store, *actions):
    return [e for e in _log(store) if e["action"] in actions]


def _queue(kernel):
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())


def _task(kernel, task_id):
    return kernel.agent_runtime.scheduler.tasks[task_id]


# -- a kernel that lets unsponsored agents run -----------------------------------------


@pytest.fixture
def kernel(loop, tmp_path, monkeypatch):  # noqa: F811 - the imported fixture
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
    import core.kernel as flat

    def two_steps(store, agent):
        flat.check_agent(store, agent)  # a pause refuses as it does for real
        return {"task_steps": 2}

    def limits(store, agent):
        try:
            return two_steps(store, agent)
        except Exception as exc:  # the kernel's copy of ManifestError
            if getattr(exc, "reason", None) == "missing":
                return {"task_steps": 2}
            raise

    monkeypatch.setattr(flat, "task_limits", limits)
    made = NSBOSKernel(data_dir=str(data))
    made.store = data / "sovereign"
    made.engine = loop
    dispatch = _flat_dispatch()
    yield made
    dispatch.set_tool_dispatcher(None)


def _trip(kernel, name="Helper"):
    """Register name, run one task of it to its two-step ceiling, and give
    (agent id, task id)."""
    agent_id = kernel.agent_runtime.registry.find_by_name(name)
    agent_id = agent_id.agent_id if agent_id else kernel.register_agent(name, "worker")
    manager = kernel.inference_manager()
    kernel.agent_runtime.scheduler.register_handler("work", _chatting(manager))
    kernel.engine["replies"] = _calls(5)
    task_id = kernel.create_task(agent_id, "work", {}, by=agent_id)
    _queue(kernel)
    return agent_id, task_id


def test_a_trip_of_an_agents_task_pauses_it_file_first_then_one_entry(
    kernel, monkeypatch, caplog
):
    seen = []
    record = kernel.data_plane.record

    def watching(action, actor, resource, details):
        if action == "runaway_tripped":
            seen.append(pause(kernel.store, "Helper"))
        return record(action, actor, resource, details)

    monkeypatch.setattr(kernel.data_plane, "record", watching)
    with caplog.at_level(logging.WARNING):
        _, task_id = _trip(kernel)
    path = pause_path(kernel.store, "Helper")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    held = json.loads(path.read_text())
    assert set(held) == TRIP_FIELDS
    assert held["agent"] == "Helper" and held["task"] == task_id
    assert (held["reason"], held["limit"], held["count"], held["value"]) == (
        "steps", "task_steps", 3, 2,
    )  # fmt: skip
    assert held["source"] == "default" and held["version"] == 1
    assert seen == [held]  # on disk when the entry was written
    (entry,) = _entries(kernel.store, "runaway_tripped")
    assert entry["resource"] == task_id
    assert entry["details"] == {
        "reason": "steps", "limit": "task_steps", "count": 3, "value": 2,
        "trip": held["trip"], "agent": "Helper",
    }  # fmt: skip
    task = _task(kernel, task_id)
    assert task.status == "held" and task.held["trip"] == held["trip"]
    assert f"Runaway trip {held['trip']}: agent Helper is paused" in caplog.text
    assert SECRET not in path.read_text() and "get_weather" not in path.read_text()
    assert kernel.data_plane.verify_audit_integrity()


def test_a_paused_agent_is_refused_in_enforce_monitor_and_unsponsored_modes(
    kernel, monkeypatch
):
    from core.kernel import UnsponsoredAgentError

    agent_id, _ = _trip(kernel)
    for monitor in (False, True):
        kernel.monitor = monitor
        with pytest.raises(UnsponsoredAgentError, match=r"\(paused\)"):
            kernel.store_data("k", 1, by=agent_id)
    kernel.allow_unsponsored = False
    with pytest.raises(UnsponsoredAgentError, match=r"\(paused\)"):
        kernel.publish_event("t", {}, by=agent_id)
    with pytest.raises(ManifestError) as refused:
        check_agent(kernel.store, "Helper")
    assert refused.value.reason == PAUSED == "paused"
    assert "is paused by trip" in str(refused.value)
    denied = _entries(kernel.store, "agent_denied")
    assert any(e["details"].get("reason") == "paused" for e in denied)
    assert not _entries(kernel.store, "agent_would_deny")


def test_queued_tasks_of_a_paused_agent_stay_pending_and_other_agents_run(kernel):
    agent_id, _ = _trip(kernel)
    other = kernel.register_agent("Other", "worker")
    ran = []
    kernel.agent_runtime.scheduler.register_handler("note", lambda p: ran.append(p))
    waiting = kernel.create_task(agent_id, "note", {"who": "paused"})
    going = kernel.create_task(other, "note", {"who": "other"})
    for _ in range(3):
        _queue(kernel)
    assert _task(kernel, waiting).status == "pending"
    assert _task(kernel, waiting).error is None
    assert _task(kernel, going).status == "completed"
    assert ran == [{"who": "other"}]
    runs = [e for e in _entries(kernel.store, "agent_denied") if e["resource"] == "run"]
    # The first refusal one by one, the rest folded into counts.
    assert [e["details"]["reason"] for e in runs][:1] == ["paused"]
    assert {e["details"]["reason"] for e in runs[1:]} <= {"counted"}


def test_a_paused_agents_requests_are_refused_before_the_engine_and_folded(kernel):
    from core.kernel import PermissionDeniedError

    agent_id = kernel.register_agent("Helper", "worker")
    manager = kernel.inference_manager()
    outcomes = []

    def handler(payload):
        task = inference._in_task()[0]
        file_pause(kernel.store, {
            "version": 1, "trip": "0" * 16, "agent": "Helper", "task": task,
            "reason": "repeat", "limit": "repeat_calls", "count": 3, "value": 3,
            "source": "default", "paused_at": "2026-11-27T00:00:00Z",
        })  # fmt: skip
        for _ in range(1000):
            try:
                manager.chat_with_tools("m", [], TOOLS)
            except PermissionDeniedError as exc:
                outcomes.append(str(exc))
        for call in (manager.chat, manager.generate):
            with pytest.raises(PermissionDeniedError):
                call("m", [] if call is manager.chat else "p")

    kernel.agent_runtime.scheduler.register_handler("work", handler)
    kernel.create_task(agent_id, "work", {})
    _queue(kernel)
    assert kernel.engine["bodies"] == []  # nothing sent: nothing spent
    assert len(outcomes) == 1000 and "(paused)" in outcomes[0]
    kernel._record_counts()
    acts = [e for e in _entries(kernel.store, "agent_denied") if e["resource"] == "act"]
    one_by_one = [e for e in acts if e["details"]["reason"] == "paused"]
    counted = [e for e in acts if e["details"]["reason"] == "counted"]
    assert len(one_by_one) == 1 and one_by_one[0]["actor"] == "agent:Helper"
    assert len(counted) <= 2  # at most one a minute, and the rest at the count
    assert 1 + sum(e["details"]["count"] for e in counted) == 1002


def test_a_second_trip_while_paused_writes_no_file_and_no_entry(kernel):
    agent_id, _ = _trip(kernel)
    before = pause_path(kernel.store, "Helper").read_bytes()
    second = kernel.agent_runtime.scheduler.create_task(agent_id, "work", {})
    details = {"reason": "repeat", "limit": "repeat_calls", "count": 3, "value": 3}
    kernel._audit("runaway_tripped", second, details)
    task = _task(kernel, second)
    task.held = dict(details)
    trip = kernel._task_tripped(task)
    assert trip == json.loads(before)["trip"]
    assert pause_path(kernel.store, "Helper").read_bytes() == before
    assert len(_entries(kernel.store, "runaway_tripped")) == 1


def test_a_trip_of_a_task_of_no_agent_holds_the_task_and_pauses_nothing(kernel):
    def handler(payload):
        raise rw.RunawayTripped(rw.Trip("repeat", "repeat_calls", 3, 3))

    kernel.agent_runtime.scheduler.register_handler("work", handler)
    task_id = kernel.create_task("no-such-agent", "work", {})
    _queue(kernel)
    assert _task(kernel, task_id).status == "held"
    assert "trip" not in _task(kernel, task_id).held
    details = {"reason": "repeat", "limit": "repeat_calls", "count": 3, "value": 3}
    kernel._audit("runaway_tripped", task_id, dict(details))
    assert not (kernel.store / "agents" / "paused").exists()
    (entry,) = _entries(kernel.store, "runaway_tripped")
    assert entry["details"] == details


def test_a_trip_no_manager_recorded_pauses_and_is_recorded_at_the_hold(kernel):
    agent_id = kernel.register_agent("Helper", "worker")

    def handler(payload):
        raise rw.RunawayTripped(rw.Trip("errors", "tool_errors", 3, 3))

    kernel.agent_runtime.scheduler.register_handler("work", handler)
    task_id = kernel.create_task(agent_id, "work", {})
    _queue(kernel)
    held = pause(kernel.store, "Helper")
    assert held["reason"] == "errors" and held["task"] == task_id
    (entry,) = _entries(kernel.store, "runaway_tripped")
    assert (
        entry["details"]["trip"] == held["trip"] == _task(kernel, task_id).held["trip"]
    )


def test_a_crash_between_the_pause_file_and_its_entry_leaves_the_agent_paused(
    kernel, monkeypatch, capsys
):
    from core.kernel import NSBOSKernel, posture

    record = kernel.data_plane.record

    def killed(action, actor, resource, details):
        if action == "runaway_tripped":
            raise Killed()
        return record(action, actor, resource, details)

    monkeypatch.setattr(kernel.data_plane, "record", killed)
    with pytest.raises(Killed):
        _trip(kernel)
    held = pause(kernel.store, "Helper")
    assert held is not None and not _entries(kernel.store, "runaway_tripped")
    again = NSBOSKernel(data_dir=str(kernel.data_dir))  # the restart
    assert again.agent_runtime.scheduler.tasks
    with pytest.raises(ManifestError, match="paused"):
        check_agent(kernel.store, "Helper")
    found = posture.check_runaway_trips(posture.Store(kernel.store, {}))
    assert found.status == posture.FAIL
    assert f"trip {held['trip']} (steps) with no runaway_tripped entry" in found.reason
    assert agents_cli.cli(["trips"], {"NGARI_DATA_DIR": str(kernel.data_dir)}) == 1
    assert held["trip"] in capsys.readouterr().out


def test_agents_trips_lists_each_open_trip_and_exits_1_while_one_is_open(
    kernel, capsys
):
    env = {"NGARI_DATA_DIR": str(kernel.data_dir)}
    assert agents_cli.cli(["trips"], env) == 0
    assert capsys.readouterr().out == "no open trips\n"
    _, task_id = _trip(kernel)
    trip = pause(kernel.store, "Helper")["trip"]
    assert agents_cli.cli(["trips"], env) == 1
    out = capsys.readouterr().out
    assert out.startswith(
        f"{trip}  Helper  task {task_id}  steps (task_steps 3 of 2, default)  paused "
    )
    assert out.rstrip().endswith("s ago")
    pause_path(kernel.store, "Broken").write_text("not json")
    assert agents_cli.cli(["trips"], env) == 1
    assert "Broken: paused by a record that does not read" in capsys.readouterr().out
    assert agents_cli.cli(["list"], env) == 1
    assert "Helper: PAUSED: Helper is paused by trip" in capsys.readouterr().out


def test_a_pause_record_that_is_a_fifo_pauses_and_is_never_waited_on(tmp_path):
    store = tmp_path / "sovereign"
    path = pause_path(store, "Helper")
    path.parent.mkdir(parents=True)
    os.mkfifo(path)
    signal.alarm(10)
    try:
        assert pause(store, "Helper") == {}
        log = store / "audit" / "sovereign_audit.log"
        log.parent.mkdir()
        os.mkfifo(log)
        with pytest.raises(OSError):
            list(agent_trips.log_entries(log, ("runaway_tripped",)))
    finally:
        signal.alarm(0)


def test_a_released_trip_pauses_nothing_and_a_damaged_record_pauses(tmp_path):
    store = tmp_path / "sovereign"
    path = pause_path(store, "Helper")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"trip": "a" * 16}))
    assert pause(store, "Helper") == {"trip": "a" * 16}
    release_path(store, "a" * 16).parent.mkdir()
    release_path(store, "a" * 16).write_text("{}")
    assert pause(store, "Helper") is None
    check = pause_path(store, "Other")
    check.write_text(json.dumps({"trip": "not an id"}))
    assert pause(store, "Other") == {}


def test_the_trip_reasons_are_the_guards(tmp_path):
    assert TRIP_REASONS == rw.REASONS
    assert set(CEILINGS) == {"task_steps", "task_tool_calls", "task_tokens",
                             "task_seconds"}  # fmt: skip
    assert TaskStatus.ENDED.value == "ended"


def test_an_extension_raises_a_ceiling_by_at_most_its_own_value():
    assert _extended({"task_steps": 5}, {"task_steps": 3})["task_steps"] == 8
    assert _extended({"task_steps": 5}, {"task_steps": 50})["task_steps"] == 10
    assert _extended({}, {"task_seconds": 900})["task_seconds"] == 1800
    assert _extended({"task_steps": 900}, {"task_steps": 900})["task_steps"] == 1000
    assert _extended({"task_steps": 5}, None) == {"task_steps": 5}
    for bad in ({"repeat_calls": 1}, {"task_steps": 0}, {"task_steps": True}, []):
        with pytest.raises(ValueError):
            _extended({}, bad)


def test_a_release_record_that_does_not_read_leaves_the_task_held(kernel, caplog):
    _, task_id = _trip(kernel)
    trip = pause(kernel.store, "Helper")["trip"]
    path = release_path(kernel.store, trip)
    path.parent.mkdir()
    for bad in ({"trip": trip, "outcome": "maybe"},
                {"trip": "b" * 16, "outcome": "resumed"},
                {"trip": trip, "outcome": "resumed", "extend": "repeat_calls",
                 "extend_by": 1},
                {"trip": trip, "outcome": "ended", "extend": "task_steps",
                 "extend_by": 1},
                {"trip": trip, "outcome": "resumed", "extend": "task_steps",
                 "extend_by": 0},
                {"trip": trip, "outcome": "resumed", "extend": "task_steps",
                 "extend_by": 1001}):  # fmt: skip
        path.write_text(json.dumps(bad))
        caplog.clear()
        with caplog.at_level(logging.ERROR):
            _queue(kernel)
        assert _task(kernel, task_id).status == "held"
        assert "A release could not be read: ValueError" in caplog.text, bad
    path.write_text(json.dumps({"trip": trip, "outcome": "ended"}))
    _queue(kernel)
    assert _task(kernel, task_id).status == "ended"


def test_an_ended_task_is_never_run_again(tmp_path):
    scheduler = TaskScheduler(str(tmp_path))
    ran = []
    scheduler.register_handler("work", ran.append)
    task_id = scheduler.create_task("agent-1", "work", {})
    scheduler.tasks[task_id].status = "ended"
    scheduler.save_tasks()
    again = TaskScheduler(str(tmp_path))
    again.register_handler("work", ran.append)
    asyncio.run(again.process_queue())
    assert asyncio.run(again.execute_task(again.tasks[task_id])) is None
    assert ran == [] and again.tasks[task_id].status == "ended"


# -- the release, with a card ----------------------------------------------------------


@pytest.fixture
def card(loop, site, tmp_path, monkeypatch):  # noqa: F811 - the imported fixtures
    """A sponsored agent, Worker, with a ceiling of 2 steps a task, a kernel
    that runs its tasks against the fake engine, and a terminal at which
    the operator types Worker."""
    from core.kernel import NSBOSKernel

    store, env = site
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    monkeypatch.delenv("NGARI_ALLOW_UNSPONSORED_AGENTS", raising=False)
    monkeypatch.delenv("NGARI_REQUIRE_SIGNED_MODELS", raising=False)
    assert (
        _sponsor(
            tmp_path, env, "--task-steps", "2", "--task-for", "Worker", agent="Worker"
        )
        == 0
    )
    kernel = NSBOSKernel()
    kernel.store, kernel.engine, kernel.env, kernel.tmp = store, loop, env, tmp_path
    kernel.worker = kernel.register_agent("Worker", "strategic")
    kernel.manager = kernel.inference_manager()
    kernel.agent_runtime.scheduler.register_handler("work", _chatting(kernel.manager))
    monkeypatch.setattr("sys.stdin", Terminal("Worker\n"))
    dispatch = _flat_dispatch()
    yield kernel
    dispatch.set_tool_dispatcher(None)


def _tripped(card):
    card.engine["replies"] = _calls(5)
    task_id = card.create_task(card.worker, "work", {}, by=card.worker)
    _queue(card)
    return task_id, pause(card.store, "Worker")["trip"]


def _release(card, trip, *how, pin="pin", typed="Worker"):
    import sys

    sys.stdin = Terminal(typed + "\n")
    pin_file = card.tmp / pin
    if not pin_file.exists():
        pin_file.write_text("999999")
        pin_file.chmod(0o600)
    argv = ["release", trip, *how, "--pin-file", str(pin_file)]
    return agents_cli.cli(argv, card.env)


def _refusals(card):
    return [
        e["details"]["reason"] for e in _entries(card.store, "runaway_release_refused")
    ]


def test_a_release_on_a_card_at_its_final_try_is_refused_before_the_pin(
    card, monkeypatch, capsys
):
    from core.kernel.data_plane import card_checks as cc
    from core.kernel.data_plane.operator_auth import CardAuthenticator

    _, trip = _tripped(card)
    logins = []
    real = CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            logins.append(args)
        return real(self, work, *args, **kw)

    class Scripted:
        def __call__(self, module, token):
            return self

        def inspect(self):
            return cc.CardState(tries=1, total=3)

    monkeypatch.setattr(CardAuthenticator, "_tool", counting)
    monkeypatch.setattr(cc, "make_inspector", Scripted())
    assert _release(card, trip, "--end", pin="pin") == 1
    assert "final-try-ok" in capsys.readouterr().err
    assert logins == [] and pause(card.store, "Worker") is not None
    (refused,) = _entries(card.store, "runaway_release_refused")
    assert (refused["resource"], refused["details"]) == (
        "Worker", {"reason": "final try", "trip": trip},
    )  # fmt: skip
    assert _release(card, trip, "--end", "--final-try-ok") == 0
    assert len(logins) == 1


def test_a_sponsor_resumes_a_ceiling_trip_once_with_a_raised_ceiling(
    card, monkeypatch, capsys
):
    task_id, trip = _tripped(card)
    held = pause(card.store, "Worker")
    assert held["source"] == "manifest" and len(card.engine["bodies"]) == 2
    assert _release(card, trip, "--resume", "--extend", "task_steps", "2") == 0
    out = capsys.readouterr().out
    assert f"trip {trip} released by Jane Doe (jdoe): Worker's pause is lifted" in out
    assert "task_steps raised by 2 for this task" in out
    assert pause(card.store, "Worker") is None
    assert not pause_path(card.store, "Worker").exists()
    kept = json.loads(release_path(card.store, trip).read_text())
    assert kept["outcome"] == "resumed" and kept["by"]["user"] == "jdoe"
    assert stat.S_IMODE(release_path(card.store, trip).stat().st_mode) == 0o600
    (entry,) = _entries(card.store, "runaway_released")
    assert (entry["actor"], entry["resource"]) == ("jdoe", task_id)
    assert entry["details"] == {
        "trip": trip, "outcome": "resumed", "operator": "jdoe", "agent": "Worker",
        "fingerprint": kept["by"]["fingerprint"], "extend": "task_steps",
        "extend_by": 2,
    }  # fmt: skip
    assert "mac" not in entry
    # The keyless entry after the kernel's keyed ones keeps the chain whole.
    assert card.data_plane.verify_audit_integrity()
    check_agent(card.store, "Worker")
    card.engine["replies"] = _calls(5, start=10)
    _queue(card)
    task = _task(card, task_id)
    assert task.extended == {"task_steps": 2}
    assert len(card.engine["bodies"]) == 4  # two more steps: the ceiling is 4
    assert task.status == "held" and task.held["value"] == 4
    moved = [e["details"]["to"] for e in _entries(card.store, "task_state_changed")
             if e["resource"] == task_id]  # fmt: skip
    assert moved == ["running", "held", "pending", "running", "held"]
    second = pause(card.store, "Worker")["trip"]
    assert second != trip and pause(card.store, "Worker")["source"] == "extended"
    # A second raise of the same ceiling for the task is refused.
    assert _release(card, second, "--resume", "--extend", "task_steps", "4") == 1
    assert "raised once already" in capsys.readouterr().err
    assert _refusals(card) == ["extended"]
    log = (card.store / "audit" / "sovereign_audit.log").read_text()
    assert json.dumps(PIN) not in log and str(card.tmp) not in log
    assert SECRET not in log


def test_resuming_a_ceiling_trip_needs_an_extend_of_that_ceiling_within_its_value(
    card, capsys
):
    _, trip = _tripped(card)
    for how, word in (
        (["--resume"], "no extend"),
        (["--resume", "--extend", "task_tokens", "2"], "wrong limit"),
        (["--resume", "--extend", "task_steps", "3"], "too large"),
    ):
        assert _release(card, trip, *how) == 1
        assert _refusals(card)[-1] == word
    assert "--extend task_steps N, at most 2" in capsys.readouterr().err
    assert _release(card, trip, "--end", "--extend", "task_steps", "1") == 1
    assert _release(card, trip, "--resume", "--extend", "repeat_calls", "1") == 1
    assert pause(card.store, "Worker")["trip"] == trip  # still paused


def test_a_breaker_trip_resumes_without_extend_and_refuses_one(card, capsys):
    task_id = card.create_task(card.worker, "work", {}, by=card.worker)
    task = _task(card, task_id)
    task.status, task.held = "held", {"reason": "repeat", "limit": "repeat_calls",
                                      "count": 3, "value": 3}  # fmt: skip
    trip = card._task_tripped(task)
    task.held["trip"] = trip
    assert _release(card, trip, "--resume", "--extend", "task_steps", "1") == 1
    assert _refusals(card) == ["not a ceiling"]
    assert _release(card, trip, "--resume") == 0
    card.engine["replies"] = [DONE]
    _queue(card)
    assert _task(card, task_id).status == "completed"
    assert _task(card, task_id).extended is None


def test_resuming_needs_the_sponsor_role_refused_before_the_pin(card, capsys):
    _, trip = _tripped(card)
    (card.store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    # A wrong PIN: a refusal for the role shows the PIN was never tried.
    assert _release(card, trip, "--resume", "--extend", "task_steps", "1",
                    pin="wrong") == 1  # fmt: skip
    assert "does not hold the sponsor role" in capsys.readouterr().err
    assert _refusals(card) == ["role"]
    assert pause(card.store, "Worker")["trip"] == trip
    assert _release(card, trip, "--end") == 0  # any named operator ends it


def test_a_wrong_typed_name_or_no_terminal_is_refused_before_the_pin(
    card, monkeypatch, capsys
):
    _, trip = _tripped(card)
    assert _release(card, trip, "--end", pin="wrong", typed="Other") == 1
    assert "the name typed is not the paused agent's" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO("Worker\n"))  # not a terminal
    argv = ["release", trip, "--end", "--pin-file", str(card.tmp / "pin")]
    assert agents_cli.cli(argv, card.env) == 1
    assert _refusals(card) == ["name", "no terminal"]
    # The keyless refusals after the kernel's keyed entries keep the chain whole.
    assert card.data_plane.verify_audit_integrity()
    entries = _entries(card.store, "runaway_release_refused")
    assert all(e["actor"] == "unknown" and e["resource"] == "Worker" for e in entries)
    assert all(e["details"] == {"reason": r, "trip": trip}
               for e, r in zip(entries, ("name", "no terminal")))  # fmt: skip
    assert pause(card.store, "Worker")["trip"] == trip


def test_end_ends_the_task_and_lifts_the_pause(card, capsys):
    from core.kernel import TaskPriority

    ran = []
    card.agent_runtime.scheduler.register_handler("note", ran.append)
    queued = card.create_task(
        card.worker, "note", {"n": 1}, TaskPriority.LOW, by=card.worker
    )
    task_id, trip = _tripped(card)  # the queued task waits behind the trip
    _queue(card)
    assert _task(card, queued).status == "pending"
    assert _release(card, trip, "--end") == 0
    assert "the scheduler ends the task the trip held at its next pass" in (
        capsys.readouterr().out
    )
    _queue(card)
    assert _task(card, task_id).status == "ended"
    assert _task(card, queued).status == "completed" and ran == [{"n": 1}]
    (entry,) = _entries(card.store, "runaway_released")
    assert entry["details"]["outcome"] == "ended" and "extend" not in entry["details"]


def test_a_trip_id_releases_once(card, capsys):
    _, trip = _tripped(card)
    assert _release(card, trip, "--end") == 0
    assert _release(card, trip, "--end") == 1
    assert f"trip {trip} is released already" in capsys.readouterr().err
    assert _release(card, "f" * 16, "--end") == 1
    assert _release(card, "../x", "--end") == 1
    assert _refusals(card) == ["released", "not open"]


def test_the_sixth_release_by_one_operator_in_an_hour_is_refused(card, capsys):
    _, trip = _tripped(card)
    log = card.store / "audit" / "sovereign_audit.log"
    for n in range(5):
        append_audit(log, "runaway_released", "jdoe", "x", {"trip": f"{n:016x}"})
    assert _release(card, trip, "--end", pin="wrong") == 1  # before the PIN
    assert "made 5 releases in the last hour" in capsys.readouterr().err
    assert _refusals(card) == ["rate"]
    history = agent_trips._History(
        card.store,
        "Worker",
        trip,
        "t",
        datetime.now(timezone.utc) + timedelta(hours=1, seconds=1),
    )
    assert history.releases.get("jdoe", 0) == 0  # an hour on, none count


def test_a_third_trip_in_a_day_can_only_be_ended(card, capsys):
    _, trip = _tripped(card)
    log = card.store / "audit" / "sovereign_audit.log"
    for n in range(2):
        append_audit(log, "runaway_tripped", "kernel", "t",
                     {"trip": f"{n:016x}", "agent": "Worker"})  # fmt: skip
    for how in (["--resume"], ["--resume", "--extend", "task_steps", "1"]):
        assert _release(card, trip, *how) == 1
    assert "only be ended (--end)" in capsys.readouterr().err
    assert _refusals(card) == ["third trip", "third trip"]
    assert _release(card, trip, "--end") == 0
    later = datetime.now(timezone.utc) + timedelta(hours=24, seconds=5)
    assert agent_trips._History(card.store, "Worker", "x" * 16, "t", later).trips == 0


def test_posture_fails_while_a_trip_is_open_or_its_record_is_gone_unreleased(card):
    from core.kernel import posture

    holder = posture.Store(card.store, card.env)
    assert posture.check_runaway_trips(holder).status == posture.PASS
    _, trip = _tripped(card)
    found = posture.check_runaway_trips(holder)
    assert found.status == posture.FAIL
    assert (
        found.reason == f"Worker is paused by trip {trip} (steps); see `agents trips`"
    )
    names = [c.name for c in posture.report(card.store, card.env)]
    assert "runaway_trips" in names
    saved = pause_path(card.store, "Worker").read_bytes()
    pause_path(card.store, "Worker").unlink()  # lifted by hand
    gone = posture.check_runaway_trips(holder)
    assert gone.status == posture.FAIL
    assert (
        f"trip {trip} of Worker has no pause record and no release entry" in gone.reason
    )
    pause_path(card.store, "Worker").write_bytes(saved)
    assert _release(card, trip, "--end") == 0
    assert posture.check_runaway_trips(holder).status == posture.PASS


def test_the_ai_bill_of_materials_shows_a_paused_agent(card):
    from core.kernel import aibom, posture

    holder = posture.Store(card.store, card.env)
    (item,) = aibom.agents(card.store, holder)["items"]
    assert item["paused"] is None
    _tripped(card)
    (item,) = aibom.agents(card.store, holder)["items"]
    assert item["paused"] == "steps"
    text = aibom.as_text(aibom.build(card.store, card.env))
    assert any("Worker" in line and "paused (steps)" in line for line in text)


def test_a_release_works_from_the_pause_record_alone(
    site,  # noqa: F811 - the imported fixture
    tmp_path,
    monkeypatch,
):
    store, env = site
    assert _sponsor(tmp_path, env, agent="Worker") == 0
    trip = "c" * 16
    file_pause(store, {
        "version": 1, "trip": trip, "agent": "Worker",
        "task": "11111111-2222-3333-4444-555555555555", "reason": "tokens",
        "limit": "task_tokens", "count": 9, "value": 8, "source": "default",
        "paused_at": "2026-11-27T00:00:00Z",
    })  # fmt: skip
    assert not (tmp_path / "data" / "agents" / "tasks" / "tasks.json").exists()
    monkeypatch.setattr("sys.stdin", Terminal("Worker\n"))
    argv = ["release", trip, "--end", "--pin-file", str(tmp_path / "pin")]
    assert agents_cli.cli(argv, env) == 0
    assert pause(store, "Worker") is None
    check_agent(store, "Worker")


def test_the_existing_suspension_still_wins_over_a_pause(site, tmp_path):  # noqa: F811
    store, env = site
    assert _sponsor(tmp_path, env, agent="Worker") == 0
    file_pause(store, {"version": 1, "trip": "d" * 16, "agent": "Worker"})
    (tmp_path / "pin").chmod(0o600)
    argv = ["suspend", "Worker", "--pin-file", str(tmp_path / "pin")]
    assert agents_cli.cli(argv, env) == 0
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "Worker")
    assert refused.value.reason == "suspended"


def test_one_open_trip_per_agent_when_two_trip_at_once(tmp_path):
    store = tmp_path / "sovereign"
    results = []

    def file(n):
        results.append(file_pause(store, {"version": 1, "trip": f"{n:016x}",
                                          "agent": "Helper"}))  # fmt: skip

    threads = [threading.Thread(target=file, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert sorted(results) == [False] * 7 + [True]


def test_a_pause_that_cannot_be_looked_at_refuses_as_unreadable(tmp_path):
    store = tmp_path / "sovereign"
    (store / "agents").mkdir(parents=True)
    (store / "agents" / "paused").symlink_to(tmp_path / "not-mounted")
    with pytest.raises(ManifestError) as refused:
        pause(store, "Helper")
    assert refused.value.reason == "unreadable"
    with pytest.raises(ManifestError) as checked:
        check_agent(store, "Helper")
    assert checked.value.reason == "unreadable"


def test_a_new_trip_replaces_the_record_of_a_released_one_and_syncs(
    tmp_path, monkeypatch
):
    from core.kernel.data_plane import agent_manifest

    synced = []
    monkeypatch.setattr(agent_manifest, "_sync_directory", synced.append)
    store = tmp_path / "sovereign"
    assert file_pause(store, {"version": 1, "trip": "a" * 16, "agent": "Helper"})
    assert synced == [pause_path(store, "Helper").parent]
    release_path(store, "a" * 16).parent.mkdir()
    release_path(store, "a" * 16).write_text("{}")
    synced.clear()
    assert file_pause(store, {"version": 1, "trip": "b" * 16, "agent": "Helper"})
    assert pause(store, "Helper")["trip"] == "b" * 16
    assert synced == [pause_path(store, "Helper").parent]
    assert not file_pause(store, {"version": 1, "trip": "c" * 16, "agent": "Helper"})
    assert pause(store, "Helper")["trip"] == "b" * 16


def test_the_log_is_read_line_by_line_and_only_lines_naming_an_action_parsed(
    tmp_path, monkeypatch
):
    log = tmp_path / "audit" / "sovereign_audit.log"
    assert list(agent_trips.log_entries(log, ("runaway_tripped",))) == []
    log.parent.mkdir()
    wanted = {"action": "runaway_tripped", "details": {"trip": "a" * 16}}
    lines = [
        json.dumps({"action": "kernel_started"}),
        json.dumps({"action": "runaway_tripped", "pad": "x" * (64 * 1024)}),
        '{"action": "runaway_tripped", not json',
        json.dumps({"action": "agent_denied", "details": {"t": "runaway_tripped"}}),
        json.dumps(["runaway_tripped"]),
        json.dumps(wanted),
    ]
    log.write_text("\n".join(lines) + "\n")
    parsed = []
    real = agent_trips.json.loads
    monkeypatch.setattr(
        agent_trips.json, "loads", lambda data: parsed.append(data) or real(data)
    )
    assert list(agent_trips.log_entries(log, ("runaway_tripped",))) == [wanted]
    assert len(parsed) == 4  # the first line names no action and is not parsed
    gone = tmp_path / "gone"
    gone.symlink_to(tmp_path / "not-mounted")
    with pytest.raises(FileNotFoundError):
        list(agent_trips.log_entries(gone / "sovereign_audit.log", ("x",)))


def test_an_entry_whose_time_does_not_read_counts_as_recent():
    now = datetime(2026, 11, 27, 12, tzinfo=timezone.utc)
    since = now - timedelta(hours=1)
    assert agent_trips._within({}, since)
    assert agent_trips._within({"timestamp": "yesterday"}, since)
    assert agent_trips._within({"timestamp": "2026-11-27T11:30:00"}, since)
    assert not agent_trips._within({"timestamp": "2026-11-27T10:59:59+00:00"}, since)
    assert agent_trips._within({"timestamp": "2026-11-27T11:00:00+00:00"}, since)


GOOD_PAUSE = {
    "version": 1, "trip": "c" * 16, "agent": "Worker",
    "task": "11111111-2222-3333-4444-555555555555", "reason": "tokens",
    "limit": "task_tokens", "count": 9, "value": 8, "source": "default",
    "paused_at": "2026-11-27T00:00:00Z",
}  # fmt: skip


@pytest.mark.parametrize(
    "change",
    [{"version": 2}, {"trip": "C" * 16}, {"reason": "loops"}, {"reason": ["steps"]},
     {"limit": "task_steps"},
     {"count": -1}, {"value": "8"}, {"task": 5}, {"source": "owner"},
     {"paused_at": None}],
)  # fmt: skip
def test_a_pause_record_off_its_form_is_not_well_formed(change):
    assert agent_trips.well_formed(GOOD_PAUSE)
    assert not agent_trips.well_formed({**GOOD_PAUSE, **change})


def test_the_age_of_a_trip_is_shown_in_its_largest_units():
    at = datetime(2026, 11, 27, tzinfo=timezone.utc)
    record = {"paused_at": "2026-11-27T00:00:00Z"}
    for gone, shown in ((timedelta(seconds=9), "paused 9s ago"),
                        (timedelta(minutes=3, seconds=4), "paused 3m 4s ago"),
                        (timedelta(hours=2, minutes=5), "paused 2h 5m ago"),
                        (timedelta(days=3, hours=1), "paused 3d 1h ago")):  # fmt: skip
        assert agent_trips._age(record, at + gone) == shown
    assert agent_trips._age({}, at) == "age unknown"


def _signer(effect=None):
    """A stand-in for the card: signs as jdoe, after effect(body)."""

    def sign(store, environ, pin_file, body, agent, refused, **kwargs):
        body.update(by={"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64})
        kwargs["message"](body)
        if effect:
            effect(body)
        return {"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64,
                "signature": "00"}  # fmt: skip

    return sign


@pytest.fixture
def paused_store(tmp_path, monkeypatch):
    store = tmp_path / "sovereign"
    file_pause(store, dict(GOOD_PAUSE))
    monkeypatch.setattr("sys.stdin", Terminal("Worker\n"))
    return store


def _end(store, signer, trip="c" * 16, outcome="ended", extend=None):
    import sys

    sys.stdin = Terminal("Worker\n")
    return agent_trips.release(store, {}, trip, outcome, extend, None, signer)


def test_a_trip_that_changes_while_the_card_signs_is_not_released(paused_store):
    def replaced(body):
        pause_path(paused_store, "Worker").unlink()
        file_pause(paused_store, {**GOOD_PAUSE, "count": 10})

    with pytest.raises(agent_trips.MigrationError, match="changed while the card"):
        _end(paused_store, _signer(replaced))
    assert pause(paused_store, "Worker")["count"] == 10
    assert not release_path(paused_store, "c" * 16).exists()


def test_a_release_filed_meanwhile_is_not_filed_again(paused_store, monkeypatch):
    real = agent_trips._find
    monkeypatch.setattr(
        agent_trips, "_find",
        lambda store, trip: real(store, trip) or ("Worker", dict(GOOD_PAUSE)),
    )  # fmt: skip
    path = release_path(paused_store, "c" * 16)
    path.parent.mkdir()
    path.write_text('{"first": true}')
    with pytest.raises(agent_trips.MigrationError, match="released meanwhile"):
        _end(paused_store, _signer())
    assert json.loads(path.read_text()) == {"first": True}


def test_a_task_id_off_its_form_is_shown_and_recorded_as_not_a_name(paused_store):
    record = {**GOOD_PAUSE, "task": "../tasks"}
    pause_path(paused_store, "Worker").write_text(json.dumps(record))
    lines, _ = agent_trips.trips(paused_store)
    assert "task (not a name)" in lines[0] and "../tasks" not in lines[0]
    _end(paused_store, _signer())
    (entry,) = _entries(paused_store, "runaway_released")
    assert entry["resource"] == "(not a name)"


def test_a_damaged_pause_record_is_refused_as_damaged(paused_store):
    record = {**GOOD_PAUSE, "source": "owner"}
    pause_path(paused_store, "Worker").write_text(json.dumps(record))
    with pytest.raises(agent_trips.MigrationError, match="does not read"):
        _end(paused_store, _signer())
    (refused,) = _entries(paused_store, "runaway_release_refused")
    assert refused["details"]["reason"] == "damaged"


def test_a_raise_of_another_task_does_not_count_against_this_one(paused_store):
    log = paused_store / "audit" / "sovereign_audit.log"
    append_audit(log, "runaway_released", "jdoe", "other-task",
                 {"trip": "d" * 16, "extend": "task_tokens", "extend_by": 1})  # fmt: skip
    lines = _end(paused_store, _signer(), outcome="resumed", extend=("task_tokens", 8))
    assert "task_tokens raised by 8 for this task" in lines[0]


def test_trips_lists_no_released_trip_and_no_name_that_is_not_an_agents(
    paused_store,
):
    (paused_store / "agents" / "paused" / "a b.json").write_text("{}")
    saved = pause_path(paused_store, "Worker").read_bytes()
    _end(paused_store, _signer())
    pause_path(paused_store, "Worker").write_bytes(saved)  # left behind
    assert agent_trips.trips(paused_store) == (["no open trips"], False)


def test_lifting_leaves_a_record_of_another_trip(paused_store):
    agent_trips._lift(paused_store, "Worker", "e" * 16)
    assert pause(paused_store, "Worker")["trip"] == "c" * 16
    agent_trips._lift(paused_store, "Worker", "c" * 16)
    assert not pause_path(paused_store, "Worker").exists()


def test_trips_of_another_agent_do_not_count_toward_a_third(paused_store):
    log = paused_store / "audit" / "sovereign_audit.log"
    for n in range(3):
        append_audit(log, "runaway_tripped", "kernel", "t",
                     {"trip": f"{n:016x}", "agent": "Other"})  # fmt: skip
    now = datetime.now(timezone.utc)
    assert agent_trips._History(paused_store, "Worker", "c" * 16, "t", now).trips == 0
    assert agent_trips._History(paused_store, "Other", "c" * 16, "t", now).trips == 3


@pytest.mark.parametrize("monitor", [False, True])
def test_a_paused_delegator_refuses_what_is_asked_under_it(kernel, monitor):
    from core.kernel import PermissionDeniedError

    boss = kernel.register_agent("Boss", "worker")
    helper = kernel.register_agent("Helper", "worker")
    seen = []

    def handler(payload):
        # The delegator is paused while the task runs.
        file_pause(kernel.store, {**GOOD_PAUSE, "agent": "Boss"})
        try:
            kernel.store_data("k", 1, by=helper)
        except PermissionDeniedError as exc:
            seen.append(str(exc))

    kernel.agent_runtime.scheduler.register_handler("help", handler)
    kernel.create_task(helper, "help", {}, by=boss)
    kernel.monitor = monitor
    _queue(kernel)
    assert len(seen) == 1 and "(delegator paused)" in seen[0]
    denied = [
        e["details"].get("reason") for e in _entries(kernel.store, "agent_denied")
    ]
    assert "delegator paused" in denied
    assert not _entries(kernel.store, "agent_would_deny")


def test_limits_asked_for_a_paused_agent_refuse_with_agent_paused(kernel):
    from core.kernel.agent_runtime import AgentPaused as Paused

    agent_id, _ = _trip(kernel)
    with pytest.raises(PermissionError) as refused:
        kernel._task_limits(agent_id)
    assert getattr(refused.value, "agent_paused", False)
    assert Paused.agent_paused is True


def test_an_agent_whose_name_is_no_file_name_is_never_paused(kernel):
    agent_id = kernel.register_agent("../Evil", "worker")
    (kernel.store / "agents").mkdir(parents=True, exist_ok=True)
    planted = kernel.store / "agents" / "Evil.json"
    planted.write_text("{}")  # where a traversal of the name would lead
    manager = kernel.inference_manager()

    def tripping(payload):
        trip = rw.RunawayTripped(rw.Trip("repeat", "repeat_calls", 3, 3))
        manager._record_trip(trip, None, inference._in_task()[0])
        raise trip

    kernel.agent_runtime.scheduler.register_handler("work", tripping)
    task_id = kernel.create_task(agent_id, "work", {})
    _queue(kernel)
    assert planted.read_text() == "{}"
    assert not (kernel.store / "agents" / "paused").exists()
    assert _task(kernel, task_id).status == "held"
    (entry,) = _entries(kernel.store, "runaway_tripped")
    assert "trip" not in entry["details"]
    # Its model requests are not taken for a paused agent's, though the
    # name read as a path from paused/ would lead to the planted file.
    (kernel.store / "agents" / "paused").mkdir()
    kernel.engine["replies"] = [DONE]
    kernel.agent_runtime.scheduler.register_handler(
        "once", lambda p: manager.chat_with_tools("m", [], TOOLS)
    )
    second = kernel.create_task(agent_id, "once", {})
    _queue(kernel)
    assert _task(kernel, second).status == "completed"


def test_a_pause_filed_by_another_trip_meanwhile_is_the_open_one(kernel, monkeypatch):
    import core.kernel as flat

    real = flat.file_pause

    def raced(store, record):
        real(store, {**record, "trip": "9" * 16})
        return False

    monkeypatch.setattr(flat, "file_pause", raced)
    _, task_id = _trip(kernel)
    assert _task(kernel, task_id).held["trip"] == "9" * 16
    assert not _entries(kernel.store, "runaway_tripped")


def test_a_pause_that_cannot_be_told_refuses_a_model_request(kernel, monkeypatch):
    import core.kernel as flat
    from core.kernel import PermissionDeniedError

    agent_id = kernel.register_agent("Helper", "worker")
    manager = kernel.inference_manager()
    seen = []

    def handler(payload):
        monkeypatch.setattr(flat, "pause", lambda store, agent: 1 / 0)
        try:
            manager.chat_with_tools("m", [], TOOLS)
        except PermissionDeniedError as exc:
            seen.append(str(exc))

    kernel.agent_runtime.scheduler.register_handler("work", handler)
    kernel.create_task(agent_id, "work", {})
    _queue(kernel)
    assert len(seen) == 1 and "(check failed)" in seen[0]
    assert kernel.engine["bodies"] == []


# -- the scheduler's side, with hooks of a test's own -----------------------------------


def _held_task(path, trip="a" * 16, **hooks):
    audit = []
    scheduler = TaskScheduler(
        str(path), audit=lambda *entry: audit.append(entry), **hooks
    )
    ran = []
    scheduler.register_handler("work", ran.append)
    task_id = scheduler.create_task("agent-1", "work", {"n": 1})
    task = scheduler.tasks[task_id]
    task.status = "held"
    task.held = {"reason": "steps", "limit": "task_steps", "count": 3, "value": 2}
    if trip:
        task.held["trip"] = trip
    scheduler.save_tasks()
    return scheduler, task, ran, audit


def test_a_resumed_task_runs_at_once_through_execute_task(tmp_path):
    release = {"outcome": "resumed", "extend": "task_steps", "extend_by": 2}
    scheduler, task, ran, audit = _held_task(tmp_path, release=lambda t: release)
    asyncio.run(scheduler.execute_task(task))
    assert ran == [{"n": 1}] and task.status == "completed"
    assert task.held is None and task.extended == {"task_steps": 2}
    moves = [e[2] for e in audit if e[0] == "task_state_changed"]
    assert moves[:2] == [{"from": "held", "to": "pending"},
                         {"from": "pending", "to": "running"}]  # fmt: skip


def test_a_hold_with_no_trip_is_never_released(tmp_path):
    scheduler, task, ran, _ = _held_task(
        tmp_path, trip=None, release=lambda t: {"outcome": "resumed"}
    )
    asyncio.run(scheduler.process_queue())
    assert task.status == "held" and ran == []


def test_an_ended_task_is_not_released_again(tmp_path):
    scheduler, task, ran, audit = _held_task(
        tmp_path, release=lambda t: {"outcome": "ended"}
    )
    asyncio.run(scheduler.process_queue())
    assert task.status == "ended" and task.held["trip"] == "a" * 16
    before = len(audit)
    asyncio.run(scheduler.process_queue())
    assert len(audit) == before and ran == []


def test_a_ceiling_raised_once_keeps_its_first_raise(tmp_path):
    release = {"outcome": "resumed", "extend": "task_steps", "extend_by": 9}
    scheduler, task, _, _ = _held_task(tmp_path, release=lambda t: release)
    task.extended = {"task_steps": 1}
    asyncio.run(scheduler.process_queue())
    assert task.extended == {"task_steps": 1}


def test_a_trip_id_off_its_form_is_not_kept_in_the_hold(tmp_path):
    scheduler = TaskScheduler(str(tmp_path), tripped=lambda task: "not-an-id")

    def handler(payload):
        raise rw.RunawayTripped(rw.Trip("repeat", "repeat_calls", 3, 3))

    scheduler.register_handler("work", handler)
    task_id = scheduler.create_task("agent-1", "work", {})
    asyncio.run(scheduler.process_queue())
    assert scheduler.tasks[task_id].status == "held"
    assert "trip" not in scheduler.tasks[task_id].held


def test_limits_that_say_the_agent_is_paused_leave_the_task_pending(tmp_path):
    from core.kernel.agent_runtime import AgentPaused

    def paused(agent_id):
        raise AgentPaused("paused")

    scheduler = TaskScheduler(str(tmp_path), limits=paused)
    scheduler.register_handler("work", lambda p: 1)
    task_id = scheduler.create_task("agent-1", "work", {})
    asyncio.run(scheduler.process_queue())
    assert scheduler.tasks[task_id].status == "pending"
    assert scheduler.tasks[task_id].error is None


def test_posture_names_a_damaged_pause_and_passes_a_trip_of_no_agent(tmp_path):
    from core.kernel import posture

    store = tmp_path / "sovereign"
    log = store / "audit" / "sovereign_audit.log"
    append_audit(log, "runaway_tripped", "kernel", "-",
                 {"reason": "repeat", "limit": "repeat_calls", "count": 3,
                  "value": 3})  # fmt: skip
    holder = posture.Store(store, {})
    assert posture.check_runaway_trips(holder).status == posture.PASS
    pause_path(store, "Worker").parent.mkdir(parents=True)
    pause_path(store, "Worker").write_text("{}")
    found = posture.check_runaway_trips(holder)
    assert found.status == posture.FAIL
    assert found.reason.startswith("Worker is paused by a record that does not read")


def test_the_bill_of_materials_lists_an_agent_that_is_only_paused(tmp_path):
    from core.kernel import aibom, posture

    store = tmp_path / "data" / "sovereign"
    file_pause(store, {**GOOD_PAUSE, "agent": "Ghost", "reason": "loops"})
    file_pause(store, {**GOOD_PAUSE, "agent": "Odd", "reason": "repeat"})
    (store / "agents" / "Evil.json").write_text("{}")
    items = aibom.agents(store, posture.Store(store, {}))["items"]
    assert {i["name"]: i["paused"] for i in items} == {
        "Evil": None, "Ghost": "unknown", "Odd": "repeat",
    }  # fmt: skip
    assert aibom._paused(store, "../Evil") is None
    gone = tmp_path / "other" / "sovereign"
    (gone / "agents").mkdir(parents=True)
    (gone / "agents" / "paused").symlink_to(tmp_path / "not-mounted")
    assert aibom._paused(gone, "Ghost") == "unknown"


@pytest.mark.parametrize(
    ("extend", "said"),
    [(["repeat_calls", "1"], "--extend raises one of task_steps"),
     (["task_steps", "01"], "--extend takes a limit and a whole number from 1"),
     (["task_steps", "+2"], "--extend takes a limit and a whole number from 1")],
)  # fmt: skip
def test_extend_takes_a_ceiling_and_a_whole_number(tmp_path, capsys, extend, said):
    env = {"NGARI_DATA_DIR": str(tmp_path)}
    argv = ["release", "c" * 16, "--resume", "--extend", *extend]
    assert agents_cli.cli(argv, env) == 1
    assert said in capsys.readouterr().err


# -- reading the log never holds appends back ---------------------------------------------


def _entry_line(n, action="runaway_tripped"):
    return json.dumps({"action": action, "actor": "kernel", "resource": "-",
                       "details": {"trip": f"{n:016x}", "agent": "Worker"},
                       "timestamp": "2026-11-27T00:00:00+00:00",
                       "hash": "0" * 64, "prev_hash": "0" * 64}) + "\n"  # fmt: skip


def test_an_append_during_a_scan_does_not_wait_and_is_read_next_time(tmp_path):
    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()
    # Past what one buffered read takes, so the append lands beyond it.
    log.write_text("".join(_entry_line(n) for n in range(2000)))
    scan = agent_trips.log_entries(log, ("runaway_tripped",))
    first = next(scan)
    done = threading.Event()

    def append():
        append_audit(log, "runaway_tripped", "kernel", "-", {"trip": "f" * 16})
        done.set()

    writer = threading.Thread(target=append, daemon=True)
    writer.start()
    assert done.wait(30)  # generous: it must not wait for the scan
    writer.join(30)
    rest = list(scan)
    assert [first, *rest][-1]["details"]["trip"] == f"{1999:016x}"
    assert len(rest) == 1999  # the entry appended meanwhile is not in this scan
    again = list(agent_trips.log_entries(log, ("runaway_tripped",)))
    assert again[-1]["details"]["trip"] == "f" * 16


def test_a_scan_of_a_large_log_holds_no_lock_while_it_reads(tmp_path):
    import fcntl

    log = tmp_path / "sovereign_audit.log"
    log.write_text("".join(_entry_line(n) for n in range(40_000)))
    scan = agent_trips.log_entries(log, ("runaway_tripped",))
    next(scan)
    with open(log, "ab") as other:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)  # free while it reads
        fcntl.flock(other, fcntl.LOCK_UN)
    assert sum(1 for _ in scan) == 39_999


def test_a_held_log_lock_is_waited_for_a_short_time_only(tmp_path, monkeypatch):
    import fcntl
    import time

    from core.kernel import posture

    monkeypatch.setattr(agent_trips, "LOCK_SECONDS", 0.3)
    signal.alarm(60)  # a wait with no end fails here, never hangs
    store = tmp_path / "sovereign"
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True)
    log.write_text(_entry_line(1))
    with open(log, "ab") as writer:
        fcntl.flock(writer, fcntl.LOCK_EX)
        began = time.monotonic()
        with pytest.raises(OSError, match="lock is held"):
            list(agent_trips.log_entries(log, ("runaway_tripped",)))
        assert time.monotonic() - began < 20  # generous
        found = posture.check_runaway_trips(posture.Store(store, {}))
        assert found.status == posture.FAIL and found.reason.startswith("not read")
        file_pause(store, dict(GOOD_PAUSE))
        with pytest.raises(OSError):
            _end(store, _signer())
    assert posture.check_runaway_trips(posture.Store(store, {})).status == posture.FAIL
    signal.alarm(0)


def test_a_last_line_cut_short_is_not_read(tmp_path):
    log = tmp_path / "sovereign_audit.log"
    log.write_text(_entry_line(1) + _entry_line(2)[:-1])
    found = list(agent_trips.log_entries(log, ("runaway_tripped",)))
    assert [e["details"]["trip"] for e in found] == [f"{1:016x}"]


# -- a removal never takes a record filed after it looked -----------------------------------


def test_a_pause_filed_while_a_released_one_is_lifted_stays(tmp_path, monkeypatch):
    store = tmp_path / "sovereign"
    file_pause(store, {**GOOD_PAUSE, "trip": "1" * 16})
    release_path(store, "1" * 16).parent.mkdir()
    release_path(store, "1" * 16).write_text("{}")
    filed = []
    real = agent_trips.read_record

    def looked(path, *args):
        data = real(path, *args)
        if path == pause_path(store, "Worker") and not filed:
            racer = threading.Thread(
                daemon=True,
                target=lambda: filed.append(
                    file_pause(store, {**GOOD_PAUSE, "trip": "2" * 16})
                ),
            )
            racer.start()
            racer.join(0.5)  # it waits for the lock the removal holds
            filed.append(racer)
        return data

    monkeypatch.setattr(agent_trips, "read_record", looked)
    agent_trips._lift(store, "Worker", "1" * 16)
    filed[0].join(30)
    assert filed[1:] == [True]
    assert pause(store, "Worker")["trip"] == "2" * 16


# -- a raise goes to the task the operator signed for ---------------------------------------


def test_a_raise_goes_only_to_the_task_the_release_names(kernel):
    agent_id, first = _trip(kernel)
    trip = pause(kernel.store, "Helper")["trip"]
    other = kernel.agent_runtime.scheduler.create_task(agent_id, "work", {})
    task = _task(kernel, other)
    task.status = "held"
    task.held = {"reason": "steps", "limit": "task_steps", "count": 3, "value": 2}
    task.held["trip"] = kernel._task_tripped(task)
    assert task.held["trip"] == trip
    path = release_path(kernel.store, trip)
    path.parent.mkdir()
    path.write_text(json.dumps({"trip": trip, "task": first, "outcome": "resumed",
                                "extend": "task_steps", "extend_by": 2}))  # fmt: skip
    kernel.agent_runtime.scheduler._settle_releases()
    assert _task(kernel, first).extended == {"task_steps": 2}
    assert _task(kernel, other).extended is None
    assert _task(kernel, first).status == _task(kernel, other).status == "pending"


# -- hostile logs and records ---------------------------------------------------------------


def _anything(rng, depth=0):
    """A JSON value of any type, drawn from rng."""
    kinds = ["str", "int", "float", "bool", "null", "list", "dict"]
    kind = rng.choice(kinds if depth < 3 else kinds[:5])
    if kind == "str":
        return rng.choice(["jdoe", "Worker", "x" * rng.randint(0, 40), "c" * 16, ""])
    if kind == "int":
        return rng.randint(-(10**20), 10**20)
    if kind == "float":
        return rng.random() * 1e6
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "null":
        return None
    if kind == "list":
        return [_anything(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {rng.choice(["trip", "agent", "user", "extend", "task", "outcome"]):
            _anything(rng, depth + 1) for _ in range(rng.randint(0, 4))}  # fmt: skip


def _hostile_line(rng):
    entry = {
        "action": rng.choice(["runaway_tripped", "runaway_released"]),
        "actor": _anything(rng),
        "resource": _anything(rng),
        "timestamp": rng.choice([_anything(rng), "2026-11-27T00:00:00+00:00"]),
        "details": rng.choice([_anything(rng), {
            "trip": _anything(rng), "agent": rng.choice(["Worker", _anything(rng)]),
            "extend": _anything(rng), "operator": _anything(rng),
            "outcome": _anything(rng)}]),
    }  # fmt: skip
    return json.dumps(entry)


@pytest.mark.parametrize("seed", range(5))
def test_no_hostile_log_or_record_ends_in_a_traceback(tmp_path, capsys, seed):
    import random

    from core.kernel import posture

    rng = random.Random(seed)
    data = tmp_path / "data"
    store = data / "sovereign"
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True)
    log.write_text("\n".join(_hostile_line(rng) for _ in range(200)) + "\n")
    file_pause(store, dict(GOOD_PAUSE))
    file_pause(store, {"agent": "Odd", "trip": _anything(rng), "reason": [1]})
    released = release_path(store, "d" * 16)
    released.parent.mkdir()
    released.write_text(json.dumps(_anything(rng)))
    odd = {"trip": "e" * 16, "by": _anything(rng), "task": _anything(rng),
           "extend": _anything(rng), "released_at": _anything(rng)}  # fmt: skip
    (released.parent / f"{'e' * 16}.json").write_text(json.dumps(odd))
    env = {"NGARI_DATA_DIR": str(data)}
    assert agents_cli.cli(["trips"], env) in (0, 1)
    for how in (["--end"], ["--resume", "--extend", "task_tokens", "1"]):
        import sys

        sys.stdin = Terminal("Worker\n")
        pin = tmp_path / "pin"
        pin.write_text("999999")
        pin.chmod(0o600)
        code = agents_cli.cli(["release", "c" * 16, *how, "--pin-file", str(pin)], env)
        assert code in (1, 2)
    out = capsys.readouterr()
    assert "Traceback" not in out.out + out.err
    check = posture.check_runaway_trips(posture.Store(store, {}))
    assert check.status == posture.FAIL  # trip c is open
    now = datetime.now(timezone.utc)
    agent_trips._History(store, "Worker", "c" * 16, GOOD_PAUSE["task"], now)


def test_a_release_line_with_an_actor_of_any_type_counts_for_nothing(paused_store):
    log = paused_store / "audit" / "sovereign_audit.log"
    for actor in ([], {}, 5, None, True, ["jdoe"]):
        log.parent.mkdir(exist_ok=True)
        with open(log, "a") as f:
            f.write(json.dumps({"action": "runaway_released", "actor": actor,
                                "details": {"trip": actor}}) + "\n")  # fmt: skip
    now = datetime.now(timezone.utc)
    history = agent_trips._History(paused_store, "Worker", "c" * 16, "t", now)
    assert history.releases == {}


def test_an_unexpected_error_in_a_trip_command_is_one_fixed_line(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(agents_cli, "trips", lambda store: 1 / 0)
    assert agents_cli.cli(["trips"], {"NGARI_DATA_DIR": str(tmp_path)}) == 2
    assert capsys.readouterr().err == "trips: failed with ZeroDivisionError\n"
    monkeypatch.setattr(agents_cli, "check", lambda store, agent: 1 / 0)
    with pytest.raises(ZeroDivisionError):  # other commands are left as they are
        agents_cli.cli(["check", "A"], {"NGARI_DATA_DIR": str(tmp_path)})


def test_a_pause_record_that_cannot_be_read_has_its_own_words(tmp_path, capsys):
    store = tmp_path / "sovereign"
    (store / "agents").mkdir(parents=True)
    (store / "agents" / "paused").symlink_to(tmp_path / "not-mounted")
    env = {"NGARI_DATA_DIR": str(tmp_path)}
    import sys

    sys.stdin = Terminal("Worker\n")
    assert agents_cli.cli(["release", "c" * 16, "--end"], env) == 1
    assert "release: a pause record cannot be read" in capsys.readouterr().err


# -- a release whose entry could not be written ---------------------------------------------


def test_a_release_whose_entry_fails_still_counts_and_posture_passes(
    paused_store, monkeypatch
):
    from core.kernel import posture

    log = paused_store / "audit" / "sovereign_audit.log"
    append_audit(log, "runaway_tripped", "kernel", GOOD_PAUSE["task"],
                 {"trip": "c" * 16, "agent": "Worker"})  # fmt: skip
    real = agent_trips.append_audit

    def failing(path, action, *rest, **kw):
        if action == "runaway_released":
            raise OSError(28, "No space left on device")
        return real(path, action, *rest, **kw)

    monkeypatch.setattr(agent_trips, "append_audit", failing)
    with pytest.raises(agent_trips.MigrationError, match="entry could not be written"):
        _end(paused_store, _signer(), outcome="resumed", extend=("task_tokens", 8))
    assert pause(paused_store, "Worker") is None
    found = posture.check_runaway_trips(posture.Store(paused_store, {}))
    assert found.status == posture.PASS
    assert f"trip {'c' * 16} of Worker is released with no runaway_released" in (
        found.reason
    )
    now = datetime.now(timezone.utc)
    history = agent_trips._History(
        paused_store, "Worker", "f" * 16, GOOD_PAUSE["task"], now
    )
    assert history.releases == {"jdoe": 1} and history.extended == {"task_tokens"}
    # Counted once when the entry is there too.
    monkeypatch.setattr(agent_trips, "append_audit", real)
    real(log, "runaway_released", "jdoe", GOOD_PAUSE["task"],
         {"trip": "c" * 16, "extend": "task_tokens"})  # fmt: skip
    again = agent_trips._History(paused_store, "Worker", "f" * 16, "t", now)
    assert again.releases == {"jdoe": 1}
    later = agent_trips._History(
        paused_store, "Worker", "f" * 16, "t", now + timedelta(hours=2)
    )
    assert later.releases == {}


def test_a_release_made_while_the_name_is_typed_counts(paused_store):
    import sys

    log = paused_store / "audit" / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(4):
        append_audit(log, "runaway_released", "jdoe", "x", {"trip": f"{n:016x}"})

    class Racing(Terminal):
        def readline(self, *args):
            append_audit(log, "runaway_released", "jdoe", "x", {"trip": "9" * 16})
            return super().readline(*args)

    sys.stdin = Racing("Worker\n")
    with pytest.raises(OperatorAuthError, match="made 5 releases"):
        agent_trips.release(paused_store, {}, "c" * 16, "ended", None, None, _signer())


def test_posture_keeps_the_last_trips_of_each_agent(tmp_path, monkeypatch):
    from core.kernel import posture

    monkeypatch.setattr(posture, "TRIPS_KEPT", 3)
    log = tmp_path / "sovereign_audit.log"
    log.write_text("".join(_entry_line(n) for n in range(10)))
    kept = posture._logged_trips(log)
    assert list(kept["Worker"]) == [f"{n:016x}" for n in (7, 8, 9)]


def test_trips_lists_a_task_held_with_no_trip_id(tmp_path, capsys):
    tasks = tmp_path / "agents" / "tasks" / "tasks.json"
    tasks.parent.mkdir(parents=True)
    held = {"status": "held", "agent_id": "agent-7",
            "held": {"reason": "steps", "limit": "task_steps",
                     "count": 3, "value": 2}}  # fmt: skip
    tid = "11111111-2222-3333-4444-555555555555"
    since = (datetime.now(timezone.utc) - timedelta(hours=2, minutes=5)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    tasks.write_text(json.dumps({
        tid: {**held, "held": {**held["held"], "reason": "delegation", "since": since}},
        "other": {**held, "held": {**held["held"], "trip": "a" * 16}},
        "fine": {"status": "pending"}, "odd": [1],
        "counters": {**held, "held": {"reason": "counters"}},
    }))  # fmt: skip
    env = {"NGARI_DATA_DIR": str(tmp_path)}
    assert agents_cli.cli(["trips"], env) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == (
        f"task {tid}  agent agent-7  held (delegation) 2h 5m ago, no trip id: "
        f"end it with `agents end-held {tid}`"
    )
    assert lines[1] == (
        "task (not a name)  agent agent-7  held (counters) time not recorded, "
        "no trip id: it cannot be ended by command"
    )
    assert len(lines) == 2
    tasks.write_text('{"format": "ngari-encrypted-v1", "key_id": "x"}')
    assert agents_cli.cli(["trips"], env) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "no open trips" and "tasks.json is encrypted" in out[1]


def test_ending_a_third_trip_says_the_queued_tasks_run(paused_store):
    log = paused_store / "audit" / "sovereign_audit.log"
    for n in range(2):
        append_audit(log, "runaway_tripped", "kernel", "t",
                     {"trip": f"{n:016x}", "agent": "Worker"})  # fmt: skip
    lines = _end(paused_store, _signer())
    assert "its other queued tasks run now under the same limits" in lines[1]


def test_a_raise_on_disk_counts_only_for_its_own_task(paused_store):
    folder = release_path(paused_store, "a" * 16).parent
    folder.mkdir()
    (folder / ("a" * 16 + ".json")).write_text(json.dumps(
        {"trip": "a" * 16, "task": "other", "extend": "task_steps",
         "by": {"user": "jdoe"}, "released_at": "2026-01-01T00:00:00Z"}))  # fmt: skip
    now = datetime.now(timezone.utc)
    history = agent_trips._History(paused_store, "Worker", "c" * 16, "mine", now)
    assert history.extended == set() and history.releases == {}
    mine = agent_trips._History(paused_store, "Worker", "c" * 16, "other", now)
    assert mine.extended == {"task_steps"}


def test_release_records_that_cannot_be_listed_refuse(paused_store):
    folder = release_path(paused_store, "a" * 16).parent
    folder.symlink_to(paused_store / "not-mounted")
    with pytest.raises(OSError):
        list(agent_trips.release_records(paused_store))


def test_a_file_with_no_json_suffix_is_not_listed_twice(paused_store):
    (paused_store / "agents" / "paused" / "Worker").write_text("{}")
    assert [a for a, _ in agent_trips.open_trips(paused_store)] == ["Worker"]


def test_a_task_that_is_not_held_is_not_listed_and_open_trips_come_first(paused_store):
    tasks = paused_store.parent / "agents" / "tasks" / "tasks.json"
    tasks.parent.mkdir(parents=True)
    held = {"reason": "steps", "limit": "task_steps", "count": 3, "value": 2}
    tasks.write_text(json.dumps({"a": {"status": "ended", "held": held},
                                 "b": {"status": "held", "held": held}}))  # fmt: skip
    lines, open_now = agent_trips.trips(paused_store)
    assert open_now and len(lines) == 2
    assert lines[0].startswith("c" * 16)
    assert lines[1] == (
        "task (not a name)  agent (not a name)  held (steps) time not recorded, "
        "no trip id: it cannot be ended by command"
    )


def test_a_raise_made_while_the_name_is_typed_counts(paused_store):
    import sys

    log = paused_store / "audit" / "sovereign_audit.log"
    log.parent.mkdir()

    class Racing(Terminal):
        def readline(self, *args):
            append_audit(log, "runaway_released", "jdoe", GOOD_PAUSE["task"],
                         {"trip": "9" * 16, "extend": "task_tokens"})  # fmt: skip
            return super().readline(*args)

    sys.stdin = Racing("Worker\n")
    with pytest.raises(agent_trips.MigrationError, match="raised once already"):
        agent_trips.release(paused_store, {}, "c" * 16, "resumed",
                            ("task_tokens", 8), None, _signer())  # fmt: skip


def test_posture_keeps_a_trip_seen_again_and_ignores_releases_of_others(
    tmp_path, monkeypatch
):
    from core.kernel import posture

    monkeypatch.setattr(posture, "TRIPS_KEPT", 2)
    log = tmp_path / "sovereign_audit.log"
    released = _entry_line(5, "runaway_released")
    log.write_text(_entry_line(1) + released + _entry_line(6, "runaway_released")
                   + _entry_line(2) + _entry_line(1) + _entry_line(3))  # fmt: skip
    kept = posture._logged_trips(log)
    assert list(kept["Worker"]) == [f"{1:016x}", f"{3:016x}"]


def test_posture_takes_a_trip_whose_agent_is_not_text(tmp_path, monkeypatch):
    from core.kernel import posture

    store = tmp_path / "sovereign"
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True)
    for action in ("runaway_tripped", "runaway_released"):
        line = {"action": action, "details": {"trip": "a" * 16, "agent": []}}
        with open(log, "a") as f:
            f.write(json.dumps(line) + "\n")
    found = posture.check_runaway_trips(posture.Store(store, {}))
    assert found.status == posture.PASS

    def broken(store):
        raise LookupError("a path or text that never reaches the reason")

    monkeypatch.setattr(posture, "open_trips", broken)
    failed = posture.check_runaway_trips(posture.Store(store, {}))
    assert failed.status == posture.FAIL
    assert failed.reason == "not read: failed with LookupError"


def test_a_pause_reason_of_any_type_shows_as_unknown(tmp_path):
    from core.kernel import aibom

    store = tmp_path / "sovereign"
    file_pause(store, {"version": 1, "trip": "a" * 16, "agent": "W", "reason": [1]})
    assert aibom._paused(store, "W") == "unknown"


# -- the pause lock never holds a trip back ----------------------------------------------


def _hold_lock(store):
    """A separate open file description holding the pause lock."""
    import fcntl

    folder = store / "agents" / "paused"
    folder.mkdir(parents=True, exist_ok=True)
    fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def test_a_held_pause_lock_delays_a_pause_by_its_deadline_only(tmp_path):
    import time

    store = tmp_path / "sovereign"
    fd = _hold_lock(store)
    signal.alarm(60)
    try:
        began = time.monotonic()
        assert file_pause(store, dict(GOOD_PAUSE))
        assert time.monotonic() - began < 30  # generous; the deadline is 2 s
    finally:
        signal.alarm(0)
        os.close(fd)
    assert pause(store, "Worker")["trip"] == "c" * 16


@pytest.mark.parametrize("kind", ["link", "directory", "fifo", "refused"])
def test_a_lock_file_that_cannot_be_used_still_pauses_and_records(
    kernel, monkeypatch, kind
):
    from core.kernel.data_plane import agent_manifest

    folder = kernel.store / "agents" / "paused"
    folder.mkdir(parents=True)
    lock = folder / ".lock"
    if kind == "link":
        lock.symlink_to(kernel.store / "elsewhere")
    elif kind == "directory":
        lock.mkdir()
    elif kind == "fifo":
        os.mkfifo(lock)
    else:
        real = os.open

        def refusing(path, *args, **kwargs):
            if str(path).endswith("/.lock"):
                raise PermissionError(13, "Permission denied")
            return real(path, *args, **kwargs)

        monkeypatch.setattr(agent_manifest.os, "open", refusing)
    signal.alarm(60)
    try:
        _, task_id = _trip(kernel)
    finally:
        signal.alarm(0)
    held = pause(kernel.store, "Helper")
    assert held["task"] == task_id
    (entry,) = _entries(kernel.store, "runaway_tripped")
    assert entry["details"]["trip"] == held["trip"]
    assert not (kernel.store / "elsewhere").exists()


def test_a_stopped_process_holding_the_lock_does_not_hang_a_trip(kernel):
    import subprocess
    import sys

    folder = kernel.store / "agents" / "paused"
    folder.mkdir(parents=True)
    holder = (
        "import fcntl, os, sys, time\n"
        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
        "fcntl.flock(fd, fcntl.LOCK_EX)\n"
        "print('locked', flush=True)\n"
        "time.sleep(600)\n"
    )
    helper = subprocess.Popen(
        [sys.executable, "-c", holder, str(folder / ".lock")],
        stdout=subprocess.PIPE,
        text=True,
    )
    signal.alarm(120)
    try:
        assert helper.stdout.readline().strip() == "locked"
        os.kill(helper.pid, signal.SIGSTOP)
        _, task_id = _trip(kernel)
        assert pause(kernel.store, "Helper")["task"] == task_id
        assert len(_entries(kernel.store, "runaway_tripped")) == 1
    finally:
        signal.alarm(0)
        helper.kill()
        helper.wait(30)


def test_a_release_under_a_held_lock_leaves_the_record_and_exits_1(
    paused_store, monkeypatch, capsys
):
    fd = _hold_lock(paused_store)
    monkeypatch.setattr(agents_cli, "_signed_by_card", _signer())
    signal.alarm(60)
    try:
        env = {"NGARI_DATA_DIR": str(paused_store.parent)}
        assert agents_cli.cli(["release", "c" * 16, "--end"], env) == 1
    finally:
        signal.alarm(0)
        os.close(fd)
    err = capsys.readouterr().err
    assert "the pause record is left in place; it pauses nothing" in err
    assert pause_path(paused_store, "Worker").exists()
    assert pause(paused_store, "Worker") is None  # released: it pauses nothing
    assert len(_entries(paused_store, "runaway_released")) == 1


def test_a_failure_after_the_release_is_filed_says_so_and_exits_1(
    paused_store, monkeypatch, capsys
):
    def broken(store, agent, trip):
        raise LookupError("text that never reaches the output")

    monkeypatch.setattr(agent_trips, "_lift", broken)
    monkeypatch.setattr(agents_cli, "_signed_by_card", _signer())
    env = {"NGARI_DATA_DIR": str(paused_store.parent)}
    assert agents_cli.cli(["release", "c" * 16, "--end"], env) == 1
    err = capsys.readouterr().err
    assert "its release record is filed and the trip pauses nothing" in err
    assert "failed with LookupError" in err and "never reaches" not in err
    assert release_path(paused_store, "c" * 16).exists()


# -- posture believes a release record only when it reads as one ---------------------------


@pytest.mark.parametrize(
    ("content", "passes"),
    [("", False),
     (json.dumps({"trip": "a" * 16, "agent": "Worker", "outcome": "ended"}), False),
     (json.dumps({"trip": "c" * 16, "agent": "Other", "outcome": "ended"}), False),
     (json.dumps({"trip": "c" * 16, "agent": "Worker", "outcome": "maybe"}), False),
     (json.dumps({"trip": "c" * 16, "agent": "Worker", "outcome": "ended"}), True)],
)  # fmt: skip
def test_posture_passes_a_trip_only_for_a_release_record_that_reads(
    tmp_path, content, passes
):
    from core.kernel import posture

    store = tmp_path / "sovereign"
    log = store / "audit" / "sovereign_audit.log"
    append_audit(log, "runaway_tripped", "kernel", "t",
                 {"trip": "c" * 16, "agent": "Worker"})  # fmt: skip
    path = release_path(store, "c" * 16)
    path.parent.mkdir(parents=True)
    path.write_text(content)
    found = posture.check_runaway_trips(posture.Store(store, {}))
    assert (found.status == posture.PASS) is passes


# -- release records on disk ------------------------------------------------------------


def _record_file(folder, n, when, **fields):
    path = folder / f"{n:016x}.json"
    path.write_text(json.dumps({"trip": f"{n:016x}", "by": {"user": "jdoe"},
                                **fields}))  # fmt: skip
    os.utime(path, (when, when))


def test_a_record_whose_time_does_not_read_ages_out_with_its_file(paused_store):
    import time

    folder = release_path(paused_store, "0" * 16).parent
    folder.mkdir()
    old = time.time() - 2 * 3600
    for n in range(5):
        _record_file(folder, n, old, released_at="not a time")
    now = datetime.now(timezone.utc)
    assert (
        agent_trips._History(paused_store, "Worker", "c" * 16, "t", now).releases == {}
    )
    _end(paused_store, _signer())  # five damaged records do not block jdoe
    for n in range(5, 10):
        _record_file(folder, n, time.time(), released_at=None)
    fresh = agent_trips._History(paused_store, "Worker", "f" * 16, "t", now)
    assert fresh.releases == {"jdoe": 6}  # recent files count, the release too


def test_at_most_the_newest_records_are_read(paused_store, monkeypatch):
    import time

    folder = release_path(paused_store, "0" * 16).parent
    folder.mkdir()
    base = time.time() - 10 * 3600
    for n in range(6000):
        _record_file(folder, n, base + n, released_at="2026-01-01T00:00:00Z")
    read = []
    real = agent_trips.read_record
    monkeypatch.setattr(
        agent_trips, "read_record", lambda path, *a: read.append(path) or real(path, *a)
    )
    found = list(agent_trips.release_records(paused_store))
    assert len(found) == len(read) == agent_trips.RECORDS_READ == 5000
    assert found[0][0]["trip"] == f"{5999:016x}"  # newest first
    assert {r["trip"] for r, _ in found} == {f"{n:016x}" for n in range(1000, 6000)}
    calls = []
    monkeypatch.setattr(
        agent_trips, "release_records",
        lambda store: calls.append(store) or iter(()),
    )  # fmt: skip
    _end(paused_store, _signer())
    assert len(calls) == 1  # read once for a release


def test_a_lock_file_that_is_not_a_regular_file_is_passed_over(tmp_path):
    from core.kernel.data_plane import agent_manifest

    store = tmp_path / "sovereign"
    folder = store / "agents" / "paused"
    folder.mkdir(parents=True)
    os.mkfifo(folder / ".lock")
    signal.alarm(60)
    try:
        assert agent_manifest._take_pause_lock(store) is None
    finally:
        signal.alarm(0)
    (folder / ".lock").unlink()
    fd = agent_manifest._take_pause_lock(store)
    assert fd is not None
    assert stat.S_IMODE(os.stat(folder / ".lock").st_mode) == 0o600
    os.close(fd)


@pytest.mark.parametrize(
    ("logged", "record", "said"),
    [({"trip": "c" * 16}, {"trip": "c" * 16, "outcome": "ended"}, "has no pause"),
     ({"trip": "c" * 16, "agent": "Worker"}, ["c" * 16], "has no pause")],
)  # fmt: skip
def test_a_release_record_with_no_agent_or_of_no_shape_is_no_release(
    tmp_path, logged, record, said
):
    from core.kernel import posture

    store = tmp_path / "sovereign"
    append_audit(store / "audit" / "sovereign_audit.log", "runaway_tripped",
                 "kernel", "t", logged)  # fmt: skip
    path = release_path(store, "c" * 16)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(record))
    found = posture.check_runaway_trips(posture.Store(store, {}))
    assert found.status == posture.FAIL and said in found.reason


# -- the time of a log entry -------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-12-01T10:20:30Z", (2026, 12, 1, 10, 20, 30, 0)),
        ("2026-12-01T10:20:30.123456Z", (2026, 12, 1, 10, 20, 30, 123456)),
        ("2026-12-01T10:20:30.123Z", (2026, 12, 1, 10, 20, 30, 123000)),
        ("2026-12-01T10:20:30+00:00", (2026, 12, 1, 10, 20, 30, 0)),
        ("2026-12-01T12:20:30+02:00", (2026, 12, 1, 10, 20, 30, 0)),
        (
            "2026-12-01T10:20:30.5+00:00".replace(".5", ".500000"),
            (2026, 12, 1, 10, 20, 30, 500000),
        ),
        # No zone reads as UTC.
        ("2026-12-01T10:20:30", (2026, 12, 1, 10, 20, 30, 0)),
    ],
)
def test_an_entrys_time_reads_the_same_on_every_python(text, expected):
    from datetime import datetime, timezone

    from core.kernel.data_plane import agent_trips

    when = agent_trips._when({"timestamp": text})
    assert when == datetime(*expected, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    "value", ["", "z", "2026-12-01T10:20:30z", "2026-12-01 10:20:30Z", "20261201T102030Z",
              "2026-12-01T10:20:30.5Z", "2026-12-01T10:20:30ZZ", "2026-13-01T10:20:30Z",
              None, 5, ["2026-12-01T10:20:30Z"]],
)  # fmt: skip
def test_a_time_that_does_not_read_counts_as_recent(value):
    from datetime import datetime, timezone

    from core.kernel.data_plane import agent_trips

    assert agent_trips._when({"timestamp": value}) is None
    assert agent_trips._within({"timestamp": value}, datetime.now(timezone.utc))
    assert agent_trips._when({}) is None


def test_an_entry_with_a_final_z_ages_out_of_a_window():
    from datetime import datetime, timedelta, timezone

    from core.kernel.data_plane import agent_trips

    now = datetime.now(timezone.utc).replace(microsecond=0)
    old = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    since = now - timedelta(hours=24)
    assert not agent_trips._within({"timestamp": old}, since)
    assert agent_trips._within({"timestamp": fresh}, since)
