"""Ending a task held with no trip (docs/RUNAWAY.md): a hold for counters,
status or delegation that do not read, or for a trip reason whose trip id was
never filed, has no trip to release. A person ends it (`agents end-held`) and
the scheduler ends the task at its next pass; nothing a person files returns
such a task to pending."""

import asyncio
import io
import json
import logging
import os
import re
import stat
import sys

import pytest
from test_runaway_release import (  # noqa: F401 - fixtures used below
    Terminal,
    _entries,
    _queue,
    _task,
    loop,
    site,
)
from test_runaway_release import card as sponsored_card  # noqa: F401 - fixture

from core.kernel.agent_runtime import TaskScheduler
from core.kernel.data_plane import agent_trips, agents_cli
from core.kernel.data_plane.agent_manifest import ended_path

KINDS = ("status", "counters", "delegation", "steps")
SINCE = "2026-12-01T12:30:00Z"


@pytest.fixture
def card(sponsored_card):  # noqa: F811 - the imported fixture
    """A sponsored agent, Worker, and a kernel that runs its tasks."""
    return sponsored_card


def _saved(path):
    return json.loads((path / "tasks.json").read_text())


def _held(tmp_path, kind, **hooks):
    """A scheduler with one task held with no trip, for kind, and its
    handler's runs, its audit entries and the ends it was asked for."""
    audit, ran, asked = [], [], []

    def ended(task):
        asked.append(task.task_id)
        return hooks.get("end")

    def release(task):
        raise AssertionError("the release hook is asked only about a trip")

    seed = TaskScheduler(str(tmp_path))
    task_id = seed.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    if kind == "status":
        data[task_id]["status"] = "paused"
    elif kind == "delegation":
        data[task_id]["delegated_by"] = "CEO"
    elif kind == "steps":
        data[task_id]["status"] = "held"
        data[task_id]["held"] = {"reason": "steps", "limit": "task_steps",
                                 "count": 3, "value": 2}  # fmt: skip
    elif kind == "counters":
        data[task_id]["counters"] = "x"
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    scheduler = TaskScheduler(
        str(tmp_path),
        audit=lambda *entry: audit.append(entry),
        ended=ended,
        release=release,
    )
    scheduler.register_handler("work", ran.append)
    if kind == "counters":
        asyncio.run(scheduler.process_queue())  # the run holds it
    task = scheduler.tasks[task_id]
    assert task.status == "held" and "trip" not in task.held
    audit.clear()
    asked.clear()
    return scheduler, task, ran, audit, asked


def _end_of(task, **changes):
    return {"reason": task.held["reason"], "since": task.held.get("since"), **changes}


@pytest.mark.parametrize("kind", KINDS)
def test_an_end_filed_for_a_hold_with_no_trip_ends_the_task_and_nothing_resumes_it(
    tmp_path, kind
):
    scheduler, task, ran, audit, _asked = _held(tmp_path, kind)
    scheduler._ended = lambda t: _end_of(
        t, outcome="resumed", extend="task_steps", extend_by=2
    )  # nothing more than the hold's reason and time is read from it
    asyncio.run(scheduler.process_queue())
    assert task.status == "ended" and task.held["reason"] == kind
    assert task.completed_at and ran == []
    assert audit == [
        ("task_state_changed", task.task_id, {"from": "held", "to": "ended"})
    ]
    assert _saved(tmp_path)[task.task_id]["status"] == "ended"
    assert _saved(tmp_path)[task.task_id]["extended"] is None


@pytest.mark.parametrize("kind", KINDS)
def test_no_answer_of_the_hook_returns_a_hold_with_no_trip_to_pending(tmp_path, kind):
    scheduler, task, ran, audit, _asked = _held(tmp_path, kind)
    for answer in (
        None,
        {},
        {"outcome": "resumed"},
        {"reason": "other", "since": None, "outcome": "resumed"},
    ):
        scheduler._ended = lambda t, answer=answer: answer
        asyncio.run(scheduler.process_queue())
        assert task.status == "held" and ran == []
    scheduler._ended = lambda t: _end_of(t, outcome="resumed")
    asyncio.run(scheduler.process_queue())
    assert task.status == "ended" and ran == [] and task.held is not None
    assert [e[2]["to"] for e in audit] == ["ended"]


@pytest.mark.parametrize("kind", KINDS)
def test_the_release_hook_is_never_asked_about_a_hold_with_no_trip(tmp_path, kind):
    scheduler, task, ran, _audit, asked = _held(tmp_path, kind, end=None)
    asyncio.run(scheduler.process_queue())  # the release hook raises if asked
    assert task.status == "held" and ran == [] and asked == [task.task_id]


_NO_TRIP = object()


@pytest.mark.parametrize(
    "trip, is_trip",
    [
        ("a" * 16, True),
        ("3fa9c0de12b4e5f6", True),
        ("0123456789ABCDEF", False),
        ("a" * 15, False),
        ("a" * 17, False),
        (" " + "a" * 15, False),
        (7, False),
        (None, False),
        (_NO_TRIP, False),
    ],
    ids=["same-digit", "mixed-hex", "uppercase", "15", "17", "space", "int",
         "none", "no-key"],
)  # fmt: skip
def test_only_a_trip_id_in_the_kernels_form_reaches_the_release_hook(
    tmp_path, trip, is_trip
):
    hold = {"reason": "steps", "limit": "task_steps", "count": 3, "value": 2,
            "since": SINCE}  # fmt: skip
    if trip is not _NO_TRIP:
        hold["trip"] = trip
    seed = TaskScheduler(str(tmp_path))
    task_id = seed.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["status"] = "held"
    data[task_id]["held"] = hold
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    released, ended, ran = [], [], []

    def release(task):
        released.append(task.task_id)
        return {"outcome": "resumed"}

    def end(task):
        ended.append(task.task_id)
        return {"reason": hold["reason"], "since": hold["since"]}

    scheduler = TaskScheduler(str(tmp_path), release=release, ended=end)
    scheduler.register_handler("work", ran.append)
    task = scheduler.tasks[task_id]
    assert task.status == "held" and task.held.get("trip", _NO_TRIP) == trip
    asyncio.run(scheduler.process_queue())
    if is_trip:
        assert released == [task_id] and ended == []
        assert task.status == "completed" and len(ran) == 1
    else:
        assert released == [] and ended == [task_id]
        assert task.status == "ended" and ran == []
    store = _tasks_file(
        tmp_path / "listing", {"status": "held", "agent_id": "agent-1", "held": hold}
    )
    lines, opened = agent_trips.held_tasks(store)
    if is_trip:
        assert (lines, opened) == ([], False)
    else:
        assert opened and len(lines) == 1 and "no trip id" in lines[0]


@pytest.mark.parametrize("kind", KINDS)
def test_an_end_is_applied_once(tmp_path, kind):
    scheduler, task, ran, audit, _asked = _held(tmp_path, kind)
    scheduler._ended = lambda t: _end_of(t)
    asyncio.run(scheduler.process_queue())
    asyncio.run(scheduler.process_queue())
    asyncio.run(scheduler.execute_task(task))
    assert task.status == "ended" and ran == []
    assert len(audit) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_an_end_for_another_reason_or_time_changes_nothing(tmp_path, kind):
    scheduler, task, ran, audit, _asked = _held(tmp_path, kind)
    since = task.held.get("since")
    for end in (
        _end_of(task, reason="other"),
        _end_of(task, since="2020-01-01T00:00:00Z"),
        _end_of(task, since=None if since else SINCE),
    ):
        scheduler._ended = lambda t, end=end: end
        asyncio.run(scheduler.process_queue())
        assert task.status == "held" and ran == [] and audit == []
    assert _saved(tmp_path)[task.task_id]["status"] == "held"


@pytest.mark.parametrize("kind", KINDS)
def test_a_task_not_held_with_no_trip_at_the_pass_is_not_ended(tmp_path, kind):
    scheduler, task, _ran, audit, _asked = _held(tmp_path, kind)
    end = _end_of(task)
    scheduler._ended = lambda t: end
    for status, held in (
        ("pending", None),
        ("completed", None),
        ("held", {**task.held, "trip": "a" * 16}),
    ):
        task.status, task.held = status, held
        scheduler._release = lambda t: None
        scheduler._settle_releases()
        assert task.status == status and task.held == held and audit == []


@pytest.mark.parametrize("kind", KINDS)
def test_an_end_that_cannot_be_read_leaves_the_task_held_and_is_logged_by_type(
    tmp_path, kind, caplog
):
    scheduler, task, _ran, audit, _asked = _held(tmp_path, kind)

    def broken(t):
        raise ValueError("secret detail that is not logged")

    scheduler._ended = broken
    with caplog.at_level(logging.ERROR):
        asyncio.run(scheduler.process_queue())
    assert task.status == "held" and audit == []
    assert "ValueError" in caplog.text and "secret detail" not in caplog.text


def test_an_ended_delegation_hold_stays_ended_after_a_restart(tmp_path):
    scheduler, task, _ran, _audit, _asked = _held(tmp_path, "delegation")
    scheduler._ended = lambda t: _end_of(t)
    asyncio.run(scheduler.process_queue())
    seen = []
    again = TaskScheduler(str(tmp_path), audit=lambda *entry: seen.append(entry))
    restarted = again.tasks[task.task_id]
    assert restarted.status == "ended" and restarted.held["reason"] == "delegation"
    assert seen == []  # nothing is held again, so nothing is saved or recorded
    assert _saved(tmp_path)[task.task_id]["held"]["since"] == task.held["since"]


# -- through the kernel: the end record the command files ------------------------------


def _file_end(k, task_id, **changes):
    task = _task(k, task_id)
    record = {
        "version": 1,
        "task": task_id,
        "reason": task.held["reason"],
        "since": task.held.get("since"),
        **changes,
    }
    path = ended_path(k.store, task_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record))
    return path


def _hold_untripped(k, reason="delegation"):
    task_id = k.create_task(k.worker, "work", {}, by=k.worker)
    scheduler = k.agent_runtime.scheduler
    task = scheduler.tasks[task_id]
    task.status = "held"
    task.held = {"reason": reason, "limit": "-", "count": 0, "value": 0,
                 "since": SINCE}  # fmt: skip
    scheduler.save_tasks()
    return task_id


def test_the_kernel_ends_a_task_held_with_no_trip_from_its_end_record(card):
    task_id = _hold_untripped(card)
    _queue(card)
    assert _task(card, task_id).status == "held"  # no record is filed yet
    _file_end(card, task_id)
    _queue(card)
    assert _task(card, task_id).status == "ended"
    moves = [
        e["details"]
        for e in _entries(card.store, "task_state_changed")
        if e["resource"] == task_id
    ]
    assert (moves[-1]["from"], moves[-1]["to"]) == ("held", "ended")
    assert not _entries(card.store, "runaway_tripped", "runaway_released")
    before = len(_entries(card.store, "task_state_changed"))
    _queue(card)
    assert len(_entries(card.store, "task_state_changed")) == before


@pytest.mark.parametrize(
    "changes",
    [
        {"task": "11111111-2222-3333-4444-555555555555"},
        {"reason": 5},
        {"reason": None},
        {"since": 5},
    ],
)
def test_an_end_record_that_does_not_have_its_shape_leaves_the_task_held(
    card,
    changes,
    caplog,
):
    task_id = _hold_untripped(card)
    _file_end(card, task_id, **changes)
    with caplog.at_level(logging.ERROR):
        _queue(card)
    assert _task(card, task_id).status == "held"
    assert "ValueError" in caplog.text


@pytest.mark.parametrize("text", ["", "[]", "{", '{"task": 1}'])
def test_an_end_record_that_does_not_parse_leaves_the_task_held(card, text, caplog):
    task_id = _hold_untripped(card)
    path = _file_end(card, task_id)
    path.write_text(text)
    with caplog.at_level(logging.ERROR):
        _queue(card)
    assert _task(card, task_id).status == "held"
    assert "An end could not be read" in caplog.text


def test_an_end_record_of_another_hold_leaves_the_task_held(card):
    task_id = _hold_untripped(card)
    _file_end(card, task_id, since="2026-01-01T00:00:00Z")
    _queue(card)
    assert _task(card, task_id).status == "held"
    _file_end(card, task_id, reason="status")
    _queue(card)
    assert _task(card, task_id).status == "held"


def test_a_trip_hold_is_released_by_its_trip_and_never_by_an_end_record(card):
    from test_runaway_release import _tripped

    task_id, _trip = _tripped(card)
    assert _task(card, task_id).held["trip"]
    _file_end(card, task_id)
    _queue(card)
    assert _task(card, task_id).status == "held"


# -- `agents end-held` ------------------------------------------------------------------

UNKNOWN_TASK = "11111111-2222-3333-4444-555555555555"


def _hold(k, kind="delegation"):
    """A task of Worker held with no trip, for kind, saved to tasks.json."""
    task_id = k.create_task(k.worker, "work", {}, by=k.worker)
    scheduler = k.agent_runtime.scheduler
    task = scheduler.tasks[task_id]
    task.status = "held"
    count = {"steps": 3, "counters": 0, "status": 0, "delegation": 0}[kind]
    task.held = {"reason": kind, "limit": "-" if count == 0 else "task_steps",
                 "count": count, "value": 0 if count == 0 else 2}  # fmt: skip
    if kind != "steps":
        task.held["since"] = SINCE
    scheduler.save_tasks()
    return task_id


def _end_held(k, task_id, *extra, pin="pin", typed=None):
    pin_file = k.tmp / pin
    if not pin_file.exists():
        pin_file.write_text("999999")
        pin_file.chmod(0o600)
    argv = ["end-held", task_id, *extra, "--pin-file", str(pin_file)]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            sys, "stdin", Terminal((task_id[:8] if typed is None else typed) + "\n")
        )
        return agents_cli.cli(argv, k.env)


def _refused(k):
    return [
        (e["resource"], e["actor"], e["details"])
        for e in _entries(k.store, "held_task_end_refused")
    ]


def _logins(monkeypatch):
    from core.kernel.data_plane.operator_auth import CardAuthenticator

    logins = []
    real = CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            logins.append(args)
        return real(self, work, *args, **kw)

    monkeypatch.setattr(CardAuthenticator, "_tool", counting)
    return logins


@pytest.mark.parametrize("kind", KINDS)
def test_end_held_files_the_end_and_the_kernel_ends_the_task(card, kind, capsys):
    task_id = _hold(card, kind)
    assert _end_held(card, task_id) == 0
    out = capsys.readouterr().out
    assert f"task {task_id} ended by Jane Doe (jdoe)" in out
    path = ended_path(card.store, task_id)
    record = json.loads(path.read_text())
    assert set(record) == {
        "version", "action", "task", "agent", "reason", "since", "by", "signed_at",
        "nonce", "ended_at", "signature",
    }  # fmt: skip
    held = _task(card, task_id).held
    assert (record["reason"], record["since"]) == (kind, held.get("since"))
    assert record["task"] == task_id and record["action"] == "end-held"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    (entry,) = _entries(card.store, "held_task_ended")
    assert (entry["actor"], entry["resource"]) == ("jdoe", task_id)
    assert set(entry["details"]) == {"reason", "agent", "operator", "fingerprint"}
    assert entry["details"]["reason"] == kind and entry["details"]["operator"] == "jdoe"
    assert not _entries(card.store, "held_task_end_refused")
    _queue(card)
    assert _task(card, task_id).status == "ended"
    assert _task(card, task_id).held["reason"] == kind
    assert card.data_plane.verify_audit_integrity()


def test_a_second_end_of_the_same_task_is_refused_as_filed(card, capsys):
    task_id = _hold(card)
    assert _end_held(card, task_id) == 0
    assert _end_held(card, task_id) == 1
    assert "an end of task" in capsys.readouterr().err
    assert _refused(card) == [
        (task_id, "unknown", {"reason": "filed", "task": task_id})
    ]
    assert len(_entries(card.store, "held_task_ended")) == 1
    _queue(card)
    assert len(_entries(card.store, "held_task_ended")) == 1


def test_an_unknown_task_a_task_not_held_and_a_trip_hold_are_refused_before_the_card(
    card,
    monkeypatch,
    capsys,
):
    from test_runaway_release import _tripped

    logins = _logins(monkeypatch)
    trip_task = card.create_task(card.worker, "work", {}, by=card.worker)
    pending, _trip = _tripped(card)  # the first task trips, the second waits
    assert _task(card, trip_task).status == "held"
    assert _task(card, pending).status == "pending"
    assert _end_held(card, UNKNOWN_TASK) == 1
    assert _end_held(card, pending) == 1
    assert _end_held(card, trip_task) == 1
    err = capsys.readouterr().err
    assert "release it with `agents release TRIP --resume` or `--end`" in err
    assert logins == []
    assert [(r, d["reason"]) for r, _, d in _refused(card)] == [
        (UNKNOWN_TASK, "unknown"), (pending, "not held"), (trip_task, "trip"),
    ]  # fmt: skip
    assert all(a == "unknown" for _, a, _ in _refused(card))
    assert not ended_path(card.store, trip_task).exists()
    assert not list(ended_path(card.store, pending).parent.glob("*"))


def test_a_task_id_off_its_form_is_refused_and_recorded_nowhere(card, capsys):
    assert _end_held(card, "../x") == 1
    assert "a task id is as `agents trips` shows it" in capsys.readouterr().err
    assert _entries(card.store, "held_task_end_refused") == []


def test_a_wrong_typed_prefix_or_no_terminal_is_refused_before_the_pin(
    card, monkeypatch, capsys
):
    logins = _logins(monkeypatch)
    task_id = _hold(card)
    assert _end_held(card, task_id, typed="Worker") == 1
    assert "not the first 8 characters" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO(task_id[:8] + "\n"))  # no terminal
    argv = ["end-held", task_id, "--pin-file", str(card.tmp / "pin")]
    assert agents_cli.cli(argv, card.env) == 1
    assert [d["reason"] for _, _, d in _refused(card)] == ["typed", "no terminal"]
    assert logins == [] and not ended_path(card.store, task_id).exists()
    assert card.data_plane.verify_audit_integrity()


def test_a_card_on_its_final_try_is_refused_before_the_pin(card, monkeypatch, capsys):
    from core.kernel.data_plane import card_checks as cc

    logins = _logins(monkeypatch)

    class Scripted:
        def __call__(self, module, token):
            return self

        def inspect(self):
            return cc.CardState(tries=1, total=3)

    monkeypatch.setattr(cc, "make_inspector", Scripted())
    task_id = _hold(card)
    assert _end_held(card, task_id) == 1
    assert "final-try-ok" in capsys.readouterr().err
    assert logins == [] and not ended_path(card.store, task_id).exists()
    assert _refused(card) == [
        (task_id, "unknown", {"reason": "final try", "task": task_id})
    ]
    assert _end_held(card, task_id, "--final-try-ok") == 0
    assert len(logins) == 1


def test_an_encrypted_tasks_file_cannot_be_ended_by_command(card, capsys):
    task_id = _hold(card)
    tasks = card.agent_runtime.scheduler.scheduler_dir / "tasks.json"
    tasks.write_text('{"format": "ngari-encrypted-v1", "key_id": "x"}')
    assert _end_held(card, task_id) == 1
    assert "tasks.json is encrypted: nothing can be ended by command" in (
        capsys.readouterr().err
    )
    assert [d["reason"] for _, _, d in _refused(card)] == ["unreadable"]


def test_ends_are_outside_the_release_rate_limit(card, capsys):
    held = [_hold(card) for _ in range(6)]
    assert [_end_held(card, task_id) for task_id in held] == [0] * 6
    assert len(_entries(card.store, "held_task_ended")) == 6
    assert _entries(card.store, "runaway_released") == []
    assert _refused(card) == []


def test_agents_trips_lists_the_hold_until_its_end_is_filed_and_then_until_it_ends(
    card, capsys
):
    task_id = _hold(card)
    assert agents_cli.cli(["trips"], card.env) == 1
    (line,) = capsys.readouterr().out.splitlines()
    assert line.startswith(f"task {task_id}  agent ")
    assert f", no trip id: end it with `agents end-held {task_id}`" in line
    assert _end_held(card, task_id) == 0
    capsys.readouterr()
    assert agents_cli.cli(["trips"], card.env) == 0
    out = capsys.readouterr().out
    assert "its end is filed; the scheduler ends it at its next pass" in out
    _queue(card)
    assert agents_cli.cli(["trips"], card.env) == 0
    assert capsys.readouterr().out == "no open trips\n"


def test_a_hold_that_changes_while_the_card_signs_files_nothing(tmp_path):
    store = tmp_path / "sovereign"
    tasks = tmp_path / "agents" / "tasks" / "tasks.json"
    tasks.parent.mkdir(parents=True)

    def write(reason):
        entry = {"status": "held", "agent_id": "agent-1",
                 "held": {"reason": reason, "limit": "-", "count": 0, "value": 0,
                          "since": SINCE}}  # fmt: skip
        tasks.write_text(json.dumps({UNKNOWN_TASK: entry}))

    def sign(store, environ, pin_file, body, agent, refused, **kwargs):
        body.update(by={"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64})
        write("status")  # the hold is set again while the card signs
        return {"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64,
                "signature": "00"}  # fmt: skip

    write("delegation")
    sys.stdin = Terminal(UNKNOWN_TASK[:8] + "\n")
    with pytest.raises(agent_trips.MigrationError, match="changed while the card"):
        agent_trips.end_held(store, {}, UNKNOWN_TASK, None, sign)
    assert not ended_path(store, UNKNOWN_TASK).exists()
    assert not (store / "audit" / "sovereign_audit.log").exists()


def test_an_end_filed_while_the_card_signs_is_not_filed_again(tmp_path):
    store = tmp_path / "sovereign"
    tasks = tmp_path / "agents" / "tasks" / "tasks.json"
    tasks.parent.mkdir(parents=True)
    entry = {"status": "held", "agent_id": "agent-1",
             "held": {"reason": "status", "limit": "-", "count": 0, "value": 0}}  # fmt: skip
    tasks.write_text(json.dumps({UNKNOWN_TASK: entry}))

    def sign(store, environ, pin_file, body, agent, refused, **kwargs):
        body.update(by={"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64})
        path = ended_path(store, UNKNOWN_TASK)
        path.parent.mkdir(parents=True)
        path.write_text('{"first": true}')
        return {"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64,
                "signature": "00"}  # fmt: skip

    sys.stdin = Terminal(UNKNOWN_TASK[:8] + "\n")
    with pytest.raises(agent_trips.MigrationError, match="changed while the card"):
        agent_trips.end_held(store, {}, UNKNOWN_TASK, None, sign)
    assert json.loads(ended_path(store, UNKNOWN_TASK).read_text()) == {"first": True}


def test_a_record_is_linked_into_place_once(tmp_path):
    path = tmp_path / "ended" / f"{UNKNOWN_TASK}.json"
    agent_trips._file_once(path, {"n": 1}, "meanwhile")
    with pytest.raises(agent_trips.MigrationError, match="meanwhile"):
        agent_trips._file_once(path, {"n": 2}, "meanwhile")
    assert json.loads(path.read_text()) == {"n": 1}
    assert [p.name for p in path.parent.iterdir()] == [path.name]


def test_an_end_whose_entry_cannot_be_written_says_it_is_filed_and_exits_1(
    card,
    monkeypatch,
    capsys,
):
    task_id = _hold(card)

    def failing(*args, **kwargs):
        raise OSError(28, "no space")

    monkeypatch.setattr(agent_trips, "append_audit", failing)
    assert _end_held(card, task_id) == 1
    err = capsys.readouterr().err
    assert "is filed, but the audit entry could not be written" in err
    assert ended_path(card.store, task_id).exists()


def test_a_restarted_kernel_holds_a_task_and_an_end_filed_after_it_ends_it(
    card, capsys
):
    from core.kernel import NSBOSKernel

    task_id = card.create_task(card.worker, "work", {}, by=card.worker)
    tasks = card.agent_runtime.scheduler.scheduler_dir / "tasks.json"
    data = json.loads(tasks.read_text())
    data[task_id]["delegated_by"] = "CEO"
    tasks.write_text(json.dumps(data))
    again = NSBOSKernel()
    again.store, again.env, again.tmp = card.store, card.env, card.tmp
    again.worker = card.worker
    assert again.agent_runtime.scheduler.tasks[task_id].status == "held"
    assert json.loads(tasks.read_text())[task_id]["held"]["since"]  # saved at load
    assert [
        e["details"] for e in _entries(card.store, "task_state_changed")
        if e["resource"] == task_id
    ][-1] == {"from": "pending", "to": "held"}  # fmt: skip
    assert _end_held(again, task_id) == 0
    asyncio.run(again.agent_runtime.scheduler.process_queue())
    assert again.agent_runtime.scheduler.tasks[task_id].status == "ended"
    assert not [e for e in _log_of(card.store) if e["action"].startswith("runaway_")]
    last = NSBOSKernel()
    assert last.agent_runtime.scheduler.tasks[task_id].status == "ended"
    assert os.path.exists(ended_path(card.store, task_id))
    capsys.readouterr()


def _log_of(store):
    from test_runaway_release import _log

    return _log(store)


# -- a filed end is checked against its hold ---------------------------------------------

MISMATCHES = {
    "empty": "",
    "not json": "{",
    "not an object": "[]",
    "another task": {"task": UNKNOWN_TASK},
    "another reason": {"reason": "status"},
    "no reason": {"reason": None},
    "another time": {"since": "2026-01-01T00:00:00Z"},
    "a time that is no text": {"since": 5},
}


@pytest.mark.parametrize("kind", list(MISMATCHES))
def test_an_end_that_does_not_match_its_hold_is_listed_open_and_refused_by_command(
    card, kind, capsys
):
    task_id = _hold(card, "delegation")
    changes = MISMATCHES[kind]
    path = _file_end(card, task_id, **(changes if isinstance(changes, dict) else {}))
    if not isinstance(changes, dict):
        path.write_text(changes)
    _queue(card)
    assert _task(card, task_id).status == "held"  # the scheduler never applies it
    assert agents_cli.cli(["trips"], card.env) == 1
    (line,) = capsys.readouterr().out.splitlines()
    assert line.startswith(f"task {task_id}  agent ")
    assert line.endswith("its end record does not match the hold: remove it")
    assert _end_held(card, task_id) == 1
    err = capsys.readouterr().err
    assert f"the end record of task {task_id} does not match its hold" in err
    assert _refused(card) == [
        (task_id, "unknown", {"reason": "filed, does not match", "task": task_id})
    ]
    assert path.read_text() == (
        changes if isinstance(changes, str) else path.read_text()
    )
    path.unlink()
    assert _end_held(card, task_id) == 0
    _queue(card)
    assert _task(card, task_id).status == "ended"


def test_an_end_that_names_its_hold_is_filed_and_not_open(card, capsys):
    task_id = _hold(card, "delegation")
    _file_end(card, task_id)
    assert agents_cli.cli(["trips"], card.env) == 0
    assert "its end is filed" in capsys.readouterr().out
    assert _end_held(card, task_id) == 1
    assert [d["reason"] for _, _, d in _refused(card)] == ["filed"]


def test_the_scheduler_and_the_listing_read_an_end_with_one_check(tmp_path):
    from core.kernel.data_plane.agent_manifest import ended_record

    store = tmp_path / "sovereign"
    path = ended_path(store, UNKNOWN_TASK)
    assert ended_record(store, UNKNOWN_TASK) is None
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"task": UNKNOWN_TASK, "reason": "status"}))
    assert ended_record(store, UNKNOWN_TASK) == {"reason": "status", "since": None}
    path.write_text(json.dumps({"task": "x", "reason": "status"}))
    with pytest.raises(ValueError, match="another task"):
        ended_record(store, UNKNOWN_TASK)


# -- the audit entry carries no text from tasks.json ----------------------------------------


def _tasks_file(tmp_path, entry):
    tasks = tmp_path / "agents" / "tasks" / "tasks.json"
    tasks.parent.mkdir(parents=True, exist_ok=True)
    tasks.write_text(json.dumps({UNKNOWN_TASK: entry}))
    return tmp_path / "sovereign"


def _signed(store, environ, pin_file, body, agent, refused, **kwargs):
    who = {"user": "jdoe", "name": "Jane Doe", "fingerprint": "f" * 64}
    body.update(by=who)
    return {**who, "signature": "00"}


PATHLIKE = "/etc/ngari/secret/../../key and a very long text " * 4


def test_a_reason_that_is_no_reason_is_not_put_in_the_audit_entry(
    tmp_path, monkeypatch
):
    store = _tasks_file(
        tmp_path,
        {"status": "held", "agent_id": "agent-1",
         "held": {"reason": PATHLIKE, "limit": "-", "count": 0, "value": 0,
                  "since": SINCE}},
    )  # fmt: skip
    monkeypatch.setattr(sys, "stdin", Terminal(UNKNOWN_TASK[:8] + "\n"))
    agent_trips.end_held(store, {}, UNKNOWN_TASK, None, _signed)
    log = (store / "audit" / "sovereign_audit.log").read_text()
    (entry,) = [json.loads(x) for x in log.splitlines()]
    assert entry["action"] == "held_task_ended"
    assert entry["details"]["reason"] == "(not a reason)"
    assert "etc/ngari" not in log
    kept = json.loads(ended_path(store, UNKNOWN_TASK).read_text())
    assert kept["reason"] == PATHLIKE  # the scheduler matches on the raw reason
    lines, _opened = agent_trips.held_tasks(tmp_path / "sovereign")
    assert "etc/ngari" not in "".join(lines) and "(not a reason)" in lines[0]


def test_a_refusal_carries_fixed_words_whatever_the_hold_holds(tmp_path, monkeypatch):
    store = _tasks_file(
        tmp_path,
        {"status": "held", "agent_id": "agent-1",
         "held": {"reason": PATHLIKE, "since": SINCE}},
    )  # fmt: skip
    monkeypatch.setattr(sys, "stdin", Terminal("wrong\n"))
    with pytest.raises(agent_trips.MigrationError):
        agent_trips.end_held(store, {}, UNKNOWN_TASK, None, _signed)
    log = (store / "audit" / "sovereign_audit.log").read_text()
    (entry,) = [json.loads(x) for x in log.splitlines()]
    assert entry["details"] == {"reason": "typed", "task": UNKNOWN_TASK}
    assert "etc/ngari" not in log


# -- a hold set at the load whose save fails -------------------------------------------------


def test_a_hold_whose_first_save_fails_is_recorded_once_and_not_at_a_later_save(
    tmp_path, monkeypatch, caplog
):
    seed = TaskScheduler(str(tmp_path))
    task_id = seed.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["delegated_by"] = "CEO"
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    real = TaskScheduler.save_tasks
    calls = []

    def failing(self):
        calls.append(1)
        raise OSError(28, "no space")

    monkeypatch.setattr(TaskScheduler, "save_tasks", failing)
    audit = []
    with caplog.at_level(logging.ERROR):
        scheduler = TaskScheduler(str(tmp_path), audit=lambda *e: audit.append(e))
    assert calls and "OSError" in caplog.text
    assert scheduler.tasks[task_id].status == "held"  # held in memory, failed closed
    assert audit == [("task_state_changed", task_id, {"from": "pending", "to": "held"})]
    monkeypatch.setattr(TaskScheduler, "save_tasks", real)
    scheduler.save_tasks()
    scheduler.save_tasks()
    assert _saved(tmp_path)[task_id]["held"]["reason"] == "delegation"
    assert [e for e in audit if e[0] == "task_state_changed"] == audit
    assert len(audit) == 1


# -- a trip text that is no trip id, and a hold that is no object ------------------------------


@pytest.mark.parametrize("trip", ["not-a-trip", "ABCDEF0123456789", "", "0" * 17])
def test_a_trip_text_that_is_no_trip_id_is_ended_never_released(tmp_path, trip):
    scheduler, task, ran, audit, _asked = _held(tmp_path, "steps")
    task.held["trip"] = trip
    scheduler._ended = lambda t: _end_of(t)  # the release hook raises if asked
    asyncio.run(scheduler.process_queue())
    assert task.status == "ended" and ran == []
    assert [e[2]["to"] for e in audit] == ["ended"]


@pytest.mark.parametrize("trip", ["not-a-trip", "ABCDEF0123456789", ""])
def test_a_hold_with_a_trip_text_that_is_no_trip_id_is_listed_and_endable(
    card, trip, capsys
):
    task_id = _hold(card, "steps")
    scheduler = card.agent_runtime.scheduler
    scheduler.tasks[task_id].held["trip"] = trip
    scheduler.save_tasks()
    assert agents_cli.cli(["trips"], card.env) == 1
    (line,) = capsys.readouterr().out.splitlines()
    assert f"end it with `agents end-held {task_id}`" in line and (
        trip or "x"
    ) not in line.replace(task_id, "")
    assert _end_held(card, task_id) == 0
    _queue(card)
    assert _task(card, task_id).status == "ended"
    assert not _entries(card.store, "runaway_released")


@pytest.mark.parametrize("held", ["C:\\secret\\path", 5, [1], None])
def test_a_held_task_whose_hold_is_no_object_is_listed_and_cannot_be_ended(
    tmp_path, monkeypatch, held
):
    store = _tasks_file(
        tmp_path, {"status": "held", "agent_id": "agent-1", "held": held}
    )
    lines, opened = agent_trips.held_tasks(store)
    assert opened and len(lines) == 1
    assert lines[0] == (
        f"task {UNKNOWN_TASK}  agent agent-1  held, its hold does not read, no trip "
        "id: it cannot be ended by command"
    )
    monkeypatch.setattr(sys, "stdin", Terminal(UNKNOWN_TASK[:8] + "\n"))
    with pytest.raises(agent_trips.MigrationError, match="nothing can be ended"):
        agent_trips.end_held(store, {}, UNKNOWN_TASK, None, _signed)
    (entry,) = [
        json.loads(x)
        for x in (store / "audit" / "sovereign_audit.log").read_text().splitlines()
    ]
    assert entry["details"] == {"reason": "unreadable", "task": UNKNOWN_TASK}


def test_the_scheduler_leaves_a_task_whose_hold_is_no_object_as_it_is(tmp_path):
    seed = TaskScheduler(str(tmp_path))
    task_id = seed.create_task("agent-1", "work", {})
    data = _saved(tmp_path)
    data[task_id]["status"] = "held"
    data[task_id]["held"] = "text"
    (tmp_path / "tasks.json").write_text(json.dumps(data))
    asked = []
    scheduler = TaskScheduler(str(tmp_path), ended=lambda t: asked.append(t))
    asyncio.run(scheduler.process_queue())
    assert scheduler.tasks[task_id].status == "held" and asked == []


# -- the time of a hold --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("since", "words"),
    [
        (None, "time not recorded"),
        ("yesterday", "time does not read"),
        (5, "time does not read"),
        (SINCE, " ago"),
    ],
)
def test_a_since_that_does_not_parse_is_not_said_to_be_absent(tmp_path, since, words):
    held = {"reason": "status", "limit": "-", "count": 0, "value": 0}
    if since is not None:
        held["since"] = since
    store = _tasks_file(
        tmp_path, {"status": "held", "agent_id": "agent-1", "held": held}
    )
    (line,) = agent_trips.held_tasks(store)[0]
    assert words in line


def test_the_private_file_of_a_record_has_a_random_name(tmp_path, monkeypatch):
    names = []
    real = os.open

    def seen(path, *args, **kwargs):
        names.append(os.path.basename(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(agent_trips.os, "open", seen)
    for n in (1, 2):
        agent_trips._file_once(tmp_path / "ended" / f"{n}.json", {"n": n}, "meanwhile")
    first, second = [n for n in names if n.endswith(".tmp")]
    assert re.fullmatch(rf"\.1\.json\.{os.getpid()}\.[0-9a-f]{{8}}\.tmp", first)
    assert re.fullmatch(rf"\.2\.json\.{os.getpid()}\.[0-9a-f]{{8}}\.tmp", second)
    assert sorted(p.name for p in (tmp_path / "ended").iterdir()) == [
        "1.json",
        "2.json",
    ]
