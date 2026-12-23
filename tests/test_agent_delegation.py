"""Delegation (docs/AGENT_IDENTITY.md): a task one agent creates for another
runs with only what both hold, down a chain of tasks, and the agents it is
delegated by are recorded with it."""

import asyncio
import json

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel import NSBOSKernel, PermissionDeniedError
from core.kernel.agent_runtime import TASK_REFUSED, TaskScheduler
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.agent_manifest import manifest_path
from core.kernel.data_plane.operator_auth import identity_bytes

pytestmark = pytest.mark.sponsorship

AGENTS = {
    "CEO": [
        "--task-for", "Mid", "--task-for", "Worker", "--publish", "orders",
        "--data", "reports.", "--tool", "search",
    ],
    "Mid": [
        "--task-for", "Worker", "--task-for", "Other", "--publish", "orders",
        "--publish", "extra", "--data", "reports.", "--data", "notes.",
        "--tool", "search", "--tool", "shell",
    ],
    "Worker": [
        "--publish", "orders", "--publish", "extra", "--publish", "results",
        "--data", "reports.", "--data", "notes.", "--tool", "search",
        "--tool", "shell",
    ],
    "Other": [],
}  # fmt: skip


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """(store, env): one named operator, jdoe, and four sponsored agents. CEO
    holds orders, `reports.` and search; Mid holds those and extra, `notes.`
    and shell; Worker holds all of those and results; Other holds nothing."""
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    cert = soft_card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    pin_file = tmp_path / "pin"
    pin_file.write_text("123456")
    pin_file.chmod(0o600)
    for agent, may in AGENTS.items():
        args = ["sponsor", agent, "--type", "core", "--pin-file", str(pin_file), *may]
        assert agents_cli.cli(args, env) == 0
    return store, env


@pytest.fixture
def kernel(site):
    kernel = NSBOSKernel()
    for name in AGENTS:
        setattr(kernel, name.lower(), kernel.register_agent(name, "core"))
    return kernel


def _entries(kernel, *actions):
    log = kernel.data_plane.get_audit_log(10**6)
    return [e for e in log if e["action"] in actions]


def _asks(kernel, agent_id):
    """Each thing the six calls ask for, as the agent with this id: "ok" when
    the kernel lets it through and "denied" when it refuses."""
    calls = {
        "publish orders": lambda: kernel.publish_event("orders", {}, by=agent_id),
        "publish extra": lambda: kernel.publish_event("extra", {}, by=agent_id),
        "data reports": lambda: kernel.store_data("reports.q", 1, by=agent_id),
        "data notes": lambda: kernel.store_data("notes.q", 1, by=agent_id),
        "tool search": lambda: kernel.permit_tool("search", by=agent_id),
        "tool shell": lambda: kernel.permit_tool("shell", by=agent_id),
    }
    out = {}
    for name, call in calls.items():
        try:
            call()
            out[name] = "ok"
        except PermissionDeniedError:
            out[name] = "denied"
    return out


def _run(kernel, action, handler):
    kernel.agent_runtime.scheduler.register_handler(action, handler)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())


def _only(kernel, agent_id):
    """The result of running one task for agent_id that asks the six calls."""
    seen = {}
    _run(kernel, "ask", lambda payload: seen.update(_asks(kernel, agent_id)))
    return seen


def test_a_task_an_agent_creates_records_who_delegated_it(kernel):
    task = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    assert kernel.agent_runtime.scheduler.tasks[task].delegated_by == [kernel.ceo]
    (created,) = _entries(kernel, "task_created")
    assert created["details"]["delegated_by"] == [kernel.ceo]


def _undelegated(kernel, agent_id):
    """A task no agent created: enforcement refuses a call that names no
    agent, so it is made in monitor mode."""
    kernel.monitor = True
    try:
        return kernel.create_task(agent_id, "ask", {})
    finally:
        kernel.monitor = False


def test_a_task_the_application_creates_has_no_delegator_and_none_is_recorded(kernel):
    task = _undelegated(kernel, kernel.mid)
    assert kernel.agent_runtime.scheduler.tasks[task].delegated_by == []
    (created,) = _entries(kernel, "task_created")
    assert "delegated_by" not in created["details"]


def test_a_delegated_task_runs_with_only_what_the_delegator_also_holds(kernel):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    assert _only(kernel, kernel.mid) == {
        "publish orders": "ok",
        "publish extra": "denied",  # Mid holds it, CEO does not
        "data reports": "ok",
        "data notes": "denied",
        "tool search": "ok",
        "tool shell": "denied",
    }
    denied = _entries(kernel, "agent_denied")
    assert {e["details"]["reason"] for e in denied} == {"not held by delegator"}
    assert sorted((e["resource"], e["details"]["target"]) for e in denied) == [
        ("data", "notes.q"),
        ("publish", "extra"),
        ("tools", "shell"),
    ]
    assert all(e["actor"] == "agent:Mid" for e in denied)


def test_the_same_agent_in_a_task_the_application_created_holds_all_it_lists(kernel):
    _undelegated(kernel, kernel.mid)
    assert set(_only(kernel, kernel.mid).values()) == {"ok"}
    assert _entries(kernel, "agent_denied") == []


def test_the_narrowing_ends_with_the_task(kernel):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    _only(kernel, kernel.mid)
    assert kernel._delegators.get() == ()
    assert set(_asks(kernel, kernel.mid).values()) == {"ok"}  # outside the task


def test_the_narrowing_ends_when_the_handler_fails(kernel):
    kernel.create_task(kernel.mid, "boom", {}, by=kernel.ceo)

    def boom(payload):
        assert kernel._delegators.get() == (kernel.ceo,)
        raise RuntimeError("the handler fails")

    _run(kernel, "boom", boom)
    assert kernel._delegators.get() == ()
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert task.status == "error"


def test_a_task_made_inside_a_delegated_task_is_delegated_down_the_chain(kernel):
    kernel.create_task(kernel.mid, "relay", {}, by=kernel.ceo)
    made = []

    def relay(payload):
        made.append(kernel.create_task(kernel.worker, "ask", {}, by=kernel.mid))

    _run(kernel, "relay", relay)
    (task_id,) = made
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert task.delegated_by == [kernel.ceo, kernel.mid]
    seen = _only(kernel, kernel.worker)
    # Worker holds all six, Mid five of them and CEO three: only what the three
    # hold together is let through.
    assert seen == {
        "publish orders": "ok",
        "publish extra": "denied",
        "data reports": "ok",
        "data notes": "denied",
        "tool search": "ok",
        "tool shell": "denied",
    }


def test_a_task_cannot_be_made_for_an_agent_the_delegator_may_not_task(kernel):
    kernel.create_task(kernel.mid, "relay", {}, by=kernel.ceo)
    outcome = []

    def relay(payload):
        try:  # Mid may task Other, CEO may not
            kernel.create_task(kernel.other, "ask", {}, by=kernel.mid)
            outcome.append("ok")
        except PermissionDeniedError:
            outcome.append("denied")

    _run(kernel, "relay", relay)
    assert outcome == ["denied"]
    (denied,) = _entries(kernel, "agent_denied")
    assert denied["resource"] == "tasks_for"
    assert denied["details"]["reason"] == "not held by delegator"


@pytest.mark.parametrize("monitor", [False, True])
def test_a_delegator_that_stops_checking_stops_what_it_delegated(kernel, site, monitor):
    store, _env = site
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    manifest_path(store, "CEO").unlink()
    kernel.monitor = monitor
    seen = _only(kernel, kernel.mid)
    if monitor:
        assert set(seen.values()) == {"ok"}
        would = _entries(kernel, "agent_would_deny")
        assert {e["details"]["reason"] for e in would} == {"delegator not sponsored"}
        assert len(would) == 6
    else:
        assert set(seen.values()) == {"denied"}
        reasons = {e["details"]["reason"] for e in _entries(kernel, "agent_denied")}
        assert reasons == {"delegator not sponsored"}


@pytest.mark.parametrize("monitor", [False, True])
def test_a_suspended_delegator_holds_even_in_monitor_mode(
    kernel, site, tmp_path, monitor
):
    """The delegator is suspended once the task runs: each call is refused."""
    _store, env = site
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    kernel.monitor = monitor
    seen = {}

    def handler(payload):
        args = ["suspend", "CEO", "--pin-file", str(tmp_path / "pin")]
        assert agents_cli.cli(args, env) == 0
        seen.update(_asks(kernel, kernel.mid))

    _run(kernel, "ask", handler)
    assert set(seen.values()) == {"denied"} and len(seen) == 6
    reasons = {e["details"]["reason"] for e in _entries(kernel, "agent_denied")}
    assert reasons == {"delegator suspended"}
    assert _entries(kernel, "agent_would_deny") == []


@pytest.mark.parametrize("monitor", [False, True])
def test_a_task_whose_delegator_is_suspended_is_refused_at_its_run_in_both_modes(
    kernel, site, tmp_path, monitor
):
    _store, env = site
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    args = ["suspend", "CEO", "--pin-file", str(tmp_path / "pin")]
    assert agents_cli.cli(args, env) == 0
    kernel.monitor = monitor
    # The run is refused whatever the mode: the handler never asks.
    assert _only(kernel, kernel.mid) == {}
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert task.error == TASK_REFUSED
    denied = _entries(kernel, "agent_denied")
    assert {(e["resource"], e["details"]["reason"]) for e in denied} == {
        ("run", "delegator suspended")
    }
    assert _entries(kernel, "agent_would_deny") == []


def test_monitor_mode_records_what_the_delegators_would_refuse_and_lets_it_through(
    kernel,
):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    kernel.monitor = True
    seen = _only(kernel, kernel.mid)
    assert set(seen.values()) == {"ok"}
    would = _entries(kernel, "agent_would_deny")
    assert sorted(e["details"]["target"] for e in would) == [
        "extra",
        "notes.q",
        "shell",
    ]
    assert {e["details"]["reason"] for e in would} == {"not held by delegator"}
    assert _entries(kernel, "agent_denied") == []


def test_the_delegators_are_kept_across_a_restart(kernel):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    again = NSBOSKernel()
    (task,) = again.agent_runtime.scheduler.tasks.values()
    assert task.delegated_by == [kernel.ceo]


def _tasks_file(kernel):
    return kernel.agent_runtime.scheduler.scheduler_dir / "tasks.json"


def test_a_task_saved_before_delegation_was_recorded_has_no_delegator(kernel):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    for entry in data.values():
        del entry["delegated_by"]
    path.write_text(json.dumps(data))
    (task,) = NSBOSKernel().agent_runtime.scheduler.tasks.values()
    assert task.delegated_by == []


def test_a_runtime_built_without_the_hooks_makes_tasks_with_no_delegator(tmp_path):
    scheduler = TaskScheduler(str(tmp_path / "tasks"))
    task_id = scheduler.create_task("agent-1", "go", {})
    assert scheduler.tasks[task_id].delegated_by == []
    ran = []
    scheduler.register_handler("go", lambda payload: ran.append(1))
    asyncio.run(scheduler.process_queue())
    assert ran == [1]


def test_what_a_call_inherits_is_the_chain_it_runs_in_then_the_agent_that_makes_it(
    kernel,
):
    assert kernel._delegation() == []
    with kernel._as(kernel.mid):
        assert kernel._delegation() == [kernel.mid]
        token = kernel._delegators.set((kernel.ceo,))
        try:
            assert kernel._delegation() == [kernel.ceo, kernel.mid]
        finally:
            kernel._delegators.reset(token)


def test_one_task_does_not_narrow_the_next_in_the_same_queue(kernel):
    kernel.create_task(kernel.mid, "first", {}, by=kernel.ceo)  # delegated
    _undelegated(kernel, kernel.mid)  # then one nobody delegated
    seen = {}
    kernel.agent_runtime.scheduler.register_handler(
        "first", lambda payload: seen.setdefault("first", _asks(kernel, kernel.mid))
    )
    kernel.agent_runtime.scheduler.register_handler(
        "ask", lambda payload: seen.setdefault("second", _asks(kernel, kernel.mid))
    )
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert list(seen["first"].values()).count("denied") == 3
    assert set(seen["second"].values()) == {"ok"}


def test_a_delegator_that_is_not_registered_holds_nothing(kernel):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    for entry in data.values():
        entry["delegated_by"] = ["no-such-agent-id"]
    path.write_text(json.dumps(data))
    again = NSBOSKernel()
    seen = {}
    again.agent_runtime.scheduler.register_handler(
        "ask", lambda payload: seen.update(_asks(again, kernel.mid))
    )
    asyncio.run(again.agent_runtime.scheduler.process_queue())
    # The run is refused: the handler never asks.
    assert seen == {}
    (task,) = again.agent_runtime.scheduler.tasks.values()
    assert task.error == TASK_REFUSED
    reasons = {e["details"]["reason"] for e in _entries(again, "agent_denied")}
    assert reasons == {"delegator unknown"}


def test_a_delegator_that_may_have_no_manifest_holds_everything_it_would_act_with(
    kernel,
):
    kernel.allow_unsponsored = True
    ghost = kernel.register_agent("Ghost", "core")  # no manifest filed
    kernel.create_task(kernel.mid, "ask", {}, by=ghost)
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert task.delegated_by == [ghost]
    assert set(_only(kernel, kernel.mid).values()) == {"ok"}
    kernel.allow_unsponsored = False  # refused as an agent that does not check
    task.status = "pending"
    assert set(_only(kernel, kernel.mid).values()) == {"denied"}
    reasons = {e["details"]["reason"] for e in _entries(kernel, "agent_denied")}
    assert reasons == {"delegator not sponsored"}


def test_the_application_is_not_narrowed_by_a_task_after_the_queue_returns(kernel):
    kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    kernel.agent_runtime.scheduler.register_handler("ask", lambda payload: None)

    async def application():
        # The application's own code, in the context the queue ran in.
        await kernel.agent_runtime.scheduler.process_queue()
        return kernel._delegators.get(), _asks(kernel, kernel.mid)

    chain, seen = asyncio.run(application())
    assert chain == ()
    assert set(seen.values()) == {"ok"}


def test_a_task_with_more_delegators_than_a_task_can_have_is_held_alone(kernel):
    long_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    other_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    sched = kernel.agent_runtime.scheduler
    sched.tasks[other_id].counters = {
        "steps": 3, "tool_calls": 2, "tokens": 9, "seconds": 1.5,
    }  # fmt: skip
    sched.save_tasks()
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    data[long_id]["delegated_by"] = [kernel.ceo] * 5
    path.write_text(json.dumps(data))
    again = NSBOSKernel()
    tasks = again.agent_runtime.scheduler.tasks
    # Only that task is held, with a fixed reason; the file is not set aside.
    assert tasks[long_id].status == "held"
    assert tasks[long_id].held["reason"] == "delegation"
    assert tasks[other_id].status == "pending"
    assert tasks[other_id].counters["tokens"] == 9
    assert not list(path.parent.glob("tasks.json.*"))
    # The day's counts are seeded from both tasks.
    assert again.agent_runtime.scheduler._made_today[kernel.ceo] == 2
    ran = []
    again.agent_runtime.scheduler.register_handler("ask", ran.append)
    asyncio.run(again.agent_runtime.scheduler.process_queue())
    assert len(ran) == 1 and tasks[long_id].status == "held"


def _stray_task(kernel, agent_id, delegated_by):
    """A queued task for agent_id, delegated by the given ids."""
    task_id = kernel.create_task(agent_id, "ask", {}, by=kernel.ceo)
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    task.delegated_by = delegated_by
    return task_id


def _refuse(kernel, task_id):
    try:
        kernel._refuse_paused_task(task_id)
    except Exception as exc:
        # The refusal is told by its type name: the module is loaded twice.
        if type(exc).__name__ != "PermissionDeniedError":
            raise
        return exc
    return None


def test_monitor_entries_for_an_unknown_delegator_fold_to_one(kernel):
    task_id = _stray_task(kernel, kernel.mid, ["no-such-agent"])
    kernel.monitor = True
    assert [_refuse(kernel, task_id) for _ in range(6)] == [None] * 6
    would = [e for e in _entries(kernel, "agent_would_deny") if e["resource"] == "act"]
    assert len(would) == 1
    assert would[0]["details"]["reason"] == "delegator unknown"
    assert _entries(kernel, "agent_denied") == []


def test_monitor_lets_an_unregistered_agents_request_go_on_under_the_kernel(kernel):
    task_id = _stray_task(kernel, kernel.mid, ["no-such-agent"])
    kernel.agent_runtime.scheduler.tasks[task_id].agent_id = "nobody"
    kernel.monitor = True
    assert [_refuse(kernel, task_id) for _ in range(3)] == [None] * 3
    would = [e for e in _entries(kernel, "agent_would_deny") if e["resource"] == "act"]
    assert [e["actor"] for e in would] == ["kernel"]
    assert _entries(kernel, "agent_denied") == []


def test_an_unregistered_agents_refusal_is_recorded_under_the_kernel_while_one_acts(
    kernel,
):
    task_id = _stray_task(kernel, kernel.mid, ["no-such-agent"])
    kernel.agent_runtime.scheduler.tasks[task_id].agent_id = "nobody"
    who = {"sponsor": None, "manifest": None, "unsponsored": None}
    token = kernel._acting.set(("agent:Worker", who, None))
    try:
        assert _refuse(kernel, task_id) is not None
        acting = kernel._acting.get()
    finally:
        kernel._acting.reset(token)
    assert acting == ("agent:Worker", who, None)
    denied = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "act"]
    assert [e["actor"] for e in denied] == ["kernel"]


def test_a_run_refused_for_an_unregistered_agent_is_under_the_kernel_while_one_acts(
    kernel,
):
    who = {"sponsor": None, "manifest": None, "unsponsored": None}
    token = kernel._acting.set(("agent:Worker", who, None))
    try:
        with (
            _delegated(kernel, ["no-such-agent"]),
            pytest.raises(PermissionDeniedError),
        ):
            kernel._permit_run_delegated("nobody", who, registered=False)
    finally:
        kernel._acting.reset(token)
    runs = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    assert [e["actor"] for e in runs] == ["kernel"]


def _delegated(kernel, ids):
    """The kernel with the agents ids in view as the delegators of a run."""
    import contextlib

    @contextlib.contextmanager
    def scope():
        token = kernel._delegators.set(tuple(ids))
        try:
            yield
        finally:
            kernel._delegators.reset(token)

    return scope()


def test_a_task_with_exactly_the_most_delegators_runs(kernel):
    task_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    task.delegated_by = [kernel.ceo] * 4
    ran = []
    _run(kernel, "ask", ran.append)
    assert len(ran) == 1 and task.status != "held"


@pytest.mark.parametrize("value", [("a", "b"), [""], "CEO"])
def test_a_delegated_by_that_does_not_read_holds_its_task_and_not_the_queue(
    kernel, value
):
    bad_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    good_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    sched = kernel.agent_runtime.scheduler
    sched.tasks[bad_id].delegated_by = value
    ran = []
    _run(kernel, "ask", ran.append)
    assert len(ran) == 1
    assert sched.tasks[bad_id].status == "held"
    assert sched.tasks[bad_id].held["reason"] == "delegation"
    assert sched.tasks[good_id].status != "held"
    saved = json.loads(_tasks_file(kernel).read_text())
    assert saved[bad_id]["status"] == "held"


def test_a_paused_delegators_wait_for_an_unregistered_agent_is_under_the_kernel(
    kernel, site
):
    from core.kernel.data_plane.agent_manifest import file_pause

    store, _env = site
    assert file_pause(store, {"version": 1, "trip": "c" * 16, "agent": "CEO"})
    who = {"sponsor": None, "manifest": None, "unsponsored": None}
    token = kernel._acting.set(("agent:Worker", who, None))
    try:
        # The class is matched by name: the module is loaded twice.
        with (
            _delegated(kernel, [kernel.ceo]),
            pytest.raises(Exception, match="waits") as caught,
        ):
            kernel._permit_run_delegated("nobody", who, registered=False)
    finally:
        kernel._acting.reset(token)
    assert type(caught.value).__name__ == "AgentPaused"
    runs = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "run"]
    assert [e["actor"] for e in runs] == ["kernel"]


@pytest.mark.parametrize("value", ["CEO", [1], [""], None, {"a": 1}])
def test_a_task_file_entry_whose_delegated_by_does_not_read_is_held_alone(
    kernel, value
):
    bad_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    other_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    sched = kernel.agent_runtime.scheduler
    sched.tasks[other_id].counters = {
        "steps": 3, "tool_calls": 2, "tokens": 9, "seconds": 1.5,
    }  # fmt: skip
    sched.save_tasks()
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    data[bad_id]["delegated_by"] = value
    path.write_text(json.dumps(data))
    again = NSBOSKernel()
    scheduler = again.agent_runtime.scheduler
    tasks = scheduler.tasks
    assert tasks[bad_id].status == "held"
    assert tasks[bad_id].held["reason"] == "delegation"
    assert tasks[other_id].status == "pending"
    assert tasks[other_id].counters["tokens"] == 9
    assert not list(path.parent.glob("tasks.json.*"))
    assert scheduler._made_today[kernel.ceo] == 2
    scheduler.save_tasks()
    assert json.loads(path.read_text())[bad_id]["status"] == "held"
    ran = []
    scheduler.register_handler("ask", ran.append)
    asyncio.run(scheduler.process_queue())
    assert len(ran) == 1 and tasks[bad_id].status == "held"


@pytest.mark.parametrize("status", ["ended", "completed", "error"])
def test_a_finished_task_whose_delegated_by_does_not_read_stays_as_filed(
    kernel, status
):
    done_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    data[done_id]["status"] = status
    data[done_id]["delegated_by"] = "CEO"
    path.write_text(json.dumps(data))
    again = NSBOSKernel()
    task = again.agent_runtime.scheduler.tasks[done_id]
    assert task.status == status
    assert task.held is None
    assert not list(path.parent.glob("tasks.json.*"))


@pytest.mark.parametrize("status", [["ended"], {"a": 1}, 7])
def test_a_status_that_is_no_text_is_held_with_the_other_tasks_kept(kernel, status):
    bad_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    other_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    data[bad_id]["status"] = status
    data[bad_id]["delegated_by"] = "CEO"
    path.write_text(json.dumps(data))
    tasks = NSBOSKernel().agent_runtime.scheduler.tasks
    assert tasks[bad_id].status == "held"
    assert tasks[other_id].status == "pending"
    assert not list(path.parent.glob("tasks.json.*"))


def test_a_hold_set_at_load_is_saved_and_recorded_under_the_kernel(kernel):
    task_id = kernel.create_task(kernel.mid, "ask", {}, by=kernel.ceo)
    path = _tasks_file(kernel)
    data = json.loads(path.read_text())
    data[task_id]["delegated_by"] = "CEO"
    path.write_text(json.dumps(data))
    again = NSBOSKernel()
    assert again.agent_runtime.scheduler.tasks[task_id].held["since"]
    assert json.loads(path.read_text())[task_id]["held"]["reason"] == "delegation"
    moves = [
        e for e in _entries(again, "task_state_changed") if e["resource"] == task_id
    ]
    assert (moves[-1]["actor"], moves[-1]["details"]) == (
        "kernel", {"from": "pending", "to": "held"},
    )  # fmt: skip
    again = NSBOSKernel()
    assert len([e for e in _entries(again, "task_state_changed")
                if e["resource"] == task_id]) == len(moves)  # fmt: skip
