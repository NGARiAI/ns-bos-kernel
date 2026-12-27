"""When the check cannot run (docs/AGENT_IDENTITY.md): an error inside the
manifest check that is not a manifest problem refuses the action and records
the refusal as `agent_denied` with the reason `check failed`, in every mode.
Monitor mode does not let it through, and NGARI_ALLOW_UNSPONSORED_AGENTS=1
does not take it for an agent with no manifest. The entry and the log line
name no path and no error text; the log gives the error's type."""

import asyncio
import errno
import json
import logging
import os
import pathlib

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

import core.kernel as kernel_mod
from core.kernel import NSBOSKernel, UnsponsoredAgentError
from core.kernel.agent_runtime import TASK_REFUSED
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship
SECRET = "/secret/place/SENTINEL-7f3a"
CHECK_FAILED = "check failed"


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """(store, env, pin file): one named operator, jdoe, who holds the
    sponsor role in a roles file, and four sponsored agents. CEO may task Worker and Idle, publish on orders and results,
    subscribe to results, use data under `reports.` and call the search tool;
    Worker may publish on results and subscribe to orders; Idle and Spare may
    do nothing."""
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
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["sponsor"]}))
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    pin_file = tmp_path / "pin"
    pin_file.write_text("123456")
    pin_file.chmod(0o600)
    agents = {
        "CEO": [
            "--task-for", "Worker", "--task-for", "Idle", "--publish", "orders",
            "--publish", "results", "--subscribe", "results", "--data", "reports.",
            "--tool", "search",
        ],
        "Worker": ["--publish", "results", "--subscribe", "orders"],
        "Idle": [],
        "Spare": [],
    }  # fmt: skip
    for agent, may in agents.items():
        args = ["sponsor", agent, "--type", "core", "--pin-file", str(pin_file), *may]
        assert agents_cli.cli(args, env) == 0
    return store, env, pin_file


@pytest.fixture
def kernel(site):
    kernel = NSBOSKernel()
    for name in ("CEO", "Worker", "Idle"):
        setattr(kernel, name.lower(), kernel.register_agent(name, "core"))
    return kernel


def _entries(kernel, *actions):
    log = kernel.data_plane.get_audit_log(10**6)
    return [e for e in log if e["action"] in actions]


def _check_failed(kernel):
    return [
        e
        for e in _entries(kernel, "agent_denied")
        if e["details"]["reason"] == CHECK_FAILED
    ]


# -- the faults ------------------------------------------------------------------------
# Each is a function (monkeypatch, store, only) that makes the manifest check
# raise. `only` names the agents whose check fails where the fault can tell
# agents apart; the others check as before.


def _at_check_agent(make):
    def apply(mp, store, only):
        real = kernel_mod.check_agent

        def check_agent(where, agent, now=None):
            if only is None or agent in only:
                raise make()
            return real(where, agent, now)

        mp.setattr(kernel_mod, "check_agent", check_agent)

    return apply


def _on_read(test, make):
    """Path.read_bytes raises for the files test picks."""

    def apply(mp, store, only):
        real = pathlib.Path.read_bytes

        def read_bytes(path):
            if test(pathlib.Path(path)):
                raise make()
            return real(path)

        mp.setattr(pathlib.Path, "read_bytes", read_bytes)

    return apply


def _operators_unlistable(mp, store, only):
    real = pathlib.Path.iterdir

    def iterdir(path):
        if pathlib.Path(path).name == "operators":
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET)
        return real(path)

    mp.setattr(pathlib.Path, "iterdir", iterdir)


def _superseded_unlistable(mp, store, only):
    (store / "agents" / "superseded").mkdir(exist_ok=True)
    real = os.listdir

    def listdir(path="."):
        if os.fspath(path).endswith("superseded"):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET)
        return real(path)

    mp.setattr(os, "listdir", listdir)


def _pinned(path):
    return path.suffix == ".pem" and path.parent.name == "operators"


def _operator_file(path):
    return path.suffix == ".json" and path.parent.name == "operators"


def _roles_file(path):
    return path.name == "roles.json"


def _on_open(make):
    """os.open raises for a manifest: a .json file directly under agents/."""

    def apply(mp, store, only):
        real = os.open

        def os_open(path, *args, **kwargs):
            where = pathlib.Path(os.fspath(path))
            if where.suffix == ".json" and where.parent == store / "agents":
                raise make()
            return real(path, *args, **kwargs)

        mp.setattr(os, "open", os_open)

    return apply


def _on_lstat_under_suspended(make):
    """os.lstat raises for any name under agents/suspended/."""

    def apply(mp, store, only):
        real = os.lstat
        under = os.fspath(store / "agents" / "suspended") + os.sep

        def lstat(path, *args, **kwargs):
            if os.fspath(path).startswith(under):
                raise make()
            return real(path, *args, **kwargs)

        mp.setattr(os, "lstat", lstat)

    return apply


def _suspended_is_a_file(mp, store, only):
    (store / "agents" / "suspended").write_bytes(b"")


def _suspended_links_to_nothing(mp, store, only):
    (store / "agents" / "suspended").symlink_to(store / "unmounted")


def _superseded_is_a_file(mp, store, only):
    (store / "agents" / "superseded").write_bytes(b"")


def _operators_link_to_nothing(mp, store, only):
    (store / "operators").rename(store / "operators.away")
    (store / "operators").symlink_to(store / "unmounted")


ERRORS = {
    "EACCES": lambda: PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET),
    "EIO": lambda: OSError(errno.EIO, os.strerror(errno.EIO), SECRET),
    "ELOOP": lambda: OSError(errno.ELOOP, os.strerror(errno.ELOOP), SECRET),
    "ValueError": lambda: ValueError(SECRET),
    "RecursionError": lambda: RecursionError(SECRET),
    "KeyError": lambda: KeyError(SECRET),
    "TypeError": lambda: TypeError(SECRET),
}
FAULTS = {f"check_agent {name}": _at_check_agent(make) for name, make in ERRORS.items()}
ENOTDIR = lambda: NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), SECRET)
# Each low-level fault, and what the log line names: the error's type when it
# reaches the kernel as it is, or the reason of the reader that caught it.
LOW_FAULTS = {
    "manifest EIO": (_on_open(ERRORS["EIO"]), "unreadable"),
    "manifest EACCES": (_on_open(ERRORS["EACCES"]), "unreadable"),
    "manifest ELOOP": (_on_open(ERRORS["ELOOP"]), "unreadable"),
    "pinned certificate EIO": (_on_read(_pinned, ERRORS["EIO"]), "OSError"),
    "pinned certificate ELOOP": (_on_read(_pinned, ERRORS["ELOOP"]), "OSError"),
    "pinned certificate EACCES": (
        _on_read(_pinned, ERRORS["EACCES"]), "PermissionError",
    ),
    "operator file EIO": (_on_read(_operator_file, ERRORS["EIO"]), "bad operator file"),
    "operator file EACCES": (
        _on_read(_operator_file, ERRORS["EACCES"]), "bad operator file",
    ),
    "roles file EIO": (_on_read(_roles_file, ERRORS["EIO"]), "bad roles file"),
    "roles file EACCES": (_on_read(_roles_file, ERRORS["EACCES"]), "bad roles file"),
    "operators directory EACCES": (_operators_unlistable, "bad pinned certificate"),
    "operators directory a link to nothing": (
        _operators_link_to_nothing, "bad pinned certificate",
    ),
    "suspended directory EACCES": (
        _on_lstat_under_suspended(ERRORS["EACCES"]), "unreadable",
    ),
    "suspended directory ENOTDIR": (_on_lstat_under_suspended(ENOTDIR), "unreadable"),
    "suspended directory a file": (_suspended_is_a_file, "unreadable"),
    "suspended directory a link to nothing": (
        _suspended_links_to_nothing, "unreadable",
    ),
    "superseded directory EACCES": (_superseded_unlistable, "unreadable"),
    "superseded directory a file": (_superseded_is_a_file, "unreadable"),
}  # fmt: skip
ERROR_TYPES = {
    **{f"check_agent {name}": type(make()).__name__ for name, make in ERRORS.items()},
    **{name: logged for name, (_fault, logged) in LOW_FAULTS.items()},
}


# -- the paths -------------------------------------------------------------------------
# Each is (only, attempt): attempt(kernel, faulty) makes a call CEO's or
# Worker's manifest allows, with the fault in place inside `faulty()`, and
# returns whether the action took place. A PermissionError is a refusal.


def _register(k, faulty):
    with faulty():
        k.register_agent("Spare", "core")
    return k.agent_runtime.registry.find_by_name("Spare") is not None


def _create_task(k, faulty):
    with faulty():
        k.create_task(k.worker, "x", {}, by=k.ceo)
    return bool(k.agent_runtime.scheduler.tasks)


def _publish(k, faulty):
    with faulty():
        k.publish_event("orders", {"n": 1}, by=k.ceo)
    return bool(_entries(k, "event_published"))


def _subscribe(k, faulty):
    with faulty():
        k.subscribe_event("results", print, by=k.ceo)
    return bool(k.agent_runtime.comm.subscribers.get("results"))


def _read_events(k, faulty):
    k.publish_event("results", {"n": 1}, by=k.worker)
    with faulty():
        return bool(k.read_events("results", by=k.ceo))


def _store(k, faulty):
    with faulty():
        k.store_data("reports.q1", 1, by=k.ceo)
    return any(e["resource"] == "reports.q1" for e in _entries(k, "store_encrypted"))


def _read(k, faulty):
    k.store_data("reports.q1", 1, by=k.ceo)
    with faulty():
        return k.read_data("reports.q1", by=k.ceo) == 1


def _delete(k, faulty):
    k.store_data("reports.q1", 1, by=k.ceo)
    with faulty():
        return k.delete_data("reports.q1", by=k.ceo) is True


def _tool(k, faulty):
    with faulty():
        k.permit_tool("search", by=k.ceo)
    return bool(_entries(k, "tool_permitted"))


def _run(k, faulty):
    """A queued task for Worker, then one for Idle: the scheduler goes on to
    Idle's whatever happens to Worker's, and a task that does not run is
    refused."""
    ran = []
    k.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    worker = k.create_task(k.worker, "fulfil", {"for": "Worker"}, by=k.ceo)
    idle = k.create_task(k.idle, "fulfil", {"for": "Idle"}, by=k.ceo)
    with faulty():
        asyncio.run(k.agent_runtime.scheduler.process_queue())
    tasks = k.agent_runtime.scheduler.tasks
    for task_id, payload in ((worker, {"for": "Worker"}), (idle, {"for": "Idle"})):
        if payload not in ran:
            assert (tasks[task_id].status, tasks[task_id].error) == (
                "error",
                TASK_REFUSED,
            )
    return {"for": "Worker"} in ran


def _delegation(k, faulty, at="run"):
    """CEO tasks Worker; the handler has Worker publish on results, which
    both hold. CEO's check is the delegation check. With at "run" the fault
    holds while the queue runs, so the run is refused; with at "call" it
    holds only for the publish inside the handler, so the task starts and the
    call is refused."""

    def relay(payload):
        if at == "call":
            with faulty():
                return k.publish_event("results", payload, by=k.worker)
        return k.publish_event("results", payload, by=k.worker)

    k.agent_runtime.scheduler.register_handler("relay", relay)
    task_id = k.create_task(k.worker, "relay", {"n": 1}, by=k.ceo)
    if at == "call":
        asyncio.run(k.agent_runtime.scheduler.process_queue())
    else:
        with faulty():
            asyncio.run(k.agent_runtime.scheduler.process_queue())
    published = bool(_entries(k, "event_published"))
    assert published is (k.agent_runtime.scheduler.tasks[task_id].status == "completed")
    return published


def _delivery(k, faulty):
    """CEO subscribed to results before the fault; a message Worker publishes
    reaches it only while CEO's check passes."""
    got = []
    k.subscribe_event("results", got.append, by=k.ceo)
    with faulty():
        try:
            k.publish_event("results", {"n": 1}, by=k.worker)
        except PermissionError:
            pass  # a fault no agent escapes refuses the publisher too
    return bool(got)


PATHS = {
    "register_agent": (None, _register),
    "create_task": (None, _create_task),
    "publish_event": (None, _publish),
    "subscribe_event": (None, _subscribe),
    "read_events": (None, _read_events),
    "store_data": (None, _store),
    "read_data": (None, _read),
    "delete_data": (None, _delete),
    "permit_tool": (None, _tool),
    "run": ({"Worker"}, _run),
    "delegation": ({"CEO"}, _delegation),
    "delivery": ({"CEO"}, _delivery),
}
MODES = ("enforce", "monitor", "unsponsored allowed")


def _set_mode(kernel, mode):
    kernel.monitor = mode == "monitor"
    kernel.allow_unsponsored = mode == "unsponsored allowed"


def _attempt(kernel, site, monkeypatch, fault, path):
    store = site[0]
    only, attempt = PATHS[path]

    def faulty():
        mp = monkeypatch.context()
        patcher = mp.__enter__()
        fault(patcher, store, only)

        class Undo:
            def __enter__(self):
                return None

            def __exit__(self, *exc):
                mp.__exit__(*exc)
                return False

        return Undo()

    try:
        return attempt(kernel, faulty)
    except PermissionError:
        return False


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("path", PATHS)
def test_each_path_does_its_action_when_the_check_runs(
    kernel, site, monkeypatch, path, mode
):
    _set_mode(kernel, mode)
    assert _attempt(kernel, site, monkeypatch, lambda *a: None, path) is True
    assert _entries(kernel, "agent_denied", "agent_would_deny") == []


def _assert_refused_and_recorded(kernel, site, monkeypatch, caplog, fault, path, kind):
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        happened = _attempt(kernel, site, monkeypatch, fault, path)
    assert happened is False
    denied = _check_failed(kernel)
    assert denied, "the refusal is recorded"
    for entry in denied:
        assert set(entry["details"]) <= {
            "target", "reason", "sponsor", "manifest", "unsponsored",
        }  # fmt: skip
        assert entry["details"].get("unsponsored", CHECK_FAILED) == CHECK_FAILED
        assert SECRET not in json.dumps(entry)
    assert [e for e in _entries(kernel, "agent_would_deny")] == []
    assert f"The manifest check could not run: {kind}" in caplog.text
    assert SECRET not in caplog.text and "SENTINEL" not in caplog.text
    assert kernel.data_plane.verify_audit_integrity()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("fault", FAULTS)
@pytest.mark.parametrize("path", PATHS)
def test_an_error_in_the_check_refuses_and_is_recorded_in_every_mode(
    kernel, site, monkeypatch, caplog, path, fault, mode
):
    _set_mode(kernel, mode)
    _assert_refused_and_recorded(
        kernel, site, monkeypatch, caplog, FAULTS[fault], path, ERROR_TYPES[fault]
    )


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("fault", LOW_FAULTS)
@pytest.mark.parametrize("path", PATHS)
def test_an_error_reading_a_file_the_check_reads_refuses_and_is_recorded_in_every_mode(
    kernel, site, monkeypatch, caplog, path, fault, mode
):
    _set_mode(kernel, mode)
    _assert_refused_and_recorded(
        kernel,
        site,
        monkeypatch,
        caplog,
        LOW_FAULTS[fault][0],
        path,
        ERROR_TYPES[fault],
    )


# -- what each refusal records ---------------------------------------------------------


def test_a_registration_whose_check_failed_is_recorded_under_the_kernel(
    kernel, site, monkeypatch
):
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], None)
    with pytest.raises(UnsponsoredAgentError, match=r"\(check failed\)"):
        kernel.register_agent("Spare", "core")
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("kernel", "register")
    assert entry["details"] == {"target": "Spare", "reason": CHECK_FAILED}
    assert not [e for e in _entries(kernel, "agent_registered") if "Spare" in str(e)]


def test_an_act_whose_check_failed_is_recorded_under_the_agent(
    kernel, site, monkeypatch
):
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], None)
    with pytest.raises(UnsponsoredAgentError, match=r"\(check failed\)"):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:CEO", "act")
    assert entry["details"] == {
        "target": "CEO", "reason": CHECK_FAILED, "sponsor": None, "manifest": None,
        "unsponsored": CHECK_FAILED,
    }  # fmt: skip


def test_a_queued_task_whose_check_failed_is_recorded_and_its_state_names_the_reason(
    kernel, site, monkeypatch
):
    ran = []
    kernel.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    task_id = kernel.create_task(kernel.worker, "fulfil", {}, by=kernel.ceo)
    idle = kernel.create_task(kernel.idle, "fulfil", {"for": "Idle"}, by=kernel.ceo)
    _at_check_agent(ERRORS["EACCES"])(monkeypatch, site[0], {"Worker"})
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == [{"for": "Idle"}]  # the scheduler runs the next task
    assert kernel.agent_runtime.scheduler.tasks[idle].status == "completed"
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:Worker", "run")
    assert entry["details"]["target"] == "Worker"
    (moved,) = [
        e for e in _entries(kernel, "task_state_changed") if e["resource"] == task_id
    ]
    assert moved["details"]["to"] == "error"
    assert moved["details"]["unsponsored"] == CHECK_FAILED


def test_a_delegators_failed_check_refuses_the_run_under_the_agent_whose_task_it_is(
    kernel, site, monkeypatch
):
    _delegation(
        kernel, lambda: _Applied(monkeypatch, site[0], ERRORS["ELOOP"], {"CEO"})
    )
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:Worker", "run")
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert task.error == TASK_REFUSED


def test_a_delegators_failed_check_refuses_under_the_agent_that_acts(
    kernel, site, monkeypatch
):
    _delegation(
        kernel,
        lambda: _Applied(monkeypatch, site[0], ERRORS["ELOOP"], {"CEO"}),
        at="call",
    )
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:Worker", "publish")
    assert entry["details"]["target"] == "results"
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert task.error.startswith("agent:Worker may not do this")


def test_a_message_held_back_by_a_failed_check_is_recorded_once(
    kernel, site, monkeypatch
):
    got = []
    kernel.subscribe_event("results", got.append, by=kernel.ceo)
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], {"CEO"})
    for n in range(3):
        kernel.publish_event("results", {"n": n}, by=kernel.worker)
    assert got == []
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:CEO", "subscribe")
    assert entry["details"]["target"] == "results"


class _Applied:
    """A check_agent fault for the duration of a with block."""

    def __init__(self, monkeypatch, store, make, only):
        self.mp = monkeypatch.context()
        _at_check_agent(make)(self.mp.__enter__(), store, only)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.mp.__exit__(*exc)
        return False


# -- a manifest problem while tasks run ------------------------------------------------


def test_a_manifest_problem_refuses_one_task_and_the_scheduler_runs_the_next(
    kernel, site, monkeypatch
):
    ran = []
    kernel.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    worker = kernel.create_task(
        kernel.worker, "fulfil", {"for": "Worker"}, by=kernel.ceo
    )
    idle = kernel.create_task(kernel.idle, "fulfil", {"for": "Idle"}, by=kernel.ceo)
    # The kernel imports its subsystems by top-level name: kernel_mod's
    # ManifestError is the class check_agent raises inside the kernel.
    _at_check_agent(lambda: kernel_mod.ManifestError(SECRET, "expired"))(
        monkeypatch, site[0], {"Worker"}
    )
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    tasks = kernel.agent_runtime.scheduler.tasks
    assert ran == [{"for": "Idle"}]
    assert (tasks[worker].status, tasks[worker].error) == ("error", TASK_REFUSED)
    assert tasks[idle].status == "completed"
    denied = _entries(kernel, "agent_denied")
    assert [(e["actor"], e["resource"], e["details"]["reason"]) for e in denied] == [
        ("agent:Worker", "run", "not sponsored")
    ]
    assert SECRET not in json.dumps(denied)


# -- file errors the check sees as an absence ------------------------------------------


def _lstat_refused(monkeypatch, under, but=None):
    real = os.lstat

    def lstat(path, *args, **kwargs):
        where = os.fspath(path)
        if where.startswith(os.fspath(under)) and not (
            but and where.startswith(os.fspath(but))
        ):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)


@pytest.mark.parametrize("suspended", [False, True])
@pytest.mark.parametrize("mode", MODES)
def test_a_suspension_that_cannot_be_looked_at_refuses_and_is_recorded(
    kernel, site, monkeypatch, mode, suspended
):
    """Whether CEO is suspended cannot be told: it is refused and the refusal
    is recorded as a check that could not run, told apart from a person's
    suspension."""
    store, env, pin_file = site
    if suspended:
        args = ["suspend", "CEO", "--pin-file", str(pin_file)]
        assert agents_cli.cli(args, env) == 0
    _set_mode(kernel, mode)
    _lstat_refused(monkeypatch, store / "agents" / "suspended")
    with pytest.raises(UnsponsoredAgentError, match=r"may not act \(check failed\)"):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert _entries(kernel, "event_published") == []
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:CEO", "act")
    assert SECRET not in json.dumps(entry)


@pytest.mark.parametrize("suspensions_seen", [False, True])
@pytest.mark.parametrize("mode", MODES)
def test_an_agents_directory_that_cannot_be_read_does_not_make_an_agent_unsponsored(
    kernel, site, monkeypatch, caplog, mode, suspensions_seen
):
    """The manifests cannot be opened or looked at; with suspensions_seen the
    suspended directory can still be looked at, so the manifest read is the
    one that fails."""
    store = site[0]
    _set_mode(kernel, mode)
    real_open = os.open

    def os_open(path, *args, **kwargs):
        if os.fspath(path).startswith(os.fspath(store / "agents")):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", os_open)
    but = store / "agents" / "suspended" if suspensions_seen else None
    _lstat_refused(monkeypatch, store / "agents", but)
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        with pytest.raises(UnsponsoredAgentError, match="is not registered") as one:
            kernel.register_agent("Spare", "core")
        with pytest.raises(UnsponsoredAgentError, match="may not act") as two:
            kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert _entries(kernel, "event_published") == []
    denied = [(e["actor"], e["resource"]) for e in _check_failed(kernel)]
    assert denied == [("kernel", "register"), ("agent:CEO", "act")]
    shown = str(one.value) + str(two.value) + caplog.text
    shown += json.dumps(kernel.data_plane.get_audit_log(10**6))
    assert str(store) not in shown and SECRET not in shown


# -- a restart -------------------------------------------------------------------------


def test_a_restart_with_a_check_that_cannot_run_keeps_the_agent_refused(
    site, monkeypatch, caplog
):
    first = NSBOSKernel()
    first.start()
    ceo = first.register_agent("CEO", "core")
    worker = first.register_agent("Worker", "core")
    task_id = first.create_task(worker, "fulfil", {}, by=ceo)
    first.stop()

    _on_read(_pinned, ERRORS["EIO"])(monkeypatch, site[0], None)
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        again = NSBOSKernel()
        again.start()
    (started,) = _entries(again, "kernel_started")[-1:]
    assert started["details"]["agents"] == 2
    assert again.running
    with pytest.raises(UnsponsoredAgentError):
        again.publish_event("orders", {"n": 1}, by=ceo)
    ran = []
    again.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    asyncio.run(again.agent_runtime.scheduler.process_queue())
    assert ran == []
    assert again.agent_runtime.scheduler.tasks[task_id].error == TASK_REFUSED
    denied = {(e["actor"], e["resource"]) for e in _check_failed(again)}
    assert denied == {("agent:CEO", "act"), ("agent:Worker", "run")}
    again.stop()
    assert _entries(again, "kernel_stopped")
    assert SECRET not in caplog.text


def _run_main(monkeypatch, data_dir):
    def stop_at_the_first_tick(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(kernel_mod.time, "sleep", stop_at_the_first_tick)
    try:
        kernel_mod.main([])
    finally:
        root = logging.getLogger()
        for handler in list(root.handlers):
            if isinstance(handler, logging.FileHandler) and (
                str(data_dir) in handler.baseFilename
            ):
                root.removeHandler(handler)
                handler.close()


def test_main_starts_with_a_check_that_cannot_run_and_records_each_refusal(
    site, tmp_path, monkeypatch, caplog
):
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], None)
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        _run_main(monkeypatch, tmp_path / "data")
    assert "Registered agent:" not in caplog.text
    assert SECRET not in caplog.text
    kernel = NSBOSKernel()
    denied = [
        (e["resource"], e["details"]["target"])
        for e in _entries(kernel, "agent_denied")
    ]
    names = ["CEO", "CRO", "Engineer", "Worker", "Email", "Communications"]
    assert denied == [("register", name) for name in names]
    assert _entries(kernel, "kernel_started") and _entries(kernel, "kernel_stopped")


@pytest.mark.parametrize("mode", ["monitor", "unsponsored allowed"])
@pytest.mark.parametrize("at", ["run", "call"])
def test_a_delegators_failed_check_holds_for_an_agent_that_acts_without_a_manifest(
    kernel, site, monkeypatch, mode, at
):
    """Worker has no manifest, which monitor mode and the unsponsored setting
    let it act with; the task it runs is delegated by CEO, whose check cannot
    run, when the task is to run or when it publishes."""
    store = site[0]
    (store / "agents" / "Worker.json").unlink()
    _set_mode(kernel, mode)
    assert (
        _delegation(
            kernel, lambda: _Applied(monkeypatch, store, ERRORS["EIO"], {"CEO"}), at
        )
        is False
    )
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == (
        "agent:Worker",
        "run" if at == "run" else "publish",
    )


def test_with_unsponsored_agents_allowed_a_failed_check_refuses_any_name(
    kernel, site, monkeypatch
):
    """A name that cannot be a file name passes with no manifest; a check of
    it that could not run still refuses."""
    _set_mode(kernel, "unsponsored allowed")
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], None)
    with pytest.raises(UnsponsoredAgentError, match=r"\(check failed\)"):
        kernel.register_agent("a b", "core")
    assert [e["details"]["target"] for e in _check_failed(kernel)] == ["(not a name)"]


# -- refusals name the reason, never a path ----------------------------------------------


@pytest.mark.parametrize("at", ["run", "call"])
def test_a_refusal_names_no_path_in_the_error_the_task_or_the_log(
    kernel, site, monkeypatch, caplog, at
):
    """CEO's manifest cannot be opened, with a path in the error. Worker's
    task has CEO publish: the refusal reaches the task as text. With at "run"
    the manifest cannot be opened when the queue runs, so the run is
    refused; with at "call" it cannot be opened once the handler has
    started."""
    store = site[0]
    real = os.open

    def os_open(path, *args, **kwargs):
        if os.fspath(path) == os.fspath(store / "agents" / "CEO.json"):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET)
        return real(path, *args, **kwargs)

    def relay(payload):
        if at == "call":
            monkeypatch.setattr(os, "open", os_open)
        return kernel.publish_event("orders", payload, by=kernel.ceo)

    kernel.agent_runtime.scheduler.register_handler("relay", relay)
    task_id = kernel.create_task(kernel.worker, "relay", {"n": 1}, by=kernel.ceo)
    if at == "run":
        monkeypatch.setattr(os, "open", os_open)
    with caplog.at_level(logging.INFO):
        asyncio.run(kernel.agent_runtime.scheduler.process_queue())
        monkeypatch.setattr(os, "open", os_open)
        with pytest.raises(UnsponsoredAgentError) as refused:
            kernel.register_agent("CEO", "core")
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    if at == "call":
        assert task.status == "error" and "(check failed)" in task.error
    else:
        assert task.status == "error" and task.error == TASK_REFUSED
    shown = task.error + str(refused.value) + caplog.text
    shown += json.dumps(kernel.data_plane.get_audit_log(10**6))
    assert str(store) not in shown and SECRET not in shown
    assert os.strerror(errno.EACCES) not in shown
    denied = [(e["actor"], e["resource"]) for e in _check_failed(kernel)]
    if at == "call":
        assert denied == [("agent:CEO", "act"), ("kernel", "register")]
    else:
        assert denied == [("agent:Worker", "run"), ("kernel", "register")]


def test_main_logs_each_refusal_without_a_path(site, tmp_path, monkeypatch, caplog):
    _on_open(ERRORS["EACCES"])(monkeypatch, site[0], None)
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        _run_main(monkeypatch, tmp_path / "data")
    refused = [
        r.getMessage() for r in caplog.records if "not registered" in r.getMessage()
    ]
    assert len(refused) == 6
    assert all(str(site[0]) not in line and SECRET not in line for line in refused)


# -- a grant that cannot be checked ------------------------------------------------------


@pytest.mark.parametrize("where", ["use_grant", "audit_holds"])
@pytest.mark.parametrize("mode", MODES)
def test_a_grant_that_cannot_be_checked_refuses_and_is_recorded(
    kernel, site, monkeypatch, caplog, mode, where
):
    """Idle publishes on orders, which its manifest does not list; looking for
    an operator's grant for the call raises."""

    def raises(*args, **kwargs):
        raise RecursionError(SECRET) if where == "use_grant" else OSError(SECRET)

    if where == "use_grant":
        monkeypatch.setattr(kernel_mod, "use_grant", raises)
    else:
        monkeypatch.setattr(kernel.data_plane, "audit_holds", raises)
    _set_mode(kernel, mode)
    refused = pytest.raises(
        kernel_mod.PermissionDeniedError, match="grant check failed"
    )
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"), refused:
        kernel.publish_event("orders", {"n": 1}, by=kernel.idle)
    assert _entries(kernel, "event_published") == []
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:Idle", "publish")
    assert entry["details"]["target"] == "orders"
    assert _entries(kernel, "agent_would_deny") == []
    kind = "RecursionError" if where == "use_grant" else "OSError"
    assert f"The grant check could not run: {kind}" in caplog.text
    assert SECRET not in caplog.text


# -- a call that names no agent inside a delegated task ------------------------------------


def _stop_delegator(kernel, delegator, store, env, pin_file, monkeypatch):
    if delegator == "suspended":
        args = ["suspend", "CEO", "--pin-file", str(pin_file)]
        assert agents_cli.cli(args, env) == 0
    else:
        _at_check_agent(ERRORS["EIO"])(monkeypatch, store, {"CEO"})


@pytest.mark.parametrize("at", ["run", "call"])
@pytest.mark.parametrize("delegator", ["suspended", "check failed"])
@pytest.mark.parametrize("mode", ["monitor", "unsponsored allowed"])
def test_a_call_that_names_no_agent_is_held_to_the_tasks_delegators(
    kernel, site, monkeypatch, mode, delegator, at
):
    """CEO tasks Worker; the handler publishes on results naming no agent,
    which monitor mode and the unsponsored setting otherwise let through."""
    store, env, pin_file = site
    kernel.agent_runtime.scheduler.register_handler(
        "relay", lambda payload: kernel.publish_event("results", payload)
    )
    task_id = kernel.create_task(kernel.worker, "relay", {"n": 1}, by=kernel.ceo)
    _set_mode(kernel, mode)
    if at == "run":
        # The delegator is stopped before the queue runs: the run is refused.
        _stop_delegator(kernel, delegator, store, env, pin_file, monkeypatch)
    else:
        # It is stopped once the task runs: the call is refused.
        run = kernel.agent_runtime.scheduler.handlers["relay"]
        kernel.agent_runtime.scheduler.register_handler(
            "relay",
            lambda payload: (
                _stop_delegator(kernel, delegator, store, env, pin_file, monkeypatch),
                run(payload),
            )[1],
        )
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    if at == "run":
        assert task.status == "error" and task.error == TASK_REFUSED
        assert _entries(kernel, "event_published") == []
        denied = [
            (e["actor"], e["resource"], e["details"]["reason"])
            for e in _entries(kernel, "agent_denied")
        ]
        reason = "delegator suspended" if delegator == "suspended" else CHECK_FAILED
        assert ("agent:Worker", "run", reason) in denied
        return
    assert task.status == "error" and task.error.startswith("kernel may not do this")
    assert _entries(kernel, "event_published") == []
    reason = "delegator suspended" if delegator == "suspended" else CHECK_FAILED
    denied = [
        (e["actor"], e["resource"], e["details"]["reason"])
        for e in _entries(kernel, "agent_denied")
    ]
    assert ("kernel", "publish", reason) in denied


# -- a refusal of a message whose entry cannot be written ------------------------------------


def test_a_message_refusal_whose_entry_failed_is_recorded_at_the_next_message(
    kernel, site, monkeypatch, caplog
):
    got = []
    kernel.subscribe_event("results", got.append, by=kernel.ceo)
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], {"CEO"})
    real = kernel._deny
    failures = [OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), SECRET)]

    def deny(*args):
        if failures:
            raise failures.pop()
        real(*args)

    monkeypatch.setattr(kernel, "_deny", deny)
    with caplog.at_level(logging.ERROR):
        kernel.publish_event("results", {"n": 1}, by=kernel.worker)
        assert _check_failed(kernel) == []
        kernel.publish_event("results", {"n": 2}, by=kernel.worker)
    assert got == []
    (entry,) = _check_failed(kernel)
    assert (entry["actor"], entry["resource"]) == ("agent:CEO", "subscribe")
    assert "Subscriber callback failed: OSError" in caplog.text
    assert SECRET not in caplog.text


# -- what counts as plainly not there ----------------------------------------------------


def _raising(real, where, error):
    def call(path, *args, **kwargs):
        if os.fspath(path) == os.fspath(where):
            raise error
        return real(path, *args, **kwargs)

    return call


def test_only_a_name_below_a_directory_that_exists_is_plainly_absent(tmp_path):
    from core.kernel.data_plane.operator_auth import plainly_absent

    assert plainly_absent(tmp_path / "x")
    assert plainly_absent(tmp_path / "a" / "b" / "x")  # the nearest is a directory
    (tmp_path / "f").write_bytes(b"")
    assert not plainly_absent(tmp_path / "f")  # something is there
    assert not plainly_absent(tmp_path / "f" / "x")  # a file where a directory belongs
    (tmp_path / "gone").symlink_to(tmp_path / "unmounted")
    assert not plainly_absent(tmp_path / "gone" / "x")  # a link to nothing
    assert not plainly_absent(tmp_path / "gone")  # the link itself is there


@pytest.mark.parametrize("call", ["lstat path", "stat parent", "lstat parent"])
def test_an_error_looking_is_not_an_absence(tmp_path, monkeypatch, call):
    from core.kernel.data_plane.operator_auth import plainly_absent

    denied = PermissionError(errno.EACCES, os.strerror(errno.EACCES))
    target = tmp_path / "a" / "x"
    if call == "lstat path":
        monkeypatch.setattr(os, "lstat", _raising(os.lstat, target, denied))
    elif call == "stat parent":
        monkeypatch.setattr(os, "stat", _raising(os.stat, tmp_path, denied))
    else:
        monkeypatch.setattr(os, "lstat", _raising(os.lstat, tmp_path / "a", denied))
    assert plainly_absent(tmp_path / "a" / "x") is False


def test_nothing_that_exists_above_a_name_is_not_an_absence(monkeypatch):
    from core.kernel.data_plane.operator_auth import plainly_absent

    def nothing(path, *args, **kwargs):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT))

    monkeypatch.setattr(os, "lstat", nothing)
    monkeypatch.setattr(os, "stat", nothing)
    assert plainly_absent("/a/b") is False


def test_a_manifest_below_a_link_to_nothing_is_unreadable_not_missing(tmp_path):
    from core.kernel.data_plane.agent_manifest import ManifestError, read_manifest

    (tmp_path / "agents").symlink_to(tmp_path / "unmounted")
    with pytest.raises(ManifestError) as refused:
        read_manifest(tmp_path / "agents" / "CEO.json")
    assert refused.value.reason == "unreadable"
    with pytest.raises(ManifestError) as absent:
        read_manifest(tmp_path / "CEO.json")
    assert absent.value.reason == "missing"


@pytest.mark.parametrize("load", ["load_pinned", "load_identities"])
def test_an_operators_directory_that_cannot_be_listed_raises(
    tmp_path, monkeypatch, load
):
    from core.kernel.data_plane import operator_auth

    (tmp_path / "operators").mkdir()
    _operators_unlistable(monkeypatch, tmp_path, None)
    with pytest.raises(operator_auth.OperatorAuthError) as refused:
        getattr(operator_auth, load)(tmp_path / "operators")
    expected = {
        "load_pinned": "bad pinned certificate",
        "load_identities": "bad operator file",
    }
    assert refused.value.reason == expected[load]
    assert SECRET not in str(refused.value)


# -- recording refusals is bounded -------------------------------------------------------


class _Clock:
    """The kernel's monotonic clock, moved by hand."""

    def __init__(self, monkeypatch):
        self.now = 1000.0
        monkeypatch.setattr(kernel_mod.time, "monotonic", lambda: self.now)


def _register_refused(kernel, name):
    with pytest.raises(UnsponsoredAgentError):
        kernel.register_agent(name, "core")


def _register_entries(kernel):
    return [e for e in _entries(kernel, "agent_denied") if e["resource"] == "register"]


def test_a_flood_of_refused_registrations_writes_a_bounded_number_of_entries(
    kernel, monkeypatch
):
    _Clock(monkeypatch)
    for i in range(1000):
        _register_refused(kernel, f"x{i}")  # every one is refused
    for _ in range(1000):
        _register_refused(kernel, "x0")
    entries = _register_entries(kernel)
    one_by_one = [e for e in entries if e["details"]["reason"] == "missing"]
    assert [e["details"]["target"] for e in one_by_one] == [f"x{i}" for i in range(100)]
    (counted,) = [e for e in entries if e["details"]["reason"] == "counted"]
    assert (counted["actor"], counted["details"]) == (
        "kernel", {"reason": "counted", "count": 1},
    )  # fmt: skip
    kernel.start()
    kernel.stop()  # the stop records the rest of the count
    counts = [e["details"]["count"] for e in _register_entries(kernel)
              if e["details"]["reason"] == "counted"]  # fmt: skip
    assert counts == [1, 1899]
    assert kernel.agent_runtime.registry.find_by_name("x5") is None


def test_a_flood_of_calls_by_a_suspended_agent_is_recorded_once_and_counted(
    kernel, site, monkeypatch
):
    clock = _Clock(monkeypatch)
    _store, env, pin_file = site
    assert agents_cli.cli(["suspend", "CEO", "--pin-file", str(pin_file)], env) == 0
    for _ in range(1000):
        with pytest.raises(UnsponsoredAgentError):
            kernel.store_data("reports.q1", 1, by=kernel.ceo)
    clock.now += SUMMARY
    with pytest.raises(UnsponsoredAgentError):
        kernel.store_data("reports.q1", 1, by=kernel.ceo)
    acts = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "act"]
    assert [(e["actor"], e["details"]["reason"]) for e in acts] == [
        ("agent:CEO", "suspended"), ("kernel", "counted"), ("kernel", "counted"),
    ]  # fmt: skip
    assert [e["details"].get("count") for e in acts] == [None, 1, 999]
    stored = [
        e
        for e in _entries(kernel, "store_encrypted")
        if e["resource"] != "kernel_state"
    ]
    assert stored == []


SUMMARY = kernel_mod.SUMMARY_SECONDS


def test_the_first_refusal_of_each_name_and_reason_is_recorded(
    kernel, site, monkeypatch
):
    _Clock(monkeypatch)
    for name in ("a1", "a2", "a3", "a1", "a2"):
        _register_refused(kernel, name)
    reasons = {"Worker": "expired"}

    def check_agent(where, agent, now=None):
        raise kernel_mod.ManifestError(SECRET, reasons[agent])

    with monkeypatch.context() as mp:
        mp.setattr(kernel_mod, "check_agent", check_agent)
        for reason in ("expired", "expired", "suspended", "suspended", "expired"):
            reasons["Worker"] = reason
            with pytest.raises(UnsponsoredAgentError):
                kernel.publish_event("results", {}, by=kernel.worker)
    kernel.publish_event("results", {}, by=kernel.worker)  # acts: the refusal is over
    with monkeypatch.context() as mp:
        mp.setattr(kernel_mod, "check_agent", check_agent)
        with pytest.raises(UnsponsoredAgentError):
            kernel.publish_event("results", {}, by=kernel.worker)
    one_by_one = [
        (e["resource"], e["details"]["target"], e["details"]["reason"])
        for e in _entries(kernel, "agent_denied")
        if e["details"]["reason"] != "counted"
    ]
    assert one_by_one == [
        ("register", "a1", "missing"), ("register", "a2", "missing"),
        ("register", "a3", "missing"),
        ("act", "Worker", "not sponsored"), ("act", "Worker", "suspended"),
        ("act", "Worker", "not sponsored"), ("act", "Worker", "not sponsored"),
    ]  # fmt: skip


def test_a_registration_that_succeeds_ends_its_refusal(kernel, site, monkeypatch):
    _Clock(monkeypatch)
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], {"Spare"})
    _register_refused(kernel, "Spare")
    monkeypatch.undo()
    _Clock(monkeypatch)
    kernel.register_agent("Spare", "core")
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], {"Spare"})
    _register_refused(kernel, "Spare")
    assert [e["details"]["reason"] for e in _register_entries(kernel)] == [
        CHECK_FAILED, CHECK_FAILED,
    ]  # fmt: skip


def test_the_count_is_recorded_at_most_once_a_minute_and_the_budget_renews(
    kernel, monkeypatch
):
    clock = _Clock(monkeypatch)
    for i in range(kernel_mod.REFUSALS_PER_MINUTE + 3):
        _register_refused(kernel, f"y{i}")
    clock.now += SUMMARY - 1
    _register_refused(kernel, "late")  # still this minute: counted
    clock.now += 1
    _register_refused(kernel, "next")  # a new minute: recorded one by one
    entries = _register_entries(kernel)
    targets = [e["details"].get("target") for e in entries]
    assert targets[-1] == "next" and "late" not in targets
    counts = [e["details"]["count"] for e in entries if "count" in e["details"]]
    assert counts == [1]
    kernel.start()
    kernel.stop()
    counts = [e["details"]["count"] for e in _register_entries(kernel)
              if "count" in e["details"]]  # fmt: skip
    assert counts == [1, 3]


def test_a_refusal_forgotten_past_the_cap_is_recorded_again(kernel, monkeypatch):
    clock = _Clock(monkeypatch)
    kept = kernel_mod.REFUSALS_KEPT
    for i in range(kept + 1):
        if i % kernel_mod.REFUSALS_PER_MINUTE == 0:
            clock.now += SUMMARY
        _register_refused(kernel, f"z{i}")
    assert len(kernel._refused) == kept
    clock.now += SUMMARY
    _register_refused(kernel, "z0")  # dropped as the oldest: recorded again
    _register_refused(kernel, f"z{kept}")  # still kept: counted
    targets = [e["details"].get("target") for e in _register_entries(kernel)]
    assert targets.count("z0") == 2 and targets.count(f"z{kept}") == 1


# -- an unknown id, and a name that cannot be one -------------------------------------------


def test_an_unknown_id_is_refused_recorded_and_not_repeated(kernel, caplog):
    with pytest.raises(kernel_mod.UnknownAgentError) as refused:
        kernel.store_data("k", 1, by="nope")
    assert "nope" not in str(refused.value)
    with pytest.raises(kernel_mod.UnknownAgentError):
        kernel.store_data("k", 1, by="../etc/passwd\\n")
    denied = [
        (e["actor"], e["resource"], e["details"]["target"], e["details"]["reason"])
        for e in _entries(kernel, "agent_denied")
    ]
    assert denied == [
        ("kernel", "act", "nope", "unknown agent"),
        ("kernel", "act", "(not a name)", "unknown agent"),
    ]


def test_a_task_that_names_an_unknown_id_holds_none_of_its_text(kernel):
    kernel.agent_runtime.scheduler.register_handler(
        "relay", lambda payload: kernel.store_data("k", 1, by=SECRET)
    )
    task_id = kernel.create_task(kernel.worker, "relay", {}, by=kernel.ceo)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert task.status == "error" and SECRET not in task.error


def test_a_registration_under_a_name_that_cannot_be_one_records_a_set_word(
    kernel, monkeypatch
):
    _set_mode(kernel, "enforce")
    with pytest.raises(UnsponsoredAgentError):
        kernel.register_agent("../" + "x" * 200, "core")
    (entry,) = _register_entries(kernel)
    assert entry["details"] == {"target": "(not a name)", "reason": "malformed"}


# -- a task whose handler fails ------------------------------------------------------------


def test_a_task_whose_audit_append_fails_records_the_type_not_the_path(
    kernel, monkeypatch, caplog
):
    kernel.agent_runtime.scheduler.register_handler(
        "store", lambda payload: kernel.store_data("reports.q1", 1, by=kernel.ceo)
    )
    task_id = kernel.create_task(kernel.worker, "store", {}, by=kernel.ceo)
    real = kernel.data_plane._audit

    def audit(action, *args, **kwargs):
        if action == "store_encrypted":
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), SECRET)
        return real(action, *args, **kwargs)

    monkeypatch.setattr(kernel.data_plane, "_audit", audit)
    with caplog.at_level(logging.ERROR):
        asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert (task.status, task.error) == ("error", "OSError")
    assert "failed: 'OSError'" in caplog.text
    assert SECRET not in caplog.text and os.strerror(errno.ENOSPC) not in caplog.text


# -- an agents directory that is a link to nothing -------------------------------------------


def test_an_agents_directory_that_links_to_nothing_registers_no_agent_unsponsored(
    kernel, site
):
    store = site[0]
    _set_mode(kernel, "unsponsored allowed")
    (store / "agents").rename(store / "agents.away")
    (store / "agents").symlink_to(store / "unmounted")
    with pytest.raises(UnsponsoredAgentError, match=r"\(check failed\)"):
        kernel.register_agent("Spare", "core")
    with pytest.raises(UnsponsoredAgentError, match=r"\(check failed\)"):
        kernel.publish_event("orders", {}, by=kernel.ceo)
    assert kernel.agent_runtime.registry.find_by_name("Spare") is None
    assert [(e["resource"]) for e in _check_failed(kernel)] == ["register", "act"]


def test_a_flood_of_calls_that_name_no_agent_writes_a_bounded_number_of_entries(
    kernel, monkeypatch
):
    _Clock(monkeypatch)
    for i in range(500):
        for _ in range(2):
            with pytest.raises(kernel_mod.PermissionDeniedError):
                kernel.store_data(f"k{i}", 1)
    data = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "data"]
    one_by_one = [e for e in data if e["details"]["reason"] == "no agent named"]
    assert [e["details"]["target"] for e in one_by_one] == [f"k{i}" for i in range(100)]
    assert [e["details"].get("count") for e in data if "count" in e["details"]] == [1]


def test_a_permission_error_from_the_system_records_its_type_in_the_task(
    kernel, caplog
):
    def handler(payload):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), SECRET)

    kernel.agent_runtime.scheduler.register_handler("open", handler)
    task_id = kernel.create_task(kernel.worker, "open", {}, by=kernel.ceo)
    with caplog.at_level(logging.ERROR):
        asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert kernel.agent_runtime.scheduler.tasks[task_id].error == "PermissionError"
    assert SECRET not in caplog.text


def test_a_roles_file_below_a_link_to_nothing_is_unreadable(tmp_path):
    from core.kernel.data_plane.operator_auth import OperatorAuthError
    from core.kernel.data_plane.roles import load_roles

    assert load_roles(tmp_path) is None  # plainly not there: no roles
    (tmp_path / "store").symlink_to(tmp_path / "unmounted")
    with pytest.raises(OperatorAuthError) as refused:
        load_roles(tmp_path / "store")
    assert refused.value.reason == "bad roles file"


def test_a_sponsors_file_error_keeps_its_reason_for_a_model_grant_or_task_limits(
    tmp_path, monkeypatch
):
    from core.kernel.data_plane import agent_manifest
    from core.kernel.data_plane.operator_auth import OperatorAuthError

    def check_agent(store, agent, now=None):
        raise OperatorAuthError(SECRET, "bad pinned certificate")

    monkeypatch.setattr(agent_manifest, "check_agent", check_agent)
    with pytest.raises(agent_manifest.ManifestError) as refused:
        agent_manifest._checked(tmp_path, "CEO", None)
    assert refused.value.reason == "bad pinned certificate"
    assert SECRET not in str(refused.value)


@pytest.mark.parametrize("mode", MODES)
def test_a_check_that_ends_in_error_is_a_check_that_could_not_run(
    kernel, site, monkeypatch, mode
):
    """`error` is what a manifest check gives for an error it did not name."""
    _set_mode(kernel, mode)
    _at_check_agent(lambda: kernel_mod.ManifestError(SECRET, "error"))(
        monkeypatch, site[0], None
    )
    with pytest.raises(UnsponsoredAgentError, match=r"\(check failed\)"):
        kernel.publish_event("orders", {}, by=kernel.ceo)
    assert [e["resource"] for e in _check_failed(kernel)] == ["act"]


# -- the stop, and refusals from many threads ---------------------------------------------


def test_the_stop_records_skipped_ticks_then_counted_refusals_then_the_stop(
    kernel, monkeypatch
):
    _Clock(monkeypatch)
    kernel.start()
    for _ in range(3):
        _register_refused(kernel, "a1")  # one recorded, two counted
    kernel._ticks_skipped = 2
    kernel._last_tick = kernel_mod.time.monotonic()
    kernel.stop()
    log = kernel.data_plane.get_audit_log(10**6)
    tail = [
        (e["action"], e["details"].get("reason"), e["details"].get("count"))
        for e in log[-3:]
    ]
    assert tail == [
        ("tick_skipped", None, 2), ("agent_denied", "counted", 1),
        ("kernel_stopped", None, None),
    ]  # fmt: skip


def test_a_count_that_cannot_be_recorded_at_the_stop_does_not_stop_the_stop(
    kernel, monkeypatch, caplog
):
    _Clock(monkeypatch)
    kernel.start()
    for _ in range(3):
        _register_refused(kernel, "a1")

    def fails(kind):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), SECRET)

    monkeypatch.setattr(kernel, "_record_count", fails)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        kernel.stop()
    assert "Cannot record the counted refusals: OSError" in caplog.text
    assert SECRET not in caplog.text
    assert _entries(kernel, "kernel_stopped")
    assert not kernel.running


def test_refusals_from_many_threads_are_bounded_and_none_waits(kernel):
    import threading

    def refuse(n):
        for i in range(200):
            with pytest.raises(kernel_mod.PermissionDeniedError):
                kernel.store_data(f"t{n}.{i % 20}", 1)

    threads = [threading.Thread(target=refuse, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(thread.is_alive() for thread in threads)
    data = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "data"]
    one_by_one = [e for e in data if e["details"]["reason"] == "no agent named"]
    assert len(one_by_one) <= kernel_mod.REFUSALS_PER_MINUTE
    assert kernel.data_plane.verify_audit_integrity()


# -- budgets by kind of target, memory, counts kept ----------------------------------------


def _act_entries(kernel):
    return [e for e in _entries(kernel, "agent_denied") if e["resource"] == "act"]


def test_a_flood_of_unknown_ids_leaves_a_registered_agents_refusal_recorded(
    kernel, site, monkeypatch
):
    _Clock(monkeypatch)
    for i in range(1000):
        with pytest.raises(kernel_mod.UnknownAgentError):
            kernel.store_data("reports.q1", 1, by=f"u{i}")
    _store, env, pin_file = site
    assert agents_cli.cli(["suspend", "CEO", "--pin-file", str(pin_file)], env) == 0
    with pytest.raises(UnsponsoredAgentError):
        kernel.store_data("reports.q1", 1, by=kernel.ceo)
    named = [(e["actor"], e["details"].get("target"), e["details"]["reason"])
             for e in _act_entries(kernel) if e["details"]["reason"] != "counted"]  # fmt: skip
    assert len(named) == kernel_mod.REFUSALS_PER_MINUTE + 1
    assert named[-1] == ("agent:CEO", "CEO", "suspended")


def test_a_flood_by_one_registered_agent_uses_up_only_its_own_budget(
    kernel, site, monkeypatch
):
    _Clock(monkeypatch)
    reasons = iter(f"r{i}" for i in range(1000))

    def check_agent(where, agent, now=None):
        if agent == "Worker":
            raise kernel_mod.ManifestError(SECRET, next(reasons))
        raise kernel_mod.ManifestError(SECRET, "expired")

    monkeypatch.setattr(kernel_mod, "check_agent", check_agent)
    monkeypatch.setattr(kernel_mod, "_refusal", lambda who: who["unsponsored"])
    for _ in range(50):
        with pytest.raises(UnsponsoredAgentError):
            kernel.publish_event("results", {}, by=kernel.worker)
    with pytest.raises(UnsponsoredAgentError):
        kernel.publish_event("orders", {}, by=kernel.ceo)
    named = [e["details"]["target"] for e in _act_entries(kernel)
             if e["details"]["reason"] != "counted"]  # fmt: skip
    assert named.count("Worker") == kernel_mod.AGENT_REFUSALS_PER_MINUTE
    assert named[-1] == "CEO"


def test_a_refusal_older_than_the_memory_is_recorded_again(kernel, monkeypatch):
    clock = _Clock(monkeypatch)
    _register_refused(kernel, "a1")
    clock.now += kernel_mod.REFUSAL_MEMORY_SECONDS - 1
    _register_refused(kernel, "a1")  # remembered: counted
    clock.now += 1
    _register_refused(kernel, "a1")  # forgotten: recorded by name again
    named = [e["details"]["target"] for e in _register_entries(kernel)
             if e["details"]["reason"] != "counted"]  # fmt: skip
    assert named == ["a1", "a1"]


def test_a_count_whose_entry_cannot_be_written_is_kept_for_the_next(
    kernel, monkeypatch
):
    clock = _Clock(monkeypatch)
    real = kernel.data_plane.record
    failures = [OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), SECRET)]

    def record(action, actor, resource, details):
        if details.get("reason") == "counted" and failures:
            raise failures.pop()
        return real(action, actor, resource, details)

    monkeypatch.setattr(kernel.data_plane, "record", record)
    _register_refused(kernel, "a1")
    with pytest.raises(OSError):
        kernel.register_agent("a1", "core")  # the count's entry fails: kept
    _register_refused(kernel, "a1")  # counted, within the minute
    clock.now += SUMMARY
    _register_refused(kernel, "a1")  # the next count holds all three
    counts = [e["details"]["count"] for e in _register_entries(kernel)
              if "count" in e["details"]]  # fmt: skip
    assert counts == [3]


def test_a_count_with_nothing_to_record_writes_nothing(kernel):
    kernel._record_count("act")
    assert _entries(kernel, "agent_denied") == []


def test_each_tick_records_the_count(kernel, monkeypatch):
    _Clock(monkeypatch)
    kernel.start()
    for _ in range(3):
        _register_refused(kernel, "a1")  # one recorded, one count, one pending
    kernel.tick()
    counts = [e["details"]["count"] for e in _register_entries(kernel)
              if "count" in e["details"]]  # fmt: skip
    assert counts == [1, 1]
    kernel.stop()


def test_a_tick_whose_count_cannot_be_written_goes_on(kernel, monkeypatch, caplog):
    kernel.start()
    kernel._unrecorded["act"] = 1

    def fails(kind):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(kernel, "_record_count", fails)
    checkpoints = []
    monkeypatch.setattr(
        kernel.data_plane, "checkpoint_if_due", lambda **kw: checkpoints.append(kw)
    )
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        kernel.tick()
    assert checkpoints == [{}]  # the tick went on
    assert "Cannot record the counted refusals: RuntimeError" in caplog.text
    assert SECRET not in caplog.text
    monkeypatch.undo()
    kernel.stop()


@pytest.mark.parametrize("error", [OSError, RuntimeError])
def test_a_failing_count_at_the_stop_skips_neither_the_stop_entry_nor_the_checkpoint(
    kernel, monkeypatch, caplog, error
):
    kernel.start()
    kernel._unrecorded["act"] = 1

    def fails(kind):
        raise error(SECRET)

    monkeypatch.setattr(kernel, "_record_count", fails)
    checkpoints = []
    real = kernel.data_plane.checkpoint_if_due
    monkeypatch.setattr(
        kernel.data_plane,
        "checkpoint_if_due",
        lambda **kw: checkpoints.append(kw) or real(**kw),
    )
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        kernel.stop()  # does not raise
    assert _entries(kernel, "kernel_stopped")
    assert checkpoints == [{"at_stop": True}]
    assert f"Cannot record the counted refusals: {error.__name__}" in caplog.text
    assert SECRET not in caplog.text


def test_refusals_from_many_threads_during_a_stop_lose_no_count(kernel):
    import threading

    kernel.start()
    errors = []

    def refuse(n):
        try:
            for i in range(300):
                with pytest.raises(kernel_mod.PermissionDeniedError):
                    kernel.store_data(f"s{n}.{i % 5}", 1)
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=refuse, args=(n,)) for n in range(6)]
    for thread in threads:
        thread.start()
    stopper = threading.Thread(target=kernel.stop)
    stopper.start()
    for thread in [*threads, stopper]:
        thread.join(timeout=120)
    assert not any(thread.is_alive() for thread in [*threads, stopper])
    assert errors == []
    kernel._record_counts()  # what came after the stop
    data = [e for e in _entries(kernel, "agent_denied") if e["resource"] == "data"]
    one_by_one = sum(1 for e in data if e["details"]["reason"] == "no agent named")
    counted = sum(e["details"]["count"] for e in data if "count" in e["details"])
    assert one_by_one + counted == 6 * 300
    assert kernel.data_plane.verify_audit_integrity()


# -- an id that cannot be one, and the task's words --------------------------------------


@pytest.mark.parametrize("by", [{"x": 1}, ["x"], 5])
def test_an_id_that_is_not_text_is_refused_and_recorded(kernel, by):
    with pytest.raises(kernel_mod.UnknownAgentError):
        kernel.store_data("k", 1, by=by)
    (entry,) = _entries(kernel, "agent_denied")
    assert (entry["resource"], entry["details"]) == (
        "act", {"target": "(not a name)", "reason": "unknown agent"},
    )  # fmt: skip


def test_a_plain_permission_error_from_a_handler_records_its_type_only(kernel, caplog):
    def handler(payload):
        raise PermissionError(f"cannot open {SECRET}")

    kernel.agent_runtime.scheduler.register_handler("open", handler)
    task_id = kernel.create_task(kernel.worker, "open", {}, by=kernel.ceo)
    with caplog.at_level(logging.ERROR):
        asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert kernel.agent_runtime.scheduler.tasks[task_id].error == "PermissionError"
    assert SECRET not in caplog.text


def test_a_kernel_refusal_keeps_its_words_from_either_import():
    import sys

    from core.kernel import agent_runtime as packaged

    flat = sys.modules["agent_runtime"]  # the copy the kernel imports
    assert flat is not packaged
    for raised in (flat.KernelRefusal, packaged.KernelRefusal):
        for module in (flat, packaged):
            assert module._failure_text(raised("set words")) == "set words"
    assert issubclass(kernel_mod.PermissionDeniedError, flat.KernelRefusal)
    assert issubclass(kernel_mod.UnsponsoredAgentError, flat.KernelRefusal)


def test_a_refusal_shows_a_caller_name_that_cannot_be_one_as_a_set_word(kernel):
    with pytest.raises(kernel_mod.PermissionDeniedError) as refused:
        kernel.create_task(SECRET, "x", {}, by=kernel.ceo)
    assert SECRET not in str(refused.value) and "(not a name)" in str(refused.value)
    with pytest.raises(UnsponsoredAgentError) as refused:
        kernel.register_agent("a b " + SECRET, "core")
    assert SECRET not in str(refused.value) and "(not a name)" in str(refused.value)


def test_a_flood_of_unregistered_names_leaves_a_registered_agents_registration_refusal_recorded(
    kernel, site, monkeypatch
):
    _Clock(monkeypatch)
    for i in range(1000):
        _register_refused(kernel, f"x{i}")
    _at_check_agent(ERRORS["EIO"])(monkeypatch, site[0], {"CEO"})
    _register_refused(kernel, "CEO")  # registered: its own budget
    named = [e["details"]["target"] for e in _register_entries(kernel)
             if e["details"]["reason"] != "counted"]  # fmt: skip
    assert named[-1] == "CEO" and len(named) == kernel_mod.REFUSALS_PER_MINUTE + 1


def test_a_failed_retention_sweep_logs_the_type_only(kernel, monkeypatch, caplog):
    kernel.retention_days = 30

    def fails(days):
        raise OSError(errno.EIO, os.strerror(errno.EIO), SECRET)

    monkeypatch.setattr(kernel.agent_runtime.comm, "expire", fails)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        kernel._expire_messages()
    assert "Message retention sweep failed: OSError" in caplog.text
    assert SECRET not in caplog.text


def test_a_stop_whose_entry_cannot_be_written_logs_the_type_only(
    kernel, monkeypatch, caplog
):
    kernel.start()
    real = kernel.data_plane.record

    def record(action, *args):
        if action == "kernel_stopped":
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), SECRET)
        return real(action, *args)

    monkeypatch.setattr(kernel.data_plane, "record", record)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        kernel.stop()
    assert "Cannot record the shutdown in the audit log: OSError" in caplog.text
    assert SECRET not in caplog.text


def test_a_message_file_under_another_key_logs_the_type_only(
    kernel, caplog, monkeypatch
):
    import sys

    runtime = sys.modules["agent_runtime"]  # the copy the kernel uses
    kernel.publish_event("results", {"n": 1}, by=kernel.worker)

    def other_key(file, cipher):
        raise runtime.StateKeyError(SECRET)

    monkeypatch.setattr(runtime, "_open_state", other_key)
    with caplog.at_level(logging.WARNING):
        assert kernel.read_events("results", by=kernel.ceo) == []
    assert ": StateKeyError" in caplog.text and SECRET not in caplog.text


def test_only_the_runtimes_own_kernel_refusal_keeps_its_words():
    import sys

    runtime = sys.modules["agent_runtime"]

    class KernelRefusal(PermissionError):
        """Named as the runtime's, defined elsewhere."""

    assert runtime._failure_text(KernelRefusal(SECRET)) == "KernelRefusal"
    # Another class of the runtime's own module is not a refusal.
    assert runtime._failure_text(runtime.StateKeyError(SECRET)) == "StateKeyError"


@pytest.mark.parametrize(
    "fault",
    [
        "operator file EIO",
        "roles file EACCES",
        "pinned certificate EACCES",
        "operators directory EACCES",
    ],
)
def test_list_and_check_give_the_reason_of_a_file_that_cannot_be_read(
    site, monkeypatch, capsys, fault
):
    store, env, _pin = site
    apply, _logged = LOW_FAULTS[fault]
    apply(monkeypatch, store, None)
    reason = {
        "operator file EIO": "bad operator file",
        "roles file EACCES": "bad roles file",
        "pinned certificate EACCES": "unreadable",
        "operators directory EACCES": "bad pinned certificate",
    }[fault]
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 1
    err = capsys.readouterr().err
    assert f"check: NOT SPONSORED ({reason})" in err and SECRET not in err
    assert agents_cli.cli(["list"], env) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(":")[0] for line in lines] == ["CEO", "Idle", "Spare", "Worker"]
    assert all(f": NOT SPONSORED ({reason}): " in line for line in lines)
    assert SECRET not in "".join(lines)
