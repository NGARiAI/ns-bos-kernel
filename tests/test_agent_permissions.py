"""Permissions (docs/AGENT_IDENTITY.md): an agent is held to the lists in
its manifest, a call that names no agent is refused, and every refusal is
recorded."""

import asyncio
import inspect
import re
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

import core.kernel as kernel_mod
from core.kernel import (
    KERNEL_ACTOR,
    KERNEL_POLICY,
    NSBOSKernel,
    PermissionDeniedError,
    UnsponsoredAgentError,
)
from core.kernel.agent_runtime import TASK_REFUSED, AgentConfig, AgentRuntime
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.agent_manifest import PERMISSIONS
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship
ALLOW = "NGARI_ALLOW_UNSPONSORED_AGENTS"
DOC = (
    Path(__file__).resolve().parent.parent / "docs" / "AGENT_IDENTITY.md"
).read_text()


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """One named operator, jdoe, and three sponsored agents: CEO may task
    Worker, publish on orders, subscribe to results, use data under
    `reports.` and call the search tool; Worker may publish on results and
    subscribe to orders; Idle may do nothing."""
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
    agents = {
        "CEO": [
            "--task-for",
            "Worker",
            "--publish",
            "orders",
            "--subscribe",
            "results",
            "--data",
            "reports.",
            "--tool",
            "search",
        ],
        "Worker": ["--publish", "results", "--subscribe", "orders"],
        "Idle": [],
    }
    for agent, may in agents.items():
        args = ["sponsor", agent, "--type", "core", "--pin-file", str(pin_file), *may]
        assert agents_cli.cli(args, env) == 0
    return store, env


@pytest.fixture
def kernel(site):
    kernel = NSBOSKernel()
    for name in ("CEO", "Worker", "Idle"):
        setattr(kernel, name.lower(), kernel.register_agent(name, "core"))
    return kernel


def _entries(kernel, action):
    return [e for e in kernel.data_plane.get_audit_log(10**6) if e["action"] == action]


def _denied(kernel):
    return [
        (e["actor"], e["resource"], e["details"]["target"], e["details"]["reason"])
        for e in _entries(kernel, "agent_denied")
    ]


# -- what a manifest allows ------------------------------------------------------------


def test_an_agent_does_what_its_manifest_lists(kernel):
    seen = []
    kernel.subscribe_event("orders", seen.append, by=kernel.worker)
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    kernel.create_task(kernel.worker, "fulfil", {}, by=kernel.ceo)
    kernel.publish_event("results", {"ok": True}, by=kernel.worker)
    assert len(seen) == 1
    (message,) = kernel.read_events("results", by=kernel.ceo)
    assert message["message"] == {"ok": True}
    assert _denied(kernel) == []


@pytest.mark.parametrize(
    ("call", "denied"),
    [
        (lambda k: k.publish_event("results", {}, by=k.ceo),
         ("agent:CEO", "publish", "results", "not listed")),
        (lambda k: k.publish_event("orders", {}, by=k.worker),
         ("agent:Worker", "publish", "orders", "not listed")),
        (lambda k: k.subscribe_event("orders", print, by=k.ceo),
         ("agent:CEO", "subscribe", "orders", "not listed")),
        (lambda k: k.read_events("orders", by=k.ceo),
         ("agent:CEO", "subscribe", "orders", "not listed")),
        (lambda k: k.create_task(k.ceo, "x", {}, by=k.ceo),
         ("agent:CEO", "tasks_for", "CEO", "not listed")),
        (lambda k: k.create_task(k.ceo, "x", {}, by=k.worker),
         ("agent:Worker", "tasks_for", "CEO", "not listed")),
        (lambda k: k.create_task("ghost", "x", {}, by=k.ceo),
         ("agent:CEO", "tasks_for", "ghost", "unknown agent")),
        (lambda k: k.publish_event("orders", {}, by=k.idle),
         ("agent:Idle", "publish", "orders", "not listed")),
    ],
)  # fmt: skip
def test_anything_not_listed_is_refused_and_recorded(kernel, tmp_path, call, denied):
    with pytest.raises(PermissionDeniedError) as caught:
        call(kernel)
    assert isinstance(caught.value, PermissionError)
    assert _denied(kernel) == [denied]
    (entry,) = _entries(kernel, "agent_denied")
    assert entry["details"]["sponsor"] == "jdoe" and entry["details"]["manifest"]
    assert kernel.agent_runtime.scheduler.tasks == {}
    assert kernel.agent_runtime.comm.subscribers == {}
    assert not list((tmp_path / "data" / "agents" / "comm").glob("*.json"))
    assert _entries(kernel, "task_created") == _entries(kernel, "event_published") == []
    assert kernel.data_plane.verify_audit_integrity()


def test_a_topic_is_matched_exactly(kernel):
    for topic in ("order", "orders2", "orders.x", "Orders"):
        with pytest.raises(PermissionDeniedError):
            kernel.publish_event(topic, {}, by=kernel.ceo)
    kernel.publish_event("orders", {}, by=kernel.ceo)


def test_a_task_target_is_matched_by_the_agents_name_not_its_id(kernel):
    task_id = kernel.create_task(kernel.worker, "fulfil", {}, by=kernel.ceo)
    assert kernel.agent_runtime.scheduler.tasks[task_id].agent_id == kernel.worker
    with pytest.raises(PermissionDeniedError):
        kernel.create_task("Worker", "fulfil", {}, by=kernel.ceo)  # a name is not an id


def test_a_renewed_manifest_takes_effect_at_the_next_call(kernel, site, tmp_path):
    _store, env = site
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {}, by=kernel.idle)
    args = ["sponsor", "Idle", "--type", "core", "--pin-file", str(tmp_path / "pin"),
            "--publish", "alerts", "--replace"]  # fmt: skip
    assert agents_cli.cli(args, env) == 0
    kernel.publish_event("alerts", {}, by=kernel.idle)


def test_an_agent_whose_sponsorship_ended_is_refused_before_its_permissions_count(
    kernel, site
):
    store, _env = site
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    with pytest.raises(UnsponsoredAgentError, match="may not act"):
        kernel.publish_event("orders", {}, by=kernel.ceo)
    # Refused as the agent, before any list is looked at.
    assert _denied(kernel) == [("agent:CEO", "act", "CEO", "not sponsored")]


# -- stored data -----------------------------------------------------------------------


def test_an_agent_uses_data_under_a_prefix_its_manifest_lists(kernel):
    kernel.store_data("reports.q3", {"total": 7}, by=kernel.ceo)
    assert kernel.read_data("reports.q3", by=kernel.ceo) == {"total": 7}
    assert kernel.delete_data("reports.q3", by=kernel.ceo) is True
    assert kernel.read_data("reports.q3", by=kernel.ceo) is None
    for action in ("store_encrypted", "retrieve_decrypted", "delete"):
        (entry,) = [
            e for e in _entries(kernel, action) if e["resource"] == "reports.q3"
        ]
        assert entry["actor"] == "agent:CEO"
        assert entry["details"]["sponsor"] == "jdoe" and entry["details"]["manifest"]
    assert _denied(kernel) == []
    assert kernel.data_plane.verify_audit_integrity()


@pytest.mark.parametrize(
    "key", ["payroll.q3", "report", "reports", "Reports.q3", "x.reports."]
)
def test_data_under_no_listed_prefix_is_refused_and_recorded(kernel, key):
    for call in (
        lambda: kernel.store_data(key, 1, by=kernel.ceo),
        lambda: kernel.read_data(key, by=kernel.ceo),
        lambda: kernel.delete_data(key, by=kernel.ceo),
    ):
        with pytest.raises(
            PermissionDeniedError, match="no prefix in its manifest's data"
        ):
            call()
    assert _denied(kernel) == [("agent:CEO", "data", key, "not listed")] * 3
    assert not (kernel.data_plane.encrypted_dir / f"{key}.enc").exists()


def test_an_agent_with_no_data_prefix_reaches_no_data(kernel):
    kernel.store_data("reports.q3", 1, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError):
        kernel.read_data("reports.q3", by=kernel.worker)
    with pytest.raises(PermissionDeniedError):
        kernel.delete_data("reports.q3", by=kernel.worker)
    assert kernel.read_data("reports.q3", by=kernel.ceo) == 1


@pytest.mark.parametrize(
    "call",
    [
        lambda k: k.store_data("reports.q3", 1),
        lambda k: k.read_data("reports.q3"),
        lambda k: k.delete_data("reports.q3"),
        lambda k: k.data_plane.store_encrypted("reports.q3", 1),
        lambda k: k.data_plane.retrieve_decrypted("reports.q3"),
        lambda k: k.data_plane.delete("reports.q3"),
    ],
)
def test_data_asked_for_by_no_agent_is_refused_and_recorded(kernel, call):
    kernel.store_data("reports.q3", 1, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError, match=r"needs the agent that acts \(by="):
        call(kernel)
    assert _denied(kernel) == [(KERNEL_ACTOR, "data", "reports.q3", "no agent named")]
    assert kernel.read_data("reports.q3", by=kernel.ceo) == 1


def test_the_kernel_stores_its_own_state_under_its_own_name(kernel):
    (own,) = [
        e
        for e in _entries(kernel, "store_encrypted")
        if e["resource"] == "kernel_state"
    ]
    assert own["actor"] == "system" and set(own["details"]) == {"size"}


# -- tools -----------------------------------------------------------------------------


def test_a_listed_tool_is_let_through_and_recorded(kernel):
    assert kernel.permit_tool("search", by=kernel.ceo) is None
    (entry,) = _entries(kernel, "tool_permitted")
    assert (entry["actor"], entry["resource"]) == ("agent:CEO", "search")
    assert entry["details"]["sponsor"] == "jdoe" and entry["details"]["manifest"]


@pytest.mark.parametrize(
    ("tool", "agent", "denied"),
    [
        ("shell", "ceo", ("agent:CEO", "tools", "shell", "not listed")),
        ("Search", "ceo", ("agent:CEO", "tools", "Search", "not listed")),
        ("search", "worker", ("agent:Worker", "tools", "search", "not listed")),
    ],
)
def test_a_tool_that_is_not_listed_is_refused_and_recorded(kernel, tool, agent, denied):
    with pytest.raises(PermissionDeniedError):
        kernel.permit_tool(tool, by=getattr(kernel, agent))
    assert _denied(kernel) == [denied]
    assert _entries(kernel, "tool_permitted") == []


def test_a_tool_asked_for_by_no_agent_is_refused(kernel):
    with pytest.raises(PermissionDeniedError, match=r"needs the agent that acts \(by="):
        kernel.permit_tool("search")
    assert _denied(kernel) == [(KERNEL_ACTOR, "tools", "search", "no agent named")]


@pytest.mark.parametrize("tool", ["", None, 7, ["search"]])
def test_a_tool_name_must_be_text(kernel, tool):
    with pytest.raises(TypeError, match="tool must be a non-empty string"):
        kernel.permit_tool(tool, by=kernel.ceo)
    assert _denied(kernel) == []


# -- a queued task whose agent may not act ---------------------------------------------


def test_a_queued_task_does_not_run_once_its_agents_sponsorship_ended(kernel, site):
    store, _env = site
    ran = []
    kernel.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    task_id = kernel.create_task(kernel.worker, "fulfil", {}, by=kernel.ceo)
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert ran == []
    assert (task.status, task.error) == ("error", TASK_REFUSED)
    assert _denied(kernel) == [("agent:Worker", "run", "Worker", "not sponsored")]
    (moved,) = _entries(kernel, "task_state_changed")
    assert (moved["details"]["from"], moved["details"]["to"]) == ("pending", "error")
    assert moved["details"]["unsponsored"] == "no sponsor role"


def test_a_task_for_no_registered_agent_does_not_run(kernel):
    ran = []
    kernel.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    task_id = kernel.create_task(kernel.worker, "fulfil", {}, by=kernel.ceo)
    kernel.agent_runtime.scheduler.tasks[task_id].agent_id = "ghost"
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == []
    assert kernel.agent_runtime.scheduler.tasks[task_id].error == TASK_REFUSED
    assert _denied(kernel) == [(KERNEL_ACTOR, "run", "ghost", "unknown agent")]


def test_a_sponsored_agents_task_runs(kernel):
    ran = []
    kernel.agent_runtime.scheduler.register_handler("fulfil", ran.append)
    task_id = kernel.create_task(kernel.worker, "fulfil", {"n": 1}, by=kernel.ceo)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == [{"n": 1}]
    assert kernel.agent_runtime.scheduler.tasks[task_id].status == "completed"
    assert _denied(kernel) == []


# -- a call that names no agent --------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "kind", "target"),
    [
        (lambda k: k.create_task(k.worker, "x", {}), "tasks_for", "worker"),
        (lambda k: k.publish_event("orders", {}), "publish", "orders"),
        (lambda k: k.subscribe_event("orders", print), "subscribe", "orders"),
        (lambda k: k.read_events("orders"), "subscribe", "orders"),
        (lambda k: k.agent_runtime.create_task(k.worker, "x", {}), "tasks_for", "worker"),
        (lambda k: k.agent_runtime.scheduler.create_task(k.worker, "x", {}),
         "tasks_for", "worker"),
        (lambda k: k.agent_runtime.publish_event("orders", {}), "publish", "orders"),
        (lambda k: k.agent_runtime.comm.publish("orders", {}), "publish", "orders"),
        (lambda k: k.agent_runtime.comm.subscribe("orders", print), "subscribe", "orders"),
        (lambda k: k.agent_runtime.comm.get_messages("orders"), "subscribe", "orders"),
    ],
)  # fmt: skip
def test_a_call_that_names_no_agent_is_refused_and_recorded(kernel, call, kind, target):
    with pytest.raises(PermissionDeniedError, match=r"needs the agent that acts \(by="):
        call(kernel)
    expected = kernel.worker if target == "worker" else target
    assert _denied(kernel) == [(KERNEL_ACTOR, kind, expected, "no agent named")]
    assert kernel.agent_runtime.scheduler.tasks == {}
    assert kernel.agent_runtime.comm.subscribers == {}


def test_input_that_is_refused_as_malformed_is_not_recorded_as_a_denial(kernel):
    with pytest.raises(TypeError):
        kernel.create_task(kernel.worker, "", {}, by=kernel.ceo)
    with pytest.raises(ValueError):
        kernel.publish_event("../escaped", {}, by=kernel.ceo)
    assert _denied(kernel) == []


# -- with unsponsored agents allowed ---------------------------------------------------


def test_allowed_a_call_that_names_no_agent_passes(site, monkeypatch):
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    worker = kernel.register_agent("Worker", "core")
    kernel.create_task(worker, "x", {})
    kernel.publish_event("anything", {})
    kernel.subscribe_event("anything", print)
    assert kernel.read_events("anything")
    kernel.store_data("anything", 1)
    assert kernel.read_data("anything") == 1
    assert kernel.delete_data("anything") is True
    kernel.permit_tool("anything")
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == [{}]
    (stored,) = [
        e for e in _entries(kernel, "store_encrypted") if e["resource"] == "anything"
    ]
    assert stored["actor"] == "system"
    assert _denied(kernel) == []


def test_allowed_a_task_runs_for_an_agent_with_no_manifest_or_no_registration(
    site, monkeypatch
):
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    stray = kernel.register_agent("Stray", "core")
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    kernel.create_task(stray, "x", {"for": "stray"})
    kernel.create_task("ghost", "x", {"for": "ghost"})
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert sorted(p["for"] for p in ran) == ["ghost", "stray"]
    assert _denied(kernel) == []


def test_allowed_an_agent_with_a_manifest_is_still_held_to_it(site, monkeypatch):
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    ceo = kernel.register_agent("CEO", "core")
    stray = kernel.register_agent("Stray", "core")
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("results", {}, by=ceo)
    kernel.publish_event("results", {}, by=stray)  # no manifest: nothing to hold it to
    assert _denied(kernel) == [("agent:CEO", "publish", "results", "not listed")]


# -- a runtime built alone, and the policy ---------------------------------------------


def test_a_runtime_built_outside_the_kernel_refuses_nothing(tmp_path):
    runtime = AgentRuntime(str(tmp_path))
    agent_id = runtime.register_agent(AgentConfig("CEO", "core"))
    runtime.create_task(agent_id, "x", {})
    runtime.publish_event("orders", {"n": 1})
    runtime.subscribe_event("orders", print)
    assert runtime.comm.get_messages("orders")


def test_every_public_method_of_the_kernel_has_a_policy_entry():
    public = {
        name
        for name, member in inspect.getmembers(NSBOSKernel, inspect.isfunction)
        if not name.startswith("_")
    }
    assert public == set(KERNEL_POLICY)
    assert set(KERNEL_POLICY.values()) <= {"host", "sponsor", *PERMISSIONS}


def test_each_manifest_permission_is_in_the_policy_and_checked_by_a_hook():
    assert set(KERNEL_POLICY.values()) >= set(PERMISSIONS)
    source = "".join(
        inspect.getsource(module)
        for module in (kernel_mod, kernel_mod.agent_runtime, kernel_mod.data_plane)
    )
    for kind in PERMISSIONS:
        assert f'self._permit("{kind}", ' in source, kind


def test_the_page_gives_the_policy_as_the_code_has_it():
    rows = dict(re.findall(r"^\| `([a-z_]+)` \| `?([a-z_]+)`? ", DOC, re.MULTILINE))
    documented = {name: rows[name] for name in KERNEL_POLICY if name in rows}
    assert documented == KERNEL_POLICY


def _reasons_raised(source: str, functions=None) -> set[str]:
    """The literal reasons of the ManifestError and OperatorAuthError calls
    in source, inside the named functions when given."""
    import ast

    found = set()
    for node in ast.walk(ast.parse(source)):
        if functions is not None and not (
            isinstance(node, ast.FunctionDef) and node.name in functions
        ):
            continue
        for call in ast.walk(node):
            if (
                isinstance(call, ast.Call)
                and getattr(call.func, "id", None)
                in ("ManifestError", "OperatorAuthError")
                and len(call.args) >= 2
                and isinstance(call.args[1], ast.Constant)
            ):
                found.add(call.args[1].value)
    return found


def test_the_audit_page_gives_every_reason_a_registration_can_be_refused_with():
    from core.kernel.data_plane import agent_manifest, operator_auth

    page = " ".join(
        (Path(__file__).resolve().parent.parent / "docs" / "AUDIT_LOG.md")
        .read_text()
        .split()
    )
    listed = page.split("for a refused registration the manifest problem (", 1)[1]
    listed = listed.split(", and no other)", 1)[0]
    documented = set(re.findall(r"`([a-z ]+)`", listed))
    # The functions a registration's check runs through (check_agent).
    check_path = {
        "check_agent", "suspension", "read_manifest", "verify", "check_shape",
        "_time", "check_signer", "was_replaced", "pause", "_look_at",
    }  # fmt: skip
    raised = _reasons_raised(inspect.getsource(agent_manifest), check_path)
    raised |= _reasons_raised(inspect.getsource(kernel_mod))
    raised |= _reasons_raised(
        inspect.getsource(operator_auth), {"_check_validity", "_verify"}
    )
    # Those that mean the check could not run are recorded as CHECK_FAILED.
    raised = (raised - set(kernel_mod._CANNOT_RUN)) | {kernel_mod.CHECK_FAILED}
    assert documented == raised
