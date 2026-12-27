"""Attribution (docs/AGENT_IDENTITY.md): what an agent does through the
kernel is recorded under the agent and its sponsor, and an agent whose
sponsorship ended may not act."""

import asyncio
import json

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel import (
    AGENT_ACTOR,
    KERNEL_ACTOR,
    NSBOSKernel,
    UnknownAgentError,
    UnsponsoredAgentError,
)
from core.kernel.data_plane import agents_cli, audit_cli
from core.kernel.data_plane.agent_manifest import manifest_path, manifest_sha256
from core.kernel.data_plane.operator_auth import identity_bytes, user_id_problem
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship
ALLOW = "NGARI_ALLOW_UNSPONSORED_AGENTS"


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """A data directory with one named operator, jdoe, and two sponsored
    agents, CEO and Worker."""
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
    may = ["--task-for", "Worker", "--publish", "orders", "--subscribe", "orders"]
    for agent, kind in (("CEO", "strategic"), ("Worker", "execution")):
        args = ["sponsor", agent, "--type", kind, "--pin-file", str(pin_file), *may]
        assert agents_cli.cli(args, env) == 0
    return store, env


def _kernel():
    kernel = NSBOSKernel()
    kernel.ceo = kernel.register_agent("CEO", "strategic")
    kernel.worker = kernel.register_agent("Worker", "execution")
    return kernel


@pytest.fixture
def kernel(site):
    return _kernel()


@pytest.fixture
def open_kernel(site, monkeypatch):
    """A kernel that also takes calls that name no agent."""
    monkeypatch.setenv(ALLOW, "1")
    return _kernel()


def _entries(kernel, action):
    return [e for e in kernel.data_plane.get_audit_log(10**6) if e["action"] == action]


def _sha(store, agent):
    return manifest_sha256(json.loads(manifest_path(store, agent).read_text()))


# -- who an entry is recorded under ----------------------------------------------------


def test_a_task_an_agent_creates_is_recorded_under_it_and_its_sponsor(kernel, site):
    store, _env = site
    task_id = kernel.create_task(kernel.worker, "report", {}, by=kernel.ceo)
    (entry,) = _entries(kernel, "task_created")
    assert (entry["actor"], entry["resource"]) == ("agent:CEO", task_id)
    assert entry["details"] == {
        "agent_id": kernel.worker,
        "action": "report",
        "priority": "NORMAL",
        "delegated_by": [kernel.ceo],
        "sponsor": "jdoe",
        "manifest": _sha(store, "CEO"),
    }
    assert kernel.data_plane.verify_audit_integrity()


def test_an_event_an_agent_publishes_is_recorded_under_it(kernel, site):
    store, _env = site
    kernel.publish_event("orders", {"n": 1}, by=kernel.worker)
    (entry,) = _entries(kernel, "event_published")
    assert entry["actor"] == "agent:Worker"
    assert (entry["details"]["sponsor"], entry["details"]["manifest"]) == (
        "jdoe", _sha(store, "Worker"),
    )  # fmt: skip
    assert {"file", "bytes", "subscribers"} <= set(entry["details"])


def test_a_call_that_names_no_agent_is_recorded_under_the_kernel(open_kernel):
    kernel = open_kernel
    kernel.create_task(kernel.worker, "report", {})
    kernel.publish_event("orders", {"n": 1})
    for action in ("task_created", "event_published"):
        (entry,) = _entries(kernel, action)
        assert entry["actor"] == KERNEL_ACTOR
        assert not {"sponsor", "manifest", "unsponsored"} & set(entry["details"])


def test_a_tasks_state_changes_are_recorded_under_the_agent_it_belongs_to(kernel, site):
    store, _env = site
    kernel.agent_runtime.scheduler.register_handler("report", lambda payload: 1)
    task_id = kernel.create_task(kernel.worker, "report", {}, by=kernel.ceo)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    moves = _entries(kernel, "task_state_changed")
    assert [(e["details"]["from"], e["details"]["to"]) for e in moves] == [
        ("pending", "running"), ("running", "completed"),
    ]  # fmt: skip
    for entry in moves:
        assert (entry["actor"], entry["resource"]) == ("agent:Worker", task_id)
        assert entry["details"]["sponsor"] == "jdoe"
        assert entry["details"]["manifest"] == _sha(store, "Worker")


def test_a_task_for_an_id_no_agent_has_stays_under_the_kernel(open_kernel):
    kernel = open_kernel
    kernel.create_task("nobody", "report", {})
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    (moved,) = _entries(kernel, "task_state_changed")
    assert moved["actor"] == KERNEL_ACTOR and "sponsor" not in moved["details"]


def test_a_task_whose_agent_id_was_edited_by_hand_does_not_stop_the_queue(kernel):
    task_id = kernel.create_task(kernel.worker, "report", {}, by=kernel.ceo)
    kernel.agent_runtime.scheduler.tasks[task_id].agent_id = ["not", "an", "id"]
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    (moved,) = _entries(kernel, "task_state_changed")
    assert moved["actor"] == KERNEL_ACTOR
    assert kernel.data_plane.verify_audit_integrity()


def test_an_agents_actor_cannot_be_an_operators_user_id():
    assert AGENT_ACTOR == "agent:"
    assert user_id_problem("agent:CEO") is not None
    assert user_id_problem("CEO") is None


def test_the_entries_of_one_agent_can_be_shown(kernel, site, capsys):
    _store, env = site
    kernel.create_task(kernel.worker, "report", {}, by=kernel.ceo)
    kernel.publish_event("orders", {"n": 1}, by=kernel.worker)
    assert audit_cli.cli(["show", "--actor", "agent:CEO"], env) == 0
    out = capsys.readouterr().out
    assert "task_created  agent:CEO" in out and "sponsor=jdoe" in out
    assert "agent:Worker" not in out


# -- who may act -----------------------------------------------------------------------


def test_an_id_that_is_not_registered_may_not_act(kernel):
    with pytest.raises(UnknownAgentError, match="no agent with that id") as caught:
        kernel.create_task(kernel.worker, "report", {}, by="ghost")
    assert isinstance(caught.value, LookupError)
    with pytest.raises(UnknownAgentError):
        kernel.publish_event("orders", {"n": 1}, by="ghost")
    assert kernel.agent_runtime.scheduler.tasks == {}
    assert _entries(kernel, "task_created") == _entries(kernel, "event_published") == []


def test_an_agent_whose_sponsorship_ended_may_not_act(kernel, site, tmp_path):
    store, _env = site
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    with pytest.raises(UnsponsoredAgentError) as caught:
        kernel.create_task(kernel.worker, "report", {}, by=kernel.ceo)
    assert "agent 'CEO' may not act" in str(caught.value)
    assert "(no sponsor role)" in str(caught.value)
    with pytest.raises(UnsponsoredAgentError, match="may not act"):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert kernel.agent_runtime.scheduler.tasks == {}
    assert not list((tmp_path / "data" / "agents" / "comm").glob("orders_*.json"))
    assert _entries(kernel, "task_created") == _entries(kernel, "event_published") == []


def test_a_state_change_after_the_sponsorship_ended_is_recorded_as_unsponsored(
    kernel, site
):
    store, _env = site
    kernel.agent_runtime.scheduler.register_handler("report", lambda payload: 1)
    kernel.create_task(kernel.worker, "report", {}, by=kernel.ceo)
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    (entry,) = _entries(kernel, "task_state_changed")  # refused, so it never runs
    assert (entry["details"]["from"], entry["details"]["to"]) == ("pending", "error")
    assert entry["actor"] == "agent:Worker"
    assert (entry["details"]["sponsor"], entry["details"]["manifest"]) == (None, None)
    assert entry["details"]["unsponsored"] == "no sponsor role"


def test_allowed_an_unsponsored_agent_acts_and_is_recorded_as_such(site, monkeypatch):
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    stray = kernel.register_agent("Stray", "execution")
    kernel.create_task(stray, "report", {}, by=stray)
    (entry,) = _entries(kernel, "task_created")
    assert entry["actor"] == "agent:Stray"
    assert (entry["details"]["sponsor"], entry["details"]["unsponsored"]) == (
        None, "missing",
    )  # fmt: skip


# -- one call at a time ----------------------------------------------------------------


def test_a_call_made_from_inside_another_is_recorded_on_its_own_terms(open_kernel):
    kernel = open_kernel

    def on_order(message):
        kernel.create_task(kernel.worker, "fulfil", {})
        kernel.create_task(kernel.worker, "bill", {}, by=kernel.worker)

    kernel.subscribe_event("orders", on_order)
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    kernel.create_task(kernel.worker, "after", {})
    actors = {
        e["details"]["action"]: e["actor"] for e in _entries(kernel, "task_created")
    }
    assert actors == {
        "fulfil": KERNEL_ACTOR,
        "bill": "agent:Worker",
        "after": KERNEL_ACTOR,
    }
    (published,) = _entries(kernel, "event_published")
    assert published["actor"] == "agent:CEO"


def test_a_call_that_fails_does_not_leave_the_next_one_attributed(kernel):
    with pytest.raises(TypeError, match="action must be a non-empty string"):
        kernel.create_task(kernel.worker, "", {}, by=kernel.ceo)
    kernel.create_task(kernel.worker, "report", {}, by=kernel.worker)
    (entry,) = _entries(kernel, "task_created")
    assert entry["actor"] == "agent:Worker"
