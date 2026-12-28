"""Monitor mode (docs/AGENT_IDENTITY.md): with NGARI_AGENT_ENFORCEMENT=monitor a
call outside an agent's manifest is recorded as agent_would_deny and let
through, every start with it on is recorded and warned about, and a suspension
still holds. Each case is shown against enforcement, which refuses it."""

import json
import logging
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

import core.kernel as kernel_mod
from core.kernel import (
    AGENT_ENFORCEMENT_ENV,
    NSBOSKernel,
    PermissionDeniedError,
    UnsponsoredAgentError,
    agent_enforcement,
)
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.agent_manifest import manifest_path
from core.kernel.data_plane.agent_requests import open_grants, pending_requests
from core.kernel.data_plane.operator_auth import identity_bytes

pytestmark = pytest.mark.sponsorship


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """(store, env): one named operator, jdoe, and three sponsored agents. CEO
    may task Worker, publish on orders, subscribe to results, use data under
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
            "--task-for", "Worker", "--publish", "orders", "--subscribe", "results",
            "--data", "reports.", "--tool", "search",
        ],
        "Worker": ["--publish", "results", "--subscribe", "orders"],
        "Idle": [],
    }  # fmt: skip
    for agent, may in agents.items():
        args = ["sponsor", agent, "--type", "core", "--pin-file", str(pin_file), *may]
        assert agents_cli.cli(args, env) == 0
    return store, env


@pytest.fixture
def kernel(site):
    """A kernel with enforcement on and CEO, Worker and Idle registered. Idle
    may do nothing, so each call it makes is outside its manifest."""
    kernel = NSBOSKernel()
    for name in ("CEO", "Worker", "Idle"):
        setattr(kernel, name.lower(), kernel.register_agent(name, "core"))
    return kernel


def _entries(kernel, *actions):
    log = kernel.data_plane.get_audit_log(10**6)
    return [e for e in log if e["action"] in actions]


def _unlisted_calls():
    """(name, call, kind, target): a call Idle makes that its manifest does not
    list."""
    nothing = lambda *args, **kwargs: None
    return [
        ("publish", lambda k: k.publish_event("orders", {"n": 1}, by=k.idle), "publish", "orders"),
        ("subscribe", lambda k: k.subscribe_event("orders", nothing, by=k.idle), "subscribe", "orders"),
        ("task for another agent", lambda k: k.create_task(k.worker, "x", {}, by=k.idle), "tasks_for", "Worker"),
        ("data write", lambda k: k.store_data("reports.q1", 1, by=k.idle), "data", "reports.q1"),
        ("data read", lambda k: k.read_data("reports.q1", by=k.idle), "data", "reports.q1"),
        ("tool", lambda k: k.permit_tool("search", by=k.idle), "tools", "search"),
    ]  # fmt: skip


CALLS = _unlisted_calls()


@pytest.mark.parametrize(
    ("call", "kind", "target"), [c[1:] for c in CALLS], ids=[c[0] for c in CALLS]
)
def test_a_call_outside_the_manifest_is_refused_and_in_monitor_mode_recorded_and_let_through(
    kernel, site, call, kind, target
):
    store, _env = site
    with pytest.raises(PermissionDeniedError):
        call(kernel)
    (denied,) = _entries(kernel, "agent_denied")
    assert (denied["resource"], denied["details"]["target"]) == (kind, target)
    assert len(pending_requests(store)) == 1  # a request an operator can approve
    assert _entries(kernel, "agent_would_deny") == []

    kernel.monitor = True
    before = len(_entries(kernel, "agent_denied"))
    call(kernel)  # not refused
    (would,) = _entries(kernel, "agent_would_deny")
    assert would["actor"] == "agent:Idle" and would["resource"] == kind
    assert would["details"]["target"] == target
    assert would["details"]["reason"] == "not listed"
    assert would["details"]["sponsor"] == "jdoe"
    assert set(would["details"]) == {"target", "reason", "sponsor", "manifest"}
    assert len(_entries(kernel, "agent_denied")) == before  # no new refusal
    assert len(pending_requests(store)) == 1  # monitoring files no request


def test_monitor_mode_lets_a_tool_through_and_records_that_it_was_let_through(kernel):
    kernel.monitor = True
    kernel.permit_tool("search", by=kernel.idle)
    assert [e["resource"] for e in _entries(kernel, "tool_permitted")] == ["search"]
    assert len(_entries(kernel, "agent_would_deny")) == 1


def test_a_listed_call_records_nothing_in_monitor_mode(kernel):
    kernel.monitor = True
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    kernel.store_data("reports.q1", 1, by=kernel.ceo)
    kernel.permit_tool("search", by=kernel.ceo)
    assert _entries(kernel, "agent_would_deny") == []


def test_a_call_that_names_no_agent_is_refused_and_in_monitor_mode_recorded(kernel):
    with pytest.raises(PermissionDeniedError, match="needs the agent that acts"):
        kernel.store_data("k", 1)
    kernel.monitor = True
    kernel.store_data("k", 1)
    (would,) = _entries(kernel, "agent_would_deny")
    assert would["actor"] == "kernel"
    assert would["details"] == {"target": "k", "reason": "no agent named"}


def test_a_task_for_an_agent_that_does_not_exist_is_recorded_in_monitor_mode(kernel):
    with pytest.raises(PermissionDeniedError, match="no agent with that id"):
        kernel.create_task("no-such-agent", "x", {}, by=kernel.ceo)
    kernel.monitor = True
    try:
        kernel.create_task("no-such-agent", "x", {}, by=kernel.ceo)
    except (KeyError, ValueError, LookupError):
        pass  # the runtime may still not know the agent; the kernel's check passed
    (would,) = _entries(kernel, "agent_would_deny")
    assert would["details"]["target"] == "no-such-agent"
    assert would["details"]["reason"] == "unknown agent"


def test_an_agent_with_no_manifest_registers_in_monitor_mode_and_the_gap_is_recorded(
    kernel,
):
    with pytest.raises(UnsponsoredAgentError, match="is not registered"):
        kernel.register_agent("Ghost", "core")
    kernel.monitor = True
    ghost = kernel.register_agent("Ghost", "core")
    assert kernel.agent_runtime.registry.get_agent(ghost) is not None
    (would,) = _entries(kernel, "agent_would_deny")
    assert would["resource"] == "register"
    assert would["details"] == {"target": "Ghost", "reason": "missing"}
    (registered,) = [
        e for e in _entries(kernel, "agent_registered") if e["resource"] == ghost
    ]
    assert registered["details"]["unsponsored"] == "missing"


def test_an_agent_whose_manifest_stopped_checking_acts_in_monitor_mode_and_it_is_recorded(
    kernel, site
):
    store, _env = site
    manifest_path(store, "CEO").unlink()
    with pytest.raises(UnsponsoredAgentError, match="may not act"):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    kernel.monitor = True
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    (would,) = _entries(kernel, "agent_would_deny")
    assert would["resource"] == "act"
    assert would["actor"] == "agent:CEO"  # as agent_denied for act is
    # Only the refusal made under enforcement is an agent_denied.
    assert [e["resource"] for e in _entries(kernel, "agent_denied")] == ["act"]
    assert would["details"]["target"] == "CEO"
    assert would["details"]["reason"] == "missing"


def test_a_suspension_holds_in_monitor_mode_and_is_recorded_as_a_refusal(
    kernel, site, tmp_path
):
    _store, env = site
    args = ["suspend", "CEO", "--pin-file", str(tmp_path / "pin")]
    assert agents_cli.cli(args, env) == 0
    kernel.monitor = True
    with pytest.raises(UnsponsoredAgentError, match="may not act"):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError, match="may not act"):
        kernel._permit("run", kernel.ceo)
    with pytest.raises(UnsponsoredAgentError):
        kernel.register_agent("CEO", "core")
    assert _entries(kernel, "agent_would_deny") == []
    denied = [
        (e["resource"], e["details"]["reason"])
        for e in _entries(kernel, "agent_denied")
    ]
    assert denied == [
        ("act", "suspended"),
        ("run", "suspended"),
        ("register", "suspended"),
    ]


def test_a_task_for_an_agent_that_cannot_act_runs_in_monitor_mode_and_is_recorded(
    kernel, site
):
    store, _env = site
    manifest_path(store, "Worker").unlink()
    with pytest.raises(PermissionDeniedError, match="may not act"):
        kernel._permit("run", kernel.worker)
    kernel.monitor = True
    kernel._permit("run", kernel.worker)  # not refused
    (would,) = _entries(kernel, "agent_would_deny")
    assert (would["resource"], would["details"]["target"]) == ("run", "Worker")
    assert would["details"]["reason"] == "not sponsored"


def test_an_approved_call_still_uses_its_grant_in_monitor_mode_and_records_no_would_deny(
    kernel, site, tmp_path
):
    store, env = site
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    (request,) = pending_requests(store)
    args = ["approve", request["id"], "--pin-file", str(tmp_path / "pin")]
    assert agents_cli.cli(args, env) == 0
    kernel.monitor = True
    kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    assert open_grants(store) == []  # the grant was used, as in enforcement
    assert len(_entries(kernel, "agent_grant_used")) == 1
    assert _entries(kernel, "agent_would_deny") == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, "enforce"), ("", "enforce"), ("enforce", "enforce"),
        ("monitor", "monitor"), (" Monitor ", "monitor"), ("MONITOR", "monitor"),
        ("monitored", "enforce"), ("off", "enforce"), ("0", "enforce"),
    ],
)  # fmt: skip
def test_the_setting_is_monitor_only_when_it_says_monitor(value, expected):
    env = {} if value is None else {AGENT_ENFORCEMENT_ENV: value}
    assert agent_enforcement(env) == expected


@pytest.mark.parametrize("value", [None, "monitor"])
def test_every_start_records_the_mode_and_monitor_mode_is_warned_about(
    site, monkeypatch, caplog, value
):
    if value:
        monkeypatch.setenv(AGENT_ENFORCEMENT_ENV, value)
    with caplog.at_level(logging.WARNING):
        kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    (started,) = _entries(kernel, "kernel_started")
    assert started["details"]["agent_enforcement"] == (value or "enforce")
    assert kernel.get_status()["kernel"]["agent_enforcement"] == (value or "enforce")
    warned = "agent_would_deny and let through" in caplog.text
    assert warned is bool(value)
    assert ("A suspension still holds" in caplog.text) is bool(value)


@pytest.mark.parametrize("value", ["monitored", "off"])
def test_a_value_that_is_neither_enforce_nor_monitor_refuses_and_says_so(
    site, monkeypatch, caplog, value
):
    monkeypatch.setenv(AGENT_ENFORCEMENT_ENV, value)
    with caplog.at_level(logging.WARNING):
        kernel = NSBOSKernel()
    assert kernel.monitor is False
    assert (
        f"{AGENT_ENFORCEMENT_ENV}={value!r} is neither enforce nor monitor"
        in caplog.text
    )
    assert "agent_would_deny and let through" not in caplog.text


def test_the_audit_chain_still_verifies_with_would_deny_entries(kernel):
    kernel.monitor = True
    for _name, call, _kind, _target in CALLS:
        call(kernel)
    assert len(_entries(kernel, "agent_would_deny")) == len(CALLS)
    assert kernel.data_plane.verify_audit_integrity()
    counted = kernel.get_status()["kernel"]["audited_actions"]["agent_would_deny"]
    assert counted == len(CALLS)
    json.dumps(_entries(kernel, "agent_would_deny"))  # plain data


def test_a_task_for_no_registered_agent_is_not_run_and_in_monitor_mode_is_recorded(
    kernel,
):
    with pytest.raises(PermissionDeniedError, match="no registered agent"):
        kernel._permit("run", "no-such-agent")
    kernel.monitor = True
    kernel._permit("run", "no-such-agent")  # not refused
    (would,) = _entries(kernel, "agent_would_deny")
    assert would["actor"] == "kernel" and would["resource"] == "run"
    assert would["details"] == {"target": "no-such-agent", "reason": "unknown agent"}


def test_the_start_counts_the_agents_that_are_registered_and_those_with_a_manifest(
    site, monkeypatch
):
    monkeypatch.setenv(AGENT_ENFORCEMENT_ENV, "monitor")
    kernel = NSBOSKernel()
    for name in ("CEO", "Worker", "Idle", "Stray"):
        kernel.register_agent(name, "core")  # Stray has no manifest
    kernel.start()
    kernel.stop()
    (started,) = _entries(kernel, "kernel_started")
    registered = started["details"]["agents"]
    sponsored = started["details"]["agents_sponsored"]
    # CEO, Worker and Idle are sponsored; Stray registered under monitor mode
    # has no manifest and is refused once enforcement is on.
    assert sponsored == 3 and registered > sponsored
    status = kernel.get_status()["agents"]
    assert (status["agents"], status["sponsored"]) == (registered, sponsored)


def test_under_enforcement_the_registered_agents_are_those_with_a_manifest(kernel):
    kernel.start()
    kernel.stop()
    (started,) = _entries(kernel, "kernel_started")
    assert started["details"]["agents"] == started["details"]["agents_sponsored"] == 3


def test_an_agent_whose_manifest_stops_checking_is_not_counted_as_sponsored(
    kernel, site
):
    store, _env = site
    assert kernel.get_status()["agents"]["sponsored"] == 3
    from core.kernel.data_plane.agent_manifest import manifest_path

    manifest_path(store, "Idle").unlink()
    assert kernel.get_status()["agents"]["sponsored"] == 2


def test_the_start_banner_says_how_many_registered_agents_have_a_manifest():
    source = Path(kernel_mod.__file__).read_text()
    assert "registered, " in source and "with a manifest that checks" in source


def test_the_audit_page_says_what_the_two_agent_counts_are():
    page = " ".join(
        (Path(kernel_mod.__file__).parent.parent.parent / "docs" / "AUDIT_LOG.md")
        .read_text()
        .split()
    )
    assert (
        "`agents` is how many agents are registered and `agents_sponsored` how many of them have a manifest that checks at the start"
        in page
    )
