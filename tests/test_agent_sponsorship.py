"""Registration needs a sponsor (docs/AGENT_IDENTITY.md): the kernel
registers an agent only when its manifest checks, unless unsponsored agents
are allowed, and every registration records who answers for the agent."""

import json
import logging

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

import core.kernel as kernel_mod
from core.kernel import NSBOSKernel, UnsponsoredAgentError, allow_unsponsored_agents
from core.kernel.agent_runtime import AgentConfig, AgentRuntime
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.agent_manifest import manifest_path, manifest_sha256
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship
ALLOW = "NGARI_ALLOW_UNSPONSORED_AGENTS"


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """A data directory with one named operator, jdoe, whose card is the
    soft card, and the environment a kernel and the agents command need."""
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
    return store, env


def _sponsor(tmp_path, env, agent="CEO", agent_type="strategic"):
    pin_file = tmp_path / "pin"
    pin_file.write_text("123456")
    pin_file.chmod(0o600)
    args = ["sponsor", agent, "--type", agent_type, "--pin-file", str(pin_file)]
    assert agents_cli.cli(args, env) == 0


def _entries(kernel, action):
    return [e for e in kernel.data_plane.get_audit_log(10**6) if e["action"] == action]


# -- refused by default ----------------------------------------------------------------


def test_an_agent_with_no_manifest_is_refused_registers_nothing_and_is_recorded(site):
    store, _env = site
    kernel = NSBOSKernel()
    with pytest.raises(UnsponsoredAgentError) as caught:
        kernel.register_agent("CEO", "strategic", "a description")
    message = str(caught.value)
    assert "agent 'CEO' is not registered (missing)" in message
    assert str(store) not in message  # the reason, never a path
    assert "agents sponsor" in message and f"{ALLOW}=1" in message
    assert isinstance(caught.value, PermissionError)
    assert kernel.agent_runtime.registry.list_agents() == []
    registry = store.parent / "agents" / "registry" / "registry.json"
    assert not registry.exists() or "CEO" not in registry.read_text()
    assert _entries(kernel, "agent_registered") == []
    assert kernel.network_sync.get_twin_value("agent.CEO") is None
    (denied,) = _entries(kernel, "agent_denied")
    assert (denied["actor"], denied["resource"]) == ("kernel", "register")
    assert denied["details"] == {"target": "CEO", "reason": "missing"}


def test_the_runtime_the_kernel_built_refuses_it_too(site):
    kernel = NSBOSKernel()
    with pytest.raises(UnsponsoredAgentError):
        kernel.agent_runtime.register_agent(AgentConfig("CEO", "strategic"))
    with pytest.raises(UnsponsoredAgentError):
        kernel.agent_runtime.registry.register_agent(AgentConfig("CEO", "strategic"))
    assert kernel.agent_runtime.registry.list_agents() == []


@pytest.mark.parametrize("name", ["a b", "../CEO", "x" * 65])
def test_a_name_no_manifest_can_be_filed_under_is_refused(site, name):
    with pytest.raises(UnsponsoredAgentError, match="is not registered"):
        NSBOSKernel().register_agent(name, "strategic")


# -- sponsored -------------------------------------------------------------------------


def test_a_sponsored_agent_is_registered_and_the_entry_names_its_sponsor(
    site, tmp_path
):
    store, env = site
    _sponsor(tmp_path, env)
    kernel = NSBOSKernel()
    agent_id = kernel.register_agent("CEO", "strategic", "a description")
    (entry,) = _entries(kernel, "agent_registered")
    manifest = json.loads(manifest_path(store, "CEO").read_text())
    assert entry["resource"] == agent_id
    assert entry["details"] == {
        "name": "CEO",
        "type": "strategic",
        "outcome": "created",
        "sponsor": "jdoe",
        "manifest": manifest_sha256(manifest),
    }
    assert kernel.data_plane.verify_audit_integrity()


def test_a_changed_config_is_recorded_with_the_sponsor_again(site, tmp_path):
    _store, env = site
    _sponsor(tmp_path, env)
    kernel = NSBOSKernel()
    first = kernel.register_agent("CEO", "strategic", "one")
    assert kernel.register_agent("CEO", "strategic", "two") == first
    created, updated = _entries(kernel, "agent_registered")
    assert (created["details"]["outcome"], updated["details"]["outcome"]) == (
        "created", "updated",
    )  # fmt: skip
    assert updated["details"]["sponsor"] == "jdoe"
    assert updated["details"]["manifest"] == created["details"]["manifest"]


def test_a_manifest_for_another_agent_type_is_refused(site, tmp_path):
    _store, env = site
    _sponsor(tmp_path, env, agent_type="strategic")
    with pytest.raises(UnsponsoredAgentError, match=r"\(wrong type\)"):
        NSBOSKernel().register_agent("CEO", "sales")


def test_a_manifest_filed_for_one_agent_does_not_cover_another(site, tmp_path):
    _store, env = site
    _sponsor(tmp_path, env, agent="CEO")
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    with pytest.raises(UnsponsoredAgentError, match="agent 'CRO' is not registered"):
        kernel.register_agent("CRO", "strategic")


def test_an_agent_whose_sponsorship_ended_is_refused_when_it_registers_again(
    site, tmp_path
):
    store, env = site
    _sponsor(tmp_path, env)
    kernel = NSBOSKernel()
    agent_id = kernel.register_agent("CEO", "strategic", "one")
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    with pytest.raises(UnsponsoredAgentError, match=r"\(no sponsor role\)"):
        kernel.register_agent("CEO", "strategic", "two")
    kept = kernel.agent_runtime.registry.get_agent(agent_id)
    assert kept.config.description == "one"
    assert len(_entries(kernel, "agent_registered")) == 1


def test_a_damaged_operator_file_refuses_every_agent(site, tmp_path):
    store, env = site
    _sponsor(tmp_path, env)
    (store / "operators" / "stray.pem").write_bytes(b"not a certificate")
    with pytest.raises(UnsponsoredAgentError, match="is not registered"):
        NSBOSKernel().register_agent("CEO", "strategic")


# -- the setting -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "allowed"),
    [("1", True), (" 1 ", True), ("", False), ("0", False), ("true", False),
     ("yes", False), ("on", False), ("11", False)],
)  # fmt: skip
def test_only_1_allows_unsponsored_agents(value, allowed):
    assert allow_unsponsored_agents({ALLOW: value}) is allowed
    assert allow_unsponsored_agents({}) is False


def test_allowed_an_unsponsored_agent_is_registered_and_recorded_as_such(
    site, monkeypatch, caplog
):
    monkeypatch.setenv(ALLOW, "1")
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        kernel = NSBOSKernel()
    assert f"{ALLOW}=1: agents without a valid manifest are registered" in caplog.text
    agent_id = kernel.register_agent("CEO", "strategic")
    (entry,) = _entries(kernel, "agent_registered")
    assert entry["resource"] == agent_id
    assert entry["details"] == {
        "name": "CEO",
        "type": "strategic",
        "outcome": "created",
        "sponsor": None,
        "manifest": None,
        "unsponsored": "missing",
    }


def test_allowed_a_sponsored_agent_is_still_recorded_with_its_sponsor(
    site, tmp_path, monkeypatch
):
    _store, env = site
    _sponsor(tmp_path, env)
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    kernel.register_agent("CRO", "strategic")
    by_name = {
        e["details"]["name"]: e["details"] for e in _entries(kernel, "agent_registered")
    }
    assert by_name["CEO"]["sponsor"] == "jdoe" and "unsponsored" not in by_name["CEO"]
    assert (by_name["CRO"]["sponsor"], by_name["CRO"]["unsponsored"]) == (
        None,
        "missing",
    )


def test_allowed_an_agent_whose_name_no_manifest_can_have_is_registered(
    site, tmp_path, monkeypatch
):
    _store, env = site
    _sponsor(tmp_path, env)
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    kernel.register_agent("a b", "strategic")
    (entry,) = _entries(kernel, "agent_registered")
    assert entry["details"]["unsponsored"] == "malformed"


def test_allowed_an_agent_that_has_a_manifest_is_still_held_to_it(
    site, tmp_path, monkeypatch
):
    _store, env = site
    _sponsor(tmp_path, env)
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    with pytest.raises(UnsponsoredAgentError, match=r"\(wrong type\)"):
        kernel.register_agent("CEO", "sales")  # its manifest says strategic
    assert _entries(kernel, "agent_registered") == []


@pytest.mark.parametrize("value", [None, "1"])
def test_every_start_records_whether_unsponsored_agents_are_allowed(
    site, monkeypatch, value
):
    if value:
        monkeypatch.setenv(ALLOW, value)
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    (started,) = _entries(kernel, "kernel_started")
    assert started["details"]["unsponsored_agents_allowed"] is bool(value)


def test_without_the_setting_no_warning_is_logged(site, caplog):
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        NSBOSKernel()
    assert ALLOW not in caplog.text


# -- main() and a runtime built alone --------------------------------------------------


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


def test_main_starts_without_its_agents_and_says_which_were_refused(
    site, tmp_path, monkeypatch, caplog, capsys
):
    _store, env = site
    _sponsor(tmp_path, env, agent="CEO", agent_type="strategic")
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        _run_main(monkeypatch, tmp_path / "data")
    refused = [
        r.getMessage() for r in caplog.records if "is not registered" in r.getMessage()
    ]
    assert len(refused) == 5 and not any("'CEO'" in line for line in refused)
    assert "Registered agent: CEO" in caplog.text
    registry = json.loads(
        (tmp_path / "data" / "agents" / "registry" / "registry.json").read_text()
    )
    assert [a["config"]["name"] for a in registry.values()] == ["CEO"]


def test_a_runtime_built_outside_the_kernel_checks_nothing(tmp_path):
    runtime = AgentRuntime(str(tmp_path))
    assert runtime.register_agent(AgentConfig("CEO", "strategic"))
