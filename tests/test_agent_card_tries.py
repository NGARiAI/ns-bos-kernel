"""The card's tries left are read before the PIN of `agents resume`, `release`,
`approve` and `deny` and of `gateway keys mint`; `agents suspend` is an
emergency stop and sends the PIN without that read (docs/PIV_CAC.md). The
state a card reports is scripted; the PIN goes to a SoftHSM token."""

import json

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel.data_plane import agent_requests, agents_cli, gateway_cli
from core.kernel.data_plane import card_checks as cc
from core.kernel.data_plane.agent_manifest import check_agent, suspension
from core.kernel.data_plane.operator_auth import CardAuthenticator, identity_bytes

pytestmark = pytest.mark.sponsorship


class Scripted:
    def __init__(self, state):
        self.state = state

    def __call__(self, module, token):
        return self

    def inspect(self):
        return self.state


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """One named operator, jdoe, and one sponsored agent, CEO."""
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
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    monkeypatch.delenv("NGARI_FIPS", raising=False)
    (tmp_path / "pin").write_text("123456")
    (tmp_path / "pin").chmod(0o600)
    assert _agents(tmp_path, env, "sponsor", "CEO", "--type", "core") == 0
    return store, env


@pytest.fixture
def logins(monkeypatch):
    seen = []
    real = CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            seen.append(args)
        return real(self, work, *args, **kw)

    monkeypatch.setattr(CardAuthenticator, "_tool", counting)
    return seen


def script(monkeypatch, **state):
    monkeypatch.setattr(cc, "make_inspector", Scripted(cc.CardState(**state)))


def _agents(tmp_path, env, *argv):
    return agents_cli.cli([*argv, "--pin-file", str(tmp_path / "pin")], env)


def _entries(store, *actions):
    log = store / "audit" / "sovereign_audit.log"
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if e["action"] in actions]


def _request(store) -> str:
    rid = agent_requests.file_request(
        store, "CEO", "publish", "orders", check_agent(store, "CEO")["sha256"]
    )
    assert rid
    return rid


def _suspended(store, env, tmp_path, monkeypatch):
    """CEO suspended, then a card on its final try in the reader."""
    assert _agents(tmp_path, env, "suspend", "CEO") == 0
    script(monkeypatch, tries=1, total=3)


def _gateway(tmp_path, env, *more):
    return gateway_cli.cli(
        ["keys", "mint", "CEO", "--uid", "1000", "--out", str(tmp_path / "ceo.key"),
         "--pin-file", str(tmp_path / "pin"), *more], env,
    )  # fmt: skip


# -- the commands that read the tries first --------------------------------------------


def test_resume_stops_before_the_pin_unless_told_to_go_on(
    site, tmp_path, logins, monkeypatch, capsys
):
    store, env = site
    _suspended(store, env, tmp_path, monkeypatch)
    logins.clear()
    assert _agents(tmp_path, env, "resume", "CEO") == 1
    err = capsys.readouterr().err
    assert "1 tries" in err and "final-try-ok" in err
    assert logins == [] and suspension(store, "CEO") is not None
    assert _entries(store, "agent_resume_refused")[-1]["details"] == {
        "reason": "final try"
    }
    assert _agents(tmp_path, env, "resume", "CEO", "--final-try-ok") == 0
    assert len(logins) == 1 and suspension(store, "CEO") is None


def test_approve_and_deny_stop_before_the_pin_unless_told_to_go_on(
    site, tmp_path, logins, monkeypatch, capsys
):
    store, env = site
    rid = _request(store)
    script(monkeypatch, tries=2, total=3)
    for command in ("approve", "deny"):
        assert _agents(tmp_path, env, command, rid) == 1
        assert "final-try-ok" in capsys.readouterr().err
    assert logins == []
    assert [e["details"] for e in _entries(store, "agent_approval_refused")] == [
        {"reason": "final try"}
    ] * 2
    assert agent_requests.open_grants(store) == []
    assert _agents(tmp_path, env, "deny", rid, "--final-try-ok") == 0
    assert len(logins) == 1


def test_mint_stops_before_the_pin_unless_told_to_go_on(
    site, tmp_path, logins, monkeypatch, capsys
):
    store, env = site
    script(monkeypatch, tries=1, total=3)
    assert _gateway(tmp_path, env) == 1
    assert "final-try-ok" in capsys.readouterr().err
    assert logins == [] and not (tmp_path / "ceo.key").exists()
    assert _entries(store, "gateway_key_mint_refused")[-1]["details"] == {
        "reason": "final try"
    }
    assert _gateway(tmp_path, env, "--final-try-ok") == 0
    assert len(logins) == 1 and (tmp_path / "ceo.key").exists()


@pytest.mark.parametrize("command", ["resume", "approve", "mint"])
def test_a_blocked_card_is_never_sent_the_pin_even_when_told_to_go_on(
    site, tmp_path, logins, monkeypatch, command
):
    store, env = site
    rid = _request(store)
    if command == "resume":
        assert _agents(tmp_path, env, "suspend", "CEO") == 0
    script(monkeypatch, tries=0, total=3)
    logins.clear()
    if command == "mint":
        assert _gateway(tmp_path, env, "--final-try-ok") == 1
        assert not (tmp_path / "ceo.key").exists()
    else:
        argv = ["resume", "CEO"] if command == "resume" else ["approve", rid]
        assert _agents(tmp_path, env, *argv, "--final-try-ok") == 1
    assert logins == []


def test_a_card_with_tries_to_spare_is_sent_the_pin(
    site, tmp_path, logins, monkeypatch
):
    _store, env = site
    assert _agents(tmp_path, env, "suspend", "CEO") == 0
    script(monkeypatch, tries=3, total=3)
    logins.clear()
    assert _agents(tmp_path, env, "resume", "CEO") == 0
    assert len(logins) == 1


def test_a_card_whose_tries_are_unknown_is_warned_of_and_sent_the_pin(
    site, tmp_path, logins, capsys
):
    _store, env = site
    assert _agents(tmp_path, env, "suspend", "CEO") == 0
    capsys.readouterr()
    logins.clear()
    assert _agents(tmp_path, env, "resume", "CEO") == 0
    assert "the tries left on this card are unknown" in capsys.readouterr().err
    assert len(logins) == 1


# -- the stop that is not held back ---------------------------------------------------


def test_suspend_sends_the_pin_to_a_card_on_its_final_try(
    site, tmp_path, logins, monkeypatch
):
    store, env = site
    script(monkeypatch, tries=1, total=3)
    logins.clear()
    assert _agents(tmp_path, env, "suspend", "CEO") == 0
    assert len(logins) == 1 and suspension(store, "CEO") is not None
