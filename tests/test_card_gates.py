"""The card's tries left are read before any PIN the command line presents
(docs/PIV_CAC.md): the gate, `changes sign`, `confirm` and the three emergency
exits. The state a card reports is scripted; the PIN goes to a SoftHSM token."""

import pytest

from core.kernel.data_plane import card_checks as cc
from core.kernel.data_plane import keys_cli
from core.kernel.data_plane.operator_auth import CardAuthenticator
from tests.change_site import CERT_A, Site, setop


class Scripted:
    def __init__(self, state):
        self.state = state

    def __call__(self, module, token):
        return self

    def inspect(self):
        return self.state


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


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


def on(site):
    """A console version with the console on."""
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    site.applied(
        "alice", "console.session", *setop("/console/banner", "Authorized use only")
    )
    site.applied(
        "alice",
        "console.access",
        *setop("/console/server_cert_sha256", CERT_A),
        *setop("/console/enabled", True),
    )


def reactivate(site, user="bob"):
    argv = ["reactivate", "--user", user, "--pin-file", str(site.tmp_path / "pin")]
    return keys_cli.cli(argv, site.env("alice"))


# -- the gate ---------------------------------------------------------------------


def test_the_gate_sends_the_pin_when_the_tries_are_not_known(site, logins, capsys):
    assert reactivate(site) == 0
    assert len(logins) == 1
    assert "unknown" in capsys.readouterr().err


def test_the_gate_stops_before_the_pin_at_two_tries(site, logins, monkeypatch, capsys):
    script(monkeypatch, tries=2, total=3)
    assert reactivate(site) == 1
    assert logins == []
    assert "2 tries" in capsys.readouterr().err
    (refused,) = site.entries("operator_auth")
    assert refused["details"] == {"ok": False, "reason": "final try"}


def test_the_gate_stops_before_the_pin_on_a_blocked_card(
    site, logins, monkeypatch, capsys
):
    script(monkeypatch, flags=frozenset({"locked"}))
    assert reactivate(site) == 1
    assert logins == []
    (refused,) = site.entries("operator_auth")
    assert refused["details"]["reason"] == "locked"


def test_the_gate_goes_on_with_three_tries_of_three(site, logins, monkeypatch, capsys):
    script(monkeypatch, tries=3, total=3)
    assert reactivate(site) == 0
    assert len(logins) == 1
    assert "warning" not in capsys.readouterr().err


def swap_at_the_prompt(monkeypatch, key_id, prompt_start=""):
    """The card in the reader is replaced by the one with key_id while the PIN
    is asked for."""
    built = []
    real_from_env = CardAuthenticator.from_env.__func__
    real_read = keys_cli.read_passphrase

    def from_env(cls, *args, **kw):
        built.append(real_from_env(cls, *args, **kw))
        return built[-1]

    def read(*args, **kw):
        if kw.get("prompt", "").startswith(prompt_start):
            built[-1].key_id = key_id
        return real_read(*args, **kw)

    monkeypatch.setattr(CardAuthenticator, "from_env", classmethod(from_env))
    monkeypatch.setattr(keys_cli, "read_passphrase", read)


def test_the_gate_does_not_send_the_pin_to_a_card_swapped_at_the_prompt(
    site, logins, monkeypatch, capsys
):
    swap_at_the_prompt(monkeypatch, site.key_ids["bob"])
    assert reactivate(site) == 1
    assert logins == []
    assert "not the one that was checked" in capsys.readouterr().err
    (refused,) = site.entries("operator_auth")
    assert refused["details"] == {"ok": False, "reason": "card changed"}


def test_a_card_swapped_at_the_prompt_is_refused_by_authenticate_and_sign_named(
    site, logins
):
    auth = CardAuthenticator.from_env(site.store / "operators", site.env("alice"))
    _, other = CardAuthenticator.from_env(
        site.store / "operators", site.env("bob")
    ).certificate()
    from core.kernel.data_plane.operator_auth import OperatorAuthError

    with pytest.raises(OperatorAuthError) as caught:
        auth.authenticate("x", site.store, b"123456", expect=other)
    assert caught.value.reason == "card changed"
    with pytest.raises(OperatorAuthError) as caught:
        auth.sign_named(lambda *a: b"m", b"123456", expect=other)
    assert caught.value.reason == "card changed"
    assert logins == []
    _, mine = auth.certificate()
    assert auth.authenticate("x", site.store, b"123456", expect=mine)
    assert auth.sign_named(lambda *a: b"m", b"123456", expect=mine)
    assert len(logins) == 2


# -- the change commands ---------------------------------------------------------------


def test_changes_sign_stops_before_the_pin_on_a_last_try(site, logins, monkeypatch):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    script(monkeypatch, tries=1, total=3)
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "1 tries" in err
    assert logins == []
    assert site.entries("change_signed") == []
    (refused,) = site.entries("change_sign_refused")
    assert refused["details"]["reason"] == "final try"


def test_changes_sign_sends_the_pin_once_with_a_healthy_card(site, logins, monkeypatch):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    script(monkeypatch, tries=3, total=3)
    assert site.sign("alice", change)[0] == 0
    assert len(logins) == 1


def pending(site):
    """A change with a confirm timer, applied and waiting."""
    on(site)
    change = site.draft(
        "alice", "console.access", *setop("/console/server_cert_sha256", "b" * 64),
        extra=["--confirm-seconds", "600"],
    )  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    assert site.engine.apply(change)["confirm_until"]
    return change


def test_changes_confirm_stops_before_the_pin(site, logins, monkeypatch):
    change = pending(site)
    code = site.engine.confirm_code(change)
    logins.clear()
    script(monkeypatch, tries=0, total=3)
    assert site.confirm("alice", change, code)[0] == 1
    assert logins == []
    script(monkeypatch, tries=3, total=3)
    assert site.confirm("alice", change, code)[0] == 0
    assert len(logins) == 1


def test_changes_revert_stops_before_the_pin(site, logins, monkeypatch):
    change = pending(site)
    logins.clear()
    script(monkeypatch, tries=1, total=3)
    rc, _out, err = site.changes("alice", "revert", change, "PIN")
    assert rc == 1 and "1 tries" in err
    assert logins == []
    script(monkeypatch, tries=3, total=3)
    assert site.changes("alice", "revert", change, "PIN")[0] == 0
    assert len(logins) == 1


def test_changes_withdraw_stops_before_the_pin_unless_told_to_go_on(
    site, logins, monkeypatch
):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change)[0] == 0
    logins.clear()
    script(monkeypatch, tries=1, total=3)
    rc, _out, err = site.changes("alice", "withdraw", change, "PIN")
    assert rc == 1 and "final-try-ok" in err
    assert logins == []
    assert site.changes("alice", "withdraw", change, "--final-try-ok", "PIN")[0] == 0
    assert len(logins) == 1


def test_changes_abort_pending_stops_before_the_pin_unless_told_to_go_on(
    site, logins, monkeypatch
):
    pending(site)
    logins.clear()
    script(monkeypatch, tries=2, total=3)
    rc, _out, err = site.changes("alice", "abort-pending", "PIN")
    assert rc == 1 and "final-try-ok" in err
    assert logins == []
    assert site.changes("alice", "abort-pending", "--final-try-ok", "PIN")[0] == 0
    assert len(logins) == 1


def swap_after_the_pin_is_read(monkeypatch, key_id):
    """From the moment changes_cli reads the PIN, the card in the reader is the
    one with key_id."""
    from core.kernel.data_plane import changes_cli

    state = {"key": None}
    real_from_env = CardAuthenticator.from_env.__func__
    real_pin = changes_cli._pin

    def from_env(cls, *args, **kw):
        auth = real_from_env(cls, *args, **kw)
        if state["key"]:
            auth.key_id = state["key"]
        return auth

    def pin(*args, **kw):
        state["key"] = key_id
        return real_pin(*args, **kw)

    monkeypatch.setattr(CardAuthenticator, "from_env", classmethod(from_env))
    monkeypatch.setattr(changes_cli, "_pin", pin)


def test_changes_sign_does_not_send_the_pin_to_a_card_swapped_at_the_prompt(
    site, logins, monkeypatch
):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    swap_after_the_pin_is_read(monkeypatch, site.key_ids["bob"])
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "not the one that was checked" in err
    assert logins == []
    assert site.entries("change_signed") == []


def test_changes_confirm_does_not_send_the_pin_to_a_card_swapped_at_the_prompt(
    site, logins, monkeypatch
):
    change = pending(site)
    code = site.engine.confirm_code(change)
    logins.clear()
    swap_after_the_pin_is_read(monkeypatch, site.key_ids["bob"])
    rc, _out, err = site.confirm("alice", change, code)
    assert rc == 1 and "not the one that was checked" in err
    assert logins == []


def test_changes_withdraw_does_not_send_the_pin_to_a_card_swapped_at_the_prompt(
    site, logins, monkeypatch
):
    on(site)
    change = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", change)[0] == 0
    logins.clear()
    swap_after_the_pin_is_read(monkeypatch, site.key_ids["bob"])
    rc, _out, err = site.changes("alice", "withdraw", change, "PIN")
    assert rc == 1 and "not the one that was checked" in err
    assert logins == []


# -- the emergency exits -------------------------------------------------------------------


def test_an_exit_stops_on_a_last_try_unless_it_is_told_to_go_on(
    site, logins, monkeypatch
):
    on(site)
    logins.clear()
    script(monkeypatch, tries=1, total=3)
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 1 and "final-try-ok" in err
    assert logins == []
    rc, _out, err = site.console("alice", "disable", "--final-try-ok", "PIN")
    assert rc == 0, err
    assert len(logins) == 1  # one presentation
    assert "one presentation is sent" in err


def test_an_exit_never_sends_the_pin_to_a_blocked_card(site, logins, monkeypatch):
    on(site)
    logins.clear()
    script(monkeypatch, tries=0, total=3)
    rc, _out, err = site.console("alice", "disable", "--final-try-ok", "PIN")
    assert rc == 1 and "blocked" in err
    assert logins == []


def test_the_exit_reads_the_card_once(site, monkeypatch):
    on(site)
    reads = []

    def make(module, token):
        reads.append(1)
        return Scripted(cc.CardState(tries=3, total=3))(module, token)

    monkeypatch.setattr(cc, "make_inspector", make)
    assert site.console("alice", "disable", "PIN")[0] == 0
    assert reads == [1]


def test_changes_sign_refuses_a_signature_whose_signer_is_not_the_card_checked(
    site, logins, monkeypatch
):
    """After the signature the facts are compared with the card checked first,
    so a signer other than that card is not recorded."""
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    real = CardAuthenticator.sign_named

    def other_signer(self, *args, **kw):
        facts = real(self, *args, **kw)
        return {**facts, "fingerprint": "0" * 64}

    monkeypatch.setattr(CardAuthenticator, "sign_named", other_signer)
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "changed while the PIN was typed" in err
    assert site.entries("change_signed") == []
