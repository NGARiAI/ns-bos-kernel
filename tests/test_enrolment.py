"""Enrolling a card with `keys pin-operator` and `keys card-check --record`, on
a SoftHSM token standing in for a PIV card (docs/PIV_CAC.md). What a card says
of its tries and its factory values is scripted through a fake inspector;
nothing is sent to a reader."""

import json
import subprocess

import pytest
from cryptography.hazmat.primitives import hashes

from core.kernel.data_plane import card_checks as cc
from core.kernel.data_plane import keys_cli
from core.kernel.data_plane.operator_auth import CardAuthenticator, load_identities

GOOD_PIN = "482915"


@pytest.fixture
def card(soft_card):
    """The token with a PIN that is not a factory value."""
    subprocess.run(
        ["pkcs11-tool", "--module", soft_card.module, "--token-label", soft_card.token,
         "--login", "--pin", soft_card.pin, "--change-pin", "--new-pin", GOOD_PIN],
        capture_output=True, check=True,
    )  # fmt: skip
    soft_card.pin = GOOD_PIN
    return soft_card


@pytest.fixture
def store(tmp_path):
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    return store


def env_for(tmp_path, card, **extra):
    return {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": card.module,
        "NGARI_PKCS11_TOKEN": card.token,
        **extra,
    }


def secret(tmp_path, name, value):
    path = tmp_path / name
    path.write_text(value + "\n")
    path.chmod(0o600)
    return str(path)


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def entries(store, *actions):
    log = store / "audit" / "sovereign_audit.log"
    if not log.exists():
        return []
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if not actions or e["action"] in actions]


class Scripted:
    """Stands in for the inspector: reports the state it was given."""

    def __init__(self, state):
        self.state = state

    def __call__(self, module, token):
        return self

    def inspect(self):
        return self.state


def enrol(tmp_path, card, cert, *extra, pin=GOOD_PIN, user="jdoe", **env):
    path = tmp_path / "operator.pem"
    path.write_bytes(card.pem())
    argv = [
        "pin-operator", "--cert", str(path), "--user", user,
        "--card-pin-file", secret(tmp_path, "cardpin", pin), *extra,
    ]  # fmt: skip
    return keys_cli.cli(argv, env_for(tmp_path, card, **env))


# -- a card that passes -------------------------------------------------------------


def test_a_card_with_a_proved_pin_is_pinned_and_recorded(card, tmp_path, store, capsys):
    cert = card.issue()
    assert enrol(tmp_path, card, cert) == 0
    out = capsys.readouterr()
    assert "unknown" in out.err  # no reader: the tries left are not known
    assert GOOD_PIN not in out.out + out.err
    (entry,) = entries(store, "operator_pinned")
    details = dict(entry["details"])
    proof = details.pop("proof")
    assert details == {
        "name": "Test Operator",
        "fingerprint": fingerprint(cert),
        "possession": "checked",
        "factory_pin": "partly tested",
    }
    assert set(proof) == {"signed_at", "nonce", "node", "signature"}
    assert [i["user"] for i in load_identities(store / "operators").values()] == [
        "jdoe"
    ]
    assert entries(store, "operator_pin_refused") == []


def test_a_yubikey_whose_metadata_was_read_is_not_partly_tested(
    card, tmp_path, store, monkeypatch
):
    cert = card.issue()
    read = cc.CardState(
        model="yubikey", tries=3, total=3, pin_default=False, puk_default=False,
        mgmt_default=False,
    )  # fmt: skip
    monkeypatch.setattr(cc, "make_inspector", Scripted(read))
    assert enrol(tmp_path, card, cert) == 0
    (entry,) = entries(store, "operator_pinned")
    assert entry["details"]["factory_pin"] == "not accepted"


def test_a_yubikey_that_could_not_be_tied_to_the_token_is_not_enrolled(
    card, tmp_path, store, monkeypatch, capsys
):
    card.issue()
    unread = cc.CardState(model="yubikey", slot_problem=True)
    monkeypatch.setattr(cc, "make_inspector", Scripted(unread))
    assert enrol(tmp_path, card, None) == 1
    err = capsys.readouterr().err
    assert "could not be tied to the token" in err
    assert GOOD_PIN not in err
    assert entries(store, "operator_pinned") == []
    (refused,) = entries(store, "operator_pin_refused")
    assert refused["details"]["reason"] == "possession"
    assert not any(store.joinpath("operators").glob("*.json"))


def test_a_card_swapped_in_at_the_new_cards_pin_prompt_is_not_enrolled(
    card, tmp_path, store, monkeypatch, capsys
):
    from tests.test_card_gates import swap_at_the_prompt

    card.issue(key_id="02", cn="Other")
    cert = card.issue()  # the pem the command is given is this one
    logins = []
    real = CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            logins.append(args)
        return real(self, work, *args, **kw)

    monkeypatch.setattr(CardAuthenticator, "_tool", counting)
    swap_at_the_prompt(monkeypatch, "02")
    assert enrol(tmp_path, card, cert) == 1
    assert logins == []  # the other card was never sent the PIN
    assert "not the one that was checked" in capsys.readouterr().err
    assert entries(store, "operator_pinned") == []
    (refused,) = entries(store, "operator_pin_refused")
    assert refused["details"]["reason"] == "possession"


def test_the_card_that_signed_the_proof_must_be_the_one_given(
    card, tmp_path, store, monkeypatch, capsys
):
    cert = card.issue()
    real = CardAuthenticator.check

    def other(self, *args, **kw):
        facts = real(self, *args, **kw)
        return {**facts, "fingerprint": "f" * 64}

    monkeypatch.setattr(CardAuthenticator, "check", other)
    assert enrol(tmp_path, card, cert) == 1
    assert "not the one that was checked" in capsys.readouterr().err
    assert entries(store, "operator_pinned") == []


def test_a_yubikey_whose_metadata_could_not_be_read_is_not_enrolled(
    card, tmp_path, store, monkeypatch, capsys
):
    cert = card.issue()
    unread = cc.CardState(
        model="yubikey",
        metadata_failed=True,
        notes=["the YubiKey's metadata could not be read"],
    )
    monkeypatch.setattr(cc, "make_inspector", Scripted(unread))
    assert enrol(tmp_path, card, cert) == 1
    assert "metadata could not be read" in capsys.readouterr().err
    assert entries(store, "operator_pinned") == []


def test_what_could_not_be_read_of_a_card_is_said_at_an_enrolment(
    card, tmp_path, store, monkeypatch, capsys
):
    cert = card.issue()
    partial = cc.CardState(
        model="yubikey", tries=3, total=3, pin_default=False,
        notes=["the card did not answer the PIV applet's select"],
    )  # fmt: skip
    monkeypatch.setattr(cc, "make_inspector", Scripted(partial))
    assert enrol(tmp_path, card, cert) == 0
    assert "did not answer the PIV applet's select" in capsys.readouterr().err
    (entry,) = entries(store, "operator_pinned")
    assert entry["details"]["factory_pin"] == "partly tested"


def test_without_card_records_that_nothing_was_checked(card, tmp_path, store, capsys):
    cert = card.issue()
    path = tmp_path / "operator.pem"
    path.write_bytes(card.pem())
    argv = ["pin-operator", "--cert", str(path), "--user", "jdoe", "--without-card"]
    assert keys_cli.cli(argv, env_for(tmp_path, card)) == 0
    assert "not checked" in capsys.readouterr().err
    (entry,) = entries(store, "operator_pinned")
    assert entry["details"]["possession"] == "not checked"
    assert "factory_pin" not in entry["details"]
    assert fingerprint(cert) in load_identities(store / "operators")


# -- a card that is refused ----------------------------------------------------------------


def refused(store, reason):
    found = entries(store, "operator_pin_refused")
    assert [e["details"]["reason"] for e in found] == [reason]
    assert not (store / "operators").exists() or not [
        p for p in (store / "operators").iterdir()
    ]
    assert entries(store, "operator_pinned") == []


def test_a_proved_pin_that_is_a_factory_value_is_refused(
    soft_card, tmp_path, store, capsys
):
    cert = soft_card.issue()  # the token's PIN is 123456
    assert enrol(tmp_path, soft_card, cert, pin=soft_card.pin) == 1
    assert "factory value" in capsys.readouterr().err
    refused(store, "factory pin")


@pytest.mark.parametrize("pin", ["12345678", "00000000"])
def test_each_factory_value_is_refused(soft_card, tmp_path, store, pin):
    subprocess.run(
        ["pkcs11-tool", "--module", soft_card.module, "--token-label", soft_card.token,
         "--login", "--pin", soft_card.pin, "--change-pin", "--new-pin", pin],
        capture_output=True, check=True,
    )  # fmt: skip
    soft_card.pin = pin
    soft_card.issue()
    assert enrol(tmp_path, soft_card, None, pin=pin) == 1
    refused(store, "factory pin")


def test_a_wrong_pin_ends_the_command_after_one_presentation(
    card, tmp_path, store, monkeypatch, capsys
):
    card.issue()
    logins = []
    real = CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            logins.append(1)
        return real(self, work, *args, **kw)

    monkeypatch.setattr(CardAuthenticator, "_tool", counting)
    assert enrol(tmp_path, card, None, pin="999999") == 1
    assert logins == [1]
    refused(store, "possession")
    assert "999999" not in capsys.readouterr().err


def test_a_certificate_that_is_not_the_cards_is_refused_before_the_pin(
    card, tmp_path, store, monkeypatch
):
    card.issue()
    other = tmp_path / "other.pem"
    first = card.pem()
    card.issue(key_id="02", cn="Someone Else")
    other.write_bytes(card.pem())  # the certificate of a card that is not in
    (tmp_path / "operator.pem").write_bytes(first)
    logins = []
    real = CardAuthenticator._tool
    monkeypatch.setattr(
        CardAuthenticator, "_tool",
        lambda self, work, *a, **k: (logins.append(a) if "--login" in a else None, real(self, work, *a, **k))[1],
    )  # fmt: skip
    argv = ["pin-operator", "--cert", str(other), "--user", "jdoe",
            "--card-pin-file", secret(tmp_path, "cardpin", GOOD_PIN)]  # fmt: skip
    assert keys_cli.cli(argv, env_for(tmp_path, card)) == 1
    assert logins == []  # the PIN was never sent
    refused(store, "possession")


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        (cc.CardState(tries=0, total=3), "locked"),
        (cc.CardState(tries=1, total=3), "final try"),
        (cc.CardState(tries=2, total=3), "final try"),
        (cc.CardState(tries=4, total=5), "count low"),
        (cc.CardState(flags=frozenset({"locked"})), "locked"),
        (cc.CardState(flags=frozenset({"final try"})), "final try"),
        (cc.CardState(flags=frozenset({"count low"})), "count low"),
        (cc.CardState(pin_default=True), "factory pin"),
        (cc.CardState(pin_default=False, puk_default=True), "default puk"),
        (
            cc.CardState(pin_default=False, puk_default=False, mgmt_default=True),
            "default management key",
        ),
    ],
)
def test_what_the_card_says_before_the_pin_stops_the_enrolment_before_the_pin(
    card, tmp_path, store, monkeypatch, state, reason
):
    card.issue()
    monkeypatch.setattr(cc, "make_inspector", Scripted(state))
    logins = []
    real = CardAuthenticator._tool
    monkeypatch.setattr(
        CardAuthenticator, "_tool",
        lambda self, work, *a, **k: (logins.append(a) if "--login" in a else None, real(self, work, *a, **k))[1],
    )  # fmt: skip
    assert enrol(tmp_path, card, None) == 1
    assert logins == []
    refused(store, reason)


def test_count_low_ok_warns_and_goes_on(card, tmp_path, store, monkeypatch, capsys):
    cert = card.issue()
    low = cc.CardState(tries=4, total=5, pin_default=False, puk_default=False,
                       mgmt_default=False)  # fmt: skip
    monkeypatch.setattr(cc, "make_inspector", Scripted(low))
    assert enrol(tmp_path, card, cert) == 1
    capsys.readouterr()
    assert enrol(tmp_path, card, cert, "--count-low-ok", user="jdoe2") == 0
    assert "count is low" in capsys.readouterr().err
    assert len(entries(store, "operator_pinned")) == 1


def test_a_last_try_is_not_waived_at_enrolment(card, tmp_path, store, monkeypatch):
    card.issue()
    last = cc.CardState(tries=1, total=3)
    monkeypatch.setattr(cc, "make_inspector", Scripted(last))
    assert enrol(tmp_path, card, None, "--count-low-ok") == 1
    refused(store, "final try")


def test_the_pin_file_is_never_read_for_a_card_that_is_refused(
    card, tmp_path, store, monkeypatch
):
    card.issue()
    monkeypatch.setattr(cc, "make_inspector", Scripted(cc.CardState(tries=0, total=3)))
    path = tmp_path / "operator.pem"
    path.write_bytes(card.pem())
    argv = ["pin-operator", "--cert", str(path), "--user", "jdoe",
            "--card-pin-file", str(tmp_path / "nothing")]  # fmt: skip
    assert keys_cli.cli(argv, env_for(tmp_path, card)) == 1
    refused(store, "locked")


# -- card-check -------------------------------------------------------------------------------


def named(card, tmp_path, store):
    cert = card.issue()
    assert enrol(tmp_path, card, cert) == 0
    return cert


def check(tmp_path, card, *extra, pin=GOOD_PIN):
    argv = ["card-check", "--pin-file", secret(tmp_path, "pin", pin), *extra]
    return keys_cli.cli(argv, env_for(tmp_path, card))


def test_record_writes_what_was_checked_for_a_pinned_operator(
    card, tmp_path, store, capsys
):
    cert = named(card, tmp_path, store)
    capsys.readouterr()
    assert check(tmp_path, card, "--record") == 0
    out = capsys.readouterr().out
    assert "recorded for jdoe: possession checked." in out
    (entry,) = entries(store, "operator_card_checked")
    assert entry["actor"] == entry["resource"] == "jdoe"
    details = dict(entry["details"])
    proof = details.pop("proof")
    assert details == {
        "fingerprint": fingerprint(cert),
        "possession": "checked",
        "factory_pin": "partly tested",
    }
    assert set(proof) == {"signed_at", "nonce", "node", "signature"}


def test_record_needs_a_pinned_named_operator(card, tmp_path, store, capsys):
    card.issue()
    assert check(tmp_path, card, "--record") == 1
    assert "not a named operator" in capsys.readouterr().err
    assert entries(store, "operator_card_checked") == []


def test_record_refuses_a_factory_pin_and_writes_the_refusal(
    card, tmp_path, store, capsys
):
    named(card, tmp_path, store)
    subprocess.run(
        ["pkcs11-tool", "--module", card.module, "--token-label", card.token,
         "--login", "--pin", GOOD_PIN, "--change-pin", "--new-pin", "123456"],
        capture_output=True, check=True,
    )  # fmt: skip
    capsys.readouterr()
    assert check(tmp_path, card, "--record", pin="123456") == 1
    assert [e["details"]["reason"] for e in entries(store, "operator_pin_refused")] == [
        "factory pin"
    ]
    assert entries(store, "operator_card_checked") == []


def test_a_plain_check_reports_a_factory_pin_and_writes_nothing(
    soft_card, tmp_path, store, capsys
):
    soft_card.issue()
    assert check(tmp_path, soft_card, pin=soft_card.pin) == 0
    out = capsys.readouterr()
    assert "factory PIN: partly tested" in out.out
    assert "note: the card's PIN is a factory value" in out.out
    assert not (store / "audit").exists()


def test_a_plain_check_stops_at_a_low_count_unless_told_to_go_on(
    card, tmp_path, store, monkeypatch, capsys
):
    card.issue()
    monkeypatch.setattr(cc, "make_inspector", Scripted(cc.CardState(tries=4, total=5)))
    assert check(tmp_path, card) == 1
    assert "wrong PIN was entered" in capsys.readouterr().err
    assert check(tmp_path, card, "--count-low-ok") == 0


def test_a_plain_check_does_not_send_the_pin_to_a_blocked_card(
    card, tmp_path, monkeypatch, capsys
):
    card.issue()
    monkeypatch.setattr(cc, "make_inspector", Scripted(cc.CardState(tries=0, total=3)))
    assert check(tmp_path, card) == 1
    assert "blocked" in capsys.readouterr().err


def test_no_test_runs_the_hosts_reader_tool():
    import os
    import shutil

    tool = shutil.which("opensc-tool")
    assert tool is not None and "no-reader" in tool
    assert subprocess.run([tool, "--list-readers"], check=False).returncode == 1
    walk = (
        __import__("pathlib").Path(__file__).resolve().parent.parent
        / "scripts"
        / "walkthrough.py"
    ).read_text()
    assert '"no-reader"' in walk and "opensc-tool" in walk
    assert os.pathsep


def test_record_names_the_certificate_it_read_before_the_pin(
    card, tmp_path, store, monkeypatch, capsys
):
    named(card, tmp_path, store)
    capsys.readouterr()
    real = CardAuthenticator.certificate
    seen = []

    def swapped(self):
        cert, fp = real(self)
        seen.append(fp)
        return (cert, fp) if len(seen) == 1 else (cert, "f" * 64)

    monkeypatch.setattr(CardAuthenticator, "certificate", swapped)
    assert check(tmp_path, card, "--record") == 1
    assert [e["details"]["reason"] for e in entries(store, "operator_pin_refused")] == [
        "possession"
    ]
    assert entries(store, "operator_card_checked") == []


def test_the_certificate_file_is_not_read_again_after_the_card_check(
    card, tmp_path, store, monkeypatch
):
    cert = card.issue()
    path = tmp_path / "operator.pem"
    path.write_bytes(card.pem())
    real = keys_cli.check_card

    def then_swap(*args, **kwargs):
        done = real(*args, **kwargs)
        card.issue(key_id="02", cn="Someone Else")
        path.write_bytes(card.pem())  # the file now holds another certificate
        return done

    monkeypatch.setattr(keys_cli, "check_card", then_swap)
    argv = ["pin-operator", "--cert", str(path), "--user", "jdoe",
            "--card-pin-file", secret(tmp_path, "cardpin", GOOD_PIN)]  # fmt: skip
    assert keys_cli.cli(argv, env_for(tmp_path, card)) == 0
    assert fingerprint(cert) in load_identities(store / "operators")
    (pem,) = (store / "operators").glob("*.pem")
    assert fingerprint(cert) in {
        fingerprint(c)
        for c in [
            __import__("cryptography.x509", fromlist=["x"]).load_pem_x509_certificate(
                pem.read_bytes()
            )
        ]
    }
