"""The commands that pin an operator, record a card check, set roles and
reactivate an operator write their audit entries under the audit key
(docs/PIV_CAC.md, docs/AUDIT_LOG.md). They load the key the way `audit verify`
does before any PIN is asked, read the log under it, write the entry with a
MAC, load it again once when the running kernel rotated it meanwhile, and
refuse when a store that has a key cannot give it. A store with no key at all
gets the entry with none. Every card is a SoftHSM token."""

import base64
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from core.kernel.data_plane import (
    SovereignDataPlane,
    _entry_mac,
    append_audit,
    audit_cli,
    check_audit_chain,
    keys_cli,
    passphrase,
    pinning,
    recovery,
)
from core.kernel.data_plane.operator_auth import identity_bytes, load_identities

GOOD_PIN = "482915"
STORE_PASS = b"a store passphrase"
BUNDLE_PASS = b"correct horse battery"


@pytest.fixture(autouse=True)
def quicker(monkeypatch):
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    for name in (
        "NGARI_OPERATOR_AUTH",
        "NGARI_KEY_PROVIDER",
        "NGARI_PASSPHRASE_FILE",
        "NGARI_OPERATOR_IDLE_DAYS",
    ):
        monkeypatch.delenv(name, raising=False)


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


def _secret(tmp_path, name, value):
    path = tmp_path / name
    path.write_bytes(value if isinstance(value, bytes) else value.encode())
    path.chmod(0o600)
    return str(path)


def _cert(cn="Jane Q. Doe"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.now(timezone.utc) - timedelta(days=1)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )


def _fp(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def _cert_file(tmp_path, cert, name="cert.pem"):
    path = tmp_path / name
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


def _log(store):
    return store / "audit" / "sovereign_audit.log"


def _entries(store, *actions):
    log = _log(store)
    if not log.exists():
        return []
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if not actions or e["action"] in actions]


def _name(store, user, cert):
    operators = store / "operators"
    operators.mkdir(parents=True, exist_ok=True)
    (operators / f"{user}.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    (operators / f"{user}.json").write_bytes(identity_bytes(user, user, _fp(cert)))


# -- a store on the file provider, started once ----------------------------------------


@pytest.fixture
def site(tmp_path, monkeypatch):
    """(store, env): a store with a master key and the kernel's own keyed
    entries in its log."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store))
    return store, {"NGARI_DATA_DIR": str(tmp_path / "data")}


def _key(store, env):
    return audit_cli._mac_key(store, env)


def _keyed(store, env, entry):
    """Whether entry's MAC checks under the store's audit key."""
    return entry.get("mac") == _entry_mac(_key(store, env), entry)


def _pin(tmp_path, env, cert, user="jdoe", *extra):
    return keys_cli.cli(
        ["pin-operator", "--without-card", "--cert", _cert_file(tmp_path, cert),
         "--user", user, *extra],
        env,
    )  # fmt: skip


def _verified(store, env):
    assert audit_cli.cli(["verify"], env) == 0
    assert check_audit_chain(_log(store), _key(store, env)) is None


def test_pin_operator_writes_operator_pinned_under_the_audit_key(site, tmp_path):
    store, env = site
    cert = _cert()
    assert _pin(tmp_path, env, cert) == 0
    (entry,) = _entries(store, "operator_pinned")
    assert entry["details"]["fingerprint"] == _fp(cert)
    assert _keyed(store, env, entry)
    _verified(store, env)
    # the kernel's own, keyed reader sees the pin and its possession word
    view = pinning.View(store, mac_key=_key(store, env))
    assert view.pins == {("jdoe", _fp(cert)): view.pins[("jdoe", _fp(cert))]}
    assert view.possession == {("jdoe", _fp(cert)): False}


def test_card_check_record_writes_operator_card_checked_under_the_audit_key(
    site, card, tmp_path, capsys
):
    store, env = site
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    key = _key(store, env)
    assert pinning.pinning_check(store, "jdoe", _fp(cert), key) == "pinning"
    env = {
        **env,
        "NGARI_PKCS11_MODULE": card.module,
        "NGARI_PKCS11_TOKEN": card.token,
    }
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 0
    (entry,) = _entries(store, "operator_card_checked")
    assert (entry["actor"], entry["resource"]) == ("jdoe", "jdoe")
    assert entry["details"]["possession"] == "checked"
    assert _keyed(store, env, entry)
    # the kernel's keyed check counts the entry the command wrote
    assert pinning.pinning_check(store, "jdoe", _fp(cert), key) is None
    _verified(store, env)
    out = capsys.readouterr()
    assert GOOD_PIN not in out.out + out.err + _log(store).read_text()


def test_card_check_without_record_loads_no_key_and_writes_nothing(
    site, card, tmp_path, monkeypatch
):
    store, env = site
    card.issue()
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip

    def refuse(*args, **kwargs):
        raise AssertionError("the key was loaded")

    monkeypatch.setattr(keys_cli, "command_key", refuse)
    before = _log(store).read_bytes()
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--pin-file", pin], env) == 0
    assert _log(store).read_bytes() == before


def test_set_roles_writes_roles_changed_under_the_audit_key(site, tmp_path):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    args = ["set-roles", "--user", "jdoe", "--roles", "admin"]
    assert keys_cli.cli(args, env) == 0
    (entry,) = _entries(store, "roles_changed")
    assert entry["details"] == {"from": [], "to": ["admin"]}
    assert _keyed(store, env, entry)
    _verified(store, env)
    view = pinning.View(store, mac_key=_key(store, env))
    assert view.admin_since("jdoe") is not None


def _set(store, env, user, roles):
    """keys set-roles as a library call: the command line asks for a card
    once roles exist."""
    entries = keys_cli.CommandEntries.load(store, env)
    return keys_cli.set_roles(store, user, roles, entries=entries)


def _two_admins(store, env, tmp_path):
    from core.kernel.data_plane.roles import roles_bytes

    assert _pin(tmp_path, env, _cert("A"), "jdoe") == 0
    assert _pin(tmp_path, env, _cert("B"), "kate") == 0
    for user in ("jdoe", "kate"):
        _set(store, env, user, "admin")
    return roles_bytes


def test_set_roles_brings_the_log_to_a_roles_file_edited_by_hand(site, tmp_path):
    store, env = site
    roles_bytes = _two_admins(store, env, tmp_path)
    _set(store, env, "kate", "author")  # an earlier word, which is not the last
    _set(store, env, "kate", "admin,author")
    (store / "roles.json").write_bytes(
        roles_bytes({"jdoe": ["admin"], "kate": ["author"]})  # admin removed by hand
    )
    key = _key(store, env)
    assert pinning.View(store, mac_key=key).admin_since("kate") is not None
    _set(store, env, "kate", "author")
    last = _entries(store, "roles_changed")[-1]
    assert (last["resource"], last["details"]) == (
        "kate",
        {"from": ["admin", "author"], "to": ["author"]},
    )
    assert _keyed(store, env, last)
    assert pinning.View(store, mac_key=key).admin_since("kate") is None
    _verified(store, env)
    again = len(_entries(store, "roles_changed"))
    _set(store, env, "kate", "author")
    assert len(_entries(store, "roles_changed")) == again  # nothing left to bring


def test_set_roles_that_agree_with_the_log_write_nothing(site, tmp_path):
    store, env = site
    _two_admins(store, env, tmp_path)
    before = _log(store).read_bytes()
    _set(store, env, "kate", "admin")
    assert _log(store).read_bytes() == before


def test_a_user_the_log_never_names_is_not_brought_to_the_log(site, tmp_path):
    from core.kernel.data_plane.roles import roles_bytes

    store, env = site
    for user, name in (("jdoe", "A"), ("kate", "B"), ("lena", "C")):
        assert _pin(tmp_path, env, _cert(name), user) == 0
    for user in ("jdoe", "kate"):
        _set(store, env, user, "admin")
    (store / "roles.json").write_bytes(
        roles_bytes({"jdoe": ["admin"], "kate": ["admin"], "lena": ["admin"]})
    )
    before = _log(store).read_bytes()
    lines = _set(store, env, "lena", "admin")
    assert lines == ["lena already has admin. Nothing changed."]
    assert _log(store).read_bytes() == before


def test_a_hand_added_admin_is_not_brought_to_the_log_without_its_grant(site, tmp_path):
    from core.kernel.data_plane import _last_entry, _write_entry

    store, env = site
    roles_bytes = _two_admins(store, env, tmp_path)
    _set(store, env, "kate", "none")
    with open(_log(store), "a+b") as f:  # a console version exists
        prev = _last_entry(f)[1]
        _write_entry(
            f, prev, "change_applied", "kernel", "console",
            {"to_version": 1, "from_version": 0, "version_sha256": "c" * 64},
            _key(store, env),
        )  # fmt: skip
    (store / "roles.json").write_bytes(
        roles_bytes({"jdoe": ["admin"], "kate": ["admin"]})
    )
    before = _log(store).read_bytes()
    with pytest.raises(keys_cli.MigrationError, match="two admins"):
        _set(store, env, "kate", "admin")
    assert _log(store).read_bytes() == before
    view = pinning.View(store, mac_key=_key(store, env))
    assert view.admin_since("kate") is None


def test_reactivate_writes_operator_reactivated_under_the_audit_key(site, tmp_path):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 0
    (entry,) = _entries(store, "operator_reactivated")
    assert entry["resource"] == "jdoe" and entry["details"] == {}
    assert _keyed(store, env, entry)
    _verified(store, env)


def test_every_entry_of_the_four_commands_is_keyed_in_one_log(site, card, tmp_path):
    store, env = site
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 0
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    for entry in _entries(store):
        assert "mac" in entry, entry["action"]
    _verified(store, env)


# -- a store that has no key ------------------------------------------------------------


@pytest.fixture
def bare(tmp_path, monkeypatch):
    """(store, env): a data directory the kernel has never started on."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    store = tmp_path / "data" / "sovereign"
    store.mkdir(parents=True)
    return store, {"NGARI_DATA_DIR": str(tmp_path / "data")}


def test_a_store_with_no_key_gets_a_keyless_first_pin_and_no_key(bare, tmp_path):
    store, env = bare
    cert = _cert()
    assert _pin(tmp_path, env, cert) == 0
    (entry,) = _entries(store)
    assert entry["action"] == "operator_pinned" and "mac" not in entry
    assert list((store / "keys").glob("*")) == []  # nothing made a key
    # the roles and the reactivation of that first operator are keyless too
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 0
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    assert [e["action"] for e in _entries(store)] == [
        "operator_pinned", "operator_reactivated", "roles_changed",
    ]  # fmt: skip
    assert all("mac" not in e for e in _entries(store))
    assert list((store / "keys").glob("*")) == []


def test_a_card_check_on_a_store_with_no_key_is_keyless(bare, card, tmp_path):
    store, env = bare
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 0
    (entry,) = _entries(store, "operator_card_checked")
    assert "mac" not in entry
    assert list((store / "keys").glob("*")) == []


# -- a store whose key cannot be used ---------------------------------------------------


def _no_pin_asked(monkeypatch):
    """Anything that would ask for a PIN, check a card or write a file fails
    the test."""

    def asked(*args, **kwargs):
        raise AssertionError("a PIN was asked for")

    for name in ("operator_gate", "check_card", "read_passphrase", "sign_pinning"):
        monkeypatch.setattr(keys_cli, name, asked)


def _four(tmp_path, cert, card):
    """The four commands, each as the argument vector and environment extras."""
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    return {
        "pin-operator": ["pin-operator", "--cert", _cert_file(tmp_path, cert),
                         "--user", "jdoe", "--card-pin-file", pin],
        "card-check": ["card-check", "--record", "--pin-file", pin],
        "set-roles": ["set-roles", "--user", "jdoe", "--roles", "admin"],
        "reactivate": ["reactivate", "--user", "jdoe"],
    }  # fmt: skip


def _unloadable(site):
    """The store has keyed lines, and the key file is gone."""
    store, env = site
    (store / "keys" / "master.key").unlink()
    return store, env


@pytest.mark.parametrize(
    "command", ["pin-operator", "card-check", "set-roles", "reactivate"]
)
def test_a_store_with_keyed_lines_and_no_loadable_key_refuses_before_any_pin(
    command, site, card, tmp_path, monkeypatch, capsys
):
    store, env = site
    cert = card.issue()
    _name(store, "jdoe", cert)
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip
    argv = _four(tmp_path, cert, card)[command]
    if command == "pin-operator":
        (store / "operators" / "jdoe.json").unlink()
        (store / "operators" / "jdoe.pem").unlink()
    store, env = _unloadable((store, env))
    _no_pin_asked(monkeypatch)
    before = _log(store).read_bytes()
    capsys.readouterr()
    assert keys_cli.cli(argv, env) == 1
    err = capsys.readouterr().err
    assert f"{command}: the audit key cannot be loaded" in err
    assert "NGARI_KEY_PROVIDER" in err and "Nothing was changed" in err
    assert not (store / "keys" / "master.key").exists()  # no key was made
    assert not (store / "roles.json").exists()
    if command == "pin-operator":
        assert not (store / "operators" / "jdoe.json").exists()
    # at most a refusal, with no MAC; no entry of the command
    after = _log(store).read_bytes()[len(before) :]
    for line in after.splitlines():
        written = json.loads(line)
        assert written["action"] == "operator_pin_refused" and "mac" not in written
        assert written["details"]["reason"] == "audit key"
    assert command in ("pin-operator", "card-check") or after == b""


@pytest.mark.parametrize(
    "name",
    [
        "master.key",
        "master.key.sealed",
        "keystore.json",
        "keystore.json.first",
        "kek.sealed",
        "kek.passphrase.json",
    ],
)
def test_a_key_file_with_no_keyed_lines_still_needs_the_key(name, bare, tmp_path):
    store, env = bare
    (store / "keys").mkdir()
    (store / "keys" / name).write_bytes(b"x")
    assert _pin(tmp_path, env, _cert()) == 1
    assert not (store / "operators").exists() or not list(
        (store / "operators").iterdir()
    )
    assert [e["action"] for e in _entries(store)] == ["operator_pin_refused"]


def test_a_keyed_line_with_no_key_file_still_needs_the_key(bare, tmp_path):
    store, env = bare
    log = _log(store)
    log.parent.mkdir()
    log.write_text(
        json.dumps({"timestamp": "2026-01-01T00:00:00+00:00", "action": "x",
                    "actor": "x", "resource": "x", "details": {},
                    "prev_hash": "0" * 64, "mac": "1" * 64, "hash": "2" * 64}) + "\n"
    )  # fmt: skip
    assert _pin(tmp_path, env, _cert()) == 1
    assert not (store / "operators").exists() or not list(
        (store / "operators").iterdir()
    )


def test_a_dangling_key_file_is_a_key_file(bare, tmp_path):
    store, env = bare
    (store / "keys").mkdir()
    (store / "keys" / "master.key").symlink_to(tmp_path / "nowhere")
    assert _pin(tmp_path, env, _cert()) == 1


def test_a_key_that_does_not_check_the_last_keyed_entry_is_refused(
    site, card, tmp_path, capsys
):
    from cryptography.fernet import Fernet

    store, env = site
    cert = _cert()
    _name(store, "jdoe", cert)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    before = _log(store).read_bytes()
    for argv in (
        ["set-roles", "--user", "jdoe", "--roles", "admin"],
        ["reactivate", "--user", "jdoe"],
    ):
        assert keys_cli.cli(argv, env) == 1
        err = capsys.readouterr().err
        assert "does not check under the store's audit key" in err
        assert "damaged or forged" in err and "audit verify" in err
        assert "Nothing was changed" in err
    assert _log(store).read_bytes() == before
    assert not (store / "roles.json").exists()
    # a pin is refused the same way, and the refusal is recorded without a MAC
    other = _cert("Other Person")
    assert _pin(tmp_path, env, other, "jroe") == 1
    (refused,) = _entries(store, "operator_pin_refused")
    assert refused["details"]["reason"] == "other audit key" and "mac" not in refused
    assert not (store / "operators" / "jroe.json").exists()


def test_refusals_stay_keyless_when_the_key_cannot_be_loaded(
    site, card, tmp_path, monkeypatch
):
    store, env = site
    cert = card.issue()
    _name(store, "jdoe", cert)
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip
    _unloadable((store, env))
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 1
    (refused,) = _entries(store, "operator_pin_refused")
    assert refused["details"] == {"reason": "audit key", "fingerprint": _fp(cert)}
    assert refused["resource"] == "jdoe" and "mac" not in refused


def test_no_key_material_reaches_output_entries_or_errors(
    site, card, tmp_path, capsys, monkeypatch
):
    store, env = site
    secrets = [
        (store / "keys" / "master.key").read_bytes(),
        bytes(_key(store, env)),
        bytes(_key(store, env)).hex().encode(),
        base64.urlsafe_b64encode(bytes(_key(store, env))),
    ]
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 0
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    shown = capsys.readouterr()
    (store / "keys" / "master.key").rename(tmp_path / "held")
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 1
    shown_err = capsys.readouterr()
    assert "the audit key cannot be loaded" in shown_err.err
    text = (shown.out + shown.err + shown_err.out + shown_err.err).encode()
    text += _log(store).read_bytes()
    for secret in secrets:
        assert secret not in text


# -- what the commands read -------------------------------------------------------------


FIRST = {"to_version": 1, "from_version": 0, "version_sha256": "c" * 64}


def test_pin_operator_reads_console_exists_under_the_key(site, tmp_path, capsys):
    store, env = site
    key = _key(store, env)
    forged = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "change_applied",
        "actor": "x", "resource": "r", "details": FIRST, "prev_hash": "0" * 64,
        "mac": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    with open(_log(store), "a") as f:
        f.write(json.dumps(forged) + "\n")
    # a keyed line after it, as the kernel's next entry would be
    append_audit(_log(store), "operator_auth", "x", "keys test", {"ok": True}, key)
    assert pinning.console_exists(store) is True  # a keyless read believes the line
    assert pinning.console_exists(store, key) is False
    assert _pin(tmp_path, env, _cert()) == 0  # so one admin is enough
    assert [e["details"]["name"] for e in _entries(store, "operator_pinned")] == [
        "Jane Q. Doe"
    ]


def test_set_roles_reads_console_exists_under_the_key(site, tmp_path):
    store, env = site
    key = _key(store, env)
    cert = _cert()
    _name(store, "jdoe", cert)
    forged = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "change_applied",
        "actor": "x", "resource": "r", "details": FIRST, "prev_hash": "0" * 64,
        "mac": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    with open(_log(store), "a") as f:
        f.write(json.dumps(forged) + "\n")
    append_audit(_log(store), "operator_auth", "x", "keys test", {"ok": True}, key)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0


@pytest.mark.legacy_proofs
def test_a_forged_mac_field_possession_does_not_count_for_the_commands_read(site, card):
    store, env = site
    key = _key(store, env)
    cert = card.issue()
    fp = _fp(cert)
    forged = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "operator_card_checked",
        "actor": "jdoe", "resource": "jdoe",
        "details": {"fingerprint": fp, "possession": "checked"},
        "prev_hash": "0" * 64, "mac": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    with open(_log(store), "a") as f:
        f.write(json.dumps(forged) + "\n")
    append_audit(_log(store), "operator_auth", "x", "keys test", {"ok": True}, key)
    seen = {"user": "jdoe", "fingerprint": fp}
    assert keys_cli._possession_recorded(store, seen) is True  # a keyless read
    assert keys_cli._possession_recorded(store, seen, key) is False


# -- a key replaced between its load and the entry --------------------------------------


@pytest.fixture
def kept(tmp_path, monkeypatch):
    """(store, env): a passphrase store with a keystore, five records and a
    recovery bundle, as a rotation needs."""
    secret = _secret(tmp_path, "store.pass", STORE_PASS)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_KEY_PROVIDER": "passphrase",
           "NGARI_PASSPHRASE_FILE": secret}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("record0", {"n": 0})
    keys_cli.export_recovery(store, env, tmp_path / "bundle.json", BUNDLE_PASS)
    return store, env, plane


def _rotated(plane):
    """Rotate every key of the running kernel, as its tick does when they
    are old."""
    later = datetime.now(timezone.utc) + timedelta(days=91)
    plane.rotation._now = lambda: later
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3


def test_a_rotation_between_load_and_append_is_written_under_the_new_key(
    kept, tmp_path, monkeypatch
):
    store, env, plane = kept
    assert _pin(tmp_path, env, _cert()) == 0
    old = _key(store, env)
    loads = []
    real = keys_cli.command_key

    def rotating(*args, **kwargs):
        key = real(*args, **kwargs)
        loads.append(key.id)
        if len(loads) == 1:  # the kernel rotates while the command waits
            _rotated(plane)
        return key

    monkeypatch.setattr(keys_cli, "command_key", rotating)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    new = _key(store, env)
    assert new.id != old.id
    assert loads == [old.id, new.id]  # loaded again, once
    (entry,) = _entries(store, "roles_changed")
    assert entry["key"] == new.id and _keyed(store, env, entry)
    assert check_audit_chain(_log(store), new) is None
    assert plane.verify_audit_integrity()


def test_a_second_replaced_key_undoes_the_change_and_says_the_entry_is_missing(
    kept, tmp_path, monkeypatch, capsys
):
    from core.kernel.data_plane import ReplacedAuditKey

    store, env, _plane = kept
    assert _pin(tmp_path, env, _cert()) == 0
    attempts = []
    loads = []
    real = keys_cli.command_key

    def counted(*args, **kwargs):
        loads.append(1)
        return real(*args, **kwargs)

    def replaced(*args, **kwargs):
        attempts.append(1)
        raise ReplacedAuditKey("the audit key was replaced since this command read it")

    monkeypatch.setattr(keys_cli, "command_key", counted)
    monkeypatch.setattr(keys_cli, "append_audit", replaced)
    capsys.readouterr()
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    err = capsys.readouterr().err
    assert "roles not changed: the audit entry could not be written" in err
    assert "Run the same set-roles again" in err
    assert (len(loads), len(attempts)) == (2, 2)  # one reload, one retry
    assert not (store / "roles.json").exists()  # the change was undone
    assert _entries(store, "roles_changed") == []
    # the documented step works: the same command again records the change
    monkeypatch.undo()
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    (entry,) = _entries(store, "roles_changed")
    assert _keyed(store, env, entry)
    assert pinning.View(store, mac_key=_key(store, env)).admin_since("jdoe")


@pytest.mark.parametrize("command", ["pin-operator", "reactivate"])
def test_a_replaced_key_is_retried_once_for_the_other_commands(
    command, kept, tmp_path, monkeypatch, capsys
):
    from core.kernel.data_plane import ReplacedAuditKey

    store, env, _plane = kept
    cert = _cert()
    _name(store, "jroe", _cert("Other Person"))
    argv = (
        ["reactivate", "--user", "jroe"]
        if command == "reactivate"
        else ["pin-operator", "--without-card", "--cert",
              _cert_file(tmp_path, cert), "--user", "jdoe"]
    )  # fmt: skip
    attempts = []

    def replaced(*args, **kwargs):
        attempts.append(1)
        raise ReplacedAuditKey("the audit key was replaced since this command read it")

    monkeypatch.setattr(keys_cli, "append_audit", replaced)
    assert keys_cli.cli(argv, env) == 1
    err = capsys.readouterr().err
    assert "the audit entry could not be written" in err
    assert len(attempts) == 2
    if command == "pin-operator":
        assert "The files it made were removed" in err


def test_a_passphrase_store_reads_the_passphrase_file_for_a_card_check(
    kept, card, tmp_path, capsys
):
    store, env, _plane = kept
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    argv = ["card-check", "--record", "--pin-file", pin]
    without = {k: v for k, v in env.items() if k != "NGARI_PASSPHRASE_FILE"}
    capsys.readouterr()
    assert keys_cli.cli(argv, without) == 1
    assert "the audit key cannot be loaded" in capsys.readouterr().err
    assert _entries(store, "operator_card_checked") == []
    assert keys_cli.cli(argv, env) == 0
    (entry,) = _entries(store, "operator_card_checked")
    assert _keyed(store, env, entry)
    assert audit_cli.cli(["verify"], env) == 0
    assert load_identities(store / "operators")


def test_a_key_that_cannot_be_read_for_a_file_error_refuses(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    _name(store, "jdoe", _cert())

    def broken(*args, **kwargs):
        raise PermissionError(13, "Permission denied", str(store / "keys"))

    monkeypatch.setattr(keys_cli, "provider_from_env", broken)
    before = _log(store).read_bytes()
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 1
    err = capsys.readouterr().err
    assert "the audit key cannot be loaded (" in err and "Permission denied" in err
    assert _log(store).read_bytes() == before


def test_a_card_check_whose_entry_hits_a_replaced_key_twice_says_so(
    kept, card, tmp_path, monkeypatch, capsys
):
    from core.kernel.data_plane import ReplacedAuditKey

    _store, env, _plane = kept
    assert _pin(tmp_path, env, card.issue()) == 0
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip
    attempts = []

    def replaced(*args, **kwargs):
        attempts.append(1)
        raise ReplacedAuditKey("the audit key was replaced since this command read it")

    monkeypatch.setattr(keys_cli, "append_audit", replaced)
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 1
    assert (
        "card checked, but the audit entry could not be written"
        in capsys.readouterr().err
    )
    assert len(attempts) == 2


def test_an_entry_that_cannot_be_written_for_a_file_error_says_why(
    site, tmp_path, monkeypatch, capsys
):
    import errno

    store, env = site
    _name(store, "jdoe", _cert())

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device", str(_log(store)))

    monkeypatch.setattr(keys_cli, "append_audit", full)
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 1
    err = capsys.readouterr().err
    assert "was not reactivated: the audit entry could not be written" in err
    assert f"{_log(store)}: No space left on device" in err


def test_a_roles_file_that_was_there_is_put_back_when_the_entry_fails(
    site, tmp_path, monkeypatch, capsys
):
    from core.kernel.data_plane import ReplacedAuditKey
    from core.kernel.data_plane.roles import load_roles

    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    _name(store, "jroe", _cert("Other Person"))
    before = (store / "roles.json").read_bytes()

    def replaced(*args, **kwargs):
        raise ReplacedAuditKey("replaced")

    monkeypatch.setattr(keys_cli, "append_audit", replaced)
    with pytest.raises(keys_cli.MigrationError, match="roles not changed"):
        keys_cli.set_roles(store, "jroe", "author", "local")
    assert (store / "roles.json").read_bytes() == before
    assert load_roles(store) == {"jdoe": ["admin"]}


def test_a_failed_roles_undo_says_what_is_left(site, tmp_path, monkeypatch, capsys):
    _store, env = site
    assert _pin(tmp_path, env, _cert()) == 0

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", full)
    real = keys_cli.os.unlink

    def stuck(path, *args, **kwargs):
        if str(path).endswith("roles.json"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(keys_cli.os, "unlink", stuck)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    err = capsys.readouterr().err
    assert "could not be put back" in err and "roles.json" in err


def test_a_reload_that_fails_says_the_entry_is_missing_not_that_nothing_changed(
    site, tmp_path, monkeypatch, capsys
):
    from core.kernel.data_plane import ReplacedAuditKey

    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    real = keys_cli.command_key
    calls = []

    def second_fails(*args, **kwargs):
        calls.append(1)
        if len(calls) > 1:
            raise keys_cli.CommandKeyError(
                "the passphrase was not accepted.", "audit key"
            )
        return real(*args, **kwargs)

    def replaced(*args, **kwargs):
        raise ReplacedAuditKey("replaced")

    monkeypatch.setattr(keys_cli, "command_key", second_fails)
    monkeypatch.setattr(keys_cli, "append_audit", replaced)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    err = capsys.readouterr().err
    assert "the audit entry could not be written" in err
    assert "the passphrase was not accepted (loaded again after it was replaced)" in err
    assert "Nothing was changed" not in err
    assert not (store / "roles.json").exists()
    cert = _cert("Other Person")
    calls.clear()
    assert _pin(tmp_path, env, cert, "jroe") == 1
    assert "Nothing was changed" not in capsys.readouterr().err


def test_a_pin_whose_entry_fails_leaves_no_files_and_can_be_pinned_again(
    site, tmp_path, monkeypatch, capsys
):
    from core.kernel.data_plane import ReplacedAuditKey

    store, env = site
    cert = _cert()

    def replaced(*args, **kwargs):
        raise ReplacedAuditKey("replaced")

    with monkeypatch.context() as patched:
        patched.setattr(keys_cli, "append_audit", replaced)
        assert _pin(tmp_path, env, cert) == 1
    assert "operator not pinned" in capsys.readouterr().err
    assert sorted(p.name for p in (store / "operators").iterdir()) == []
    assert _pin(tmp_path, env, cert) == 0
    (entry,) = _entries(store, "operator_pinned")
    assert _keyed(store, env, entry)
    assert sorted(p.name for p in (store / "operators").iterdir()) == [
        "jdoe.json",
        "jdoe.pem",
    ]


def test_a_pin_that_cannot_be_undone_names_the_files(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", full)
    real = keys_cli.os.unlink

    def stuck(path, *args, **kwargs):
        if str(path).endswith("jdoe.json"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(keys_cli.os, "unlink", stuck)
    assert _pin(tmp_path, env, _cert()) == 1
    err = capsys.readouterr().err
    assert "could not be removed" in err and "jdoe.json" in err
    assert not (store / "operators" / "jdoe.pem").exists()


def test_a_key_made_after_the_command_began_is_used_for_its_entry(bare, tmp_path):
    store, env = bare
    entries = keys_cli.CommandEntries.load(store, env)
    assert entries.key is None
    SovereignDataPlane(str(store))  # the kernel starts and makes the key
    entries.append("operator_reactivated", "asmith", "jdoe", {})
    entry = _entries(store, "operator_reactivated")[-1]
    assert _keyed(store, env, entry)
    assert check_audit_chain(_log(store), _key(store, env)) is None


def test_a_key_that_cannot_be_looked_up_counts_as_a_key(bare, tmp_path, monkeypatch):
    store, env = bare
    (store / "keys").mkdir()
    real = keys_cli.os.lstat

    def denied(path, *args, **kwargs):
        if str(path).endswith("master.key"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(keys_cli.os, "lstat", denied)
    assert keys_cli._store_has_a_key(store) is True
    assert _pin(tmp_path, env, _cert()) == 1
    assert _entries(store, "operator_pinned") == []


def test_library_callers_write_keyed_on_a_store_with_a_key(site, tmp_path, monkeypatch):
    store, env = site
    cert = _cert()
    _name(store, "jdoe", cert)
    monkeypatch.delenv("NGARI_DATA_DIR", raising=False)
    keys_cli.reactivate(store, "jdoe", "asmith")
    keys_cli.set_roles(store, "jdoe", "admin", "local")
    keys_cli.pin_operator(store, Path(_cert_file(tmp_path, _cert("B"))), "jroe", None)
    for action in ("operator_reactivated", "roles_changed", "operator_pinned"):
        (entry,) = _entries(store, action)
        assert _keyed(store, env, entry), action
    _verified(store, env)


def test_library_callers_refuse_when_the_key_cannot_be_loaded(site, tmp_path):
    store, _env = site
    _name(store, "jdoe", _cert())
    (store / "keys" / "master.key").unlink()
    with pytest.raises(keys_cli.CommandKeyError):
        keys_cli.reactivate(store, "jdoe", "asmith")
    with pytest.raises(keys_cli.CommandKeyError):
        keys_cli.set_roles(store, "jdoe", "admin", "local")
    with pytest.raises(keys_cli.CommandKeyError):
        keys_cli.pin_operator(
            store, Path(_cert_file(tmp_path, _cert("B"))), "jroe", None
        )
    assert not (store / "roles.json").exists()


def test_undoing_files_skips_one_that_is_already_gone(tmp_path):
    kept = tmp_path / "kept"
    kept.write_text("x")
    assert keys_cli._undo_files([tmp_path / "gone", kept]) == []
    assert not kept.exists()


def test_a_pin_that_meets_an_existing_certificate_file_removes_its_record(
    site, tmp_path, monkeypatch
):
    store, _env = site
    monkeypatch.setattr(keys_cli, "publish_new_file", lambda *a, **k: False)
    record = {"record": b"{}", "sha256": "a" * 64, "second": {"user": "b"}}
    with pytest.raises(keys_cli.MigrationError, match="already exists"):
        keys_cli.pin_operator(
            store, Path(_cert_file(tmp_path, _cert())), "jdoe", None, pinning=record
        )
    assert not list(store.glob("operators/*.pinning.json"))


# -- an append that fails after its line is written -------------------------------------


def _fails_after_writing(monkeypatch):
    """append_audit writes the entry and then fails, as a failed sync does."""
    real = keys_cli.append_audit

    def writes_then_fails(*args, **kwargs):
        real(*args, **kwargs)
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(keys_cli, "append_audit", writes_then_fails)


def test_a_roles_change_whose_entry_was_written_before_the_failure_stands(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    _fails_after_writing(monkeypatch)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    err = capsys.readouterr().err
    assert "roles changed, and its audit entry may be in the log" in err
    assert "run audit verify" in err
    assert (store / "roles.json").exists()
    (entry,) = _entries(store, "roles_changed")
    assert _keyed(store, env, entry)
    assert pinning.View(store, mac_key=_key(store, env)).admin_since("jdoe")
    monkeypatch.undo()
    _verified(store, env)


def test_a_pin_whose_entry_was_written_before_the_failure_stands(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    _fails_after_writing(monkeypatch)
    assert _pin(tmp_path, env, _cert()) == 1
    assert "operator pinned, and its audit entry may be in the log" in (
        capsys.readouterr().err
    )
    assert sorted(p.name for p in (store / "operators").iterdir()) == [
        "jdoe.json",
        "jdoe.pem",
    ]
    assert len(_entries(store, "operator_pinned")) == 1


def test_a_reactivation_and_a_card_check_say_when_their_entry_may_be_there(
    site, card, tmp_path, monkeypatch, capsys
):
    _store, env = site
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    env = {**env, "NGARI_PKCS11_MODULE": card.module,
           "NGARI_PKCS11_TOKEN": card.token}  # fmt: skip
    _fails_after_writing(monkeypatch)
    capsys.readouterr()
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 1
    assert "jdoe reactivated, and its audit entry may be in the log" in (
        capsys.readouterr().err
    )
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 1
    assert "card checked, and its audit entry may be in the log" in (
        capsys.readouterr().err
    )


def test_an_unreadable_log_after_a_failed_append_keeps_the_change(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    real = keys_cli._last_entry
    state = {"fail": False}

    def unreadable(*args, **kwargs):
        if state["fail"]:
            raise OSError(5, "Input/output error")
        return real(*args, **kwargs)

    def fails(*args, **kwargs):
        state["fail"] = True
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "_last_entry", unreadable)
    monkeypatch.setattr(keys_cli, "append_audit", fails)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    assert "may be in the log" in capsys.readouterr().err
    assert (store / "roles.json").exists()


def test_another_entry_at_the_tail_does_not_count_as_the_commands_own(site):
    store, env = site
    entries = keys_cli.CommandEntries.load(store, env)
    entries._attempt = (entries._tail(), "roles_changed", "local", "jdoe",
                        {"from": [], "to": ["admin"]})  # fmt: skip
    assert entries.wrote() is False  # nothing was added
    key = _key(store, env)
    append_audit(_log(store), "roles_changed", "local", "jdoe",
                 {"from": [], "to": ["author"]}, key)  # fmt: skip
    assert entries.wrote() is False  # an entry, but not this one
    append_audit(_log(store), "roles_changed", "other", "jdoe",
                 {"from": [], "to": ["admin"]}, key)  # fmt: skip
    assert entries.wrote() is False
    append_audit(_log(store), "roles_changed", "local", "jdoe",
                 {"from": [], "to": ["admin"]}, key)  # fmt: skip
    assert entries.wrote() is True


# -- a failure anywhere after the first write -------------------------------------------


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit, RuntimeError])
def test_roles_are_put_back_when_the_append_is_cut_short(
    error, site, tmp_path, monkeypatch
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0

    def cut(*args, **kwargs):
        raise error("stop")

    monkeypatch.setattr(keys_cli, "append_audit", cut)
    with pytest.raises(error):
        keys_cli.set_roles(store, "jdoe", "admin", "local")
    assert not (store / "roles.json").exists()


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit, RuntimeError])
def test_a_pin_is_undone_when_the_append_is_cut_short(
    error, site, tmp_path, monkeypatch
):
    store, _env = site

    def cut(*args, **kwargs):
        raise error("stop")

    monkeypatch.setattr(keys_cli, "append_audit", cut)
    with pytest.raises(error):
        keys_cli.pin_operator(store, Path(_cert_file(tmp_path, _cert())), "jdoe", None)
    assert list((store / "operators").iterdir()) == []


def test_a_pin_is_undone_when_the_identity_write_fails(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    real = keys_cli.publish_new_file

    def full(path, data):
        if str(path).endswith(".json"):
            raise OSError(28, "No space left on device", str(path))
        return real(path, data)

    monkeypatch.setattr(keys_cli, "publish_new_file", full)
    assert _pin(tmp_path, env, _cert()) == 1
    assert "No space left on device" in capsys.readouterr().err
    assert list((store / "operators").iterdir()) == []
    assert _entries(store, "operator_pinned") == []


def test_roles_are_put_back_when_the_directory_sync_after_the_rename_fails(
    site, tmp_path, monkeypatch
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    real = keys_cli.write_roles
    calls = []

    def renamed_then_failed(path, roles):
        real(path, roles)
        calls.append(1)
        if len(calls) == 1:
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(keys_cli, "write_roles", renamed_then_failed)
    with pytest.raises(OSError):
        keys_cli.set_roles(store, "jdoe", "admin", "local")
    assert not (store / "roles.json").exists()
    assert _entries(store, "roles_changed") == []


def test_the_directories_are_synced_after_an_undo(site, tmp_path, monkeypatch):
    store, _env = site
    synced = []
    monkeypatch.setattr(keys_cli, "_sync_directory", synced.append)

    def cut(*args, **kwargs):
        raise RuntimeError("stop")

    monkeypatch.setattr(keys_cli, "append_audit", cut)
    with pytest.raises(RuntimeError):
        keys_cli.pin_operator(store, Path(_cert_file(tmp_path, _cert())), "jdoe", None)
    assert store / "operators" in synced
    synced.clear()
    _name(store, "jroe", _cert("Other Person"))
    with pytest.raises(RuntimeError):
        keys_cli.set_roles(store, "jroe", "admin", "local")
    assert store in synced  # the unlink of roles.json


def test_a_directory_that_cannot_be_synced_after_an_undo_is_named(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site

    def failing(path):
        raise OSError(5, "Input/output error")

    def cut(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", cut)
    monkeypatch.setattr(keys_cli, "_sync_directory", failing)
    assert _pin(tmp_path, env, _cert()) == 1
    err = capsys.readouterr().err
    assert "could not be removed" in err and str(store / "operators") in err


# -- what the undo leaves alone ---------------------------------------------------------


def test_a_roles_file_edited_meanwhile_is_kept_and_named(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0

    def edited_then_full(*args, **kwargs):
        (store / "roles.json").write_text('{"jdoe": ["author"]}')
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", edited_then_full)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    err = capsys.readouterr().err
    assert "could not be put back" in err and "roles.json" in err
    assert (store / "roles.json").read_text() == '{"jdoe": ["author"]}'


def _record(user="jdoe"):
    return {"record": b"{}", "sha256": "a" * 64, "second": {"user": "bob"}}


def test_a_pinning_record_already_there_is_not_removed_by_the_undo(
    site, tmp_path, monkeypatch
):
    store, _env = site
    (store / "operators").mkdir(exist_ok=True)
    record_file = pinning.record_path(store, pinning.PIN, "jdoe")
    record_file.write_bytes(b"{}")

    def cut(*args, **kwargs):
        raise RuntimeError("stop")

    monkeypatch.setattr(keys_cli, "append_audit", cut)
    with pytest.raises(RuntimeError):
        keys_cli.pin_operator(
            store, Path(_cert_file(tmp_path, _cert())), "jdoe", None,
            pinning=_record(),
        )  # fmt: skip
    assert record_file.read_bytes() == b"{}"
    assert list((store / "operators").glob("jdoe.*")) == [record_file]


def test_a_different_pinning_record_already_there_is_refused_and_kept(site, tmp_path):
    store, _env = site
    (store / "operators").mkdir(exist_ok=True)
    record_file = pinning.record_path(store, pinning.PIN, "jdoe")
    record_file.write_bytes(b"something else")
    with pytest.raises(keys_cli.MigrationError, match="already exists"):
        keys_cli.pin_operator(
            store, Path(_cert_file(tmp_path, _cert())), "jdoe", None,
            pinning=_record(),
        )  # fmt: skip
    assert record_file.read_bytes() == b"something else"
    assert not (store / "operators" / "jdoe.json").exists()


def test_an_identical_entry_already_at_the_tail_is_not_this_commands(site):
    store, env = site
    key = _key(store, env)
    same = ("roles_changed", "local", "jdoe", {"from": [], "to": ["admin"]})
    append_audit(_log(store), *same, key)
    entries = keys_cli.CommandEntries.load(store, env)
    entries._attempt = (entries._tail(), *same)
    assert entries.wrote() is False  # the tail did not move


def test_a_log_that_could_not_be_read_before_the_append_leaves_it_unknown(site):
    store, env = site
    entries = keys_cli.CommandEntries.load(store, env)
    entries._attempt = (keys_cli._UNKNOWN, "roles_changed", "local", "jdoe", {})
    assert entries.wrote() is None


def test_a_roles_file_a_failed_write_did_not_touch_is_left_as_it_is(
    site, tmp_path, monkeypatch
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    _name(store, "jroe", _cert("Other Person"))
    before = (store / "roles.json").read_bytes()

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "write_roles", full)
    with pytest.raises(OSError, match="No space left"):
        keys_cli.set_roles(store, "jroe", "author", "local")
    assert (store / "roles.json").read_bytes() == before


def test_an_interrupt_after_the_entry_was_written_is_not_turned_into_an_error(
    site, tmp_path, monkeypatch
):
    store, _env = site
    real = keys_cli.append_audit

    def writes_then_interrupted(*args, **kwargs):
        real(*args, **kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(keys_cli, "append_audit", writes_then_interrupted)
    with pytest.raises(KeyboardInterrupt):
        keys_cli.pin_operator(store, Path(_cert_file(tmp_path, _cert())), "jdoe", None)
    assert (store / "operators" / "jdoe.json").exists()
    _name(store, "jroe", _cert("Other Person"))
    with pytest.raises(KeyboardInterrupt):
        keys_cli.set_roles(store, "jroe", "admin", "local")
    assert (store / "roles.json").exists()


def test_an_interrupt_stays_an_interrupt_when_the_undo_is_stuck(
    site, tmp_path, monkeypatch
):
    store, _env = site

    def cut(*args, **kwargs):
        raise KeyboardInterrupt

    real = keys_cli.os.unlink

    def stuck(path, *args, **kwargs):
        if str(path).endswith((".json", "roles.json")):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(keys_cli, "append_audit", cut)
    monkeypatch.setattr(keys_cli.os, "unlink", stuck)
    with pytest.raises(KeyboardInterrupt):
        keys_cli.pin_operator(store, Path(_cert_file(tmp_path, _cert())), "jdoe", None)
    _name(store, "jroe", _cert("Other Person"))
    with pytest.raises(KeyboardInterrupt):
        keys_cli.set_roles(store, "jroe", "admin", "local")


def test_an_identity_file_that_appears_meanwhile_undoes_the_pin(
    site, tmp_path, monkeypatch
):
    store, _env = site
    real = keys_cli.publish_new_file

    def taken(path, data):
        if str(path).endswith(".json"):
            return False
        return real(path, data)

    monkeypatch.setattr(keys_cli, "publish_new_file", taken)
    with pytest.raises(keys_cli.MigrationError, match="appeared meanwhile"):
        keys_cli.pin_operator(store, Path(_cert_file(tmp_path, _cert())), "jdoe", None)
    assert list((store / "operators").iterdir()) == []


# -- finding the command's own entry among later ones -----------------------------------


def test_a_concurrent_append_after_the_failed_one_does_not_hide_the_commands_entry(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0
    real = keys_cli.append_audit

    def written_then_another_then_failed(*args, **kwargs):
        real(*args, **kwargs)
        # the running kernel appends before this command looks again
        real(args[0], "audit_checkpoint_skipped", "system", "audit", {}, args[5])
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(keys_cli, "append_audit", written_then_another_then_failed)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    assert "may be in the log" in capsys.readouterr().err
    assert (store / "roles.json").exists()
    assert len(_entries(store, "roles_changed")) == 1


def test_an_entry_larger_than_the_first_window_is_found(site):
    store, env = site
    key = _key(store, env)
    entries = keys_cli.CommandEntries.load(store, env)
    details = {"from": [], "to": ["admin"], "note": "x" * 20000}
    entries._attempt = (entries._tail(), "roles_changed", "local", "jdoe", details)
    append_audit(_log(store), "roles_changed", "local", "jdoe", details, key)
    for n in range(3):
        append_audit(_log(store), "operator_reactivated", "a", f"u{n}", {}, key)
    assert entries.wrote() is True


def test_a_tail_hash_that_is_not_in_the_log_cannot_be_told(site):
    store, env = site
    entries = keys_cli.CommandEntries.load(store, env)
    entries._attempt = ("f" * 64, "roles_changed", "local", "jdoe", {})
    append_audit(_log(store), "roles_changed", "local", "jdoe", {}, _key(store, env))
    assert entries.wrote() is None


def test_an_empty_log_before_the_append_is_read_from_its_start(bare):
    store, env = bare
    entries = keys_cli.CommandEntries(store, env, None)
    assert entries._tail() == keys_cli.GENESIS_HASH
    entries._attempt = (entries._tail(), "operator_reactivated", "a", "jdoe", {})
    assert entries.wrote() is False
    append_audit(_log(store), "operator_reactivated", "a", "jdoe", {}, None)
    assert entries.wrote() is True


def test_entries_reused_by_a_second_command_do_not_remember_the_first(
    site, tmp_path, monkeypatch
):
    store, env = site
    _name(store, "jdoe", _cert())
    entries = keys_cli.CommandEntries.load(store, env)
    keys_cli.reactivate(store, "jdoe", "asmith", entries)
    assert entries.wrote() is True  # the reactivation's own entry

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "write_roles", full)
    with pytest.raises(OSError, match="No space left"):
        keys_cli.set_roles(store, "jdoe", "admin", "local", entries=entries)


def test_a_pinning_record_whose_directory_sync_failed_is_removed_by_the_undo(
    site, tmp_path, monkeypatch
):
    store, _env = site
    (store / "operators").mkdir(exist_ok=True)

    def link_made_sync_failed(path):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(keys_cli.cs, "_sync_directory", link_made_sync_failed)
    with pytest.raises(OSError, match="Input/output"):
        keys_cli.pin_operator(
            store, Path(_cert_file(tmp_path, _cert())), "jdoe", None,
            pinning=_record(),
        )  # fmt: skip
    assert list((store / "operators").iterdir()) == []


def test_a_restored_roles_file_counts_as_restored_when_its_directory_sync_fails(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    assert _pin(tmp_path, env, _cert()) == 0

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    def failing(path):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(keys_cli, "append_audit", full)
    monkeypatch.setattr(keys_cli, "_sync_directory", failing)
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 1
    err = capsys.readouterr().err
    assert "roles not changed: the audit entry could not be written" in err
    assert not (store / "roles.json").exists()


def test_a_record_that_was_there_is_kept_when_the_write_fails_before_the_link(
    site, tmp_path, monkeypatch
):
    store, _env = site
    (store / "operators").mkdir(exist_ok=True)
    record_file = pinning.record_path(store, pinning.PIN, "jdoe")
    record_file.write_bytes(b"{}")

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli.cs, "write_atomic", full)
    with pytest.raises(OSError, match="No space left"):
        keys_cli.pin_operator(
            store, Path(_cert_file(tmp_path, _cert())), "jdoe", None,
            pinning=_record(),
        )  # fmt: skip
    assert record_file.read_bytes() == b"{}"
