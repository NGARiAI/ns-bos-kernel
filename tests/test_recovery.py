"""Recovery bundle: a passphrase-wrapped copy of the master key, and restoring
it into a different TPM after the one that sealed the key is gone."""

import base64
import hashlib
import json
import os
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from core.kernel.data_plane import SovereignDataPlane, keys_cli, recovery
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keys_cli import (
    MigrationError,
    export_recovery,
    migrate,
    read_passphrase,
    restore,
)
from core.kernel.data_plane.recovery import RecoveryError, unwrap, wrap
from core.kernel.data_plane.tpm import TPMKeyProvider

V010 = Path(__file__).resolve().parent / "vectors" / "v0.1.0"
V010_PLAINTEXT = {
    "msg": "written by the v0.1.0 data plane",
    "n": 7,
    "nested": {"ok": True},
}
PASS = b"correct horse battery staple"
SCRYPT = {"name": "scrypt", "n": 2**15, "r": 8, "p": 1}


def _v1_bundle(key, passphrase=PASS, payload=None):
    """A format version 1 bundle, as earlier builds wrote them."""
    salt = b"s" * 16
    try:
        old = recovery._derive_scrypt(passphrase, salt, 2**15, 8, 1)
    except RecoveryError:
        pytest.skip("a version 1 bundle needs scrypt, which this library refuses")
    token = old.encrypt(key if payload is None else payload)
    return json.dumps(
        {
            "version": 1,
            "kdf": dict(SCRYPT),
            "salt": base64.b64encode(salt).decode(),
            "token": token.decode(),
        }
    ).encode()


def _store(tmp_path, key=None, files=None):
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "encrypted").mkdir()
    if key is not None:
        (store / "keys" / "master.key").write_bytes(key)
        (store / "keys" / "master.key").chmod(0o600)
    for name, data in (files or {}).items():
        (store / "encrypted" / name).write_bytes(data)
    return store


def _tree(path):
    return sorted(
        (str(p.relative_to(path)), hashlib.sha256(p.read_bytes()).hexdigest())
        for p in path.rglob("*")
        if p.is_file()
    )


# -- the bundle format -------------------------------------------------------


def test_a_bundle_opens_with_its_passphrase_only():
    key = Fernet.generate_key()
    data = wrap(key, PASS)
    assert unwrap(data, PASS) == key
    with pytest.raises(RecoveryError, match="passphrase is wrong") as caught:
        unwrap(data, PASS + b"!")
    assert key.decode() not in str(caught.value)
    assert PASS.decode() not in str(caught.value)


def test_a_bundle_holds_neither_key_nor_passphrase():
    key = Fernet.generate_key()
    data = wrap(key, PASS)
    for secret in (key, base64.urlsafe_b64decode(key), PASS):
        assert secret not in data
    bundle = json.loads(data)
    assert bundle["version"] == 2
    assert bundle["kdf"] == {"name": "pbkdf2-hmac-sha256", "iterations": 600_000}
    assert len(base64.b64decode(bundle["salt"])) == 16
    assert json.loads(wrap(key, PASS))["salt"] != bundle["salt"]  # fresh salt


def test_the_bundle_key_is_pbkdf2_hmac_sha256_of_the_passphrase():
    key = Fernet.generate_key()
    bundle = json.loads(wrap(key, PASS))
    derived = hashlib.pbkdf2_hmac(
        "sha256", PASS, base64.b64decode(bundle["salt"]), 600_000, dklen=32
    )
    opened = Fernet(base64.urlsafe_b64encode(derived)).decrypt(bundle["token"].encode())
    assert opened == key


def test_a_version_1_bundle_still_opens_and_is_never_written():
    key = Fernet.generate_key()
    old = _v1_bundle(key)
    assert recovery.format_version(old) == 1
    assert unwrap(old, PASS) == key
    with pytest.raises(RecoveryError, match="passphrase is wrong"):
        unwrap(old, PASS + b"!")
    assert recovery.format_version(wrap(key, PASS)) == 2


def _edit(field, value):
    def change(bundle):
        if field.startswith("kdf."):
            bundle["kdf"][field[4:]] = value
        else:
            bundle[field] = value

    return change


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_edit("version", 3), "not a valid"),
        (_edit("version", 1), "not a valid"),  # a version 1 bundle needs scrypt
        (_edit("version", True), "not a valid"),
        (_edit("version", "2"), "not a valid"),
        (_edit("kdf", "pbkdf2-hmac-sha256"), "not a valid"),
        (_edit("kdf", SCRYPT), "not a valid"),
        (_edit("salt", "!!"), "not a valid"),
        (_edit("salt", base64.b64encode(b"short").decode()), "not a valid"),
        (_edit("kdf.name", "pbkdf2-hmac-sha1"), "not a valid"),
        (_edit("kdf.iterations", 99_999), "not a valid"),
        (_edit("kdf.iterations", 5_000_001), "not a valid"),
        (_edit("kdf.iterations", 2**40), "not a valid"),
        (_edit("kdf.iterations", "600000"), "not a valid"),
        (_edit("kdf.iterations", 600_000.0), "not a valid"),
        (_edit("kdf.iterations", 600_001), "passphrase is wrong"),
        (_edit("salt", base64.b64encode(b"x" * 16).decode()), "passphrase is wrong"),
        (_edit("token", "gAAAAAB" + "A" * 80), "passphrase is wrong"),
    ],
)
def test_an_edited_bundle_fails_closed_and_fast(change, message):
    bundle = json.loads(wrap(Fernet.generate_key(), PASS))
    change(bundle)
    start = time.monotonic()
    with pytest.raises(RecoveryError, match=message):
        unwrap(json.dumps(bundle).encode(), PASS)
    assert time.monotonic() - start < 5


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_edit("version", 2), "not a valid"),  # a version 2 bundle needs PBKDF2
        (_edit("version", True), "not a valid"),  # True == 1, and is not a version
        (_edit("version", 1.0), "not a valid"),
        (_edit("kdf", ["scrypt"]), "not a valid"),
        (_edit("kdf.name", "pbkdf2-hmac-sha256"), "not a valid"),
        (_edit("kdf.n", 2**30), "not a valid"),
        (_edit("kdf.n", 3 * 2**14), "not a valid"),
        (_edit("kdf.r", 1000), "not a valid"),
        (_edit("kdf.p", "1"), "not a valid"),
        (_edit("kdf.n", 2**16), "not a valid"),  # past the memory bound
        (_edit("salt", base64.b64encode(b"x" * 16).decode()), "passphrase is wrong"),
    ],
)
def test_an_edited_version_1_bundle_fails_closed_and_fast(change, message):
    bundle = json.loads(_v1_bundle(Fernet.generate_key()))
    change(bundle)
    start = time.monotonic()
    with pytest.raises(RecoveryError, match=message):
        unwrap(json.dumps(bundle).encode(), PASS)
    assert time.monotonic() - start < 5


def test_a_bundle_that_holds_something_other_than_a_key_is_rejected():
    salt = b"s" * 16
    token = recovery._derive(PASS, salt, 600_000).encrypt(b"not a fernet key")
    bundle = {
        "version": 2,
        "kdf": {"name": "pbkdf2-hmac-sha256", "iterations": 600_000},
        "salt": base64.b64encode(salt).decode(),
        "token": token.decode(),
    }
    with pytest.raises(KeyProviderError, match="not a valid Fernet key"):
        unwrap(json.dumps(bundle).encode(), PASS)
    with pytest.raises(KeyProviderError, match="not a valid Fernet key"):
        unwrap(_v1_bundle(None, payload=b"not a fernet key"), PASS)


def test_a_bundle_that_does_not_open_again_is_never_returned(monkeypatch):
    monkeypatch.setattr(recovery, "unwrap", lambda data, passphrase: b"other")
    with pytest.raises(RecoveryError, match="did not open to the same key"):
        wrap(Fernet.generate_key(), PASS)


@pytest.mark.parametrize("data", [b"\x00\xff", b"[]", b"{}", b'{"version": 2}'])
def test_garbage_is_not_a_bundle(data):
    with pytest.raises(RecoveryError, match="not a valid recovery bundle"):
        unwrap(data, PASS)
    with pytest.raises(RecoveryError, match="not a valid recovery bundle"):
        recovery.format_version(data)


def test_a_short_passphrase_is_refused():
    with pytest.raises(RecoveryError, match="at least 12"):
        wrap(Fernet.generate_key(), b"short")


# -- export ------------------------------------------------------------------


def test_export_from_a_plaintext_key(tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key, {"a.enc": Fernet(key).encrypt(b"x")})
    out = tmp_path / "bundle.json"
    lines = export_recovery(store, {}, out, PASS)
    assert unwrap(out.read_bytes(), PASS) == key
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    assert all(key.decode() not in line for line in lines)


def test_export_from_a_sealed_key(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key)
    env = {"NGARI_TPM_TCTI": soft_tpm}
    migrate(store, env)
    (store / "keys" / "master.key").unlink()
    out = tmp_path / "bundle.json"
    export_recovery(store, env, out, PASS)
    assert unwrap(out.read_bytes(), PASS) == key


def test_export_never_overwrites_a_file(tmp_path):
    store = _store(tmp_path, Fernet.generate_key())
    out = tmp_path / "bundle.json"
    out.write_bytes(b"older bundle")
    with pytest.raises(MigrationError, match="already exists"):
        export_recovery(store, {}, out, PASS)
    assert out.read_bytes() == b"older bundle"


def test_export_refuses_a_key_that_does_not_open_the_data(tmp_path):
    store = _store(
        tmp_path,
        Fernet.generate_key(),
        {"a.enc": Fernet(Fernet.generate_key()).encrypt(b"x")},
    )
    out = tmp_path / "bundle.json"
    with pytest.raises(MigrationError, match="does not decrypt a.enc"):
        export_recovery(store, {}, out, PASS)
    assert not out.exists()


def test_export_refuses_when_sealed_and_plaintext_keys_differ(soft_tpm, tmp_path):
    store = _store(tmp_path, Fernet.generate_key())
    TPMKeyProvider(store / "keys", tcti=soft_tpm).seal(Fernet.generate_key())
    out = tmp_path / "bundle.json"
    with pytest.raises(MigrationError, match="hold different keys"):
        export_recovery(store, {"NGARI_TPM_TCTI": soft_tpm}, out, PASS)
    assert not out.exists()


# -- restore -----------------------------------------------------------------


def test_after_a_board_swap_the_bundle_brings_v010_data_back(
    soft_tpm, other_tpm, tmp_path, monkeypatch
):
    store = _store(
        tmp_path,
        (V010 / "master.key").read_bytes(),
        {"greeting.enc": (V010 / "greeting.enc").read_bytes()},
    )
    old = {"NGARI_TPM_TCTI": soft_tpm}
    migrate(store, old)
    bundle = tmp_path / "offsite" / "bundle.json"
    bundle.parent.mkdir()
    export_recovery(store, old, bundle, PASS)
    (store / "keys" / "master.key").unlink()
    dead_blob = (store / "keys" / "master.key.sealed").read_bytes()

    new = {"NGARI_TPM_TCTI": other_tpm}  # the replacement board's TPM
    lines = restore(store, new, bundle, PASS)
    assert any("kept as" in line for line in lines)
    kept = [p for p in (store / "keys").iterdir() if ".unusable-" in p.name]
    assert len(kept) == 1
    assert kept[0].read_bytes() == dead_blob

    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    plane = SovereignDataPlane(data_dir=str(store))
    assert plane.retrieve_decrypted("greeting") == V010_PLAINTEXT
    assert plane.export_compliance_report()["key_provider"]["ok"] is True


def test_a_version_1_bundle_restores_v010_data_and_asks_for_a_new_export(
    soft_tpm, tmp_path, monkeypatch
):
    key = (V010 / "master.key").read_bytes()
    store = _store(
        tmp_path, None, {"greeting.enc": (V010 / "greeting.enc").read_bytes()}
    )
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(_v1_bundle(key.strip()))
    lines = restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert sum("format version 1" in line for line in lines) == 1
    assert "keys export-recovery" in lines[-1] and "PBKDF2-HMAC-SHA256" in lines[-1]

    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    plane = SovereignDataPlane(data_dir=str(store))
    assert plane.retrieve_decrypted("greeting") == V010_PLAINTEXT

    fresh = tmp_path / "fresh.json"
    export_recovery(store, {"NGARI_TPM_TCTI": soft_tpm}, fresh, PASS)
    assert recovery.format_version(fresh.read_bytes()) == 2
    assert unwrap(fresh.read_bytes(), PASS) == key.strip()


def test_restoring_a_current_bundle_does_not_ask_for_a_new_export(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key)
    bundle = tmp_path / "bundle.json"
    export_recovery(store, {}, bundle, PASS)
    (store / "keys" / "master.key").unlink()
    lines = restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert not any("format version" in line for line in lines)


def test_restore_with_the_wrong_passphrase_changes_nothing(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key)
    bundle = tmp_path / "bundle.json"
    export_recovery(store, {}, bundle, PASS)
    (store / "keys" / "master.key").unlink()
    before = _tree(store)
    with pytest.raises(RecoveryError, match="passphrase is wrong"):
        restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, b"wrong passphrase!")
    assert _tree(store) == before


def test_restore_refuses_a_bundle_for_other_data(soft_tpm, tmp_path):
    store = _store(
        tmp_path, files={"a.enc": Fernet(Fernet.generate_key()).encrypt(b"x")}
    )
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(wrap(Fernet.generate_key(), PASS))
    before = _tree(store)
    with pytest.raises(MigrationError, match="does not decrypt a.enc"):
        restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert _tree(store) == before


def test_restore_refuses_a_different_plaintext_key(soft_tpm, tmp_path):
    store = _store(tmp_path, Fernet.generate_key())
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(wrap(Fernet.generate_key(), PASS))
    before = _tree(store)
    with pytest.raises(MigrationError, match="different key than the bundle"):
        restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert _tree(store) == before


def test_restore_of_the_key_already_sealed_changes_nothing(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key)
    env = {"NGARI_TPM_TCTI": soft_tpm}
    migrate(store, env)
    bundle = tmp_path / "bundle.json"
    export_recovery(store, env, bundle, PASS)
    before = _tree(store)
    assert "Nothing changed" in restore(store, env, bundle, PASS)[0]
    assert _tree(store) == before


def test_restore_never_replaces_a_working_sealed_key(soft_tpm, tmp_path):
    store = _store(tmp_path)
    env = {"NGARI_TPM_TCTI": soft_tpm}
    working = Fernet.generate_key()
    TPMKeyProvider(store / "keys", tcti=soft_tpm).seal(working)
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(wrap(Fernet.generate_key(), PASS))
    before = _tree(store)
    with pytest.raises(MigrationError, match="different key that unseals"):
        restore(store, env, bundle, PASS)
    assert _tree(store) == before


def test_a_failed_restore_puts_the_old_sealed_file_back(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key)
    migrate(store, {"NGARI_TPM_TCTI": soft_tpm})
    (store / "keys" / "master.key").unlink()
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(wrap(key, PASS))
    before = _tree(store)
    unreachable = {"NGARI_TPM_TCTI": f"libtpms:{tmp_path / 'gone' / 'state'}"}
    with pytest.raises(Exception, match="failed"):
        restore(store, unreachable, bundle, PASS)
    assert _tree(store) == before


# -- passphrase input and the command line -----------------------------------


def test_a_passphrase_file_loses_one_trailing_newline(tmp_path):
    path = tmp_path / "pass"
    path.write_bytes(PASS + b"\n")
    path.chmod(0o600)
    assert read_passphrase(str(path), confirm=True) == PASS
    path.write_bytes(PASS + b"\r\n")
    assert read_passphrase(str(path), confirm=True) == PASS


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o644])
def test_a_passphrase_or_pin_file_others_can_reach_is_refused(tmp_path, mode):
    path = tmp_path / "pass"
    path.write_bytes(PASS)
    path.chmod(mode)
    with pytest.raises(MigrationError, match=f"mode {oct(mode)}.*as a passphrase"):
        read_passphrase(str(path), confirm=True)
    with pytest.raises(MigrationError, match="owner-only \\(0600\\).*as a PIN"):
        read_passphrase(str(path), confirm=False, prompt="Card PIN: ")
    path.chmod(0o400)  # owner-only, read-only, is enough
    assert read_passphrase(str(path), confirm=True) == PASS


def test_a_passphrase_file_larger_than_any_passphrase_is_refused(tmp_path):
    path = tmp_path / "pass"
    path.write_bytes(b"x" * keys_cli.MAX_SECRET_FILE_BYTES)
    path.chmod(0o600)
    assert len(read_passphrase(str(path), confirm=True)) == 4096
    path.write_bytes(b"x" * (keys_cli.MAX_SECRET_FILE_BYTES + 1))
    with pytest.raises(MigrationError, match="too large to hold a passphrase"):
        read_passphrase(str(path), confirm=True)


def test_without_a_file_or_terminal_there_is_no_passphrase(monkeypatch):
    monkeypatch.setattr(keys_cli.sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(MigrationError, match="no terminal"):
        read_passphrase(None, confirm=False)


def test_a_mistyped_confirmation_is_refused(monkeypatch):
    answers = iter(["first passphrase", "second passphrase"])
    monkeypatch.setattr(keys_cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(keys_cli.getpass, "getpass", lambda prompt: next(answers))
    with pytest.raises(MigrationError, match="did not match"):
        read_passphrase(None, confirm=True)


def test_cli_export_and_restore(soft_tpm, tmp_path, capsys):
    key = Fernet.generate_key()
    _store(tmp_path, key)
    secret = tmp_path / "pass"
    secret.write_bytes(PASS + b"\n")
    secret.chmod(0o600)
    bundle = tmp_path / "bundle.json"
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_TPM_TCTI": soft_tpm}

    assert (
        keys_cli.cli(
            ["export-recovery", "--out", str(bundle), "--passphrase-file", str(secret)],
            env,
        )
        == 0
    )
    assert (
        keys_cli.cli(
            ["restore", "--bundle", str(bundle), "--passphrase-file", str(secret)], env
        )
        == 0
    )
    out = capsys.readouterr()
    for leaked in (key.decode(), PASS.decode()):
        assert leaked not in out.out + out.err
    assert (
        TPMKeyProvider(tmp_path / "data" / "sovereign" / "keys", tcti=soft_tpm).unseal()
        == key
    )

    secret.write_bytes(b"not the passphrase")
    secret.chmod(0o600)
    assert (
        keys_cli.cli(
            ["restore", "--bundle", str(bundle), "--passphrase-file", str(secret)], env
        )
        == 1
    )
    assert "passphrase is wrong" in capsys.readouterr().err


def test_the_bundle_parameters_are_what_the_design_says():
    assert (recovery.FORMAT_VERSION, recovery.SCRYPT_VERSION) == (2, 1)
    assert recovery.PBKDF2_NAME == "pbkdf2-hmac-sha256"
    assert recovery.PBKDF2_ITERATIONS == 600_000
    assert recovery.PBKDF2_MIN_ITERATIONS <= recovery.PBKDF2_ITERATIONS
    assert recovery.PBKDF2_ITERATIONS <= recovery.PBKDF2_MAX_ITERATIONS == 5_000_000
    assert (recovery.SALT_BYTES, recovery.MIN_PASSPHRASE) == (16, 12)
    assert recovery.MAXMEM == 64 * 1024 * 1024


def test_a_version_1_bundle_the_library_cannot_open_is_said_to_be_one(monkeypatch):
    # A FIPS provider refuses scrypt. The bundle is whole; this machine
    # cannot open it, and the message says where it can be.
    bundle = _v1_bundle(Fernet.generate_key())

    def refused(*args, **kwargs):
        raise ValueError("[digital envelope routines] unsupported")

    monkeypatch.setattr(recovery.hashlib, "scrypt", refused)
    with pytest.raises(
        RecoveryError, match="format version 1, derived with scrypt"
    ) as e:
        unwrap(bundle.encode() if isinstance(bundle, str) else bundle, PASS)
    assert "not a valid" not in str(e.value) and "without FIPS mode" in str(e.value)


def test_a_passphrase_source_that_does_not_end_is_refused_without_reading_it_all(
    tmp_path,
):
    import os
    import threading

    fifo = tmp_path / "pass.fifo"
    os.mkfifo(fifo, 0o600)
    read_done = threading.Event()
    waited_out = []

    def writer():
        with open(fifo, "wb") as f:
            f.write(b"x" * (keys_cli.MAX_SECRET_FILE_BYTES * 2))
            f.flush()
            # Held open, as a source that never ends is, until the read is over.
            waited_out.append(not read_done.wait(10))

    worker = threading.Thread(target=writer)
    worker.start()
    try:
        with pytest.raises(MigrationError, match="too large to hold a passphrase"):
            read_passphrase(str(fifo), confirm=True)
    finally:
        read_done.set()
        worker.join(30)
    assert waited_out == [False]


@pytest.mark.skipif(
    os.geteuid() != 0, reason="giving a file to another user needs root"
)
def test_a_passphrase_or_pin_file_another_user_owns_is_refused(tmp_path):
    path = tmp_path / "pass"
    path.write_bytes(PASS)
    path.chmod(0o600)
    os.chown(path, 65534, 65534)  # that user can read it, rewrite it, chmod it
    with pytest.raises(MigrationError, match="belongs to another user .uid 65534."):
        read_passphrase(str(path), confirm=True)
    os.chown(path, os.geteuid(), os.getegid())  # this user's own is taken
    assert read_passphrase(str(path), confirm=True) == PASS


def test_the_passphrase_file_read_is_the_one_checked(tmp_path, monkeypatch):
    private = tmp_path / "private"
    private.write_bytes(b"not this one")
    private.chmod(0o600)
    public = tmp_path / "public"
    public.write_bytes(PASS)
    public.chmod(0o644)
    link = tmp_path / "pass"
    link.symlink_to(private)
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        result = real_stat(path, *args, **kwargs)
        if str(path) == str(link):  # changed after the check, before the open
            link.unlink()
            link.symlink_to(public)
        return result

    monkeypatch.setattr(keys_cli.os, "stat", stat)
    with pytest.raises(MigrationError, match="can be read or changed by others"):
        read_passphrase(str(link), confirm=True)


def test_a_shared_fifo_is_refused_without_waiting_for_a_writer(tmp_path):
    import threading

    fifo = tmp_path / "pass.fifo"
    os.mkfifo(fifo, 0o600)
    fifo.chmod(0o644)
    raised = []

    def read():
        try:
            read_passphrase(str(fifo), confirm=True)
        except MigrationError as exc:
            raised.append(str(exc))

    worker = threading.Thread(target=read, daemon=True)
    worker.start()
    worker.join(10)
    try:
        assert not worker.is_alive(), "the reader waited on a FIFO others can write"
    finally:
        if worker.is_alive():  # let it go: open the other end
            with open(fifo, "wb"):
                pass
            worker.join(10)
    assert raised and "can be read or changed by others" in raised[0]


def _one_foreign_first(key):
    return {
        "0.enc": Fernet(Fernet.generate_key()).encrypt(b"x"),  # sorts first
        "a.enc": Fernet(key).encrypt(b"y"),
    }


def test_an_export_is_not_stopped_by_one_record_no_key_opens(tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key, _one_foreign_first(key))
    out = tmp_path / "bundle.json"
    export_recovery(store, {}, out, PASS)
    assert unwrap(out.read_bytes(), PASS) == key


def test_a_restore_is_not_stopped_by_one_record_no_key_opens(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, files=_one_foreign_first(key))
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(wrap(key, PASS))
    restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert TPMKeyProvider(store / "keys", tcti=soft_tpm).load_or_create() == key


def test_a_restore_whose_key_opens_none_of_the_records_is_refused(soft_tpm, tmp_path):
    foreign = {
        n: Fernet(Fernet.generate_key()).encrypt(b"x") for n in ("a.enc", "b.enc")
    }
    store = _store(tmp_path, files=foreign)
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(wrap(Fernet.generate_key(), PASS))
    before = _tree(store)
    with pytest.raises(MigrationError, match="does not decrypt any of the 2 stored"):
        restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert _tree(store) == before
