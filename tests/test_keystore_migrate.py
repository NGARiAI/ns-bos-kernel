"""`keys migrate --keystore`: a store on a sealed master key becomes one with
a keystore. Nothing in the store changes until every step is proved, a run
cut short at any point leaves a store that starts and reads everything, and
the recovery bundle written first restores the store on its own. A start
compares the keystore with the audit log. Every TPM here is a software one."""

import dataclasses
import fcntl
import json
import os

import pytest
from cryptography.fernet import Fernet

from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    check_audit_chain,
    keys_cli,
    keystore,
    recovery,
)
from core.kernel.data_plane.keys import KeyProviderError, keys_of_master
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.tpm import KEK_NAME, TPMKeyProvider

PASS = b"correct horse battery"


@pytest.fixture(autouse=True)
def quicker_bundles(monkeypatch):
    """The fewest PBKDF2 iterations a bundle may name, to keep the run short."""
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)


@pytest.fixture
def sealed(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(store, env, master key): a store on the tpm2 provider with its
    master key sealed, three records and an audit log."""
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    master = TPMKeyProvider.from_env(store / "keys", env).unseal()
    return store, env, master


def _snapshot(store) -> dict:
    """Every file under the store but the audit log and the lock, by bytes."""
    return {
        str(p.relative_to(store)): p.read_bytes()
        for p in sorted(store.rglob("*"))
        if p.is_file() and p.parent.name != "audit" and p.name != ".lock"
    }


def _keys(store) -> set[str]:
    return {p.name for p in (store / "keys").iterdir()} - {".lock"}


def _all_foreign(store) -> dict:
    """Every stored record replaced by one no key of the store opens: the
    keys are then not the data's, which one damaged record does not show.
    Returns what was there, to put back."""
    kept = {p: p.read_bytes() for p in (store / "encrypted").glob("*.enc")}
    for path in kept:
        path.write_bytes(Fernet(Fernet.generate_key()).encrypt(b"{}"))
    return kept


def _put_back(kept: dict) -> None:
    for path, data in kept.items():
        path.write_bytes(data)


def _reads_everything(store) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    assert [plane.retrieve_decrypted(f"record{n}") for n in range(3)] == [
        {"n": 0}, {"n": 1}, {"n": 2},
    ]  # fmt: skip
    assert plane.verify_audit_integrity()
    return plane


def _entries(store, action) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


def _migrate(store, env, tmp_path, name="bundle.json"):
    return keys_cli.migrate_keystore(store, env, tmp_path / name, PASS)


# -- the migration ---------------------------------------------------------------------


def test_a_sealed_master_key_becomes_a_keystore_and_no_stored_file_is_rewritten(
    sealed, tmp_path
):
    store, env, master = sealed
    records = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    state_id = SovereignDataPlane(str(store)).state_cipher.key_id
    lines = _migrate(store, env, tmp_path)

    kept = [n for n in _keys(store) if n.startswith("master.key.sealed.migrated-")]
    assert _keys(store) == {"keystore.json", KEK_NAME, *kept} and len(kept) == 1
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == records
    for name in ("keystore.json", KEK_NAME):
        assert (store / "keys" / name).stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "bundle.json").stat().st_mode & 0o777 == 0o600

    provider = TPMKeyProvider.from_env(store / "keys", env)
    assert provider.working_keys() == keys_of_master(master)
    opened = provider.open_keystore()
    assert [(k.purpose, k.origin) for k in opened.keys] == [
        ("records", "migrated"), ("state", "migrated"), ("audit", "migrated"),
    ]  # fmt: skip
    plane = _reads_everything(store)
    assert plane.state_cipher.key_id == state_id
    assert plane.key_provider.describe()["ok"] is True

    text = " ".join(lines)
    assert f"recovery bundle written to {tmp_path / 'bundle.json'}" in text
    assert (
        "record0.enc decrypts" in text and "the last keyed audit entry checks" in text
    )
    assert f"kept as {store / 'keys' / kept[0]}" in text
    assert "No stored file was rewritten" in text


def test_the_migration_is_recorded_before_the_keystore_is_put_in_place(
    sealed, tmp_path
):
    store, env, master = sealed
    _migrate(store, env, tmp_path)
    digest = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    (exported,) = _entries(store, "recovery_exported")
    (changed,) = _entries(store, "keystore_change")
    assert exported["resource"] == str(tmp_path / "bundle.json")
    assert exported["details"] == {"format": 3, "keystore": digest}
    assert changed["resource"] == "keystore.json" and changed["actor"] == "local"
    assert changed["details"] == {
        "sha256": digest, "previous": None, "serial": 1, "reason": "migrated",
    }  # fmt: skip
    assert "mac" in exported and "mac" in changed
    assert (
        check_audit_chain(
            store / "audit" / "sovereign_audit.log", keys_of_master(master).audit
        )
        is None
    )


def test_nothing_the_migration_writes_or_says_holds_a_key(sealed, tmp_path, capsys):
    store, env, master = sealed
    lines = _migrate(store, env, tmp_path)
    kek = TPMKeyProvider.from_env(store / "keys", env).unseal_kek()
    written = b"".join(
        p.read_bytes() for p in [*store.rglob("*"), tmp_path / "bundle.json"]
        if p.is_file()
    )  # fmt: skip
    said = " ".join(lines).encode() + capsys.readouterr().out.encode()
    import base64

    for secret in (master, base64.urlsafe_b64decode(master).hex().encode(),
                   kek.hex().encode(), base64.b64encode(kek),
                   base64.urlsafe_b64encode(kek), PASS):  # fmt: skip
        assert secret not in written and secret not in said


def test_an_empty_store_migrates_and_says_there_was_nothing_to_test(
    soft_tpm, master_key_sealed, tmp_path, monkeypatch
):
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_KEY_PROVIDER": "tpm2",
           "NGARI_TPM_TCTI": soft_tpm}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store))
    lines = _migrate(store, env, tmp_path)
    assert "no encrypted files to test" in " ".join(lines)
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("first", {"n": 1})
    assert SovereignDataPlane(str(store)).retrieve_decrypted("first") == {"n": 1}


def test_a_kek_keeps_the_pcr_policy_the_master_key_was_sealed_under(sealed, tmp_path):
    store, env, master = sealed
    TPMKeyProvider.from_env(store / "keys", env).reseal(master, "sha256:7")
    _migrate(store, env, tmp_path)
    provider = TPMKeyProvider.from_env(store / "keys", env)
    assert provider.kek_holder().pcrs() == "sha256:7"
    _reads_everything(store)


def test_a_second_run_changes_nothing(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    before = _snapshot(store)
    log = (store / "audit" / "sovereign_audit.log").read_bytes()
    lines = _migrate(store, env, tmp_path, "second.json")
    assert "is in place (serial 1) and opens. Nothing to migrate." in lines[0]
    assert len(lines) == 1 and not (tmp_path / "second.json").exists()
    assert _snapshot(store) == before
    assert (store / "audit" / "sovereign_audit.log").read_bytes() == log


# -- what is refused, with nothing changed ---------------------------------------------


def _refused(store, env, tmp_path, match, error=MigrationError):
    before = _snapshot(store)
    with pytest.raises(error, match=match):
        _migrate(store, env, tmp_path, "refused.json")
    assert _snapshot(store) == before
    _reads_everything(store)


def test_a_bundle_that_exists_is_not_overwritten(sealed, tmp_path):
    store, env, _master = sealed
    (tmp_path / "refused.json").write_text("mine")
    _refused(store, env, tmp_path, "already exists; it was not overwritten")
    assert (tmp_path / "refused.json").read_text() == "mine"


def test_a_bundle_file_that_appears_meanwhile_is_not_taken_for_this_runs(
    sealed, tmp_path, monkeypatch
):
    store, env, _master = sealed
    real = recovery.wrap_keystore

    def wrap(kek, data, passphrase):
        (tmp_path / "bundle.json").write_text("someone else's file")
        return real(kek, data, passphrase)

    monkeypatch.setattr(keys_cli.recovery, "wrap_keystore", wrap)
    before = _snapshot(store)
    with pytest.raises(MigrationError, match="already exists; it was not") as info:
        _migrate(store, env, tmp_path)
    # The file is not this run's, so the operator is not told to delete it.
    assert "delete it" not in str(info.value)
    assert (tmp_path / "bundle.json").read_text() == "someone else's file"
    assert _snapshot(store) == before


def test_a_file_is_kept_under_a_name_of_its_own_and_never_over_another(
    tmp_path, monkeypatch
):
    from datetime import datetime

    class Noon(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 11, 21, 12, 0, 0, tzinfo=tz)

    monkeypatch.setattr(keys_cli, "datetime", Noon)
    names = []
    for content in ("first", "second", "third"):
        (tmp_path / "kek.sealed").write_text(content)
        names.append(keys_cli._kept_as(tmp_path / "kek.sealed", "unused").name)
    assert names == [
        "kek.sealed.unused-20261121T120000Z",
        "kek.sealed.unused-20261121T120000Z.1",
        "kek.sealed.unused-20261121T120000Z.2",
    ]
    assert [(tmp_path / n).read_text() for n in names] == ["first", "second", "third"]
    assert not (tmp_path / "kek.sealed").exists()


def test_a_short_passphrase_is_refused(sealed, tmp_path):
    store, env, _master = sealed
    with pytest.raises(KeyProviderError, match="at least 12 characters"):
        keys_cli.migrate_keystore(store, env, tmp_path / "b.json", b"short")
    assert not (tmp_path / "b.json").exists() and "keystore.json" not in _keys(store)


def test_a_master_key_that_does_not_open_the_data_is_not_migrated(sealed, tmp_path):
    store, env, _master = sealed
    kept = _all_foreign(store)
    before = _snapshot(store)
    with pytest.raises(
        MigrationError, match="is not a key that decrypts any of the 3 stored"
    ):
        _migrate(store, env, tmp_path)
    assert _snapshot(store) == before and not (tmp_path / "bundle.json").exists()
    _put_back(kept)


def test_an_audit_log_under_another_key_stops_the_migration(sealed, tmp_path):
    store, env, _master = sealed
    log = store / "audit" / "sovereign_audit.log"
    append_audit(log, "store_encrypted", "system", "x", {}, bytes(32))
    before = _snapshot(store)
    with pytest.raises(MigrationError, match="last keyed audit entry does not check"):
        _migrate(store, env, tmp_path)
    assert _snapshot(store) == before and not (tmp_path / "bundle.json").exists()


def test_a_plaintext_key_must_be_sealed_first_and_must_be_the_same_key(
    sealed, tmp_path, monkeypatch
):
    store, env, master = sealed
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    before = _snapshot(store)
    with pytest.raises(MigrationError, match="hold different keys"):
        _migrate(store, env, tmp_path)
    assert _snapshot(store) == before
    # The same key left in plain text does not stop it, and is said.
    (store / "keys" / "master.key").write_bytes(master)
    lines = _migrate(store, env, tmp_path)
    assert "master.key is still there" in lines[-1]
    assert (store / "keys" / "master.key").read_bytes() == master


def test_a_store_that_was_never_sealed_has_nothing_to_migrate(tmp_path, monkeypatch):
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store)).store_encrypted("k", {"v": 1})
    with pytest.raises(MigrationError, match="is not sealed yet. Seal it with `keys"):
        _migrate(store, env, tmp_path)
    (store / "keys" / "master.key").unlink()
    with pytest.raises(MigrationError, match="nothing to migrate"):
        _migrate(store, env, tmp_path)
    assert _keys(store) == set()


def test_a_sealed_key_of_another_tpm_is_not_migrated(sealed, other_tpm, tmp_path):
    store, env, _master = sealed
    before = _snapshot(store)
    with pytest.raises(KeyProviderError, match="different TPM owner hierarchy"):
        _migrate(store, {**env, "NGARI_TPM_TCTI": other_tpm}, tmp_path)
    assert _snapshot(store) == before and not (tmp_path / "bundle.json").exists()


def test_one_key_command_at_a_time(sealed, tmp_path):
    store, env, _master = sealed
    fd = os.open(store / "keys" / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(MigrationError, match="another key command is running"):
            _migrate(store, env, tmp_path)
    finally:
        os.close(fd)
    assert "keystore.json" not in _keys(store)
    _migrate(store, env, tmp_path)  # the lock went with its holder


# -- a step that fails ------------------------------------------------------------------


def _fail_sealing(monkeypatch):
    real = TPMKeyProvider.seal

    def seal(self, key, pcrs=None):
        if self.sealed_file.name == KEK_NAME:
            raise KeyProviderError("the TPM did not answer")
        return real(self, key, pcrs)

    monkeypatch.setattr(TPMKeyProvider, "seal", seal)


def _fail_proof(monkeypatch):
    other = keys_of_master(Fernet.generate_key())
    monkeypatch.setattr(keys_cli.keystore, "working_keys", lambda opened: other)


def _fail_audit(monkeypatch):
    def no_log(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", no_log)


def _fail_publish(monkeypatch):
    real = keys_cli.publish_new_file

    def publish(path, data):
        if path.name == "keystore.json":
            raise OSError(28, "No space left on device")
        return real(path, data)

    monkeypatch.setattr(keys_cli, "publish_new_file", publish)


def _lose_publish(monkeypatch):
    real = keys_cli.publish_new_file
    monkeypatch.setattr(
        keys_cli,
        "publish_new_file",
        lambda path, data: False if path.name == "keystore.json" else real(path, data),
    )


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        (_fail_sealing, "the TPM did not answer"),
        (_fail_proof, "not the keys the store runs on"),
        (_fail_audit, "audit entry could not be written"),
        (_fail_publish, "No space left on device"),
        (_lose_publish, "another process wrote a keystore meanwhile"),
    ],
    ids=["sealing", "proof", "audit entry", "writing the keystore", "a lost race"],
)
def test_a_step_that_fails_leaves_the_store_as_it_was(
    sealed, tmp_path, monkeypatch, fail, message
):
    store, env, _master = sealed
    before = _snapshot(store)
    with monkeypatch.context() as patch:
        fail(patch)
        with pytest.raises(MigrationError, match=message) as info:
            _migrate(store, env, tmp_path)
    # No keystore, and the sealed key-encryption key that protected nothing is gone.
    assert _snapshot(store) == before
    assert "Nothing in the store was changed" in str(info.value)
    assert f"{tmp_path / 'bundle.json'} holds a key no store uses" in str(info.value)
    _reads_everything(store)
    # The same command, run again with another bundle file, goes through.
    _migrate(store, env, tmp_path, "again.json")
    _reads_everything(store)
    assert "keystore.json" in _keys(store)


# -- a run that is cut short ------------------------------------------------------------


class PowerCut(BaseException):
    """Not an error the command handles: the process is gone."""


def _cut(monkeypatch, target, name, when):
    """Raise PowerCut from target.name: before it runs, or after it has."""
    real = getattr(target, name)
    armed = [True]

    def cut(*args, **kwargs):
        watched = any(getattr(a, "name", "") in when["files"] for a in args) or (
            hasattr(args[0], "sealed_file")
            and args[0].sealed_file.name in when["files"]
        )
        if not (armed[0] and watched):
            return real(*args, **kwargs)
        armed[0] = False
        if when["after"]:
            real(*args, **kwargs)
        raise PowerCut

    monkeypatch.setattr(target, name, cut)


CUTS = {
    "before the bundle is written": (keys_cli, "publish_new_file",
                                     {"files": {"bundle.json"}, "after": False}),
    "after the bundle is written": (keys_cli, "publish_new_file",
                                    {"files": {"bundle.json"}, "after": True}),
    "after the KEK is sealed": (TPMKeyProvider, "seal",
                                {"files": {KEK_NAME}, "after": True}),
    "before the keystore is in place": (keys_cli, "publish_new_file",
                                        {"files": {"keystore.json"}, "after": False}),
    "after the keystore is in place": (keys_cli, "publish_new_file",
                                       {"files": {"keystore.json"}, "after": True}),
    "before the master key is renamed": (keys_cli.os, "rename",
                                         {"files": {"master.key.sealed"},
                                          "after": False}),
    "after the master key is renamed": (keys_cli.os, "rename",
                                        {"files": {"master.key.sealed"},
                                         "after": True}),
}  # fmt: skip


# The cuts that come after the one step that puts the keystore in place.
IN_PLACE_AFTER = {
    "after the keystore is in place",
    "before the master key is renamed",
    "after the master key is renamed",
}


@pytest.mark.parametrize("point", CUTS)
def test_a_run_cut_short_anywhere_leaves_a_store_that_starts_and_reads_everything(
    sealed, tmp_path, monkeypatch, point
):
    store, env, master = sealed
    target, name, when = CUTS[point]
    with monkeypatch.context() as patch:
        _cut(patch, target, name, when)
        with pytest.raises(PowerCut):
            _migrate(store, env, tmp_path)
    # Whichever layout the cut left, the store starts and reads everything,
    # on the same keys, and goes on writing.
    plane = _reads_everything(store)
    assert plane.key_provider.working_keys() == keys_of_master(master)
    plane.store_encrypted("after the cut", {"n": 7})
    in_place = "keystore.json" in _keys(store)
    assert in_place == (point in IN_PLACE_AFTER)
    # The command run again finishes the work, and nothing was deleted.
    lines = _migrate(store, env, tmp_path, "again.json")
    assert "keystore.json" in _keys(store) and "master.key.sealed" not in _keys(store)
    assert any(n.startswith("master.key.sealed.migrated-") for n in _keys(store))
    assert (tmp_path / "again.json").exists() != in_place
    if in_place:
        assert "Nothing to migrate" in lines[0]
    plane = _reads_everything(store)
    assert plane.retrieve_decrypted("after the cut") == {"n": 7}
    assert plane.key_provider.working_keys() == keys_of_master(master)


def test_a_sealed_kek_left_by_a_cut_short_run_is_kept_under_another_name(
    sealed, tmp_path, monkeypatch
):
    store, env, _master = sealed
    with monkeypatch.context() as patch:
        _cut(patch, TPMKeyProvider, "seal", {"files": {KEK_NAME}, "after": True})
        with pytest.raises(PowerCut):
            _migrate(store, env, tmp_path)
    left = (store / "keys" / KEK_NAME).read_bytes()
    _migrate(store, env, tmp_path, "again.json")
    (unused,) = [n for n in _keys(store) if n.startswith(f"{KEK_NAME}.unused-")]
    assert (store / "keys" / unused).read_bytes() == left
    assert (store / "keys" / KEK_NAME).read_bytes() != left
    _reads_everything(store)


def test_a_sealed_master_key_that_is_not_the_keystores_is_left_alone(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    # Another store's sealed master key, dropped beside the keystore.
    other = TPMKeyProvider(tmp_path / "other", tcti=env["NGARI_TPM_TCTI"])
    (tmp_path / "other").mkdir()
    other.seal(Fernet.generate_key())
    blob = other.sealed_file.read_bytes()
    (store / "keys" / "master.key.sealed").write_bytes(blob)
    lines = _migrate(store, env, tmp_path, "second.json")
    assert "is not the key this keystore was made of and was left as it is" in lines[1]
    assert (store / "keys" / "master.key.sealed").read_bytes() == blob


# -- the bundle restores the store on its own -------------------------------------------


def _lose_the_tpm(store, env, other_tpm) -> dict:
    """The board was replaced: the same files on a TPM that sealed none of them."""
    return {**env, "NGARI_TPM_TCTI": other_tpm}


def test_the_bundle_written_first_restores_the_store_on_another_tpm(
    sealed, other_tpm, tmp_path, monkeypatch
):
    store, env, master = sealed
    _migrate(store, env, tmp_path)
    new = _lose_the_tpm(store, env, other_tpm)
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    with pytest.raises(KeyProviderError, match="different TPM owner hierarchy"):
        SovereignDataPlane(str(store))
    keystore_before = (store / "keys" / "keystore.json").read_bytes()
    lines = keys_cli.restore(store, new, tmp_path / "bundle.json", PASS)
    assert f"sealed into the TPM at {store / 'keys' / KEK_NAME}" in lines[0]
    assert any("did not unseal here; kept as" in line for line in lines)
    assert (store / "keys" / "keystore.json").read_bytes() == keystore_before
    assert any(n.startswith(f"{KEK_NAME}.unusable-") for n in _keys(store))
    plane = _reads_everything(store)
    assert plane.key_provider.working_keys() == keys_of_master(master)
    (entry,) = _entries(store, "key_restored")
    assert entry["details"]["keystore"] == keystore.digest(keystore_before)
    assert entry["details"]["rebound"] is False and "mac" in entry


def test_the_bundle_alone_restores_a_store_whose_keys_directory_is_gone(
    sealed, other_tpm, tmp_path, monkeypatch
):
    store, env, master = sealed
    _migrate(store, env, tmp_path)
    for path in (store / "keys").iterdir():
        path.unlink()
    new = _lose_the_tpm(store, env, other_tpm)
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    with pytest.raises(KeyProviderError, match="has no key, and encrypted data exists"):
        SovereignDataPlane(str(store))
    lines = keys_cli.restore(store, new, tmp_path / "bundle.json", PASS)
    assert any("keystore from the bundle written to" in line for line in lines)
    assert _keys(store) == {"keystore.json", KEK_NAME}
    plane = _reads_everything(store)
    assert plane.key_provider.working_keys() == keys_of_master(master)
    restored = _entries(store, "keystore_change")[-1]
    assert restored["details"]["reason"] == "restored" and "mac" in restored
    # A second run finds everything in place.
    again = keys_cli.restore(store, new, tmp_path / "bundle.json", PASS)
    assert again == [
        f"{store / 'keys' / KEK_NAME} already holds this key. Nothing changed."
    ]
    assert len(_entries(store, "key_restored")) == 1


def test_a_restore_cut_short_refuses_to_start_until_it_is_run_again(
    sealed, other_tpm, tmp_path, monkeypatch
):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    for path in (store / "keys").iterdir():
        path.unlink()
    new = _lose_the_tpm(store, env, other_tpm)
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    with monkeypatch.context() as patch:
        _cut(patch, keys_cli, "publish_new_file",
             {"files": {"keystore.json"}, "after": True})  # fmt: skip
        with pytest.raises(PowerCut):
            keys_cli.restore(store, new, tmp_path / "bundle.json", PASS)
    # The keystore is there and its key is not sealed yet: no key is made.
    with pytest.raises(KeyProviderError, match="Restore it from a recovery bundle"):
        SovereignDataPlane(str(store))
    assert _keys(store) == {"keystore.json"}
    keys_cli.restore(store, new, tmp_path / "bundle.json", PASS)
    _reads_everything(store)


def test_a_restore_never_replaces_what_it_cannot_prove(sealed, tmp_path):
    store, env, master = sealed
    _migrate(store, env, tmp_path)
    bundle = tmp_path / "bundle.json"
    with pytest.raises(KeyProviderError, match="passphrase is wrong"):
        keys_cli.restore(store, env, bundle, b"another passphrase")
    # A keystore on disk under another key-encryption key.
    path = store / "keys" / "keystore.json"
    good = path.read_bytes()
    path.write_bytes(keystore.dump(keystore.from_master(master), keystore.new_kek()))
    before = _snapshot(store)
    with pytest.raises(MigrationError, match="does not open with the bundle's key-enc"):
        keys_cli.restore(store, env, bundle, PASS)
    assert _snapshot(store) == before
    path.write_bytes(good)
    # A sealed key-encryption key that unseals here to another key.
    kek_file = store / "keys" / KEK_NAME
    held = kek_file.read_bytes()
    kek_file.unlink()
    import base64

    holder = TPMKeyProvider.from_env(store / "keys", env).kek_holder()
    holder.seal(base64.urlsafe_b64encode(keystore.new_kek()))
    before = _snapshot(store)
    with pytest.raises(MigrationError, match="already holds a different key"):
        keys_cli.restore(store, env, bundle, PASS)
    assert _snapshot(store) == before
    kek_file.write_bytes(held)
    # Stored data none of the keystore's keys opens.
    kept = _all_foreign(store)
    with pytest.raises(MigrationError, match="no records key in the keystore decrypts"):
        keys_cli.restore(store, env, bundle, PASS)
    _put_back(kept)
    _reads_everything(store)


def test_a_sealed_kek_of_another_store_stops_a_restore_before_a_keystore_is_written(
    sealed, tmp_path
):
    import base64

    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    for path in (store / "keys").iterdir():
        path.unlink()
    # All that is in the keys directory: a key-encryption key that unseals
    # here and is not the bundle's.
    holder = TPMKeyProvider.from_env(store / "keys", env).kek_holder()
    holder.seal(base64.urlsafe_b64encode(keystore.new_kek()))
    before = _snapshot(store)
    changes = len(_entries(store, "keystore_change"))
    with pytest.raises(MigrationError, match="already holds a different key"):
        keys_cli.restore(store, env, tmp_path / "bundle.json", PASS)
    assert _snapshot(store) == before and "keystore.json" not in _keys(store)
    assert len(_entries(store, "keystore_change")) == changes


def test_a_newer_keystore_on_disk_is_kept_and_an_older_one_is_not_built_on(
    sealed, tmp_path
):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    provider = TPMKeyProvider.from_env(store / "keys", env)
    kek = provider.unseal_kek()
    path = store / "keys" / "keystore.json"
    first = path.read_bytes()
    newer = keystore.dump(dataclasses.replace(keystore.load(first, kek), serial=2), kek)
    # The bundle of serial 2, restored over serial 1 on disk: refused.
    newer_bundle = tmp_path / "newer.json"
    newer_bundle.write_bytes(recovery.wrap_keystore(kek, newer, PASS))
    (store / "keys" / KEK_NAME).unlink()
    with pytest.raises(MigrationError, match=r"\(serial 1\) is older than the bundle"):
        keys_cli.restore(store, env, newer_bundle, PASS)
    assert path.read_bytes() == first and KEK_NAME not in _keys(store)
    # The bundle of serial 1, restored where serial 2 is on disk: disk is kept.
    path.write_bytes(newer)
    lines = keys_cli.restore(store, env, tmp_path / "bundle.json", PASS)
    assert path.read_bytes() == newer
    # What is recorded is the keystore the store runs on, not the bundle's copy.
    (entry,) = _entries(store, "key_restored")
    assert entry["details"]["keystore"] == keystore.digest(newer)
    assert entry["details"]["keystore"] != keystore.digest(first)
    assert any("(serial 2) is newer than the bundle's copy and is kept" in x
               for x in lines)  # fmt: skip


def test_a_restore_can_bind_the_kek_to_pcrs(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    lines = keys_cli.restore(store, env, tmp_path / "bundle.json", PASS, "sha256:7")
    assert "is bound to PCRs sha256:7" in lines[0]
    assert (
        TPMKeyProvider.from_env(store / "keys", env).kek_holder().pcrs() == "sha256:7"
    )
    (entry,) = _entries(store, "key_restored")
    assert (
        entry["details"]["rebound"] is True and entry["details"]["pcrs"] == "sha256:7"
    )
    _reads_everything(store)
    before = _snapshot(store)
    with pytest.raises(KeyProviderError, match="PCR selection must look like"):
        keys_cli.restore(store, env, tmp_path / "bundle.json", PASS, "sha512:7")
    assert _snapshot(store) == before


def test_an_older_bundle_of_the_master_key_restores_only_the_old_layout(
    sealed, tmp_path
):
    store, env, master = sealed
    old = tmp_path / "old.json"
    keys_cli.export_recovery(store, env, old, PASS)
    assert recovery.format_version(old.read_bytes()) == 2
    _migrate(store, env, tmp_path)
    before = _snapshot(store)
    with pytest.raises(
        MigrationError, match="this store has a keystore, and .* version 2"
    ):
        keys_cli.restore(store, env, old, PASS)
    assert _snapshot(store) == before
    # With the keystore moved aside by hand, it restores the layout it was made for.
    for name in ("keystore.json", KEK_NAME):
        (store / "keys" / name).rename(tmp_path / name)
    for path in (store / "keys").glob("master.key.sealed.migrated-*"):
        path.rename(tmp_path / "sealed.away")
    keys_cli.restore(store, env, old, PASS)
    assert TPMKeyProvider.from_env(store / "keys", env).unseal() == master
    _reads_everything(store)


def test_export_recovery_on_a_keystore_writes_a_bundle_that_restores_it(
    sealed, other_tpm, tmp_path, monkeypatch
):
    store, env, master = sealed
    _migrate(store, env, tmp_path)
    out = tmp_path / "later.json"
    lines = keys_cli.export_recovery(store, env, out, PASS)
    assert "restores the store on its own" in lines[1] and "(serial 1)" in lines[1]
    assert recovery.format_version(out.read_bytes()) == 3
    data = (store / "keys" / "keystore.json").read_bytes()
    kek = TPMKeyProvider.from_env(store / "keys", env).unseal_kek()
    assert recovery.unwrap_keystore(out.read_bytes(), PASS) == (kek, data)
    exported = _entries(store, "recovery_exported")[-1]
    assert exported["resource"] == str(out)
    assert exported["details"] == {"format": 3, "keystore": keystore.digest(data)}
    with pytest.raises(MigrationError, match="already exists; it was not overwritten"):
        keys_cli.export_recovery(store, env, out, PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    keys_cli.restore(store, _lose_the_tpm(store, env, other_tpm), out, PASS)
    assert _reads_everything(store).key_provider.working_keys() == keys_of_master(
        master
    )


# -- a start compares the keystore with the audit log -----------------------------------


def _another_keystore(store, env) -> bytes:
    """A whole keystore under the same key-encryption key that is not the
    one the log recorded: what an older copy put back would be."""
    provider = TPMKeyProvider.from_env(store / "keys", env)
    kek = provider.unseal_kek()
    opened = keystore.load(provider.read_keystore(), kek)
    return keystore.dump(dataclasses.replace(opened, serial=2), kek)


def test_a_keystore_the_log_did_not_record_stops_the_start(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    path = store / "keys" / "keystore.json"
    recorded = path.read_bytes()
    path.write_bytes(_another_keystore(store, env))
    with pytest.raises(KeyProviderError) as info:
        SovereignDataPlane(str(store))
    text = str(info.value)
    assert "the audit log last recorded another keystore file" in text
    assert (
        "an older copy may have been put back" in text and "Refusing to start" in text
    )
    assert "python -m core.kernel keys accept-keystore" in text
    path.write_bytes(recorded)
    _reads_everything(store)


def test_an_administrator_can_accept_the_keystore_that_is_in_place(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    path = store / "keys" / "keystore.json"
    path.write_bytes(_another_keystore(store, env))
    lines = keys_cli.accept_keystore(store, env, "operator:ana")
    digest = keystore.digest(path.read_bytes())
    (line,) = lines
    assert line == (
        f"{path} (serial 2, SHA-256 {digest}) is recorded as the keystore this "
        "store runs on."
    )
    (entry,) = _entries(store, "keystore_accepted")
    assert entry["actor"] == "operator:ana" and entry["resource"] == "keystore.json"
    assert entry["details"] == {"sha256": digest, "serial": 2} and "mac" in entry
    _reads_everything(store)


def test_a_log_with_no_record_of_a_keystore_stops_the_start(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    log = store / "audit" / "sovereign_audit.log"
    log.rename(tmp_path / "log.away")
    with pytest.raises(KeyProviderError, match="audit log has no record of a keystore"):
        SovereignDataPlane(str(store))
    keys_cli.accept_keystore(store, env)
    plane = SovereignDataPlane(str(store))
    assert plane.retrieve_decrypted("record2") == {"n": 2}


def test_a_record_anyone_could_have_written_vouches_for_nothing(sealed, tmp_path):
    store, env, _master = sealed
    _migrate(store, env, tmp_path)
    path = store / "keys" / "keystore.json"
    other = _another_keystore(store, env)
    details = {"sha256": keystore.digest(other), "previous": None, "serial": 2,
               "reason": "migrated"}  # fmt: skip
    log = store / "audit" / "sovereign_audit.log"
    # With no MAC, and with a MAC under a key that is not the store's.
    for mac_key in (None, bytes(32)):
        append_audit(log, "keystore_change", "local", "keystore.json", details, mac_key)
        path.write_bytes(other)
        with pytest.raises(
            KeyProviderError, match="does not check under this keystore"
        ):
            SovereignDataPlane(str(store))


def test_accepting_needs_a_keystore_that_opens(sealed, tmp_path):
    store, env, _master = sealed
    with pytest.raises(MigrationError, match="no keystore at"):
        keys_cli.accept_keystore(store, env)
    _migrate(store, env, tmp_path)
    path = store / "keys" / "keystore.json"
    body = json.loads(path.read_text())
    body["keys"][0]["state"] = "retired"
    path.write_text(json.dumps(body))
    with pytest.raises(KeyProviderError, match="changed after it was written"):
        keys_cli.accept_keystore(store, env)
    assert _entries(store, "keystore_accepted") == []


# -- status and the other commands ------------------------------------------------------


def test_status_shows_the_keystore_without_loading_a_key(sealed, tmp_path, monkeypatch):
    store, env, master = sealed
    before = keys_cli.status(store, env)["keystore"]
    assert before == {
        "present": False, "mode": None, "contents": None, "recovery_bundle": None,
        "sealed_kek": {"present": False, "mode": None, "pcrs": None},
    }  # fmt: skip
    _migrate(store, env, tmp_path)
    monkeypatch.setattr(
        TPMKeyProvider, "unseal", lambda self: pytest.fail("status used the TPM")
    )
    facts = keys_cli.status(store, env)
    data = (store / "keys" / "keystore.json").read_bytes()
    assert facts["sealed_key"]["present"] is False
    assert facts["keystore"]["present"] is True and facts["keystore"]["mode"] == "0o600"
    assert facts["keystore"]["contents"] == keystore.summary(data)
    assert [k["purpose"] for k in facts["keystore"]["contents"]["keys"]] == [
        "records", "state", "audit",
    ]  # fmt: skip
    assert facts["keystore"]["sealed_kek"] == {
        "present": True, "mode": "0o600", "pcrs": None,
    }  # fmt: skip
    assert master.decode() not in json.dumps(facts)
    # The bundle the migration wrote first is of this keystore.
    assert facts["keystore"]["recovery_bundle"] == {
        "last_export_of_keystore": keystore.digest(data),
        "holds_this_keystore": True,
    }
    (store / "keys" / "keystore.json").write_bytes(b"{}")
    broken = keys_cli.status(store, env)["keystore"]
    assert broken["contents"] is None and broken["recovery_bundle"] is None


def test_the_commands_that_need_the_stores_keys_get_the_keystores(sealed, tmp_path):
    store, env, master = sealed
    assert keys_cli.current_keys(store, env) == keys_of_master(master)
    _migrate(store, env, tmp_path)
    assert keys_cli.current_keys(store, env) == keys_of_master(master)
    _all_foreign(store)
    with pytest.raises(MigrationError, match="holds no records key that decrypts"):
        keys_cli.current_keys(store, env)


def test_the_command_line(sealed, tmp_path, capsys):
    store, env, _master = sealed
    secret = tmp_path / "pass.txt"
    secret.write_bytes(PASS + b"\n")
    secret.chmod(0o600)
    assert keys_cli.cli(["migrate", "--keystore"], env) == 1
    assert "--keystore needs --bundle-out" in capsys.readouterr().err
    assert keys_cli.cli(["migrate", "--bundle-out", str(tmp_path / "b.json")], env) == 1
    assert "go with --keystore" in capsys.readouterr().err
    assert "keystore.json" not in _keys(store)
    argv = ["migrate", "--keystore", "--bundle-out", str(tmp_path / "b.json"),
            "--passphrase-file", str(secret)]  # fmt: skip
    assert keys_cli.cli(argv, env) == 0
    out = capsys.readouterr().out
    assert "keystore written to" in out and PASS.decode() not in out
    assert keys_cli.cli(["accept-keystore"], env) == 0
    assert "is recorded as the keystore this store runs on" in capsys.readouterr().out
    assert keys_cli.cli(["status"], env) == 0
    assert json.loads(capsys.readouterr().out)["keystore"]["present"] is True
    _reads_everything(store)


def test_a_migration_whose_keystore_landed_finishes_and_keeps_the_bundle(
    sealed, tmp_path, monkeypatch
):
    import errno

    from core.kernel.data_plane import keys

    store, env, _master = sealed
    real = keys._sync_directory

    def sync(directory):
        if (directory / "keystore.json").exists():
            raise OSError(errno.EIO, "Input/output error")
        return real(directory)

    with monkeypatch.context() as patch:
        patch.setattr(keys, "_sync_directory", sync)
        lines = _migrate(store, env, tmp_path)
    assert "the keystore is in place, and the step after it failed" in lines[0]
    assert not any("delete it" in line for line in lines)
    assert "master.key.sealed" not in _keys(store)  # renamed and kept
    assert any(n.startswith("master.key.sealed.migrated-") for n in _keys(store))
    _reads_everything(store)
