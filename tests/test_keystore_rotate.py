"""`keys rotate`: a store with a keystore gets a new records key. The key
that was active stays, read-only, and opens everything it wrote; no stored
file is rewritten and no key is removed. The change is recorded before the
file is replaced, and a run cut short at any point leaves a store that
starts and reads everything. Every TPM here is a software one."""

import dataclasses
import json
import threading

import pytest
from cryptography.fernet import Fernet, InvalidToken

from core.kernel.data_plane import (
    SovereignDataPlane,
    keys_cli,
    keystore,
    record_cipher,
    recovery,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.record_cipher import RecordCipher
from core.kernel.data_plane.tpm import TPMKeyProvider

PASS = b"correct horse battery"


class _Free:
    """A kernel lock nobody holds."""

    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


@pytest.fixture(autouse=True)
def quicker_bundles(monkeypatch):
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)


@pytest.fixture
def migrated(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(store, env): a store with a keystore and three records written
    under its first records key."""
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
    keys_cli.migrate_keystore(store, env, tmp_path / "bundle.json", PASS)
    return store, env


def _rotate(store, env, **kwargs):
    return keys_cli.rotate(store, env, hold_lock=_no_kernel, **kwargs)


def _opened(store, env) -> keystore.Keystore:
    return TPMKeyProvider.from_env(store / "keys", env).open_keystore()


def _entries(store, action) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


def _reads_everything(store, extra=()) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    for name, value in extra:
        assert plane.retrieve_decrypted(name) == value
    assert plane.verify_audit_integrity()
    return plane


# -- the keystore after a rotation -----------------------------------------------------


def test_a_rotation_adds_one_active_key_and_keeps_every_other_as_it_was():
    first = keystore.from_master(Fernet.generate_key())
    second = keystore.rotated(first, "records")
    third = keystore.rotated(second, "records")
    assert (first.serial, second.serial, third.serial) == (1, 2, 3)
    was = first.active("records")
    assert second.active("records").id not in {k.id for k in first.keys}
    assert second.active("records").origin == "generated"
    assert second.active("records").secret != was.secret
    # The key that was active is read-only now, with the same bytes.
    (kept,) = [k for k in second.keys if k.id == was.id]
    assert kept == dataclasses.replace(was, state="read-only")
    for purpose in ("state", "audit"):
        assert second.active(purpose) == first.active(purpose)
    assert [k.id for k in third.readable("records")] == [
        third.active("records").id, second.active("records").id, was.id,
    ]  # fmt: skip
    assert len(third.keys) == 5 and first.serial == 1  # the first is untouched
    with pytest.raises(keystore.KeystoreError, match="unknown key purpose"):
        keystore.rotated(first, "backups")


# -- the command -----------------------------------------------------------------------


def test_the_audit_key_is_said_to_check_entries_and_the_others_to_open_records(
    migrated,
):
    store, env = migrated
    audit = _rotate(store, env, purpose="audit")[0]
    assert "is read-only and still checks the entries it wrote." in audit
    assert "opens" not in audit
    for purpose in ("records", "state"):
        said = _rotate(store, env, purpose=purpose)[0]
        assert said.endswith("is read-only and still opens what it wrote.")


def test_new_records_go_under_the_new_key_and_old_ones_still_open(migrated):
    store, env = migrated
    before = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    first = _opened(store, env).active("records")
    lines = _rotate(store, env)
    opened = _opened(store, env)
    new = opened.active("records")
    assert new.id != first.id and opened.serial == 2
    assert f"new records key {new.id} is active (keystore serial 2)" in lines[0]
    assert f"key {first.id} is read-only" in lines[0]
    assert lines[1] == "No stored file was rewritten."
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == before

    plane = _reads_everything(store)
    plane.store_encrypted("after", {"n": 9})
    token = (store / "encrypted" / "after.enc").read_bytes()
    # The new key is an AES-256 key, and the record names it.
    assert (first.algorithm, new.algorithm) == ("fernet", "aes-256-gcm")
    assert record_cipher.key_id_of(token) == new.id
    assert json.loads(record_cipher.unseal(new.secret, "after", token)) == {"n": 9}
    with pytest.raises(InvalidToken):
        RecordCipher([first.record_key()]).decrypt("after", token)
    # And an old record is still under the first key only.
    old = (store / "encrypted" / "record0.enc").read_bytes()
    assert json.loads(Fernet(first.fernet_key()).decrypt(old)) == {"n": 0}
    _reads_everything(store, [("after", {"n": 9})])


def test_keys_rotated_three_times_all_stay_and_all_read(migrated):
    store, env = migrated
    written = []
    for turn in range(3):
        _rotate(store, env)
        plane = _reads_everything(store, written)
        plane.store_encrypted(f"turn{turn}", {"turn": turn})
        written.append((f"turn{turn}", {"turn": turn}))
    opened = _opened(store, env)
    records = [k for k in opened.keys if k.purpose == "records"]
    assert opened.serial == 4 and len(records) == 4
    assert [k.state for k in records] == ["read-only"] * 3 + ["active"]
    _reads_everything(store, written)


def test_the_audit_and_state_keys_do_not_change_with_the_records_key(migrated):
    store, env = migrated
    before = SovereignDataPlane(str(store))
    sealed_state = before.state_cipher.encrypt(b"agent state")
    was = _opened(store, env)
    _rotate(store, env)
    now = _opened(store, env)
    for purpose in ("audit", "state"):
        assert now.active(purpose) == was.active(purpose)
    plane = _reads_everything(store)
    assert plane.state_cipher.key_id == before.state_cipher.key_id
    assert plane.state_cipher.decrypt(sealed_state) == b"agent state"


def test_the_rotation_is_recorded_with_the_file_before_and_after(migrated):
    store, env = migrated
    old = (store / "keys" / "keystore.json").read_bytes()
    _rotate(store, env, actor="operator:ana")
    new = (store / "keys" / "keystore.json").read_bytes()
    entry, done = _entries(store, "keystore_change")[-2:]
    assert entry["actor"] == "operator:ana" and entry["resource"] == "keystore.json"
    assert entry["details"] == {
        "sha256": keystore.digest(new),
        "previous": keystore.digest(old),
        "serial": 2,
        "reason": "rotated",
        "purpose": "records",
        "key": _opened(store, env).active("records").id,
    }
    # And once the file is in place, a second record says so.
    assert done["actor"] == "operator:ana" and done["details"] == {
        "sha256": keystore.digest(new), "previous": None, "serial": 2,
        "reason": "completed",
    }  # fmt: skip
    assert "mac" in entry and "mac" in done
    text = (store / "audit" / "sovereign_audit.log").read_text()
    for key in _opened(store, env).keys:
        assert key.secret.hex() not in text and key.fernet_key().decode() not in text


def test_the_bundle_written_before_still_restores_with_the_keystore_on_disk(
    migrated, other_tpm, tmp_path, monkeypatch
):
    store, env = migrated
    lines = _rotate(store, env)
    assert "hold a copy of the keystore without the new key" in lines[2]
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("after", {"n": 9})
    # The board is replaced; the data directory, keystore included, is kept.
    new_env = {**env, "NGARI_TPM_TCTI": other_tpm}
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    said = keys_cli.restore(store, new_env, tmp_path / "bundle.json", PASS)
    assert any("(serial 2) is newer than the bundle's copy and is kept" in x
               for x in said)  # fmt: skip
    _reads_everything(store, [("after", {"n": 9})])


# -- what is refused -------------------------------------------------------------------


def test_a_store_with_one_master_key_has_nothing_to_rotate_to(
    soft_tpm, master_key_sealed, tmp_path, monkeypatch
):
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_KEY_PROVIDER": "tpm2",
           "NGARI_TPM_TCTI": soft_tpm}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store)).store_encrypted("k", {"v": 1})
    with pytest.raises(MigrationError, match="no keystore at .* migrate --keystore"):
        _rotate(store, env)


def test_a_purpose_the_keystore_does_not_have_is_not_rotated(migrated, capsys):
    store, env = migrated
    with pytest.raises(MigrationError, match="cannot rotate the backups key"):
        _rotate(store, env, purpose="backups")
    with pytest.raises(SystemExit):
        keys_cli.cli(["rotate", "--purpose", "backups"], env)
    capsys.readouterr()
    assert _opened(store, env).serial == 1


def test_a_running_kernel_stops_a_rotation(migrated):
    store, env = migrated
    with pytest.raises(MigrationError, match="a kernel is running on .*stop it first"):
        keys_cli.rotate(store, env, hold_lock=lambda data_dir: None)
    assert _opened(store, env).serial == 1
    # The real lock: free, it is taken and given back.
    keys_cli.rotate(store, env)
    keys_cli.rotate(store, env)
    assert _opened(store, env).serial == 3


def test_a_keystore_the_log_does_not_vouch_for_is_not_rotated(migrated):
    store, env = migrated
    provider = TPMKeyProvider.from_env(store / "keys", env)
    kek = provider.unseal_kek()
    path = store / "keys" / "keystore.json"
    opened = keystore.load(path.read_bytes(), kek)
    path.write_bytes(keystore.dump(dataclasses.replace(opened, serial=7), kek))
    before = path.read_bytes()
    with pytest.raises(MigrationError, match="not vouched for: .*another keystore"):
        _rotate(store, env)
    assert path.read_bytes() == before


def test_a_keystore_that_does_not_open_is_not_rotated(migrated, other_tpm):
    store, env = migrated
    path = store / "keys" / "keystore.json"
    before = path.read_bytes()
    with pytest.raises(KeyProviderError, match="different TPM owner hierarchy"):
        _rotate(store, {**env, "NGARI_TPM_TCTI": other_tpm})
    body = json.loads(before)
    body["keys"][0]["state"] = "retired"
    path.write_text(json.dumps(body))
    with pytest.raises(KeyProviderError, match="changed after it was written"):
        _rotate(store, env)
    path.write_bytes(before)
    _reads_everything(store)


def test_a_new_keystore_that_lost_a_key_is_never_put_in_place(migrated, monkeypatch):
    store, env = migrated
    path = store / "keys" / "keystore.json"
    before = path.read_bytes()
    real = keystore.rotated

    def drops_the_old_key(store_, purpose, **kwargs):
        after = real(store_, purpose, **kwargs)
        keep = tuple(k for k in after.keys if k.state != "read-only")
        return dataclasses.replace(after, keys=keep)

    def changes_a_key(store_, purpose, **kwargs):
        after = real(store_, purpose, **kwargs)
        keys = tuple(
            dataclasses.replace(k, secret=keystore.new_secret())
            if k.state == "read-only" else k
            for k in after.keys
        )  # fmt: skip
        return dataclasses.replace(after, keys=keys)

    def keeps_the_old_key_active(store_, purpose, **kwargs):
        after = real(store_, purpose, **kwargs)
        new = after.active(purpose)
        keys = tuple(
            dataclasses.replace(k, state="active") if k.state == "read-only"
            else dataclasses.replace(k, state="read-only") if k is new else k
            for k in after.keys
        )  # fmt: skip
        return dataclasses.replace(after, keys=keys)

    def skips_a_serial(store_, purpose, **kwargs):
        return dataclasses.replace(real(store_, purpose, **kwargs), serial=9)

    for faulty in (drops_the_old_key, changes_a_key, keeps_the_old_key_active,
                   skips_a_serial):  # fmt: skip
        monkeypatch.setattr(keys_cli.keystore, "rotated", faulty)
        with pytest.raises(MigrationError, match="does not hold every key the old one"):
            _rotate(store, env)
        assert path.read_bytes() == before
    assert len(_entries(store, "keystore_change")) == 1  # the migration's only
    monkeypatch.setattr(keys_cli.keystore, "rotated", real)
    _reads_everything(store)


def test_a_rotation_changes_the_state_of_no_key_but_the_one_it_replaces(
    migrated, monkeypatch
):
    store, env = migrated
    # A keystore with one more records key, retired and never used, accepted
    # as the store's.
    provider = TPMKeyProvider.from_env(store / "keys", env)
    kek = provider.unseal_kek()
    path = store / "keys" / "keystore.json"
    opened = keystore.load(path.read_bytes(), kek)
    unused = dataclasses.replace(keystore.make_key("records"), state="retired")
    path.write_bytes(
        keystore.dump(
            dataclasses.replace(opened, serial=2, keys=(unused, *opened.keys)), kek
        )
    )
    keys_cli.accept_keystore(store, env)
    before = path.read_bytes()
    real = keystore.rotated

    def brings_a_retired_key_back(store_, purpose, **kwargs):
        after = real(store_, purpose, **kwargs)
        keys = tuple(
            dataclasses.replace(k, state="read-only") if k.state == "retired" else k
            for k in after.keys
        )
        return dataclasses.replace(after, keys=keys)

    monkeypatch.setattr(keys_cli.keystore, "rotated", brings_a_retired_key_back)
    with pytest.raises(MigrationError, match="does not hold every key the old one"):
        _rotate(store, env)
    assert path.read_bytes() == before
    monkeypatch.setattr(keys_cli.keystore, "rotated", real)
    _rotate(store, env)
    states = [k.state for k in _opened(store, env).keys if k.purpose == "records"]
    assert states == ["retired", "read-only", "active"]


def test_the_kernel_lock_is_given_back_whether_the_rotation_goes_through_or_not(
    migrated, monkeypatch
):
    store, env = migrated

    class Held:
        closed = 0

        def close(self):
            Held.closed += 1

    keys_cli.rotate(store, env, hold_lock=lambda data_dir: Held())
    assert Held.closed == 1
    monkeypatch.setattr(
        keys_cli, "_record_first", lambda *a: (_ for _ in ()).throw(MigrationError("x"))
    )
    with pytest.raises(MigrationError):
        keys_cli.rotate(store, env, hold_lock=lambda data_dir: Held())
    assert Held.closed == 2


# -- a step that fails, a run that is cut short ----------------------------------------


def test_a_record_that_cannot_be_written_means_no_rotation(migrated, monkeypatch):
    store, env = migrated
    before = (store / "keys" / "keystore.json").read_bytes()

    def no_log(*args, **kwargs):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(keys_cli, "append_audit", no_log)
        with pytest.raises(MigrationError, match="audit entry could not be written"):
            _rotate(store, env)
    assert (store / "keys" / "keystore.json").read_bytes() == before
    _reads_everything(store)


def test_a_keystore_that_cannot_be_written_leaves_the_old_one_and_the_store_starts(
    migrated, monkeypatch
):
    store, env = migrated
    before = (store / "keys" / "keystore.json").read_bytes()

    def full(src, dst):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr("core.kernel.data_plane.tpm.os.replace", full)
        with pytest.raises(
            KeyProviderError, match="cannot write .*keystore.json: No sp"
        ):
            _rotate(store, env)
    assert (store / "keys" / "keystore.json").read_bytes() == before
    assert {p.name for p in (store / "keys").iterdir() if ".new" in p.name} == set()
    # The log announced a change that was never made: the start says so, once.
    plane = _reads_everything(store)
    said = _entries(store, "keystore_change")[-1]
    assert said["actor"] == "system" and said["details"] == {
        "sha256": keystore.digest(before), "previous": None, "serial": 1,
        "reason": "not completed",
    }  # fmt: skip
    assert "mac" in said
    plane.store_encrypted("after", {"n": 9})
    count = len(_entries(store, "keystore_change"))
    _reads_everything(store, [("after", {"n": 9})])
    assert len(_entries(store, "keystore_change")) == count  # not said again


class PowerCut(BaseException):
    """Not an error the command handles: the process is gone."""


@pytest.mark.parametrize("after", [False, True], ids=["before", "after"])
@pytest.mark.parametrize("step", ["record", "replace"])
def test_a_rotation_cut_short_anywhere_leaves_a_store_that_starts_and_reads_everything(
    migrated, monkeypatch, step, after
):
    store, env = migrated
    target, name = {
        "record": (keys_cli, "append_audit"),
        "replace": (TPMKeyProvider, "replace_keystore"),
    }[step]
    real = getattr(target, name)

    def cut(*args, **kwargs):
        if after:
            real(*args, **kwargs)
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(target, name, cut)
        with pytest.raises(PowerCut):
            _rotate(store, env)
    rotated = (step, after) == ("replace", True)
    assert _opened(store, env).serial == (2 if rotated else 1)
    plane = _reads_everything(store)
    # A start says how the change ended, when the command did not get to.
    last = _entries(store, "keystore_change")[-1]
    if step == "record" and not after:
        assert last["details"]["reason"] == "migrated"  # nothing was announced
    elif (step, after) == ("replace", True):
        assert (last["actor"], last["details"]["reason"]) == ("system", "completed")
        assert last["details"]["sha256"] == keystore.digest(
            (store / "keys" / "keystore.json").read_bytes()
        )
    else:
        assert (last["actor"], last["details"]["reason"]) == ("system", "not completed")
    plane.store_encrypted("after the cut", {"n": 7})
    # The command run again goes through, from whichever keystore was left.
    _rotate(store, env)
    assert _opened(store, env).serial == (3 if rotated else 2)
    plane = _reads_everything(store, [("after the cut", {"n": 7})])
    assert len([k for k in _opened(store, env).keys if k.purpose == "records"]) == (
        3 if rotated else 2
    )


def test_the_file_the_log_announced_and_never_got_is_refused_later(
    migrated, monkeypatch
):
    store, env = migrated
    path = store / "keys" / "keystore.json"
    first = path.read_bytes()
    made = []
    real = TPMKeyProvider.replace_keystore

    def cut(self, data):
        made.append(data)
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(TPMKeyProvider, "replace_keystore", cut)
        with pytest.raises(PowerCut):
            _rotate(store, env)
    _reads_everything(store)  # takes the first keystore and records it
    # The keystore that never landed, put in place by hand afterwards.
    path.write_bytes(made[0])
    with pytest.raises(KeyProviderError, match="last recorded another keystore file"):
        SovereignDataPlane(str(store))
    path.write_bytes(first)
    _reads_everything(store)
    assert real is TPMKeyProvider.replace_keystore


def test_a_change_cut_short_after_the_file_is_in_place_is_confirmed_by_one_start(
    migrated, monkeypatch
):
    store, env = migrated
    path = store / "keys" / "keystore.json"
    first = path.read_bytes()
    real = keys_cli._record

    def cut(store_, mac_key, action, *args):
        if action == "keystore_change":
            raise PowerCut
        return real(store_, mac_key, action, *args)

    with monkeypatch.context() as patch:
        patch.setattr(keys_cli, "_record", cut)
        with pytest.raises(PowerCut):
            _rotate(store, env)
    assert _opened(store, env).serial == 2
    _reads_everything(store)
    count = len(_entries(store, "keystore_change"))
    assert _entries(store, "keystore_change")[-1]["details"]["reason"] == "completed"
    _reads_everything(store)
    assert len(_entries(store, "keystore_change")) == count  # said once
    # From then on the file before the change is an older copy like any other.
    path.write_bytes(first)
    with pytest.raises(KeyProviderError, match="an older copy may have been put"):
        SovereignDataPlane(str(store))


def test_an_older_keystore_put_back_after_a_rotation_stops_the_start(migrated):
    store, env = migrated
    path = store / "keys" / "keystore.json"
    first = path.read_bytes()
    _rotate(store, env)
    second = path.read_bytes()
    _rotate(store, env)
    _reads_everything(store)
    for older in (first, second):
        path.write_bytes(older)
        with pytest.raises(KeyProviderError, match="an older copy may have been put"):
            SovereignDataPlane(str(store))


# -- a start and a change never cross ---------------------------------------------------


def test_a_start_waits_for_a_change_in_progress(migrated):
    store, env = migrated
    provider = TPMKeyProvider.from_env(store / "keys", env)
    started = threading.Event()
    result = []

    def start():
        started.set()
        result.append(SovereignDataPlane(str(store)).retrieve_decrypted("record0"))

    with provider.change_lock():
        thread = threading.Thread(target=start)
        thread.start()
        started.wait(5)
        thread.join(0.5)
        assert thread.is_alive() and result == []  # held at the lock
    thread.join(30)
    assert result == [{"n": 0}]
    # A command does not wait: it says another one is running.
    with provider.change_lock(), pytest.raises(MigrationError, match="another key"):
        _rotate(store, env)
    with (
        provider.change_lock(),
        pytest.raises(KeyProviderError, match="another key"),
        provider.change_lock(wait=False),
    ):
        pass


def test_the_command_line(migrated, capsys, monkeypatch):
    store, env = migrated
    assert keys_cli.cli(["rotate"], env) == 0
    out = capsys.readouterr().out
    assert "new records key" in out and "No stored file was rewritten." in out
    assert _opened(store, env).serial == 2
    assert keys_cli.cli(["status"], env) == 0
    shown = json.loads(capsys.readouterr().out)["keystore"]["contents"]
    assert shown["serial"] == 2
    assert [(k["purpose"], k["state"]) for k in shown["keys"]] == [
        ("records", "read-only"), ("state", "active"), ("audit", "active"),
        ("records", "active"),
    ]  # fmt: skip


# -- rewriting old records under the active key ----------------------------------------


def _rewrite(store, env, **kwargs):
    return keys_cli.rewrite_records(store, env, hold_lock=_no_kernel, **kwargs)


def _under(store, env) -> dict[str, str]:
    """record file -> the id of the records key that opens it."""
    opened = _opened(store, env)
    found = {}
    for path in sorted((store / "encrypted").glob("*.enc")):
        for key in opened.keys:
            if key.purpose != "records":
                continue
            try:
                RecordCipher([key.record_key()]).decrypt(
                    path.name.removesuffix(".enc"), path.read_bytes()
                )
            except InvalidToken:
                continue
            found[path.name] = key.id
    return found


def test_a_rewrite_puts_every_old_record_under_the_active_key(migrated):
    store, env = migrated
    first = _opened(store, env).active("records").id
    _rotate(store, env)
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("after", {"n": 9})
    active = _opened(store, env).active("records").id
    assert _under(store, env) == {
        "after.enc": active, "record0.enc": first, "record1.enc": first,
        "record2.enc": first,
    }  # fmt: skip
    newer = (store / "encrypted" / "after.enc").read_bytes()
    lines = _rewrite(store, env, actor="operator:ana")
    line = lines[-1]  # the summary; before it, which old key nothing needs
    assert any("no stored records needs key" in x for x in lines[:-1])
    assert line == (
        f"3 rewritten under records key {active}, 1 already under it, 0 that no "
        "key opens."
    )
    assert set(_under(store, env).values()) == {active}
    assert (store / "encrypted" / "after.enc").read_bytes() == newer  # not touched
    for path in (store / "encrypted").iterdir():
        assert path.stat().st_mode & 0o777 == 0o600 and path.suffix == ".enc"
    _reads_everything(store, [("after", {"n": 9})])
    (entry,) = _entries(store, "records_rewritten")
    assert (entry["actor"], entry["resource"]) == ("operator:ana", active)
    assert entry["details"] == {"rewritten": 3, "already": 1, "unreadable": 0}
    assert "mac" in entry
    # Nothing is left to do, and nothing is recorded for doing nothing.
    line = _rewrite(store, env)[-1]
    assert line == (
        f"0 rewritten under records key {active}, 4 already under it, 0 that no "
        "key opens."
    )
    assert len(_entries(store, "records_rewritten")) == 1


def test_a_rewrite_that_was_stopped_is_finished_by_running_it_again(
    migrated, monkeypatch
):
    store, env = migrated
    _rotate(store, env)
    active = _opened(store, env).active("records").id
    real = keys_cli._replace_file
    done = []

    def stop_after_one(path, data):
        if done:
            raise PowerCut
        done.append(path.name)
        real(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(keys_cli, "_replace_file", stop_after_one)
        with pytest.raises(PowerCut):
            _rewrite(store, env)
    # One record moved, the others are whole under the old key; all read.
    assert sorted(_under(store, env).values()).count(active) == 1
    assert not [p for p in (store / "encrypted").iterdir() if p.suffix != ".enc"]
    _reads_everything(store)
    (entry,) = _entries(store, "records_rewritten")
    assert entry["details"] == {"rewritten": 1, "already": 0, "unreadable": 0}
    lines = _rewrite(store, env)
    assert lines[-1].startswith("2 rewritten") and "1 already under it" in lines[-1]
    assert set(_under(store, env).values()) == {active}
    _reads_everything(store)


def test_a_record_is_replaced_whole_or_not_at_all(migrated, monkeypatch):
    store, env = migrated
    _rotate(store, env)
    before = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}

    def cut(src, dst):
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr("core.kernel.data_plane.os.replace", cut)
        with pytest.raises(PowerCut):
            _rewrite(store, env)
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == before
    _reads_everything(store)
    assert _entries(store, "records_rewritten") == []


def test_a_record_no_key_opens_is_left_alone_counted_and_the_rest_are_rewritten(
    migrated, capsys
):
    store, env = migrated
    _rotate(store, env)
    active = _opened(store, env).active("records").id
    strange = Fernet(Fernet.generate_key()).encrypt(b"{}")
    (store / "encrypted" / "record1.enc").write_bytes(strange)
    lines = []
    with pytest.raises(MigrationError, match="1 stored record could not be read"):
        _rewrite(store, env, lines=lines)
    said, total = lines
    assert said == "record1.enc: no records key in the keystore opens it; left as it is"
    assert total == (
        f"2 rewritten under records key {active}, 0 already under it, 1 that no "
        "key opens."
    )
    assert (store / "encrypted" / "record1.enc").read_bytes() == strange
    (entry,) = _entries(store, "records_rewritten")
    assert entry["details"] == {"rewritten": 2, "already": 0, "unreadable": 1}
    # The command shows what it did before it says what it could not.
    assert keys_cli.cli(["rewrite"], env) == 1
    shown = capsys.readouterr()
    assert "record1.enc: no records key" in shown.out and "0 rewritten" in shown.out
    assert "1 stored record could not be read" in shown.err


def test_a_record_that_would_not_read_back_is_not_replaced(migrated, monkeypatch):
    store, env = migrated
    _rotate(store, env)
    before = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    # A cipher that seals under another key than the active one.
    monkeypatch.setattr(
        keys_cli.RecordCipher,
        "encrypt",
        lambda self, name, data: record_cipher.seal(
            keystore.new_secret(), self.key_id, name, data
        ),
    )
    with pytest.raises((MigrationError, InvalidToken)):
        _rewrite(store, env)
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == before


def test_a_rewrite_needs_a_keystore_a_stopped_kernel_and_a_vouched_keystore(
    migrated, soft_tpm, tmp_path
):
    store, env = migrated
    with pytest.raises(MigrationError, match="a kernel is running on .*stop it first"):
        keys_cli.rewrite_records(store, env, hold_lock=lambda data_dir: None)
    _rotate(store, env)
    provider = TPMKeyProvider.from_env(store / "keys", env)
    kek = provider.unseal_kek()
    path = store / "keys" / "keystore.json"
    good = path.read_bytes()
    opened = keystore.load(good, kek)
    path.write_bytes(keystore.dump(dataclasses.replace(opened, serial=9), kek))
    before = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    with pytest.raises(MigrationError, match="not vouched for"):
        _rewrite(store, env)
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == before
    path.write_bytes(good)
    other = tmp_path / "plain" / "sovereign"
    with pytest.raises(MigrationError, match="no keystore at .*one master key"):
        _rewrite(other, {**env, "NGARI_DATA_DIR": str(tmp_path / "plain")})


def test_rotate_with_rewrite_does_both_from_the_command_line(migrated, capsys):
    store, env = migrated
    assert keys_cli.cli(["rotate", "--rewrite"], env) == 0
    out = capsys.readouterr().out
    active = _opened(store, env).active("records").id
    assert f"new records key {active} is active" in out
    assert f"3 rewritten under records key {active}, 0 already under it" in out
    assert set(_under(store, env).values()) == {active}
    assert keys_cli.cli(["rewrite"], env) == 0
    assert "0 rewritten" in capsys.readouterr().out
    _reads_everything(store)


def test_a_rewrite_reaches_records_under_every_older_key(migrated):
    store, env = migrated
    first = _opened(store, env).active("records").id
    _rotate(store, env)
    SovereignDataPlane(str(store)).store_encrypted("second", {"n": 2})
    second = _opened(store, env).active("records").id
    _rotate(store, env)
    SovereignDataPlane(str(store)).store_encrypted("third", {"n": 3})
    active = _opened(store, env).active("records").id
    under = _under(store, env)
    assert (under["record0.enc"], under["second.enc"], under["third.enc"]) == (
        first, second, active,
    )  # fmt: skip
    lines = _rewrite(store, env)
    assert lines[-1].startswith("4 rewritten") and "1 already under it" in lines[-1]
    assert set(_under(store, env).values()) == {active}
    _reads_everything(store, [("second", {"n": 2}), ("third", {"n": 3})])


def test_status_says_whether_the_last_bundle_holds_the_keystore_in_place(
    migrated, tmp_path
):
    store, env = migrated

    def bundle():
        return keys_cli.status(store, env)["keystore"]["recovery_bundle"]

    first = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    assert bundle() == {"last_export_of_keystore": first, "holds_this_keystore": True}
    _rotate(store, env)
    # The key-encryption key is the same; the bundle's copy lacks the new key.
    assert bundle() == {"last_export_of_keystore": first, "holds_this_keystore": False}
    keys_cli.export_recovery(store, env, tmp_path / "later.json", PASS)
    now = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    assert bundle() == {"last_export_of_keystore": now, "holds_this_keystore": True}
    (store / "audit" / "sovereign_audit.log").rename(tmp_path / "log.away")
    assert bundle() == {"last_export_of_keystore": None, "holds_this_keystore": False}
