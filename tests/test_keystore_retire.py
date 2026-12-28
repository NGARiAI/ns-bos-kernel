"""`keys retire` and `keys destroy`: a key that nothing needs any more is
first marked retired, kept and used for nothing, and can then be removed
for good. Neither happens while a stored record opens only under the key.
Every TPM here is a software one."""

import dataclasses
import json

import pytest
from cryptography.fernet import Fernet

from core.kernel.data_plane import (
    SovereignDataPlane,
    keys_cli,
    keystore,
    recovery,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.keystore import KeystoreError
from core.kernel.data_plane.tpm import TPMKeyProvider

PASS = b"correct horse battery"


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


@pytest.fixture(autouse=True)
def quicker_bundles(monkeypatch):
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)


@pytest.fixture
def rotated(soft_tpm, tmp_path, monkeypatch):
    """(store, env, old key id): a store with a keystore whose records key
    was rotated once; its three records are still under the first key."""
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
    old = _opened(store, env).active("records").id
    keys_cli.rotate(store, env, hold_lock=_no_kernel)
    return store, env, old


def _opened(store, env) -> keystore.Keystore:
    return TPMKeyProvider.from_env(store / "keys", env).open_keystore()


def _state(store, env, key_id) -> str | None:
    return {k.id: k.state for k in _opened(store, env).keys}.get(key_id)


def _entries(store, action) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


def _rewrite(store, env):
    return keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)


def _retire(store, env, key_id, **kwargs):
    return keys_cli.retire(store, env, key_id, hold_lock=_no_kernel, **kwargs)


def _destroy(store, env, key_id, confirm="same", **kwargs):
    confirm = key_id if confirm == "same" else confirm
    return keys_cli.destroy(store, env, key_id, confirm, hold_lock=_no_kernel, **kwargs)


def _reads_everything(store) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    assert plane.verify_audit_integrity()
    return plane


# -- the keystore ----------------------------------------------------------------------


def test_only_a_read_only_key_that_is_not_an_audit_key_can_be_retired():
    first = keystore.from_master(Fernet.generate_key())
    store = keystore.rotated(keystore.rotated(first, "records"), "audit")
    old = first.active("records").id
    after = keystore.retired(store, old)
    assert after.serial == store.serial + 1
    assert {k.id: k.state for k in after.keys}[old] == "retired"
    assert [k for k in after.keys if k.id != old] == [
        k for k in store.keys if k.id != old
    ]
    assert old not in [k.id for k in after.readable("records")]
    with pytest.raises(KeystoreError, match="is the active records key; rotate first"):
        keystore.retired(store, store.active("records").id)
    with pytest.raises(KeystoreError, match="is the active state key"):
        keystore.retired(store, store.active("state").id)
    with pytest.raises(KeystoreError, match="is retired already"):
        keystore.retired(after, old)
    with pytest.raises(KeystoreError, match="is an audit key: .* never retired"):
        keystore.retired(store, first.active("audit").id)
    with pytest.raises(KeystoreError, match="holds no key " + "0" * 32):
        keystore.retired(store, "0" * 32)


def test_only_a_retired_key_can_be_removed():
    first = keystore.from_master(Fernet.generate_key())
    store = keystore.rotated(first, "records")
    old = first.active("records").id
    with pytest.raises(KeystoreError, match="is read-only, not retired"):
        keystore.without(store, old)
    with pytest.raises(KeystoreError, match="is active, not retired"):
        keystore.without(store, store.active("records").id)
    gone = keystore.without(keystore.retired(store, old), old)
    assert old not in {k.id for k in gone.keys} and gone.serial == store.serial + 2
    assert list(gone.keys) == [k for k in store.keys if k.id != old]
    with pytest.raises(KeystoreError, match="holds no key"):
        keystore.without(gone, old)


# -- retiring --------------------------------------------------------------------------


def test_a_key_that_records_still_need_is_not_retired(rotated):
    store, env, old = rotated
    before = (store / "keys" / "keystore.json").read_bytes()
    changes = len(_entries(store, "keystore_change"))
    with pytest.raises(MigrationError) as info:
        _retire(store, env, old)
    text = str(info.value)
    assert "3 stored records (record0.enc, record1.enc, record2.enc) would no" in text
    assert f"without key {old}" in text and "`keys rewrite` first" in text
    assert "Nothing was changed" in text
    assert (store / "keys" / "keystore.json").read_bytes() == before
    assert len(_entries(store, "keystore_change")) == changes
    plane = SovereignDataPlane(str(store))
    for n in range(3, 6):
        plane.store_encrypted(f"record{n}", {"n": n})  # under the new key: fine
    with pytest.raises(MigrationError, match=r"3 stored records \(record0.enc, "):
        _retire(store, env, old)
    # One record left under the old key is enough.
    (store / "encrypted" / "record0.enc").unlink()
    (store / "encrypted" / "record1.enc").unlink()
    with pytest.raises(MigrationError, match=r"1 stored record \(record2.enc\) would"):
        _retire(store, env, old)


def test_more_than_three_records_are_counted_and_three_are_named(rotated):
    store, env, old = rotated
    key = {k.id: k for k in _opened(store, env).keys}[old]
    for n in range(3, 8):
        (store / "encrypted" / f"record{n}.enc").write_bytes(
            Fernet(key.fernet_key()).encrypt(b"{}")
        )
    with pytest.raises(MigrationError, match=r"8 stored records \(record0.enc, "
                       r"record1.enc, record2.enc, \.\.\.\) would"):  # fmt: skip
        _retire(store, env, old)


def test_a_key_nothing_needs_is_retired_kept_and_not_tried(rotated):
    store, env, old = rotated
    _rewrite(store, env)
    lines = _retire(store, env, old, actor="operator:ana")
    said, checked = lines
    assert said == (
        f"key {old} is retired (keystore serial 3). It stays in the keystore, "
        "wrapped, and is used for nothing."
    )
    assert checked == "Every stored record opens under a key that is still in use."
    opened = _opened(store, env)
    assert _state(store, env, old) == "retired" and opened.serial == 3
    assert [k.id for k in opened.readable("records")] == [opened.active("records").id]
    announced, done = _entries(store, "keystore_change")[-2:]
    assert announced["actor"] == "operator:ana"
    assert announced["details"]["reason"] == "retired"
    assert (announced["details"]["key"], announced["details"]["state"]) == (
        old, "retired",
    )  # fmt: skip
    assert announced["details"]["previous"] and done["details"]["reason"] == "completed"
    plane = _reads_everything(store)
    # A record under the retired key is not opened: the key is used for nothing.
    key = {k.id: k for k in opened.keys}[old]
    (store / "encrypted" / "stray.enc").write_bytes(
        Fernet(key.fernet_key()).encrypt(b'{"n": 1}')
    )
    assert plane.retrieve_decrypted("stray") is None
    assert json.loads(Fernet(key.fernet_key()).decrypt(
        (store / "encrypted" / "stray.enc").read_bytes()
    )) == {"n": 1}  # fmt: skip
    with pytest.raises(KeystoreError, match="is retired already"):
        _retire(store, env, old)


def test_the_keys_in_use_are_not_retired(rotated):
    store, env, _old = rotated
    opened = _opened(store, env)
    before = (store / "keys" / "keystore.json").read_bytes()
    for purpose in ("records", "state", "audit"):
        with pytest.raises(KeystoreError, match=f"is the active {purpose} key"):
            _retire(store, env, opened.active(purpose).id)
    with pytest.raises(KeystoreError, match="holds no key"):
        _retire(store, env, "ab" * 16)
    with pytest.raises(MigrationError, match="a kernel is running"):
        keys_cli.retire(store, env, "ab" * 16, hold_lock=lambda data_dir: None)
    assert (store / "keys" / "keystore.json").read_bytes() == before


def test_a_new_keystore_that_changed_anything_else_is_never_put_in_place(
    rotated, monkeypatch
):
    store, env, old = rotated
    _rewrite(store, env)
    path = store / "keys" / "keystore.json"
    before = path.read_bytes()
    real = keystore.retired

    def also_drops_a_key(store_, key_id, **kwargs):
        after = real(store_, key_id, **kwargs)
        return dataclasses.replace(after, keys=after.keys[1:])

    def also_changes_a_secret(store_, key_id, **kwargs):
        after = real(store_, key_id, **kwargs)
        keys = tuple(
            dataclasses.replace(k, secret=keystore.new_secret())
            if k.state == "retired" else k
            for k in after.keys
        )  # fmt: skip
        return dataclasses.replace(after, keys=keys)

    def retires_nothing(store_, key_id, **kwargs):
        return dataclasses.replace(store_, serial=store_.serial + 1)

    def skips_a_serial(store_, key_id, **kwargs):
        return dataclasses.replace(real(store_, key_id, **kwargs), serial=9)

    def renames_a_key(store_, key_id, **kwargs):
        after = real(store_, key_id, **kwargs)
        keys = tuple(
            dataclasses.replace(k, id="cd" * 16) if k.state == "retired" else k
            for k in after.keys
        )
        return dataclasses.replace(after, keys=keys)

    for faulty in (also_drops_a_key, also_changes_a_secret, retires_nothing,
                   skips_a_serial, renames_a_key):  # fmt: skip
        monkeypatch.setattr(keys_cli.keystore, "retired", faulty)
        with pytest.raises((MigrationError, KeystoreError)):
            _retire(store, env, old)
        assert path.read_bytes() == before, faulty.__name__
    monkeypatch.setattr(keys_cli.keystore, "retired", real)
    _reads_everything(store)


def test_a_retirement_cut_short_after_the_file_is_in_place_is_confirmed_by_a_start(
    rotated, monkeypatch
):
    store, env, old = rotated
    _rewrite(store, env)

    class PowerCut(BaseException):
        pass

    real = keys_cli._record

    def cut(store_, mac_key, action, *args):
        if action == "keystore_change":
            raise PowerCut
        return real(store_, mac_key, action, *args)

    with monkeypatch.context() as patch:
        patch.setattr(keys_cli, "_record", cut)
        with pytest.raises(PowerCut):
            _retire(store, env, old)
    assert _state(store, env, old) == "retired"
    _reads_everything(store)
    assert _entries(store, "keystore_change")[-1]["details"]["reason"] == "completed"


# -- destroying ------------------------------------------------------------------------


def test_a_retired_key_is_removed_for_good_and_only_when_asked_twice(rotated, tmp_path):
    store, env, old = rotated
    _rewrite(store, env)
    with pytest.raises(KeystoreError, match="is read-only, not retired"):
        _destroy(store, env, old)
    _retire(store, env, old)
    kept = tmp_path / "before.json"
    keys_cli.export_recovery(store, env, kept, PASS)
    before = (store / "keys" / "keystore.json").read_bytes()
    for confirm in (None, "", "ab" * 16, old[:-1]):
        with pytest.raises(MigrationError, match="cannot be undone: give its id a sec"):
            _destroy(store, env, old, confirm=confirm)
    assert (store / "keys" / "keystore.json").read_bytes() == before

    lines = _destroy(store, env, old, actor="operator:ana")
    assert lines[0] == f"key {old} is removed from the keystore (serial 4)."
    assert "still hold it wrapped" in lines[1]
    opened = _opened(store, env)
    assert old not in {k.id for k in opened.keys} and len(opened.keys) == 3
    assert _state(store, env, old) is None
    announced, done = _entries(store, "keystore_change")[-2:]
    assert announced["details"]["reason"] == "destroyed"
    assert (announced["details"]["key"], announced["details"]["state"]) == (
        old, "destroyed",
    )  # fmt: skip
    assert announced["actor"] == "operator:ana"
    assert done["details"]["reason"] == "completed"
    _reads_everything(store)
    # The bundle written before still holds the key, wrapped.
    kek, copy = recovery.unwrap_keystore(kept.read_bytes(), PASS)
    assert old in {k.id for k in keystore.load(copy, kek).keys}
    with pytest.raises(KeystoreError, match="holds no key"):
        _destroy(store, env, old)


def test_a_key_a_record_still_opens_under_is_not_destroyed(rotated):
    store, env, old = rotated
    _rewrite(store, env)
    _retire(store, env, old)
    # A record no key in use opens, put there since the key was retired.
    key = {k.id: k for k in _opened(store, env).keys}[old]
    (store / "encrypted" / "written-late.enc").write_bytes(
        Fernet(key.fernet_key()).encrypt(b'{"n": 1}')
    )
    before = (store / "keys" / "keystore.json").read_bytes()
    with pytest.raises(MigrationError, match=r"1 stored record \(written-late.enc\) "):
        _destroy(store, env, old)
    assert (store / "keys" / "keystore.json").read_bytes() == before
    assert _state(store, env, old) == "retired"


def test_a_new_keystore_that_lost_anything_else_is_never_put_in_place(
    rotated, monkeypatch
):
    store, env, old = rotated
    _rewrite(store, env)
    _retire(store, env, old)
    path = store / "keys" / "keystore.json"
    before = path.read_bytes()
    real = keystore.without

    def removes_nothing(store_, key_id, **kwargs):
        return dataclasses.replace(store_, serial=store_.serial + 1)

    def changes_a_secret(store_, key_id, **kwargs):
        after = real(store_, key_id, **kwargs)
        keys = tuple(
            dataclasses.replace(k, secret=keystore.new_secret())
            if k.purpose == "state" else k
            for k in after.keys
        )  # fmt: skip
        return dataclasses.replace(after, keys=keys)

    def skips_a_serial(store_, key_id, **kwargs):
        return dataclasses.replace(real(store_, key_id, **kwargs), serial=9)

    def removes_a_key_in_use(store_, key_id, **kwargs):
        # The retired key stays; the read-only one a second rotation left goes.
        gone = next(k for k in store_.keys if k.state == "read-only")
        return dataclasses.replace(
            store_,
            serial=store_.serial + 1,
            keys=tuple(k for k in store_.keys if k is not gone),
        )

    for faulty in (removes_nothing, changes_a_secret, skips_a_serial):
        monkeypatch.setattr(keys_cli.keystore, "without", faulty)
        with pytest.raises(MigrationError, match="is not the old one without that key"):
            _destroy(store, env, old)
        assert path.read_bytes() == before, faulty.__name__
    monkeypatch.setattr(keys_cli.keystore, "without", real)
    keys_cli.rotate(store, env, hold_lock=_no_kernel)
    before = path.read_bytes()
    monkeypatch.setattr(keys_cli.keystore, "without", removes_a_key_in_use)
    with pytest.raises(MigrationError, match="is not the old one without that key"):
        _destroy(store, env, old)
    assert path.read_bytes() == before


def test_a_key_that_was_never_retired_is_not_removed_whatever_made_the_keystore(
    rotated, monkeypatch
):
    store, env, old = rotated
    _rewrite(store, env)  # nothing needs the old key, and it is still read-only
    path = store / "keys" / "keystore.json"
    before = path.read_bytes()

    def removes_it_anyway(store_, key_id, **kwargs):
        return dataclasses.replace(
            store_,
            serial=store_.serial + 1,
            keys=tuple(k for k in store_.keys if k.id != key_id),
        )

    monkeypatch.setattr(keys_cli.keystore, "without", removes_it_anyway)
    with pytest.raises(MigrationError, match="is not the old one without that key"):
        _destroy(store, env, old)
    assert path.read_bytes() == before and _state(store, env, old) == "read-only"


def test_a_keystore_from_before_a_key_was_destroyed_stops_the_start(rotated):
    store, env, old = rotated
    _rewrite(store, env)
    _retire(store, env, old)
    path = store / "keys" / "keystore.json"
    with_the_key = path.read_bytes()
    _destroy(store, env, old)
    _reads_everything(store)
    path.write_bytes(with_the_key)
    with pytest.raises(KeyProviderError, match="an older copy may have been put back"):
        SovereignDataPlane(str(store))


def test_the_command_line(rotated, capsys):
    store, env, old = rotated
    assert keys_cli.cli(["retire", old], env) == 1
    assert "would not open without key" in capsys.readouterr().err
    assert keys_cli.cli(["rewrite"], env) == 0
    assert keys_cli.cli(["retire", old], env) == 0
    assert f"key {old} is retired" in capsys.readouterr().out
    assert keys_cli.cli(["destroy", old], env) == 1
    assert f"--confirm {old}" in capsys.readouterr().err
    assert keys_cli.cli(["destroy", old, "--confirm", old], env) == 0
    assert f"key {old} is removed from the keystore" in capsys.readouterr().out
    assert keys_cli.cli(["status"], env) == 0
    shown = json.loads(capsys.readouterr().out)["keystore"]["contents"]
    assert old not in {k["id"] for k in shown["keys"]} and shown["serial"] == 4
    _reads_everything(store)
