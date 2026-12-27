"""Whether a process's audit key was replaced is decided from the keystore
file on disk, not from the key id a line of the audit log names. A line
appended by anyone who can write the log does not stop appends or the
kernel's start; a rotation does stop a process that holds the old key."""

import json
import os
import shutil

import pytest

from core.kernel.data_plane import (
    ReplacedAuditKey,
    SovereignDataPlane,
    append_audit,
    audit_cli,
    check_audit_chain,
    keys_cli,
    keystore,
    passphrase,
    recovery,
)
from core.kernel.data_plane.keys import AuditKey, KeyProviderError

STORE_PASS = b"a store passphrase"


class PowerCut(BaseException):
    """Not an error anything handles: the process is gone."""


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


@pytest.fixture(autouse=True)
def quicker(monkeypatch):
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)


@pytest.fixture
def env(tmp_path, monkeypatch):
    secret = tmp_path / "store.pass"
    secret.write_bytes(STORE_PASS)
    secret.chmod(0o600)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_KEY_PROVIDER": "passphrase",
           "NGARI_PASSPHRASE_FILE": str(secret)}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return env


@pytest.fixture
def store(env, tmp_path):
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("record0", {"n": 0})
    keys_cli.export_recovery(store, env, tmp_path / "bundle.json", b"correct horse")
    return store


def _log(store):
    return store / "audit" / "sovereign_audit.log"


def _append(store, key):
    append_audit(_log(store), "audit_anchor_signed", "ops", "audit", {"n": 1}, key)


def _forge(store, key_id="f" * 32):
    """A line in the writer's field order that names a key id, as someone who
    can write the log but lacks the key would write it."""
    last = json.loads(_log(store).read_text().splitlines()[-1])
    entry = {
        "timestamp": last["timestamp"],
        "action": "forged",
        "actor": "nobody",
        "resource": "audit",
        "details": {},
        "hash": "",
        "prev_hash": last["hash"],
        "key": key_id,
        "mac": "0" * 64,
    }
    entry["hash"] = SovereignDataPlane._entry_hash(entry)
    with open(_log(store), "ab") as f:
        f.write((json.dumps(entry) + "\n").encode())


def test_a_forged_line_naming_an_unknown_key_stops_neither_appends_nor_the_start(
    store, env
):
    key = audit_cli._mac_key(store, env)
    _forge(store)
    _append(store, key)
    plane = SovereignDataPlane(str(store))
    plane.record("after_forgery", "ops", "audit", {"n": 2})
    assert SovereignDataPlane(str(store)) is not None
    assert plane.verify_audit_integrity() is False
    assert check_audit_chain(_log(store), audit_cli._mac_key(store, env)) is not None


def test_a_forged_line_naming_a_known_newer_key_is_not_trusted_either(store, env):
    plane = SovereignDataPlane(str(store))
    key = audit_cli._mac_key(store, env)
    plane.record("one", "ops", "audit", {})
    # The keystore holds one audit key, so a forged id is the only other kind;
    # a line naming this key's own id with no valid MAC is a forgery as well.
    _forge(store, key.id)
    _append(store, key)
    assert check_audit_chain(_log(store), key) is not None


def _rotate(store, env):
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)


def test_a_rotation_by_another_process_refuses_the_old_key_and_a_retry_writes(
    store, env
):
    loaded = audit_cli._mac_key(store, env)
    _rotate(store, env)
    before = _log(store).read_bytes()
    with pytest.raises(ReplacedAuditKey, match="run the command again"):
        _append(store, loaded)
    assert _log(store).read_bytes() == before
    fresh = audit_cli._mac_key(store, env)
    assert fresh.id != loaded.id
    _append(store, fresh)
    assert check_audit_chain(_log(store), fresh) is None


def test_the_old_key_is_refused_between_the_new_keystore_and_the_first_new_entry(
    store, env, monkeypatch
):
    loaded = audit_cli._mac_key(store, env)

    def cut(*args, **kwargs):
        raise PowerCut

    monkeypatch.setattr(keys_cli, "_record", cut)
    with pytest.raises(PowerCut):
        _rotate(store, env)
    monkeypatch.undo()
    # The keystore is the new one; the log's last keyed entry is under the old key.
    with pytest.raises(ReplacedAuditKey):
        _append(store, loaded)


def test_a_process_holding_a_key_the_keystore_does_not_name_is_refused(
    store, env, tmp_path
):
    keys_dir = store / "keys"
    older = tmp_path / "older.json"
    shutil.copy(keys_dir / keystore.FILE_NAME, older)
    _rotate(store, env)
    newer = audit_cli._mac_key(store, env)
    shutil.copy(older, keys_dir / keystore.FILE_NAME)
    with pytest.raises(ReplacedAuditKey):
        _append(store, newer)


def _keystore_file(store):
    return store / "keys" / keystore.FILE_NAME


def test_a_keystore_that_is_not_a_keystore_refuses_with_its_reason(store, env):
    key = audit_cli._mac_key(store, env)
    _keystore_file(store).write_bytes(b"not json")
    before = _log(store).read_bytes()
    with pytest.raises(KeyProviderError, match="is not a keystore") as refused:
        _append(store, key)
    assert not isinstance(refused.value, ReplacedAuditKey)
    assert _log(store).read_bytes() == before


def test_a_keystore_that_cannot_be_read_refuses_with_its_reason(store, env, tmp_path):
    key = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    path.unlink()
    os.symlink(tmp_path / "elsewhere", path)
    with pytest.raises(KeyProviderError, match="cannot read the keystore") as refused:
        _append(store, key)
    assert not isinstance(refused.value, ReplacedAuditKey)


def test_a_keystore_that_does_not_name_one_active_audit_key_refuses(store, env):
    key = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    body = json.loads(path.read_bytes())
    for entry in body["keys"]:
        if entry["purpose"] == "audit":
            entry["state"] = "read-only"
    path.write_text(json.dumps(body))
    with pytest.raises(KeyProviderError, match="one active audit key"):
        _append(store, key)


def test_a_keystore_that_names_two_active_audit_keys_refuses(store, env):
    key = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    body = json.loads(path.read_bytes())
    audit = next(e for e in body["keys"] if e["purpose"] == "audit")
    body["keys"].append({**audit, "id": "e" * 32})
    path.write_text(json.dumps(body))
    with pytest.raises(KeyProviderError, match="one active audit key"):
        _append(store, key)


def test_a_store_with_one_key_is_unchanged(tmp_path):
    log = tmp_path / "audit" / "sovereign_audit.log"
    key = b"k" * 32
    append_audit(log, "a", "ops", "audit", {}, key)
    append_audit(log, "b", "ops", "audit", {}, key)
    assert check_audit_chain(log, key) is None


def test_with_no_keystore_in_place_the_log_decides_as_it_did(tmp_path):
    # A first keystore is announced before it is in place.
    log = tmp_path / "audit" / "sovereign_audit.log"
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "keystore.json.first").write_bytes(b"{}")
    old, new = ("a" * 32, b"a" * 32), ("b" * 32, b"b" * 32)
    newer = AuditKey(new[1], new[0], (old, new))
    older = AuditKey(old[1], old[0], (old, new))
    append_audit(log, "a", "ops", "audit", {}, newer)
    with pytest.raises(ReplacedAuditKey):
        append_audit(log, "b", "ops", "audit", {}, older)
    append_audit(log, "c", "ops", "audit", {}, newer)


def _line_under(store, key, action="late"):
    """A genuine entry under key, written as the keystore's holder would."""
    append_audit(_log(store), action, "ops", "audit", {}, key, older_key_ok=True)


def test_an_edited_keystore_naming_the_old_id_does_not_let_a_stale_key_through(
    store, env
):
    old = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    before = path.read_bytes()
    _rotate(store, env)
    new = audit_cli._mac_key(store, env)
    _append(store, new)
    # The keystore file is put back to name the old key as active.
    path.write_bytes(before)
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))


def test_a_forged_line_under_a_newer_ring_id_does_not_refuse(store, env):
    old = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    before = path.read_bytes()
    _rotate(store, env)
    new = audit_cli._mac_key(store, env)
    path.write_bytes(before)
    stale = AuditKey(bytes(old), old.id, new.ring)
    _log(store).unlink()
    _append(store, stale)
    _forge(store, new.id)
    _append(store, stale)


def test_a_forged_line_does_not_hide_a_genuine_newer_one_before_it(store, env):
    old = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    before = path.read_bytes()
    _rotate(store, env)
    new = audit_cli._mac_key(store, env)
    _append(store, new)
    path.write_bytes(before)
    _forge(store, "f" * 32)
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))


def test_a_deleted_keystore_refuses_an_append_under_a_ring_key(store, env):
    key = audit_cli._mac_key(store, env)
    _keystore_file(store).unlink()
    before = _log(store).read_bytes()
    with pytest.raises(KeyProviderError, match="no keystore file in place") as refused:
        _append(store, key)
    assert not isinstance(refused.value, ReplacedAuditKey)
    assert _log(store).read_bytes() == before


def test_a_waiting_first_keystore_lets_the_log_decide(store, env):
    key = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    path.rename(path.with_name(path.name + ".first"))
    _append(store, key)


def test_an_append_during_the_kernels_own_rotation_waits_and_is_written_new(store, env):
    import threading
    from datetime import datetime, timedelta, timezone

    plane = SovereignDataPlane(str(store))
    later = datetime.now(timezone.utc) + timedelta(days=91)
    plane.rotation._now = lambda: later
    plane.rotation._next_look = 0.0
    provider = plane.key_provider
    real = provider.replace_keystore
    seen: dict = {}

    def replace_then_append(data):
        real(data)
        worker = threading.Thread(
            target=lambda: seen.update(done=_try(plane)), daemon=True
        )
        seen["worker"] = worker
        worker.start()
        worker.join(0.5)
        seen["waited"] = worker.is_alive()

    def _try(plane):
        try:
            plane.record("during", "ops", "audit", {})
            return True
        except (ReplacedAuditKey, KeyProviderError) as exc:
            return exc

    provider.replace_keystore = replace_then_append
    plane.rotate_keys_if_due()
    seen["worker"].join(10)
    assert seen["waited"] is True and seen["done"] is True
    assert plane.verify_audit_integrity()
    entries = [json.loads(x) for x in _log(store).read_text().splitlines()]
    during = [e for e in entries if e["action"] == "during"]
    assert len(during) == 3 and during[-1]["key"] == plane._audit_mac_key.id


def test_a_new_keystore_that_cannot_be_adopted_is_logged(store, env, caplog):
    plane = SovereignDataPlane(str(store))
    from datetime import datetime, timedelta, timezone

    later = datetime.now(timezone.utc) + timedelta(days=91)
    plane.rotation._now = lambda: later
    plane.rotation._next_look = 0.0

    def fail(*args, **kwargs):
        raise OSError("adopt")

    plane._adopt_keystore = fail
    plane.rotate_keys_if_due()
    assert "could not be adopted" in caplog.text


def test_a_keyless_forged_line_does_not_hide_a_genuine_newer_one_before_it(store, env):
    old = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    before = path.read_bytes()
    _rotate(store, env)
    new = audit_cli._mac_key(store, env)
    _append(store, new)
    path.write_bytes(before)
    last = json.loads(_log(store).read_text().splitlines()[-1])
    last.pop("key")
    last["prev_hash"] = last["hash"]
    last["hash"] = SovereignDataPlane._entry_hash(last)
    with open(_log(store), "ab") as f:
        f.write((json.dumps(last) + "\n").encode())
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))


def _rotated_with_keystore_put_back(store, env):
    old = audit_cli._mac_key(store, env)
    path = _keystore_file(store)
    before = path.read_bytes()
    _rotate(store, env)
    new = audit_cli._mac_key(store, env)
    _append(store, new)
    path.write_bytes(before)
    return old, new


def test_a_forged_line_naming_the_old_id_at_the_tail_does_not_end_the_scan(store, env):
    old, new = _rotated_with_keystore_put_back(store, env)
    _forge(store, old.id)
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))


def test_a_copy_of_an_earlier_old_key_line_at_the_tail_does_not_end_the_scan(
    store, env
):
    old, new = _rotated_with_keystore_put_back(store, env)
    lines = _log(store).read_text().splitlines()
    copy = next(x for x in lines if json.loads(x).get("key") == old.id)
    with open(_log(store), "ab") as f:
        f.write((copy + "\n").encode())
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))


def test_a_stale_process_with_an_edited_keystore_writes_and_the_check_reports_it(
    store, env
):
    # A process that loaded the key before the rotation does not hold the
    # newer key, so it cannot verify the newer entry; the keystore file is
    # not authenticated here, so an edit naming the old id is not caught.
    old, _new = _rotated_with_keystore_put_back(store, env)
    _append(store, old)
    assert check_audit_chain(_log(store), audit_cli._mac_key(store, env)) is not None


def test_an_old_key_entry_that_does_not_link_to_the_line_before_it_ends_nothing():
    from core.kernel.data_plane import GENESIS_HASH, _follows

    first = b'{"hash": "%s", "prev_hash": "%s"}' % (b"a" * 64, GENESIS_HASH.encode())
    good = b'{"hash": "%s", "prev_hash": "%s"}' % (b"b" * 64, b"a" * 64)
    bad = b'{"hash": "%s", "prev_hash": "%s"}' % (b"c" * 64, b"d" * 64)
    assert _follows([first], 0, False) is True
    assert _follows([good], 0, False) is False
    assert _follows([first, good], 1, False) is True
    assert _follows([first, bad], 1, False) is False
    assert _follows([b"cut", good], 1, True) is True
    assert _follows([b"junk", good], 1, False) is False


def test_a_copied_pair_of_old_key_lines_at_the_tail_ends_nothing(store, env):
    old, new = _rotated_with_keystore_put_back(store, env)
    lines = _log(store).read_text().splitlines()
    keys = [json.loads(x).get("key") for x in lines]
    at = next(i for i in range(len(lines) - 1) if keys[i] == keys[i + 1] == old.id)
    with open(_log(store), "ab") as f:
        f.write(("\n".join(lines[at : at + 2]) + "\n").encode())
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))


def test_a_second_line_that_does_not_link_ends_nothing_in_a_whole_log_window(
    store, env
):
    from core.kernel.data_plane import _write_entry

    old, new = _rotated_with_keystore_put_back(store, env)
    _log(store).unlink()
    _line_under(store, new)
    with open(_log(store), "ab") as f:
        _write_entry(f, "e" * 64, "unlinked", "ops", "audit", {}, old)
    with pytest.raises(ReplacedAuditKey):
        _append(store, AuditKey(bytes(old), old.id, new.ring))
