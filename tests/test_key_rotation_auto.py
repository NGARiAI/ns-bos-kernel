"""Automatic key rotation (core/kernel/data_plane/rotation.py): a running
kernel gives the records, state and audit keys a successor when they reach
the rotation age, and moves old records to the new key a few at a time. No
key is removed, nothing starts without a recovery bundle on record, a
rotation that fails leaves the old key active and says so, and a process
that dies at any write or rename leaves a store that starts and reads
everything."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from core.kernel import NSBOSKernel
from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    check_audit_chain,
    keys_cli,
    keystore,
    passphrase,
    record_cipher,
    recovery,
    rotation,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.passphrase import PassphraseKeyProvider

STORE_PASS = b"a store passphrase"
BUNDLE_PASS = b"correct horse battery"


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
    monkeypatch.delenv(rotation.ROTATION_DAYS_ENV, raising=False)
    monkeypatch.delenv(rotation.REWRITE_BATCH_ENV, raising=False)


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
    """A store with a keystore, five records, and a recovery bundle on
    record: everything a rotation needs but the age."""
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(5):
        plane.store_encrypted(f"record{n}", {"n": n})
    keys_cli.export_recovery(store, env, tmp_path / "bundle.json", BUNDLE_PASS)
    return store


def _aged(plane, days=91):
    """Let the plane's rotation see the keys as days older than they are,
    and look at once."""
    later = datetime.now(timezone.utc) + timedelta(days=days)
    plane.rotation._now = lambda: later
    plane.rotation._next_look = 0.0
    return plane


def _opened(store, env) -> keystore.Keystore:
    return PassphraseKeyProvider.from_env(store / "keys", env).open_keystore()


def _entries(store, action) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


def _reads_everything(store, extra=()) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(5):
        assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    for name, value in extra:
        assert plane.retrieve_decrypted(name) == value
    assert plane.verify_audit_integrity()
    return plane


def _key_ids(store, env, purpose) -> list[str]:
    return [k.id for k in _opened(store, env).keys if k.purpose == purpose]


# -- when a rotation is made ------------------------------------------------------------


def test_the_settings_and_their_defaults(store, monkeypatch):
    plane = SovereignDataPlane(str(store))
    assert (plane.rotation.days, plane.rotation.batch) == (90, 64)
    assert plane.rotation.enabled() is True
    monkeypatch.setenv(rotation.ROTATION_DAYS_ENV, "30")
    monkeypatch.setenv(rotation.REWRITE_BATCH_ENV, "5")
    plane = SovereignDataPlane(str(store))
    assert (plane.rotation.days, plane.rotation.batch) == (30, 5)
    monkeypatch.setenv(rotation.ROTATION_DAYS_ENV, "0")
    plane = _aged(SovereignDataPlane(str(store)), 5000)
    assert plane.rotation.enabled() is False
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and _opened(store, plane_env(store)).serial == 1
    monkeypatch.setenv(rotation.ROTATION_DAYS_ENV, "soon")
    with pytest.raises(KeyProviderError, match="must be a whole number of 0 or more"):
        SovereignDataPlane(str(store))


def plane_env(store) -> dict:
    import os

    return {k: os.environ[k] for k in ("NGARI_DATA_DIR", "NGARI_KEY_PROVIDER",
                                       "NGARI_PASSPHRASE_FILE")}  # fmt: skip


def test_keys_younger_than_the_age_are_left_alone(store, env):
    plane = SovereignDataPlane(str(store))
    assert plane.rotation.due() == []
    plane.rotate_keys_if_due()
    _aged(plane, 89).rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and _opened(store, env).serial == 1
    assert _aged(plane, 90).rotation.due() == ["records", "state", "audit"]


def test_a_store_with_one_master_key_has_nothing_to_rotate(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    plane = _aged(SovereignDataPlane(str(tmp_path / "data" / "sovereign")), 5000)
    plane.store_encrypted("k", {"v": 1})
    assert plane.rotation.enabled() is False and plane.rotation.due() == []
    plane.rotate_keys_if_due()
    report = plane.export_compliance_report()
    assert report["key_rotation"]["automatic"] is False
    assert report["encryption"] == "AES-128-CBC + HMAC-SHA256 (Fernet)"


def test_at_the_age_each_key_gets_a_successor_and_the_kernel_goes_on_with_it(
    store, env
):
    plane = SovereignDataPlane(str(store))
    before = _opened(store, env)
    kek = PassphraseKeyProvider.from_env(store / "keys", env).kek()
    state_cipher = plane.state_cipher
    sealed_before = state_cipher.encrypt(b"state", "registry")
    _aged(plane).rotate_keys_if_due()
    after = _opened(store, env)
    assert plane.rotation.rotated == 3 and after.serial == before.serial + 3
    for purpose in ("records", "state", "audit"):
        was, now = before.active(purpose), after.active(purpose)
        assert now.id != was.id and now.secret != was.secret
        # No key is removed: the one that was active is there, read-only.
        kept = {k.id: k for k in after.keys}[was.id]
        assert (kept.state, kept.secret) == ("read-only", was.secret)
    assert len(after.keys) == 6
    # The key-encryption key is not touched.
    assert PassphraseKeyProvider.from_env(store / "keys", env).kek() == kek
    # The same process writes under the new keys and reads what the old wrote.
    plane.store_encrypted("after", {"n": 9})
    blob = (store / "encrypted" / "after.enc").read_bytes()
    assert record_cipher.key_id_of(blob) == after.active("records").id
    assert plane.retrieve_decrypted("record0") == {"n": 0}
    assert _entries(store, "store_encrypted")[-1]["key"] == after.active("audit").id
    assert plane.state_cipher is state_cipher  # the runtime's own object
    assert state_cipher.key_id == after.active("state").id
    assert state_cipher.decrypt(
        sealed_before, before.active("state").id, "registry"
    ) == (b"state")
    assert plane.verify_audit_integrity()
    # Not due again while the new keys are young, and a fresh start reads
    # everything.
    del plane.rotation._now  # the clock as it is: the new keys were just made
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3 and plane.rotation.due() == []
    _reads_everything(store, [("after", {"n": 9})])


def test_each_rotation_is_recorded_before_and_after_and_marked_automatic(store, env):
    plane = _aged(SovereignDataPlane(str(store)))
    plane.rotate_keys_if_due()
    changes = [e for e in _entries(store, "keystore_change")
               if e["details"]["reason"] in ("rotated", "completed")]  # fmt: skip
    assert [e["details"]["reason"] for e in changes] == ["rotated", "completed"] * 3
    assert [e["details"].get("purpose") for e in changes[::2]] == [
        "records", "state", "audit",
    ]  # fmt: skip
    for announced, done in zip(changes[::2], changes[1::2], strict=True):
        assert (
            announced["actor"] == "system" and announced["details"]["automatic"] is True
        )
        assert announced["details"]["previous"] and "mac" in announced
        assert done["details"]["sha256"] == announced["details"]["sha256"]
    # The audit key's own change is announced under the old key and said
    # done under the new one.
    audit_ids = _key_ids(store, env, "audit")
    assert (changes[-2]["key"], changes[-1]["key"]) == (audit_ids[0], audit_ids[1])
    key = keystore.working_keys(_opened(store, env)).audit
    assert check_audit_chain(store / "audit" / "sovereign_audit.log", key) is None


def test_the_report_says_what_was_rotated_and_what_a_record_is_encrypted_with(
    store, env
):
    plane = _aged(SovereignDataPlane(str(store)))
    report = plane.export_compliance_report()
    assert report["encryption"] == "AES-256-GCM"
    assert report["key_rotation"] == {
        "automatic": True, "days": 90, "rotated": 0, "failed": 0,
        "last_failure": None, "waiting_for_recovery_bundle": False,
        "records_to_move": 0,
        "records_moved": {"rewritten": 0, "already": 0, "unreadable": 0},
    }  # fmt: skip
    plane.rotate_keys_if_due()
    facts = plane.export_compliance_report()["key_rotation"]
    assert facts["rotated"] == 3 and facts["failed"] == 0
    assert facts["records_moved"]["rewritten"] == 5 and facts["records_to_move"] == 0


def test_the_kernel_does_it_on_its_tick_with_agent_state_encrypted(
    env, tmp_path, monkeypatch
):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    kernel.publish_event("orders", {"n": 1})
    store = tmp_path / "data" / "sovereign"
    keys_cli.export_recovery(store, env, tmp_path / "bundle.json", BUNDLE_PASS)
    old_state = kernel.data_plane.state_cipher.key_id
    kernel.tick()
    assert kernel.data_plane.rotation.rotated == 0  # not at the age yet
    _aged(kernel.data_plane)
    kernel.tick()
    assert kernel.data_plane.rotation.rotated == 3
    new_state = kernel.data_plane.state_cipher.key_id
    assert new_state != old_state
    # The runtime goes on: new state under the new key, old state still read.
    kernel.publish_event("orders", {"n": 2})
    kernel.register_agent("CFO", "finance")
    registry = tmp_path / "data" / "agents" / "registry" / "registry.json"
    assert json.loads(registry.read_text())["key_id"] == new_state
    again = NSBOSKernel()
    assert again.data_plane.state_cipher.key_ids == {old_state, new_state}
    from core.kernel.agent_runtime import state_key_ids

    assert set(state_key_ids(tmp_path / "data" / "agents")) == {old_state, new_state}


# -- not without a recovery bundle ------------------------------------------------------


def test_nothing_is_rotated_until_a_bundle_of_the_kek_in_use_is_on_record(
    env, tmp_path, caplog
):
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))  # a new store: no bundle yet
    plane.store_encrypted("record", {"n": 1})
    _aged(plane).rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and _opened(store, env).serial == 1
    facts = plane.export_compliance_report()["key_rotation"]
    assert facts["waiting_for_recovery_bundle"] is True and facts["failed"] == 0
    assert "no recovery bundle of the key-encryption key in use" in caplog.text
    assert "keys export-recovery" in caplog.text
    caplog.clear()
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()
    assert "no recovery bundle" not in caplog.text  # said once
    keys_cli.export_recovery(store, env, tmp_path / "bundle.json", BUNDLE_PASS)
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3
    assert (
        plane.export_compliance_report()["key_rotation"]["waiting_for_recovery_bundle"]
        is False
    )


def test_which_bundles_count_as_one_of_the_kek_in_use(tmp_path):
    log = tmp_path / "audit.log"

    def change(sha, reason, previous=None):
        append_audit(log, "keystore_change", "local", "keystore.json",
                     {"sha256": sha, "previous": previous, "serial": 1,
                      "reason": reason}, bytes(32))  # fmt: skip

    def exported(sha):
        append_audit(log, "recovery_exported", "local", "b.json",
                     {"format": 3, "keystore": sha}, bytes(32))  # fmt: skip

    assert rotation.bundle_on_record(log, "a" * 64) is False  # no log at all
    change("a" * 64, "created")
    assert rotation.bundle_on_record(log, "a" * 64) is False
    exported("a" * 64)
    assert rotation.bundle_on_record(log, "a" * 64) is True
    # A rotation keeps the key-encryption key: the bundle still holds it.
    change("b" * 64, "rotated", "a" * 64)
    change("b" * 64, "completed")
    assert rotation.bundle_on_record(log, "b" * 64) is True
    assert rotation.bundle_on_record(log, "f" * 64) is False  # not this log's file
    # A new key-encryption key: the earlier bundle is not one of it.
    change("c" * 64, "key-encryption key changed", "b" * 64)
    assert rotation.bundle_on_record(log, "c" * 64) is False
    exported("c" * 64)
    assert rotation.bundle_on_record(log, "c" * 64) is True
    for reason in ("restored", "migrated"):
        change("d" * 64, reason)
        assert rotation.bundle_on_record(log, "d" * 64) is False
    # A keystore an administrator accepted is of unknown making.
    exported("d" * 64)
    append_audit(log, "keystore_accepted", "local", "keystore.json",
                 {"sha256": "e" * 64, "serial": 2}, bytes(32))  # fmt: skip
    assert rotation.bundle_on_record(log, "e" * 64) is False
    # The bundle a migration writes is recorded just before its keystore.
    other = tmp_path / "other.log"
    append_audit(other, "recovery_exported", "local", "b.json",
                 {"format": 3, "keystore": "a" * 64}, bytes(32))  # fmt: skip
    append_audit(other, "keystore_change", "local", "keystore.json",
                 {"sha256": "a" * 64, "previous": None, "serial": 1,
                  "reason": "migrated"}, bytes(32))  # fmt: skip
    assert rotation.bundle_on_record(other, "a" * 64) is True
    other.write_bytes(other.read_bytes() + b"not json\n")
    assert rotation.bundle_on_record(other, "a" * 64) is True


# -- a rotation that fails --------------------------------------------------------------


def _fail_replace(monkeypatch):
    def full(self, data):
        raise KeyProviderError("cannot write the keystore")

    monkeypatch.setattr(PassphraseKeyProvider, "replace_keystore", full)


def _fail_proof(monkeypatch):
    monkeypatch.setattr(rotation.keystore, "is_rotation_of", lambda *a: False)


def _fail_audit(monkeypatch):
    real = rotation.KeyRotation.rotate

    def no_log(self, purpose):
        def refuse(*args, **kwargs):
            raise OSError(28, "No space left on device")

        plane_audit, self.plane._audit = self.plane._audit, refuse
        try:
            return real(self, purpose)
        finally:
            self.plane._audit = plane_audit

    monkeypatch.setattr(rotation.KeyRotation, "rotate", no_log)


@pytest.mark.parametrize(
    ("fail", "reason"),
    [
        (_fail_replace, "KeyProviderError"),
        (_fail_proof, "KeyProviderError"),
        (_fail_audit, "OSError"),
    ],
    ids=["replacing the keystore", "proof", "the audit entry"],
)
def test_a_rotation_that_fails_leaves_the_old_key_active_and_says_so(
    store, env, monkeypatch, caplog, fail, reason
):
    plane = _aged(SovereignDataPlane(str(store)))
    before = (store / "keys" / "keystore.json").read_bytes()
    active = _opened(store, env).active("records").id
    with monkeypatch.context() as patch:
        fail(patch)
        plane.rotate_keys_if_due()  # does not raise
    assert (store / "keys" / "keystore.json").read_bytes() == before
    facts = plane.export_compliance_report()["key_rotation"]
    assert (facts["rotated"], facts["failed"]) == (0, 1)
    assert facts["last_failure"] == {"purpose": "records", "reason": reason}
    assert f"Key rotation failed (records): {reason}" in caplog.text
    assert "the key in use stays the active one" in caplog.text
    (entry,) = _entries(store, "key_rotation_failed")
    assert (entry["actor"], entry["resource"]) == ("system", "records")
    assert entry["details"] == {"reason": reason} and "mac" in entry
    # The kernel goes on under the key it had.
    plane.store_encrypted("after", {"n": 9})
    blob = (store / "encrypted" / "after.enc").read_bytes()
    assert record_cipher.key_id_of(blob) == active
    # Not tried again at once; an hour later it goes through.
    plane.rotate_keys_if_due()
    assert plane.rotation.failed == 1 and plane.rotation.rotated == 0
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3
    _reads_everything(store, [("after", {"n": 9})])


def test_a_key_command_holding_the_lock_puts_a_rotation_off_without_a_failure(
    store, env
):
    plane = _aged(SovereignDataPlane(str(store)))
    with plane.key_provider.change_lock():
        plane.rotate_keys_if_due()
    assert (plane.rotation.rotated, plane.rotation.failed) == (0, 0)
    assert _entries(store, "key_rotation_failed") == []
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3


def test_a_keystore_changed_under_a_running_kernel_is_not_rotated(store, env):
    plane = _aged(SovereignDataPlane(str(store)))
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)  # behind its back
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and plane.rotation.failed == 1
    assert plane.rotation.last_failure["reason"] == "KeyProviderError"
    assert _opened(store, env).serial == 2


def test_a_half_made_change_of_the_kek_stops_a_rotation(store, env):
    plane = _aged(SovereignDataPlane(str(store)))
    pending = plane.key_provider.next_kek_file()
    pending.write_bytes(passphrase.new_params()[0])
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and plane.rotation.failed == 1
    pending.unlink()


# -- a process that dies -----------------------------------------------------------------


def _cut_audit(monkeypatch, when):
    real = rotation.KeyRotation.rotate

    def rotate(self, purpose):
        audit = self.plane._audit

        def cut(action, *args):
            if action != "keystore_change" or args[2]["reason"] != when["reason"]:
                return audit(action, *args)
            if when["after"]:
                audit(action, *args)
            raise PowerCut

        self.plane._audit = cut
        return real(self, purpose)

    monkeypatch.setattr(rotation.KeyRotation, "rotate", rotate)


def _cut_replace(monkeypatch, when):
    real = PassphraseKeyProvider.replace_keystore

    def cut(self, data):
        if when["after"]:
            real(self, data)
        raise PowerCut

    monkeypatch.setattr(PassphraseKeyProvider, "replace_keystore", cut)


CUTS = {
    "before the change is recorded": (
        _cut_audit,
        {"reason": "rotated", "after": False},
    ),
    "after the change is recorded": (_cut_audit, {"reason": "rotated", "after": True}),
    "before the keystore is replaced": (_cut_replace, {"after": False}),
    "after the keystore is replaced": (_cut_replace, {"after": True}),
    "before it is said done": (_cut_audit, {"reason": "completed", "after": False}),
    "after it is said done": (_cut_audit, {"reason": "completed", "after": True}),
}
ROTATED_AT = {
    "after the keystore is replaced", "before it is said done", "after it is said done",
}  # fmt: skip


@pytest.mark.parametrize("point", CUTS)
def test_a_process_that_dies_anywhere_in_a_rotation_leaves_a_store_that_starts(
    store, env, monkeypatch, point
):
    plane = _aged(SovereignDataPlane(str(store)))
    plane.store_encrypted("before the cut", {"n": 6})
    arrange, when = CUTS[point]
    with monkeypatch.context() as patch:
        arrange(patch, when)
        with pytest.raises(PowerCut):
            plane.rotation.rotate("records")
    # The next start takes whichever keystore is in place and reads everything.
    assert _opened(store, env).serial == (2 if point in ROTATED_AT else 1)
    started = _reads_everything(store, [("before the cut", {"n": 6})])
    assert len(_key_ids(store, env, "records")) == (2 if point in ROTATED_AT else 1)
    last = _entries(store, "keystore_change")[-1]["details"]["reason"]
    if point == "before the change is recorded":
        assert last == "created"  # nothing was announced
    else:
        assert last == ("completed" if point in ROTATED_AT else "not completed")
    started.store_encrypted("after the cut", {"n": 7})
    # And rotation goes on from there in the kernel that started.
    _aged(started).rotate_keys_if_due()
    assert started.rotation.failed == 0 and started.rotation.rotated == 3
    _reads_everything(
        store, [("before the cut", {"n": 6}), ("after the cut", {"n": 7})]
    )


# -- moving old records to the new key ---------------------------------------------------


def _under(store, env) -> dict[str, str]:
    found = {}
    for path in sorted((store / "encrypted").glob("*.enc")):
        found[path.name] = record_cipher.key_id_of(path.read_bytes())
    return found


def test_old_records_are_moved_a_few_at_a_time_and_stay_readable_throughout(
    store, env, monkeypatch
):
    monkeypatch.setenv(rotation.REWRITE_BATCH_ENV, "2")
    plane = _aged(SovereignDataPlane(str(store)))
    old = _opened(store, env).active("records").id
    plane.rotation.rotate("records")
    new = _opened(store, env).active("records").id
    assert plane.rotation.report()["records_to_move"] == 5
    moved = []
    for _ in range(4):
        moved.append(plane.rotation.rewrite_some())
        for n in range(5):
            assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    assert moved == [2, 2, 1, 0]
    assert set(_under(store, env).values()) == {new}
    (entry,) = _entries(store, "records_rewritten")
    assert (entry["actor"], entry["resource"]) == ("system", new)
    assert entry["details"] == {"rewritten": 5, "already": 0, "unreadable": 0}
    assert old in _key_ids(store, env, "records")  # the old key is not removed
    _reads_everything(store)


def test_a_restart_part_way_goes_on_with_what_is_left(store, env, monkeypatch):
    monkeypatch.setenv(rotation.REWRITE_BATCH_ENV, "2")
    plane = _aged(SovereignDataPlane(str(store)))
    plane.rotation.rotate("records")
    assert plane.rotation.rewrite_some() == 2
    again = SovereignDataPlane(str(store))
    assert again.rotation.report()["records_to_move"] == 3
    assert [again.rotation.rewrite_some() for _ in range(3)] == [2, 1, 0]
    new = _opened(store, env).active("records").id
    assert set(_under(store, env).values()) == {new}
    _reads_everything(store)
    assert SovereignDataPlane(str(store)).rotation.report()["records_to_move"] == 0


def test_a_record_deleted_or_written_again_meanwhile_is_not_touched(store, env):
    plane = _aged(SovereignDataPlane(str(store)))
    plane.rotation.rotate("records")
    plane.delete("record1")
    plane.store_encrypted("record2", {"n": "new"})
    newer = (store / "encrypted" / "record2.enc").read_bytes()
    assert plane.rotation.rewrite_some() == 3
    assert not (store / "encrypted" / "record1.enc").exists()  # stays deleted
    assert (store / "encrypted" / "record2.enc").read_bytes() == newer
    assert plane.retrieve_decrypted("record2") == {"n": "new"}
    assert plane.rotation.rewrite == {"rewritten": 3, "already": 1, "unreadable": 0}


def test_a_record_no_key_opens_is_counted_and_left(store, env):
    from cryptography.fernet import Fernet

    plane = _aged(SovereignDataPlane(str(store)))
    plane.rotation.rotate("records")
    strange = Fernet(Fernet.generate_key()).encrypt(b"{}")
    (store / "encrypted" / "record3.enc").write_bytes(strange)
    plane.rotate_keys_if_due()
    assert (store / "encrypted" / "record3.enc").read_bytes() == strange
    assert plane.rotation.rewrite == {"rewritten": 4, "already": 0, "unreadable": 1}
    assert _entries(store, "records_rewritten")[-1]["details"]["unreadable"] == 1


@pytest.mark.parametrize("after", [False, True], ids=["before", "after"])
def test_a_process_that_dies_while_a_record_is_moved_leaves_every_record_whole(
    store, env, monkeypatch, after
):
    plane = _aged(SovereignDataPlane(str(store)))
    plane.rotation.rotate("records")
    real = rotation._replace_file
    count = []

    def cut(path, data):
        count.append(path.name)
        if len(count) < 3:
            return real(path, data)
        if after:
            real(path, data)
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(rotation, "_replace_file", cut)
        with pytest.raises(PowerCut):
            plane.rotation.rewrite_some()
    assert not [p for p in (store / "encrypted").iterdir() if p.suffix != ".enc"]
    started = _reads_everything(store)
    left = 2 if after else 3
    assert started.rotation.report()["records_to_move"] == left
    assert started.rotation.rewrite_some() == left
    _reads_everything(store)


def test_a_move_that_would_not_read_back_stops_and_leaves_the_record(
    store, env, monkeypatch, caplog
):
    plane = _aged(SovereignDataPlane(str(store)))
    plane.rotation.rotate("records")
    before = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    real = record_cipher.RecordCipher.decrypt
    calls = []

    def wrong_second_time(self, name, blob):
        calls.append(name)
        plain = real(self, name, blob)
        return plain if len(calls) % 2 else plain + b" "

    monkeypatch.setattr(record_cipher.RecordCipher, "decrypt", wrong_second_time)
    plane.rotation.step()  # does not raise
    assert "Moving records to the new key stopped: KeyProviderError" in caplog.text
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == before


# -- what a rotation checks first, and the lock on records ------------------------------


def test_a_keystore_the_log_does_not_vouch_for_is_not_rotated(store, env):
    plane = _aged(SovereignDataPlane(str(store)))
    path = store / "keys" / "keystore.json"
    before = path.read_bytes()
    log = store / "audit" / "sovereign_audit.log"
    # The log's last word on the keystore names the right file, under a key
    # that is not the store's: anyone could have written it.
    digest = keystore.digest(before)
    append_audit(log, "keystore_accepted", "local", "keystore.json",
                 {"sha256": digest, "serial": 1}, bytes(32))  # fmt: skip
    append_audit(log, "recovery_exported", "local", "b.json",
                 {"format": 3, "keystore": digest}, bytes(32))  # fmt: skip
    assert rotation.bundle_on_record(log, digest) is True
    plane.rotate_keys_if_due()
    assert (plane.rotation.rotated, plane.rotation.failed) == (0, 1)
    assert plane.rotation.last_failure == {
        "purpose": "records", "reason": "KeyProviderError",
    }  # fmt: skip
    assert path.read_bytes() == before


def test_the_new_keystore_is_proved_with_the_key_read_afresh(store, env, monkeypatch):
    plane = _aged(SovereignDataPlane(str(store)))
    before = (store / "keys" / "keystore.json").read_bytes()
    real = PassphraseKeyProvider.fresh

    def another_key(self):
        again = real(self)
        again.kek = keystore.new_kek  # what is on disk now gives another key
        return again

    monkeypatch.setattr(PassphraseKeyProvider, "fresh", another_key)
    plane.rotate_keys_if_due()
    assert (plane.rotation.rotated, plane.rotation.failed) == (0, 1)
    assert (store / "keys" / "keystore.json").read_bytes() == before


def test_a_store_that_never_rotated_has_no_records_to_look_through(store, env):
    from cryptography.fernet import Fernet

    (store / "encrypted" / "foreign.enc").write_bytes(
        Fernet(Fernet.generate_key()).encrypt(b"{}")
    )
    plane = SovereignDataPlane(str(store))
    assert plane.has_older_record_keys is False
    assert plane.rotation.report()["records_to_move"] == 0
    assert plane.rotation.rewrite_some() == 0


def test_a_write_and_a_delete_wait_for_a_record_being_moved(store, env):
    import threading

    plane = SovereignDataPlane(str(store))
    done = []

    def write():
        plane.store_encrypted("record0", {"n": "new"})
        done.append("write")

    def delete():
        plane.delete("record1")
        done.append("delete")

    with plane._records_lock:  # as the move of a record holds it
        threads = [threading.Thread(target=f) for f in (write, delete)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(0.3)
        assert done == [] and all(t.is_alive() for t in threads)
        assert (store / "encrypted" / "record1.enc").exists()
    for thread in threads:
        thread.join(30)
    assert sorted(done) == ["delete", "write"]
    assert plane.retrieve_decrypted("record0") == {"n": "new"}
    assert plane.retrieve_decrypted("record1") is None


def test_a_rotation_whose_keystore_landed_goes_on_under_the_new_keys(
    store, env, monkeypatch
):
    import errno

    plane = _aged(SovereignDataPlane(str(store)))
    real = rotation.keystore._sync_directory
    calls = []

    def sync(directory):
        calls.append(directory)
        if len(calls) == 1:
            raise OSError(errno.EIO, "Input/output error")
        return real(directory)

    with monkeypatch.context() as patch:
        patch.setattr(rotation.keystore, "_sync_directory", sync)
        plane.rotate_keys_if_due()
    on_disk = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    assert plane.key_provider.keystore_sha256 == on_disk
    assert (plane.rotation.rotated, plane.rotation.failed) == (3, 0)
    plane.store_encrypted("after", {"n": 9})
    assert (
        record_cipher.key_id_of((store / "encrypted" / "after.enc").read_bytes())
        == _opened(store, env).active("records").id
    )
    _reads_everything(store, [("after", {"n": 9})])


def test_a_key_command_whose_keystore_landed_says_so(store, env, monkeypatch):
    import errno

    real = rotation.keystore._sync_directory
    calls = []

    def sync(directory):
        calls.append(directory)
        if len(calls) == 1:
            raise OSError(errno.EIO, "Input/output error")
        return real(directory)

    with monkeypatch.context() as patch:
        patch.setattr(rotation.keystore, "_sync_directory", sync)
        lines = keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    assert "the keystore is in place, and the step after it failed" in lines[0]
    assert "new records key" in lines[1]
    _reads_everything(store)


# -- which entries can vouch for a bundle -----------------------------------------------


def test_an_entry_no_key_of_the_store_signed_vouches_for_no_bundle(env, tmp_path):
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("record", {"n": 1})
    digest = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    log = store / "audit" / "sovereign_audit.log"
    for key in (None, bytes(32)):
        append_audit(log, "recovery_exported", "local", "nowhere.json",
                     {"format": 3, "keystore": digest}, key)  # fmt: skip
    assert rotation.bundle_on_record(log, digest, plane._audit_mac_key) is False
    _aged(plane).rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and plane.rotation.waiting_for_bundle is True
    keys_cli.export_recovery(store, env, tmp_path / "b.json", BUNDLE_PASS)
    assert rotation.bundle_on_record(log, digest, plane._audit_mac_key) is True


def test_a_kek_change_that_did_not_complete_leaves_no_bundle_of_the_key_in_use(
    env, tmp_path, monkeypatch
):
    store = tmp_path / "data" / "sovereign"  # a new store: no bundle yet
    SovereignDataPlane(str(store)).store_encrypted("record", {"n": 1})
    log = store / "audit" / "sovereign_audit.log"
    in_use = keystore.digest((store / "keys" / "keystore.json").read_bytes())

    def full(self, data):
        raise KeyProviderError("cannot write the keystore")

    with monkeypatch.context() as patch:
        patch.setattr(PassphraseKeyProvider, "replace_keystore", full)
        with pytest.raises(keys_cli.MigrationError, match="holds a key no store uses"):
            keys_cli.rotate_kek(
                store, env, tmp_path / "new-kek.json", BUNDLE_PASS,
                hold_lock=_no_kernel, new_passphrase=b"another store passphrase",
            )  # fmt: skip
    # The only bundle on record is of a key no store uses.
    plane = _aged(SovereignDataPlane(str(store)))
    assert keystore.digest((store / "keys" / "keystore.json").read_bytes()) == in_use
    assert rotation.bundle_on_record(log, in_use, plane._audit_mac_key) is False
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 0 and plane.rotation.waiting_for_bundle is True
    # A bundle of the key in use, written now, counts again.
    keys_cli.export_recovery(store, env, tmp_path / "now.json", BUNDLE_PASS)
    assert rotation.bundle_on_record(log, in_use, plane._audit_mac_key) is True


def test_a_kek_change_that_completed_needs_its_own_bundle_as_before(
    store, env, tmp_path
):
    log = store / "audit" / "sovereign_audit.log"
    keys_cli.export_recovery(store, env, tmp_path / "first.json", BUNDLE_PASS)
    keys_cli.rotate_kek(store, env, tmp_path / "second.json", BUNDLE_PASS,
                        hold_lock=_no_kernel, new_passphrase=STORE_PASS)  # fmt: skip
    plane = SovereignDataPlane(str(store))
    now = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    assert rotation.bundle_on_record(log, now, plane._audit_mac_key) is True
    lines = log.read_bytes().splitlines(keepends=True)
    without = [x for x in lines if b'second.json"' not in x]
    log.write_bytes(b"".join(without))
    assert rotation.bundle_on_record(log, now) is False


def test_bundles_of_earlier_files_under_the_same_kek_count_after_a_change_failed(
    env, tmp_path, monkeypatch
):
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store)).store_encrypted("record", {"n": 1})
    log = store / "audit" / "sovereign_audit.log"
    keys_cli.export_recovery(store, env, tmp_path / "first.json", BUNDLE_PASS)
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)  # same KEK
    in_use = keystore.digest((store / "keys" / "keystore.json").read_bytes())

    def full(self, data):
        raise KeyProviderError("cannot write the keystore")

    with monkeypatch.context() as patch:
        patch.setattr(PassphraseKeyProvider, "replace_keystore", full)
        with pytest.raises(keys_cli.MigrationError):
            keys_cli.rotate_kek(
                store, env, tmp_path / "new-kek.json", BUNDLE_PASS,
                hold_lock=_no_kernel, new_passphrase=b"another store passphrase",
            )  # fmt: skip
    plane = SovereignDataPlane(str(store))
    # The bundle of the file before the rotation holds the key in use.
    assert rotation.bundle_on_record(log, in_use, plane._audit_mac_key) is True


# -- a process that read the audit key before a rotation --------------------------------


def test_an_append_under_an_audit_key_replaced_since_is_refused_and_the_log_holds(
    store, env, tmp_path
):
    from core.kernel.data_plane import ReplacedAuditKey, audit_cli

    plane = _aged(SovereignDataPlane(str(store)))  # the fixture wrote a bundle
    # A command reads the audit key, then waits (for a card PIN, say) while
    # the running kernel rotates it.
    loaded = audit_cli._mac_key(store, env)
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3
    log = store / "audit" / "sovereign_audit.log"
    before = log.read_bytes()
    with pytest.raises(ReplacedAuditKey, match="run the command again"):
        append_audit(log, "audit_anchor_signed", "ops", "audit", {"entries": 1}, loaded)
    assert log.read_bytes() == before
    assert plane.verify_audit_integrity()
    # Read again, the key is the one in use and the entry is written.
    append_audit(log, "audit_anchor_signed", "ops", "audit", {"entries": 1},
                 audit_cli._mac_key(store, env))  # fmt: skip
    assert plane.verify_audit_integrity()
    assert check_audit_chain(log, audit_cli._mac_key(store, env)) is None


def test_an_entry_with_no_key_written_last_does_not_hide_the_newer_key(store, env):
    from core.kernel.data_plane import ReplacedAuditKey, audit_cli

    plane = _aged(SovereignDataPlane(str(store)))
    loaded = audit_cli._mac_key(store, env)
    plane.rotate_keys_if_due()
    log = store / "audit" / "sovereign_audit.log"
    append_audit(log, "operator_auth", "jdoe", "keys rotate", {"ok": True}, None)
    with pytest.raises(ReplacedAuditKey):
        append_audit(log, "audit_anchor_signed", "ops", "audit", {"entries": 1}, loaded)


# -- a tick whose own records fail -------------------------------------------------------


def _unreadable_log(*args, **kwargs):
    import errno

    raise OSError(errno.EIO, "Input/output error")


def test_a_tick_whose_look_at_the_log_fails_goes_on_and_records_it(
    store, env, monkeypatch, caplog
):
    plane = _aged(SovereignDataPlane(str(store)))
    before = (store / "keys" / "keystore.json").read_bytes()
    monkeypatch.setattr(rotation, "bundle_on_record", _unreadable_log)
    plane.rotate_keys_if_due()  # does not raise
    assert (store / "keys" / "keystore.json").read_bytes() == before
    assert plane.rotation.failed == 1 and plane.rotation.rotated == 0
    assert plane.rotation.last_failure == {"purpose": None, "reason": "OSError"}
    assert "Key rotation failed (keys): OSError" in caplog.text
    (entry,) = _entries(store, "key_rotation_failed")
    assert entry["resource"] == "keys" and entry["details"] == {"reason": "OSError"}
    plane.store_encrypted("after", {"n": 9})  # the kernel goes on
    _reads_everything(store, [("after", {"n": 9})])


def test_a_failure_that_cannot_be_recorded_is_logged_and_the_tick_goes_on(
    store, env, monkeypatch, caplog
):
    plane = _aged(SovereignDataPlane(str(store)))
    monkeypatch.setattr(rotation, "bundle_on_record", _unreadable_log)
    real = plane._audit

    def audit(action, *args, **kwargs):
        if action == rotation.FAILED:
            _unreadable_log()
        return real(action, *args, **kwargs)

    monkeypatch.setattr(plane, "_audit", audit)
    plane.rotate_keys_if_due()  # does not raise
    assert plane.rotation.failed == 1
    assert "The failed key rotation could not be recorded" in caplog.text
    assert _entries(store, "key_rotation_failed") == []


def test_a_finished_rotation_left_unrecorded_is_recorded_by_the_next_start(
    store, env, monkeypatch, caplog
):
    plane = _aged(SovereignDataPlane(str(store)))
    real = plane._audit

    def audit(action, actor, resource, details, *args, **kwargs):
        if action == rotation.KEYSTORE_CHANGE and details.get("reason") == (
            rotation.COMPLETED
        ):
            _unreadable_log()
        return real(action, actor, resource, details, *args, **kwargs)

    monkeypatch.setattr(plane, "_audit", audit)
    plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 3 and plane.rotation.failed == 0
    assert "The finished key rotation could not be recorded" in caplog.text
    # The kernel runs on the new keys.
    active = _opened(store, env).active("records").id
    plane.store_encrypted("after", {"n": 9})
    blob = (store / "encrypted" / "after.enc").read_bytes()
    assert record_cipher.key_id_of(blob) == active
    changes = _entries(store, "keystore_change")
    assert rotation.COMPLETED not in {e["details"].get("reason") for e in changes}
    # A start says how the last change ended, once.
    on_disk = hashlib.sha256((store / "keys" / "keystore.json").read_bytes())
    _reads_everything(store, [("after", {"n": 9})])
    last = _entries(store, "keystore_change")[-1]
    assert last["details"]["reason"] == rotation.COMPLETED
    assert last["details"]["sha256"] == on_disk.hexdigest()
    count = len(_entries(store, "keystore_change"))
    _reads_everything(store, [("after", {"n": 9})])
    assert len(_entries(store, "keystore_change")) == count
