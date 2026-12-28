"""The audit key of a store with a keystore can be rotated. Each keyed entry
names the audit key it is under, a check of the log looks that key up among
the keys the store holds, and an entry under an older key than the entry
before it fails: after a rotation the old key signs nothing new. Every TPM
here is a software one."""

import hashlib
import hmac
import json

import pytest

from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    audit_cli,
    check_audit_chain,
    keys_cli,
    keystore,
    recovery,
)
from core.kernel.data_plane.keys import AuditKey, KeyProviderError, keys_of_master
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
def migrated(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(store, env): a store with a keystore, three records written before
    it had one and one written since."""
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
    SovereignDataPlane(str(store)).store_encrypted("since", {"n": 9})
    return store, env


@pytest.fixture
def forging(monkeypatch):
    """Lets append_audit write under any key, as a forger's own tools do:
    the kernel refuses to append under a replaced audit key, and these
    tests show what the checker makes of entries written anyway."""
    from core.kernel import data_plane

    monkeypatch.setattr(data_plane, "_refuse_a_replaced_key", lambda *a: None)


def _log(store):
    return store / "audit" / "sovereign_audit.log"


def _entries(store) -> list[dict]:
    return [json.loads(line) for line in _log(store).read_text().splitlines()]


def _opened(store, env) -> keystore.Keystore:
    return TPMKeyProvider.from_env(store / "keys", env).open_keystore()


def _audit_key(store, env) -> AuditKey:
    return keystore.working_keys(_opened(store, env)).audit


def _rotate_audit(store, env, **kwargs):
    return keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel, **kwargs)


def _problem(store, env) -> str | None:
    return check_audit_chain(_log(store), _audit_key(store, env))


def _mac(secret: bytes, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "mac")}
    return hmac.new(
        secret, json.dumps(body, sort_keys=True).encode(), hashlib.sha256
    ).hexdigest()


# -- the key an entry names ------------------------------------------------------------


def test_an_audit_key_carries_its_id_and_ring_and_never_shows_its_bytes():
    secret = bytes(range(32))
    key = AuditKey(secret, "ab" * 16, [("ab" * 16, secret)])
    assert key == secret and isinstance(key, bytes) and len(key) == 32
    assert (key.id, key.ring) == ("ab" * 16, (("ab" * 16, secret),))
    assert repr(key) == str(key) == f"{key}" == f"AuditKey(id='{'ab' * 16}')"
    assert hmac.new(key, b"x", hashlib.sha256).digest() == (
        hmac.new(secret, b"x", hashlib.sha256).digest()
    )
    plain = AuditKey(secret)
    assert (plain.id, plain.ring) == (None, ()) and plain == key
    # A store with one master key uses plain bytes: no id and no ring.
    from cryptography.fernet import Fernet

    assert type(keys_of_master(Fernet.generate_key()).audit) is bytes


def test_entries_written_on_a_keystore_name_their_audit_key(migrated):
    store, env = migrated
    key = _audit_key(store, env)
    assert key.id == _opened(store, env).active("audit").id
    assert [key_id for key_id, _ in key.ring] == [key.id]
    entries = _entries(store)
    since = [e for e in entries if e.get("resource") == "since"]
    before = [e for e in entries if e.get("resource") == "record0"]
    assert since and all(e["key"] == key.id for e in since)
    assert before and all("key" not in e for e in before)  # one master key then
    # Both are under the same bytes, and the id is under the MAC and the hash.
    for entry in (*since, *before):
        assert entry["mac"] == _mac(bytes(key), entry)
    assert _problem(store, env) is None
    edited = dict(since[0], key="cd" * 16)
    assert edited["mac"] != _mac(bytes(key), edited)


def test_a_store_with_one_master_key_names_no_key_in_its_entries(tmp_path, monkeypatch):
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    plane.store_encrypted("k", {"v": 1})
    entries = _entries(tmp_path / "sovereign")
    assert all("key" not in e for e in entries) and any("mac" in e for e in entries)
    assert plane.verify_audit_integrity()


# -- rotating the audit key ------------------------------------------------------------


def test_after_a_rotation_new_entries_are_under_the_new_key_and_the_log_verifies(
    migrated, capsys
):
    store, env = migrated
    old = _audit_key(store, env)
    lines = _rotate_audit(store, env, actor="operator:ana")
    new = _audit_key(store, env)
    assert new.id != old.id and bytes(new) != bytes(old)
    assert [key_id for key_id, _ in new.ring] == [old.id, new.id]
    assert f"new audit key {new.id} is active" in lines[0]
    states = {k.id: k.state for k in _opened(store, env).keys if k.purpose == "audit"}
    assert states == {old.id: "read-only", new.id: "active"}
    announced, done = [e for e in _entries(store) if e["action"] == "keystore_change"][
        -2:
    ]
    # The change is announced under the old key, and said done under the new.
    assert announced["key"] == old.id and announced["mac"] == _mac(
        bytes(old), announced
    )
    assert announced["details"]["purpose"] == "audit"
    assert announced["details"]["key"] == new.id
    assert done["key"] == new.id and done["mac"] == _mac(bytes(new), done)
    assert done["details"]["reason"] == "completed"

    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("after", {"n": 1})
    last = _entries(store)[-1]
    assert last["key"] == new.id and last["mac"] == _mac(bytes(new), last)
    assert last["mac"] != _mac(bytes(old), last)
    assert plane.verify_audit_integrity() and _problem(store, env) is None
    assert plane.retrieve_decrypted("record0") == {"n": 0}
    assert audit_cli.cli(["verify"], env) == 0
    assert "entries verified" in capsys.readouterr().out
    assert plane.checkpoint()["entries"] > 0  # and a signed checkpoint is made


def test_the_old_key_signs_nothing_after_the_rotation(migrated, forging):
    store, env = migrated
    old = _audit_key(store, env)
    _rotate_audit(store, env)
    SovereignDataPlane(str(store)).store_encrypted("after", {"n": 1})
    good = _log(store).read_bytes()
    count = len(_entries(store))
    # An entry under the old key, named as such, and one that names no key.
    for forger in (old, bytes(old)):
        append_audit(_log(store), "store_encrypted", "system", "forged", {}, forger)
        assert _problem(store, env) == (
            f"entry {count + 1} is under an audit key that was replaced before it"
        )
        _log(store).write_bytes(good)
    assert _problem(store, env) is None


def test_an_entry_cannot_borrow_another_keys_name(migrated):
    store, env = migrated
    old = _audit_key(store, env)
    _rotate_audit(store, env)
    new = _audit_key(store, env)
    good = _log(store).read_bytes()
    count = len(_entries(store))
    # Signed with the old key's bytes, naming the new key.
    append_audit(
        _log(store), "store_encrypted", "system", "forged", {},
        AuditKey(bytes(old), new.id),
    )  # fmt: skip
    assert _problem(store, env) == f"entry {count + 1} has a bad MAC"
    _log(store).write_bytes(good)
    # Naming a key the store does not hold.
    append_audit(
        _log(store), "store_encrypted", "system", "forged", {},
        AuditKey(bytes(new), "ee" * 16),
    )  # fmt: skip
    assert _problem(store, env) == (
        f"entry {count + 1} names an audit key this store does not hold"
    )
    _log(store).write_bytes(good)
    # A key field that is not an id at all.
    entry = json.loads(good.splitlines()[-1])
    assert isinstance(entry["key"], str)
    append_audit(
        _log(store), "store_encrypted", "system", "forged", {}, AuditKey(bytes(new), 7)
    )
    assert "names an audit key this store does not hold" in _problem(store, env)


def test_three_keys_in_a_row_and_a_check_that_resumes(migrated, forging):
    store, env = migrated
    first = _audit_key(store, env)
    _rotate_audit(store, env)
    second = _audit_key(store, env)
    SovereignDataPlane(str(store)).store_encrypted("two", {"n": 2})
    _rotate_audit(store, env)
    third = _audit_key(store, env)
    assert [key_id for key_id, _ in third.ring] == [first.id, second.id, third.id]
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("three", {"n": 3})
    assert plane.verify_audit_integrity()  # the whole log, from the start
    plane.store_encrypted("four", {"n": 4})
    assert plane.verify_audit_integrity()  # only what was added since
    # What was added since is still held to the key the log had reached.
    append_audit(_log(store), "store_encrypted", "system", "forged", {}, second)
    assert plane.verify_audit_integrity() is False
    assert "replaced before it" in _problem(store, env)


def test_an_audit_key_is_never_retired(migrated):
    store, env = migrated
    old = _audit_key(store, env)
    _rotate_audit(store, env)
    before = (store / "keys" / "keystore.json").read_bytes()
    with pytest.raises(KeystoreError, match="is an audit key: .* never retired"):
        keys_cli.retire(store, env, old.id, hold_lock=_no_kernel)
    with pytest.raises(KeystoreError, match="is read-only, not retired"):
        keys_cli.destroy(store, env, old.id, old.id, hold_lock=_no_kernel)
    assert (store / "keys" / "keystore.json").read_bytes() == before


# -- a rotation that is cut short, and an older keystore put back ----------------------


class PowerCut(BaseException):
    """Not an error the command handles: the process is gone."""


def test_a_rotation_cut_short_before_the_file_is_replaced_stays_on_the_old_key(
    migrated, monkeypatch
):
    store, env = migrated
    old = _audit_key(store, env)

    def cut(self, data):
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(TPMKeyProvider, "replace_keystore", cut)
        with pytest.raises(PowerCut):
            _rotate_audit(store, env)
    plane = SovereignDataPlane(str(store))
    said = _entries(store)[-2]  # before the start's own key_provider entry
    assert said["details"]["reason"] == "not completed" and said["key"] == old.id
    plane.store_encrypted("after", {"n": 1})
    assert _entries(store)[-1]["key"] == old.id
    assert plane.verify_audit_integrity() and _problem(store, env) is None


def test_a_rotation_cut_short_after_the_file_is_replaced_goes_on_under_the_new_key(
    migrated, monkeypatch
):
    store, env = migrated
    old = _audit_key(store, env)
    real = keys_cli._record

    def cut(store_, mac_key, action, *args):
        if action == "keystore_change":
            raise PowerCut
        return real(store_, mac_key, action, *args)

    with monkeypatch.context() as patch:
        patch.setattr(keys_cli, "_record", cut)
        with pytest.raises(PowerCut):
            _rotate_audit(store, env)
    new = _audit_key(store, env)
    assert new.id != old.id
    # The last record of the keystore is under the old key, which the
    # keystore in place still holds: the start takes it and says it is done.
    plane = SovereignDataPlane(str(store))
    said = [e for e in _entries(store) if e["action"] == "keystore_change"][-1]
    assert (said["actor"], said["details"]["reason"]) == ("system", "completed")
    assert said["key"] == new.id
    plane.store_encrypted("after", {"n": 1})
    assert plane.verify_audit_integrity() and _problem(store, env) is None


def test_a_keystore_from_before_the_rotation_put_back_stops_the_start(migrated):
    store, env = migrated
    path = store / "keys" / "keystore.json"
    older = path.read_bytes()
    _rotate_audit(store, env)
    SovereignDataPlane(str(store))
    path.write_bytes(older)
    # The log's last record of the keystore names a key the older one lacks.
    with pytest.raises(KeyProviderError, match="older than the log"):
        SovereignDataPlane(str(store))


def test_the_command_line(migrated, capsys):
    _store, env = migrated
    assert keys_cli.cli(["rotate", "--purpose", "audit"], env) == 0
    assert "new audit key" in capsys.readouterr().out
    assert audit_cli.cli(["verify"], env) == 0
    capsys.readouterr()
    assert keys_cli.cli(["status"], env) == 0
    shown = json.loads(capsys.readouterr().out)["keystore"]["contents"]
    assert [(k["purpose"], k["state"]) for k in shown["keys"]][-1] == (
        "audit",
        "active",
    )
    assert ("audit", "read-only") in [(k["purpose"], k["state"]) for k in shown["keys"]]


def test_the_two_problems_a_rotated_log_can_have_are_in_the_document(migrated, forging):
    from pathlib import Path

    store, env = migrated
    doc = " ".join(
        (Path(__file__).parent.parent / "docs" / "AUDIT_LOG.md").read_text().split()
    )
    old = _audit_key(store, env)
    _rotate_audit(store, env)
    new = _audit_key(store, env)
    good = _log(store).read_bytes()
    found = []
    for forger in (old, AuditKey(bytes(new), "ee" * 16)):
        append_audit(_log(store), "store_encrypted", "system", "forged", {}, forger)
        found.append(_problem(store, env))
        _log(store).write_bytes(good)
    for problem in found:
        said = "entry N" + problem[len(f"entry {len(_entries(store)) + 1}") :]
        assert f"`{said}`" in doc, said


# -- the record a start takes must be where it was written -------------------------------


@pytest.fixture
def typed(tmp_path, monkeypatch):
    """(store, env): a passphrase store with three records."""
    from core.kernel.data_plane import passphrase

    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    secret = tmp_path / "store.pass"
    secret.write_bytes(b"a store passphrase")
    secret.chmod(0o600)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_KEY_PROVIDER": "passphrase",
           "NGARI_PASSPHRASE_FILE": str(secret)}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return store, env


def _passphrase_opened(store, env) -> keystore.Keystore:
    from core.kernel.data_plane.passphrase import PassphraseKeyProvider

    return PassphraseKeyProvider.from_env(store / "keys", env).open_keystore()


def test_a_rotation_record_copied_to_the_end_of_the_log_vouches_for_nothing(typed):
    store, env = typed
    path = store / "keys" / "keystore.json"
    older = path.read_bytes()
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    SovereignDataPlane(str(store)).store_encrypted("after", {"n": 9})
    announced = [
        line for line in _log(store).read_bytes().splitlines(keepends=True)
        if b'"keystore_change"' in line and b'"rotated"' in line
    ][-1]  # fmt: skip
    # The older keystore put back, and the announcing line, MAC and all,
    # written again at the end: no key needed.
    path.write_bytes(older)
    with open(_log(store), "ab") as f:
        f.write(announced)
    with pytest.raises(KeyProviderError, match="does not follow the entry before it"):
        SovereignDataPlane(str(store))


def test_an_audit_key_rotated_away_cannot_vouch_for_an_older_keystore(typed):
    store, env = typed
    path = store / "keys" / "keystore.json"
    older = path.read_bytes()
    old_audit = _passphrase_opened(store, env).active("audit")
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    SovereignDataPlane(str(store)).store_encrypted("after", {"n": 9})
    path.write_bytes(older)
    append_audit(
        _log(store), "keystore_accepted", "local", "keystore.json",
        {"sha256": keystore.digest(older), "serial": 1},
        AuditKey(old_audit.secret, old_audit.id),
    )  # fmt: skip
    with pytest.raises(KeyProviderError) as info:
        SovereignDataPlane(str(store))
    text = str(info.value)
    assert "entries under audit keys this keystore does not hold" in text
    assert "keys accept-keystore" in text


def test_a_keystore_change_under_a_replaced_audit_key_vouches_for_nothing(
    typed, forging
):
    store, env = typed
    old_audit = _passphrase_opened(store, env).active("audit")
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    SovereignDataPlane(str(store)).store_encrypted("after", {"n": 9})
    # The keystore in place still holds the old key: it is read-only there.
    data = (store / "keys" / "keystore.json").read_bytes()
    append_audit(
        _log(store), "keystore_change", "local", "keystore.json",
        {"sha256": keystore.digest(data), "previous": None, "serial": 2,
         "reason": "completed"},
        AuditKey(old_audit.secret, old_audit.id,
                 [(k.id, k.secret) for k in _passphrase_opened(store, env).keys
                  if k.purpose == "audit"]),
    )  # fmt: skip
    with pytest.raises(KeyProviderError, match="under an audit key that was replaced"):
        SovereignDataPlane(str(store))


def test_an_older_bundle_restored_on_purpose_starts_once_an_administrator_accepts_it(
    typed, tmp_path
):
    store, env = typed
    first = tmp_path / "first.json"
    keys_cli.export_recovery(store, env, first, b"correct horse battery")
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    SovereignDataPlane(str(store)).store_encrypted("zlater", {"n": 9})
    lost_key = _passphrase_opened(store, env).active("audit").id
    # The keys directory is lost, and only the bundle from before is left.
    for path in (store / "keys").iterdir():
        path.unlink()
    keys_cli.restore(store, env, first, b"correct horse battery")
    with pytest.raises(KeyProviderError, match="older than the log"):
        SovereignDataPlane(str(store))
    lines = keys_cli.accept_keystore(store, env, actor="operator:ana")
    assert f"({lost_key[:16]})" in lines[1] and "cannot be checked" in lines[1]
    (entry,) = [e for e in _entries(store) if e["action"] == "keystore_accepted"]
    assert entry["details"]["audit_keys_lost"] == [lost_key]
    assert entry["actor"] == "operator:ana"
    plane = SovereignDataPlane(str(store))
    assert plane.retrieve_decrypted("record0") == {"n": 0}
    # An acceptance that does not name exactly the keys lost is not one.
    data = (store / "keys" / "keystore.json").read_bytes()
    append_audit(
        _log(store), "keystore_accepted", "local", "keystore.json",
        {"sha256": keystore.digest(data), "serial": 2, "audit_keys_lost": []},
        keystore.working_keys(_passphrase_opened(store, env)).audit,
    )  # fmt: skip
    with pytest.raises(KeyProviderError, match="older than the log"):
        SovereignDataPlane(str(store))


def test_a_line_slipped_in_before_the_last_keystore_record_breaks_its_link(typed):
    store, _env = typed
    lines = _log(store).read_bytes().splitlines(keepends=True)
    last = max(i for i, line in enumerate(lines) if b'"keystore_' in line)
    lines.insert(last, b'{"not": "an entry"}\n')
    _log(store).write_bytes(b"".join(lines))
    with pytest.raises(KeyProviderError, match="does not follow the entry before it"):
        SovereignDataPlane(str(store))


def test_a_last_keystore_record_whose_hash_was_edited_vouches_for_nothing(typed):
    store, _env = typed
    lines = _log(store).read_bytes().splitlines(keepends=True)
    last = max(i for i, line in enumerate(lines) if b'"keystore_' in line)
    entry = json.loads(lines[last])
    entry["hash"] = "0" * 64
    lines[last] = (json.dumps(entry) + "\n").encode()
    # The entries after it are dropped, so no later link gives it away.
    _log(store).write_bytes(b"".join(lines[: last + 1]))
    with pytest.raises(KeyProviderError, match="does not follow the entry before it"):
        SovereignDataPlane(str(store))


def test_an_older_keystore_copied_back_by_hand_is_accepted_by_an_administrator(typed):
    store, env = typed
    path = store / "keys" / "keystore.json"
    older = path.read_bytes()
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    SovereignDataPlane(str(store)).store_encrypted("later", {"n": 9})
    path.write_bytes(older)  # from a backup, with no restore before it
    with pytest.raises(KeyProviderError, match="older than the log"):
        SovereignDataPlane(str(store))
    lines = keys_cli.accept_keystore(store, env)
    assert "cannot be checked" in lines[1]
    assert SovereignDataPlane(str(store)).retrieve_decrypted("record0") == {"n": 0}


def test_an_acceptance_that_names_the_lost_keys_still_needs_its_mac_and_its_place(
    typed,
):
    store, env = typed
    path = store / "keys" / "keystore.json"
    older = path.read_bytes()
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    SovereignDataPlane(str(store)).store_encrypted("later", {"n": 9})
    lost = [_passphrase_opened(store, env).active("audit").id]
    path.write_bytes(older)
    details = {"sha256": keystore.digest(older), "serial": 1, "audit_keys_lost": lost}
    # Written with no key: anyone with the files could.
    append_audit(_log(store), "keystore_accepted", "local", "keystore.json", details,
                 None)  # fmt: skip
    with pytest.raises(KeyProviderError, match="older than the log"):
        SovereignDataPlane(str(store))
    # An administrator's acceptance, then copied to the end of the log
    # again after later entries: it vouches only where it was written.
    keys_cli.accept_keystore(store, env)
    plane = SovereignDataPlane(str(store))
    accepted = [
        line for line in _log(store).read_bytes().splitlines(keepends=True)
        if b'"keystore_accepted"' in line and b'"mac"' in line
    ][-1]  # fmt: skip
    plane.store_encrypted("after", {"n": 1})
    with open(_log(store), "ab") as f:
        f.write(accepted)
    with pytest.raises(KeyProviderError, match="older than the log"):
        SovereignDataPlane(str(store))
