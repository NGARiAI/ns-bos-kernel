"""A new store on the tpm2 provider gets a keystore at its first start:
random records, state and audit keys under a random key-encryption key
sealed in kek.sealed. A store that holds anything already is started as it
was made, on one sealed master key. What a first start that was cut short
left is finished with the same keys or refused, and no key is ever made in
the place of one. Every TPM here is a software one."""

import base64
import errno
import hashlib
import json
import logging
import os
import signal
import tempfile
import threading
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

import core.kernel.data_plane as plane_module
from core.kernel import NSBOSKernel
from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    check_audit_chain,
    entry_mac_checks,
    keys_cli,
    keystore,
    recovery,
    tpm,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.tpm import FIRST_NAME, KEK_NAME, TPMKeyProvider

BUNDLE_PASS = b"correct horse battery"
OTHER_USER = 12345


def _real_root() -> bool:
    """Whether this process can give a file to another user: root, and not
    root mapped in a user namespace of its own, where one user exists."""
    if os.geteuid() != 0:
        return False
    with tempfile.NamedTemporaryFile() as probe:
        try:
            os.chown(probe.name, OTHER_USER, -1)
        except OSError:
            return False
    return True


needs_real_root = pytest.mark.skipif(
    not _real_root(), reason="needs real root: it makes files of other users"
)
PCRS = "sha256:7"


class _Cut(BaseException):
    """A start stopped where nothing in the kernel can catch it."""


@pytest.fixture
def env(soft_tpm, tmp_path, monkeypatch):
    """The settings of a store on the tpm2 provider and the software TPM."""
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NGARI_TPM_PCRS", raising=False)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    return env


@pytest.fixture
def store(tmp_path):
    return tmp_path / "data" / "sovereign"


def _files(store) -> set[str]:
    """The key files, without the empty lock file a start holds."""
    return {p.name for p in (store / "keys").iterdir()} - {".lock"}


def _entries(store, action=None) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    if not log.exists():
        return []
    lines = [json.loads(x) for x in log.read_text().splitlines() if x.strip()]
    return [e for e in lines if action is None or e["action"] == action]


def _provider(store, env) -> TPMKeyProvider:
    return TPMKeyProvider.from_env(store / "keys", env)


def _with_records(store) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return plane


def _reads_everything(store) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    assert plane.verify_audit_integrity()
    return plane


def _on_one_master_key(store) -> bool:
    return _files(store) == {"master.key.sealed"}


# -- a new store -------------------------------------------------------------------------


def test_a_new_store_starts_on_a_keystore_under_a_sealed_key_encryption_key(env, store):
    plane = _with_records(store)
    assert _files(store) == {"keystore.json", KEK_NAME}
    for name in ("keystore.json", KEK_NAME):
        assert (store / "keys" / name).stat().st_mode & 0o777 == 0o600
    opened = _provider(store, env).open_keystore()
    assert [(k.purpose, k.origin, k.state, k.algorithm) for k in opened.keys] == [
        ("records", "generated", "active", "aes-256-gcm"),
        ("state", "generated", "active", "aes-256-gcm"),
        ("audit", "generated", "active", "hmac-sha256"),
    ]
    # Three keys of their own: none is another, and none is derived.
    assert len({k.secret for k in opened.keys} | {opened.mac_key}) == 4
    assert opened.serial == 1
    assert plane.key_provider.describe()["ok"] is True
    assert (store / "encrypted" / "record0.enc").read_bytes().startswith(b"NGA1")
    _reads_everything(store)
    # The next start makes nothing: the same two files, byte for byte.
    before = {n: (store / "keys" / n).read_bytes() for n in _files(store)}
    _reads_everything(store)
    assert {n: (store / "keys" / n).read_bytes() for n in _files(store)} == before


def test_a_kernel_started_on_a_new_store_runs_on_the_keystore(env, store, monkeypatch):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    assert _files(store) == {"keystore.json", KEK_NAME}
    state_key = _provider(store, env).open_keystore().active("state")
    registry = store.parent / "agents" / "registry" / "registry.json"
    assert json.loads(registry.read_bytes())["key_id"] == state_key.id
    again = NSBOSKernel()
    assert again.data_plane.verify_audit_integrity()
    assert _files(store) == {"keystore.json", KEK_NAME}


def test_the_keystore_is_on_disk_and_recorded_before_it_is_put_in_place(
    env, store, monkeypatch
):
    seen = []
    real = SovereignDataPlane._announce_keystore

    def announce(self, digest, serial, audit_key, reason):
        first = (store / "keys" / FIRST_NAME).read_bytes()
        seen.append(
            (digest == hashlib.sha256(first).hexdigest(), serial, reason,
             (store / "keys" / KEK_NAME).exists(),
             (store / "keys" / "keystore.json").exists())
        )  # fmt: skip
        return real(self, digest, serial, audit_key, reason)

    monkeypatch.setattr(SovereignDataPlane, "_announce_keystore", announce)
    SovereignDataPlane(str(store))
    assert seen == [(True, 1, "created", True, False)]
    in_place = (store / "keys" / "keystore.json").read_bytes()
    (first,) = _entries(store)[:1]
    assert first["action"] == "keystore_change" and first["actor"] == "system"
    assert first["details"] == {
        "sha256": hashlib.sha256(in_place).hexdigest(), "previous": None,
        "serial": 1, "reason": "created",
    }  # fmt: skip


def test_the_first_entries_are_under_the_keystores_audit_key_and_hold_no_key(
    env, store
):
    _with_records(store)
    provider = _provider(store, env)
    opened = provider.open_keystore()
    audit = keystore.working_keys(opened).audit
    entries = _entries(store)
    assert [e["action"] for e in entries[:2]] == ["keystore_change", "key_provider"]
    # Every entry, the first one too, names the keystore's audit key and
    # carries a MAC under it.
    assert {e["key"] for e in entries} == {opened.active("audit").id}
    assert all(entry_mac_checks(audit, e) for e in entries)
    assert check_audit_chain(store / "audit" / "sovereign_audit.log", audit) is None
    assert entries[1]["resource"] == "tpm2"
    assert entries[0]["details"]["sha256"] == provider.keystore_sha256
    log = (store / "audit" / "sovereign_audit.log").read_bytes()
    kek = provider.unseal_kek()
    for secret in (kek, opened.mac_key, *(k.secret for k in opened.keys)):
        for shown in (
            secret.hex().encode(),
            base64.b64encode(secret),
            base64.urlsafe_b64encode(secret),
        ):
            assert shown not in log and shown.rstrip(b"=") not in log


def test_a_first_start_uses_transient_objects_and_writes_no_nv_memory(
    env, store, monkeypatch
):
    ran = []
    real = tpm._Session._exec

    def record(self, tool, args, stdin, secret):
        ran.append((tool, args))
        return real(self, tool, args, stdin, secret)

    monkeypatch.setattr(tpm._Session, "_exec", record)
    SovereignDataPlane(str(store))
    tools = {tool for tool, _ in ran}
    assert {"tpm2_create", "tpm2_unseal"} <= tools <= set(tpm.TOOLS)
    # The only question put to the TPM is its fixed properties, in the
    # unseal's own session, for its manufacturer.
    asked = {args for tool, args in ran if tool == "tpm2_getcap"}
    assert asked == {("properties-fixed",)}
    assert not any("nv" in tool or "evict" in tool or "clear" in tool for tool in tools)
    # Every object is made under a name in the tool's own directory: none
    # is given a persistent handle.
    assert not any(str(a).startswith("0x81") for _, args in ran for a in args)


def test_a_first_start_needs_nobody_and_writes_no_recovery_bundle(
    env, store, tmp_path, monkeypatch, caplog
):
    from datetime import datetime, timedelta, timezone

    monkeypatch.setattr("sys.stdin", None)  # nothing can be asked
    with caplog.at_level(logging.WARNING):
        plane = _with_records(store)
    # Said once, by the start that made the keystore.
    assert caplog.text.count("no recovery bundle of its key-encryption key") == 1
    assert "run `keys export-recovery`" in caplog.text
    caplog.clear()
    assert _entries(store, "recovery_exported") == []
    assert keys_cli.status(store, env)["keystore"]["recovery_bundle"] == {
        "last_export_of_keystore": None, "holds_this_keystore": False,
    }  # fmt: skip
    # Until a bundle of the key-encryption key is on record the kernel
    # rotates nothing, and says so.
    later = datetime.now(timezone.utc) + timedelta(days=91)
    plane.rotation._now = lambda: later
    plane.rotation._next_look = 0.0
    with caplog.at_level(logging.WARNING):
        plane.rotate_keys_if_due()
    assert plane.rotation.rotated == 0
    report = plane.export_compliance_report()["key_rotation"]
    assert report["waiting_for_recovery_bundle"] is True
    assert "keys export-recovery" in caplog.text
    # The bundle an operator then exports restores the store on its own.
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    _reads_everything(store)


def test_two_first_starts_at_once_make_one_keystore_that_both_open(
    env, store, monkeypatch
):
    keys_dir = store / "keys"
    keys_dir.mkdir(parents=True)
    both_past_the_check = threading.Barrier(2, timeout=60)
    waited = threading.local()
    real = TPMKeyProvider._first_start_files

    def files(self):
        # Each start finds an empty directory before either takes the lock.
        found = real(self)
        if not getattr(waited, "done", False):
            waited.done = True
            both_past_the_check.wait()
        return found

    monkeypatch.setattr(TPMKeyProvider, "_first_start_files", files)
    # The software TPM has no resource manager and serves one client at a
    # time: once the keystore is made, the two starts open it in turn.
    one_at_a_time = threading.Lock()
    real_open = TPMKeyProvider.open_keystore

    def open_keystore(self):
        with one_at_a_time:
            return real_open(self)

    monkeypatch.setattr(TPMKeyProvider, "open_keystore", open_keystore)
    made, results, errors = [], {}, []

    def start(name):
        provider = _provider(store, env)
        provider.announce = lambda digest, *rest: made.append(digest)
        provider.store_holds = lambda: None
        provider.store_accepts = lambda keys: None
        try:
            results[name] = provider.working_keys()
        except (KeyProviderError, threading.BrokenBarrierError, OSError) as exc:
            errors.append((name, exc))

    threads = [threading.Thread(target=start, args=(n,)) for n in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert errors == []
    assert results["a"] == results["b"]
    (digest,) = made  # one keystore was made, and only its maker said so
    on_disk = (keys_dir / "keystore.json").read_bytes()
    assert digest == hashlib.sha256(on_disk).hexdigest()
    assert _files(store) == {"keystore.json", KEK_NAME}


# -- the PCR policy of the first key-encryption key ----------------------------------------


def test_the_key_encryption_key_is_sealed_under_the_pcr_selection_set(
    env, store, monkeypatch
):
    monkeypatch.setenv("NGARI_TPM_PCRS", " SHA256:7 ")
    _with_records(store)
    blob = json.loads((store / "keys" / KEK_NAME).read_bytes())
    assert blob["pcrs"] == PCRS and blob["version"] == tpm.KEK_FORMAT_VERSION
    assert _provider(store, env).describe()["pcrs"] == PCRS
    _reads_everything(store)


@pytest.mark.parametrize("value", [None, "none", " None ", ""])
def test_with_no_selection_set_the_key_has_no_pcr_policy(
    env, store, monkeypatch, value
):
    if value is not None:
        monkeypatch.setenv("NGARI_TPM_PCRS", value)
    SovereignDataPlane(str(store))
    assert "pcrs" not in json.loads((store / "keys" / KEK_NAME).read_bytes())
    assert _files(store) == {"keystore.json", KEK_NAME}


def test_a_selection_that_cannot_be_used_stops_the_start_before_any_key_is_made(
    env, store, monkeypatch
):
    monkeypatch.setenv("NGARI_TPM_PCRS", "sha256:99")
    with pytest.raises(KeyProviderError, match="PCR selection must look like"):
        SovereignDataPlane(str(store))
    assert _files(store) == set() and _entries(store) == []
    monkeypatch.setenv("NGARI_TPM_PCRS", PCRS)
    real = TPMKeyProvider.identity
    monkeypatch.setattr(
        TPMKeyProvider, "identity", lambda self: {**real(self), "pcr_banks": ["sha1"]}
    )
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert "has no allocated sha256 PCR bank" in str(refused.value)
    assert str(refused.value).endswith("No key was made.")
    assert _files(store) == set() and _entries(store) == []


def test_the_selection_is_read_only_when_a_store_is_made(env, store, monkeypatch):
    _with_records(store)
    before = (store / "keys" / KEK_NAME).read_bytes()
    monkeypatch.setenv("NGARI_TPM_PCRS", "not a selection")
    _reads_everything(store)
    assert (store / "keys" / KEK_NAME).read_bytes() == before


def test_a_key_another_process_sealed_meanwhile_is_not_built_on(
    env, store, monkeypatch
):
    real = keystore.new_kek

    def new_kek():
        # Another maker, one that does not take the lock, seals its key
        # between this start's look and its own seal.
        other = _provider(store, env).kek_holder()
        other.seal(base64.urlsafe_b64encode(real()))
        return real()

    monkeypatch.setattr(keystore, "new_kek", new_kek)
    with pytest.raises(KeyProviderError, match="does not hold the key this start"):
        SovereignDataPlane(str(store))
    assert _files(store) == {KEK_NAME} and _entries(store) == []


# -- each way a store is not a new one -----------------------------------------------------


def _sealed_master_key(store, env) -> bytes:
    """Seal one master key for the store, as a start does for a store that
    is not new, and return the sealed file's bytes."""
    _provider(store, env).load_or_create()
    return (store / "keys" / "master.key.sealed").read_bytes()


def test_a_store_on_a_sealed_master_key_starts_on_it_and_keeps_its_key(env, store):
    sealed = _sealed_master_key(store, env)
    plane = _with_records(store)
    assert _on_one_master_key(store)
    assert (store / "keys" / "master.key.sealed").read_bytes() == sealed
    assert plane.key_provider.describe()["ok"] is True
    # Fernet under the one master key, and entries that name no audit key.
    Fernet(_provider(store, env).unseal()).decrypt(
        (store / "encrypted" / "record0.enc").read_bytes()
    )
    assert all("key" not in e for e in _entries(store))
    assert _entries(store, "keystore_change") == []
    _reads_everything(store)
    assert (store / "keys" / "master.key.sealed").read_bytes() == sealed


def test_keys_migrate_keystore_still_moves_such_a_store(env, store, tmp_path):
    _sealed_master_key(store, env)
    _with_records(store)
    master = _provider(store, env).unseal()
    lines = keys_cli.migrate_keystore(store, env, tmp_path / "b.json", BUNDLE_PASS)
    assert any("keystore written to" in line for line in lines)
    opened = _provider(store, env).open_keystore()
    assert [k.origin for k in opened.keys] == ["migrated"] * 3
    assert opened.active("records").fernet_key() == master
    assert _entries(store, "keystore_change")[-1]["details"]["reason"] == "migrated"
    _reads_everything(store)


def test_a_plaintext_master_key_beside_nothing_sealed_is_refused(env, store):
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    with pytest.raises(KeyProviderError, match="a plaintext key exists"):
        SovereignDataPlane(str(store))
    assert _files(store) == {"master.key"}


def test_a_keystore_in_place_is_opened_and_never_made_again(env, store):
    _with_records(store)
    before = {n: (store / "keys" / n).read_bytes() for n in _files(store)}
    (store / "encrypted" / "record0.enc").unlink()
    (store / "encrypted" / "record1.enc").unlink()
    (store / "encrypted" / "record2.enc").unlink()
    (store / "audit" / "sovereign_audit.log").unlink()
    # Nothing but the keys is left, and they are still the store's keys: the
    # start refuses a keystore the log does not record, and makes no other.
    with pytest.raises(KeyProviderError, match="is not vouched for"):
        SovereignDataPlane(str(store))
    assert {n: (store / "keys" / n).read_bytes() for n in _files(store)} == before


def test_a_stored_record_and_no_key_stops_the_start(env, store):
    (store / "encrypted").mkdir(parents=True)
    (store / "encrypted" / "record0.enc").write_bytes(b"gAAAAA")
    with pytest.raises(KeyProviderError, match="has no key, and encrypted data exists"):
        SovereignDataPlane(str(store))
    assert _files(store) == set()


def test_encrypted_agent_state_and_no_key_stops_the_start(env, store):
    with pytest.raises(KeyProviderError, match="has no key, and encrypted data exists"):
        SovereignDataPlane(str(store), sealed_state=1)
    assert _files(store) == set()
    # State that names a key, counted or not, is state under another key.
    with pytest.raises(KeyProviderError, match="the store holds encrypted agent state"):
        SovereignDataPlane(str(store), state_key_ids={"ab" * 16})
    assert _files(store) == set() and _entries(store) == []


def _an_audit_entry(store):
    """A command's entry, written with no key: what pinning an operator
    leaves in a store nobody has started."""
    append_audit(store / "audit" / "sovereign_audit.log", "operator_pinned", "local",
                 "ann", {})  # fmt: skip


def _a_keyed_audit_entry(store):
    append_audit(store / "audit" / "sovereign_audit.log", "store_encrypted", "system",
                 "record0", {}, b"k" * 32)  # fmt: skip


def _a_keyed_entry_of_a_command_action(store):
    append_audit(store / "audit" / "sovereign_audit.log", "operator_pinned", "local",
                 "ann", {}, b"k" * 32)  # fmt: skip


def _an_entry_no_command_writes_without_a_key(store):
    append_audit(store / "audit" / "sovereign_audit.log", "store_encrypted", "system",
                 "record0", {})  # fmt: skip


def _a_torn_last_line(store):
    _an_audit_entry(store)
    with (store / "audit" / "sovereign_audit.log").open("ab") as f:
        f.write(b'{"cut sh')


def _a_torn_last_line_with_a_mac(store):
    _an_audit_entry(store)
    with (store / "audit" / "sovereign_audit.log").open("ab") as f:
        f.write(b'{"action": "store_encrypted", "mac": "ab')


def _a_line_that_is_not_an_entry(store):
    _an_audit_entry(store)
    log = store / "audit" / "sovereign_audit.log"
    entry = log.read_bytes()
    log.write_bytes(entry + b"not an entry\n" + entry)


def _an_overlong_last_line_with_no_newline(store):
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True)
    log.write_bytes(b"x" * (plane_module.SovereignDataPlane._SCAN_LINE + 10))


def _an_entry_whose_action_is_not_text(store):
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True)
    log.write_bytes(b'{"action": ["operator_pinned"], "hash": "x"}\n')


def _a_line_over_the_bound(store):
    (store / "audit").mkdir(parents=True)
    line = (
        b'{"action": "operator_pinned", "pad": "'
        + b"x" * plane_module.SovereignDataPlane._SCAN_LINE
    )
    (store / "audit" / "sovereign_audit.log").write_bytes(line + b'"}\n')


def _a_blank_line_in_the_log(store):
    _an_audit_entry(store)
    with (store / "audit" / "sovereign_audit.log").open("ab") as f:
        f.write(b"\n  \n")


def _an_empty_audit_log(store):
    (store / "audit").mkdir(parents=True)
    (store / "audit" / "sovereign_audit.log").touch()


def _a_failed_append_count(store):
    (store / "audit").mkdir(parents=True)
    (store / "audit" / plane_module.FAILED_APPENDS_FILE).write_text("{}")


def _a_file_among_the_records(store):
    (store / "encrypted").mkdir(parents=True)
    (store / "encrypted" / "notes.txt").write_text("not a record")


def _plain_agent_state(store):
    registry = store.parent / "agents" / "registry"
    registry.mkdir(parents=True)
    (registry / "registry.json").write_text('{"agents": {}}')


def _an_empty_agent_state_directory(store):
    (store.parent / "agents" / "comm").mkdir(parents=True)


def _a_pinned_operator(store):
    (store / "operators").mkdir(parents=True)
    (store / "operators" / "ann.pem").write_text("a certificate")


def _a_file_in_the_data_directory(store):
    store.mkdir(parents=True)
    (store / "telemetry_config.json").write_text("{}")


@pytest.mark.parametrize(
    "make",
    [
        _an_audit_entry,
        _an_empty_audit_log,
        _a_blank_line_in_the_log,
        _a_failed_append_count,
        _plain_agent_state,
        _an_empty_agent_state_directory,
        _a_pinned_operator,
        _a_file_in_the_data_directory,
    ],
)
def test_what_no_key_made_does_not_stop_a_store_from_being_new(env, store, make):
    make(store)
    keyless = len(_entries(store))
    _with_records(store)
    assert _files(store) == {"keystore.json", KEK_NAME}
    (created,) = _entries(store, "keystore_change")
    assert created["details"]["reason"] == "created"
    # What was there before the keystore is kept, and the first keyed entry
    # is the one that records the keystore.
    assert [e for e in _entries(store) if "mac" not in e] == _entries(store)[:keyless]
    assert "mac" in created
    _reads_everything(store)
    assert keys_cli.cli(["status"], env) == 0
    assert _audit_verifies(store, env)


def _audit_verifies(store, env) -> bool:
    from core.kernel.data_plane import audit_cli

    return audit_cli.cli(["verify"], {**env}) == 0


@pytest.mark.parametrize(
    ("make", "held"),
    [
        (_a_keyed_audit_entry, "keyed audit entries"),
        (_a_keyed_entry_of_a_command_action, "keyed audit entries"),
        (_an_entry_no_command_writes_without_a_key, "keyed audit entries"),
        (_an_entry_whose_action_is_not_text, "keyed audit entries"),
        (_a_line_that_is_not_an_entry, "keyed audit entries"),
        (_a_torn_last_line_with_a_mac, "keyed audit entries"),
        (_a_line_over_the_bound, "keyed audit entries"),
        (_an_overlong_last_line_with_no_newline, "keyed audit entries"),
        (_a_file_among_the_records, "stored records"),
    ],
)
def test_a_store_that_holds_what_a_key_made_and_has_no_key_is_refused(
    env, store, make, held
):
    make(store)
    log = store / "audit" / "sovereign_audit.log"
    before = log.read_bytes() if log.exists() else None
    for _ in range(2):  # the same refusal at every start
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
        assert str(refused.value) == (
            f"the keys directory holds no key, and the store holds {held}: the "
            "keys it ran on are not on disk. Refusing to make new ones. If a "
            "recovery bundle of the store exists, `keys restore` puts the keys "
            'back. If no start of this store ever finished, see "A tpm2 first '
            'start that was cut short" in docs/KEY_PROVIDERS.md.'
        )
    assert _files(store) == set()
    assert (log.read_bytes() if log.exists() else None) == before


def test_a_log_over_the_bound_in_size_is_refused(env, store, monkeypatch):
    _an_audit_entry(store)
    _an_audit_entry(store)
    monkeypatch.setattr(plane_module.SovereignDataPlane, "_SCAN_BYTES", 10)
    with pytest.raises(KeyProviderError, match="the store holds keyed audit entries"):
        SovereignDataPlane(str(store))
    assert _files(store) == set()


def test_a_torn_last_line_after_keyless_entries_leaves_a_new_store(env, store):
    # `keys pin-operator` cut short: the log ends in bytes that are not an
    # entry, which the next append sets aside. The first start is a new
    # store's, and the log verifies after it.
    _a_torn_last_line(store)
    _with_records(store)
    assert _files(store) == {"keystore.json", KEK_NAME}
    (aside,) = _entries(store, "audit_tail_set_aside")
    assert aside["details"]["bytes"] == len(b'{"cut sh')
    assert len(_entries(store, "keystore_change")) == 1
    _reads_everything(store)
    assert _audit_verifies(store, env)


def test_enrolling_pinning_and_sponsoring_before_the_first_start_leaves_a_new_store(
    env, store, soft_card, tmp_path, monkeypatch
):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from core.kernel.data_plane import agents_cli, audit_cli
    from core.kernel.inference import models_cli

    settings = {
        **env,
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    soft_card.issue()
    cert = tmp_path / "jdoe.pem"
    cert.write_bytes(soft_card.pem())
    signer = tmp_path / "signer.pub"
    signer.write_bytes(
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    pin = tmp_path / "pin"
    pin.write_text("123456")
    pin.chmod(0o600)
    for command in (
        lambda: keys_cli.cli(
            [
                "pin-operator",
                "--without-card",
                "--cert",
                str(cert),
                "--user",
                "jdoe",
                "--name",
                "Jane",
            ],
            settings,
        ),
        lambda: models_cli.cli(["pin", "--key", str(signer)], settings),
        lambda: agents_cli.cli(
            ["sponsor", "CEO", "--type", "strategic", "--pin-file", str(pin)], settings
        ),
    ):
        assert command() == 0
    # Three commands wrote files and keyless entries, and made no key.
    assert not (store / "keys").exists() or _files(store) == set()
    assert (store / "operators").is_dir() and (store / "models").is_dir()
    before = [e["action"] for e in _entries(store)]
    assert before and all("mac" not in e for e in _entries(store))
    # Every command that reads keys leaves the store as it is.
    assert keys_cli.cli(["status"], settings) in (0, 1)
    assert audit_cli.cli(["verify"], settings) in (0, 1)
    assert not (store / "keys").exists() or _files(store) == set()
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    assert _files(store) == {"keystore.json", KEK_NAME}
    assert [e["action"] for e in _entries(store)][: len(before)] == before
    (created,) = _entries(store, "keystore_change")
    assert "mac" in created
    assert _audit_verifies(store, env)
    assert kernel.data_plane.verify_audit_integrity()
    again = NSBOSKernel()
    assert again.data_plane.verify_audit_integrity()
    assert _files(store) == {"keystore.json", KEK_NAME}
    assert len(_entries(store, "keystore_change")) == 1


@pytest.mark.parametrize("which", ["encrypted", "audit"])
def test_a_store_that_cannot_be_read_stops_the_start_and_no_key_is_made(
    env, store, monkeypatch, which
):
    (store / "audit").mkdir(parents=True)
    (store / "audit" / "sovereign_audit.log").touch()
    real_scandir, real_open = os.scandir, os.open

    def scandir(path):
        if which == "encrypted" and os.path.basename(str(path)) == "encrypted":
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real_scandir(path)

    def opened(path, *args, **kwargs):
        if which == "audit" and os.path.basename(str(path)) == "sovereign_audit.log":
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(plane_module.os, "scandir", scandir)
    monkeypatch.setattr(plane_module.os, "open", opened)
    held = {"encrypted": "stored records", "audit": "keyed audit entries"}[which]
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == (
        f"cannot tell whether the store holds {held}: Permission denied. "
        "Refusing to make a key for it."
    )
    assert _files(store) == set()


def test_an_audit_log_that_is_a_fifo_is_refused_without_waiting(env, store, alarm):
    (store / "audit").mkdir(parents=True)
    os.mkfifo(store / "audit" / "sovereign_audit.log", 0o600)
    with pytest.raises(KeyProviderError, match="cannot tell whether the store holds"):
        SovereignDataPlane(str(store))
    assert _files(store) == set()


STRAYS = [
    ("master.key.sealed.unusable-20261101T000000Z", "file"),
    ("master.key.sealed.migrated-20261101T000000Z", "file"),
    ("kek.sealed.next", "file"),
    ("kek.sealed.unused-20261101T000000Z", "file"),
    ("keystore.json.bak", "file"),
    (".kek.sealed.12.ab12cd34.new", "file"),
    (".kek.sealed.12.ab12cd3.tmp", "file"),
    ("x.kek.sealed.12.ab12cd34.tmp", "file"),
    (".kek.sealed.12.ab12cd34.tmp.bak", "file"),
    ("notes", "empty"),
    ("old", "directory"),
    ("link", "link"),
]


def _put_stray(store, name, kind):
    keys = store / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    if kind == "file":
        (keys / name).write_text("{}")
    elif kind == "empty":
        (keys / name).write_bytes(b"")
    elif kind == "directory":
        (keys / name).mkdir()
    else:
        (keys / name).symlink_to(store.parent / "nowhere")


def _kept(store, lock: bool = False) -> dict:
    """Every name in the keys directory, the lock file only when asked, with
    what it is."""
    found = {}
    for path in (store / "keys").iterdir():
        if path.name == ".lock" and not lock:
            continue
        if path.is_symlink():
            found[path.name] = ("link", os.readlink(path))
        elif path.is_dir():
            found[path.name] = ("directory",)
        else:
            found[path.name] = ("file", path.read_bytes())
    return found


def _data_of(store) -> dict:
    """What the log and the records directory hold, by path and bytes."""
    return {
        str(p): p.read_bytes()
        for d in ("audit", "encrypted")
        if (store / d).is_dir()
        for p in (store / d).iterdir()
    }


@pytest.mark.parametrize(("name", "kind"), STRAYS)
def test_a_file_that_is_no_key_in_the_keys_directory_leaves_a_new_store_new(
    env, store, name, kind
):
    _put_stray(store, name, kind)
    before = _kept(store)
    _with_records(store)
    assert _files(store) == {"keystore.json", KEK_NAME, name}
    assert {n: v for n, v in _kept(store).items() if n in before} == before
    _reads_everything(store)


@pytest.mark.parametrize(("name", "kind"), STRAYS)
@pytest.mark.parametrize(
    ("make", "held"),
    [
        (_a_keyed_audit_entry, "keyed audit entries"),
        (_a_file_among_the_records, "stored records"),
    ],
)
def test_a_file_that_is_no_key_beside_what_a_key_made_is_refused_and_nothing_changes(
    env, store, name, kind, make, held
):
    make(store)
    _put_stray(store, name, kind)
    # What a killed first start left is not removed by a start that is refused.
    (store / "keys" / ".kek.sealed.4242.ab12cd34.tmp").write_bytes(b"")
    before = _kept(store, lock=True)
    tree = _data_of(store)
    for _ in range(2):  # the same refusal at every start
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
        assert str(refused.value).startswith(
            f"the keys directory holds no key, and the store holds {held}: "
        )
    assert _kept(store, lock=True) == before  # no lock file made either
    assert _data_of(store) == tree


def test_what_the_store_holds_is_asked_again_under_the_lock(env, store, monkeypatch):
    _a_keyed_audit_entry(store)
    real = plane_module.SovereignDataPlane._holds
    asked = []

    def holds(self):
        asked.append(1)
        return None if len(asked) == 1 else real(self)

    monkeypatch.setattr(plane_module.SovereignDataPlane, "_holds", holds)
    with pytest.raises(KeyProviderError, match="the store holds keyed audit entries"):
        SovereignDataPlane(str(store))
    assert len(asked) == 2
    assert _files(store) == set()


def test_another_providers_salt_file_is_a_key_and_is_not_started_beside(env, store):
    # A passphrase salt with no keystore is the key of a store made another
    # way: no first start is made beside it. The master key the provider seals
    # for such a store is sealed only when the store holds nothing a key made.
    _put_stray(store, "kek.passphrase.json", "file")
    _with_records(store)
    assert _files(store) == {"master.key.sealed", "kek.passphrase.json"}


def test_another_providers_salt_file_beside_what_a_key_made_gets_no_master_key(
    env, store
):
    _a_keyed_audit_entry(store)
    _put_stray(store, "kek.passphrase.json", "file")
    before = _kept(store)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value).startswith(
        "the keys directory holds no key (kek.passphrase.json is a passphrase "
        "store's salt file), and the store holds keyed audit entries: "
    )
    assert _kept(store) == before


def test_a_provider_asked_to_make_a_master_key_asks_what_the_store_holds(env, store):
    provider = _provider(store, env)
    provider.store_holds = lambda: "stored records"
    with pytest.raises(KeyProviderError) as refused:
        provider.load_or_create()
    assert str(refused.value).startswith(
        "the keys directory holds no key, and the store holds stored records: "
    )
    assert not (store / "keys").exists() or _files(store) == set()
    provider.store_holds = lambda: None
    provider.load_or_create()
    assert _on_one_master_key(store)


def test_a_keys_directory_that_cannot_be_listed_stops_the_start(
    env, store, monkeypatch
):
    real = os.listdir

    def listdir(path):
        if os.path.basename(str(path)) == "keys":
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(tpm.os, "listdir", listdir)
    with pytest.raises(KeyProviderError, match="cannot list the keys directory"):
        SovereignDataPlane(str(store))
    monkeypatch.setattr(tpm.os, "listdir", real)
    assert _files(store) == set()


def test_the_provider_alone_makes_no_keystore(env, store):
    # Nothing would record it: a start refuses a keystore the log does not name.
    provider = _provider(store, env)
    keys = provider.working_keys()
    assert _on_one_master_key(store) and len(keys.records) == 1
    assert not (store / "keys" / ".lock").exists()
    for half in ("announce", "store_holds"):
        other = store.with_name(half)
        provider = _provider(other, env)
        setattr(provider, half, lambda *a: None)
        provider.working_keys()
        assert _on_one_master_key(other)


def test_with_both_set_the_provider_makes_the_keys_directory_and_the_keystore(
    env, store
):
    said = []
    provider = _provider(store, env)
    provider.announce = lambda *args: said.append(args)
    provider.store_holds = lambda: None
    provider.store_accepts = lambda keys: None
    assert not (store / "keys").exists()
    keys = provider.working_keys()
    assert _files(store) == {"keystore.json", KEK_NAME}
    assert (store / "keys").stat().st_mode & 0o777 == 0o700
    ((digest, serial, audit, reason),) = said
    assert (serial, reason, audit) == (1, "created", keys.audit)
    assert digest == provider.keystore_sha256


def test_a_keys_directory_that_cannot_be_locked_stops_the_start(
    env, store, monkeypatch
):
    real = os.open

    def no_lock(path, *args, **kwargs):
        if os.path.basename(str(path)) == ".lock":
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(tpm.os, "open", no_lock)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == "cannot use the keys directory: Permission denied"
    monkeypatch.setattr(tpm.os, "open", real)
    assert _files(store) == set()


def test_a_key_that_appears_while_the_lock_is_waited_for_is_the_stores_key(
    env, store, monkeypatch
):
    sealed = _sealed_master_key(store, env)
    real = TPMKeyProvider._first_start_files
    looks = []

    def files(self):
        # The first look, before the lock, saw the directory empty; the
        # sealed master key is there by the time the lock is held.
        looks.append(1)
        return set() if len(looks) == 1 else real(self)

    monkeypatch.setattr(TPMKeyProvider, "_first_start_files", files)
    _with_records(store)
    assert len(looks) >= 2
    monkeypatch.setattr(TPMKeyProvider, "_first_start_files", real)
    assert _files(store) == {"master.key.sealed"}
    assert (store / "keys" / "master.key.sealed").read_bytes() == sealed
    _reads_everything(store)


def test_a_provider_told_not_to_create_makes_nothing(env, store):
    from core.kernel.data_plane.keys import KeyNotProvisionedError

    provider = _provider(store, env)
    provider.announce = provider.store_holds = provider.store_accepts = lambda *a: None
    with pytest.raises(KeyNotProvisionedError):
        provider.working_keys(may_create=False)
    assert not (store / "keys").exists()


# -- a first start that is cut short -------------------------------------------------------

CUTS = ("sealed", "written", "recorded", "placed")


def _first_start_cut(store, monkeypatch, where):
    """Start a new store and stop it where named: once its key-encryption
    key is sealed, once its keystore is written beside it, once the audit
    log records that keystore, or once the keystore has its name."""
    with monkeypatch.context() as patch:
        if where == "sealed":

            def stop(*args, **kwargs):
                raise _Cut

            patch.setattr(keystore, "create", stop)
        elif where == "written":

            def stop(self, *args):
                raise _Cut

            patch.setattr(SovereignDataPlane, "_announce_keystore", stop)
        elif where == "recorded":
            real_replace = tpm.os.replace

            def replace(src, dst, *args, **kwargs):
                if os.path.basename(dst) == "keystore.json":
                    raise _Cut
                return real_replace(src, dst, *args, **kwargs)

            patch.setattr(tpm.os, "replace", replace)
        else:

            def stop(self):
                raise _Cut

            patch.setattr(SovereignDataPlane, "_check_keystore_record", stop)
        with pytest.raises(_Cut):
            SovereignDataPlane(str(store))


LEFT = {
    "sealed": {KEK_NAME},
    "written": {KEK_NAME, FIRST_NAME},
    "recorded": {KEK_NAME, FIRST_NAME},
    "placed": {KEK_NAME, "keystore.json"},
}


@pytest.mark.parametrize("where", CUTS)
def test_a_first_start_cut_short_is_finished_with_the_keys_it_made(
    env, store, monkeypatch, caplog, where
):
    _first_start_cut(store, monkeypatch, where)
    assert _files(store) == LEFT[where]
    sealed = (store / "keys" / KEK_NAME).read_bytes()
    kek = _provider(store, env).unseal_kek()
    left = None
    if where != "sealed":
        name = "keystore.json" if where == "placed" else FIRST_NAME
        left = (store / "keys" / name).read_bytes()
    recorded = _entries(store, "keystore_change")
    assert len(recorded) == (0 if where in ("sealed", "written") else 1)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        _with_records(store)
    # The start that puts the keystore in place says no bundle exists.
    said = "no recovery bundle of its key-encryption key exists" in caplog.text
    assert said == (where != "placed")
    _reads_everything(store)
    assert _files(store) == {"keystore.json", KEK_NAME}
    # The sealed key is the one the cut start made, and so is the keystore
    # where it had written one.
    assert (store / "keys" / KEK_NAME).read_bytes() == sealed
    in_place = (store / "keys" / "keystore.json").read_bytes()
    assert keystore.opened_by(in_place, kek)
    if left is not None:
        assert in_place == left
    named = [e["details"]["sha256"] for e in _entries(store, "keystore_change")]
    assert named == [hashlib.sha256(in_place).hexdigest()]  # recorded once
    assert keys_cli.cli(["status"], env) == 0


def test_a_first_keystore_whose_rename_was_lost_is_put_in_place_by_a_start_with_records(
    env, store
):
    _with_records(store)
    # The directory never reached the disk after the rename: the file is at
    # its first name, and the kernel's own state record is in encrypted/.
    in_place = store / "keys" / "keystore.json"
    left = in_place.read_bytes()
    in_place.rename(store / "keys" / FIRST_NAME)
    assert _files(store) == {FIRST_NAME, KEK_NAME}
    plane = SovereignDataPlane(str(store))
    assert _files(store) == {"keystore.json", KEK_NAME}
    assert in_place.read_bytes() == left
    assert len(_entries(store, "keystore_change")) == 1
    assert plane.retrieve_decrypted("record0") == {"n": 0}
    _reads_everything(store)


def test_a_first_keystore_left_with_records_and_no_sealed_key_names_the_missing_file(
    env, store
):
    _with_records(store)
    keys = store / "keys"
    (keys / "keystore.json").rename(keys / FIRST_NAME)
    (keys / KEK_NAME).rename(store / "kek.sealed.moved")
    with pytest.raises(KeyProviderError, match="the sealed key-encryption key it "
                       "needs, kek.sealed, is not beside it"):  # fmt: skip
        SovereignDataPlane(str(store))
    assert _files(store) == {FIRST_NAME}


def test_the_log_vouches_for_a_keystore_only_by_its_own_entry_under_the_audit_key(
    env, store
):
    plane = _with_records(store)
    provider = _provider(store, env)
    audit = keystore.working_keys(provider.open_keystore()).audit
    digest = provider.keystore_sha256
    assert plane._announced(digest, audit) is True
    assert plane._announced("0" * 64, audit) is False
    assert plane._announced(digest, b"k" * 32) is False  # not under this key
    # An entry that names the file and does not check names nothing.
    log = store / "audit" / "sovereign_audit.log"
    lines = log.read_bytes().splitlines(keepends=True)
    entry = json.loads(lines[0])
    entry["mac"] = "0" * 64
    log.write_bytes(json.dumps(entry).encode() + b"\n" + b"".join(lines[1:]))
    assert plane._announced(digest, audit) is False
    # Only a first keystore is taken as recorded by an entry that names it.
    log.write_bytes(b"".join(lines))
    before = len(_entries(store, "keystore_change"))
    plane._announce_keystore(digest, 1, audit, "created")
    assert len(_entries(store, "keystore_change")) == before
    plane._announce_keystore(digest, 1, audit, "migrated")
    assert len(_entries(store, "keystore_change")) == before + 1


def test_a_sealed_key_left_alone_with_records_is_not_finished_and_makes_no_key(
    env, store
):
    _with_records(store)
    keys = store / "keys"
    (keys / "keystore.json").unlink()
    with pytest.raises(KeyProviderError, match="has no key, and encrypted data exists"):
        SovereignDataPlane(str(store))
    assert _files(store) == {KEK_NAME}


def test_a_sealed_key_left_alone_in_a_store_that_holds_something_is_refused(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "sealed")
    sealed = (store / "keys" / KEK_NAME).read_bytes()
    _a_keyed_audit_entry(store)
    log = (store / "audit" / "sovereign_audit.log").read_bytes()
    for _ in range(2):  # the same refusal at every start
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
        assert str(refused.value) == (
            "kek.sealed is in the keys directory with no keystore, and the store "
            "holds keyed audit entries: the keys it ran on are not on disk. "
            "Refusing to make new ones. If a recovery bundle of the store exists, "
            "`keys restore` puts the keys back. If no start of this store ever "
            'finished, see "A tpm2 first start that was cut short" in '
            "docs/KEY_PROVIDERS.md; moving this file aside alone does not make a "
            "store that starts."
        )
    assert _files(store) == {KEK_NAME}
    assert (store / "keys" / KEK_NAME).read_bytes() == sealed
    assert (store / "audit" / "sovereign_audit.log").read_bytes() == log


def test_a_sealed_key_left_alone_is_reused_where_the_store_holds_no_key_made_data(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "sealed")
    sealed = (store / "keys" / KEK_NAME).read_bytes()
    _an_audit_entry(store)
    _with_records(store)
    assert (store / "keys" / KEK_NAME).read_bytes() == sealed
    assert _files(store) == {"keystore.json", KEK_NAME}
    _reads_everything(store)


def test_a_sealed_key_left_that_does_not_unseal_here_is_refused_and_kept(
    env, store, monkeypatch, other_tpm
):
    _first_start_cut(store, monkeypatch, "sealed")
    sealed = (store / "keys" / KEK_NAME).read_bytes()
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    said = str(refused.value)
    assert said.startswith(
        "kek.sealed holds the key-encryption key of a first start that did not "
        "finish, and it does not unseal here: "
    )
    assert "sealed under a different TPM owner hierarchy" in said
    assert '"A tpm2 first start that was cut short" in docs/KEY_PROVIDERS.md' in said
    assert _files(store) == {KEK_NAME}
    assert (store / "keys" / KEK_NAME).read_bytes() == sealed
    monkeypatch.setenv("NGARI_TPM_TCTI", env["NGARI_TPM_TCTI"])
    _with_records(store)
    assert (store / "keys" / KEK_NAME).read_bytes() == sealed


@pytest.mark.parametrize("where", ["written", "recorded"])
def test_a_first_keystore_left_without_its_sealed_key_is_refused_and_kept(
    env, store, monkeypatch, where
):
    _first_start_cut(store, monkeypatch, where)
    left = (store / "keys" / FIRST_NAME).read_bytes()
    kek = store / "keys" / KEK_NAME
    kek.rename(store / "kek.sealed.moved")
    for _ in range(2):
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
        said = str(refused.value)
        assert said.startswith(
            "keystore.json.first was left by a first start that was cut short, "
            "and the sealed key-encryption key it needs, kek.sealed, is not "
            "beside it: put that file back."
        )
        assert "moving this file aside alone does not make a store" in said
    assert _files(store) == {FIRST_NAME}
    assert (store / "keys" / FIRST_NAME).read_bytes() == left
    (store / "kek.sealed.moved").rename(kek)
    _with_records(store)
    assert (store / "keys" / "keystore.json").read_bytes() == left


def test_a_first_keystore_left_that_its_sealed_key_does_not_open_is_refused(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "recorded")
    left = (store / "keys" / FIRST_NAME).read_bytes()
    kek = store / "keys" / KEK_NAME
    kek.rename(store / "kek.sealed.moved")
    _provider(store, env).kek_holder().seal(
        base64.urlsafe_b64encode(keystore.new_kek())
    )
    other = kek.read_bytes()
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    said = str(refused.value)
    assert said.startswith(
        "keystore.json.first was left by a first start that was cut short and "
        "does not open: the key-encryption key does not open this keystore. "
    )
    assert '"A tpm2 first start that was cut short" in docs/KEY_PROVIDERS.md' in said
    assert _files(store) == {FIRST_NAME, KEK_NAME}
    assert (store / "keys" / FIRST_NAME).read_bytes() == left
    assert kek.read_bytes() == other


def test_a_first_keystore_left_that_was_changed_is_refused(env, store, monkeypatch):
    _first_start_cut(store, monkeypatch, "written")
    left = store / "keys" / FIRST_NAME
    body = json.loads(left.read_bytes())
    body["serial"] = 2
    left.write_text(json.dumps(body))
    with pytest.raises(KeyProviderError, match="cut short and does not open: the "
                       "keystore was changed after it was written"):  # fmt: skip
        SovereignDataPlane(str(store))
    assert _files(store) == {FIRST_NAME, KEK_NAME}


def test_the_documented_way_makes_a_store_afresh_that_starts(
    env, store, monkeypatch, other_tpm
):
    _first_start_cut(store, monkeypatch, "recorded")
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)  # the first TPM is gone
    with pytest.raises(KeyProviderError, match="does not unseal here"):
        SovereignDataPlane(str(store))
    for path in (
        store / "keys" / FIRST_NAME,
        store / "keys" / KEK_NAME,
        store / "audit" / "sovereign_audit.log",
    ):
        path.rename(store.parent / (path.name + ".aside"))
    _with_records(store)
    _reads_everything(store)
    assert _files(store) == {"keystore.json", KEK_NAME}


def test_moving_only_the_left_files_aside_leaves_a_store_that_makes_no_key(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "recorded")
    for name in (FIRST_NAME, KEK_NAME):
        (store / "keys" / name).rename(store.parent / (name + ".aside"))
    # The audit log holds the entry of the keystore moved away, so the store
    # is not a new one: no key is made beside that entry.
    log = (store / "audit" / "sovereign_audit.log").read_bytes()
    with pytest.raises(KeyProviderError, match="the store holds keyed audit entries"):
        SovereignDataPlane(str(store))
    assert _files(store) == set()
    assert (store / "audit" / "sovereign_audit.log").read_bytes() == log


def test_a_keystore_in_place_without_its_sealed_key_stops_the_start(env, store):
    _with_records(store)
    in_place = (store / "keys" / "keystore.json").read_bytes()
    (store / "keys" / KEK_NAME).rename(store / "kek.sealed.moved")
    for _ in range(2):
        with pytest.raises(KeyProviderError, match="the sealed key-encryption key "
                           "it needs is not at"):  # fmt: skip
            SovereignDataPlane(str(store))
    assert _files(store) == {"keystore.json"}
    assert (store / "keys" / "keystore.json").read_bytes() == in_place


def test_a_temporary_file_a_killed_first_start_left_is_removed_by_the_next_one(
    env, store, tmp_path
):
    keys = store / "keys"
    keys.mkdir(parents=True)
    left = (".kek.sealed.4242.ab12cd34.tmp", ".keystore.json.first.7.0f0f0f0f.tmp")
    for name in left:
        (keys / name).write_bytes(b"")
    kept = tmp_path / "kept"  # a link under a matching name is not a file of this start
    kept.write_bytes(b"x")
    (keys / ".kek.sealed.4243.ab12cd35.tmp").symlink_to(kept)
    (keys / ".keystore.json.first.8.0f0f0f0e.tmp").mkdir()
    _with_records(store)
    assert _files(store) == {
        "keystore.json", KEK_NAME,
        ".kek.sealed.4243.ab12cd35.tmp", ".keystore.json.first.8.0f0f0f0e.tmp",
    }  # fmt: skip
    assert kept.read_bytes() == b"x"
    _reads_everything(store)


@needs_real_root
def test_a_temporary_file_of_another_user_is_left_alone(env, store):
    keys = store / "keys"
    keys.mkdir(parents=True)
    other = keys / ".kek.sealed.4242.ab12cd34.tmp"
    other.write_bytes(b"")
    os.chown(other, OTHER_USER, -1)
    _with_records(store)
    assert other.exists()


def test_a_temporary_file_that_cannot_be_removed_stops_the_start(
    env, store, monkeypatch
):
    keys = store / "keys"
    keys.mkdir(parents=True)
    (keys / ".kek.sealed.4242.ab12cd34.tmp").write_bytes(b"")
    real = os.unlink

    def unlink(path, *args, **kwargs):
        if str(path).endswith(".tmp"):
            raise PermissionError(errno.EPERM, "Operation not permitted")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(tpm.os, "unlink", unlink)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == (
        "cannot remove a file a killed first start left: Operation not permitted"
    )
    assert KEK_NAME not in _files(store)


@pytest.mark.parametrize("where", ["sealing", "writing", "placing"])
def test_a_step_that_fails_stops_the_start_and_the_next_one_finishes(
    env, store, monkeypatch, where
):
    with monkeypatch.context() as patch:
        if where == "placing":
            real_replace = tpm.os.replace

            def replace(src, dst, *args, **kwargs):
                if os.path.basename(dst) == "keystore.json":
                    raise OSError(errno.EIO, "Input/output error")
                return real_replace(src, dst, *args, **kwargs)

            patch.setattr(tpm.os, "replace", replace)
        else:
            wanted = KEK_NAME if where == "sealing" else FIRST_NAME
            real_publish = tpm.publish_new_file

            def publish(path, data):
                if path.name == wanted:
                    raise OSError(errno.ENOSPC, "No space left on device")
                return real_publish(path, data)

            patch.setattr(tpm, "publish_new_file", publish)
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
    assert (
        str(refused.value)
        == {
            "sealing": f"cannot write {store / 'keys' / KEK_NAME}: No space left on device",
            "writing": "cannot write keystore.json.first: No space left on device",
            "placing": "cannot write keystore.json: Input/output error",
        }[where]
    )
    assert _files(store) == {
        "sealing": set(), "writing": {KEK_NAME}, "placing": {KEK_NAME, FIRST_NAME},
    }[where]  # fmt: skip
    _with_records(store)
    _reads_everything(store)


def test_a_keystore_in_place_is_run_on_when_its_directory_cannot_be_synced(
    env, store, monkeypatch, caplog
):
    keys_dir = store / "keys"
    real = tpm._sync_directory
    seen = []

    def sync(path):
        seen.append(((keys_dir / "keystore.json").exists(), str(path)))
        if (keys_dir / "keystore.json").exists():
            raise OSError(errno.EIO, "Input/output error")
        return real(path)

    monkeypatch.setattr(tpm, "_sync_directory", sync)
    plane = SovereignDataPlane(str(store))  # does not stop
    assert (True, str(keys_dir)) in seen  # synced once the keystore has its name
    assert (
        "keystore.json is in place and the keys directory could not be synced: "
        "Input/output error"
    ) in caplog.text
    plane.store_encrypted("record0", {"n": 0})
    monkeypatch.setattr(tpm, "_sync_directory", real)
    assert SovereignDataPlane(str(store)).retrieve_decrypted("record0") == {"n": 0}


# -- a file put under a name a start reads is never waited on --------------------------------


@pytest.fixture
def alarm():
    """Stop a test that waits on a FIFO instead of hanging the suite."""

    def late(signum, frame):
        raise AssertionError("the start waited on a file that is not a regular one")

    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(30)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, before)


def _not_regular(name: str) -> str:
    return (
        f"{name} in the keys directory is not a regular file (it is a link, a "
        "directory or a device). No key is made beside it. If it is not a key, "
        "move it aside by hand."
    )


def test_the_reader_of_a_key_file_never_follows_a_link_or_waits(tmp_path, alarm):
    # What a command that reads a key file without a start sees: a link or a
    # FIFO is refused by the reader itself.
    target = tmp_path / "target"
    target.write_bytes(b"x")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        keystore.read_regular(link, 10)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(OSError, match="not a regular file"):
        keystore.read_regular(fifo, 10)
    assert keystore.read_regular(target, 10) == b"x"


@needs_real_root
def test_the_reader_of_a_key_file_never_takes_another_users(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"x")
    os.chown(target, OTHER_USER, -1)
    with pytest.raises(OSError, match="not owned by the user"):
        keystore.read_regular(target, 10)
    os.chown(target, os.geteuid(), -1)
    assert keystore.read_regular(target, 10) == b"x"


def test_a_fifo_in_place_of_the_left_keystore_is_refused_without_waiting(
    env, store, monkeypatch, alarm
):
    _first_start_cut(store, monkeypatch, "written")
    left = store / "keys" / FIRST_NAME
    left.rename(store / "first.moved")
    os.mkfifo(left, 0o600)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == _not_regular(FIRST_NAME)
    left.unlink()
    left.write_bytes(b"x" * (keystore.MAX_BYTES + 1))
    with pytest.raises(KeyProviderError, match="cut short and does not open: not a "
                       "valid keystore"):  # fmt: skip
        SovereignDataPlane(str(store))


def test_a_fifo_in_place_of_the_keystore_is_refused_without_waiting(env, store, alarm):
    _with_records(store)
    in_place = store / "keys" / "keystore.json"
    in_place.rename(store / "keystore.moved")
    os.mkfifo(in_place, 0o600)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == _not_regular("keystore.json")
    assert _files(store) == {"keystore.json", KEK_NAME}
    in_place.unlink()
    (store / "keystore.moved").rename(in_place)
    _reads_everything(store)


@pytest.mark.parametrize("name", [KEK_NAME, "master.key.sealed"])
def test_a_fifo_in_place_of_a_sealed_file_is_refused_without_waiting(
    env, store, monkeypatch, alarm, name
):
    (store / "keys").mkdir(parents=True)
    os.mkfifo(store / "keys" / name, 0o600)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == _not_regular(name)
    assert _files(store) == {name}


def test_no_more_of_a_sealed_file_is_read_than_one_can_be(env, store, tmp_path):
    sealed = store / "keys" / "master.key.sealed"
    blob = _sealed_master_key(store, env)
    SovereignDataPlane(str(store))
    # Leading space is nothing to a JSON reader: read whole, a file one byte
    # over the bound is the sealed key again.
    sealed.write_bytes(b" " * (tpm.MAX_SEALED_BYTES + 1 - len(blob)) + blob)
    with pytest.raises(KeyProviderError, match="is not a valid sealed key"):
        SovereignDataPlane(str(store))
    sealed.write_bytes(b" " * (tpm.MAX_SEALED_BYTES - len(blob)) + blob)
    SovereignDataPlane(str(store))
    # One byte past the bound is read, so a caller sees the file is over
    # it, and no more.
    long = tmp_path / "long"
    long.write_bytes(b"x" * 100)
    assert keystore.read_regular(long, 10) == b"x" * 11
    assert keystore.read_regular(long, 100) == b"x" * 100


def test_a_keys_directory_with_open_permissions_is_made_owner_only(env, store):
    (store / "keys").mkdir(parents=True)
    os.chmod(store / "keys", 0o755)
    _with_records(store)
    assert (store / "keys").stat().st_mode & 0o777 == 0o700
    assert _files(store) == {"keystore.json", KEK_NAME}
    _reads_everything(store)


def test_a_link_in_place_of_a_key_file_is_refused(env, store, tmp_path):
    _with_records(store)
    keystore_file = store / "keys" / "keystore.json"
    moved = tmp_path / "moved"
    keystore_file.rename(moved)
    keystore_file.symlink_to(moved)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == _not_regular("keystore.json")
    keystore_file.unlink()
    moved.rename(keystore_file)
    _reads_everything(store)


@needs_real_root
def test_another_users_file_in_place_of_a_key_file_is_refused(env, store):
    _with_records(store)
    keystore_file = store / "keys" / "keystore.json"
    os.chown(keystore_file, OTHER_USER, -1)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert "not owned by the user running the kernel" in str(refused.value)
    os.chown(keystore_file, os.geteuid(), -1)
    _reads_everything(store)


def test_a_sealed_file_that_is_a_link_is_refused(env, store, tmp_path):
    sealed = store / "keys" / "master.key.sealed"
    _sealed_master_key(store, env)
    moved = tmp_path / "moved"
    sealed.rename(moved)
    sealed.symlink_to(moved)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == _not_regular("master.key.sealed")
    assert sealed.is_symlink()


def test_a_new_store_derives_no_key_from_another(env, store):
    from core.kernel.data_plane.state import audit_key, state_key

    _with_records(store)
    opened = _provider(store, env).open_keystore()
    kept = {k.secret for k in opened.keys} | {opened.mac_key}
    kept |= {base64.urlsafe_b64encode(k) for k in kept}
    for parent in {base64.urlsafe_b64encode(k) for k in kept if len(k) == 32}:
        assert not {audit_key(parent), state_key(parent)} & kept


# -- the page says what the code does ------------------------------------------------------


def test_the_page_describes_the_first_start_and_has_the_section_a_refusal_names():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    page = " ".join((root / "docs" / "KEY_PROVIDERS.md").read_text().split())
    assert "### A tpm2 first start that was cut short" in page
    assert '"A tpm2 first start that was cut short" in docs/KEY_PROVIDERS.md' in (
        tpm._CUT_SHORT
    )
    for claim in (
        "### A new store",
        "A new store on the `tpm2` provider gets a keystore at its first start",
        "`keys/` holds no key: no `master.key`, no `master.key.sealed`",
        ("A first start beside them makes its keystore and leaves them as they are."),
        "This rule wins over a master key",
        "stops the start and no key is made.",
        "A name in that list that is a link, a directory or a device is refused",
        "A start that is refused writes nothing: the question what the store holds",
        "It is asked again under the lock.",
        "gives the same report: run the command again, or move the file aside.",
        (
            "makes a fresh keystore under that key. The bundle still holds the real "
            "keystore, so nothing is lost"
        ),
        (
            "stop the kernel and move `keys/keystore.json` and "
            "`audit/sovereign_audit.log` aside"
        ),
        "The provider asks the data plane what the store holds before it seals any key.",
        "`encrypted/` holds nothing.",
        "`audit/` holds no entry that carries a MAC",
        "No log, an empty log, or a log of such keyless command entries is nothing.",
        (
            "so a store can be enrolled, its model signer pinned and its agents "
            "sponsored before the first start."
        ),
        "`audit verify` passes on it.",
        (
            "Not written again when the log's last keystore entry already names that "
            "file and checks under that key."
        ),
        "is removed before step 1.",
        "(0700) when it is not",
        (
            "without following a link, and only when they are regular files of the "
            "user running the kernel."
        ),
        (
            "finishes the move even when the kernel's own state record is already in "
            "`encrypted/`."
        ),
        "If a recovery bundle of the store exists, `keys restore` puts the keys back.",
        (
            "Operator certificates and roles, a model signer key and manifest, signed "
            "agent manifests and plain agent state hold nothing a key made"
        ),
        "A directory or log that cannot be read stops the start, and no key is made.",
        (
            "and has no key in `keys/` is refused, whatever other files `keys/` "
            "holds: its keys are not on disk, and no start makes new ones beside it."
        ),
        (
            "A last line that a write cut short (a `keys pin-operator` that was "
            "killed) and that holds no MAC is nothing"
        ),
        "a file that cannot be read stops the start with the reason the system gives",
        (
            "is another store's backup put in the wrong place. Both files are kept "
            "and no entry is written."
        ),
        "change its owner to the user the kernel runs as.",
        "a link in `sovereign/` or `sovereign/keys` itself is followed",
        "With `NGARI_TPM_PCRS` set it is sealed under that PCR selection",
        "nothing is written to TPM NV memory",
        "No recovery bundle is written at the first start",
        "So a first start needs nobody and can run unattended.",
        "The start that makes the keystore logs a warning that says so.",
        "`kek.sealed` alone, in a store that holds nothing else",
        "move aside, together, `keys/keystore.json.first`, `keys/kek.sealed` and",
        "`NGARI_TPM_PCRS` is read by a start only when it makes a new store",
        f"| `{FIRST_NAME}` | `tpm2`, `passphrase` |",
    ):
        assert claim in page, claim
    assert "new keys are never PCR-bound" not in page
    fips = " ".join((root / "docs" / "FIPS.md").read_text().split())
    assert (
        "A store with a keystore derives nothing: its records, state and audit keys"
        in fips
    )
    offline = " ".join((root / "docs" / "OFFLINE_INSTALL.md").read_text().split())
    for claim in (
        "## After the install",
        "The install makes no key. The first start of the kernel makes them",
        "before the first start is supported: none of them makes a key",
    ):
        assert claim in offline, claim


def test_a_start_not_allowed_to_make_a_key_makes_none_when_the_left_file_is_gone(
    env, store, monkeypatch
):
    # The first look saw a left keystore; another start put it in place before
    # the lock was held. A start that may not make a key has nothing to finish.
    provider = _provider(store, env)
    provider.announce = provider.store_holds = provider.store_accepts = lambda *a: None
    real = TPMKeyProvider._first_start_files
    looks = []

    def files(self):
        looks.append(1)
        return {FIRST_NAME} if len(looks) == 1 else real(self)

    monkeypatch.setattr(TPMKeyProvider, "_first_start_files", files)
    provider._first_start(False)
    assert len(looks) == 2
    assert _files(store) == set()


# -- a first keystore that is not this store's ---------------------------------------------


def _another_stores_first_keystore(store, monkeypatch, tmp_path, where="written"):
    """What another store on this same TPM left at its first start: its
    sealed key-encryption key and its first keystore, as files to move."""
    other = tmp_path / "other" / "sovereign"
    _first_start_cut(other, monkeypatch, where)
    return other / "keys"


@pytest.mark.parametrize("where", ["written", "recorded"])
def test_another_stores_first_keystore_is_not_put_over_a_store_with_records(
    env, store, monkeypatch, tmp_path, where
):
    _sealed_master_key(store, env)
    plane = _with_records(store)
    plane.store_encrypted("later", {"n": 9})
    keys = store / "keys"
    foreign = _another_stores_first_keystore(store, monkeypatch, tmp_path, where)
    (keys / "master.key.sealed").unlink()  # the one sealed master key is gone
    kek = (foreign / KEK_NAME).read_bytes()
    first = (foreign / FIRST_NAME).read_bytes()
    (keys / KEK_NAME).write_bytes(kek)
    (keys / FIRST_NAME).write_bytes(first)
    log = (store / "audit" / "sovereign_audit.log").read_bytes()
    records = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    for _ in range(2):  # the same refusal at every start
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
        assert str(refused.value).startswith(
            "the first keystore in the keys directory is not this store's: "
        )
        assert "an entry of the audit log is not under its audit key" in str(
            refused.value
        )
    assert _files(store) == {KEK_NAME, FIRST_NAME}
    assert (keys / KEK_NAME).read_bytes() == kek
    assert (keys / FIRST_NAME).read_bytes() == first
    assert (store / "audit" / "sovereign_audit.log").read_bytes() == log
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == records


def test_a_first_keystore_the_stored_records_do_not_open_under_is_not_put_in_place(
    env, store, monkeypatch, tmp_path
):
    _sealed_master_key(store, env)
    _with_records(store)
    (store / "audit" / "sovereign_audit.log").unlink()  # nothing in the log to check
    keys = store / "keys"
    foreign = _another_stores_first_keystore(store, monkeypatch, tmp_path)
    (keys / "master.key.sealed").unlink()
    (keys / KEK_NAME).write_bytes((foreign / KEK_NAME).read_bytes())
    (keys / FIRST_NAME).write_bytes((foreign / FIRST_NAME).read_bytes())
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert "a stored record does not open under its records key" in str(refused.value)
    assert _files(store) == {KEK_NAME, FIRST_NAME}


def test_a_first_keystore_is_refused_when_the_records_cannot_be_told_apart(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "written")
    (store / "encrypted").mkdir(exist_ok=True)
    os.mkfifo(store / "encrypted" / "x.enc", 0o600)
    # A record that is not a regular file is never waited on.
    with pytest.raises(KeyProviderError, match="cannot tell whether the store holds"):
        SovereignDataPlane(str(store))
    assert _files(store) == {KEK_NAME, FIRST_NAME}


def test_a_keystore_whose_log_and_records_are_its_own_is_put_in_place_with_both(
    env, store, monkeypatch
):
    # The same keys wrote the entries and the records that a first start left
    # at its first name: nothing in the store is foreign to them.
    _with_records(store)
    keys = store / "keys"
    (keys / "keystore.json").rename(keys / FIRST_NAME)
    plane = SovereignDataPlane(str(store))
    assert _files(store) == {"keystore.json", KEK_NAME}
    assert plane.retrieve_decrypted("record0") == {"n": 0}
    assert len(_entries(store, "keystore_change")) == 1


# -- agent state that cannot be read -------------------------------------------------------


def test_sealed_state_that_cannot_be_read_is_raised_only_when_asked(
    tmp_path, monkeypatch
):
    from core.kernel.agent_runtime import sealed_state

    agents = tmp_path / "agents"
    (agents / "registry").mkdir(parents=True)
    (agents / "registry" / "registry.json").write_text("{}")
    assert sealed_state(agents, strict=True) == {"files": 0, "key_ids": set()}
    real = Path.read_bytes

    def read_bytes(self):
        if self.name == "registry.json":
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    assert sealed_state(agents) == {"files": 0, "key_ids": set()}
    with pytest.raises(PermissionError):
        sealed_state(agents, strict=True)
    (agents / "registry" / "registry.json").unlink()
    monkeypatch.setattr(
        Path, "read_bytes", lambda self: (_ for _ in ()).throw(FileNotFoundError())
    )
    assert sealed_state(agents, strict=True) == {"files": 0, "key_ids": set()}


def test_agent_state_that_cannot_be_read_stops_a_start_that_would_make_a_key(
    env, store, tmp_path, monkeypatch
):
    registry = tmp_path / "data" / "agents" / "registry" / "registry.json"
    registry.parent.mkdir(parents=True)
    registry.write_text("{}")
    real = Path.read_bytes

    def read_bytes(self):
        if self.name == "registry.json":
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    with pytest.raises(Exception) as refused:
        NSBOSKernel()
    assert type(refused.value).__name__ == "KeyProviderError"
    assert str(refused.value) == (
        "cannot read the agent state: Permission denied. Refusing to start: state "
        "that cannot be read may be encrypted, and no key is made while that is "
        "not known."
    )
    assert not (store / "keys").exists() or _files(store) == set()


def test_a_first_keystore_with_a_keyed_entry_of_another_store_in_a_log_without_records_is_refused(
    env, store, monkeypatch, tmp_path
):
    # Only the log says the store is not theirs: no record is stored.
    _a_keyed_audit_entry(store)
    foreign = _another_stores_first_keystore(store, monkeypatch, tmp_path)
    keys = store / "keys"
    keys.mkdir(parents=True, exist_ok=True)
    (keys / KEK_NAME).write_bytes((foreign / KEK_NAME).read_bytes())
    (keys / FIRST_NAME).write_bytes((foreign / FIRST_NAME).read_bytes())
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert "an entry of the audit log is not under its audit key" in str(refused.value)
    assert _files(store) == {KEK_NAME, FIRST_NAME}


def test_a_line_with_a_mac_that_is_not_an_entry_is_not_this_keystores_either(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "written")
    with (store / "audit").joinpath("sovereign_audit.log").open("ab") as f:
        f.write(b'garbage "mac" garbage\n')
    with pytest.raises(KeyProviderError, match="not under its audit key"):
        SovereignDataPlane(str(store))
    assert _files(store) == {KEK_NAME, FIRST_NAME}


def test_a_cut_short_start_is_finished_beside_keyless_entries_and_a_cut_last_line(
    env, store, monkeypatch
):
    # The log holds a command's keyless entry, the keystore's own record, and
    # the bytes of a write cut short that held a MAC: none of it is foreign.
    _an_audit_entry(store)
    _first_start_cut(store, monkeypatch, "recorded")
    with (store / "audit").joinpath("sovereign_audit.log").open("ab") as f:
        f.write(b'{"action": "store_encrypted", "mac": "ab')
    _with_records(store)
    assert _files(store) == {"keystore.json", KEK_NAME}
    assert len(_entries(store, "keystore_change")) == 1
    assert len(_entries(store, "audit_tail_set_aside")) == 1
    _reads_everything(store)


def test_a_file_among_the_records_that_is_not_one_does_not_stop_the_finish(env, store):
    _with_records(store)
    (store / "encrypted" / "0notes.txt").write_text("not a record")
    keys = store / "keys"
    (keys / "keystore.json").rename(keys / FIRST_NAME)
    SovereignDataPlane(str(store))
    assert _files(store) == {"keystore.json", KEK_NAME}


def test_a_provider_with_no_way_to_check_a_first_keystore_makes_none(env, store):
    provider = _provider(store, env)
    provider.announce = provider.store_holds = lambda *a: None
    assert provider.store_accepts is None
    provider.working_keys()
    assert _on_one_master_key(store)  # a sealed master key, and no keystore


def test_an_unreadable_message_of_agent_state_stops_the_start(
    env, store, tmp_path, monkeypatch
):
    comm = tmp_path / "data" / "agents" / "comm"
    comm.mkdir(parents=True)
    (comm / "a_20261208_101010.enc.json").write_text("{}")
    real = Path.read_bytes

    def read_bytes(self):
        if self.name.endswith(".enc.json"):
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    with pytest.raises(
        Exception, match="cannot read the agent state: Permission denied"
    ):
        NSBOSKernel()
    assert not (store / "keys").exists() or _files(store) == set()


@pytest.mark.parametrize("provider", ["file", "passphrase"])
def test_the_file_and_passphrase_providers_make_a_key_beside_a_keyed_log(
    env, store, tmp_path, monkeypatch, provider
):
    # A limit, not a claim: only stored records stop these two, and the log
    # that no key of this store wrote then fails to verify.
    monkeypatch.setenv("NGARI_KEY_PROVIDER", provider)
    secret = tmp_path / "passphrase"
    secret.write_bytes(b"a passphrase of a store")
    secret.chmod(0o600)
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", str(secret))
    _a_keyed_audit_entry(store)
    plane = SovereignDataPlane(str(store))
    assert plane.verify_audit_integrity() is False


LINKED = ["master.key", "master.key.sealed", "keystore.json", "kek.passphrase.json",
          KEK_NAME, FIRST_NAME]  # fmt: skip


@pytest.mark.parametrize("name", LINKED)
@pytest.mark.parametrize("make", [None, _a_keyed_audit_entry])
def test_a_dangling_link_under_a_key_name_is_refused_and_nothing_is_made(
    env, store, name, make
):
    if make is not None:
        make(store)
    (store / "keys").mkdir(parents=True, exist_ok=True)
    (store / "keys" / name).symlink_to(store.parent / "nowhere")
    before = _kept(store, lock=True)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    assert str(refused.value) == _not_regular(name)
    assert _kept(store, lock=True) == before


@pytest.mark.parametrize("name", ["master.key", "keystore.json", "master.key.sealed"])
def test_a_provider_asked_for_a_key_beside_a_dangling_link_makes_none(env, store, name):
    (store / "keys").mkdir(parents=True)
    (store / "keys" / name).symlink_to(store.parent / "nowhere")
    with pytest.raises(KeyProviderError):
        _provider(store, env).load_or_create()
    assert _files(store) == {name}


def test_a_stray_next_key_file_makes_the_status_say_a_change_is_pending(env, store):
    # `kek.sealed.next` is the file a key change in progress holds; a copy of
    # one from another store is not told apart from it.
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "kek.sealed.next").write_text("{}")
    _with_records(store)
    facts = _provider(store, env).describe()
    assert facts["kek_change_pending"] is True and facts["ok"] is False


def test_a_start_before_the_data_is_copied_back_leaves_a_keystore_to_move_aside(
    env, store, tmp_path
):
    import shutil

    _with_records(store)
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    saved = tmp_path / "saved"
    shutil.copytree(store / "encrypted", saved / "encrypted")
    shutil.copytree(store / "audit", saved / "audit")
    # An empty machine, with the sealed key-encryption key put back by hand.
    keys = store / "keys"
    for path in keys.iterdir():
        if path.name != KEK_NAME:
            path.unlink()
    shutil.rmtree(store / "encrypted")
    shutil.rmtree(store / "audit")
    SovereignDataPlane(str(store))  # a start before the data is copied back
    assert _files(store) == {"keystore.json", KEK_NAME}
    fresh = (keys / "keystore.json").read_bytes()
    # The documented steps: move the keystore and the log aside, restore, and
    # copy the data back.
    (keys / "keystore.json").rename(tmp_path / "keystore.aside")
    (store / "audit" / "sovereign_audit.log").rename(tmp_path / "log.aside")
    keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert (keys / "keystore.json").read_bytes() != fresh
    shutil.rmtree(store / "encrypted")
    shutil.rmtree(store / "audit")
    shutil.copytree(saved / "encrypted", store / "encrypted")
    shutil.copytree(saved / "audit", store / "audit")
    _reads_everything(store)


def test_a_restore_without_moving_that_keystore_aside_keeps_it(env, store, tmp_path):
    import shutil

    _with_records(store)
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    saved = tmp_path / "saved"
    shutil.copytree(store / "encrypted", saved / "encrypted")
    keys = store / "keys"
    for path in keys.iterdir():
        if path.name != KEK_NAME:
            path.unlink()
    shutil.rmtree(store / "encrypted")
    shutil.rmtree(store / "audit")
    SovereignDataPlane(str(store))
    fresh = (keys / "keystore.json").read_bytes()
    lines = keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert any("is kept" in line for line in lines)
    assert (keys / "keystore.json").read_bytes() == fresh
    shutil.rmtree(store / "encrypted")
    shutil.copytree(saved / "encrypted", store / "encrypted")
    plane = SovereignDataPlane(str(store))
    assert plane.retrieve_decrypted("record0") is None  # the fresh keys do not open it


# -- the files of a first start that cannot be looked at -----------------------------------


def _snapshot(store) -> dict[str, bytes]:
    return {n: (store / "keys" / n).read_bytes() for n in _files(store)}


def test_a_key_file_that_cannot_be_looked_at_stops_the_start_and_changes_nothing(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "sealed")
    before = _snapshot(store)
    real = os.lstat

    def failing(path, *args, **kwargs):
        if os.path.basename(str(path)) == KEK_NAME:
            raise OSError(errno.EACCES, "Permission denied")
        return real(path, *args, **kwargs)

    with monkeypatch.context() as patch, pytest.raises(KeyProviderError) as refused:
        patch.setattr(tpm.os, "lstat", failing)
        SovereignDataPlane(str(store))
    assert str(refused.value) == "cannot look at kek.sealed: Permission denied"
    assert _snapshot(store) == before
    assert _entries(store) == []
    _with_records(store)
    assert _snapshot(store)[KEK_NAME] == before[KEK_NAME]


def test_a_keys_directory_that_cannot_be_listed_for_leftovers_stops_the_start(
    env, store, monkeypatch
):
    keys = store / "keys"
    keys.mkdir(parents=True)
    (keys / ".kek.sealed.4242.ab12cd34.tmp").write_bytes(b"")
    real = os.listdir

    def failing(path="."):
        if Path(path) == keys:
            raise OSError(errno.EIO, "Input/output error")
        return real(path)

    with monkeypatch.context() as patch, pytest.raises(KeyProviderError) as refused:
        patch.setattr(TPMKeyProvider, "_first_start_files", lambda self: set())
        patch.setattr(tpm.os, "listdir", failing)
        SovereignDataPlane(str(store))
    assert str(refused.value) == "cannot list the keys directory: Input/output error"
    assert _files(store) == {".kek.sealed.4242.ab12cd34.tmp"}
    assert _entries(store) == []


def test_a_leftover_that_is_gone_before_it_is_looked_at_does_not_stop_the_start(
    env, store, monkeypatch
):
    keys = store / "keys"
    keys.mkdir(parents=True)
    (keys / ".kek.sealed.4242.ab12cd34.tmp").write_bytes(b"")
    real = os.lstat

    def gone(path, *args, **kwargs):
        if str(path).endswith(".tmp"):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return real(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(tpm.os, "lstat", gone)
        _with_records(store)
    _reads_everything(store)
    assert _files(store) == {"keystore.json", KEK_NAME, ".kek.sealed.4242.ab12cd34.tmp"}


def test_a_left_keystore_that_cannot_be_read_stops_the_start_and_is_kept(
    env, store, monkeypatch
):
    _first_start_cut(store, monkeypatch, "written")
    before = _snapshot(store)

    def failing(path, limit):
        raise OSError(errno.EIO, "Input/output error")

    with monkeypatch.context() as patch, pytest.raises(KeyProviderError) as refused:
        patch.setattr(tpm.keystore, "read_regular", failing)
        SovereignDataPlane(str(store))
    assert str(refused.value) == f"cannot read {FIRST_NAME}: Input/output error"
    assert _snapshot(store) == before
    _with_records(store)
    _reads_everything(store)
    assert (store / "keys" / KEK_NAME).read_bytes() == before[KEK_NAME]
