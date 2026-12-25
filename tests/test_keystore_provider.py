"""The tpm2 provider on a store with a keystore: the key-encryption key is
sealed in the TPM in its own file, the keystore's working keys are what the
data plane runs on, and everything written under the sealed master key
before still opens. Every failure is closed: nothing is created in place of
a keystore that does not open. Every TPM here is a software one."""

import base64
import json
import logging
import os

import pytest
from cryptography.fernet import Fernet

from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    audit_key,
    keystore,
)
from core.kernel.data_plane.keys import (
    FileKeyProvider,
    KeyProviderError,
    keys_of_master,
    publish_new_file,
)
from core.kernel.data_plane.state import StateCipher
from core.kernel.data_plane.tpm import KEK_NAME, KeystoreInPlace, TPMKeyProvider


@pytest.fixture
def sealed(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(store, tcti): a store on the tpm2 provider with its master key
    sealed, three records and an audit log, as every store was before
    keystores."""
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return store, soft_tpm


def _provider(store, tcti) -> TPMKeyProvider:
    return TPMKeyProvider(store / "keys", tcti=tcti)


def _to_keystore(store, tcti, pcrs=None) -> tuple[bytes, bytes]:
    """Put a keystore of the sealed master key in place by hand, the sealed
    master key set aside. Returns (master key, KEK)."""
    provider = _provider(store, tcti)
    master = provider.unseal()
    kek = keystore.new_kek()
    provider.kek_holder().seal(base64.urlsafe_b64encode(kek), pcrs)
    data = keystore.dump(keystore.from_master(master), kek)
    # Recorded in the audit log first, as every keystore put in place is.
    append_audit(
        store / "audit" / "sovereign_audit.log",
        "keystore_change",
        "local",
        "keystore.json",
        {"sha256": keystore.digest(data), "previous": None, "serial": 1,
         "reason": "migrated"},
        audit_key(master),
    )  # fmt: skip
    assert publish_new_file(provider.keystore_file, data)
    provider.sealed_file.rename(provider.sealed_file.with_name("master.key.sealed.old"))
    return master, kek


def _files(store) -> set[str]:
    """The key files, without the empty lock file a start holds."""
    return {p.name for p in (store / "keys").iterdir()} - {".lock"}


# -- the keys of a migrated store are the keys it had ----------------------------------


def test_a_keystore_made_of_a_master_key_gives_the_same_working_keys():
    master = Fernet.generate_key()
    store = keystore.from_master(master)
    assert keystore.working_keys(store) == keys_of_master(master)
    assert [(k.purpose, k.origin, k.state) for k in store.keys] == [
        ("records", "migrated", "active"),
        ("state", "migrated", "active"),
        ("audit", "migrated", "active"),
    ]
    # The state key keeps the id already written beside encrypted state.
    assert store.active("state").id == StateCipher(master).key_id
    with pytest.raises(KeyProviderError, match="not a valid Fernet key"):
        keystore.from_master(b"not a key")


# -- sealing the KEK -------------------------------------------------------------------


def test_the_kek_is_sealed_in_its_own_file_and_unseals_to_the_same_bytes(sealed):
    store, tcti = sealed
    _master, kek = _to_keystore(store, tcti)
    provider = _provider(store, tcti)
    assert provider.unseal_kek() == kek and len(kek) == 32
    kek_file = store / "keys" / KEK_NAME
    blob = json.loads(kek_file.read_text())
    assert blob["version"] == 2 and kek_file.stat().st_mode & 0o777 == 0o600
    for form in (kek, kek.hex().encode(), base64.b64encode(kek),
                 base64.urlsafe_b64encode(kek)):  # fmt: skip
        assert form not in kek_file.read_bytes()
        assert form not in provider.keystore_file.read_bytes()


def test_neither_sealed_file_is_taken_for_the_other(sealed):
    store, tcti = sealed
    provider = _provider(store, tcti)
    master_blob = provider.sealed_file.read_bytes()
    _to_keystore(store, tcti)
    kek_file = store / "keys" / KEK_NAME
    kek_blob = kek_file.read_bytes()
    # The sealed master key in the KEK's place: refused by its version.
    kek_file.write_bytes(master_blob)
    with pytest.raises(KeyProviderError, match="not a valid sealed key"):
        _provider(store, tcti).working_keys()
    # A sealed KEK in the master key's place, with no keystore: the same.
    kek_file.write_bytes(kek_blob)
    provider.keystore_file.unlink()
    provider.sealed_file.write_bytes(kek_blob)
    with pytest.raises(KeyProviderError, match="not a valid sealed key"):
        _provider(store, tcti).working_keys(may_create=False)


# -- the data plane on a keystore ------------------------------------------------------


def test_what_was_written_under_the_sealed_master_key_still_opens(sealed):
    store, tcti = sealed
    before = SovereignDataPlane(str(store))
    state_id = before.state_cipher.key_id
    sealed_state = before.state_cipher.encrypt(b"agent state")
    master, _kek = _to_keystore(store, tcti)
    files = _files(store)

    plane = SovereignDataPlane(str(store))
    assert [plane.retrieve_decrypted(f"record{n}") for n in range(3)] == [
        {"n": 0}, {"n": 1}, {"n": 2},
    ]  # fmt: skip
    assert plane.verify_audit_integrity()  # every MAC written before still checks
    assert plane.state_cipher.key_id == state_id
    assert plane.state_cipher.decrypt(sealed_state) == b"agent state"
    # New writes go on under the same keys, so the old layout would read them too.
    plane.store_encrypted("after", {"n": 9})
    token = (store / "encrypted" / "after.enc").read_bytes()
    assert json.loads(Fernet(master).decrypt(token)) == {"n": 9}
    assert plane.verify_audit_integrity()
    # Nothing was made beside the keystore: no new key of any kind.
    assert (
        _files(store) == files == {"keystore.json", KEK_NAME, "master.key.sealed.old"}
    )


def test_the_provider_gives_the_keystores_keys_and_no_master_key(sealed):
    store, tcti = sealed
    master, _kek = _to_keystore(store, tcti)
    provider = _provider(store, tcti)
    assert provider.has_keystore()
    assert provider.working_keys() == keys_of_master(master)
    assert provider.working_keys(may_create=False) == keys_of_master(master)
    opened = provider.open_keystore()
    assert opened.serial == 1 and len(opened.keys) == 3
    with pytest.raises(KeystoreInPlace, match="no single master key"):
        provider.load_or_create()
    with pytest.raises(KeystoreInPlace):
        provider.load_or_create(may_create=False)


def test_a_store_without_a_keystore_runs_on_its_sealed_master_key_as_before(sealed):
    store, tcti = sealed
    provider = _provider(store, tcti)
    assert not provider.has_keystore()
    assert provider.working_keys() == keys_of_master(provider.unseal())
    assert provider.describe()["sealed_file"].endswith("master.key.sealed")
    assert "keystore" not in provider.describe()


def test_the_node_key_and_checkpoints_work_on_a_keystore(sealed):
    store, tcti = sealed
    _to_keystore(store, tcti)
    plane = SovereignDataPlane(str(store))
    assert plane.signs_checkpoints() and plane.checkpoint()["entries"] > 0


# -- failing closed --------------------------------------------------------------------


def _refused(store, match):
    files = _files(store)
    with pytest.raises(KeyProviderError, match=match):
        SovereignDataPlane(str(store))
    assert _files(store) == files  # nothing made, nothing removed
    return files


def test_a_keystore_on_another_tpm_does_not_open_and_no_key_is_made(
    sealed, other_tpm, monkeypatch
):
    store, tcti = sealed
    _to_keystore(store, tcti)
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    _refused(store, "sealed under a different TPM owner hierarchy")
    monkeypatch.setenv("NGARI_TPM_TCTI", tcti)
    assert SovereignDataPlane(str(store)).retrieve_decrypted("record0") == {"n": 0}


def test_an_edited_keystore_stops_the_start(sealed):
    store, tcti = sealed
    _to_keystore(store, tcti)
    path = store / "keys" / "keystore.json"
    body = json.loads(path.read_text())
    body["keys"][0]["state"] = "retired"
    path.write_text(json.dumps(body))
    _refused(store, "keystore was changed after it was written")


def test_a_keystore_under_another_kek_stops_the_start(sealed):
    store, tcti = sealed
    master, _kek = _to_keystore(store, tcti)
    path = store / "keys" / "keystore.json"
    path.write_bytes(keystore.dump(keystore.from_master(master), keystore.new_kek()))
    _refused(store, "key-encryption key does not open this keystore")


@pytest.mark.parametrize(
    "content",
    [b"", b"not json", b"{}", b"x" * (2 * 1024 * 1024)],
    ids=["empty", "text", "no fields", "too large"],
)
def test_a_file_that_is_not_a_keystore_stops_the_start(sealed, content):
    store, tcti = sealed
    _to_keystore(store, tcti)
    (store / "keys" / "keystore.json").write_bytes(content)
    _refused(store, "not a valid keystore")


def test_a_keystore_without_its_sealed_kek_stops_the_start_even_with_no_records(
    sealed, tmp_path
):
    store, tcti = sealed
    _to_keystore(store, tcti)
    (store / "keys" / KEK_NAME).rename(tmp_path / "kek.away")
    _refused(store, "sealed key-encryption key it needs is not at")
    # With no record stored a provider may make a key; never here.
    for record in (store / "encrypted").glob("*.enc"):
        record.unlink()
    files = _refused(store, "Restore it from a recovery bundle")
    assert "master.key.sealed" not in files and "master.key" not in files


def test_a_keystore_that_cannot_be_read_stops_the_start(sealed, monkeypatch):
    store, tcti = sealed
    _to_keystore(store, tcti)
    real = os.open

    def unreadable(path, *args, **kwargs):
        if str(path).endswith("keystore.json"):
            raise PermissionError(13, "Permission denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", unreadable)
    with pytest.raises(KeyProviderError, match=r"cannot read .*keystore\.json: Perm"):
        _provider(store, tcti).working_keys()


@pytest.mark.parametrize("early_looks", [1, 2])
def test_a_keystore_put_in_place_while_the_master_key_is_read_is_the_one_used(
    sealed, monkeypatch, early_looks
):
    store, tcti = sealed
    master, _kek = _to_keystore(store, tcti)
    provider = _provider(store, tcti)
    # The first looks come before the migration ends and see no keystore;
    # by the time the sealed master key is read, it has been renamed.
    looks = iter([False] * early_looks)
    real = TPMKeyProvider.has_keystore

    def has_keystore(self):
        try:
            return next(looks)
        except StopIteration:
            return real(self)

    monkeypatch.setattr(TPMKeyProvider, "has_keystore", has_keystore)
    assert provider.working_keys() == keys_of_master(master)
    assert next(looks, None) is None  # every early look was taken
    # No new master key was made in the old one's place.
    assert _files(store) == {"keystore.json", KEK_NAME, "master.key.sealed.old"}


def test_a_keystore_file_padded_past_the_bound_is_refused(sealed):
    store, tcti = sealed
    _to_keystore(store, tcti)
    path = store / "keys" / "keystore.json"
    path.write_bytes(path.read_bytes() + b" " * keystore.MAX_BYTES)
    _refused(store, "not a valid keystore")


def test_no_failure_logs_or_raises_key_bytes(sealed, caplog):
    store, tcti = sealed
    master, kek = _to_keystore(store, tcti)
    path = store / "keys" / "keystore.json"
    body = json.loads(path.read_text())
    body["serial"] = 5
    path.write_text(json.dumps(body))
    with caplog.at_level(logging.DEBUG), pytest.raises(KeyProviderError) as info:
        SovereignDataPlane(str(store))
    text = caplog.text + str(info.value)
    for secret in (master, kek.hex().encode(), base64.urlsafe_b64encode(kek)):
        assert secret.decode() not in text


# -- what the provider reports ---------------------------------------------------------


def test_the_report_describes_the_keystore_and_measures_it(sealed):
    store, tcti = sealed
    _to_keystore(store, tcti)
    plane = SovereignDataPlane(str(store))
    facts = plane.key_provider.describe()
    data = (store / "keys" / "keystore.json").read_bytes()
    assert facts["provider"] == "tpm2" and facts["ok"] is True
    assert "keystore" in facts["at_rest"] and "key-encryption key" in facts["at_rest"]
    assert facts["sealed_file"] == str(store / "keys" / KEK_NAME)
    assert (facts["sealed_file_mode"], facts["keystore_file_mode"]) == (
        "0o600",
        "0o600",
    )
    assert facts["keystore_file"] == str(store / "keys" / "keystore.json")
    assert facts["keystore"] == {
        "serial": 1,
        "changed": keystore.summary(data)["changed"],
        "sha256": keystore.digest(data),
        "keys": 3,
    }
    assert facts["pcrs"] is None and facts["unsealed_this_process"] is True
    assert plane.export_compliance_report()["key_provider"]["ok"] is True


def test_the_report_is_not_ok_when_the_keystore_is_not_held_as_promised(sealed):
    store, tcti = sealed
    master, _kek = _to_keystore(store, tcti)
    plane = SovereignDataPlane(str(store))
    provider = plane.key_provider
    assert provider.describe()["ok"] is True
    (store / "keys" / "keystore.json").chmod(0o644)
    assert provider.describe()["ok"] is False
    (store / "keys" / "keystore.json").chmod(0o600)
    (store / "keys" / KEK_NAME).chmod(0o640)
    assert provider.describe()["ok"] is False
    (store / "keys" / KEK_NAME).chmod(0o600)
    (store / "keys" / "master.key").write_bytes(master)  # a plaintext copy left behind
    facts = provider.describe()
    assert facts["plaintext_key_present"] is True and facts["ok"] is False
    (store / "keys" / "master.key").unlink()
    assert provider.describe()["ok"] is True
    # A provider that has not unsealed anything does not say ok.
    assert _provider(store, tcti).describe()["ok"] is False
    (store / "keys" / "keystore.json").write_bytes(b"{}")
    facts = provider.describe()
    assert facts["keystore"] is None and facts["ok"] is False


def test_a_kek_bound_to_pcrs_says_so(sealed):
    store, tcti = sealed
    _master, _kek = _to_keystore(store, tcti, pcrs="sha256:7")
    plane = SovereignDataPlane(str(store))
    assert plane.key_provider.describe()["pcrs"] == "sha256:7"
    assert plane.retrieve_decrypted("record1") == {"n": 1}


# -- the file provider beside a keystore -----------------------------------------------


def test_the_file_provider_neither_reads_nor_makes_a_key_beside_a_keystore(sealed):
    store, tcti = sealed
    master, _kek = _to_keystore(store, tcti)
    provider = FileKeyProvider(store / "keys" / "master.key")
    for may_create in (True, False):
        with pytest.raises(KeyProviderError, match="this store has a keystore"):
            provider.load_or_create(may_create=may_create)
    assert not (store / "keys" / "master.key").exists()
    # Not even a plaintext copy of the old master key is used: the keystore's
    # keys may have moved on from it.
    (store / "keys" / "master.key").write_bytes(master)
    with pytest.raises(KeyProviderError, match="the file provider does not read it"):
        provider.working_keys()


def test_the_default_provider_does_not_start_a_store_that_has_a_keystore(
    sealed, monkeypatch
):
    store, tcti = sealed
    _to_keystore(store, tcti)
    monkeypatch.delenv("NGARI_KEY_PROVIDER")
    _refused(store, "this store has a keystore")


# -- the lock and the check of what is in place ----------------------------------------


def test_a_keys_directory_that_cannot_be_locked_refuses_the_change(sealed, monkeypatch):
    store, tcti = sealed
    _to_keystore(store, tcti)
    provider = _provider(store, tcti)
    before = provider.keystore_file.read_bytes()
    real = os.open

    def denied(path, *args, **kwargs):
        if os.path.basename(str(path)) == ".lock":
            raise OSError(13, "Permission denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(keystore.os, "open", denied)
    with pytest.raises(KeyProviderError) as refused, provider.change_lock():
        raise AssertionError("the lock was given")
    assert str(refused.value) == (f"cannot lock {provider.keys_dir}: Permission denied")
    monkeypatch.undo()
    assert provider.keystore_file.read_bytes() == before


def test_the_keystore_in_place_is_held_only_by_its_exact_bytes(sealed):
    store, tcti = sealed
    _to_keystore(store, tcti)
    provider = _provider(store, tcti)
    data = provider.keystore_file.read_bytes()
    assert provider.holds(data) is True
    assert provider.holds(data + b" ") is False
    assert provider.holds(b"") is False


def test_a_keystore_that_cannot_be_read_is_not_held(sealed, monkeypatch):
    store, tcti = sealed
    _to_keystore(store, tcti)
    provider = _provider(store, tcti)
    data = provider.keystore_file.read_bytes()
    real = os.open

    def failing(path, *args, **kwargs):
        if os.path.basename(str(path)) == "keystore.json":
            raise OSError(5, "Input/output error")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(keystore.os, "open", failing)
    assert provider.holds(data) is False
    with pytest.raises(KeyProviderError, match="Input/output error"):
        provider.read_keystore()
    monkeypatch.undo()
    assert provider.keystore_file.read_bytes() == data


def test_a_store_without_a_keystore_holds_no_keystore(sealed):
    store, tcti = sealed
    assert _provider(store, tcti).holds(b"anything") is False
