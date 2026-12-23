"""Recovery bundle format version 3 (core/kernel/data_plane/recovery.py):
the key-encryption key of a store with a keystore, wrapped under a key
derived from the passphrase, and a copy of the keystore file. The bundle
alone gives back every working key. Versions 1 and 2, which hold one master
key, are still opened."""

import base64
import hashlib
import json

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

from core.kernel.data_plane import keystore, recovery
from core.kernel.data_plane.keys import keys_of_master
from core.kernel.data_plane.recovery import RecoveryError

PASSPHRASE = b"correct horse battery"
KEK = bytes(range(32))


@pytest.fixture
def stored():
    """(master key, keystore file bytes under KEK)."""
    master = Fernet.generate_key()
    return master, keystore.dump(keystore.from_master(master), KEK)


@pytest.fixture
def bundle(stored):
    return recovery.wrap_keystore(KEK, stored[1], PASSPHRASE)


def _edited(bundle, change) -> bytes:
    body = json.loads(bundle)
    change(body)
    return json.dumps(body).encode()


def test_the_bundle_alone_gives_back_every_working_key(stored, bundle):
    master, data = stored
    kek, keystore_data = recovery.unwrap_keystore(bundle, PASSPHRASE)
    assert (kek, keystore_data) == (KEK, data)
    opened = keystore.load(keystore_data, kek)
    assert keystore.working_keys(opened) == keys_of_master(master)
    assert recovery.format_version(bundle) == 3


def test_what_the_bundle_holds_and_how(stored, bundle):
    _master, data = stored
    body = json.loads(bundle)
    assert set(body) == recovery.KEYSTORE_FIELDS
    assert body["version"] == 3 and body["wrap"] == "aes-256-kw"
    assert body["kdf"] == {"name": "pbkdf2-hmac-sha256", "iterations": 600_000}
    salt = base64.b64decode(body["salt"])
    assert len(salt) == 16 and base64.b64decode(body["keystore"]) == data
    # The KEK is wrapped with AES-256 Key Wrap under the PBKDF2 key.
    wrapping = hashlib.pbkdf2_hmac("sha256", PASSPHRASE, salt, 600_000, dklen=32)
    assert aes_key_unwrap(wrapping, base64.b64decode(body["kek"])) == KEK
    for form in (KEK, KEK.hex().encode(), base64.b64encode(KEK), PASSPHRASE):
        assert form not in bundle


def test_two_bundles_of_the_same_store_differ_by_their_salt(stored):
    _master, data = stored
    one = json.loads(recovery.wrap_keystore(KEK, data, PASSPHRASE))
    two = json.loads(recovery.wrap_keystore(KEK, data, PASSPHRASE))
    assert one["salt"] != two["salt"] and one["kek"] != two["kek"]
    assert one["keystore"] == two["keystore"]


def test_a_wrong_passphrase_opens_nothing(bundle):
    with pytest.raises(RecoveryError, match="passphrase is wrong or the bundle was"):
        recovery.unwrap_keystore(bundle, b"another passphrase")


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b.update(salt=base64.b64encode(bytes(16)).decode()),
        lambda b: b["kdf"].update(iterations=600_001),
        lambda b: b.update(kek=base64.b64encode(bytes(40)).decode()),
    ],
    ids=["salt", "iterations", "wrapped key"],
)
def test_a_changed_bundle_does_not_open(bundle, change):
    with pytest.raises(RecoveryError, match="passphrase is wrong or the bundle was"):
        recovery.unwrap_keystore(_edited(bundle, change), PASSPHRASE)


def test_a_keystore_swapped_into_the_bundle_is_refused(stored, bundle):
    other = keystore.dump(keystore.from_master(Fernet.generate_key()), bytes(32))
    swapped = _edited(
        bundle, lambda b: b.update(keystore=base64.b64encode(other).decode())
    )
    with pytest.raises(RecoveryError, match="does not open with the bundle's key"):
        recovery.unwrap_keystore(swapped, PASSPHRASE)
    data = bytearray(stored[1])
    data[data.index(b'"active"') + 1] ^= 1
    damaged = _edited(
        bundle, lambda b: b.update(keystore=base64.b64encode(bytes(data)).decode())
    )
    with pytest.raises(RecoveryError, match="does not open with the bundle's key"):
        recovery.unwrap_keystore(damaged, PASSPHRASE)


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b.update(extra=1),
        lambda b: b.pop("wrap"),
        lambda b: b.update(wrap="aes-128-kw"),
        lambda b: b.update(kdf="pbkdf2"),
        lambda b: b["kdf"].update(name="scrypt"),
        lambda b: b["kdf"].update(iterations=1000),
        lambda b: b["kdf"].update(iterations=10**9),
        lambda b: b["kdf"].update(iterations=True),
        lambda b: b["kdf"].update(n=2**15),
        lambda b: b.update(salt="AAAA"),
        lambda b: b.update(salt=5),
        lambda b: b.update(kek="%%%"),
        lambda b: b.update(kek=base64.b64encode(bytes(24)).decode()),
        lambda b: b.update(keystore="%%%"),
        lambda b: b.update(keystore=None),
    ],
)
def test_what_is_not_a_version_3_bundle_is_refused_by_kind(bundle, change):
    candidate = _edited(bundle, change)
    for read in (
        lambda: recovery.unwrap_keystore(candidate, PASSPHRASE),
        lambda: recovery.format_version(candidate),
    ):
        with pytest.raises(RecoveryError, match=r"not a valid recovery bundle \(\w+\)"):
            read()


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b"{}", b"[" * 100_000])
def test_a_file_that_is_no_bundle_at_all_is_refused(raw):
    for read in (recovery.unwrap_keystore, recovery.unwrap):
        with pytest.raises(RecoveryError, match="not a valid recovery bundle"):
            read(raw, PASSPHRASE)
    with pytest.raises(RecoveryError, match="not a valid recovery bundle"):
        recovery.format_version(raw)


def test_a_bundle_past_the_size_bound_is_refused(bundle):
    padded = bundle + b" " * recovery.MAX_BUNDLE_BYTES
    for read in (
        lambda: recovery.unwrap_keystore(padded, PASSPHRASE),
        lambda: recovery.format_version(padded),
        lambda: recovery.unwrap(padded, PASSPHRASE),
    ):
        with pytest.raises(RecoveryError, match="not a valid recovery bundle"):
            read()


def test_a_bundle_is_made_only_of_a_kek_that_opens_the_keystore(stored):
    _master, data = stored
    with pytest.raises(keystore.KeystoreError, match="does not open this keystore"):
        recovery.wrap_keystore(bytes(32), data, PASSPHRASE)
    with pytest.raises(RecoveryError, match="at least 12 characters"):
        recovery.wrap_keystore(KEK, data, b"short")


def test_a_bundle_that_would_not_open_again_is_never_handed_out(stored, monkeypatch):
    _master, data = stored
    real = recovery.aes_key_wrap
    monkeypatch.setattr(
        recovery, "aes_key_wrap", lambda wrapping, kek: real(wrapping, bytes(32))
    )
    with pytest.raises(RecoveryError):
        recovery.wrap_keystore(KEK, data, PASSPHRASE)


def test_each_kind_of_bundle_is_opened_only_as_what_it_is(stored, bundle):
    master, _data = stored
    with pytest.raises(RecoveryError, match="holds a keystore"):
        recovery.unwrap(bundle, PASSPHRASE)
    older = recovery.wrap(master, PASSPHRASE)
    assert recovery.format_version(older) == 2
    assert recovery.unwrap(older, PASSPHRASE) == master  # version 2 still opens
    with pytest.raises(RecoveryError, match="not a valid recovery bundle"):
        recovery.unwrap_keystore(older, PASSPHRASE)


def test_no_error_holds_a_key_or_the_passphrase(stored, bundle):
    seen = []
    for attempt in (
        lambda: recovery.unwrap_keystore(bundle, b"wrong passphrase!"),
        lambda: recovery.unwrap_keystore(bundle[:80], PASSPHRASE),
        lambda: recovery.unwrap(bundle, PASSPHRASE),
    ):
        with pytest.raises(RecoveryError) as info:
            attempt()
        seen.append(str(info.value))
    text = " ".join(seen)
    assert KEK.hex() not in text and PASSPHRASE.decode() not in text
    assert "wrong passphrase!" not in text and stored[0].decode() not in text
