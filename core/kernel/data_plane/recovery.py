"""Passphrase-wrapped copy of a store's keys, for when the TPM is gone.

A sealed key cannot be unsealed without the TPM that sealed it. The recovery
bundle holds what the TPM held, under a key derived from an operator
passphrase, in a small JSON file the operator stores off the machine.

For a store with one master key (format version 2) that is the Fernet
master key, encrypted under a key derived with PBKDF2-HMAC-SHA256 (SP
800-132). Version 1, derived with scrypt, is still opened and never written.

For a store with a keystore (format version 3) it is the 256-bit
key-encryption key, wrapped with AES-256 Key Wrap (SP 800-38F) under a key
derived the same way, and a copy of the keystore file as it was at export,
which is already wrapped under that key-encryption key. The bundle alone
restores the store.

A wrong passphrase or an edited bundle fails closed. Neither a key nor the
passphrase is ever logged or put in an error.
"""

import base64
import binascii
import hashlib
import json

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

from . import keystore, rng
from .keys import KeyProviderError, validate_key

FORMAT_VERSION = 2
SCRYPT_VERSION = 1
KEYSTORE_VERSION = 3
KEYSTORE_FIELDS = frozenset({"version", "kdf", "salt", "wrap", "kek", "keystore"})
# A version 3 bundle is a keystore file in base64 and a few short fields.
MAX_BUNDLE_BYTES = 2 * keystore.MAX_BYTES
PBKDF2_NAME = "pbkdf2-hmac-sha256"
PBKDF2_ITERATIONS = 600_000
# Bounds on what a bundle may ask for, so a crafted file costs bounded time.
PBKDF2_MIN_ITERATIONS = 100_000
PBKDF2_MAX_ITERATIONS = 5_000_000
SALT_BYTES = 16
MAXMEM = 64 * 1024 * 1024
MIN_PASSPHRASE = 12


class RecoveryError(KeyProviderError):
    """The bundle could not be made or opened."""


def _pbkdf2(passphrase: bytes, salt: bytes, iterations: int) -> bytes:
    """The Fernet key a passphrase gives under PBKDF2-HMAC-SHA256."""
    key = hashlib.pbkdf2_hmac("sha256", passphrase, salt, iterations, dklen=32)
    return base64.urlsafe_b64encode(key)


def _pbkdf2_raw(passphrase: bytes, salt: bytes, iterations: int) -> bytes:
    """The 32-byte key a passphrase gives, for wrapping a key under it."""
    return hashlib.pbkdf2_hmac("sha256", passphrase, salt, iterations, dklen=32)


def _derive(passphrase: bytes, salt: bytes, iterations: int) -> Fernet:
    return Fernet(_pbkdf2(passphrase, salt, iterations))


def _derive_scrypt(passphrase: bytes, salt: bytes, n: int, r: int, p: int) -> Fernet:
    """The key of a format version 1 bundle. scrypt is not an approved
    algorithm and a FIPS provider refuses it: the bundle is then whole and
    cannot be opened on this machine, which is said as such."""
    try:
        key = hashlib.scrypt(
            passphrase, salt=salt, n=n, r=r, p=p, maxmem=MAXMEM, dklen=32
        )
    except ValueError:
        raise RecoveryError(
            "this recovery bundle is format version 1, derived with scrypt, which "
            "this machine's cryptographic library refuses (a FIPS provider does). "
            "Restore it on a machine without FIPS mode and export a new bundle there."
        ) from None
    return Fernet(base64.urlsafe_b64encode(key))


def _scrypt_kdf(kdf: dict, passphrase: bytes, salt: bytes) -> Fernet:
    n, r, p = kdf["n"], kdf["r"], kdf["p"]
    if kdf["name"] != "scrypt" or not all(type(v) is int for v in (n, r, p)):
        raise ValueError("unsupported kdf")
    if not (2**14 <= n <= 2**17 and n & (n - 1) == 0 and 1 <= r <= 16 and 1 <= p <= 4):
        raise ValueError("kdf parameters out of range")
    if 128 * r * (n + p + 2) > MAXMEM:  # the memory scrypt needs for these
        raise ValueError("kdf parameters past the memory bound")
    return _derive_scrypt(passphrase, salt, n, r, p)


def _pbkdf2_kdf(kdf: dict, passphrase: bytes, salt: bytes) -> Fernet:
    iterations = kdf["iterations"]
    if kdf["name"] != PBKDF2_NAME or type(iterations) is not int:
        raise ValueError("unsupported kdf")
    if not PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS:
        raise ValueError("kdf parameters out of range")
    return _derive(passphrase, salt, iterations)


# The key derivation each format version uses.
_KDFS = {SCRYPT_VERSION: _scrypt_kdf, FORMAT_VERSION: _pbkdf2_kdf}


def check_passphrase(passphrase: bytes) -> bytes:
    if len(passphrase) < MIN_PASSPHRASE:
        raise RecoveryError(
            f"the passphrase must be at least {MIN_PASSPHRASE} characters"
        )
    return passphrase


def wrap(master_key: bytes, passphrase: bytes) -> bytes:
    """Bundle bytes for master_key. Verified to open again before returning."""
    validate_key(master_key)
    check_passphrase(passphrase)
    salt = rng.random_bytes(SALT_BYTES)
    token = rng.fernet_encrypt(_pbkdf2(passphrase, salt, PBKDF2_ITERATIONS), master_key)
    bundle = {
        "version": FORMAT_VERSION,
        "kdf": {"name": PBKDF2_NAME, "iterations": PBKDF2_ITERATIONS},
        "salt": base64.b64encode(salt).decode(),
        "token": token.decode(),
    }
    data = (json.dumps(bundle, sort_keys=True, indent=2) + "\n").encode()
    if unwrap(data, passphrase) != master_key:
        raise RecoveryError("the recovery bundle did not open to the same key")
    return data


def wrap_keystore(kek: bytes, keystore_data: bytes, passphrase: bytes) -> bytes:
    """Bundle bytes for a store with a keystore: its key-encryption key and
    the keystore file. kek must open keystore_data. Verified to open again
    to the same two before returning."""
    check_passphrase(passphrase)
    keystore.load(keystore_data, kek)
    salt = rng.random_bytes(SALT_BYTES)
    wrapping = _pbkdf2_raw(passphrase, salt, PBKDF2_ITERATIONS)
    bundle = {
        "version": KEYSTORE_VERSION,
        "kdf": {"name": PBKDF2_NAME, "iterations": PBKDF2_ITERATIONS},
        "salt": base64.b64encode(salt).decode(),
        "wrap": keystore.WRAP,
        "kek": base64.b64encode(aes_key_wrap(wrapping, kek)).decode(),
        "keystore": base64.b64encode(keystore_data).decode(),
    }
    data = (json.dumps(bundle, sort_keys=True, indent=2) + "\n").encode()
    if unwrap_keystore(data, passphrase) != (kek, keystore_data):
        raise RecoveryError("the recovery bundle did not open to the same keys")
    return data


def _parse_keystore(data: bytes) -> tuple[dict, bytes, bytes, bytes]:
    """(kdf, salt, wrapped KEK, keystore file) of a version 3 bundle, or one
    of the errors _parse raises when it is not one."""
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("too large")
    bundle = json.loads(data)
    if not isinstance(bundle, dict) or set(bundle) != KEYSTORE_FIELDS:
        raise ValueError("fields")
    if type(bundle["version"]) is not int or bundle["version"] != KEYSTORE_VERSION:
        raise ValueError("unknown format version")
    if bundle["wrap"] != keystore.WRAP:
        raise ValueError("unknown wrapping")
    kdf = bundle["kdf"]
    if not isinstance(kdf, dict) or set(kdf) != {"name", "iterations"}:
        raise ValueError("kdf")
    iterations = kdf["iterations"]
    if kdf["name"] != PBKDF2_NAME or type(iterations) is not int:
        raise ValueError("unsupported kdf")
    if not PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS:
        raise ValueError("kdf parameters out of range")
    salt = base64.b64decode(bundle["salt"], validate=True)
    wrapped = base64.b64decode(bundle["kek"], validate=True)
    stored = base64.b64decode(bundle["keystore"], validate=True)
    if len(salt) < SALT_BYTES:
        raise ValueError("salt too short")
    if len(wrapped) != keystore.WRAPPED_BYTES:
        raise ValueError("wrapped key length")
    return kdf, salt, wrapped, stored


def unwrap_keystore(data: bytes, passphrase: bytes) -> tuple[bytes, bytes]:
    """The key-encryption key and the keystore file in a version 3 bundle.
    The keystore is opened with the key before either is returned. Raises
    RecoveryError on any problem."""
    try:
        kdf, salt, wrapped, stored = _parse_keystore(data)
    except _NOT_A_BUNDLE as exc:
        raise RecoveryError(
            f"not a valid recovery bundle ({type(exc).__name__})"
        ) from None
    try:
        kek = aes_key_unwrap(_pbkdf2_raw(passphrase, salt, kdf["iterations"]), wrapped)
    except InvalidUnwrap:
        raise RecoveryError(
            "the passphrase is wrong or the bundle was changed"
        ) from None
    try:
        keystore.load(stored, kek)
    except keystore.KeystoreError:
        raise RecoveryError(
            "the keystore in the bundle does not open with the bundle's key: "
            "the bundle was changed"
        ) from None
    return kek, stored


def _parse(data: bytes) -> tuple[int, dict, bytes, bytes]:
    """(version, kdf, salt, token) of a bundle of a master key. ValueError,
    KeyError, TypeError, AttributeError, binascii.Error or RecursionError
    when it is not one."""
    bundle = json.loads(data)
    version = bundle.get("version") if isinstance(bundle, dict) else None
    if type(version) is not int or version not in _KDFS:
        raise ValueError("unknown format version")
    kdf = bundle["kdf"]
    salt = base64.b64decode(bundle["salt"], validate=True)
    token = bundle["token"].encode("ascii")
    if len(salt) < SALT_BYTES:
        raise ValueError("salt too short")
    return version, kdf, salt, token


_NOT_A_BUNDLE = (
    ValueError, KeyError, TypeError, AttributeError, binascii.Error, RecursionError,
)  # fmt: skip


def format_version(data: bytes) -> int:
    """The format version of a bundle. Raises RecoveryError if it is not one."""
    try:
        if _says_keystore(data):
            _parse_keystore(data)
            return KEYSTORE_VERSION
        return _parse(data)[0]
    except _NOT_A_BUNDLE as exc:
        raise RecoveryError(
            f"not a valid recovery bundle ({type(exc).__name__})"
        ) from None


def _says_keystore(data: bytes) -> bool:
    """True when the file names itself a version 3 bundle. Raises as _parse
    does when it is not JSON."""
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("too large")
    bundle = json.loads(data)
    return (
        isinstance(bundle, dict)
        and type(bundle.get("version")) is int
        and bundle["version"] == KEYSTORE_VERSION
    )


def unwrap(data: bytes, passphrase: bytes) -> bytes:
    """The master key in a bundle of format version 1 or 2. Raises
    RecoveryError on any problem, and for a version 3 bundle, which holds a
    keystore and no master key."""
    try:
        if _says_keystore(data):
            _parse_keystore(data)  # a whole one, or it is not a bundle at all
            raise RecoveryError(
                "this recovery bundle is format version 3: it holds a keystore "
                "and its key-encryption key, not a master key"
            )
        version, kdf, salt, token = _parse(data)
        fernet = _KDFS[version](kdf, passphrase, salt)
    except _NOT_A_BUNDLE as exc:
        raise RecoveryError(
            f"not a valid recovery bundle ({type(exc).__name__})"
        ) from None
    try:
        key = fernet.decrypt(token)
    except (InvalidToken, ValueError):
        raise RecoveryError(
            "the passphrase is wrong or the bundle was changed"
        ) from None
    return validate_key(key)
