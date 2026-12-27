"""Random values for keys, IVs, salts and nonces.

Outside FIPS mode they come from the operating system (os.urandom), as the
`cryptography` library's own do. With `NGARI_FIPS=1` they come from
OpenSSL's random bit generator through Python's ssl module, which FIPS mode
has already checked is restricted to a FIPS provider (fips.py): an approved
generator, where the operating system's is one only on a kernel that is
itself a validated module.

Fernet draws its IV inside the library with no way to supply one, so in
FIPS mode the token is built here from the same primitives, AES-128-CBC and
HMAC-SHA256, with the IV from the approved generator. It is the same token
format, byte for byte: what one builds the other reads.
"""

import base64
import os
import ssl
import time
from collections.abc import Mapping

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FIPS_ENV = "NGARI_FIPS"
_OFF = ("", "0", "false", "no", "off")
FERNET_VERSION = b"\x80"
IV_BYTES = 16


class RandomSourceError(RuntimeError):
    """FIPS mode is on and OpenSSL's generator gave no random bytes."""


def requested(environ: Mapping[str, str]) -> bool:
    """True unless NGARI_FIPS is unset or one of the off values. A value that
    is neither on nor off turns the mode on: a misspelling must not run
    without the check."""
    return environ.get(FIPS_ENV, "").strip().lower() not in _OFF


def _system(count: int) -> bytes:
    """The operating system's generator."""
    return os.urandom(count)


def _openssl(count: int) -> bytes:
    """OpenSSL's generator: the FIPS provider's when that is the one loaded."""
    return ssl.RAND_bytes(count)


def random_bytes(count: int, environ: Mapping[str, str] | None = None) -> bytes:
    """count random bytes: from OpenSSL's generator in FIPS mode, from the
    operating system otherwise. In FIPS mode a generator that fails is an
    error, never a reason to use the other source."""
    if not requested(os.environ if environ is None else environ):
        return _system(count)
    try:
        data = _openssl(count)
    except ssl.SSLError as exc:
        raise RandomSourceError(
            f"OpenSSL's random generator failed in FIPS mode ({exc})"
        ) from None
    if len(data) != count:
        raise RandomSourceError("OpenSSL's random generator returned too few bytes")
    return data


def random_hex(count: int, environ: Mapping[str, str] | None = None) -> str:
    """random_bytes(count) as 2 * count hex digits."""
    return random_bytes(count, environ).hex()


def fernet_key(environ: Mapping[str, str] | None = None) -> bytes:
    """A new Fernet key: 32 random bytes, URL-safe base64."""
    return base64.urlsafe_b64encode(random_bytes(32, environ))


def fernet_token(key: bytes, data: bytes, now: int, iv: bytes) -> bytes:
    """The Fernet token for data under key with this time and IV: version,
    time, IV and AES-128-CBC ciphertext, then HMAC-SHA256 over those."""
    raw = base64.urlsafe_b64decode(key)
    if len(raw) != 32 or len(iv) != IV_BYTES:
        raise ValueError("a Fernet key is 32 bytes and its IV 16")
    signing_key, encryption_key = raw[:16], raw[16:]
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(encryption_key), modes.CBC(iv)).encryptor()
    body = (
        FERNET_VERSION
        + now.to_bytes(8, "big")
        + iv
        + encryptor.update(padded)
        + encryptor.finalize()
    )
    mac = hmac.HMAC(signing_key, hashes.SHA256())
    mac.update(body)
    return base64.urlsafe_b64encode(body + mac.finalize())


def fernet_encrypt(
    key: bytes, data: bytes, environ: Mapping[str, str] | None = None
) -> bytes:
    """A Fernet token for data under key. Outside FIPS mode the library
    builds it; in FIPS mode it is built here with an IV from the approved
    generator."""
    if not requested(os.environ if environ is None else environ):
        return Fernet(key).encrypt(data)
    return fernet_token(key, data, int(time.time()), random_bytes(IV_BYTES, environ))
