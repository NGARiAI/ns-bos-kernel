"""How a stored record is encrypted, and under which key.

A record is one of two things on disk. A Fernet token (AES-128-CBC with
HMAC-SHA256), which is what a store with one master key writes and what
every record written before a keystore's first rotation is. Or a record in
the format below, AES-256-GCM (SP 800-38D), which is what a keystore's
records keys made by a rotation write:

    "NGA1" | key id (16 bytes) | nonce (12 bytes) | ciphertext and tag

The key id names the records key, so a record is opened with that key and
no other is tried. The tag covers the header and the record's name as well
as the ciphertext: a record renamed to stand in for another, or given
another key's id, does not open. The nonce is 12 random bytes, from the
approved generator in FIPS mode; with random nonces one key should encrypt
no more than 2^32 records (SP 800-38D section 8.3), far more than an edge
store writes between rotations.

A Fernet record is read for as long as its key is kept. Nothing here logs,
prints or raises with key bytes or plaintext.
"""

from collections.abc import Sequence

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import rng

FERNET = "fernet"
AES_256_GCM = "aes-256-gcm"
MAGIC = b"NGA1"
KEY_ID_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
HEADER_BYTES = len(MAGIC) + KEY_ID_BYTES + NONCE_BYTES
LABEL = b"ngari-record-v1"


class RecordKey(bytes):
    """A records key as the cipher takes it: the Fernet key, or the 32
    bytes of an AES-256 key, with the id the keystore gives it and the one
    algorithm it is used with. A key is never used with both. Never shown."""

    id: str | None
    algorithm: str

    def __new__(cls, secret: bytes, key_id: str | None = None, algorithm: str = FERNET):
        self = super().__new__(cls, secret)
        self.id = key_id
        self.algorithm = algorithm
        return self

    def __repr__(self) -> str:
        return f"RecordKey(id={self.id!r}, algorithm={self.algorithm!r})"

    __str__ = __repr__


def _algorithm(key: bytes) -> str:
    return getattr(key, "algorithm", FERNET)


def _aad(label: bytes, prefix: bytes, name: str) -> bytes:
    """What the tag covers beside the ciphertext: a label that says what
    kind of thing was sealed, the marker and key id as they are in the
    record, and the record's name."""
    return label + b"\0" + prefix + b"\0" + name.encode("utf-8")


def seal(
    key: bytes, key_id: str, name: str, data: bytes, label: bytes = LABEL
) -> bytes:
    """data as an AES-256-GCM record named name, under the key with this
    id. label keeps what is sealed for one use from opening as another."""
    if len(key) != 32:
        raise ValueError("an AES-256 key is 32 bytes")
    prefix = MAGIC + bytes.fromhex(key_id)
    if len(prefix) != len(MAGIC) + KEY_ID_BYTES:
        raise ValueError("a key id is 16 bytes in hex")
    nonce = rng.random_bytes(NONCE_BYTES)
    aad = _aad(label, prefix, name)
    return prefix + nonce + AESGCM(bytes(key)).encrypt(nonce, data, aad)


def key_id_of(blob: bytes) -> str | None:
    """The id of the key an AES-256-GCM record is under; None for anything
    else, a Fernet token among it."""
    if len(blob) < HEADER_BYTES + TAG_BYTES or blob[: len(MAGIC)] != MAGIC:
        return None
    return blob[len(MAGIC) : len(MAGIC) + KEY_ID_BYTES].hex()


def unseal(key: bytes, name: str, blob: bytes, label: bytes = LABEL) -> bytes:
    """The plaintext of an AES-256-GCM record named name. Raises
    InvalidToken, the error a Fernet record raises too, when the key, the
    name, the label, the header or the ciphertext is not what was sealed."""
    if key_id_of(blob) is None:
        raise InvalidToken
    prefix = blob[: len(MAGIC) + KEY_ID_BYTES]
    nonce = blob[len(prefix) : HEADER_BYTES]
    try:
        aad = _aad(label, prefix, name)
        return AESGCM(bytes(key)).decrypt(nonce, blob[HEADER_BYTES:], aad)
    except InvalidTag:
        raise InvalidToken from None


class RecordCipher:
    """Encrypts a record under the first of a store's records keys and
    opens one under any of them. An AES-256-GCM record is opened with the
    key it names; a Fernet token names none, so each Fernet key is tried."""

    def __init__(self, keys: Sequence[bytes]):
        if not keys:
            raise ValueError("a store has at least one records key")
        self._active = keys[0]
        self._fernets = [Fernet(bytes(k)) for k in keys if _algorithm(k) == FERNET]
        self._aes = {k.id: bytes(k) for k in keys if _algorithm(k) == AES_256_GCM}
        self.algorithm = _algorithm(self._active)
        self.key_id = getattr(self._active, "id", None)

    def __repr__(self) -> str:
        return f"RecordCipher(key_id={self.key_id!r}, algorithm={self.algorithm!r})"

    def encrypt(self, name: str, data: bytes) -> bytes:
        if self.algorithm == AES_256_GCM:
            return seal(self._active, self.key_id, name, data)
        return rng.fernet_encrypt(bytes(self._active), data)

    def decrypt(self, name: str, blob: bytes) -> bytes:
        """The plaintext of a stored record. Raises InvalidToken when no
        key of this cipher opens it as the record of that name."""
        key_id = key_id_of(blob)
        if key_id is not None:
            key = self._aes.get(key_id)
            if key is None:
                raise InvalidToken
            return unseal(key, name, blob)
        for fernet in self._fernets:
            try:
                return fernet.decrypt(blob)
            except InvalidToken:
                continue
        raise InvalidToken
