"""The keys a store with one master key derives from it, and the cipher
for agent state kept outside the data plane (agent registry, tasks,
messages).

With one master key, the audit MAC key and the state key are derived from
it, so whatever holds the master key (a file, a TPM) holds these too, and a
recovery bundle of the master key covers them with no new custody path. A
store with a keystore holds each of them as a key of its own and derives
nothing.

Nothing here keeps, prints or logs the master key."""

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import record_cipher, rng

# HKDF info strings. Each derivation from the master key has its own, so the
# state key, the audit MAC key and the data plane's own Fernet key never meet.
AUDIT_INFO = b"ngari-audit-v1"
STATE_INFO = b"ngari-state-v1"
STATE_ID_INFO = b"ngari-key-id-v1"
# What an AES-256-GCM token of agent state is sealed as: not a record.
STATE_LABEL = b"ngari-state-v1"


def _algorithm(key: bytes) -> str:
    return getattr(key, "algorithm", record_cipher.FERNET)


def _derive(master_key: bytes, info: bytes, length: int) -> bytes:
    raw = base64.urlsafe_b64decode(master_key)
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(
        raw
    )


def audit_key(master_key: bytes) -> bytes:
    """The audit MAC key of a store with one master key: HKDF-SHA256 of the
    raw master key, info ngari-audit-v1. Separate from the encryption keys
    inside Fernet."""
    return _derive(master_key, AUDIT_INFO, 32)


def state_key(master_key: bytes) -> bytes:
    """The Fernet key agent state is encrypted under, for one master key."""
    return base64.urlsafe_b64encode(_derive(master_key, STATE_INFO, 32))


def state_key_id(master_key: bytes) -> str:
    """The id written beside encrypted state (16 derived bytes in hex), so
    state written under another key is recognised before anything tries to
    open it."""
    return _derive(master_key, STATE_ID_INFO, 16).hex()


class StateCipher:
    """Encrypts agent state under the state key. key_id names that key in
    every file it writes, and a file is opened with the key its id names:
    the state key in use, or an older one kept to read what it wrote.

    A key is used with one algorithm. Under a Fernet key the token is a
    Fernet token. Under an AES-256 key, which is what a keystore's state
    keys made by a rotation are, it is an AES-256-GCM record in urlsafe
    base64 whose tag also covers the name of the file it was sealed for,
    so state copied from one file into another does not open there."""

    # Says that encrypt and decrypt take the name of the state file.
    binds_names = True

    def __init__(self, master_key: bytes):
        self._use(state_key(master_key), state_key_id(master_key), ())

    @classmethod
    def of(cls, key: bytes, key_id: str, older=()) -> "StateCipher":
        """The cipher for a state key given as it is, with its id: nothing
        is derived. older holds (id, key) for each key that only reads."""
        cipher = cls.__new__(cls)
        cipher._use(key, key_id, older)
        return cipher

    def _use(self, key: bytes, key_id: str, older) -> None:
        """Take key, with its id, as the one new state is sealed under, and
        older to read with. The keys that read come first and the key in
        use after, as one pair, so a save on another thread takes the old
        pair or the new one and never the key of one and the id of the
        other."""
        keys = dict(older)
        keys[key_id] = key
        self._keys = keys
        self.key_ids = frozenset(keys)
        self._now = (key_id, key)

    @property
    def key_id(self) -> str:
        return self._now[0]

    @property
    def algorithm(self) -> str:
        return _algorithm(self._now[1])

    def seal(self, data: bytes, name: str = "") -> tuple[str, str]:
        """(key id, token) for data sealed for the state file called name,
        both taken from the key in use at one moment."""
        key_id, key = self._now
        return key_id, self._encrypt_with(key_id, key, data, name)

    def opens(self, key_id: str) -> bool:
        """Whether a file that names this key id is one this cipher reads."""
        return key_id in self._keys

    def encrypt(self, data: bytes, name: str = "") -> str:
        """The token for data, sealed for the state file called name."""
        return self.seal(data, name)[1]

    @staticmethod
    def _encrypt_with(key_id: str, key: bytes, data: bytes, name: str) -> str:
        if _algorithm(key) == record_cipher.AES_256_GCM:
            sealed = record_cipher.seal(key, key_id, name, data, STATE_LABEL)
            return base64.urlsafe_b64encode(sealed).decode("ascii")
        return rng.fernet_encrypt(bytes(key), data).decode("ascii")

    def decrypt(self, token: str, key_id: str | None = None, name: str = "") -> bytes:
        """Decrypt token under the key key_id names (the one in use when it
        is not given), as the state of the file called name. Raises
        cryptography.fernet.InvalidToken if it is damaged or was sealed for
        another file, and KeyError for a key id this cipher does not read."""
        key = self._keys[self.key_id if key_id is None else key_id]
        if _algorithm(key) != record_cipher.AES_256_GCM:
            return Fernet(bytes(key)).decrypt(token)
        try:
            sealed = base64.urlsafe_b64decode(token)
        except (ValueError, TypeError):
            raise InvalidToken from None
        return record_cipher.unseal(key, name, sealed, STATE_LABEL)

    def __repr__(self) -> str:
        return f"StateCipher(key_id={self.key_id})"
