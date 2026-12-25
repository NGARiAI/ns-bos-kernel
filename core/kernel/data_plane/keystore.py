"""The keystore: a store's working keys, each wrapped under one
key-encryption key (KEK).

A working key has a purpose (records, state, audit), an id and a state. New
writes use the active key of their purpose; read-only keys stay to open what
they wrote; a retired key is kept, wrapped, and used for nothing. The KEK is
never in this file: the key provider holds it (sealed in a TPM, for one).

Each key is wrapped with AES-256 Key Wrap (SP 800-38F), which refuses a wrong
KEK and a changed wrapping. The file as a whole carries an HMAC-SHA256 under
a key of its own, wrapped like the others, so a purpose, a state or an id
cannot be edited either. An older copy of the file put back in place is
whole and opens: that is caught by comparing the file's SHA-256 with the
audit log, not here.

Nothing here logs, prints or raises with key bytes.
"""

import base64
import binascii
import contextlib
import dataclasses
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

from . import record_cipher, rng, state
from .keys import (
    KEYSTORE_NAME,
    AuditKey,
    KeyProviderError,
    WorkingKeys,
    _sync_directory,
    _write_synced,
    validate_key,
)

VERSION = 1
WRAP = "aes-256-kw"
FILE_NAME = KEYSTORE_NAME
KEK_BYTES = 32
KEY_BYTES = 32
WRAPPED_BYTES = KEY_BYTES + 8
PURPOSES = ("records", "state", "audit")
ACTIVE, READ_ONLY, RETIRED = "active", "read-only", "retired"
STATES = (ACTIVE, READ_ONLY, RETIRED)
MIGRATED, GENERATED = "migrated", "generated"
ORIGINS = (MIGRATED, GENERATED)
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# Bounds on what is read, so a crafted file costs bounded time and memory.
MAX_BYTES = 1024 * 1024
MAX_KEYS = 1024
FIELDS = frozenset({"version", "wrap", "serial", "changed", "keys", "mac_key", "mac"})
KEY_FIELDS = frozenset(
    {"id", "purpose", "state", "created", "origin", "algorithm", "wrapped"}
)
# The one algorithm a key is used with, by purpose. A key made from a
# store's master key is used as that key was, with Fernet; a records key
# made since is an AES-256 key.
HMAC_SHA256 = "hmac-sha256"
ALGORITHMS = {
    "records": (record_cipher.FERNET, record_cipher.AES_256_GCM),
    "state": (record_cipher.FERNET, record_cipher.AES_256_GCM),
    "audit": (HMAC_SHA256,),
}
NEW_KEY_ALGORITHM = {
    "records": record_cipher.AES_256_GCM,
    "state": record_cipher.AES_256_GCM,
    "audit": HMAC_SHA256,
}
_ID = re.compile(r"[0-9a-f]{32}\Z")
_MAC = re.compile(r"[0-9a-f]{64}\Z")


class KeystoreError(KeyProviderError):
    """The keystore could not be made, read or opened."""


@dataclass(frozen=True)
class Key:
    """One working key. secret is its 32 bytes and never shown."""

    id: str
    purpose: str
    state: str
    created: str
    origin: str
    algorithm: str
    secret: bytes = field(repr=False)

    def fernet_key(self) -> bytes:
        """The key in the form Fernet takes."""
        return base64.urlsafe_b64encode(self.secret)

    def record_key(self) -> record_cipher.RecordKey:
        """A records key or a state key as its cipher takes it: the Fernet
        key, or the 32 bytes of an AES-256 key, with its id and algorithm."""
        secret = (
            self.fernet_key() if self.algorithm == record_cipher.FERNET else self.secret
        )
        return record_cipher.RecordKey(secret, self.id, self.algorithm)


@dataclass(frozen=True)
class Keystore:
    """An opened keystore. serial counts its changes, from 1."""

    serial: int
    changed: str
    keys: tuple[Key, ...]
    mac_key: bytes = field(repr=False)

    def active(self, purpose: str) -> Key:
        """The key new writes of this purpose use."""
        (key,) = (k for k in self.keys if k.purpose == purpose and k.state == ACTIVE)
        return key

    def readable(self, purpose: str) -> tuple[Key, ...]:
        """The keys that open what was written for this purpose: the active
        one first, then the read-only ones, newest first. Retired keys are
        not among them."""
        older = [k for k in self.keys if k.purpose == purpose and k.state == READ_ONLY]
        return (self.active(purpose), *reversed(older))


def _now(now: datetime | None) -> str:
    return (now or datetime.now(timezone.utc)).strftime(TIME_FORMAT)


def new_kek() -> bytes:
    """A new key-encryption key, from the approved generator in FIPS mode."""
    return rng.random_bytes(KEK_BYTES)


def new_secret() -> bytes:
    return rng.random_bytes(KEY_BYTES)


def new_id() -> str:
    """A key id: 16 random bytes in hex. It names a key and protects nothing."""
    return rng.random_bytes(16).hex()


def make_key(
    purpose: str,
    secret: bytes | None = None,
    *,
    origin: str = GENERATED,
    key_id: str | None = None,
    algorithm: str | None = None,
    now: datetime | None = None,
) -> Key:
    """An active key for purpose: the secret given, or a new random one,
    for the algorithm given or the one new keys of that purpose get."""
    key = Key(
        id=new_id() if key_id is None else key_id,
        purpose=purpose,
        state=ACTIVE,
        created=_now(now),
        origin=origin,
        algorithm=algorithm or NEW_KEY_ALGORITHM.get(purpose, ""),
        secret=new_secret() if secret is None else secret,
    )
    _check_key(key)
    return key


def create(keys, *, now: datetime | None = None) -> Keystore:
    """A first keystore (serial 1) of these keys, with a new MAC key."""
    store = Keystore(
        serial=1, changed=_now(now), keys=tuple(keys), mac_key=new_secret()
    )
    _check(store)
    return store


def from_master(master_key: bytes, *, now: datetime | None = None) -> Keystore:
    """The first keystore of a store that ran on one master key: that key
    as the records key, and the audit MAC key and the state key it derived,
    each now a key of its own. The state key keeps the id already written
    beside encrypted state. Nothing on disk has to change for these keys to
    open it."""
    validate_key(master_key)
    return create(
        [
            make_key(
                "records",
                base64.urlsafe_b64decode(master_key),
                origin=MIGRATED,
                algorithm=record_cipher.FERNET,
                now=now,
            ),
            make_key(
                "state",
                base64.urlsafe_b64decode(state.state_key(master_key)),
                origin=MIGRATED,
                key_id=state.state_key_id(master_key),
                algorithm=record_cipher.FERNET,
                now=now,
            ),
            make_key("audit", state.audit_key(master_key), origin=MIGRATED, now=now),
        ],
        now=now,
    )


def rotated(store: Keystore, purpose: str, *, now: datetime | None = None) -> Keystore:
    """The keystore after a rotation of purpose: a new random key is the
    active one, and the key that was active stays, read-only, to open what
    it wrote. No key is removed and no other key changes. The serial goes
    up by one."""
    if purpose not in PURPOSES:
        raise KeystoreError(f"unknown key purpose {purpose!r}")
    was = store.active(purpose)
    keys = tuple(
        dataclasses.replace(k, state=READ_ONLY) if k is was else k for k in store.keys
    )
    changed = dataclasses.replace(
        store,
        serial=store.serial + 1,
        changed=_now(now),
        keys=(*keys, make_key(purpose, now=now)),
    )
    _check(changed)
    return changed


def _key(store: Keystore, key_id: str) -> Key:
    for key in store.keys:
        if key.id == key_id:
            return key
    raise KeystoreError(f"the keystore holds no key {key_id}")


def retired(store: Keystore, key_id: str, *, now: datetime | None = None) -> Keystore:
    """The keystore with a read-only key marked retired: kept, wrapped, and
    used for nothing. The active key of a purpose cannot be retired, and
    neither can an audit key: the entries it signed are checked with it for
    as long as the log is."""
    key = _key(store, key_id)
    if key.state == ACTIVE:
        raise KeystoreError(
            f"key {key_id} is the active {key.purpose} key; rotate first, so "
            "another key takes its place"
        )
    if key.state == RETIRED:
        raise KeystoreError(f"key {key_id} is retired already")
    if key.purpose == "audit":
        raise KeystoreError(
            f"key {key_id} is an audit key: the entries it signed are checked "
            "with it, so it is never retired"
        )
    return dataclasses.replace(
        store,
        serial=store.serial + 1,
        changed=_now(now),
        keys=tuple(
            dataclasses.replace(k, state=RETIRED) if k is key else k for k in store.keys
        ),
    )


def without(store: Keystore, key_id: str, *, now: datetime | None = None) -> Keystore:
    """The keystore with a retired key removed. Only a retired key can be:
    one still in use is retired first, which checks that nothing needs it."""
    key = _key(store, key_id)
    if key.state != RETIRED:
        raise KeystoreError(
            f"key {key_id} is {key.state}, not retired; only a retired key can "
            "be destroyed"
        )
    return dataclasses.replace(
        store,
        serial=store.serial + 1,
        changed=_now(now),
        keys=tuple(k for k in store.keys if k is not key),
    )


def rewrapped(store: Keystore, *, now: datetime | None = None) -> Keystore:
    """The keystore as it is written under another key-encryption key: the
    same keys, and the serial up by one, since the file changes."""
    return dataclasses.replace(store, serial=store.serial + 1, changed=_now(now))


def is_rotation_of(old: Keystore, new: Keystore, purpose: str) -> bool:
    """Whether new, a keystore that opened, is old after one rotation of
    purpose: every key of old with the same bytes, id and purpose, the one
    that was active now read-only and the others in the state they had,
    and one key more."""
    if new.serial != old.serial + 1 or len(new.keys) != len(old.keys) + 1:
        return False
    after = {k.id: k for k in new.keys}
    for key in old.keys:
        kept = after.pop(key.id, None)
        if kept is None or kept.purpose != key.purpose:
            return False
        if not hmac.compare_digest(kept.secret, key.secret):
            return False
        was_active = key.purpose == purpose and key.state == ACTIVE
        if kept.state != (READ_ONLY if was_active else key.state):
            return False
    # One key is left, the one added. A keystore has exactly one active key
    # for each purpose, so with the old one read-only it is the active one.
    return True


def working_keys(store: Keystore) -> WorkingKeys:
    """The keys the data plane works with, out of an opened keystore."""
    return WorkingKeys(
        records=tuple(k.record_key() for k in store.readable("records")),
        audit=AuditKey(
            store.active("audit").secret,
            store.active("audit").id,
            # In the order they were made: an entry may be under the key of
            # the entry before it or a later one, never an earlier one.
            ((k.id, k.secret) for k in store.keys if k.purpose == "audit"),
        ),
        state=store.active("state").record_key(),
        state_id=store.active("state").id,
        state_older=tuple((k.id, k.record_key()) for k in store.readable("state")[1:]),
    )


def _check_key(key: Key) -> None:
    problem = None
    if not isinstance(key.id, str) or not _ID.match(key.id):
        problem = "a key id is not 32 hex characters"
    elif key.purpose not in PURPOSES:
        problem = "a key has an unknown purpose"
    elif key.state not in STATES:
        problem = "a key has an unknown state"
    elif key.origin not in ORIGINS:
        problem = "a key has an unknown origin"
    elif key.algorithm not in ALGORITHMS[key.purpose]:
        problem = f"a {key.purpose} key has an algorithm it is not used with"
    elif not _is_time(key.created):
        problem = "a key's creation time is not a UTC time"
    elif not isinstance(key.secret, bytes) or len(key.secret) != KEY_BYTES:
        problem = f"a key is not {KEY_BYTES} bytes"
    if problem:
        raise KeystoreError(f"not a valid keystore: {problem}")


def _is_time(text) -> bool:
    if not isinstance(text, str):
        return False
    try:
        parsed = datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return parsed.strftime(TIME_FORMAT) == text


def _check(store: Keystore) -> None:
    """What every keystore holds: valid keys with ids of their own, and
    exactly one active key for each purpose."""
    problem = None
    if type(store.serial) is not int or store.serial < 1:
        problem = "the serial is not a whole number of 1 or more"
    elif not _is_time(store.changed):
        problem = "the time of the last change is not a UTC time"
    elif len(store.keys) > MAX_KEYS:
        problem = f"more than {MAX_KEYS} keys"
    elif not isinstance(store.mac_key, bytes) or len(store.mac_key) != KEY_BYTES:
        problem = f"the MAC key is not {KEY_BYTES} bytes"
    if problem:
        raise KeystoreError(f"not a valid keystore: {problem}")
    for key in store.keys:
        _check_key(key)
    if len({k.id for k in store.keys}) != len(store.keys):
        raise KeystoreError("not a valid keystore: two keys share an id")
    for purpose in PURPOSES:
        active = sum(
            1 for k in store.keys if k.purpose == purpose and k.state == ACTIVE
        )
        if active != 1:
            raise KeystoreError(
                f"not a valid keystore: {active} active {purpose} keys, where "
                "there must be one"
            )


def _check_kek(kek: bytes) -> None:
    if not isinstance(kek, bytes) or len(kek) != KEK_BYTES:
        raise KeystoreError(f"the key-encryption key must be {KEK_BYTES} bytes")


def _canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _mac(mac_key: bytes, body: dict) -> str:
    unsigned = {k: v for k, v in body.items() if k != "mac"}
    return hmac.new(mac_key, _canonical(unsigned), hashlib.sha256).hexdigest()


def dump(store: Keystore, kek: bytes) -> bytes:
    """The file for this keystore under kek. The same keystore and KEK give
    the same bytes. Opened again and compared before it is returned."""
    _check_kek(kek)
    _check(store)
    body = {
        "version": VERSION,
        "wrap": WRAP,
        "serial": store.serial,
        "changed": store.changed,
        "keys": [
            {
                "id": k.id,
                "purpose": k.purpose,
                "state": k.state,
                "created": k.created,
                "origin": k.origin,
                "algorithm": k.algorithm,
                "wrapped": base64.b64encode(aes_key_wrap(kek, k.secret)).decode(),
            }
            for k in store.keys
        ],
        "mac_key": base64.b64encode(aes_key_wrap(kek, store.mac_key)).decode(),
    }
    body["mac"] = _mac(store.mac_key, body)
    data = (json.dumps(body, sort_keys=True, indent=2) + "\n").encode()
    if load(data, kek) != store:
        raise KeystoreError("the keystore did not open to the same keys")
    return data


def _parse(data: bytes) -> dict:
    """The file's fields, checked for shape. Raises KeystoreError naming
    the kind of problem only."""
    try:
        if not isinstance(data, bytes) or len(data) > MAX_BYTES:
            raise ValueError("too large")
        body = json.loads(data)
        if not isinstance(body, dict) or set(body) != FIELDS:
            raise ValueError("fields")
        if type(body["version"]) is not int or body["version"] != VERSION:
            raise ValueError("unknown format version")
        if body["wrap"] != WRAP:
            raise ValueError("unknown wrapping")
        if not isinstance(body["mac"], str) or not _MAC.match(body["mac"]):
            raise ValueError("mac")
        keys = body["keys"]
        if not isinstance(keys, list) or len(keys) > MAX_KEYS:
            raise ValueError("keys")
        for key in keys:
            if not isinstance(key, dict) or set(key) != KEY_FIELDS:
                raise ValueError("key fields")
            _wrapped(key["wrapped"])
        _wrapped(body["mac_key"])
    except (ValueError, TypeError, binascii.Error, RecursionError) as exc:
        raise KeystoreError(f"not a valid keystore ({type(exc).__name__})") from None
    return body


def _wrapped(text) -> bytes:
    if not isinstance(text, str):
        raise TypeError("wrapped key")
    raw = base64.b64decode(text, validate=True)
    if len(raw) != WRAPPED_BYTES:
        raise ValueError("wrapped key length")
    return raw


def load(data: bytes, kek: bytes) -> Keystore:
    """Open a keystore file with kek. Raises KeystoreError when the file is
    not a keystore, when kek is not its KEK, or when anything in it was
    changed after it was written."""
    _check_kek(kek)
    body = _parse(data)
    try:
        mac_key = aes_key_unwrap(kek, _wrapped(body["mac_key"]))
    except InvalidUnwrap:
        raise KeystoreError(
            "the key-encryption key does not open this keystore"
        ) from None
    if not hmac.compare_digest(_mac(mac_key, body), body["mac"]):
        raise KeystoreError("the keystore was changed after it was written")
    keys = []
    for entry in body["keys"]:
        try:
            secret = aes_key_unwrap(kek, _wrapped(entry["wrapped"]))
        except InvalidUnwrap:
            raise KeystoreError(
                "the keystore was changed after it was written"
            ) from None
        keys.append(
            Key(
                id=entry["id"],
                purpose=entry["purpose"],
                state=entry["state"],
                created=entry["created"],
                origin=entry["origin"],
                algorithm=entry["algorithm"],
                secret=secret,
            )
        )
    store = Keystore(
        serial=body["serial"],
        changed=body["changed"],
        keys=tuple(keys),
        mac_key=mac_key,
    )
    _check(store)
    return store


def digest(data: bytes) -> str:
    """The SHA-256 of a keystore file, as the audit log records it."""
    return hashlib.sha256(data).hexdigest()


def summary(data: bytes) -> dict:
    """What a keystore file says without its KEK: the serial, the time of
    the last change and each key's id, purpose, state, creation time and
    origin. Read, not proven: only load() checks the file."""
    body = _parse(data)
    return {
        "serial": body["serial"],
        "changed": body["changed"],
        "sha256": digest(data),
        "keys": [
            {
                k: entry[k]
                for k in ("id", "purpose", "state", "created", "origin", "algorithm")
            }
            for entry in body["keys"]
        ],
    }


# Locked by whatever changes the files in the keys directory.
LOCK_NAME = ".lock"
# The name a new key-encryption key is held under, beside the one in use,
# from the moment it is made until the keystore wrapped under it is in place.
NEXT_SUFFIX = ".next"


def read_regular(path: Path, limit: int) -> bytes:
    """Up to limit + 1 bytes of the regular file at path that this user owns.
    It is opened without waiting and without following a link, and looked at
    once open, so a FIFO, a device, a link or another user's file put under
    the name is refused and never waited on. Raises OSError."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if found.st_uid != os.geteuid():
            raise OSError(
                errno.EPERM, "not owned by the user running the kernel", str(path)
            )
        return f.read(limit + 1)


def opened_by(data: bytes, kek: bytes) -> bool:
    """Whether kek is the key-encryption key of this keystore file."""
    try:
        load(data, kek)
    except KeystoreError:
        return False
    return True


def keep_aside(path: Path, kind: str) -> Path:
    """Rename path to a name of its own beside it, never over another file,
    and return that name. Nothing is deleted."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(100):
        target = path.with_name(f"{path.name}.{kind}-{stamp}" + (f".{n}" if n else ""))
        if not os.path.lexists(target):
            os.rename(path, target)
            _sync_directory(path.parent)
            return target
    raise KeystoreError(f"cannot find a free name to keep {path} under")


class KeystoreHolder:
    """What every key provider that keeps a keystore does the same way:
    reading the file, opening it with the key-encryption key, replacing it,
    and the lock of the keys directory. A provider sets keys_dir and
    keystore_file, and gives kek_file, the file it holds the
    key-encryption key through (a sealed blob, a salt), kek_from(path),
    the key such a file gives, and fresh(), a new provider of the same
    store that has read nothing yet.

    A new key-encryption key takes the place of the old one in two steps
    that a crash can fall between: the keystore wrapped under it, and the
    file that holds it. So the new key's file is first written beside the
    old one under another name, the keystore is replaced, and only then is
    the file given its name. kek() returns whichever of the two opens the
    keystore in place, and settle_kek() finishes what a run cut short left,
    so that the store starts at every point in between."""

    keys_dir: Path
    keystore_file: Path
    # The SHA-256 and the serial of the keystore file the working keys came
    # from, once one was opened: what the data plane compares with the
    # audit log.
    keystore_sha256: str | None = None
    keystore_serial: int | None = None
    # When the active key of each purpose was made, for deciding its age.
    keystore_active: dict | None = None

    kek_file: Path

    def kek_from(self, path: Path) -> bytes:
        raise NotImplementedError

    def fresh(self) -> "KeystoreHolder":
        raise NotImplementedError

    def next_kek_file(self) -> Path:
        return self.kek_file.with_name(self.kek_file.name + NEXT_SUFFIX)

    def kek(self) -> bytes:
        """The key-encryption key of the keystore in place: the one held in
        kek_file, or, while a change of it is half made, the new one beside
        it when that is the one the keystore opens with."""
        pending = self.next_kek_file()
        if not pending.exists():
            return self.kek_from(self.kek_file)
        data = self.read_keystore()
        try:
            current = self.kek_from(self.kek_file)
        except KeyProviderError:
            current = None
        if current is not None and opened_by(data, current):
            return current
        new = self.kek_from(pending)
        if current is None or opened_by(data, new):
            return new
        return current

    def settle_kek(self) -> str | None:
        """Finish a change of the key-encryption key that was cut short, and
        say what was done; None when none is pending. The new key's file
        takes the name of the old one when the keystore in place opens with
        it, and is set aside when the change never reached the keystore.
        The file it replaces is kept under another name. The caller holds
        the lock of the keys directory."""
        pending = self.next_kek_file()
        if not pending.exists():
            return None
        data = self.read_keystore()
        try:
            in_use = opened_by(data, self.kek_from(self.kek_file))
        except KeyProviderError:
            in_use = False
        if in_use:
            kept = keep_aside(pending, "unused")
            return (
                "a change of the key-encryption key that never reached the "
                f"keystore was set aside as {kept.name}"
            )
        if not opened_by(data, self.kek_from(pending)):
            raise KeystoreError(
                f"neither {self.kek_file.name} nor {pending.name} gives a key that "
                f"opens {self.keystore_file}"
            )
        note = "a change of the key-encryption key that was cut short was finished"
        if self.kek_file.exists():
            kept = keep_aside(self.kek_file, "replaced")
            note += f"; the file it replaces is kept as {kept.name}"
        os.replace(pending, self.kek_file)
        _sync_directory(self.keys_dir)
        return note

    def has_keystore(self) -> bool:
        """True when the store's working keys are in a keystore. Decided by
        that one file: it is put in place last, in a single step."""
        return self.keystore_file.exists()

    def read_keystore(self) -> bytes:
        """The keystore file's bytes, at most what a keystore may be."""
        try:
            return read_regular(self.keystore_file, MAX_BYTES)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot read {self.keystore_file}: {exc.strerror}"
            ) from None

    def open_keystore(self) -> Keystore:
        """The keystore, opened with the key-encryption key this TPM
        unseals. Fails closed: a keystore that does not open is never
        replaced and no key is made in its place."""
        data = self.read_keystore()
        opened = load(data, self.kek())
        self.note_keystore(opened, digest(data))
        return opened

    def holds(self, data: bytes) -> bool:
        """Whether the keystore file in place is exactly data. After a step
        that failed, this and not the error says whether the change landed:
        a rename can be done and the sync after it fail."""
        try:
            return self.has_keystore() and self.read_keystore() == data
        except KeyProviderError:
            return False

    def note_keystore(self, opened: Keystore, sha256: str) -> None:
        """Take opened, whose file has this SHA-256, as the keystore the
        keys in use came from."""
        self.keystore_sha256 = sha256
        self.keystore_serial = opened.serial
        self.keystore_active = {p: opened.active(p).created for p in PURPOSES}

    def replace_keystore(self, data: bytes) -> None:
        """Put data in place of the keystore file in a single rename,
        synced before and after: a reader sees the old file or the new one,
        whole, and a crash leaves one of the two."""
        tmp = self.keystore_file.with_name(
            f".{self.keystore_file.name}.{os.getpid()}.{rng.random_hex(4)}.new"
        )
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            _write_synced(fd, data)
            os.replace(tmp, self.keystore_file)
            _sync_directory(self.keys_dir)
        except OSError as exc:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise KeyProviderError(
                f"cannot write {self.keystore_file}: {exc.strerror}"
            ) from None

    @contextlib.contextmanager
    def change_lock(self, *, wait: bool = True):
        """The lock of the keys directory, for a store with a keystore. A
        command that changes the keystore holds it from its record in the
        audit log to the file in place; a start holds it while it opens the
        keystore and compares it with that log, so it never sees one
        without the other. With wait False, KeyProviderError when another
        process holds it. The lock goes with the process."""
        if not self.has_keystore():
            yield
            return
        try:
            fd = os.open(self.keys_dir / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot lock {self.keys_dir}: {exc.strerror}"
            ) from None
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            except BlockingIOError:
                raise KeyProviderError(
                    "another key command is running on this store"
                ) from None
            yield
        finally:
            os.close(fd)
