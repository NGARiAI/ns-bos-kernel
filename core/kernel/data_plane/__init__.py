"""
NS-BOS Kernel - Sovereign Data Plane
Encrypted local storage, audit logging, and data sovereignty enforcement.
Zero external telemetry.
"""

import collections
import contextlib
import dataclasses
import errno
import fcntl
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import shutil
import stat
import struct
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from . import audit_reader, command_entries, fips, keystore
from . import checkpoint as checkpoints
from .keys import (
    PROVIDER_ENV,
    FileKeyProvider,
    KeyNotProvisionedError,
    KeyProvider,
    KeyProviderError,
    _sync_directory,
    _write_synced,
    make_private_dir,
    provider_from_env,
    publish_new_file,
)
from .record_cipher import AES_256_GCM, FERNET, RecordCipher
from .redact import redact, redact_values
from .state import AUDIT_INFO, StateCipher, audit_key

# The HKDF info string of the audit MAC key, under the name callers know.
AUDIT_KEY_INFO = AUDIT_INFO
# The entries that say which keystore file the store runs on: one written
# before a keystore is put in place, and one when an administrator accepts
# the file that is there. Each holds the file's SHA-256.
KEYSTORE_CHANGE = "keystore_change"
KEYSTORE_ACCEPTED = "keystore_accepted"
KEYSTORE_ACTIONS = (KEYSTORE_CHANGE, KEYSTORE_ACCEPTED)
# A change of a keystore is recorded twice: before the file is replaced,
# with the SHA-256 of the file before and after, and once it is in place.
# Until the second record either file is one a start takes; after it, only
# the one named. These are the reasons of that second record: the change
# was made, or it never was and the file before it is the one in place.
COMPLETED = "completed"
NOT_COMPLETED = "not completed"
ACCEPT_KEYSTORE = "python -m core.kernel keys accept-keystore"

__all__ = [
    "APPENDS_FAILED",
    "GENESIS_HASH",
    "AuditEntry",
    "FileKeyProvider",
    "KeyProvider",
    "KeyProviderError",
    "SovereignDataPlane",
    "append_audit",
    "audit_anchor",
    "audit_failures",
    "audit_key",
    "check_audit_chain",
    "scan_audit_chain",
]

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64
# key_provider is written by every data plane start, so it always carries a
# MAC: a log with an unkeyed one was rewritten, or predates keyed entries and
# was edited. legacy_history is written by `audit adopt-legacy`: a keyed entry
# that vouches for the entries written before the log had a key (v0.1.0
# history). Without it, unkeyed history does not verify: anyone who can write
# the file could strip every MAC, drop the keyed entries and rewrite the rest.
LEGACY_HISTORY = "legacy_history"
# Written into the log once it can be written again: how many entries could
# not be appended, and between which times.
APPENDS_FAILED = "audit_appends_failed"
# command_entries_keyed is written by a start that finds no such entry under
# the store's audit keys: from it on, a pin, card check, role change or
# reactivation with no MAC counts for nothing (command_entries.py).
COMMAND_ENTRIES_KEYED = "command_entries_keyed"
ALWAYS_KEYED = frozenset(
    {"key_provider", LEGACY_HISTORY, APPENDS_FAILED, COMMAND_ENTRIES_KEYED}
)
# Beside the log: the appends that failed and that no entry records yet.
FAILED_APPENDS_FILE = "append-failed.json"
AIR_GAP_ENV = "NGARI_AIR_GAP"
_AIR_GAP_OFF = frozenset({"0", "false", "no", "off"})
_AIR_GAP_ON = frozenset({"", "1", "true", "yes", "on"})


def air_gap_enabled(environ=None) -> bool:
    """On unless NGARI_AIR_GAP is 0, false, no or off (case and whitespace
    ignored). Any other value keeps it on and logs one warning naming the
    accepted values."""
    env = os.environ if environ is None else environ
    raw = (env.get(AIR_GAP_ENV) or "").strip().lower()
    if raw in _AIR_GAP_OFF:
        return False
    if raw not in _AIR_GAP_ON:
        logger.warning(
            "%s=%r is not a known value; air gap stays on (0, false, no or off turn it off)",
            AIR_GAP_ENV,
            raw[:32],
        )
    return True


PROC_NET_DEV = Path("/proc/net/dev")


def _host_interfaces() -> dict | None:
    """Receive and transmit byte counters of every network interface but lo,
    from /proc/net/dev, or None where that file is missing, unreadable or
    has no line in the Linux format. A line that does not parse is skipped,
    not the whole file. Host-wide: every process on the machine counts."""
    try:
        lines = PROC_NET_DEV.read_text().splitlines()[2:]
    except (OSError, ValueError):
        return None
    found, bad = {}, 0
    for line in lines:
        name, colon, rest = line.partition(":")
        name, fields = name.strip(), rest.split()
        if not line.strip():
            continue
        try:
            if not colon or not name or len(fields) < 9:
                raise ValueError(line)
            counters = {"rx_bytes": int(fields[0]), "tx_bytes": int(fields[8])}
        except ValueError:
            bad += 1
            continue
        if name != "lo":
            found[name] = counters
    return None if bad and not found else found


def _egress_since(baseline: dict | None, now: dict | None) -> dict | None:
    """What each interface's counters moved by since baseline, or None when
    either side is None. An interface that was not there counts from zero;
    one that has gone since is listed as gone, since it may have carried
    traffic; a counter that went down was reset (the interface came back, a
    driver reloaded), and what it holds now is the least that moved."""
    if baseline is None or now is None:
        return None
    zero = {"rx_bytes": 0, "tx_bytes": 0}
    moved = {}
    for name, counters in now.items():
        before, entry = baseline.get(name, zero), {}
        for k in zero:
            delta = counters[k] - before[k]
            if delta < 0:
                entry["reset"] = True
                delta = counters[k]
            entry[k] = delta
        moved[name] = entry
    for name in sorted(baseline.keys() - now.keys()):
        moved[name] = {"gone": True}
    return moved


# What JSON treats as whitespace. bytes.strip() would also drop \x0b and
# \x0c, which JSON does not, and the two must agree on what a blank line is.
_WS = b" \t\r\n"
# Recorded by an append that found the log ending in bytes that are not an
# entry (a write cut short by a crash or power loss), after keeping them aside.
TAIL_SET_ASIDE = "audit_tail_set_aside"
# Written by `keys`, `records` and `agents` commands, which record before they
# may read the key or never read it (operator_auth, refusals, sign, sponsor),
# by the four operator commands on a store with no key, and by a tail repair
# during one. A line of an action here that an earlier version wrote has no
# MAC. An esignature entry carries the card's own signature, and an
# agent_sponsored entry names a manifest that carries one.
# `gateway keys revoke` takes access away with no card and no key, and
# `agents release` records a release signed by a card with no key, and
# `agents end-held` the end of a held task. The audit
# export (export.py) runs with no key and records its own start, failures
# and stop.
KEYLESS_ACTIONS = frozenset(
    {
        "operator_auth",
        "operator_pinned",
        "operator_pin_refused",
        "operator_card_checked",
        "operator_reactivated",
        "roles_changed",
        "esignature",
        "esignature_refused",
        "agent_sponsored",
        "agent_sponsor_refused",
        "agent_suspended",
        "agent_suspend_refused",
        "agent_resumed",
        "agent_resume_refused",
        "agent_request_approved",
        "agent_request_denied",
        "agent_approval_refused",
        "gateway_key_mint_refused",
        "gateway_key_revoked",
        "intake_received",
        "intake_finding",
        "intake_held",
        "intake_refused",
        "intake_rebuilt",
        "runaway_released",
        "runaway_release_refused",
        "held_task_ended",
        "held_task_end_refused",
        "audit_export_started",
        "audit_export_failed",
        "audit_export_resumed",
        "audit_export_stopped",
        "change_filed",
        "change_signed",
        "change_sign_refused",
        "change_confirm_signed",
        "change_withdraw_signed",
        "change_abort_requested",
        "console_emergency_disabled",
        "console_crl_imported",
        "console_crl_refused",
        "console_clock_acknowledged",
        TAIL_SET_ASIDE,
    }
)


# Written only by a command with the key: `audit export target set` and
# `audit checkpoint --set-aside-older --apply`.
COMMAND_ACTIONS = frozenset({"audit_targets_changed", "audit_checkpoints_set_aside"})

# The name of the heartbeat the export sends while it has nothing new. It is
# never an audit entry: the receiver's check reads that name as a heartbeat.
HEARTBEAT_ACTION = "audit_export_heartbeat"
# The entry that records a signed checkpoint. The data plane and `audit
# checkpoint` write it and nothing above the plane may: the receiver's check
# counts it as covered by the checkpoint it names.
CHECKPOINT_ACTION = "audit_checkpoint"
RESERVED_ACTIONS = frozenset({HEARTBEAT_ACTION, CHECKPOINT_ACTION})


def _read_config(path: Path) -> dict | None:
    """A JSON object from path, or None if it is unreadable or not an object."""
    try:
        config = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):  # also nested too deep
        return None
    return config if isinstance(config, dict) else None


def _replace_file(path: Path, data: bytes) -> None:
    """Write data to path through a synced temporary file and a rename, so a
    crash leaves the old file or the new one."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_synced(fd, data)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    _sync_directory(path.parent)


# How many times a checkpoint is started again when the log changes under it.
CHECKPOINT_ATTEMPTS = 3
# Skipped checkpoints are recorded as one entry in this many seconds.
CHECKPOINT_SKIP_FOLD_SECONDS = 600.0
CHECKPOINT_ENTRIES_ENV = "NGARI_AUDIT_CHECKPOINT_ENTRIES"
CHECKPOINT_MINUTES_ENV = "NGARI_AUDIT_CHECKPOINT_MINUTES"
DEFAULT_CHECKPOINT_ENTRIES = 1000
DEFAULT_CHECKPOINT_MINUTES = 60


def _count_setting(name: str, default: int) -> int:
    """A whole number of 0 or more from the environment, or default when the
    variable is unset or empty. Anything else is an error: a misspelt limit
    must not turn into no limit."""
    text = os.environ.get(name, "").strip()
    if not text:
        return default
    if not text.isascii() or not text.isdigit():
        raise KeyProviderError(f"{name} must be a whole number of 0 or more")
    return int(text)


def _entry_mac(mac_key: bytes, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "mac")}
    data = json.dumps(body, sort_keys=True).encode()
    return hmac.new(mac_key, data, hashlib.sha256).hexdigest()


@dataclass
class AuditEntry:
    timestamp: str
    action: str
    actor: str
    resource: str
    details: dict
    hash: str
    prev_hash: str = GENESIS_HASH


# errno values for a filesystem that has no hard links (vfat, some FUSE mounts).
_NO_LINKS = frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS})


def _keep_aside(path: Path, kind: str) -> Path:
    """Move path to <name>.<kind>-<UTC time>, never over an existing file: a
    second file kept aside in the same second gets -1, -2 and so on, so no
    earlier copy is lost. A hard link takes the new name or fails, so no
    other process can race it; where the filesystem has no hard links, the
    name is checked first."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(1000):
        aside = path.with_name(f"{path.name}.{kind}-{stamp}" + (f"-{n}" if n else ""))
        try:
            os.link(path, aside)
        except FileExistsError:
            continue
        except OSError as exc:
            if exc.errno not in _NO_LINKS:
                raise
            if os.path.lexists(aside):
                continue
            os.replace(path, aside)
            return aside
        os.unlink(path)
        return aside
    raise FileExistsError(f"no free name to keep {path.name} aside")


# The actor and extra details of a call nobody is named for.
_SYSTEM = ("system", {})


def _no_permit(kind: str, target: str) -> None:
    """The default permit hook: a data plane built alone refuses nothing."""


class SovereignDataPlane:
    """
    Sovereign data plane with encryption, audit logging,
    and data sovereignty enforcement.
    """

    def __init__(
        self,
        data_dir: str | None = None,
        key_provider: KeyProvider | None = None,
        *,
        sealed_state: int = 0,
        state_key_ids=(),
        permit=None,
    ):
        """sealed_state and state_key_ids describe agent state encrypted under
        the master key outside this directory (agent_runtime.sealed_state):
        with any, no new key is created, and a key that is not theirs stops
        the start before anything is written. permit("data", key) is called
        before a value is stored, read or deleted: it raises to refuse, and
        may return the (actor, details) to record the call under. With none,
        nothing is refused and the actor is `system`."""
        self._permit = permit or _no_permit
        # Before anything is created or read: with NGARI_FIPS set, a library
        # that is not FIPS-only stops the start.
        self.fips = fips.require(os.environ)
        base = (
            data_dir
            or os.environ.get("NGARI_DATA_DIR")
            or str(Path.home() / ".ngari" / "kernel")
        )
        # Each directory is made owner-only, and the one it is made in synced:
        # a key or log entry synced into it is still there after a power cut.
        self.data_dir = Path(base)
        make_private_dir(self.data_dir)

        self.encrypted_dir = self.data_dir / "encrypted"
        make_private_dir(self.encrypted_dir)

        self.audit_log = self.data_dir / "audit" / "sovereign_audit.log"
        make_private_dir(self.audit_log.parent)

        # Where the file provider keeps its key; other providers do not use it.
        self.key_file = self.data_dir / "keys" / "master.key"
        make_private_dir(self.key_file.parent)

        # Owner only: file names and sizes in encrypted/ are visible to anyone
        # who can list the directory, even though the contents are not.
        for directory in (
            self.data_dir,
            self.encrypted_dir,
            self.audit_log.parent,
            self.key_file.parent,
        ):
            if directory.stat().st_mode & 0o077:
                os.chmod(directory, 0o700)
        # A delete cut short after its rename leaves the value under a name no
        # key has; finish it, so a deleted value does not stay on disk.
        for left in sorted(self.encrypted_dir.glob(f"{self._DELETING}*")):
            if self._LEFT_ASIDE.fullmatch(left.name):  # not a key's .enc file
                self._erase(left)

        self.key_provider = (
            key_provider
            if key_provider is not None
            else provider_from_env(self.key_file.parent)
        )
        # What the last audit check that passed covered; see _check_appended.
        self._audit_mark = None
        self._sealed_state = sealed_state
        self._state_key_ids = set(state_key_ids)
        self.air_gap = air_gap_enabled()
        self._net_baseline = _host_interfaces()
        # Entries written since the last signed checkpoint.
        self._since_checkpoint = 0
        # Held for each append and by a checkpoint from its anchor through its
        # entry, so no append of this process lands between them and the
        # counter above is never updated by two threads at once.
        self._append_lock = threading.RLock()
        # Held by whatever writes, deletes or moves a stored record, so the
        # background move to a new key never crosses a write or a delete.
        self._records_lock = threading.RLock()
        if hasattr(self.key_provider, "announce"):
            # A provider that makes a keystore says so before it is in place.
            self.key_provider.announce = self._announce_keystore
        if hasattr(self.key_provider, "store_holds"):
            # A provider that gives only a new store a keystore asks first,
            # and asks again before it puts in place a first keystore it
            # found.
            self.key_provider.store_holds = self._holds
            self.key_provider.store_accepts = self._accepts_first_keystore
        lock = getattr(self.key_provider, "change_lock", contextlib.nullcontext)
        with lock():
            self.fernet = self._load_or_create_key()
            self._check_keystore_record()
        # Signed checkpoints: after this many entries, or this many minutes
        # with any entry, and at stop; 0 turns a trigger off.
        self.checkpoint_entries = _count_setting(
            CHECKPOINT_ENTRIES_ENV, DEFAULT_CHECKPOINT_ENTRIES
        )
        self.checkpoint_minutes = _count_setting(
            CHECKPOINT_MINUTES_ENV, DEFAULT_CHECKPOINT_MINUTES
        )
        self.checkpoint_failures = 0
        # Ticks that made no checkpoint because the log kept changing, how many
        # are not recorded yet, when the last record of them was written, and
        # whether the last tick was one (the next is made under the lock).
        self.checkpoint_skips = 0
        self._skips_unrecorded = 0
        self._skips_first = None
        self._skips_recorded = None
        self._checkpoint_skipped = False
        # The log's size when this process last made a checkpoint, or started:
        # a log that has grown since holds entries this process did not write,
        # and a checkpoint is due for them too.
        self._checkpoint_size = self._log_size()
        self._entry_hashes: dict[int, str] = {}
        # Where the log was last read for the entry that records checkpoint
        # files set aside, and what was found.
        self._aside_scan: tuple[int, dict | None] = (0, None)
        self._last_checkpoint = time.monotonic()
        self._audit_key_provider()
        self._audit_command_entries_keyed()
        self._enforce_sovereignty()
        from .rotation import KeyRotation  # it imports this module

        self.rotation = KeyRotation(self)

    def _load_or_create_key(self) -> Fernet:
        """Get the working keys from the provider. A new key is only created
        when no encrypted file exists that it would orphan."""
        stored = sum(1 for _ in self.encrypted_dir.glob("*.enc")) + self._sealed_state
        try:
            keys = self.key_provider.working_keys(may_create=stored == 0)
        except KeyNotProvisionedError:
            noun = "file" if stored == 1 else "files"
            raise KeyProviderError(
                f"key provider {self.key_provider.name!r} has no key, and encrypted "
                f"data exists ({stored} {noun}). Refusing to create a new key. "
                f"Restore the key, or set {PROVIDER_ENV} to the provider that "
                "holds it."
            ) from None
        self._audit_mac_key = keys.audit
        self.state_cipher = StateCipher.of(keys.state, keys.state_id, keys.state_older)
        others = sorted(self._state_key_ids - self.state_cipher.key_ids)
        if others:
            raise KeyProviderError(
                f"agent state was encrypted under another master key (key id "
                f"{', '.join(others)}; the key from provider {self.key_provider.name!r} "
                f"has {self.state_cipher.key_id}). Refusing to start. Restore the key "
                f"it was written under, or set {PROVIDER_ENV} to the provider that "
                "holds it."
            )
        return self._use_record_keys(keys.records)

    # The most of an audit log a first start reads to see whether it holds a
    # keyed entry, and the most it reads of one line: a longer line comes in
    # pieces, and a piece of a line is not an entry.
    _RECORD_READ = 64 * 1024 * 1024
    _SCAN_BYTES = 64 * 1024 * 1024
    _SCAN_LINE = 1024 * 1024

    def _holds(self) -> str | None:
        """What this store holds that only the keys it ran on can explain, in
        words that name no file, or None: agent state that names the key it
        is under, anything in the directory of stored records, or an audit
        log with an entry that carries a MAC or is not one a command writes
        without a key. Operator certificates, roles, model and agent
        manifests, plain agent state and a log of keyless entries hold
        nothing a key made, so a store with only those is still new. A
        directory that is not there holds nothing; one that cannot be read
        stops the start: nothing then shows the store to be new, and nothing
        shows a new key to be safe. Stored records and encrypted agent state
        that are counted stop a new key before this is asked."""
        if self._state_key_ids:
            return "encrypted agent state"
        try:
            with os.scandir(self.encrypted_dir) as entries:
                if any(True for _ in entries):
                    return "stored records"
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise self._cannot_tell("stored records", exc) from None
        try:
            if self._keyed_audit_log():
                return "keyed audit entries"
        except OSError as exc:
            raise self._cannot_tell("keyed audit entries", exc) from None
        return None

    @staticmethod
    def _cannot_tell(what: str, exc: OSError) -> KeyProviderError:
        return KeyProviderError(
            f"cannot tell whether the store holds {what}: {exc.strerror}. "
            "Refusing to make a key for it."
        )

    def _audit_lines(self):
        """The lines of the audit log, each with whether it ends in a
        newline: only the last may not, and it is a write cut short, which
        the next append sets aside. None, once, when the log is more than a
        first start reads. The log is opened without waiting and must be a
        regular file. Raises OSError."""
        try:
            fd = os.open(self.audit_log, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            read = 0
            while line := f.readline(self._SCAN_LINE + 1):
                read += len(line)
                if read > self._SCAN_BYTES or (
                    len(line) > self._SCAN_LINE and not line.endswith(b"\n")
                ):
                    yield None
                    return
                yield line, line.endswith(b"\n")

    def _keyed_audit_log(self) -> bool:
        """Whether the audit log has an entry a first start must not sit
        beside: one with a MAC, one that is not a keyless command's, a line
        that is not an entry, or more than is read. A last line that a write
        cut short, with no MAC in it, is nothing: the next append sets it
        aside."""
        for item in self._audit_lines():
            if item is None:
                return True
            line, whole = item
            if not line.strip():
                continue
            if b'"mac"' in line:
                return True
            try:
                action = json.loads(line)["action"]
            except (ValueError, RecursionError, KeyError, TypeError):
                if whole:
                    return True
                continue
            if not isinstance(action, str) or action not in KEYLESS_ACTIONS:
                return True
        return False

    def _audit_not_under(self, audit_key) -> bool:
        """Whether the audit log has an entry with a MAC that does not check
        under this audit key, or is not an entry, or more than is read.
        Keyless entries and a last line a write cut short are not looked at."""
        for item in self._audit_lines():
            if item is None:
                return True
            line, whole = item
            if not whole or b'"mac"' not in line:
                continue
            try:
                entry = json.loads(line)
                if not entry_mac_checks(audit_key, entry):
                    return True
            except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
                return True
        return False

    def _stored_records_open_under(self, records) -> bool:
        """Whether the first stored record, by name, opens under these
        records keys; True when there is none. Raises OSError."""
        names = []
        with os.scandir(self.encrypted_dir) as entries:
            names = sorted(e.name for e in entries if e.name.endswith(".enc"))
        if not names:
            return True
        blob = keystore.read_regular(self.encrypted_dir / names[0], self._RECORD_READ)
        try:
            RecordCipher(records).decrypt(names[0][: -len(".enc")], blob)
        except (InvalidToken, ValueError, TypeError):
            return False
        return True

    def _accepts_first_keystore(self, keys) -> None:
        """Refuse a first keystore that is not this store's: one under which
        an entry of the audit log does not check, or the first stored record
        does not open. Both of its files are left as they are."""
        try:
            under = not self._audit_not_under(keys.audit)
            opens = self._stored_records_open_under(keys.records)
        except OSError as exc:
            raise self._cannot_tell("what the first keystore must open", exc) from None
        if not (under and opens):
            raise KeyProviderError(
                "the first keystore in the keys directory is not this store's: "
                + (
                    "an entry of the audit log is not under its audit key"
                    if not under
                    else "a stored record does not open under its records key"
                )
                + ". It is not put in place and both of its files are kept. "
                'See "A tpm2 first start that was cut short" in docs/KEY_PROVIDERS.md.'
            )

    def _use_record_keys(self, records):
        """Take these as the store's records keys: the first writes, in the
        form it takes, and a record is opened under whichever wrote it.
        Returns the Fernet keys among them as one reader, for a caller that
        reads a token itself, or None when none of them is one."""
        self.records = RecordCipher(records)
        self.has_older_record_keys = len(records) > 1
        fernets = [
            Fernet(bytes(k))
            for k in records
            if getattr(k, "algorithm", FERNET) == FERNET
        ]
        if len(fernets) == len(records) == 1:
            return fernets[0]
        return MultiFernet(fernets) if fernets else None

    def _adopt_keystore(self, opened, sha256: str) -> None:
        """Run on the keys of a keystore this kernel just put in place. The
        state cipher is changed where it is: the runtime above holds it."""
        keys = keystore.working_keys(opened)
        with self._records_lock:
            self.fernet = self._use_record_keys(keys.records)
        self._audit_mac_key = keys.audit
        self.state_cipher._use(keys.state, keys.state_id, keys.state_older)
        self.key_provider.note_keystore(opened, sha256)

    def rotate_keys_if_due(self) -> None:
        """Called from the kernel's tick: give a key that has reached the
        rotation age a successor, and move a few old records to the active
        key. Never raises (rotation.py)."""
        self.rotation.step()

    def _announce_keystore(
        self, digest: str, serial: int, audit_key: bytes, reason: str
    ) -> None:
        """Record a keystore the key provider is about to put in place,
        under that keystore's own audit key: the record a start compares
        the file with. A store's first keystore is refused when the log
        already holds entries under an audit key it does not hold: the
        store had keys before, and they are not on disk; that check sees
        only entries that name an audit key, so a first keystore found in
        the keys directory is also checked against every MAC in the log
        (_accepts_first_keystore). A first keystore the log's last keystore
        record already names is not recorded twice."""
        if reason == "created" and self._announced(digest, audit_key):
            return  # a first start that was cut short recorded it already
        try:
            append_audit(
                self.audit_log,
                KEYSTORE_CHANGE,
                "system",
                "keystore.json",
                {"sha256": digest, "previous": None, "serial": serial,
                 "reason": reason},
                audit_key,
            )  # fmt: skip
        except ReplacedAuditKey:
            if reason != "created":
                raise
            raise KeyProviderError(
                f"{self.audit_log} holds entries under an audit key this new "
                "keystore does not hold: the store had keys before, and they are "
                "not on disk. Restore them with `keys restore`. If no start of "
                'this store ever finished, see "A first start that was cut '
                'short" in docs/KEY_PROVIDERS.md.'
            ) from None

    def _announced(self, digest: str, audit_key: bytes) -> bool:
        """Whether the log's last keystore record names the keystore file with
        this SHA-256 and checks under this audit key."""
        last = last_audit_entry(
            self.audit_log,
            b'"keystore_change"',
            lambda entry: entry.get("action") == KEYSTORE_CHANGE,
        )
        details = last.get("details") if last else None
        return (
            isinstance(details, dict)
            and details.get("sha256") == digest
            and entry_mac_checks(audit_key, last)
        )

    def _check_keystore_record(self) -> None:
        """A keystore file is whole and opens whether it is the newest or an
        older copy put back in its place, and an older copy can make a key
        that was rotated away the active one again. So the file the keys
        came from must be the one the audit log last recorded, under an
        entry whose MAC checks with this keystore's audit key. Otherwise
        the start stops."""
        digest = getattr(self.key_provider, "keystore_sha256", None)
        if digest is None:
            return
        problem, outcome = keystore_record_problem(
            self.audit_log, self._audit_mac_key, digest
        )
        if problem is None:
            if outcome:
                # The command that announced the change was cut short before
                # it could say how it ended. Said here, once, so that a
                # start does not take the other of the two files.
                self._audit(
                    KEYSTORE_CHANGE,
                    "system",
                    "keystore.json",
                    {
                        "sha256": digest,
                        "previous": None,
                        "serial": getattr(self.key_provider, "keystore_serial", None),
                        "reason": outcome,
                    },
                )
            return
        raise KeyProviderError(
            f"the keystore the keys came from (SHA-256 {digest[:16]}...) is not "
            f"vouched for: {problem}. Refusing to start. If this keystore is the "
            f"right one, an administrator records it with `{ACCEPT_KEYSTORE}`."
        )

    def _audit_key_provider(self) -> None:
        """Record which provider holds the key at this start, so a switch from
        one provider to another shows in the chain. Only two facts every
        provider reports, plus whether air-gap mode and FIPS mode were on at
        this start, as plain booleans: anything else a provider puts in
        describe() stays out of the log."""
        facts = self.key_provider.describe()
        # The hash of this entry: the one record of this start, whatever else
        # is in the log and whatever the clock read.
        self.start_entry_hash = self._audit(
            "key_provider",
            "system",
            self.key_provider.name,
            {
                "hardware_bound": bool(facts.get("hardware_bound")),
                "ok": bool(facts.get("ok")),
                "air_gap": self.air_gap,
                "fips": self.fips["required"],
            },
        )

    def _audit_command_entries_keyed(self) -> None:
        """Write the keyed entry that cuts over the pin, card check, role
        change and reactivation lines of this store, and requires a card proof
        for possession from then on, unless the log holds one under this
        store's audit keys that lists all four and requires it. Read once, at
        start."""
        wanted = frozenset(command_entries.KEYED_COMMAND_ACTIONS)

        def lists_all(entry: dict) -> bool:
            return (
                entry.get("action") == COMMAND_ENTRIES_KEYED
                and command_entries.listed(entry) == wanted
                and command_entries.requires_proofs(entry)
                and entry_mac_checks(self._audit_mac_key, entry)
            )

        found = last_audit_entry(
            self.audit_log, b'"%s"' % COMMAND_ENTRIES_KEYED.encode(), lists_all
        )
        if found is None:
            self._audit(
                COMMAND_ENTRIES_KEYED,
                "system",
                "audit",
                {
                    "actions": command_entries.MARKER_ACTIONS,
                    command_entries.CARD_PROOFS: True,
                },
            )

    def _enforce_sovereignty(self):
        """Switch off external telemetry in telemetry_config.json. A file that
        cannot be read is renamed aside, never deleted, and replaced with one
        that has telemetry off: a crash during an earlier rewrite must not
        stop the data plane from starting."""
        telemetry_file = self.data_dir / "telemetry_config.json"
        if not telemetry_file.exists():
            return
        config = _read_config(telemetry_file)
        if config is None:
            aside = _keep_aside(telemetry_file, "corrupt")
            logger.error(
                "%s unreadable; kept as %s, telemetry set off",
                telemetry_file.name,
                aside.name,
            )
            config = {}
        elif not config.get("external_telemetry", False):
            return
        else:
            logger.warning("External telemetry detected - disabling")
        config["external_telemetry"] = False
        _replace_file(telemetry_file, json.dumps(config).encode())

    # NAME_MAX is 255 bytes on Linux filesystems, and ".enc" takes four.
    MAX_KEY_BYTES = 251

    def _path(self, key: str) -> Path:
        """The file for key, which must stay a plain name inside encrypted/."""
        if not isinstance(key, str):
            raise TypeError(f"key must be a str, not {type(key).__name__}")
        if not key or "/" in key or "\0" in key:
            raise ValueError(f"invalid key name {key[:64]!r}: empty, '/' or NUL")
        try:
            # Strict: a lone surrogate maps to the file name of some other
            # key ("\udcc3\udca9" is the bytes of "é"), so two keys would
            # share one file.
            size = len(key.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError(f"key name {key[:64]!r} is not UTF-8 text") from None
        if size > self.MAX_KEY_BYTES:
            raise ValueError(f"key name longer than {self.MAX_KEY_BYTES} bytes")
        return self.encrypted_dir / f"{key}.enc"

    def store_encrypted(self, key: str, data: Any) -> str:
        """Store data encrypted on disk, replacing any old value atomically.

        The token is written and synced under a temporary name, renamed over
        the old file, then the directory is synced. A crash at any point
        leaves the old value or the new one, never a partial file.
        """
        file_path = self._path(key)
        # Before permission is asked: a value that cannot be stored must not
        # use up an approval.
        data_json = json.dumps(data, default=str).encode()
        actor, who = self._permit("data", key) or _SYSTEM
        with self._records_lock:
            encrypted = self.records.encrypt(key, data_json)
            tmp = self.encrypted_dir / f".tmp-{secrets.token_hex(8)}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                _write_synced(fd, encrypted)
                os.replace(tmp, file_path)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)
                raise
            _sync_directory(self.encrypted_dir)

        self._audit("store_encrypted", actor, key, {"size": len(encrypted), **who})
        return str(file_path)

    def retrieve_decrypted(self, key: str) -> Any | None:
        """Retrieve and decrypt data"""
        file_path = self._path(key)
        actor, who = self._permit("data", key) or _SYSTEM
        try:  # no exists() first: a key deleted in between is just absent
            with open(file_path, "rb") as f:
                encrypted = f.read()
        except FileNotFoundError:
            return None

        try:
            decrypted = self.records.decrypt(key, encrypted)
            data = json.loads(decrypted)
            self._audit("retrieve_decrypted", actor, key, dict(who))
            return data
        except (InvalidToken, ValueError, TypeError) as e:
            # The key comes from the caller: its repr, cut short, so a
            # newline in it cannot start a line; the error's own text is left
            # out.
            logger.error(
                "Decryption failed for record %r: %s", key[:64], type(e).__name__
            )
            return None

    # Where a value goes while it is erased: a name no key can have (it is
    # not <key>.enc), so a delete cut short never leaves random bytes under
    # the key's own name.
    _DELETING = ".deleting-"
    # Exactly what delete() names a file it sets aside. A key may start with
    # ".deleting-" too, and its file, "<key>.enc", must never match.
    _LEFT_ASIDE = re.compile(r"\.deleting-[0-9a-f]{16}")

    def delete(self, key: str) -> bool:
        """Overwrite the file contents with random bytes, then unlink.

        Best effort only. Journaling, copy-on-write filesystems, SSD wear
        leveling and snapshots can retain the old blocks. The data is
        encrypted at rest, so exposure is bounded by the master key.

        The file is renamed aside first and the directory synced, so a delete
        stopped at any point leaves the old value under its name or nothing
        there; a value left aside is erased at the next start.
        """
        file_path = self._path(key)
        actor, who = self._permit("data", key) or _SYSTEM
        aside = self.encrypted_dir / f"{self._DELETING}{secrets.token_hex(8)}"
        try:
            with self._records_lock:
                os.rename(file_path, aside)
        except FileNotFoundError:  # not stored, or deleted meanwhile
            return False
        _sync_directory(self.encrypted_dir)
        self._erase(aside)
        self._audit("delete", actor, key, dict(who))
        return True

    def _erase(self, path: Path) -> None:
        """Overwrite path with random bytes, synced, then unlink it and sync
        the directory. A symbolic link found there is removed, and what it
        points to, outside the store, is left alone. A file already gone is
        erased: another process opening the same store sweeps files set
        aside, and may get to this one first."""
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        except OSError as exc:
            if exc.errno != errno.ELOOP:  # ELOOP: a symbolic link
                raise
        else:
            with os.fdopen(fd, "r+b") as f:
                f.write(os.urandom(os.fstat(f.fileno()).st_size))
                f.flush()
                os.fsync(f.fileno())
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        _sync_directory(self.encrypted_dir)

    @staticmethod
    def _entry_hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def record(self, action: str, actor: str, resource: str, details: dict) -> None:
        """Append a keyed entry for something the kernel above this plane did.
        The arguments are checked, and the details dumped once, before the log
        is locked, so a bad value raises here and writes nothing."""
        details = checked_entry(action, actor, resource, details)
        self._audit(action, actor, resource, details)

    def audit_tail(self) -> str:
        """Hash of the last audit entry, or GENESIS_HASH for an empty log: the
        value `audit anchor` would print, for checking a status snapshot
        against an anchor kept off the machine."""
        if not self.audit_log.exists():
            return GENESIS_HASH
        with _reading(self.audit_log) as f:
            return _last_entry(f)[1]

    def _audit(self, action: str, actor: str, resource: str, details: dict, held=None):
        """Append an audit entry chained to the previous entry's hash. `held`
        is the open log whose exclusive lock the caller holds already."""
        with self._append_lock:
            written = append_audit(
                self.audit_log,
                action,
                actor,
                resource,
                details,
                self._audit_mac_key,
                held=held,
            )
            self._since_checkpoint += 1
            return written

    # -- signed checkpoints --------------------------------------------------

    def _last_checkpoint_checked(self) -> dict | None:
        """The newest kept checkpoint whose signature checks against this
        node's key, for the report; None when the node signs none or its key
        cannot be read now."""
        if not self.signs_checkpoints():
            return None
        try:
            pem = self.key_provider.node_public_key()
        except KeyProviderError:
            return None
        return checkpoints.latest(self.audit_log, pem)

    def signs_checkpoints(self) -> bool:
        """Whether this node can sign a checkpoint: its key provider holds a
        node signing key, which the tpm2 provider does and the file provider
        does not."""
        return callable(getattr(self.key_provider, "node_sign", None))

    def checkpoint(self) -> dict | None:
        """Sign, keep and record a checkpoint of the log as it stands, and
        return it; None on a node that cannot sign one. Only a log that
        verifies is signed for. The checkpoint is kept beside the log and its
        making is an audit_checkpoint entry.

        This process's own appends wait on its append lock from the integrity
        check through the signing to the entry, so they cannot move the log
        under it; readers wait for nothing. After a tick that could not make
        one (another process kept appending) the next is made with the log's
        exclusive lock held throughout, so it does not fail the same way."""
        if not self.signs_checkpoints():
            return None
        with self._append_lock:
            try:
                record, self._audit_mark = checkpoint_log(
                    self.audit_log,
                    self._audit_mac_key,
                    self.key_provider.node_public_key(),
                    self.key_provider.node_sign,
                    lambda held, *entry: self._audit(*entry, held=held),
                    mark=self._audit_mark,
                    exclusive=self._checkpoint_skipped,
                    interval=(self.checkpoint_minutes, self.checkpoint_entries),
                )
            except checkpoints.CheckpointBusy:
                self._checkpoint_skipped = True
                raise
            self._since_checkpoint = 0
            self._checkpoint_skipped = False
            self._checkpoint_size = self._log_size()
            self._entry_hashes.clear()
            self._aside_scan = (0, None)
        self._last_checkpoint = time.monotonic()
        self._flush_skips(force=True)
        return record

    def checkpoint_if_due(self, *, at_stop: bool = False) -> dict | None:
        """Make a checkpoint when one is due: checkpoint_entries entries
        since the last, checkpoint_minutes minutes with any entry since the
        last, or a stop with any. Never raises: a checkpoint that cannot be
        made is counted, logged and recorded as audit_checkpoint_failed, and
        the kernel goes on."""
        if not self.signs_checkpoints():
            return None
        if at_stop:
            self._flush_skips(force=True)
        grown = self._log_size() > self._checkpoint_size
        if not self._since_checkpoint and not grown:
            return None
        waited = time.monotonic() - self._last_checkpoint
        due = (
            at_stop
            or (
                self.checkpoint_entries
                and self._since_checkpoint >= self.checkpoint_entries
            )
            or (self.checkpoint_minutes and waited >= 60 * self.checkpoint_minutes)
        )
        if not due:
            return None
        try:
            return self.checkpoint()
        except checkpoints.CheckpointBusy:
            logger.warning("No audit checkpoint was made: the log kept changing")
            self._note_skip()
            return None
        except (KeyProviderError, OSError) as exc:
            self.checkpoint_failures += 1
            self._last_checkpoint = time.monotonic()
            logger.error("No audit checkpoint was made: %s", type(exc).__name__)
            with contextlib.suppress(OSError):
                self._audit(
                    "audit_checkpoint_failed",
                    "system",
                    "audit",
                    {"reason": type(exc).__name__},
                )
            self._since_checkpoint = 0
            self._checkpoint_size = self._log_size()
            return None

    def _log_size(self) -> int:
        try:
            return self.audit_log.stat().st_size
        except OSError:
            return 0

    def _note_skip(self) -> None:
        """Count a tick that made no checkpoint."""
        self.checkpoint_skips += 1
        self._skips_unrecorded += 1
        self._skips_first = self._skips_first or datetime.now(timezone.utc).isoformat()
        self._flush_skips()

    def _flush_skips(self, force: bool = False) -> None:
        """Record the skips not yet recorded as one entry
        (audit_checkpoint_skipped, with their count and first and last times):
        at most once in CHECKPOINT_SKIP_FOLD_SECONDS, and always when a
        checkpoint is made or the kernel stops."""
        if not self._skips_unrecorded:
            return
        waited = time.monotonic() - (self._skips_recorded or -1e18)
        if not force and waited < CHECKPOINT_SKIP_FOLD_SECONDS:
            return
        details = {
            "count": self._skips_unrecorded,
            "first": self._skips_first,
            "last": datetime.now(timezone.utc).isoformat(),
        }
        with contextlib.suppress(OSError):
            self._audit("audit_checkpoint_skipped", "system", "audit", details)
            self._skips_unrecorded, self._skips_first = 0, None
            self._skips_recorded = time.monotonic()

    def audit_check(self) -> str | None:
        """The first problem the log has, or None, checked from where the last
        check stopped: the bytes it covered are hashed again outside the log's
        lock, and only the entries added since are checked."""
        resumed: list = []
        reason, mark = _check_appended(
            self.audit_log, self._audit_mac_key, self._audit_mark, resumed
        )
        if self._audit_mark is not None and not resumed:
            # What the last check covered is not what is there: hashes noted
            # from it are not the log's.
            self._entry_hashes.clear()
            self._aside_scan = (0, None)
        self._audit_mark = mark
        return reason

    def audit_facts(self) -> dict:
        """What the posture check of the audit log needs, without a pass over
        the log: the first problem, the entries the check counted, whether this
        node signs checkpoints, and the checkpoints beside the log whose
        signature checks (the CHECKPOINT_VERIFY_LIMIT with the most entries;
        `more` says there were others). From them: `ahead`, whether one is
        signed ahead of the clock; `shorter`, whether one counts more entries
        than the log has; and, among those not ahead and not past the log's
        end, the one with the most entries as `checkpoint`, with `tail_ok`
        saying whether its tail is the hash of the entry it counts (False when
        any of them is not, None when that entry cannot be read).
        `key_error` says the node's key could not be read, so no checkpoint
        was checked."""
        reason = self.audit_check()
        mark = self._audit_mark
        entries = mark[2].count if mark else None
        signs = self.signs_checkpoints()
        found, key_error = {}, False
        if signs:
            try:
                pem = self.key_provider.node_public_key()
            except (KeyProviderError, OSError):
                key_error = True
            else:
                found = checkpoints.judge(
                    self.audit_log, pem, entries, reason, self._hashes_of_entries
                )
        chosen = found.get("checkpoint")
        return {
            "reason": reason,
            "entries": entries,
            "signs": signs,
            "checkpoint": chosen,
            "recorded": (
                audit_reader.recorded_interval(
                    self.audit_log, chosen, self._audit_mac_key
                )
                if chosen is not None and not reason
                else None
            ),
            "set_aside": self._set_aside_note(reason),
            "signature_checked": True,
            "ahead": found.get("ahead", 0),
            "shorter": found.get("shorter", False),
            "tail_ok": found.get("tail_ok"),
            "more": found.get("more", False),
            "key_error": key_error,
        }

    def _set_aside_note(self, problem: str | None) -> dict | None:
        """The last entry that records checkpoint files set aside, as {at,
        actor, count}, or None. The log is read once from the start, then only
        from where the last read ended."""
        if problem:
            return None
        offset, held = self._aside_scan
        end, found = audit_reader.last_set_aside(self.audit_log, offset)
        if found is not None:
            held = found
        elif end < offset:
            held = None
        self._aside_scan = (end, held)
        return audit_reader.set_aside_note(held)

    def _hashes_of_entries(self, numbers) -> dict[int, str | None]:
        """The hash of each entry whose number is in `numbers` (0: before the
        first), the log read once for those not held yet, and each hash kept:
        the log is append-only, and a log that was cut shows as a mismatch
        when a checkpoint's tail is compared."""
        found = {n: GENESIS_HASH for n in numbers if n == 0}
        missing = [n for n in numbers if n and n not in self._entry_hashes]
        if missing:
            for number, value in audit_reader.entry_hashes_at(
                self.audit_log, missing
            ).items():
                if value is not None:
                    self._entry_hashes[number] = value
                else:
                    found[number] = None
        for n in numbers:
            if n in self._entry_hashes:
                found[n] = self._entry_hashes[n]
        return found

    def verify_audit_integrity(self, anchor: dict | None = None) -> bool:
        """Verify every entry hash, the chain linking them, and every MAC.

        Detects edited, reordered, inserted and mid-log deleted entries, and
        removal of the head, up to the last keyed entry. MACs are keyed from
        the master key, so a writer of the file without the key cannot
        rebuild a keyed log; keyless entries after the last keyed one (from
        `keys` and `records` commands) can be rewritten without it.
        Truncating the tail, and that rewrite, are detected only against an
        anchor kept off the machine (see `audit anchor`).

        Without an anchor, a later call checks only the entries added since
        the last one that passed, after hashing the bytes that one checked to
        prove they are unchanged. The answer is the full check's.
        """
        if anchor is None:
            reason = self.audit_check()
        else:
            reason = check_audit_chain(self.audit_log, self._audit_mac_key, anchor)
        if reason:
            logger.error("Audit integrity violation: %s", reason)
        return reason is None

    def get_audit_log(self, limit: int = 100) -> list:
        """The last `limit` audit entries, oldest first. The log is read one
        line at a time and only the entries returned are parsed, so memory
        stays bounded by `limit`, not by the size of the log."""
        if limit <= 0 or not self.audit_log.exists():
            return []
        with _reading(self.audit_log) as f:
            last = collections.deque(_entry_lines(f), maxlen=limit)
        return [json.loads(line) for line in last]

    def audit_holds(self, action: str, field: str, value: str) -> bool:
        """Whether the log has an entry with this action whose details give
        field this value. Only lines that contain the value are parsed."""
        if not self.audit_log.exists():
            return False
        needle = json.dumps(value).encode()
        with _reading(self.audit_log) as f:
            for line in _entry_lines(f):
                if needle not in line:
                    continue
                entry = _parse_entry(line) or {}
                details = entry.get("details")
                if (
                    entry.get("action") == action
                    and isinstance(details, dict)
                    and details.get(field) == value
                ):
                    return True
        return False

    def audit_entry_count(self) -> int:
        """Number of entries in the audit log, counted without loading it."""
        if not self.audit_log.exists():
            return 0
        with _reading(self.audit_log) as f:
            return sum(1 for _ in _entry_lines(f))

    def export_compliance_report(self) -> dict:
        """Export compliance report for audit purposes.

        Every field is measured at call time.
        """
        audit_ok = self.verify_audit_integrity()
        key = self.key_provider.describe()
        telemetry_file = self.data_dir / "telemetry_config.json"
        telemetry_on = False
        if telemetry_file.exists():
            config = _read_config(telemetry_file)
            # Unreadable since start: neither on nor off can be confirmed.
            telemetry_on = (
                None
                if config is None
                else bool(config.get("external_telemetry", False))
            )
        lost = audit_failures(self.audit_log)
        sovereign = (
            audit_ok
            and bool(key.get("ok"))
            and telemetry_on is False
            and not lost["count"]
        )
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "data_sovereignty": "enforced" if sovereign else "violations_detected",
            "external_telemetry": telemetry_on,
            # What a record written now is encrypted with.
            "encryption": (
                "AES-256-GCM"
                if self.records.algorithm == AES_256_GCM
                else "AES-128-CBC + HMAC-SHA256 (Fernet)"
            ),
            "key_rotation": self.rotation.report(),
            "audit_entries": self.audit_entry_count(),
            "audit_integrity": audit_ok,
            "audit_appends_failed": lost,
            "audit_checkpoints": {
                "signed": self.signs_checkpoints(),
                "failed": self.checkpoint_failures,
                "skipped": self.checkpoint_skips,
                "last": (last := self._last_checkpoint_checked()),
                "last_age_seconds": _age_seconds(last),
            },
            # Read from the file system now: an administrator sets it.
            "audit_append_only": append_only(self.audit_log),
            "key_provider": key,
            "key_file_mode": key.get("key_file_mode"),
            "data_directory": str(self.data_dir),
            "encrypted_files": len(list(self.encrypted_dir.glob("*.enc"))),
            "air_gap": self._air_gap_report(),
            "fips": fips.probe(os.environ),
            "audit_tail": self.audit_tail(),
        }

    def _air_gap_report(self) -> dict:
        """The setting now, and what the host's network counters did since
        this data plane started. The counters are shared with every process on
        the machine; this measures, it does not verify anything."""
        now = _host_interfaces()
        return {
            "on": air_gap_enabled(),
            "source": "environment" if AIR_GAP_ENV in os.environ else "default",
            "host_interfaces": now,
            "since_start": _egress_since(self._net_baseline, now),
        }


def checked_entry(action: str, actor: str, resource: str, details: dict) -> dict:
    """The details of a keyed entry as a reader will see them, or TypeError or
    ValueError for a value the log must not take: an action, actor or
    resource that is not a non-empty string, details that are not a dict, an
    action the data plane alone writes, or a value JSON cannot hold. Nothing
    is written and the log is not touched."""
    for name, value in (
        ("action", action),
        ("actor", actor),
        ("resource", resource),
    ):
        if not isinstance(value, str) or not value:
            raise TypeError(f"audit {name} must be a non-empty string")
    if not isinstance(details, dict):
        raise TypeError("audit details must be a dict")
    if action in ALWAYS_KEYED | KEYLESS_ACTIONS | COMMAND_ACTIONS | RESERVED_ACTIONS:
        raise ValueError(f"audit action {action!r} is written by the data plane only")
    # The entry is hashed as a reader will see it: JSON turns keys into
    # strings, which sort differently from the ints or bools they were, so
    # an entry hashed as given would never verify. A value JSON cannot
    # hold raises here, before anything is written.
    return json.loads(json.dumps(details, sort_keys=True))


def append_audit(
    audit_log: Path,
    action: str,
    actor: str,
    resource: str,
    details: dict,
    mac_key: bytes | None = None,
    older_key_ok: bool = False,
    held=None,
) -> str:
    """Append one entry to the chain in audit_log, under an exclusive lock
    (`held`, when given, is the log open with that lock taken by the caller).
    Needs no key, so commands that must not load the key can still record.

    An entry under an audit key older than the last keyed entry's is
    refused (ReplacedAuditKey), unless older_key_ok: an operator who puts
    back an older keystore on purpose (keys restore, keys accept-keystore)
    writes under its key, and the start check reads that as it is.

    A log that ends in bytes that are not an entry, as a write cut short by
    a crash or power loss leaves, would otherwise stop every append and so
    the kernel. Those bytes are copied to a new file beside the log, then
    cut from it, and an audit_tail_set_aside entry records their size,
    SHA-256 and where they are kept. Nothing before the last entry that
    parses is touched.

    The resource and every string in details are redacted first (email
    addresses, phone, SSN and card numbers, street addresses; see redact.py),
    before the entry is hashed: the log is kept for decades and never
    deleted, so PII must not reach it.

    An append that fails with an OSError is counted beside the log before the
    error is raised (audit_failures). The next append that holds the MAC key
    first writes an audit_appends_failed entry with that count, so the log
    itself shows that entries are missing and from when."""
    resource = redact(resource)
    details = redact_values(details)
    audit_log = Path(audit_log)

    def write(f, created: bool) -> str:
        prev, lost, _changed = _prepare(f, audit_log, mac_key, older_key_ok, action)
        written = _write_entry(f, prev, action, actor, resource, details, mac_key)
        f.flush()
        os.fsync(f.fileno())
        if created:
            # The log's name too: what this entry records may be made
            # durable next, and must not outlive the entry.
            _sync_directory(audit_log.parent)
        if lost and lost["count"]:
            _forget_failures(audit_log, lost)
        return written

    try:
        make_private_dir(audit_log.parent)
        if held is not None:
            return write(held, False)
        try:
            fd = os.open(
                audit_log, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL, 0o600
            )
            created = True
        except FileExistsError:
            fd = os.open(audit_log, os.O_RDWR | os.O_APPEND, 0o600)
            created = False
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) in _inside():
            os.close(fd)
            raise RuntimeError(
                "an append inside the lock a checkpoint holds on the log would wait for ever"
            )
        with os.fdopen(fd, "a+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            return write(f, created)
    except OSError:
        _note_failure(audit_log)
        raise


def _prepare(f, audit_log: Path, mac_key, older_key_ok: bool, action=None):
    """Bring the open log f, whose exclusive lock is held, to where an entry can
    be added: a tail that is not an entry is set aside, a last entry that lacks
    its newline gets one, and the failed appends are written as their own
    entry. Gives (the last hash, the failures just written or None, whether
    anything was written)."""
    end, prev, terminated = _last_entry(f)
    changed = False
    _refuse_a_keyless_command(f, end, action, mac_key)
    if not older_key_ok:
        _refuse_a_replaced_key(f, end, mac_key, audit_log)
    size = f.seek(0, os.SEEK_END)
    f.seek(end)
    tail = f.read(size - end)
    if tail.strip(_WS):
        prev = _set_aside_tail(f, audit_log, end, tail, prev, mac_key)
        changed = True
    elif not terminated:
        f.write(b"\n")  # a whole last entry, missing only its newline
        changed = True
    lost = audit_failures(audit_log) if mac_key is not None else None
    if lost and lost["count"]:
        prev = _write_entry(f, prev, APPENDS_FAILED, "system", "audit", lost, mac_key)
        changed = True
    return prev, lost, changed


def _settle(f, audit_log: Path, mac_key) -> None:
    """Write what waits to be written ahead of the next entry of the open,
    exclusively locked log f: a torn tail set aside, a missing newline, the
    failed appends."""
    _prev, lost, changed = _prepare(f, audit_log, mac_key, False)
    if changed:
        f.flush()
        os.fsync(f.fileno())
    if lost and lost["count"]:
        _forget_failures(audit_log, lost)


def _age_seconds(record: dict | None) -> float | None:
    """Seconds since the time a checkpoint record gives, or None."""
    try:
        made = datetime.strptime(record["at"], checkpoints.TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
    except (KeyError, TypeError, ValueError):
        return None
    return max(0.0, (datetime.now(timezone.utc) - made).total_seconds())


def _prefix_is(f, length: int, digest) -> bool:
    """Whether the first `length` bytes of the open file hash to the hex
    SHA-256 `digest`: what the last check covered is unchanged."""
    if not isinstance(digest, str):
        return False
    f.seek(0)
    hasher, left = hashlib.sha256(), length
    while left > 0:
        chunk = f.read(min(left, 1 << 20))
        if not chunk:
            return False
        hasher.update(chunk)
        left -= len(chunk)
    return hmac.compare_digest(hasher.hexdigest(), digest)


def _moved_since(held, audit_log: Path, mac_key, offset: int, tail: str) -> bool:
    """Whether the open log, locked exclusively, is other than an anchor made
    at `offset` with last hash `tail` says: its last entry is another, bytes
    that are not blank follow what was read, a last entry lacks its newline, or
    failed appends wait to be written before the next entry."""
    _end, last, terminated = _last_entry(held)
    held.seek(offset)
    if last != tail or not terminated or held.read().strip(_WS):
        return True
    if mac_key is None:
        return False
    return bool(audit_failures(audit_log)["count"])


def checkpoint_log(
    audit_log: Path,
    mac_key,
    public_key: bytes,
    sign,
    append,
    *,
    mark: tuple | None = None,
    exclusive: bool = False,
    interval: tuple[int, int] | None = None,
):
    """Sign a checkpoint of the log and record it with append(held, action,
    actor, resource, details); give (the record, the mark of the check). The
    anchor is the chain state of the check of the log, and the entry that
    records it is the next one after the entries it counts. The log is checked
    with no exclusive lock held, the signing (a TPM command) takes none, and
    the entry is added under the exclusive lock only when nothing was appended
    since, so an entry added after the check is never signed over. When it was,
    the check starts again, up to CHECKPOINT_ATTEMPTS times, and then
    CheckpointBusy is raised. With `exclusive`, one attempt is made under the
    exclusive lock end to end: it checks only the entries after `mark`, so it
    makes progress whoever appends. With `interval`, the checkpoint settings
    in force as (minutes, entries) are recorded in the entry, under its MAC.
    CheckpointError when the log does not verify."""
    audit_log = Path(audit_log)

    def sign_it(chain):
        return checkpoints.make(
            {"entries": chain.count, "tail": chain.prev}, public_key, sign
        )

    def write_it(held, record):
        path = checkpoints.write(audit_log, record)
        append(
            held,
            "audit_checkpoint",
            "system",
            path.name,
            {
                **{k: record[k] for k in ("entries", "tail", "node")},
                **(
                    {"interval_minutes": interval[0], "interval_entries": interval[1]}
                    if interval is not None
                    else {}
                ),
            },
        )

    if exclusive:
        with _exclusive(audit_log) as held:
            _settle(held, audit_log, mac_key)
            offset, chain = 0, _Chain()
            if (
                mark is not None
                and mark[0] <= held.seek(0, os.SEEK_END)
                and _prefix_is(held, mark[0], mark[1])
            ):
                offset, chain = mark[0], dataclasses.replace(mark[2])
            held.seek(offset)
            reason = _check_entries(iter(held.readline, b""), chain, mac_key)
            reason = reason or _unattested(chain, mac_key)
            if reason:
                raise checkpoints.CheckpointError(
                    f"the audit log does not verify ({reason}), so no checkpoint "
                    "was signed for it"
                )
            record = sign_it(chain)
            write_it(held, record)
            return record, None
    for _ in range(CHECKPOINT_ATTEMPTS):
        with _exclusive(audit_log) as held:
            _settle(held, audit_log, mac_key)
        reason, mark = _check_appended(audit_log, mac_key, mark)
        if reason or mark is None:
            raise checkpoints.CheckpointError(
                f"the audit log does not verify ({reason}), so no checkpoint was "
                "signed for it"
            )
        offset, _digest, chain = mark
        record = sign_it(chain)
        with _exclusive(audit_log) as held:
            if _moved_since(held, audit_log, mac_key, offset, chain.prev):
                continue
            write_it(held, record)
            return record, mark
    raise checkpoints.CheckpointBusy(
        "the audit log kept changing while a checkpoint was signed"
    )


_HELD = threading.local()


def _inside() -> set:
    """The logs, as (device, inode), whose exclusive lock this thread holds
    through _exclusive: another spelling of the path names the same one."""
    if not hasattr(_HELD, "logs"):
        _HELD.logs = set()
    return _HELD.logs


class ReplacedAuditKey(KeyProviderError):
    """The audit key a process holds was replaced since it loaded it."""


# How far back from the end an append looks for the last keyed entry.
_KEY_WINDOW = 64 * 1024


def _keystore_audit_key_id(audit_log: Path) -> str | None:
    """The id of the audit key the store's keystore file names as active, or
    None when the store has no keystore file in place. The file is read as it
    is on disk, without its key-encryption key: the id, purpose and state are
    plain fields of it. A file that cannot be read, or that does not name
    exactly one active audit key, is refused: whether the key was replaced
    is then not known."""
    path = audit_log.parent.parent / "keys" / keystore.FILE_NAME
    try:
        data = keystore.read_regular(path, keystore.MAX_BYTES)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise KeyProviderError(
            f"cannot read the keystore at {path} ({exc.strerror}), so it is not "
            "known whether the audit key was replaced; the entry is not written"
        ) from None
    try:
        held = keystore.summary(data)["keys"]
    except keystore.KeystoreError:
        raise KeyProviderError(
            f"the keystore at {path} is not a keystore, so it is not known "
            "whether the audit key was replaced; the entry is not written"
        ) from None
    active = [
        k["id"] for k in held if k["purpose"] == "audit" and k["state"] == "active"
    ]
    if len(active) != 1:
        raise KeyProviderError(
            f"the keystore at {path} does not name one active audit key, so it "
            "is not known whether the audit key was replaced; the entry is not "
            "written"
        )
    return active[0]


def _refuse_a_replaced_key(f, end: int, mac_key, audit_log: Path) -> None:
    """Refuse an entry under an audit key other than the one the store's
    keystore file names as active. A process that loaded the key before the
    running kernel rotated it would otherwise write under the old key after
    entries under the new one, and every check of the log from then on would
    fail. The keystore decides, not a line of the log: anyone who can append
    to the log can write a line that names any key id, and such a line fails
    the check of the log as a forged line does. A line under a newer key of
    the ring still refuses when its MAC checks under that key, since the
    process holds every audit key and a forged line cannot pass.

    A rotation replaces the keystore before it writes an entry under the new
    key, and this runs under the log's exclusive lock, so no entry under the
    old key follows one under the new.

    With no keystore file in place the store is refused, unless a first
    keystore waits as keystore.json.first (it is announced before it is put
    in place): then the last keyed entry within the last 64 KiB before end
    is the record, and an id it names that this key's ring does not hold, or
    holds after this key, refuses."""
    ring = getattr(mac_key, "ring", None)
    key_id = getattr(mac_key, "id", None)
    if not ring or key_id is None:
        return
    current = _keystore_audit_key_id(audit_log)
    if current is None:
        first = audit_log.parent.parent / "keys" / (keystore.FILE_NAME + ".first")
        if not first.exists():
            raise KeyProviderError(
                "this audit key belongs to a keystore, and the store has no "
                "keystore file in place, so it is not known whether the audit "
                "key was replaced; the entry is not written"
            )
    elif current != key_id:
        raise ReplacedAuditKey(_REPLACED)
    ids = [i for i, _ in ring]
    start = max(0, end - _KEY_WINDOW)
    f.seek(start)
    lines = f.read(end - start).split(b"\n")
    first = 1 if start else 0
    for at in range(len(lines) - 1, first - 1, -1):
        line = lines[at]
        tail = _TAIL_FIELDS.search(line.rstrip(_WS))
        if tail is None or not tail.group(4):
            continue
        last = tail.group(3).decode() if tail.group(3) else None
        if current is not None:
            # The keystore names this key. A line under a newer key of the
            # ring counts only when its MAC checks under that key: the
            # process holds every audit key, so a forged line decides nothing.
            # The line that ends the scan must prove itself the same way and
            # chain to the start of the window, so a forged or copied line
            # or block ends nothing.
            if last in ids and ids.index(last) <= ids.index(key_id):
                if _line_mac_checks(line, dict(ring)[last]) and _chains(
                    lines, at, start > 0
                ):
                    return
                continue
            if last in ids and _line_mac_checks(line, dict(ring)[last]):
                raise ReplacedAuditKey(_REPLACED)
            continue
        index = 0 if last is None else (ids.index(last) if last in ids else len(ids))
        if index > ids.index(key_id):
            raise ReplacedAuditKey(_REPLACED)
        return


_KEYED_SINCE = (
    "the log holds keyed entries since this command read the store, so its "
    "entry is not written; run the command again"
)


def _refuse_a_keyless_command(f, end: int, action, mac_key) -> None:
    """Refuse a pin, card check, role change or reactivation with no MAC when
    the last 64 KiB of the log, read under the lock the caller holds, holds a
    line with one: a kernel started since the command looked, and its line
    would count for nothing. The command loads the key again and writes
    under it."""
    if mac_key is not None or action not in command_entries.KEYED_COMMAND_ACTIONS:
        return
    start = max(0, end - _KEY_WINDOW)
    f.seek(start)
    for line in f.read(end - start).split(b"\n"):
        tail = _TAIL_FIELDS.search(line.rstrip(_WS))
        if tail is not None and tail.group(4):
            raise ReplacedAuditKey(_KEYED_SINCE)


def _chains(lines: list, at: int, window_cut: bool) -> bool:
    """Whether every entry from the start of the window up to lines[at]
    links to the one before it. A block of lines copied to the tail breaks
    at its first line, so no line of it is taken for the last entry."""
    return all(_follows(lines, i, window_cut) for i in range(int(window_cut), at + 1))


def _follows(lines: list, at: int, window_cut: bool) -> bool:
    """Whether the entry lines[at] links to the entry before it: its
    prev_hash is that entry's hash, or the genesis hash for the first entry
    of the log. The first line of a window cut from the middle of the log
    has no line before it to compare."""
    tail = _TAIL_FIELDS.search(lines[at].rstrip(_WS))
    if tail is None:
        return False
    if at == 0:
        return tail.group(2).decode() == GENESIS_HASH
    if at == 1 and window_cut:
        return True
    before = _TAIL_FIELDS.search(lines[at - 1].rstrip(_WS))
    return before is not None and before.group(1) == tail.group(2)


def _line_mac_checks(line: bytes, key: bytes) -> bool:
    """Whether the entry in line carries a MAC that checks under key."""
    try:
        entry = json.loads(line)
        mac = entry.get("mac")
        return isinstance(mac, str) and hmac.compare_digest(_entry_mac(key, entry), mac)
    except (ValueError, TypeError, AttributeError):
        return False


_REPLACED = (
    "the audit key was replaced since this command read it, so its "
    "entry is not written; run the command again"
)


# Failed appends the file beside the log could not be made to hold, by log
# path: a disk that is full refuses that file as it refused the entry.
_UNWRITTEN: dict[str, dict] = {}
_NO_FAILURES = {"count": 0, "first": None, "last": None}


def _failures_file(audit_log: Path) -> Path:
    return Path(audit_log).with_name(FAILED_APPENDS_FILE)


def _read_failures(path: Path) -> dict:
    """The count in path, or none when it is absent. A file that cannot be
    read as a count still says that an append failed."""
    try:
        held = json.loads(path.read_bytes())
        count, first, last = held["count"], held["first"], held["last"]
        if type(count) is not int or count < 1:
            raise ValueError("not a count")
        if not isinstance(first, str) or not isinstance(last, str):
            raise TypeError("not a time")
    except FileNotFoundError:
        return dict(_NO_FAILURES)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return {"count": 1, "first": None, "last": None}
    return {"count": count, "first": first, "last": last}


def _merged(a: dict, b: dict) -> dict:
    times = [t for t in (a["first"], a["last"], b["first"], b["last"]) if t]
    return {
        "count": a["count"] + b["count"],
        "first": min(times, default=None),
        "last": max(times, default=None),
    }


def audit_failures(audit_log: Path) -> dict:
    """Appends to audit_log that failed and that no entry records yet:
    `count`, and the UTC times of the `first` and the `last`. Measured: read
    from the file beside the log and from this process's own count."""
    held = _read_failures(_failures_file(audit_log))
    return _merged(held, _UNWRITTEN.get(str(audit_log), _NO_FAILURES))


_FAILURE_LOCK = threading.Lock()


def _note_failure(audit_log: Path) -> None:
    """Count one failed append beside the log, or in this process when that
    file cannot be written either. Never raises: the append's own error is
    what the caller must see. The count is read, added to and written under a
    lock, to a file named for the process and the thread, so two failures at
    once are two counts."""
    now = datetime.now(timezone.utc).isoformat()
    one = {"count": 1, "first": now, "last": now}
    path = _failures_file(audit_log)
    with _FAILURE_LOCK:
        try:
            total = _merged(_read_failures(path), one)
            tmp = path.with_name(
                f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps(total).encode())
            os.replace(tmp, path)
        except OSError:
            key = str(audit_log)
            _UNWRITTEN[key] = _merged(_UNWRITTEN.get(key, _NO_FAILURES), one)


def _forget_failures(audit_log: Path, written: dict) -> None:
    """The failed appends counted in `written` are in the log now. Ones noted
    since stay counted: the count read, the count taken off it and the file
    written are one step under the lock that _note_failure takes."""
    key = str(audit_log)
    path = _failures_file(audit_log)
    with _FAILURE_LOCK:
        total = _merged(_read_failures(path), _UNWRITTEN.get(key, _NO_FAILURES))
        _UNWRITTEN.pop(key, None)
        left = total["count"] - written["count"]
        if left < 1:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
            return
        rest = {
            "count": left,
            "first": written["last"] or total["first"],
            "last": total["last"],
        }
        try:
            tmp = path.with_name(
                f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps(rest).encode())
            os.replace(tmp, path)
        except OSError:
            _UNWRITTEN[key] = rest


def _key_index(ring, entry: dict) -> int | None:
    """Which of a store's audit keys, oldest first, an entry is under: the
    one it names, or the first for an entry that names none, as every entry
    written before the store kept more than one is. None for a key the
    store does not hold."""
    named = entry.get("key")
    if named is None:
        return 0
    for index, (key_id, _) in enumerate(ring):
        if key_id == named:
            return index
    return None


def entry_mac_checks(mac_key: bytes, entry: dict) -> bool:
    """Whether an entry carries a MAC and it is the one its key gives:
    mac_key, or for a store with several audit keys the one the entry
    names."""
    mac = entry.get("mac")
    key = mac_key
    ring = getattr(mac_key, "ring", None)
    if ring:
        index = _key_index(ring, entry)
        if index is None:
            return False
        key = ring[index][1]
    return isinstance(mac, str) and hmac.compare_digest(_entry_mac(key, entry), mac)


# The fields a keyed or unkeyed entry ends with, as _write_entry writes
# them: its hash, the previous entry's, the id of the audit key it is under
# in a store with a keystore, and its MAC. Read from the end of the line,
# where nothing an agent supplies can stand: a detail's quotes are escaped.
_TAIL_FIELDS = re.compile(
    rb'"hash": "([0-9a-f]{64})", "prev_hash": "([0-9a-f]{64})"'
    rb'(?:, "key": "([0-9a-f]{32})")?(, "mac": "[0-9a-f]{64}")?\}\s*\Z'
)


@dataclass
class _Vouching:
    """The last keystore record of a log, and what its place in the log
    says: whether it links to the entry before it, the place of its audit
    key among the store's (oldest first), the latest place of any keyed
    entry before it, and the audit keys entries name that the store does
    not hold."""

    entry: dict | None = None
    linked: bool = False
    index: int = 0
    before: int = 0
    unheld: tuple = ()


def _vouching_record(audit_log: Path, ring) -> _Vouching:
    """One pass over the log for keystore_record_problem. Only keystore
    records are parsed; every other line is read for its last fields."""
    ids = [key_id for key_id, _ in ring or ()]
    found = _Vouching()
    prev_hash, latest, unheld = GENESIS_HASH, 0, set()
    audit_log = Path(audit_log)
    if not audit_log.exists():
        return found
    with _reading(audit_log) as f:
        for line in _entry_lines(f):
            tail = _TAIL_FIELDS.search(line.rstrip(_WS))
            if tail is None:  # an entry from before the chain had links
                prev_hash = None
                continue
            stored, prev, key_id, keyed = tail.groups()
            index = 0
            if key_id is not None:
                name = key_id.decode()
                if ids and name not in ids:
                    unheld.add(name)
                index = ids.index(name) if name in ids else len(ids)
            if b'"keystore_' in line:
                entry = _parse_entry(line)
                if entry is not None and entry.get("action") in KEYSTORE_ACTIONS:
                    found = _Vouching(
                        entry=entry,
                        linked=(
                            prev_hash is not None
                            and prev.decode() == prev_hash
                            and entry.get("hash")
                            == SovereignDataPlane._entry_hash(entry)
                        ),
                        index=index,
                        before=latest,
                        unheld=tuple(sorted(unheld)),
                    )
            if keyed:
                latest = max(latest, index)
            prev_hash = stored.decode()
    return found


def keystore_record_problem(
    audit_log: Path, mac_key: bytes, digest: str
) -> tuple[str | None, str | None]:
    """Whether the audit log vouches for the keystore file with this
    SHA-256. (None, None) when its last keystore record names this file and
    no other. When that record announced a change from one file to another
    and nothing says how it ended, either file is taken: (None, COMPLETED)
    for the file after and (None, NOT_COMPLETED) for the file before, which
    is what a run cut short on either side of the replacement leaves.
    Otherwise the problem, in words. The record must carry a MAC under
    mac_key."""
    found = _vouching_record(audit_log, getattr(mac_key, "ring", None))
    entry = found.entry
    details = entry.get("details") if entry else None
    if entry is None:
        return "the audit log has no record of a keystore", None
    if not isinstance(details, dict):
        details = {}
    checks = entry_mac_checks(mac_key, entry)
    if found.unheld:
        # A keystore that lacks an audit key the log has used is older than
        # the log, whatever its last record says; only an administrator's
        # acceptance that names those keys, in its place, vouches for it.
        lost = sorted(details.get("audit_keys_lost") or [])
        if (
            checks
            and found.linked
            and entry["action"] == KEYSTORE_ACCEPTED
            and details.get("sha256") == digest
            and lost == list(found.unheld)
        ):
            return None, None
        return (
            "the audit log has entries under audit keys this keystore does not "
            f"hold ({', '.join(k[:16] for k in found.unheld)}): the keystore is "
            "older than the log. If it was restored from an older bundle on "
            f"purpose, an administrator records that with `{ACCEPT_KEYSTORE}`, "
            "which names the keys lost"
        ), None
    if not checks:
        return (
            "the audit log's last keystore record does not check under this "
            "keystore's audit key"
        ), None
    if not found.linked:
        # A record copied from where it was written, or one written under
        # another chain: it vouches for nothing at the end of this log.
        return (
            "the audit log's last keystore record does not follow the entry "
            "before it: the log was changed after it was written"
        ), None
    if found.index < found.before:
        return (
            "the audit log's last keystore record is under an audit key that was "
            "replaced before it"
        ), None
    before = details.get("previous")  # only a change announced holds one
    if details.get("sha256") == digest:
        return None, (COMPLETED if before is not None else None)
    if before is not None and before == digest:
        return None, NOT_COMPLETED
    return (
        "the audit log last recorded another keystore file: an older copy may "
        "have been put back"
    ), None


def last_audit_entry(audit_log: Path, needle: bytes, wanted=None) -> dict | None:
    """The last entry whose line holds needle and that wanted(entry) is true
    for, or None. Only lines that hold needle are parsed. The entry is
    returned as written: nothing about it is checked here."""
    audit_log = Path(audit_log)
    if not audit_log.exists():
        return None
    found = None
    with _reading(audit_log) as f:
        for line in _entry_lines(f):
            if needle in line:
                entry = _parse_entry(line)
                if entry is not None and (wanted is None or wanted(entry)):
                    found = entry
    return found


@contextlib.contextmanager
def _reading(audit_log: Path):
    """The log open for reading under a shared lock. append_audit writes under
    the exclusive one, so a reader never sees a line half written: Linux makes
    the bytes of one write() visible page by page."""
    with open(audit_log, "rb") as f:
        fcntl.flock(f, fcntl.LOCK_SH)
        yield f


def _parse_entry(line: bytes) -> dict | None:
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return (
        entry
        if isinstance(entry, dict) and isinstance(entry.get("hash"), str)
        else None
    )


def _entry_lines(f):
    """The log's non-blank lines up to its last entry. A tail a crash cut
    short is not one: append_audit sets it aside at the next append, and
    until then a reader neither parses it nor counts it."""
    end = _last_entry(f)[0]
    f.seek(0)
    read = 0
    for line in f:
        if read >= end:
            return
        read += len(line)
        if line.strip(_WS):
            yield line


def _last_entry(f) -> tuple[int, str, bool]:
    """(end, hash, terminated) of the last line that parses as an entry in
    an open binary log, scanning back from the end. end is the offset just
    after it, after its newline if it has one. (0, GENESIS_HASH, True) when
    there is none."""
    size = f.seek(0, os.SEEK_END)
    window = 4096
    while True:
        start = max(0, size - window)
        f.seek(start)
        parts = f.read(size - start).split(b"\n")
        spans, pos = [], start
        for k, part in enumerate(parts):
            terminated = k < len(parts) - 1
            spans.append((pos, part, terminated))
            pos += len(part) + terminated
        # A window that does not start the file may cut its first line.
        for pos, part, terminated in reversed(spans[1:] if start else spans):
            entry = _parse_entry(part) if part.strip(_WS) else None
            if entry is not None:
                return pos + len(part) + terminated, entry["hash"], terminated
        if start == 0:
            return 0, GENESIS_HASH, True
        window *= 2


# FS_IOC_GETFLAGS, _IOR('f', 1, long), as x86_64 and aarch64 encode it, and
# the flag chattr +a sets.
_GETFLAGS = 0x80000000 | (struct.calcsize("l") << 16) | (ord("f") << 8) | 1
_APPEND_ONLY = 0x20


def append_only(path: Path) -> bool | None:
    """Whether the file system holds path append-only (chattr +a): True,
    False, or None when the file is missing or the file system cannot say."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        flags = bytearray(struct.calcsize("l"))
        fcntl.ioctl(fd, _GETFLAGS, flags)
    except OSError:
        return None
    finally:
        os.close(fd)
    return bool(struct.unpack("l", flags)[0] & _APPEND_ONLY)


def _set_aside_tail(
    f, audit_log: Path, end: int, tail: bytes, prev: str, mac_key
) -> str:
    """Keep tail in a new file beside the log, cut it from the log, record
    that in the chain, and return the new last hash. An append-only log
    cannot be cut: the copy is taken back and the error says what an
    administrator has to do."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    aside = audit_log.with_name(f"{audit_log.name}.damaged-{stamp}-{end}")
    if not publish_new_file(aside, tail):
        raise OSError(
            errno.EEXIST, f"{aside} already exists; the audit log was not changed"
        )
    try:
        os.ftruncate(f.fileno(), end)
    except PermissionError:
        aside.unlink()
        raise PermissionError(
            errno.EPERM,
            f"{audit_log} is append-only and ends in {len(tail)} bytes that are "
            "not an entry, which cannot be cut from it. As an administrator, "
            f"clear the flag (chattr -a {audit_log}), start the kernel once so "
            "the bytes are set aside, and set the flag again",
        ) from None
    os.fsync(f.fileno())
    digest = hashlib.sha256(tail).hexdigest()
    logger.error(
        "Audit log ended in %d bytes that are not an entry; kept as %s",
        len(tail),
        aside.name,
    )
    details = {"bytes": len(tail), "sha256": digest, "kept_as": aside.name}
    return _write_entry(f, prev, TAIL_SET_ASIDE, "system", aside.name, details, mac_key)


def _write_entry(f, prev, action, actor, resource, details, mac_key) -> str:
    entry = asdict(
        AuditEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            action=action,
            actor=actor,
            resource=resource,
            details=details,
            hash="",
            prev_hash=prev,
        )
    )
    if mac_key is not None:
        key_id = getattr(mac_key, "id", None)
        if key_id is not None:
            # Which of the store's audit keys this entry is under. Covered
            # by the MAC and the hash like every other field.
            entry["key"] = key_id
        entry["mac"] = _entry_mac(mac_key, entry)
    entry["hash"] = SovereignDataPlane._entry_hash(entry)
    f.write((json.dumps(entry) + "\n").encode())
    return entry["hash"]


@contextlib.contextmanager
def _exclusive(audit_log: Path):
    """The log open for appending with its exclusive lock held. A plain append
    to the same log from this thread inside the block raises: it would wait
    for a lock this thread holds."""
    make_private_dir(Path(audit_log).parent)
    fd = os.open(audit_log, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        inside = _inside()
        info = os.fstat(f.fileno())
        key = (info.st_dev, info.st_ino)
        inside.add(key)
        try:
            yield f
        finally:
            inside.discard(key)


def audit_anchor(audit_log: Path) -> dict:
    """Entry count and tail hash, to keep off the machine. A later log that
    is shorter, or holds another entry at that position, fails against it."""
    count, tail = 0, GENESIS_HASH
    if Path(audit_log).exists():
        with _reading(audit_log) as f:
            for line in f:
                if line.strip(_WS):
                    count += 1
                    tail = json.loads(line)["hash"]
    return {"entries": count, "tail": tail}


@dataclass
class _Chain:
    """Where a check of the audit chain stands after some entries."""

    prev: str = GENESIS_HASH
    chained: bool = False
    keyed: bool = False
    # Where in the store's audit keys, oldest first, the last keyed entry's
    # key is. An entry under an earlier key than the one before it fails.
    key_index: int = 0
    count: int = 0
    want: int | None = None
    at_want: str | None = None
    # Entries written before the log had a key, and the hash of the last of
    # them. They verify only once a keyed legacy_history entry names both.
    unkeyed: int = 0
    unkeyed_tail: str = GENESIS_HASH
    attested: bool = False
    # The pin, card check, role change and reactivation actions a keyed line
    # or marker has cut over so far (command_entries.py). Immutable: a saved
    # copy of the state shares it.
    cut: frozenset = frozenset()


def _unique(pairs: list) -> dict:
    """pairs as a dict; a repeated key raises. json.loads keeps the last of
    two, so an entry could show one value and be hashed with the other."""
    entry = {}
    for key, value in pairs:
        if key in entry:
            raise ValueError(f"{key!r} twice")
        entry[key] = value
    return entry


def _check_entries(lines, chain: _Chain, mac_key: bytes | None) -> str | None:
    """Check each entry line in turn, advancing chain. The first problem
    found, or None."""
    for line in lines:
        if not line.strip(_WS):
            continue
        try:
            # As written: UTF-8 (json.loads would also take UTF-16 bytes) with
            # each key once, so the line says exactly what was hashed.
            entry = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
            stored = entry["hash"]
            action = entry.get("action")
            if not isinstance(action, str) or not isinstance(stored, str):
                raise TypeError
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return "unreadable entry"
        chain.count += 1
        count = chain.count
        if "prev_hash" in entry:
            chain.chained = True
            if entry["prev_hash"] != chain.prev:
                return f"broken chain at entry {count}"
        elif chain.chained:
            return f"unchained entry {count}"
        if stored != SovereignDataPlane._entry_hash(entry):
            return f"entry {count} does not match its hash"
        if "mac" in entry:
            chain.keyed = True
            mac = entry["mac"]
            key = mac_key
            ring = getattr(mac_key, "ring", None)
            if ring:
                index = _key_index(ring, entry)
                if index is None:
                    return f"entry {count} names an audit key this store does not hold"
                if index < chain.key_index:
                    return (
                        f"entry {count} is under an audit key that was replaced "
                        "before it"
                    )
                chain.key_index = index
                key = ring[index][1]
            if mac_key is not None and not (
                isinstance(mac, str)
                and mac.isascii()
                and hmac.compare_digest(mac, _entry_mac(key, entry))
            ):
                return f"entry {count} has a bad MAC"
            if action == LEGACY_HISTORY and mac_key is not None:
                vouched = {"entries": chain.unkeyed, "tail": chain.unkeyed_tail}
                if (
                    chain.attested
                    or not chain.unkeyed
                    or entry.get("details") != vouched
                ):
                    return f"entry {count} attests history that is not there"
                chain.attested = True
            # Only a check given a key reads the cut; the MAC above held when
            # it was given one.
            chain.cut = command_entries.cut_after(chain.cut, entry)
        elif mac_key is not None:
            if action in ALWAYS_KEYED:
                return f"entry {count} ({action}) has no MAC"
            if command_entries.lacks_mac_after_cut(chain.cut, entry):
                return (
                    f"entry {count} ({action}) has no MAC after keyed entries "
                    "of its kind"
                )
            if action not in KEYLESS_ACTIONS:
                if chain.keyed:
                    return f"entry {count} has no MAC after keyed entries"
                chain.unkeyed += 1
                chain.unkeyed_tail = stored
        if count == chain.want:
            chain.at_want = stored
        chain.prev = stored
    return None


def _unattested(chain: _Chain, mac_key: bytes | None) -> str | None:
    """The problem with a log whose unkeyed history nobody has vouched for."""
    if mac_key is None or not chain.unkeyed or chain.attested:
        return None
    return (
        f"{chain.unkeyed} unkeyed entries from before the key are not attested; "
        "run audit adopt-legacy"
    )


def scan_audit_chain(
    audit_log: Path, mac_key: bytes | None
) -> tuple[str | None, _Chain]:
    """The chain state after every entry, without the attestation rule, and
    the first problem found. For `audit adopt-legacy`."""
    chain = _Chain()
    audit_log = Path(audit_log)
    if not audit_log.exists():
        return None, chain
    with _reading(audit_log) as f:
        return _check_entries(f, chain, mac_key), chain


def _anchored_chain(anchor: dict | None) -> _Chain:
    chain = _Chain(want=(anchor or {}).get("entries"))
    if chain.want == 0:
        chain.at_want = GENESIS_HASH
    return chain


def _against_anchor(chain: _Chain, anchor: dict | None) -> str | None:
    if anchor is not None:
        if chain.count < chain.want:
            return f"log has {chain.count} entries, the anchor recorded {chain.want}"
        if chain.at_want != anchor.get("tail"):
            return f"entry {chain.want} is not the one the anchor recorded"
    return None


def check_audit_chain(
    audit_log: Path, mac_key: bytes | None = None, anchor: dict | None = None
) -> str | None:
    """None when the log verifies, else the first problem found. Without
    mac_key, MACs are not checked."""
    audit_log = Path(audit_log)
    chain = _anchored_chain(anchor)
    if audit_log.exists():
        with _reading(audit_log) as f:
            reason = _check_entries(f, chain, mac_key) or _unattested(chain, mac_key)
        if reason:
            return reason
    return _against_anchor(chain, anchor)


def checked_copy(
    audit_log: Path, mac_key: bytes | None = None, anchor: dict | None = None
):
    """The log's bytes in an unnamed temporary file beside it, and the first
    problem a check of exactly those bytes found, or None. The shared lock
    is held only while the bytes are copied and checked, so whoever reads
    the copy, however slowly, never holds up an append. After a problem
    the rest of the log is copied unchecked; after a check that passed,
    nothing more is, since the lock is advisory and a writer that ignores
    it could have added a line no check has seen."""
    audit_log = Path(audit_log)
    chain = _anchored_chain(anchor)
    if not audit_log.exists():
        return _against_anchor(chain, anchor), io.BytesIO()
    copy = tempfile.TemporaryFile(dir=audit_log.parent)  # noqa: SIM115 - caller closes
    try:
        with _reading(audit_log) as f:

            def lines():
                for line in f:
                    copy.write(line)
                    yield line

            reason = _check_entries(lines(), chain, mac_key)
            if reason:
                shutil.copyfileobj(f, copy)
        reason = reason or _unattested(chain, mac_key) or _against_anchor(chain, anchor)
        copy.seek(0)
    except BaseException:
        copy.close()
        raise
    return reason, copy


def _check_appended(
    audit_log: Path,
    mac_key: bytes | None,
    mark: tuple | None,
    resumed: list | None = None,
) -> tuple[str | None, tuple | None]:
    """check_audit_chain without an anchor, resuming from mark, the result
    of the last check that passed: (bytes checked, their SHA-256, chain).

    Those bytes are read and hashed again, and must be the same; then only
    what follows them is checked, from the chain state they left. A log
    that is shorter or differs anywhere in them is checked in full. The
    result is always the one a full check gives. Returns the problem or
    None, and the mark for the next call (None after a failure)."""
    audit_log = Path(audit_log)
    if not audit_log.exists():
        return None, None
    f = open(audit_log, "rb")  # noqa: SIM115 - closed below
    try:
        # The shared lock is held only to see how far the log reaches. The
        # bytes read before are hashed again and the new lines are checked
        # through this descriptor, up to that end and with no lock held: the log
        # is append-only, so no append waits for the check.
        fcntl.flock(f, fcntl.LOCK_SH)
        try:
            end = os.fstat(f.fileno()).st_size
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
        hasher, offset, chain = hashlib.sha256(), 0, _Chain()
        if mark is not None:
            length, digest, saved = mark
            remaining = length if length <= end else -1
            while remaining > 0:
                chunk = f.read(min(remaining, 1 << 20))
                if not chunk:
                    break
                hasher.update(chunk)
                remaining -= len(chunk)
            if remaining == 0 and hmac.compare_digest(hasher.hexdigest(), digest):
                offset, chain = length, dataclasses.replace(saved)
                if resumed is not None:
                    resumed.append(True)
            else:
                f.seek(0)
                hasher = hashlib.sha256()
        position = offset
        f.seek(offset)

        before_tail = None

        def complete_lines():
            # Only whole lines move the mark, so a line still being written
            # is read again next time. The mark's chain state must stop there
            # too: it is taken before that line is checked.
            nonlocal offset, before_tail, position
            while position < end:
                line = f.readline(end - position)
                if not line:
                    return
                position += len(line)
                if line.endswith(b"\n"):
                    hasher.update(line)
                    offset += len(line)
                else:
                    before_tail = dataclasses.replace(chain)
                yield line

        reason = _check_entries(complete_lines(), chain, mac_key) or _unattested(
            chain, mac_key
        )
    finally:
        f.close()
    if reason:
        return reason, None
    state = chain if before_tail is None else before_tail
    return None, (offset, hasher.hexdigest(), dataclasses.replace(state))
