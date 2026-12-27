"""Keys for the local AI gateway: one key lets one sponsored agent call
(docs/AGENT_IDENTITY.md, Gateway keys).

A key is the text `ngk_<id>_<secret>`: the id is 16 random bytes in hex and
the secret 32 random bytes in URL-safe base64, both from rng.random_bytes.
The store keeps the SHA-256 of the secret and never the secret. A key is
bound to one agent, the SHA-256 of the manifest that agent had when the key
was minted, and the user ids it may be presented from.

Files, under `sovereign/gateway/`, mode 0600 in a directory of mode 0700:

    keys.json   every key record: id, agent, manifest, uids, dates, state
    .lock       held while keys.json is read and replaced

keys.json is not trusted alone. A record counts only when the audit log
holds a `gateway_key_minted` entry, under the audit key, that names the
record's id and the SHA-256 of its lasting fields: the log's entries are
keyed, the file is not. A `gateway_key_revoked` entry revokes a key, and a
keyed `gateway_key_minted` entry that renews a key retires it, whatever
the file says. The log is
read whole and its chain checked first: a log whose chain does not hold
lets no key through.

Nothing here writes a key, a secret or a verifier to a log line, an error
or an audit entry: those name the key's id and words from a closed list.
"""

import base64
import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import (
    _Chain,
    _check_entries,
    _keep_aside,
    _parse_entry,
    _replace_file,
    append_audit,
    entry_mac_checks,
    rng,
)
from .agent_manifest import (
    SPONSOR_ROLE,
    TIME_FORMAT,
    ManifestError,
    agent_name_problem,
    canonical,
    check_agent,
    read_record,
)
from .keys import (
    _sync_directory,
    _write_synced,
    make_private_dir,
    provider_from_env,
)
from .keys_cli import MigrationError

KEYS_VERSION = 1
GATEWAY_DIR = "gateway"
KEYS_FILE = "keys.json"
LOCK_FILE = ".lock"
STAGED_SUFFIX = ".next"  # a successor waits under <key file>.next
MAX_BYTES = 1024 * 1024  # keys.json
KEY_FILE_BYTES = 256  # a file that holds one key
ID_BYTES = 16
SECRET_BYTES = 32
DEFAULT_HOURS = 24
MAX_HOURS = 168  # a key lasts a week at most
DEFAULT_RENEW_DAYS = 30
MAX_RENEW_DAYS = 90
MAX_UIDS = 16
MAX_UID = 2**32 - 2
KEPT_DAYS = 30  # a record stays this long after its last date
LOG_MAX_BYTES = 1024**3  # an audit log larger than this lets no key through
LOG_LINE_BYTES = 1024 * 1024  # nor does one with a longer line
LOCK_SECONDS = 5.0  # the longest wait for the audit log's shared lock
MINT_LABEL = b"ngari-gateway-key-v1"  # what a card signs to mint a key
KERNEL_ACTOR = "kernel"

MINTED = "gateway_key_minted"
RENEWED = "gateway_key_renewed"
REVOKED = "gateway_key_revoked"
REFUSED = "gateway_refused"
MINT_REFUSED = "gateway_key_mint_refused"
RUN_ENDED = "run"  # the reason of the revocation that ends a run's key

ACTIVE, RETIRED, REVOKED_STATE = "active", "retired", "revoked"
STATES = (ACTIVE, RETIRED, REVOKED_STATE)
# The fields of a record. The mint entry vouches for all but the last two,
# which change when a key is renewed or revoked.
CHANGING = ("state", "successor")
FIELDS = frozenset(
    {
        "id", "agent", "manifest_sha256", "uids", "hours", "minted_at",
        "not_after", "renew_until", "verifier", "renews", *CHANGING,
    }
)  # fmt: skip

# Why a presented key is refused. A closed list: nothing of the key is in it.
MALFORMED = "malformed"
BAD_KEY = "bad key"
NOT_RECORDED = "not recorded"
KEY_REVOKED = "revoked"
KEY_RETIRED = "retired"
EXPIRED = "expired"
WRONG_UID = "wrong uid"
SUSPENDED = "suspended"
PAUSED = "paused"
NOT_SPONSORED = "not sponsored"
SUPERSEDED = "superseded"
UNREADABLE = "store unreadable"
LOG_UNREADABLE = "log unreadable"
LOG_BROKEN = "log broken"
CLOCK = "clock"
NOT_RENEWABLE = "not renewable"

_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_KEY = re.compile(r"ngk_([0-9a-f]{32})_([A-Za-z0-9_-]{43})", re.ASCII)
# Compared with when no record has the presented id, so that an unknown id
# takes the comparison a known one takes.
_NO_VERIFIER = "0" * 64


class KeyRefused(Exception):
    """A presented key does not let its caller through. str() is the
    reason, one of the words above; key is the id of the record the
    secret matched, or None when no secret matched."""

    def __init__(self, reason: str, key: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.key = key


def keys_path(store: Path) -> Path:
    return Path(store) / GATEWAY_DIR / KEYS_FILE


def audit_log_path(store: Path) -> Path:
    return Path(store) / "audit" / "sovereign_audit.log"


def audit_key(store: Path, environ: Mapping[str, str]):
    """The store's audit key, from its key provider. Never made here."""
    provider = provider_from_env(Path(store) / "keys", environ)
    return provider.working_keys(may_create=False).audit


def verifier(secret: str) -> str:
    """What the store keeps of a secret: its SHA-256."""
    return hashlib.sha256(secret.encode()).hexdigest()


def record_sha256(record: dict) -> str:
    """The SHA-256 of a record's lasting fields, as its mint entry names it."""
    lasting = {k: v for k, v in record.items() if k not in CHANGING}
    return hashlib.sha256(canonical(lasting)).hexdigest()


def mint_message(body: dict) -> bytes:
    """What the card signs to mint a key."""
    return MINT_LABEL + b"\0" + canonical(body)


def _moment(value) -> datetime | None:
    """The time a TIME_FORMAT string gives, or None when it is not one."""
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def uids_problem(uids) -> str | None:
    """None when uids is a list of 1 to MAX_UIDS different user ids."""
    if (
        not isinstance(uids, list)
        or not 1 <= len(uids) <= MAX_UIDS
        or any(type(uid) is not int or not 0 <= uid <= MAX_UID for uid in uids)
        or len(set(uids)) != len(uids)
    ):
        return f"a key names 1 to {MAX_UIDS} different user ids of 0 to {MAX_UID}"
    return None


def _well_formed(record) -> bool:
    return (
        isinstance(record, dict)
        and set(record) == FIELDS
        and all(
            isinstance(record[name], str) and bool(pattern.fullmatch(record[name]))
            for name, pattern in (
                ("id", _ID), ("manifest_sha256", _SHA), ("verifier", _SHA),
            )
        )
        and agent_name_problem(record["agent"]) is None
        and uids_problem(record["uids"]) is None
        and type(record["hours"]) is int
        and 1 <= record["hours"] <= MAX_HOURS
        and all(
            _moment(record[name]) is not None
            for name in ("minted_at", "not_after", "renew_until")
        )
        and record["state"] in STATES
        and all(
            record[name] is None
            or (isinstance(record[name], str) and bool(_ID.fullmatch(record[name])))
            for name in ("renews", "successor")
        )
    )  # fmt: skip


class _Unreadable(Exception):
    """keys.json is there and is not a key store this code can read."""


def _parse(data: bytes) -> dict[str, dict]:
    """The records in the bytes of keys.json, by id. One record that is not
    well formed makes the whole file unreadable: no key is let through on
    the strength of a file that was damaged or edited by hand."""
    if len(data) > MAX_BYTES:
        raise _Unreadable
    try:
        held = json.loads(data)
    except (ValueError, RecursionError):
        raise _Unreadable from None
    if (
        not isinstance(held, dict)
        or set(held) != {"version", "keys"}
        or type(held["version"]) is not int
        or held["version"] != KEYS_VERSION
        or not isinstance(held["keys"], list)
    ):
        raise _Unreadable
    records = {}
    for record in held["keys"]:
        if not _well_formed(record) or record["id"] in records:
            raise _Unreadable
        records[record["id"]] = record
    return records


def _open_regular(path: Path, flags: int = 0) -> int:
    """A descriptor for the regular file at path. Anything else under that
    name is refused with OSError and never waited on: opening a FIFO to
    read blocks until someone writes to it."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | flags)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a regular file")
    return fd


def new_key(environ: Mapping[str, str] | None = None) -> tuple[str, str]:
    """A new key's id and secret, from the approved generator in FIPS mode."""
    key_id = rng.random_bytes(ID_BYTES, environ).hex()
    secret = base64.urlsafe_b64encode(rng.random_bytes(SECRET_BYTES, environ))
    return key_id, secret.rstrip(b"=").decode()


def _stale(record: dict, now: datetime) -> bool:
    """Whether a record's last date is KEPT_DAYS or more behind now."""
    last = max(_moment(record["not_after"]), _moment(record["renew_until"]))
    return now - last >= timedelta(days=KEPT_DAYS)


@dataclass
class _Facts:
    """What the audit log says of keys. minted: the (id, record SHA-256)
    pairs of mint entries whose MAC checks. revoked: the ids any revocation
    names. successors: for each id a keyed mint entry renews, the key that
    entry mints; that retires the id. renewed: the ids a renewal entry
    names, which only tells a renewal from one not yet recorded. claimed:
    every successor any mint entry names for an id, keyed or not, which
    only revocation follows."""

    minted: set = field(default_factory=set)
    revoked: set = field(default_factory=set)
    successors: dict = field(default_factory=dict)
    renewed: set = field(default_factory=set)
    claimed: dict = field(default_factory=dict)
    runs: set = field(default_factory=set)

    def after(self, key_id: str, record: dict | None) -> set:
        """Every id that came after key_id by renewal, as the log or the
        record gives it."""
        found = set(self.claimed.get(key_id, ()))
        if record is not None and record["successor"] is not None:
            found.add(record["successor"])
        return found


def _an_id(value) -> bool:
    return isinstance(value, str) and bool(_ID.fullmatch(value))


def _share(f) -> None:
    """The log's shared lock, waited for LOCK_SECONDS at most: a writer
    that holds it longer lets no key through. It is held only while the
    log's size is taken, never for the read."""
    deadline = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise KeyRefused(LOG_UNREADABLE) from None
            time.sleep(0.05)


_KEY_ACTIONS = frozenset({MINTED, RENEWED, REVOKED})


_FIELD_ORDER = (
    "timestamp", "action", "actor", "resource", "details", "hash", "prev_hash",
)  # fmt: skip


def _as_written(entry: dict, line: bytes) -> bool:
    """Whether line is a chained entry as the data plane writes it
    (_write_entry): its fields in that order, then the audit key's id and
    the MAC when it has them, dumped by json.dumps with its default
    separators and ASCII escapes, then a newline. The last line of a log
    may lack the newline."""
    names = tuple(entry)
    order = _FIELD_ORDER + tuple(n for n in ("key", "mac") if n in entry)
    written = (json.dumps(entry) + "\n").encode()
    return names == order and line in (written, written[:-1])


class _Lines:
    """The lines of an open log from where it stands up to size bytes, read
    one at a time, none longer than LOG_LINE_BYTES. Each line is parsed
    once: the entries whose parsed action is a gateway key action are
    kept, so no spelling of the action hides one. A chained entry whose
    bytes are not what the data plane writes for it refuses the log
    (LOG_BROKEN): the hash and MAC cover the parsed entry, and only the
    one spelling of it is let stand. good is the length of the lines read
    up to the one the check stopped at, and tail the last of those. short
    says the file ended ahead of size: it changed while it was read."""

    def __init__(self, f, size: int):
        self.f = f
        self.left = size
        self.named = []
        self.last = None
        self.good = 0
        self.tail = b""
        self.short = False
        self._pending = b""

    def __iter__(self):
        while self.left > 0:
            line = self.f.readline(min(LOG_LINE_BYTES + 1, self.left))
            if not line:
                self.short = True
                return
            if len(line) > LOG_LINE_BYTES:
                raise KeyRefused(LOG_UNREADABLE)
            self.left -= len(line)
            self._settle(line)
            self.last = line
            entry = _parse_entry(line)
            if "prev_hash" in (entry or {}) and not _as_written(entry, line):
                raise KeyRefused(LOG_BROKEN)
            action = entry.get("action") if entry is not None else None
            if isinstance(action, str) and action in _KEY_ACTIONS:
                self.named.append(entry)
            yield line
        self._settle(b"")

    def _settle(self, line: bytes) -> None:
        """Count the line read last as checked, and wait with this one."""
        if self._pending:
            self.good += len(self._pending)
            self.tail = self._pending
        self._pending = line

    def torn(self) -> bool:
        """Whether the line the check stopped at and every line after it
        are no entry: the tail a write cut short leaves, which the next
        append sets aside."""
        if self.last is None or _parse_entry(self.last) is not None:
            return False
        return all(_parse_entry(line) is None for line in self._rest())

    def _rest(self):
        while self.left > 0:
            line = self.f.readline(min(LOG_LINE_BYTES + 1, self.left))
            if not line:
                self.short = True
                return
            if len(line) > LOG_LINE_BYTES:
                raise KeyRefused(LOG_UNREADABLE)
            self.left -= len(line)
            yield line


class _Short(Exception):
    """The log ended ahead of the size taken: it changed while it was read."""


@dataclass
class _Scan:
    """How far a store has read the audit log: the log's (device, inode,
    size, mtime) when it was read, the bytes read up to the last whole
    entry, the last line of those, the chain there and the facts so far."""

    stamp: tuple = ()
    offset: int = 0
    tail: bytes = b""
    chain: _Chain = field(default_factory=_Chain)
    facts: _Facts = field(default_factory=_Facts)


class GatewayKeys:
    """The key store of one data directory. mac_key is the store's audit
    key: without it no mint entry can be checked and no key is let through.
    audit(action, actor, resource, details) writes an audit entry; the
    default appends to the store's log under mac_key."""

    def __init__(self, store: Path, mac_key, audit=None):
        self.store = Path(store)
        self.path = keys_path(self.store)
        self.audit_log = audit_log_path(self.store)
        self._mac_key = mac_key
        self._audit = audit or self._append
        self._loaded = None  # (keys.json's stamp, the log's, the records)
        self._scan = None  # how far the audit log has been read
        self._raw = b""  # the bytes of keys.json as read last
        self._locks = 0
        self._thread_lock = threading.RLock()

    def _append(self, action: str, actor: str, resource: str, details: dict) -> None:
        append_audit(self.audit_log, action, actor, resource, details, self._mac_key)

    # -- reading ---------------------------------------------------------------

    def records(self) -> dict[str, dict]:
        """Every record by id, as the file and the audit log together give
        it: `recorded` says whether the log holds the record's mint entry,
        `renewal_recorded` whether it holds the entry that says a renewal
        of the record is in place, and `state` and `successor` take a
        revocation or a renewal the log holds. A revocation carries down to
        every key that came after. A revoked or retired state that only
        the file holds is a revocation; with the audit key at hand its
        gateway_key_revoked entry, reason `file`, is written here, so that
        putting the file back does not undo it. Without the audit key
        nothing is written. Worked out again whenever keys.json or the log
        changed. KeyRefused(UNREADABLE) when the file cannot be read, and
        the reasons of _log_facts for the log."""
        try:
            fd = _open_regular(self.path, os.O_NOFOLLOW)
        except FileNotFoundError:
            return {}
        except OSError:
            raise KeyRefused(UNREADABLE) from None
        try:
            with os.fdopen(fd, "rb") as f:
                seen = os.fstat(fd)
                stamp = (
                    seen.st_dev, seen.st_ino, seen.st_size, seen.st_mtime_ns,
                    seen.st_ctime_ns,
                )  # fmt: skip
                if self._loaded is None or self._loaded[0] != stamp:
                    data = f.read(MAX_BYTES + 1)
                    _parse(data)
                    self._raw, self._loaded = data, None
        except (OSError, _Unreadable):
            raise KeyRefused(UNREADABLE) from None
        facts, log_stamp = self._log_facts()
        if self._loaded is not None and self._loaded[1] == log_stamp:
            return self._loaded[2]
        records = _parse(self._raw)
        file_only = []
        for key_id, record in records.items():
            record["recorded"] = (key_id, record_sha256(record)) in facts.minted
            record["renewal_recorded"] = key_id in facts.renewed
            successor = facts.successors.get(key_id)
            if key_id in facts.revoked:
                record["state"] = REVOKED_STATE
            elif record["state"] == REVOKED_STATE:
                file_only.append(record)
            elif successor is not None:
                record["state"], record["successor"] = RETIRED, successor
            elif record["state"] == RETIRED:
                # No keyed mint entry names the renewal, so no successor is
                # known for sure: the key is revoked instead.
                record["state"] = REVOKED_STATE
                file_only.append(record)
        for record in list(records.values()):
            if record["state"] == REVOKED_STATE:
                self._carry(records, facts, record["id"])
        if self._mac_key is not None:
            for record in file_only:
                self._audit(
                    REVOKED, "kernel", record["agent"],
                    {"key": record["id"], "reason": "file"},
                )  # fmt: skip
        self._loaded = (stamp, log_stamp, records)
        return records

    @staticmethod
    def _carry(records: dict, facts: _Facts, key_id: str) -> None:
        """Revoke every record that came after key_id by renewal."""
        todo, seen = [key_id], {key_id}
        while todo:
            current = todo.pop()
            for after in facts.after(current, records.get(current)) - seen:
                seen.add(after)
                todo.append(after)
                if after in records:
                    records[after]["state"] = REVOKED_STATE

    def _log_facts(self) -> tuple[_Facts, tuple | None]:
        """What the audit log says of keys (_Facts), and the log's stamp.
        The log's size is taken under its shared lock, and the log is then
        read up to that size without the lock, so appends never wait for
        a reader; what is appended meanwhile is read the next time. Each
        entry is checked as `audit verify` checks it: its hash, its link to
        the entry ahead of it and, with the audit key, its MAC. A tail a
        write cut short is not read. A log that only grew is read on from
        where the last read stopped; one that changed otherwise is read
        again whole. KeyRefused(LOG_BROKEN) when the chain does not hold or
        a chained entry is not written as the data plane writes it, and
        KeyRefused(LOG_UNREADABLE) when the log cannot be read, is larger
        than LOG_MAX_BYTES, has a line longer than LOG_LINE_BYTES or its
        lock is held LOCK_SECONDS. A missing log says nothing. A log that
        changed while it was read is read again, once, by the same rules; a
        second such read is KeyRefused(LOG_UNREADABLE). What a read that fails had
        checked is not kept."""
        try:
            return self._read_log()
        except _Short:
            pass
        try:
            return self._read_log()
        except _Short:
            raise KeyRefused(LOG_UNREADABLE) from None

    def _read_log(self) -> tuple[_Facts, tuple | None]:
        """One read of the log for _log_facts; _Short when it ended ahead
        of the size taken. The store's place in the log changes only when
        the read succeeds."""
        try:
            fd = _open_regular(self.audit_log)
        except FileNotFoundError:
            self._scan = None
            return _Facts(), None
        except OSError:
            raise KeyRefused(LOG_UNREADABLE) from None
        with os.fdopen(fd, "rb") as f:
            try:
                _share(f)
                seen = os.fstat(fd)
                fcntl.flock(f, fcntl.LOCK_UN)
                stamp = (seen.st_dev, seen.st_ino, seen.st_size, seen.st_mtime_ns)
                scan = self._scan
                if scan is not None and scan.stamp == stamp:
                    return scan.facts, stamp
                if seen.st_size > LOG_MAX_BYTES:
                    raise KeyRefused(LOG_UNREADABLE)
                grown = (
                    scan is not None
                    and scan.stamp[:2] == stamp[:2]
                    and seen.st_size > scan.stamp[2]
                )
                if grown and scan.tail:
                    # The log only grew if the line read last is where it was.
                    f.seek(scan.offset - len(scan.tail))
                    grown = f.read(len(scan.tail)) == scan.tail
                if not grown:
                    scan = _Scan()
                f.seek(scan.offset)
                lines = _Lines(f, seen.st_size - scan.offset)
                chain = replace(scan.chain)
                problem = _check_entries(lines, chain, self._mac_key)
                torn = problem is not None and lines.torn()
                if lines.short:
                    raise _Short
                if problem is not None and not torn:
                    raise KeyRefused(LOG_BROKEN)
            except OSError:
                raise KeyRefused(LOG_UNREADABLE) from None
        facts = scan.facts
        for entry in lines.named:
            self._take(facts, entry)
        self._scan = _Scan(
            stamp=stamp, offset=scan.offset + lines.good,
            tail=lines.tail or scan.tail, chain=chain, facts=facts,
        )  # fmt: skip
        return facts, stamp

    def _take(self, facts: _Facts, entry: dict) -> None:
        """Add what one entry says of a key to facts."""
        action, details = entry.get("action"), entry.get("details")
        key_id = details.get("key") if isinstance(details, dict) else None
        if not isinstance(key_id, str):
            return
        if action == REVOKED:
            facts.revoked.add(key_id)
        elif action == RENEWED:
            facts.renewed.add(key_id)
        elif action == MINTED:
            keyed = self._mac_key is not None and entry_mac_checks(self._mac_key, entry)
            if keyed and isinstance(details.get("record_sha256"), str):
                facts.minted.add((key_id, details["record_sha256"]))
                if details.get("run") is True:
                    facts.runs.add(key_id)
            renews = details.get("renews")
            if isinstance(renews, str):
                facts.claimed.setdefault(renews, set()).add(key_id)
                if keyed:
                    facts.successors[renews] = key_id

    def check_key(self, presented, now: datetime | None = None, *, uid: int) -> dict:
        """Who a presented key lets through now: the key's id, its agent,
        the manifest's SHA-256, the user ids it may come from and its dates.
        KeyRefused with one of the reasons otherwise. The record is found by
        the id, never by the secret, and the secret's SHA-256 is compared
        with hmac.compare_digest, for an id no record has as well. uid is
        the caller's user id, an int the key must name; there is no
        default. now is a datetime with a time zone, the time now when
        None.

        The order is always the same: the form, the time given, the
        secret, the mint entry in the audit log, the state, the time
        against the minting, the dates, the user id, then the agent's
        manifest as it checks now. A retired key that is presented again
        revokes the keys that came after it; an OSError from writing that
        revocation is raised as it is, and lets nothing through."""
        match = _KEY.fullmatch(presented) if isinstance(presented, str) else None
        if match is None:
            raise KeyRefused(MALFORMED)
        if now is None:
            now = datetime.now(timezone.utc)
        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise KeyRefused(CLOCK)
        key_id, secret = match.groups()
        record = self.records().get(key_id)
        matches = hmac.compare_digest(
            verifier(secret), record["verifier"] if record else _NO_VERIFIER
        )
        if record is None or not matches:
            raise KeyRefused(BAD_KEY)
        if not record["recorded"]:
            raise KeyRefused(NOT_RECORDED, key_id)
        if record["state"] == REVOKED_STATE:
            raise KeyRefused(KEY_REVOKED, key_id)
        if record["state"] == RETIRED:
            # Until the log says the successor is in place, the key may be
            # in its file still, waiting for the next run to finish.
            if record["renewal_recorded"]:
                self.revoke_from(record["successor"], "reuse", "kernel", now)
            raise KeyRefused(KEY_RETIRED, key_id)
        if now < _moment(record["minted_at"]):
            raise KeyRefused(CLOCK, key_id)
        if now >= _moment(record["not_after"]):
            raise KeyRefused(EXPIRED, key_id)
        if type(uid) is not int or uid not in record["uids"]:
            raise KeyRefused(WRONG_UID, key_id)
        try:
            facts = check_agent(self.store, record["agent"], now)
        except ManifestError as exc:
            reason = {"suspended": SUSPENDED, "paused": PAUSED}.get(
                exc.reason, NOT_SPONSORED
            )
            raise KeyRefused(reason, key_id) from None
        except Exception:  # noqa: BLE001 - whatever stops the check refuses
            raise KeyRefused(NOT_SPONSORED, key_id) from None
        if facts["sha256"] != record["manifest_sha256"]:
            raise KeyRefused(SUPERSEDED, key_id)
        return {
            "key": key_id,
            "agent": record["agent"],
            "manifest_sha256": record["manifest_sha256"],
            "uids": list(record["uids"]),
            "not_after": record["not_after"],
            "renew_until": record["renew_until"],
            "sponsored_until": facts["not_after"],
        }

    # -- changing --------------------------------------------------------------

    @contextlib.contextmanager
    def locked(self):
        """The store's lock, waited for, for one read and one replacement
        of keys.json. Another process and another thread wait for it; taken
        again by the thread that holds it, it is the same lock. It goes
        with the process."""
        with self._thread_lock:
            if self._locks:
                yield
                return
            folder = self.path.parent
            make_private_dir(folder)
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(folder / LOCK_FILE, flags, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self._locks = 1
                yield
            finally:
                self._locks = 0
                os.close(fd)

    def _held(self) -> dict[str, dict]:
        """The records keys.json holds, for a change made under the lock. A
        file that is not a key store is kept aside under another name and
        the store starts empty: every key it held stops working."""
        try:
            data = read_record(self.path, MAX_BYTES)
        except FileNotFoundError:
            return {}
        try:
            return _parse(data)
        except _Unreadable:
            _keep_aside(self.path, "corrupt")
            return {}

    def _save(self, records: dict[str, dict], now: datetime) -> None:
        """Replace keys.json with these records, whole or not at all.
        Records whose dates are KEPT_DAYS behind are left out."""
        kept = [r for r in records.values() if not _stale(r, now)]
        data = canonical({"version": KEYS_VERSION, "keys": kept}) + b"\n"
        if len(data) > MAX_BYTES:
            raise MigrationError("the gateway key store is full; nothing was changed")
        _replace_file(self.path, data)

    def prepare(
        self, agent: str, manifest: str, uids: list[int], hours: int,
        renew_until: datetime, sponsored_until: str, now: datetime,
        renews: str | None = None, environ: Mapping[str, str] | None = None,
        seconds: int | None = None,
    ) -> tuple[str, dict]:  # fmt: skip
        """A new key and its record, written nowhere yet. The key ends
        after hours, or after seconds when they are given, and never after
        the agent's manifest does. now has a time zone and is written as UTC;
        ValueError without one."""
        if now.utcoffset() is None or renew_until.utcoffset() is None:
            raise ValueError("the time of a key has a time zone")
        now = now.astimezone(timezone.utc)
        key_id, secret = new_key(environ)
        lasts = (
            timedelta(hours=hours) if seconds is None else timedelta(seconds=seconds)
        )
        ends = min(now + lasts, _moment(sponsored_until))
        record = {
            "id": key_id,
            "agent": agent,
            "manifest_sha256": manifest,
            "uids": sorted(uids),
            "hours": hours,
            "minted_at": now.strftime(TIME_FORMAT),
            "not_after": ends.strftime(TIME_FORMAT),
            "renew_until": renew_until.astimezone(timezone.utc).strftime(TIME_FORMAT),
            "verifier": verifier(secret),
            "renews": renews,
            "state": ACTIVE,
            "successor": None,
        }
        return f"ngk_{key_id}_{secret}", record

    def add(self, record: dict, actor: str, now: datetime, **who) -> None:
        """Record a new key: its mint entry in the audit log first, then
        keys.json. A key that renews another goes into keys.json ahead of
        its mint entry as well, where it counts for nothing until the entry
        is written, and the key it renews is retired in the file after
        the entry: a run stopped between the two leaves the successor on
        file, ready to be put in place. who is added to the entry (the
        operator, the card's fingerprint and its signature)."""
        details = {
            "key": record["id"],
            "manifest": record["manifest_sha256"],
            "uids": record["uids"],
            "not_after": record["not_after"],
            "renew_until": record["renew_until"],
            "record_sha256": record_sha256(record),
            **who,
        }
        if record["renews"] is not None:
            details["renews"] = record["renews"]
        with self.locked():
            records = self._held()
            old = records.get(record["renews"])
            if record["renews"] is not None and (old is None or old["state"] != ACTIVE):
                raise MigrationError(
                    "the key changed while it was renewed; nothing was changed"
                )
            if old is not None:
                records[record["id"]] = record
                self._save(records, now)
            self._audit(MINTED, actor, record["agent"], details)
            if old is not None:
                old["state"], old["successor"] = RETIRED, record["id"]
            records[record["id"]] = record
            self._save(records, now)

    def revoke_from(
        self, key_id: str, reason: str, actor: str, now: datetime
    ) -> list[dict]:
        """Revoke the key with this id and every key that came after it by
        renewal, as keys.json or any log entry names it, in keys.json first
        and then with an audit entry for each key the log holds no
        revocation of: an id that is in no record as well, and every key of
        a chain the file already gives as revoked. A log that cannot be
        read or does not hold together gets an entry for each. Returns the
        records it revoked in the file."""
        done, chain = [], []
        with self.locked():
            records = self._held()
            try:
                facts = self._log_facts()[0]
            except KeyRefused:
                facts = _Facts()
            todo, seen = [key_id], {key_id}
            while todo:
                current = todo.pop(0)
                chain.append(current)
                record = records.get(current)
                if record is not None and record["state"] != REVOKED_STATE:
                    record["state"] = REVOKED_STATE
                    done.append(record)
                for successor in sorted(facts.after(current, record) - seen):
                    seen.add(successor)
                    todo.append(successor)
            if done:
                self._save(records, now)
        for current in chain:
            if current not in facts.revoked:
                record = records.get(current)
                self._audit(
                    REVOKED, actor, record["agent"] if record else "-",
                    {"key": current, "reason": reason},
                )  # fmt: skip
        return done

    def mint_run(
        self,
        agent: str,
        uid: int,
        seconds: int,
        now: datetime,
        environ: Mapping[str, str] | None = None,
    ) -> tuple[str, str]:
        """A key for one run of agent, and its id: for the user id uid, good
        for seconds (1 to MAX_HOURS hours of them) and never past the agent's
        manifest, with no renewal. The record's `hours` is the seconds
        rounded up to whole hours. It is minted by the process that holds the
        audit key and starts the run, so no card signs it: its mint entry
        names the kernel as the actor and carries `run`, and it counts as
        any key does, by that entry. ManifestError when the agent's manifest
        does not check now. The key is meant for a connection the process
        makes itself (GatewayService.serve_connection) and is revoked, and
        its record dropped, when the run ends (end_run)."""
        if type(seconds) is not int or not 1 <= seconds <= MAX_HOURS * 3600:
            raise ValueError(f"seconds are 1 to {MAX_HOURS * 3600}")
        facts = check_agent(self.store, agent, now)
        presented, record = self.prepare(
            agent, facts["sha256"], [uid], -(-seconds // 3600), now,
            facts["not_after"], now, environ=environ, seconds=seconds,
        )  # fmt: skip
        self.add(record, KERNEL_ACTOR, now, run=True)
        return presented, record["id"]

    def end_stale_runs(self, now: datetime) -> list[str]:
        """Revoke, with the reason `run`, every key whose keyed mint entry
        carries `run` and that is not revoked, and drop its record: the keys of
        runs a kernel that was killed could not end. Run once before the
        gateway serves, so that none is alive while a run's own key is the one
        thing that names it. A key an operator minted is left alone. The ids
        that were revoked. KeyRefused when the audit log cannot be read: no
        key can then be told from another."""
        with self.locked():
            facts = self._log_facts()[0]
            records = self.records()
            stale = sorted(
                key_id
                for key_id in facts.runs
                if key_id in records and records[key_id]["state"] != REVOKED_STATE
            )
            for key_id in stale:
                self.end_run(key_id, now)
        return stale

    def end_run(self, key_id: str, now: datetime) -> None:
        """Revoke the key of a run that is over, with the reason `run`, and
        take its record out of keys.json: a store that kept one record for
        every run would fill. The revocation is in the audit log, which is
        what counts; a key with no record is refused as an unknown key. The
        record goes only after the log holds the revocation."""
        with self.locked():
            self.revoke_from(key_id, RUN_ENDED, KERNEL_ACTOR, now)
            records = self._held()
            if records.pop(key_id, None) is not None:
                self._save(records, now)


# -- the commands ----------------------------------------------------------------


def _read_key(path: Path, option: str) -> str:
    """The key in a file, without the newline that ends it. A file that is
    not a regular file is refused and never waited on. FileNotFoundError
    is the caller's to handle."""
    try:
        data = read_record(path, KEY_FILE_BYTES)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise MigrationError(f"cannot read {option} ({exc.strerror})") from None
    return data.decode("ascii", "replace").strip()


def _write_key(path: Path, presented: str, option: str) -> None:
    """Write a key to a new file, mode 0600, synced with its name. A name
    that is taken, by a link as well, is refused."""
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise MigrationError(f"{option} names a file that exists") from None
    try:
        _write_synced(fd, presented.encode() + b"\n")
        _sync_directory(path.parent)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def mint(
    store: Path, environ: Mapping[str, str], agent: str, uids: list[int],
    hours: int, renew_days: int, out: str, pin_file: str | None,
    final_try_ok: bool = False,
) -> list[str]:  # fmt: skip
    """Mint a key for agent with the card of an operator who holds the
    sponsor role when roles are set, and write it to the new file out. The
    agent's name and manifest must check when the command starts, ahead
    of the PIN, and again after the card signed. The key is drawn first
    and the card signs its id and verifier with the rest. A card refusal
    is recorded as gateway_key_mint_refused, a key as gateway_key_minted
    with the card's signature, its time and nonce. The card's tries are read
    before the PIN: a blocked card, or one on its last tries without
    final_try_ok, is refused."""
    from .agents_cli import _signed_by_card

    problem = uids_problem(uids)
    if not problem and not 1 <= hours <= MAX_HOURS:
        problem = f"--hours must be 1 to {MAX_HOURS}"
    if not problem and not 0 <= renew_days <= MAX_RENEW_DAYS:
        problem = f"--renew-days must be 0 to {MAX_RENEW_DAYS}"
    target = Path(out)
    if not problem and os.path.lexists(target):
        problem = "--out names a file that exists"
    if problem:
        raise MigrationError(problem)
    now = datetime.now(timezone.utc)
    facts = check_agent(store, agent, now)
    manifest = facts["sha256"]
    keys = GatewayKeys(store, audit_key(store, environ))
    presented, record = keys.prepare(
        agent, manifest, uids, hours, now + timedelta(days=renew_days),
        facts["not_after"], now, environ=environ,
    )  # fmt: skip
    body = {
        "version": KEYS_VERSION,
        "action": "mint",
        "agent": agent,
        "manifest_sha256": manifest,
        "uids": sorted(uids),
        "hours": hours,
        "renew_days": renew_days,
        "key": record["id"],
        "verifier": record["verifier"],
    }
    card = _signed_by_card(
        store, environ, pin_file, body, agent, MINT_REFUSED,
        role=SPONSOR_ROLE, purpose=f"mint a gateway key for {agent}",
        message=mint_message, final_try_ok=final_try_ok,
    )  # fmt: skip
    # The card signed for the manifest that was there at the start. A
    # suspension or another manifest filed since is another decision.
    if check_agent(store, agent)["sha256"] != manifest:
        raise MigrationError(
            f"{agent}'s manifest changed while the card signed; no key was minted"
        )
    _write_key(target, presented, "--out")
    try:
        keys.add(
            record, card["user"], datetime.now(timezone.utc),
            operator=card["user"], fingerprint=card["fingerprint"],
            signed_at=card["signed_at"], nonce=card["nonce"],
            signature=card["signature"],
            body_sha256=hashlib.sha256(mint_message(body)).hexdigest(),
        )  # fmt: skip
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(target)
        raise
    by = f"{card['name']} ({card['user']})"
    minted = (
        f"key {record['id']} minted for {agent} by {by}, good until "
        f"{record['not_after']}, renewable until {record['renew_until']}: {target}"
    )
    return [
        minted,
        "The key is in that file and nowhere else; the store keeps its SHA-256.",
    ]


def _shown_state(record: dict, now: datetime) -> str:
    if not record["recorded"]:
        return NOT_RECORDED
    if record["state"] == ACTIVE and now >= _moment(record["not_after"]):
        return EXPIRED
    return record["state"]


def listing(
    store: Path, environ: Mapping[str, str], now: datetime | None = None
) -> list[str]:
    """A line per key record: its id, agent, state as the file and the
    audit log give it, user ids and dates. Never a secret or a verifier."""
    keys = GatewayKeys(store, audit_key(store, environ))
    now = now or datetime.now(timezone.utc)
    try:
        records = keys.records()
    except KeyRefused:
        raise MigrationError(
            "the gateway key store cannot be read; no key in it works"
        ) from None
    lines = [
        f"{r['id']}  {r['agent']}  {_shown_state(r, now)}  "
        f"uids {','.join(str(uid) for uid in r['uids'])}  "
        f"until {r['not_after']}  renewable until {r['renew_until']}"
        for r in sorted(records.values(), key=lambda r: (r["agent"], r["minted_at"]))
    ]
    return lines or ["no gateway keys"]


def revoke(store: Path, key_id: str, now: datetime | None = None) -> list[str]:
    """Revoke a key and the keys that came after it by renewal. Needs no
    card and no key: whoever can write the data directory can take access
    away. Recorded as gateway_key_revoked, without a MAC, for an id that
    is in no record as well."""
    if not _an_id(key_id):
        raise MigrationError("a key id is 32 hex digits (gateway keys list)")
    keys = GatewayKeys(store, None)
    now = now or datetime.now(timezone.utc)
    with keys.locked():
        held = key_id in keys._held()
        done = keys.revoke_from(key_id, "operator", "operator", now)
    if not held:
        return [f"key {key_id} is in no record; its revocation is recorded"]
    if not done:
        return [f"key {key_id} is revoked already"]
    return [f"key {r['id']} of {r['agent']} revoked" for r in done]


def _refuse(keys: GatewayKeys, exc: KeyRefused):
    """Record a key refused at a renewal and raise the refusal. The entry
    names the reason, the user id that ran the command and the key's id
    when the secret matched one."""
    keys._audit(
        REFUSED, "kernel", exc.key or "-",
        {"reason": exc.reason, "uid": os.getuid(), "count": 1},
    )  # fmt: skip
    raise MigrationError(f"the key is refused ({exc.reason}); nothing was renewed")


def _finish(
    keys: GatewayKeys, old: str, path: Path, staged: Path, now: datetime
) -> dict | None:
    """Put a successor that waits under staged in the key file's place, as
    a renewal stopped short of its last step left it, and return its
    record. It is decided by the record and the secret alone: the record
    is on file and active, its mint entry is in the log, it renews the key
    in the file and the secret is its own. The key it renews is retired in
    keys.json first, when the file still calls it active. None when
    nothing waits there or what waits is not that: it is removed.
    KeyRefused, with what waits left in place, when the store or the log
    cannot be read. Called under the store's lock."""
    try:
        waiting = _read_key(staged, "the waiting successor")
    except FileNotFoundError:
        return None
    records = keys.records()
    match, renewed = _KEY.fullmatch(waiting), _KEY.fullmatch(old)
    record = records.get(match.group(1)) if match else None
    if (
        record is None
        or renewed is None
        or not record["recorded"]
        or record["state"] != ACTIVE
        or record["renews"] != renewed.group(1)
        or not hmac.compare_digest(verifier(match.group(2)), record["verifier"])
    ):
        os.unlink(staged)
        return None
    held = keys._held()
    renewed_record = held.get(record["renews"])
    if renewed_record is not None and renewed_record["state"] == ACTIVE:
        renewed_record["state"] = RETIRED
        renewed_record["successor"] = record["id"]
        keys._save(held, now)
    os.replace(staged, path)
    _sync_directory(path.parent)
    if record["renews"] not in keys._log_facts()[0].renewed:
        keys._audit(
            RENEWED, f"agent:{record['agent']}", record["agent"],
            {"key": record["renews"], "successor": record["id"]},
        )  # fmt: skip
    return record


def _record_placement(keys: GatewayKeys, presented: str) -> None:
    """Write the gateway_key_renewed entry of the key in a key file when
    its record renews another key and the log holds no such entry: a
    renewal stopped after moving the key into the file, ahead of that
    entry, leaves it out. The record must be on file with its mint entry,
    and the secret must be its own."""
    match = _KEY.fullmatch(presented)
    record = keys.records().get(match.group(1)) if match else None
    if (
        record is None
        or record["renews"] is None
        or not record["recorded"]
        or not hmac.compare_digest(verifier(match.group(2)), record["verifier"])
        or record["renews"] in keys._log_facts()[0].renewed
    ):
        return
    keys._audit(
        RENEWED, f"agent:{record['agent']}", record["agent"],
        {"key": record["renews"], "successor": record["id"]},
    )  # fmt: skip


def renew(
    store: Path, environ: Mapping[str, str], key_file: str,
    now: datetime | None = None,
) -> list[str]:  # fmt: skip
    """Give the key in key_file a successor and retire it, with no card,
    until the key's renew_until. The key must name the user id that runs
    the command. The successor is written beside the file first, recorded,
    and then put in the file's place. A run stopped ahead of the mint entry
    leaves the old key working in the file; one stopped after it leaves
    the old key retired in the file and its successor waiting beside it,
    which the next run puts in place. Until then the retired key is
    refused, and presenting it revokes nothing."""
    keys = GatewayKeys(store, audit_key(store, environ))
    now = now or datetime.now(timezone.utc)
    path = Path(key_file)
    if path.name.endswith(STAGED_SUFFIX):
        raise MigrationError(
            f"--key-file names a waiting successor (it ends in {STAGED_SUFFIX}); "
            "name the agent's key file, which puts a waiting successor in place"
        )
    staged = path.with_name(path.name + STAGED_SUFFIX)
    with keys.locked():
        try:
            old = _read_key(path, "--key-file")
        except FileNotFoundError:
            raise MigrationError("--key-file names no file") from None
        try:
            placed = _finish(keys, old, path, staged, now)
        except KeyRefused as exc:
            _refuse(keys, exc)
        if placed is not None:
            return [f"key {placed['id']} of {placed['agent']} is in place"]
        try:
            _record_placement(keys, old)
            held = keys.check_key(old, now, uid=os.getuid())
            if now >= _moment(held["renew_until"]):
                raise KeyRefused(NOT_RENEWABLE, held["key"])
        except KeyRefused as exc:
            _refuse(keys, exc)
        agent = held["agent"]
        presented, record = keys.prepare(
            agent, held["manifest_sha256"], held["uids"],
            keys.records()[held["key"]]["hours"], _moment(held["renew_until"]),
            held["sponsored_until"], now, renews=held["key"], environ=environ,
        )  # fmt: skip
        _write_key(staged, presented, "the waiting successor")
        # What waits is left where it is when a step from here on fails:
        # the record may be in keys.json all the same, and the next run
        # tells a successor that works from one that does not.
        keys.add(record, f"agent:{agent}", now)
        os.replace(staged, path)
        _sync_directory(path.parent)
        keys._audit(
            RENEWED, f"agent:{agent}", agent,
            {"key": held["key"], "successor": record["id"]},
        )  # fmt: skip
    renewed = (
        f"key {held['key']} of {agent} renewed: its successor {record['id']} is "
        f"good until {record['not_after']} and is in the key file"
    )
    return [renewed]
