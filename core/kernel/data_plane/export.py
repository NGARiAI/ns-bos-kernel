"""The audit log sent to a syslog receiver on this machine (docs/SIEM_EXPORT.md).

`audit export run` is a process of its own. It reads the audit log as its
queue, maps each entry to an OCSF 1.10.0 event with `ocsf.to_ocsf`, and
sends it as one RFC 5424 message to the target the owner set with `audit
export target set`: a Unix socket path or a TCP port on a loopback
address. Any other target is refused, UDP included. Entries go in log
order, at least once: a durable cursor says which entry was sent last, and
a stop at any step sends that entry again, never skips one.

The process holds no key. It reads the log under the shared lock in
chunks of at most READ_LIMIT bytes, checks each entry's hash and link
without the lock, and writes the log only through `append_audit`, with
its own keyless entries: fixed words and counts, no entry content.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import select
import socket
import stat
import struct
import termios
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import (
    _NO_LINKS,
    _WS,
    GENESIS_HASH,
    SovereignDataPlane,
    _keep_aside,
    _last_entry,
    _replace_file,
    _unique,
    append_audit,
)
from .keys import _write_synced, make_private_dir
from .ocsf import _HOSTNAME as HOSTNAME
from .ocsf import (
    EVENT_LIMIT,
    LOG_NAME,
    PRODUCT,
    PRODUCT_VERSION,
    SCHEMA_VERSION,
    OcsfError,
    to_ocsf,
)

# The files of the export, under sovereign/audit/export.
TARGET_FILE = "target.json"
CURSOR_FILE = "target.cursor.json"
TARGET_VERSION = 1
CURSOR_VERSION = 1
FILE_LIMIT = 4096  # bytes of the target file or the cursor read at most

# The log is read under its shared lock at most this many bytes at a time,
# so an append waits for one such read at most.
READ_LIMIT = 256 * 1024
LINE_LIMIT = 16 * 1024 * 1024  # an entry longer than this stops the export
SEND_TIMEOUT = 10.0  # seconds a connect, a send or its delivery may take
BACKOFF_FIRST, BACKOFF_LAST = 1.0, 300.0  # seconds between attempts
HEARTBEAT_SECONDS = 300.0
POLL_SECONDS = 0.5  # how often a log that has nothing new is read again

# The entries the export writes, all without a MAC but the first.
TARGETS_CHANGED = "audit_targets_changed"
STARTED = "audit_export_started"
FAILED = "audit_export_failed"
RESUMED = "audit_export_resumed"
STOPPED = "audit_export_stopped"
EXPORT_ACTIONS = (STARTED, FAILED, RESUMED, STOPPED)
# The MSGID of the message sent every HEARTBEAT_SECONDS while the export
# has nothing new to send. It is not written to the log.
HEARTBEAT = "audit_export_heartbeat"
ACTOR, RESOURCE = "exporter", "audit"

# Why the export refused or stopped: fixed words, nothing from the target,
# the log or an entry.
NOT_LOCAL = "target not local"
UDP = "udp refused"
NO_TARGET = "no target"
BAD_TARGET = "target unreadable"
NOT_RECORDED = "target not recorded"
NO_LOG = "no audit log"
BAD_HOSTNAME = "hostname not valid"
CONNECT_FAILED = "connect failed"
SEND_FAILED = "send failed"
CHAIN_BROKEN = "chain broken"
CUT = "log does not hold cursor"
CURSOR_UNREADABLE = "cursor unreadable"
CURSOR_NOT_WRITTEN = "cursor not written"
NOT_MAPPABLE = "entry not mappable"
TOO_LARGE = "entry too large"
NOT_RECORDED_ENTRY = "entry not recorded"
UNTRUSTED = "socket not trusted"
NOT_ACCEPTED = "not accepted"
ERROR = "error"
REASONS = frozenset({
    NOT_LOCAL, UDP, NO_TARGET, BAD_TARGET, NOT_RECORDED, CONNECT_FAILED, SEND_FAILED,
    CHAIN_BROKEN, CUT, CURSOR_UNREADABLE, CURSOR_NOT_WRITTEN, NOT_MAPPABLE, TOO_LARGE,
    UNTRUSTED, NOT_ACCEPTED, ERROR,
})  # fmt: skip
# A second `audit export run` on the same store exits with this status and
# writes nothing: the first holds a lock on the export directory.
ALREADY_RUNNING = 2
# The window of the failure entries (_Failures).
EPISODE_SECONDS = 300.0
# The wait between attempts starts again from BACKOFF_FIRST only after this
# many messages, or this many seconds, with no failure.
STEADY_MESSAGES, STEADY_SECONDS = 100, 60.0
# When the last retry failure and the last final stop were written, the
# failures not written since, and whether an audit_export_resumed is owed
# and for a failure since when: kept beside the cursor, so that the window
# holds across runs.
FAILURES_FILE = "failures.json"
FAILURES_VERSION = 3
FAILURES_FIELDS = ("retry_at", "final_at", "suppressed", "open")
TIME_LIMIT = 1e12  # seconds since 1970: a time at or past it is not one
# What a written retry failure stopped, and so what must work again for
# its audit_export_resumed: sending, or writing the cursor.
OWED = ("send", "cursor")
CLOCK_SLACK = 1.0  # seconds a failure time may lie ahead of the clock

# RFC 5424: facility 13, log audit; the severity from the event's.
FACILITY = 13
SEVERITY = {0: 6, 1: 6, 2: 5, 3: 4, 4: 3, 5: 2, 6: 1, 99: 6}
APP_NAME = PRODUCT
BOM = b"\xef\xbb\xbf"
_MSGID = re.compile(r"[!-~]{1,32}")
# The header before the BOM is at most this many bytes: the longest PRI, a
# timestamp as the kernel writes it, a host name of 254 bytes and a MSGID
# of 32. A message is at most HEADER_LIMIT + 3 + EVENT_LIMIT bytes.
HEADER_LIMIT = len("<191>1 ") + 32 + 1 + 254 + 1 + len(APP_NAME) + 3 + 32 + 3
MESSAGE_LIMIT = HEADER_LIMIT + len(BOM) + EVENT_LIMIT

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_LOG_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_SUN_PATH = 107  # bytes a Unix socket path may hold


class Refused(Exception):
    """The export refuses or stops. reason is one of the fixed words above."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def export_dir(store: Path) -> Path:
    return Path(store) / "audit" / "export"


def audit_log(store: Path) -> Path:
    return Path(store) / "audit" / "sovereign_audit.log"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# -- what is local -----------------------------------------------------------


def loopback_address(host: str) -> str | None:
    """host as a loopback IP address, or None. Only an address literal
    counts: 127.0.0.0/8, ::1, or ::ffff: and a 127 address, which is given
    back as the IPv4 address. A name, `localhost` among them, is never
    looked up and is not local. The answers agree with the inference
    clients' loopback_problem on every literal; only `localhost` differs."""
    if not isinstance(host, str) or "%" in host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip) if ip.is_loopback else None


def _trusted(info: os.stat_result) -> bool:
    """Whether a file or directory is owned by root or this user and open
    to no one else for writing."""
    return info.st_uid in (0, os.geteuid()) and not info.st_mode & (
        stat.S_IWGRP | stat.S_IWOTH
    )


def _socket_path(path: str, present: bool = True, trust: bool = True) -> str:
    """path when it names a Unix socket by an absolute path with no link in
    it, the socket and every directory above it up to / owned by root or
    this user and writable by no one else (a sticky directory such as /tmp
    is refused too). Refused(NOT_LOCAL) for a path that is not such a
    socket, Refused(UNTRUSTED) for one someone else could put there. With
    present false a socket or a directory that is missing passes: it may
    come back, and the connect then fails and is tried again. With trust
    false the owners and modes are not looked at."""
    if (
        not isinstance(path, str)
        or "\0" in path
        or len(os.fsencode(path)) > _SUN_PATH
        or os.path.realpath(path) != os.path.normpath(path)
    ):
        raise Refused(NOT_LOCAL)
    parts = Path(path).parents
    try:
        for directory in reversed(parts):
            if not _trusted(os.lstat(directory)) and trust:
                raise Refused(UNTRUSTED)
        info = os.lstat(path)
    except FileNotFoundError:
        if present:
            raise Refused(NOT_LOCAL) from None
        return path
    except OSError:
        raise Refused(NOT_LOCAL) from None
    if not stat.S_ISSOCK(info.st_mode):
        raise Refused(NOT_LOCAL)
    if info.st_uid not in (0, os.geteuid()) and trust:
        raise Refused(UNTRUSTED)  # its mode says who may connect, not more
    return path


def parse_tcp(text: str) -> tuple[str, int]:
    """(loopback address, port) from ADDRESS:PORT, an IPv6 address in
    brackets. Refused(NOT_LOCAL) for anything else."""
    host, colon, port = text.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        host = ""
    address = loopback_address(host) if colon else None
    if address is None or not (port.isascii() and port.isdigit()):
        raise Refused(NOT_LOCAL)
    if not 1 <= int(port) <= 65535:
        raise Refused(NOT_LOCAL)
    return address, int(port)


@dataclass(frozen=True)
class Target:
    kind: str  # "unix" or "tcp"
    hostname: str
    path: str | None = None
    host: str | None = None
    port: int | None = None
    sha256: str = ""

    def where(self) -> str:
        if self.kind == "unix":
            return self.path
        return (
            f"[{self.host}]:{self.port}"
            if ":" in self.host
            else f"{self.host}:{self.port}"
        )


def _hostname(value) -> str:
    if not isinstance(value, str) or not HOSTNAME.fullmatch(value):
        raise Refused(BAD_TARGET)
    return value


def default_hostname() -> str:
    """This machine's name when it is a host name as RFC 1123 writes one,
    else `localhost`. Nothing is looked up."""
    name = os.uname().nodename
    return name if HOSTNAME.fullmatch(name) else "localhost"


def target_bytes(kind: str, where, hostname: str) -> bytes:
    """The target file for a Unix socket path or a (host, port)."""
    record = {"version": TARGET_VERSION, "kind": kind, "hostname": hostname}
    if kind == "unix":
        record["path"] = where
    else:
        record["host"], record["port"] = where
    return (json.dumps(record, sort_keys=True, indent=1) + "\n").encode()


def _strict(data: bytes):
    """JSON with each key once and no NaN or infinity, else ValueError."""

    def constant(name):
        raise ValueError(name)

    return json.loads(
        data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=constant
    )


def check_target(data: bytes, present: bool = True, trust: bool = True) -> Target:
    """The target a target file's bytes name. Refused(BAD_TARGET) for a
    file that is not one, Refused(UDP) for a UDP target,
    Refused(NOT_LOCAL) for one that is not on this machine and
    Refused(UNTRUSTED) for a socket another user could replace. present is
    and trust are _socket_path's."""
    try:
        record = _strict(data)
    except (ValueError, RecursionError):
        raise Refused(BAD_TARGET) from None
    if not isinstance(record, dict):
        raise Refused(BAD_TARGET)
    kind = record.get("kind")
    if kind == "udp":
        raise Refused(UDP)
    fields = {"unix": {"path"}, "tcp": {"host", "port"}}.get(kind)
    if (
        fields is None
        or set(record) != {"version", "kind", "hostname"} | fields
        or type(record["version"]) is not int
        or record["version"] != TARGET_VERSION
    ):
        raise Refused(BAD_TARGET)
    hostname = _hostname(record["hostname"])
    sha = hashlib.sha256(data).hexdigest()
    if kind == "unix":
        path = _socket_path(record["path"], present, trust)
        return Target("unix", hostname, path=path, sha256=sha)
    port = record["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise Refused(BAD_TARGET)
    host = loopback_address(record["host"])
    if host is None or host != record["host"]:
        raise Refused(NOT_LOCAL)
    return Target("tcp", hostname, host=host, port=port, sha256=sha)


# -- the owner's files -------------------------------------------------------


# The errors that say only that a file could not be read now, for want of
# file descriptors or memory. Every other error, an I/O error included,
# means what is there is not a private file to keep: a record written
# over with a rename then lands on other blocks.
_NOT_NOW = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOMEM})


def _refused_or_raised(exc: OSError, bad: str, passthrough: bool) -> Exception:
    """Refused(bad), or with passthrough exc itself when it says only that
    the file could not be read now (_NOT_NOW)."""
    if passthrough and exc.errno in _NOT_NOW:
        return exc
    return Refused(bad)


def _owned_dir(path: Path, passthrough: bool = False) -> int:
    """An open descriptor for the export directory, which must be a
    directory, not a link, owned by this user and open to no one else.
    FileNotFoundError when it is missing; Refused(BAD_TARGET) otherwise,
    or with passthrough an OSError that is not about the directory."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise _refused_or_raised(exc, BAD_TARGET, passthrough) from None
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        os.close(fd)
        raise Refused(BAD_TARGET)
    return fd


def _held_dir(dir_fd: int) -> None:
    """Refused(BAD_TARGET) unless the open directory dir_fd is owned by this
    user and open to no one else."""
    info = os.fstat(dir_fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or (info.st_mode & 0o077)
    ):
        raise Refused(BAD_TARGET)


def read_private(
    directory: Path,
    name: str,
    bad: str,
    passthrough: bool = False,
    dir_fd: int | None = None,
) -> bytes | None:
    """The bytes of name in directory, or None when either is missing. The
    file must be a regular file, not a link, owned by this user, mode 0600
    or stricter and at most FILE_LIMIT bytes; it is opened without
    following a link or waiting on a pipe. Refused(bad) otherwise; with
    passthrough, an OSError that says only that it could not be read now
    is raised as it is. With dir_fd, a directory the caller holds open, the
    file is read in that directory and in no other, and it is left open."""
    held = dir_fd is not None
    if held:
        try:
            _held_dir(dir_fd)
        except Refused:
            raise Refused(bad) from None
    else:
        try:
            dir_fd = _owned_dir(directory, passthrough)
        except FileNotFoundError:
            return None
        except Refused:
            raise Refused(bad) from None
    try:
        try:
            fd = os.open(name, _READ_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise _refused_or_raised(exc, bad, passthrough) from None
    finally:
        if not held:
            os.close(dir_fd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise Refused(bad)
        data = os.read(fd, FILE_LIMIT + 1)
        if len(data) > FILE_LIMIT:
            raise Refused(bad)
        return data
    except OSError as exc:
        raise _refused_or_raised(exc, bad, passthrough) from None
    finally:
        os.close(fd)


def load_target(store: Path, trust: bool = True, dir_fd: int | None = None) -> Target:
    """The target as the export reads it each time it connects: a socket
    that is missing for now passes. With trust false, as at the start of a
    run, who owns the socket is left to the connect, which waits it out.
    With dir_fd, the directory a run holds locked, it is read there."""
    data = read_private(export_dir(store), TARGET_FILE, BAD_TARGET, dir_fd=dir_fd)
    if data is None:
        raise Refused(NO_TARGET)
    return check_target(data, present=False, trust=trust)


def set_target(store: Path, data: bytes, actor: str, mac_key) -> Path:
    """Record the target file data in the keyed chain, then put it in
    place. The record holds the file's SHA-256, the one it replaces, its
    kind and that it is local; never the path or the address. A crash
    between the two leaves a record the file does not match, which the
    export refuses until the command is run again."""
    target = check_target(data)
    folder = export_dir(store)
    make_private_dir(folder)
    try:
        before = read_private(folder, TARGET_FILE, BAD_TARGET)
    except Refused:
        before = None
    details = {
        "sha256": target.sha256,
        "previous": hashlib.sha256(before).hexdigest() if before is not None else None,
        "kind": target.kind,
        "local": True,
    }
    append_audit(audit_log(store), TARGETS_CHANGED, actor, RESOURCE, details, mac_key)
    path = folder / TARGET_FILE
    _replace_file(path, data)
    return path


# -- reading the log ---------------------------------------------------------


def _chunk(log: Path, offset: int, limit: int) -> tuple[bytes, tuple, int]:
    """At most limit bytes of the log from offset, up to the end of its
    last entry, read under the shared lock; the log's (device, inode) and
    the end of its last entry. A tail a crash cut short is not read."""
    try:
        fd = os.open(log, _LOG_FLAGS)
    except FileNotFoundError:
        raise Refused(CUT) from None
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(CUT)
        fcntl.flock(f, fcntl.LOCK_SH)
        end = _last_entry(f)[0]
        data = b""
        if end > offset:
            f.seek(offset)
            data = f.read(min(limit, end - offset))
    return data, (info.st_dev, info.st_ino), end


def _scan(log: Path, start: int = 0):
    """(offset after the line, line) for each whole line of the log from
    start, read in chunks, each under the lock only while it is read."""
    offset, buffer = start, b""
    while True:
        data, _, _ = _chunk(log, offset + len(buffer), READ_LIMIT)
        if not data:
            return
        buffer += data
        while True:
            cut = buffer.find(b"\n")
            if cut < 0:
                break
            line, buffer = buffer[: cut + 1], buffer[cut + 1 :]
            offset += len(line)
            yield offset, line
        if len(buffer) > LINE_LIMIT:
            raise Refused(TOO_LARGE)


def _parse(line: bytes) -> dict:
    """The entry a line holds, as written: UTF-8, each key once."""
    try:
        entry = _strict(line)
    except (ValueError, RecursionError):
        raise Refused(CHAIN_BROKEN) from None
    if not isinstance(entry, dict) or not isinstance(entry.get("hash"), str):
        raise Refused(CHAIN_BROKEN)
    return entry


def recorded_target(log: Path) -> tuple[str | None, int]:
    """The SHA-256 the last keyed audit_targets_changed entry names, or
    None, and the offset the scan read to. Its MAC is not checked here:
    the export holds no key, and `audit verify` checks it."""
    found, end = None, 0
    for end, line in _scan(log):
        if TARGETS_CHANGED.encode() not in line:
            continue
        try:
            entry = _parse(line)
        except Refused:
            continue
        if entry.get("action") == TARGETS_CHANGED and "mac" in entry:
            details = entry.get("details")
            if isinstance(details, dict) and isinstance(details.get("sha256"), str):
                found = details["sha256"]
    return found, end


# -- the cursor --------------------------------------------------------------


@dataclass
class Cursor:
    """The last entry sent: its number in the log, its hash, and the offset
    just after its line."""

    entries: int = 0
    hash: str = GENESIS_HASH
    offset: int = 0
    sent_at: str | None = None

    def to_bytes(self) -> bytes:
        record = {"version": CURSOR_VERSION, "entries": self.entries,
                  "hash": self.hash, "offset": self.offset, "sent_at": self.sent_at}  # fmt: skip
        return (json.dumps(record, sort_keys=True) + "\n").encode()


_HEX64 = re.compile(r"[0-9a-f]{64}")


def _count(value) -> bool:
    return type(value) is int and value >= 0


def parse_cursor(data: bytes) -> Cursor:
    try:
        record = _strict(data)
    except (ValueError, RecursionError):
        raise Refused(CURSOR_UNREADABLE) from None
    if (
        not isinstance(record, dict)
        or set(record) != {"version", "entries", "hash", "offset", "sent_at"}
        or record["version"] != CURSOR_VERSION
        or type(record["version"]) is not int
        or not _count(record["entries"])
        or not _count(record["offset"])
        or not isinstance(record["hash"], str)
        or not _HEX64.fullmatch(record["hash"])
        or (record["entries"] == 0) != (record["hash"] == GENESIS_HASH)
        or (record["entries"] > 0 and record["offset"] == 0)
        or not isinstance(record["sent_at"], (str, type(None)))
    ):
        raise Refused(CURSOR_UNREADABLE)
    return Cursor(
        record["entries"], record["hash"], record["offset"], record["sent_at"]
    )


def _keep_aside_in(dir_fd: int, name: str, kind: str) -> None:
    """Move name to <name>.<kind>-<UTC time> in the open directory dir_fd,
    never over an existing file: a hard link takes the new name or fails, a
    second file kept aside in the same second gets -1, -2 and so on."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(1000):
        aside = f"{name}.{kind}-{stamp}" + (f"-{n}" if n else "")
        try:
            os.link(
                name, aside, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False
            )  # a link at name is kept aside as it is, not its target
        except FileExistsError:
            continue
        except OSError as exc:
            if exc.errno not in _NO_LINKS:
                raise
            try:
                os.stat(aside, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                os.replace(name, aside, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                return
            continue
        os.unlink(name, dir_fd=dir_fd)
        return
    raise FileExistsError(f"no free name to keep {name} aside")


def load_cursor(
    store: Path, from_start: bool = False, dir_fd: int | None = None
) -> Cursor:
    """The cursor, or a fresh one when there is none. An unreadable cursor
    is set aside and Refused(CURSOR_UNREADABLE); with from_start any
    cursor is set aside and the export starts at the first entry. With
    dir_fd, the directory a run holds locked, it is read and set aside
    there and in no other."""
    folder = export_dir(store)
    path = folder / CURSOR_FILE

    def aside(kind: str) -> None:
        if dir_fd is None:
            _keep_aside(path, kind)
        else:
            _keep_aside_in(dir_fd, CURSOR_FILE, kind)

    try:
        data = read_private(folder, CURSOR_FILE, CURSOR_UNREADABLE, dir_fd=dir_fd)
    except Refused:
        data = b""
    if from_start:
        if data is not None:
            aside("replaced")
        return Cursor()
    if data is None:
        return Cursor()
    try:
        return parse_cursor(data)
    except Refused:
        aside("unreadable")
        raise


def _wall() -> float:
    return time.time()


# A clock no setting of the wall clock moves, which on Linux also goes on
# while the machine is suspended.
_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


def _monotonic() -> float:
    return time.clock_gettime(_CLOCK)


def _time_or_none(value) -> bool:
    """None, or a time: an int or float from 0 to TIME_LIMIT. Compared,
    never converted, so a huge integer is refused and raises nothing."""
    return value is None or (type(value) in (int, float) and 0 <= value < TIME_LIMIT)


def load_failures(store: Path, dir_fd: int | None = None) -> dict | None:
    """The failure record, or None when there is none. Refused(BAD_TARGET)
    when what is there is not one, as read_private and _strict judge it,
    whatever is wrong with the directory it is in, an I/O error included;
    an OSError when it could not be read now, for want of file
    descriptors or memory (_NOT_NOW). With dir_fd, the directory a run
    holds locked, it is read there."""
    try:
        if dir_fd is None:
            os.lstat(export_dir(store) / FAILURES_FILE)
        else:
            os.stat(FAILURES_FILE, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _refused_or_raised(exc, BAD_TARGET, True) from None
    data = read_private(
        export_dir(store), FAILURES_FILE, BAD_TARGET, passthrough=True, dir_fd=dir_fd
    )
    if data is None:
        return None
    try:
        record = _strict(data)
    except (ValueError, RecursionError):
        raise Refused(BAD_TARGET) from None
    if (
        not isinstance(record, dict)
        or set(record) != {"version", *FAILURES_FIELDS}
        or type(record["version"]) is not int
        or record["version"] != FAILURES_VERSION
        or not _time_or_none(record["retry_at"])
        or not _time_or_none(record["final_at"])
        or not _count(record["suppressed"])
        or not isinstance(record["open"], dict)
        or not set(record["open"]) <= set(OWED)
        or not all(isinstance(v, str) for v in record["open"].values())
    ):
        raise Refused(BAD_TARGET)
    return {k: record[k] for k in FAILURES_FIELDS}


def _replace_in(dir_fd: int, name: str, data: bytes) -> None:
    """Write data to name in the directory dir_fd is open on, through a
    synced temporary file and a rename, then sync the directory. Nothing
    is looked up by path, so a directory renamed or replaced meanwhile
    receives nothing."""
    tmp = f".{name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o600, dir_fd=dir_fd)
    try:
        _write_synced(fd, data)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    os.fsync(dir_fd)


_TEMPORARY = re.compile(
    rf"\.(?:{re.escape(CURSOR_FILE)}|{re.escape(FAILURES_FILE)})\.[0-9a-f]{{16}}\.tmp"
)


def _sweep_temporary(dir_fd: int) -> None:
    """Remove the temporary files a write of the cursor or the failure
    record left when it was stopped, in the directory a run holds locked.
    Only this run writes there."""
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return
    for name in names:
        if _TEMPORARY.fullmatch(name):
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=dir_fd)


def _save_failures(store: Path, record: dict, dir_fd: int | None = None) -> bool:
    """Replace the failure record as the cursor is replaced; False when it
    cannot be written, or the export directory is not one the export
    reads from (a link, another owner's, open to others). With dir_fd,
    the directory a run holds locked, the record is written there and in
    no other."""
    try:
        if dir_fd is None:
            os.close(_owned_dir(export_dir(store)))
        else:
            _held_dir(dir_fd)
    except (OSError, Refused):
        return False
    data = (
        json.dumps({"version": FAILURES_VERSION, **record}, sort_keys=True) + "\n"
    ).encode()
    try:
        if dir_fd is None:
            _replace_file(export_dir(store) / FAILURES_FILE, data)
        else:
            _replace_in(dir_fd, FAILURES_FILE, data)
    except OSError:
        return False
    return True


class _NoRecord(Exception):
    """No record is to be read."""


class _Failures:
    """Which audit_export_failed and audit_export_resumed entries the
    export writes. With window W (EPISODE_SECONDS):

    1. A failure that lasts is written again on the first retry W or more
       after the last retry failure written, however the episode began:
       with the wait between retries at most W, that is between W and
       about 2 W after the last.
    2. A final stop is written unless another final stop was written less
       than W before. A retry failure never holds one back.
    3. In any W at most one retry failure and one final stop are written,
       and a resumed only after a written failure of its kind (sending, or
       the cursor), at most one per failure, whatever the restarts and
       reasons, while the record can be written. Failures not written
       are counted and carried, as suppressed, in the next one.

    W is measured on a clock no setting of the wall clock moves, which
    on Linux goes on through a suspend (_monotonic). The record carries
    the wall time of the last write of each kind across runs: when a run
    starts, each age the wall clock gives is taken as it is, but at least
    0 and at most W (a time ahead of the clock, which was put back since,
    counts as W ago), so the first entry of a run comes at most W after
    its start whatever the wall clock does, and nothing after that
    depends on it. The state is kept in memory; each change is written
    back. A record that is missing or not one (not a private regular
    file, not JSON of its fields, or one an I/O error or any error but
    the next stops reading) gives a fresh state, written at the first
    change: the rename puts it on other blocks. A record that could not
    be read now, for want of file descriptors or memory, also gives a
    fresh state in memory, and is never written over in that run, so
    what it owes and counts is kept for the next. final() decides
    between writing and counting its stop before anything is saved, so
    the export never writes the stop a second time when a save fails. A record that cannot be written leaves
    the state in memory only. In each of these the three hold within the
    run and each run starts afresh, so an unusable record means at most
    one of each per run, never none. An entry is written before the record, so a crash between the
    two repeats an entry and never loses one."""

    def __init__(
        self,
        store: Path,
        window: float,
        note,
        dir_fd: int | None = None,
        read: bool = True,
    ):
        """With dir_fd, the directory a run holds locked, the record is read
        and written there. Without read, no record is read and none is
        written: a state of its own, kept in memory."""
        self.store, self.window, self.note = store, window, note
        self.dir_fd = dir_fd
        try:
            if not read:
                raise _NoRecord
            record = load_failures(store, dir_fd)
        except _NoRecord:
            record, self.keep = None, True
        except Refused:  # not one: a fresh state, written at the first change
            record = None
        except Exception:  # noqa: BLE001 - not read: a fresh state, the file kept
            record, self.keep = None, True
        self.state = record or {"retry_at": None, "final_at": None,
                                "suppressed": 0, "open": {}}  # fmt: skip
        # When each kind was last written, on _monotonic: from the record,
        # its wall clock age, at least 0 (W when ahead of the clock); an
        # age of W or more is due at once.
        self.written: dict[str, float] = {}
        now, start = _wall(), _monotonic()
        for slot in ("retry_at", "final_at"):
            at = self.state[slot]
            if at is not None:
                age = window if at > now + CLOCK_SLACK else max(now - at, 0)
                self.written[slot] = start - age

    keep = False  # whether the record is left as it is
    may_save = staticmethod(lambda: True)  # the export's lock check

    def _save(self) -> None:
        if not self.keep and self.may_save():
            _save_failures(self.store, self.state, self.dir_fd)

    def _due(self, slot: str, now: float) -> bool:
        """Whether a slot may be written now: never written, or W or more
        after it was last, on _monotonic."""
        if slot not in self.written:
            return True
        return _monotonic() - self.written[slot] >= self.window

    def _write(self, slot: str, reason: str, now: float, **owed) -> None:
        """The entry first, then the record."""
        self.note(FAILED, {"reason": reason, "suppressed": self.state["suppressed"]})
        self.written[slot] = _monotonic()
        self.state.update({slot: now, "suppressed": 0}, **owed)
        self._save()

    def retry(self, reason: str, kind: str) -> bool:
        """A retry failure of kind (OWED); True when it was written."""
        now = _wall()
        if not self._due("retry_at", now):
            return False
        open_ = dict(self.state["open"])
        open_.setdefault(kind, _now())
        self._write("retry_at", reason, now, open=open_)
        return True

    def held(self) -> None:
        """An episode, or a final stop, that ended with nothing written."""
        self.state["suppressed"] += 1
        self._save()

    decided = False  # whether final() has written or counted its stop

    def final(self, reason: str) -> None:
        now = _wall()
        due = self._due("final_at", now)
        self.decided = True  # before anything is saved, which may fail
        if due:
            self._write("final_at", reason, now)
        else:
            self.held()

    def recovered(self, kind: str, attempts: int) -> None:
        """What a written retry failure of kind stopped works again: the
        resumed it is owed."""
        if kind in self.state["open"]:
            open_ = dict(self.state["open"])
            since = open_.pop(kind)
            self.note(RESUMED, {"attempts": attempts, "since": since})
            self.state["open"] = open_
            self._save()


def write_cursor(store: Path, cursor: Cursor, dir_fd: int | None = None) -> None:
    """Replace the cursor: a temporary file, synced, renamed, the directory
    synced. A crash leaves the cursor before or after, both whole. With
    dir_fd, the directory a run holds locked, it is written there and in
    no other."""
    try:
        if dir_fd is None:
            _replace_file(export_dir(store) / CURSOR_FILE, cursor.to_bytes())
        else:
            _replace_in(dir_fd, CURSOR_FILE, cursor.to_bytes())
    except OSError:
        raise Refused(CURSOR_NOT_WRITTEN) from None


def _line_before(log: Path, offset: int) -> bytes | None:
    """The line that ends just before offset, newline included, or None."""
    window = 4096
    while True:
        start = max(0, offset - window)
        data, _, end = _chunk(log, start, offset - start)
        if end < offset or len(data) != offset - start or not data.endswith(b"\n"):
            return None
        cut = data.rfind(b"\n", 0, len(data) - 1)
        if cut >= 0:
            return data[cut + 1 :]
        if start == 0:
            return data
        if window >= LINE_LIMIT:
            return None
        window *= 2


def holds(log: Path, cursor: Cursor) -> bool:
    """Whether the log still holds the cursor's entry where it says."""
    if cursor.entries == 0:
        return True
    line = _line_before(log, cursor.offset)
    if line is None:
        return False
    try:
        return _parse(line)["hash"] == cursor.hash
    except Refused:
        return False


# -- messages ----------------------------------------------------------------


def _header(severity: int, timestamp: str, hostname: str, msgid: str) -> bytes:
    pri = FACILITY * 8 + SEVERITY.get(severity, 6)
    msgid = msgid if _MSGID.fullmatch(msgid) else "-"
    return f"<{pri}>1 {timestamp} {hostname} {APP_NAME} - {msgid} - ".encode("ascii")


def _body(event: dict) -> bytes:
    return BOM + json.dumps(event, separators=(",", ":")).encode("ascii")


def message(entry: dict, sequence: int, hostname: str) -> bytes:
    """The RFC 5424 message for one entry: PRI facility 13 with the event's
    severity, the entry's timestamp, the target's host name, APP-NAME
    ns-bos-kernel, PROCID -, MSGID the action (- when it is not 1 to 32
    printable ASCII characters), STRUCTURED-DATA -, then the BOM and the
    event as compact ASCII JSON. A pure function of its arguments.
    OcsfError for an entry the mapper refuses."""
    event = to_ocsf(entry, sequence=sequence, hostname=hostname)
    head = _header(event["severity_id"], entry["timestamp"], hostname, entry["action"])
    return head + _body(event)


def heartbeat(cursor: Cursor, hostname: str) -> bytes:
    """The message sent while there is nothing new: an Event Log Activity
    event, activity Other, that names the last entry sent. It is not an
    audit entry and is not written to the log."""
    now = datetime.now(timezone.utc)
    event = {
        "class_uid": 1008, "class_name": "Event Log Activity",
        "category_uid": 1, "category_name": "System Activity",
        "activity_id": 99, "activity_name": HEARTBEAT, "type_uid": 100899,
        "severity_id": 1, "status_id": 1,
        "time": math.floor(now.timestamp() * 1000),
        "message": f"audit export at entry {cursor.entries}",
        "metadata": {"version": SCHEMA_VERSION,
                     "product": {"name": PRODUCT, "version": PRODUCT_VERSION},
                     "log_name": LOG_NAME, "event_code": HEARTBEAT},
        "log_name": LOG_NAME,
        "src_endpoint": {"hostname": hostname},
        "unmapped": {"ngari": {"entries": cursor.entries, "hash": cursor.hash}},
    }  # fmt: skip
    return _header(1, now.isoformat(), hostname, HEARTBEAT) + _body(event)


def frame(msg: bytes) -> bytes:
    """Octet counting (RFC 6587 3.4.1), for a stream: the length, a space,
    the message."""
    return str(len(msg)).encode("ascii") + b" " + msg


# -- the transport -----------------------------------------------------------

_OUTQ = struct.Struct("i")
# Where Linux lists TCP sockets: local and remote address, state, the
# send and receive queues, and the owner's uid of each.
PROC_NET_TCP = ("/proc/net/tcp", "/proc/net/tcp6")
_ESTABLISHED = "01"  # the st column; a TIME_WAIT row is 06


def _proc_address(host: str, port: int) -> set[str]:
    """The forms /proc/net/tcp{,6} writes host:port in: each 32-bit word
    of the address in the machine's byte order, as hex, and an IPv4
    address also as the IPv4-mapped IPv6 one."""
    ip = ipaddress.ip_address(host)
    forms = (
        [ip.packed]
        if ip.version == 6
        else [ip.packed, b"\0" * 10 + b"\xff\xff" + ip.packed]
    )
    out = set()
    for packed in forms:
        words = struct.unpack(f">{len(packed) // 4}I", packed)
        text = "".join(struct.pack("=I", w).hex().upper() for w in words)
        out.add(f"{text}:{port:04X}")
    return out


def _tcp_peer(sock: socket.socket) -> tuple[int, int] | None:
    """(uid, bytes not yet read) of the socket at the other end of a
    loopback TCP connection, from /proc/net/tcp{,6}, or None when it is
    not there, the files cannot be read, or no process has accepted it yet:
    until then it is listed with the inode 0 and the uid of the process that
    made the listening socket, which says nothing of who will accept it."""
    try:
        here, there = sock.getsockname(), sock.getpeername()
    except OSError:
        return None
    local, remote = _proc_address(*there[:2]), _proc_address(*here[:2])
    for path in PROC_NET_TCP:
        try:
            with open(path, encoding="ascii") as f:
                lines = f.read().splitlines()[1:]
        except (OSError, ValueError):
            continue
        for line in lines:
            fields = line.split()
            if (
                len(fields) > 9
                and fields[9] != "0"
                and fields[3] == _ESTABLISHED
                and fields[1] in local
                and fields[2] in remote
            ):
                try:
                    return int(fields[7]), int(fields[4].split(":")[1], 16)
                except (ValueError, IndexError):
                    return None
    return None


ACCEPT_WAIT = 0.5  # seconds a TCP receiver has to accept before a byte is sent
ACCEPT_POLL = 0.01
_PEERCRED = struct.Struct("3i")  # struct ucred: pid, uid, gid


class _Sink:
    """One connection to the target. A Unix stream socket and TCP carry
    octet-counted frames; a Unix datagram socket one message per datagram.
    send returns once nothing of the message is left in this socket's
    output queue, which on a Unix socket means the receiving process has
    read it or closed its end, and on TCP also once nothing is left in the
    receiving socket's queue (_read_by_peer)."""

    def __init__(self, target: Target, timeout: float):
        self.target, self.timeout = target, timeout
        self.sock: socket.socket | None = None
        self.stream = True
        self.delivered = 0  # messages this connection delivered

    def connect(self) -> None:
        target = self.target
        self.delivered = 0
        if target.kind == "unix":
            # The socket is opened once, without following a link, its owner
            # checked by the descriptor and connected to through it, so it
            # cannot be swapped between the check and the connect. A link or
            # a file in its place refuses the connect, and the next check of
            # the target refuses it.
            fd = os.open(target.path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if not stat.S_ISSOCK(info.st_mode):
                    raise Refused(NOT_LOCAL)
                if info.st_uid not in (0, os.geteuid()):
                    raise Refused(UNTRUSTED)
                sock = self._unix(f"/proc/self/fd/{fd}")
            finally:
                os.close(fd)
            try:
                if self.stream:
                    uid = _PEERCRED.unpack(
                        sock.getsockopt(
                            socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size
                        )
                    )[1]
                    if uid not in (0, os.geteuid()):
                        raise Refused(UNTRUSTED)
            except BaseException:
                sock.close()
                raise
        else:
            if loopback_address(target.host) != target.host:
                raise Refused(NOT_LOCAL)
            family = socket.AF_INET6 if ":" in target.host else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            # Every way out of this block other than keeping the socket
            # closes it, whatever is raised.
            kept = False
            try:
                sock.settimeout(self.timeout)
                sock.connect((target.host, target.port))
                # The receiving socket, as Linux lists it, must be owned by
                # root or this user, as SO_PEERCRED shows for a Unix socket,
                # and a process must have accepted it: nothing is sent
                # before, since until then the owner shown is the listener's,
                # not the acceptor's. It is waited for a moment
                # (ACCEPT_WAIT); one that is not listed or not accepted then
                # is refused as not accepted; a connection to itself, or an
                # owner that is not allowed, as not trusted. _read_by_peer
                # checks the owner again before each message counts as
                # delivered.
                peer = self._accepted_peer(sock)
                if peer is None and sock.getsockname() != sock.getpeername():
                    raise Refused(NOT_ACCEPTED)
                if sock.getsockname() == sock.getpeername() or peer[0] not in (
                    0,
                    os.geteuid(),
                ):
                    raise Refused(UNTRUSTED)
                kept = True
            finally:
                if not kept:
                    sock.close()
        self.sock = sock

    def _accepted_peer(self, sock: socket.socket) -> tuple[int, int] | None:
        """_tcp_peer of sock, looked for until a process has accepted the
        connection or the wait (ACCEPT_WAIT, at most the timeout) is over;
        None when it never is."""
        end = time.monotonic() + min(ACCEPT_WAIT, self.timeout)
        while True:
            peer = _tcp_peer(sock)
            if peer is not None or time.monotonic() >= end:
                return peer
            time.sleep(ACCEPT_POLL)

    def _unix(self, where: str) -> socket.socket:
        """A stream connection to where, or a datagram one when the socket
        is a datagram socket, such as /dev/log, which refuses a stream."""
        self.stream = True
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(where)
            return sock
        except OSError:
            sock.close()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(where)
        except OSError:
            sock.close()
            raise
        self.stream = False
        return sock

    def _read_by_peer(self) -> bool:
        """Whether the receiver has read everything sent: nothing waits in
        this socket, and on TCP nothing waits in the receiving one."""
        buf = bytearray(_OUTQ.size)
        fcntl.ioctl(self.sock.fileno(), termios.TIOCOUTQ, buf)
        if _OUTQ.unpack(buf)[0]:
            return False
        if self.target.kind != "tcp":
            return True
        peer = _tcp_peer(self.sock)
        if peer is None:
            raise ConnectionResetError(errno.ECONNRESET, "receiver not found")
        if peer[0] not in (0, os.geteuid()):
            raise Refused(UNTRUSTED)
        return peer[1] == 0

    def send(self, msg: bytes) -> None:
        sock = self.sock
        if self.stream:
            sock.sendall(frame(msg))
        else:
            sock.send(msg)
        deadline = time.monotonic() + self.timeout
        pause = 0.0005
        while not self._read_by_peer():
            if time.monotonic() >= deadline:
                raise TimeoutError(errno.ETIMEDOUT, "not delivered")
            time.sleep(pause)
            pause = min(pause * 2, 0.05)
        if not self.stream:
            return
        # A peer that closed its end before reading drops what it had: the
        # socket shows that as a reset, which fails the send. One that read
        # it and then closed fails the next send, and the connection is
        # made again (Exporter._deliver).
        readable, _, _ = select.select([sock], [], [], 0)
        if readable:
            with contextlib.suppress(BlockingIOError):
                sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)

    def close(self) -> None:
        if self.sock is not None:
            with contextlib.suppress(OSError):
                self.sock.close()
            self.sock = None


# -- the exporter ------------------------------------------------------------


@dataclass
class _Episode:
    """Connects and sends that failed since the last that worked."""

    since: str
    attempts: int = 0


class _Retry(Exception):
    """A failure the export waits out and tries again. reason is fixed."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Exporter:
    """One export run on a store. run() returns the exit status: 0 after a
    stop, 1 after a refusal or a failure that stops it, ALREADY_RUNNING
    when another run holds the store. stop() may be called from a signal
    handler or another thread."""

    def __init__(
        self,
        store: Path,
        *,
        timeout: float = SEND_TIMEOUT,
        backoff: tuple[float, float] = (BACKOFF_FIRST, BACKOFF_LAST),
        heartbeat_seconds: float = HEARTBEAT_SECONDS,
        poll: float = POLL_SECONDS,
        episode_seconds: float = EPISODE_SECONDS,
        say=print,
    ):
        self.store = Path(store)
        self.log = audit_log(self.store)
        self.timeout, self.backoff = timeout, backoff
        self.heartbeat_seconds, self.poll = heartbeat_seconds, poll
        self.episode_seconds = episode_seconds
        self.say = say
        self._stop = threading.Event()
        self.sent = self.bytes = 0
        self._scanned = 0
        self._pause = backoff[0]
        self._quiet = 0  # messages sent since the last failure
        self._last_failure: float | None = None
        self._failures: _Failures | None = None
        self.notes = 0  # entries this exporter has written
        self._locked: tuple | None = None  # the export directory locked
        self._dir_fd: int | None = None  # its descriptor, while the run holds it
        self._fallback: int | None = None  # the audit directory, when it is not
        self._started: dict | None = None  # written before the first send
        self._began = False

    def stop(self) -> None:
        self._stop.set()

    def _note(self, action: str, details: dict) -> None:
        """A keyless entry of the export's own, through append_audit."""
        try:
            append_audit(self.log, action, ACTOR, RESOURCE, details)
        except OSError:
            raise Refused(NOT_RECORDED_ENTRY) from None
        self.notes += 1

    def _policy(self) -> _Failures:
        if self._failures is None:
            read = self._fallback is None
            self._failures = _Failures(
                self.store, self.episode_seconds, self._note, self._dir_fd, read
            )
            self._failures.may_save = self._may_save
        return self._failures

    def _failed(self, reason: str) -> int:
        """A final stop: said, and recorded as _Failures.final allows. When
        the policy itself fails before the entry is written, the entry is
        written without it, with the count it carries; a failure that
        lasts in the policy so writes one stop per run."""
        self.say(f"audit export run: stopped: {reason}")
        if reason == NOT_RECORDED_ENTRY:
            return 1
        before, policy = self.notes, None
        try:
            policy = self._policy()
            policy.final(reason)
        except Exception:  # noqa: BLE001 - the stop is written without the policy
            if self.notes == before and not (policy is not None and policy.decided):
                try:
                    suppressed = int(self._failures.state["suppressed"])
                except Exception:  # noqa: BLE001 - no count to carry
                    suppressed = 0
                with contextlib.suppress(Exception):
                    self._note(FAILED, {"reason": reason, "suppressed": suppressed})
        return 1

    def _until_done(self, attempt, kind: str = "send") -> bool:
        """Call attempt until it raises no _Retry; False when stopped
        first. Each failed attempt is offered to _Failures.retry, so a
        failure that lasts is written once per window; the first success
        after a written failure writes its resumed. The wait between
        attempts doubles up to the backoff's last and starts again only
        after a steady run."""
        episode, written = None, False
        while not self._stop.is_set():
            self._still_locked()  # a final stop, not a retry
            try:
                attempt()
            except _Retry as exc:
                self._quiet, self._last_failure = 0, time.monotonic()
                if episode is None:
                    episode = _Episode(_now())
                written = self._policy().retry(exc.reason, kind) or written
                episode.attempts += 1
                self._stop.wait(self._pause)
                self._pause = min(self._pause * 2, self.backoff[1])
                continue
            if episode is not None and not written:
                self._policy().held()
            self._policy().recovered(kind, episode.attempts if episode else 0)
            self._quiet += 1
            if self._quiet >= STEADY_MESSAGES or (
                self._last_failure is not None
                and time.monotonic() - self._last_failure >= STEADY_SECONDS
            ):
                self._pause = self.backoff[0]
            return True
        if episode is not None and not written:
            self._policy().held()
        return False

    def _write_cursor(self, cursor: Cursor) -> bool:
        """Write the cursor, waiting out a failure as a send's is waited
        out: the entry is not sent again. False when stopped first."""

        def attempt():
            try:
                write_cursor(self.store, cursor, self._dir_fd)
            except Refused as exc:
                raise _Retry(exc.reason) from None

        return self._until_done(attempt, "cursor")

    @staticmethod
    def _lock_dir(folder: Path) -> int:
        """A descriptor of folder holding an exclusive lock on it. The
        folder must be a directory, not a link, of this user and open to no
        one else, and still the one at its path once locked, so one renamed
        or put in its place meanwhile is not taken. BlockingIOError when
        another process holds it; Refused(BAD_TARGET) otherwise."""
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            fd = os.open(folder, flags)
        except OSError:
            raise Refused(BAD_TARGET) from None
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise Refused(BAD_TARGET)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not os.path.samestat(info, os.lstat(folder)):
                raise Refused(BAD_TARGET)
        except BlockingIOError:
            os.close(fd)
            raise
        except OSError:
            os.close(fd)
            raise Refused(BAD_TARGET) from None
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _lock(self) -> int:
        """The store's export lock: a lock on the export directory, made
        first when it is missing. When that directory cannot be locked,
        the audit directory is locked instead and Refused is raised, so the
        stop is recorded under a lock all the same."""
        folder = export_dir(self.store)
        try:
            make_private_dir(folder)
        except OSError:
            pass  # refused below, as a directory that cannot be locked
        try:
            fd = self._lock_dir(folder)
        except Refused as exc:
            self._fallback = self._lock_dir(folder.parent)
            raise exc from None
        self._locked = (folder, os.fstat(fd))
        return fd

    def _holds_lock(self) -> bool:
        """Whether the export directory at its path is the one this run
        locked, or none was locked."""
        if self._locked is None:
            return True
        folder, info = self._locked
        try:
            return os.path.samestat(info, os.lstat(folder))
        except OSError as exc:
            # Gone, or a link or a file in its place: another run may make
            # and lock a new one. Any other error is no sign of that.
            return exc.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)

    def _may_save(self) -> bool:
        """Whether the failure record may be written: the export directory
        is locked by this run and still the one at its path. A run that
        could not lock it (it holds the audit directory instead) reads and
        writes no record."""
        return self._fallback is None and self._holds_lock()

    def _still_locked(self) -> None:
        """Refused(BAD_TARGET) when the export directory locked at the start
        is not the one at its path: another run could lock that one.
        Checked before every attempt to send, heartbeat or write the
        cursor, and before the failure record is written."""
        if not self._holds_lock():
            raise Refused(BAD_TARGET)

    def run(self, from_start: bool = False, until_idle: bool = False) -> int:
        """Export until stopped, or with until_idle until the log holds
        nothing more to send. Every entry it writes is written under its
        lock."""
        # Each run reads the record again and takes its own lock.
        self._failures, self._fallback, self._locked = None, None, None
        self._dir_fd = None
        self._started, self._began = None, False
        if not self.log.is_file():
            self.say(f"audit export run: refused: {NO_LOG}")
            return 1
        try:
            lock = self._lock()
        except BlockingIOError:
            self.say("audit export run: another export runs on this store")
            return ALREADY_RUNNING
        except Refused as exc:
            if self._fallback is None:
                self.say(f"audit export run: refused: {exc.reason}")
                return 1
            try:
                return self._failed(exc.reason)
            finally:
                os.close(self._fallback)
        self._dir_fd = lock
        try:
            _sweep_temporary(lock)
            return self._run(from_start, until_idle)
        finally:
            self._dir_fd, self._failures = None, None  # the descriptor is closed
            os.close(lock)

    def _run(self, from_start: bool, until_idle: bool) -> int:
        sink = None
        try:
            target = load_target(self.store, trust=False, dir_fd=self._dir_fd)
            recorded, self._scanned = recorded_target(self.log)
            if recorded != target.sha256:
                raise Refused(NOT_RECORDED)
            cursor = load_cursor(self.store, from_start, self._dir_fd)
            if not holds(self.log, cursor):
                raise Refused(CUT)
            # Nothing is sent before the cursor is known to be writable: a
            # cursor that cannot move would send the same entry each run.
            if not self._write_cursor(cursor):
                return 0
            self._started = {"kind": target.kind, "local": True, "from": cursor.entries}
            sink = _Sink(target, self.timeout)
            self._loop(target, cursor, sink, until_idle)
        except Refused as exc:
            return self._failed(exc.reason)
        except Exception:  # noqa: BLE001 - fail closed on what is not named
            return self._failed(ERROR)
        finally:
            if sink is not None:
                sink.close()
        if self._began:
            try:
                self._note(STOPPED, {"sent": self.sent, "bytes": self.bytes})
            except Refused as exc:
                return self._failed(exc.reason)
        return 0

    def _entries(self, cursor: Cursor):
        """(entry, its number, the offset after it) for each entry after
        the cursor, checked against the one before; None when there is
        nothing new for now. Stops with CUT when the log does not hold
        the entry sent last, CHAIN_BROKEN when an entry does not link or
        rehash."""
        last = Cursor(cursor.entries, cursor.hash, cursor.offset)
        chained = None
        if last.entries:
            chained = "prev_hash" in _parse(_line_before(self.log, last.offset) or b"")
        read, identity, buffer = last.offset, None, b""
        while True:
            data, now, end = _chunk(self.log, read + len(buffer), READ_LIMIT)
            moved = identity is not None and now != identity
            if (moved or end < last.offset) and not holds(self.log, last):
                raise Refused(CUT)
            identity = now
            if not data:
                yield None
                continue
            buffer += data
            while (cut := buffer.find(b"\n")) >= 0:
                line, buffer = buffer[: cut + 1], buffer[cut + 1 :]
                read += len(line)
                if not line.strip(_WS):
                    continue
                try:
                    entry = _checked(line, last.hash, chained)
                except Refused:
                    # An entry that does not follow: the log was cut or
                    # replaced when it does not hold the one sent last.
                    raise Refused(
                        CHAIN_BROKEN if holds(self.log, last) else CUT
                    ) from None
                chained = "prev_hash" in entry
                last = Cursor(last.entries + 1, entry["hash"], read)
                yield entry, last.entries, read
            if len(buffer) > LINE_LIMIT:
                raise Refused(TOO_LARGE)

    def _deliver(self, sink: _Sink, msg: bytes, recorded: str) -> bool:
        """Send msg until it is delivered; False when stopped first. A
        connection that has delivered before and fails is made again once
        at once: a receiver that closes after each message costs nothing.
        A connect or send that fails, or a receiver that is not trusted at
        the connect, is waited out (_until_done)."""

        def attempt():
            while True:
                try:
                    if sink.sock is None:
                        if (
                            load_target(self.store, dir_fd=self._dir_fd).sha256
                            != recorded
                        ):
                            raise Refused(NOT_RECORDED)
                        sink.connect()
                    if self._started is not None:
                        self._note(STARTED, self._started)
                        self._started, self._began = None, True
                    sink.send(msg)
                except OSError:
                    reused = sink.sock is not None and sink.delivered > 0
                    reason = SEND_FAILED if sink.sock is not None else CONNECT_FAILED
                    sink.close()
                    if reused:  # made again at once: it has delivered nothing yet
                        continue
                    raise _Retry(reason) from None
                except Refused as exc:
                    sink.close()
                    if exc.reason not in (UNTRUSTED, NOT_ACCEPTED):
                        raise
                    raise _Retry(exc.reason) from None
                sink.delivered += 1
                return

        return self._until_done(attempt)

    def _loop(
        self, target: Target, cursor: Cursor, sink: _Sink, until_idle: bool
    ) -> None:
        """Send each entry, or a heartbeat, until stopped, until idle with
        until_idle, or until a new target is recorded."""
        last_message = time.monotonic()
        recorded = target.sha256
        for item in self._entries(cursor):
            if self._stop.is_set():
                return
            if item is None:
                if until_idle:
                    return
                if time.monotonic() - last_message < self.heartbeat_seconds:
                    self._stop.wait(self.poll)
                    continue
                msg = heartbeat(cursor, target.hostname)
            else:
                entry, number, offset = item
                if (
                    offset > self._scanned
                    and entry.get("action") == TARGETS_CHANGED
                    and "mac" in entry
                ):
                    details = entry.get("details")
                    recorded = (
                        details.get("sha256") if isinstance(details, dict) else None
                    )
                try:
                    msg = message(entry, number, target.hostname)
                except OcsfError:
                    raise Refused(NOT_MAPPABLE) from None
            if not self._deliver(sink, msg, recorded):
                return
            last_message = time.monotonic()
            if item is None:
                continue
            cursor = Cursor(number, entry["hash"], offset, _now())
            if not self._write_cursor(cursor):
                return
            self.sent += 1
            self.bytes += len(msg)
            if recorded != target.sha256:
                self.say("audit export run: the target changed; run the export again")
                return


def _checked(line: bytes, prev: str, chained) -> dict:
    """The entry on line when it links to prev and its hash is its own,
    else Refused(CHAIN_BROKEN). chained is True once entries carry
    prev_hash, None when that is not yet known."""
    entry = _parse(line)
    if "prev_hash" in entry:
        linked = entry["prev_hash"] == prev
    else:
        linked = chained is not True
    if not linked:
        raise Refused(CHAIN_BROKEN)
    if entry["hash"] != SovereignDataPlane._entry_hash(entry):
        raise Refused(CHAIN_BROKEN)
    return entry


# -- status ------------------------------------------------------------------


def status(store: Path) -> dict:
    """Where the export stands: the cursor, the entries the log holds after
    it, when the last entry was sent, and the reason of the last failure
    with whether the export has resumed or started since."""
    log = audit_log(store)
    try:
        cursor = load_cursor_quietly(store)
    except Refused as exc:
        cursor, problem = None, exc.reason
    else:
        problem = None
    total, last_failure, cleared = 0, None, False
    if log.exists():
        for _, line in _scan(log):
            if not line.strip(_WS):
                continue
            total += 1
            if b"audit_export_" not in line:
                continue
            try:
                entry = _parse(line)
            except Refused:
                continue
            action = entry.get("action")
            if action == FAILED and entry.get("actor") == ACTOR:
                details = entry.get("details")
                reason = details.get("reason") if isinstance(details, dict) else None
                last_failure, cleared = str(reason), False
            elif action in (RESUMED, STARTED) and last_failure is not None:
                cleared = True
    return {
        "entries": cursor.entries if cursor else None,
        "hash": cursor.hash if cursor else None,
        "lag": total - cursor.entries if cursor else None,
        "last_success": cursor.sent_at if cursor else None,
        "last_failure": last_failure,
        "failure_cleared": cleared,
        "cursor_problem": problem,
    }


def load_cursor_quietly(store: Path) -> Cursor:
    """The cursor as load_cursor reads it, with nothing set aside."""
    data = read_private(export_dir(store), CURSOR_FILE, CURSOR_UNREADABLE)
    return Cursor() if data is None else parse_cursor(data)
