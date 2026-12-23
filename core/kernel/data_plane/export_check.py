"""The receiver's check of an exported audit log (docs/SIEM_EXPORT.md).

`audit verify-export FILE` reads messages the audit export sent, as a
receiver stored them, and checks them without the audit key: each entry
rehashes to its hash, links to the entry before it, and the event around it
is what the mapper makes of that entry. It reports gaps, duplicates,
reordering, a truncated tail and signed checkpoints that do not match.

It cannot check a MAC: the key never leaves the machine. A passing check
shows the export is internally consistent and, with a signed checkpoint
and the node's public key, that its tail is one the node's TPM signed. It
does not show that entries the export never held, or entries before the
last checkpoint, were not rewritten by someone who controls the node.

Input is hostile. The file is opened without following a link or waiting
on a pipe, must be a regular file of at most FILE_LIMIT bytes and is read
in chunks; a record is at most export.MESSAGE_LIMIT bytes; the work is
linear and the memory is bounded by ENTRY_LIMIT entries of 65 bytes. The
report holds fixed words, numbers and hashes that matched a 64 digit hex
pattern, never a value from the file.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import GENESIS_HASH, SovereignDataPlane, _unique, checkpoint, command_entries
from .export import (
    _MSGID,
    APP_NAME,
    BOM,
    FACILITY,
    HEARTBEAT,
    HOSTNAME,
    MESSAGE_LIMIT,
    SEVERITY,
    Cursor,
    heartbeat,
)
from .ocsf import LOG_NAME, OcsfError, _time, to_ocsf

FILE_LIMIT = 2 * 1024 * 1024 * 1024  # bytes of the export read at most
RECORD_LIMIT = 4_000_000  # messages, frames or lines, read at most
ENTRY_LIMIT = 2_000_000  # entry numbers the check holds, counted from the first
CLAIM_LIMIT = 100_000  # distinct heartbeat and in-log checkpoint claims held
COMMAND_LIMIT = (
    100_000  # pin, card check, role change, reactivation and marker lines held
)
MAC_HELD = 128  # characters of a MAC field kept
CHECKPOINT_LIMIT = 10_000  # signed checkpoint files read from a folder
RECORD_WINDOW = 60  # seconds after a checkpoint's time its recording entry may be
KEY_LIMIT = 16 * 1024  # bytes of the node's public key file
DETAIL_LIMIT = 50  # finding lines shown; the counts cover them all
CHUNK = 64 * 1024

# What a report can say. A word is all a finding carries.
EDITED = "edited"  # an entry does not rehash to its hash
FIELDS = "fields"  # the event or the header differs from its entry
LINK = "link"  # an entry does not link to the one before it
GAP = "gap"  # entry numbers missing
REORDERED = "reordered"  # an entry arrived after a later one
CONFLICT = "conflict"  # one number, two different entries
UNCHAINED = "unchained"  # an entry with no link to check
UNCHECKED = "unchecked"  # an event with no entry to rehash
SYNTAX = "syntax"  # a message that is not what the export writes
FRAMING = "framing"  # a frame count or a cut the check cannot follow
OVERSIZE = "oversize"  # a message over the size limit
EMPTY = "empty"  # no message at all
TRUNCATED = "truncated"  # the export ends before a checkpoint or heartbeat
CLAIM = "claim"  # a heartbeat or a logged checkpoint the entries contradict
BAD_CHECKPOINT = "bad_checkpoint"  # a checkpoint file that is not one
WRONG_NODE = "wrong_node"  # a checkpoint another node made
BAD_SIGNATURE = "bad_signature"  # a checkpoint whose signature does not check
TAIL_MISMATCH = "tail_mismatch"  # the checkpoint's entry is another entry
NOT_COVERED = "not_covered"  # a checkpoint for an entry the export lacks
NO_CHECKPOINT = "no_checkpoint"  # --require-checkpoint and none matched
COMMAND_OVER = "command_limit"  # more command lines than the check holds
KEYLESS_COMMAND = "keyless_command"  # a pin, card check, role change or
# reactivation with no MAC after a line of its kind that has one
FINDINGS = (
    EDITED, FIELDS, LINK, GAP, REORDERED, CONFLICT, UNCHAINED, UNCHECKED, SYNTAX,
    FRAMING, OVERSIZE, EMPTY, TRUNCATED, CLAIM, BAD_CHECKPOINT, WRONG_NODE,
    BAD_SIGNATURE, TAIL_MISMATCH, NOT_COVERED, NO_CHECKPOINT, KEYLESS_COMMAND, COMMAND_OVER,
)  # fmt: skip

# Reasons the check cannot run at all (exit status 2).
UNREADABLE = "file not readable"
TOO_LARGE = "file over the size limit"
LIMIT = "over a limit"
NODE_KEY = "node key not usable"
USAGE = "options not usable"
INTERNAL = "internal error"
OUTPUT = "output not writable"
INTERRUPTED = "interrupted"

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_DIR_FLAGS = _READ_FLAGS | os.O_DIRECTORY
_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
_KEY_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)  # 16 random bytes in hex
# The time the kernel writes: isoformat of a UTC time, which has a six digit
# fraction unless it is zero, and the suffix +00:00 and nothing else.
_STAMP = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(?!000000)\d{6})?\+00:00", re.ASCII
)
# The fields of an entry in the order the kernel writes them, and where a
# key store adds its key id: before the mac.
_ENTRY_ORDER = [
    "timestamp",
    "action",
    "actor",
    "resource",
    "details",
    "hash",
    "prev_hash",
]
_WITH_KEY = [*_ENTRY_ORDER, "key", "mac"]
_WITHOUT_KEY = [*_ENTRY_ORDER, "mac"]
# The details the node writes for a checkpoint, in its order, and after them,
# for an entry made once the node records its checkpoint settings, those two
# whole numbers (minutes and entries; 0 turns a trigger off).
_RECORD_DETAILS = ["entries", "tail", "node"]
_RECORD_SETTINGS = ["interval_minutes", "interval_entries"]
# The most either setting may hold: far past any interval an operator sets.
_SETTING_LIMIT = 10**9
_FRAME = re.compile(rb"([1-9][0-9]{0,3}) ")
_HEADER = re.compile(
    rb"<([0-9]{1,3})>1 ([0-9A-Za-z:.+\-]{20,40}) ([!-~]{1,255}) "
    + re.escape(APP_NAME.encode("ascii"))
    + rb" - ([!-~]{1,32}) - "
    + re.escape(BOM),
    re.ASCII,
)
_ZEROS = re.compile(rb"\x00+")
_HELD = re.compile(rb"[\x01\x02]")
_PRESENT, _UNCHAINED = 1, 2
_UNKNOWN_LINK = b"\xff" * 32  # a link no entry hash equals
_VERSION = re.compile(r"\d{1,4}(?:\.\d{1,4}){1,3}", re.ASCII)
_HEARTBEAT_SEVERITY = 1


class CannotCheck(Exception):
    """The check cannot run: its reason is one of the fixed words above."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Report:
    """What a check found: counts by word, the first DETAIL_LIMIT of them
    with a place, and the facts a summary prints."""

    counts: dict = field(default_factory=dict)
    details: list = field(default_factory=list)
    records: int = 0
    entries: int = 0
    heartbeats: int = 0
    duplicates: int = 0
    first: int | None = None
    last: int | None = None
    tail: str | None = None
    partial: bool = False
    checkpoints_given: int = 0
    checkpoints_matched: int = 0
    checkpoint_at: int = 0  # the latest entry a signed checkpoint matched
    covered_to: int = 0  # how far the matched checkpoints reach
    host: str | None = None
    links_only: bool = False
    anchored: bool = False

    def add(self, word: str, where: str = "", a: int = 0, b: int = 0) -> None:
        self.counts[word] = self.counts.get(word, 0) + 1
        if len(self.details) < DETAIL_LIMIT:
            self.details.append((word, where, a, b))

    @property
    def status(self) -> int:
        """1 findings, 0 verified and anchored (or links only by request),
        3 consistent and not anchored."""
        if self.counts:
            return 1
        return 0 if self.links_only or self.anchored else 3


def _loads(data: bytes):
    """JSON from ASCII bytes, each key once, no NaN or infinity. ValueError
    for anything else, including nesting too deep for the parser."""

    def constant(name):
        raise ValueError(name)

    try:
        return json.loads(
            data.decode("ascii"), object_pairs_hook=_unique, parse_constant=constant
        )
    except RecursionError:
        raise ValueError("nested") from None


# -- reading -----------------------------------------------------------------


def open_regular(path, flags: int = _READ_FLAGS, dir_fd: int | None = None) -> int:
    """A descriptor for a regular file: never through a link, never waiting
    on a pipe or device. CannotCheck(UNREADABLE) for anything else."""
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except (OSError, ValueError):
        raise CannotCheck(UNREADABLE) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CannotCheck(UNREADABLE)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_small(path, limit: int, dir_fd: int | None = None) -> bytes:
    """All of a regular file of at most limit bytes, else CannotCheck."""
    fd = open_regular(path, dir_fd=dir_fd)
    try:
        data = b""
        while len(data) <= limit:
            piece = os.read(fd, limit + 1 - len(data))
            if not piece:
                return data
            data += piece
        raise CannotCheck(TOO_LARGE)
    except OSError:
        raise CannotCheck(UNREADABLE) from None
    finally:
        os.close(fd)


class _Records:
    """The messages of an export file, one at a time. The format comes from
    the first byte: a digit starts octet-counted frames (RFC 6587), `<` a
    syslog message on each line, `{` a bare event on each line. A problem
    the check can pass over is put in the report and the next record read;
    one it cannot follow ends the file."""

    def __init__(self, fd: int, report: Report):
        self.fd, self.report = fd, report
        self.buffer = bytearray()
        self.read = 0
        self.eof = False
        self.mode = ""  # "frames", "syslog" or "json"
        self.number = 0

    def _fill(self) -> bool:
        """More bytes into the buffer; False at the end of the file."""
        if self.eof:
            return False
        try:
            data = os.read(self.fd, CHUNK)
        except OSError:
            raise CannotCheck(UNREADABLE) from None
        if not data:
            self.eof = True
            return False
        self.read += len(data)
        if self.read > FILE_LIMIT:
            raise CannotCheck(TOO_LARGE)
        self.buffer += data
        return True

    def __iter__(self) -> Iterator[bytes]:
        if not self.buffer and not self._fill():
            return
        first = self.buffer[:1]
        if first.isdigit():
            self.mode = "frames"
        elif first == b"<":
            self.mode = "syslog"
        elif first == b"{":
            self.mode = "json"
        else:
            self.report.add(FRAMING, "record", 1)
            return
        yield from (self._frames() if self.mode == "frames" else self._lines())

    def _count(self) -> None:
        self.number += 1
        self.report.records = self.number
        if self.number > RECORD_LIMIT:
            raise CannotCheck(LIMIT)

    def _frames(self) -> Iterator[bytes]:
        buffer = self.buffer
        while True:
            while len(buffer) < 6 and self._fill():
                pass
            if not buffer:
                return
            self._count()
            head = _FRAME.match(buffer)
            if head is None:
                self.report.add(FRAMING, "record", self.number)
                return
            size, start = int(head.group(1)), head.end()
            while len(buffer) < start + size and self._fill():
                pass
            if len(buffer) < start + size:
                self.report.add(FRAMING, "record", self.number)  # cut short
                return
            message = bytes(buffer[start : start + size])
            del buffer[: start + size]
            if size > MESSAGE_LIMIT:
                self.report.add(OVERSIZE, "record", self.number)
                continue
            yield message

    def _lines(self) -> Iterator[bytes]:
        buffer, pos, skipping = self.buffer, 0, False
        while True:
            end = buffer.find(b"\n", pos)
            if end < 0:
                del buffer[:pos]
                pos = 0
                if len(buffer) > MESSAGE_LIMIT:
                    if not skipping:
                        self._count()
                        self.report.add(OVERSIZE, "record", self.number)
                        skipping = True
                    buffer.clear()
                if self._fill():
                    continue
                if buffer and not skipping:  # a last line with no newline
                    self._count()
                    yield bytes(buffer)
                return
            line = bytes(buffer[pos:end])
            pos = end + 1
            if skipping:
                skipping = False
                continue
            self._count()
            if len(line) > MESSAGE_LIMIT:
                self.report.add(OVERSIZE, "record", self.number)
                continue
            yield line


# -- the entries -------------------------------------------------------------


class _Entries:
    """The entry numbers seen: for each, its hash and the link it carries,
    in 65 bytes. Numbers count from `base`, which is 1 unless the export is
    partial."""

    def __init__(self, partial: bool):
        self.partial = partial
        self.base: int | None = None if partial else 1
        self.flags = bytearray()
        self.hashes = bytearray()
        self.prevs = bytearray()
        self.top = 0  # the highest index seen, +1

    def index(self, sequence: int) -> int:
        if self.base is None:
            self.base = sequence
        index = sequence - self.base
        if index >= ENTRY_LIMIT:
            raise CannotCheck(LIMIT)
        return index

    def room(self, index: int) -> None:
        missing = index + 1 - len(self.flags)
        if missing > 0:
            self.flags += bytes(missing)
            self.hashes += bytes(32 * missing)
            self.prevs += bytes(32 * missing)

    def same(self, index: int, digest: bytes, prev: bytes, flag: int) -> bool:
        at = 32 * index
        return (
            self.flags[index] == flag
            and self.hashes[at : at + 32] == digest
            and (flag == _UNCHAINED or self.prevs[at : at + 32] == prev)
        )

    def put(self, index: int, digest: bytes, prev: bytes, flag: int) -> None:
        at = 32 * index
        self.flags[index] = flag
        self.hashes[at : at + 32] = digest
        self.prevs[at : at + 32] = prev
        self.top = max(self.top, index + 1)

    def hash_at(self, sequence: int) -> bytes | None:
        """The hash held for an entry number, or None."""
        if self.base is None or sequence < self.base:
            return None
        index = sequence - self.base
        if index >= len(self.flags) or not self.flags[index]:
            return None
        return bytes(self.hashes[32 * index : 32 * index + 32])


def _string(value, pattern=_HEX) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _ngari(event: dict) -> dict | None:
    """The kernel's own fields of an event, or None."""
    unmapped = event.get("unmapped")
    ngari = unmapped.get("ngari") if isinstance(unmapped, dict) else None
    return ngari if isinstance(ngari, dict) else None


def _event_host(event: dict) -> str | None:
    """The host name an event names, when it is one RFC 1123 writes."""
    endpoint = event.get("src_endpoint")
    host = endpoint.get("hostname") if isinstance(endpoint, dict) else None
    if not isinstance(host, str):
        ngari = _ngari(event)
        host = ngari.get("hostname") if ngari is not None else None
    return host if isinstance(host, str) and HOSTNAME.fullmatch(host) else None


def _version(event: dict) -> str | None:
    """The kernel version an event names, which differs between the node and
    the machine that checks it, when it is shaped like one."""
    product = event["metadata"].get("product")
    version = product.get("version") if isinstance(product, dict) else None
    return version if isinstance(version, str) and _VERSION.fullmatch(version) else None


def _as_written(entry: dict) -> bool:
    """Whether an entry has the fields, order and forms the kernel writes:
    exactly its fields in its order (with a key id before the mac where a
    key store adds one), a time as isoformat writes a UTC time, a mac of 64
    lowercase hex digits, a key id of 32 when there is one, and a link of
    64. The order matters: the hash sorts keys, so it does not cover it.
    What this leaves free is the mac and the key id, as hex of 32 and 16
    bytes, and the time's microseconds: the check cannot read the MAC."""
    fields = list(entry)
    if fields != _WITHOUT_KEY and fields != _WITH_KEY:
        return False
    if "key" in entry and not _string(entry["key"], _KEY_ID):
        return False
    return (
        _string(entry["timestamp"], _STAMP)
        and _string(entry["mac"])
        and _string(entry["prev_hash"])
    )


def _compact(event: dict) -> bytes:
    """The bytes the exporter writes for an event."""
    return json.dumps(event, separators=(",", ":")).encode("ascii")


# The names of the lines the cut-over rule reads, as the one string each so that
# a line held keeps no copy of the text it was read as.
_COMMAND_NAMES = {
    name: name
    for name in (*command_entries.KEYED_COMMAND_ACTIONS, command_entries.MARKER)
}


class _Check:
    """One pass over the records of an export, then the checks that need
    them all."""

    def __init__(self, report: Report, partial: bool, hostname: str | None):
        self.report = report
        self.entries = _Entries(partial)
        self.claims: dict = {}
        self.claims_over = False
        self.logged: dict = {}  # entry number -> (entries, tail) it records
        self.host = hostname  # pinned, else the first one an event names
        # Entry number -> (action, whether it has a mac field, the mac when it
        # is text of at most MAC_HELD characters, the actions a marker lists)
        # for each pin, card check, role change, reactivation and
        # command_entries_keyed line: the MAC cannot be checked here, only
        # whether there is one.
        self.commands: dict[int, tuple] = {}
        self.commands_over = False

    def _same_host(self, host: str | None) -> bool:
        """Whether host is the one host name of the export."""
        if host is None:
            return False
        if self.host is None:
            self.host = host
        return host == self.host

    # -- one record --

    def record(self, data: bytes, mode: str, number: int) -> None:
        if mode != "json":
            header = _HEADER.match(data)
            if header is None:
                self.report.add(SYNTAX, "record", number)
                return
            body = data[header.end() :]
        else:
            header, body = None, data
        try:
            event = _loads(body)
        except ValueError:
            self.report.add(SYNTAX, "record", number)
            return
        metadata = event.get("metadata") if isinstance(event, dict) else None
        if not isinstance(metadata, dict):
            self.report.add(SYNTAX, "record", number)
            return
        if metadata.get("event_code") == HEARTBEAT and "uid" not in metadata:
            self._heartbeat(event, body, header, number)
        else:
            self._entry(event, metadata, body, header, number)

    def _claim(self, kind: str, entries, digest, number: int) -> None:
        if not (type(entries) is int and entries >= 0 and _string(digest)):
            self.report.add(CLAIM, "record", number)
            return
        key = (kind, entries, digest)
        if key not in self.claims:
            if len(self.claims) >= CLAIM_LIMIT:
                self.claims_over = True
                return
            self.claims[key] = number

    def _heartbeat(self, event: dict, body: bytes, header, number: int) -> None:
        """A heartbeat is exactly what the exporter builds for the cursor it
        names, but for its time and the kernel version."""
        report = self.report
        report.heartbeats += 1
        ngari = _ngari(event)
        host, version = _event_host(event), _version(event)
        entries = ngari.get("entries") if ngari is not None else None
        digest = ngari.get("hash") if ngari is not None else None
        stamp = event.get("time")
        if (
            host is None
            or version is None
            or not (type(entries) is int and 0 <= entries < 2**63)
            or not _string(digest)
            or not (type(stamp) is int and stamp >= 0)
        ):
            report.add(SYNTAX, "record", number)
            return
        wanted = json.loads(heartbeat(Cursor(entries, digest), host).split(BOM, 1)[1])
        wanted["time"] = stamp
        wanted["metadata"]["product"]["version"] = version
        if _compact(wanted) != body or (
            header is not None and not self._heartbeat_header(header, host, stamp)
        ):
            report.add(SYNTAX, "record", number)
            return
        if not self._same_host(host):
            report.add(FIELDS, "record", number)
        self._claim("heartbeat", entries, digest, number)

    @staticmethod
    def _heartbeat_header(header, host: str, stamp: int) -> bool:
        try:
            moment = _time(header.group(2).decode("ascii"))
        except (OcsfError, UnicodeDecodeError):
            return False
        pri = FACILITY * 8 + SEVERITY[_HEARTBEAT_SEVERITY]
        return (
            header.group(1) == str(pri).encode()
            and header.group(3) == host.encode("ascii")
            and header.group(4) == HEARTBEAT.encode()
            and abs(moment - stamp) <= 1  # the exporter floors a float
        )

    def _entry(
        self, event: dict, metadata: dict, body: bytes, header, number: int
    ) -> None:
        report = self.report
        sequence, uid = metadata.get("sequence"), metadata.get("uid")
        if (
            type(sequence) is not int
            or not 1 <= sequence < 2**63
            or not _string(uid)
            or metadata.get("log_name") != LOG_NAME
        ):
            report.add(SYNTAX, "record", number)
            return
        ngari = _ngari(event)
        if ngari is None:
            report.add(SYNTAX, "record", number)
            return
        host = _event_host(event)
        fields = not self._same_host(host)
        raw = event.get("raw_data")
        digest, prev, flag = uid, ngari.get("prev_hash"), _PRESENT
        if "prev_hash" not in ngari:
            flag = _UNCHAINED
        if not isinstance(raw, str):
            report.add(UNCHECKED, "entry", sequence)
        else:
            try:
                entry = _loads(raw.encode("ascii", "replace"))
            except ValueError:
                report.add(SYNTAX, "record", number)
                return
            if not isinstance(entry, dict) or not _string(entry.get("hash")):
                report.add(EDITED, "entry", sequence)
                return
            digest = entry["hash"]
            prev = entry.get("prev_hash")
            flag = _PRESENT if "prev_hash" in entry else _UNCHAINED
            edited = SovereignDataPlane._entry_hash(entry) != digest
            if edited:
                report.add(EDITED, "entry", sequence)
            elif not self._same_event(entry, event, body, header, sequence, host):
                fields = True
            self._logged_checkpoint(entry, sequence, number, edited)
            self._command_line(entry, sequence)
        if fields:
            report.add(FIELDS, "entry", sequence)
        if flag == _UNCHAINED:
            report.add(UNCHAINED, "entry", sequence)
        self._store(sequence, digest, prev, flag)

    def _command_line(self, entry: dict, sequence: int) -> None:
        """Keep what the cut-over rule reads of a line, and no more."""
        named = entry.get("action")
        action = _COMMAND_NAMES.get(named) if isinstance(named, str) else None
        if action is None or sequence in self.commands:
            return
        if len(self.commands) >= COMMAND_LIMIT:
            self.commands_over = True
            return
        mac = entry.get("mac")
        listed = ()
        if action == command_entries.MARKER:
            listed = tuple(sorted(command_entries.listed(entry)))
        self.commands[sequence] = (
            action,
            "mac" in entry,
            mac if isinstance(mac, str) and len(mac) <= MAC_HELD else None,
            listed,
        )

    def _keyless_commands(self) -> None:
        """One finding for each pin, card check, role change or reactivation
        with no MAC that follows, in the log's order, a line of its kind that
        has one or a marker that lists it. An export with neither reads as it
        always did."""
        cut = command_entries.Cut()
        for sequence in sorted(self.commands):
            action, has_mac, mac, listed = self.commands[sequence]
            entry = {"action": action, "details": {"actions": list(listed)}}
            if has_mac:
                entry["mac"] = mac
            if cut.step(entry) == command_entries.KEYLESS:
                self.report.add(KEYLESS_COMMAND, "entry", sequence)
        if self.commands_over:
            self.report.add(COMMAND_OVER)

    def _logged_checkpoint(self, entry: dict, sequence: int, number: int, edited: bool):
        """An audit_checkpoint entry names an entry and its hash, as a claim
        no signature backs. One whose own hash holds is also remembered by
        its number, with what the node writes for it, as the entry that may
        record a signed checkpoint."""
        if entry.get("action") != "audit_checkpoint":
            return
        details = entry.get("details")
        if not isinstance(details, dict):
            self.report.add(CLAIM, "entry", sequence)
            return
        self._claim("checkpoint", details.get("entries"), details.get("tail"), number)
        if edited or len(self.logged) >= CLAIM_LIMIT:
            return
        try:
            when = _time(entry.get("timestamp"))
        except (OcsfError, TypeError):
            return
        self.logged[sequence] = (
            entry.get("actor"),
            entry.get("resource"),
            details,
            when,
            _as_written(entry),
        )

    def records(self, sequence: int, signed: dict) -> bool:
        """Whether the entry numbered `sequence` is what the node writes to
        record the signed checkpoint: written by the system, named for the
        checkpoint's file, holding its entries, tail and node and nothing
        else (in the node's key order) but, in an entry made after the node
        recorded its checkpoint settings, `interval_minutes` and
        `interval_entries` after them, each a whole number from 0 to
        _SETTING_LIMIT, made within RECORD_WINDOW seconds
        after the checkpoint's time, and written in the form and order the
        kernel writes an entry. The check cannot read the MAC, so the mac and
        the key id are free within their formats (32 and 16 bytes in hex),
        and the time within the window."""
        held = self.logged.get(sequence)
        if held is None:
            return False
        actor, resource, details, when, written = held
        wanted = {k: signed[k] for k in ("entries", "tail", "node")}
        at = datetime.strptime(signed["at"], checkpoint.TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
        at = int(at.timestamp() * 1000)
        return (
            written
            and actor == "system"
            and resource == checkpoint.file_name(signed)
            and list(details) in (_RECORD_DETAILS, _RECORD_DETAILS + _RECORD_SETTINGS)
            and {k: details[k] for k in _RECORD_DETAILS} == wanted
            and type(details["entries"]) is int
            and all(
                type(details[k]) is int and 0 <= details[k] <= _SETTING_LIMIT
                for k in _RECORD_SETTINGS
                if k in details
            )
            and at <= when <= at + RECORD_WINDOW * 1000
        )

    def _same_event(
        self, entry: dict, event: dict, body: bytes, header, sequence: int, host
    ) -> bool:
        """Whether the event, byte for byte, and the header around it, are
        what the mapper and the exporter make of this entry, but for the
        kernel version."""
        version = _version(event)
        if version is None:
            return False
        try:
            wanted = to_ocsf(entry, sequence=sequence, hostname=host)
        except OcsfError:
            return False
        wanted["metadata"]["product"]["version"] = version
        if _compact(wanted) != body:
            return False
        if header is None:
            return True
        action = entry["action"]
        msgid = action if _MSGID.fullmatch(action) else "-"
        severity = SEVERITY.get(wanted["severity_id"], 6)
        return (
            header.group(1) == str(FACILITY * 8 + severity).encode()
            and header.group(2) == entry["timestamp"].encode("ascii", "replace")
            and header.group(3) == host.encode("ascii", "replace")
            and header.group(4) == msgid.encode()
        )

    def _store(self, sequence: int, digest: str, prev, flag: int) -> None:
        held = self.entries
        index = held.index(sequence)
        if index < 0:
            self.report.add(REORDERED, "entry", sequence)
            return
        link = bytes.fromhex(prev) if _string(prev) else _UNKNOWN_LINK
        digest_bytes = bytes.fromhex(digest)
        held.room(index)
        if held.flags[index]:
            if held.same(index, digest_bytes, link, flag):
                self.report.duplicates += 1
            else:
                self.report.add(CONFLICT, "entry", sequence)
            return
        if index + 1 < held.top:
            self.report.add(REORDERED, "entry", sequence)
        held.put(index, digest_bytes, link, flag)
        self.report.entries += 1

    # -- after the last record --

    def last(self) -> int:
        """The highest entry number held, or 0."""
        held = self.entries
        return held.base + held.top - 1 if held.base is not None and held.top else 0

    def finish(self) -> None:
        held, report = self.entries, self.report
        if self.claims_over:
            report.add(CLAIM)
        if report.entries:
            report.last = self.last()
            report.first = held.base + _HELD.search(held.flags).start()
            report.tail = held.hash_at(report.last).hex()
            report.partial = held.partial and held.base > 1
            report.host = self.host
            self._gaps()
            self._links()
            self._keyless_commands()
        else:
            report.add(EMPTY)
        self._claims()

    def _gaps(self) -> None:
        held, report = self.entries, self.report
        for run in _ZEROS.finditer(held.flags, 0, held.top):
            report.add(GAP, "range", held.base + run.start(), held.base + run.end() - 1)

    def _links(self) -> None:
        held, report = self.entries, self.report
        for index in range(held.top):
            if held.flags[index] != _PRESENT:
                continue
            at = 32 * index
            prev = held.prevs[at : at + 32]
            if index == 0:
                broken = held.base == 1 and prev != bytes(32)
            else:
                broken = (
                    bool(held.flags[index - 1]) and prev != held.hashes[at - 32 : at]
                )
            if broken:
                report.add(LINK, "entry", held.base + index)

    def _claims(self) -> None:
        """Heartbeats and logged checkpoints each name an entry and its hash.
        None of them is signed: they can show a cut or an edit, not clear
        one."""
        report, last = self.report, self.last()
        for _kind, entries, digest in self.claims:
            if self.entries.partial and report.first and entries < report.first:
                continue  # before the part of the log this file holds
            if entries > last:
                report.add(TRUNCATED, "entry", entries)
            elif self._matches(entries, digest) is not True:
                report.add(CLAIM, "entry", entries)

    def _matches(self, entries: int, digest: str) -> bool | None:
        """Whether the entry numbered `entries` has hash `digest`; None when
        the export does not hold that entry."""
        if entries == 0:
            return digest == GENESIS_HASH
        stored = self.entries.hash_at(entries)
        return None if stored is None else stored.hex() == digest


# -- checkpoints -------------------------------------------------------------


def _node_key(path: str) -> bytes:
    try:
        pem = read_small(path, KEY_LIMIT)
        checkpoint.node_id(pem)
    except (CannotCheck, checkpoint.CheckpointError):
        raise CannotCheck(NODE_KEY) from None
    return pem


def _checkpoint_files(paths: Iterable[str], folder: str | None) -> Iterator:
    """The bytes of each checkpoint file given, None for one that cannot be
    read. A folder is read without following a link, at most
    CHECKPOINT_LIMIT names that begin with `checkpoint-`."""
    for path in paths:
        try:
            yield read_small(path, checkpoint.MAX_BYTES)
        except CannotCheck:
            yield None
    if folder is None:
        return
    try:
        fd = os.open(folder, _DIR_FLAGS)
    except OSError:
        raise CannotCheck(UNREADABLE) from None
    try:
        names = []
        with os.scandir(fd) as scan:
            for item in scan:
                if item.name.startswith("checkpoint-"):
                    names.append(item.name)
                    if len(names) > CHECKPOINT_LIMIT:
                        raise CannotCheck(LIMIT)
        for name in sorted(names):
            try:
                yield read_small(name, checkpoint.MAX_BYTES, dir_fd=fd)
            except CannotCheck:
                yield None
    except OSError:
        raise CannotCheck(UNREADABLE) from None
    finally:
        os.close(fd)


def _check_checkpoints(check: _Check, pem: bytes, files: Iterable) -> None:
    report, node = check.report, checkpoint.node_id(pem)
    last = check.last()
    for data in files:
        report.checkpoints_given += 1
        try:
            record = _loads(data) if data is not None else None
            checkpoint.check_shape(record)
        except (ValueError, checkpoint.CheckpointError):
            report.add(BAD_CHECKPOINT, "checkpoint", report.checkpoints_given)
            continue
        number = report.checkpoints_given
        if record["node"] != node:
            report.add(WRONG_NODE, "checkpoint", number)
            continue
        try:
            checkpoint.verify(record, pem)
        except checkpoint.CheckpointError:
            report.add(BAD_SIGNATURE, "checkpoint", number)
            continue
        entries, tail = record["entries"], record["tail"]
        if entries == 0:
            # The start of the log: a checkpoint of nothing covers no entry.
            if tail != GENESIS_HASH:
                report.add(TAIL_MISMATCH, "entry", entries)
        elif entries > last:
            report.add(TRUNCATED, "entry", entries)
        else:
            matched = check._matches(entries, tail)
            if matched is None:
                report.add(NOT_COVERED, "entry", entries)
            elif not matched:
                report.add(TAIL_MISMATCH, "entry", entries)
            else:
                report.checkpoints_matched += 1
                report.checkpoint_at = max(report.checkpoint_at, entries)
                # The entry that records the checkpoint follows it in the log.
                reach = entries + check.records(entries + 1, record)
                report.covered_to = max(report.covered_to, reach)


# -- the whole check ---------------------------------------------------------


def verify_export(
    path: str,
    *,
    node_key: str | None = None,
    checkpoints: Iterable[str] = (),
    checkpoint_dir: str | None = None,
    partial: bool = False,
    require_checkpoint: bool = False,
    no_anchor: bool = False,
    hostname: str | None = None,
) -> Report:
    """Check the export in the file at path; a Report, or CannotCheck."""
    checkpoints = list(checkpoints)
    given = bool(checkpoints or checkpoint_dir)
    # A checkpoint is never taken on its own word, a key with nothing to
    # check is a mistake, and a links-only check takes no anchor.
    if (
        given != (node_key is not None)
        or (require_checkpoint and not given)
        or (no_anchor and given)
        or (hostname is not None and not HOSTNAME.fullmatch(hostname))
    ):
        raise CannotCheck(USAGE)
    pem = _node_key(node_key) if node_key is not None else None
    report = Report(links_only=no_anchor)
    check = _Check(report, partial, hostname)
    fd = open_regular(path)
    try:
        records = _Records(fd, report)
        for data in records:
            check.record(data, records.mode, records.number)
    finally:
        os.close(fd)
    check.finish()
    if pem is not None:
        _check_checkpoints(check, pem, _checkpoint_files(checkpoints, checkpoint_dir))
    report.anchored = bool(report.entries and report.covered_to >= report.last)
    if require_checkpoint and not report.anchored:
        report.add(NO_CHECKPOINT)
    return report


def _headline(report: Report) -> str:
    if report.counts:
        return "findings"
    if report.links_only:
        return "verified, links only"
    return "verified" if report.anchored else "verified, not anchored"


def render(report: Report) -> list[str]:
    """The lines of a report: fixed words, numbers, a host name RFC 1123
    writes and hashes only."""
    lines = [f"audit verify-export: {_headline(report)}"]
    lines.append(f"records: {report.records}")
    if report.first is not None:
        lines.append(
            f"entries: {report.entries} held, numbers {report.first} to {report.last}"
        )
        lines.append(f"tail: {report.tail}")
        lines.append(f"host: {report.host or 'none'}")
        if report.partial:
            lines.append(f"partial: the link into entry {report.first} is not checked")
    lines.append(f"duplicates: {report.duplicates}")
    lines.append(f"heartbeats: {report.heartbeats}")
    if report.checkpoints_matched:
        lines.append(
            f"anchor: {report.checkpoints_matched} signed checkpoint(s) match, "
            f"the latest at entry {report.checkpoint_at}"
        )
        if report.last > report.covered_to:
            start = report.covered_to + 1
            lines.append(f"not anchored: entries {start} to {report.last}")
    elif report.links_only:
        lines.append("anchor: none asked for; links only")
    else:
        lines.append("anchor: none; the tail is not tied to the node")
    for word, where, a, b in report.details:
        if where == "range":
            lines.append(f"finding {word}: entries {a} to {b}")
        elif where:
            lines.append(f"finding {word}: {where} {a}")
        else:
            lines.append(f"finding {word}")
    shown = len(report.details)
    total = sum(report.counts.values())
    if total > shown:
        lines.append(f"finding lines not shown: {total - shown}")
    if report.counts:
        order = [w for w in FINDINGS if w in report.counts]
        lines.append("findings: " + ", ".join(f"{w} {report.counts[w]}" for w in order))
    return lines


def _discard(out) -> None:
    """Drop what a failed report left in a buffered stdout. The interpreter
    flushes it again when it exits, and a flush that fails turns the status
    into 120 and prints a message, so the descriptor is pointed at the null
    device first, or, where that cannot be opened, the stream is closed.
    The command is the end of the process: nothing restores the descriptor,
    and a caller that goes on using standard output should pass its own."""
    if out is not sys.stdout:
        return
    try:
        null = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        with contextlib.suppress(OSError, ValueError):
            out.close()
        return
    try:
        os.dup2(null, out.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        os.close(null)


def refuse(err, reason: str) -> int:
    """Say why the check cannot run, if the error stream can be written (it
    can be closed, or absent), and return 2."""
    if err is not None:
        with contextlib.suppress(OSError, ValueError):
            print(f"audit verify-export: cannot check: {reason}", file=err)
    return 2


def run(path: str, out, err, **options) -> int:
    """The command: 0 verified and anchored, 1 findings, 2 cannot check, 3
    consistent and not anchored. 0 also for a links-only check. A closed or
    absent output, or an interrupt, is a refusal too, never a traceback."""
    try:
        report = verify_export(path, **options)
    except CannotCheck as exc:
        return refuse(err, exc.reason)
    except KeyboardInterrupt:
        return refuse(err, INTERRUPTED)
    except Exception:  # noqa: BLE001 - any other error is a refusal, never a pass
        return refuse(err, INTERNAL)
    if out is None:
        return refuse(err, OUTPUT)
    try:
        for line in render(report):
            print(line, file=out)
        out.flush()
    except (OSError, ValueError):
        _discard(out)
        return refuse(err, OUTPUT)
    except KeyboardInterrupt:
        _discard(out)
        return refuse(err, INTERRUPTED)
    return report.status
