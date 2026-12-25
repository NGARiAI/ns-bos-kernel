"""A paged, filtered reader of the audit log for the console.

A page holds at most PAGE_MAX entries and at most REPLY_BYTES of JSON, and a
call stops reading once it has read SCAN_BYTES of the log, so it reads about
that much and the line it ends on, on a log of any size; a line over LINE_MAX
is read to its end in pieces and withheld. The log's shared lock is held only to find the end of the
last whole entry (_snapshot); the page is read up to that end with no lock
held, as the other readers do, so an append waits for no page. A tail a crash
cut short is not read.

Each entry is returned with its stored fields only (timestamp, action, actor,
resource, details, hash, prev_hash and the key id), never its MAC, and its
details are scrubbed: a field named for a PIN, a secret, a code, a token or a
cookie, and a string that is PEM or looks like a Fernet key, is withheld.
"""

import collections
import fcntl
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

PAGE_MAX = 200
PAGE_DEFAULT = 50
SCAN_BYTES = 8 * 1024 * 1024
REPLY_BYTES = 512 * 1024
LINE_MAX = 256 * 1024
FIELDS = ("timestamp", "action", "actor", "resource", "details", "hash", "prev_hash")
TAIL = "end"
WITHHELD = "[withheld]"
_TEXT = re.compile(r"[A-Za-z0-9_.:@/-]{1,128}", re.ASCII)
_CURSOR = re.compile(r"[0-9]{1,15}", re.ASCII)
_SECRET_WORDS = frozenset(
    {
        "pin", "pins", "password", "passwords", "passphrase", "secret", "secrets",
        "cookie", "csrf", "token", "tokens", "seed", "private", "privkey",
        "material", "code", "mac",
    }
)  # fmt: skip
_FERNET = re.compile(r"[A-Za-z0-9_-]{43}=", re.ASCII)
MAX_DEPTH = 8


class ReaderError(Exception):
    """A request the reader does not take: a cursor that is not an offset of
    a line, a limit out of range, a filter that is not valid."""


def _secret_name(name) -> bool:
    return any(
        part in _SECRET_WORDS for part in re.split(r"[^a-z0-9]+", str(name).lower())
    )


def _secret_text(value: str) -> bool:
    return (
        "-----BEGIN" in value
        or "PRIVATE KEY" in value
        or bool(_FERNET.fullmatch(value))
    )


def scrub(value, depth: int = 0):
    """value with every secret-looking field and string replaced by WITHHELD,
    and nesting beyond MAX_DEPTH withheld."""
    if depth > MAX_DEPTH:
        return WITHHELD
    if isinstance(value, dict):
        return {
            k: WITHHELD if _secret_name(k) else scrub(v, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [scrub(v, depth + 1) for v in value]
    if isinstance(value, str) and _secret_text(value):
        return WITHHELD
    return value


def _moment(text, what: str) -> datetime | None:
    if text is None:
        return None
    if not isinstance(text, str) or len(text) > 40:
        raise ReaderError(what)
    if text[-1:] in ("Z", "z"):
        # datetime.fromisoformat reads a trailing Z only from Python 3.11. A
        # single Z or z after a digit is spelled as +00:00 so it reads as UTC
        # on every supported Python; any other Z is refused.
        if text[-2:-1] not in tuple("0123456789"):
            raise ReaderError(what)
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ReaderError(what) from None
    if moment.tzinfo is None:
        raise ReaderError(what)
    try:
        return moment.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        # An offset can move a time at the edge of the calendar outside it.
        raise ReaderError(what) from None


def _filter(value, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _TEXT.fullmatch(value):
        raise ReaderError(what)
    return value


def _line(f) -> tuple[bytes | None, int]:
    """(the next line, bytes consumed), the line None when it is over
    LINE_MAX: its remainder is read and dropped."""
    limit = LINE_MAX
    data = f.readline(limit + 1)
    used = len(data)
    if used <= limit or data.endswith(b"\n"):
        return data, used
    while True:
        rest = f.readline(65536)
        used += len(rest)
        if not rest or rest.endswith(b"\n"):
            return None, used


def _shape(offset: int, entry: dict) -> dict:
    shaped = {"offset": offset}
    for name in FIELDS:
        if name in entry:
            shaped[name] = entry[name]
    if "key" in entry:
        shaped["key"] = entry["key"]
    shaped["details"] = scrub(shaped.get("details", {}))
    return shaped


# The one form the kernel writes an entry time in, and the Z form of it: the
# same text parses alike on every supported Python (3.11 first read more).
_ENTRY_TIME = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3}|\.\d{6})?(Z|[+-]\d\d:\d\d)?",
    re.ASCII,
)


def _entry_time(text: str) -> datetime:
    """An entry's time in UTC. A Z reads as UTC on every supported Python and a
    time with no zone is taken as UTC; any other form is a ValueError."""
    if not isinstance(text, str) or not _ENTRY_TIME.fullmatch(text):
        raise ValueError("not an entry time")
    if text[-1] == "Z":
        text = text[:-1] + "+00:00"
    moment = datetime.fromisoformat(text)
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


class _Wanted:
    def __init__(self, action, actor, since, until):
        self.action, self.actor, self.since, self.until = action, actor, since, until

    def matches(self, entry: dict) -> bool:
        if self.action is not None and entry.get("action") != self.action:
            return False
        if self.actor is not None and entry.get("actor") != self.actor:
            return False
        if self.since is None and self.until is None:
            return True
        try:
            when = _entry_time(entry["timestamp"]).astimezone(timezone.utc)
        except (KeyError, ValueError, TypeError, OverflowError):
            return False
        return (self.since is None or when >= self.since) and (
            self.until is None or when <= self.until
        )


def _match(offset: int, line: bytes | None, wanted: _Wanted):
    """What one line is for a page: a finished item for a line that is too long
    or is not an entry (the reader hides nothing), (offset, entry) for an entry
    the filters take, or None for one they leave out. Nothing is shaped or
    checked here."""
    if line is None:
        return {"offset": offset, "withheld": "line too long"}
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        entry = None
    if not isinstance(entry, dict) or not isinstance(entry.get("hash"), str):
        return {"offset": offset, "withheld": "not an entry"}
    if not wanted.matches(entry):
        return None
    return offset, entry


def _finish(found, mac_key=None) -> dict:
    """The item for what _match gave: a finished item as it is, an entry
    shaped, with its MAC looked at."""
    if isinstance(found, dict):
        return found
    offset, entry = found
    from . import KEYLESS_ACTIONS, entry_mac_checks

    shaped = _shape(offset, entry)
    keyed = "mac" in entry
    # Whether the entry's own MAC checks under the kernel's key; the chain is
    # not checked here, so this is no verification of the log.
    shaped["keyed"] = keyed
    shaped["verified"] = bool(
        keyed and mac_key is not None and entry_mac_checks(mac_key, entry)
    )
    shaped["keyless_unlisted"] = (
        not keyed and entry.get("action") not in KEYLESS_ACTIONS
    )
    if len(json.dumps(shaped)) > REPLY_BYTES // 4:
        return {"offset": offset, "withheld": "too large"}
    return shaped


class ReaderBusy(ReaderError):
    """Another page is being read: one scan of the log runs at a time."""


_SCAN = threading.Lock()


def _snapshot(log: Path):
    """(the log open, the offset just after its last whole entry, whether bytes
    that are not an entry follow it). The shared lock is held only to find
    that, so no append waits for what is read after: the log is append-only,
    and the descriptor is the one that found the end."""
    from . import _WS, _last_entry

    f = open(log, "rb")  # noqa: SIM115 - the caller closes it
    try:
        fcntl.flock(f, fcntl.LOCK_SH)
        try:
            end = _last_entry(f)[0]
            size = f.seek(0, os.SEEK_END)
            f.seek(end)
            trailing = bool(f.read(min(size - end, 4096)).strip(_WS)) or (
                size - end > 4096
            )
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
    except BaseException:
        f.close()
        raise
    return f, end, trailing


def page(
    log: Path,
    cursor=None,
    limit=PAGE_DEFAULT,
    action=None,
    actor=None,
    since=None,
    until=None,
    mac_key=None,
) -> dict:
    """One page. `cursor` is None for the start of the log, the `next_cursor`
    of an earlier page, or TAIL for the newest entries that match within the
    last SCAN_BYTES. The result holds `entries` (oldest first), `next_cursor`
    (None at the end of the log), `scanned` bytes and the log's `size` up to
    its last whole entry. ReaderError for anything the call may not do."""
    from . import _WS  # the package imports this module's users

    if type(limit) is not int or not 1 <= limit <= PAGE_MAX:
        raise ReaderError("limit")
    wanted = _Wanted(
        _filter(action, "action"),
        _filter(actor, "actor"),
        _moment(since, "since"),
        _moment(until, "until"),
    )
    if (
        cursor is not None
        and cursor != TAIL
        and not (isinstance(cursor, str) and _CURSOR.fullmatch(cursor))
    ):
        raise ReaderError("cursor")
    log = Path(log)
    if not log.exists():
        return {"entries": [], "next_cursor": None, "scanned": 0, "size": 0}
    if not _SCAN.acquire(blocking=False):
        raise ReaderBusy("busy")
    try:
        f, end, _trailing = _snapshot(log)
        with f:
            if cursor == TAIL:
                return _tail(f, end, limit, wanted, _WS, mac_key)
            offset = int(cursor) if cursor else 0
            if offset > end or (offset and not _after_newline(f, offset)):
                raise ReaderError("cursor")
            f.seek(offset)
            entries, sent, scanned = [], 0, 0
            while offset < end and len(entries) < limit and scanned < SCAN_BYTES:
                at = offset
                line, used = _line(f)
                offset += used
                scanned += used
                if line is not None and not line.strip(_WS):
                    continue
                found = _match(at, line, wanted)
                if found is None:
                    continue
                item = _finish(found, mac_key)
                size = len(json.dumps(item))
                if entries and sent + size > REPLY_BYTES:
                    offset = at  # the next page starts with this entry
                    break
                entries.append(item)
                sent += size
            return {
                "entries": entries,
                "next_cursor": str(offset) if offset < end else None,
                "scanned": scanned,
                "size": end,
            }
    finally:
        _SCAN.release()


def _after_newline(f, offset: int) -> bool:
    f.seek(offset - 1)
    return f.read(1) == b"\n"


def _tail(f, end: int, limit: int, wanted: _Wanted, ws: bytes, mac_key=None) -> dict:
    start = max(0, end - SCAN_BYTES)
    f.seek(start)
    if start:
        _, used = _line(f)  # the line the window starts inside is not whole
        start += used
    offset, found = start, collections.deque(maxlen=limit)
    while offset < end:
        at = offset
        line, used = _line(f)
        offset += used
        if line is not None and not line.strip(ws):
            continue
        item = _match(at, line, wanted)
        if item is not None:
            found.append(item)
    chosen, sent = [], 0
    for kept in reversed(found):
        item = _finish(kept, mac_key)
        size = len(json.dumps(item))
        if len(chosen) >= limit or (chosen and sent + size > REPLY_BYTES):
            break
        chosen.append(item)
        sent += size
    return {
        "entries": chosen[::-1],
        "next_cursor": None,
        "scanned": end - start,
        "size": end,
    }


def verify(log: Path, mac_key) -> tuple[str | None, str | None, str | None, int]:
    """Check the chain of the log as it stands, and give (the first problem or
    None, the hash of the first entry, the hash of the last, the number of
    entries). The log is append-only, so the bytes up to the end of its last
    whole entry are read with no lock held, through the descriptor that found
    that end; the shared lock is held for the moment that takes, so an append
    never waits for the check. Bytes after the last whole entry that are not
    an entry are a problem, as `audit verify` finds them. It checks each
    entry's hash, the chain and each MAC, and no anchor or checkpoint."""
    from . import (
        _WS,
        _anchored_chain,
        _check_entries,
        _unattested,
    )

    log = Path(log)
    if not log.exists():
        return None, None, None, 0
    f, end, trailing = _snapshot(log)
    with f:
        chain = _anchored_chain(None)
        first = []

        def lines():
            f.seek(0)
            offset = 0
            for line in f:
                if offset >= end:
                    return
                offset += len(line)
                if not first and line.strip(_WS):
                    try:
                        first.append(json.loads(line)["hash"])
                    except (ValueError, KeyError, TypeError, RecursionError):
                        first.append(None)
                yield line

        reason = _check_entries(lines(), chain, mac_key) or _unattested(chain, mac_key)
    if reason is None and trailing:
        reason = "unreadable entry"
    return (
        reason,
        first[0] if first else None,
        chain.prev if chain.count else None,
        chain.count,
    )


def entry_hashes_at(log: Path, numbers) -> dict[int, str | None]:
    """The hash of each entry whose number (the first is 1) is in `numbers`,
    in one pass over the log, read to the end it has when the read starts
    with no lock held. A number past the last entry is left out of the
    result; an entry that is too long to read, or has no hash, gives None."""
    wanted = {n for n in numbers if n >= 1}
    log = Path(log)
    found: dict[int, str | None] = {}
    if not wanted or not log.exists():
        return found
    last = max(wanted)
    f, end, _trailing = _snapshot(log)
    count, offset = 0, 0
    with f:
        f.seek(0)
        while offset < end and count < last:
            line, used = _line(f)
            if not used:
                break
            offset += used
            if line is not None and not line.strip():
                continue
            count += 1
            if count not in wanted:
                continue
            try:
                value = json.loads(line)["hash"] if line is not None else None
            except (ValueError, KeyError, TypeError, RecursionError):
                value = None
            found[count] = value if isinstance(value, str) else None
    return found


def entry_at(log: Path, number: int) -> dict | None:
    """Entry number `number` (the first is 1) of the log as it was written, or
    None when the log has fewer entries or that one cannot be read. The log is
    read to the end it has when the read starts, with no lock held."""
    log = Path(log)
    if number < 1 or not log.exists():
        return None
    f, end, _trailing = _snapshot(log)
    count, offset = 0, 0
    with f:
        f.seek(0)
        while offset < end and count < number:
            line, used = _line(f)
            if not used:
                break
            offset += used
            if line is not None and not line.strip():
                continue
            count += 1
            if count == number:
                try:
                    entry = json.loads(line) if line is not None else None
                except (ValueError, RecursionError):
                    return None
                return entry if isinstance(entry, dict) else None
    return None


def entry_hash_at(log: Path, number: int) -> str | None:
    """The hash of entry number `number`, or None when the log has fewer
    entries or that entry cannot be read."""
    return entry_hashes_at(log, [number]).get(number)


def has_checkpoint_entry(log: Path) -> bool:
    """Whether the log holds an audit_checkpoint entry, read to the end it has
    when the read starts, with no lock held."""
    log = Path(log)
    if not log.exists():
        return False
    f, end, _trailing = _snapshot(log)
    offset = 0
    with f:
        f.seek(0)
        while offset < end:
            line, used = _line(f)
            if not used:
                break
            offset += used
            if line is not None and b'"action": "audit_checkpoint"' in line[:200]:
                return True
    return False


def last_set_aside(log: Path, start: int = 0) -> tuple[int, dict | None]:
    """(the offset the read ended at, the last audit_checkpoints_set_aside
    entry found from offset `start`, or None). The log is read to the end it
    has when the read starts, with no lock held. A start past that end reads
    from the beginning."""
    log = Path(log)
    if not log.exists():
        return 0, None
    f, end, _trailing = _snapshot(log)
    found = None
    with f:
        offset = start if 0 <= start <= end else 0
        f.seek(offset)
        while offset < end:
            line, used = _line(f)
            if not used:
                break
            offset += used
            if (
                line is not None
                and b'"action": "audit_checkpoints_set_aside"' in line[:200]
            ):
                try:
                    entry = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(entry, dict):
                    found = entry
    return end, found


def set_aside_note(entry: dict | None) -> dict | None:
    """{at, actor, count} for an audit_checkpoints_set_aside entry, else None."""
    if entry is None:
        return None
    details = entry.get("details")
    count = details.get("count") if isinstance(details, dict) else None
    return {
        "at": entry.get("timestamp"),
        "actor": entry.get("actor"),
        "count": count if type(count) is int else None,
    }


def recorded_interval(log: Path, record: dict, mac_key) -> tuple[int, int] | None:
    """The checkpoint settings, (minutes, entries), that the kernel recorded in
    the entry that follows the `record` checkpoint's entries, when that entry
    is the checkpoint's own (the same file name, count, tail and node), carries
    a MAC that checks under mac_key, and holds both settings as whole numbers;
    otherwise None, as for an entry made before they were recorded."""
    from . import entry_mac_checks

    entry = entry_at(log, record["entries"] + 1)
    if entry is None or not entry_mac_checks(mac_key, entry):
        return None
    details = entry.get("details")
    if (
        entry.get("action") != "audit_checkpoint"
        or entry.get("resource") != record.get("file", "")[: -len(".json")] + ".json"
        or not isinstance(details, dict)
        or any(details.get(k) != record[k] for k in ("entries", "tail", "node"))
    ):
        return None
    minutes, count = details.get("interval_minutes"), details.get("interval_entries")
    if any(type(v) is not int or v < 0 for v in (minutes, count)):
        return None
    return minutes, count
