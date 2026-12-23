"""The meter of the local AI gateway (docs/GATEWAY.md, Budgets and rate
limits): what each agent sends through the gateway, counted in tokens and in
requests, with the two limits a version 2 manifest can give an agent and a
model: `tokens_per_day` and `requests_per_minute`.

A request is counted in two steps. Before the engine is contacted the meter
reserves tokens against the day's budget: the output tokens the request may
ask for, its prompt at one token a byte of the body that will be sent, and a
fixed allowance for the request and for each message (the engine's template
and system prompt add tokens that are not in the body). The reservation is
written to disk before the request goes on. When the request ends it is
settled: to the engine's reported tokens when the request finished and the
engine reported both counts, never below the tokens its bytes imply
(FLOOR_BYTES_PER_TOKEN) and never above the reservation; and to the full
reservation in every other case, because a request that did not finish may
have used all of it. So a request is charged at most what it reserved, and
requests that ask together are admitted only while their reservations fit the
budget. The engine's own use is not capped by the meter. Nothing that was
reserved is given back except for a request that never left the gateway.

The counts live in `sovereign/gateway/usage.json`, replaced whole through a
synced temporary file and a rename, so a stop at any step leaves the file
before or after a change and never between. Each change takes the next
sequence number. The audit entries of a request carry the file's epoch,
sequence number and the SHA-256 of its counts, so that a file put back from
earlier, or from another machine, is found at the next start; the meter then
rebuilds the day's counts from the audit log, as far as the log holds them. A
file that is ahead of the log, as a kill between the file and its entry leaves
it, is kept at the greater of its counts and the log's. A file when the log
holds no meter entry at all is kept at its counts of the day and recorded, so a lost or replaced log does not give the day's budget
again.

The period is one UTC day. The clock is read at the start and then followed on
the monotonic clock, so a step of the wall clock changes no period; the
latest time seen is kept in the file, and a start with the clock behind it by
up to a day stays on the later day, as far as the audit log shows that time:
the entries carry the meter's own time (`at`) and day (`day`), and the file's
time is believed up to HIGH_SLACK past the greatest `at` the log holds for its
epoch. The wall clock the entries are stamped with plays no part. A clock further behind, or before
CLOCK_FLOOR, is refused (`clock`). The rate limit is a fixed window of
RATE_WINDOW seconds on the monotonic clock, kept in memory.

A lock on `sovereign/gateway/usage.lock` is held for the life of the meter,
so two meters of a store are never both built, in one process or in two. A
meter that has been closed writes nothing. One lock in the process guards the
counts and the file. It is never held while the audit log, the engine or a
client is touched.
"""

import contextlib
import copy
import errno
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import secrets
import stat
import struct
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from data_plane import (
    SovereignDataPlane,
    _entry_lines,
    _parse_entry,
    _reading,
    _replace_file,
)
from data_plane.agent_manifest import agent_name_problem
from data_plane.keys import make_private_dir
from data_plane.redact import redact
from model_names import name_problem as model_name_problem

logger = logging.getLogger("ns_bos_kernel")

GATEWAY_DIR = "gateway"
USAGE_FILE = "usage.json"
LOCK_FILE = "usage.lock"
USAGE_VERSION = 1
AUDIT_LOG = ("audit", "sovereign_audit.log")

# A reservation takes a token to be one byte of the body sent, which is the
# most a byte-level tokenizer can make of it, and adds REQUEST_ALLOWANCE
# tokens for the request and MESSAGE_ALLOWANCE for each message: an allowance
# for the chat template and for a system prompt the engine holds, which are
# not in the body. An engine that adds more than the allowance can use more
# tokens than the request was charged. The tokens a text implies are counted
# as the least it cost at one token for each FLOOR_BYTES_PER_TOKEN bytes.
BYTES_PER_TOKEN = 1
REQUEST_ALLOWANCE = 512
MESSAGE_ALLOWANCE = 32
FLOOR_BYTES_PER_TOKEN = 8
RATE_WINDOW = 60.0  # seconds of a rate window
DAY_SECONDS = 86400
# A start with the wall clock behind the latest time seen by at most this
# many seconds keeps the later time; further behind is refused. So is a
# clock before CLOCK_FLOOR (2026-01-01 UTC): a board with no clock that has
# not been set yet starts at 1970.
MAX_BACK = DAY_SECONDS
# The times a request looks again at the day it is on, when a midnight passes
# between the counting of a day and the lock.
ENTRIES = 3
# The longest a request waits for the day to be counted from the log (by the
# request that is reading it), and how long the failure of a reading is held
# against the requests that come after it, which are then refused at once and
# do not read the log one after another.
SCAN_WAIT = 120.0
FAILURE_MEMORY = 5.0
CLOCK_FLOOR = 1767225600
# The latest time a file names is believed no further than this many seconds
# past the greatest time (`at`) the audit log's meter entries carry for the
# file's epoch, and with none not past the clock: a file edited to name a later
# time moves the day by no more.
HIGH_SLACK = 300

FILE_LIMIT = 4 * 1024 * 1024  # usage.json
MAX_AGENTS = 4096
MAX_MODELS = 256
COUNT_LIMIT = 2**53
# A sequence number this near the most a file may hold is not an honest one:
# the next changes would pass it.
SEQ_LIMIT = COUNT_LIMIT - 1024
LOG_MAX_BYTES = 1024**3  # an audit log larger than this is not read
LOG_LINE_BYTES = 1024 * 1024

REQUEST = "gateway_request"
CALL = "gateway_call"
REBUILT = "gateway_meter_rebuilt"
_NEEDLES = (b'"gateway_request"', b'"gateway_call"', b'"gateway_meter_rebuilt"')
# The lock of a store is an open file description lock (Linux 3.15), which
# belongs to one open file: a second meter of a store is refused whether it is
# made in this process or in another, and closing it does not release the
# first one's lock. fcntl has the command from Python 3.9; 37 is its number
# on Linux.
OFD_SETLK = getattr(
    fcntl, "F_OFD_SETLK", 37 if sys.platform.startswith("linux") else None
)

# Why a request is refused by the meter: the reasons the proxy counts.
RATE = "rate"
BUDGET = "budget"
METER_FAILED = "meter failed"
TOO_BIG = "over budget"  # a request that reserves more than the whole budget
NAME = "name"  # an agent or model name the audit log would mask
# Why the counts were rebuilt from the audit log at a start.
MISSING = "file missing"
OLDER = "older"
FOREIGN = "foreign"
EDITED = "edited"
AHEAD = "ahead"
NOT_IN_LOG = "not in the log"
REPLAY_REASONS = (MISSING, OLDER, FOREIGN, EDITED, AHEAD, NOT_IN_LOG)

_EPOCH = re.compile(r"[a-f][0-9a-f]{15}", re.ASCII)
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

# A clock no setting of the wall clock moves, which on Linux also goes on
# while the machine is suspended.
_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


def _monotonic() -> float:
    return time.clock_gettime(_CLOCK)


class MeterError(Exception):
    """The meter cannot be used. `reason` is a fixed phrase: `store
    unusable`, `log unreadable` or `clock`."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Refused(Exception):
    """A request the meter does not admit: `reason` is `rate`, `budget`,
    `over budget`, `name` or `meter failed`, and `retry_after` the seconds a
    caller is told to wait (only for `rate` and `budget`)."""

    def __init__(self, reason: str, retry_after: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


@dataclass(frozen=True)
class Reservation:
    """What a request holds against its agent's day: `tokens` reserved, the
    agent and model, and the day it was made on."""

    agent: str
    model: str
    day: str
    tokens: int


def new_token() -> str:
    """16 hex digits, the first a letter: an identifier no pattern of the
    audit log's redaction can take for a number."""
    return secrets.choice("abcdef") + secrets.token_hex(8)[:15]


def reserve_tokens(max_tokens: int, prompt_bytes: int, messages: int = 1) -> int:
    """The tokens a request reserves: those it may ask for, its prompt at
    BYTES_PER_TOKEN bytes a token (rounded up), REQUEST_ALLOWANCE and
    MESSAGE_ALLOWANCE for each of its messages."""
    return (
        max_tokens
        + -(-prompt_bytes // BYTES_PER_TOKEN)
        + REQUEST_ALLOWANCE
        + MESSAGE_ALLOWANCE * messages
    )


def floor_tokens(bytes_in: int, bytes_out: int) -> int:
    """The least tokens the bytes of a request and of its text imply, at
    FLOOR_BYTES_PER_TOKEN bytes a token, rounded up."""
    return -(-bytes_in // FLOOR_BYTES_PER_TOKEN) + -(
        -bytes_out // FLOOR_BYTES_PER_TOKEN
    )


def charge_for(
    reserved: int, finished: bool, prompt, output, bytes_in: int, bytes_out: int
) -> int:
    """The tokens a request is charged at its end. A request that finished
    and for which the engine reported both counts is charged those counts,
    and no less than floor_tokens says, and no more than it reserved; every
    other request is charged its whole reservation."""
    if not finished or type(prompt) is not int or type(output) is not int:
        return reserved
    return min(max(prompt + output, floor_tokens(bytes_in, bytes_out)), reserved)


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def state_of(agents: dict) -> str:
    """The SHA-256 of the counts, as hex: what the audit entries carry."""
    return hashlib.sha256(_canonical(agents)).hexdigest()


def day_of(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d")


# -- the file ----------------------------------------------------------------------


def _count(value) -> bool:
    return type(value) is int and 0 <= value < COUNT_LIMIT


def _agent(value) -> bool:
    """Whether value is a name an agent can have, and one the audit log does
    not mask."""
    return agent_name_problem(value) is None


def _model(value) -> bool:
    return model_name_problem(value) is None and redact(value) == value


def _counts(value, allowed: set) -> bool:
    return (
        isinstance(value, dict)
        and set(value) == allowed
        and all(_count(value[key]) for key in ("tokens", "requests"))
    )


def _well_formed(held) -> bool:
    if (
        not isinstance(held, dict)
        or set(held) != {"version", "epoch", "seq", "high", "pending", "agents"}
        or type(held["version"]) is not int
        or held["version"] != USAGE_VERSION
        or not isinstance(held["epoch"], str)
        or not _EPOCH.fullmatch(held["epoch"])
        or not _count(held["seq"])
        or not (held["pending"] is None or held["pending"] in REPLAY_REASONS)
        or type(held["high"]) not in (int, float)
        or not 0 <= held["high"] < 2**40
        or not isinstance(held["agents"], dict)
        or len(held["agents"]) > MAX_AGENTS
    ):
        return False
    for name, rec in held["agents"].items():
        if (
            not _agent(name)
            or not _counts(rec, {"day", "tokens", "requests", "models"})
            or not isinstance(rec["day"], str)
            or not _DAY.fullmatch(rec["day"])
            or not isinstance(rec["models"], dict)
            or len(rec["models"]) > MAX_MODELS
        ):
            return False
        for model, counts in rec["models"].items():
            if not _model(model) or not _counts(counts, {"tokens", "requests"}):
                return False
    return True


def _pairs(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a key twice")
        found[key] = value
    return found


def _parse(data: bytes) -> dict:
    """The record in the bytes of usage.json, or MeterError."""
    try:
        held = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, RecursionError):
        raise MeterError("store unusable") from None
    if not _well_formed(held):
        raise MeterError("store unusable")
    return held


def _owned_dir(path: Path) -> int:
    """An open descriptor for the directory, which must be a directory, not
    a link, owned by this user and open to no one else. FileNotFoundError
    when it is missing; OSError for anything else wrong."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        os.close(fd)
        raise OSError(errno.EACCES, "the directory is not private")
    return fd


def read_store(store: Path) -> dict | None:
    """The record in sovereign/gateway/usage.json, or None when there is
    none. MeterError("store unusable") for a file that is not a regular file
    of this user with no access for others, for a directory that is not
    private, a link anywhere in the last two steps, a file over FILE_LIMIT
    and one that is not a record of the form below."""
    directory = Path(store) / GATEWAY_DIR
    try:
        dir_fd = _owned_dir(directory)
    except FileNotFoundError:
        return None
    except OSError:
        raise MeterError("store unusable") from None
    try:
        try:
            fd = os.open(USAGE_FILE, _READ_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise MeterError("store unusable") from None
    finally:
        os.close(dir_fd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise MeterError("store unusable")
        data = os.read(fd, FILE_LIMIT + 1)
    except OSError:
        raise MeterError("store unusable") from None
    finally:
        os.close(fd)
    if len(data) > FILE_LIMIT:
        raise MeterError("store unusable")
    return _parse(data)


# -- the audit log -------------------------------------------------------------------


class _Found:
    """What the audit log holds of the meter: the epoch of the last entry
    that names one, for each epoch the highest sequence number and the state
    at it, the greatest meter time (`at`) of each epoch, and, for some days,
    each request's reservation and charge."""

    def __init__(self, days: frozenset[str]):
        self.days = days
        self.latest: dict[str, float] = {}
        self.last_epoch: str | None = None
        self.top: dict[str, tuple[int, str]] = {}
        self.requests: dict[str, tuple[str, str, int, str]] = {}
        self.charged: dict[str, int] = {}

    def note(self, details: dict) -> None:
        epoch, seq, state = (details.get(k) for k in ("epoch", "seq", "state"))
        if (
            isinstance(epoch, str)
            and _EPOCH.fullmatch(epoch)
            and _count(seq)
            and isinstance(state, str)
            and _SHA.fullmatch(state)
        ):
            self.last_epoch = epoch
            if epoch not in self.top or seq >= self.top[epoch][0]:
                self.top[epoch] = (seq, state)
            at = details.get("at")
            if type(at) in (int, float) and 0 <= at < 2**40:
                self.latest[epoch] = max(self.latest.get(epoch, 0.0), at)


def scan_log(store: Path, days=None) -> _Found:
    """The meter's facts in the audit log under store: read once, under the
    log's shared lock, only the lines that name a request, a call or a
    rebuild. With days (a UTC date, or several), the requests of those days
    (by the day each entry names, the meter's day, and not by the time it was
    stamped) and what each was charged are kept too. MeterError("log unreadable") for a log over LOG_MAX_BYTES or a line
    over LOG_LINE_BYTES, or for a line that names a request, a call or a rebuild
    and is not an entry, or is one whose hash is not its own (a torn tail after
    the last entry is not read). No log is no facts."""
    log = Path(store).joinpath(*AUDIT_LOG)
    if isinstance(days, str):
        days = (days,)
    found = _Found(frozenset(days or ()))
    try:
        try:
            info = log.stat()
        except FileNotFoundError:
            return found
        if not stat.S_ISREG(info.st_mode) or info.st_size > LOG_MAX_BYTES:
            raise MeterError("log unreadable")
        with _reading(log) as f:
            for line in _entry_lines(f):
                if len(line) > LOG_LINE_BYTES:
                    raise MeterError("log unreadable")
                if not any(needle in line for needle in _NEEDLES):
                    continue
                entry = _parse_entry(line)
                # _entry_lines stops at the last entry, so a torn tail a
                # crash left is never here. A line that names a request and
                # is not an entry, or an entry whose hash is not its own,
                # has an entry after it: damage or an edit, and a request it
                # held would go uncounted.
                if entry is None or entry["hash"] != SovereignDataPlane._entry_hash(
                    entry
                ):
                    raise MeterError("log unreadable")
                _take(found, entry)
    except OSError:
        raise MeterError("log unreadable") from None
    return found


def _take(found: _Found, entry: dict) -> None:
    action, details = entry.get("action"), entry.get("details")
    if action not in (REQUEST, CALL, REBUILT) or not isinstance(details, dict):
        return
    found.note(details)
    if not found.days:
        return
    ident = details.get("id")
    if not isinstance(ident, str):
        return
    day = details.get("day")
    if action == REQUEST:
        agent, model, reserved = (
            entry.get("resource"),
            details.get("model"),
            details.get("reserved"),
        )
        if (
            isinstance(day, str)
            and day in found.days
            and _agent(agent)
            and _model(model)
            and _count(reserved)
        ):
            found.requests[ident] = (agent, model, reserved, day)
    elif ident in found.requests and _count(details.get("charged")):
        found.charged[ident] = details["charged"]


def judge(saved: dict | None, found: _Found) -> str | None:
    """Why the file cannot be trusted against the audit log, or None. A file
    when the log names no epoch is NOT_IN_LOG, which the caller keeps at its
    counts and records. A file is trusted when its epoch is the log's last
    and its sequence number is not behind the highest the log holds for it
    and, where it is equal, its counts hash to the state the log holds. The
    file may be ahead of the log, as a change is written to the file first,
    by any number of changes: it is AHEAD, which the caller keeps only at
    the greater of its counts and the log's."""
    if saved is not None and saved["seq"] >= SEQ_LIMIT:
        return FOREIGN
    if saved is None:
        return MISSING if found.last_epoch is not None else None
    if found.last_epoch is None:
        return NOT_IN_LOG
    if saved["epoch"] != found.last_epoch:
        return FOREIGN
    top_seq, top_state = found.top[saved["epoch"]]
    if saved["seq"] < top_seq:
        return OLDER
    if saved["seq"] == top_seq and state_of(saved["agents"]) != top_state:
        return EDITED
    return AHEAD if saved["seq"] > top_seq else None


# -- the meter -----------------------------------------------------------------------


def _empty(day: str) -> dict:
    return {"day": day, "tokens": 0, "requests": 0, "models": {}}


def _count_log(found: _Found, day: str) -> dict:
    """The counts of the day as the log holds them: each request of the day
    at its call entry's charge, or at its whole reservation when it has no
    call entry."""
    agents: dict = {}
    for ident, (agent, model, reserved, when) in found.requests.items():
        if when != day:
            continue
        tokens = found.charged.get(ident, reserved)
        rec = agents.setdefault(agent, _empty(day))
        for counts in (
            rec,
            rec["models"].setdefault(model, {"tokens": 0, "requests": 0}),
        ):
            counts["tokens"] += tokens
            counts["requests"] += 1
    return agents


def _merge(first: dict, second: dict) -> dict:
    """The counts of two sets, each agent and model at the greater of its
    tokens and of its requests."""
    merged = copy.deepcopy(first)
    for agent, rec in second.items():
        held = merged.setdefault(agent, copy.deepcopy(rec))
        for key in ("tokens", "requests"):
            held[key] = max(held[key], rec[key])
        for model, counts in rec["models"].items():
            mine = held["models"].setdefault(model, copy.deepcopy(counts))
            for key in ("tokens", "requests"):
                mine[key] = max(mine[key], counts[key])
    return merged


class Meter:
    """The counts of one gateway, in the store under `store`.

    Building it reads the file and the audit log: a file that is not the
    log's is replaced by counts rebuilt from the log (`replayed` then says
    why, and the caller records it). MeterError when the file cannot be used
    or the log cannot be read, so that a gateway never runs on counts it
    cannot vouch for. A file when the log holds no meter entry is kept at its
    counts of the day, with its epoch, and recorded (`not in the log`).

    `wall` and `mono` are the clocks, which a test may replace."""

    def __init__(self, store: Path, *, wall=time.time, mono=_monotonic):
        self.store = Path(store)
        self.directory = self.store / GATEWAY_DIR
        self._wall, self._mono = wall, mono
        self._lock = threading.Lock()
        # One reading of the log for a day at a time.
        self._scan_lock = threading.Lock()
        self._failed: float | None = None  # when the last recount failed, monotonic
        self._windows: dict[tuple, list] = {}
        self.replayed: str | None = None
        self._lock_fd = -1
        self._closed = False
        try:
            make_private_dir(self.directory)
            self._hold_store()
            saved = read_store(self.store)
            self._sweep()
        except OSError:
            self.close()
            raise MeterError("store unusable") from None
        except BaseException:
            self.close()
            raise
        try:
            self._start(saved)
        except OSError:
            self.close()
            raise MeterError("store unusable") from None
        except BaseException:
            self.close()
            raise

    def _start(self, saved: dict | None) -> None:
        now = self._wall()
        # The days the start can be on, from now to the furthest it may go.
        found = scan_log(self.store, (day_of(now), day_of(now + MAX_BACK)))
        # The latest time the file names stands as far as the log shows it: up
        # to HIGH_SLACK past the greatest `at` the log holds for the epoch of
        # the file, when that is the log's last. With no file, or a file the
        # log does not vouch for by its epoch, the clock picks the day the
        # start is on; every day the meter is on, then or later, is counted
        # from the log (_enter), so no day is begun from zero.
        high = 0.0
        seen = found.latest.get(found.last_epoch) if found.last_epoch else None
        if seen is not None and saved and saved["epoch"] == found.last_epoch:
            high = min(saved["high"], seen + HIGH_SLACK)
        # A clock a little behind the latest time seen is a clock that was
        # put back: the later time stands, so no day is entered twice. One
        # further behind, or from before the code was made, is not a clock.
        if now < CLOCK_FLOOR or now < high - MAX_BACK:
            logger.error(
                "Gateway: the meter does not start: the clock is not set "
                "(set the clock, then start the gateway)"
            )
            raise MeterError("clock")
        self._base = max(now, high)
        self._mono0 = self._mono()
        day = self._day = self._counted = day_of(self._base)
        reason = judge(saved, found)
        self._agents: dict = {}
        self._epoch = saved["epoch"] if saved else new_token()
        self._seq = saved["seq"] if saved else 0
        self._durable = (self._seq, "", 0.0, "")  # set before it is read
        self._pending = saved["pending"] if saved else None
        merged = None
        if reason in (AHEAD, NOT_IN_LOG):
            # Counted from the log too, so that a file made to claim a higher
            # number with low counts does not lower what the log holds.
            kept = {a: r for a, r in saved["agents"].items() if r["day"] == day}
            merged = _merge(kept, _count_log(found, day))
            if reason == AHEAD and merged == kept:
                reason = None
            elif reason == NOT_IN_LOG:
                logger.warning(
                    "Gateway: the audit log holds no meter entry: the counts "
                    "of the meter's file are kept and recorded (%s)",
                    NOT_IN_LOG,
                )
        if reason is None:
            self._agents = {
                a: copy.deepcopy(r)
                for a, r in (saved["agents"] if saved else {}).items()
                if r["day"] == day  # the counts of the day the start is on
            }
            self._merge_day(day, _count_log(found, day))
            self._durable = (
                self._seq,
                state_of(saved["agents"]) if saved else "",
                high,
                day,
            )
            self.replayed = self._pending
            return
        self._rebuild(reason, found, merged)

    def _merge_day(self, day: str, counted: dict) -> None:
        """Take what the log holds for `day` into the counts: each agent and
        model at the greater of the two. Called with the lock held, or before
        the meter is shared."""
        for agent, rec in counted.items():
            held = self._agents.get(agent)
            if held is not None and held["day"] > day:
                continue  # a later day is not taken back to an earlier one
            if held is not None and held["day"] == day:
                self._agents[agent] = _merge({agent: held}, {agent: rec})[agent]
            else:
                self._agents[agent] = rec

    def _enter(self) -> Refused | None:
        """Count the day the meter is on from the log when it has entered it
        since it was last counted (a rollover at midnight, by the monotonic
        clock), so that a day is never begun from zero while the log shows
        requests for it. The log is read once for a day, outside the lock of
        the counts, and the other requests of the day wait for it, at most
        SCAN_WAIT seconds; a log that cannot be read, for any reason, is the refusal `meter failed`, for
        the request that read it and, for FAILURE_MEMORY seconds, at once for
        the requests that follow, and then it is read again."""
        with self._lock:
            if self._today() <= self._counted:
                return None
            if self._closed:
                return Refused(METER_FAILED)
        if not self._scan_lock.acquire(timeout=SCAN_WAIT):
            logger.error("Gateway: the day is not counted in time")
            return Refused(METER_FAILED)
        try:
            day = self._today()  # read again: this may have waited a long time
            with self._lock:
                if day <= self._counted:
                    return None  # another request counted it while this waited
            if (
                self._failed is not None
                and self._mono() - self._failed < FAILURE_MEMORY
            ):
                return Refused(METER_FAILED)
            try:
                counted = _count_log(scan_log(self.store, (day,)), day)
            except Exception as exc:  # noqa: BLE001 - any failure of the read refuses
                self._failed = self._mono()
                reason = (
                    exc.reason if isinstance(exc, MeterError) else type(exc).__name__
                )
                logger.error("Gateway: the day is not counted (%s)", reason)
                return Refused(METER_FAILED)
            with self._lock:
                self._merge_day(day, counted)
                self._counted = day
        finally:
            self._scan_lock.release()
        return None

    def _hold_store(self) -> None:
        """Take the lock of the store, or OSError: another meter, in this
        process or another, holds it, or the system has no open file
        description locks. The lock file is the user's, with no access for
        others, and not a link."""
        if OFD_SETLK is None:
            raise OSError(errno.ENOTSUP, "no open file description locks")
        dir_fd = _owned_dir(self.directory)
        try:
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(LOCK_FILE, flags, 0o600, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise OSError(errno.EACCES, "the lock file is not private")
            # struct flock: type, whence, start, length, pid, and its padding.
            whole_file = struct.pack("hhqqi4x", fcntl.F_WRLCK, os.SEEK_SET, 0, 0, 0)
            fcntl.fcntl(fd, OFD_SETLK, whole_file)
        except OSError:
            os.close(fd)
            raise
        self._lock_fd = fd

    def close(self) -> None:
        """Let go of the store's lock. A closed meter writes nothing: a
        request that asks it for a reservation is refused (`meter failed`),
        and one that settles or gives back keeps the whole reservation
        charged. A meter that is dropped lets go too."""
        lock = getattr(self, "_lock", None)
        with lock if lock is not None else contextlib.nullcontext():
            self._closed = True
            fd, self._lock_fd = getattr(self, "_lock_fd", -1), -1
            if fd >= 0:
                os.close(fd)

    def __del__(self):
        with contextlib.suppress(Exception):
            self.close()

    def _sweep(self) -> None:
        """Remove the temporary files a stopped write left beside the file.
        Only this meter writes there, and it is the only one that runs."""
        for name in os.listdir(self.directory):
            if name.startswith(f".{USAGE_FILE}.") and name.endswith(".tmp"):
                with contextlib.suppress(OSError):
                    os.unlink(self.directory / name)

    def _rebuild(self, reason: str, found: _Found, merged: dict | None = None) -> None:
        """Count the day again from the audit log, or take `merged`, and
        write it. The reason stays in the file until the caller has recorded
        it (recorded()), so a rebuild that was not written to the log is
        written at the next start."""
        agents = _count_log(found, self._day) if merged is None else merged
        epoch = found.last_epoch or self._epoch
        self._agents, self._epoch = agents, epoch
        self._seq = found.top.get(epoch, (0, ""))[0] if merged is None else self._seq
        self._pending = reason
        self._write()
        self.replayed = reason

    def recorded(self) -> None:
        """The caller has written the entry for `replayed` to the audit log:
        the file stops asking for it. When the file cannot be written the
        entry is written again at the next start."""
        with self._lock:
            if self._pending is None:
                return
            before, self._pending = self._pending, None
            try:
                self._write()
            except Exception:  # noqa: BLE001 - the entry is then written again
                logger.error("Gateway: the meter's file is not written")
                self._pending = before

    # -- the clock ----------------------------------------------------------------

    def _now(self) -> float:
        """The effective time: the time at the start moved on by the
        monotonic clock alone."""
        return self._base + (self._mono() - self._mono0)

    def _today(self) -> str:
        return day_of(self._now())

    # -- the file -----------------------------------------------------------------

    def _write(self) -> tuple[str, int, str]:
        """Write the counts as the next change: the sequence number goes up
        by one, the file is replaced whole, and what a change's audit entry
        carries is returned: (epoch, seq, state). OSError when the file is
        not written; the sequence number is then the old one."""
        if self._closed:
            raise OSError(errno.EBADF, "the meter is closed")
        today = self._today()
        agents = {a: r for a, r in self._agents.items() if r["day"] == today}
        seq = self._seq + 1
        high = self._now()
        data = _canonical(
            {"version": USAGE_VERSION, "epoch": self._epoch, "seq": seq,
             "high": high, "pending": self._pending, "agents": agents}
        ) + b"\n"  # fmt: skip
        os.close(_owned_dir(self.directory))
        _replace_file(self.directory / USAGE_FILE, data)
        self._seq, self._agents = seq, agents
        self._durable = (seq, state_of(agents), high, today)
        return self.fields()

    def fields(self) -> tuple[str, int, str]:
        """The epoch, sequence number and state of the file as last written:
        what an audit entry carries."""
        return self._epoch, self._durable[0], self._durable[1]

    def _details(self, day: str) -> dict:
        """What an audit entry carries of the file as last written: its
        epoch, sequence number and state, the meter's time when it was
        written (`at`) and the day the entry is for. Called with the lock
        held."""
        epoch, seq, state = self.fields()
        return {
            "epoch": epoch, "seq": seq, "state": state,
            "at": self._durable[2], "day": day,
        }  # fmt: skip

    def entry_fields(self) -> dict:
        """_details() for the day of the file, as the details of an entry."""
        with self._lock:
            return self._details(self._durable[3])

    # -- admitting a request --------------------------------------------------------

    def _used(self, agent: str, model: str | None, day: str) -> int:
        rec = self._agents.get(agent)
        if rec is None or rec["day"] != day:
            return 0
        if model is None:
            return rec["tokens"]
        return rec["models"].get(model, {"tokens": 0})["tokens"]

    def _in_window(self, agent: str, model: str | None, now: float) -> int:
        held = self._windows.get((agent, model))
        if held is None or now - held[0] >= RATE_WINDOW:
            return 0
        return held[1]

    def _scopes(self, agent: str, model: str, grant: dict):
        """The (model scope, limits) pairs a request is held to: the agent's
        own limits and the model's; both hold."""
        return ((None, grant.get("agent", {})), (model, grant.get("model", {})))

    def _refusal(
        self, agent: str, model: str, grant: dict, tokens: int, day: str, now: float
    ) -> Refused | None:
        """Why the request is not admitted, or None. A name the audit log
        would mask is refused first: a rebuild could not find its counts. A
        request that reserves more than the whole budget, of the agent or of
        the model, can never be served and is told so next, with no time to
        wait. The rate is looked at then, and the day's budget last. `day` and
        `now` are the day and the time the meter was at, read once by the
        caller. Called with the lock held."""
        if self._closed:
            return Refused(METER_FAILED)
        if not (_agent(agent) and _model(model)):
            return Refused(NAME)
        for _scope, limits in self._scopes(agent, model, grant):
            limit = limits.get("tokens_per_day")
            if limit is not None and tokens > limit:
                return Refused(TOO_BIG)
        now_mono = self._mono()
        for scope, limits in self._scopes(agent, model, grant):
            limit = limits.get("requests_per_minute")
            if limit is not None and self._in_window(agent, scope, now_mono) >= limit:
                return Refused(RATE, int(RATE_WINDOW))
        for scope, limits in self._scopes(agent, model, grant):
            limit = limits.get("tokens_per_day")
            if limit is not None and self._used(agent, scope, day) + tokens > limit:
                left = DAY_SECONDS - now % DAY_SECONDS
                return Refused(BUDGET, max(1, math.ceil(left)))
        return None

    def check(self, agent: str, model: str, grant: dict, tokens: int) -> None:
        """Refused when reserve() would refuse now. Changes nothing, so a
        request the meter would turn away is turned away before anything of
        it goes further."""
        for _ in range(ENTRIES):
            entered = self._enter()
            if entered is not None:
                raise entered
            with self._lock:
                now = self._now()  # the day is read once and used throughout
                day = day_of(now)
                if self._counted != day:
                    continue  # a midnight passed between: count the day again
                refusal = self._refusal(agent, model, grant, tokens, day, now)
            if refusal is not None:
                raise refusal
            return
        raise Refused(METER_FAILED)

    def reserve(
        self, agent: str, model: str, grant: dict, tokens: int
    ) -> tuple[Reservation, dict]:
        """Admit a request and hold `tokens` for it: the reservation, and the
        details its audit entry carries. The counts are on disk before this
        returns. Refused with `rate`, `budget` or, when the file cannot be
        written, `meter failed`; nothing is held then."""
        for _ in range(ENTRIES):
            entered = self._enter()
            if entered is not None:
                raise entered
            with self._lock:
                now = self._now()  # the day is read once and used throughout
                day = day_of(now)
                if self._counted != day:
                    continue  # a midnight passed between: count the day again
                return self._reserve_locked(agent, model, grant, tokens, day, now)
        raise Refused(METER_FAILED)

    def _reserve_locked(
        self, agent: str, model: str, grant: dict, tokens: int, day: str, now: float
    ) -> tuple[Reservation, dict]:
        """reserve() with the lock held, on `day` as the meter was at `now`
        when the lock was taken, and that day counted."""
        refusal = self._refusal(agent, model, grant, tokens, day, now)
        if refusal is not None:
            raise refusal
        before = copy.deepcopy(self._agents.get(agent))
        rec = self._agents.get(agent)
        if rec is None or rec["day"] != day:
            rec = self._agents[agent] = _empty(day)
        self._add(rec, model, tokens, 1)
        try:
            self._write()
        except BaseException as exc:
            self._restore(agent, before)
            logger.error("Gateway: the meter's file is not written")
            if not isinstance(exc, Exception):
                raise
            raise Refused(METER_FAILED) from None
        stamp = self._mono()
        for scope in (None, model):
            held = self._windows.get((agent, scope))
            if held is None or stamp - held[0] >= RATE_WINDOW:
                held = self._windows[(agent, scope)] = [stamp, 0]
            held[1] += 1
        return (
            Reservation(agent, model, day, tokens),
            {"reserved": tokens, **self._details(day)},
        )

    @staticmethod
    def _add(rec: dict, model: str, tokens: int, requests: int) -> None:
        counts = rec["models"].setdefault(model, {"tokens": 0, "requests": 0})
        for part in (rec, counts):
            part["tokens"] = min(COUNT_LIMIT - 1, max(0, part["tokens"] + tokens))
            part["requests"] = min(COUNT_LIMIT - 1, max(0, part["requests"] + requests))

    def _restore(self, agent: str, before: dict | None) -> None:
        if before is None:
            self._agents.pop(agent, None)
        else:
            self._agents[agent] = before

    # -- ending a request ---------------------------------------------------------------

    def settle(self, held: Reservation, charged: int) -> dict:
        """End a request: its reservation becomes `charged` tokens. A charge
        above the reservation stands even when the file cannot be written
        (the next change writes it); a charge below it stands only once the
        file holds it, and otherwise the whole reservation stays. Returns the
        details the call's audit entry carries: `reserved`, `charged`, and
        those of _details()."""
        with self._lock:
            rec = self._agents.get(held.agent)
            delta = charged - held.tokens
            if rec is not None and rec["day"] == held.day and delta != 0:
                before = copy.deepcopy(rec)
                self._add(rec, held.model, delta, 0)
                try:
                    self._write()
                except BaseException as exc:
                    if delta < 0:
                        self._restore(held.agent, before)
                        charged = held.tokens
                    logger.error("Gateway: the meter's file is not written")
                    if not isinstance(exc, Exception):
                        raise
            return {
                "reserved": held.tokens, "charged": charged,
                **self._details(held.day),
            }  # fmt: skip

    def release(self, held: Reservation) -> None:
        """Give a reservation back, and the request it counted. Only for a
        request that never left the gateway: nothing was sent to an engine.
        When the file cannot be written the reservation stays charged."""
        with self._lock:
            rec = self._agents.get(held.agent)
            if rec is None or rec["day"] != held.day:
                return
            before = copy.deepcopy(rec)
            self._add(rec, held.model, -held.tokens, -1)
            try:
                self._write()
            except BaseException as exc:
                self._restore(held.agent, before)
                logger.error("Gateway: the meter's file is not written")
                if not isinstance(exc, Exception):
                    raise

    # -- reading ----------------------------------------------------------------------------

    def usage(self) -> dict:
        """The counts of the day as they are now, by agent."""
        with self._lock:
            day = self._today()
            return copy.deepcopy(
                {a: r for a, r in self._agents.items() if r["day"] == day}
            )


def listing(store: Path) -> list[str]:
    """The lines `gateway usage` prints: each agent's tokens and requests for
    its day, and for each model it used, and whether the file agrees with the
    audit log, as a start would judge it. Reads the file and the log; writes
    nothing and needs no key. MeterError for a file or a log that cannot be
    read."""
    saved = read_store(store)
    day = None
    if saved is not None and saved["agents"]:
        day = max(rec["day"] for rec in saved["agents"].values())
    found = scan_log(store, day)
    verdict = judge(saved, found)
    if verdict == AHEAD:
        # Ahead of the log is how a kill leaves a file; it agrees unless the
        # log holds more than the file does, which a start counts again.
        kept = {a: r for a, r in saved["agents"].items() if r["day"] == day}
        merged = _merge(kept, _count_log(found, day))
        verdict = None if merged == kept else AHEAD
    if saved is None or not saved["agents"]:
        lines = ["no usage recorded"]
    else:
        lines = [f"usage for {day} (UTC)"]
        for name in sorted(saved["agents"]):
            rec = saved["agents"][name]
            lines.append(f"{name}: tokens {rec['tokens']}, requests {rec['requests']}")
            for model in sorted(rec["models"]):
                counts = rec["models"][model]
                lines.append(
                    f"  {model}: tokens {counts['tokens']}, requests {counts['requests']}"
                )
    if verdict is None:
        lines.append("the audit log agrees with the file")
    elif verdict == NOT_IN_LOG:
        lines.append(
            f"the audit log holds no meter entry ({verdict}): the gateway "
            "keeps the file's counts for the day the start is on and "
            "records them"
        )
    else:
        lines.append(
            f"the audit log does not agree with the file ({verdict}): "
            "the gateway counts the day again from the log at its next start"
        )
    return lines
