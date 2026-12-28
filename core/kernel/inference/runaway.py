"""The runaway guard: ceilings and a circuit breaker for one task's tool loop.

A Guard holds one task's counters. It is pure: no I/O, no audit, no clock
but the monotonic one it is given, and standard library only. The tool loop
asks it ahead of each model request and each tool call; it answers
with a Trip when going ahead would pass a limit, and once tripped it gives
that Trip to every later question and counts nothing more.

The limits are the eight task limits of an agent manifest (TASK_LIMITS),
each a whole number within its range; one left out takes its TASK_DEFAULTS
value. No limit can be turned off. tasks_per_day is checked and kept here
for the scheduler, which counts tasks; the guard counts within one task.

The breaker compares each call's fingerprint, SHA-256 of the tool name and
its arguments as canonical JSON, and the digest of its result. Values are
read as JSON with an explicit stack, never by recursion, and at most
MAX_DIGEST_CHARS characters and MAX_DIGEST_NODES values in containers of
one value are hashed: the rest is not read, so values that agree that far
share a digest. A value that is not plain JSON (a type JSON does not have,
a subclass of one, a key that is not text, an integer too long to print)
is hashed as a fixed marker of that, so such values look alike.

snapshot gives the counters a task keeps across a restart, and restore
takes them up again in a new guard: the breaker's window is not among
them, so a restart does not resume a loop. TASK_SCOPE is the task whose
handler runs in this context, as (task id, guard); the scheduler sets it,
and the tool loop takes the guard from it when it is given none.
"""

import contextvars
import functools
import hashlib
import json
import math
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any, NamedTuple

# The task limits and their ranges, as agent_manifest.TASK_LIMITS has them.
TASK_LIMITS = {
    "task_steps": (1, 1000),
    "task_tool_calls": (1, 10_000),
    "task_tokens": (1, 100_000_000),
    "task_seconds": (1, 86_400),
    "tasks_per_day": (1, 1_000_000),
    "repeat_calls": (2, 100),
    "idle_calls": (2, 1000),
    "tool_errors": (1, 100),
}
# The value of each limit a caller leaves out, as agent_manifest.TASK_DEFAULTS.
TASK_DEFAULTS = {
    "task_steps": 25,
    "task_tool_calls": 50,
    "task_tokens": 200_000,
    "task_seconds": 900,
    "tasks_per_day": 1000,
    "repeat_calls": 3,
    "idle_calls": 8,
    "tool_errors": 3,
}
# Each reason a Trip gives, with the limit it passed.
REASONS = {
    "repeat": "repeat_calls",
    "no_progress": "idle_calls",
    "errors": "tool_errors",
    "steps": "task_steps",
    "tool_calls": "task_tool_calls",
    "tokens": "task_tokens",
    "seconds": "task_seconds",
    "fault": "-",
}

MAX_TIMEOUT = 300  # seconds one model request may take, at most
MAX_PAIRS = 4096  # (fingerprint, result digest) pairs, and fingerprints, kept
MAX_DIGEST_CHARS = 4 * 1024 * 1024  # characters of one value that are hashed
MAX_DIGEST_NODES = 100_000  # values in containers of one value that are hashed
_CHUNK = 64 * 1024  # characters of a string encoded at a time
_NOT_JSON = b"\0not-json"
_CUT = b"\0cut"
_TEXT = b"\0text"


class Trip(NamedTuple):
    """Why a guard stopped: fixed words and whole numbers, never a tool
    name, an argument or a result. count is how far the counter got: for
    repeat, no_progress and errors the run that reached the limit; for
    steps, tool_calls and tokens what the held unit would have brought it
    to; for seconds the whole seconds gone. fault is a guard that failed or
    answered what a guard does not: count and value are 0."""

    reason: str  # a key of REASONS
    limit: str  # the limit's name, REASONS[reason]; "-" for a fault
    count: int
    value: int  # the limit


# The counters snapshot gives and restore takes, each a whole number but
# seconds, which may be a fraction.
COUNTERS = ("steps", "tool_calls", "tokens", "seconds")

# The one module name RunawayTripped reports, whichever name this file was
# loaded under.
CANONICAL_MODULE = "core.kernel.inference.runaway"
Trip.__module__ = CANONICAL_MODULE


class RunawayTripped(RuntimeError):
    """A tool loop stopped by its runaway guard. The message is the reason
    word alone; reason, limit, count and value are the Trip's. tool_calls
    is the history of the calls that ran, as the loop returns it."""

    __module__ = CANONICAL_MODULE

    def __init__(self, trip: Trip, tool_calls: list | None = None):
        trip = fixed_trip(trip)
        super().__init__(trip.reason)
        self.trip = trip
        self.reason, self.limit, self.count, self.value = trip
        self.tool_calls = list(tool_calls or [])

    def __reduce__(self):
        return (type(self), (tuple(self.trip), self.tool_calls))


# The largest count or value a Trip holds: a log line and an audit entry
# print it.
MAX_COUNT = 10**15


def _whole(value) -> int:
    """value when it is a whole number, held to 0 to MAX_COUNT; else 0."""
    return max(0, min(value, MAX_COUNT)) if type(value) is int else 0


FAULT = Trip("fault", "-", 0, 0)


def fixed_trip(trip) -> Trip:
    """trip as a Trip of fixed words and whole numbers: a reason that is not
    one of REASONS reads as fault, and a count or value that is not a whole
    number as 0."""
    try:
        reason, _, count, value = trip
    except Exception:  # noqa: BLE001 - anything not a four-part trip
        reason, count, value = None, 0, 0
    if not (type(reason) is str and reason in REASONS):
        return FAULT
    return Trip(reason, REASONS[reason], _whole(count), _whole(value))


def limits_of(limits: Mapping | None) -> dict[str, int]:
    """The eight task limits: each given one checked, TASK_DEFAULTS for the
    rest. TypeError when limits is not a mapping; ValueError for a key that
    is not a task limit, or a value that is not a whole number within its
    range: 0 and None are refused, and no
    limit is unlimited."""
    if limits is None:
        limits = {}
    if not isinstance(limits, Mapping):
        raise TypeError("limits must be a mapping of task limits")
    keys = list(limits)
    if not all(type(key) is str and key in TASK_LIMITS for key in keys):
        raise ValueError(f"limits may hold only {', '.join(TASK_LIMITS)}")
    checked = dict(TASK_DEFAULTS)
    for key in keys:
        least, most = TASK_LIMITS[key]
        value = limits[key]
        if type(value) is not int or not least <= value <= most:
            raise ValueError(f"{key} must be a whole number from {least} to {most}")
        checked[key] = value
    return checked


class _Raw:
    """Bytes the encoder writes itself, told apart from any value."""

    __slots__ = ("data",)

    def __init__(self, data: bytes):
        self.data = data


class _Rest:
    """The part of a string from at on, still to be written."""

    __slots__ = ("at", "text")

    def __init__(self, text: str, at: int):
        self.text = text
        self.at = at


_OPEN_OBJECT, _CLOSE_OBJECT = _Raw(b"{"), _Raw(b"}")
_OPEN_ARRAY, _CLOSE_ARRAY = _Raw(b"["), _Raw(b"]")
_COMMA, _QUOTE = _Raw(b","), _Raw(b'"')


class _NotJson(Exception):
    pass


def _scalar(item) -> bytes:
    """None, a bool, an int or a float, of exactly that type, as JSON."""
    return json.dumps(item).encode()


def _pieces(value):
    """value as canonical JSON (keys sorted, no spaces, ASCII only), in
    pieces of bytes, at most MAX_DIGEST_CHARS of them, and _CUT where it
    stops short. Walks value with a stack of its own; _NotJson for what JSON
    cannot hold. A container's items are counted against MAX_DIGEST_NODES
    as it is opened, and one that would pass it is cut there, so the stack
    holds at most four entries a node."""
    left, nodes = MAX_DIGEST_CHARS, MAX_DIGEST_NODES
    stack: list = [value]
    while stack:
        item = stack.pop()
        kind = type(item)
        if kind is _Raw:
            piece = item.data
        elif kind is _Rest:
            end = item.at + _CHUNK
            if end < len(item.text):
                stack.append(_Rest(item.text, end))
            piece = json.dumps(item.text[item.at : end], ensure_ascii=True)[1:-1]
            piece = piece.encode()
        elif kind is str:
            stack.append(_QUOTE)
            stack.append(_Rest(item, 0))
            piece = b'"'
        elif kind is dict or kind is list or kind is tuple:
            if len(item) > nodes:
                yield _CUT
                return
            nodes -= len(item)
            if kind is dict:
                if not all(type(key) is str for key in item):
                    raise _NotJson
                keys = sorted(item)
                parts = [_CLOSE_OBJECT]
                for n, key in enumerate(reversed(keys)):
                    parts += [item[key], _Raw(b":"), key]
                    if n < len(keys) - 1:
                        parts.append(_COMMA)
                parts.append(_OPEN_OBJECT)
            else:
                parts = [_CLOSE_ARRAY]
                for n, member in enumerate(reversed(item)):
                    parts.append(member)
                    if n < len(item) - 1:
                        parts.append(_COMMA)
                parts.append(_OPEN_ARRAY)
            stack.extend(parts)
            continue
        elif item is None or kind is bool or kind is int or kind is float:
            piece = _scalar(item)
        else:
            raise _NotJson
        if len(piece) > left:
            yield piece[:left]
            yield _CUT
            return
        left -= len(piece)
        yield piece


def _digest(prefix: bytes, value) -> bytes:
    """SHA-256 of prefix and value as _pieces writes it; of prefix and a
    fixed marker when value is not JSON. Text is read as JSON first, when
    it reads and is within MAX_DIGEST_CHARS, and is hashed as text
    otherwise. Raises nothing."""
    if type(value) is str:
        try:
            if len(value) > MAX_DIGEST_CHARS:
                raise _NotJson
            value = json.loads(value)
        except Exception:  # noqa: BLE001 - text that is not read is text
            prefix += _TEXT
    hasher = hashlib.sha256(prefix)
    try:
        for piece in _pieces(value):
            hasher.update(piece)
    except Exception:  # noqa: BLE001 - any value at all gives a digest
        return hashlib.sha256(prefix + _NOT_JSON).digest()
    return hasher.digest()


def fingerprint(tool_name, arguments) -> bytes:
    """SHA-256 of the tool name as JSON text, NUL, and the arguments as
    canonical JSON: key order and spacing do not change it."""
    try:
        if type(tool_name) is not str:
            raise _NotJson
        prefix = b"".join(_pieces(tool_name))
    except Exception:  # noqa: BLE001 - any name at all gives a fingerprint
        prefix = _NOT_JSON
    return _digest(prefix + b"\0", arguments)


def result_digest(result) -> bytes:
    """SHA-256 of the result as canonical JSON, or of its text."""
    return _digest(b"", result)


def _amount(value) -> int | None:
    """value when it is a whole number of zero or more, else None."""
    return value if type(value) is int and value >= 0 else None


def _locked(method):
    """method run under the guard's lock: a question asked from two threads
    at once is answered one after the other, and no count is lost."""

    @functools.wraps(method)
    def run(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return run


class Guard:
    """One task's counters and its breaker. Each question takes the guard's
    lock, so it may be asked from several threads; the guard holds one
    reservation at a time, and the tool loop sends one guarded request of a
    guard at a time (inference.OllamaInterface._guarded_chat).

    before_request reserves one step, max_tokens plus prompt_bytes // 2
    tokens, and the time, and gives the HTTP timeout to use, or a Trip;
    time_left gives the seconds left, or the seconds Trip. after_reply
    settles the tokens. before_round gives None to run a round of calls, or
    a Trip and none of them is to run; before_dispatch is a round of one.
    after_result records what a call gave, and error records a call that
    was refused and so not run. The tool loop calls these, and a loop
    takes as a guard only an object that has each of them (METHODS)."""

    def __init__(
        self,
        limits: Mapping | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._lock = threading.RLock()
        self.limits = limits_of(limits)
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._clock = clock
        self._start = self._read_clock()
        if self._start is None:
            raise ValueError("clock must give a finite number")
        self._elapsed = 0.0
        self.steps = 0
        self.tool_calls = 0
        self.tokens = 0
        self._reserved = 0
        self._reserved_until = 0.0  # seconds a request in flight may run to
        self._carried = 0.0  # seconds a restored snapshot had used
        self._prompt_share = 0  # of the reservation, the prompt's
        self._prompt_bytes = 0
        self.errors = 0  # failed or refused calls in a row
        self.idle = 0  # calls in a row that gave a pair already seen
        self._pairs: dict[tuple[bytes, bytes], None] = {}
        self._runs: dict[bytes, tuple[bytes, int]] = {}
        self.trip: Trip | None = None

    def _read_clock(self) -> float | None:
        """The clock's reading, or None when it fails or gives no finite
        number."""
        try:
            now = self._clock()
        except Exception:  # noqa: BLE001 - a clock that fails reads as no time left
            return None
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            return None
        try:
            now = float(now)
        except (OverflowError, ValueError, TypeError):
            return None
        return now if math.isfinite(now) else None

    @_locked
    def elapsed(self) -> float:
        """Seconds since the guard was made; never less than it last said. A
        clock that fails or gives no finite number reads as no time left."""
        now = self._read_clock()
        if now is None:
            spent = float(self.limits["task_seconds"])
        else:
            spent = self._carried + now - self._start
        self._elapsed = max(self._elapsed, spent)
        return self._elapsed

    def _stop(self, reason: str, count: int) -> Trip:
        limit = REASONS[reason]
        self.trip = Trip(reason, limit, count, self.limits[limit])
        return self.trip

    def _held(self) -> Trip | None:
        """The trip a breaker rule or a running ceiling gives now, or None."""
        limits = self.limits
        if self.errors >= limits["tool_errors"]:
            return self._stop("errors", self.errors)
        if self.tokens > limits["task_tokens"]:
            return self._stop("tokens", self.tokens)
        return None

    @_locked
    def before_request(self, prompt_bytes: int, max_tokens: int) -> float | Trip:
        """The HTTP timeout for the next model request, min(MAX_TIMEOUT,
        seconds left), with one step and its tokens reserved; or a Trip, and
        the request is not to be sent. A size that is not a whole number of
        zero or more passes the token limit. A reservation not yet settled
        is charged in full first."""
        if self.trip:
            return self.trip
        self.tokens += self._reserved
        self._reserved = 0
        held = self._held()
        if held:
            return held
        limits = self.limits
        if self.steps + 1 > limits["task_steps"]:
            return self._stop("steps", self.steps + 1)
        prompt, most = _amount(prompt_bytes), _amount(max_tokens)
        if prompt is None or most is None:
            return self._stop("tokens", limits["task_tokens"] + 1)
        want = most + prompt // 2
        if self.tokens + want > limits["task_tokens"]:
            return self._stop("tokens", self.tokens + want)
        spent = self.elapsed()
        if spent >= limits["task_seconds"]:
            return self._stop("seconds", int(spent))
        self.steps += 1
        self._reserved = want
        self._prompt_share = prompt // 2
        self._prompt_bytes = prompt
        timeout = float(min(MAX_TIMEOUT, limits["task_seconds"] - spent))
        self._reserved_until = spent + timeout
        return timeout

    @_locked
    def time_left(self) -> float | Trip:
        """Seconds left of task_seconds, above 0; or the seconds Trip when
        none are left."""
        if self.trip:
            return self.trip
        spent = self.elapsed()
        if spent >= self.limits["task_seconds"]:
            return self._stop("seconds", int(spent))
        return float(self.limits["task_seconds"] - spent)

    @_locked
    def after_reply(
        self, prompt_tokens: int | None, output_tokens: int | None, output_bytes: int
    ) -> None:
        """Settle the reservation: the prompt and output tokens the engine
        reported, each held to task_tokens + 1, each half it did not report
        charged its share of the reservation, and never less than the
        request's and the reply's bytes / 8. A count that is not a whole
        number of zero or more is no report."""
        if self.trip:
            return
        reserved, self._reserved = self._reserved, 0
        self._reserved_until = 0.0
        most = self.limits["task_tokens"] + 1  # a report past this changes nothing
        prompt, output = _amount(prompt_tokens), _amount(output_tokens)
        prompt = None if prompt is None else min(prompt, most)
        output = None if output is None else min(output, most)
        if prompt is None:
            prompt = self._prompt_share
        if output is None:
            output = reserved - self._prompt_share
        floor = (self._prompt_bytes + (_amount(output_bytes) or 0)) // 8
        self.tokens += max(prompt + output, floor)
        self._prompt_share = self._prompt_bytes = 0

    @_locked
    def before_round(self, calls: Any) -> Trip | None:
        """None when every call of the round may run, all counted as
        dispatched; else a Trip, and none of them is to run. calls is a list
        of (tool name, arguments). Each call is checked as if the calls
        ahead of it in the round had run and given the same result as the
        last one known for their fingerprint: their results are not known
        yet, so identical calls in one reply count as identical results."""
        if self.trip:
            return self.trip
        held = self._held()
        if held:
            return held
        limits = self.limits
        try:
            round_calls = [(name, arguments) for name, arguments in calls]
        except Exception:  # noqa: BLE001 - not a list of pairs
            self.trip = FAULT
            return self.trip
        idle, pending = self.idle, {}
        for n, (name, arguments) in enumerate(round_calls):
            if idle >= limits["idle_calls"]:
                return self._stop("no_progress", idle)
            f = fingerprint(name, arguments)
            run = self._runs.get(f)
            ahead = pending.get(f, 0)
            same = (run[1] if run else 0) + ahead
            if same >= limits["repeat_calls"]:
                return self._stop("repeat", same)
            if self.tool_calls + n + 1 > limits["task_tool_calls"]:
                return self._stop("tool_calls", self.tool_calls + n + 1)
            # A call seen before, or ahead in this round, gives a pair seen.
            idle = idle + 1 if run or ahead else 0
            pending[f] = ahead + 1
        spent = self.elapsed()
        if spent >= limits["task_seconds"]:
            return self._stop("seconds", int(spent))
        self.tool_calls += len(round_calls)
        return None

    @_locked
    def before_dispatch(self, tool_name: str, arguments: Any) -> Trip | None:
        """before_round for a round of one call."""
        return self.before_round([(tool_name, arguments)])

    @_locked
    def after_result(
        self, tool_name: str, arguments: Any, result: Any, failed: bool
    ) -> None:
        """Record what a dispatched call gave. failed is True for a result
        marked as an error; anything but False counts as a failure."""
        if self.trip:
            return
        f, r = fingerprint(tool_name, arguments), result_digest(result)
        if (f, r) in self._pairs:
            self.idle += 1
        else:
            self._pairs[(f, r)] = None
            if len(self._pairs) > MAX_PAIRS:
                del self._pairs[next(iter(self._pairs))]
            self.idle = 0
        run = self._runs.pop(f, None)
        self._runs[f] = (r, run[1] + 1 if run and run[0] == r else 1)
        if len(self._runs) > MAX_PAIRS:
            del self._runs[next(iter(self._runs))]
        self.errors = 0 if failed is False else self.errors + 1

    @_locked
    def error(self) -> None:
        """Record a call that was refused and not run: a schema refusal or
        an undeclared tool."""
        if self.trip:
            return
        self.errors += 1

    @_locked
    def snapshot(self) -> dict:
        """The counters to keep for the task across a restart, as COUNTERS:
        the steps, tool calls and tokens counted, a reservation not yet
        settled included, and the seconds used, or the seconds a request in
        flight may run to when that is later. Kept before a request, it
        counts that request in full, so a crash counts too much and never
        too little."""
        return {
            "steps": self.steps,
            "tool_calls": self.tool_calls,
            "tokens": self.tokens + self._reserved,
            "seconds": max(self.elapsed(), self._reserved_until),
        }

    @_locked
    def restore(self, snapshot: Any) -> None:
        """Take up the counters snapshot gave: each counter becomes the
        larger of its own and the snapshot's, so a restore never gives
        budget back. ValueError, and nothing is changed, unless snapshot is
        a dict of exactly COUNTERS, each a whole number from 0 to MAX_COUNT,
        seconds a number in that range. A tripped guard takes up
        nothing."""
        if type(snapshot) is not dict or set(snapshot) != set(COUNTERS):
            raise ValueError("the counters do not read")
        for key in COUNTERS[:3]:
            value = snapshot[key]
            if type(value) is not int or not 0 <= value <= MAX_COUNT:
                raise ValueError("the counters do not read")
        seconds = snapshot["seconds"]
        # NaN and infinity fail the range.
        if type(seconds) not in (int, float) or not 0 <= seconds <= MAX_COUNT:
            raise ValueError("the counters do not read")
        if self.trip:
            return
        self.steps = max(self.steps, snapshot["steps"])
        self.tool_calls = max(self.tool_calls, snapshot["tool_calls"])
        self.tokens = max(self.tokens, snapshot["tokens"])
        self._carried += max(0.0, float(seconds) - self.elapsed())


# The task whose handler runs in this context, as (task id, guard), or None.
TASK_SCOPE: contextvars.ContextVar = contextvars.ContextVar(
    "ngari_task_guard", default=None
)


def in_task_context(fn: Callable) -> Callable:
    """A callable that runs fn in a copy of the context this is called in,
    a new copy for each call: work handed to a thread pool or a thread with
    it keeps the task's scope, and its guard, which a plain thread does not
    carry. Every copy has the same context variables, the task's one guard
    and the acting agent among them, also when fn runs after the task has
    ended."""
    if not callable(fn):
        raise TypeError("fn must be callable")
    context = contextvars.copy_context()

    @functools.wraps(fn)
    def run(*args, **kwargs):
        return context.copy().run(fn, *args, **kwargs)

    return run


# The methods the tool loop calls on a guard.
METHODS = (
    "before_request", "time_left", "after_reply", "before_round",
    "after_result", "error",
)  # fmt: skip
