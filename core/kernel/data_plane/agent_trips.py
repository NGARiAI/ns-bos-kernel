"""Runaway trips a person sees and releases (docs/RUNAWAY.md): `agents trips`
lists each agent a runaway trip paused and each task held with no trip, and
`agents release` resumes or ends the held task with an operator's card.
`agents end-held` ends a task held with no trip, which is only ever ended.

A trip is a pause record in sovereign/agents/paused/<agent>.json, which the
kernel files before its keyed runaway_tripped entry. A release is filed as
paused/released/<trip>.json, complete or not at all, and from that moment
the trip pauses nothing; the pause record is then removed. The kernel's
scheduler reads the release at its next pass and puts the held task back to
pending, or ends it.

Approval fatigue is bounded: at most RELEASES_PER_HOUR releases by one
operator in an hour, the operator types the agent's name before the PIN,
and the THIRD_TRIP-th trip of one agent within TRIP_WINDOW cannot be
resumed, only ended. The counts come from the audit log's runaway_released
and runaway_tripped entries, read line by line with only lines that name
one of those actions parsed, so memory stays bounded whatever its size.
"""

import contextlib
import errno
import fcntl
import heapq
import json
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import append_audit
from .agent_manifest import (
    CEILINGS,
    ENDED_VERSION,
    LIMIT_SOURCES,
    PAUSE_VERSION,
    RANGES,
    SPONSOR_ROLE,
    TASK_ID,
    TIME_FORMAT,
    TRIP_ID,
    TRIP_REASONS,
    ManifestError,
    agent_name_problem,
    canonical,
    ended_path,
    ended_record,
    pause,
    pause_lock,
    pause_path,
    plainly_absent,
    read_record,
    release_path,
    strict_json,
    suspension_message,
)
from .keys import _sync_directory, _write_synced, make_private_dir
from .keys_cli import MigrationError
from .operator_auth import OperatorAuthError

RELEASES_PER_HOUR = 5  # by one operator
THIRD_TRIP = 3  # trips of one agent within TRIP_WINDOW: resume is refused
TRIP_WINDOW = timedelta(hours=24)
RELEASE_WINDOW = timedelta(hours=1)
LOCK_SECONDS = 2  # the most a read waits for the audit log's shared lock
RELEASED = "runaway_released"
TRIPPED = "runaway_tripped"
RESUMED, ENDED = "resumed", "ended"
# The longest audit log line that is parsed; a longer one is no entry these
# commands write, and is skipped.
_MAX_LINE = 64 * 1024
# A task id as create_task makes one; any other is shown as (not a name).
_TASK_ID = TASK_ID


def _audit_log(store: Path) -> Path:
    return Path(store) / "audit" / "sovereign_audit.log"


def _share(f) -> None:
    """The log's shared lock, waited for LOCK_SECONDS at most, polled
    without blocking: OSError(EAGAIN) when a writer holds it longer."""
    deadline = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise OSError(errno.EAGAIN, "the audit log's lock is held") from None
            time.sleep(0.05)


def log_entries(audit_log: Path, actions: tuple) -> Iterator[dict]:
    """The entries of the audit log with one of actions, oldest first. The
    log is opened so that a link is not followed and a FIFO is not waited
    on. Its size is taken under its shared lock, which is then let go, and
    the log is read up to that size without it: the log is only appended
    to, so an append never waits for this read, and what is appended
    meanwhile is read the next time. A last line with no newline (a write
    cut short) is not read, nor is a line longer than _MAX_LINE, and only
    lines that hold one of the action names are parsed. An absent log has
    none; a log that cannot be read is OSError."""
    try:
        fd = os.open(
            audit_log, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except FileNotFoundError:
        if plainly_absent(audit_log):
            return
        raise
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        _share(f)
        try:
            left = os.fstat(fd).st_size
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
        needles = [json.dumps(action).encode() for action in actions]
        while left > 0:
            line = f.readline(min(_MAX_LINE + 1, left))
            if not line:
                return
            left -= len(line)
            if len(line) > _MAX_LINE:
                while line and not line.endswith(b"\n") and left > 0:
                    line = f.readline(min(_MAX_LINE, left))
                    left -= len(line)
                continue
            if not line.endswith(b"\n"):
                return  # a write cut short, or beyond the size taken
            if not any(needle in line for needle in needles):
                continue
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(entry, dict) and entry.get("action") in actions:
                yield entry


# The form the kernel writes, read the same on every supported Python: a
# fraction of 3 or 6 digits or none, then Z, an offset or no zone (read as UTC).
_ENTRY_TIME = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3}|\.\d{6})?(Z|[+-]\d\d:\d\d)?",
    re.ASCII,
)


def _when(entry: dict) -> datetime | None:
    """When an entry was written, in UTC, or None when that does not read. A
    final Z is UTC, which Python reads itself only from 3.11."""
    value = entry.get("timestamp")
    if not isinstance(value, str) or not _ENTRY_TIME.fullmatch(value):
        return None
    if value[-1] == "Z":
        value = value[:-1] + "+00:00"
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _within(entry: dict, since: datetime) -> bool:
    """Whether entry was written at since or later. One whose time does not
    read counts as within: a count that cannot be told is not lowered."""
    when = _when(entry)
    return when is None or when >= since


def _details(entry: dict) -> dict:
    details = entry.get("details")
    return details if isinstance(details, dict) else {}


def open_trips(store: Path) -> list[tuple[str, dict]]:
    """(agent, pause record) of each agent a trip pauses now, by name. A
    record that does not read is an empty dict: it pauses all the same. A
    paused/ that is there and cannot be listed is ManifestError
    ("unreadable"): which trips are open cannot be told."""
    folder = pause_path(store, "x").parent
    if plainly_absent(folder):
        return []
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        raise ManifestError(
            "the pause records cannot be listed", "unreadable"
        ) from None
    found = []
    for name in names:
        agent = name.removesuffix(".json")
        if agent == name or agent_name_problem(agent):
            continue
        record = pause(store, agent)
        if record is not None:
            found.append((agent, record))
    return found


def _shown(value) -> str:
    if isinstance(value, str) and value and value.isprintable():
        return value
    return json.dumps(value)


def _span(since: datetime, now: datetime) -> str:
    """How long ago since was, in its two largest units, as `2h 5m ago`."""
    seconds = max(0, int((now - since).total_seconds()))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h ago"
    if hours:
        return f"{hours}h {minutes}m ago"
    if minutes:
        return f"{minutes}m {seconds}s ago"
    return f"{seconds}s ago"


def _age(record: dict, now: datetime) -> str:
    try:
        since = datetime.strptime(record["paused_at"], TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
    except (KeyError, TypeError, ValueError):
        return "age unknown"
    return f"paused {_span(since, now)}"


def well_formed(record: dict) -> bool:
    """Whether a pause record has the fields and the forms the kernel
    writes: a release is made from these alone."""
    return (
        record.get("version") == PAUSE_VERSION
        and isinstance(record.get("trip"), str)
        and TRIP_ID.fullmatch(record["trip"]) is not None
        and isinstance(record.get("reason"), str)
        and record["reason"] in TRIP_REASONS
        and record.get("limit") == TRIP_REASONS[record["reason"]]
        and all(
            type(record.get(k)) is int and record[k] >= 0 for k in ("count", "value")
        )
        and isinstance(record.get("task"), str)
        and record.get("source") in LIMIT_SOURCES
        and isinstance(record.get("paused_at"), str)
    )


# The most of tasks.json `agents trips` and `agents end-held` read.
TASKS_MAX = 16 * 1024 * 1024
_SEALED = b'"ngari-encrypted-v1"'
# The reasons a hold that is no trip's gives (agent_runtime), besides the
# trip reasons.
UNTRIPPED_REASONS = ("counters", "status", "delegation")


def _read_tasks(store: Path) -> tuple[dict | None, str | None]:
    """The tasks of tasks.json by id, or None with why they cannot be read
    (said in a few words): an absent file has none. An encrypted, too large,
    unreadable or unparsable file, or one that is not an object, is not read."""
    path = Path(store).parent / "agents" / "tasks" / "tasks.json"
    if plainly_absent(path):
        return {}, None
    try:
        data = read_record(path, TASKS_MAX)
    except OSError:
        return None, "tasks.json cannot be read"
    if len(data) > TASKS_MAX:
        return None, "tasks.json is too large to read here"
    if _SEALED in data[:256]:
        return None, "tasks.json is encrypted"
    try:
        tasks = strict_json(data)
    except (ValueError, RecursionError):
        return None, "tasks.json does not read"
    if not isinstance(tasks, dict):
        return None, "tasks.json does not read"
    return tasks, None


def _tripped(held: dict) -> bool:
    """Whether a hold carries a trip id in the form the kernel makes: one
    `agents release` can release. Any other trip text is no trip's."""
    trip = held.get("trip")
    return isinstance(trip, str) and TRIP_ID.fullmatch(trip) is not None


def _held_hold(task):
    """The `held` of a task whose status is held: its dict, or None when it is
    no object. False for a task that is not held."""
    if not isinstance(task, dict) or task.get("status") != "held":
        return False
    held = task.get("held")
    return held if isinstance(held, dict) else None


def _since(held: dict, now: datetime) -> str:
    """When a hold was set, as `2h 5m ago`; `time not recorded` when it has
    no `since`, and `time does not read` when it has one that is not a time."""
    if held.get("since") is None:
        return "time not recorded"
    when = _time_of(held.get("since"))
    return _span(when, now) if when else "time does not read"


def _reason_of(held: dict) -> str:
    """A hold's reason when it is a trip reason or counters, status or
    delegation, else `(not a reason)`: what tasks.json holds is not shown."""
    reason = held.get("reason")
    if isinstance(reason, str) and (
        reason in TRIP_REASONS or reason in UNTRIPPED_REASONS
    ):
        return reason
    return "(not a reason)"


def _end_state(store: Path, task: str, held: dict) -> str:
    """`none` when no end of task is filed, `filed` when the end filed names
    this hold (the scheduler applies it) and `mismatch` for a file that does
    not read or names another task or hold (the scheduler never applies it).
    The file is read as the scheduler reads it."""
    try:
        end = ended_record(store, task)
    except (OSError, ValueError, RecursionError):
        return "mismatch"
    if end is None:
        return "none"
    same = end == {"reason": held.get("reason"), "since": held.get("since")}
    return "filed" if same else "mismatch"


def held_tasks(store: Path, now: datetime | None = None) -> tuple[list[str], bool]:
    """A line for each task tasks.json holds with no trip id (a hold for
    counters, status or delegation that do not read, or for a trip reason
    whose trip id was never filed or is not in the form the kernel makes),
    none of which `agents release` can release; `agents end-held` ends one.
    A task held whose `held` is no object is listed as one that cannot be
    ended by command. The second value says whether one is open: a hold
    whose end is filed and names it is listed and is not open, and a filed
    end that does not match the hold leaves it open. An encrypted, unreadable
    or too large tasks.json is said in a line, and finds none; an absent one
    finds none and says nothing."""
    now = now or datetime.now(timezone.utc)
    tasks, problem = _read_tasks(store)
    if tasks is None:
        return [f"{problem}: tasks held with no trip id are not listed"], False
    lines, opened = [], False
    for task_id, task in sorted(tasks.items()):
        held = _held_hold(task)
        if held is False or (held is not None and _tripped(held)):
            continue
        named = _TASK_ID.fullmatch(task_id) is not None
        shown = task_id if named else "(not a name)"
        agent = task.get("agent_id")
        agent = agent if not agent_name_problem(agent) else "(not a name)"
        if held is None:
            opened = True
            lines.append(
                f"task {shown}  agent {agent}  held, its hold does not read, no "
                "trip id: it cannot be ended by command"
            )
            continue
        head = (
            f"task {shown}  agent {agent}  held ({_reason_of(held)}) "
            f"{_since(held, now)}"
        )
        end = _end_state(store, task_id, held) if named else "none"
        if end == "filed":
            lines.append(
                f"{head}, no trip id: its end is filed; the scheduler ends it at "
                "its next pass"
            )
            continue
        opened = True
        if end == "mismatch":
            lines.append(
                f"{head}, no trip id: its end record does not match the hold: remove it"
            )
            continue
        advice = (
            f"end it with `agents end-held {task_id}`"
            if named
            else "it cannot be ended by command"
        )
        lines.append(f"{head}, no trip id: {advice}")
    return lines, opened


def trips(store: Path, now: datetime | None = None) -> tuple[list[str], bool]:
    """A line per open trip and per task held with no trip id, and whether
    any is open or held so."""
    now = now or datetime.now(timezone.utc)
    found = open_trips(store)
    held, stuck = held_tasks(store, now)
    if not found:
        return ([] if stuck else ["no open trips"]) + held, stuck
    lines = []
    for agent, record in found:
        if not well_formed(record):
            lines.append(
                f"{agent}: paused by a record that does not read; it cannot be "
                "released by command, and removing it lifts the pause"
            )
            continue
        task = record["task"] if _TASK_ID.fullmatch(record["task"]) else "(not a name)"
        lines.append(
            f"{record['trip']}  {agent}  task {task}  {record['reason']} "
            f"({record['limit']} {record['count']} of {record['value']}, "
            f"{record['source']})  {_age(record, now)}"
        )
    return lines + held, True


class _History:
    """What one release is counted against: the trips of the agent in
    TRIP_WINDOW other than this one, from the log's runaway_tripped
    entries; the releases each operator made in RELEASE_WINDOW and the
    ceilings already raised for the task, from the log's runaway_released
    entries and from the release records on disk, each trip counted once,
    so a release whose entry could not be written still counts. Only text
    is taken from the log or a record as an operator, a trip or a limit:
    a value of any other type counts for nothing and raises nothing."""

    def __init__(
        self, store: Path, agent: str, trip: str, task: str, now: datetime,
        records: list | None = None,
    ):  # fmt: skip
        self.trips = 0
        self.releases: dict[str, int] = {}
        self.extended: set[str] = set()
        trips_since, releases_since = now - TRIP_WINDOW, now - RELEASE_WINDOW
        logged: set[str] = set()
        for entry in log_entries(_audit_log(store), (TRIPPED, RELEASED)):
            details = _details(entry)
            if entry["action"] == TRIPPED:
                if (
                    details.get("agent") == agent
                    and details.get("trip") != trip
                    and _within(entry, trips_since)
                ):
                    self.trips += 1
                continue
            if isinstance(details.get("trip"), str):
                logged.add(details["trip"])
            self._count(entry.get("actor"), _when(entry), releases_since)
            if entry.get("resource") == task and isinstance(details.get("extend"), str):
                self.extended.add(details["extend"])
        if records is None:
            records = list(release_records(store))
        for record, filed in records:
            if not isinstance(record.get("trip"), str) or record["trip"] in logged:
                continue
            by = record.get("by")
            user = by.get("user") if isinstance(by, dict) else None
            # A time that does not read is the file's: a damaged record ages out.
            when = _time_of(record.get("released_at")) or filed
            self._count(user, when, releases_since)
            if record.get("task") == task and isinstance(record.get("extend"), str):
                self.extended.add(record["extend"])

    def _count(self, user, when: datetime | None, since: datetime) -> None:
        """Count a release by user made at when; one whose time does not
        read counts as recent."""
        if isinstance(user, str) and (when is None or when >= since):
            self.releases[user] = self.releases.get(user, 0) + 1


def _time_of(value) -> datetime | None:
    """A record's time in TIME_FORMAT, in UTC, or None when it does not read."""
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# The release records read for one release: the newest by the time each
# file was written.
RECORDS_READ = 5000


def release_records(store: Path) -> Iterator[tuple[dict, datetime]]:
    """Each of the newest RECORDS_READ release records filed under
    paused/released/ that reads as a JSON object, with the time its file
    was written, newest first; one that does not read, or is not a regular
    file (read_record refuses it), is passed over. The listing keeps no more than RECORDS_READ names
    at a time, and each record is read as the other agent records are, up
    to their size limit."""
    folder = release_path(store, "0" * 16).parent
    if plainly_absent(folder):
        return
    with os.scandir(folder) as found:
        newest = heapq.nlargest(RECORDS_READ, _filed(found))
    for mtime, name in newest:
        try:
            record = strict_json(read_record(folder / name))
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(record, dict):
            yield record, datetime.fromtimestamp(mtime, timezone.utc)


def _filed(found) -> Iterator[tuple[float, str]]:
    """(time written, name) of each entry named as a record; one that is not
    a regular file is refused when it is read."""
    for entry in found:
        if entry.name.startswith(".") or not entry.name.endswith(".json"):
            continue
        try:
            yield entry.stat(follow_symlinks=False).st_mtime, entry.name
        except OSError:
            continue


def _refuse(store: Path, actor: str, agent: str, trip: str, reason: str, message: str):
    """Record a refused release and raise it. The details are fixed words and
    the trip id."""
    append_audit(
        _audit_log(store),
        "runaway_release_refused",
        actor,
        agent,
        {"reason": reason, "trip": trip},
    )
    raise MigrationError(message)


def _typed_name(prompt: str) -> str:
    """A line typed at the terminal, or OSError when standard input is not a
    terminal: the name is typed by a person, never read from a file."""
    if not sys.stdin.isatty():
        raise OSError(errno.ENOTTY, "standard input is not a terminal")
    sys.stderr.write(prompt)
    sys.stderr.flush()
    return sys.stdin.readline(256).rstrip("\r\n")


def _find(store: Path, trip: str) -> tuple[str, dict] | None:
    for agent, record in open_trips(store):
        if record.get("trip") == trip:
            return agent, record
    return None


def _checked(
    store: Path, agent: str, trip: str, record: dict, outcome: str,
    extend: tuple[str, int] | None, now: datetime, records: list,
) -> _History:  # fmt: skip
    """The history the release is counted against, once every rule that can
    be told before the card holds; each refusal is recorded and raised. The
    release records are read once for a release and given here."""
    limit = record["limit"]
    history = _History(store, agent, trip, record["task"], now, records)
    if outcome == RESUMED:
        if history.trips + 1 >= THIRD_TRIP:
            _refuse(
                store, "unknown", agent, trip, "third trip",
                f"{agent} tripped {history.trips + 1} times in 24 hours: the task can "
                "only be ended (--end); sponsor the agent again with new limits",
            )  # fmt: skip
        ceiling = limit in CEILINGS
        if ceiling and extend is None:
            _refuse(
                store, "unknown", agent, trip, "no extend",
                f"the trip passed the ceiling {limit}: resume it with --extend "
                f"{limit} N, at most {record['value']}, or end it",
            )  # fmt: skip
        if extend is not None:
            key, more = extend
            if not ceiling:
                _refuse(
                    store, "unknown", agent, trip, "not a ceiling",
                    f"the trip is a breaker trip ({record['reason']}): resume it "
                    "without --extend",
                )  # fmt: skip
            if key != limit:
                _refuse(
                    store, "unknown", agent, trip, "wrong limit",
                    f"the trip passed {limit}; --extend raises that ceiling only",
                )  # fmt: skip
            if (
                not 1 <= more <= record["value"]
                or record["value"] + more > RANGES[key][1]
            ):
                _refuse(
                    store, "unknown", agent, trip, "too large",
                    f"--extend {key} raises it by at most its own value, "
                    f"{record['value']}, within {RANGES[key][1]}",
                )  # fmt: skip
            if key in history.extended:
                _refuse(
                    store, "unknown", agent, trip, "extended",
                    f"{key} of this task was raised once already; end it instead",
                )  # fmt: skip
    elif extend is not None:
        raise MigrationError("--extend goes with --resume")
    return history


def release(
    store: Path,
    environ: Mapping[str, str],
    trip: str,
    outcome: str,
    extend: tuple[str, int] | None,
    pin_file: str | None,
    signed_by_card: Callable[..., dict],
    now: datetime | None = None,
) -> list[str]:
    """Release an open trip with the operator's card: resume puts the held
    task back to pending and needs the sponsor role (when roles are set),
    end ends it and needs any named operator. Either lifts the agent's
    pause. Each refusal is recorded as runaway_release_refused with a fixed
    reason, before the PIN where it can be told then; a release is recorded
    as runaway_released."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(trip, str) or not TRIP_ID.fullmatch(trip):
        raise MigrationError("a trip id is 16 hex digits, as `agents trips` shows it")
    found = _find(store, trip)
    if found is None:
        released = not plainly_absent(release_path(store, trip))
        word = "released" if released else "not open"
        _refuse(
            store, "unknown", "-", trip, word,
            f"trip {trip} is {'released already' if released else 'not open'}",
        )  # fmt: skip
    agent, record = found
    if not well_formed(record):
        _refuse(
            store, "unknown", agent, trip, "damaged",
            f"the pause record of {agent} does not read; it cannot be released by "
            "command, and removing it lifts the pause",
        )  # fmt: skip
    task = record["task"]
    records = list(release_records(store))
    _checked(store, agent, trip, record, outcome, extend, now, records)
    try:
        typed = _typed_name(f"Type the agent's name to release trip {trip}: ")
    except OSError:
        _refuse(
            store, "unknown", agent, trip, "no terminal",
            "the agent's name is typed at a terminal before the PIN",
        )  # fmt: skip
    if typed != agent:
        _refuse(
            store, "unknown", agent, trip, "name",
            "the name typed is not the paused agent's; nothing was released",
        )  # fmt: skip
    # Read again after the prompt, right before the card: a release made
    # meanwhile counts.
    history = _checked(store, agent, trip, record, outcome, extend, now, records)
    body = {
        "version": PAUSE_VERSION,
        "action": "release",
        "trip": trip,
        "agent": agent,
        "task": task,
        "outcome": outcome,
        "extend": extend[0] if extend else None,
        "extend_by": extend[1] if extend else None,
    }

    def message(signed: dict) -> bytes:
        # Asked once the card names its operator and before the PIN is used.
        user = signed["by"]["user"]
        if history.releases.get(user, 0) >= RELEASES_PER_HOUR:
            raise OperatorAuthError(
                f"{user} made {RELEASES_PER_HOUR} releases in the last hour; another "
                "operator releases this trip, or wait",
                "rate",
                signed["by"]["fingerprint"],
            )
        return suspension_message(signed)

    facts = signed_by_card(
        store, environ, pin_file, body, agent, "runaway_release_refused",
        role=SPONSOR_ROLE if outcome == RESUMED else None,
        purpose=f"release trip {trip} of agent {agent}", message=message,
    )  # fmt: skip
    # The card signed for the trip open before the PIN.
    again = _find(store, trip)
    if again is None or again[1] != record:
        raise MigrationError(
            f"trip {trip} changed while the card signed; nothing was released"
        )
    kept = {
        **record,
        **body,
        "released_at": now.strftime(TIME_FORMAT),
        "signature": facts["signature"],
    }
    _file_release(store, trip, kept)
    # From here on the trip is released: a failure says so, and exits 1.
    try:
        lifted = _lift(store, agent, trip)
        details = {
            "trip": trip,
            "outcome": outcome,
            "operator": facts["user"],
            "agent": agent,
            "fingerprint": facts["fingerprint"],
        }
        if extend:
            details |= {"extend": extend[0], "extend_by": extend[1]}
        resource = task if _TASK_ID.fullmatch(task) else "(not a name)"
        by = f"{facts['name']} ({facts['user']})"
        append_audit(
            _audit_log(store), "runaway_released", facts["user"], resource, details
        )
    except OSError:
        raise MigrationError(
            f"trip {trip} is released, but the audit entry could not be written. "
            "Fix the audit log."
        ) from None
    except Exception as exc:  # noqa: BLE001 - the release stands and is said
        raise MigrationError(
            f"trip {trip} is released: its release record is filed and the trip "
            f"pauses nothing, but what follows failed with {type(exc).__name__}"
        ) from None
    if not lifted:
        raise MigrationError(
            f"trip {trip} is released and pauses nothing, and its release is "
            "recorded, but the pause lock of agents/paused could not be had: the "
            "pause record is left in place; it pauses nothing"
        )
    if outcome == ENDED:
        lines = [
            (
                f"trip {trip} released by {by}: {agent}'s pause is lifted; the "
                "scheduler ends the task the trip held at its next pass, and "
                "where no task is held under the trip nothing ends"
            )
        ]
        if history.trips + 1 >= THIRD_TRIP:
            lines.append(
                f"{agent} tripped {history.trips + 1} times in 24 hours; its other "
                "queued tasks run now under the same limits: sponsor it again with "
                "new limits, or suspend it, to change that"
            )
        return lines
    raised = f"; {extend[0]} raised by {extend[1]} for this task" if extend else ""
    return [
        (
            f"trip {trip} released by {by}: {agent}'s pause is lifted, and its "
            f"task returns to pending at the scheduler's next pass{raised}"
        )
    ]


END_REFUSED = "held_task_end_refused"
HELD_ENDED = "held_task_ended"


def _refuse_end(store: Path, task: str, reason: str, message: str):
    """Record a refused end and raise it. The details are fixed words and
    the task id."""
    append_audit(
        _audit_log(store),
        END_REFUSED,
        "unknown",
        task,
        {"reason": reason, "task": task},
    )
    raise MigrationError(message)


def _the_hold(store: Path, task: str) -> tuple[str, dict | None, str]:
    """What tasks.json holds for task: (state, hold, agent). The state is
    `unreadable` (the file cannot be read, with the hold None and the agent
    the words why), `unknown` (no such task), `not held`, `trip` (held under
    a trip id in the form the kernel makes), `filed` (an end that names the
    hold is filed), `filed, does not match` (a file is there that does not
    read or names another task or hold) or `open`, the hold of a task held
    with no trip id that no end is filed for. The agent is the task's agent
    id when it is a name, else (not a name)."""
    tasks, problem = _read_tasks(store)
    if tasks is None:
        return "unreadable", None, str(problem)
    entry = tasks.get(task)
    if entry is None:
        return "unknown", None, "-"
    agent = entry.get("agent_id") if isinstance(entry, dict) else None
    agent = agent if not agent_name_problem(agent) else "(not a name)"
    held = entry.get("held") if isinstance(entry, dict) else None
    if not isinstance(entry, dict) or entry.get("status") != "held":
        return "not held", None, agent
    if not isinstance(held, dict):
        return "unreadable", None, "the hold of the task does not read"
    if _tripped(held):
        return "trip", held, agent
    since = held.get("since")
    if not isinstance(held.get("reason"), str) or not (
        since is None or isinstance(since, str)
    ):
        return "unreadable", None, "the hold of the task does not read"
    end = _end_state(store, task, held)
    if end == "mismatch":
        return "filed, does not match", held, agent
    return ("filed" if end == "filed" else "open"), held, agent


def end_held(
    store: Path,
    environ: Mapping[str, str],
    task: str,
    pin_file: str | None,
    signed_by_card: Callable[..., dict],
    now: datetime | None = None,
) -> list[str]:
    """End a task held with no trip id with the operator's card: the end is
    filed as sovereign/agents/ended/<task>.json, and the kernel's scheduler
    ends the task at its next pass. A task so held is only ever ended: its
    status, counters or delegation may not be what they were, so it is not
    run again; the application creates new work as a new task. Any named
    operator may end one. Each refusal is recorded as held_task_end_refused
    with a fixed reason and the task id, before the PIN where it can be told
    then; an end is recorded as held_task_ended, with the hold's reason only
    when it is one the kernel sets, else `(not a reason)`."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(task, str) or not _TASK_ID.fullmatch(task):
        raise MigrationError("a task id is as `agents trips` shows it")
    state, held, agent = _the_hold(store, task)
    _refused_hold(store, task, state, agent)
    try:
        typed = _typed_name(
            f"Type the first 8 characters of the task id to end task {task}: "
        )
    except OSError:
        _refuse_end(
            store, task, "no terminal",
            "the first 8 characters of the task id are typed at a terminal before "
            "the PIN",
        )  # fmt: skip
    if typed != task[:8]:
        _refuse_end(
            store, task, "typed",
            "what was typed is not the first 8 characters of the task id; nothing "
            "was ended",
        )  # fmt: skip
    # Read again after the prompt, right before the card.
    state, held, agent = _the_hold(store, task)
    _refused_hold(store, task, state, agent)
    body = {
        "version": ENDED_VERSION,
        "action": "end-held",
        "task": task,
        "agent": agent,
        "reason": held["reason"],
        "since": held.get("since"),
    }
    facts = signed_by_card(
        store, environ, pin_file, body, task, END_REFUSED,
        role=None, purpose=f"end held task {task}",
    )  # fmt: skip
    # The card signed for the hold read before the PIN.
    again = _the_hold(store, task)
    if again != ("open", held, agent):
        raise MigrationError(
            f"task {task} changed while the card signed; nothing was ended"
        )
    kept = {
        **body,
        "ended_at": now.strftime(TIME_FORMAT),
        "signature": facts["signature"],
    }
    _file_once(
        ended_path(store, task), kept, f"an end of task {task} was filed meanwhile"
    )
    # From here on the end is filed: a failure says so, and exits 1.
    by = f"{facts['name']} ({facts['user']})"
    try:
        append_audit(
            _audit_log(store), HELD_ENDED, facts["user"], task,
            {
                "reason": _reason_of(held),
                "agent": agent,
                "operator": facts["user"],
                "fingerprint": facts["fingerprint"],
            },
        )  # fmt: skip
    except OSError:
        raise MigrationError(
            f"the end of task {task} is filed, but the audit entry could not be "
            "written. Fix the audit log."
        ) from None
    except Exception as exc:  # noqa: BLE001 - the end stands and is said
        raise MigrationError(
            f"the end of task {task} is filed, but what follows failed with "
            f"{type(exc).__name__}"
        ) from None
    return [
        (
            f"task {task} ended by {by}: the scheduler ends it at its next pass, if "
            "the task is still held with this hold"
        )
    ]


def _refused_hold(store: Path, task: str, state: str, note: str) -> None:
    """Refuse, and record, an end for a state other than open; note says why
    a tasks.json that is not read is not."""
    if state == "open":
        return
    words = {
        "unreadable": f"{note}: nothing can be ended by command",
        "unknown": f"no task {task} is in tasks.json",
        "not held": f"task {task} is not held",
        "trip": (
            f"task {task} is held under a trip: release it with `agents release "
            "TRIP --resume` or `--end` (agents trips)"
        ),
        "filed": f"an end of task {task} is filed already",
        "filed, does not match": (
            f"the end record of task {task} does not match its hold: remove it "
            "from sovereign/agents/ended/"
        ),
    }
    _refuse_end(store, task, state, words[state])


def _file_release(store: Path, trip: str, record: dict) -> None:
    """File the release under the trip's id, complete or not at all: from
    then on the trip pauses nothing. A trip is released once."""
    _file_once(release_path(store, trip), record, f"trip {trip} was released meanwhile")


def _file_once(path: Path, record: dict, meanwhile: str) -> None:
    """File record at path, complete or not at all and once: it is written
    to a private file and linked into place, and a record there already is
    MigrationError(meanwhile)."""
    make_private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        _write_synced(fd, canonical(record) + b"\n")
        try:
            os.link(tmp, path)
        except FileExistsError:
            raise MigrationError(meanwhile) from None
        _sync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def _lift(store: Path, agent: str, trip: str) -> bool:
    """Remove the pause record of a released trip, when it is still the
    record under the agent's name, under the pause lock. False, with the
    record left in place, when the lock cannot be had: the trip is released
    and pauses nothing all the same. A record that cannot be read is left
    too; one left behind pauses nothing, and the next trip of the agent
    replaces it."""
    path = pause_path(store, agent)
    # A record filed meanwhile waits for the lock, and stays.
    with pause_lock(store) as held:
        if not held:
            return False
        with contextlib.suppress(OSError, ValueError, RecursionError, AttributeError):
            if strict_json(read_record(path)).get("trip") == trip:
                os.unlink(path)
                _sync_directory(path.parent)
    return True
