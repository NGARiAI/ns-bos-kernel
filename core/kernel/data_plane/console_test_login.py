"""The PIN-only test login of the console (docs/CONSOLE_API.md,
docs/CHANGE_REQUESTS.md).

A test login admits one named operator to a read-only console session on a
PIN alone, for at most 24 hours, from the loopback address only. It exists
only inside a console version that a card-signed `console.test_login` change
made, and counts only while the audit log holds that version's entries. The
PIN is made by the command line, is shown once and is never stored: the
version holds the user, the hours, a salt, the iteration count and the
PBKDF2-HMAC-SHA-256 output.

test_login_state.json, beside the versions, counts the consecutive failures
for the enabling change and holds an off switch. It is written, synced,
before a reply goes out, and a count that cannot be written refuses the
attempt. A state file that is missing, unreadable, or names another change
means the test login is off. A lock, an expiry, a turn-off by the operator and
a version that does not hold the login are each recorded as
`console_test_login_disabled`, which the kernel reads at start, so a lock
outlives the state file.
"""

import contextlib
import fcntl
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import console_settings as cs
from . import rng
from .agent_manifest import TIME_FORMAT, strict_json
from .console_trust import CLOCK_SLACK
from .keys import make_private_dir

logger = logging.getLogger("ns_bos_kernel")

STATE_FILE = "test_login_state.json"
STATE_LOCK = "test_login_state.lock"
STATE_VERSION = 1
MAX_STATE_BYTES = 4096
# 32 symbols with no I, L, O or U, so that none reads as another: the alphabet
# the confirm codes use. Sixteen of them are 80 bits.
PIN_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
PIN_LENGTH = 16
SALT_BYTES = 16
OUTPUT_BYTES = 32
FAILURE_LIMIT = 3
FAILURE_WINDOW_SECONDS = 15 * 60
ATTEMPT_INTERVAL_SECONDS = 2.0
LOOPBACK_SOURCES = ("127.0.0.1", "::1")
OFF_REASONS = ("expired", "operator", "locked", "version", "console off")
# How long after the end time the timer fires, so the clock has passed it.
TIMER_SLACK_SECONDS = 0.5


def _boot() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def boot_id() -> str:
    """The id of this boot of the machine, or `-` where it cannot be read: a
    deadline on the boot clock means something only within one boot."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return f.read(64).strip() or "-"
    except OSError:
        return "-"


def parse_entry_time(text) -> datetime | None:
    """The time of an audit entry, or None."""
    try:
        moment = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _now(wall: Callable[[], float]) -> datetime:
    return datetime.fromtimestamp(wall(), timezone.utc)


def parse_end(text) -> datetime | None:
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


# -- the PIN and its verifier -------------------------------------------------


def mint_pin(environ: Mapping[str, str] | None = None) -> str:
    """A PIN of PIN_LENGTH symbols (80 bits) from the approved generator."""
    bits = int.from_bytes(rng.random_bytes(PIN_LENGTH * 5 // 8, environ), "big")
    return "".join(PIN_ALPHABET[(bits >> (5 * i)) & 31] for i in range(PIN_LENGTH))


def display_pin(pin: str) -> str:
    """The PIN in groups of four, as it is shown."""
    return "-".join(pin[i : i + 4] for i in range(0, len(pin), 4))


def normalise(text: str) -> str:
    """What a typed or pasted PIN is compared as: no spaces or hyphens, upper
    case."""
    return "".join(text.split()).replace("-", "").upper()


def derive(pin: str, salt: bytes) -> bytes:
    """The PBKDF2-HMAC-SHA-256 output of the PIN."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode("utf-8", "replace"),
        salt,
        cs.TEST_LOGIN_ITERATIONS,
        dklen=OUTPUT_BYTES,
    )


def make_value(
    user: str,
    hours: int,
    reason: str,
    pin: str,
    environ: Mapping[str, str] | None = None,
) -> dict:
    """The value a console.test_login change sets: nothing in it but the
    verifier lets anyone find the PIN."""
    salt = rng.random_bytes(SALT_BYTES, environ)
    value = {
        "user": user,
        "hours": hours,
        "reason": reason,
        "salt": salt.hex(),
        "iterations": cs.TEST_LOGIN_ITERATIONS,
        "pbkdf2": derive(pin, salt).hex(),
    }
    problem = cs.test_login_problem(value)
    if problem:
        raise ValueError(f"the test login is not valid: {problem}")
    return value


def pin_matches(login: Mapping, text: str) -> bool:
    """Whether text, as typed, is the PIN the login's verifier holds."""
    got = derive(normalise(text), bytes.fromhex(login["salt"]))
    return hmac.compare_digest(got, bytes.fromhex(login["pbkdf2"]))


def loopback_source(source) -> bool:
    return isinstance(source, str) and source in LOOPBACK_SOURCES


# -- the state file ----------------------------------------------------------------


def state_path(store: Path) -> Path:
    return cs.console_dir(store) / STATE_FILE


@contextlib.contextmanager
def state_lock(store: Path):
    """Exclusive while the state file is read and written, by the kernel and
    by the command line's off switch."""
    make_private_dir(cs.console_dir(store))
    fd = os.open(
        cs.console_dir(store) / STATE_LOCK,
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
        0o600,
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _state_valid(record) -> bool:
    return (
        isinstance(record, dict)
        and set(record)
        == {"version", "change", "off", "locked", "failures", "boot_id", "deadline"}
        and record["version"] == STATE_VERSION
        and type(record["version"]) is int
        and cs._is_change_id(record["change"])
        and type(record["off"]) is bool
        and type(record["locked"]) is bool
        and isinstance(record["failures"], list)
        and len(record["failures"]) <= FAILURE_LIMIT
        and all(type(t) is int and t >= 0 for t in record["failures"])
        and (record["boot_id"] is None or isinstance(record["boot_id"], str))
        and (
            record["deadline"] is None
            or (type(record["deadline"]) in (int, float) and record["deadline"] >= 0)
        )
    )


def read_state(store: Path) -> dict | None:
    """The state file, or None when it is missing, cannot be read or is not
    one: all of which mean the test login is off."""
    try:
        record = strict_json(cs.read_regular(state_path(store), MAX_STATE_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    return record if _state_valid(record) else None


def write_state(
    store: Path,
    change: str,
    *,
    off=False,
    locked=False,
    failures=(),
    boot_id=None,
    deadline=None,
) -> None:
    """The state, synced to disk, in place of what was there. boot_id and
    deadline are the boot clock reading at which the login ends, and the boot
    it is a reading of. OSError when it cannot be written. The caller holds the
    state lock."""
    record = {
        "version": STATE_VERSION,
        "change": change,
        "off": off,
        "locked": locked,
        "failures": list(failures),
        "boot_id": boot_id,
        "deadline": deadline,
    }
    cs.write_atomic(
        state_path(store), (json.dumps(record, sort_keys=True) + "\n").encode()
    )


def init_state(store: Path, change: str) -> None:
    """A clean state for a new enable: no failures, not off. Called by the
    change engine when it makes the version."""
    with state_lock(store):
        write_state(store, change)


def switch_off(store: Path, mac_key=None) -> list[str]:
    """Set the off switch of the test login in force. It needs no card: the
    switch only turns the login off, and nothing here sets it on. The kernel
    acts at its next tick. Lines to show."""
    state = cs.scan(store, mac_key)
    base = cs.load_backed(store, state, state.expected)
    login = cs.effective(base.settings)["test_login"]
    if login is None or "change" not in login:
        return ["the test login is not on"]
    with state_lock(store):
        held = read_state(store)
        if held is None or held["change"] != login["change"]:
            return ["the test login is already off: it has no state of its own"]
        if held["off"]:
            return ["the test login is already switched off"]
        write_state(
            store,
            held["change"],
            off=True,
            locked=held["locked"],
            failures=held["failures"],
            boot_id=held["boot_id"],
            deadline=held["deadline"],
        )
    return [
        f"test login for {login['user']} switched off",
        "the kernel ends its sessions and records it at its next tick",
    ]


def in_force(login, scan: cs.Scan, now: datetime) -> bool:
    """Whether the test login in the settings is on as far as the audit log
    shows: its enabling entry is there for the same end time and user, no
    entry turned it off, and its end time has not come. Used where being wrong
    must mean on, as the refusal to change the bind."""
    if (
        not isinstance(login, dict)
        or "change" not in login
        or cs.test_login_problem(login, stored=True)
    ):
        return False
    change = login["change"]
    entry = scan.test_enabled.get(change)
    if (
        change in scan.test_off
        or entry is None
        or entry["expires_at"] != login["expires_at"]
        or entry["user"] != login["user"]
    ):
        return False
    end = parse_end(login["expires_at"])
    return end is not None and now < end


# -- the kernel's side ---------------------------------------------------------------


class PinRefusal(Exception):
    """An attempt refused. reason is one of the console API's reasons."""

    def __init__(self, reason: str, user: str = "-"):
        super().__init__(reason)
        self.reason, self.user = reason, user


@dataclass
class Attempt:
    """What an attempt that was counted came to."""

    ok: bool
    user: str
    failures: int
    locked: bool
    login: dict


class PinLogin:
    """The kernel's view of the test login: whether it is on, the attempts at
    it, and the writing of its entries. audit(action, actor, resource,
    details) writes a keyed entry and raises when it cannot. settings() gives
    (version number, effective settings) of the version in force."""

    def __init__(
        self,
        store: Path,
        *,
        audit: Callable[[str, str, str, dict], None],
        mac_key: Callable[[], bytes] | None = None,
        settings: Callable[[], tuple[int, dict]],
        wall: Callable[[], float] = time.time,
        mono: Callable[[], float] = _boot,
        environ: Mapping[str, str] | None = None,
        timers: bool = True,
        boot: Callable[[], str] = boot_id,
    ):
        self.store = Path(store)
        self._audit = audit
        self._mac_key = mac_key
        self._settings = settings
        self._wall, self._mono, self._boot_id = wall, mono, boot
        self._environ = environ
        self._timers = timers
        self._lock = threading.RLock()
        self._attempts = threading.Lock()
        self._loaded = False
        self._enabled: dict[str, dict] = {}
        self._off: dict[str, str] = {}
        self._unwritten: list[tuple[str, str, str]] = []
        self._deadline: dict[str, float] = {}
        self._timer: threading.Timer | None = None
        self._scan_seen: cs.Scan | None = None

    # -- what the log says -----------------------------------------------------

    def _rescan(self) -> cs.Scan:
        """What the log says now. The reader keeps what it has read and takes
        up only what was appended, and reads again from the start when the
        log is shorter than before."""
        key = self._mac_key() if callable(self._mac_key) else self._mac_key
        found = cs.scan(self.store, key)
        with self._lock:
            self._scan_seen = found
        return found

    def _load(self) -> None:
        with self._lock:
            if self._loaded:
                return
            found = self._rescan()
            for change, entry in found.test_enabled.items():
                self._enabled[change] = {
                    **entry,
                    "at": parse_entry_time(entry.get("at")),
                }
            for change, why in found.test_off.items():
                self._off.setdefault(change, why)
            self._loaded = True

    def enabled(self, change: str, user: str, expires_at: str) -> None:
        """The engine has written the enabling entry: the login counts, and
        the timer is set for its end."""
        self._load()
        now = _now(self._wall)
        with self._lock:
            self._enabled[change] = {"user": user, "expires_at": expires_at, "at": now}
        with contextlib.suppress(Exception):
            self._rescan()
        end = parse_end(expires_at)
        if end is not None:
            self._deadline_for(change, end, now)
        self._arm(expires_at)

    # -- the time -----------------------------------------------------------------

    def _deadline_for(self, change: str, end: datetime, now: datetime) -> float:
        """The reading of the boot clock at which the login ends. Made when the
        login is first seen from the time left, and kept in the state file with
        the boot it belongs to, so that a restart within the same boot keeps
        it and a wall clock set back meanwhile does not stretch the login."""
        with self._lock:
            held = self._deadline.get(change)
        if held is not None:
            return held
        fresh = self._mono() + max(0.0, (end - now).total_seconds())
        deadline, boot = fresh, self._boot_id()
        real = boot != "-"  # an unreadable boot id names no boot
        try:
            with state_lock(self.store):
                state = read_state(self.store)
                if state is not None and state["change"] == change:
                    if (
                        real
                        and state["boot_id"] == boot
                        and state["deadline"] is not None
                    ):
                        # An edited, later deadline never loosens the bound.
                        deadline = min(state["deadline"], fresh)
                    else:
                        write_state(
                            self.store,
                            change,
                            off=state["off"],
                            locked=state["locked"],
                            failures=state["failures"],
                            boot_id=boot if real else None,
                            deadline=fresh,
                        )
        except OSError:
            pass
        with self._lock:
            return self._deadline.setdefault(change, deadline)

    def _expired(self, login: dict) -> bool:
        """Whether the login has ended: by the wall clock, by the boot clock,
        or because the wall clock reads earlier than the enabling entry (it was
        set back, and no time can be told from it)."""
        end = parse_end(login["expires_at"])
        if end is None:
            return True
        now = _now(self._wall)
        if now >= end:
            return True
        with self._lock:
            started = (self._enabled.get(login["change"]) or {}).get("at")
        if started is not None and now < started - timedelta(seconds=CLOCK_SLACK):
            return True
        return self._mono() >= self._deadline_for(login["change"], end, now)

    def _arm(self, expires_at: str) -> None:
        end = parse_end(expires_at)
        if not self._timers or end is None:
            return
        left = max(0.0, (end - _now(self._wall)).total_seconds())
        with self._lock:
            self._cancel()
            timer = threading.Timer(left + TIMER_SLACK_SECONDS, self._fired)
            timer.daemon = True
            self._timer = timer
            timer.start()

    def _cancel(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _fired(self) -> None:
        with contextlib.suppress(Exception):
            self.tick()

    def close(self) -> None:
        with self._lock:
            self._cancel()

    # -- turning off -----------------------------------------------------------------

    def _mark_off(self, change: str, user: str, reason: str) -> None:
        """Off at once in memory, and the entry written now or at the next
        tick that can write it."""
        with self._lock:
            if change in self._off:
                return
            self._off[change] = reason
            self._unwritten.append((change, user, reason))
        self._flush_entries()

    def _flush_entries(self) -> None:
        with self._lock:
            waiting, self._unwritten = self._unwritten, []
        kept = []
        for change, user, reason in waiting:
            try:
                self._audit(
                    "console_test_login_disabled",
                    "kernel",
                    user,
                    {"change": change, "reason": reason},
                )
            except Exception:  # noqa: BLE001 - tried again at the next tick
                kept.append((change, user, reason))
        if kept:
            with self._lock:
                self._unwritten[:0] = kept

    def _status(self, login: dict, fresh: bool = False) -> str | None:
        """None when the login is on, else why it is not. A login that ended
        or was turned off is recorded, once. The log's entries are read again
        for an attempt (fresh) and kept from the last tick otherwise; the same
        predicate as the posture check decides, so an enabling entry cut from
        the log ends the login."""
        self._load()
        change = login.get("change")
        if change is None or cs.test_login_problem(login, stored=True):
            return "version"
        with self._lock:
            if change in self._off:
                return self._off[change]
            known = self._enabled.get(change)
        if (
            known is None
            or known["expires_at"] != login["expires_at"]
            or known["user"] != login["user"]
        ):
            return "version"
        if self._expired(login):
            self._mark_off(change, login["user"], "expired")
            return "expired"
        try:
            scan = (
                self._rescan() if fresh or self._scan_seen is None else self._scan_seen
            )
        except Exception:  # noqa: BLE001 - a log that cannot be read backs nothing
            return "version"
        if not in_force(login, scan, _now(self._wall)):
            return "version"
        with state_lock(self.store):
            held = read_state(self.store)
        if held is None or held["change"] != change:
            return "state"
        if held["locked"]:
            self._mark_off(change, login["user"], "locked")
            return "locked"
        if held["off"]:
            self._mark_off(change, login["user"], "operator")
            return "operator"
        return None

    def refresh(self, settings: Mapping) -> dict:
        """The state of the test login for these settings: on or off, who it
        admits and until when."""
        login = settings["test_login"]
        if login is None:
            return {"on": False, "user": None, "expires_at": None, "why": None}
        why = self._status(login)
        return {
            "on": why is None,
            "user": login["user"],
            "expires_at": login.get("expires_at"),
            "why": why,
        }

    def live(self) -> list[str]:
        """The changes whose login is enabled and not turned off."""
        self._load()
        with self._lock:
            return [c for c in self._enabled if c not in self._off]

    def tick(self) -> None:
        """Turn off what has ended or been switched off, record a login that
        the version in force does not hold, and write the entries that could
        not be written before."""
        try:
            _number, settings = self._settings()
        except Exception:  # noqa: BLE001 - nothing is known of what is in force
            return
        self._load()
        with contextlib.suppress(Exception):
            self._rescan()
        login = settings["test_login"]
        current = None if login is None else login.get("change")
        for change in self.live():
            if change != current:
                with self._lock:
                    user = self._enabled[change]["user"]
                self._mark_off(
                    change, user, "version" if settings["enabled"] else "console off"
                )
        if login is not None:
            self._status(login)
        self._flush_entries()

    # -- the start --------------------------------------------------------------------

    def start(self) -> None:
        """What a kernel start says of a test login that is on: a warning
        line and one entry."""
        self.tick()
        try:
            _number, settings = self._settings()
            state = self.refresh(settings)
        except Exception:  # noqa: BLE001 - the start goes on
            return
        if not state["on"]:
            return
        login = settings["test_login"]
        logger.warning(
            "Test login is ON: operator %s can open a read-only console session "
            "on a PIN alone until %s",
            login["user"],
            login["expires_at"],
        )
        with contextlib.suppress(Exception):
            self._audit(
                "console_test_login_active",
                "kernel",
                login["user"],
                {"change": login["change"], "expires_at": login["expires_at"]},
            )
        self._arm(login["expires_at"])

    # -- an attempt ---------------------------------------------------------------------

    def attempt(self, settings: Mapping, pin: str) -> Attempt:
        """Count and check one attempt. The count is written before the PIN is
        compared and again after a match, so that an attempt cut short by a
        crash is a failure. PinRefusal when the login is off, locked or ended,
        or when the count cannot be written."""
        login = settings["test_login"]
        if login is None:
            raise PinRefusal("test login off")
        user = login["user"]
        if not cs.is_loopback(settings["bind"]["address"]):
            raise PinRefusal("test login off", user)
        with self._attempts:
            why = self._status(login, fresh=True)
            if why is not None:
                raise PinRefusal(
                    {
                        "expired": "test login expired",
                        "locked": "test login locked",
                    }.get(why, "test login off"),
                    user,
                )
            change = login["change"]
            with state_lock(self.store):
                held = read_state(self.store)
                if held is None or held["change"] != change:
                    raise PinRefusal("test login off", user)
                if held["locked"]:
                    raise PinRefusal("test login locked", user)
                if held["off"]:
                    raise PinRefusal("test login off", user)
                now = int(self._wall())
                failures = [
                    t for t in held["failures"] if now - t < FAILURE_WINDOW_SECONDS
                ]
                failures.append(now)
                locked = len(failures) >= FAILURE_LIMIT
                try:
                    write_state(
                        self.store,
                        change,
                        off=held["off"],
                        locked=locked,
                        failures=failures,
                        boot_id=held["boot_id"],
                        deadline=held["deadline"],
                    )
                except OSError:
                    raise PinRefusal("not recorded", user) from None
                matched = pin_matches(login, pin)
                if matched:
                    try:
                        write_state(
                            self.store,
                            change,
                            off=held["off"],
                            locked=held["locked"],
                            boot_id=held["boot_id"],
                            deadline=held["deadline"],
                        )
                    except OSError:
                        raise PinRefusal("not recorded", user) from None
        if matched:
            return Attempt(True, user, 0, False, login)
        if locked:
            self._mark_off(change, user, "locked")
        return Attempt(False, user, len(failures), locked, login)
