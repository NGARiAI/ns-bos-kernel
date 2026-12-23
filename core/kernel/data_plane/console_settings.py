"""Console settings: versioned records, the pointer to the one in force, and
the lock the kernel and the command line share (docs/CHANGE_REQUESTS.md).

sovereign/console/versions/<n>.json is never rewritten, and
sovereign/console/current names the version in force. A version counts only
while the audit log holds the entry that made it (change_applied, or
console_emergency_disabled) with the SHA-256 of its file: the log's entries
are keyed, the files are not. With no entry there is no version: version 0 is
the console off, with no console roles, no trust and no test login.

Every read of `current`, every version write, pointer switch and supersede
runs under an exclusive flock on console/current.lock, taken by the kernel
and by the command line alike. That lock is taken before the kernel's call
lock, never after it.
"""

import contextlib
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path

from .agent_manifest import TIME_FORMAT, canonical
from .keys import _sync_directory, _write_synced, make_private_dir
from .operator_auth import user_id_problem

CONSOLE_DIR = "console"
VERSIONS_DIR = "versions"
CURRENT_FILE = "current"
LOCK_FILE = "current.lock"
HELD_FILE = "held"
VERSION_FORMAT = 1
MAX_VERSION_BYTES = 256 * 1024
AUDIT_LOG = ("audit", "sovereign_audit.log")
# The entries this module reads have an action that starts with one of these;
# the rest are read by pinning.py and by posture, which need where in the log a
# pin, a card check, a certificate the kernel found or a role change stands
# against the first console version, and where the node id was made.
_INTERESTING = (
    b'"action": "change_',
    b'"action": "console_',
    b'"action": "operator_pinned"',
    b'"action": "operator_card_checked"',
    b'"action": "operator_certificate_found"',
    b'"action": "roles_changed"',
    b'"action": "command_entries_keyed"',
    b'"action": "node_id_created"',
)

VIEWER, OPERATOR, APPROVER = "console-viewer", "console-operator", "console-approver"
CONSOLE_ROLES = (VIEWER, OPERATOR, APPROVER)

# The values in force when a setting is not set, and the limits of each.
LOOPBACK_BIND = {"interface": "lo", "address": "127.0.0.1", "port": 9443}
IDLE_DEFAULT, IDLE_SAFE, IDLE_MAX = 300, 300, 900
LIFETIME_DEFAULT, LIFETIME_SAFE, LIFETIME_MAX = 28800, 28800, 86400
PER_OPERATOR_DEFAULT, TOTAL_DEFAULT = 2, 8
CRL_AGE_DEFAULT, CRL_AGE_MIN, CRL_AGE_MAX = 168, 24, 720
TEXT_MAX = 2000
# The test login's verifier: PBKDF2-HMAC-SHA-256 of the PIN, a 16-byte salt, and
# the count the kernel already uses for operator passphrases.
TEST_LOGIN_ITERATIONS = 600_000
TEST_LOGIN_HOURS_MAX = 24
TEST_LOGIN_REASON_MAX = 200
_TEST_LOGIN_FIELDS = {"user", "hours", "reason", "salt", "iterations", "pbkdf2"}
_TEST_LOGIN_STORED = {"change", "expires_at"}
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HEX32 = re.compile(r"[0-9a-f]{32}", re.ASCII)
_HEX16 = re.compile(r"[0-9a-f]{16}", re.ASCII)
_INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,14}", re.ASCII)


class SettingsError(Exception):
    """The settings cannot be read or are not valid. Names no file content."""


# -- the log ------------------------------------------------------------------


def audit_log_path(store: Path) -> Path:
    return Path(store).joinpath(*AUDIT_LOG)


# The part of the log each store has been read to, so that a pass reads only
# what was appended since: store log path -> what was read. Guarded by a lock.
# One slot for each log and MAC key: a reader with the key and one without it
# each continue from their own offset.
_READ: dict[tuple, dict] = {}
_READ_LOCK = threading.Lock()

# The bytes the cache has consumed are hashed as they are consumed, and that
# hash is checked against a fresh hash of the same prefix of the file: on
# every RECHECK_PASSES-th pass and on a pass whose bytes not yet searched, or
# searched bytes that changed, hold a console disable entry, which is the one
# entry whose acceptance rests on earlier lines. A same-length edit of an
# earlier line is therefore seen at the next periodic or disable check, not at
# once; on a mismatch the cache is dropped and the log is read from the start.
# The bound on the work: a check reads the consumed prefix once. The search
# for the disable pair covers whole lines only and is kept as an offset (just
# past the last newline searched) with the SHA-256 of the searched bytes that
# are not consumed; when those bytes change, or the file is shorter than the
# offset, the search starts again at the consumed offset. A tail that stays
# unchanged is therefore not searched again and does not force a check at
# every pass, while a line written in parts, or a tail that was set aside and
# replaced, is searched once complete. Over any RECHECK_PASSES passes the
# extra reading is at most one pass over the log plus one per disable entry
# each time the searched bytes before it change. The pair is the entry's
# serialization as the kernel and the command line write it; an entry named in
# another form is not counted (see _entry_of), so a disable entry in that form
# is always searched for, and one in another form is not counted at all.
RECHECK_PASSES = 16
_DISABLE_ACTION = "console_emergency_disabled"
_DISABLE_PAIR = b'"action": "' + _DISABLE_ACTION.encode() + b'"'


def _prefix_unchanged(log: Path, held: dict) -> bool:
    """Whether the first held["offset"] bytes of the log still hash to
    what the cache consumed, and that the reopened path still names a
    file with the same device and inode number as the one read; a file
    with another device or inode number is a mismatch, and when the
    numbers match the digest decides, since an inode number can be
    reused. The prefix is read through a second descriptor after the
    shared lock is released: a legitimate writer only appends, so the
    audit append, which takes the exclusive lock, is not held up by the
    re-hash. The lock order is the module's read lock, then the log's
    shared lock for the read of the new bytes, then no log lock for this
    check."""
    try:
        with open(log, "rb") as g:
            now = os.fstat(g.fileno())
            if (now.st_ino, now.st_dev) != (held["ino"], held["dev"]):
                return False  # another device or inode number
            return _prefix_digest(g, held["offset"]) == held["prefix"].digest()
    except OSError:
        return False


def _prefix_digest(f, length: int) -> bytes:
    """The SHA-256 of the first length bytes of the open file, or b"" when the
    file is shorter."""
    f.seek(0)
    h = hashlib.sha256()
    left = length
    while left > 0:
        chunk = f.read(min(left, 1 << 20))
        if not chunk:
            return b""
        h.update(chunk)
        left -= len(chunk)
    return h.digest()


# The console API's own entries: written at the rate of calls, and read by no
# check here, so they are not parsed or kept.
_UNREAD = frozenset(
    {
        "console_started", "console_stopped", "console_refused",
        "console_session_opened", "console_session_refused",
        "console_session_closed", "console_reads", "console_export",
        "console_audit_verified",
    }
)  # fmt: skip
_HEAD = re.compile(rb'^\{"timestamp": "[^"]*", "action": "([a-z_]+)"')


def _entry_of(line: bytes, mac_key, entry_mac_checks):
    """The entry in a log line this module reads, or None."""
    if not any(p in line for p in _INTERESTING):
        return None
    head = _HEAD.match(line)
    if head is not None and head.group(1).decode() in _UNREAD:
        return None
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not (
        isinstance(entry, dict)
        and isinstance(entry.get("action"), str)
        and isinstance(entry.get("details"), dict)
        and isinstance(entry.get("resource"), str)
    ):
        return None
    if entry["action"] == _DISABLE_ACTION and _DISABLE_PAIR not in line:
        return None  # a disable entry is counted only in the form that is checked for
    if mac_key is not None and "mac" in entry and not entry_mac_checks(mac_key, entry):
        return None
    return entry


def _is_entry_line(line: bytes) -> bool:
    """Whether a complete log line is a JSON object, which the cache may move
    past; anything else is read again at the next pass."""
    try:
        return isinstance(json.loads(line), dict)
    except (ValueError, RecursionError):
        return False


# The most a read that asks for a bound waits for the audit log's shared lock
# (posture and the AI bill of materials ask for it; the kernel's own readers
# wait as they always did).
LOG_LOCK_SECONDS = 2.0


@contextlib.contextmanager
def _shared_log(log: Path, wait: float | None = None) -> Iterator:
    """The audit log open for reading under its shared lock. With no wait the
    lock is waited for as long as a writer holds it. With a wait it is polled
    without blocking for that many seconds at most, and OSError (EAGAIN) is
    raised when a writer holds it longer. The lock is let go when the caller
    leaves the block, so a caller holds it only for the raw read."""
    with open(log, "rb") as f:
        if wait is None:
            fcntl.flock(f, fcntl.LOCK_SH)
        else:
            deadline = time.monotonic() + wait
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise OSError(
                            errno.EAGAIN, "the audit log's lock is held"
                        ) from None
                    time.sleep(0.01)
        yield f


def audit_entries(store: Path, mac_key=None, wait: float | None = None) -> list[dict]:
    """Every entry of the audit log this module reads that parses, in order.
    Entries are taken as they are read; `audit verify` checks the chain. With
    mac_key, an entry whose MAC does not check under it is dropped from the
    list; without one, an entry the kernel writes is kept only when it carries
    a MAC, so a line a keyless command wrote cannot pass for one. The log only
    grows, so what was read before is kept and only new complete lines are
    parsed. The last line read is checked again at its offset: a log that
    shrank below the consumed offset, or was rewritten in place, is read again
    from the start. A
    same-length edit of an earlier line is caught at the next periodic or
    disable recheck of the whole consumed prefix, not at once."""
    from . import entry_mac_checks  # the package imports this module

    log = audit_log_path(store)
    key = None if mac_key is None else hash(bytes(mac_key))
    slot = (str(log), key)
    with _READ_LOCK:
        # A keyed reader lets go of the slot of a key it has replaced; the
        # keyless slot stays.
        if key is not None:
            for other in [
                k for k in _READ if k[0] == slot[0] and k[1] not in (None, key)
            ]:
                del _READ[other]
        for use_cache in (True, False):
            recheck = False
            try:
                with _shared_log(log, wait) as f:
                    status = os.fstat(f.fileno())
                    held = _READ.get(slot) if use_cache else None
                    found: list[dict] = []
                    offset = 0
                    if (
                        held
                        and (held["ino"], held["dev"]) == (status.st_ino, status.st_dev)
                        and held["key"] == key
                        and held["offset"] <= status.st_size
                    ):
                        f.seek(held["tail_start"])
                        data = f.read()
                        first = data[: data.find(b"\n") + 1]
                        if (
                            hashlib.sha256(first).digest() == held["tail_digest"]
                            and len(first) == held["offset"] - held["tail_start"]
                        ):
                            found = list(
                                held["entries"]
                            )  # a copy: never changed in place
                            offset, data = held["offset"], data[len(first) :]
                            passes = held["passes"] + 1
                            whole_end = data.rfind(b"\n") + 1
                            done = held["searched"] - offset
                            if (
                                hashlib.sha256(data[:done]).digest()
                                != held["unconsumed_digest"]
                            ):
                                done = 0  # the searched bytes changed or are gone
                            fresh = data[done:whole_end]
                            if passes >= RECHECK_PASSES or _DISABLE_PAIR in fresh:
                                passes, recheck = 0, True
                        else:
                            found, data = [], None
                    else:
                        data = None
                    if data is None:
                        passes = 0
                        f.seek(0)
                        data = f.read()
            except FileNotFoundError:
                _READ.pop(slot, None)
                return []
            if recheck and not _prefix_unchanged(log, held):
                continue  # the cache is dropped: read the log again from the start
            break
        # The cache moves only past complete lines that are entries (JSON
        # objects), up to the first that is not; lines after it are read for
        # this pass and again at the next.
        consumed, tail_start = 0, held["tail_start"] if offset else 0
        prefix = held["prefix"].copy() if offset else hashlib.sha256()
        tail_digest = held["tail_digest"] if offset else b""
        extra: list[dict] = []
        searched = data.rfind(b"\n") + 1  # the search covers whole lines only
        moving = True
        for line in data.splitlines(keepends=True):
            whole = line.endswith(b"\n")
            entry = _entry_of(line, mac_key, entry_mac_checks) if whole else None
            if moving and whole and _is_entry_line(line):
                if entry is not None:
                    found.append(entry)
                tail_start, consumed = offset + consumed, consumed + len(line)
                tail_digest = hashlib.sha256(line).digest()
                prefix.update(line)
                continue
            moving = False
            if entry is not None:
                extra.append(entry)
        _READ[slot] = {
            "ino": status.st_ino,
            "dev": status.st_dev,
            "key": key,
            "offset": offset + consumed,
            "tail_start": tail_start,
            "tail_digest": tail_digest,
            "prefix": prefix,
            "passes": passes,
            "searched": offset + searched,
            "unconsumed_digest": hashlib.sha256(data[consumed:searched]).digest(),
            "entries": found,
        }
        return [*found, *extra]


def read_regular(path: Path, limit: int) -> bytes:
    """The bytes of path, which must be a regular file of at most limit bytes
    that is not a link, or OSError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_size > limit:
            raise OSError("not a regular file of a size the kernel reads")
        with os.fdopen(os.dup(fd), "rb") as f:
            return f.read(limit + 1)
    finally:
        os.close(fd)


def keyed(entry: dict) -> bool:
    return "mac" in entry


# -- the lock and the files ----------------------------------------------------


def console_dir(store: Path) -> Path:
    return Path(store) / CONSOLE_DIR


def versions_dir(store: Path) -> Path:
    return console_dir(store) / VERSIONS_DIR


def version_path(store: Path, number: int) -> Path:
    return versions_dir(store) / f"{number}.json"


def current_path(store: Path) -> Path:
    return console_dir(store) / CURRENT_FILE


def held_path(store: Path) -> Path:
    return console_dir(store) / HELD_FILE


@contextlib.contextmanager
def current_lock(store: Path) -> Iterator[None]:
    """Exclusive while `current`, a version or the pointer's history is read or
    changed, by the kernel and the command line both."""
    make_private_dir(versions_dir(store))
    fd = os.open(
        console_dir(store) / LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _link_new(tmp: Path, path: Path) -> None:
    """Give tmp's file the name path, never replacing a file: FileExistsError
    if one is there. A hard link takes the name or fails, so no other process
    can race it. A filesystem with no hard links is refused: a rename could
    replace a file made in the meantime."""
    os.link(tmp, path)


def write_atomic(path: Path, data: bytes, *, exclusive: bool = False) -> None:
    """data in path through a synced temporary file and a rename, then the
    directory synced. exclusive refuses to replace a file that is there."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_synced(fd, data)
        if exclusive:
            _link_new(tmp, path)
            os.unlink(tmp)
        else:
            os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    _sync_directory(path.parent)


def version_sha256(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def version_bytes(record: dict) -> bytes:
    return canonical(record) + b"\n"


def read_version_file(store: Path, number: int) -> tuple[dict, str]:
    """The version record in file number and the SHA-256 of what it holds, or
    SettingsError."""
    path = version_path(store, number)
    try:
        data = read_regular(path, 2 * MAX_VERSION_BYTES)
    except OSError:
        raise SettingsError(f"version {number} cannot be read") from None
    if len(data) > MAX_VERSION_BYTES:
        raise SettingsError(f"version {number} is too large")
    try:
        record = json.loads(data)
    except (ValueError, RecursionError):
        raise SettingsError(f"version {number} is not JSON") from None
    if not isinstance(record, dict) or record.get("number") != number:
        raise SettingsError(f"version {number} does not name itself")
    return record, version_sha256(record)


def version_numbers(store: Path) -> list[int]:
    try:
        names = os.listdir(versions_dir(store))
    except FileNotFoundError:
        return []
    return sorted(
        int(n[:-5]) for n in names if n.endswith(".json") and n[:-5].isdigit()
    )


def read_pointer(store: Path) -> int | None:
    """The number `current` names, None when there is no pointer. A pointer
    that does not read raises SettingsError."""
    try:
        data = read_regular(current_path(store), 4096)
    except FileNotFoundError:
        return None
    except OSError:
        raise SettingsError("the pointer cannot be read") from None
    try:
        record = json.loads(data)
        number = record["number"]
    except (ValueError, RecursionError, KeyError, TypeError):
        raise SettingsError("the pointer is not valid") from None
    if type(number) is not int or number < 0:
        raise SettingsError("the pointer is not valid")
    return number


def write_pointer(store: Path, number: int) -> None:
    data = (json.dumps({"version": VERSION_FORMAT, "number": number}) + "\n").encode()
    write_atomic(current_path(store), data)


def next_number(store: Path, floor: int = 0) -> int:
    numbers = version_numbers(store)
    return max([floor, *numbers]) + 1


# -- settings documents ---------------------------------------------------------


def text_problem(value, limit: int = TEXT_MAX) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return f"a text of 1 to {limit} characters"
    if not value.isprintable():
        return "a printable text with no control character"
    return None


def _is_hex64(value) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def bind_problem(value) -> str | None:
    if not isinstance(value, dict) or set(value) != {"interface", "address", "port"}:
        return "an object of interface, address and port"
    if not isinstance(value["interface"], str) or not _INTERFACE.fullmatch(
        value["interface"]
    ):
        return "an interface name of up to 15 letters, digits and . _ -"
    port = value["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        return "a port from 1 to 65535"
    try:
        address = ipaddress.ip_address(value["address"])
    except ValueError:
        return "an IP address"
    if str(address) != value["address"]:
        return "an IP address in its shortest form"
    return None


def cidr_problem(value) -> str | None:
    try:
        net = ipaddress.ip_network(value, strict=True)
    except (ValueError, TypeError):
        return "a network in CIDR form with no host bits"
    return None if str(net) == value else "a network in its shortest form"


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def is_wildcard(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_unspecified
    except ValueError:
        return False


def _int_in(lo: int, hi: int) -> Callable:
    return lambda v: (
        None if type(v) is int and lo <= v <= hi else f"a whole number {lo} to {hi}"
    )


def _bool(v):
    return None if type(v) is bool else "true or false"


def _hex64_item(v):
    return None if _is_hex64(v) else "a SHA-256 as 64 lowercase hex digits"


def _role_item(v):
    return None if v in CONSOLE_ROLES else f"one of {', '.join(CONSOLE_ROLES)}"


def test_login_problem(value, stored: bool = False) -> str | None:
    """Why value is not a test login, or None. A change names the user, the
    hours, a reason and the verifier (salt, iterations, PBKDF2 output); once
    applied it also holds the id of the change and the time it ends, which the
    kernel fixes and no request names. With stored false only the first form is
    taken."""
    if not isinstance(value, dict):
        return "an object"
    keys = set(_TEST_LOGIN_FIELDS)
    if stored:
        keys |= _TEST_LOGIN_STORED
    names = set(value)
    if names != keys and not (stored and names == _TEST_LOGIN_FIELDS):
        return "a test login of exactly its fields"
    hours = value["hours"]
    if user_id_problem(value["user"]):
        return "a user id"
    if type(hours) is not int or not 1 <= hours <= TEST_LOGIN_HOURS_MAX:
        return f"hours from 1 to {TEST_LOGIN_HOURS_MAX}"
    if text_problem(value["reason"], TEST_LOGIN_REASON_MAX):
        return f"a reason of 1 to {TEST_LOGIN_REASON_MAX} printable characters"
    if not (
        isinstance(value["salt"], str)
        and _HEX32.fullmatch(value["salt"])
        and isinstance(value["pbkdf2"], str)
        and _HEX64.fullmatch(value["pbkdf2"])
    ):
        return "a 16-byte salt and a 32-byte output in lower-case hex"
    if value["iterations"] != TEST_LOGIN_ITERATIONS or (
        type(value["iterations"]) is not int
    ):
        return f"{TEST_LOGIN_ITERATIONS} iterations"
    if "change" in value:
        if not (isinstance(value["change"], str) and _HEX16.fullmatch(value["change"])):
            return "a change id"
        try:
            datetime.strptime(value["expires_at"], TIME_FORMAT)  # noqa: DTZ007
        except (TypeError, ValueError):
            return "an end time as YYYY-MM-DDTHH:MM:SSZ"
    return None


# path -> (change class, "scalar" or "list", validator of the value or an item)
_FIXED = {
    "/console/enabled": ("console.access", "scalar", _bool),
    "/console/bind": ("console.access", "scalar", bind_problem),
    "/console/allow": ("console.access", "list", cidr_problem),
    "/console/server_cert_sha256": ("console.access", "scalar", _hex64_item),
    "/console/banner": ("console.session", "scalar", text_problem),
    "/console/marking": ("console.session", "scalar", lambda v: text_problem(v, 200)),
    "/console/session/idle_seconds": (
        "console.session",
        "scalar",
        _int_in(30, IDLE_MAX),
    ),
    "/console/session/lifetime_seconds": (
        "console.session",
        "scalar",
        _int_in(300, LIFETIME_MAX),
    ),
    "/console/session/max_per_operator": (
        "console.session",
        "scalar",
        _int_in(1, 16),
    ),
    "/console/session/max_total": ("console.session", "scalar", _int_in(1, 64)),
    "/console/session/tls12_for_rsa_cards": ("console.session", "scalar", _bool),
    "/console/trust/cas": ("console.trust", "list", _hex64_item),
    "/console/trust/crl_max_age_hours": (
        "console.trust",
        "scalar",
        _int_in(CRL_AGE_MIN, CRL_AGE_MAX),
    ),
    "/console/trust/crl_reset": ("console.trust", "list", _hex64_item),
    "/console/test_login": (
        "console.test_login",
        "scalar",
        lambda v: test_login_problem(v),
    ),
}
ROLES_PREFIX = "/console/roles/"
LIST_MAX = 64


def path_spec(path) -> tuple[str, str, Callable] | None:
    """(change class, shape, validator) of a path a change may name, or None."""
    if not isinstance(path, str):
        return None
    if path in _FIXED:
        return _FIXED[path]
    if path.startswith(ROLES_PREFIX):
        user = path[len(ROLES_PREFIX) :]
        if user_id_problem(user) is None:
            return ("console.roles", "list", _role_item)
    return None


def _walk(doc: dict, keys: list[str], create: bool):
    node = doc
    for key in keys[:-1]:
        child = node.get(key)
        if child is None:
            if not create:
                return None
            child = node[key] = {}
        if not isinstance(child, dict):
            return None
        node = child
    return node


def get_path(settings: dict, path: str):
    """The value at path in settings, or None when it is not set."""
    node = _walk(settings, path.strip("/").split("/"), False)
    return None if node is None else node.get(path.rsplit("/", 1)[1])


def set_path(settings: dict, path: str, value) -> None:
    keys = path.strip("/").split("/")
    _walk(settings, keys, True)[keys[-1]] = value


def drop_path(settings: dict, path: str) -> None:
    """Remove the value at path, and any branch that holds nothing then, so
    the same settings always have the same form."""
    keys = path.strip("/").split("/")
    chain = [settings]
    for key in keys[:-1]:
        child = chain[-1].get(key)
        if not isinstance(child, dict):
            return
        chain.append(child)
    chain[-1].pop(keys[-1], None)
    for depth in range(len(chain) - 1, 0, -1):
        if chain[depth] == {}:
            del chain[depth - 1][keys[depth - 1]]


def _list_problem(value, check, label: str) -> str | None:
    if not isinstance(value, list) or len(value) > LIST_MAX:
        return f"{label} must be a list of at most {LIST_MAX}"
    for item in value:
        problem = check(item)
        if problem:
            return f"{label} holds {problem} expected"
    if len(set(map(json.dumps, value))) != len(value) or value != sorted(value):
        return f"{label} must be sorted with no repeat"
    return None


def settings_problem(settings) -> str | None:
    """Why settings is not a valid document, or None. Every value is checked
    against the schema of its path, so a version file edited by hand with a
    value no change could make does not read."""
    if not isinstance(settings, dict) or set(settings) - {"console"}:
        return "settings must hold only console"
    console = settings.get("console", {})
    if not isinstance(console, dict):
        return "console must be an object"
    known = {"session", "trust", "roles", "test_login"} | {
        p.split("/")[2] for p in _FIXED if p.count("/") == 2
    }
    if set(console) - known:
        return "console holds a name that is not a setting"
    for path, (_, shape, check) in _FIXED.items():
        value = get_path(settings, path)
        if value is None or path == "/console/test_login":
            continue
        problem = _list_problem(value, check, path) if shape == "list" else check(value)
        if problem:
            return f"{path}: {problem}"
    for group in ("session", "trust"):
        sub = console.get(group, {})
        if not isinstance(sub, dict) or set(sub) - {
            p.split("/")[3] for p in _FIXED if p.startswith(f"/console/{group}/")
        }:
            return f"console.{group} holds a name that is not a setting"
    roles = console.get("roles", {})
    if not isinstance(roles, dict):
        return "roles must be an object"
    for user, granted in roles.items():
        if user_id_problem(user) or not granted:
            return "roles names a user that is not a user id, or none of a user"
        problem = _list_problem(granted, _role_item, f"roles of {user}")
        if problem:
            return problem
    login = console.get("test_login")
    if login is not None:
        problem = test_login_problem(login, stored=True)
        if problem:
            return f"/console/test_login: {problem}"
    return None


def effective(settings: dict) -> dict:
    """The values in force: each setting, with the default for one not set."""
    console = settings.get("console", {})
    session, trust = console.get("session", {}), console.get("trust", {})
    return {
        "enabled": console.get("enabled", False),
        "bind": console.get("bind", LOOPBACK_BIND),
        "allow": console.get("allow", []),
        "server_cert_sha256": console.get("server_cert_sha256"),
        "banner": console.get("banner"),
        "marking": console.get("marking"),
        "idle_seconds": session.get("idle_seconds", IDLE_DEFAULT),
        "lifetime_seconds": session.get("lifetime_seconds", LIFETIME_DEFAULT),
        "max_per_operator": session.get("max_per_operator", PER_OPERATOR_DEFAULT),
        "max_total": session.get("max_total", TOTAL_DEFAULT),
        "tls12_for_rsa_cards": session.get("tls12_for_rsa_cards", False),
        "cas": trust.get("cas", []),
        "crl_max_age_hours": trust.get("crl_max_age_hours", CRL_AGE_DEFAULT),
        "crl_reset": trust.get("crl_reset", []),
        "roles": console.get("roles", {}),
        "test_login": console.get("test_login"),
    }


def console_roles(settings: dict) -> dict[str, list[str]]:
    return {u: list(r) for u, r in settings.get("console", {}).get("roles", {}).items()}


# -- what the log says is in force -----------------------------------------------


class Scan:
    """What the audit log says of the versions: the SHA-256 of each one an
    entry backs, the one in force, the change pending confirm if any, and the
    emergency entries refused."""

    def __init__(self):
        self.backed: dict[int, str] = {}
        self.expected = 0
        self.last_move: dict | None = None  # the newest entry that moved it
        self.pending: dict | None = None
        self.refused_disables = 0
        self.consumed: set[str] = set()  # change ids a final entry names
        self.confirm_nonces: set[str] = set()
        self.held: dict | None = None  # a revert whose entry is not written
        # The test logins the log says were enabled (change id -> user and end
        # time) and the changes it says were turned off.
        self.test_enabled: dict[str, dict] = {}
        self.test_off: dict[str, str] = {}


FINAL_ENTRIES = (
    "change_applied",
    "change_cancelled",
    "change_expired",
    "change_withdrawn",
)


def _is_change_id(value) -> bool:
    return isinstance(value, str) and _HEX16.fullmatch(value) is not None


def _int(value) -> bool:
    return type(value) is int and value >= 0


def disable_settings(settings: dict) -> dict:
    """settings as an emergency disable leaves them: the console off and no
    test login, the rest as it was."""
    out = json.loads(json.dumps(settings))
    set_path(out, "/console/enabled", False)
    console = out["console"]
    console.pop("test_login", None)
    return out


def _disable_ok(previous: dict, new: dict) -> bool:
    return disable_settings(previous) == new


def _disable_accepted(store: Path, state: Scan, details: dict) -> bool:
    to, frm = details.get("to_version"), details.get("from_version")
    sha = details.get("version_sha256")
    pending = state.pending
    follows = {state.expected}
    if pending is not None and state.expected == pending["to_version"]:
        # A disable made while a revert waits for its entry starts from the
        # version the revert restores: that version was in force and signed.
        follows.add(pending["from_version"])
    if not (_int(to) and _int(frm) and _is_hex64(sha)) or frm not in follows:
        return False
    try:
        new, new_sha = read_version_file(store, to)
        previous = {}
        if frm:
            record, actual = read_version_file(store, frm)
            if state.backed.get(frm) != actual:
                return False
            previous = record["settings"]
    except (SettingsError, KeyError, TypeError):
        return False
    return (
        new_sha == sha
        and settings_problem(new.get("settings")) is None
        and _disable_ok(previous, new["settings"])
    )


def scan(store: Path, mac_key=None, wait: float | None = None) -> Scan:
    """Read the log once. A change_applied or change_reverted entry counts
    only when it is keyed. A console_emergency_disabled entry is keyless, so it
    counts only when the version it names is a file of the SHA-256 it gives,
    follows the version in force, and differs from it in exactly the two ways
    a disable does."""
    state = Scan()
    for entry in audit_entries(store, mac_key, wait):
        action, details, resource = entry["action"], entry["details"], entry["resource"]
        if action in FINAL_ENTRIES and keyed(entry):
            state.consumed.add(resource)
        if action == "change_applied" and keyed(entry):
            to = details.get("to_version")
            sha = details.get("version_sha256")
            if not (
                _int(to)
                and _is_hex64(sha)
                and details.get("from_version") == state.expected
            ):
                continue  # an entry that does not follow the version in force
            state.backed[to] = sha
            state.expected = to
            state.last_move = entry
            state.pending = None
            if details.get("confirm_until"):
                state.pending = {
                    "id": resource,
                    "from_version": details.get("from_version"),
                    "to_version": to,
                    "confirm_until": details["confirm_until"],
                    "signers": details.get("signers", []),
                    "class": details.get("class"),
                    "change_sha256": details.get("change_sha256"),
                }
        elif action == "change_reverted" and keyed(entry):
            to, pending = details.get("to_version"), state.pending
            if (
                _int(to)
                and pending is not None
                and pending["id"] == resource
                and to == pending["from_version"]
            ):
                # Only while the change is still in force does the revert move
                # the version: after a disable it closes the change and no more.
                if state.expected == pending["to_version"]:
                    state.expected = to
                    state.last_move = entry
                state.pending = None
        elif action in ("change_confirmed", "change_superseded") and keyed(entry):
            if action == "change_confirmed" and isinstance(details.get("nonce"), str):
                state.confirm_nonces.add(details["nonce"])
            if (state.pending or {}).get("id") == resource:
                state.pending = None
        elif action == "console_test_login_enabled" and keyed(entry):
            change, ends = details.get("change"), details.get("expires_at")
            if _is_change_id(change) and isinstance(ends, str):
                state.test_enabled[change] = {
                    "user": resource,
                    "expires_at": ends,
                    "at": entry.get("timestamp"),
                }
        elif action == "console_test_login_disabled" and keyed(entry):
            change, why = details.get("change"), details.get("reason")
            if _is_change_id(change) and isinstance(why, str):
                state.test_off.setdefault(change, why)
        elif action == "console_emergency_disabled":
            if not _disable_accepted(store, state, details):
                state.refused_disables += 1
                continue
            state.backed[details["to_version"]] = details["version_sha256"]
            state.expected = details["to_version"]
            state.last_move = entry
    _take_held(store, state)
    return state


def _valid_hold(store: Path, state: Scan) -> dict | None:
    """The hold file when it records the revert of the change pending confirm
    and that change is still the version in force."""
    held, pending = read_held(store), state.pending
    if (
        held is not None
        and pending is not None
        and held["change"] == pending["id"]
        and held["from"] == pending["to_version"]
        and held["to"] == pending["from_version"]
        and state.expected == pending["to_version"]
    ):
        return held
    return None


def read_held(store: Path) -> dict | None:
    """The hold file, or None when there is none or it is not one."""
    try:
        record = json.loads(read_regular(held_path(store), 4096))
    except (OSError, ValueError, RecursionError):
        return None
    if not (
        isinstance(record, dict)
        and set(record) == {"change", "from", "to", "reason", "by"}
        and _int(record["from"])
        and _int(record["to"])
        and isinstance(record["change"], str)
        and isinstance(record["reason"], str)
        and isinstance(record["by"], str)
    ):
        return None
    return record


def _take_held(store: Path, state: Scan) -> None:
    """Accept a hold file only when the move it records is the revert of the
    change pending confirm, read from the entries and never from the file."""
    held = _valid_hold(store, state)
    if held is not None:
        state.held = held
        state.expected = held["to"]


class InForce:
    def __init__(self, number: int, record: dict | None, sha: str | None):
        self.number = number
        self.record = record
        self.sha = sha
        self.settings = (record or {}).get("settings", {})


def load_backed(store: Path, state: Scan, number: int) -> InForce:
    """Version number, which must be backed by an entry and match its file."""
    if number == 0:
        return InForce(0, None, None)
    sha = state.backed.get(number)
    record, actual = read_version_file(store, number)
    if sha is None or actual != sha:
        raise SettingsError(f"version {number} does not match the entry that made it")
    problem = settings_problem(record.get("settings"))
    if problem:
        raise SettingsError(f"version {number} is not valid: {problem}")
    return InForce(number, record, actual)


def in_force(store: Path, mac_key=None, state: Scan | None = None) -> InForce:
    """The version the log leaves in force, read from its file. A pointer that
    names another version is not followed here (the kernel repairs it at its
    start); a version that does not match its entry raises
    SettingsError, so nothing is applied on top of it."""
    state = state or scan(store, mac_key)
    return load_backed(store, state, state.expected)


def unbacked_versions(store: Path, state: Scan) -> list[int]:
    """Version files no entry names. A file an entry names whose content
    differs from the entry is not in this list: it stays where it is, and the
    version is refused (load_backed) so nothing is applied on top of it."""
    return [n for n in version_numbers(store) if n not in state.backed]


def formatted_time(moment) -> str:
    return moment.strftime(TIME_FORMAT)


def emergency_disable(
    store: Path,
    record_entry: Callable[[dict], None],
    now: str,
    mac_key=None,
) -> dict:
    """Write a version equal to the one in force with the console off and no
    test login, record it with record_entry (a keyless entry, so the kernel
    accepts the version only when it differs from the previous one in exactly
    those two ways), and move the pointer, all under the lock. Works with the
    kernel stopped. A change pending confirm keeps the version's change,
    applied_at and confirm_seconds; the kernel closes it as superseded."""
    with current_lock(store):
        state = scan(store, mac_key)
        base = load_backed(store, state, state.expected)
        record = base.record or {}
        number = next_number(store, state.expected)
        new = {
            "version": VERSION_FORMAT,
            "number": number,
            "change": record.get("change"),
            "from_version": base.number,
            "applied_at": record.get("applied_at") or now,
            "confirm_seconds": record.get("confirm_seconds", 0),
            "settings": disable_settings(base.settings),
        }
        path = version_path(store, number)
        write_atomic(path, version_bytes(new), exclusive=True)
        sha = version_sha256(new)
        try:
            record_entry(
                {
                    "from_version": base.number,
                    "to_version": number,
                    "version_sha256": sha,
                }
            )
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(path)
            raise
        write_pointer(store, number)
    return {"from_version": base.number, "to_version": number, "version_sha256": sha}
