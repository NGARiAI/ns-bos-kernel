"""The console's API socket (docs/CONSOLE_API.md): read-only calls from the
console process, on a Unix socket, for operators the kernel has admitted.

The console process runs as its own user and is a member of the socket's
group. The operating system says who the peer of a connection is
(SO_PEERCRED); its uid must hold the group `console` in the policy file, and
no other group. The console process says `console_hello` first, and the kernel
keeps its pid: a call from another pid is refused until that pid says hello.
Sessions are made by `session_open` from a certificate the console presents
and are checked again at every call (data_plane/console_sessions.py).

No method here changes governed state: the methods change only session and
job state. Every read is counted and written as one entry per session per
window; an entry that cannot be written refuses the reads that follow.

The socket is a Unix socket. The kernel's process listens on no TCP or UDP
port; its outbound connections are to an audit export receiver on loopback, and
to an inference engine, on loopback only in air-gap mode.
"""

import contextlib
import errno
import grp
import hashlib
import inspect
import json
import logging
import os
import queue
import re
import socket
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from api_client import (
    MAX_MESSAGE_BYTES,
    WireError,
    receive_message,
    send_message,
)
from api_service import (
    CONSOLE_GROUP,
    MAX_UID,
    ApiServiceError,
    _open_directory,
    _opened_in_sandbox_binds,
    _remove_stale_socket,
    _request,
    load_policy,
    peer_credentials,
)
from cryptography.hazmat.primitives import serialization
from data_plane import audit_reader
from data_plane import console_settings as cs
from data_plane import console_trust as ct
from data_plane.console_sessions import (
    CONSOLE_CLOSE_REASONS,
    FACTOR_CARD,
    FACTOR_PIN,
    IDLE_WARNING_SECONDS,
    TRUST_REASONS,
    Folds,
    Identity,
    Limiter,
    Refused,
    Session,
    SessionTable,
    boot_clock,
    identity_check,
    parse_certificate,
    sid_ok,
    source_problem,
)
from data_plane.console_test_login import (
    ATTEMPT_INTERVAL_SECONDS,
    PinRefusal,
    loopback_source,
)
from data_plane.console_trust import clock_problem
from data_plane.operator_auth import (
    key_problem,
    last_seen,
    load_identities,
    load_pinned,
)

logger = logging.getLogger("ns_bos_kernel")

RUN_DIR_ENV = "NGARI_CONSOLE_RUN_DIR"
GROUP_ENV = "NGARI_CONSOLE_GROUP"
DEFAULT_RUN_DIR = "/run/ns-bos/console"
SOCKET_NAME = "kernel.sock"
# Worker threads, connections that wait for one, and the listen backlog.
WORKERS = 4
QUEUED = 16
BACKLOG = 16
# How long a peer has to send its request, and then to take the reply.
CONNECTION_SECONDS = 5.0
# The longest the call lock is held for one read of the runtime's memory, and
# the longest an entry waits for it.
BRIEF_SECONDS = 1.0
WRITE_LOCK_SECONDS = 10.0
STOP_SECONDS = 5.0
FLUSH_POLL_SECONDS = 0.5
ACCEPT_POLL_SECONDS = 0.5
# How long after a socket that cannot be built the kernel tries again.
RETRY_SECONDS = 60.0
# Audit verification: one job at a time, and the least time between two starts.
VERIFY_INTERVAL_SECONDS = 600.0
POSTURE_INTERVAL_SECONDS = 60.0
# A posture report older than this is shown as stale, and no export is made
# from it.
POSTURE_STALE_SECONDS = 600.0
CACHE_SECONDS = 60.0
RECENT_SESSIONS = 5
# Entries a call can cause are written at most this often: opens for one
# certificate and in all, hellos from a new process, exports for one session.
OPENS_PER_CERTIFICATE = 5
OPENS_IN_ALL = 30
# Opens of certificates that are not enrolled have totals of their own, so a
# flood of them takes nothing from the operators who are.
OPENS_UNKNOWN_PER_CERTIFICATE = 5
OPENS_UNKNOWN_IN_ALL = 30
HELLOS_PER_MINUTE = 6
EXPORTS_PER_MINUTE = 1
PEOPLE_SECONDS = 5.0
LIST_MAX = 200
READ_ATTEMPTS = 2 * LIST_MAX
READ_BYTES = 4 * 1024 * 1024
MAX_TEXT = 128

VIEWER, OPERATOR, APPROVER = cs.VIEWER, cs.OPERATOR, cs.APPROVER
# The least role of each kind of method.
PROCESS = "console process"
SESSION = "session"
ADMIN = "admin"
EITHER = f"{OPERATOR} or {APPROVER}"

# The reasons a reply or an entry may carry. Each is about the presenter's
# own certificate or the device's state. The last row is what the kernel says
# of a console that is built wrong.
REASONS = (
    "console off", "not hello", "no session", "session ended", "role",
    "not enrolled", "not named", "no console role", "enrolment unchecked",
    "revoked", "revocation stale", "revocation missing", "chain",
    "certificate dates", "weak key", "idle operator", "clock", "busy", "rate",
    "not recorded", "source", "test login off", "test login expired",
    "test login locked", "wrong pin", "not pending", "superseded", "window",
    "signed", "withdrawn", "held", "replace refused",
    "bind mismatch", "posture stale",
)  # fmt: skip
# The reasons of socket-level refusals, which carry no reason in the reply.
SOCKET_REASONS = ("no credentials", "uid not allowed", "busy", "bad request")


class ConsoleApiError(Exception):
    """The socket cannot be built. `reason` is one of a set of phrases: it
    names no path and holds nothing read from a file."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class BadRequest(Exception):
    """A call whose arguments are not what its method takes."""


# -- the socket and its directory ---------------------------------------------


def run_dir(environ=None) -> str:
    env = os.environ if environ is None else environ
    return env.get(RUN_DIR_ENV, "").strip() or DEFAULT_RUN_DIR


def console_group(environ=None) -> int:
    """The group id NGARI_CONSOLE_GROUP names, a number or a name. With none
    set, or a name or number that is no group, the socket is not built."""
    env = os.environ if environ is None else environ
    value = env.get(GROUP_ENV, "").strip()
    if not value:
        raise ConsoleApiError("group unset")
    if value.isascii() and value.isdigit():
        gid = int(value)
        try:
            if gid > MAX_UID:
                raise KeyError
            return grp.getgrgid(gid).gr_gid
        except (KeyError, OverflowError):
            raise ConsoleApiError("group unknown") from None
    try:
        return grp.getgrnam(value).gr_gid
    except (KeyError, ValueError):
        raise ConsoleApiError("group unknown") from None


def directory_mode() -> int:
    """The mode of the socket's directory: the owner and the group's search."""
    return 0o710


def socket_mode() -> int:
    """The mode of the socket: the owner and the group."""
    return 0o660


def check_parent(status, uid: int) -> None:
    """Refuse a directory above the socket's, by its stat result, unless it
    is a directory that root or this user owns and that the group and others
    cannot write; a sticky directory they can write (the temporary directory)
    passes, since there nobody can rename what another user owns."""
    if not stat.S_ISDIR(status.st_mode) or status.st_uid not in (0, uid):
        raise ConsoleApiError("directory owner")
    if stat.S_IMODE(status.st_mode) & 0o022 and not status.st_mode & stat.S_ISVTX:
        raise ConsoleApiError("directory mode")


def check_directory(status, uid: int, group: int) -> None:
    """Refuse the socket's directory unless it is this user's, in the group,
    with mode 0710."""
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != uid:
        raise ConsoleApiError("directory owner")
    if stat.S_IMODE(status.st_mode) != directory_mode() or status.st_gid != group:
        raise ConsoleApiError("directory mode")


def check_socket(status, uid: int, group: int) -> None:
    """Refuse what is under the socket's name unless it is a socket of this
    user in the group with mode 0660."""
    if (
        not stat.S_ISSOCK(status.st_mode)
        or status.st_uid != uid
        or stat.S_IMODE(status.st_mode) != socket_mode()
        or status.st_gid != group
    ):
        raise ConsoleApiError("socket mode")


def _components(path: str) -> list[str]:
    if not os.path.isabs(path) or len(path) > 512:
        raise ConsoleApiError("directory unusable")
    names = [part for part in path.split("/") if part]
    if not names or any(part in (".", "..") for part in names):
        raise ConsoleApiError("directory unusable")
    return names


def _prepare_directory(path: str, uid: int, group: int) -> int:
    """The open directory the socket goes in. Every directory above it is
    reached without a link and checked (check_parent). The last one is made
    here with its group and mode 0710 when it is not there; one that is there
    must be this user's with that mode and group already, and is changed in
    no way."""
    names = _components(path)
    fd = _open_directory("/", search_only=True)
    try:
        for name in names[:-1]:
            check_parent(os.fstat(fd), uid)
            nxt = _open_directory(name, dir_fd=fd, search_only=True)
            os.close(fd)
            fd = nxt
        check_parent(os.fstat(fd), uid)
        last = names[-1]
        try:
            os.mkdir(last, 0o700, dir_fd=fd)
            made = True
        except FileExistsError:
            made = False
        out = None
        try:
            out = _open_directory(last, dir_fd=fd)
            if made:
                os.fchown(out, -1, group)
                os.fchmod(out, directory_mode())
            check_directory(os.fstat(out), uid, group)
            if _opened_in_sandbox_binds(out):
                raise ConsoleApiError("directory in the sandbox")
        except BaseException:
            if out is not None:
                os.close(out)
            if made:
                with contextlib.suppress(OSError):
                    os.rmdir(last, dir_fd=fd)
            raise
        return out
    finally:
        os.close(fd)


def _listen(dir_fd: int, uid: int, group: int) -> socket.socket:
    """A socket bound to the console's name in the open directory dir_fd,
    given its group and mode 0660, checked after the bind and listening only
    once it checks."""
    try:
        _remove_stale_socket(dir_fd, uid, SOCKET_NAME)
    except ApiServiceError as exc:
        raise ConsoleApiError(exc.reason) from None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(f"/proc/self/fd/{dir_fd}/{SOCKET_NAME}")
    except BaseException:
        sock.close()
        raise
    try:
        try:
            os.chown(SOCKET_NAME, -1, group, dir_fd=dir_fd, follow_symlinks=False)
            os.chmod(SOCKET_NAME, socket_mode(), dir_fd=dir_fd, follow_symlinks=False)
        except (ValueError, NotImplementedError):
            raise ConsoleApiError("socket unusable") from None
        check_socket(
            os.stat(SOCKET_NAME, dir_fd=dir_fd, follow_symlinks=False), uid, group
        )
        sock.listen(BACKLOG)
        sock.settimeout(ACCEPT_POLL_SECONDS)
    except BaseException:
        sock.close()
        with contextlib.suppress(OSError):
            os.unlink(SOCKET_NAME, dir_fd=dir_fd)
        raise
    return sock


# -- arguments --------------------------------------------------------------------


def _text(value, limit: int = MAX_TEXT, *, empty: bool = False) -> str:
    if (
        not isinstance(value, str)
        or len(value) > limit
        or (not value and not empty)
        or not value.isprintable()
    ):
        raise BadRequest
    return value


def _stamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(text: str) -> float:
    """The seconds since the epoch of a time as YYYY-MM-DDTHH:MM:SSZ."""
    return (
        datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
        .replace(tzinfo=timezone.utc)
        .timestamp()
    )


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _safe(function, *args):
    """What function(*args) gives, or {"error": "unreadable"}: a part of a
    page that cannot be read does not stop the others, and no error text is
    sent."""
    try:
        return function(*args)
    except Exception:  # noqa: BLE001 - no error text reaches the console
        return {"error": "unreadable"}


def _start_time(pid: int) -> int | None:
    """When a process started, in clock ticks since boot, read from /proc; None
    when it cannot be read. A process id another process takes over later has
    another start time."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as handle:
            return int(handle.read().rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


class Hello:
    def __init__(
        self,
        pid: int,
        uid: int,
        started: int | None = None,
        asset_sha256: str | None = None,
    ):
        self.pid, self.uid, self.started = pid, uid, started
        self.asset_sha256 = asset_sha256


class Spec:
    """One method: the least role, the handler, whether a call is a read that
    is counted, and whether the handler needs a session."""

    def __init__(self, role: str, handler: str, *, session=True, fold=True):
        self.role, self.handler = role, handler
        self.session, self.fold = session, fold


# The methods of the socket and the least role of each. A method not in this
# table cannot be called. None of them changes governed state: those that
# change anything change a session or a job. No method takes a signature or a
# confirm; `test_login` takes the test PIN.
METHODS = {
    "console_hello": Spec(PROCESS, "_hello", session=False, fold=False),
    "console_banner": Spec(PROCESS, "_banner", session=False, fold=False),
    "session_open": Spec(PROCESS, "_open", session=False, fold=False),
    "session_close": Spec(SESSION, "_close_call", fold=False),
    "session_activity": Spec(SESSION, "_activity", fold=False),
    "overview": Spec(VIEWER, "_overview"),
    "agents": Spec(VIEWER, "_agents"),
    "agent": Spec(VIEWER, "_agent"),
    "approvals": Spec(VIEWER, "_approvals"),
    "audit_page": Spec(VIEWER, "_audit_page"),
    "audit_state": Spec(VIEWER, "_audit_state"),
    "audit_verify_start": Spec(OPERATOR, "_audit_verify_start"),
    "posture": Spec(VIEWER, "_posture"),
    "posture_run": Spec(OPERATOR, "_posture_run"),
    "people": Spec(VIEWER, "_people"),
    "models": Spec(VIEWER, "_models"),
    "aibom": Spec(VIEWER, "_aibom"),
    "evidence": Spec(OPERATOR, "_evidence"),
    "settings": Spec(VIEWER, "_settings"),
    "sessions": Spec(ADMIN, "_sessions"),
    "change_confirm_code": Spec(SESSION, "_confirm_code"),
    "test_login": Spec(PROCESS, "_test_login", session=False, fold=False),
}
CONSOLE_METHOD_ROLES = {name: spec.role for name, spec in METHODS.items()}
# The methods that change session or job state: nothing else changes anything.
STATE_CHANGING = frozenset(
    {
        "console_hello", "session_open", "session_close", "session_activity",
        "audit_verify_start", "posture_run", "evidence", "test_login",
    }
)  # fmt: skip


class _Context:
    def __init__(self, pid: int, uid: int, session: Session | None, settings: dict):
        self.pid, self.uid, self.session, self.settings = pid, uid, session, settings


class ConsoleApiService:
    """The console socket of one kernel. Building it checks the group, the
    directory and the policy and binds the socket, or raises ConsoleApiError
    and leaves nothing behind; start() serves; stop() ends the sessions,
    writes what is folded and removes the socket."""

    def __init__(self, kernel, *, environ=None, mono=boot_clock, wall=time.time):
        self._kernel = kernel
        self._environ = os.environ if environ is None else environ
        self._mono, self._wall = mono, wall
        self._stopping = threading.Event()
        self._warm = threading.Event()
        self._closed = False
        self._threads: list[threading.Thread] = []
        self._queue: queue.Queue = queue.Queue(maxsize=QUEUED)
        self._lock = threading.RLock()
        self._open_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._peer: Hello | None = None
        self._pending: list[tuple] = []
        self._failed = False
        self._verify: dict = {"result": "none"}
        self._verify_running = False
        self._verify_at: float | None = None
        self._posture_at: float | None = None
        self._cache: dict[str, tuple[float, object]] = {}
        self._cache_lock = threading.Lock()
        self._build_locks: dict[str, threading.Lock] = {}
        self.folds = Folds(mono, wall)
        self._opens = Limiter(OPENS_PER_CERTIFICATE, 60.0, mono)
        self._opens_all = Limiter(OPENS_IN_ALL, 60.0, mono)
        self._unknown = Limiter(OPENS_UNKNOWN_PER_CERTIFICATE, 60.0, mono)
        self._unknown_all = Limiter(OPENS_UNKNOWN_IN_ALL, 60.0, mono)
        self._hellos = Limiter(HELLOS_PER_MINUTE, 60.0, mono)
        self._exports = Limiter(EXPORTS_PER_MINUTE, 60.0, mono)
        # One attempt at the test login in each interval, from any source.
        self._attempts = Limiter(1, ATTEMPT_INTERVAL_SECONDS, mono, keys=1)
        self._pin = kernel._pin_login
        self.socket_folds = Folds(mono, wall)
        self._own_uid = os.geteuid()
        self._group = console_group(self._environ)
        self.store = Path(kernel.data_plane.data_dir)
        self.table = SessionTable(
            self.store,
            kernel._trust,
            lambda: kernel.data_plane._audit_mac_key,
            environ=self._environ,
            mono=mono,
            wall=wall,
        )
        try:
            store_fd = _open_directory(self.store)
        except OSError:
            raise ConsoleApiError("directory unusable") from None
        try:
            try:
                self.policy = load_policy(store_fd, self._own_uid)
            except ApiServiceError as exc:
                raise ConsoleApiError(exc.reason) from None
        finally:
            os.close(store_fd)
        try:
            dir_fd = _prepare_directory(
                run_dir(self._environ), self._own_uid, self._group
            )
        except ConsoleApiError:
            raise
        except OSError:
            raise ConsoleApiError("directory unusable") from None
        try:
            self._listener = _listen(dir_fd, self._own_uid, self._group)
        except OSError:
            os.close(dir_fd)
            raise ConsoleApiError("socket unusable") from None
        except BaseException:
            os.close(dir_fd)
            raise
        self._dir_fd = dir_fd

    # -- starting and stopping ---------------------------------------------------

    @property
    def allowed(self) -> list[int]:
        """The uids that may connect: those holding the group `console`, never
        uid 0 and never the kernel's own."""
        return sorted(uid for uid in self.policy if self._admitted(uid))

    def _admitted(self, uid: int) -> bool:
        return (
            CONSOLE_GROUP in self.policy.get(uid, ())
            and uid != 0
            and uid != self._own_uid
        )

    def start(self) -> None:
        """Serve on daemon threads: one accepts, WORKERS answer, one writes
        what is folded."""
        self._threads = [
            threading.Thread(
                target=self._accept, name="ngari-console-accept", daemon=True
            ),
            threading.Thread(
                target=self._flusher, name="ngari-console-flush", daemon=True
            ),
            threading.Thread(
                target=self._warm_up, name="ngari-console-warm", daemon=True
            ),
            *(
                threading.Thread(
                    target=self._worker, name="ngari-console-call", daemon=True
                )
                for _ in range(WORKERS)
            ),
        ]
        for thread in self._threads:
            thread.start()
        logger.info("Console API: on, %d uid(s) allowed", len(self.allowed))

    def stop(self) -> None:
        """Take no more connections, end every session, write what is folded
        and removed from the log last, and remove the socket. A second call
        does nothing. In a thread that holds the kernel's call lock it is a
        RuntimeError: the entries it writes need that lock."""
        held_here = getattr(self._kernel._call_lock, "held_here", None)
        if held_here is not None and held_here():
            raise RuntimeError("stop() is called inside a call of the kernel")
        with self._lock:
            if self._dir_fd is None:
                return
            self._stopping.set()
            with contextlib.suppress(OSError):
                self._listener.shutdown(socket.SHUT_RDWR)
        # Connections still waiting for a worker are closed, then each worker
        # gets a sentinel; every wait ends at one deadline.
        while True:
            try:
                job = self._queue.get_nowait()
            except queue.Empty:
                break
            if job is not None:
                with contextlib.suppress(OSError):
                    job[0].close()
        for _ in range(WORKERS):
            with contextlib.suppress(queue.Full):
                self._queue.put_nowait(None)
        deadline = time.monotonic() + STOP_SECONDS
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        alive = [t.name for t in self._threads if t.is_alive()]
        if alive:
            logger.error("Console API: %d thread(s) still running at stop", len(alive))
        self._end_all("kernel stop")
        hello = self._peer
        if hello is not None:
            self._record(
                "console_stopped", "kernel", "console",
                {"console_pid": hello.pid, "reason": "exit"},
            )  # fmt: skip
        if not self.flush(force=True):
            logger.error("Console API: entries are not written at stop")
        self._closed = True
        self._listener.close()
        with contextlib.suppress(OSError):
            os.unlink(SOCKET_NAME, dir_fd=self._dir_fd)
        os.close(self._dir_fd)
        self._dir_fd = None
        logger.info("Console API: off")

    # -- accepting and answering -------------------------------------------------

    def _warm_up(self) -> None:
        """Read the log once for each reader the calls use, so the first call
        does not: every call is `busy` until this is done. A reader that fails
        here is left to the call that needs it."""
        try:
            key = self._kernel.data_plane._audit_mac_key
            self.table.settings()
            cs.audit_entries(self.store)
            cs.audit_entries(self.store, key)
            self._kernel.data_plane.audit_check()
            last_seen(self.store)
            clock_problem(self.store, self.table.now(), mac_key=key)
        except Exception:  # noqa: BLE001 - the calls that need it read it themselves
            logger.error("Console API: the caches are not warm")
        finally:
            self._warm.set()

    def wait_warm(self, timeout: float | None = None) -> bool:
        """Whether the caches are warm, waiting up to timeout seconds."""
        return self._warm.wait(timeout)

    def _accept(self) -> None:
        failing = False
        while not self._stopping.is_set():
            try:
                conn, _address = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if not failing and not self._stopping.is_set():
                    logger.warning("Console API: a connection cannot be accepted")
                    failing = True
                self._stopping.wait(0.2)
                continue
            failing = False
            try:
                self._admit(conn)
            except BaseException:  # noqa: BLE001 - the service goes on
                logger.error("Console API: a connection ended with an error")
                with contextlib.suppress(OSError):
                    conn.close()

    def _admit(self, conn) -> None:
        """Who the peer is, before a byte of its request is read: a peer with
        no credentials or a uid that does not hold the group `console` is
        turned away with a reply that gives no reason, and a full queue is
        `busy`."""
        peer = peer_credentials(conn)
        if peer is None:
            self._turn_away(conn, "no credentials", 0)
            return
        pid, uid = peer
        if not self._admitted(uid):
            self._turn_away(conn, "uid not allowed", uid)
            return
        try:
            self._queue.put_nowait((conn, pid, uid))
        except queue.Full:
            self._turn_away(conn, "busy", uid, "busy")

    def _turn_away(self, conn, reason: str, uid: int, shown: str | None = None) -> None:
        self.socket_folds.refusal(reason, f"uid {uid}", "-")
        body = {"ok": False, "error": "refused"}
        if shown is not None:
            body["reason"] = shown
        body.update(self._mode_fields())
        with conn:
            self._send(conn, json.dumps(body).encode())

    def _send(self, conn, body: bytes) -> None:
        with contextlib.suppress(OSError):
            send_message(conn, body, CONNECTION_SECONDS)

    def _worker(self) -> None:
        while True:
            job = self._queue.get()
            if job is None:
                return
            conn, pid, uid = job
            if self._stopping.is_set():
                with contextlib.suppress(OSError):
                    conn.close()
                continue
            try:
                with conn:
                    self._send(conn, self._converse(conn, pid, uid))
            except BaseException:  # noqa: BLE001 - the service goes on
                logger.error("Console API: a connection ended with an error")

    def _converse(self, conn, pid: int, uid: int) -> bytes:
        try:
            deadline = time.monotonic() + CONNECTION_SECONDS
            method, args = _request(receive_message(conn, deadline))
        except WireError:
            self.socket_folds.refusal("bad request", f"uid {uid}", "-")
            return _error("bad request", None, self._mode_fields())
        return self.handle(pid, uid, method, args)

    # -- one call ---------------------------------------------------------------

    def handle(self, pid: int, uid: int, method: str, args: dict) -> bytes:
        """The reply to one call by the peer (pid, uid). A refusal is
        `{"ok": false, "error": "refused", "reason": R}`; a call whose
        arguments are not the method's is `bad request`; an error inside the
        method is `failed`. Nothing from a request or an error is sent
        back."""
        spec = METHODS.get(method) if isinstance(method, str) else None
        if spec is None:
            return _error("unknown method", None, self._mode_fields())
        try:
            result = self._run(spec, method, pid, uid, dict(args))
        except Refused as refusal:
            if refusal.reason not in REASONS:
                refusal = Refused("chain")
            if refusal.reason == "bind mismatch":
                self.socket_folds.refusal(refusal.reason, f"uid {uid}", "-")
            else:
                self.folds.refusal(
                    refusal.reason,
                    refusal.source,
                    refusal.fingerprint,
                    refusal.user,
                    refusal.factor,
                )
            return _error("refused", refusal.reason, self._mode_fields())
        except BadRequest:
            self.socket_folds.refusal("bad request", f"uid {uid}", "-")
            return _error("bad request", None, self._mode_fields())
        except Exception:  # noqa: BLE001 - no error of a call reaches the console
            logger.error("Console API: a call failed")
            return _error("failed", None, self._mode_fields())
        try:
            body = json.dumps(
                {"ok": True, "result": result, **self._mode_fields()}, allow_nan=False
            ).encode()
        except (TypeError, ValueError, RecursionError):
            return _error("failed", None, self._mode_fields())
        if len(body) > MAX_MESSAGE_BYTES:
            return _error("failed", None, self._mode_fields())
        return body

    def _mode_fields(self) -> dict:
        """What every reply says of the test login: whether it is on and, when
        it is, when it ends. The console shows a band for it on every page."""
        try:
            _number, settings = self.table.settings()
            state = self._pin.refresh(settings)
        except Exception:  # noqa: BLE001 - settings that do not read are an off console
            return {"test_mode": False}
        if not state["on"]:
            return {"test_mode": False}
        return {"test_mode": True, "test_expires_at": state["expires_at"]}

    def _run(self, spec: Spec, method: str, pid: int, uid: int, args: dict):
        if not self._warm.is_set():
            raise Refused("busy")
        try:
            _number, settings = self.table.settings()
        except Exception:  # noqa: BLE001 - settings that do not read are an off console
            raise Refused("console off") from None
        if self._held():
            raise Refused("held")
        if not settings["enabled"]:
            raise Refused("console off")
        if method != "console_hello":
            hello = self._peer
            if hello is None or hello.pid != pid or hello.uid != uid:
                raise Refused("not hello")
        session = None
        sid = None
        if spec.session:
            sid = args.pop("sid", None)
        poll = args.pop("poll", False) if spec.session else False
        if type(poll) is not bool:
            raise BadRequest
        handler = getattr(self, spec.handler)
        context = _Context(pid, uid, None, settings)
        try:
            inspect.signature(handler).bind(context, **args)
        except TypeError:
            raise BadRequest from None
        if spec.session:
            session = self._session(sid, spec, settings, poll)
            context.session = session
            self._audit_gate()
            if spec.fold:
                self._count_read(session, method)
        try:
            return handler(context, **args)
        except Refused as refusal:
            if session is not None:
                refusal.source = session.source
                refusal.fingerprint = session.identity.fingerprint
                refusal.user = session.identity.user
                refusal.factor = session.factor
            raise

    def _count_read(self, session: Session, method: str) -> None:
        """Count a read for its session, unless the session ended since the
        call was checked: the count is made under the table's lock, which
        ending a session takes, so a read is never counted after the entry
        that closes the session's reads."""
        with self.table._lock:
            if self.table.get(session.sid) is None:
                raise Refused("session ended")
            self.folds.read(
                session.sid, session.identity.user, session.tag, method, session.factor
            )

    def _held(self) -> bool:
        changes = getattr(self._kernel, "_changes", None)
        try:
            return bool(changes is not None and changes.held())
        except Exception:  # noqa: BLE001 - a hold that cannot be read is a hold
            return True

    def _session(self, sid, spec: Spec, settings: dict, poll: bool) -> Session:
        """The session sid names, with its time, identity and role checked:
        otherwise Refused. A session that has run out, or whose operator is not
        admitted or has lost the role, is ended here and recorded."""
        if not sid_ok(sid):
            raise BadRequest
        held = self.table.get(sid)
        if held is None:
            raise Refused(
                "session ended" if self.table.was_ended(sid) else "no session"
            )
        try:
            self._admit_call(held, spec, settings)
        except Refused as refusal:
            refusal.source = held.source
            refusal.fingerprint = held.identity.fingerprint
            refusal.user = held.identity.user
            refusal.factor = held.factor
            raise
        if not poll:
            held.last_activity = self._mono()
        held.calls += 1
        held.last_call_wall = self._wall()
        return held

    def _admit_call(self, held: Session, spec: Spec, settings: dict) -> None:
        if held.pid != (self._peer.pid if self._peer else -1):
            self._end(held, "console exit")
            raise Refused("session ended")
        why = self.table.expired(held, settings)
        if why is not None:
            self._end(held, why)
            raise Refused("session ended")
        if held.factor == FACTOR_PIN:
            try:
                held.identity = self._pin_verdict(held, settings)
            except Refused:
                self._end(held, "test login off")
                raise Refused("session ended", factor=FACTOR_PIN) from None
            self._authorize(spec.role, held)
            return
        try:
            held.identity = self.table.verdict(held, settings)
        except Refused as refusal:
            self._end(
                held, "role" if refusal.reason == "no console role" else refusal.reason
            )
            raise Refused("session ended") from None
        self._authorize(spec.role, held)

    def _pin_verdict(self, held: Session, settings: dict) -> Identity:
        """The identity of a test session while its login is on for the same
        change that opened it and its operator is still a named, pinned one.
        Refused with the reason the session ends for."""
        login = settings["test_login"]
        if (
            login is None
            or login.get("change") != held.login
            or login["user"] != held.identity.user
            or not self._pin.refresh(settings)["on"]
            or clock_problem(self.store, self.table.now(), mac_key=self._audit_key())
            is not None
        ):
            raise Refused("test login off")
        return self._pin_identity(held.identity.user)

    def _pin_identity(self, user: str) -> Identity:
        """The identity a test session has: the named operator, with the viewer
        role and nothing else, whatever console roles they hold."""
        try:
            named = load_identities(self.store / "operators")
            pinned = load_pinned(self.store / "operators")
        except Exception:  # noqa: BLE001 - what cannot be read names no operator
            raise Refused("not enrolled", factor=FACTOR_PIN) from None
        found = [(fp, rec) for fp, rec in named.items() if rec["user"] == user]
        if not found:
            raise Refused("not named", factor=FACTOR_PIN)
        fingerprint, record = found[0]
        cert = pinned.get(fingerprint)
        if cert is None:
            raise Refused("not enrolled", factor=FACTOR_PIN)
        # The certificate is held to what a card open is held to, so a revoked
        # or expired operator keeps no test login.
        if (
            not cert.not_valid_before_utc
            <= self.table.now()
            <= cert.not_valid_after_utc
        ):
            raise Refused("certificate dates", factor=FACTOR_PIN)
        if key_problem(cert) is not None:
            raise Refused("weak key", factor=FACTOR_PIN)
        try:
            trust = self._kernel._trust
            why = trust.problem(cert) if trust.configured() else "chain"
        except Exception:  # noqa: BLE001 - a check that cannot be made refuses
            why = "chain"
        if why is not None:
            raise Refused(why if why in TRUST_REASONS else "chain", factor=FACTOR_PIN)
        return Identity(
            user=record["user"],
            name=record["name"],
            person=record.get("person", record["user"]),
            fingerprint="-",
            roles=(VIEWER,),
            admin=False,
        )

    @staticmethod
    def _authorize(role: str, session: Session) -> None:
        roles = session.identity.roles
        allowed = {
            SESSION: True,
            VIEWER: bool(roles),
            OPERATOR: OPERATOR in roles,
            EITHER: OPERATOR in roles or APPROVER in roles,
            ADMIN: session.identity.admin,
        }.get(role, False)
        if not allowed:
            raise Refused("role")

    # -- the entries ------------------------------------------------------------

    def _write(self, action: str, actor: str, resource: str, details: dict) -> bool:
        """One keyed entry through the kernel; False when it is not written.
        The kernel's call lock is not held: an append waits for the log's own
        lock, and no call of the kernel waits behind that. After stop() none
        is written."""
        if self._closed:
            return False
        try:
            self._kernel._changes_audit(action, actor, resource, details)
        except Exception:  # noqa: BLE001 - whatever stops the entry, the service goes on
            logger.error("Console API: an audit entry is not written")
            return False
        return True

    def _record(self, action: str, actor: str, resource: str, details: dict) -> bool:
        """_write, and an entry that is not written is kept to be tried again
        at every flush, which refuses reads until it is."""
        if self._write(action, actor, resource, details):
            return True
        with self._lock:
            self._pending.append((action, actor, resource, details))
            self._failed = True
        return False

    def _audit_gate(self) -> None:
        """Write what is due, and refuse `not recorded` while an earlier flush
        has failed and this one fails too."""
        self.flush()
        if self._failed:
            raise Refused("not recorded")

    def flush(self, force: bool = False, sid: str | None = None) -> bool:
        """Write the entries kept, then the folds whose window has closed (all
        of them when force is true, or the one of `sid`). Whatever cannot be
        written is kept for the next flush and the service refuses reads until
        a flush writes everything it holds. True when nothing is left."""
        with self._flush_lock:
            ok = True
            with self._lock:
                held, self._pending = self._pending, []
            for k, item in enumerate(held):
                if not self._write(*item):
                    with self._lock:
                        self._pending[:0] = held[k:]
                    ok = False
                    break
            reads, refusals = self.folds.take(force, sid)
            sockets = self.socket_folds.take(force)[1]
            writes = list(self._fold_entries(reads, refusals, sockets))
            for k, (kind, key, item, action, actor, resource, details) in enumerate(
                writes
            ):
                if ok and self._write(action, actor, resource, details):
                    continue
                ok = False
                self._give_back(writes[k:])
                break
            with self._lock:
                self._failed = not ok or bool(self._pending)
            return ok

    def _fold_entries(self, reads: dict, refusals: dict, sockets: dict):
        for sid, fold in reads.items():
            yield (
                "read", sid, fold, "console_reads", fold.user, fold.user,
                {
                    "session": fold.tag, "counts": dict(sorted(fold.counts.items())),
                    "first": _stamp(fold.first), "last": _stamp(fold.last),
                    "factor": fold.factor, "via": _via(fold.factor),
                },
            )  # fmt: skip
        for key, count in refusals.items():
            reason, source, fingerprint, user, factor = key
            yield (
                "refusal", key, count, "console_session_refused", user, user,
                {
                    "reason": reason, "fingerprint": fingerprint, "source": source,
                    "count": count.count, "first": _stamp(count.first),
                    "last": _stamp(count.last), "factor": factor, "via": _via(factor),
                },
            )  # fmt: skip
        for key, count in sockets.items():
            reason, source, _fingerprint, _user, _factor = key
            yield (
                "socket", key, count, "console_refused", "kernel", "console",
                {
                    "reason": reason, "source": source, "count": count.count,
                    "first": _stamp(count.first), "last": _stamp(count.last),
                },
            )  # fmt: skip

    def _give_back(self, writes: list) -> None:
        reads = {key: item for kind, key, item, *_ in writes if kind == "read"}
        refusals = {key: item for kind, key, item, *_ in writes if kind == "refusal"}
        sockets = {key: item for kind, key, item, *_ in writes if kind == "socket"}
        self.folds.restore(reads, refusals)
        self.socket_folds.restore({}, sockets)

    def _flusher(self) -> None:
        while not self._stopping.wait(FLUSH_POLL_SECONDS):
            try:
                self._sweep()
                self.flush()
            except Exception:  # noqa: BLE001 - the service goes on
                logger.error("Console API: a flush failed")

    def _sweep(self) -> None:
        """End the sessions that have run out of time."""
        if not self.table.sessions():
            return
        try:
            _number, settings = self.table.settings()
        except Exception:  # noqa: BLE001 - nothing is ended on settings that do not read
            return
        for held in self.table.sessions():
            why = self.table.expired(held, settings)
            if why is None and held.factor == FACTOR_PIN:
                try:
                    self._pin_verdict(held, settings)
                except Refused:
                    why = "test login off"
            if why is not None:
                self._end(held, why)

    def tick(self) -> None:
        """What the kernel's tick asks of the service: end sessions that have
        run out, including test sessions whose login is off, and write what is
        folded and due."""
        self._pin.tick()
        self._sweep()
        self.flush()

    # -- sessions ---------------------------------------------------------------

    def _end(self, session: Session, reason: str, by: Session | None = None) -> None:
        """End a session and write what follows from it: the reads folded for
        it, then `console_session_closed`. With `by`, that session is added
        in the same step and its tag is named in the entry."""
        if by is None:
            gone = self.table.end(session.sid, reason)
        else:
            gone = self.table.swap(session.sid, reason, by)
        if gone is None:
            return
        self.flush(sid=session.sid)
        details = {
            "session": session.tag, "reason": reason, "calls": session.calls,
            "source": session.source, "fingerprint": session.identity.fingerprint,
            "factor": session.factor, "via": _via(session.factor),
        }  # fmt: skip
        if by is not None:
            details["superseded_by"] = by.tag
        self._record(
            "console_session_closed",
            session.identity.user,
            session.identity.user,
            details,
        )

    def _end_all(self, reason: str, pid: int | None = None) -> None:
        for held in self.table.sessions():
            if pid is None or held.pid == pid:
                self._end(held, reason)

    # -- methods: the console process ------------------------------------------

    def _view(self, settings: dict) -> dict:
        return {
            "enabled": settings["enabled"],
            "bind": settings["bind"],
            "allow": settings["allow"],
            "session": {
                "idle_seconds": settings["idle_seconds"],
                "warning_seconds": IDLE_WARNING_SECONDS,
                "lifetime_seconds": settings["lifetime_seconds"],
                "max_per_operator": settings["max_per_operator"],
                "max_total": settings["max_total"],
                "tls12_for_rsa_cards": settings["tls12_for_rsa_cards"],
            },
        }

    def _hello(
        self, ctx: _Context, version, bind, tls, asset_manifest_sha256=None
    ) -> dict:
        _text(version, 32)
        if asset_manifest_sha256 is not None and not (
            isinstance(asset_manifest_sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", asset_manifest_sha256)
        ):
            raise BadRequest
        if (
            not isinstance(bind, dict)
            or set(bind) != {"interface", "address", "port"}
            or not isinstance(tls, dict)
            or set(tls) != {"library", "providers"}
        ):
            raise BadRequest
        _text(bind["interface"], 16)
        _text(bind["address"], 64)
        library = _text(tls["library"], 128)
        providers = tls["providers"]
        if (
            type(bind["port"]) is not int
            or not isinstance(providers, list)
            or len(providers) > 8
        ):
            raise BadRequest
        providers = [_text(p, 32) for p in providers]
        settings = ctx.settings
        if bind != settings["bind"]:
            raise Refused("bind mismatch")
        banner = settings["banner"]
        number, _ = self.table.settings()
        with self._lock:
            old = self._peer
        started = _start_time(ctx.pid)
        # Another start time means another process only when both are known: a
        # read that fails (no descriptor, no memory) is not a new console.
        if (
            old is None
            or old.pid != ctx.pid
            or old.uid != ctx.uid
            or (
                old.started is not None
                and started is not None
                and old.started != started
            )
        ):
            if not self._hellos.allow():
                raise Refused("rate")
            written = self._write(
                "console_started", "kernel", "console",
                {
                    "console_pid": ctx.pid, "console_uid": ctx.uid, "version": version,
                    "bind": bind, "tls_library": library, "providers": providers,
                    "config_version": number,
                    "asset_manifest_sha256": asset_manifest_sha256,
                },
            )  # fmt: skip
            if not written:
                raise Refused("not recorded")
            if old is not None:
                self._end_all("console exit", old.pid)
                self._record(
                    "console_stopped", "kernel", "console",
                    {"console_pid": old.pid, "reason": "replaced"},
                )  # fmt: skip
            with self._lock:
                self._peer = Hello(ctx.pid, ctx.uid, started, asset_manifest_sha256)
            recorded = asset_manifest_sha256
        else:
            recorded = old.asset_sha256
            if old.started is None and started is not None:
                with self._lock:
                    old.started = started
        return {
            **self._view(settings),
            "config_version": number,
            "banner_set": banner is not None,
            "marking": settings["marking"],
            **self._test_flags(settings),
            "server_cert_sha256": settings["server_cert_sha256"],
            "asset_manifest_sha256": None,
            "asset_manifest_sha256_recorded": recorded,
            **self._trust_material(settings),
        }

    def _trust_material(self, settings: dict) -> dict:
        now = self.table.now()
        limit = settings["crl_max_age_hours"]
        cas = [
            {
                "sha256": sha,
                "pem": cert.public_bytes(serialization.Encoding.PEM).decode(),
            }
            for sha, cert in sorted(ct.enabled_cas(self.store, settings).items())
        ]
        crls = [
            {
                "issuer": issuer,
                "pem": held.crl.public_bytes(serialization.Encoding.PEM).decode(),
                "number": held.number,
                "fresh": ct.fresh(held, now, limit),
                "next_update": ct._stamp(held.next_update)
                if held.next_update
                else None,
            }
            for issuer, held in sorted(ct.held_crls(self.store).items())
        ]
        return {"cas": cas, "crls": crls}

    def _banner(self, ctx: _Context) -> dict:
        banner = ctx.settings["banner"]
        if banner is None:
            raise Refused("console off")
        return {
            "banner": banner,
            "banner_sha256": hashlib.sha256(banner.encode()).hexdigest(),
            "marking": ctx.settings["marking"],
            **self._test_flags(ctx.settings),
        }

    def _open(
        self,
        ctx: _Context,
        cert_der,
        source,
        tls_version,
        cipher,
        banner_sha256,
        replaces=None,
    ) -> dict:
        _text(tls_version, 32)
        _text(cipher, 64)
        _text(banner_sha256, 64)
        _text(source, 64)
        if replaces is not None and not sid_ok(replaces):
            raise BadRequest
        try:
            return self._open_checked(
                ctx, cert_der, source, tls_version, cipher, banner_sha256, replaces
            )
        except Refused as refusal:
            refusal.source = source
            if refusal.user == "-" and refusal.fingerprint != "-":
                refusal.user = self._named(refusal.fingerprint)
            raise

    def _audit_key(self):
        """The kernel's audit key, which the log reads that decide a session
        or the clock are made under."""
        return self._kernel.data_plane._audit_mac_key

    def _enrolled(self, fingerprint: str) -> bool:
        """Whether a certificate with this SHA-256 is pinned."""
        try:
            return fingerprint in load_pinned(self.store / "operators")
        except Exception:  # noqa: BLE001 - what cannot be read is not enrolled
            return False

    def _named(self, fingerprint: str) -> str:
        """The user id a certificate is named under, or `-`."""
        try:
            found = load_identities(self.store / "operators").get(fingerprint)
        except Exception:  # noqa: BLE001 - an unnamed certificate is `-`
            return "-"
        return "-" if found is None else found["user"]

    def _replaced(
        self, ctx, replaces, identity, factor, settings, cert=None
    ) -> Session | None:
        """The live session `replaces` names, when the login that asks for it
        is the same operator: a card login replaces a card session of the same
        certificate or a test session of the same user, and a test login a test
        session of the same user or a card session of the same user whose
        certificate is the one the test login's connection presented (`cert`,
        the SHA-256 of that certificate, or "-" for none). None when it names
        no session that is live: the id is then ignored, as the session is gone
        either way. A session that is open but would be ended at its next call
        or sweep (it ran out, its console process is gone, its operator is
        refused by the identity checks, its test login is off or another one)
        is ended here for that reason and is not replaced, whoever it belongs
        to. A live session of another user is ignored when it is of the other
        factor (the console cannot know a card's user before the call) and
        refused when it is of the same factor; so is a card session of the same
        user whose certificate is not the one the test login presented: it is
        ignored and stays open. One of the same factor and user on another
        certificate is refused. A refused one is never ended. Called with the
        open lock held."""
        if replaces is None:
            return None
        old = self.table.get(replaces)
        if old is None:
            return None
        why = self._lapsed(ctx, old, settings)
        if why is not None:
            self._end(old, why)
            return None
        if old.identity.user != identity.user:
            if old.factor != factor:
                return None
            raise Refused("replace refused", user=identity.user)
        if (
            old.factor == factor == FACTOR_CARD
            and old.identity.fingerprint != identity.fingerprint
        ):
            raise Refused("replace refused", user=identity.user)
        if (
            old.factor == FACTOR_CARD
            and factor == FACTOR_PIN
            and cert != old.identity.fingerprint
        ):
            return None
        return old

    def _lapsed(self, ctx, held: Session, settings: dict) -> str | None:
        """The reason a call or the sweep would end this session now, or None."""
        if held.pid != ctx.pid:
            return "console exit"
        why = self.table.expired(held, settings)
        if why is None and held.factor == FACTOR_PIN:
            try:
                self._pin_verdict(held, settings)
            except Refused:
                why = "test login off"
        elif why is None:
            try:
                self.table.verdict(held, settings)
            except Refused as refusal:
                why = "role" if refusal.reason == "no console role" else refusal.reason
        return why

    def _open_checked(
        self, ctx, cert_der, source, tls_version, cipher, banner_sha256, replaces=None
    ):
        settings = ctx.settings
        banner = settings["banner"]
        if banner is None:
            raise Refused("console off")
        if source_problem(source, settings):
            raise Refused("source")
        if banner_sha256 != hashlib.sha256(banner.encode()).hexdigest():
            raise BadRequest
        _cert, fingerprint = parse_certificate(cert_der)
        if self._enrolled(fingerprint):
            per, total = self._opens, self._opens_all
        else:
            per, total = self._unknown, self._unknown_all
        if not (per.allow(fingerprint) and total.allow()):
            raise Refused("rate", fingerprint=fingerprint)
        try:
            identity = identity_check(
                self.store,
                self._kernel._trust,
                fingerprint,
                settings,
                now=self.table.now(),
                environ=self._environ,
                opening=True,
                mac_key=self._audit_key(),
            )
        except Refused as refusal:
            refusal.fingerprint = fingerprint
            raise
        with self._open_lock:
            try:
                old = self._replaced(ctx, replaces, identity, FACTOR_CARD, settings)
            except Refused as refusal:
                refusal.fingerprint = fingerprint
                raise
            if not self.table.room(identity.user, settings, freeing=old):
                raise Refused("busy", fingerprint=fingerprint, user=identity.user)
            sid = self.table.new_sid()
            now = self._mono()
            session = Session(
                sid, identity, source, FACTOR_CARD, tls_version, cipher, ctx.pid,
                now, self._wall(), now, self._wall(),
            )  # fmt: skip
            written = self._write(
                "console_session_opened", identity.user, identity.user,
                {
                    "session": session.tag, "fingerprint": fingerprint,
                    "person": identity.person, "roles": list(identity.roles),
                    "source": source, "factor": FACTOR_CARD, "tls_version": tls_version,
                    "banner_sha256": banner_sha256, "console_uid": ctx.uid,
                    "console_pid": ctx.pid, "via": "console",
                    **_supersedes(old),
                },
            )  # fmt: skip
            if not written:
                raise Refused(
                    "not recorded", fingerprint=fingerprint, user=identity.user
                )
            session.verdict = (now, self.table.signature(), identity)
            if old is None:
                self.table.add(session)
            else:
                self._end(old, "superseded", by=session)
        return {
            "sid": sid,
            "user": identity.user,
            "name": identity.name,
            "person": identity.person,
            "roles": list(identity.roles),
            "admin": identity.admin,
            "expires_at": _stamp(session.opened_wall + settings["lifetime_seconds"]),
            "idle_seconds": settings["idle_seconds"],
            "warning_seconds": IDLE_WARNING_SECONDS,
            "test_mode": False,
        }

    def _test_flags(self, settings: dict) -> dict:
        """Whether the test login is on, and until when: in the hello, the
        banner and the overview."""
        state = self._pin.refresh(settings)
        return {
            "test_login": state["on"],
            "test_expires_at": state["expires_at"] if state["on"] else None,
        }

    def _test_login(
        self, ctx: _Context, pin, source, replaces=None, cert_sha256=None
    ) -> dict:
        """Open a read-only session as the operator a test login names, on a
        PIN alone. Refused unless the source is 127.0.0.1 or ::1, at most one
        attempt in each interval is looked at, and the count of wrong PINs is
        written before the reply."""
        _text(pin, 64)
        _text(source, 64)
        if replaces is not None and not sid_ok(replaces):
            raise BadRequest
        if cert_sha256 is not None and not (cert_sha256 == "-" or sid_ok(cert_sha256)):
            raise BadRequest
        settings = ctx.settings
        login = settings["test_login"]
        try:
            return self._test_login_checked(
                ctx, pin, source, settings, login, (replaces, cert_sha256)
            )
        except Refused as refusal:
            refusal.source = source
            if login is not None and refusal.user == "-":
                refusal.user = login["user"]
            raise

    def _test_login_checked(
        self, ctx, pin, source, settings, login, replaced=(None, None)
    ) -> dict:
        if login is None:
            raise Refused("test login off")
        if not loopback_source(source):
            raise Refused("source")
        if (
            clock_problem(self.store, self.table.now(), mac_key=self._audit_key())
            is not None
        ):
            raise Refused("clock")
        if not self._attempts.allow():
            raise Refused("rate")
        try:
            outcome = self._pin.attempt(settings, pin)
        except PinRefusal as exc:
            raise Refused(exc.reason, user=exc.user) from None
        user = outcome.user
        if not outcome.ok:
            self._record(
                "console_test_login", "kernel", user,
                {
                    "ok": False, "reason": "wrong pin", "source": source,
                    "failures": outcome.failures, "locked": outcome.locked,
                    "change": login["change"], "factor": FACTOR_PIN,
                    "via": "console-test",
                },
            )  # fmt: skip
            if outcome.locked:
                self._end_logins()
            raise Refused("wrong pin", user=user)
        written: list[bool] = []
        try:
            session, identity = self._open_pin_session(
                ctx, settings, login, source, user, written, *replaced
            )
        except Refused as refusal:
            # The PIN matched and the session was refused: the attempt is
            # still one, and is written as one, unless its entry is already
            # written.
            if written:
                raise
            self._record(
                "console_test_login", "kernel", user,
                {
                    "ok": False, "reason": refusal.reason, "source": source,
                    "failures": 0, "locked": False, "change": login["change"],
                    "factor": FACTOR_PIN, "via": "console-test",
                },
            )  # fmt: skip
            raise
        ends = min(
            session.opened_wall + settings["lifetime_seconds"],
            _epoch(login["expires_at"]),
        )
        return {
            "sid": session.sid,
            "user": user,
            "name": identity.name,
            "person": identity.person,
            "roles": list(identity.roles),
            "admin": False,
            "expires_at": _stamp(ends),
            "idle_seconds": settings["idle_seconds"],
            "warning_seconds": IDLE_WARNING_SECONDS,
            "test_mode": True,
            "test_expires_at": login["expires_at"],
        }

    def _open_pin_session(
        self, ctx, settings, login, source, user, written, replaces=None, cert=None
    ):
        """The session a matched PIN opens, with its two entries, or Refused.
        written gets an item once the attempt's entry is written."""
        identity = self._pin_identity(user)
        with self._open_lock:
            # The login is looked at again here: the attempt released its
            # locks, and an off switch, an end or a new enable may have landed.
            _number, current = self.table.settings()
            held = current["test_login"]
            if (
                held is None
                or held.get("change") != login["change"]
                or not self._pin.refresh(current)["on"]
            ):
                raise Refused("test login off", user=user)
            old = self._replaced(ctx, replaces, identity, FACTOR_PIN, current, cert)
            if not self.table.room(user, settings, freeing=old):
                raise Refused("busy", user=user)
            sid = self.table.new_sid()
            now = self._mono()
            session = Session(
                sid, identity, source, FACTOR_PIN, "-", "-", ctx.pid,
                now, self._wall(), now, self._wall(), login=login["change"],
            )  # fmt: skip
            details = {
                "ok": True, "reason": "ok", "source": source, "failures": 0,
                "locked": False, "change": login["change"], "factor": FACTOR_PIN,
                "via": "console-test",
            }  # fmt: skip
            if not self._write("console_test_login", user, user, details):
                raise Refused("not recorded", user=user)
            written.append(True)
            opened = self._write(
                "console_session_opened", user, user,
                {
                    "session": session.tag, "fingerprint": identity.fingerprint,
                    "person": identity.person, "roles": list(identity.roles),
                    "source": source, "factor": FACTOR_PIN, "tls_version": "-",
                    "banner_sha256": "-", "console_uid": ctx.uid,
                    "console_pid": ctx.pid, "via": "console-test",
                    **_supersedes(old),
                },
            )  # fmt: skip
            if not opened:
                raise Refused("not recorded", user=user)
            if old is None:
                self.table.add(session)
            else:
                self._end(old, "superseded", by=session)
        return session, identity

    def _end_logins(self) -> None:
        """End every test session: the login is off."""
        for held in self.table.sessions():
            if held.factor == FACTOR_PIN:
                self._end(held, "test login off")

    def _close_call(self, ctx: _Context, reason) -> None:
        if reason not in CONSOLE_CLOSE_REASONS:
            raise BadRequest
        self._end(ctx.session, reason)

    def _activity(self, ctx: _Context) -> dict:
        """A user action: the idle time was reset when the call was checked."""
        settings = ctx.settings
        return {
            "idle_seconds": settings["idle_seconds"],
            "warning_seconds": IDLE_WARNING_SECONDS,
        }

    # -- methods: reads ---------------------------------------------------------

    @contextlib.contextmanager
    def _brief(self):
        """The kernel's call lock for one short read of its memory. A lock
        not taken within BRIEF_SECONDS is `busy`."""
        lock = self._kernel._call_lock
        try:
            taken = lock.acquire(timeout=BRIEF_SECONDS)
        except RuntimeError:
            raise Refused("busy") from None
        if not taken:
            raise Refused("busy")
        try:
            yield
        finally:
            lock.release()

    def _cached(self, name: str, make, seconds: float = CACHE_SECONDS, fresh=False):
        """What make() gave in the last `seconds`, or its new result. A
        result being made by another call is not waited for: the older one is
        given, or `busy` when there is none."""
        now = self._mono()
        with self._cache_lock:
            held = self._cache.get(name)
        if held is not None and not fresh and now - held[0] < seconds:
            return held[1]
        with self._cache_lock:
            lock = self._build_locks.setdefault(name, threading.Lock())
        if not lock.acquire(blocking=False):
            if held is not None:
                return held[1]
            raise Refused("busy")
        try:
            value = make()
        finally:
            lock.release()
        with self._cache_lock:
            self._cache[name] = (self._mono(), value)
        return value

    def _overview(self, ctx: _Context) -> dict:
        kernel = self._kernel
        with self._brief():
            running = bool(kernel.running)
            since = getattr(kernel, "_running_since", None)
            uptime = 0.0 if since is None else max(0.0, time.monotonic() - since)
            agents = _safe(lambda: dict(kernel.agent_runtime.get_status()))
        sponsored = _safe(kernel._sponsored_agents)
        store = self.store
        from data_plane import agent_manifest, agent_requests, agent_trips

        trips = _safe(lambda: len(agent_trips.open_trips(store)))
        requests = _safe(lambda: len(agent_requests.pending_requests(store)))
        suspended = _safe(lambda: len(agent_manifest.suspended_agents(store)))
        pending = _safe(lambda: kernel._changes.pending())
        posture = _safe(self._posture_summary)
        _number, settings = self.table.settings()
        return {
            "kernel": {
                "running": running,
                "uptime_seconds": round(uptime, 1),
                "agent_enforcement": "monitor" if kernel.monitor else "enforce",
                "retention_days": kernel.retention_days,
                **self._identity(),
            },
            "agents": {
                "runtime": agents,
                "sponsored": sponsored,
                "suspended": suspended,
            },
            "open_trips": trips,
            "pending_agent_requests": requests,
            "pending_confirm": (
                None
                if not isinstance(pending, dict)
                else {
                    "change": pending.get("id"),
                    "until": pending.get("confirm_until"),
                }
            ),
            "posture": posture,
            "audit": dict(self._verify),
            "rotation": _safe(kernel.data_plane.rotation.report),
            "air_gap": kernel.data_plane.air_gap,
            "fips": _safe(self._fips),
            "console": {
                "sessions": self.table.counts()[0],
                **self._test_flags(settings),
                "crl_hours_left": _safe(self._crl_hours_left, settings),
            },
            "recent_sessions": _safe(self._recent, ctx.session.identity.user),
        }

    def _identity(self) -> dict:
        """The kernel's version and this device's node id. A value that cannot
        be read is None, and `unread` names the reason for it."""
        from aibom import _kernel_version
        from data_plane import node_id

        unread = {}
        version = _kernel_version()
        if version is None:
            unread["version"] = "unavailable"
        try:
            node = node_id.read_node(self.store)
            if node is None:
                unread["node"] = "none"
        except Exception:  # noqa: BLE001 - a node id that does not read is none
            node = None
            unread["node"] = "unreadable"
        return {"version": version, "node": node, "unread": unread}

    def _fips(self) -> dict:
        from data_plane import fips

        found = fips.probe(self._environ)
        return {"required": found["required"], "ok": found["ok"]}

    def _crl_hours_left(self, settings: dict):
        now = self.table.now()
        limit = timedelta(hours=settings["crl_max_age_hours"])
        left = []
        for held in ct.held_crls(self.store).values():
            if held.next_update is None:
                left.append(0.0)
                continue
            end = min(held.next_update, held.this_update + limit)
            left.append(round(max(0.0, (end - now).total_seconds() / 3600), 1))
        return min(left) if left else None

    def _recent(self, user: str) -> list:
        """The operator's last sessions, from entries whose own MAC checks; the last
        value when the reader is busy, and None (not available) when there is none."""

        def make():
            page = audit_reader.page(
                self.store / "audit" / "sovereign_audit.log",
                audit_reader.TAIL,
                RECENT_SESSIONS,
                "console_session_opened",
                user,
                mac_key=self._kernel.data_plane._audit_mac_key,
            )
            return [
                {
                    "timestamp": e.get("timestamp"),
                    "source": e.get("details", {}).get("source"),
                    "factor": e.get("details", {}).get("factor"),
                }
                for e in page["entries"]
                if e.get("verified") and "details" in e
            ]

        name = f"recent {user}"
        try:
            return self._cached(name, make, PEOPLE_SECONDS)
        except (audit_reader.ReaderBusy, Refused):
            with self._cache_lock:
                held = self._cache.get(name)
            return None if held is None else held[1]

    def _agents_list(self) -> list:
        from aibom import agents as listed
        from posture import Store

        holder = Store(self.store, self._environ)
        found = listed(self.store, holder)
        for item in found["items"]:
            item.update(self._manifest_facts(item))
        return found

    def _manifest_facts(self, item: dict) -> dict:
        """The facts of an agent's manifest that checks now, from check_agent,
        and whether a suspension record holds it. A fact that cannot be read is
        None, and `unread` names the reason for each. For a manifest that does
        not check, the sponsor and the detail are not the file's words: the
        sponsor is None and the detail is the reason."""
        from data_plane import agent_manifest as am
        from posture import manifest_line

        name = item["name"]
        facts = None
        try:
            facts = am.check_agent(self.store, name)
            reason = None
        except am.ManifestError as exc:
            reason = exc.reason
        except OSError:
            reason = "unreadable"
        except Exception:  # noqa: BLE001 - an error not named here is no fact
            reason = "error"
        if (item.get("manifest") == "checks") != (reason is None) or (
            facts is not None and not _same_manifest(item, facts)
        ):
            facts, reason = None, "changed"
        unread = {}
        out = dict.fromkeys(
            (
                "manifest_sha256", "signed_at", "not_after", "agent_type", "tools",
                "sponsor", "models", "limits",
            )
        )  # fmt: skip
        if facts is None:
            unread = dict.fromkeys(out, reason)
            out["detail"] = reason
        else:
            out.update(
                manifest_sha256=facts["sha256"],
                signed_at=facts["signed_at"],
                not_after=facts["not_after"],
                agent_type=facts["agent_type"],
                tools=sorted(facts["permissions"]["tools"]),
                sponsor={
                    "user": facts["sponsor"],
                    "name": facts["sponsor_name"],
                    "fingerprint": facts["fingerprint"],
                },
                models=sorted(facts["permissions"].get(am.MODELS, [])),
                limits=facts["limits"],
                detail=manifest_line(facts),
            )
        if am.agent_name_problem(name):
            out["suspended"] = None
            unread["suspended"] = "malformed"
        else:
            try:
                out["suspended"] = am.suspension(self.store, name) is not None
            except Exception:  # noqa: BLE001 - whether it is suspended cannot be told
                out["suspended"] = None
                unread["suspended"] = "unreadable"
        out["unread"] = unread
        return out

    def _agents(self, ctx: _Context) -> dict:
        found = self._cached("agents", self._agents_list, 5.0)
        usage = self._usage()
        items = []
        for item in found["items"]:
            items.append(
                {**_agent_fields(item), "budget_used_today": usage.get(item["name"])}
            )
        return {"readable": found["readable"], "agents": items}

    def _agent(self, ctx: _Context, name) -> dict:
        _text(name, 64)
        found = self._cached("agents", self._agents_list, 5.0)
        for item in found["items"]:
            if item["name"] == name:
                usage = self._usage()
                return {**_agent_fields(item), "budget_used_today": usage.get(name)}
        raise BadRequest

    def _usage(self) -> dict:
        gateway = getattr(self._kernel, "_gateway", None)
        meter = getattr(gateway, "meter", None)
        if meter is None:
            return {}
        try:
            return {
                agent: {
                    k: v
                    for k, v in record.items()
                    if isinstance(v, (int, float, str, bool))
                }
                for agent, record in meter.usage().items()
            }
        except Exception:  # noqa: BLE001 - a meter that cannot be read shows none
            return {}

    def _approvals(self, ctx: _Context) -> dict:
        from data_plane import agent_requests, agent_trips
        from data_plane import changes as ch

        store = self.store

        def trips():
            return [
                _trip_fields(agent, record)
                for agent, record in agent_trips.open_trips(store)[:LIST_MAX]
            ]

        def requests():
            return [
                {k: r.get(k) for k in ("id", "agent", "list", "target", "requested_at")}
                for r in agent_requests.pending_requests(store)[:LIST_MAX]
            ]

        def changes():
            out = {}
            for state in (ch.APPLIED, ch.REFUSED):
                out[state] = _change_ids(ch.folder(store, state))
            out[ch.WITHDRAWN] = _change_ids(ch.folder(store, ch.WITHDRAWN), "")
            opened, omitted, _state = self._cached(
                "open requests", self._open_requests, 5.0
            )
            return {ch.PENDING: opened, **out}, omitted

        def pending():
            try:
                return self._cached("pending changes", self._pending_changes, 5.0)
            except Refused:
                raise
            except Exception:  # noqa: BLE001 - no error text reaches the console
                return {"error": "unreadable"}

        listed = _safe(changes)
        counted = isinstance(listed, tuple)
        return {
            "trips": _safe(trips),
            "requests": _safe(requests),
            "changes": listed[0] if counted else listed,
            "pending_omitted": listed[1] if counted else None,
            "pending_changes": pending(),
        }

    def _open_requests(self) -> tuple:
        """(ids, omitted, scan): the ids of the requests not yet closed, at most
        LIST_MAX of them, those that read before those that do not, and how many
        more there are. One scan of the log, which is given for the caller to
        reuse."""
        from data_plane import changes as ch

        store = self.store
        state = cs.scan(store, self._audit_key())
        ids = ch.open_requests(store, state)
        readable, unread, tried, spent = [], [], 0, 0
        for change_id in ids:
            if (
                len(readable) >= LIST_MAX
                or tried >= READ_ATTEMPTS
                or spent >= READ_BYTES
            ):
                break
            tried += 1
            try:
                path = ch.request_path(store, change_id)
                spent += os.lstat(path).st_size
                if not _opens_like_a_request(path):
                    raise ValueError
                ch.read_request(store, change_id)
                readable.append(change_id)
            except Exception:  # noqa: BLE001 - a request that does not read goes last
                unread.append(change_id)
        shown = (readable + unread + ids[tried:])[:LIST_MAX]
        return shown, len(ids) - len(shown), state

    def _pending_changes(self) -> list:
        """Each request not yet closed as the command line reads it before it
        asks for a PIN: the stored request, its digest and its facts recomputed
        under the audit key, from one scan of the log. A request that does not
        check gives no value, only the reason. Each signature file is checked
        against the request's digest and the pinned certificate."""
        from data_plane import changes as ch
        from data_plane import changes_cli

        store, key, now = self.store, self._audit_key(), self.table.now()
        shown, _omitted, state = self._cached("open requests", self._open_requests, 5.0)
        try:
            idents = ch.identities_by_user(store)
            pinned = load_pinned(store / "operators")
        except Exception:  # noqa: BLE001 - signatures then have no verdict
            idents = pinned = None
        names = (
            "change_sha256", "class", "summary", "summary_ascii", "derived",
            "expires_at", "signatures",
        )  # fmt: skip
        found = []
        for change_id in shown:
            item = {"id": change_id, **dict.fromkeys(names)}
            try:
                loaded = changes_cli._checked(store, change_id, now, key, state)
            except ch.ChangeError as exc:
                reason = exc.reason
                if not isinstance(reason, str) or len(reason) > 32:
                    reason = "unreadable"
                item["unread"] = dict.fromkeys(names, reason)
                found.append(item)
                continue
            except Exception:  # noqa: BLE001 - a request that does not read has no value
                item["unread"] = dict.fromkeys(names, "unreadable")
                found.append(item)
                continue
            request = loaded.request
            item.update(
                change_sha256=loaded.sha,
                summary=request["summary"],
                summary_ascii=ascii(request["summary"]),
                derived={
                    k: loaded.derived[k]
                    for k in ("dangerous", "approvals", "reduces_exposure")
                },
                expires_at=request["expires_at"],
                unread={},
            )
            item["class"] = request["class"]
            try:
                if idents is None:
                    raise ValueError
                item["signatures"] = [
                    {
                        "role": r.role,
                        "user": r.user,
                        "signature_verifies": problem is None,
                        "reason": problem,
                    }
                    for r in ch.read_signatures(store, change_id)
                    if r.role in ("requester", "approver")
                    for problem in [
                        ch.signature_problem(
                            r, idents, pinned, loaded.sha, request["node"]
                        )
                    ]
                ]
            except ch.ChangeError:
                item["unread"]["signatures"] = "signature"
            except Exception:  # noqa: BLE001 - signatures then have no verdict
                item["unread"]["signatures"] = "unreadable"
            found.append(item)
        return found

    def _audit_page(
        self, ctx: _Context, cursor=None, limit=audit_reader.PAGE_DEFAULT,
        action=None, actor=None, since=None, until=None,
    ) -> dict:  # fmt: skip
        try:
            return audit_reader.page(
                self.store / "audit" / "sovereign_audit.log",
                cursor, limit, action, actor, since, until,
                self._kernel.data_plane._audit_mac_key,
            )  # fmt: skip
        except audit_reader.ReaderBusy:
            raise Refused("busy") from None
        except audit_reader.ReaderError:
            raise BadRequest from None
        except OSError:
            raise Refused("busy") from None

    def _audit_state(self, ctx: _Context) -> dict:
        return dict(self._verify)

    def _audit_verify_start(self, ctx: _Context) -> dict:
        with self._lock:
            now = self._mono()
            if self._verify_running:
                raise Refused("busy")
            if (
                self._verify_at is not None
                and now - self._verify_at < VERIFY_INTERVAL_SECONDS
            ):
                raise Refused("rate")
            self._verify_running = True
            self._verify_at = now
            job = self.table.new_sid()[:16]
        user = ctx.session.identity.user
        thread = threading.Thread(
            target=self._verify_job,
            args=(job, user),
            name="ngari-console-verify",
            daemon=True,
        )
        try:
            thread.start()
        except BaseException:
            with self._lock:
                self._verify_running = False
            raise
        return {"job": job}

    def _verify_job(self, job: str, user: str) -> None:
        log = self.store / "audit" / "sovereign_audit.log"
        started = time.monotonic()
        try:
            reason, first, last, count = audit_reader.verify(
                log, self._kernel.data_plane._audit_mac_key
            )
            result = {
                "job": job, "by": "job", "result": "ok" if reason is None else "failed",
                "reason": reason, "time": _stamp(self._wall()),
                "first_hash": first, "last_hash": last, "entries": count,
            }  # fmt: skip
        except Exception:  # noqa: BLE001 - a check that cannot run is a failed check
            result = {
                "job": job, "by": "job", "result": "failed", "reason": "unreadable",
                "time": _stamp(self._wall()), "first_hash": None, "last_hash": None,
                "entries": None,
            }  # fmt: skip
        with self._lock:
            self._verify = result
            self._verify_running = False
        self._record(
            "console_audit_verified", user, "audit",
            {
                "job": job, "result": result["result"], "first_hash": result["first_hash"],
                "last_hash": result["last_hash"], "entries": result["entries"],
                "ms": int((time.monotonic() - started) * 1000),
            },
        )  # fmt: skip

    def _posture_summary(self) -> dict:
        found = self._posture_kept()
        if found is None:
            return {"available": False}
        return {
            k: found.get(k)
            for k in (
                "generated_at",
                "passed",
                "failed",
                "unverified",
                "not_applicable",
                "ok",
                "age_seconds",
                "stale",
            )
        }

    def _posture_kept(self) -> dict | None:
        """The last posture report, whatever its age, with its age in seconds
        and whether that is over POSTURE_STALE_SECONDS, or None when none was
        run. Only posture_run builds one, so no read starts the passes over the
        log that a build makes."""
        with self._cache_lock:
            held = self._cache.get("posture")
        if held is None:
            return None
        age = max(0.0, self._mono() - held[0])
        return {
            **held[1],
            "age_seconds": round(age, 1),
            "stale": age > POSTURE_STALE_SECONDS,
        }

    def _posture_build(self) -> dict:
        import posture

        def make():
            checks = posture.report(
                self.store,
                os.environ,
                source=f"pid {os.getpid()}",
                start_hash=self._kernel.data_plane.start_entry_hash,
                audit_facts=self._kernel.data_plane.audit_facts,
            )
            return posture.as_json(self.store, checks, f"pid {os.getpid()}")

        self._cached("posture", make, CACHE_SECONDS, True)
        return self._posture_kept()

    def _posture(self, ctx: _Context) -> dict:
        found = self._posture_kept()
        return {"available": False} if found is None else found

    def _posture_run(self, ctx: _Context) -> dict:
        with self._lock:
            now = self._mono()
            if (
                self._posture_at is not None
                and now - self._posture_at < POSTURE_INTERVAL_SECONDS
            ):
                raise Refused("rate")
            self._posture_at = now
        return self._posture_build()

    def _people(self, ctx: _Context) -> dict:
        settings = self.table.settings()[1]
        return self._cached(
            "people",
            lambda: _people(self.store, self._environ, self._kernel, settings),
            PEOPLE_SECONDS,
        )

    def _bom(self) -> dict:
        import aibom

        return self._cached(
            "aibom", lambda: aibom.build(self.store, os.environ, str(self.store.parent))
        )

    def _models(self, ctx: _Context) -> dict:
        bom = self._bom()
        return {
            "models": bom["models"],
            "gateway": bom["gateway"],
            "budgets": self._usage(),
        }

    def _aibom(self, ctx: _Context) -> dict:
        return self._bom()

    def _evidence(self, ctx: _Context) -> dict:
        from data_plane import audit_anchor

        posture = self._posture_kept()
        if posture is None or posture["stale"]:
            raise Refused("posture stale")
        if not self._exports.allow(ctx.session.tag):
            raise Refused("rate")
        _number, settings = self.table.settings()
        result = {
            "node": self._identity()["node"],
            "aibom": self._bom(),
            "posture": posture,
            "audit_anchor": _safe(
                audit_anchor, self.store / "audit" / "sovereign_audit.log"
            ),
            "console": _safe(self._settings_view, settings),
        }
        digest = hashlib.sha256(_canonical(result)).hexdigest()
        user = ctx.session.identity.user
        if not self._write(
            "console_export", user, user,
            {
                "session": ctx.session.tag, "what": "evidence", "sha256": digest,
                "via": "console",
            },
        ):  # fmt: skip
            raise Refused("not recorded")
        return {**result, "sha256": digest}

    def _settings_view(self, settings: dict) -> dict:
        number, _ = self.table.settings()
        now = self.table.now()
        limit = settings["crl_max_age_hours"]
        bundle = ct.read_bundle(self.store)
        enabled = set(settings["cas"])
        return {
            "version": number,
            "settings": {
                **self._view(settings),
                "banner": settings["banner"],
                "marking": settings["marking"],
                "server_cert_sha256": settings["server_cert_sha256"],
                "crl_max_age_hours": limit,
                "roles": {u: list(r) for u, r in settings["roles"].items()},
                "test_login": self._pin.refresh(settings)["on"],
            },
            "cas": [
                {
                    "sha256": sha,
                    "subject": cert.subject.rfc4514_string()[:200],
                    "not_after": ct._stamp(ct.not_after(cert)),
                    "trusted": sha in enabled,
                }
                for sha, cert in sorted(bundle.items())
            ],
            "crls": [
                {
                    "issuer": issuer,
                    "number": held.number,
                    "this_update": ct._stamp(held.this_update),
                    "next_update": ct._stamp(held.next_update)
                    if held.next_update
                    else None,
                    "fresh": ct.fresh(held, now, limit),
                    "revoked": held.count(),
                }
                for issuer, held in sorted(ct.held_crls(self.store).items())
            ],
            "history": self._history(),
        }

    def _history(self) -> list:
        out = []
        for entry in cs.audit_entries(
            self.store, self._kernel.data_plane._audit_mac_key
        ):
            action, details = entry["action"], entry["details"]
            if action == "change_applied" and cs.keyed(entry):
                out.append(
                    {
                        "version": details.get("to_version"),
                        "change": entry["resource"],
                        "signers": [
                            s.get("user")
                            for s in details.get("signers", [])
                            if isinstance(s, dict)
                        ],
                        "applied_at": entry["timestamp"],
                        "confirmed_at": None,
                    }
                )
            elif action == "change_confirmed" and cs.keyed(entry):
                for item in out:
                    if item["change"] == entry["resource"]:
                        item["confirmed_at"] = entry["timestamp"]
        return out[-LIST_MAX:]

    def _settings(self, ctx: _Context) -> dict:
        return self._settings_view(ctx.settings)

    def _sessions(self, ctx: _Context) -> dict:
        return {
            "sessions": [
                {
                    "user": s.identity.user,
                    "source": s.source,
                    "opened_at": _stamp(s.opened_wall),
                    "last_call": _stamp(s.last_call_wall),
                    "factor": s.factor,
                    "session": s.tag,
                }
                for s in self.table.sessions()
            ]
        }

    def _confirm_code(self, ctx: _Context, change) -> dict:
        from data_plane import changes as ch

        if not ch.id_ok(change):
            raise BadRequest
        session = ctx.session
        if session.factor != FACTOR_CARD:
            raise Refused("role")
        changes = self._kernel._changes
        pending = changes.pending()
        if pending is None or pending["id"] != change:
            raise Refused("not pending")
        if not changes.may_read_confirm_code(
            change, session.identity.user, session.identity.fingerprint
        ):
            raise Refused("role")
        code = changes.confirm_code(change)
        if code is None:
            raise Refused("not pending")
        return {
            "change": change,
            "code": code,
            "confirm_until": pending["confirm_until"],
        }


def _error(word: str, reason: str | None = None, mode: dict | None = None) -> bytes:
    body = {"ok": False, "error": word}
    if reason is not None:
        body["reason"] = reason
    body.update(mode or {})
    return json.dumps(body).encode()


def _supersedes(old: Session | None) -> dict:
    """The field of an opened entry that names the session it takes the place
    of, or nothing."""
    return {} if old is None else {"supersedes": old.tag}


def _via(factor: str) -> str:
    """The `via` of an entry a session causes."""
    return "console-test" if factor == FACTOR_PIN else "console"


def _opens_like_a_request(path: Path) -> bool:
    """Whether a file starts the way a stored request does, so a file that does
    not is not read whole."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b'{"'
    except OSError:
        return False


def _same_manifest(item: dict, facts: dict) -> bool:
    """Whether the aibom listing's item and a later check give one manifest."""
    sponsor = item.get("sponsor") or {}
    return (
        item.get("agent_type") == facts["agent_type"]
        and item.get("tools") == sorted(facts["permissions"]["tools"])
        and sponsor.get("fingerprint") == facts["fingerprint"]
        and item.get("models") == sorted(facts["permissions"].get("models", []))
        and item.get("limits") == facts["limits"]
    )


def _agent_fields(item: dict) -> dict:
    keys = (
        "name", "registered", "manifest", "detail", "sponsor", "manifest_sha256",
        "signed_at", "not_after", "models", "limits", "suspended", "paused",
        "agent_type", "tools", "unread",
    )  # fmt: skip
    return {k: item.get(k) for k in keys}


def _trip_fields(agent: str, record: dict) -> dict:
    """A trip's fields as its pause record gives them. A record that is not
    what the kernel writes gives its trip id (None when it names none) and
    None, with the reason, for the rest."""
    from data_plane import agent_trips

    task = record.get("task")
    try:
        _epoch(record.get("paused_at"))
        plain = agent_trips.well_formed(record) and bool(
            agent_trips._TASK_ID.fullmatch(task)
        )
    except Exception:  # noqa: BLE001 - a record that does not read is malformed
        plain = False
    names = ("reason", "since", "limit", "count", "value", "task")
    trip = record.get("trip")
    if not plain:
        return {
            "trip": trip,
            "agent": agent,
            **dict.fromkeys(names),
            "unread": dict.fromkeys(names, "malformed"),
        }
    return {
        "trip": trip,
        "agent": agent,
        "reason": record["reason"],
        "since": record["paused_at"],
        "limit": record["limit"],
        "count": record["count"],
        "value": record["value"],
        "task": task,
        "unread": {},
    }


def _change_ids(folder: Path, suffix: str = ".json") -> list:
    """The ids named by the files of a folder of requests: a name is the id and
    the suffix, which the folder of withdraw marks does not have. A name that is
    not an id is not listed."""
    from data_plane import changes as ch

    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    return [
        n.removesuffix(suffix)
        for n in names
        if n.endswith(suffix) and ch.id_ok(n.removesuffix(suffix))
    ][:LIST_MAX]


def _people(store: Path, environ, kernel, settings: dict) -> dict:
    from data_plane import (
        agent_manifest,
        command_entries,
        keys_cli,
        operator_auth,
        pinning,
        roles,
    )

    pinned = operator_auth.load_pinned(store / "operators")
    named = operator_auth.load_identities(store / "operators")
    try:
        seen = operator_auth.last_seen(store)
    except Exception:  # noqa: BLE001 - a log that cannot be read shows no last seen
        seen = {}
    try:
        files = roles.load_roles(store) or {}
    except Exception:  # noqa: BLE001 - a roles file that cannot be read shows no roles
        files = {}
    pins = {}
    entries = cs.audit_entries(store, kernel.data_plane._audit_mac_key)
    counting = {id(entry) for entry in command_entries.counted(entries)}
    verdicts = pinning.View(store, entries).proof_verdicts
    for position, entry in enumerate(entries):
        if entry["action"] in ("operator_pinned", "operator_card_checked"):
            fp = entry["details"].get("fingerprint")
            held = pins.setdefault(fp, {})
            held[entry["action"]] = {
                "at": entry["timestamp"],
                "by": entry["actor"],
                "possession": entry["details"].get("possession"),
                "factory_pin": entry["details"].get("factory_pin"),
                "counts": id(entry) in counting
                and verdicts.get(position, pinning.PROOF_HOLDS)
                in (pinning.PROOF_HOLDS, pinning.PROOF_NONE),
                "proof": verdicts.get(
                    position,
                    "not judged" if "proof" in entry["details"] else pinning.PROOF_NONE,
                ),
            }
    people = []
    for fingerprint, who in sorted(named.items(), key=lambda kv: kv[1]["user"]):
        cert = pinned.get(fingerprint)
        last = seen.get(who["user"])
        people.append(
            {
                "user": who["user"],
                "name": who["name"],
                "person": who.get("person", who["user"]),
                "fingerprint": fingerprint,
                "subject": None if cert is None else operator_auth.subject(cert),
                "key_type": None
                if cert is None
                else operator_auth._key_type(cert.public_key()),
                "not_after": None if cert is None else ct._stamp(ct.not_after(cert)),
                "last_seen": None
                if last is None
                else last.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "roles": list(files.get(who["user"], [])),
                "console_roles": list(settings["roles"].get(who["user"], [])),
                "enrolment": pins.get(fingerprint, {}),
            }
        )
    status = keys_cli.status(store, environ)
    contents = status["keystore"]["contents"]
    return {
        "operators": people,
        "retired": _safe(
            lambda: sorted(
                p.stem for p in (store / "operators" / "retired").glob("*.json")
            )
        ),
        "keys": {
            "provider": status["selected_provider"],
            "keystore_serial": None if contents is None else contents["serial"],
            "rotation": _safe(kernel.data_plane.rotation.report),
        },
        "agents_suspended": _safe(lambda: len(agent_manifest.suspended_agents(store))),
    }


# -- the kernel's side: when the socket is built -------------------------------


class ConsoleHost:
    """Builds the console socket while the version in force says the console
    is enabled, and ends it when the version says it is not. A socket that
    cannot be built does not stop the kernel: it is logged, recorded as
    `console_refused` once for each reason, and tried again after
    RETRY_SECONDS."""

    def __init__(self, kernel, environ=None, mono=boot_clock):
        self._kernel = kernel
        self._environ = os.environ if environ is None else environ
        self._mono = mono
        self.service: ConsoleApiService | None = None
        self._next_try = 0.0
        self._said: str | None = None
        self._lock = threading.Lock()

    def _enabled(self) -> bool:
        store = Path(self._kernel.data_plane.data_dir)
        if not cs.console_dir(store).exists():
            return False
        try:
            held = cs.in_force(store, self._kernel.data_plane._audit_mac_key)
        except OSError as exc:
            if exc.errno == errno.EAGAIN:
                # The log was busy: what is in force is not known, so the
                # console stays as it is.
                return self.service is not None
            return False
        except Exception:  # noqa: BLE001 - settings that do not read are an off console
            return False
        return cs.effective(held.settings)["enabled"] is True

    def tick(self) -> None:
        """Build the socket, or end it, as the version in force says. Outside
        the kernel's call lock. An ended service is stopped with no lock of
        the host held, so a slow stop holds nothing up."""
        ended = None
        with self._lock:
            enabled = self._enabled()
            if self.service is not None:
                if enabled:
                    self.service.tick()
                    return
                ended, self.service = self.service, None
            elif not enabled:
                self._said = None
                return
            elif self._mono() >= self._next_try:
                self._next_try = self._mono() + RETRY_SECONDS
                self._build()
        if ended is not None:
            ended.stop()

    def _build(self) -> None:
        try:
            service = ConsoleApiService(self._kernel, environ=self._environ)
        except (ConsoleApiError, OSError) as exc:
            reason = getattr(exc, "reason", "socket unusable")
            logger.error("Console API: the socket cannot be built (%s)", reason)
            if reason != self._said:
                self._said = reason
                self._note(reason)
            return
        try:
            service.start()
        except BaseException:
            service.stop()
            raise
        self.service = service
        self._said = None

    def _note(self, reason: str) -> None:
        now = _stamp(time.time())
        try:
            self._kernel._changes_audit(
                "console_refused", "kernel", "console",
                {
                    "reason": reason, "source": "kernel", "count": 1,
                    "first": now, "last": now,
                },
            )  # fmt: skip
        except Exception:  # noqa: BLE001 - the kernel goes on
            logger.error("Console API: an audit entry is not written")

    def stop(self) -> None:
        with self._lock:
            service, self.service = self.service, None
        if service is not None:
            service.stop()
