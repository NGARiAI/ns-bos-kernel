"""The local AI gateway's service (docs/GATEWAY.md): HTTP on a Unix socket,
the one endpoint through which an agent reaches an inference engine.

The service is built by the kernel's process and writes through the kernel's
audit hook. The operating system says who the peer of a connection is
(SO_PEERCRED); its uid must hold the group `gateway` in the API service's
policy file. A request must carry a gateway key (`Authorization: Bearer`)
that the key store accepts for that uid. Every refusal, whatever its
reason, is the same 401 reply, and refusals are recorded folded: one entry for
each uid, reason and key in each window, with a count.

What the service does with a request that is neither refused nor
`GET /v1/models` is the handler's: the default handler answers 501. The
handler is the place the proxy to the engines plugs in. It gives a Response,
or a Stream when the reply is sent in pieces as it is made.

The socket is a Unix socket in the kernel's data directory. The service
opens no TCP or UDP socket.
"""

import contextlib
import contextvars
import grp
import json
import logging
import math
import os
import select
import socket
import stat
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from api_client import connect_under
from api_service import (
    MAX_UID,
    RUN_DIR,
    ApiServiceError,
    _open_directory,
    _opened_in_sandbox_binds,
    _remove_stale_socket,
    load_policy,
    peer_credentials,
)
from data_plane import checked_entry
from data_plane.agent_manifest import TIME_FORMAT, check_agent
from data_plane.gateway_keys import GatewayKeys, KeyRefused
from gateway.http import (
    BAD_REQUEST,
    CONTINUE_REPLY,
    HEAD_END,
    HEAD_TOO_LARGE,
    INTERNAL,
    LAST_CHUNK,
    MAX_BODY_BYTES,
    MAX_HEAD_BYTES,
    NOT_IMPLEMENTED,
    OK,
    REQUEST_TIMEOUT,
    TOO_LARGE,
    UNAUTHORIZED,
    UNAVAILABLE,
    HttpError,
    Request,
    Response,
    Stream,
    chunk,
    error_response,
    head_end,
    parse_head,
    render,
    render_stream_head,
)
from inference.model_manifest import ModelPolicy

logger = logging.getLogger("ns_bos_kernel")

GATEWAY_DIR = "gateway"
SOCKET_NAME = "gateway.sock"
GROUP_ENV = "NGARI_GATEWAY_GROUP"
POLICY_GROUP = "gateway"  # the group of api_policy.json that may connect
MODELS_PATH = "/v1/models"
# How long a peer has to send the head of its request, counted from the
# connection, however slowly it sends: the key has not been checked yet, so
# this is short. Then, once the key has passed, its body, and how long a
# reply may take to be taken.
HEAD_SECONDS = 3.0
BODY_SECONDS = 30.0
WRITE_SECONDS = 10.0
# How long stop() waits for the connections that are running.
STOP_SECONDS = 30.0
# How often the accept loop looks at its stop flag, and the refusals' writer
# at its window.
ACCEPT_POLL_SECONDS = 0.5
FLUSH_POLL_SECONDS = 0.5
ACCEPT_RETRY_SECONDS = 0.2
BACKLOG = 32
# Connections served at once, and the most one uid holds at once. The kernel's
# own uid has no such cap: in owner mode it is the uid of every agent, and a
# cap of 4 would be the whole capacity. A uid that holds a connection already
# may not take one of the last RESERVED_SLOTS, so a uid with none can always
# be served. A connection over a limit gets a 503 and no thread.
MAX_CONNECTIONS = 16
MAX_PER_UID = 4
RESERVED_SLOTS = 2
READ_CHUNK = 4096
# Refusals are written once in each window for each uid, reason and key,
# with a count and the first and last time. At most MAX_FOLDED different ones
# that name no key are held in a window: more are counted under their reason
# alone. A refusal that names a key is always held under that key.
FOLD_SECONDS = 60.0
MAX_FOLDED = 256

# The words that say why a request was refused, in the audit entry and
# nowhere else: the reply is the same for each of them. The reasons of a key
# that is refused (data_plane/gateway_keys.py) are held here too.
NO_CREDENTIALS = "no credentials"
UID_NOT_ALLOWED = "uid not allowed"
NO_KEY = "no key"
BAD_KEY = "bad key"
MALFORMED = "malformed"
TOO_LARGE_REASON = "too large"
TIMEOUT = "timeout"
BUSY = "busy"
CHECK_FAILED = "check failed"
NOT_SPONSORED = "not sponsored"
SUPERSEDED = "superseded"
AUDIT_FAILED = "audit failed"
REFUSAL_REASONS = frozenset(
    {
        NO_CREDENTIALS, UID_NOT_ALLOWED, NO_KEY, BAD_KEY, MALFORMED,
        TOO_LARGE_REASON, TIMEOUT, BUSY, CHECK_FAILED, NOT_SPONSORED,
        SUPERSEDED, AUDIT_FAILED, "not recorded", "revoked", "retired", "expired", "wrong uid",
        "suspended", "paused", "store unreadable", "log unreadable", "log broken", "clock",
        "not found", "bad method", "invalid request", "model not listed",
        "model refused", "signing off", "tool not listed", "engine owner",
        "engine not accepted", "engine down", "engine list failed", "no place", "rate", "budget",
        "over budget", "name", "meter failed",
    }
)  # fmt: skip

STARTED = "gateway_started"
STOPPED = "gateway_stopped"
LISTED = "gateway_models_listed"
REFUSED = "gateway_refused"
OUTAGE = "gateway_audit_failed"
CALL_ENTRY = "gateway_call"
REQUEST_ENTRY = "gateway_request"
# While the audit log cannot take an entry the service probes it with one
# entry: PROBE_FIRST seconds after the stop, then at intervals that double up
# to PROBE_MOST. A stop that begins within PROBE_MOST seconds of a resume
# starts at twice the interval the last one ended with. The entry names at
# most MAX_IDS calls whose end entry is missing and at most MAX_IDS requests
# whose start entry was not synced.
PROBE_FIRST = 5.0
PROBE_MOST = 60.0
MAX_IDS = 32


class GatewayError(Exception):
    """The service cannot start. `reason` is one of a set of phrases: it
    names no path and holds nothing read from a file."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Refusal(Exception):
    """A request that is refused with the 401 reply. `key` is the id of the
    key the secret matched, or None."""

    def __init__(self, reason: str, key: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.key = key


@dataclass(frozen=True)
class Caller:
    """Who a request is from, once its key has passed: the key's id, the
    agent it is bound to and that agent's manifest SHA-256, and the user id
    and process id of the peer, as the operating system gave them. `link`
    asks about the connection the request came on: `link.gone()` is True once
    the peer has closed it."""

    key: str
    agent: str
    manifest_sha256: str
    uid: int
    pid: int
    link: object = field(default=None, compare=False, repr=False)


def peer_gone(conn: socket.socket) -> bool:
    """Whether the peer of conn has closed it, looked at without reading and
    without waiting: a connection with nothing to read is not gone, one
    that has bytes is not gone, and one that gives the end of the stream or
    an error is. A peer that shut only its sending side after the request
    looks closed too."""
    try:
        if not select.select([conn], [], [], 0)[0]:
            return False
        return conn.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):
        return True


class _Link:
    def __init__(self, conn: socket.socket):
        self._conn = conn

    def gone(self) -> bool:
        return peer_gone(self._conn)


class _Sink:
    """What a Stream writes its body to: the chunks of one connection. A
    write that fails, or that the peer does not take within WRITE_SECONDS,
    leaves the sink broken, and every later write is refused."""

    def __init__(self, conn: socket.socket):
        self._conn = conn
        self.broken = False

    def _send(self, data: bytes) -> bool:
        if self.broken:
            return False
        try:
            self._conn.settimeout(WRITE_SECONDS)
            self._conn.sendall(data)
        except OSError:
            self.broken = True
            return False
        return True

    def begin(self, head: bytes) -> bool:
        return self._send(head)

    def write(self, data: bytes) -> bool:
        """Send data as one chunk; False when the peer cannot take it."""
        return self._send(chunk(data))

    def gone(self) -> bool:
        return self.broken or peer_gone(self._conn)

    def end(self) -> None:
        """End the body and the sending side, when the peer is still there."""
        if self._send(LAST_CHUNK):
            with contextlib.suppress(OSError):
                self._conn.shutdown(socket.SHUT_WR)


def not_implemented(request: Request, body: bytes, caller: Caller) -> Response:
    """The default handler: every request that is not a models listing is
    answered 501."""
    return error_response(NOT_IMPLEMENTED)


def gateway_socket_path(data_dir) -> Path:
    """Where the service of the kernel on data_dir listens."""
    return Path(data_dir).joinpath("sovereign", RUN_DIR, GATEWAY_DIR, SOCKET_NAME)


def gateway_group(environ=None) -> int | None:
    """The group id NGARI_GATEWAY_GROUP names, a number or a group name, or
    None when it is unset or empty. GatewayError("group unknown") for a name
    or number that is no group."""
    env = os.environ if environ is None else environ
    value = env.get(GROUP_ENV, "").strip()
    if not value:
        return None
    if value.isascii() and value.isdigit():
        gid = int(value)
        if gid > MAX_UID:
            raise GatewayError("group unknown")
        return gid
    try:
        return grp.getgrnam(value).gr_gid
    except (KeyError, ValueError):
        raise GatewayError("group unknown") from None


def check_parent(status, uid: int, group: int | None) -> None:
    """Refuse a directory above the socket's, by its stat result, that
    another user owns or that the group or others can write, and, with no
    group, one the group or others can read or search."""
    if status.st_uid != uid:
        raise GatewayError("directory owner")
    if stat.S_IMODE(status.st_mode) & (0o022 if group is not None else 0o077):
        raise GatewayError("directory mode")


def directory_mode(group: int | None) -> int:
    """The mode of the socket's directory: owner only, or with a group the
    owner and the group's search."""
    return 0o710 if group is not None else 0o700


def socket_mode(group: int | None) -> int:
    """The mode of the socket: owner only, or the owner and the group."""
    return 0o660 if group is not None else 0o600


def check_directory(status, uid: int, group: int | None) -> None:
    """Refuse the socket's directory, by its stat result, unless it is a
    directory of this user with its mode (and group, when there is one)."""
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != uid:
        raise GatewayError("directory owner")
    if stat.S_IMODE(status.st_mode) != directory_mode(group) or (
        group is not None and status.st_gid != group
    ):
        raise GatewayError("directory mode")


def check_socket(status, uid: int, group: int | None) -> None:
    """Refuse what is under the socket's name, by its stat result, unless it
    is a socket of this user with its mode (and group, when there is one)."""
    if (
        not stat.S_ISSOCK(status.st_mode)
        or status.st_uid != uid
        or stat.S_IMODE(status.st_mode) != socket_mode(group)
        or (group is not None and status.st_gid != group)
    ):
        raise GatewayError("socket mode")


def _prepare_directory(run_fd: int, uid: int, group: int | None) -> int:
    """The open directory the socket goes in, under run_fd. A directory made
    here is given its mode and group. One that is there already is changed
    in no way: it must be this user's with the mode and group the access
    asks for, or the start is refused."""
    try:
        os.mkdir(GATEWAY_DIR, 0o700, dir_fd=run_fd)
        made = True
    except FileExistsError:
        made = False
    fd = None
    try:
        fd = _open_directory(GATEWAY_DIR, dir_fd=run_fd)
        if made:
            if group is not None:
                os.fchown(fd, -1, group)
            os.fchmod(fd, directory_mode(group))
        check_directory(os.fstat(fd), uid, group)
    except BaseException:
        if fd is not None:
            os.close(fd)
        if made:
            # A directory made here that did not come out right is taken
            # away again: the next start would refuse it for ever.
            with contextlib.suppress(OSError):
                os.rmdir(GATEWAY_DIR, dir_fd=run_fd)
        raise
    return fd


def _listen(gateway_fd: int, uid: int, group: int | None) -> socket.socket:
    """A socket bound to the service's name in the open directory
    gateway_fd, given its mode and group, checked after the bind and
    listening only once it checks."""
    try:
        _remove_stale_socket(gateway_fd, uid, SOCKET_NAME)
    except ApiServiceError as exc:
        raise GatewayError(exc.reason) from None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(f"/proc/self/fd/{gateway_fd}/{SOCKET_NAME}")
    except BaseException:
        sock.close()
        raise
    try:
        try:
            # A link put under the name after the bind is not followed: the
            # call refuses it, and so does a system that cannot leave a
            # link alone.
            if group is not None:
                os.chown(
                    SOCKET_NAME, -1, group, dir_fd=gateway_fd, follow_symlinks=False
                )
            os.chmod(
                SOCKET_NAME, socket_mode(group), dir_fd=gateway_fd,
                follow_symlinks=False,
            )  # fmt: skip
        except (ValueError, NotImplementedError):
            raise GatewayError("socket unusable") from None
        check_socket(
            os.stat(SOCKET_NAME, dir_fd=gateway_fd, follow_symlinks=False), uid, group
        )
        sock.listen(BACKLOG)
        sock.settimeout(ACCEPT_POLL_SECONDS)
    except BaseException:
        sock.close()
        with contextlib.suppress(OSError):
            os.unlink(SOCKET_NAME, dir_fd=gateway_fd)
        raise
    return sock


class _Refusals:
    """The refusals of the current window, counted for each (reason, uid,
    key), with the wall-clock time of the first and of the last. The window
    opens at the first refusal and closes FOLD_SECONDS later, when take()
    gives the counts and clears them: a thousand refusals in a window are one
    entry with a count of a thousand."""

    def __init__(
        self,
        clock,
        window: float = FOLD_SECONDS,
        limit: int = MAX_FOLDED,
        wall=time.time,
    ):
        self._clock, self._window, self._limit = clock, window, limit
        self._wall = wall
        self._lock = threading.Lock()
        self._counts: dict[tuple, list] = {}  # key: [count, first, last]
        self._opened: float | None = None

    def add(
        self,
        reason: str,
        uid: int | None,
        key: str,
        count: int = 1,
        first: float | None = None,
        last: float | None = None,
    ) -> None:
        with self._lock:
            now = self._wall()
            first = now if first is None else first
            last = now if last is None else last
            held = (reason, uid, key)
            if (
                held not in self._counts
                and len(self._counts) >= self._limit
                and key == "-"
            ):
                held = (reason, None, "-")
            entry = self._counts.setdefault(held, [0, first, last])
            entry[0] += count
            entry[1] = min(entry[1], first)
            entry[2] = max(entry[2], last)
            if self._opened is None:
                self._opened = self._clock()

    def due(self, force: bool = False) -> bool:
        """Whether take() would give counts now: some are held and the window
        has closed, or force is true."""
        with self._lock:
            return bool(self._counts) and (
                force or self._clock() - self._opened >= self._window
            )

    def take(self, force: bool = False) -> list[tuple[tuple, int, float, float]]:
        """The (key, count, first, last) of the window, and the window
        cleared, once the window has closed or when force is true."""
        with self._lock:
            if not self._counts or (
                not force and self._clock() - self._opened < self._window
            ):
                return []
            taken = [(held, *entry) for held, entry in self._counts.items()]
            self._counts, self._opened = {}, None
            return taken

    def restore(self, taken: list[tuple[tuple, int, float, float]]) -> None:
        """Put counts back that could not be written; they are tried again
        a window from now."""
        for (reason, uid, key), count, first, last in taken:
            self.add(reason, uid, key, count, first, last)
        with self._lock:
            self._opened = self._clock()


def _stamp(seconds: float) -> str:
    """A wall-clock time as the audit log writes times."""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(TIME_FORMAT)


class _Outage:
    """Whether the audit log has refused an entry, and what it cost: the
    wall-clock time of the first and of the last entry that failed, how many
    failed, how many of them were call entries and the request ids of those
    (at most MAX_IDS, oldest first), the same for the request entries that
    failed, the probes that failed, and when the next probe is due on the
    service's clock. A stop that begins soon after a resume starts at twice
    the interval the last stop ended with, so a fault the probe does not meet
    is not a stop and a resume every PROBE_FIRST seconds. Entries are failed
    under the kernel's call lock, or by a thread that holds it already; the
    state has a lock of its own for the readers that do not hold it."""

    def __init__(self, clock, wall=time.time):
        self._clock, self._wall = clock, wall
        self._lock = threading.Lock()
        self._resumed: float | None = None  # the clock at the last resume
        self._ended_at = PROBE_FIRST  # the interval the last stop ended with
        self._reset()

    def _reset(self) -> None:
        self._stopped = False
        self._first = self._last = 0.0
        self._entries = self._calls = self._probes = 0
        self._ids: list[str] = []
        self._refused_ids: list[str] = []
        self._due = 0.0
        self._interval = PROBE_FIRST

    @property
    def stopped(self) -> bool:
        with self._lock:
            return self._stopped

    def failed(self, action: str, details: dict) -> bool:
        """Count an entry that could not be written. True when this one
        began the stop."""
        with self._lock:
            now = self._wall()
            began = not self._stopped
            if began:
                self._reset()
                self._stopped = True
                self._first = now
                soon = (
                    self._resumed is not None
                    and self._clock() - self._resumed < PROBE_MOST
                )
                if soon:
                    self._interval = min(PROBE_MOST, self._ended_at * 2)
                self._due = self._clock() + self._interval
            self._last = now
            self._entries += 1
            if action == CALL_ENTRY:
                self._calls += 1
                ident = details.get("id") if isinstance(details, dict) else None
                if isinstance(ident, str) and len(self._ids) < MAX_IDS:
                    self._ids.append(ident)
            if action == REQUEST_ENTRY:
                ident = details.get("id") if isinstance(details, dict) else None
                if isinstance(ident, str) and len(self._refused_ids) < MAX_IDS:
                    self._refused_ids.append(ident)
            return began

    def retry_after(self) -> int:
        """Whole seconds to the next probe, from 1 to PROBE_MOST."""
        with self._lock:
            seconds = math.ceil(self._due - self._clock())
        return max(1, min(int(PROBE_MOST), seconds))

    def due(self, force: bool = False) -> bool:
        """Whether a probe is to be tried now."""
        with self._lock:
            return self._stopped and (force or self._clock() >= self._due)

    def missed(self) -> None:
        """A probe failed: the next is due after twice the last interval, at
        most PROBE_MOST."""
        with self._lock:
            self._probes += 1
            self._interval = min(PROBE_MOST, self._interval * 2)
            self._due = self._clock() + self._interval

    def details(self) -> dict:
        """The details of the entry that records the stop."""
        with self._lock:
            return {
                "first": _stamp(self._first), "last": _stamp(self._last),
                "entries": self._entries, "calls": self._calls,
                "ids": list(self._ids), "refused_ids": list(self._refused_ids),
                "probes": self._probes,
            }  # fmt: skip

    def clear(self) -> None:
        """The stop is over: the log took the entry."""
        with self._lock:
            self._resumed, self._ended_at = self._clock(), self._interval
            self._reset()


class GatewayService:
    """The gateway of one kernel. Building it reads the policy, makes the
    socket's directory and binds the socket, or raises GatewayError and
    leaves nothing behind; start() serves; stop() ends it and removes the
    socket.

    `handler(request, body, caller) -> Response` answers every request whose
    key passed and that is not a models listing. `models` is the
    ModelPolicy a listing is checked against; the default reads the signed
    manifest in the store's models directory."""

    def __init__(
        self,
        kernel,
        *,
        handler=not_implemented,
        models: ModelPolicy | None = None,
        environ=None,
        clock=time.monotonic,
    ):
        self._kernel = kernel
        self._handler = handler
        self._stopping = threading.Event()
        self._thread = None
        self._started = False
        self._stop_lock = threading.Lock()
        self._closed = False  # set under the call lock: no entry follows the stop
        self._flusher = None
        self._lock = threading.Lock()  # guards _active and _per_uid
        self._active: dict[socket.socket, tuple[threading.Thread, int]] = {}
        self._per_uid: dict[int, int] = {}
        self._keys_lock = threading.Lock()
        self._on_stop: list = []
        self._keys = None
        self._keys_mac = None
        self._refusals = _Refusals(clock)
        self._outage = _Outage(clock)
        self.refused_value = False  # the last entry failed for its values
        uid = os.geteuid()
        self._own_uid = uid
        self._group = gateway_group(environ)
        self.store = Path(kernel.data_plane.data_dir)
        self.models = (
            models if models is not None else ModelPolicy(self.store / "models")
        )
        try:
            store_fd = _open_directory(self.store)
        except OSError:
            raise GatewayError("directory unusable") from None
        try:
            try:
                if _opened_in_sandbox_binds(store_fd):
                    raise GatewayError("directory in the sandbox")
                check_parent(os.fstat(store_fd), uid, self._group)
                self.policy = load_policy(store_fd, uid)
                with contextlib.suppress(FileExistsError):
                    os.mkdir(RUN_DIR, 0o700, dir_fd=store_fd)
                run_fd = _open_directory(RUN_DIR, dir_fd=store_fd)
            except ApiServiceError as exc:
                raise GatewayError(exc.reason) from None
            except OSError:
                raise GatewayError("directory unusable") from None
        finally:
            os.close(store_fd)
        try:
            check_parent(os.fstat(run_fd), uid, self._group)
            gateway_fd = _prepare_directory(run_fd, uid, self._group)
        except OSError:
            raise GatewayError("directory unusable") from None
        finally:
            os.close(run_fd)
        try:
            self._listener = _listen(gateway_fd, uid, self._group)
        except OSError:
            os.close(gateway_fd)
            raise GatewayError("socket unusable") from None
        except BaseException:
            os.close(gateway_fd)
            raise
        self._dir_fd = gateway_fd

    def on_stop(self, callback) -> None:
        """Call `callback()` at the end of stop(), once the connections are
        over and the log is closed: what a handler holds is let go then."""
        self._on_stop.append(callback)

    def set_handler(self, handler) -> None:
        """Replace the handler of the requests the service does not answer
        itself. Before start() only: a running service keeps its handler."""
        if self._started:
            raise RuntimeError("the handler is set before the service starts")
        self._handler = handler

    @property
    def allowed(self) -> list[int]:
        """The uids that may connect: those holding the group `gateway`."""
        return sorted(uid for uid, held in self.policy.items() if POLICY_GROUP in held)

    # -- starting and stopping -------------------------------------------------

    def start(self) -> None:
        """Record gateway_started and serve connections on daemon threads: one
        accepts, one writes the refusals of each window that closes. A start
        that cannot be recorded serves nothing, ends the service and raises
        GatewayError("not recorded"). A service starts once: a second call, or
        a call after the stop, is a RuntimeError."""
        if self._started or self._dir_fd is None:
            raise RuntimeError("the service starts once")
        access = "owner" if self._group is None else "group"
        if not self._record(STARTED, GATEWAY_DIR, {"socket": "unix", "access": access}):
            self.stop()
            raise GatewayError("not recorded")
        self._started = True
        self._thread = self._new_thread(self._serve, "ngari-gateway")
        self._flusher = self._new_thread(self._flush_loop, "ngari-gateway-refusals")
        try:
            self._thread.start()
            self._flusher.start()
        except BaseException:
            self.stop()
            raise
        logger.info("Gateway: on, %d uid(s) allowed", len(self.allowed))

    @staticmethod
    def _new_thread(target, name: str, *args) -> threading.Thread:
        """A daemon thread that runs target in an empty context, so nothing a
        thread that starts it has set (the agent the kernel acts as) reaches
        it."""
        return threading.Thread(
            target=contextvars.Context().run,
            args=(target, *args),
            name=name,
            daemon=True,
        )

    def stop(self) -> None:
        """Take no more connections, end the ones that are open, then record
        the refusals not yet recorded and, last, gateway_stopped, and remove
        the socket. No entry follows gateway_stopped: a connection still
        running after the wait writes none. Two calls at once take turns, and
        a second does nothing. In a thread that holds the kernel's call lock it
        is a RuntimeError: the stop would wait for a lock it holds. It takes
        locks and joins threads, so it is not for a signal handler."""
        held_here = getattr(self._kernel._call_lock, "held_here", None)
        if held_here is not None and held_here():
            raise RuntimeError("stop() is called inside a call of the kernel")
        with self._stop_lock:
            if self._dir_fd is None:
                return
            self._stopping.set()
            with contextlib.suppress(OSError):
                # Wakes the accept the thread is waiting in.
                connect_under(self._dir_fd, SOCKET_NAME, 1.0).close()
            for thread in (self._thread, self._flusher):
                if thread is not None and thread.is_alive():
                    thread.join(STOP_SECONDS)
            with self._lock:
                open_connections = list(self._active.items())
            for conn, _held in open_connections:
                with contextlib.suppress(OSError):
                    conn.shutdown(socket.SHUT_RDWR)
            deadline = time.monotonic() + STOP_SECONDS
            for _conn, (thread, _uid) in open_connections:
                thread.join(max(0.0, deadline - time.monotonic()))
            self._listener.close()
            with contextlib.suppress(OSError):
                os.unlink(SOCKET_NAME, dir_fd=self._dir_fd)
            os.close(self._dir_fd)
            self._dir_fd = None
            self._close_the_log()
            for callback in self._on_stop:
                try:
                    callback()
                except Exception:  # noqa: BLE001 - the others still run
                    logger.error("Gateway: a stop callback failed")
            logger.info("Gateway: off")

    def _close_the_log(self) -> None:
        """Under the call lock: refuse every entry from now on, write the
        outage entry when the audit log has refused an entry, write the
        refusals not yet written, and write gateway_stopped."""
        try:
            with self._kernel._call_lock:
                self._closed = True
                if self._started and self._outage.stopped:
                    self._write_locked(
                        OUTAGE, GATEWAY_DIR, self._outage.details(), final=True
                    )
                for held, count, first, last in self._refusals.take(force=True):
                    self._write_locked(
                        REFUSED, held[2], self._refusal_details(held, count, first, last),
                        final=True,
                    )  # fmt: skip
                if self._started:
                    self._write_locked(
                        STOPPED, GATEWAY_DIR, {"socket": "unix"}, final=True
                    )
        except Exception:  # noqa: BLE001 - the service is stopped all the same
            logger.error("Gateway: the last entries are not written")

    # -- accepting -------------------------------------------------------------

    def _serve(self) -> None:
        """Accept connections until stop(). Nothing a connection does ends the
        loop. An
        accept that fails is tried again; the first failure of a run of them
        is logged, and so is the accept that works after them."""
        failing = False
        while not self._stopping.is_set():
            try:
                conn, _address = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if not failing and not self._stopping.is_set():
                    logger.warning("Gateway: a connection cannot be accepted")
                    failing = True
                self._stopping.wait(ACCEPT_RETRY_SECONDS)
                continue
            if failing:
                logger.info("Gateway: connections are accepted again")
                failing = False
            if self._stopping.is_set():
                conn.close()
                break
            try:
                self._admit(conn)
            except BaseException:  # noqa: BLE001 - the service goes on
                logger.error("Gateway: a connection ended with an error")
                with contextlib.suppress(OSError):
                    conn.close()

    def _admit(self, conn: socket.socket) -> None:
        """Look at who the peer is and give the connection a thread, or turn
        it away with a reply and no thread."""
        peer = peer_credentials(conn)
        if peer is None:
            self._turn_away(conn, NO_CREDENTIALS, None)
            return
        pid, uid = peer
        if POLICY_GROUP not in self.policy.get(uid, ()):
            self._turn_away(conn, UID_NOT_ALLOWED, uid)
            return
        self._start_connection(conn, pid, uid)

    def _start_connection(
        self, conn: socket.socket, pid: int, uid: int, only_key: str | None = None
    ) -> threading.Thread | None:
        """Give an admitted connection a thread, and the thread, or turn it
        away with the 503 reply and no thread (None) when a limit holds or the
        audit log has refused an entry (the reply names the seconds to the
        next probe). Nothing else is done for a connection turned away for the
        audit log: no thread, no key check, no meter write, no entry."""
        if self._outage.stopped:
            self._turn_away(
                conn, AUDIT_FAILED, uid, UNAVAILABLE,
                retry=self._outage.retry_after(),
            )  # fmt: skip
            return None
        thread = self._new_thread(
            self._connection, "ngari-gateway-connection", conn, pid, uid, only_key
        )
        with self._lock:
            held, total = self._per_uid.get(uid, 0), len(self._active)
            full = (
                (held >= MAX_PER_UID and uid != self._own_uid)
                or total >= MAX_CONNECTIONS
                or (held >= 1 and total >= MAX_CONNECTIONS - RESERVED_SLOTS)
            )
            if not full:
                self._active[conn] = (thread, uid)
                self._per_uid[uid] = held + 1
        if full:
            self._turn_away(conn, BUSY, uid, UNAVAILABLE)
            return None
        try:
            thread.start()
        except BaseException:
            self._finished(conn)
            raise
        return thread

    def serve_connection(
        self, conn: socket.socket, *, key_id: str
    ) -> threading.Thread | None:
        """Serve the one request on conn, a connection its owner made
        itself (a socket pair given to a sandboxed run, docs/GATEWAY.md,
        Starting the gateway), and close conn. Only its owner can have made
        it, so the policy's uid list does not apply and no peer is looked at;
        the request must carry the key with the id `key_id`, minted for the run
        (mint_run_key), and no other key is taken on it. The limits, the
        deadlines, the key check, the proxy and the audit entries are those
        of any connection. The key is checked for the kernel's own user id, and
        the pid is 0, as the peer is not one process. The thread that serves
        it, or None when conn was closed with no thread: the service is not
        serving, or a limit held (the 503 reply is sent first)."""
        if not self._started or self._stopping.is_set():
            with contextlib.suppress(OSError):
                conn.close()
            return None
        return self._start_connection(conn, 0, self._own_uid, key_id)

    def _finished(self, conn: socket.socket) -> None:
        """Give back the place of a connection, once: whatever way its thread
        ended, or failed to start."""
        with self._lock:
            entry = self._active.pop(conn, None)
            if entry is not None:
                uid = entry[1]
                if self._per_uid[uid] <= 1:
                    del self._per_uid[uid]
                else:
                    self._per_uid[uid] -= 1

    def _turn_away(
        self, conn, reason: str, uid, status: int = UNAUTHORIZED, retry=None
    ) -> None:
        """Count a refusal and answer it without reading the request, with a
        Retry-After of `retry` seconds when one is given."""
        self._refusals.add(reason, uid, "-")
        reply = error_response(status)
        if retry is not None:
            reply = replace(reply, retry_after=retry)
        with conn:
            self._send(conn, reply, HEAD_SECONDS)

    # -- one connection --------------------------------------------------------

    def _connection(
        self, conn: socket.socket, pid: int, uid: int, only_key: str | None = None
    ) -> None:
        try:
            with conn:
                self._converse(conn, pid, uid, only_key)
        except BaseException:  # noqa: BLE001 - the service goes on
            logger.error("Gateway: a connection ended with an error")
        finally:
            self._finished(conn)

    def _send(self, conn, response: Response, seconds: float = WRITE_SECONDS) -> None:
        """Send a reply and end the sending side. A peer that does not take
        it within `seconds` is left."""
        with contextlib.suppress(OSError):
            conn.settimeout(seconds)
            conn.sendall(render(response))
            conn.shutdown(socket.SHUT_WR)

    def _refuse(self, conn, uid: int, status: int, reason: str, key: str = "-") -> None:
        """Count a refusal and answer it with the fixed reply of its
        status."""
        self._refusals.add(reason, uid, key)
        self._send(conn, error_response(status), HEAD_SECONDS)

    def _converse(
        self, conn: socket.socket, pid: int, uid: int, only_key: str | None = None
    ) -> None:
        """One request and one reply. The head is read and parsed, the key
        is checked, and only then is any body read. Bytes after the request
        are not read: a pipelined request is not served. With only_key, the
        key must be that one."""
        try:
            read = self._read_head(conn)
        except HttpError as exc:
            self._refuse(conn, uid, exc.status, exc.reason)
            return
        if read is None:
            return
        request, received = read
        try:
            caller = self._caller_of(request, pid, uid)
            if only_key is not None and caller.key != only_key:
                raise _Refusal(BAD_KEY, caller.key)
        except _Refusal as exc:
            self._refuse(conn, uid, UNAUTHORIZED, exc.reason, exc.key or "-")
            return
        caller = replace(caller, link=_Link(conn))
        if request.content_length > MAX_BODY_BYTES:
            self._refuse(conn, uid, TOO_LARGE, TOO_LARGE_REASON, caller.key)
            return
        try:
            body = self._read_body(conn, request, received)
        except HttpError as exc:
            self._refuse(conn, uid, exc.status, exc.reason, caller.key)
            return
        answer = self._answer(request, body, caller)
        if isinstance(answer, Stream):
            self._stream(conn, answer)
        else:
            self._send(conn, answer)

    def _stream(self, conn: socket.socket, stream: Stream) -> None:
        """Send the head of a stream, let it write its body and end the body.
        A stream that fails is cut where it is, with no end to the body, and
        is closed whatever happens: it holds what it must give back."""
        sink = _Sink(conn)
        whole = False
        try:
            sink.begin(render_stream_head(stream))
            whole = stream.pump(sink) is not False
        except Exception as exc:  # noqa: BLE001 - nothing of the error is sent
            logger.error("Gateway: a stream failed with %s", type(exc).__name__)
        finally:
            try:
                stream.close()
            except Exception as exc:  # noqa: BLE001 - the connection ends all the same
                logger.error("Gateway: a stream did not close: %s", type(exc).__name__)
        if whole:
            sink.end()

    def _read_head(self, conn) -> tuple[Request, bytes] | None:
        """The parsed head of the request and the bytes that came after it,
        or None when the peer closed before it sent a byte or the connection
        failed. The whole head has HEAD_SECONDS from the moment this thread
        starts to read, however its bytes are spread: HttpError(408) when it is late, and 431 or 400
        for a head the parser refuses."""
        deadline = time.monotonic() + HEAD_SECONDS
        received = bytearray()
        while (end := head_end(received)) is None:
            if len(received) > MAX_HEAD_BYTES + len(HEAD_END) - 1:
                raise HttpError(HEAD_TOO_LARGE, TOO_LARGE_REASON)
            chunk = self._receive(conn, deadline)
            if chunk is None:
                return None
            if not chunk:
                if received:
                    raise HttpError(BAD_REQUEST, MALFORMED)
                return None
            received += chunk
        return parse_head(bytes(received[:end])), bytes(received[end + len(HEAD_END) :])

    @staticmethod
    def _receive(conn, deadline: float) -> bytes | None:
        """Up to READ_CHUNK bytes, b"" when the peer has closed, None when the
        connection failed. HttpError(408) when the deadline has passed."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HttpError(REQUEST_TIMEOUT, TIMEOUT)
        try:
            conn.settimeout(remaining)
            return conn.recv(READ_CHUNK)
        except TimeoutError:
            raise HttpError(REQUEST_TIMEOUT, TIMEOUT) from None
        except OSError:
            return None

    def _read_body(self, conn, request: Request, received: bytes) -> bytes:
        """The request's body: exactly Content-Length bytes within
        BODY_SECONDS. A peer that sent `Expect: 100-continue` is told to go
        on first. HttpError(408) when the body is late and 400 when the peer
        closes before it is whole."""
        length = request.content_length
        if length == 0:
            return b""
        if request.expects_continue and not received:
            self._send_raw(conn, CONTINUE_REPLY)
        deadline = time.monotonic() + BODY_SECONDS
        body = bytearray(received[:length])
        while len(body) < length:
            chunk = self._receive(conn, deadline)
            if not chunk:
                raise HttpError(BAD_REQUEST, MALFORMED)
            body += chunk[: length - len(body)]
        return bytes(body)

    @staticmethod
    def _send_raw(conn, data: bytes) -> None:
        with contextlib.suppress(OSError):
            conn.settimeout(WRITE_SECONDS)
            conn.sendall(data)

    # -- the key ---------------------------------------------------------------

    def _key_store(self) -> GatewayKeys:
        """The key store, built again when the kernel's audit key changed.
        Called under _keys_lock."""
        mac = self._kernel.data_plane._audit_mac_key
        if self._keys is None or self._keys_mac is not mac:
            self._keys, self._keys_mac = GatewayKeys(self.store, mac), mac
        return self._keys

    def mint_run_key(self, agent: str, seconds: int = 60) -> tuple[str, str]:
        """A key for one run of agent and its id, for connections the
        kernel's process makes itself (serve_connection): for the kernel's
        own user id, good for `seconds`, with no renewal, never past the
        agent's manifest, and recorded by a keyed mint entry as any key is.
        ManifestError when the agent's manifest does not check now,
        RuntimeError when the kernel has no audit key to record it under. The
        caller ends it with end_run_key when the run is over."""
        with self._keys_lock:
            if self._kernel.data_plane._audit_mac_key is None:
                raise RuntimeError("no audit key")
            return self._key_store().mint_run(
                agent, self._own_uid, seconds, datetime.now(timezone.utc)
            )

    def end_run_key(self, key_id: str) -> None:
        """Revoke the key of a run that is over (gateway_key_revoked, reason
        `run`) and drop its record. A second call does nothing more."""
        with self._keys_lock:
            self._key_store().end_run(key_id, datetime.now(timezone.utc))

    def end_stale_run_keys(self) -> list[str]:
        """Revoke every run key that is still alive, as the keys of runs a
        kernel that was killed left: one gateway_key_revoked entry for each,
        reason `run`. Before the service serves. The ids revoked;
        KeyRefused when the audit log cannot be read."""
        with self._keys_lock:
            return self._key_store().end_stale_runs(datetime.now(timezone.utc))

    def _caller_of(self, request: Request, pid: int, uid: int) -> Caller:
        """The caller a request's key lets through for this uid, or _Refusal
        with the reason. An error the check does not name refuses too."""
        header = request.headers.get("authorization")
        if header is None:
            raise _Refusal(NO_KEY)
        scheme, _space, presented = header.partition(" ")
        if scheme.lower() != "bearer" or not presented:
            raise _Refusal(BAD_KEY)
        try:
            with self._keys_lock:
                held = self._key_store().check_key(presented, uid=uid)
        except KeyRefused as exc:
            raise _Refusal(exc.reason, exc.key) from None
        except Exception as exc:  # noqa: BLE001 - whatever stops the check refuses
            logger.error("Gateway: a key check failed with %s", type(exc).__name__)
            raise _Refusal(CHECK_FAILED) from None
        return Caller(held["key"], held["agent"], held["manifest_sha256"], uid, pid)

    # -- the answer ------------------------------------------------------------

    def _answer(self, request: Request, body: bytes, caller: Caller) -> Response:
        """The reply to a request whose key passed: the models listing, or what
        the handler gives. A handler that raises, or returns what is not a
        Response, gets the 500 reply."""
        if request.method == "GET" and request.path == MODELS_PATH:
            return self._models(caller)
        try:
            response = self._handler(request, body, caller)
        except Exception as exc:  # noqa: BLE001 - nothing of the error is sent
            logger.error("Gateway: the handler failed with %s", type(exc).__name__)
            return error_response(INTERNAL)
        if not isinstance(response, (Response, Stream)):
            logger.error("Gateway: the handler gave no response")
            return error_response(INTERNAL)
        return response

    def signed(self, model: str) -> bool:
        """Whether the signed model manifest vouches for model: no engine is
        asked. With checking off (no signing key pinned and
        NGARI_REQUIRE_SIGNED_MODELS unset) every name passes, as it does for
        the inference manager; with it on, only a name the manifest lists
        does, and any error says no."""
        try:
            if not self.models.enforced():
                return True
            self.models.entry(model)
        except Exception:  # noqa: BLE001 - whatever stops the check says no
            return False
        return True

    def _models(self, caller: Caller) -> Response:
        """The models the caller's manifest names and the signed manifest
        vouches for. The manifest is checked again for this call: one that
        changed since the key was checked refuses, as the key does."""
        try:
            facts = check_agent(self.store, caller.agent)
        except Exception:  # noqa: BLE001 - whatever stops the check refuses
            return self._refuse_late(caller, NOT_SPONSORED)
        if facts["sha256"] != caller.manifest_sha256:
            return self._refuse_late(caller, SUPERSEDED)
        named = facts["permissions"].get("models", [])
        listed = [name for name in sorted(named) if self.signed(name)]
        who = {"sponsor": facts["sponsor"], "manifest": facts["sha256"]}
        if not self._record(
            LISTED, caller.agent,
            {"key": caller.key, "uid": caller.uid, "pid": caller.pid,
             "count": len(listed)},
            actor=caller.agent, who=who, opens=True,
        ):  # fmt: skip
            self.note_refusal(caller, "not recorded")
            return error_response(UNAVAILABLE)
        data = [
            {"id": name, "object": "model", "created": 0, "owned_by": "local"}
            for name in listed
        ]
        body = json.dumps({"object": "list", "data": data}, separators=(",", ":"))
        return Response(OK, body.encode())

    def _refuse_late(self, caller: Caller, reason: str) -> Response:
        self.note_refusal(caller, reason)
        return error_response(UNAUTHORIZED)

    def note_refusal(self, caller: Caller, reason: str) -> None:
        """Count a refusal of the caller's request, folded as every refusal
        is: one entry for each uid, reason and key in each window."""
        self._refusals.add(reason, caller.uid, caller.key)

    def recheck(self, request: Request, caller: Caller) -> bool:
        """Whether the request's key lets the caller through now, checked as
        it was at the head of the request: the key, its mint entry, the
        agent's manifest, suspension and pause. False when it does not, and
        the refusal is counted under its reason. A proxy asks before it
        reaches an engine and again while a request is under way."""
        try:
            held = self._caller_of(request, caller.pid, caller.uid)
        except _Refusal as exc:
            self._refusals.add(exc.reason, caller.uid, exc.key or caller.key)
            return False
        if (held.key, held.manifest_sha256) != (caller.key, caller.manifest_sha256):
            self.note_refusal(caller, SUPERSEDED)
            return False
        return True

    def record(
        self,
        action: str,
        resource: str,
        details: dict,
        *,
        actor=None,
        who=None,
        opens: bool = False,
    ) -> bool:
        """Write one entry through the kernel, as `actor` when one is given;
        False when it is not written, as _record. An entry that fails stops
        the service until the audit log takes one (docs/GATEWAY.md). `opens`
        marks an entry that begins a request: it is refused while the service
        is stopped."""
        return self._record(
            action, resource, details, actor=actor, who=who, opens=opens
        )

    # -- the audit log ---------------------------------------------------------

    def _record(
        self,
        action: str,
        resource: str,
        details: dict,
        *,
        actor=None,
        who=None,
        opens: bool = False,
    ) -> bool:
        """Write one entry through the kernel, under its call lock, as the
        agent `actor` when one is given; False when it is not written. An
        entry as an agent needs the kernel to say who acts: a kernel that
        cannot is not written to as the kernel instead. After the stop no
        entry is written."""
        try:
            with self._kernel._call_lock:
                try:
                    return self._write_locked(
                        action, resource, details, actor, who, opens=opens
                    )
                except Exception as exc:  # noqa: BLE001 - whatever stops the entry
                    self._lost(action, details, opens, exc)
                    return False
        except Exception as exc:  # noqa: BLE001 - the lock was not taken (this thread holds it)
            self._lost(action, details, opens, exc)
            return False

    def _lost(self, action: str, details: dict, opens: bool, exc: Exception) -> None:
        """An entry was not written for a fault outside the kernel's audit
        call: log it, and stop the service unless it is closed or the entry
        was refused at the gate. The caller holds the call lock, or this
        thread holds it already, so no probe runs meanwhile."""
        logger.error("Gateway: an audit entry is not written")
        if not self._closed and not (opens and self._outage.stopped):
            self._note_failure(action, details, type(exc).__name__)

    def _write_locked(
        self,
        action,
        resource,
        details,
        actor=None,
        who=None,
        final=False,
        opens=False,
        probe=False,
    ) -> bool:
        """_record with the call lock held. `final` is for the entries the
        stop writes, which close the log. An entry that `opens` a request is
        not written while the service is stopped for the audit log, and is not
        counted as a failure. `probe` is the entry that tests the log: a
        failure of it is not counted here (probe_audit sets the next probe).
        Any other entry that fails stops the service, and so does an entry
        that does not `open` a request whose values the data plane refuses:
        a call that reached the engine has no other record. An `opens` entry
        whose values the data plane refuses refuses its one request and does
        not stop the service. `refused_value` says whether the last entry
        failed for its values."""
        if self._closed and not final:
            return False
        if opens and self._outage.stopped:
            return False
        token = None
        self.refused_value = False
        acting = getattr(self._kernel, "_acting", None)
        try:
            if actor is not None:
                if acting is None:
                    logger.error("Gateway: the kernel cannot name who acts")
                    self._note_failure(action, details, "unnamed")
                    return False
                token = acting.set((f"agent:{actor}", who or {}, None))
            elif acting is not None:
                # The kernel's own entry, whoever the thread that asks acts as.
                token = acting.set(None)
            self._kernel._audit(action, resource, details)
        except Exception as exc:  # noqa: BLE001 - whatever stops the entry, the service goes on
            if not probe:
                logger.error("Gateway: an audit entry is not written")
            if not (final or probe):
                self.refused_value = self._bad_value(
                    exc, action, resource, details, actor, who
                )
                if not (opens and self.refused_value):
                    self._note_failure(action, details, type(exc).__name__)
            return False
        finally:
            if token is not None:
                acting.reset(token)
        return True

    @staticmethod
    def _entry_arguments(action, resource, details, actor, who) -> tuple:
        """The arguments the kernel gives the data plane's record for an entry
        written as `actor` (an agent) or as the kernel: the same merge as the
        kernel's _record_entry."""
        acting_as = f"agent:{actor}" if actor is not None else "kernel"
        merged = {**details, **(who or {})} if isinstance(details, dict) else details
        return action, acting_as, resource, merged

    @classmethod
    def _bad_value(cls, exc, action, resource, details, actor, who) -> bool:
        """Whether `exc` is the data plane refusing the values of the entry
        before the log is touched (a TypeError or ValueError that the same
        check raises again on the same values), not a fault of the log."""
        if not isinstance(exc, (TypeError, ValueError)):
            return False
        try:
            checked_entry(*cls._entry_arguments(action, resource, details, actor, who))
        except (TypeError, ValueError):
            return True
        except Exception:  # noqa: BLE001 - not a value check: a fault
            return False
        return False

    def _note_failure(self, action: str, details: dict, error: str) -> None:
        """An entry was not written: stop the service, with one line at the
        stop. The caller leaves out the entries of the stop and of a probe."""
        if self._outage.failed(action, details):
            logger.error(
                "Gateway: calls are refused until the audit log takes an entry (%s)",
                error,
            )

    def probe_audit(self, force: bool = False) -> bool:
        """While the service is stopped for the audit log, write
        gateway_audit_failed once the next probe is due (at once when force
        is true). True when the service is not stopped or the entry was
        written, and then it serves again; False when the stop has begun, the
        probe is not due or the entry was not written, and then the next
        probe is set."""
        if not self._outage.stopped:
            return True
        if not self._outage.due(force):
            return False
        try:
            with self._kernel._call_lock:
                if self._closed:
                    return False
                if not self._outage.stopped:
                    return True
                written = self._write_locked(
                    OUTAGE, GATEWAY_DIR, self._outage.details(), probe=True
                )
                if written:
                    # The refusals held follow the entry under the same hold
                    # of the lock: no request's start entry falls between.
                    self._outage.clear()
                    self._flush_locked(force=True)
        except Exception:  # noqa: BLE001 - the next probe tries again
            written = False
        if not written:
            self._outage.missed()
            return False
        if self._outage.stopped:
            return False  # a held count failed to write: a new stop began
        logger.warning("Gateway: the audit log takes entries again; calls are served")
        return True

    @staticmethod
    def _refusal_details(held: tuple, count: int, first: float, last: float) -> dict:
        reason, uid, _key = held
        return {
            "reason": reason, "uid": uid, "count": count,
            "first": _stamp(first), "last": _stamp(last),
        }  # fmt: skip

    def flush_refusals(self, force: bool = False) -> None:
        """Write the refusals of a window that has closed, or all of them
        when force is true: one gateway_refused entry for each uid, reason
        and key with its count and the times of its first and last. Counts
        that cannot be written, whatever the reason, are kept for the next
        window. Nothing is taken from the table, and the call lock is not
        asked for, while no window is due; the counts are taken with the call
        lock held, so none is ever held outside the table while a stop closes
        the log. While the service is stopped for the audit log nothing is
        written but the probe (probe_audit); once the probe is written the
        held counts follow it at once."""
        if self._outage.stopped:
            self.probe_audit(force)  # its entry is followed by the held counts
            return
        if not self._refusals.due(force):
            return
        try:
            with self._kernel._call_lock:
                self._flush_locked(force)
        except Exception:  # noqa: BLE001 - the counts are kept, the writer goes on
            logger.error("Gateway: the refusals are not written")

    def _flush_locked(self, force: bool) -> None:
        """flush_refusals with the call lock held and a window due."""
        taken, index = [], 0
        try:
            if self._closed:
                return
            taken = self._refusals.take(force)
            for index, (held, count, first, last) in enumerate(taken):
                details = self._refusal_details(held, count, first, last)
                if not self._write_locked(REFUSED, held[2], details):
                    if self.refused_value:
                        continue  # counted as lost; the others are still written
                    self._refusals.restore(taken[index:])
                    return
        except BaseException as exc:
            self._refusals.restore(taken[index:])
            if not isinstance(exc, Exception):
                raise
            logger.error("Gateway: the refusals are not written")

    def _flush_loop(self) -> None:
        """Write the refusals of each window as it closes, on a thread of its
        own: a wait for the call lock never stops connections being taken."""
        while not self._stopping.wait(FLUSH_POLL_SECONDS):
            try:
                self.flush_refusals()
            except Exception:  # noqa: BLE001 - the writer goes on
                logger.error("Gateway: the refusals are not written")
