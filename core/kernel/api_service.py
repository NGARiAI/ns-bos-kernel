"""The kernel's API service (docs/API_SERVICE.md): some of the kernel's
calls, for other processes on this machine, on a Unix socket.

It is off unless NGARI_API_SERVICE is 1. The operating system says who the
peer of a connection is (SO_PEERCRED); its uid is looked up in a policy
file, which gives the groups of methods it may call. Every call and every
refusal is written to the kernel's audit log, without arguments or results.
The socket is in the owner-only data directory, so only processes of the
kernel's own user and root can connect: the service separates no other
user from the kernel. The socket is not a network port: the kernel still
holds no TCP or UDP socket.
"""

import contextlib
import inspect
import json
import logging
import math
import os
import socket
import stat
import struct
import threading
import time
from pathlib import Path

from api_client import (
    MAX_MESSAGE_BYTES,
    SOCKET_PATH,
    WireError,
    connect_under,
    receive_message,
    send_message,
)

logger = logging.getLogger("ns_bos_kernel")

API_SERVICE_ENV = "NGARI_API_SERVICE"
RUN_DIR, SOCKET_NAME = SOCKET_PATH[1:]
POLICY_NAME = "api_policy.json"
POLICY_VERSION = 1
MAX_POLICY_BYTES = 64 * 1024
# How long one connection has to send its request, and then to take the
# reply. Connections are served one after another, so this is also the
# longest a peer that sends nothing holds up the next one.
CONNECTION_SECONDS = 5.0
# How long stop() waits for a call that is running.
STOP_SECONDS = 30.0
# How long the service waits after an accept that failed.
ACCEPT_RETRY_SECONDS = 0.2
BACKLOG = 16
# The groups a policy can give, and the group each method is in. A method
# that is not here cannot be called: key commands, signatures, operator and
# role changes stay at the command line, and subscribe_event takes a
# callback. The groups `gateway` and `console` hold no method: they let a uid
# connect to the local AI gateway (docs/GATEWAY.md) or to the console's socket
# (docs/CONSOLE_API.md), which have methods of their own.
GROUPS = ("read", "write", "agents", "gateway", "console")
CONSOLE_GROUP = "console"
METHODS = {
    "get_status": "read",
    "read_data": "read",
    "read_events": "read",
    "store_data": "write",
    "delete_data": "write",
    "publish_event": "write",
    "create_task": "write",
    "permit_tool": "write",
    "register_agent": "agents",
}
# What a policy that is not there gives the kernel's own uid.
DEFAULT_GROUPS = frozenset(("read", "write"))
# The reply to each refusal, by the reason the audit entry gives.
REFUSALS = {
    "no credentials": "refused",
    "uid not allowed": "refused",
    "group not held": "refused",
    "unknown method": "unknown method",
    "too large": "bad request",
    "incomplete": "bad request",
    "malformed": "bad request",
}
# pid, uid and gid, as SO_PEERCRED gives them: the pid is signed, a uid and
# a gid are unsigned 32-bit numbers.
_CREDENTIALS = struct.Struct("iII")
# The largest uid there is: 4294967295 is (uid_t)-1, which names no user.
MAX_UID = 4294967294


# The directories the sandbox binds read-only from the host
# (sandbox/bwrap.py): a data directory under one of them is in reach of
# agent code, and the service refuses to start on it.
SANDBOX_BOUND = ("/usr", "/lib", "/lib64", "/bin", "/sbin")


# The most directories _opened_in_sandbox_binds climbs, to the root.
MAX_DEPTH = 4096
# How the climb opens each directory above: a path descriptor, which
# needs search permission only, so an ancestor mode 0711 is climbed.
CLIMB_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _opened_in_sandbox_binds(fd: int) -> bool:
    """Whether the open directory fd is one of SANDBOX_BOUND or under one,
    by device and inode from fd up to /: the directory that is open is the
    one checked, whatever links its path went through, and each root is
    taken with its own links followed. A root that is not there binds
    nothing."""
    roots = set()
    for root in SANDBOX_BOUND:
        with contextlib.suppress(FileNotFoundError):
            status = os.stat(root)
            roots.add((status.st_dev, status.st_ino))
    top = os.stat("/")
    current = os.dup(fd)
    try:
        for _ in range(MAX_DEPTH):
            status = os.fstat(current)
            here = (status.st_dev, status.st_ino)
            if here in roots:
                return True
            if here == (top.st_dev, top.st_ino):
                return False
            parent = os.open("..", CLIMB_FLAGS, dir_fd=current)
            os.close(current)
            current = parent
    finally:
        os.close(current)
    raise OSError("too deep")


# What CallLock.acquire says to the thread that holds the lock already.
LOCK_HELD_HERE = "the call lock is held by this thread already"
# What CallLock.release says to a thread that does not hold the lock.
LOCK_NOT_HELD_HERE = "the call lock is not held by this thread"


class CallLock:
    """The kernel's call lock: a lock that knows which thread holds it, so
    the kernel can refuse what would wait on it from that thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._owner = None

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        """Take the lock. The thread that holds it is refused with
        RuntimeError(LOCK_HELD_HERE): it would wait for ever."""
        if self.held_here():
            raise RuntimeError(LOCK_HELD_HERE)
        taken = self._lock.acquire(blocking, timeout)
        if taken:
            self._owner = threading.get_ident()
        return taken

    def release(self) -> None:
        """Release the lock. Any thread but the one that holds it is refused
        with RuntimeError(LOCK_NOT_HELD_HERE), and the lock is left as it
        is."""
        if not self.held_here():
            raise RuntimeError(LOCK_NOT_HELD_HERE)
        self._owner = None
        self._lock.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()

    def locked(self) -> bool:
        return self._lock.locked()

    def held_here(self) -> bool:
        """True in the thread that holds the lock."""
        return self._owner == threading.get_ident()


class ApiServiceError(Exception):
    """The service cannot start. `reason` is one of a set of phrases: it names no
    path and holds nothing read from a file."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def api_service_enabled(environ=None) -> bool:
    """True only when NGARI_API_SERVICE is exactly 1."""
    env = os.environ if environ is None else environ
    return env.get(API_SERVICE_ENV, "").strip() == "1"


def check_directory(status, uid: int) -> None:
    """Refuse a directory, by its stat result, that another user owns or
    that the group or others can read, write or search."""
    if status.st_uid != uid:
        raise ApiServiceError("directory owner")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise ApiServiceError("directory mode")


def check_policy_file(status, uid: int) -> None:
    """Refuse a policy file, by its stat result, that is not a regular
    file, that another user owns, or that the group or others can read or
    write."""
    if not stat.S_ISREG(status.st_mode):
        raise ApiServiceError("policy not a regular file")
    if status.st_uid != uid:
        raise ApiServiceError("policy owner")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise ApiServiceError("policy mode")


def check_socket(status, uid: int) -> None:
    """Refuse what is under the socket's name, by its stat result, unless
    it is a socket this user owns with mode 0600."""
    if (
        not stat.S_ISSOCK(status.st_mode)
        or status.st_uid != uid
        or stat.S_IMODE(status.st_mode) != 0o600
    ):
        raise ApiServiceError("socket mode")


def _unique_keys(pairs: list) -> dict:
    """A JSON object, or ValueError when it names a key twice."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate key")
    return found


def _no_constant(name: str):
    """Refuse NaN, Infinity and -Infinity, which JSON does not have."""
    raise ValueError("not a number")


def _finite(text: str) -> float:
    """A JSON number with a fraction or an exponent, or ValueError when it
    is too large to be a finite float (1e999 reads as infinity)."""
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("not finite")
    return number


def _loads(data: bytes):
    """JSON as the service takes it: no key twice in an object, and every
    number finite, wherever it stands."""
    return json.loads(
        data,
        object_pairs_hook=_unique_keys,
        parse_constant=_no_constant,
        parse_float=_finite,
    )


def parse_policy(data: bytes, own_uid: int | None = None) -> dict[int, frozenset[str]]:
    """The groups of each uid in a policy file's bytes, or ApiServiceError.
    The file is `{"version": 1, "clients": [{"uid": N, "groups": [...]}]}`
    and nothing else: an unknown field, group or version, a key named twice
    in an object, a number that is not finite, a uid listed twice and a uid
    that is not a whole number from 0 to MAX_UID are each refused. The group
    `console` is refused for uid 0 and for own_uid (`policy console uid`),
    and a uid that holds it may hold no other group (`policy console
    groups`): a console under either uid would be the kernel, and one with
    other groups would reach their methods."""
    try:
        policy = _loads(data)
    except (ValueError, RecursionError):
        raise ApiServiceError("policy malformed") from None
    if not isinstance(policy, dict) or set(policy) != {"version", "clients"}:
        raise ApiServiceError("policy malformed")
    version = policy["version"]
    if type(version) is not int or version != POLICY_VERSION:
        raise ApiServiceError("policy version")
    if not isinstance(policy["clients"], list):
        raise ApiServiceError("policy malformed")
    allowed = {}
    for client in policy["clients"]:
        if not isinstance(client, dict) or set(client) != {"uid", "groups"}:
            raise ApiServiceError("policy malformed")
        uid, groups = client["uid"], client["groups"]
        if type(uid) is not int or not 0 <= uid <= MAX_UID:
            raise ApiServiceError("policy uid")
        if uid in allowed:
            raise ApiServiceError("policy duplicate uid")
        if not isinstance(groups, list):
            raise ApiServiceError("policy malformed")
        if any(g not in GROUPS for g in groups):
            raise ApiServiceError("policy unknown group")
        held = frozenset(groups)
        if CONSOLE_GROUP in held:
            if uid == 0 or uid == own_uid:
                raise ApiServiceError("policy console uid")
            if held != {CONSOLE_GROUP}:
                raise ApiServiceError("policy console groups")
        allowed[uid] = held
    return allowed


def _read_policy(store_fd: int, uid: int) -> bytes:
    """Up to MAX_POLICY_BYTES + 1 bytes of the policy file in the open
    directory store_fd. The open never waits and follows no link, and the
    descriptor is checked first and read after."""
    fd = os.open(
        POLICY_NAME,
        os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=store_fd,
    )
    try:
        check_policy_file(os.fstat(fd), uid)
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(MAX_POLICY_BYTES + 1)
    finally:
        os.close(fd)


def load_policy(store_fd: int, uid: int) -> dict[int, frozenset[str]]:
    """The policy in the open directory store_fd. With no file there, the
    kernel's own uid may read and write. Any other error refuses."""
    try:
        data = _read_policy(store_fd, uid)
    except FileNotFoundError:
        return {uid: DEFAULT_GROUPS}
    except OSError:
        raise ApiServiceError("policy unreadable") from None
    if len(data) > MAX_POLICY_BYTES:
        raise ApiServiceError("policy too large")
    return parse_policy(data, uid)


def _open_directory(name, dir_fd=None, *, search_only=False) -> int:
    """The directory `name`, opened without following a link. With
    `search_only` it is held as a path, which needs only the search
    permission on it and on what is above it."""
    access = os.O_PATH if search_only else os.O_RDONLY
    return os.open(
        name,
        access | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=dir_fd,
    )


def check_left_socket(status, uid: int) -> None:
    """Refuse what is under the socket's name ahead of the bind, by its stat
    result, unless it is a socket this user owns."""
    if not stat.S_ISSOCK(status.st_mode) or status.st_uid != uid:
        raise ApiServiceError("socket path taken")


def _remove_stale_socket(run_fd: int, uid: int, name: str = SOCKET_NAME) -> None:
    """Remove a socket left under the name `name` in the open directory
    run_fd by a kernel that is gone. Anything there that is not a socket of
    this user is refused, and so is a socket where a connection is not
    refused: something may be serving on it."""
    try:
        status = os.stat(name, dir_fd=run_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    check_left_socket(status, uid)
    try:
        connect_under(run_fd, name, 1.0).close()
    except ConnectionRefusedError:
        os.unlink(name, dir_fd=run_fd)
        return
    except OSError:
        pass
    raise ApiServiceError("socket in use")


def _listen(run_fd: int, uid: int) -> socket.socket:
    """A socket bound to the service's name in the open directory run_fd,
    mode 0600, checked after the bind and listening only once it checks."""
    _remove_stale_socket(run_fd, uid)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(f"/proc/self/fd/{run_fd}/{SOCKET_NAME}")
    except BaseException:
        sock.close()
        raise
    try:
        try:
            # A link put under the name after the bind is not followed: the
            # call refuses it, and so does a system that cannot leave a
            # link alone.
            os.chmod(SOCKET_NAME, 0o600, dir_fd=run_fd, follow_symlinks=False)
        except (ValueError, NotImplementedError):
            raise ApiServiceError("socket unusable") from None
        check_socket(os.stat(SOCKET_NAME, dir_fd=run_fd, follow_symlinks=False), uid)
        sock.listen(BACKLOG)
    except BaseException:
        sock.close()
        with contextlib.suppress(OSError):
            os.unlink(SOCKET_NAME, dir_fd=run_fd)
        raise
    return sock


def peer_credentials(conn) -> tuple[int, int] | None:
    """The pid and uid of a connection's peer, as the operating system
    recorded them when it connected, or None when it gives none."""
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
    except OSError:
        return None
    if len(raw) != _CREDENTIALS.size:
        return None
    pid, uid, _gid = _CREDENTIALS.unpack(raw)
    if pid <= 0 or uid > MAX_UID:
        return None
    return pid, uid


def _request(body: bytes) -> tuple[str, dict]:
    """The method name and arguments in a request's bytes, or WireError."""
    try:
        request = _loads(body)
    except (ValueError, RecursionError):
        raise WireError("malformed") from None
    if not isinstance(request, dict) or set(request) != {"method", "args"}:
        raise WireError("malformed")
    method, args = request["method"], request["args"]
    if not isinstance(method, str) or not isinstance(args, dict):
        raise WireError("malformed")
    return method, args


def _error(word: str) -> bytes:
    """The reply that refuses with one of ERRORS."""
    return json.dumps({"ok": False, "error": word}).encode()


class ApiService:
    """The service of one kernel. Building it reads the policy, makes the
    run directory and binds the socket, or raises ApiServiceError and leaves
    nothing behind; start() serves; stop() ends it and removes the socket."""

    def __init__(self, kernel):
        self._kernel = kernel
        self._stopping = threading.Event()
        self._thread = None
        uid = os.geteuid()
        try:
            store_fd = _open_directory(Path(kernel.data_plane.data_dir))
        except OSError:
            raise ApiServiceError("directory unusable") from None
        try:
            try:
                in_sandbox = _opened_in_sandbox_binds(store_fd)
            except OSError:
                raise ApiServiceError("directory unusable") from None
            if in_sandbox:
                raise ApiServiceError("directory in the sandbox")
            check_directory(os.fstat(store_fd), uid)
            self.policy = load_policy(store_fd, uid)
            if uid not in self.policy:
                logger.warning(
                    "API service: the policy file lists no entry for the kernel's "
                    "own uid; it cannot call the service"
                )
            try:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(RUN_DIR, 0o700, dir_fd=store_fd)
                run_fd = _open_directory(RUN_DIR, dir_fd=store_fd)
            except OSError:
                raise ApiServiceError("directory unusable") from None
        finally:
            os.close(store_fd)
        try:
            check_directory(os.fstat(run_fd), uid)
            self._listener = _listen(run_fd, uid)
        except OSError:
            os.close(run_fd)
            raise ApiServiceError("socket unusable") from None
        except BaseException:
            os.close(run_fd)
            raise
        self._run_fd = run_fd
        kernel._api_service = self

    def start(self) -> None:
        """Serve connections on a daemon thread."""
        self._thread = threading.Thread(
            target=self._serve, name="ngari-api-service", daemon=True
        )
        self._thread.start()
        logger.info("API service: on, %d uid(s) in its policy", len(self.policy))

    def stop(self) -> None:
        """Take no more connections, wait for the call that is running,
        and remove the socket. A second call does nothing."""
        if self._run_fd is None:
            return
        self._stopping.set()
        with contextlib.suppress(OSError):
            # Wakes the accept the thread is waiting in.
            self._listener.shutdown(socket.SHUT_RDWR)
        if self._thread is not None:
            self._thread.join(STOP_SECONDS)
            if self._thread.is_alive():
                logger.error("API service: a call is still running at stop")
        self._listener.close()
        with contextlib.suppress(OSError):
            os.unlink(SOCKET_NAME, dir_fd=self._run_fd)
        os.close(self._run_fd)
        self._run_fd = None
        logger.info("API service: off")

    def _serve(self) -> None:
        """Accept and serve one connection after another until stop().
        Nothing a connection does ends the loop. An accept that fails is
        tried again; the first failure of a run of them is logged, and so
        is the accept that works after them."""
        failing = False
        while not self._stopping.is_set():
            try:
                conn, _address = self._listener.accept()
            except OSError:
                if not failing and not self._stopping.is_set():
                    logger.warning("API service: a connection cannot be accepted")
                    failing = True
                self._stopping.wait(ACCEPT_RETRY_SECONDS)
                continue
            if failing:
                logger.info("API service: connections are accepted again")
                failing = False
            try:
                with conn:
                    self._handle(conn)
            except BaseException:  # noqa: BLE001 - the kernel and the service go on
                logger.error("API service: a connection ended with an error")

    def _audit(self, action: str, method: str, details: dict) -> bool:
        """Write one entry through the kernel; False when it is not
        written."""
        try:
            self._kernel._audit(action, method, details)
        except Exception:  # noqa: BLE001 - whatever stops the entry, the service goes on
            logger.error("API service: an audit entry is not written")
            return False
        return True

    def _reply(self, conn, body: bytes) -> None:
        """Send a reply. A peer that does not take it is left."""
        with contextlib.suppress(OSError):
            send_message(conn, body, CONNECTION_SECONDS)

    def _refuse(self, conn, method: str, pid, uid, reason: str) -> None:
        """Record a refusal and answer with its word. The method is
        named only when it is one of METHODS."""
        with self._kernel._call_lock:
            self._audit(
                "api_refused", method, {"uid": uid, "pid": pid, "reason": reason}
            )
        self._reply(conn, _error(REFUSALS[reason]))

    def _handle(self, conn) -> None:
        """One connection: who the peer is, one request, one reply."""
        peer = peer_credentials(conn)
        if peer is None:
            self._refuse(conn, "-", None, None, "no credentials")
            return
        pid, uid = peer
        groups = self.policy.get(uid)
        if groups is None:
            self._refuse(conn, "-", pid, uid, "uid not allowed")
            return
        try:
            deadline = time.monotonic() + CONNECTION_SECONDS
            method, args = _request(receive_message(conn, deadline))
        except WireError as exc:
            self._refuse(conn, "-", pid, uid, exc.reason)
            return
        group = METHODS.get(method)
        if group is None:
            self._refuse(conn, "-", pid, uid, "unknown method")
            return
        if group not in groups:
            self._refuse(conn, method, pid, uid, "group not held")
            return
        function = getattr(self._kernel, method)
        try:
            inspect.signature(function).bind(**args)
        except TypeError:
            self._refuse(conn, method, pid, uid, "malformed")
            return
        self._reply(conn, self._call(function, method, args, pid, uid))

    def _call(self, function, method: str, args: dict, pid: int, uid: int) -> bytes:
        """Run one call under the kernel's call lock, record it, and give
        the reply. An `api_call` entry with the outcome `started` is
        written first, and a call whose entry is not written is not made
        and is `failed`. A call the kernel refuses is `refused`. Any other
        error is `failed`, and so are a result JSON cannot hold or one over
        the size of a message (recorded as `result withheld`: the call was
        done) and a call whose outcome entry is not written."""
        reply = _error("failed")
        who = {"uid": uid, "pid": pid}
        with self._kernel._call_lock:
            if not self._audit("api_call", method, {**who, "outcome": "started"}):
                return reply
            try:
                result = function(**args)
            except BaseException as exc:  # noqa: BLE001 - no error of a call reaches the peer
                # The kernel's own refusals are PermissionErrors with no
                # error number; one from the operating system has one.
                if isinstance(exc, PermissionError) and exc.errno is None:
                    outcome, reply = "refused", _error("refused")
                else:
                    outcome = "failed"
            else:
                outcome, body = "result withheld", b""
                with contextlib.suppress(TypeError, ValueError, RecursionError):
                    body = json.dumps(
                        {"ok": True, "result": result}, allow_nan=False
                    ).encode()
                if body and len(body) <= MAX_MESSAGE_BYTES:
                    outcome = "ok"
            recorded = self._audit("api_call", method, {**who, "outcome": outcome})
        return body if outcome == "ok" and recorded else reply
