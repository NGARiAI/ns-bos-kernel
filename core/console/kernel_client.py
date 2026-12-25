"""The console's client of the kernel's console API (docs/CONSOLE_API.md).

The wire format is the kernel's own, copied here because the console imports
nothing from the kernel: a message is a 4-byte big-endian length and then
that many bytes of JSON, at most MAX_MESSAGE_BYTES, and one connection
carries one call. A request is `{"method": ..., "args": {...}}`; a reply is
`{"ok": true, "result": ...}` or `{"ok": false, "error": WORD}` with a
`reason` when WORD is `refused`. Every reply also carries `test_mode`.
"""

import contextlib
import errno
import json
import os
import pwd
import socket
import stat
import struct
import time
from typing import NamedTuple

MAX_MESSAGE_BYTES = 1024 * 1024
ERRORS = ("refused", "unknown method", "bad request", "failed")
# Every reason a refusal can carry (docs/CONSOLE_API.md). A reason outside the
# list is not passed on.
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
SOCKET_NAME = "kernel.sock"
DEFAULT_RUN_DIR = "/run/ns-bos/console"
_LENGTH = struct.Struct(">I")
_CREDS = struct.Struct("3i")
MAX_UID = 4294967294
# Whether the kernel's user may be the console's own. Only a test sets it, in
# the process; nothing in the environment can.
SAME_USER_ALLOWED = False


class KernelDown(Exception):
    """The kernel's socket cannot be reached, or an answer did not arrive
    whole or is not one the kernel sends. `reason` names the check that
    failed when there is one."""

    def __init__(self, message: str, reason: str = ""):
        super().__init__(message)
        self.reason = reason


class KernelRefused(Exception):
    """The kernel did the call and said no: `reason` is one of REASONS, or
    `refused` for a refusal that carries none. `word` is the error word."""

    def __init__(self, word: str, reason: str = ""):
        super().__init__(word)
        self.word = word
        self.reason = reason or word


class Reply(NamedTuple):
    result: object
    mode: dict


def _read_exactly(sock, count: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise KernelDown("incomplete")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(min(count - len(data), 65536))
        except OSError:
            raise KernelDown("incomplete") from None
        if not chunk:
            raise KernelDown("incomplete")
        data += chunk
    return bytes(data)


def receive_message(sock, deadline: float) -> bytes:
    (length,) = _LENGTH.unpack(_read_exactly(sock, _LENGTH.size, deadline))
    if length > MAX_MESSAGE_BYTES:
        raise KernelDown("too large")
    return _read_exactly(sock, length, deadline)


def send_message(sock, body: bytes, timeout: float) -> None:
    sock.settimeout(timeout)
    sock.sendall(_LENGTH.pack(len(body)) + body)


def kernel_user(value: str) -> int:
    """The user id NGARI_CONSOLE_KERNEL_USER names, a number or a name, as
    the kernel resolves the group of NGARI_CONSOLE_GROUP. Raises ValueError
    with a short reason when it is empty or names no user."""
    value = value.strip()
    if not value:
        raise ValueError("kernel user unset")
    if value.isascii() and value.isdigit():
        uid = int(value)
        try:
            if uid > MAX_UID:
                raise KeyError
            return pwd.getpwuid(uid).pw_uid
        except (KeyError, OverflowError):
            raise ValueError("kernel user unknown") from None
    try:
        return pwd.getpwnam(value).pw_uid
    except (KeyError, ValueError):
        raise ValueError("kernel user unknown") from None


def check_parent(status, uid: int) -> bool:
    """Whether `status`, a stat result, is a directory that root or `uid`
    owns and that the group and others cannot write; a sticky directory they
    can write passes, since there nobody can rename what another user owns.
    The kernel applies the same rule to the parents of the directory it
    makes."""
    if not stat.S_ISDIR(status.st_mode) or status.st_uid not in (0, uid):
        return False
    return not (
        stat.S_IMODE(status.st_mode) & 0o022 and not status.st_mode & stat.S_ISVTX
    )


def _open_run_dir(path: str, kernel_uid: int, group: int) -> int:
    """Open the run directory as a path descriptor. Every directory from /
    down is opened relative to the one above it, without following a link,
    and each one above the run directory must pass check_parent for the
    kernel's user before the next is opened, so no path is resolved twice and
    nothing a user other than root or the kernel's owns is trusted. The run
    directory must be the kernel's user's, in `group`, with mode 0710.
    Raises OSError when a directory cannot be opened and KernelDown when a
    check fails."""
    names = [part for part in path.split("/") if part]
    if (
        not os.path.isabs(path)
        or len(path) > 512
        or not names
        or any(p in (".", "..") for p in names)
    ):
        raise KernelDown("no socket", "run directory path")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for index, name in enumerate(names):
            if not check_parent(os.fstat(fd), kernel_uid):
                raise KernelDown("no socket", "run directory parent")
            try:
                nxt = os.open(name, flags, dir_fd=fd)
            except OSError as error:
                if index < len(names) - 1 and error.errno in (
                    errno.ELOOP,
                    errno.ENOTDIR,
                ):
                    raise KernelDown("no socket", "run directory parent") from None
                raise
            os.close(fd)
            fd = nxt
        info = os.fstat(fd)
        if info.st_uid != kernel_uid:
            raise KernelDown("no socket", "run directory owner")
        if stat.S_IMODE(info.st_mode) != 0o710 or info.st_gid != group:
            raise KernelDown("no socket", "run directory mode")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _connect_under(dir_fd: int, name: str, owner: int, group: int, timeout: float):
    """Connect to the Unix socket `name` in the open directory dir_fd. The
    socket is opened once, without following a link, and must be a socket of
    `owner` in `group` with mode 0660; the connection is made through that
    descriptor, so it is the socket that was checked."""
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != owner
            or info.st_gid != group
            or stat.S_IMODE(info.st_mode) != 0o660
        ):
            raise KernelDown("no socket", "run directory socket")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(f"/proc/self/fd/{fd}")
        except BaseException:
            sock.close()
            raise
        return sock
    finally:
        os.close(fd)


def peer_uid(sock) -> int:
    """The user id of the process at the other end of a Unix socket, as the
    operating system records it."""
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDS.size)
    return _CREDS.unpack(creds)[1]


class KernelClient:
    """Calls the kernel's console API. Thread-safe: each call has its own
    connection."""

    def __init__(
        self,
        run_dir: str | None = None,
        timeout: float = 30.0,
        *,
        kernel_uid: int,
    ):
        """`kernel_uid` is the only user whose directory, socket and process
        are trusted. It is refused when it is the console's own user unless
        SAME_USER_ALLOWED is set."""
        self.run_dir = run_dir or os.environ.get(
            "NGARI_CONSOLE_RUN_DIR", DEFAULT_RUN_DIR
        )
        self.timeout = timeout
        self.kernel_uid = kernel_uid

    def call(self, method: str, **args) -> Reply:
        """One call. Raises KernelRefused for a call the kernel did not do
        and KernelDown for a kernel that cannot be reached or answered."""
        body = json.dumps({"method": method, "args": args}).encode()
        if len(body) > MAX_MESSAGE_BYTES:
            raise KernelRefused("bad request")
        deadline = time.monotonic() + self.timeout
        owner = self.kernel_uid
        if owner == os.getuid() and not SAME_USER_ALLOWED:
            raise KernelDown("no socket", "kernel user is the console's user")
        group = os.getgid()
        try:
            # Search permission is all the directory gives the console's group,
            # so it is held as a path, not opened for reading.
            dir_fd = _open_run_dir(self.run_dir, owner, group)
        except OSError:
            raise KernelDown("no socket") from None
        try:
            sock = _connect_under(dir_fd, SOCKET_NAME, owner, group, self.timeout)
        except OSError:
            raise KernelDown("no socket") from None
        finally:
            os.close(dir_fd)
        if peer_uid(sock) != owner:
            sock.close()
            raise KernelDown("wrong peer")
        with sock:
            # A refusal can come with the request unread, and the send then
            # fails: the reply is still there to be read.
            with contextlib.suppress(OSError):
                send_message(sock, body, self.timeout)
            try:
                reply = json.loads(receive_message(sock, deadline))
            except (ValueError, RecursionError):
                raise KernelDown("bad reply") from None
        if not isinstance(reply, dict):
            raise KernelDown("bad reply")
        mode = {"test_mode": reply.get("test_mode") is True}
        if mode["test_mode"] and isinstance(reply.get("test_expires_at"), str):
            mode["test_expires_at"] = reply["test_expires_at"]
        if reply.get("ok") is True and "result" in reply:
            return Reply(reply["result"], mode)
        if reply.get("ok") is False:
            word = reply.get("error")
            if word not in ERRORS:
                raise KernelDown("bad reply")
            reason = reply.get("reason")
            if word == "refused" and reason in REASONS:
                raise KernelRefused(word, reason)
            raise KernelRefused(word)
        raise KernelDown("bad reply")
