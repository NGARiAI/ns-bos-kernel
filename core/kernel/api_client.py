"""The client of the kernel's API service (docs/API_SERVICE.md), and the
wire format both ends share.

A message is a 4-byte big-endian length and then that many bytes of JSON, at
most MAX_MESSAGE_BYTES. A request is `{"method": ..., "args": {...}}`; a
reply is `{"ok": true, "result": ...}` or `{"ok": false, "error": WORD}`
with WORD one of ERRORS. One connection carries one call.
"""

import contextlib
import json
import os
import socket
import struct
import time
from pathlib import Path

MAX_MESSAGE_BYTES = 1024 * 1024
# Every word a reply's `error` can hold. Nothing from a request or from an
# exception is sent back.
ERRORS = ("refused", "unknown method", "bad request", "failed")
# Where the service listens, under the data directory.
SOCKET_PATH = ("sovereign", "run", "api.sock")
_LENGTH = struct.Struct(">I")


class WireError(Exception):
    """A message that did not arrive whole: `reason` is `too large` or
    `incomplete`."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ApiError(Exception):
    """The service did not do the call: `word` is one of ERRORS, or
    `bad reply` for an answer that is not one the service sends."""

    def __init__(self, word: str):
        super().__init__(word)
        self.word = word


def _read_exactly(sock, count: int, deadline: float) -> bytes:
    """count bytes from sock, or WireError when the peer closes, fails or
    has not sent them by the deadline (a time.monotonic() value). The
    deadline covers the whole message, so bytes sent one at a time do not
    extend it."""
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WireError("incomplete")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(min(count - len(data), 65536))
        except OSError:
            raise WireError("incomplete") from None
        if not chunk:
            raise WireError("incomplete")
        data += chunk
    return bytes(data)


def receive_message(sock, deadline: float) -> bytes:
    """The body of one message. A length over MAX_MESSAGE_BYTES is refused
    with none of the body read."""
    (length,) = _LENGTH.unpack(_read_exactly(sock, _LENGTH.size, deadline))
    if length > MAX_MESSAGE_BYTES:
        raise WireError("too large")
    return _read_exactly(sock, length, deadline)


def send_message(sock, body: bytes, timeout: float) -> None:
    """Send one message, or raise OSError when the peer stops taking it for
    timeout seconds."""
    sock.settimeout(timeout)
    sock.sendall(_LENGTH.pack(len(body)) + body)


def connect_under(dir_fd: int, name: str, timeout: float) -> socket.socket:
    """A stream socket connected to the Unix socket `name` in the open
    directory dir_fd. The address goes through /proc/self/fd, so it is that
    directory whatever its path is now, and a path longer than a socket
    address can hold still works."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(f"/proc/self/fd/{dir_fd}/{name}")
    except BaseException:
        sock.close()
        raise
    return sock


def socket_path(data_dir) -> Path:
    """Where the service of the kernel on data_dir listens."""
    return Path(data_dir).joinpath(*SOCKET_PATH)


class ApiClient:
    """Calls a running kernel over its API service. Each method has the
    name and the arguments of the NSBOSKernel method it calls and returns
    what that returns, as JSON holds it. A call the service does not do
    raises ApiError with the service's word; a service that cannot be
    reached raises OSError. `failed` can follow a call that was made
    (docs/API_SERVICE.md, Wire format)."""

    def __init__(self, path, timeout: float = 30.0):
        self.path = Path(path)
        self.timeout = timeout

    def call(self, method: str, **args):
        """One call: connect, send the request, read the reply."""
        body = json.dumps({"method": method, "args": args}).encode()
        if len(body) > MAX_MESSAGE_BYTES:
            raise ValueError("the request is over the size a message can have")
        deadline = time.monotonic() + self.timeout
        dir_fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            sock = connect_under(dir_fd, self.path.name, self.timeout)
        finally:
            os.close(dir_fd)
        with sock:
            # A refusal can come with the request unread, and the send
            # then fails: the reply is still there to be read.
            with contextlib.suppress(OSError):
                send_message(sock, body, self.timeout)
            try:
                reply = json.loads(receive_message(sock, deadline))
            except (WireError, ValueError, RecursionError):
                raise ApiError("bad reply") from None
        if isinstance(reply, dict) and reply.get("ok") is True and "result" in reply:
            return reply["result"]
        if isinstance(reply, dict) and reply.get("ok") is False:
            word = reply.get("error")
            if word in ERRORS:
                raise ApiError(word)
        raise ApiError("bad reply")

    def get_status(self) -> dict:
        return self.call("get_status")

    def read_data(self, key: str, *, by: str | None = None):
        return self.call("read_data", key=key, by=by)

    def read_events(self, topic: str, limit: int = 10, *, by: str | None = None):
        return self.call("read_events", topic=topic, limit=limit, by=by)

    def store_data(self, key: str, value, *, by: str | None = None) -> None:
        return self.call("store_data", key=key, value=value, by=by)

    def delete_data(self, key: str, *, by: str | None = None) -> bool:
        return self.call("delete_data", key=key, by=by)

    def publish_event(self, topic: str, message: dict, *, by: str | None = None):
        return self.call("publish_event", topic=topic, message=message, by=by)

    def create_task(
        self,
        agent_id: str,
        action: str,
        payload: dict,
        priority=1,
        *,
        by: str | None = None,
    ) -> str:
        """`priority` is a TaskPriority or its number; the number is sent.

        `failed` does not say the task was not made: a call whose result
        cannot be sent or whose outcome entry is not written was made, and
        sending it again makes a second task. Read the tasks before calling
        again."""
        return self.call(
            "create_task",
            agent_id=agent_id,
            action=action,
            payload=payload,
            priority=getattr(priority, "value", priority),
            by=by,
        )

    def permit_tool(self, tool: str, *, by: str | None = None) -> None:
        return self.call("permit_tool", tool=tool, by=by)

    def register_agent(self, name: str, agent_type: str, description: str = "") -> str:
        return self.call(
            "register_agent", name=name, agent_type=agent_type, description=description
        )
