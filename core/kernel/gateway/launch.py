"""Runs of agent code with a connection to the gateway (docs/GATEWAY.md,
Starting the gateway).

A run is given one end of a socket pair that the launcher made, the number of
that descriptor and a key minted for this run. Agent code reads and writes the
descriptor (gateway/client.py), which no seccomp level that blocks the
network stops, and it cannot reach the gateway's socket path or an engine's
loopback port: the run has no network and the path is not mounted. Only the
kernel's own process can make such a pair, so the policy's list of user ids
does not apply to it; the run's key is what names the agent.

The launcher keeps the other end. A run sends one request after another, and
the gateway serves one request for each connection, so the launcher makes a
connection to the gateway for each request: it forwards the bytes of one
request, relays the reply until the gateway has ended it, and then waits for
the next. It reads the framing of a request (the head, `Content-Length`) and of
a reply (`Content-Length`, or chunks) and nothing of their content. A reply
the gateway cut short is passed on as a closed connection, so the run does not
wait for the rest.

The run's key dies with the run: it is revoked, and its record dropped, when
the run ends, whatever ended it. The key is in the run's own environment and
nowhere else; nothing of it is logged. The run is counted by the launcher: at
most MAX_RUNS at a time.

This module makes socket pairs and no listening or network socket.
"""

import contextlib
import fcntl
import logging
import math
import select
import socket
import threading
import time
from pathlib import Path

from data_plane.agent_manifest import ManifestError
from gateway.client import FD_ENV, KEY_ENV
from gateway.http import HEAD_END, MAX_BODY_BYTES, MAX_HEAD_BYTES, HttpError, parse_head
from sandbox import bwrap

logger = logging.getLogger("ns_bos_kernel")

# Runs at once, as many as the proxy has places with the engine.
MAX_RUNS = 8
# How often the relay looks at its stop flag and at the run.
POLL_SECONDS = 0.25
# The time to take a write, as the service allows its peer.
WRITE_SECONDS = 10.0
# The time a request may take to arrive, from its first byte: the service's
# head and body times and a little more.
REQUEST_SECONDS = 40.0
# A run's key is good for the run's timeout and this long more, so that a
# key a killed kernel could not end is dead within about a minute.
KEY_SLACK_SECONDS = 60
# How long close() waits for the thread of a request.
JOIN_SECONDS = 35.0
READ_BYTES = 65536
# Bytes a run may send ahead of the reply it waits for; more ends the link.
CARRY_LIMIT = 64 * 1024
MAX_HEAD = MAX_HEAD_BYTES + len(HEAD_END)
# What a chunk size is made of: hexadecimal digits only, with no sign, space,
# separator or prefix.
HEX_DIGITS = b"0123456789abcdefABCDEF"
CLIENT_FILE = Path(__file__).resolve().with_name("client.py")
CLIENT_MODULE = "ngari_gateway"

# The words of LaunchError.reason.
NOT_SERVING = "not serving"
TOO_MANY = "too many runs"
NO_SANDBOX = "no sandbox"
AGENT = "agent"
KEY = "key"


class LaunchError(Exception):
    """A run that was not started. `reason` is one of the words above; it
    holds nothing read from a file or a request."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Gone(Exception):
    """The run, or the gateway's end, closed or stopped taking bytes."""


class _Reply:
    """Where one reply ends. `feed` takes the bytes of the reply as they come;
    `done` is true once a reply is whole: its body of `Content-Length` bytes,
    or its chunks up to the empty one. A reply that is not in either form,
    or that holds a byte after its end, is `bad`. An interim `1xx` head is
    passed over."""

    def __init__(self):
        self._head = b""
        self._mode = "head"
        self._left = 0
        self._line = b""
        self._crlf = 0
        self.done = False
        self.bad = False

    def feed(self, data: bytes) -> None:
        while data and not self.bad:
            if self.done:
                self.bad = True
            elif self._mode == "head":
                data = self._take_head(data)
            elif self._mode == "body":
                taken = min(len(data), self._left)
                self._left -= taken
                data = data[taken:]
                self.done = self._left == 0
            elif self._mode == "size":
                data = self._take_size(data)
            elif self._mode == "data":
                taken = min(len(data), self._left)
                self._left -= taken
                data = data[taken:]
                if self._left == 0:
                    self._mode, self._crlf = "after", 0
            else:  # "after" a chunk, or "last" after the empty one
                data = self._take_crlf(data)

    def _take_head(self, data: bytes) -> bytes:
        self._head += data
        end = self._head.find(HEAD_END)
        if end < 0:
            self.bad = len(self._head) > MAX_HEAD
            return b""
        head, rest = self._head[:end], self._head[end + len(HEAD_END) :]
        self._head = b""
        try:
            lines = head.decode("ascii").split("\r\n")
            status = int(lines[0].split(" ")[1])
            headers = {
                name.strip().lower(): value.strip()
                for name, _, value in (line.partition(":") for line in lines[1:])
            }
        except (UnicodeDecodeError, ValueError, IndexError):
            self.bad = True
            return b""
        if 100 <= status < 200:
            return rest
        if headers.get("transfer-encoding", "").lower() == "chunked":
            self._mode, self._line = "size", b""
        else:
            digits = headers.get("content-length", "")
            if not digits.isdigit():  # the head is ASCII: no other digits come
                self.bad = True
                return b""
            self._mode, self._left = "body", int(digits)
            self.done = self._left == 0
        return rest

    def _take_size(self, data: bytes) -> bytes:
        self._line += data
        end = self._line.find(b"\r\n")
        if end < 0:
            self.bad = len(self._line) > 64
            return b""
        text, rest = self._line[:end].split(b";", 1)[0], self._line[end + 2 :]
        self._line = b""
        if not text or text.strip(HEX_DIGITS):
            self.bad = True
            return b""
        size = int(text, 16)
        if size == 0:
            self._mode, self._crlf = "last", 0
        else:
            self._mode, self._left = "data", size
        return rest

    def _take_crlf(self, data: bytes) -> bytes:
        while data and self._crlf < 2:
            if data[0] != b"\r\n"[self._crlf]:
                self.bad = True
                return b""
            self._crlf += 1
            data = data[1:]
        if self._crlf == 2:
            if self._mode == "last":
                self.done = True
            else:
                self._mode = "size"
        return data


def _high(sock: socket.socket) -> socket.socket:
    """sock itself, or a copy of it on a descriptor from 3 up when it has
    one of the run's own 0, 1 and 2."""
    if sock.fileno() >= 3:
        return sock
    copy = fcntl.fcntl(sock.fileno(), fcntl.F_DUPFD_CLOEXEC, 3)
    sock.close()
    return socket.socket(fileno=copy)


class RunLink:
    """The launcher's end of the connection of one run. `descriptor` is the
    run's end, which the launcher keeps open and closes (close()) once the run
    is over. start() serves the run's requests on a thread of its own until
    the run closes its end, the gateway stops or close() is called."""

    def __init__(self, service, key_id: str):
        self._service, self._key_id = service, key_id
        ours, theirs = socket.socketpair()
        self._ours, self._theirs = _high(ours), _high(theirs)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._inner: socket.socket | None = None
        self._carry = b""
        self._closed = False
        self._lock = threading.Lock()

    @property
    def descriptor(self) -> int:
        return self._theirs.fileno()

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._serve, name="ngari-gateway-run", daemon=True
        )
        self._thread.start()

    def cut(self) -> None:
        """End the link: the request under way is cut, the thread ends and
        the launcher's end is closed, so the run sees its own end closed. The
        run's descriptor stays open. A second call does nothing."""
        if self._begin_cut():
            self._end_cut(None)

    def _begin_cut(self) -> bool:
        """The first half of cut(): the link takes no more requests and its
        connections are shut down, which wakes the thread. False when the link
        was cut already. Several links are shut down first and waited for
        after, so that their threads end together."""
        with self._lock:
            if self._closed:
                return False
            self._closed = True
            inner = self._inner
        self._stop.set()
        for sock in (self._ours, inner):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
        return True

    def _end_cut(self, deadline: float | None) -> None:
        """The second half: wait for the thread until deadline (a monotonic
        time, JOIN_SECONDS from now when None) and close the launcher's end."""
        if self._thread is not None and self._thread is not threading.current_thread():
            left = JOIN_SECONDS if deadline is None else deadline - time.monotonic()
            self._thread.join(max(0.0, left))
        self._ours.close()

    def close(self) -> None:
        """cut(), and let go of the run's descriptor: for a run that is
        over."""
        self.cut()
        self._theirs.close()

    # -- the requests ---------------------------------------------------------

    def _wait(self) -> bytes | None:
        """The first bytes of the run's next request, b"" when the run has
        closed its end, None when none came within POLL_SECONDS."""
        if self._carry:
            data, self._carry = self._carry, b""
            return data
        try:
            if not select.select([self._ours], [], [], POLL_SECONDS)[0]:
                return None
            return self._ours.recv(READ_BYTES)
        except (OSError, ValueError):
            return b""

    def _serve(self) -> None:
        try:
            while not self._stop.is_set():
                first = self._wait()
                if first is None:
                    continue
                if not first or not self._exchange(first):
                    break
        except Exception as exc:  # noqa: BLE001 - the run goes on without a link
            logger.error("Gateway: a run's link failed with %s", type(exc).__name__)
        finally:
            # The run sees its end closed, whatever ended the link.
            with contextlib.suppress(OSError):
                self._ours.shutdown(socket.SHUT_RDWR)

    def _exchange(self, first: bytes) -> bool:
        """One request and its reply, through a connection of its own. False
        when the link is over."""
        inner, theirs = socket.socketpair()
        service = self._service.serve_connection(theirs, key_id=self._key_id)
        with self._lock:
            if self._closed:
                inner.close()
                return False
            self._inner = inner
        try:
            if service is None:
                # The service answered at once without reading the request: the
                # rest of it is taken from the run and dropped, so it is not read
                # as the start of another, and then the answer is passed on.
                dropped = self._forward(first, None)
                return self._relay(inner) and dropped
            if not self._forward(first, inner):
                return False
            return self._relay(inner)
        except _Gone:
            return False
        finally:
            with contextlib.suppress(OSError):
                inner.shutdown(socket.SHUT_RDWR)
            inner.close()
            self._inner = None
            if service is not None:
                service.join(JOIN_SECONDS)

    def _send(self, sock: socket.socket | None, data: bytes) -> None:
        if sock is None:
            return  # the request is being dropped
        try:
            sock.settimeout(WRITE_SECONDS)
            sock.sendall(data)
        except OSError:
            raise _Gone from None

    def _forward(self, data: bytes, inner: socket.socket | None) -> bool:
        """Send the bytes of one request to the gateway's connection: its
        head, and the `Content-Length` bytes after it. What comes after
        the request is kept for the next. A head the parser refuses, or a
        body over the limit, is sent as it is and the gateway answers it; the
        link ends after that reply (False)."""
        deadline = time.monotonic() + REQUEST_SECONDS
        head, got, total = bytearray(), 0, None
        while True:
            if total is None:
                head.extend(data)
                end = head.find(HEAD_END)
                if end >= 0:
                    try:
                        length = parse_head(bytes(head[:end])).content_length
                    except HttpError:
                        length = MAX_BODY_BYTES + 1
                    if length > MAX_BODY_BYTES:
                        self._send(inner, data)
                        return self._ends_after(inner)
                    total = end + len(HEAD_END) + length
                elif len(head) > MAX_HEAD:
                    self._send(inner, data)
                    return self._ends_after(inner)
            mine = len(data) if total is None else min(len(data), total - got)
            self._send(inner, data[:mine])
            got += mine
            if total is not None and got >= total:
                self._carry = data[mine:]
                return True
            data = self._receive(deadline)

    def _ends_after(self, inner: socket.socket | None) -> bool:
        """For a request the gateway answers without reading on: relay its
        reply, and end the link. A request that is being dropped is not
        answered here: the caller relays the answer it holds."""
        if inner is not None:
            self._relay(inner)
        return False

    def _receive(self, deadline: float) -> bytes:
        """More of a request from the run, or _Gone when it closes, stops or
        is late."""
        while not self._stop.is_set():
            left = deadline - time.monotonic()
            if left <= 0:
                raise _Gone
            try:
                if select.select([self._ours], [], [], min(left, POLL_SECONDS))[0]:
                    data = self._ours.recv(READ_BYTES)
                    if not data:
                        raise _Gone
                    return data
            except (OSError, ValueError):
                raise _Gone from None
        raise _Gone

    def _relay(self, inner: socket.socket) -> bool:
        """Give the run the reply of the gateway until the gateway ends it.
        True when the reply is whole, and the link goes on; False when it
        was cut short, empty or not a reply, or the run is gone: the run then
        sees its end closed. A run that closes while its request is served
        ends that request: the gateway's connection is closed."""
        reply = _Reply()
        while not self._stop.is_set():
            try:
                ready = select.select([inner, self._ours], [], [], POLL_SECONDS)[0]
            except (OSError, ValueError):
                return False
            if inner in ready:
                try:
                    data = inner.recv(READ_BYTES)
                except OSError:
                    data = b""
                if not data:
                    return reply.done and not reply.bad
                reply.feed(data)
                if reply.bad:
                    return False
                self._send_to_run(data)
            if self._ours in ready:
                try:
                    ahead = self._ours.recv(READ_BYTES)
                except OSError:
                    ahead = b""
                if not ahead or len(self._carry) + len(ahead) > CARRY_LIMIT:
                    return False
                self._carry += ahead
        return False

    def _send_to_run(self, data: bytes) -> None:
        try:
            self._ours.settimeout(WRITE_SECONDS)
            self._ours.sendall(data)
        except OSError:
            raise _Gone from None


class GatewayLauncher:
    """Runs agent code with a connection to the gateway of `service`, in the
    sandbox. `run` is BwrapSandbox.execute_python for an agent: the code gets
    a key of that agent and the client of gateway/client.py.

    The agent's manifest must check, and only the models and limits it names
    are served. The gateway is the one place the run reaches an engine: the
    run has no network. A run needs bubblewrap and is refused without it, as
    a plain subprocess would have the host's network."""

    def __init__(self, service, *, sandbox=None, max_runs: int = MAX_RUNS):
        self._service = service
        self._sandbox = sandbox
        self._max = max_runs
        self._lock = threading.Lock()
        self._links: set[RunLink] = set()
        self._running = 0
        self._closed = False

    def _sandbox_of(self):
        if self._sandbox is None:
            self._sandbox = bwrap.BwrapSandbox()
        return self._sandbox

    @property
    def running(self) -> int:
        """Runs under way now."""
        with self._lock:
            return self._running

    def run(
        self,
        agent: str,
        code: str,
        timeout: int | None = None,
        seccomp_level: str | None = None,
    ) -> bwrap.SandboxResult:
        """Run code as agent and give its result. LaunchError when the run
        was not started: the launcher is stopped, MAX_RUNS runs are under
        way, bubblewrap is missing, the agent's manifest does not check, or a
        key cannot be minted. A run that fails or is killed after it started
        is a result with its error, as for any run; its key is ended in every
        case."""
        with self._lock:
            if self._closed:
                raise LaunchError(NOT_SERVING)
            if self._running >= self._max:
                raise LaunchError(TOO_MANY)
            self._running += 1
        key_id = link = None
        try:
            if not bwrap._has_bwrap():
                raise LaunchError(NO_SANDBOX)
            sandbox = self._sandbox_of()
            seconds = math.ceil(timeout or sandbox.timeout) + KEY_SLACK_SECONDS
            try:
                presented, key_id = self._service.mint_run_key(agent, seconds)
            except ManifestError:
                raise LaunchError(AGENT) from None
            except Exception as exc:  # noqa: BLE001 - a key that cannot be minted refuses the run
                logger.error("Gateway: no run key: %s", type(exc).__name__)
                raise LaunchError(KEY) from None
            link = RunLink(self._service, key_id)
            with self._lock:
                if self._closed:
                    raise LaunchError(NOT_SERVING)
                self._links.add(link)
            link.start()
            return sandbox.execute_python(
                code,
                timeout,
                seccomp_level,
                inherit_fds=[link.descriptor],
                env={
                    FD_ENV: str(link.descriptor),
                    KEY_ENV: presented,
                    "PYTHONPATH": bwrap.EXTRA_ROOT.rstrip("/"),
                },
                bind_files=[
                    (str(CLIENT_FILE), f"{bwrap.EXTRA_ROOT}{CLIENT_MODULE}.py")
                ],
            )
        finally:
            self._finish(link, key_id)

    def _finish(self, link: RunLink | None, key_id: str | None) -> None:
        """End a run: its link, its key and its place, each whatever the
        others did."""
        try:
            if link is not None:
                with self._lock:
                    self._links.discard(link)
                link.close()
        except Exception as exc:  # noqa: BLE001 - the key is still ended
            logger.error("Gateway: a run's link did not close: %s", type(exc).__name__)
        try:
            if key_id is not None:
                self._service.end_run_key(key_id)
        except Exception as exc:  # noqa: BLE001 - the place is still given back
            logger.error("Gateway: a run's key did not end: %s", type(exc).__name__)
        finally:
            with self._lock:
                self._running -= 1

    def stop(self) -> None:
        """Start no more runs and end the links of those under way: their
        requests are cut and their ends close. The runs end by themselves, at
        their timeout at the latest, and end their keys then."""
        with self._lock:
            self._closed = True
            links = list(self._links)
        # Every link is shut down before any is waited for, and all are waited
        # for under one deadline: a stop with several requests stuck takes as
        # long as the longest of them and no more than JOIN_SECONDS.
        shut = []
        for link in links:
            try:
                if link._begin_cut():
                    shut.append(link)
            except Exception as exc:  # noqa: BLE001 - the others still close
                logger.error(
                    "Gateway: a run's link did not close: %s", type(exc).__name__
                )
        deadline = time.monotonic() + JOIN_SECONDS
        for link in shut:
            try:
                link._end_cut(deadline)
            except Exception as exc:  # noqa: BLE001 - the others still close
                logger.error(
                    "Gateway: a run's link did not close: %s", type(exc).__name__
                )
