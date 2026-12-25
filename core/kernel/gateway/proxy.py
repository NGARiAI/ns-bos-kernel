"""The proxy of the local AI gateway (docs/GATEWAY.md): the governed path from
an agent to one inference engine.

`POST /v1/chat/completions` and `POST /v1/completions` are the routes. A
request is served only when, in this order, its path is one of the routes
exactly as sent, its key and the agent's manifest check again now, its body is
in the form wire.py takes, the model is in the agent's grant and in the signed
model manifest with the digest and size the engine (or a registered file)
shows, the tools it declares are in the manifest, the engine's port is owned by
an allowed user, the agent and the proxy have a place free and the start of the
request is in the audit log. Only then does anything reach the engine. Signing
that is not configured refuses: there is no pass-all.

The engine is one loopback address the kernel's configuration gives
(inference.RelayEngine); nothing in a request names it. A reply is read within
deadlines and size limits, rebuilt from the fields wire.py knows and, in a
stream, sent as it arrives. While a request is under way the key is checked
again every RECHECK_SECONDS, and a peer that closes the connection ends the
engine's request.

Nothing of a prompt or a reply goes to the audit log or the log, and no
reply of the gateway holds text from a request, an engine or an exception.
This module opens no socket and imports no HTTP library: the engine is
reached through inference.RelayEngine.
"""

import contextlib
import contextvars
import ipaddress
import json
import logging
import os
import re
import stat
import sys
import threading
import time
from pathlib import Path

from data_plane.agent_manifest import ManifestError, check_agent, model_grant
from gateway import meter as meter_mod
from gateway import wire
from gateway.http import (
    BAD_GATEWAY,
    BAD_REQUEST,
    FORBIDDEN,
    GATEWAY_TIMEOUT,
    METHOD_NOT_ALLOWED,
    NOT_FOUND,
    OK,
    TOO_MANY,
    UNAUTHORIZED,
    UNAVAILABLE,
    UNSUPPORTED_MEDIA,
    Request,
    Response,
    Stream,
    error_body,
    error_response,
)
from inference import RELAY_REASONS, InferenceEngine, RelayEngine, _ollama_name
from inference.model_manifest import ModelPolicy, ModelRefused

logger = logging.getLogger("ns_bos_kernel")

MODELS_PATH = "/v1/models"
ENGINE_UID_ENV = "NGARI_ENGINE_UID"
MAX_UID = 2**32 - 2

# Deadlines, in seconds. CONNECT_SECONDS is the time to connect.
# HEAD_SECONDS is the time an engine that sends the head of a stream's reply
# at once has for it, from the end of the check of the connection's owner.
# FIRST_SECONDS is the wait for the first piece of the body after that head,
# which such an engine spends loading the model and evaluating the prompt.
# An engine that sends the head with its first piece (Ollama is expected to)
# spends that time before the head, so the head of a stream is waited for as
# long as the two together, and at most as long as the request may last. The
# head of a reply that does not stream comes when the engine has finished it,
# so such a request has its whole total for the head. IDLE_SECONDS is the longest
# silence between pieces after the first.
CONNECT_SECONDS = 5.0
HEAD_SECONDS = 120.0
FIRST_SECONDS = 300.0
IDLE_SECONDS = 60.0
# The time one request may last, from the start of its exchange with the
# engine, is derived from the output tokens it may ask for: those over the
# lowest speed the engine is taken to keep, with LOAD_ALLOWANCE for loading a
# model and evaluating the prompt, and at least TOTAL_FLOOR and at most
# TOTAL_CEILING, which no setting passes.
MIN_TOKENS_PER_SECOND = 2.0
LOAD_ALLOWANCE = 120.0
TOTAL_FLOOR = 600.0
TOTAL_CEILING = 3600.0
RATE_ENV = "NGARI_GATEWAY_MIN_TOKENS_PER_SECOND"
RATE_LEAST, RATE_MOST = 0.1, 100.0
LIST_SECONDS = 5.0  # the engine's model list, asked for the digest of a model
# How often a request under way looks at its peer and at its deadline, and
# how often it checks the key again.
POLL_SECONDS = 0.25
RECHECK_SECONDS = 1.0

# Sizes, in bytes. A reply that does not stream is read whole and at most
# MAX_REPLY_BYTES; a stream is relayed at most MAX_STREAM_BYTES in all and one
# line of it is at most MAX_LINE_BYTES.
MAX_REPLY_BYTES = 8 * 1024 * 1024
MAX_STREAM_BYTES = 32 * 1024 * 1024
MAX_LINE_BYTES = 256 * 1024
MAX_PROC_BYTES = 8 * 1024 * 1024  # a table of /proc/net

# The tokens a request may ask for when the manifest sets no limit.
DEFAULT_MAX_TOKENS = 4096
# Requests with the engine at once: for one agent unless its manifest sets
# `concurrent`, and in all. The gateway serves 16 connections, so the engine
# never holds more than half of the places and a listing or a refusal is
# served while every engine place is taken.
PER_AGENT = 2
TOTAL = 8

REQUEST = "gateway_request"
CALL = "gateway_call"
TOOL_REMOVED = "gateway_tool_removed"
REBUILT = "gateway_meter_rebuilt"

# How a request that reached the engine ended, in the call entry.
OK_OUTCOME = "ok"
ENGINE_FAILED = "engine failed"
TIMEOUT = "timeout"
CLIENT_GONE = "client gone"
REFUSED_OUTCOME = "refused"
# What ends a request that is under way: the peer, the deadline, the key.
CUTS = (CLIENT_GONE, TIMEOUT, REFUSED_OUTCOME)
OUTCOMES = frozenset({OK_OUTCOME, ENGINE_FAILED, TIMEOUT, CLIENT_GONE, REFUSED_OUTCOME})
# Why an engine failed, in the call entry: the engine's failures and the
# reasons wire.Malformed gives are one word each.
FAIL_REASONS = frozenset(
    {
        "unreachable", "closed", "status", "content type", "oversized", "malformed",
        "owner", "not accepted", "error",
    }
)  # fmt: skip

# The reply of each refusal before the engine is reached: its status and its
# fixed words. The reason is what the refusal is counted under.
REPLIES = {
    "not found": (NOT_FOUND, "not found"),
    "bad method": (METHOD_NOT_ALLOWED, "method not allowed"),
    "invalid request": (BAD_REQUEST, None),  # the message wire.Invalid gave
    "model not listed": (FORBIDDEN, "model not permitted"),
    "model refused": (FORBIDDEN, "model not verified"),
    "signing off": (FORBIDDEN, "model not verified"),
    "tool not listed": (FORBIDDEN, "tool not permitted"),
    "engine owner": (BAD_GATEWAY, "engine unavailable"),
    "engine not accepted": (BAD_GATEWAY, "engine unavailable"),
    "engine down": (BAD_GATEWAY, "engine unavailable"),
    "engine list failed": (BAD_GATEWAY, "engine unavailable"),
    "no place": (TOO_MANY, "too many requests"),
    "rate": (TOO_MANY, "rate limit exceeded"),
    "budget": (TOO_MANY, "token budget exceeded"),
    "over budget": (BAD_REQUEST, "request too large for budget"),
    "name": (FORBIDDEN, "name not permitted"),
    "meter failed": (UNAVAILABLE, "unavailable"),
    "not recorded": (UNAVAILABLE, "unavailable"),
}
# The refusal a connection that the client would not vouch for is counted under.
REFUSALS_BY_RELAY = {"owner": "engine owner", "not accepted": "engine not accepted"}
# What an engine that failed after the request was accepted gets as a reply
# (or, in a stream already begun, as its last event), by outcome.
FAILURES = {
    ENGINE_FAILED: (BAD_GATEWAY, "engine failed"),
    TIMEOUT: (GATEWAY_TIMEOUT, "engine timeout"),
}
REFUSED_EVENT = "refused"
# A connection's owner is looked for in /proc/net this many times, this long
# apart, since the far end of a new connection is listed a moment after it.
VERIFY_TRIES = 50
VERIFY_WAIT = 0.01
# The last event of a stream whose end the audit log could not take.
UNAVAILABLE_EVENT = "unavailable"

_JSON_TYPE = re.compile(r"application/json(?:\s*;\s*charset=utf-?8)?", re.IGNORECASE)
# The reasons a manifest that does not check is counted under: the words of
# the key store, which the 401 reply hides.
_MANIFEST_REASONS = {"suspended": "suspended", "paused": "paused"}


class ProxyError(Exception):
    """The proxy cannot be built. `reason` is a fixed phrase."""

    def __init__(self, reason: str):
        self.reason = reason


class _Unverified(Exception):
    """A connection to the engine that verify() refuses: `reason` is `owner`
    or `not accepted`, which the engine client carries as its own reason."""

    def __init__(self, reason: str):
        self.reason = reason


class _Refused(Exception):
    """A request that stops before the engine: counted under `reason`, and
    answered with `reply` (the 401 reply or a fixed one), which asks the
    caller to wait `retry` seconds when that is set."""

    def __init__(self, reason: str, reply: Response | None = None, retry=None):
        self.reason = reason
        self.reply = reply
        self.retry = retry


def owner_uids(environ=None, own: int | None = None) -> frozenset[int]:
    """The user ids that may own the engine's listening port: those
    NGARI_ENGINE_UID lists, separated by commas, or, when it is unset or
    empty, the kernel's own user and root. ProxyError("engine uid") for a
    value that is not a list of user ids: a mistake never widens the set."""
    env = os.environ if environ is None else environ
    raw = env.get(ENGINE_UID_ENV, "").strip()
    if not raw:
        return frozenset({os.geteuid() if own is None else own, 0})
    found = set()
    for part in raw.split(","):
        part = part.strip()
        if not (part.isascii() and part.isdigit()) or int(part) > MAX_UID:
            raise ProxyError("engine uid")
        found.add(int(part))
    return frozenset(found)


_RATE_FORM = re.compile(r"[0-9]+(?:\.[0-9]+)?")


def min_rate(environ=None) -> float:
    """The lowest speed, in tokens a second, the engine is taken to keep:
    the number NGARI_GATEWAY_MIN_TOKENS_PER_SECOND gives, from RATE_LEAST to
    RATE_MOST, or MIN_TOKENS_PER_SECOND when it is unset or empty.
    ProxyError("min rate") for anything else, so that a mistake never gives
    a request more time than the setting says."""
    env = os.environ if environ is None else environ
    raw = env.get(RATE_ENV, "").strip(" \t\r\n")
    if not raw:
        return MIN_TOKENS_PER_SECOND
    if not _RATE_FORM.fullmatch(raw):  # ASCII digits only, no sign, no exponent
        raise ProxyError("min rate")
    try:
        rate = float(raw)
    except ValueError:
        raise ProxyError("min rate") from None
    if not RATE_LEAST <= rate <= RATE_MOST:  # NaN is in neither
        raise ProxyError("min rate")
    return rate


def _hex_address(ip: ipaddress._BaseAddress) -> str:
    """An address as /proc/net/tcp and tcp6 print it: each 32-bit word of it
    in the host's byte order, in capital hex."""
    packed = ip.packed
    return "".join(
        f"{int.from_bytes(packed[i : i + 4], sys.byteorder):08X}"
        for i in range(0, len(packed), 4)
    )


def _read_table(path: str) -> list[str]:
    """The lines of a table of /proc/net, or [] when it is not there. OSError
    for one that cannot be read, and for one that is not a regular file or is
    over MAX_PROC_BYTES."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a file")
        data = bytearray()
        while piece := os.read(fd, 65536):
            data += piece
            if len(data) > MAX_PROC_BYTES:
                raise OSError("too large")
    finally:
        os.close(fd)
    return data.decode("ascii", "replace").splitlines()


def listener_uids(host: str, port: int, proc: str = "/proc/net") -> set[int]:
    """The user ids that own a socket listening where a connection to host
    and port would go: any socket in LISTEN on that port whose address takes
    the connection (the host itself or the unspecified address, in tcp and
    in tcp6). An empty set when nothing listens. OSError when the tables
    cannot be read."""
    ip = ipaddress.ip_address(host)
    if ip.version == 4:
        v4 = {_hex_address(ip), _hex_address(ipaddress.IPv4Address(0))}
        mapped = ipaddress.ip_address("::ffff:" + host)
        v6 = {
            _hex_address(mapped),
            _hex_address(ipaddress.IPv6Address(0)),
            _hex_address(ipaddress.IPv6Address(0xFFFF << 32)),
        }
    else:
        v4 = set()
        v6 = {_hex_address(ip), _hex_address(ipaddress.IPv6Address(0))}
    found: set[int] = set()
    for table, addresses in (("tcp", v4), ("tcp6", v6)):
        for line in _read_table(f"{proc}/{table}"):
            fields = line.split()
            if len(fields) < 8 or fields[3] != "0A":
                continue
            address, _, number = fields[1].rpartition(":")
            if address not in addresses or int(number, 16) != port:
                continue
            found.add(int(fields[7]))
    return found


_HEX = "0123456789abcdefABCDEF"


def _ip_of(hexed: str) -> ipaddress._BaseAddress:
    """The address a /proc/net table prints in hexadecimal: the inverse of
    _hex_address. An IPv4-mapped IPv6 address is the IPv4 address in it."""
    if len(hexed) not in (8, 32) or hexed.strip(_HEX):  # no sign, prefix or separator
        raise ValueError("not an address of /proc/net")
    packed = b"".join(
        int(hexed[i : i + 8], 16).to_bytes(4, sys.byteorder)
        for i in range(0, len(hexed), 8)
    )
    ip = ipaddress.ip_address(packed)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def loopback_listeners(ports, proc: str = "/proc/net") -> set[tuple[int, int]]:
    """(port, user id) of each socket in LISTEN on one of `ports` whose address
    takes a connection to loopback: any address of 127.0.0.0/8, ::1, the
    unspecified addresses, and those of them an IPv6 socket holds mapped. An
    empty set when none. OSError when a table cannot be read, ValueError when
    a line of one is not in the form."""
    found: set[tuple[int, int]] = set()
    for table in ("tcp", "tcp6"):
        for line in _read_table(f"{proc}/{table}"):
            fields = line.split()
            if len(fields) < 8 or fields[3] != "0A":
                continue
            address, _, number = fields[1].rpartition(":")
            port = int(number, 16)
            if port not in ports:
                continue
            ip = _ip_of(address)
            if ip.is_loopback or ip.is_unspecified:
                found.add((port, int(fields[7])))
    return found


def _forms(host: str) -> tuple[set[str], set[str]]:
    """The ways /proc/net writes an IPv4 or IPv6 loopback or client address: in
    tcp and in tcp6 (where a dual-stack socket writes an IPv4 address mapped)."""
    ip = ipaddress.ip_address(host)
    if ip.version == 4:
        return {_hex_address(ip)}, {
            _hex_address(ipaddress.ip_address("::ffff:" + host))
        }
    return set(), {_hex_address(ip)}


def connection_uids(
    host: str, port: int, peer_host: str, peer_port: int, proc: str = "/proc/net"
) -> set[int]:
    """The user ids that own the engine's end of an established connection:
    the socket whose local address is host and port and whose remote address
    is peer_host and peer_port, as /proc/net/tcp and tcp6 list it. Only a
    socket that a process has accepted counts, and it is owned, as /proc
    reports it, by the process that accepted it. A connection no process has
    accepted yet is listed with the inode 0 and the user id of the process that
    made the listening socket, which says nothing of who will accept it, so it
    is left out. An empty set when no such connection is listed. OSError when
    the tables cannot be read."""
    mine = _forms(host)
    theirs = _forms(peer_host)
    found: set[int] = set()
    for table, local, remote in (
        ("tcp", mine[0], theirs[0]),
        ("tcp6", mine[1], theirs[1]),
    ):
        for line in _read_table(f"{proc}/{table}"):
            fields = line.split()
            # Field 9 is the socket's inode, which a connection that no
            # process has accepted yet shows as 0.
            if len(fields) < 10 or fields[3] != "01" or fields[9] == "0":
                continue
            here, _, here_port = fields[1].rpartition(":")
            there, _, there_port = fields[2].rpartition(":")
            if (
                here in local
                and there in remote
                and int(here_port, 16) == port
                and int(there_port, 16) == peer_port
            ):
                found.add(int(fields[7]))
    return found


def _relay_reason(exc: Exception) -> str:
    """Why an exchange with the engine failed, as the engine client says it
    (RELAY_REASONS), or `closed` for any failure it did not name. Read by
    attribute: the kernel's modules can be loaded under two names, and an
    error raised by the other copy of the client is the same error."""
    reason = getattr(exc, "reason", None)
    return reason if reason in RELAY_REASONS else "closed"


def _milliseconds(seconds: float) -> int:
    return int(seconds * 1000)


def _fixed(
    reason: str, message: str | None = None, retry: int | None = None
) -> Response:
    """The reply of a refusal: the status of its reason and fixed words, and
    the seconds to wait when the refusal says so."""
    status, words = REPLIES[reason]
    body = error_body(message if words is None else words)
    return Response(status, body, retry_after=retry)


class _Slot:
    """A place with the engine, held for one request from its admission to
    the end of its exchange, given back once."""

    def __init__(self, proxy: "Proxy", agent: str):
        self._proxy, self._agent = proxy, agent
        self._done = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._done:
                return
            self._done = True
        self._proxy._give_back(self._agent)


class _Opening:
    """The sending of a request to the engine and the wait for the head of its
    reply, on a thread of its own: the request thread watches its peer and its
    deadline meanwhile, and gives up on the thread, which ends when the
    engine answers or its deadline passes. A reply that comes after the
    thread was given up on is closed, and the place it holds is given
    back then."""

    def __init__(self, exchange: "_Exchange"):
        self._exchange = exchange
        self._lock = threading.Lock()
        self.done = threading.Event()
        self.relayed = None
        self.reason = None
        self._abandoned = False
        self.hold = exchange.proxy.engine.new_hold()
        self.thread = threading.Thread(
            target=contextvars.Context().run,
            args=(self._run,),
            name="ngari-gateway-engine",
            daemon=True,
        )

    def _run(self) -> None:
        exchange, proxy = self._exchange, self._exchange.proxy
        relayed = reason = None
        try:
            relayed = proxy.engine.relay(
                exchange.path, exchange.parsed.body,
                accept="text/event-stream" if exchange.parsed.stream else "application/json",
                connect_seconds=proxy.connect_seconds,
                head_seconds=proxy.head_wait(exchange.parsed.stream, exchange.total),
                deadline=exchange.deadline,
                verify=proxy.verify, hold=self.hold,
            )  # fmt: skip
        except Exception as exc:  # noqa: BLE001 - whatever stops the exchange fails it
            reason = _relay_reason(exc)
        with self._lock:
            if not self._abandoned:
                self.relayed, self.reason = relayed, reason
                self.done.set()
                return
        if relayed is not None:
            relayed.close()
        exchange.slot.release()

    def start(self) -> None:
        self.thread.start()

    def abandon(self) -> bool:
        """Give up on the thread. False when the reply had come already: the
        caller then owns it."""
        with self._lock:
            if self.done.is_set():
                return False
            self._abandoned = True
        self.hold.abort()  # the engine's connection ends now, not at its deadline
        return True


class _Watch:
    """A request's look at itself while its reply is read, on a thread of its
    own: it ends the engine's connection (so that a read that waits ends)
    when the peer has gone, when the total deadline has passed and when the
    key does not check any more. `cut` is then the outcome."""

    def __init__(self, exchange: "_Exchange", relayed, gone):
        self._exchange, self._relayed, self._gone = exchange, relayed, gone
        self._stop = threading.Event()
        self.cut: str | None = None
        self.thread = threading.Thread(
            target=contextvars.Context().run,
            args=(self._run,),
            name="ngari-gateway-watch",
            daemon=True,
        )

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.thread.join(5.0)

    def _run(self) -> None:
        exchange = self._exchange
        last = time.monotonic()
        while not self._stop.wait(POLL_SECONDS):
            outcome = exchange.look(self._gone, last)
            last = time.monotonic() if outcome == "checked" else last
            if outcome in CUTS:
                self.cut = outcome
                self._relayed.abort()
                return


class _Stop(Exception):
    """A reply that ends before its end: the outcome of the request, and why
    an engine failed when it did."""

    def __init__(self, outcome: str, reason: str = "-"):
        self.outcome, self.reason = outcome, reason


class _Exchange:
    """One request that is past every check: its place with the engine, its
    start entry written, and what it needs to end: the call entry, written
    once."""

    def __init__(self, proxy, request, caller, parsed, facts, slot, ident, held):
        self.proxy, self.request, self.caller = proxy, request, caller
        self.parsed, self.facts, self.slot, self.id = parsed, facts, slot, ident
        self.held = held  # the reservation the meter made for the request
        self.path = wire.CHAT_PATH if parsed.kind == wire.CHAT else wire.COMPLETION_PATH
        self.tools = wire.Tools(parsed.declared, facts["permissions"]["tools"])
        self.started = time.monotonic()
        self.total = proxy.total_for(parsed.max_tokens)
        self.deadline = self.started + self.total
        self.written = False
        self.sent = 0
        self.prompt = self.output = None
        self._lock = threading.Lock()

    # -- looking at the request while it is under way ---------------------------

    def look(self, gone, last: float) -> str:
        """What a look at the request finds: `client gone`, `timeout`,
        `refused` when the key does not check now (looked at every
        RECHECK_SECONDS since `last`), `checked` when it did, or `ok`."""
        if gone():
            return CLIENT_GONE
        now = time.monotonic()
        if now >= self.deadline:
            return TIMEOUT
        if now - last >= RECHECK_SECONDS:
            if not self.proxy.service.recheck(self.request, self.caller):
                return REFUSED_OUTCOME
            return "checked"
        return "ok"

    # -- ending ---------------------------------------------------------------

    def record_removals(self) -> None:
        for removed in self.tools.removed:
            self.proxy.record(
                TOOL_REMOVED, self.caller, self.facts,
                {"id": self.id, "tool": removed.tool, "reason": removed.reason,
                 "check": removed.check},
            )  # fmt: skip
        self.tools.removed = []

    def settle(self, outcome: str) -> dict:
        """End the request's reservation and give the details of the call
        entry that say what it was charged. A request that finished with the
        engine's counts is charged those (never below what its bytes imply);
        any other is charged the whole reservation."""
        charged = meter_mod.charge_for(
            self.held.tokens,
            outcome == OK_OUTCOME,
            self.prompt,
            self.output,
            len(self.parsed.body),
            self.tools.text_bytes,
        )
        return self.proxy.meter.settle(self.held, charged)

    def settled(self, outcome: str) -> tuple[dict, BaseException | None]:
        """settle(), whatever it does: the details of the call entry and,
        for an error that is not an Exception (an interrupt), the error to
        raise once the entry is written. A settling that fails leaves the
        whole reservation charged, and the entry says so."""
        try:
            return self.settle(outcome), None
        except BaseException as exc:  # noqa: BLE001 - the place and the entry still follow
            # The entry is built first and the line logged last, each guarded:
            # nothing that fails here may keep the entry from being written.
            details: dict = {}
            with contextlib.suppress(Exception):
                details["reserved"] = details["charged"] = self.held.tokens
                details.update(self.proxy.meter.entry_fields())
            with contextlib.suppress(Exception):
                logger.error(
                    "Gateway: a request is not settled (%s)", type(exc).__name__
                )
            return details, None if isinstance(exc, Exception) else exc

    def finish(self, outcome: str, reason: str = "-") -> bool:
        """Write the call entry, once: the outcome, why an engine failed, the
        tokens the engine reported, what the request was charged, the bytes
        sent to the peer and the time. True when it is written (or was). The
        tool calls removed are written first. An entry that cannot be written
        stops the service until the audit log takes one, and the call's id is
        kept for the entry that records the stop."""
        with self._lock:
            if self.written:
                return True
            self.written = True
        # The place is given back once the settling is in the file, so the
        # requests that are settled and not yet in the log are at most those
        # that hold a place.
        settled, interrupt = self.settled(outcome)
        self.slot.release()
        try:
            removed = len(self.tools.removed)
            self.record_removals()
            recorded = self.proxy.record(
                CALL, self.caller, self.facts,
                {"id": self.id, "outcome": outcome, "reason": reason,
                 "stream": self.parsed.stream, "prompt_tokens": self.prompt,
                 "output_tokens": self.output, "bytes_out": self.sent,
                 "tools_removed": removed,
                 "ms": _milliseconds(time.monotonic() - self.started),
                 **settled},
            )  # fmt: skip
        except BaseException as exc:
            if interrupt is None:
                raise
            raise interrupt from exc  # the interrupt is not lost
        if interrupt is not None:
            raise interrupt
        return recorded

    def fail(self, outcome: str, reason: str = "-") -> Response:
        """End a request that has no reply to give yet, with the reply of its
        outcome: the 401 of a key that does not check, or a fixed one."""
        recorded = self.finish(outcome, reason)
        if outcome == REFUSED_OUTCOME:
            return error_response(UNAUTHORIZED)
        if not recorded:
            return _fixed("not recorded")
        status, words = FAILURES.get(outcome, FAILURES[ENGINE_FAILED])
        return Response(status, error_body(words))

    # -- the engine ---------------------------------------------------------------

    def open(self):
        """The engine's reply, its head read, or a Response that ends the
        request. The wait is watched: the peer, the total deadline and the
        key."""
        opening = _Opening(self)
        opening.start()
        gone = self.caller.link.gone
        last = self.started
        while not opening.done.wait(POLL_SECONDS):
            seen = self.look(gone, last)
            if seen == "checked":
                last = time.monotonic()
            elif seen in CUTS and opening.abandon():
                # The opening thread gives the place back when it ends.
                self._finish_after_abandon(seen)
                return self._reply_of(seen)
        if opening.relayed is None:
            if opening.reason == "timeout":
                return self.fail(TIMEOUT)
            if opening.reason in ("owner", "not accepted"):
                # Nothing was sent: the connection was not to an allowed owner,
                # or nothing had accepted it.
                self.proxy.service.note_refusal(
                    self.caller, REFUSALS_BY_RELAY[opening.reason]
                )
            return self.fail(ENGINE_FAILED, opening.reason)
        return opening.relayed

    def _finish_after_abandon(self, outcome: str) -> None:
        """The call entry of a request given up on while its engine had not
        answered: the place is held until the engine's thread ends. An
        interrupt (not an Exception) in the settling is raised once the entry
        is written, and reaches the handler, which gives back the request's
        own place while the engine's thread may still hold its own: for a
        moment the proxy can hold one request more than its places."""
        with self._lock:
            if self.written:
                return
            self.written = True
        settled, interrupt = self.settled(outcome)
        try:
            self.proxy.record(
                CALL, self.caller, self.facts,
                {"id": self.id, "outcome": outcome, "reason": "-",
                 "stream": self.parsed.stream, "prompt_tokens": None,
                 "output_tokens": None, "bytes_out": 0, "tools_removed": 0,
                 "ms": _milliseconds(time.monotonic() - self.started),
                 **settled},
            )  # fmt: skip
        except BaseException as exc:
            if interrupt is None:
                raise
            raise interrupt from exc  # the interrupt is not lost
        if interrupt is not None:
            raise interrupt

    @staticmethod
    def _reply_of(outcome: str) -> Response:
        """The reply to a request given up on: the 401 of a key that does not
        check, the 504 of a deadline, else the 502 (a peer that is gone is
        sent it and does not read it)."""
        if outcome == REFUSED_OUTCOME:
            return error_response(UNAUTHORIZED)
        status, words = FAILURES[TIMEOUT if outcome == TIMEOUT else ENGINE_FAILED]
        return Response(status, error_body(words))

    def head_problem(self, relayed) -> str | None:
        """Why the head of an engine's reply is not one the gateway relays:
        `status` for anything but 200, `content type` for the wrong kind of
        body; None when it is."""
        if relayed.status != 200:
            return "status"
        media = relayed.content_type.split(";", 1)[0].strip().lower()
        wanted = "text/event-stream" if self.parsed.stream else "application/json"
        return None if media == wanted else "content type"

    def run(self):
        """The reply to the request: a Response, or a Stream."""
        outcome = self.open()
        if isinstance(outcome, Response):
            return outcome
        relayed = outcome
        problem = self.head_problem(relayed)
        if problem is not None:
            relayed.close()
            return self.fail(ENGINE_FAILED, problem)
        if self.parsed.stream:
            return self.stream(relayed)
        return self.whole(relayed)

    def _piece(self, relayed, wait: float) -> bytes:
        """The next piece of the engine's reply, within `wait` seconds and the
        time the request has left; b"" at the end of the reply. _Stop when it does not come: a read that is late is a deadline,
        and a read that fails is an engine that closed."""
        left = self.deadline - time.monotonic()  # read() waits at least a moment
        try:
            return relayed.read(min(wait, left))
        except Exception as exc:  # noqa: BLE001 - a read that fails ends the reply
            if _relay_reason(exc) == "timeout":
                raise _Stop(TIMEOUT) from None
            raise _Stop(ENGINE_FAILED, "closed") from None

    # -- a reply that does not stream ----------------------------------------------

    def whole(self, relayed) -> Response:
        watch = _Watch(self, relayed, self.caller.link.gone)
        watch.start()
        body, size, stopped = [], 0, None
        try:
            while piece := self._piece(relayed, self.proxy.idle_seconds):
                size += len(piece)
                if size > self.proxy.max_reply:
                    raise _Stop(ENGINE_FAILED, "oversized")
                body.append(piece)
        except _Stop as stop:
            stopped = stop
        finally:
            watch.stop()
            relayed.close()
        if watch.cut is not None:
            return self.fail(watch.cut)
        if stopped is not None:
            return self.fail(stopped.outcome, stopped.reason)
        try:
            reply, self.prompt, self.output = wire.read_reply(
                self.parsed.kind, b"".join(body), self.tools
            )
        except wire.Malformed:
            return self.fail(ENGINE_FAILED, "malformed")
        if not self.proxy.service.recheck(self.request, self.caller):
            return self.fail(REFUSED_OUTCOME)
        self.sent = len(reply)
        if not self.finish(OK_OUTCOME):
            return _fixed("not recorded")
        return Response(OK, reply)

    # -- a reply that streams -------------------------------------------------------

    def stream(self, relayed) -> Stream:
        def pump(sink):
            try:
                return self.relay_stream(relayed, sink)
            except BaseException:
                # What ended the stream is not known: the entry says the
                # request failed, and the service cuts the stream.
                self.finish(ENGINE_FAILED, "error")
                raise

        def close() -> None:
            relayed.close()
            self.finish(CLIENT_GONE)  # a stream that never ran: the peer was gone

        return Stream(OK, "text/event-stream", pump, close)

    def _events(self, piece: bytes, parser, filtered, send) -> bool | None:
        """Read the events a piece of the engine's stream completes and send
        what may be relayed. True once [DONE] is read after a finished choice
        (what follows it is not read), else None. _Stop when the engine's bytes are not in
        the form, or when the peer cannot take an event."""
        try:
            for payload in parser.feed(piece) if piece else parser.finish():
                data = wire.read_chunk(payload)
                if data is wire.DONE:
                    if not filtered.finished:
                        raise wire.Malformed("unfinished")
                    return True
                for out in filtered.feed(data):
                    if not send(wire.sse_event(out)):
                        raise _Stop(CLIENT_GONE)
        except wire.Malformed as exc:
            reason = "oversized" if exc.reason == "oversized" else "malformed"
            raise _Stop(ENGINE_FAILED, reason) from None

    def relay_stream(self, relayed, sink) -> bool | None:
        """Read the engine's stream and write what may be relayed to sink,
        until the stream ends, fails, or the peer, the deadline or the key
        ends it. Ends with the call entry, and, for a stream that failed
        after it began, an error event. False when the entry could not be
        written (None otherwise): the stream then ends with the `unavailable` event and not in
        order, so that the end of a stream is never the end of an unrecorded
        request."""
        proxy = self.proxy
        watch = _Watch(self, relayed, sink.gone)
        watch.start()
        parser = wire.SseParser(proxy.max_line)
        filtered = wire.StreamFilter(
            self.parsed.kind, self.tools, self.parsed.want_usage
        )

        def emit(data: bytes) -> bool:
            written = sink.write(data)
            if written:
                self.sent += len(data)
            return written

        def send(data: bytes) -> bool:
            # What the engine had already sent when the stream was cut is not
            # relayed.
            return watch.cut is None and emit(data)

        total, stopped, wait = 0, None, proxy.first_seconds
        try:
            while True:
                piece = self._piece(relayed, wait)
                wait = (
                    proxy.idle_seconds
                )  # the first piece is the only one to wait long for
                total += len(piece)
                if total > proxy.max_stream:
                    raise _Stop(ENGINE_FAILED, "oversized")
                if self._events(piece, parser, filtered, send):
                    break
                if not piece:
                    raise _Stop(
                        ENGINE_FAILED, "closed"
                    )  # the body ended with no [DONE]
        except _Stop as stop:
            stopped = stop
        finally:
            watch.stop()
        outcome, reason = OK_OUTCOME, "-"
        if stopped is not None:
            outcome, reason = stopped.outcome, stopped.reason
        if watch.cut is not None and stopped is not None:
            outcome, reason = watch.cut, "-"
        self.prompt, self.output = filtered.prompt, filtered.output
        # The entry is written before the last piece, so a peer that has seen
        # the end of the stream finds the request recorded.
        if not self.finish(outcome, reason):
            emit(wire.error_event(UNAVAILABLE_EVENT))
            return False
        if outcome == OK_OUTCOME:
            emit(wire.sse_event(wire.DONE))
        elif outcome in FAILURES:
            emit(wire.error_event(FAILURES[outcome][1]))
        elif outcome == REFUSED_OUTCOME:
            emit(wire.error_event(REFUSED_EVENT))


class Proxy:
    """The handler that serves the two routes. Building it makes it the
    handler of `service`, a GatewayService that has not started.

    `engine` is the RelayEngine every request goes to. `model_files` maps a
    model name to the file an engine serves it from, for the engines that
    report no digest (llama.cpp, vLLM); Ollama's digest and size come from
    the engine's own model list. `engine_uids` are the users that may own the
    engine's port (owner_uids() reads NGARI_ENGINE_UID). `meter` counts what
    the agents send and holds them to their budgets and rates; the default
    is the Meter of the service's store (ProxyError("meter") when its file
    or the audit log cannot be used). The deadlines and limits are the
    module's values, which a test may shorten."""

    def __init__(
        self,
        service,
        engine: RelayEngine,
        *,
        model_files: dict | None = None,
        engine_uids: frozenset[int] | None = None,
        per_agent: int = PER_AGENT,
        total: int = TOTAL,
        connect_seconds: float = CONNECT_SECONDS,
        head_seconds: float = HEAD_SECONDS,
        first_seconds: float = FIRST_SECONDS,
        idle_seconds: float = IDLE_SECONDS,
        min_tokens_per_second: float | None = None,
        load_allowance: float = LOAD_ALLOWANCE,
        total_floor: float = TOTAL_FLOOR,
        total_ceiling: float = TOTAL_CEILING,
        list_seconds: float = LIST_SECONDS,
        meter: meter_mod.Meter | None = None,
        max_reply: int = MAX_REPLY_BYTES,
        max_stream: int = MAX_STREAM_BYTES,
        max_line: int = MAX_LINE_BYTES,
        proc: str = "/proc/net",
        environ=None,
    ):
        # The kernel's modules are imported under two names, so the class of
        # an engine built by an application may not be this module's: what
        # matters is that it is a RelayEngine, which refuses any address but
        # loopback.
        if type(engine).__name__ != "RelayEngine":
            raise TypeError("the engine is a RelayEngine")
        self.service, self.engine = service, engine
        self.model_files = {
            name: Path(path) for name, path in (model_files or {}).items()
        }
        self.engine_uids = (
            owner_uids(environ) if engine_uids is None else frozenset(engine_uids)
        )
        self.per_agent, self.total = per_agent, total
        self.connect_seconds, self.head_seconds = connect_seconds, head_seconds
        self.first_seconds, self.idle_seconds = first_seconds, idle_seconds
        self.min_rate = (
            min_rate(environ)
            if min_tokens_per_second is None
            else float(min_tokens_per_second)
        )
        self.load_allowance = load_allowance
        self.total_floor, self.total_ceiling = total_floor, total_ceiling
        self.list_seconds = list_seconds
        self.max_reply, self.max_stream, self.max_line = max_reply, max_stream, max_line
        self.proc = proc
        self._lock = threading.Lock()
        self._held = 0
        self._by_agent: dict[str, int] = {}
        self._hashing: dict[Path, threading.Lock] = {}
        self._owns_meter = meter is None
        try:
            self.meter = meter if meter is not None else meter_mod.Meter(service.store)
        except Exception as exc:
            if type(exc).__name__ != "MeterError":
                raise
            logger.error("Gateway: no meter can be built (%s)", exc.reason)
            raise ProxyError("meter") from None
        try:
            if self.meter.replayed is not None and not service.record(
                REBUILT, "gateway",
                {"reason": self.meter.replayed, **self.meter.entry_fields()},
            ):  # fmt: skip
                raise ProxyError("not recorded")
            if self.meter.replayed is not None:
                self.meter.recorded()
            service.set_handler(self.handle)
            on_stop = getattr(service, "on_stop", None)
            if on_stop is not None:
                on_stop(self.close)
        except BaseException:
            self.close()  # a proxy that is not built holds nothing
            raise

    def close(self) -> None:
        """Let go of the meter's lock on the store, when this proxy built the
        meter: a meter the caller gave is the caller's to close. The service
        calls it when it stops. Nothing is counted after it."""
        if self._owns_meter:
            self.meter.close()

    def head_wait(self, stream: bool, total: float) -> float:
        """The time the engine has for the head of its reply: for a stream
        the head time and the first-piece time together (the head of some
        engines comes with the first piece), for a reply that does not stream
        the whole total, and no more than the total."""
        wanted = self.head_seconds + self.first_seconds if stream else total
        return min(total, wanted)

    def total_for(self, max_tokens: int) -> float:
        """The time a request that may ask for max_tokens output tokens may
        last: those at the lowest speed the engine is taken to keep, and the
        allowance for loading, held between the floor and the ceiling."""
        wanted = max_tokens / self.min_rate + self.load_allowance
        return min(self.total_ceiling, max(self.total_floor, wanted))

    # -- counting -----------------------------------------------------------------

    def _admit(self, agent: str, cap: int) -> _Slot | None:
        with self._lock:
            if self._held >= self.total or self._by_agent.get(agent, 0) >= cap:
                return None
            self._held += 1
            self._by_agent[agent] = self._by_agent.get(agent, 0) + 1
        return _Slot(self, agent)

    def _give_back(self, agent: str) -> None:
        with self._lock:
            self._held -= 1
            if self._by_agent[agent] <= 1:
                del self._by_agent[agent]
            else:
                self._by_agent[agent] -= 1

    def held(self, agent: str | None = None) -> int:
        """Requests with the engine now, in all or for one agent."""
        with self._lock:
            return self._held if agent is None else self._by_agent.get(agent, 0)

    # -- the audit log ------------------------------------------------------------

    def record(
        self, action: str, caller, facts: dict, details: dict, opens: bool = False
    ) -> bool:
        """Write one entry as the caller's agent, with its key, uid and pid for
        a start entry; False when it is not written. An entry that fails stops
        the service until the audit log takes one, and `opens` marks the entry
        that begins a request, which is not written while it is stopped."""
        who = {"sponsor": facts["sponsor"], "manifest": facts["sha256"]}
        return self.service.record(
            action,
            caller.agent,
            details,
            actor=caller.agent,
            who=who,
            opens=opens,
        )

    # -- the request -----------------------------------------------------------------

    def _refuse(
        self, caller, reason: str, message: str | None = None, retry: int | None = None
    ) -> Response:
        self.service.note_refusal(caller, reason)
        return _fixed(reason, message, retry)

    def handle(self, request: Request, body: bytes, caller) -> Response | Stream:
        """The reply to a request whose key passed at the head of the
        request. Never raises for anything a request or an engine does."""
        try:
            return self._handle(request, body, caller)
        except _Refused as exc:
            if exc.reply is not None:
                self.service.note_refusal(caller, exc.reason)
                return exc.reply
            return self._refuse(caller, exc.reason, retry=exc.retry)

    def _route(self, request: Request) -> str:
        """The kind of request, or the reason it is refused. A path is a route
        only as sent: no decoding, no collapsing of `//`, no trailing slash,
        no case folding, and no query on a route that takes none."""
        if request.path in wire.ROUTES:
            if request.method != "POST":
                raise _Refused("bad method")
            if request.target != request.path:
                raise _Refused("not found")
            return wire.ROUTES[request.path]
        if request.path == MODELS_PATH:
            raise _Refused("bad method")  # a GET is the service's, not ours
        raise _Refused("not found")

    def _manifest(self, caller) -> dict:
        """The agent's manifest facts as they check now. _Refused with the
        401 reply, counted under the reason, when they do not, or when the
        manifest is not the one the key was minted for."""
        try:
            facts = check_agent(self.service.store, caller.agent)
        except ManifestError as exc:
            raise _Refused(
                _MANIFEST_REASONS.get(exc.reason, "not sponsored"),
                error_response(UNAUTHORIZED),
            ) from None
        except Exception:  # noqa: BLE001 - whatever stops the check refuses
            raise _Refused("not sponsored", error_response(UNAUTHORIZED)) from None
        if facts["sha256"] != caller.manifest_sha256:
            raise _Refused("superseded", error_response(UNAUTHORIZED))
        return facts

    def _grant(self, caller, model: str) -> dict:
        """The limits the manifest gives the agent for model, or _Refused."""
        try:
            return model_grant(self.service.store, caller.agent, model)
        except ManifestError as exc:
            if exc.reason in ("model not listed", "no models"):
                raise _Refused("model not listed") from None
            raise _Refused(
                _MANIFEST_REASONS.get(exc.reason, "not sponsored"),
                error_response(UNAUTHORIZED),
            ) from None

    def _signed(self, model: str) -> dict:
        """The signed entry for model, or _Refused: with signing not
        configured nothing passes."""
        policy: ModelPolicy = self.service.models
        try:
            enforced = policy.enforced()
        except Exception:  # noqa: BLE001 - whatever stops the check says no
            raise _Refused("model refused") from None
        if not enforced:
            raise _Refused("signing off")
        try:
            return policy.entry(model)
        except Exception:  # noqa: BLE001 - whatever stops the check says no
            raise _Refused("model refused") from None

    def verify(self, sock) -> None:
        """Refuse, by raising, a connection to the engine whose far end is not
        owned by an allowed user. Called with the connected socket before any
        byte is sent on it. The owner is read from the tables of /proc/net for
        the connection itself (connection_uids), looked for a moment since the
        far end is listed once the handshake is done; a connection that is not
        listed, or not accepted, within the wait (the engine is busy or is not
        listening for this connection) is refused as `not accepted`; a table
        that cannot be read and an owner not allowed are refused as `owner`.
        An engine that accepts and hands the connection to another user is
        checked as the process that accepted it at the time."""
        mine = sock.getsockname()
        owners: set[int] = set()
        for _ in range(VERIFY_TRIES):
            owners = connection_uids(
                self.engine.host, self.engine.port, mine[0], mine[1], self.proc
            )
            if owners:
                break
            time.sleep(VERIFY_WAIT)
        if not owners:
            raise _Unverified("not accepted")
        if not owners <= self.engine_uids:
            raise _Unverified("owner")

    def _hash_lock(self, path: Path) -> threading.Lock:
        with self._lock:
            return self._hashing.setdefault(path, threading.Lock())

    def _evidence(self, model: str) -> tuple[str, int]:
        """The digest and size of model as far as the kernel can learn them:
        what Ollama reports in its model list, or the hash of the file
        registered for the model on another engine. ModelRefused when there
        is neither."""
        policy: ModelPolicy = self.service.models
        if self.engine.kind.value == InferenceEngine.OLLAMA.value:
            return self._ollama_evidence(model)
        path = self.model_files.get(model)
        if path is None:
            raise ModelRefused("no file is registered for the model", "unverifiable")
        # A file is read whole once, while it settles, and one request at a
        # time reads it: the others wait and then find the hash kept.
        with self._hash_lock(path):
            return policy.hash_file(path)

    def _ollama_evidence(self, model: str) -> tuple[str, int]:
        """The digest and size Ollama's model list gives for model. A list
        that does not come, comes with another status, is over the size limit
        or is not in the form proves nothing about the model and is refused
        as `engine list failed`; a list in the form that lacks the model, or
        whose entry has no digest and size, is ModelRefused."""
        try:
            listing = self.engine.listing(
                "/api/tags", seconds=self.list_seconds, verify=self.verify
            )
        except Exception as exc:  # noqa: BLE001 - no listing is no evidence
            if _relay_reason(exc) in REFUSALS_BY_RELAY:
                raise _Refused(REFUSALS_BY_RELAY[_relay_reason(exc)]) from None
            raise _Refused("engine list failed") from None
        try:
            data = json.loads(listing) if listing is not None else None
        except (ValueError, RecursionError):
            data = None
        entries = data.get("models") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise _Refused("engine list failed")
        wanted = _ollama_name(model)
        for item in entries:
            if isinstance(item, dict) and item.get("name") == wanted:
                digest, size = item.get("digest"), item.get("size")
                if isinstance(digest, str) and type(size) is int:
                    return digest.removeprefix("sha256:").lower(), size
        raise ModelRefused("the engine does not report the model", "unverifiable")

    def _check_owner(self) -> None:
        """_Refused unless every socket that listens where the engine is has
        an allowed owner, and one does."""
        try:
            owners = listener_uids(self.engine.host, self.engine.port, self.proc)
        except (OSError, ValueError):
            raise _Refused("engine owner") from None
        if not owners:
            raise _Refused("engine down")
        if not owners <= self.engine_uids:
            raise _Refused("engine owner")

    def _handle(self, request: Request, body: bytes, caller) -> Response | Stream:
        kind = self._route(request)
        if not self.service.recheck(request, caller):
            return error_response(UNAUTHORIZED)
        facts = self._manifest(caller)
        if not _JSON_TYPE.fullmatch(request.headers.get("content-type", "")):
            self.service.note_refusal(caller, "invalid request")
            return Response(UNSUPPORTED_MEDIA, error_body("unsupported media type"))
        grant: dict = {}

        def limit_for(model: str) -> int:
            grant.update(self._grant(caller, model))
            return self._limit(grant, "max_tokens", DEFAULT_MAX_TOKENS)

        try:
            parsed = wire.parse_request(kind, body, limit_for=limit_for)
        except wire.Invalid as exc:
            return self._refuse(caller, "invalid request", exc.message)
        listed = set(facts["permissions"]["tools"])
        if not set(parsed.declared) <= listed:
            raise _Refused("tool not listed")
        entry = self._signed(parsed.model)
        self._check_owner()
        cap = self._concurrent(grant)
        # The rate and the budget turn a request away before a place is held
        # and before the engine is asked anything.
        wanted = meter_mod.reserve_tokens(
            parsed.max_tokens, len(parsed.body), parsed.messages
        )
        self._metered(self.meter.check, caller.agent, parsed.model, grant, wanted)
        slot = self._admit(caller.agent, min(cap, self.total))
        if slot is None:
            raise _Refused("no place")
        exchange, recorded = None, False
        try:
            try:
                digest, size = self._evidence(parsed.model)
                ModelPolicy.compare(entry, digest, size)
            except ModelRefused:
                raise _Refused("model refused") from None
            ident = meter_mod.new_token()
            held, counted = self._metered(
                self.meter.reserve, caller.agent, parsed.model, grant, wanted
            )
            exchange = _Exchange(
                self, request, caller, parsed, facts, slot, ident, held
            )
            written = self.record(
                REQUEST, caller, facts,
                {"id": ident, "key": caller.key, "uid": caller.uid,
                 "pid": caller.pid, "model": parsed.model,
                 "engine": self.engine.kind.value, "stream": parsed.stream,
                 "max_tokens": parsed.max_tokens, "bytes_in": len(body),
                 **counted},
                opens=True,
            )  # fmt: skip
            if not written:
                self.meter.release(held)  # nothing has gone to the engine
                raise _Refused("not recorded")
            recorded = True
            return exchange.run()
        except BaseException:
            # An exchange that ended gave its place back already: this is for
            # a request that stopped before one began, or failed unforeseen.
            if recorded:
                exchange.finish(ENGINE_FAILED, "error")
            slot.release()
            raise

    @staticmethod
    def _metered(operation, *args):
        """The result of a meter operation, or _Refused with the meter's
        reason (`rate`, `budget` or `meter failed`) and the seconds to wait."""
        try:
            return operation(*args)
        except Exception as exc:
            # Matched by name: the kernel's modules can be loaded under two
            # names, and a meter built by the other copy raises its own class.
            if type(exc).__name__ != "Refused":
                raise
            raise _Refused(exc.reason, retry=exc.retry_after) from None

    def _concurrent(self, grant: dict) -> int:
        """The requests an agent may have with the engine at once: the
        manifest's limit for the agent, or the smaller of that and the
        model's. A manifest that sets the limit only for a model gives the
        agent no more than the proxy's own cap: raising it is the agent's own
        limit."""
        agent = grant.get("agent", {}).get("concurrent")
        model = grant.get("model", {}).get("concurrent")
        if agent is None:
            return self.per_agent if model is None else min(model, self.per_agent)
        return agent if model is None else min(agent, model)

    @staticmethod
    def _limit(grant: dict, key: str, default: int) -> int:
        """The smaller of the agent's limit and the model's, or default when
        neither is set."""
        values = [
            part[key]
            for part in (grant.get("agent", {}), grant.get("model", {}))
            if key in part
        ]
        return min(values) if values else default
