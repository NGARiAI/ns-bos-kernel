"""A client of the local AI gateway for code that runs in the sandbox
(docs/GATEWAY.md, Starting the gateway).

The sandbox gives a run one open descriptor that is its connection to the
gateway, and two environment variables: NGARI_GATEWAY_FD, the descriptor's
number, and NGARI_GATEWAY_KEY, the key of this run. The file is bound into the
run as `ngari_gateway`:

    import ngari_gateway
    reply = ngari_gateway.chat("llama3.1:8b", [{"role": "user", "content": "hi"}])
    for piece in ngari_gateway.chat("llama3.1:8b", messages, stream=True):
        ...

The client speaks HTTP/1.1 over that descriptor with os.read and os.write, so
it works at every seccomp level, `strict` included: it opens no socket and
imports no module that does. It sends one request at a time and reads its
reply within a deadline and a size limit. It uses the standard library only,
and never prints or returns the key.
"""

import json
import os
import select
import time

FD_ENV = "NGARI_GATEWAY_FD"
KEY_ENV = "NGARI_GATEWAY_KEY"
CHAT_PATH = "/v1/chat/completions"
COMPLETIONS_PATH = "/v1/completions"
MODELS_PATH = "/v1/models"

# Seconds a call may take, from the request to the end of the reply.
DEFAULT_SECONDS = 3600.0
# What the client reads or sends at most; the gateway's own limits are the
# same or smaller.
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_HEAD_BYTES = 16 * 1024
MAX_REPLY_BYTES = 9 * 1024 * 1024
MAX_STREAM_BYTES = 33 * 1024 * 1024
MAX_EVENT_BYTES = 512 * 1024
MAX_LINE_BYTES = 64
READ_BYTES = 65536
WRITE_BYTES = 65536
# What a chunk size is made of: hexadecimal digits only, with no sign, space,
# separator or prefix.
HEX_DIGITS = b"0123456789abcdefABCDEF"

# The words of GatewayError.reason.
NO_GATEWAY = "no gateway"
TOO_LARGE = "request too large"
CLOSED = "closed"
TIMEOUT = "timeout"
BAD_REPLY = "bad reply"
BUSY = "busy"
BROKEN = "broken"
STATUS = "status"
STREAM = "stream"


class GatewayError(Exception):
    """A call that did not give a reply. `reason` is one of the words above;
    `status` is the HTTP status when the gateway answered with one, and
    `message` the fixed words of its error body when it had one. Nothing of a
    request or a key is in it."""

    def __init__(self, reason: str, status: int | None = None, message=None):
        super().__init__(reason if status is None else f"{reason} {status}")
        self.reason, self.status, self.message = reason, status, message


def _message(body: bytes) -> str | None:
    """The `error.message` of an error body when it is short printable text."""
    try:
        found = json.loads(body)["error"]["message"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if isinstance(found, str) and 0 < len(found) <= 100 and found.isprintable():
        return found
    return None


class Client:
    """The connection of a run to the gateway. A client made with no
    arguments reads the descriptor and the key from the environment
    (GatewayError `no gateway` when they are not there). One request is under
    way at a time; a stream is read to its end before the next request, or
    the connection is closed to anything more (`broken`)."""

    def __init__(self, fd: int | None = None, key: str | None = None):
        if fd is None or key is None:
            digits = os.environ.get(FD_ENV, "")
            key = os.environ.get(KEY_ENV, "")
            if not (digits.isascii() and digits.isdigit() and key):
                raise GatewayError(NO_GATEWAY)
            fd = int(digits)
        self._fd, self._key = fd, key
        self._busy = False
        self._broken = False

    def __repr__(self) -> str:
        return f"Client(fd={self._fd})"

    # -- the descriptor ---------------------------------------------------------

    def _fail(self, reason: str, status=None, message=None) -> GatewayError:
        """The connection holds a reply that was not read to its end or a
        request that was not sent whole: it is of no more use."""
        self._broken = True
        return GatewayError(reason, status, message)

    def _write(self, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        while view:
            left = deadline - time.monotonic()
            if left <= 0:
                raise self._fail(TIMEOUT)
            try:
                if not select.select([], [self._fd], [], left)[1]:
                    continue
                sent = os.write(self._fd, view[:WRITE_BYTES])
            except OSError:
                raise self._fail(CLOSED) from None
            view = view[sent:]

    def _read(self, deadline: float) -> bytes:
        """Up to READ_BYTES from the gateway; GatewayError when it closes or
        the deadline passes."""
        left = deadline - time.monotonic()
        if left <= 0:
            raise self._fail(TIMEOUT)
        try:
            if not select.select([self._fd], [], [], left)[0]:
                raise self._fail(TIMEOUT)
            data = os.read(self._fd, READ_BYTES)
        except OSError:
            raise self._fail(CLOSED) from None
        if not data:
            raise self._fail(CLOSED)
        return data

    # -- one request ------------------------------------------------------------

    def _begin(self, method: str, path: str, body: bytes, accept: str, seconds):
        """Send a request and read the head of its reply: (status, headers,
        the bytes of the body that came with the head, the deadline)."""
        if self._broken:
            raise GatewayError(BROKEN)
        if self._busy:
            raise GatewayError(BUSY)
        if len(body) > MAX_REQUEST_BYTES:
            raise GatewayError(TOO_LARGE)
        deadline = time.monotonic() + float(seconds)
        self._busy = True
        lines = [
            f"{method} {path} HTTP/1.1",
            "Host: gateway",
            f"Authorization: Bearer {self._key}",
            f"Accept: {accept}",
        ]
        if method == "POST":
            lines += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        self._write(("\r\n".join(lines) + "\r\n\r\n").encode() + body, deadline)
        received = b""
        while b"\r\n\r\n" not in received:
            if len(received) > MAX_HEAD_BYTES:
                raise self._fail(BAD_REPLY)
            received += self._read(deadline)
        head, _, rest = received.partition(b"\r\n\r\n")
        try:
            status_line, *header_lines = head.decode("ascii").split("\r\n")
            _version, code, *_text = status_line.split(" ")
            status = int(code)
            headers = {}
            for line in header_lines:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
        except (UnicodeDecodeError, ValueError):
            raise self._fail(BAD_REPLY) from None
        return status, headers, rest, deadline

    def _pieces(self, headers: dict, rest: bytes, deadline: float, limit: int):
        """The body of a reply in pieces, as the head says it is framed
        (Content-Length or chunked), ending when it is whole. The connection
        is idle again once the last piece has been taken."""
        total = 0
        if headers.get("transfer-encoding", "").lower() == "chunked":
            buffer = rest
            while True:
                while b"\r\n" not in buffer:
                    if len(buffer) > MAX_LINE_BYTES:
                        raise self._fail(BAD_REPLY)
                    buffer += self._read(deadline)
                line, _, buffer = buffer.partition(b"\r\n")
                size_text = line.split(b";", 1)[0]
                if not size_text or size_text.strip(HEX_DIGITS):
                    raise self._fail(BAD_REPLY)
                size = int(size_text, 16)
                if size == 0:
                    while b"\r\n" not in buffer:
                        if len(buffer) > MAX_LINE_BYTES:
                            raise self._fail(BAD_REPLY)
                        buffer += self._read(deadline)
                    if buffer.partition(b"\r\n")[2] or not buffer.startswith(b"\r\n"):
                        raise self._fail(BAD_REPLY)
                    self._busy = False
                    return
                total += size
                if total > limit:
                    raise self._fail(BAD_REPLY)
                while len(buffer) < size + 2:
                    buffer += self._read(deadline)
                if buffer[size : size + 2] != b"\r\n":
                    raise self._fail(BAD_REPLY)
                piece, buffer = buffer[:size], buffer[size + 2 :]
                yield piece
        digits = headers.get("content-length", "")
        if not digits.isdigit():  # the head is ASCII: no other digits come
            raise self._fail(BAD_REPLY)
        length = int(digits)
        if length > limit:
            raise self._fail(BAD_REPLY)
        body = rest
        while len(body) < length:
            body += self._read(deadline)
        if len(body) > length:
            raise self._fail(BAD_REPLY)
        self._busy = False
        yield body

    def _whole(self, method, path, body, seconds):
        """The reply to a request that does not stream: its body, when its
        status is 200, else GatewayError with the status."""
        status, headers, rest, deadline = self._begin(
            method, path, body, "application/json", seconds
        )
        data = b"".join(self._pieces(headers, rest, deadline, MAX_REPLY_BYTES))
        if status != 200:
            raise GatewayError(STATUS, status, _message(data))
        return data

    @staticmethod
    def _json(data: bytes):
        try:
            return json.loads(data)
        except (ValueError, RecursionError):
            raise GatewayError(BAD_REPLY) from None

    def _call(self, path: str, request: dict, seconds):
        body = json.dumps(request, separators=(",", ":")).encode()
        if request.get("stream") is True:
            return self._stream(path, body, seconds)
        return self._json(self._whole("POST", path, body, seconds))

    def _stream(self, path: str, body: bytes, seconds):
        status, headers, rest, deadline = self._begin(
            "POST", path, body, "text/event-stream", seconds
        )
        if status != 200:
            data = b"".join(self._pieces(headers, rest, deadline, MAX_REPLY_BYTES))
            raise GatewayError(STATUS, status, _message(data))
        return Events(self, self._events(headers, rest, deadline))

    def _events(self, headers, rest, deadline):
        """The events of a stream, each parsed, until `[DONE]`."""
        text = b""
        done = False
        for piece in self._pieces(headers, rest, deadline, MAX_STREAM_BYTES):
            text += piece
            while b"\n\n" in text:
                event, _, text = text.partition(b"\n\n")
                if len(event) > MAX_EVENT_BYTES:
                    raise self._fail(BAD_REPLY)
                for line in event.decode("utf-8", "replace").split("\n"):
                    if not line.startswith("data: "):
                        continue
                    payload = line[6:]
                    if payload == "[DONE]":
                        done = True
                        continue
                    try:
                        found = json.loads(payload)
                    except (ValueError, RecursionError):
                        raise self._fail(BAD_REPLY) from None
                    if isinstance(found, dict) and "error" in found:
                        message = found["error"]
                        message = (
                            message.get("message")
                            if isinstance(message, dict)
                            else None
                        )
                        raise self._fail(
                            STREAM,
                            message=message if isinstance(message, str) else None,
                        )
                    yield found
            if len(text) > MAX_EVENT_BYTES:
                raise self._fail(BAD_REPLY)
        if not done:
            raise self._fail(STREAM)

    # -- the calls --------------------------------------------------------------

    def models(self, *, timeout: float = DEFAULT_SECONDS) -> list[str]:
        """The names of the models this run's agent may use."""
        found = self._json(self._whole("GET", MODELS_PATH, b"", timeout))
        try:
            return [item["id"] for item in found["data"]]
        except (KeyError, TypeError):
            raise GatewayError(BAD_REPLY) from None

    def chat(
        self, model: str, messages: list, *, timeout: float = DEFAULT_SECONDS, **options
    ):
        """A chat completion: the parsed reply, or with stream=True an
        iterator of the parsed chunks, which is read to its end before the
        next call. GatewayError for anything that is not a 200 reply. The
        options are the fields the gateway takes (docs/GATEWAY.md, The
        request)."""
        return self._call(
            CHAT_PATH, {"model": model, "messages": messages, **options}, timeout
        )

    def complete(
        self, model: str, prompt: str, *, timeout: float = DEFAULT_SECONDS, **options
    ):
        """A text completion, as chat is a chat completion."""
        return self._call(
            COMPLETIONS_PATH, {"model": model, "prompt": prompt, **options}, timeout
        )


class Events:
    """The iterator of a stream. It ends after the last chunk. One that is
    closed before its end, or dropped, leaves the connection of the run
    broken: the rest of the reply is not read."""

    def __init__(self, client: Client, events):
        self._client, self._events = client, events

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._events)

    def close(self) -> None:
        self._events.close()
        if self._client._busy:
            self._client._fail(BROKEN)


_default = None


def connection() -> Client:
    """The client of this run's own descriptor, made once."""
    global _default
    if _default is None:
        _default = Client()
    return _default


def models(**options) -> list[str]:
    return connection().models(**options)


def chat(model: str, messages: list, **options):
    return connection().chat(model, messages, **options)


def complete(model: str, prompt: str, **options):
    return connection().complete(model, prompt, **options)
