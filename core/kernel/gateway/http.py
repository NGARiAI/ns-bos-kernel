"""The HTTP/1.1 the gateway speaks (docs/GATEWAY.md): a request parser with
hard limits and the replies the gateway sends.

This module touches no socket. A connection carries one request: the parser
takes the head (the request line and the headers) as bytes, refuses anything
that is not plain ASCII in the form below, and the gateway answers with
`Connection: close`. Chunked request bodies, obsolete line folding, a header
named twice, a request with no Host header and any version but HTTP/1.1 are
refused. Every error reply has a fixed body that holds nothing from the
request.
"""

import json
import re
from dataclasses import dataclass

MAX_HEAD_BYTES = 16 * 1024  # the request line and the headers
MAX_HEADERS = 64
MAX_TARGET_BYTES = 2048
MAX_VALUE_BYTES = 4096  # one header value
MAX_BODY_BYTES = 4 * 1024 * 1024
HEAD_END = b"\r\n\r\n"
MAX_RETRY = 86400  # the most seconds a Retry-After header may name

OK, BAD_REQUEST, UNAUTHORIZED, FORBIDDEN = 200, 400, 401, 403
NOT_FOUND, METHOD_NOT_ALLOWED, REQUEST_TIMEOUT = 404, 405, 408
TOO_LARGE, UNSUPPORTED_MEDIA, TOO_MANY, HEAD_TOO_LARGE = 413, 415, 429, 431
INTERNAL, NOT_IMPLEMENTED, BAD_GATEWAY, UNAVAILABLE = 500, 501, 502, 503
GATEWAY_TIMEOUT = 504
STATUS_TEXT = {
    OK: "OK",
    BAD_REQUEST: "Bad Request",
    UNAUTHORIZED: "Unauthorized",
    FORBIDDEN: "Forbidden",
    NOT_FOUND: "Not Found",
    METHOD_NOT_ALLOWED: "Method Not Allowed",
    REQUEST_TIMEOUT: "Request Timeout",
    TOO_LARGE: "Content Too Large",
    UNSUPPORTED_MEDIA: "Unsupported Media Type",
    TOO_MANY: "Too Many Requests",
    HEAD_TOO_LARGE: "Request Header Fields Too Large",
    INTERNAL: "Internal Server Error",
    NOT_IMPLEMENTED: "Not Implemented",
    BAD_GATEWAY: "Bad Gateway",
    UNAVAILABLE: "Service Unavailable",
    GATEWAY_TIMEOUT: "Gateway Timeout",
}
# The message in the body of each error reply. The same words every time:
# nothing from the request or from an exception is in a reply.
ERROR_MESSAGES = {
    BAD_REQUEST: "bad request",
    UNAUTHORIZED: "unauthorized",
    FORBIDDEN: "forbidden",
    NOT_FOUND: "not found",
    METHOD_NOT_ALLOWED: "method not allowed",
    REQUEST_TIMEOUT: "request timeout",
    TOO_LARGE: "request too large",
    UNSUPPORTED_MEDIA: "unsupported media type",
    TOO_MANY: "too many requests",
    HEAD_TOO_LARGE: "request headers too large",
    INTERNAL: "internal error",
    NOT_IMPLEMENTED: "not implemented",
    BAD_GATEWAY: "bad gateway",
    UNAVAILABLE: "unavailable",
    GATEWAY_TIMEOUT: "gateway timeout",
}
JSON_TYPE = "application/json"

_TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}")
_METHOD = re.compile(rb"[A-Z]{1,16}")
_TARGET = re.compile(rb"/[\x21-\x22\x24-\x7e]*")  # printable, no space, no #
_LENGTH = re.compile(rb"[0-9]{1,10}")
# Bytes a header line may not hold: controls other than a tab, DEL, and
# anything that is not ASCII. A bare CR or LF is one of them.
_FORBIDDEN = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f-\xff]")
_CONTENT_TYPE = re.compile(r"[\x20-\x7e]{1,128}")
CONTINUE = b"100-continue"


class HttpError(Exception):
    """A request the gateway answers with an error status. `reason` is one
    of a closed list of words for the audit entry: `malformed`, `too large`
    or `timeout`."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class Request:
    """A parsed request head. `path` is the target before any `?`, as sent:
    it is not decoded. Header names are lower case and each appears once."""

    method: str
    target: str
    path: str
    query: str
    headers: dict
    content_length: int

    @property
    def expects_continue(self) -> bool:
        return self.headers.get("expect", "").lower().encode() == CONTINUE


@dataclass(frozen=True)
class Response:
    """What a handler gives back: a status from 200 to 599, a body of bytes,
    a content type of printable ASCII on one line and, for a refusal that
    asks the caller to wait, the seconds of a Retry-After header (1 to
    MAX_RETRY). ValueError for
    anything else, so a reply is never built from a value that could break
    the head."""

    status: int
    body: bytes
    content_type: str = JSON_TYPE
    retry_after: int | None = None

    def __post_init__(self):
        if (
            type(self.status) is not int
            or not 200 <= self.status <= 599
            or not isinstance(self.body, bytes)
            or not isinstance(self.content_type, str)
            or not _CONTENT_TYPE.fullmatch(self.content_type)
            or not (
                self.retry_after is None
                or (
                    type(self.retry_after) is int and 1 <= self.retry_after <= MAX_RETRY
                )
            )
        ):
            raise ValueError("not a response")


def _malformed() -> HttpError:
    return HttpError(BAD_REQUEST, "malformed")


def head_end(buffer: bytes) -> int | None:
    """The offset of the blank line that ends the head in buffer, or None
    when it has not arrived."""
    found = buffer.find(HEAD_END)
    return None if found < 0 else found


def _request_line(line: bytes) -> tuple[str, str]:
    parts = line.split(b" ")
    if len(parts) != 3:
        raise _malformed()
    method, target, version = parts
    if (
        not _METHOD.fullmatch(method)
        or len(target) > MAX_TARGET_BYTES
        or not _TARGET.fullmatch(target)
        or version != b"HTTP/1.1"
    ):
        raise _malformed()
    return method.decode(), target.decode()


def _header(line: bytes) -> tuple[str, str]:
    name, colon, value = line.partition(b":")
    value = value.strip(b" \t")
    if not colon or not _TOKEN.fullmatch(name) or len(value) > MAX_VALUE_BYTES:
        raise _malformed()
    return name.decode().lower(), value.decode()


def parse_head(head: bytes) -> Request:
    """The request in head, the bytes before the blank line, or HttpError:
    431 for a head over MAX_HEAD_BYTES and 400 for anything that is not a
    request line and headers in the form this module accepts."""
    if len(head) > MAX_HEAD_BYTES:
        raise HttpError(HEAD_TOO_LARGE, "too large")
    lines = head.split(b"\r\n")
    if any(_FORBIDDEN.search(line) for line in lines) or len(lines) > MAX_HEADERS + 1:
        raise _malformed()
    method, target = _request_line(lines[0])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, value = _header(line)
        if name in headers:
            raise _malformed()
        headers[name] = value
    if "host" not in headers or "transfer-encoding" in headers:
        raise _malformed()
    length = headers.get("content-length", "0").encode()
    if not _LENGTH.fullmatch(length):
        raise _malformed()
    if "expect" in headers and headers["expect"].lower().encode() != CONTINUE:
        raise _malformed()
    path, _, query = target.partition("?")
    return Request(method, target, path, query, headers, int(length))


def error_body(message: str) -> bytes:
    """The body of an error reply with message, which is fixed words the
    caller chose, never text from a request or an exception."""
    return json.dumps(
        {"error": {"message": message, "type": "gateway_error"}},
        separators=(",", ":"),
    ).encode()


def _error_body(status: int) -> bytes:
    return error_body(ERROR_MESSAGES[status])


def error_response(status: int) -> Response:
    """The reply for an error status: the same body every time."""
    return Response(status, _error_body(status))


class Stream:
    """A reply sent in pieces as they are made. `pump(sink)` runs once after
    the head is sent: it writes the body through `sink.write(piece)`, which
    gives False once the peer cannot take more, asks `sink.gone()` whether
    the peer has closed, and never raises. `close()` runs once whatever
    happened, also when the head could not be sent, and releases what the
    stream holds. The body is sent as chunks, so a stream cut short differs
    from one that ended. A pump that returns False has cut the body short on
    purpose: the connection ends with no last chunk."""

    def __init__(self, status: int, content_type: str, pump, close):
        # A Response checks the status and the content type for the head.
        Response(status, b"", content_type)
        self.status, self.content_type = status, content_type
        self.pump, self.close = pump, close


def render_stream_head(stream: Stream) -> bytes:
    """The bytes that open the reply of a stream: chunked, no caching, and
    the connection ends with the reply."""
    lines = [
        f"HTTP/1.1 {stream.status} {STATUS_TEXT.get(stream.status, 'Status')}",
        f"Content-Type: {stream.content_type}",
        "Cache-Control: no-store",
        "Transfer-Encoding: chunked",
        "Connection: close",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def chunk(data: bytes) -> bytes:
    """One piece of a chunked body. An empty piece is not one: it would end
    the body."""
    if not data:
        raise ValueError("an empty chunk ends the body")
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


LAST_CHUNK = b"0\r\n\r\n"


def render(response: Response) -> bytes:
    """The bytes to send for response. Every reply ends the connection, and
    a 401 names the Bearer scheme."""
    lines = [
        f"HTTP/1.1 {response.status} {STATUS_TEXT.get(response.status, 'Status')}",
        f"Content-Type: {response.content_type}",
        f"Content-Length: {len(response.body)}",
        "Connection: close",
    ]
    if response.status == UNAUTHORIZED:
        lines.append("WWW-Authenticate: Bearer")
    if response.retry_after is not None:
        lines.append(f"Retry-After: {response.retry_after}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + response.body


CONTINUE_REPLY = b"HTTP/1.1 100 Continue\r\n\r\n"
