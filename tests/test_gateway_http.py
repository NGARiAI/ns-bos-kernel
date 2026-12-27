"""The gateway's HTTP parser and replies (docs/GATEWAY.md, Requests): what a
request head may hold, the limits, and the fixed replies. The module touches no
socket, so these tests run on bytes."""

import json

import pytest

import core.kernel.gateway.http as http_mod
from core.kernel.gateway.http import (
    HttpError,
    Request,
    Response,
    error_response,
    head_end,
    parse_head,
    render,
)

BAD_HEADS = {
    "http 1.0": b"GET /v1/models HTTP/1.0\r\nHost: x\r\n\r\n",
    "http 2": b"GET /v1/models HTTP/2\r\nHost: x\r\n\r\n",
    "no version": b"GET /v1/models\r\nHost: x\r\n\r\n",
    "lower case method": b"get /v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
    "two spaces": b"GET  /v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
    "absolute form": b"GET http://x/v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
    "asterisk": b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
    "no slash": b"GET v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
    "fragment": b"GET /v1/models#x HTTP/1.1\r\nHost: x\r\n\r\n",
    "tab in target": b"GET /v1/\tmodels HTTP/1.1\r\nHost: x\r\n\r\n",
    "non ascii": b"GET /v1/mod\xc3\xa9ls HTTP/1.1\r\nHost: x\r\n\r\n",
    "bare lf": b"GET /v1/models HTTP/1.1\nHost: x\r\n\r\n",
    "bare cr": b"GET /v1/models HTTP/1.1\r\nHost: x\rX: y\r\n\r\n",
    "nul": b"GET /v1/models HTTP/1.1\r\nHost: x\x00\r\n\r\n",
    "no host": b"GET /v1/models HTTP/1.1\r\n\r\n",
    "two hosts": b"GET /v1/models HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
    "folded line": b"GET /v1/models HTTP/1.1\r\nHost: x\r\n y\r\n\r\n",
    "space before colon": b"GET /v1/models HTTP/1.1\r\nHost : x\r\n\r\n",
    "no colon": b"GET /v1/models HTTP/1.1\r\nHost: x\r\nFoo\r\n\r\n",
    "empty name": b"GET /v1/models HTTP/1.1\r\nHost: x\r\n: y\r\n\r\n",
    "chunked": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "length and chunked": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
    "two lengths": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n",
    "negative length": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n",
    "signed length": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: +1\r\n\r\n",
    "hex length": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 0x10\r\n\r\n",
    "spaced length": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 1 2\r\n\r\n",
    "long length": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 12345678901\r\n\r\n",
    "empty length": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length:\r\n\r\n",
    "other expectation": b"POST /v1/x HTTP/1.1\r\nHost: x\r\nExpect: nothing\r\n\r\n",
    "empty request": b"\r\n\r\n",
    "blank first line": b"\r\nGET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
    "many headers": b"GET / HTTP/1.1\r\nHost: x\r\n"
    + b"".join(b"X-%d: y\r\n" % n for n in range(70))
    + b"\r\n",
    "long target": b"GET /" + b"a" * 3000 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
    "long value": b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 5000 + b"\r\n\r\n",
    "lf in a value": b"GET / HTTP/1.1\r\nHost: x\r\nX: a\nb\r\n\r\n",
    "vertical tab in a value": b"GET / HTTP/1.1\r\nHost: x\r\nX: a\x0bb\r\n\r\n",
    "form feed in a value": b"GET / HTTP/1.1\r\nHost: x\r\nX: a\x0cb\r\n\r\n",
    "del in a value": b"GET / HTTP/1.1\r\nHost: x\r\nX: a\x7fb\r\n\r\n",
    "non ascii in a value": b"GET / HTTP/1.1\r\nHost: x\r\nX: caf\xc3\xa9\r\n\r\n",
    "non ascii in a name": b"GET / HTTP/1.1\r\nHost: x\r\nX\xc3\xa9: y\r\n\r\n",
    "long method": b"GETGETGETGETGETGET / HTTP/1.1\r\nHost: x\r\n\r\n",
}


@pytest.mark.parametrize("name", sorted(BAD_HEADS))
def test_the_parser_refuses_the_same_requests_by_itself(name):
    head = BAD_HEADS[name].split(b"\r\n\r\n")[0]
    if name in ("empty request", "blank first line"):
        head = b"" if name == "empty request" else b"\r\nGET / HTTP/1.1\r\nHost: x"
    with pytest.raises(HttpError) as caught:
        parse_head(head)
    assert (caught.value.status, caught.value.reason) == (400, "malformed")


def test_a_request_the_parser_accepts_gives_its_parts():
    head = (
        b"POST /v1/chat/completions?x=1&y=%20 HTTP/1.1\r\nHost: example\r\n"
        b"Content-Length: 12\r\nAuthorization:   Bearer abc  \r\nX-Tab:\tv\t\r\n"
        b"Expect: 100-Continue"
    )
    parsed = parse_head(head)
    assert parsed == Request(
        "POST", "/v1/chat/completions?x=1&y=%20", "/v1/chat/completions",
        "x=1&y=%20",
        {"host": "example", "content-length": "12", "authorization": "Bearer abc",
         "x-tab": "v", "expect": "100-Continue"},
        12,
    )  # fmt: skip
    assert parsed.expects_continue is True
    plain = parse_head(b"GET / HTTP/1.1\r\nhost: x")
    assert (plain.content_length, plain.query, plain.expects_continue) == (0, "", False)


def test_a_target_over_the_limit_and_a_head_over_it_are_the_parsers_431_and_400():
    with pytest.raises(HttpError) as caught:
        parse_head(b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * http_mod.MAX_HEAD_BYTES)
    assert caught.value.status == 431
    with pytest.raises(HttpError) as caught:
        parse_head(
            b"GET /" + b"a" * http_mod.MAX_TARGET_BYTES + b" HTTP/1.1\r\nHost: x"
        )
    assert caught.value.status == 400
    parse_head(
        b"GET /" + b"a" * (http_mod.MAX_TARGET_BYTES - 1) + b" HTTP/1.1\r\nHost: x"
    )
    parse_head(b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * http_mod.MAX_VALUE_BYTES)
    with pytest.raises(HttpError):
        parse_head(
            b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * (http_mod.MAX_VALUE_BYTES + 1)
        )
    many = b"".join(b"X-%d: y\r\n" % n for n in range(http_mod.MAX_HEADERS - 1))
    parse_head(b"GET / HTTP/1.1\r\nHost: x\r\n" + many.rstrip(b"\r\n"))
    with pytest.raises(HttpError):
        parse_head(b"GET / HTTP/1.1\r\nHost: x\r\n" + many + b"Y: z")


# -- the replies ---------------------------------------------------------------------------


def test_the_blank_line_that_ends_a_head_is_found_where_it_is():
    assert head_end(b"") is None
    assert head_end(b"GET / HTTP/1.1\r\nHost: x\r\n\r") is None
    assert head_end(b"GET / HTTP/1.1\r\n\r\nrest") == 14
    assert head_end(bytearray(b"\r\n\r\n")) == 0


@pytest.mark.parametrize(
    "bad",
    [
        (199, b""), (600, b""), (100, b""), (True, b""), (200.0, b""), ("200", b""),
        (None, b""), (200, "text"), (200, None), (200, bytearray(b"x")),
    ],
)  # fmt: skip
def test_a_response_with_a_status_or_body_that_is_not_one_is_refused(bad):
    with pytest.raises(ValueError):
        Response(*bad)


@pytest.mark.parametrize(
    "content_type",
    ["", "a\r\nX: y", "a\nb", "a\rb", "café", "\x7f", "a\x00", "x" * 129, None, 5],
)
def test_a_content_type_that_could_break_the_head_is_refused(content_type):
    with pytest.raises(ValueError):
        Response(200, b"", content_type)


def test_a_response_takes_a_status_from_200_to_599_and_a_plain_content_type():
    assert Response(200, b"").content_type == "application/json"
    assert Response(599, b"x", "x" * 128).status == 599
    assert Response(204, b"", "text/plain; charset=utf-8").body == b""


def test_a_reply_is_the_status_line_the_headers_a_blank_line_and_the_body():
    assert render(Response(200, b"{}")) == (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
        b"Connection: close\r\n\r\n{}"
    )
    assert render(Response(201, b"ab", "text/plain")) == (
        b"HTTP/1.1 201 Status\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n"
        b"Connection: close\r\n\r\nab"
    )


def test_only_a_401_names_the_bearer_scheme():
    for status in http_mod.STATUS_TEXT:
        text = render(error_response(status)) if status != 200 else b""
        assert (b"WWW-Authenticate: Bearer" in text) == (status == 401), status


def test_each_error_status_has_one_fixed_body_of_fixed_words():
    for status, message in http_mod.ERROR_MESSAGES.items():
        reply = error_response(status)
        assert reply.status == status
        assert json.loads(reply.body) == {
            "error": {"message": message, "type": "gateway_error"}
        }
        assert error_response(status) == reply
    assert set(http_mod.ERROR_MESSAGES) == set(http_mod.STATUS_TEXT) - {200}
    assert len(set(http_mod.ERROR_MESSAGES.values())) == len(http_mod.ERROR_MESSAGES)


def test_the_limits_are_the_ones_the_page_gives():
    assert (http_mod.MAX_HEAD_BYTES, http_mod.MAX_HEADERS) == (16384, 64)
    assert (http_mod.MAX_TARGET_BYTES, http_mod.MAX_VALUE_BYTES) == (2048, 4096)
    assert http_mod.MAX_BODY_BYTES == 4194304


def _head_of(size: int) -> bytes:
    """A head that parses and is exactly size bytes: header lines of 4000
    bytes and one more that makes up the rest."""
    head = b"GET / HTTP/1.1\r\nHost: x"
    number = 0
    while len(head) < size:
        room = size - len(head) - len(b"\r\nX-0000: ")
        head += b"\r\nX-%04d: " % number + b"a" * min(4000, room)
        number += 1
    assert len(head) == size
    return head


def test_a_head_of_exactly_the_limit_parses_and_one_byte_more_is_431():
    assert parse_head(_head_of(http_mod.MAX_HEAD_BYTES)).method == "GET"
    with pytest.raises(HttpError) as caught:
        parse_head(_head_of(http_mod.MAX_HEAD_BYTES + 1))
    assert caught.value.status == 431


def test_a_method_of_16_capitals_parses_and_17_do_not():
    assert parse_head(b"G" * 16 + b" / HTTP/1.1\r\nHost: x").method == "G" * 16
    with pytest.raises(HttpError):
        parse_head(b"G" * 17 + b" / HTTP/1.1\r\nHost: x")


def test_a_header_name_of_64_characters_parses_and_65_do_not():
    assert (
        "a" * 64
        in parse_head(b"GET / HTTP/1.1\r\nHost: x\r\n" + b"a" * 64 + b": v").headers
    )
    with pytest.raises(HttpError):
        parse_head(b"GET / HTTP/1.1\r\nHost: x\r\n" + b"a" * 65 + b": v")


def test_every_character_a_header_name_may_hold_is_taken_and_no_other():
    allowed = (
        "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )
    for char in allowed:
        parsed = parse_head(f"GET / HTTP/1.1\r\nHost: x\r\nX{char}: v".encode())
        assert parsed.headers[f"x{char}".lower()] == "v"
    for char in ' "(),/;<=>?@[\\]{}':
        with pytest.raises(HttpError):
            parse_head(f"GET / HTTP/1.1\r\nHost: x\r\nX{char}: v".encode())


# -- a reply sent in pieces -----------------------------------------------------------


def test_a_chunk_is_its_size_in_hex_the_bytes_and_a_line_end_and_an_empty_one_is_refused():
    assert http_mod.chunk(b"abc") == b"3\r\nabc\r\n"
    assert http_mod.chunk(b"x" * 255) == b"ff\r\n" + b"x" * 255 + b"\r\n"
    assert http_mod.LAST_CHUNK == b"0\r\n\r\n"
    with pytest.raises(ValueError):
        http_mod.chunk(b"")


def test_the_head_of_a_stream_is_chunked_closes_the_connection_and_forbids_caching():
    stream = http_mod.Stream(200, "text/event-stream", lambda sink: None, lambda: None)
    assert http_mod.render_stream_head(stream) == (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    assert b"Content-Length" not in http_mod.render_stream_head(stream)


@pytest.mark.parametrize(("status", "type_"), [(99, "text/plain"), (600, "text/plain"),
                                               (True, "text/plain"), (200, "a\r\nb"),
                                               (200, "")])  # fmt: skip
def test_a_stream_with_a_status_or_type_that_could_break_the_head_is_refused(
    status, type_
):
    with pytest.raises(ValueError):
        http_mod.Stream(status, type_, lambda sink: None, lambda: None)


def test_the_statuses_of_the_proxy_have_their_words():
    for status, text in ((403, "Forbidden"), (404, "Not Found"), (405, "Method Not Allowed"),
                         (415, "Unsupported Media Type"), (429, "Too Many Requests"),
                         (502, "Bad Gateway"), (504, "Gateway Timeout")):  # fmt: skip
        assert http_mod.STATUS_TEXT[status] == text
        reply = render(error_response(status))
        assert reply.startswith(f"HTTP/1.1 {status} {text}\r\n".encode())
        assert b"WWW-Authenticate" not in reply


def test_an_error_body_is_fixed_words_in_the_one_form():
    assert http_mod.error_body("engine failed") == (
        b'{"error":{"message":"engine failed","type":"gateway_error"}}'
    )
    assert error_response(401).body == http_mod.error_body("unauthorized")
