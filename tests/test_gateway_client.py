"""The client agent code uses in the sandbox (core/kernel/gateway/client.py):
the requests it sends over one descriptor, the replies and streams it reads,
and what it does with a gateway that is slow, closes, or sends what is not a
reply. Each test runs the client against a thread that plays the gateway on
the other end of a socket pair."""

import ast
import json
import signal
import socket
import threading
import time
from pathlib import Path

import pytest

from core.kernel.gateway import client as client_mod
from core.kernel.gateway.client import Client, GatewayError

KEY = "ngk_" + "ab" * 16 + "_" + "S" * 43
ROOT = Path(__file__).resolve().parent.parent
CHAT = {"id": "x", "choices": [{"message": {"content": "Hello!"}}]}


def reply(body: bytes, status=b"200 OK", ctype=b"application/json") -> bytes:
    return (
        b"HTTP/1.1 "
        + status
        + b"\r\nContent-Type: "
        + ctype
        + b"\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\nConnection: close\r\n\r\n"
        + body
    )


def frame(data: bytes) -> bytes:
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


def event(obj) -> bytes:
    text = obj if isinstance(obj, str) else json.dumps(obj, separators=(",", ":"))
    return f"data: {text}\n\n".encode()


STREAM_HEAD = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
    b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
)
LAST = b"0\r\n\r\n"


class Gateway:
    """The far end of a client: reads each request (the head and the body of
    its Content-Length), keeps it, and answers with what `script` sends."""

    def __init__(self, script):
        self.mine, self.theirs = socket.socketpair()
        self.script = script
        self.requests: list[tuple[bytes, bytes]] = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _read_request(self):
        data = b""
        while b"\r\n\r\n" not in data:
            piece = self.mine.recv(65536)
            if not piece:
                return None
            data += piece
        head, _, body = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.lower() == b"content-length":
                length = int(value)
        while len(body) < length:
            body += self.mine.recv(65536)
        return head, body

    def _run(self):
        try:
            while (request := self._read_request()) is not None:
                self.requests.append(request)
                self.script(self, request)
        except OSError:
            pass

    def client(self) -> Client:
        return Client(self.theirs.fileno(), KEY)

    def close(self):
        self.mine.close()
        self.theirs.close()


@pytest.fixture(autouse=True)
def never_hangs():
    """A call that waits on a gateway that says nothing is ended."""

    def expired(signum, frame):
        raise AssertionError("a call waited too long")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(20)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


@pytest.fixture
def gateways():
    made = []

    def make(script):
        found = Gateway(script)
        made.append(found)
        return found

    yield make
    for found in made:
        found.close()


def says(data: bytes):
    return lambda gateway, request: gateway.mine.sendall(data)


# -- what is sent ------------------------------------------------------------------------


def test_a_chat_request_is_sent_with_the_key_and_the_body_the_caller_gave(gateways):
    gateway = gateways(says(reply(json.dumps(CHAT).encode())))
    messages = [{"role": "user", "content": "hi"}]
    got = gateway.client().chat("llama3.1:8b", messages, max_tokens=5, temperature=0)
    assert got == CHAT
    head, body = gateway.requests[0]
    lines = head.decode().split("\r\n")
    assert lines[0] == "POST /v1/chat/completions HTTP/1.1"
    assert f"Authorization: Bearer {KEY}" in lines
    assert "Host: gateway" in lines and "Content-Type: application/json" in lines
    assert f"Content-Length: {len(body)}" in lines
    assert json.loads(body) == {
        "model": "llama3.1:8b", "messages": messages, "max_tokens": 5, "temperature": 0,
    }  # fmt: skip


def test_a_completion_goes_to_its_own_path(gateways):
    gateway = gateways(says(reply(b'{"choices":[{"text":"x"}]}')))
    assert gateway.client().complete("m", "say", max_tokens=3)["choices"]
    assert gateway.requests[0][0].startswith(b"POST /v1/completions HTTP/1.1")
    assert json.loads(gateway.requests[0][1]) == {
        "model": "m", "prompt": "say", "max_tokens": 3,
    }  # fmt: skip


def test_the_models_call_is_a_get_with_no_body(gateways):
    body = b'{"object":"list","data":[{"id":"a"},{"id":"b"}]}'
    gateway = gateways(says(reply(body)))
    assert gateway.client().models() == ["a", "b"]
    head, sent = gateway.requests[0]
    assert head.startswith(b"GET /v1/models HTTP/1.1") and sent == b""
    assert b"Content-Length" not in head


def test_several_requests_go_one_after_another_on_one_connection(gateways):
    gateway = gateways(says(reply(json.dumps(CHAT).encode())))
    client = gateway.client()
    assert [client.chat("m", []) for _ in range(3)] == [CHAT] * 3
    assert len(gateway.requests) == 3


def test_a_large_request_is_sent_whole_in_pieces(gateways):
    gateway = gateways(says(reply(b"{}")))
    text = "x" * (3 * 1024 * 1024)
    gateway.client().chat("m", [{"content": text}])
    sent = json.loads(gateway.requests[0][1])
    assert sent["messages"][0]["content"] == text


def test_a_request_the_size_of_the_limit_is_sent_and_one_byte_over_is_not(gateways):
    gateway = gateways(says(reply(b"{}")))
    overhead = len(
        json.dumps({"model": "m", "messages": [{"content": ""}]}, separators=(",", ":"))
    )
    exact = "x" * (client_mod.MAX_REQUEST_BYTES - overhead)
    gateway.client().chat("m", [{"content": exact}])
    assert len(gateway.requests[0][1]) == client_mod.MAX_REQUEST_BYTES
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [{"content": exact + "y"}])
    assert caught.value.reason == "request too large"


def test_a_request_over_the_limit_is_refused_before_anything_is_sent(gateways):
    gateway = gateways(says(b""))
    big = "x" * client_mod.MAX_REQUEST_BYTES
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [{"content": big}])
    assert caught.value.reason == "request too large"
    time.sleep(0.2)
    assert gateway.requests == []


# -- streams -----------------------------------------------------------------------------


def chunks(*events) -> bytes:
    return (
        STREAM_HEAD
        + b"".join(frame(event(e)) for e in events)
        + frame(event("[DONE]"))
        + LAST
    )


def test_a_stream_gives_each_chunk_as_it_is_parsed_and_ends_at_the_end(gateways):
    pieces = [{"n": 1}, {"n": 2, "choices": []}]
    gateway = gateways(says(chunks(*pieces)))
    stream = gateway.client().chat("m", [], stream=True)
    assert list(stream) == pieces
    assert json.loads(gateway.requests[0][1])["stream"] is True
    assert b"Accept: text/event-stream" in gateway.requests[0][0]


def test_a_stream_that_arrives_a_byte_at_a_time_is_read_the_same(gateways):
    data = chunks({"n": 1}, {"n": 2})

    def slow(gateway, request):
        for index in range(len(data)):
            gateway.mine.sendall(data[index : index + 1])

    gateway = gateways(slow)
    assert list(gateway.client().chat("m", [], stream=True)) == [{"n": 1}, {"n": 2}]


def test_a_request_goes_after_a_stream_that_was_read_to_its_end(gateways):
    scripts = [chunks({"n": 1}), reply(json.dumps(CHAT).encode())]
    gateway = gateways(lambda g, r: g.mine.sendall(scripts.pop(0)))
    client = gateway.client()
    assert list(client.chat("m", [], stream=True)) == [{"n": 1}]
    assert client.chat("m", []) == CHAT


def test_a_stream_that_is_not_finished_holds_the_next_request_back(gateways):
    gateway = gateways(says(chunks({"n": 1}, {"n": 2})))
    client = gateway.client()
    stream = client.chat("m", [], stream=True)
    assert next(stream) == {"n": 1}
    with pytest.raises(GatewayError) as caught:
        client.chat("m", [])
    assert caught.value.reason == "busy"
    stream.close()  # given up: the rest of it is not read, so the connection is done
    with pytest.raises(GatewayError) as caught:
        client.chat("m", [])
    assert caught.value.reason == "broken"
    assert len(gateway.requests) == 1


def test_an_error_event_ends_the_stream_with_the_gateways_words(gateways):
    error = {"error": {"message": "engine failed", "type": "gateway_error"}}
    data = STREAM_HEAD + frame(event({"n": 1})) + frame(event(error)) + LAST
    gateway = gateways(says(data))
    stream = gateway.client().chat("m", [], stream=True)
    assert next(stream) == {"n": 1}
    with pytest.raises(GatewayError) as caught:
        next(stream)
    assert (caught.value.reason, caught.value.message) == ("stream", "engine failed")


def test_a_stream_with_no_done_is_an_error(gateways):
    data = STREAM_HEAD + frame(event({"n": 1})) + LAST
    gateway = gateways(says(data))
    with pytest.raises(GatewayError) as caught:
        list(gateway.client().chat("m", [], stream=True))
    assert caught.value.reason == "stream"


def test_a_stream_cut_before_its_last_chunk_is_closed_not_waited_for(gateways):
    def cut(gateway, request):
        gateway.mine.sendall(STREAM_HEAD + frame(event({"n": 1})))
        gateway.mine.close()

    gateway = gateways(cut)
    stream = gateway.client().chat("m", [], stream=True)
    assert next(stream) == {"n": 1}
    with pytest.raises(GatewayError) as caught:
        next(stream)
    assert caught.value.reason == "closed"


def test_an_error_status_before_a_stream_is_raised_by_the_call_itself(gateways):
    body = b'{"error":{"message":"token budget exceeded","type":"gateway_error"}}'
    gateway = gateways(says(reply(body, b"429 Too Many Requests")))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [], stream=True)
    assert (caught.value.reason, caught.value.status) == ("status", 429)
    assert caught.value.message == "token budget exceeded"


# -- what is refused ------------------------------------------------------------------------


def test_an_error_status_is_an_error_with_its_status_and_the_fixed_words(gateways):
    body = b'{"error":{"message":"unauthorized","type":"gateway_error"}}'
    gateway = gateways(says(reply(body, b"401 Unauthorized")))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    error = caught.value
    assert (error.reason, error.status, error.message) == (
        "status",
        401,
        "unauthorized",
    )
    assert str(error) == "status 401"


@pytest.mark.parametrize(
    "body",
    [b"not json", b'{"error":1}', b'{"error":{"message":"' + b"x" * 200 + b'"}}'],
)
def test_a_message_that_is_not_short_text_is_not_kept(gateways, body):
    gateway = gateways(says(reply(body, b"500 Internal Server Error")))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.status == 500 and caught.value.message is None


def test_a_gateway_that_does_not_answer_is_waited_for_until_the_deadline(gateways):
    gateway = gateways(lambda g, r: None)
    client = gateway.client()
    started = time.monotonic()
    with pytest.raises(GatewayError) as caught:
        client.chat("m", [], timeout=0.4)
    assert caught.value.reason == "timeout"
    assert 0.3 < time.monotonic() - started < 3
    with pytest.raises(GatewayError) as again:
        client.chat("m", [])
    assert again.value.reason == "broken"  # the late reply would be read as the next


def test_a_connection_that_closes_before_the_reply_is_whole_is_closed(gateways):
    def cut(gateway, request):
        gateway.mine.sendall(reply(b"0123456789")[:-4])
        gateway.mine.close()

    gateway = gateways(cut)
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.reason == "closed"


def test_a_write_to_a_connection_that_is_gone_is_closed(gateways):
    gateway = gateways(lambda g, r: None)
    gateway.mine.shutdown(socket.SHUT_RDWR)
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.reason == "closed"


@pytest.mark.parametrize(
    "data",
    [
        b"garbage\r\n\r\n",
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}extra",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\nx\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0x2\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1_0\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}xx",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nextra",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\nextra",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nxx\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{} ",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1" * 20 + b"\r\n",
        b"X" * (client_mod.MAX_HEAD_BYTES + 100),
        b"HTTP/1.1 200 OK\r\nContent-Length: \xd9\xa2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Length: \xe2\x82\xac\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1" * 100,
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + b"x" * 100,
    ],
)
def test_what_is_not_a_reply_in_the_form_is_a_bad_reply(gateways, data):
    gateway = gateways(says(data))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.reason == "bad reply"


def test_a_reply_body_that_is_not_json_is_a_bad_reply(gateways):
    gateway = gateways(says(reply(b"<html>")))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.reason == "bad reply"


def test_an_event_that_is_not_json_is_a_bad_reply_and_the_connection_is_of_no_more_use(
    gateways,
):
    data = STREAM_HEAD + frame(b"data: {not json\n\n") + LAST
    gateway = gateways(says(data))
    client = gateway.client()
    with pytest.raises(GatewayError) as caught:
        list(client.chat("m", [], stream=True))
    assert caught.value.reason == "bad reply"
    with pytest.raises(GatewayError) as again:
        client.chat("m", [])
    assert again.value.reason == "broken"


def test_a_reply_larger_than_the_limit_is_not_read(gateways, monkeypatch):
    monkeypatch.setattr(client_mod, "MAX_REPLY_BYTES", 100)
    gateway = gateways(says(reply(b"x" * 101)))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.reason == "bad reply"


def test_a_reply_the_size_of_the_limit_is_read_and_one_byte_more_is_not(
    gateways, monkeypatch
):
    body = json.dumps({"k": "x" * 50}).encode()
    monkeypatch.setattr(client_mod, "MAX_REPLY_BYTES", len(body))
    assert gateways(says(reply(body))).client().chat("m", [])["k"] == "x" * 50
    monkeypatch.setattr(client_mod, "MAX_REPLY_BYTES", len(body) - 1)
    with pytest.raises(GatewayError) as caught:
        gateways(says(reply(body))).client().chat("m", [])
    assert caught.value.reason == "bad reply"


def test_a_stream_the_size_of_the_limit_is_read_and_one_byte_more_is_not(
    gateways, monkeypatch
):
    data = chunks({"n": 1})
    sizes = len(event({"n": 1})) + len(event("[DONE]"))
    monkeypatch.setattr(client_mod, "MAX_STREAM_BYTES", sizes)
    assert list(gateways(says(data)).client().chat("m", [], stream=True)) == [{"n": 1}]
    monkeypatch.setattr(client_mod, "MAX_STREAM_BYTES", sizes - 1)
    with pytest.raises(GatewayError) as caught:
        list(gateways(says(data)).client().chat("m", [], stream=True))
    assert caught.value.reason == "bad reply"


def test_the_start_of_an_event_that_never_ends_is_cut_at_the_limit(
    gateways, monkeypatch
):
    monkeypatch.setattr(client_mod, "MAX_EVENT_BYTES", 40)
    data = STREAM_HEAD + frame(b"data: " + b"x" * 60) + frame(b"x" * 10) + LAST
    with pytest.raises(GatewayError) as caught:
        list(gateways(says(data)).client().chat("m", [], stream=True))
    assert caught.value.reason == "bad reply"


def test_stream_false_is_a_call_that_does_not_stream(gateways):
    gateway = gateways(says(reply(json.dumps(CHAT).encode())))
    assert gateway.client().chat("m", [], stream=False) == CHAT
    assert json.loads(gateway.requests[0][1])["stream"] is False


def test_a_message_of_a_hundred_characters_is_kept_and_one_longer_is_not(gateways):
    for length, kept in ((100, True), (101, False)):
        body = json.dumps({"error": {"message": "m" * length}}).encode()
        gateway = gateways(says(reply(body, b"500 Internal Server Error")))
        with pytest.raises(GatewayError) as caught:
            gateway.client().chat("m", [])
        assert (caught.value.message is not None) is kept
    body = json.dumps({"error": {"message": "two\nlines"}}).encode()
    gateway = gateways(says(reply(body, b"500 Internal Server Error")))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.message is None


def test_a_stream_larger_than_the_limit_is_cut(gateways, monkeypatch):
    monkeypatch.setattr(client_mod, "MAX_STREAM_BYTES", 100)
    gateway = gateways(says(chunks({"n": "x" * 200})))
    with pytest.raises(GatewayError) as caught:
        list(gateway.client().chat("m", [], stream=True))
    assert caught.value.reason == "bad reply"


def test_an_event_larger_than_the_limit_is_cut(gateways, monkeypatch):
    monkeypatch.setattr(client_mod, "MAX_EVENT_BYTES", 50)
    gateway = gateways(says(chunks({"n": "x" * 200})))
    with pytest.raises(GatewayError) as caught:
        list(gateway.client().chat("m", [], stream=True))
    assert caught.value.reason == "bad reply"


# -- the descriptor and the key --------------------------------------------------------------


def test_the_client_reads_its_descriptor_and_key_from_the_environment(
    gateways, monkeypatch
):
    gateway = gateways(says(reply(json.dumps(CHAT).encode())))
    monkeypatch.setenv(client_mod.FD_ENV, str(gateway.theirs.fileno()))
    monkeypatch.setenv(client_mod.KEY_ENV, KEY)
    monkeypatch.setattr(client_mod, "_default", None)
    assert client_mod.chat("m", []) == CHAT
    assert client_mod.connection() is client_mod.connection()  # made once
    assert f"Bearer {KEY}".encode() in gateway.requests[0][0]


@pytest.mark.parametrize(
    "fd, key", [(None, None), ("", "k"), ("x", "k"), ("-3", "k"), ("5", ""), ("٣", "k")]
)
def test_a_run_with_no_descriptor_or_no_key_has_no_gateway(monkeypatch, fd, key):
    for name, value in ((client_mod.FD_ENV, fd), (client_mod.KEY_ENV, key)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    with pytest.raises(GatewayError) as caught:
        Client()
    assert caught.value.reason == "no gateway"


def test_the_key_is_in_no_error_and_no_repr(gateways):
    cases = [
        says(reply(b'{"error":{"message":"unauthorized"}}', b"401 Unauthorized")),
        says(b"garbage\r\n\r\n"),
        lambda g, r: None,
    ]
    for script in cases:
        gateway = gateways(script)
        client = gateway.client()
        with pytest.raises(GatewayError) as caught:
            client.chat("m", [], timeout=0.3)
        shown = f"{caught.value!r} {caught.value} {caught.value.message} {client!r}"
        assert KEY not in shown and "S" * 43 not in shown


# -- what the module is -----------------------------------------------------------------------


def test_the_client_imports_the_standard_library_and_no_socket_module():
    tree = ast.parse((ROOT / "core" / "kernel" / "gateway" / "client.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported == {"json", "os", "select", "time"}
    called = {
        ast.unparse(node.func)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert {"os.read", "os.write", "select.select"} <= called
    assert not {n for n in called if n.startswith("socket") or n.endswith(".connect")}


class Stepped:
    """A clock that reads `first` for its first calls and `later` after."""

    def __init__(self, first: int, later: float):
        self.calls, self.first, self.later = 0, first, later

    def __call__(self) -> float:
        self.calls += 1
        return 0.0 if self.calls <= self.first else self.later


@pytest.mark.parametrize("first", [1, 2])
def test_a_deadline_that_has_passed_is_a_timeout_and_never_an_error_of_select(
    gateways, monkeypatch, first
):
    # First call: the deadline. With 1, the write finds it passed; with 2 the
    # write is in time and the read finds it passed.
    gateway = gateways(says(reply(b"{}")))
    monkeypatch.setattr(client_mod.time, "monotonic", Stepped(first, 100.0))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [], timeout=1)
    assert caught.value.reason == "timeout"


def test_closing_a_stream_that_was_read_to_its_end_leaves_the_client_usable(gateways):
    scripts = [chunks({"n": 1}), reply(json.dumps(CHAT).encode())]
    gateway = gateways(lambda g, r: g.mine.sendall(scripts.pop(0)))
    client = gateway.client()
    stream = client.chat("m", [], stream=True)
    assert list(stream) == [{"n": 1}]
    stream.close()
    assert client.chat("m", []) == CHAT


def test_a_request_that_the_gateway_does_not_read_is_cut_at_the_deadline(monkeypatch):
    mine, theirs = socket.socketpair()
    try:
        started = time.monotonic()
        with pytest.raises(GatewayError) as caught:
            Client(theirs.fileno(), KEY).chat(
                "m", [{"content": "x" * (3 * 1024 * 1024)}], timeout=0.5
            )
        assert caught.value.reason == "timeout"
        assert time.monotonic() - started < 5
    finally:
        mine.close()
        theirs.close()


def test_a_comment_line_in_a_stream_is_passed_over(gateways):
    data = (
        STREAM_HEAD
        + frame(b': keep-alive\n\ndata: {"n": 1}\n\n')
        + frame(event("[DONE]"))
        + LAST
    )
    gateway = gateways(says(data))
    assert list(gateway.client().chat("m", [], stream=True)) == [{"n": 1}]


def test_an_error_event_whose_message_is_not_text_gives_none(gateways):
    for error in ({"error": {"message": 5}}, {"error": "text"}, {"error": {}}):
        data = STREAM_HEAD + frame(event(error)) + LAST
        gateway = gateways(says(data))
        with pytest.raises(GatewayError) as caught:
            list(gateway.client().chat("m", [], stream=True))
        assert (caught.value.reason, caught.value.message) == ("stream", None)


def test_a_client_given_one_of_the_descriptor_and_the_key_reads_both_from_the_run(
    monkeypatch,
):
    monkeypatch.delenv(client_mod.FD_ENV, raising=False)
    monkeypatch.delenv(client_mod.KEY_ENV, raising=False)
    for args in ((5, None), (None, "key")):
        with pytest.raises(GatewayError) as caught:
            Client(*args)
        assert caught.value.reason == "no gateway"
    assert repr(Client(5, "key")) == "Client(fd=5)"


def test_an_empty_message_is_not_kept(gateways):
    gateway = gateways(says(reply(b'{"error":{"message":""}}', b"500 Internal")))
    with pytest.raises(GatewayError) as caught:
        gateway.client().chat("m", [])
    assert caught.value.message is None


def test_a_reply_that_comes_with_its_head_and_one_that_comes_after_are_the_same(
    gateways,
):
    body = json.dumps(CHAT).encode()
    whole = reply(body)
    for split_at in (len(whole), len(whole) - len(body), 10):

        def script(gateway, request, at=split_at):
            gateway.mine.sendall(whole[:at])
            time.sleep(0.05)
            gateway.mine.sendall(whole[at:])

        assert gateways(script).client().chat("m", []) == CHAT


def test_a_complete_with_a_stream_is_an_iterator_too(gateways):
    gateway = gateways(says(chunks({"n": 1})))
    assert list(gateway.client().complete("m", "say", stream=True)) == [{"n": 1}]


# -- a reply that arrives in parts, and a models reply that is not a list -----------------


def _in_parts(*parts, pause=0.05):
    """A script that sends each part of a reply on its own, the client waiting
    for the next before it can go on."""

    def send(gateway, request):
        for part in parts:
            gateway.mine.sendall(part)
            time.sleep(pause)

    return send


def test_a_chunk_whose_data_arrives_after_its_size_is_read_whole(gateways):
    body = event({"n": 1})
    parts = (STREAM_HEAD, f"{len(body):x}\r\n".encode(), body[:3], body[3:] + b"\r\n")
    tail = frame(event("[DONE]")) + LAST
    gateway = gateways(_in_parts(*parts, tail))
    assert list(gateway.client().chat("m", [], stream=True)) == [{"n": 1}]


def test_the_last_chunk_whose_end_arrives_later_is_waited_for(gateways):
    parts = (STREAM_HEAD + frame(event("[DONE]")), b"0\r\n", b"\r\n")
    gateway = gateways(_in_parts(*parts))
    assert list(gateway.client().chat("m", [], stream=True)) == []


def test_a_last_chunk_followed_by_a_line_that_never_ends_is_a_bad_reply(gateways):
    data = STREAM_HEAD + b"0\r\n" + b"x" * (client_mod.MAX_LINE_BYTES + 10)
    gateway = gateways(says(data))
    client = gateway.client()
    with pytest.raises(GatewayError) as caught:
        list(client.chat("m", [], stream=True))
    assert caught.value.reason == "bad reply"
    with pytest.raises(GatewayError) as again:
        client.chat("m", [])
    assert again.value.reason == "broken"


@pytest.mark.parametrize(
    "body",
    [b"{}", b'{"data": 5}', b'{"data": [{"name": "a"}]}', b'{"data": [5]}', b"[]"],
)
def test_a_models_reply_that_is_not_a_list_of_ids_is_a_bad_reply(gateways, body):
    gateway = gateways(says(reply(body)))
    with pytest.raises(GatewayError) as caught:
        gateway.client().models()
    assert (caught.value.reason, caught.value.status) == ("bad reply", None)


def test_a_connection_that_fails_while_it_is_read_is_closed(gateways, monkeypatch):
    gateway = gateways(says(reply(b"{}")))
    real = client_mod.select.select

    def failing(readable, writable, other, timeout=None):
        if readable:
            raise OSError(9, "Bad file descriptor")
        return real(readable, writable, other, timeout)

    monkeypatch.setattr(client_mod.select, "select", failing)
    client = gateway.client()
    with pytest.raises(GatewayError) as caught:
        client.chat("m", [])
    assert caught.value.reason == "closed"
    with pytest.raises(GatewayError) as again:
        client.chat("m", [])
    assert again.value.reason == "broken"


def test_the_run_wide_models_and_complete_calls_use_the_runs_connection(
    gateways, monkeypatch
):
    scripts = [
        reply(b'{"data":[{"id":"a"}]}'),
        reply(b'{"choices":[{"text":"x"}]}'),
    ]
    gateway = gateways(lambda g, r: g.mine.sendall(scripts.pop(0)))
    monkeypatch.setattr(client_mod, "_default", gateway.client())
    assert client_mod.models() == ["a"]
    assert client_mod.complete("m", "say")["choices"][0]["text"] == "x"
    assert [r[0].split(b" ")[1] for r in gateway.requests] == [
        b"/v1/models",
        b"/v1/completions",
    ]
