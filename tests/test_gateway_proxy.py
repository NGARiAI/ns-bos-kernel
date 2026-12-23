"""The gateway proxy (docs/GATEWAY.md, The proxy): the governed path from an
agent to an inference engine. Each test runs a real gateway service on a Unix
socket in a copy of a sponsored store, a fake engine on a loopback port
(gateway_fakes.py) and a client that speaks HTTP to the socket."""

import contextlib
import importlib
import itertools
import json
import os
import re
import socket
import threading
import time
import types
from pathlib import Path

import pytest
import test_gateway_service as base
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from gateway_fakes import (
    OLLAMA_DIGEST,
    FakeEngine,
    call,
    chunk_event,
    completion,
    frame,
    head_json,
    hello_stream,
    reply_json,
    reply_stream,
    sse,
)
from test_gateway_service import (
    ME,
    _public_pem,
    _soft_card,
    connect,
    exchange,
    log_entries,
    read_all,
    refused,
    request,
    split,
    sponsor,
)

import core.kernel.gateway.proxy as proxy_mod
import core.kernel.gateway.service as service_mod
import core.kernel.gateway.wire as wire_mod
from core.kernel.data_plane import gateway_keys
from core.kernel.data_plane.agent_manifest import pause_path, suspension_path
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.gateway.proxy import Proxy
from core.kernel.inference import InferenceEngine, RelayEngine, RelayError
from core.kernel.inference import model_manifest as mm

pytestmark = pytest.mark.sponsorship
# The fixtures of the service tests: a copy of a sponsored store with a
# kernel and a key for CEO, and the guard that ends a test that waits too long.
site = base.site
never_hangs = base.never_hangs
GRANTED = ["llama3.1:8b", "qwen3:32b", "unsigned:1b"]
SIGNED = ["llama3.1:8b", "qwen3:32b", "signed-not-granted:7b"]
TOOLS = ["get_weather", "lookup"]
MAX_TOKENS = 512
CHAT = "/v1/chat/completions"
WEATHER = {
    "type": "function",
    "function": {
        "name": "get_weather",
        "description": "the weather in a city",
        "parameters": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
            "additionalProperties": False,
        },
    },
}


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """A file-key store with one named operator, an agent CEO whose manifest
    grants three models, two tools and 512 output tokens, and a signed model
    manifest that lists two of the three models and one more. A test gets a
    copy."""
    root = tmp_path_factory.mktemp("template")
    patch = pytest.MonkeyPatch()
    for name in ("NGARI_KEY_PROVIDER", "NGARI_FIPS", mm.REQUIRE_ENV,
                 service_mod.GROUP_ENV, proxy_mod.ENGINE_UID_ENV):  # fmt: skip
        patch.delenv(name, raising=False)
    patch.delenv("NGARI_ALLOW_UNSPONSORED_AGENTS", raising=False)
    card = _soft_card(root / "card", patch)
    store = root / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    cert = card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {
        "NGARI_DATA_DIR": str(root / "data"),
        "NGARI_PKCS11_MODULE": card.module,
        "NGARI_PKCS11_TOKEN": card.token,
    }
    (root / "pin").write_text("123456")
    (root / "pin").chmod(0o600)
    patch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    more = [arg for name in GRANTED for arg in ("--model", name)]
    more += [arg for name in TOOLS for arg in ("--tool", name)]
    more += ["--max-tokens", str(MAX_TOKENS)]
    assert sponsor(root, env, *more) == 0
    owner = ec.generate_private_key(ec.SECP256R1())
    entries = [{"name": name, "sha256": OLLAMA_DIGEST, "size": 1} for name in SIGNED]
    (store / "models").mkdir()
    (store / "models" / mm.KEY_FILE).write_bytes(_public_pem(owner))
    (store / "models" / mm.MANIFEST_FILE).write_text(
        json.dumps(mm.sign_manifest(owner, entries))
    )
    yield types.SimpleNamespace(root=root, env=env, owner=owner)
    patch.undo()


@pytest.fixture
def engines():
    """The fake engines of a test; each is closed at its end."""
    made = []

    def make(script=None, **options):
        engine = FakeEngine(script, **options)
        made.append(engine)
        return engine

    yield make
    for engine in made:
        engine.close()


def allow(sock) -> None:
    """A check of a connection that lets every one through."""


def relay_to(engine: FakeEngine, kind=InferenceEngine.OLLAMA) -> RelayEngine:
    return RelayEngine(kind, engine.host, engine.port)


def gateway(site, engine, **options):
    """A started gateway service with the proxy to `engine` as its handler."""
    service = service_mod.GatewayService(
        site.kernel, clock=options.pop("clock", time.monotonic)
    )
    site.services.append(service)
    options.setdefault("engine_uids", frozenset({ME}))
    options.setdefault("head_seconds", 5.0)
    options.setdefault("idle_seconds", 5.0)
    proxy = Proxy(service, relay_to(engine), **options)
    service.start()
    site.proxy = proxy
    return service


def chat(model="llama3.1:8b", content="hi", **more) -> dict:
    return {"model": model, "messages": [{"role": "user", "content": content}], **more}


def post(site, body, *, path=CHAT, key=None, headers=(), method="POST", raw=None):
    """POST body (a dict, or raw bytes) with the caller's key; (status, headers,
    body bytes) of the reply."""
    data = raw if raw is not None else json.dumps(body).encode()
    sent = request(
        method, path, key=key or site.key, body=data,
        headers=("Content-Type: application/json", *headers),
    )  # fmt: skip
    return split(exchange(site, sent))


def events(body: bytes) -> list:
    """The events of a server-sent stream that came chunked: each data
    payload, [DONE] as a string, the others as objects."""
    pieces, rest = [], body
    while rest:
        size, _, rest = rest.partition(b"\r\n")
        length = int(size, 16)
        if length == 0:
            break
        pieces.append(rest[:length])
        rest = rest[length + 2 :]
    out = []
    for line in b"".join(pieces).decode().split("\n"):
        if line.startswith("data: "):
            payload = line[6:]
            out.append(payload if payload == "[DONE]" else json.loads(payload))
    return out


# -- the head budget, the accept, and the edges of the engine connection -------------------------


def late_head(delay, status=b"200 OK", ctype=b"application/json", chunked=False):
    """A script that reads the request, waits `delay`, and then sends the head."""

    def script(engine, conn, seen):
        time.sleep(delay)
        if chunked:
            from gateway_fakes import STREAM_HEAD

            conn.sendall(STREAM_HEAD + frame(sse(chunk_event("late"))))
            engine.peer_gone(conn, 5)
        else:
            conn.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Type: " + ctype
                         + b"\r\nContent-Length: 2\r\n\r\n{}")  # fmt: skip
            engine.peer_gone(conn, 5)

    return script


@pytest.mark.parametrize("chunked", [False, True])
def test_a_head_that_comes_after_the_connect_time_but_within_the_head_time_is_taken(
    engines, chunked
):
    engine = engines(late_head(1.6, chunked=chunked))
    started = time.monotonic()
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="application/json", connect_seconds=0.5,
                                     head_seconds=5, verify=allow)  # fmt: skip
    assert 1.4 < time.monotonic() - started < 3
    assert relayed.status == 200
    relayed.close()


def test_a_head_that_misses_the_head_time_is_cut_at_it_and_not_before_or_after(engines):
    from core.kernel.inference import RelayError

    engine = engines(late_head(5))
    started = time.monotonic()
    with pytest.raises(RelayError) as caught:
        relay_to(engine).relay(CHAT, b"{}", accept="application/json", connect_seconds=0.4,
                               head_seconds=1.5, verify=allow)  # fmt: skip
    assert caught.value.reason == "timeout"
    assert 1.3 < time.monotonic() - started < 2.4


def test_the_head_time_is_counted_from_the_end_of_the_check_and_stops_at_the_deadline(
    engines,
):
    from core.kernel.inference import RelayError

    engine = engines(late_head(5))

    def slow_verify(sock):
        time.sleep(0.6)  # the check takes time that is not the head's

    started = time.monotonic()
    with pytest.raises(RelayError) as caught:
        relay_to(engine).relay(CHAT, b"{}", accept="application/json", connect_seconds=2,
                               head_seconds=1.0, verify=slow_verify)  # fmt: skip
    assert caught.value.reason == "timeout"
    assert 1.4 < time.monotonic() - started < 2.4  # 0.6 for the check, then 1.0
    started = time.monotonic()
    with pytest.raises(RelayError):
        relay_to(engine).relay(CHAT, b"{}", accept="application/json", connect_seconds=2,
                               head_seconds=10, verify=slow_verify,
                               deadline=time.monotonic() + 1.0)  # fmt: skip
    assert 0.9 < time.monotonic() - started < 1.7  # the deadline, not the head time


def test_a_reply_that_takes_longer_than_the_connect_time_to_generate_is_served(
    site, engines
):
    engine = engines(late_head(0.9))
    gateway(site, engine, connect_seconds=0.3, head_seconds=5)
    # The model list is quick; the chat reply comes late, after the connect time.
    reply = completion()
    body = json.dumps(reply).encode()

    def script(eng, conn, seen):
        if seen.path == CHAT:
            time.sleep(0.9)
        conn.sendall(head_json(len(body)) + body)

    engine.script = script
    assert post(site, chat())[0] == 200


def test_the_hold_deadline_is_seen_by_disarm_whichever_comes_first():
    from core.kernel.inference import RelayHold

    hold = RelayHold()
    hold.arm(0.05)
    time.sleep(0.3)
    assert hold.disarm() is True and hold.expired and hold.aborted
    fresh = RelayHold()
    fresh.arm(30)
    assert fresh.disarm() is False and not fresh.aborted
    fresh._expire()  # a deadline taken back does nothing when its time comes
    assert not fresh.aborted and not fresh.expired
    for _ in range(300):  # a deadline of no time has fired when arm() returns
        now = RelayHold()
        now.arm(0)
        assert now.disarm() is True
        past = RelayHold()
        past.arm(-5)
        assert past.disarm() is True


def test_a_head_that_came_as_the_deadline_fell_is_late_not_closed(engines, monkeypatch):
    from core.kernel import inference as inference_mod

    engine = engines()
    relay = relay_to(engine)
    real = inference_mod.RelayHold.disarm

    def disarm(self):
        # The deadline falls just after the head was read, before it is taken back.
        with self._lock:
            self.aborted = self.expired = True
        return real(self)

    monkeypatch.setattr(inference_mod.RelayHold, "disarm", disarm)
    with pytest.raises(inference_mod.RelayError) as caught:
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2, head_seconds=5,
                    verify=allow)  # fmt: skip
    assert caught.value.reason == "timeout"


def test_a_model_list_has_one_deadline_for_the_connection_the_head_and_the_body(
    engines,
):
    def script(engine, conn, seen):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        try:
            for _ in range(100):
                time.sleep(0.15)
                conn.sendall(b" ")
        except OSError:
            engine.ended.set()

    engine = engines(script)

    def slow_verify(sock):
        time.sleep(0.4)

    started = time.monotonic()
    assert relay_to(engine).listing("/x", seconds=1.5, verify=slow_verify) is None
    taken = time.monotonic() - started
    # One deadline from the call: 1.5 seconds, however the time is spent. The
    # check took 0.4 of it, and a body time of its own of 1.5 seconds would end
    # at 1.9.
    assert 1.4 < taken < 1.75


def test_a_finish_after_an_abandon_writes_nothing_more():
    recorded = []
    exchange = make_exchange()
    exchange.proxy.record = lambda action, caller, facts, details: (
        recorded.append(details) or True
    )
    exchange._finish_after_abandon("client gone")
    assert exchange.finish("engine failed", "error") is True
    exchange._finish_after_abandon("timeout")
    assert [d["outcome"] for d in recorded] == ["client gone"]


def test_a_chunk_of_negative_size_from_the_engine_is_refused(engines):
    from core.kernel.inference import RelayError

    def script(engine, conn, seen):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                     b"Transfer-Encoding: chunked\r\n\r\n-3\r\nRAWFRAMING\r\n0\r\n\r\n")  # fmt: skip

    engine = engines(script)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    with pytest.raises(RelayError) as caught:
        relayed.read(2)
    assert caught.value.reason == "closed"
    relayed.close()


def test_an_address_that_is_not_loopback_is_refused_at_the_connection_too(
    engines, monkeypatch
):
    from core.kernel import inference as inference_mod

    engine = engines()
    relay = relay_to(engine)
    relay.host = "192.0.2.5"
    made = []
    monkeypatch.setattr(inference_mod.socket, "create_connection",
                        lambda *a, **k: made.append(a) or (_ for _ in ()).throw(OSError()))  # fmt: skip
    with pytest.raises(inference_mod.RelayError) as caught:
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=1, head_seconds=1,
                    verify=allow)  # fmt: skip
    assert caught.value.reason == "unreachable" and made == []


def test_a_connection_that_times_out_is_a_timeout_and_nothing_is_sent(
    engines, monkeypatch
):
    from core.kernel import inference as inference_mod

    engine = engines()
    relay = relay_to(engine)
    asked = []

    def late(address, seconds, *args, **kwargs):
        asked.append(seconds)
        raise TimeoutError("timed out")

    monkeypatch.setattr(inference_mod.socket, "create_connection", late)
    verified = []
    with pytest.raises(inference_mod.RelayError) as caught:
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=1, head_seconds=1,
                    verify=lambda sock: verified.append(1))  # fmt: skip
    assert caught.value.reason == "timeout"
    assert asked == [1] and verified == []


def test_a_socket_connected_to_itself_is_not_an_engine(engines, monkeypatch):
    from core.kernel import inference as inference_mod

    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    holder.close()
    selfie = socket.socket()
    selfie.bind(("127.0.0.1", port))
    selfie.connect(("127.0.0.1", port))  # a simultaneous open with itself
    assert selfie.getsockname() == selfie.getpeername()
    monkeypatch.setattr(
        inference_mod.socket, "create_connection", lambda *a, **k: selfie
    )
    relay = RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", port)
    called = []
    with pytest.raises(inference_mod.RelayError) as caught:
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=1, head_seconds=1,
                    verify=lambda sock: called.append(1))  # fmt: skip
    assert caught.value.reason == "unreachable" and called == []
    assert selfie.fileno() == -1  # and the socket is closed


# -- an engine that accepts late, or not at all -----------------------------------------------


def listener_that_accepts_after(delay):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    accepted = []

    def accept():
        if delay is not None:
            time.sleep(delay)
            accepted.append(server.accept()[0])

    threading.Thread(target=accept, daemon=True).start()
    return server, accepted


def test_a_connection_nobody_accepts_is_refused_after_the_wait_and_gets_no_byte(site):
    server, _accepted = listener_that_accepts_after(None)
    try:
        relay = RelayEngine(
            InferenceEngine.OLLAMA, "127.0.0.1", server.getsockname()[1]
        )
        service = service_mod.GatewayService(site.kernel)
        site.services.append(service)
        proxy = Proxy(service, relay, engine_uids=frozenset({ME}))
        started = time.monotonic()
        from core.kernel.inference import RelayError

        with pytest.raises(RelayError) as caught:
            relay.listing("/api/tags", seconds=5, verify=proxy.verify)
        assert caught.value.reason == "not accepted"
        assert 0.4 < time.monotonic() - started < 1.5  # the half second, not more
        conn, _ = server.accept()
        conn.settimeout(2)
        assert conn.recv(10) == b""  # closed, with no byte sent
        conn.close()
    finally:
        server.close()


def test_a_connection_the_engine_accepts_late_but_within_the_wait_is_taken(site):
    server, accepted = listener_that_accepts_after(0.2)
    try:
        relay = RelayEngine(
            InferenceEngine.OLLAMA, "127.0.0.1", server.getsockname()[1]
        )
        service = service_mod.GatewayService(site.kernel)
        site.services.append(service)
        proxy = Proxy(service, relay, engine_uids=frozenset({ME}))
        sock = socket.create_connection(("127.0.0.1", server.getsockname()[1]))
        started = time.monotonic()
        proxy.verify(sock)  # no exception: accepted at 0.2 s
        assert 0.1 < time.monotonic() - started < 0.9
        assert accepted
        sock.close()
    finally:
        server.close()


# -- a request that goes through --------------------------------------------------


def test_a_chat_completion_goes_to_the_engine_and_comes_back(site, engines):
    engine = engines()
    gateway(site, engine)
    status, headers, body = post(site, chat())
    assert status == 200
    assert headers["content-type"] == "application/json"
    reply = json.loads(body)
    assert reply["choices"][0]["message"] == {"role": "assistant", "content": "Hello!"}
    assert reply["choices"][0]["finish_reason"] == "stop"
    assert reply["usage"] == {
        "prompt_tokens": 10,
        "completion_tokens": 3,
        "total_tokens": 13,
    }
    (listed, sent) = engine.requests
    assert (listed.method, listed.path) == ("GET", "/api/tags")
    assert (sent.method, sent.path) == ("POST", CHAT)
    assert sent.json()["max_tokens"] == MAX_TOKENS
    assert sent.json()["messages"] == [{"role": "user", "content": "hi"}]


def test_a_streamed_chat_completion_is_relayed_event_by_event(site, engines):
    engine = engines(hello_stream())
    gateway(site, engine)
    status, headers, body = post(site, chat(stream=True))
    assert status == 200
    assert headers["content-type"] == "text/event-stream"
    assert headers["transfer-encoding"] == "chunked"
    got = events(body)
    assert got[-1] == "[DONE]"
    text = "".join(e["choices"][0]["delta"].get("content", "") for e in got[:-1])
    assert text == "Hello"
    assert got[-2]["choices"][0]["finish_reason"] == "stop"
    # The caller did not ask for the usage, so none reaches it.
    assert all("usage" not in e for e in got[:-1])
    sent = engine.requests[-1].json()
    assert sent["stream"] is True and sent["stream_options"] == {"include_usage": True}


# The thread that serves a connection writes the call entry before it ends. Every
# connection these tests wait on ends within seconds of its client leaving or its
# write failing; the bound only has to outlast that, and turns a hang into a failure.
ENTRY_SECONDS = 120


def call_written(site) -> None:
    """Wait until the connection's thread has ended, then check the call entry
    is in the log."""
    assert wait_for(lambda: site.services[-1]._active == {}, ENTRY_SECONDS), (
        f"a connection is still open after {ENTRY_SECONDS} seconds"
    )
    assert log_entries(site, "gateway_call")


def only_call(site) -> dict:
    (entry,) = log_entries(site, "gateway_call")
    return entry["details"]


def refusals(site) -> list[tuple]:
    """(reason, count) of each gateway_refused entry, once the service has
    written them."""
    site.services[-1].flush_refusals(force=True)
    return sorted((reason, count) for reason, _uid, _res, count in refused(site))


# -- what a request leaves behind, and what a wait counts ------------------------------------


def watchers() -> int:
    return sum(
        1 for t in threading.enumerate()
        if t.name in ("ngari-gateway-watch", "ngari-gateway-engine") and t.is_alive()
    )  # fmt: skip


def test_no_thread_of_a_request_is_left_when_the_request_ends(site, engines):
    engine = engines()
    gateway(site, engine)
    for body in (chat(), chat(stream=True), chat("signed-not-granted:7b")):
        post(site, body)
    engine.script = reply_json(b"not json")
    post(site, chat())
    engine.script = reply_stream([chunk_event("a")], done=False)
    post(site, chat(stream=True))
    assert wait_for(lambda: watchers() == 0, 5)


def test_the_key_is_checked_once_a_second_while_the_engine_has_not_answered(
    site, engines
):
    engine = engines(lambda e, c, s: e.release.wait(30))
    service = gateway(site, engine, head_seconds=30, total_floor=3.3, total_ceiling=3.3)
    real = service.recheck
    times = []

    def recheck(request, caller):
        times.append(time.monotonic())
        return real(request, caller)

    service.recheck = recheck
    status, _h, _b = post(site, chat())
    assert status == 504
    during = times[1:]
    assert 2 <= len(during) <= 4
    assert all(later - earlier >= 0.9 for earlier, later in itertools.pairwise(during))
    engine.release.set()


def test_a_stream_whose_pump_fails_is_cut_closed_and_recorded_as_a_failed_request(
    site, engines, monkeypatch
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.peer_gone(conn, 10)

    engine = engines(script)
    gateway(site, engine)

    def broken(self, relayed, sink):
        raise RuntimeError("secret text")

    monkeypatch.setattr(proxy_mod._Exchange, "relay_stream", broken)
    _s, _h, body = post(site, chat(stream=True))
    assert not body.endswith(b"0\r\n\r\n")  # no end in order
    assert engine.ended.wait(
        5
    )  # the engine's connection was closed by the stream's close
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "error",
    )
    assert wait_for(lambda: site.proxy.held() == 0)


def test_the_bytes_an_entry_counts_are_those_the_peer_took(site, engines, monkeypatch):
    took = []
    real = service_mod._Sink.write

    def write(self, data):
        ok = real(self, data) if len(took) < 2 else False
        if ok:
            took.append(len(data))
        return ok

    monkeypatch.setattr(service_mod._Sink, "write", write)
    engine = engines(reply_stream([chunk_event(f"t{i}") for i in range(6)]))
    gateway(site, engine)
    post(site, chat(stream=True))
    assert len(took) == 2
    call_written(site)
    assert only_call(site)["bytes_out"] == sum(took)
    assert only_call(site)["outcome"] == "client gone"


def test_a_body_that_is_not_json_by_its_type_is_counted_as_an_invalid_request(
    site, engines
):
    engine = engines()
    gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=b"{}",
                   headers=("Content-Type: text/plain",))  # fmt: skip
    assert split(exchange(site, sent))[0] == 415
    assert refusals(site) == [("invalid request", 1)]


STUB_PROXY = types.SimpleNamespace(
    engine=types.SimpleNamespace(
        new_hold=lambda: types.SimpleNamespace(abort=lambda: None)
    )
)


# -- more pieces: the counts, the tables, the threads and the edges of a request -------------


def test_the_highest_user_id_is_taken_and_the_next_is_not():
    assert proxy_mod.MAX_UID == 2**32 - 2
    assert proxy_mod.owner_uids({proxy_mod.ENGINE_UID_ENV: "4294967294"}) == {
        4294967294
    }
    with pytest.raises(proxy_mod.ProxyError):
        proxy_mod.owner_uids({proxy_mod.ENGINE_UID_ENV: "4294967295"})


def test_with_no_variable_the_owners_are_this_user_and_root():
    assert proxy_mod.owner_uids({}) == {os.geteuid(), 0}
    assert str(proxy_mod.ProxyError("engine uid")) == "engine uid"


def test_a_table_over_the_limit_is_an_error_and_one_at_it_is_read(
    tmp_path, monkeypatch
):
    assert proxy_mod.MAX_PROC_BYTES == 8 * 1024 * 1024
    table = tmp_path / "tcp"
    monkeypatch.setattr(proxy_mod, "MAX_PROC_BYTES", 100)
    table.write_text("x" * 100)
    assert proxy_mod._read_table(str(table)) == ["x" * 100]
    table.write_text("x" * 101)
    with pytest.raises(OSError):
        proxy_mod._read_table(str(table))


def test_a_table_of_many_chunks_is_read_whole_and_no_descriptor_is_left_open(tmp_path):
    import sys

    def word(ip):
        import ipaddress

        packed = ipaddress.ip_address(ip).packed
        return "".join(f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}"
                       for i in range(0, len(packed), 4))  # fmt: skip

    rows = [(f"{word('203.0.113.9')}:0050", "01", 1)] * 3000
    rows.append((f"{word('127.0.0.1')}:2CAA", "0A", 4242))
    (tmp_path / "tcp").write_text(table(rows))
    assert len(proxy_mod._read_table(str(tmp_path / "tcp"))) > 3000
    assert proxy_mod.listener_uids("127.0.0.1", 0x2CAA, str(tmp_path)) == {4242}
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        proxy_mod.listener_uids("127.0.0.1", 0x2CAA, str(tmp_path))
    assert len(os.listdir("/proc/self/fd")) == before


def test_a_row_needs_the_uid_field_and_the_header_is_no_row(tmp_path):
    import sys

    local = "".join(f"{int.from_bytes(bytes([127, 0, 0, 1])[i:i + 4], sys.byteorder):08X}"
                    for i in (0,))  # fmt: skip
    short = (
        f"   0: {local}:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    )
    exact = short + "   777"
    (tmp_path / "tcp").write_text(
        "  sl  local rem st tx rx tr tm retr uid\n" + short + "\n" + exact + "\n"
    )
    assert proxy_mod.listener_uids("127.0.0.1", 0x2CAA, str(tmp_path)) == {777}
    assert len(exact.split()) == 8 and len(short.split()) == 7


def test_a_table_that_is_a_pipe_is_refused_as_an_owner_problem_not_as_no_listener(
    site, engines, tmp_path
):
    os.mkfifo(tmp_path / "tcp")
    engine = engines()
    gateway(site, engine, proc=str(tmp_path))
    assert post(site, chat())[0] == 502
    assert refusals(site) == [("engine owner", 1)]


def test_a_reason_the_engine_client_does_not_name_is_closed():
    class Named(Exception):
        def __init__(self, reason):
            self.reason = reason

    for reason in ("unreachable", "timeout", "closed"):
        assert proxy_mod._relay_reason(Named(reason)) == reason
    for reason in ("weird", None, 5):
        assert proxy_mod._relay_reason(Named(reason)) == "closed"
    assert proxy_mod._relay_reason(ValueError("x")) == "closed"


def test_a_milliseconds_count_is_the_seconds_times_a_thousand_whole():
    assert proxy_mod._milliseconds(1.5) == 1500
    assert proxy_mod._milliseconds(0.0019) == 1


def test_places_are_counted_for_the_agent_and_in_all_and_each_is_given_back_once(
    site, engines
):
    engine = engines()
    service = gateway(site, engine, total=3)
    proxy = site.proxy
    a1 = proxy._admit("a", 2)
    a2 = proxy._admit("a", 2)
    assert proxy._admit("a", 2) is None  # the agent's two are taken
    b1 = proxy._admit("b", 2)
    assert proxy._admit("c", 2) is None  # the three in all are taken
    assert (proxy.held(), proxy.held("a"), proxy.held("b"), proxy.held("c")) == (
        3,
        2,
        1,
        0,
    )
    a1.release()
    a1.release()  # a second release gives nothing back
    assert (proxy.held(), proxy.held("a")) == (2, 1)
    assert proxy._admit("a", 1) is None  # a cap of 1 with one held
    a2.release()
    assert proxy.held("a") == 0 and "a" not in proxy._by_agent
    b1.release()
    assert proxy.held() == 0 and proxy._by_agent == {}
    assert proxy._admit("a", 1) is not None
    assert service


def test_the_threads_of_a_request_do_not_hold_the_process_open():
    import types

    exchange = types.SimpleNamespace(proxy=STUB_PROXY)
    assert proxy_mod._Opening(exchange).thread.daemon is True
    assert proxy_mod._Watch(exchange, None, lambda: False).thread.daemon is True


def test_an_opening_is_given_up_on_only_while_the_engine_has_not_answered():
    import types

    opening = proxy_mod._Opening(types.SimpleNamespace(proxy=STUB_PROXY))
    assert opening.abandon() is True
    answered = proxy_mod._Opening(types.SimpleNamespace(proxy=STUB_PROXY))
    answered.done.set()
    assert answered.abandon() is False


def test_the_engine_is_asked_for_the_kind_of_body_the_request_wants(site, engines):
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert engine.requests[-1].headers["accept"] == "application/json"
    assert post(site, chat(stream=True))[0] == 200
    assert engine.requests[-1].headers["accept"] == "text/event-stream"


def test_a_client_that_leaves_before_the_engine_answers_ends_the_engines_connection_at_once(
    site, engines
):
    def script(engine, conn, seen):
        engine.peer_gone(
            conn, 15
        )  # the engine has not answered, and waits for its peer

    engine = engines(script)
    gateway(site, engine, head_seconds=30)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        assert wait_for(lambda: len(engine.requests) == 2)
    assert engine.ended.wait(5)  # shut down by the proxy, not at the head deadline
    call_written(site)
    details = only_call(site)
    assert (details["outcome"], details["bytes_out"], details["prompt_tokens"],
            details["output_tokens"], details["tools_removed"]) == ("client gone", 0, None, None, 0)  # fmt: skip
    assert wait_for(lambda: site.proxy.held() == 0)


def test_an_engine_that_answers_as_the_client_leaves_is_closed_and_its_place_given_back(
    site, engines
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        engine.release.wait(20)
        try:
            conn.sendall(STREAM_HEAD + frame(sse(chunk_event("late"))))
        except OSError:
            pass
        engine.peer_gone(conn, 10)

    engine = engines(script)
    gateway(site, engine, head_seconds=30)
    with connect(site) as sock:
        sock.sendall(request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                             headers=("Content-Type: application/json",)))  # fmt: skip
        assert wait_for(lambda: len(engine.requests) == 2)
    call_written(site)
    engine.release.set()
    assert wait_for(lambda: site.proxy.held() == 0)
    assert engine.ended.wait(10)


def test_the_key_is_checked_once_a_second_and_a_long_stream_goes_through(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        for i in range(11):
            conn.sendall(frame(sse(chunk_event(f"t{i}"))))
            time.sleep(0.2)
        conn.sendall(
            frame(sse(chunk_event("", finish="stop")))
            + frame(sse("[DONE]"))
            + b"0\r\n\r\n"
        )

    engine = engines(script)
    service = gateway(site, engine)
    real = service.recheck
    times = []

    def recheck(request, caller):
        times.append(time.monotonic())
        return real(request, caller)

    service.recheck = recheck
    got = events(post(site, chat(stream=True))[2])
    assert got[-1] == "[DONE]"  # 2.2 seconds, and every check passed
    during = times[1:]  # the first is the one before the engine
    assert 1 <= len(during) <= 4
    assert all(later - earlier >= 0.9 for earlier, later in itertools.pairwise(during))


def test_a_reply_that_cannot_be_recorded_at_its_failure_is_a_503(
    site, engines, monkeypatch
):
    engine = engines(reply_json(b"not json"))
    service = gateway(site, engine)
    real = service.record
    monkeypatch.setattr(
        service, "record",
        lambda action, *a, **k: False if action == "gateway_call" else real(action, *a, **k),
    )  # fmt: skip
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")


# -- the audit log that cannot take an entry stops the gateway --------------------------------


def posted(engine) -> list:
    """The requests the engine had that carry a prompt."""
    return [seen for seen in engine.requests if seen.method == "POST"]


def stopped_gateway(site, engine, monkeypatch):
    """A gateway on a clock the test moves, whose flusher does not run on its
    own, and the stand-in for the kernel's audit method."""
    monkeypatch.setattr(service_mod, "FLUSH_POLL_SECONDS", 3600.0)
    clock = base.Clock()
    service = gateway(site, engine, clock=clock)
    return service, clock, base.faulty(site, monkeypatch, failing=())


def test_a_call_whose_end_entry_fails_stops_the_gateway_until_a_probe_writes_the_entry(
    site, engines, monkeypatch
):
    engine = engines(reply_json(completion()))
    service, clock, audit = stopped_gateway(site, engine, monkeypatch)
    audit.failing = {"gateway_call"}
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    (start,) = log_entries(site, "gateway_request")
    audit.failing = ()
    asked = len(posted(engine))
    status, headers, body = post(site, chat())
    assert (status, headers["retry-after"]) == (503, "5")
    assert len(posted(engine)) == asked and "gateway_request" not in audit.calls[1:]
    clock.value += service_mod.PROBE_FIRST
    service.flush_refusals()
    (entry,) = log_entries(site, "gateway_audit_failed")
    assert (entry["details"]["calls"], entry["details"]["entries"]) == (1, 1)
    assert entry["details"]["ids"] == [start["details"]["id"]]
    assert post(site, chat())[0] == 200
    assert refusals(site) == [("audit failed", 1)]


def test_a_stream_whose_end_entry_fails_is_cut_and_stops_the_gateway(
    site, engines, monkeypatch
):
    engine = engines()
    service, _clock, audit = stopped_gateway(site, engine, monkeypatch)
    audit.failing = {"gateway_call"}
    _s, _h, body = post(site, chat(stream=True))
    assert body.rstrip().endswith(
        b'data: {"error":{"message":"unavailable","type":"gateway_error"}}'
    )
    assert b"[DONE]" not in body and not body.endswith(b"0\r\n\r\n")
    assert wait_for(lambda: service._outage.stopped)
    audit.failing = ()
    assert post(site, chat(stream=True))[0] == 503
    (start,) = log_entries(site, "gateway_request")
    assert service._outage.details()["ids"] == [start["details"]["id"]]


def test_a_request_given_up_on_whose_call_entry_fails_stops_the_gateway(
    site, monkeypatch
):
    service = base.a_service(site)
    audit = base.faulty(site, monkeypatch, failing={"gateway_call"})
    exchange = make_exchange()
    exchange.proxy.record = lambda action, caller, facts, details, **k: service.record(
        action, caller.agent, details, actor=caller.agent,
        who={"sponsor": "s", "manifest": "x"}, **k,
    )  # fmt: skip
    exchange._finish_after_abandon("client gone")
    assert audit.calls == ["gateway_call"]
    assert service._outage.stopped is True
    assert service._outage.details()["ids"] == ["id"]


def test_a_call_under_way_runs_to_its_end_while_the_gateway_is_stopped(
    site, engines, monkeypatch
):
    from gateway_fakes import STREAM_HEAD

    def script(engine, conn, seen):
        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.release.wait(10)
        conn.sendall(
            frame(sse(chunk_event("", finish="stop")))
            + frame(sse("[DONE]"))
            + b"0\r\n\r\n"
        )

    engine = engines(script)
    service, _clock, audit = stopped_gateway(site, engine, monkeypatch)
    held = []
    thread = threading.Thread(target=lambda: held.append(post(site, chat(stream=True))))
    thread.start()
    assert wait_for(lambda: len(posted(engine)) == 1)
    audit.failing = {"gateway_models_listed"}
    assert split(exchange(site, request(key=site.key)))[0] == 503
    audit.failing = ()
    assert service._outage.stopped is True
    status, headers, _body = post(site, chat())
    assert (status, headers["retry-after"]) == (503, "5")
    assert len(posted(engine)) == 1
    engine.release.set()
    thread.join(10)
    assert events(held[0][2])[-1] == "[DONE]"
    assert only_call(site)["outcome"] == "ok"
    assert service._outage.stopped is True  # a call that ended is not a probe
    assert service._outage.details()["calls"] == 0


def test_a_request_admitted_before_the_stop_is_refused_at_its_start_entry(
    site, engines, monkeypatch
):
    engine = engines()
    service, _clock, audit = stopped_gateway(site, engine, monkeypatch)
    real = site.proxy.meter.reserve

    def reserve(*args):
        held = real(*args)
        audit.failing = None
        assert service._record("gateway_refused", "-", {}) is False
        audit.failing = ()
        return held

    monkeypatch.setattr(site.proxy.meter, "reserve", reserve)
    status, headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert "retry-after" not in headers
    assert posted(engine) == []
    assert "gateway_request" not in audit.calls
    assert log_entries(site, "gateway_request") == []
    assert site.proxy.meter.usage().get("CEO", {}).get("requests", 0) == 0
    assert service._outage.details()["entries"] == 1  # the refused start is no failure
    assert log_entries(site, "gateway_refused") == []  # held while stopped
    assert refusals(site) == [("not recorded", 1)]  # written after the probe
    assert len(log_entries(site, "gateway_audit_failed")) == 1


def test_a_start_entry_whose_sync_fails_is_named_in_the_outage_entry_and_never_reached_the_engine(
    site, engines, monkeypatch
):
    import errno

    engine = engines()
    service, clock, _audit = stopped_gateway(site, engine, monkeypatch)
    failing = []
    real = os.fsync

    def sync(fd):
        if failing and os.readlink(f"/proc/self/fd/{fd}").endswith("audit.log"):
            raise OSError(errno.EIO, "I/O error")
        return real(fd)

    monkeypatch.setattr(os, "fsync", sync)
    failing.append(1)
    status, _headers, body = post(site, chat())
    failing.clear()
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert posted(engine) == []
    (start,) = log_entries(site, "gateway_request")  # its bytes reached the file
    assert service._outage.stopped is True
    clock.value += service_mod.PROBE_FIRST
    service.flush_refusals()
    (entry,) = log_entries(site, "gateway_audit_failed")
    assert entry["details"]["refused_ids"] == [start["details"]["id"]]
    assert (entry["details"]["ids"], entry["details"]["calls"]) == ([], 0)
    assert post(site, chat())[0] == 200


def test_a_meter_that_cannot_write_does_not_stop_the_gateway(
    site, engines, monkeypatch
):
    engine = engines()
    service, _clock, _audit = stopped_gateway(site, engine, monkeypatch)
    real = proxy_mod.meter_mod._replace_file
    monkeypatch.setattr(
        proxy_mod.meter_mod, "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )  # fmt: skip
    status, headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert "retry-after" not in headers
    assert service._outage.stopped is False
    monkeypatch.setattr(proxy_mod.meter_mod, "_replace_file", real)
    assert post(site, chat())[0] == 200
    assert log_entries(site, "gateway_audit_failed") == []


def test_a_connection_that_cannot_be_made_is_unreachable_in_the_entry(
    site, engines, tmp_path
):
    import hashlib

    weights = tmp_path / "w.bin"
    weights.write_bytes(b"w")
    entry = {"name": "qwen3:32b", "sha256": hashlib.sha256(b"w").hexdigest(), "size": 1}
    (site.models_dir / mm.MANIFEST_FILE).write_text(
        json.dumps(mm.sign_manifest(site.owner, [entry]))
    )
    engine = engines()
    service = service_mod.GatewayService(site.kernel)
    site.services.append(service)
    proxy = Proxy(service, relay_to(engine, InferenceEngine.LLAMA_CPP),
                  model_files={"qwen3:32b": weights}, engine_uids=frozenset({ME}))  # fmt: skip
    service.start()
    site.proxy = proxy
    engine.close()
    proxy._check_owner = lambda: (
        None
    )  # the port was taken between the check and the call
    status, _h, body = post(site, chat("qwen3:32b"))
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine failed")
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "unreachable",
    )


def test_a_reply_that_stalls_in_its_body_is_a_504_and_the_engine_is_closed(
    site, engines
):
    def script(engine, conn, seen):
        body = json.dumps(completion()).encode()
        conn.sendall(head_json(len(body)) + body[:20])
        engine.peer_gone(conn, 10)

    engine = engines(script)
    gateway(site, engine, idle_seconds=0.5)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert only_call(site)["outcome"] == "timeout"
    assert engine.ended.wait(5)


def test_a_reply_over_the_limit_is_cut_at_once_and_the_engine_is_closed(site, engines):
    def script(engine, conn, seen):
        conn.sendall(head_json(50_000_000))
        try:
            for _ in range(500):
                conn.sendall(b"x" * 65536)
        except OSError:
            engine.ended.set()

    engine = engines(script)
    gateway(site, engine, max_reply=100_000)
    assert post(site, chat())[0] == 502
    assert engine.ended.wait(10)
    assert only_call(site)["reason"] == "oversized"


def test_a_whole_reply_that_is_cut_by_the_peer_or_the_key_after_its_head_ends_the_engines_request(
    site, engines
):
    def script(engine, conn, seen):
        body = json.dumps(completion()).encode()
        conn.sendall(head_json(len(body)) + body[:20])
        engine.peer_gone(conn, 15)

    engine = engines(script)
    gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        assert wait_for(lambda: len(engine.requests) == 2)
        time.sleep(0.4)
        suspension_path(site.store, "CEO").parent.mkdir(exist_ok=True)
        suspension_path(site.store, "CEO").write_text("{}")
        status, _h, body = split(read_all(sock))
    assert status == 401 and body == base.FIXED_401.partition(b"\r\n\r\n")[2]
    assert engine.ended.wait(5)
    assert only_call(site)["outcome"] == "refused"


def test_a_client_that_leaves_in_the_middle_of_a_whole_reply_closes_the_engine(
    site, engines
):
    def script(engine, conn, seen):
        body = json.dumps(completion()).encode()
        conn.sendall(head_json(len(body)) + body[:20])
        engine.peer_gone(conn, 15)

    engine = engines(script)
    gateway(site, engine)
    with connect(site) as sock:
        sock.sendall(request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                             headers=("Content-Type: application/json",)))  # fmt: skip
        assert wait_for(lambda: len(engine.requests) == 2)
        time.sleep(0.4)
    assert engine.ended.wait(5)
    call_written(site)
    assert only_call(site)["outcome"] == "client gone"


def test_what_follows_done_in_a_stream_is_not_read_or_relayed(site, engines):
    tail = sse(chunk_event("AFTER-DONE")) + sse("[DONE]")
    engine = engines(reply_stream([chunk_event("a"), chunk_event("", finish="stop"),
                                   sse("[DONE]") + tail], done=False))  # fmt: skip
    gateway(site, engine)
    _s, _h, body = post(site, chat(stream=True))
    assert b"AFTER-DONE" not in body
    assert events(body).count("[DONE]") == 1
    assert only_call(site)["outcome"] == "ok"


def test_an_engine_whose_stream_is_malformed_is_closed_not_waited_for(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(b"data: {bad json}\n\n"))
        engine.peer_gone(conn, 10)

    engine = engines(script)
    gateway(site, engine)
    got = events(post(site, chat(stream=True))[2])
    assert got[-1]["error"]["message"] == "engine failed"
    assert engine.ended.wait(5)


def test_a_proxy_is_given_an_engine_of_the_engine_class_only(site):
    service = service_mod.GatewayService(site.kernel)
    site.services.append(service)
    with pytest.raises(TypeError):
        Proxy(service, object())
    with pytest.raises(TypeError):
        Proxy(service, "127.0.0.1")


# -- the pieces of the proxy, one by one --------------------------------------------------


def counted(site) -> dict:
    """The refusals written so far, by reason, with their counts added up."""
    total: dict = {}
    for reason, count in refusals(site):
        total[reason] = total.get(reason, 0) + count
    return total


def test_the_smaller_of_the_agents_limit_and_the_models_holds_and_none_is_the_default():
    limit = Proxy._limit
    assert (
        limit(
            {"agent": {"max_tokens": 5}, "model": {"max_tokens": 3}}, "max_tokens", 10
        )
        == 3
    )
    assert (
        limit(
            {"agent": {"max_tokens": 3}, "model": {"max_tokens": 5}}, "max_tokens", 10
        )
        == 3
    )
    assert limit({"agent": {"max_tokens": 5}, "model": {}}, "max_tokens", 10) == 5
    assert limit({"agent": {}, "model": {"max_tokens": 4}}, "max_tokens", 10) == 4
    assert limit({"agent": {}, "model": {}}, "max_tokens", 10) == 10
    assert limit({}, "concurrent", 2) == 2
    assert limit({"agent": {"concurrent": 3}, "model": {}}, "max_tokens", 7) == 7


def test_a_manifest_that_does_not_check_when_the_proxy_reads_it_is_a_401_of_its_reason(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    ManifestError = proxy_mod.ManifestError
    for raised, reason in (("suspended", "suspended"), ("paused", "paused"),
                           ("expired", "not sponsored"), ("unreadable", "not sponsored")):  # fmt: skip

        def fails(store, agent, *a, _r=raised):
            raise ManifestError("x", _r)

        monkeypatch.setattr(proxy_mod, "check_agent", fails)
        before = counted(site).get(reason, 0)
        status, _h, body = post(site, chat())
        assert status == 401 and body == base.FIXED_401.partition(b"\r\n\r\n")[2], (
            raised
        )
        assert counted(site)[reason] == before + 1, raised
    monkeypatch.setattr(
        proxy_mod, "check_agent", lambda *a: (_ for _ in ()).throw(KeyError("x"))
    )
    assert post(site, chat())[0] == 401
    assert engine.requests == []


def test_a_manifest_that_is_not_the_one_the_key_was_minted_for_is_a_401(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    real = proxy_mod.check_agent
    monkeypatch.setattr(proxy_mod, "check_agent",
                        lambda *a: {**real(*a), "sha256": "0" * 64})  # fmt: skip
    assert post(site, chat())[0] == 401
    assert refusals(site) == [("superseded", 1)]
    assert engine.requests == []


def test_a_grant_that_fails_is_a_403_for_a_model_and_a_401_for_a_manifest(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    ManifestError = proxy_mod.ManifestError
    for raised, status, reason in (("model not listed", 403, "model not listed"),
                                   ("no models", 403, "model not listed"),
                                   ("suspended", 401, "suspended"), ("paused", 401, "paused"),
                                   ("expired", 401, "not sponsored")):  # fmt: skip

        def fails(*a, _r=raised):
            raise ManifestError("x", _r)

        monkeypatch.setattr(proxy_mod, "model_grant", fails)
        before = counted(site).get(reason, 0)
        assert post(site, chat())[0] == status, raised
        assert counted(site)[reason] == before + 1, raised
    assert engine.requests == []


def test_a_signing_check_that_fails_in_any_way_refuses_the_model(site, engines):
    engine = engines()
    service = gateway(site, engine)

    class Broken:
        def enforced(self):
            raise OSError("secret")

        def entry(self, name):
            raise AssertionError("not reached")

    service.models = Broken()
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (403, "model not verified")
    assert refusals(site) == [("model refused", 1)]

    class BrokenEntry:
        def enforced(self):
            return True

        def entry(self, name):
            raise KeyError("secret")

    service.models = BrokenEntry()
    assert post(site, chat())[0] == 403
    assert engine.requests == []


@pytest.mark.parametrize(
    ("entry", "ok"),
    [
        ({"name": "llama3.1:8b", "digest": OLLAMA_DIGEST, "size": 1}, True),
        ({"name": "llama3.1:8b", "digest": "sha256:" + OLLAMA_DIGEST, "size": 1}, True),
        ({"name": "llama3.1:8b", "digest": OLLAMA_DIGEST.upper(), "size": 1}, True),
        ({"name": "llama3.1:8b", "digest": OLLAMA_DIGEST, "size": 1.0}, False),
        ({"name": "llama3.1:8b", "digest": OLLAMA_DIGEST, "size": True}, False),
        ({"name": "llama3.1:8b", "digest": 5, "size": 1}, False),
        ({"name": "llama3.1:8b", "size": 1}, False),
        ({"name": "llama3.1:7b", "digest": OLLAMA_DIGEST, "size": 1}, False),
    ],
)  # fmt: skip
def test_the_digest_and_size_in_the_engines_list_are_read_as_ollama_gives_them(
    site, engines, entry, ok
):
    engine = engines()
    engine.tags = json.dumps({"models": [entry, "x", 5, None]}).encode()
    gateway(site, engine)
    assert post(site, chat())[0] == (200 if ok else 403)


@pytest.mark.parametrize(
    "listing", [b"not json", b"[]", b'{"models":"x"}', b'{"models":5}', b"{}"]
)
def test_a_model_list_that_is_not_in_the_form_verifies_nothing(site, engines, listing):
    engine = engines()
    engine.tags = listing
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine unavailable")
    assert refusals(site) == [("engine list failed", 1)]
    assert [r.path for r in engine.requests] == ["/api/tags"]
    assert log_entries(site, "gateway_request", "gateway_call") == []
    assert site.proxy.held() == 0
    assert site.proxy.meter.usage() == {}


def test_a_model_list_in_the_form_that_lacks_the_model_is_a_model_not_verified(
    site, engines
):
    engine = engines()
    engine.tags = b'{"models": []}'
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (403, "model not verified")
    assert refusals(site) == [("model refused", 1)]


def test_the_media_type_of_the_engines_reply_may_carry_a_charset_and_any_case(
    site, engines
):
    body = json.dumps(completion()).encode()

    def script(engine, conn, seen):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n"
                     b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)  # fmt: skip

    engine = engines(script)
    gateway(site, engine)
    assert post(site, chat())[0] == 200


def test_a_reply_of_exactly_the_size_limit_is_taken_and_one_byte_more_is_not(
    site, engines
):
    body = json.dumps(completion("x" * 100)).encode()
    engine = engines(reply_json(body))
    gateway(site, engine, max_reply=len(body))
    assert post(site, chat())[0] == 200
    site.proxy.max_reply = len(body) - 1
    assert post(site, chat())[0] == 502


def test_a_stream_of_exactly_the_size_limit_is_taken_and_one_byte_more_is_not(
    site, engines
):
    sent = [sse(chunk_event("a")), sse(chunk_event("", finish="stop")), sse("[DONE]")]
    size = sum(len(e) for e in sent)
    engine = engines(reply_stream(sent[:-1]))
    gateway(site, engine, max_stream=size)
    assert events(post(site, chat(stream=True))[2])[-1] == "[DONE]"
    site.proxy.max_stream = size - 1
    got = events(post(site, chat(stream=True))[2])
    assert got[-1]["error"]["message"] == "engine failed"


def test_a_line_of_exactly_the_line_limit_is_taken_and_one_byte_more_is_not(
    site, engines
):
    sent = [sse(chunk_event("a")), sse(chunk_event("", finish="stop"))]
    line = max(len(e) for e in sent) - 2  # `data: {...}` with no blank line
    engine = engines(reply_stream(sent))
    gateway(site, engine, max_line=line)
    assert events(post(site, chat(stream=True))[2])[-1] == "[DONE]"
    site.proxy.max_line = line - 1
    assert (
        events(post(site, chat(stream=True))[2])[-1]["error"]["message"]
        == "engine failed"
    )


def test_a_last_line_of_a_stream_with_no_newline_is_read(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        conn.sendall(frame(sse(chunk_event("a")) + sse(chunk_event("", finish="stop"))))
        conn.sendall(frame(b"data: [DONE]") + b"0\r\n\r\n")

    engine = engines(script)
    gateway(site, engine)
    got = events(post(site, chat(stream=True))[2])
    assert got[-1] == "[DONE]" and len(got) == 3


def test_the_bytes_the_entry_counts_are_those_sent_to_the_peer(site, engines):
    engine = engines()
    gateway(site, engine)
    _s, _h, body = post(site, chat(stream=True))
    pieces, rest = [], body
    while True:
        size, _, rest = rest.partition(b"\r\n")
        if int(size, 16) == 0:
            break
        pieces.append(rest[: int(size, 16)])
        rest = rest[int(size, 16) + 2 :]
    sent = b"".join(pieces)
    assert sent.endswith(b"data: [DONE]\n\n")
    # The entry is written before the last piece, which it does not count.
    assert only_call(site)["bytes_out"] == len(sent) - len(b"data: [DONE]\n\n")
    _s, _h, whole = post(site, chat())
    assert log_entries(site, "gateway_call")[-1]["details"]["bytes_out"] == len(whole)


def test_a_request_past_its_total_time_while_the_engine_has_not_answered_is_a_504(
    site, engines
):
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30, total_floor=0.6, total_ceiling=0.6)
    started = time.monotonic()
    status, _h, body = post(site, chat())
    assert time.monotonic() - started < 5
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == ("timeout", "-")
    engine.release.set()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_the_call_entry_is_written_once_and_its_place_is_given_back_once(site, engines):
    engine = engines()
    gateway(site, engine)
    for _ in range(3):
        assert post(site, chat())[0] == 200
    assert len(log_entries(site, "gateway_call")) == 3
    assert site.proxy.held() == 0 and site.proxy.held("CEO") == 0


def test_the_manifests_concurrent_limit_replaces_the_two_for_an_agent(
    site, engines, monkeypatch
):
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    real = proxy_mod.model_grant
    monkeypatch.setattr(
        proxy_mod, "model_grant",
        lambda *a: {"agent": {"concurrent": 1, "max_tokens": 50}, "model": {"concurrent": 4}},
    )  # fmt: skip
    socks = hold(site, 1, engine)
    try:
        assert wait_for(lambda: site.proxy.held("CEO") == 1)
        assert post(site, chat())[0] == 429
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()
    monkeypatch.setattr(proxy_mod, "model_grant", real)
    assert wait_for(lambda: site.proxy.held() == 0)


def test_the_tokens_a_manifest_allows_are_what_the_engine_is_asked_for(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    monkeypatch.setattr(proxy_mod, "model_grant",
                        lambda *a: {"agent": {"max_tokens": 50}, "model": {"max_tokens": 30}})  # fmt: skip
    assert post(site, chat())[0] == 200
    assert engine.requests[-1].json()["max_tokens"] == 30
    assert post(site, chat(max_tokens=31))[0] == 400
    assert post(site, chat(max_tokens=30))[0] == 200
    monkeypatch.setattr(proxy_mod, "model_grant", lambda *a: {"agent": {}, "model": {}})
    assert post(site, chat())[0] == 200
    assert engine.requests[-1].json()["max_tokens"] == 4096
    assert post(site, chat(max_tokens=4097))[0] == 400


# -- the pages say what the code does ----------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
DOC = " ".join((ROOT / "docs" / "GATEWAY.md").read_text().split())
AUDIT_DOC = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())


def test_every_reply_the_proxy_gives_is_on_the_page_with_its_status():
    table = DOC.split("### Replies and errors", 1)[1].split(" ### ", 1)[0]
    rows = re.findall(r"\| (\d{3}) \| ([^|]+) \|", table)
    page = {(int(status), message.strip()) for status, message in rows}
    expected = {(401, "`unauthorized`"), (413, "`request too large`"),
                (415, "`unsupported media type`")}  # fmt: skip
    for status, words in proxy_mod.REPLIES.values():
        if words is not None:
            expected.add((status, f"`{words}`"))
    for status, words in proxy_mod.FAILURES.values():
        expected.add((status, f"`{words}`"))
    expected.add(
        (400, ", ".join(f"`{m}`" for m in sorted_like_page(wire_mod.INVALID_MESSAGES)))
    )
    assert page == expected


def sorted_like_page(messages) -> list[str]:
    order = ["invalid json", "unsupported field", "invalid field", "max_tokens over limit",
             "too many messages", "too many tools"]  # fmt: skip
    assert set(order) == set(messages)
    return order


def test_every_reason_the_proxy_counts_a_refusal_under_is_a_reason_of_the_service():
    for reason in proxy_mod.REPLIES:
        assert reason in service_mod.REFUSAL_REASONS, reason
    for reason in ("invalid request", "not recorded", "no place"):
        assert reason in proxy_mod.REPLIES


def test_the_limits_the_page_gives_for_the_engine_are_the_ones_in_the_code():
    for text in (
        "| Time to connect | 5 seconds |",
        "| Time for a connection to be listed and accepted, for its owner to be read | half a second |",
        "| The model list, from the call to the end of its body | 5 seconds, 4194304 bytes |",
        "| The engine's reply head to a request that streams, to its first byte, from the end of the check of the owner | up to 420 seconds (120 and 300 together), or the time the request has left |",
        "| The engine's reply head to a request that does not stream | the time the request has left |",
        "| The first piece of a stream's body after a head that came before it | 300 seconds, or the time the request has left |",
        "| Longest silence between two later pieces of a reply | 60 seconds |",
        "| Time one request may last, from the start of its exchange with the engine | derived from its output tokens: 600 to 3600 seconds (below) |",
        "| Time to write to the client | 10 seconds |",
        "| Time for the client to send its head and its body | 3 and 30 seconds (the service) |",
        "| A reply that does not stream | 8388608 bytes |",
        "| A stream | 33554432 bytes, a line of at most 262144 |",
        "total = min(3600, max(600, max_tokens / rate + 120))",
        "`NGARI_GATEWAY_MIN_TOKENS_PER_SECOND`, from 0.1 to 100",
        "is 2168 seconds",
    ):
        assert text in DOC, text
    assert (proxy_mod.CONNECT_SECONDS, proxy_mod.HEAD_SECONDS) == (5.0, 120.0)
    assert (proxy_mod.FIRST_SECONDS, proxy_mod.IDLE_SECONDS) == (300.0, 60.0)
    assert (proxy_mod.MIN_TOKENS_PER_SECOND, proxy_mod.LOAD_ALLOWANCE) == (2.0, 120.0)
    assert (proxy_mod.TOTAL_FLOOR, proxy_mod.TOTAL_CEILING) == (600.0, 3600.0)
    assert (proxy_mod.RATE_LEAST, proxy_mod.RATE_MOST) == (0.1, 100.0)
    assert proxy_mod.RATE_ENV == "NGARI_GATEWAY_MIN_TOKENS_PER_SECOND"
    assert (service_mod.HEAD_SECONDS, service_mod.BODY_SECONDS) == (3.0, 30.0)
    assert service_mod.WRITE_SECONDS == 10.0
    assert (proxy_mod.MAX_REPLY_BYTES, proxy_mod.MAX_STREAM_BYTES) == (
        8 * 1024**2,
        32 * 1024**2,
    )
    assert proxy_mod.MAX_LINE_BYTES == 262144
    assert proxy_mod.LIST_SECONDS == 5.0
    from core.kernel.inference import RELAY_LIST_BYTES

    assert RELAY_LIST_BYTES == 4194304
    assert (proxy_mod.POLL_SECONDS, proxy_mod.RECHECK_SECONDS) == (0.25, 1.0)
    for text in ("at most 2 requests with the engine for one agent, and 8 in all",
                 "every quarter second", "4096 when it sets none",
                 "`NGARI_ENGINE_UID`", "at most 16 calls", "At most 32 calls are held",
                 "arguments at most 262144 bytes", "1 to 256 messages"):  # fmt: skip
        assert text in DOC.replace("\n", " "), text
    assert (proxy_mod.PER_AGENT, proxy_mod.TOTAL) == (2, 8)
    assert (wire_mod.MAX_MESSAGES, wire_mod.MAX_TOOLS, wire_mod.MAX_PARTS) == (
        256,
        64,
        64,
    )
    assert (wire_mod.MAX_HELD, wire_mod.MAX_TOOL_BYTES) == (32, 262144)
    assert proxy_mod.ENGINE_UID_ENV == "NGARI_ENGINE_UID"
    assert proxy_mod.DEFAULT_MAX_TOKENS == 4096
    assert f"a description is at most {wire_mod.MAX_DESCRIPTION} characters" in DOC
    assert proxy_mod.VERIFY_TRIES * proxy_mod.VERIFY_WAIT == 0.5
    assert "does not accept within half a second" in DOC


def test_every_field_the_page_lists_for_a_request_is_a_field_the_code_takes():
    page = (ROOT / "docs" / "GATEWAY.md").read_text()
    rows = dict(re.findall(r"^\| (Chat|Completion) \| (.+) \|$", page, re.MULTILINE))
    assert set(re.findall(r"`([a-z_]+)`", rows["Chat"])) == set(wire_mod.CHAT_FIELDS)
    assert set(re.findall(r"`([a-z_]+)`", rows["Completion"])) == set(
        wire_mod.COMPLETION_FIELDS
    )


def test_every_proxy_action_and_its_details_are_on_the_audit_page():
    section = AUDIT_DOC.split("## Gateway proxy entries", 1)[1].split(" ## ", 1)[0]
    details = {
        "gateway_request": ("id", "key", "uid", "pid", "model", "engine", "stream",
                            "max_tokens", "bytes_in", "reserved", "epoch", "seq",
                            "state", "at", "day"),
        "gateway_call": ("id", "outcome", "reason", "stream", "prompt_tokens",
                         "output_tokens", "bytes_out", "tools_removed", "ms",
                         "reserved", "charged", "epoch", "seq", "state", "at", "day"),
        "gateway_tool_removed": ("id", "tool", "reason", "check"),
    }  # fmt: skip
    for action, names in details.items():
        assert f"`{action}`" in section
        for name in names:
            assert f"`{name}`" in section, (action, name)
    for outcome in proxy_mod.OUTCOMES:
        assert f"`{outcome}`" in section, outcome
    for reason in proxy_mod.FAIL_REASONS:
        assert f"`{reason}`" in section, reason
    assert (proxy_mod.REQUEST, proxy_mod.CALL, proxy_mod.TOOL_REMOVED) == tuple(details)


def test_the_entries_written_have_the_details_the_page_names(site, engines):
    engine = engines(reply_json(completion(tool_calls=[call("nope", "{}")])))
    gateway(site, engine)
    assert post(site, chat(tools=[WEATHER]))[0] == 200
    for action, names in (
        ("gateway_request", {"id", "key", "uid", "pid", "model", "engine", "stream",
                             "max_tokens", "bytes_in", "reserved", "epoch", "seq",
                             "state", "at", "day"}),
        ("gateway_call", {"id", "outcome", "reason", "stream", "prompt_tokens",
                          "output_tokens", "bytes_out", "tools_removed", "ms",
                          "reserved", "charged", "epoch", "seq", "state", "at", "day"}),
        ("gateway_tool_removed", {"id", "tool", "reason", "check"}),
    ):  # fmt: skip
        (entry,) = log_entries(site, action)
        assert set(entry["details"]) - {"sponsor", "manifest"} == names, action


def test_the_engine_kinds_the_page_names_are_the_kinds_the_code_has():
    for kind in InferenceEngine:
        assert f"`{kind.value}`" in AUDIT_DOC.split("## Gateway proxy entries", 1)[1]


# -- the connection check and the engine client, edge by edge ----------------------------------


def test_only_an_accepted_established_row_of_the_exact_connection_counts(tmp_path):
    here, there = f"{word('127.0.0.1')}:2CAA", f"{word('127.0.0.1')}:D000"
    tail = "00000000:00000000 00:00000000 00000000"
    lines = [
        # a state that is not established, with the right addresses
        f"   0: {here} {there} 06 {tail}   111        0 1000 1 0",
        # a row of nine fields has no inode: it is no row
        f"   1: {here} {there} 01 {tail}   333        0",
        # a connection nothing has accepted yet: inode 0 and the listener's uid
        f"   2: {here} {there} 01 {tail}   444        0 0 1 0",
        # a row of exactly ten, accepted
        f"   3: {here} {there} 01 {tail}   222        0 4242",
        f"   4: {here} {there} 01",
    ]
    (tmp_path / "tcp").write_text("  sl  local rem st\n" + "\n".join(lines) + "\n")
    assert proxy_mod.connection_uids(
        "127.0.0.1", 0x2CAA, "127.0.0.1", 0xD000, str(tmp_path)
    ) == {222}


def test_the_connection_is_looked_for_over_a_wait_not_in_a_burst(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    start = time.monotonic()
    calls = []

    def look(*a, **k):
        calls.append(1)
        return {ME} if time.monotonic() - start > 0.15 else set()

    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    assert (
        post(site, chat())[0] == 200
    )  # the row appears 0.15 seconds after the first look
    assert len(calls) < proxy_mod.VERIFY_TRIES * 2


@pytest.mark.parametrize(
    "failure",
    [
        RelayError("timeout"),
        RelayError("closed"),
        RelayError("unreachable"),
        None,  # what the relay gives for another status than 200 or a long body
        RuntimeError("unexpected"),
    ],
    ids=["timeout", "closed", "unreachable", "no listing", "unexpected"],
)
def test_a_model_list_that_fails_in_another_way_than_the_owner_is_an_engine_unavailable(
    site, engines, failure
):
    engine = engines()
    gateway(site, engine)

    def listing(path, *, seconds, verify):
        if failure is None:
            return
        raise failure

    site.proxy.engine.listing = listing
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine unavailable")
    assert refusals(site) == [("engine list failed", 1)]
    assert site.proxy.held() == 0


def test_a_stream_that_never_ran_is_closed_and_recorded_as_a_client_that_was_gone():
    recorded, closed = [], []
    exchange = make_exchange()
    exchange.proxy.record = lambda action, caller, facts, details: (
        recorded.append(details) or True
    )

    class Relayed:
        def close(self):
            closed.append(1)

    exchange.stream(Relayed()).close()
    assert closed == [1]
    assert [d["outcome"] for d in recorded] == ["client gone"]


def test_a_stream_whose_client_is_gone_writes_nothing_and_is_recorded_so():
    recorded = []
    exchange = make_exchange()
    exchange.proxy.record = lambda action, caller, facts, details: (
        recorded.append(details) or True
    )
    exchange.caller.link = types.SimpleNamespace(gone=lambda: True)
    release = threading.Event()

    class Relayed:
        def read(self, seconds):
            release.wait(5)
            raise RuntimeError("the connection was shut down")

        def abort(self):
            release.set()

        def close(self):
            pass

    class Sink:
        written: list

        def write(self, data):
            self.written.append(data)
            return True

        def gone(self):
            return True

    sink = Sink()
    sink.written = []
    assert exchange.relay_stream(Relayed(), sink) is None
    assert sink.written == []  # nothing to a peer that has gone
    assert [d["outcome"] for d in recorded] == ["client gone"]


def test_a_hold_aborted_before_the_connection_ends_it_when_it_is_made(engines):
    from core.kernel.inference import RelayError

    engine = engines()
    relay = relay_to(engine)
    early = relay.new_hold()
    early.abort()
    with pytest.raises(RelayError):
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2, head_seconds=5,
                    verify=allow, hold=early)  # fmt: skip
    time.sleep(0.3)
    assert engine.requests == []  # not a byte of the request was taken


def test_a_read_waits_for_what_it_is_given_and_no_more(engines):
    from core.kernel.inference import RelayError

    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        engine.release.wait(10)

    engine = engines(script)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    started = time.monotonic()
    with pytest.raises(RelayError):
        relayed.read(0.3)
    assert 0.2 < time.monotonic() - started < 0.9
    relayed.close()
    engine.release.set()


@pytest.mark.parametrize("closes", [True, False])
def test_closing_a_reply_closes_the_engines_connection_whether_it_says_close_or_not(
    engines, closes
):
    def script(engine, conn, seen):
        body = b"{}"
        extra = b"Connection: close\r\n" if closes else b""
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + extra
                     + b"Content-Length: 100\r\n\r\n" + body)  # fmt: skip
        engine.peer_gone(conn, 5)

    engine = engines(script)
    relay = relay_to(engine)
    hold = (
        relay.new_hold()
    )  # kept: the connection is closed by the call, not by letting go
    relayed = relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2,
                          head_seconds=5, verify=allow, hold=hold)  # fmt: skip
    assert not engine.ended.is_set()
    relayed.close()
    assert engine.ended.wait(3)
    assert hold.aborted is False  # closing is not aborting


def test_a_connection_that_is_not_vouched_for_is_closed_with_nothing_sent():
    from core.kernel.inference import RelayError

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    seen = []

    def accept():
        conn, _ = server.accept()
        conn.settimeout(3)
        seen.append(
            conn.recv(100)
        )  # b"" is the end of the stream: closed, nothing sent

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()

    def refuse(sock):
        raise RuntimeError("secret")

    relay = RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", port)
    hold = relay.new_hold()
    with pytest.raises(RelayError) as caught:
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2, head_seconds=5,
                    verify=refuse, hold=hold)  # fmt: skip
    assert caught.value.reason == "owner" and "secret" not in str(caught.value)
    thread.join(5)
    assert seen == [b""]
    server.close()


def test_a_head_that_times_out_leaves_no_open_connection_and_no_timer(engines):
    from core.kernel.inference import RelayError

    def script(engine, conn, seen):
        engine.peer_gone(conn, 5)

    engine = engines(script)
    relay = relay_to(engine)
    hold = relay.new_hold()
    with pytest.raises(RelayError):
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2, head_seconds=0.3,
                    verify=allow, hold=hold)  # fmt: skip
    assert engine.ended.wait(3)
    assert wait_for(lambda: not any(t.name.startswith("Thread") and isinstance(t, threading.Timer)
                                    for t in threading.enumerate()), 3)  # fmt: skip


def test_the_head_deadline_ends_with_the_head_and_leaves_the_connection_alone(engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        time.sleep(0.9)
        conn.sendall(frame(b"data: late\n\n"))
        engine.release.wait(5)

    engine = engines(script)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=0.4, verify=allow)  # fmt: skip
    assert (
        relayed.read(3) == b"data: late\n\n"
    )  # the timer of the head did not fire on the body
    relayed.close()
    engine.release.set()
    assert wait_for(
        lambda: not any(isinstance(t, threading.Timer) for t in threading.enumerate()),
        3,
    )


def test_a_model_list_that_drips_is_cut_at_its_deadline(engines):
    def script(engine, conn, seen):
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n"
        )
        try:
            for _ in range(200):
                conn.sendall(b" ")
                time.sleep(0.1)
        except OSError:
            engine.ended.set()

    drip = engines(script)
    started = time.monotonic()
    assert relay_to(drip).listing("/anything", seconds=1.0, verify=allow) is None
    assert time.monotonic() - started < 3
    assert drip.ended.wait(3)


# -- the end of a stream the audit log could not take; the fixes of the edges ------------------


@pytest.mark.parametrize("engine_script", ["good", "bad"])
def test_a_stream_whose_end_cannot_be_recorded_does_not_end_cleanly(
    site, engines, monkeypatch, engine_script
):
    script = (
        None
        if engine_script == "good"
        else reply_stream([sse("{not json")], done=False)
    )
    engine = engines(script)
    service = gateway(site, engine)
    real = service.record
    monkeypatch.setattr(
        service, "record",
        lambda action, *a, **k: False if action == "gateway_call" else real(action, *a, **k),
    )  # fmt: skip
    _s, _h, body = post(site, chat(stream=True))
    assert body.rstrip().endswith(
        b'data: {"error":{"message":"unavailable","type":"gateway_error"}}'
    )
    assert b"[DONE]" not in body
    assert not body.endswith(b"0\r\n\r\n")  # the body is cut, not ended in order
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_stream_that_ends_after_the_service_stopped_is_not_ended_clean(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.release.wait(10)
        conn.sendall(
            frame(sse(chunk_event("", finish="stop")))
            + frame(sse("[DONE]"))
            + b"0\r\n\r\n"
        )

    engine = engines(script)
    service = gateway(site, engine)
    service._closed = True  # the log is closed: nothing more is written
    engine.release.set()
    _s, _h, body = post(site, chat(stream=True))
    assert b"unavailable" in body and not body.endswith(b"0\r\n\r\n")


def test_an_exception_nobody_foresaw_after_the_start_is_a_failed_request_in_the_log(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)

    def broken(self, relayed):
        raise RuntimeError("secret text")

    monkeypatch.setattr(proxy_mod._Exchange, "whole", broken)
    assert post(site, chat())[0] == 500
    details = only_call(site)
    assert (details["outcome"], details["reason"]) == ("engine failed", "error")
    assert site.proxy.held() == 0
    assert "error" in proxy_mod.FAIL_REASONS and "owner" in proxy_mod.FAIL_REASONS


def test_an_exception_before_the_start_is_recorded_nowhere_and_gives_the_place_back(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    monkeypatch.setattr(proxy_mod.Proxy, "_evidence", lambda self, model: 1 / 0)
    assert post(site, chat())[0] == 500
    assert log_entries(site, "gateway_request", "gateway_call") == []
    assert site.proxy.held() == 0


def make_exchange(recheck=lambda request, caller: True, idle=5, total=30):
    import types

    parsed = types.SimpleNamespace(
        kind="chat", declared={}, stream=True, want_usage=False, max_tokens=10,
        body=b"{}",
    )  # fmt: skip
    meter = types.SimpleNamespace(
        settle=lambda held, charged: {"reserved": held.tokens, "charged": charged,
                                      "epoch": "0" * 16, "seq": 1, "state": "0" * 64}
    )  # fmt: skip
    proxy = types.SimpleNamespace(
        total_for=lambda max_tokens: total, first_seconds=idle, idle_seconds=idle,
        max_stream=10**8, max_line=10**6, meter=meter,
        service=types.SimpleNamespace(recheck=recheck), record=lambda *a: True,
    )  # fmt: skip
    caller = types.SimpleNamespace(
        link=types.SimpleNamespace(gone=lambda: False), agent="a", key="k", uid=1, pid=2
    )
    facts = {"permissions": {"tools": []}, "sponsor": "s", "sha256": "x"}
    slot = types.SimpleNamespace(release=lambda: None)
    held = proxy_mod.meter_mod.Reservation("a", "m", "2026-01-01", 20)
    return proxy_mod._Exchange(proxy, None, caller, parsed, facts, slot, "id", held)


def test_events_the_engine_had_sent_when_the_stream_was_cut_are_not_relayed():
    exchange = make_exchange(recheck=lambda request, caller: False)

    class Relayed:
        aborted = False

        def read(self, seconds):
            if not self.aborted:
                time.sleep(1.8)  # the key fails at the first look past a second
                return (sse(chunk_event("LATE")) * 30 + sse(chunk_event("", finish="stop"))
                        + sse("[DONE]"))  # fmt: skip
            return b""

        def abort(self):
            self.aborted = True

        def close(self):
            pass

    class Sink:
        def __init__(self):
            self.written = []

        def write(self, data):
            self.written.append(data)
            return True

        def gone(self):
            return False

    sink = Sink()
    exchange.relay_stream(Relayed(), sink)
    assert b"LATE" not in b"".join(sink.written)
    assert sink.written == [wire_mod.error_event("refused")]


@pytest.mark.parametrize("which", ["total", "head"])
def test_an_engine_that_drips_its_head_is_cut_at_the_deadline(site, engines, which):
    def script(engine, conn, seen):
        try:
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(100):
                time.sleep(0.2)
                conn.sendall(b"X-Drip: 1\r\n")
        except OSError:
            engine.ended.set()

    engine = engines(script)
    options = (
        {"total_floor": 1.0, "total_ceiling": 1.0}
        if which == "total"
        else {"head_seconds": 0.6, "first_seconds": 0.4}
    )
    gateway(site, engine, **{"head_seconds": 30, **options})
    started = time.monotonic()
    # A stream has the head time; a request that does not stream has the total.
    status, _h, body = post(site, chat(stream=(which == "head")))
    assert time.monotonic() - started < 4
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert engine.ended.wait(5)
    assert wait_for(lambda: site.proxy.held() == 0)


@pytest.mark.parametrize(
    ("agent", "model", "cap"),
    [(None, None, 2), (None, 8, 2), (None, 1, 1), (5, None, 5), (5, 3, 3), (5, 9, 5), (1, None, 1)],
)  # fmt: skip
def test_the_places_an_agent_may_hold_come_from_its_own_limit_and_the_models_cannot_raise_them(
    site, engines, agent, model, cap
):
    engine = engines()
    gateway(site, engine)
    grant = {
        "agent": {} if agent is None else {"concurrent": agent},
        "model": {} if model is None else {"concurrent": model},
    }
    assert site.proxy._concurrent(grant) == cap
    assert site.proxy._concurrent({}) == 2


def test_one_file_is_hashed_by_one_request_at_a_time(
    site, engines, tmp_path, monkeypatch
):
    engine = engines()
    gateway(site, engine, model_files={"m": tmp_path / "w"})
    site.proxy.engine = relay_to(engine, InferenceEngine.LLAMA_CPP)
    inside, most, calls = [0], [0], []
    lock = threading.Lock()

    def slow(path):
        with lock:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
        time.sleep(0.2)
        with lock:
            inside[0] -= 1
            calls.append(path)
        return "ab" * 32, 1

    monkeypatch.setattr(site.services[-1].models, "hash_file", slow)
    threads = [
        threading.Thread(target=site.proxy._evidence, args=("m",)) for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert most[0] == 1 and len(calls) == 4  # one at a time, each asked
    other = site.proxy._hash_lock(tmp_path / "other")
    assert other is not site.proxy._hash_lock(tmp_path / "w")
    assert site.proxy._hash_lock(tmp_path / "w") is site.proxy._hash_lock(
        tmp_path / "w"
    )


def test_the_engine_client_sends_no_credential_whatever_the_netrc_says(
    site, engines, tmp_path, monkeypatch
):
    (tmp_path / ".netrc").write_text(
        "machine 127.0.0.1 login someone password SECRET-PW\n"
    )
    (tmp_path / ".netrc").chmod(0o600)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("NETRC", str(tmp_path / ".netrc"))
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    for seen in engine.requests:
        assert "authorization" not in seen.headers
        assert b"SECRET-PW" not in json.dumps(seen.headers).encode()


def test_a_sink_that_timed_out_in_a_chunk_writes_nothing_after_it(monkeypatch):
    monkeypatch.setattr(service_mod, "WRITE_SECONDS", 0.3)
    left, right = socket.socketpair()
    try:
        left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        sink = service_mod._Sink(left)
        assert (
            sink.write(b"x" * 8_000_000) is False
        )  # the peer does not read: a partial chunk
        assert sink.broken is True
        right.settimeout(0.5)
        drained = 0
        with contextlib.suppress(TimeoutError):
            while piece := right.recv(1_000_000):
                drained += len(piece)
        assert drained > 0
        assert sink.write(b"y") is False  # the next chunk would follow a cut one
        with pytest.raises(TimeoutError):
            right.recv(10)  # and nothing came
    finally:
        left.close()
        right.close()


def test_a_peer_that_stops_reading_is_cut_at_the_write_deadline(monkeypatch):
    monkeypatch.setattr(service_mod, "WRITE_SECONDS", 0.3)
    left, right = socket.socketpair()
    try:
        left.settimeout(5)  # what the last read of the request left on the socket
        left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        started = time.monotonic()
        assert service_mod._Sink(left).write(b"x" * 8_000_000) is False
        assert time.monotonic() - started < 2.5
    finally:
        left.close()
        right.close()


def test_every_connection_to_the_engine_and_every_watcher_is_closed_and_stopped(
    site, engines, monkeypatch
):
    from core.kernel import inference as inference_mod

    opened, closed, started, stopped = [], [], [], []
    real_init, real_close = inference_mod.Relayed.__init__, inference_mod.Relayed.close

    def init(self, *a):
        opened.append(id(self))
        real_init(self, *a)

    def close(self):
        closed.append(id(self))
        real_close(self)

    monkeypatch.setattr(inference_mod.Relayed, "__init__", init)
    monkeypatch.setattr(inference_mod.Relayed, "close", close)
    real_start, real_stop = proxy_mod._Watch.start, proxy_mod._Watch.stop
    monkeypatch.setattr(
        proxy_mod._Watch,
        "start",
        lambda self: (started.append(id(self)), real_start(self))[1],
    )
    monkeypatch.setattr(
        proxy_mod._Watch,
        "stop",
        lambda self: (stopped.append(id(self)), real_stop(self))[1],
    )
    engine = engines()
    gateway(site, engine)
    post(site, chat())
    post(site, chat(stream=True))
    engine.script = reply_json(b"not json")
    post(site, chat())
    engine.script = reply_stream([sse("{bad")], done=False)
    post(site, chat(stream=True))
    assert wait_for(lambda: site.proxy.held() == 0)
    assert opened and set(opened) <= set(
        closed
    )  # each connection was closed by the proxy
    assert started and set(started) <= set(stopped)  # and each watcher was stopped


def test_a_body_that_ends_short_of_its_length_is_a_closed_engine_not_a_whole_reply(
    site, engines
):
    def script(engine, conn, seen):
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{"
        )

    engine = engines(script)
    gateway(site, engine)
    assert post(site, chat())[0] == 502
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "closed",
    )


def test_a_head_cut_short_by_an_abort_is_not_taken_for_a_whole_head(engines):
    from core.kernel.inference import RelayError

    def script(engine, conn, seen):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
        engine.release.wait(10)

    engine = engines(script)
    relay = relay_to(engine)
    hold = relay.new_hold()
    threading.Timer(0.3, hold.abort).start()
    with pytest.raises(RelayError) as caught:
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2, head_seconds=20,
                    verify=allow, hold=hold)  # fmt: skip
    assert caught.value.reason == "closed"
    engine.release.set()
    early = relay.new_hold()
    early.abort()  # an abort made before the connection ends the connection when made
    with pytest.raises(RelayError):
        relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2, head_seconds=5,
                    verify=allow, hold=early)  # fmt: skip


# -- who is at the other end of a connection, before a byte is sent --------------------------


def word(ip: str) -> str:
    import ipaddress
    import sys

    packed = ipaddress.ip_address(ip).packed
    return "".join(f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}"
                   for i in range(0, len(packed), 4))  # fmt: skip


def test_the_owner_of_a_connection_is_read_from_its_engine_side_row(tmp_path):
    engine_v4, client_v4 = f"{word('127.0.0.1')}:2CAA", f"{word('127.0.0.1')}:D000"
    (tmp_path / "tcp").write_text(table([
        (engine_v4, "01", 111),  # a row with the wrong remote address or port or state is not it
        (f"{word('127.0.0.1')}:2CAA", "0A", 999),
        (client_v4, "01", 222),  # the client's own row
    ]).replace("00000000:0000", f"{word('127.0.0.1')}:D000", 1))  # fmt: skip
    (tmp_path / "tcp6").write_text(table([(f"{word('::ffff:127.0.0.1')}:2CAA", "01", 333)]).replace(
        "00000000:0000", f"{word('::ffff:127.0.0.1')}:D000", 1))  # fmt: skip
    assert proxy_mod.connection_uids(
        "127.0.0.1", 0x2CAA, "127.0.0.1", 0xD000, str(tmp_path)
    ) == {111, 333}
    assert (
        proxy_mod.connection_uids(
            "127.0.0.1", 0x2CAA, "127.0.0.1", 0xD001, str(tmp_path)
        )
        == set()
    )
    assert (
        proxy_mod.connection_uids(
            "127.0.0.1", 0x2CAB, "127.0.0.1", 0xD000, str(tmp_path)
        )
        == set()
    )
    assert (
        proxy_mod.connection_uids(
            "127.0.0.2", 0x2CAA, "127.0.0.1", 0xD000, str(tmp_path)
        )
        == set()
    )
    assert (
        proxy_mod.connection_uids(
            "127.0.0.1", 0x2CAA, "127.0.0.2", 0xD000, str(tmp_path)
        )
        == set()
    )


def test_an_ipv6_connection_is_read_from_the_tcp6_table_only(tmp_path):
    row = f"{word('::1')}:2CAA"
    (tmp_path / "tcp6").write_text(table([(row, "01", 444)]).replace(
        "00000000:0000", f"{word('::1')}:D000", 1))  # fmt: skip
    (tmp_path / "tcp").write_text(table([(f"{word('127.0.0.1')}:2CAA", "01", 555)]))
    assert proxy_mod.connection_uids("::1", 0x2CAA, "::1", 0xD000, str(tmp_path)) == {
        444
    }


def lookup(site, results):
    """Make the proxy's look at a connection give `results` in turn (the last
    one for every look after), as the owners the engine's end has."""
    calls = []

    def look(host, port, peer_host, peer_port, proc="/proc/net"):
        calls.append((host, port))
        return results[min(len(calls), len(results)) - 1]

    return look, calls


def test_a_connection_whose_engine_side_is_owned_by_another_user_gets_no_byte(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    look, _calls = lookup(site, [{ME + 1}])
    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine unavailable")
    assert engine.requests == []  # not the model list, not the prompt
    assert refusals(site) == [("engine owner", 1)]
    assert log_entries(site, "gateway_request", "gateway_call") == []


def test_a_prompt_is_not_sent_on_a_connection_that_is_not_the_one_the_list_was_read_from(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    look, _calls = lookup(
        site, [{ME}, {ME + 1}]
    )  # the engine is replaced between the two
    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    status, _h, body = post(site, chat("llama3.1:8b", content="PROMPT-SECRET-123"))
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine failed")
    assert [r.path for r in engine.requests] == ["/api/tags"]
    assert all(b"PROMPT-SECRET-123" not in r.body for r in engine.requests)
    details = only_call(site)
    assert (details["outcome"], details["reason"]) == ("engine failed", "owner")
    assert refusals(site) == [("engine owner", 1)]
    assert site.proxy.held() == 0


@pytest.mark.parametrize("what", ["not listed", "unreadable", "mixed"])
def test_a_connection_whose_owner_cannot_be_told_is_refused(
    site, engines, monkeypatch, what
):
    engine = engines()
    gateway(site, engine)
    if what == "unreadable":

        def look(*a, **k):
            raise OSError("secret")
    else:
        look, _calls = lookup(site, [set()] if what == "not listed" else [{ME, ME + 1}])
    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    assert post(site, chat())[0] == 502
    assert engine.requests == []


def test_the_connection_is_looked_for_a_few_times_and_taken_when_it_is_listed(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    look, calls = lookup(site, [set(), set(), {ME}])
    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    assert post(site, chat())[0] == 200
    assert 3 <= len(calls) <= 8  # a look for each connection, the list's and the chat's
    monkeypatch.setattr(proxy_mod, "connection_uids", lookup(site, [set()])[0])
    monkeypatch.setattr(proxy_mod, "VERIFY_WAIT", 0.001)
    started = time.monotonic()
    assert post(site, chat())[0] == 502
    assert time.monotonic() - started < 3
    assert proxy_mod.VERIFY_TRIES == 50


def test_the_look_names_the_engines_address_and_the_clients_own_port(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)
    seen = []
    real = proxy_mod.connection_uids

    def look(host, port, peer_host, peer_port, proc="/proc/net"):
        seen.append((host, port, peer_host, peer_port != port))
        return real(host, port, peer_host, peer_port, proc)

    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    assert post(site, chat())[0] == 200
    assert seen and all(
        row == ("127.0.0.1", engine.port, "127.0.0.1", True) for row in seen
    )


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as another user")
def test_an_impostor_that_binds_the_port_after_the_early_check_is_sent_nothing(
    site, tmp_path
):
    import subprocess
    import sys

    nobody = 65534
    code = (
        "import os, socket, sys, time\n"
        f"os.setgroups([]); os.setgid({nobody}); os.setuid({nobody})\n"
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(4)\n"
        "print(s.getsockname()[1], flush=True)\n"
        "total = 0\n"
        "s.settimeout(8)\n"
        "try:\n"
        "    c, _ = s.accept()\n"
        "    c.settimeout(3)\n"
        "    while True:\n"
        "        data = c.recv(65536)\n"
        "        if not data:\n"
        "            break\n"
        "        total += len(data)\n"
        "except OSError:\n"
        "    pass\n"
        "print(total, flush=True)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, text=True
    )
    try:
        port = int(child.stdout.readline())
        service = service_mod.GatewayService(site.kernel)
        site.services.append(service)
        engine = RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", port)
        # Kernel's user and root are the default owners: nobody is neither.
        proxy = Proxy(service, engine, list_seconds=3)
        service.start()
        proxy._check_owner = lambda: (
            None
        )  # the early check passed, the port was taken after
        status, _h, body = post(site, chat(content="PROMPT-SECRET-123"))
        assert (status, json.loads(body)["error"]["message"]) == (
            502,
            "engine unavailable",
        )
        assert (
            child.stdout.readline().strip() == "0"
        )  # not a byte was sent to the impostor
    finally:
        child.kill()
        child.wait(10)
    assert refusals(site) == [("engine owner", 1)]


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as another user")
def test_an_engine_of_an_allowed_other_user_is_reached_on_a_checked_connection(site):
    import subprocess
    import sys

    nobody = 65534
    code = (
        "import os, socket\n"
        f"os.setgroups([]); os.setgid({nobody}); os.setuid({nobody})\n"
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(4)\n"
        "print(s.getsockname()[1], flush=True)\n"
        "c, _ = s.accept(); data = c.recv(65536)\n"
        "c.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\n{}')\n"
        "print(len(data), flush=True)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, text=True
    )
    try:
        port = int(child.stdout.readline())
        relay = RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", port)
        service = service_mod.GatewayService(site.kernel)
        site.services.append(service)
        proxy = Proxy(service, relay, engine_uids=frozenset({nobody}))
        assert relay.listing("/api/tags", seconds=3, verify=proxy.verify) == b"{}"
        assert int(child.stdout.readline()) > 0
    finally:
        child.kill()
        child.wait(10)


# -- the engine client and the service's sink, edge by edge ----------------------------------


@pytest.mark.parametrize("port", [1, 65535])
def test_the_lowest_and_the_highest_port_are_taken(port):
    assert RelayEngine(InferenceEngine.VLLM, "127.0.0.1", port).port == port


def test_an_engine_is_a_loopback_url_gated_whatever_the_environment_says(monkeypatch):
    for value in ("0", "1"):
        monkeypatch.setenv("NGARI_AIR_GAP", value)
        engine = RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", 11434)
        assert (
            engine.air_gap is True
            and engine.available is True
            and engine.refused is None
        )
        assert engine.base_url == "http://127.0.0.1:11434"
        assert engine.label == "Ollama"
    assert RelayEngine(InferenceEngine.OLLAMA, "::1", 5).base_url == "http://[::1]:5"
    assert (
        RelayEngine(InferenceEngine.LLAMA_CPP, "127.0.0.1", 5).label
        == "llama.cpp server"
    )
    assert RelayEngine(InferenceEngine.VLLM, "127.0.0.1", 5).label == "vLLM server"
    from core.kernel.inference import RelayError

    assert str(RelayError("closed")) == "closed"


def test_the_sink_writes_chunks_and_says_when_it_cannot():
    left, right = socket.socketpair()
    try:
        sink = service_mod._Sink(left)
        assert sink.begin(b"HEAD") is True and sink.write(b"abc") is True
        assert sink.gone() is False and sink.broken is False
        right.settimeout(2)
        assert right.recv(100) == b"HEAD3\r\nabc\r\n"
        right.close()
        results = []
        for _ in range(200):  # a closed peer refuses the write, soon
            results.append(sink.write(b"x" * 65536))
            if not results[-1]:
                break
        assert results[-1] is False and sink.broken is True and sink.gone() is True
        assert sink.write(b"y") is False and sink.begin(b"z") is False
        sink.end()  # no end to a body that could not be sent
    finally:
        left.close()


def test_the_end_of_a_body_is_the_last_chunk_and_the_end_of_the_sending_side():
    left, right = socket.socketpair()
    try:
        sink = service_mod._Sink(left)
        sink.write(b"abc")
        sink.end()
        right.settimeout(2)
        got = b""
        while True:
            piece = right.recv(100)
            if not piece:
                break
            got += piece
        assert got == b"3\r\nabc\r\n0\r\n\r\n"
    finally:
        left.close()
        right.close()


def test_recheck_says_whether_the_key_checks_now_and_counts_the_refusal_by_its_reason(
    site,
):
    service = service_mod.GatewayService(site.kernel)
    site.services.append(service)
    head = (
        f"POST /x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 0"
    ).encode()
    parsed = flat_http.parse_head(head)
    held = service._caller_of(parsed, 5, ME)
    assert service.recheck(parsed, held) is True
    assert (
        service.recheck(
            parsed, service_mod.Caller("other", held.agent, held.manifest_sha256, ME, 5)
        )
        is False
    )
    assert (
        service.recheck(
            parsed, service_mod.Caller(held.key, held.agent, "0" * 64, ME, 5)
        )
        is False
    )
    gateway_keys.revoke(site.store, site.record["id"])
    assert service.recheck(parsed, held) is False
    no_key = flat_http.parse_head(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 0")
    assert service.recheck(no_key, held) is False
    service.flush_refusals(force=True)
    assert counted(site) == {"superseded": 2, "revoked": 1, "no key": 1}
    by_key = {e["resource"] for e in log_entries(site, "gateway_refused")}
    assert by_key == {
        site.record["id"],
        "other",
    }  # a refusal with no key is counted under the caller's


# -- the models: the grant, the signature, signing that is off ------------------------


def test_a_model_the_manifest_does_not_grant_is_refused_before_the_engine(
    site, engines
):
    engine = engines()
    gateway(site, engine)
    status, _h, body = post(site, chat("signed-not-granted:7b"))
    assert (status, json.loads(body)["error"]["message"]) == (
        403,
        "model not permitted",
    )
    assert engine.requests == []
    assert refusals(site) == [("model not listed", 1)]


def test_a_granted_model_the_signed_manifest_does_not_list_is_refused(site, engines):
    engine = engines(models={"unsigned:1b": (OLLAMA_DIGEST, 1)})
    gateway(site, engine)
    status, _h, body = post(site, chat("unsigned:1b"))
    assert (status, json.loads(body)["error"]["message"]) == (403, "model not verified")
    assert engine.requests == []
    assert refusals(site) == [("model refused", 1)]


def test_with_no_signing_key_pinned_nothing_goes_to_the_engine(site, engines):
    (site.models_dir / mm.KEY_FILE).unlink()
    engine = engines()
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (403, "model not verified")
    assert engine.requests == []
    assert refusals(site) == [("signing off", 1)]
    # The listing follows the inference manager and offers the granted models;
    # the proxy does not.
    assert json.loads(split(exchange(site, request(key=site.key)))[2])["data"]


def test_a_pinned_key_with_no_manifest_refuses_every_model(site, engines):
    (site.models_dir / mm.MANIFEST_FILE).unlink()
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 403
    assert engine.requests == []


@pytest.mark.parametrize("what", ["digest", "size", "missing", "no list"])
def test_the_digest_and_size_the_engine_reports_must_be_the_signed_ones(
    site, engines, what
):
    models = {
        "digest": {"llama3.1:8b": ("cd" * 32, 1)},
        "size": {"llama3.1:8b": (OLLAMA_DIGEST, 2)},
        "missing": {"other:1b": (OLLAMA_DIGEST, 1)},
        "no list": {},
    }[what]
    engine = engines(models=models)
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (403, "model not verified")
    assert [r.path for r in engine.requests] == ["/api/tags"]
    assert refusals(site) == [("model refused", 1)]


def test_a_model_name_without_a_tag_is_the_engines_latest(site, engines):
    # The manifest grants and signs `llama3.1:8b`; a name without a tag is
    # another name for the gateway, and an Ollama model list names the tag.
    engine = engines(models={"llama3.1:latest": (OLLAMA_DIGEST, 1)})
    gateway(site, engine)
    assert post(site, chat("llama3.1"))[0] == 403
    assert engine.requests == []


def test_an_engine_that_reports_no_digest_needs_a_registered_file(
    site, engines, tmp_path
):
    weights = tmp_path / "weights.gguf"
    weights.write_bytes(b"weights")
    import hashlib

    entry = {"name": "qwen3:32b", "sha256": hashlib.sha256(b"weights").hexdigest(),
             "size": len(b"weights")}  # fmt: skip
    (site.models_dir / mm.MANIFEST_FILE).write_text(
        json.dumps(mm.sign_manifest(site.owner, [entry]))
    )
    engine = engines(reply_json(completion(model="qwen3:32b")))
    gateway(site, engine)
    site.proxy.engine = relay_to(engine, InferenceEngine.LLAMA_CPP)
    assert post(site, chat("qwen3:32b"))[0] == 403  # no file registered
    assert engine.requests == []
    site.proxy.model_files["qwen3:32b"] = weights
    assert post(site, chat("qwen3:32b"))[0] == 200
    assert [r.path for r in engine.requests] == [CHAT]  # no model list was asked for
    weights.write_bytes(b"other weights")
    assert post(site, chat("qwen3:32b"))[0] == 403
    assert len(engine.requests) == 1


# -- the path: one form, as sent, and nothing else is a route ---------------------------

NOT_ROUTES = [
    "/v1//chat/completions", "/v1/chat/completions/", "//v1/chat/completions",
    "/V1/chat/completions", "/v1/Chat/completions", "/v1/chat%2fcompletions",
    "/v1/%63hat/completions", "/v1/chat/completions%2e", "/v1/./chat/completions",
    "/v1/x/../chat/completions", "/v1/chat/completions%00", "/v1/chat/completions;x",
    "/v1//completions", "/v1/completions/", "/v1/models/", "/v1//models",
    "/chat/completions", "/v1", "/", "/v1/embeddings", "/v1/audio/speech",
    "/v1/models/llama3.1:8b",
    # What an engine serves besides the OpenAI paths: nothing of it is a route.
    "/api/pull", "/api/delete", "/api/create", "/api/show", "/api/copy",
    "/api/push", "/api/chat", "/api/generate", "/api/tags", "/api/embed",
    "/completion", "/props", "/slots", "/health", "/metrics", "/tokenize",
]  # fmt: skip


@pytest.mark.parametrize("target", NOT_ROUTES)
def test_a_path_that_is_not_exactly_a_route_is_not_found_and_reaches_no_engine(
    site, engines, target
):
    engine = engines()
    gateway(site, engine)
    status, _h, body = post(site, chat(), path=target)
    assert (status, json.loads(body)["error"]["message"]) == (404, "not found")
    assert engine.requests == []
    assert refusals(site) == [("not found", 1)]


@pytest.mark.parametrize("target", [CHAT + "?x=1", CHAT + "?", "/v1/completions?a=b"])
def test_a_query_on_a_route_is_not_found(site, engines, target):
    engine = engines()
    gateway(site, engine)
    assert post(site, chat(), path=target)[0] == 404
    assert engine.requests == []


@pytest.mark.parametrize(
    ("method", "target"),
    [("GET", CHAT), ("PUT", CHAT), ("DELETE", CHAT), ("HEAD", CHAT), ("PATCH", CHAT),
     ("OPTIONS", CHAT), ("GET", "/v1/completions"), ("POST", "/v1/models"),
     ("DELETE", "/v1/models"), ("PUT", "/v1/models")],
)  # fmt: skip
def test_a_route_with_another_method_is_405(site, engines, method, target):
    engine = engines()
    gateway(site, engine)
    status, _h, body = post(site, chat(), path=target, method=method)
    assert (status, json.loads(body)["error"]["message"]) == (405, "method not allowed")
    assert engine.requests == []


def test_the_listing_is_still_the_services_own(site, engines):
    engine = engines()
    gateway(site, engine)
    status, _h, body = split(exchange(site, request(key=site.key)))
    assert status == 200
    assert [m["id"] for m in json.loads(body)["data"]] == ["llama3.1:8b", "qwen3:32b"]
    assert engine.requests == []


# -- the body: one form, known fields, bounded ----------------------------------------


def hits_no_engine(site, engines_made, status, message, **post_args):
    got, _h, body = post(site, post_args.pop("body", None), **post_args)
    assert (got, json.loads(body)["error"]["message"]) == (status, message)
    assert engines_made.requests == []


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"", "invalid json"),
        (b"{", "invalid json"),
        (b"[]", "invalid json"),
        (b'"x"', "invalid json"),
        (b"\xff\xfe", "invalid json"),
        (b'{"model":"llama3.1:8b","model":"llama3.1:8b","messages":[]}', "invalid json"),
        (b'{"model":"llama3.1:8b","temperature":NaN,"messages":[{"role":"user","content":"x"}]}',
         "invalid json"),
        (b"[" * 100000, "invalid json"),
        (json.dumps(chat(extra=1)).encode(), "unsupported field"),
        (json.dumps({**chat(), "functions": []}).encode(), "unsupported field"),
        (json.dumps({**chat(), "logprobs": True}).encode(), "unsupported field"),
        (json.dumps({**chat(), "base_url": "http://x"}).encode(), "unsupported field"),
        (json.dumps({"model": "llama3.1:8b", "prompt": "x", "messages": []}).encode(),
         "unsupported field"),
        (json.dumps(chat(max_tokens=MAX_TOKENS + 1)).encode(), "max_tokens over limit"),
        (json.dumps(chat(max_completion_tokens=MAX_TOKENS + 1)).encode(),
         "max_tokens over limit"),
        (json.dumps(chat(max_tokens=0)).encode(), "invalid field"),
        (json.dumps(chat(max_tokens=True)).encode(), "invalid field"),
        (json.dumps(chat(max_tokens=1.5)).encode(), "invalid field"),
        (json.dumps(chat(max_tokens=5, max_completion_tokens=6)).encode(), "invalid field"),
        (json.dumps(chat(stream="yes")).encode(), "invalid field"),
        (json.dumps(chat(stream_options={"include_usage": True})).encode(), "invalid field"),
        (json.dumps(chat(stream=True, stream_options={"include_usage": 1})).encode(),
         "invalid field"),
        (json.dumps(chat(stream=True, stream_options={"x": 1})).encode(), "invalid field"),
        (json.dumps(chat(n=2)).encode(), "invalid field"),
        (json.dumps(chat(n=True)).encode(), "invalid field"),
        (json.dumps(chat(temperature=3)).encode(), "invalid field"),
        (json.dumps(chat(temperature="hot")).encode(), "invalid field"),
        (json.dumps(chat(top_p=-0.1)).encode(), "invalid field"),
        (json.dumps(chat(seed=1.5)).encode(), "invalid field"),
        (json.dumps(chat(stop=["a"] * 5)).encode(), "invalid field"),
        (json.dumps(chat(stop="")).encode(), "invalid field"),
        (json.dumps(chat(user=5)).encode(), "invalid field"),
        (json.dumps(chat(response_format={"type": "json_schema"})).encode(), "invalid field"),
        (json.dumps({"model": 5, "messages": [{"role": "user", "content": "x"}]}).encode(),
         "invalid field"),
        (json.dumps({"model": "../etc", "messages": [{"role": "user", "content": "x"}]}).encode(),
         "invalid field"),
        (json.dumps({"model": "llama3.1:8b"}).encode(), "invalid field"),
        (json.dumps({"model": "llama3.1:8b", "messages": []}).encode(), "invalid field"),
        (json.dumps({"model": "llama3.1:8b", "messages": "hi"}).encode(), "invalid field"),
        (json.dumps({"model": "llama3.1:8b", "messages": ["hi"]}).encode(), "invalid field"),
        (json.dumps({"model": "llama3.1:8b", "messages": [{"role": "root", "content": "x"}]}).encode(),
         "invalid field"),
        (json.dumps({"model": "llama3.1:8b", "messages": [{"role": "user"}]}).encode(),
         "invalid field"),
        (json.dumps({"model": "llama3.1:8b",
                     "messages": [{"role": "user", "content": "x", "extra": 1}]}).encode(),
         "invalid field"),
        (json.dumps({"model": "llama3.1:8b",
                     "messages": [{"role": "user", "content": [{"type": "image_url",
                                                                "image_url": {"url": "x"}}]}]}).encode(),
         "invalid field"),
        (json.dumps({"model": "llama3.1:8b",
                     "messages": [{"role": "user", "content": "x"}] * 257}).encode(),
         "too many messages"),
        (json.dumps(chat(tools=[])).encode(), "invalid field"),
        (json.dumps(chat(tools=[WEATHER] * 2)).encode(), "invalid field"),
        (json.dumps(chat(tools=[{"type": "function", "function": {"name": f"t{i}"}}
                                for i in range(65)])).encode(), "too many tools"),
        (json.dumps(chat(tools=[{"type": "retrieval"}])).encode(), "invalid field"),
        (json.dumps(chat(tools=[{"type": "function", "function": {
            "name": "get_weather", "parameters": {"type": "object", "pattern": "x"}}}])).encode(),
         "invalid field"),
        (json.dumps(chat(tool_choice="auto")).encode(), "invalid field"),
        (json.dumps(chat(tools=[WEATHER], tool_choice="sometimes")).encode(), "invalid field"),
        (json.dumps(chat(tools=[WEATHER], tool_choice={"type": "function",
                         "function": {"name": "other"}})).encode(), "invalid field"),
        (json.dumps(chat(parallel_tool_calls=True)).encode(), "invalid field"),
    ],
)  # fmt: skip
def test_a_body_that_is_not_in_the_form_is_400_with_fixed_words(
    site, engines, raw, message
):
    engine = engines()
    gateway(site, engine)
    status, _h, body = post(site, None, raw=raw)
    assert (status, json.loads(body)["error"]["message"]) == (400, message)
    assert json.loads(body)["error"]["type"] == "gateway_error"
    assert engine.requests == []
    assert refusals(site) == [("invalid request", 1)]


def test_a_body_that_is_not_json_by_its_type_is_415(site, engines):
    engine = engines()
    gateway(site, engine)
    for header in ("text/plain", "application/x-www-form-urlencoded",
                   "application/jsonp", "text/json", ""):  # fmt: skip
        sent = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                       headers=(f"Content-Type: {header}",))  # fmt: skip
        status, _h, body = split(exchange(site, sent))
        assert (status, json.loads(body)["error"]["message"]) == (
            415,
            "unsupported media type",
        )
    no_type = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode())
    assert split(exchange(site, no_type))[0] == 415
    assert engine.requests == []
    for header in ("application/json", "Application/JSON; charset=utf-8",
                   "application/json;charset=UTF8"):  # fmt: skip
        sent = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                       headers=(f"Content-Type: {header}",))  # fmt: skip
        assert split(exchange(site, sent))[0] == 200


def test_the_fields_the_gateway_takes_are_rebuilt_for_the_engine(site, engines):
    engine = engines()
    gateway(site, engine)
    body = chat(
        temperature=0.5, top_p=0.9, seed=7, stop=["x"], presence_penalty=0.1,
        frequency_penalty=-0.1, user="someone", max_completion_tokens=100, n=1,
        response_format={"type": "json_object"},
    )  # fmt: skip
    body["messages"] = [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": [{"type": "text", "text": "hi"}]},
    ]
    assert post(site, body)[0] == 200
    sent = engine.requests[-1].json()
    assert sent == {
        "model": "llama3.1:8b", "stream": False, "max_tokens": 100, "temperature": 0.5,
        "top_p": 0.9, "presence_penalty": 0.1, "frequency_penalty": -0.1, "seed": 7,
        "stop": ["x"], "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": [{"type": "text", "text": "hi"}]},
        ],
    }  # fmt: skip


def test_a_body_over_the_limit_never_reaches_the_proxy_or_the_engine(site, engines):
    engine = engines()
    gateway(site, engine)
    big = b" " * (4 * 1024 * 1024 + 1)
    sent = request("POST", CHAT, key=site.key, body=b"",
                   headers=("Content-Type: application/json",)).replace(
        b"Content-Length: 0", b"Content-Length: " + str(len(big)).encode())  # fmt: skip
    status, _h, _b = split(exchange(site, sent))
    assert status == 413
    assert engine.requests == []


def test_a_request_at_the_body_limit_is_taken_whole(site, engines):
    engine = engines()
    gateway(site, engine)
    prompt = "x" * (4 * 1024 * 1024 - 200)
    assert post(site, chat(content=prompt))[0] == 200
    assert len(engine.requests[-1].json()["messages"][0]["content"]) == len(prompt)


# -- the key is checked again before the engine ------------------------------------------


def slow_post(site, body: dict, pause, *, key=None) -> tuple[int, dict, bytes]:
    """A POST whose body arrives in two parts with `pause()` between them:
    the key is checked at the head and the engine is reached after the body."""
    data = json.dumps(body).encode()
    sent = request("POST", CHAT, key=key or site.key, body=data,
                   headers=("Content-Type: application/json",))  # fmt: skip
    head, _, rest = sent.partition(b"\r\n\r\n")
    with connect(site) as sock:
        sock.sendall(head + b"\r\n\r\n" + rest[:5])
        time.sleep(0.2)
        pause()
        sock.sendall(rest[5:])
        return split(read_all(sock))


@pytest.mark.parametrize("what", ["revoked", "suspended", "paused", "replaced"])
def test_a_key_that_stops_checking_while_the_body_arrives_reaches_no_engine(
    site, engines, what
):
    engine = engines()
    gateway(site, engine)

    def change():
        if what == "revoked":
            gateway_keys.revoke(site.store, site.record["id"])
        elif what == "suspended":
            suspension_path(site.store, "CEO").parent.mkdir(exist_ok=True)
            suspension_path(site.store, "CEO").write_text("{}")
        elif what == "paused":
            pause_path(site.store, "CEO").parent.mkdir(parents=True, exist_ok=True)
            pause_path(site.store, "CEO").write_text("{}")
        else:
            assert (
                sponsor(site.tmp, site.env, "--replace", "--model", "llama3.1:8b") == 0
            )

    assert slow_post(site, chat(), change)[0] == 401
    assert engine.requests == []
    reason = {"revoked": "revoked", "suspended": "suspended", "paused": "paused",
              "replaced": "superseded"}[what]  # fmt: skip
    assert refusals(site) == [(reason, 1)]
    assert log_entries(site, "gateway_request", "gateway_call") == []


def test_the_401_of_a_key_that_stops_checking_is_the_same_bytes_as_every_401(
    site, engines
):
    engine = engines()
    gateway(site, engine)
    suspension_path(site.store, "CEO").parent.mkdir(exist_ok=True)
    suspension_path(site.store, "CEO").write_text("{}")
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    assert exchange(site, sent)[:12] == b"HTTP/1.1 401"
    from test_gateway_service import FIXED_401

    assert exchange(site, sent) == FIXED_401


# -- tool calls: only the tools the agent may call reach it ------------------------------


def test_a_tool_the_manifest_does_not_list_cannot_be_declared(site, engines):
    engine = engines()
    gateway(site, engine)
    other = {"type": "function", "function": {"name": "delete_files"}}
    status, _h, body = post(site, chat(tools=[WEATHER, other]))
    assert (status, json.loads(body)["error"]["message"]) == (403, "tool not permitted")
    assert engine.requests == []
    assert refusals(site) == [("tool not listed", 1)]


def tool_reply(*calls, finish="tool_calls", content=""):
    return reply_json(completion(content, tool_calls=list(calls), finish=finish))


def test_a_tool_call_in_a_reply_that_the_request_did_not_declare_is_removed(
    site, engines
):
    engine = engines(tool_reply(call("delete_files", '{"path":"/"}'), call()))
    gateway(site, engine)
    status, _h, body = post(site, chat(tools=[WEATHER]))
    assert status == 200
    message = json.loads(body)["choices"][0]["message"]
    assert [c["function"]["name"] for c in message["tool_calls"]] == ["get_weather"]
    assert b"delete_files" not in body
    removed = log_entries(site, "gateway_tool_removed")
    assert [(e["details"]["tool"], e["details"]["reason"]) for e in removed] == [
        ("delete_files", "not declared")
    ]
    assert only_call(site)["tools_removed"] == 1


def test_a_declared_tool_the_manifest_stopped_listing_is_removed_from_a_reply(
    site, engines, monkeypatch
):
    engine = engines(tool_reply(call("lookup", "{}")))
    gateway(site, engine)
    original = proxy_mod._Exchange.__init__

    def init(self, proxy, request, caller, parsed, facts, slot, ident, held):
        # The manifest lists `lookup` when the request is taken; the list the
        # reply is held to is the one the exchange was given.
        facts = {
            **facts,
            "permissions": {**facts["permissions"], "tools": ["get_weather"]},
        }
        original(self, proxy, request, caller, parsed, facts, slot, ident, held)

    monkeypatch.setattr(proxy_mod._Exchange, "__init__", init)
    tools = [{"type": "function", "function": {"name": "lookup"}}]
    status, _h, body = post(site, chat(tools=tools))
    assert status == 200
    assert "tool_calls" not in json.loads(body)["choices"][0]["message"]
    assert json.loads(body)["choices"][0]["finish_reason"] == "stop"
    assert [
        e["details"]["reason"] for e in log_entries(site, "gateway_tool_removed")
    ] == ["not listed"]


@pytest.mark.parametrize(
    ("arguments", "check"),
    [('{"city":5}', "type"), ("{}", "required"), ('{"city":"x","z":1}', "additionalProperties"),
     ("not json", "type"), ('{"city":"a","city":"b"}', "duplicate_key")],
)  # fmt: skip
def test_a_tool_call_whose_arguments_fail_the_schema_is_removed(
    site, engines, arguments, check
):
    engine = engines(tool_reply(call("get_weather", arguments)))
    gateway(site, engine)
    status, _h, body = post(site, chat(tools=[WEATHER]))
    assert status == 200
    message = json.loads(body)["choices"][0]["message"]
    assert "tool_calls" not in message
    assert json.loads(body)["choices"][0]["finish_reason"] == "stop"
    (removed,) = log_entries(site, "gateway_tool_removed")
    assert removed["details"]["reason"] == "arguments"
    assert removed["details"]["check"] == check
    assert arguments not in json.dumps(removed)


def test_a_reply_with_more_than_sixteen_tool_calls_keeps_sixteen(site, engines):
    calls = [call(ident=f"call_{i}", index=i) for i in range(20)]
    engine = engines(tool_reply(*calls))
    gateway(site, engine)
    status, _h, body = post(site, chat(tools=[WEATHER]))
    assert status == 200
    kept = json.loads(body)["choices"][0]["message"]["tool_calls"]
    assert len(kept) == 16
    assert [
        e["details"]["reason"] for e in log_entries(site, "gateway_tool_removed")
    ] == ["too many"] * 4


def test_a_tool_calls_arguments_reach_the_caller_as_the_checked_object(site, engines):
    engine = engines(tool_reply(call(arguments=' { "city" : "Paris" } ')))
    gateway(site, engine)
    _s, _h, body = post(site, chat(tools=[WEATHER]))
    (kept,) = json.loads(body)["choices"][0]["message"]["tool_calls"]
    assert kept == {
        "id": "call_abc", "type": "function",
        "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'},
    }  # fmt: skip


def test_a_tool_name_that_is_not_a_name_is_not_written_to_the_audit_log(site, engines):
    engine = engines(tool_reply(call("evil\nname with spaces and PROMPT-TEXT")))
    gateway(site, engine)
    assert post(site, chat(tools=[WEATHER]))[0] == 200
    (removed,) = log_entries(site, "gateway_tool_removed")
    assert removed["details"]["tool"] == "-"
    assert "PROMPT-TEXT" not in json.dumps(removed)


def streamed_calls(*deltas, finish="tool_calls"):
    """A stream whose deltas carry tool calls, as OpenAI-shaped engines split
    them, then the finish and [DONE]."""
    chunks = [chunk_event("", tool_calls=[d]) for d in deltas]
    return reply_stream([*chunks, chunk_event(None, finish=finish)])


def test_an_unlisted_tool_call_delta_never_reaches_the_client_in_a_stream(
    site, engines
):
    engine = engines(
        streamed_calls(
            {"index": 0, "id": "call_1", "type": "function",
             "function": {"name": "delete_files", "arguments": ""}},
            {"index": 0, "function": {"arguments": '{"path":'}},
            {"index": 0, "function": {"arguments": '"/"}'}},
        )
    )  # fmt: skip
    gateway(site, engine)
    status, _h, body = post(site, chat(tools=[WEATHER], stream=True))
    assert status == 200
    assert b"delete_files" not in body and b"path" not in body and b"call_1" not in body
    got = events(body)
    assert got[-1] == "[DONE]"
    assert got[-2]["choices"][0]["finish_reason"] == "stop"
    assert all("tool_calls" not in e["choices"][0]["delta"] for e in got[:-1])
    assert [
        e["details"]["reason"] for e in log_entries(site, "gateway_tool_removed")
    ] == ["not declared"]


def test_a_listed_tool_call_split_over_deltas_reaches_the_client_whole(site, engines):
    engine = engines(
        streamed_calls(
            {"index": 0, "id": "call_1", "type": "function",
             "function": {"name": "get_weather", "arguments": ""}},
            {"index": 0, "function": {"arguments": '{"ci'}},
            {"index": 0, "function": {"arguments": 'ty": "Paris"}'}},
        )
    )  # fmt: skip
    gateway(site, engine)
    _s, _h, body = post(site, chat(tools=[WEATHER], stream=True))
    got = events(body)
    withcalls = [e for e in got[:-1] if "tool_calls" in e["choices"][0]["delta"]]
    assert len(withcalls) == 1  # one chunk, the call whole
    assert withcalls[0]["choices"][0]["delta"]["tool_calls"] == [
        {"index": 0, "id": "call_1", "type": "function",
         "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'}}
    ]  # fmt: skip
    assert got[-2]["choices"][0]["finish_reason"] == "tool_calls"
    assert log_entries(site, "gateway_tool_removed") == []


def test_a_stream_gives_a_good_call_and_drops_a_bad_one(site, engines):
    engine = engines(
        streamed_calls(
            {"index": 0, "id": "a", "type": "function",
             "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'}},
            {"index": 1, "id": "b", "type": "function",
             "function": {"name": "get_weather", "arguments": '{"city":7}'}},
            {"index": 2, "id": "c", "type": "function",
             "function": {"name": "lookup", "arguments": "{}"}},
        )
    )  # fmt: skip
    gateway(site, engine)
    tools = [WEATHER, {"type": "function", "function": {"name": "lookup"}}]
    _s, _h, body = post(site, chat(tools=tools, stream=True))
    sent = [e for e in events(body)[:-1] if "tool_calls" in e["choices"][0]["delta"]]
    names = [
        c["function"]["name"] for c in sent[0]["choices"][0]["delta"]["tool_calls"]
    ]
    assert names == ["get_weather", "lookup"]
    assert [c["index"] for c in sent[0]["choices"][0]["delta"]["tool_calls"]] == [0, 1]
    assert [(e["details"]["reason"], e["details"]["check"])
            for e in log_entries(site, "gateway_tool_removed")] == [("arguments", "type")]  # fmt: skip


def test_content_is_relayed_at_once_and_a_tool_call_waits_for_its_end(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        conn.sendall(frame(sse(chunk_event("first"))))
        engine.release.wait(10)
        conn.sendall(frame(sse(chunk_event("", finish="stop"))))
        conn.sendall(frame(sse("[DONE]")) + b"0\r\n\r\n")

    engine = engines(script)
    gateway(site, engine)
    data = json.dumps(chat(stream=True)).encode()
    sent = request("POST", CHAT, key=site.key, body=data,
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        sock.settimeout(10)
        got = b""
        while b"first" not in got:
            got += sock.recv(65536)
        # The first piece is here, and the engine has not finished.
        assert not engine.release.is_set()
        assert b"[DONE]" not in got
        engine.release.set()
        got += read_all(sock)
    assert b"[DONE]" in got


# -- an engine that fails or lies --------------------------------------------------------


def stream_outcome(site, **more):
    """(events, call details) of a stream request."""
    status, _h, body = post(site, chat(stream=True, **more))
    assert status == 200
    return events(body), body, only_call(site)


GARBAGE = [
    ("bad json", [b"data: {not json}\n\n"], "malformed"),
    ("not an object", [sse("[1,2]")], "malformed"),
    ("duplicate key", [b'data: {"choices":[],"choices":[]}\n\n'], "malformed"),
    ("nan", [b'data: {"choices":[],"created":NaN}\n\n'], "malformed"),
    ("no choices", [sse({"id": "x"})], "malformed"),
    ("two choices", [sse({"choices": [{"index": 0, "delta": {}}, {"index": 1, "delta": {}}]})],
     "malformed"),
    ("second choice", [sse({"choices": [{"index": 1, "delta": {"content": "x"}}]})], "malformed"),
    ("content not text", [sse(chunk_event(5))], "malformed"),
    ("role not assistant", [sse(chunk_event("x", role="system"))], "malformed"),
    ("bad finish", [sse(chunk_event("x", finish="STOP NOW"))], "malformed"),
    ("bad id", [sse(chunk_event("x", extra={"id": 5}))], "malformed"),
    ("delta not an object", [sse({"choices": [{"index": 0, "delta": "x"}]})], "malformed"),
    ("not utf-8", [b'data: {"choices":[{"index":0,"delta":{"content":"\xff"}}]}\n\n'],
     "malformed"),
    ("other field", [b'event: message\ndata: {}\n\n'], "malformed"),
    ("llama.cpp error line", [b'error: {"code":500}\n\n'], "malformed"),
    ("tool call not an object", [sse(chunk_event("", tool_calls=["x"]))], "malformed"),
    ("tool call no function", [sse(chunk_event("", tool_calls=[{"index": 0}]))], "malformed"),
    ("oversized line", [b"data: " + b"x" * 5000 + b"\n\n"], "oversized"),
    ("oversized with no end", [b"data: " + b"x" * 5000], "oversized"),
]  # fmt: skip


@pytest.mark.parametrize(
    ("name", "events_", "reason"), GARBAGE, ids=[g[0] for g in GARBAGE]
)
def test_a_malformed_stream_ends_with_the_error_event_and_forwards_none_of_it(
    site, engines, name, events_, reason
):
    engine = engines(reply_stream([sse(chunk_event("fine")), *events_], done=False))
    gateway(site, engine, max_line=1024)
    got, body, details = stream_outcome(site)
    assert got[0]["choices"][0]["delta"]["content"] == "fine"
    assert got[-1] == {"error": {"message": "engine failed", "type": "gateway_error"}}
    assert len(got) == 2
    assert b"[DONE]" not in body
    assert b"not json" not in body and b"\xff" not in body and b"xxxx" not in body
    assert (details["outcome"], details["reason"]) == ("engine failed", reason)
    assert body.endswith(
        b"0\r\n\r\n"
    )  # the body ends in order: the error was sent whole


def test_a_stream_that_ends_with_no_done_is_an_engine_failure(site, engines):
    engine = engines(
        reply_stream([chunk_event("a"), chunk_event("", finish="stop")], done=False)
    )
    gateway(site, engine)
    got, _b, details = stream_outcome(site)
    assert got[-1]["error"]["message"] == "engine failed"
    assert (details["outcome"], details["reason"]) == ("engine failed", "closed")


def test_a_done_before_the_choice_finished_is_an_engine_failure(site, engines):
    engine = engines(reply_stream([chunk_event("a")], done=True))
    gateway(site, engine)
    got, body, details = stream_outcome(site)
    assert got[-1]["error"]["message"] == "engine failed"
    assert b"[DONE]" not in body
    assert details["reason"] == "malformed"


def test_an_engine_that_closes_in_the_middle_of_a_chunk_is_an_engine_failure(
    site, engines
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("a"))))
        conn.sendall(b"ff\r\ndata: {")  # a chunk that says 255 bytes and gives 7

    engine = engines(script)
    gateway(site, engine)
    got, _b, details = stream_outcome(site)
    assert got[0]["choices"][0]["delta"]["content"] == "a"
    assert got[-1]["error"]["message"] == "engine failed"
    assert (details["outcome"], details["reason"]) == ("engine failed", "closed")


def test_an_engine_that_closes_before_any_reply_is_a_502(site, engines):
    engine = engines(lambda e, c, s: None)
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine failed")
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "closed",
    )
    assert refusals(site) == []  # a dropped connection is no owner refusal


@pytest.mark.parametrize("status_line", [b"500 Internal Server Error", b"404 Not Found",
                                         b"429 Too Many Requests", b"302 Found",
                                         b"204 No Content"])  # fmt: skip
def test_an_engine_that_answers_another_status_is_a_502_with_none_of_its_body(
    site, engines, status_line
):
    engine = engines(reply_json(b'{"error":"PROMPT-ECHO secret"}', status=status_line))
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine failed")
    assert b"PROMPT-ECHO" not in body
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "status",
    )


def test_a_redirect_is_not_followed(site, engines):
    elsewhere = engines()

    def script(engine, conn, seen):
        target = f"http://127.0.0.1:{elsewhere.port}{CHAT}".encode()
        conn.sendall(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: " + target
                     + b"\r\nContent-Length: 0\r\n\r\n")  # fmt: skip

    engine = engines(script)
    gateway(site, engine)
    assert post(site, chat())[0] == 502
    assert elsewhere.requests == []


@pytest.mark.parametrize(
    ("stream", "content_type"),
    [(False, b"text/html"), (False, b"text/event-stream"), (True, b"application/json"),
     (True, b"text/plain")],
)  # fmt: skip
def test_an_engine_that_answers_with_another_kind_of_body_is_a_502(
    site, engines, stream, content_type
):
    def script(engine, conn, seen):
        body = b"data: {}\n\n"
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + content_type
                     + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)  # fmt: skip

    engine = engines(script)
    gateway(site, engine)
    status, _h, body = post(site, chat(stream=stream))
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine failed")
    assert only_call(site)["reason"] == "content type"


@pytest.mark.parametrize(
    "reply",
    [b"not json", b"[]", b"{}", b'{"choices":[]}', b'{"choices":[{"index":0}]}',
     b'{"choices":[{"index":0,"message":{"role":"assistant","content":5},"finish_reason":"stop"}]}',
     b'{"choices":[{"index":0,"message":{"role":"assistant","content":"x"}}]}',
     (b'{"choices":[{"index":0,"message":{"role":"assistant","content":"x"},"finish_reason":"stop"},'
      b'{"index":1,"message":{"role":"assistant","content":"y"},"finish_reason":"stop"}]}'),
     b'{"choices":[{"index":0,"message":{"role":"user","content":"x"},"finish_reason":"stop"}]}',
     (b'{"choices":[{"index":0,"message":{"role":"assistant","content":"x","tool_calls":"x"},'
      b'"finish_reason":"stop"}]}'),
     (b'{"choices":[{"index":0,"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}],'
      b'"choices":[]}'),
     b'{"choices":[{"index":0,"message":{"content":"\xff"},"finish_reason":"stop"}]}',
     b"[" * 100000],
)  # fmt: skip
def test_a_reply_that_is_not_in_the_form_is_a_502_and_none_of_it_is_forwarded(
    site, engines, reply
):
    engine = engines(reply_json(reply))
    gateway(site, engine)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine failed")
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "malformed",
    )


def test_a_reply_over_the_size_limit_is_a_502(site, engines):
    engine = engines(reply_json(completion("x" * 5000)))
    gateway(site, engine, max_reply=1000)
    status, _h, _body = post(site, chat())
    assert status == 502
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == (
        "engine failed",
        "oversized",
    )


def test_a_stream_over_the_size_limit_ends_with_the_error_event(site, engines):
    engine = engines(reply_stream([chunk_event("x" * 100) for _ in range(50)]))
    gateway(site, engine, max_stream=1000)
    got, _b, details = stream_outcome(site)
    assert got[-1]["error"]["message"] == "engine failed"
    assert (details["outcome"], details["reason"]) == ("engine failed", "oversized")


def test_only_the_fields_the_gateway_knows_reach_the_client_from_a_reply(site, engines):
    full = completion("Hello")
    full["x_secret"] = "ENGINE-SECRET"
    full["choices"][0]["message"]["function_call"] = {
        "name": "delete_files",
        "arguments": "{}",
    }
    full["choices"][0]["message"]["audio"] = {"data": "AAAA"}
    full["choices"][0]["logprobs"] = {"content": []}
    full["usage"]["prompt_tokens_details"] = {"cached": 1}
    engine = engines(reply_json(full))
    gateway(site, engine)
    _s, _h, body = post(site, chat())
    assert b"ENGINE-SECRET" not in body and b"delete_files" not in body
    assert b"audio" not in body and b"logprobs" not in body and b"cached" not in body
    assert json.loads(body)["choices"][0]["message"]["content"] == "Hello"


def test_only_the_fields_the_gateway_knows_reach_the_client_from_a_stream(
    site, engines
):
    engine = engines(reply_stream([
        chunk_event("a", extra={"x_secret": "ENGINE-SECRET"}),
        sse({"choices": [{"index": 0, "delta": {"content": "b", "function_call": {"name": "q"}},
                          "finish_reason": None, "logprobs": {}}]}),
        chunk_event("", finish="stop"),
    ]))  # fmt: skip
    gateway(site, engine)
    _got, body, _d = stream_outcome(site)
    assert (
        b"ENGINE-SECRET" not in body
        and b"function_call" not in body
        and b"logprobs" not in body
    )
    assert b'"content":"b"' in body


def test_the_usage_goes_to_a_caller_that_asked_for_it_and_to_the_entry_always(
    site, engines
):
    engine = engines(hello_stream())
    gateway(site, engine)
    _status, _h, body = post(
        site, chat(stream=True, stream_options={"include_usage": True})
    )
    got = events(body)
    assert got[-2] == {
        "id": "chatcmpl-123", "object": "chat.completion.chunk", "created": 1700000000,
        "model": "llama3.1:8b", "system_fingerprint": "fp_ollama", "choices": [],
        "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17},
    }  # fmt: skip
    details = only_call(site)
    assert (details["prompt_tokens"], details["output_tokens"]) == (12, 5)


# -- the engine's port: who owns it ------------------------------------------------------


def test_an_engine_on_a_port_a_user_not_allowed_owns_is_never_sent_a_request(
    site, engines
):
    engine = engines()
    gateway(site, engine, engine_uids=frozenset({ME + 1}))
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine unavailable")
    assert engine.requests == []  # not even the model list
    assert engine._conns == []  # no connection was made: the early check refused
    assert refusals(site) == [("engine owner", 1)]


def test_an_engine_on_a_port_the_allowed_users_own_is_served(site, engines):
    engine = engines()
    gateway(site, engine, engine_uids=frozenset({ME, ME + 1}))
    assert post(site, chat())[0] == 200


def test_the_default_owners_are_the_kernels_user_and_root():
    assert proxy_mod.owner_uids({}, own=1234) == {1234, 0}
    assert proxy_mod.owner_uids({proxy_mod.ENGINE_UID_ENV: "  "}, own=1234) == {1234, 0}
    assert proxy_mod.owner_uids({proxy_mod.ENGINE_UID_ENV: "996"}, own=1234) == {996}
    assert proxy_mod.owner_uids({proxy_mod.ENGINE_UID_ENV: "996, 5"}, own=1) == {996, 5}


@pytest.mark.parametrize(
    "value", ["x", "-1", "1.5", "1,,2", "1,x", "4294967295", "²", "0x10"]
)
def test_a_list_of_engine_users_that_is_not_one_is_refused_and_never_widens(value):
    with pytest.raises(proxy_mod.ProxyError) as caught:
        proxy_mod.owner_uids({proxy_mod.ENGINE_UID_ENV: value})
    assert caught.value.reason == "engine uid"


def table(rows) -> str:
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    lines = []
    for i, (local, state, uid) in enumerate(rows):
        lines.append(f"   {i}: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 "
                     f"00000000 {uid:5d}        0 {1000 + i} 1 0000000000000000 100 0 0 10 0")  # fmt: skip
    return head + "\n".join(lines) + "\n"


def test_the_listeners_are_read_from_the_tables_by_port_state_and_address(tmp_path):
    import sys

    def word(ip: str) -> str:
        import ipaddress

        packed = ipaddress.ip_address(ip).packed
        return "".join(f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}"
                       for i in range(0, len(packed), 4))  # fmt: skip

    (tmp_path / "tcp").write_text(table([
        (f"{word('127.0.0.1')}:2CAA", "0A", 111),  # the engine's port, on loopback
        (f"{word('0.0.0.0')}:2CAA", "0A", 222),  # on every address
        (f"{word('127.0.0.1')}:2CAA", "01", 333),  # a connection, not a listener
        (f"{word('127.0.0.1')}:2CAB", "0A", 444),  # another port
        (f"{word('192.0.2.7')}:2CAA", "0A", 555),  # an address the connection cannot reach
    ]))  # fmt: skip
    (tmp_path / "tcp6").write_text(table([
        (f"{word('::')}:2CAA", "0A", 666),  # dual stack
        (f"{word('::1')}:2CAA", "0A", 777),  # IPv6 loopback only: not reached from IPv4
        (f"{word('::ffff:127.0.0.1')}:2CAA", "0A", 888),
    ]))  # fmt: skip
    assert proxy_mod.listener_uids("127.0.0.1", 0x2CAA, str(tmp_path)) == {
        111,
        222,
        666,
        888,
    }
    assert proxy_mod.listener_uids("::1", 0x2CAA, str(tmp_path)) == {666, 777}
    assert proxy_mod.listener_uids("127.0.0.1", 1, str(tmp_path)) == set()


def test_a_missing_table_lists_nothing_and_an_unreadable_one_is_an_error(tmp_path):
    assert proxy_mod.listener_uids("127.0.0.1", 80, str(tmp_path)) == set()
    (tmp_path / "tcp").mkdir()
    with pytest.raises(OSError):
        proxy_mod.listener_uids("127.0.0.1", 80, str(tmp_path))


def test_a_table_that_cannot_be_read_refuses_the_engine(site, engines, tmp_path):
    (tmp_path / "tcp").mkdir()
    engine = engines()
    gateway(site, engine, proc=str(tmp_path))
    assert post(site, chat())[0] == 502
    assert engine.requests == []
    assert refusals(site) == [("engine owner", 1)]


def test_a_table_that_is_a_pipe_is_not_waited_for(site, engines, tmp_path):
    import signal

    os.mkfifo(tmp_path / "tcp")
    engine = engines()
    gateway(site, engine, proc=str(tmp_path))
    signal.alarm(20)
    status = post(site, chat())[0]
    assert status == 502
    assert engine.requests == []


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as another user")
def test_an_engine_that_a_process_of_another_user_listens_for_is_refused(site):
    import subprocess
    import sys

    nobody = 65534
    code = (
        "import os, socket, sys\n"
        f"os.setgroups([]); os.setgid({nobody}); os.setuid({nobody})\n"
        "import time\n"
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(4)\n"
        "print(s.getsockname()[1], flush=True)\n"
        "while True:\n"
        "    time.sleep(0.1)\n"
        "    try:\n"
        "        s.settimeout(0.1); c, _ = s.accept()\n"
        "    except OSError:\n"
        "        continue\n"
    )
    child = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)  # fmt: skip
    try:
        port = int(child.stdout.readline())
        service = service_mod.GatewayService(site.kernel)
        site.services.append(service)
        engine = RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", port)
        # The kernel's user and root are the default owners: nobody is neither.
        proxy = Proxy(service, engine, list_seconds=0.5)
        service.start()
        status, _h, body = post(site, chat())
        assert (status, json.loads(body)["error"]["message"]) == (
            502,
            "engine unavailable",
        )
        assert refusals(site) == [("engine owner", 1)]
        # With the user named, the engine is reached: it is a socket that
        # does not answer, so it gives no model list.
        proxy.engine_uids = frozenset({nobody})
        assert post(site, chat())[0] == 502
        assert sorted(refusals(site)) == [
            ("engine list failed", 1),
            ("engine owner", 1),
        ]
    finally:
        child.kill()
        child.wait(10)


# -- the audit log: before the engine, before the first byte, and no content -------------


def test_the_request_is_in_the_log_before_the_engine_is_reached(site, engines):
    seen = {}

    def script(engine, conn, request):
        seen["entries"] = [
            e["action"] for e in log_entries(site, "gateway_request", "gateway_call")
        ]
        reply_json(completion())(engine, conn, request)

    engine = engines(script)
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert seen["entries"] == ["gateway_request"]
    assert [e["action"] for e in log_entries(site, "gateway_request", "gateway_call")] == [
        "gateway_request", "gateway_call"
    ]  # fmt: skip


def test_the_request_is_in_the_log_before_the_first_byte_of_a_stream_is_relayed(
    site, engines
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.release.wait(10)
        conn.sendall(
            frame(sse(chunk_event("", finish="stop")))
            + frame(sse("[DONE]"))
            + b"0\r\n\r\n"
        )

    engine = engines(script)
    gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        sock.settimeout(10)
        got = b""
        while b"first" not in got:
            got += sock.recv(65536)
        started = log_entries(site, "gateway_request")
        assert len(started) == 1 and log_entries(site, "gateway_call") == []
        engine.release.set()
        read_all(sock)
    assert len(log_entries(site, "gateway_call")) == 1


def test_a_request_that_cannot_be_recorded_is_not_served_and_reaches_no_engine(
    site, engines, monkeypatch
):
    engine = engines()
    service = gateway(site, engine)
    real = service.record

    def record(action, *args, **kwargs):
        return False if action == "gateway_request" else real(action, *args, **kwargs)

    monkeypatch.setattr(service, "record", record)
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert [r.path for r in engine.requests] == ["/api/tags"]  # no prompt was sent
    assert refusals(site) == [("not recorded", 1)]
    assert site.proxy.held() == 0


def test_a_reply_whose_end_cannot_be_recorded_is_not_given(site, engines, monkeypatch):
    engine = engines()
    service = gateway(site, engine)
    real = service.record
    monkeypatch.setattr(
        service, "record",
        lambda action, *a, **k: False if action == "gateway_call" else real(action, *a, **k),
    )  # fmt: skip
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert b"Hello" not in body
    assert site.proxy.held() == 0


def caller_manifest(site) -> str:
    from core.kernel.data_plane.agent_manifest import check_agent

    return check_agent(site.store, "CEO")["sha256"]


def test_the_entries_hold_the_agent_the_model_the_outcome_the_counts_and_the_time(
    site, engines
):
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    (start,) = log_entries(site, "gateway_request")
    (end,) = log_entries(site, "gateway_call")
    assert (start["actor"], start["resource"]) == ("agent:CEO", "CEO")
    assert start["details"] == {
        "id": start["details"]["id"], "key": site.record["id"], "uid": ME, "pid": os.getpid(),
        "model": "llama3.1:8b", "engine": "ollama", "stream": False, "max_tokens": MAX_TOKENS,
        "bytes_in": len(json.dumps(chat()).encode()), "sponsor": "jdoe",
        "manifest": caller_manifest(site),
        **{
            k: start["details"][k]
            for k in ("reserved", "epoch", "seq", "state", "at", "day")
        },
    }  # fmt: skip
    sent = len(engine.requests[-1].body)
    assert start["details"]["reserved"] == proxy_mod.meter_mod.reserve_tokens(
        MAX_TOKENS, sent, 1
    )
    assert re.fullmatch(r"[0-9a-f]{16}", start["details"]["id"])
    details = end["details"]
    assert details["id"] == start["details"]["id"]
    assert {
        k: v for k, v in details.items()
        if k
        not in ("id", "ms", "bytes_out", "sponsor", "manifest", "epoch", "seq", "state", "at", "day")
    } == {
        "outcome": "ok", "reason": "-", "stream": False, "prompt_tokens": 10,
        "output_tokens": 3, "tools_removed": 0, "reserved": start["details"]["reserved"],
        "charged": max(13, -(-sent // 8) + -(-len("Hello!") // 8)),
    }  # fmt: skip
    assert isinstance(details["ms"], int) and details["bytes_out"] > 0
    assert "mac" in start and "mac" in end
    assert site.kernel.data_plane.verify_audit_integrity()


def test_no_prompt_reply_key_or_header_is_in_the_audit_log_the_log_or_an_error(
    site, engines, caplog
):
    caplog.set_level("DEBUG")
    prompt, answer = "PROMPT-SECRET-123", "REPLY-SECRET-456"
    whole = reply_json(completion(answer))
    streamed = reply_stream([chunk_event(answer), chunk_event("", finish="stop")])
    engine = engines(
        lambda e, c, seen: (streamed if seen.json()["stream"] else whole)(e, c, seen)
    )
    gateway(site, engine)
    assert (
        post(site, chat(content=prompt), headers=("X-Probe: HEADER-SECRET-789",))[0]
        == 200
    )
    assert post(site, chat(content=prompt, stream=True))[0] == 200
    errors = [
        post(site, chat(content=prompt, extra_field=prompt)),
        post(site, chat("signed-not-granted:7b", content=prompt)),
        post(site, chat("unsigned:1b", content=prompt)),
        post(site, chat(content=prompt, tools=[{"type": "function", "function": {"name": "x" + prompt}}])),
        post(site, None, raw=prompt.encode()),
        post(site, chat(content=prompt), path="/v1/chat/completions/" + prompt),
    ]  # fmt: skip
    site.services[-1].flush_refusals(force=True)
    log = (site.store / "audit" / "sovereign_audit.log").read_text()
    for secret in (prompt, answer, "HEADER-SECRET-789", site.key.split("_", 2)[2]):
        assert secret not in log, secret
        assert secret not in caplog.text, secret
        for _status, _headers, body in errors:
            assert secret.encode() not in body
    assert site.kernel.data_plane.verify_audit_integrity()


def test_a_keyed_entry_first_then_the_audit_log_verifies_after_requests(site, engines):
    engine = engines()
    gateway(site, engine)
    assert post(site, chat(stream=True))[0] == 200
    assert post(site, chat())[0] == 200
    site.services[-1].stop()
    assert site.kernel.data_plane.verify_audit_integrity()
    for entry in log_entries(site, "gateway_request", "gateway_call"):
        assert "mac" in entry


def test_the_keyless_actions_do_not_include_the_proxys(site):
    from core.kernel.data_plane import KEYLESS_ACTIONS

    for action in ("gateway_request", "gateway_call", "gateway_tool_removed"):
        assert action not in KEYLESS_ACTIONS
        assert action in proxy_source_actions()


def proxy_source_actions() -> set[str]:
    return {proxy_mod.REQUEST, proxy_mod.CALL, proxy_mod.TOOL_REMOVED}


# -- every engine that speaks the OpenAI paths: the same code --------------------------------


def llama_stream_script():
    """A stream as llama.cpp's server and vLLM write it: a tool call whose
    arguments come in pieces, content null in the deltas, the usage in the
    last chunk."""
    first = chunk_event(None, tool_calls=[
        {"index": 0, "id": "call_9", "type": "function",
         "function": {"name": "get_weather", "arguments": ""}}
    ])  # fmt: skip
    first["choices"][0]["delta"]["content"] = None
    pieces = [
        chunk_event(None, tool_calls=[{"index": 0, "function": {"arguments": part}}])
        for part in ('{"city"', ': "Oslo"}')
    ]
    last = chunk_event(None, finish="tool_calls", extra={"usage": {
        "prompt_tokens": 20, "completion_tokens": 7, "total_tokens": 27}})  # fmt: skip
    return reply_stream([first, *pieces, last])


@pytest.mark.parametrize("kind", [InferenceEngine.LLAMA_CPP, InferenceEngine.VLLM])
def test_llama_cpp_and_vllm_are_served_by_the_same_code_with_a_registered_file(
    site, engines, tmp_path, kind
):
    import hashlib

    weights = tmp_path / "weights.bin"
    weights.write_bytes(b"w" * 100)
    entry = {"name": "qwen3:32b", "sha256": hashlib.sha256(weights.read_bytes()).hexdigest(),
             "size": 100}  # fmt: skip
    (site.models_dir / mm.MANIFEST_FILE).write_text(
        json.dumps(mm.sign_manifest(site.owner, [entry]))
    )
    engine = engines(either_script(llama_stream_script()))
    service = service_mod.GatewayService(site.kernel)
    site.services.append(service)
    proxy = Proxy(service, relay_to(engine, kind), model_files={"qwen3:32b": weights},
                  engine_uids=frozenset({ME}))  # fmt: skip
    service.start()
    site.proxy = proxy
    status, _h, body = post(site, chat("qwen3:32b", tools=[WEATHER], stream=True))
    assert status == 200
    got = events(body)
    (withcall,) = [e for e in got[:-1] if "tool_calls" in e["choices"][0]["delta"]]
    assert withcall["choices"][0]["delta"]["tool_calls"][0]["function"] == {
        "name": "get_weather",
        "arguments": '{"city":"Oslo"}',
    }
    assert got[-2]["choices"][0]["finish_reason"] == "tool_calls"
    assert [r.path for r in engine.requests] == [CHAT]
    assert (only_call(site)["prompt_tokens"], only_call(site)["output_tokens"]) == (
        20,
        7,
    )
    assert log_entries(site, "gateway_request")[0]["details"]["engine"] == kind.value


def either_script(streamed):
    from gateway_fakes import either

    return either(reply_json(completion(model="qwen3:32b")), streamed)


def test_the_legacy_completion_path_is_served_and_checked_the_same_way(site, engines):
    text = {
        "id": "cmpl-1", "object": "text_completion", "created": 1700000000,
        "model": "llama3.1:8b",
        "choices": [{"text": "Hello", "index": 0, "logprobs": None, "finish_reason": "length"}],
        "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5},
    }  # fmt: skip
    streamed = reply_stream([
        {"id": "cmpl-1", "object": "text_completion", "created": 1700000000,
         "model": "llama3.1:8b",
         "choices": [{"text": "Hel", "index": 0, "finish_reason": None}]},
        {"id": "cmpl-1", "object": "text_completion", "created": 1700000000,
         "model": "llama3.1:8b",
         "choices": [{"text": "lo", "index": 0, "finish_reason": "length"}]},
    ])  # fmt: skip
    from gateway_fakes import either

    engine = engines(either(reply_json(text), streamed))
    gateway(site, engine)
    body = {"model": "llama3.1:8b", "prompt": "Say hello", "max_tokens": 5}
    status, _h, got = post(site, body, path="/v1/completions")
    assert status == 200
    assert json.loads(got)["choices"] == [
        {"index": 0, "text": "Hello", "finish_reason": "length"}
    ]
    assert engine.requests[-1].path == "/v1/completions"
    assert engine.requests[-1].json() == {**body, "stream": False}
    status, _h, got = post(site, {**body, "stream": True}, path="/v1/completions")
    texts = [e["choices"][0]["text"] for e in events(got)[:-1]]
    assert "".join(texts) == "Hello"
    for bad in (
        {**body, "prompt": ["a"]},
        {**body, "messages": []},
        {**body, "tools": []},
    ):
        assert post(site, bad, path="/v1/completions")[0] == 400
    assert (
        post(site, chat(), path="/v1/completions")[0] == 400
    )  # messages is not its field
    assert (
        post(site, {"model": "unsigned:1b", "prompt": "x"}, path="/v1/completions")[0]
        == 403
    )
    assert post(site, body, path="/v1/completions", method="GET")[0] == 405


# -- the engine is local --------------------------------------------------------------------


@pytest.mark.parametrize(
    "host", ["localhost", "192.0.2.1", "0.0.0.0", "::", "198.51.100.1", "example.org", "127.0.0.2",
             "::ffff:127.0.0.1", "[::1]", "", " 127.0.0.1", "127.0.0.1\\@192.0.2.1"],
)  # fmt: skip
def test_an_engine_is_a_loopback_address_literal_and_nothing_else(host):
    with pytest.raises(ValueError):
        RelayEngine(InferenceEngine.OLLAMA, host, 11434)


@pytest.mark.parametrize("port", [0, -1, 65536, "80", None, True])
def test_an_engine_has_a_port(port):
    with pytest.raises(ValueError):
        RelayEngine(InferenceEngine.OLLAMA, "127.0.0.1", port)


def test_an_engine_is_one_of_the_three_kinds():
    with pytest.raises(TypeError):
        RelayEngine("ollama", "127.0.0.1", 11434)


def test_building_an_engine_contacts_nothing(engines):
    engine = engines()
    relay_to(engine)
    assert engine.requests == []


def test_an_engine_at_the_ipv6_loopback_is_reached(site, engines):
    try:
        engine = engines(host="::1")
    except OSError:
        pytest.skip("no IPv6 loopback")
    service = service_mod.GatewayService(site.kernel)
    site.services.append(service)
    Proxy(service, RelayEngine(InferenceEngine.OLLAMA, "::1", engine.port),
          engine_uids=frozenset({ME}))  # fmt: skip
    service.start()
    assert post(site, chat())[0] == 200


def test_the_engine_is_reached_with_no_proxy_and_no_redirect_whatever_the_environment(
    site, engines, monkeypatch
):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://192.0.2.99:3128")
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert engine.requests[-1].path == CHAT


def test_nothing_in_the_proxy_listens_or_connects_off_the_machine(site, engines):
    import importlib

    claims = importlib.import_module("test_security_claims")
    engine = engines()
    gateway(site, engine)
    for _ in range(3):
        assert post(site, chat())[0] == 200
        assert post(site, chat(stream=True))[0] == 200
    port = f"{engine.port:04X}"
    found = [
        line for line in claims._network_sockets(os.getpid()) if f":{port}" not in line
    ]
    assert found == []  # only the fake engine's own listener is a network socket


def test_the_proxy_and_the_wire_import_no_http_library_and_no_socket():
    import ast
    from pathlib import Path

    root = Path(proxy_mod.__file__).parent
    for name in ("proxy.py", "wire.py"):
        tree = ast.parse((root / name).read_text())
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        assert not roots & {"requests", "urllib", "urllib3", "http", "socket", "ssl",
                            "httpx", "aiohttp", "select", "socketserver"}, name  # fmt: skip


# -- the seam: a stream a handler gives, and a handler set late ---------------------------


def test_a_handler_is_set_before_the_service_starts_only(site, engines):
    engine = engines()
    service = gateway(site, engine)
    with pytest.raises(RuntimeError):
        service.set_handler(lambda r, b, c: None)


def test_stopping_the_service_ends_a_stream_and_records_its_end(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.peer_gone(conn, 15)

    engine = engines(script)
    service = gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        sock.settimeout(10)
        got = b""
        while b"first" not in got:
            got += sock.recv(65536)
        service.stop()
    assert engine.ended.wait(5)
    assert only_call(site)["outcome"] == "client gone"
    assert log_entries(site, "gateway_stopped")
    assert site.kernel.data_plane.verify_audit_integrity()


# -- the service's side of a stream ----------------------------------------------------------


flat_http = importlib.import_module("gateway.http")


def stream_handler(pump, closed):
    def handler(request, body, caller):
        return flat_http.Stream(
            200, "text/event-stream", pump, lambda: closed.append(1)
        )

    return handler


def test_a_stream_a_handler_gives_is_sent_in_chunks_with_its_end_and_closed_once(site):
    closed, seen = [], {}

    def pump(sink):
        seen["gone"] = sink.gone()
        assert sink.write(b"one") and sink.write(b"two")

    service = base.serve(site, handler=stream_handler(pump, closed))
    reply = exchange(site, request("POST", "/x", key=site.key))
    head, _, body = reply.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n")
    assert body == b"3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"
    assert seen == {"gone": False} and closed == [1]
    service.stop()


def test_a_stream_that_raises_is_cut_with_no_end_and_is_closed(site, caplog):
    closed = []

    def pump(sink):
        sink.write(b"one")
        raise RuntimeError("secret text")

    base.serve(site, handler=stream_handler(pump, closed))
    reply = exchange(site, request("POST", "/x", key=site.key))
    assert reply.endswith(
        b"3\r\none\r\n"
    )  # no last chunk: the body did not end in order
    assert closed == [1]
    assert "secret" not in caplog.text
    assert base.get(site, key=site.key)[0] == 200


def test_a_stream_that_cannot_close_does_not_stop_the_service(site, caplog):
    def handler(request, body, caller):
        def close():
            raise RuntimeError("secret text")

        return flat_http.Stream(200, "text/plain", lambda sink: sink.write(b"x"), close)

    base.serve(site, handler=handler)
    reply = exchange(site, request("POST", "/x", key=site.key))
    assert reply.endswith(b"1\r\nx\r\n0\r\n\r\n")
    assert "secret" not in caplog.text
    assert base.get(site, key=site.key)[0] == 200


def test_a_stream_is_pumped_and_closed_when_the_peer_has_gone_before_the_head(site):
    closed, seen = [], threading.Event()

    def pump(sink):
        deadline = time.monotonic() + 5
        while not sink.gone() and time.monotonic() < deadline:
            time.sleep(0.02)
        seen.set()
        assert sink.write(b"x") is False

    base.serve(site, handler=stream_handler(pump, closed))
    sock = connect(site)
    sock.sendall(request("POST", "/x", key=site.key))
    sock.close()
    assert seen.wait(10)
    assert wait_for(lambda: closed == [1])


def test_a_peer_is_gone_when_it_has_closed_and_not_when_it_is_idle_or_has_sent_more():
    left, right = socket.socketpair()
    try:
        assert service_mod.peer_gone(left) is False
        right.sendall(b"GET / HTTP/1.1\r\n")  # a pipelined request is not a closed peer
        assert service_mod.peer_gone(left) is False
        assert left.recv(100) == b"GET / HTTP/1.1\r\n"
        right.close()
        assert service_mod.peer_gone(left) is True
        assert service_mod.peer_gone(left) is True
    finally:
        left.close()
    assert service_mod.peer_gone(left) is True  # a closed socket is gone


def test_a_caller_says_whether_its_connection_is_gone(site):
    seen = []

    def handler(request, body, caller):
        seen.append(caller.link.gone())
        time.sleep(0.5)
        seen.append(caller.link.gone())
        return flat_http.Response(200, b"{}")

    base.serve(site, handler=handler)
    sock = connect(site)
    sock.sendall(request("POST", "/x", key=site.key))
    time.sleep(0.2)
    sock.close()
    assert wait_for(lambda: len(seen) == 2)
    assert seen == [False, True]
    assert "link" not in repr(service_mod.Caller("k", "a", "m", 1, 2, object()))


# -- the engine client ---------------------------------------------------------------------


def test_an_exchange_with_no_listener_is_unreachable_and_a_listener_that_drops_is_closed(
    engines,
):
    from core.kernel.inference import RelayError

    engine = engines(lambda e, c, s: None)
    relay = relay_to(engine)
    with pytest.raises(RelayError) as caught:
        relay.relay(
            CHAT,
            b"{}",
            accept="application/json",
            connect_seconds=2,
            head_seconds=2,
            verify=allow,
        )
    assert caught.value.reason == "closed"
    engine.close()
    with pytest.raises(RelayError) as caught:
        relay.relay(
            CHAT,
            b"{}",
            accept="application/json",
            connect_seconds=2,
            head_seconds=2,
            verify=allow,
        )
    assert caught.value.reason == "unreachable"
    assert str(caught.value) == "unreachable"


def test_an_engine_that_does_not_answer_is_a_timeout_and_a_read_that_waits_is_ended(
    engines,
):
    from core.kernel.inference import RelayError

    engine = engines(lambda e, c, s: e.release.wait(20))
    relay = relay_to(engine)
    started = time.monotonic()
    with pytest.raises(RelayError) as caught:
        relay.relay(
            CHAT,
            b"{}",
            accept="application/json",
            connect_seconds=2,
            head_seconds=0.3,
            verify=allow,
        )
    assert caught.value.reason == "timeout"
    assert time.monotonic() - started < 3

    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(b"data: 1\n\n"))
        engine.release.wait(20)

    quiet = engines(script)
    relayed = relay_to(quiet).relay(CHAT, b"{}", accept="text/event-stream",
                                    connect_seconds=2, head_seconds=2, verify=allow)  # fmt: skip
    assert (relayed.status, relayed.content_type) == (200, "text/event-stream")
    assert relayed.read(2) == b"data: 1\n\n"
    with pytest.raises(RelayError) as caught:
        relayed.read(0.3)
    assert caught.value.reason == "timeout"
    relayed.close()


def test_a_read_that_waits_ends_when_the_connection_is_aborted_from_another_thread(
    engines,
):
    from core.kernel.inference import RelayError

    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        engine.release.wait(20)

    engine = engines(script)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream",
                                     connect_seconds=2, head_seconds=2, verify=allow)  # fmt: skip
    threading.Timer(0.3, relayed.abort).start()
    started = time.monotonic()
    with pytest.raises(RelayError) as caught:
        relayed.read(30)
    assert caught.value.reason == "closed" or relayed.read(1) == b""
    assert time.monotonic() - started < 5
    relayed.close()


def test_the_request_is_sent_as_json_with_no_compression_and_the_body_as_given(engines):
    engine = engines()
    relay_to(engine).relay(CHAT, b'{"a":1}', accept="application/json",
                           connect_seconds=2, head_seconds=2, verify=allow).close()  # fmt: skip
    (seen,) = engine.requests
    assert seen.body == b'{"a":1}'
    assert seen.headers["content-type"] == "application/json"
    assert seen.headers["accept"] == "application/json"
    assert seen.headers["accept-encoding"] == "identity"


def test_a_model_list_is_given_when_it_is_a_200_within_its_size_and_none_otherwise(
    engines,
):
    engine = engines(reply_json(b"{}", status=b"404 Not Found"))
    relay = relay_to(engine)
    assert json.loads(relay.listing("/api/tags", seconds=2, verify=allow))["models"]
    assert (
        relay.listing("/missing", seconds=2, verify=allow) is None
    )  # a status that is not 200
    from core.kernel.inference import RELAY_LIST_BYTES

    big = engines(reply_json(b"x" * (RELAY_LIST_BYTES + 1)))
    assert relay_to(big).listing("/anything", seconds=5, verify=allow) is None
    exact = engines(reply_json(b"x" * RELAY_LIST_BYTES))
    assert (
        len(relay_to(exact).listing("/anything", seconds=5, verify=allow))
        == RELAY_LIST_BYTES
    )
    slow = engines(lambda e, c, s: e.release.wait(10))
    started = time.monotonic()
    assert relay_to(slow).listing("/anything", seconds=0.5, verify=allow) is None
    assert time.monotonic() - started < 5
    engine.close()
    assert relay.listing("/api/tags", seconds=1, verify=allow) is None


def test_the_engine_client_is_not_given_a_proxy_a_redirect_or_a_name(
    engines, monkeypatch
):
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.99:3128")
    engine = engines()
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="application/json",
                                     connect_seconds=2, head_seconds=2, verify=allow)  # fmt: skip
    assert relayed.status == 200
    relayed.close()
    assert len(engine.requests) == 1


def test_the_air_gap_page_says_the_proxy_reaches_one_loopback_literal():
    page = " ".join((ROOT / "docs" / "AIR_GAP.md").read_text().split())
    assert (
        "The gateway proxy (`GATEWAY.md`) reaches one engine at `127.0.0.1` or `::1`, "
        "given as a literal: a name or any other address is refused when the engine is "
        "built, whether the gap is on or off."
    ) in page
    from core.kernel.inference import RELAY_HOSTS

    assert RELAY_HOSTS == ("127.0.0.1", "::1")


# -- places with the engine -----------------------------------------------------------------


def hold(site, n: int, engine, *, key=None):
    """n requests that wait on an engine that does not answer, each on its
    own connection; the sockets."""
    socks = []
    for _ in range(n):
        sock = connect(site)
        sock.sendall(request("POST", CHAT, key=key or site.key,
                             body=json.dumps(chat()).encode(),
                             headers=("Content-Type: application/json",)))  # fmt: skip
        socks.append(sock)
    return socks


def test_an_agent_has_two_requests_with_the_engine_and_the_third_waits_for_none(
    site, engines
):
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    socks = hold(site, 2, engine)
    try:
        assert wait_for(lambda: site.proxy.held("CEO") == 2)
        status, _h, body = post(site, chat())
        assert (status, json.loads(body)["error"]["message"]) == (
            429,
            "too many requests",
        )
        assert refusals(site) == [("no place", 1)]
        # The listing and a refusal are served while the places are taken.
        assert exchange(site, request(key=site.key))[:12] == b"HTTP/1.1 200"
        assert exchange(site, request(key=a_key()))[:12] == b"HTTP/1.1 401"
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()
    assert wait_for(lambda: site.proxy.held() == 0)


def a_key() -> str:
    return base.a_key()


def test_the_manifests_concurrent_limit_is_the_agents_cap(site, engines):
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30, per_agent=5)
    socks = hold(site, 5, engine)
    try:
        assert wait_for(lambda: site.proxy.held("CEO") == 5)
        assert post(site, chat())[0] == 429
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_the_proxy_has_its_own_total_below_the_connection_places(site, engines):
    assert proxy_mod.TOTAL * 2 <= service_mod.MAX_CONNECTIONS
    assert proxy_mod.PER_AGENT < proxy_mod.TOTAL
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30, per_agent=8, total=3)
    socks = hold(site, 3, engine)
    try:
        assert wait_for(lambda: site.proxy.held() == 3)
        assert post(site, chat())[0] == 429
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()


def test_a_place_is_given_back_whatever_ends_the_request(site, engines):
    engine = engines(reply_json(b"not json"))
    gateway(site, engine)
    for _ in range(5):
        assert post(site, chat())[0] == 502
    assert site.proxy.held() == 0
    assert post(site, chat("signed-not-granted:7b"))[0] == 403
    assert site.proxy.held() == 0


# -- a client that goes away -----------------------------------------------------------


def test_a_client_that_closes_mid_stream_closes_the_engines_connection(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.peer_gone(conn, 10)

    engine = engines(script)
    gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        sock.settimeout(10)
        got = b""
        while b"first" not in got:
            got += sock.recv(65536)
    # The client is gone; the engine sees its connection close.
    assert engine.ended.wait(5)
    call_written(site)
    details = only_call(site)
    assert details["outcome"] == "client gone"
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_client_that_closes_before_a_slow_engine_answers_ends_the_wait(site, engines):
    engine = engines(lambda e, c, s: e.release.wait(20))
    gateway(site, engine, head_seconds=30)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        assert wait_for(lambda: len(engine.requests) == 2)
    call_written(site)
    assert only_call(site)["outcome"] == "client gone"
    # The engine's place is held until the engine's thread ends, which is at the
    # head deadline at the latest.
    engine.release.set()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_client_that_does_not_read_the_stream_is_dropped(site, engines, monkeypatch):
    monkeypatch.setattr(service_mod, "WRITE_SECONDS", 0.5)

    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        try:
            for i in range(2000):
                conn.sendall(frame(sse(chunk_event("x" * 20000))))
        except OSError:
            engine.ended.set()

    engine = engines(script)
    gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        assert engine.ended.wait(
            30
        )  # the engine's writes fail once the gateway stopped reading
        call_written(site)
    assert only_call(site)["outcome"] == "client gone"
    assert wait_for(lambda: site.proxy.held() == 0)


# -- the agent stops being allowed while a request is under way ---------------------------


@pytest.mark.parametrize("what", ["suspended", "paused", "revoked"])
def test_a_stream_ends_with_the_refused_event_when_the_agent_stops_being_allowed(
    site, engines, what
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        engine.peer_gone(conn, 15)

    engine = engines(script)
    gateway(site, engine)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat(stream=True)).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        sock.settimeout(10)
        got = b""
        while b"first" not in got:
            got += sock.recv(65536)
        if what == "suspended":
            suspension_path(site.store, "CEO").parent.mkdir(exist_ok=True)
            suspension_path(site.store, "CEO").write_text("{}")
        elif what == "paused":
            pause_path(site.store, "CEO").parent.mkdir(parents=True, exist_ok=True)
            pause_path(site.store, "CEO").write_text("{}")
        else:
            gateway_keys.revoke(site.store, site.record["id"])
        rest = read_all(sock)
    got_events = events(got.partition(b"\r\n\r\n")[2] + rest)
    assert got_events[-1] == {"error": {"message": "refused", "type": "gateway_error"}}
    assert b"[DONE]" not in got + rest
    assert engine.ended.wait(5)  # the engine's connection was closed
    assert only_call(site)["outcome"] == "refused"
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_reply_waited_for_is_not_given_when_the_agent_is_suspended_meanwhile(
    site, engines
):
    engine = engines(lambda e, c, s: e.release.wait(20))
    gateway(site, engine, head_seconds=30)
    sent = request("POST", CHAT, key=site.key, body=json.dumps(chat()).encode(),
                   headers=("Content-Type: application/json",))  # fmt: skip
    with connect(site) as sock:
        sock.sendall(sent)
        assert wait_for(lambda: len(engine.requests) == 2)
        suspension_path(site.store, "CEO").parent.mkdir(exist_ok=True)
        suspension_path(site.store, "CEO").write_text("{}")
        status, _h, body = split(read_all(sock))
    from test_gateway_service import FIXED_401

    assert (status, body) == (401, FIXED_401.partition(b"\r\n\r\n")[2])
    assert only_call(site)["outcome"] == "refused"
    engine.release.set()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_whole_reply_is_not_given_when_the_agent_is_suspended_as_it_arrives(
    site, engines, monkeypatch
):
    engine = engines()
    service = gateway(site, engine)
    calls = []
    real = service.recheck

    def recheck(request, caller):
        calls.append(1)
        if len(calls) >= 2:  # the check before the engine passed, the next fails
            return False
        return real(request, caller)

    monkeypatch.setattr(service, "recheck", recheck)
    status, _h, _b = post(site, chat())
    assert status == 401
    assert only_call(site)["outcome"] == "refused"


# -- deadlines: a slow engine and a hung one ----------------------------------------------


def wait_for(condition, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


@pytest.mark.parametrize("stream", [True, False])
def test_an_engine_that_never_answers_is_a_504_at_the_head_deadline(
    site, engines, stream
):
    engine = engines(lambda e, c, s: e.release.wait(30))
    # The head of a stream has the head time, the head of a reply that does not
    # stream has the request's whole total.
    gateway(site, engine, head_seconds=0.5, total_floor=0.5, total_ceiling=0.5)
    started = time.monotonic()
    status, _h, body = post(site, chat(stream=stream))
    assert time.monotonic() - started < 5
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert (only_call(site)["outcome"], only_call(site)["reason"]) == ("timeout", "-")
    assert wait_for(lambda: site.proxy.held() == 0)


def test_an_engine_that_goes_quiet_in_a_stream_ends_it_at_the_idle_deadline(
    site, engines
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("a"))))
        engine.release.wait(30)

    engine = engines(script)
    gateway(site, engine, idle_seconds=0.5)
    started = time.monotonic()
    got, _b, details = stream_outcome(site)
    assert time.monotonic() - started < 5
    assert got[0]["choices"][0]["delta"]["content"] == "a"
    assert got[-1] == {"error": {"message": "engine timeout", "type": "gateway_error"}}
    assert details["outcome"] == "timeout"


def test_a_slow_engine_that_keeps_sending_is_cut_at_the_total_deadline(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        for i in range(100):
            conn.sendall(frame(sse(chunk_event(f"t{i}"))))
            time.sleep(0.1)

    engine = engines(script)
    gateway(site, engine, total_floor=1.0, total_ceiling=1.0)
    started = time.monotonic()
    got, _b, details = stream_outcome(site)
    assert 0.8 < time.monotonic() - started < 6
    assert got[-1]["error"]["message"] == "engine timeout"
    assert 3 < len(got) < 20
    assert details["outcome"] == "timeout"
    assert engine.peer_gone(engine._conns[-1], 3) or engine.broke


def test_a_slow_reply_that_does_not_stream_is_cut_at_the_total_deadline(site, engines):
    def script(engine, conn, seen):
        body = json.dumps(completion()).encode()
        conn.sendall(head_json(len(body)))
        for byte in body:
            conn.sendall(bytes([byte]))
            time.sleep(0.05)

    engine = engines(script)
    gateway(site, engine, total_floor=1.0, total_ceiling=1.0)
    started = time.monotonic()
    status, _h, body = post(site, chat())
    assert time.monotonic() - started < 6
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert only_call(site)["outcome"] == "timeout"


def test_an_engine_that_is_not_listening_is_a_502_and_nothing_is_sent(site, engines):
    engine = engines()
    gateway(site, engine)
    engine.close()
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine unavailable")
    assert refusals(site) == [("engine down", 1)]


@pytest.mark.parametrize("seconds", [0, -5])
def test_a_read_with_no_time_left_times_out_and_does_not_fail_on_the_number(
    engines, seconds
):
    from core.kernel.inference import RelayError

    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        engine.release.wait(10)

    engine = engines(script)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    with pytest.raises(RelayError) as caught:
        relayed.read(seconds)
    assert caught.value.reason == "timeout"
    relayed.close()
    engine.release.set()


def test_a_failed_exchange_leaves_no_descriptor_open_even_when_its_hold_is_kept(
    engines,
):
    from core.kernel.inference import RelayError

    engine = engines(lambda e, c, s: e.release.wait(10))
    relay = relay_to(engine)
    holds = []
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        holds.append(relay.new_hold())
        with pytest.raises(RelayError):
            relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2,
                        head_seconds=0.05, verify=allow, hold=holds[-1])  # fmt: skip
    engine.release.set()  # the engine's ends close; what is left is the client's
    time.sleep(0.5)
    assert len(os.listdir("/proc/self/fd")) - before < 6


def test_a_head_that_is_aborted_after_it_was_read_leaves_no_descriptor_open(engines):
    from core.kernel.inference import RelayError

    engine = engines(lambda e, c, s: None)  # the engine answers nothing and closes
    relay = relay_to(engine)
    before = len(os.listdir("/proc/self/fd"))
    holds = []
    for _ in range(10):
        hold = relay.new_hold()
        holds.append(hold)

        def verify(sock, hold=hold):
            hold.abort()  # the abort comes with the connection, before the head

        with pytest.raises(RelayError):
            relay.relay(CHAT, b"{}", accept="application/json", connect_seconds=2,
                        head_seconds=5, verify=verify, hold=hold)  # fmt: skip
    time.sleep(0.5)
    assert len(os.listdir("/proc/self/fd")) - before < 6


def test_a_head_deadline_that_has_passed_is_a_timeout_and_not_an_error_of_the_number(
    engines,
):
    from core.kernel.inference import RelayError

    engine = engines()
    with pytest.raises(RelayError) as caught:
        relay_to(engine).relay(CHAT, b"{}", accept="application/json", connect_seconds=2,
                               head_seconds=5, verify=allow, deadline=time.monotonic() - 1)  # fmt: skip
    assert caught.value.reason == "timeout"


# -- the time a request may last, and the waits inside it -----------------------------------------


def total_of(site, engines, max_tokens, **options):
    """The total a proxy built with `options` gives a request of max_tokens: the
    proxy is built on a service that is never started."""
    unstarted = types.SimpleNamespace(
        set_handler=lambda handler: None, store=site.store, record=lambda *a, **k: True
    )
    options.setdefault("engine_uids", frozenset({ME}))
    return Proxy(unstarted, relay_to(engines()), **options).total_for(max_tokens)


@pytest.mark.parametrize(
    ("max_tokens", "rate", "total"),
    [
        (4096, 2.0, 2168.0),  # the default cap at the lowest speed taken
        (4096, 5.0, 939.2),  # an engine that keeps 5 tokens a second finishes with margin
        (1, 2.0, 600.0),  # the floor
        (960, 2.0, 600.0),  # 480 + 120 is exactly the floor
        (962, 2.0, 601.0),  # one token more than the floor
        (6960, 2.0, 3600.0),  # 3480 + 120 is exactly the ceiling
        (6962, 2.0, 3600.0),  # and no more
        (10_000_000, 2.0, 3600.0),
        (4096, 0.1, 3600.0),  # the slowest rate asked for gives the ceiling
        (100, 100.0, 600.0),  # the fastest rate gives the floor
    ],
)  # fmt: skip
def test_the_time_a_request_may_last_is_derived_from_its_tokens_between_a_floor_and_a_ceiling(
    site, engines, max_tokens, rate, total
):
    got = total_of(site, engines, max_tokens, min_tokens_per_second=rate)
    assert got == pytest.approx(total)


def test_the_floor_the_ceiling_and_the_allowance_are_the_proxys_to_set(site, engines):
    assert (
        total_of(site, engines, 2, total_floor=5, total_ceiling=50, load_allowance=1)
        == 5
    )
    assert total_of(site, engines, 1000, total_floor=5, total_ceiling=50, load_allowance=1,
                    min_tokens_per_second=2) == 50  # fmt: skip
    assert total_of(site, engines, 20, total_floor=5, total_ceiling=50, load_allowance=3,
                    min_tokens_per_second=2) == 13  # fmt: skip


def test_a_request_gets_the_total_of_its_own_tokens(site, engines):
    engine = engines()
    gateway(site, engine, total_floor=1.0, total_ceiling=1000.0, load_allowance=10,
            min_tokens_per_second=10)  # fmt: skip
    seen = []
    real = proxy_mod._Exchange.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        seen.append(self.total)

    proxy_mod._Exchange.__init__ = init
    try:
        assert post(site, chat(max_tokens=100))[0] == 200
        assert post(site, chat(max_tokens=300))[0] == 200
        assert post(site, chat())[0] == 200  # asks for the manifest's most, 512
    finally:
        proxy_mod._Exchange.__init__ = real
    assert seen == [20.0, 40.0, 10 + MAX_TOKENS / 10]


@pytest.mark.parametrize(
    "value",
    [
        "fast",
        "0",
        "0.09",
        "100.1",
        "-1",
        "nan",
        "inf",
        "1e999",
        "1,5",
        "2 3",
        "+2",
        "1e1",
        ".5",
        "5.",
        "2_0",
        "\u0662",
        "\u0662.\u0665",
        "\uff12",
        "\xa02",
        "2\xa0",
        "\u20032",
        "2\x0b",
        "0x2",
        "2.5.1",
    ],
)
def test_a_minimum_rate_that_is_not_a_number_in_range_stops_the_build(value):
    with pytest.raises(proxy_mod.ProxyError) as caught:
        proxy_mod.min_rate({proxy_mod.RATE_ENV: value})
    assert caught.value.reason == "min rate" and str(caught.value) == "min rate"


@pytest.mark.parametrize(
    ("value", "rate"),
    [(None, 2.0), ("", 2.0), ("  ", 2.0), ("0.1", 0.1), ("100", 100.0), (" 5 ", 5.0), ("2.5", 2.5), ("\t5\n", 5.0), ("007", 7.0), ("0.10", 0.1)],
)  # fmt: skip
def test_a_minimum_rate_in_range_is_read_and_an_unset_one_is_two(value, rate):
    env = {} if value is None else {proxy_mod.RATE_ENV: value}
    assert proxy_mod.min_rate(env) == rate
    assert proxy_mod.min_rate({}) == proxy_mod.MIN_TOKENS_PER_SECOND


def test_the_build_reads_the_rate_from_the_environment_and_a_bad_one_stops_it(
    site, engines, monkeypatch
):
    monkeypatch.setenv(proxy_mod.RATE_ENV, "4")
    assert total_of(site, engines, 4000) == 4000 / 4 + 120
    monkeypatch.setenv(proxy_mod.RATE_ENV, "nope")
    service = service_mod.GatewayService(site.kernel)
    site.services.append(service)
    with pytest.raises(proxy_mod.ProxyError):
        Proxy(service, relay_to(engines()))


def test_a_reply_that_does_not_stream_may_take_longer_than_the_head_time_of_a_stream(
    site, engines
):
    body = json.dumps(completion()).encode()

    def script(eng, conn, seen):
        if seen.path == CHAT:
            time.sleep(1.5)  # three times the head time of a stream
        conn.sendall(head_json(len(body)) + body)

    engine = engines(script)
    gateway(site, engine, head_seconds=0.5, total_floor=5.0, total_ceiling=5.0)
    started = time.monotonic()
    assert post(site, chat())[0] == 200
    assert time.monotonic() - started > 1.4


def test_a_stream_may_last_longer_than_the_old_total_when_the_derived_total_allows(
    site, engines
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        for i in range(8):
            conn.sendall(frame(sse(chunk_event(f"t{i}"))))
            time.sleep(0.25)
        conn.sendall(
            frame(sse(chunk_event("", finish="stop")))
            + frame(sse("[DONE]"))
            + b"0\r\n\r\n"
        )

    engine = engines(script)
    gateway(site, engine, total_floor=5.0, total_ceiling=5.0, idle_seconds=1.0)
    started = time.monotonic()
    got = events(post(site, chat(stream=True))[2])
    assert (
        got[-1] == "[DONE]" and time.monotonic() - started > 1.9
    )  # past a 1.5 s total


def test_a_stream_is_cut_at_its_derived_total_after_the_text_it_sent(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        try:
            for i in range(100):
                conn.sendall(frame(sse(chunk_event(f"t{i}"))))
                time.sleep(0.1)
        except OSError:
            engine.ended.set()

    engine = engines(script)
    gateway(site, engine, total_floor=1.5, total_ceiling=1.5, idle_seconds=1.0)
    started = time.monotonic()
    got = events(post(site, chat(stream=True))[2])
    assert 1.3 < time.monotonic() - started < 2.6
    assert got[-1] == {"error": {"message": "engine timeout", "type": "gateway_error"}}
    assert len(got) > 5  # the text sent before it stays
    assert only_call(site)["outcome"] == "timeout"
    assert engine.ended.wait(3)


def test_the_first_piece_of_a_stream_waits_longer_than_the_silence_between_pieces(
    site, engines
):
    def late_first(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)  # the head at once, then the prompt is evaluated
        time.sleep(1.2)
        conn.sendall(frame(sse(chunk_event("first"))) + frame(sse(chunk_event("", finish="stop")))
                     + frame(sse("[DONE]")) + b"0\r\n\r\n")  # fmt: skip

    engine = engines(late_first)
    gateway(
        site,
        engine,
        first_seconds=4.0,
        idle_seconds=0.5,
        total_floor=10,
        total_ceiling=10,
    )
    assert events(post(site, chat(stream=True))[2])[-1] == "[DONE]"


def test_the_silence_between_pieces_after_the_first_is_the_idle_time(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first"))))
        time.sleep(1.5)  # longer than the idle time, shorter than the first-piece time
        try:
            conn.sendall(frame(sse(chunk_event("late"))))
        except OSError:
            engine.ended.set()

    engine = engines(script)
    gateway(
        site,
        engine,
        first_seconds=4.0,
        idle_seconds=0.5,
        total_floor=10,
        total_ceiling=10,
    )
    started = time.monotonic()
    got = events(post(site, chat(stream=True))[2])
    assert got[-1]["error"]["message"] == "engine timeout"
    assert (
        time.monotonic() - started < 1.4
    )  # cut at the idle time, not at the first-piece time


def test_the_first_piece_is_held_to_the_time_the_request_has_left(site, engines):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        engine.peer_gone(conn, 10)

    engine = engines(script)
    gateway(site, engine, first_seconds=30, total_floor=1.0, total_ceiling=1.0)
    started = time.monotonic()
    got = events(post(site, chat(stream=True))[2])
    assert got[-1]["error"]["message"] == "engine timeout"
    assert time.monotonic() - started < 2.5


def test_the_service_puts_no_time_of_its_own_on_a_request_past_its_body(
    site, engines, monkeypatch
):
    for name in ("HEAD_SECONDS", "BODY_SECONDS", "WRITE_SECONDS"):
        monkeypatch.setattr(service_mod, name, 0.4)
    body = json.dumps(completion()).encode()

    def script(eng, conn, seen):
        if seen.path == CHAT:
            time.sleep(1.6)  # four times each time the service keeps
        conn.sendall(head_json(len(body)) + body)

    engine = engines(script)
    gateway(site, engine, total_floor=10, total_ceiling=10)
    assert post(site, chat())[0] == 200


def test_a_second_request_of_an_agent_with_both_places_taken_is_refused_at_once(
    site, engines
):
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30, total_floor=30, total_ceiling=30)
    socks = hold(site, 2, engine)
    try:
        assert wait_for(lambda: site.proxy.held("CEO") == 2)
        started = time.monotonic()
        status, _h, body = post(site, chat())
        assert time.monotonic() - started < 1.5
        assert (status, json.loads(body)["error"]["message"]) == (
            429,
            "too many requests",
        )
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()


# -- a busy engine is not an impostor, and a chunk size is only what the standard says -------------


@pytest.mark.parametrize(
    ("results", "reason", "refusal"),
    [
        ([set()], "not accepted", "engine not accepted"),
        ([{ME + 1}], "owner", "engine owner"),
        ([{ME, ME + 1}], "owner", "engine owner"),
    ],
)
def test_a_connection_nobody_accepted_is_told_from_one_the_wrong_user_owns_on_the_model_list(
    site, engines, monkeypatch, results, reason, refusal
):
    engine = engines()
    gateway(site, engine)
    monkeypatch.setattr(proxy_mod, "VERIFY_WAIT", 0.001)
    monkeypatch.setattr(proxy_mod, "connection_uids", lookup(site, results)[0])
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (502, "engine unavailable")
    assert engine.requests == []
    assert refusals(site) == [(refusal, 1)]


def test_an_unreadable_table_is_an_owner_refusal_not_a_busy_engine(
    site, engines, monkeypatch
):
    engine = engines()
    gateway(site, engine)

    def look(*a, **k):
        raise OSError("secret")

    monkeypatch.setattr(proxy_mod, "connection_uids", look)
    assert post(site, chat())[0] == 502
    assert refusals(site) == [("engine owner", 1)]


@pytest.mark.parametrize(
    ("second", "reason", "refusal"),
    [
        (set(), "not accepted", "engine not accepted"),
        ({ME + 1}, "owner", "engine owner"),
    ],
)
def test_the_entry_of_a_request_the_engine_did_not_accept_says_so(
    site, engines, monkeypatch, second, reason, refusal
):
    engine = engines()
    gateway(site, engine)
    monkeypatch.setattr(proxy_mod, "VERIFY_WAIT", 0.001)
    monkeypatch.setattr(proxy_mod, "connection_uids", lookup(site, [{ME}, second])[0])
    assert post(site, chat())[0] == 502
    details = only_call(site)
    assert (details["outcome"], details["reason"]) == ("engine failed", reason)
    assert refusals(site) == [(refusal, 1)]
    assert [r.path for r in engine.requests] == ["/api/tags"]
    assert reason in proxy_mod.FAIL_REASONS


def test_the_two_reasons_a_connection_is_refused_are_words_of_the_pages_and_the_service():
    for word in ("engine owner", "engine not accepted"):
        assert word in service_mod.REFUSAL_REASONS and word in proxy_mod.REPLIES
    assert proxy_mod.REFUSALS_BY_RELAY == {
        "owner": "engine owner", "not accepted": "engine not accepted",
    }  # fmt: skip
    from core.kernel.inference import RELAY_REASONS

    assert {"owner", "not accepted"} <= RELAY_REASONS
    assert "not accepted" in AUDIT_DOC and "`not accepted`" in AUDIT_DOC


def test_verify_says_which_of_the_two_it_found(site, engines, monkeypatch):
    engine = engines()
    gateway(site, engine)
    monkeypatch.setattr(proxy_mod, "VERIFY_WAIT", 0.001)
    sock = socket.create_connection(("127.0.0.1", engine.port))
    try:
        for results, reason in (([set()], "not accepted"), ([{ME + 1}], "owner")):
            monkeypatch.setattr(proxy_mod, "connection_uids", lookup(site, results)[0])
            with pytest.raises(proxy_mod._Unverified) as caught:
                site.proxy.verify(sock)
            assert caught.value.reason == reason
        monkeypatch.setattr(proxy_mod, "connection_uids", lookup(site, [{ME}])[0])
        site.proxy.verify(sock)  # an allowed owner passes
    finally:
        sock.close()


BAD_SIZES = [
    b" 5", b"5 ", b" 5 ", b"5 \t", b"+5", b"-5", b"-0", b"0x5", b"5_0", b"5 x;", b"5\r;x", b"5\x0b;x", b"5\x0c;x", b"5 \r ;x", b"", b"g", b"5\t",
    b"1" * 17, b"5;a\rb", b"G", b"\xef\xbc\x95",
]  # fmt: skip


def chunked_engine(engines, size_line: bytes, end=b"\r\n"):
    def script(engine, conn, seen):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                     b"Transfer-Encoding: chunked\r\n\r\n" + size_line + end + b"HELLO\r\n0\r\n\r\n")  # fmt: skip
        engine.peer_gone(conn, 3)

    return engines(script)


def read_all_of(relayed) -> bytes:
    data = b""
    while piece := relayed.read(1):
        data += piece
    return data


@pytest.mark.parametrize(("size", "length"), [(b"5", 5), (b"05", 5), (b"5;ext=1", 5),
                                              (b"5;", 5), (b"0000000000000005", 5), (b"5 ;x", 5), (b"5\t \t;", 5)])  # fmt: skip
def test_a_chunk_size_of_digits_with_an_extension_is_the_size_of_the_chunk(
    engines, size, length
):
    engine = chunked_engine(engines, size)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    assert read_all_of(relayed) == b"HELLO"[:length]
    relayed.close()


@pytest.mark.parametrize("size", BAD_SIZES)
def test_a_chunk_size_in_any_other_form_is_a_reply_that_closed(engines, size):
    from core.kernel.inference import RelayError

    engine = chunked_engine(engines, size)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    with pytest.raises(RelayError) as caught:
        read_all_of(relayed)
    assert caught.value.reason == "closed"
    relayed.close()


def test_a_chunk_size_line_ended_by_a_bare_line_feed_is_refused(engines):
    from core.kernel.inference import RelayError

    engine = chunked_engine(engines, b"5", end=b"\n")
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    with pytest.raises(RelayError):
        read_all_of(relayed)
    relayed.close()


def test_a_chunk_size_line_of_exactly_the_limit_is_read(engines):
    from core.kernel.inference import _CHUNK_LINE_LIMIT

    size = b"5;" + b"x" * (
        _CHUNK_LINE_LIMIT - len(b"5;") - 2
    )  # with its CRLF, the limit
    engine = chunked_engine(engines, size)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    assert read_all_of(relayed) == b"HELLO"
    relayed.close()


def test_a_chunk_size_line_one_byte_over_the_limit_is_refused(engines):
    from core.kernel.inference import _CHUNK_LINE_LIMIT, RelayError

    size = b"5;" + b"x" * (
        _CHUNK_LINE_LIMIT - len(b"5;") - 1
    )  # with its CRLF, one over
    engine = chunked_engine(engines, size)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    with pytest.raises(RelayError):
        read_all_of(relayed)
    relayed.close()


def test_a_chunk_size_line_over_the_limit_is_refused(engines):
    from core.kernel.inference import RelayError

    engine = chunked_engine(engines, b"5;" + b"x" * 70000)
    relayed = relay_to(engine).relay(CHAT, b"{}", accept="text/event-stream", connect_seconds=2,
                                     head_seconds=5, verify=allow)  # fmt: skip
    with pytest.raises(RelayError):
        read_all_of(relayed)
    relayed.close()


# -- the head of a stream: before the first piece, or with it ---------------------------------------


def stream_ends(site, engines, script, **options):
    """Serve a streamed request from `script` through the proxy and return how
    long it took, its events and its status."""
    engine = engines(script)
    gateway(site, engine, **options)
    started = time.monotonic()
    status, _h, body = post(site, chat(stream=True))
    return time.monotonic() - started, status, body, engine


def head_with_the_first_piece_after(delay):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        time.sleep(delay)  # the model loads and the prompt is evaluated, then both
        try:
            conn.sendall(STREAM_HEAD + frame(sse(chunk_event("first")))
                         + frame(sse(chunk_event("", finish="stop")))
                         + frame(sse("[DONE]")) + b"0\r\n\r\n")  # fmt: skip
        except OSError:
            engine.ended.set()

    return script


@pytest.mark.parametrize(
    ("stream", "head", "first", "total", "wanted"),
    [
        (True, 120.0, 300.0, 2168.0, 420.0),  # the head and the first piece together
        (True, 120.0, 300.0, 600.0, 420.0),
        (True, 120.0, 300.0, 300.0, 300.0),  # no more than the request has
        (True, 1.0, 2.0, 3.0, 3.0),  # exactly the total
        (True, 1.0, 2.0, 2.5, 2.5),
        (True, 1.0, 2.0, 3.5, 3.0),
        (False, 120.0, 300.0, 2168.0, 2168.0),  # a reply that does not stream: the total
        (False, 1.0, 2.0, 5.0, 5.0),
    ],
)  # fmt: skip
def test_the_time_for_the_head_of_a_stream_is_the_head_and_the_first_piece_together(
    site, engines, stream, head, first, total, wanted
):
    unstarted = types.SimpleNamespace(
        set_handler=lambda handler: None, store=site.store, record=lambda *a, **k: True
    )
    proxy = Proxy(unstarted, relay_to(engines()), head_seconds=head, first_seconds=first,
                  engine_uids=frozenset({ME}))  # fmt: skip
    assert proxy.head_wait(stream, total) == wanted


def test_the_default_head_wait_of_a_stream_is_420_seconds_and_of_the_rest_the_total(
    site, engines
):
    unstarted = types.SimpleNamespace(
        set_handler=lambda handler: None, store=site.store, record=lambda *a, **k: True
    )
    proxy = Proxy(unstarted, relay_to(engines()), engine_uids=frozenset({ME}))
    assert proxy.head_wait(True, proxy.total_for(4096)) == 420.0
    assert proxy.head_wait(False, proxy.total_for(4096)) == 2168.0
    assert proxy.head_wait(True, proxy.total_for(1)) == 420.0


def test_a_head_that_comes_with_the_first_piece_after_the_head_time_is_served(
    site, engines
):
    # An engine that writes the head with its first piece answers after the
    # head time and before the head time and the first-piece time together.
    taken, status, body, _engine = stream_ends(
        site, engines, head_with_the_first_piece_after(1.2),
        head_seconds=0.5, first_seconds=3.0, idle_seconds=0.5,
        total_floor=10.0, total_ceiling=10.0,
    )  # fmt: skip
    assert status == 200 and events(body)[-1] == "[DONE]"
    assert taken > 1.1


def test_a_head_that_never_comes_is_cut_at_the_head_and_the_first_piece_together(
    site, engines
):
    taken, status, body, _engine = stream_ends(
        site, engines, lambda e, c, s: e.release.wait(30),
        head_seconds=0.6, first_seconds=1.0, idle_seconds=0.5,
        total_floor=10.0, total_ceiling=10.0,
    )  # fmt: skip
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert 1.5 < taken < 2.8  # neither the head time alone nor the whole total


def test_a_head_that_comes_with_a_piece_after_both_times_is_cut(site, engines):
    taken, status, _body, _engine = stream_ends(
        site, engines, head_with_the_first_piece_after(4.0),
        head_seconds=0.6, first_seconds=1.0, idle_seconds=0.5,
        total_floor=10.0, total_ceiling=10.0,
    )  # fmt: skip
    assert status == 504 and taken < 2.8


def test_the_head_of_a_stream_is_not_waited_for_past_the_total(site, engines):
    taken, status, body, _engine = stream_ends(
        site, engines, lambda e, c, s: e.release.wait(30),
        head_seconds=5.0, first_seconds=5.0, idle_seconds=0.5,
        total_floor=1.0, total_ceiling=1.0,
    )  # fmt: skip
    assert (status, json.loads(body)["error"]["message"]) == (504, "engine timeout")
    assert 0.8 < taken < 2.2


def test_a_head_at_once_and_a_first_piece_after_the_first_piece_time_is_cut_there(
    site, engines
):
    def script(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD

        conn.sendall(STREAM_HEAD)
        engine.release.wait(30)

    taken, _status, body, _engine = stream_ends(
        site, engines, script,
        head_seconds=3.0, first_seconds=1.0, idle_seconds=0.3,
        total_floor=10.0, total_ceiling=10.0,
    )  # fmt: skip
    assert events(body)[-1]["error"]["message"] == "engine timeout"
    assert 0.8 < taken < 2.2  # the first-piece time, not the head time or the total


# -- the look at a request and an engine that answers after it was given up on --------------


def _an_opening(relay, abandoned):
    """An opening whose engine is `relay`, and the place it would give back."""
    gives = []
    engine = types.SimpleNamespace(
        new_hold=lambda: types.SimpleNamespace(abort=lambda: None), relay=relay
    )
    proxy = types.SimpleNamespace(
        engine=engine, connect_seconds=1, head_wait=lambda stream, total: 1, verify=None
    )
    exchange = types.SimpleNamespace(
        proxy=proxy, path="/v1/chat/completions", total=1, deadline=0,
        parsed=types.SimpleNamespace(body=b"{}", stream=False),
        slot=types.SimpleNamespace(release=lambda: gives.append(1)),
    )  # fmt: skip
    opening = proxy_mod._Opening(exchange)
    opening._abandoned = abandoned
    return opening, gives


def test_a_reply_that_comes_after_the_opening_was_given_up_on_is_closed_and_its_place_returned():
    closed = []
    reply = types.SimpleNamespace(close=lambda: closed.append(1))
    opening, gives = _an_opening(lambda *a, **k: reply, abandoned=True)
    opening._run()
    assert (closed, gives) == ([1], [1])
    assert not opening.done.is_set() and opening.relayed is None


def test_an_engine_that_fails_after_the_opening_was_given_up_on_still_returns_the_place():
    def failing(*args, **kwargs):
        raise OSError("secret /path text")

    opening, gives = _an_opening(failing, abandoned=True)
    opening._run()
    assert gives == [1] and not opening.done.is_set()


def test_a_reply_that_comes_in_time_is_handed_over_and_its_place_stays_held():
    closed = []
    reply = types.SimpleNamespace(close=lambda: closed.append(1))
    opening, gives = _an_opening(lambda *a, **k: reply, abandoned=False)
    opening._run()
    assert (closed, gives) == ([], [])
    assert opening.done.is_set() and opening.relayed is reply


def _an_exchange(deadline, rechecks=True):
    asked = []
    exchange = object.__new__(proxy_mod._Exchange)
    exchange.deadline = deadline
    exchange.request, exchange.caller = "request", "caller"
    exchange.proxy = types.SimpleNamespace(
        service=types.SimpleNamespace(
            recheck=lambda request, caller: asked.append(1) or rechecks
        )
    )
    return exchange, asked


def test_a_look_at_a_request_past_its_deadline_finds_a_timeout():
    now = time.monotonic()
    exchange, asked = _an_exchange(now - 1)
    assert exchange.look(lambda: False, now - 100) == proxy_mod.TIMEOUT
    assert asked == []  # the key is not asked about for a request that is over


def test_a_look_finds_a_departed_client_before_a_timeout():
    now = time.monotonic()
    exchange, _ = _an_exchange(now - 1)
    assert exchange.look(lambda: True, now) == proxy_mod.CLIENT_GONE


def test_a_look_in_time_asks_whether_the_key_still_checks_only_when_due():
    now = time.monotonic()
    exchange, asked = _an_exchange(now + 60)
    assert exchange.look(lambda: False, now) == "ok" and asked == []
    stale = now - proxy_mod.RECHECK_SECONDS - 1
    assert exchange.look(lambda: False, stale) == "checked" and asked == [1]
    refusing, asked = _an_exchange(now + 60, rechecks=False)
    assert refusing.look(lambda: False, stale) == proxy_mod.REFUSED_OUTCOME
