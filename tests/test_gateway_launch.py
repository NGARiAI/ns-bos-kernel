"""Runs of agent code with a connection to the gateway (docs/GATEWAY.md,
Starting the gateway): the socket pair a run is given, the connection the
launcher makes to the gateway for each request, the key that lives as long as
the run, and what a run in the sandbox can and cannot reach.

Three kinds of test: the reply tracker and the link against a stand-in for the
service; the launcher with a stand-in for the sandbox that acts as the run in
this process, against a real gateway service, proxy and fake engine; and real
runs in bubblewrap, at each seccomp level."""

import importlib
import json
import os
import select
import shutil
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import test_gateway_proxy as base
from gateway_fakes import (
    chunk_event,
    completion,
    frame,
    reply_json,
    reply_stream,
    usage_event,
)
from test_gateway_proxy import gateway, wait_for
from test_gateway_service import (
    ME,
    exchange,
    log_entries,
    refused,
    request,
    split,
    write_policy,
)

import core.kernel.gateway.launch as launch_mod
from core.kernel.data_plane import gateway_keys
from core.kernel.gateway.client import Client, GatewayError
from core.kernel.gateway.launch import (
    GatewayLauncher,
    LaunchError,
    RunLink,
    _Reply,
)
from core.kernel.sandbox import BwrapSandbox

pytestmark = pytest.mark.sponsorship
# The service raises the manifest errors of its own flat copy of the module.
ManifestError = importlib.import_module("data_plane.agent_manifest").ManifestError
site, template, engines = base.site, base.template, base.engines
never_hangs = base.never_hangs

BWRAP = shutil.which("bwrap") is not None
requires_bwrap = pytest.mark.skipif(
    not BWRAP and os.environ.get("NGARI_REQUIRE_BWRAP") != "1",
    reason="bubblewrap not installed; namespace tests skipped "
    "(set NGARI_REQUIRE_BWRAP=1 to fail instead)",
)
LEVELS = ["", "restricted", "strict", "allowlist"]
MESSAGES = [{"role": "user", "content": "hi"}]


# -- where a reply ends ----------------------------------------------------------------


def whole(body=b"{}", status=b"200 OK") -> bytes:
    return (
        b"HTTP/1.1 " + status + b"\r\nContent-Length: " + str(len(body)).encode()
        + b"\r\n\r\n" + body
    )  # fmt: skip


STREAM = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"


def tracked(data: bytes, step: int = 0) -> _Reply:
    found = _Reply()
    if step:
        for index in range(0, len(data), step):
            found.feed(data[index : index + step])
    else:
        found.feed(data)
    return found


@pytest.mark.parametrize("step", [0, 1, 3])
@pytest.mark.parametrize(
    "data",
    [
        whole(),
        whole(b""),
        whole(b"x" * 1000, b"401 Unauthorized"),
        STREAM + frame(b"data: 1\n\n") + frame(b"data: 2\n\n") + b"0\r\n\r\n",
        STREAM + b"0\r\n\r\n",
        STREAM + b"a;ext=1\r\n0123456789\r\n0\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n" + whole(b"ok"),
    ],
)
def test_a_reply_is_whole_at_its_end_however_it_arrives(data, step):
    found = tracked(data, step)
    assert (found.done, found.bad) == (True, False)
    assert not tracked(data[:-1], step).done


@pytest.mark.parametrize(
    "data",
    [
        whole()[:-1],
        STREAM + frame(b"data: 1\n\n"),
        STREAM + frame(b"data: 1\n\n") + b"0\r\n",
        STREAM + b"0\r\n\r",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n123",
    ],
)
def test_a_reply_that_stops_short_is_not_whole(data):
    found = tracked(data)
    assert (found.done, found.bad) == (False, False)


@pytest.mark.parametrize(
    "data",
    [
        b"nonsense\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 abc OK\r\nContent-Length: 0\r\n\r\n",
        whole() + b"x",
        whole(b"") + b"x",
        STREAM + b"0\r\n\r\nx",
        STREAM + b"zz\r\n",
        STREAM + b"1" * 70,
        STREAM + b"-1\r\nx\r\n",
        STREAM + b"+1\r\nx\r\n",
        STREAM + b"0x1\r\nx\r\n",
        STREAM + b"1_0\r\nx\r\n",
        STREAM + b" 1\r\nx\r\n",
        STREAM + b"1 \r\nx\r\n",
        STREAM + b";\r\n",
        STREAM + b"\r\n",
        STREAM + b"1\r\nxy\r\n",
        STREAM + b"0\r\nxy",
        b"X" * (launch_mod.MAX_HEAD + 5),
    ],
)
def test_what_is_not_a_reply_in_the_form_is_bad(data):
    assert tracked(data).bad


def test_the_name_of_the_chunked_form_is_read_in_any_case():
    data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n0\r\n\r\n"
    assert tracked(data).done


def test_a_reply_that_is_bad_stays_bad_and_takes_no_more():
    found = tracked(b"nonsense\r\n\r\n")
    found.feed(whole())
    assert found.bad and not found.done


# -- the link, against a service that only serves ---------------------------------------


class Serves:
    """What a link uses of the service: serve_connection(conn, key_id=...). It
    reads one request from conn (the head and the body of its Content-Length),
    keeps it, and lets `script(conn, data)` answer."""

    def __init__(self, script, early=False):
        self.script = script
        self.early = early  # answers once the head is in, as a refusal does
        self.seen: list[bytes] = []
        self.calls = 0
        self.gone = threading.Event()

    def serve_connection(self, conn, *, key_id, uid=None, pid=0):
        self.calls += 1
        thread = threading.Thread(target=self._serve, args=(conn,), daemon=True)
        thread.start()
        return thread

    def _serve(self, conn):
        with conn:
            conn.settimeout(10)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    piece = conn.recv(65536)
                    if not piece:
                        self.gone.set()
                        return
                    data += piece
                head, _, body = data.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = 0 if self.early else int(value)
                while len(body) < length:
                    piece = conn.recv(65536)
                    if not piece:
                        self.gone.set()
                        return
                    body += piece
                    data += piece
                self.seen.append(data)
                self.script(conn, data)
            except OSError:
                self.gone.set()


def post(body=b"{}", path="/v1/x") -> bytes:
    return (
        f"POST {path} HTTP/1.1\r\nHost: g\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


@pytest.fixture
def links():
    made = []

    def make(script, early=False):
        service = Serves(script, early)
        link = RunLink(service, "k" * 32)
        link.start()
        made.append(link)
        run = socket.socket(fileno=os.dup(link.descriptor))
        run.settimeout(5)
        return service, link, run

    yield make
    for link in made:
        link.close()


def read_reply(run, size) -> bytes:
    data = b""
    while len(data) < size:
        piece = run.recv(65536)
        if not piece:
            break
        data += piece
    return data


def at_end(run, seconds=5) -> bool:
    """Whether the run sees its end closed within `seconds`."""
    run.settimeout(seconds)
    try:
        while True:
            if run.recv(65536) == b"":
                return True
    except OSError:
        return False


def says(data: bytes):
    return lambda conn, request: conn.sendall(data)


def test_a_request_is_sent_to_the_gateway_whole_and_its_reply_comes_back(links):
    service, _link, run = links(says(whole(b"answer")))
    sent = post(b'{"a":1}')
    run.sendall(sent)
    assert read_reply(run, len(whole(b"answer"))) == whole(b"answer")
    assert service.seen == [sent]


def test_a_request_that_arrives_in_pieces_is_sent_as_it_came(links):
    service, _link, run = links(says(whole()))
    sent = post(b"x" * 3000)
    for index in range(0, len(sent), 700):
        run.sendall(sent[index : index + 700])
        time.sleep(0.05)
    assert read_reply(run, len(whole())) == whole()
    assert service.seen == [sent]


def test_each_request_has_a_connection_of_its_own_and_the_link_goes_on(links):
    service, _link, run = links(says(whole()))
    for number in range(3):
        run.sendall(post(str(number).encode()))
        assert read_reply(run, len(whole())) == whole()
    assert service.calls == 3 and len(service.seen) == 3


def test_a_link_with_no_request_holds_no_connection(links):
    service, _link, run = links(says(whole()))
    time.sleep(0.6)
    assert service.calls == 0
    run.sendall(post())
    assert read_reply(run, len(whole())) == whole()
    time.sleep(0.6)
    assert service.calls == 1


def test_requests_sent_ahead_are_served_one_after_another(links):
    service, _link, run = links(says(whole()))
    first, second = post(b"1"), post(b"22")
    run.sendall(first + second)
    assert read_reply(run, 2 * len(whole())) == whole() * 2
    assert service.seen == [first, second]


def test_the_start_of_the_next_request_sent_during_a_reply_is_kept(links):
    release = threading.Event()

    def slow(conn, data):
        release.wait(5)
        conn.sendall(whole())

    service, _link, run = links(slow)
    run.sendall(post(b"1"))
    time.sleep(0.3)
    run.sendall(post(b"22"))  # while the reply of the first is awaited
    time.sleep(0.3)
    release.set()
    assert read_reply(run, 2 * len(whole())) == whole() * 2
    assert service.seen == [post(b"1"), post(b"22")]


def test_a_reply_cut_short_is_passed_on_as_a_closed_connection(links):
    def cut(conn, data):
        conn.sendall(whole(b"0123456789")[:-4])

    _service, _link, run = links(cut)
    run.sendall(post())
    assert read_reply(run, 10**6) == whole(b"0123456789")[:-4]
    assert at_end(run)


def test_a_stream_with_no_last_chunk_is_a_closed_connection(links):
    _service, _link, run = links(says(STREAM + frame(b"data: 1\n\n")))
    run.sendall(post())
    assert at_end(run)


def test_a_stream_that_ends_in_order_leaves_the_link_open(links):
    data = STREAM + frame(b"data: 1\n\n") + b"0\r\n\r\n"
    service, _link, run = links(says(data))
    run.sendall(post())
    assert read_reply(run, len(data)) == data
    run.sendall(post())
    assert read_reply(run, len(data)) == data
    assert service.calls == 2


def test_an_interim_reply_is_passed_on_and_the_final_one_ends_the_exchange(links):
    data = b"HTTP/1.1 100 Continue\r\n\r\n" + whole(b"ok")
    _service, _link, run = links(says(data))
    run.sendall(post())
    assert read_reply(run, len(data)) == data
    run.sendall(post())
    assert read_reply(run, len(data)) == data


def test_a_connection_that_answers_nothing_is_a_closed_connection(links):
    _service, _link, run = links(lambda conn, data: None)
    run.sendall(post())
    assert at_end(run)


def test_what_is_not_a_reply_is_not_passed_on_and_ends_the_link(links):
    _service, _link, run = links(says(b"garbage\r\n\r\nmore"))
    run.sendall(post())
    assert at_end(run)


def test_a_head_the_gateway_would_refuse_is_sent_as_it_is_and_the_link_ends(links):
    _service, _link, run = links(says(whole(b"no", b"400 Bad Request")))
    run.sendall(b"POST /v1/x HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcd")  # no Host
    assert read_reply(run, len(whole(b"no", b"400 Bad Request"))) == whole(
        b"no", b"400 Bad Request"
    )
    assert at_end(run)


def test_a_head_over_the_limit_is_sent_and_the_link_ends_after_the_reply(links):
    _service, _link, run = links(says(whole(b"no", b"431 Too Large")))
    run.sendall(b"GET / HTTP/1.1\r\nX: " + b"a" * 20000 + b"\r\n\r\n")
    assert read_reply(run, len(whole(b"no", b"431 Too Large"))) == whole(
        b"no", b"431 Too Large"
    )
    assert at_end(run)


def test_bytes_that_never_make_a_head_are_sent_as_they_are_over_the_limit(links):
    seen = []

    def answer(conn, data):
        conn.sendall(whole(b"no", b"431 Too Large"))

    class Immediate(Serves):
        def _serve(self, conn):
            with conn:
                seen.append(conn.recv(65536))
                answer(conn, b"")

    service = Immediate(None)
    link = RunLink(service, "k" * 32)
    link.start()
    run = socket.socket(fileno=os.dup(link.descriptor))
    run.settimeout(5)
    try:
        run.sendall(b"a" * 20000)
        assert read_reply(run, len(whole(b"no", b"431 Too Large"))) == whole(
            b"no", b"431 Too Large"
        )
        assert at_end(run) and seen[0].startswith(b"a")
    finally:
        link.close()


def test_a_body_over_the_limit_is_not_sent_and_the_link_ends_after_the_reply(links):
    service, _link, run = links(says(whole(b"no", b"413 Too Large")), early=True)
    head = b"POST /v1/x HTTP/1.1\r\nHost: g\r\nContent-Length: 99999999\r\n\r\n"
    run.sendall(head)
    assert read_reply(run, len(whole(b"no", b"413 Too Large"))) == whole(
        b"no", b"413 Too Large"
    )
    assert at_end(run)
    assert service.calls == 1


def test_a_body_that_does_not_arrive_in_time_ends_the_link(links, monkeypatch):
    monkeypatch.setattr(launch_mod, "REQUEST_SECONDS", 0.5)
    _service, _link, run = links(says(whole()))
    run.sendall(b"POST /v1/x HTTP/1.1\r\nHost: g\r\nContent-Length: 10\r\n\r\nabc")
    assert at_end(run)


def test_a_body_the_size_of_the_limit_is_sent_whole_and_the_link_goes_on(links):
    from core.kernel.gateway.http import MAX_BODY_BYTES

    service, _link, run = links(says(whole()))
    run.settimeout(30)
    head = (
        f"POST /v1/x HTTP/1.1\r\nHost: g\r\nContent-Length: {MAX_BODY_BYTES}\r\n\r\n"
    ).encode()
    run.sendall(head + b"x" * MAX_BODY_BYTES)
    assert read_reply(run, len(whole())) == whole()
    assert len(service.seen[0]) == len(head) + MAX_BODY_BYTES
    run.sendall(post())
    assert read_reply(run, len(whole())) == whole()
    assert service.calls == 2


def test_bytes_sent_ahead_over_the_limit_end_the_link_and_up_to_it_are_kept(
    links, monkeypatch
):
    monkeypatch.setattr(launch_mod, "CARRY_LIMIT", 1000)
    release = threading.Event()

    def slow(conn, data):
        release.wait(5)
        conn.sendall(whole())

    _service, _link, run = links(slow)
    run.sendall(post())
    time.sleep(0.3)
    run.sendall(b"x" * 1001)
    release.set()
    assert at_end(run)
    _service, _link, run = links(slow)
    release.clear()
    run.sendall(post())
    time.sleep(0.3)
    run.sendall(post(b"22"))  # a request that fits the limit is kept
    release.set()
    assert read_reply(run, 2 * len(whole())) == whole() * 2


def test_cutting_a_link_ends_its_thread_and_lets_go_of_its_end_but_not_the_runs(links):
    _service, link, _run = links(says(whole()))
    thread = link._thread
    link.cut()
    assert not thread.is_alive()
    assert link._ours.fileno() == -1 and link._theirs.fileno() >= 3
    link.close()
    assert link._theirs.fileno() == -1


def test_a_request_that_is_over_leaves_no_descriptor_of_its_connection_open(links):
    _service, link, run = links(says(whole()))
    run.sendall(post())
    assert read_reply(run, len(whole())) == whole()
    time.sleep(0.5)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(5):
        run.sendall(post())
        assert read_reply(run, len(whole())) == whole()
    time.sleep(0.5)
    assert len(os.listdir("/proc/self/fd")) <= before and link._inner is None


def test_a_link_waits_for_the_thread_of_the_request_it_ended():
    done = threading.Event()

    class Lingers(Serves):
        def _serve(self, conn):
            with conn:
                conn.recv(65536)
                conn.sendall(whole())
            time.sleep(0.5)  # the thread goes on after its connection is closed
            done.set()

    link = RunLink(Lingers(None), "k" * 32)
    try:
        assert link._exchange(post()) is True
        assert done.is_set()
    finally:
        link.close()


def test_a_run_that_closes_in_the_middle_of_its_request_lets_the_gateway_go(links):
    service, _link, run = links(says(whole()))
    run.sendall(b"POST /v1/x HTTP/1.1\r\nHost: g\r\nContent-Length: 10\r\n\r\nabc")
    time.sleep(0.3)
    run.shutdown(socket.SHUT_RDWR)
    assert service.gone.wait(3)


def test_bytes_that_are_not_a_reply_are_not_given_to_the_run(links):
    _service, _link, run = links(says(b"garbage\r\n\r\nmore"))
    run.sendall(post())
    run.settimeout(5)
    assert run.recv(100) == b""


def test_a_request_that_arrives_in_two_pieces_during_a_reply_is_kept_whole(links):
    release = threading.Event()

    def slow(conn, data):
        release.wait(5)
        conn.sendall(whole())

    service, _link, run = links(slow)
    run.sendall(post())
    time.sleep(0.3)
    second = post(b"22")
    run.sendall(second[:10])
    time.sleep(0.3)
    run.sendall(second[10:])
    time.sleep(0.3)
    release.set()
    assert read_reply(run, 2 * len(whole())) == whole() * 2
    assert service.seen == [post(), second]


def test_both_ends_of_a_link_are_moved_off_the_runs_own_descriptors(monkeypatch):
    moved = []
    real = launch_mod._high

    def spy(sock):
        moved.append(sock)
        return real(sock)

    monkeypatch.setattr(launch_mod, "_high", spy)
    link = RunLink(Serves(None), "k" * 32)
    try:
        assert len(moved) == 2
        assert {id(link._ours), id(link._theirs)} == {id(s) for s in moved}
    finally:
        link.close()


def test_a_link_that_is_closed_serves_nothing_more(links):
    service, link, _run = links(says(whole()))
    link.cut()
    assert link._exchange(post()) is False
    time.sleep(0.2)
    assert service.seen == []


def test_a_launcher_stopped_while_its_key_is_minted_starts_no_run(site, engines):
    service, launcher, stand = served(site, engines())
    real = service.mint_run_key

    def mint_then_stop(agent, seconds=1):
        found = real(agent, seconds)
        launcher.stop()
        return found

    service.mint_run_key = mint_then_stop
    with pytest.raises(LaunchError) as caught:
        launcher.run("CEO", "code")
    assert caught.value.reason == "not serving"
    assert stand.calls == [] and keys_held(site) == {} and launcher.running == 0
    assert len(key_entries(site)[1]) == 1  # the key it minted was ended


def test_a_link_that_does_not_cut_does_not_keep_the_others_from_cutting(
    site, engines, monkeypatch
):
    release, cuts = threading.Event(), []
    barrier = threading.Barrier(3, timeout=10)
    real = RunLink._begin_cut

    def cut(self):
        cuts.append(self)
        if len(cuts) == 1:
            raise RuntimeError("secret detail")
        real(self)

    def body(code, fds, env):
        barrier.wait()
        release.wait(10)

    service = gateway(site, engines())
    launcher = GatewayLauncher(service, sandbox=Stand(body))
    threads = [
        threading.Thread(target=launcher.run, args=("CEO", "c")) for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    barrier.wait()  # both runs are under way
    monkeypatch.setattr(RunLink, "_begin_cut", cut)
    launcher.stop()
    assert len(cuts) == 2
    monkeypatch.undo()
    release.set()
    for thread in threads:
        thread.join(20)


def test_a_run_that_closes_while_its_request_is_served_ends_that_request(links):
    waited = threading.Event()

    def wait(conn, data):
        conn.settimeout(5)
        try:
            if conn.recv(1) == b"":
                waited.set()
        except OSError:
            pass  # a connection that was only left alone does not count

    _service, _link, run = links(wait)
    run.sendall(post())
    time.sleep(0.4)
    run.shutdown(socket.SHUT_RDWR)
    run.close()
    assert waited.wait(3)


def test_a_run_that_does_not_read_its_reply_is_given_up_on(links, monkeypatch):
    monkeypatch.setattr(launch_mod, "WRITE_SECONDS", 0.4)
    gone = threading.Event()

    def big(conn, data):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n")
        try:
            while True:
                conn.sendall(b"x" * 65536)
        except OSError:
            gone.set()

    _service, _link, run = links(big)
    run.sendall(post())
    assert gone.wait(10)  # the gateway's connection was closed on it


def test_closing_the_link_cuts_the_request_under_way_and_ends_the_run_s_end(links):
    started = threading.Event()
    gone = threading.Event()

    def hang(conn, data):
        started.set()
        conn.settimeout(10)
        try:
            conn.recv(1)
        except OSError:
            pass
        gone.set()

    _service, link, run = links(hang)
    run.sendall(post())
    assert started.wait(5)
    link.close()
    assert gone.wait(5)
    assert at_end(run)
    link.close()  # a second close does nothing


def test_a_gateway_that_serves_nothing_ends_the_link_after_what_it_said(links):
    class Refuses(Serves):
        def serve_connection(self, conn, *, key_id, uid=None, pid=0):
            self.calls += 1
            conn.close()

    service = Refuses(None)
    link = RunLink(service, "k" * 32)
    link.start()
    run = socket.socket(fileno=os.dup(link.descriptor))
    try:
        run.sendall(post())
        assert at_end(run)
    finally:
        link.close()


def test_a_busy_gateway_answers_with_its_reply_and_the_link_goes_on(links):
    class Busy(Serves):
        def serve_connection(self, conn, *, key_id, uid=None, pid=0):
            self.calls += 1
            conn.sendall(whole(b"busy", b"503 Service Unavailable"))
            conn.close()

    service = Busy(None)
    link = RunLink(service, "k" * 32)
    link.start()
    run = socket.socket(fileno=os.dup(link.descriptor))
    run.settimeout(5)
    try:
        want = whole(b"busy", b"503 Service Unavailable")
        for _ in range(2):
            run.sendall(post())
            assert read_reply(run, len(want)) == want
        assert service.calls == 2
    finally:
        link.close()


def test_the_rest_of_a_request_a_busy_gateway_did_not_read_is_dropped_not_served(links):
    class Busy(Serves):
        def serve_connection(self, conn, *, key_id, uid=None, pid=0):
            self.calls += 1
            conn.sendall(whole(b"busy", b"503 Service Unavailable"))
            conn.close()

    service = Busy(None)
    link = RunLink(service, "k" * 32)
    link.start()
    run = socket.socket(fileno=os.dup(link.descriptor))
    run.settimeout(5)
    want = whole(b"busy", b"503 Service Unavailable")
    try:
        sent = post(b"x" * 3000)
        for _ in range(2):
            run.sendall(sent[:100])  # the head and a little of the body
            time.sleep(0.2)
            run.sendall(sent[100:])  # and the rest, which is no new request
            assert read_reply(run, len(want)) == want
        time.sleep(0.5)  # long enough for the link to treat what is left as a request
        assert service.calls == 2  # no request was made of the body's bytes
        assert not select.select([run], [], [], 0)[0]  # and nothing more is sent
    finally:
        link.close()


def test_a_busy_gateway_with_a_request_that_is_not_in_the_form_ends_the_link(links):
    class Busy(Serves):
        def serve_connection(self, conn, *, key_id, uid=None, pid=0):
            conn.sendall(whole(b"busy", b"503 Service Unavailable"))
            conn.close()

    link = RunLink(Busy(None), "k" * 32)
    link.start()
    run = socket.socket(fileno=os.dup(link.descriptor))
    run.settimeout(5)
    try:
        run.sendall(b"POST /v1/x HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcd")  # no Host
        assert read_reply(run, len(whole(b"busy", b"503 Service Unavailable")))
        assert at_end(run)
    finally:
        link.close()


def test_stopping_with_several_links_stuck_waits_for_them_together(monkeypatch):
    monkeypatch.setattr(launch_mod, "JOIN_SECONDS", 1.0)
    service = Serves(None)
    launcher = GatewayLauncher(service, sandbox=Stand())
    stuck = threading.Event()
    links = []
    for _ in range(5):
        link = RunLink(service, "k" * 32)
        # A thread that does not end when the link is shut down.
        link._thread = threading.Thread(target=stuck.wait, args=(30,), daemon=True)
        link._thread.start()
        launcher._links.add(link)
        links.append(link)
    links[0].cut()  # one that is cut already is not waited for again
    waited = []
    real_end = RunLink._end_cut

    def spy(self, deadline):
        waited.append(self)
        return real_end(self, deadline)

    monkeypatch.setattr(RunLink, "_end_cut", spy)
    started = time.monotonic()
    launcher.stop()
    took = time.monotonic() - started
    assert waited and links[0] not in waited and len(waited) == 4
    # Four threads that do not end are waited for together, one JOIN_SECONDS,
    # not four of them one after the other, and they are waited for.
    assert 0.8 < took < 2.5
    assert all(link._closed for link in links)
    stuck.set()
    for link in links:
        link._thread.join(5)
        link.close()


def test_a_link_is_cut_once_and_says_so(links):
    _service, link, _run = links(says(whole()))
    assert link._begin_cut() is True
    assert link._begin_cut() is False
    link._end_cut(None)


def test_the_run_s_descriptor_is_a_socket_the_link_keeps_open_until_it_closes(links):
    _service, link, _run = links(says(whole()))
    assert link.descriptor >= 3
    os.fstat(link.descriptor)
    link.close()
    with pytest.raises(OSError):
        os.fstat(link.descriptor)


def test_a_socket_on_a_low_descriptor_is_given_a_higher_one(monkeypatch):
    real_socket, _other = socket.socketpair()
    closed = []

    class Low:
        def fileno(self):
            return 1

        def close(self):
            closed.append(True)

    asked = []

    def copy(fd, command, minimum):
        asked.append((fd, minimum))
        return os.dup(real_socket.fileno())

    monkeypatch.setattr(launch_mod.fcntl, "fcntl", copy)
    moved = launch_mod._high(Low())
    assert asked == [(1, 3)] and closed == [True]
    assert moved.fileno() >= 3
    moved.close()
    sock = socket.socket()
    assert launch_mod._high(sock) is sock  # one that is high already is kept
    sock.close()
    real_socket.close()


# -- the launcher, with a stand-in for the sandbox --------------------------------------


class Stand:
    """A sandbox that acts as the run in this process: execute_python calls
    `body(code, fds, env)` and gives its result. It keeps what it was given."""

    timeout = 30

    def __init__(self, body=None):
        self.body = body or (lambda *a: None)
        self.calls = []

    def execute_python(
        self, code, timeout=None, seccomp_level=None, *,
        inherit_fds=(), env=None, bind_files=(),
    ):  # fmt: skip
        self.calls.append(
            {
                "code": code,
                "timeout": timeout,
                "level": seccomp_level,
                "fds": tuple(inherit_fds),
                "env": dict(env or {}),
                "binds": list(bind_files),
            }
        )
        return self.body(code, tuple(inherit_fds), dict(env or {}))


def client_of(fds, env) -> Client:
    return Client(int(env["NGARI_GATEWAY_FD"]), env["NGARI_GATEWAY_KEY"])


def served(site, engine, body=None, **options):
    """A started gateway, a launcher on a stand-in sandbox and the stand-in."""
    service = gateway(site, engine, **options)
    stand = Stand(body)
    return service, GatewayLauncher(service, sandbox=stand), stand


def moment(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def key_entries(site) -> tuple[list[dict], list[dict]]:
    minted = [
        e for e in log_entries(site, "gateway_key_minted") if e["details"].get("run")
    ]
    revoked = [e for e in log_entries(site, "gateway_key_revoked")]
    return minted, revoked


def keys_held(site) -> dict:
    """The key records, but the one the site was given."""
    mac = site.kernel.data_plane._audit_mac_key
    found = gateway_keys.GatewayKeys(site.store, mac).records()
    return {k: v for k, v in found.items() if k != site.record["id"]}


def test_a_run_reaches_the_gateway_over_its_descriptor_and_is_served(site, engines):
    answers = []

    def body(code, fds, env):
        client = client_of(fds, env)
        answers.append(client.chat("llama3.1:8b", MESSAGES))
        answers.append(client.models())
        return "result"

    _service, launcher, _stand = served(site, engines(), body)
    assert launcher.run("CEO", "code") == "result"
    reply, models = answers
    assert reply["choices"][0]["message"]["content"] == "Hello!"
    assert models == ["llama3.1:8b", "qwen3:32b"]


def test_the_run_is_given_the_descriptor_the_key_the_client_and_its_path(site, engines):
    _service, launcher, stand = served(site, engines())
    launcher.run("CEO", "print(1)", 12, "strict")
    call = stand.calls[0]
    assert (call["code"], call["timeout"], call["level"]) == ("print(1)", 12, "strict")
    assert call["fds"] == (int(call["env"]["NGARI_GATEWAY_FD"]),)
    assert set(call["env"]) == {"NGARI_GATEWAY_FD", "NGARI_GATEWAY_KEY", "PYTHONPATH"}
    assert call["env"]["PYTHONPATH"] == "/ngari"
    assert call["env"]["NGARI_GATEWAY_KEY"].startswith("ngk_")
    source, target = call["binds"][0]
    assert target == "/ngari/ngari_gateway.py"
    assert source == str(Path(launch_mod.__file__).with_name("client.py"))
    assert Path(source).is_file()


def test_the_entries_of_a_run_name_its_agent_and_the_meter_counts_its_requests(
    site, engines
):
    def body(code, fds, env):
        client = client_of(fds, env)
        for _ in range(2):
            client.chat("llama3.1:8b", MESSAGES)

    _service, launcher, _stand = served(site, engines(), body)
    launcher.run("CEO", "code")
    requests = log_entries(site, "gateway_request")
    calls = log_entries(site, "gateway_call")
    assert [e["actor"] for e in requests + calls] == ["agent:CEO"] * 4
    assert requests[0]["details"]["uid"] == ME and requests[0]["details"]["pid"] == 0
    usage = json.loads((site.store / "gateway" / "usage.json").read_text())
    assert usage["agents"]["CEO"]["requests"] == 2


def test_the_run_key_and_the_prompt_are_in_no_entry_and_no_log_line(
    site, engines, caplog
):
    import logging

    prompt = "marker-prompt-text"
    keys = []

    def body(code, fds, env):
        keys.append(env["NGARI_GATEWAY_KEY"])
        client_of(fds, env).chat("llama3.1:8b", [{"role": "user", "content": prompt}])

    _service, launcher, _stand = served(site, engines(), body)
    with caplog.at_level(logging.DEBUG):
        launcher.run("CEO", "code")
    log = (site.store / "audit" / "sovereign_audit.log").read_text()
    secret = keys[0].split("_", 2)[2]  # the secret may hold underscores
    for held in (log, caplog.text):
        assert keys[0] not in held and secret not in held
        assert prompt not in held and "Hello!" not in held
    assert gateway_keys.verifier(secret) not in log
    assert (site.store / "gateway" / "keys.json").read_text().count(secret) == 0


def test_a_stream_goes_through_the_link_and_a_request_follows_it(site, engines):
    seen = []

    def body(code, fds, env):
        client = client_of(fds, env)
        seen.append(
            [
                c["choices"][0]["delta"].get("content")
                for c in client.chat("llama3.1:8b", MESSAGES, stream=True)
                if c["choices"]
            ]
        )
        seen.append(client.chat("llama3.1:8b", MESSAGES)["choices"][0]["message"])

    engine = engines(
        lambda e, c, s: (
            reply_stream([chunk_event("Hel"), chunk_event("lo"),
                          chunk_event("", finish="stop"), usage_event()])
            if s.json().get("stream") else reply_json(completion())
        )(e, c, s)
    )  # fmt: skip
    _service, launcher, _stand = served(site, engine, body)
    launcher.run("CEO", "code")
    assert seen[0] == ["Hel", "lo", ""]
    assert seen[1]["content"] == "Hello!"


def test_a_refusal_of_the_gateway_reaches_the_run_as_its_own_status(site, engines):
    errors = []

    def body(code, fds, env):
        with pytest.raises(GatewayError) as caught:
            client_of(fds, env).chat("not-granted:1b", MESSAGES)
        errors.append(caught.value)

    _service, launcher, _stand = served(site, engines(), body)
    launcher.run("CEO", "code")
    assert (errors[0].status, errors[0].message) == (403, "model not permitted")


def test_the_pre_connected_path_does_not_ask_the_policys_user_list(site, engines):
    write_policy(site.store, groups=("read",))  # no user holds the group gateway
    seen = {}

    def body(code, fds, env):
        seen["reply"] = client_of(fds, env).chat("llama3.1:8b", MESSAGES)
        # The same key on the socket's path, from this user id, is refused: the
        # policy says no user id may connect there.
        seen["path"] = exchange(site, request("GET", key=env["NGARI_GATEWAY_KEY"]))

    service, launcher, _stand = served(site, engines(), body)
    assert service.allowed == []
    launcher.run("CEO", "code")
    assert seen["reply"]["choices"]
    assert split(seen["path"])[0] == 401


def test_a_key_that_is_not_the_runs_is_refused_on_its_connection(site, engines):
    outcome = []

    def body(code, fds, env):
        # A key the agent really has, presented on the run's connection.
        other = Client(int(env["NGARI_GATEWAY_FD"]), site.key)
        with pytest.raises(GatewayError) as caught:
            other.chat("llama3.1:8b", MESSAGES)
        outcome.append(caught.value)

    engine = engines()
    service, launcher, _stand = served(site, engine, body)
    launcher.run("CEO", "code")
    assert (outcome[0].status, outcome[0].message) == (401, "unauthorized")
    assert [r for r in engine.requests if r.path != "/api/tags"] == []
    service.flush_refusals(force=True)
    assert [(r[0], r[1]) for r in refused(site)] == [("bad key", ME)]


def test_the_key_of_a_run_reaches_only_its_own_connection_and_not_another_runs(
    site, engines
):
    runs, outcome = {}, []
    barrier = threading.Barrier(2, timeout=10)

    def body(code, fds, env):
        me = threading.get_ident()
        runs[me] = (fds[0], env["NGARI_GATEWAY_KEY"])
        barrier.wait()  # both runs are under way
        other = next(key for who, (_fd, key) in runs.items() if who != me)
        Client(fds[0], runs[me][1]).chat("llama3.1:8b", MESSAGES)
        with pytest.raises(GatewayError) as caught:
            Client(fds[0], other).chat("llama3.1:8b", MESSAGES)
        outcome.append(caught.value.status)

    _service, launcher, _stand = served(site, engines(), body)
    threads = [
        threading.Thread(target=launcher.run, args=("CEO", "c")) for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert len({fd for fd, _ in runs.values()}) == 2
    assert len({key for _, key in runs.values()}) == 2
    assert outcome == [401, 401]


def test_a_second_run_has_another_key(site, engines):
    _service, launcher, stand = served(site, engines())
    launcher.run("CEO", "a")
    launcher.run("CEO", "b")
    first, second = (c["env"]["NGARI_GATEWAY_KEY"] for c in stand.calls)
    assert first != second
    minted, _ = key_entries(site)
    assert len({e["details"]["key"] for e in minted}) == 2


def test_the_key_is_minted_for_the_run_and_revoked_and_dropped_when_it_ends(
    site, engines
):
    held = {}

    def body(code, fds, env):
        held["during"] = dict(keys_held(site))

    service, launcher, stand = served(site, engines(), body)
    launcher.run("CEO", "code")
    minted, revoked = key_entries(site)
    (mint,) = minted
    key_id = mint["details"]["key"]
    assert mint["actor"] == "kernel" and mint["details"]["run"] is True
    assert "operator" not in mint["details"] and mint["details"]["uids"] == [ME]
    assert list(held["during"]) == [key_id]  # it counts while the run is under way
    assert [(e["actor"], e["details"]) for e in revoked] == [
        ("kernel", {"key": key_id, "reason": "run"})
    ]
    assert keys_held(site) == {}  # the record is gone
    with pytest.raises(Exception) as caught:  # the flat copy's KeyRefused
        service._key_store().check_key(
            stand.calls[0]["env"]["NGARI_GATEWAY_KEY"], uid=ME
        )
    assert caught.value.reason == "bad key"


@pytest.mark.parametrize("failure", [RuntimeError("boom"), KeyboardInterrupt()])
def test_the_key_ends_when_the_sandbox_raises(site, engines, failure):
    def body(code, fds, env):
        raise failure

    _service, launcher, _stand = served(site, engines(), body)
    with pytest.raises(type(failure)):
        launcher.run("CEO", "code")
    minted, revoked = key_entries(site)
    assert len(minted) == len(revoked) == 1
    assert keys_held(site) == {} and launcher.running == 0


def test_the_link_is_gone_when_the_run_is_over(site, engines):
    def body(code, fds, env):
        client_of(fds, env).chat("llama3.1:8b", MESSAGES)

    _service, launcher, stand = served(site, engines(), body)
    launcher.run("CEO", "code")
    assert launcher._links == set()
    names = [t.name for t in threading.enumerate()]
    assert "ngari-gateway-run" not in names
    fd = stand.calls[0]["fds"][0]
    with pytest.raises(OSError):
        os.fstat(fd)  # the launcher's copy of the run's end is closed


def test_a_key_for_a_run_lasts_its_timeout_and_a_minute(site, engines):
    service, launcher, stand = served(site, engines())
    asked = []
    real = service.mint_run_key

    def spy(agent, seconds=1):
        asked.append(seconds)
        return real(agent, seconds)

    service.mint_run_key = spy
    for timeout in (None, 1, 3600, 7300):
        launcher.run("CEO", "code", timeout)
    assert asked == [30 + 60, 1 + 60, 3600 + 60, 7300 + 60]
    stand.timeout = 4000
    launcher.run("CEO", "code")
    assert asked[-1] == 4000 + 60
    assert launch_mod.KEY_SLACK_SECONDS == 60


def test_the_key_of_a_run_ends_a_minute_after_its_timeout(site, engines):
    held = {}

    def body(code, fds, env):
        held.update(keys_held(site))

    _service, launcher, _stand = served(site, engines(), body)
    launcher.run("CEO", "code", 100)
    (record,) = held.values()
    start, end = moment(record["minted_at"]), moment(record["not_after"])
    assert (end - start).total_seconds() == 160 and record["hours"] == 1


def test_runs_at_once_are_counted_and_a_run_over_the_limit_is_refused(site, engines):
    release, inside = threading.Event(), threading.Event()

    def body(code, fds, env):
        inside.set()
        release.wait(20)

    service = gateway(site, engines())
    launcher = GatewayLauncher(service, sandbox=Stand(body), max_runs=1)
    thread = threading.Thread(target=launcher.run, args=("CEO", "code"))
    thread.start()
    assert inside.wait(10) and launcher.running == 1
    with pytest.raises(LaunchError) as caught:
        launcher.run("CEO", "code")
    assert caught.value.reason == "too many runs"
    minted, _ = key_entries(site)
    assert len(minted) == 1  # the refused run was given no key
    release.set()
    thread.join(10)
    assert launcher.running == 0
    launcher.run("CEO", "code")  # the place is given back


def test_a_launcher_that_is_stopped_starts_no_run_and_cuts_the_links(site, engines):
    inside, release, outcome = threading.Event(), threading.Event(), []

    held = []

    def body(code, fds, env):
        client = client_of(fds, env)
        held.append(fds[0])
        inside.set()
        release.wait(10)
        with pytest.raises(GatewayError) as caught:
            client.chat("llama3.1:8b", MESSAGES)
        outcome.append(caught.value.reason)

    _service, launcher, _stand = served(site, engines(), body)
    thread = threading.Thread(target=launcher.run, args=("CEO", "code"))
    thread.start()
    assert inside.wait(10)
    launcher.stop()
    os.fstat(held[0])  # the run's own descriptor is its own until the run ends
    release.set()
    thread.join(20)
    assert outcome == ["closed"]
    with pytest.raises(LaunchError) as caught:
        launcher.run("CEO", "code")
    assert caught.value.reason == "not serving"
    assert keys_held(site) == {}  # the run that was under way ended its key


def test_an_agent_whose_manifest_does_not_check_is_given_no_run(site, engines):
    _service, launcher, stand = served(site, engines())
    for name in ("Nobody", "bad name!", ""):
        with pytest.raises(LaunchError) as caught:
            launcher.run(name, "code")
        assert caught.value.reason == "agent"
    assert stand.calls == [] and key_entries(site) == ([], []) and launcher.running == 0


def test_a_suspended_agent_is_given_no_run(site, engines):
    from core.kernel.data_plane.agent_manifest import suspension_path

    _service, launcher, _stand = served(site, engines())
    path = suspension_path(site.store, "CEO")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}")
    with pytest.raises(LaunchError) as caught:
        launcher.run("CEO", "code")
    assert caught.value.reason == "agent"


def test_a_run_needs_bubblewrap_and_is_refused_without_it(site, engines, monkeypatch):
    _service, launcher, stand = served(site, engines())
    monkeypatch.setattr(launch_mod.bwrap, "_has_bwrap", lambda: False)
    with pytest.raises(LaunchError) as caught:
        launcher.run("CEO", "code")
    assert caught.value.reason == "no sandbox"
    assert stand.calls == [] and key_entries(site) == ([], []) and launcher.running == 0


def test_a_key_that_cannot_be_minted_refuses_the_run(site, engines, monkeypatch):
    service, launcher, stand = served(site, engines())

    def full(agent, seconds=1):
        raise OSError("disk full: /secret/path")

    monkeypatch.setattr(service, "mint_run_key", full)
    with pytest.raises(LaunchError) as caught:
        launcher.run("CEO", "code")
    assert caught.value.reason == "key" and "secret" not in str(caught.value)
    assert stand.calls == [] and launcher.running == 0


def test_a_failing_link_does_not_keep_the_key_alive(site, engines, monkeypatch):
    _service, launcher, _stand = served(site, engines())
    made, real_close = [], RunLink.close

    def broken(self):
        made.append(self)
        raise RuntimeError("link broken")

    monkeypatch.setattr(RunLink, "close", broken)
    launcher.run("CEO", "code")
    minted, revoked = key_entries(site)
    assert len(minted) == len(revoked) == 1 and launcher.running == 0
    for link in made:
        real_close(link)  # the thread of a link that did not close is ended here


def test_a_failing_key_end_gives_the_place_back(site, engines, monkeypatch):
    service, launcher, _stand = served(site, engines())

    def broken(key_id):
        raise OSError("no space")

    monkeypatch.setattr(service, "end_run_key", broken)
    launcher.run("CEO", "code")
    assert launcher.running == 0


def test_a_launcher_makes_its_own_sandbox_when_given_none(site, engines):
    service = gateway(site, engines())
    launcher = GatewayLauncher(service)
    assert launcher._sandbox is None
    made = launcher._sandbox_of()
    assert type(made).__name__ == "BwrapSandbox" and launcher._sandbox_of() is made


# -- the service's side of a run ------------------------------------------------------------


def test_serve_connection_serves_the_request_of_a_connection_it_is_given(site, engines):
    service = gateway(site, engines())
    key, key_id = service.mint_run_key("CEO")
    ours, theirs = socket.socketpair()
    thread = service.serve_connection(theirs, key_id=key_id)
    ours.sendall(request("GET", key=key))
    ours.settimeout(10)
    data = b""
    while chunk := ours.recv(65536):
        data += chunk
    thread.join(10)
    assert split(data)[0] == 200 and json.loads(split(data)[2])["data"]
    assert theirs.fileno() == -1  # the service closed it
    service.end_run_key(key_id)


def test_a_service_that_is_not_serving_closes_the_connection_and_gives_no_thread(
    site, engines
):
    service = gateway(site, engines())
    _key, key_id = service.mint_run_key("CEO")
    service.stop()
    ours, theirs = socket.socketpair()
    assert service.serve_connection(theirs, key_id=key_id) is None
    ours.settimeout(5)
    assert ours.recv(10) == b"" and theirs.fileno() == -1


def test_a_service_that_is_stopping_serves_no_connection(site, engines):
    service = gateway(site, engines())
    service._stopping.set()
    ours, theirs = socket.socketpair()
    assert service.serve_connection(theirs, key_id="a" * 32) is None
    assert theirs.fileno() == -1
    ours.close()
    service._stopping.clear()


def test_a_start_ends_the_keys_of_runs_a_killed_kernel_left_and_no_other(site, engines):
    service = gateway(site, engines())
    left = [service.mint_run_key("CEO", 600)[1] for _ in range(2)]
    ended = service.mint_run_key("CEO", 600)[1]
    service.end_run_key(ended)
    operator_key, operator_record = site.key, site.record
    # The kernel is killed: nothing ends the two keys, and the files stay.
    assert set(keys_held(site)) == set(left)
    before = len(key_entries(site)[1])
    assert sorted(service.end_stale_run_keys()) == sorted(left)
    assert keys_held(site) == {}
    revoked = key_entries(site)[1][before:]
    assert sorted(e["details"]["key"] for e in revoked) == sorted(left)
    assert {e["details"]["reason"] for e in revoked} == {"run"}
    assert {e["actor"] for e in revoked} == {"kernel"}
    # The key an operator minted still works, and a second sweep does nothing.
    assert (
        service._key_store().check_key(operator_key, uid=ME)["key"]
        == operator_record["id"]
    )
    assert service.end_stale_run_keys() == []
    assert len(key_entries(site)[1]) == before + 2


def test_a_key_that_was_revoked_but_whose_record_stayed_is_not_revoked_again(
    site, engines
):
    service = gateway(site, engines())
    _key, key_id = service.mint_run_key("CEO", 600)
    keys = service._key_store()
    keys.revoke_from(key_id, "run", "kernel", datetime.now(timezone.utc))
    before = len(key_entries(site)[1])
    assert service.end_stale_run_keys() == []
    assert len(key_entries(site)[1]) == before


def test_a_run_key_that_a_killed_kernel_left_is_dead_for_the_next_gateway(
    site, engines
):
    from core.kernel.gateway import start

    service = gateway(site, engines())
    key, key_id = service.mint_run_key("CEO", 600)
    service.stop()  # nothing ended the key
    site.kernel._gateway = None
    site.services.clear()
    assert key_id in keys_held(site)
    again = start.build_gateway(site.kernel, {})
    again.start()
    try:
        assert key_id not in keys_held(site)
        assert split(exchange(site, request("GET", key=key)))[0] == 401
        assert split(exchange(site, request("GET", key=site.key)))[0] == 200
    finally:
        again.stop()


def test_a_run_key_expires_a_minute_after_the_timeout_even_if_no_start_sweeps_it(
    site, engines
):
    service = gateway(site, engines())
    key, key_id = service.mint_run_key("CEO", 61)
    record = keys_held(site)[key_id]
    start, end = moment(record["minted_at"]), moment(record["not_after"])
    assert (end - start).total_seconds() == 61
    keys = service._key_store()
    after = datetime.now(timezone.utc) + timedelta(seconds=62)
    with pytest.raises(Exception) as caught:
        keys.check_key(key, after, uid=ME)
    assert caught.value.reason == "expired"
    assert keys.check_key(key, uid=ME)["key"] == key_id


def test_a_run_is_served_and_keyed_for_the_user_id_the_service_has(site, engines):
    service = gateway(site, engines())
    service._own_uid = ME + 4242
    key, key_id = service.mint_run_key("CEO")
    assert keys_held(site)[key_id]["uids"] == [ME + 4242]
    ours, theirs = socket.socketpair()
    thread = service.serve_connection(theirs, key_id=key_id)
    ours.sendall(request("GET", key=key))
    ours.settimeout(10)
    data = b""
    while chunk := ours.recv(65536):
        data += chunk
    thread.join(10)
    assert split(data)[0] == 200
    service.end_run_key(key_id)


def test_a_service_that_was_never_started_serves_no_connection(site):
    service = base.service_mod.GatewayService(site.kernel)
    site.services.append(service)
    _ours, theirs = socket.socketpair()
    assert service.serve_connection(theirs, key_id="a" * 32) is None
    assert theirs.fileno() == -1


def test_a_connection_over_the_limit_gets_the_503_and_no_thread(
    site, engines, monkeypatch
):
    service = gateway(site, engines())
    monkeypatch.setattr(base.service_mod, "MAX_CONNECTIONS", 0)
    ours, theirs = socket.socketpair()
    assert service.serve_connection(theirs, key_id="a" * 32) is None
    ours.settimeout(5)
    data = b""
    while chunk := ours.recv(65536):
        data += chunk
    assert split(data)[0] == 503


def test_a_run_key_is_minted_by_the_kernel_and_ended_with_one_revocation(site, engines):
    service = gateway(site, engines())
    _key, key_id = service.mint_run_key("CEO", 7200)
    assert list(keys_held(site)) == [key_id]
    record = keys_held(site)[key_id]
    assert (record["hours"], record["uids"], record["agent"]) == (2, [ME], "CEO")
    assert record["renew_until"] == record["minted_at"]
    service.end_run_key(key_id)
    service.end_run_key(key_id)  # a second end writes nothing more
    _, revoked = key_entries(site)
    assert len(revoked) == 1 and keys_held(site) == {}


def test_many_runs_leave_the_key_store_as_small_as_it_was(site, engines):
    service = gateway(site, engines())
    size = lambda: (site.store / "gateway" / "keys.json").stat().st_size
    before = size()
    for _ in range(25):
        service.end_run_key(service.mint_run_key("CEO")[1])
    assert size() == before


def test_a_run_key_needs_a_manifest_that_checks_and_a_count_of_seconds_in_range(
    site, engines
):
    service = gateway(site, engines())
    with pytest.raises(ManifestError):
        service.mint_run_key("Nobody")
    for seconds in (0, 604801, -1, True, 1.5):
        with pytest.raises(ValueError):
            service.mint_run_key("CEO", seconds)
    assert service.mint_run_key("CEO", 604800)[0]
    assert service.mint_run_key("CEO", 1)[0]


def test_a_run_key_is_not_minted_where_no_audit_key_records_it(site, engines):
    service = gateway(site, engines())
    site.kernel.data_plane._audit_mac_key, held = (
        None,
        site.kernel.data_plane._audit_mac_key,
    )
    try:
        with pytest.raises(RuntimeError, match="no audit key"):
            service.mint_run_key("CEO")
    finally:
        site.kernel.data_plane._audit_mac_key = held


def test_a_run_key_is_a_key_like_any_other_until_the_run_ends(site, engines):
    service = gateway(site, engines())
    key, key_id = service.mint_run_key("CEO")
    # A user id the policy lists is served with it on the socket's path too:
    # the kernel's own user can reach every key it holds.
    assert split(exchange(site, request("GET", key=key)))[0] == 200
    service.end_run_key(key_id)
    assert split(exchange(site, request("GET", key=key)))[0] == 401


# -- the sandbox ----------------------------------------------------------------------------

CHAT_CODE = """
import ngari_gateway
reply = ngari_gateway.chat("llama3.1:8b", [{"role": "user", "content": "hi"}])
print(reply["choices"][0]["message"]["content"])
"""


def real(site, engine, **options):
    service = gateway(site, engine, **options)
    return service, GatewayLauncher(service, sandbox=BwrapSandbox(timeout=30))


@requires_bwrap
@pytest.mark.parametrize("level", LEVELS)
def test_sandboxed_code_makes_a_chat_request_over_its_descriptor_at_every_level(
    site, engines, level
):
    _service, launcher = real(site, engines())
    result = launcher.run("CEO", CHAT_CODE, seccomp_level=level)
    assert (result.stdout, result.exit_code, result.error) == ("Hello!\n", 0, ""), (
        result.stderr
    )
    requests = log_entries(site, "gateway_request")
    assert [e["actor"] for e in requests] == ["agent:CEO"]
    assert keys_held(site) == {}


@requires_bwrap
def test_sandboxed_code_streams_and_sends_one_request_after_another(site, engines):
    code = """
import ngari_gateway as g
text = "".join(c["choices"][0]["delta"].get("content") or ""
               for c in g.chat("llama3.1:8b", [{"role": "user", "content": "hi"}],
                               stream=True) if c["choices"])
print(text)
print(g.chat("llama3.1:8b", [{"role": "user", "content": "again"}])["usage"]["total_tokens"])
print(g.models())
"""
    _service, launcher = real(site, engines())
    result = launcher.run("CEO", code, seccomp_level="strict")
    assert result.error == "" and result.exit_code == 0, result.stderr
    assert result.stdout.splitlines()[:2] == ["Hello", "13"]
    assert "llama3.1:8b" in result.stdout.splitlines()[2]
    usage = json.loads((site.store / "gateway" / "usage.json").read_text())
    assert usage["agents"]["CEO"]["requests"] == 2


def reach_code(path, port) -> str:
    return f"""
import os, socket
print("visible", os.path.exists({str(path)!r}))
for name, address in (("path", {str(path)!r}), ("tcp", ("127.0.0.1", {port}))):
    family = socket.AF_UNIX if name == "path" else socket.AF_INET
    try:
        s = socket.socket(family)
        s.settimeout(3)
        s.connect(address)
        print(name, "connected")
    except OSError as exc:
        print(name, type(exc).__name__)
"""


@requires_bwrap
@pytest.mark.parametrize("level", LEVELS)
def test_sandboxed_code_cannot_reach_the_socket_path_or_the_engines_port(
    site, engines, level
):
    from core.kernel.gateway.service import gateway_socket_path

    engine = engines()
    _service, launcher = real(site, engine)
    path = gateway_socket_path(site.data)
    assert path.exists()
    result = launcher.run("CEO", reach_code(path, engine.port), seccomp_level=level)
    assert "connected" not in result.stdout
    seen = dict(line.split(" ", 1) for line in result.stdout.splitlines())
    if level in ("", "restricted"):
        # The path is not mounted, and the network namespace has no engine.
        assert seen["visible"] == "False" and seen["path"] == "FileNotFoundError"
        assert seen["tcp"] in ("OSError", "ConnectionRefusedError")
    elif level == "strict":
        assert seen["visible"] == "False"
        assert seen["path"] == seen["tcp"] == "PermissionError"
    else:
        assert result.error == "seccomp_killed"
    assert engine.requests == [] and keys_held(site) == {}


def run_key_cases():
    return {
        "crash": ("raise SystemExit(3)", 30),
        "error": ("raise RuntimeError('x')", 30),
        "timeout": ("import time\ntime.sleep(60)", 2),
        "kill": ("import os, signal\nos.kill(os.getpid(), signal.SIGKILL)", 30),
    }


@requires_bwrap
@pytest.mark.parametrize("case", sorted(run_key_cases()))
def test_the_key_of_a_run_is_revoked_whatever_ended_the_run(site, engines, case):
    code, timeout = run_key_cases()[case]
    _service, launcher = real(site, engines())
    result = launcher.run("CEO", "import ngari_gateway\n" + code, timeout)
    assert (result.exit_code != 0) or case == "timeout"
    if case == "timeout":
        assert result.error == "timeout:2s"
    minted, revoked = key_entries(site)
    assert len(minted) == len(revoked) == 1
    assert revoked[0]["details"]["reason"] == "run"
    assert keys_held(site) == {} and launcher.running == 0
    assert "ngari-gateway-run" not in [t.name for t in threading.enumerate()]


@requires_bwrap
def test_a_run_that_is_killed_in_the_middle_of_a_request_ends_the_engines_request(
    site, engines
):
    engine = engines(lambda e, c, s: e.peer_gone(c, 20))
    _service, launcher = real(site, engine)
    code = """
import ngari_gateway, os, signal, threading
threading.Timer(1.0, lambda: os.kill(os.getpid(), signal.SIGKILL)).start()
ngari_gateway.chat("llama3.1:8b", [{"role": "user", "content": "hi"}])
"""
    result = launcher.run("CEO", code, 20)
    assert result.exit_code != 0
    assert wait_for(lambda: engine.ended.is_set(), 10)
    assert wait_for(lambda: site.proxy.held() == 0)
    assert keys_held(site) == {}


@requires_bwrap
def test_two_runs_at_once_have_their_own_descriptors_keys_and_agents_entries(
    site, engines
):
    code = """
import os, ngari_gateway, time
reply = ngari_gateway.chat("llama3.1:8b", [{"role": "user", "content": "hi"}])
time.sleep(1.5)
print(os.environ["NGARI_GATEWAY_FD"], os.environ["NGARI_GATEWAY_KEY"][:12])
"""
    _service, launcher = real(site, engines())
    results = []
    threads = [
        threading.Thread(target=lambda: results.append(launcher.run("CEO", code)))
        for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    printed = [r.stdout.split() for r in results]
    assert len(printed) == 2 and all(r.exit_code == 0 for r in results), results
    assert printed[0][0] != printed[1][0]
    minted, revoked = key_entries(site)
    assert len({e["details"]["key"] for e in minted}) == 2
    assert len(revoked) == 2 and keys_held(site) == {}


@requires_bwrap
def test_the_run_has_the_client_file_read_only_and_a_run_without_one_has_no_descriptor(
    site, engines
):
    _service, launcher = real(site, engines())
    code = """
import os, ngari_gateway
print(sorted(os.listdir("/ngari")))
try:
    os.open("/ngari/ngari_gateway.py", os.O_WRONLY)
except OSError as exc:
    print(type(exc).__name__)
"""
    result = launcher.run("CEO", code)
    assert result.stdout.splitlines()[0] == "['ngari_gateway.py']"
    assert result.stdout.splitlines()[1] in ("OSError", "PermissionError")
    plain = BwrapSandbox(timeout=30).execute_python(
        "import os\n"
        "print([fd for fd in range(3, 64) if os.path.exists(f'/proc/self/fd/{fd}')])\n"
        "print(os.environ.get('NGARI_GATEWAY_KEY'), os.path.exists('/ngari'))",
        seccomp_level="",
    )
    assert plain.stdout.splitlines() == ["[]", "None False"]


# -- a link whose descriptors or sockets fail ---------------------------------------------


class _Select:
    """A stand-in for the select module of the launcher: the first `allowed`
    calls are the real one's, every later one fails."""

    def __init__(self, allowed, error=None):
        self.allowed, self.calls = allowed, 0
        self.error = error or OSError(9, "Bad file descriptor")

    def select(self, *args):
        self.calls += 1
        if self.calls > self.allowed:
            raise self.error
        return select.select(*args)


class _Closes:
    """A service that takes the connection and closes it as soon as the
    first bytes of the request are in, unread; with `at_once` it closes before
    any are sent."""

    def __init__(self, at_once=False):
        self.at_once = at_once
        self.gone = threading.Event()

    def serve_connection(self, conn, *, key_id, uid=None, pid=0):
        if self.at_once:
            conn.close()
            self.gone.set()
            thread = threading.Thread(target=lambda: None)
        else:
            thread = threading.Thread(target=self._close_when_sent, args=(conn,))
        thread.start()
        return thread

    def _close_when_sent(self, conn):
        select.select([conn], [], [], 5)
        conn.close()
        self.gone.set()


def _a_link(service, monkeypatch=None, stand_in=None):
    if stand_in is not None:
        monkeypatch.setattr(launch_mod, "select", stand_in)
    link = RunLink(service, "k" * 32)
    link.start()
    run = socket.socket(fileno=os.dup(link.descriptor))
    run.settimeout(5)
    return link, run


def test_a_link_whose_descriptor_fails_while_it_waits_ends_and_serves_nothing(
    monkeypatch, caplog
):
    service = Serves(says(whole()))
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service, monkeypatch, _Select(0))
        try:
            assert at_end(run)
            assert service.calls == 0
        finally:
            run.close()
            link.close()
    assert caplog.text == ""


def test_a_link_that_meets_an_error_of_its_own_ends_and_names_only_its_type(
    monkeypatch, caplog
):
    def broken(self):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(RunLink, "_wait", broken)
    service = Serves(says(whole()))
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service)
        try:
            assert at_end(run)
        finally:
            run.close()
            link.close()
    assert "Gateway: a run's link failed with RuntimeError" in caplog.text
    assert "secret detail" not in caplog.text
    assert service.calls == 0


def test_a_request_the_gateways_connection_cannot_take_ends_the_link(caplog):
    service = _Closes(at_once=True)
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service)
        try:
            run.sendall(post())
            assert at_end(run)
        finally:
            run.close()
            link.close()
    assert service.gone.is_set()
    assert caplog.text == ""


def test_a_run_whose_rest_of_a_request_cannot_be_waited_for_is_cut_off(
    monkeypatch, caplog
):
    service = Serves(says(whole()))
    head = b"POST /v1/x HTTP/1.1\r\nHost: g\r\nContent-Length: 100\r\n\r\nshort"
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service, monkeypatch, _Select(1))
        try:
            run.sendall(head)
            assert at_end(run)
            assert service.seen == []
        finally:
            run.close()
            link.close()
    assert caplog.text == ""


def test_a_reply_that_cannot_be_waited_for_ends_the_run_s_end_without_a_reply(
    monkeypatch, caplog
):
    service = Serves(lambda conn, data: time.sleep(1))
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service, monkeypatch, _Select(1))
        try:
            run.sendall(post())
            assert at_end(run)
        finally:
            run.close()
            link.close()
    assert caplog.text == ""


def test_a_gateway_connection_that_resets_ends_the_run_s_end_and_is_no_fault(
    caplog,
):
    service = _Closes()
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service)
        try:
            run.sendall(post(b"x" * 1000))
            assert service.gone.wait(5)
            assert at_end(run)
        finally:
            run.close()
            link.close()
    assert caplog.text == ""


def test_a_run_whose_end_resets_while_it_is_answered_ends_the_request(caplog):
    gone = threading.Event()

    def big(conn, data):
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n")
        conn.sendall(b"x" * 1000)
        conn.settimeout(5)
        try:
            if conn.recv(1) == b"":
                gone.set()
        except OSError:
            gone.set()

    service = Serves(big)
    with caplog.at_level("ERROR", logger=launch_mod.logger.name):
        link, run = _a_link(service)
        try:
            run.sendall(post())
            assert wait_for(lambda: service.seen)
            time.sleep(0.3)  # the start of the reply is with the run, unread
            link._theirs.close()
            run.close()
            assert gone.wait(10)  # the gateway's connection was closed on it
        finally:
            link.close()
    assert caplog.text == ""


def test_a_link_that_does_not_end_its_cut_does_not_keep_the_others_from_closing(
    site, engines, monkeypatch, caplog
):
    release, ended = threading.Event(), []
    barrier = threading.Barrier(3, timeout=10)
    real = RunLink._end_cut

    def end(self, deadline):
        ended.append(self)
        if len(ended) == 1:
            raise RuntimeError("secret detail")
        real(self, deadline)

    def body(code, fds, env):
        barrier.wait()
        release.wait(10)

    service = gateway(site, engines())
    launcher = GatewayLauncher(service, sandbox=Stand(body))
    threads = [
        threading.Thread(target=launcher.run, args=("CEO", "c")) for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    barrier.wait()
    with monkeypatch.context() as patch, caplog.at_level("ERROR"):
        patch.setattr(RunLink, "_end_cut", end)
        launcher.stop()
    release.set()
    for thread in threads:
        thread.join(20)
    assert len(ended) == 2
    assert caplog.text.count("Gateway: a run's link did not close: RuntimeError") == 1
    assert "secret detail" not in caplog.text
