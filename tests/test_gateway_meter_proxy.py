"""The gateway's budgets and rate limits at work in the proxy (docs/GATEWAY.md,
Budgets and rate limits): the reservation made before the engine is asked
anything, its settling when the request ends, what a request that did not end
well is charged, and the refusals. Each test runs a real gateway service in a
copy of a sponsored store with a fake engine, as test_gateway_proxy.py does."""

import json
import re
import time
from datetime import datetime, timezone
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
from test_gateway_proxy import CHAT, chat, gateway, post, wait_for
from test_gateway_service import log_entries, refused, request, split

import core.kernel.gateway.meter as meter_mod
import core.kernel.gateway.proxy as proxy_mod
import core.kernel.gateway.wire as wire_mod
from core.kernel.gateway.meter import Meter
from core.kernel.gateway.proxy import Proxy, ProxyError

pytestmark = pytest.mark.sponsorship
site, template, engines = base.site, base.template, base.engines
never_hangs = base.never_hangs
MAX = 100  # the output tokens the grants below allow


@pytest.fixture
def meters():
    """Meters a test builds and hands to a proxy, which does not close a meter
    it was given. A test names this fixture before `site`, so they are closed
    after the service has stopped."""
    built = []

    def make(*args, **kwargs) -> Meter:
        built.append(Meter(*args, **kwargs))
        return built[-1]

    try:
        yield make
    finally:
        for each in built:
            each.close()


def grant_of(monkeypatch, agent=None, model=None) -> None:
    """The limits the manifest gives, in place of the template's."""
    monkeypatch.setattr(
        proxy_mod, "model_grant",
        lambda *a: {"agent": {"max_tokens": MAX, "concurrent": 8, **(agent or {})},
                    "model": model or {}},
    )  # fmt: skip


def body_sent(content="hi", **more) -> bytes:
    """The body the proxy sends the engine for chat(content)."""
    return wire_mod.parse_request(
        wire_mod.CHAT,
        json.dumps(chat(content=content, **more)).encode(),
        limit_for=lambda m: MAX,
    ).body


def wanted(content="hi", **more) -> int:
    """The tokens a request for chat(content) reserves."""
    return meter_mod.reserve_tokens(MAX, len(body_sent(content, **more)))


def usage_file(site) -> dict:
    return json.loads((site.store / "gateway" / "usage.json").read_text())


def counted(site) -> int:
    return usage_file(site)["agents"]["CEO"]["tokens"]


def chat_requests(engine) -> list:
    return [seen for seen in engine.requests if seen.path != "/api/tags"]


def calls(site) -> list[dict]:
    return [e["details"] for e in log_entries(site, "gateway_call")]


def refusals(site) -> list[tuple]:
    site.services[-1].flush_refusals(force=True)
    return [(r[0], r[3]) for r in refused(site)]


class Clock:
    def __init__(self):
        self.m = 1000.0

    def mono(self):
        return self.m


def noon() -> float:
    now = datetime.now(timezone.utc)
    return now.replace(hour=12, minute=0, second=0, microsecond=0).timestamp()


# -- before the engine -------------------------------------------------------------------


def test_a_request_over_the_budget_is_refused_and_the_engine_is_asked_nothing(
    meters, site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": wanted() + 5})
    engine = engines()
    meter = meters(site.store)
    meter.reserve("CEO", "llama3.1:8b", {"agent": {}, "model": {}}, wanted())
    gateway(site, engine, meter=meter)
    status, headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (
        429,
        "token budget exceeded",
    )
    assert 1 <= int(headers["retry-after"]) <= 86400
    assert engine.requests == []  # not the model list either
    assert log_entries(site, "gateway_request", "gateway_call") == []
    assert counted(site) == wanted()  # nothing of the request was added
    assert refusals(site) == [("budget", 1)]
    assert site.proxy.held() == 0


def test_a_request_that_fills_the_budget_exactly_is_served_and_the_next_is_not(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": wanted()})
    engine = engines(reply_json(completion(prompt=1, output=1)))
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert post(site, chat())[0] == 429
    assert len(chat_requests(engine)) == 1


def test_the_retry_after_of_a_budget_is_the_time_left_in_the_day_and_a_rate_gives_the_window(
    meters, site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": wanted(), "requests_per_minute": 1})
    engine = engines(reply_json(completion(prompt=1, output=1)))
    gateway(site, engine, meter=meters(site.store, wall=noon))
    assert post(site, chat())[0] == 200
    status, headers, _ = post(site, chat())
    assert (status, headers["retry-after"]) == (429, "60")  # the rate comes first
    grant_of(monkeypatch, {"tokens_per_day": wanted()})
    status, headers, _ = post(site, chat())
    assert status == 429 and 43000 < int(headers["retry-after"]) <= 43200


def test_a_rate_limit_refuses_the_request_over_it_with_words_of_its_own(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"requests_per_minute": 2})
    engine = engines()
    gateway(site, engine)
    assert [post(site, chat())[0] for _ in range(2)] == [200, 200]
    status, headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (
        429,
        "rate limit exceeded",
    )
    assert headers["retry-after"] == "60"
    assert len(chat_requests(engine)) == 2
    assert refusals(site) == [("rate", 1)]
    assert usage_file(site)["agents"]["CEO"]["requests"] == 2


def test_the_rate_refusal_is_not_the_refusal_of_a_full_place(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"requests_per_minute": 5, "concurrent": 1})
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    socks = base.hold(site, 1, engine)
    try:
        assert wait_for(lambda: site.proxy.held("CEO") == 1)
        status, headers, body = post(site, chat())
        assert (status, json.loads(body)["error"]["message"]) == (
            429,
            "too many requests",
        )
        assert "retry-after" not in headers
        grant_of(monkeypatch, {"requests_per_minute": 1, "concurrent": 1})
        status, headers, body = post(site, chat())
        assert (status, json.loads(body)["error"]["message"]) == (
            429,
            "rate limit exceeded",
        )
        assert headers["retry-after"] == "60"
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()
    assert wait_for(lambda: site.proxy.held() == 0)
    assert refusals(site) == [("no place", 1), ("rate", 1)]


def test_a_rate_window_ends_after_sixty_seconds_by_the_meters_clock(
    meters, site, engines, monkeypatch
):
    grant_of(monkeypatch, {"requests_per_minute": 1})
    clock = Clock()
    engine = engines()
    gateway(site, engine, meter=meters(site.store, mono=clock.mono))
    assert post(site, chat())[0] == 200
    clock.m += 59.9
    assert post(site, chat())[0] == 429
    clock.m += 0.1
    assert post(site, chat())[0] == 200


def test_the_rate_of_a_model_holds_with_the_rate_of_the_agent(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"requests_per_minute": 5}, {"requests_per_minute": 1})
    gateway(site, engines())
    assert post(site, chat())[0] == 200
    assert post(site, chat())[0] == 429


def test_the_budget_of_a_model_holds_with_the_budget_of_the_agent(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": 10**6}, {"tokens_per_day": wanted()})
    engine = engines(reply_json(completion(prompt=1, output=1)))
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert post(site, chat())[0] == 429


# -- parallel requests --------------------------------------------------------------------


def answered(sock):
    """The reply on sock if one comes within two seconds, else None."""
    sock.settimeout(2)
    try:
        data = sock.recv(65536)
    except TimeoutError:
        return None
    return split(data) if data else None


def test_parallel_requests_cannot_overspend_the_budget_and_the_engine_sees_only_those_held(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": 3 * wanted() + 5})
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    socks = base.hold(site, 6, engine)
    try:
        assert wait_for(lambda: len(chat_requests(engine)) == 3)
        replies = [answered(sock) for sock in socks]
        refused_now = [r for r in replies if r is not None]
        assert len(refused_now) == 3
        assert {r[0] for r in refused_now} == {429}
        assert {json.loads(r[2])["error"]["message"] for r in refused_now} == {
            "token budget exceeded"
        }
        assert len(chat_requests(engine)) == 3
        assert counted(site) == 3 * wanted()
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()
    assert wait_for(lambda: site.proxy.held() == 0)
    assert counted(site) <= 3 * wanted() + 5


# -- the reservation ------------------------------------------------------------------------


def test_the_reservation_is_on_disk_and_in_the_entry_before_the_engine_answers(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    socks = base.hold(site, 1, engine)
    try:
        assert wait_for(lambda: len(chat_requests(engine)) == 1)
        (start,) = log_entries(site, "gateway_request")
        assert start["details"]["reserved"] == wanted() == counted(site)
        assert start["details"]["seq"] == usage_file(site)["seq"]
        assert start["details"]["epoch"] == usage_file(site)["epoch"]
        assert log_entries(site, "gateway_call") == []
    finally:
        engine.release.set()
        for sock in socks:
            sock.close()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_the_reservation_is_the_tokens_asked_for_a_token_a_byte_and_the_allowances(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    assert post(site, chat(content="x" * 1001))[0] == 200
    (start,) = log_entries(site, "gateway_request")
    sent = len(chat_requests(engine)[0].body)
    assert start["details"]["reserved"] == meter_mod.reserve_tokens(MAX, sent, 1)
    assert start["details"]["reserved"] >= MAX + sent
    assert sent > 1001


# -- settling ---------------------------------------------------------------------------------


@pytest.mark.parametrize("stream", [False, True])
def test_a_request_that_finished_is_charged_what_the_engine_reported(
    site, engines, monkeypatch, stream
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    whole = reply_json(completion("ok", prompt=200, output=100))
    streamed = reply_stream(
        [chunk_event("ok"), chunk_event("", finish="stop"), usage_event(200, 100)]
    )
    engine = engines(
        lambda e, c, s: (streamed if s.json()["stream"] else whole)(e, c, s)
    )
    gateway(site, engine)
    assert post(site, chat(stream=stream))[0] == 200
    (end,) = calls(site)
    assert (end["prompt_tokens"], end["output_tokens"], end["charged"]) == (
        200,
        100,
        300,
    )
    assert end["reserved"] > 4000 and counted(site) == 300
    assert usage_file(site)["agents"]["CEO"]["requests"] == 1


@pytest.mark.parametrize("stream", [False, True])
def test_an_engine_that_reports_nothing_is_charged_the_floor_of_the_bytes(
    site, engines, monkeypatch, stream
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    text = "word " * 400
    whole = reply_json(completion(text, prompt=0, output=0))
    streamed = reply_stream(
        [chunk_event(text), chunk_event("", finish="stop"), usage_event(0, 0)]
    )
    engine = engines(
        lambda e, c, s: (streamed if s.json()["stream"] else whole)(e, c, s)
    )
    gateway(site, engine)
    assert post(site, chat(stream=stream))[0] == 200
    sent = len(chat_requests(engine)[0].body)
    (end,) = calls(site)
    assert end["charged"] == -(-sent // 8) + -(-len(text) // 8) > 250
    assert counted(site) == end["charged"]


def test_the_floor_counts_the_bytes_of_text_and_of_tool_arguments(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    arguments = json.dumps({"city": "Paris" * 100})
    reply = completion(
        "é" * 40,
        prompt=0,
        output=0,
        tool_calls=[base.call("get_weather", arguments)],
        finish="tool_calls",
    )
    engine = engines(reply_json(reply))
    gateway(site, engine)
    assert post(site, chat(tools=[base.WEATHER]))[0] == 200
    sent = len(chat_requests(engine)[0].body)
    (end,) = calls(site)
    text_bytes = len("é" * 40) * 2 + len(arguments)
    assert end["charged"] == -(-sent // 8) + -(-text_bytes // 8)


def test_a_reply_with_no_counts_is_charged_the_whole_reservation(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    reply = completion("ok")
    del reply["usage"]
    gateway(site, engines(reply_json(reply)))
    assert post(site, chat())[0] == 200
    (end,) = calls(site)
    assert end["prompt_tokens"] is None
    assert end["charged"] == end["reserved"] == wanted() == counted(site)


def test_a_reply_with_only_one_count_is_charged_the_whole_reservation(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    reply = completion("ok")
    del reply["usage"]["prompt_tokens"]
    gateway(site, engines(reply_json(reply)))
    assert post(site, chat())[0] == 200
    assert calls(site)[0]["charged"] == wanted()


def test_a_stream_with_no_usage_is_charged_the_whole_reservation(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(
        site, engines(reply_stream([chunk_event("a"), chunk_event("", finish="stop")]))
    )
    assert post(site, chat(stream=True))[0] == 200
    assert calls(site)[0]["charged"] == wanted(stream=True) == counted(site)


def test_a_count_over_the_reservation_is_charged_the_reservation(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines(reply_json(completion("ok", prompt=5000, output=5000))))
    assert post(site, chat())[0] == 200
    (end,) = calls(site)
    assert end["charged"] == end["reserved"] == wanted() == counted(site) < 10000


# -- a request that did not end well ----------------------------------------------------------------


def test_an_engine_that_fails_leaves_the_whole_reservation_charged(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines(lambda e, c, s: c.close())
    gateway(site, engine)
    assert post(site, chat())[0] == 502
    (end,) = calls(site)
    assert end["outcome"] == "engine failed"
    assert end["charged"] == end["reserved"] == wanted() == counted(site)
    assert usage_file(site)["agents"]["CEO"]["requests"] == 1


def test_an_engine_that_answers_with_a_status_leaves_the_whole_reservation_charged(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(
        site, engines(reply_json({"error": "x"}, status=b"500 Internal Server Error"))
    )
    assert post(site, chat())[0] == 502
    assert calls(site)[0]["charged"] == wanted() == counted(site)


def test_a_stream_cut_before_its_end_leaves_the_whole_reservation_charged(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    cut = reply_stream([chunk_event("a"), usage_event(1, 1)], done=False, end=False)
    gateway(site, engines(cut))
    post(site, chat(stream=True))
    (end,) = calls(site)
    assert end["outcome"] == "engine failed"
    assert end["charged"] == wanted(stream=True) == counted(site)


def test_a_request_the_client_walks_away_from_leaves_the_whole_reservation_charged(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)

    def slow(engine, conn, seen):
        from gateway_fakes import STREAM_HEAD, sse

        conn.sendall(STREAM_HEAD + frame(sse(chunk_event("a"))))
        engine.release.wait(30)

    engine = engines(slow)
    gateway(site, engine, head_seconds=30)
    sock = base.connect(site)
    sock.sendall(request("POST", CHAT, key=site.key,
                         body=json.dumps(chat(stream=True)).encode(),
                         headers=("Content-Type: application/json",)))  # fmt: skip
    assert wait_for(lambda: len(chat_requests(engine)) == 1)
    sock.close()
    assert wait_for(lambda: calls(site), 10)
    engine.release.set()
    (end,) = calls(site)
    assert end["outcome"] == "client gone"
    assert end["charged"] == wanted(stream=True) == counted(site)


def test_a_request_that_times_out_leaves_the_whole_reservation_charged(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=0.5, total_floor=0.5, total_ceiling=0.5)
    assert post(site, chat())[0] == 504
    assert calls(site)[0]["charged"] == wanted() == counted(site)


def test_a_request_abandoned_while_the_engine_is_silent_is_charged_in_full(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    socks = base.hold(site, 1, engine)
    assert wait_for(lambda: len(chat_requests(engine)) == 1)
    for sock in socks:
        sock.close()
    assert wait_for(lambda: calls(site), 10)
    engine.release.set()
    assert calls(site)[0]["charged"] == wanted() == counted(site)
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_stream_that_failed_after_the_engine_reported_is_still_charged_in_full(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    bad = reply_stream([chunk_event("a"), usage_event(1, 1), b"data: {not json}\n\n"],
                       done=False)  # fmt: skip
    gateway(site, engines(bad))
    post(site, chat(stream=True))
    (end,) = calls(site)
    assert end["outcome"] == "engine failed"
    assert end["charged"] == end["reserved"] > 4000


# -- before anything was sent ------------------------------------------------------------------------


def test_a_request_the_log_cannot_take_is_given_back_in_full(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    service = gateway(site, engine)
    real = service.record
    monkeypatch.setattr(
        service, "record",
        lambda action, *a, **k: False if action == "gateway_request" else real(action, *a, **k),
    )  # fmt: skip
    status, _h, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert chat_requests(engine) == []
    held = usage_file(site)["agents"]
    assert held == {} or (held["CEO"]["tokens"], held["CEO"]["requests"]) == (0, 0)
    assert site.proxy.held() == 0


def test_a_request_the_model_check_refuses_is_charged_nothing(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines(models={})
    gateway(site, engine)
    assert post(site, chat())[0] == 403
    assert not (site.store / "gateway" / "usage.json").exists()


def test_a_meter_that_cannot_write_refuses_the_request_before_the_engine(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    monkeypatch.setattr(
        proxy_mod.meter_mod,
        "_replace_file",
        lambda *a: (_ for _ in ()).throw(OSError(28, "full")),
    )
    status, headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert "retry-after" not in headers
    assert chat_requests(engine) == []
    assert refusals(site) == [("meter failed", 1)]
    assert log_entries(site, "gateway_request") == []


def test_a_request_that_could_not_be_settled_to_less_is_charged_in_full(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    engine = engines(reply_json(completion("ok", prompt=20, output=10)))
    gateway(site, engine)
    real = proxy_mod.meter_mod._replace_file
    calls_made = []

    def once(path, data):
        calls_made.append(1)
        if len(calls_made) > 1:
            raise OSError(28, "full")
        return real(path, data)

    monkeypatch.setattr(proxy_mod.meter_mod, "_replace_file", once)
    assert post(site, chat())[0] == 200
    (end,) = calls(site)
    assert end["charged"] == end["reserved"] > 4000


# -- the lock and the log -----------------------------------------------------------------------------


def test_the_meters_lock_is_never_held_while_the_audit_log_is_written(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    service = gateway(site, engines())
    meter = site.proxy.meter
    seen = []
    real = service.record

    def spying(action, *a, **k):
        seen.append(meter._lock.locked())
        return real(action, *a, **k)

    monkeypatch.setattr(service, "record", spying)
    assert post(site, chat())[0] == 200
    assert post(site, chat(stream=True))[0] == 200
    assert seen and not any(seen)


def test_the_meter_calls_nothing_of_the_audit_log_the_kernel_or_the_network():
    source = Path(meter_mod.__file__).read_text()
    for word in ("_call_lock", "socket", "service", "append_audit", "record("):
        assert word not in source, word


# -- what the entries hold -------------------------------------------------------------------------------


def test_no_prompt_or_reply_is_in_the_counts_or_in_the_entries_the_meter_adds(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines(reply_json(completion("REPLY-SECRET-456"))))
    assert post(site, chat(content="PROMPT-SECRET-123"))[0] == 200
    data = (site.store / "gateway" / "usage.json").read_bytes()
    for text in (b"PROMPT-SECRET", b"REPLY-SECRET", site.key.encode()):
        assert text not in data
    for entry in log_entries(site, "gateway_request", "gateway_call"):
        for name in ("reserved", "charged", "epoch", "seq", "state"):
            value = entry["details"].get(name)
            assert value is None or isinstance(value, int | str)
        assert "SECRET" not in json.dumps(entry)
    assert set(json.loads(data)) == {
        "version",
        "epoch",
        "seq",
        "high",
        "pending",
        "agents",
    }


def test_each_entry_of_a_request_carries_the_file_it_agrees_with(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines())
    assert post(site, chat())[0] == 200
    (start,) = log_entries(site, "gateway_request")
    (end,) = log_entries(site, "gateway_call")
    file = usage_file(site)
    assert (end["details"]["epoch"], end["details"]["seq"]) == (
        file["epoch"],
        file["seq"],
    )
    assert end["details"]["state"] == meter_mod.state_of(file["agents"])
    assert start["details"]["seq"] < end["details"]["seq"]
    assert "mac" in start and "mac" in end


# -- the proxy's build -----------------------------------------------------------------------------------


class _Recorder:
    """A service that is never started: it holds a store and writes entries
    to a list."""

    def __init__(self, site, ok=True):
        self.store, self.ok, self.entries = site.store, ok, []

    def set_handler(self, handler):
        pass

    def record(self, action, resource, details, **more):
        self.entries.append((action, resource, details))
        return self.ok


def test_a_proxy_over_a_file_the_meter_cannot_use_is_not_built(site, engines):
    (site.store / "gateway").mkdir(exist_ok=True)
    path = site.store / "gateway" / "usage.json"
    path.write_text("not json")
    path.chmod(0o600)
    with pytest.raises(ProxyError) as caught:
        Proxy(
            _Recorder(site), base.relay_to(engines()), engine_uids=frozenset({base.ME})
        )
    assert caught.value.reason == "meter"


def test_a_proxy_built_over_a_file_the_log_does_not_vouch_for_writes_why_it_counted_again(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    older = (site.store / "gateway" / "usage.json").read_bytes()
    assert post(site, chat())[0] == 200
    (site.store / "gateway" / "usage.json").write_bytes(older)
    site.proxy.close()  # a store has one meter at a time
    recorder = _Recorder(site)
    proxy = Proxy(recorder, base.relay_to(engine), engine_uids=frozenset({base.ME}))
    ((action, resource, details),) = recorder.entries
    assert (action, resource, details["reason"]) == (
        "gateway_meter_rebuilt",
        "gateway",
        "older",
    )
    assert set(details) == {"reason", "epoch", "seq", "state", "at", "day"}
    assert details["seq"] + 1 == usage_file(site)["seq"]  # the change that clears it
    assert usage_file(site)["pending"] is None
    assert proxy.meter.usage()["CEO"]["requests"] == 2
    assert counted(site) == sum(c["charged"] for c in calls(site))


def test_a_proxy_whose_rebuild_cannot_be_written_to_the_log_is_not_built(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    (site.store / "gateway" / "usage.json").unlink()
    site.proxy.close()
    with pytest.raises(ProxyError) as caught:
        Proxy(_Recorder(site, ok=False), base.relay_to(engine),
              engine_uids=frozenset({base.ME}))  # fmt: skip
    assert caught.value.reason == "not recorded"


def test_a_proxy_built_on_a_file_with_no_meter_entry_records_it_once_and_keeps_its_counts(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": wanted() + 5})
    held = Meter(site.store)
    held.reserve("CEO", "llama3.1:8b", {"agent": {}, "model": {}}, wanted())
    held.close()
    recorder = _Recorder(site)
    proxy = Proxy(recorder, base.relay_to(engines()), engine_uids=frozenset({base.ME}))
    ((action, resource, details),) = recorder.entries
    assert (action, resource, details["reason"]) == (
        "gateway_meter_rebuilt",
        "gateway",
        "not in the log",
    )
    assert set(details) == {"reason", "epoch", "seq", "state", "at", "day"}
    assert details["epoch"] == usage_file(site)["epoch"]
    assert details["seq"] + 1 == usage_file(site)["seq"]
    assert usage_file(site)["pending"] is None
    assert proxy.meter.usage()["CEO"]["tokens"] == wanted()
    proxy.close()
    engine = engines()
    gateway(site, engine)
    status, _, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (
        429,
        "token budget exceeded",
    )
    assert engine.requests == []


def test_a_record_that_fails_leaves_the_file_asking_for_it_until_one_proxy_records_it(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    held = Meter(site.store)
    held.reserve("CEO", "llama3.1:8b", {"agent": {}, "model": {}}, wanted())
    held.close()
    engine = engines()
    with pytest.raises(ProxyError) as caught:
        Proxy(_Recorder(site, ok=False), base.relay_to(engine),
              engine_uids=frozenset({base.ME}))  # fmt: skip
    assert caught.value.reason == "not recorded"
    assert usage_file(site)["pending"] == "not in the log"
    gateway(site, engine)  # the second start writes it to the log
    rebuilt = log_entries(site, "gateway_meter_rebuilt")
    assert [e["details"]["reason"] for e in rebuilt] == ["not in the log"]
    site.proxy.close()
    third = _Recorder(site)
    Proxy(third, base.relay_to(engine), engine_uids=frozenset({base.ME})).close()
    assert third.entries == []


def test_a_proxy_over_a_file_that_agrees_with_the_log_writes_no_rebuild(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    site.proxy.close()
    recorder = _Recorder(site)
    Proxy(recorder, base.relay_to(engine), engine_uids=frozenset({base.ME}))
    assert recorder.entries == []


def test_a_proxy_over_a_log_the_meter_cannot_read_is_not_built(
    site, engines, monkeypatch
):
    monkeypatch.setattr(proxy_mod.meter_mod, "LOG_MAX_BYTES", 10)
    with pytest.raises(ProxyError) as caught:
        Proxy(
            _Recorder(site), base.relay_to(engines()), engine_uids=frozenset({base.ME})
        )
    assert caught.value.reason == "meter"


def test_the_meter_a_proxy_is_given_is_the_one_it_uses(
    meters, site, engines, monkeypatch
):
    grant_of(monkeypatch)
    mine = meters(site.store)
    gateway(site, engines(), meter=mine)
    assert site.proxy.meter is mine
    assert post(site, chat())[0] == 200
    assert mine.usage()["CEO"]["requests"] == 1


def test_the_proxy_never_touches_the_tasks_guard():
    source = Path(proxy_mod.__file__).read_text() + Path(meter_mod.__file__).read_text()
    for word in ("Guard", "runaway", "task_limits", "before_request", "after_reply"):
        assert word not in source, word


def test_a_new_request_after_the_budget_ends_with_the_day_is_served(
    meters, site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": wanted()})
    engine = engines(reply_json(completion(prompt=1, output=1)))
    clock = Clock()
    gateway(site, engine, meter=meters(site.store, mono=clock.mono))
    assert post(site, chat())[0] == 200
    assert post(site, chat())[0] == 429
    clock.m += 86400
    assert post(site, chat())[0] == 200


def test_a_log_the_meter_cannot_read_at_a_rollover_refuses_the_request_before_the_engine(
    meters, site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines(reply_json(completion(prompt=1, output=1)))
    clock = Clock()
    gateway(site, engine, meter=meters(site.store, mono=clock.mono))
    assert post(site, chat())[0] == 200
    log = site.store.joinpath(*meter_mod.AUDIT_LOG)
    torn = b'{"action": "gateway_request", "details": {"id": "x", "reserved": 9\n'
    real = meter_mod.scan_log

    def damaged(store, days=None):
        # The key check reads the same log and would stop a request first; the
        # meter's own read is given the log with a damaged line before its end.
        lines = log.read_bytes().splitlines(keepends=True)
        copy = site.store / "damaged" / "audit.log"
        copy.parent.mkdir(exist_ok=True)
        copy.write_bytes(b"".join(lines[:-1]) + torn + lines[-1])
        monkeypatch.setattr(meter_mod, "AUDIT_LOG", ("damaged", "audit.log"))
        try:
            return real(store, days)
        finally:
            monkeypatch.setattr(meter_mod, "AUDIT_LOG", orig)

    orig = meter_mod.AUDIT_LOG
    monkeypatch.setattr(meter_mod, "scan_log", damaged)
    clock.m += 86400
    status, _headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (503, "unavailable")
    assert len(chat_requests(engine)) == 1
    assert ("meter failed", 1) in refusals(site)


# -- the text the floor counts -----------------------------------------------------------------


def _floor_of(site, engine, text_bytes) -> int:
    sent = len(chat_requests(engine)[0].body)
    return -(-sent // 8) + -(-text_bytes // 8)


def test_the_refusal_of_a_reply_is_counted_in_the_floor(site, engines, monkeypatch):
    grant_of(monkeypatch, {"max_tokens": 4000})
    reply = completion(None, prompt=0, output=0)
    reply["choices"][0]["message"]["refusal"] = "no" * 300
    engine = engines(reply_json(reply))
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert calls(site)[0]["charged"] == _floor_of(site, engine, 600)


def test_the_reasoning_of_a_stream_is_counted_in_the_floor(site, engines, monkeypatch):
    grant_of(monkeypatch, {"max_tokens": 4000})
    think = chunk_event(None, extra=None)
    think["choices"][0]["delta"]["reasoning"] = "r" * 400
    again = chunk_event(None)
    again["choices"][0]["delta"]["reasoning_content"] = "c" * 200
    refusing = chunk_event(None)
    refusing["choices"][0]["delta"]["refusal"] = "f" * 100
    engine = engines(
        reply_stream(
            [
                think,
                again,
                refusing,
                chunk_event("t" * 50, finish="stop"),
                usage_event(0, 0),
            ]
        )
    )
    gateway(site, engine)
    assert post(site, chat(stream=True))[0] == 200
    assert calls(site)[0]["charged"] == _floor_of(site, engine, 750)


@pytest.mark.parametrize("stream", [False, True])
def test_the_text_of_a_completion_is_counted_in_the_floor(
    site, engines, monkeypatch, stream
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    done = {
        "id": "cmpl-1", "object": "text_completion", "created": 1700000000,
        "model": "llama3.1:8b",
        "choices": [{"text": "w" * 800, "index": 0, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }  # fmt: skip
    pieces = [
        {**done, "choices": [{"text": "w" * 800, "index": 0, "finish_reason": "stop"}]},
        {**done, "choices": [], "usage": done["usage"]},
    ]
    from gateway_fakes import either

    engine = engines(either(reply_json(done), reply_stream(pieces)))
    gateway(site, engine)
    body = {"model": "llama3.1:8b", "prompt": "Say hello", "stream": stream}
    assert post(site, body, path="/v1/completions")[0] == 200
    assert calls(site)[0]["charged"] == _floor_of(site, engine, 800)


def test_the_arguments_of_a_streamed_tool_call_are_counted_in_the_floor(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"max_tokens": 4000})
    arguments = json.dumps({"city": "Paris" * 100})
    half = len(arguments) // 2
    first = base.call("get_weather", arguments[:half])
    second = {"index": 0, "function": {"arguments": arguments[half:]}}
    engine = engines(
        reply_stream(
            [
                chunk_event(None, tool_calls=[first]),
                chunk_event(None, tool_calls=[second]),
                chunk_event("", finish="tool_calls"),
                usage_event(0, 0),
            ]
        )
    )
    gateway(site, engine)
    assert post(site, chat(stream=True, tools=[base.WEATHER]))[0] == 200
    assert calls(site)[0]["charged"] == _floor_of(site, engine, len(arguments))


def test_an_error_of_the_meter_that_is_not_a_refusal_is_not_taken_for_one(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)

    def broken(*a):
        raise RuntimeError("the meter failed in a way it did not name")

    monkeypatch.setattr(site.proxy.meter, "reserve", broken)
    assert post(site, chat())[0] == 500
    assert chat_requests(engine) == []
    assert site.proxy.held() == 0
    assert refusals(site) == []


def test_an_error_of_the_meter_that_is_not_its_own_stops_a_proxy_that_is_built(
    site, engines, monkeypatch
):
    def broken(*a, **k):
        raise RuntimeError("not a meter error")

    monkeypatch.setattr(proxy_mod.meter_mod, "Meter", broken)
    with pytest.raises(RuntimeError):
        Proxy(
            _Recorder(site), base.relay_to(engines()), engine_uids=frozenset({base.ME})
        )


# -- what a request is charged at most, and what it reserves ---------------------------------------


def a_token_a_byte(engine, conn, seen):
    """An engine whose tokenizer makes a token of each byte of a prompt, and
    that answers when the test lets it."""
    engine.release.wait(30)
    reply_json(completion("ok", prompt=len(seen.body), output=1))(engine, conn, seen)


def test_parallel_requests_of_a_token_a_byte_never_end_over_the_budget(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": 100_000})
    digits = "9" * 40_000
    reserve = wanted(digits)
    assert 2 * reserve <= 100_000 < 3 * reserve
    engine = engines(a_token_a_byte)
    gateway(site, engine, head_seconds=30)
    socks = []
    for _ in range(8):
        sock = base.connect(site)
        sock.sendall(
            request(
                "POST",
                CHAT,
                key=site.key,
                body=json.dumps(chat(content=digits)).encode(),
                headers=("Content-Type: application/json",),
            )
        )
        socks.append(sock)
    try:
        assert wait_for(lambda: len(chat_requests(engine)) == 2)
        replies = [r for r in (answered(sock) for sock in socks) if r is not None]
        assert [r[0] for r in replies] == [429] * 6
        assert counted(site) == 2 * reserve <= 100_000
    finally:
        engine.release.set()
    assert wait_for(lambda: len(calls(site)) == 2)
    for end in calls(site):
        assert end["prompt_tokens"] == len(chat_requests(engine)[0].body)
        assert end["charged"] <= end["reserved"] == reserve
    assert counted(site) == sum(end["charged"] for end in calls(site)) <= 100_000
    for sock in socks:
        sock.close()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_an_engine_that_reports_a_huge_count_does_not_lock_the_agent_out(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": 2 * wanted() + 10})
    engine = engines(reply_json(completion("ok", prompt=2**52, output=2**52)))
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    assert counted(site) == wanted()
    assert post(site, chat())[0] == 200
    assert counted(site) == 2 * wanted()
    assert [c["charged"] for c in calls(site)] == [wanted(), wanted()]


def test_the_charges_of_the_requests_that_were_admitted_never_pass_their_reservations(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": 10 * wanted()})
    engine = engines(reply_json(completion("ok", prompt=10**6, output=10**6)))
    gateway(site, engine)
    served = [post(site, chat())[0] for _ in range(12)]
    assert served.count(200) == 10 and served.count(429) == 2
    assert counted(site) <= 10 * wanted()
    assert all(c["charged"] <= c["reserved"] for c in calls(site))


def test_each_message_of_a_chat_reserves_its_allowance(site, engines, monkeypatch):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    body = {
        "model": "llama3.1:8b",
        "messages": [{"role": "user", "content": "a"}] * 3,
    }
    assert post(site, body)[0] == 200
    (start,) = log_entries(site, "gateway_request")
    sent = len(chat_requests(engine)[0].body)
    assert start["details"]["reserved"] == meter_mod.reserve_tokens(MAX, sent, 3)
    assert start["details"]["reserved"] > meter_mod.reserve_tokens(MAX, sent, 1)


def test_a_request_that_reserves_more_than_the_whole_budget_is_told_so_with_no_wait(
    site, engines, monkeypatch
):
    grant_of(monkeypatch, {"tokens_per_day": wanted() - 1})
    engine = engines()
    gateway(site, engine)
    status, headers, body = post(site, chat())
    assert (status, json.loads(body)["error"]["message"]) == (
        400,
        "request too large for budget",
    )
    assert "retry-after" not in headers
    assert engine.requests == []
    assert refusals(site) == [("over budget", 1)]


# -- what is asked of the clock and of the log ----------------------------------------------------------


def test_a_proxy_is_not_built_while_the_clock_is_before_the_floor(
    site, engines, caplog, monkeypatch
):
    # The clock of a board that was never set reads before the floor.
    monkeypatch.setattr(proxy_mod.meter_mod, "CLOCK_FLOOR", time.time() + 10**6)
    with pytest.raises(ProxyError) as caught:
        Proxy(
            _Recorder(site), base.relay_to(engines()), engine_uids=frozenset({base.ME})
        )
    assert caught.value.reason == "meter"
    assert "the clock" in caplog.text
    assert "(clock)" in caplog.text


def test_a_rebuild_the_log_was_not_told_of_is_written_when_the_next_proxy_is_built(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    (site.store / "gateway" / "usage.json").unlink()
    site.proxy.close()
    with pytest.raises(ProxyError):
        Proxy(
            _Recorder(site, ok=False),
            base.relay_to(engine),
            engine_uids=frozenset({base.ME}),
        )
    # The file asks for the entry until it is written.
    assert usage_file(site)["pending"] == "file missing"
    later = _Recorder(site)
    first = Proxy(later, base.relay_to(engine), engine_uids=frozenset({base.ME}))
    assert [e[0] for e in later.entries] == ["gateway_meter_rebuilt"]
    assert later.entries[0][2]["reason"] == "file missing"
    assert usage_file(site)["pending"] is None
    first.close()
    again = _Recorder(site)
    Proxy(again, base.relay_to(engine), engine_uids=frozenset({base.ME}))
    assert again.entries == []


def test_the_identifier_of_a_request_has_a_letter_the_audit_log_cannot_mask(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines())
    for _ in range(3):
        assert post(site, chat())[0] == 200
    ids = [e["details"]["id"] for e in log_entries(site, "gateway_request")]
    assert len(set(ids)) == 3
    assert all(re.fullmatch(r"[a-f][0-9a-f]{15}", i) for i in ids)


# -- the lock of the store, through the proxy and the service -------------------------------------------


def _free(store) -> bool:
    from test_gateway_meter import _try_in_another_process

    return _try_in_another_process(store) == "built"


def test_a_proxy_that_cannot_be_built_because_its_rebuild_is_not_recorded_lets_go_of_the_store(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    engine = engines()
    gateway(site, engine)
    assert post(site, chat())[0] == 200
    (site.store / "gateway" / "usage.json").unlink()
    site.services[-1].stop()
    with pytest.raises(ProxyError) as caught:
        Proxy(
            _Recorder(site, ok=False),
            base.relay_to(engine),
            engine_uids=frozenset({base.ME}),
        )
    assert caught.value.reason == "not recorded"
    assert _free(site.store)


def test_a_proxy_that_fails_after_its_meter_is_built_lets_go_of_the_store(
    site, engines
):
    class Broken(_Recorder):
        def set_handler(self, handler):
            raise RuntimeError("no handler")

    with pytest.raises(RuntimeError):
        Proxy(Broken(site), base.relay_to(engines()), engine_uids=frozenset({base.ME}))
    assert _free(site.store)


def test_a_proxy_with_a_meter_the_caller_gave_leaves_the_meter_to_the_caller(
    site, engines
):
    class Broken(_Recorder):
        def set_handler(self, handler):
            raise RuntimeError("no handler")

    mine = Meter(site.store)
    with pytest.raises(RuntimeError):
        Proxy(
            Broken(site), base.relay_to(engines()),
            engine_uids=frozenset({base.ME}), meter=mine,
        )  # fmt: skip
    assert not _free(site.store)  # still mine
    proxy = Proxy(_Recorder(site), base.relay_to(engines()),
                  engine_uids=frozenset({base.ME}), meter=mine)  # fmt: skip
    proxy.close()
    assert not _free(site.store)
    mine.close()
    assert _free(site.store)


def test_a_second_proxy_over_a_store_whose_gateway_runs_is_not_built(site, engines):
    gateway(site, engines())
    with pytest.raises(ProxyError) as caught:
        Proxy(
            _Recorder(site), base.relay_to(engines()), engine_uids=frozenset({base.ME})
        )
    assert caught.value.reason == "meter"
    assert not _free(site.store)  # the first one still holds it


def test_a_gateway_that_stops_lets_go_of_the_store(site, engines):
    service = gateway(site, engines())
    assert not _free(site.store)
    service.stop()
    assert _free(site.store)
    service.stop()  # twice is no harm


def test_a_proxy_closed_twice_is_no_harm(site, engines):
    gateway(site, engines())
    site.proxy.close()
    site.proxy.close()
    assert _free(site.store)


def test_the_place_of_a_request_is_held_until_it_is_settled(site, engines, monkeypatch):
    grant_of(monkeypatch)
    gateway(site, engines())
    seen = []
    real = site.proxy.meter.settle

    def watching(held, charged):
        seen.append(site.proxy.held())
        return real(held, charged)

    monkeypatch.setattr(site.proxy.meter, "settle", watching)
    assert post(site, chat())[0] == 200
    assert seen == [1]
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_callback_of_the_service_that_fails_does_not_stop_the_others_or_the_stop(
    site, engines, caplog
):
    service = gateway(site, engines())
    ran = []

    def fails():
        raise RuntimeError("a callback that fails")

    service.on_stop(fails)
    service.on_stop(lambda: ran.append("after"))
    service.stop()
    assert ran == ["after"]
    assert _free(site.store)  # the proxy's own callback ran first
    assert "a stop callback failed" in caplog.text


def test_a_callback_of_the_service_runs_after_the_log_is_closed(site, engines):
    service = gateway(site, engines())
    seen = []
    service.on_stop(lambda: seen.append(log_entries(site, "gateway_stopped")))
    service.stop()
    assert len(seen[0]) == 1


# -- a settling that fails ------------------------------------------------------------------------------


def _failing(site, monkeypatch, error):
    def settle(held, charged):
        raise error("the settling failed")

    monkeypatch.setattr(site.proxy.meter, "settle", settle)


@pytest.mark.parametrize("error", [MemoryError, RuntimeError])
@pytest.mark.parametrize("stream", [False, True])
def test_a_request_whose_settling_fails_gives_its_place_back_and_is_charged_in_full(
    site, engines, monkeypatch, error, stream
):
    grant_of(monkeypatch)
    gateway(site, engines())
    _failing(site, monkeypatch, error)
    status = post(site, chat(stream=stream))[0]
    assert status in (200, 500)
    assert wait_for(lambda: site.proxy.held() == 0)
    assert wait_for(lambda: calls(site))
    (end,) = calls(site)
    assert end["outcome"] == "ok"
    assert end["charged"] == end["reserved"] == wanted(stream=stream)
    assert counted(site) == wanted(stream=stream)


@pytest.mark.parametrize("error", [MemoryError, RuntimeError])
def test_a_request_given_up_on_whose_settling_fails_is_charged_in_full_and_is_recorded(
    site, engines, monkeypatch, error
):
    grant_of(monkeypatch)
    engine = engines(lambda e, c, s: e.release.wait(30))
    gateway(site, engine, head_seconds=30)
    _failing(site, monkeypatch, error)
    socks = base.hold(site, 1, engine)
    assert wait_for(lambda: len(chat_requests(engine)) == 1)
    for sock in socks:
        sock.close()
    assert wait_for(lambda: calls(site), 10)
    engine.release.set()
    (end,) = calls(site)
    assert end["outcome"] == "client gone"
    assert end["charged"] == end["reserved"] == wanted()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_settling_that_fails_says_what_it_could_of_the_file(
    site, engines, monkeypatch, caplog
):
    grant_of(monkeypatch)
    gateway(site, engines())
    _failing(site, monkeypatch, RuntimeError)
    assert post(site, chat())[0] == 200
    assert wait_for(lambda: calls(site))
    file = usage_file(site)
    (end,) = calls(site)
    assert (end["epoch"], end["seq"]) == (file["epoch"], file["seq"])
    assert "a request is not settled (RuntimeError)" in caplog.text


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit])
def test_an_interrupt_in_a_settling_is_raised_after_the_place_and_the_entry(error):
    exchange = base.make_exchange()
    seen, released = [], []
    exchange.proxy.record = lambda action, caller, facts, details: (
        seen.append(details) or True
    )
    exchange.slot.release = lambda: released.append(1)

    def settle(held, charged):
        raise error

    exchange.proxy.meter.settle = settle
    with pytest.raises(error):
        exchange.finish("ok")
    assert released == [1]
    ((details,),) = [seen]
    assert details["charged"] == details["reserved"] == 20
    assert exchange.written
    assert exchange.finish("ok") is True  # once


def test_an_interrupt_in_the_settling_of_a_request_given_up_on_is_raised_after_the_entry():
    exchange = base.make_exchange()
    seen = []
    exchange.proxy.record = lambda action, caller, facts, details: (
        seen.append(details) or True
    )

    def settle(held, charged):
        raise KeyboardInterrupt

    exchange.proxy.meter.settle = settle
    with pytest.raises(KeyboardInterrupt):
        exchange._finish_after_abandon("client gone")
    assert seen[0]["charged"] == seen[0]["reserved"] == 20


def test_a_settling_that_fails_is_recorded_even_when_the_log_line_cannot_be_made(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines())
    _failing(site, monkeypatch, RuntimeError)

    def broken(*a, **k):
        raise MemoryError

    monkeypatch.setattr(proxy_mod.logger, "error", broken)
    assert post(site, chat())[0] == 200
    assert wait_for(lambda: calls(site))
    (end,) = calls(site)
    assert end["charged"] == end["reserved"] == wanted()
    assert wait_for(lambda: site.proxy.held() == 0)


def test_a_settling_that_fails_is_recorded_even_when_the_meter_cannot_say_its_file(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines())
    _failing(site, monkeypatch, RuntimeError)

    def broken():
        raise MemoryError

    monkeypatch.setattr(site.proxy.meter, "entry_fields", broken)
    assert post(site, chat())[0] == 200
    assert wait_for(lambda: calls(site))
    (end,) = calls(site)
    assert end["charged"] == end["reserved"] == wanted()
    assert "epoch" not in end  # what the meter could not say is left out


def test_an_interrupt_in_a_settling_is_not_lost_when_the_entry_cannot_be_written():
    exchange = base.make_exchange()

    def settle(held, charged):
        raise KeyboardInterrupt

    def record(*a):
        raise RuntimeError("the log is gone")

    exchange.proxy.meter.settle = settle
    exchange.proxy.record = record
    with pytest.raises(KeyboardInterrupt) as caught:
        exchange.finish("ok")
    assert isinstance(caught.value.__cause__, RuntimeError)


def test_an_interrupt_in_the_settling_of_a_request_given_up_on_is_not_lost_either():
    exchange = base.make_exchange()

    def settle(held, charged):
        raise SystemExit

    def record(*a):
        raise RuntimeError("the log is gone")

    exchange.proxy.meter.settle = settle
    exchange.proxy.record = record
    with pytest.raises(SystemExit) as caught:
        exchange._finish_after_abandon("client gone")
    assert isinstance(caught.value.__cause__, RuntimeError)


def test_an_error_in_the_entry_of_a_request_with_a_settling_that_held_is_raised_as_it_is():
    for finish in (
        lambda e: e.finish("ok"),
        lambda e: e._finish_after_abandon("client gone"),
    ):
        exchange = base.make_exchange()

        def record(*a):
            raise RuntimeError("the log is gone")

        exchange.proxy.record = record
        with pytest.raises(RuntimeError, match="the log is gone"):
            finish(exchange)


def test_the_entries_of_a_request_carry_the_time_of_the_meter_and_its_day(
    site, engines, monkeypatch
):
    grant_of(monkeypatch)
    gateway(site, engines())
    assert post(site, chat())[0] == 200
    (start,) = log_entries(site, "gateway_request")
    (end,) = log_entries(site, "gateway_call")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    assert start["details"]["day"] == end["details"]["day"] == today
    assert start["details"]["at"] <= end["details"]["at"] == usage_file(site)["high"]
    assert abs(end["details"]["at"] - time.time()) < 60


def test_an_interrupt_that_follows_an_error_in_the_entries_of_removed_calls_is_not_lost():
    exchange = base.make_exchange()

    def settle(held, charged):
        raise KeyboardInterrupt

    def removals():
        raise RuntimeError("the entry of a removed call")

    exchange.proxy.meter.settle = settle
    exchange.record_removals = removals
    with pytest.raises(KeyboardInterrupt) as caught:
        exchange.finish("ok")
    assert isinstance(caught.value.__cause__, RuntimeError)
