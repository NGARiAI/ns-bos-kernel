"""The wire of the gateway proxy (core/kernel/gateway/wire.py): what a request
may hold, how an engine's reply is read, and which tool calls of a reply may
reach the caller. The module is pure, so these tests give it bytes and read
what it gives back."""

import json
import signal

import pytest

from core.kernel.gateway import wire
from core.kernel.gateway.wire import (
    DONE,
    Invalid,
    Malformed,
    SseParser,
    StreamFilter,
    Tools,
    parse_request,
    read_chunk,
    read_reply,
)

WEATHER = {
    "type": "function",
    "function": {
        "name": "get_weather",
        "parameters": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
            "additionalProperties": False,
        },
    },
}


@pytest.fixture(autouse=True)
def never_hangs():
    """A parser that loops is ended, not waited for."""

    def late(signum, frame):
        raise AssertionError("a test waited too long")

    previous = signal.signal(signal.SIGALRM, late)
    signal.alarm(20)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


SCHEMAS = {
    "get_weather": WEATHER["function"]["parameters"],
    "lookup": {"type": "object"},
}


def parse(body, kind=wire.CHAT, cap=100):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return parse_request(kind, raw, limit_for=lambda model: cap)


def chat(**more):
    return {"model": "m:1", "messages": [{"role": "user", "content": "hi"}], **more}


def tools(listed=("get_weather", "lookup"), declared=SCHEMAS):
    return Tools(declared, listed)


# -- a request ----------------------------------------------------------------------


def test_the_model_is_asked_of_the_limit_once_it_is_read_and_a_refusal_there_stops_the_parse():
    asked = []

    def limit_for(model):
        asked.append(model)
        raise RuntimeError("refused")

    with pytest.raises(Invalid, match="unsupported field"):
        parse_request(
            wire.CHAT, json.dumps({**chat(), "junk": 1}).encode(), limit_for=limit_for
        )
    assert asked == []  # a field that is not known is refused before
    with pytest.raises(RuntimeError):
        parse_request(wire.CHAT, json.dumps(chat()).encode(), limit_for=limit_for)
    assert asked == ["m:1"]


def test_the_tokens_asked_default_to_the_limit_and_may_not_pass_it():
    assert parse(chat(), cap=77).max_tokens == 77
    assert json.loads(parse(chat(), cap=77).body)["max_tokens"] == 77
    assert parse(chat(max_tokens=77), cap=77).max_tokens == 77
    assert parse(chat(max_completion_tokens=5), cap=77).max_tokens == 5
    assert parse(chat(max_tokens=5, max_completion_tokens=5), cap=77).max_tokens == 5
    with pytest.raises(Invalid, match="max_tokens over limit"):
        parse(chat(max_tokens=78), cap=77)


def test_the_body_for_the_engine_has_only_the_fields_taken_in_a_fixed_form():
    parsed = parse(chat(user="u", stream=False, max_completion_tokens=9, n=1))
    assert json.loads(parsed.body) == {
        "model": "m:1", "stream": False, "max_tokens": 9,
        "messages": [{"role": "user", "content": "hi"}],
    }  # fmt: skip
    assert b" " not in parsed.body.replace(b'"hi"', b"")


def test_a_stream_asks_the_engine_for_its_usage_and_remembers_what_the_caller_asked():
    parsed = parse(chat(stream=True))
    assert (parsed.stream, parsed.want_usage) == (True, False)
    assert json.loads(parsed.body)["stream_options"] == {"include_usage": True}
    parsed = parse(chat(stream=True, stream_options={"include_usage": True}))
    assert parsed.want_usage is True
    parsed = parse(chat(stream=True, stream_options={"include_usage": False}))
    assert parsed.want_usage is False
    assert json.loads(parsed.body)["stream_options"] == {"include_usage": True}
    assert "stream_options" not in json.loads(parse(chat()).body)


@pytest.mark.parametrize(
    "message",
    [
        {"role": "assistant", "content": None,
         "tool_calls": [{"id": "call_1", "type": "function",
                         "function": {"name": "f", "arguments": "{}"}}]},
        {"role": "tool", "content": "sunny", "tool_call_id": "call_1"},
        {"role": "user", "content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}],
         "name": "jane_doe"},
        {"role": "developer", "content": "x"},
    ],
)  # fmt: skip
def test_messages_of_every_role_are_taken(message):
    parsed = parse({"model": "m", "messages": [message]})
    assert json.loads(parsed.body)["messages"][0]["role"] == message["role"]


@pytest.mark.parametrize(
    "message",
    [
        {"role": "assistant", "tool_calls": []},
        {"role": "user", "content": "x", "tool_calls": [{"id": "a", "type": "function",
                                                         "function": {"name": "f", "arguments": ""}}]},
        {"role": "assistant", "content": "x", "tool_calls": "x"},
        {"role": "assistant", "content": "x", "tool_calls": [{"id": "a b", "type": "function",
                                                              "function": {"name": "f", "arguments": ""}}]},
        {"role": "assistant", "content": "x", "tool_calls": [{"id": "a", "type": "function",
                                                              "function": {"name": "f"}}]},
        {"role": "assistant", "content": "x", "tool_calls": [{"id": "a", "type": "other",
                                                              "function": {"name": "f", "arguments": ""}}]},
        {"role": "user", "content": "x", "tool_call_id": "a"},
        {"role": "tool", "content": "x"},
        {"role": "tool", "content": "x", "tool_call_id": "a b"},
        {"role": "user", "content": "x", "name": "a b"},
        {"role": "user", "content": []},
        {"role": "user", "content": [{"type": "text"}]},
        {"role": "user", "content": [{"type": "text", "text": "a", "extra": 1}]},
        {"role": "user", "content": [{"type": "text", "text": "a"}] * 65},
        {"role": "user", "content": 5},
        {"content": "x"},
    ],
)  # fmt: skip
def test_messages_that_are_not_in_the_form_are_refused(message):
    with pytest.raises(Invalid, match="invalid field"):
        parse({"model": "m", "messages": [message]})


def test_the_calls_of_a_message_are_at_most_sixteen():
    call = {"id": "a", "type": "function", "function": {"name": "f", "arguments": ""}}
    message = {"role": "assistant", "content": "", "tool_calls": [call] * 16}
    assert parse({"model": "m", "messages": [message]})
    message["tool_calls"] = [call] * 17
    with pytest.raises(Invalid):
        parse({"model": "m", "messages": [message]})


def test_the_messages_are_at_most_256():
    message = {"role": "user", "content": "x"}
    assert parse({"model": "m", "messages": [message] * 256})
    with pytest.raises(Invalid, match="too many messages"):
        parse({"model": "m", "messages": [message] * 257})


def test_the_tools_are_at_most_64_with_names_that_differ_and_schemas_the_check_takes():
    names = [{"type": "function", "function": {"name": f"t{i}"}} for i in range(64)]
    assert len(parse(chat(tools=names)).declared) == 64
    with pytest.raises(Invalid, match="too many tools"):
        parse(chat(tools=[*names, {"type": "function", "function": {"name": "x"}}]))
    parsed = parse(chat(tools=[WEATHER]))
    assert list(parsed.declared) == ["get_weather"]
    bad = [
        {"type": "function", "function": {"name": "a b"}},
        {"type": "function", "function": {"name": "f", "parameters": []}},
        {
            "type": "function",
            "function": {"name": "f", "parameters": {"type": "array"}},
        },
        {"type": "function", "function": {"name": "f", "extra": 1}},
        {"type": "function", "function": {"name": "f", "description": "x" * 4097}},
        {"type": "function", "function": {"name": "f", "description": 5}},
        {"type": "function", "extra": 1, "function": {"name": "f"}},
        {"function": {"name": "f"}},
    ]
    for tool in bad:
        with pytest.raises(Invalid, match="invalid field"):
            parse(chat(tools=[tool]))


def test_a_tool_choice_names_a_declared_tool_or_is_one_of_three_words():
    for word in ("none", "auto", "required"):
        assert (
            json.loads(parse(chat(tools=[WEATHER], tool_choice=word)).body)[
                "tool_choice"
            ]
            == word
        )
    named = {"type": "function", "function": {"name": "get_weather"}}
    assert (
        json.loads(parse(chat(tools=[WEATHER], tool_choice=named)).body)["tool_choice"]
        == named
    )
    for bad in ({"type": "function", "function": {"name": "other"}},
                {"type": "function", "function": {"name": "get_weather", "x": 1}},
                {"type": "other", "function": {"name": "get_weather"}}, 5, None, "x"):  # fmt: skip
        with pytest.raises(Invalid):
            parse(chat(tools=[WEATHER], tool_choice=bad))


def test_the_numbers_are_checked_for_type_and_range():
    for field, good, bad in (
        ("temperature", [0, 2, 0.7], [-0.1, 2.1, True, "1", float("inf")]),
        ("top_p", [0, 1], [1.1, -1, False]),
        ("presence_penalty", [-2, 2], [-2.1, 2.1]),
        ("frequency_penalty", [-2, 2], [-2.1, 2.1]),
        ("seed", [0, -5, 2**63 - 1, -(2**63)], [2**63, -(2**63) - 1, 1.0, True]),
    ):
        for value in good:
            assert parse(chat(**{field: value})), (field, value)
        for value in bad:
            raw = (
                json.dumps(chat()).encode()[:-1]
                + f',"{field}":{json.dumps(value)}}}'.encode()
            )
            with pytest.raises(Invalid):
                parse(raw)


def test_stop_is_a_text_or_up_to_four():
    assert parse(chat(stop="x"))
    assert parse(chat(stop=["a", "b", "c", "d"]))
    for bad in ("", [], ["a"] * 5, [""], [1], "x" * 257, 5):
        with pytest.raises(Invalid):
            parse(chat(stop=bad))


def test_a_completion_has_a_text_prompt_and_no_messages_or_tools():
    parsed = parse(
        {"model": "m", "prompt": "hi", "max_tokens": 3}, kind=wire.COMPLETION
    )
    assert json.loads(parsed.body) == {
        "model": "m",
        "prompt": "hi",
        "stream": False,
        "max_tokens": 3,
    }
    for bad in ({"model": "m"}, {"model": "m", "prompt": ["a"]}, {"model": "m", "prompt": 5},
                {"model": "m", "prompt": "x", "messages": []},
                {"model": "m", "prompt": "x", "tools": []},
                {"model": "m", "prompt": "x", "response_format": {"type": "text"}}):  # fmt: skip
        with pytest.raises(Invalid):
            parse(bad, kind=wire.COMPLETION)


def test_the_words_of_a_400_are_a_closed_table():
    with pytest.raises(ValueError):
        Invalid("free text")
    assert Invalid("invalid json").message == "invalid json"


# -- a server-sent event stream ----------------------------------------------------------


def test_the_parser_gives_the_data_of_each_line_as_it_is_complete():
    parser = SseParser(100)
    assert parser.feed(b"data: a") == []
    assert parser.feed(b"\n\ndata:b\r\n") == ["a", "b"]
    assert parser.feed(b": keep alive\n\ndata: [DONE]\n\n") == ["[DONE]"]
    assert parser.finish() == []


def test_a_last_line_with_no_newline_is_read_at_the_end():
    parser = SseParser(100)
    assert parser.feed(b"data: x\n\ndata: [DONE]") == ["x"]
    assert parser.finish() == ["[DONE]"]
    assert parser.finish() == []


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"event: x\n", "field"),
        (b"id: 4\n", "field"),
        (b"retry: 5\n", "field"),
        (b"error: {}\n", "field"),
        (b"datax: 1\n", "field"),
        (b"data: \xff\n", "utf8"),
        (b"data: " + b"x" * 200 + b"\n", "oversized"),
        (b"data: " + b"x" * 200, "oversized"),
    ],
)  # fmt: skip
def test_the_parser_refuses_what_is_not_data_and_what_is_too_long_or_not_utf8(
    data, reason
):
    parser = SseParser(100)
    with pytest.raises(Malformed) as caught:
        parser.feed(data)
    assert caught.value.reason == reason


def test_a_line_of_exactly_the_limit_is_taken():
    line = b"data: " + b"x" * 94
    assert len(line) == 100
    assert SseParser(100).feed(line + b"\n") == ["x" * 94]
    with pytest.raises(Malformed):
        SseParser(100).feed(line + b"x\n")


def test_a_chunk_is_done_a_strict_object_or_malformed():
    assert read_chunk("[DONE]") is DONE
    assert read_chunk('{"a":1}') == {"a": 1}
    for bad in ("", "[]", "1", "null", '"x"', "{", '{"a":1,"a":2}', '{"a":NaN}', "[DONE] ",
                "[" * 100000):  # fmt: skip
        with pytest.raises(Malformed):
            read_chunk(bad)


# -- a reply that does not stream ---------------------------------------------------------


def good_reply(**message):
    message = {"role": "assistant", "content": "Hello", **message}
    return {
        "id": "x", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }  # fmt: skip


def read(obj, t=None, kind=wire.CHAT):
    return read_reply(kind, obj if isinstance(obj, bytes) else json.dumps(obj).encode(),
                      t or tools())  # fmt: skip


def test_a_reply_is_rebuilt_with_its_text_and_its_counts():
    body, prompt, output = read(good_reply())
    assert json.loads(body) == {
        "id": "x", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }  # fmt: skip
    assert (prompt, output) == (3, 2)


def test_counts_that_are_not_whole_numbers_are_none():
    for usage in ({"prompt_tokens": -1, "completion_tokens": 2.5},
                  {"prompt_tokens": True, "completion_tokens": "2"}, {}, []):  # fmt: skip
        reply = good_reply()
        reply["usage"] = usage
        body, prompt, output = read(reply)
        assert (prompt, output) == (None, None)
        assert "usage" not in json.loads(body)
    reply = good_reply()
    reply["usage"] = {"prompt_tokens": 4}
    body, prompt, output = read(reply)
    assert (prompt, output) == (4, None)
    assert json.loads(body)["usage"] == {"prompt_tokens": 4}
    del reply["usage"]
    assert read(reply)[1:] == (None, None)


def test_a_reply_with_the_argument_given_as_an_object_is_read_as_text():
    call = {"id": "c", "type": "function",
            "function": {"name": "get_weather", "arguments": {"city": "Paris"}}}  # fmt: skip
    body, _p, _o = read(good_reply(tool_calls=[call], content=None))
    kept = json.loads(body)["choices"][0]["message"]["tool_calls"][0]
    assert kept["function"]["arguments"] == '{"city":"Paris"}'


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.update(choices=[]),
        lambda r: r.update(choices=[r["choices"][0], r["choices"][0]]),
        lambda r: r.update(choices="x"),
        lambda r: r["choices"].__setitem__(0, "x"),
        lambda r: r["choices"][0].update(index=1),
        lambda r: r["choices"][0].update(index=True),
        lambda r: r["choices"][0].update(index="0"),
        lambda r: r["choices"][0].update(finish_reason=None),
        lambda r: r["choices"][0].update(finish_reason="Stop It"),
        lambda r: r["choices"][0].update(finish_reason=5),
        lambda r: r["choices"][0].pop("message"),
        lambda r: r["choices"][0].update(message="x"),
        lambda r: r["choices"][0]["message"].update(role="user"),
        lambda r: r["choices"][0]["message"].update(content=5),
        lambda r: r["choices"][0]["message"].update(refusal=5),
        lambda r: r["choices"][0]["message"].update(tool_calls={}),
        lambda r: r["choices"][0]["message"].update(tool_calls=["x"]),
        lambda r: r["choices"][0]["message"].update(tool_calls=[{"function": "x"}]),
        lambda r: r["choices"][0]["message"].update(tool_calls=[{"type": "x", "function": {}}]),
        lambda r: r["choices"][0]["message"].update(tool_calls=[{"function": {"name": 5}}]),
        lambda r: r["choices"][0]["message"].update(tool_calls=[{"function": {"arguments": 5}}]),
        lambda r: r["choices"][0]["message"].update(tool_calls=[{"id": 5, "function": {}}]),
        lambda r: r.update(id=5),
        lambda r: r.update(object=["x"]),
        lambda r: r.update(created="1"),
        lambda r: r.update(created=-1),
        lambda r: r.update(model="a\nb"),
        lambda r: r.update(system_fingerprint=5),
    ],
)  # fmt: skip
def test_a_reply_that_is_not_in_the_form_is_malformed(mutate):
    reply = good_reply()
    mutate(reply)
    with pytest.raises(Malformed):
        read(reply)


def test_a_reply_that_is_not_json_or_not_utf8_is_malformed():
    for bad, reason in ((b"x", "json"), (b"[]", "shape"), (b"\xff", "utf8"),
                        (b'{"a":1,"a":2}', "json"), (b'{"a":NaN}', "json")):  # fmt: skip
        with pytest.raises(Malformed) as caught:
            read(bad)
        assert caught.value.reason == reason


def test_a_text_completion_has_its_text_and_no_message():
    reply = {"id": "c", "object": "text_completion", "created": 1, "model": "m",
             "choices": [{"index": 0, "text": "Hi", "finish_reason": "stop", "logprobs": {}}]}  # fmt: skip
    body, _p, _o = read(reply, kind=wire.COMPLETION)
    assert json.loads(body)["choices"] == [
        {"index": 0, "text": "Hi", "finish_reason": "stop"}
    ]
    reply["choices"][0]["text"] = 5
    with pytest.raises(Malformed):
        read(reply, kind=wire.COMPLETION)


# -- the tool calls of a reply ------------------------------------------------------------


def call(name="get_weather", arguments='{"city":"Paris"}', ident="c1"):
    return {
        "id": ident,
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }


def test_a_call_is_kept_when_declared_listed_and_its_arguments_fit():
    t = tools()
    kept = t.check("c1", "get_weather", '{"city": "Paris"}')
    assert kept == {"id": "c1", "type": "function",
                    "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'}}  # fmt: skip
    assert (t.kept, t.removed) == (1, [])


def test_a_call_that_gives_no_arguments_takes_no_arguments():
    t = tools()
    assert t.check("c", "lookup", None)["function"]["arguments"] == "{}"
    assert t.check("c", "lookup", "")["function"]["arguments"] == "{}"
    assert t.check("c", "get_weather", "") is None  # `city` is required
    assert t.removed[0].check == "required"


@pytest.mark.parametrize(
    ("name", "listed", "reason"),
    [("delete_files", ("get_weather",), "not declared"), (None, ("get_weather",), "not declared"),
     (5, ("get_weather",), "not declared"), ("get_weather", ("lookup",), "not listed")],
)  # fmt: skip
def test_a_call_that_is_not_declared_or_not_listed_is_removed_with_its_reason(
    name, listed, reason
):
    t = Tools({"get_weather": SCHEMAS["get_weather"]}, listed)
    assert t.check("c", name, "{}") is None
    assert [r.reason for r in t.removed] == [reason]


def test_a_removed_calls_name_is_kept_only_when_it_could_be_a_name():
    t = tools()
    t.check("c", "delete_files", "{}")
    t.check("c", "x y\nz", "{}")
    t.check("c", "a" * 200, "{}")
    assert [r.tool for r in t.removed] == ["delete_files", "-", "-"]


def test_the_sixteenth_call_is_kept_and_the_seventeenth_is_removed():
    t = tools()
    kept = [t.check(f"c{i}", "lookup", "{}") for i in range(17)]
    assert [k is not None for k in kept] == [True] * 16 + [False]
    assert [r.reason for r in t.removed] == ["too many"]


def test_a_call_with_no_usable_id_is_given_one():
    t = tools()
    for ident in (None, "", "a b", 5, "x" * 65):
        got = t.check(ident, "lookup", "{}")["id"]
        assert got.startswith("call_") and len(got) == 37


def test_a_message_keeps_the_calls_that_pass_and_drops_the_others():
    t = tools(declared={"get_weather": SCHEMAS["get_weather"]}, listed=("get_weather",))
    body, _p, _o = read(good_reply(tool_calls=[call("delete_files", "{}"), call()]), t)
    message = json.loads(body)["choices"][0]["message"]
    assert [c["function"]["name"] for c in message["tool_calls"]] == ["get_weather"]
    assert [r.reason for r in t.removed] == ["not declared"]


def test_a_finish_of_tool_calls_with_no_call_left_is_a_stop():
    t = tools(declared={"get_weather": SCHEMAS["get_weather"]}, listed=("get_weather",))
    reply = good_reply(tool_calls=[call("delete_files", "{}")], content=None)
    reply["choices"][0]["finish_reason"] = "tool_calls"
    body, _p, _o = read(reply, t)
    choice = json.loads(body)["choices"][0]
    assert choice["finish_reason"] == "stop" and "tool_calls" not in choice["message"]
    reply = good_reply(tool_calls=[call()], content=None)
    reply["choices"][0]["finish_reason"] = "tool_calls"
    body, _p, _o = read(reply, t)
    assert json.loads(body)["choices"][0]["finish_reason"] == "tool_calls"


# -- a stream, chunk by chunk --------------------------------------------------------------


def chunk(delta=None, finish=None, **more):
    return {"id": "x", "object": "chat.completion.chunk", "created": 1, "model": "m",
            "choices": [{"index": 0, "delta": delta if delta is not None else {},
                         "finish_reason": finish}], **more}  # fmt: skip


def feed(filtered, *chunks):
    out = []
    for item in chunks:
        out += filtered.feed(item)
    return out


def test_content_passes_chunk_by_chunk_in_a_rebuilt_form():
    f = StreamFilter(wire.CHAT, tools(), False)
    out = feed(f, chunk({"role": "assistant", "content": ""}),
               chunk({"content": "Hel", "extra": 1}), chunk({"content": "lo"}), chunk(finish="stop"))  # fmt: skip
    assert [c["choices"][0]["delta"] for c in out] == [
        {"role": "assistant", "content": ""},
        {"content": "Hel"},
        {"content": "lo"},
        {},
    ]
    assert out[-1]["choices"][0]["finish_reason"] == "stop"
    assert f.finished


def test_reasoning_and_refusal_text_pass_and_null_content_is_dropped():
    f = StreamFilter(wire.CHAT, tools(), False)
    out = f.feed(
        chunk(
            {
                "content": None,
                "reasoning": "r",
                "reasoning_content": "q",
                "refusal": "no",
            }
        )
    )
    assert out[0]["choices"][0]["delta"] == {"refusal": "no", "reasoning": "r",
                                             "reasoning_content": "q"}  # fmt: skip


def test_a_chunk_with_only_parts_of_a_call_says_nothing():
    f = StreamFilter(wire.CHAT, tools(), False)
    assert (
        f.feed(
            chunk(
                {
                    "tool_calls": [
                        {"index": 0, "id": "c", "function": {"name": "lookup"}}
                    ]
                }
            )
        )
        == []
    )
    assert (
        f.feed(chunk({"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]}))
        == []
    )
    out = f.feed(chunk(finish="tool_calls"))
    assert [c["choices"][0]["delta"].get("tool_calls") is not None for c in out] == [
        True,
        False,
    ]
    assert out[0]["choices"][0]["finish_reason"] is None
    assert out[1]["choices"][0]["finish_reason"] == "tool_calls"
    assert out[0]["choices"][0]["delta"]["tool_calls"] == [
        {"index": 0, "id": "c", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}
    ]  # fmt: skip


def test_a_call_given_whole_with_the_finish_in_one_chunk_is_checked_before_it_is_sent():
    f = StreamFilter(wire.CHAT, tools(), False)
    delta = {"tool_calls": [call("delete_files", "{}") | {"index": 0}]}
    out = f.feed(chunk(delta, finish="tool_calls"))
    assert len(out) == 1
    assert out[0]["choices"][0]["finish_reason"] == "stop"
    assert "tool_calls" not in out[0]["choices"][0]["delta"]
    assert "delete_files" not in json.dumps(out)
    assert [r.reason for r in f.tools.removed] == ["not declared"]


def test_calls_are_numbered_from_zero_in_the_order_held_and_a_missing_index_is_zero():
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(
        chunk(
            {
                "tool_calls": [
                    {
                        "index": 3,
                        "id": "b",
                        "function": {"name": "lookup", "arguments": "{}"},
                    }
                ]
            }
        )
    )
    f.feed(
        chunk(
            {
                "tool_calls": [
                    {"id": "a", "function": {"name": "lookup", "arguments": "{}"}}
                ]
            }
        )
    )
    out = f.feed(chunk(finish="tool_calls"))
    sent = out[0]["choices"][0]["delta"]["tool_calls"]
    assert [(c["index"], c["id"]) for c in sent] == [(0, "a"), (1, "b")]


def test_a_call_whose_name_changes_or_that_is_too_large_or_too_many_is_malformed():
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(chunk({"tool_calls": [{"index": 0, "function": {"name": "lookup"}}]}))
    with pytest.raises(Malformed):
        f.feed(
            chunk({"tool_calls": [{"index": 0, "function": {"name": "get_weather"}}]})
        )
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(
        chunk(
            {
                "tool_calls": [
                    {
                        "index": 0,
                        "function": {
                            "name": "lookup",
                            "arguments": "x" * wire.MAX_TOOL_BYTES,
                        },
                    }
                ]
            }
        )
    )
    with pytest.raises(Malformed) as caught:
        f.feed(chunk({"tool_calls": [{"index": 0, "function": {"arguments": "x"}}]}))
    assert caught.value.reason == "oversized"
    f = StreamFilter(wire.CHAT, tools(), False)
    with pytest.raises(Malformed):
        f.feed(
            chunk(
                {
                    "tool_calls": [
                        {"index": wire.MAX_HELD, "function": {"name": "lookup"}}
                    ]
                }
            )
        )
    f.feed(
        chunk(
            {
                "tool_calls": [
                    {"index": wire.MAX_HELD - 1, "function": {"name": "lookup"}}
                ]
            }
        )
    )


def test_no_chunk_with_a_choice_follows_the_finish_but_a_usage_chunk_may():
    f = StreamFilter(wire.CHAT, tools(), True)
    f.feed(chunk(finish="stop"))
    out = f.feed(
        {
            "id": "x",
            "choices": [],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2},
        }
    )
    assert out == [{"id": "x", "choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 2,
                                                         "total_tokens": 3}}]  # fmt: skip
    assert (f.prompt, f.output) == (1, 2)
    with pytest.raises(Malformed):
        f.feed(chunk({"content": "late"}))


def test_the_usage_is_given_to_a_caller_that_asked_and_always_noted():
    for want in (False, True):
        f = StreamFilter(wire.CHAT, tools(), want)
        out = f.feed(chunk({"content": "a"}, finish="stop",
                           usage={"prompt_tokens": 5, "completion_tokens": 6}))  # fmt: skip
        assert ("usage" in out[0]) is want
        assert (f.prompt, f.output) == (5, 6)
        assert f.feed({"choices": []}) == []


@pytest.mark.parametrize(
    "bad",
    [
        {"choices": "x"}, {}, {"choices": [{"index": 0}, {"index": 0}]},
        {"choices": ["x"]}, {"choices": [{"index": 1, "delta": {}}]},
        {"choices": [{"index": 0, "delta": "x"}]},
        {"choices": [{"index": 0, "delta": {"role": "user"}}]},
        {"choices": [{"index": 0, "delta": {"content": 1}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": "x"}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "X"}]},
        {"id": [], "choices": []},
    ],
)  # fmt: skip
def test_a_chunk_that_is_not_in_the_form_is_malformed(bad):
    with pytest.raises(Malformed):
        StreamFilter(wire.CHAT, tools(), False).feed(bad)


def test_a_text_completion_stream_passes_its_text_and_its_finish():
    f = StreamFilter(wire.COMPLETION, tools(), False)
    out = feed(f, {"id": "c", "choices": [{"index": 0, "text": "Hel", "finish_reason": None}]},
               {"id": "c", "choices": [{"index": 0, "text": "", "finish_reason": "stop"}]})  # fmt: skip
    assert [c["choices"][0]["text"] for c in out] == ["Hel", ""]
    assert f.finished
    with pytest.raises(Malformed):
        StreamFilter(wire.COMPLETION, tools(), False).feed(
            {"choices": [{"index": 0, "text": 5}]}
        )


def test_events_are_data_lines_and_the_error_event_is_fixed_words():
    assert wire.sse_event({"a": 1}) == b'data: {"a":1}\n\n'
    assert wire.sse_event(DONE) == b"data: [DONE]\n\n"
    assert wire.error_event("engine failed") == (
        b'data: {"error":{"message":"engine failed","type":"gateway_error"}}\n\n'
    )


# -- the edges of every limit and the forms that each check alone refuses ----------------


def refused(body, message=None, **more):
    with pytest.raises(Invalid) as caught:
        parse(body, **more)
    if message is not None:
        assert caught.value.message == message
    return caught.value.message


def test_an_error_carries_its_words_as_its_text():
    assert str(Invalid("invalid json")) == "invalid json"
    assert str(Malformed("json")) == "json"
    assert wire.MALFORMED_REASONS >= {
        "oversized",
        "utf8",
        "field",
        "json",
        "shape",
        "unfinished",
    }


def test_a_parsed_request_cannot_be_changed():
    parsed = parse(chat())
    with pytest.raises(AttributeError):
        parsed.model = "other"


def test_the_limits_are_the_ones_the_page_gives_to_the_unit():
    assert (wire.MAX_PARTS, wire.MAX_TOOLS, wire.MAX_CALLS) == (64, 64, 16)
    assert (wire.MAX_STOP, wire.MAX_SHORT, wire.MAX_DESCRIPTION) == (4, 256, 4096)
    assert (wire.MAX_HELD, wire.MAX_TOOL_BYTES, wire.MAX_FIELD) == (32, 262144, 256)
    assert (wire.MAX_MESSAGES, wire.MAX_TOOL_CALLS) == (256, 16)


def test_a_body_that_is_not_an_object_is_invalid_json():
    for body in (b"[]", b'"x"', b"1", b"null", b"true"):
        refused(body, "invalid json")


def test_a_request_with_every_field_the_route_takes_is_taken():
    full = {
        "model": "m:1", "messages": [{"role": "user", "content": "x"}], "stream": True,
        "stream_options": {"include_usage": True}, "max_tokens": 5, "max_completion_tokens": 5,
        "temperature": 1, "top_p": 1, "seed": 1, "stop": "x", "presence_penalty": 0,
        "frequency_penalty": 0, "n": 1, "tools": [WEATHER], "tool_choice": "auto",
        "parallel_tool_calls": False, "response_format": {"type": "text"}, "user": "u",
    }  # fmt: skip
    assert set(full) == set(wire.CHAT_FIELDS)
    assert parse(full).want_usage is True
    text = {"model": "m", "prompt": "x", "stream": True, "stream_options": {"include_usage": False},
            "max_tokens": 5, "temperature": 1, "top_p": 1, "seed": 1, "stop": ["x"],
            "presence_penalty": 0, "frequency_penalty": 0, "n": 1, "user": "u"}  # fmt: skip
    assert set(text) == set(wire.COMPLETION_FIELDS)
    assert parse(text, kind=wire.COMPLETION).want_usage is False


@pytest.mark.parametrize("model", [None, 5, "", "../x", "a b", "-x", "x" * 129, ["a"]])
def test_a_model_that_is_not_a_name_is_invalid(model):
    refused(
        {"model": model, "messages": [{"role": "user", "content": "x"}]},
        "invalid field",
    )
    refused({"messages": [{"role": "user", "content": "x"}]}, "invalid field")


def test_a_model_name_of_128_characters_is_taken():
    assert parse({"model": "a" * 128, "messages": [{"role": "user", "content": "x"}]})


@pytest.mark.parametrize("value", ["yes", 1, 0, None, "true"])
def test_stream_is_a_boolean(value):
    refused(chat(stream=value), "invalid field")


@pytest.mark.parametrize(
    "options",
    ["x", None, [], {}, {"include_usage": 1}, {"include_usage": "true"},
     {"include_usage": True, "x": 1}, {"x": True}],
)  # fmt: skip
def test_stream_options_are_the_one_flag_and_only_for_a_stream(options):
    refused(chat(stream=True, stream_options=options), "invalid field")
    refused(chat(stream=False, stream_options={"include_usage": True}), "invalid field")


@pytest.mark.parametrize("value", [0, -1, True, False, 1.0, "5", None, [5]])
def test_the_tokens_asked_are_a_whole_number_from_one(value):
    refused(chat(max_tokens=value), "invalid field")
    refused(chat(max_completion_tokens=value), "invalid field")


def test_the_two_names_for_the_tokens_asked_must_agree_and_a_one_is_taken():
    refused(chat(max_tokens=3, max_completion_tokens=4), "invalid field")
    assert parse(chat(max_tokens=1)).max_tokens == 1
    assert parse(chat(max_tokens=100), cap=100).max_tokens == 100
    refused(chat(max_tokens=101), "max_tokens over limit", cap=100)


@pytest.mark.parametrize("value", [2, 0, -1, "1", 1.0, True, None])
def test_n_is_one(value):
    refused(chat(n=value), "invalid field")
    assert parse(chat(n=1))


@pytest.mark.parametrize("value", [5, "", None, [], {}, True])
def test_a_user_is_text(value):
    refused(chat(user=value), "invalid field")
    assert parse(chat(user="a" * 256))
    refused(chat(user="a" * 257), "invalid field")


@pytest.mark.parametrize("messages", ["hi", {}, None, [], 5])
def test_the_messages_are_a_list_with_one_or_more(messages):
    refused({"model": "m", "messages": messages}, "invalid field")
    refused({"model": "m"}, "invalid field")


def test_a_message_of_no_content_and_no_calls_is_refused():
    refused(
        {"model": "m", "messages": [{"role": "user", "content": None}]}, "invalid field"
    )
    refused({"model": "m", "messages": [{"role": "user"}]}, "invalid field")
    refused(
        {"model": "m", "messages": [{"role": "assistant", "content": None}]},
        "invalid field",
    )


@pytest.mark.parametrize(
    "message", ["x", 5, None, [], {"role": "user", "content": "x", "x": 1}]
)
def test_a_message_that_is_not_an_object_of_known_fields_is_refused(message):
    refused({"model": "m", "messages": [message]}, "invalid field")


@pytest.mark.parametrize("call", ["x", 5, None, [], {"id": "a", "type": "function"},
                                  {"id": "a", "type": "function", "function": {}, "x": 1},
                                  {"id": 5, "type": "function",
                                   "function": {"name": "f", "arguments": ""}},
                                  {"id": "a", "type": "function", "function": "x"},
                                  {"id": "a", "type": "function",
                                   "function": {"name": 5, "arguments": ""}},
                                  {"id": "a", "type": "function",
                                   "function": {"name": "f", "arguments": 5}},
                                  {"id": "a", "type": "function",
                                   "function": {"name": "f", "arguments": "", "x": 1}}])  # fmt: skip
def test_a_call_of_a_request_message_is_in_the_one_form(call):
    refused(
        {
            "model": "m",
            "messages": [{"role": "assistant", "content": "", "tool_calls": [call]}],
        },
        "invalid field",
    )


def test_the_content_and_the_calls_of_a_message_are_kept_as_given():
    call = {"id": "a", "type": "function", "function": {"name": "f", "arguments": "{}"}}
    parsed = parse({"model": "m", "messages": [
        {"role": "assistant", "content": None, "tool_calls": [call]},
        {"role": "user", "content": [{"type": "text", "text": "a"}], "name": "n"},
        {"role": "tool", "content": "r", "tool_call_id": "a"},
    ]})  # fmt: skip
    assert json.loads(parsed.body)["messages"] == [
        {"role": "assistant", "tool_calls": [call], "content": ""},
        {"role": "user", "content": [{"type": "text", "text": "a"}], "name": "n"},
        {"role": "tool", "content": "r", "tool_call_id": "a"},
    ]  # fmt: skip


def test_the_edges_of_a_message():
    message = {"role": "user", "content": [{"type": "text", "text": "a"}] * 64}
    assert parse({"model": "m", "messages": [message]})
    message["content"] = [{"type": "text", "text": "a"}]
    assert parse({"model": "m", "messages": [message]})
    assert parse(
        {"model": "m", "messages": [{"role": "user", "content": "x", "name": "n" * 64}]}
    )
    refused(
        {"model": "m", "messages": [{"role": "user", "content": "x", "name": "n" * 65}]}
    )
    refused({"model": "m", "messages": [{"role": "user", "content": "x", "name": ""}]})
    call = {"id": "a", "type": "function", "function": {"name": "f", "arguments": ""}}
    assert parse(
        {"model": "m", "messages": [{"role": "assistant", "tool_calls": [call]}]}
    )
    refused(
        {"model": "m", "messages": [{"role": "assistant", "tool_calls": [call] * 17}]}
    )
    long_name = {**call, "function": {"name": "f" * 256, "arguments": ""}}
    assert parse(
        {"model": "m", "messages": [{"role": "assistant", "tool_calls": [long_name]}]}
    )
    long_name["function"]["name"] = "f" * 257
    refused(
        {"model": "m", "messages": [{"role": "assistant", "tool_calls": [long_name]}]}
    )


def test_the_stop_sequences_have_edges():
    assert parse(chat(stop=["a"]))
    assert parse(chat(stop="s" * 256))
    assert parse(chat(stop=["s" * 256]))
    refused(chat(stop=["s" * 257]))
    refused(chat(stop="s" * 257))


def test_a_tool_has_edges_and_only_the_forms_it_takes():
    def tool(**fn):
        return {"type": "function", "function": {"name": "f", **fn}}

    assert parse(chat(tools=[tool(description="d" * 4096)]))
    refused(chat(tools=[tool(description="d" * 4097)]))
    refused(chat(tools=[tool(description=5)]))
    assert parse(chat(tools=[tool(name="n" * 64)]))
    refused(chat(tools=[tool(name="n" * 65)]))
    refused(chat(tools=[tool(name="")]))
    refused(chat(tools=[tool(name=5)]))
    full = {"type": "function", "function": {"name": "f", "description": "d",
                                              "parameters": {"type": "object"}}}  # fmt: skip
    assert parse(chat(tools=[full])).declared == {"f": {"type": "object"}}
    assert json.loads(parse(chat(tools=[full])).body)["tools"] == [full]
    refused(chat(tools=[{"type": "other", "function": {"name": "f"}}]))
    refused(chat(tools=[{"type": "function", "function": "f"}]))
    refused(
        chat(tools=[{"type": "function", "function": {"name": "f", "parameters": "x"}}])
    )
    refused(chat(tools=[tool(parameters=[])]))
    refused(chat(tools=["x"]))
    refused(chat(tools="x"))
    refused(chat(tools=5))
    refused(chat(tools={}))
    refused(chat(tools=[]))
    refused(chat(tools=[tool(), tool()]))  # a name given twice


def test_the_tool_choice_and_the_flags_that_go_with_tools():
    assert (
        json.loads(parse(chat(tools=[WEATHER], parallel_tool_calls=True)).body)[
            "parallel_tool_calls"
        ]
        is True
    )
    refused(chat(tools=[WEATHER], parallel_tool_calls="yes"))
    refused(chat(tools=[WEATHER], parallel_tool_calls=1))
    refused(chat(parallel_tool_calls=True))
    refused(chat(tool_choice="auto"))
    refused(chat(tool_choice={"type": "function", "function": {"name": "get_weather"}}))


@pytest.mark.parametrize("fmt", [{"type": "text"}, {"type": "json_object"}])
def test_a_response_format_is_text_or_json_object(fmt):
    assert json.loads(parse(chat(response_format=fmt)).body)["response_format"] == fmt


@pytest.mark.parametrize("fmt", ["json", None, [], {}, {"type": "json_schema"},
                                 {"type": "text", "x": 1}, {"type": 5}])  # fmt: skip
def test_any_other_response_format_is_refused(fmt):
    refused(chat(response_format=fmt))


def test_the_counts_of_a_reply_have_edges():
    reply = good_reply()
    for value, kept in ((0, 0), (2**53 - 1, 2**53 - 1), (2**53, None), (-1, None)):
        reply["usage"] = {"prompt_tokens": value, "completion_tokens": value}
        assert read(reply)[1:] == (kept, kept)


def test_the_created_time_of_a_reply_has_edges():
    reply = good_reply()
    for value, ok in ((0, True), (2**53, True), (2**53 + 1, False), (-1, False)):
        reply["created"] = value
        if ok:
            assert json.loads(read(reply)[0])["created"] == value
        else:
            with pytest.raises(Malformed):
                read(reply)


def test_a_fingerprint_may_be_null_and_a_choice_may_leave_out_its_index():
    reply = good_reply()
    reply["system_fingerprint"] = None
    assert json.loads(read(reply)[0])["system_fingerprint"] is None
    del reply["choices"][0]["index"]
    assert json.loads(read(reply)[0])["choices"][0]["index"] == 0


def test_a_refusal_in_a_reply_is_text_and_passes():
    reply = good_reply(refusal="no", content=None)
    assert json.loads(read(reply)[0])["choices"][0]["message"] == {
        "role": "assistant", "content": None, "refusal": "no",
    }  # fmt: skip


def test_a_name_of_a_call_in_a_reply_has_an_edge():
    t = tools(declared={"n" * 256: {"type": "object"}}, listed=("n" * 256,))
    assert read(good_reply(tool_calls=[call("n" * 256, "{}")], content=None), t)
    with pytest.raises(Malformed):
        read(good_reply(tool_calls=[call("n" * 257, "{}")], content=None), t)


def test_the_index_of_a_call_in_a_reply_is_a_whole_number_from_zero():
    for index in (-1, "0", True, 1.5):
        with pytest.raises(Malformed):
            read(good_reply(tool_calls=[call() | {"index": index}], content=None))
    assert read(good_reply(tool_calls=[call() | {"index": 99}], content=None))


# -- the stream parser and filter, edge by edge -------------------------------------------


def test_the_parser_strips_one_space_after_the_colon_and_no_more():
    parser = SseParser(100)
    assert parser.feed(b"data:  x\ndata:y\ndata: z\n") == [" x", "y", "z"]


def test_lines_with_no_blank_line_between_them_are_each_taken():
    assert SseParser(100).feed(b"data: a\ndata: b\ndata: c\n") == ["a", "b", "c"]


def test_a_line_with_no_newline_is_held_to_the_limit_too():
    parser = SseParser(20)
    assert parser.feed(b"data: " + b"x" * 14) == []  # 20 bytes, no newline yet
    with pytest.raises(Malformed) as caught:
        parser.feed(b"x")
    assert caught.value.reason == "oversized"


def test_a_stream_filter_counts_usage_across_chunks_and_keeps_the_last_it_saw():
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(chunk({"content": "a"}, usage={"prompt_tokens": 5, "completion_tokens": 6}))
    f.feed(chunk({"content": "b"}))  # a chunk with none leaves the counts
    assert (f.prompt, f.output) == (5, 6)
    f.feed({"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 8}})
    assert (f.prompt, f.output) == (7, 8)


def test_a_chunk_with_two_choices_is_malformed_even_when_both_are_fine():
    both = {"choices": [{"index": 0, "delta": {}}, {"index": 0, "delta": {}}]}
    with pytest.raises(Malformed):
        StreamFilter(wire.CHAT, tools(), False).feed(both)


def test_the_chunks_a_filter_gives_say_index_zero():
    f = StreamFilter(wire.CHAT, tools(), False)
    out = f.feed(chunk({"content": "a"}))
    assert out[0]["choices"][0]["index"] == 0
    f.feed(
        chunk({"tool_calls": [{"index": 0, "id": "c", "function": {"name": "lookup"}}]})
    )
    out = f.feed(chunk(finish="tool_calls"))
    assert [c["choices"][0]["index"] for c in out] == [0, 0]


def test_a_call_with_an_index_not_given_and_one_given_are_ordered_by_index():
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(
        chunk({"tool_calls": [{"index": 1, "id": "b", "function": {"name": "lookup"}}]})
    )
    f.feed(chunk({"tool_calls": [{"id": "a", "function": {"name": "lookup"}}]}))
    sent = f.feed(chunk(finish="tool_calls"))[0]["choices"][0]["delta"]["tool_calls"]
    assert [(c["index"], c["id"]) for c in sent] == [(0, "a"), (1, "b")]


def test_the_first_id_of_a_call_is_kept():
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(
        chunk(
            {
                "tool_calls": [
                    {"index": 0, "id": "first", "function": {"name": "lookup"}}
                ]
            }
        )
    )
    f.feed(chunk({"tool_calls": [{"index": 0, "id": "second", "function": {}}]}))
    sent = f.feed(chunk(finish="tool_calls"))[0]["choices"][0]["delta"]["tool_calls"]
    assert sent[0]["id"] == "first"


def test_the_pieces_of_the_arguments_of_a_call_are_joined_in_order():
    t = tools()
    f = StreamFilter(wire.CHAT, t, False)
    f.feed(
        chunk(
            {
                "tool_calls": [
                    {"index": 0, "id": "c", "function": {"name": "get_weather"}}
                ]
            }
        )
    )
    for piece in ('{"ci', 'ty":', '"Oslo"}'):
        f.feed(chunk({"tool_calls": [{"index": 0, "function": {"arguments": piece}}]}))
    sent = f.feed(chunk(finish="tool_calls"))[0]["choices"][0]["delta"]["tool_calls"]
    assert sent[0]["function"] == {
        "name": "get_weather",
        "arguments": '{"city":"Oslo"}',
    }


@pytest.mark.parametrize("calls", [{}, "x", 5, {"index": 0}])
def test_the_tool_calls_of_a_delta_are_a_list(calls):
    with pytest.raises(Malformed):
        StreamFilter(wire.CHAT, tools(), False).feed(chunk({"tool_calls": calls}))


def test_a_finish_of_tool_calls_with_no_call_left_is_a_stop_for_a_completion_too():
    f = StreamFilter(wire.COMPLETION, tools(), False)
    out = f.feed(
        {"choices": [{"index": 0, "text": "x", "finish_reason": "tool_calls"}]}
    )
    assert out[0]["choices"][0]["finish_reason"] == "stop"


def test_the_choice_index_of_a_stream_may_be_left_out():
    f = StreamFilter(wire.CHAT, tools(), False)
    out = f.feed({"choices": [{"delta": {"content": "a"}, "finish_reason": None}]})
    assert out[0]["choices"][0]["index"] == 0


def test_a_stream_filter_notes_a_count_the_engine_gives_alone():
    f = StreamFilter(wire.CHAT, tools(), False)
    f.feed(chunk({"content": "a"}, usage={"prompt_tokens": 5}))
    assert (f.prompt, f.output) == (5, None)
    g = StreamFilter(wire.CHAT, tools(), False)
    g.feed(chunk({"content": "a"}, usage={"completion_tokens": 6}))
    assert (g.prompt, g.output) == (None, 6)


def test_a_tool_call_whose_arguments_object_cannot_be_written_as_text_is_malformed():
    nested = current = {}
    for _ in range(100_000):
        current["a"] = {}
        current = current["a"]
    call = {"id": "c", "type": "function",
            "function": {"name": "get_weather", "arguments": nested}}  # fmt: skip
    with pytest.raises(Malformed) as caught:
        wire._reply_call(call)
    assert caught.value.reason == "field"
