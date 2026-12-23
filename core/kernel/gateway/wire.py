"""The OpenAI chat and completion wire the gateway speaks (docs/GATEWAY.md):
what a request may hold, how an engine's reply is read, and which tool calls
of a reply may reach the caller.

The module is pure: it reads and builds bytes and dictionaries and touches no
socket, file or clock. A request is taken only in the form below, field by
field, and the body sent to the engine is built again from what was taken,
so a field the gateway does not know never reaches an engine. An engine's
reply is untrusted: it is read as strict JSON and built again from the
fields the gateway knows, and a reply that does not have the shape of the
form below is `Malformed`, never forwarded in part.

A tool call in a reply reaches the caller only when it names a tool the
request declared and the agent's manifest lists, its arguments fit that
tool's schema (inference/schema_check.py) and the reply holds at most
MAX_TOOL_CALLS of them. A call that does not is removed and counted. In a
stream, the deltas of a call are held until the choice finishes, so no part
of a call is relayed before it is checked.
"""

import json
import math
import re
import uuid
from dataclasses import dataclass, field

from data_plane.agent_manifest import strict_json
from inference.schema_check import check_call, tool_schemas, tools_problem
from model_names import name_problem

CHAT = "chat"
COMPLETION = "completion"
CHAT_PATH = "/v1/chat/completions"
COMPLETION_PATH = "/v1/completions"
ROUTES = {CHAT_PATH: CHAT, COMPLETION_PATH: COMPLETION}

MAX_MESSAGES = 256
MAX_PARTS = 64  # text parts in one message
MAX_TOOLS = 64
MAX_CALLS = 16  # tool calls in one message of a request
MAX_TOOL_CALLS = 16  # tool calls in one reply
MAX_STOP = 4
MAX_SHORT = 256  # characters of a name, an id, a stop sequence or a user
MAX_DESCRIPTION = 4096
MAX_HELD = 2 * MAX_TOOL_CALLS  # tool calls held at once in a stream
MAX_TOOL_BYTES = 256 * 1024  # bytes of the arguments of the calls of one reply
MAX_FIELD = 256  # characters of an id, a model or a finish reason in a reply
SEED_LIMIT = 2**63

# The words of a 400 reply: fixed, naming no field and nothing of the request.
INVALID_MESSAGES = frozenset(
    {
        "invalid json",
        "unsupported field",
        "invalid field",
        "max_tokens over limit",
        "too many messages",
        "too many tools",
    }
)

CHAT_FIELDS = frozenset(
    {
        "model", "messages", "stream", "stream_options", "max_tokens",
        "max_completion_tokens", "temperature", "top_p", "seed", "stop",
        "presence_penalty", "frequency_penalty", "n", "tools", "tool_choice",
        "parallel_tool_calls", "response_format", "user",
    }
)  # fmt: skip
COMPLETION_FIELDS = frozenset(
    {
        "model", "prompt", "stream", "stream_options", "max_tokens", "temperature",
        "top_p", "seed", "stop", "presence_penalty", "frequency_penalty", "n", "user",
    }
)  # fmt: skip
ROLES = frozenset({"system", "developer", "user", "assistant", "tool"})
MESSAGE_FIELDS = frozenset({"role", "content", "name", "tool_calls", "tool_call_id"})
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)
_FINISH = re.compile(r"[a-z_]{1,32}", re.ASCII)
_PRINTABLE = re.compile(r"[\x20-\x7e]{1,256}", re.ASCII)


class Invalid(Exception):
    """A request the gateway does not take. `message` is one of
    INVALID_MESSAGES."""

    def __init__(self, message: str):
        if message not in INVALID_MESSAGES:
            raise ValueError("not a message of the table")
        self.message = message


class Malformed(Exception):
    """A reply of an engine that is not in the form the gateway reads.
    `reason` is one of MALFORMED_REASONS and holds nothing of the reply."""

    def __init__(self, reason: str):
        self.reason = reason


MALFORMED_REASONS = frozenset(
    {"oversized", "utf8", "field", "json", "shape", "unfinished"}
)


@dataclass(frozen=True)
class Parsed:
    """A request taken: what kind it is, the model, whether it streams,
    whether the caller asked for the usage in the stream, the output tokens
    asked for, the tool names and schemas it declared, the body to send to
    the engine and the number of messages in it (1 for a completion)."""

    kind: str
    model: str
    stream: bool
    want_usage: bool
    max_tokens: int
    declared: dict = field(default_factory=dict)
    body: bytes = b""
    messages: int = 1


def _number(value, low: float, high: float) -> bool:
    return (
        type(value) in (int, float)
        and not (isinstance(value, float) and not math.isfinite(value))
        and low <= value <= high
    )


def _whole(value, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _text(value, limit: int = MAX_SHORT) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit


def _stop(value):
    """The stop sequences as the engine takes them, or None."""
    if _text(value):
        return value
    if (
        type(value) is list
        and 1 <= len(value) <= MAX_STOP
        and all(_text(item) for item in value)
    ):
        return list(value)
    return None


def _content(value):
    """A message's content as the engine takes it: text, or the text of a list
    of text parts. None when it is neither."""
    if isinstance(value, str):
        return value
    if type(value) is list and 1 <= len(value) <= MAX_PARTS:
        parts = []
        for part in value:
            if (
                type(part) is dict
                and set(part) == {"type", "text"}
                and part["type"] == "text"
                and isinstance(part["text"], str)
            ):
                parts.append({"type": "text", "text": part["text"]})
            else:
                return None
        return parts
    return None


def _request_call(call):
    """A tool call of an assistant message in a request, rebuilt, or None."""
    if type(call) is not dict or set(call) != {"id", "type", "function"}:
        return None
    fn = call["function"]
    if (
        not isinstance(call["id"], str)
        or not _ID.fullmatch(call["id"])
        or call["type"] != "function"
        or type(fn) is not dict
        or set(fn) != {"name", "arguments"}
        or not _text(fn["name"])
        or not isinstance(fn["arguments"], str)
    ):
        return None
    return {
        "id": call["id"],
        "type": "function",
        "function": {"name": fn["name"], "arguments": fn["arguments"]},
    }


def _message(message):
    """A message of a request, rebuilt from the fields taken, or None."""
    if type(message) is not dict or not set(message) <= MESSAGE_FIELDS:
        return None
    role = message.get("role")
    if role not in ROLES:
        return None
    calls = message.get("tool_calls")
    built = {"role": role}
    if calls is not None:
        if role != "assistant" or type(calls) is not list:
            return None
        if not 1 <= len(calls) <= MAX_CALLS:
            return None
        rebuilt = [_request_call(call) for call in calls]
        if None in rebuilt:
            return None
        built["tool_calls"] = rebuilt
    content = message.get("content")
    if content is None:
        # No content is taken only where the calls are the message.
        if calls is None:
            return None
        built["content"] = ""
    else:
        taken = _content(content)
        if taken is None:
            return None
        built["content"] = taken
    if "name" in message:
        name = message["name"]
        if not isinstance(name, str) or not _ID.fullmatch(name):
            return None
        built["name"] = name
    if role == "tool":
        given = message.get("tool_call_id")
        if not isinstance(given, str) or not _ID.fullmatch(given):
            return None
        built["tool_call_id"] = given
    elif "tool_call_id" in message:
        return None
    return built


def _tool(tool):
    """A declared tool, rebuilt, or None."""
    if type(tool) is not dict or set(tool) != {"type", "function"}:
        return None
    fn = tool["function"]
    if (
        tool["type"] != "function"
        or type(fn) is not dict
        or not set(fn) <= {"name", "description", "parameters"}
        or not isinstance(fn.get("name"), str)
        or not _ID.fullmatch(fn["name"])
    ):
        return None
    built = {"name": fn["name"]}
    if "description" in fn:
        if (
            not isinstance(fn["description"], str)
            or len(fn["description"]) > MAX_DESCRIPTION
        ):
            return None
        built["description"] = fn["description"]
    if "parameters" in fn:
        built["parameters"] = fn["parameters"]  # a schema is checked by _tools
    return {"type": "function", "function": built}


def _tools(value) -> tuple[list, dict]:
    """The declared tools of a request, rebuilt, and each name's schema.
    Invalid when a tool is not in the form, a name is given twice or a tool's
    parameters are not a schema the arguments check takes."""
    if type(value) is not list or not value:
        raise Invalid("invalid field")
    if len(value) > MAX_TOOLS:
        raise Invalid("too many tools")
    built = [_tool(tool) for tool in value]
    if None in built:
        raise Invalid("invalid field")
    # A name given twice has no schema in tool_schemas, which tools_problem
    # refuses, as it refuses parameters that are not a schema.
    schemas = tool_schemas(built)
    if tools_problem(schemas) is not None:
        raise Invalid("invalid field")
    return built, schemas


def _tool_choice(value, declared: dict):
    if value in ("none", "auto", "required"):
        return value
    if (
        type(value) is dict
        and set(value) == {"type", "function"}
        and value["type"] == "function"
        and type(value["function"]) is dict
        and set(value["function"]) == {"name"}
        and value["function"]["name"] in declared
    ):
        return {"type": "function", "function": {"name": value["function"]["name"]}}
    raise Invalid("invalid field")


def parse_request(kind: str, body: bytes, *, limit_for) -> Parsed:
    """The request in body, or Invalid. `limit_for(model)` gives the most
    output tokens the agent may ask for of that model, and may raise to
    refuse the model; it is asked once the model is read. A field the kind
    does not list is refused, not dropped."""
    try:
        data = strict_json(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Invalid("invalid json") from None
    if type(data) is not dict:
        raise Invalid("invalid json")
    chat = kind == CHAT
    if not set(data) <= (CHAT_FIELDS if chat else COMPLETION_FIELDS):
        raise Invalid("unsupported field")
    model = data.get("model")
    if name_problem(model) is not None:
        raise Invalid("invalid field")
    max_tokens = limit_for(model)
    out: dict = {"model": model}
    stream = data.get("stream", False)
    if type(stream) is not bool:
        raise Invalid("invalid field")
    want_usage = False
    if "stream_options" in data:
        options = data["stream_options"]
        if (
            not stream
            or type(options) is not dict
            or set(options) != {"include_usage"}
            or type(options["include_usage"]) is not bool
        ):
            raise Invalid("invalid field")
        want_usage = options["include_usage"]
    out["stream"] = stream
    if stream:
        # The engine reports its token counts in the last chunk when asked.
        out["stream_options"] = {"include_usage": True}
    asked = [
        data[key] for key in ("max_tokens", "max_completion_tokens") if key in data
    ]
    if (
        any(type(value) is not int or value < 1 for value in asked)
        or len(set(asked)) > 1
    ):
        raise Invalid("invalid field")
    if asked and asked[0] > max_tokens:
        raise Invalid("max_tokens over limit")
    out["max_tokens"] = asked[0] if asked else max_tokens
    if "temperature" in data:
        if not _number(data["temperature"], 0, 2):
            raise Invalid("invalid field")
        out["temperature"] = data["temperature"]
    if "top_p" in data:
        if not _number(data["top_p"], 0, 1):
            raise Invalid("invalid field")
        out["top_p"] = data["top_p"]
    for key in ("presence_penalty", "frequency_penalty"):
        if key in data:
            if not _number(data[key], -2, 2):
                raise Invalid("invalid field")
            out[key] = data[key]
    if "seed" in data:
        if not _whole(data["seed"], -SEED_LIMIT, SEED_LIMIT - 1):
            raise Invalid("invalid field")
        out["seed"] = data["seed"]
    if "n" in data and (type(data["n"]) is not int or data["n"] != 1):
        raise Invalid("invalid field")
    if "stop" in data:
        stop = _stop(data["stop"])
        if stop is None:
            raise Invalid("invalid field")
        out["stop"] = stop
    if "user" in data and not _text(data["user"]):
        raise Invalid("invalid field")
    declared: dict = {}
    count = 1
    if chat:
        messages = data.get("messages")
        if type(messages) is not list or not messages:
            raise Invalid("invalid field")
        if len(messages) > MAX_MESSAGES:
            raise Invalid("too many messages")
        built = [_message(message) for message in messages]
        if None in built:
            raise Invalid("invalid field")
        out["messages"] = built
        count = len(built)
        if "tools" in data:
            tools, declared = _tools(data["tools"])
            out["tools"] = tools
        if "tool_choice" in data:
            if "tools" not in data:
                raise Invalid("invalid field")
            out["tool_choice"] = _tool_choice(data["tool_choice"], declared)
        if "parallel_tool_calls" in data:
            if type(data["parallel_tool_calls"]) is not bool or "tools" not in data:
                raise Invalid("invalid field")
            out["parallel_tool_calls"] = data["parallel_tool_calls"]
        if "response_format" in data:
            fmt = data["response_format"]
            if (
                type(fmt) is not dict
                or set(fmt) != {"type"}
                or fmt["type"] not in ("text", "json_object")
            ):
                raise Invalid("invalid field")
            out["response_format"] = {"type": fmt["type"]}
    else:
        if not isinstance(data.get("prompt"), str):
            raise Invalid("invalid field")
        out["prompt"] = data["prompt"]
    sent = json.dumps(out, separators=(",", ":")).encode()
    return Parsed(
        kind, model, stream, want_usage, out["max_tokens"], declared, sent, count
    )


# -- a reply -------------------------------------------------------------------


def usage_of(data) -> tuple[int | None, int | None]:
    """The prompt and output tokens an engine reports in a reply or chunk (an
    object), each when it is a whole number of 0 or more."""
    usage = data.get("usage")
    if type(usage) is not dict:
        return None, None
    counts = [usage.get(key) for key in ("prompt_tokens", "completion_tokens")]
    prompt, output = (n if type(n) is int and 0 <= n < 2**53 else None for n in counts)
    return prompt, output


def _usage(prompt, output) -> dict | None:
    if prompt is None and output is None:
        return None
    given = {"prompt_tokens": prompt, "completion_tokens": output}
    if prompt is not None and output is not None:
        given["total_tokens"] = prompt + output
    return {key: value for key, value in given.items() if value is not None}


def _top(data: dict) -> dict:
    """The fields of a reply that name it, rebuilt, or Malformed. Each is
    optional; one that is there is checked."""
    out = {}
    for key, ok in (
        ("id", lambda v: isinstance(v, str) and _PRINTABLE.fullmatch(v)),
        ("object", lambda v: isinstance(v, str) and _PRINTABLE.fullmatch(v)),
        ("created", lambda v: _whole(v, 0, 2**53)),
        ("model", lambda v: isinstance(v, str) and _PRINTABLE.fullmatch(v)),
        (
            "system_fingerprint",
            lambda v: v is None or (isinstance(v, str) and _PRINTABLE.fullmatch(v)),
        ),
    ):
        if key in data:
            if not ok(data[key]):
                raise Malformed("field")
            out[key] = data[key]
    return out


def _first(choice: dict) -> None:
    """Malformed unless the choice is the first, the only one a request for
    one choice may get."""
    index = choice.get("index", 0)
    if type(index) is not int or index != 0:
        raise Malformed("field")


def _finish(value):
    if value is None:
        return None
    if isinstance(value, str) and _FINISH.fullmatch(value):
        return value
    raise Malformed("field")


def _reply_call(call):
    """A tool call in a reply as (index, id, name, arguments text), or
    Malformed when it is not in the form. `arguments` is None when the call
    gives none (a delta may give only some fields)."""
    if type(call) is not dict:
        raise Malformed("shape")
    fn = call.get("function")
    if type(fn) is not dict:
        raise Malformed("shape")
    ident = call.get("id")
    if ident is not None and not (
        isinstance(ident, str) and _PRINTABLE.fullmatch(ident)
    ):
        raise Malformed("field")
    if call.get("type") not in (None, "function"):
        raise Malformed("field")
    name = fn.get("name")
    if name is not None and not _text(name, MAX_FIELD):
        raise Malformed("field")
    args = fn.get("arguments")
    if isinstance(args, dict):
        # An engine that gives the arguments as an object, not as text.
        try:
            args = json.dumps(args, separators=(",", ":"))
        except (ValueError, RecursionError):
            raise Malformed("field") from None
    elif args is not None and not isinstance(args, str):
        raise Malformed("field")
    index = call.get("index")
    if index is not None and (type(index) is not int or index < 0):
        raise Malformed("field")
    return index, ident, name, args


@dataclass
class Removed:
    """A tool call that did not reach the caller: why (`not declared`,
    `not listed`, `arguments`, `too many`), the tool's name when it is one a
    manifest could list and else "-", and, for `arguments`, the reason word of
    the schema check."""

    reason: str
    tool: str
    check: str = "-"


class Tools:
    """The tool calls of one reply, checked. `declared` maps each tool the
    request declared to its schema and `listed` holds the tool names the
    agent's manifest lists."""

    def __init__(self, declared: dict, listed):
        self.declared, self.listed = declared, frozenset(listed)
        self.removed: list[Removed] = []
        self.kept = 0
        # The bytes of the text a reply carried: content, refusal, reasoning
        # and the arguments of its tool calls, as the engine sent them.
        self.text_bytes = 0

    def count(self, text) -> None:
        """Add the bytes of a piece of the engine's text to text_bytes."""
        if isinstance(text, str):
            self.text_bytes += len(text.encode("utf-8", "replace"))

    def check(self, ident, name, arguments):
        """The call as it may reach the caller, {"id", "type", "function"}, or
        None when it is removed and counted."""
        shown = name if isinstance(name, str) and name_problem(name) is None else "-"
        if self.kept >= MAX_TOOL_CALLS:
            self.removed.append(Removed("too many", shown))
            return None
        if not isinstance(name, str) or name not in self.declared:
            self.removed.append(Removed("not declared", shown))
            return None
        if name not in self.listed:
            self.removed.append(Removed("not listed", shown))
            return None
        fn = {"name": name}
        if arguments:
            fn["arguments"] = arguments
        refused, parsed = check_call({"function": fn}, self.declared)
        if refused is not None:
            self.removed.append(Removed("arguments", shown, refused.reason))
            return None
        self.kept += 1
        given = ident if isinstance(ident, str) and _ID.fullmatch(ident) else None
        return {
            "id": given or f"call_{uuid.uuid4().hex}",
            "type": "function",
            "function": {
                "name": name,
                "arguments": json.dumps(parsed, separators=(",", ":")),
            },
        }


def _message_reply(message, tools: Tools) -> dict:
    """The message of a reply, rebuilt: its text and the calls that may reach
    the caller."""
    if type(message) is not dict:
        raise Malformed("shape")
    if message.get("role", "assistant") != "assistant":
        raise Malformed("field")
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        raise Malformed("field")
    tools.count(content)
    out: dict = {"role": "assistant", "content": content}
    refusal = message.get("refusal")
    if refusal is not None:
        if not isinstance(refusal, str):
            raise Malformed("field")
        tools.count(refusal)
        out["refusal"] = refusal
    calls = message.get("tool_calls")
    if calls is not None:
        if type(calls) is not list:
            raise Malformed("shape")
        taken = []
        for call in calls:
            _index, ident, name, args = _reply_call(call)
            tools.count(args)
            checked = tools.check(ident, name, args)
            if checked is not None:
                taken.append(checked)
        if taken:
            out["tool_calls"] = taken
    return out


def read_reply(kind: str, body: bytes, tools: Tools):
    """The reply to a request that does not stream, rebuilt from the fields
    the gateway knows, with its token counts: (reply as bytes, prompt tokens,
    output tokens). Malformed for anything else. Tool calls that may not
    reach the caller are removed, and noted in tools."""
    try:
        data = strict_json(body.decode("utf-8"))
    except UnicodeDecodeError:
        raise Malformed("utf8") from None
    except (ValueError, RecursionError):
        raise Malformed("json") from None
    if type(data) is not dict:
        raise Malformed("shape")
    out = _top(data)
    choices = data.get("choices")
    if type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict:
        raise Malformed("shape")
    choice = choices[0]
    _first(choice)
    built: dict = {"index": 0}
    if kind == CHAT:
        built["message"] = _message_reply(choice.get("message"), tools)
    else:
        text = choice.get("text")
        if not isinstance(text, str):
            raise Malformed("field")
        tools.count(text)
        built["text"] = text
    reason = _finish(choice.get("finish_reason"))
    if reason is None:
        raise Malformed("field")
    if kind == CHAT and reason == "tool_calls" and "tool_calls" not in built["message"]:
        reason = "stop"
    built["finish_reason"] = reason
    out["choices"] = [built]
    prompt, output = usage_of(data)
    usage = _usage(prompt, output)
    if usage:
        out["usage"] = usage
    return json.dumps(out, separators=(",", ":")).encode(), prompt, output


# -- a stream ------------------------------------------------------------------

DONE = object()


class SseParser:
    """The data lines of a server-sent event stream, read from bytes as they
    arrive. A line over `limit` bytes, a data line that is not UTF-8 and a
    field other than `data` (a comment line, which begins with a colon, is
    ignored) are Malformed; the payloads are given as text."""

    def __init__(self, limit: int):
        self.limit = limit
        self._buffer = bytearray()

    def _line(self, line: bytes):
        if line.endswith(b"\r"):
            line = line[:-1]
        if not line or line.startswith(b":"):
            return None
        if not line.startswith(b"data:"):
            raise Malformed("field")
        payload = line[5:]
        if payload.startswith(b" "):
            payload = payload[1:]
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError:
            raise Malformed("utf8") from None

    def feed(self, data: bytes) -> list[str]:
        """The payloads of the lines that `data` completes."""
        self._buffer += data
        found = []
        while (end := self._buffer.find(b"\n")) >= 0:
            if end > self.limit:
                raise Malformed("oversized")
            line = bytes(self._buffer[:end])
            del self._buffer[: end + 1]
            payload = self._line(line)
            if payload is not None:
                found.append(payload)
        if len(self._buffer) > self.limit:
            raise Malformed("oversized")
        return found

    def finish(self) -> list[str]:
        """The payload of a last line that had no newline, if it is data."""
        line, self._buffer = bytes(self._buffer), bytearray()
        payload = self._line(line)
        return [] if payload is None else [payload]


def read_chunk(payload: str):
    """The object in one data payload: DONE for `[DONE]`, else a dict, or
    Malformed."""
    if payload == "[DONE]":
        return DONE
    try:
        data = strict_json(payload.encode("utf-8"))
    except (ValueError, RecursionError):
        raise Malformed("json") from None
    if type(data) is not dict:
        raise Malformed("shape")
    return data


class StreamFilter:
    """A reply that streams, one chunk at a time. `feed(chunk)` gives the
    chunks that may be relayed, rebuilt from the fields the gateway knows. A
    tool call's deltas are held, whole call by whole call, until the choice
    finishes, and then each call that passes the check is given as one
    chunk. `done()` is True once the choice finished."""

    def __init__(self, kind: str, tools: Tools, want_usage: bool):
        self.kind, self.tools, self.want_usage = kind, tools, want_usage
        self.finished = False
        self.prompt: int | None = None
        self.output: int | None = None
        self._calls: dict[int, dict] = {}
        self._bytes = 0

    def _hold(self, call) -> None:
        index, ident, name, args = _reply_call(call)
        if index is None:
            index = 0
        if index >= MAX_HELD:
            raise Malformed("shape")
        held = self._calls.setdefault(index, {"id": None, "name": None, "args": []})
        if ident is not None and held["id"] is None:
            held["id"] = ident
        if name is not None:
            if held["name"] not in (None, name):
                raise Malformed("field")
            held["name"] = name
        if args:
            self.tools.count(args)
            self._bytes += len(args)
            if self._bytes > MAX_TOOL_BYTES:
                raise Malformed("oversized")
            held["args"].append(args)

    def _release(self) -> list:
        """The calls held, checked, as tool_calls entries of one delta."""
        calls = []
        for _index, held in sorted(self._calls.items()):
            checked = self.tools.check(held["id"], held["name"], "".join(held["args"]))
            if checked is not None:
                calls.append({"index": len(calls), **checked})
        self._calls = {}
        return calls

    def _delta(self, delta) -> dict:
        if type(delta) is not dict:
            raise Malformed("shape")
        out = {}
        if "role" in delta:
            if delta["role"] != "assistant":
                raise Malformed("field")
            out["role"] = "assistant"
        for key in ("content", "refusal", "reasoning", "reasoning_content"):
            value = delta.get(key)
            if value is None:
                continue
            if not isinstance(value, str):
                raise Malformed("field")
            self.tools.count(value)
            out[key] = value
        calls = delta.get("tool_calls")
        if calls is not None:
            if type(calls) is not list:
                raise Malformed("shape")
            for call in calls:
                self._hold(call)
        return out

    def feed(self, data: dict) -> list[dict]:
        """The chunks to relay for one chunk of the engine's, or Malformed."""
        top = _top(data)
        prompt, output = usage_of(data)
        if prompt is not None or output is not None:
            self.prompt, self.output = prompt, output
        usage = _usage(prompt, output) if self.want_usage else None
        choices = data.get("choices")
        if type(choices) is not list or len(choices) > 1:
            raise Malformed("shape")
        if not choices:
            if usage is None:
                return []
            return [{**top, "choices": [], "usage": usage}]
        if self.finished:
            raise Malformed("shape")
        choice = choices[0]
        if type(choice) is not dict:
            raise Malformed("shape")
        _first(choice)
        reason = _finish(choice.get("finish_reason"))
        out: list[dict] = []
        built: dict = {"index": 0}
        if self.kind == CHAT:
            built["delta"] = self._delta(choice.get("delta"))
        else:
            text = choice.get("text")
            if not isinstance(text, str):
                raise Malformed("field")
            self.tools.count(text)
            built["text"] = text
        calls: list = []
        if reason is not None:
            self.finished = True
            calls = self._release()
            if reason == "tool_calls" and not calls:
                reason = "stop"
        if calls:
            out.append(
                {**top, "choices": [{"index": 0, "delta": {"tool_calls": calls},
                                     "finish_reason": None}]}
            )  # fmt: skip
        # A chunk that held only parts of tool calls says nothing yet.
        if self.kind != CHAT or built["delta"] or reason is not None:
            built["finish_reason"] = reason
            chunk = {**top, "choices": [built]}
            if usage is not None:
                chunk["usage"] = usage
            out.append(chunk)
        return out


def sse_event(chunk) -> bytes:
    """One server-sent event: a chunk of the reply, or `[DONE]` for DONE."""
    text = "[DONE]" if chunk is DONE else json.dumps(chunk, separators=(",", ":"))
    return f"data: {text}\n\n".encode()


def error_event(message: str) -> bytes:
    """The event that ends a stream that failed: fixed words, as an error body."""
    body = {"error": {"message": message, "type": "gateway_error"}}
    return sse_event(body)
