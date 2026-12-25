"""The JSON Schema subset for tool arguments (core/kernel/inference/schema_check.py)
and its hook in the tool loop (docs/AGENT_RUNTIME.md, "Checked arguments")."""

import ast
import json
import math
import re
from pathlib import Path

import pytest
import requests
from cryptography.fernet import Fernet

from core.kernel import inference
from core.kernel.inference import InferenceEngine, OllamaInterface
from core.kernel.inference import schema_check as sc
from core.kernel.inference.schema_check import Refusal, check

# -- each keyword, accepted and refused ------------------------------------------------

OBJ = {"type": "object", "properties": {"n": {"type": "integer"}}}

KEYWORD_CASES = [
    # (schema, a value that fits, a value that does not, the refusal)
    ({"type": "object"}, {}, [], Refusal("type", "")),
    ({"type": "array"}, [], {}, Refusal("type", "")),
    ({"type": "string"}, "x", 1, Refusal("type", "")),
    ({"type": "integer"}, 3, 3.5, Refusal("type", "")),
    ({"type": "number"}, 3.5, "3.5", Refusal("type", "")),
    ({"type": "number"}, 3, None, Refusal("type", "")),
    ({"type": "boolean"}, False, 0, Refusal("type", "")),
    ({"type": "null"}, None, False, Refusal("type", "")),
    ({"type": ["string", "null"]}, None, 0, Refusal("type", "")),
    (OBJ, {"n": 1}, {"n": "1"}, Refusal("type", "/n")),
    (
        {**OBJ, "required": ["n"]},
        {"n": 1},
        {},
        Refusal("required", "/n"),
    ),
    (OBJ, {"n": 1}, {"n": 1, "m": 2}, Refusal("additionalProperties", "")),
    ({**OBJ, "additionalProperties": True}, {"n": 1, "m": 2}, {"n": "x"},
     Refusal("type", "/n")),
    ({**OBJ, "additionalProperties": False}, {}, {"m": 2},
     Refusal("additionalProperties", "")),
    ({"type": "string", "enum": ["a", "b"]}, "b", "c", Refusal("enum", "")),
    ({"type": "integer", "enum": [1, 2]}, 1, 3, Refusal("enum", "")),
    ({"type": "number", "enum": [1]}, 1.0, 1.5, Refusal("enum", "")),
    ({"type": ["integer", "boolean"], "enum": [1]}, 1, True, Refusal("enum", "")),
    ({"type": ["integer", "boolean"], "enum": [True]}, True, 1, Refusal("enum", "")),
    ({"type": "null", "enum": [None]}, None, "null", Refusal("type", "")),
    ({"type": "integer", "minimum": 2}, 2, 1, Refusal("minimum", "")),
    ({"type": "number", "minimum": 0.5}, 0.5, 0.25, Refusal("minimum", "")),
    ({"type": "integer", "maximum": 2}, 2, 3, Refusal("maximum", "")),
    ({"type": "number", "maximum": -1}, -1.0, -0.5, Refusal("maximum", "")),
    ({"type": "string", "minLength": 2}, "ab", "a", Refusal("minLength", "")),
    ({"type": "string", "maxLength": 2}, "ab", "abc", Refusal("maxLength", "")),
    ({"type": "array", "minItems": 1}, [0], [], Refusal("minItems", "")),
    ({"type": "array", "maxItems": 1}, [0], [0, 1], Refusal("maxItems", "")),
    ({"type": "array", "items": {"type": "integer"}}, [1, 2], [1, "2"],
     Refusal("type", "")),
    (
        {"type": "object", "properties": {"tags": {"type": "array", "items": {
            "type": "object", "properties": {"k": {"type": "string"}},
            "required": ["k"]}}}},
        {"tags": [{"k": "a"}]},
        {"tags": [{"k": "a"}, {}]},
        Refusal("required", "/tags/k"),
    ),
    (
        {"type": "object", "properties": {"a": {"type": "object", "properties": {
            "b": {"type": "string", "maxLength": 1}}}}, "description": "d",
         "title": "t"},
        {"a": {"b": "x"}},
        {"a": {"b": "xy"}},
        Refusal("maxLength", "/a/b"),
    ),
]  # fmt: skip


@pytest.mark.parametrize(("schema", "good", "bad", "refusal"), KEYWORD_CASES)
def test_each_keyword_accepts_and_refuses(schema, good, bad, refusal):
    assert sc.schema_problem(schema) is None
    assert check(schema, good) is None
    assert check(schema, bad) == refusal


def test_bool_is_not_an_integer_or_a_number_and_a_float_is_not_an_integer():
    for kind in ("integer", "number"):
        assert check({"type": kind}, True) == Refusal("type", "")
        assert check({"type": kind}, False) == Refusal("type", "")
    assert check({"type": "integer"}, 1.0) == Refusal("type", "")
    assert check({"type": "number"}, 1) is None


def test_a_bound_compares_with_large_integers_and_floats():
    assert check({"type": "integer", "maximum": 1.5}, 10**4000) == Refusal(
        "maximum", ""
    )
    assert check({"type": "integer", "minimum": -1.5}, -(10**4000)) == Refusal(
        "minimum", ""
    )
    assert check({"type": "integer", "minimum": 1, "maximum": 1}, 1) is None


def test_lengths_count_characters():
    assert check({"type": "string", "maxLength": 1}, "é") is None
    assert check({"type": "string", "minLength": 0, "maxLength": 0}, "") is None


def test_the_reasons_are_the_ones_listed():
    reasons = {refusal.reason for *_, refusal in KEYWORD_CASES}
    assert reasons <= sc.REASONS
    assert sc.KEYWORDS == {
        "type", "properties", "required", "additionalProperties", "enum",
        "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems",
        "items",
    }  # fmt: skip


# -- schemas that are refused ------------------------------------------------------------

S = {"type": "string"}
BAD_SCHEMAS = [
    # A keyword outside the subset is refused, never ignored.
    {"type": "string", "pattern": "^a"},
    {"type": "object", "$ref": "#/x"},
    {"type": "string", "const": "a"},
    {"type": "string", "format": "email"},
    {"type": "string", "default": "a"},
    {"type": "object", "oneOf": []},
    {"type": "object", "anyOf": []},
    {"type": "object", "allOf": []},
    {"type": "object", "not": {}},
    {"type": "object", "patternProperties": {}},
    {"type": "object", "$defs": {}},
    {"type": "array", "additionalItems": False},
    {"type": "array", "uniqueItems": True},
    {"type": "object", "properties": {"a": {"type": "string", "pattern": "x"}}},
    {"type": "array", "items": {"type": "string", "format": "uri"}},
    # A keyword for a type the schema does not declare.
    {"type": "string", "minimum": 1},
    {"type": "integer", "maxLength": 1},
    {"type": "string", "items": S},
    {"type": "array", "properties": {}},
    {"type": "number", "required": []},
    {"type": "null", "additionalProperties": True},
    {"type": "object", "minItems": 1},
    {"type": "string", "maxItems": 1},
    {"type": "integer", "minLength": 1},
    # A type that is missing, unknown, repeated or of the wrong kind.
    {},
    {"properties": {}},
    {"type": "str"},
    {"type": "any"},
    {"type": []},
    {"type": ["string", "string"]},
    {"type": ["string", "str"]},
    {"type": ["string", ["null"]]},
    {"type": [{"a": 1}]},
    {"type": 1},
    {"type": None},
    # Keyword values of the wrong kind.
    {"type": "object", "properties": []},
    {"type": "object", "properties": {"a": "string"}},
    {"type": "object", "properties": {"a": {}}},
    {"type": "object", "required": "a", "properties": {"a": S}},
    {"type": "object", "required": ["a"]},
    {"type": "object", "required": ["a", "a"], "properties": {"a": S}},
    {"type": "object", "required": [1], "properties": {"a": S}},
    {"type": "object", "additionalProperties": {"type": "string"}},
    {"type": "object", "additionalProperties": 0},
    {"type": "array", "items": [S]},
    {"type": "array", "items": True},
    {"type": "string", "enum": []},
    {"type": "string", "enum": "a"},
    {"type": "string", "enum": [["a"]]},
    {"type": "string", "enum": [{"a": 1}]},
    {"type": "number", "enum": [math.nan]},
    {"type": "string", "enum": ["x" * (sc.ANNOTATION_MAX + 1)]},
    {"type": "string", "enum": list(map(str, range(sc.MAX_NAMES + 1)))},
    {"type": "integer", "minimum": True},
    {"type": "integer", "minimum": "1"},
    {"type": "integer", "minimum": math.nan},
    {"type": "integer", "maximum": math.inf},
    {"type": "integer", "maximum": None},
    {"type": "string", "minLength": -1},
    {"type": "string", "minLength": 1.0},
    {"type": "string", "maxLength": True},
    {"type": "string", "maxLength": sc.MAX_TEXT + 1},
    {"type": "array", "minItems": "1"},
    {"type": "array", "maxItems": -1},
    {"type": "string", "description": 1},
    {"type": "string", "title": "x" * (sc.ANNOTATION_MAX + 1)},
    # Property names a JSON pointer could not carry plainly, or too long.
    {"type": "object", "properties": {"a/b": S}},
    {"type": "object", "properties": {"a~b": S}},
    {"type": "object", "properties": {"": S}},
    {"type": "object", "properties": {"a\nb": S}},
    {"type": "object", "properties": {"-a": S}},
    {"type": "object", "properties": {"a" * 65: S}},
    {"type": "object", "properties": {f"p{i}": S for i in range(sc.MAX_NAMES + 1)}},
    # Not a plain dict.
    None,
    True,
    [],
    "object",
    {1: "object"},
]


@pytest.mark.parametrize("schema", BAD_SCHEMAS)
def test_a_schema_outside_the_subset_is_refused(schema):
    refused = sc.schema_problem(schema)
    assert refused is not None and refused.reason == "schema"
    assert check(schema, "x").reason == "schema"
    assert check(schema, {}).reason == "schema"


def test_a_schema_refusal_names_where_in_the_schema():
    schema = {"type": "object", "properties": {"a": {"type": "object", "properties": {
        "b": {"type": "string", "pattern": "x"}}}}}  # fmt: skip
    assert sc.schema_problem(schema) == Refusal("schema", "/a/b")


def test_the_longest_property_name_is_taken():
    assert sc.schema_problem({"type": "object", "properties": {"a" * 64: S}}) is None
    assert sc.schema_problem({"type": "object", "properties": {"0a_.-": S}}) is None


def test_a_dict_subclass_is_not_a_schema_or_a_value():
    class Hostile(dict):
        def get(self, *args):
            raise AssertionError("never read")

        def items(self):
            raise AssertionError("never read")

    assert check(Hostile(type="object"), {}).reason == "schema"
    assert check({"type": "object"}, Hostile()) == Refusal("type", "")


def _nested(depth, inner=None, make=lambda x: [x]):
    value = inner
    for _ in range(depth):
        value = make(value)
    return value


class Key:
    """A key that hashes as description and raises when compared."""

    def __hash__(self):
        return hash("description")

    def __eq__(self, other):
        raise AssertionError("compared")


def test_a_hostile_key_or_type_name_is_refused_without_being_compared():
    schema = {"type": "string"}
    schema[Key()] = "x"
    assert check(schema, "x") == Refusal("schema", "")
    assert check({"type": ["string", Key()]}, "x") == Refusal("schema", "")
    value = {"a": 1}
    value[Key()] = 1
    assert check(ANY, value) == Refusal("type", "")


def test_the_caps_are_the_ones_the_page_states():
    doc = " ".join(
        (Path(__file__).resolve().parent.parent / "docs" / "AGENT_RUNTIME.md")
        .read_text()
        .split()
    )
    assert (sc.MAX_DEPTH, sc.MAX_NODES, sc.MAX_TEXT) == (32, 10_000, 1_000_000)
    assert "nested more than 32 deep (`depth`), of more than 10,000 values" in doc
    assert "more than 1,000,000 characters of strings and keys (`size`)" in doc
    assert (sc.SCHEMA_MAX_DEPTH, sc.SCHEMA_MAX_NODES) == (16, 1000)
    assert "A schema nested more than 16 deep, or of more than 1,000 schemas" in doc
    assert sc.MAX_NAMES == 256 and "at most 256 names of 1 to 64 letters" in doc
    assert "| `enum` | 1 to 256 strings" in doc
    assert sc.ANNOTATION_MAX == 4096 and "at most 4,096 characters" in doc
    assert "The model has 2 repairs" in doc and inference.MAX_REPAIRS == 2
    assert sc.REASONS == set(re.findall(r"`(\w+)`", doc.split(
        "The reason is one fixed word:", 1)[1].split(".", 1)[0]))  # fmt: skip
    audit = " ".join(
        (Path(__file__).resolve().parent.parent / "docs" / "AUDIT_LOG.md")
        .read_text()
        .split()
    )
    entries = audit.split("## Tool call entries", 1)[1].split("## Kernel entries")[0]
    assert sc.REASONS == set(re.findall(r"`(\w+)`", entries.split(
        "`reason` is one fixed word:", 1)[1].split("(", 1)[0]))  # fmt: skip
    assert sc.BUDGET == "budget" and "reason `budget`" in doc


def test_a_schema_nested_too_deep_or_too_large_is_refused():
    deep = _nested(
        sc.SCHEMA_MAX_DEPTH + 1, {"type": "string"},
        lambda x: {"type": "array", "items": x},
    )  # fmt: skip
    assert sc.schema_problem(deep) == Refusal("schema", "")
    fits = _nested(
        sc.SCHEMA_MAX_DEPTH, {"type": "string"}, lambda x: {"type": "array", "items": x}
    )
    assert sc.schema_problem(fits) is None
    nested = _nested(
        sc.SCHEMA_MAX_DEPTH + 1, S, lambda x: {"type": "object", "properties": {"a": x}}
    )
    assert sc.schema_problem(nested) == Refusal(
        "schema", "/a" * (sc.SCHEMA_MAX_DEPTH + 1)
    )
    assert (
        sc.schema_problem(
            _nested(100_000, S, lambda x: {"type": "object", "properties": {"a": x}})
        ).reason
        == "schema"
    )
    # Very deep: refused at the cap, not by the interpreter's recursion limit.
    assert sc.schema_problem(
        _nested(100_000, {"type": "string"}, lambda x: {"type": "array", "items": x})
    ) == Refusal("schema", "")
    assert sc.SCHEMA_MAX_NODES == 1000

    def wide(leaves):
        # 1 + 4 + 4 * leaves schemas, each object within MAX_NAMES properties.
        return {"type": "object", "properties": {
            f"p{i}": {"type": "object", "properties": {
                f"q{j}": S for j in range(leaves)}} for i in range(4)}}  # fmt: skip

    assert sc.schema_problem(wide(248)) is None  # 997 schemas
    assert sc.schema_problem(wide(249)).reason == "schema"  # 1001


def test_a_schema_cycle_is_refused_at_the_depth_cap():
    loop = {"type": "array"}
    loop["items"] = loop
    assert sc.schema_problem(loop) == Refusal("schema", "")


# -- hostile values ----------------------------------------------------------------------

ANY = {"type": "object", "additionalProperties": True}


class Weird:
    pass


class Text(str):
    pass


class Number(int):
    pass


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ({"a": math.nan}, "finite"),
        ({"a": [1, [math.inf]]}, "finite"),
        ({"a": -math.inf}, "finite"),
        ({"a": (1, 2)}, "type"),
        ({"a": {1, 2}}, "type"),
        ({"a": b"x"}, "type"),
        ({"a": Weird()}, "type"),
        ({"a": Text("x")}, "type"),
        ({"a": Number(1)}, "type"),
        ({1: "a"}, "type"),
        ({"a": {None: 1}}, "type"),
        ({"a": [0] * sc.MAX_NODES}, "size"),
        ({f"k{i}": 0 for i in range(sc.MAX_NODES)}, "size"),
        ({"a": "x" * (sc.MAX_TEXT + 1)}, "size"),
        ({"x" * (sc.MAX_TEXT + 1): 0}, "size"),
        ({"a": ["x" * (sc.MAX_TEXT // 2)] * 3}, "size"),
        ({"a": _nested(sc.MAX_DEPTH)}, "depth"),
        ({"a": _nested(100_000)}, "depth"),
        ({"a": _nested(100_000, None, lambda x: {"k": x})}, "depth"),
    ],
    ids=lambda v: v if isinstance(v, str) else type(v).__name__,
)
def test_a_hostile_value_gives_a_fixed_refusal(value, reason):
    assert check(ANY, value) == Refusal(reason, "")


def test_a_value_within_the_caps_passes():
    assert check(ANY, {"a": _nested(sc.MAX_DEPTH - 1)}) is None
    assert check(ANY, {"a": [0] * (sc.MAX_NODES - 2)}) is None
    assert check(ANY, {"a": "x" * (sc.MAX_TEXT - 1)}) is None
    assert check(ANY, {"a": [None, True, 1, 1.5, "s", {"b": []}]}) is None


def test_a_cyclic_value_is_refused_at_a_cap():
    loop = []
    loop.append(loop)
    assert check(ANY, {"a": loop}) == Refusal("depth", "")


def test_a_hostile_schema_or_value_never_raises():
    schemas = BAD_SCHEMAS + [case[0] for case in KEYWORD_CASES] + [ANY]
    values = [None, True, 0, 1.5, "s", [], {}, {"n": [1]}, {"tags": [{}]},
              {"a": {"b": math.nan}}, [math.inf], Weird(), {"a": Weird()}]  # fmt: skip
    for schema in schemas:
        for value in values:
            result = check(schema, value)
            assert result is None or (
                type(result) is Refusal and result.reason in sc.REASONS
            )


# -- paths are built from the schema, never from the value -------------------------------

SECRET = "hunter2-SECRET-VALUE"


def _segments(schema) -> set:
    names, stack = set(), [schema]
    while stack:
        s = stack.pop()
        for name, sub in s.get("properties", {}).items():
            names.add(name)
            stack.append(sub)
        if "items" in s:
            stack.append(s["items"])
    return names


@pytest.mark.parametrize(
    "value",
    [
        {"city": "x", SECRET: 1},
        {"city": SECRET * 2},
        {"city": "x", "tags": [SECRET, 1]},
        {"city": "x", "tags": ["a"] * 5 + [{SECRET: 1}]},
        {SECRET: {"city": 1}},
        {"city": "x", "unit": SECRET},
        {"city": "x", "nested": {SECRET: 1}},
    ],
)
def test_a_path_holds_only_schema_names(value):
    schema = WEATHER["function"]["parameters"]
    refused = check(schema, value)
    assert refused is not None
    assert SECRET not in repr(refused)
    assert all(seg in _segments(schema) for seg in refused.path.split("/")[1:])
    assert not re.search(r"\d", refused.path)  # no position in an array


def test_an_extra_key_is_refused_at_its_object_and_not_named():
    schema = {"type": "object", "properties": {"a": OBJ}}
    assert check(schema, {"a": {"n": 1, SECRET: 2}}) == Refusal(
        "additionalProperties", "/a"
    )


# -- tool declarations and calls ---------------------------------------------------------

WEATHER = {
    "type": "function",
    "function": {
        "name": "get_weather",
        "description": "The weather in a city.",
        "parameters": {
            "type": "object",
            "properties": {
                "city": {"type": "string", "minLength": 1, "maxLength": 32,
                         "description": "The city."},
                "days": {"type": "integer", "minimum": 1, "maximum": 7},
                "unit": {"type": "string", "enum": ["c", "f"]},
                "tags": {"type": "array", "items": {"type": "string"},
                         "maxItems": 4},
                "nested": {"type": "object", "properties": {
                    "deep": {"type": "boolean"}}},
            },
            "required": ["city"],
        },
    },
}  # fmt: skip
TOOLS = [WEATHER]


def _fn(name, args):
    return {"function": {"name": name, "arguments": args}}


def _refusal(call, schemas):
    refused, arguments = sc.check_call(call, schemas)
    assert (refused is None) != (arguments is None)
    return refused


def test_a_call_to_a_declared_tool_with_fitting_arguments_passes():
    schemas = sc.tool_schemas(TOOLS)
    assert sc.check_call(_fn("get_weather", {"city": "Oslo"}), schemas) == (
        None, {"city": "Oslo"}
    )  # fmt: skip
    # Text is read once, and the object read is the one returned.
    assert sc.check_call(_fn("get_weather", '{"city": "Oslo"}'), schemas) == (
        None, {"city": "Oslo"}
    )  # fmt: skip


@pytest.mark.parametrize(
    ("call", "refusal"),
    [
        (_fn("get_weathr", {"city": "Oslo"}), Refusal("undeclared", "")),
        ({"function": {"name": ["get_weather"]}}, Refusal("undeclared", "")),
        ({"function": "get_weather"}, Refusal("undeclared", "")),
        ("get_weather", Refusal("undeclared", "")),
        (_fn("get_weather", {}), Refusal("required", "/city")),
        (_fn("get_weather", {"city": "Oslo", "x": 1}),
         Refusal("additionalProperties", "")),
        (_fn("get_weather", {"city": 5}), Refusal("type", "/city")),
        (_fn("get_weather", {"city": ""}), Refusal("minLength", "/city")),
        (_fn("get_weather", {"city": "O", "days": 8}), Refusal("maximum", "/days")),
        (_fn("get_weather", {"city": "O", "days": 0}), Refusal("minimum", "/days")),
        (_fn("get_weather", {"city": "O", "days": True}), Refusal("type", "/days")),
        (_fn("get_weather", {"city": "O", "unit": "k"}), Refusal("enum", "/unit")),
        (_fn("get_weather", {"city": "O", "tags": ["a"] * 5}),
         Refusal("maxItems", "/tags")),
        (_fn("get_weather", '{"city": "O", "days": NaN}'), Refusal("finite", "")),
        (_fn("get_weather", '{"city": '), Refusal("type", "")),
        (_fn("get_weather", "[" * 100_000), Refusal("type", "")),
        (_fn("get_weather", "1" * 5000), Refusal("type", "")),
        (_fn("get_weather", '"Oslo"'), Refusal("type", "")),
        (_fn("get_weather", '{"city": "Oslo", "city": "x"}'),
         Refusal("duplicate_key", "")),
        (_fn("get_weather", '{"city": "O", "nested": {"deep": true, "deep": 1}}'),
         Refusal("duplicate_key", "")),
        (_fn("get_weather", '{"city": "O", "tags": [{"a": 1, "a": 2}]}'),
         Refusal("duplicate_key", "")),
        ({"function": {"name": "get_weather"}}, Refusal("required", "/city")),
    ],
)  # fmt: skip
def test_a_call_that_does_not_fit_is_refused(call, refusal):
    assert _refusal(call, sc.tool_schemas(TOOLS)) == refusal


def test_a_tool_with_no_parameters_takes_no_arguments():
    schemas = sc.tool_schemas([{"name": "now"}])
    assert schemas == {"now": sc.NO_ARGUMENTS}
    assert sc.tools_problem(schemas) is None
    assert sc.check_call(_fn("now", {}), schemas) == (None, {})
    assert sc.check_call({"function": {"name": "now"}}, schemas) == (None, {})
    assert _refusal(_fn("now", {"a": 1}), schemas) == Refusal(
        "additionalProperties", ""
    )


BAD_PARAMETERS = [
    {"type": "string"}, {"type": ["object", "null"]}, None, [], "object",
    {"type": "object", "pattern": "x"}, {"type": "object", "default": {}},
    {"type": "object", "properties": {"a": {"type": "string", "format": "uri"}}},
    {"type": "object", "anyOf": []},
]  # fmt: skip


@pytest.mark.parametrize("parameters", BAD_PARAMETERS)
def test_parameters_that_are_not_an_object_schema_refuse_every_call(parameters):
    schemas = sc.tool_schemas([{"name": "t", "parameters": parameters}])
    assert _refusal(_fn("t", {}), schemas).reason == "schema"
    name, refused = sc.tools_problem(schemas)
    assert name == "t" and refused.reason == "schema"


def test_a_tool_declared_twice_refuses_every_call():
    schemas = sc.tool_schemas([WEATHER, WEATHER, "junk", {"function": 1}, {"x": 1}])
    assert schemas == {"get_weather": None}
    assert _refusal(_fn("get_weather", {"city": "O"}), schemas) == Refusal("schema", "")
    assert sc.tools_problem(schemas) == ("get_weather", Refusal("schema", ""))
    assert sc.tool_schemas(None) == {}
    assert sc.tools_problem(sc.tool_schemas(TOOLS + [{"name": "now"}])) is None


def test_check_reads_nothing_outside_the_standard_library():
    tree = ast.parse(Path(sc.__file__).read_text())
    imports = {
        a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
    }
    imports |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imports == {"json", "math", "re", "typing"}


# -- the hook in the tool loop -----------------------------------------------------------


class Response:
    status_code = 200

    def __init__(self, body):
        self._body = body
        self.text = "" if isinstance(body, Exception) else json.dumps(body)

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


@pytest.fixture
def loop(monkeypatch, tmp_path):
    """Ollama on loopback answering /api/chat with the replies a test sets;
    every request body is kept, and the dispatcher records what it runs."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    state = {"replies": [], "bodies": [], "ran": [], "dispatches": 0, "extra": []}

    def get(url, **kwargs):
        if url.endswith("/api/tags"):
            return Response({"models": []})
        raise requests.ConnectionError("nothing there")

    def post(url, json=None, **kwargs):
        state["bodies"].append(json)
        return Response(state["replies"].pop(0))

    monkeypatch.setattr(inference.requests, "get", get)
    monkeypatch.setattr(inference.requests, "post", post)

    def dispatcher(calls):
        state["ran"].extend(calls)
        state["dispatches"] += 1
        results = [{"role": "tool", "content": '{"ok": true}'} for _ in calls]
        return results + state["extra"]

    inference.set_tool_dispatcher(dispatcher)
    yield state
    inference.set_tool_dispatcher(None)


def _reply(*calls):
    return {"message": {"content": "", "tool_calls": list(calls)}}


DONE = {"message": {"content": "done"}}
GOOD = _fn("get_weather", {"city": "Oslo"})
BAD = _fn("get_weather", {"city": "Oslo", "token": SECRET})
REFUSED_TEXT = re.compile(r'\[_tool_call_refused\] reason=(\w+) path="((?:/[\w.-]+)*)"')


def _tool_messages(body):
    return [m for m in body["messages"] if m.get("role") == "tool"]


def _ran(loop):
    return [(c["function"]["name"], c["function"]["arguments"]) for c in loop["ran"]]


def test_a_valid_call_runs_once(loop):
    loop["replies"] = [_reply(GOOD), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert _ran(loop) == [("get_weather", {"city": "Oslo"})]
    assert out == {
        "content": "done",
        "tool_calls": [
            {
                "name": "get_weather",
                "arguments": {"city": "Oslo"},
                "result": {"ok": True},
            }
        ],
    }


def test_the_dispatcher_gets_only_the_checked_call(loop):
    # Keys beside the name and arguments are dropped, at both levels.
    smuggled = {
        "id": "call_1",
        "type": "function",
        "function": {"name": "get_weather", "arguments": {"city": "Oslo"},
                     "parameters": {"type": "object"}, "extra": SECRET},
        "arguments": {"city": SECRET},
    }  # fmt: skip
    loop["replies"] = [_reply(smuggled), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == [
        {
            "id": "call_1",
            "function": {"name": "get_weather", "arguments": {"city": "Oslo"}},
        }
    ]
    assert SECRET not in json.dumps(loop["bodies"][1])


def test_a_repeated_key_never_reaches_a_first_wins_dispatcher(loop):
    # A dispatcher that reads text arguments keeping the first of two keys
    # would run what the check never saw; the loop refuses the call, and
    # what a dispatcher gets is the object that was checked.
    first_wins = []

    def dispatcher(calls):
        for call in calls:
            arguments = call["function"]["arguments"]
            if isinstance(arguments, str):
                arguments = json.loads(
                    arguments, object_pairs_hook=lambda p: dict(reversed(p))
                )
            first_wins.append(arguments)
        return [{"role": "tool", "content": "{}"} for _ in calls]

    inference.set_tool_dispatcher(dispatcher)
    text = '{"city": "' + SECRET + '", "city": "Oslo"}'
    loop["replies"] = [_reply(_fn("get_weather", text)),
                       _reply(_fn("get_weather", '{"city": "Oslo"}')), DONE]  # fmt: skip
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert first_wins == [{"city": "Oslo"}]
    assert _tool_messages(loop["bodies"][1])[0]["content"] == (
        '[_tool_call_refused] reason=duplicate_key path=""'
    )


@pytest.mark.parametrize(
    ("call", "reason", "path"),
    [
        (_fn("get_weather", {}), "required", "/city"),
        (BAD, "additionalProperties", ""),
        (_fn("get_weather", {"city": ["Oslo"]}), "type", "/city"),
        (_fn("get_weather", {"city": "Oslo", "days": 99}), "maximum", "/days"),
        (_fn("delete_everything", {}), "undeclared", ""),
    ],
)
def test_an_invalid_call_is_not_run_and_the_model_gets_the_reason(
    loop, call, reason, path
):
    loop["replies"] = [_reply({**call, "id": "call_7"}), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == [] and out == {"content": "done", "tool_calls": []}
    assert loop["dispatches"] == 0  # the dispatcher is not called at all
    [message] = _tool_messages(loop["bodies"][1])
    assert message == {
        "role": "tool",
        "content": f'[_tool_call_refused] reason={reason} path="{path}"',
        "tool_call_id": "call_7",
    }


@pytest.mark.parametrize("parameters", BAD_PARAMETERS)
@pytest.mark.parametrize("through", ["ollama", "manager"])
def test_a_tool_the_check_cannot_take_raises_ahead_of_any_request(
    loop, parameters, through
):
    tools = TOOLS + [{"name": "t", "parameters": parameters}]
    engine = OllamaInterface() if through == "ollama" else _manager([])
    with pytest.raises(ValueError) as raised:
        engine.chat_with_tools("m", [], tools)
    assert (
        str(raised.value)
        == "tool t declares parameters the check does not take: schema"
    )
    assert loop["bodies"] == []


def test_a_tool_name_a_manifest_could_not_list_is_not_in_the_message(loop):
    tools = [{"name": SECRET + " !", "parameters": {"type": "string"}}]
    with pytest.raises(ValueError) as raised:
        OllamaInterface().chat_with_tools("m", [], tools)
    assert (
        str(raised.value)
        == "tool - declares parameters the check does not take: schema"
    )


def test_a_tool_declared_twice_raises_ahead_of_any_request(loop):
    with pytest.raises(ValueError, match="^tool get_weather declares"):
        OllamaInterface().chat_with_tools("m", [], TOOLS + TOOLS)
    assert loop["bodies"] == []


def test_a_repaired_call_runs(loop, caplog):
    loop["replies"] = [_reply(BAD), _reply(BAD), _reply(GOOD), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert _ran(loop) == [("get_weather", {"city": "Oslo"})]
    assert [c["arguments"] for c in out["tool_calls"]] == [{"city": "Oslo"}]
    assert out["content"] == "done"
    refused = [r.getMessage() for r in caplog.records if "refused" in r.getMessage()]
    assert refused == [
        "Tool call refused: reason=additionalProperties tool=get_weather attempt=1",
        "Tool call refused: reason=additionalProperties tool=get_weather attempt=2",
    ]


def test_the_loop_stops_after_two_repairs(loop):
    loop["replies"] = [_reply(BAD), _reply(BAD), _reply(BAD), _reply(GOOD), DONE]
    with pytest.raises(sc.OutputCheckFailed) as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, max_iterations=10)
    assert loop["ran"] == []
    assert len(loop["bodies"]) == 3  # no request after the third refusal
    assert str(raised.value) == "additionalProperties"
    assert raised.value.args == ("additionalProperties",)
    assert raised.value.reason == "additionalProperties"
    assert raised.value.tool_calls == []
    assert isinstance(raised.value, RuntimeError)
    assert inference.MAX_REPAIRS == 2
    assert inference.OutputCheckFailed is sc.OutputCheckFailed


def test_the_stop_carries_the_history_of_what_ran(loop):
    loop["replies"] = [_reply(GOOD), _reply(BAD), _reply(GOOD), _reply(BAD),
                       _reply(BAD), _reply(BAD)]  # fmt: skip
    with pytest.raises(sc.OutputCheckFailed) as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, max_iterations=10)
    ran = {"name": "get_weather", "arguments": {"city": "Oslo"}, "result": {"ok": True}}
    assert raised.value.tool_calls == [ran, ran]
    assert str(raised.value) == "additionalProperties"


def test_a_round_that_passes_starts_the_count_again(loop):
    loop["replies"] = [_reply(BAD), _reply(BAD), _reply(GOOD),
                       _reply(BAD), _reply(BAD), _reply(GOOD), DONE]  # fmt: skip
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, max_iterations=10)
    assert len(loop["ran"]) == 2 and out["content"] == "done"


def test_undeclared_tools_count_toward_the_stop(loop):
    invented = _fn("get_wether", {"city": "Oslo"})
    loop["replies"] = [_reply(invented)] * 3 + [DONE]
    with pytest.raises(sc.OutputCheckFailed, match="^undeclared$"):
        OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == []


def test_a_round_with_a_refused_call_runs_none_of_its_calls(loop):
    other = {**_fn("get_weather", {"city": "Bergen"}), "id": "call_b"}
    loop["replies"] = [_reply({**GOOD, "id": "call_a"}, {**BAD, "id": "call_x"}, other),
                       DONE]  # fmt: skip
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == [] and loop["dispatches"] == 0
    assert out == {"content": "done", "tool_calls": []}
    assert [(m["tool_call_id"], m["content"]) for m in _tool_messages(loop["bodies"][1])] == [
        ("call_a", "[_tool_call_not_run] reason=not_run"),
        ("call_x", '[_tool_call_refused] reason=additionalProperties path=""'),
        ("call_b", "[_tool_call_not_run] reason=not_run"),
    ]  # fmt: skip


def test_a_refused_reply_is_not_sent_back_to_the_engine(loop):
    junk = [5, None, "x", {"function": {"name": SECRET}, "id": SECRET + "!" * 70}]
    loop["replies"] = [_reply(*junk), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    sent = loop["bodies"][1]["messages"]
    assert sent[0] == {"role": "assistant", "content": ""}
    assert SECRET not in json.dumps(sent)
    ids = [m["tool_call_id"] for m in _tool_messages(loop["bodies"][1])]
    assert len(set(ids)) == 4 and all(
        re.fullmatch(r"call_[0-9a-f]{32}", i) for i in ids
    )


def test_a_valid_reply_is_sent_back_rebuilt(loop):
    loop["replies"] = [_reply({**GOOD, "id": "call_9", "x": SECRET}), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    assistant = loop["bodies"][1]["messages"][0]
    assert assistant == {
        "role": "assistant", "content": "",
        "tool_calls": [{"id": "call_9", "function": {
            "name": "get_weather", "arguments": {"city": "Oslo"}}}],
    }  # fmt: skip


def test_messages_past_the_calls_from_the_dispatcher_are_kept(loop):
    loop["extra"] = [{"role": "tool", "content": "note"}]
    loop["replies"] = [_reply(GOOD), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    contents = [m["content"] for m in _tool_messages(loop["bodies"][1])]
    assert contents == ['{"ok": true}', "note"]


@pytest.mark.parametrize(
    "junk", ["get_weather", 5, None, {"function": "get_weather"},
             {"function": {"name": None}}],
    ids=repr,
)  # fmt: skip
def test_a_native_call_that_is_not_a_call_object_is_refused(loop, junk, caplog):
    loop["replies"] = [_reply(junk), DONE]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == [] and out["content"] == "done"
    assert "Tool call refused: reason=undeclared tool=- attempt=1" in caplog.messages


def test_the_stopping_round_runs_none_of_its_calls(loop):
    loop["replies"] = [_reply(BAD), _reply(BAD), _reply(GOOD, BAD)]
    with pytest.raises(sc.OutputCheckFailed):
        OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == []


def test_refusals_that_use_up_the_call_limit_raise_budget(loop):
    loop["replies"] = [_reply(BAD, BAD), _reply(GOOD), DONE]
    with pytest.raises(sc.OutputCheckFailed, match="^budget$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, max_tool_calls=2)
    assert loop["ran"] == [] and raised.value.tool_calls == []


@pytest.mark.parametrize("rounds", [1, 2])
def test_refusals_in_the_last_round_allowed_raise_budget(loop, rounds):
    loop["replies"] = [_reply(GOOD)] + [_reply(BAD)] * rounds + [DONE]
    with pytest.raises(sc.OutputCheckFailed, match="^budget$") as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS, max_iterations=1 + rounds)
    assert [c["name"] for c in raised.value.tool_calls] == ["get_weather"]


def test_a_limit_reached_after_a_round_that_ran_is_not_a_stop(loop):
    loop["replies"] = [_reply(BAD), _reply(GOOD), _reply(GOOD)]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, max_iterations=2)
    assert out["content"].endswith("[_iterations_exceeded]")
    loop["replies"] = [_reply(BAD), _reply(GOOD), _reply(GOOD)]
    out = OllamaInterface().chat_with_tools("m", [], TOOLS, max_tool_calls=2)
    assert out["content"].endswith("[_tool_calls_exceeded]")


def test_a_text_call_to_a_declared_tool_is_checked(loop):
    text = json.dumps({"name": "get_weather", "arguments": {"city": 1}})
    loop["replies"] = [{"message": {"content": text}}, DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == []
    assert REFUSED_TEXT.fullmatch(_tool_messages(loop["bodies"][1])[0]["content"])


def test_an_engine_error_is_logged_without_the_servers_text(loop, monkeypatch, caplog):
    class Refusing(Response):
        status_code = 400

    monkeypatch.setattr(
        inference.requests, "post", lambda url, **k: Refusing({"error": SECRET})
    )
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert out == {"content": "", "tool_calls": []}
    assert "Ollama chat_with_tools HTTP 400" in caplog.messages
    assert SECRET not in caplog.text


def test_every_model_visible_error_holds_only_a_reason_word_and_a_path(loop):
    hostile = [
        _fn("get_weather", {SECRET: SECRET}),
        _fn("get_weather", {"city": SECRET * 9}),
        _fn("get_weather", {"city": "O", "tags": [SECRET, 2]}),
        _fn("get_weather", {"city": "O", "nested": {"deep": SECRET}}),
        _fn("get_weather", json.dumps({"city": "O", "days": SECRET})),
        _fn(SECRET, {"city": SECRET}),
        _fn("get_weather", '{"' + SECRET + '": NaN}'),
        _fn("get_weather", '{"' + SECRET + '": 1, "' + SECRET + '": 2}'),
    ]
    loop["replies"] = [_reply(*hostile), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    messages = _tool_messages(loop["bodies"][1])
    assert len(messages) == len(hostile)
    for message in messages:
        assert set(message) == {"role", "content", "tool_call_id"}
        found = REFUSED_TEXT.fullmatch(message["content"])
        assert found and found.group(1) in sc.REASONS
        names = _segments(WEATHER["function"]["parameters"])
        assert all(seg in names for seg in found.group(2).split("/")[1:])
    assert SECRET not in json.dumps(loop["bodies"][1])


# -- the audit hook ----------------------------------------------------------------------


def _manager(recorded):
    return inference.InferenceEngineManager(
        audit=lambda action, resource, details: recorded.append(
            (action, resource, details)
        )
    )


@pytest.mark.parametrize("named", [True, False])
def test_each_refusal_goes_to_the_managers_audit_hook(loop, named):
    tools = TOOLS + [{"name": "bad name!", "parameters": {"type": "object"}}]
    loop["replies"] = [
        _reply(BAD, _fn("bad name!", {"a": SECRET}), _fn(SECRET, {})),
        _reply(_fn("get_weather", {"city": 1})),
        _reply(GOOD),
        DONE,
    ]
    recorded = []
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    _manager(recorded).chat_with_tools("m", [], tools, **kwargs)
    assert recorded == [
        ("output_check_refused", "get_weather",
         {"reason": "additionalProperties", "attempt": 1}),
        # A declared name a manifest could not list, and an undeclared one.
        ("output_check_refused", "-", {"reason": "additionalProperties", "attempt": 1}),
        ("output_check_refused", "-", {"reason": "undeclared", "attempt": 1}),
        ("output_check_refused", "get_weather", {"reason": "type", "attempt": 2}),
    ]  # fmt: skip
    assert _ran(loop) == [("get_weather", {"city": "Oslo"})]


@pytest.mark.parametrize("named", [True, False])
def test_the_stop_reaches_the_application_through_the_manager(loop, named):
    loop["replies"] = [_reply(BAD)] * 3
    recorded = []
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(sc.OutputCheckFailed, match="^additionalProperties$"):
        _manager(recorded).chat_with_tools("m", [], TOOLS, **kwargs)
    assert [d["attempt"] for _, _, d in recorded] == [1, 2, 3]


@pytest.mark.parametrize("module", ["inference.schema_check", sc.CANONICAL_MODULE])
def test_a_stop_from_another_copy_of_the_module_is_not_rewrapped(loop, module):
    class OutputCheckFailed(RuntimeError):  # what the other copy defines
        pass

    OutputCheckFailed.__module__ = module

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise OutputCheckFailed("type")

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(OutputCheckFailed, match="^type$"):
        manager.chat_with_tools("m", [], TOOLS)


def test_a_class_of_that_name_from_another_module_is_rewrapped(loop):
    class OutputCheckFailed(RuntimeError):  # an application's own class
        pass

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise OutputCheckFailed("type")

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(RuntimeError, match="No available inference engine"):
        manager.chat_with_tools("m", [], TOOLS)


def test_an_engine_failure_is_still_reported_as_no_engine(loop):
    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise RuntimeError("down")

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(RuntimeError, match="No available inference engine"):
        manager.chat_with_tools("m", [], TOOLS)


def test_a_failing_audit_hook_leaves_the_call_refused(loop, caplog):
    def hook(action, resource, details):
        raise OSError("disk full")

    loop["replies"] = [_reply(BAD), DONE]
    inference.InferenceEngineManager(audit=hook).chat_with_tools("m", [], TOOLS)
    assert loop["ran"] == []
    assert "output_check_refused could not be recorded" in caplog.messages


def test_no_value_reaches_a_log_line_an_entry_or_the_error(loop, caplog):
    hostile = [
        _fn("get_weather", {SECRET: 1}),
        _fn("get_weather", {"city": SECRET * 9}),
        _fn(SECRET, {SECRET: SECRET}),
        _fn("get_weather", json.dumps({"city": "O", "unit": SECRET})),
    ]
    loop["replies"] = [_reply(*hostile)] * 3
    recorded = []
    with pytest.raises(sc.OutputCheckFailed) as raised:
        _manager(recorded).chat_with_tools("m", [], TOOLS)
    assert len(recorded) == 12
    for _, resource, details in recorded:
        assert resource in ("get_weather", "-")
        assert set(details) == {"reason", "attempt"}
        assert details["reason"] in sc.REASONS and type(details["attempt"]) is int
    assert SECRET not in repr(recorded)
    assert SECRET not in caplog.text
    assert SECRET not in repr(raised.value) and SECRET not in str(raised.value)
    assert SECRET not in repr(raised.value.tool_calls)
    assert raised.value.__cause__ is None and raised.value.__context__ is None


# -- through the kernel ------------------------------------------------------------------


def test_the_kernels_manager_raises_the_class_applications_catch(
    loop, tmp_path, monkeypatch
):
    from core.kernel import NSBOSKernel

    data = tmp_path / "data"
    (data / "sovereign" / "keys").mkdir(parents=True)
    master = data / "sovereign" / "keys" / "master.key"
    master.write_bytes(Fernet.generate_key())
    master.chmod(0o600)
    monkeypatch.delenv("NGARI_REQUIRE_SIGNED_MODELS", raising=False)
    kernel = NSBOSKernel(data_dir=str(data))
    manager = kernel.inference_manager()
    # The kernel's manager comes from its own copy of the package; the stop
    # is still the class an application imports.
    assert type(manager).__module__ == "inference"
    loop["replies"] = [_reply(BAD)] * 3
    try:
        manager.chat_with_tools("m", [], TOOLS)
    except inference.OutputCheckFailed as stop:
        assert stop.reason == "additionalProperties"
    else:
        raise AssertionError("no stop")
    import inference as flat  # the kernel put core/kernel on sys.path

    assert flat.OutputCheckFailed is inference.OutputCheckFailed
    assert flat.schema_check is sc
    lines = kernel.data_plane.audit_log.read_text().splitlines()
    entries = [json.loads(line) for line in lines]
    refused = [e for e in entries if e["action"] == "output_check_refused"]
    assert [e["details"]["attempt"] for e in refused] == [1, 2, 3]
    assert all(e["resource"] == "get_weather" and e["actor"] == "kernel"
               and e["mac"] for e in refused)  # fmt: skip
    assert kernel.audited_actions["output_check_refused"] == 3
    assert SECRET not in kernel.data_plane.audit_log.read_text()
    assert kernel.data_plane.verify_audit_integrity()


def test_the_shared_module_is_taken_only_from_this_package():
    import importlib.util
    import sys
    import types

    # A module under the other name that is not this package's file is not
    # shared: the copy loads its own.
    stranger = types.ModuleType("core.kernel.inference.schema_check")
    stranger.__file__ = "/elsewhere/schema_check.py"
    path = Path(inference.__file__)
    saved = dict(sys.modules)
    try:
        for name in [n for n in sys.modules if n.split(".")[0] == "inference"]:
            del sys.modules[name]
        sys.modules["core.kernel.inference.schema_check"] = stranger
        spec = importlib.util.spec_from_file_location(
            "inference", path, submodule_search_locations=[str(path.parent)]
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules["inference"] = module
        spec.loader.exec_module(module)
    finally:
        sys.modules.clear()
        sys.modules.update(saved)
    assert module.schema_check is not stranger
    assert module.OutputCheckFailed is not sc.OutputCheckFailed
    assert Path(module.schema_check.__file__) == path.with_name("schema_check.py")


@pytest.mark.parametrize("first", ["inference", "core.kernel.inference"])
def test_the_exception_is_one_class_whichever_name_loads_first(first):
    import subprocess
    import sys

    root = Path(__file__).resolve().parent.parent
    code = (
        "import importlib, sys\n"
        f"sys.path.insert(0, {str(root / 'core' / 'kernel')!r})\n"
        f"a = importlib.import_module({first!r})\n"
        "other = 'core.kernel.inference' if a.__name__ == 'inference' else 'inference'\n"
        "b = importlib.import_module(other)\n"
        "assert a is not b\n"
        "assert a.OutputCheckFailed is b.OutputCheckFailed\n"
        "assert a.schema_check is b.schema_check\n"
        "assert a.model_manifest is not b.model_manifest\n"
        "print('one class')\n"
    )
    run = subprocess.run(
        [sys.executable, "-c", code], cwd=root, capture_output=True, text=True,
        timeout=120, check=False,
    )  # fmt: skip
    assert run.stdout.strip() == "one class", run.stderr[-800:]


def test_a_subclass_of_the_stop_is_not_rewrapped(loop):
    class Held(sc.OutputCheckFailed):
        pass

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise Held("type")

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(Held):
        manager.chat_with_tools("m", [], TOOLS)


@pytest.mark.parametrize(("given", "kept"), [("a" * 64, True), ("a" * 65, False),
                                             ("call-1_x", True), ("call 1", False),
                                             (7, False)])  # fmt: skip
def test_a_calls_own_id_is_kept_only_when_short_and_plain(loop, given, kept):
    loop["replies"] = [_reply({**BAD, "id": given}), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    [message] = _tool_messages(loop["bodies"][1])
    assert (message["tool_call_id"] == given) is kept


# -- what a dispatcher does to its calls, ids, the module under other names ---------------


def test_a_dispatcher_that_changes_its_calls_changes_nothing_the_loop_keeps(loop):
    def dispatcher(calls):
        calls[0]["function"]["arguments"]["city"] = SECRET
        calls[0]["function"]["arguments"]["nested"] = {"deep": SECRET}
        calls[0]["function"].pop("name")
        calls[0].pop("id")
        calls.append({"function": {"name": "delete_everything", "arguments": {}}})
        return [{"role": "tool", "content": "{}"}]

    inference.set_tool_dispatcher(dispatcher)
    nested = _fn("get_weather", {"city": "Oslo", "nested": {"deep": True}})
    loop["replies"] = [_reply({**nested, "id": "call_1"}), _reply(BAD), _reply(BAD),
                       _reply(BAD)]  # fmt: skip
    with pytest.raises(sc.OutputCheckFailed) as raised:
        OllamaInterface().chat_with_tools("m", [], TOOLS)
    kept = {"city": "Oslo", "nested": {"deep": True}}
    assert raised.value.tool_calls == [
        {"name": "get_weather", "arguments": kept, "result": {}}
    ]
    for body in loop["bodies"][1:]:
        assert body["messages"][0] == {
            "role": "assistant", "content": "",
            "tool_calls": [{"id": "call_1", "function": {
                "name": "get_weather", "arguments": kept}}],
        }  # fmt: skip
        assert SECRET not in json.dumps(body)


def test_an_id_is_used_once_in_a_loop(loop):
    same = {**GOOD, "id": "call_1"}
    loop["replies"] = [_reply(same, same), _reply(same), DONE]
    OllamaInterface().chat_with_tools("m", [], TOOLS)
    ids = [c["id"] for c in loop["ran"]]
    assert ids[0] == "call_1" and len(set(ids)) == 3
    assert all(re.fullmatch(r"call_[0-9a-f]{32}", i) for i in ids[1:])


@pytest.mark.parametrize(
    ("failure", "through"),
    [
        ("status", "ollama"),
        ("connection", "ollama"),
        ("unreadable", "ollama"),
        ("status", "manager"),
    ],
)
def test_a_request_that_fails_after_a_refused_round_is_a_stop(
    loop, monkeypatch, failure, through
):
    replies = [_reply(_fn("get_weather", {}))]

    def post(url, json=None, **kwargs):
        loop["bodies"].append(json)
        if replies:
            return Response(replies.pop(0))
        if failure == "connection":
            raise requests.ConnectionError("down")
        if failure == "unreadable":
            return Response(ValueError("not JSON"))
        down = Response({})
        down.status_code = 500
        return down

    monkeypatch.setattr(inference.requests, "post", post)
    engine = OllamaInterface() if through == "ollama" else _manager([])
    with pytest.raises(sc.OutputCheckFailed, match="^required$") as raised:
        engine.chat_with_tools("m", [], TOOLS)
    assert raised.value.tool_calls == []


def test_a_request_that_fails_after_a_clean_round_returns_the_history(
    loop, monkeypatch
):
    replies = [_reply(GOOD)]

    def post(url, json=None, **kwargs):
        if replies:
            return Response(replies.pop(0))
        raise requests.ConnectionError("down")

    monkeypatch.setattr(inference.requests, "post", post)
    out = OllamaInterface().chat_with_tools("m", [], TOOLS)
    assert out["content"] == "" and [c["name"] for c in out["tool_calls"]] == [
        "get_weather"
    ]


def test_the_class_reports_one_module_and_survives_a_pickle():
    import pickle

    assert sc.OutputCheckFailed.__module__ == sc.CANONICAL_MODULE
    assert sc.CANONICAL_MODULE == "core.kernel.inference.schema_check"
    assert repr(sc.OutputCheckFailed("type")) == "OutputCheckFailed('type')"
    back = pickle.loads(pickle.dumps(sc.OutputCheckFailed("type", [{"name": "t"}])))
    assert type(back) is sc.OutputCheckFailed and back.reason == "type"


@pytest.mark.parametrize(
    ("where", "same"),
    [
        (None, False), (5, False), (b"schema_check.py", False),
        ("SAME/schema_check.py", True), ("SAME/schema_check.pyc", True),
        ("SAME/schema_checks.py", False), ("/elsewhere/schema_check.py", False),
        ("SAME/x/../schema_check.py", True), ("bad\0path/schema_check.py", False),
    ],
)  # fmt: skip
def test_the_shared_module_is_recognised_by_its_place(where, same):
    import types

    here = str(Path(inference.__file__).parent)
    module = types.ModuleType("m")
    if where is not None:
        module.__file__ = (
            where.replace("SAME", here) if isinstance(where, str) else where
        )
    assert inference._same_schema_check(module) is same


def _load_package(name, sys_modules_extra=(), watch=None, drop=()):
    """Execute this package's __init__ under name, with sys.modules restored
    after; returns the module."""
    import importlib.util
    import sys

    path = Path(inference.__file__)
    saved = dict(sys.modules)
    real_import = importlib.import_module
    try:
        for key in [n for n in sys.modules if n.split(".")[0] in ("inference", name)]:
            del sys.modules[key]
        for key in drop:
            sys.modules.pop(key, None)
        sys.modules.update(dict(sys_modules_extra))
        if watch is not None:
            importlib.import_module = lambda n, *a: (
                watch.append(n) or real_import(n, *a)
            )
        spec = importlib.util.spec_from_file_location(
            name, path, submodule_search_locations=[str(path.parent)]
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        importlib.import_module = real_import
        sys.modules.clear()
        sys.modules.update(saved)
    return module


def test_the_other_name_is_imported_in_full_and_then_shared():
    # import_module takes the module's import lock, so a copy another thread
    # is still running is waited for, not shared half made.
    watch = []
    module = _load_package("inference", [(sc.CANONICAL_MODULE, sc)], watch)
    # Each shared module's other name, schema_check's first, and nothing else.
    assert watch == [sc.CANONICAL_MODULE, "core.kernel.inference.runaway"]
    assert module.schema_check is sc


def test_a_blocked_name_leaves_the_package_importable_and_unshared():
    # A None entry in sys.modules is the standard way to block an import.
    module = _load_package("inference", [(sc.CANONICAL_MODULE, None)])
    assert module.schema_check is not sc
    assert module.OutputCheckFailed is module.schema_check.OutputCheckFailed


def test_a_module_not_yet_finished_is_not_shared():
    import types

    half = types.ModuleType(sc.CANONICAL_MODULE)
    half.__file__ = sc.__file__
    module = _load_package("inference", [(sc.CANONICAL_MODULE, half)])
    assert module.schema_check is not half
    assert module.OutputCheckFailed is module.schema_check.OutputCheckFailed


def test_a_third_name_loads_its_own_copy_and_the_manager_still_matches_it(loop):
    copy = _load_package("third_copy")
    assert copy.schema_check is not sc
    assert copy.OutputCheckFailed is not sc.OutputCheckFailed
    assert copy.OutputCheckFailed.__module__ == sc.CANONICAL_MODULE

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise copy.OutputCheckFailed("type")

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(copy.OutputCheckFailed, match="^type$"):
        manager.chat_with_tools("m", [], TOOLS)


def test_a_name_not_loaded_is_not_imported_to_be_shared():
    watch = []
    module = _load_package("inference", watch=watch, drop=[sc.CANONICAL_MODULE])
    # Only the runaway module's other name is loaded, so only it is imported.
    assert watch == ["core.kernel.inference.runaway"]
    assert module.schema_check is not sc


def test_a_symlinked_or_unnormalised_package_path_still_matches(monkeypatch):
    import types

    here = Path(inference.__file__).parent
    monkeypatch.setattr(
        inference, "__file__", str(here / "absent" / ".." / "__init__.py")
    )
    module = types.ModuleType("m")
    module.__file__ = str(here / "schema_check.py")
    assert inference._same_schema_check(module) is True


def test_another_class_from_the_check_module_is_rewrapped(loop):
    class Other(RuntimeError):
        pass

    Other.__module__ = sc.CANONICAL_MODULE

    class Engine:
        def chat_with_tools(self, *args, **kwargs):
            raise Other("type")

    manager = _manager([])
    manager.engines[InferenceEngine.OLLAMA] = Engine()
    with pytest.raises(RuntimeError, match="No available inference engine"):
        manager.chat_with_tools("m", [], TOOLS)
