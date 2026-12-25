"""A JSON Schema subset for the arguments of a model's tool calls.

check(schema, value) takes the keywords in KEYWORDS and nothing else: a
schema with any other keyword (pattern, $ref, format, oneOf, const and the
rest) is refused, never read as if the keyword were absent. description and
title are annotations and assert nothing. additionalProperties is false
unless a schema sets it true. Every schema names its type.

The check is pure and standard library only. Its work is bounded by the
caps below, and a hostile schema or value gives a Refusal, never another
exception. A Refusal holds a fixed reason word and a JSON pointer built only
from the schema's own property names: no text, key or position from the
value is ever in it.
"""

import json
import math
import re
from typing import Any, NamedTuple

TYPES = ("object", "array", "string", "integer", "number", "boolean", "null")
# Each keyword and the types it applies to. A keyword in a schema that
# declares none of its types is refused.
APPLIES = {
    "type": set(TYPES),
    "enum": set(TYPES),
    "properties": {"object"},
    "required": {"object"},
    "additionalProperties": {"object"},
    "items": {"array"},
    "minItems": {"array"},
    "maxItems": {"array"},
    "minLength": {"string"},
    "maxLength": {"string"},
    "minimum": {"integer", "number"},
    "maximum": {"integer", "number"},
}
KEYWORDS = frozenset(APPLIES)
ANNOTATIONS = frozenset({"description", "title"})
REASONS = frozenset(
    {
        "type", "enum", "required", "additionalProperties", "minItems",
        "maxItems", "minLength", "maxLength", "minimum", "maximum", "finite",
        "depth", "size", "schema", "undeclared", "duplicate_key",
    }
)  # fmt: skip
# The reason an OutputCheckFailed gives when the loop's limits ran out while
# its last round was refused.
BUDGET = "budget"

MAX_DEPTH = 32  # nesting of a value
MAX_NODES = 10_000  # values, at every level, in one value
MAX_TEXT = 1_000_000  # characters of every string and key in one value
SCHEMA_MAX_DEPTH = 16  # nesting of schemas in a schema
SCHEMA_MAX_NODES = 1_000  # schemas in one schema
MAX_NAMES = 256  # properties, required names or enum members in one schema
ANNOTATION_MAX = 4096  # characters of a description or title
_PROPERTY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", re.ASCII)

# The parameters of a tool declared without any: it takes no arguments.
NO_ARGUMENTS = {"type": "object"}


class Refusal(NamedTuple):
    reason: str  # one of REASONS
    path: str  # a JSON pointer of schema property names; "" is the whole value


# The one module name OutputCheckFailed reports, whichever name this file
# was loaded under, so a repr does not depend on import order.
CANONICAL_MODULE = "core.kernel.inference.schema_check"


class OutputCheckFailed(RuntimeError):
    """A tool loop stopped because calls kept failing their check. The
    message is the reason word alone; reason holds it too. tool_calls is the
    history of the calls that ran, as the loop returns it."""

    __module__ = CANONICAL_MODULE

    def __init__(self, reason: str, tool_calls: list | None = None):
        super().__init__(reason)
        self.reason = reason
        self.tool_calls = list(tool_calls or [])


class _DuplicateKey(ValueError):
    pass


def _unique(pairs: list) -> dict:
    """json.loads object_pairs_hook: an object, or _DuplicateKey when a key
    appears twice in it."""
    seen: dict = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey
        seen[key] = value
    return seen


def _types(schema: dict) -> list[str] | None:
    declared = schema.get("type")
    if type(declared) is str:
        declared = [declared]
    if type(declared) is not list:
        return None
    # A name is compared with TYPES only once it is known to be text.
    if not all(type(t) is str and t in TYPES for t in declared):
        return None
    if len(set(declared)) != len(declared):
        return None
    return declared


def _bound(value) -> bool:
    """A finite number that is not a bool."""
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _count(value) -> bool:
    return type(value) is int and 0 <= value <= MAX_TEXT


def _scalar(value) -> bool:
    if type(value) is str:
        return len(value) <= ANNOTATION_MAX
    return value is None or type(value) is bool or _bound(value)


def _names(items) -> bool:
    return (
        type(items) is list
        and len(items) <= MAX_NAMES
        and all(type(n) is str and _PROPERTY.fullmatch(n) for n in items)
        and len(set(items)) == len(items)
    )


def _schema(schema, path: str, depth: int, budget: list) -> Refusal | None:
    budget[0] -= 1
    if depth > SCHEMA_MAX_DEPTH or budget[0] < 0 or type(schema) is not dict:
        return Refusal("schema", path)
    types = _types(schema)
    if types is None:
        return Refusal("schema", path)
    for key, value in schema.items():
        # A key is compared with a name only once it is known to be text.
        if type(key) is not str:
            return Refusal("schema", path)
        if key in ANNOTATIONS:
            if type(value) is not str or len(value) > ANNOTATION_MAX:
                return Refusal("schema", path)
            continue
        if key not in KEYWORDS:
            return Refusal("schema", path)
        if not APPLIES[key] & set(types):
            return Refusal("schema", path)
    if "enum" in schema:
        members = schema["enum"]
        if type(members) is not list or not 0 < len(members) <= MAX_NAMES:
            return Refusal("schema", path)
        if not all(_scalar(m) for m in members):
            return Refusal("schema", path)
    for key in ("minimum", "maximum"):
        if key in schema and not _bound(schema[key]):
            return Refusal("schema", path)
    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        if key in schema and not _count(schema[key]):
            return Refusal("schema", path)
    if type(schema.get("additionalProperties", False)) is not bool:
        return Refusal("schema", path)
    properties = schema.get("properties", {})
    if type(properties) is not dict or not _names(list(properties)):
        return Refusal("schema", path)
    required = schema.get("required", [])
    if not _names(required) or not all(n in properties for n in required):
        return Refusal("schema", path)
    for name, sub in properties.items():
        refused = _schema(sub, f"{path}/{name}", depth + 1, budget)
        if refused:
            return refused
    if "items" in schema:
        return _schema(schema["items"], path, depth + 1, budget)
    return None


def schema_problem(schema) -> Refusal | None:
    """A Refusal with the reason schema if schema is not one this subset
    takes, or None."""
    return _schema(schema, "", 0, [SCHEMA_MAX_NODES])


def _value_problem(value) -> str | None:
    """The reason word if value is not plain JSON within the caps, or None.
    Walks the value with a stack of its own, never by recursion."""
    stack, seen, text = [(value, 0)], 1, 0
    while stack:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            return "depth"
        kind = type(item)
        if kind is dict or kind is list:
            # Counted as they are pushed, so the stack never holds more.
            seen += len(item)
            if seen > MAX_NODES:
                return "size"
            if kind is dict:
                for key in item:
                    if type(key) is not str:
                        return "type"
                    text += len(key)
            children = item.values() if kind is dict else item
            stack.extend((child, depth + 1) for child in children)
        elif kind is str:
            text += len(item)
        elif kind is float:
            if not math.isfinite(item):
                return "finite"
        elif not (item is None or kind is bool or kind is int):
            return "type"
        if text > MAX_TEXT:
            return "size"
    return None


def _is(kind: str, value) -> bool:
    if kind == "number":
        return type(value) is int or type(value) is float
    return type(value) is {
        "object": dict, "array": list, "string": str, "integer": int,
        "boolean": bool, "null": type(None),
    }[kind]  # fmt: skip


def _same(value, member) -> bool:
    """JSON equality for a scalar member: a bool equals only a bool, 1
    equals 1.0."""
    return (type(value) is bool) == (type(member) is bool) and value == member


def _match(schema: dict, value, path: str) -> Refusal | None:
    if not any(_is(kind, value) for kind in _types(schema)):
        return Refusal("type", path)
    if "enum" in schema and not any(_same(value, m) for m in schema["enum"]):
        return Refusal("enum", path)
    kind = type(value)
    if kind is str:
        if "minLength" in schema and len(value) < schema["minLength"]:
            return Refusal("minLength", path)
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return Refusal("maxLength", path)
    elif kind is int or kind is float:
        if "minimum" in schema and value < schema["minimum"]:
            return Refusal("minimum", path)
        if "maximum" in schema and value > schema["maximum"]:
            return Refusal("maximum", path)
    elif kind is list:
        if "minItems" in schema and len(value) < schema["minItems"]:
            return Refusal("minItems", path)
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            return Refusal("maxItems", path)
        if "items" in schema:
            # The path names the array: an item's position comes from the value.
            for item in value:
                refused = _match(schema["items"], item, path)
                if refused:
                    return refused
    elif kind is dict:
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                return Refusal("required", f"{path}/{name}")
        for key, item in value.items():
            if key in properties:
                refused = _match(properties[key], item, f"{path}/{key}")
                if refused:
                    return refused
            elif not schema.get("additionalProperties", False):
                # The path names the object: the extra key comes from the value.
                return Refusal("additionalProperties", path)
    return None


def check(schema, value) -> Refusal | None:
    """None if value fits schema, else a Refusal. The schema is checked
    first; a value is then checked against the caps, then against it."""
    refused = schema_problem(schema)
    if refused:
        return refused
    problem = _value_problem(value)
    if problem:
        return Refusal(problem, "")
    return _match(schema, value, "")


def tool_schemas(tools) -> dict[str, Any]:
    """Each declared tool's name and its parameters schema. A tool declared
    with no parameters takes no arguments; a name declared twice maps to
    None, and every call to it is refused."""
    schemas: dict[str, Any] = {}
    for tool in tools or []:
        if type(tool) is not dict:
            continue
        fn = tool.get("function", tool)
        if type(fn) is not dict or type(fn.get("name")) is not str:
            continue
        name = fn["name"]
        schemas[name] = None if name in schemas else fn.get("parameters", NO_ARGUMENTS)
    return schemas


def tools_problem(schemas: dict) -> tuple[str, Refusal] | None:
    """The first declared tool whose parameters this check does not take,
    with the Refusal, or None. A tool declared twice is one."""
    for name, schema in schemas.items():
        refused = schema_problem(schema)
        if refused is None and _types(schema) != ["object"]:
            refused = Refusal("schema", "")
        if refused:
            return name, refused
    return None


def check_call(call, schemas: dict) -> tuple[Refusal | None, dict | None]:
    """(None, arguments) if call names a tool in schemas and its arguments
    fit that tool's schema, whose type is object; else (Refusal, None).
    arguments is the object that was checked: arguments given as text are
    read as JSON first, with a key repeated in any object refused, and
    missing arguments are an empty object."""
    fn = call.get("function") if type(call) is dict else None
    name = fn.get("name") if type(fn) is dict else None
    if type(name) is not str or name not in schemas:
        return Refusal("undeclared", ""), None
    schema = schemas[name]
    if type(schema) is not dict or _types(schema) != ["object"]:
        return Refusal("schema", ""), None
    arguments = fn.get("arguments", {})
    if type(arguments) is str:
        try:
            arguments = json.loads(arguments, object_pairs_hook=_unique)
        except _DuplicateKey:
            return Refusal("duplicate_key", ""), None
        except (ValueError, RecursionError):
            return Refusal("type", ""), None
    refused = check(schema, arguments)
    return (refused, None) if refused else (None, arguments)
