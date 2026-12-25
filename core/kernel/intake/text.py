"""Text formats: txt, md, csv and json, rebuilt as text.

The bytes are UTF-8, with or without a byte order mark, or UTF-16 with
one; anything else, a UTF-32 mark, a character that does not decode or a
NUL is refused as unsupported. Line ends become LF. txt and md are kept as
they are; md is not rendered, so markup a renderer would hide stays in the
text. csv becomes a Markdown table. json is parsed and written out again,
two spaces to a level, with every string as its characters.
"""

import csv
import io
import json
import math
import re

from .limits import (
    MAX_CLEAN,
    MAX_CSV_FIELD,
    MAX_INT_DIGITS,
    MAX_JSON_DEPTH,
    PARSE_FAILED,
    TOO_LARGE,
    UNSUPPORTED,
    Refused,
)

FORMATS = ("txt", "md", "csv", "json")

_MARKS = (
    (b"\xef\xbb\xbf", "utf-8"),
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
)
_SURROGATE = re.compile("[\ud800-\udfff]")


def decode(data: bytes) -> str:
    """data as text, line ends as LF. Refused(UNSUPPORTED) unless it is
    UTF-8, or UTF-16 with a byte order mark, with no NUL. A UTF-32 mark
    reads as UTF-8 or UTF-16 with a NUL after it."""
    encoding, skip = "utf-8", 0
    for mark, name in _MARKS:
        if data.startswith(mark):
            encoding, skip = name, len(mark)
    try:
        text = data[skip:].decode(encoding)
    except UnicodeDecodeError:
        raise Refused(UNSUPPORTED) from None
    if "\x00" in text:
        raise Refused(UNSUPPORTED)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def check_size(text: str) -> str:
    """text, or Refused(TOO_LARGE) when it is over MAX_CLEAN bytes in UTF-8."""
    if len(text.encode("utf-8")) > MAX_CLEAN:
        raise Refused(TOO_LARGE)
    return text


def _cell(value: str) -> str:
    return " ".join(value.replace("\\", "\\\\").replace("|", "\\|").split())


def rebuild_csv(text: str) -> str:
    """The rows of a CSV file, comma separated with double quotes, as a
    Markdown table with the first row as its header. A field over
    MAX_CSV_FIELD characters, or a quote left open, is refused as
    parse_failed; a table over MAX_CLEAN bytes as too_large."""
    previous = csv.field_size_limit(MAX_CSV_FIELD)
    lines, size = [], 0
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        for row in reader:
            if not row:
                continue
            line = "| " + " | ".join(_cell(field) for field in row) + " |"
            if not lines:
                line += "\n|" + " --- |" * len(row)
            size += len(line) + 1
            if size > MAX_CLEAN:
                raise Refused(TOO_LARGE)
            lines.append(line)
    except csv.Error:
        raise Refused(PARSE_FAILED) from None
    finally:
        csv.field_size_limit(previous)
    return "\n".join(lines) + ("\n" if lines else "")


def _refuse_constant(name: str):
    raise Refused(PARSE_FAILED)  # NaN, Infinity and -Infinity are not JSON


def _unique(pairs: list) -> dict:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise Refused(PARSE_FAILED)
    return dict(pairs)


def _integer(digits: str) -> int:
    if len(digits.lstrip("-")) > MAX_INT_DIGITS:
        raise Refused(PARSE_FAILED)
    return int(digits)


def _real(digits: str) -> float:
    if len(digits) > MAX_INT_DIGITS:
        raise Refused(PARSE_FAILED)
    value = float(digits)
    if not math.isfinite(value):
        raise Refused(PARSE_FAILED)  # 1e999 is an infinity
    return value


def _depth(value) -> int:
    """How many arrays and objects deep value goes, counted without
    recursion."""
    deepest, todo = 0, [(value, 1)]
    while todo:
        item, level = todo.pop()
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        deepest = max(deepest, level)
        todo.extend((child, level + 1) for child in children)
    return deepest


def rebuild_json(text: str) -> str:
    """One JSON document written out again. Refused as parse_failed: not
    one document, a key repeated in an object, NaN, an infinity, a number
    of more than MAX_INT_DIGITS characters, nesting over MAX_JSON_DEPTH, or a
    string with half of a surrogate pair."""
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique,
            parse_constant=_refuse_constant,
            parse_int=_integer,
            parse_float=_real,
        )
    except (ValueError, RecursionError):
        raise Refused(PARSE_FAILED) from None
    if _depth(value) > MAX_JSON_DEPTH:
        raise Refused(PARSE_FAILED)
    out = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    if _SURROGATE.search(out):
        raise Refused(PARSE_FAILED)
    return out


def rebuild(fmt: str, data: bytes) -> str:
    """The text of data in format fmt, one of FORMATS, before the character
    detector runs."""
    text = check_size(decode(data))
    if fmt == "csv":
        return rebuild_csv(text)
    if fmt == "json":
        return rebuild_json(text)
    if fmt in ("txt", "md"):
        return text
    raise Refused(UNSUPPORTED)
