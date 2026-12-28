"""The intake formats outside the sandbox (core/kernel/intake): the
encodings read, txt, md, csv and json rebuilt as text, the limits, the
worker's document, and the mode table."""

import json

import pytest

from core.kernel.intake import limits, parent, text, worker
from core.kernel.intake.limits import Refused


def _refused(call, *args) -> str:
    with pytest.raises(Refused) as caught:
        call(*args)
    return caught.value.reason


# -- encodings ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"plain", "plain"),
        (b"\xef\xbb\xbfwith a mark", "with a mark"),
        ("caf\u00e9".encode("utf-16"), "caf\u00e9"),  # the platform's mark and order
        (b"\xff\xfe" + "le \u05e9".encode("utf-16-le"), "le \u05e9"),
        (b"\xfe\xff" + "be \u05e9".encode("utf-16-be"), "be \u05e9"),
        (b"a\r\nb\rc\n", "a\nb\nc\n"),
        (b"\xef\xbb\xbf\xef\xbb\xbfx", "\ufeffx"),  # a second mark is text, found later
    ],
)
def test_utf8_and_utf16_with_a_mark_are_read(data, expected):
    assert text.decode(data) == expected


@pytest.mark.parametrize(
    "data",
    [
        "no mark".encode("utf-16-le"),  # UTF-16 needs its mark: this holds NULs
        "no mark".encode("utf-16-be"),
        "utf-32".encode("utf-32"),
        b"\x00\x00\xfe\xff\x00\x00\x00a",
        b"\xff\xfe\x00\x00a\x00\x00\x00",
        b"\xff\xfe\x00\xd8",  # half of a surrogate pair
        b"\xff\xfea",  # an odd number of bytes
        b"\xc3\x28",  # invalid UTF-8
        b"\xed\xa0\x80",  # a surrogate in UTF-8
        b"\xef\xbb\xbf\xff",
        b"text with a \x00 NUL",
        b"\x89PNG\r\n\x1a\n\x00\x00",
    ],
)
def test_other_encodings_and_binary_are_refused_as_unsupported(data):
    assert _refused(text.decode, data) == limits.UNSUPPORTED


def test_text_over_the_clean_limit_is_refused_before_the_detector_runs(monkeypatch):
    monkeypatch.setattr(text, "MAX_CLEAN", 10)
    assert text.rebuild("txt", b"0123456789") == "0123456789"
    assert _refused(text.rebuild, "txt", b"0123456789a") == limits.TOO_LARGE
    # Bytes count, not characters: five two-byte characters are ten bytes.
    assert text.check_size("\u00e9" * 5) == "\u00e9" * 5
    assert _refused(text.check_size, "\u00e9" * 6) == limits.TOO_LARGE


def test_md_is_kept_as_text_and_not_rendered():
    page = b"# Title\n\n<!-- a comment a renderer hides -->\n[x]: /u 'title'\n"
    assert text.rebuild("md", page) == page.decode()


def test_rebuild_refuses_a_format_it_does_not_read():
    assert _refused(text.rebuild, "rtf", b"{\\rtf1}") == limits.UNSUPPORTED


# -- csv ---------------------------------------------------------------------------------


def test_csv_becomes_a_markdown_table():
    data = b'name,note\r\nAda,"says ""hi"", twice"\r\n\r\nBo,"a|b\nc"\n'
    assert text.rebuild("csv", data) == (
        '| name | note |\n| --- | --- |\n| Ada | says "hi", twice |\n| Bo | a\\|b c |\n'
    )


def test_csv_cells_escape_backslashes_and_bars():
    assert text.rebuild("csv", b"a\\|b\n") == "| a\\\\\\|b |\n| --- |\n"


def test_an_empty_csv_is_empty_text():
    assert text.rebuild("csv", b"") == ""


@pytest.mark.parametrize(
    "data",
    [
        b'a,"never closed\n',
        b'a,"x"y\n',  # text after a closing quote
        b'"' + b"x" * (limits.MAX_CSV_FIELD + 1) + b'"\n',
    ],
)
def test_bad_or_huge_csv_fields_are_refused(data):
    assert _refused(text.rebuild, "csv", data) == limits.PARSE_FAILED


def test_a_csv_field_at_the_limit_is_read_and_the_limit_is_put_back():
    import csv

    before = csv.field_size_limit(12345)
    try:
        field = "x" * limits.MAX_CSV_FIELD
        assert field in text.rebuild("csv", f'"{field}"\n'.encode())
        assert csv.field_size_limit() == 12345
    finally:
        csv.field_size_limit(before)


def test_a_csv_table_over_the_limit_is_refused(monkeypatch):
    monkeypatch.setattr(text, "MAX_CLEAN", 40)
    assert text.rebuild_csv("a\nb\n") == "| a |\n| --- |\n| b |\n"
    assert _refused(text.rebuild_csv, "a\n" + "b\n" * 6) == limits.TOO_LARGE


# -- json --------------------------------------------------------------------------------


def test_json_is_written_out_again_with_strings_as_their_characters():
    data = b'{"a": "x\\u200by", "b": [1, 2.5, true, null], "c": "\\u0000"}'
    out = text.rebuild("json", data)
    assert (
        out
        == '{\n  "a": "x\u200by",\n  "b": [\n    1,\n    2.5,\n    true,\n    null\n  ],\n  "c": "\\u0000"\n}\n'
    )
    assert json.loads(out)["a"] == "x\u200by"


@pytest.mark.parametrize(
    "data",
    [
        b'{"a": 1, "a": 2}',
        b'[{"k": 1, "k": 1}]',
        b"[NaN]",
        b"[Infinity]",
        b"[-Infinity]",
        b"[1e999]",
        b"[-1e999]",
        b"[" + b"9" * (limits.MAX_INT_DIGITS + 1) + b"]",
        b"[-" + b"9" * (limits.MAX_INT_DIGITS + 1) + b"]",
        b'["\\ud800"]',
        b'{"\\udfff": 1}',
        b"[1] [2]",
        b"",
        b"{'single': 1}",
        b"[" * (limits.MAX_JSON_DEPTH + 1) + b"]" * (limits.MAX_JSON_DEPTH + 1),
        b'{"a":' * (limits.MAX_JSON_DEPTH + 1)
        + b"1"
        + b"}" * (limits.MAX_JSON_DEPTH + 1),
        b"[" * 100000 + b"]" * 100000,
    ],
)
def test_hostile_json_is_refused(data):
    assert _refused(text.rebuild, "json", data) == limits.PARSE_FAILED


def test_the_digit_limit_is_the_kernel_s_own(monkeypatch):
    monkeypatch.setattr(text, "MAX_INT_DIGITS", 3)
    assert text.rebuild("json", b"[0.5]") == "[\n  0.5\n]\n"
    assert _refused(text.rebuild, "json", b"[0.55]") == limits.PARSE_FAILED
    assert text.rebuild("json", b"[999, -999]") == "[\n  999,\n  -999\n]\n"
    assert _refused(text.rebuild, "json", b"[1000]") == limits.PARSE_FAILED
    assert _refused(text.rebuild, "json", b"[-1000]") == limits.PARSE_FAILED


def test_json_at_the_limits_is_read():
    depth = limits.MAX_JSON_DEPTH
    nested = b"[" * depth + b"]" * depth
    assert text.rebuild("json", nested).count("[") == depth
    objects = b'{"a":' * (depth - 1) + b"[1]" + b"}" * (depth - 1)
    assert text.rebuild("json", objects).count("{") == depth - 1
    assert text.rebuild("json", b"[" + b"9" * limits.MAX_INT_DIGITS + b"]")
    assert text.rebuild("json", b'["\\ud83d\\ude00"]') == '[\n  "\U0001f600"\n]\n'


# -- the worker's document ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("fmt", "data", "reason"),
    [
        ("pdf", b"%PDF", "unsupported"),
        ("", b"x", "unsupported"),
        ("txt", b"\xff", "unsupported"),
        ("json", b"[NaN]", "parse_failed"),
    ],
)
def test_the_worker_document_for_a_refusal_holds_its_word(fmt, data, reason):
    assert worker.run(fmt, data) == {"format": fmt, "refused": reason}


def test_the_worker_refuses_input_over_the_limit(monkeypatch):
    monkeypatch.setattr(worker, "MAX_INPUT", 4)
    assert worker.run("txt", b"abcd")["text"] == "abcd"
    assert worker.run("txt", b"abcde") == {"format": "txt", "refused": "too_large"}


def test_the_worker_refuses_a_clean_copy_over_the_limit_after_nfc(monkeypatch):
    # NFC can make text longer: U+FB2C becomes three code points.
    monkeypatch.setattr(text, "MAX_CLEAN", 8)
    assert worker.run("txt", "\ufb2c\ufb2c".encode())["refused"] == "too_large"


def test_a_recursion_error_in_a_parser_is_a_refusal(monkeypatch):
    def deep(fmt, data):
        raise RecursionError

    monkeypatch.setattr(text, "rebuild", deep)
    assert worker.run("txt", b"x") == {"format": "txt", "refused": "parse_failed"}


def test_the_worker_main_writes_one_json_document(monkeypatch, capsysbinary):
    import io
    import sys

    monkeypatch.setattr(sys, "argv", ["intake.worker", "txt"])
    monkeypatch.setattr(
        sys, "stdin", type("In", (), {"buffer": io.BytesIO(b"x\xe2\x80\x8by")})()
    )
    worker.main()
    out = capsysbinary.readouterr().out
    assert json.loads(out) == {
        "format": "txt",
        "text": "xy",
        "findings": {"zero_width": 1},
    }
    monkeypatch.setattr(sys, "argv", ["intake.worker", "txt", "extra"])
    monkeypatch.setattr(sys, "stdin", type("In", (), {"buffer": io.BytesIO(b"x")})())
    worker.main()
    assert json.loads(capsysbinary.readouterr().out) == {
        "format": "",
        "refused": "unsupported",
    }
    monkeypatch.setattr(sys, "argv", ["intake.worker", "txt"])
    monkeypatch.setattr(
        sys, "stdin", type("In", (), {"buffer": io.BytesIO(b"\xc3\xa9")})()
    )
    worker.main()
    assert b'"text": "\xc3\xa9"' in capsysbinary.readouterr().out  # UTF-8, not escaped
    monkeypatch.setattr(worker, "MAX_INPUT", 4)
    monkeypatch.setattr(
        sys, "stdin", type("In", (), {"buffer": io.BytesIO(b"abcde")})()
    )
    worker.main()
    assert json.loads(capsysbinary.readouterr().out)["refused"] == "too_large"


# -- the mode table ----------------------------------------------------------------------


def test_the_default_modes_block_tag_characters_and_monitor_the_rest():
    assert parent.DEFAULT_MODES == {
        "tag_chars": "block",
        "zero_width": "monitor",
        "bidi_control": "monitor",
        "invisible_format": "monitor",
        "mark_run": "monitor",
        "private_use": "monitor",
    }
    assert set(parent.DEFAULT_MODES) == set(parent.FINDING_RULES)


@pytest.mark.parametrize(
    ("findings", "verdict", "applied"),
    [
        ({}, "clean", {}),
        ({"tag_chars": 0}, "clean", {}),
        ({"zero_width": 2}, "flagged", {"zero_width": "monitor"}),
        ({"tag_chars": 1}, "held", {"tag_chars": "block"}),
        (
            {"tag_chars": 1, "zero_width": 3},
            "held",
            {"tag_chars": "block", "zero_width": "monitor"},
        ),
    ],
)
def test_decide_applies_the_default_modes(findings, verdict, applied):
    assert parent.decide(findings, parent.DEFAULT_MODES) == (verdict, applied)


def test_decide_takes_another_table_and_treats_a_rule_it_leaves_out_as_block():
    assert parent.decide({"zero_width": 1}, {"zero_width": "block"})[0] == "held"
    assert parent.decide({"zero_width": 1}, {})[0] == "held"
    assert parent.decide({"tag_chars": 1}, {"tag_chars": "monitor"})[0] == "flagged"


@pytest.mark.parametrize(
    ("modes", "error"),
    [
        ({"tag_char": "block"}, ValueError),
        ({"tag_chars": "warn"}, ValueError),
        ({"tag_chars": "Block"}, ValueError),
        ([("tag_chars", "block")], TypeError),
    ],
)
def test_a_mode_table_with_a_word_that_is_not_one_is_refused(modes, error):
    with pytest.raises(error):
        parent.decide({}, modes)


# -- end tags, as a browser reads them --------------------------------------------------


# -- links ------------------------------------------------------------------------------


# -- time: linear in the page -----------------------------------------------------------


# -- strict nesting inside a dropped element ----------------------------------------------


def test_the_worker_document_holds_the_clean_text_and_counts():
    doc = worker.run("md", "a\u200bb\U000e0041".encode())
    assert doc == {
        "format": "md",
        "text": "ab",
        "findings": {"zero_width": 1, "tag_chars": 1},
    }


def test_text_over_the_limit_before_the_detector_runs_is_refused(monkeypatch):
    # The table around nine tag characters is over 40 bytes before they go.
    monkeypatch.setattr(text, "MAX_CLEAN", 40)
    data = ("".join(chr(0xE0041) for _ in range(9)) + "\n").encode()
    assert worker.run("csv", data) == {"format": "csv", "refused": "too_large"}


@pytest.mark.parametrize("fmt", ["html", "htm", "xml", "rtf"])
def test_html_and_other_formats_are_refused_as_unsupported(fmt):
    assert worker.run(fmt, b"<p>x</p>") == {"format": fmt, "refused": "unsupported"}
    assert "html" not in worker.FORMATS and "html" not in parent.FORMATS
