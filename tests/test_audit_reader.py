"""The console's audit reader: bounded pages, a cursor that is an offset of a
line, filters, and details that never carry a secret."""

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core.kernel.data_plane import append_audit, audit_reader

KEY = b"k" * 32


@pytest.fixture
def log(tmp_path):
    return tmp_path / "audit.log"


def write(log, count, action="thing", actor="alice", details=None, key=KEY):
    for n in range(count):
        append_audit(log, action, actor, f"r{n}", {"n": n, **(details or {})}, key)


def page(log, **kw):
    return audit_reader.page(log, **kw)


def test_a_log_that_is_not_there_is_an_empty_page(tmp_path):
    assert page(tmp_path / "none") == {
        "entries": [], "next_cursor": None, "scanned": 0, "size": 0,
    }  # fmt: skip


def test_a_page_holds_at_most_the_limit_and_gives_a_cursor_to_the_next(log):
    write(log, 7)
    first = page(log, limit=3)
    assert [e["resource"] for e in first["entries"]] == ["r0", "r1", "r2"]
    second = page(log, cursor=first["next_cursor"], limit=3)
    assert [e["resource"] for e in second["entries"]] == ["r3", "r4", "r5"]
    last = page(log, cursor=second["next_cursor"], limit=3)
    assert [e["resource"] for e in last["entries"]] == ["r6"]
    assert last["next_cursor"] is None
    assert last["size"] == log.stat().st_size


def test_the_cursor_is_the_offset_of_the_next_line(log):
    write(log, 4)
    first = page(log, limit=2)
    second = page(log, cursor=first["next_cursor"], limit=2)
    assert second["entries"][0]["offset"] == int(first["next_cursor"])
    assert second["entries"][0]["resource"] == "r2"
    again = page(log, cursor=str(second["entries"][0]["offset"]), limit=1)
    assert again["entries"][0]["hash"] == second["entries"][0]["hash"]


def test_a_cursor_inside_a_line_or_past_the_end_or_not_a_number_is_refused(log):
    write(log, 3)
    inside = str(int(page(log, limit=1)["next_cursor"]) + 3)
    for bad in (inside, "99999999", "x", "-1", "1.5", "", " 1", "1" * 16, 5, [1]):
        with pytest.raises(audit_reader.ReaderError):
            page(log, cursor=bad)


@pytest.mark.parametrize("limit", [0, -1, 201, "5", True, None, 1.5])
def test_the_limit_is_a_whole_number_from_1_to_200(log, limit):
    write(log, 1)
    with pytest.raises(audit_reader.ReaderError):
        page(log, limit=limit)


def test_the_limits_at_the_edges_are_taken(log):
    write(log, 3)
    assert len(page(log, limit=1)["entries"]) == 1
    assert len(page(log, limit=200)["entries"]) == 3
    assert audit_reader.PAGE_MAX == 200


def test_an_entry_has_its_stored_fields_and_no_mac(log):
    write(log, 1)
    (entry,) = page(log)["entries"]
    assert set(entry) == {
        "offset", "timestamp", "action", "actor", "resource", "details", "hash",
        "prev_hash", "keyed", "verified", "keyless_unlisted",
    }  # fmt: skip
    assert json.loads(log.read_text())["mac"]
    assert "mac" not in json.dumps(entry)


def test_the_key_id_of_an_entry_is_shown_and_its_key_is_not(log, tmp_path):
    class Ring:
        id = "k1"

    from core.kernel.data_plane import _entry_mac  # noqa: F401

    ring = Ring()
    assert ring.id == "k1"
    line = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "a", "actor": "b",
        "resource": "c", "details": {}, "hash": "h", "prev_hash": "p",
        "key": "k1", "mac": "m",
    }  # fmt: skip
    log.write_text(json.dumps(line) + "\n")
    (entry,) = page(log)["entries"]
    assert entry["key"] == "k1" and "mac" not in entry


def test_filters_by_action_and_actor(log):
    write(log, 2, action="one", actor="alice")
    write(log, 2, action="two", actor="bob")
    write(log, 1, action="one", actor="bob")
    assert len(page(log, action="one")["entries"]) == 3
    assert len(page(log, actor="bob")["entries"]) == 3
    only = page(log, action="one", actor="bob")["entries"]
    assert [e["resource"] for e in only] == ["r0"]
    assert page(log, action="none")["entries"] == []


@pytest.mark.parametrize("value", ["a b", "a;b", "x" * 129, 5, "é", "a\n"])
def test_a_filter_is_a_short_plain_word(log, value):
    write(log, 1)
    for name in ("action", "actor"):
        with pytest.raises(audit_reader.ReaderError):
            page(log, **{name: value})


def test_filters_by_time_take_only_a_time_with_a_zone(log):
    write(log, 3)
    stamps = [json.loads(line)["timestamp"] for line in log.read_text().splitlines()]
    assert len(page(log, since=stamps[1])["entries"]) == 2
    assert len(page(log, until=stamps[1])["entries"]) == 2
    assert len(page(log, since=stamps[1], until=stamps[1])["entries"]) == 1
    assert page(log, since="2999-01-01T00:00:00+00:00")["entries"] == []
    edge = ("0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59")
    for bad in ("2026-01-01T00:00:00", "yesterday", 5, "x" * 41, *edge):
        for name in ("since", "until"):
            with pytest.raises(audit_reader.ReaderError):
                page(log, **{name: bad})


@pytest.mark.parametrize("name", ["since", "until"])
@pytest.mark.parametrize("zulu", ["Z", "z"])
def test_a_time_with_a_trailing_z_is_the_same_instant_as_the_zero_offset(
    log, name, zulu
):
    write(log, 3)
    stamps = [json.loads(line)["timestamp"] for line in log.read_text().splitlines()]
    cut = datetime.fromisoformat(stamps[1]).astimezone(timezone.utc)
    spelled = cut.strftime("%Y-%m-%dT%H:%M:%S") + zulu
    plain = cut.strftime("%Y-%m-%dT%H:%M:%S") + "+00:00"
    assert audit_reader._moment(spelled, name) == audit_reader._moment(plain, name)
    assert audit_reader._moment(spelled, name).utcoffset().total_seconds() == 0
    assert page(log, **{name: spelled}) == page(log, **{name: plain})


@pytest.mark.parametrize(
    "bad",
    [
        "2026-01-01T00:00:00",  # no zone
        "2026-01-01T00:00:00ZZ",
        "2026-01-01T00:00:00+00:00Z",
        "2026-01-01T00:00:00 Z",
        "2026-01-01T00:00:00Z ",
        "2026-01-01TZ",
        "Z",
        "z",
        "",
        "2026-01-01Z",
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
    ],
)
def test_a_trailing_z_loosens_nothing_else(bad):
    with pytest.raises(audit_reader.ReaderError):
        audit_reader._moment(bad, "since")


def python310():
    for found in (os.environ.get("NGARI_PYTHON310"), shutil.which("python3.10")):
        if found and Path(found).exists():
            return found
    return None


PROBE = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location('reader', sys.argv[1])\n"
    "mod = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(mod)\n"
    "for text in sys.argv[2:]:\n"
    "    try:\n"
    "        print(mod._moment(text, 'since').isoformat())\n"
    "    except mod.ReaderError:\n"
    "        print('refused')\n"
)


def test_a_trailing_z_is_read_on_python_3_10():
    """Run under 3.10 whenever one is installed (NGARI_PYTHON310 names it); CI
    runs the whole suite on 3.10, where the same parse is exercised."""
    interpreter = python310()
    if interpreter is None and sys.version_info[:2] == (3, 10):
        interpreter = sys.executable
    if interpreter is None:
        pytest.skip("no Python 3.10 is installed")
    out = subprocess.run(
        [
            interpreter, "-I", "-c", PROBE, audit_reader.__file__,
            "2026-12-17T10:00:00Z", "2026-12-17T10:00:00z",
            "2026-12-17T10:00:00+00:00", "2026-12-17T10:00:00",
            "2026-12-17T10:00:00ZZ",
        ],
        capture_output=True, text=True, check=True, timeout=60,
    )  # fmt: skip
    assert out.stdout.split() == [
        "2026-12-17T10:00:00+00:00",
        "2026-12-17T10:00:00+00:00",
        "2026-12-17T10:00:00+00:00",
        "refused",
        "refused",
    ]


def test_the_tail_is_the_last_matches_oldest_first(log):
    write(log, 5, action="a")
    write(log, 3, action="b")
    tail = page(log, cursor="end", limit=2)
    assert [e["resource"] for e in tail["entries"]] == ["r1", "r2"]
    assert tail["next_cursor"] is None
    matching = page(log, cursor="end", limit=10, action="a")
    assert [e["resource"] for e in matching["entries"]] == [
        "r0",
        "r1",
        "r2",
        "r3",
        "r4",
    ]


def test_the_tail_reads_only_the_last_window_and_starts_on_a_whole_line(
    log, monkeypatch
):
    write(log, 20)
    size = log.stat().st_size
    monkeypatch.setattr(audit_reader, "SCAN_BYTES", size // 3)
    tail = page(log, cursor="end", limit=200)
    assert 0 < len(tail["entries"]) < 20
    assert tail["entries"][-1]["resource"] == "r19"
    assert tail["scanned"] <= size // 3
    assert all(e["hash"] for e in tail["entries"])


def test_a_call_reads_at_most_the_scan_bytes_and_says_where_to_go_on(log, monkeypatch):
    write(log, 30, action="x")
    write(log, 1, action="wanted")
    monkeypatch.setattr(audit_reader, "SCAN_BYTES", 2000)
    result = page(log, action="wanted")
    assert result["entries"] == [] and result["next_cursor"] is not None
    assert 2000 <= result["scanned"] < 2000 + 600
    cursor, found = result["next_cursor"], []
    for _ in range(100):
        result = page(log, cursor=cursor, action="wanted")
        found += result["entries"]
        cursor = result["next_cursor"]
        if cursor is None:
            break
    assert [e["action"] for e in found] == ["wanted"]


def test_a_page_is_cut_before_it_is_over_the_reply_size(log, monkeypatch):
    write(log, 6, details={"pad": "x" * 600})
    monkeypatch.setattr(audit_reader, "REPLY_BYTES", 4000)
    first = page(log, limit=200)
    assert 1 <= len(first["entries"]) < 6 and first["next_cursor"] is not None
    got = list(first["entries"])
    cursor = first["next_cursor"]
    while cursor:
        part = page(log, cursor=cursor, limit=200)
        got += part["entries"]
        cursor = part["next_cursor"]
    assert [e["resource"] for e in got] == [f"r{n}" for n in range(6)]
    tail = page(log, cursor="end", limit=200)
    assert 1 <= len(tail["entries"]) < 6 and tail["entries"][-1]["resource"] == "r5"


def test_an_entry_too_large_for_a_page_is_shown_as_withheld(log, monkeypatch):
    write(log, 1, details={"pad": "x" * 4000})
    monkeypatch.setattr(audit_reader, "REPLY_BYTES", 2000)
    (item,) = page(log)["entries"]
    assert item == {"offset": 0, "withheld": "too large"}


def test_a_line_over_the_line_limit_and_a_line_that_is_not_an_entry_are_shown(
    log, monkeypatch
):
    write(log, 1)
    write(log, 1, details={"pad": "x" * 3000})
    first, second = log.read_text().splitlines(keepends=True)
    log.write_text(first + "not json\n" + second)
    monkeypatch.setattr(audit_reader, "LINE_MAX", 1000)
    items = page(log)["entries"]
    assert [i.get("withheld") for i in items] == [None, "not an entry", "line too long"]
    assert [i["offset"] for i in items] == sorted(i["offset"] for i in items)
    tail = page(log, cursor="end")["entries"]
    assert [i.get("withheld") for i in tail] == [None, "not an entry", "line too long"]


def test_blank_lines_are_skipped(log):
    write(log, 1)
    with open(log, "ab") as f:
        f.write(b"\n\n")
    write(log, 1)
    assert len(page(log)["entries"]) == 2


def test_a_tail_a_crash_cut_short_is_not_read(log):
    write(log, 2)
    with open(log, "ab") as f:
        f.write(b'{"timestamp": "2026-01-01T00:00:00+00:00", "acti')
    result = page(log)
    assert len(result["entries"]) == 2 and result["next_cursor"] is None
    assert result["size"] < log.stat().st_size


@pytest.mark.parametrize(
    "name",
    ["pin", "PIN", "user_pin", "password", "passphrase", "secret", "api-secret",
     "cookie", "csrf", "csrf_token", "token", "seed", "private", "privkey",
     "key_material", "confirm_code", "code", "mac"],
)  # fmt: skip
def test_a_field_named_for_a_secret_is_withheld(log, name):
    write(log, 1, details={name: "value-that-must-not-show"})
    (entry,) = page(log)["entries"]
    assert entry["details"][name] == audit_reader.WITHHELD
    assert "value-that-must-not-show" not in json.dumps(entry)


def test_a_field_with_an_ordinary_name_is_shown(log):
    write(log, 1, details={"pinning_sha256": "ab", "session": "s", "fingerprint": "f"})
    (entry,) = page(log)["entries"]
    assert entry["details"]["pinning_sha256"] == "ab"
    assert entry["details"]["session"] == "s"


@pytest.mark.parametrize(
    "value",
    [
        "-----" + "BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        "-----" + "BEGIN CERTIFICATE-----",
        "some PRIVATE KEY text",
        "a" * 43 + "=",
        "AbCd_-" * 7 + "A" + "=",
    ],
)
def test_a_string_that_is_a_pem_or_a_fernet_key_is_withheld(log, value):
    write(log, 1, details={"note": value, "list": [value], "deep": {"x": value}})
    (entry,) = page(log)["entries"]
    assert entry["details"]["note"] == audit_reader.WITHHELD
    assert entry["details"]["list"] == [audit_reader.WITHHELD]
    assert entry["details"]["deep"] == {"x": audit_reader.WITHHELD}


def test_a_hash_a_fingerprint_and_a_base64_value_of_another_length_are_shown(log):
    value = "a" * 64
    write(log, 1, details={"hash": value, "other": "a" * 44, "three": "a" * 42 + "="})
    (entry,) = page(log)["entries"]
    assert entry["details"] == {
        "n": 0, "hash": value, "other": "a" * 44, "three": "a" * 42 + "=",
    }  # fmt: skip


def test_details_nested_beyond_the_depth_are_withheld(log):
    deep = value = {}
    for _ in range(12):
        value["x"] = {}
        value = value["x"]
    value["x"] = "end"
    write(log, 1, details={"deep": deep})
    text = json.dumps(page(log)["entries"])
    assert audit_reader.WITHHELD in text and "end" not in text


def test_a_reader_never_holds_the_log_against_an_append(log):
    write(log, 2)
    page(log)
    write(log, 1)
    assert len(page(log)["entries"]) == 3


def test_the_cursor_at_the_end_of_the_log_is_an_empty_last_page(log):
    write(log, 2)
    size = log.stat().st_size
    assert page(log, cursor=str(size)) == {
        "entries": [], "next_cursor": None, "scanned": 0, "size": size,
    }  # fmt: skip
    with pytest.raises(audit_reader.ReaderError):
        page(log, cursor=str(size + 1))


def test_an_entry_over_a_quarter_of_a_page_is_withheld_and_one_under_it_is_shown(
    log, monkeypatch
):
    write(log, 1, details={"pad": "x" * 600})
    monkeypatch.setattr(audit_reader, "REPLY_BYTES", 4000)
    assert "withheld" not in page(log)["entries"][0]
    monkeypatch.setattr(audit_reader, "REPLY_BYTES", 3000)
    assert page(log)["entries"][0]["withheld"] == "too large"


def test_details_are_shown_to_the_depth_limit_and_withheld_below_it(log):
    def nested(levels):
        value = "leaf"
        for _ in range(levels):
            value = {"x": value}
        return value

    shown = audit_reader.scrub(nested(audit_reader.MAX_DEPTH))
    for _ in range(audit_reader.MAX_DEPTH):
        shown = shown["x"]
    assert shown == "leaf"
    deeper = audit_reader.scrub(nested(audit_reader.MAX_DEPTH + 1))
    for _ in range(audit_reader.MAX_DEPTH):
        deeper = deeper["x"]
    assert deeper == {"x": audit_reader.WITHHELD}


# -- a log that is damaged or that changes under the read ----------------------------------


def raw(log, *lines):
    with open(log, "ab") as f:
        f.writelines(text + b"\n" for text in lines)


def between(log, after, *lines):
    """The log with lines put in after its first `after` lines, as damage in
    the middle of a log that the writer would not have left."""
    held = log.read_bytes().splitlines(keepends=True)
    extra = [text + b"\n" for text in lines]
    log.write_bytes(b"".join(held[:after] + extra + held[after:]))


def test_an_entry_with_no_time_that_reads_is_left_out_of_a_filter_by_time(log):
    write(log, 1)
    raw(
        log,
        b'{"hash": "h1", "action": "thing", "actor": "alice", "resource": "x"}',
        b'{"hash": "h2", "timestamp": "yesterday", "action": "thing"}',
        b'{"hash": "h3", "timestamp": 7, "action": "thing"}',
    )
    assert len(page(log)["entries"]) == 4
    for kw in ({"since": "2000-01-01T00:00:00Z"}, {"until": "2999-01-01T00:00:00Z"}):
        got = page(log, **kw)["entries"]
        assert [e["resource"] for e in got] == ["r0"], kw


def test_an_entry_time_written_with_z_is_read_as_utc_in_a_filter_by_time(log):
    raw(
        log,
        b'{"hash": "h1", "timestamp": "2026-06-01T00:00:00Z", "resource": "z"}',
        b'{"hash": "h2", "timestamp": "2026-06-01T00:00:00ZZ", "resource": "zz"}',
        b'{"hash": "h3", "timestamp": "2026-06-01T00:00:00z", "resource": "low"}',
        b'{"hash": "h4", "timestamp": "2026-06-01Z", "resource": "date"}',
        b'{"hash": "h5", "timestamp": "20260601T000000Z", "resource": "basic"}',
        b'{"hash": "h6", "timestamp": "2026-06-01T00:00:00+0000", "resource": "off"}',
        b'{"hash": "h7", "timestamp": "2026-06-01T00:00:00.5Z", "resource": "frac"}',
    )

    def seen(**kw):
        return [e["resource"] for e in page(log, **kw)["entries"]]

    assert seen(since="2026-05-31T23:59:59Z", until="2026-06-01T00:00:01Z") == ["z"]
    assert seen(since="2026-06-01T00:00:01Z") == []
    assert seen(until="2026-05-31T23:59:59+00:00") == []


def test_an_entry_time_at_the_edge_of_the_calendar_does_not_fail_a_page(log):
    raw(
        log,
        b'{"hash": "h1", "timestamp": "0001-01-01T00:00:00+01:00", "resource": "lo"}',
        b'{"hash": "h2", "timestamp": "9999-12-31T23:59:59-01:00", "resource": "hi"}',
        b'{"hash": "h3", "timestamp": "2026-06-01T00:00:00+00:00", "resource": "ok"}',
    )
    for cursor in (None, audit_reader.TAIL):
        got = page(log, since="2026-01-01T00:00:00Z", cursor=cursor)
        assert [e["resource"] for e in got["entries"]] == ["ok"]


def test_an_entry_time_with_no_zone_is_read_as_utc_whatever_the_host_zone(
    log, monkeypatch
):
    import time

    raw(log, b'{"hash": "h1", "timestamp": "2026-06-01T03:00:00", "resource": "n"}')
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    try:
        since = "2026-06-01T02:00:00Z"
        assert len(page(log, since=since, until="2026-06-01T04:00:00Z")["entries"]) == 1
        assert page(log, until="2026-06-01T02:59:59Z")["entries"] == []
    finally:
        monkeypatch.undo()
        time.tzset()


def test_a_tail_skips_blank_lines_and_a_log_cut_inside_a_blank_run(log):
    write(log, 2)
    raw(log, b"", b"   ")
    write(log, 1)
    raw(log, b"")
    got = page(log, cursor=audit_reader.TAIL)["entries"]
    assert [e["resource"] for e in got] == ["r0", "r1", "r0"]


def test_a_first_line_that_is_not_an_entry_is_a_problem_with_no_first_hash(log):
    for first in (b"not json", b'{"x": 1}', b"[]", b"7", b'{"hash": 5}'):
        log.unlink(missing_ok=True)
        write(log, 2)
        between(log, 0, first)
        reason, head, _tail, _count = audit_reader.verify(log, KEY)
        assert reason is not None, first
        assert head is None or head == 5, first
    assert audit_reader.verify(log.parent / "none", KEY) == (None, None, None, 0)


def test_a_log_that_ends_in_bytes_that_are_not_an_entry_does_not_verify(log):
    write(log, 2)
    assert audit_reader.verify(log, KEY)[0] is None
    with open(log, "ab") as f:
        f.write(b'{"timestamp": "2026-01-01T00:00:00+00:00", "acti')
    reason, head, tail, count = audit_reader.verify(log, KEY)
    assert reason == "unreadable entry" and count == 2 and head and tail


def test_entries_that_do_not_read_have_no_hash_and_blank_lines_are_not_entries(log):
    write(log, 2)
    between(log, 1, b"", b"not json", b"[]", b'{"hash": 7}')
    hashes = [e["hash"] for e in page(log)["entries"] if "hash" in e]
    got = audit_reader.entry_hashes_at(log, [1, 2, 3, 4, 5, 6, 9])
    assert got == {1: hashes[0], 2: None, 3: None, 4: None, 5: hashes[-1]}
    assert audit_reader.entry_hash_at(log, 2) is None
    assert audit_reader.entry_hash_at(log, 5) == hashes[-1]


def test_an_entry_that_does_not_read_is_none_and_a_blank_line_is_not_counted(log):
    write(log, 2)
    between(log, 1, b"", b"not json", b"[1]", b'"text"')
    assert audit_reader.entry_at(log, 1)["resource"] == "r0"
    assert audit_reader.entry_at(log, 2) is None  # not json
    assert audit_reader.entry_at(log, 3) is None  # not an object
    assert audit_reader.entry_at(log, 4) is None
    assert audit_reader.entry_at(log, 5)["resource"] == "r1"
    assert audit_reader.entry_at(log, 6) is None
    assert audit_reader.entry_at(log, 0) is None
    assert audit_reader.entry_at(log.parent / "none", 1) is None


def test_a_set_aside_line_that_does_not_read_is_passed_over(log):
    append_audit(log, "audit_checkpoints_set_aside", "kernel", "a", {"n": 1}, KEY)
    append_audit(log, "thing", "kernel", "b", {}, KEY)
    between(log, 1, b'{"action": "audit_checkpoints_set_aside", "details": broken')
    between(log, 2, b'[1, "action": "audit_checkpoints_set_aside"]')
    end, found = audit_reader.last_set_aside(log)
    assert end == log.stat().st_size
    assert found["resource"] == "a" and found["details"] == {"n": 1}
    assert audit_reader.last_set_aside(log.parent / "none") == (0, None)


@pytest.mark.parametrize("which", ["hashes", "entry", "checkpoint", "set_aside"])
def test_a_log_shorter_than_the_end_found_is_read_as_far_as_it_goes(
    log, monkeypatch, which
):
    write(log, 2)
    real = audit_reader._snapshot

    def beyond(path):
        f, end, trailing = real(path)
        return f, end + 4096, trailing  # the log was cut after the end was found

    monkeypatch.setattr(audit_reader, "_snapshot", beyond)
    if which == "hashes":
        assert sorted(audit_reader.entry_hashes_at(log, [1, 2, 3, 4])) == [1, 2]
    elif which == "entry":
        assert audit_reader.entry_at(log, 3) is None
    elif which == "checkpoint":
        assert audit_reader.has_checkpoint_entry(log) is False
    else:
        assert audit_reader.last_set_aside(log)[1] is None


def test_a_log_that_cannot_be_examined_is_closed_and_the_failure_is_raised(
    log, monkeypatch
):
    write(log, 1)
    from core.kernel import data_plane

    opened = []
    real_open = open

    def tracking(*args, **kwargs):
        f = real_open(*args, **kwargs)
        opened.append(f)
        return f

    def broken(f):
        raise OSError("cannot read")

    monkeypatch.setattr(audit_reader, "open", tracking, raising=False)
    monkeypatch.setattr(data_plane, "_last_entry", broken)
    with pytest.raises(OSError, match="cannot read"):
        page(log)
    with pytest.raises(OSError, match="cannot read"):
        audit_reader.verify(log, KEY)
    assert len(opened) == 2 and all(f.closed for f in opened)
