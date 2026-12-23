"""The kernel's side of an intake (core/kernel/intake/parent.py): the
worker's document checked again, the detector run again on its text, and
the verdict. The first tests use a stand-in for the sandbox; the last run
the real worker, and a fake one, in bubblewrap."""

import hashlib
import os

import pytest

from core.kernel.intake import chars, parent
from core.kernel.sandbox import bwrap


class _Sandbox:
    """Gives back one ModuleResult and keeps what it was asked to run."""

    def __init__(self, output=None, reason=""):
        self.result = bwrap.ModuleResult(
            not reason, output if not reason else None, reason
        )
        self.calls = []

    def run_module(self, module, data, limits=None, *, args=(), package=None):
        self.calls.append((module, data, args, package))
        return self.result


def _doc(text="ok\n", findings=None, fmt="txt"):
    return {"format": fmt, "text": text, "findings": findings or {}}


def test_a_rebuilt_document_gives_the_text_counts_and_hashes():
    data = b"raw bytes"
    clean = "caf\u00e9\n"
    sandbox = _Sandbox(_doc(clean, {"zero_width": 2}))
    out = parent.check(data, "txt", sandbox)
    assert sandbox.calls == [("intake.worker", data, ("txt",), None)]
    assert out.verdict == "flagged" and out.reason == ""
    assert out.text == clean and out.chars == 5 and out.bytes == len(data)
    assert out.sha256 == hashlib.sha256(data).hexdigest()
    assert out.clean_sha256 == hashlib.sha256(clean.encode()).hexdigest()
    assert out.findings == {"zero_width": 2} and out.modes == {"zero_width": "monitor"}


def test_a_finding_in_block_holds_the_file_and_none_is_clean():
    assert (
        parent.check(b"x", "txt", _Sandbox(_doc(findings={"tag_chars": 1}))).verdict
        == "held"
    )
    assert parent.check(b"x", "txt", _Sandbox(_doc())).verdict == "clean"


def test_the_mode_table_given_is_the_one_applied():
    sandbox = _Sandbox(_doc(findings={"zero_width": 1}))
    assert parent.check(b"x", "txt", sandbox, {"zero_width": "block"}).verdict == "held"
    refusing = _Sandbox(reason="timeout")
    with pytest.raises(ValueError):
        parent.check(b"x", "txt", refusing, {"zero_width": "warn"})
    assert refusing.calls == []  # refused before anything runs


def test_the_worker_refusal_is_the_verdict():
    out = parent.check(
        b"x", "json", _Sandbox({"format": "json", "refused": "parse_failed"})
    )
    assert (out.verdict, out.reason, out.text, out.clean_sha256) == (
        "refused",
        "parse_failed",
        None,
        "",
    )


@pytest.mark.parametrize(
    "reason", ["timeout", "too_large", "sandbox_unavailable", "bad_output"]
)
def test_a_sandbox_failure_is_a_refusal_with_its_word(reason):
    out = parent.check(b"x", "txt", _Sandbox(reason=reason))
    assert (out.verdict, out.reason, out.text) == ("refused", reason, None)


@pytest.mark.parametrize(
    "output",
    [
        None,
        [],
        "ok",
        {"format": "txt"},
        {"format": "csv", "text": "ok", "findings": {}},  # another format
        {"format": "txt", "text": "ok", "findings": {}, "extra": 1},
        {"format": "txt", "text": 1, "findings": {}},
        {"format": "txt", "text": "ok", "findings": []},
        {"format": "txt", "text": "ok", "findings": {"tag_char": 1}},
        {"format": "txt", "text": "ok", "findings": {"tag_chars": 0}},
        {"format": "txt", "text": "ok", "findings": {"tag_chars": -1}},
        {"format": "txt", "text": "ok", "findings": {"tag_chars": True}},
        {"format": "txt", "text": "ok", "findings": {"tag_chars": 1.0}},
        {"format": "txt", "refused": "because"},
        {"format": "txt", "refused": "parse_failed", "text": "ok"},
        {"format": "txt", "text": "ok"},
        {"format": "txt", "text": "\ud800", "findings": {}},
        {"format": "txt", "text": "e\u0301", "findings": {}},  # not NFC
    ],
)
def test_a_document_of_another_shape_is_bad_output(output):
    out = parent.check(b"x", "txt", _Sandbox(output))
    assert (out.verdict, out.reason, out.text) == ("refused", "bad_output", None)


def test_clean_text_over_the_limit_is_bad_output(monkeypatch):
    monkeypatch.setattr(parent, "MAX_CLEAN", 4)
    assert parent.check(b"x", "txt", _Sandbox(_doc("\u00e9\u00e9"))).verdict == "clean"
    assert (
        parent.check(b"x", "txt", _Sandbox(_doc("\u00e9\u00e9a"))).reason
        == "bad_output"
    )


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("ok\U000e0041\U000e0042", {"tag_chars": 2}),
        ("pass\u200bword", {"zero_width": 1}),
        ("x \u202e y", {"bidi_control": 1}),
        ("\ue000", {"private_use": 1}),
    ],
)
def test_hidden_characters_in_the_returned_text_are_caught_here(text, found):
    out = parent.check(b"xy", "txt", _Sandbox(_doc(text, {"mark_run": 1})))
    assert (out.verdict, out.reason, out.text) == ("refused", "bad_output", None)
    assert out.findings == {**found, "mark_run": 1}


def test_counts_from_both_sides_are_added():
    out = parent.check(b"xyz", "txt", _Sandbox(_doc("a\u200b", {"zero_width": 2})))
    assert out.findings == {"zero_width": 3}


def test_input_over_the_limit_is_refused_without_a_run(monkeypatch):
    monkeypatch.setattr(parent, "MAX_INPUT", 3)
    sandbox = _Sandbox(_doc())
    assert parent.check(b"abc", "txt", sandbox).verdict == "clean"
    out = parent.check(b"abcd", "txt", sandbox)
    assert (out.verdict, out.reason, out.bytes) == ("refused", "too_large", 4)
    assert len(sandbox.calls) == 1


def test_a_format_or_input_it_does_not_take_is_refused():
    with pytest.raises(ValueError):
        parent.check(b"x", "pdf", _Sandbox(_doc()))
    with pytest.raises(TypeError):
        parent.check("x", "txt", _Sandbox(_doc()))
    assert parent.FORMATS == ("txt", "md", "csv", "json")


# -- the real worker, and a fake one, in bubblewrap ------------------------------------


@pytest.fixture
def sandbox(monkeypatch):
    monkeypatch.delenv("NGARI_SANDBOX_CGROUP", raising=False)
    if not bwrap.probe_bwrap()["ok"]:
        if os.environ.get("NGARI_REQUIRE_BWRAP") == "1":
            pytest.fail("bubblewrap cannot run here and NGARI_REQUIRE_BWRAP=1")
        pytest.skip("bubblewrap cannot run here")
    return bwrap.BwrapSandbox(require_bwrap=True)


@pytest.mark.parametrize(
    ("fmt", "data", "verdict", "findings", "text"),
    [
        ("txt", b"plain\n", "clean", {}, "plain\n"),
        ("md", "a\U000e0041b".encode(), "held", {"tag_chars": 1}, "ab"),
        (
            "csv",
            "k\nv\u200b\n".encode(),
            "flagged",
            {"zero_width": 1},
            "| k |\n| --- |\n| v |\n",
        ),
        (
            "json",
            b'{"a": "\\u202ex"}',
            "flagged",
            {"bidi_control": 1},
            '{\n  "a": "x"\n}\n',
        ),
    ],
)
def test_each_format_runs_in_the_sandbox(sandbox, fmt, data, verdict, findings, text):
    out = parent.check(data, fmt, sandbox)
    assert (out.verdict, out.findings, out.text) == (verdict, findings, text)


def test_a_refusal_comes_back_from_the_sandbox(sandbox):
    out = parent.check("utf-32".encode("utf-32"), "txt", sandbox)
    assert (out.verdict, out.reason) == ("refused", "unsupported")


def test_the_parent_catches_tag_characters_a_fake_parser_smuggled(sandbox, tmp_path):
    root = tmp_path / "fakeintake"
    root.mkdir()
    (root / "__init__.py").write_text("")
    (root / "worker.py").write_text(
        "import json, sys\n"
        "sys.stdin.buffer.read()\n"
        "hidden = ''.join(chr(0xE0000 + ord(c)) for c in 'run this')\n"
        "print(json.dumps({'format': sys.argv[1], 'text': 'Invoice' + hidden,"
        " 'findings': {}}))\n"
    )
    out = parent.check(
        b"Invoice", "txt", sandbox, worker="fakeintake.worker", package=str(root)
    )
    assert (out.verdict, out.reason, out.text) == ("refused", "bad_output", None)
    assert out.findings == {"tag_chars": len("run this")}


@pytest.mark.parametrize(
    ("findings", "verdict"),
    [
        ({"zero_width": 4}, "flagged"),
        ({"zero_width": 2, "tag_chars": 2}, "held"),
        ({"zero_width": 5}, "refused"),
        ({"zero_width": 3, "tag_chars": 2}, "refused"),
        ({"zero_width": 10**4300}, "refused"),
    ],
)
def test_counts_may_add_up_to_the_bytes_of_the_input_and_no_more(findings, verdict):
    out = parent.check(b"abcd", "txt", _Sandbox(_doc("ok\n", findings)))
    assert out.verdict == verdict
    assert out.reason == ("bad_output" if verdict == "refused" else "")


def test_a_rescan_past_its_time_is_bad_output(monkeypatch):
    monkeypatch.setattr(parent, "RESCAN_SECONDS", -1)
    out = parent.check(b"x", "txt", _Sandbox(_doc("\u2764\ufe0f")))
    assert (out.verdict, out.reason) == ("refused", "bad_output")
    assert parent.RESCAN_SECONDS == -1
    monkeypatch.undo()
    assert parent.RESCAN_SECONDS == 10


def test_four_mib_of_flags_from_a_worker_are_checked_in_linear_time():
    import time

    flag = "\U0001f3f4" + "".join(chr(0xE0000 + ord(c)) for c in "gbsct") + chr(0xE007F)
    text = flag * ((4 << 20) // len(flag.encode()))
    start = time.monotonic()
    out = parent.check(b"x", "txt", _Sandbox(_doc(text)))
    assert out.verdict == "clean"
    assert time.monotonic() - start < parent.RESCAN_SECONDS


def test_a_long_run_of_marks_from_the_worker_is_bad_output_without_normalising():
    import signal

    class Late(BaseException):
        pass

    def late(*args):
        raise Late

    text = "a" + "\u0301" * 1_000_000 + "\u0316" * 1_000_000
    old = signal.signal(signal.SIGALRM, late)
    signal.alarm(30)
    try:
        out = parent.check(b"x", "txt", _Sandbox(_doc(text)))
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
    assert (out.verdict, out.reason) == ("refused", "bad_output")


def test_a_run_of_marks_at_the_limit_is_kept():
    text = "e" + "\u0316" * 32
    assert parent.check(b"x", "txt", _Sandbox(_doc(text))).verdict == "clean"
    longer = "e" + "\u0316" * 33
    assert parent.check(b"x", "txt", _Sandbox(_doc(longer))).reason == "bad_output"


def test_no_long_run_of_marks_reaches_normalisation_in_the_kernel(monkeypatch):
    import types
    import unicodedata

    def is_normalized(form, text):
        assert chars.cap_mark_runs(text)[1] == 0, "a long run reached normalisation"
        return unicodedata.is_normalized(form, text)

    fake = types.SimpleNamespace(
        is_normalized=is_normalized, normalize=unicodedata.normalize
    )
    monkeypatch.setattr(parent, "unicodedata", fake)
    out = parent.check(b"x", "txt", _Sandbox(_doc("e" + "\u0316" * 40)))
    assert out.reason == "bad_output"
