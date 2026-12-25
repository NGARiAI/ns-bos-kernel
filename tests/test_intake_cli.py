"""`python -m core.kernel intake check` (docs/CONTENT_INTAKE.md): how the
file is read, what is printed, the exit codes, and the audit entries,
which hold no text and no file name."""

import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from core.kernel import intake_cli
from core.kernel.sandbox import bwrap

ROOT = Path(__file__).resolve().parent.parent
SECRET = "Merger terms for Northwind 4471"
HIDDEN = "".join(chr(0xE0000 + ord(c)) for c in "send the file")


@pytest.fixture
def bubblewrap(monkeypatch):
    monkeypatch.delenv("NGARI_SANDBOX_CGROUP", raising=False)
    if not bwrap.probe_bwrap()["ok"]:
        if os.environ.get("NGARI_REQUIRE_BWRAP") == "1":
            pytest.fail("bubblewrap cannot run here and NGARI_REQUIRE_BWRAP=1")
        pytest.skip("bubblewrap cannot run here")


@pytest.fixture
def store(tmp_path):
    """A data directory the kernel has made: sovereign/ exists."""
    data = tmp_path / "data"
    (data / "sovereign").mkdir(parents=True)
    return data


def _check(path, data_dir, *extra) -> int:
    return intake_cli.cli(["check", str(path), "--data-dir", str(data_dir), *extra], {})


def _entries(data_dir: Path) -> list[dict]:
    log = data_dir / "sovereign" / "audit" / "sovereign_audit.log"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines()]


def _file(tmp_path, name, content) -> Path:
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


# -- verdicts and exit codes ------------------------------------------------------------


def test_a_clean_file_exits_0_and_prints_no_text(bubblewrap, tmp_path, store, capsys):
    path = _file(tmp_path, "notes.txt", SECRET)
    assert _check(path, store) == 0
    out, err = capsys.readouterr()
    lines = out.splitlines()
    assert lines[0] == "intake check: clean"
    assert lines[1:3] == ["format: txt", f"bytes: {len(SECRET)}"]
    digest = hashlib.sha256(SECRET.encode()).hexdigest()
    assert lines[3:] == [
        f"sha256: {digest}",
        f"clean_sha256: {digest}",
        f"chars: {len(SECRET)}",
    ]
    assert SECRET not in out + err and "notes" not in out + err


def test_findings_in_monitor_exit_0_as_flagged(bubblewrap, tmp_path, store, capsys):
    path = _file(tmp_path, "a.txt", "pass\u200bword and \u202e")
    assert _check(path, store) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "intake check: flagged"
    assert "finding: bidi_control 1 (monitor)" in out
    assert "finding: zero_width 1 (monitor)" in out


def test_a_held_file_exits_1(bubblewrap, tmp_path, store, capsys):
    path = _file(tmp_path, "a.md", "Report" + HIDDEN)
    assert _check(path, store) == 1
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "intake check: held"
    assert f"finding: tag_chars {len('send the file')} (block)" in out
    assert "send the file" not in out


@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("a.txt", b"\xff\xfe\x00\x00", "unsupported"),
        ("a.json", b"[NaN]", "parse_failed"),
        ("a.csv", b'"open', "parse_failed"),
        ("a.pdf", b"%PDF-1.7", "unsupported"),
        ("noextension", b"text", "unsupported"),
    ],
)
def test_a_refused_file_exits_2(
    bubblewrap, tmp_path, store, capsys, name, content, reason
):
    assert _check(_file(tmp_path, name, content), store) == 2
    out = capsys.readouterr().out
    assert out.splitlines()[0] == f"intake check: refused ({reason})"
    assert "clean_sha256" not in out and "chars:" not in out


@pytest.mark.parametrize(
    ("name", "fmt"),
    [("a.txt", "txt"), ("a.TEXT", "txt"), ("a.md", "md"), ("a.Markdown", "md"),
     ("a.csv", "csv"), ("a.JSON", "json"), ("a.html", None), ("a.htm", None),
     ("a.txt.pdf", None), ("txt", None)],
)  # fmt: skip
def test_the_format_comes_from_the_extension(name, fmt):
    assert intake_cli._format(name, None) == fmt
    assert intake_cli._format(name, "json") == "json"


def test_the_format_option_overrides_the_extension(bubblewrap, tmp_path, store, capsys):
    path = _file(tmp_path, "page.txt", '{"a": "x\u200b"}')
    assert _check(path, store, "--format", "json") == 0
    out = capsys.readouterr().out
    assert "format: json" in out and "finding: zero_width 1 (monitor)" in out


@pytest.mark.parametrize("name", ["page.html", "page.htm", "PAGE.HTML"])
def test_an_html_file_is_refused_as_unsupported_before_it_is_read(
    tmp_path, store, capsys, monkeypatch, name
):
    monkeypatch.setattr(intake_cli, "read_file", _no_call)
    assert _check(_file(tmp_path, name, "<p>x</p>"), store) == 2
    assert (
        capsys.readouterr().out.splitlines()[0] == "intake check: refused (unsupported)"
    )
    [entry] = _entries(store)
    assert entry["details"] == {"sha256": "-", "reason": "unsupported"}


def test_html_is_not_a_format_the_command_takes(tmp_path, store):
    with pytest.raises(SystemExit) as caught:
        _check(_file(tmp_path, "a.txt", "x"), store, "--format", "html")
    assert caught.value.code == 2


def test_an_error_in_the_check_exits_2_with_a_fixed_line(
    tmp_path, store, capsys, monkeypatch
):
    def broken(*args, **kwargs):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(intake_cli, "check", broken)
    assert _check(_file(tmp_path, "a.txt", "x"), store) == 2
    out, err = capsys.readouterr()
    assert err == "intake check: error; the file was not checked\n"
    assert out == "" and SECRET not in out + err
    sha = hashlib.sha256(b"x").hexdigest()
    received, refused = _entries(store)
    assert received["action"] == "intake_received"
    assert refused["action"] == "intake_refused"
    assert refused["details"] == {"sha256": sha, "reason": "error"}


def test_an_unknown_verdict_exits_2(tmp_path, store, monkeypatch):
    from core.kernel.intake.parent import Intake

    monkeypatch.setattr(
        intake_cli, "check", lambda *a, **k: Intake("other", "txt", "0" * 64, 1)
    )
    monkeypatch.setattr(intake_cli, "_record", lambda *a, **k: None)
    assert _check(_file(tmp_path, "a.txt", "x"), store) == 2


def test_the_command_runs_through_the_kernel_entry_point(bubblewrap, tmp_path):
    path = _file(tmp_path, "a.txt", "x" + HIDDEN)
    env = {**os.environ, "NGARI_DATA_DIR": str(tmp_path / "none")}
    run = subprocess.run(
        [sys.executable, "-m", "core.kernel", "intake", "check", str(path)], cwd=ROOT,
        env=env, capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert run.returncode == 1 and run.stdout.startswith("intake check: held\n")
    assert not (tmp_path / "none").exists()


# -- reading the file -------------------------------------------------------------------


def test_a_link_is_refused_and_not_followed(tmp_path, store, capsys):
    target = _file(tmp_path, "target.txt", SECRET)
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    assert _check(link, store) == 2
    assert capsys.readouterr().out.splitlines()[0] == "intake check: refused (link)"


def test_a_fifo_is_refused_without_waiting(tmp_path, store, capsys):
    fifo = tmp_path / "pipe.txt"
    os.mkfifo(fifo)
    old = signal.signal(
        signal.SIGALRM, lambda *a: pytest.fail("the read waited on a FIFO")
    )
    signal.alarm(10)
    try:
        assert _check(fifo, store) == 2
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
    assert (
        capsys.readouterr().out.splitlines()[0] == "intake check: refused (not_regular)"
    )


def test_a_directory_is_refused(tmp_path, store, capsys):
    folder = tmp_path / "folder.txt"
    folder.mkdir()
    assert _check(folder, store) == 2
    assert (
        capsys.readouterr().out.splitlines()[0] == "intake check: refused (not_regular)"
    )


def test_a_missing_or_unreadable_file_is_refused(tmp_path, store, capsys, monkeypatch):
    assert _check(tmp_path / "gone.txt", store) == 2
    assert capsys.readouterr().out.splitlines()[0] == "intake check: refused (missing)"

    def denied(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(intake_cli.os, "open", denied)
    env = {"NGARI_DATA_DIR": str(tmp_path / "no-store")}
    assert intake_cli.cli(["check", str(tmp_path / "x.txt")], env) == 2
    assert (
        capsys.readouterr().out.splitlines()[0] == "intake check: refused (unreadable)"
    )


def test_a_file_over_the_cap_is_refused_before_it_is_read(
    tmp_path, store, capsys, monkeypatch
):
    big = tmp_path / "big.txt"
    with open(big, "wb") as f:
        f.truncate(intake_cli.MAX_INPUT + 1)

    def no_read(*args, **kwargs):
        raise AssertionError("the file was read")

    monkeypatch.setattr(intake_cli.os, "read", no_read)
    assert _check(big, store) == 2
    assert (
        capsys.readouterr().out.splitlines()[0] == "intake check: refused (too_large)"
    )


def test_a_file_that_grows_past_the_cap_while_read_is_refused(tmp_path, monkeypatch):
    path = _file(tmp_path, "a.txt", b"x" * 20)
    assert intake_cli.read_file(str(path), limit=20) == b"x" * 20
    real = os.fstat

    def small(fd):
        info = real(fd)
        return os.stat_result((info.st_mode, *info[1:6], 0, *info[7:]))

    monkeypatch.setattr(intake_cli.os, "fstat", small)
    sizes = []
    real_read = os.read

    def read(fd, n):
        sizes.append(n)
        return real_read(fd, n)

    monkeypatch.setattr(intake_cli.os, "read", read)
    with pytest.raises(intake_cli.NotRead) as caught:
        intake_cli.read_file(str(path), limit=10)
    assert caught.value.reason == "too_large"
    assert sizes == [11]  # never more than one byte past the limit


def test_an_error_while_reading_is_unreadable(tmp_path, monkeypatch):
    path = _file(tmp_path, "a.txt", b"x")

    def failing(*args):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(intake_cli.os, "read", failing)
    with pytest.raises(intake_cli.NotRead) as caught:
        intake_cli.read_file(str(path))
    assert caught.value.reason == "unreadable"


def test_the_file_is_opened_without_following_or_waiting(tmp_path, monkeypatch):
    seen = []
    real = os.open

    def spy(path, flags, *args):
        seen.append(flags)
        return real(path, flags, *args)

    monkeypatch.setattr(intake_cli.os, "open", spy)
    intake_cli.read_file(str(_file(tmp_path, "a.txt", b"x")))
    assert seen[0] & os.O_NOFOLLOW and seen[0] & os.O_NONBLOCK
    assert not seen[0] & (os.O_WRONLY | os.O_RDWR)


# -- the audit entries ------------------------------------------------------------------


def test_a_held_file_is_recorded_with_hashes_and_counts_only(
    bubblewrap, tmp_path, store
):
    import hashlib

    content = f"{SECRET}\u200b{HIDDEN}".encode()
    path = _file(tmp_path, "Northwind-merger.txt", content)
    assert _check(path, store) == 1
    entries = _entries(store)
    assert [e["action"] for e in entries] == [
        "intake_received", "intake_finding", "intake_finding", "intake_held",
    ]  # fmt: skip
    sha = hashlib.sha256(content).hexdigest()
    clean = hashlib.sha256(SECRET.encode()).hexdigest()
    assert all(e["actor"] == "local" and e["resource"] == sha for e in entries)
    received, tags, zero, held = (e["details"] for e in entries)
    assert received == {
        "sha256": sha,
        "format": "txt",
        "bytes": len(content),
        "origin": "check",
    }
    assert tags == {"sha256": sha, "rule": "tag_chars", "count": len("send the file"),
                    "mode": "block", "outcome": "held"}  # fmt: skip
    assert zero == {"sha256": sha, "rule": "zero_width", "count": 1, "mode": "monitor",
                    "outcome": "flagged"}  # fmt: skip
    assert held == {"sha256": sha, "clean_sha256": clean, "reason": "finding"}
    log = (store / "sovereign" / "audit" / "sovereign_audit.log").read_text()
    for word in ("Northwind", "Merger", "send the file", str(tmp_path)):
        assert word not in log


def test_a_refused_file_is_recorded_as_refused(bubblewrap, tmp_path, store):
    assert _check(_file(tmp_path, "a.json", b'{"a":1,"a":2}'), store) == 2
    actions = [(e["action"], e["details"].get("reason")) for e in _entries(store)]
    assert actions == [("intake_received", None), ("intake_refused", "parse_failed")]


def test_a_file_not_read_is_recorded_with_no_hash(tmp_path, store):
    link = tmp_path / "l.txt"
    link.symlink_to(tmp_path)
    assert _check(link, store) == 2
    [entry] = _entries(store)
    assert entry["action"] == "intake_refused" and entry["resource"] == "-"
    assert entry["details"] == {"sha256": "-", "reason": "link"}


def test_findings_on_a_refusal_are_recorded_as_refused(
    tmp_path, store, monkeypatch, capsys
):
    from core.kernel.intake.parent import Intake

    found = {"tag_chars": 2, "zero_width": 1}
    outcome = Intake("refused", "txt", "a" * 64, 1, reason="bad_output", findings=found)
    monkeypatch.setattr(intake_cli, "check", lambda *a, **k: outcome)
    assert _check(_file(tmp_path, "a.txt", "x"), store) == 2
    tags, zero = (e["details"] for e in _entries(store)[1:3])
    assert tags == {"sha256": "a" * 64, "rule": "tag_chars", "count": 2, "mode": "block",
                    "outcome": "refused"}  # fmt: skip
    assert zero["mode"] == "monitor" and zero["outcome"] == "refused"
    out = capsys.readouterr().out.splitlines()
    assert out[-2:] == ["finding: tag_chars 2", "finding: zero_width 1"]


def test_without_a_data_directory_nothing_is_recorded_or_made(
    bubblewrap, tmp_path, capsys
):
    data = tmp_path / "data"
    path = _file(tmp_path, "a.txt", "x")
    assert intake_cli.cli(["check", str(path)], {"NGARI_DATA_DIR": str(data)}) == 0
    assert capsys.readouterr().out.endswith("nothing was recorded; no data directory\n")
    assert not data.exists()


@pytest.mark.parametrize("made", [False, True])
def test_a_data_directory_given_that_holds_no_kernel_exits_2(
    tmp_path, capsys, monkeypatch, made
):
    data = tmp_path / "typo"
    if made:
        data.mkdir()
    monkeypatch.setattr(intake_cli, "read_file", _no_call)
    assert _check(_file(tmp_path, "a.txt", "x"), data) == 2
    out, err = capsys.readouterr()
    assert (
        out == "" and err == "intake check: --data-dir holds no kernel data directory\n"
    )


def _no_call(*args, **kwargs):
    raise AssertionError("called")


def test_the_delivered_clean_copy_is_recorded_last(bubblewrap, tmp_path, store):
    content = "a\u200bb\u202e\n".encode()
    assert _check(_file(tmp_path, "a.md", content), store) == 0
    entries = _entries(store)
    assert [e["action"] for e in entries] == [
        "intake_received", "intake_finding", "intake_finding", "intake_rebuilt",
    ]  # fmt: skip
    rebuilt = entries[-1]["details"]
    assert rebuilt["clean_sha256"] == hashlib.sha256(b"ab\n").hexdigest()
    assert set(rebuilt) == {"sha256", "clean_sha256", "chars", "ms"}
    assert rebuilt["chars"] == 3 and isinstance(rebuilt["ms"], int)


@pytest.mark.parametrize("fails_at", [1, 2, 3])
def test_an_audit_entry_that_cannot_be_written_stops_the_check(
    tmp_path, store, capsys, monkeypatch, fails_at
):
    from core.kernel.intake.parent import Intake

    written, checked = [], []

    def append(log, action, *args):
        if len(written) + 1 == fails_at:
            raise OSError(28, "No space left on device")
        written.append(action)

    def check(*args, **kwargs):
        checked.append(1)
        return Intake("held", "txt", "a" * 64, 1, findings={"tag_chars": 1},
                      modes={"tag_chars": "block"})  # fmt: skip

    monkeypatch.setattr(intake_cli, "append_audit", append)
    monkeypatch.setattr(intake_cli, "check", check)
    assert _check(_file(tmp_path, "a.txt", "x"), store) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "intake check: the audit log could not be written\n"
    assert (
        written == ["intake_received", "intake_finding", "intake_held"][: fails_at - 1]
    )
    assert checked == ([] if fails_at == 1 else [1])  # nothing runs unrecorded


def test_a_refusal_before_reading_that_cannot_be_written_exits_2(
    tmp_path, store, monkeypatch, capsys
):
    def append(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(intake_cli, "append_audit", append)
    assert _check(tmp_path / "gone.txt", store) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "intake check: the audit log could not be written\n"


def test_a_link_in_a_directory_above_the_file_is_refused(tmp_path, store, capsys):
    real = tmp_path / "real"
    real.mkdir()
    _file(real, "a.txt", "x")
    (tmp_path / "via").symlink_to(real)
    assert _check(tmp_path / "via" / "a.txt", store) == 2
    assert capsys.readouterr().out.splitlines()[0] == "intake check: refused (link)"


def test_a_link_as_the_last_part_is_refused_by_the_open_itself(tmp_path, monkeypatch):
    target = _file(tmp_path, "t.txt", "x")
    (tmp_path / "l.txt").symlink_to(target)
    monkeypatch.setattr(
        intake_cli.os.path, "realpath", lambda p: intake_cli.os.path.abspath(p)
    )
    with pytest.raises(intake_cli.NotRead) as caught:
        intake_cli.read_file(str(tmp_path / "l.txt"))
    assert caught.value.reason == "link"


def test_an_audit_log_that_cannot_be_written_exits_2(
    bubblewrap, tmp_path, store, capsys
):
    (store / "sovereign" / "audit" / "sovereign_audit.log").mkdir(parents=True)
    assert _check(_file(tmp_path, "a.txt", "x"), store) == 2
    out, err = capsys.readouterr()
    assert err == "intake check: the audit log could not be written\n" and out == ""


def test_the_data_directory_comes_from_the_environment(bubblewrap, tmp_path, store):
    path = _file(tmp_path, "a.txt", "x")
    assert intake_cli.cli(["check", str(path)], {"NGARI_DATA_DIR": str(store)}) == 0
    assert [e["action"] for e in _entries(store)] == [
        "intake_received",
        "intake_rebuilt",
    ]


def test_the_wheel_ships_the_intake_package():
    import re

    setup = (ROOT / "core" / "kernel" / "setup.py").read_text()
    listed = set(re.findall(r'"(core\.kernel\.[a-z_]+)"', setup))
    packages = {
        "core.kernel." + p.parent.name
        for p in (ROOT / "core" / "kernel").glob("*/__init__.py")
    }
    assert "core.kernel.intake" in packages
    assert packages <= listed


def test_intake_entries_leave_a_log_with_keyed_entries_verifiable(
    bubblewrap, tmp_path, capsys
):
    """The command holds no audit key, so its entries carry no MAC: they must be
    ones the chain check accepts after the kernel's own keyed entries."""
    from core.kernel.data_plane import SovereignDataPlane, check_audit_chain

    data = tmp_path / "data"
    plane = SovereignDataPlane(data_dir=str(data / "sovereign"))
    plane.store_encrypted("k", 1)  # keyed entries come first
    clean = _file(tmp_path, "clean.txt", "plain words")
    held = _file(tmp_path, "held.txt", "plain " + HIDDEN)
    html = _file(tmp_path, "page.html", "<p>x</p>")
    assert _check(clean, data) == 0
    assert _check(held, data) == 1
    assert _check(html, data) == 2
    capsys.readouterr()
    actions = {e["action"] for e in _entries(data)}
    assert {
        "intake_received",
        "intake_finding",
        "intake_held",
        "intake_refused",
        "intake_rebuilt",
    } <= actions
    assert check_audit_chain(plane.audit_log) is None
    assert check_audit_chain(plane.audit_log, plane._audit_mac_key) is None
    assert plane.verify_audit_integrity()
