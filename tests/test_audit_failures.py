"""An audit entry that cannot be written (docs/AUDIT_LOG.md): the failure
reaches the caller, is counted where a report and `audit verify` see it, and
is written into the log as a gap once the log can be written again."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from core.kernel import data_plane
from core.kernel.data_plane import (
    ALWAYS_KEYED,
    APPENDS_FAILED,
    SovereignDataPlane,
    append_audit,
    audit_cli,
    audit_failures,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
NONE = {"count": 0, "first": None, "last": None}


@pytest.fixture(autouse=True)
def no_count_left_in_this_process():
    data_plane._UNWRITTEN.clear()
    yield
    data_plane._UNWRITTEN.clear()


@pytest.fixture
def plane(tmp_path):
    return SovereignDataPlane(str(tmp_path / "sovereign"))


@pytest.fixture
def full_disk(monkeypatch):
    """Entries cannot be written while this is on."""

    def turn(on: bool):
        if not on:
            monkeypatch.undo()
            return

        def refuse(*args, **kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(data_plane, "_write_entry", refuse)

    return turn


def _entries(plane):
    return [json.loads(line) for line in plane.audit_log.read_text().splitlines()]


def _marker(plane):
    return plane.audit_log.with_name("append-failed.json")


# -- counted -------------------------------------------------------------------------


def test_a_failed_append_reaches_the_caller_and_is_counted(plane, full_disk):
    before = _entries(plane)
    full_disk(True)
    with pytest.raises(OSError, match="No space left"):
        plane.store_encrypted("report", {"n": 1})
    lost = audit_failures(plane.audit_log)
    assert lost["count"] == 1 and lost["first"] == lost["last"]
    assert lost["first"].endswith("+00:00")
    assert _entries(plane) == before
    marker = _marker(plane)
    assert json.loads(marker.read_text()) == lost  # a count and two times, no entry
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600


def test_each_failure_adds_to_the_count(plane, full_disk):
    full_disk(True)
    with pytest.raises(OSError):
        plane.record("task_created", "kernel", "t1", {})
    earliest = audit_failures(plane.audit_log)["first"]
    for _ in range(2):
        with pytest.raises(OSError):
            plane.record("task_created", "kernel", "t1", {})
    lost = audit_failures(plane.audit_log)
    assert lost["count"] == 3
    assert lost["first"] == earliest and lost["last"] > earliest


def test_a_log_with_no_failed_append_reports_none(plane):
    assert audit_failures(plane.audit_log) == NONE
    assert not _marker(plane).exists()


def test_a_call_refused_for_its_arguments_is_not_a_failed_append(plane):
    with pytest.raises(TypeError):
        plane.record("", "kernel", "x", {})
    assert audit_failures(plane.audit_log) == NONE


def test_a_count_the_disk_refuses_too_is_kept_by_the_process(
    plane, full_disk, monkeypatch
):
    full_disk(True)
    real_open = os.open

    def no_new_files(path, flags, *args, **kwargs):
        if "append-failed" in str(path):
            raise OSError(28, "No space left on device")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", no_new_files)
    with pytest.raises(OSError):
        plane.store_encrypted("report", 1)
    assert not _marker(plane).exists()
    assert audit_failures(plane.audit_log)["count"] == 1
    full_disk(False)
    plane.store_encrypted("report", 2)
    assert [e["action"] for e in _entries(plane)][-2:] == [
        APPENDS_FAILED,
        "store_encrypted",
    ]
    assert audit_failures(plane.audit_log) == NONE


@pytest.mark.parametrize("content", [b"", b"not json", b"[]", b'{"count": 0}',
                                     b'{"count": "3", "first": "a", "last": "b"}',
                                     b'{"count": 2, "first": 1, "last": 2}'])  # fmt: skip
def test_a_count_file_that_cannot_be_read_still_says_an_append_failed(plane, content):
    _marker(plane).write_bytes(content)
    assert audit_failures(plane.audit_log) == {"count": 1, "first": None, "last": None}


# -- written into the log --------------------------------------------------------------


def test_the_next_keyed_append_records_the_gap_before_its_own_entry(plane, full_disk):
    full_disk(True)
    for _ in range(2):
        with pytest.raises(OSError):
            plane.store_encrypted("report", 1)
    lost = audit_failures(plane.audit_log)
    full_disk(False)
    plane.store_encrypted("report", 2)
    gap, stored = _entries(plane)[-2:]
    assert (gap["action"], gap["actor"], gap["resource"]) == (
        APPENDS_FAILED,
        "system",
        "audit",
    )
    assert gap["details"] == lost and gap["details"]["count"] == 2
    assert "mac" in gap and stored["prev_hash"] == gap["hash"]
    assert stored["action"] == "store_encrypted"
    assert audit_failures(plane.audit_log) == NONE and not _marker(plane).exists()
    assert plane.verify_audit_integrity()


def test_an_append_without_the_key_leaves_the_gap_for_one_that_has_it(plane, full_disk):
    full_disk(True)
    with pytest.raises(OSError):
        plane.store_encrypted("report", 1)
    full_disk(False)
    append_audit(plane.audit_log, "operator_auth", "jdoe", "keys migrate", {"ok": True})
    assert _entries(plane)[-1]["action"] == "operator_auth"
    assert audit_failures(plane.audit_log)["count"] == 1
    plane.store_encrypted("report", 2)
    assert [e["action"] for e in _entries(plane)][-2:] == [
        APPENDS_FAILED,
        "store_encrypted",
    ]


def test_the_next_start_records_a_gap_left_by_another_process(tmp_path, full_disk):
    first = SovereignDataPlane(str(tmp_path / "sovereign"))
    full_disk(True)
    with pytest.raises(OSError):
        first.store_encrypted("report", 1)
    full_disk(False)
    data_plane._UNWRITTEN.clear()  # as in a new process
    second = SovereignDataPlane(str(tmp_path / "sovereign"))
    assert [e["action"] for e in _entries(second)][-2:] == [
        APPENDS_FAILED,
        "key_provider",
    ]
    assert audit_failures(second.audit_log) == NONE


def test_a_gap_entry_is_one_that_must_carry_a_mac():
    assert APPENDS_FAILED == "audit_appends_failed" and APPENDS_FAILED in ALWAYS_KEYED


# -- reported --------------------------------------------------------------------------


def test_the_compliance_report_shows_the_count_and_does_not_say_enforced(
    plane, full_disk
):
    assert plane.export_compliance_report()["audit_appends_failed"] == NONE
    assert plane.export_compliance_report()["data_sovereignty"] == "enforced"
    full_disk(True)
    with pytest.raises(OSError):
        plane.store_encrypted("report", 1)
    full_disk(False)
    report = plane.export_compliance_report()
    assert report["audit_appends_failed"] == audit_failures(plane.audit_log)
    assert report["audit_appends_failed"]["count"] == 1
    assert report["data_sovereignty"] == "violations_detected"
    plane.store_encrypted("report", 2)
    assert plane.export_compliance_report()["data_sovereignty"] == "enforced"


def test_the_kernels_status_shows_the_count(tmp_path, monkeypatch, full_disk):
    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    kernel = NSBOSKernel()
    agent_id = kernel.register_agent("CEO", "core")
    kernel_plane = sys.modules[type(kernel.data_plane).__module__]
    monkeypatch.setattr(
        kernel_plane, "_write_entry",
        lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")),
    )  # fmt: skip
    with pytest.raises(OSError):
        kernel.create_task(agent_id, "x", {})
    monkeypatch.undo()
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    shown = kernel.get_status()["data_sovereignty"]["audit_appends_failed"]
    assert shown["count"] == 1
    kernel_plane._UNWRITTEN.clear()


@pytest.mark.parametrize("command", ["verify", "anchor"])
def test_audit_verify_and_anchor_fail_while_entries_are_missing(
    plane, full_disk, capsys, command
):
    env = {"NGARI_DATA_DIR": str(plane.data_dir.parent)}
    assert audit_cli.cli([command], env) == 0
    full_disk(True)
    with pytest.raises(OSError):
        plane.store_encrypted("report", 1)
    full_disk(False)
    capsys.readouterr()
    assert audit_cli.cli([command], env) == 1
    captured = capsys.readouterr()
    assert f"audit {command}: FAILED: 1 audit entries could not be written since " in (
        captured.err
    )
    assert captured.out == ""
    plane.store_encrypted("report", 2)
    assert audit_cli.cli([command], env) == 0


# -- a log that cannot be written at start ---------------------------------------------


def test_a_data_plane_does_not_start_on_a_log_it_cannot_write(tmp_path):
    store = tmp_path / "sovereign"
    (store / "audit" / "sovereign_audit.log").mkdir(parents=True)
    with pytest.raises(OSError):
        SovereignDataPlane(str(store))
    assert audit_failures(store / "audit" / "sovereign_audit.log")["count"] == 1


def test_the_kernel_exits_2_on_a_log_it_cannot_write(tmp_path):
    data = tmp_path / "data"
    (data / "sovereign" / "audit" / "sovereign_audit.log").mkdir(parents=True)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "NGARI_DATA_DIR": str(data),
    }
    run = subprocess.run(
        [sys.executable, "-m", "core.kernel"], cwd=REPO_ROOT, env=env,
        capture_output=True, text=True, timeout=90, check=False,
    )  # fmt: skip
    output = run.stdout + run.stderr
    assert run.returncode == 2, output
    assert "Cannot start" in output and "Traceback" not in output


def test_failed_appends_counted_by_many_threads_at_once_are_each_counted(tmp_path):
    import threading

    from core.kernel.data_plane import _note_failure, audit_failures

    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()

    def fail():
        for _ in range(10):
            _note_failure(log)

    threads = [threading.Thread(target=fail) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert audit_failures(log)["count"] == 80
