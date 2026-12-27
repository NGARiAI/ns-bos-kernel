"""The audit log under the file system's append-only flag (chattr +a,
docs/AUDIT_LOG.md): appends and checks work as before, the file cannot be
edited, cut, removed or replaced, and the one repair that cuts the log says
what an administrator has to do. The tests that set the flag run where the
test process may set it and the file system has it."""

import fcntl
import os
import struct

import pytest

from core.kernel import data_plane
from core.kernel.data_plane import (
    APPENDS_FAILED,
    TAIL_SET_ASIDE,
    SovereignDataPlane,
    append_only,
    audit_failures,
    check_audit_chain,
)

TORN = b'{"timestamp": "2026-10-29T08:00:00+00:00", "act'
_LONG = struct.calcsize("l")
_GETFLAGS = 0x80000000 | (_LONG << 16) | (ord("f") << 8) | 1
_SETFLAGS = 0x40000000 | (_LONG << 16) | (ord("f") << 8) | 2
APPEND_ONLY = 0x20


def _set_flag(path, on: bool) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        flags = bytearray(_LONG)
        fcntl.ioctl(fd, _GETFLAGS, flags)
        value = struct.unpack("l", flags)[0]
        value = value | APPEND_ONLY if on else value & ~APPEND_ONLY
        fcntl.ioctl(fd, _SETFLAGS, struct.pack("l", value))
    finally:
        os.close(fd)


@pytest.fixture
def plane(tmp_path):
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    plane.store_encrypted("k", {"v": 1})
    return plane


@pytest.fixture
def locked(plane):
    """A data plane whose audit log is append-only; the flag is cleared
    afterwards so the directory can be removed."""
    try:
        _set_flag(plane.audit_log, True)
    except OSError as exc:
        pytest.skip(f"the append-only flag cannot be set here ({exc.strerror})")
    try:
        yield plane
    finally:
        _set_flag(plane.audit_log, False)


def _asides(log):
    return sorted(p.name for p in log.parent.iterdir() if ".damaged-" in p.name)


def _actions(log):
    import json

    return [json.loads(line)["action"] for line in log.read_text().splitlines()]


# -- what the flag is --------------------------------------------------------------


def test_a_log_without_the_flag_is_not_reported_append_only(plane, tmp_path):
    assert append_only(plane.audit_log) is not True
    assert plane.export_compliance_report()["audit_append_only"] is not True
    assert append_only(tmp_path / "missing") is None


def test_a_link_is_not_followed_to_read_the_flag(plane, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(plane.audit_log)
    assert append_only(link) is None


def test_the_flag_is_read_from_the_file_system(locked):
    assert append_only(locked.audit_log) is True
    assert locked.export_compliance_report()["audit_append_only"] is True
    _set_flag(locked.audit_log, False)
    assert append_only(locked.audit_log) is False
    assert locked.export_compliance_report()["audit_append_only"] is False


# -- working under it --------------------------------------------------------------


def test_appends_checks_and_a_new_start_work_on_an_append_only_log(locked, tmp_path):
    log = locked.audit_log
    before = log.read_bytes()
    locked.store_encrypted("k2", {"v": 2})
    locked.retrieve_decrypted("k2")
    assert log.read_bytes().startswith(before) and len(log.read_bytes()) > len(before)
    assert locked.verify_audit_integrity() is True
    again = SovereignDataPlane(str(tmp_path / "sovereign"))
    assert again.retrieve_decrypted("k2") == {"v": 2}
    assert check_audit_chain(log, again._audit_mac_key) is None
    assert again.export_compliance_report()["data_sovereignty"] == "enforced"


@pytest.mark.parametrize(
    "change",
    [
        lambda log: os.close(os.open(log, os.O_RDWR)),
        lambda log: os.close(os.open(log, os.O_WRONLY | os.O_TRUNC)),
        lambda log: os.truncate(log, 10),
        lambda log: os.unlink(log),
        lambda log: os.rename(log, log.with_name("moved")),
        lambda log: os.replace(log.with_name("other"), log),
    ],
    ids=["edit in place", "overwrite", "cut", "remove", "move away", "replace"],
)
def test_an_append_only_log_cannot_be_changed_except_by_appending(locked, change):
    log = locked.audit_log
    log.with_name("other").write_bytes(b"{}\n")
    before = log.read_bytes()
    with pytest.raises(PermissionError):
        change(log)
    assert log.read_bytes() == before
    assert check_audit_chain(log, locked._audit_mac_key) is None


def test_a_write_at_an_offset_lands_at_the_end(locked):
    # The only descriptor the file system gives a writer is an appending
    # one, and Linux appends through it whatever offset is asked for.
    log = locked.audit_log
    before = log.read_bytes()
    fd = os.open(log, os.O_WRONLY | os.O_APPEND)
    try:
        os.pwrite(fd, b"\n", 0)
    finally:
        os.close(fd)
    assert log.read_bytes() == before + b"\n"


# -- the repair that cuts the log --------------------------------------------------


def test_a_damaged_tail_on_an_append_only_log_stops_appends_and_says_why(locked):
    log = locked.audit_log
    with open(log, "ab") as f:
        f.write(TORN)
    damaged = log.read_bytes()
    with pytest.raises(PermissionError) as caught:
        locked.store_encrypted("k2", {"v": 2})
    message = str(caught.value)
    assert "is append-only and ends in 47 bytes that are not an entry" in message
    assert f"chattr -a {log}" in message
    # Nothing was cut, no copy is left behind, and the failure is counted.
    assert log.read_bytes() == damaged and _asides(log) == []
    assert audit_failures(log)["count"] == 1
    with pytest.raises(PermissionError):
        locked.store_encrypted("k2", {"v": 2})
    assert _asides(log) == [] and audit_failures(log)["count"] == 2

    _set_flag(log, False)
    locked.store_encrypted("k2", {"v": 2})
    _set_flag(log, True)
    assert len(_asides(log)) == 1
    actions = _actions(log)
    assert actions[-3:-1] == [TAIL_SET_ASIDE, APPENDS_FAILED]
    assert check_audit_chain(log, locked._audit_mac_key) is None
    assert audit_failures(log)["count"] == 0
    locked.store_encrypted("k3", {"v": 3})
    assert check_audit_chain(log, locked._audit_mac_key) is None


def test_a_cut_the_file_system_refuses_leaves_no_copy_behind(plane, monkeypatch):
    # The same refusal without the flag, for a machine where it cannot be set.
    log = plane.audit_log
    with open(log, "ab") as f:
        f.write(TORN)
    damaged = log.read_bytes()

    def refuse(fd, length):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(data_plane.os, "ftruncate", refuse)
    with pytest.raises(PermissionError, match="is append-only and ends in 47 bytes"):
        plane.store_encrypted("k2", {"v": 2})
    assert log.read_bytes() == damaged and _asides(log) == []
    monkeypatch.undo()
    plane.store_encrypted("k2", {"v": 2})
    assert len(_asides(log)) == 1
    assert check_audit_chain(log, plane._audit_mac_key) is None


def test_another_failure_to_cut_is_raised_as_it_is(plane, monkeypatch):
    with open(plane.audit_log, "ab") as f:
        f.write(TORN)

    def fail(fd, length):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(data_plane.os, "ftruncate", fail)
    with pytest.raises(OSError, match="Input/output error") as caught:
        plane.store_encrypted("k2", {"v": 2})
    assert not isinstance(caught.value, PermissionError)
