"""What a console call costs as the audit log grows, what holds the kernel's
call lock, how the service stops, its rate limits and the clock it uses."""

import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types

import pytest
from console_site import BIND, CONSOLE_PID, CONSOLE_UID, ConsoleSite

from core.kernel import api_service, console_api
from core.kernel.data_plane import audit_reader, console_sessions
from core.kernel.data_plane import console_settings as cs

NOBODY = 65534
FLAT_AND_PACKAGE = ("data_plane", "core.kernel.data_plane")
PARSING = ("console_settings", "operator_auth", "console_trust", "pinning")


@pytest.fixture
def site(tmp_path, monkeypatch):
    made = ConsoleSite(tmp_path, monkeypatch)
    yield made
    made.stop()
    made.kernel.stop()


@pytest.fixture
def live(site):
    site.serve()
    site.hello()
    return site


class Counting:
    """The json module, counting the documents it parses."""

    def __init__(self):
        self.parsed = 0

    def __getattr__(self, name):
        return getattr(json, name)

    def loads(self, *args, **kwargs):
        self.parsed += 1
        return json.loads(*args, **kwargs)


def count_parses(monkeypatch) -> Counting:
    counter = Counting()
    for prefix in FLAT_AND_PACKAGE:
        for name in PARSING:
            module = sys.modules.get(f"{prefix}.{name}")
            if module is not None and hasattr(module, "json"):
                monkeypatch.setattr(module, "json", counter)
    return counter


def noise(site, count):
    log = site.store / "audit" / "sovereign_audit.log"
    with open(log, "ab") as f:
        f.writelines(json.dumps(
                    {"timestamp": "2026-01-01T00:00:00+00:00", "action": "noise",
                     "actor": "x", "resource": str(n), "details": {},
                     "hash": "h", "prev_hash": "p"}
                ).encode()
                + b"\n" for n in range(count))  # fmt: skip


def session_calls(site, sid, rounds=4):
    """Calls that each need a verdict taken again, and the pages that read the
    log's entries."""
    for _ in range(rounds):
        site.clock.advance(3)
        site.ok("audit_state", sid=sid)
        site.ok("settings", sid=sid)
        site.ok("people", sid=sid)


def test_the_work_of_a_session_call_grows_with_the_new_bytes_and_not_the_log(
    live, monkeypatch
):
    sid = live.login("alice")
    session_calls(live, sid, 1)
    counter = count_parses(monkeypatch)
    session_calls(live, sid)
    small = counter.parsed
    noise(live, 3000)
    session_calls(live, sid, 3)  # takes in the new lines once
    counter.parsed = 0
    session_calls(live, sid)
    large = counter.parsed
    assert large <= small + 6, (small, large)


def test_the_new_lines_are_each_parsed_once_whatever_the_calls_that_follow(
    live, monkeypatch
):
    sid = live.login("alice")
    session_calls(live, sid, 1)
    noise(live, 500)
    counter = count_parses(monkeypatch)
    session_calls(live, sid, 3)
    first = counter.parsed
    assert 500 <= first <= 500 * 4 + 100
    counter.parsed = 0
    session_calls(live, sid, 3)
    assert counter.parsed < 60


def test_a_reader_with_the_key_and_one_without_each_continue_where_they_stopped(site):
    key = site.kernel.data_plane._audit_mac_key
    cs.audit_entries(site.store, key)
    cs.audit_entries(site.store, None)
    noise(site, 50)
    site.log("operator_pinned", "zed", {"name": "Zed", "fingerprint": "f" * 64})
    cs.audit_entries(site.store, key)
    cs.audit_entries(site.store, None)
    slots = {k for k in cs._READ if k[0] == str(cs.audit_log_path(site.store))}
    assert len(slots) == 2
    offsets = {cs._READ[k]["offset"] for k in slots}
    assert (
        len(offsets) == 1
        and next(iter(offsets)) == cs.audit_log_path(site.store).stat().st_size
    )


def test_the_version_in_force_is_read_again_only_when_the_log_changes(
    live, monkeypatch
):
    sid = live.login("alice")
    live.ok("audit_state", sid=sid)
    scans = []
    real = cs.scan
    monkeypatch.setattr(cs, "scan", lambda *a, **k: scans.append(1) or real(*a, **k))
    for _ in range(5):
        live.clock.advance(3)
        live.ok("audit_state", sid=sid)
    assert scans == []
    live.change(marking="X")
    live.ok("audit_state", sid=sid)
    assert scans
    assert live.ok("settings", sid=sid)["settings"]["marking"] == "X"
    # a version the log backs and the pointer file does not name yet
    monkeypatch.setattr(cs, "write_pointer", lambda *a, **k: None)
    live.change(marking="Y")
    assert live.ok("settings", sid=sid)["settings"]["marking"] == "Y"


def test_last_seen_reads_what_was_added_and_starts_again_from_another_file(
    site, monkeypatch
):
    from core.kernel.data_plane import operator_auth

    first = operator_auth.last_seen(site.store)
    counter = types.SimpleNamespace(parsed=0)
    real = operator_auth.json.loads

    def counting(*args, **kwargs):
        counter.parsed += 1
        return real(*args, **kwargs)

    patched = types.SimpleNamespace(loads=counting)
    monkeypatch.setattr(operator_auth, "json", patched)
    assert operator_auth.last_seen(site.store) == first
    assert counter.parsed == 0
    noise(site, 20)
    site.log("operator_auth", "zed", {"ok": True}, actor="zed")
    after = operator_auth.last_seen(site.store)
    assert set(after) == set(first) | {"zed"} and counter.parsed == 21
    log = site.store / "audit" / "sovereign_audit.log"
    data = log.read_bytes()
    log.write_bytes(data[: data.rindex(b"\n", 0, len(data) - 1) + 1])
    counter.parsed = 0
    assert "zed" not in operator_auth.last_seen(site.store)
    assert counter.parsed > 20
    swapped = log.with_name("other")
    swapped.write_bytes(log.read_bytes())
    os.rename(swapped, log)
    counter.parsed = 0
    operator_auth.last_seen(site.store)
    assert counter.parsed > 20


def test_last_seen_notices_a_last_line_rewritten_in_place(site):
    from core.kernel.data_plane import operator_auth

    log = site.store / "audit" / "sovereign_audit.log"
    entry = {
        "timestamp": "2030-01-01T00:00:00+00:00", "action": "operator_auth",
        "actor": "aaa", "resource": "r", "details": {"ok": True},
        "hash": "h", "prev_hash": "p",
    }  # fmt: skip
    with open(log, "ab") as f:
        f.write(json.dumps(entry).encode() + b"\n")
    assert "aaa" in operator_auth.last_seen(site.store)
    data = log.read_bytes()
    with open(log, "r+b") as f:
        f.write(data.replace(b'"aaa"', b'"bbb"'))
    found = operator_auth.last_seen(site.store)
    assert "bbb" in found and "aaa" not in found


def test_last_seen_counts_a_last_line_that_is_whole_but_has_no_newline(site):
    from core.kernel.data_plane import operator_auth

    log = site.store / "audit" / "sovereign_audit.log"
    line = json.dumps(
        {"timestamp": "2030-01-01T00:00:00+00:00", "action": "operator_auth",
         "actor": "late", "resource": "r", "details": {"ok": True},
         "hash": "h", "prev_hash": "p"}
    )  # fmt: skip
    with open(log, "ab") as f:
        f.write(line.encode())
    assert "late" in operator_auth.last_seen(site.store)
    with open(log, "ab") as f:
        f.write(b"\n")
    assert "late" in operator_auth.last_seen(site.store)


def test_the_recent_sessions_and_the_people_page_are_kept_a_few_seconds(live):
    sid = live.login("alice")
    live.ok("people", sid=sid)
    assert "people" in live.service._cache
    first = live.service._cache["people"][1]
    assert live.ok("people", sid=sid) == first
    live.ok("overview", sid=sid)
    assert "recent alice" in live.service._cache


def test_a_busy_reader_of_the_log_cannot_hold_the_kernels_call_lock(live):
    log = live.store / "audit" / "sovereign_audit.log"
    held, release = threading.Event(), threading.Event()

    def reader():
        with open(log, "rb") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            held.set()
            release.wait(10)

    thread = threading.Thread(target=reader)
    thread.start()
    held.wait(10)
    writing = threading.Thread(
        target=lambda: live.service._record(
            "console_export", "alice", "alice", {"what": "x"}
        )
    )
    writing.start()
    try:
        started = time.monotonic()
        assert live.kernel._call_lock.acquire(timeout=0.5)
        live.kernel._call_lock.release()
        assert time.monotonic() - started < 0.5
        assert writing.is_alive()
    finally:
        release.set()
        thread.join()
        writing.join(10)
    assert not writing.is_alive()


def test_a_verification_holds_no_lock_on_the_log_while_it_reads(live, monkeypatch):
    import data_plane as flat_plane

    log = live.store / "audit" / "sovereign_audit.log"
    seen = []
    real = flat_plane._check_entries

    def probing(lines, chain, key):
        def watched():
            for n, line in enumerate(lines):
                if n == 2:
                    with open(log, "ab") as f:
                        try:
                            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            seen.append("free")
                        except OSError:
                            seen.append("held")
                yield line

        return real(watched(), chain, key)

    monkeypatch.setattr(flat_plane, "_check_entries", probing)
    import data_plane.audit_reader as flat_reader

    reason, first, last, count = flat_reader.verify(
        log, live.kernel.data_plane._audit_mac_key
    )
    assert reason is None and seen == ["free"]
    assert count == len(log.read_text().splitlines())
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert first == lines[0]["hash"] and last == lines[-1]["hash"]


def test_a_verification_reads_to_the_end_it_found_and_no_further(live, monkeypatch):
    import data_plane as flat_plane
    import data_plane.audit_reader as flat_reader

    log = live.store / "audit" / "sovereign_audit.log"
    before = len(log.read_text().splitlines())
    real = flat_plane._check_entries

    def appending(lines, chain, key):
        def more():
            for n, line in enumerate(lines):
                if n == 1:
                    live.log("noise", "r", {})
                yield line

        return real(more(), chain, key)

    monkeypatch.setattr(flat_plane, "_check_entries", appending)
    reason, _first, _last, count = flat_reader.verify(
        log, live.kernel.data_plane._audit_mac_key
    )
    assert reason is None and count == before


def test_a_verification_that_finds_a_problem_says_which_and_a_missing_log_is_empty(
    live, tmp_path
):
    import data_plane.audit_reader as flat_reader

    log = live.store / "audit" / "sovereign_audit.log"
    lines = log.read_text().splitlines()
    entry = json.loads(lines[2])
    entry["resource"] = "changed"
    lines[2] = json.dumps(entry)
    log.write_text("\n".join(lines) + "\n")
    reason, first, _last, count = flat_reader.verify(log, None)
    assert reason and "entry" in reason and first and count == 3
    assert flat_reader.verify(tmp_path / "none", None) == (None, None, None, 0)


# -- stopping --------------------------------------------------------------------------------


def test_a_stop_with_a_full_queue_ends_within_its_deadline_and_leaks_no_thread(
    site, monkeypatch
):
    monkeypatch.setattr(console_api, "STOP_SECONDS", 3.0)
    release = threading.Event()
    monkeypatch.setattr(
        console_api.ConsoleApiService,
        "_converse",
        lambda self, conn, pid, uid: release.wait(30) or b"{}",
    )
    service = site.serve()
    clients = []
    import socket

    for _ in range(console_api.WORKERS + console_api.QUEUED + 3):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(site.tmp_path / "run" / "console" / "kernel.sock"))
        clients.append(client)
    deadline = time.monotonic() + 10
    while service._queue.qsize() < console_api.QUEUED and time.monotonic() < deadline:
        time.sleep(0.05)
    assert service._queue.qsize() == console_api.QUEUED
    started = time.monotonic()
    threading.Timer(1.0, release.set).start()
    site.stop()
    assert time.monotonic() - started < 8
    assert not any(t.is_alive() for t in service._threads)
    for client in clients:
        client.close()


def test_a_stop_gives_up_waiting_at_the_deadline_and_says_so(site, monkeypatch, caplog):
    monkeypatch.setattr(console_api, "STOP_SECONDS", 0.5)
    release = threading.Event()
    monkeypatch.setattr(
        console_api.ConsoleApiService,
        "_converse",
        lambda self, conn, pid, uid: release.wait(30) or b"{}",
    )
    service = site.serve()
    import socket

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(str(site.tmp_path / "run" / "console" / "kernel.sock"))
    time.sleep(0.5)
    started = time.monotonic()
    with caplog.at_level("ERROR", logger="ns_bos_kernel"):
        site.stop()
    assert time.monotonic() - started < 5
    assert "still running at stop" in caplog.text
    release.set()
    client.close()
    for thread in service._threads:
        thread.join(5)


def test_a_stop_that_cannot_write_what_is_folded_says_so(live, monkeypatch, caplog):
    sid = live.login("alice")
    live.ok("overview", sid=sid)

    def failing(*args):
        raise OSError("full")

    monkeypatch.setattr(live.kernel, "_changes_audit", failing)
    with caplog.at_level("ERROR", logger="ns_bos_kernel"):
        live.stop()
    assert "entries are not written at stop" in caplog.text


def test_the_host_stops_a_service_whose_start_failed_and_keeps_no_socket(
    site, monkeypatch
):
    def broken(self):
        raise RuntimeError("no thread")

    monkeypatch.setattr(console_api.ConsoleApiService, "start", broken)
    host = console_api.ConsoleHost(site.kernel)
    with pytest.raises(RuntimeError):
        host.tick()
    assert host.service is None
    assert not (site.tmp_path / "run" / "console" / "kernel.sock").exists()


def test_the_host_does_not_hold_its_lock_while_a_service_stops(site, monkeypatch):
    host = console_api.ConsoleHost(site.kernel)
    host.tick()
    assert host.service is not None
    gone = threading.Event()
    real = console_api.ConsoleApiService.stop

    def slow(self):
        gone.set()
        time.sleep(0.5)
        real(self)

    monkeypatch.setattr(console_api.ConsoleApiService, "stop", slow)
    site.change(enabled=False)
    ticking = threading.Thread(target=host.tick)
    ticking.start()
    gone.wait(10)
    assert host._lock.acquire(timeout=0.2)
    host._lock.release()
    ticking.join(10)
    assert host.service is None


# -- rate limits -----------------------------------------------------------------------------


def test_opens_for_one_certificate_are_limited_a_minute_and_refused_rate(live):
    live.change(session={"max_per_operator": 16, "max_total": 64})
    for _ in range(console_api.OPENS_PER_CERTIFICATE):
        assert live.open("alice")["ok"] is True
    assert live.open("alice")["reason"] == "rate"
    assert live.open("bob")["ok"] is True
    live.clock.advance(61)
    assert live.open("alice")["ok"] is True
    live.service.flush(force=True)
    refused = [e for e in live.entries("console_session_refused")]
    assert refused[-1]["details"]["reason"] == "rate"
    assert refused[-1]["details"]["fingerprint"] == live.fingerprints["alice"]


def test_opens_in_all_are_limited_a_minute(live, monkeypatch):
    live.change(session={"max_per_operator": 16, "max_total": 64})
    monkeypatch.setattr(console_api, "OPENS_PER_CERTIFICATE", 100)
    live.service._opens = console_sessions.Limiter(100, 60.0, live.clock.mono)
    live.service._opens_all = console_sessions.Limiter(4, 60.0, live.clock.mono)
    for user in ("alice", "bob", "carol", "dave"):
        assert live.open(user)["ok"] is True
    assert live.open("alice")["reason"] == "rate"


def test_a_refused_open_still_counts_so_a_flood_of_bad_certificates_is_limited(live):
    for _ in range(console_api.OPENS_PER_CERTIFICATE):
        assert live.open("alice", source="8.8.8.8")["reason"] == "source"
    # source is refused before the certificate is read; certificates that fail
    # later still count
    live.change(roles={u: r for u, r in live.current()["roles"].items() if u != "bob"})
    for _ in range(console_api.OPENS_PER_CERTIFICATE):
        assert live.open("bob")["reason"] == "no console role"
    assert live.open("bob")["reason"] == "rate"


def test_hellos_from_new_processes_are_limited_a_minute(live):
    for n in range(console_api.HELLOS_PER_MINUTE - 1):
        live.peer = (CONSOLE_PID + 1 + n, CONSOLE_UID)
        live.hello()
    live.peer = (CONSOLE_PID + 99, CONSOLE_UID)
    reply = live.raw(
        "console_hello",
        {"version": "1", "bind": BIND, "tls": {"library": "x", "providers": []}},
    )
    assert reply["reason"] == "rate"
    live.clock.advance(61)
    assert live.hello()


def test_an_export_is_limited_to_one_a_minute_for_a_session(live):
    sid = live.login("alice")
    live.ok("posture_run", sid=sid)
    assert live.ok("evidence", sid=sid)
    assert live.refused("evidence", sid=sid) == "rate"
    assert len(live.entries("console_export")) == 1
    other = live.login("dave")
    assert live.ok("evidence", sid=other)
    live.clock.advance(61)
    sid = live.login("alice")
    assert live.ok("evidence", sid=sid)


def test_the_limiter_counts_in_a_sliding_window_and_bounds_its_keys():
    now = [0.0]
    limiter = console_sessions.Limiter(2, 10.0, lambda: now[0], keys=3)
    assert limiter.allow("a") and limiter.allow("a") and not limiter.allow("a")
    now[0] = 9.9
    assert not limiter.allow("a")
    now[0] = 10.0
    assert limiter.allow("a")
    for key in ("b", "c", "d", "e", "f"):
        limiter.allow(key)
    assert len(limiter._held) <= 4
    now[0] = 100.0
    assert limiter.allow("g") and len(limiter._held) <= 2


# -- the clock -------------------------------------------------------------------------------


def test_time_is_counted_on_the_clock_that_runs_through_a_suspend():
    a = console_sessions.boot_clock()
    b = time.clock_gettime(time.CLOCK_BOOTTIME)
    assert abs(a - b) < 1.0
    import inspect

    for cls in (console_api.ConsoleApiService, console_api.ConsoleHost):
        default = inspect.signature(cls.__init__).parameters["mono"].default
        assert default.__name__ == "boot_clock"
        assert default.__module__.endswith("data_plane.console_sessions")
    table = inspect.signature(console_sessions.SessionTable.__init__)
    assert table.parameters["mono"].default.__name__ == "boot_clock"
    folds = inspect.signature(console_sessions.Folds.__init__)
    assert folds.parameters["mono"].default.__name__ == "boot_clock"


# -- other round-one items ---------------------------------------------------------------------


def test_the_close_reason_is_the_verdict_that_ended_the_session(live):
    sid = live.login("alice")
    live.clock.wall_value += 4 * 86400
    live.clock.advance(3)
    assert live.refused("overview", sid=sid) == "session ended"
    live.service.flush(force=True)
    assert live.entries("console_session_closed")[-1]["details"]["reason"] in (
        "revocation stale",
        "certificate dates",
    )
    live.clock.wall_value -= 4 * 86400 + 3
    sid = live.login("bob")
    (live.store / "operators" / "bob.pem").unlink()
    assert live.refused("overview", sid=sid) == "session ended"
    live.service.flush(force=True)
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == (
        "not enrolled"
    )


def test_a_bind_mismatch_is_a_refused_connection_and_not_a_session_refusal(live):
    other = {**BIND, "port": 9444}
    live.peer = (CONSOLE_PID + 3, CONSOLE_UID)
    assert (
        live.raw(
            "console_hello",
            {"version": "1", "bind": other, "tls": {"library": "x", "providers": []}},
        )["reason"]
        == "bind mismatch"
    )
    live.service.flush(force=True)
    assert [e["details"]["reason"] for e in live.entries("console_refused")] == [
        "bind mismatch"
    ]
    assert not live.entries("console_session_refused")


def test_a_socket_that_cannot_be_built_is_recorded_with_its_source_and_times(
    site, monkeypatch
):
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", "no-such-group-here")
    site.kernel._console.tick()
    (entry,) = site.entries("console_refused")
    assert set(entry["details"]) == {"reason", "source", "count", "first", "last"}
    assert entry["details"]["reason"] == "group unknown"


def test_a_read_that_loses_the_race_with_the_end_of_its_session_is_refused(
    live, monkeypatch
):
    sid = live.login("alice")
    real = console_api.ConsoleApiService._audit_gate

    def ending(self):
        self._end(self.table.get(sid), "logout")
        return real(self)

    monkeypatch.setattr(console_api.ConsoleApiService, "_audit_gate", ending)
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.service.folds._reads == {}


def test_a_session_is_found_by_a_keyed_digest_of_its_id(live):
    sid = live.login("alice")
    table = live.service.table
    assert sid not in table._open
    assert table._ref(sid) in table._open and len(table._ref(sid)) == 64
    assert table._ref(sid) != table._ref(sid[::-1])
    table.end(sid, "logout")
    assert sid not in table._ended and table._ref(sid) in table._ended


def test_a_numeric_group_must_be_a_group_that_exists(monkeypatch):
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", "4000000000")
    with pytest.raises(console_api.ConsoleApiError) as caught:
        console_api.console_group()
    assert caught.value.reason == "group unknown"
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", str(os.getegid()))
    assert console_api.console_group() == os.getegid()


def test_a_policy_with_no_entry_for_the_kernels_own_uid_is_warned_of(
    site, caplog, monkeypatch
):
    (site.store / "api_policy.json").write_text(
        json.dumps({"version": 1, "clients": [{"uid": 4321, "groups": ["console"]}]})
    )
    monkeypatch.setenv("NGARI_API_SERVICE", "1")
    with caplog.at_level("WARNING", logger="ns_bos_kernel"):
        service = api_service.ApiService(site.kernel)
    assert "lists no entry for the kernel's own uid" in caplog.text
    service.stop()
    caplog.clear()
    (site.store / "api_policy.json").unlink()
    with caplog.at_level("WARNING", logger="ns_bos_kernel"):
        api_service.ApiService(site.kernel).stop()
    assert "lists no entry" not in caplog.text


def test_an_entry_of_the_page_says_whether_it_is_keyed_and_its_mac_checks(live):
    sid = live.login("alice")
    from core.kernel.data_plane import _last_entry, _write_entry

    with open(live.store / "audit" / "sovereign_audit.log", "a+b") as f:
        prev = _last_entry(f)[1]  # a pin with no MAC, as an earlier version wrote it
        _write_entry(f, prev, "operator_pinned", "local", "zed",
                     {"name": "Zed", "fingerprint": "f" * 64}, None)  # fmt: skip
    live.log("something_odd", "zed", {})
    entries = live.ok("audit_page", sid=sid, limit=200)["entries"]
    by_action = {}
    for e in entries:
        by_action.setdefault(e["action"], []).append(e)
    applied = by_action["change_applied"][0]
    assert applied["keyed"] is True and applied["verified"] is True
    assert applied["keyless_unlisted"] is False
    pinned = by_action["operator_pinned"][-1]
    assert pinned["keyed"] is False and pinned["verified"] is False
    assert pinned["keyless_unlisted"] is False
    odd = by_action["something_odd"][0]
    assert odd["keyless_unlisted"] is True and odd["verified"] is False
    assert "mac" not in json.dumps(entries)


def test_an_entry_with_a_mac_that_does_not_check_is_not_verified(live):
    log = live.store / "audit" / "sovereign_audit.log"
    lines = log.read_text().splitlines()
    entry = json.loads(lines[-1])
    entry["mac"] = "0" * len(entry["mac"])
    lines[-1] = json.dumps(entry)
    log.write_text("\n".join(lines) + "\n")
    sid = live.login("alice")
    page = live.ok("audit_page", sid=sid, cursor="end", limit=1)
    # the login wrote its own entry after the forged one
    forged = [e for e in live.ok("audit_page", sid=sid, limit=200)["entries"]]
    assert any(e["keyed"] and not e["verified"] for e in forged)
    assert page["entries"]


def test_the_recent_sessions_trust_only_entries_whose_mac_checks(live):
    live.log(
        "console_session_opened",
        "alice",
        {"session": "f" * 16, "source": "6.6.6.6", "factor": "pin only"},
        actor="alice",
    )
    sid = live.login("alice")
    result = live.ok("overview", sid=sid)
    assert [r["source"] for r in result["recent_sessions"]] == ["127.0.0.1"]


# -- gaps ------------------------------------------------------------------------------------


def test_a_call_from_another_admitted_uid_with_the_pid_that_said_hello_is_refused(live):
    live.service.policy[CONSOLE_UID + 1] = frozenset({"console"})
    live.peer = (CONSOLE_PID, CONSOLE_UID + 1)
    assert live.refused("console_banner") == "not hello"
    live.peer = (CONSOLE_PID, CONSOLE_UID)
    assert live.ok("console_banner")


def test_a_role_the_service_does_not_know_fails_closed(live):
    sid = live.login("alice")
    held = live.service.table.get(sid)
    with pytest.raises(console_api.Refused) as caught:
        console_api.ConsoleApiService._authorize("a role nobody defined", held)
    assert caught.value.reason == "role"


def test_a_session_that_is_not_a_card_session_never_gets_a_confirm_code(
    live, monkeypatch
):
    change = "c" * 16
    monkeypatch.setattr(
        live.kernel._changes, "pending", lambda: {"id": change, "confirm_until": "u"}
    )
    monkeypatch.setattr(live.kernel._changes, "confirm_code", lambda c: "CODE0001")
    monkeypatch.setattr(
        live.kernel._changes,
        "may_read_confirm_code",
        lambda cid, user, fingerprint: cid == change and user == "alice",
    )
    sid = live.login("alice")
    assert live.ok("change_confirm_code", sid=sid, change=change)["code"] == "CODE0001"
    # a forged pin-only session with no test login behind it is ended
    live.service.table.get(sid).factor = "pin only"
    assert live.refused("change_confirm_code", sid=sid, change=change) == (
        "session ended"
    )


def test_a_real_test_session_never_gets_a_confirm_code(live, monkeypatch):
    from pin_login_values import PIN, back_login

    change = "c" * 16
    monkeypatch.setattr(
        live.kernel._changes, "pending", lambda: {"id": change, "confirm_until": "u"}
    )
    monkeypatch.setattr(live.kernel._changes, "confirm_code", lambda c: "CODE0001")
    monkeypatch.setattr(
        live.kernel._changes,
        "may_read_confirm_code",
        lambda cid, user, fingerprint: cid == change and user == "alice",
    )
    login = back_login(live, user="alice")
    from core.kernel.data_plane import console_test_login as ctl

    ctl.init_state(live.store, login["change"])
    pin = live.kernel._pin_login
    pin._wall, pin._mono, pin._timers = live.clock.wall, live.clock.mono, False
    pin.enabled(login["change"], "alice", login["expires_at"])
    reply = live.raw("test_login", {"pin": PIN, "source": "127.0.0.1"})
    assert reply["ok"] is True, reply
    sid = reply["result"]["sid"]
    assert live.service.table.get(sid).factor == "pin only"
    assert live.refused("change_confirm_code", sid=sid, change=change) == "role"


def test_a_pin_only_session_with_both_change_roles_is_refused_a_confirm_code_at_the_method(
    live, monkeypatch
):
    """The role check in front of the method lets an operator through; the
    method itself still refuses a session that did not use a card."""
    change = "c" * 16
    asked = []
    monkeypatch.setattr(
        live.kernel._changes, "pending", lambda: {"id": change, "confirm_until": "u"}
    )
    monkeypatch.setattr(
        live.kernel._changes, "confirm_code", lambda c: asked.append(c) or "CODE0001"
    )
    monkeypatch.setattr(
        live.kernel._changes,
        "may_read_confirm_code",
        lambda cid, user, fingerprint: cid == change and user == "alice",
    )
    sid = live.login("alice")
    held = live.service.table.get(sid)
    assert console_api.OPERATOR in held.identity.roles
    ctx = console_api._Context(CONSOLE_PID, CONSOLE_UID, held, {})
    assert live.service._confirm_code(ctx, change)["code"] == "CODE0001"
    asked.clear()
    before = len(live.entries())
    held.factor = "pin only"
    with pytest.raises(console_api.Refused) as caught:
        live.service._confirm_code(ctx, change)
    assert caught.value.reason == "role"
    assert asked == []
    assert len(live.entries()) == before


def test_no_read_but_the_confirm_code_method_shows_a_code_while_a_change_is_pending(
    live, monkeypatch
):
    change = "c" * 16
    code = "QZ7XK3M9"
    monkeypatch.setattr(
        live.kernel._changes,
        "pending",
        lambda: {"id": change, "confirm_until": "2027-01-01T00:00:00Z"},
    )
    monkeypatch.setattr(live.kernel._changes, "confirm_code", lambda c: code)
    sid = live.login("alice")
    seen = []
    for method in sorted(set(console_api.METHODS) - {"change_confirm_code"}):
        spec = console_api.METHODS[method]
        if not spec.session or method == "session_close":
            continue
        live.clock.advance(61)
        sid = (
            live.login("alice")
            if live.call("session_activity", sid=sid)["ok"] is False
            else sid
        )
        seen.append(json.dumps(live.call(method, sid=sid)))
    seen.append(json.dumps(live.call("console_banner")))
    live.service.flush(force=True)
    seen.append(json.dumps(live.entries()))
    assert len(seen) > 10 and not any(code in text for text in seen)


def test_a_console_that_is_serving_adds_no_network_socket_to_the_kernels_process(live):
    from test_security_claims import _network_sockets

    before = _network_sockets(os.getpid())
    sid = live.login("alice")
    live.ok("overview", sid=sid)
    live.ok("posture", sid=sid)
    assert _network_sockets(os.getpid()) == before


def _real_root() -> bool:
    if os.geteuid() != 0:
        return False
    with tempfile.NamedTemporaryFile() as probe:
        try:
            os.chown(probe.name, NOBODY, NOBODY)
        except OSError:
            return False
    return True


CLIENT = (
    "import json, os, socket, struct, sys\n"
    "uid, gid, path, body = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]\n"
    "os.setgroups([]); os.setgid(gid); os.setuid(uid)\n"
    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
    "s.settimeout(10); s.connect(path)\n"
    "data = body.encode()\n"
    "try:\n"
    "    s.sendall(struct.pack('>I', len(data)) + data)\n"
    "except OSError:\n"
    "    pass\n"
    "head = s.recv(4)\n"
    "n = struct.unpack('>I', head)[0]\n"
    "out = b''\n"
    "while len(out) < n:\n"
    "    out += s.recv(n - len(out))\n"
    "print(out.decode())\n"
)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as other users")
def test_admission_by_the_real_uid_of_the_peer_with_no_credentials_faked(
    site, monkeypatch
):
    base = tempfile.mkdtemp(prefix="ngari-console-", dir="/var/tmp")
    os.chmod(base, 0o755)
    try:
        run = os.path.join(base, "console")
        monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", run)
        monkeypatch.setenv("NGARI_CONSOLE_GROUP", str(NOBODY))
        monkeypatch.setattr(
            console_api, "peer_credentials", api_service.peer_credentials
        )
        (site.store / "api_policy.json").write_text(
            json.dumps(
                {"version": 1, "clients": [{"uid": NOBODY, "groups": ["console"]}]}
            )
        )
        site.serve()
        body = json.dumps(
            {
                "method": "console_hello",
                "args": {
                    "version": "1", "bind": BIND,
                    "tls": {"library": "x", "providers": []},
                },
            }
        )  # fmt: skip
        sock = os.path.join(run, "kernel.sock")

        def run_as(uid):
            done = subprocess.run(
                [sys.executable, "-c", CLIENT, str(uid), str(NOBODY), sock, body],
                capture_output=True, text=True, check=True, timeout=60,
            )  # fmt: skip
            return json.loads(done.stdout)

        assert run_as(NOBODY)["ok"] is True
        assert run_as(NOBODY - 1) == {
            "ok": False,
            "error": "refused",
            "test_mode": False,
        }
        assert [
            e["details"]["console_uid"] for e in site.entries("console_started")
        ] == [NOBODY]
    finally:
        site.stop()
        shutil.rmtree(base, ignore_errors=True)


# -- round two -------------------------------------------------------------------------------


def plain_log(tmp_path, count, keyed=True):
    from core.kernel.data_plane import append_audit

    log = tmp_path / "plain.log"
    for n in range(count):
        append_audit(log, "thing", "a", f"r{n}", {"n": n}, b"k" * 32 if keyed else None)
    return log


def test_a_page_does_not_hold_the_log_lock_while_it_parses(tmp_path, monkeypatch):
    log = plain_log(tmp_path, 20)
    seen = []
    real = audit_reader._match

    def probing(offset, line, wanted):
        with open(log, "ab") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except OSError:
                seen.append("held")
        return real(offset, line, wanted)

    monkeypatch.setattr(audit_reader, "_match", probing)
    audit_reader.page(log, limit=5)
    audit_reader.page(log, cursor="end", limit=5)
    assert seen and set(seen) == {"free"}


def test_one_page_scan_runs_at_a_time_and_the_next_is_busy(live, monkeypatch):
    import data_plane.audit_reader as flat_reader

    sid = live.login("alice")
    assert flat_reader._SCAN.acquire(blocking=False)
    try:
        assert live.refused("audit_page", sid=sid) == "busy"
    finally:
        flat_reader._SCAN.release()
    assert audit_reader._SCAN.acquire(blocking=False)
    try:
        with pytest.raises(audit_reader.ReaderBusy):
            audit_reader.page(live.store / "audit" / "sovereign_audit.log")
    finally:
        audit_reader._SCAN.release()
    assert live.ok("audit_page", sid=sid)["entries"]


def test_a_tail_shapes_and_checks_the_mac_of_only_the_entries_it_returns(
    tmp_path, monkeypatch
):
    import core.kernel.data_plane as plane

    log = plain_log(tmp_path, 60)
    checks = []
    real = plane.entry_mac_checks
    monkeypatch.setattr(
        plane, "entry_mac_checks", lambda k, e: checks.append(1) or real(k, e)
    )
    tail = audit_reader.page(log, cursor="end", limit=3, mac_key=b"k" * 32)
    assert len(tail["entries"]) == 3 and len(checks) == 3
    assert all(e["verified"] for e in tail["entries"])


def test_an_unknown_certificate_flood_leaves_an_enrolled_operator_able_to_open(live):
    import base64

    from cryptography.hazmat.primitives import serialization
    from trust_pki import CA, new_key

    stranger = CA("Other Root", "p384")
    refused = []
    for n in range(console_api.OPENS_UNKNOWN_IN_ALL + 10):
        cert = stranger.issue(new_key("p256").public_key(), cn=f"x{n}")
        der = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
        refused.append(live.open("alice", cert_der=der)["reason"])
    assert refused[: console_api.OPENS_UNKNOWN_IN_ALL] == ["not enrolled"] * 30
    assert set(refused[console_api.OPENS_UNKNOWN_IN_ALL :]) == {"rate"}
    assert live.open("alice")["ok"] is True
    assert live.open("bob")["ok"] is True


def test_one_unknown_certificate_is_limited_on_its_own(live):
    import base64

    from cryptography.hazmat.primitives import serialization
    from trust_pki import CA, new_key

    cert = CA("Other Root", "p384").issue(new_key("p256").public_key(), cn="x")
    der = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    reasons = [
        live.open("alice", cert_der=der)["reason"]
        for _ in range(console_api.OPENS_UNKNOWN_PER_CERTIFICATE + 1)
    ]
    assert reasons[-1] == "rate" and set(reasons[:-1]) == {"not enrolled"}


def test_a_verification_reports_bytes_after_the_last_entry_that_are_not_an_entry(
    live,
):
    import data_plane.audit_reader as flat_reader

    log = live.store / "audit" / "sovereign_audit.log"
    key = live.kernel.data_plane._audit_mac_key
    assert flat_reader.verify(log, key)[0] is None
    with open(log, "ab") as f:
        f.write(b'{"timestamp": "2026-01-01T00:00:00+00:00", "acti')
    reason, _first, _last, count = flat_reader.verify(log, key)
    assert reason == "unreadable entry" and count > 3
    with open(log, "ab") as f:
        f.write(b"\n")
    assert flat_reader.verify(log, key)[0] == "unreadable entry"


def test_a_verification_reads_the_file_that_found_the_end_and_blank_lines_are_fine(
    live, monkeypatch
):
    import data_plane as flat_plane
    import data_plane.audit_reader as flat_reader

    log = live.store / "audit" / "sovereign_audit.log"
    key = live.kernel.data_plane._audit_mac_key
    with open(log, "ab") as f:
        f.write(b"\n\n")
    assert flat_reader.verify(log, key)[0] is None
    real = flat_plane._check_entries

    def swapping(lines, chain, mac):
        def moved():
            for n, line in enumerate(lines):
                if n == 1:
                    other = log.with_name("other")
                    other.write_bytes(b"not a log\n")
                    os.rename(other, log)
                yield line

        return real(moved(), chain, mac)

    monkeypatch.setattr(flat_plane, "_check_entries", swapping)
    reason, _first, _last, count = flat_reader.verify(log, key)
    assert reason is None and count > 3


def test_the_caches_are_warmed_in_the_background_and_every_call_is_busy_until_then(
    site, monkeypatch
):
    release = threading.Event()

    def slow(self):
        release.wait(30)
        self._warm.set()

    monkeypatch.setattr(console_api.ConsoleApiService, "_warm_up", slow)
    service = site.serve(start=False)
    service.start()
    reply = site.raw(
        "console_hello",
        {"version": "1", "bind": BIND, "tls": {"library": "x", "providers": []}},
    )
    assert reply == {
        "ok": False,
        "error": "refused",
        "reason": "busy",
        "test_mode": False,
    }
    assert site.refused("console_banner") == "busy"
    release.set()
    assert site.service.wait_warm(10)
    assert site.hello()


def test_warming_reads_the_log_once_for_each_reader_and_a_failure_still_ends_it(
    site, monkeypatch
):
    from core.kernel.data_plane import operator_auth

    operator_auth._SEEN.clear()
    service = site.serve()
    log = str(cs.audit_log_path(site.store))
    import data_plane.console_settings as flat_cs
    import data_plane.operator_auth as flat_auth

    assert (log, None) in flat_cs._READ and len(
        [k for k in flat_cs._READ if k[0] == log]
    ) == 2
    assert log in flat_auth._SEEN
    service.stop()
    site.service = None

    def broken(self):
        raise OSError("no")

    monkeypatch.setattr(
        console_api.ConsoleApiService,
        "_warm_up",
        console_api.ConsoleApiService._warm_up,
    )
    monkeypatch.setattr(
        console_sessions.SessionTable,
        "settings",
        lambda self: (_ for _ in ()).throw(OSError("no")),
    )
    again = console_api.ConsoleApiService(
        site.kernel, mono=site.clock.mono, wall=site.clock.wall
    )
    monkeypatch.undo()
    again.start()
    assert again.wait_warm(10)
    again.stop()


def test_a_replaced_audit_key_gives_up_its_cache_slot(site):
    log = str(cs.audit_log_path(site.store))
    cs.audit_entries(site.store, b"a" * 32)
    cs.audit_entries(site.store, None)
    cs.audit_entries(site.store, b"b" * 32)
    slots = {k[1] for k in cs._READ if k[0] == log}
    assert slots == {None, hash(b"b" * 32)}


def test_last_seen_checks_everything_it_read_every_few_passes(site, monkeypatch):
    from core.kernel.data_plane import operator_auth

    monkeypatch.setattr(operator_auth, "SEEN_RECHECK_PASSES", 4)
    log = site.store / "audit" / "sovereign_audit.log"
    entry = {
        "timestamp": "2030-01-01T00:00:00+00:00", "action": "operator_auth",
        "actor": "aaa", "resource": "r", "details": {"ok": True},
        "hash": "h", "prev_hash": "p",
    }  # fmt: skip
    with open(log, "ab") as f:
        f.write(json.dumps(entry).encode() + b"\n")
    site.log("operator_auth", "zzz", {"ok": True}, actor="zzz")
    assert "aaa" in operator_auth.last_seen(site.store)
    data = log.read_bytes()
    with open(log, "r+b") as f:
        f.write(data.replace(b'"aaa"', b'"bbb"'))
    results = [operator_auth.last_seen(site.store) for _ in range(5)]
    assert "aaa" in results[0] and "bbb" in results[-1] and "aaa" not in results[-1]


def test_the_version_mark_is_read_again_when_the_hold_file_or_versions_change(
    live, monkeypatch
):
    sid = live.login("alice")
    live.ok("audit_state", sid=sid)
    scans = []
    real = cs.scan
    monkeypatch.setattr(cs, "scan", lambda *a, **k: scans.append(1) or real(*a, **k))
    live.kernel._trust.signature()
    assert scans == []
    cs.held_path(live.store).write_text("{}")
    live.kernel._trust.signature()
    assert len(scans) == 1
    live.kernel._trust.signature()
    assert len(scans) == 1
    cs.version_path(live.store, 99).write_text("{}")
    live.kernel._trust.signature()
    assert len(scans) == 2


def test_a_connection_that_is_queued_when_the_service_stops_is_closed(
    site, monkeypatch
):
    import socket

    monkeypatch.setattr(console_api, "STOP_SECONDS", 3.0)
    release = threading.Event()
    monkeypatch.setattr(
        console_api.ConsoleApiService,
        "_converse",
        lambda self, conn, pid, uid: release.wait(30) or b"{}",
    )
    service = site.serve()
    clients = []
    for _ in range(console_api.WORKERS + console_api.QUEUED):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10)
        for _ in range(100):
            try:
                client.connect(str(site.tmp_path / "run" / "console" / "kernel.sock"))
                break
            except BlockingIOError:
                time.sleep(0.05)
        clients.append(client)
    deadline = time.monotonic() + 10
    while service._queue.qsize() < console_api.QUEUED and time.monotonic() < deadline:
        time.sleep(0.05)
    threading.Timer(1.5, release.set).start()
    site.stop()
    closed = 0
    for client in clients:
        try:
            if client.recv(1) == b"":
                closed += 1
        except (ConnectionResetError, TimeoutError):
            closed += 1
        client.close()
    assert closed >= console_api.QUEUED


def test_actions_counted_by_many_threads_are_each_counted_once(site):
    kernel = site.kernel

    def count():
        for _ in range(50):
            kernel._count_action("noise")

    threads = [threading.Thread(target=count) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert kernel._audited_copy()["noise"] == 400


# -- round three -------------------------------------------------------------------------------


def test_last_seen_holds_no_lock_on_the_log_while_it_checks_what_it_read(
    site, monkeypatch
):
    from core.kernel.data_plane import operator_auth

    monkeypatch.setattr(operator_auth, "SEEN_RECHECK_PASSES", 2)
    log = site.store / "audit" / "sovereign_audit.log"
    seen = []
    real_prefix = operator_auth._prefix_digest
    real_line = operator_auth._seen_in

    def probe():
        with open(log, "ab") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except OSError:
                seen.append("held")

    def prefix(f, length):
        probe()
        return real_prefix(f, length)

    def line(into, data):
        probe()
        return real_line(into, data)

    operator_auth.last_seen(site.store)
    monkeypatch.setattr(operator_auth, "_prefix_digest", prefix)
    monkeypatch.setattr(operator_auth, "_seen_in", line)
    site.log("operator_auth", "zed", {"ok": True}, actor="zed")
    for _ in range(3):
        operator_auth.last_seen(site.store)
    assert len(seen) >= 2 and set(seen) == {"free"}


def test_last_seen_reads_no_further_than_the_end_it_saw(site, monkeypatch):
    from core.kernel.data_plane import operator_auth

    operator_auth.last_seen(site.store)
    real = operator_auth._seen_in
    log = site.store / "audit" / "sovereign_audit.log"

    def adding(into, data):
        if not getattr(adding, "done", False):
            adding.done = True
            site.log("operator_auth", "late", {"ok": True}, actor="late")
        return real(into, data)

    monkeypatch.setattr(operator_auth, "_seen_in", adding)
    site.log("operator_auth", "early", {"ok": True}, actor="early")
    first = operator_auth.last_seen(site.store)
    assert "early" in first and "late" not in first
    assert "late" in operator_auth.last_seen(site.store)
    assert log.stat().st_size > 0


def test_the_recent_sessions_serve_the_last_value_when_the_reader_is_busy(live):
    import data_plane.audit_reader as flat_reader

    sid = live.login("alice")
    first = live.ok("overview", sid=sid)["recent_sessions"]
    assert first and first[0]["factor"] == "card"
    live.clock.advance(10)
    assert flat_reader._SCAN.acquire(blocking=False)
    try:
        again = live.ok("overview", sid=sid)["recent_sessions"]
    finally:
        flat_reader._SCAN.release()
    assert again == first
    live.service._cache.clear()
    assert flat_reader._SCAN.acquire(blocking=False)
    try:
        assert live.ok("overview", sid=sid)["recent_sessions"] is None
    finally:
        flat_reader._SCAN.release()
