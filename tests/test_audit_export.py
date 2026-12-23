"""The audit export (docs/SIEM_EXPORT.md): the target and its record, the
messages and their framing, the cursor, the exporter's own entries, and
what it refuses.

Receivers are local sockets served by threads of the test process. Socket
paths live in a short directory under /tmp, since a Unix socket path holds
at most 107 bytes."""

import contextlib
import errno
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import stat
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from core.kernel.data_plane import (
    GENESIS_HASH,
    KEYLESS_ACTIONS,
    SovereignDataPlane,
    append_audit,
    audit_cli,
    check_audit_chain,
    export,
)
from core.kernel.data_plane.ocsf import EVENT_LIMIT, to_ocsf

ROOT = Path(__file__).resolve().parent.parent
FAST = {"timeout": 2.0, "backoff": (0.01, 0.04), "poll": 0.01}
LAN = "198.51.100.7"  # TEST-NET-2: an address off this machine


# -- helpers -------------------------------------------------------------------------


def trusted_socket_dir() -> Path | None:
    """A new short directory for sockets that only root or this user can
    write, all the way up to /, as the export requires (not /tmp, which
    anyone can write): under /run, $XDG_RUNTIME_DIR or the home directory.
    None when there is none here."""
    for base in ("/run", os.environ.get("XDG_RUNTIME_DIR"), str(Path.home())):
        if not base or not os.path.isdir(base):
            continue
        try:
            path = Path(tempfile.mkdtemp(prefix="nx", dir=base))
        except OSError:
            continue
        probe = socket.socket(socket.AF_UNIX)
        try:
            probe.bind(str(path / "p"))
            export._socket_path(str(path / "p"))
            return path
        except (OSError, export.Refused):
            shutil.rmtree(path, ignore_errors=True)
        finally:
            probe.close()
            with contextlib.suppress(OSError):
                os.unlink(path / "p")
    return None


@pytest.fixture
def sockdir():
    path = trusted_socket_dir()
    if path is None:
        pytest.skip("no directory here that only root or this user can write")
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    monkeypatch.delenv("NGARI_AIR_GAP", raising=False)
    path = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(path))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return path


def _env(store, **extra):
    return {"NGARI_DATA_DIR": str(store.parent), **extra}


def _log(store) -> Path:
    return store / "audit" / "sovereign_audit.log"


def _entries(store) -> list[dict]:
    return [
        json.loads(line)
        for line in _log(store).read_bytes().splitlines()
        if line.strip()
    ]


def _actions(store) -> list[str]:
    return [e["action"] for e in _entries(store)]


def _mac_key(store):
    return SovereignDataPlane(str(store))._audit_mac_key


class Receiver:
    """A syslog receiver on a Unix stream socket, a Unix datagram socket or
    loopback TCP. Connections are served one at a time, in order; each
    octet-counted frame (or datagram) is kept whole in messages."""

    def __init__(self, kind, address, *, delay=0.0, listen=True, accept_delay=0.0):
        self.kind, self.address, self.delay = kind, address, delay
        self.accept_delay = accept_delay  # seconds before each accept
        self.messages, self.frames, self.connections = [], [], 0
        self.lock = threading.Lock()
        family = {"unix": socket.AF_UNIX, "dgram": socket.AF_UNIX,
                  "tcp": socket.AF_INET, "tcp6": socket.AF_INET6}[kind]  # fmt: skip
        sock_type = socket.SOCK_DGRAM if kind == "dgram" else socket.SOCK_STREAM
        self.sock = socket.socket(family, sock_type)
        self.sock.bind(address)
        if kind != "dgram" and listen:
            self.sock.listen(8)
        self.closed = False
        if listen:
            self.thread = threading.Thread(target=self._serve, daemon=True)
            self.thread.start()

    @property
    def where(self):
        return self.sock.getsockname()

    def _serve(self):
        while not self.closed:
            try:
                if self.kind == "dgram":
                    data = self.sock.recv(1 << 20)
                    with self.lock:
                        self.messages.append(data)
                    continue
                if self.accept_delay:
                    time.sleep(self.accept_delay)
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                self.connections += 1
                self.conn = conn
                self._read(conn)

    def _read(self, conn):
        buffer = b""
        while True:
            if self.delay:
                time.sleep(self.delay)
            try:
                data = conn.recv(256 if self.delay else 1 << 16)
            except OSError:
                return
            if not data:
                return
            buffer += data
            while True:
                space = buffer.find(b" ")
                if space < 0:
                    break
                length = int(buffer[:space])
                if len(buffer) < space + 1 + length:
                    break
                msg = buffer[space + 1 : space + 1 + length]
                with self.lock:
                    self.frames.append(buffer[: space + 1 + length])
                    self.messages.append(msg)
                buffer = buffer[space + 1 + length :]

    def close(self):
        self.closed = True
        for sock in (self.sock, getattr(self, "conn", None)):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


def _wait(condition, seconds=30.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


_LINE = re.compile(
    rb"<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) \xef\xbb\xbf(.*)", re.DOTALL
)


def _parse(msg: bytes):
    match = _LINE.fullmatch(msg)
    assert match, msg[:120]
    pri, ts, host, app, procid, msgid, sd, body = match.groups()
    return {"pri": int(pri), "timestamp": ts.decode(), "hostname": host.decode(),
            "app": app.decode(), "procid": procid.decode(), "msgid": msgid.decode(),
            "sd": sd.decode(), "event": json.loads(body)}  # fmt: skip


def _uids(receiver) -> list[str]:
    with receiver.lock:
        messages = list(receiver.messages)
    out = []
    for msg in messages:
        event = _parse(msg)["event"]
        if "uid" in event["metadata"]:
            out.append(event["metadata"]["uid"])
    return out


def _set(store, *args, env=None):
    return audit_cli.cli(["export", "target", "set", *args], env or _env(store))


def _set_unix(store, path, hostname="node-1"):
    assert _set(store, "--unix", str(path), "--hostname", hostname) == 0


def _run(store, **kwargs):
    """One run, in a thread that may take 60 seconds at most: a run that
    does not end fails the test rather than hold it."""
    options = {**FAST, **kwargs.pop("options", {})}
    exporter = export.Exporter(store, say=lambda *_: None, **options)
    if threading.current_thread() is not threading.main_thread() or kwargs.pop(
        "here", False
    ):
        return exporter.run(**kwargs)
    result = {}
    thread = threading.Thread(
        target=lambda: result.setdefault("code", exporter.run(**kwargs)), daemon=True
    )
    thread.start()
    thread.join(60)
    if thread.is_alive():
        exporter.stop()
        thread.join(30)
        pytest.fail("the export run did not end")
    return result["code"]


@contextmanager
def _running(store, **options):
    """An exporter running in a thread; stopped when the block ends."""
    exporter = export.Exporter(store, say=lambda *_: None, **{**FAST, **options})
    result = {}
    thread = threading.Thread(
        target=lambda: result.setdefault("code", exporter.run()), daemon=True
    )
    thread.start()
    try:
        yield exporter, result
    finally:
        exporter.stop()
        thread.join(30)
        assert not thread.is_alive()


def _framed_uids(data: bytes) -> list[str]:
    """The metadata.uid of each whole octet-counted frame in data."""
    uids = []
    while (space := data.find(b" ")) > 0:
        length = int(data[:space])
        msg = data[space + 1 : space + 1 + length]
        if len(msg) < length:
            break
        uids.append(_parse(msg)["event"]["metadata"].get("uid"))
        data = data[space + 1 + length :]
    return uids


def _hashes(store) -> list[str]:
    return [e["hash"] for e in _entries(store)]


def _rehash(raw: str) -> str:
    body = json.loads(raw)
    body.pop("hash")
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _export_entries(store):
    return [e for e in _entries(store) if e["action"] in export.EXPORT_ACTIONS]


# -- delivery --------------------------------------------------------------------------


def test_a_unix_receiver_gets_every_entry_in_log_order_octet_counted(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        log = _entries(store)
        assert _wait(lambda: len(receiver.messages) == len(log) - 1)
        assert _uids(receiver) == [e["hash"] for e in log[:-1]]  # all but stopped
        prev = GENESIS_HASH
        for number, (frame, msg, entry) in enumerate(
            zip(receiver.frames, receiver.messages, log), 1
        ):
            assert frame == str(len(msg)).encode() + b" " + msg
            parsed = _parse(msg)
            event = parsed["event"]
            assert parsed["msgid"] == entry["action"]
            assert parsed["timestamp"] == entry["timestamp"]
            assert (parsed["hostname"], parsed["app"]) == ("node-1", "ns-bos-kernel")
            assert (parsed["procid"], parsed["sd"]) == ("-", "-")
            assert event["metadata"]["sequence"] == number
            assert event["unmapped"]["ngari"]["prev_hash"] == prev
            assert _rehash(event["raw_data"]) == event["metadata"]["uid"]
            prev = event["metadata"]["uid"]
        assert log[-1]["action"] == export.STOPPED
    finally:
        receiver.close()


def test_a_loopback_tcp_receiver_gets_every_entry_in_order(store):
    receiver = Receiver("tcp", ("127.0.0.1", 0))
    try:
        port = receiver.where[1]
        assert _set(store, "--tcp", f"127.0.0.1:{port}", "--hostname", "node-1") == 0
        assert _run(store, until_idle=True) == 0
        log = _entries(store)
        assert _wait(lambda: len(receiver.messages) == len(log) - 1)
        assert _uids(receiver) == [e["hash"] for e in log[:-1]]
    finally:
        receiver.close()


def test_an_ipv6_loopback_receiver_gets_every_entry(store):
    try:
        receiver = Receiver("tcp6", ("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback here")
    try:
        assert _set(store, "--tcp", f"[::1]:{receiver.where[1]}") == 0
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
    finally:
        receiver.close()


def test_a_unix_datagram_receiver_gets_one_message_per_datagram(store, sockdir):
    receiver = Receiver("dgram", str(sockdir / "log"))
    try:
        _set_unix(store, sockdir / "log")
        assert _run(store, until_idle=True) == 0
        log = _entries(store)
        assert _wait(lambda: len(receiver.messages) == len(log) - 1)
        assert _uids(receiver) == [e["hash"] for e in log[:-1]]
        assert all(m.startswith(b"<") for m in receiver.messages)  # no length prefix
    finally:
        receiver.close()


def test_entries_appended_while_it_runs_arrive_in_order(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store):
            for n in range(120):
                append_audit(_log(store), "intake_received", "local", f"r{n}", {"n": n})
            assert _wait(lambda: len(receiver.messages) >= len(_entries(store)))
        assert _uids(receiver) == _hashes(store)[: len(receiver.messages)]
        assert len(receiver.messages) == len(_entries(store)) - 1
    finally:
        receiver.close()


def test_a_second_run_sends_from_the_cursor_and_its_own_entries_go_too(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        first = len(_entries(store)) - 1
        assert _wait(lambda: len(receiver.messages) == first)
        assert _run(store, until_idle=True) == 0
        log = _entries(store)
        assert _wait(lambda: len(receiver.messages) == len(log) - 1)
        assert _uids(receiver) == [e["hash"] for e in log[:-1]]  # no duplicate
        started = [e for e in log if e["action"] == export.STARTED]
        assert [s["details"]["from"] for s in started] == [0, first]
    finally:
        receiver.close()


# -- the message -----------------------------------------------------------------------


def _entry(**fields):
    entry = {"timestamp": "2026-11-25T14:48:54.344690+00:00", "action": "delete",
             "actor": "system", "resource": "record", "details": {},
             "prev_hash": GENESIS_HASH}  # fmt: skip
    entry.update(fields)
    entry["hash"] = SovereignDataPlane._entry_hash(entry)
    return entry


def test_the_message_is_a_pure_function_whose_bytes_are_pinned():
    entry = _entry()
    msg = export.message(entry, 7, "node-1")
    assert msg == export.message(entry, 7, "node-1")
    head = b"<110>1 2026-11-25T14:48:54.344690+00:00 node-1 ns-bos-kernel - delete - "
    event = to_ocsf(entry, sequence=7, hostname="node-1")
    assert (
        msg
        == head + b"\xef\xbb\xbf" + json.dumps(event, separators=(",", ":")).encode()
    )
    assert export.frame(msg) == str(len(msg)).encode() + b" " + msg


@pytest.mark.parametrize(
    ("action", "details", "pri"),
    [("delete", {}, 110), ("agent_denied", {}, 109), ("agent_would_deny", {}, 108),
     ("audit_appends_failed", {}, 107), ("unknown_action_x", {}, 110)],
)  # fmt: skip
def test_the_pri_is_facility_13_with_the_events_severity(action, details, pri):
    msg = export.message(_entry(action=action, details=details), 1, "h")
    assert _parse(msg)["pri"] == pri


@pytest.mark.parametrize(
    ("action", "msgid"),
    [("a" * 32, "a" * 32), ("a" * 33, "-"), ("has space", "-"), ("caf\u00e9", "-"),
     ("line\nbreak", "-"), ("", "-")],
)  # fmt: skip
def test_the_msgid_is_the_action_when_it_fits_rfc_5424_else_a_dash(action, msgid):
    msg = export.message(_entry(action=action), 1, "h")
    assert msg.split(b" ")[5] == msgid.encode()
    assert b"\n" not in msg


def test_files_are_strict_json():
    for text in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": 1, "a": 1}', b"\xff"):
        with pytest.raises(ValueError):
            export._strict(text)
    assert export._strict(b'{"a": 1.5}') == {"a": 1.5}


def test_every_action_and_the_heartbeat_fit_a_msgid():
    from core.kernel.data_plane.ocsf import MAPPINGS

    for action in (*MAPPINGS, export.HEARTBEAT):
        assert export._MSGID.fullmatch(action), action


def test_no_message_exceeds_the_limit_and_the_header_bound_holds():
    host = ".".join(["a" * 63] * 3 + ["b" * 61]) + "."
    assert len(host) == 254
    huge = _entry(action="x" * 32, actor="\u00e9" * 5000, resource="\n" * 9000,
                  details={f"k{n}": "\x00" * 5000 for n in range(64)})  # fmt: skip
    msg = export.message(huge, 2**62, host)
    assert len(msg) <= export.MESSAGE_LIMIT
    head = msg.split(b"\xef\xbb\xbf", 1)[0]
    worst = export._header(1, "2026-11-25T14:48:54.344690+00:00", host, "x" * 32)
    assert len(head) == len(worst) <= export.HEADER_LIMIT
    assert export.MESSAGE_LIMIT == export.HEADER_LIMIT + 3 + EVENT_LIMIT


def test_hostile_entries_map_and_frame_without_breaking_the_framing(store, sockdir):
    log = _log(store)
    hostile = [
        ("line\nbreak\r\nand\x1b[2J", {"x": "a\nb"}),
        ("nul\x00inside", {"y": "\x00\x00"}),
        ("non-ascii \u202e\u00e9\u4e2d\U0001f600", {"z": "\u2028\u2029"}),
        ("huge", {f"k{n}": "v" * 4000 for n in range(40)}),
        ("12 <13>1 fake frame", {"len": "99999 "}),
    ]
    for resource, details in hostile:
        append_audit(log, "intake_received", "local", resource, details)
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        entries = _entries(store)
        assert _wait(lambda: len(receiver.messages) == len(entries) - 1)
        assert _uids(receiver) == [e["hash"] for e in entries[:-1]]
        for frame, msg in zip(receiver.frames, receiver.messages):
            assert frame == str(len(msg)).encode() + b" " + msg
            assert b"\n" not in msg and b"\x00" not in msg
            assert msg.replace(b"\xef\xbb\xbf", b"", 1).isascii()
            assert len(msg) <= export.MESSAGE_LIMIT
            event = _parse(msg)["event"]
            if "raw_data" in event:
                assert _rehash(event["raw_data"]) == event["metadata"]["uid"]
            else:
                assert event["metadata"]["is_truncated"] is True
    finally:
        receiver.close()


def test_the_heartbeat_names_the_cursor_and_is_not_written_to_the_log(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store, heartbeat_seconds=0.05):
            assert _wait(
                lambda: any(
                    _parse(m)["msgid"] == export.HEARTBEAT for m in receiver.messages
                )
            )
            logged = len(_entries(store))
            beats = lambda: [
                _parse(m) for m in list(receiver.messages)
                if _parse(m)["msgid"] == export.HEARTBEAT
            ]  # fmt: skip
            assert _wait(lambda: len(beats()) >= 3)
            assert len(_entries(store)) == logged
        beat = beats()[-1]["event"]
        sent = len(_uids(receiver))
        assert beat["unmapped"]["ngari"] == {
            "entries": sent,
            "hash": _hashes(store)[sent - 1],
        }
        assert (beat["class_uid"], beat["activity_id"], beat["type_uid"]) == (
            1008,
            99,
            100899,
        )
        assert "uid" not in beat["metadata"]
    finally:
        receiver.close()


def test_a_busy_export_sends_no_heartbeat(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True, options={"heartbeat_seconds": 3600}) == 0
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
        assert all(_parse(m)["msgid"] != export.HEARTBEAT for m in receiver.messages)
    finally:
        receiver.close()


# -- targets ---------------------------------------------------------------------------


def _no_target_recorded(store):
    assert export.TARGETS_CHANGED not in _actions(store)
    assert not (store / "audit" / "export" / "target.json").exists()


@pytest.mark.parametrize(
    "spec",
    [f"{LAN}:514", "localhost:514", "siem.example:514", "0.0.0.0:514",
     f"[::ffff:{LAN}]:514", "[2001:db8::1]:514", "[::]:514", "127.1:514",
     "[fe80::1%lo]:514", "::1:514", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536",
     "127.0.0.1:x", "127.0.0.1: 514", "0127.0.0.1:514", ":514"],
)  # fmt: skip
def test_a_tcp_target_that_is_not_a_loopback_address_is_refused(store, spec, capsys):
    assert _set(store, "--tcp", spec) == 1
    assert "refused: target not local" in capsys.readouterr().err
    _no_target_recorded(store)


@pytest.mark.parametrize("spec", ["127.0.0.1:514", f"{LAN}:514"])
def test_udp_is_refused_anywhere(store, spec, capsys):
    assert _set(store, "--udp", spec) == 1
    assert "refused: udp refused" in capsys.readouterr().err
    _no_target_recorded(store)


@pytest.mark.parametrize("address", ["127.0.0.1", "127.255.0.9", "[::1]",
                                     "[::ffff:127.0.0.2]"])  # fmt: skip
def test_a_loopback_tcp_target_is_set_and_recorded(store, address, capsys):
    assert _set(store, "--tcp", f"{address}:6514") == 0
    target = export.load_target(store)
    assert target.port == 6514 and target.host == export.loopback_address(
        address.strip("[]")
    )
    record = _entries(store)[-1]
    assert record["action"] == export.TARGETS_CHANGED and "mac" in record
    assert record["details"] == {"sha256": target.sha256, "previous": None,
                                 "kind": "tcp", "local": True}  # fmt: skip


def test_a_path_that_is_not_a_socket_or_holds_a_link_is_refused(store, sockdir, capsys):
    plain = sockdir / "plain"
    plain.write_text("")
    real = Receiver("unix", str(sockdir / "real.sock"))
    try:
        (sockdir / "link.sock").symlink_to(sockdir / "real.sock")
        (sockdir / "dir").mkdir()
        (sockdir / "linkdir").symlink_to(sockdir)
        for path in (plain, sockdir / "link.sock", sockdir / "missing.sock",
                     sockdir / "linkdir" / "real.sock", sockdir / "dir",
                     "relative.sock", "/" + "x" * 120):  # fmt: skip
            assert _set(store, "--unix", str(path)) == 1, path
            assert "refused: target not local" in capsys.readouterr().err
        _no_target_recorded(store)
        assert _set(store, "--unix", str(sockdir / "real.sock")) == 0
    finally:
        real.close()


def test_a_hostname_that_is_not_one_is_refused(store, sockdir, capsys):
    real = Receiver("unix", str(sockdir / "r.sock"))
    try:
        for name in ("has space", "under_score", "a" * 64, "-lead"):
            assert (
                _set(store, "--unix", str(sockdir / "r.sock"), f"--hostname={name}")
                == 1
            )
            assert "refused: hostname not valid" in capsys.readouterr().err
        _no_target_recorded(store)
    finally:
        real.close()


def test_the_default_hostname_is_the_machines_or_localhost(monkeypatch):
    monkeypatch.setattr(
        os, "uname", lambda: os.uname_result(("L", "node-7", "", "", ""))
    )
    assert export.default_hostname() == "node-7"
    monkeypatch.setattr(
        os, "uname", lambda: os.uname_result(("L", "bad name", "", "", ""))
    )
    assert export.default_hostname() == "localhost"


def test_the_record_comes_before_the_file_and_a_crash_between_is_refused(
    store, sockdir, monkeypatch, capsys
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock", "first")
        before = export.load_target(store).sha256

        def crash(*args):
            raise OSError(errno.EIO, "crash")

        monkeypatch.setattr(export, "_replace_file", crash)
        with pytest.raises(OSError):
            export.set_target(store, export.target_bytes("unix", str(sockdir / "r.sock"),
                                                         "second"), "operator", _mac_key(store))  # fmt: skip
        record = _entries(store)[-1]
        assert record["details"]["previous"] == before
        assert export.load_target(store).sha256 == before  # the file is the old one
        monkeypatch.undo()
        assert _run(store, until_idle=True) == 1
        assert _export_entries(store)[-1]["details"] == {
            "reason": "target not recorded",
            "suppressed": 0,
        }
        _set_unix(store, sockdir / "r.sock", "second")
        assert _run(store, until_idle=True) == 0
    finally:
        receiver.close()


def _write_target(store, data: bytes, mode=0o600):
    folder = store / "audit" / "export"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / "target.json"
    if path.exists() or path.is_symlink():
        path.unlink()
    path.write_bytes(data)
    path.chmod(mode)
    return path


def _record(store, data: bytes, keyed=True):
    append_audit(
        _log(store), export.TARGETS_CHANGED, "operator", "audit",
        {"sha256": hashlib.sha256(data).hexdigest(), "previous": None,
         "kind": "tcp", "local": True},
        _mac_key(store) if keyed else None,
    )  # fmt: skip


def _last_failure(store):
    return _export_entries(store)[-1]["details"]["reason"]


@pytest.mark.parametrize(
    ("record", "reason"),
    [({"host": LAN}, "target not local"), ({"host": "localhost"}, "target not local"),
     ({"host": "0.0.0.0"}, "target not local"),
     ({"host": f"::ffff:{LAN}"}, "target not local"),
     ({"host": "::ffff:127.0.0.1"}, "target not local"),  # not as written
     ({"kind": "udp"}, "udp refused"), ({"kind": "tls"}, "target unreadable"),
     ({"port": 0}, "target unreadable"), ({"port": True}, "target unreadable"),
     ({"version": 2}, "target unreadable"), ({"extra": 1}, "target unreadable"),
     ({"hostname": "a b"}, "target unreadable")],
)  # fmt: skip
def test_a_recorded_target_file_that_is_not_local_is_refused_at_run_time(
    store, record, reason
):
    target = {"version": 1, "kind": "tcp", "host": "127.0.0.1", "port": 6514,
              "hostname": "h", **record}  # fmt: skip
    data = json.dumps(target).encode()
    _write_target(store, data)
    _record(store, data)
    assert _run(store, until_idle=True) == 1
    assert _last_failure(store) == reason
    assert export.STARTED not in _actions(store)


def test_a_socket_replaced_after_it_was_set_is_refused_at_run_time(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    _set_unix(store, sockdir / "r.sock")
    receiver.close()
    os.unlink(sockdir / "r.sock")
    other = Receiver("unix", str(sockdir / "other.sock"))
    try:
        (sockdir / "r.sock").symlink_to(sockdir / "other.sock")
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "target not local"
        assert other.messages == []
    finally:
        other.close()


@pytest.mark.parametrize(
    "case", ["unrecorded", "hand-edited", "unkeyed record", "record of another file"]
)
def test_a_target_file_with_no_record_is_refused(store, sockdir, case):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        data = export.target_bytes("unix", str(sockdir / "r.sock"), "node-1")
        if case == "hand-edited":
            _set_unix(store, sockdir / "r.sock")
            data = data.replace(b"node-1", b"node-2")
        elif case == "unkeyed record":
            _record(store, data, keyed=False)
        elif case == "record of another file":
            _record(store, data + b" ")
        _write_target(store, data)
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "target not recorded"
        assert receiver.messages == []
    finally:
        receiver.close()


def test_with_no_target_the_export_is_off(store, capsys):
    assert _run(store, until_idle=True) == 1
    assert _last_failure(store) == "no target"
    assert audit_cli.cli(["export", "show"], _env(store)) == 0
    assert "audit export show: no target" in capsys.readouterr().out


def test_with_no_audit_log_nothing_is_written(tmp_path):
    store = tmp_path / "sovereign"
    assert _run(store, until_idle=True) == 1
    assert not store.exists()


class _Waited(BaseException):
    """A read that waited: nothing in the export may catch it."""


def _alarm(seconds=5):
    def ring(*_):
        raise _Waited

    signal.signal(signal.SIGALRM, ring)
    signal.alarm(seconds)


@pytest.mark.parametrize(
    "case",
    ["fifo", "link", "mode", "directory mode", "duplicate key", "nan", "too large",
     "not json", "not an object", "not utf-8"],
)  # fmt: skip
def test_a_target_file_that_is_not_a_private_regular_file_of_strict_json_is_refused(
    store, sockdir, case
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        path = store / "audit" / "export" / "target.json"
        good = path.read_bytes()
        body = good.decode().rstrip("\n").rstrip("}")
        if case == "fifo":
            path.unlink()
            os.mkfifo(path, 0o600)
        elif case == "link":
            (store / "elsewhere.json").write_bytes(good)
            (store / "elsewhere.json").chmod(0o600)
            path.unlink()
            path.symlink_to(store / "elsewhere.json")
        elif case == "mode":
            path.chmod(0o640)
        elif case == "directory mode":
            path.parent.chmod(0o750)
        else:
            data = {
                "duplicate key": body + ', "kind": "unix"}',
                "nan": body + ', "port": NaN}',
                "too large": body + ', "pad": "' + "x" * 5000 + '"}',
                "not json": "{",
                "not an object": "[]",
                "not utf-8": "\udcff",
            }[case]
            path.write_bytes(data.encode("utf-8", "surrogateescape"))
        _alarm()
        try:
            assert _run(store, until_idle=True, here=True) == 1
        finally:
            signal.alarm(0)
        assert _last_failure(store) == "target unreadable"
        assert receiver.messages == []
    finally:
        receiver.close()


def test_show_prints_the_target_and_whether_it_is_recorded(store, sockdir, capsys):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        capsys.readouterr()
        assert audit_cli.cli(["export", "show"], _env(store)) == 0
        out = capsys.readouterr().out
        assert f"target: unix {sockdir / 'r.sock'}" in out and "recorded: yes" in out
        assert "hostname: node-1" in out
        path = store / "audit" / "export" / "target.json"
        path.write_bytes(path.read_bytes().replace(b"node-1", b"node-2"))
        assert audit_cli.cli(["export", "show"], _env(store)) == 1
        assert "recorded: no" in capsys.readouterr().out
    finally:
        receiver.close()


def test_setting_needs_the_card_where_roles_are_set(store, sockdir, capsys):
    from core.kernel.data_plane.roles import roles_bytes

    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        assert _set(store, "--unix", str(sockdir / "r.sock")) == 1
        assert (
            "audit export-target needs NGARI_OPERATOR_AUTH=card"
            in capsys.readouterr().err
        )
        _no_target_recorded(store)
    finally:
        receiver.close()


def _card_site(store, card, roles):
    from cryptography.hazmat.primitives import hashes

    from core.kernel.data_plane.operator_auth import identity_bytes
    from core.kernel.data_plane.roles import roles_bytes

    cert = card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": roles}))
    return _env(store, NGARI_OPERATOR_AUTH="card", NGARI_PKCS11_MODULE=card.module,
                NGARI_PKCS11_TOKEN=card.token)  # fmt: skip


@pytest.mark.parametrize(("roles", "code"), [(["admin"], 0), (["sponsor"], 1)])
def test_an_admins_card_sets_the_target_and_is_named(
    store, sockdir, soft_card, tmp_path, roles, code, capsys
):
    env = _card_site(store, soft_card, roles)
    pin = tmp_path / "pin"
    pin.write_text(soft_card.pin)
    pin.chmod(0o600)
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        assert _set(store, "--unix", str(sockdir / "r.sock"), "--pin-file", str(pin),
                    env=env) == code  # fmt: skip
        (auth,) = [e for e in _entries(store) if e["action"] == "operator_auth"]
        assert auth["resource"] == "audit export-target"
        assert auth["details"]["ok"] is (code == 0)
        if code == 0:
            assert _entries(store)[-1]["actor"] == "jdoe"
        else:
            _no_target_recorded(store)
    finally:
        receiver.close()


def test_the_loopback_test_agrees_with_the_inference_clients_on_every_literal():
    from core.kernel.inference import loopback_problem

    literals = ["127.0.0.1", "127.255.255.254", "126.255.255.255", "128.0.0.1",
                "0.0.0.0", LAN, "::1", "::", "::2", "::ffff:127.0.0.1",
                "::ffff:127.9.9.9", f"::ffff:{LAN}", "2001:db8::1", "fe80::1",
                "127.1", "0x7f000001", "2130706433"]  # fmt: skip
    for host in literals:
        shown = f"[{host}]" if ":" in host else host
        assert (export.loopback_address(host) is not None) == (
            loopback_problem(f"http://{shown}:1/") is None
        ), host
    assert loopback_problem("http://localhost:1/") is None
    assert export.loopback_address("localhost") is None  # never looked up


# -- air gap ---------------------------------------------------------------------------


@pytest.mark.parametrize("gap", ["1", "", "0"])
def test_local_targets_work_and_others_are_refused_whatever_the_air_gap(
    store, sockdir, monkeypatch, gap, capsys
):
    monkeypatch.setenv("NGARI_AIR_GAP", gap)
    env = _env(store, NGARI_AIR_GAP=gap)
    assert _set(store, "--tcp", f"{LAN}:514", env=env) == 1
    assert "refused: target not local" in capsys.readouterr().err
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        assert _set(store, "--unix", str(sockdir / "r.sock"), env=env) == 0
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
    finally:
        receiver.close()
    data = json.dumps({"version": 1, "kind": "tcp", "host": LAN, "port": 514,
                       "hostname": "h"}).encode()  # fmt: skip
    _write_target(store, data)
    _record(store, data)
    assert _run(store, until_idle=True) == 1
    assert _last_failure(store) == "target not local"


# -- the cursor ------------------------------------------------------------------------


def _held_untrusted(store, reason="socket not trusted"):
    """A run that meets a receiver it does not trust, or one that no process
    has accepted (reason "not accepted"), records it once and keeps trying,
    sending nothing to it."""
    with _running(store) as (_, result):
        assert _wait(lambda: export.FAILED in _actions(store))
        time.sleep(0.2)
        assert "code" not in result  # still trying, not stopped
    assert result["code"] == 0
    failed = [e for e in _export_entries(store) if e["action"] == export.FAILED]
    assert [f["details"]["reason"] for f in failed] == [reason]


def _cursor_path(store):
    return store / "audit" / "export" / "target.cursor.json"


def test_the_cursor_is_private_and_names_the_last_entry_sent(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        path = _cursor_path(store)
        assert path.stat().st_mode & 0o777 == 0o600
        assert (path.parent.stat().st_mode & 0o777) == 0o700
        cursor = json.loads(path.read_text())
        log = _entries(store)
        size = len(b"".join(_log(store).read_bytes().splitlines(keepends=True)[:-1]))
        assert cursor == {"version": 1, "entries": len(log) - 1,
                          "hash": log[-2]["hash"], "offset": size,
                          "sent_at": cursor["sent_at"]}  # fmt: skip
        assert not [p for p in path.parent.iterdir() if p.name.endswith(".tmp")]
    finally:
        receiver.close()


def test_the_cursor_is_replaced_whole_or_not_at_all(store, sockdir, monkeypatch):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        before = _cursor_path(store).read_bytes()
        append_audit(_log(store), "intake_received", "local", "x", {})
        real = os.replace

        def refuse(src, dst, **kwargs):
            if str(dst).endswith("target.cursor.json"):
                raise OSError(errno.ENOSPC, "full")
            return real(src, dst, **kwargs)

        monkeypatch.setattr(os, "replace", refuse)
        with _running(store) as (_, result):
            assert _wait(lambda: export.FAILED in _actions(store))
            assert _cursor_path(store).read_bytes() == before
            assert "code" not in result  # it waits for the disk
        monkeypatch.undo()
        assert _cursor_path(store).read_bytes() == before
        assert _last_failure(store) == "cursor not written"
        assert not [
            p for p in _cursor_path(store).parent.iterdir() if p.name.endswith(".tmp")
        ]
    finally:
        receiver.close()


@pytest.mark.parametrize(
    "bad",
    [b"{", b"[]", b'{"version": 1}', b"\xff",
     b'{"version":1,"entries":-1,"hash":"' + b"0" * 64 + b'","offset":0,"sent_at":null}',
     b'{"version":1,"entries":0,"hash":"' + b"a" * 64 + b'","offset":0,"sent_at":null}',
     b'{"version":1,"entries":2,"hash":"' + b"a" * 64 + b'","offset":0,"sent_at":null}',
     b'{"version":1,"entries":true,"hash":"' + b"a" * 64 + b'","offset":9,"sent_at":null}',
     b'{"version":1,"entries":1,"entries":1,"hash":"' + b"a" * 64 + b'","offset":9,"sent_at":null}',
     b'{"version":2,"entries":1,"hash":"' + b"a" * 64 + b'","offset":9,"sent_at":null}',
     b'{"version":true,"entries":1,"hash":"' + b"a" * 64 + b'","offset":9,"sent_at":null}',
     b'{"version":1,"entries":1,"hash":"' + b"A" * 64 + b'","offset":9,"sent_at":null}',
     b'{"version":1,"entries":1,"hash":"' + b"a" * 64 + b'","offset":9,"sent_at":5}',
     b'{"version":1,"entries":1,"hash":"' + b"a" * 64 + b'","offset":9,"sent_at":null,"x":1}'],
)  # fmt: skip
def test_an_unreadable_cursor_is_set_aside_and_stops_the_export(store, sockdir, bad):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        path = _cursor_path(store)
        path.write_bytes(bad)
        path.chmod(0o600)
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "cursor unreadable"
        assert not path.exists()
        (aside,) = path.parent.glob("target.cursor.json.unreadable-*")
        assert aside.read_bytes() == bad
        assert receiver.messages == []
        assert _run(store, until_idle=True) == 0  # from the start: duplicates only
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
    finally:
        receiver.close()


def test_a_cursor_that_is_a_fifo_or_a_link_is_set_aside_without_waiting(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        path = _cursor_path(store)
        os.mkfifo(path, 0o600)
        _alarm()
        try:
            assert _run(store, until_idle=True, here=True) == 1
        finally:
            signal.alarm(0)
        assert _last_failure(store) == "cursor unreadable"
        assert not path.exists()
        (store / "other").write_text("{}")
        path.symlink_to(store / "other")
        assert _run(store, until_idle=True) == 1
        assert not path.is_symlink() and (store / "other").read_text() == "{}"
    finally:
        receiver.close()


def test_from_start_sets_the_cursor_aside_and_sends_everything_again(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        first = len(_entries(store)) - 1
        assert _wait(lambda: len(receiver.messages) == first)
        assert _run(store, from_start=True, until_idle=True) == 0
        log = _entries(store)
        assert _wait(lambda: len(receiver.messages) == first + len(log) - 1)
        assert _uids(receiver)[first:] == [e["hash"] for e in log[:-1]]
        assert list(_cursor_path(store).parent.glob("target.cursor.json.replaced-*"))
        assert _export_entries(store)[-2]["details"]["from"] == 0
    finally:
        receiver.close()


def _cursor(store, entries, hash_, offset):
    path = _cursor_path(store)
    path.write_bytes(export.Cursor(entries, hash_, offset).to_bytes())
    path.chmod(0o600)


@pytest.mark.parametrize(
    "case", ["past the end", "another hash", "mid line", "count 0 offset", "one short"]
)
def test_a_cursor_the_log_does_not_hold_stops_the_export(store, sockdir, case):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        size = _log(store).stat().st_size
        first = _entries(store)[0]["hash"]
        line = len(_log(store).read_bytes().splitlines(keepends=True)[0])
        _cursor(store, *{
            "past the end": (99, first, size + 10),
            "another hash": (1, "b" * 64, line),
            "mid line": (1, first, line - 3),
            "count 0 offset": (1, first, line + 5),
            "one short": (1, first, line - 1),
        }[case])  # fmt: skip
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "log does not hold cursor"
        assert receiver.messages == []
    finally:
        receiver.close()


# -- a log cut or replaced ---------------------------------------------------------------


def test_a_log_cut_back_stops_the_export_with_a_keyless_entry(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        lines = _log(store).read_bytes().splitlines(keepends=True)
        _log(store).write_bytes(b"".join(lines[:6]))  # up to the target record
        sent = len(receiver.messages)
        assert _run(store, until_idle=True) == 1
        failure = _entries(store)[-1]
        assert failure["action"] == export.FAILED and "mac" not in failure
        assert failure["details"] == {
            "reason": "log does not hold cursor",
            "suppressed": 0,
        }
        assert failure["actor"] == "exporter"
        assert len(receiver.messages) == sent
    finally:
        receiver.close()


def test_a_log_replaced_while_it_runs_stops_the_export(store, sockdir, tmp_path):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store) as (_, result):
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            other = tmp_path / "other"
            other.write_bytes(_log(store).read_bytes()[:200])
            os.replace(other, _log(store))
            assert _wait(lambda: "code" in result)
        assert result["code"] == 1
        assert _last_failure(store) == "log does not hold cursor"
    finally:
        receiver.close()


def test_a_log_replaced_by_a_copy_that_holds_the_cursor_goes_on(
    store, sockdir, tmp_path
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store) as (_, result):
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            copy = tmp_path / "copy"
            shutil.copy2(_log(store), copy)
            os.replace(copy, _log(store))
            append_audit(_log(store), "intake_received", "local", "after", {})
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            assert "code" not in result
        assert result["code"] == 0
        assert _uids(receiver) == _hashes(store)[:-1]
    finally:
        receiver.close()


def test_an_entry_edited_after_the_cursor_stops_the_export(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        sent = len(receiver.messages)
        append_audit(_log(store), "intake_received", "local", "aaaa", {})
        data = _log(store).read_bytes()
        _log(store).write_bytes(data[: data.rindex(b'"aaaa"')] + b'"bbbb"' +
                                data[data.rindex(b'"aaaa"') + 6 :])  # fmt: skip
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "chain broken"
        assert _wait(lambda: len(receiver.messages) == sent + 1)  # the last stop
        time.sleep(0.1)
        assert len(receiver.messages) == sent + 1
    finally:
        receiver.close()


def test_an_entry_inserted_after_the_cursor_stops_the_export(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        lines = _log(store).read_bytes().splitlines(keepends=True)
        alien = _entry(prev_hash="c" * 64)
        _log(store).write_bytes(b"".join(lines) + (json.dumps(alien) + "\n").encode())
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "chain broken"
    finally:
        receiver.close()


def test_an_entry_the_mapper_refuses_stops_the_export_before_it(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        prev = _entries(store)[-1]["hash"]
        odd = _entry(prev_hash=prev, extra="field")
        with open(_log(store), "ab") as f:
            f.write((json.dumps(odd) + "\n").encode())
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "entry not mappable"
        cursor = json.loads(_cursor_path(store).read_text())
        assert cursor["hash"] == prev  # sent up to the entry before it
    finally:
        receiver.close()


def test_an_entry_longer_than_the_limit_stops_the_export(store, sockdir, monkeypatch):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        append_audit(_log(store), "intake_received", "local", "x", {"y": "z" * 5000})
        monkeypatch.setattr(export, "LINE_LIMIT", 1000)
        monkeypatch.setattr(export, "READ_LIMIT", 600)
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "entry too large"
    finally:
        receiver.close()


def test_a_long_log_is_read_in_chunks_of_the_read_limit(store, sockdir, monkeypatch):
    for n in range(60):
        append_audit(
            _log(store), "intake_received", "local", f"r{n}", {"pad": "p" * 3000}
        )
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    asked = []
    real = export._chunk

    def chunk(log, offset, limit):
        asked.append(limit)
        data = real(log, offset, limit)
        assert len(data[0]) <= export.READ_LIMIT
        return data

    monkeypatch.setattr(export, "_chunk", chunk)
    monkeypatch.setattr(export, "READ_LIMIT", 8192)
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
        assert max(asked) <= 8192 and len(asked) > 20
    finally:
        receiver.close()


# -- sinks that are dead or slow -----------------------------------------------------------


def test_a_dead_sink_writes_one_failure_then_one_recovery(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()  # the socket file stays; nobody listens
    with _running(store) as (exporter, _):
        assert _wait(lambda: export.FAILED in _actions(store))
        time.sleep(0.5)  # many attempts
        os.unlink(path)
        receiver = Receiver("unix", path)
        try:
            assert _wait(lambda: export.RESUMED in _actions(store))
            assert _wait(lambda: len(receiver.messages) >= len(_entries(store)) - 2)
        finally:
            exporter.stop()
    receiver.close()
    entries = _export_entries(store)
    failed = [e for e in entries if e["action"] == export.FAILED]
    resumed = [e for e in entries if e["action"] == export.RESUMED]
    assert [f["details"] for f in failed] == [
        {"reason": "connect failed", "suppressed": 0}
    ]
    assert len(resumed) == 1 and resumed[0]["details"]["attempts"] >= 3
    assert resumed[0]["details"]["since"] <= resumed[0]["timestamp"]
    assert _uids(receiver) == _hashes(store)[: len(receiver.messages)]


def test_a_sink_that_does_not_read_is_a_send_failure(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path, listen=False)
    receiver.sock.listen(8)  # accepts, never reads
    try:
        _set_unix(store, path)
        with _running(store, timeout=0.2):
            assert _wait(lambda: export.FAILED in _actions(store))
            time.sleep(0.5)
        failed = [e for e in _export_entries(store) if e["action"] == export.FAILED]
        assert [f["details"] for f in failed] == [
            {"reason": "send failed", "suppressed": 0}
        ]
        assert json.loads(_cursor_path(store).read_text())["entries"] == 0
    finally:
        receiver.close()


def test_a_peer_that_closes_its_end_gets_the_rest_and_nothing_is_recorded(
    store, sockdir
):
    path = str(sockdir / "r.sock")
    raw = socket.socket(socket.AF_UNIX)
    raw.bind(path)
    raw.listen(8)
    got = []

    def serve():
        conn, _ = raw.accept()  # the first connection: read one frame, close
        got.append(conn.recv(1 << 16))
        conn.close()
        while True:
            try:
                conn, _ = raw.accept()
            except OSError:
                return
            with conn:
                while data := conn.recv(1 << 16):
                    got.append(data)

    threading.Thread(target=serve, daemon=True).start()
    try:
        _set_unix(store, path)
        with _running(store):

            def every_entry_arrived():  # sent again: a duplicate, not a gap
                return set(_hashes(store)) <= set(_framed_uids(b"".join(got)))

            assert _wait(every_entry_arrived)
        # A connection that worked is made again once with no record.
        assert export.FAILED not in _actions(store)
    finally:
        raw.close()


def _append_latency(log, count=40) -> float:
    times = []
    for n in range(count):
        start = time.perf_counter()
        append_audit(log, "intake_received", "local", f"t{n}", {"n": n})
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def test_a_slow_sink_does_not_hold_up_the_kernels_appends(store, sockdir):
    for n in range(200):
        append_audit(
            _log(store), "intake_received", "local", f"b{n}", {"pad": "p" * 500}
        )
    alone = _append_latency(_log(store))
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path, delay=0.05)  # reads 256 bytes every 50 ms
    try:
        _set_unix(store, path)
        with _running(store):
            assert _wait(lambda: len(receiver.messages) >= 2)
            exporting = _append_latency(_log(store))
            assert len(receiver.messages) < 100  # still behind: it was reading
    finally:
        receiver.close()
    assert exporting <= max(10 * alone, 0.05), (alone, exporting)


# -- the exporter's own entries ---------------------------------------------------------------


def test_export_entries_are_keyless_and_the_log_still_verifies(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        entries = _export_entries(store)
        assert [e["action"] for e in entries] == [export.STARTED, export.STOPPED]
        assert all("mac" not in e and e["actor"] == "exporter" for e in entries)
        assert set(export.EXPORT_ACTIONS) <= KEYLESS_ACTIONS
        assert export.TARGETS_CHANGED not in KEYLESS_ACTIONS
        assert entries[1]["details"] == {"sent": len(_entries(store)) - 1,
                                         "bytes": sum(map(len, receiver.messages))}  # fmt: skip
        assert check_audit_chain(_log(store), _mac_key(store)) is None
        assert audit_cli.cli(["verify"], _env(store)) == 0
    finally:
        receiver.close()


def test_the_kernel_cannot_write_an_export_entry_with_its_key(store):
    plane = SovereignDataPlane(str(store))
    for action in export.EXPORT_ACTIONS:
        with pytest.raises(ValueError, match="data plane only"):
            plane.record(action, "kernel", "audit", {})


def test_an_idle_export_writes_nothing_more(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store):
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            count = len(_entries(store))
            time.sleep(0.5)  # about 50 polls
            assert len(_entries(store)) == count
            assert len(receiver.messages) == count
    finally:
        receiver.close()
    assert _actions(store).count(export.STARTED) == 1
    assert _actions(store).count(export.STOPPED) == 1


_ALLOWED = {
    export.STARTED: {"kind": {"unix", "tcp"}, "local": {True}, "from": int},
    export.FAILED: {"reason": None, "suppressed": int},
    export.RESUMED: {"attempts": int, "since": str},
    export.STOPPED: {"sent": int, "bytes": int},
}


def test_no_export_entry_or_line_holds_a_path_a_key_or_entry_content(
    store, sockdir, capsys
):
    marker = "MARK-IN-AN-ENTRY"
    append_audit(_log(store), "intake_received", "local", marker, {"payload": marker})
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    capsys.readouterr()  # the success line of the set may name the path
    receiver.close()
    lines = []
    exporter = export.Exporter(store, say=lines.append, **FAST)
    thread = threading.Thread(target=exporter.run, daemon=True)
    thread.start()
    assert _wait(lambda: export.FAILED in _actions(store))
    os.unlink(path)
    receiver = Receiver("unix", path)
    assert _wait(lambda: export.RESUMED in _actions(store))
    exporter.stop()
    thread.join(30)
    receiver.close()
    # A cut log, an unreadable cursor: the stops print fixed words.
    _cursor_path(store).write_text("{" + marker)
    assert export.Exporter(store, say=lines.append, **FAST).run(until_idle=True) == 1
    key = (store / "keys" / "master.key").read_bytes().strip().decode()
    for entry in _export_entries(store):
        allowed = _ALLOWED[entry["action"]]
        assert set(entry["details"]) == set(allowed), entry
        for name, kind in allowed.items():
            value = entry["details"][name]
            if kind is None:
                assert value in export.REASONS, value
            elif isinstance(kind, set):
                assert value in kind
            else:
                assert isinstance(value, kind)
        text = json.dumps(entry)
        assert marker not in text and path not in text and str(sockdir) not in text
        assert entry["resource"] == "audit"
    captured = capsys.readouterr()
    out = "\n".join(lines) + captured.out + captured.err
    assert marker not in out and path not in out and key not in out
    assert lines and all(line.startswith("audit export run: ") for line in lines)


def test_the_exporter_reads_no_key(store, sockdir, tmp_path):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        shutil.move(store / "keys", tmp_path / "keys-away")
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
        assert not (store / "keys").exists()
    finally:
        receiver.close()


def test_a_target_changed_while_it_runs_stops_it_cleanly(store, sockdir, capsys):
    one, two = (
        Receiver("unix", str(sockdir / "one")),
        Receiver("unix", str(sockdir / "two")),
    )
    try:
        _set_unix(store, sockdir / "one")
        lines = []
        exporter = export.Exporter(store, say=lines.append, **FAST)
        result = {}
        thread = threading.Thread(
            target=lambda: result.setdefault("code", exporter.run()), daemon=True
        )
        thread.start()
        assert _wait(lambda: len(one.messages) == len(_entries(store)))
        _set_unix(store, sockdir / "two")
        thread.join(30)
        exporter.stop()  # a run that did not stop on its own fails below
        thread.join(30)
        assert result["code"] == 0
        assert lines == ["audit export run: the target changed; run the export again"]
        assert _entries(store)[-1]["action"] == export.STOPPED
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(two.messages) >= 2)
        assert two.messages and _uids(two)[0] == _hashes(store)[len(one.messages)]
    finally:
        one.close()
        two.close()


def test_an_older_target_record_after_the_cursor_does_not_stop_it(store, sockdir):
    one, two = (
        Receiver("unix", str(sockdir / "one")),
        Receiver("unix", str(sockdir / "two")),
    )
    try:
        _set_unix(store, sockdir / "one")
        _set_unix(store, sockdir / "two")  # both records lie past the cursor
        assert _run(store, until_idle=True) == 0
        assert one.messages == []
        assert _wait(lambda: len(two.messages) == len(_entries(store)) - 1)
    finally:
        one.close()
        two.close()


# -- status ------------------------------------------------------------------------------


def test_status_gives_the_cursor_the_lag_and_the_last_failure(store, sockdir, capsys):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    try:
        _set_unix(store, path)
        capsys.readouterr()
        assert audit_cli.cli(["export", "status"], _env(store)) == 0
        out = capsys.readouterr().out
        assert (
            "cursor: entry 0" in out and f"lag: {len(_entries(store))} entries" in out
        )
        assert "last success: none" in out and "last failure: none" in out
        assert _run(store, until_idle=True) == 0
        append_audit(_log(store), "intake_received", "local", "x", {})
        append_audit(
            _log(store), export.FAILED, "someone", "audit", {"reason": "forged"}
        )
        assert audit_cli.cli(["export", "status"], _env(store)) == 0
        out = capsys.readouterr().out
        cursor = json.loads(_cursor_path(store).read_text())
        assert f"cursor: entry {cursor['entries']} ({cursor['hash'][:16]})" in out
        assert "lag: 3 entries" in out and f"last success: {cursor['sent_at']}" in out
        assert "last failure: none" in out  # an entry another actor wrote
        append_audit(
            _log(store), export.FAILED, "exporter", "audit", {"reason": "send failed"}
        )
        assert audit_cli.cli(["export", "status"], _env(store)) == 0
        assert "last failure: send failed\n" in capsys.readouterr().out
        append_audit(_log(store), export.RESUMED, "exporter", "audit", {})
        assert audit_cli.cli(["export", "status"], _env(store)) == 0
        assert "last failure: send failed (resumed since)" in capsys.readouterr().out
        _cursor_path(store).write_text("{")
        assert audit_cli.cli(["export", "status"], _env(store)) == 1
        assert "cursor: cursor unreadable" in capsys.readouterr().out
        assert _cursor_path(store).exists()  # status sets nothing aside
    finally:
        receiver.close()


# -- its own process, and zero egress --------------------------------------------------------


def _zero_egress():
    spec = importlib.util.spec_from_file_location(
        "zero_egress", ROOT / "scripts" / "zero_egress.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("kind", ["unix", "tcp"])
def test_the_export_process_stays_on_the_machine_and_stops_on_sigterm(
    store, sockdir, kind
):
    zero_egress = _zero_egress()
    if kind == "unix":
        receiver = Receiver("unix", str(sockdir / "r.sock"))
        _set_unix(store, sockdir / "r.sock")
    else:
        receiver = Receiver("tcp", ("127.0.0.1", 0))
        assert _set(store, "--tcp", f"127.0.0.1:{receiver.where[1]}") == 0
    env = {**os.environ, "NGARI_DATA_DIR": str(store.parent)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "core.kernel", "audit", "export", "run"], cwd=ROOT,
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )  # fmt: skip
    try:
        assert _wait(lambda: len(receiver.messages) >= len(_entries(store)), 60)
        assert zero_egress.sockets_off_the_machine(proc.pid) == []
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(60) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
        receiver.close()
    assert _entries(store)[-1]["action"] == export.STOPPED
    assert audit_cli.cli(["verify"], _env(store)) == 0


@pytest.mark.parametrize("change", ["link", "edited"])
def test_the_target_is_checked_again_before_each_connect(
    store, sockdir, change, monkeypatch
):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()  # dead: the export retries
    now = _clock(monkeypatch)
    with _running(store) as (_, result):
        assert _wait(lambda: export.FAILED in _actions(store))
        now[0] += export.EPISODE_SECONDS  # so that the stop is written too
        if change == "link":
            os.unlink(path)
            other = Receiver("unix", str(sockdir / "other"))
            os.symlink(sockdir / "other", path)
        else:
            other = Receiver("unix", path + "2")
            target = store / "audit" / "export" / "target.json"
            target.write_bytes(target.read_bytes().replace(b"node-1", b"node-9"))
        assert _wait(lambda: "code" in result)
    other.close()
    assert result["code"] == 1
    reason = "target not local" if change == "link" else "target not recorded"
    assert _last_failure(store) == reason
    assert other.messages == []


def test_the_page_states_the_limits_the_code_has():
    page = " ".join((ROOT / "docs" / "SIEM_EXPORT.md").read_text().split())
    assert export.READ_LIMIT == 256 * 1024 and "at most 256 KiB at a time" in page
    assert export.LINE_LIMIT == 16 << 20 and "longer than 16 MiB" in page
    assert export.SEND_TIMEOUT == 10 and "more than 10 seconds fails" in page
    assert (export.BACKOFF_FIRST, export.BACKOFF_LAST) == (1, 300)
    assert "after 1 second, then 2, doubling up to 300 seconds" in page
    assert (
        export.HEARTBEAT_SECONDS == 300 and "a heartbeat goes every 300 seconds" in page
    )
    assert export.FILE_LIMIT == 4096 and "of at most 4096 bytes" in page
    assert export.EPISODE_SECONDS == 300 and "with a window of 300 seconds" in page
    assert "| Event | Entries per window | What is guaranteed |" in page
    assert (export.STEADY_MESSAGES, export.STEADY_SECONDS) == (100, 60)
    assert "only after 100 messages, or 60 seconds" in page
    assert export.ALREADY_RUNNING == 2 and "a second one exits 2" in page
    assert (f"the header at most {export.HEADER_LIMIT}, so a message is at most "
            f"{export.MESSAGE_LIMIT} bytes") in page  # fmt: skip
    for reason in export.REASONS:
        assert f"`{reason}`" in page, reason
    audit_log = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
    row = audit_log.split("| `audit_export_failed` |", 1)[1].split("|")[1]
    assert (
        set(re.findall(r"`([^`]+)`", row)) - {"reason", "suppressed"} == export.REASONS
    )
    for name in ("run", "show", "status"):
        with pytest.raises(SystemExit) as caught:
            audit_cli.cli(["export", name, "--help"])
        assert caught.value.code == 0
        assert f"audit export {name}" in page


def test_a_start_after_a_failure_counts_as_resumed_in_the_status(store, capsys):
    append_audit(_log(store), export.FAILED, "exporter", "audit", {"reason": "error"})
    assert audit_cli.cli(["export", "status"], _env(store)) == 0
    assert "last failure: error\n" in capsys.readouterr().out
    append_audit(_log(store), export.STARTED, "exporter", "audit", {})
    assert audit_cli.cli(["export", "status"], _env(store)) == 0
    assert "last failure: error (resumed since)" in capsys.readouterr().out


def test_sigint_stops_the_export_process_as_sigterm_does(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    _set_unix(store, sockdir / "r.sock")
    proc = subprocess.Popen(
        [sys.executable, "-m", "core.kernel", "audit", "export", "run"], cwd=ROOT,
        env={**os.environ, "NGARI_DATA_DIR": str(store.parent)},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        assert _wait(lambda: len(receiver.messages) >= len(_entries(store)), 60)
        proc.send_signal(signal.SIGINT)
        assert proc.wait(60) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
        receiver.close()
    assert _entries(store)[-1]["action"] == export.STOPPED


def test_a_scope_a_nul_or_an_overlong_path_is_not_local(tmp_path, monkeypatch):
    assert export.loopback_address("::1%lo") is None
    assert export.loopback_address("::1") == "::1"
    with pytest.raises(export.Refused, match="target not local"):
        export._socket_path("/tmp/a\0b")
    deep = tmp_path / ("d" * 100)
    deep.mkdir()
    monkeypatch.chdir(deep)
    sock = socket.socket(socket.AF_UNIX)
    sock.bind("s")  # bound by a short relative name; its full path is long
    try:
        full = str(deep / "s")
        assert len(full) > 107 and os.path.exists(full)
        with pytest.raises(export.Refused, match="target not local"):
            export._socket_path(full)
    finally:
        sock.close()


def test_a_fifo_that_holds_a_good_target_is_still_refused(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        path = store / "audit" / "export" / "target.json"
        good = path.read_bytes()
        path.unlink()
        os.mkfifo(path, 0o600)
        writer = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        os.write(writer, good)
        try:
            assert _run(store, until_idle=True) == 1
        finally:
            os.close(writer)
        assert _last_failure(store) == "target unreadable"
        assert export.STARTED not in _actions(store)
    finally:
        receiver.close()


def test_a_tail_a_crash_left_is_not_read_and_the_next_append_sets_it_aside(
    store, sockdir
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store) as (_, result):
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            import fcntl

            entry = _entry(prev_hash=_hashes(store)[-1])
            with open(_log(store), "ab") as f:  # an entry, then a cut write
                fcntl.flock(f, fcntl.LOCK_EX)
                f.write(
                    (json.dumps(entry) + "\n").encode() + b'not an entry\n{"cut sho'
                )
            assert _wait(lambda: entry["hash"] in _uids(receiver))
            time.sleep(0.3)  # many polls of a log that ends in that tail
            assert "code" not in result
            append_audit(_log(store), "intake_received", "local", "after", {})
            assert "audit_tail_set_aside" in _actions(store)
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
        assert result["code"] == 0
        assert export.FAILED not in _actions(store)
        assert _uids(receiver) == _hashes(store)[:-1]
    finally:
        receiver.close()


def test_the_scan_for_the_record_stops_at_a_line_over_the_limit(store, monkeypatch):
    append_audit(_log(store), "intake_received", "local", "x", {"y": "z" * 5000})
    monkeypatch.setattr(export, "LINE_LIMIT", 1000)
    monkeypatch.setattr(export, "READ_LIMIT", 600)
    with pytest.raises(export.Refused, match="entry too large"):
        list(export._scan(_log(store)))


def test_a_blank_line_in_the_log_is_passed_over(store, sockdir):
    with open(_log(store), "ab") as f:
        f.write(b"\n  \n")
    append_audit(_log(store), "intake_received", "local", "after", {})
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) == len(_entries(store)) - 1)
        assert _uids(receiver) == _hashes(store)[:-1]
    finally:
        receiver.close()


def test_an_unchained_entry_after_chained_ones_stops_the_export(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        loose = {k: v for k, v in _entry().items() if k not in ("prev_hash", "hash")}
        loose["hash"] = SovereignDataPlane._entry_hash(loose)
        with open(_log(store), "ab") as f:
            f.write((json.dumps(loose) + "\n").encode())
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "chain broken"
    finally:
        receiver.close()


def test_a_peer_that_closes_without_reading_gets_the_entry_again(store, sockdir):
    path = str(sockdir / "r.sock")
    raw = socket.socket(socket.AF_UNIX)
    raw.bind(path)
    raw.listen(8)
    got = []

    def serve():
        conn, _ = raw.accept()
        conn.recv(1, socket.MSG_PEEK)  # a frame is waiting; it is never read
        conn.close()
        while True:
            try:
                conn, _ = raw.accept()
            except OSError:
                return
            with conn:
                while data := conn.recv(1 << 16):
                    got.append(data)

    threading.Thread(target=serve, daemon=True).start()
    try:
        _set_unix(store, path)
        with _running(store):

            def every_entry_arrived():
                return set(_hashes(store)[:-1]) <= set(_framed_uids(b"".join(got)))

            assert _wait(every_entry_arrived)
        assert _hashes(store)[0] in _framed_uids(b"".join(got))
    finally:
        raw.close()


def _rewrite_in_place(log: Path, data: bytes):
    import fcntl

    with open(log, "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(data)
        f.truncate(len(data))


@pytest.mark.parametrize("case", ["shorter", "longer", "same length, replaced"])
def test_a_log_cut_while_it_runs_stops_it(store, sockdir, tmp_path, case):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        with _running(store) as (_, result):
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            data = _log(store).read_bytes()
            lines = data.splitlines(keepends=True)
            if case == "shorter":
                _rewrite_in_place(_log(store), b"".join(lines[:5]))
            elif case == "longer":
                filler = (json.dumps(_entry(resource="f" * 40)) + "\n").encode()
                body = b"".join(lines[:2])
                while len(body) < len(data) + 200:
                    body += filler
                _rewrite_in_place(_log(store), body)
            else:
                last = json.loads(lines[-1])
                last["hash"] = "f" * 64
                other = tmp_path / "other"
                other.write_bytes(
                    b"".join(lines[:-1]) + (json.dumps(last) + "\n").encode()
                )
                assert other.stat().st_size == len(data)
                os.replace(other, _log(store))
            assert _wait(lambda: "code" in result)
        assert result["code"] == 1
        assert _last_failure(store) == "log does not hold cursor"
    finally:
        receiver.close()


def test_the_wait_between_attempts_doubles(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()
    with _running(store, backoff=(0.05, 0.4)) as (exporter, _):
        assert _wait(lambda: export.FAILED in _actions(store))
        time.sleep(1.2)  # 0.05 + 0.1 + 0.2 + 0.4 + 0.4: about 6 attempts
        os.unlink(path)
        receiver = Receiver("unix", path)
        try:
            assert _wait(lambda: export.RESUMED in _actions(store))
        finally:
            exporter.stop()
    receiver.close()
    (resumed,) = [e for e in _entries(store) if e["action"] == export.RESUMED]
    assert 2 <= resumed["details"]["attempts"] <= 10


def test_an_entry_of_its_own_that_cannot_be_written_stops_it(
    store, sockdir, monkeypatch
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")

        def full(*args, **kwargs):
            raise OSError(errno.ENOSPC, "full")

        monkeypatch.setattr(export, "append_audit", full)
        lines = []
        assert (
            export.Exporter(store, say=lines.append, **FAST).run(until_idle=True) == 1
        )
        assert lines == ["audit export run: stopped: entry not recorded"]
        assert receiver.messages == []
    finally:
        receiver.close()


# -- a receiver that closes, fails in turn, or is restarted ---------------------------


def _one_frame_per_connection(sock, got, drop_every=0):
    """Serve sock: read one whole frame on each connection, then close it.
    With drop_every N, every Nth connection is closed with its frame
    unread instead."""
    n = 0
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        n += 1
        with conn:
            if drop_every and n % drop_every == 0:
                with contextlib.suppress(OSError):
                    conn.recv(1, socket.MSG_PEEK)
                continue
            buffer = b""
            while True:
                try:
                    data = conn.recv(1 << 16)
                except OSError:
                    break
                if not data:
                    break
                buffer += data
                space = buffer.find(b" ")
                if space > 0 and len(buffer) >= space + 1 + int(buffer[:space]):
                    got.append(buffer[: space + 1 + int(buffer[:space])])
                    break


def test_a_receiver_that_closes_after_every_message_costs_no_entries(store, sockdir):
    for n in range(200):
        append_audit(_log(store), "intake_received", "local", f"r{n}", {"n": n})
    path = str(sockdir / "r.sock")
    raw = socket.socket(socket.AF_UNIX)
    raw.bind(path)
    raw.listen(8)
    got = []
    threading.Thread(
        target=_one_frame_per_connection, args=(raw, got), daemon=True
    ).start()
    try:
        _set_unix(store, path)
        before = len(_entries(store))
        with _running(store):
            assert _wait(
                lambda: set(_hashes(store)) <= set(_framed_uids(b"".join(got)))
            )
        written = len(_entries(store)) - before
        assert written <= 4, _actions(store)[before:]
        assert export.FAILED not in _actions(store)
    finally:
        raw.close()


def test_a_receiver_that_fails_in_turn_writes_one_pair_per_window(store, sockdir):
    for n in range(150):
        append_audit(_log(store), "intake_received", "local", f"r{n}", {"n": n})
    path = str(sockdir / "r.sock")
    raw = socket.socket(socket.AF_UNIX)
    raw.bind(path)
    raw.listen(8)
    got = []
    threading.Thread(
        target=_one_frame_per_connection, args=(raw, got, 2), daemon=True
    ).start()
    try:
        _set_unix(store, path)
        start = time.monotonic()
        with _running(store, backoff=(0.005, 0.005), episode_seconds=0.5, timeout=0.5):
            assert _wait(
                lambda: set(_hashes(store)) <= set(_framed_uids(b"".join(got))), 120
            )
        took = time.monotonic() - start
    finally:
        raw.close()
    entries = _export_entries(store)
    failed = [e for e in entries if e["action"] == export.FAILED]
    resumed = [e for e in entries if e["action"] == export.RESUMED]
    assert 1 <= len(failed) <= took / 0.5 + 1
    assert len(resumed) <= len(failed)
    assert failed[0]["details"]["suppressed"] == 0
    if len(failed) > 1:
        assert all(f["details"]["suppressed"] > 0 for f in failed[1:])
    # Without the window every second message would cost two entries.
    assert len(entries) < 40


class _FakeSink:
    """A sink whose sends fail as script says: True delivers, False fails."""

    def __init__(self, script):
        self.script, self.sock, self.delivered = list(script), None, 0
        self.connects = 0

    def connect(self):
        self.sock, self.delivered = True, 0
        self.connects += 1

    def send(self, msg):
        if not self.script.pop(0):
            raise OSError(errno.EPIPE, "broken")

    def close(self):
        self.sock = None


def _bare_exporter(store, monkeypatch, **options):
    target = export.Target("unix", "h", path="/x", sha256="s")
    monkeypatch.setattr(export, "load_target", lambda store, **options: target)
    exporter = export.Exporter(store, say=lambda *_: None, **{**FAST, **options})
    notes = []
    monkeypatch.setattr(
        exporter, "_note", lambda action, details: notes.append((action, details))
    )
    (store / "audit" / "export").mkdir(mode=0o700, exist_ok=True)
    exporter._stop.wait = lambda seconds: None  # no real waits
    return exporter, notes


def test_a_reused_connection_that_fails_is_made_again_once_without_a_record(
    store, monkeypatch
):
    exporter, notes = _bare_exporter(store, monkeypatch)
    sink = _FakeSink([True, False, True])
    assert exporter._deliver(sink, b"m", "s") and exporter._deliver(sink, b"m", "s")
    assert sink.connects == 2 and notes == []
    sink = _FakeSink([True, False, False, True])  # fails again when made again
    assert exporter._deliver(sink, b"m", "s") and exporter._deliver(sink, b"m", "s")
    assert [a for a, _ in notes] == [export.FAILED, export.RESUMED]
    assert notes[1][1]["attempts"] == 1


def _clock(monkeypatch, start=1_000_000.0):
    """One clock for the wall and the monotonic time, as a list to move."""
    now = [start]
    monkeypatch.setattr(export, "_wall", lambda: now[0])
    monkeypatch.setattr(export, "_monotonic", lambda: now[0])
    return now


def _clocks(monkeypatch, start=1_000_000.0):
    """The wall clock and the monotonic time apart: (wall, real)."""
    wall, real = [start], [5000.0]
    monkeypatch.setattr(export, "_wall", lambda: wall[0])
    monkeypatch.setattr(export, "_monotonic", lambda: real[0])
    return wall, real


def test_episodes_inside_the_window_are_counted_and_carried(store, monkeypatch):
    now = _clock(monkeypatch)
    exporter, notes = _bare_exporter(store, monkeypatch, episode_seconds=300)
    for _ in range(5):
        assert exporter._deliver(_FakeSink([False, True]), b"m", "s")
        now[0] += 10
    assert [a for a, _ in notes] == [export.FAILED, export.RESUMED]
    record = export.load_failures(store)
    assert record["suppressed"] == 4 and record["open"] == {}
    path = store / "audit" / "export" / "failures.json"
    assert path.stat().st_mode & 0o777 == 0o600
    now[0] += 300  # the window has passed
    assert exporter._deliver(_FakeSink([False, True]), b"m", "s")
    assert notes[2] == (export.FAILED, {"reason": "send failed", "suppressed": 4})
    assert notes[3][0] == export.RESUMED
    assert export.load_failures(store)["suppressed"] == 0


def _policy(store, notes):
    """A _Failures as a new run makes it, writing into notes."""
    return export._Failures(store, 300, lambda a, d: notes.append((a, d)))


def test_the_window_holds_across_runs_and_reasons(store, monkeypatch):
    now = _clock(monkeypatch)
    (store / "audit" / "export").mkdir(mode=0o700)
    notes = []
    for n in range(20):  # each a new run: only the record carries over
        _policy(store, notes).retry("connect failed" if n % 2 else "socket not trusted",
                                    "send")  # fmt: skip
        now[0] += 5
    assert notes == [(export.FAILED, {"reason": "socket not trusted", "suppressed": 0})]
    policy = _policy(store, notes)
    for _ in range(19):
        policy.held()
    now[0] += 300
    _policy(store, notes).retry("connect failed", "send")
    assert notes[-1] == (export.FAILED, {"reason": "connect failed", "suppressed": 19})


def _export_dir(store) -> Path:
    folder = store / "audit" / "export"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return folder


@pytest.mark.parametrize(
    "case", ["corrupt", "fifo", "mode", "link", "future", "fields", "directory"]
)
def test_an_unusable_record_means_one_per_run_never_none(store, monkeypatch, case):
    now = _clock(monkeypatch)
    path = _export_dir(store) / "failures.json"
    good = {"version": 2, "retry_at": now[0] - 10, "final_at": now[0] - 10,
            "suppressed": 2, "open": None, "since": None}  # fmt: skip
    if case == "corrupt":
        path.write_bytes(b"{")
    elif case == "fifo":
        os.mkfifo(path, 0o600)
    elif case == "link":
        (store / "elsewhere").write_text(json.dumps(good))
        path.symlink_to(store / "elsewhere")
    elif case == "future":
        path.write_text(json.dumps({**good, "retry_at": now[0] + 3600,
                                    "final_at": now[0] + 3600}))  # fmt: skip
    elif case == "fields":
        path.write_text(json.dumps({**good, "suppressed": -1}))
    elif case == "directory":  # cannot be read, and cannot be replaced
        path.mkdir()
        (path / "x").write_text("")
    else:
        path.write_text(json.dumps(good))
        path.chmod(0o644)
    if case in ("corrupt", "future", "fields"):
        path.chmod(0o600)
    notes = []
    policy = _policy(store, notes)
    policy.final("chain broken")
    policy.retry("connect failed", "send")
    assert [d["reason"] for _, d in notes] == ["chain broken", "connect failed"]
    policy.final("chain broken")
    policy.retry("connect failed", "send")
    assert len(notes) == 2  # the window holds within the run
    now[0] += 10
    _policy(store, notes).final("chain broken")
    if case == "directory":
        assert len(notes) == 3  # still unusable: the next run writes again
    else:
        assert len(notes) == 2  # repaired: the window holds across runs
        assert export.load_failures(store)["final_at"] == now[0] - 10


def test_five_runs_400_seconds_apart_with_an_open_directory_each_record_their_stop(
    store, monkeypatch
):
    now = _clock(monkeypatch)
    _export_dir(store).chmod(0o755)  # neither the target nor the record reads
    for n in range(5):
        assert _run(store, until_idle=True, here=True) == 1
        now[0] += 400
    failed = [e for e in _export_entries(store) if e["action"] == export.FAILED]
    assert [f["details"]["reason"] for f in failed] == ["target unreadable"] * 5


def test_a_failure_that_lasts_is_written_once_per_window(store, monkeypatch):
    now = _clock(monkeypatch)
    exporter, notes = _bare_exporter(store, monkeypatch, episode_seconds=300)
    assert exporter._deliver(_FakeSink([False, True]), b"m", "s")  # a flap at 0
    assert [a for a, _ in notes] == [export.FAILED, export.RESUMED]
    now[0] += 20

    def a_minute(seconds):
        now[0] += 60

    exporter._stop.wait = a_minute
    sink = _FakeSink([False] * 200 + [True])  # down for 200 minutes
    assert exporter._deliver(sink, b"m", "s")
    failed = [n for n in notes if n[0] == export.FAILED]
    assert len(failed) >= 200 * 60 // 300 - 1  # one in each 5 minutes
    assert len(failed) <= 200 * 60 // 300 + 2
    assert notes[-1][0] == export.RESUMED
    assert export.load_failures(store)["open"] == {}


def test_a_final_stop_after_a_transient_failure_is_written(store, monkeypatch):
    now = _clock(monkeypatch)
    exporter, notes = _bare_exporter(store, monkeypatch, episode_seconds=300)
    assert exporter._deliver(_FakeSink([False, True]), b"m", "s")
    now[0] += 10
    assert exporter._failed("chain broken") == 1
    assert [d.get("reason") for a, d in notes if a == export.FAILED] == [
        "send failed", "chain broken"]  # fmt: skip


def test_a_resumed_follows_only_a_written_failure_of_its_kind(store, monkeypatch):
    now = _clock(monkeypatch)
    _export_dir(store)
    notes = []
    policy = _policy(store, notes)
    policy.recovered("send", 0)
    assert notes == []  # nothing owed
    policy.retry("cursor not written", "cursor")
    since = export.load_failures(store)["open"]["cursor"]
    policy.recovered("send", 1)  # a send works: the cursor still owes it
    assert [a for a, _ in notes] == [export.FAILED]
    _policy(store, notes).recovered("cursor", 3)  # a later run, from the record
    assert notes[-1] == (export.RESUMED, {"attempts": 3, "since": since})
    now[0] += 1
    _policy(store, notes).recovered("cursor", 0)
    assert len(notes) == 2  # one per written failure


def test_an_entry_is_written_before_the_record(store, monkeypatch):
    """A crash between the two repeats an entry, never loses one."""
    now = _clock(monkeypatch)
    _export_dir(store)
    order = []

    def note(action, details):
        order.append(("entry", export.load_failures(store)))

    policy = export._Failures(store, 300, note)
    policy.retry("connect failed", "send")
    assert order[0][1] is None or order[0][1]["retry_at"] is None  # not yet changed
    assert export.load_failures(store)["retry_at"] == now[0]


def _random_trial(store, clocks, rng, window, monkeypatch):
    """One random run of events against _Failures, checking invariants 1
    and 2 as it goes, on the real time the test controls, apart from how
    the policy computes them. Real time moves forward only; the wall clock
    moves with it and also steps forward, back, and back by less than the
    slack. Returns the entries written, as (real, action, slot, run,
    epoch): a new epoch starts at each step of the wall clock and at each
    run that starts on a record that was broken or could not be written,
    since across runs the windows rest on the wall clock and the record."""
    wall, real = clocks
    shutil.rmtree(store / "audit" / "export", ignore_errors=True)
    _export_dir(store)
    log = []
    state = {"epoch": 0, "run": 0, "stale": False, "unwritable": False}
    real_save = export._save_failures

    def save(store, record, *more):
        if state["unwritable"]:
            state["stale"] = True
            return False
        state["stale"] = False
        return real_save(store, record, *more)

    monkeypatch.setattr(export, "_save_failures", save)

    def note(action, details):
        slot = "final" if details.get("reason") == "chain broken" else "retry"
        log.append((real[0], action, slot, state["run"], state["epoch"]))

    def start():
        if state["stale"]:
            state["epoch"] += 1  # a fresh or an older state: the windows start again
        state["run"] += 1
        state["began"] = real[0]
        return export._Failures(store, window, note)

    def writes(slot):
        return [x for x in log if x[1] == export.FAILED and x[2] == slot]

    policy = start()
    for _ in range(300):
        step = rng.choice(["retry", "retry", "retry", "ok", "final", "restart",
                           "break", "unwritable", "back", "ahead", "creep"])  # fmt: skip
        if step == "retry":
            kind = rng.choice(export.OWED)
            policy.retry(rng.choice(["connect failed", "cursor not written"]), kind)
            last = writes("retry")
            # 1: a lasting failure is written at most W after the last one,
            # or after its run began.
            recent = last and real[0] - last[-1][0] < window
            assert recent or real[0] - state["began"] < window
        elif step == "ok":
            policy.recovered(rng.choice(export.OWED), 1)
        elif step == "final":
            before = writes("final")
            policy.final("chain broken")
            # 2: written unless one was less than W of real time before,
            # with the wall clock steady since; a retry never holds it.
            due = not before or (
                before[-1][4] == state["epoch"] and real[0] - before[-1][0] >= window
            )
            if due:
                assert len(writes("final")) == len(before) + 1
            policy = start()  # a final stop ends the run
        elif step == "restart":
            policy = start()
        elif step == "break":
            (store / "audit" / "export" / "failures.json").write_bytes(b"{")
            state["stale"] = True
        elif step == "unwritable":
            state["unwritable"] = not state["unwritable"]
        elif step == "back":
            wall[0] -= rng.choice([2, 50, 400, 5000])
            state["epoch"] += 1
        elif step == "creep":
            wall[0] -= 0.5  # under the slack
            state["epoch"] += 1
        else:
            wall[0] += rng.choice([400, 5000])
            state["epoch"] += 1
        dt = rng.choice([1, 10, 60, 120, 400])
        real[0] += dt
        wall[0] += dt
    monkeypatch.setattr(export, "_save_failures", real_save)
    return log, state["epoch"]


def test_the_invariants_hold_over_random_runs(store, monkeypatch):
    """_Failures' three invariants over random runs, restarts, broken and
    unwritable records, both kinds and wall clock steps of every size,
    measured on real time."""
    import itertools
    import random

    rng = random.Random(7)
    clocks = _clocks(monkeypatch)
    window = 300
    for trial in range(40):
        log, epochs = _random_trial(store, clocks, rng, window, monkeypatch)
        for slot in ("retry", "final"):  # 3: one of each per W of real time
            writes = [x for x in log if x[1] == export.FAILED and x[2] == slot]
            for a, b in itertools.pairwise(writes):
                if a[3] == b[3] or a[4] == b[4]:  # one run, or one steady clock
                    assert b[0] - a[0] >= window, (trial, slot)
        failed = [x for x in log if x[1] == export.FAILED and x[2] == "retry"]
        resumed = [x for x in log if x[1] == export.RESUMED]
        # A resumed follows a written failure, once per kind; an older record
        # that comes back can owe one again (KNOWN_LIMITATIONS.md).
        assert len(resumed) <= 2 * len(failed) + epochs


def _hour_of_retries(exporter, wall, real, wall_step):
    """Retry once a minute of real time for an hour, moving the wall clock
    by wall_step(minute) instead of the minute."""
    minute = [0]

    def wait(seconds):
        minute[0] += 1
        real[0] += 60
        wall[0] += wall_step(minute[0])

    exporter._stop.wait = wait
    assert exporter._deliver(_FakeSink([False] * 60 + [True]), b"m", "s")


@pytest.mark.parametrize(
    ("name", "wall_step"),
    [("back 2 s before each retry", lambda m: 58),
     ("put back eight hours once", lambda m: 60 - (8 * 3600 if m == 3 else 0)),
     ("creeping back 0.05 s a second", lambda m: 60 - 3),
     ("forward an hour once", lambda m: 60 + (3600 if m == 3 else 0))],
)  # fmt: skip
def test_a_lasting_failure_is_written_once_per_window_whatever_the_wall_clock(
    store, monkeypatch, name, wall_step
):
    wall, real = _clocks(monkeypatch)
    exporter, notes = _bare_exporter(store, monkeypatch, episode_seconds=300)
    _hour_of_retries(exporter, wall, real, wall_step)
    failed = [n for n in notes if n[0] == export.FAILED]
    assert len(failed) == 12, name  # 60 retries a minute apart: every 5th


def test_restarts_with_the_clock_put_back_each_time_stay_bounded(store, monkeypatch):
    wall, real = _clocks(monkeypatch)
    _export_dir(store)
    notes = []
    for _ in range(360):  # an hour: a run every 10 s, the clock 2 s back each time
        _policy(store, notes).retry("connect failed", "send")
        real[0] += 10
        wall[0] += 10 - 2
    failed = [n for n in notes if n[0] == export.FAILED]
    # The window rests on the wall clock across runs: 300 s of it is 375 s.
    assert len(failed) == 10


def test_restarts_with_a_creeping_clock_still_write_each_final_stop_window(
    store, monkeypatch
):
    wall, real = _clocks(monkeypatch)
    _export_dir(store)
    notes = []
    for _ in range(60):  # an hour: a run a minute that stops, the clock 3 s slow
        _policy(store, notes).final("chain broken")
        real[0] += 60
        wall[0] += 57
    # Across runs the window rests on the wall clock: 300 s of it is 6 runs.
    assert len(notes) == 10


def test_the_wait_starts_again_only_after_a_steady_run(store, monkeypatch):
    monkeypatch.setattr(export, "STEADY_MESSAGES", 5)
    exporter, _ = _bare_exporter(store, monkeypatch, backoff=(1.0, 300.0))
    assert exporter._deliver(_FakeSink([False, False, False, True]), b"m", "s")
    assert exporter._pause == 8.0  # 1, 2, 4 waited; 8 is next
    sink = _FakeSink([True] * 10)
    for n in range(3):  # the first success came with the failures
        assert exporter._deliver(sink, b"m", "s")
        assert exporter._pause == 8.0, n  # a few successes do not reset it
    assert exporter._deliver(sink, b"m", "s")
    assert exporter._pause == 1.0  # five in a row do
    assert exporter._deliver(_FakeSink([False, True]), b"m", "s")
    assert exporter._pause == 2.0
    exporter._last_failure -= export.STEADY_SECONDS  # a minute with no failure
    assert exporter._deliver(_FakeSink([True]), b"m", "s")
    assert exporter._pause == 1.0


# -- who owns the socket ---------------------------------------------------------------

_ROOT = pytest.mark.skipif(os.geteuid() != 0, reason="changing owners needs root")
NOBODY = 65534


def test_a_socket_in_a_directory_others_can_write_is_not_trusted(
    store, sockdir, capsys
):
    open_dir = sockdir / "open"
    open_dir.mkdir()
    for mode in (0o777, 0o1777, 0o770, 0o720, 0o707, 0o703):
        open_dir.chmod(mode)
        receiver = Receiver("unix", str(open_dir / "r.sock"))
        try:
            assert _set(store, "--unix", str(open_dir / "r.sock")) == 1, oct(mode)
            assert "refused: socket not trusted" in capsys.readouterr().err
        finally:
            receiver.close()
            os.unlink(open_dir / "r.sock")
    _no_target_recorded(store)


def test_a_socket_under_tmp_is_not_trusted(store, capsys):
    path = Path(tempfile.mkdtemp(prefix="nx", dir="/tmp"))
    try:
        receiver = Receiver("unix", str(path / "r.sock"))
        try:
            assert _set(store, "--unix", str(path / "r.sock")) == 1
            assert "refused: socket not trusted" in capsys.readouterr().err
        finally:
            receiver.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_a_directory_made_open_after_it_was_set_holds_the_export(store, sockdir):
    inner = sockdir / "inner"
    inner.mkdir(mode=0o700)
    receiver = Receiver("unix", str(inner / "r.sock"))
    try:
        _set_unix(store, inner / "r.sock")
        inner.chmod(0o777)
        _held_untrusted(store)
        assert receiver.messages == []
    finally:
        receiver.close()


@_ROOT
@pytest.mark.parametrize("what", ["socket", "directory"])
def test_a_socket_or_directory_another_user_owns_is_not_trusted(
    store, sockdir, what, capsys
):
    inner = sockdir / "inner"
    inner.mkdir(mode=0o700)
    receiver = Receiver("unix", str(inner / "r.sock"))
    try:
        os.chown(inner / "r.sock" if what == "socket" else inner, NOBODY, -1)
        assert _set(store, "--unix", str(inner / "r.sock")) == 1
        assert "refused: socket not trusted" in capsys.readouterr().err
        _no_target_recorded(store)
        os.chown(inner / "r.sock" if what == "socket" else inner, 0, -1)
        _set_unix(store, inner / "r.sock")
        os.chown(inner / "r.sock" if what == "socket" else inner, NOBODY, -1)
        _held_untrusted(store)
        assert receiver.messages == []
    finally:
        receiver.close()


def test_a_socket_swapped_for_a_link_between_check_and_connect_is_refused(
    store, sockdir, monkeypatch
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    other = Receiver("unix", str(sockdir / "other.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        real, calls = export.load_target, []

        def then_swap(store, **options):
            target = real(store, **options)  # checked: a socket of this user
            calls.append(1)
            if len(calls) == 2:  # the check before the connect
                os.unlink(sockdir / "r.sock")
                os.symlink(sockdir / "other.sock", sockdir / "r.sock")
            return target

        monkeypatch.setattr(export, "load_target", then_swap)
        assert _run(store, until_idle=True) == 1
        assert _last_failure(store) == "target not local"
        assert other.messages == [] and other.connections == 0
    finally:
        receiver.close()
        other.close()


_NOBODY_SERVER = """
import os, socket, sys
sock = socket.socket(socket.AF_UNIX)
sock.bind(sys.argv[1])  # as root: the socket file is root's
os.setgid(65534)
os.setuid(65534)
sock.listen(8)  # the peer credentials are nobody's
print("ready", flush=True)
while True:
    conn, _ = sock.accept()
    data = conn.recv(1 << 16)
    sys.stdout.write("got %d\\n" % len(data))
    sys.stdout.flush()
    conn.close()
"""


@_ROOT
def test_a_peer_running_as_another_user_is_not_trusted(store, sockdir):
    path = str(sockdir / "r.sock")
    proc = subprocess.Popen(
        [sys.executable, "-c", _NOBODY_SERVER, path], stdout=subprocess.PIPE, text=True
    )
    try:
        assert proc.stdout.readline().strip() == "ready"
        assert os.stat(path).st_uid == 0
        _set_unix(store, path)
        _held_untrusted(store)
    finally:
        proc.kill()
        out, _ = proc.communicate(timeout=30)
    assert set(out.split()) <= {"got", "0"}  # it was sent nothing


@_ROOT
def test_a_loopback_port_another_user_listens_on_is_not_trusted(store):
    """The process that takes a loopback TCP connection must run as root
    or the kernel's user, as /proc/net/tcp shows."""
    server = """
import os, socket, sys
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
os.setgid(65534)
os.setuid(65534)
sock.listen(8)
print(sock.getsockname()[1], flush=True)
conn, _ = sock.accept()
total = 0
while data := conn.recv(1 << 16):
    total += len(data)
    print(total, flush=True)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", server], stdout=subprocess.PIPE, text=True
    )
    try:
        port = int(proc.stdout.readline())
        assert _set(store, "--tcp", f"127.0.0.1:{port}") == 0
        _held_untrusted(store)
    finally:
        proc.kill()
        out, _ = proc.communicate(timeout=30)
    assert out == ""  # nobody's process got nothing


_LATE_NOBODY_SERVER = """
import os, socket, sys, time
sock = socket.socket()
sock.bind(("127.0.0.1", 0))  # as root: the listening socket is root's
os.setgid(65534)
os.setuid(65534)
sock.listen(8)
print(sock.getsockname()[1], flush=True)
time.sleep(float(sys.argv[1]))  # the connection waits, listed as root's
conn, _ = sock.accept()
total = 0
while data := conn.recv(1 << 16):
    total += len(data)
    print(total, flush=True)
"""


@_ROOT
@pytest.mark.parametrize(
    ("late", "reason"), [(0.3, "socket not trusted"), (1.2, "not accepted")]
)
def test_a_receiver_that_accepts_late_as_another_user_is_sent_nothing(
    store, late, reason
):
    """Until a process accepts the connection the table lists the listening
    socket's creator, root here; the acceptor is another user. Nothing is
    sent to a connection no process has accepted, whether the accept comes
    inside the wait or after it."""
    proc = subprocess.Popen(
        [sys.executable, "-c", _LATE_NOBODY_SERVER, str(late)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        port = int(proc.stdout.readline())
        assert _set(store, "--tcp", f"127.0.0.1:{port}") == 0
        _held_untrusted(store, reason)
        time.sleep(late)  # the receiver has accepted by now
    finally:
        proc.kill()
        out, _ = proc.communicate(timeout=30)
    assert out == ""  # nobody's process got nothing


def test_a_trusted_receiver_that_accepts_a_moment_late_is_sent_everything(store):
    receiver = Receiver("tcp", ("127.0.0.1", 0), accept_delay=0.15)
    try:
        assert _set(store, "--tcp", f"127.0.0.1:{receiver.where[1]}") == 0
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) >= 1)
        assert _uids(receiver)[0] == _hashes(store)[0]  # nothing was skipped
    finally:
        receiver.close()


def test_a_receiver_that_never_accepts_is_sent_nothing_and_retried(store):
    receiver = Receiver("tcp", ("127.0.0.1", 0), accept_delay=3600)
    try:
        assert _set(store, "--tcp", f"127.0.0.1:{receiver.where[1]}") == 0
        _held_untrusted(store, "not accepted")  # a trusted owner, all the same
        assert receiver.messages == [] and receiver.frames == []
    finally:
        receiver.close()


def test_a_receiver_that_resets_during_the_accept_wait_leaves_no_socket_open(
    monkeypatch,
):
    """The connection attempt closes the socket it opened on every path out,
    including an error raised while the connection is judged."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    opened = []
    real = socket.socket

    class Recording(real):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            opened.append(self)

    def reset_during_the_wait(self, sock):
        conn, _ = listener.accept()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()  # sends a reset
        assert _wait(lambda: _gone(sock))

    def _gone(sock):
        try:
            sock.getpeername()
        except OSError:
            return True
        return False

    monkeypatch.setattr(export.socket, "socket", Recording)
    monkeypatch.setattr(export._Sink, "_accepted_peer", reset_during_the_wait)
    target = export.Target("tcp", "h", host="127.0.0.1", port=listener.getsockname()[1])
    sink = export._Sink(target, 2.0)
    try:
        with pytest.raises(OSError):
            sink.connect()
    finally:
        listener.close()
    assert sink.sock is None
    assert opened and all(s.fileno() == -1 for s in opened)


# -- a socket that is gone for a while -------------------------------------------------


@pytest.mark.parametrize("when", ["before the start", "while it runs"])
def test_a_socket_that_is_gone_is_tried_again(store, sockdir, when):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    if when == "before the start":
        receiver.close()
        os.unlink(path)
    with _running(store) as (_, result):
        if when == "while it runs":
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            receiver.close()
            os.unlink(path)  # a receiver that removes its socket to restart
            append_audit(_log(store), "intake_received", "local", "gone", {})
        assert _wait(lambda: export.FAILED in _actions(store))
        time.sleep(0.2)
        assert "code" not in result  # still trying
        receiver = Receiver("unix", path)
        try:
            assert _wait(lambda: export.RESUMED in _actions(store))
            assert _wait(lambda: _hashes(store)[-1] in _uids(receiver))
        finally:
            receiver.close()
    assert result["code"] == 0
    failed = [e for e in _export_entries(store) if e["action"] == export.FAILED]
    assert [f["details"]["reason"] for f in failed] == ["connect failed"]


def test_a_path_that_becomes_a_file_stops_the_export(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()
    os.unlink(path)
    Path(path).write_text("")
    assert _run(store, until_idle=True) == 1
    assert _last_failure(store) == "target not local"


# -- one run per store, and a run started again ------------------------------------------


def test_a_second_run_on_the_same_store_exits_and_writes_nothing(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    _set_unix(store, sockdir / "r.sock")
    env = {**os.environ, "NGARI_DATA_DIR": str(store.parent)}
    command = [sys.executable, "-m", "core.kernel", "audit", "export", "run"]
    first = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL)
    try:
        assert _wait(lambda: len(receiver.messages) >= len(_entries(store)), 60)
        count = len(_entries(store))
        second = subprocess.run(
            command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
            check=False,
        )  # fmt: skip
        assert second.returncode == 2
        assert "another export runs on this store" in second.stdout
        time.sleep(0.2)
        assert len(_entries(store)) == count
    finally:
        first.send_signal(signal.SIGTERM)
        assert first.wait(60) == 0
        receiver.close()
    assert _actions(store).count(export.STARTED) == 1


def test_an_export_directory_that_is_a_link_is_refused(store, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (store / "audit" / "export").symlink_to(elsewhere)
    assert _run(store, until_idle=True, here=True) == 1
    assert list(elsewhere.iterdir()) == []  # nothing written through it


@pytest.mark.parametrize("cause", ["no target", "chain broken", "target not recorded"])
def test_fifty_runs_that_stop_on_the_same_cause_write_one_entry(
    store, sockdir, cause, monkeypatch
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        if cause != "no target":
            _set_unix(store, sockdir / "r.sock")
        if cause == "chain broken":
            assert _run(store, until_idle=True) == 0
            with open(_log(store), "ab") as f:
                f.write((json.dumps(_entry(prev_hash="c" * 64)) + "\n").encode())
        if cause == "target not recorded":
            path = store / "audit" / "export" / "target.json"
            path.write_bytes(path.read_bytes().replace(b"node-1", b"node-2"))
        before = len(_entries(store))
        sent = len(receiver.messages)
        for _ in range(50):
            assert _run(store, until_idle=True, here=True) == 1
        written = _entries(store)[before:]
        assert len(written) <= 2, [e["action"] for e in written]
        assert _last_failure(store) == cause
        # At most the one entry ahead of the cause, once: nothing again.
        assert _wait(lambda: len(receiver.messages) <= sent + 1)
        assert len(set(_uids(receiver))) == len(receiver.messages)
    finally:
        receiver.close()


def test_a_new_cause_is_held_inside_the_window_and_counted(store, sockdir, monkeypatch):
    now = _clock(monkeypatch)
    assert _run(store, until_idle=True, here=True) == 1  # no target
    assert _run(store, until_idle=True, here=True) == 1
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        path = store / "audit" / "export" / "target.json"
        path.write_bytes(path.read_bytes().replace(b"node-1", b"node-2"))
        assert _run(store, until_idle=True, here=True) == 1
        assert [e["details"] for e in _export_entries(store)] == [
            {"reason": "no target", "suppressed": 0}]  # fmt: skip
        now[0] += export.EPISODE_SECONDS
        assert _run(store, until_idle=True, here=True) == 1
        assert _export_entries(store)[-1]["details"] == {
            "reason": "target not recorded", "suppressed": 2}  # fmt: skip
    finally:
        receiver.close()


def test_a_cursor_that_fails_every_second_write_writes_one_pair_and_sends_once(
    store, sockdir, monkeypatch
):
    for n in range(20):
        append_audit(_log(store), "intake_received", "local", f"r{n}", {"n": n})
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        real, writes = os.replace, []

        def every_second(src, dst, **kwargs):
            if str(dst).endswith("target.cursor.json"):
                writes.append(1)
                if len(writes) % 2 == 0:
                    raise OSError(errno.EIO, "intermittent")
            return real(src, dst, **kwargs)

        monkeypatch.setattr(os, "replace", every_second)
        before = len(_entries(store))
        with _running(store):
            assert _wait(lambda: len(receiver.messages) >= 25)
            time.sleep(0.2)
        written = [e["action"] for e in _entries(store)[before:]]
        assert written.count(export.FAILED) == 1 and written.count(export.RESUMED) <= 1
        assert len(written) <= 4, written
        uids = _uids(receiver)
        assert len(uids) == len(set(uids))  # nothing sent twice
    finally:
        receiver.close()


@_ROOT
def test_a_socket_given_to_another_user_between_check_and_connect_is_refused(
    store, sockdir, monkeypatch
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        real, calls = export.load_target, []

        def then_give(store, **options):
            target = real(store, **options)
            calls.append(1)
            if len(calls) == 2:
                os.chown(sockdir / "r.sock", NOBODY, -1)
            return target

        monkeypatch.setattr(export, "load_target", then_give)
        _held_untrusted(store)
        assert receiver.connections == 0
    finally:
        receiver.close()


def test_a_run_that_sends_nothing_writes_no_start_or_stop(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()  # dead from the start
    with _running(store) as (exporter, result):
        assert _wait(lambda: export.FAILED in _actions(store))
        exporter.stop()
        assert _wait(lambda: "code" in result)
    assert result["code"] == 0
    assert export.STARTED not in _actions(store)
    assert export.STOPPED not in _actions(store)


class _Listener(socket.socket):
    accepted: threading.Event  # set once a connection has been accepted


def _tcp_listener(read=True):
    """A loopback TCP receiver; with read false it accepts and reads nothing."""
    server = _Listener()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    got, held = [], []
    server.accepted = threading.Event()  # set once a connection is accepted

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            held.append(conn)
            server.accepted.set()
            while read and (data := conn.recv(1 << 16)):
                got.append(data)

    threading.Thread(target=serve, daemon=True).start()
    return server, got


def _after_accept(monkeypatch, server):
    """Make the exporter look at the receiver's socket only once the listener
    has accepted it, so the accept wait does not depend on scheduling."""
    real = export._tcp_peer

    def peer(sock):
        assert server.accepted.wait(30)
        return real(sock)

    monkeypatch.setattr(export, "_tcp_peer", peer)


def test_a_tcp_receiver_that_does_not_read_has_not_been_delivered_to(
    store, monkeypatch
):
    server, _ = _tcp_listener(read=False)
    try:
        _after_accept(monkeypatch, server)
        assert _set(store, "--tcp", f"127.0.0.1:{server.getsockname()[1]}") == 0
        with _running(store, timeout=0.3):
            assert _wait(lambda: export.FAILED in _actions(store))
        failed = [e for e in _export_entries(store) if e["action"] == export.FAILED]
        assert [f["details"]["reason"] for f in failed] == ["send failed"]
        assert json.loads(_cursor_path(store).read_text())["entries"] == 0
    finally:
        server.close()


def test_a_tcp_receiver_that_cannot_be_found_is_not_accepted(store, monkeypatch):
    server, got = _tcp_listener()
    try:
        assert _set(store, "--tcp", f"127.0.0.1:{server.getsockname()[1]}") == 0
        monkeypatch.setattr(export, "PROC_NET_TCP", ("/proc/net/missing",))
        _held_untrusted(store, "not accepted")
        assert got == []
    finally:
        server.close()


def test_the_proc_address_forms_match_what_linux_lists():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()  # listed once a process has accepted it
    try:
        uid, unread = export._tcp_peer(client)
        assert uid == os.geteuid() and unread == 0
        client.sendall(b"x" * 100)
        assert _wait(lambda: export._tcp_peer(client)[1] == 100)
    finally:
        accepted.close()
        client.close()
        server.close()
    assert export._proc_address("127.0.0.1", 514) == {
        "0100007F:0202", "0000000000000000FFFF00000100007F:0202"}  # fmt: skip


def test_a_datagram_receiver_that_does_not_read_has_not_been_delivered_to(
    store, sockdir
):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(str(sockdir / "log"))  # bound, never read
    try:
        _set_unix(store, sockdir / "log")
        with _running(store, timeout=0.3):
            assert _wait(lambda: export.FAILED in _actions(store))
        assert json.loads(_cursor_path(store).read_text())["entries"] == 0
    finally:
        sock.close()


def test_the_run_lock_is_taken_with_no_export_directory_yet(store):
    import fcntl

    folder = store / "audit" / "export"
    assert not folder.exists()
    assert _run(store, until_idle=True, here=True) == 1  # no target
    assert folder.stat().st_mode & 0o777 == 0o700
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        before = len(_entries(store))
        assert _run(store, until_idle=True, here=True) == export.ALREADY_RUNNING
        assert len(_entries(store)) == before
    finally:
        os.close(fd)


def test_the_kernel_cannot_write_a_target_record(store):
    with pytest.raises(ValueError, match="data plane only"):
        SovereignDataPlane(str(store)).record(
            export.TARGETS_CHANGED, "kernel", "audit", {}
        )


def test_a_tcp_receiver_that_goes_from_the_list_is_a_send_failure(store, monkeypatch):
    server, _ = _tcp_listener()
    try:
        assert _set(store, "--tcp", f"127.0.0.1:{server.getsockname()[1]}") == 0
        _after_accept(monkeypatch, server)
        listed, seen = export._tcp_peer, []

        def then_gone(sock):
            if seen:
                return None
            seen.append(1)
            return listed(sock)

        monkeypatch.setattr(export, "_tcp_peer", then_gone)
        with _running(store) as (_, result):
            assert _wait(lambda: export.FAILED in _actions(store))
            assert "code" not in result  # tried again, not stopped
        failed = [e for e in _export_entries(store) if e["action"] == export.FAILED]
        assert failed[0]["details"]["reason"] == "send failed"
    finally:
        server.close()


_NOBODY_TCP = """
import os, socket, sys
os.setgid(65534)
os.setuid(65534)
sock = socket.socket()  # made by nobody, as another user's would be
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", int(sys.argv[1])))
sock.listen(8)
print("ready", flush=True)
while True:
    conn, _ = sock.accept()
    conn.close()
"""


@_ROOT
def test_twenty_runs_against_a_port_that_flips_owner_write_one_failure(store):
    # Bound and never listening: it keeps the port from any other process
    # between the runs, and a connect to it is refused.
    holder = socket.socket()
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    assert _set(store, "--tcp", f"127.0.0.1:{port}") == 0
    before = len(_entries(store))
    for n in range(20):
        proc = None
        if n % 2 == 0:  # nobody listens: socket not trusted
            proc = subprocess.Popen(
                [sys.executable, "-c", _NOBODY_TCP, str(port)],
                stdout=subprocess.PIPE, text=True,
            )  # fmt: skip
            assert proc.stdout.readline().strip() == "ready"
        try:  # else nobody at all: connect failed
            with _running(store) as (_, result):
                time.sleep(0.15)
                assert "code" not in result
        finally:
            if proc is not None:
                proc.kill()
                proc.communicate(timeout=30)
    holder.close()
    written = _entries(store)[before:]
    assert len(written) <= 2, [e["action"] for e in written]
    assert [e["action"] for e in written] == [export.FAILED]
    assert export.load_failures(store)["suppressed"] >= 19


@pytest.mark.parametrize(
    "change",
    [{"extra": 1}, {"version": 2}, {"retry_at": "now"}, {"retry_at": True},
     {"retry_at": -5}, {"retry_at": 10**400}, {"retry_at": 1e12}, {"final_at": [1]},
     {"open": True}, {"open": None}, {"open": {"other": "t"}}, {"open": {"send": 5}},
     {"suppressed": 1.5}, {"suppressed": -1}],
)  # fmt: skip
def test_a_failure_record_of_the_wrong_shape_is_not_read(store, change):
    path = _export_dir(store) / "failures.json"
    good = {"version": 3, "retry_at": 1.5, "final_at": None, "suppressed": 0,
            "open": {"send": "t"}}  # fmt: skip
    path.write_text(json.dumps(good))
    path.chmod(0o600)
    assert export.load_failures(store) == {
        k: v for k, v in good.items() if k != "version"
    }
    path.write_text(json.dumps({**good, **change}))
    with pytest.raises(export.Refused):
        export.load_failures(store)
    for text in ("1e999", "NaN", "Infinity"):  # an infinity, and what JSON lacks
        path.write_text(json.dumps(good).replace("1.5", text))
        with pytest.raises(export.Refused):
            export.load_failures(store)


@pytest.mark.parametrize("value", ["10" * 200, "true", "NaN", "1e999", "-1", '"x"'])
def test_a_record_with_a_time_that_is_not_one_still_records_a_stop(
    store, monkeypatch, value
):
    _clock(monkeypatch)
    path = _export_dir(store) / "failures.json"
    record = '"suppressed": 0, "open": {}, "final_at": null, "version": 3'
    path.write_text(f'{{"retry_at": {value}, {record}}}')  # fmt: skip
    path.chmod(0o600)
    assert _run(store, until_idle=True, here=True) == 1  # no target
    assert _last_failure(store) == "no target"
    assert export.load_failures(store)["final_at"] is not None  # replaced


def test_a_policy_that_cannot_be_made_still_ends_the_run_cleanly(store, monkeypatch):
    def broken(*args, **kwargs):
        raise OverflowError("anything")

    monkeypatch.setattr(export, "load_failures", broken)
    assert _run(store, until_idle=True, here=True) == 1
    assert _last_failure(store) == "no target"


_NOBODY_LATE_ACCEPT = """
import os, socket, sys, time
sock = socket.socket()  # made by root: its owner before an accept is root
sock.bind(("127.0.0.1", 0))
os.setgid(65534)
os.setuid(65534)
sock.listen(8)
print(sock.getsockname()[1], flush=True)
time.sleep(0.5)  # the connection waits in the queue under root's uid
while True:
    conn, _ = sock.accept()
    while conn.recv(1 << 16):
        pass
"""


@_ROOT
def test_the_owner_is_checked_again_once_the_receiver_accepts(store):
    proc = subprocess.Popen(
        [sys.executable, "-c", _NOBODY_LATE_ACCEPT], stdout=subprocess.PIPE, text=True
    )
    try:
        port = int(proc.stdout.readline())
        assert _set(store, "--tcp", f"127.0.0.1:{port}") == 0
        _held_untrusted(store)
        assert json.loads(_cursor_path(store).read_text())["entries"] == 0
    finally:
        proc.kill()
        proc.communicate(timeout=30)


def test_a_connection_to_itself_is_not_trusted(store, monkeypatch):
    holder = socket.socket()
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    holder.close()
    assert _set(store, "--tcp", f"127.0.0.1:{port}") == 0
    real = socket.socket

    def bound_to_the_target(family=socket.AF_INET, *args, **kwargs):
        sock = real(family, *args, **kwargs)
        if family == socket.AF_INET:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))  # connects to itself: TCP allows it
        return sock

    monkeypatch.setattr(export.socket, "socket", bound_to_the_target)
    _held_untrusted(store)


def test_the_receiving_socket_is_the_one_at_the_other_end(tmp_path, monkeypatch):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    try:
        here = export._proc_address(*client.getsockname())
        there = export._proc_address(*server.getsockname())
        (mine,), (theirs,) = (
            [a for a in here if len(a) < 20],
            [a for a in there if len(a) < 20],
        )
        other = "0100007F:0001"
        table = tmp_path / "tcp"
        table.write_text(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            f"   0: {theirs} {other} 01 00000000:00000005 00:00000000 00000000 65534 0 11 1\n"
            f"   1: {other} {mine} 01 00000000:00000007 00:00000000 00000000 65533 0 12 1\n"
            f"   2: {theirs} {mine} 06 00000000:00000009 00:00000000 00000000 65532 0 13 1\n"
            # not accepted yet: the inode is 0 and the owner the listener's
            f"   3: {theirs} {mine} 01 00000000:00000000 00:00000000 00000000 65531 0 0 1\n"
            f"   4: {theirs} {mine} 01 00000000:00000000 00:00000000 00000000 0 0 14 1\n"
        )
        monkeypatch.setattr(export, "PROC_NET_TCP", (str(table),))
        assert export._tcp_peer(client) == (0, 0)
    finally:
        client.close()
        server.close()


def test_a_stop_during_failures_leaves_the_cursor_where_it_was(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()
    with _running(store) as (exporter, _):
        assert _wait(lambda: export.FAILED in _actions(store))
        exporter.stop()
    assert json.loads(_cursor_path(store).read_text())["entries"] == 0
    os.unlink(path)
    receiver = Receiver("unix", path)
    try:
        assert _run(store, until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) >= 1)
        assert _uids(receiver)[0] == _hashes(store)[0]  # nothing was skipped
    finally:
        receiver.close()


def test_the_connect_goes_to_the_socket_that_was_checked(store, sockdir, monkeypatch):
    first = Receiver("unix", str(sockdir / "r.sock"))
    other = Receiver("unix", str(sockdir / "other.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        real, swapped = os.fstat, []

        def then_swap(fd):
            info = real(fd)
            if stat.S_ISSOCK(info.st_mode) and not swapped:
                swapped.append(1)  # another socket put in its place, by rename
                os.replace(sockdir / "other.sock", sockdir / "r.sock")
            return info

        monkeypatch.setattr(os, "fstat", then_swap)
        assert _run(store, until_idle=True) == 0
        assert swapped and other.connections == 0 and other.messages == []
        assert first.messages
    finally:
        first.close()
        other.close()


def test_a_written_failure_keeps_what_it_owes_until_that_works(store, monkeypatch):
    now = _clock(monkeypatch)
    _export_dir(store)
    notes = []
    policy = _policy(store, notes)
    policy.retry("cursor not written", "cursor")
    cursor_since = export.load_failures(store)["open"]["cursor"]
    now[0] += 300
    policy.retry("send failed", "send")  # both are owed now
    owed = export.load_failures(store)["open"]
    assert set(owed) == {"cursor", "send"} and owed["cursor"] == cursor_since
    policy.recovered("send", 1)
    assert notes[-1] == (export.RESUMED, {"attempts": 1, "since": owed["send"]})
    policy.recovered("send", 1)
    assert len(notes) == 3  # one per written failure of the kind
    policy.recovered("cursor", 2)
    assert notes[-1] == (export.RESUMED, {"attempts": 2, "since": cursor_since})


def test_an_episode_written_once_is_not_counted_as_held(store, monkeypatch):
    _clock(monkeypatch)
    exporter, notes = _bare_exporter(store, monkeypatch, episode_seconds=300)
    assert exporter._deliver(_FakeSink([False, False, False, True]), b"m", "s")
    assert [a for a, _ in notes] == [export.FAILED, export.RESUMED]
    assert export.load_failures(store)["suppressed"] == 0


def test_an_export_directory_renamed_while_it_runs_stops_the_run(store, sockdir):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        folder = store / "audit" / "export"
        with _running(store) as (_, result):
            assert _wait(lambda: len(receiver.messages) == len(_entries(store)))
            # The cursor is written after each delivery, through a temporary
            # file in the directory: renamed and copied only once it is at
            # rest, the copy cannot list a file that is gone before it is read.
            assert _wait(
                lambda: (
                    export.load_cursor_quietly(store).entries == len(_entries(store))
                )
            )
            os.rename(folder, store / "audit" / "export-moved")
            shutil.copytree(store / "audit" / "export-moved", folder)
            append_audit(_log(store), "intake_received", "local", "after", {})
            assert _wait(lambda: "code" in result)
        assert result["code"] == 1  # another run can lock the new directory
        assert _last_failure(store) == "target unreadable"
    finally:
        receiver.close()


def test_a_directory_put_in_place_while_it_is_locked_is_refused(store, monkeypatch):
    import fcntl

    folder = _export_dir(store)
    real, swapped = fcntl.flock, []

    def swap_then_lock(fd, operation):
        if not swapped and os.path.samestat(os.fstat(fd), os.lstat(folder)):
            swapped.append(1)
            os.rename(folder, store / "audit" / "export-old")
            folder.mkdir(mode=0o700)
        return real(fd, operation)

    monkeypatch.setattr(fcntl, "flock", swap_then_lock)
    assert _run(store, until_idle=True, here=True) == 1
    assert swapped
    assert _last_failure(store) == "target unreadable"  # under the audit lock


def test_a_run_on_an_unusable_export_directory_waits_for_the_same_lock(store):
    import fcntl

    _export_dir(store).chmod(0o755)
    fd = os.open(store / "audit", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        before = len(_entries(store))
        assert _run(store, until_idle=True, here=True) == export.ALREADY_RUNNING
        assert len(_entries(store)) == before
    finally:
        os.close(fd)
    assert _run(store, until_idle=True, here=True) == 1
    assert _last_failure(store) == "target unreadable"


@_ROOT
def test_an_export_directory_of_another_user_is_not_locked(store):
    folder = _export_dir(store)
    os.chown(folder, NOBODY, -1)
    assert _run(store, until_idle=True, here=True) == 1
    assert _last_failure(store) == "target unreadable"  # under the audit lock


def test_a_stale_record_can_owe_a_resumed_again(store, monkeypatch):
    """KNOWN_LIMITATIONS.md: a record that cannot be written after a
    resumed keeps what it owed, and the next run writes it again."""
    _clock(monkeypatch)
    _export_dir(store)
    notes = []
    policy = _policy(store, notes)
    policy.retry("send failed", "send")
    monkeypatch.setattr(export, "_save_failures", lambda store, record, *more: False)
    policy.recovered("send", 1)
    monkeypatch.undo()
    _clock(monkeypatch)
    _policy(store, notes).recovered("send", 1)
    assert [a for a, _ in notes] == [export.FAILED, export.RESUMED, export.RESUMED]


@_ROOT
def test_another_users_export_directory_is_not_the_lock(store):
    import fcntl

    os.chown(_export_dir(store), NOBODY, -1)
    fd = os.open(store / "audit", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)  # the lock its stop would be written under
        assert _run(store, until_idle=True, here=True) == export.ALREADY_RUNNING
    finally:
        os.close(fd)


def test_with_neither_directory_lockable_nothing_is_written(store):
    _export_dir(store).chmod(0o755)
    (store / "audit").chmod(0o750)
    before = len(_entries(store))
    lines = []
    assert export.Exporter(store, say=lines.append, **FAST).run(until_idle=True) == 1
    assert len(_entries(store)) == before
    assert lines == ["audit export run: refused: target unreadable"]


def test_any_error_in_the_policy_still_ends_the_run_with_a_stop(store, monkeypatch):
    def broken(self, reason):
        raise ValueError("anything")

    monkeypatch.setattr(export._Failures, "final", broken)
    assert _run(store, until_idle=True, here=True) == 1
    assert _last_failure(store) == "no target"  # written without the policy


def test_a_lasting_failure_keeps_the_time_it_began(store, monkeypatch):
    now = _clock(monkeypatch)
    _export_dir(store)
    notes = []
    policy = _policy(store, notes)
    policy.retry("send failed", "send")
    since = export.load_failures(store)["open"]["send"]
    now[0] += 3600
    monkeypatch.setattr(export, "_now", lambda: "later")
    policy.retry("send failed", "send")
    policy.recovered("send", 2)
    assert notes[-1] == (export.RESUMED, {"attempts": 2, "since": since})


def test_an_export_directory_replaced_during_failures_stops_the_run(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()  # dead: the run retries, writing no cursor
    folder = store / "audit" / "export"
    with _running(store) as (_, result):
        assert _wait(lambda: export.FAILED in _actions(store))
        os.rename(folder, store / "audit" / "export-moved")
        folder.mkdir(mode=0o700)
        assert _wait(lambda: "code" in result)
    assert result["code"] == 1
    assert _last_failure(store) == "target unreadable"
    assert list(folder.iterdir()) == []  # nothing written into the new one


def test_a_record_saved_as_the_directory_is_replaced_goes_to_the_locked_one(store):
    """The directory is swapped for another: the failure record and the
    cursor go to the directory held locked, never into the one that took its
    place, and what the held directory is, not what the path is, decides
    whether it may be written."""
    folder = _export_dir(store)
    moved = store / "audit" / "export-moved"
    held = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    os.rename(folder, moved)
    folder.mkdir(mode=0o700)
    record = {"retry_at": None, "final_at": None, "suppressed": 0, "open": {}}
    synced = []
    real_fsync, real_open, flags = os.fsync, os.open, []

    def open_spy(name, flag, *args, **kwargs):
        if str(name).endswith(".tmp"):
            flags.append(flag)
        return real_open(name, flag, *args, **kwargs)

    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(os, "fsync", lambda fd: synced.append(fd) or real_fsync(fd))
            patch.setattr(os, "open", open_spy)
            assert export._save_failures(store, record, held)
            export.write_cursor(store, export.Cursor(), held)
        assert synced.count(held) == 2  # the directory is synced after each rename
        assert len(flags) == 2 and all(f & os.O_CLOEXEC for f in flags)
        assert list(folder.iterdir()) == []  # nothing written into the new one
        assert sorted(p.name for p in moved.iterdir()) == [
            "failures.json", "target.cursor.json"]  # fmt: skip
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in moved.iterdir())
        moved.chmod(0o755)  # the held one is not private now; the path's is
        assert export._save_failures(store, record, held) is False
    finally:
        os.close(held)
        moved.chmod(0o700)


def test_a_run_that_could_not_lock_the_directory_writes_no_record_into_it(
    store, monkeypatch
):
    """Another run makes and locks a new directory between this run's lock
    and its identity check: this run holds only the audit directory, and its
    stop is written to the log, with nothing in the other run's directory."""
    import fcntl

    folder = _export_dir(store)
    (folder / "failures.json").write_text("{}")  # what an old run left
    (folder / "failures.json").chmod(0o600)
    real, swapped = fcntl.flock, []

    def swap_then_lock(fd, operation):
        if not swapped and os.path.samestat(os.fstat(fd), os.lstat(folder)):
            swapped.append(1)
            os.rename(folder, store / "audit" / "export-old")
            folder.mkdir(mode=0o700)
        return real(fd, operation)

    monkeypatch.setattr(fcntl, "flock", swap_then_lock)
    assert _run(store, until_idle=True, here=True) == 1
    assert swapped
    assert _last_failure(store) == "target unreadable"
    assert list(folder.iterdir()) == []  # no record written, none read


def test_the_cursor_is_read_and_set_aside_in_the_locked_directory(
    store, sockdir, monkeypatch
):
    """A directory swapped in after the lock keeps its cursor: the run reads
    the held directory, and what it sets aside is set aside there."""
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        folder = _export_dir(store)
        moved = store / "audit" / "export-moved"
        junk = b"junk"
        real = export.recorded_target

        def swap_then_read(log):
            result = real(log)
            if not moved.exists():
                os.rename(folder, moved)
                folder.mkdir(mode=0o700)
                (folder / "target.cursor.json").write_bytes(junk)
                (folder / "target.cursor.json").chmod(0o600)
                (folder / "failures.json").write_text(
                    json.dumps({"version": export.FAILURES_VERSION, "retry_at": None,
                                "final_at": None, "suppressed": 9, "open": {}})
                )  # fmt: skip
                (folder / "failures.json").chmod(0o600)
            return result

        monkeypatch.setattr(export, "recorded_target", swap_then_read)
        assert _run(store, until_idle=True) == 1  # the directory is not the one locked
        assert _last_failure(store) == "target unreadable"  # not "cursor unreadable"
        assert _export_entries(store)[-1]["details"]["suppressed"] == 0  # not 9
        assert sorted(p.name for p in folder.iterdir()) == [
            "failures.json", "target.cursor.json"]  # fmt: skip
        assert (folder / "target.cursor.json").read_bytes() == junk
        held = os.open(moved, os.O_RDONLY | os.O_DIRECTORY)
        try:
            (moved / "target.cursor.json").write_bytes(junk)
            (moved / "target.cursor.json").chmod(0o600)
            with pytest.raises(export.Refused):
                export.load_cursor(store, dir_fd=held)
            kept = [p.name for p in moved.iterdir() if "unreadable" in p.name]
            assert len(kept) == 1 and not (moved / "target.cursor.json").exists()
            assert (folder / "target.cursor.json").read_bytes() == junk
        finally:
            os.close(held)
    finally:
        receiver.close()


def test_the_target_and_the_failure_record_are_read_in_the_locked_directory(
    store, sockdir
):
    path = sockdir / "r.sock"
    receiver = Receiver("unix", str(path))
    try:
        _set_unix(store, path)
        folder = _export_dir(store)
        record = {"retry_at": None, "final_at": 5, "suppressed": 3, "open": {}}
        held = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            assert export._save_failures(store, record, held)
            want = export.load_target(store).sha256
            os.rename(folder, store / "audit" / "export-moved")
            folder.mkdir(mode=0o700)  # another directory, with nothing in it
            assert export.load_target(store, dir_fd=held).sha256 == want
            assert export.load_failures(store, held)["suppressed"] == 3
            with pytest.raises(export.Refused):
                export.load_target(store)
            assert export.load_failures(store) is None
        finally:
            os.close(held)
    finally:
        receiver.close()


def test_a_link_at_the_cursor_name_is_set_aside_as_a_link(store, tmp_path):
    """The file a link points to is not linked, moved or changed."""
    folder = _export_dir(store)
    outside = tmp_path / "outside"
    outside.write_text("not the cursor")
    (folder / "target.cursor.json").symlink_to(outside)
    held = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for start in (False, True):
            with contextlib.suppress(export.Refused):
                export.load_cursor(store, from_start=start, dir_fd=held)
            kept = [p for p in folder.iterdir() if ".cursor.json." in p.name]
            assert kept and all(p.is_symlink() for p in kept)
            assert not (folder / "target.cursor.json").is_symlink()
            assert (
                outside.stat().st_nlink == 1 and outside.read_text() == "not the cursor"
            )
            (folder / "target.cursor.json").symlink_to(outside)
    finally:
        os.close(held)


def test_a_run_keeps_no_descriptor_of_the_directory_it_locked(store):
    exporter = export.Exporter(store, say=lambda *_: None, **FAST)
    assert exporter.run(until_idle=True) == 1  # no target: it stops
    assert exporter._dir_fd is None and exporter._failures is None


def test_a_failure_record_is_written_through_the_locked_directory(
    store, sockdir, monkeypatch
):
    """A dead receiver: the failure entry and the record are saved while the
    run goes on, with the write by path made impossible."""
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()

    def by_path(*args, **kwargs):
        raise AssertionError("a run wrote by path")

    monkeypatch.setattr(export, "_replace_file", by_path)
    folder = store / "audit" / "export"
    with _running(store) as (_, result):
        assert _wait(lambda: export.FAILED in _actions(store))
        assert _wait(lambda: (folder / "failures.json").is_file())
        assert "code" not in result  # still trying
    assert result["code"] == 0


def test_a_temporary_file_a_stopped_write_left_is_removed_when_a_run_starts(store):
    folder = _export_dir(store)
    stale = [
        ".failures.json." + "ab" * 8 + ".tmp",
        ".target.cursor.json." + "cd" * 8 + ".tmp",
    ]
    other = ".target.json." + "ef" * 8 + ".tmp"  # the target's, not the run's
    for name in (*stale, other):
        (folder / name).write_bytes(b"x")
    assert _run(store, until_idle=True, here=True) == 1  # no target: it stops
    names = {p.name for p in folder.iterdir()}
    assert not set(stale) & names and other in names


def test_a_run_writes_its_cursor_through_the_locked_directory(
    store, sockdir, monkeypatch
):
    """Only a caller that holds no lock writes the cursor by path."""
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")

        def by_path(*args, **kwargs):
            raise AssertionError("a run wrote by path")

        monkeypatch.setattr(export, "_replace_file", by_path)
        assert _run(store, until_idle=True) == 0
        assert _cursor_path(store).is_file()
    finally:
        receiver.close()


@pytest.mark.parametrize(
    ("call", "code"),
    [("open", errno.EMFILE), ("open", errno.ENFILE), ("open", errno.ENOMEM),
     ("read", errno.ENOMEM), ("folder", errno.EMFILE), ("lstat", errno.EMFILE),
     ("lstat", errno.ENOMEM)],
)  # fmt: skip
def test_a_record_that_could_not_be_read_is_not_written_over(
    store, monkeypatch, call, code
):
    _clock(monkeypatch)
    path = _export_dir(store) / "failures.json"
    record = {"version": 3, "retry_at": 1.0, "final_at": None, "suppressed": 7,
              "open": {"send": "then"}}  # fmt: skip
    path.write_text(json.dumps(record))
    path.chmod(0o600)
    real_open, real_read, reading = os.open, os.read, {}

    def failing_open(name, *args, **kwargs):
        if call == "open" and str(name).endswith("failures.json"):
            raise OSError(code, os.strerror(code))
        if call == "folder" and str(name) == str(path.parent):
            raise OSError(code, os.strerror(code))
        fd = real_open(name, *args, **kwargs)
        if str(name).endswith("failures.json"):
            reading[fd] = True
        return fd

    def failing_read(fd, size):
        if call == "read" and reading.get(fd):
            raise OSError(code, os.strerror(code))
        return real_read(fd, size)

    real_lstat = os.lstat

    def failing_lstat(name, *args, **kwargs):
        if call == "lstat" and str(name).endswith("failures.json"):
            raise OSError(code, os.strerror(code))
        return real_lstat(name, *args, **kwargs)

    monkeypatch.setattr(os, "open", failing_open)
    monkeypatch.setattr(os, "read", failing_read)
    monkeypatch.setattr(os, "lstat", failing_lstat)
    notes = []
    policy = _policy(store, notes)  # reads the record, and cannot
    monkeypatch.setattr(os, "open", real_open)
    monkeypatch.setattr(os, "read", real_read)
    monkeypatch.setattr(os, "lstat", real_lstat)
    assert policy.keep
    policy.retry("connect failed", "send")
    policy.final("chain broken")
    assert [d["reason"] for _, d in notes] == ["connect failed", "chain broken"]
    assert json.loads(path.read_text()) == record  # what it owes and counts is kept


@pytest.mark.parametrize("case", ["corrupt", "mode", "link", "fifo"])
def test_a_file_that_is_not_a_record_is_written_over(store, monkeypatch, case):
    _clock(monkeypatch)
    path = _export_dir(store) / "failures.json"
    if case == "corrupt":
        path.write_bytes(b"{")
        path.chmod(0o600)
    elif case == "mode":
        path.write_text("{}")
        path.chmod(0o644)
    elif case == "link":
        path.symlink_to(store / "elsewhere")
    else:
        os.mkfifo(path, 0o600)
    policy = _policy(store, [])
    assert not policy.keep
    policy.retry("connect failed", "send")
    assert export.load_failures(store)["retry_at"] is not None


def test_the_stop_is_written_once_when_the_policy_fails_after_writing(
    store, monkeypatch
):
    def write_then_fail(self, reason):
        self.note(export.FAILED, {"reason": reason, "suppressed": 0})
        raise ValueError("after")

    monkeypatch.setattr(export._Failures, "final", write_then_fail)
    assert _run(store, until_idle=True, here=True) == 1
    assert [e["action"] for e in _export_entries(store)] == [export.FAILED]


def test_the_stop_written_without_the_policy_carries_its_count(store, monkeypatch):
    def fail(self, reason):
        self.state["suppressed"] = 5
        raise ValueError("before")

    monkeypatch.setattr(export._Failures, "final", fail)
    assert _run(store, until_idle=True, here=True) == 1
    assert _export_entries(store)[-1]["details"] == {"reason": "no target",
                                                     "suppressed": 5}  # fmt: skip


def test_an_error_that_is_not_an_os_error_while_writing_the_stop_ends_cleanly(
    store, monkeypatch
):
    def broken(*args, **kwargs):
        raise ValueError("not an OSError")

    monkeypatch.setattr(export, "append_audit", broken)
    assert _run(store, until_idle=True, here=True) == 1


def test_the_window_uses_a_clock_that_counts_a_suspend():
    import sys

    if sys.platform == "linux":
        assert export._CLOCK == time.CLOCK_BOOTTIME
    assert isinstance(export._monotonic(), float)


@pytest.mark.parametrize(
    ("age", "wall_moves", "due_after"),
    [(10, False, 290), (10, True, 290), (10**6, False, 0), (-3600, False, 0),
     (-0.5, False, 300)],
)  # fmt: skip
def test_the_first_entry_of_a_run_comes_at_most_one_window_after_it_starts(
    store, monkeypatch, age, wall_moves, due_after
):
    wall, real = _clocks(monkeypatch)
    path = _export_dir(store) / "failures.json"
    path.write_text(json.dumps({"version": 3, "retry_at": wall[0] - age,
                                "final_at": None, "suppressed": 0, "open": {}}))  # fmt: skip
    path.chmod(0o600)
    notes = []
    policy = _policy(store, notes)
    for second in range(301):
        if policy.retry("connect failed", "send"):
            break
        real[0] += 1
        wall[0] += 1 if wall_moves else 0  # a frozen wall clock changes nothing
    assert notes and second == due_after


def test_each_run_of_one_exporter_reads_the_record_again(store, monkeypatch):
    _clock(monkeypatch)
    exporter = export.Exporter(store, say=lambda *_: None, **FAST)
    assert exporter.run(until_idle=True) == 1  # no target: written
    (store / "audit" / "export" / "failures.json").unlink()  # a fresh record
    assert exporter.run(until_idle=True) == 1  # written again
    assert [e["details"]["reason"] for e in _export_entries(store)] == ["no target"] * 2


def test_a_lock_check_that_cannot_read_the_directory_now_goes_on(
    store, sockdir, monkeypatch
):
    receiver = Receiver("unix", str(sockdir / "r.sock"))
    try:
        _set_unix(store, sockdir / "r.sock")
        folder = str(store / "audit" / "export")
        real, failed, calls = os.lstat, [], []

        def flaky(path, *args, **kwargs):
            if str(path) == folder:
                calls.append(1)
                if 2 <= len(calls) <= 4:  # the lock is taken: its checks fail
                    failed.append(1)
                    raise OSError(errno.EIO, "I/O error")
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", flaky)
        assert _run(store, until_idle=True) == 0
        assert failed and _wait(
            lambda: len(receiver.messages) == len(_entries(store)) - 1
        )
    finally:
        receiver.close()


def test_an_export_directory_removed_while_it_runs_stops_the_run(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    receiver.close()
    with _running(store) as (_, result):
        assert _wait(lambda: export.FAILED in _actions(store))
        os.rename(store / "audit" / "export", store / "audit" / "export-moved")
        assert _wait(lambda: "code" in result)
    assert result["code"] == 1
    assert _last_failure(store) == "target unreadable"


@pytest.mark.parametrize(
    ("call", "code"),
    [("open", errno.EACCES), ("open", errno.EPERM), ("open", errno.ENXIO),
     ("open", errno.EISDIR), ("open", errno.ENOTDIR), ("open", errno.ENAMETOOLONG),
     ("open", errno.ELOOP), ("open", errno.EIO), ("read", errno.EIO),
     ("lstat", errno.EIO), ("lstat", errno.EOVERFLOW)],
)  # fmt: skip
def test_a_record_that_errs_about_itself_is_written_over(
    store, monkeypatch, call, code
):
    _clock(monkeypatch)
    path = _export_dir(store) / "failures.json"
    path.write_text(json.dumps({"version": 3, "retry_at": 1.0, "final_at": None,
                                "suppressed": 7, "open": {}}))  # fmt: skip
    path.chmod(0o600)
    real = {"open": os.open, "read": os.read, "lstat": os.lstat}
    reading = {}

    def failing(name):
        def call_it(target, *args, **kwargs):
            about = str(target).endswith("failures.json") or reading.get(target)
            if name == call and about:
                raise OSError(code, os.strerror(code))
            result = real[name](target, *args, **kwargs)
            if name == "open" and str(target).endswith("failures.json"):
                reading[result] = True
            return result

        return call_it

    for name in real:
        monkeypatch.setattr(os, name, failing(name))
    policy = _policy(store, [])
    for name, function in real.items():
        monkeypatch.setattr(os, name, function)
    assert not policy.keep  # not a record to keep: a fresh state
    policy.retry("connect failed", "send")
    assert export.load_failures(store)["suppressed"] == 0  # written over


@pytest.mark.parametrize(
    ("code", "held"),
    [(errno.ENOENT, False), (errno.ENOTDIR, False), (errno.ELOOP, False),
     (errno.EIO, True), (errno.ENOMEM, True)],
)  # fmt: skip
def test_only_a_directory_that_is_gone_or_not_one_ends_the_lock(
    store, monkeypatch, code, held
):
    folder = _export_dir(store)
    exporter = export.Exporter(store, say=lambda *_: None)
    exporter._locked = (folder, os.lstat(folder))
    real = os.lstat

    def failing(path, *args, **kwargs):
        if str(path) == str(folder):
            raise OSError(code, os.strerror(code))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", failing)
    assert exporter._holds_lock() is held


def test_a_second_run_of_one_exporter_does_not_close_a_stale_descriptor(
    store, tmp_path
):
    folder = _export_dir(store)
    folder.chmod(0o755)  # the first run locks the audit directory instead
    exporter = export.Exporter(store, say=lambda *_: None, **FAST)
    assert exporter.run(until_idle=True) == 1
    (store / "audit").chmod(0o750)  # now neither can be locked
    other = os.open(tmp_path / "other", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        assert exporter.run(until_idle=True) == 1
        os.fstat(other)  # still open: nothing closed it
        assert exporter._fallback is None and exporter._began is False
    finally:
        os.close(other)
        (store / "audit").chmod(0o700)


def test_a_stop_counted_inside_the_window_is_not_written_by_the_fallback(
    store, monkeypatch
):
    _clock(monkeypatch)
    assert _run(store, until_idle=True, here=True) == 1  # no target: written
    count = len(_export_entries(store))

    def save_breaks(store, record, *more):
        raise ValueError("the save itself fails")

    monkeypatch.setattr(export, "_save_failures", save_breaks)
    assert _run(store, until_idle=True, here=True) == 1  # inside the window
    assert len(_export_entries(store)) == count  # counted, not written twice


def test_a_second_run_that_never_connects_writes_no_stop_entry(store, sockdir):
    path = str(sockdir / "r.sock")
    receiver = Receiver("unix", path)
    _set_unix(store, path)
    exporter = export.Exporter(store, say=lambda *_: None, **FAST)
    assert exporter.run(until_idle=True) == 0  # this run connected
    receiver.close()  # the next one never does
    count = _actions(store).count(export.STOPPED)
    thread = threading.Thread(target=exporter.run, daemon=True)
    thread.start()
    assert _wait(lambda: export.FAILED in _actions(store))
    exporter.stop()
    thread.join(30)
    assert _actions(store).count(export.STOPPED) == count
