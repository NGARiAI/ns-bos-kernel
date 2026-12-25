"""The API service (docs/API_SERVICE.md): the files it trusts, who may
connect, the wire format, the methods it offers, what it records, and how
it starts and stops with the kernel."""

import inspect
import json
import logging
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

import pytest

import core.kernel.api_service as service_mod
from core.kernel import KERNEL_POLICY, NSBOSKernel
from core.kernel.api_client import (
    ERRORS,
    MAX_MESSAGE_BYTES,
    ApiClient,
    ApiError,
    connect_under,
    socket_path,
)
from core.kernel.api_service import ApiService, ApiServiceError

ROOT = Path(__file__).resolve().parent.parent
NOBODY = 65534
# As the module has it: the tests run with a shorter wait.
STOP_SECONDS = service_mod.STOP_SECONDS


def _real_root() -> bool:
    """Whether this process can give a file to another user: root, and not
    root mapped in a user namespace of its own, where one user exists."""
    if os.geteuid() != 0:
        return False
    with tempfile.NamedTemporaryFile() as probe:
        try:
            os.chown(probe.name, NOBODY, NOBODY)
        except OSError:
            return False
    return True


as_root = pytest.mark.skipif(
    not _real_root(),
    reason="needs real root: it runs a kernel as another user or gives a file away",
)


class WaitedTooLong(Exception):
    """Raised in a test that the alarm ends. It is no OSError, so nothing
    that handles a failed read or connection takes it for one."""


@pytest.fixture(autouse=True)
def never_hangs(monkeypatch):
    """A test that waits on a file or a socket is ended, not the suite, and
    a service that does not end at stop() is seen within seconds."""
    monkeypatch.setattr(service_mod, "STOP_SECONDS", 3.0)

    def expired(signum, frame):
        raise WaitedTooLong

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(60)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


class FakeKernel:
    """What the service uses of a kernel: the store's directory, the call
    lock, the audit hook and the methods it offers."""

    def __init__(self, store: Path):
        self.data_plane = types.SimpleNamespace(data_dir=store)
        self._call_lock = threading.Lock()
        self._api_service = None
        self.audited = []
        self.called = []
        self.result = {"fine": True}
        self.audit_fails = False

    def _audit(self, action, resource, details):
        if self.audit_fails:
            raise OSError("no space left: /secret/path")
        self.audited.append((action, resource, details))

    def get_status(self):
        self.called.append("get_status")
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result() if callable(self.result) else self.result

    def store_data(self, key, value, *, by=None):
        self.called.append(("store_data", key, value, by))

    def register_agent(self, name, agent_type, description=""):
        self.called.append(("register_agent", name, agent_type, description))
        return "id-1"

    def stop(self):
        self.called.append("stop")

    def read_data(self, key, *, by=None):
        self.called.append(("read_data", key, by))

    def read_events(self, topic, limit=10, *, by=None):
        self.called.append(("read_events", topic, limit, by))

    def delete_data(self, key, *, by=None):
        self.called.append(("delete_data", key, by))

    def publish_event(self, topic, message, *, by=None):
        self.called.append(("publish_event", topic, message, by))

    def create_task(self, agent_id, action, payload, priority=1, *, by=None):
        self.called.append(("create_task", agent_id, action, payload, priority, by))

    def permit_tool(self, tool, *, by=None):
        self.called.append(("permit_tool", tool, by))


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "sovereign"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def fake(store):
    kernel = FakeKernel(store)
    yield kernel
    if kernel._api_service is not None:
        ended(kernel._api_service)


@pytest.fixture
def kernel(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    kernel = NSBOSKernel()
    yield kernel
    service = kernel._api_service
    kernel.stop()
    if service is not None:
        ended(service)


def ended(service) -> None:
    """Stop a service and see that its thread is gone."""
    service.stop()
    assert service._thread is None or not service._thread.is_alive()


def serve(kernel) -> ApiClient:
    """Start the service of kernel and give a client of it."""
    ApiService(kernel).start()
    return ApiClient(Path(kernel.data_plane.data_dir) / "run" / "api.sock", timeout=20)


def write_policy(store, policy, mode=0o600) -> Path:
    path = Path(store) / "api_policy.json"
    data = policy if isinstance(policy, bytes) else json.dumps(policy).encode()
    path.write_bytes(data)
    path.chmod(mode)
    return path


def allow(*groups, uid=None) -> dict:
    uid = os.geteuid() if uid is None else uid
    return {"version": 1, "clients": [{"uid": uid, "groups": list(groups)}]}


def refused_to_start(kernel) -> str:
    """The reason the service of kernel does not start. It leaves no
    socket and is not bound to the kernel."""
    with pytest.raises(ApiServiceError) as caught:
        ApiService(kernel)
    assert kernel._api_service is None
    assert str(caught.value) == caught.value.reason
    return caught.value.reason


def connect(store) -> socket.socket:
    fd = os.open(Path(store) / "run", os.O_RDONLY | os.O_DIRECTORY)
    try:
        return connect_under(fd, "api.sock", 20)
    finally:
        os.close(fd)


def frame(body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body


def reply_of(sock) -> dict:
    """The one reply the service sends on sock, then the end of the stream."""
    sock.settimeout(20)
    data = b""
    while True:
        try:
            chunk = sock.recv(65536)
        except ConnectionResetError:
            break  # closed by the service with bytes of the request unread
        if not chunk:
            break
        data += chunk
    (length,) = struct.unpack(">I", data[:4])
    assert len(data) == 4 + length
    return json.loads(data[4:])


def exchange(store, sent: bytes, shut=True) -> dict:
    """Send raw bytes on a new connection and give the reply."""
    with connect(store) as sock:
        sock.sendall(sent)
        if shut:
            sock.shutdown(socket.SHUT_WR)
        return reply_of(sock)


def api_entries(kernel) -> list[tuple]:
    return [
        (e["action"], e["resource"], e["details"])
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"].startswith("api_")
    ]


def call_entries(method, outcome, uid=None, pid=None) -> list[tuple]:
    """The two api_call entries of one call: as it starts, then its outcome."""
    who = {"uid": os.geteuid() if uid is None else uid,
           "pid": os.getpid() if pid is None else pid}  # fmt: skip
    return [
        ("api_call", method, {**who, "outcome": "started"}),
        ("api_call", method, {**who, "outcome": outcome}),
    ]


def outcomes(audited) -> list[str]:
    """The outcome of each call, its `started` entries left out."""
    return [
        d["outcome"]
        for action, _, d in audited
        if action == "api_call" and d["outcome"] != "started"
    ]


def as_stat(mode, uid):
    return types.SimpleNamespace(st_mode=mode, st_uid=uid)


# -- off by default --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "on"),
    [(None, False), ("", False), ("0", False), ("true", False), ("yes", False),
     ("11", False), ("1", True), (" 1 ", True)],
)  # fmt: skip
def test_the_service_is_on_only_when_the_variable_is_1(value, on):
    environ = {} if value is None else {"NGARI_API_SERVICE": value}
    assert service_mod.api_service_enabled(environ) is on


def test_the_variable_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("NGARI_API_SERVICE", "1")
    assert service_mod.api_service_enabled() is True
    monkeypatch.delenv("NGARI_API_SERVICE")
    assert service_mod.api_service_enabled() is False


def test_a_kernel_makes_no_socket_and_no_run_directory_unasked(kernel, tmp_path):
    kernel.start()
    assert kernel._api_service is None
    assert not (tmp_path / "sovereign" / "run").exists()
    assert [t.name for t in threading.enumerate() if "api" in t.name] == []


# -- the files and directories it trusts -----------------------------------------------


def test_the_run_directory_and_the_socket_are_owner_only(kernel, tmp_path):
    previous = os.umask(0)
    try:
        serve(kernel)
    finally:
        os.umask(previous)
    run = os.lstat(tmp_path / "sovereign" / "run")
    sock = os.lstat(socket_path(tmp_path))
    assert stat.S_ISDIR(run.st_mode) and stat.S_IMODE(run.st_mode) == 0o700
    assert stat.S_ISSOCK(sock.st_mode) and stat.S_IMODE(sock.st_mode) == 0o600
    assert run.st_uid == sock.st_uid == os.geteuid()


def test_a_socket_that_does_not_come_out_0600_is_removed_and_refused(
    fake, store, monkeypatch
):
    monkeypatch.setattr(service_mod.os, "chmod", lambda *args, **kwargs: None)
    previous = os.umask(0)
    try:
        assert refused_to_start(fake) == "socket mode"
    finally:
        os.umask(previous)
    assert os.listdir(store / "run") == []


def test_the_bound_name_is_examined_itself_and_not_what_it_links_to(
    fake, store, monkeypatch
):
    other = stale_socket(store).rename(store / "run" / "other.sock")
    other.chmod(0o600)

    def swap(name, mode, *, dir_fd, follow_symlinks):
        os.unlink(name, dir_fd=dir_fd)
        os.symlink("other.sock", name, dir_fd=dir_fd)

    monkeypatch.setattr(service_mod.os, "chmod", swap)
    assert refused_to_start(fake) == "socket mode"
    assert os.listdir(store / "run") == ["other.sock"]


def test_the_mode_is_set_on_the_bound_name_and_never_through_a_link(
    fake, store, monkeypatch
):
    target = store / "target"
    target.write_bytes(b"")
    target.chmod(0o644)
    chmod = os.chmod

    def swap(name, mode, **kwargs):
        os.unlink(name, dir_fd=kwargs["dir_fd"])
        os.symlink(str(target), name, dir_fd=kwargs["dir_fd"])
        chmod(name, mode, **kwargs)

    monkeypatch.setattr(service_mod.os, "chmod", swap)
    assert refused_to_start(fake) == "socket unusable"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert os.listdir(store / "run") == []


@pytest.mark.parametrize("error", [ValueError("x"), NotImplementedError()])
def test_a_system_that_cannot_set_a_mode_without_following_stops_the_service(
    fake, store, monkeypatch, error
):
    def refuses(*args, **kwargs):
        raise error

    monkeypatch.setattr(service_mod.os, "chmod", refuses)
    assert refused_to_start(fake) == "socket unusable"
    assert os.listdir(store / "run") == []


@pytest.mark.parametrize(
    ("mode", "uid", "ok"),
    [
        (stat.S_IFSOCK | 0o600, 1000, True),
        (stat.S_IFSOCK | 0o660, 1000, False),
        (stat.S_IFSOCK | 0o606, 1000, False),
        (stat.S_IFSOCK | 0o400, 1000, False),
        (stat.S_IFSOCK | 0o600, 1001, False),
        (stat.S_IFREG | 0o600, 1000, False),
    ],
)
def test_the_bound_socket_must_be_a_0600_socket_of_the_kernels_user(mode, uid, ok):
    if ok:
        service_mod.check_socket(as_stat(mode, uid), 1000)
        return
    with pytest.raises(ApiServiceError) as caught:
        service_mod.check_socket(as_stat(mode, uid), 1000)
    assert caught.value.reason == "socket mode"


@pytest.mark.parametrize(
    ("mode", "uid", "reason"),
    [
        (0o700, 1000, None),
        (0o500, 1000, None),
        (0o700, 1001, "directory owner"),
        (0o720, 1000, "directory mode"),
        (0o702, 1000, "directory mode"),
        (0o750, 1000, "directory mode"),
        (0o701, 1000, "directory mode"),
        (0o777, 1001, "directory owner"),
    ],
)
def test_a_directory_of_another_user_or_open_to_others_is_refused(mode, uid, reason):
    status = as_stat(stat.S_IFDIR | mode, uid)
    if reason is None:
        service_mod.check_directory(status, 1000)
        return
    with pytest.raises(ApiServiceError) as caught:
        service_mod.check_directory(status, 1000)
    assert caught.value.reason == reason


def test_a_store_directory_open_to_others_stops_the_service(fake, store):
    store.chmod(0o750)
    assert refused_to_start(fake) == "directory mode"
    assert not (store / "run").exists()


def test_a_run_directory_open_to_others_stops_the_service(fake, store):
    (store / "run").mkdir()
    (store / "run").chmod(0o755)
    assert refused_to_start(fake) == "directory mode"
    assert os.listdir(store / "run") == []


def test_a_run_directory_that_is_a_link_stops_the_service(fake, store, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (store / "run").symlink_to(elsewhere)
    assert refused_to_start(fake) == "directory unusable"
    assert os.listdir(elsewhere) == []


def test_a_run_directory_that_is_a_file_stops_the_service(fake, store):
    (store / "run").write_text("")
    assert refused_to_start(fake) == "directory unusable"


def test_a_store_that_is_a_link_or_missing_stops_the_service(fake, store, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(store)
    fake.data_plane.data_dir = link
    assert refused_to_start(fake) == "directory unusable"
    fake.data_plane.data_dir = tmp_path / "absent"
    assert refused_to_start(fake) == "directory unusable"
    assert not (store / "run").exists()


@as_root
def test_a_run_directory_of_another_user_stops_the_service(fake, store):
    (store / "run").mkdir(mode=0o700)
    os.chown(store / "run", NOBODY, NOBODY)
    assert refused_to_start(fake) == "directory owner"
    assert os.listdir(store / "run") == []


def stale_socket(store) -> Path:
    """A socket file nothing listens on, as a kernel that was killed leaves."""
    run = store / "run"
    run.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(f"/proc/self/fd/{fd}/api.sock")
    os.close(fd)
    assert stat.S_ISSOCK(os.lstat(run / "api.sock").st_mode)
    return run / "api.sock"


def test_a_socket_nothing_answers_on_is_replaced(fake, store):
    path = stale_socket(store)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Before the service starts, the socket file refuses every connection.
        with (
            socket.socket(socket.AF_UNIX) as probe,
            pytest.raises(ConnectionRefusedError),
        ):
            probe.connect(f"/proc/self/fd/{fd}/api.sock")
    finally:
        os.close(fd)
    # A service answering at the same path shows the dead socket was replaced;
    # an inode number is not evidence, since a file system may reuse it.
    client = serve(fake)
    assert client.get_status() == {"fine": True}
    assert stat.S_ISSOCK(os.lstat(path).st_mode)


def test_a_socket_something_answers_on_is_left_and_stops_the_service(fake, store):
    client = serve(fake)
    first = fake._api_service
    second = FakeKernel(store)
    assert refused_to_start(second) == "socket in use"
    assert fake._api_service is first
    assert client.get_status() == {"fine": True}


def test_a_socket_that_neither_answers_nor_refuses_is_left(fake, store):
    path = stale_socket(store)
    path.unlink()
    fd = os.open(store / "run", os.O_RDONLY | os.O_DIRECTORY)
    busy = socket.socket(socket.AF_UNIX)
    waiting = []
    signal.alarm(15)
    try:
        busy.bind(f"/proc/self/fd/{fd}/api.sock")
        busy.listen(0)
        # Fill its queue, so the next connection is neither taken nor refused.
        for _ in range(8):
            one = socket.socket(socket.AF_UNIX)
            one.setblocking(False)
            waiting.append(one)
            try:
                one.connect(f"/proc/self/fd/{fd}/api.sock")
            except BlockingIOError:
                break
        else:
            pytest.fail("the queue of the listening socket never filled")
        assert refused_to_start(fake) == "socket in use"
        assert stat.S_ISSOCK(os.lstat(path).st_mode)
    finally:
        for one in [busy, *waiting]:
            one.close()
        os.close(fd)


def test_a_file_under_the_sockets_name_is_left_and_stops_the_service(fake, store):
    (store / "run").mkdir(mode=0o700)
    (store / "run" / "api.sock").write_text("kept")
    assert refused_to_start(fake) == "socket path taken"
    assert (store / "run" / "api.sock").read_text() == "kept"


def test_a_link_under_the_sockets_name_is_left_and_stops_the_service(fake, store):
    target = stale_socket(store).rename(store / "run" / "other.sock")
    (store / "run" / "api.sock").symlink_to(target)
    assert refused_to_start(fake) == "socket path taken"
    assert sorted(os.listdir(store / "run")) == ["api.sock", "other.sock"]


@pytest.mark.parametrize(
    ("mode", "uid", "ok"),
    [
        (stat.S_IFSOCK | 0o600, 1000, True),
        (stat.S_IFSOCK | 0o777, 1000, True),
        (stat.S_IFSOCK | 0o600, 1001, False),
        (stat.S_IFREG | 0o600, 1000, False),
        (stat.S_IFLNK | 0o777, 1000, False),
    ],
)
def test_only_a_socket_of_the_kernels_user_counts_as_left_behind(mode, uid, ok):
    if ok:
        service_mod.check_left_socket(as_stat(mode, uid), 1000)
        return
    with pytest.raises(ApiServiceError) as caught:
        service_mod.check_left_socket(as_stat(mode, uid), 1000)
    assert caught.value.reason == "socket path taken"


@as_root
def test_a_socket_of_another_user_is_left_and_stops_the_service(fake, store):
    path = stale_socket(store)
    os.chown(path, NOBODY, NOBODY)
    assert refused_to_start(fake) == "socket path taken"
    assert os.lstat(path).st_uid == NOBODY


def test_a_socket_whose_name_cannot_be_bound_stops_the_service(
    fake, store, monkeypatch
):
    def bind(self, address):
        raise OSError(98, "in use: /secret/path")

    monkeypatch.setattr(socket.socket, "bind", bind)
    assert refused_to_start(fake) == "socket unusable"


def held(tmp_path) -> tuple[list[str], int]:
    """What this process holds open under tmp_path, and how many sockets."""
    paths, sockets = [], 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            continue  # closed meanwhile
        if target.startswith(str(tmp_path)):
            paths.append(target)
        sockets += target.startswith("socket:")
    return sorted(paths), sockets


def test_no_descriptor_is_left_open(fake, store, tmp_path, monkeypatch):
    clean = held(tmp_path)
    assert clean[0] == []
    # Refused at the policy, at the run directory and at the socket.
    write_policy(store, b"{")
    assert refused_to_start(fake) == "policy malformed"
    assert held(tmp_path) == clean
    write_policy(store, allow("read"), 0o644)
    assert refused_to_start(fake) == "policy mode"
    assert held(tmp_path) == clean
    (store / "api_policy.json").unlink()
    (store / "run").mkdir(mode=0o755)
    (store / "run").chmod(0o755)
    assert refused_to_start(fake) == "directory mode"
    assert held(tmp_path) == clean
    (store / "run").chmod(0o700)
    (store / "run" / "api.sock").write_text("")
    assert refused_to_start(fake) == "socket path taken"
    assert held(tmp_path) == clean
    (store / "run" / "api.sock").unlink()
    with monkeypatch.context() as patch:
        patch.setattr(service_mod.os, "chmod", lambda *args, **kwargs: None)
        previous = os.umask(0)
        try:
            assert refused_to_start(fake) == "socket mode"
        finally:
            os.umask(previous)
    assert held(tmp_path) == clean
    for error in (ZeroDivisionError(), OSError(98, "in use")):

        def bind(self, address, error=error):
            raise error

        with monkeypatch.context() as patch:
            patch.setattr(socket.socket, "bind", bind)
            with pytest.raises((ZeroDivisionError, ApiServiceError)) as caught:
                ApiService(fake)
        # Closed by the service itself: the error still holds its frames.
        assert caught.value is not None and held(tmp_path) == clean
    del caught
    path = stale_socket(store)
    with pytest.raises(ConnectionRefusedError) as caught:
        ApiClient(path).get_status()
    # Closed by the client itself: the error still holds its frames here.
    assert caught.value is not None and held(tmp_path) == clean
    # Served and stopped.
    client = serve(fake)
    assert held(tmp_path) == ([str(store / "run")], clean[1] + 1)
    assert client.get_status() == {"fine": True}
    with pytest.raises(ApiError):
        client.call("nope")
    fake._api_service.stop()
    assert held(tmp_path) == clean


# -- the policy file -------------------------------------------------------------------


def test_with_no_policy_file_the_kernels_own_uid_may_read_and_write(fake):
    client = serve(fake)
    assert fake._api_service.policy == {os.geteuid(): frozenset({"read", "write"})}
    assert client.get_status() == {"fine": True}
    assert client.store_data("k", 1) is None
    with pytest.raises(ApiError) as caught:
        client.register_agent("A", "t")
    assert caught.value.word == "refused"
    assert [c for c in fake.called if c[0] == "register_agent"] == []


def test_the_default_is_for_the_uid_the_kernel_runs_as(store):
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert service_mod.load_policy(fd, 1234) == {1234: frozenset({"read", "write"})}
    finally:
        os.close(fd)


def test_the_policy_gives_each_uid_its_groups(fake, store):
    write_policy(
        store,
        {"version": 1, "clients": [{"uid": 7, "groups": ["read"]},
                                   {"uid": 0, "groups": []},
                                   {"uid": 9, "groups": ["agents", "write", "read"]}]},
    )  # fmt: skip
    assert ApiService(fake).policy == {
        7: frozenset({"read"}),
        0: frozenset(),
        9: frozenset({"read", "write", "agents"}),
    }


BAD_POLICIES = [
    (b"", "policy malformed"),
    (b"{", "policy malformed"),
    (b"\xff\xfe", "policy malformed"),
    (b"[" * 60000, "policy malformed"),
    (b"[]", "policy malformed"),
    (b'"version"', "policy malformed"),
    ({"version": 1}, "policy malformed"),
    ({"clients": []}, "policy malformed"),
    ({"version": 1, "clients": [], "extra": 1}, "policy malformed"),
    ({"version": 1, "clients": {}}, "policy malformed"),
    ({"version": 1, "clients": [[0, ["read"]]]}, "policy malformed"),
    ({"version": 1, "clients": [{"uid": 0}]}, "policy malformed"),
    ({"version": 1, "clients": [{"uid": 0, "groups": [], "x": 1}]}, "policy malformed"),
    ({"version": 1, "clients": [{"uid": 0, "groups": "read"}]}, "policy malformed"),
    ({"version": 1, "clients": [{"uid": 0, "groups": {"read": 1}}]}, "policy malformed"),
    ({"version": 2, "clients": []}, "policy version"),
    ({"version": 0, "clients": []}, "policy version"),
    ({"version": True, "clients": []}, "policy version"),
    ({"version": 1.0, "clients": []}, "policy version"),
    ({"version": "1", "clients": []}, "policy version"),
    ({"version": 1, "clients": [{"uid": -1, "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": 4294967295, "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": 2**64, "groups": []}]}, "policy uid"),
    (b'{"version": 1, "version": 1, "clients": []}', "policy malformed"),
    (b'{"version": NaN, "clients": []}', "policy malformed"),
    (b'{"version": 1e999, "clients": []}', "policy malformed"),
    (b'{"version": 1, "clients": [{"uid": Infinity, "groups": []}]}',
     "policy malformed"),
    (b'{"version": 1, "clients": [{"uid": -Infinity, "groups": []}]}',
     "policy malformed"),
    (b'{"version": 1, "clients": [], "clients": []}', "policy malformed"),
    (b'{"version": 1, "clients": [{"uid": 5, "uid": 6, "groups": []}]}',
     "policy malformed"),
    (b'{"version": 1, "clients": [{"uid": 5, "groups": [], "groups": ["read"]}]}',
     "policy malformed"),
    ({"version": 1, "clients": [{"uid": "0", "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": 1.0, "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": 1.5, "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": True, "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": None, "groups": []}]}, "policy uid"),
    ({"version": 1, "clients": [{"uid": 5, "groups": ["read"]},
                                {"uid": 5, "groups": ["read"]}]}, "policy duplicate uid"),
    ({"version": 1, "clients": [{"uid": 5, "groups": ["admin"]}]}, "policy unknown group"),
    ({"version": 1, "clients": [{"uid": 5, "groups": ["read", "Read"]}]}, "policy unknown group"),
    ({"version": 1, "clients": [{"uid": 5, "groups": [["read"]]}]}, "policy unknown group"),
    ({"version": 1, "clients": [{"uid": 5, "groups": [1]}]}, "policy unknown group"),
    ({"version": 1, "clients": [{"uid": 0, "groups": ["console"]}]}, "policy console uid"),
    ({"version": 1, "clients": [{"uid": os.geteuid(), "groups": ["console"]}]},
     "policy console uid"),
    ({"version": 1, "clients": [{"uid": 5, "groups": ["console", "read"]}]},
     "policy console groups"),
]  # fmt: skip


@pytest.mark.parametrize(
    ("policy", "reason"), BAD_POLICIES, ids=[str(n) for n in range(len(BAD_POLICIES))]
)
def test_a_policy_that_does_not_check_stops_the_service(fake, store, policy, reason):
    write_policy(store, policy)
    assert refused_to_start(fake) == reason
    assert not (store / "run" / "api.sock").exists()


def test_the_gateway_group_is_a_group_of_a_policy_that_holds_no_method():
    parsed = service_mod.parse_policy(json.dumps(allow("gateway", uid=7)).encode())
    assert parsed == {7: frozenset({"gateway"})}
    assert "gateway" not in service_mod.METHODS.values()
    assert "gateway" not in service_mod.DEFAULT_GROUPS


def test_the_first_uid_of_a_policy_may_be_0():
    assert service_mod.parse_policy(json.dumps(allow("read", uid=0)).encode()) == {
        0: frozenset({"read"})
    }


def test_a_policy_uid_may_be_as_large_as_a_uid_can_be():
    assert service_mod.MAX_UID == 2**32 - 2
    assert service_mod.parse_policy(
        json.dumps(allow("read", uid=4294967294)).encode()
    ) == {4294967294: frozenset({"read"})}


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o666])
def test_a_policy_file_open_to_others_stops_the_service(fake, store, mode):
    write_policy(store, allow("read"), mode)
    assert refused_to_start(fake) == "policy mode"


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_a_policy_file_only_its_owner_can_read_is_taken(fake, store, mode):
    write_policy(store, allow("read"), mode)
    assert ApiService(fake).policy == {os.geteuid(): frozenset({"read"})}


@pytest.mark.parametrize(
    ("mode", "uid", "reason"),
    [
        (stat.S_IFREG | 0o600, 1000, None),
        (stat.S_IFREG | 0o600, 1001, "policy owner"),
        (stat.S_IFREG | 0o660, 1001, "policy owner"),
        (stat.S_IFREG | 0o660, 1000, "policy mode"),
        (stat.S_IFIFO | 0o600, 1000, "policy not a regular file"),
        (stat.S_IFIFO | 0o666, 1001, "policy not a regular file"),
        (stat.S_IFDIR | 0o700, 1000, "policy not a regular file"),
        (stat.S_IFCHR | 0o600, 1000, "policy not a regular file"),
    ],
)
def test_the_policy_must_be_an_owner_only_regular_file_of_the_kernels_user(
    mode, uid, reason
):
    if reason is None:
        service_mod.check_policy_file(as_stat(mode, uid), 1000)
        return
    with pytest.raises(ApiServiceError) as caught:
        service_mod.check_policy_file(as_stat(mode, uid), 1000)
    assert caught.value.reason == reason


@as_root
def test_a_policy_file_of_another_user_stops_the_service(fake, store):
    os.chown(write_policy(store, allow("read")), NOBODY, NOBODY)
    assert refused_to_start(fake) == "policy owner"


def test_a_policy_that_is_a_pipe_is_refused_without_waiting(fake, store):
    os.mkfifo(store / "api_policy.json", 0o600)
    signal.alarm(10)
    assert refused_to_start(fake) == "policy not a regular file"


def test_a_policy_that_is_a_directory_is_refused(fake, store):
    (store / "api_policy.json").mkdir(mode=0o700)
    assert refused_to_start(fake) == "policy not a regular file"


def test_a_policy_that_is_a_link_is_refused(fake, store, tmp_path):
    real = write_policy(tmp_path, allow("read"))
    (store / "api_policy.json").symlink_to(real)
    assert refused_to_start(fake) == "policy unreadable"
    (store / "api_policy.json").unlink()
    (store / "api_policy.json").symlink_to(tmp_path / "absent")
    assert refused_to_start(fake) == "policy unreadable"


def test_a_policy_over_the_size_limit_is_refused(fake, store):
    policy = json.dumps(allow("read")).encode()
    padding = b" " * (service_mod.MAX_POLICY_BYTES - len(policy))
    write_policy(store, policy + padding)
    assert ApiService(fake).policy == {os.geteuid(): frozenset({"read"})}
    fake._api_service.stop()
    fake._api_service = None
    write_policy(store, policy + padding + b" ")
    assert refused_to_start(fake) == "policy too large"


def test_the_policy_is_read_when_the_service_is_built(fake, store):
    write_policy(store, allow("read"))
    client = serve(fake)
    write_policy(store, allow("read", "write"))
    with pytest.raises(ApiError):
        client.store_data("k", 1)


def test_no_reason_names_a_path_or_holds_file_content(fake, store):
    write_policy(store, b'{"version": 1, "clients": "marker-in-the-file"}')
    reason = refused_to_start(fake)
    assert "marker" not in reason and "/" not in reason and str(store) not in reason


# -- who the peer is -------------------------------------------------------------------


class FakeConnection:
    def __init__(self, raw):
        self.raw = raw

    def getsockopt(self, level, option, size):
        assert (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED)
        assert size == 12
        if isinstance(self.raw, Exception):
            raise self.raw
        return self.raw


@pytest.mark.parametrize(
    ("raw", "peer"),
    [
        (struct.pack("iII", 4321, 1000, 100), (4321, 1000)),
        (struct.pack("iII", 1, 0, 0), (1, 0)),
        # A uid over 2**31 is a uid, not a negative number.
        (struct.pack("iII", 4321, 3000000000, 5), (4321, 3000000000)),
        (struct.pack("iII", 4321, 4294967294, 5), (4321, 4294967294)),
        # (uid_t)-1 names no user.
        (struct.pack("iII", 4321, 4294967295, 4294967295), None),
        (struct.pack("iII", 0, 1000, 100), None),
        (struct.pack("iII", -1, 1000, 100), None),
        (struct.pack("2i", 4321, 1000), None),
        (b"", None),
        (OSError(95, "not supported"), None),
    ],
)
def test_the_peer_is_who_the_operating_system_says_or_nobody(raw, peer):
    assert service_mod.peer_credentials(FakeConnection(raw)) == peer


def test_a_real_connection_has_the_pid_and_uid_of_its_process(fake):
    client = serve(fake)
    client.get_status()
    assert fake.audited == call_entries("get_status", "ok")


def test_a_call_from_another_process_is_recorded_under_its_pid(fake, store):
    serve(fake)
    code = (
        "import os, sys\n"
        "from core.kernel.api_client import ApiClient\n"
        "print(os.getpid(), ApiClient(sys.argv[1]).get_status())\n"
    )
    run = subprocess.run(
        [sys.executable, "-c", code, str(store / "run" / "api.sock")],
        cwd=ROOT, capture_output=True, text=True, timeout=120, check=True,
    )  # fmt: skip
    pid, _, result = run.stdout.strip().partition(" ")
    assert result == "{'fine': True}"
    assert int(pid) != os.getpid()
    assert fake.audited == call_entries("get_status", "ok", pid=int(pid))


def test_a_connection_with_no_credentials_is_refused_and_recorded(fake, monkeypatch):
    monkeypatch.setattr(service_mod, "peer_credentials", lambda conn: None)
    client = serve(fake)
    with pytest.raises(ApiError) as caught:
        client.get_status()
    assert caught.value.word == "refused"
    assert fake.called == []
    assert fake.audited == [
        ("api_refused", "-", {"uid": None, "pid": None, "reason": "no credentials"})
    ]


def test_a_uid_the_policy_does_not_list_is_refused_with_its_request_unread(
    fake, store, monkeypatch
):
    write_policy(store, allow("read", "write", "agents"))
    monkeypatch.setattr(service_mod, "peer_credentials", lambda conn: (77, 4242))
    serve(fake)
    with connect(store) as sock:
        # Nothing is sent: the refusal does not wait for a request.
        assert reply_of(sock) == {"ok": False, "error": "refused"}
    assert fake.called == []
    assert fake.audited == [
        ("api_refused", "-", {"uid": 4242, "pid": 77, "reason": "uid not allowed"})
    ]


def test_the_kernels_own_uid_is_refused_when_the_policy_does_not_list_it(fake, store):
    write_policy(store, allow("read", "write", uid=os.geteuid() + 1))
    client = serve(fake)
    with pytest.raises(ApiError) as caught:
        client.get_status()
    assert caught.value.word == "refused"
    assert fake.audited[0][2]["reason"] == "uid not allowed"


def test_a_policy_with_no_clients_refuses_everyone(fake, store):
    write_policy(store, {"version": 1, "clients": []})
    client = serve(fake)
    with pytest.raises(ApiError) as caught:
        client.get_status()
    assert caught.value.word == "refused"


@pytest.mark.parametrize(
    ("groups", "allowed"),
    [
        (["read"], {"get_status"}),
        (["write"], {"store_data"}),
        (["agents"], {"register_agent"}),
        ([], set()),
        (["read", "write", "agents"], {"get_status", "store_data", "register_agent"}),
    ],
)
def test_a_listed_uid_may_call_only_the_methods_of_its_groups(
    fake, store, monkeypatch, groups, allowed
):
    write_policy(store, allow(*groups, uid=4242))
    monkeypatch.setattr(service_mod, "peer_credentials", lambda conn: (77, 4242))
    client = serve(fake)
    calls = {
        "get_status": {},
        "store_data": {"key": "k", "value": 1},
        "register_agent": {"name": "A", "agent_type": "t"},
    }
    done = set()
    for method, args in calls.items():
        try:
            client.call(method, **args)
            done.add(method)
        except ApiError as exc:
            assert exc.word == "refused"
    assert done == allowed
    assert {c if isinstance(c, str) else c[0] for c in fake.called} == allowed
    refused = [(a, m, d["reason"]) for a, m, d in fake.audited if a == "api_refused"]
    assert sorted(refused) == sorted(
        ("api_refused", method, "group not held") for method in set(calls) - allowed
    )


def kernel_of_another_user(policy: dict):
    """A kernel with its service, running as `nobody` in a process of its
    own. Gives its data directory, then stops it when sent back to."""
    base = Path(tempfile.mkdtemp(prefix="ngari-api-"))
    # A copy of the kernel's code that nobody can read: the checkout may sit
    # below a home directory that no other user enters.
    shutil.copytree(ROOT / "core", base / "tree" / "core",
                    ignore=shutil.ignore_patterns("__pycache__"))  # fmt: skip
    os.chown(base, NOBODY, NOBODY)
    code = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "from core.kernel import NSBOSKernel\n"
        "from core.kernel.api_service import ApiService\n"
        "data = Path(sys.argv[1])\n"
        "kernel = NSBOSKernel(str(data))\n"
        "policy = data / 'sovereign' / 'api_policy.json'\n"
        "policy.write_text(sys.argv[2])\n"
        "policy.chmod(0o600)\n"
        "ApiService(kernel).start()\n"
        "print(os.geteuid(), flush=True)\n"
        "sys.stdin.read()\n"
        "kernel.stop()\n"
        "entries = [[e['action'], e['resource'], e['details']]\n"
        "           for e in kernel.data_plane.get_audit_log(10**6)\n"
        "           if e['action'].startswith('api_')]\n"
        "print(json.dumps(entries), flush=True)\n"
    )
    env = {**os.environ, "HOME": str(base), "NGARI_ALLOW_UNSPONSORED_AGENTS": "1"}
    env.pop("NGARI_DATA_DIR", None)
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(base / "data"), json.dumps(policy)],
        cwd=base / "tree", env=env, user=NOBODY, group=NOBODY, extra_groups=[],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    try:
        assert proc.stdout.readline().strip() == str(NOBODY)
        yield base / "data"
        out, _ = proc.communicate("", timeout=60)
        yield json.loads(out)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        subprocess.run(["rm", "-rf", str(base)], check=False)


@as_root
def test_a_process_of_a_uid_that_is_not_listed_is_refused_by_a_real_kernel():
    running = kernel_of_another_user(allow("read", "write", "agents", uid=NOBODY))
    client = ApiClient(socket_path(next(running)), timeout=20)
    with pytest.raises(ApiError) as caught:
        client.get_status()
    assert caught.value.word == "refused"
    with pytest.raises(ApiError):
        client.store_data("k", "v")
    refusal = {"uid": 0, "pid": os.getpid(), "reason": "uid not allowed"}
    assert next(running) == [["api_refused", "-", refusal]] * 2


@as_root
def test_a_process_of_a_listed_uid_is_held_to_its_groups_by_a_real_kernel():
    running = kernel_of_another_user(allow("read", uid=0))
    client = ApiClient(socket_path(next(running)), timeout=20)
    assert client.get_status()["kernel"]["status"] == "stopped"
    assert client.read_data("absent") is None
    with pytest.raises(ApiError) as caught:
        client.store_data("k", "v")
    assert caught.value.word == "refused"
    who = {"uid": 0, "pid": os.getpid()}
    assert next(running) == [
        ["api_call", "get_status", {**who, "outcome": "started"}],
        ["api_call", "get_status", {**who, "outcome": "ok"}],
        ["api_call", "read_data", {**who, "outcome": "started"}],
        ["api_call", "read_data", {**who, "outcome": "ok"}],
        ["api_refused", "store_data", {**who, "reason": "group not held"}],
    ]


# -- the wire --------------------------------------------------------------------------


def request(method="get_status", **args) -> bytes:
    return json.dumps({"method": method, "args": args}).encode()


BAD_REQUEST = {"ok": False, "error": "bad request"}


def refusal(reason, method="-"):
    who = {"uid": os.geteuid(), "pid": os.getpid()}
    return ("api_refused", method, {**who, "reason": reason})


def test_a_request_and_its_reply_are_a_length_and_json(fake, store):
    serve(fake)
    assert exchange(store, frame(request())) == {"ok": True, "result": {"fine": True}}
    # The reply does not wait for the peer to close its side.
    assert exchange(store, frame(request()), shut=False)["ok"] is True


def test_a_length_over_the_limit_is_refused_with_the_body_unread(fake, store):
    serve(fake)
    header = struct.pack(">I", MAX_MESSAGE_BYTES + 1)
    assert exchange(store, header, shut=False) == BAD_REQUEST
    assert exchange(store, struct.pack(">I", 2**32 - 1), shut=False) == BAD_REQUEST
    assert fake.audited == [refusal("too large")] * 2
    assert fake.called == []


def test_a_request_of_exactly_the_limit_is_served(fake, store):
    serve(fake)
    body = request()
    body += b" " * (MAX_MESSAGE_BYTES - len(body))
    assert exchange(store, frame(body)) == {"ok": True, "result": {"fine": True}}


@pytest.mark.parametrize(
    "sent",
    [
        b"",
        b"\x00",
        b"\x00\x00\x00",
        frame(request())[:-1],
        struct.pack(">I", 50) + b"{",
    ],
)
def test_a_request_cut_short_is_refused(fake, store, sent):
    serve(fake)
    assert exchange(store, sent) == BAD_REQUEST
    assert fake.audited == [refusal("incomplete")]
    assert fake.called == []


@pytest.mark.parametrize("sent", [b"", b"\x00\x00", frame(request())[:-1]])
def test_a_request_that_stalls_is_refused_at_the_time_limit(
    fake, store, monkeypatch, sent
):
    monkeypatch.setattr(service_mod, "CONNECTION_SECONDS", 0.3)
    serve(fake)
    began = time.monotonic()
    assert exchange(store, sent, shut=False) == BAD_REQUEST
    assert 0.25 <= time.monotonic() - began < 5
    assert fake.audited == [refusal("incomplete")]
    # The next peer is served.
    assert exchange(store, frame(request()))["ok"] is True


def test_bytes_sent_one_at_a_time_do_not_extend_the_time_limit(
    fake, store, monkeypatch
):
    monkeypatch.setattr(service_mod, "CONNECTION_SECONDS", 0.5)
    serve(fake)
    sent = frame(request() + b" " * 200)
    began = time.monotonic()
    with connect(store) as sock:
        try:
            for byte in sent:
                sock.sendall(bytes([byte]))
                time.sleep(0.02)
        except OSError:
            pass  # the service has closed its side
        assert time.monotonic() - began < 4
        assert reply_of(sock) == BAD_REQUEST
    assert fake.audited == [refusal("incomplete")]
    assert fake.called == []


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"{",
        b"\xff\xfe\xfd",
        b"null",
        b"[]",
        b'"get_status"',
        pytest.param(b"[" * 100000, id="nested too deep"),
        b"{}",
        b'{"method": "get_status"}',
        b'{"args": {}}',
        b'{"method": "get_status", "args": {}, "extra": 1}',
        b'{"method": "get_status", "args": []}',
        b'{"method": "get_status", "args": null}',
        b'{"method": ["get_status"], "args": {}}',
        b'{"method": null, "args": {}}',
        b'{"method": 1, "args": {}}',
        pytest.param(
            b'{"method": "store_data", "method": "get_status", "args": {}}',
            id="method twice",
        ),
        pytest.param(
            b'{"method": "get_status", "args": {}, "args": {}}', id="args twice"
        ),
        pytest.param(
            b'{"method": "store_data", "args": {"key": "a", "key": "b", "value": 1}}',
            id="argument twice",
        ),
        pytest.param(
            b'{"method": "store_data", "args": {"key": "a", "value": {"x": 1, "x": 2}}}',
            id="key twice in a value",
        ),
        *[
            pytest.param(
                b'{"method": "store_data", "args": {"key": "a", "value": %s}}' % value,
                id=value.decode(),
            )
            for value in (
                b"NaN",
                b"Infinity",
                b"-Infinity",
                b"1e999",
                b"-1e999",
                b"1E400",
                b'{"deep": [1, {"x": NaN}]}',
                b"[0, Infinity]",
                b'{"n": 1e999}',
            )
        ],
    ],
)
def test_a_body_that_is_not_a_request_is_refused(fake, store, body):
    serve(fake)
    assert exchange(store, frame(body)) == BAD_REQUEST
    assert fake.audited == [refusal("malformed")]
    assert fake.called == []
    assert exchange(store, frame(request()))["ok"] is True


def test_a_finite_number_is_taken_as_json_has_it(fake, store):
    client = serve(fake)
    for value in (1.5, -0.0, 1e308, -1e-300, 10**30, [2.5, {"x": 1e10}]):
        client.store_data("k", value)
    assert [c[2] for c in fake.called] == [
        1.5, -0.0, 1e308, -1e-300, 10**30, [2.5, {"x": 1e10}]
    ]  # fmt: skip


def test_a_peer_that_does_not_take_its_reply_is_left(fake, store, monkeypatch, caplog):
    monkeypatch.setattr(service_mod, "CONNECTION_SECONDS", 0.3)
    fake.result = "x" * (MAX_MESSAGE_BYTES - 100)
    serve(fake)
    with connect(store) as idle:
        idle.sendall(frame(request()))
        time.sleep(0.1)
        fake.result = {"fine": True}
        began = time.monotonic()
        assert exchange(store, frame(request()))["ok"] is True
        assert time.monotonic() - began < 5
    assert outcomes(fake.audited) == ["ok", "ok"]
    ended(fake._api_service)
    # A reply that is not taken is no error of the service.
    assert [r.getMessage() for r in caplog.records if r.levelname == "ERROR"] == []


def test_a_peer_that_connects_and_leaves_is_recorded_and_the_service_goes_on(
    fake, store
):
    serve(fake)
    connect(store).close()
    assert exchange(store, frame(request()))["ok"] is True
    assert fake.audited[0] == refusal("incomplete")


# -- error words -----------------------------------------------------------------------


def test_every_refusal_answers_with_one_of_four_words():
    assert ERRORS == ("refused", "unknown method", "bad request", "failed")
    assert set(service_mod.REFUSALS.values()) <= set(ERRORS)
    assert service_mod.REFUSALS == {
        "no credentials": "refused",
        "uid not allowed": "refused",
        "group not held": "refused",
        "unknown method": "unknown method",
        "too large": "bad request",
        "incomplete": "bad request",
        "malformed": "bad request",
    }


@pytest.mark.parametrize(
    "error",
    [ValueError("marker-in-the-error"), KeyError("marker-in-the-error"),
     OSError(28, "full", "/marker-in-the-error"), RuntimeError("marker-in-the-error"),
     LookupError("marker-in-the-error"),
     # Denied by the operating system, not refused by the kernel.
     OSError(13, "denied", "/marker-in-the-error"), PermissionError(1, "not permitted")],
)  # fmt: skip
def test_an_error_of_a_call_is_answered_with_failed_and_nothing_else(
    fake, store, error
):
    fake.result = error
    serve(fake)
    assert exchange(store, frame(request())) == {"ok": False, "error": "failed"}
    assert fake.audited == call_entries("get_status", "failed")
    fake.result = {"fine": True}
    assert exchange(store, frame(request()))["ok"] is True


def test_a_call_the_kernel_refuses_is_answered_with_refused(fake, store):
    fake.result = PermissionError("marker-in-the-error")
    serve(fake)
    assert exchange(store, frame(request())) == {"ok": False, "error": "refused"}
    assert fake.audited == call_entries("get_status", "refused")


def test_nothing_of_the_request_is_sent_back(fake, store):
    serve(fake)
    replies = [
        exchange(store, frame(request("marker_method"))),
        exchange(store, frame(request("get_status", marker_argument=1))),
        exchange(store, frame(b'{"marker": 1}')),
        exchange(store, frame(request("store_data", key="marker-key"))),
    ]
    assert replies == [
        {"ok": False, "error": "unknown method"},
        BAD_REQUEST,
        BAD_REQUEST,
        BAD_REQUEST,
    ]
    assert "marker" not in json.dumps(fake.audited)


# -- the methods -----------------------------------------------------------------------


def test_the_methods_and_their_groups_are_the_documented_ones():
    assert service_mod.GROUPS == ("read", "write", "agents", "gateway", "console")
    assert service_mod.METHODS == {
        "get_status": "read",
        "read_data": "read",
        "read_events": "read",
        "store_data": "write",
        "delete_data": "write",
        "publish_event": "write",
        "create_task": "write",
        "permit_tool": "write",
        "register_agent": "agents",
    }
    assert service_mod.DEFAULT_GROUPS == {"read", "write"}


def test_every_method_offered_is_a_public_method_of_the_kernel_with_a_policy():
    for name in service_mod.METHODS:
        assert inspect.isfunction(getattr(NSBOSKernel, name)), name
        assert name in KERNEL_POLICY
    never = set(KERNEL_POLICY) - set(service_mod.METHODS)
    assert never == {"start", "tick", "stop", "inference_manager", "subscribe_event"}


@pytest.mark.parametrize(
    "name",
    ["", "stop", "start", "tick", "subscribe_event", "inference_manager", "_audit",
     "_permit", "_call_lock", "__init__", "__class__", "__dict__", "__getattribute__",
     "data_plane", "data_plane.delete", "audited", "called", "running", "GET_STATUS",
     "get_status ", " get_status", "get_status\x00", "keys", "sign", "roles"],
)  # fmt: skip
def test_a_name_that_is_not_in_the_table_is_refused(fake, store, name):
    serve(fake)
    assert exchange(store, frame(request(name))) == {
        "ok": False,
        "error": "unknown method",
    }
    assert fake.called == []
    assert fake.audited == [refusal("unknown method")]


@pytest.mark.parametrize(
    "args",
    [
        {"key": "k"},
        {"value": 1},
        {},
        {"key": "k", "value": 1, "other": 2},
        {"key": "k", "value": 1, "self": 2},
        {"key": "k", "value": 1, "by": None, "": 0},
    ],
)
def test_arguments_are_the_named_parameters_of_the_method_and_no_others(
    fake, store, args
):
    serve(fake)
    assert exchange(store, frame(request("store_data", **args))) == BAD_REQUEST
    assert fake.called == []
    assert fake.audited == [refusal("malformed", "store_data")]


def test_the_arguments_reach_the_method_by_name(fake, store):
    write_policy(store, allow("read", "write", "agents"))
    client = serve(fake)
    assert client.store_data("k", {"v": [1, 2]}, by="agent-7") is None
    assert client.register_agent("A", "t", "d") == "id-1"
    assert fake.called == [
        ("store_data", "k", {"v": [1, 2]}, "agent-7"),
        ("register_agent", "A", "t", "d"),
    ]


def test_the_client_passes_every_argument_of_every_method(fake, store):
    write_policy(store, allow("read", "write", "agents"))
    client = serve(fake)
    client.read_data("k", by="a1")
    client.read_events("t", 7, by="a2")
    client.read_events("t")
    client.store_data("k", [1], by="a3")
    client.delete_data("k", by="a4")
    client.publish_event("t", {"m": 1}, by="a5")
    client.create_task("id", "act", {"p": 1}, 2, by="a6")
    client.create_task("id", "act", {})
    client.permit_tool("tool", by="a7")
    client.register_agent("N", "T", "D")
    client.register_agent("N", "T")
    assert fake.called == [
        ("read_data", "k", "a1"),
        ("read_events", "t", 7, "a2"),
        ("read_events", "t", 10, None),
        ("store_data", "k", [1], "a3"),
        ("delete_data", "k", "a4"),
        ("publish_event", "t", {"m": 1}, "a5"),
        ("create_task", "id", "act", {"p": 1}, 2, "a6"),
        ("create_task", "id", "act", {}, 1, None),
        ("permit_tool", "tool", "a7"),
        ("register_agent", "N", "T", "D"),
        ("register_agent", "N", "T", ""),
    ]


@pytest.mark.parametrize(
    "result",
    [object(), {1, 2}, float("nan"), float("inf"), b"bytes", {"k": object()},
     lambda: threading.Lock()],
)  # fmt: skip
def test_a_result_json_cannot_hold_is_answered_with_failed(fake, store, result):
    fake.result = result
    serve(fake)
    assert exchange(store, frame(request())) == {"ok": False, "error": "failed"}
    assert fake.audited == call_entries("get_status", "result withheld")
    assert fake.called == ["get_status"]


def test_a_result_over_the_size_limit_is_answered_with_failed(fake, store):
    serve(fake)
    envelope = len(json.dumps({"ok": True, "result": ""}))
    fake.result = "x" * (MAX_MESSAGE_BYTES - envelope)
    reply = exchange(store, frame(request()))
    assert reply["ok"] is True and len(reply["result"]) == MAX_MESSAGE_BYTES - envelope
    fake.result = "x" * (MAX_MESSAGE_BYTES - envelope + 1)
    assert exchange(store, frame(request())) == {"ok": False, "error": "failed"}
    assert outcomes(fake.audited) == ["ok", "result withheld"]


def test_the_client_has_each_method_with_the_kernels_parameters():
    for name in service_mod.METHODS:
        ours, theirs = (
            [
                (p.name, p.kind, getattr(p.default, "value", p.default))
                for p in inspect.signature(getattr(cls, name)).parameters.values()
            ]
            for cls in (ApiClient, NSBOSKernel)
        )
        assert ours == theirs, name
    public = {n for n, _ in inspect.getmembers(ApiClient, inspect.isfunction)
              if not n.startswith("_")}  # fmt: skip
    assert public == {*service_mod.METHODS, "call"}


# -- against a real kernel -------------------------------------------------------------


def test_each_method_does_what_the_library_call_does(kernel, tmp_path):
    write_policy(tmp_path / "sovereign", allow("read", "write", "agents"))
    kernel.start()
    client = serve(kernel)
    agent_id = client.register_agent("Worker", "execution", "runs things")
    assert kernel.agent_runtime.registry.get_agent(agent_id).config.name == "Worker"
    assert client.store_data("orders-1", {"total": 5}) is None
    assert kernel.read_data("orders-1") == {"total": 5}
    assert client.read_data("orders-1") == {"total": 5}
    assert client.delete_data("orders-1") is True
    assert client.delete_data("orders-1") is False
    assert client.read_data("orders-1") is None
    assert client.publish_event("orders", {"n": 1}) is None
    assert [m["message"] for m in client.read_events("orders", 5)] == [{"n": 1}]
    assert client.read_events("orders") == kernel.read_events("orders")
    task_id = client.create_task(agent_id, "ship", {"order": 1}, 3)
    task = kernel.agent_runtime.scheduler.tasks[task_id]
    assert (task.action, task.payload, task.priority.name) == (
        "ship", {"order": 1}, "CRITICAL",
    )  # fmt: skip
    from core.kernel import TaskPriority

    high = client.create_task(agent_id, "ship", {}, TaskPriority.HIGH, by=agent_id)
    assert kernel.agent_runtime.scheduler.tasks[high].priority.name == "HIGH"
    low = client.create_task(agent_id, "ship", {})
    assert kernel.agent_runtime.scheduler.tasks[low].priority.name == "NORMAL"
    assert client.permit_tool("search") is None
    status = client.get_status()
    assert status["kernel"]["status"] == "running"
    assert status["kernel"]["audited_actions"]["api_call"] >= 10
    assert status == json.loads(json.dumps(status))


def test_an_agent_named_with_by_is_recorded_as_for_a_library_call(kernel):
    write_policy(kernel.data_plane.data_dir, allow("read", "write", "agents"))
    client = serve(kernel)
    agent_id = client.register_agent("Worker", "execution")
    client.store_data("orders-1", 1, by=agent_id)
    kernel.store_data("orders-2", 1, by=agent_id)
    stores = [e for e in kernel.data_plane.get_audit_log(100)
              if e["action"] == "store_encrypted"][-2:]  # fmt: skip
    assert [e["actor"] for e in stores] == ["agent:Worker", "agent:Worker"]
    assert stores[0]["details"] == stores[1]["details"]
    with pytest.raises(ApiError) as caught:
        client.store_data("orders-3", 1, by="no-such-agent")
    assert caught.value.word == "failed"
    assert kernel.read_data("orders-3") is None


@pytest.mark.sponsorship
def test_the_kernels_manifest_checks_hold_for_a_call_over_the_socket(kernel):
    from core.kernel import PermissionDeniedError

    client = serve(kernel)
    with pytest.raises(PermissionDeniedError):
        kernel.store_data("orders-1", 1)
    with pytest.raises(ApiError) as caught:
        client.store_data("orders-2", 1)
    assert caught.value.word == "refused"
    denied = [e for e in kernel.data_plane.get_audit_log(100)
              if e["action"] == "agent_denied"]  # fmt: skip
    assert [e["details"]["target"] for e in denied] == ["orders-1", "orders-2"]
    assert denied[0]["details"]["reason"] == denied[1]["details"]["reason"]
    assert api_entries(kernel) == call_entries("store_data", "refused")


# -- the audit log ---------------------------------------------------------------------


def test_a_call_is_two_entries_and_a_refusal_one_with_the_same_fields(kernel):
    client = serve(kernel)
    client.store_data("k", 1)
    with pytest.raises(ApiError):
        client.register_agent("A", "t")
    who = {"uid": os.geteuid(), "pid": os.getpid()}
    assert api_entries(kernel) == [
        *call_entries("store_data", "ok"),
        ("api_refused", "register_agent", {**who, "reason": "group not held"}),
    ]
    written = [e for e in kernel.data_plane.get_audit_log(100)
               if e["action"].startswith("api_")]  # fmt: skip
    assert {e["actor"] for e in written} == {"kernel"}
    assert kernel.audited_actions["api_call"] == 2
    assert kernel.audited_actions["api_refused"] == 1


def test_a_call_is_recorded_before_and_after_the_entries_it_writes(kernel):
    client = serve(kernel)
    client.store_data("k", 1)
    entries = kernel.data_plane.get_audit_log(100)[-3:]
    assert [(e["action"], e["details"].get("outcome")) for e in entries] == [
        ("api_call", "started"),
        ("store_encrypted", None),
        ("api_call", "ok"),
    ]


def test_no_argument_and_no_result_reaches_an_api_entry(kernel):
    write_policy(kernel.data_plane.data_dir, allow("read", "write"))
    client = serve(kernel)
    client.store_data("marker-key", {"marker-field": "marker-value"})
    assert client.read_data("marker-key") == {"marker-field": "marker-value"}
    client.publish_event("marker-topic", {"marker-field": "marker-value"})
    client.read_events("marker-topic")
    client.delete_data("marker-key")
    for method, args in [
        ("marker_method", {}),
        ("store_data", {"key": "marker-key", "marker_argument": 1}),
        ("register_agent", {"name": "marker-name", "agent_type": "marker-type"}),
        ("store_data", {"key": "marker-key", "value": 1, "by": "marker-agent"}),
    ]:
        with pytest.raises(ApiError):
            client.call(method, **args)
    store = kernel.data_plane.data_dir
    assert exchange(store, frame(b'{"marker": ')) == BAD_REQUEST
    entries = api_entries(kernel)
    # Six calls of two entries each (the one named by an unknown agent
    # fails in the kernel), and four refusals of one.
    assert len(entries) == 16
    assert "marker" not in json.dumps(entries)
    for _action, _method, details in entries:
        assert set(details) in ({"uid", "pid", "outcome"}, {"uid", "pid", "reason"})
    # What was stored, published and returned is in no entry of the log at all.
    log = kernel.data_plane.audit_log.read_text()
    assert "marker-value" not in log and "marker-field" not in log
    assert "marker_method" not in log and "marker_argument" not in log


def test_a_call_whose_entry_is_not_written_is_not_made_and_answered_with_failed(
    fake, store, caplog
):
    serve(fake)
    fake.audit_fails = True
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        assert exchange(store, frame(request())) == {"ok": False, "error": "failed"}
        assert fake.called == []
        assert exchange(store, frame(request("nope"))) == {
            "ok": False,
            "error": "unknown method",
        }
    assert [r.getMessage() for r in caplog.records] == [
        "API service: an audit entry is not written"
    ] * 2
    assert "secret" not in caplog.text
    fake.audit_fails = False
    assert exchange(store, frame(request()))["ok"] is True
    assert fake.called == ["get_status"]


def test_the_started_entry_is_written_before_the_method_runs(fake, store):
    seen = []
    fake.result = lambda: seen.append(list(fake.audited)) or {"fine": True}
    serve(fake).get_status()
    assert seen == [call_entries("get_status", "ok")[:1]]
    assert fake.audited == call_entries("get_status", "ok")


def test_a_call_whose_outcome_entry_is_not_written_is_answered_with_failed(
    fake, store, caplog
):
    audit = fake._audit

    def only_the_first(action, resource, details):
        if details.get("outcome") != "started":
            raise OSError("no space left: /secret/path")
        audit(action, resource, details)

    fake._audit = only_the_first
    serve(fake)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        assert exchange(store, frame(request())) == {"ok": False, "error": "failed"}
    # The call was made, and the entry written before it says so.
    assert fake.called == ["get_status"]
    assert fake.audited == call_entries("get_status", "ok")[:1]
    assert "secret" not in caplog.text


# -- one call at a time, and never the kernel's end ------------------------------------


def test_a_call_waits_for_the_kernels_call_lock(fake, store):
    client = serve(fake)
    done = threading.Event()
    with fake._call_lock:
        thread = threading.Thread(
            target=lambda: (client.get_status(), done.set()), daemon=True
        )
        thread.start()
        assert not done.wait(0.5)
        assert fake.called == []
    assert done.wait(10)
    assert fake.called == ["get_status"]


def test_a_refusal_is_recorded_under_the_kernels_call_lock(fake, store):
    client = serve(fake)
    done = threading.Event()

    def refused():
        with pytest.raises(ApiError):
            client.call("nope")
        done.set()

    with fake._call_lock:
        threading.Thread(target=refused, daemon=True).start()
        assert not done.wait(0.5)
        assert fake.audited == []
    assert done.wait(10)
    assert len(fake.audited) == 1


def test_the_call_lock_is_held_while_the_method_runs_and_its_entry_is_written(fake):
    held = []
    fake.result = lambda: held.append(fake._call_lock.locked()) or {"fine": True}
    audit = fake._audit
    fake._audit = lambda *args: (held.append(fake._call_lock.locked()), audit(*args))
    serve(fake).get_status()
    assert held == [True, True, True]
    assert not fake._call_lock.locked()


def test_a_tick_waits_for_the_call_lock(kernel):
    done = threading.Event()
    with kernel._call_lock:
        thread = threading.Thread(target=lambda: (kernel.tick(), done.set()))
        thread.start()
        assert not done.wait(0.5)
    assert done.wait(10)
    thread.join()
    assert not kernel._call_lock.locked()


def test_calls_from_many_clients_are_each_served_and_recorded(fake, store):
    client = serve(fake)
    results = []

    def many():
        for _ in range(5):
            results.append(client.get_status())

    threads = [threading.Thread(target=many) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert results == [{"fine": True}] * 20
    assert len(fake.audited) == 40
    assert outcomes(fake.audited) == ["ok"] * 20


def test_the_service_runs_on_a_daemon_thread_that_stop_ends(kernel, tmp_path):
    client = serve(kernel)
    service = kernel._api_service
    thread = service._thread
    assert thread.daemon and thread.is_alive()
    assert client.get_status()["kernel"]["status"] == "stopped"
    kernel.stop()  # the kernel was never started: its service still ends
    assert not thread.is_alive()
    assert kernel._api_service is None
    assert os.listdir(tmp_path / "sovereign" / "run") == []
    with pytest.raises(OSError):
        client.get_status()
    service.stop()  # a second stop does nothing
    kernel.stop()


def test_a_running_kernel_ends_its_service_and_then_records_the_stop(kernel):
    kernel.start()
    client = serve(kernel)
    client.get_status()
    thread = kernel._api_service._thread
    kernel.stop()
    assert not thread.is_alive()
    actions = [e["action"] for e in kernel.data_plane.get_audit_log(100)]
    assert actions.index("api_call") < actions.index("kernel_stopped")
    assert not socket_path(kernel.data_dir).exists()


def holding(lock, seconds: float, order: list) -> threading.Thread:
    """A thread that holds lock for seconds, as a call or a tick does."""
    taken = threading.Event()

    def hold():
        with lock:
            taken.set()
            time.sleep(seconds)
            order.append("call done")

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert taken.wait(10)
    return thread


def test_a_kernel_stops_once_the_call_lock_is_free(kernel):
    kernel.start()
    order = []
    thread = holding(kernel._call_lock, 0.5, order)
    kernel.stop()
    order.append("stopped")
    thread.join(10)
    assert order == ["call done", "stopped"]
    assert not kernel.running and not kernel._call_lock.locked()


def test_a_stop_that_cannot_take_the_call_lock_says_so_and_goes_on(
    kernel, monkeypatch, caplog
):
    monkeypatch.setattr(kernel, "CALL_LOCK_SECONDS", 0.3)
    kernel.start()
    order = []
    thread = holding(kernel._call_lock, 3, order)
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        began = time.monotonic()
        kernel.stop()
        assert time.monotonic() - began < 2.5
    # The stop is done and leaves the lock to the thread that holds it.
    assert order == [] and kernel._call_lock.locked()
    assert not kernel.running
    assert [r.getMessage() for r in caplog.records if r.levelname == "WARNING"] == [
        "Kernel stop: a call still holds the call lock"
    ]
    assert "kernel_stopped" in [
        e["action"] for e in kernel.data_plane.get_audit_log(10)
    ]

    thread.join(10)
    assert order == ["call done"] and not kernel._call_lock.locked()


def test_the_kernel_waits_for_the_call_lock_as_long_as_its_service_waits():
    assert NSBOSKernel.CALL_LOCK_SECONDS == STOP_SECONDS == 30


def test_a_service_that_was_bound_and_never_started_is_removed_at_stop(fake, store):

    service = ApiService(fake)
    assert (store / "run" / "api.sock").exists()
    service.stop()
    assert os.listdir(store / "run") == []


def test_a_new_service_starts_once_the_last_one_has_stopped(fake, store):
    serve(fake)
    fake._api_service.stop()
    assert serve(fake).get_status() == {"fine": True}


def test_stop_waits_for_the_call_that_is_running(fake, store):
    finished = []
    fake.result = lambda: time.sleep(0.4) or finished.append(1) or {"fine": True}
    client = serve(fake)
    replies = []
    caller = threading.Thread(target=lambda: replies.append(client.get_status()))
    caller.start()
    while fake.called == []:
        time.sleep(0.01)
    fake._api_service.stop()
    assert finished == [1]
    assert not fake._api_service._thread.is_alive()
    caller.join(10)
    assert replies == [{"fine": True}]


def test_stop_does_not_wait_for_ever_on_a_call_that_is_running(
    fake, store, monkeypatch, caplog
):
    monkeypatch.setattr(service_mod, "STOP_SECONDS", 0.3)
    release = threading.Event()
    fake.result = lambda: release.wait(30) and {"fine": True}
    client = serve(fake)
    service = fake._api_service
    caller = threading.Thread(target=lambda: client.get_status(), daemon=True)
    caller.start()
    while fake.called == []:
        time.sleep(0.01)
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        began = time.monotonic()
        service.stop()
        assert time.monotonic() - began < 5
    assert "API service: a call is still running at stop" in caplog.text
    assert os.listdir(store / "run") == []
    release.set()
    caller.join(10)
    service._thread.join(10)
    assert not service._thread.is_alive()


def test_a_stop_with_no_call_running_says_so_and_nothing_more(fake, caplog):
    serve(fake)
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        fake._api_service.stop()
    assert [r.getMessage() for r in caplog.records] == ["API service: off"]


def test_starting_says_how_many_uids_the_policy_lists_and_no_path(fake, caplog):
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        serve(fake)
    assert [r.getMessage() for r in caplog.records] == [
        "API service: on, 1 uid(s) in its policy"
    ]


@pytest.mark.parametrize("error", [SystemExit(3), KeyboardInterrupt(), MemoryError()])
def test_an_error_no_call_should_raise_is_answered_and_recorded_as_any_other(
    fake, store, error
):
    fake.result = error
    client = serve(fake)
    with pytest.raises(ApiError) as caught:
        client.get_status()
    assert caught.value.word == "failed"
    assert fake.audited == call_entries("get_status", "failed")
    assert not fake._call_lock.locked()
    fake.result = {"fine": True}
    assert client.get_status() == {"fine": True}


@pytest.mark.parametrize("error", [RuntimeError("marker"), SystemExit(3)])
def test_an_error_in_the_service_itself_ends_that_connection_only(
    fake, store, caplog, monkeypatch, error
):
    client = serve(fake)
    service = fake._api_service
    handle = service._handle

    def broken(conn):
        monkeypatch.setattr(service, "_handle", handle)
        raise error

    monkeypatch.setattr(service, "_handle", broken)
    with (
        caplog.at_level(logging.ERROR, logger="ns_bos_kernel"),
        pytest.raises(ApiError) as caught,
    ):
        client.get_status()
    assert caught.value.word == "bad reply"
    deadline = time.monotonic() + 10
    while not caplog.records and time.monotonic() < deadline:
        time.sleep(0.01)  # logged once the connection is closed
    assert [r.getMessage() for r in caplog.records] == [
        "API service: a connection ended with an error"
    ]
    assert client.get_status() == {"fine": True}
    assert service._thread.is_alive()


def test_an_accept_that_fails_is_tried_again_and_said_once(
    fake, store, monkeypatch, caplog
):
    monkeypatch.setattr(service_mod, "ACCEPT_RETRY_SECONDS", 0.01)
    service = ApiService(fake)
    real, failures = service._listener, []
    # Five accepts fail, one serves, five fail, and then each serves.
    plan = ([False] * 5 + [True]) * 2

    class Failing:
        def accept(self):
            if plan and not plan.pop(0):
                failures.append(time.monotonic())
                raise OSError(24, "too many open files")
            return real.accept()

        def __getattr__(self, name):
            return getattr(real, name)

    service._listener = Failing()
    client = ApiClient(store / "run" / "api.sock", timeout=20)
    with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
        service.start()
        assert client.get_status() == {"fine": True}
        assert client.get_status() == {"fine": True}
    # It waits between tries.
    assert len(failures) == 10
    assert failures[4] - failures[0] >= 4 * 0.01
    # One line as each run of failures begins and one as it ends, with no
    # error text.
    said = [(r.levelname, r.getMessage()) for r in caplog.records]
    said.remove(("INFO", "API service: on, 1 uid(s) in its policy"))
    assert (
        said
        == [
            ("WARNING", "API service: a connection cannot be accepted"),
            ("INFO", "API service: connections are accepted again"),
        ]
        * 2
    )
    assert "too many" not in caplog.text


# -- the client ------------------------------------------------------------------------


def answering(store, reply: bytes, read_first=True):
    """A socket where the service's would be, answering every connection
    with the same bytes, once it has sent something unless read_first is
    False."""
    run = store / "run"
    run.mkdir(mode=0o700)
    fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(f"/proc/self/fd/{fd}/api.sock")
    os.close(fd)
    listener.listen()

    def answer():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                if read_first:
                    conn.recv(65536)
                conn.sendall(reply)

    threading.Thread(target=answer, daemon=True).start()
    return listener


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"\x00\x00",
        frame(b"{")[:-1],
        frame(b"{"),
        frame(b"[]"),
        frame(b"null"),
        frame(b"{}"),
        frame(b'{"ok": true}'),
        frame(b'{"ok": 1, "result": 2}'),
        frame(b'{"ok": false}'),
        frame(b'{"ok": false, "error": "marker from the peer"}'),
        frame(b'{"ok": false, "error": ["failed"]}'),
        frame(b'{"ok": 0, "error": "failed"}'),
        struct.pack(">I", MAX_MESSAGE_BYTES + 1) + b"{}",
    ],
)
def test_the_client_takes_only_a_reply_the_service_sends(store, reply):
    listener = answering(store, reply)
    try:
        with pytest.raises(ApiError) as caught:
            ApiClient(store / "run" / "api.sock", timeout=5).get_status()
        assert caught.value.word == "bad reply"
        assert str(caught.value) == "bad reply"
    finally:
        listener.close()


@pytest.mark.parametrize("word", ERRORS)
def test_the_client_raises_the_services_word(store, word):
    listener = answering(
        store, frame(json.dumps({"ok": False, "error": word}).encode())
    )
    try:
        with pytest.raises(ApiError) as caught:
            ApiClient(store / "run" / "api.sock", timeout=5).get_status()
        assert caught.value.word == word
    finally:
        listener.close()


def test_the_client_reads_a_reply_that_comes_while_its_request_is_unsent(
    store, monkeypatch
):
    import core.kernel.api_client as client_mod

    def broken(sock, body, timeout):
        raise BrokenPipeError(32, "the peer has closed")

    monkeypatch.setattr(client_mod, "send_message", broken)
    refusal = json.dumps({"ok": False, "error": "refused"}).encode()
    listener = answering(store, frame(refusal), read_first=False)
    try:
        with pytest.raises(ApiError) as caught:
            ApiClient(store / "run" / "api.sock", timeout=5).get_status()
        assert caught.value.word == "refused"
    finally:
        listener.close()


class FakeSocket:
    """Gives out its chunks one recv at a time and notes what it is asked."""

    def __init__(self, *chunks):
        self.chunks = list(chunks)
        self.asked = []
        self.timeouts = []
        self.sent = []

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def recv(self, size):
        self.asked.append(size)
        chunk = self.chunks.pop(0)
        if isinstance(chunk, Exception):
            raise chunk
        assert len(chunk) <= size
        return chunk

    def sendall(self, data):
        self.sent.append((list(self.timeouts), data))


def test_a_message_is_read_in_pieces_and_never_past_its_end():
    import core.kernel.api_client as client_mod

    body = b'{"a": 1}'
    sock = FakeSocket(b"\x00\x00", b"\x00\x08", body[:3], body[3:])
    deadline = time.monotonic() + 30
    assert client_mod.receive_message(sock, deadline) == body
    assert sock.asked == [4, 2, 8, 5]
    assert all(0 < seconds <= 30 for seconds in sock.timeouts)
    assert len(sock.timeouts) == 4
    large = FakeSocket(struct.pack(">I", 200000), b"x" * 65536, b"")
    with pytest.raises(client_mod.WireError):
        client_mod.receive_message(large, deadline)
    assert large.asked == [4, 65536, 65536]


@pytest.mark.parametrize(
    ("chunks", "late", "reason"),
    [
        ([], True, "incomplete"),
        ([b""], False, "incomplete"),
        ([b"\x00\x00", b""], False, "incomplete"),
        ([OSError(104, "reset")], False, "incomplete"),
        ([TimeoutError("timed out")], False, "incomplete"),
        ([struct.pack(">I", MAX_MESSAGE_BYTES + 1)], False, "too large"),
        ([struct.pack(">I", 3), b"{}", b""], False, "incomplete"),
    ],
)
def test_a_message_that_does_not_arrive_whole_is_a_wire_error(chunks, late, reason):
    import core.kernel.api_client as client_mod

    sock = FakeSocket(*chunks)
    deadline = time.monotonic() + (-1 if late else 30)
    with pytest.raises(client_mod.WireError) as caught:
        client_mod.receive_message(sock, deadline)
    assert caught.value.reason == reason == str(caught.value)
    assert sock.chunks == []
    if late:
        # A deadline that has passed is not waited on at all.
        assert sock.asked == [] and sock.timeouts == []


def test_a_message_is_sent_as_its_length_and_its_bytes_under_a_time_limit():
    import core.kernel.api_client as client_mod

    sock = FakeSocket()
    client_mod.send_message(sock, b'{"a": 1}', 7.5)
    assert sock.sent == [([7.5], b"\x00\x00\x00\x08" + b'{"a": 1}')]


def test_the_client_returns_a_null_result(store):
    listener = answering(store, frame(b'{"ok": true, "result": null}'))
    try:
        assert ApiClient(store / "run" / "api.sock", timeout=5).get_status() is None
    finally:
        listener.close()


def test_the_client_gives_up_on_a_service_that_does_not_answer(store):
    listener = answering(store, b"\x00")
    listener.close()
    run = store / "run"
    (run / "api.sock").unlink()
    fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY)
    silent = socket.socket(socket.AF_UNIX)
    silent.bind(f"/proc/self/fd/{fd}/api.sock")
    os.close(fd)
    silent.listen()
    try:
        began = time.monotonic()
        with pytest.raises(ApiError) as caught:
            ApiClient(run / "api.sock", timeout=0.3).get_status()
        assert caught.value.word == "bad reply"
        assert 0.25 <= time.monotonic() - began < 5
    finally:
        silent.close()


def test_the_client_refuses_to_send_a_request_over_the_limit(fake, store):
    client = serve(fake)
    envelope = len(json.dumps({"method": "store_data", "args": {"key": "k", "value": "", "by": None}}))  # fmt: skip
    assert client.store_data("k", "x" * (MAX_MESSAGE_BYTES - envelope)) is None
    with pytest.raises(ValueError):
        client.store_data("k", "x" * (MAX_MESSAGE_BYTES - envelope + 1))
    assert len(fake.called) == 1


def test_the_client_raises_oserror_when_there_is_no_service(store, tmp_path):
    with pytest.raises(OSError):
        ApiClient(store / "run" / "api.sock").get_status()
    (store / "run").mkdir()
    with pytest.raises(OSError):
        ApiClient(store / "run" / "api.sock").get_status()
    assert socket_path(tmp_path) == tmp_path / "sovereign" / "run" / "api.sock"
    assert socket_path(str(tmp_path)) == socket_path(tmp_path)


def test_a_data_directory_with_a_long_path_is_served(tmp_path, monkeypatch):
    deep = tmp_path / ("d" * 120)
    monkeypatch.setenv("NGARI_DATA_DIR", str(deep))
    kernel = NSBOSKernel()
    try:
        assert len(str(socket_path(deep))) > 108
        ApiService(kernel).start()
        status = ApiClient(socket_path(deep)).get_status()
        assert status["kernel"]["status"] == "stopped"
    finally:
        kernel.stop()


# -- the pages -------------------------------------------------------------------------

PAGE = (ROOT / "docs" / "API_SERVICE.md").read_text()
FLAT = " ".join(PAGE.split())


def _table(heading: str, text: str = PAGE) -> dict[str, str]:
    """The first two columns of the table under a heading."""
    part = text.split(heading, 1)[1].split("\n## ", 1)[0]
    return dict(re.findall(r"^\| `([^`|]+)` \| ([^|]+) \|", part, re.MULTILINE))


def test_the_page_gives_the_methods_and_groups_the_code_has():
    documented = {
        method: group
        for group, methods in _table("## Methods").items()
        for method in re.findall(r"`([a-z_]+)`", methods)
    }
    assert documented == service_mod.METHODS
    assert "`subscribe_event` takes a callback and is not offered" in FLAT
    assert "`start`, `stop`, `tick` and `inference_manager` are not offered" in FLAT


def test_the_page_lists_every_reason_the_service_does_not_start():
    source = (ROOT / "core" / "kernel" / "api_service.py").read_text()
    raised = set(re.findall(r'ApiServiceError\(\s*"([^"]+)"\s*\)', source))
    assert len(raised) == 20
    assert set(_table("## Turning it on")) == raised
    for policy, reason in BAD_POLICIES:
        assert reason in raised, policy


def test_the_page_gives_the_words_and_the_reasons_the_code_has():
    assert set(_table("## Wire format")) == set(ERRORS)
    audit = (ROOT / "docs" / "AUDIT_LOG.md").read_text()
    section = audit.split("## API service entries", 1)[1].split("\n## ", 1)[0]
    rows = dict(
        re.findall(r"^\| `([a-z_]+)` \| [^|]+ \| ([^|]+) \|$", section, re.MULTILINE)
    )
    assert {k: re.findall(r"`([a-z]+)`", v) for k, v in rows.items()} == {
        "api_call": ["uid", "pid", "outcome"],
        "api_refused": ["uid", "pid", "reason"],
    }
    prose = " ".join(section.split("|\n\n", 1)[1].split())
    words = set(re.findall(r"`([a-z][a-z ]+)`", prose))
    outcomes = {"started", "ok", "refused", "failed", "result withheld"}

    assert words - {"api_call", "api_refused", "outcome", "reason", "uid", "pid"} == (
        outcomes | set(service_mod.REFUSALS)
    )
    # Written only with the service on, so not in the table of the entries
    # every kernel writes.
    kernel_entries = audit.split("## Kernel entries", 1)[1].split("\n## ", 1)[0]
    assert "api_call" not in kernel_entries and "api_refused" not in kernel_entries


def test_the_outcomes_the_audit_page_gives_are_the_ones_written(fake, store):
    client = serve(fake)
    client.get_status()
    for result in (PermissionError("no"), ValueError("no"), object()):
        fake.result = result
        with pytest.raises(ApiError):
            client.get_status()
    assert outcomes(fake.audited) == [
        "ok",
        "refused",
        "failed",
        "result withheld",
    ]
    assert [d["outcome"] for _, _, d in fake.audited][::2] == ["started"] * 4


def test_the_page_gives_the_limits_the_code_has():
    assert MAX_MESSAGE_BYTES == 1048576 and "at most 1 MiB (1048576 bytes)" in FLAT
    assert service_mod.MAX_POLICY_BYTES == 64 * 1024 and "is over 64 KiB" in FLAT
    assert service_mod.CONNECTION_SECONDS == 5
    assert "A peer has 5 seconds to send its request" in FLAT
    assert "waits at most 5 seconds for the peer to take the reply" in FLAT
    assert STOP_SECONDS == 30
    assert "waits up to 30 seconds for a call that is running" in FLAT
    assert "`$NGARI_DATA_DIR/sovereign/run/api.sock`" in FLAT
    assert "`$NGARI_DATA_DIR/sovereign/api_policy.json`" in FLAT
    assert (service_mod.RUN_DIR, service_mod.SOCKET_NAME) == ("run", "api.sock")
    assert service_mod.POLICY_NAME == "api_policy.json"
    assert "Set `NGARI_API_SERVICE=1`" in FLAT
    assert service_mod.API_SERVICE_ENV == "NGARI_API_SERVICE"
    assert "The service is off by default." in FLAT


def test_the_policy_the_page_shows_is_one_the_service_takes():
    shown = re.search(r"```json\n(.*?)```", PAGE, re.DOTALL).group(1)
    assert service_mod.parse_policy(shown.encode()) == {
        1000: frozenset({"read", "write"}),
        0: frozenset({"read"}),
    }


def test_the_client_code_the_page_shows_names_what_the_client_has():
    import ast

    import core.kernel.api_client as client_mod

    shown = re.search(r"```python\n(.*?)```", PAGE, re.DOTALL).group(1)
    tree = ast.parse(shown)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.module == "core.kernel.api_client"
            for alias in node.names:
                assert hasattr(client_mod, alias.name)
    called = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and getattr(node.func.value, "id", "") == "client"
    }
    assert called == {"store_data", "register_agent"}
    assert called <= set(service_mod.METHODS)
    assert (
        "raises `ApiError`, whose `word` is the service's word, or `bad reply`" in FLAT
    )


def test_the_page_says_what_the_service_does_not_stop():
    for limit in (
        "**Code in the kernel's own process.**",
        "**Code running as the same uid as an allowed client.**",
        "**The kernel's own user.**",
        "**Root.**",
        "so only processes of the kernel's own user and root can open it.",
        "It gives no separation from the kernel's own user and root",
        "A policy entry for any uid other than the kernel's own or 0 cannot connect",
        "A client under another uid needs the socket outside the data directory",
        "A kernel asked to offer the service does not run without it.",
        "exits with status 2 and writes no `kernel_started` entry",
        "The file is read once, when the service is bound.",
        "With no policy file, the kernel's own uid may use `read` and `write`",
    ):
        assert limit in FLAT, limit


def test_the_page_says_a_policy_uid_of_another_user_cannot_connect(kernel, tmp_path):
    other = os.geteuid() + 1 if os.geteuid() != 0 else NOBODY
    write_policy(tmp_path / "sovereign", allow("read", uid=other))
    serve(kernel)
    # The socket is in owner-only directories of the kernel's user, and the
    # service does not start on a store directory open to others: a uid
    # that is neither that user nor root cannot reach the socket.
    for directory in (tmp_path / "sovereign", tmp_path / "sovereign" / "run"):
        status = os.stat(directory)
        assert stat.S_IMODE(status.st_mode) & 0o077 == 0
        assert status.st_uid == os.geteuid()
    assert "A policy entry for any uid other than the kernel's own or 0" in FLAT


def test_the_page_says_by_is_a_claim_the_service_does_not_bind_to_a_uid(fake, store):
    assert "`by` is a claim." in FLAT
    assert "does not bind a uid to an agent" in FLAT
    client = serve(fake)
    client.store_data("k", 1, by="any-agent-at-all")
    client.store_data("k", 1, by="another-agent")
    assert [c[3] for c in fake.called] == ["any-agent-at-all", "another-agent"]
    assert "agent" not in json.dumps(fake.audited)


def test_a_create_task_answered_failed_can_have_been_made_and_a_retry_makes_another(
    fake, store
):
    import core.kernel.api_client as client_mod

    assert (
        "a client that sends `create_task` again after `failed` makes a second task"
        in FLAT
    )
    flat_doc = " ".join(client_mod.ApiClient.create_task.__doc__.split())
    assert "`failed` does not say the task was not made" in flat_doc
    assert client_mod.ERRORS == ("refused", "unknown method", "bad request", "failed")
    audit = fake._audit

    def outcome_not_written(action, resource, details):
        if details.get("outcome") != "started":
            raise OSError("full")
        audit(action, resource, details)

    fake._audit = outcome_not_written
    client = serve(fake)
    for _ in range(2):
        with pytest.raises(ApiError) as caught:
            client.create_task("a", "ship", {})
        assert caught.value.word == "failed"
    assert fake.called == [("create_task", "a", "ship", {}, 1, None)] * 2


def test_the_page_names_the_tests_that_need_real_root():
    marked = sorted(
        name
        for name, function in globals().items()
        if name.startswith("test_")
        and any(m.kwargs.get("reason") == as_root.kwargs["reason"]
                for m in getattr(function, "pytestmark", []))
    )  # fmt: skip
    assert len(marked) == 6
    section = PAGE.split("## Tests that need real root", 1)[1]
    assert sorted(re.findall(r"^- `(test_[a-z_]+)`$", section, re.MULTILINE)) == marked
    assert "Six tests in `tests/test_api_service.py`" in FLAT
    assert as_root.kwargs["reason"].startswith("needs real root")
    ci = " ".join((ROOT / "CI.md").read_text().split())
    assert "Six cases in `tests/test_api_service.py`" in ci
    assert "`pytest -rs tests/test_api_service.py` lists them" in ci


def test_the_page_says_how_the_kernel_stop_waits_for_a_call():
    from core.kernel import NSBOSKernel

    stopping = " ".join(PAGE.split("## Stopping", 1)[1].split("\n## ", 1)[0].split())
    assert (
        "The kernel's `stop` ends the service and then takes the call lock" in stopping
    )
    assert NSBOSKernel.CALL_LOCK_SECONDS + STOP_SECONDS == 60
    assert "A stop waits for a call up to 60 seconds in all." in stopping
    assert "can come after `kernel_stopped` in the audit log" in stopping
    assert "`Kernel stop: a call still holds the call lock`" in stopping
    # The total is given in one place on the page.
    assert FLAT.count("60 seconds") == 1
    audit = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
    assert (
        "its outcome entry and the entries it writes can come after `kernel_stopped`"
        in audit
    )


def test_the_page_says_how_the_value_and_the_default_policy_are_read():
    assert "with spaces around it ignored (` 1 ` turns it on too)" in FLAT
    assert service_mod.api_service_enabled({"NGARI_API_SERVICE": " 1 "}) is True
    assert (
        "When the kernel runs as another user, root can still open the socket, "
        "and the service refuses it as `uid not allowed`" in FLAT
    )
    assert "no other uid may connect" not in FLAT
    assert "given pid 0, and is refused as `no credentials`" in FLAT
    assert (
        service_mod.peer_credentials(FakeConnection(struct.pack("iII", 0, 5, 5)))
        is None
    )


def test_the_page_says_a_mistyped_value_stops_the_start():
    assert "`Cannot start: NGARI_API_SERVICE must be 1, 0 or unset`" in FLAT
    assert "Any other value, such as `true` or `yes`, stops the start" in FLAT


@pytest.mark.skipif(
    shutil.which("bwrap") is None and os.environ.get("NGARI_REQUIRE_BWRAP") != "1",
    reason="bubblewrap not installed (set NGARI_REQUIRE_BWRAP=1 to fail instead)",
)
def test_agent_code_in_the_sandbox_has_no_path_to_the_socket(kernel, tmp_path):
    from core.kernel.sandbox.bwrap import BwrapSandbox

    assert "Agent code runs in the sandbox, which has no path to the socket." in FLAT
    client = serve(kernel)
    path = socket_path(tmp_path)
    assert client.get_status()["kernel"]["status"] == "stopped"
    code = (
        "import os\n"
        f"path = {str(path)!r}\n"
        "print('seen' if os.path.lexists(path) else 'absent')\n"
        "print('parent' if os.path.lexists(os.path.dirname(path)) else 'no parent')\n"
        "try:\n"
        "    import socket\n"
        "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "    s.connect(path)\n"
        "    print('connected')\n"
        "except BaseException as exc:\n"
        "    print('refused', type(exc).__name__)\n"
    )
    result = BwrapSandbox(timeout=20).execute_python(code)
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.split("\n")
    assert lines[:2] == ["absent", "no parent"]
    assert lines[2].startswith("refused")
    assert "connected" not in result.stdout
    # Nothing reached the service from the sandbox.
    assert api_entries(kernel) == call_entries("get_status", "ok")


def test_tick_and_stop_are_refused_inside_a_call_and_the_call_goes_on(kernel, caplog):
    from core.kernel import INSIDE_A_CALL

    kernel.start()
    client = serve(kernel)
    raised = []

    def subscriber(message):
        for step in (kernel.tick, kernel.stop):
            try:
                step()
            except RuntimeError as exc:
                raised.append(str(exc))

    kernel.subscribe_event("orders", subscriber)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        began = time.monotonic()
        assert client.publish_event("orders", {"n": 1}) is None
        assert time.monotonic() - began < 10
    assert raised == [INSIDE_A_CALL] * 2
    assert (
        INSIDE_A_CALL
        == "tick() and stop() are refused inside a call of the API service"
    )
    assert [r.getMessage() for r in caplog.records].count(INSIDE_A_CALL) == 2
    # The kernel and its service go on, and the lock is free.
    assert kernel.running and kernel._api_service is not None
    assert client.get_status()["kernel"]["status"] == "running"
    assert not kernel._call_lock.locked()
    kernel.tick()  # from any other thread, a tick runs
    assert "`tick() and stop() are refused inside a call of the API service`" in FLAT


def test_tick_and_stop_run_from_a_thread_that_is_not_the_service(kernel):
    kernel.start()
    serve(kernel)
    done = []
    thread = threading.Thread(target=lambda: (kernel.tick(), done.append(1)))
    thread.start()
    thread.join(20)
    assert done == [1]
    kernel.stop()
    assert not kernel.running


def test_tick_and_stop_are_refused_inside_a_call_while_a_stop_is_under_way(
    kernel, monkeypatch
):
    from core.kernel import INSIDE_A_CALL

    monkeypatch.setattr(kernel, "CALL_LOCK_SECONDS", 2.0)
    kernel.start()
    client = serve(kernel)
    in_call, stop_began, raised = threading.Event(), threading.Event(), []

    def subscriber(message):
        in_call.set()
        assert stop_began.wait(20)
        for step in (kernel.tick, kernel.stop):
            try:
                step()
            except (RuntimeError, TimeoutError) as exc:
                raised.append(str(exc))

    kernel.subscribe_event("orders", subscriber)
    caller = threading.Thread(target=lambda: client.publish_event("orders", {}))
    caller.start()
    assert in_call.wait(20)
    stopper = threading.Thread(target=kernel.stop)
    stopper.start()
    # The stop has begun: the kernel holds no service now.
    deadline = time.monotonic() + 20
    while kernel._api_service is not None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert kernel._api_service is None
    stop_began.set()
    stopper.join(30)
    caller.join(30)
    assert not stopper.is_alive() and not caller.is_alive()
    assert raised == [INSIDE_A_CALL] * 2
    assert not kernel.running and not kernel._call_lock.locked()
    actions = [e["action"] for e in kernel.data_plane.get_audit_log(200)]
    assert actions.count("kernel_stopped") == 1


def test_a_subscriber_that_does_not_catch_the_refusal_leaves_the_call_going_on(
    kernel, caplog
):
    kernel.start()
    client = serve(kernel)
    got = []
    kernel.subscribe_event("orders", lambda message: kernel.tick())
    kernel.subscribe_event("orders", got.append)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        assert client.publish_event("orders", {"n": 1}) is None
    assert got == [{"n": 1}]
    assert any(
        r.getMessage().startswith("Subscriber callback failed") for r in caplog.records
    )
    assert outcomes(api_entries(kernel)) == ["ok"]
    assert "The runtime catches an error a subscriber raises" in FLAT


def test_a_tick_from_a_thread_a_call_waits_on_gives_up_and_does_nothing(
    kernel, monkeypatch, caplog
):
    from core.kernel import TICK_WAITED

    monkeypatch.setattr(kernel, "CALL_LOCK_SECONDS", 0.5)
    kernel.start()
    client = serve(kernel)
    raised = []

    def tick_and_note():
        try:
            kernel.tick()
        except TimeoutError as exc:
            raised.append(str(exc))

    def subscriber(message):
        thread = threading.Thread(target=tick_and_note)
        thread.start()
        thread.join(20)

    kernel.subscribe_event("orders", subscriber)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        began = time.monotonic()
        assert client.publish_event("orders", {}) is None
        assert time.monotonic() - began < 10
    assert raised == [TICK_WAITED]
    assert TICK_WAITED == "tick() did nothing: the call lock is not free"
    assert [r.getMessage() for r in caplog.records].count(TICK_WAITED) == 1
    assert f"`{TICK_WAITED}`" in FLAT
    assert not kernel._call_lock.locked()


def test_a_tick_that_cannot_take_the_lock_does_nothing(kernel, monkeypatch):
    monkeypatch.setattr(kernel, "CALL_LOCK_SECONDS", 0.2)
    done = []
    monkeypatch.setattr(kernel.data_plane, "checkpoint_if_due", lambda: done.append(1))
    order = []
    thread = holding(kernel._call_lock, 1.0, order)
    from core.kernel import CallLockBusy

    with pytest.raises(CallLockBusy):
        kernel.tick()
    assert done == []
    thread.join(10)
    kernel.tick()
    assert done == [1]
    assert NSBOSKernel.CALL_LOCK_SECONDS == 30
    assert "waits for the lock up to 30 seconds" in FLAT


def test_the_call_lock_knows_the_thread_that_holds_it():
    lock = service_mod.CallLock()
    assert not lock.held_here() and not lock.locked()
    with lock:
        assert lock.held_here() and lock.locked()
        seen = []

        def other():
            seen.append(lock.held_here())
            seen.append(lock.acquire(timeout=0.05))
            seen.append(lock.held_here())

        thread = threading.Thread(target=other)
        thread.start()
        thread.join(10)
        assert seen == [False, False, False]
        # A wait that failed elsewhere leaves the holder as it was.
        assert lock.held_here()
    assert not lock.held_here() and not lock.locked()
    assert lock.acquire(blocking=False) and lock.held_here()
    lock.release()
    assert not lock.held_here()


def opened_in_sandbox_binds(path) -> bool:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return service_mod._opened_in_sandbox_binds(fd)
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    ("path", "inside"),
    [
        ("/usr", True), ("/usr/share", True), ("/usr/lib", True), ("/lib", True),
        ("/bin", True), ("/sbin", True),
        ("/", False), ("/var", False), ("/etc", False), ("/proc", False),
        pytest.param(
            "/root", False,
            marks=pytest.mark.skipif(
                not os.access("/root", os.R_OK | os.X_OK),
                reason="needs a /root this user can open",
            ),
        ),
    ],
)  # fmt: skip
def test_a_data_directory_the_sandbox_binds_is_told_apart(path, inside):
    assert opened_in_sandbox_binds(path) is inside


def test_a_link_into_a_bound_directory_is_followed_and_a_name_alone_is_not(tmp_path):
    (tmp_path / "data").symlink_to("/usr/share")
    (tmp_path / "usr" / "share").mkdir(parents=True)
    assert opened_in_sandbox_binds(tmp_path / "data") is True
    assert opened_in_sandbox_binds(tmp_path / "usr" / "share") is False


def test_a_data_directory_in_the_sandbox_stops_the_service(fake, store, monkeypatch):
    monkeypatch.setattr(service_mod, "SANDBOX_BOUND", (str(store.parent),))
    assert refused_to_start(fake) == "directory in the sandbox"
    assert not (store / "run").exists()


def test_the_bound_directories_are_the_ones_the_sandbox_binds(monkeypatch):
    from core.kernel.sandbox import bwrap

    monkeypatch.setattr(bwrap, "_sizes_tmpfs", lambda path: True)
    args = bwrap._build_bwrap_args()
    bound = {
        args[i + 2]
        for i, arg in enumerate(args)
        if arg in ("--ro-bind", "--ro-bind-try", "--bind")
        and args[i + 1] != "/dev/null"
        and not args[i + 2].startswith("/etc/")
    }
    assert bound == set(service_mod.SANDBOX_BOUND)
    for root in service_mod.SANDBOX_BOUND:
        assert f"`{root}`" in FLAT


def test_the_page_says_how_accept_failures_are_logged():
    assert service_mod.ACCEPT_RETRY_SECONDS == 0.2
    assert "An accept that fails is tried again every 0.2 seconds." in FLAT
    assert "Nothing limits how often these lines come" in FLAT


def test_skipped_ticks_are_counted_and_recorded_once_when_a_tick_next_runs(
    kernel, monkeypatch
):
    from core.kernel import CallLockBusy

    monkeypatch.setattr(kernel, "CALL_LOCK_SECONDS", 0.05)
    kernel.tick()  # a tick that runs, with none skipped, writes no entry
    import core.kernel as kernel_mod

    clock = [time.monotonic() + 1000]
    # The kernel's own name for the time module, so nothing else sees the
    # clock that is set here.
    fake_time = types.SimpleNamespace(
        **{name: getattr(time, name) for name in dir(time) if not name.startswith("_")}
    )
    fake_time.monotonic = lambda: clock[0]
    monkeypatch.setattr(kernel_mod, "time", fake_time)
    kernel.tick()
    order = []
    thread = holding(kernel._call_lock, 1.0, order)
    for _ in range(3):
        with pytest.raises(CallLockBusy):
            kernel.tick()
    assert kernel._ticks_skipped == 3
    thread.join(10)
    clock[0] += 125.7
    kernel.tick()
    kernel.tick()  # the count starts again: no second entry
    skipped = [e for e in kernel.data_plane.get_audit_log(100)
               if e["action"] == "tick_skipped"]  # fmt: skip
    assert [(e["actor"], e["resource"], e["details"]) for e in skipped] == [
        ("kernel", "tick", {"count": 3, "seconds": 125})
    ]
    assert kernel._ticks_skipped == 0
    assert kernel.audited_actions["tick_skipped"] == 1


def test_a_timeout_inside_a_tick_is_not_taken_for_the_lock_wait(kernel, monkeypatch):
    from core.kernel import CallLockBusy

    def device_timed_out():
        raise TimeoutError("a device timed out")

    for name in ("checkpoint_if_due", "rotate_keys_if_due"):
        with monkeypatch.context() as patch:
            patch.setattr(kernel.data_plane, name, device_timed_out)
            with pytest.raises(TimeoutError) as caught:
                kernel.tick()
            assert not isinstance(caught.value, CallLockBusy)
        assert not kernel._call_lock.locked()
    assert kernel._ticks_skipped == 0


def test_the_pages_say_how_long_upkeep_can_wait_for_a_call():
    assert "`CallLockBusy`, a `TimeoutError`" in FLAT
    assert "past that error and no other" in FLAT
    from core.kernel import NSBOSKernel

    assert NSBOSKernel.CALL_LOCK_SECONDS + 60 == 90
    assert (
        "it is late by up to the longest call plus about 90 seconds: the 30 "
        "seconds a tick waits for the lock and the minute the run loop sleeps "
        "between ticks" in FLAT
    )
    assert "The lock is not fair" in FLAT
    assert "several ticks in a row can be skipped" in FLAT
    assert "one pending when the process ends without a stop is lost" in FLAT
    assert "an ancestor of mode 0711 is climbed" in FLAT
    limits = " ".join((ROOT / "KNOWN_LIMITATIONS.md").read_text().split())
    assert "**A call over the API service delays the kernel's own upkeep.**" in limits
    assert "late by up to the longest call plus about 90 seconds" in limits
    assert "can skip several ticks in a row" in limits
    audit = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
    assert "`tick_skipped` is written by the first tick that runs" in audit
    assert "and by the stop, ahead of `kernel_stopped`" in audit
    assert "A count pending when the process ends without a stop is lost." in audit
    assert "\n\n\n" not in (ROOT / "docs" / "AUDIT_LOG.md").read_text()
    assert (
        "A stop from a thread that a subscriber starts is not refused, because that "
        "thread does not hold the lock" in FLAT
    )
    assert (
        "A kernel with the service off does not run this check: it is a check of "
        "the service." in FLAT
    )


def test_a_kernel_with_the_service_off_does_not_check_the_data_directory(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(service_mod, "SANDBOX_BOUND", (str(tmp_path),))
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    k = NSBOSKernel()
    k.start()
    k.stop()
    with pytest.raises(ApiServiceError) as caught:
        ApiService(k)
    assert caught.value.reason == "directory in the sandbox"


def test_the_roots_are_compared_with_their_links_resolved(tmp_path, monkeypatch):
    target = tmp_path / "target"
    (target / "data").mkdir(parents=True)
    (tmp_path / "lib64").symlink_to(target)
    monkeypatch.setattr(service_mod, "SANDBOX_BOUND", (str(tmp_path / "lib64"),))
    fd = os.open(target / "data", os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert service_mod._opened_in_sandbox_binds(fd) is True
    finally:
        os.close(fd)


def test_the_opened_directory_is_checked_by_device_and_inode(tmp_path, monkeypatch):
    fd = os.open("/usr/share", os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert service_mod._opened_in_sandbox_binds(fd) is True
    finally:
        os.close(fd)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert service_mod._opened_in_sandbox_binds(fd) is False
    finally:
        os.close(fd)
    root = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert service_mod._opened_in_sandbox_binds(root) is False
    finally:
        os.close(root)
    missing = (str(tmp_path / "absent"), str(tmp_path))
    monkeypatch.setattr(service_mod, "SANDBOX_BOUND", missing)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert service_mod._opened_in_sandbox_binds(fd) is True
    finally:
        os.close(fd)


def test_a_data_directory_reached_through_a_link_into_a_root_stops_the_service(
    fake, store, tmp_path, monkeypatch
):
    (tmp_path / "root").symlink_to(store.parent)
    monkeypatch.setattr(service_mod, "SANDBOX_BOUND", (str(tmp_path / "root"),))
    assert refused_to_start(fake) == "directory in the sandbox"
    assert not (store / "run").exists()


def test_a_directory_that_cannot_be_climbed_stops_the_service(fake, store, monkeypatch):
    def fails(fd):
        raise OSError(5, "io")

    monkeypatch.setattr(service_mod, "_opened_in_sandbox_binds", fails)
    assert refused_to_start(fake) == "directory unusable"


def test_a_directory_deeper_than_the_limit_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_DEPTH", 2)
    deep = tmp_path / "a" / "b" / "c"
    deep.mkdir(parents=True)
    fd = os.open(deep, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(OSError):
            service_mod._opened_in_sandbox_binds(fd)
    finally:
        os.close(fd)


def test_the_holder_of_the_call_lock_is_refused_and_a_stranger_cannot_release_it():
    lock = service_mod.CallLock()
    assert service_mod.LOCK_HELD_HERE == "the call lock is held by this thread already"
    lock.acquire()
    for again in (lambda: lock.acquire(), lambda: lock.acquire(timeout=0.05),
                  lambda: lock.acquire(blocking=False)):  # fmt: skip
        with pytest.raises(RuntimeError) as caught:
            again()
        assert str(caught.value) == service_mod.LOCK_HELD_HERE
    assert lock.locked() and lock.held_here()
    # A release from another thread is refused, and the lock stays held.
    refused = []

    def stranger():
        try:
            lock.release()
        except RuntimeError as exc:
            refused.append(str(exc))

    thread = threading.Thread(target=stranger)
    thread.start()
    thread.join(10)
    assert refused == [service_mod.LOCK_NOT_HELD_HERE]
    assert service_mod.LOCK_NOT_HELD_HERE == "the call lock is not held by this thread"
    assert lock.locked() and lock.held_here()
    lock.release()
    assert not lock.locked() and not lock.held_here()
    with pytest.raises(RuntimeError):
        lock.release()  # nobody holds it


def test_ticks_skipped_until_the_stop_are_recorded_before_kernel_stopped(
    kernel, monkeypatch
):
    monkeypatch.setattr(kernel, "CALL_LOCK_SECONDS", 0.02)
    kernel.start()
    order = []
    thread = holding(kernel._call_lock, 1.5, order)
    from core.kernel import CallLockBusy

    for _ in range(2):
        with pytest.raises(CallLockBusy):
            kernel.tick()
    kernel.stop()  # the lock is still held: the stop goes on without it
    thread.join(10)
    entries = kernel.data_plane.get_audit_log(100)
    actions = [e["action"] for e in entries]
    assert actions.count("tick_skipped") == 1
    assert actions.index("tick_skipped") < actions.index("kernel_stopped")
    [skipped] = [e for e in entries if e["action"] == "tick_skipped"]
    assert skipped["details"]["count"] == 2 and set(skipped["details"]) == {
        "count",
        "seconds",
    }
    assert kernel._ticks_skipped == 0


def test_a_stop_with_no_skipped_ticks_writes_no_tick_skipped(kernel):
    kernel.start()
    kernel.stop()
    actions = [e["action"] for e in kernel.data_plane.get_audit_log(100)]
    assert "tick_skipped" not in actions and "kernel_stopped" in actions


def test_a_skipped_tick_entry_that_cannot_be_written_does_not_stop_the_stop(
    kernel, monkeypatch, caplog
):
    kernel.start()
    kernel._ticks_skipped = 3
    audit = kernel._audit

    def fails_for_skips(action, resource, details):
        if action == "tick_skipped":
            raise OSError(28, "full", "/marker")
        audit(action, resource, details)

    monkeypatch.setattr(kernel, "_audit", fails_for_skips)
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        kernel.stop()
    assert not kernel.running
    assert "Cannot record the skipped ticks: OSError" in caplog.text
    assert "marker" not in caplog.text
    assert "kernel_stopped" in [
        e["action"] for e in kernel.data_plane.get_audit_log(50)
    ]


def test_a_tick_skipped_while_the_entry_is_written_is_kept_for_the_next(kernel):
    kernel._ticks_skipped = 2
    audit = kernel._audit

    def another_skip_meanwhile(action, resource, details):
        if action == "tick_skipped":
            kernel._ticks_skipped += 1
        audit(action, resource, details)

    kernel._audit = another_skip_meanwhile
    kernel.tick()
    assert kernel._ticks_skipped == 1
    kernel._audit = audit
    kernel.tick()
    counts = [e["details"]["count"] for e in kernel.data_plane.get_audit_log(50)
              if e["action"] == "tick_skipped"]  # fmt: skip
    assert counts == [2, 1] and kernel._ticks_skipped == 0


def test_the_climb_opens_each_directory_above_as_a_path_descriptor(
    tmp_path, monkeypatch
):
    assert service_mod.CLIMB_FLAGS == (
        os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    seen = []
    real_open = os.open

    def recording(path, flags, *args, **kwargs):
        if path == "..":
            seen.append(flags)
        return real_open(path, flags, *args, **kwargs)

    (tmp_path / "a" / "b").mkdir(parents=True)
    fd = os.open(tmp_path / "a" / "b", os.O_RDONLY | os.O_DIRECTORY)
    monkeypatch.setattr(service_mod.os, "open", recording)
    try:
        assert service_mod._opened_in_sandbox_binds(fd) is False
    finally:
        monkeypatch.undo()
        os.close(fd)
    assert seen and set(seen) == {service_mod.CLIMB_FLAGS}


@as_root
def test_a_data_directory_below_a_search_only_ancestor_is_climbed_by_another_user():
    base = Path(tempfile.mkdtemp(prefix="ngari-climb-", dir="/var/tmp"))
    try:
        os.chmod(base, 0o711)  # others may search it, not read it
        data = base / "data"
        data.mkdir(mode=0o700)
        os.chown(data, NOBODY, NOBODY)
        read, write = os.pipe()
        pid = os.fork()
        if pid == 0:  # the child, as nobody
            try:
                os.close(read)
                os.setgid(NOBODY)
                os.setuid(NOBODY)
                fd = os.open(data, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with pytest.raises(PermissionError):
                        os.listdir(base)  # the ancestor cannot be read
                    answer = str(service_mod._opened_in_sandbox_binds(fd))
                finally:
                    os.close(fd)
            except BaseException as exc:  # noqa: BLE001 - reported to the parent
                answer = type(exc).__name__
            os.write(write, answer.encode())
            os._exit(0)
        os.close(write)
        with os.fdopen(read) as pipe:
            answer = pipe.read()
        os.waitpid(pid, 0)
        assert answer == "False"
    finally:
        subprocess.run(["rm", "-rf", str(base)], check=False)
