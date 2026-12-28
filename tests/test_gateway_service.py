"""The gateway service (docs/GATEWAY.md): the socket and its modes, who may
connect, the HTTP it accepts and refuses, the key check and its one 401,
the folded refusals, the models listing, the handler seam and the audit
entries."""

import contextlib
import importlib
import importlib.util
import json
import os
import random
import re
import signal
import socket
import stat
import string
import threading
import time
import types
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_gateway_http import BAD_HEADS, _head_of

import core.kernel.gateway.http as http_mod
import core.kernel.gateway.service as service_mod
from core.kernel import NSBOSKernel
from core.kernel.api_client import connect_under
from core.kernel.data_plane import _reading, agents_cli, gateway_keys
from core.kernel.data_plane.agent_manifest import check_agent, suspension_path
from core.kernel.data_plane.gateway_keys import GatewayKeys
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.gateway.service import (
    GatewayError,
    GatewayService,
    gateway_group,
    gateway_socket_path,
)
from core.kernel.inference import model_manifest as mm

# The service builds its replies and reads its handler's from its own copy of
# gateway.http, which its flat import loads next to the core.kernel copy:
# classes differ between the two, so a handler a test gives the service
# returns a Response of the flat copy.
flat_http = importlib.import_module("gateway.http")

pytestmark = pytest.mark.sponsorship
ME = os.geteuid()
ROOT = Path(__file__).resolve().parent.parent
DOC = " ".join((ROOT / "docs" / "GATEWAY.md").read_text().split())
AUDIT_DOC = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
GRANTED = ["llama3.1:8b", "qwen3:32b", "unsigned:1b"]
SIGNED = ["llama3.1:8b", "qwen3:32b", "signed-not-granted:7b"]
FIXED_401 = (
    b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n"
    b"Content-Length: 59\r\nConnection: close\r\nWWW-Authenticate: Bearer\r\n\r\n"
    b'{"error":{"message":"unauthorized","type":"gateway_error"}}'
)


@pytest.fixture(autouse=True)
def never_hangs(monkeypatch):
    """A test that waits on a socket is ended, not the suite."""
    monkeypatch.setattr(service_mod, "STOP_SECONDS", 5.0)

    def late(signum, frame):
        raise AssertionError("a test waited too long")

    previous = signal.signal(signal.SIGALRM, late)
    signal.alarm(120)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


# -- the site: a store with a sponsored agent, a kernel and a key ----------------------


def _public_pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _soft_card(root: Path, patch: pytest.MonkeyPatch):
    """A SoftHSM token in root, as the soft_card fixture of conftest.py makes
    one, for a fixture that lasts the module."""
    import shutil
    import subprocess

    module = "/usr/lib/softhsm/libsofthsm2.so"
    reason = None
    if not (shutil.which("softhsm2-util") and shutil.which("pkcs11-tool")):
        reason = "softhsm2 or opensc not installed"
    elif not Path(module).exists():
        reason = f"{module} missing"
    if reason:
        if os.environ.get("NGARI_REQUIRE_PKCS11_SIM") == "1":
            pytest.fail(f"SoftHSM required but {reason}")
        pytest.skip(reason)
    (root / "tokens").mkdir(parents=True)
    conf = root / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {root / 'tokens'}\n"
        "objectstore.backend = file\nlog.level = ERROR\n"
    )
    patch.setenv("SOFTHSM2_CONF", str(conf))
    spec = importlib.util.spec_from_file_location(
        "ns_bos_tests_conftest", ROOT / "tests" / "conftest.py"
    )
    shared = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shared)
    card = shared.SoftCard(root)
    subprocess.run(
        ["softhsm2-util", "--init-token", "--free", "--label", card.token,
         "--so-pin", "87654321", "--pin", card.pin],
        capture_output=True, check=True,
    )  # fmt: skip
    return card


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    """What every test starts from, made once: a file-key store with one
    named operator, jdoe, an agent CEO whose manifest grants three models and
    a signed model manifest that lists two of them and one more. A test gets
    a copy."""
    root = tmp_path_factory.mktemp("template")
    patch = pytest.MonkeyPatch()
    for name in (
        "NGARI_KEY_PROVIDER",
        "NGARI_FIPS",
        mm.REQUIRE_ENV,
        service_mod.GROUP_ENV,
    ):
        patch.delenv(name, raising=False)
    patch.delenv("NGARI_ALLOW_UNSPONSORED_AGENTS", raising=False)
    card = _soft_card(root / "card", patch)
    store = root / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    cert = card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {
        "NGARI_DATA_DIR": str(root / "data"),
        "NGARI_PKCS11_MODULE": card.module,
        "NGARI_PKCS11_TOKEN": card.token,
    }
    (root / "pin").write_text("123456")
    (root / "pin").chmod(0o600)
    patch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    models = [arg for name in GRANTED for arg in ("--model", name)]
    assert sponsor(root, env, *models) == 0
    owner = ec.generate_private_key(ec.SECP256R1())
    entries = [{"name": name, "sha256": "ab" * 32, "size": 1} for name in SIGNED]
    (store / "models").mkdir()
    (store / "models" / mm.KEY_FILE).write_bytes(_public_pem(owner))
    (store / "models" / mm.MANIFEST_FILE).write_text(
        json.dumps(mm.sign_manifest(owner, entries))
    )
    yield types.SimpleNamespace(root=root, env=env, owner=owner)
    patch.undo()


@pytest.fixture
def site(template, tmp_path, monkeypatch):
    """A copy of the template, a kernel on it and a key for CEO."""
    import shutil

    data = tmp_path / "data"
    shutil.copytree(template.root / "data", data)
    shutil.copy(template.root / "pin", tmp_path / "pin")
    store = data / "sovereign"
    env = {**template.env, "NGARI_DATA_DIR": str(data)}
    monkeypatch.setenv("NGARI_DATA_DIR", str(data))
    for name in (
        "NGARI_KEY_PROVIDER",
        "NGARI_FIPS",
        mm.REQUIRE_ENV,
        service_mod.GROUP_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    kernel = NSBOSKernel()
    made = types.SimpleNamespace(
        data=data, store=store, env=env, tmp=tmp_path, kernel=kernel,
        owner=template.owner, models_dir=store / "models", services=[],
    )  # fmt: skip
    made.key, made.record = issue(made)
    write_policy(store)
    yield made
    for service in made.services:
        service.stop()
    kernel.stop()


def sponsor(tmp_path, env, *more) -> int:
    return agents_cli.cli(
        [
            "sponsor",
            "CEO",
            "--type",
            "core",
            "--pin-file",
            str(tmp_path / "pin"),
            *more,
        ],
        env,
    )


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def issue(site, uids=None, hours=24, at=None) -> tuple[str, dict]:
    """A key for CEO recorded as mint records one, without the card."""
    keys = GatewayKeys(site.store, gateway_keys.audit_key(site.store, site.env))
    facts = check_agent(site.store, "CEO")
    at = at or now()
    presented, record = keys.prepare(
        "CEO", facts["sha256"], list(uids or [ME]), hours, at + timedelta(days=30),
        facts["not_after"], at,
    )  # fmt: skip
    keys.add(record, "jdoe", at, operator="jdoe", fingerprint="ab" * 32)
    return presented, record


def write_policy(store, uids=(ME,), groups=("gateway",), mode=0o600) -> None:
    path = Path(store) / "api_policy.json"
    clients = [{"uid": uid, "groups": list(groups)} for uid in uids]
    path.write_text(json.dumps({"version": 1, "clients": clients}))
    path.chmod(mode)


def serve(site, **options) -> GatewayService:
    service = GatewayService(site.kernel, **options)
    site.services.append(service)
    service.start()
    return service


def sock_path(site) -> Path:
    return gateway_socket_path(site.data)


def connect(site) -> socket.socket:
    path = sock_path(site)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return connect_under(fd, path.name, 20)
    finally:
        os.close(fd)


def read_all(sock) -> bytes:
    sock.settimeout(20)
    chunks = []
    while True:
        try:
            chunk = sock.recv(65536)
        except ConnectionResetError:
            break  # closed with bytes of the request unread
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def exchange(site, sent: bytes, shut=False) -> bytes:
    """Send raw bytes on a new connection and give everything it answers."""
    with connect(site) as sock:
        with contextlib.suppress(OSError):
            sock.sendall(sent)
            if shut:
                sock.shutdown(socket.SHUT_WR)
        return read_all(sock)


def request(method="GET", target="/v1/models", *, key=None, headers=(), body=b""):
    lines = [f"{method} {target} HTTP/1.1", "Host: localhost"]
    if key is not None:
        lines.append(f"Authorization: Bearer {key}")
    if body or method == "POST":
        lines.append(f"Content-Length: {len(body)}")
    lines.extend(headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def split(reply: bytes) -> tuple[int, dict, bytes]:
    head, _, body = reply.partition(b"\r\n\r\n")
    status_line, *lines = head.decode().split("\r\n")
    headers = {}
    for line in lines:
        name, _, value = line.partition(": ")
        headers[name.lower()] = value
    return int(status_line.split()[1]), headers, body


def get(site, target="/v1/models", **options) -> tuple[int, dict, bytes]:
    return split(exchange(site, request(target=target, **options)))


def log_entries(site, *actions) -> list[dict]:
    log = site.store / "audit" / "sovereign_audit.log"
    with _reading(log) as f:
        found = [json.loads(line) for line in f.read().splitlines()]
    return [e for e in found if e["action"] in actions]


def refused(site) -> list[tuple]:
    """(reason, uid, resource, count) of each gateway_refused entry."""
    return [
        (e["details"]["reason"], e["details"]["uid"], e["resource"],
         e["details"]["count"])
        for e in log_entries(site, "gateway_refused")
    ]  # fmt: skip


def a_key() -> str:
    letters = string.ascii_letters + string.digits + "-_"
    secret = "".join(random.choice(letters) for _ in range(43))
    return f"ngk_{os.urandom(16).hex()}_{secret}"


class Clock:
    def __init__(self):
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


# -- off unless built: the socket, its directory and its modes -------------------------


def test_the_socket_and_its_directory_are_owner_only(site):
    previous = os.umask(0)
    try:
        serve(site)
    finally:
        os.umask(previous)
    run = os.lstat(site.store / "run")
    folder = os.lstat(sock_path(site).parent)
    sock = os.lstat(sock_path(site))
    assert sock_path(site) == site.store / "run" / "gateway" / "gateway.sock"
    assert stat.S_IMODE(run.st_mode) == 0o700
    assert stat.S_ISDIR(folder.st_mode) and stat.S_IMODE(folder.st_mode) == 0o700
    assert stat.S_ISSOCK(sock.st_mode) and stat.S_IMODE(sock.st_mode) == 0o600
    assert folder.st_uid == sock.st_uid == ME


def test_with_a_group_the_directory_is_0710_and_the_socket_0660_in_that_group(
    site, monkeypatch
):
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    previous = os.umask(0)
    try:
        service = serve(site)
    finally:
        os.umask(previous)
    folder = os.lstat(sock_path(site).parent)
    sock = os.lstat(sock_path(site))
    assert stat.S_IMODE(folder.st_mode) == 0o710 and folder.st_gid == os.getegid()
    assert stat.S_IMODE(sock.st_mode) == 0o660 and sock.st_gid == os.getegid()
    assert get(site, key=site.key)[0] == 200
    service.stop()
    assert log_entries(site, "gateway_started")[0]["details"]["access"] == "group"


def test_a_directory_that_is_in_another_mode_than_the_access_asks_is_refused_unchanged(
    site, monkeypatch
):
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    serve(site).stop()
    folder = sock_path(site).parent
    assert stat.S_IMODE(os.lstat(folder).st_mode) == 0o710
    monkeypatch.delenv(service_mod.GROUP_ENV)
    assert refused_to_start(site) == "directory mode"
    assert stat.S_IMODE(os.lstat(folder).st_mode) == 0o710
    folder.chmod(0o700)
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    assert refused_to_start(site) == "directory mode"
    assert stat.S_IMODE(os.lstat(folder).st_mode) == 0o700


@pytest.mark.parametrize(
    ("value", "gid"),
    [(None, None), ("", None), ("  ", None), ("0", 0), ("1234", 1234), (" 77 ", 77),
     ("root", 0)],
)  # fmt: skip
def test_the_group_is_a_number_or_a_name(value, gid):
    environ = {} if value is None else {service_mod.GROUP_ENV: value}
    assert gateway_group(environ) == gid


@pytest.mark.parametrize(
    "value", ["no-such-group-here", "4294967295", "-1", "1.5", "²"]
)
def test_a_group_that_is_none_is_refused(value):
    with pytest.raises(GatewayError) as caught:
        gateway_group({service_mod.GROUP_ENV: value})
    assert caught.value.reason == "group unknown"


def test_a_group_that_is_none_stops_the_service_and_leaves_no_socket(site, monkeypatch):
    monkeypatch.setenv(service_mod.GROUP_ENV, "no-such-group-here")
    with pytest.raises(GatewayError) as caught:
        GatewayService(site.kernel)
    assert str(caught.value) == caught.value.reason == "group unknown"
    assert not sock_path(site).exists()


def as_stat(mode, uid, gid=0):
    return types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


@pytest.mark.parametrize(
    ("mode", "uid", "group", "ok"),
    [
        (stat.S_IFSOCK | 0o600, 1000, None, True),
        (stat.S_IFSOCK | 0o660, 1000, None, False),
        (stat.S_IFSOCK | 0o606, 1000, None, False),
        (stat.S_IFSOCK | 0o400, 1000, None, False),
        (stat.S_IFSOCK | 0o600, 1001, None, False),
        (stat.S_IFREG | 0o600, 1000, None, False),
        (stat.S_IFSOCK | 0o660, 1000, 5, True),
        (stat.S_IFSOCK | 0o600, 1000, 5, False),
        (stat.S_IFSOCK | 0o666, 1000, 5, False),
        (stat.S_IFSOCK | 0o660, 1001, 5, False),
        (stat.S_IFSOCK | 0o660, 1000, 6, False),
    ],
)
def test_the_bound_socket_must_have_the_mode_owner_and_group_asked(
    mode, uid, group, ok
):
    status = as_stat(mode, uid, 5)
    if ok:
        service_mod.check_socket(status, 1000, group)
        return
    with pytest.raises(GatewayError) as caught:
        service_mod.check_socket(status, 1000, group)
    assert caught.value.reason == "socket mode"


@pytest.mark.parametrize(
    ("mode", "uid", "group", "reason"),
    [
        (stat.S_IFDIR | 0o700, 1000, None, None),
        (stat.S_IFDIR | 0o710, 1000, 5, None),
        (stat.S_IFDIR | 0o710, 1000, None, "directory mode"),
        (stat.S_IFDIR | 0o700, 1000, 5, "directory mode"),
        (stat.S_IFDIR | 0o750, 1000, 5, "directory mode"),
        (stat.S_IFDIR | 0o711, 1000, 5, "directory mode"),
        (stat.S_IFDIR | 0o700, 1001, None, "directory owner"),
        (stat.S_IFREG | 0o700, 1000, None, "directory owner"),
    ],
)
def test_the_sockets_directory_must_be_the_owners_with_the_mode_asked(
    mode, uid, group, reason
):
    status = as_stat(mode, uid, 5)
    if reason is None:
        service_mod.check_directory(status, 1000, group)
        return
    with pytest.raises(GatewayError) as caught:
        service_mod.check_directory(status, 1000, group)
    assert caught.value.reason == reason


def test_the_sockets_directory_must_be_in_the_group_asked():
    with pytest.raises(GatewayError) as caught:
        service_mod.check_directory(as_stat(stat.S_IFDIR | 0o710, 1000, 6), 1000, 5)
    assert caught.value.reason == "directory mode"


@pytest.mark.parametrize(
    ("mode", "uid", "group", "reason"),
    [
        (0o700, 1000, None, None),
        (0o500, 1000, None, None),
        (0o701, 1000, None, "directory mode"),
        (0o750, 1000, None, "directory mode"),
        (0o720, 1000, None, "directory mode"),
        (0o700, 1001, None, "directory owner"),
        (0o711, 1000, 5, None),
        (0o750, 1000, 5, None),
        (0o770, 1000, 5, "directory mode"),
        (0o702, 1000, 5, "directory mode"),
        (0o700, 1001, 5, "directory owner"),
    ],
)
def test_a_directory_above_the_socket_is_the_owners_and_shut_to_writers(
    mode, uid, group, reason
):
    status = as_stat(stat.S_IFDIR | mode, uid)
    if reason is None:
        service_mod.check_parent(status, 1000, group)
        return
    with pytest.raises(GatewayError) as caught:
        service_mod.check_parent(status, 1000, group)
    assert caught.value.reason == reason


def refused_to_start(site) -> str:
    with pytest.raises(GatewayError) as caught:
        GatewayService(site.kernel)
    assert str(caught.value) == caught.value.reason
    return caught.value.reason


def test_a_store_directory_open_to_others_stops_the_service(site):
    site.store.chmod(0o750)
    assert refused_to_start(site) == "directory mode"
    site.store.chmod(0o700)


def test_a_run_directory_open_to_others_stops_the_service(site):
    (site.store / "run").mkdir()
    (site.store / "run").chmod(0o755)
    assert refused_to_start(site) == "directory mode"


def test_a_data_directory_under_a_directory_the_sandbox_binds_is_refused(
    site, monkeypatch
):
    monkeypatch.setattr(service_mod, "_opened_in_sandbox_binds", lambda fd: True)
    assert refused_to_start(site) == "directory in the sandbox"


def test_a_data_directory_that_cannot_be_examined_is_refused(site, monkeypatch):
    def broken(fd):
        raise OSError("no")

    monkeypatch.setattr(service_mod, "_opened_in_sandbox_binds", broken)
    assert refused_to_start(site) == "directory unusable"


def test_a_missing_store_directory_stops_the_service(site):
    site.kernel.data_plane.data_dir = site.store / "missing"
    assert refused_to_start(site) == "directory unusable"


def test_a_gateway_directory_of_another_user_is_refused(site, monkeypatch):
    (site.store / "run").mkdir(mode=0o700)
    (site.store / "run" / "gateway").mkdir(mode=0o700)
    real = os.fstat

    def other_owner(fd):
        status = real(fd)
        if stat.S_ISDIR(status.st_mode) and status.st_ino == real_gateway:
            return types.SimpleNamespace(
                st_mode=status.st_mode, st_uid=ME + 1, st_gid=status.st_gid
            )
        return status

    real_gateway = os.stat(site.store / "run" / "gateway").st_ino
    monkeypatch.setattr(service_mod.os, "fstat", other_owner)
    assert refused_to_start(site) == "directory owner"


def test_a_policy_that_does_not_check_stops_the_service(site):
    write_policy(site.store, mode=0o644)
    assert refused_to_start(site) == "policy mode"
    (site.store / "api_policy.json").write_text('{"version": 1, "clients": [')
    (site.store / "api_policy.json").chmod(0o600)
    assert refused_to_start(site) == "policy malformed"


# -- a socket left behind --------------------------------------------------------------


def make_directories(site) -> None:
    for folder in (site.store / "run", sock_path(site).parent):
        folder.mkdir(mode=0o700, exist_ok=True)
        folder.chmod(0o700)


def stale_socket(site) -> Path:
    """A socket file under the service's name that nothing listens on."""
    path = sock_path(site)
    make_directories(site)
    dead = socket.socket(socket.AF_UNIX)
    dead.bind(f"/proc/self/fd/{os.open(path.parent, os.O_RDONLY)}/{path.name}")
    dead.close()
    assert stat.S_ISSOCK(os.lstat(path).st_mode)
    return path


def test_a_socket_left_by_a_kernel_that_is_gone_is_replaced(site):
    stale_socket(site)
    serve(site)
    assert get(site, key=site.key)[0] == 200


def test_a_socket_something_serves_on_is_not_taken(site):
    path = stale_socket(site)
    path.unlink()
    live = socket.socket(socket.AF_UNIX)
    fd = os.open(path.parent, os.O_RDONLY)
    live.bind(f"/proc/self/fd/{fd}/{path.name}")
    live.listen(1)
    try:
        assert refused_to_start(site) == "socket in use"
        assert stat.S_ISSOCK(os.lstat(path).st_mode)
    finally:
        live.close()
        os.close(fd)


@pytest.mark.parametrize("make", ["file", "link", "directory"])
def test_something_that_is_not_a_socket_under_the_name_is_left_alone(site, make):
    path = sock_path(site)
    make_directories(site)
    if make == "file":
        path.write_text("x")
    elif make == "link":
        path.symlink_to(site.store)
    else:
        path.mkdir()
    assert refused_to_start(site) == "socket path taken"
    assert os.path.lexists(path)


def test_a_stale_socket_of_another_user_is_not_removed(site, monkeypatch):
    stale_socket(site)
    real = os.stat

    def other_owner(path, **kwargs):
        status = real(path, **kwargs)
        if path == "gateway.sock":
            return types.SimpleNamespace(st_mode=status.st_mode, st_uid=ME + 1)
        return status

    import api_service

    monkeypatch.setattr(api_service.os, "stat", other_owner)
    assert refused_to_start(site) == "socket path taken"


def test_a_socket_that_does_not_come_out_with_its_mode_is_removed_and_refused(
    site, monkeypatch
):
    monkeypatch.setattr(service_mod.os, "chmod", lambda *args, **kwargs: None)
    previous = os.umask(0)
    try:
        assert refused_to_start(site) == "socket mode"
    finally:
        os.umask(previous)
    assert os.listdir(sock_path(site).parent) == []


@pytest.mark.parametrize("error", [ValueError("x"), NotImplementedError()])
def test_a_system_that_cannot_set_a_mode_without_following_stops_the_service(
    site, monkeypatch, error
):
    def refuses(*args, **kwargs):
        raise error

    monkeypatch.setattr(service_mod.os, "chmod", refuses)
    assert refused_to_start(site) == "socket unusable"
    assert os.listdir(sock_path(site).parent) == []


def test_a_socket_that_cannot_be_bound_stops_the_service(site, monkeypatch):
    def refuses(self, address):
        raise OSError("no")

    monkeypatch.setattr(socket.socket, "bind", refuses)
    assert refused_to_start(site) == "socket unusable"


# -- start, stop and restart -----------------------------------------------------------


def test_starting_and_stopping_are_recorded_and_the_socket_goes(site):
    service = serve(site)
    assert sock_path(site).exists()
    service.stop()
    assert not sock_path(site).exists()
    started, stopped = (
        log_entries(site, "gateway_started")[0],
        log_entries(site, "gateway_stopped")[0],
    )
    assert started["details"]["socket"] == "unix"
    assert started["details"]["access"] == "owner"
    assert stopped["details"] == {"socket": "unix"}
    assert "mac" in started and "mac" in stopped
    assert [e["action"] for e in log_entries(site, "gateway_started", "gateway_stopped")] == [
        "gateway_started", "gateway_stopped",
    ]  # fmt: skip
    assert site.kernel.data_plane.verify_audit_integrity()
    service.stop()  # a second stop does nothing
    assert len(log_entries(site, "gateway_stopped")) == 1


def test_a_service_that_was_never_started_records_no_stop(site):
    service = GatewayService(site.kernel)
    service.stop()
    assert log_entries(site, "gateway_started", "gateway_stopped") == []
    assert not sock_path(site).exists()


def test_a_restart_serves_again_with_the_same_key(site):
    first = serve(site)
    assert get(site, key=site.key)[0] == 200
    first.stop()
    with pytest.raises(OSError):
        connect(site)
    serve(site)
    assert get(site, key=site.key)[0] == 200
    assert len(log_entries(site, "gateway_started")) == 2


def test_a_service_killed_without_stop_leaves_a_socket_the_next_one_replaces(site):
    first = serve(site)
    # The process dies: the listener closes, the file stays.
    first._stopping.set()
    first._thread.join(10)
    first._listener.close()
    assert stat.S_ISSOCK(os.lstat(sock_path(site)).st_mode)
    serve(site)
    assert get(site, key=site.key)[0] == 200


def test_a_start_that_cannot_be_recorded_serves_nothing(site, monkeypatch):
    service = GatewayService(site.kernel)
    site.services.append(service)

    def full(action, resource, details):
        raise OSError("no space left on /secret/path")

    monkeypatch.setattr(site.kernel, "_audit", full)
    with pytest.raises(GatewayError) as caught:
        service.start()
    assert caught.value.reason == "not recorded"
    assert not sock_path(site).exists()
    assert service._thread is None


def test_stop_ends_a_connection_that_is_open(site):
    service = serve(site)
    idle = connect(site)
    time.sleep(0.2)
    began = time.monotonic()
    service.stop()
    assert time.monotonic() - began < 4
    assert read_all(idle) == b""
    idle.close()
    assert not any(t.name.startswith("ngari-gateway") for t in threading.enumerate())


# -- who may connect -------------------------------------------------------------------


def assert_one_401(reply: bytes) -> None:
    assert reply == FIXED_401


def test_a_uid_the_policy_does_not_list_is_refused_with_its_request_unread(
    site, monkeypatch
):
    write_policy(site.store, uids=(ME + 1,))
    service = serve(site)
    started = time.monotonic()
    reply = exchange(site, b"")  # sends nothing: the 401 does not wait for it
    assert reply == FIXED_401 and time.monotonic() - started < 5
    service.stop()
    assert refused(site) == [("uid not allowed", ME, "-", 1)]


def test_with_no_policy_file_nobody_may_connect_not_even_the_kernels_uid(site):
    (site.store / "api_policy.json").unlink()
    service = serve(site)
    assert service.allowed == []
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert refused(site) == [("uid not allowed", ME, "-", 1)]


def test_a_uid_in_the_policy_without_the_gateway_group_is_refused(site):
    write_policy(site.store, groups=("read", "write", "agents"))
    service = serve(site)
    assert service.allowed == []
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert refused(site)[0][0] == "uid not allowed"


def test_the_gateway_group_is_one_of_the_policys_groups(site):
    from core.kernel import api_service

    assert service_mod.POLICY_GROUP == "gateway" in api_service.GROUPS
    assert not any(g == "gateway" for g in api_service.METHODS.values())
    service = serve(site)
    assert service.allowed == [ME]


def test_a_peer_with_no_credentials_is_refused(site, monkeypatch, caplog):
    monkeypatch.setattr(service_mod, "peer_credentials", lambda conn: None)
    service = serve(site)
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert refused(site) == [("no credentials", None, "-", 1)]
    assert [r for r in caplog.records if r.levelname == "ERROR"] == []


def test_the_uid_the_key_is_checked_for_is_the_peers(site, monkeypatch):
    other = ME + 5
    write_policy(site.store, uids=(ME, other))
    monkeypatch.setattr(service_mod, "peer_credentials", lambda conn: (4242, other))
    service = serve(site)
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert refused(site) == [("wrong uid", other, site.record["id"], 1)]


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as another user")
def test_a_process_of_another_user_in_the_group_reaches_the_gateway_by_its_uid(site):
    """Group mode: the directory is open to the group, and the service reads
    the uid of the peer from the operating system."""
    nobody = 65534
    site.store.chmod(0o711)
    (site.store / "run").mkdir(mode=0o711)
    (site.store / "run").chmod(0o711)
    for parent in (site.data, site.tmp, *site.tmp.parents):
        if parent != Path("/") and parent.stat().st_uid == 0:
            parent.chmod(parent.stat().st_mode | 0o001)
    os.environ[service_mod.GROUP_ENV] = str(nobody)
    try:
        write_policy(site.store, uids=(ME, nobody))
        presented, _record = issue(site, uids=[nobody])
        serve(site)
    finally:
        del os.environ[service_mod.GROUP_ENV]
    code = (
        "import os, socket, sys\n"
        f"os.setgroups([]); os.setgid({nobody}); os.setuid({nobody})\n"
        f"fd = os.open({str(sock_path(site).parent)!r}, os.O_PATH)\n"
        "s = socket.socket(socket.AF_UNIX)\n"
        f"s.connect('/proc/self/fd/%d/gateway.sock' % fd)\n"
        f"s.sendall({request(key=presented)!r})\n"
        "data = b''\n"
        "while chunk := s.recv(65536):\n    data += chunk\n"
        "sys.stdout.buffer.write(data)\n"
    )
    import subprocess
    import sys

    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, timeout=60, check=False
    )
    assert done.stdout, done.stderr
    status, _headers, body = split(done.stdout)
    assert (status, json.loads(body)["object"]) == (200, "list"), done.stderr
    service = site.services[-1]
    service.stop()
    listed = log_entries(site, "gateway_models_listed")[0]["details"]
    assert listed["uid"] == nobody


# -- the key and the one 401 -----------------------------------------------------------


def test_a_good_key_lists_models_and_is_recorded(site):
    serve(site)
    status, headers, body = get(site, key=site.key)
    assert status == 200 and headers["content-type"] == "application/json"
    assert headers["connection"] == "close"
    assert int(headers["content-length"]) == len(body)


def bad_key_cases(site) -> dict:
    """Presented keys, and the reason the audit entry gives for each."""
    store = site.store
    revoked, revoked_record = issue(site)
    gateway_keys.revoke(store, revoked_record["id"])
    expired, expired_record = issue(site, hours=1, at=now() - timedelta(hours=3))
    other_uid, other_record = issue(site, uids=[ME + 7])
    same_id = f"ngk_{site.record['id']}_" + "A" * 43
    return {
        "no key": (None, ("no key", "-")),
        "wrong scheme": ("Basic abc", ("bad key", "-")),
        "empty token": ("Bearer ", ("bad key", "-")),
        "malformed": ("Bearer nope", ("malformed", "-")),
        "unknown id": (f"Bearer {a_key()}", ("bad key", "-")),
        "wrong secret": (f"Bearer {same_id}", ("bad key", "-")),
        "revoked": (f"Bearer {revoked}", ("revoked", revoked_record["id"])),
        "expired": (f"Bearer {expired}", ("expired", expired_record["id"])),
        "wrong uid": (f"Bearer {other_uid}", ("wrong uid", other_record["id"])),
    }


def test_every_refusal_is_the_same_401_and_is_recorded_with_its_reason(site):
    cases = bad_key_cases(site)
    service = serve(site)
    for name, (authorization, _expected) in cases.items():
        headers = () if authorization is None else (f"Authorization: {authorization}",)
        sent = request(headers=headers)
        assert exchange(site, sent) == FIXED_401, name
    service.stop()
    expected = Counter(
        (reason, ME, resource) for _name, (_, (reason, resource)) in cases.items()
    )
    assert sorted(refused(site)) == sorted((*k, n) for k, n in expected.items())


@pytest.mark.parametrize("what", ["suspended", "paused", "superseded", "unsponsored"])
def test_a_key_of_an_agent_that_does_not_check_is_refused_with_the_same_401(site, what):
    service = serve(site)
    assert get(site, key=site.key)[0] == 200
    if what == "suspended":
        suspension_path(site.store, "CEO").parent.mkdir(exist_ok=True)
        suspension_path(site.store, "CEO").write_text("{}")
        reason = "suspended"
    elif what == "paused":
        from core.kernel.data_plane.agent_manifest import pause_path

        pause_path(site.store, "CEO").parent.mkdir(parents=True, exist_ok=True)
        pause_path(site.store, "CEO").write_text("{}")
        reason = "paused"
    elif what == "superseded":
        assert sponsor(site.tmp, site.env, "--replace", "--model", "qwen3:32b") == 0
        reason = "superseded"
    else:
        (site.store / "operators" / "jdoe.pem").unlink()
        reason = "not sponsored"
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert refused(site) == [(reason, ME, site.record["id"], 1)]


def test_a_key_with_a_trailing_newline_or_a_second_header_is_refused(site):
    serve(site)
    twice = request(key=site.key, headers=(f"Authorization: Bearer {site.key}",))
    assert split(exchange(site, twice))[0] == 400
    spaced = request(headers=(f"Authorization: Bearer  {site.key}",))
    assert exchange(site, spaced) == FIXED_401
    assert (
        exchange(site, request(headers=(f"Authorization: bearer {site.key}",)))[:12]
        == b"HTTP/1.1 200"
    )


def test_the_refusal_is_the_same_whatever_the_path_and_the_method(site):
    serve(site)
    for method, target in (("GET", "/v1/models"), ("POST", "/v1/chat/completions"),
                           ("DELETE", "/nothing"), ("PUT", "/")):  # fmt: skip
        assert exchange(site, request(method, target)) == FIXED_401


def test_the_secrets_sha256_is_compared_by_the_stores_constant_time_check(
    site, monkeypatch
):
    import hashlib

    seen = []
    real = gateway_keys.hmac.compare_digest

    def spy(a, b):
        seen.append((a, b))
        return real(a, b)

    import data_plane.gateway_keys as flat_keys

    monkeypatch.setattr(flat_keys.hmac, "compare_digest", spy)
    serve(site)
    assert get(site, key=site.key)[0] == 200
    secret = site.key.split("_", 2)[2]
    # The audit MAC is compared with compare_digest too: the key's own
    # comparison is the pair of the secret's SHA-256 and the stored verifier.
    assert (
        hashlib.sha256(secret.encode()).hexdigest(),
        site.record["verifier"],
    ) in seen
    seen.clear()
    assert (
        exchange(site, request(key=f"ngk_{site.record['id']}_" + "A" * 43)) == FIXED_401
    )
    assert any(b == site.record["verifier"] for _a, b in seen)


def test_a_failure_in_the_key_check_that_is_not_named_refuses(site, monkeypatch):
    def broken(self, presented, now=None, *, uid):
        raise RuntimeError("secret /path text")

    import data_plane.gateway_keys as flat_keys

    monkeypatch.setattr(flat_keys.GatewayKeys, "check_key", broken)
    service = serve(site)
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert refused(site) == [("check failed", ME, "-", 1)]
    assert b"secret" not in (site.store / "audit" / "sovereign_audit.log").read_bytes()


def test_a_retired_key_presented_again_revokes_its_successor(site, tmp_path):
    keyfile = tmp_path / "ceo.key"
    keyfile.write_text(site.key + "\n")
    keyfile.chmod(0o600)
    assert gateway_keys.renew(site.store, site.env, str(keyfile)) is not None
    successor = keyfile.read_text().strip()
    service = serve(site)
    assert exchange(site, request(key=successor))[:12] == b"HTTP/1.1 200"
    assert exchange(site, request(key=site.key)) == FIXED_401
    assert exchange(site, request(key=successor)) == FIXED_401
    service.stop()
    assert [r[0] for r in refused(site)] == ["retired", "revoked"] or sorted(
        r[0] for r in refused(site)
    ) == ["retired", "revoked"]
    revoked = log_entries(site, "gateway_key_revoked")
    assert revoked and "mac" in revoked[-1]
    assert site.kernel.data_plane.verify_audit_integrity()


def test_a_key_made_with_a_mint_entry_the_log_does_not_hold_is_refused(site):
    keys = GatewayKeys(site.store, gateway_keys.audit_key(site.store, site.env))
    facts = check_agent(site.store, "CEO")
    presented, record = keys.prepare(
        "CEO", facts["sha256"], [ME], 24, now() + timedelta(days=30),
        facts["not_after"], now(),
    )  # fmt: skip
    held = json.loads(gateway_keys.keys_path(site.store).read_text())
    held["keys"].append(record)
    gateway_keys.keys_path(site.store).write_text(json.dumps(held))
    service = serve(site)
    assert exchange(site, request(key=presented)) == FIXED_401
    service.stop()
    assert refused(site) == [("not recorded", ME, record["id"], 1)]


# -- folded refusals -------------------------------------------------------------------


def test_a_thousand_bad_keys_are_one_audit_entry_with_a_count(site):
    clock = Clock()
    service = serve(site, clock=clock)
    for _ in range(1000):
        assert exchange(site, request(key=a_key())) == FIXED_401
    assert refused(site) == []  # the window has not closed
    service.stop()
    assert refused(site) == [("bad key", ME, "-", 1000)]
    assert len(log_entries(site, "gateway_refused")) == 1
    assert site.kernel.data_plane.verify_audit_integrity()


def test_a_window_that_closes_writes_its_entry_and_the_next_window_starts_again(site):
    clock = Clock()
    service = serve(site, clock=clock)
    for _ in range(3):
        exchange(site, request(key=a_key()))
    assert refused(site) == []
    clock.value += service_mod.FOLD_SECONDS - 1
    service.flush_refusals()
    assert refused(site) == []
    clock.value += 2
    service.flush_refusals()
    assert refused(site) == [("bad key", ME, "-", 3)]
    service.flush_refusals()
    assert len(refused(site)) == 1
    for _ in range(2):
        exchange(site, request(key=a_key()))
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert refused(site) == [("bad key", ME, "-", 3), ("bad key", ME, "-", 2)]


def test_the_accept_loop_writes_a_window_that_has_closed(site):
    clock = Clock()
    serve(site, clock=clock)
    exchange(site, request(key=a_key()))
    clock.value += service_mod.FOLD_SECONDS + 1
    deadline = time.monotonic() + 10
    while not refused(site) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert refused(site) == [("bad key", ME, "-", 1)]


def test_refusals_of_different_reasons_and_keys_are_separate_entries(site):
    cases = bad_key_cases(site)
    service = serve(site)
    for _ in range(4):
        exchange(site, request(key=a_key()))
    for _ in range(2):
        exchange(site, request())
    revoked = cases["revoked"][0].split()[1]
    for _ in range(3):
        exchange(site, request(key=revoked))
    service.stop()
    assert sorted(refused(site)) == sorted(
        [("bad key", ME, "-", 4), ("no key", ME, "-", 2),
         ("revoked", ME, cases["revoked"][1][1], 3)]
    )  # fmt: skip


def test_a_failed_write_keeps_the_counts_for_the_next_window(site, monkeypatch):
    clock = Clock()
    service = serve(site, clock=clock)
    for _ in range(5):
        exchange(site, request(key=a_key()))
    real = site.kernel._audit
    broken = [True]

    def flaky(action, resource, details):
        if broken[0]:
            raise OSError("disk full: /secret/path")
        real(action, resource, details)

    monkeypatch.setattr(site.kernel, "_audit", flaky)
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert refused(site) == []
    broken[0] = False
    service.flush_refusals()
    assert refused(site) == []  # a window from the failure
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert refused(site) == [("bad key", ME, "-", 5)]


def test_the_table_of_a_window_is_bounded_for_what_names_no_key(site):
    table = service_mod._Refusals(Clock(), window=60.0, limit=3)
    for number in range(10):
        table.add("uid not allowed", 1000 + number, "-")
    table.add("bad key", ME, "-")
    taken = {held: count for held, count, _first, _last in table.take(force=True)}
    assert len(taken) <= 5
    assert sum(taken.values()) == 11
    assert taken[("uid not allowed", None, "-")] == 7
    assert table.take(force=True) == []


def test_a_refusal_that_names_a_key_is_never_merged_at_the_limit():
    table = service_mod._Refusals(Clock(), window=60.0, limit=2)
    table.add("uid not allowed", 1, "-")
    table.add("uid not allowed", 2, "-")
    table.add("uid not allowed", 3, "-")
    table.add("revoked", ME, "a" * 32)
    table.add("revoked", ME + 1, "b" * 32)
    table.add("revoked", ME, "a" * 32)
    taken = {held: count for held, count, _first, _last in table.take(force=True)}
    assert taken == {
        ("uid not allowed", 1, "-"): 1,
        ("uid not allowed", 2, "-"): 1,
        ("uid not allowed", None, "-"): 1,
        ("revoked", ME, "a" * 32): 2,
        ("revoked", ME + 1, "b" * 32): 1,
    }


def test_the_window_opens_at_the_first_refusal_and_not_at_the_last():
    clock = Clock()
    table = service_mod._Refusals(clock, window=10.0, wall=clock)
    table.add("bad key", 1, "-")
    clock.value += 9
    table.add("bad key", 1, "-")
    clock.value += 2
    assert table.take() == [(("bad key", 1, "-"), 2, 1000.0, 1009.0)]
    table.add("bad key", 1, "-")
    clock.value += 5
    assert table.take() == []
    table.restore([(("x", 2, "-"), 4, 5.0, 6.0)])
    clock.value += 9
    assert table.take() == []
    clock.value += 2
    assert sorted(table.take()) == [
        (("bad key", 1, "-"), 1, 1011.0, 1011.0),
        (("x", 2, "-"), 4, 5.0, 6.0),
    ]


def test_a_fold_keeps_the_first_and_the_last_time_of_its_refusals():
    wall = Clock()
    table = service_mod._Refusals(Clock(), window=60.0, wall=wall)
    for step in (0, 5, 3):
        wall.value = 2000.0 + step
        table.add("bad key", 1, "-")
    ((held, count, first, last),) = table.take(force=True)
    assert (held, count, first, last) == (("bad key", 1, "-"), 3, 2000.0, 2005.0)
    table.add("x", 1, "-", 2, 50.0, 60.0)
    table.add("x", 1, "-", 1, 40.0, 55.0)
    assert table.take(force=True) == [(("x", 1, "-"), 3, 40.0, 60.0)]


# -- sizes and time --------------------------------------------------------------------


def test_a_body_over_the_limit_is_413_once_the_key_has_passed(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_BODY_BYTES", 1000)
    service = serve(site)
    head = (
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\n"
        f"Authorization: Bearer {site.key}\r\nContent-Length: 1001\r\n\r\n"
    ).encode()
    status, _headers, body = split(exchange(site, head))  # no body sent
    assert status == 413
    assert body == http_mod.error_response(413).body
    service.stop()
    assert refused(site) == [("too large", ME, site.record["id"], 1)]


def test_a_body_over_the_limit_without_a_key_is_the_401_and_not_a_413(
    site, monkeypatch
):
    monkeypatch.setattr(service_mod, "MAX_BODY_BYTES", 1000)
    serve(site)
    head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n"
    assert exchange(site, head) == FIXED_401


def test_a_body_at_the_limit_reaches_the_handler_whole(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_BODY_BYTES", 1000)
    seen = []

    def handler(request, body, caller):
        seen.append(body)
        return flat_http.Response(200, b"{}")

    serve(site, handler=handler)
    body = bytes(range(256)) * 3 + b"x" * 232
    assert len(body) == 1000
    assert (
        split(exchange(site, request("POST", "/v1/x", key=site.key, body=body)))[0]
        == 200
    )
    assert seen == [body]


def test_a_content_length_over_the_parsers_cap_is_413_too(site):
    serve(site)
    head = (
        f"POST / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        f"Content-Length: {http_mod.MAX_BODY_BYTES + 1}\r\n\r\n"
    ).encode()
    assert split(exchange(site, head))[0] == 413


def test_an_oversized_head_is_431_and_recorded(site):
    service = serve(site)
    big = b"GET /v1/models HTTP/1.1\r\nHost: x\r\nX-Fill: " + b"a" * 20000
    status, _h, body = split(exchange(site, big + b"\r\n\r\n"))
    assert status == 431 and body == http_mod.error_response(431).body
    # No end of the head ever arrives: the service answers at the limit.
    status, _h, _b = split(exchange(site, b"GET / HTTP/1.1\r\n" + b"a" * 17000))
    assert status == 431
    service.stop()
    assert refused(site) == [("too large", ME, "-", 2)]


def test_a_head_of_exactly_the_limit_is_read(site):
    serve(site)
    fixed = (
        f"GET /v1/models HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\nX: "
    )
    pad = http_mod.MAX_HEAD_BYTES - len(fixed)
    sent = (fixed + "a" * pad + "\r\n\r\n").encode()
    assert len(sent) - 4 == http_mod.MAX_HEAD_BYTES
    reply = exchange(site, sent)
    assert split(reply)[0] == 400  # the header value is over its own limit
    pad = http_mod.MAX_VALUE_BYTES
    many = "".join(f"X-{n}: {'a' * 200}\r\n" for n in range(60))
    sent = (fixed.replace("X: ", "") + many).encode() + b"\r\n"
    assert split(exchange(site, sent))[0] in (200, 400)


def test_a_head_that_never_ends_is_answered_when_its_time_is_up(site, monkeypatch):
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 0.6)
    service = serve(site)
    with connect(site) as sock:
        sock.sendall(b"GET /v1/models HTTP/1.1\r\nHost: x\r\n")
        began = time.monotonic()
        reply = read_all(sock)
    assert split(reply)[0] == 408
    assert 0.4 < time.monotonic() - began < 5
    service.stop()
    assert refused(site) == [("timeout", ME, "-", 1)]


def test_a_head_sent_a_byte_at_a_time_gets_no_more_time(site, monkeypatch):
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 0.8)
    serve(site)
    sent = b"GET /v1/models HTTP/1.1\r\nHost: x\r\nX-Slow: " + b"a" * 1000
    began = time.monotonic()
    with connect(site) as sock:
        sock.settimeout(5)
        answered = b""
        try:
            for byte in sent:
                sock.sendall(bytes([byte]))
                time.sleep(0.05)
                if time.monotonic() - began > 3:
                    break
        except OSError:
            pass
        answered = read_all(sock)
    assert split(answered)[0] == 408
    assert time.monotonic() - began < 3.5


def test_a_peer_that_connects_and_sends_nothing_is_timed_out_and_freed(
    site, monkeypatch
):
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 0.4)
    service = serve(site)
    with connect(site) as sock:
        assert split(read_all(sock))[0] == 408
    deadline = time.monotonic() + 5
    while service._active and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not service._active


def test_a_peer_that_connects_and_closes_is_not_recorded(site):
    service = serve(site)
    for _ in range(3):
        connect(site).close()
    time.sleep(0.3)
    service.stop()
    assert refused(site) == []


def test_a_body_that_stops_arriving_is_408_after_its_time(site, monkeypatch):
    monkeypatch.setattr(service_mod, "BODY_SECONDS", 0.5)
    service = serve(site)
    head = (
        f"POST /v1/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 10\r\n\r\nabc"
    ).encode()
    with connect(site) as sock:
        sock.sendall(head)
        assert split(read_all(sock))[0] == 408
    service.stop()
    assert refused(site) == [("timeout", ME, site.record["id"], 1)]


def test_a_body_sent_a_byte_at_a_time_gets_no_more_time(site, monkeypatch):
    monkeypatch.setattr(service_mod, "BODY_SECONDS", 1.0)
    service = serve(site)
    head = (
        f"POST /v1/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 100\r\n\r\n"
    ).encode()
    began = time.monotonic()
    with connect(site) as sock:
        sock.settimeout(5)
        sock.sendall(head)
        try:
            while time.monotonic() - began < 3:
                sock.sendall(b"a")  # each byte well inside the time of one read
                time.sleep(0.2)
        except OSError:
            pass
        answered = read_all(sock)
    assert split(answered)[0] == 408
    assert time.monotonic() - began < 2.5
    service.stop()
    assert refused(site) == [("timeout", ME, site.record["id"], 1)]


def test_a_body_cut_short_by_the_peer_is_400(site):
    service = serve(site)
    head = (
        f"POST /v1/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 10\r\n\r\nabc"
    ).encode()
    assert split(exchange(site, head, shut=True))[0] == 400
    service.stop()
    assert refused(site) == [("malformed", ME, site.record["id"], 1)]


def test_a_head_cut_short_by_the_peer_is_400(site):
    service = serve(site)
    assert split(exchange(site, b"GET /v1/mod", shut=True))[0] == 400
    service.stop()
    assert refused(site) == [("malformed", ME, "-", 1)]


def test_expect_100_continue_is_answered_before_the_body_is_read(site):
    seen = []

    def handler(request, body, caller):
        seen.append(body)
        return flat_http.Response(200, b"{}")

    serve(site, handler=handler)
    head = (
        f"POST /v1/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 5\r\nExpect: 100-continue\r\n\r\n"
    ).encode()
    with connect(site) as sock:
        sock.settimeout(10)
        sock.sendall(head)
        assert sock.recv(100) == b"HTTP/1.1 100 Continue\r\n\r\n"
        sock.sendall(b"hello")
        assert split(read_all(sock))[0] == 200
    assert seen == [b"hello"]


def test_expect_100_continue_with_the_body_already_sent_gets_no_100(site):
    serve(site, handler=lambda r, b, c: flat_http.Response(200, b"{}"))
    sent = request("POST", "/v1/x", key=site.key, body=b"hello",
                   headers=("Expect: 100-continue",))  # fmt: skip
    reply = exchange(site, sent)
    assert reply.startswith(b"HTTP/1.1 200")


def wait_for_no_connections(service) -> None:
    deadline = time.monotonic() + 5
    while service._active and time.monotonic() < deadline:
        time.sleep(0.05)
    assert service._active == {} and service._per_uid == {}


def as_uid(monkeypatch, uids):
    """Make the next connection come from uids[0]: a test sets it as it goes."""
    chosen = [uids]
    monkeypatch.setattr(service_mod, "peer_credentials", lambda c: (4242, chosen[0]))
    return chosen


def test_a_uid_cannot_hold_more_connections_than_its_cap_and_another_is_served(
    site, monkeypatch
):
    monkeypatch.setattr(service_mod, "MAX_PER_UID", 2)
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 1.5)
    other = ME + 5
    write_policy(site.store, uids=(ME, other))
    chosen = as_uid(monkeypatch, other)
    presented, _record = issue(site, uids=[other])
    service = serve(site)
    idle = [connect(site) for _ in range(2)]
    time.sleep(0.3)
    assert service._per_uid == {other: 2}
    reply = exchange(site, request(key=presented))
    assert split(reply)[0] == 503
    assert split(reply)[2] == http_mod.error_response(503).body
    chosen[0] = ME
    assert get(site, key=site.key)[0] == 200  # another uid is served
    chosen[0] = other
    for sock in idle:
        assert split(read_all(sock))[0] == 408
        sock.close()
    wait_for_no_connections(service)
    assert get(site, key=presented)[0] == 200  # the places are free again
    service.stop()
    assert ("busy", other, "-", 1) in [r[:4] for r in refused(site)]


def test_the_kernels_own_uid_is_not_held_to_the_cap_of_one_uid(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_PER_UID", 2)
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 1.5)
    service = serve(site)
    idle = [connect(site) for _ in range(5)]
    deadline = time.monotonic() + 5
    while len(service._active) < 5 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert service._per_uid == {ME: 5}
    assert get(site, key=site.key)[0] == 200
    for sock in idle:
        sock.close()
    wait_for_no_connections(service)


def test_the_kernels_own_uid_is_held_to_the_total_and_the_reserve(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_PER_UID", 1)
    monkeypatch.setattr(service_mod, "MAX_CONNECTIONS", 4)
    monkeypatch.setattr(service_mod, "RESERVED_SLOTS", 1)
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 1.5)
    service = serve(site)
    idle = [connect(site) for _ in range(3)]
    deadline = time.monotonic() + 5
    while len(service._active) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert split(exchange(site, request(key=site.key)))[0] == 503  # the last is kept
    for sock in idle:
        sock.close()
    wait_for_no_connections(service)


def test_the_last_places_are_kept_for_a_uid_that_holds_none(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_CONNECTIONS", 4)
    monkeypatch.setattr(service_mod, "RESERVED_SLOTS", 2)
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 1.5)
    second, third = ME + 5, ME + 6
    write_policy(site.store, uids=(ME, second, third))
    uid_of_next = [ME]
    monkeypatch.setattr(
        service_mod, "peer_credentials", lambda conn: (4242, uid_of_next[0])
    )
    presented, _record = issue(site, uids=[third])
    service = serve(site)
    idle = []
    for uid in (ME, second):  # one place each: two are taken
        uid_of_next[0] = uid
        idle.append(connect(site))
        deadline = time.monotonic() + 5
        while len(service._active) < len(idle) and time.monotonic() < deadline:
            time.sleep(0.02)
    assert service._per_uid == {ME: 1, second: 1}
    uid_of_next[0] = ME  # holds one: the two places left are not its
    assert split(exchange(site, request(key=site.key)))[0] == 503
    uid_of_next[0] = third  # holds none: it is served
    assert get(site, key=presented)[0] == 200
    for sock in idle:
        sock.close()
    wait_for_no_connections(service)


def test_the_connections_over_the_total_get_a_503(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(service_mod, "RESERVED_SLOTS", 0)
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 1.5)
    uids = [ME, ME + 1, ME + 2]
    write_policy(site.store, uids=uids)
    uid_of_next = [ME]
    monkeypatch.setattr(
        service_mod, "peer_credentials", lambda conn: (4242, uid_of_next[0])
    )
    service = serve(site)
    idle = []
    for uid in uids[:2]:
        uid_of_next[0] = uid
        idle.append(connect(site))
        deadline = time.monotonic() + 5
        while len(service._active) < len(idle) and time.monotonic() < deadline:
            time.sleep(0.02)
    uid_of_next[0] = uids[2]
    assert split(exchange(site, request(key=site.key)))[0] == 503
    for sock in idle:
        sock.close()
    wait_for_no_connections(service)


def test_a_place_is_given_back_whatever_ends_the_connection(site, monkeypatch):
    monkeypatch.setattr(service_mod, "MAX_PER_UID", 1)
    other = ME + 5
    write_policy(site.store, uids=(ME, other))
    as_uid(monkeypatch, other)
    service = serve(site)
    real = service._converse
    calls = []

    def broken(conn, pid, uid, only_key=None):
        calls.append(uid)
        raise RuntimeError("secret /path text")

    service._converse = broken
    for _ in range(3):  # a cap of 1 would refuse the second if a place leaked
        with connect(site) as sock:
            assert read_all(sock) == b""
        deadline = time.monotonic() + 5
        while service._per_uid and time.monotonic() < deadline:
            time.sleep(0.02)
    assert calls == [other, other, other]
    service._converse = real
    assert split(exchange(site, request(key=a_key())))[0] == 401
    wait_for_no_connections(service)


# -- the HTTP that is refused ----------------------------------------------------------


@pytest.mark.parametrize("name", sorted(BAD_HEADS))
def test_a_request_that_is_not_the_form_accepted_is_a_fixed_400(site, name):
    service = serve(site)
    reply = exchange(site, BAD_HEADS[name])
    status, _headers, body = split(reply)
    assert (status, body) == (400, http_mod.error_response(400).body), name
    service.stop()
    assert refused(site) == [("malformed", ME, "-", 1)]


def test_the_path_is_not_decoded_or_normalised(site):
    serve(site)
    for target in ("/v1/%6Dodels", "/v1/models/", "/v1//models", "/v1/models/.",
                   "/V1/models", "/v1/./models"):  # fmt: skip
        status, _h, body = get(site, target, key=site.key)
        assert (status, body) == (501, http_mod.error_response(501).body), target
    assert get(site, "/v1/models?limit=1", key=site.key)[0] == 200


def test_a_pipelined_request_is_not_served(site):
    served = []

    def handler(request, body, caller):
        served.append((request.path, body))
        return flat_http.Response(200, b'{"n":%d}' % len(served))

    service = serve(site, handler=handler)
    first = request("POST", "/one", key=site.key, body=b"abc")
    second = request("POST", "/two", key=site.key, body=b"def")
    reply = exchange(site, first + second)
    assert reply.count(b"HTTP/1.1") == 1 and split(reply)[2] == b'{"n":1}'
    assert served == [("/one", b"abc")]
    both = request(key=site.key) * 2
    reply = exchange(site, both)
    assert reply.count(b"HTTP/1.1 200") == 1
    service.stop()
    assert len(log_entries(site, "gateway_models_listed")) == 1


def test_every_reply_ends_the_connection(site):
    serve(site)
    with connect(site) as sock:
        sock.settimeout(10)
        sock.sendall(request(key=site.key))
        data = read_all(sock)
        assert data.startswith(b"HTTP/1.1 200")
        assert sock.recv(10) == b""
    _status, headers, _body = split(data)
    assert headers["connection"] == "close"


# -- the models listing ----------------------------------------------------------------


def listed(site, **options) -> list[str]:
    status, _headers, body = get(site, key=site.key, **options)
    assert status == 200
    found = json.loads(body)
    assert found["object"] == "list"
    return [m["id"] for m in found["data"]]


def test_the_listing_gives_the_models_the_manifest_grants_and_the_signed_one_vouches_for(
    site,
):
    serve(site)
    # unsigned:1b is granted and not signed; signed-not-granted:7b is signed
    # and not granted: neither is listed.
    assert listed(site) == ["llama3.1:8b", "qwen3:32b"]
    _status, _h, body = get(site, key=site.key)
    assert json.loads(body)["data"][0] == {
        "id": "llama3.1:8b", "object": "model", "created": 0, "owned_by": "local",
    }  # fmt: skip


def test_an_unsigned_model_is_not_listed_and_a_signed_model_the_agent_lacks_is_not(
    site,
):
    serve(site)
    names = listed(site)
    assert "unsigned:1b" not in names
    assert "signed-not-granted:7b" not in names


def test_with_signing_off_the_listing_is_what_the_manifest_grants(site):
    (site.models_dir / mm.KEY_FILE).unlink()
    serve(site)
    assert listed(site) == GRANTED


def test_with_signing_required_and_no_key_the_listing_is_empty(site, monkeypatch):
    (site.models_dir / mm.KEY_FILE).unlink()
    monkeypatch.setenv(mm.REQUIRE_ENV, "1")
    serve(site, models=mm.ModelPolicy(site.models_dir))
    assert listed(site) == []


def test_a_key_removed_while_the_service_runs_empties_the_listing(site):
    serve(site)
    assert listed(site)
    (site.models_dir / mm.KEY_FILE).unlink()
    assert listed(site) == []


@pytest.mark.parametrize("damage", ["tampered", "other signer", "garbage", "missing"])
def test_a_manifest_that_does_not_check_lists_no_model(site, damage):
    path = site.models_dir / mm.MANIFEST_FILE
    if damage == "tampered":
        text = json.loads(path.read_text())
        text["models"][0]["size"] = 99
        path.write_text(json.dumps(text))
    elif damage == "other signer":
        other = ec.generate_private_key(ec.SECP256R1())
        path.write_text(
            json.dumps(
                mm.sign_manifest(
                    other, [{"name": "qwen3:32b", "sha256": "ab" * 32, "size": 1}]
                )
            )
        )
    elif damage == "garbage":
        path.write_text("{")
    else:
        path.unlink()
    serve(site)
    assert listed(site) == []


def test_a_new_manifest_takes_effect_at_the_next_listing(site):
    serve(site)
    assert "qwen3:32b" in listed(site)
    entries = [{"name": "unsigned:1b", "sha256": "ab" * 32, "size": 1}]
    (site.models_dir / mm.MANIFEST_FILE).write_text(
        json.dumps(mm.sign_manifest(site.owner, entries))
    )
    assert listed(site) == ["unsigned:1b"]


def test_a_version_1_manifest_gets_an_empty_listing(site):
    assert sponsor(site.tmp, site.env, "--replace") == 0
    presented, _record = issue(site)
    serve(site)
    status, _h, body = get(site, key=presented)
    assert status == 200 and json.loads(body)["data"] == []


def test_the_listing_asks_no_engine(site, monkeypatch):
    import requests

    def never(*args, **kwargs):
        raise AssertionError("an engine was asked")

    monkeypatch.setattr(requests.sessions.Session, "request", never)
    monkeypatch.setattr(socket, "create_connection", never)
    serve(site)
    assert listed(site) == ["llama3.1:8b", "qwen3:32b"]


def test_a_manifest_that_changes_between_the_key_and_the_list_refuses(
    site, monkeypatch
):
    service = serve(site)
    real = service_mod.check_agent
    calls = []

    def changing(store, agent, now=None):
        calls.append(agent)
        facts = real(store, agent, now)
        if calls:
            facts = {**facts, "sha256": "0" * 64}
        return facts

    monkeypatch.setattr(service_mod, "check_agent", changing)
    assert exchange(site, request(key=site.key)) == FIXED_401
    monkeypatch.setattr(service_mod, "check_agent", real)

    def failing(store, agent, now=None):
        raise RuntimeError("x")

    calls.clear()
    monkeypatch.setattr(
        service_mod, "check_agent",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")),
    )  # fmt: skip
    assert exchange(site, request(key=site.key)) == FIXED_401
    service.stop()
    assert sorted(r[0] for r in refused(site)) == ["not sponsored", "superseded"]


def test_a_granted_listing_is_recorded_under_the_agent_without_a_model_name(site):
    service = serve(site)
    listed(site)
    service.stop()
    (entry,) = log_entries(site, "gateway_models_listed")
    facts = check_agent(site.store, "CEO")
    assert entry["actor"] == "agent:CEO" and entry["resource"] == "CEO"
    assert "mac" in entry
    assert entry["details"] == {
        "key": site.record["id"], "uid": ME, "pid": os.getpid(), "count": 2,
        "sponsor": facts["sponsor"], "manifest": facts["sha256"],
    }  # fmt: skip
    raw = (site.store / "audit" / "sovereign_audit.log").read_text()
    assert "qwen3" not in raw and "llama3" not in raw


def test_a_listing_that_cannot_be_recorded_is_not_given(site, monkeypatch):
    serve(site)

    def full(action, resource, details):
        raise OSError("no space left on /secret/path")

    monkeypatch.setattr(site.kernel, "_audit", full)
    status, _headers, body = get(site, key=site.key)
    assert (status, body) == (503, http_mod.error_response(503).body)


def test_the_actor_of_a_listing_does_not_stay_set(site):
    serve(site)
    listed(site)
    assert site.kernel._acting.get() is None


# -- what is not the listing: the handler's --------------------------------------------


@pytest.mark.parametrize(
    ("method", "target"),
    [("POST", "/v1/chat/completions"), ("POST", "/v1/completions"),
     ("GET", "/v1/chat/completions"), ("DELETE", "/v1/models"), ("POST", "/v1/models"),
     ("GET", "/"), ("GET", "/anything"), ("HEAD", "/v1/models"), ("OPTIONS", "/v1/models")],
)  # fmt: skip
def test_any_other_request_with_a_good_key_is_the_fixed_501(site, method, target):
    serve(site)
    body = b"{}" if method == "POST" else b""
    reply = exchange(site, request(method, target, key=site.key, body=body))
    status, headers, got = split(reply)
    assert (status, got) == (501, http_mod.error_response(501).body)
    assert got == b'{"error":{"message":"not implemented","type":"gateway_error"}}'
    assert headers["connection"] == "close"


def test_the_handler_is_given_the_request_the_body_and_who_called(site):
    seen = []

    def handler(request, body, caller):
        seen.append((request, body, caller))
        return flat_http.Response(201, b"made", "text/plain")

    serve(site, handler=handler)
    reply = exchange(site, request("POST", "/v1/chat/completions?x=1", key=site.key,
                                   body=b'{"a":1}'))  # fmt: skip
    status, headers, body = split(reply)
    assert (status, body, headers["content-type"]) == (201, b"made", "text/plain")
    ((got, sent, caller),) = seen
    assert (got.method, got.path, got.query) == ("POST", "/v1/chat/completions", "x=1")
    assert got.headers["authorization"] == f"Bearer {site.key}"
    assert sent == b'{"a":1}'
    assert (caller.key, caller.agent, caller.uid, caller.pid) == (
        site.record["id"],
        "CEO",
        ME,
        os.getpid(),
    )
    assert caller.manifest_sha256 == check_agent(site.store, "CEO")["sha256"]
    assert site.key not in repr(caller)


def test_the_handler_is_not_asked_for_the_listing_or_for_a_refused_request(site):
    seen = []
    serve(site, handler=lambda r, b, c: seen.append(r) or flat_http.Response(200, b""))
    listed(site)
    exchange(site, request("POST", "/x", key=a_key()))
    exchange(site, request("POST", "/x"))
    assert seen == []


@pytest.mark.parametrize("gives", ["raises", "nothing", "a string"])
def test_a_handler_that_fails_gets_the_fixed_500(site, gives, caplog):
    def handler(request, body, caller):
        if gives == "raises":
            raise RuntimeError("secret /path text")
        return None if gives == "nothing" else "text"

    serve(site, handler=handler)
    status, _h, body = split(exchange(site, request("POST", "/x", key=site.key)))
    assert (status, body) == (500, http_mod.error_response(500).body)
    assert "secret" not in caplog.text
    assert get(site, key=site.key)[0] == 200  # the service goes on


# -- nothing of a key, a payload or an error is written --------------------------------


def test_no_key_secret_and_no_verifier_is_in_the_log_the_audit_log_or_a_reply(
    site, caplog
):
    caplog.set_level("DEBUG")
    bad = [a_key() for _ in range(3)]
    service = serve(site)
    replies = [exchange(site, request(key=k)) for k in bad]
    replies.append(exchange(site, request(key=site.key)))
    service.stop()
    secret = site.key.split("_", 2)[2]
    watched = [secret, site.record["verifier"], *(k.split("_", 2)[2] for k in bad)]
    audit = (site.store / "audit" / "sovereign_audit.log").read_text()
    for text in (audit, caplog.text, b"".join(replies).decode(errors="replace")):
        for word in watched:
            assert word not in text


def test_a_body_is_not_written_to_the_audit_log_or_the_log(site, caplog):
    caplog.set_level("DEBUG")
    serve(site)
    exchange(site, request("POST", "/v1/chat/completions", key=site.key,
                           body=b'{"prompt": "marker-prompt-text"}'))  # fmt: skip
    exchange(site, request("POST", "/v1/chat/completions", key=a_key(),
                           body=b'{"prompt": "marker-prompt-text"}'))  # fmt: skip
    audit = (site.store / "audit" / "sovereign_audit.log").read_text()
    assert "marker-prompt-text" not in audit + caplog.text


def test_a_key_in_the_target_or_a_header_value_is_not_recorded(site):
    service = serve(site)
    bad = a_key()
    exchange(site, request("GET", f"/{bad}", key=bad, headers=(f"X-Key: {bad}",)))
    service.stop()
    assert (
        bad.split("_", 2)[2]
        not in (site.store / "audit" / "sovereign_audit.log").read_text()
    )


def test_the_log_stays_verifiable_after_every_kind_of_entry(site):
    cases = bad_key_cases(site)
    service = serve(site)
    for authorization, _expected in cases.values():
        headers = () if authorization is None else (f"Authorization: {authorization}",)
        exchange(site, request(headers=headers))
    listed(site)
    exchange(site, BAD_HEADS["no host"])
    service.stop()
    assert site.kernel.data_plane.verify_audit_integrity()
    for entry in log_entries(site, "gateway_started", "gateway_stopped",
                             "gateway_models_listed", "gateway_refused"):  # fmt: skip
        assert "mac" in entry


# -- the claims the page makes ---------------------------------------------------------


def test_the_limits_the_page_gives_are_the_ones_in_the_code():
    for text in (
        f"| Head of a request (request line and headers) | {http_mod.MAX_HEAD_BYTES} bytes |",
        f"| Headers | {http_mod.MAX_HEADERS} |",
        f"| Target | {http_mod.MAX_TARGET_BYTES} bytes |",
        f"| One header value | {http_mod.MAX_VALUE_BYTES} bytes |",
        f"| Body | {http_mod.MAX_BODY_BYTES} bytes |",
        f"| Time to send the head | {service_mod.HEAD_SECONDS:g} seconds |",
        f"| Connections a user id other than the kernel's holds at once | {service_mod.MAX_PER_UID} |",
        f"| Places kept for a user id that holds no connection | {service_mod.RESERVED_SLOTS} |",
        f"| Time to send the body | {service_mod.BODY_SECONDS:g} seconds |",
        f"| Time to take a reply | {service_mod.WRITE_SECONDS:g} seconds |",
        f"| Connections served at once | {service_mod.MAX_CONNECTIONS} |",
        f"| Window of the refusal entries | {service_mod.FOLD_SECONDS:g} seconds |",
        f"| Refusals held in a window | {service_mod.MAX_FOLDED} |",
    ):
        assert text in DOC, text
    assert "up to 30 seconds for each of its two threads" in DOC
    assert (
        "\nSTOP_SECONDS = 30.0\n"
        in (ROOT / "core/kernel/gateway/service.py").read_text()
    )


def test_every_refusal_reason_is_on_the_page_and_every_page_reason_is_real():
    table = DOC.split("## Refusal reasons", 1)[1].split(" ## ", 1)[0]
    documented = set(re.findall(r"\| `([^`]+)` \|", table))
    assert documented == set(service_mod.REFUSAL_REASONS)


def test_every_gateway_action_and_its_details_are_on_the_audit_page():
    section = AUDIT_DOC.split("## Gateway service entries", 1)[1].split(" ## ", 1)[0]
    for action, details in {
        "gateway_started": ("socket", "access"),
        "gateway_stopped": ("socket",),
        "gateway_models_listed": ("key", "uid", "pid", "count", "sponsor", "manifest"),
        "gateway_refused": ("reason", "uid", "count", "first", "last"),
    }.items():
        assert f"`{action}`" in section
        for name in details:
            assert f"`{name}`" in section, (action, name)


def test_the_page_names_the_group_the_variable_and_the_status_words():
    for text in (
        "`gateway`", "`NGARI_GATEWAY_GROUP`", "`GET /v1/models`", "501", "401", "413",
        "431", "408", "503", "not a network boundary", "not for a signal handler",
        "the cap protects only other user ids", "not from the connect",
        "over the 4 one user id other than the kernel's own may hold",
    ):  # fmt: skip
        assert text in DOC, text
    assert service_mod.GROUP_ENV == "NGARI_GATEWAY_GROUP"


def test_a_running_gateway_holds_no_tcp_listener_or_udp_socket(site):
    import importlib

    claims = importlib.import_module("test_security_claims")
    serve(site)
    for _ in range(3):
        assert get(site, key=site.key)[0] == 200
        assert exchange(site, request(key=a_key())) == FIXED_401
    assert claims._network_sockets(os.getpid()) == []
    assert stat.S_ISSOCK(os.lstat(sock_path(site)).st_mode)


# -- what the page says of the policy, the group and the start ------------------------


def test_the_api_service_refuses_a_run_directory_the_group_can_search(
    site, monkeypatch
):
    from core.kernel.api_service import ApiService, ApiServiceError

    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    serve(site)
    (site.store / "run").chmod(0o710)
    with pytest.raises(ApiServiceError) as caught:
        ApiService(site.kernel)
    assert caught.value.reason == "directory mode"


def test_the_policy_is_read_when_the_service_is_built(site):
    service = serve(site)
    write_policy(site.store, uids=(ME + 1,))
    assert exchange(site, request(key=site.key))[:12] == b"HTTP/1.1 200"
    assert service.allowed == [ME]


def test_a_group_the_kernels_user_cannot_give_files_to_stops_the_service(
    site, monkeypatch
):
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))

    def refuses(fd, uid, gid):
        raise PermissionError("not a member")

    monkeypatch.setattr(service_mod.os, "fchown", refuses)
    assert refused_to_start(site) == "directory unusable"
    assert not (site.store / "run" / "gateway").exists()  # not left to be refused
    monkeypatch.undo()
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    serve(site)  # the next start works


def test_the_mode_is_set_on_the_bound_name_and_never_through_a_link(site, monkeypatch):
    make_directories(site)
    target = site.store / "target"
    target.write_bytes(b"")
    target.chmod(0o644)
    chmod = os.chmod

    def swap(name, mode, **kwargs):
        os.unlink(name, dir_fd=kwargs["dir_fd"])
        os.symlink(str(target), name, dir_fd=kwargs["dir_fd"])
        chmod(name, mode, **kwargs)

    monkeypatch.setattr(service_mod.os, "chmod", swap)
    assert refused_to_start(site) == "socket unusable"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert os.listdir(sock_path(site).parent) == []


def test_the_group_is_set_on_the_bound_name_and_never_through_a_link(site, monkeypatch):
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    (site.store / "run").mkdir(mode=0o700)
    target = site.store / "target"
    target.write_bytes(b"")
    chown = os.chown
    calls = []

    def swap(name, uid, gid, **kwargs):
        calls.append(kwargs)
        os.unlink(name, dir_fd=kwargs["dir_fd"])
        os.symlink(str(target), name, dir_fd=kwargs["dir_fd"])
        chown(name, uid, gid, **kwargs)

    monkeypatch.setattr(service_mod.os, "chown", swap)
    refused_to_start(site)
    assert calls and calls[0]["follow_symlinks"] is False
    assert target.stat().st_gid == os.stat(site.store).st_gid


def test_every_reason_the_service_does_not_start_is_in_the_pages_table():
    import ast

    table = DOC.split("| Reason the service does not start |", 1)[1].split(" ## ", 1)[0]
    documented = set(re.findall(r"\| `([^`]+)` \|", table))
    tree = ast.parse(Path(service_mod.__file__).read_text())
    raised = {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", None) == "GatewayError"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    }
    assert raised <= documented
    # Two come from the API service's own check of the name under the socket.
    assert documented == raised | {"socket path taken", "socket in use"}


def test_a_request_with_a_wrong_expectation_is_not_told_to_continue(site):
    serve(site)
    head = (
        b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
        b"Expect: 100-continue\r\n\r\n"
    )
    assert exchange(site, head) == FIXED_401  # no key: no 100 Continue
    head = head.replace(
        b"Host: x", f"Host: x\r\nAuthorization: Bearer {a_key()}".encode()
    )
    assert exchange(site, head) == FIXED_401


def test_a_content_length_of_zero_and_an_absent_one_read_no_body(site):
    seen = []

    def handler(request, body, caller):
        seen.append(body)
        return flat_http.Response(200, b"{}")

    serve(site, handler=handler)
    exchange(site, request("POST", "/x", key=site.key))
    exchange(site, request("GET", "/x", key=site.key))
    assert seen == [b"", b""]


# -- failures of the machinery around a connection ---------------------------------------


class Stub:
    """What a connection offers the service: scripted reads, recorded sends."""

    def __init__(self, *reads):
        self.reads = list(reads)
        self.sent = []
        self.timeouts = []
        self.shut = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def recv(self, count):
        item = self.reads.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def sendall(self, data):
        self.sent.append(data)

    def shutdown(self, how):
        self.shut.append(how)


def a_service(site) -> GatewayService:
    service = GatewayService(site.kernel)
    site.services.append(service)
    return service


def test_a_connection_that_fails_before_the_head_is_over_ends_quietly(site):
    service = a_service(site)
    assert service._read_head(Stub(OSError("reset"))) is None
    assert service._read_head(Stub(b"")) is None
    with pytest.raises(flat_http.HttpError) as caught:
        service._read_head(Stub(b"GET / HT", b""))
    assert (caught.value.status, caught.value.reason) == (400, "malformed")
    with pytest.raises(flat_http.HttpError) as caught:
        service._read_head(Stub(TimeoutError()))
    assert (caught.value.status, caught.value.reason) == (408, "timeout")


def test_the_head_is_read_in_pieces_and_what_follows_it_is_kept(site):
    service = a_service(site)
    stub = Stub(b"GET /v1/models HTT", b"P/1.1\r\nHost: x\r\n\r", b"\nBODY")
    parsed, rest = service._read_head(stub)
    assert (parsed.path, rest) == ("/v1/models", b"BODY")
    assert all(0 < t <= service_mod.HEAD_SECONDS for t in stub.timeouts)
    assert stub.timeouts == sorted(stub.timeouts, reverse=True)


def test_the_body_is_read_in_pieces_and_only_as_far_as_its_length(site):
    service = a_service(site)
    parsed = flat_http.parse_head(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 6")
    assert service._read_body(Stub(b"ef", b"ghij"), parsed, b"abcd") == b"abcdef"
    assert service._read_body(Stub(), parsed, b"abcdefgh") == b"abcdef"
    assert (
        service._read_body(
            Stub(), flat_http.parse_head(b"GET / HTTP/1.1\r\nHost: x"), b"xyz"
        )
        == b""
    )
    for reads, status in (([b""], 400), ([OSError("x")], 400), ([TimeoutError()], 408)):
        with pytest.raises(flat_http.HttpError) as caught:
            service._read_body(Stub(*reads), parsed, b"abc")
        assert caught.value.status == status


def test_a_reply_a_peer_does_not_take_is_dropped_without_an_error(site):
    service = a_service(site)

    class Gone(Stub):
        def sendall(self, data):
            raise BrokenPipeError

    gone = Gone()
    service._send(gone, flat_http.Response(200, b"{}"))
    assert gone.timeouts == [service_mod.WRITE_SECONDS]
    ok = Stub()
    service._send(ok, flat_http.Response(200, b"{}"))
    assert ok.sent[0].startswith(b"HTTP/1.1 200") and ok.shut == [socket.SHUT_WR]


def test_an_accept_that_fails_is_logged_once_and_tried_again(site, caplog):
    service = GatewayService(site.kernel)
    site.services.append(service)
    real = service._listener
    failures = [OSError("a"), OSError("b")]

    class Flaky:
        def accept(self):
            if failures:
                raise failures.pop(0)
            return real.accept()

        def __getattr__(self, name):
            return getattr(real, name)

    service._listener = Flaky()
    caplog.set_level("INFO")
    service.start()
    deadline = time.monotonic() + 10
    while failures and time.monotonic() < deadline:
        time.sleep(0.05)
    assert get(site, key=site.key)[0] == 200
    warnings = [r for r in caplog.records if "cannot be accepted" in r.message]
    assert len(warnings) == 1
    assert any("accepted again" in r.message for r in caplog.records)


def test_a_connection_that_breaks_the_admission_is_closed_and_the_service_goes_on(
    site, caplog
):
    service = serve(site)
    real = service._admit
    broken = [True]

    def admit(conn):
        if broken[0]:
            broken[0] = False
            raise RuntimeError("secret /path text")
        real(conn)

    service._admit = admit
    with connect(site) as sock:
        assert read_all(sock) == b""
    assert "secret" not in caplog.text
    assert get(site, key=site.key)[0] == 200


def test_a_thread_that_cannot_start_frees_its_place_and_closes_the_connection(
    site, monkeypatch
):
    service = serve(site)
    real = threading.Thread.start
    failing = [True]

    def start(self):
        if failing[0] and self.name == "ngari-gateway-connection":
            failing[0] = False
            raise RuntimeError("can't start new thread")
        real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with connect(site) as sock:
        assert read_all(sock) == b""
    assert get(site, key=site.key)[0] == 200
    deadline = time.monotonic() + 5
    while service._active and time.monotonic() < deadline:
        time.sleep(0.05)
    assert service._active == {} and service._per_uid == {}


def test_a_connection_whose_thread_fails_is_closed_and_frees_its_place(site, caplog):
    service = serve(site)

    def broken(conn, pid, uid):
        raise RuntimeError("secret /path text")

    service._converse = broken
    with connect(site) as sock:
        assert read_all(sock) == b""
    assert "secret" not in caplog.text
    del service._converse
    assert get(site, key=site.key)[0] == 200
    deadline = time.monotonic() + 5
    while service._active and time.monotonic() < deadline:
        time.sleep(0.05)
    assert service._active == {}


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to run as another user")
def test_a_process_of_another_user_the_policy_does_not_list_is_refused_by_its_uid(site):
    nobody = 65534
    site.store.chmod(0o711)
    (site.store / "run").mkdir(mode=0o711)
    (site.store / "run").chmod(0o711)
    for parent in (site.data, site.tmp, *site.tmp.parents):
        if parent != Path("/") and parent.stat().st_uid == 0:
            parent.chmod(parent.stat().st_mode | 0o001)
    os.environ[service_mod.GROUP_ENV] = str(nobody)
    try:
        service = serve(site)  # the policy lists only the kernel's own uid
    finally:
        del os.environ[service_mod.GROUP_ENV]
    code = (
        "import os, socket, sys\n"
        f"os.setgroups([]); os.setgid({nobody}); os.setuid({nobody})\n"
        f"fd = os.open({str(sock_path(site).parent)!r}, os.O_PATH)\n"
        "s = socket.socket(socket.AF_UNIX)\n"
        "s.connect('/proc/self/fd/%d/gateway.sock' % fd)\n"
        "data = b''\n"
        "while chunk := s.recv(65536):\n    data += chunk\n"
        "sys.stdout.buffer.write(data)\n"
    )
    import subprocess
    import sys

    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, timeout=60, check=False
    )
    assert done.stdout == FIXED_401, done.stderr
    service.stop()
    assert refused(site) == [("uid not allowed", nobody, "-", 1)]


def test_stop_does_not_wait_for_the_accept_poll(site, monkeypatch):
    monkeypatch.setattr(service_mod, "ACCEPT_POLL_SECONDS", 30.0)
    service = serve(site)
    time.sleep(0.2)
    began = time.monotonic()
    service.stop()
    assert time.monotonic() - began < 2
    assert service._thread is not None and not service._thread.is_alive()


# -- the details of the directory, the window, the read and the audit write ---------------


def test_a_directory_of_another_user_is_not_given_a_mode(site, monkeypatch):
    make_directories(site)
    folder = sock_path(site).parent
    real = os.fstat
    inode = os.stat(folder).st_ino

    def other_owner(fd):
        status = real(fd)
        if stat.S_ISDIR(status.st_mode) and status.st_ino == inode:
            return types.SimpleNamespace(
                st_mode=status.st_mode, st_uid=ME + 1, st_gid=status.st_gid
            )
        return status

    calls = []
    monkeypatch.setattr(service_mod.os, "fstat", other_owner)
    monkeypatch.setattr(service_mod.os, "fchmod", lambda *a: calls.append(("mode", a)))
    monkeypatch.setattr(service_mod.os, "fchown", lambda *a: calls.append(("own", a)))
    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    assert refused_to_start(site) == "directory owner"
    assert calls == []


def test_a_directory_that_does_not_take_its_mode_stops_the_service(site, monkeypatch):
    monkeypatch.setattr(service_mod.os, "fchmod", lambda *a: None)
    folder = site.store / "run" / "gateway"
    (site.store / "run").mkdir(mode=0o700)
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    assert refused_to_start(site) == "directory mode"


def test_the_directory_is_made_owner_only_from_the_start(site, monkeypatch):
    seen = []
    real = os.fchmod

    def spy(fd, mode):
        seen.append(stat.S_IMODE(os.fstat(fd).st_mode))
        real(fd, mode)

    monkeypatch.setattr(service_mod.os, "fchmod", spy)
    previous = os.umask(0)
    try:
        serve(site)
    finally:
        os.umask(previous)
    assert seen == [0o700]


def test_a_refusal_already_in_the_window_is_counted_under_itself_at_the_limit():
    table = service_mod._Refusals(Clock(), window=60.0, limit=2)
    table.add("uid not allowed", 1, "-")
    table.add("uid not allowed", 2, "-")
    for _ in range(3):
        table.add("uid not allowed", 1, "-")
    table.add("uid not allowed", 3, "-")
    taken = {held: count for held, count, _first, _last in table.take(force=True)}
    assert taken == {
        ("uid not allowed", 1, "-"): 4,
        ("uid not allowed", 2, "-"): 1,
        ("uid not allowed", None, "-"): 1,
    }


def test_a_window_is_closed_when_exactly_its_time_has_passed():
    clock = Clock()
    table = service_mod._Refusals(clock, window=10.0)
    table.add("bad key", 1, "-")
    clock.value += 10.0
    ((held, count, _first, _last),) = table.take()
    assert (held, count) == (("bad key", 1, "-"), 1)


def test_a_connection_that_comes_as_the_service_stops_is_closed_not_served(site):
    service = a_service(site)
    served = []

    class Late:
        closed = False

        def close(self):
            self.closed = True

    late = Late()

    class Listener:
        def accept(self):
            service._stopping.set()
            return late, None

    real = service._listener
    service._listener = Listener()
    service._admit = lambda conn: served.append(conn)
    service._serve()
    assert late.closed and served == []
    service._listener = real


def test_stop_waits_for_a_request_that_is_being_answered(site):
    entered, release, finished = threading.Event(), threading.Event(), []

    def handler(request, body, caller):
        entered.set()
        release.wait(10)
        finished.append(True)
        return flat_http.Response(200, b"{}")

    service = serve(site, handler=handler)
    sock = connect(site)
    sock.sendall(request("POST", "/x", key=site.key))
    assert entered.wait(10)
    threading.Timer(0.5, release.set).start()
    service.stop()
    assert finished == [True]
    sock.close()


def test_a_run_of_accept_failures_is_logged_again_after_the_service_recovers(
    site, caplog
):
    service = GatewayService(site.kernel)
    site.services.append(service)
    real = service._listener
    failures = [OSError("a")]

    class Flaky:
        def accept(self):
            if failures:
                raise failures.pop(0)
            return real.accept()

        def __getattr__(self, name):
            return getattr(real, name)

    service._listener = Flaky()
    caplog.set_level("INFO")
    service.start()
    assert get(site, key=site.key)[0] == 200
    failures.append(OSError("b"))
    deadline = time.monotonic() + 10
    while failures and time.monotonic() < deadline:
        get(site, key=site.key)
        time.sleep(0.05)
    assert get(site, key=site.key)[0] == 200
    warnings = [r for r in caplog.records if "cannot be accepted" in r.message]
    again = [r for r in caplog.records if "accepted again" in r.message]
    assert len(warnings) == 2 and len(again) == 2


def test_a_peer_that_connects_and_closes_is_not_an_error(site, caplog):
    service = serve(site)
    for _ in range(3):
        connect(site).close()
    time.sleep(0.3)
    assert get(site, key=site.key)[0] == 200
    service.stop()
    assert [r for r in caplog.records if r.levelname == "ERROR"] == []


def test_the_head_limit_is_checked_without_waiting_for_the_last_byte(site, monkeypatch):
    monkeypatch.setattr(service_mod, "HEAD_SECONDS", 2.0)
    serve(site)
    over = _head_of(http_mod.MAX_HEAD_BYTES + 1) + b"\r\n\r"
    began = time.monotonic()
    with connect(site) as sock:
        sock.sendall(over)
        assert split(read_all(sock))[0] == 431
    assert time.monotonic() - began < 1.0


def test_a_head_of_the_limit_whose_last_byte_comes_late_is_read(site):
    serve(site)
    head = _head_of(http_mod.MAX_HEAD_BYTES) + b"\r\n\r\n"
    with connect(site) as sock:
        sock.sendall(head[:-1])
        time.sleep(0.3)
        sock.sendall(head[-1:])
        assert read_all(sock) == FIXED_401  # no key: parsed, and refused as that


def test_a_read_at_the_deadline_is_late(monkeypatch):
    monkeypatch.setattr(service_mod.time, "monotonic", lambda: 100.0)
    with pytest.raises(flat_http.HttpError) as caught:
        GatewayService._receive(Stub(b"data"), 100.0)
    assert caught.value.status == 408


def test_a_body_sent_late_gets_no_100_continue_when_it_was_not_asked_for(site):
    serve(site, handler=lambda r, b, c: flat_http.Response(200, b"{}"))
    head = (
        f"POST /x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 5\r\n\r\n"
    ).encode()
    with connect(site) as sock:
        sock.sendall(head)
        time.sleep(0.3)
        sock.sendall(b"hello")
        assert read_all(sock).startswith(b"HTTP/1.1 200")


def test_a_body_in_pieces_stops_at_its_length_and_the_next_request_is_not_read(site):
    seen = []

    def handler(request, body, caller):
        seen.append(body)
        return flat_http.Response(200, b"{}")

    serve(site, handler=handler)
    head = (
        f"POST /x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {site.key}\r\n"
        "Content-Length: 6\r\n\r\nabc"
    ).encode()
    with connect(site) as sock:
        sock.sendall(head)
        time.sleep(0.3)
        sock.sendall(b"def" + request("POST", "/two", key=site.key, body=b"zzz"))
        assert read_all(sock).count(b"HTTP/1.1 200") == 1
    assert seen == [b"abcdef"]


def test_the_listing_is_sorted_by_name_whatever_order_the_manifest_gives(
    site, monkeypatch
):
    service = serve(site)
    real = service_mod.check_agent

    def reversed_models(store, agent, now=None):
        facts = real(store, agent, now)
        permissions = {**facts["permissions"], "models": ["qwen3:32b", "llama3.1:8b"]}
        return {**facts, "permissions": permissions}

    monkeypatch.setattr(service_mod, "check_agent", reversed_models)
    assert listed(site) == ["llama3.1:8b", "qwen3:32b"]
    service.stop()


def test_an_entry_as_an_agent_leaves_nobody_acting_and_waits_for_the_call_lock(site):
    service = a_service(site)
    kernel = site.kernel
    assert service._record("gateway_models_listed", "CEO", {"count": 0}, actor="CEO")
    assert kernel._acting.get() is None
    (entry,) = log_entries(site, "gateway_models_listed")
    assert entry["actor"] == "agent:CEO"
    held, release, done = threading.Event(), threading.Event(), threading.Event()

    def hold():
        with kernel._call_lock:
            held.set()
            release.wait(10)

    holder = threading.Thread(target=hold)
    holder.start()
    assert held.wait(10)
    writer = threading.Thread(
        target=lambda: (service._record("gateway_started", "gateway", {}), done.set())
    )
    writer.start()
    assert not done.wait(0.5)
    release.set()
    assert done.wait(10)
    holder.join(10)
    writer.join(10)


@pytest.mark.parametrize(
    "error", [OSError("x"), RuntimeError("x"), ValueError("x"), TypeError("x")]
)
def test_an_entry_that_cannot_be_written_for_any_reason_is_not_written_and_stops_the_service(
    site, monkeypatch, error
):
    service = a_service(site)

    def broken(action, resource, details):
        raise error

    monkeypatch.setattr(site.kernel, "_audit", broken)
    assert service._record("gateway_started", "gateway", {}) is False
    assert service._outage.stopped is True


def test_the_gateway_serves_with_air_gap_mode_on(site, monkeypatch):
    monkeypatch.setenv("NGARI_AIR_GAP", "1")
    serve(site)
    assert get(site, key=site.key)[0] == 200
    assert exchange(site, request(key=a_key())) == FIXED_401


# -- the stop, the writer of refusals, who acts, the threads' context -------------------


def log_actions(site) -> list[str]:
    log = site.store / "audit" / "sovereign_audit.log"
    return [json.loads(line)["action"] for line in log.read_text().splitlines()]


def test_gateway_stopped_is_the_last_entry_and_a_late_connection_adds_none(
    site, monkeypatch
):
    monkeypatch.setattr(service_mod, "STOP_SECONDS", 0.3)
    entered, release, late = threading.Event(), threading.Event(), []
    holder = []

    def handler(request, body, caller):
        entered.set()
        release.wait(10)
        late.append(
            holder[0]._record("gateway_models_listed", "CEO", {"count": 0}, actor="CEO")
        )
        late.append(holder[0]._record("gateway_refused", "-", {}))
        return flat_http.Response(200, b"{}")

    service = serve(site, handler=handler)
    holder.append(service)
    exchange_thread = threading.Thread(
        target=exchange, args=(site, request("POST", "/x", key=site.key))
    )
    exchange_thread.start()
    assert entered.wait(10)
    exchange(site, request(key=a_key()))  # a refusal waiting to be written
    service.stop()  # gives up on the handler after 0.3 seconds
    release.set()
    exchange_thread.join(10)
    deadline = time.monotonic() + 5
    while len(late) < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert late == [False, False]
    actions = log_actions(site)
    assert actions[-1] == "gateway_stopped"
    assert actions.count("gateway_stopped") == 1
    assert actions[-2] == "gateway_refused"  # written before the stop entry
    assert "gateway_models_listed" not in actions


def test_two_stops_at_once_close_the_service_once(site):
    service = serve(site)
    errors, gate = [], threading.Barrier(2)

    def stopper():
        gate.wait(5)
        try:
            service.stop()
        except BaseException as exc:  # noqa: BLE001 - the test reports it
            errors.append(exc)

    threads = [threading.Thread(target=stopper) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert errors == []
    assert log_actions(site).count("gateway_stopped") == 1


def test_a_wait_for_the_call_lock_does_not_stop_connections_being_taken(
    site, monkeypatch
):
    clock = Clock()
    monkeypatch.setattr(service_mod, "FLUSH_POLL_SECONDS", 0.05)
    service = serve(site, clock=clock)
    assert exchange(site, request(key=a_key())) == FIXED_401
    clock.value += service_mod.FOLD_SECONDS + 1  # the window is due
    held, release = threading.Event(), threading.Event()

    def hold():
        with site.kernel._call_lock:
            held.set()
            release.wait(10)

    holder = threading.Thread(target=hold)
    holder.start()
    assert held.wait(10)
    time.sleep(0.3)  # the writer is waiting for the lock
    assert exchange(site, request(key=a_key())) == FIXED_401
    assert refused(site) == []
    release.set()
    holder.join(10)
    deadline = time.monotonic() + 10
    while not refused(site) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert refused(site)[0][0] == "bad key"
    service.stop()


def test_a_listing_is_not_written_as_the_kernel_when_the_kernel_cannot_say_who_acts(
    site,
):
    class Bare:
        _call_lock = threading.Lock()
        data_plane = site.kernel.data_plane

        def __init__(self):
            self.audited = []

        def _audit(self, action, resource, details):
            self.audited.append(action)

    bare = Bare()
    service = serve(site)
    service._kernel = bare
    status, _h, body = get(site, key=site.key)
    assert (status, body) == (503, http_mod.error_response(503).body)
    assert "gateway_models_listed" not in bare.audited


def test_every_thread_the_service_starts_runs_in_an_empty_context(site, monkeypatch):
    import contextvars

    targets = {}
    real = threading.Thread

    class Spy(real):
        def __init__(self, *args, **kwargs):
            targets[kwargs.get("name")] = kwargs.get("target")
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(service_mod.threading, "Thread", Spy)
    token = site.kernel._acting.set(("agent:Other", {}, None))
    try:
        serve(site)
        assert get(site, key=site.key)[0] == 200
    finally:
        site.kernel._acting.reset(token)
    for name in ("ngari-gateway", "ngari-gateway-refusals", "ngari-gateway-connection"):
        target = targets[name]
        assert isinstance(target.__self__, contextvars.Context), name
        assert len(target.__self__) == 0, name
    (entry,) = log_entries(site, "gateway_models_listed")
    assert entry["actor"] == "agent:CEO"


def test_a_directory_made_here_that_does_not_come_out_with_its_mode_is_refused(
    site, monkeypatch
):
    (site.store / "run").mkdir(mode=0o700)
    monkeypatch.setattr(service_mod.os, "fchmod", lambda *a: None)
    previous = os.umask(0o277)
    try:
        assert refused_to_start(site) == "directory mode"
    finally:
        os.umask(previous)
    assert not (site.store / "run" / "gateway").exists()


def test_a_fold_entry_holds_the_times_of_its_first_and_last_refusal(site):
    wall = Clock()
    wall.value = 1_800_000_000.0
    service = serve(site)
    service._refusals._wall = wall
    exchange(site, request(key=a_key()))
    wall.value += 90
    exchange(site, request(key=a_key()))
    service.stop()
    (entry,) = log_entries(site, "gateway_refused")
    assert entry["details"] == {
        "reason": "bad key", "uid": ME, "count": 2,
        "first": "2027-01-15T08:00:00Z", "last": "2027-01-15T08:01:30Z",
    }  # fmt: skip


def test_the_head_time_before_the_key_is_short_and_the_body_time_is_not():
    assert service_mod.HEAD_SECONDS == 3.0
    assert service_mod.BODY_SECONDS > service_mod.HEAD_SECONDS
    assert service_mod.WRITE_SECONDS > service_mod.HEAD_SECONDS
    assert service_mod.MAX_PER_UID == 4 and service_mod.RESERVED_SLOTS == 2
    assert service_mod.MAX_PER_UID < service_mod.MAX_CONNECTIONS
    assert service_mod.RESERVED_SLOTS < service_mod.MAX_CONNECTIONS


def test_a_refusal_is_answered_within_the_head_time_for_a_peer_that_does_not_read(
    site,
):
    service = a_service(site)
    stub = Stub()
    service._turn_away(stub, "uid not allowed", ME)
    service._refuse(stub, ME, 400, "malformed")
    assert stub.timeouts == [service_mod.HEAD_SECONDS, service_mod.HEAD_SECONDS]


def test_a_place_given_back_twice_is_given_back_once(site):
    service = a_service(site)
    first, second = Stub(), Stub()
    thread = threading.Thread()
    service._active.update({first: (thread, ME), second: (thread, ME)})
    service._per_uid[ME] = 2
    service._finished(first)
    service._finished(first)
    assert service._per_uid == {ME: 1}
    service._finished(Stub())  # one that was never admitted
    assert service._per_uid == {ME: 1}
    service._finished(second)
    assert service._per_uid == {} and service._active == {}


def test_stop_ends_the_thread_that_writes_the_refusals_too(site):
    service = serve(site)
    flusher = service._flusher
    assert flusher is not None and flusher.is_alive()
    service.stop()
    assert not flusher.is_alive()


def test_a_failure_of_the_writer_of_refusals_does_not_end_it(site, monkeypatch, caplog):
    monkeypatch.setattr(service_mod, "FLUSH_POLL_SECONDS", 0.05)
    service = a_service(site)
    calls = []

    def flush(force=False):
        calls.append(force)
        if len(calls) == 1:
            raise RuntimeError("secret /path text")

    service.flush_refusals = flush
    service.start()
    deadline = time.monotonic() + 5
    while len(calls) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(calls) >= 3 and service._flusher.is_alive()
    assert "secret" not in caplog.text and "not written" in caplog.text
    del service.flush_refusals


def test_an_entry_as_an_agent_with_no_kernel_to_say_who_acts_is_logged(site, caplog):
    service = a_service(site)
    service._kernel = types.SimpleNamespace(
        _call_lock=threading.Lock(), _audit=lambda *a: None
    )
    assert service._record("gateway_models_listed", "CEO", {}, actor="CEO") is False
    assert "cannot name who acts" in caplog.text


def test_stop_waits_for_the_writer_of_refusals_that_is_writing(site, monkeypatch):
    monkeypatch.setattr(service_mod, "FLUSH_POLL_SECONDS", 0.05)
    monkeypatch.setattr(service_mod, "STOP_SECONDS", 0.6)
    service = a_service(site)
    entered, release = threading.Event(), threading.Event()

    def flush(force=False):
        entered.set()
        release.wait(10)

    service.flush_refusals = flush
    service.start()
    assert entered.wait(10)
    began = time.monotonic()
    service.stop()
    waited = time.monotonic() - began
    release.set()
    del service.flush_refusals
    assert waited >= 0.5


def test_the_key_store_is_built_again_when_the_audit_key_changes(site):
    import copy

    service = serve(site)
    assert get(site, key=site.key)[0] == 200
    with service._keys_lock:
        first = service._key_store()
        assert service._key_store() is first
    plane = site.kernel.data_plane
    mac = plane._audit_mac_key
    plane._audit_mac_key = (
        bytes(bytearray(mac)) if isinstance(mac, bytes) else copy.copy(mac)
    )
    with service._keys_lock:
        assert service._key_store() is not first
    assert get(site, key=site.key)[0] == 200


def test_refusals_that_were_written_are_not_written_again_after_a_later_one_fails(
    site, monkeypatch
):
    clock = Clock()
    service = serve(site, clock=clock)
    exchange(site, request(key=a_key()))
    exchange(site, request())
    real = site.kernel._audit
    calls = []

    def second_fails(action, resource, details):
        calls.append(action)
        if len(calls) == 2:
            raise OSError("disk full: /secret/path")
        real(action, resource, details)

    monkeypatch.setattr(site.kernel, "_audit", second_fails)
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert len(refused(site)) == 1  # one written, one held
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert sorted(r[0] for r in refused(site)) == ["bad key", "no key"]


# -- the stop and the writer, who the entries are as, starting once -----------------------


def test_refusals_the_writer_is_waiting_to_write_are_not_lost_to_a_stop(
    site, monkeypatch
):
    clock = Clock()
    monkeypatch.setattr(service_mod, "FLUSH_POLL_SECONDS", 0.05)
    monkeypatch.setattr(service_mod, "STOP_SECONDS", 0.3)
    service = serve(site, clock=clock)
    assert exchange(site, request(key=a_key())) == FIXED_401
    clock.value += service_mod.FOLD_SECONDS + 1  # the window is due
    held, release = threading.Event(), threading.Event()

    def hold():
        with site.kernel._call_lock:
            held.set()
            release.wait(10)

    holder = threading.Thread(target=hold)
    holder.start()
    assert held.wait(10)
    time.sleep(0.3)  # the writer is waiting for the lock
    threading.Timer(0.6, release.set).start()
    service.stop()  # gives up on the writer after 0.3 seconds
    holder.join(10)
    actions = log_actions(site)
    assert actions.count("gateway_refused") == 1
    assert actions[-1] == "gateway_stopped"
    assert refused(site) == [("bad key", ME, "-", 1)]


def test_the_writer_takes_no_counts_once_the_log_is_closed(site):
    service = serve(site)
    service.stop()
    taken = []
    real = service._refusals.take
    service._refusals.take = lambda force=False: taken.append(force) or real(force)
    service._refusals.add("bad key", ME, "-")
    service.flush_refusals(force=True)
    assert taken == []
    assert len(service._refusals.take(force=True)) == 1


def test_start_and_stop_inside_an_agents_context_write_entries_as_the_kernel(site):
    service = a_service(site)
    agent = ("agent:Other", {"sponsor": "jdoe", "manifest": "0" * 64}, None)
    token = site.kernel._acting.set(agent)
    try:
        service.start()
        site.services.append(service)
        service._refusals.add("bad key", ME, "-")
        service.stop()
        assert site.kernel._acting.get() == agent
    finally:
        site.kernel._acting.reset(token)
    for action in ("gateway_started", "gateway_refused", "gateway_stopped"):
        (entry,) = log_entries(site, action)
        assert entry["actor"] == "kernel", action
        assert "sponsor" not in entry["details"], action


def test_stop_inside_a_call_of_the_kernel_is_refused_at_once(site):
    service = serve(site)
    began = time.monotonic()
    with site.kernel._call_lock, pytest.raises(RuntimeError):
        service.stop()
    assert time.monotonic() - began < 2
    assert service._dir_fd is not None
    service.stop()  # outside the call it stops
    assert service._dir_fd is None


def test_a_service_starts_once(site):
    service = serve(site)
    with pytest.raises(RuntimeError):
        service.start()
    assert len(log_entries(site, "gateway_started")) == 1
    service.stop()
    with pytest.raises(RuntimeError):
        service.start()
    assert len(log_entries(site, "gateway_started")) == 1


def test_a_start_whose_thread_does_not_start_ends_the_service(site, monkeypatch):
    service = a_service(site)
    real = threading.Thread.start

    def start(self):
        if self.name == "ngari-gateway-refusals":
            raise RuntimeError("can't start new thread")
        real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with pytest.raises(RuntimeError):
        service.start()
    assert service._dir_fd is None and not sock_path(site).exists()
    assert log_actions(site)[-1] == "gateway_stopped"


def test_a_service_whose_start_was_not_recorded_cannot_be_started_again(
    site, monkeypatch
):
    service = a_service(site)

    def full(action, resource, details):
        raise OSError("no space left")

    monkeypatch.setattr(site.kernel, "_audit", full)
    with pytest.raises(GatewayError):
        service.start()
    monkeypatch.undo()
    with pytest.raises(RuntimeError):
        service.start()
    assert log_entries(site, "gateway_started") == []


def test_a_writer_that_cannot_take_the_call_lock_leaves_the_counts_where_they_are(
    site, caplog
):
    service = a_service(site)
    service._refusals.add("bad key", ME, "-")
    with site.kernel._call_lock:  # this thread holds it: taking it again raises
        service.flush_refusals(force=True)
    assert "not written" in caplog.text
    assert len(service._refusals.take(force=True)) == 1


# -- follow-ups: the lock around the counts, the directory just made --------------------


def test_the_counts_are_taken_only_with_the_call_lock_held(site):
    service = a_service(site)
    held = []
    real = service._refusals.take

    def take(force=False):
        held.append(site.kernel._call_lock.held_here())
        return real(force)

    service._refusals.take = take
    service._refusals.add("bad key", ME, "-")
    service.flush_refusals(force=True)
    assert held == [True]
    assert len(log_entries(site, "gateway_refused")) == 1


def test_nothing_is_taken_and_no_lock_is_asked_for_while_no_window_is_due(site):
    clock = Clock()
    service = a_service(site)
    service._refusals = service_mod._Refusals(clock)
    entered = []

    class Counting:
        def __init__(self, lock):
            self.lock = lock

        def __enter__(self):
            entered.append(1)
            return self.lock.__enter__()

        def __exit__(self, *exc):
            return self.lock.__exit__(*exc)

        def __getattr__(self, name):
            return getattr(self.lock, name)

    site.kernel._call_lock = Counting(site.kernel._call_lock)
    service.flush_refusals()
    assert entered == []  # nothing held
    service._refusals.add("bad key", ME, "-")
    service.flush_refusals()
    assert entered == []  # held, and the window is open
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert entered == [1] and len(log_entries(site, "gateway_refused")) == 1


def test_a_table_says_whether_a_window_is_due():
    clock = Clock()
    table = service_mod._Refusals(clock, window=10.0)
    assert table.due() is False and table.due(force=True) is False
    table.add("bad key", 1, "-")
    assert table.due() is False and table.due(force=True) is True
    clock.value += 10.0
    assert table.due() is True
    assert table.take() != [] and table.due() is False


def test_a_directory_made_here_that_cannot_be_opened_is_taken_away_again(
    site, monkeypatch
):
    import errno

    monkeypatch.setenv(service_mod.GROUP_ENV, str(os.getegid()))
    real = service_mod._open_directory

    def refuses(name, dir_fd=None):
        if name == service_mod.GATEWAY_DIR:
            raise OSError(errno.EMFILE, "too many open files")
        return real(name, dir_fd=dir_fd)

    monkeypatch.setattr(service_mod, "_open_directory", refuses)
    assert refused_to_start(site) == "directory unusable"
    assert not (site.store / "run" / "gateway").exists()
    monkeypatch.setattr(service_mod, "_open_directory", real)
    serve(site)  # the next start in group mode is not refused for its mode


@pytest.mark.parametrize("error", [RuntimeError("x"), KeyboardInterrupt()])
def test_a_failure_in_the_middle_of_a_batch_keeps_the_counts_not_yet_written(
    site, monkeypatch, error
):
    service = a_service(site)
    service._refusals.add("bad key", ME, "-")
    service._refusals.add("no key", ME, "-")
    real = service._refusal_details
    calls = []

    def details(*args):
        calls.append(1)
        if len(calls) == 2:
            raise error
        return real(*args)

    monkeypatch.setattr(service, "_refusal_details", details)
    if isinstance(error, Exception):
        service.flush_refusals(force=True)
    else:
        with pytest.raises(KeyboardInterrupt):
            service.flush_refusals(force=True)
    assert len(log_entries(site, "gateway_refused")) == 1
    kept = service._refusals.take(force=True)
    assert [held[0] for held, _c, _f, _l in kept] == ["no key"]


# -- an entry the log will not take ----------------------------------------------------------


class Faulty:
    """A stand-in for the kernel's audit method that raises for the actions in
    `failing` (every action when it is None) and counts each call."""

    def __init__(self, real, failing=None):
        self.real, self.failing, self.calls = real, failing, []

    def __call__(self, action, resource, details):
        self.calls.append(action)
        if self.failing is None or action in self.failing:
            raise OSError("secret /path text")
        return self.real(action, resource, details)


def faulty(site, monkeypatch, failing=None) -> Faulty:
    stand_in = Faulty(site.kernel._audit, failing)
    monkeypatch.setattr(site.kernel, "_audit", stand_in)
    return stand_in


def stopped_service(site, monkeypatch, clock=None, **options):
    """A started service on `clock` whose flusher does not run on its own, so
    a test drives the probes and the windows itself."""
    monkeypatch.setattr(service_mod, "FLUSH_POLL_SECONDS", 3600.0)
    return serve(site, clock=clock or Clock(), **options)


def test_an_entry_the_kernel_cannot_write_stops_the_service_and_a_probe_resumes_it(
    site, caplog, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing={"gateway_refused"})
    before = len(log_entries(site, "gateway_started"))
    with caplog.at_level("ERROR", logger=service_mod.logger.name):
        assert service._record("gateway_refused", "-", {"reason": "x"}) is False
    assert "Gateway: an audit entry is not written" in caplog.text
    assert "secret" not in caplog.text
    assert len(log_entries(site, "gateway_started")) == before
    audit.failing = ()
    assert get(site, key=site.key)[0] == 503
    service.flush_refusals(force=True)
    assert get(site, key=site.key)[0] == 200


def test_a_listing_whose_entry_fails_is_a_503_and_the_next_is_a_503_with_a_retry(
    site, caplog, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing={"gateway_models_listed"})
    with caplog.at_level("ERROR", logger=service_mod.logger.name):
        assert get(site, key=site.key)[0] == 503
        audit.failing = ()
        status, headers, body = get(site, key=site.key)
        assert (status, headers["retry-after"]) == (503, "5")
        assert json.loads(body)["error"]["message"] == "unavailable"
    assert caplog.text.count("Gateway: calls are refused until the audit log") == 1
    assert "(OSError)" in caplog.text and "secret" not in caplog.text
    assert service._outage.stopped is True


def test_a_probe_is_not_tried_before_its_time_and_then_writes_what_the_stop_cost(
    site, monkeypatch, caplog
):
    clock = Clock()
    service = stopped_service(site, monkeypatch, clock)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_models_listed", "CEO", {}, actor="CEO") is False
    audit.failing = ()
    asked = len(audit.calls)
    clock.value += service_mod.PROBE_FIRST - 0.5
    assert service.probe_audit() is False
    service.flush_refusals()
    assert len(audit.calls) == asked
    clock.value += 0.5
    with caplog.at_level("INFO", logger=service_mod.logger.name):
        assert service.probe_audit() is True
    assert caplog.text.count("Gateway: the audit log takes entries again") == 1
    (entry,) = log_entries(site, "gateway_audit_failed")
    assert (entry["actor"], entry["resource"]) == ("kernel", "gateway")
    details = entry["details"]
    assert (details["entries"], details["calls"], details["ids"]) == (1, 0, [])
    assert details["probes"] == 0
    assert details["first"] == details["last"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:]+Z?.*", details["first"])
    assert get(site, key=site.key)[0] == 200
    assert service._outage.stopped is False


def test_a_probe_that_fails_keeps_the_stop_logs_nothing_and_is_due_at_doubled_intervals(
    site, monkeypatch, caplog
):
    clock = Clock()
    service = stopped_service(site, monkeypatch, clock)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    with caplog.at_level("DEBUG", logger=service_mod.logger.name):
        caplog.clear()
        for interval in (5, 10, 20, 40, 60, 60):
            clock.value += interval - 1
            asked = len(audit.calls)
            assert service.probe_audit() is False
            assert len(audit.calls) == asked  # not due yet
            clock.value += 1
            assert service.probe_audit() is False
            assert audit.calls[asked:] == [service_mod.OUTAGE]
            assert service._outage.stopped is True
    assert caplog.text == ""
    assert service._outage.retry_after() == 60
    audit.failing = ()
    clock.value += 60
    assert service.probe_audit() is True
    (entry,) = log_entries(site, "gateway_audit_failed")
    assert entry["details"]["probes"] == 6
    assert entry["details"]["entries"] == 1  # a failed probe is not an entry lost


def test_a_connection_while_stopped_is_a_503_at_admission_and_costs_nothing(
    site, monkeypatch
):
    clock = Clock()
    asked = []

    def handler(request, body, caller):
        asked.append(1)
        return flat_http.Response(200, b"{}")

    service = stopped_service(site, monkeypatch, clock, handler=handler)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    made, keys = [], []
    service._new_thread = lambda *a, **k: made.append(1)
    service._caller_of = lambda *a, **k: keys.append(1)
    entries = len(log_actions(site))
    for _ in range(20):
        status, headers, _body = get(site, key=site.key)
        assert (status, headers["retry-after"]) == (503, "5")
    assert asked == [] and made == [] and keys == []
    assert audit.calls == ["gateway_refused"]  # the failed entry, and nothing since
    assert len(log_actions(site)) == entries
    assert service._active == {}
    clock.value += 5
    service.flush_refusals()
    actions = log_actions(site)
    assert actions.index("gateway_audit_failed") < actions.index("gateway_refused")
    assert refused(site) == [("audit failed", ME, "-", 20)]
    (entry,) = log_entries(site, "gateway_refused")
    assert entry["details"]["first"] <= entry["details"]["last"]


def test_the_retry_after_is_the_seconds_to_the_next_probe_and_stays_in_range(
    site, monkeypatch
):
    clock = Clock()
    service = stopped_service(site, monkeypatch, clock)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    assert service._outage.retry_after() == 5
    clock.value += 1.2
    assert service._outage.retry_after() == 4
    clock.value += 100
    assert service._outage.retry_after() == 1  # a probe is due
    assert audit.calls == ["gateway_refused"]


def test_a_refusal_window_that_closes_while_stopped_is_neither_written_nor_tried(
    site, monkeypatch
):
    clock = Clock()
    service = stopped_service(site, monkeypatch, clock)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_models_listed", "CEO", {}, actor="CEO") is False
    service._refusals.add("bad key", ME, "-")
    clock.value += service_mod.FOLD_SECONDS + 1
    service.flush_refusals()
    assert audit.calls == ["gateway_models_listed", service_mod.OUTAGE]
    assert log_entries(site, "gateway_refused") == []
    audit.failing = ()
    service.flush_refusals()  # the next probe is not due
    assert log_entries(site, "gateway_refused") == []
    service.flush_refusals(force=True)
    actions = log_actions(site)
    assert actions.index("gateway_audit_failed") < actions.index("gateway_refused")
    assert refused(site) == [("bad key", ME, "-", 1)]


def test_a_fold_that_fails_after_the_resume_stops_the_service_again(
    site, monkeypatch, caplog
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    service._refusals.add("bad key", ME, "-")
    audit.failing = {"gateway_refused"}
    with caplog.at_level("INFO", logger=service_mod.logger.name):
        caplog.clear()
        assert service.probe_audit(force=True) is False  # stopped again
    assert "takes entries again" not in caplog.text
    assert "calls are refused until the audit log" in caplog.records[-1].getMessage()
    assert len(log_entries(site, "gateway_audit_failed")) == 1
    assert service._outage.stopped is True
    assert service._refusals.due(force=True) is True  # the count is kept


def test_a_stop_while_stopped_writes_the_outage_then_the_folds_then_gateway_stopped(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    service._refusals.add("bad key", ME, "-")
    service.stop()
    tail = [
        a for a in log_actions(site)
        if a in ("gateway_audit_failed", "gateway_refused", "gateway_stopped")
    ]  # fmt: skip
    assert tail == ["gateway_audit_failed", "gateway_refused", "gateway_stopped"]


def test_a_service_that_never_started_writes_no_outage_entry_at_its_stop(
    site, monkeypatch
):
    service = a_service(site)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_started", "gateway", {}) is False
    audit.failing = ()
    asked = len(audit.calls)
    service._close_the_log()
    assert audit.calls[asked:] == []


def test_a_connection_a_run_owns_is_a_503_while_stopped(site, monkeypatch):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    ours, theirs = socket.socketpair()
    with ours:
        assert service.serve_connection(theirs, key_id="a" * 32) is None
        status, headers, _body = split(read_all(ours))
    assert (status, headers["retry-after"]) == (503, "5")
    assert theirs.fileno() == -1


def test_an_entry_that_opens_a_request_is_not_written_while_stopped(site, monkeypatch):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    asked = len(audit.calls)
    for write in (service.record, service._record):
        assert write("gateway_request", "CEO", {}, actor="CEO", opens=True) is False
        assert (
            write("gateway_models_listed", "CEO", {}, actor="CEO", opens=True) is False
        )
    assert len(audit.calls) == asked
    assert service._outage.details()["entries"] == 1  # a refused start is no failure


def test_an_entry_after_the_stop_of_the_service_is_not_written_and_stops_nothing(
    site, monkeypatch
):
    service = a_service(site)
    audit = faulty(site, monkeypatch, failing=None)
    service._closed = True
    assert service.record("gateway_call", "CEO", {"id": "a"}, actor="CEO") is False
    assert service._record("gateway_refused", "-", {}) is False
    assert audit.calls == []
    assert service._outage.stopped is False


def test_an_entry_the_stop_writes_that_fails_does_not_stop_the_service(
    site, monkeypatch
):
    service = a_service(site)
    audit = faulty(site, monkeypatch, failing=None)
    service._closed = True
    with service._kernel._call_lock:
        assert (
            service._write_locked("gateway_stopped", "gateway", {}, final=True) is False
        )
    assert audit.calls == ["gateway_stopped"]
    assert service._outage.stopped is False


def test_a_probe_that_finds_the_stop_lifted_while_it_waits_writes_nothing(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    real = site.kernel._call_lock

    class Lifting:
        def __enter__(self):
            service._outage.clear()
            return real.__enter__()

        def __exit__(self, *exc):
            return real.__exit__(*exc)

        def __getattr__(self, name):
            return getattr(real, name)

    monkeypatch.setattr(site.kernel, "_call_lock", Lifting())
    assert service.probe_audit(force=True) is True
    assert audit.calls == ["gateway_refused"]
    assert log_entries(site, "gateway_audit_failed") == []


def test_a_listing_admitted_before_the_stop_is_refused_at_its_entry(site, monkeypatch):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=())
    real = service.signed

    def signed(model):
        if not service._outage.stopped:
            audit.failing = None
            assert service._record("gateway_refused", "-", {}) is False
            audit.failing = ()
        return real(model)

    monkeypatch.setattr(service, "signed", signed)
    assert get(site, key=site.key)[0] == 503
    assert "gateway_models_listed" not in audit.calls
    assert log_entries(site, "gateway_models_listed") == []
    assert service._outage.details()["entries"] == 1


def test_a_probe_after_the_stop_of_the_service_asks_nothing_and_counts_nothing(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    service._closed = True
    assert service.probe_audit(force=True) is False
    assert audit.calls == ["gateway_refused"]
    assert service._outage.details()["probes"] == 0


def test_the_refusals_held_follow_the_outage_entry_in_the_same_hold_of_the_lock(
    site, monkeypatch, caplog
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    service._refusals.add("bad key", ME, "-")
    seen = []
    real = audit.real

    def watching(action, resource, details):
        if action in ("gateway_audit_failed", "gateway_refused"):
            seen.append(
                (action, site.kernel._call_lock.held_here(),
                 "takes entries again" in caplog.text)
            )  # fmt: skip
        return real(action, resource, details)

    audit.failing = ()
    audit.real = watching
    with caplog.at_level("WARNING", logger=service_mod.logger.name):
        assert service.probe_audit(force=True) is True
    assert seen == [
        ("gateway_audit_failed", True, False),
        ("gateway_refused", True, False),
    ]
    assert "takes entries again" in caplog.text
    actions = log_actions(site)
    assert actions.index("gateway_audit_failed") + 1 == actions.index("gateway_refused")


def test_a_stop_soon_after_a_resume_starts_at_twice_the_interval_it_ended_with(
    site, monkeypatch
):
    clock = Clock()
    service = stopped_service(site, monkeypatch, clock)
    audit = faulty(site, monkeypatch, failing=())

    def stop():
        audit.failing = None
        assert service._record("gateway_refused", "-", {}) is False
        audit.failing = ()

    stop()
    assert service._outage.retry_after() == 5
    clock.value += 5
    assert service.probe_audit() is True
    stop()  # the fault was not the probe's
    assert service._outage.retry_after() == 10
    clock.value += 10
    assert service.probe_audit() is True
    stop()
    assert service._outage.retry_after() == 20
    clock.value += 20
    assert service.probe_audit() is True
    clock.value += service_mod.PROBE_MOST
    stop()  # a quiet minute: back to the first interval
    assert service._outage.retry_after() == 5
    for _ in range(3):
        clock.value += 60
        assert service.probe_audit() is True
        stop()
    assert (
        service._outage.retry_after() == 40
    )  # 5, 10, 20, 40: each stop soon after a resume


def test_the_interval_a_stop_starts_at_is_never_over_the_most(site, monkeypatch):
    clock = Clock()
    service = stopped_service(site, monkeypatch, clock)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False
    audit.failing = ()
    for _ in range(6):
        clock.value += 60
        assert service.probe_audit() is True
        audit.failing = None
        assert service._record("gateway_refused", "-", {}) is False
        audit.failing = ()
    assert service._outage.retry_after() <= int(service_mod.PROBE_MOST)
    assert service._outage._interval <= service_mod.PROBE_MOST


def test_a_request_entry_that_fails_is_named_apart_from_the_calls(site, monkeypatch):
    service = a_service(site)
    faulty(site, monkeypatch, failing=None)
    service._record("gateway_request", "CEO", {"id": "q1"}, actor="CEO", opens=True)
    service._record("gateway_call", "CEO", {"id": "c1"}, actor="CEO")
    details = service._outage.details()
    assert (details["ids"], details["refused_ids"]) == (["c1"], ["q1"])
    assert (details["entries"], details["calls"]) == (2, 1)
    for number in range(service_mod.MAX_IDS + 3):
        service._record("gateway_request", "CEO", {"id": f"r{number}"}, actor="CEO")
    assert len(service._outage.details()["refused_ids"]) == service_mod.MAX_IDS


BAD_VALUES = [
    ("gateway_call", "CEO", {"id": object()}),  # a value JSON cannot hold
    ("gateway_call", "", {"id": "a"}),  # no resource
    ("gateway_call", "CEO", ["id"]),  # details that are not a dict
    (
        "audit_appends_failed",
        "CEO",
        {"id": "a"},
    ),  # an action the data plane alone writes
]


@pytest.mark.parametrize("action,resource,details", BAD_VALUES)
def test_a_start_entry_the_data_plane_refuses_for_its_values_refuses_one_request_only(
    site, caplog, monkeypatch, action, resource, details
):
    service = stopped_service(site, monkeypatch)
    with caplog.at_level("ERROR", logger=service_mod.logger.name):
        written = service._record(action, resource, details, actor="CEO", opens=True)
    assert written is False and service.refused_value is True
    assert service._outage.stopped is False
    assert "calls are refused" not in caplog.text
    assert get(site, key=site.key)[0] == 200


@pytest.mark.parametrize("action,resource,details", BAD_VALUES)
def test_any_other_entry_the_data_plane_refuses_for_its_values_stops_the_service(
    site, monkeypatch, action, resource, details
):
    service = stopped_service(site, monkeypatch)
    assert service._record(action, resource, details, actor="CEO") is False
    assert service._outage.stopped is True
    assert service._outage.details()["entries"] == 1


def test_a_call_entry_refused_for_its_values_stops_the_service_and_keeps_its_id(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    bad = {"id": "q1", "outcome": object()}
    assert service._record("gateway_call", "CEO", bad, actor="CEO") is False
    details = service._outage.details()
    assert (details["calls"], details["ids"]) == (1, ["q1"])
    assert service._outage.stopped is True


def test_a_fold_refused_for_its_values_does_not_hold_back_the_next_one(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    service._refusals.add("bad key", ME, "")  # no resource: refused for its value
    service._refusals.add("no key", ME, "-")
    service.flush_refusals(force=True)
    assert [r[0] for r in refused(site)] == ["no key"]
    assert service._outage.details()["entries"] == 1  # the lost fold is counted
    assert service._outage.stopped is True
    assert service._refusals.due(force=True) is False  # nothing is held back


def test_a_listing_that_cannot_be_recorded_is_counted_as_not_recorded(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    faulty(site, monkeypatch, failing={"gateway_models_listed"})
    assert get(site, key=site.key)[0] == 503
    service.flush_refusals(force=True)
    assert [r[0] for r in refused(site)] == ["not recorded"]


def test_a_failure_outside_the_kernels_call_is_noted_with_the_call_lock_held(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    held = []
    real = service._note_failure

    def noting(*args):
        held.append(site.kernel._call_lock.held_here())
        return real(*args)

    service._note_failure = noting

    def broken(*args, **kwargs):
        raise RuntimeError("x")

    service._write_locked = broken
    assert service._record("gateway_call", "CEO", {"id": "a"}, actor="CEO") is False
    assert held == [True]


def test_the_arguments_the_value_check_uses_are_those_the_data_plane_receives(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    seen = []
    real = site.kernel.data_plane.record

    def record(action, actor, resource, details):
        seen.append((action, actor, resource, details))
        return real(action, actor, resource, details)

    monkeypatch.setattr(site.kernel.data_plane, "record", record)
    who = {"sponsor": 7, "manifest": "f" * 64}
    assert service._record(
        "gateway_call", "CEO", {"id": "a", "n": 1}, actor="CEO", who=who
    )
    assert service._record("gateway_refused", "-", {"reason": "x"})
    asked = [
        service._entry_arguments(
            "gateway_call", "CEO", {"id": "a", "n": 1}, "CEO", who
        ),
        service._entry_arguments("gateway_refused", "-", {"reason": "x"}, None, None),
    ]
    assert [tuple(item) for item in seen] == asked


def test_a_type_or_value_error_from_the_log_itself_stops_the_service(site, monkeypatch):
    service = stopped_service(site, monkeypatch)

    def broken(action, resource, details):
        raise ValueError("a fault below the checks")

    monkeypatch.setattr(site.kernel, "_audit", broken)
    assert service._record("gateway_call", "CEO", {"id": "a"}, actor="CEO") is False
    assert service._outage.stopped is True


def test_an_error_that_is_not_a_value_check_stops_the_service_whatever_the_values(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)

    def broken(action, resource, details):
        raise OSError("full")

    monkeypatch.setattr(site.kernel, "_audit", broken)
    assert (
        service._record("gateway_call", "CEO", {"id": object()}, actor="CEO") is False
    )
    assert service._outage.stopped is True


def test_the_entries_the_gateway_builds_from_extreme_values_are_taken_by_the_data_plane(
    site, monkeypatch
):
    from core.kernel.data_plane import checked_entry

    name = "Zz_.:-" * 10 + "Qa"  # 62 characters of the allowed set
    model = "m" * 256
    big = 2**63
    key = f"ngk_{'f' * 32}_{'Z' * 43}"
    manifest = {"sponsor": 2**32 - 2, "manifest": "f" * 64}
    meter = {"reserved": big, "charged": big, "epoch": "f" * 16, "seq": big,
             "state": "f" * 64, "at": "9999-12-31T23:59:59Z", "day": "9999-12-31"}  # fmt: skip
    entries = [
        ("gateway_started", "gateway", {"socket": "unix", "access": "group"}, None),
        ("gateway_stopped", "gateway", {"socket": "unix"}, None),
        ("gateway_models_listed", name,
         {"key": key, "uid": 2**32 - 2, "pid": 2**22, "count": 10**6}, name),
        ("gateway_request", name,
         {"id": "i" * 32, "key": key, "uid": 2**32 - 2, "pid": 2**22, "model": model,
          "engine": "llama_cpp", "stream": True, "max_tokens": big,
          "bytes_in": 4 * 1024 * 1024, **meter}, name),
        ("gateway_call", name,
         {"id": "i" * 32, "outcome": "engine failed", "reason": "unreachable",
          "stream": True, "prompt_tokens": big, "output_tokens": big,
          "bytes_out": big, "tools_removed": 16, "ms": big, **meter}, name),
        ("gateway_tool_removed", name,
         {"id": "i" * 32, "tool": "t" * 64, "reason": "tool not listed"}, name),
        ("gateway_refused", key,
         {"reason": "model not listed", "uid": 2**32 - 2, "count": big,
          "first": "9999-12-31T23:59:59Z", "last": "9999-12-31T23:59:59Z"}, None),
        ("gateway_audit_failed", "gateway",
         {"first": "9999-12-31T23:59:59Z", "last": "9999-12-31T23:59:59Z",
          "entries": big, "calls": big, "ids": ["i" * 32] * service_mod.MAX_IDS,
          "refused_ids": ["i" * 32] * service_mod.MAX_IDS, "probes": big}, None),
    ]  # fmt: skip
    for action, resource, details, actor in entries:
        who = manifest if actor else {}
        checked_entry(
            action,
            f"agent:{actor}" if actor else "kernel",
            resource,
            {**details, **who},
        )
    service = a_service(site)
    written = []
    for action, resource, details, actor in entries:
        if action in ("gateway_started", "gateway_stopped"):
            continue
        written.append(
            service._record(action, resource, details, actor=actor, who=manifest)
        )
    assert written == [True] * len(written)
    assert service._outage.stopped is False


def test_a_kernel_that_cannot_name_who_acts_stops_the_service(
    site, monkeypatch, caplog
):
    service = a_service(site)
    monkeypatch.setattr(site.kernel, "_acting", None)
    with caplog.at_level("ERROR", logger=service_mod.logger.name):
        assert service._record("gateway_call", "CEO", {"id": "a"}, actor="CEO") is False
    assert service._outage.stopped is True
    assert caplog.text.count("Gateway: calls are refused until the audit log") == 1
    assert service._outage.details()["ids"] == ["a"]


def test_the_ids_of_the_calls_are_kept_oldest_first_up_to_the_limit(site, monkeypatch):
    service = a_service(site)
    audit = faulty(site, monkeypatch, failing=None)
    service._record("gateway_call", "CEO", {}, actor="CEO")  # a call with no id
    for number in range(service_mod.MAX_IDS + 5):
        service._record("gateway_call", "CEO", {"id": f"r{number}"}, actor="CEO")
    service._record("gateway_tool_removed", "CEO", {"id": "t"}, actor="CEO")
    details = service._outage.details()
    assert details["calls"] == service_mod.MAX_IDS + 6
    assert details["entries"] == service_mod.MAX_IDS + 7
    assert details["ids"] == [f"r{n}" for n in range(service_mod.MAX_IDS)]
    assert len(audit.calls) == service_mod.MAX_IDS + 7  # nothing is retried


def test_an_entry_whose_writer_fails_before_the_kernel_is_asked_stops_the_service(
    site, caplog, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    entries = len(log_entries(site, "gateway_started", "gateway_refused"))

    def broken(*args, **kwargs):
        raise RuntimeError("secret /path text")

    service._write_locked = broken
    with caplog.at_level("ERROR", logger=service_mod.logger.name):
        assert service._record("gateway_refused", "-", {"reason": "x"}) is False
    del service._write_locked
    assert caplog.text.count("Gateway: an audit entry is not written") == 1
    assert caplog.text.count("Gateway: calls are refused until the audit log") == 1
    assert "secret" not in caplog.text and "(RuntimeError)" in caplog.text
    assert len(log_entries(site, "gateway_started", "gateway_refused")) == entries
    assert get(site, key=site.key)[0] == 503
    service.flush_refusals(force=True)
    assert get(site, key=site.key)[0] == 200


def test_an_entry_whose_writer_fails_after_the_stop_of_the_service_stops_nothing(
    site, monkeypatch
):
    service = a_service(site)
    service._closed = True

    def broken(*args, **kwargs):
        raise RuntimeError("x")

    service._write_locked = broken
    assert service._record("gateway_call", "CEO", {"id": "a"}, actor="CEO") is False
    assert service._outage.stopped is False


def test_a_start_entry_refused_by_a_failing_writer_while_stopped_is_not_counted(
    site, monkeypatch
):
    service = stopped_service(site, monkeypatch)
    audit = faulty(site, monkeypatch, failing=None)
    assert service._record("gateway_refused", "-", {}) is False

    def broken(*args, **kwargs):
        raise RuntimeError("x")

    service._write_locked = broken
    assert (
        service._record("gateway_request", "CEO", {}, actor="CEO", opens=True) is False
    )
    assert service._outage.details()["entries"] == 1
    assert audit.calls == ["gateway_refused"]


def test_a_stop_whose_last_entries_cannot_be_written_still_stops_the_service(
    site, caplog
):
    service = serve(site)

    def full(*args, **kwargs):
        raise OSError("secret /path text")

    service._write_locked = full
    with caplog.at_level("ERROR", logger=service_mod.logger.name):
        service.stop()
    del service._write_locked
    assert "Gateway: the last entries are not written" in caplog.text
    assert "secret" not in caplog.text
    assert not sock_path(site).exists()
    assert service._closed is True
    assert log_entries(site, "gateway_stopped") == []
    with pytest.raises(OSError):
        connect(site)
