"""The console process: socket activation, what stops it from serving, idle
exit, the signed settings it follows, and what it holds open
(docs/CONSOLE_PROCESS.md)."""

import datetime as dt
import os
import shutil
import signal
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest
from console_process import (
    RunningConsole,
    child_env,
    console_python,
    free_listener,
    running_fixture,
    site_fixture,
    spawn,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from test_security_claims import _network_sockets

ROOT = Path(__file__).resolve().parent.parent
# A user that exists and is not the one running the tests, for the console to
# take as the kernel's; the snippets below name it as @KERNEL_USER@.
KERNEL_USER = "65534" if os.getuid() == 0 else "0"


@pytest.fixture
def site(tmp_path, monkeypatch):
    yield from site_fixture(tmp_path, monkeypatch)


@pytest.fixture
def running(site, tmp_path):
    yield from running_fixture(site, tmp_path)


def finished(running_, seconds=30) -> int:
    return running_.proc.wait(seconds)


# -- socket activation ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "kind",
    [
        "no variables",
        "another pid",
        "two descriptors",
        "not listening",
        "a datagram socket",
        "a unix socket",
    ],
)
def test_the_console_serves_only_a_listener_that_systemd_handed_it(tmp_path, kind):
    console_python()
    listener = free_listener()
    options = {}
    if kind == "no variables":
        options = {"fds": "-", "pid": "-"}
    elif kind == "another pid":
        options = {"pid": "1"}
    elif kind == "two descriptors":
        options = {"fds": "2"}
    elif kind == "not listening":
        listener.close()
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
    elif kind == "a datagram socket":
        listener.close()
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    elif kind == "a unix socket":
        listener.close()
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(tmp_path / "u.sock"))
        listener.listen(1)
    try:
        done = spawn(tmp_path, listener, **options)
    finally:
        listener.close()
    assert done.returncode == 5, done.stdout + done.stderr
    assert "not serving" in done.stderr
    assert "serving on" not in done.stderr


def test_an_unknown_command_is_a_usage_error(tmp_path):
    done = subprocess.run(
        [console_python(), "-m", "core.console", "serve-now"],
        env=child_env(tmp_path), cwd=tmp_path, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 2 and "usage" in done.stderr


# -- the kernel's user ----------------------------------------------------------------------


@pytest.mark.parametrize("setting", [None, "", "no-such-user-here", str(os.getuid())])
def test_the_console_does_not_start_without_a_kernel_user_that_is_not_its_own(
    tmp_path, setting
):
    env = child_env(tmp_path)
    env.pop("NGARI_CONSOLE_TEST_TUNING")
    env.pop("NGARI_CONSOLE_KERNEL_USER")
    if setting is not None:
        env["NGARI_CONSOLE_KERNEL_USER"] = setting
    done = subprocess.run(
        [console_python(), "-m", "core.console"],
        env=env, cwd=tmp_path, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 5, done.stdout + done.stderr
    assert "not serving: kernel user" in done.stderr


HELLO_STUB = """
import sys
from core.console import __main__ as m
from core.console import kernel_client as kc

console = m.Console(
    {"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": "1"}
)


class Down:
    def call(self, *args, **kwargs):
        raise kc.KernelDown("no socket", "run directory parent")


console.kernel = Down()
try:
    console.hello({"address": "127.0.0.1", "port": 1}, {"hashlib": {"fips_property": False}})
except m.Stop as stop:
    print(stop.code, stop.reason)
"""


def test_the_test_tuning_flag_does_not_lift_the_same_user_refusal(tmp_path):
    env = child_env(tmp_path)
    env["NGARI_CONSOLE_TEST_TUNING"] = "1"
    assert env["NGARI_CONSOLE_KERNEL_USER"] == str(os.getuid())
    done = subprocess.run(
        [console_python(), "-m", "core.console"],
        env=env, cwd=tmp_path, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 5, done.stdout + done.stderr
    assert "kernel user is the console's user" in done.stderr


def test_a_run_directory_parent_refusal_reaches_the_hello_as_its_reason(tmp_path):
    done = subprocess.run(
        [console_python(), "-c", HELLO_STUB.replace("@KERNEL_USER@", KERNEL_USER)],
        env=child_env(tmp_path), cwd=tmp_path, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "3 the kernel does not answer: run directory parent"


# -- what stops it from serving -------------------------------------------------------------


def test_without_a_kernel_the_console_serves_nothing_and_exits_3(site, tmp_path):
    console_python()
    running_ = RunningConsole(site, tmp_path).start(wait=False, serve=False)
    assert finished(running_) == 3
    assert (
        "the kernel does not answer" in running_.text()
        and "serving on" not in running_.text()
    )
    # the listener was closed with the process: nothing answers on the port
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", running_.port), timeout=3)


def test_a_console_the_settings_turn_off_is_refused_by_the_kernel_and_exits_3(
    site, tmp_path
):
    console_python()
    site.change(enabled=False)
    running_ = RunningConsole(site, tmp_path).start(wait=False)
    assert finished(running_) == 3
    assert "console off" in running_.text() and "serving on" not in running_.text()


def test_a_listener_that_is_not_the_signed_bind_exits_3_before_serving(site, tmp_path):
    console_python()
    running_ = RunningConsole(site, tmp_path, bind_change=False).start(wait=False)
    assert finished(running_) == 3
    assert "bind mismatch" in running_.text() and "serving on" not in running_.text()
    assert site.entries("console_started") == []


def test_the_tls_12_exception_for_rsa_cards_is_not_served(site, tmp_path):
    console_python()
    site.change(session={"tls12_for_rsa_cards": True})
    running_ = RunningConsole(site, tmp_path).start(wait=False)
    assert finished(running_) == 5 and "not served" in running_.text()


def test_fips_mode_without_a_fips_provider_does_not_start(site, tmp_path):
    console_python()
    running_ = RunningConsole(site, tmp_path, extra_env={"NGARI_FIPS": "1"}).start(
        wait=False
    )
    assert finished(running_) == 5
    assert (
        "not serving: fips" in running_.text()
        or "not serving: library" in running_.text()
    )
    assert site.entries("console_started") == []


def server_cert_problem(site, tmp_path, mutate, *, expect="server certificate"):
    running_ = RunningConsole(site, tmp_path)
    mutate(running_)
    running_.start(wait=False)
    assert finished(running_) == 5, running_.text()
    assert expect in running_.text() and "serving on" not in running_.text()


def test_a_server_certificate_that_has_expired_is_refused(site, tmp_path):
    console_python()

    def expire(run):
        key_path = Path(run.env["NGARI_CONSOLE_STATE_DIR"]) / "tls" / "server.key"
        key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(now - dt.timedelta(days=30)).not_valid_after(now - dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA384())
        )  # fmt: skip
        run.server_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    server_cert_problem(site, tmp_path, expire)


def test_a_server_certificate_the_settings_do_not_name_is_refused(site, tmp_path):
    console_python()
    site.change(server_cert_sha256="0" * 64)
    server_cert_problem(site, tmp_path, lambda run: None)


def test_the_server_certificate_the_settings_name_is_served(site, tmp_path):
    console_python()
    from core.console import keygen

    running_ = RunningConsole(site, tmp_path)
    site.change(server_cert_sha256=keygen.certificate_sha256(str(running_.server_cert)))
    running_.start()
    try:
        assert running_.browser("alice").login()[0] == 200
    finally:
        running_.kill()


def test_a_server_key_others_can_read_or_that_is_missing_is_refused(site, tmp_path):
    console_python()
    server_cert_problem(
        site,
        tmp_path,
        lambda run: os.chmod(run.server_cert.with_name("server.key"), 0o640),
    )


def test_a_server_key_that_is_missing_is_refused(site, tmp_path):
    console_python()
    server_cert_problem(
        site, tmp_path, lambda run: run.server_cert.with_name("server.key").unlink()
    )


def test_a_server_key_that_does_not_match_the_certificate_is_refused(site, tmp_path):
    console_python()

    def swap(run):
        other = tmp_path / "other"
        from core.console import keygen

        done = keygen.generate(str(other), "127.0.0.1", None, 30, {})
        shutil.copy(done["certificate"], run.server_cert)

    server_cert_problem(site, tmp_path, swap)


def test_files_that_differ_from_the_asset_manifest_are_refused(site, tmp_path):
    console_python()
    ui = tmp_path / "ui"
    shutil.copytree(ROOT / "packaging" / "console-ui", ui)
    script = next((ui / "assets").glob("*.js"))
    with open(script, "ab") as handle:
        handle.write(b"// changed\n")
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_UI_DIR": str(ui)}
    ).start(wait=False)
    assert finished(running_) == 5
    assert "assets" in running_.text() and "serving on" not in running_.text()


# -- idle exit and signals ------------------------------------------------------------------


def test_the_console_exits_when_nothing_has_used_it_for_the_idle_time(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_IDLE_SECONDS": "2"}
    ).start()
    started = time.monotonic()
    assert finished(running_) == 0
    assert 1.5 < time.monotonic() - started < 10
    assert running_.summary()["reason"] == "idle"


def test_a_session_or_an_open_connection_keeps_the_console_up(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_IDLE_SECONDS": "2"}
    ).start()
    try:
        page = running_.browser("alice")
        page.login()
        time.sleep(4)
        assert running_.proc.poll() is None
        assert page.post("/api/logout")[0] == 200
        page.close()
        assert finished(running_) == 0
        assert running_.summary()["reason"] == "idle"
        # the session was closed at logout, not left to the kernel's timer
        assert [
            e["details"]["reason"] for e in site.entries("console_session_closed")
        ] == ["logout"]
    finally:
        running_.kill()


def test_the_hello_carries_the_digest_of_the_asset_manifest_it_serves(running):
    import hashlib

    from core.console import assets

    raw = (ROOT / "packaging" / "console-ui" / "asset-manifest.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    _files, computed = assets.load(str(ROOT / "packaging" / "console-ui"))
    assert (
        computed == digest
        and assets.manifest_digest(str(ROOT / "packaging" / "console-ui")) == digest
    )
    running.site.service.flush(force=True)
    started = running.site.entries("console_started")
    assert started and started[-1]["details"]["asset_manifest_sha256"] == digest
    assert running.stop(signal.SIGTERM) == 0


def test_a_missing_manifest_gives_no_digest(tmp_path):
    from core.console import assets

    assert assets.manifest_digest(str(tmp_path)) is None


def test_a_signal_ends_the_sessions_in_the_kernel_and_writes_the_exit_line(running):
    alice, bob = running.browser("alice"), running.browser("bob")
    alice.login()
    bob.login()
    assert running.stop(signal.SIGTERM) == 0
    summary = running.summary()
    assert (
        summary["reason"] == "signal"
        and summary["requests"] >= 2
        and summary["connections"] >= 2
    )
    reasons = sorted(
        e["details"]["reason"] for e in running.site.entries("console_session_closed")
    )
    assert reasons == ["console exit", "console exit"]


# -- the signed settings it follows ---------------------------------------------------------


def test_a_removed_authority_ends_the_console_with_status_4(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REFRESH_SECONDS": "1"}
    ).start()
    try:
        site.change(trust={"cas": []})
        assert finished(running_, 20) == 4
        assert "the signed settings changed" in running_.text()
    finally:
        running_.kill()


def test_a_crl_that_arrives_while_the_console_serves_is_loaded(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REFRESH_SECONDS": "1"}
    ).start()
    try:
        assert running_.browser("carol").login()[0] == 200
        now = dt.datetime.now(dt.timezone.utc)
        site.import_crl(
            number=2,
            last=now - dt.timedelta(minutes=10),
            revoked=[site.certs["carol"].serial_number],
        )
        time.sleep(3)
        page = running_.browser("carol")
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            page.get("/api/banner")
            page.get("/api/banner")
        assert running_.browser("alice").login()[0] == 200
    finally:
        running_.kill()


def test_a_kernel_that_goes_away_ends_the_console_with_status_3(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REFRESH_SECONDS": "1"}
    ).start()
    try:
        site.stop()
        assert finished(running_, 20) == 3
        assert "the kernel" in running_.text()
    finally:
        running_.kill()


def test_a_new_settings_version_that_only_changes_the_session_numbers_is_followed_without_a_restart(
    site, tmp_path
):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REFRESH_SECONDS": "1"}
    ).start()
    try:
        site.change(banner="Another banner.")
        time.sleep(2.5)
        assert running_.proc.poll() is None
    finally:
        running_.kill()


# -- the kernel holds no network socket while the console serves ----------------------------


def test_the_kernel_process_holds_no_tcp_or_udp_socket_while_the_console_listens(
    running,
):
    page = running.browser("alice")
    assert page.login()[0] == 200
    assert page.get("/api/overview")[0] == 200
    # this process runs the kernel and its console API (a Unix socket)
    assert _network_sockets(os.getpid()) == []
    mine = [line for line in _network_sockets(running.proc.pid)]
    assert (
        len(mine) == 1
        and mine[0].startswith("tcp: ")
        and f":{running.port:04X} " in mine[0].upper().replace("  ", " ") + " "
    )
    assert mine[0].split()[4] == "0A"
    listeners = [
        name
        for name in os.listdir(f"/proc/{running.proc.pid}/net")
        if name in ("tcp", "udp", "tcp6", "udp6")
    ]
    assert listeners
    page.close()


# -- resident memory ------------------------------------------------------------------------


def rss_kib(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise AssertionError("no VmRSS")


def test_the_console_stays_inside_the_memory_budget_idle_and_with_four_sessions(
    running, capsys
):
    idle = rss_kib(running.proc.pid)
    pages = [running.browser(user) for user in ("alice", "bob", "carol", "dave")]
    for page in pages:
        assert page.login()[0] == 200
        assert page.get("/api/overview")[0] == 200
    loaded = rss_kib(running.proc.pid)
    with capsys.disabled():
        print(
            f"\nconsole RSS: idle {idle / 1024:.1f} MiB, 4 sessions {loaded / 1024:.1f} MiB"
        )
    assert idle < 150 * 1024 and loaded < 250 * 1024


# -- trust that changes while the console serves ----------------------------------------


def test_a_revoked_card_stays_refused_after_the_newer_crl_lapses(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REFRESH_SECONDS": "1"}
    ).start()
    try:
        assert running_.browser("carol").login()[0] == 200
        now = dt.datetime.now(dt.timezone.utc)
        site.import_crl(
            number=2,
            last=now - dt.timedelta(minutes=10),
            next_=now + dt.timedelta(seconds=6),
            revoked=[site.certs["carol"].serial_number],
        )
        time.sleep(3)
        for user in ("carol",):
            with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
                page = running_.browser(user)
                page.get("/api/banner")
                page.get("/api/banner")
        # the CRL that revokes the card lapses: nothing is served, and the card
        # is not served by the older CRL that was in date
        time.sleep(7)
        for user in ("carol", "alice"):
            with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
                page = running_.browser(user)
                page.get("/api/banner")
                page.get("/api/banner")
    finally:
        running_.kill()


def test_a_console_that_cannot_follow_the_kernel_stops_serving(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REFRESH_SECONDS": "1"}
    ).start()
    try:
        runtime = tmp_path / "rt"
        shutil.rmtree(runtime)
        runtime.write_text("a file where the directory was")
        now = dt.datetime.now(dt.timezone.utc)
        site.import_crl(
            number=2,
            last=now - dt.timedelta(minutes=10),
            revoked=[site.certs["carol"].serial_number],
        )
        assert finished(running_, 20) == 5
        assert "runtime directory" in running_.text()
    finally:
        running_.kill()


WATCH_SNIPPET = """
import asyncio, json
from core.console import __main__ as m

c = m.Console({"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": "1", "NGARI_CONSOLE_REFRESH_SECONDS": "1"})


class Sessions:
    def sweep(self):
        if "{break_sweep}" == "yes":
            raise OSError("sweep")

    def __len__(self):
        return 0


class Web:
    open = set()
    pending = set()
    sessions = Sessions()


c.web = Web()
stops = []


class Server:
    should_exit = False


c.server = Server()
c.stop = lambda code, reason: stops.append([code, reason])


async def boom():
    raise KeyError("a malformed hello")


c.refresh = boom


async def main():
    task = asyncio.create_task(c.watch())
    task.add_done_callback(c.watch_ended)
    await asyncio.sleep(3)
    task.cancel()


asyncio.run(main())
print(json.dumps(stops))
"""


@pytest.mark.parametrize("break_sweep", ["no", "yes"])
def test_a_watch_that_fails_stops_the_console_with_status_5(tmp_path, break_sweep):
    done = subprocess.run(
        [console_python(), "-c", WATCH_SNIPPET.replace("{break_sweep}", break_sweep).replace(
                "@KERNEL_USER@", KERNEL_USER
            )],
        env=child_env(tmp_path), cwd=tmp_path, capture_output=True, text=True,
        timeout=60, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    import json

    stops = json.loads(done.stdout.splitlines()[-1])
    assert stops and stops[0][0] == 5, stops
    # A failed refresh is caught where it happens; a failure elsewhere in the
    # watch is stopped by the done callback.
    assert stops[0][1] == (
        "the watch ended" if break_sweep == "yes" else "refresh failed"
    )


TUNING_SNIPPET = """
import json, os
from core.console import __main__ as m

out = {}
for flag, value in (("1", "nan"), ("1", "inf"), ("1", "-5"), ("1", "99"), ("1", "x"), ("0", "2")):
    environ = {"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": flag, "NGARI_CONSOLE_REFRESH_SECONDS": value}
    out[f"{flag}:{value}"] = m.Console(environ).refresh_seconds
idle = m.Console({"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": "1", "NGARI_CONSOLE_IDLE_SECONDS": "nan"})
out["idle nan"] = idle.idle_seconds
print(json.dumps(out))
"""


def test_the_tuning_variables_need_the_test_flag_and_a_finite_number(tmp_path):
    import json

    done = subprocess.run(
        [console_python(), "-c", TUNING_SNIPPET.replace("@KERNEL_USER@", KERNEL_USER)],
        env=child_env(tmp_path), cwd=tmp_path, capture_output=True, text=True,
        timeout=60, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    got = json.loads(done.stdout.splitlines()[-1])
    assert got == {
        "1:nan": 15.0, "1:inf": 15.0, "1:-5": 1.0, "1:99": 15.0, "1:x": 15.0,
        "0:2": 15.0, "idle nan": 600.0,
    }  # fmt: skip


def test_a_runtime_directory_others_can_use_is_refused(site, tmp_path):
    console_python()
    runtime = tmp_path / "rt"
    runtime.mkdir(mode=0o755)
    os.chmod(runtime, 0o755)
    running_ = RunningConsole(site, tmp_path).start(wait=False)
    assert finished(running_) == 5
    assert (
        "runtime directory" in running_.text() and "serving on" not in running_.text()
    )


def test_a_runtime_directory_owned_by_another_user_is_refused(site, tmp_path):
    console_python()
    if os.geteuid() != 0:
        pytest.skip("needs root to give a directory to another user")
    runtime = tmp_path / "rt"
    runtime.mkdir(mode=0o700)
    os.chmod(runtime, 0o700)
    os.chown(runtime, 65534, 65534)
    running_ = RunningConsole(site, tmp_path).start(wait=False)
    assert finished(running_) == 5
    assert (
        "runtime directory" in running_.text() and "serving on" not in running_.text()
    )


# -- a flood of connections that never finish a handshake -----------------------------------


def open_count(pid: int) -> int:
    return len(os.listdir(f"/proc/{pid}/fd"))


def idle_connects(port, source, count):
    held = []
    for _ in range(count):
        raw = socket.socket()
        raw.settimeout(5)
        raw.bind((source, 0))
        try:
            raw.connect(("127.0.0.1", port))
        except OSError:
            raw.close()
            continue
        held.append(raw)
    return held


def test_idle_connects_from_one_source_do_not_keep_a_real_client_out(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_HANDSHAKE_SECONDS": "5"}
    ).start()
    try:
        before = open_count(running_.proc.pid)
        flood = idle_connects(running_.port, "127.0.0.2", 150)
        time.sleep(1)
        during = open_count(running_.proc.pid)
        assert during - before <= 16 + 2, (before, during)
        assert running_.browser("alice").login()[0] == 200
        for raw in flood:
            raw.close()
        running_.stop()
        assert running_.summary()["refused_connections"] >= 100
    finally:
        running_.kill()


def test_pending_handshakes_are_capped_across_sources(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_HANDSHAKE_SECONDS": "5"}
    ).start()
    try:
        before = open_count(running_.proc.pid)
        flood = []
        for index in range(2, 7):
            flood += idle_connects(running_.port, f"127.0.0.{index}", 16)
        time.sleep(0.5)
        during = open_count(running_.proc.pid)
        assert during - before <= 32 + 2, (before, during)
        for raw in flood:
            raw.close()
        time.sleep(1)
        assert running_.browser("alice").login()[0] == 200
        running_.stop()
        assert running_.summary()["refused_connections"] >= 40
    finally:
        running_.kill()


def test_a_request_head_that_drips_in_is_cut_off(site, tmp_path):
    console_python()
    running_ = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REQUEST_SECONDS": "1"}
    ).start()
    try:
        ctx = running_.context("alice")
        raw = socket.create_connection(("127.0.0.1", running_.port), timeout=10)
        got = b""
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_socket:
            tls_socket.settimeout(10)
            tls_socket.sendall(
                b"GET /api/banner HTTP/1.1\r\nHost: " + running_.hosts.encode()
            )
            try:
                for _ in range(14):
                    tls_socket.sendall(b"\r\nX-Slow: a")
                    time.sleep(0.5)
                got = tls_socket.recv(100)
            except (ssl.SSLError, OSError):
                pass
        assert not got.startswith(b"HTTP/1.1 200")
        assert running_.browser("alice").login()[0] == 200
        running_.stop()
        assert running_.summary()["slow_heads"] >= 1
    finally:
        running_.kill()


GATE_SNIPPET = """
import asyncio, json, socket
from core.console import guard, routes, server

guard.FIRST_BYTE_SECONDS = 0.3


class Transport:
    def __init__(self, address, sock):
        self.address, self.sock, self.aborted = address, sock, False

    def pause_reading(self):
        pass

    def resume_reading(self):
        pass

    def is_closing(self):
        return self.aborted

    def get_extra_info(self, name):
        return {"peername": (self.address, 5), "socket": self.sock}.get(name)

    def abort(self):
        self.aborted = True


def build():
    import uvicorn
    web = routes.Web(None, {}, frozenset(), ["::/0", "0.0.0.0/0"], lambda n: b"0" * n, None)
    config = uvicorn.Config(lambda: None, factory=True)
    config.load()
    gate = server.make_protocol(web, 5.0)
    return web, lambda: gate(config, uvicorn.server.ServerState(), {}, _loop=asyncio.get_running_loop())


async def main():
    out = {}
    web, make = build()
    socks, gates = [], []

    def connect(address):
        a, b = socket.socketpair()
        socks.append((a, b))
        gate, transport = make(), Transport(address, a)
        gate.connection_made(transport)
        gates.append(gate)
        return gate, transport

    # per source pending cap, IPv4 and IPv6 counted by /64
    first = [connect("127.0.0.2")[1].aborted for _ in range(9)]
    out["v4 cap"] = [first.count(False), first.count(True)]
    v6 = [connect(f"2001:db8:0:1::{n}")[1].aborted for n in range(1, 10)]
    out["v6 cap"] = [v6.count(False), v6.count(True)]
    other = connect("2001:db8:0:2::1")[1].aborted
    out["other /64"] = other
    mapped = [connect("::ffff:127.0.0.2")[1].aborted]
    out["mapped counts as v4"] = mapped[0]
    out["sources"] = sorted(web.sources)
    out["parsers"] = sum(g.http is not None for g in gates)

    # nothing sent: dropped at the first byte deadline
    await asyncio.sleep(0.6)
    out["silent dropped"] = all(g.transport.aborted for g in gates if g.transport)
    out["pending after"] = len(web.pending)
    for gate in gates:
        gate.connection_lost(None)
    out["sources after"] = sorted(web.sources)
    print(json.dumps(out))

    # a byte starts the handshake; a cut off handshake raises nothing
    web, make = build()
    loop = asyncio.get_running_loop()
    seen = []

    async def start_tls(*args, **kwargs):
        seen.append(kwargs["ssl_handshake_timeout"])

    loop.start_tls = start_tls
    a, b = socket.socketpair()
    gate, transport = make(), Transport("127.0.0.3", a)
    gate.connection_made(transport)
    b.send(b"x")
    await asyncio.sleep(0.1)
    await gate.task
    print(json.dumps({"tls started": seen, "aborted": transport.aborted,
                      "pending": len(web.pending), "sources": sorted(web.sources)}))

    # a connection closed while it waits is not watched, and one lost after
    # it is watched stops being watched
    web, make = build()
    a, b = socket.socketpair()
    closing, t1 = make(), Transport("127.0.0.4", a)
    closing.connection_made(t1)
    t1.aborted = True
    c, d = socket.socketpair()
    lost, t2 = make(), Transport("127.0.0.5", c)
    lost.connection_made(t2)
    await asyncio.sleep(0.1)
    armed = [closing.first_timer is None, lost.first_timer is not None]
    lost.connection_lost(None)
    await asyncio.sleep(0.6)
    closing.connection_lost(None)
    print(json.dumps({"armed": armed, "lost watching": lost.first_timer,
                      "dropped late": t2.aborted, "pending": len(web.pending)}))

asyncio.run(main())
"""


def test_the_gate_counts_pending_handshakes_per_network_and_drops_silent_connects(
    tmp_path,
):
    import json

    done = subprocess.run(
        [console_python(), "-c", GATE_SNIPPET],
        env=child_env(tmp_path), cwd=tmp_path, capture_output=True, text=True,
        timeout=60, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert "never retrieved" not in done.stderr, done.stderr
    first, second, third = (json.loads(x) for x in done.stdout.splitlines()[-3:])
    assert first["v4 cap"] == [8, 1]
    assert first["v6 cap"] == [8, 1]
    assert first["other /64"] is False
    assert first["mapped counts as v4"] is True
    assert first["sources"] == ["127.0.0.2", "2001:db8:0:1::/64", "2001:db8:0:2::/64"]
    assert first["parsers"] == 17
    assert first["silent dropped"] is True and first["pending after"] == 0
    assert first["sources after"] == []
    assert second == {
        "tls started": [5.0], "aborted": False, "pending": 0,
        "sources": [],
    }  # fmt: skip
    assert third == {
        "armed": [True, True], "lost watching": None, "dropped late": False,
        "pending": 0,
    }  # fmt: skip


CONTEXT_SNIPPET = """
import json, sys, tempfile
from core.console import __main__ as m, keygen, tls

stubbed = []
tls.build_context = lambda cert, key, trust, *, optional=False: stubbed.append(optional) or "ctx"
out = {}
tmp = tempfile.mkdtemp(dir=sys.argv[1])
for name, address, login in (("loopback", "127.0.0.1", True), ("lan", "192.0.2.1", True),
                             ("lan off", "192.0.2.1", False), ("loopback off", "127.0.0.1", False)):
    environ = {"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": "1", "NGARI_CONSOLE_STATE_DIR": tmp, "NGARI_STATE_DIR": tmp}
    c = m.Console(environ)
    c.check_key_files = lambda hello: None
    c.bind, c.test_login, c.hello_view = {"address": address}, login, {}
    stubbed.clear()
    c.new_context()
    out[name] = stubbed[0]

# a certificate replaced on disk is not served by a rebuilt context
done = keygen.generate(tmp + "/a", "127.0.0.1", None, 30, {})
other = keygen.generate(tmp + "/b", "127.0.0.1", None, 30, {})
c = m.Console({"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": "1"})
c.cert, c.key = done["certificate"], done["key"]
c.bind, c.test_login, c.trust_path = {"address": "127.0.0.1"}, False, "unused"
c.hello_view = {"server_cert_sha256": None, "bind": {"address": "127.0.0.1"}}
c.new_context()
import shutil
shutil.copy(other["certificate"], done["certificate"])
try:
    c.new_context()
    out["replaced"] = "served"
except m.Stop as stop:
    out["replaced"] = [stop.code, stop.reason]
print(json.dumps(out))
"""


def test_a_rebuilt_context_keeps_the_loopback_rule_and_the_certificate(tmp_path):
    import json

    done = subprocess.run(
        [console_python(), "-c", CONTEXT_SNIPPET.replace("@KERNEL_USER@", KERNEL_USER), str(tmp_path)],
        env=child_env(tmp_path), cwd=tmp_path, capture_output=True, text=True,
        timeout=60, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    got = json.loads(done.stdout.splitlines()[-1])
    assert got == {
        "loopback": True, "lan": False, "lan off": False, "loopback off": False,
        "replaced": [5, "server certificate: it changed while serving"],
    }  # fmt: skip


CHECK_MANIFEST = """
import sys
from core.console import __main__ as main
from core.console import assets

ui = sys.argv[1]
sent = []

class Kernel:
    def call(self, method, **args):
        sent.append(args.get("asset_manifest_sha256"))
        return type("Reply", (), {"result": {}})()

main.fips.providers = lambda report: []
run = main.Console({"NGARI_CONSOLE_KERNEL_USER": "@KERNEL_USER@", "NGARI_CONSOLE_TEST_TUNING": "1", "NGARI_CONSOLE_UI_DIR": ui})
run.kernel = Kernel()
real = assets.manifest_digest
# the manifest the console hashed for the hello is not the one it loads
assets.manifest_digest = lambda root: "ff" * 32
run.hello({}, {})
assert sent == ["ff" * 32], sent
run.files, run.manifest_sha = assets.load(ui)
try:
    run.check_manifest()
    raise SystemExit("no stop")
except main.Stop as stopped:
    assert stopped.code == 5 and "manifest changed" in stopped.reason
# no digest was sent although the files loaded: the kernel recorded none
assets.manifest_digest = lambda root: None
run.hello({}, {})
assert sent[-1] is None and run.sent_digest is None
try:
    run.check_manifest()
    raise SystemExit("no stop")
except main.Stop as stopped:
    assert stopped.code == 5
# the manifest that was sent passes
assets.manifest_digest = real
run.hello({}, {})
run.files, run.manifest_sha = assets.load(ui)
run.check_manifest()
print("checked")
"""


def test_a_manifest_that_is_not_the_one_the_hello_carried_stops_the_console_with_5():
    done = subprocess.run(
        [console_python(), "-c", CHECK_MANIFEST.replace("@KERNEL_USER@", KERNEL_USER), str(ROOT / "packaging" / "console-ui")],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0 and "checked" in done.stdout, done.stderr
