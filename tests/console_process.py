"""A console process under test: the real `python -m core.console` started
the way systemd starts it (a listening socket as descriptor 3, LISTEN_PID and
LISTEN_FDS set), serving a kernel console API service that runs in the test
process, and a TLS client that holds an operator's test certificate."""

import base64
import hashlib
import http.client
import json
import os
import signal
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import console_site
import pytest
from console_site import BANNER, ConsoleSite
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from trust_pki import pem

from core.kernel.data_plane import node_id, operator_auth, rng

ROOT = Path(__file__).resolve().parent.parent
PYTHON_ENV = "NGARI_CONSOLE_PYTHON"
REQUIRE_ENV = "NGARI_REQUIRE_CONSOLE_VENV"
LAUNCHER = (
    "import os, sys\n"
    "fd = int(sys.argv[1])\n"
    "if fd != 3:\n"
    "    os.dup2(fd, 3)\n"
    "    os.close(fd)\n"
    "os.environ['LISTEN_PID'] = str(os.getpid())\n"
    "os.environ['LISTEN_FDS'] = '1'\n"
    "import runpy\n"
    "from core.console import kernel_client\n"
    "kernel_client.SAME_USER_ALLOWED = True\n"
    "sys.argv = ['core.console']\n"
    "runpy.run_module('core.console', run_name='__main__', alter_sys=True)\n"
)
BANNER_SHA = hashlib.sha256(BANNER.encode()).hexdigest()


def console_python() -> str:
    """The interpreter that holds the console's own dependencies."""
    python = os.environ.get(PYTHON_ENV)
    if python:
        return python
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(f"{PYTHON_ENV} is not set")
    pytest.skip(f"{PYTHON_ENV} names no interpreter with the console's dependencies")


def child_env(tmp: Path, extra: dict | None = None) -> dict:
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "NGARI_CONSOLE_RUN_DIR": str(tmp / "run" / "console"),
        "NGARI_CONSOLE_STATE_DIR": str(tmp / "state"),
        "NGARI_CONSOLE_RUNTIME_DIR": str(tmp / "rt"),
        "NGARI_CONSOLE_UI_DIR": str(ROOT / "packaging" / "console-ui"),
        "NGARI_CONSOLE_TEST_TUNING": "1",
        "NGARI_CONSOLE_KERNEL_USER": str(os.getuid()),
    }
    env.update(extra or {})
    return env


def keygen(tmp: Path, env: dict, *args) -> subprocess.CompletedProcess:
    return subprocess.run(
        [console_python(), "-m", "core.console", "keygen", *args],
        env=env, cwd=tmp, capture_output=True, text=True, check=False,
    )  # fmt: skip


def free_listener() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(32)
    return sock


class MixedSite(ConsoleSite):
    """A console site whose operator `dave` holds an RSA 3072 key, the way an
    issuer-managed card can; the others hold P-256 keys."""

    def enrol(self, user: str):
        if user != "dave":
            return super().enrol(user)
        original = console_site.new_key
        console_site.new_key = lambda kind: original("rsa3072")
        try:
            return super().enrol(user)
        finally:
            console_site.new_key = original

    def proof(self, user: str, kind: str, key=None, as_user=None) -> dict:
        key = key or self.keys[user]
        if not isinstance(key, rsa.RSAPrivateKey):
            return super().proof(user, kind, key, as_user)
        node = node_id.read_node(self.store)
        signed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        nonce = rng.random_hex(16)
        body = operator_auth.proof_body(
            as_user or user, self.fingerprints[user], node, signed_at, nonce, kind
        )
        signature = key.sign(
            operator_auth.proof_message(body), padding.PKCS1v15(), hashes.SHA256()
        )
        return {
            "signed_at": signed_at,
            "nonce": nonce,
            "node": node,
            "signature": signature.hex(),
        }


def write_identity(tmp: Path, site, user: str) -> tuple[str, str]:
    """The user's certificate and private key as PEM files, for a TLS client."""
    folder = tmp / "clients"
    folder.mkdir(exist_ok=True)
    cert_path, key_path = folder / f"{user}.pem", folder / f"{user}.key"
    cert_path.write_bytes(pem(site.certs[user]))
    key_path.write_bytes(
        site.keys[user].private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


class RunningConsole:
    def __init__(self, site, tmp: Path, *, extra_env=None, bind_change=True):
        self.site, self.tmp = site, tmp
        self.env = child_env(tmp, extra_env)
        self.listener = free_listener()
        self.port = self.listener.getsockname()[1]
        self.log = tmp / "console.log"
        self.proc = None
        self.hosts = f"127.0.0.1:{self.port}"
        if bind_change:
            site.change(
                bind={"interface": "lo", "address": "127.0.0.1", "port": self.port}
            )
        done = keygen(tmp, self.env)
        assert done.returncode == 0, done.stdout + done.stderr
        self.server_cert = tmp / "state" / "tls" / "server.pem"

    def start(self, wait=True, serve=True):
        if serve and self.site.service is None:
            self.site.serve()
        with open(self.log, "wb") as out:
            self.proc = subprocess.Popen(
                [console_python(), "-c", LAUNCHER, str(self.listener.fileno())],
                env=self.env, cwd=self.tmp, stdout=out, stderr=subprocess.STDOUT,
                pass_fds=[self.listener.fileno()],
            )  # fmt: skip
        self.listener.close()
        if wait:
            self.wait_serving()
        return self

    def text(self) -> str:
        return self.log.read_text() if self.log.exists() else ""

    def wait_serving(self, seconds=30):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if "serving on" in self.text():
                return
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        pytest.fail("the console did not start:\n" + self.text())

    def summary(self) -> dict:
        for line in reversed(self.text().splitlines()):
            if '"console": "exit"' in line:
                return json.loads(line[line.index("{") :])
        raise AssertionError("no exit line:\n" + self.text())

    def stop(self, sig=signal.SIGTERM, seconds=30) -> int:
        if self.proc is None:
            return 0
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
        try:
            return self.proc.wait(seconds)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise

    def kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()

    # -- clients ----------------------------------------------------------------

    def context(
        self, user=None, *, minimum=ssl.TLSVersion.TLSv1_3, maximum=None, identity=None
    ):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = minimum
        if maximum is not None:
            ctx.maximum_version = maximum
        ctx.load_verify_locations(cafile=str(self.server_cert))
        ctx.check_hostname = False
        pair = identity or (write_identity(self.tmp, self.site, user) if user else None)
        if pair:
            ctx.load_cert_chain(*pair)
        return ctx

    def browser(self, user=None, **options):
        return Browser(self, self.context(user, **options))


class Browser:
    """A page's view of the console: one TLS connection, a cookie jar of one
    cookie and the CSRF token the login gave."""

    def __init__(self, running: RunningConsole, ctx: ssl.SSLContext):
        self.running, self.ctx = running, ctx
        self.conn = None
        self.cookie = None
        self.csrf = None
        self.last_tls = None

    def connect(self):
        self.close()
        self.conn = http.client.HTTPSConnection(
            "127.0.0.1", self.running.port, context=self.ctx, timeout=20
        )
        self.conn.connect()
        self.last_tls = (self.conn.sock.version(), self.conn.sock.cipher()[0])
        return self.conn

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def request(
        self,
        method,
        path,
        body=None,
        headers=None,
        *,
        csrf=True,
        origin=True,
        raw=False,
    ):
        send = {"Host": self.running.hosts, "Sec-Fetch-Site": "same-origin"}
        if self.cookie:
            send["Cookie"] = f"__Host-nsbos_session={self.cookie}"
        if method == "POST":
            send["Content-Type"] = "application/json"
            if origin:
                send["Origin"] = f"https://{self.running.hosts}"
            if csrf and self.csrf:
                send["X-CSRF-Token"] = self.csrf
        send.update(headers or {})
        data = (
            body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        )
        for attempt in (0, 1):
            if self.conn is None:
                self.connect()
            try:
                self.conn.request(method, path, body=data, headers=send)
                reply = self.conn.getresponse()
                payload = reply.read()
                break
            except (http.client.HTTPException, ConnectionError, ssl.SSLError):
                self.close()
                if attempt:
                    raise
        if reply.getheader("Connection", "").lower() == "close":
            self.close()
        parsed = payload
        if not raw and reply.getheader("Content-Type", "").startswith(
            "application/json"
        ):
            parsed = json.loads(payload)
        return reply.status, parsed, reply

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, {} if body is None else body, **kw)

    def login(self, banner_sha=BANNER_SHA):
        status, body, reply = self.post(
            "/api/session", {"banner_sha256": banner_sha}, csrf=False
        )
        if status == 200:
            cookie = reply.getheader("Set-Cookie")
            self.cookie = cookie.split(";", 1)[0].split("=", 1)[1]
            self.csrf = body["result"]["csrf_token"]
        return status, body, reply


def der_b64(cert) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def site_fixture(tmp_path, monkeypatch):
    """The body of a `site` fixture: a console site with an RSA operator."""
    made = MixedSite(tmp_path, monkeypatch)
    yield made
    made.stop()
    made.kernel.stop()


def running_fixture(site, tmp_path):
    """The body of a `running` fixture: the console started on `site`."""
    console_python()
    made = RunningConsole(site, tmp_path).start()
    yield made
    made.kill()


SPAWN = (
    "import os, sys\n"
    "fd, fds, pid = int(sys.argv[1]), sys.argv[2], sys.argv[3]\n"
    "if fd != 3:\n"
    "    os.dup2(fd, 3)\n"
    "    os.close(fd)\n"
    "if fds != '-':\n"
    "    os.environ['LISTEN_FDS'] = fds\n"
    "if pid != '-':\n"
    "    os.environ['LISTEN_PID'] = str(os.getpid()) if pid == 'self' else pid\n"
    "import runpy\n"
    "from core.console import kernel_client\n"
    "kernel_client.SAME_USER_ALLOWED = True\n"
    "sys.argv = ['core.console']\n"
    "runpy.run_module('core.console', run_name='__main__', alter_sys=True)\n"
)


def spawn(
    tmp: Path, sock, *, fds="1", pid="self", env=None
) -> subprocess.CompletedProcess:
    """The console started with a descriptor 3 and the LISTEN_* variables as
    given ('-' leaves one unset), run to its end."""
    return subprocess.run(
        [console_python(), "-c", SPAWN, str(sock.fileno()), fds, pid],
        env=child_env(tmp, env), cwd=tmp, capture_output=True, text=True,
        timeout=60, check=False, pass_fds=[sock.fileno()],
    )  # fmt: skip
