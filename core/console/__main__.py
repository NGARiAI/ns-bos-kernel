"""`python -I -m core.console`: the console process.

systemd starts it on the first connection to the listener and hands it that
listener as file descriptor 3. The process never binds a socket: without a
listener from systemd (`LISTEN_PID` this process, `LISTEN_FDS` 1) it stops.
It says hello to the kernel before it serves a byte, and stops when the
kernel does not answer, the signed settings and the listener differ, or
nothing has used it for the idle time. `keygen` makes the server key.

Exit status: 0 idle or stopped by a signal, 2 usage, 3 the kernel will not
have it, 4 the settings changed under it, 5 something local is wrong (the
listener, the library, the server key or certificate, the files).
"""

import asyncio
import contextlib
import json
import logging
import math
import os
import signal
import socket
import ssl
import sys
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor

from . import VERSION, assets, fips, guard, kernel_client, keygen, routes, server, tls
from .kernel_client import KernelClient, KernelDown, KernelRefused, kernel_user

LOG = logging.getLogger("nsbos-console")
LISTEN_FD = 3
IDLE_SECONDS = 600.0
REFRESH_SECONDS = 15.0
DEFAULT_UI_DIR = "/usr/share/nsbos-console/ui"
DEFAULT_RUNTIME_DIR = "/run/nsbos-console"
KERNEL_WORKERS = 4
BACKLOG = 32


class Stop(Exception):
    """The console must not serve. `code` is the exit status and `reason` a
    short word for the log; nothing of a secret is in either."""

    def __init__(self, code: int, reason: str):
        super().__init__(reason)
        self.code, self.reason = code, reason


def inherited_listener(environ: Mapping[str, str]) -> socket.socket:
    """The listening socket systemd handed this process, or Stop. Nothing is
    bound here: the descriptor is the only way the console gets a socket, and
    only when LISTEN_PID names this process and LISTEN_FDS is exactly 1."""
    if environ.get("LISTEN_PID") != str(os.getpid()):
        raise Stop(5, "no listener from systemd")
    if environ.get("LISTEN_FDS") != "1":
        raise Stop(5, "no listener from systemd")
    try:
        sock = socket.socket(fileno=LISTEN_FD)
    except OSError:
        raise Stop(5, "descriptor 3 is not a socket") from None
    try:
        listening = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        if (
            not listening
            or sock.type != socket.SOCK_STREAM
            or sock.family not in (socket.AF_INET, socket.AF_INET6)
        ):
            raise Stop(5, "descriptor 3 is not a listening TCP socket")
    except BaseException:
        sock.detach()
        raise
    sock.set_inheritable(False)
    sock.setblocking(False)
    return sock


def bind_of(sock: socket.socket) -> dict:
    """The listener's interface, address and port as the signed settings name
    them: the device it is bound to, or `lo` for a loopback address."""
    address, port = sock.getsockname()[:2]
    try:
        device = sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)
        device = device.split(b"\0", 1)[0].decode("ascii", "replace")
    except OSError:
        device = ""
    if not device:
        device = "lo" if tls.is_loopback(address) else "-"
    return {"interface": device, "address": address, "port": port}


TUNING_FLAG = "NGARI_CONSOLE_TEST_TUNING"


def _env_seconds(environ, name: str, default: float, low: float, high: float) -> float:
    """A time from the environment, within low and high. It is read only when
    the test flag is set, so a service's environment cannot change the times;
    a value that is not a finite number is the default."""
    if environ.get(TUNING_FLAG) != "1":
        return default
    try:
        value = float(environ.get(name, default))
    except ValueError:
        return default
    if not math.isfinite(value):
        return default
    return min(max(value, low), high)


def _kernel_uid(environ: Mapping[str, str]) -> int:
    """The user id of the kernel, from NGARI_CONSOLE_KERNEL_USER. The console
    does not start with it unset, unknown or the console's own user, except
    where a test has set kernel_client.SAME_USER_ALLOWED."""
    try:
        uid = kernel_user(environ.get("NGARI_CONSOLE_KERNEL_USER", ""))
    except ValueError as error:
        raise Stop(5, str(error)) from None
    if uid == os.getuid() and not kernel_client.SAME_USER_ALLOWED:
        raise Stop(5, "kernel user is the console's user")
    return uid


class Console:
    """One run of the process: the hello, the trust, the context, the server."""

    def __init__(self, environ: Mapping[str, str]):
        self.environ = environ
        self.kernel = KernelClient(
            kernel_uid=_kernel_uid(environ),
        )
        self.idle_seconds = _env_seconds(
            environ, "NGARI_CONSOLE_IDLE_SECONDS", IDLE_SECONDS, 1.0, 86400.0
        )
        self.refresh_seconds = _env_seconds(
            environ,
            "NGARI_CONSOLE_REFRESH_SECONDS",
            REFRESH_SECONDS,
            1.0,
            REFRESH_SECONDS,
        )
        state = keygen.state_dir(environ)
        self.cert = os.path.join(state, "tls", keygen.CERT_NAME)
        self.key = os.path.join(state, "tls", keygen.KEY_NAME)
        self.runtime = environ.get("RUNTIME_DIRECTORY", "").split(":", 1)[
            0
        ] or environ.get("NGARI_CONSOLE_RUNTIME_DIR", DEFAULT_RUNTIME_DIR)
        self.ui_dir = environ.get("NGARI_CONSOLE_UI_DIR", DEFAULT_UI_DIR)
        self.trust_path = os.path.join(self.runtime, "trust.pem")
        self.exit_code, self.exit_reason = 0, "stopped"
        self.cert_digest: str | None = None
        self.sent_digest: str | None = None

    # -- start ------------------------------------------------------------------

    def hello(self, bind: dict, report: dict) -> dict:
        digest = assets.manifest_digest(self.ui_dir)
        self.sent_digest = digest
        extra = {} if digest is None else {"asset_manifest_sha256": digest}
        try:
            return self.kernel.call(
                "console_hello",
                version=VERSION,
                bind=bind,
                tls={
                    "library": ssl.OPENSSL_VERSION,
                    "providers": fips.providers(report),
                },
                **extra,
            ).result
        except KernelRefused as refused:
            raise Stop(3, f"the kernel refused the hello: {refused.reason}") from None
        except KernelDown as down:
            detail = f": {down.reason}" if down.reason else ""
            raise Stop(3, f"the kernel does not answer{detail}") from None

    def check_manifest(self) -> None:
        """The manifest the files were read against is the one the hello
        carried, so the digest the kernel recorded is the one served."""
        if self.sent_digest is None or self.manifest_sha != self.sent_digest:
            raise Stop(5, "assets: the manifest changed while the console started")

    def check_key_files(self, hello: dict) -> None:
        """The server key is the console's own, private, and matches the
        certificate; the certificate is in date and is the one the signed
        settings name."""
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(self.key, flags)
        except OSError:
            raise Stop(5, "server certificate: the key cannot be opened") from None
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if (info.st_mode & 0o077) or info.st_uid != os.geteuid():
            raise Stop(5, "server certificate: the key is not private to the console")
        try:
            digest = keygen.certificate_sha256(self.cert)
            problem = keygen.validity_problem(self.cert, self.environ)
        except (OSError, keygen.KeygenError):
            raise Stop(5, "server certificate: it cannot be read") from None
        if problem:
            raise Stop(5, f"server certificate: it is {problem}")
        held = hello.get("server_cert_sha256")
        loopback = tls.is_loopback(hello["bind"]["address"])
        if held is None and not loopback:
            raise Stop(5, "server certificate: the settings name none for this bind")
        if held is not None and held != digest:
            raise Stop(5, "server certificate: it is not the one the settings name")
        if self.cert_digest is not None and digest != self.cert_digest:
            raise Stop(5, "server certificate: it changed while serving")
        self.cert_digest = digest

    def check_runtime(self) -> None:
        """The runtime directory is the process's own and private: nothing
        another user can write is next to the trust file."""
        try:
            os.makedirs(self.runtime, mode=0o700, exist_ok=True)
            fd = os.open(
                self.runtime,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )
        except OSError:
            raise Stop(5, "the runtime directory cannot be used") from None
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise Stop(5, "the runtime directory is not private to the console")

    def new_context(self):
        """A TLS context from the files now on disk. A change of trust makes a
        new one: a context only ever adds CRLs, and an in-date older CRL would
        keep winning over a newer one that has lapsed."""
        self.check_key_files(self.hello_view)
        optional = tls.client_cert_optional(self.test_login, self.bind["address"])
        try:
            return tls.build_context(
                self.cert, self.key, self.trust_path, optional=optional
            )
        except (ssl.SSLError, OSError):
            raise Stop(5, "server certificate: the context cannot be built") from None

    def load_trust(self, hello: dict) -> None:
        self.check_runtime()
        tls.write_trust(
            self.trust_path,
            [c["pem"] for c in hello["cas"]],
            [c["pem"] for c in hello["crls"]],
        )

    def start(self, sock: socket.socket) -> None:
        report = fips.require(self.environ)
        LOG.info(
            "TLS library: %s (providers: %s)",
            report["openssl"],
            ",".join(fips.providers(report)),
        )
        bind = bind_of(sock)
        hello = self.hello(bind, report)
        if hello.get("session", {}).get("tls12_for_rsa_cards"):
            raise Stop(5, "the TLS 1.2 exception for RSA cards is on and is not served")
        self.check_key_files(hello)
        try:
            self.files, self.manifest_sha = assets.load(
                self.ui_dir, hello.get("asset_manifest_sha256")
            )
        except assets.AssetError as error:
            raise Stop(5, f"assets: {error}") from None
        self.check_manifest()
        self.load_trust(hello)
        self.hello_view = hello
        self.bind = bind
        self.test_login = bool(hello.get("test_login"))
        context = self.new_context()
        self.web = routes.Web(
            self.kernel, self.files, guard.allowed_hosts(bind["address"], bind["port"]),
            list(hello["allow"]), ssl.RAND_bytes, ThreadPoolExecutor(KERNEL_WORKERS),
        )  # fmt: skip
        self.web.context = context
        self.web.test_login = self.test_login
        self.web.request_seconds = _env_seconds(
            self.environ,
            "NGARI_CONSOLE_REQUEST_SECONDS",
            guard.REQUEST_SECONDS,
            0.5,
            guard.REQUEST_SECONDS,
        )
        self.web.on_test_change = self.test_changed

    def test_changed(self, on: bool) -> None:
        """The kernel's test login came on or went off: the TLS context asks
        for a client certificate, or only allows one, to match. A test login
        is served on loopback only."""
        self.test_login = on
        self.web.context = self.new_context()

    # -- run --------------------------------------------------------------------

    async def run(self, sock: socket.socket) -> None:
        import uvicorn

        handshake = _env_seconds(
            self.environ,
            "NGARI_CONSOLE_HANDSHAKE_SECONDS",
            tls.HANDSHAKE_SECONDS,
            0.5,
            tls.HANDSHAKE_SECONDS,
        )
        app = routes.Frame(routes.build(self.web), self.web)
        config = uvicorn.Config(
            app,
            http=server.make_protocol(self.web, handshake),
            ws="none",
            lifespan="off",
            interface="asgi3",
            log_config=None,
            access_log=False,
            server_header=False,
            proxy_headers=False,
            backlog=BACKLOG,
            limit_concurrency=guard.MAX_CONNECTIONS,
            timeout_keep_alive=5,
            h11_max_incomplete_event_size=guard.HEADER_BLOCK_BYTES,
            timeout_graceful_shutdown=5,
        )

        class QuietServer(uvicorn.Server):
            """uvicorn's server without its signal handling, which raises the
            signal again after a clean shutdown and so ends the process
            before it can close its sessions and write its exit line."""

            @contextlib.contextmanager
            def capture_signals(self):
                yield

        self.server = QuietServer(config)
        loop = asyncio.get_running_loop()
        for number in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(number, self.stop, 0, "signal")
        watcher = asyncio.create_task(self.watch())
        watcher.add_done_callback(self.watch_ended)
        try:
            await self.server.serve(sockets=[sock])
        finally:
            watcher.cancel()
            await self.close_sessions()

    def stop(self, code: int, reason: str) -> None:
        if self.exit_reason == "stopped":
            self.exit_code, self.exit_reason = code, reason
        self.server.should_exit = True

    def watch_ended(self, task) -> None:
        """The watching task is what stops an idle console, follows the
        settings and drops expired sessions, so a console without it must not
        keep serving."""
        if task.cancelled():
            return
        if task.exception() is not None:
            LOG.error("the watch failed")
        self.stop(5, "the watch ended")

    async def watch(self) -> None:
        """Once a second: drop sessions past their limits, stop when idle,
        and every refresh interval ask the kernel again for the settings and
        the trust material."""
        web = self.web
        quiet_since = time.monotonic()
        next_refresh = quiet_since + self.refresh_seconds
        while True:
            await asyncio.sleep(1.0)
            now = time.monotonic()
            web.sessions.sweep()
            if web.open or web.pending or len(web.sessions):
                quiet_since = now
            elif now - quiet_since >= self.idle_seconds:
                self.stop(0, "idle")
                return
            if now >= next_refresh:
                next_refresh = now + self.refresh_seconds
                try:
                    await self.refresh()
                except Stop as stop:
                    self.stop(stop.code, stop.reason)
                    return
                except Exception:
                    LOG.exception("the refresh failed")
                    self.stop(5, "refresh failed")
                    return

    async def refresh(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            reply = await loop.run_in_executor(
                self.web.pool,
                lambda: self.kernel.call(
                    "console_hello",
                    version=VERSION,
                    bind=self.bind,
                    tls={
                        "library": ssl.OPENSSL_VERSION,
                        "providers": fips.providers(fips.probe(self.environ)),
                    },
                    asset_manifest_sha256=self.manifest_sha,
                ),
            )
        except KernelRefused as refused:
            raise Stop(3, f"the kernel refused the hello: {refused.reason}") from None
        except KernelDown as down:
            detail = f": {down.reason}" if down.reason else ""
            raise Stop(3, f"the kernel does not answer{detail}") from None
        hello = reply.result
        old = {c["sha256"] for c in self.hello_view["cas"]}
        new = {c["sha256"] for c in hello["cas"]}
        if (
            not old <= new
            or hello["bind"] != self.bind
            or hello.get("server_cert_sha256")
            != self.hello_view.get("server_cert_sha256")
            or hello.get("session", {}).get("tls12_for_rsa_cards")
        ):
            raise Stop(4, "the signed settings changed")
        if hello["allow"] != self.web.allow:
            self.web.allow = list(hello["allow"])
        if hello.get("asset_manifest_sha256") not in (None, self.manifest_sha):
            raise Stop(4, "the signed settings changed")
        if new != old or [c["pem"] for c in hello["crls"]] != [
            c["pem"] for c in self.hello_view["crls"]
        ]:
            self.load_trust(hello)
            self.web.context = self.new_context()
        self.hello_view = hello
        self.web.set_test_login(bool(hello.get("test_login")))

    async def close_sessions(self) -> None:
        """Tell the kernel each remaining session ended with the process."""
        for gate in list(self.web.pending):
            gate.transport.abort()
        for session in self.web.sessions.all():
            try:
                await asyncio.wait_for(self.web.end(session, "console exit"), 5.0)
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001 - best effort at exit
                break

    def summary(self) -> str:
        stats = getattr(getattr(self, "web", None), "stats", {})
        return json.dumps(
            {"console": "exit", "reason": self.exit_reason, **stats}, sort_keys=True
        )


def serve(environ: Mapping[str, str]) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(name)s: %(message)s", stream=sys.stderr
    )
    try:
        console = Console(environ)
        sock = inherited_listener(environ)
        console.start(sock)
    except Stop as stop:
        LOG.error("not serving: %s", stop.reason)
        return stop.code
    except fips.FipsError as error:
        LOG.error("not serving: %s (%s)", error.reason, error)
        return 5
    LOG.info("serving on %s:%d", console.bind["address"], console.bind["port"])
    try:
        asyncio.run(console.run(sock))
    except Stop as stop:
        console.exit_code, console.exit_reason = stop.code, stop.reason
    LOG.info("%s", console.summary())
    return console.exit_code


def main(
    argv: list[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    if argv[:1] == ["keygen"]:
        return keygen.main(argv[1:], environ)
    if argv:
        print("usage: python -m core.console [keygen ...]", file=sys.stderr)
        return 2
    return serve(environ)


if __name__ == "__main__":
    sys.exit(main())
