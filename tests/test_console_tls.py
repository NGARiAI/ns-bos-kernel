"""The console's TLS front: which handshakes succeed and which fail, and that
a connection that fails reaches no route (docs/CONSOLE_PROCESS.md)."""

import datetime as dt
import re
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest
from console_process import (
    RunningConsole,
    console_python,
    running_fixture,
    site_fixture,
    write_identity,
)

ROOT = Path(__file__).resolve().parent.parent
APPROVED = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"}


@pytest.fixture
def site(tmp_path, monkeypatch):
    yield from site_fixture(tmp_path, monkeypatch)


@pytest.fixture
def running(site, tmp_path):
    yield from running_fixture(site, tmp_path)


def suite_cnf(tmp_path: Path) -> Path:
    """The shipped configuration without its provider lines: its TLS section
    on this machine's default provider."""
    text = (ROOT / "packaging" / "openssl" / "console-openssl.cnf").read_text()
    text = re.sub(r"^(providers|alg_section) = .*$\n", "", text, flags=re.MULTILINE)
    text = re.sub(r"^\.include .*$\n", "", text, flags=re.MULTILINE)
    path = tmp_path / "tls-only.cnf"
    path.write_text(text)
    return path


def fails_before_any_route(running, browser):
    """A client whose handshake the console refuses sees no HTTP answer."""
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        browser.get("/api/banner")
        browser.get("/api/banner")
    browser.close()


def counters_after_stop(running):
    assert running.stop() == 0
    return running.summary()


@pytest.mark.parametrize("user", ["alice", "dave"])
def test_a_tls_13_handshake_with_a_client_certificate_succeeds(site, tmp_path, user):
    # alice holds a P-256 key and dave an RSA key
    console_python()
    running = RunningConsole(
        site, tmp_path, extra_env={"OPENSSL_CONF": str(suite_cnf(tmp_path))}
    ).start()
    try:
        page = running.browser(user)
        status, body, _ = page.login()
        assert status == 200, (body, running.text())
        assert body["result"]["user"] == user
        assert page.last_tls[0] == "TLSv1.3" and page.last_tls[1] in APPROVED
        status, body, _ = page.get("/api/overview")
        assert status == 200 and body["ok"] is True
    finally:
        running.kill()


def test_no_session_ticket_is_issued_and_a_saved_session_is_not_resumed(running):
    page = running.browser("alice")
    page.connect()
    page.get("/api/banner")
    saved = page.conn.sock.session
    page.close()
    ctx = page.ctx
    raw = socket.create_connection(("127.0.0.1", running.port), timeout=10)
    try:
        wrapped = ctx.wrap_socket(raw, server_hostname="127.0.0.1", session=saved)
    except (ssl.SSLError, OSError):
        wrapped = None
    if wrapped is not None:
        assert wrapped.session_reused is False
        wrapped.close()
    assert saved is None or not saved.has_ticket


def test_a_tls_12_client_is_refused_and_no_request_is_counted(running):
    page = running.browser(
        "alice", minimum=ssl.TLSVersion.TLSv1_2, maximum=ssl.TLSVersion.TLSv1_2
    )
    with pytest.raises(ssl.SSLError):
        page.connect()
    assert counters_after_stop(running)["requests"] == 0


def test_a_client_with_no_certificate_reaches_no_route(running):
    page = running.browser(None)
    fails_before_any_route(running, page)
    assert counters_after_stop(running)["requests"] == 0


def test_a_certificate_from_another_authority_reaches_no_route(running, tmp_path):
    from trust_pki import CA, new_key, pem

    other = CA("Other Root", "p384")
    key = new_key("p256")
    cert = other.issue(key.public_key(), cn="mallory")
    from cryptography.hazmat.primitives import serialization

    cert_path, key_path = tmp_path / "m.pem", tmp_path / "m.key"
    cert_path.write_bytes(pem(cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    page = running.browser(identity=(str(cert_path), str(key_path)))
    fails_before_any_route(running, page)
    assert counters_after_stop(running)["requests"] == 0


def test_an_expired_certificate_reaches_no_route(running, tmp_path):
    from cryptography.hazmat.primitives import serialization
    from trust_pki import new_key, pem

    key = new_key("p256")
    cert = running.site.ca.issue(key.public_key(), cn="alice", days=-0.5)
    cert_path, key_path = tmp_path / "x.pem", tmp_path / "x.key"
    cert_path.write_bytes(pem(cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    page = running.browser(identity=(str(cert_path), str(key_path)))
    fails_before_any_route(running, page)
    assert counters_after_stop(running)["requests"] == 0


def test_a_revoked_certificate_reaches_no_route_and_a_valid_one_still_does(
    site, tmp_path
):
    console_python()
    site.import_crl(number=2, revoked=[site.certs["carol"].serial_number])
    running = RunningConsole(site, tmp_path).start()
    try:
        fails_before_any_route(running, running.browser("carol"))
        assert running.browser("alice").login()[0] == 200
        running.stop()
        # alice's login was counted, carol's attempt was not
        assert running.summary()["requests"] == 1
    finally:
        running.kill()


def test_a_crl_past_its_next_update_ends_every_handshake(site, tmp_path):
    console_python()
    now = dt.datetime.now(dt.timezone.utc)
    site.import_crl(
        number=2,
        last=now - dt.timedelta(minutes=5),
        next_=now + dt.timedelta(seconds=3),
    )
    time.sleep(4)
    running = RunningConsole(site, tmp_path).start()
    try:
        fails_before_any_route(running, running.browser("alice"))
        assert counters_after_stop(running)["requests"] == 0
    finally:
        running.kill()


def test_a_chain_with_no_crl_held_for_its_authority_ends_the_handshake(site, tmp_path):
    console_python()
    for crl in (site.store / "console" / "trust" / "crls").glob("*"):
        crl.unlink()
    running = RunningConsole(site, tmp_path).start()
    try:
        fails_before_any_route(running, running.browser("alice"))
        assert counters_after_stop(running)["requests"] == 0
    finally:
        running.kill()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl program")
@pytest.mark.parametrize("configured", [True, False])
def test_a_client_offering_only_chacha20_gets_no_answer(site, tmp_path, configured):
    console_python()
    extra = {"OPENSSL_CONF": str(suite_cnf(tmp_path))} if configured else {}
    running = RunningConsole(site, tmp_path, extra_env=extra).start()
    try:
        cert, key = write_identity(tmp_path, site, "alice")
        done = subprocess.run(
            ["openssl", "s_client", "-connect", f"127.0.0.1:{running.port}", "-tls1_3",
             "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-cert", cert, "-key", key,
             "-CAfile", str(running.server_cert), "-quiet"],
            input=f"GET /api/banner HTTP/1.1\r\nHost: {running.hosts}\r\n\r\n",
            capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        assert "HTTP/1.1" not in done.stdout
        assert running.stop() == 0
        assert running.summary()["requests"] == 0
    finally:
        running.kill()


def test_a_client_offering_aes_gcm_with_chacha20_is_served_with_aes_gcm(site, tmp_path):
    console_python()
    if shutil.which("openssl") is None:
        pytest.skip("needs the openssl program")
    running = RunningConsole(
        site, tmp_path, extra_env={"OPENSSL_CONF": str(suite_cnf(tmp_path))}
    ).start()
    try:
        cert, key = write_identity(tmp_path, site, "alice")
        done = subprocess.run(
            ["openssl", "s_client", "-connect", f"127.0.0.1:{running.port}", "-tls1_3",
             "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
             "-cert", cert, "-key", key, "-CAfile", str(running.server_cert), "-ign_eof"],
            input=f"GET /api/banner HTTP/1.1\r\nHost: {running.hosts}\r\nConnection: close\r\n\r\n",
            capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        assert "HTTP/1.1 200" in done.stdout
        assert "Cipher is TLS_AES_128_GCM_SHA256" in done.stdout
    finally:
        running.kill()


@pytest.mark.parametrize("digest", ["sha384", "sha256"])
def test_a_client_certificate_from_an_rsa_authority_passes_the_shipped_suite_configuration(
    tmp_path, monkeypatch, digest
):
    import console_process
    import console_site
    from cryptography.hazmat.primitives import hashes
    from trust_pki import CA

    console_python()
    real = CA

    def rsa_ca(cn, kind="p384", **kw):
        return real(cn, "rsa3072", digest=getattr(hashes, digest.upper())(), **kw)

    monkeypatch.setattr(console_site, "CA", rsa_ca)
    made = console_process.MixedSite(tmp_path, monkeypatch)
    try:
        running = RunningConsole(
            made, tmp_path, extra_env={"OPENSSL_CONF": str(suite_cnf(tmp_path))}
        ).start()
        try:
            for user in ("alice", "dave"):
                status, body, _ = running.browser(user).login()
                assert status == 200, (user, body, running.text())
        finally:
            running.kill()
    finally:
        made.stop()
        made.kernel.stop()
