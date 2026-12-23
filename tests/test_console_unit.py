"""The parts of the console process that need no web framework: the guard,
the sessions, the files, the library probe, the wire format, the key command,
and what is packaged with it (docs/CONSOLE_PROCESS.md)."""

import ast
import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import pytest

from core.console import assets, fips, guard, keygen, sessions, tls
from core.console import kernel_client as kc
from core.kernel import api_client, console_api

ROOT = Path(__file__).resolve().parent.parent
CONSOLE = ROOT / "core" / "console"
UI = ROOT / "packaging" / "console-ui"


class Ticker:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# -- the wire format is the kernel's -------------------------------------------------------


def test_the_wire_constants_are_the_kernels():
    assert kc.MAX_MESSAGE_BYTES == api_client.MAX_MESSAGE_BYTES == 1024 * 1024
    assert kc._LENGTH.format == api_client._LENGTH.format == struct.Struct(">I").format
    assert kc.ERRORS == api_client.ERRORS
    assert kc.SOCKET_NAME == console_api.SOCKET_NAME
    assert kc.DEFAULT_RUN_DIR == "/run/ns-bos/console"


def test_the_reasons_are_the_kernels():
    assert set(kc.REASONS) == set(console_api.REASONS)


def test_the_client_frames_a_message_the_way_the_kernel_reads_it():
    import socket

    left, right = socket.socketpair()
    with left, right:
        kc.send_message(left, b'{"a":1}', 5)
        assert api_client.receive_message(right, time_ahead(5)) == b'{"a":1}'
        api_client.send_message(right, b'{"b":2}', 5)
        assert kc.receive_message(left, time_ahead(5)) == b'{"b":2}'
        left.sendall(struct.pack(">I", kc.MAX_MESSAGE_BYTES + 1))
        with pytest.raises(kc.KernelDown):
            kc.receive_message(right, time_ahead(5))


def time_ahead(seconds):
    import time

    return time.monotonic() + seconds


@pytest.fixture(autouse=True)
def same_user_allowed(monkeypatch):
    """The tests run the console's client and a stand-in kernel as one user."""
    monkeypatch.setattr(kc, "SAME_USER_ALLOWED", True)


def client_of(run_dir, timeout=30.0, kernel_uid=None):
    """A client that trusts this test's own user (or `kernel_uid`)."""
    uid = os.getuid() if kernel_uid is None else kernel_uid
    return kc.KernelClient(run_dir, timeout, kernel_uid=uid)


def serve_once(directory, reply: bytes | None, *, length=None):
    """A Unix socket named kernel.sock in directory that reads one request,
    sends reply as one message (or, with `length`, only that length) and
    closes. It waits 10 seconds for a client, then closes. Returns the
    thread to join."""
    import threading

    server = socket.socket(socket.AF_UNIX)
    server.bind(str(directory / "kernel.sock"))
    os.chmod(directory / "kernel.sock", 0o660)
    os.chmod(directory, 0o710)
    server.listen(1)
    server.settimeout(10)

    def run():
        try:
            conn, _ = server.accept()
        except OSError:
            server.close()
            return
        with conn, server:
            try:
                kc.receive_message(conn, time_ahead(5))
            except kc.KernelDown:
                return  # the client turned away before it sent
            if length is not None:
                conn.sendall(struct.pack(">I", length))
            elif reply is not None:
                conn.sendall(struct.pack(">I", len(reply)) + reply)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


@pytest.mark.parametrize(
    "reply, outcome",
    [
        (b'{"ok": true, "result": {"a": 1}, "test_mode": false}', ({"a": 1}, False)),
        (
            b'{"ok": true, "result": 1, "test_mode": true, "test_expires_at": "t"}',
            (1, True),
        ),
        (
            b'{"ok": false, "error": "refused", "reason": "role", "test_mode": false}',
            "role",
        ),
        (b'{"ok": false, "error": "refused", "reason": "made up"}', "refused"),
        (b'{"ok": false, "error": "refused"}', "refused"),
        (b'{"ok": false, "error": "bad request"}', "bad request"),
        (b'{"ok": false, "error": "something else"}', KeyError),
        (b'{"ok": true}', KeyError),
        (b"[1]", KeyError),
        (b"not json", KeyError),
        (None, KeyError),
    ],
)
def test_a_reply_is_read_as_the_kernel_sends_it_and_nothing_else(
    tmp_path, reply, outcome
):
    thread = serve_once(tmp_path, reply)
    client = client_of(str(tmp_path), timeout=5)
    if outcome is KeyError:
        with pytest.raises(kc.KernelDown):
            client.call("console_hello")
    elif isinstance(outcome, str):
        with pytest.raises(kc.KernelRefused) as caught:
            client.call("console_hello")
        assert caught.value.reason == outcome
    else:
        got = client.call("console_hello")
        assert (got.result, got.mode["test_mode"]) == outcome
    thread.join()


def test_a_reply_that_claims_more_than_a_message_can_hold_is_not_read(tmp_path):
    thread = serve_once(tmp_path, None, length=kc.MAX_MESSAGE_BYTES + 1)
    with pytest.raises(kc.KernelDown, match="too large"):
        client_of(str(tmp_path), timeout=5).call("console_hello")
    thread.join()


def test_a_request_over_the_size_of_a_message_is_not_sent(tmp_path):
    with pytest.raises(kc.KernelRefused):
        client_of(str(tmp_path)).call("x", blob="a" * kc.MAX_MESSAGE_BYTES)


def test_a_missing_run_directory_is_a_kernel_that_is_down(tmp_path):
    with pytest.raises(kc.KernelDown):
        client_of(str(tmp_path / "none")).call("console_hello")
    (tmp_path / "run").mkdir()
    with pytest.raises(kc.KernelDown):
        client_of(str(tmp_path / "run")).call("console_hello")


# -- the guard ---------------------------------------------------------------------------


def test_csrf_tokens_are_64_hex_digits_and_compared_whole():
    token = guard.csrf_mint(lambda n: b"\x01" * n)
    assert token == "01" * 32
    assert guard.csrf_matches(token, token)
    assert not guard.csrf_matches(token, token[:-1] + "0")
    assert not guard.csrf_matches(token, None) and not guard.csrf_matches(None, token)
    assert not guard.csrf_matches("", "")


def test_response_headers_replace_what_a_route_set_and_drop_banners_and_cors():
    out = guard.response_headers(
        [(b"Server", b"x"), (b"Access-Control-Allow-Origin", b"*"), (b"X-Frame-Options", b"ALLOW"),
         (b"Cache-Control", b"public"), (b"content-type", b"text/plain")],
        cache="no-store",
    )  # fmt: skip
    names = [k.decode().lower() for k, _ in out]
    assert "server" not in names and not any(
        n.startswith("access-control") for n in names
    )
    assert names.count("x-frame-options") == 1 and names.count("cache-control") == 1
    assert (
        dict(out)[b"x-frame-options"] == b"DENY"
        and dict(out)[b"cache-control"] == b"no-store"
    )
    assert dict(out)[b"content-type"] == b"text/plain"


def test_the_host_and_origin_rules():
    hosts = guard.allowed_hosts("127.0.0.1", 9443)
    assert guard.host_ok("127.0.0.1:9443", hosts) and guard.host_ok(
        "LOCALHOST:9443", hosts
    )
    assert not guard.host_ok("127.0.0.1", hosts) and not guard.host_ok(None, hosts)
    assert not guard.host_ok("127.0.0.1:9444", hosts)
    assert guard.origin_ok("https://127.0.0.1:9443", hosts)
    assert not guard.origin_ok("http://127.0.0.1:9443", hosts)
    assert not guard.origin_ok("https://127.0.0.1:9443.evil.example", hosts)
    assert not guard.origin_ok(None, hosts) and not guard.origin_ok("null", hosts)
    managed = guard.allowed_hosts("192.0.2.40", 9443)
    assert managed == {"192.0.2.40:9443"}
    assert guard.allowed_hosts("::1", 9443) >= {"[::1]:9443"}


def test_fetch_metadata_and_content_type_rules():
    assert guard.fetch_site_ok(None, post=True)
    assert guard.fetch_site_ok("same-origin", post=True)
    assert not guard.fetch_site_ok("none", post=True) and guard.fetch_site_ok(
        "none", post=False
    )
    assert not guard.fetch_site_ok("cross-site", post=False)
    assert guard.content_type_json("application/json; charset=utf-8")
    assert not guard.content_type_json("text/plain") and not guard.content_type_json(
        None
    )
    assert not guard.content_type_json("application/jsonp")


def test_the_rate_limit_is_a_sliding_window_per_key():
    clock = Ticker()
    limit = guard.RateLimit(2, 10, clock)
    assert limit.allow("a") and limit.allow("a") and not limit.allow("a")
    assert limit.allow("b")
    assert limit.retry_after("a") == 11
    clock.now += 10
    assert limit.allow("a")


def test_the_rate_limit_keeps_a_bounded_number_of_keys():
    clock = Ticker()
    limit = guard.RateLimit(1, 10, clock, keys=3)
    assert all(limit.allow(i) for i in range(3))
    assert not limit.allow(99)  # no room, and nothing has aged out
    clock.now += 11
    assert limit.allow(99)


def test_the_limits_are_the_documented_ones():
    limits = guard.Limits(Ticker())
    assert [limits.connections.allow("s") for _ in range(21)].count(True) == 20
    assert [limits.opens_each.allow("c") for _ in range(6)].count(True) == 5
    assert [limits.opens_all.allow() for _ in range(31)].count(True) == 30
    assert [limits.requests.allow("k") for _ in range(51)].count(True) == 50
    assert [limits.test_pin.allow() for _ in range(2)] == [True, False]
    assert [limits.exports.allow("k") for _ in range(2)] == [True, False]
    assert guard.BODY_BYTES == 64 * 1024 and guard.HEADER_BLOCK_BYTES == 16 * 1024
    assert guard.CONNECTION_AGE_SECONDS == 60 and guard.MAX_CONNECTIONS == 64


# -- sessions ------------------------------------------------------------------------------


def make_store():
    clock = Ticker()
    return sessions.SessionStore(clock), clock


INFO = {"idle_seconds": 300, "lifetime_seconds": 28800}


def test_a_cookie_value_is_32_random_bytes_in_base64url():
    token = sessions.mint_token(lambda n: bytes(range(n)))
    assert len(token) == 43 and re.fullmatch(r"[A-Za-z0-9_-]{43}", token)


def test_a_session_is_found_by_its_cookie_and_the_store_never_keeps_the_cookie():
    store, _ = make_store()
    session = store.add("tok", "sid1", "ab" * 32, "127.0.0.1", "csrf", INFO)
    assert (
        store.get("tok") is session
        and store.get("tok2") is None
        and store.get(None) is None
    )
    assert (
        "tok" not in session.key and session.key == hashlib.sha256(b"tok").hexdigest()
    )


def test_a_session_ends_at_its_idle_and_absolute_limits():
    store, clock = make_store()
    session = store.add("t", "s", None, "127.0.0.1", "c", INFO)
    clock.now += 299
    assert session.expired(clock.now) is None
    clock.now += 2
    assert session.expired(clock.now) == "idle"
    store.touch(session)
    assert session.expired(clock.now) is None
    clock.now += 28800 - 5
    store.touch(session)
    assert session.expired(clock.now) == "lifetime"
    assert [r for _, r in store.sweep()] == ["lifetime"] and len(store) == 0


def test_a_session_is_bound_to_the_certificate_it_was_opened_with():
    store, _ = make_store()
    card = store.add("a", "s", "ab" * 32, "127.0.0.1", "c", INFO)
    assert card.bound_to("ab" * 32)
    assert not card.bound_to("cd" * 32) and not card.bound_to(None)
    test = store.add("b", "s2", None, "127.0.0.1", "c", INFO)
    assert test.bound_to(None) and not test.bound_to("ab" * 32)


# -- assets --------------------------------------------------------------------------------


def write_ui(root: Path, files: dict[str, bytes], **extra):
    entries = []
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        entries.append(
            {
                "path": name,
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        )
    manifest = {"version": 1, "files": entries, **extra}
    (root / "asset-manifest.json").write_text(json.dumps(manifest))


BASE = {"index.html": b"<p>a</p>", "index-test.html": b"<p>t</p>", "assets/a.js": b"1"}


def test_the_shipped_ui_matches_its_manifest():
    files, digest = assets.load(str(UI))
    assert {"index.html", "index-test.html"} <= set(files)
    assert (
        digest == hashlib.sha256((UI / "asset-manifest.json").read_bytes()).hexdigest()
    )
    assert b"test-band" in files["index-test.html"].body
    assert b"test-band" not in files["index.html"].body
    for path in ("index.html", "index-test.html"):
        body = files[path].body
        assert b"<script>" not in body and b"onclick" not in body
        assert b"<style" not in body and b" style=" not in body


def test_the_files_are_read_and_served_by_exact_path(tmp_path):
    write_ui(tmp_path, BASE)
    files, _ = assets.load(str(tmp_path))
    assert files["assets/a.js"].content_type.startswith("text/javascript")
    assert assets.shell_for(files, False).body == b"<p>a</p>"
    assert assets.shell_for(files, True).body == b"<p>t</p>"


@pytest.mark.parametrize(
    "change",
    [
        "size",
        "digest",
        "body",
        "missing",
        "extra key",
        "version",
        "dup",
        "path",
        "type",
        "no test shell",
        "link",
        "directory link",
    ],
)
def test_files_that_differ_from_their_manifest_are_refused(tmp_path, change):
    write_ui(tmp_path, BASE)
    manifest = json.loads((tmp_path / "asset-manifest.json").read_text())
    entry = manifest["files"][2]
    if change == "size":
        entry["size"] += 1
    elif change == "digest":
        entry["sha256"] = "0" * 64
    elif change == "body":
        (tmp_path / "assets" / "a.js").write_bytes(b"2")
    elif change == "missing":
        (tmp_path / "assets" / "a.js").unlink()
    elif change == "extra key":
        entry["mode"] = 0
    elif change == "version":
        manifest["version"] = 2
    elif change == "dup":
        manifest["files"].append(dict(entry))
    elif change == "path":
        entry["path"] = "../x.js"
    elif change == "type":
        (tmp_path / "assets" / "a.exe").write_bytes(b"1")
        entry["path"] = "assets/a.exe"
    elif change == "no test shell":
        manifest["files"].pop(1)
    elif change == "link":
        # the link leads to a file with the bytes the manifest names
        outside = tmp_path.parent / f"{tmp_path.name}-copy.js"
        outside.write_bytes(b"1")
        (tmp_path / "assets" / "a.js").unlink()
        (tmp_path / "assets" / "a.js").symlink_to(outside)
    elif change == "directory link":
        outside = tmp_path.parent / f"{tmp_path.name}-copy"
        outside.mkdir()
        (outside / "a.js").write_bytes(b"1")
        (tmp_path / "assets" / "a.js").unlink()
        (tmp_path / "assets").rmdir()
        (tmp_path / "assets").symlink_to(outside)
    (tmp_path / "asset-manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(assets.AssetError):
        assets.load(str(tmp_path))


def test_a_manifest_that_is_not_the_one_the_settings_name_is_refused(tmp_path):
    write_ui(tmp_path, BASE)
    _, digest = assets.load(str(tmp_path))
    assets.load(str(tmp_path), digest)
    with pytest.raises(assets.AssetError):
        assets.load(str(tmp_path), "0" * 64)


# -- the library probe ---------------------------------------------------------------------


MAPS = (
    "7f00 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
    "7f01 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"
    "7f02 r-xp 00000000 08:01 3 /usr/lib/x86_64-linux-gnu/libc.so.6\n"
)


def test_the_loaded_libraries_are_read_from_the_process_map():
    found = fips.loaded_libraries(MAPS)
    assert found["libssl"] and found["libcrypto"]
    assert fips.library_problem(found) is None


@pytest.mark.parametrize(
    "maps",
    [
        MAPS.replace("/usr/lib/x86_64-linux-gnu/libssl", "/opt/py/lib/libssl"),
        MAPS.replace("/usr/lib/x86_64-linux-gnu/libcrypto", "/srv/py/lib/libcrypto"),
        MAPS.replace("libssl.so.3", "libz.so.1"),
        "",
    ],
)
def test_a_tls_library_that_is_not_the_systems_is_a_problem(maps):
    assert fips.library_problem(fips.loaded_libraries(maps))


def test_the_probe_of_this_process_reports_its_library_and_asks_nothing_when_fips_is_not_required():
    report = fips.probe({})
    assert (
        report["openssl"] == ssl.OPENSSL_VERSION
        and report["required"] is False
        and report["ok"] is True
    )
    assert fips.require({})["required"] is False


def test_fips_mode_is_refused_when_the_libraries_are_not_fips_only(monkeypatch):
    monkeypatch.setattr(
        fips,
        "hashlib_state",
        lambda: {
            "fips_property": False,
            "approved_works": True,
            "unapproved_refused": False,
        },
    )
    assert fips.probe({"NGARI_FIPS": "1"})["ok"] is False
    assert fips.probe({})["ok"] is True
    with pytest.raises(fips.FipsError) as caught:
        fips.require({"NGARI_FIPS": "1"})
    assert caught.value.reason in ("fips", "library")
    monkeypatch.setattr(
        fips,
        "hashlib_state",
        lambda: {
            "fips_property": True,
            "approved_works": True,
            "unapproved_refused": True,
        },
    )
    monkeypatch.setattr(
        fips,
        "loaded_libraries",
        lambda maps=None: {
            "libssl": ["/x/libssl.so.3"],
            "libcrypto": ["/usr/lib/libcrypto.so.3"],
        },
    )
    with pytest.raises(fips.FipsError) as caught:
        fips.require({"NGARI_FIPS": "1"})
    assert caught.value.reason == "library"
    monkeypatch.setattr(
        fips,
        "loaded_libraries",
        lambda maps=None: {
            "libssl": ["/usr/lib/libssl.so.3"],
            "libcrypto": ["/usr/lib/libcrypto.so.3"],
        },
    )
    assert fips.require({"NGARI_FIPS": "1"})["ok"] is True
    assert fips.providers(fips.probe({"NGARI_FIPS": "1"})) == ["fips", "base"]


# -- the context ---------------------------------------------------------------------------


def test_the_context_is_tls_13_only_requires_a_certificate_and_checks_the_chain(
    tmp_path,
):
    done = keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 2, {})
    trust = tmp_path / "trust.pem"
    tls.write_trust(str(trust), [Path(done["certificate"]).read_text()], [])
    ctx = tls.build_context(done["certificate"], done["key"], str(trust))
    assert ctx.minimum_version == ctx.maximum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert (
        ctx.verify_flags & ssl.VERIFY_CRL_CHECK_CHAIN
        and ctx.verify_flags & ssl.VERIFY_X509_STRICT
    )
    assert ctx.num_tickets == 0 and ctx.options & ssl.OP_NO_TICKET
    optional = tls.build_context(
        done["certificate"], done["key"], str(trust), optional=True
    )
    assert optional.verify_mode == ssl.CERT_OPTIONAL
    assert stat.S_IMODE(trust.stat().st_mode) == 0o600


def test_only_tls_13_with_an_aes_gcm_suite_passes_the_check_after_a_handshake():
    class Fake:
        def __init__(self, version, suite):
            self.version_, self.suite = version, suite

        def version(self):
            return self.version_

        def cipher(self):
            return (self.suite, "TLSv1.3", 256)

    assert tls.connection_ok(Fake("TLSv1.3", "TLS_AES_256_GCM_SHA384"))
    assert tls.connection_ok(Fake("TLSv1.3", "TLS_AES_128_GCM_SHA256"))
    assert not tls.connection_ok(Fake("TLSv1.3", "TLS_CHACHA20_POLY1305_SHA256"))
    assert not tls.connection_ok(Fake("TLSv1.2", "ECDHE-ECDSA-AES256-GCM-SHA384"))
    assert not tls.connection_ok(Fake("TLSv1.2", "TLS_AES_256_GCM_SHA384"))
    assert not tls.connection_ok(None)


@pytest.mark.parametrize(
    "address, allow, ok",
    [
        ("127.0.0.1", [], True), ("::1", [], True), ("127.0.0.7", [], True),
        ("192.0.2.1", [], False), ("not an address", [], False), ("", [], False),
        ("192.0.2.9", ["192.0.2.0/28"], True), ("192.0.2.40", ["192.0.2.0/28"], False),
        ("127.0.0.1", ["192.0.2.0/28"], False), ("192.0.2.9", ["bad"], False),
    ],
)  # fmt: skip
def test_which_sources_are_served(address, allow, ok):
    assert tls.source_allowed(address, allow) is ok


# -- the key command -----------------------------------------------------------------------


def test_keygen_makes_a_private_p384_key_and_a_self_signed_certificate_for_loopback(
    tmp_path,
):
    done = keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 30, {})
    assert stat.S_IMODE(Path(done["key"]).stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "tls").stat().st_mode) == 0o700
    text = subprocess.run(
        ["openssl", "x509", "-in", done["certificate"], "-noout", "-text"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "secp384r1" in text or "P-384" in text
    assert "IP Address:127.0.0.1" in text and "TLS Web Server Authentication" in text
    assert done["sha256"] == keygen.certificate_sha256(done["certificate"])
    assert keygen.validity_problem(done["certificate"], {}) is None
    assert list((tmp_path / "tls").iterdir()) and not [
        p for p in (tmp_path / "tls").iterdir() if p.name.startswith(".")
    ]


def test_keygen_never_replaces_a_key(tmp_path):
    done = keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 30, {})
    before = Path(done["key"]).read_bytes()
    with pytest.raises(keygen.KeygenError):
        keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 30, {})
    assert Path(done["key"]).read_bytes() == before


def test_keygen_makes_a_request_not_a_certificate_for_any_other_address(tmp_path):
    done = keygen.generate(
        str(tmp_path / "tls"), "192.0.2.40", "console.example", 30, {}
    )
    assert "certificate" not in done and Path(done["request"]).is_file()
    assert not (tmp_path / "tls" / "server.pem").exists()
    text = subprocess.run(
        ["openssl", "req", "-in", done["request"], "-noout", "-text"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "IP Address:192.0.2.40" in text and "DNS:console.example" in text


@pytest.mark.parametrize(
    "address, days", [("example.org", 30), ("127.0.0.1", 0), ("127.0.0.1", 99999)]
)
def test_keygen_refuses_what_it_cannot_make(tmp_path, address, days):
    with pytest.raises(keygen.KeygenError):
        keygen.generate(str(tmp_path / "tls"), address, None, days, {})
    assert not (tmp_path / "tls" / "server.key").exists()


def test_keygen_prints_the_certificate_digest_and_never_the_key(tmp_path, capsys):
    assert keygen.main(["--dir", str(tmp_path / "tls")], {}) == 0
    out = capsys.readouterr().out
    assert "certificate SHA-256: " in out and "PRIVATE" not in out
    assert keygen.main(["--dir", str(tmp_path / "tls")], {}) == 2
    assert "not replaced" in capsys.readouterr().out


# -- the code and what ships with it ---------------------------------------------------------


def sources():
    return sorted(p for p in CONSOLE.glob("*.py") if p.name != "setup.py")


def test_the_console_binds_and_listens_on_nothing_and_makes_no_socket_but_the_kernels():
    for path in sources():
        text = path.read_text()
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Call):
                called = ast.unparse(node.func)
                assert (
                    not called.endswith(
                        (".bind", ".listen", "create_server", "start_server")
                    )
                    or path.name == "__main__.py"
                    and "uvicorn" in called
                ), (path.name, called)
                if called == "socket.socket":
                    keywords = {k.arg for k in node.keywords}
                    unix = node.args and ast.unparse(node.args[0]) == "socket.AF_UNIX"
                    assert keywords == {"fileno"} or unix, (
                        path.name,
                        ast.unparse(node),
                    )
        assert "AF_INET" not in text.replace("socket.AF_INET, socket.AF_INET6", "")


def test_the_console_imports_nothing_of_the_kernel_and_only_what_its_lock_holds():
    allowed = set(sys.stdlib_module_names) | {"starlette", "uvicorn", "core"}
    for path in sources():
        for node in ast.walk(ast.parse(path.read_text())):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in allowed, (path.name, name)
                assert (
                    not name.startswith("core.kernel") and "cryptography" not in name
                ), (path.name, name)


def test_the_lock_holds_pure_python_wheels_with_hashes_and_nothing_with_a_native_extension():
    text = (CONSOLE / "requirements.txt").read_text()
    names = set(re.findall(r"^([A-Za-z0-9_.-]+)==", text, re.MULTILINE))
    assert {"starlette", "uvicorn"} <= names
    assert not names & {
        "uvloop",
        "httptools",
        "websockets",
        "watchfiles",
        "pydantic",
        "itsdangerous",
        "cryptography",
        "cffi",
        "pyopenssl",
        "certifi",
        "python-multipart",
        "pyyaml",
    }
    blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text)
    for block in blocks[1:]:
        assert "--hash=sha256:" in block, block[:40]
    inputs = [
        line
        for line in (CONSOLE / "requirements.in").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert inputs == ["starlette", "uvicorn"]


def test_the_sbom_check_and_the_audit_cover_the_console_lock():
    makefile = (ROOT / "Makefile").read_text()
    assert "core/console/requirements.txt" in makefile
    assert "--verify-requirements" in makefile and "pip_audit" in makefile
    sbom = json.loads((ROOT / "sbom" / "ns-bos-console.spdx.json").read_text())
    names = {p["name"] for p in sbom["packages"]}
    assert {"starlette", "uvicorn", "h11", "anyio", "click", "idna"} <= names
    assert sbom["name"] == "ns-bos-console"


def unit(name):
    return (ROOT / "packaging" / "systemd" / name).read_text()


def keys(text, section):
    block = text.split(f"[{section}]", 1)[1].split("\n[", 1)[0]
    found = {}
    for line in block.splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            found.setdefault(key.strip(), []).append(value.strip())
    return found


def test_the_listener_unit_binds_loopback_and_filters_sources():
    socket_unit = keys(unit("nsbos-console.socket"), "Socket")
    assert socket_unit["ListenStream"] == ["127.0.0.1:9443"] and socket_unit[
        "Accept"
    ] == ["no"]
    assert socket_unit["IPAddressDeny"] == ["any"] and socket_unit[
        "IPAddressAllow"
    ] == ["127.0.0.1/32"]
    assert socket_unit["FreeBind"] == ["no"]
    assert keys(unit("nsbos-console.socket"), "Install")["WantedBy"] == [
        "sockets.target"
    ]


def test_the_service_unit_carries_every_filter_the_page_lists():
    service = keys(unit("nsbos-console.service"), "Service")
    expect = {
        "User": "nsbos-console", "Group": "nsbos-console", "NoNewPrivileges": "yes",
        "CapabilityBoundingSet": "", "AmbientCapabilities": "", "ProtectSystem": "strict",
        "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes",
        "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectKernelLogs": "yes",
        "ProtectControlGroups": "yes", "ProtectClock": "yes", "ProtectHostname": "yes",
        "ProtectProc": "invisible", "ProcSubset": "pid", "RestrictAddressFamilies": "AF_UNIX",
        "RestrictNamespaces": "yes", "RestrictRealtime": "yes", "RestrictSUIDSGID": "yes",
        "LockPersonality": "yes", "MemoryDenyWriteExecute": "yes", "SystemCallArchitectures": "native",
        "MemoryMax": "256M", "TasksMax": "32", "IPAddressDeny": "any", "IPAddressAllow": "127.0.0.1/32",
        "UMask": "0077", "Restart": "on-failure", "LimitNOFILE": "256", "RuntimeDirectoryMode": "0700",
        "StateDirectoryMode": "0700", "ReadWritePaths": "-/run/ns-bos/console",
    }  # fmt: skip
    for key, value in expect.items():
        assert service[key] == [value], key
    assert service["SystemCallFilter"] == ["@system-service", "~@privileged @resources"]
    assert "NGARI_FIPS=1" in service["Environment"]
    assert "OPENSSL_CONF=/etc/ns-bos/console-openssl.cnf" in service["Environment"]
    assert service["ExecStart"][0].endswith("python -I -m core.console")
    assert "Requires=nsbos-console.socket" in unit("nsbos-console.service")
    assert "Listen" not in unit("nsbos-console.service")


def test_the_openssl_configuration_names_tls_13_and_the_two_aes_gcm_suites_only():
    text = (ROOT / "packaging" / "openssl" / "console-openssl.cnf").read_text()
    section = keys(text, "tls_default")
    assert section["MinProtocol"] == ["TLSv1.3"] and section["MaxProtocol"] == [
        "TLSv1.3"
    ]
    assert section["Ciphersuites"] == ["TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"]
    assert set(section["Ciphersuites"][0].split(":")) == set(tls.APPROVED_SUITES)
    settings = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    for banned in ("CHACHA", "X25519", "X448", "RC4", "3DES", "SHA1", "MD5"):
        assert banned.lower() not in settings.lower(), banned
    assert "default_properties = fips=yes" in text


def test_the_wheel_packages_the_console_and_nothing_of_the_kernel():
    tree = ast.parse((CONSOLE / "setup.py").read_text())
    call = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and ast.unparse(n.func) == "setup"
    )
    given = {
        k.arg: ast.literal_eval(k.value)
        for k in call.keywords
        if k.arg != "classifiers"
    }
    assert given["name"] == "ns-bos-console"
    assert given["packages"] == ["core", "core.console"]
    assert given["python_requires"] == ">=3.10"
    lock = (CONSOLE / "requirements.txt").read_text()
    for requirement in given["install_requires"]:
        name, version = requirement.split(";")[0].split("==")
        marker = requirement.split(";")[1].strip() if ";" in requirement else None
        tail = rf" ; {re.escape(marker)}" if marker else " "
        assert re.search(rf"^{name}=={re.escape(version)}{tail}", lock, re.MULTILINE), (
            requirement
        )


@pytest.mark.parametrize(
    "test_login, address, optional",
    [
        (True, "127.0.0.1", True),
        (True, "::1", True),
        (False, "127.0.0.1", False),
        (True, "192.0.2.40", False),
        (True, "not an address", False),
        (False, "192.0.2.40", False),
    ],
)
def test_a_client_certificate_is_optional_only_for_a_test_login_on_loopback(
    test_login, address, optional
):
    assert tls.client_cert_optional(test_login, address) is optional


def test_the_start_limit_is_in_the_unit_section_where_systemd_reads_it():
    text = unit("nsbos-console.service")
    held = keys(text, "Unit")
    assert held["StartLimitIntervalSec"] == ["60"] and held["StartLimitBurst"] == ["5"]
    service = keys(text, "Service")
    assert "StartLimitIntervalSec" not in service and "StartLimitBurst" not in service


@pytest.mark.skipif(
    shutil.which("systemd-analyze") is None, reason="needs systemd-analyze"
)
def test_systemd_knows_every_key_of_both_units():
    done = subprocess.run(
        ["systemd-analyze", "verify", "--no-pager",
         str(ROOT / "packaging" / "systemd" / "nsbos-console.socket"),
         str(ROOT / "packaging" / "systemd" / "nsbos-console.service")],
        capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    # Units that name a user, a program and a socket this machine lacks are
    # reported for those; a key or a section systemd does not know is not.
    text = done.stdout + done.stderr
    assert "nknown" not in text, text


def test_a_certificate_is_checked_against_both_of_its_dates(tmp_path):
    from datetime import datetime, timedelta, timezone

    done = keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 10, {})
    now = datetime.now(timezone.utc)
    check = keygen.validity_problem
    assert check(done["certificate"], {}, now) is None
    assert check(done["certificate"], {}, now - timedelta(days=2)) == "not yet valid"
    assert check(done["certificate"], {}, now + timedelta(days=11)) == "expired"
    end = keygen.run_openssl(
        ["x509", "-noout", "-enddate", "-in", done["certificate"]], {}
    ).partition("=")[2]
    end = datetime.strptime(end.strip(), "%b %d %H:%M:%S %Y GMT").replace(
        tzinfo=timezone.utc
    )
    assert check(done["certificate"], {}, end) == "expired"
    assert check(done["certificate"], {}, end - timedelta(seconds=1)) is None


def test_a_key_that_appears_during_keygen_is_an_error_not_a_traceback(
    tmp_path, monkeypatch
):
    real = keygen.os.link

    def racing(source, target, *args, **kwargs):
        if str(target).endswith("server.key"):
            Path(target).write_bytes(b"theirs")
        return real(source, target, *args, **kwargs)

    monkeypatch.setattr(keygen.os, "link", racing)
    with pytest.raises(keygen.KeygenError):
        keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 10, {})
    assert (tmp_path / "tls" / "server.key").read_bytes() == b"theirs"
    assert keygen.main(["--dir", str(tmp_path / "tls2")], {}) == 2


def test_a_certificate_that_appears_during_keygen_leaves_no_new_key(
    tmp_path, monkeypatch
):
    real = keygen.os.link

    def racing(source, target, *args, **kwargs):
        if str(target).endswith("server.pem"):
            Path(target).write_bytes(b"theirs")
        return real(source, target, *args, **kwargs)

    monkeypatch.setattr(keygen.os, "link", racing)
    with pytest.raises(keygen.KeygenError):
        keygen.generate(str(tmp_path / "tls"), "127.0.0.1", None, 10, {})
    assert not (tmp_path / "tls" / "server.key").exists()


def serves_handshake(tmp_path, crl_pems, tag):
    """Whether the console's context accepts a client certificate issued by an
    intermediate authority under a root, given the CRLs it was handed."""
    import socket
    import threading

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from trust_pki import CA, new_key, pem

    root_ca = CA("Chain Root", "p384")
    mid = CA("Chain Mid", "p384", parent=root_ca)
    key = new_key("p256")
    leaf = mid.issue(key.public_key(), cn="operator")
    server = keygen.generate(str(tmp_path / f"tls{tag}"), "127.0.0.1", None, 2, {})
    crls = {"root": root_ca.crl(), "mid": mid.crl()}
    blocks = [
        x509.load_der_x509_crl(crls[name])
        .public_bytes(serialization.Encoding.PEM)
        .decode()
        for name in crl_pems
    ]
    trust = tmp_path / f"trust{tag}.pem"
    tls.write_trust(
        str(trust), [pem(root_ca.cert).decode(), pem(mid.cert).decode()], blocks
    )
    ctx = tls.build_context(server["certificate"], server["key"], str(trust))
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.load_verify_locations(server["certificate"])
    (tmp_path / f"c{tag}.pem").write_bytes(pem(leaf))
    (tmp_path / f"c{tag}.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    client.load_cert_chain(str(tmp_path / f"c{tag}.pem"), str(tmp_path / f"c{tag}.key"))
    left, right = socket.socketpair()
    outcome = []

    def accept():
        try:
            with ctx.wrap_socket(right, server_side=True) as conn:
                conn.recv(1)
            outcome.append(True)
        except (ssl.SSLError, OSError):
            outcome.append(False)

    thread = threading.Thread(target=accept)
    thread.start()
    try:
        with client.wrap_socket(left, server_hostname="127.0.0.1") as conn:
            conn.sendall(b"x")
    except (ssl.SSLError, OSError):
        pass
    thread.join(20)
    return outcome[0]


def test_every_authority_that_issued_a_certificate_on_the_path_needs_its_crl(tmp_path):
    assert serves_handshake(tmp_path, ["root", "mid"], "a") is True
    assert serves_handshake(tmp_path, ["mid"], "b") is False
    assert serves_handshake(tmp_path, ["root"], "c") is False
    assert serves_handshake(tmp_path, [], "d") is False


def test_a_connection_is_old_after_a_minute():
    assert guard.too_old(None, 1000.0) is False
    assert guard.too_old(100.0, 100.0 + 59.9) is False
    assert guard.too_old(100.0, 100.0 + 60.0) is True


def test_a_kernel_socket_owned_by_another_user_is_not_spoken_to(tmp_path, monkeypatch):
    thread = serve_once(tmp_path, b'{"ok": true, "result": 1}')
    assert client_of(str(tmp_path), timeout=5).call("x").result == 1
    thread.join()
    monkeypatch.setattr(kc, "peer_uid", lambda sock: kc.os.getuid() + 1)
    other = tmp_path / "other"
    other.mkdir()
    thread = serve_once(other, b'{"ok": true, "result": 1}')
    with pytest.raises(kc.KernelDown, match="wrong peer"):
        client_of(str(other), timeout=5).call("x")
    thread.join(5)


CLIENT_AS_OTHER_USER = """
import os, sys
sys.path.insert(0, sys.argv[1])
from core.console import kernel_client as kc
os.setgroups([])
os.setgid(int(sys.argv[3]))
os.setuid(65534)
try:
    print(kc.KernelClient(sys.argv[2], timeout=5, kernel_uid=0).call("x").result)
except kc.KernelDown as error:
    print("down:", error)
"""


def run_as_other_user(directory, gid):
    done = subprocess.run(
        [sys.executable, "-c", CLIENT_AS_OTHER_USER, str(ROOT), str(directory), str(gid)],
        capture_output=True, text=True, timeout=30, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def _real_root() -> bool:
    if os.geteuid() != 0:
        return False
    with tempfile.NamedTemporaryFile() as probe:
        try:
            os.chown(probe.name, 65534, 65534)
        except OSError:
            return False
    return True


def make_group_only_directory(group):
    """A directory of mode 0710 owned by the current user, in `group`, with a
    kernel.sock in it that the group can connect to, under a parent of mode
    0711 made in /var/tmp. Returns the directory and the server's thread."""
    top = Path(tempfile.mkdtemp(dir="/var/tmp"))
    top.chmod(0o711)
    run = top / "run"
    run.mkdir(mode=0o710)
    run.chmod(0o710)
    os.chown(run, 0, group)
    thread = serve_once(run, b'{"ok": true, "result": 7}')
    os.chown(run / "kernel.sock", 0, group)
    (run / "kernel.sock").chmod(0o660)
    return run, thread


def release(run, thread):
    """End the server of make_group_only_directory, which waits for a client
    that may never have come, and remove its directories."""
    try:
        if thread.is_alive():
            with contextlib.suppress(OSError):
                poke = socket.socket(socket.AF_UNIX)
                poke.settimeout(5)
                poke.connect(str(run / "kernel.sock"))
                poke.close()
        thread.join(5)
        assert not thread.is_alive()
    finally:
        shutil.rmtree(run.parent, ignore_errors=True)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_user_in_the_directorys_group_reaches_the_socket_by_search_alone():
    run, thread = make_group_only_directory(65533)
    try:
        assert stat.S_IMODE(run.stat().st_mode) == 0o710
        assert run_as_other_user(run, 65533) == "7"
    finally:
        release(run, thread)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_user_outside_the_directorys_group_does_not_reach_the_socket():
    run, thread = make_group_only_directory(65533)
    try:
        assert run_as_other_user(run, 65534) == "down: no socket"
    finally:
        release(run, thread)


def test_the_socket_directory_is_held_as_a_path_and_its_owner_checked(
    tmp_path, monkeypatch
):
    for name in ("peer", "other"):
        (tmp_path / name).mkdir()
    seen = []
    real_open = kc.os.open
    real_fstat = kc.os.fstat

    def spy(path, flags, *rest, **named):
        seen.append(flags)
        return real_open(path, flags, *rest, **named)

    def other_owner(fd):
        info = real_fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            return types.SimpleNamespace(st_uid=info.st_uid + 1, st_mode=info.st_mode)
        return info

    monkeypatch.setattr(kc.os, "open", spy)
    thread = serve_once(tmp_path, b'{"ok": true, "result": 1}')
    client_of(str(tmp_path), timeout=5).call("x")
    thread.join(5)
    assert (
        seen[0] == kc.os.O_PATH | kc.os.O_DIRECTORY | kc.os.O_NOFOLLOW | kc.os.O_CLOEXEC
    )
    assert all(flags & kc.os.O_PATH for flags in seen[:-1])
    thread = serve_once(tmp_path / "peer", b'{"ok": true, "result": 1}')
    monkeypatch.setattr(kc, "peer_uid", lambda sock: os.getuid() + 1)
    with pytest.raises(kc.KernelDown, match="wrong peer"):
        client_of(str(tmp_path / "peer"), timeout=5).call("x")
    thread.join(5)
    monkeypatch.setattr(kc.os, "fstat", other_owner)
    thread = serve_once(tmp_path / "other", b'{"ok": true, "result": 1}')
    with pytest.raises(kc.KernelDown, match="no socket"):
        client_of(str(tmp_path / "other"), timeout=5).call("x")
    release_plain(tmp_path / "other", thread)


def run_dir_under(parent_mode, group=None, link=False):
    """A run directory (mode 0710, root's, with a served kernel.sock) two
    levels under a root-owned directory of mode 0711 in /var/tmp; the
    middle directory has `parent_mode` and `group`. With `link` the middle
    directory is a link to a real one. Returns the path through the middle
    directory, the top directory and the server's thread."""
    top = Path(tempfile.mkdtemp(dir="/var/tmp"))
    top.chmod(0o711)
    middle = top / "middle"
    middle.mkdir()
    middle.chmod(parent_mode)
    if group is not None:
        os.chown(middle, 0, group)
    run = middle / "run"
    run.mkdir()
    run.chmod(0o710)
    os.chown(run, 0, 65533)
    thread = serve_once(run, b'{"ok": true, "result": 7}')
    os.chown(run / "kernel.sock", 0, 65533)
    (run / "kernel.sock").chmod(0o660)
    path = middle
    if link:
        path = top / "link"
        path.symlink_to(middle)
    return path / "run", top, thread


def finish_run_dir(run, top, thread):
    real = next(top.glob("middle")) / "run"
    release(real, thread)
    shutil.rmtree(top, ignore_errors=True)


def run_as_console_user(run):
    return run_as_other_user(run, 65533)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
@pytest.mark.parametrize("mode", [0o755, 0o711])
def test_the_shipped_layout_of_parents_is_reached(mode):
    run, top, thread = run_dir_under(mode)
    try:
        assert run_as_console_user(run) == "7"
    finally:
        finish_run_dir(run, top, thread)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
@pytest.mark.parametrize("mode", [0o757, 0o775, 0o777])
def test_a_parent_another_user_or_the_group_can_write_is_refused(mode):
    run, top, thread = run_dir_under(mode, group=65533)
    try:
        assert run_as_console_user(run) == "down: no socket"
        with pytest.raises(kc.KernelDown) as caught:
            client_of(str(run), timeout=5).call("x")
        assert caught.value.reason == "run directory parent"
    finally:
        finish_run_dir(run, top, thread)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_sticky_parent_others_can_write_is_reached():
    run, top, thread = run_dir_under(0o1777)
    try:
        assert run_as_console_user(run) == "7"
    finally:
        finish_run_dir(run, top, thread)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_parent_owned_by_another_user_is_refused():
    run, top, thread = run_dir_under(0o755)
    try:
        os.chown(run.parent, 65534, 0)
        assert run_as_console_user(run) == "down: no socket"
    finally:
        finish_run_dir(run, top, thread)


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_parent_that_is_a_link_is_refused():
    run, top, thread = run_dir_under(0o755, link=True)
    try:
        assert run_as_console_user(run) == "down: no socket"
    finally:
        finish_run_dir(run, top, thread)


def test_a_run_directory_path_that_is_long_or_not_plain_has_its_own_reason():
    for path in ("run", "/", "/var/../run", "/run/./x", "/var/tmp/" + "a" * 600):
        refused_with(path, "run directory path")


def test_a_run_directory_path_that_is_not_plain_is_refused():
    for path in ("run", "/", "/var/../run", "/run/./x"):
        with pytest.raises(kc.KernelDown, match="no socket"):
            client_of(path, timeout=5).call("x")


def test_a_run_directory_path_with_a_dot_component_is_refused():
    top = Path(tempfile.mkdtemp(dir="/var/tmp"))
    try:
        (top / "run").mkdir()
        thread = serve_once(top / "run", b'{"ok": true, "result": 1}')
        for path in (f"{top}/run/.", f"{top}/run/../run", f"{top}/./run"):
            with pytest.raises(kc.KernelDown, match="no socket"):
                client_of(path, timeout=5).call("x")
        assert client_of(f"{top}/run", timeout=5).call("x").result == 1
        thread.join(5)
    finally:
        shutil.rmtree(top, ignore_errors=True)


def served_run_dir(parent_mode=0o755):
    """A run directory in /var/tmp under a root-owned parent of `parent_mode`,
    root's, mode 0710, with a served socket of mode 0660. Returns the parent,
    the run directory and the server's thread."""
    top = Path(tempfile.mkdtemp(dir="/var/tmp"))
    top.chmod(parent_mode)
    run = top / "run"
    run.mkdir()
    thread = serve_once(run, b'{"ok": true, "result": 1}')
    return top, run, thread


def refused_with(run, reason, kernel_uid=0):
    with pytest.raises(kc.KernelDown, match="no socket") as caught:
        client_of(str(run), 5, kernel_uid).call("x")
    assert caught.value.reason == reason


@pytest.mark.skipif(
    not _real_root(), reason="needs real root: it makes files of other users"
)
def test_a_parent_and_run_directory_of_one_other_user_are_not_the_kernels():
    top, run, thread = served_run_dir()
    try:
        os.chown(top, 65534, 0)
        os.chown(run, 65534, 0)
        os.chown(run / "kernel.sock", 65534, 0)
        refused_with(run, "run directory parent")
    finally:
        release_plain(run, thread)
        shutil.rmtree(top, ignore_errors=True)


@pytest.mark.skipif(
    not _real_root(), reason="needs real root: it makes files of other users"
)
def test_a_run_directory_made_by_another_user_under_a_sticky_parent_is_refused():
    top, run, thread = served_run_dir(0o1777)
    try:
        os.chown(run, 65534, 0)
        os.chown(run / "kernel.sock", 65534, 0)
        refused_with(run, "run directory owner")
    finally:
        release_plain(run, thread)
        shutil.rmtree(top, ignore_errors=True)


@pytest.mark.skipif(
    not _real_root(), reason="needs real root: it makes files of other users"
)
def test_a_socket_of_another_user_is_refused_though_the_directory_is_the_kernels():
    top, run, thread = served_run_dir()
    try:
        os.chown(run / "kernel.sock", 65534, 0)
        refused_with(run, "run directory socket")
    finally:
        release_plain(run, thread)
        shutil.rmtree(top, ignore_errors=True)


@pytest.mark.skipif(
    not _real_root(), reason="needs real root: it makes files of other users"
)
def test_a_run_directory_or_socket_of_another_group_or_mode_is_refused():
    top, run, thread = served_run_dir()
    try:
        os.chown(run, 0, 65533)
        refused_with(run, "run directory mode")
        os.chown(run, 0, 0)
        os.chmod(run, 0o750)
        refused_with(run, "run directory mode")
        os.chmod(run, 0o711)
        refused_with(run, "run directory mode")
        os.chmod(run, 0o710)
        os.chown(run / "kernel.sock", 0, 65533)
        refused_with(run, "run directory socket")
        os.chown(run / "kernel.sock", 0, 0)
        os.chmod(run / "kernel.sock", 0o600)
        refused_with(run, "run directory socket")
        os.chmod(run / "kernel.sock", 0o666)
        refused_with(run, "run directory socket")
        os.chmod(run / "kernel.sock", 0o660)
        assert client_of(str(run), 5, 0).call("x").result == 1
    finally:
        release_plain(run, thread)
        shutil.rmtree(top, ignore_errors=True)


def test_the_kernels_user_may_not_be_the_consoles_unless_the_test_says_so(
    monkeypatch,
):
    monkeypatch.setattr(kc, "SAME_USER_ALLOWED", False)
    refused_with("/var/tmp", "kernel user is the console's user", os.getuid())
    assert kc.SAME_USER_ALLOWED is False
    monkeypatch.setenv("NGARI_CONSOLE_TEST_TUNING", "1")
    refused_with("/var/tmp", "kernel user is the console's user", os.getuid())


def test_the_same_user_hook_is_off_in_the_module_and_not_read_from_the_environment():
    source = (CONSOLE / "kernel_client.py").read_text()
    assert re.search(r"^SAME_USER_ALLOWED = False$", source, re.MULTILINE)
    assert "environ" not in source.split("SAME_USER_ALLOWED", 1)[1].split("def ")[0]


@pytest.mark.skipif(
    not _real_root(), reason="needs real root: it makes files of other users"
)
def test_a_link_or_a_file_above_the_run_directory_is_a_parent_refusal():
    top, run, thread = served_run_dir()
    try:
        (top / "link").symlink_to(top)
        refused_with(top / "link" / "run", "run directory parent")
        (top / "file").write_text("")
        refused_with(top / "file" / "run", "run directory parent")
        with pytest.raises(kc.KernelDown) as caught:
            client_of(str(top / "missing" / "run"), 5, 0).call("x")
        assert caught.value.reason == ""
    finally:
        release_plain(run, thread)
        shutil.rmtree(top, ignore_errors=True)


def test_a_missing_or_stale_socket_is_a_kernel_that_does_not_answer_without_a_reason(
    tmp_path,
):
    run = tmp_path / "run"
    run.mkdir()
    run.chmod(0o710)
    refused_with(run, "", os.getuid())
    stale = socket.socket(socket.AF_UNIX)
    stale.bind(str(run / "kernel.sock"))
    stale.close()
    (run / "kernel.sock").chmod(0o660)
    refused_with(run, "", os.getuid())


def test_a_kernel_user_is_a_name_or_a_number_that_is_a_user():
    assert kc.kernel_user("root") == 0 and kc.kernel_user(" 0 ") == 0
    for bad in ("", "  ", "no-such-user-here", "4000000000", "-1", "1.5"):
        with pytest.raises(ValueError, match="kernel user"):
            kc.kernel_user(bad)


def test_the_clients_parent_rule_agrees_with_the_kernels():
    modes = range(0o10000)
    for uid in (0, 1000):
        for owner in (0, 1000, 1001):
            for kind in (stat.S_IFDIR, stat.S_IFLNK, stat.S_IFREG):
                for mode in modes:
                    info = types.SimpleNamespace(st_uid=owner, st_mode=kind | mode)
                    try:
                        console_api.check_parent(info, uid)
                        kernel_says = True
                    except console_api.ConsoleApiError:
                        kernel_says = False
                    assert kc.check_parent(info, uid) is kernel_says


def release_plain(directory, thread):
    """End a serve_once server that no client reached."""
    if thread.is_alive():
        with contextlib.suppress(OSError):
            poke = socket.socket(socket.AF_UNIX)
            poke.settimeout(5)
            poke.connect(str(directory / "kernel.sock"))
            poke.close()
    thread.join(5)
    assert not thread.is_alive()


def test_a_socket_that_is_a_link_or_not_a_socket_is_not_spoken_to(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    thread = serve_once(real, b'{"ok": true, "result": 1}')
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / "kernel.sock").symlink_to(real / "kernel.sock")
    with pytest.raises(kc.KernelDown, match="no socket"):
        client_of(str(linked), timeout=5).call("x")
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "kernel.sock").write_text("")
    with pytest.raises(kc.KernelDown, match="no socket"):
        client_of(str(plain), timeout=5).call("x")
    assert client_of(str(real), timeout=5).call("x").result == 1
    thread.join(5)


def test_the_committed_console_sbom_matches_its_lock(tmp_path):
    fresh = tmp_path / "sbom.json"
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "sbom.py"),
         "--requirements", str(CONSOLE / "requirements.txt"),
         "--output", str(fresh), "--name", "ns-bos-console"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr

    def stable(doc):
        doc = json.loads(json.dumps(doc))
        doc.pop("documentNamespace")
        doc["creationInfo"].pop("created")
        return doc

    committed = json.loads((ROOT / "sbom" / "ns-bos-console.spdx.json").read_text())
    assert stable(committed) == stable(json.loads(fresh.read_text())), (
        "sbom/ns-bos-console.spdx.json is out of date with the console lock; "
        "regenerate it with: make sbom"
    )


def test_the_task_that_watches_is_given_the_callback_that_stops_the_console():
    """The watching task is created in `Console.run` and its end stops the
    server, so a console whose watch died does not keep serving."""
    import ast

    tree = ast.parse(
        (Path(__file__).parent.parent / "core/console/__main__.py").read_text()
    )
    run = next(
        n
        for c in ast.walk(tree)
        if isinstance(c, ast.ClassDef) and c.name == "Console"
        for n in c.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "run"
    )
    created = {
        t.id
        for n in ast.walk(run)
        if isinstance(n, ast.Assign) and "create_task(self.watch())" in ast.unparse(n)
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    wired = {
        ast.unparse(n.func.value)
        for n in ast.walk(run)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "add_done_callback"
        and ast.unparse(n.args[0]) == "self.watch_ended"
    }
    assert created and created == wired


def test_keygen_says_why_it_cannot_make_its_directory(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    target = str(blocker / "tls")
    with pytest.raises(keygen.KeygenError, match="cannot be made"):
        keygen.generate(target, "127.0.0.1", None, 30, {})
    assert keygen.main(["--dir", target], {}) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"keygen: the directory {target} cannot be made (")
    assert "Traceback" not in out
    assert blocker.read_text() == "x" and list(tmp_path.iterdir()) == [blocker]


KEYGEN_AS_OTHER_USER = """
import os, sys
sys.path.insert(0, sys.argv[1])
from core.console import keygen
os.setgroups([])
os.setgid(65534)
os.setuid(65534)
code = keygen.main(["--dir", sys.argv[2]], {})
print(code, oct(os.umask(0o022)))
"""


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_keygen_says_why_it_cannot_write_an_existing_directory():
    top = Path(tempfile.mkdtemp(dir="/var/tmp"))
    top.chmod(0o755)
    try:
        done = subprocess.run(
            [sys.executable, "-c", KEYGEN_AS_OTHER_USER, str(ROOT), str(top)],
            capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        lines = done.stdout.splitlines()
        assert lines[0].startswith(f"keygen: the directory {top} cannot be written (")
        assert lines[1] == "2 0o22"  # exit status 2, and the umask as it was
        assert os.listdir(top) == []
    finally:
        shutil.rmtree(top, ignore_errors=True)
