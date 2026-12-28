"""The console's web front: the routes, the headers every reply carries, the
cross-site rules, the limits, and a session that is bound to the certificate
it was opened with (docs/CONSOLE_PROCESS.md)."""

import calendar
import json
import re
import shlex
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest
from console_process import (
    RunningConsole,
    console_python,
    running_fixture,
    site_fixture,
)
from test_console_api import governed
from test_console_test_login import PIN, turn_on

from core.console import guard
from core.kernel import console_api

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "packaging" / "console-ui"
GET_ROUTES = [
    "/api/overview", "/api/agents", "/api/agents/x", "/api/approvals", "/api/audit",
    "/api/audit/state", "/api/posture", "/api/people", "/api/models", "/api/aibom",
    "/api/settings", "/api/sessions", "/api/export/evidence",
    "/api/changes/abc/confirm-code",
]  # fmt: skip
POST_ROUTES = [
    "/api/audit/verify",
    "/api/posture/run",
    "/api/session/activity",
    "/api/logout",
]


@pytest.fixture
def site(tmp_path, monkeypatch):
    yield from site_fixture(tmp_path, monkeypatch)


@pytest.fixture
def running(site, tmp_path):
    yield from running_fixture(site, tmp_path)


def header_names(reply):
    return {k.lower() for k, _ in reply.getheaders()}


def check_headers(reply, *, cache="no-store"):
    for name, value in guard.SECURITY_HEADERS:
        assert reply.getheader(name) == value, name
    assert reply.getheader("Cache-Control") == cache
    names = header_names(reply)
    assert "server" not in names
    assert not any(n.startswith("access-control-") for n in names)


# -- what every reply carries ---------------------------------------------------------------


def test_the_security_headers_are_on_every_kind_of_reply(running):
    page = running.browser("alice")
    status, body, reply = page.get("/", raw=True)
    assert status == 200 and b"NS-BOS console" in body
    check_headers(reply)
    script = re.search(
        r'<script type="module"[^>]* src="(/assets/[^"]+)"',
        (UI / "index.html").read_text(),
    )[1]
    status, _, reply = page.get(script, raw=True)
    assert status == 200 and reply.getheader("Content-Type").startswith(
        "text/javascript"
    )
    check_headers(reply, cache=guard.IMMUTABLE)
    for path in (
        "/nothing",
        "/assets/nothing.js",
        "/api/overview",
        "/assets/..%2f..%2fetc%2fpasswd",
    ):
        status, _, reply = page.get(path, raw=True)
        assert status in (403, 404), (path, status)
        check_headers(reply)
    status, _, reply = page.post("/api/logout", {"x": 1}, raw=True)
    assert status == 403
    check_headers(reply)


def test_the_content_security_policy_is_the_documented_one(running):
    _, _, reply = running.browser("alice").get("/", raw=True)
    csp = reply.getheader("Content-Security-Policy")
    for part in ("default-src 'none'", "script-src 'self'", "frame-ancestors 'none'",
                 "require-trusted-types-for 'script'", "trusted-types 'none'", "object-src 'none'"):  # fmt: skip
        assert part in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert reply.getheader("X-Frame-Options") == "DENY"
    assert reply.getheader("Referrer-Policy") == "no-referrer"


@pytest.mark.parametrize("path", GET_ROUTES)
def test_every_api_route_refuses_a_request_with_no_session(running, path):
    status, body, _ = running.browser("alice").get(path)
    assert (status, body["reason"]) == (403, "no session")


@pytest.mark.parametrize("path", POST_ROUTES)
def test_every_post_route_refuses_a_request_with_no_session(running, path):
    status, body, _ = running.browser("alice").post(path)
    assert (status, body["reason"]) == (403, "no session")


def test_the_routes_are_exactly_the_listed_ones(running):
    page = running.browser("alice")
    for path in (
        "/api",
        "/api/",
        "/api/agent",
        "/api/changes",
        "/api/change",
        "/admin",
        "/api/session/x",
        "/.git/config",
    ):
        assert page.get(path)[0] == 404, path
    assert page.request("POST", "/", {})[0] == 404
    assert page.request("PUT", "/api/logout", {})[0] == 404
    assert page.request("DELETE", "/api/overview")[0] == 404


def test_a_page_of_the_ui_and_the_banner_need_no_session(running):
    page = running.browser("alice")
    for path in ("/", "/agents", "/audit", "/settings"):
        assert page.get(path, raw=True)[0] == 200
    status, body, _ = page.get("/api/banner")
    assert status == 200 and body["result"]["banner"] == "Authorized use only."


# -- login, the cookie and the cross-site rules ---------------------------------------------


def test_the_session_cookie_is_host_only_secure_http_only_and_strict(running):
    page = running.browser("alice")
    _, _, reply = page.login()
    cookie = reply.getheader("Set-Cookie")
    assert cookie.startswith("__Host-nsbos_session=")
    attributes = {a.strip().lower() for a in cookie.split(";")[1:]}
    assert {"httponly", "secure", "samesite=strict", "path=/"} <= attributes
    assert not any(a.startswith(("domain", "max-age", "expires")) for a in attributes)
    assert len(page.cookie) >= 43  # 32 bytes, base64url


def test_a_login_with_another_banner_hash_is_a_bad_request(running):
    status, body, _ = running.browser("alice").login(banner_sha="0" * 64)
    assert status == 400 and body["error"] == "bad request"


@pytest.mark.parametrize(
    "mutate, status, reason",
    [
        ({"csrf": False}, 403, "csrf"),
        ({"headers": {"X-CSRF-Token": "0" * 64}}, 403, "csrf"),
        ({"origin": False}, 403, "origin"),
        ({"headers": {"Origin": "https://evil.example"}}, 403, "origin"),
        ({"headers": {"Origin": "null"}}, 403, "origin"),
        ({"headers": {"Sec-Fetch-Site": "cross-site"}}, 403, "origin"),
        ({"headers": {"Sec-Fetch-Site": "same-site"}}, 403, "origin"),
        ({"headers": {"Content-Type": "text/plain"}}, 415, None),
    ],
)
def test_a_post_that_fails_a_cross_site_rule_changes_nothing(
    running, mutate, status, reason
):
    page = running.browser("alice")
    page.login()
    got, body, _ = page.post("/api/logout", **mutate)
    assert got == status and (reason is None or body["reason"] == reason)
    # the session is still there
    assert page.get("/api/overview")[0] == 200


def test_a_read_from_another_site_is_refused_and_one_typed_in_the_bar_is_not(running):
    page = running.browser("alice")
    page.login()
    assert page.get("/api/overview", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert page.get("/api/overview", headers={"Sec-Fetch-Site": "none"})[0] == 200


def test_a_host_the_console_does_not_serve_is_refused(running):
    page = running.browser("alice")
    for host in ("evil.example", "127.0.0.1", f"127.0.0.1:{running.port + 1}", ""):
        status, _, _ = page.get("/", headers={"Host": host}, raw=True)
        assert status == 421, host
    assert (
        page.get("/", headers={"Host": f"localhost:{running.port}"}, raw=True)[0] == 200
    )


def test_a_body_over_64_kib_and_a_header_block_over_16_kib_are_refused(running):
    page = running.browser("alice")
    page.login()
    status, _, _ = page.post("/api/logout", b'{"x":"' + b"a" * 70000 + b'"}')
    assert status == 413
    page.close()
    status, _, _ = page.get("/", headers={"X-Big": "a" * 20000}, raw=True)
    assert status == 431


def test_a_body_that_is_not_one_json_object_is_a_bad_request(running):
    page = running.browser("alice")
    page.login()
    for body in (b"[1]", b"{", b'{"a":1,"a":2}', b'{"a":NaN}'):
        assert page.post("/api/session/activity", body)[0] in (200, 400)
    page.close()
    page2 = running.browser("alice")
    for body in (
        b"[1]",
        b"{",
        b'{"banner_sha256":"a","banner_sha256":"b"}',
        b'{"banner_sha256":NaN}',
    ):
        assert page2.post("/api/session", body, csrf=False)[0] == 400


# -- sessions bound to a certificate; forged and replayed sessions --------------------------


def test_a_cookie_replayed_on_another_certificate_ends_the_session(running):
    alice = running.browser("alice")
    alice.login()
    thief = running.browser("bob")
    thief.cookie, thief.csrf = alice.cookie, alice.csrf
    status, body, _ = thief.get("/api/overview")
    assert (status, body["reason"]) == (403, "session ended")
    # the session is gone for its owner too, and the kernel was told why
    assert alice.get("/api/overview")[0] == 403
    closed = [e for e in running.site.entries("console_session_closed")]
    assert [e["details"]["reason"] for e in closed] == ["certificate changed"]


def test_a_made_up_cookie_and_a_cookie_after_logout_are_refused(running):
    page = running.browser("alice")
    page.cookie = "A" * 43
    assert page.get("/api/overview")[1]["reason"] == "no session"
    page.cookie = None
    page.login()
    old = page.cookie
    assert page.post("/api/logout")[0] == 200
    page.cookie = old
    assert page.get("/api/overview")[1]["reason"] == "no session"
    closed = running.site.entries("console_session_closed")
    assert [e["details"]["reason"] for e in closed] == ["logout"]


def test_a_logout_clears_the_cookie(running):
    page = running.browser("alice")
    page.login()
    _, _, reply = page.post("/api/logout")
    cleared = reply.getheader("Set-Cookie")
    assert cleared.startswith("__Host-nsbos_session=") and "Max-Age=0" in cleared


def test_a_forged_session_at_the_kernel_changes_nothing_and_cannot_confirm(running):
    site_ = running.site
    before = governed(site_)
    page = running.browser("alice")
    page.login()
    for method in ("overview", "settings", "sessions", "people", "audit_page", "posture_run",
                   "evidence", "change_confirm_code", "session_close", "session_activity",
                   "audit_verify_start"):  # fmt: skip
        args = {"sid": "ab" * 32}
        if method == "change_confirm_code":
            args["change"] = "0" * 16
        if method == "session_close":
            args["reason"] = "logout"
        reply = site_.raw(method, args)
        assert reply["ok"] is False and reply.get("reason") in (
            "no session",
            "session ended",
        ), (method, reply)
    for method in (
        "change_apply",
        "change_draft",
        "change_confirm",
        "change_revert",
        "confirm",
        "sign",
    ):
        assert site_.raw(method, {"sid": "ab" * 32})["error"] == "unknown method"
    assert governed(site_) == before


def test_the_console_refuses_a_login_for_a_certificate_the_kernel_does_not_know(
    running,
):
    from cryptography.hazmat.primitives import serialization
    from trust_pki import new_key, pem

    site_ = running.site
    key = new_key("p256")
    cert = site_.ca.issue(key.public_key(), cn="stranger")
    cert_path, key_path = running.tmp / "s.pem", running.tmp / "s.key"
    cert_path.write_bytes(pem(cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    page = running.browser(identity=(str(cert_path), str(key_path)))
    status, body, _ = page.login()
    assert (status, body["reason"]) == (403, "not enrolled")


def test_an_operator_with_no_console_role_and_a_viewer_get_their_reasons(running):
    site_ = running.site
    roles = site_.current()["roles"]
    del roles["carol"]
    site_.change(roles=roles)
    page = running.browser("carol")
    status, body, _ = page.login()
    assert (status, body["reason"]) == (403, "no console role")
    viewer = running.browser("bob")
    assert viewer.login()[0] == 200
    for method, path in (("GET", "/api/sessions"), ("POST", "/api/posture/run"), ("POST", "/api/audit/verify"),
                         ("GET", "/api/export/evidence")):  # fmt: skip
        status, body, _ = viewer.request(method, path, {} if method == "POST" else None)
        assert (status, body["reason"]) == (403, "role"), path
    operator = running.browser("alice")
    operator.login()
    assert operator.get("/api/sessions")[0] == 200
    assert operator.post("/api/posture/run")[0] == 200


def test_the_audit_route_takes_only_its_own_query(running):
    page = running.browser("alice")
    page.login()
    status, body, _ = page.get("/api/audit?limit=5")
    assert status == 200 and len(body["result"]["entries"]) <= 5
    for query in (
        "?limit=x",
        "?limit=1&limit=2",
        "?path=/etc/passwd",
        "?" + "a=" + "b" * 300,
    ):
        assert page.get("/api/audit" + query)[0] == 400, query


def test_an_audit_query_of_more_than_8_fields_is_a_bad_request(running):
    page = running.browser("alice")
    page.login()
    nine = "&".join(["limit=1"] + [f"k{i}=" for i in range(8)])
    eight = "&".join(["limit=1"] + [f"k{i}=" for i in range(7)])
    status, body, _ = page.get("/api/audit?" + nine)
    assert status == 400 and body["error"] == "bad request"
    assert page.get("/api/audit?" + eight)[0] == 200


def test_the_audit_route_reads_from_the_end_of_the_log_by_cursor(running):
    page = running.browser("alice")
    page.login()
    page.get("/api/overview")
    status, body, _ = page.get("/api/audit?cursor=end&limit=1")
    assert status == 200
    assert len(body["result"]["entries"]) == 1


def test_a_login_reply_carries_what_the_console_saw_of_the_connection(running):
    page = running.browser("alice")
    before = time.time()
    status, body, _ = page.login()
    after = time.time()
    assert status == 200
    shown = body["result"]
    assert shown["tls_version"] == "TLSv1.3"
    assert shown["cert_sha256"] == running.site.fingerprints["alice"]
    opened = calendar.timegm(time.strptime(shown["signed_in_at"], "%Y-%m-%dT%H:%M:%SZ"))
    assert before - 1 <= opened <= after + 1
    ends = calendar.timegm(time.strptime(shown["expires_at"], "%Y-%m-%dT%H:%M:%SZ"))
    # the kernel's clock is the fixture's, fixed when the site was built, so the
    # session's end is judged against it; the console counts the lifetime from
    # the real clock at the login
    assert abs(ends - (running.site.clock.wall() + 8 * 3600)) <= 1
    assert ends - after - 1 <= shown["lifetime_seconds"] <= ends - before + 1


def test_the_audit_route_gives_the_kernel_a_cursor_as_text_and_pages_on_from_it(
    running,
):
    page = running.browser("alice")
    page.login()
    page.get("/api/overview")
    first = page.get("/api/audit?limit=1")[1]["result"]
    assert isinstance(first["next_cursor"], str)
    status, body, _ = page.get(f"/api/audit?limit=1&cursor={first['next_cursor']}")
    assert status == 200
    (entry,) = body["result"]["entries"]
    assert entry["offset"] == int(first["next_cursor"])
    assert page.get("/api/audit?cursor=end&limit=1")[0] == 200
    for bad in ("x", "-1", "1e3", "99999999999", "%20"):
        assert page.get(f"/api/audit?cursor={bad}")[0] == 400, bad


def test_the_audit_route_takes_a_time_written_with_a_trailing_z(running):
    page = running.browser("alice")
    page.login()
    stamp = page.get("/api/audit?limit=1")[1]["result"]["entries"][0]["timestamp"]
    cut = stamp.replace("+00:00", "Z")
    status, body, _ = page.get(f"/api/audit?since={cut}")
    assert status == 200 and body["result"]["entries"]
    assert (
        page.get("/api/audit?since=2999-01-01T00:00:00Z")[1]["result"]["entries"] == []
    )
    assert page.get("/api/audit?since=2026-01-01T00:00:00")[0] == 400


def test_each_session_open_and_close_is_recorded_with_the_source_the_console_saw(
    running,
):
    page = running.browser("alice")
    page.login()
    page.post("/api/logout")
    opened = running.site.entries("console_session_opened")
    assert opened[0]["details"]["source"] == "127.0.0.1"
    assert opened[0]["details"]["tls_version"] == "TLSv1.3"
    assert opened[0]["details"]["fingerprint"] == running.site.fingerprints["alice"]
    assert "cipher" not in opened[0]["details"]
    closed = running.site.entries("console_session_closed")
    assert closed[0]["details"]["reason"] == "logout"
    assert closed[0]["details"]["source"] == "127.0.0.1"
    assert closed[0]["details"]["fingerprint"] == running.site.fingerprints["alice"]
    assert "tls_version" not in closed[0]["details"]
    assert "cipher" not in closed[0]["details"]


# -- limits ---------------------------------------------------------------------------------


def test_requests_over_the_rate_of_a_session_get_429_with_retry_after(running):
    page = running.browser("alice")
    page.login()
    seen = []
    for _ in range(80):
        status, _, reply = page.get(
            "/api/banner" if False else "/api/settings", raw=True
        )
        seen.append((status, reply.getheader("Retry-After")))
    limited = [s for s in seen if s[0] == 429]
    assert limited and all(retry for _, retry in limited)
    assert seen[0][0] == 200


def test_a_third_session_for_one_operator_is_refused_busy_with_429(running):
    first, second, third = (running.browser("alice") for _ in range(3))
    assert first.login()[0] == 200 and second.login()[0] == 200
    status, body, reply = third.login()
    assert (status, body["reason"]) == (429, "busy") and reply.getheader("Retry-After")


def one_each(running):
    running.site.change(session={"max_per_operator": 1, "max_total": 8})


def test_a_new_login_on_the_same_cookie_and_certificate_supersedes_the_old_session(
    running,
):
    one_each(running)
    page = running.browser("alice")
    assert page.login()[0] == 200
    old = page.cookie
    status, body, _ = page.login()
    assert status == 200 and body["result"]["csrf_token"]
    assert page.cookie != old
    assert page.get("/api/overview")[0] == 200
    page.cookie = old
    assert page.get("/api/overview")[1]["reason"] == "no session"
    log = running.site.entries("console_session_opened", "console_session_closed")
    assert [e["action"] for e in log] == [
        "console_session_opened",
        "console_session_opened",
        "console_session_closed",
    ]
    assert log[2]["details"]["reason"] == "superseded"
    assert log[2]["details"]["superseded_by"] == log[1]["details"]["session"]


def test_a_login_with_the_cookie_of_another_certificate_ends_that_session_as_changed(
    running,
):
    one_each(running)
    alice, bob = running.browser("alice"), running.browser("bob")
    assert alice.login()[0] == 200
    old = alice.cookie
    bob.cookie = alice.cookie
    assert bob.login()[0] == 200
    assert bob.cookie != old
    alice.cookie = old
    assert alice.get("/api/overview")[1]["reason"] == "no session"
    (closed,) = running.site.entries("console_session_closed")
    assert closed["details"]["reason"] == "certificate changed"
    assert "superseded_by" not in closed["details"]


def test_a_login_the_kernel_refuses_keeps_the_old_session(running, monkeypatch):
    one_each(running)
    page = running.browser("alice")
    assert page.login()[0] == 200
    old = page.cookie

    def refuse(self, *args):
        raise console_api.Refused("busy")

    monkeypatch.setattr(console_api.ConsoleApiService, "_open_checked", refuse)
    status, body, _ = page.login()
    assert (status, body["reason"]) == (429, "busy")
    page.cookie = old
    assert page.get("/api/overview")[0] == 200
    assert running.site.entries("console_session_closed") == []


def test_a_login_is_refused_and_the_old_session_kept_when_the_kernel_is_down(running):
    one_each(running)
    page = running.browser("alice")
    assert page.login()[0] == 200
    old = page.cookie
    running.site.stop()
    status, body, _ = page.login()
    assert (status, body["error"]) == (503, "unavailable")
    page.cookie = old
    # the console still holds the session: its next read reaches for the kernel
    assert page.get("/api/overview")[0] == 503


def test_a_test_login_on_a_live_cookie_supersedes_the_old_session(site, tmp_path):
    console_python()
    site.serve()
    site.hello()
    turn_on(site)
    site.change(session={"max_per_operator": 1, "max_total": 8})
    running = RunningConsole(site, tmp_path).start()
    try:
        page = running.browser(None)

        def login():
            site.clock.advance(3)
            time.sleep(2.1)
            status, body, reply = page.post(
                "/api/session/test", {"pin": PIN}, csrf=False
            )
            if status == 200:
                page.cookie = (
                    reply.getheader("Set-Cookie").split(";", 1)[0].split("=", 1)[1]
                )
                page.csrf = body["result"]["csrf_token"]
            return status, body

        assert login()[0] == 200
        old = page.cookie
        assert login()[0] == 200
        assert page.cookie != old
        assert page.get("/api/overview")[0] == 200
        closed = site.entries("console_session_closed")
        assert [e["details"]["reason"] for e in closed] == ["superseded"]
        page.cookie = old
        assert page.get("/api/overview")[1]["reason"] == "no session"
    finally:
        running.kill()


def test_a_refused_test_login_on_a_live_cookie_keeps_the_old_session(site, tmp_path):
    console_python()
    site.serve()
    site.hello()
    turn_on(site)
    running = RunningConsole(site, tmp_path).start()
    try:
        page = running.browser(None)
        site.clock.advance(3)
        status, body, reply = page.post("/api/session/test", {"pin": PIN}, csrf=False)
        assert status == 200
        page.cookie = reply.getheader("Set-Cookie").split(";", 1)[0].split("=", 1)[1]
        page.csrf = body["result"]["csrf_token"]
        site.clock.advance(3)
        time.sleep(2.1)
        status, body, _ = page.post(
            "/api/session/test", {"pin": "ZZZZZZZZZZZZZZZZ"}, csrf=False
        )
        assert (status, body["reason"]) == (403, "wrong pin")
        assert page.get("/api/overview")[0] == 200
        assert site.entries("console_session_closed") == []
    finally:
        running.kill()


def test_a_card_login_the_kernel_refuses_on_a_live_cookie_keeps_the_old_session(
    running,
):
    page = running.browser("alice")
    assert page.login()[0] == 200
    status, body, _ = page.login(banner_sha="0" * 64)
    assert status in (400, 403) and body["ok"] is False
    assert page.get("/api/overview")[0] == 200
    assert running.site.entries("console_session_closed") == []


def test_a_full_total_cap_still_lets_a_reload_replace_and_refuses_another_operator(
    running,
):
    running.site.change(session={"max_per_operator": 1, "max_total": 1})
    alice, bob = running.browser("alice"), running.browser("bob")
    assert alice.login()[0] == 200
    assert alice.login()[0] == 200
    assert bob.login()[1]["reason"] == "busy"
    assert alice.get("/api/overview")[0] == 200


def test_a_source_that_opens_connections_too_fast_is_cut_off(running):
    ctx = running.context("alice")
    made = []
    for _ in range(30):
        raw = socket.create_connection(("127.0.0.1", running.port), timeout=10)
        try:
            made.append(ctx.wrap_socket(raw, server_hostname="127.0.0.1"))
        except (ssl.SSLError, OSError):
            raw.close()
    for item in made:
        item.close()
    running.stop()
    assert running.summary()["refused_connections"] >= 8


def test_the_console_holds_at_most_64_connections(running):
    held = []
    ctx = running.context("alice")
    for index in range(4):
        source = f"127.0.0.{index + 2}"
        for _ in range(16):
            raw = socket.socket()
            raw.settimeout(10)
            raw.bind((source, 0))
            raw.connect(("127.0.0.1", running.port))
            held.append(ctx.wrap_socket(raw, server_hostname="127.0.0.1"))
    assert len(held) == 64
    extra = socket.socket()
    extra.settimeout(10)
    extra.bind(("127.0.0.6", 0))
    extra.connect(("127.0.0.1", running.port))
    with pytest.raises((ssl.SSLError, OSError)):
        ctx.wrap_socket(extra, server_hostname="127.0.0.1")
    extra.close()
    running.stop()
    summary = running.summary()
    assert summary["connections"] <= 64 and summary["refused_connections"] >= 1
    for item in held:
        item.close()


def test_a_source_holds_at_most_16_connections_whatever_the_total(running):
    held = []
    ctx = running.context("alice")
    for _ in range(16):
        raw = socket.socket()
        raw.settimeout(10)
        raw.bind(("127.0.0.7", 0))
        raw.connect(("127.0.0.1", running.port))
        held.append(ctx.wrap_socket(raw, server_hostname="127.0.0.1"))
    extra = socket.socket()
    extra.settimeout(10)
    extra.bind(("127.0.0.7", 0))
    extra.connect(("127.0.0.1", running.port))
    with pytest.raises((ssl.SSLError, OSError)):
        ctx.wrap_socket(extra, server_hostname="127.0.0.1")
    extra.close()
    other = socket.socket()
    other.settimeout(10)
    other.bind(("127.0.0.8", 0))
    other.connect(("127.0.0.1", running.port))
    held.append(ctx.wrap_socket(other, server_hostname="127.0.0.1"))
    for item in held:
        item.close()
    running.stop()
    assert running.summary()["refused_connections"] >= 1


def test_a_source_that_connects_and_leaves_is_still_held_to_20_in_10_seconds(running):
    for _ in range(30):
        raw = socket.socket()
        raw.settimeout(10)
        raw.bind(("127.0.0.9", 0))
        raw.connect(("127.0.0.1", running.port))
        time.sleep(0.15)
        raw.close()
    time.sleep(1)
    running.stop()
    summary = running.summary()
    assert summary["refused_connections"] >= 8 and summary["connections"] == 0


def test_a_source_outside_the_signed_allowlist_is_cut_off_before_any_request(
    site, tmp_path
):
    console_python()
    site.change(allow=["127.0.0.2/32"])
    running = RunningConsole(site, tmp_path).start()
    try:
        ctx = running.context("alice")
        raw = socket.create_connection(("127.0.0.1", running.port), timeout=10)
        got = None
        try:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_socket:
                tls_socket.sendall(
                    b"GET /api/banner HTTP/1.1\r\nHost: "
                    + running.hosts.encode()
                    + b"\r\n\r\n"
                )
                got = tls_socket.recv(100)
        except (ssl.SSLError, OSError):
            pass
        assert not got
        raw = socket.socket()
        raw.bind(("127.0.0.2", 0))
        raw.connect(("127.0.0.1", running.port))
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_socket:
            tls_socket.sendall(
                b"GET /api/banner HTTP/1.1\r\nHost: "
                + running.hosts.encode()
                + b"\r\nConnection: close\r\n\r\n"
            )
            assert tls_socket.recv(100).startswith(b"HTTP/1.1 200")
    finally:
        running.kill()


# -- a mapping from a kernel's word to a status ---------------------------------------------


def test_each_kernel_refusal_has_the_status_the_console_gives_it():
    python = console_python()
    code = (
        "import json\n"
        "from core.console import routes\n"
        "from core.console.kernel_client import KernelRefused, REASONS\n"
        "web = routes.Web(None, {}, frozenset(), [], lambda n: b'0' * n, None)\n"
        "out = {r: web.from_kernel(KernelRefused('refused', r)).status_code for r in REASONS}\n"
        "out['bad request'] = web.from_kernel(KernelRefused('bad request')).status_code\n"
        "out['failed'] = web.from_kernel(KernelRefused('failed')).status_code\n"
        "print(json.dumps(out))\n"
    )
    done = subprocess.run([python, "-c", code], cwd=ROOT, env={"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
                          capture_output=True, text=True, check=True)  # fmt: skip
    status = json.loads(done.stdout)
    assert status["busy"] == status["rate"] == 429
    for reason in ("console off", "not hello", "not recorded", "held", "bind mismatch"):
        assert status[reason] == 503, reason
    for reason in (
        "no session",
        "session ended",
        "role",
        "not enrolled",
        "revoked",
        "chain",
        "clock",
        "source",
        "wrong pin",
    ):
        assert status[reason] == 403, reason
    assert status["bad request"] == 400 and status["failed"] == 500


# -- the PIN-only test mode -----------------------------------------------------------------


def test_a_test_login_serves_the_banner_shell_and_opens_a_read_only_session_without_a_card(
    site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site)
    running = RunningConsole(site, tmp_path).start()
    try:
        page = running.browser(None)
        status, body, _ = page.get("/", raw=True)
        assert status == 200 and b"test-band" in body
        status, body, _ = page.get("/api/banner")
        assert body["test_mode"] is True and body["result"]["test_login"] is True
        # wrong PIN first, then the right one after the interval
        status, body, _ = page.post(
            "/api/session/test", {"pin": "ZZZZZZZZZZZZZZZZ"}, csrf=False
        )
        assert (status, body["reason"]) == (403, "wrong pin")
        # a second attempt at once is turned away by the console's own limit
        status, body, _ = page.post("/api/session/test", {"pin": PIN}, csrf=False)
        assert (status, body["reason"]) == (429, "rate")
        site.clock.advance(3)
        time.sleep(2.1)
        status, body, reply = page.post("/api/session/test", {"pin": PIN}, csrf=False)
        assert status == 200, body
        assert body["test_mode"] is True and body["result"]["roles"] == [
            "console-viewer"
        ]
        page.cookie = reply.getheader("Set-Cookie").split(";", 1)[0].split("=", 1)[1]
        page.csrf = body["result"]["csrf_token"]
        status, body, _ = page.get("/api/overview")
        assert status == 200 and body["test_mode"] is True
        assert page.get("/api/sessions")[1]["reason"] == "role"
        assert page.post("/api/posture/run")[1]["reason"] == "role"
        # a card holder is still served, and a PIN cannot ride a card's session
        card = running.browser("alice")
        assert card.login()[0] == 200
    finally:
        running.kill()


def test_the_test_login_route_refuses_when_no_test_login_is_on(running):
    status, body, _ = running.browser("alice").post(
        "/api/session/test", {"pin": PIN}, csrf=False
    )
    assert (status, body["reason"]) == (403, "test login off")
    page = running.browser("alice")
    assert page.get("/", raw=True)[2].getheader("Content-Type").startswith("text/html")
    assert b"test-band" not in page.get("/", raw=True)[1]


# -- time -----------------------------------------------------------------------------------


def test_idle_limits_count_only_user_actions_and_a_connection_is_closed_after_a_minute(
    site, tmp_path
):
    console_python()
    site.change(session={"idle_seconds": 30})
    running = RunningConsole(site, tmp_path).start()
    try:
        quiet, active, aged = (running.browser(u) for u in ("alice", "bob", "carol"))
        for page in (quiet, active, aged):
            assert page.login()[0] == 200
        started = time.monotonic()
        closed_at = []

        def wait_until(seconds):
            """Sleep to `seconds` after the logins, keeping one connection busy
            so that its age is what ends it, not its idle time."""
            while time.monotonic() < started + seconds:
                _, _, reply = aged.get(
                    "/api/overview", headers={"X-NSBOS-Poll": "1"}, raw=True
                )
                if reply.getheader("Connection", "").lower() == "close":
                    closed_at.append(time.monotonic() - started)
                    aged.connect()
                time.sleep(min(3, max(0, started + seconds - time.monotonic())))

        wait_until(20)
        assert quiet.get("/api/overview", headers={"X-NSBOS-Poll": "1"})[0] == 200
        assert active.post("/api/session/activity")[0] == 200
        wait_until(40)
        # 40 s after the login: a poll did not extend the first, an action did the second
        status, body, _ = quiet.get("/api/overview")
        assert (status, body["reason"]) == (403, "no session")
        assert active.get("/api/overview")[0] == 200
        wait_until(66)
        # a connection that stays in use is told to close within the minute
        assert closed_at and 50 < closed_at[0] < 62, closed_at
    finally:
        running.kill()


def test_a_request_that_stalls_is_answered_408_and_the_console_goes_on(site, tmp_path):
    console_python()
    running = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_REQUEST_SECONDS": "1"}
    ).start()
    try:
        ctx = running.context("alice")
        raw = socket.create_connection(("127.0.0.1", running.port), timeout=10)
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_socket:
            tls_socket.sendall(
                b"POST /api/session HTTP/1.1\r\nHost: "
                + running.hosts.encode()
                + b"\r\nOrigin: https://"
                + running.hosts.encode()
                + b"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
            )
            tls_socket.settimeout(10)
            assert tls_socket.recv(200).startswith(b"HTTP/1.1 408")
        assert running.browser("alice").login()[0] == 200
    finally:
        running.kill()


def test_a_connection_that_never_finishes_its_handshake_is_closed(site, tmp_path):
    console_python()
    running = RunningConsole(
        site, tmp_path, extra_env={"NGARI_CONSOLE_HANDSHAKE_SECONDS": "1"}
    ).start()
    try:
        raw = socket.create_connection(("127.0.0.1", running.port), timeout=10)
        raw.settimeout(10)
        raw.sendall(b"\x16")
        started = time.monotonic()
        try:
            assert raw.recv(100) == b""
        except ConnectionResetError:
            pass
        assert time.monotonic() - started < 6
        raw.close()
        assert running.browser("alice").login()[0] == 200
    finally:
        running.kill()


def test_a_body_sent_in_chunks_is_cut_off_at_64_kib(running):
    page = running.browser("alice")
    page.connect()
    chunks = (b"a" * 8192 for _ in range(9))
    page.conn.request(
        "POST",
        "/api/session",
        body=chunks,
        encode_chunked=True,
        headers={
            "Host": running.hosts,
            "Origin": f"https://{running.hosts}",
            "Content-Type": "application/json",
        },
    )
    assert page.conn.getresponse().status == 413


def test_logins_are_limited_per_certificate_before_they_reach_the_kernel(running):
    page = running.browser("alice")
    seen = [page.login(banner_sha="0" * 64)[0] for _ in range(8)]
    assert seen == [400] * 5 + [429] * 3
    assert running.site.entries("console_session_opened") == []


def test_the_evidence_download_comes_only_from_the_consoles_own_page_and_is_named_for_the_node(
    running, tmp_path
):
    from core.kernel.data_plane import node_id

    node_id.ensure_node(running.site.store)
    running.site.change(marking="CUI \u00e9")  # a character outside ASCII
    page = running.browser("alice")
    page.login()
    assert page.post("/api/posture/run")[0] == 200
    typed = page.get("/api/export/evidence", headers={"Sec-Fetch-Site": "none"})
    assert (typed[0], typed[1]["reason"]) == (403, "origin")
    cross = page.get("/api/export/evidence", headers={"Sec-Fetch-Site": "same-site"})
    assert (cross[0], cross[1]["reason"]) == (403, "origin")
    status, raw, reply = page.get("/api/export/evidence", raw=True)
    assert status == 200
    body = json.loads(raw)
    assert "CUI \u00e9".encode() in raw  # the file holds UTF-8 as sent
    disposition = reply.getheader("Content-Disposition")
    assert re.fullmatch(
        r'attachment; filename="evidence-[A-Za-z0-9._-]{1,16}-\d{8}T\d{6}Z\.json"',
        disposition,
    ), disposition
    assert body["result"]["node"] and body["result"]["node"][:16] in disposition
    check_headers(reply)
    # the digest is the one the documented line recomputes from the file
    doc = (ROOT / "docs" / "CONSOLE_API.md").read_text()
    line = re.search(r"`(python3 -c '[^`]*) evidence-NODE-STAMP\.json`", doc)
    assert line
    saved = tmp_path / "evidence-NODE-STAMP.json"
    saved.write_bytes(raw)
    shown = shlex.split(line[1])
    shown[0] = sys.executable
    done = subprocess.run(
        [*shown, str(saved)], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0 and done.stdout.strip() == "True", done.stderr
    assert body["result"]["sha256"] in "".join(
        e["details"]["sha256"]
        for e in page.get("/api/audit?action=console_export")[1]["result"]["entries"]
    )


def start_test_session(site, page):
    """A test login on the page's cookie, with the certificate it presents."""
    site.clock.advance(3)
    status, body, reply = page.post("/api/session/test", {"pin": PIN}, csrf=False)
    assert status == 200, body
    page.cookie = reply.getheader("Set-Cookie").split(";", 1)[0].split("=", 1)[1]
    page.csrf = body["result"]["csrf_token"]


def test_a_card_login_on_the_cookie_of_a_test_session_supersedes_the_test_session(
    site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site)
    running = RunningConsole(site, tmp_path).start()
    try:
        page = running.browser("alice")
        start_test_session(site, page)
        old = page.cookie
        status, body, _ = page.login()
        assert status == 200 and body["result"]["test_mode"] is False
        assert page.cookie != old
        assert page.get("/api/overview")[0] == 200
        closed = site.entries("console_session_closed")
        (entry,) = closed
        assert entry["details"]["reason"] == "superseded"
        assert entry["details"]["factor"] == "pin only"
        opened = site.entries("console_session_opened")[-1]
        assert entry["details"]["superseded_by"] == opened["details"]["session"]
        assert opened["details"]["supersedes"] == entry["details"]["session"]
        page.cookie = old
        assert page.get("/api/overview")[1]["reason"] == "no session"
    finally:
        running.kill()


def test_a_test_login_on_the_cookie_of_a_card_session_supersedes_the_card_session(
    site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site)
    site.change(session={"max_per_operator": 1, "max_total": 8})
    running = RunningConsole(site, tmp_path).start()
    try:
        page = running.browser("alice")
        assert page.login()[0] == 200
        old = page.cookie
        start_test_session(site, page)
        assert page.cookie != old
        assert page.get("/api/overview")[0] == 200
        (entry,) = site.entries("console_session_closed")
        assert entry["details"]["reason"] == "superseded"
        assert entry["details"]["factor"] == "card"
        page.cookie = old
        assert page.get("/api/overview")[1]["reason"] == "no session"
    finally:
        running.kill()


def test_a_test_login_as_another_user_leaves_the_card_session_open_and_unrecorded(
    site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site, user="bob")
    running = RunningConsole(site, tmp_path).start()
    try:
        page = running.browser("alice")
        assert page.login()[0] == 200
        start_test_session(site, page)
        assert page.get("/api/overview")[0] == 200
        users = sorted(s.identity.user for s in site.service.table.sessions())
        assert users == ["alice", "bob"]
        assert site.entries("console_session_closed") == []
    finally:
        running.kill()


def test_a_test_login_with_no_certificate_over_a_card_cookie_ends_it_as_changed(
    site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site)
    site.change(session={"max_per_operator": 1, "max_total": 8})
    running = RunningConsole(site, tmp_path).start()
    try:
        card = running.browser("alice")
        assert card.login()[0] == 200
        page = running.browser(None)
        page.cookie = card.cookie
        start_test_session(site, page)
        assert page.get("/api/overview")[0] == 200
        (entry,) = site.entries("console_session_closed")
        assert entry["details"]["reason"] == "certificate changed"
        assert entry["details"]["factor"] == "card"
    finally:
        running.kill()
