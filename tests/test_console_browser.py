"""The console as a real browser meets it: headless Chromium with a client
certificate, the login through the console's own page, the stored cookie,
the policy the browser enforces, and the refusals that never reach a route
(docs/CONSOLE_PROCESS.md).

The tests skip where Playwright or its Chromium is not installed;
NGARI_REQUIRE_BROWSER=1 turns that skip into a failure. Playwright presents a
client certificate through its own TLS proxy, so the handshake the console sees
comes from the Playwright driver and the page, cookie and policy behaviour
from Chromium."""

import asyncio
import hashlib
import json
import os
import platform
import re
import socket
from collections import Counter
from datetime import timedelta
from pathlib import Path

import pytest
from console_process import (
    RunningConsole,
    console_python,
    running_fixture,
    site_fixture,
    write_identity,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_console_api_fields import am, draft, pause, sign_file, sponsor, stamp
from test_console_test_login import PIN, turn_on
from test_security_claims import _network_sockets
from trust_pki import CA, new_key, pem

from core.kernel import VERSION as KERNEL_VERSION
from core.kernel.data_plane import agent_requests, node_id

REQUIRE_ENV = "NGARI_REQUIRE_BROWSER"
REQUIRE_NODE_ENV = "NGARI_REQUIRE_NODE"
COOKIE = "__Host-nsbos_session"

# The values the browser must see, written out here so that a change to the
# console's own constants is a failing comparison.
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; object-src 'none'; "
    "manifest-src 'self'; require-trusted-types-for 'script'; trusted-types 'none'"
)
HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "strict-transport-security": "max-age=31536000",
}
# Recorded in the page before any of its own script runs, from the browser's
# own report of each policy violation.
WATCH = """
window.__violations = [];
document.addEventListener("securitypolicyviolation", (event) => {
  window.__violations.push({
    directive: event.violatedDirective,
    effective: event.effectiveDirective,
    blocked: event.blockedURI,
    disposition: event.disposition,
  });
});
"""

# Counts the fetches of the page that have not yet been answered.
COUNT = """
window.__inflight = 0;
{
  const fetchAgain = window.fetch.bind(window);
  window.fetch = (...args) => {
    window.__inflight += 1;
    return fetchAgain(...args).finally(() => { window.__inflight -= 1; });
  };
}
"""

# Appended to the console's own script in one test: each attempt to run code
# the policy refuses, and what the browser did.
PROBE = """
;{
  window.ran = false;
  const out = {};
  const attempt = (name, fn) => {
    try { fn(); out[name] = "ran"; } catch (error) { out[name] = error.name; }
  };
  attempt("inline", () => {
    const script = document.createElement("script");
    script.textContent = "window.ran = true";
    document.head.appendChild(script);
  });
  attempt("markup", () => {
    document.getElementById("root").innerHTML = "<img src=x onerror='window.ran = true'>";
  });
  attempt("handler", () => {
    document.getElementById("root").setAttribute("onclick", "window.ran = true");
  });
  attempt("eval", () => eval("window.ran = true"));
  attempt("function", () => new Function("window.ran = true")());
  attempt("timer", () => setTimeout("window.ran = true", 0));
  attempt("policy", () => window.trustedTypes.createPolicy(
    "open", { createHTML: (s) => s, createScript: (s) => s }));
  attempt("wasm", () => new WebAssembly.Module(
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])));
  out.import = "pending";
  window.__probeDone = import("https://203.0.113.9:9/x.js").then(
    () => { out.import = "ran"; },
    (error) => { out.import = error.name; });
  const link = document.createElement("a");
  link.id = "js";
  link.href = "javascript:window.ran = true";
  link.textContent = "x";
  document.body.appendChild(link);
  out.ran = window.ran;
  window.__probe = out;
}
"""


UI = Path(__file__).resolve().parent.parent / "packaging" / "console-ui"


def entry_script() -> str:
    """The served path of the console's own script, as its page names it."""
    found = re.search(
        r'<script type="module"[^>]* src="(/assets/[^"]+)"',
        (UI / "index.html").read_text(),
    )
    assert found
    return found[1]


def _driver_error():
    """The driver's error class; the driver is imported only where it is installed."""
    from playwright.sync_api import Error

    return Error


def relay(route, change):
    """Fetch the console's reply for a routed request and fulfil it with what
    `change(reply)` gives as keyword arguments. A fetch the driver could not make
    (its TLS proxy dropped the connection) is tried again; one that still fails
    belongs to a page that has gone, and is dropped."""
    for attempt in range(3):
        try:
            reply = route.fetch()
            route.fulfill(response=reply, **change(reply))
            return
        except _driver_error():
            if attempt == 2:
                return


def missing(reason):
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def missing_node(reason):
    """A tool that comes from the UI's npm packages is absent."""
    if os.environ.get(REQUIRE_NODE_ENV) == "1":
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def chromium():
    # Playwright's sync API marks an event loop as running in this thread for
    # as long as its driver lives, so a wider scope would make every later
    # asyncio.run in the same pytest process fail. The driver stops with the
    # module and the check below fails if that mark outlives it.
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        missing("playwright is not installed")
    driver = sync_playwright().start()
    try:
        browser = driver.chromium.launch()
    except Error as exc:  # no browser build in the browsers directory
        driver.stop()
        missing(f"no Chromium to launch: {str(exc).splitlines()[0]}")
    yield browser
    browser.close()
    driver.stop()
    assert asyncio.run(asyncio.sleep(0, "free")) == "free"


@pytest.fixture
def site(tmp_path, monkeypatch):
    yield from site_fixture(tmp_path, monkeypatch)


@pytest.fixture
def running(site, tmp_path):
    yield from running_fixture(site, tmp_path)


def new_context(chromium, running, user=None, identity=None, **more):
    """A browser context that presents a client certificate for the console's
    origin: the user's, or a given (certificate file, key file); `more` are
    further context options."""
    options = {"ignore_https_errors": True, **more}
    pair = identity or (
        write_identity(running.tmp, running.site, user) if user else None
    )
    if pair:
        options["client_certificates"] = [
            {
                "origin": f"https://{running.hosts}",
                "certPath": pair[0],
                "keyPath": pair[1],
            }
        ]
    context = chromium.new_context(**options)
    context.set_default_timeout(15000)
    return context


def quiet(page):
    """Wait until no fetch of the page is outstanding, twice with two frames
    between (a read that is answered starts the next one in a frame)."""
    for _ in range(2):
        # a string predicate would be evaluated in the page, which its policy
        # refuses: the count is read from here
        for _ in range(600):
            if page.evaluate("window.__inflight") == 0:
                break
            page.wait_for_timeout(50)
        else:
            raise AssertionError("fetches of the page are still outstanding")
        page.evaluate(
            "() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))"
        )


def open_page(context, running):
    page = context.new_page()
    page.add_init_script(WATCH)
    return page, page.goto(f"https://{running.hosts}/")


def log_in(page):
    """The consent text, the acknowledgement and the overview the console's
    page shows once the session is open; returns the page's heading."""
    page.wait_for_selector("#accept")
    page.click("#accept")
    page.wait_for_selector("header.topbar")
    return page.text_content("main#main h1")


def violations(page, expect):
    """The policy violations the page has recorded, once they are exactly the
    expected count of each (directive, blocked address) pair. The wait polls
    from here: a string predicate would be evaluated in the page, which its
    policy refuses."""
    for _ in range(300):
        found = page.evaluate("() => window.__violations")
        seen = Counter((v["effective"], v["blocked"]) for v in found)
        if seen == expect:
            return found
        page.wait_for_timeout(50)
    raise AssertionError(f"policy violations not as expected: {seen}")


def api(page, path, method="GET", body=None, csrf=None):
    """One fetch made by the page itself: (status, parsed body). A reply of
    `busy` (the kernel reads one stretch of the audit log at a time, and the
    page's own reads after a login may hold it) is asked again, as often as
    ten times, after the wait its Retry-After header names, at most a second."""
    for attempt in range(10):
        status, parsed, retry = page.evaluate(
            """async ([path, method, body, csrf]) => {
              const headers = {};
              if (method === "POST") headers["content-type"] = "application/json";
              if (csrf) headers["x-csrf-token"] = csrf;
              const reply = await fetch(path, {
                method, headers, credentials: "same-origin",
                body: body === null ? undefined : JSON.stringify(body),
              });
              return [reply.status, await reply.json(), reply.headers.get("retry-after")];
            }""",
            [path, method, body, csrf],
        )
        if not (status == 429 and parsed.get("reason") == "busy" and attempt < 9):
            return status, parsed
        page.wait_for_timeout(min(float(retry or 1), 1) * 1000)
    raise AssertionError("unreachable")


def refused_before_any_route(chromium, running, **who):
    """True when a context with the given certificate gets no page, and the
    console counts no request."""
    from playwright.sync_api import Error

    context = new_context(chromium, running, **who)
    try:
        try:
            _, reply = open_page(context, running)
            loaded = reply is not None and reply.ok
        except Error:  # a failed handshake is a navigation error
            loaded = False
        assert not loaded
    finally:
        context.close()
    assert running.stop() == 0
    counted = running.summary()
    return counted["requests"] == 0 and counted["connections"] == 0


# -- the certificate login in a browser ---------------------------------------------------------------


@pytest.mark.parametrize("user", ["alice", "dave"])
def test_a_browser_with_an_operator_certificate_opens_a_session_recorded_as_tls_13(
    chromium, running, user
):
    # alice holds a P-256 key and dave an RSA key
    context = new_context(chromium, running, user)
    try:
        page, reply = open_page(context, running)
        assert reply.status == 200
        assert page.title() == "NS-BOS console"
        assert log_in(page) == "Overview"
        status, body = api(page, "/api/overview")
        assert status == 200 and "kernel" in body["result"]
        opened = running.site.entries("console_session_opened")
        assert [e["actor"] for e in opened] == [user]
        assert opened[0]["details"]["tls_version"] == "TLSv1.3"
    finally:
        context.close()


def test_the_session_cookie_is_stored_as_a_host_cookie_the_page_cannot_read(
    chromium, running
):
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        assert context.cookies() == []
        log_in(page)
        cookies = context.cookies()
        assert [c["name"] for c in cookies] == [COOKIE]
        cookie = cookies[0]
        assert cookie["domain"] == "127.0.0.1" and cookie["path"] == "/"
        assert cookie["secure"] is True and cookie["httpOnly"] is True
        assert cookie["sameSite"] == "Strict"
        assert cookie["expires"] == -1
        assert len(cookie["value"]) == 43
        assert page.evaluate("document.cookie") == ""
    finally:
        context.close()


def test_logout_removes_the_cookie_from_the_browser(chromium, running):
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        log_in(page)
        assert [c["name"] for c in context.cookies()] == [COOKIE]
        # a second login on the same cookie answers with a CSRF token
        token = page.evaluate(
            """async () => {
              const banner = await (await fetch("/api/banner")).json();
              const reply = await (await fetch("/api/session", {
                method: "POST",
                headers: {"content-type": "application/json"},
                body: JSON.stringify({banner_sha256: banner.result.banner_sha256}),
              })).json();
              return reply.result.csrf_token;
            }"""
        )
        status, _ = api(page, "/api/logout", "POST", {}, token)
        assert status == 200
        assert context.cookies() == []
    finally:
        context.close()


# -- refusals that reach no route --------------------------------------------------------------


def test_a_browser_with_no_certificate_gets_no_page_and_no_request_is_counted(
    chromium, running
):
    assert refused_before_any_route(chromium, running)


def test_a_browser_with_a_revoked_certificate_gets_no_page_and_no_request_is_counted(
    chromium, site, tmp_path
):
    console_python()
    site.import_crl(number=2, revoked=[site.certs["carol"].serial_number])
    running = RunningConsole(site, tmp_path).start()
    try:
        assert refused_before_any_route(chromium, running, user="carol")
    finally:
        running.kill()


@pytest.mark.parametrize("kind", ["p256", "rsa3072"])
def test_a_browser_with_a_certificate_from_another_authority_gets_no_page(
    chromium, running, tmp_path, kind
):
    other = CA("Other Root", "p384")
    key = new_key(kind)
    cert = other.issue(key.public_key(), cn="mallory")
    cert_path, key_path = tmp_path / "m.pem", tmp_path / "m.key"
    cert_path.write_bytes(pem(cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    assert refused_before_any_route(
        chromium, running, identity=(str(cert_path), str(key_path))
    )


# -- a session is bound to the certificate that opened it --------------------------------------


def test_a_session_cookie_copied_to_a_context_with_another_certificate_is_refused(
    chromium, running
):
    owner = new_context(chromium, running, "alice")
    thief = new_context(chromium, running, "bob")
    try:
        page, _ = open_page(owner, running)
        log_in(page)
        stolen = owner.cookies()[0]
        thief.add_cookies(
            [
                {
                    "name": stolen["name"],
                    "value": stolen["value"],
                    "url": f"https://{running.hosts}/",
                    "secure": True,
                    "httpOnly": True,
                    "sameSite": "Strict",
                }
            ]
        )
        assert [c["name"] for c in thief.cookies()] == [COOKIE]
        other, _ = open_page(thief, running)
        status, body = api(other, "/api/overview")
        assert (status, body["reason"]) == (403, "session ended")
        # the session is gone for its owner too, and the kernel was told why
        assert api(page, "/api/overview")[0] == 403
        closed = running.site.entries("console_session_closed")
        assert [e["details"]["reason"] for e in closed] == ["certificate changed"]
    finally:
        thief.close()
        owner.close()


# -- the policy the browser enforces -----------------------------------------------------------


def test_every_kind_of_reply_carries_the_security_headers_in_the_browser(
    chromium, running
):
    context = new_context(chromium, running, "alice")
    try:
        page = context.new_page()
        seen = {}
        page.on(
            "response",
            lambda r: seen.setdefault(r.url.split(running.hosts)[1], r.headers),
        )
        page.goto(f"https://{running.hosts}/")
        page.wait_for_selector("#accept")
        assert {"/", entry_script(), "/api/banner"} <= set(seen)
        for path, headers in seen.items():
            for name, value in HEADERS.items():
                assert headers.get(name) == value, (path, name)
            assert "geolocation=()" in headers["permissions-policy"], path
            assert "camera=()" in headers["permissions-policy"], path
            assert "server" not in headers and "x-powered-by" not in headers, path
            assert not [h for h in headers if h.startswith("access-control-")], path
        assert seen["/"]["cache-control"] == "no-store"
        assert seen["/api/banner"]["cache-control"] == "no-store"
        assert "immutable" in seen[entry_script()]["cache-control"]
    finally:
        context.close()


def test_the_page_loads_and_runs_with_no_policy_violation(chromium, running):
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        messages = []
        page.on("console", lambda m: messages.append(m.text))
        log_in(page)
        assert page.evaluate("window.__violations") == []
        assert not [m for m in messages if "Content Security Policy" in m]
    finally:
        context.close()


def test_the_browser_blocks_inline_script_eval_wasm_and_a_remote_module_in_the_console_page(
    chromium, running
):
    # Strings that the test driver evaluates (eval, new Function) are exempt
    # from the page's policy, so the attempts run as the page's own script:
    # the console's script, served by the console with its real headers, with
    # a probe appended.
    def with_probe(route):
        relay(route, lambda reply: {"body": reply.text() + PROBE})

    context = new_context(chromium, running, "alice")
    try:
        context.route(f"**{entry_script()}", with_probe)
        page, _ = open_page(context, running)
        page.wait_for_selector("#accept")
        outcome = page.evaluate(
            "async () => { await window.__probeDone; return window.__probe; }"
        )
        assert outcome == {
            "inline": "TypeError",
            "markup": "TypeError",
            "handler": "TypeError",
            "eval": "EvalError",
            "function": "EvalError",
            "timer": "TypeError",
            "policy": "TypeError",
            "wasm": "CompileError",
            "import": "TypeError",
            "ran": False,
        }
        # the browser reports a refused eval as a trusted-types sink violation
        # and throws an EvalError; a javascript: address is stopped by the
        # script policy
        page.dispatch_event("#js", "click")
        # six refused strings (inline script, markup, handler, timer, eval and
        # new Function), the policy, the wasm compile, the module and the link
        expected = Counter(
            {
                ("require-trusted-types-for", "trusted-types-sink"): 6,
                ("trusted-types", "trusted-types-policy"): 1,
                ("script-src", "wasm-eval"): 1,
                ("script-src-elem", "https://203.0.113.9:9/x.js"): 1,
                ("script-src-elem", "inline"): 1,
            }
        )
        found = violations(page, expect=expected)
        assert page.evaluate("() => window.ran") is False
        assert all(v["disposition"] == "enforce" for v in found)
    finally:
        context.close()


def test_the_browser_blocks_a_remote_fetch_image_frame_and_stylesheet(
    chromium, running
):
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        failed = []
        page.on("requestfailed", lambda r: failed.append((r.url, r.failure)))
        page.wait_for_selector("#accept")
        remote = "https://203.0.113.9:9/x"
        page.evaluate(
            """async (remote) => {
              try { await fetch(remote); } catch (error) { window.fetchError = error.name; }
              const holder = document.body;
              for (const tag of ["img", "iframe"]) {
                const element = document.createElement(tag);
                element.src = remote;
                holder.appendChild(element);
              }
              const sheet = document.createElement("link");
              sheet.rel = "stylesheet";
              sheet.href = remote;
              document.head.appendChild(sheet);
            }""",
            remote,
        )
        # a frame's blocked address is reported as its origin alone
        violations(
            page,
            Counter(
                {
                    ("connect-src", remote): 1,
                    ("img-src", remote): 1,
                    ("style-src-elem", remote): 1,
                    ("frame-src", "https://203.0.113.9:9"): 1,
                }
            ),
        )
        assert page.evaluate("window.fetchError") == "TypeError"
        # Chromium reports a request its policy stopped as the failure text "csp"
        assert failed and all(f[0] == remote and f[1] == "csp" for f in failed)
    finally:
        context.close()


def test_the_page_shows_a_banner_that_holds_markup_as_text(chromium, site, tmp_path):
    console_python()
    attack = (
        "<img src=x onerror=\"document.title='pwned'\">"
        "<script>document.title='pwned'</script>"
    )
    site.change(banner=attack)
    running = RunningConsole(site, tmp_path).start()
    try:
        context = new_context(chromium, running, "alice")
        try:
            page, _ = open_page(context, running)
            page.wait_for_selector("#accept")
            assert page.text_content("#banner") == attack
            assert page.query_selector("#banner *") is None
            assert page.query_selector("img, #root script") is None
            assert page.title() == "NS-BOS console"
            assert page.evaluate("window.__violations") == []
        finally:
            context.close()
    finally:
        running.kill()


def test_a_page_in_a_frame_of_another_site_is_refused(chromium, running):
    context = new_context(chromium, running, "alice")
    try:
        # a page at another https origin that frames the console
        context.route(
            "https://other.test/",
            lambda route: route.fulfill(
                content_type="text/html",
                body=f'<iframe id="inner" src="https://{running.hosts}/"></iframe>',
            ),
        )
        page = context.new_page()
        page.goto("https://other.test/")
        page.wait_for_selector("#inner")
        inner = [f for f in page.frames if f != page.main_frame]
        assert len(inner) == 1
        inner[0].wait_for_load_state()
        assert inner[0].url.startswith("chrome-error:")
        assert "NS-BOS console" not in inner[0].content()
    finally:
        context.close()


# -- the kernel holds no network socket while a browser is connected ---------------------------


def inet_inodes(pid: int) -> set[str]:
    """The inodes of the sockets the process holds that are neither Unix nor
    netlink sockets: TCP, UDP and anything else a network can reach, in any
    state, whether or not /proc/net lists it."""
    held = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue  # closed meanwhile
        if target.startswith("socket:["):
            held.add(target[len("socket:[") : -1])
    local = set()
    for table, column in (("unix", 6), ("netlink", 9)):
        for line in Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
            local.add(line.split()[column])
    return held - local


def test_the_kernel_process_opens_no_internet_socket_while_a_browser_is_connected(
    chromium, running, monkeypatch
):
    # sockets that earlier tests left in this process are not this test's
    before = inet_inodes(os.getpid())
    made = []
    real = socket.socket

    class Recording(real):
        """Notes every IPv4 and IPv6 socket made, even one closed again before
        /proc could show it."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if self.family in (socket.AF_INET, socket.AF_INET6):
                made.append(self.family)

    monkeypatch.setattr(socket, "socket", Recording)
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        log_in(page)
        assert api(page, "/api/overview")[0] == 200
        # this process runs the kernel and its console API (a Unix socket)
        assert inet_inodes(os.getpid()) <= before
        assert made == []
        assert _network_sockets(os.getpid()) == []
        mine = _network_sockets(running.proc.pid)
        assert len(mine) == 1 and mine[0].split()[4] == "0A"
    finally:
        context.close()


def test_the_makefile_records_the_hashes_of_the_installed_browser():
    root = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if not root:
        pytest.skip("needs PLAYWRIGHT_BROWSERS_PATH")
    if os.environ.get("PW_UNVERIFIED") == "1":
        pytest.skip("PW_UNVERIFIED=1: the browser files are not checked")
    if platform.machine() != "x86_64":
        missing("no browser hashes are recorded for this machine")
    makefile = (Path(__file__).resolve().parent.parent / "Makefile").read_text()

    def recorded(name):
        found = re.search(rf"^{name}\s*:?= (\S+)$", makefile, re.MULTILINE)
        assert found, name
        return found[1]

    # the Playwright that is installed must pin the recorded revisions
    import playwright

    pins = json.loads(
        (Path(playwright.__file__).parent / "driver/package/browsers.json").read_text()
    )
    revisions = {b["name"]: b["revision"] for b in pins["browsers"]}
    assert revisions["chromium-headless-shell"] == recorded("PW_SHELL_REV")
    assert revisions["ffmpeg"] == recorded("PW_FFMPEG_REV")
    shell = Path(root) / f"chromium_headless_shell-{recorded('PW_SHELL_REV')}"
    tree = shell / "chrome-headless-shell-linux64"
    lines = b"".join(
        hashlib.sha256(path.read_bytes()).hexdigest().encode()
        + b"  "
        + str(path.relative_to(shell)).encode()
        + b"\n"
        for path in sorted(
            (p for p in tree.rglob("*") if p.is_file()),
            key=lambda p: str(p.relative_to(shell)).encode(),
        )
    )
    assert hashlib.sha256(lines).hexdigest() == recorded("PW_SHELL_TREE_SHA256")
    ffmpeg = Path(root) / f"ffmpeg-{recorded('PW_FFMPEG_REV')}" / "ffmpeg-linux"
    digest = hashlib.sha256(ffmpeg.read_bytes()).hexdigest()
    assert digest == recorded("PW_FFMPEG_SHA256")


# -- the pages: Overview, Audit log and Posture --------------------------------------------------

AXE = (
    Path(__file__).resolve().parent.parent
    / "ui"
    / "console"
    / "node_modules"
    / "axe-core"
    / "axe.min.js"
)
AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
FAIL_LIGHT = "rgb(180, 35, 24)"
FAIL_DARK = "rgb(255, 138, 128)"


def seed(running):
    """A sponsored agent paused by a trip, with the entry that records it."""
    site = running.site
    node_id.ensure_node(site.store)
    sponsor(site, "Worker")
    record = pause(site, "Worker")
    site.kernel._changes_audit(
        "runaway_tripped",
        "kernel",
        "agent:Worker",
        {"agent": "Worker", "trip": record["trip"], "reason": "steps"},
    )
    site.kernel._changes_audit(
        "task_state_changed",
        "agent:Worker",
        record["task"],
        {"from": "running", "to": "held"},
    )
    return record


def axe_problems(page, scheme, skip=()):
    """What axe finds at WCAG 2.2 AA with the page in the given colour scheme,
    as (rule, impact, targets), without the rules named in `skip`. The script
    runs through the driver, which the page's policy does not govern."""
    if not AXE.exists():
        missing_node("axe-core is not installed (make ui)")
    # no transition runs under reduced motion, so the colours are the scheme's at once
    page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
    if not page.evaluate("typeof axe !== 'undefined'"):
        page.evaluate(AXE.read_text())
    found = page.evaluate(
        """async ([tags, skip]) => {
          const rules = Object.fromEntries(skip.map((id) => [id, {enabled: false}]));
          const out = await axe.run(document, {runOnly: {type: "tag", values: tags}, rules});
          return out.violations.map((v) => [v.id, v.impact, v.nodes.map((n) => n.target.join(" ") + " :: " + n.failureSummary.slice(0, 160))]);
        }""",
        [AXE_TAGS, list(skip)],
    )
    return found


def open_console(chromium, running, user="alice", path="/"):
    context = new_context(chromium, running, user)
    page = context.new_page()
    page.add_init_script(WATCH)
    page.goto(f"https://{running.hosts}{path}")
    log_in(page)
    return context, page


def go(page, name):
    """Follow a link of the page list by keyboard-reachable means: on a narrow
    screen the list is behind the Pages button."""
    menu = page.get_by_role("button", name=re.compile(r"^Pages"))
    if menu.is_visible() and menu.get_attribute("aria-expanded") == "false":
        menu.click()
    page.get_by_role("navigation", name="Console pages").get_by_role(
        "link", name=name
    ).click()
    try:
        page.wait_for_selector(f"main#main h1:text-is('{name}')")
    except _driver_error() as error:
        # say what the page held when the heading stayed hidden
        held = page.evaluate(
            """() => [location.pathname, document.querySelectorAll("[role=alertdialog]").length,
              [...document.querySelectorAll("main#main h1")].map((h) => h.outerHTML + " " + JSON.stringify(h.getBoundingClientRect())),
              document.querySelector("main#main")?.className, document.activeElement?.tagName]"""
        )
        raise AssertionError(f"the heading {name} stayed hidden: {held}") from error


def no_violations(page):
    assert page.evaluate("window.__violations") == []


def test_overview_shows_a_paused_agent_in_red_with_the_command_that_releases_it(
    chromium, running
):
    record = seed(running)
    context, page = open_console(chromium, running)
    try:
        page.wait_for_selector("article h3:text('Worker is paused')")
        item = page.locator(
            "article", has=page.locator("h3", has_text="Worker is paused")
        )
        paused = item.locator(".badge", has_text="Paused")
        assert paused.get_attribute("class") == "badge b-fail"
        assert paused.evaluate("e => getComputedStyle(e).color") == FAIL_LIGHT
        # the same colour as the failing runaway_trips check beside it
        assert (
            item.locator(".badge", has_text="Fail").evaluate(
                "e => getComputedStyle(e).color"
            )
            == FAIL_LIGHT
        )
        assert "runaway_trips" in item.inner_text()
        command = item.locator("pre").first.inner_text()
        assert (
            command
            == f"ns-bos agents release {record['trip']} --resume --extend task_steps N"
        )
        assert "ns-bos agents release " + record["trip"] + " --end" in item.inner_text()
        assert "25 of 25 model requests" in item.inner_text()
        # the ledger, the session panel and the node in the header come from the kernel's reply
        _, body = api(page, "/api/overview")
        node = body["result"]["kernel"]["node"]
        top = page.locator("header.topbar").inner_text()
        assert f"{node[:4]} {node[4:8]}" in top and "loopback" in top
        assert "Alice" in top and "console-operator \u00b7 card" in top
        assert page.locator(".side-foot").inner_text().startswith("Read-only.")
        session = page.locator("section[aria-labelledby='sess-h']").inner_text()
        assert "alice" in session and "console-operator" in session
        assert "Card, TLS 1.3" in session and "after 5 min without activity" in session
        fingerprint = running.site.fingerprints["alice"]
        assert fingerprint[:8] in session and fingerprint[-8:] in session
        assert "Signed in" in session and "(8-hour limit)" in session
        assert "Session ends" not in session
        assert page.get_by_role("button", name="Refresh").count() == 1
        assert page.locator("#att-h ~ .panel-meta").inner_text() == "1 item"
        assert (
            page.locator(
                "nav[aria-label='Console pages'] a[aria-current='page']"
            ).inner_text()
            == "Overview"
        )
        assert "Approvals" in page.locator("nav").inner_text()
        assert (
            page.get_by_role(
                "link", name=re.compile(r"Approvals\s*,\s*1\s+waiting")
            ).count()
            == 1
        )
        no_violations(page)
    finally:
        context.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_overview_has_no_accessibility_violation_in_either_colour_scheme(
    chromium, running, scheme
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        page.wait_for_selector("article h3:text('Worker is paused')")
        page.emulate_media(color_scheme=scheme)
        want = FAIL_LIGHT if scheme == "light" else FAIL_DARK
        assert (
            page.locator(".badge", has_text="Paused").first.evaluate(
                "e => getComputedStyle(e).color"
            )
            == want
        )
        assert axe_problems(page, scheme) == []
        no_violations(page)
    finally:
        context.close()


CHECK_ROWS = "table[aria-label='Posture checks'] tr[data-key]:not(.group)"


def run_posture(page):
    page.get_by_role("button", name="Run posture").click()
    page.wait_for_selector("table[aria-label='Posture checks']", timeout=60000)


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_posture_lists_each_check_with_its_status_and_has_no_violation(
    chromium, running, scheme
):
    seed(running)
    # Without the kernel's own start record the checks that compare with it
    # read unverified, so the page shows all three statuses.
    running.site.kernel.data_plane.start_entry_hash = None
    context, page = open_console(chromium, running)
    try:
        go(page, "Posture")
        page.wait_for_selector("text=No posture report since the kernel started")
        run_posture(page)
        rows = page.locator(CHECK_ROWS)
        assert rows.count() >= 10
        _, body = api(page, "/api/posture")
        names = [c["name"] for c in body["result"]["checks"]]
        assert sorted(
            rows.evaluate_all("rs => rs.map(r => r.getAttribute('data-key'))")
        ) == sorted(names)

        def badge(name):
            return page.locator(f"tr[data-key='{name}'] .badge")

        # the paused agent's check fails, in the same red as the agent's own badge
        assert badge("runaway_trips").inner_text() == "Fail"
        assert badge("runaway_trips").get_attribute("class") == "badge b-fail"
        # every row shows the status the kernel gave it, in that status's colour
        words = {"pass": "Pass", "fail": "Fail", "unverified": "Unverified"}
        tones = {"pass": "b-pass", "fail": "b-fail", "unverified": "b-caution"}
        for check in body["result"]["checks"]:
            assert badge(check["name"]).inner_text() == words[check["status"]]
            assert (
                badge(check["name"]).get_attribute("class")
                == f"badge {tones[check['status']]}"
            )
        assert {c["status"] for c in body["result"]["checks"]} >= {
            "pass",
            "fail",
            "unverified",
        }
        assert "800-171" not in page.locator("main").inner_text()
        table = page.locator("table[aria-label='Posture checks']")
        assert table.locator("thead th").all_inner_texts() == [
            "Status", "Check", "Reason, as the kernel gives it", "Environment",
        ]  # fmt: skip
        # one heading for each area; the environment is in the heading text and in each row
        areas = table.locator("tr.group h3").all_inner_texts()
        assert areas[:2] == ["Keys", "Isolation and state"] and len(areas) == len(
            set(areas)
        )
        assert "environment (pid " in page.locator("p.meta").inner_text()
        for check in body["result"]["checks"]:
            cell = page.locator(f"tr[data-key='{check['name']}'] td.env")
            assert cell.inner_text() == (check["environment"] or "none")
        # notes are open at first for a failing check and for a check that never
        # passes, and for no other
        opened = page.locator("tr.expand").evaluate_all(
            "rs => rs.map(r => r.id.slice(2))"
        )
        want = sorted(
            c["name"]
            for c in body["result"]["checks"]
            if c["status"] == "fail" or c["name"] == "key_hardware_bound"
        )
        assert sorted(opened) == want and "runaway_trips" in opened
        never = page.locator("tr#x-key_hardware_bound")
        assert "Never passes on this build" in never.inner_text()
        fails = page.locator("tr#x-runaway_trips")
        assert fails.locator("h4").first.inner_text() == "Why it fails"
        assert (
            fails.get_by_role("link", name="Release command on Overview").count() == 1
        )
        assert axe_problems(page, scheme) == []
        no_violations(page)
    finally:
        context.close()


def test_posture_status_filter_works_from_the_keyboard_and_a_check_note_opens(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Posture")
        run_posture(page)
        before = page.locator(CHECK_ROWS).count()
        page.get_by_role("button", name="Fail", exact=False).filter(
            has_text="Fail"
        ).first.focus()
        page.keyboard.press("Space")
        after = page.locator(CHECK_ROWS)
        statuses = {t for t in after.locator(".badge").all_inner_texts()}
        assert statuses == {"Fail"} and after.count() < before
        assert "Not passing:" in page.locator(".sum-names").inner_text()
        page.keyboard.press("Space")
        assert page.locator(CHECK_ROWS).count() == before
        # a passing check's note opens from its chevron by keyboard, as a full-width panel
        button = page.get_by_role(
            "button", name="What a pass of audit_log does not show"
        )
        button.focus()
        assert button.get_attribute("aria-expanded") == "false"
        page.keyboard.press("Enter")
        page.wait_for_selector("button[aria-expanded='true'][aria-label*='audit_log']")
        note = page.locator("tr.expand#x-audit_log")
        assert "intact as far as the audit key shows" in note.inner_text()
        assert note.locator("td").get_attribute("colspan") == "4"
        assert note.locator("h4").first.inner_text() == "In this report"
        page.keyboard.press("Enter")
        assert button.get_attribute("aria-expanded") == "false"
        no_violations(page)
    finally:
        context.close()


def test_posture_run_is_offered_to_an_operator_and_not_to_a_viewer(chromium, running):
    context, page = open_console(chromium, running, "bob")
    try:
        go(page, "Posture")
        # the note is drawn with the panel, so the button count is read after it
        page.get_by_text("An operator can run posture.").wait_for()
        assert page.get_by_role("button", name="Run posture").count() == 0
        go(page, "Audit log")
        page.get_by_text("An operator can run a verification.").wait_for()
        assert page.get_by_role("button", name="Verify now").count() == 0
        no_violations(page)
    finally:
        context.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_audit_log_shows_entries_newest_first_and_verifies_from_the_page(
    chromium, running, scheme
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        table = page.locator("table[aria-label='Audit entries']")
        table.wait_for()
        _, body = api(page, "/api/audit?cursor=end&limit=50")
        newest = body["result"]["entries"][-1]
        first = table.locator("tbody tr[data-key^='e-']").first
        assert newest["action"] in first.inner_text()
        assert (
            "Not verified since the kernel started" in page.locator("main").inner_text()
        )
        page.get_by_role("button", name="Verify now").click()
        page.wait_for_selector(".badge:text-is('Verified')")
        state = api(page, "/api/audit/state")[1]["result"]
        assert state["result"] == "ok" and state["by"] == "job"
        assert f"{state['entries']:,}" in page.locator("main").inner_text()
        assert page.locator("tr", has_text="Verified to here").count() <= 1
        assert (
            "Per-entry MAC checks. Chain verification is the panel above."
            in page.locator("main").inner_text()
        )
        assert axe_problems(page, scheme) == []
        no_violations(page)
    finally:
        context.close()


def test_audit_log_row_opens_its_entry_by_keyboard_and_escape_returns_to_the_row(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        action = page.get_by_role("combobox", name="Action")
        action.fill("runaway_tripped")
        page.keyboard.press("Tab")  # leaves the list and keeps the typed word
        page.get_by_role("button", name="Apply", exact=True).click()
        row = page.locator("table[aria-label='Audit entries'] tbody tr[data-key^='e-']")
        row.first.wait_for()
        assert row.count() == 1
        assert page.url.endswith("?action=runaway_tripped")
        page.get_by_role("button", name="Clear").click()
        page.wait_for_function("!location.search")
        assert action.input_value() == ""
        action.fill("runaway")
        page.get_by_role("option", name="runaway_tripped").click()
        assert action.input_value() == "runaway_tripped"
        page.get_by_role("button", name="Apply", exact=True).click()
        page.wait_for_function("location.search.includes('runaway_tripped')")
        row.first.wait_for()
        row.first.focus()
        page.keyboard.press("Enter")
        heading = page.locator("aside h2")
        heading.wait_for()
        assert heading.inner_text() == "runaway_tripped"
        assert page.evaluate("document.activeElement.tagName") == "H2"
        aside = page.locator("aside").inner_text()
        assert "Worker" in aside and "UTC" in aside and "your local time" in aside
        assert page.locator("aside .hashfull").count() == 2
        assert axe_problems(page, "light") == []
        page.keyboard.press("Escape")
        page.wait_for_selector("aside", state="detached")
        assert page.evaluate(
            "document.activeElement.getAttribute('data-key')"
        ) == row.first.get_attribute("data-key")
        no_violations(page)
    finally:
        context.close()


def test_a_link_to_an_entry_selects_the_row_with_that_hash(chromium, running):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        _, body = api(page, "/api/audit?cursor=end&limit=50&action=runaway_tripped")
        entry = body["result"]["entries"][0]
        page.goto(
            f"https://{running.hosts}/audit?action=runaway_tripped&entry={entry['hash']}"
        )
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.locator("aside h2").wait_for()
        assert page.locator("aside h2").inner_text() == "runaway_tripped"
        no_violations(page)
    finally:
        context.close()


def test_the_page_list_names_all_nine_pages_and_each_one_loads(chromium, running):
    context, page = open_console(chromium, running)
    try:
        nav = page.get_by_role("navigation", name="Console pages")
        names = nav.get_by_role("link").all_inner_texts()
        assert [n.split("\n")[0] for n in names] == [
            "Overview", "Agents", "Approvals", "Audit log", "Posture",
            "AI-BOM and exports", "People and keys", "Models and budgets", "Settings",
        ]  # fmt: skip
        for name in ("AI-BOM and exports", "Models and budgets", "Settings"):
            go(page, name)
            page.wait_for_selector("main section.panel")
            assert "not built" not in page.locator("main").inner_text()
        for scheme in ("light", "dark"):
            assert axe_problems(page, scheme) == []
        no_violations(page)
    finally:
        context.close()


def test_the_operator_menu_sets_the_theme_and_signs_out(chromium, running):
    context, page = open_console(chromium, running)
    try:
        page.get_by_role("button", name=re.compile(r"Alice\s+console-operator")).click()
        page.get_by_role("menuitem", name="Dark").click()
        assert (
            page.evaluate("document.documentElement.getAttribute('data-theme')")
            == "dark"
        )
        assert page.evaluate("localStorage.getItem('nsbos.theme')") == "dark"
        page.reload()
        assert (
            page.evaluate("document.documentElement.getAttribute('data-theme')")
            == "dark"
        )
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.wait_for_selector("header.topbar")
        page.get_by_role("button", name="Alice", exact=False).click()
        page.get_by_role("menuitem", name="Sign out").click()
        page.wait_for_selector("h1:text-is('Signed out')")
        assert "Remove your card" in page.locator("main").inner_text()
        assert context.cookies() == []
        assert axe_problems(page, "dark") == []
    finally:
        context.close()


def test_the_consent_screen_has_no_accessibility_violation(chromium, running):
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        page.wait_for_selector("#accept")
        assert page.locator("h1").inner_text() == "NS-BOS console"
        assert "Authorized use only." in page.locator("#banner").inner_text()
        for scheme in ("light", "dark"):
            assert axe_problems(page, scheme) == []
        no_violations(page)
    finally:
        context.close()


def test_a_test_login_shows_the_band_between_the_marking_and_the_header(
    chromium, site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site, "bob")
    running = RunningConsole(site, tmp_path).start()
    try:
        context = new_context(chromium, running, None)
        try:
            page, _ = open_page(context, running)
            page.wait_for_selector("#accept")
            pin = page.locator("input")
            assert pin.get_attribute("type") == "password"
            assert pin.get_attribute("autocomplete") == "off"
            page.fill("input", PIN)
            page.click("#accept")
            page.wait_for_selector("header.topbar")
            order = page.evaluate(
                "[...document.querySelectorAll('.frame > *')].map(e => e.id || e.className || e.tagName)"
            )
            assert (
                order.index("marking")
                < order.index("test-band-slot")
                < order.index("topbar")
            )
            band = page.locator("#test-band")
            page.wait_for_function(
                "document.getElementById('test-band')?.innerText.includes('Test login')"
            )
            assert "Test login: PIN only, a single factor." in band.inner_text()
            assert "Read-only session as bob until" in band.inner_text()
            assert page.locator(".chip", has_text="Read-only, PIN only").count() == 1
            assert page.locator("button", has_text="Run posture").count() == 0
            for scheme in ("light", "dark"):
                assert axe_problems(page, scheme) == []
            no_violations(page)
        finally:
            context.close()
    finally:
        running.kill()


# -- links stay inside the page; one session for one cookie ---------------------------------


def test_an_internal_link_moves_inside_the_page_and_keeps_the_session(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        link = page.get_by_role(
            "link", name=re.compile(r"^entry [0-9a-f]{4} [0-9a-f]{4}$")
        ).first
        link.wait_for()
        page.evaluate("window.__same_document = true")
        link.click()
        page.wait_for_selector("main#main h1:text-is('Audit log')")
        assert page.evaluate("window.__same_document") is True
        assert page.locator("header.topbar").count() == 1
        assert "/audit?action=runaway_tripped" in page.url
        assert api(page, "/api/overview")[0] == 200
        assert not [c for c in running.site.entries("console_session_closed")]
        no_violations(page)
    finally:
        context.close()


def test_a_modified_click_on_an_internal_link_keeps_the_browsers_own_behaviour(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        link = page.get_by_role(
            "link", name=re.compile(r"^entry [0-9a-f]{4} [0-9a-f]{4}$")
        ).first
        link.wait_for()
        with context.expect_page() as opened:
            link.click(modifiers=["Control"])
        assert "/audit?action=runaway_tripped" in opened.value.url
        assert page.locator("main#main h1:text-is('Overview')").count() == 1
    finally:
        context.close()


def test_a_reload_under_one_session_for_each_operator_asks_for_consent_and_opens_the_next(
    chromium, running
):
    running.site.change(session={"max_per_operator": 1, "max_total": 8})
    context, page = open_console(chromium, running)
    try:
        page.reload()
        page.wait_for_selector("#accept")
        assert page.locator("header.topbar").count() == 0
        page.click("#accept")
        page.wait_for_selector("header.topbar")
        assert api(page, "/api/overview")[0] == 200
        closed = running.site.entries("console_session_closed")
        assert [e["details"]["reason"] for e in closed] == ["superseded"]
        assert len(running.site.entries("console_session_opened")) == 2
        no_violations(page)
    finally:
        context.close()


def stale_tab(chromium, running):
    """Two tabs of one browser share the cookie: the second tab's sign-in ends
    the first tab's session. Returns the context and both pages."""
    context, first = open_console(chromium, running)
    second = context.new_page()
    second.add_init_script(WATCH)
    second.goto(f"https://{running.hosts}/")
    second.wait_for_selector("#accept")
    second.click("#accept")
    second.wait_for_selector("header.topbar")
    return context, first, second


def test_signing_out_in_a_tab_that_a_newer_session_replaced_says_so_and_does_not_say_signed_out(
    chromium, running
):
    running.site.change(session={"max_per_operator": 1, "max_total": 8})
    context, first, second = stale_tab(chromium, running)
    try:
        first.get_by_role("button", name="Alice", exact=False).click()
        first.get_by_role("menuitem", name="Sign out").click()
        note = first.locator("#signout-note")
        note.wait_for()
        assert "Another tab in this browser holds a newer session" in note.inner_text()
        assert first.locator("h1:text-is('Signed out')").count() == 0
        assert first.locator("header.topbar").count() == 1
        # the newer tab still has its session and can sign out
        assert api(second, "/api/overview")[0] == 200
        second.get_by_role("button", name="Alice", exact=False).click()
        second.get_by_role("menuitem", name="Sign out").click()
        second.wait_for_selector("h1:text-is('Signed out')")
    finally:
        context.close()


def test_a_sign_out_that_does_not_reach_the_console_says_the_session_may_be_open(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        page.route("**/api/logout", lambda route: route.abort())
        page.get_by_role("button", name="Alice", exact=False).click()
        page.get_by_role("menuitem", name="Sign out").click()
        note = page.locator("#signout-note")
        note.wait_for()
        assert "Sign out failed (unreachable)" in note.inner_text()
        assert "may still be open" in note.inner_text()
        assert page.locator("h1:text-is('Signed out')").count() == 0
        assert len(running.site.entries("console_session_closed")) == 0
    finally:
        context.close()


# -- commands built from kernel strings ----------------------------------------------------

TRIP = {
    "agent": "Worker", "reason": "steps", "since": "2026-12-01T10:00:00Z",
    "limit": "task_steps", "count": 25, "value": 25, "task": "t1",
}  # fmt: skip
GOOD_TRIP = "0123456789abcdef"
GOOD_REQUEST = "r0123456789abcde"


def approvals(trips, requests):
    return json.dumps(
        {
            "ok": True,
            "result": {"trips": trips, "requests": requests},
            "test_mode": False,
        }
    )


def test_a_command_is_shown_only_for_a_record_that_matches_the_kernels_patterns(
    chromium, running
):
    trips = [
        {**TRIP, "agent": "alpha-agent", "trip": GOOD_TRIP},
        {**TRIP, "agent": "bravo-agent", "trip": "0123456789abcdef;touch /x\nrm -rf ~"},
        {**TRIP, "agent": "charlie-agent", "trip": "ABCDEF0123456789"},
        {**TRIP, "agent": "delta-agent", "trip": GOOD_TRIP, "limit": "task_steps; id\nx"},
        {**TRIP, "agent": "echo-agent", "trip": GOOD_TRIP, "unread": {"limit": "malformed"}},
        {**TRIP, "agent": "foxtrot-agent", "trip": GOOD_TRIP, "reason": "repeat", "limit": "repeat_calls"},
    ]  # fmt: skip
    requests = [
        {"id": GOOD_REQUEST, "agent": "golf-agent", "list": "tools", "target": "t",
         "requested_at": "2026-12-01T10:00:00Z"},
        {"id": "r1;touch /y\nx", "agent": "hotel-agent", "list": "tools", "target": "t",
         "requested_at": "2026-12-01T10:00:00Z"},
        {"id": "r0123456789abcdef", "agent": "india-agent", "list": "tools", "target": "t",
         "requested_at": "2026-12-01T10:00:00Z"},
    ]  # fmt: skip
    context = new_context(chromium, running, "alice")
    try:
        page = context.new_page()
        page.add_init_script(WATCH)
        page.route(
            "**/api/approvals",
            lambda route: route.fulfill(
                status=200, content_type="application/json",
                body=approvals(trips, requests),
            ),
        )  # fmt: skip
        page.goto(f"https://{running.hosts}/")
        log_in(page)

        def item(agent):
            return page.locator("article", has=page.locator("h3", has_text=agent))

        page.wait_for_selector("article h3:text('alpha-agent is paused')")
        commands = page.locator("article pre").all_inner_texts()
        page.get_by_role("button", name=re.compile("Decide at the CLI")).first.click()
        commands = page.locator("article pre").all_inner_texts()
        assert not [c for c in commands if ";" in c or "\n" in c.strip()]
        assert not [c for c in commands if "`" in c]
        # the well-formed trip and request each give their commands and copy buttons
        assert (
            f"ns-bos agents release {GOOD_TRIP} --resume --extend task_steps N"
            in item("alpha-agent").inner_text()
        )
        assert (
            item("alpha-agent")
            .get_by_role("button", name=re.compile("Copy the (resume|end) command"))
            .count()
            == 2
        )
        assert (
            f"ns-bos agents release {GOOD_TRIP} --resume\n"
            in item("foxtrot-agent").locator("pre").first.inner_text() + "\n"
        )
        assert "--extend" not in item("foxtrot-agent").inner_text()
        assert (
            f"ns-bos agents approve {GOOD_REQUEST}" in item("golf-agent").inner_text()
        )
        # each malformed record shows the pointer and no command, no copy button
        for agent, what in (
            ("bravo-agent", "trips"),
            ("charlie-agent", "trips"),
            ("delta-agent", "trips"),
            ("echo-agent", "trips"),
            ("hotel-agent", "requests"),
            ("india-agent", "requests"),
        ):
            text = item(agent).inner_text()
            assert (
                f"Malformed record; inspect it with `ns-bos agents {what}`" in text
            ), agent
            assert item(agent).locator("pre").count() == 0, agent
            assert (
                item(agent).get_by_role("button", name=re.compile("Copy")).count() == 0
            ), agent
        assert len(commands) == 2 + 2 + 2
        no_violations(page)
    finally:
        context.close()


# -- a refused read does not leave a pass looking current -----------------------------------


def test_a_pass_draws_neutral_when_the_last_read_of_the_report_was_refused(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        go(page, "Posture")
        run_posture(page)
        row = page.locator("tr[data-key='audit_log'] .badge")
        assert row.get_attribute("class") == "badge b-pass"
        page.route(
            "**/api/posture",
            lambda route: route.fulfill(
                status=403, content_type="application/json",
                body=json.dumps({"ok": False, "error": "refused", "reason": "held"}),
            ),
        )  # fmt: skip
        page.get_by_role("button", name="Run posture").click()
        page.wait_for_selector(".strip:text('The last read was refused')")
        assert row.get_attribute("class") == "badge b-neutral"
        assert row.inner_text().startswith("Pass at ")
        no_violations(page)
    finally:
        context.close()


def test_the_overview_ledger_draws_its_passes_neutral_when_a_refresh_is_refused(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:

        def running_kernel(route):
            # the fixture's kernel reports that it is not running: say that it is
            def running(reply):
                body = reply.json()
                body["result"]["kernel"]["running"] = True
                return {"json": body}

            relay(route, running)

        page.route("**/api/overview", running_kernel)
        page.get_by_role("button", name="Run posture").click()
        page.wait_for_selector("dl.ledger .badge:text-matches('^[0-9]+ fail$')")
        go(page, "Audit log")
        page.get_by_role("button", name="Verify now").click()
        page.wait_for_selector(".badge:text-is('Verified')")
        go(page, "Overview")
        page.get_by_role("button", name="Refresh").click()
        page.wait_for_selector("dl.ledger .badge.b-pass:text-is('Running')")
        # the verified chain shows once the overview is read after the job ended
        page.wait_for_selector(".panel-meta:text('from overview')")
        page.get_by_role("button", name="Refresh").click()
        page.wait_for_selector("dl.ledger dd:has-text('entries at') .badge.b-pass")
        assert page.locator("dl.ledger .badge.b-pass").count() >= 1
        for path in ("**/api/overview", "**/api/posture"):
            page.route(
                path,
                lambda route: route.fulfill(
                    status=429, content_type="application/json",
                    body=json.dumps({"ok": False, "error": "refused", "reason": "rate"}),
                ),
            )  # fmt: skip
        page.get_by_role("button", name="Refresh").click()
        page.wait_for_selector(".strip:text('The last read was refused')")
        assert page.locator("dl.ledger .badge.b-pass").count() == 0
        neutral = page.locator("dl.ledger .badge.b-neutral").all_inner_texts()
        assert any(re.fullmatch(r"Running at \d\d:\d\d", t) for t in neutral), neutral
        assert any(re.fullmatch(r"Verified at \d\d:\d\d", t) for t in neutral), neutral
        # the run has failing checks, so it is not dated as a pass
        assert any(re.fullmatch(r"Run at \d\d:\d\d, not current", t) for t in neutral)
        assert not [t for t in neutral if t.startswith("Pass at")]
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def posture_report(checks, when):
    counts = {
        s: sum(c["status"] == s for c in checks)
        for s in ("pass", "fail", "unverified", "not applicable")
    }
    return json.dumps(
        {
            "ok": True,
            "result": {
                "generated_at": when, "environment": "pid 1", "ok": counts["fail"] == 0,
                "passed": counts["pass"], "failed": counts["fail"],
                "unverified": counts["unverified"], "not_applicable": counts["not applicable"],
                "checks": checks, "age_seconds": 1, "stale": False,
            },
            "test_mode": False,
        }
    )  # fmt: skip


def serve_body(body):
    return lambda route: route.fulfill(
        status=200, content_type="application/json", body=body
    )


def test_a_stale_posture_is_dated_as_a_pass_only_when_every_check_passed(
    chromium, running
):
    from datetime import datetime, timezone

    when = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    green = [
        {"name": "air_gap", "status": "pass", "reason": "on", "environment": None},
        {"name": "keystore", "status": "pass", "reason": "ok", "environment": None},
    ]
    mixed = green + [
        {"name": "console", "status": "fail", "reason": "no", "environment": None}
    ]
    context, page = open_console(chromium, running)
    try:
        for checks, want in (
            (green, r"Pass at \d\d:\d\d"),
            (mixed, r"Run at \d\d:\d\d, not current"),
        ):
            page.route(
                "**/api/posture",
                serve_body(posture_report(checks, when)),
            )  # fmt: skip
            page.get_by_role("button", name="Refresh").click()
            page.wait_for_selector("dl.ledger dt:text-is('Posture')")
            page.route(
                "**/api/posture",
                lambda route: route.fulfill(
                    status=429, content_type="application/json",
                    body=json.dumps({"ok": False, "error": "refused", "reason": "rate"}),
                ),
            )  # fmt: skip
            page.get_by_role("button", name="Refresh").click()
            page.wait_for_selector(".badge.b-neutral:text-matches('^(Pass at|Run at)')")
            texts = page.locator("dl.ledger .badge.b-neutral").all_inner_texts()
            assert any(re.fullmatch(want, t) for t in texts), (want, texts)
            page.unroute("**/api/posture")
        no_violations(page)
    finally:
        context.close()


def test_a_refused_posture_run_on_the_overview_is_shown(chromium, running):
    context, page = open_console(chromium, running)
    try:
        page.route(
            "**/api/posture/run",
            lambda route: route.fulfill(
                status=429, content_type="application/json",
                body=json.dumps({"ok": False, "error": "refused", "reason": "rate"}),
            ),
        )  # fmt: skip
        page.get_by_role("button", name="Run posture").click()
        page.wait_for_selector("text=Posture can run once a minute")
    finally:
        context.close()


def test_the_link_to_the_entry_of_a_verification_job_keeps_its_since_filter(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.get_by_role("button", name="Verify now").click()
        page.wait_for_selector(".badge:text-is('Verified')")
        page.get_by_role(
            "link", name=re.compile(r"job [0-9a-f]{4} [0-9a-f]{4}")
        ).click()
        page.wait_for_selector("main#main h1:text-is('Audit log')")
        assert "action=console_audit_verified" in page.url and "since=" in page.url
        assert page.locator("header.topbar").count() == 1
    finally:
        context.close()


# -- the page layout: grouped items, the entry drawer and the 320 px reflow --------------------


def test_failing_checks_are_one_posture_item_that_names_them_and_links_to_posture(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        page.get_by_role("button", name="Run posture").click()
        item = page.locator("article", has=page.locator("h3", has_text="Posture:"))
        item.wait_for()
        assert (
            page.locator("article h3", has_text=re.compile(r"^Check \w+ fails")).count()
            == 0
        )
        _, body = api(page, "/api/posture")
        checks = body["result"]["checks"]
        failing = [c["name"] for c in checks if c["status"] == "fail"]
        unverified = [c["name"] for c in checks if c["status"] == "unverified"]
        text = item.inner_text()
        for name in [n for n in failing if n != "runaway_trips"] + unverified:
            assert name in text, name
        assert "Run " in text and " UTC" in text
        # the trip's own check is named in the trip item, not repeated here
        assert "runaway_trips" not in text
        assert page.locator("#att-h ~ .panel-meta").inner_text() == "2 items"
        item.get_by_role("link", name="Open posture").click()
        page.wait_for_selector("main#main h1:text-is('Posture')")
        assert page.locator("header.topbar").count() == 1
        no_violations(page)
    finally:
        context.close()


def test_the_trip_item_gives_task_trip_and_an_entry_link_by_short_hash(
    chromium, running
):
    record = seed(running)
    context, page = open_console(chromium, running)
    try:
        item = page.locator("article", has=page.locator("h3", has_text="is paused"))
        item.wait_for()
        text = item.inner_text()
        assert record["trip"] in text and "Trip " in text and "Ceiling" in text
        link = item.get_by_role(
            "link", name=re.compile(r"^entry [0-9a-f]{4} [0-9a-f]{4}$")
        ).first
        link.wait_for()
        link.click()
        page.locator("aside h2").wait_for()
        assert page.locator("aside h2").inner_text() == "runaway_tripped"
        no_violations(page)
    finally:
        context.close()


def test_the_entry_drawer_has_copy_buttons_for_the_hashes_and_the_entry(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        # the page's policy refuses a clipboard read, so the writes are recorded
        page.evaluate(
            "Clipboard.prototype.writeText = function (t) { window.__copied = t; return Promise.resolve(); }"
        )
        _, body = api(page, "/api/audit?cursor=end&limit=50&action=runaway_tripped")
        entry = body["result"]["entries"][0]
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        page.locator(
            "tbody tr[data-key^='e-']", has_text="runaway_tripped"
        ).first.click()
        drawer = page.locator("aside")
        drawer.wait_for()
        text = drawer.inner_text()
        assert "bytes" in text and "not a chain verification" in text
        assert "Show only runaway_tripped" in re.sub(r"\s+", " ", text)
        assert drawer.get_by_role("link", name="Show only runaway_tripped").count() == 1
        for name, want in (
            ("Copy full entry hash", entry["hash"]),
            ("Copy full previous hash", entry["prev_hash"]),
        ):
            drawer.get_by_role("button", name=name).click()
            assert page.evaluate("window.__copied") == want
        copy = drawer.get_by_role("button", name="Copy entry as read (no MAC)")
        assert "Copy entry as stored" not in drawer.inner_text()
        assert "not the line as stored" in drawer.inner_text()
        copy.click()
        stored = json.loads(page.evaluate("window.__copied"))
        assert stored["hash"] == entry["hash"] and stored["action"] == "runaway_tripped"
        assert "mac" not in stored
        no_violations(page)
    finally:
        context.close()


def reflows(page):
    return page.evaluate(
        "[document.documentElement.scrollWidth, document.documentElement.clientWidth]"
    )


def test_no_page_scrolls_sideways_at_320_px(chromium, running):
    seed(running)
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        page.set_viewport_size({"width": 320, "height": 700})
        page.wait_for_selector("#accept")
        wide, client = reflows(page)
        assert wide <= client, ("consent", wide, client)
        page.click("#accept")
        page.wait_for_selector("header.topbar")
        page.get_by_role("button", name="Run posture").click()
        page.wait_for_selector("dl.ledger .badge:text-matches('^[0-9]+ fail$')")
        wide, client = reflows(page)
        assert wide <= client, ("overview", wide, client)
        go(page, "Posture")
        page.wait_for_selector("table[aria-label='Posture checks']")
        wide, client = reflows(page)
        assert wide <= client, ("posture", wide, client)
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        wide, client = reflows(page)
        assert wide <= client, ("audit", wide, client)
        page.locator(
            "tbody tr[data-key^='e-']", has_text="runaway_tripped"
        ).first.click()
        page.locator("aside").wait_for()
        wide, client = reflows(page)
        assert wide <= client, ("audit with an entry open", wide, client)
        assert axe_problems(page, "light") == []
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


# -- the audit page: forward reading, filters, links built from kernel text ------------------------------


def served(page, pattern, make):
    """Answer each request for `pattern` with what `make(reply_json)` returns."""

    def handle(route):
        relay(route, lambda reply: {"json": make(reply.json())})

    page.route(pattern, handle)


def bulk(running, count):
    for n in range(count):
        running.site.kernel._changes_audit("bulk_entry", "tester", f"r{n}", {"n": n})


def test_since_reads_forward_from_the_start_with_the_kernels_cursor(chromium, running):
    bulk(running, 130)
    context, page = open_console(chromium, running)
    try:
        asked = []
        page.on(
            "request", lambda r: asked.append(r.url) if "/api/audit?" in r.url else None
        )
        page.goto(
            f"https://{running.hosts}/audit?since=2000-01-01T00%3A00%3A00%2B00%3A00"
        )
        page.wait_for_selector("#accept")
        page.click("#accept")
        table = page.locator("table[aria-label='Audit entries']")
        table.wait_for()
        rows = table.locator("tbody tr[data-key^='e-']")
        assert rows.count() == 50
        foot = page.locator(".table-foot")
        assert "read forward from the start of the log" in foot.inner_text()
        assert re.search(r"Next cursor at offset [0-9,]+", foot.inner_text())
        assert (
            "from Since, 50 drawn here" in page.locator(".panel-meta").last.inner_text()
        )
        # the newest entry of the first chunk is on top, and the next press adds newer ones above it
        first_time = rows.first.inner_text()
        page.get_by_role("button", name="Load newer entries").click()
        page.wait_for_function(
            "() => document.querySelectorAll(\"tbody tr[data-key^='e-']\").length === 100"
        )
        assert rows.first.inner_text() != first_time
        page.get_by_role("button", name="Load newer entries").click()
        page.wait_for_function(
            "() => document.querySelectorAll(\"tbody tr[data-key^='e-']\").length >= 130"
        )
        # past the 200-entry reach the page stops and says so; the log here ends before it
        assert "to the end of the log" in page.locator(".table-foot").inner_text()
        # the requests: the first has no cursor, later ones carry the offset the kernel gave
        mine = [u for u in asked if "since=" in u]
        assert "cursor=" not in mine[0] and "cursor=end" not in " ".join(mine)
        assert all("since=2000-01-01T00%3A00%3A00%2B00%3A00" in u for u in mine)
        assert not [u for u in mine if "Z" in u.split("since=")[1].split("&")[0]]
        assert any(re.search(r"cursor=[0-9]+", u) for u in mine[1:])
        assert axe_problems(page, "light") == []
        no_violations(page)
    finally:
        context.close()


def test_the_newest_entries_read_states_its_8_mib_bound_in_the_foot_and_the_empty_state(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:

        def partial(body):
            body["result"]["scanned"] = 8 * 1024 * 1024
            body["result"]["size"] = 40 * 1024 * 1024
            return body

        served(page, "**/api/audit?*cursor=end*", partial)
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        foot = page.locator(".table-foot").inner_text()
        assert "last 8 MiB of the log" in foot and "no cursor" in foot
        assert "The whole log was read" not in foot
        page.get_by_role("combobox", name="Action").fill("no_such_action")
        page.keyboard.press("Tab")
        page.get_by_role("button", name="Apply", exact=True).click()
        page.wait_for_selector(
            ".state p:text('No entry matches in the last 8 MiB of the log')"
        )
        assert "Set Since" in page.locator(".state").inner_text()
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_the_whole_log_read_is_said_when_it_fits_the_window(chromium, running):
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        assert "The whole log was read" in page.locator(".table-foot").inner_text()
    finally:
        context.close()


def test_a_start_or_end_time_is_one_form_that_the_field_and_the_error_agree_on(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        since = page.get_by_label("Since (UTC)")
        until = page.get_by_label("Until (UTC)")
        assert since.get_attribute("placeholder") == "YYYY-MM-DD hh:mm:ss"
        assert until.get_attribute("placeholder") == "YYYY-MM-DD hh:mm:ss"
        for field, bad in (
            (since, "0099-01-01 00:00:00"),
            (until, "tomorrow"),
            (since, "0999-12-31"),
        ):
            field.fill(bad)
            page.get_by_role("button", name="Apply", exact=True).click()
            error = page.get_by_role("alert").filter(has_text="is not a time")
            error.wait_for()
            assert "YYYY-MM-DD hh:mm:ss" in error.inner_text()
            assert "since=" not in page.url and "until=" not in page.url
            field.fill("")
        since.fill("2000-01-01 00:00:00")
        page.get_by_role("button", name="Apply", exact=True).click()
        page.wait_for_function("() => location.search.includes('since=')")
        assert "since=2000-01-01T00%3A00%3A00%2B00%3A00" in page.url
        assert page.get_by_label("Since (UTC)").input_value() == "2000-01-01 00:00:00"
        no_violations(page)
    finally:
        context.close()


def test_a_mouse_click_on_a_row_moves_focus_to_the_drawer_heading(chromium, running):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        page.locator(
            "tbody tr[data-key^='e-']", has_text="runaway_tripped"
        ).first.click()
        page.locator("aside h2").wait_for()
        page.wait_for_function("() => document.activeElement.tagName === 'H2'")
        # a second row opened by the mouse moves it again
        page.locator(
            "tbody tr[data-key^='e-']", has_text="task_state_changed"
        ).first.click()
        page.wait_for_function(
            "() => document.activeElement.tagName === 'H2' && document.activeElement.textContent === 'task_state_changed'"
        )
        no_violations(page)
    finally:
        context.close()


def test_closing_a_drawer_opened_from_an_entry_link_does_not_say_the_entry_is_missing(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        _, body = api(page, "/api/audit?cursor=end&limit=50&action=runaway_tripped")
        assert "result" in body, body
        entry = body["result"]["entries"][0]
        page.goto(
            f"https://{running.hosts}/audit?action=runaway_tripped&entry={entry['hash']}"
        )
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.locator("aside h2").wait_for()
        page.get_by_role("button", name="Close entry").click()
        page.wait_for_selector("aside", state="detached")
        assert "entry=" not in page.url and "action=runaway_tripped" in page.url
        assert "Entry not found" not in page.locator("main").inner_text()
        # an entry that is not there is still said to be missing
        page.goto(
            f"https://{running.hosts}/audit?action=runaway_tripped&entry={'0' * 64}"
        )
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.wait_for_selector("text=Entry not found in that window.")
        no_violations(page)
    finally:
        context.close()


def entries_reply(entries):
    return json.dumps(
        {
            "ok": True,
            "result": {
                "entries": entries,
                "next_cursor": None,
                "scanned": 10,
                "size": 10,
            },
            "test_mode": False,
        }
    )


def an_entry(n, **over):
    base = {
        "offset": 100 * n, "timestamp": "2026-12-01T10:00:00+00:00", "action": "good_action",
        "actor": "someone", "resource": "thing", "details": {}, "hash": f"{n:064x}",
        "prev_hash": f"{n + 1:064x}", "keyed": True, "verified": True,
        "keyless_unlisted": False,
    }  # fmt: skip
    return {**base, **over}


def test_the_action_list_offers_only_words_the_kernel_takes_and_shows_them_as_text(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        entries = [
            an_entry(1, action="good_action"),
            an_entry(2, action="bad action"),
            an_entry(3, action="<img src=x onerror=alert(1)>"),
            an_entry(4, action="x" * 129),
            an_entry(5, action="a\u202eb"),
            an_entry(6, action="other.action:v2/a@b-c"),
        ]
        page.route(
            "**/api/audit?*cursor=end*",
            lambda route: route.fulfill(
                status=200, content_type="application/json", body=entries_reply(entries)
            ),
        )
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        page.get_by_role("button", name="Show actions").click()
        options = page.get_by_role("option").all_inner_texts()
        assert options == ["good_action", "other.action:v2/a@b-c"]
        page.keyboard.press("Escape")
        # an entry with an action the kernel would refuse has no "Show only" link
        page.locator("tbody tr[data-key^='e-']", has_text="bad action").first.click()
        page.locator("aside h2").wait_for()
        assert (
            page.locator("aside")
            .get_by_role("link", name=re.compile("Show only"))
            .count()
            == 0
        )
        # a word the kernel would refuse is refused before it is sent
        page.get_by_role("combobox", name="Action").fill("bad action")
        page.keyboard.press("Tab")
        page.get_by_role("button", name="Apply", exact=True).click()
        assert (
            "is not a word the kernel takes" in page.get_by_role("alert").inner_text()
        )
        no_violations(page)
    finally:
        context.close()


def test_run_by_names_an_operator_only_from_an_entry_whose_mac_checks(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        job = "ab" * 8
        when = "2026-12-01T10:00:00Z"
        state = {
            "ok": True, "test_mode": False,
            "result": {
                "result": "ok", "time": when, "entries": 5, "first_hash": "1" * 64,
                "last_hash": "2" * 64, "by": "job", "job": job,
            },
        }  # fmt: skip

        def record(verified, keyed=True):
            return entries_reply(
                [
                    an_entry(
                        1,
                        action="console_audit_verified",
                        actor="mallory",
                        details={"job": job},
                        verified=verified,
                        keyed=keyed,
                    )
                ]
            )

        page.route(
            "**/api/audit/state",
            lambda route: route.fulfill(
                status=200, content_type="application/json", body=json.dumps(state)
            ),
        )
        for verified, keyed, shown in (
            (False, True, False),
            (True, False, False),
            (True, True, True),
        ):
            page.route(
                re.compile(r".*/api/audit\?.*console_audit_verified.*"),
                serve_body(record(verified, keyed)),
            )
            go(page, "Overview")
            go(page, "Audit log")
            page.wait_for_selector("dt:text-is('Run by')")
            cell = (
                page.locator("div", has=page.locator("dt:text-is('Run by')"))
                .locator("dd")
                .last
            )
            cell.filter(has_text="job abab abab").wait_for()
            assert ("mallory" in cell.inner_text()) is shown, (verified, keyed)
            assert "job abab abab" in cell.inner_text()
            page.unroute(re.compile(r".*/api/audit\?.*console_audit_verified.*"))
        no_violations(page)
    finally:
        context.close()


def test_an_address_is_built_only_from_kernel_values_of_the_right_shape(
    chromium, running
):
    good, other = "a1" * 32, "b2" * 32
    trip = {**TRIP, "agent": "worker", "trip": GOOD_TRIP, "task": "task-1"}

    def hrefs(page):
        return page.locator("article a").evaluate_all(
            "as => as.map(a => a.getAttribute('href'))"
        )

    def audit_for(action, entries):
        return lambda route: route.fulfill(
            status=200, content_type="application/json", body=entries_reply(entries)
        )

    cases = [
        # a digest that is not 64 lowercase hex digits makes no entry link, whatever it holds
        ("not_a_digest&entry=1", None),
        ("A1" * 32, None),
        (good + "&x=1", None),
        (good, good),
    ]
    context, page = open_console(chromium, running)
    asked = []
    page.on(
        "request", lambda r: asked.append(r.url) if "/api/audit?" in r.url else None
    )
    try:
        page.route(
            "**/api/approvals",
            lambda route: route.fulfill(
                status=200, content_type="application/json", body=approvals([trip], [])
            ),
        )
        for value, want in cases:
            page.route(
                re.compile(r".*/api/audit\?.*runaway_tripped.*"),
                audit_for(
                    "runaway_tripped",
                    [
                        an_entry(
                            1,
                            action="runaway_tripped",
                            hash=value,
                            details={"trip": GOOD_TRIP},
                        )
                    ],
                ),
            )
            page.route(
                re.compile(r".*/api/audit\?.*task_state_changed.*"),
                audit_for(
                    "task_state_changed",
                    [
                        an_entry(
                            2,
                            action="task_state_changed",
                            resource="task-1",
                            hash=other if want else value,
                        )
                    ],
                ),
            )
            asked.clear()
            page.reload()
            page.click("#accept")
            page.wait_for_selector("article h3:text('worker is paused')")
            for _ in range(200):
                if any("since=" in u for u in asked):
                    break
                page.wait_for_timeout(50)
            page.wait_for_load_state("networkidle")
            if want:
                page.wait_for_selector(f"a[href$='entry={want}']")
            links = hrefs(page)
            entry_links = [h for h in links if "entry=" in h]
            if want:
                assert any(h.endswith(f"entry={want}") for h in entry_links), links
                assert any(
                    h.endswith(f"entry={other}") and "task_state_changed" in h
                    for h in entry_links
                ), links
                assert (
                    "task_state_changed"
                    in page.locator("article .ev").first.inner_text()
                )
            else:
                assert not entry_links, (value, links)
                assert any("action=runaway_tripped" in h for h in links)
            # the times sent to the kernel and put in addresses carry +00:00, never a Z
            windows = [u for u in asked if "since=" in u]
            assert windows, asked
            for u in windows + links:
                assert "%2B00%3A00" in u and "Z&" not in u + "&", u
            # every address is one query with its values encoded
            for h in links:
                assert "\n" not in h and " " not in h and "&&" not in h, h
                assert h.count("?") <= 1, h
        assert "25 of 25 model requests" in page.locator("article").first.inner_text()
        no_violations(page)
    finally:
        context.close()


def test_a_posture_check_named_for_an_agent_links_only_for_a_name_the_kernel_uses(
    chromium, running
):
    when = "2026-12-01T10:00:00Z"
    checks = [
        {
            "name": "agent_manifest:good-name",
            "status": "pass",
            "reason": "ok",
            "environment": None,
        },
        {
            "name": "agent_manifest:a/b?x=1",
            "status": "pass",
            "reason": "ok",
            "environment": None,
        },
        {
            "name": "agent_manifest:../etc",
            "status": "pass",
            "reason": "ok",
            "environment": None,
        },
    ]
    context, page = open_console(chromium, running)
    try:
        page.route(
            "**/api/posture",
            serve_body(posture_report(checks, when)),
        )
        go(page, "Posture")
        page.wait_for_selector("table[aria-label='Posture checks']")
        links = page.locator("th.c-n a").evaluate_all(
            "as => as.map(a => a.getAttribute('href'))"
        )
        assert links == ["/agents/good-name"]
        no_violations(page)
    finally:
        context.close()


def test_a_note_opens_at_first_for_a_failing_check_and_a_check_that_never_passes(
    chromium, running
):
    when = "2026-12-01T10:00:00Z"
    checks = [
        {
            "name": "key_hardware_bound",
            "status": "unverified",
            "reason": "self-reported",
            "environment": "pid 7",
        },
        {
            "name": "keystore",
            "status": "unverified",
            "reason": "unread",
            "environment": None,
        },
        {
            "name": "runaway_trips",
            "status": "fail",
            "reason": "a pause",
            "environment": None,
        },
        {"name": "air_gap", "status": "pass", "reason": "on", "environment": None},
        {"name": "audit_log", "status": "fail", "reason": "chain", "environment": None},
    ]
    context, page = open_console(chromium, running)
    try:
        page.route("**/api/posture", serve_body(posture_report(checks, when)))
        go(page, "Posture")
        page.wait_for_selector("table[aria-label='Posture checks']")
        opened = page.locator("tr.expand").evaluate_all(
            "rs => rs.map(r => r.id.slice(2))"
        )
        assert sorted(opened) == ["audit_log", "key_hardware_bound", "runaway_trips"]
        assert (
            page.locator("tr#x-key_hardware_bound h4").first.inner_text()
            == "Never a pass"
        )
        assert (
            page.locator("tr#x-runaway_trips h4").first.inner_text() == "Why it fails"
        )
        env = page.locator("tr[data-key='key_hardware_bound'] td.env")
        assert env.inner_text() == "pid 7"
        assert page.locator("tr[data-key='keystore'] td.env").inner_text() == "none"
        page.get_by_role("button", name="What a pass of keystore does not show").click()
        assert (
            page.locator("tr#x-keystore h4").first.inner_text()
            == "Why it is unverified"
        )
        assert axe_problems(page, "light") == [] and axe_problems(page, "dark") == []
        no_violations(page)
    finally:
        context.close()


def test_the_overview_audit_row_offers_verify_now_to_an_operator_and_not_a_viewer(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        row = page.locator(
            "dl.ledger dd.v", has_text="Not verified since the kernel started"
        )
        row.wait_for()
        row.get_by_role("button", name="Verify now").click()
        page.wait_for_selector(
            "dl.ledger dd.v .badge.b-pass:text-is('Verified')", timeout=60000
        )
        assert "entries at" in page.locator("dl.ledger:not(.two)").inner_text()
        no_violations(page)
    finally:
        context.close()
    context, page = open_console(chromium, running, "bob")
    try:
        page.locator("dl.ledger dt:text-is('Audit log')").wait_for()
        assert page.get_by_role("button", name="Verify now").count() == 0
    finally:
        context.close()


def test_the_drawer_and_its_copy_buttons_are_drawn_as_the_design_has_them(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        row = page.locator("tbody tr[data-key^='e-']", has_text="runaway_tripped").first
        # the actor and the resource are in the code face in the table and in the drawer
        for cell in (1, 2, 3):
            assert "Mono" in row.locator("td").nth(cell).locator("span").first.evaluate(
                "e => getComputedStyle(e).fontFamily"
            )
        row.click()
        drawer = page.locator("aside")
        drawer.wait_for()
        for button in (
            "Close entry",
            "Copy full entry hash",
            "Copy full previous hash",
        ):
            b = drawer.get_by_role("button", name=button)
            assert b.evaluate("e => getComputedStyle(e).borderTopWidth") == "1px", (
                button
            )
            assert b.evaluate("e => getComputedStyle(e).borderTopStyle") == "solid", (
                button
            )
        for term in ("Actor", "Resource"):
            dd = drawer.locator(f"dt:text-is('{term}') + dd")
            assert "Mono" in dd.evaluate("e => getComputedStyle(e).fontFamily"), term
        detail = drawer.locator("dl.kv").nth(1).locator("dd").first
        assert "Mono" in detail.locator("span.mono").first.evaluate(
            "e => getComputedStyle(e).fontFamily"
        )
        # the MAC badge is the full badge, with its fill and border, not the table's quiet one
        mac = drawer.locator(".badge", has_text="MAC checks")
        assert mac.get_attribute("class") == "badge b-pass"
        assert row.locator(".badge").get_attribute("class") == "badge b-pass b-quiet"
        no_violations(page)
    finally:
        context.close()


def test_the_page_list_folds_into_a_pages_button_at_320_px_and_identifiers_stay_whole(
    chromium, running
):
    seed(running)
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        page.set_viewport_size({"width": 320, "height": 700})
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.wait_for_selector("header.topbar")
        menu = page.get_by_role("button", name=re.compile(r"^Pages"))
        assert menu.is_visible() and menu.get_attribute("aria-expanded") == "false"
        nav = page.get_by_role("navigation", name="Console pages")
        assert nav.get_by_role("link", name="Posture").count() == 0
        menu.press("Enter")
        assert menu.get_attribute("aria-expanded") == "true"
        assert nav.get_by_role("link").count() == 9
        nav.get_by_role("link", name="Posture").click()
        page.wait_for_selector("main#main h1:text-is('Posture')")
        assert menu.get_attribute("aria-expanded") == "false"
        assert page.evaluate(
            "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
        )
        page.get_by_role("button", name="Run posture").click()
        page.wait_for_selector("table[aria-label='Posture checks']", timeout=60000)
        # an identifier is on one line: its box is as tall as one line
        name = page.locator("tr[data-key='sandbox_requires_bwrap'] th .mono").first
        assert name.evaluate("e => e.getBoundingClientRect().height") <= 20
        for code in page.locator("code.k").all():
            assert code.evaluate("e => getComputedStyle(e).whiteSpace") == "nowrap"
        # a page chosen from the open list by keyboard leaves focus in the main region
        menu.press("Enter")
        link = nav.get_by_role("link", name="Overview")
        link.focus()
        link.press("Enter")
        page.wait_for_selector("main#main h1:text-is('Overview')")
        assert menu.get_attribute("aria-expanded") == "false"
        assert page.evaluate(
            "document.activeElement === document.getElementById('main')"
        )
        no_violations(page)
    finally:
        context.close()


# -- the Agents, Approvals and People and keys pages -----------------------------------------------


class Meter:
    """A gateway meter that reports fixed counts for the day."""

    def __init__(self, counts):
        self.counts = counts

    def usage(self):
        return {
            name: {"day": "2026-12-17", "tokens": t, "requests": r, "models": {}}
            for name, (t, r) in self.counts.items()
        }


class Gateway:
    """Holds a meter and stops without effect."""

    def __init__(self, meter):
        self.meter = meter

    def stop(self):
        pass


def sponsor_models(site, name, models, limits, days=90):
    """A version 2 manifest for `name` that names models and limits, signed
    by alice's key as a sponsor."""
    site.set_files_roles({"alice": ["admin", "sponsor"]})
    signed = stamp()
    body = {
        "version": 2,
        "agent": name,
        "agent_type": "strategic",
        "permissions": {
            "tools": ["mail", "search"], "data": [], "publish": [], "subscribe": [],
            "tasks_for": [], "models": models,
        },
        "limits": limits,
        "not_before": signed,
        "not_after": stamp(timedelta(days=days)),
        "sponsor": {
            "user": "alice",
            "name": "Alice",
            "fingerprint": site.fingerprints["alice"],
        },
        "signed_at": signed,
        "nonce": "cd" * 16,
    }  # fmt: skip
    signature = site.keys["alice"].sign(
        am.signed_message(body), ec.ECDSA(hashes.SHA256())
    )
    path = am.manifest_path(site.store, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(am.canonical({**body, "signature": signature.hex()}) + b"\n")
    site.service._cache.clear()


def rich(running):
    """Four agents (one paused by a trip with limits and models, one that
    checks, one suspended, one whose manifest was changed after signing), a
    waiting request, a change request with two signatures, and a meter."""
    site = running.site
    node_id.ensure_node(site.store)
    sponsor(site, "Worker")
    sponsor_models(
        site, "Reviewer", ["llama3-8b", "mistral-7b", "phi3-mini"],
        {"tokens_per_day": 400000, "requests_per_minute": 60, "task_steps": 25,
         "models": {"llama3-8b": {"tokens_per_day": 100000}}}, days=9,
    )  # fmt: skip
    record = pause(site, "Worker")
    site.kernel._changes_audit(
        "runaway_tripped", "kernel", record["task"],
        {"agent": "Worker", "trip": record["trip"], "reason": "steps"},
    )  # fmt: skip
    sponsor(site, "Archivist")
    suspension = am.suspension_path(site.store, "Archivist")
    suspension.parent.mkdir(parents=True, exist_ok=True)
    suspension.write_text(
        json.dumps({"by": {"user": "alice"}, "suspended_at": stamp()})
    )
    sponsor(site, "Tampered", tamper=True)
    manifest = am.check_agent(site.store, "Reviewer")["sha256"]
    request = agent_requests.file_request(
        site.store, "Reviewer", "tools", "mail", manifest
    )
    change, digest = draft(site, "raise the console marking")
    filed, filed_digest = draft(
        site, "mark the console for review",
        ops=[{"op": "set", "path": "/console/marking", "value": "CUI//SP2"}],
    )  # fmt: skip
    sign_file(site, filed, "requester", "alice", real=True)
    sign_file(site, filed, "approver", "carol", real=False)
    site.kernel._gateway = Gateway(
        Meter({"Worker": (182340, 91), "Reviewer": (1200, 4)})
    )
    site.service._cache.clear()
    return {
        "trip": record["trip"],
        "request": request,
        "change": change["id"],
        "digest": digest,
        "filed": filed["id"],
        "filed_digest": filed_digest,
    }


AGENT_ROWS = "table[aria-label='Agents'] tbody tr"


def open_to(chromium, running, name, user="alice"):
    context, page = open_console(chromium, running, user)
    go(page, name)
    return context, page


def open_watching(chromium, running, user):
    """A signed-in console page for the user, with the list of every address
    it requests from the console's API."""
    context = new_context(chromium, running, user)
    page = context.new_page()
    page.add_init_script(WATCH)
    seen = []
    page.on("request", lambda r: seen.append(r.url) if "/api/" in r.url else None)
    page.goto(f"https://{running.hosts}/")
    log_in(page)
    return context, page, seen


def test_the_agents_page_lists_each_agent_with_its_state_manifest_and_meter(
    chromium, running
):
    rich(running)
    context, page = open_to(chromium, running, "Agents")
    try:
        page.wait_for_selector(AGENT_ROWS)
        rows = {
            r.locator("a, span.mono").first.inner_text().strip(): r
            for r in page.locator(AGENT_ROWS).all()
        }
        assert sorted(rows) == ["Archivist", "Reviewer", "Tampered", "Worker"]
        worker = rows["Worker"]
        paused = worker.locator(".b-fail")
        assert paused.inner_text().strip() == "Paused, steps"
        assert paused.get_attribute("class") == "badge b-fail"
        assert paused.evaluate("e => getComputedStyle(e).color") == FAIL_LIGHT
        assert "Not checked while paused" in worker.inner_text()
        assert "Not checked while suspended" in rows["Archivist"].inner_text()
        assert "182,340" in worker.inner_text() and "91" in worker.inner_text()
        assert "Suspended" in rows["Archivist"].inner_text()
        assert "Does not check" not in rows["Archivist"].inner_text()
        assert "Does not check" in rows["Tampered"].inner_text()
        assert "signature" in rows["Tampered"].inner_text()
        good = rows["Reviewer"].inner_text()
        assert "Checks" in good and "Alice" in good and "alice" in good
        assert "llama3-8b" in good and "+ 1" in good
        assert "1,200 of 400,000" in good
        assert "400,000 tokens a day" in good and "60 requests a minute" in good
        assert "Ends within 14 days" in good
        meter = rows["Reviewer"].locator("meter")
        assert "1,200 of 400,000" in meter.get_attribute("aria-label")
        hrefs = page.locator(AGENT_ROWS + " a").evaluate_all(
            "as => as.map(a => a.getAttribute('href'))"
        )
        assert "/agents/Worker" in hrefs
        headers = page.locator("table[aria-label='Agents'] th").all_inner_texts()
        assert headers[:3] == ["Agent", "Status", "Manifest"]
        assert "Audit" not in headers and "Signature" not in headers
        assert "Signed 2026-" in good and "Sponsorship ends" in good
        # a paused agent's limits are withheld by the kernel: not "none set"
        assert "Not available" in worker.inner_text()
        assert "None set" not in worker.inner_text()
        assert "limit not available" in worker.inner_text()
        assert "no daily limit set" not in worker.inner_text()
        assert page.locator("nav a[aria-current='page']").inner_text() == "Agents"
        no_violations(page)
    finally:
        context.close()


def test_a_row_of_the_agents_table_opens_its_agent_from_the_keyboard(chromium, running):
    rich(running)
    context, page = open_to(chromium, running, "Agents")
    try:
        page.wait_for_selector(AGENT_ROWS)
        table = page.locator("div[role='region'][aria-label='Agents']")
        assert table.get_attribute("tabindex") == "0"
        for _ in range(12):
            page.keyboard.press("Tab")
            if page.evaluate(
                "!!document.activeElement.closest(\"table[aria-label='Agents'] tbody\")"
            ):
                break
        else:
            raise AssertionError("Tab never reached a row of the table")
        page.keyboard.press("ArrowDown")  # Archivist, Reviewer
        focused = page.evaluate("document.activeElement.closest('tr').innerText")
        assert "Reviewer" in focused
        page.keyboard.press("Enter")
        page.wait_for_selector("h1 bdi:text-is('Reviewer')")
        assert page.url.endswith("/agents/Reviewer")
        no_violations(page)
    finally:
        context.close()


def test_the_agent_page_gives_manifest_facts_limits_and_the_suspend_command(
    chromium, running
):
    rich(running)
    context, page = open_to(chromium, running, "Agents")
    try:
        page.get_by_role("link", name="Reviewer").first.click()
        page.wait_for_selector("h1 bdi:text-is('Reviewer')")
        page.wait_for_selector("table[aria-label='Limits the manifest sets']")
        text = page.locator("main").inner_text()
        for word in ("strategic", "mail", "search", "llama3-8b", "phi3-mini", "alice"):
            assert word in text, word
        manifest = am.check_agent(running.site.store, "Reviewer")["sha256"]
        assert manifest[:4] + " " + manifest[4:8] in text.replace("\n", " ")
        limits = page.locator("table[aria-label='Limits the manifest sets'] tbody tr")
        assert limits.count() == 12
        assert "400,000" in limits.nth(0).inner_text()
        assert "kernel's default applies" in limits.nth(5).inner_text()
        per_model = page.locator(
            "table[aria-label='Limits the manifest sets for one model']"
        )
        assert "100,000" in per_model.inner_text()
        assert (
            "ns-bos agents suspend Reviewer --reason TEXT"
            in page.locator("pre").first.inner_text()
        )
        assert page.locator("pre").count() == 1
        assert "Sponsorship ends" in text
        # a keyboard user reaches the copy button of the command and the back link
        page.locator("main").focus()
        for _ in range(80):
            page.keyboard.press("Tab")
            name = page.evaluate("document.activeElement.getAttribute('aria-label')")
            if name == "Copy the suspend command":
                break
        else:
            raise AssertionError("Tab never reached the copy button")
        page.get_by_role("link", name="Back to Agents").click()
        page.wait_for_selector(AGENT_ROWS)
        no_violations(page)
    finally:
        context.close()


def test_a_paused_agents_page_is_red_and_gives_its_trip_and_release_commands(
    chromium, running
):
    seeded = rich(running)
    context, page = open_to(chromium, running, "Agents")
    try:
        page.get_by_role("link", name="Worker").first.click()
        page.wait_for_selector("h1 bdi:text-is('Worker')")
        section = page.locator("section[aria-labelledby='pause-h']")
        section.wait_for()
        badge = section.locator(".badge", has_text="Paused")
        assert badge.get_attribute("class") == "badge b-fail"
        assert badge.evaluate("e => getComputedStyle(e).color") == FAIL_LIGHT
        text = section.inner_text()
        assert "25 of 25 model requests" in text and seeded["trip"] in text
        commands = section.locator("pre").all_inner_texts()
        assert commands == [
            f"ns-bos agents release {seeded['trip']} --resume --extend task_steps N",
            f"ns-bos agents release {seeded['trip']} --end",
        ]
        assert (
            "does not check a manifest while its agent is paused"
            in page.locator("main").inner_text()
        )
        page.wait_for_selector(
            "section[aria-labelledby='ev-h'] a:text-matches('Open entry')"
        )
        link = page.locator("section[aria-labelledby='ev-h'] a", has_text="Open entry")
        assert "action=runaway_tripped" in link.get_attribute("href")
        assert "entry=" in link.get_attribute("href")
        no_violations(page)
    finally:
        context.close()


def test_an_agent_address_that_is_not_a_name_gives_text_and_no_request_link_or_command(
    chromium, running
):
    context, page = open_console(chromium, running)
    asked = []
    page.on(
        "request", lambda r: asked.append(r.url) if "/api/agents/" in r.url else None
    )
    try:
        for tail in ("a%3Fx%3D1", "%E0%A4%A", "x%20y", "a%25b"):
            page.goto(f"https://{running.hosts}/agents/{tail}")
            page.wait_for_selector("#accept")
            page.click("#accept")
            page.wait_for_selector("h1:text-is('Agent not found')")
            assert page.locator("main pre").count() == 0
            assert page.locator("main a").evaluate_all(
                "as => as.map(a => a.getAttribute('href'))"
            ) == ["/agents"]
        assert asked == []
        no_violations(page)
    finally:
        context.close()


def test_a_listed_name_the_kernel_does_not_use_gets_text_and_no_link_or_command(
    chromium, running
):
    odd = "bad name;rm -rf /"
    agents = {
        "readable": True,
        "agents": [
            {"name": odd, "registered": True, "manifest": "checks",
             "detail": "ok", "paused": None, "suspended": False,
             "sponsor": {"user": "u", "name": "N", "fingerprint": None}},
            {"name": "good-one", "registered": True, "manifest": "does not check",
             "detail": "x\u202ey", "paused": "steps", "suspended": False, "sponsor": None},
        ],
    }  # fmt: skip
    trips = [{**TRIP, "agent": odd, "trip": GOOD_TRIP, "limit": "task_steps; id"}]
    requests = [
        {"id": "r1;touch /y", "agent": odd, "list": "tools", "target": "t",
         "requested_at": "2026-12-01T10:00:00Z"},
    ]  # fmt: skip
    context, page = open_console(chromium, running)
    try:
        page.route(
            "**/api/agents",
            serve_body(json.dumps({"ok": True, "result": agents, "test_mode": False})),
        )
        page.route("**/api/approvals", serve_body(approvals(trips, requests)))
        go(page, "Agents")
        page.wait_for_selector(AGENT_ROWS)
        hrefs = page.locator(AGENT_ROWS + " a").evaluate_all(
            "as => as.map(a => a.getAttribute('href'))"
        )
        assert hrefs == ["/agents/good-one"]
        assert "No page for this name" in page.locator("main").inner_text()
        go(page, "Approvals")
        page.wait_for_selector("table[aria-label='Open runaway trips']")
        main = page.locator("main")
        assert main.locator("pre").count() == 0
        assert main.locator("a[href*='bad']").count() == 0
        text = main.inner_text()
        assert "Malformed record; inspect it with `ns-bos agents trips`" in text
        assert "Malformed record; inspect it with `ns-bos agents requests`" in text
        assert main.locator("button[aria-label^='Copy']").count() == 0
        no_violations(page)
    finally:
        context.close()


def test_the_approvals_page_shows_trips_requests_and_changes_with_commands_and_verdicts(
    chromium, running
):
    seeded = rich(running)
    context, page = open_to(chromium, running, "Approvals")
    try:
        page.wait_for_selector("table[aria-label='Pending change requests']")
        trips = page.locator("section[aria-labelledby='trips-h']")
        assert trips.locator("pre").first.inner_text() == (
            f"ns-bos agents release {seeded['trip']} --resume --extend task_steps N"
        )
        reqs = page.locator("section[aria-labelledby='reqs-h']")
        assert reqs.locator("pre").all_inner_texts() == [
            f"ns-bos agents approve {seeded['request']}",
            f"ns-bos agents deny {seeded['request']}",
        ]
        changes = page.locator("section[aria-labelledby='chg-h']")
        # only the unsigned request offers a signing command; the one with a
        # requester's signature filed offers none (a signature does not verify)
        assert changes.locator("pre").all_inner_texts() == [
            f"ns-bos changes sign {seeded['change']}"
        ]
        text = changes.inner_text()
        assert "2 signatures, 1 verify" in text
        assert "'raise the console marking'" in text
        assert "does not verify, so the command line refuses" in text
        assert "needs the admin role, from the drafter's person" in text
        assert f"ns-bos changes approve {seeded['filed']}" not in text
        assert "last line that reads digest:" in text.replace("\n", " ")
        sigs = changes.locator(".sigs li")
        assert "Verifies" in sigs.filter(has_text="alice").inner_text()
        assert "Does not verify" in sigs.filter(has_text="carol").inner_text()
        assert "signature" in sigs.filter(has_text="carol").inner_text()
        full = changes.locator(".hashfull span[aria-hidden]").all_inner_texts()
        assert "".join(full) == seeded["digest"]
        assert "Nothing is decided in the browser" in page.locator("main").inner_text()
        # no control decides anything: the buttons are refresh, copy and disclosure
        names = page.locator("main button").evaluate_all(
            "bs => bs.map(b => b.getAttribute('aria-label') || b.innerText.trim())"
        )
        assert all(
            n == "Refresh" or n.startswith(("Copy", "The command", "The commands"))
            for n in names
        ), names
        # a disclosure button opens and closes its row from the keyboard
        button = trips.get_by_role("button", name=re.compile("releases the trip"))
        assert button.get_attribute("aria-expanded") == "true"
        button.focus()
        page.keyboard.press("Enter")
        assert button.get_attribute("aria-expanded") == "false"
        assert trips.locator("pre").count() == 0
        no_violations(page)
    finally:
        context.close()


def test_the_approvals_page_says_when_nothing_waits(chromium, running):
    context, page = open_to(chromium, running, "Approvals")
    try:
        page.wait_for_selector("section[aria-label='Nothing waits']")
        assert "Nothing waits for a card." in page.locator("main").inner_text()
        assert page.locator("main pre").count() == 0
        no_violations(page)
    finally:
        context.close()


def test_the_agents_page_says_when_no_agent_is_registered(chromium, running):
    context, page = open_to(chromium, running, "Agents")
    try:
        page.wait_for_selector("main p:text('No agent is registered.')")
        text = page.locator("main").inner_text()
        assert "No agent is registered." in text and "ns-bos agents sponsor" in text
        no_violations(page)
    finally:
        context.close()


def test_the_people_page_gives_operators_keys_and_sessions_to_an_admin_only(
    chromium, running
):
    rich(running)
    context, page = open_to(chromium, running, "People and keys")
    try:
        page.wait_for_selector("table[aria-label='Operators'] tbody tr")
        rows = page.locator("table[aria-label='Operators'] tbody tr")
        assert rows.count() == 4
        alice = rows.filter(has_text="alice").first.inner_text()
        assert "admin" in alice and "sponsor" in alice and "console-operator" in alice
        assert "Verifies" in alice and "EC secp256r1" in alice
        fingerprint = running.site.fingerprints["alice"]
        shown = rows.filter(has_text="alice").first.locator(".hash")
        assert f"starting {fingerprint[:8]}, ending {fingerprint[-8:]}" in (
            shown.text_content()
        )
        assert (
            "1 hold admin in roles.json"
            in page.locator("#op-h ~ .panel-meta").inner_text()
        )
        keys = page.locator("section[aria-labelledby='key-h']").inner_text()
        assert "Key provider" in keys
        assert "1 of 4 enrolled operators hold admin in roles.json" in keys
        link = page.locator("section[aria-labelledby='key-h'] a[href='/posture']")
        assert "console_admins" in link.inner_text()
        assert "Agents suspended" in keys
        assert page.locator("section[aria-labelledby='ses-h']").count() == 1
        assert "alice" in page.locator("section[aria-labelledby='ses-h']").inner_text()
        no_violations(page)
    finally:
        context.close()
    context, page, seen = open_watching(chromium, running, "bob")
    try:
        go(page, "People and keys")
        page.wait_for_selector("table[aria-label='Operators'] tbody tr")
        assert page.locator("section[aria-labelledby='ses-h']").count() == 0
        assert not [u for u in seen if "/api/sessions" in u]
        status, body = api(page, "/api/sessions")
        assert (status, body.get("ok"), body.get("reason")) == (403, False, "role"), (
            body
        )
        no_violations(page)
    finally:
        context.close()


def test_the_people_table_is_reached_and_read_by_keyboard(chromium, running):
    context, page = open_to(chromium, running, "People and keys")
    try:
        page.wait_for_selector("table[aria-label='Operators'] tbody tr")
        for _ in range(12):
            page.keyboard.press("Tab")
            if page.evaluate(
                "!!document.activeElement.closest(\"table[aria-label='Operators'] tbody\")"
            ):
                break
        else:
            raise AssertionError("Tab never reached a row of the table")
        first = page.evaluate("document.activeElement.closest('tr').innerText")
        page.keyboard.press("ArrowDown")
        second = page.evaluate("document.activeElement.closest('tr').innerText")
        assert first != second
        no_violations(page)
    finally:
        context.close()


def test_a_refused_read_draws_the_agents_passes_neutral(chromium, running):
    rich(running)
    context, page = open_to(chromium, running, "Agents")
    try:
        page.wait_for_selector(AGENT_ROWS)
        assert page.locator(AGENT_ROWS + " .b-pass").count() == 1
        page.route(
            "**/api/agents",
            lambda route: route.fulfill(
                status=500, content_type="application/json",
                body=json.dumps({"ok": False, "error": "failed"}),
            ),
        )  # fmt: skip
        page.get_by_role("button", name="Refresh").click()
        page.wait_for_selector("main .strip")
        assert page.locator(AGENT_ROWS + " .b-pass").count() == 0
        assert (
            page.locator(AGENT_ROWS + " .b-neutral", has_text="Checks at").count() == 1
        )
        assert page.locator(AGENT_ROWS + " .b-fail", has_text="Paused").count() == 1
        assert "Not updated since" in page.locator("main .strip").inner_text()
    finally:
        context.close()


NEW_PAGES = ("Agents", "Approvals", "People and keys", "Agent")


def reach(page, name):
    if name == "Agent":
        go(page, "Agents")
        page.get_by_role("link", name="Reviewer").first.click()
        page.wait_for_selector("h1 bdi:text-is('Reviewer')")
        page.wait_for_selector(
            "section[aria-labelledby='ev-h'] .state:not(.sub), section[aria-labelledby='ev-h'] table"
        )
    else:
        go(page, name)
        page.wait_for_selector(
            "main .panel table, main .panel .state, main section.panel"
        )
        page.wait_for_selector("main table")


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_the_new_pages_have_no_accessibility_violation_in_either_colour_scheme(
    chromium, running, scheme
):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        for name in NEW_PAGES:
            reach(page, name)
            assert axe_problems(page, scheme) == [], (name, scheme)
        no_violations(page)
    finally:
        context.close()


def test_the_new_pages_do_not_scroll_sideways_at_320_px(chromium, running):
    rich(running)
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        page.set_viewport_size({"width": 320, "height": 700})
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.wait_for_selector("header.topbar")
        for name in NEW_PAGES:
            reach(page, name)
            wide, client = reflows(page)
            assert wide <= client, (name, wide, client)
        assert axe_problems(page, "light") == []
        no_violations(page)
    finally:
        context.close()


# -- change commands follow the signatures filed ----------------------------------------------------

DIGEST = "ab" * 32
CHANGE = "0123456789abcdef"


def change_record(signatures, approvals=1, cls="console.session", **over):
    return {
        "id": CHANGE, "change_sha256": DIGEST, "class": cls,
        "summary": "s", "summary_ascii": "'s'",
        "derived": {"dangerous": True, "approvals": approvals, "reduces_exposure": False},
        "expires_at": "2099-01-01T00:00:00Z", "signatures": signatures, "unread": {},
        **over,
    }  # fmt: skip


def sig(role, user, ok=True):
    return {"role": role, "user": user, "signature_verifies": ok,
            "reason": None if ok else "signature"}  # fmt: skip


def pending_page(chromium, running, records):
    context, page = open_console(chromium, running)
    page.route(
        "**/api/approvals",
        serve_body(
            json.dumps(
                {
                    "ok": True,
                    "result": {
                        "trips": [], "requests": [],
                        "changes": {"pending": [r["id"] for r in records]},
                        "pending_changes": records,
                    },
                    "test_mode": False,
                }
            )
        ),
    )  # fmt: skip
    go(page, "Approvals")
    page.wait_for_selector("table[aria-label='Pending change requests']")
    return context, page


def commands_of(page):
    return page.locator("section[aria-labelledby='chg-h'] pre").all_inner_texts()


def test_the_signing_command_is_offered_only_while_no_requester_signature_is_filed(
    chromium, running
):
    context, page = pending_page(chromium, running, [change_record([])])
    try:
        assert commands_of(page) == [f"ns-bos changes sign {CHANGE}"]
        text = page.locator("section[aria-labelledby='chg-h']").inner_text()
        assert "needs the admin role, from the drafter's person, and your card" in text
        assert "approve" not in " ".join(commands_of(page))
        no_violations(page)
    finally:
        context.close()


@pytest.mark.parametrize(
    ("signatures", "approvals", "expect"),
    [
        ([sig("requester", "alice", False)], 1, "does not verify"),
        ([sig("requester", "alice")], 0, "needs no second signature"),
        (
            [sig("requester", "alice"), sig("approver", "carol")],
            1,
            "signatures this change needs are filed",
        ),
        (
            [sig("requester", "alice"), sig("approver", "carol", False)],
            1,
            "does not verify",
        ),
        (None, 1, "could not judge the signatures"),
    ],
)
def test_no_command_is_offered_where_the_kernel_would_refuse_the_signature(
    chromium, running, signatures, approvals, expect
):
    record = change_record(signatures, approvals)
    if signatures is None:
        record["unread"] = {"signatures": "signature"}
    context, page = pending_page(chromium, running, [record])
    try:
        assert commands_of(page) == []
        assert expect in page.locator("section[aria-labelledby='chg-h']").inner_text()
        no_violations(page)
    finally:
        context.close()


def test_the_approve_command_is_offered_after_a_verifying_requester_signature(
    chromium, running
):
    record = change_record([sig("requester", "alice")])
    context, page = pending_page(chromium, running, [record])
    try:
        assert commands_of(page) == [f"ns-bos changes approve {CHANGE}"]
        text = page.locator("section[aria-labelledby='chg-h']").inner_text()
        assert "console-approver" in text and "other than the drafter" in text
        assert "the admin the request names as its second signer" in text
        assert "sign " not in " ".join(commands_of(page))
        no_violations(page)
    finally:
        context.close()


def test_a_pending_change_with_a_malformed_id_or_digest_gets_text_and_no_command(
    chromium, running
):
    records = [
        change_record([], id="0123456789abcdef;rm -rf ~"),
        change_record([], id="ABCDEF0123456789"),
        change_record([], change_sha256="zz"),
    ]
    context, page = pending_page(chromium, running, records)
    try:
        assert commands_of(page) == []
        text = page.locator("section[aria-labelledby='chg-h']").inner_text()
        assert (
            text.count("Malformed record; inspect it with `ns-bos changes list`") == 3
        )
        assert (
            page.locator(
                "section[aria-labelledby='chg-h'] button[aria-label^='Copy']"
            ).count()
            == 0
        )
        no_violations(page)
    finally:
        context.close()


# -- the confirm code -------------------------------------------------------------------------------

CONFIRM = "c" * 16


def confirming(monkeypatch, site):
    """The kernel's change engine holds a change pending confirm, and says that
    alice (who drafted it) and carol (an approver of it) may confirm it. The
    engine's own rule is tested against real stores in test_change_confirm.py."""
    engine = site.kernel._changes
    monkeypatch.setattr(
        engine, "pending",
        lambda: {"id": CONFIRM, "confirm_until": "2099-01-01T00:00:00Z"},
    )  # fmt: skip
    monkeypatch.setattr(engine, "confirm_code", lambda c: "ABCD1234")
    monkeypatch.setattr(
        engine,
        "may_read_confirm_code",
        lambda change, user, fingerprint: (
            change == CONFIRM
            and user in ("alice", "carol")
            and fingerprint == site.fingerprints[user]
        ),
    )
    site.service._cache.clear()


def test_a_card_operator_who_drafted_the_change_is_shown_its_confirm_code_once(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page, seen = open_watching(chromium, running, "alice")
    try:
        go(page, "Approvals")
        block = page.locator("section[aria-labelledby='pc-h']")
        block.wait_for()
        assert f"ns-bos changes confirm {CONFIRM}" in block.locator("pre").inner_text()
        assert "ABCD1234" not in page.content()
        block.get_by_role("button", name="Show confirm code").click()
        code = block.locator(".confirm-code")
        code.wait_for()
        assert code.inner_text() == "ABCD1234"
        assert "2099-01-01 00:00:00 UTC" in block.inner_text()
        assert "Showing the code confirms nothing" in block.inner_text()
        assert [u for u in seen if "confirm-code" in u] == [
            f"https://{running.hosts}/api/changes/{CONFIRM}/confirm-code"
        ]
        assert "ABCD1234" not in page.url
        assert (
            page.evaluate(
                "JSON.stringify([localStorage, sessionStorage]).includes('ABCD1234')"
            )
            is False
        )
        axe = axe_problems(page, "light")
        assert axe == []
        # hide on request, and the code is gone after leaving the page
        block.get_by_role("button", name="Hide the code").click()
        assert block.locator(".confirm-code").count() == 0
        block.get_by_role("button", name="Show confirm code").click()
        block.locator(".confirm-code").wait_for()
        go(page, "Agents")
        go(page, "Approvals")
        page.locator("section[aria-labelledby='pc-h']").wait_for()
        assert "ABCD1234" not in page.content()
        assert page.get_by_role("button", name="Show confirm code").count() == 1
        no_violations(page)
    finally:
        context.close()


def test_the_confirm_code_is_hidden_when_the_window_loses_focus(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page = open_console(chromium, running, "alice")
    try:
        go(page, "Approvals")
        page.get_by_role("button", name="Show confirm code").click()
        page.locator(".confirm-code").wait_for()
        page.evaluate("window.dispatchEvent(new Event('blur'))")
        page.wait_for_selector(".confirm-code", state="detached")
        assert page.get_by_role("button", name="Show confirm code").count() == 1
    finally:
        context.close()


def test_an_operator_who_is_not_on_the_change_is_refused_with_a_reason_in_words(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page = open_console(chromium, running, "dave")
    try:
        go(page, "Approvals")
        page.get_by_role("button", name="Show confirm code").click()
        page.wait_for_selector("section[aria-labelledby='pc-h'] [role='status']")
        text = page.locator("section[aria-labelledby='pc-h']").inner_text()
        assert (
            "Only the requester of this change, or an approver who has signed it"
            in text
        )
        assert page.locator(".confirm-code").count() == 0
        assert "ABCD1234" not in page.content()
    finally:
        context.close()


def test_a_viewer_is_offered_no_confirm_code_and_the_server_refuses_the_route(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page, seen = open_watching(chromium, running, "bob")
    try:
        go(page, "Approvals")
        page.locator("section[aria-labelledby='pc-h']").wait_for()
        assert page.get_by_role("button", name="Show confirm code").count() == 0
        assert not [u for u in seen if "confirm-code" in u]
        status, body = api(page, f"/api/changes/{CONFIRM}/confirm-code")
        assert (status, body.get("ok"), body.get("reason")) == (403, False, "role"), (
            body
        )
        assert "ABCD1234" not in json.dumps(body)
        no_violations(page)
    finally:
        context.close()


def test_a_session_on_a_test_pin_is_offered_no_confirm_code_and_the_server_refuses_it(
    chromium, site, tmp_path, monkeypatch
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site, "alice")
    confirming(monkeypatch, site)
    running = RunningConsole(site, tmp_path).start()
    try:
        context = new_context(chromium, running, None)
        try:
            page, _ = open_page(context, running)
            page.wait_for_selector("#accept")
            page.fill("input", PIN)
            page.click("#accept")
            page.wait_for_selector("header.topbar")
            go(page, "Approvals")
            page.locator("section[aria-labelledby='pc-h']").wait_for()
            assert page.get_by_role("button", name="Show confirm code").count() == 0
            status, body = api(page, f"/api/changes/{CONFIRM}/confirm-code")
            assert (status, body.get("ok"), body.get("reason")) == (
                403,
                False,
                "role",
            ), body
            assert "ABCD1234" not in json.dumps(body)
        finally:
            context.close()
    finally:
        running.kill()


def test_a_pending_confirm_with_a_malformed_id_gives_text_and_no_command_or_button(
    chromium, running
):
    context = new_context(chromium, running, "alice")
    try:
        page = context.new_page()
        page.add_init_script(WATCH)
        served(
            page,
            "**/api/overview",
            lambda b: {
                **b,
                "result": {
                    **b["result"],
                    "pending_confirm": {
                        "change": "x;rm -rf ~",
                        "until": "2099-01-01T00:00:00Z",
                    },
                },
            },
        )
        page.goto(f"https://{running.hosts}/")
        log_in(page)
        go(page, "Approvals")
        block = page.locator("section[aria-labelledby='pc-h']")
        block.wait_for()
        assert "its id is not one the kernel writes" in block.inner_text()
        assert block.locator("pre").count() == 0
        assert page.get_by_role("button", name="Show confirm code").count() == 0
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_a_change_that_becomes_pending_confirm_appears_on_the_approvals_page_at_once(
    chromium, running, monkeypatch
):
    context, page = open_console(chromium, running, "alice")
    try:
        go(page, "Agents")
        confirming(monkeypatch, running.site)
        go(page, "Approvals")
        page.locator("section[aria-labelledby='pc-h']").wait_for(timeout=5000)
        assert page.get_by_role("button", name="Show confirm code").count() == 1
    finally:
        context.close()


# -- kernel text, the audit marks, placeholders --------------------------------------------------


def test_hidden_and_control_characters_in_kernel_text_are_drawn_as_escapes(
    chromium, running
):
    marks = [0x202E, 0xAD, 0x2028, 0x85, 0xE0041, 0x07]
    odd = "".join(f"{c}{chr(m)}" for c, m in zip("abcdef", marks))
    agents = {
        "readable": True,
        "agents": [
            {"name": "plain", "registered": True, "manifest": "checks", "detail": "ok",
             "paused": None, "suspended": False,
             "sponsor": {"user": "u", "name": odd, "fingerprint": None}},
        ],
    }  # fmt: skip
    context, page = open_console(chromium, running)
    try:
        page.route(
            "**/api/agents",
            serve_body(json.dumps({"ok": True, "result": agents, "test_mode": False})),
        )
        go(page, "Agents")
        page.wait_for_selector(AGENT_ROWS)
        text = page.locator(AGENT_ROWS).inner_text()
        for shown in (
            "\\u202E",
            "\\u00AD",
            "\\u2028",
            "\\u0085",
            "\\u{E0041}",
            "\\u0007",
        ):
            assert shown in text, shown
        for mark in marks:
            assert chr(mark) not in text
        no_violations(page)
    finally:
        context.close()


def test_an_agent_named_like_a_placeholder_is_drawn_as_its_name(chromium, running):
    site = running.site
    node_id.ensure_node(site.store)
    sponsor(site, "N")
    sponsor(site, "TEXT")
    site.service._cache.clear()
    context, page = open_console(chromium, running)
    try:
        go(page, "Agents")
        page.wait_for_selector(AGENT_ROWS)
        page.get_by_role("link", name="TEXT").first.click()
        page.wait_for_selector("h1 bdi:text-is('TEXT')")
        page.wait_for_selector("pre var.ph")  # the command follows the agent's data
        command = page.locator("pre").first
        assert command.locator("var.ph").inner_text() == "TEXT"
        assert command.locator("var.ph").count() == 1
        assert command.inner_text().startswith("ns-bos agents suspend TEXT --reason ")
        page.get_by_role("link", name="Back to Agents").click()
        page.wait_for_selector(AGENT_ROWS)
        page.get_by_role("link", name="N", exact=True).first.click()
        page.wait_for_selector("h1 bdi:text-is('N')")
        page.wait_for_selector("pre var.ph")
        command = page.locator("pre").first
        assert command.locator("var.ph").count() == 1
        assert command.inner_text().startswith("ns-bos agents suspend N --reason ")
        no_violations(page)
    finally:
        context.close()


def test_the_copied_suspend_command_ends_at_the_reason_flag(chromium, running):
    context, page = open_console(chromium, running)
    try:
        sponsor(running.site, "Reviewer")
        running.site.service._cache.clear()
        go(page, "Agents")
        page.get_by_role("link", name="Reviewer").first.click()
        page.wait_for_selector("h1 bdi:text-is('Reviewer')")
        page.evaluate(
            "navigator.clipboard.writeText = async (t) => { window.__copied = t; }"
        )
        page.get_by_role("button", name="Copy the suspend command").click()
        page.wait_for_function("window.__copied !== undefined")
        copied = page.evaluate("window.__copied")
        assert copied == "ns-bos agents suspend Reviewer --reason "
        assert "refuses it until you type one" in page.locator("main").inner_text()
    finally:
        context.close()


def test_an_agents_audit_entries_show_whether_their_mac_checks(chromium, running):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Agents")
        page.get_by_role("link", name="Worker").first.click()
        page.wait_for_selector("h1 bdi:text-is('Worker')")
        table = page.locator("table[aria-label='Recent audit entries for this agent']")
        table.wait_for()
        assert "Integrity" in table.inner_text()
        assert table.locator(".badge", has_text="MAC checks").count() >= 1
        served(
            page,
            "**/api/audit?*",
            lambda b: {
                **b,
                "result": {
                    **b["result"],
                    "entries": [
                        {**e, "verified": False} for e in b["result"]["entries"]
                    ],
                },
            },
        )  # fmt: skip
        page.get_by_role("link", name="Back to Agents").click()
        page.get_by_role("link", name="Worker").first.click()
        table = page.locator("table[aria-label='Recent audit entries for this agent']")
        table.wait_for()
        failing = table.locator(".b-fail", has_text="MAC does not check")
        assert failing.count() >= 1
        assert table.locator(".b-pass").count() == 0
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def unread_record(reason, change_id=CHANGE):
    names = (
        "change_sha256", "class", "summary", "summary_ascii", "derived",
        "expires_at", "signatures",
    )  # fmt: skip
    return {
        "id": change_id,
        **dict.fromkeys(names),
        "unread": dict.fromkeys(names, reason),
    }


def test_a_request_the_kernel_closed_is_described_by_its_state_and_a_malformed_one_is_not(
    chromium, running
):
    records = [
        unread_record("expired", "0123456789abcdef"),
        unread_record("malformed", "fedcba9876543210"),
    ]
    context, page = pending_page(chromium, running, records)
    try:
        assert commands_of(page) == []
        rows = page.locator("section[aria-labelledby='chg-h'] tbody")
        closed = rows.nth(0).inner_text()
        assert "The kernel will not take a signature on this request." in closed
        assert "The request has expired." in closed
        assert "ns-bos changes list" in closed
        assert "Malformed record" not in closed
        odd = rows.nth(1).inner_text()
        assert "Malformed record; inspect it with `ns-bos changes list`" in odd
        assert "will not take a signature" not in odd
        no_violations(page)
    finally:
        context.close()


def show_code(page):
    page.get_by_role("button", name="Show confirm code").click()
    page.locator(".confirm-code").wait_for()


def test_the_confirm_code_is_cleared_after_60_seconds(chromium, running, monkeypatch):
    confirming(monkeypatch, running.site)
    context, page = open_console(chromium, running, "alice")
    try:
        go(page, "Approvals")
        page.get_by_role("button", name="Show confirm code").wait_for()
        page.clock.install()
        show_code(page)
        page.clock.run_for(59000)
        assert page.locator(".confirm-code").count() == 1
        page.clock.run_for(2000)
        page.wait_for_selector(".confirm-code", state="detached")
        assert "ABCD1234" not in page.content()
    finally:
        context.close()


def test_the_confirm_code_is_cleared_when_the_tab_is_hidden(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page = open_console(chromium, running, "alice")
    try:
        go(page, "Approvals")
        show_code(page)
        page.evaluate(
            "Object.defineProperty(document, 'hidden', {value: true, configurable: true});"
            "document.dispatchEvent(new Event('visibilitychange'))"
        )
        page.wait_for_selector(".confirm-code", state="detached")
        assert "ABCD1234" not in page.content()
    finally:
        context.close()


def test_a_code_that_arrives_after_the_tab_was_hidden_is_not_shown(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page = open_console(chromium, running, "alice")
    try:
        go(page, "Approvals")
        held = []
        page.route("**/confirm-code", lambda route: held.append(route))
        page.get_by_role("button", name="Show confirm code").click()
        for _ in range(100):
            if held:
                break
            page.wait_for_timeout(50)
        assert held
        page.evaluate(
            "Object.defineProperty(document, 'hidden', {value: true, configurable: true})"
        )
        held[0].continue_()
        page.wait_for_selector("section[aria-labelledby='pc-h'] [role='status']")
        assert (
            "not shown" in page.locator("section[aria-labelledby='pc-h']").inner_text()
        )
        assert page.locator(".confirm-code").count() == 0
        assert "ABCD1234" not in page.content()
    finally:
        context.close()


def test_an_approver_who_signed_the_change_is_shown_its_confirm_code(
    chromium, running, monkeypatch
):
    confirming(monkeypatch, running.site)
    context, page = open_console(chromium, running, "carol")
    try:
        go(page, "Approvals")
        show_code(page)
        assert page.locator(".confirm-code").inner_text() == "ABCD1234"
        assert (
            "Confirm code:"
            in page.locator("section[aria-labelledby='pc-h']").inner_text()
        )
        assert page.locator("code[aria-label]").count() == 0
        assert (
            "system clipboard"
            in page.locator("section[aria-labelledby='pc-h']").inner_text()
        )
        assert axe_problems(page, "light") == []
        no_violations(page)
    finally:
        context.close()


def test_hangul_fillers_variation_selectors_and_annotation_marks_are_drawn_as_escapes(
    chromium, running
):
    marks = [0x180E, 0xFFF9, 0xFE0F, 0xE0100, 0x115F, 0x1160, 0x3164, 0xFFA0]
    odd = "".join(f"{c}{chr(m)}" for c, m in zip("abcdefgh", marks))
    agents = {
        "readable": True,
        "agents": [
            {"name": "plain", "registered": True, "manifest": "checks", "detail": "ok",
             "paused": None, "suspended": False,
             "sponsor": {"user": "u", "name": odd, "fingerprint": None}},
        ],
    }  # fmt: skip
    context, page = open_console(chromium, running)
    try:
        page.route(
            "**/api/agents",
            serve_body(json.dumps({"ok": True, "result": agents, "test_mode": False})),
        )
        go(page, "Agents")
        page.wait_for_selector(AGENT_ROWS)
        text = page.locator(AGENT_ROWS).inner_text()
        for mark in marks:
            shown = f"\\u{{{mark:X}}}" if mark > 0xFFFF else f"\\u{mark:04X}"
            assert shown in text, shown
            assert chr(mark) not in text
        no_violations(page)
    finally:
        context.close()


def test_the_overview_request_item_names_the_sponsor_role(chromium, running):
    request = {
        "id": GOOD_REQUEST, "agent": "golf-agent", "list": "tools", "target": "t",
        "requested_at": "2026-12-01T10:00:00Z",
    }  # fmt: skip
    context = new_context(chromium, running, "alice")
    try:
        page = context.new_page()
        page.add_init_script(WATCH)
        page.route(
            "**/api/approvals",
            lambda route: route.fulfill(
                status=200, content_type="application/json",
                body=approvals([], [request]),
            ),
        )  # fmt: skip
        page.goto(f"https://{running.hosts}/")
        log_in(page)
        page.wait_for_selector("article h3:text('golf-agent asks for access')")
        page.get_by_role("button", name=re.compile("Decide at the CLI")).click()
        item = page.locator("article", has=page.locator("h3", has_text="golf-agent"))
        head = item.locator(".cli-role").inner_text()
        assert "needs the sponsor role and your card" in head
        assert "named operator" not in head
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


# -- Models and budgets, AI-BOM and exports, Settings -----------------------------------------------

LAST_PAGES = ("Models and budgets", "AI-BOM and exports", "Settings")
DIGEST_A = "ab" * 32
DIGEST_B = "cd" * 32
DIGEST_C = "ef" * 32
TODAY = "2026-12-17"


def edited(page, pattern, edit):
    """Answer each request for `pattern` with the kernel's reply after `edit`
    has changed its result in place."""

    def changed(reply):
        body = reply.json()
        edit(body["result"])
        return {"json": body}

    def handle(route):
        relay(route, changed)

    page.route(pattern, handle)


def open_last(chromium, running, name, user="alice", edits=()):
    """A signed-in page, with each (pattern, edit) in place, at the named page."""
    context, page = open_console(chromium, running, user)
    for pattern, edit in edits:
        edited(page, pattern, edit)
    go(page, name)
    return context, page


def reach_last(page, name):
    go(page, name)
    page.wait_for_selector("main section.panel table, main section.panel dl")
    page.wait_for_selector("main .state.sub", state="detached")


def ledger(page, heading):
    """The text of the ledger that follows an h2 of the page."""
    return page.locator(f"section:has(h2:text-is('{heading}')) dl").first.inner_text()


def stocked_models(result):
    result["models"]["items"] = [
        {
            "name": "llama3-8b", "engine": "ollama", "size_gb": 4.7, "quantization": "Q4_K_M",
            "status": "available", "sha256": DIGEST_A, "matches_ollama_manifest": True,
            "signed": "listed", "signed_sha256": DIGEST_C,
        },
        {
            "name": "mistral-7b", "engine": "ollama", "size_gb": 4.1, "quantization": "Q4_0",
            "status": "available", "sha256": "not readable", "note": "no Ollama manifest",
            "matches_ollama_manifest": None, "signed": "not listed", "signed_sha256": None,
        },
        {
            "name": "phi3-mini", "engine": "ollama", "size_gb": 2.2, "quantization": "Q4_0",
            "status": "available", "sha256": DIGEST_B, "matches_ollama_manifest": False,
            "signed": "listed", "signed_sha256": DIGEST_A,
        },
    ]  # fmt: skip
    result["models"]["manifest"].update(
        state="verified", signer=DIGEST_B, signed_at="2026-12-01T10:00:00Z"
    )
    result["gateway"]["agents"][0]["models_signed"] = ["llama3-8b"]


def test_models_shows_the_manifest_the_models_and_each_agents_budget(chromium, running):
    rich(running)
    context, page = open_last(
        chromium,
        running,
        "Models and budgets",
        edits=[("**/api/models", stocked_models)],
    )
    try:
        page.wait_for_selector("table[aria-label='Models'] tbody tr")
        manifest = ledger(page, "Signed model manifest")
        assert "Verified" in manifest and "2026-12-01 10:00:00 UTC" in manifest
        assert "Required by environment\nNo" in manifest
        assert (
            f"starting {DIGEST_B[:8]}, ending {DIGEST_B[-8:]}"
            in page.locator(
                "section:has(h2:text-is('Signed model manifest')) .hash"
            ).text_content()
        )
        main = page.locator("main").inner_text()
        assert "No hash is compared with a digest a vendor published." in main
        assert (
            "The signed digest is the digest the engine reports for the model: for "
            "Ollama its model digest, not the file's; for llama.cpp and vLLM the "
            "file's. The two are not compared here. The gateway compares the signed "
            "digest with the engine's at each selection, but only while a key is "
            "pinned."
        ) in main
        assert "Of them in the signed manifest" in main
        page.set_viewport_size({"width": 1440, "height": 900})
        wrap = page.locator("div.tablewrap[aria-label='Models']")
        assert wrap.evaluate("e => e.scrollWidth <= e.clientWidth")
        assert page.locator(
            "table[aria-label='Models'] .num", has_text="4.7 GB"
        ).first.evaluate("e => e.getBoundingClientRect().height < 24")
        rows = page.locator("table[aria-label='Models'] tbody tr")
        assert rows.count() == 3
        first, second, third = (rows.nth(i).inner_text() for i in range(3))
        assert "llama3-8b" in first and "4.7 GB" in first and "Yes" in first
        assert "Listed" in first
        assert "Not readable" in second and "no Ollama manifest" in second
        assert "No file hashed" in second and "Not listed" in second
        assert "Does not match" in third
        assert rows.nth(2).locator(".b-fail").count() == 1
        budget = page.locator("table[aria-label='Budgets'] tbody tr")
        assert budget.count() == 1
        row = budget.first.inner_text()
        assert "Reviewer" in row and "1 of 3" in row and "60" in row and "4" in row
        assert "llama3-8b: 100,000 tokens a day" in row
        meter = budget.first.locator("meter")
        assert (
            meter.get_attribute("aria-label")
            == "Tokens today for Reviewer, 1,200 of 400,000"
        )
        assert re.search(r"Day ends 00:00 UTC \(\d\d:\d\d your local time\)\.", main)
        assert page.get_by_role("link", name="Reviewer").get_attribute("href") == (
            "/agents/Reviewer"
        )
        gateway = ledger(page, "Gateway")
        assert "Off" in gateway and "ollama" in gateway and "127.0.0.1:11434" in gateway
        assert "UTC day" in gateway and "60 s" in gateway
        assert (
            "no Ollama" not in page.locator("table[aria-label='Budgets']").inner_text()
        )
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_models_says_what_it_does_not_hold_and_what_is_old(chromium, running):
    rich(running)

    def old_meter(result):
        result["budgets"]["Reviewer"]["day"] = "2020-01-01"

    context, page = open_last(
        chromium, running, "Models and budgets", edits=[("**/api/models", old_meter)]
    )
    try:
        page.wait_for_selector("table[aria-label='Budgets'] tbody tr")
        assert "No model is registered." in page.locator("main").inner_text()
        assert (
            "The device clock and the kernel disagree on the day (meter day 2020-01-01)"
            in page.locator("table[aria-label='Budgets']").inner_text()
        )
        assert "No key pinned" in ledger(page, "Signed model manifest")
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_models_says_the_registry_was_not_read_and_the_meter_holds_no_count(
    chromium, running
):
    rich(running)

    def no_meter(result):
        result["budgets"] = {}
        result["models"].update(readable=False, error="registry.json is not JSON")

    context, page = open_last(
        chromium, running, "Models and budgets", edits=[("**/api/models", no_meter)]
    )
    try:
        page.wait_for_selector("table[aria-label='Budgets'] tbody tr")
        main = page.locator("main").inner_text()
        assert "The gateway is off and its meter holds no count." in main
        assert (
            "No meter reading"
            in page.locator("table[aria-label='Budgets']").inner_text()
        )
        assert "The model registry was not read: registry.json is not JSON." in main
        assert page.locator("table[aria-label='Budgets'] meter").count() == 0
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_models_draws_values_the_kernel_did_not_write_as_text(chromium, running):
    rich(running)

    def hostile(result):
        result["models"]["items"] = [
            {
                "name": "evil\u202emodel<b>x</b>", "engine": "ollama", "size_gb": 1,
                "quantization": "Q4", "status": "available", "sha256": "<img src=x>",
                "matches_ollama_manifest": None, "signed": "<script>", "signed_sha256": "zz",
            }
        ]  # fmt: skip
        result["gateway"]["agents"].append(
            {
                "name": "a b/../<i>", "models_named": ["m\u200b"], "models_signed": None,
                "tokens_per_day": "many", "requests_per_minute": None, "model_limits": {},
            }
        )  # fmt: skip
        result["budgets"]["a b/../<i>"] = {"day": TODAY, "tokens": 5, "requests": 1}

    context, page = open_last(
        chromium, running, "Models and budgets", edits=[("**/api/models", hostile)]
    )
    try:
        page.wait_for_selector("table[aria-label='Models'] tbody tr")
        models = page.locator("table[aria-label='Models']")
        assert "evil\\u202Emodel<b>x</b>" in models.inner_text()
        assert models.locator("b, img, script").count() == 0
        assert models.locator(".hash").count() == 0
        assert "Not readable" in models.inner_text()
        budgets = page.locator("table[aria-label='Budgets']")
        assert "No page for this name" in budgets.inner_text()
        assert budgets.locator("a").count() == 1  # Reviewer only
        assert "m\\u200B" in budgets.inner_text()
        assert budgets.locator("meter").count() == 1
        assert "limit not available" in budgets.inner_text()
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def evidence_digest(result):
    """The digest the kernel records for an evidence result: SHA-256 of the
    result without its sha256 field, as JSON with sorted keys and compact
    separators."""
    body = {k: v for k, v in result.items() if k != "sha256"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def export_panel(page):
    return page.locator("section:has(h2:text-is('Exports'))")


def test_aibom_gives_the_facts_as_returned_and_names_what_it_does_not_hold(
    chromium, running
):
    rich(running)
    context, page = open_last(chromium, running, "AI-BOM and exports")
    try:
        page.wait_for_selector("table[aria-label='Agents in the AI-BOM'] tbody tr")
        first = ledger(page, "What the kernel holds")
        assert "Yes, every source was read" in first and KERNEL_VERSION in first
        agents = page.locator("table[aria-label='Agents in the AI-BOM'] tbody tr")
        assert agents.count() == 4
        reviewer = agents.filter(has_text="Reviewer").inner_text()
        assert "Checks" in reviewer and "Alice" in reviewer and "mail" in reviewer
        assert agents.filter(has_text="Tampered").locator(".b-fail").count() == 1
        tools = page.locator("table[aria-label='Tools in the AI-BOM'] tbody tr")
        assert tools.count() == 3
        assert "Reviewer" in tools.filter(has_text="mail").inner_text()
        console = page.locator("section:has(h2:text-is('Console'))").inner_text()
        assert "Held by the kernel" in console
        assert (
            "Reported by the console process; the kernel does not check these"
            in console
        )
        assert "OpenSSL 3" in console and "0.1.0" in console
        digest = hashlib.sha256((UI / "asset-manifest.json").read_bytes()).hexdigest()
        shown = page.locator(
            "section:has(h2:text-is('Console')) dt:text-is('UI asset manifest SHA-256') + dd .hash"
        ).text_content()
        assert f"starting {digest[:8]}, ending {digest[-8:]}" in shown
        sentence = page.locator(
            "section:has(h2:text-is('Console')) p.sub.pad"
        ).inner_text()
        assert sentence.startswith("No value held for: ")
        assert "Front-end SBOM" in sentence and "Package lock SHA-256" in sentence
        assert "UI asset manifest SHA-256" not in sentence
        assert (
            console.count("No value held") == 2
        )  # the certificate in the settings, and the one sentence
        assert "Test login\nOff" in console
        assert "SP 800-171" not in page.locator("main").inner_text()
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_aibom_says_when_the_console_process_report_was_not_read(chromium, running):
    rich(running)

    def unread(result):
        reported = result["console"]["reported_by_the_console_process"]
        reported.update(read=False, reason="the log is locked")

    context, page = open_last(
        chromium, running, "AI-BOM and exports", edits=[("**/api/aibom", unread)]
    )
    try:
        page.wait_for_selector("table[aria-label='Agents in the AI-BOM'] tbody tr")
        strip = page.locator("section:has(h2:text-is('Console')) .strip").inner_text()
        assert strip.startswith("Reported by the console process")
        assert "the audit log could not be read for it (the log is locked)." in strip
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_aibom_says_when_the_newest_hello_was_not_taken(chromium, running):
    rich(running)

    def untaken(result):
        reported = result["console"]["reported_by_the_console_process"]
        reported.update(
            read=True, reason="the newest hello does not verify under the audit key"
        )

    context, page = open_last(
        chromium, running, "AI-BOM and exports", edits=[("**/api/aibom", untaken)]
    )
    try:
        page.wait_for_selector("table[aria-label='Agents in the AI-BOM'] tbody tr")
        strip = page.locator("section:has(h2:text-is('Console')) .strip").inner_text()
        assert strip == (
            "Reported by the console process: the newest hello does not verify "
            "under the audit key, so nothing is shown from it."
        )
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_aibom_says_when_the_log_holds_no_hello_as_a_note_and_not_a_caution(
    chromium, running
):
    rich(running)

    def none_held(result):
        reported = result["console"]["reported_by_the_console_process"]
        reported.update(read=True, reason="no hello in the last 8 MiB of the log")

    context, page = open_last(
        chromium, running, "AI-BOM and exports", edits=[("**/api/aibom", none_held)]
    )
    try:
        page.wait_for_selector("table[aria-label='Agents in the AI-BOM'] tbody tr")
        section = page.locator("section:has(h2:text-is('Console'))")
        assert section.locator(".strip").count() == 0
        note = section.locator("p.sub.pad", has_text="hold no hello").inner_text()
        assert note.startswith("Reported by the console process: the last 8 MiB")
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_aibom_says_which_source_was_not_read_and_shows_the_json_by_keyboard(
    chromium, running
):
    rich(running)

    def partial(result):
        result["complete"] = False
        result["console"].update(readable=False, error="settings not read")

    context, page = open_last(
        chromium, running, "AI-BOM and exports", edits=[("**/api/aibom", partial)]
    )
    try:
        page.wait_for_selector("table[aria-label='Agents in the AI-BOM'] tbody tr")
        first = ledger(page, "What the kernel holds")
        assert "Not complete" in first
        assert "Not read: the console's settings (settings not read)." in first
        assert (
            page.locator(
                "section:has(h2:text-is('What the kernel holds')) .b-caution"
            ).count()
            == 1
        )
        assert page.get_by_text("Model signing").count() >= 1
        button = page.locator("main button.disclose")
        assert re.match(r"View as JSON \(\d", button.inner_text())
        button.focus()
        assert button.get_attribute("aria-expanded") == "false"
        page.keyboard.press("Enter")
        region = page.get_by_role("region", name="AI-BOM JSON text")
        region.wait_for()
        assert button.get_attribute("aria-expanded") == "true"
        assert '"generated_at"' in region.inner_text()
        assert region.evaluate("e => e.tabIndex") == 0
        page.keyboard.press("Space")
        assert region.count() == 0
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_the_evidence_export_is_a_same_origin_download_that_carries_related_requirements(
    chromium, running, tmp_path
):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "AI-BOM and exports")
        panel = export_panel(page)
        panel.wait_for()
        page.wait_for_selector("main span.sub:text-matches('Run posture first')")
        assert "Run posture first (none has run)." in panel.inner_text()
        assert page.get_by_role("link", name="Export evidence").count() == 0
        assert page.get_by_role("button", name="Export evidence").is_disabled()
        go(page, "Posture")
        run_posture(page)
        go(page, "AI-BOM and exports")
        link = page.get_by_role("link", name="Export evidence")
        link.wait_for()
        assert link.get_attribute("href") == "/api/export/evidence"
        assert link.get_attribute("download") == ""
        text = page.locator("main").inner_text()
        assert "related_requirements" in text and "related_requirements_note" in text
        assert "A result does not show a requirement is met" in text
        assert "the organization's assessment decides" in text
        assert "800-171" not in text
        with page.expect_download() as taken:
            link.click()
        download = taken.value
        assert re.fullmatch(
            r"evidence-[A-Za-z0-9._-]{1,16}-\d{8}T\d{6}Z\.json",
            download.suggested_filename,
        )
        body = json.loads(Path(download.path()).read_text())
        result = body["result"]
        assert body["ok"] is True and len(result["sha256"]) == 64
        assert result["sha256"] == evidence_digest(result)
        checks = result["posture"]["checks"]
        assert checks and all(
            isinstance(c["related_requirements"], list) for c in checks
        )
        empty = [c for c in checks if not c["related_requirements"]]
        assert all(c["related_requirements_note"] for c in empty)
        assert any(c["related_requirements"] for c in checks)
        assert result["aibom"]["generated_at"] and "audit_anchor" in result
        recorded = api(page, "/api/audit?action=console_export")[1]["result"]["entries"]
        assert len(recorded) == 1 and recorded[0]["details"]["what"] == "evidence"
        assert recorded[0]["details"]["sha256"] == result["sha256"]
        shown = export_panel(page).locator(".hashfull .sr-only")
        shown.wait_for(state="attached")
        assert shown.text_content() == result["sha256"]
        notice = export_panel(page).inner_text()
        assert "console_export" in notice and "Export asked for at" in notice
        assert page.get_by_role("link", name="Export evidence").count() == 0
        assert page.get_by_role("button", name="Export evidence").is_disabled()
        href = page.get_by_role("link", name="Open those entries in the audit log")
        assert "action=console_export" in href.get_attribute("href")
        no_violations(page)
    finally:
        context.close()


def test_the_evidence_route_answers_a_page_read_as_an_attachment_under_the_policy(
    chromium, running
):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Posture")
        run_posture(page)
        seen = page.evaluate(
            """async () => {
              const reply = await fetch("/api/export/evidence", {credentials: "same-origin"});
              const headers = {};
              reply.headers.forEach((v, k) => { headers[k] = v; });
              return [reply.status, headers, await reply.json()];
            }"""
        )
        status, headers, body = seen
        assert status == 200
        assert re.fullmatch(
            r'attachment; filename="evidence-[A-Za-z0-9._-]{1,16}-\d{8}T\d{6}Z\.json"',
            headers["content-disposition"],
        )
        assert headers["content-security-policy"] == CSP
        assert headers["content-type"].startswith("application/json")
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        checks = body["result"]["posture"]["checks"]
        assert checks and all("related_requirements" in c for c in checks)
        again = api(page, "/api/export/evidence")
        assert again[0] == 429 and again[1]["reason"] == "rate"
        no_violations(page)
    finally:
        context.close()


def test_the_export_is_started_from_the_keyboard_by_an_operator(chromium, running):
    rich(running)
    context, page = open_console(chromium, running, "alice")
    try:
        go(page, "Posture")
        run_posture(page)
        go(page, "AI-BOM and exports")
        link = page.get_by_role("link", name="Export evidence")
        link.focus()
        with page.expect_download() as taken:
            page.keyboard.press("Enter")
        assert taken.value.suggested_filename.startswith("evidence-")
        no_violations(page)
    finally:
        context.close()


def test_the_export_is_not_offered_to_a_viewer_and_the_route_refuses_it(
    chromium, running
):
    rich(running)
    context, page = open_console(chromium, running, "bob")
    try:
        go(page, "AI-BOM and exports")
        panel = export_panel(page)
        panel.wait_for()
        assert "An operator can export evidence." in panel.inner_text()
        assert page.get_by_role("link", name="Export evidence").count() == 0
        assert page.get_by_role("button", name="Export evidence").count() == 0
        status, body = api(page, "/api/export/evidence")
        assert (status, body.get("reason")) == (403, "role"), body
        for name in ("Models and budgets", "Settings"):
            go(page, name)
            assert page.locator("main a[download]").count() == 0
            assert page.locator("main input, main select, main textarea").count() == 0
        no_violations(page)
    finally:
        context.close()


def test_an_old_posture_report_holds_the_export_back_and_says_how_old(
    chromium, running
):
    rich(running)

    def old(result):
        result.pop("available", None)
        result.update(generated_at="2026-12-17T10:00:00Z", age_seconds=1380, stale=True)
        result.update(
            checks=[{"name": "air_gap", "status": "pass", "reason": "on", "environment": None}],
            ok=True, passed=1, failed=0, unverified=0, not_applicable=0, environment="pid 1",
        )  # fmt: skip

    context, page = open_last(
        chromium, running, "AI-BOM and exports", edits=[("**/api/posture", old)]
    )
    try:
        panel = export_panel(page)
        panel.wait_for()
        page.wait_for_selector("main span.sub:text-matches('Run posture first')")
        assert "Run posture first (last run 23 min ago)." in panel.inner_text()
        assert page.get_by_role("link", name="Export evidence").count() == 0
        page.get_by_role("link", name="Open Posture").click()
        page.wait_for_selector("main h1:text-is('Posture')")
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def with_settings(result):
    result["crls"] = [
        {
            "issuer": DIGEST_A, "number": 7, "this_update": "2026-12-17T08:00:00Z",
            "next_update": "2099-01-01T00:00:00Z", "fresh": False, "revoked": 3,
        },
        {
            "issuer": DIGEST_B, "number": 2, "this_update": "2026-12-17T08:00:00Z",
            "next_update": "2099-01-01T00:00:00Z", "fresh": True, "revoked": 0,
        },
    ]  # fmt: skip
    result["settings"]["session"]["tls12_for_rsa_cards"] = True
    result["settings"]["test_login"] = True
    result["settings"]["banner"] = "Line one\nLine two\u202e"
    result["settings"]["server_cert_sha256"] = DIGEST_A
    result["settings"]["crl_max_age_hours"] = 24 * 365


def test_settings_gives_each_section_with_its_version_and_changes_nothing(
    chromium, running
):
    rich(running)
    context, page = open_last(chromium, running, "Settings")
    try:
        page.wait_for_selector("table[aria-label='Console roles'] tbody tr")
        main = page.locator("main").inner_text()
        for title in (
            "Access",
            "Session",
            "Banner and marking",
            "Server certificate",
            "Roles",
            "Trust: certificate authorities",
            "Trust: revocation lists",
            "Test login",
            "History",
        ):
            assert page.locator(f"main h2:text-is('{title}')").count() == 1, title
        assert page.locator(
            "section:has(h2:text-is('Access')) .panel-meta"
        ).inner_text() == ("In force: version 2")
        assert re.search(r"Version 2, change \w+", main)
        assert "127.0.0.1:" in ledger(page, "Access") and "None listed" in ledger(
            page, "Access"
        )
        session = ledger(page, "Session")
        assert (
            "5 min" in session
            and "8 h 0 min" in session
            and "TLS 1.2 for RSA cards\nOff" in session
        )
        assert "CUI" in ledger(page, "Banner and marking")
        assert (
            "Authorized use only."
            in page.get_by_role("region", name="Text as set").inner_text()
        )
        roles = page.locator("table[aria-label='Console roles'] tbody tr")
        assert (
            roles.count() == 4
            and "console-operator" in roles.filter(has_text="alice").inner_text()
        )
        ca = page.locator("table[aria-label='Certificate authorities'] tbody tr")
        assert "Test Root" in ca.inner_text() and "Enabled" in ca.inner_text()
        crl = page.locator("table[aria-label='Revocation lists'] tbody tr")
        assert crl.count() == 1 and "Not fresh" not in crl.inner_text()
        assert re.search(r"\b\d+ h\b", crl.inner_text())
        assert "Off" in ledger(page, "Test login")
        history = page.locator("table[aria-label='Settings history'] tbody tr")
        assert history.count() == 2 and history.first.inner_text().startswith("2")
        assert "SP 800-171" not in main and "800-171" not in main
        assert (
            page.locator("main input, main select, main textarea, main form").count()
            == 0
        )
        assert page.locator(
            "main button:not(.btn.icon):not(.disclose)"
        ).all_inner_texts() == ["Refresh"]
        commands = page.locator(".cmd pre").all_inner_texts()
        assert commands == [
            "ns-bos changes draft console.access --by USER --set PATH=JSON",
            "ns-bos changes draft console.session --by USER --set PATH=JSON",
            "ns-bos changes draft console.trust --by USER --set PATH=JSON",
            "ns-bos changes draft console.roles --by USER --set PATH=JSON",
            "ns-bos changes sign ID",
            "ns-bos changes approve ID",
            "ns-bos changes apply ID",
            "ns-bos changes confirm ID",
            "ns-bos console crl import FILE",
        ]
        drawn = page.locator(".cmd pre var.ph").all_inner_texts()
        assert drawn == ["USER", "PATH=JSON"] * 4 + ["ID"] * 4 + ["FILE"]
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_settings_marks_a_stale_list_a_test_login_and_tls_12_and_hides_nothing(
    chromium, running
):
    rich(running)
    context, page = open_last(
        chromium, running, "Settings", edits=[("**/api/settings", with_settings)]
    )
    try:
        page.wait_for_selector("table[aria-label='Revocation lists'] tbody tr")
        crl = page.locator("table[aria-label='Revocation lists'] tbody tr")
        assert crl.count() == 2
        assert crl.nth(0).locator(".b-fail", has_text="Not fresh").count() == 1
        assert "0 h" in crl.nth(0).inner_text()
        assert crl.nth(1).locator(".b-caution").count() == 0
        assert (
            page.locator("section:has(h2:text-is('Session')) .b-caution").count() == 1
        )
        assert (
            page.locator("section:has(h2:text-is('Test login')) .b-fail").count() == 1
        )
        commands = page.locator(".cmd pre").all_inner_texts()
        assert commands[-1] == "ns-bos console test-login disable"
        banner = page.get_by_role("region", name="Text as set").inner_text()
        assert banner == "Line one\nLine two\\u202E"
        full = page.locator("section:has(h2:text-is('Server certificate')) .hashfull")
        assert full.locator(".sr-only").text_content() == DIGEST_A
        assert full.locator("span[aria-hidden]").count() == 16
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_settings_marks_a_list_with_under_48_hours_left(chromium, running):
    rich(running)

    def soon(result):
        result["crls"][0].update(
            this_update="2026-12-17T08:00:00Z", next_update="2026-12-19T00:00:00Z"
        )
        result["settings"]["crl_max_age_hours"] = 24 * 365

    context, page = open_last(
        chromium, running, "Settings", edits=[("**/api/settings", soon)]
    )
    try:
        page.wait_for_selector("table[aria-label='Revocation lists'] tbody tr")
        crl = page.locator("table[aria-label='Revocation lists'] tbody tr")
        assert crl.locator(".b-caution", has_text="Under 48 hours left").count() == 1
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_settings_draws_values_the_kernel_did_not_write_as_text(chromium, running):
    rich(running)

    def hostile(result):
        result["settings"]["allow"] = ["net-a/8<script>", "::1"]
        result["settings"]["roles"] = {"<b>u</b>": ["console-viewer\u200b"], "x": []}
        result["settings"]["marking"] = "CUI\u202e"
        result["settings"]["server_cert_sha256"] = "not a digest"
        result["cas"] = [
            {"sha256": "<i>", "subject": "CN=<b>x</b>\u202e", "not_after": "never"}
        ]
        result["crls"] = [
            {
                "issuer": "<i>", "number": "n", "this_update": "x", "next_update": None,
                "fresh": True, "revoked": None,
            }
        ]  # fmt: skip
        result["history"] = [
            {
                "version": 2, "change": "<b>", "signers": [None, "a\u202eb"],
                "applied_at": "bad", "confirmed_at": None,
            }
        ]  # fmt: skip

    context, page = open_last(
        chromium, running, "Settings", edits=[("**/api/settings", hostile)]
    )
    try:
        page.wait_for_selector("table[aria-label='Console roles'] tbody tr")
        main = page.locator("main")
        assert main.locator("b, i, script").count() == 0
        text = main.inner_text()
        assert "net-a/8<script>" in text and "<b>u</b>" in text
        assert "console-viewer\\u200B" in text and "CUI\\u202E" in text
        assert "No server certificate is named in the settings." in text
        assert "CN=<b>x</b>\\u202E" in text and "a\\u202Eb" in text
        assert main.locator(".hash").count() == 0
        assert (
            main.locator("table[aria-label='Certificate authorities'] .b-fail").count()
            == 0
        )
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_the_last_three_pages_have_no_accessibility_violation_in_either_scheme(
    chromium, running, scheme
):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        edited(page, "**/api/models", stocked_models)
        edited(page, "**/api/settings", with_settings)
        go(page, "Posture")
        run_posture(page)
        for name in LAST_PAGES:
            reach_last(page, name)
            assert axe_problems(page, scheme) == [], (name, scheme)
        go(page, "AI-BOM and exports")
        page.get_by_role("button", name=re.compile("^View as JSON")).click()
        page.get_by_role("region", name="AI-BOM JSON text").wait_for()
        assert axe_problems(page, scheme) == []
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_the_last_three_pages_do_not_scroll_sideways_at_320_px(chromium, running):
    rich(running)
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        page.set_viewport_size({"width": 320, "height": 700})
        page.wait_for_selector("#accept")
        page.click("#accept")
        page.wait_for_selector("header.topbar")
        edited(page, "**/api/models", stocked_models)
        edited(page, "**/api/settings", with_settings)
        go(page, "Posture")
        run_posture(page)
        for name in LAST_PAGES:
            reach_last(page, name)
            wide, client = reflows(page)
            assert wide <= client, (name, wide, client)
        go(page, "AI-BOM and exports")
        page.get_by_role("link", name="Export evidence").wait_for()
        wide, client = reflows(page)
        assert wide <= client, ("AI-BOM with the export offered", wide, client)
        page.get_by_role("button", name=re.compile("^View as JSON")).click()
        wide, client = reflows(page)
        assert wide <= client, ("AI-BOM with its JSON", wide, client)
        assert axe_problems(page, "light") == []
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_a_refused_read_leaves_the_last_values_on_each_of_the_last_three_pages_and_says_so(
    chromium, running
):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        for name in LAST_PAGES:
            reach_last(page, name)
            page.route(
                re.compile(r"/api/(models|aibom|settings)$"),
                lambda route: route.fulfill(
                    status=500, content_type="application/json",
                    body=json.dumps({"ok": False, "error": "failed"}),
                ),
            )  # fmt: skip
            page.get_by_role("button", name="Refresh").first.click()
            page.wait_for_selector("main .strip:text-matches('Not updated since')")
            assert (
                page.locator("main section.panel dl, main section.panel table").count()
                > 0
            )
            page.unroute(re.compile(r"/api/(models|aibom|settings)$"))
        no_violations(page)
    finally:
        context.close()


def test_the_tables_and_command_blocks_of_the_last_pages_are_reached_by_keyboard(
    chromium, running
):
    rich(running)
    context, page = open_last(
        chromium,
        running,
        "Models and budgets",
        edits=[("**/api/models", stocked_models)],
    )
    try:
        page.wait_for_selector("table[aria-label='Models'] tbody tr")
        for label in ("Models", "Budgets"):
            region = page.locator(f"div.tablewrap[aria-label='{label}']")
            region.focus()
            assert (
                page.evaluate("document.activeElement.getAttribute('aria-label')")
                == label
            )
        page.get_by_role("button", name="Refresh").focus()
        page.keyboard.press("Enter")
        page.wait_for_selector("table[aria-label='Models']")
        go(page, "Settings")
        page.wait_for_selector("table[aria-label='Console roles'] tbody tr")
        pre = page.locator(".cmd pre").first
        pre.focus()
        assert pre.evaluate("e => e === document.activeElement")
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.getAttribute('aria-label')") == (
            "Copy the command that drafts a console.access change"
        )
        no_violations(page)
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def filled(command, example=None):
    """A shown command with each placeholder replaced by a valid value."""
    given = example.replace("USER", "bob") if example else ""
    text = command.replace("USER --set PATH=JSON", f"alice {given}")
    return text.replace(" ID", " 0123456789abcdef").replace(" FILE", " crl.der")


def test_every_command_the_settings_page_shows_is_one_the_cli_takes(
    chromium, running, monkeypatch, tmp_path
):
    import shlex

    from core.kernel.data_plane import changes_cli, console_cli
    from core.kernel.data_plane import console_settings as cs

    rich(running)
    context, page = open_last(
        chromium, running, "Settings", edits=[("**/api/settings", with_settings)]
    )
    try:
        page.wait_for_selector("table[aria-label='Console roles'] tbody tr")
        page.evaluate(
            """() => {
              window.__copied = null;
              Object.defineProperty(navigator, "clipboard", {
                configurable: true,
                value: { writeText: async (text) => { window.__copied = text; } },
              });
            }"""
        )
        shown = []
        for block in page.locator(".cmd").all():
            text = block.locator("pre").inner_text()
            drawn = block.locator("var.ph").all_inner_texts()
            page.evaluate("window.__copied = null")
            block.locator("button").click()
            for _ in range(100):
                if page.evaluate("window.__copied") is not None:
                    break
                page.wait_for_timeout(50)
            copied = page.evaluate("window.__copied")
            assert copied is not None, text
            # what is copied ends before the part a person fills in, and each
            # word drawn as a placeholder lies in that part
            assert text.startswith(copied), (text, copied)
            rest = text[len(copied) :]
            assert all(word in rest for word in drawn), (rest, drawn)
            left = rest
            for word in drawn:
                left = left.replace(word, "", 1)
            assert left in ("", " --set "), (rest, drawn)
            examples = block.locator(
                "xpath=following-sibling::p[1]//code"
            ).all_inner_texts()
            shown.append((text, examples))
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()
    assert len(shown) == 10 and shown[-1][0] == "ns-bos console test-login disable"
    calls = []

    def recorder(name):
        def made(*args, **kwargs):
            calls.append((name, args, kwargs))
            return []

        return made

    monkeypatch.setattr(changes_cli, "read_code", lambda path: "123456")
    for name in ("draft", "sign", "apply_mark", "confirm"):
        monkeypatch.setattr(changes_cli, name, recorder(f"changes {name}"))
    monkeypatch.setattr(
        console_cli,
        "crl_import",
        lambda *a: (calls.append(("crl import", a, {})) or [], True),
    )
    monkeypatch.setattr(
        console_cli, "test_login_disable", recorder("test login disable")
    )
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    (tmp_path / "data").mkdir(exist_ok=True)
    expected = {
        "draft": "changes draft", "sign": "changes sign", "approve": "changes sign",
        "apply": "changes apply_mark", "confirm": "changes confirm", "crl": "crl import",
        "test-login": "test login disable",
    }  # fmt: skip
    runs = 0
    for text, examples in shown:
        for example in examples or [None]:
            argv = shlex.split(filled(text, example))
            area, rest = argv[1], argv[2:]
            calls.clear()
            module = changes_cli if area == "changes" else console_cli
            try:
                code = module.cli(["--data-dir", str(tmp_path / "data"), *rest], env)
            except SystemExit as stop:  # argparse refuses a command it cannot read
                raise AssertionError(f"the CLI refused to read: {argv}") from stop
            assert code == 0, argv
            assert len(calls) == 1, (argv, calls)
            name, args, _ = calls[0]
            assert name == expected[rest[0]], argv
            if rest[0] == "draft":
                _store, cls, ops, by = args[:4]
                assert cls == rest[1] and by == "alice" and len(ops) == 1
                for op in ops:
                    spec = cs.path_spec(op["path"])
                    assert spec is not None and spec[0] == cls, (cls, op)
                    problem = (
                        cs._list_problem(op["value"], spec[2], op["path"])
                        if spec[1] == "list"
                        else spec[2](op["value"])
                    )
                    assert problem is None, (op, problem)
            if rest[0] in ("sign", "approve"):
                role = "requester" if rest[0] == "sign" else "approver"
                assert args[2] == "0123456789abcdef" and args[3] == role
                assert args[-1] is False  # no --apply: applying is its own command
            runs += 1
    assert runs == 12


def test_a_budget_row_with_no_count_says_none_used_today(chromium, running):
    rich(running)

    def only_worker(result):
        result["budgets"] = {"Worker": {"day": TODAY, "tokens": 9, "requests": 1}}

    context, page = open_last(
        chromium, running, "Models and budgets", edits=[("**/api/models", only_worker)]
    )
    try:
        page.wait_for_selector("table[aria-label='Budgets'] tbody tr")
        row = page.locator("table[aria-label='Budgets'] tbody tr").inner_text()
        assert row.count("None used today (UTC)") == 2
        assert "No meter reading" not in row
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_an_unread_posture_report_is_said_to_be_unread_not_missing(chromium, running):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        page.route(
            "**/api/posture",
            lambda route: route.fulfill(
                status=500,
                content_type="application/json",
                body=json.dumps({"ok": False, "error": "failed"}),
            ),
        )
        go(page, "AI-BOM and exports")
        page.wait_for_selector("main span.sub:text-matches('could not be read')")
        text = export_panel(page).inner_text()
        assert "The posture report could not be read (failed)." in text
        assert "none has run" not in text
        assert page.get_by_role("link", name="Export evidence").count() == 0
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_the_recorded_digest_shown_is_this_operators_not_another_operators(
    chromium, running
):
    rich(running)

    def other_first(result):
        later = "2999-01-01T00:00:00Z"
        result["entries"].insert(
            0,
            {
                "offset": 0, "timestamp": later, "action": "console_export",
                "actor": "dave", "details": {"what": "evidence", "sha256": DIGEST_C},
            },
        )  # fmt: skip

    context, page = open_console(chromium, running)
    try:
        go(page, "Posture")
        run_posture(page)
        edited(page, re.compile(r"/api/audit\?action=console_export"), other_first)
        go(page, "AI-BOM and exports")
        link = page.get_by_role("link", name="Export evidence")
        link.wait_for()
        with page.expect_download() as taken:
            link.click()
        mine = json.loads(Path(taken.value.path()).read_text())["result"]["sha256"]
        shown = export_panel(page).locator(".hashfull .sr-only")
        shown.wait_for(state="attached")
        assert shown.text_content() == mine and mine != DIGEST_C
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


def test_an_export_the_kernel_did_not_record_is_said_to_be_refused_or_not_recorded(
    chromium, running
):
    rich(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Posture")
        run_posture(page)
        page.clock.install()
        edited(
            page,
            re.compile(r"/api/audit\?action=console_export"),
            lambda result: result.update(entries=[]),
        )
        go(page, "AI-BOM and exports")
        link = page.get_by_role("link", name="Export evidence")
        link.wait_for()
        with page.expect_download():
            link.click()
        panel = export_panel(page)
        for _ in range(40):
            page.clock.run_for(3000)
            page.wait_for_timeout(120)
            if "Export refused or not recorded" in panel.inner_text():
                break
        assert "Export refused or not recorded" in panel.inner_text()
        assert panel.locator(".hashfull").count() == 0
    finally:
        page.unroute_all(behavior="ignoreErrors")
        context.close()


# -- claims that hold on every page --------------------------------------------------------------

EVERY_PAGE = (
    "Overview", "Agents", "Approvals", "Audit log", "Posture",
    "AI-BOM and exports", "People and keys", "Models and budgets", "Settings",
)  # fmt: skip
FOCUSABLE = (
    "a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), "
    "select:not([disabled]), textarea:not([disabled]), [tabindex='0'], summary"
)


def settled(page, name):
    """Go to a page and wait until what the kernel gave it is drawn."""
    go(page, name)
    if name == "Overview":
        page.wait_for_selector("dl.ledger")
        # the paused agent's item is read from the kernel after the ledger, and
        # names its audit entry once that read comes back
        page.wait_for_selector("article pre")
        page.wait_for_selector("article p.ev a:text-matches('^entry ')")
    elif name in ("Agents", "Approvals", "People and keys"):
        page.wait_for_selector(
            "main .panel table, main .panel .state, main section.panel"
        )
    elif name in LAST_PAGES:
        page.wait_for_selector("main section.panel table, main section.panel dl")
        page.wait_for_selector("main .state.sub", state="detached")
    elif name == "Audit log":
        page.locator("table[aria-label='Audit entries']").wait_for()
    else:
        page.wait_for_selector("main section.panel")
        if page.get_by_role("button", name="Run posture").count():
            run_posture(page)
    page.wait_for_selector("main :text('Reading from the kernel')", state="detached")
    if name == "AI-BOM and exports":  # the offer follows a read of the posture report
        page.locator(
            "main a[href='/api/export/evidence'], main :text('An operator can export evidence.')"
        ).first.wait_for()
    quiet(page)


def words(page):
    """The words of the main region, each digit as 0. Clocks, ages and sizes
    move between two reads, so a token that is only a number, with at most a
    short unit, or a separator, is left out. A second login adds a session, so
    the plural is read as the singular."""
    text = page.locator("main").inner_text()
    return sorted(
        w
        for w in re.sub(r"\d", "0", text.replace("sessions", "session")).split()
        if not re.fullmatch(r"[0.,:/+-]*0[0.,:/+-]*[A-Za-z%]{0,3}|[·|]", w)
    )


CLIPPED = """() => [...document.querySelectorAll("main *")].filter((e) => {
  const s = getComputedStyle(e);
  if (e.clientWidth <= 1 || s.display === "inline") return false;
  const clips = ["hidden", "clip"].includes(s.overflowX) || s.textOverflow === "ellipsis";
  return clips && e.scrollWidth > e.clientWidth + 1;
}).map((e) => e.tagName + "." + e.className + " " + e.textContent.trim().slice(0, 40))"""


def clipped(page):
    """The elements of the main region whose text is cut at the edge of their
    box, each digit as 0. A box one pixel wide or less is a heading hidden
    visually on purpose and is not counted."""
    return Counter(re.sub(r"\d", "0", c) for c in page.evaluate(CLIPPED))


def frame_words(page):
    """The words of the header, the footer and the page list (opened when it is
    folded behind the Pages button), each digit as 0."""
    menu = page.get_by_role("button", name=re.compile(r"^Pages"))
    folded = menu.is_visible()
    if folded:
        menu.click()
    nav = page.get_by_role("navigation", name="Console pages").get_by_role("link")
    found = [
        *page.locator("header.topbar").inner_text().split(),
        *page.locator("footer").inner_text().split(),
        *nav.all_inner_texts(),
    ]
    if folded:
        menu.click()
    return sorted(re.sub(r"\d", "0", w) for w in found)


def outline(page):
    """The headings and the named controls of the main region that are drawn,
    each digit as 0, with their counts."""
    found = page.evaluate(
        """() => [...document.querySelectorAll("main h1, main h2, main h3, main h4, main a[href], main button, main input, main select")]
          .filter((e) => e.getBoundingClientRect().width > 0)
          .map((e) => e.tagName + " " + (e.getAttribute("aria-label") || e.innerText || e.value || e.name || "").trim())"""
    )
    return Counter(re.sub(r"\d", "0", f) for f in found)


def every_page(page):
    """Each of the nine pages in turn, drawn, as (name)."""
    for name in EVERY_PAGE:
        settled(page, name)
        yield name


def page_session(chromium, running, user="alice", **options):
    """A context with the page's reports of its own messages and requests;
    `options` are context options (a viewport, a device scale)."""
    context = new_context(chromium, running, user, **options)
    page = context.new_page()
    page.add_init_script(WATCH)
    page.add_init_script(COUNT)
    heard = {"messages": [], "errors": [], "foreign": []}
    page.on("console", lambda m: heard["messages"].append(m.text))
    page.on("pageerror", lambda e: heard["errors"].append(str(e)))
    page.on(
        "request",
        lambda r: (
            heard["foreign"].append(r.url)
            if not r.url.startswith(f"https://{running.hosts}/")
            else None
        ),
    )
    page.goto(f"https://{running.hosts}/")
    log_in(page)
    return context, page, heard


def test_every_page_loads_from_the_console_with_the_kernels_data_and_no_policy_violation(
    chromium, running
):
    rich(running)
    context, page, heard = page_session(chromium, running)
    try:
        wanted = {
            "Overview": "Worker is paused",
            "Agents": "Archivist",
            "Approvals": "Reviewer",
            "Audit log": "runaway_tripped",
            "Posture": "runaway_trips",
            "AI-BOM and exports": "Worker",
            "People and keys": "bob",
            "Models and budgets": "llama3-8b",
            "Settings": "console",
        }
        for name in every_page(page):
            assert page.locator("main h1").first.inner_text() == name
            assert wanted[name] in page.locator("main").inner_text(), name
            assert page.evaluate("window.__violations") == [], name
        reach(page, "Agent")
        assert "Reviewer" in page.locator("main h1").inner_text()
        assert page.evaluate("window.__violations") == []
        assert not [
            m
            for m in heard["messages"]
            if "Content Security Policy" in m or "Trusted Type" in m
        ]
        assert heard["errors"] == [] and heard["foreign"] == []
    finally:
        context.close()


def test_every_page_stays_usable_and_clean_with_reduced_motion_and_forced_colours(
    chromium, running
):
    rich(running)
    context, page, _ = page_session(chromium, running)
    try:
        for name in every_page(page):
            pass  # the first pass draws what a later visit finds already read
        plain, shape = {}, {}
        for name in every_page(page):
            plain[name], shape[name] = words(page), outline(page)
        page.emulate_media(reduced_motion="reduce", forced_colors="active")
        assert page.evaluate("matchMedia('(forced-colors: active)').matches")
        assert page.evaluate("matchMedia('(prefers-reduced-motion: reduce)').matches")
        for name in every_page(page):
            # the same words, and no motion left on any element
            assert outline(page) == shape[name], name
            assert words(page) == plain[name], name
            assert (
                page.evaluate(
                    """() => [...document.querySelectorAll("*")].filter((e) => {
                  const s = getComputedStyle(e);
                  const long = (v) => v.split(",").some((t) => parseFloat(t) > 0.001);
                  return long(s.transitionDuration) || long(s.animationDuration);
                }).length"""
                )
                == 0
            ), name
            # a status keeps its shape: a border drawn in a system colour
            assert (
                page.evaluate(
                    """() => [...document.querySelectorAll(".badge")].filter((e) => {
                  const s = getComputedStyle(e);
                  return s.borderTopStyle === "none" || parseFloat(s.borderTopWidth) < 1;
                }).length"""
                )
                == 0
            ), name
            for scheme in ("light", "dark"):
                # axe reads the colours the page asks for, and the browser
                # replaces them with the user's palette in this mode
                assert axe_problems(page, scheme, skip=["color-contrast"]) == [], (
                    name,
                    scheme,
                )
        no_violations(page)
    finally:
        context.close()


def test_every_page_holds_its_content_at_200_percent_zoom(chromium, running):
    rich(running)
    context, page, _ = page_session(
        chromium, running, viewport={"width": 1280, "height": 900}
    )
    try:
        for name in every_page(page):
            pass  # the first pass draws what a later visit finds already read
        whole, shape, cut = {}, {}, {}
        for name in every_page(page):
            whole[name], shape[name], cut[name] = (
                words(page),
                outline(page),
                clipped(page),
            )
        frame = frame_words(page)
        # 200 percent of a 1280 pixel window: 640 CSS pixels at twice the density
        page.context.new_cdp_session(page).send(
            "Emulation.setDeviceMetricsOverride",
            {"width": 640, "height": 450, "deviceScaleFactor": 2, "mobile": False},
        )
        assert page.evaluate("[innerWidth, devicePixelRatio]") == [640, 2]
        assert frame_words(page) == frame
        for name in every_page(page):
            # every heading and every named control is still drawn
            assert outline(page) == shape[name], (
                name,
                dict(shape[name] - outline(page)),
                dict(outline(page) - shape[name]),
            )
            narrow = words(page)
            assert narrow == whole[name], (
                name,
                dict(Counter(whole[name]) - Counter(narrow)),
                dict(Counter(narrow) - Counter(whole[name])),
            )
            # no text is cut at its box that was whole in the wide window
            assert not (clipped(page) - cut[name]), (name, clipped(page) - cut[name])
            wide, client = reflows(page)
            assert wide <= client, (name, wide, client)
            # a control past the edge sits in a region that scrolls on its own
            assert (
                page.evaluate(
                    """() => [...document.querySelectorAll("main a[href], main button, main input")]
                  .filter((e) => {
                    const edge = document.documentElement.clientWidth + 1;
                    if (e.getBoundingClientRect().width === 0 || e.getBoundingClientRect().right <= edge) return false;
                    for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
                      if (["auto", "scroll"].includes(getComputedStyle(p).overflowX)) return false;
                    }
                    return true;
                  }).length"""
                )
                == 0
            ), name
            assert axe_problems(page, "light") == [], name
        no_violations(page)
    finally:
        context.close()


STOP = r"""async () => {
  await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
  const e = document.activeElement;
  if (!e || e === document.body) return null;
  window.__ids = window.__ids || new WeakMap();
  window.__els = window.__els || new Map();
  if (!window.__ids.has(e)) {
    window.__ids.set(e, window.__ids_next = (window.__ids_next || 0) + 1);
    window.__els.set(window.__ids.get(e), e);
  }
  // a row draws its ring on its first cell
  const ringed = e.tagName === "TR" && e.cells.length ? e.cells[0] : e;
  const s = getComputedStyle(ringed);
  const colour = s.outlineColor.match(/[\d.]+/g).map(Number);
  let back = ringed.parentElement;
  while (back && /^rgba\(.*, 0\)$|^transparent$/.test(getComputedStyle(back).backgroundColor)) back = back.parentElement;
  const r = e.getBoundingClientRect();
  const x = Math.min(Math.max(r.left + r.width / 2, 0), innerWidth - 1);
  const y = Math.min(Math.max(r.top + r.height / 2, 0), innerHeight - 1);
  const top = document.elementFromPoint(x, y);
  const region = e.closest("header, nav, main, aside, footer, [role=dialog], [role=alertdialog]");
  return {
    id: window.__ids.get(e),
    name: (e.getAttribute("aria-label") || e.textContent || e.tagName).trim().slice(0, 40),
    region: region ? region.tagName.toLowerCase() : "",
    skip: e.classList.contains("skip"),
    ring: [s.outlineStyle, s.outlineWidth, s.outlineColor].join(" "),
    ringStyle: s.outlineStyle,
    ringWidth: parseFloat(s.outlineWidth),
    ringAlpha: colour.length > 3 ? colour[3] : 1,
    ringOnBack: !!back && getComputedStyle(back).backgroundColor === s.outlineColor,
    shown: r.width > 0 && r.height > 0,
    covered: !(top && (e.contains(top) || top.contains(e))),
  };
}"""
# the ring of each element that was a stop, read again with focus away from it
UNFOCUSED = """async () => {
  document.activeElement.blur();
  await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
  return [...window.__els].map(([id, e]) => {
    const ringed = e.tagName === "TR" && e.cells.length ? e.cells[0] : e;
    const s = getComputedStyle(ringed);
    return [id, [s.outlineStyle, s.outlineWidth, s.outlineColor].join(" ")];
  });
}"""
UNREACHED = """(selector) => [...document.querySelectorAll(selector)].filter((e) => {
  const r = e.getBoundingClientRect();
  const s = getComputedStyle(e);
  return r.width > 0 && r.height > 0 && s.visibility !== "hidden"
    && !e.closest("[inert], [hidden], [aria-hidden=true]")
    && e.tabIndex >= 0 && !(window.__ids && window.__ids.has(e))
    // a group of toggles is one stop, and the arrow keys lead to the others
    && !(e.closest("[role=toolbar], [role=radiogroup]") && window.__ids
      && [...e.closest("[role=toolbar], [role=radiogroup]").querySelectorAll("button")]
        .some((b) => window.__ids.has(b)))
    // a row of a grid is one stop and the arrow keys lead on to the others and to
    // the controls in them
    && !(e.closest("table") && window.__ids
      && [...e.closest("table").rows].some((r) => window.__ids.has(r)));
}).map((e) => e.tagName + " " + (e.getAttribute("aria-label") || e.textContent || "").trim().slice(0, 40))"""


def expect_focus(locator):
    """Wait until the element holds focus."""
    from playwright.sync_api import expect

    expect(locator).to_be_focused()


def arrow_to(page, text):
    """Press ArrowDown until the focused menu item reads `text`."""
    for _ in range(12):
        if page.evaluate("document.activeElement.textContent") == text:
            return
        page.keyboard.press("ArrowDown")
    assert page.evaluate("document.activeElement.textContent") == text


def tab_through(page):
    """The skip link, which comes first in the document, and then each stop
    Tab makes until focus returns to a stop already made or leaves the
    document; one record for each stop."""
    page.keyboard.press(
        "Shift"
    )  # the last input is the keyboard's, so focus shows its ring
    first = page.evaluate(
        """(selector) => {
          const first = document.querySelector(selector);
          const positive = document.querySelectorAll("[tabindex]:not([tabindex='0']):not([tabindex^='-'])");
          if (!first.classList.contains("skip") || positive.length) return null;
          window.scrollTo(0, 0);
          first.focus();
          return true;
        }""",
        FOCUSABLE,
    )
    assert first, "the skip link is not the first stop, or a positive tabindex is used"
    stops, seen = [page.evaluate(STOP)], set()
    seen.add(stops[0]["id"])
    for _ in range(400):
        page.keyboard.press("Tab")
        stop = page.evaluate(STOP)
        if stop is None or stop["id"] in seen:
            break
        seen.add(stop["id"])
        stops.append(stop)
    return stops


def check_ring(stops, where):
    """Each stop shows a ring of at least 2 px, in a colour that is not clear
    and not the colour of what is behind it, and sits at the centre of what it
    shows, not under another element."""
    for stop in stops:
        assert stop["shown"], (where, stop)
        assert stop["ringStyle"] != "none" and stop["ringWidth"] >= 2, (where, stop)
        assert stop["ringAlpha"] > 0 and not stop["ringOnBack"], (where, stop)
        assert not stop["covered"], (where, stop)


def arrow_walk(page):
    """From a row of each grid and from a toggle of each group of toggles, the
    arrow keys reach every control the first rows and the group hold. Returns
    the number of controls that were expected."""
    expected = 0
    page.keyboard.press("Shift")
    for table in page.locator("main table[role='grid']").all():
        rows = table.locator("tbody tr[data-key]")
        for index in range(min(rows.count(), 10)):
            row = rows.nth(index)
            row.focus()
            row.evaluate("(r) => { window.__reach = new Set(); }")
            for _ in range(14):
                page.keyboard.press("ArrowRight")
                page.evaluate("() => window.__reach.add(document.activeElement)")
            missed = row.evaluate(
                """(r) => [...r.querySelectorAll("a[href], button, input")]
                  .filter((c) => c.tabIndex >= 0 && !window.__reach.has(c) && !c.closest("[hidden]"))
                  .map((c) => c.tagName + " " + (c.getAttribute("aria-label") || c.textContent).trim())"""
            )
            assert missed == [], missed
            expected += row.locator("a[href], button, input").count()
    for group in page.locator("main [role=toolbar], main [role=radiogroup]").all():
        buttons = group.locator("button")
        buttons.first.focus()
        group.evaluate("(g) => { window.__reach = new Set([document.activeElement]); }")
        for _ in range(buttons.count() + 1):
            page.keyboard.press("ArrowRight")
            page.evaluate("() => window.__reach.add(document.activeElement)")
        missed = group.evaluate(
            """(g) => [...g.querySelectorAll("button")].filter((b) => !window.__reach.has(b)).length"""
        )
        assert missed == 0
        expected += buttons.count()
    return expected


def check_walk(page, where, tally):
    """Tab through the page as it is drawn, then the arrows through each grid
    and group of toggles."""
    stops = tab_through(page)
    assert len(stops) > 10, where
    assert stops[0]["skip"], (where, stops[0])
    check_ring(stops, where)
    assert page.evaluate(UNREACHED, FOCUSABLE) == [], where
    tally.append(arrow_walk(page))
    # with focus away, the same elements show no such ring: it is the focus that draws it
    before = {s["id"]: s["ring"] for s in stops}
    for ident, ring in page.evaluate(UNFOCUSED):
        if ident in before:
            named = next(x for x in stops if x["id"] == ident)["name"]
            assert ring != before[ident], (where, named, ring)
    return stops


def test_every_control_of_every_page_is_reached_by_tab_or_arrows_with_a_ring_at_its_centre(
    chromium, running
):
    rich(running)
    context, page, _ = page_session(
        chromium, running, viewport={"width": 1280, "height": 720}
    )
    try:
        page.emulate_media(reduced_motion="reduce")
        tally = []
        for name in every_page(page):
            check_walk(page, name, tally)
        # the audit page with an entry open in its drawer, and one agent's page
        settled(page, "Audit log")
        page.locator(
            "tbody tr[data-key^='e-']", has_text="runaway_tripped"
        ).first.click()
        page.locator("aside h2").wait_for()
        stops = check_walk(page, "Audit log with an entry open", tally)
        assert "aside" in {s["region"] for s in stops}
        reach(page, "Agent")
        check_walk(page, "Agent", tally)
        assert sum(tally) > 20, tally  # the grids and toggles were walked
        no_violations(page)
    finally:
        context.close()


def test_focus_order_runs_from_the_skip_link_through_the_header_and_page_list_to_the_page(
    chromium, running
):
    rich(running)
    context, page, _ = page_session(chromium, running)
    try:
        stops = tab_through(page)
        assert stops[0]["skip"] and stops[0]["name"] == "Skip to main content"
        rank = {"": 0, "header": 1, "nav": 2, "main": 3, "aside": 3, "footer": 4}
        regions = [rank[s["region"]] for s in stops]
        assert regions == sorted(regions), [(s["region"], s["name"]) for s in stops]
        assert {"header", "nav", "main"} <= {s["region"] for s in stops}
        # the operator menu is the last stop of the header
        header = [s for s in stops if s["region"] == "header"]
        assert "Alice" in header[-1]["name"]
        # the skip link moves focus to the main region
        page.keyboard.press("Shift")
        page.evaluate("document.querySelector('.skip').focus()")
        page.keyboard.press("Enter")
        expect_focus(page.locator("#main"))
        no_violations(page)
    finally:
        context.close()


def test_the_operator_menu_and_the_action_list_work_from_the_keyboard_alone(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        menu = page.get_by_role("button", name=re.compile(r"Alice\s+console-operator"))
        menu.focus()
        page.keyboard.press("Enter")
        page.get_by_role("menu").wait_for()
        page.keyboard.press("Escape")
        page.get_by_role("menu").wait_for(state="detached")
        from playwright.sync_api import expect

        expect(menu).to_be_focused()
        page.keyboard.press("ArrowDown")
        page.get_by_role("menu").wait_for()
        items = page.get_by_role("menuitem").all_inner_texts()
        assert "Dark" in items and "Sign out" in items
        arrow_to(page, "Dark")
        page.keyboard.press("Enter")
        expect(page.locator("html")).to_have_attribute("data-theme", "dark")
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        box = page.get_by_role("combobox", name="Action")
        box.focus()
        page.keyboard.type("runaway")
        page.get_by_role("option", name="runaway_tripped").wait_for()
        page.keyboard.press("ArrowDown")
        page.keyboard.press("Enter")
        expect(box).to_have_value("runaway_tripped")
        page.keyboard.press("Tab")
        page.keyboard.press("Enter")
        page.wait_for_function("location.search.includes('runaway_tripped')")
        page.get_by_role("button", name="Alice", exact=False).focus()
        page.keyboard.press("Enter")
        arrow_to(page, "Sign out")
        page.keyboard.press("Enter")
        page.wait_for_selector("h1:text-is('Signed out')")
        no_violations(page)
    finally:
        context.close()


def test_the_consent_screen_and_the_sign_in_again_button_work_from_the_keyboard_alone(
    chromium, running
):
    context = new_context(chromium, running, "alice")
    try:
        page, _ = open_page(context, running)
        page.wait_for_selector("#accept")
        for _ in range(10):
            if page.evaluate("document.activeElement.id") == "accept":
                break
            page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.id") == "accept"
        page.keyboard.press("Enter")
        page.wait_for_selector("header.topbar")
        page.get_by_role("button", name="Alice", exact=False).focus()
        page.keyboard.press("Enter")
        arrow_to(page, "Sign out")
        page.keyboard.press("Enter")
        page.wait_for_selector("h1:text-is('Signed out')")
        for scheme in ("light", "dark"):
            assert axe_problems(page, scheme) == [], scheme
        again = page.get_by_role("button", name="Sign in again")
        again.focus()
        page.keyboard.press("Enter")
        page.wait_for_selector("#accept")
        no_violations(page)
    finally:
        context.close()


# -- the session limits in a browser ------------------------------------------------------------


def test_the_idle_warning_takes_focus_and_one_action_keeps_the_session_until_the_idle_end(
    chromium, running
):
    # fast_forward jumps the page's clock and fires each timer once, so the
    # page's polls do not pile up against the console's request rate
    context = new_context(chromium, running, "alice")
    try:
        page = context.new_page()
        page.add_init_script(WATCH)
        page.add_init_script(COUNT)
        page.clock.install()
        page.goto(f"https://{running.hosts}/")
        log_in(page)
        # a read that ends after the jump would count as an action
        quiet(page)
        # the default idle time is 300 s and the warning comes in the last 60
        page.clock.fast_forward(239000)
        assert page.get_by_role("alertdialog").count() == 0
        page.clock.run_for(2000)
        dialog = page.get_by_role("alertdialog", name="Signing out soon")
        dialog.wait_for()
        assert "Signing out in" in dialog.inner_text()
        assert page.evaluate("document.activeElement.textContent") == "Stay signed in"
        assert axe_problems(page, "light") == []
        with page.expect_response("**/api/session/activity") as kept:
            page.keyboard.press("Enter")
        assert kept.value.status == 200
        dialog.wait_for(state="detached")
        # the first end (300 s from the login) passes: the action extended it
        page.clock.fast_forward(100000)
        page.clock.run_for(2000)
        assert page.get_by_role("alertdialog").count() == 0
        assert page.locator("h1:text-is('Signed out')").count() == 0
        # no action for the whole idle time from that action ends it
        page.clock.fast_forward(250000)
        page.clock.run_for(2000)
        page.wait_for_selector("h1:text-is('Signed out')")
        assert (
            "Signed out after a period without activity."
            in page.locator("main").inner_text()
        )
        no_violations(page)
    finally:
        context.close()


def test_a_session_at_the_end_of_its_lifetime_is_ended_at_the_next_call_in_the_browser(
    chromium, running
):
    context, page = open_console(chromium, running)
    try:
        assert api(page, "/api/overview")[0] == 200
        running.site.clock.advance(8 * 3600 + 1)
        page.get_by_role("button", name="Refresh").click()
        page.wait_for_selector("h1:text-is('Signed out')")
        status, _ = api(page, "/api/overview")
        assert status == 403
        closed = running.site.entries("console_session_closed")
        assert [e["details"]["reason"] for e in closed] == ["lifetime"]
        no_violations(page)
    finally:
        context.close()


# -- what the browser keeps ---------------------------------------------------------------------


def test_the_browser_keeps_nothing_beyond_the_theme_and_the_session_cookie(
    chromium, running
):
    rich(running)
    context, page, _ = page_session(chromium, running)
    page.evaluate(
        "Clipboard.prototype.writeText = function (t) { window.__copied = t; return Promise.resolve(); }"
    )
    kept = """async () => ({
      local: Object.keys(localStorage),
      session: Object.keys(sessionStorage),
      databases: (await indexedDB.databases()).map((d) => d.name),
      caches: await caches.keys(),
      workers: (await navigator.serviceWorker.getRegistrations()).length,
      cookie: document.cookie,
    })"""
    try:
        for name in every_page(page):
            pass
        page.get_by_role("button", name=re.compile("^Copy"), exact=False).first.click()
        empty = {
            "local": [], "session": [], "databases": [], "caches": [],
            "workers": 0, "cookie": "",
        }  # fmt: skip
        assert page.evaluate(kept) == empty
        page.get_by_role("button", name="Alice", exact=False).click()
        page.get_by_role("menuitem", name="Dark").click()
        assert page.evaluate(kept) == {**empty, "local": ["nsbos.theme"]}
        assert [c["name"] for c in context.cookies()] == [COOKIE]
        assert page.evaluate("localStorage.getItem('nsbos.theme')") == "dark"
    finally:
        context.close()


# -- copy buttons --------------------------------------------------------------------------------


def shown_for(button):
    """What the button's neighbour shows: ("command", (text, text without its
    placeholders)), ("full", text) or ("short", (head, tail))."""
    return button.evaluate(
        """(b) => {
          const cmd = b.closest(".cmd");
          if (cmd) {
            const pre = cmd.querySelector("pre");
            const first = pre.querySelector("var.ph");
            const range = document.createRange();
            range.setStart(pre, 0);
            if (first) range.setEndBefore(first); else range.selectNodeContents(pre);
            const before = range.toString();
            return ["command", [pre.textContent, before]];
          }
          const label = b.closest(".hlabel");
          if (label) {
            const parts = [...label.parentElement.querySelectorAll(".hashfull span[aria-hidden]")];
            return ["full", parts.map((p) => p.textContent).join("")];
          }
          const wrap = b.closest(".hash-wrap");
          if (!wrap) return ["other", b.getAttribute("aria-label") || b.textContent.trim()];
          const shown = [...wrap.querySelectorAll(".hash span[aria-hidden]")]
            .filter((p) => !p.classList.contains("ell")).map((p) => p.textContent);
          const half = shown.length / 2;
          return ["short", [shown.slice(0, half).join(""), shown.slice(half).join("")]];
        }"""
    )


def test_each_copy_button_copies_what_its_neighbour_shows(chromium, running):
    rich(running)
    context, page, _ = page_session(chromium, running)
    page.evaluate(
        "Clipboard.prototype.writeText = function (t) { window.__copied = t; return Promise.resolve(); }"
    )
    kinds, others = Counter(), set()

    def sweep(name):
        for button in page.get_by_role("button", name=re.compile("^Copy")).all():
            kind, shown = shown_for(button)
            page.evaluate("window.__copied = null")
            button.click()
            copied = page.evaluate("window.__copied")
            kinds[kind] += 1
            if kind == "command":
                # the command as drawn, or as far as the first word the person
                # replaces
                assert copied.strip() in {t.strip() for t in shown}, (
                    name, copied, shown,
                )  # fmt: skip
            elif kind == "full":
                assert copied == shown and len(copied) == 64, (name, copied)
            elif kind == "other":
                others.add(shown)
                # the entry as the kernel read it, which the drawer lays out
                assert json.loads(copied)["action"] == "runaway_tripped"
            else:
                head, tail = shown
                assert len(copied) == 64, (name, copied)
                assert copied.startswith(head) and copied.endswith(tail), name

    try:
        for name in every_page(page):
            if name == "Audit log":
                page.locator(
                    "tbody tr[data-key^='e-']", has_text="runaway_tripped"
                ).first.click()
                page.locator("aside h2").wait_for()
            sweep(name)
        # one agent that checks, and the paused one with its trip and commands
        for agent in ("Reviewer", "Worker"):
            go(page, "Agents")
            page.get_by_role("link", name=agent).first.click()
            page.wait_for_selector(f"h1 bdi:text-is('{agent}')")
            page.wait_for_selector(
                "section[aria-labelledby='ev-h'] .state:not(.sub), section[aria-labelledby='ev-h'] table"
            )
            quiet(page)
            sweep(f"the page of {agent}")
        assert set(kinds) >= {"command", "full", "short"}, kinds
        assert others == {"Copy entry as read (no MAC)"}, others
    finally:
        context.close()


# -- who may do what ----------------------------------------------------------------------------


def test_a_viewer_is_offered_no_operator_control_on_any_page_and_the_server_refuses_each(
    chromium, running
):
    rich(running)
    context, page, _ = page_session(chromium, running, "bob")
    try:
        for name in every_page(page):
            for control in ("Run posture", "Verify now", "Export evidence"):
                assert page.get_by_role("button", name=control).count() == 0, name
                assert page.get_by_role("link", name=control).count() == 0, name
        # the page's own session is the viewer's: a second login gives the token
        token = page.evaluate(
            """async () => {
              const banner = await (await fetch("/api/banner")).json();
              const reply = await (await fetch("/api/session", {
                method: "POST",
                headers: {"content-type": "application/json"},
                body: JSON.stringify({banner_sha256: banner.result.banner_sha256}),
              })).json();
              return reply.result.csrf_token;
            }"""
        )
        for method, path in (
            ("POST", "/api/posture/run"),
            ("POST", "/api/audit/verify"),
            ("GET", "/api/sessions"),
            ("GET", "/api/export/evidence"),
        ):
            status, body = api(
                page, path, method, {} if method == "POST" else None, token
            )
            assert (status, body.get("reason")) == (403, "role"), (path, body)
        no_violations(page)
    finally:
        context.close()


def test_a_test_login_session_is_read_only_in_the_page_and_at_the_server(
    chromium, site, tmp_path
):
    console_python()
    site.serve()
    site.hello()
    turn_on(site, "bob")
    running = RunningConsole(site, tmp_path).start()
    rich(running)
    try:
        context = new_context(chromium, running, None)
        try:
            page = context.new_page()
            page.add_init_script(WATCH)
            page.add_init_script(COUNT)
            page.goto(f"https://{running.hosts}/")
            page.wait_for_selector("#accept")
            page.fill("input", PIN)
            with page.expect_response("**/api/session/test") as login:
                page.click("#accept")
            token = login.value.json()["result"]["csrf_token"]
            page.wait_for_selector("header.topbar")
            for name in every_page(page):
                for control in ("Run posture", "Verify now", "Export evidence"):
                    assert page.get_by_role("button", name=control).count() == 0, name
                    assert page.get_by_role("link", name=control).count() == 0, name
            for method, path in (
                ("POST", "/api/posture/run"),
                ("POST", "/api/audit/verify"),
                ("GET", "/api/export/evidence"),
                ("GET", "/api/sessions"),
            ):
                status, body = api(
                    page, path, method, {} if method == "POST" else None, token
                )
                assert (status, body.get("reason")) == (403, "role"), (path, body)
        finally:
            context.close()
    finally:
        running.kill()


def test_a_browser_with_an_expired_certificate_gets_no_page_and_no_request_is_counted(
    chromium, running, tmp_path
):
    key = new_key("p256")
    cert = running.site.ca.issue(key.public_key(), cn="alice", days=-0.5)
    cert_path, key_path = tmp_path / "e.pem", tmp_path / "e.key"
    cert_path.write_bytes(pem(cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    assert refused_before_any_route(
        chromium, running, identity=(str(cert_path), str(key_path))
    )


def test_arrow_keys_move_down_the_audit_rows_without_opening_an_entry_until_enter(
    chromium, running
):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        rows = page.locator("tbody tr[data-key^='e-']")
        page.keyboard.press("Shift")
        rows.first.focus()
        keys = [page.evaluate("document.activeElement.dataset.key")]
        for _ in range(2):
            page.keyboard.press("ArrowDown")
            keys.append(page.evaluate("document.activeElement.dataset.key"))
        # each press moved to the next row, in the table, and no entry opened
        assert None not in keys and len(set(keys)) == 3, keys
        assert page.locator("aside").count() == 0
        page.keyboard.press("Enter")
        page.locator("aside h2").wait_for()
        from playwright.sync_api import expect

        expect(page.locator("aside h2")).to_be_focused()
        page.keyboard.press("Escape")
        page.wait_for_selector("aside", state="detached")
        expect(rows.locator(f"xpath=self::*[@data-key='{keys[-1]}']")).to_be_focused()
        no_violations(page)
    finally:
        context.close()


def test_the_copy_buttons_in_the_audit_rows_are_24_by_24_px(chromium, running):
    seed(running)
    context, page = open_console(chromium, running)
    try:
        go(page, "Audit log")
        page.locator("table[aria-label='Audit entries']").wait_for()
        for width in (1280, 320):
            page.set_viewport_size({"width": width, "height": 700})
            boxes = page.locator("tbody button[aria-label^='Copy']").evaluate_all(
                "bs => bs.map(b => { const r = b.getBoundingClientRect(); return [r.width, r.height]; })"
            )
            assert boxes and all(w >= 24 and h >= 24 for w, h in boxes), (width, boxes)
        no_violations(page)
    finally:
        context.close()


# -- what axe leaves undecided ---------------------------------------------------------------------

MEASURE = """async ([tags]) => {
  const paint = (text) => {
    const c = document.createElement("canvas").getContext("2d");
    c.fillStyle = text;
    c.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = c.getImageData(0, 0, 1, 1).data;
    return [r, g, b, a / 255];
  };
  const over = (top, under) => top.slice(0, 3).map((v, i) => v * top[3] + under[i] * (1 - top[3]));
  const light = (rgb) => {
    const [r, g, b] = rgb.map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const out = await axe.run(document, {runOnly: {type: "tag", values: tags}, elementRef: true});
  const measured = [];
  for (const rule of out.incomplete) {
    for (const node of rule.nodes) {
      const e = node.element;
      const s = getComputedStyle(e);
      // the layers behind the text, from the nearest one up to an opaque one
      let back = [255, 255, 255];
      const layers = [];
      for (let p = e; p; p = p.parentElement) {
        const c = paint(getComputedStyle(p).backgroundColor);
        if (c[3] > 0) layers.push(c);
        if (c[3] === 1) break;
      }
      for (const c of layers.reverse()) back = over(c, back);
      const fore = over(paint(s.color), back);
      const [hi, lo] = [light(fore), light(back)].sort((x, y) => y - x);
      const size = parseFloat(s.fontSize);
      const large = size >= 24 || (size >= 18.66 && Number(s.fontWeight) >= 700);
      measured.push([rule.id, e.className, (hi + 0.05) / (lo + 0.05), large]);
    }
  }
  return measured;
}"""


def test_what_axe_leaves_undecided_is_the_contrast_of_some_text_and_measures_as_passing(
    chromium, running
):
    rich(running)
    context, page, _ = page_session(
        chromium, running, viewport={"width": 1280, "height": 720}
    )
    undecided = Counter()
    try:
        page.evaluate(AXE.read_text())
        for scheme in ("light", "dark"):
            page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
            for name in [*every_page(page), "Agent"]:
                if name == "Agent":
                    reach(page, name)
                quiet(page)
                for rule, cls, ratio, large in page.evaluate(MEASURE, [AXE_TAGS]):
                    undecided[(rule, name)] += 1
                    assert ratio >= (3 if large else 4.5), (scheme, name, cls, ratio)
        # the rules axe cannot decide, as the pages are drawn at 1280 by 720: the
        # contrast of numbers in tables and meters, and nothing else
        assert {rule for rule, _ in undecided} <= {"color-contrast"}, undecided
        assert 0 < sum(undecided.values()) <= 80, undecided
    finally:
        context.close()
