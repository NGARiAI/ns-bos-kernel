"""The console's HTTP routes: what a browser may ask and the one kernel call
each makes.

No route changes governed state, reads a file named by a request or takes a
header as a fact about the connection. The peer address and the client
certificate come from the accepted connection (the `tls` extension the
protocol puts in the scope), never from a header. Every other path is 404.
"""

import asyncio
import base64
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from . import assets, guard, sessions
from .kernel_client import KernelDown, KernelRefused

UI_PATHS = (
    "/", "/login", "/overview", "/agents", "/agents/{name}", "/approvals", "/audit",
    "/posture", "/people", "/models", "/aibom", "/settings", "/sessions",
)  # fmt: skip
# Reasons after which the kernel does not hold the session.
ENDING = frozenset(
    {
        "no session", "session ended", "revoked", "revocation stale",
        "revocation missing", "chain", "certificate dates", "weak key",
        "not enrolled", "not named", "enrolment unchecked", "idle operator",
        "no console role", "test login off", "test login expired",
        "test login locked",
    }
)  # fmt: skip
UNAVAILABLE = frozenset(
    {"console off", "not hello", "not recorded", "held", "bind mismatch"}
)
LIMITED = frozenset({"busy", "rate"})
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_AUDIT_TEXT = ("action", "actor", "since", "until", "cursor")
# One kernel method for each read route.
READS = {
    "/api/overview": "overview",
    "/api/approvals": "approvals",
    "/api/agents": "agents",
    "/api/audit/state": "audit_state",
    "/api/posture": "posture",
    "/api/people": "people",
    "/api/models": "models",
    "/api/aibom": "aibom",
    "/api/settings": "settings",
    "/api/sessions": "sessions",
}
JOBS = {"/api/audit/verify": "audit_verify_start", "/api/posture/run": "posture_run"}


class BadBody(Exception):
    pass


class TooLarge(BadBody):
    """A body over the limit."""


def strict_json(raw: bytes):
    """The JSON in a body, with no key twice and no NaN or infinity."""

    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise BadBody
        return dict(items)

    def constant(_name):
        raise BadBody

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        raise BadBody from None


def _epoch(text) -> float | None:
    try:
        return (
            datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc)
            .timestamp()
        )
    except (TypeError, ValueError):
        return None


class Web:
    """The state the routes share: the kernel client, the sessions, the
    limiters, the files and the numbers the exit line reports."""

    def __init__(
        self, kernel, files, hosts, allow, random_bytes, pool, clock=time.monotonic
    ):
        self.kernel, self.files, self.hosts, self.allow = kernel, files, hosts, allow
        self.random_bytes, self.pool, self.clock = random_bytes, pool, clock
        self.sessions = sessions.SessionStore(clock)
        self.limits = guard.Limits(clock)
        self.test_login = False
        self.on_test_change = None
        self.request_seconds = guard.REQUEST_SECONDS
        self.open: set = set()
        self.pending: set = set()
        self.sources: dict[str, int] = {}
        self.context = None
        self.stats = {
            "connections": 0,
            "refused_connections": 0,
            "requests": 0,
            "slow_heads": 0,
        }

    # -- the kernel -------------------------------------------------------------

    async def call(self, method: str, **args):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self.pool, lambda: self.kernel.call(method, **args)
        )

    async def end(self, session, reason: str) -> None:
        """Drop a session here and tell the kernel, whose own answer does not
        matter: the session is gone from this side either way."""
        self.sessions.remove(session)
        try:
            await self.call("session_close", sid=session.sid, reason=reason)
        except (KernelDown, KernelRefused):
            pass

    async def on_cookie(self, request: Request, fingerprint):
        """The live session on this request's cookie when it is bound to this
        certificate, else None. A session bound to another certificate, or to
        none, is ended as `certificate changed`, as on every other route, and
        one that has run out is dropped: neither is this login's to replace."""
        old = self.sessions.get(request.cookies.get(sessions.COOKIE))
        if old is None:
            return None
        if old.expired(self.clock()):
            self.sessions.remove(old)
            return None
        if not old.bound_to(fingerprint):
            await self.end(old, "certificate changed")
            return None
        return old

    @staticmethod
    def replaces(old) -> str | None:
        """The id the kernel is asked to replace: the cookie's session, of
        either factor. The kernel ends it only for the same user, and records
        the close as `superseded`."""
        return None if old is None else old.sid

    def settle(self, old) -> None:
        """Drop the cookie's old session from this side once the kernel has
        opened the new one, so that one cookie holds one session. The kernel
        ends it in the same step when it is the same operator's; another
        operator's session is left to the kernel's own limits."""
        if old is not None:
            self.sessions.remove(old)

    # -- replies ----------------------------------------------------------------

    def reply(
        self, payload: dict, status: int = 200, mode: dict | None = None, headers=None
    ):
        body = {
            **payload,
            **(mode if mode is not None else {"test_mode": self.test_login}),
        }
        return JSONResponse(body, status_code=status, headers=headers)

    def refuse(self, reason: str, status: int = 403, headers=None):
        return self.reply(
            {"ok": False, "error": "refused", "reason": reason}, status, headers=headers
        )

    def too_many(self, retry: int = 1):
        return self.refuse("rate", 429, {"Retry-After": str(retry)})

    def failed(self, status: int, word: str):
        return self.reply({"ok": False, "error": word}, status)

    def from_kernel(self, refused: KernelRefused):
        if refused.word == "bad request":
            return self.failed(400, "bad request")
        if refused.word != "refused":
            return self.failed(500, "failed")
        reason = refused.reason
        if reason in LIMITED:
            return self.refuse(
                reason, 429, {"Retry-After": "5" if reason == "busy" else "60"}
            )
        if reason in UNAVAILABLE:
            return self.refuse(reason, 503)
        return self.refuse(reason, 403)

    # -- one request's checks ---------------------------------------------------

    def tls_of(self, request: Request) -> dict:
        return request.scope.get("extensions", {}).get("tls") or {}

    def source_of(self, request: Request) -> str:
        client = request.scope.get("client")
        return client[0] if client else ""

    def cross_site(self, request: Request, *, post: bool):
        """A refusal for a request the browser's own headers show is not from
        the console's page, or None."""
        if not guard.fetch_site_ok(request.headers.get("sec-fetch-site"), post=post):
            return self.refuse("origin")
        if post:
            if not guard.origin_ok(request.headers.get("origin"), self.hosts):
                return self.refuse("origin")
            if not guard.content_type_json(request.headers.get("content-type")):
                return self.failed(415, "bad request")
        return None

    async def body(self, request: Request) -> dict:
        raw = await request.body()
        if not raw:
            return {}
        data = strict_json(raw)
        if not isinstance(data, dict):
            raise BadBody
        return data

    async def session_of(self, request: Request, *, post: bool):
        """(session, None) for a request with a live session bound to the
        connection's certificate, else (None, the refusal)."""
        blocked = self.cross_site(request, post=post)
        if blocked is not None:
            return None, blocked
        session = self.sessions.get(request.cookies.get(sessions.COOKIE))
        if session is None:
            return None, self.refuse("no session")
        gone = session.expired(self.clock())
        if gone:
            self.sessions.remove(session)
            return None, self.refuse("session ended")
        if not session.bound_to(self.tls_of(request).get("cert_sha256")):
            await self.end(session, "certificate changed")
            return None, self.refuse("session ended")
        if not self.limits.requests.allow(session.key):
            return None, self.too_many(self.limits.requests.retry_after(session.key))
        if post and not guard.csrf_matches(
            session.csrf, request.headers.get(guard.CSRF_HEADER)
        ):
            return None, self.refuse("csrf")
        return session, None

    async def relay(self, request: Request, session, method: str, **args):
        """One kernel call for a session, and the reply to send."""
        poll = request.headers.get(guard.POLL_HEADER) == "1"
        if poll:
            args["poll"] = True
        try:
            reply = await self.call(method, sid=session.sid, **args)
        except KernelRefused as refused:
            if refused.reason in ENDING:
                self.sessions.remove(session)
            return self.from_kernel(refused)
        except KernelDown:
            return self.failed(503, "unavailable")
        if not poll:
            self.sessions.touch(session)
        self.note_mode(reply.mode)
        return self.reply({"ok": True, "result": reply.result}, mode=reply.mode)

    def note_mode(self, mode: dict) -> None:
        self.set_test_login(mode.get("test_mode") is True)

    def set_test_login(self, on: bool) -> None:
        """Record whether the kernel says a test login is on, and tell the
        TLS side when that changes."""
        changed = on != self.test_login
        self.test_login = on
        if changed and self.on_test_change is not None:
            self.on_test_change(on)

    # -- the routes -------------------------------------------------------------

    async def shell(self, request: Request):
        asset = assets.shell_for(self.files, self.test_login)
        return Response(asset.body, media_type=asset.content_type)

    async def asset(self, request: Request):
        name = request.path_params["name"]
        asset = self.files.get(f"assets/{name}") if _NAME.fullmatch(name) else None
        if asset is None:
            return self.failed(404, "not found")
        return Response(asset.body, media_type=asset.content_type)

    async def banner(self, request: Request):
        if not self.limits.requests.allow(("banner", self.source_of(request))):
            return self.too_many()
        try:
            reply = await self.call("console_banner")
        except KernelRefused as refused:
            return self.from_kernel(refused)
        except KernelDown:
            return self.failed(503, "unavailable")
        self.set_test_login(bool(reply.result.get("test_login")))
        return self.reply({"ok": True, "result": reply.result}, mode=reply.mode)

    async def open_session(self, request: Request, *, test: bool):
        blocked = self.cross_site(request, post=True)
        if blocked is not None:
            return blocked
        source, tls_info = self.source_of(request), self.tls_of(request)
        try:
            data = await self.body(request)
        except TooLarge:
            return self.failed(413, "too large")
        except BadBody:
            return self.failed(400, "bad request")
        if test:
            return await self._test_session(request, data, source, tls_info)
        cert = tls_info.get("cert_der")
        if (
            cert is None
            or set(data) != {"banner_sha256"}
            or not isinstance(data["banner_sha256"], str)
        ):
            return (
                self.refuse("not enrolled")
                if cert is None
                else self.failed(400, "bad request")
            )
        fingerprint = tls_info["cert_sha256"]
        if not (
            self.limits.opens_each.allow(fingerprint) and self.limits.opens_all.allow()
        ):
            return self.too_many(self.limits.opens_each.retry_after(fingerprint))
        old = await self.on_cookie(request, fingerprint)
        old_sid = self.replaces(old)
        try:
            reply = await self.call(
                "session_open",
                cert_der=base64.b64encode(cert).decode("ascii"),
                source=source,
                tls_version=tls_info["version"],
                cipher=tls_info["cipher"],
                banner_sha256=data["banner_sha256"],
                **({} if old_sid is None else {"replaces": old_sid}),
            )
        except KernelRefused as refused:
            return self.from_kernel(refused)
        except KernelDown:
            return self.failed(503, "unavailable")
        self.settle(old)
        return await self._started(request, reply, fingerprint, source, tls_info)

    async def _test_session(self, request, data, source, tls_info):
        if not self.test_login:
            return self.refuse("test login off")
        if set(data) != {"pin"} or not isinstance(data["pin"], str):
            return self.failed(400, "bad request")
        if not self.limits.test_pin.allow():
            return self.too_many(self.limits.test_pin.retry_after())
        old = await self.on_cookie(request, tls_info.get("cert_sha256"))
        old_sid = self.replaces(old)
        try:
            reply = await self.call(
                "test_login",
                pin=data["pin"],
                source=source,
                cert_sha256=tls_info.get("cert_sha256") or "-",
                **({} if old_sid is None else {"replaces": old_sid}),
            )
        except KernelRefused as refused:
            return self.from_kernel(refused)
        except KernelDown:
            return self.failed(503, "unavailable")
        self.settle(old)
        return await self._started(
            request, reply, tls_info.get("cert_sha256"), source, tls_info
        )

    async def _started(self, request, reply, fingerprint, source, tls_info):
        """The cookie and the page's numbers for a session the kernel opened,
        with what the console itself saw of the connection: the TLS version,
        the SHA-256 of the certificate it presented (None when it presented none)
        and the time the session opened."""
        info = dict(reply.result)
        now = time.time()
        ends = _epoch(info.get("expires_at"))
        info["lifetime_seconds"] = max(1.0, ends - now) if ends else None
        token = sessions.mint_token(self.random_bytes)
        csrf = guard.csrf_mint(self.random_bytes)
        self.sessions.add(token, info["sid"], fingerprint, source, csrf, info)
        shown = {
            k: info.get(k)
            for k in (
                "user", "name", "person", "roles", "admin", "expires_at",
                "idle_seconds", "warning_seconds", "test_mode", "test_expires_at",
            )
        }  # fmt: skip
        seen = {
            "tls_version": tls_info.get("version"),
            "cert_sha256": fingerprint,
            "signed_in_at": datetime.fromtimestamp(now, timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "lifetime_seconds": (round(info["lifetime_seconds"]) if ends else None),
        }
        response = self.reply(
            {"ok": True, "result": {**shown, **seen, "csrf_token": csrf}},
            mode=reply.mode,
        )
        response.set_cookie(
            sessions.COOKIE,
            token,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
        )
        return response

    async def post_session(self, request: Request):
        return await self.open_session(request, test=False)

    async def post_test_session(self, request: Request):
        return await self.open_session(request, test=True)

    async def activity(self, request: Request):
        session, refusal = await self.session_of(request, post=True)
        if refusal is not None:
            return refusal
        return await self.relay(request, session, "session_activity")

    async def logout(self, request: Request):
        session, refusal = await self.session_of(request, post=True)
        if refusal is not None:
            return refusal
        await self.end(session, "logout")
        response = self.reply({"ok": True, "result": None})
        response.delete_cookie(
            sessions.COOKIE, path="/", secure=True, httponly=True, samesite="strict"
        )
        return response

    def read_route(self, method: str):
        async def route(request: Request):
            session, refusal = await self.session_of(request, post=False)
            if refusal is not None:
                return refusal
            return await self.relay(request, session, method)

        return route

    def job_route(self, method: str):
        async def route(request: Request):
            session, refusal = await self.session_of(request, post=True)
            if refusal is not None:
                return refusal
            if not self.limits.jobs.allow(session.key):
                return self.too_many(self.limits.jobs.retry_after(session.key))
            return await self.relay(request, session, method)

        return route

    async def agent(self, request: Request):
        name = request.path_params["name"]
        session, refusal = await self.session_of(request, post=False)
        if refusal is not None:
            return refusal
        if not _NAME.fullmatch(name):
            return self.failed(400, "bad request")
        return await self.relay(request, session, "agent", name=name)

    async def audit(self, request: Request):
        session, refusal = await self.session_of(request, post=False)
        if refusal is not None:
            return refusal
        args: dict = {}
        try:
            fields = parse_qsl(
                request.url.query, keep_blank_values=False, max_num_fields=8
            )
        except ValueError:
            return self.failed(400, "bad request")
        for key, value in fields:
            if key in args or len(value) > 256:
                return self.failed(400, "bad request")
            if key == "limit":
                if not value.isascii() or not value.isdigit() or len(value) > 4:
                    return self.failed(400, "bad request")
                args[key] = int(value)
            elif key in _AUDIT_TEXT:
                args[key] = value
            else:
                return self.failed(400, "bad request")
        return await self.relay(request, session, "audit_page", **args)

    async def evidence(self, request: Request):
        session, refusal = await self.session_of(request, post=False)
        if refusal is not None:
            return refusal
        # A download is started by the console's own page: an address typed
        # into the browser (`none`) is not taken for this route.
        if request.headers.get("sec-fetch-site") not in (None, "same-origin"):
            return self.refuse("origin")
        if not self.limits.exports.allow(session.key):
            return self.too_many(self.limits.exports.retry_after(session.key))
        response = await self.relay(request, session, "evidence")
        if response.status_code == 200:
            response.headers["content-disposition"] = (
                f'attachment; filename="{self.export_name(response)}"'
            )
        return response

    def export_name(self, response) -> str:
        """`evidence-NODE-UTCSTAMP.json`, the node id kept to [A-Za-z0-9._-]
        and cut to 16 characters; `evidence-UTCSTAMP.json` when it has none."""
        try:
            node = json.loads(response.body)["result"].get("node")
        except (ValueError, KeyError, AttributeError, TypeError):
            node = None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe = (
            re.sub(r"[^A-Za-z0-9._-]", "", node)[:16] if isinstance(node, str) else ""
        )
        return f"evidence-{safe}-{stamp}.json" if safe else f"evidence-{stamp}.json"

    async def confirm_code(self, request: Request):
        session, refusal = await self.session_of(request, post=False)
        if refusal is not None:
            return refusal
        change = request.path_params["id"]
        if not _ID.fullmatch(change):
            return self.failed(400, "bad request")
        return await self.relay(request, session, "change_confirm_code", change=change)


def build(web: Web) -> Starlette:
    routes = [Route(path, web.shell, methods=["GET"]) for path in UI_PATHS]
    routes += [
        Route("/assets/{name}", web.asset, methods=["GET"]),
        Route("/api/banner", web.banner, methods=["GET"]),
        Route("/api/session", web.post_session, methods=["POST"]),
        Route("/api/session/test", web.post_test_session, methods=["POST"]),
        Route("/api/session/activity", web.activity, methods=["POST"]),
        Route("/api/logout", web.logout, methods=["POST"]),
        Route("/api/agents/{name}", web.agent, methods=["GET"]),
        Route("/api/audit", web.audit, methods=["GET"]),
        Route("/api/export/evidence", web.evidence, methods=["GET"]),
        Route("/api/changes/{id}/confirm-code", web.confirm_code, methods=["GET"]),
    ]
    routes += [Route(p, web.read_route(m), methods=["GET"]) for p, m in READS.items()]
    routes += [Route(p, web.job_route(m), methods=["POST"]) for p, m in JOBS.items()]
    return Starlette(
        routes=routes,
        debug=False,
        exception_handlers={404: _not_found(web), 405: _not_found(web)},
    )


def _not_found(web: Web):
    async def handler(request, exc):
        return web.failed(404, "not found")

    return handler


class Frame:
    """The outer ASGI layer: the rules that hold for every request. It
    answers a request with a Host the console does not serve, a body over
    the limit or one that takes too long; counts requests; and puts the
    security headers on every response, whatever made it."""

    def __init__(self, app, web: Web):
        self.app, self.web = app, web

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        web = self.web
        web.stats["requests"] += 1
        path = scope.get("path", "")
        started = False

        async def out(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                cache = (
                    guard.IMMUTABLE
                    if (path.startswith("/assets/") and message["status"] == 200)
                    else guard.NO_STORE
                )
                headers = guard.response_headers(
                    list(message.get("headers", [])), cache=cache
                )
                born = scope.get("extensions", {}).get("tls", {}).get("born")
                if guard.too_old(born, web.clock()):
                    headers.append((b"connection", b"close"))
                message = {**message, "headers": headers}
            await send(message)

        if (
            sum(len(k) + len(v) + 4 for k, v in scope.get("headers", []))
            > guard.HEADER_BLOCK_BYTES
        ):
            await self._answer(out, web.failed(431, "too large"))
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        host = headers.get(b"host", b"").decode("latin-1") or None
        if not guard.host_ok(host, web.hosts):
            await self._answer(out, web.refuse("host", 421))
            return
        length = headers.get(b"content-length", b"")
        if length.isdigit() and int(length) > guard.BODY_BYTES:
            await self._answer(out, web.failed(413, "too large"))
            return
        seen = 0

        async def limited():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > guard.BODY_BYTES:
                    raise TooLarge
            return message

        try:
            await asyncio.wait_for(self.app(scope, limited, out), web.request_seconds)
        except TooLarge:
            if not started:
                await self._answer(out, web.failed(413, "too large"))
        except asyncio.TimeoutError:
            if not started:
                await self._answer(out, web.failed(408, "timeout"))
        except Exception:  # noqa: BLE001 - nothing of an error reaches the browser
            if not started:
                await self._answer(out, web.failed(500, "failed"))

    async def _answer(self, out, response):
        await response({"type": "http", "method": "GET", "headers": []}, _no_body, out)


async def _no_body():
    return {"type": "http.request", "body": b"", "more_body": False}
