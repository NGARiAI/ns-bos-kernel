"""What every request is checked against before a route runs: the headers
every response carries, the cross-site request rules, the host rule, the
limits and the rate limiters.

The helpers are plain functions and classes with no web framework in them, so
a test reaches each rule alone.
"""

import hmac
import time
from collections import deque

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; object-src 'none'; "
    "manifest-src 'self'; require-trusted-types-for 'script'; trusted-types 'none'"
)
PERMISSIONS = ", ".join(
    f"{feature}=()"
    for feature in (
        "accelerometer", "ambient-light-sensor", "autoplay", "battery", "bluetooth",
        "camera", "clipboard-read", "display-capture", "document-domain",
        "encrypted-media", "fullscreen", "gamepad", "geolocation", "gyroscope",
        "hid", "idle-detection", "magnetometer", "microphone", "midi", "payment",
        "picture-in-picture", "publickey-credentials-get", "screen-wake-lock",
        "serial", "usb", "web-share", "xr-spatial-tracking",
    )
)  # fmt: skip
SECURITY_HEADERS = (
    ("content-security-policy", CSP),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", PERMISSIONS),
    ("strict-transport-security", "max-age=31536000"),
)
NO_STORE = "no-store"
IMMUTABLE = "private, max-age=31536000, immutable"
# Headers a reply never carries.
FORBIDDEN_HEADERS = frozenset({"server", "x-powered-by"})
FORBIDDEN_PREFIX = "access-control-"

HEADER_BLOCK_BYTES = 16 * 1024
BODY_BYTES = 64 * 1024
REQUEST_SECONDS = 30.0
CONNECTION_AGE_SECONDS = 60
CONNECTION_HARD_SECONDS = 90.0
MAX_CONNECTIONS = 64
MAX_PENDING = 32
MAX_PER_SOURCE = 16
MAX_PENDING_PER_SOURCE = 8
# A connection that sends no byte in this time is dropped before TLS starts.
# An `ssh -L` link delivers the first byte about one round trip after the
# connect, so the time stays well above a slow link's round trip.
FIRST_BYTE_SECONDS = 5.0
CSRF_HEADER = "x-csrf-token"
POLL_HEADER = "x-nsbos-poll"


def csrf_mint(random_bytes) -> str:
    """A CSRF token: 32 bytes from random_bytes(count), as 64 hex digits."""
    return random_bytes(32).hex()


def csrf_matches(held: str | None, sent: str | None) -> bool:
    """Whether a request's token is the session's, compared in constant time."""
    if not held or not sent:
        return False
    return hmac.compare_digest(held.encode(), sent.encode())


def response_headers(
    headers: list[tuple[bytes, bytes]], *, cache: str
) -> list[tuple[bytes, bytes]]:
    """The headers of a reply with the console's own added: the security set,
    the cache rule, and none of a server banner or a CORS header."""
    kept = [
        (name, value)
        for name, value in headers
        if name.lower().decode("latin-1") not in FORBIDDEN_HEADERS
        and not name.lower().decode("latin-1").startswith(FORBIDDEN_PREFIX)
        and name.lower().decode("latin-1") not in {h for h, _ in SECURITY_HEADERS}
        and name.lower() != b"cache-control"
    ]
    kept += [(h.encode(), v.encode()) for h, v in SECURITY_HEADERS]
    kept.append((b"cache-control", cache.encode()))
    return kept


def too_old(born: float | None, now: float) -> bool:
    """Whether a connection that began at `born` is past its age, so its next
    reply asks the browser to close it and the card signs again on the next."""
    return born is not None and now - born >= CONNECTION_AGE_SECONDS


def allowed_hosts(address: str, port: int) -> frozenset[str]:
    """The Host values the console answers: the bind address and port, and the
    name `localhost` for a loopback bind."""
    names = {f"[{address}]:{port}" if ":" in address else f"{address}:{port}"}
    if address in ("127.0.0.1", "::1"):
        names |= {f"localhost:{port}", f"127.0.0.1:{port}", f"[::1]:{port}"}
    return frozenset(names)


def host_ok(host: str | None, hosts: frozenset[str]) -> bool:
    return host is not None and host.lower() in hosts


def origin_ok(origin: str | None, hosts: frozenset[str]) -> bool:
    """Whether an Origin header names the console's own origin."""
    return origin is not None and any(origin.lower() == f"https://{h}" for h in hosts)


def fetch_site_ok(value: str | None, *, post: bool) -> bool:
    """Sec-Fetch-Site, when sent: same-origin, and for a read also `none` (an
    address typed into the browser)."""
    if value is None:
        return True
    return value == "same-origin" or (not post and value == "none")


def content_type_json(value: str | None) -> bool:
    if value is None:
        return False
    return value.split(";", 1)[0].strip().lower() == "application/json"


class RateLimit:
    """At most `count` events in any `seconds`, per key: a sliding window."""

    def __init__(
        self, count: int, seconds: float, clock=time.monotonic, keys: int = 4096
    ):
        self.count, self.seconds, self.clock = count, seconds, clock
        self.max_keys = keys
        self.events: dict[object, deque] = {}

    def allow(self, key: object = None) -> bool:
        now = self.clock()
        window = self.events.get(key)
        if window is None:
            if len(self.events) >= self.max_keys:
                self._sweep(now)
            if len(self.events) >= self.max_keys:
                return False
            window = self.events[key] = deque()
        while window and now - window[0] >= self.seconds:
            window.popleft()
        if len(window) >= self.count:
            return False
        window.append(now)
        return True

    def retry_after(self, key: object = None) -> int:
        window = self.events.get(key)
        if not window:
            return 1
        return max(1, int(self.seconds - (self.clock() - window[0])) + 1)

    def _sweep(self, now: float) -> None:
        for key in [
            k for k, w in self.events.items() if not w or now - w[-1] >= self.seconds
        ]:
            del self.events[key]


class Limits:
    """The limiters: new connections per source, session opens per
    certificate and in all, requests per session, the test PIN and the
    exports and verifications that run work."""

    def __init__(self, clock=time.monotonic):
        self.connections = RateLimit(20, 10, clock)
        self.opens_each = RateLimit(5, 60, clock)
        self.opens_all = RateLimit(30, 60, clock)
        self.requests = RateLimit(50, 2.5, clock)  # 20 a second, a burst of 50
        self.test_pin = RateLimit(1, 2, clock)
        self.exports = RateLimit(1, 60, clock)
        self.jobs = RateLimit(2, 60, clock)
