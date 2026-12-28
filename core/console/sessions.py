"""The console's own sessions, kept in memory.

A session ties a cookie to the kernel's session id, the SHA-256 of the TLS
client certificate the login came in on (None for a test login with no
certificate), the source address and the times. The cookie value is 32
random bytes; only its SHA-256 is a key here. The idle and absolute limits
come from the kernel (its `session_open` reply), which enforces them
itself: this side drops a session at the same limits so an expired cookie is
refused without a call. A session is never saved, and ends with the process.
"""

import base64
import hashlib
import hmac
import time

COOKIE = "__Host-nsbos_session"


def mint_token(random_bytes) -> str:
    """A cookie value: 32 bytes from random_bytes(count), base64url, no padding."""
    return base64.urlsafe_b64encode(random_bytes(32)).rstrip(b"=").decode("ascii")


def _key(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


class Session:
    def __init__(
        self, token_key: str, sid: str, cert_sha256: str | None, source: str,
        csrf: str, info: dict, now: float,
    ):  # fmt: skip
        self.key, self.sid, self.cert_sha256, self.source = (
            token_key,
            sid,
            cert_sha256,
            source,
        )
        self.csrf, self.info = csrf, info
        self.created = self.last = now
        self.idle_seconds = float(info["idle_seconds"])
        self.lifetime_seconds = _lifetime(info)
        self.test = info.get("test_mode") is True

    def expired(self, now: float) -> str | None:
        """`idle` or `lifetime` when the session is past a limit, else None."""
        if now - self.created >= self.lifetime_seconds:
            return "lifetime"
        if now - self.last >= self.idle_seconds:
            return "idle"
        return None

    def bound_to(self, cert_sha256: str | None) -> bool:
        """Whether a request's connection presented the certificate the session
        was opened with."""
        if self.cert_sha256 is None or cert_sha256 is None:
            return self.cert_sha256 is cert_sha256
        return hmac.compare_digest(self.cert_sha256.encode(), cert_sha256.encode())


def _lifetime(info: dict) -> float:
    """The seconds a session may last, from the kernel's `lifetime_seconds`
    when it sends one, else 8 hours."""
    value = info.get("lifetime_seconds")
    return float(value) if type(value) in (int, float) and value > 0 else 8 * 3600.0


class SessionStore:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._by_key: dict[str, Session] = {}

    def add(
        self, token: str, sid: str, cert_sha256, source: str, csrf: str, info: dict
    ) -> Session:
        session = Session(
            _key(token), sid, cert_sha256, source, csrf, info, self.clock()
        )
        self._by_key[session.key] = session
        return session

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        return self._by_key.get(_key(token))

    def remove(self, session: Session) -> None:
        self._by_key.pop(session.key, None)

    def touch(self, session: Session) -> None:
        session.last = self.clock()

    def sweep(self) -> list[tuple[Session, str]]:
        """Drop every expired session; return each with its reason."""
        now = self.clock()
        gone = []
        for session in list(self._by_key.values()):
            reason = session.expired(now)
            if reason:
                del self._by_key[session.key]
                gone.append((session, reason))
        return gone

    def all(self) -> list[Session]:
        return list(self._by_key.values())

    def __len__(self) -> int:
        return len(self._by_key)
