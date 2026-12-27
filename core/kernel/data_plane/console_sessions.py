"""Kernel-side console sessions (docs/CONSOLE_API.md).

A session exists only because the console process presented an enrolled
operator's certificate and every check below passed. The kernel cannot see the
TLS handshake, so what it believes of the console is who is logged in and
nothing else: it rebuilds the operator's identity, trust, role and limits from
the files it holds, at the open and again at every call through a two second
cache that any change to those files ends at once.

Times are read from monotonic and wall clocks given to the table, so tests set
them. A session ends on idle time, on its absolute lifetime, on a revocation
or a role removal, and when the process that opened it is replaced.
"""

import base64
import binascii
import hashlib
import hmac
import ipaddress
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import console_settings as cs
from . import rng
from .console_trust import clock_problem
from .operator_auth import (
    OperatorAuthError,
    idle_days,
    idle_problem,
    key_problem,
    load_identities,
    load_pinned,
)
from .pinning import pinning_check
from .roles import load_roles

SID_BYTES = 32
SID_HEX = 2 * SID_BYTES
MAX_CERT_BYTES = 16 * 1024
# What the operator is told before the idle end: the warning comes this long
# before it.
IDLE_WARNING_SECONDS = 60
# How long the verdict on one session is kept, unless a file it was read from
# changes first.
VERDICT_SECONDS = 2.0
# Ended sessions remembered, so a late call is told `session ended` and not
# `no session`.
ENDED_MEMORY = 256
# One window of folded entries, and the most distinct refusals held in one.
FOLD_SECONDS = 60.0
MAX_FOLDED = 256

# The reasons the console may give when it closes a session itself. Every
# other reason is the kernel's, `superseded` among them.
CONSOLE_CLOSE_REASONS = ("logout", "certificate changed", "console exit")
# The reasons a trust check gives that a refusal may carry: anything else the
# check says is `chain`.
TRUST_REASONS = (
    "revoked",
    "weak key",
    "certificate dates",
    "revocation stale",
    "revocation missing",
    "chain",
)
FACTOR_CARD = "card"
FACTOR_PIN = "pin only"


def boot_clock() -> float:
    """Seconds on the clock that counts the time the machine is suspended
    (CLOCK_BOOTTIME): an idle time or a lifetime that ran through a suspend has
    run out when the machine wakes."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class Limiter:
    """At most `count` events for each key in any `seconds`, counted on the
    clock given. At most `keys` different keys are held; more are counted under
    one key together."""

    def __init__(
        self,
        count: int,
        seconds: float = 60.0,
        mono: Callable[[], float] = boot_clock,
        keys: int = 1024,
    ):
        self._count, self._seconds, self._mono, self._keys = count, seconds, mono, keys
        self._lock = threading.Lock()
        self._held: dict[str, list[float]] = {}

    def allow(self, key: str = "") -> bool:
        """Count one event for key and say whether it is within the limit; an
        event over it is not counted."""
        with self._lock:
            now = self._mono()
            if key not in self._held and len(self._held) >= self._keys:
                for old in [
                    k
                    for k, v in self._held.items()
                    if not v or now - v[-1] >= self._seconds
                ]:
                    del self._held[old]
                if len(self._held) >= self._keys:
                    key = "*"
            times = [t for t in self._held.get(key, []) if now - t < self._seconds]
            if len(times) >= self._count:
                self._held[key] = times
                return False
            times.append(now)
            self._held[key] = times
            return True


class Refused(Exception):
    """A refusal. `reason` is one of the console API's refusal reasons; the
    message names nothing from a request, a file or an error."""

    def __init__(
        self,
        reason: str,
        source: str = "-",
        fingerprint: str = "-",
        user: str = "-",
        factor: str = FACTOR_CARD,
    ):
        super().__init__(reason)
        self.reason = reason
        self.source, self.fingerprint, self.user = source, fingerprint, user
        self.factor = factor


@dataclass(frozen=True)
class Identity:
    user: str
    name: str
    person: str
    fingerprint: str
    roles: tuple[str, ...]
    admin: bool
    subject: str = ""
    not_after: str = ""


@dataclass
class Session:
    sid: str
    identity: Identity
    source: str
    factor: str
    tls_version: str
    cipher: str
    pid: int
    opened: float
    opened_wall: float
    last_activity: float
    last_call_wall: float
    calls: int = 0
    verdict: tuple | None = None  # (taken at, signature, Identity or reason)
    login: str | None = None  # a test session: the change that enabled its login

    @property
    def tag(self) -> str:
        """The first 16 hex digits of the sid: what an audit entry names."""
        return self.sid[:16]


def sid_ok(value) -> bool:
    return (
        isinstance(value, str)
        and len(value) == SID_HEX
        and all(c in "0123456789abcdef" for c in value)
    )


def parse_certificate(text) -> tuple[x509.Certificate, str]:
    """The certificate in a base64 DER string and the SHA-256 of those bytes,
    or Refused("not enrolled") for anything that is not exactly one
    certificate: the encoding is strict, the size is bounded and the bytes
    must be the certificate's own encoding with nothing after it."""
    if not isinstance(text, str) or not 0 < len(text) <= 2 * MAX_CERT_BYTES:
        raise Refused("not enrolled")
    try:
        der = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise Refused("not enrolled") from None
    if not 0 < len(der) <= MAX_CERT_BYTES:
        raise Refused("not enrolled")
    try:
        cert = x509.load_der_x509_certificate(der)
        same = cert.public_bytes(serialization.Encoding.DER) == der
    except Exception:  # noqa: BLE001 - whatever is wrong, nothing is enrolled
        raise Refused("not enrolled") from None
    if not same:
        raise Refused("not enrolled")
    return cert, hashlib.sha256(der).hexdigest()


def source_problem(source, settings: Mapping) -> bool:
    """True when source is not an address the console may serve: it must be an
    IP address, and a loopback one when the allowlist is empty, or inside a
    listed network."""
    if not isinstance(source, str) or len(source) > 64:
        return True
    try:
        address = ipaddress.ip_address(source)
    except ValueError:
        return True
    allow = settings["allow"]
    if not allow:
        return not address.is_loopback
    try:
        return not any(
            address in ipaddress.ip_network(net, strict=False) for net in allow
        )
    except ValueError:
        return True


def settings_in_force(store: Path, mac_key) -> tuple[int, dict]:
    """(version number, effective settings) of the version the log leaves in
    force. A version that does not match its entry raises SettingsError."""
    held = cs.in_force(store, mac_key)
    return held.number, cs.effective(held.settings)


def _dates_problem(cert: x509.Certificate, now: datetime) -> bool:
    return not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def identity_check(
    store: Path,
    trust,
    fingerprint: str,
    settings: Mapping,
    *,
    now: datetime,
    environ: Mapping[str, str],
    user: str | None = None,
    opening: bool = False,
    mac_key: bytes | None = None,
) -> Identity:
    """The identity of the operator whose certificate has this SHA-256, or
    Refused with the first reason that holds, in this order: the clock (an
    open only), pinned, named, dates, key, chain and revocation, idle days,
    possession on record, a console role. With `user` given, the certificate
    must still be that user's. mac_key is the audit key: the log lines the
    clock and the enrolment checks read count only when their MAC checks."""
    if opening and clock_problem(store, now, mac_key=mac_key) is not None:
        raise Refused("clock")
    try:
        cert = load_pinned(store / "operators").get(fingerprint)
    except (OperatorAuthError, OSError):
        cert = None
    if cert is None:
        raise Refused("not enrolled")
    try:
        named = load_identities(store / "operators").get(fingerprint)
    except (OperatorAuthError, OSError):
        named = None
    if named is None or (user is not None and named["user"] != user):
        raise Refused("not named")
    who = named["user"]
    if _dates_problem(cert, now):
        raise Refused("certificate dates")
    if key_problem(cert) is not None:
        raise Refused("weak key")
    try:
        configured = trust.configured()
        why = trust.problem(cert) if configured else "chain"
    except Exception:  # noqa: BLE001 - a check that cannot be made refuses
        why = "chain"
    if why is not None:
        raise Refused(why if why in TRUST_REASONS else "chain")
    try:
        limit = idle_days(environ)
        idle = idle_problem(store, who, limit, now)
    except (OperatorAuthError, OSError):
        idle = "unreadable"
    if idle is not None:
        raise Refused("idle operator")
    if pinning_check(store, who, fingerprint, mac_key) is not None:
        raise Refused("enrolment unchecked")
    granted = tuple(settings["roles"].get(who, ()))
    if not granted:
        raise Refused("no console role")
    try:
        files = load_roles(store)
    except (OperatorAuthError, OSError):
        files = None
    admin = files is not None and "admin" in files.get(who, [])
    return Identity(
        user=who,
        name=named["name"],
        person=named.get("person", who),
        fingerprint=fingerprint,
        roles=granted,
        admin=admin,
        subject=cert.subject.rfc4514_string()[:200],
        not_after=cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


class SessionTable:
    """The open sessions of one kernel, the ended ones it remembers, and the
    rules that end a session. Everything is under one lock; nothing in here
    writes an audit entry, so the caller decides what is recorded."""

    def __init__(
        self,
        store: Path,
        trust,
        mac_key: Callable,
        *,
        environ: Mapping[str, str],
        mono: Callable[[], float] = boot_clock,
        wall: Callable[[], float] = time.time,
    ):
        self.store = Path(store)
        self.trust = trust
        self._mac_key = mac_key
        self.environ = environ
        self.mono, self.wall = mono, wall
        self._lock = threading.RLock()
        # Sessions and ended ids are held under a keyed digest of the sid, so
        # looking one up compares no part of the sid itself.
        self._ref_key = rng.random_bytes(32, environ)
        self._open: dict[str, Session] = {}
        self._ended: OrderedDict[str, str] = OrderedDict()
        self._settings_seen: tuple | None = None

    # -- settings and verdicts -----------------------------------------------

    def now(self) -> datetime:
        return datetime.fromtimestamp(self.wall(), timezone.utc)

    def signature(self):
        """What the verdicts and settings were read from: it changes when the
        version in force, the trust files, roles.json or the operators do."""
        try:
            return self.trust.signature()
        except Exception:  # noqa: BLE001 - a signature that cannot be read ends every cache
            return object()

    def settings(self) -> tuple[int, dict]:
        """The version in force and its settings, kept while the files they
        come from are unchanged. SettingsError when the version does not
        match its entry."""
        signature = self.signature()
        with self._lock:
            seen = self._settings_seen
            if seen is not None and seen[0] == signature:
                return seen[1], seen[2]
        number, settings = settings_in_force(self.store, self._mac_key())
        with self._lock:
            self._settings_seen = (signature, number, settings)
        return number, settings

    def verdict(self, session: Session, settings: Mapping) -> Identity:
        """The session's identity as it stands now: Refused when the
        certificate, its trust, the enrolment or the role does not hold now.
        The result is kept VERDICT_SECONDS, and not past a change of any file
        it was read from."""
        signature = self.signature()
        now = self.mono()
        held = session.verdict
        if (
            held is not None
            and held[1] == signature
            and now - held[0] < VERDICT_SECONDS
        ):
            if isinstance(held[2], str):
                raise Refused(held[2])
            return held[2]
        try:
            identity = identity_check(
                self.store,
                self.trust,
                session.identity.fingerprint,
                settings,
                now=self.now(),
                environ=self.environ,
                user=session.identity.user,
                mac_key=self._mac_key(),
            )
            session.verdict = (now, signature, identity)
        except Refused as refusal:
            session.verdict = (now, signature, refusal.reason)
            raise
        return identity

    # -- the table -----------------------------------------------------------

    def _ref(self, sid: str) -> str:
        return hmac.new(self._ref_key, sid.encode(), "sha256").hexdigest()

    def new_sid(self) -> str:
        return rng.random_hex(SID_BYTES, self.environ)

    def counts(self) -> tuple[int, dict[str, int]]:
        with self._lock:
            per: dict[str, int] = {}
            for held in self._open.values():
                per[held.identity.user] = per.get(held.identity.user, 0) + 1
            return len(self._open), per

    def room(
        self, user: str, settings: Mapping, freeing: Session | None = None
    ) -> bool:
        """Whether one more session of user fits under both caps, with the
        session `freeing` counted as gone while it is still open."""
        with self._lock:
            total, per = self.counts()
            held = per.get(user, 0)
            if (
                freeing is not None
                and self._open.get(self._ref(freeing.sid)) is freeing
            ):
                total, held = total - 1, held - (freeing.identity.user == user)
            return total < settings["max_total"] and held < settings["max_per_operator"]

    def add(self, session: Session) -> None:
        with self._lock:
            self._open[self._ref(session.sid)] = session

    def get(self, sid: str) -> Session | None:
        with self._lock:
            return self._open.get(self._ref(sid))

    def was_ended(self, sid: str) -> bool:
        with self._lock:
            return self._ref(sid) in self._ended

    def end(self, sid: str, reason: str) -> Session | None:
        """Remove the session, remembering that it ended; None when it is not
        open."""
        with self._lock:
            held = self._open.pop(self._ref(sid), None)
            if held is None:
                return None
            self._ended[self._ref(sid)] = reason
            while len(self._ended) > ENDED_MEMORY:
                self._ended.popitem(last=False)
            return held

    def swap(self, sid: str, reason: str, new: Session) -> Session | None:
        """End the session `sid` and add `new` in one step, so that no reader of
        the table sees both or neither. The ended session, or None when it was
        not open any more; `new` is added either way."""
        with self._lock:
            gone = self.end(sid, reason)
            self.add(new)
            return gone

    def sessions(self) -> list[Session]:
        with self._lock:
            return list(self._open.values())

    def expired(self, session: Session, settings: Mapping) -> str | None:
        """`lifetime` or `idle` when the session has run out, else None."""
        now = self.mono()
        if now - session.opened >= settings["lifetime_seconds"]:
            return "lifetime"
        if now - session.last_activity >= settings["idle_seconds"]:
            return "idle"
        return None

    def of_pid(self, pid: int) -> list[Session]:
        with self._lock:
            return [s for s in self._open.values() if s.pid == pid]


@dataclass
class _Count:
    count: int
    first: float
    last: float


@dataclass
class _ReadFold:
    user: str
    tag: str
    opened: float
    first: float
    last: float
    counts: dict[str, int] = field(default_factory=dict)
    factor: str = FACTOR_CARD


class Folds:
    """Entries written once for many events. Reads fold per session: the
    methods called, counted, in a window that opens at the session's first
    read in it. Refusals fold per (reason, source, fingerprint): at most
    MAX_FOLDED different ones that name a source are held in a window, and
    more are counted under their reason alone. `take` removes what is due and
    `restore` gives back what could not be written."""

    def __init__(
        self,
        mono: Callable[[], float] = boot_clock,
        wall: Callable[[], float] = time.time,
        window: float = FOLD_SECONDS,
        limit: int = MAX_FOLDED,
    ):
        self._mono, self._wall = mono, wall
        self._window, self._limit = window, limit
        self._lock = threading.Lock()
        self._reads: dict[str, _ReadFold] = {}
        self._refusals: dict[tuple, _Count] = {}
        self._opened: float | None = None

    def read(
        self, sid: str, user: str, tag: str, method: str, factor: str = FACTOR_CARD
    ) -> None:
        with self._lock:
            now, wall = self._mono(), self._wall()
            held = self._reads.get(sid)
            if held is None:
                held = self._reads[sid] = _ReadFold(
                    user, tag, now, wall, wall, factor=factor
                )
            held.counts[method] = held.counts.get(method, 0) + 1
            held.last = wall

    def refusal(
        self,
        reason: str,
        source: str,
        fingerprint: str,
        user: str = "-",
        factor: str = FACTOR_CARD,
    ) -> None:
        with self._lock:
            now, wall = self._mono(), self._wall()
            key = (reason, source, fingerprint, user, factor)
            if key not in self._refusals and len(self._refusals) >= self._limit:
                key = (reason, "-", "-", "-", factor)
            held = self._refusals.setdefault(key, _Count(0, wall, wall))
            held.count += 1
            held.last = wall
            if self._opened is None:
                self._opened = now

    def pending(self) -> bool:
        with self._lock:
            return bool(self._reads or self._refusals)

    def take(self, force: bool = False, sid: str | None = None):
        """(reads, refusals) due now: a read fold whose window has closed,
        every one when force is true, or the one of `sid`; the refusals when
        their window has closed or force is true."""
        with self._lock:
            now = self._mono()
            reads = {
                s: f
                for s, f in self._reads.items()
                if force or s == sid or now - f.opened >= self._window
            }
            for s in reads:
                del self._reads[s]
            refusals = {}
            if self._refusals and (
                force
                or (self._opened is not None and now - self._opened >= self._window)
            ):
                refusals, self._refusals, self._opened = self._refusals, {}, None
            return reads, refusals

    def restore(self, reads: dict, refusals: dict) -> None:
        with self._lock:
            now = self._mono()
            for sid, fold in reads.items():
                held = self._reads.get(sid)
                if held is None:
                    self._reads[sid] = fold
                    continue
                held.opened = min(held.opened, fold.opened)
                held.first = min(held.first, fold.first)
                for method, count in fold.counts.items():
                    held.counts[method] = held.counts.get(method, 0) + count
            for key, count in refusals.items():
                held = self._refusals.setdefault(
                    key, _Count(0, count.first, count.last)
                )
                held.count += count.count
                held.first = min(held.first, count.first)
                held.last = max(held.last, count.last)
            if self._refusals:
                self._opened = now
