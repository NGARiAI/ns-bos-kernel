"""Change requests for the console's settings (docs/CHANGE_REQUESTS.md).

A request names a class, a list of operations on the settings and the version
they start from. Its identity is the SHA-256 of its canonical form. The kernel
derives, from the operations and the version in force, whether the change is
dangerous, how many second persons it needs, whether it takes a confirm timer
and whether it only reduces exposure; whatever a request declares is read and
signed by people, and a declaration lower than the derived value is refused.

Operators sign a request with the card (label ngari-change-signature-v1). The
kernel checks each signature again from values it holds, applies the request
inside the window every signer allowed, and holds a change that has a timer
until a card signs the confirm code (label ngari-change-confirm-v1). The code
is kept in memory only. Without the confirm the settings go back to the
version in force before the change.
"""

import contextlib
import copy
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import console_settings as cs
from . import console_test_login as ctl
from . import node_id, rng
from .agent_manifest import TIME_FORMAT, canonical, strict_json
from .keys import make_private_dir
from .operator_auth import (
    CHANGE_LABEL,
    CONFIRM_LABEL,
    CardAuthenticator,
    OperatorAuthError,
    _check_validity,
    idle_days,
    key_problem,
    last_seen,
    load_identities,
    load_pinned,
    user_id_problem,
)
from .redact import redact
from .roles import load_roles

REQUEST_KIND = "ngari-change-request"
REQUEST_VERSION = 1
SIGNATURE_VERSION = 1
CHANGES_DIR = "changes"
PENDING, SIGNATURES, CONFIRMS = "pending", "signatures", "confirms"
APPLIED, REFUSED, WITHDRAWN, MARKS = "applied", "refused", "withdrawn", "marks"
SUBDIRS = (PENDING, SIGNATURES, CONFIRMS, APPLIED, REFUSED, WITHDRAWN, MARKS)
MAX_REQUEST_BYTES = 64 * 1024
MAX_RECORD_BYTES = 4 * 1024
MAX_OPS = 32
SUMMARY_MAX = 200
EXPIRY_HOURS = 24
SINGLE_WINDOW_MINUTES = 30
WINDOW_LIMIT = timedelta(hours=24)
TIMER_MIN, TIMER_DEFAULT = 60, 600
TIMER_MAX_ALONE, TIMER_MAX_WITH_SECOND = 600, 3600
ADMIN, SPONSOR = "admin", "sponsor"
ROLES_FOR_CLASS = {
    "console.access": ADMIN,
    "console.session": ADMIN,
    "console.trust": ADMIN,
    "console.roles": ADMIN,
    "console.test_login": ADMIN,
}
CLASSES = tuple(ROLES_FOR_CLASS)
TEST_LOGIN_CLASS = "console.test_login"
SIGNATURE_ROLES = ("requester", "approver", "withdraw")
HOLD_REASON = "held"
# The reason of a revert made because the pointer was not written to the
# version of a change pending confirm.
POINTER_REASON = "pointer not written"
# The reasons an apply refuses for, in the order its checks run.
APPLY_REFUSALS = (
    "not found", "consumed", "expired", "held", "no roles", "node", "digest",
    "stale", "busy", "unsigned", "signature", "signature time", "window", "timer",
    "not pinned", "not named", "certificate dates", "weak key", "revoked",
    "revocation stale", "idle operator", "role", "not drafter", "self approval",
    "first grant", "pinning", "understated", "approvals", "preview", "tests",
    "test login on", "clock", "not recorded",
)  # fmt: skip
_ID = re.compile(r"[0-9a-f]{16}", re.ASCII)
_RECORD_NAME = re.compile(
    r"(requester|approver|withdraw)-([A-Za-z0-9][A-Za-z0-9._-]{0,63})\.json", re.ASCII
)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)

# The clock a confirm window is timed on: one no setting of the wall clock
# moves, which on Linux also goes on while the machine is suspended.
_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


def boot_time() -> float:
    return time.clock_gettime(_CLOCK)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ChangeError(Exception):
    """A request, a record or an option that is not valid. reason is a short
    phrase; the message names no content of a file."""

    def __init__(self, message: str, reason: str = "malformed"):
        super().__init__(message)
        self.reason = reason


class Refusal(ChangeError):
    """An apply, confirm, revert or sign the checks refuse, with the reason
    the audit entry carries."""


class LockBusy(Refusal):
    """The call lock was not free in time: nothing was decided."""


class KernelGone(LockBusy):
    """The kernel the engine acts for is gone: nothing was decided, so a mark
    stays where it is."""


def parse_time(text) -> datetime:
    if not isinstance(text, str):
        raise ChangeError("a time is not text")
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise ChangeError(
            f"{text[:40]!r} is not a time as YYYY-MM-DDTHH:MM:SSZ"
        ) from None


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


# -- files -------------------------------------------------------------------


def changes_dir(store: Path) -> Path:
    return Path(store) / CHANGES_DIR


def folder(store: Path, name: str) -> Path:
    return changes_dir(store) / name


def make_folders(store: Path) -> None:
    for name in SUBDIRS:
        make_private_dir(folder(store, name))


def request_path(store: Path, change_id: str) -> Path:
    return folder(store, PENDING) / f"{change_id}.json"


def id_ok(change_id) -> bool:
    return isinstance(change_id, str) and _ID.fullmatch(change_id) is not None


def read_limited(path: Path, limit: int) -> bytes:
    """The bytes of path, which must be a regular file of at most limit bytes
    that is not a link, or OSError."""
    return cs.read_regular(path, limit)


def publish(path: Path, data: bytes) -> None:
    """Make path with data, never replacing a file: FileExistsError if it is
    there. The write is synced and the directory too."""
    cs.write_atomic(path, data, exclusive=True)


# -- the request ---------------------------------------------------------------


def request_bytes(request: dict) -> bytes:
    return canonical(request) + b"\n"


def change_sha256(request: dict) -> str:
    return hashlib.sha256(canonical(request)).hexdigest()


def _hex64(value) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _printable(value, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit and value.isprintable()


def _check_ops(ops) -> None:
    if not isinstance(ops, list) or not 1 <= len(ops) <= MAX_OPS:
        raise ChangeError(f"ops must be a list of 1 to {MAX_OPS}")
    for op in ops:
        if not isinstance(op, dict) or op.get("op") not in ("set", "add", "remove"):
            raise ChangeError("an op must be set, add or remove")
        keys = set(op)
        if op["op"] == "remove":
            fine = keys in ({"op", "path"}, {"op", "path", "value"})
        else:
            fine = keys == {"op", "path", "value"}
        if not fine:
            raise ChangeError("an op names an unexpected field")
        if cs.path_spec(op.get("path")) is None:
            raise ChangeError("an op names a path that is not a setting")


def check_request(request) -> dict:
    """request when it has exactly the fields of a change request and valid
    values, or ChangeError. Integers only, printable text only."""
    keys = {
        "version", "kind", "id", "node", "class", "ops", "summary", "base_version",
        "base_sha256", "preview_sha256", "declared", "requested_by", "created_at",
        "expires_at",
    }  # fmt: skip
    if not isinstance(request, dict) or not (
        keys <= set(request) <= keys | {"first_grant"}
    ):
        raise ChangeError("the request does not hold exactly the fields of a request")
    if request["version"] != REQUEST_VERSION or type(request["version"]) is not int:
        raise ChangeError("the request has another version")
    if request["kind"] != REQUEST_KIND:
        raise ChangeError("the request is not a change request")
    if not id_ok(request["id"]):
        raise ChangeError("the request's id is not 16 hex digits")
    if not node_id.valid(request["node"]):
        raise ChangeError("the request's node is not a node id")
    if request["class"] not in CLASSES:
        raise ChangeError("the request's class is not one this kernel changes")
    _check_ops(request["ops"])
    if not _printable(request["summary"], SUMMARY_MAX):
        raise ChangeError("the summary is not printable text of up to 200 characters")
    if type(request["base_version"]) is not int or request["base_version"] < 0:
        raise ChangeError("base_version is not a whole number")
    if not (_hex64(request["base_sha256"]) and _hex64(request["preview_sha256"])):
        raise ChangeError("a digest is not 64 hex digits")
    declared = request["declared"]
    if not isinstance(declared, dict) or set(declared) != {
        "dangerous", "approvals", "confirm_seconds", "reduces_exposure",
    }:  # fmt: skip
        raise ChangeError("declared does not hold exactly the four facts")
    if (
        type(declared["dangerous"]) is not bool
        or type(declared["reduces_exposure"]) is not bool
        or type(declared["approvals"]) is not int
        or not 0 <= declared["approvals"] <= 1
        or type(declared["confirm_seconds"]) is not int
        or not 0 <= declared["confirm_seconds"] <= TIMER_MAX_WITH_SECOND
    ):
        raise ChangeError("declared holds a value that is not one of the allowed")
    by = request["requested_by"]
    if (
        not isinstance(by, dict)
        or not {"user", "person", "fingerprint", "via"} <= set(by)
        or set(by) - {"user", "person", "fingerprint", "via", "source", "session"}
        or user_id_problem(by["user"])
        or user_id_problem(by["person"])
        or not _hex64(by["fingerprint"])
        or by["via"] not in ("cli", "console", "console-test")
        or not all(_printable(by[k], 64) for k in ("source", "session") if k in by)
    ):
        raise ChangeError("requested_by is not a requester")
    created, expires = (
        parse_time(request["created_at"]),
        parse_time(request["expires_at"]),
    )
    if not created < expires <= created + timedelta(hours=EXPIRY_HOURS):
        raise ChangeError("the request expires at once or after more than 24 hours")
    if "first_grant" in request:
        grant = request["first_grant"]
        if not isinstance(grant, dict) or set(grant) != {
            "first",
            "second",
            "witnessed_by",
        }:
            raise ChangeError("first_grant is not the statement of a first grant")
        for who in ("first", "second"):
            side = grant[who]
            if (
                not isinstance(side, dict)
                or set(side) != {"user", "fingerprint"}
                or user_id_problem(side["user"])
                or not _hex64(side["fingerprint"])
            ):
                raise ChangeError("first_grant names a signer that is not valid")
        if not _printable(grant["witnessed_by"], 128) or not grant["witnessed_by"]:
            raise ChangeError("first_grant needs the name of who witnessed it")
    return request


def parse_request(data: bytes) -> dict:
    """The request in data, which must be its own canonical form and a valid
    request, or ChangeError."""
    try:
        request = strict_json(data)
    except (ValueError, RecursionError):
        raise ChangeError("the request is not JSON") from None
    check_request(request)
    if data != request_bytes(request):
        raise ChangeError("the request is not in canonical form")
    return request


def read_request(store: Path, change_id: str) -> dict:
    """The stored request, or Refusal("not found")."""
    if not id_ok(change_id):
        raise Refusal("not a change id", "not found")
    try:
        data = read_limited(request_path(store, change_id), MAX_REQUEST_BYTES)
    except OSError:
        raise Refusal("no such request", "not found") from None
    try:
        request = parse_request(data)
    except ChangeError:
        raise Refusal("the stored request is not valid", "digest") from None
    if request["id"] != change_id:
        raise Refusal("the stored request names another id", "digest")
    return request


# -- applying operations -----------------------------------------------------------


def apply_ops(settings: dict, request_class: str, ops: list) -> dict:
    """settings with ops applied, or ChangeError("ops"). Every path must belong
    to the request's class, every value must be valid, and the result must be a
    valid settings document."""
    out = copy.deepcopy(settings)
    for op in ops:
        path = op["path"]
        spec = cs.path_spec(path)
        if spec is None or spec[0] != request_class:
            raise ChangeError(f"{path} is not a setting of {request_class}", "ops")
        _, shape, check = spec
        kind = op["op"]
        current = cs.get_path(out, path)
        if kind == "remove" and "value" not in op:
            cs.drop_path(out, path)
            continue
        if shape == "scalar":
            if kind != "set":
                raise ChangeError(f"{path} takes only set and remove", "ops")
            problem = check(op["value"])
            if problem:
                raise ChangeError(f"{path} takes {problem}", "ops")
            cs.set_path(out, path, op["value"])
            continue
        items = list(current or [])
        if kind == "set":
            if not isinstance(op["value"], list):
                raise ChangeError(f"{path} takes a list", "ops")
            items = list(op["value"])
        elif kind == "add":
            problem = check(op["value"])
            if problem:
                raise ChangeError(f"{path} takes {problem}", "ops")
            items.append(op["value"])
        else:
            if op["value"] not in items:
                raise ChangeError(f"{path} does not hold that item", "ops")
            items.remove(op["value"])
        bad = [p for p in map(check, items) if p]
        if bad:
            raise ChangeError(f"{path} holds an item that is not valid", "ops")
        items = sorted(set(map(json.dumps, items)))
        items = [json.loads(i) for i in items]
        if items:
            cs.set_path(out, path, items)
        else:
            cs.drop_path(out, path)
    if any(op["path"] == "/console/enabled" for op in ops):
        out.get("console", {}).pop(
            "test_login", None
        )  # an enable or a disable clears it
    problem = cs.settings_problem(out)
    if problem:
        raise ChangeError(problem, "ops")
    return out


# -- the facts the kernel derives ------------------------------------------------------


def _covered(new: list, old: list) -> bool:
    """Whether every network in new lies inside one in old."""
    olds = [ipaddress.ip_network(n) for n in old]
    for item in new:
        net = ipaddress.ip_network(item)
        if not any(net.version == o.version and net.subnet_of(o) for o in olds):
            return False
    return True


def _op_effect(cls: str, op: dict, before: dict, after: dict) -> tuple[str, bool, int]:
    """(kind, second person, timer ceiling or 0) of one op, from the effective
    settings before and after it. kind is reduce when the op can only take
    exposure away, and other for the rest."""
    path = op["path"]
    b, a = cs.effective(before), cs.effective(after)
    key = path.rsplit("/", 1)[1]
    if path.startswith(cs.ROLES_PREFIX):
        user = path[len(cs.ROLES_PREFIX) :]
        old = set(b["roles"].get(user, []))
        new = set(a["roles"].get(user, []))
        if new & {cs.OPERATOR, cs.APPROVER} - old:
            return "other", True, 0
        if new - old:
            return "other", False, 0
        return ("reduce", False, 0) if old - new else ("other", False, 0)
    if path == "/console/test_login":
        # One signature, no timer: it admits one named operator to a read-only
        # session until its own end time, and removing it only takes that away.
        return ("other" if a["test_login"] is not None else "reduce"), False, 0
    if path == "/console/enabled":
        if a["enabled"] and not b["enabled"]:
            wide = not cs.is_loopback(a["bind"]["address"])
            return "other", wide, TIMER_MAX_WITH_SECOND if wide else 0
        if b["enabled"] and not a["enabled"]:
            return "reduce", False, 0
        return "other", False, 0
    if path == "/console/bind":
        old_loop = cs.is_loopback(b["bind"]["address"])
        new_loop = cs.is_loopback(a["bind"]["address"])
        if new_loop:
            return ("reduce" if not old_loop else "other"), False, 0
        if a["bind"] == b["bind"]:
            return "other", False, 0
        return "other", True, TIMER_MAX_WITH_SECOND
    if path == "/console/allow":
        old, new = b["allow"], a["allow"]
        if new == old:
            return "other", False, 0
        if old and new and _covered(new, old):
            return "reduce", False, 0
        return "other", True, TIMER_MAX_WITH_SECOND
    if path == "/console/server_cert_sha256":
        old, new = b["server_cert_sha256"], a["server_cert_sha256"]
        if old and new and old != new:
            return "other", False, TIMER_MAX_ALONE
        return "other", False, 0
    if path in ("/console/banner", "/console/marking"):
        return "other", False, 0
    if path.startswith("/console/session/"):
        if key == "tls12_for_rsa_cards":
            if a[key] and not b[key]:
                return "other", True, 0
            return (
                ("reduce", False, 0) if b[key] and not a[key] else ("other", False, 0)
            )
        old, new = b[key], a[key]
        if new < old:
            return "reduce", False, 0
        if new == old:
            return "other", False, 0
        safe = {"idle_seconds": cs.IDLE_SAFE, "lifetime_seconds": cs.LIFETIME_SAFE}
        return "other", new > safe.get(key, -1), 0
    if path == "/console/trust/cas":
        old, new = set(b["cas"]), set(a["cas"])
        if old and not new:
            # With no CA trusted a revoked certificate is not refused,
            # so emptying the list needs a second person and a confirm.
            return "other", True, TIMER_MAX_WITH_SECOND
        if new - old:
            return "other", True, 0
        return ("reduce", False, 0) if old - new else ("other", False, 0)
    if path == "/console/trust/crl_max_age_hours":
        old, new = b["crl_max_age_hours"], a["crl_max_age_hours"]
        if new < old:
            return "reduce", False, 0
        return "other", new > old, 0
    if path == "/console/trust/crl_reset":
        old, new = set(b["crl_reset"]), set(a["crl_reset"])
        if new - old:
            return "other", True, 0
        return ("reduce", False, 0) if old - new else ("other", False, 0)
    return (
        "other",
        True,
        TIMER_MAX_WITH_SECOND,
    )  # a path with no rule is the most guarded


def derive(cls: str, ops: list, base: dict) -> dict:
    """The facts of a change, from its operations and the settings it starts
    from: dangerous, approvals, confirm_needed with its range, reduces_exposure,
    first_grant. The same code runs when a request is drafted, signed and
    applied; nothing in the request is read."""
    if cls not in CLASSES:
        raise ChangeError("not a class this kernel changes", "ops")
    running = copy.deepcopy(base)
    kinds, second, timer_ceiling = [], False, 0
    for op in ops:
        after = apply_ops(running, cls, [op])
        kind, wants_second, ceiling = _op_effect(cls, op, running, after)
        kinds.append(kind)
        second = second or wants_second
        timer_ceiling = max(timer_ceiling, ceiling)
        running = after
    first = False
    if cls == "console.roles" and second:
        first = not any(
            cs.APPROVER in granted for granted in cs.console_roles(base).values()
        )
    needed = timer_ceiling > 0
    return {
        "dangerous": second,
        "approvals": 1 if second else 0,
        "confirm_needed": needed,
        "confirm_min": TIMER_MIN if needed else 0,
        "confirm_max": (
            (TIMER_MAX_WITH_SECOND if second else TIMER_MAX_ALONE) if needed else 0
        ),
        "reduces_exposure": all(k == "reduce" for k in kinds),
        "first_grant": first,
    }


def understated(declared: dict, derived: dict) -> bool:
    """Whether the request tells signers less than the kernel enforces."""
    return (
        (derived["dangerous"] and not declared["dangerous"])
        or declared["approvals"] < derived["approvals"]
        or (declared["reduces_exposure"] and not derived["reduces_exposure"])
    )


def timer_problem(declared: dict, derived: dict) -> bool:
    """Whether the declared confirm_seconds is outside what the class allows:
    0 where no timer applies, and inside the range where one does."""
    seconds = declared["confirm_seconds"]
    if not derived["confirm_needed"]:
        return seconds != 0
    return not derived["confirm_min"] <= seconds <= derived["confirm_max"]


# -- preview and policy tests -----------------------------------------------------------


def _test(name: str, result: str, detail: str) -> dict:
    return {"name": name, "result": result, "detail": detail}


def _admin_persons(store: Path) -> int | None:
    try:
        roles = load_roles(store)
        identities = load_identities(Path(store) / "operators")
    except OperatorAuthError:
        return None
    if roles is None:
        return None
    by_user = {i["user"]: i.get("person", i["user"]) for i in identities.values()}
    return len({by_user[u] for u, r in roles.items() if ADMIN in r and u in by_user})


def default_interface_check(bind: dict) -> dict:
    """A bind off loopback names an interface the kernel cannot check yet: the
    test fails, so no such bind applies until a check is installed."""
    return _test(
        "bind is loopback or an address of a named interface",
        "fail",
        "the interface of a bind off loopback cannot be checked by this kernel",
    )


def policy_tests(
    store: Path,
    before: dict,
    after: dict,
    interface_check: Callable[[dict], dict] | None = None,
    extra: tuple = (),
) -> list[dict]:
    """The named, deterministic tests of the settings a change leaves."""
    now = cs.effective(after)
    tests = []
    wild = cs.is_wildcard(now["bind"]["address"])
    tests.append(
        _test(
            "bind is not a wildcard",
            "fail" if wild else "pass",
            "0.0.0.0 and :: are always refused" if wild else now["bind"]["address"],
        )
    )
    loopback = cs.is_loopback(now["bind"]["address"])
    if loopback:
        tests.append(
            _test(
                "bind is loopback or an address of a named interface",
                "pass",
                "loopback",
            )
        )
    else:
        tests.append((interface_check or default_interface_check)(now["bind"]))
    off = not loopback
    empty = not now["allow"]
    tests.append(
        _test(
            "allowlist is not empty off loopback",
            "fail" if off and empty else "pass",
            "off loopback with no allowlist" if off and empty else "",
        )
    )
    if now["enabled"]:
        tests.append(
            _test(
                "banner is set",
                "pass" if now["banner"] else "fail",
                "" if now["banner"] else "the console is on with no consent banner",
            )
        )
        tests.append(
            _test(
                "server certificate is named",
                "pass" if now["server_cert_sha256"] else "fail",
                "" if now["server_cert_sha256"] else "no server certificate SHA-256",
            )
        )
        has = bool(now["roles"])
        tests.append(
            _test(
                "a console role is held",
                "pass" if has else "fail",
                "" if has else "the console is on and nobody holds a console role",
            )
        )
    persons = _admin_persons(store)
    enough = persons is not None and persons >= 2
    if not enough:
        tests.append(
            _test("two persons hold admin", "warn", "fewer than two persons hold admin")
        )
    login = now["test_login"]
    if login is not None and cs.effective(before)["test_login"] != login:
        tests.append(
            _test(
                "test login needs a loopback bind",
                "pass" if loopback else "fail",
                ""
                if loopback
                else "a test login is never made for a bind off loopback",
            )
        )
        tests.append(
            _test(
                "test login needs the console on",
                "pass" if now["enabled"] else "fail",
                "" if now["enabled"] else "the console is off, so nothing could use it",
            )
        )
    cleared = (
        cs.effective(before)["test_login"] is not None and now["test_login"] is None
    )
    if cleared:
        tests.append(
            _test("test login is cleared", "pass", "the change clears the test login")
        )
    for check in extra:
        tests.extend(check(store, before, after))
    return tests


def build_preview(
    store: Path,
    cls: str,
    ops: list,
    base: dict,
    interface_check=None,
    extra: tuple = (),
) -> dict:
    running, diff = copy.deepcopy(base), []
    for op in ops:
        after = apply_ops(running, cls, [op])
        diff.append(
            {
                "op": op["op"],
                "path": op["path"],
                "before": cs.get_path(running, op["path"]),
                "after": cs.get_path(after, op["path"]),
            }
        )
        running = after
    return {
        "diff": diff,
        "tests": policy_tests(store, base, running, interface_check, extra),
    }


def preview_sha256(preview: dict) -> str:
    """The digest a request carries: the diff and the tests that pass or fail.
    A warning is shown to signers and left out, so a change in who holds admin
    does not void a signed request."""
    body = {
        "diff": preview["diff"],
        "tests": [t for t in preview["tests"] if t["result"] != "warn"],
    }
    return hashlib.sha256(canonical(body)).hexdigest()


# -- who signs ------------------------------------------------------------------------


def identities_by_user(store: Path) -> dict[str, dict]:
    """The named operators by user id: name, fingerprint and person (the user id
    the person first had, else the user id). OperatorAuthError when an operator
    file does not read."""
    found = {}
    for fingerprint, record in load_identities(Path(store) / "operators").items():
        found[record["user"]] = {
            "user": record["user"],
            "name": record["name"],
            "fingerprint": fingerprint,
            "person": record.get("person", record["user"]),
        }
    return found


def merged_roles(store: Path, settings: dict) -> dict[str, list[str]] | None:
    """Each user's roles.json roles and console roles together, or None when
    there is no roles.json. With none, nothing is signed or applied."""
    roles = load_roles(store)
    if roles is None:
        return None
    merged = {user: list(granted) for user, granted in roles.items()}
    for user, granted in cs.console_roles(settings).items():
        merged[user] = sorted(set(merged.get(user, [])) | set(granted))
    return merged


def signature_body(
    role: str,
    sha: str,
    node: str,
    user: str,
    name: str,
    fingerprint: str,
    signed_at: str,
    nonce: str,
    apply_after: str | None,
    apply_before: str | None,
) -> dict:
    return {
        "version": SIGNATURE_VERSION,
        "change_sha256": sha,
        "role": role,
        "node": node,
        "user": user,
        "name": name,
        "fingerprint": fingerprint,
        "signed_at": signed_at,
        "nonce": nonce,
        "apply_after": apply_after,
        "apply_before": apply_before,
    }


def signature_message(body: dict) -> bytes:
    return CHANGE_LABEL + b"\0" + canonical(body)


def confirm_body(
    sha: str, code: str, node: str, user: str, name: str, fingerprint: str,
    signed_at: str, nonce: str,
) -> dict:  # fmt: skip
    return {
        "version": SIGNATURE_VERSION,
        "change_sha256": sha,
        "code": code,
        "node": node,
        "user": user,
        "name": name,
        "fingerprint": fingerprint,
        "signed_at": signed_at,
        "nonce": nonce,
    }


def confirm_message(body: dict) -> bytes:
    return CONFIRM_LABEL + b"\0" + canonical(body)


def signature_path(store: Path, change_id: str, role: str, user: str) -> Path:
    return folder(store, SIGNATURES) / change_id / f"{role}-{user}.json"


def record_bytes(body: dict, signature_hex: str) -> bytes:
    return canonical({**body, "signature": signature_hex}) + b"\n"


_RECORD_KEYS = {
    "version", "change_sha256", "role", "node", "user", "name", "fingerprint",
    "signed_at", "nonce", "apply_after", "apply_before", "signature",
}  # fmt: skip


class SignatureRecord:
    """One signature file, read: the role and user its name gives and the
    fields it holds. Only role, signed_at, nonce, the window and the signature
    are taken from it when it is checked."""

    def __init__(self, role: str, user: str, record: dict):
        self.role, self.user, self.record = role, user, record
        self.signed_at = parse_time(record["signed_at"])
        self.apply_after = (
            None if record["apply_after"] is None else parse_time(record["apply_after"])
        )
        self.apply_before = (
            None
            if record["apply_before"] is None
            else parse_time(record["apply_before"])
        )
        self.nonce = record["nonce"]
        self.signature = record["signature"]


def read_signatures(store: Path, change_id: str) -> list[SignatureRecord]:
    """Every signature file of a request, or Refusal("signature") for one that
    is not a record. A name that is not role-user.json is not a record."""
    directory = folder(store, SIGNATURES) / change_id
    try:
        names = sorted(os.listdir(directory))
    except FileNotFoundError:
        return []
    except OSError:
        raise Refusal("the signatures cannot be listed", "signature") from None
    found = []
    for name in names:
        if name.startswith("."):
            continue
        match = _RECORD_NAME.fullmatch(name)
        if match is None:
            raise Refusal("a file in the signatures is not a record", "signature")
        try:
            data = read_limited(directory / name, MAX_RECORD_BYTES)
            record = strict_json(data)
            if (
                not isinstance(record, dict)
                or set(record) != _RECORD_KEYS
                or record["role"] != match.group(1)
                or record["user"] != match.group(2)
                or record["version"] != SIGNATURE_VERSION
                or not _NONCE.fullmatch(str(record["nonce"]))
                or not isinstance(record["signature"], str)
                or not _hex64(record["change_sha256"])
                or (record["apply_before"] is None and record["role"] != "withdraw")
            ):
                raise ChangeError("not a signature record")
            found.append(SignatureRecord(match.group(1), match.group(2), record))
        except (OSError, ValueError, RecursionError, ChangeError, TypeError):
            raise Refusal("a signature file is not a record", "signature") from None
    return found


def governing_window(
    records: list[SignatureRecord],
) -> tuple[datetime, datetime] | None:
    """The intersection of every record's window: it starts at the latest
    apply_after (the signing time where none is set) and ends at the earliest
    apply_before. None when it is empty."""
    if not records:
        return None
    start = max(r.apply_after or r.signed_at for r in records)
    end = min(r.apply_before for r in records)
    return (start, end) if start <= end else None


def signature_problem(
    record: SignatureRecord, idents, pinned, sha: str, node: str
) -> str | None:
    """Why record is not a signature of the request with digest sha, or None
    when it is: the digest it names, a named operator, a pinned certificate,
    and the card signature over a body rebuilt from values the kernel holds.
    Its role, window, revocation and persons are checked when the change is
    applied."""
    if record.record["change_sha256"] != sha:
        return "digest"
    ident = idents.get(record.user)
    if ident is None:
        return "not named"
    cert = pinned.get(ident["fingerprint"])
    if cert is None:
        return "not pinned"
    body = signature_body(
        record.role, sha, node, record.user, ident["name"], ident["fingerprint"],
        record.record["signed_at"], record.nonce,
        record.record["apply_after"], record.record["apply_before"],
    )  # fmt: skip
    try:
        CardAuthenticator._verify(
            cert, bytes.fromhex(record.signature), signature_message(body),
            ident["fingerprint"],
        )  # fmt: skip
    except (OperatorAuthError, ValueError):
        return "signature"
    return None


def withdraw_mark_path(store: Path, change_id: str) -> Path:
    """The file `changes withdraw` leaves for a request that does not reduce
    exposure: named by the id alone."""
    return folder(store, WITHDRAWN) / change_id


def reduces_exposure(store: Path, request: dict, state: cs.Scan) -> bool:
    """Whether the request reduces exposure, judged against the version it
    starts from. False when that cannot be told."""
    try:
        base = cs.load_backed(store, state, request["base_version"])
        return derive(request["class"], request["ops"], base.settings)[
            "reduces_exposure"
        ]
    except (ChangeError, cs.SettingsError):
        return False


def withdraw_mark(
    store: Path, request: dict, state: cs.Scan, reducing: bool | None = None
) -> list[str] | None:
    """[who] when the request is withdrawn by a mark: the file is there and the
    request does not reduce exposure, which only signatures withdraw. None
    otherwise. reducing is given when the caller has it already."""
    mark = withdraw_mark_path(store, request["id"])
    if not os.path.lexists(mark):
        return None
    if reducing is None:
        reducing = reduces_exposure(store, request, state)
    if reducing:
        return None
    try:
        return [str(strict_json(read_limited(mark, 1024)).get("user", "-"))[:64]]
    except (OSError, ValueError, RecursionError, AttributeError):
        return ["-"]


def _names_in(directory: Path) -> set[str]:
    """The names in a folder, none when it cannot be listed."""
    try:
        return set(os.listdir(directory))
    except OSError:
        return set()


def open_requests(store: Path, state: cs.Scan) -> list[str]:
    """The ids of the requests in pending/ that are not closed, sorted: an id
    that is not an id, one the log shows consumed, one with a file in applied/
    and one a withdraw mark closes are left out."""
    try:
        names = sorted(os.listdir(folder(store, PENDING)))
    except OSError:
        return []
    # The two closed folders are listed once, not looked into for each name.
    applied, marks = (_names_in(folder(store, d)) for d in (APPLIED, WITHDRAWN))
    found = []
    for name in names:
        change_id = name[:-5]
        if not name.endswith(".json") or not id_ok(change_id):
            continue
        if change_id in state.consumed or name in applied:
            continue
        if change_id in marks:
            try:
                request = read_request(store, change_id)
            except (ChangeError, OSError):
                request = None
            if request is not None and withdraw_mark(store, request, state):
                continue
        found.append(change_id)
    return found


def default_apply_before(
    request: dict, role: str, signed_at: datetime, needs_second: bool
) -> datetime:
    """30 minutes after signing; for a requester whose class needs a second
    person, until the request expires (within 24 hours of signing)."""
    expires = parse_time(request["expires_at"])
    if role == "requester" and needs_second:
        return min(expires, signed_at + WINDOW_LIMIT)
    return min(expires, signed_at + timedelta(minutes=SINGLE_WINDOW_MINUTES))


# -- the confirm code -------------------------------------------------------------------

CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # 32 symbols, no I L O U
CODE_LENGTH = 8


def check_character(text: str) -> str:
    """The Luhn mod 32 check character of text, which holds only symbols of
    CODE_ALPHABET."""
    base, factor, total = len(CODE_ALPHABET), 2, 0
    for char in reversed(text):
        addend = factor * CODE_ALPHABET.index(char)
        factor = 1 if factor == 2 else 2
        total += addend // base + addend % base
    return CODE_ALPHABET[(base - total % base) % base]


def new_code() -> str:
    """A confirm code: 8 symbols from the approved generator (40 bits) and
    their check character."""
    bits = int.from_bytes(rng.random_bytes(5), "big")
    body = "".join(CODE_ALPHABET[(bits >> (5 * i)) & 31] for i in range(CODE_LENGTH))
    return body + check_character(body)


def code_problem(code) -> str | None:
    """Why code is not a whole confirm code (length, symbols, check character),
    or None. Only the kernel can tell whether it is the right one."""
    if not isinstance(code, str) or len(code) != CODE_LENGTH + 1:
        return f"a confirm code is {CODE_LENGTH + 1} characters"
    if any(c not in CODE_ALPHABET for c in code):
        return "a confirm code holds only digits and capital letters but I L O U"
    if check_character(code[:-1]) != code[-1]:
        return "the last character does not match: a character is mistyped"
    return None


# -- drafting (the command line and the console both file requests this way) ------------------


def make_request(
    store: Path,
    cls: str,
    ops: list,
    requester: dict,
    summary: str,
    *,
    confirm_seconds: int | None = None,
    first_grant: dict | None = None,
    via: str = "cli",
    now: datetime | None = None,
    mac_key=None,
    interface_check=None,
    extra_tests: tuple = (),
) -> dict:
    """A request for ops of cls from the version in force: the base, the facts
    the kernel derives and the preview, all computed here. requester is
    {user, person, fingerprint}. ChangeError when the ops, the summary or the
    timer are not valid. Nothing is written."""
    now = now or utc_now()
    try:
        node = node_id.read_node(store)
    except node_id.NodeIdError:
        raise ChangeError("node.json cannot be used", "node") from None
    if node is None:
        raise ChangeError(
            "this device has no node id yet: start the kernel once", "node"
        )
    try:
        base = cs.in_force(store, mac_key)
    except cs.SettingsError as exc:
        raise ChangeError(str(exc), "held") from None
    derived = derive(cls, ops, base.settings)
    preview = build_preview(
        store, cls, ops, base.settings, interface_check, extra_tests
    )
    if confirm_seconds is None:
        confirm_seconds = TIMER_DEFAULT if derived["confirm_needed"] else 0
    declared = {
        "dangerous": derived["dangerous"],
        "approvals": derived["approvals"],
        "confirm_seconds": confirm_seconds,
        "reduces_exposure": derived["reduces_exposure"],
    }
    if timer_problem(declared, derived):
        want = (
            f"{derived['confirm_min']} to {derived['confirm_max']} seconds"
            if derived["confirm_needed"]
            else "none"
        )
        raise ChangeError(f"this change takes a confirm timer of {want}", "timer")
    while True:
        change_id = rng.random_hex(8)
        if redact(change_id) == change_id:  # an id the audit log keeps as it is
            break
    request = {
        "version": REQUEST_VERSION,
        "kind": REQUEST_KIND,
        "id": change_id,
        "node": node,
        "class": cls,
        "ops": ops,
        "summary": summary,
        "base_version": base.number,
        "base_sha256": base.sha or hashlib.sha256(canonical({})).hexdigest(),
        "preview_sha256": preview_sha256(preview),
        "declared": declared,
        "requested_by": {**requester, "via": via},
        "created_at": stamp(now),
        "expires_at": stamp(now + timedelta(hours=EXPIRY_HOURS)),
    }
    if derived["first_grant"]:
        if first_grant is None:
            raise ChangeError(
                "the first operator or approver grant names both signers and who "
                "witnessed it (--second and --witnessed-by)",
                "first grant",
            )
        request["first_grant"] = first_grant
    elif first_grant is not None:
        raise ChangeError("this change is not a first grant", "first grant")
    check_request(request)
    return request


def file_request(store: Path, request: dict) -> None:
    """Publish the request in pending/, never replacing one."""
    make_folders(store)
    publish(request_path(store, request["id"]), request_bytes(request))


def publish_mark(store: Path, mark: dict) -> str:
    """A mark: a file the kernel acts on at its next tick. It carries no
    authority; the kernel runs its own checks on whatever it asks for."""
    make_folders(store)
    name = f"{mark['kind']}-{rng.random_hex(8)}.json"
    publish(folder(store, MARKS) / name, canonical(mark) + b"\n")
    return name


MARK_KINDS = {
    "apply": {"kind", "change"},
    "revert": {"kind", "change", "user"},
    "abort": {"kind", "change", "user"},
}


def parse_mark(data: bytes) -> dict | None:
    try:
        mark = strict_json(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(mark, dict) or mark.get("kind") not in MARK_KINDS:
        return None
    if set(mark) != MARK_KINDS[mark["kind"]]:
        return None
    if "change" in mark and not id_ok(mark["change"]):
        return None
    if "user" in mark and user_id_problem(mark["user"]):
        return None
    return mark


# -- the engine ---------------------------------------------------------------------------------


def default_trust_check(store: Path, user: str, fingerprint: str, reduces: bool):
    """No chain or revocation check is installed. With a CA bundle in the
    store and no check to use it, a signer cannot be shown not revoked, so the
    signature is refused."""
    if (cs.console_dir(store) / "trust" / "ca-bundle.pem").exists():
        return "revocation stale"
    return None


def _fix_test_login(settings: dict, request: dict, now: datetime) -> dict:
    """settings with a test login this request set given its change id and its
    end time, the time of this apply plus its hours: no request names either,
    so the 24 hour ceiling cannot be stretched."""
    login = settings.get("console", {}).get("test_login")
    if request["class"] != TEST_LOGIN_CLASS or login is None or "change" in login:
        return settings
    out = copy.deepcopy(settings)
    login = out["console"]["test_login"]
    login["change"] = request["id"]
    login["expires_at"] = stamp(now + timedelta(hours=login["hours"]))
    problem = cs.settings_problem(out)
    if problem:
        raise Refusal("the settings do not read", "digest")
    return out


class Plan:
    """What a request that passed every check will change."""

    def __init__(self, request, sha, derived, base, settings, signers, window):
        self.request, self.sha, self.derived = request, sha, derived
        self.base, self.settings = base, settings
        self.signers, self.window = signers, window


class ChangeEngine:
    """Applies, confirms and reverts changes for a store. audit(action, actor,
    resource, details) writes a keyed entry and raises when it cannot. The
    engine is the kernel's: the command line files requests, signatures and
    marks, and the engine acts on them under the lock of console/current.lock,
    taken before call_lock."""

    def __init__(
        self,
        store: Path,
        *,
        audit: Callable[[str, str, str, dict], None],
        mac_key=None,
        call_lock=None,
        alive: Callable[[], bool] | None = None,
        now: Callable[[], datetime] = utc_now,
        boot: Callable[[], float] = boot_time,
        environ: Mapping[str, str] | None = None,
        trust_check=None,
        pinning_check=None,
        clock_check=None,
        interface_check=None,
        extra_tests: tuple = (),
        timers: bool = True,
        on_test_login: Callable[[str, str, str], None] | None = None,
    ):
        self.store = Path(store)
        self._audit = audit
        self._mac_key = mac_key
        self._call_lock = call_lock
        self._alive = alive
        self._now, self._boot = now, boot
        self._environ = os.environ if environ is None else environ
        self._trust_check = trust_check or default_trust_check
        self._pinning_check = pinning_check or (lambda store, user, fp: None)
        self._clock_check = clock_check or (lambda moment: None)
        self._interface_check = interface_check
        self._extra_tests = extra_tests
        self._use_timers = timers
        # Told of a test login once its enabling entry is written: change id,
        # user and end time.
        self._on_test_login = on_test_login
        # Memory only: a confirm code and anything derived from it stays here.
        self._codes: dict[str, str] = {}
        self._deadlines: dict[str, float] = {}
        self._timer: threading.Timer | None = None
        self._refused_nonces: dict[str, float] = {}
        self._refusals: dict[str, dict] = {}
        self._flushed: dict[str, float] = {}
        # A revert whose entry is not written yet, held here before any write
        # so that a disk that takes nothing still holds the console.
        self._mem_hold: dict | None = None
        self._seen: tuple | None = None  # (log signature, last_seen result)

    # -- locking and reading ------------------------------------------------------

    CALL_LOCK_SECONDS = 30.0

    @contextlib.contextmanager
    def _locked(self):
        """The console lock first, then the call lock inside it, never the
        other way. A call lock not free within CALL_LOCK_SECONDS is refused.
        When the engine was given a liveness check, a kernel that is gone is
        refused before the console lock is taken, so nothing is created."""
        if self._alive is not None and not self._alive():
            raise KernelGone("the kernel is gone", "busy")
        with cs.current_lock(self.store):
            lock = self._call_lock
            if lock is None or getattr(lock, "held_here", lambda: False)():
                yield
                return
            if not lock.acquire(timeout=self.CALL_LOCK_SECONDS):
                raise LockBusy("the call lock is not free", "busy")
            try:
                yield
            finally:
                lock.release()

    def _scan(self) -> cs.Scan:
        key = self._mac_key() if callable(self._mac_key) else self._mac_key
        return cs.scan(self.store, key)

    def _record(self, action: str, actor: str, resource: str, details: dict) -> None:
        self._audit(action, actor, resource, details)

    def held(self) -> bool:
        """Whether a revert is waiting for its audit entry. While it is, the
        console is held: every console call is refused."""
        return self._mem_hold is not None or self._scan().held is not None

    def pending(self) -> dict | None:
        """The change pending confirm: its id, versions and confirm_until."""
        return self._scan().pending

    def confirm_code(self, change_id: str) -> str | None:
        """The confirm code of the change pending confirm, or None. Only the
        console's method that shows it to the requester or an approver calls
        this; no file, entry or other reply holds the code."""
        pending = self.pending()
        if pending is None or pending["id"] != change_id:
            return None
        return self._codes.get(change_id)

    # -- apply ----------------------------------------------------------------------------------

    def apply(self, change_id: str, via: str = "mark") -> dict:
        """Run every check in order and, when they all pass, make the new
        version. Refusal (reason) otherwise, recorded as change_apply_refused."""
        with self._locked():
            try:
                return self._apply_locked(change_id, via)
            except Refusal as exc:
                with contextlib.suppress(Exception):
                    self._record(
                        "change_apply_refused", "kernel", change_id,
                        {"reason": exc.reason, "via": via},
                    )  # fmt: skip
                raise

    def _consumed(self, change_id: str, state: cs.Scan) -> bool:
        return change_id in state.consumed or os.path.lexists(
            folder(self.store, APPLIED) / f"{change_id}.json"
        )

    def _apply_locked(self, change_id: str, via: str) -> dict:
        store, now = self.store, self._now()
        if not id_ok(change_id) or not os.path.lexists(request_path(store, change_id)):
            raise Refusal("no such request", "not found")
        try:
            request = read_request(store, change_id)
            bad = None
        except Refusal as exc:
            request, bad = None, exc
        state = self._scan()
        if self._consumed(change_id, state) or (
            request is not None and self._withdrawn(request)
        ):
            raise Refusal("the request was used or withdrawn", "consumed")
        if request is not None and now > parse_time(request["expires_at"]):
            raise Refusal("the request has expired", "expired")
        if (
            self._mem_hold is not None
            or state.held is not None
            or cs.read_held(store) is not None
        ):
            raise Refusal("a revert is waiting for its entry", HOLD_REASON)
        try:
            base = cs.load_backed(store, state, state.expected)
        except cs.SettingsError:
            raise Refusal("the version in force does not check", HOLD_REASON) from None
        try:
            roles = merged_roles(store, base.settings)
            file_roles = load_roles(store)
        except OperatorAuthError:
            roles = file_roles = None
        if roles is None or file_roles is None:
            raise Refusal("there is no roles file", "no roles")
        try:
            node = node_id.read_node(store)
        except node_id.NodeIdError:
            node = None
        if request is not None and (node is None or request["node"] != node):
            raise Refusal("the request is for another node", "node")
        if bad is not None:
            raise Refusal("the stored request is not valid", "digest")
        sha = change_sha256(request)
        records = read_signatures(store, change_id)
        if any(r.record["change_sha256"] != sha for r in records):
            raise Refusal("a signature names another digest", "digest")
        try:
            derived = derive(request["class"], request["ops"], base.settings)
            new_settings = apply_ops(base.settings, request["class"], request["ops"])
        except ChangeError:
            raise Refusal("the operations do not apply", "digest") from None
        new_settings = _fix_test_login(new_settings, request, now)
        if request["base_version"] != base.number or request["base_sha256"] != (
            base.sha or hashlib.sha256(canonical({})).hexdigest()
        ):
            raise Refusal("the request starts from another version", "stale")
        if state.pending is not None:
            raise Refusal("a change is pending confirm", "busy")
        needed = [r for r in records if r.role in ("requester", "approver")]
        requesters = [r for r in needed if r.role == "requester"]
        approvers = [r for r in needed if r.role == "approver"]
        needed = requesters + approvers
        if not requesters or len(approvers) < request["declared"]["approvals"]:
            raise Refusal("the request is not fully signed", "unsigned")
        try:
            idents = identities_by_user(store)
            pinned = load_pinned(store / "operators")
        except OperatorAuthError:
            raise Refusal("the operator files do not read", "not named") from None
        self._check_signatures(needed, idents, pinned, sha, node)
        self._check_times(request, needed, now)
        if timer_problem(request["declared"], derived):
            raise Refusal("the timer is outside what the class allows", "timer")
        self._check_signers(needed, idents, pinned, derived["reduces_exposure"], base)
        self._check_roles(
            request, requesters, approvers, derived, file_roles, base, idents
        )
        self._check_grantees(base.settings, new_settings, idents)
        self._check_test_login(request, new_settings, idents, pinned)
        self._check_facts(request, derived, store)
        preview = build_preview(
            store, request["class"], request["ops"], base.settings,
            self._interface_check, self._extra_tests,
        )  # fmt: skip
        if preview_sha256(preview) != request["preview_sha256"]:
            raise Refusal("the preview differs now", "preview")
        if any(t["result"] == "fail" for t in preview["tests"]):
            raise Refusal("a policy test fails", "tests")
        after = cs.effective(new_settings)
        if (
            ctl.in_force(cs.effective(base.settings)["test_login"], state, now)
            and after["enabled"]
            and not cs.is_loopback(after["bind"]["address"])
        ):
            raise Refusal("the test login is on", "test login on")
        if self._clock_check(now):
            raise Refusal("the clock is not trusted", "clock")
        signers = [
            {
                "user": r.user,
                "fingerprint": idents[r.user]["fingerprint"],
                "role": r.role,
            }
            for r in needed
        ]
        window = governing_window(needed)
        return self._commit(
            Plan(request, sha, derived, base, new_settings, signers, window),
            via,
            state,
            now,
        )

    # -- the checks, in the order of the refusal reasons -------------------------------------------

    def _check_signatures(self, records, idents, pinned, sha, node) -> None:
        """Each signature, checked against a body rebuilt from values the
        kernel holds. A signer with no named operator or no pinned certificate
        is refused by a later check."""
        for r in records:
            if signature_problem(r, idents, pinned, sha, node) == "signature":
                raise Refusal("a signature does not verify", "signature")

    def _check_times(self, request: dict, records, now: datetime) -> None:
        created, expires = (
            parse_time(request["created_at"]), parse_time(request["expires_at"]),
        )  # fmt: skip
        for r in records:
            before = r.apply_before
            if (
                not created <= r.signed_at <= expires
                or before is None
                or before > expires
                or before - r.signed_at > WINDOW_LIMIT
                or (r.apply_after is not None and r.apply_after > before)
            ):
                raise Refusal(
                    "a signature is outside the request's times", "signature time"
                )
        window = governing_window(records)
        if window is None or not window[0] <= now <= window[1]:
            raise Refusal("outside the window every signer allowed", "window")

    def _check_signers(self, records, idents, pinned, reduces: bool, base) -> None:
        for r in records:
            ident = idents.get(r.user)
            if ident is not None and ident["fingerprint"] not in pinned:
                raise Refusal("a signer's certificate is not pinned", "not pinned")
        for r in records:
            if r.user not in idents:
                raise Refusal("a signer has no named operator", "not named")
        for r in records:
            try:
                _check_validity(pinned[idents[r.user]["fingerprint"]], r.user)
            except OperatorAuthError:
                raise Refusal(
                    "a signer's certificate is out of date", "certificate dates"
                ) from None
        for r in records:
            if key_problem(pinned[idents[r.user]["fingerprint"]]):
                raise Refusal("a signer's key is not accepted", "weak key")
        for r in records:
            why = self._trust_check(
                self.store, r.user, idents[r.user]["fingerprint"], reduces
            )
            if why:
                raise Refusal("a signer's certificate is not shown valid", why)
        try:
            limit = idle_days(self._environ)
        except OperatorAuthError:
            raise Refusal("the idle setting does not read", "idle operator") from None
        for r in records:
            if self._idle(r.user, limit):
                raise Refusal("a signer is disabled as idle", "idle operator")

    def _check_grantees(self, before: dict, after: dict, idents) -> None:
        """A console role goes only to an identity the pinning check accepts: a
        named operator whose card was proved to hold its key."""
        held = cs.console_roles(before)
        for user, granted in cs.console_roles(after).items():
            if set(granted) - set(held.get(user, [])):
                fingerprint = idents.get(user, {}).get("fingerprint", "")
                if self._pinning_check(self.store, user, fingerprint):
                    raise Refusal(
                        "a console role goes to an operator whose card was not "
                        "proved, or whose pinning is not recorded",
                        "pinning",
                    )

    def _check_test_login(self, request, settings: dict, idents, pinned) -> None:
        """A test login goes only to a named operator whose certificate is
        pinned: the session it grants is that operator's."""
        login = cs.effective(settings)["test_login"]
        if login is None or login.get("change") != request["id"]:
            return
        ident = idents.get(login["user"])
        if ident is None:
            raise Refusal("the test login names no named operator", "not named")
        if ident["fingerprint"] not in pinned:
            raise Refusal("the test login's operator is not pinned", "not pinned")
        why = self._trust_check(self.store, login["user"], ident["fingerprint"], False)
        if why:
            raise Refusal("the test login's operator fails the trust check", why)
        if self._pinning_check(self.store, login["user"], ident["fingerprint"]):
            raise Refusal(
                "the test login's operator has no recorded pinning", "pinning"
            )

    def _check_roles(
        self, request, requesters, approvers, derived, file_roles, base, idents
    ):
        need = ROLES_FOR_CLASS[request["class"]]
        for r in requesters:
            if need not in file_roles.get(r.user, []):
                raise Refusal("the requester does not hold the role", "role")
        holders = cs.console_roles(base.settings)
        for r in approvers:
            if derived["first_grant"]:
                ok = ADMIN in file_roles.get(r.user, [])
            else:
                ok = cs.APPROVER in holders.get(r.user, [])
            if not ok:
                raise Refusal("an approver does not hold the role", "role")
        drafter = request["requested_by"]["person"]
        person = {u: i["person"] for u, i in idents.items()}
        for r in requesters:
            if person[r.user] != drafter:
                raise Refusal(
                    "the requester is not the drafter's person", "not drafter"
                )
        requester_persons = {person[r.user] for r in requesters} | {drafter}
        for r in approvers:
            if person[r.user] in requester_persons:
                raise Refusal("an approver is the requester's person", "self approval")
        grant = request.get("first_grant")
        if derived["first_grant"]:
            first = {(r.user, idents[r.user]["fingerprint"]) for r in requesters}
            second = {(r.user, idents[r.user]["fingerprint"]) for r in approvers}
            if (
                grant is None
                or first != {(grant["first"]["user"], grant["first"]["fingerprint"])}
                or second != {(grant["second"]["user"], grant["second"]["fingerprint"])}
            ):
                raise Refusal(
                    "the signers are not the two the grant names", "first grant"
                )
        elif grant is not None:
            raise Refusal("the request is not a first grant", "first grant")
        for r in requesters + approvers:
            why = self._pinning_check(self.store, r.user, idents[r.user]["fingerprint"])
            if why:
                raise Refusal(
                    "a signer's pinning is not recorded by two admins", "pinning"
                )

    def _check_facts(self, request, derived, store) -> None:
        if understated(request["declared"], derived):
            raise Refusal(
                "the request declares less than the kernel derives", "understated"
            )
        try:
            idents = identities_by_user(store)
            records = [
                r for r in read_signatures(store, request["id"]) if r.role == "approver"
            ]
        except (OperatorAuthError, Refusal):
            raise Refusal("the approvals cannot be read", "approvals") from None
        persons = {idents[r.user]["person"] for r in records if r.user in idents}
        if len(persons) < derived["approvals"]:
            raise Refusal("fewer persons approved than the kernel derives", "approvals")

    def _withdrawn(self, request: dict) -> bool:
        try:
            return (
                self.withdrawal(request, read_signatures(self.store, request["id"]))
                is not None
            )
        except (Refusal, OSError, ValueError):
            return False

    def _reduces(self, request: dict, state: cs.Scan) -> bool:
        return reduces_exposure(self.store, request, state)

    # -- commit ---------------------------------------------------------------------------------------

    def _commit(self, plan: Plan, via: str, state: cs.Scan, now: datetime) -> dict:
        """Write the version, then its entry, then the pointer. A version no
        entry backs counts for nothing, so a failure before the entry leaves
        nothing in force; a failure after it is finished at the next start."""
        store, request = self.store, plan.request
        number = cs.next_number(store, state.expected)
        confirm_seconds = (
            request["declared"]["confirm_seconds"]
            if plan.derived["confirm_needed"]
            else 0
        )
        record = {
            "version": cs.VERSION_FORMAT,
            "number": number,
            "change": request["id"],
            "from_version": plan.base.number,
            "applied_at": stamp(now),
            "confirm_seconds": confirm_seconds,
            "settings": plan.settings,
        }
        path = cs.version_path(store, number)
        try:
            cs.write_atomic(path, cs.version_bytes(record), exclusive=True)
        except OSError:
            raise Refusal("the version cannot be written", "not recorded") from None
        sha = cs.version_sha256(record)
        until = (
            stamp(now + timedelta(seconds=confirm_seconds)) if confirm_seconds else None
        )
        details = {
            "class": request["class"],
            "change_sha256": plan.sha,
            "from_version": plan.base.number,
            "to_version": number,
            "version_sha256": sha,
            "signers": plan.signers,
            "derived": {
                "dangerous": plan.derived["dangerous"],
                "approvals": plan.derived["approvals"],
                "reduces_exposure": plan.derived["reduces_exposure"],
                "confirm_seconds": confirm_seconds,
            },
            "confirm_until": until,
            "via": via,
        }
        actor = request["requested_by"]["user"]
        login = cs.effective(plan.settings)["test_login"]
        fresh = (
            request["class"] == TEST_LOGIN_CLASS
            and login is not None
            and login.get("change") == request["id"]
        )
        if fresh:
            try:
                ctl.init_state(store, request["id"])
            except OSError:
                with contextlib.suppress(OSError):
                    os.unlink(path)
                raise Refusal(
                    "the test login state cannot be written", "not recorded"
                ) from None
        try:
            self._record("change_applied", actor, request["id"], details)
        except Exception:  # noqa: BLE001 - nothing is in force without the entry
            with contextlib.suppress(OSError):
                os.unlink(path)
            raise Refusal("the audit entry cannot be written", "not recorded") from None
        with contextlib.suppress(OSError):
            cs.write_pointer(store, number)
        with contextlib.suppress(OSError):
            publish(
                folder(store, APPLIED) / f"{request['id']}.json",
                canonical({"change_sha256": plan.sha, "to_version": number}) + b"\n",
            )
        if fresh:
            self._enable_test_login(login, actor)
        grant = request.get("first_grant")
        if grant is not None:
            with contextlib.suppress(Exception):
                self._record(
                    "console_first_grant_acknowledged", actor, request["id"],
                    {
                        "first": grant["first"], "second": grant["second"],
                        "witnessed_by": grant["witnessed_by"],
                    },
                )  # fmt: skip
        if confirm_seconds:
            self._arm(request["id"], float(confirm_seconds))
        return {
            "change": request["id"], "to_version": number,
            "confirm_until": until, "version_sha256": sha,
        }  # fmt: skip

    def _enable_test_login(self, login: dict, actor: str) -> None:
        """Record the enabling of a test login. Without this entry the login
        counts for nothing, so a failure here leaves it off."""
        try:
            self._record(
                "console_test_login_enabled", actor, login["user"],
                {
                    "change": login["change"], "expires_at": login["expires_at"],
                    "hours": login["hours"], "reason": login["reason"],
                },
            )  # fmt: skip
        except Exception:  # noqa: BLE001 - the applied version stands; the login is off
            return
        if self._on_test_login is not None:
            with contextlib.suppress(Exception):
                self._on_test_login(login["change"], login["user"], login["expires_at"])

    # -- the confirm window ------------------------------------------------------------------------------

    def _arm(self, change_id: str, seconds: float) -> None:
        """Draw the code and start timing the window on the boot clock."""
        self._codes[change_id] = new_code()
        self._deadlines[change_id] = self._boot() + seconds
        if self._use_timers:
            self._cancel_timer()
            timer = threading.Timer(seconds + 1, self._fired, args=(change_id,))
            timer.daemon = True
            self._timer = timer
            timer.start()

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _forget(self, change_id: str) -> None:
        self._codes.pop(change_id, None)
        self._deadlines.pop(change_id, None)
        self._refused_nonces.clear()
        self._cancel_timer()

    def close(self) -> None:
        """Stop the timer. The window's deadline stays in the version."""
        self._cancel_timer()

    def _fired(self, change_id: str) -> None:
        with contextlib.suppress(Exception):
            self.tick()

    # -- confirm ----------------------------------------------------------------------------------------------

    @staticmethod
    def _confirmer_problem(
        user: str,
        pending: dict,
        request: dict,
        idents: dict,
        file_roles: dict,
        roles: dict,
    ) -> str | None:
        """Why `user` may not confirm the pending change, or None: `signer`
        when they are neither the requester's person nor an approver of it,
        `role` when they lack the role that capacity needs. The requester's
        person holds the class role in roles.json; an approver holds
        console-approver in the roles of the version the change makes."""
        by_role = {s["user"]: s["role"] for s in pending.get("signers", [])}
        requester_persons = {
            idents[u]["person"]
            for u, r in by_role.items()
            if r == "requester" and u in idents
        }
        known = idents.get(user)
        if known is not None and known["person"] in requester_persons:
            if ROLES_FOR_CLASS[request["class"]] not in file_roles.get(user, []):
                return "role"
        elif by_role.get(user) == "approver":
            if cs.APPROVER not in roles.get(user, []):
                return "role"
        else:
            return "signer"
        return None

    def may_read_confirm_code(
        self, change_id: str, user: str, fingerprint: str
    ) -> bool:
        """Whether `user`, on the card with this fingerprint, may confirm the
        change pending confirm, by the checks the confirm check applies to a
        confirm file: the card the engine verifies a confirm against is the
        one named, its certificate is inside its dates and its key is
        accepted, the signer checks of the engine pass (trust, idle limit,
        pinning record), and the person and roles are the confirmer's. False
        for anything that cannot be read."""
        try:
            state = self._scan()
            pending = state.pending
            if pending is None or pending["id"] != change_id:
                return False
            version, _ = cs.read_version_file(self.store, pending["to_version"])
            request = read_request(self.store, change_id)
            idents = identities_by_user(self.store)
            file_roles = load_roles(self.store)
            roles = merged_roles(self.store, version["settings"])
            known = idents.get(user)
            cert = (
                load_pinned(self.store / "operators").get(known["fingerprint"])
                if known is not None
                else None
            )
            if cert is not None:
                _check_validity(cert, user)
        except (
            OSError,
            ValueError,
            RecursionError,
            ChangeError,
            OperatorAuthError,
            cs.SettingsError,
            KeyError,
            TypeError,
        ):
            return False
        if roles is None or file_roles is None or known is None or cert is None:
            return False
        if known["fingerprint"] != fingerprint or key_problem(cert):
            return False
        if self._signer_problem(user, known["fingerprint"]):
            return False
        return (
            self._confirmer_problem(user, pending, request, idents, file_roles, roles)
            is None
        )

    def _confirm_problem(
        self, path: Path, name: str, state: cs.Scan, version: dict, box: dict
    ) -> str | None:
        """Why the confirm file is refused, or None. The body is rebuilt from the
        stored request, the node file, the code in memory and the signer's
        pinned operator file; only the time, the nonce and the signature come
        from the file. The record read is left in box, so what was checked is
        what is used."""
        pending = state.pending
        try:
            record = strict_json(read_limited(path, MAX_RECORD_BYTES))
            box["record"] = record
            if (
                not isinstance(record, dict)
                or set(record) != {"user", "signed_at", "nonce", "signature"}
                or not _NONCE.fullmatch(str(record["nonce"]))
                or not isinstance(record["signature"], str)
                or user_id_problem(record["user"])
                or name != f"{pending['id']}-{record['user']}-{record['nonce']}.json"
            ):
                return "code or signature"
            signed_at = parse_time(record["signed_at"])
            request = read_request(self.store, pending["id"])
            idents = identities_by_user(self.store)
            node = node_id.read_node(self.store)
        except (
            OSError,
            ValueError,
            RecursionError,
            ChangeError,
            OperatorAuthError,
            node_id.NodeIdError,
            TypeError,
        ):
            return "code or signature"
        ident, code = idents.get(record["user"]), self._codes.get(pending["id"])
        try:
            pinned = load_pinned(self.store / "operators")
        except (OperatorAuthError, OSError):
            return "signer"
        cert = pinned.get(ident["fingerprint"]) if ident else None
        if ident is None or cert is None or code is None or node is None:
            return "code or signature"
        body = confirm_body(
            change_sha256(request), code, node, record["user"], ident["name"],
            ident["fingerprint"], record["signed_at"], record["nonce"],
        )  # fmt: skip
        try:
            CardAuthenticator._verify(
                cert, bytes.fromhex(record["signature"]), confirm_message(body),
                ident["fingerprint"],
            )  # fmt: skip
        except (OperatorAuthError, ValueError):
            return "code or signature"
        try:
            file_roles = load_roles(self.store)
            roles = merged_roles(self.store, version["settings"])
            _check_validity(cert, record["user"])
        except OperatorAuthError:
            return "signer"
        if roles is None or file_roles is None or key_problem(cert):
            return "signer"
        if self._signer_problem(record["user"], ident["fingerprint"]):
            return "signer"
        problem = self._confirmer_problem(
            record["user"], pending, request, idents, file_roles, roles
        )
        if problem is not None:
            return problem
        applied = parse_time(version["applied_at"])
        until = applied + timedelta(seconds=version["confirm_seconds"])
        if not applied <= signed_at < until or signed_at > self._now():
            return "late"
        try:
            if os.stat(path).st_mtime > until.timestamp():
                return "late"  # it landed after the deadline
        except OSError:
            return "code or signature"
        if (
            record["nonce"] in state.confirm_nonces
            or record["nonce"] in self._refused_nonces
        ):
            return "nonce"
        return None

    def _signer_problem(self, user: str, fingerprint: str, reduces: bool = False):
        """Why a signer does not count at this moment, from the trust check
        (chain and revocation), the pinning record and the idle limit; None
        when nothing refuses."""
        why = self._trust_check(self.store, user, fingerprint, reduces)
        if why:
            return why
        try:
            limit = idle_days(self._environ)
        except OperatorAuthError:
            return "idle operator"
        if self._idle(user, limit):
            return "idle operator"
        return self._pinning_check(self.store, user, fingerprint)

    def _idle(self, user: str, limit: int | None) -> bool:
        """Whether the idle limit has disabled user. Who was last seen is read
        from the log once and again only when the log has grown."""
        if limit is None:
            return False
        log = cs.audit_log_path(self.store)
        try:
            status = os.stat(log)
            sig = (status.st_ino, status.st_size, status.st_mtime_ns)
        except OSError:
            sig = None
        if self._seen is None or self._seen[0] != sig:
            self._seen = (sig, last_seen(self.store))
        seen = self._seen[1].get(user)
        return seen is None or self._now() - seen > timedelta(days=limit)

    def check_confirms(self) -> str | None:
        """Verify each confirm file published for the change pending confirm.
        The first that checks confirms the change. Files that do not check move
        to refused/ and are counted. Returns the confirmed change id."""
        with self._locked():
            return self._check_confirms_locked(self._scan())

    def _check_confirms_locked(self, state: cs.Scan) -> str | None:
        pending = state.pending
        if (
            pending is None
            or self._mem_hold is not None
            or state.held is not None
            or state.expected != pending["to_version"]
        ):
            return None
        directory = folder(self.store, CONFIRMS)
        try:
            names = sorted(
                n for n in os.listdir(directory) if n.startswith(pending["id"] + "-")
            )
        except OSError:
            return None
        try:
            version, _ = cs.read_version_file(self.store, pending["to_version"])
        except cs.SettingsError:
            return None
        for name in names:
            box: dict = {}
            reason = self._confirm_problem(directory / name, name, state, version, box)
            if reason is None:
                record = box["record"]
                ident = identities_by_user(self.store)[record["user"]]
                self._record(
                    "change_confirmed", record["user"], pending["id"],
                    {
                        "user": record["user"], "fingerprint": ident["fingerprint"],
                        "nonce": record["nonce"], "to_version": pending["to_version"],
                    },
                )  # fmt: skip
                self._forget(pending["id"])
                return pending["id"]
            self._refuse_confirm(directory / name, name, pending["id"], reason)
        return None

    def _refuse_confirm(
        self, path: Path, name: str, change_id: str, reason: str
    ) -> None:
        try:
            record = strict_json(read_limited(path, MAX_RECORD_BYTES))
            nonce, user = str(record.get("nonce", "")), str(record.get("user", "-"))
        except (OSError, ValueError, RecursionError, AttributeError):
            nonce, user = "", "-"
        if nonce:
            self._refused_nonces[nonce] = self._boot()
        aside = folder(self.store, REFUSED) / name
        with contextlib.suppress(OSError):
            os.replace(path, aside)
        slot = self._refusals.setdefault(change_id, {"count": 0})
        slot.update(count=slot["count"] + 1, reason=reason, user=user[:64])

    def _flush_refusals(self) -> None:
        """One change_confirm_refused entry per change per minute, with a count."""
        now = self._boot()
        for change_id, slot in list(self._refusals.items()):
            if now - self._flushed.get(change_id, -1e9) < 60:
                continue
            self._record(
                "change_confirm_refused", "kernel", change_id,
                {"reason": slot["reason"], "user": slot["user"], "count": slot["count"]},
            )  # fmt: skip
            self._flushed[change_id] = now
            del self._refusals[change_id]

    # -- revert --------------------------------------------------------------------------------------------------

    def revert(
        self, change_id: str | None = None, reason: str = "operator", by: str = "kernel"
    ) -> dict:
        """Move `current` back to the version in force before the change
        pending confirm. Only that change, and only while `current` names its
        version: not pending, or superseded, otherwise. It writes no new
        content, and it never waits on the audit log."""
        with self._locked():
            return self._revert_locked(change_id, reason, by)

    def _revert_locked(
        self, change_id, reason: str, by: str, late: bool = False
    ) -> dict:
        state = self._scan()
        pending = state.pending
        if state.held is not None or self._mem_hold is not None:
            raise Refusal("a revert is waiting for its entry", HOLD_REASON)
        if pending is None or (change_id is not None and pending["id"] != change_id):
            self._revert_refused(change_id or "-", "not pending")
        if state.expected != pending["to_version"]:
            self._revert_refused(pending["id"], "superseded")
        target = pending["from_version"]
        if not isinstance(target, int):
            self._revert_refused(pending["id"], "not pending")
        hold = {
            "change": pending["id"],
            "from": pending["to_version"],
            "to": target,
            "reason": reason,
            "by": by,
        }
        # Held in memory first: the console is held whatever the disk takes.
        self._mem_hold = hold
        self._forget(pending["id"])
        self._write_hold(hold)
        if self._finish_hold(hold, late=late):
            return {"change": pending["id"], "to_version": target, "held": False}
        return {"change": pending["id"], "held": True}

    def _write_hold(self, hold: dict) -> None:
        """The pointer's move and the hold file, each as far as the disk
        allows: the hold is in memory already."""
        with contextlib.suppress(Exception):
            cs.write_pointer(self.store, hold["to"])
        with contextlib.suppress(Exception):
            cs.write_atomic(cs.held_path(self.store), canonical(hold) + b"\n")

    def _finish_hold(self, hold: dict, late: bool) -> bool:
        """Write the entries of a revert and lift the hold. False, with the
        hold kept, when the log does not take them yet."""
        try:
            if late:
                self._record(
                    "console_held", "kernel", "console", {"change": hold["change"]}
                )
            self._record(
                "change_reverted", hold["by"], hold["change"],
                {
                    "reason": hold["reason"], "from_version": hold["from"],
                    "to_version": hold["to"], "by": hold["by"], "late": late,
                },
            )  # fmt: skip
        except Exception:  # noqa: BLE001 - the next tick tries again
            return False
        self._mem_hold = None
        with contextlib.suppress(OSError):
            os.unlink(cs.held_path(self.store))
        with contextlib.suppress(Exception):
            cs.write_pointer(self.store, hold["to"])
        return True

    def _revert_refused(self, change_id: str, reason: str) -> None:
        with contextlib.suppress(Exception):
            self._record(
                "change_revert_refused", "kernel", change_id, {"reason": reason}
            )
        raise Refusal(reason, reason)

    def abort_pending(self, user: str, change_id: str | None = None) -> dict:
        """Revert the pending change on an admin's word (the command line
        checked the card): reason aborted. With change_id, only that change."""
        return self.revert(change_id, "aborted", user)

    def _lift_hold(self) -> bool:
        """Retry what the hold waits for: the pointer, the hold file, then
        console_held and the late change_reverted; lift the hold when the log
        takes them. True while the hold is kept. A hold the change in force does
        not match (an emergency disable came after the move) is dropped
        with no pointer write: the disable stands."""
        state = self._scan()
        hold = self._mem_hold or state.held
        if hold is None:
            return False
        pending = state.pending
        if (
            pending is None
            or pending["id"] != hold["change"]
            or (state.held is None and state.expected != pending["to_version"])
        ):
            self._mem_hold = None
            with contextlib.suppress(OSError):
                os.unlink(cs.held_path(self.store))
            return False
        self._mem_hold = hold
        self._write_hold(hold)
        return not self._finish_hold(hold, late=True)

    # -- start and tick ----------------------------------------------------------------------------------------------

    def recover(self) -> None:
        """What a start does before anything is served: set aside versions no
        entry backs and a hold or pointer the entries do not support, then
        settle a change that was pending confirm."""
        from . import _keep_aside

        with self._locked():
            state = self._scan()
            for number in cs.unbacked_versions(self.store, state):
                with contextlib.suppress(OSError):
                    _keep_aside(cs.version_path(self.store, number), "set-aside")
            if state.held is None and os.path.lexists(cs.held_path(self.store)):
                with contextlib.suppress(OSError):
                    _keep_aside(cs.held_path(self.store), "set-aside")
            if self._repair_pointer(state):
                self._revert_locked(state.pending["id"], POINTER_REASON, "kernel")
            self._settle_pending(self._scan(), at_start=True)

    def _repair_pointer(self, state: cs.Scan) -> bool:
        """Make `current` name the version the entries leave in force. True
        when it is one version behind a change pending confirm: that is a
        revert, or an apply, stopped half way, and the pointer is left for the
        caller to revert, never rolled forward to an unconfirmed change."""
        store, target = self.store, state.expected
        try:
            named = cs.read_pointer(store)
            readable = True
        except cs.SettingsError:
            named, readable = None, False
        if readable and named == target:
            return False
        pending = state.pending
        if (
            pending is not None
            and state.held is None
            and readable
            and target == pending["to_version"]
            and (
                named == pending["from_version"]
                or (named is None and pending["from_version"] == 0)
            )
        ):
            return True
        move = (state.last_move or {}).get("details", {})
        finishing = (
            state.held is None
            and state.last_move is not None
            and move.get("to_version") == target
            and (
                move.get("from_version") == named
                or (named is None and move.get("from_version") == 0)
            )
        )
        if not finishing:
            from . import _keep_aside

            if os.path.lexists(cs.current_path(store)):
                with contextlib.suppress(OSError):
                    _keep_aside(cs.current_path(store), "set-aside")
            if target != 0 or named is not None:
                with contextlib.suppress(Exception):
                    self._record(
                        "console_current_set_aside", "kernel", "console",
                        {"named": named, "in_force": target},
                    )  # fmt: skip
        with contextlib.suppress(OSError):
            cs.write_pointer(store, target)
        return False

    def _settle_pending(self, state: cs.Scan, at_start: bool = False) -> None:
        pending = state.pending
        if pending is None or state.held is not None:
            return
        if state.expected != pending["to_version"]:
            with contextlib.suppress(Exception):
                self._record(
                    "change_superseded",
                    "kernel",
                    pending["id"],
                    {"by": state.expected},
                )
            self._forget(pending["id"])
            return
        if pending["id"] in self._deadlines:
            return
        # No window is being timed for it in this process: only the wall clock
        # is left. A clock at or after the deadline, or before the apply, means
        # the window is over.
        try:
            version, _ = cs.read_version_file(self.store, pending["to_version"])
            applied = parse_time(version["applied_at"])
            seconds = int(version["confirm_seconds"])
        except (cs.SettingsError, ChangeError, KeyError, TypeError, ValueError):
            self._revert_locked(pending["id"], "start", "kernel")
            return
        now = self._now()
        if now < applied or now >= applied + timedelta(seconds=seconds):
            self._revert_locked(pending["id"], "start", "kernel")
            return
        remaining = (applied + timedelta(seconds=seconds) - now).total_seconds()
        self._arm(pending["id"], remaining)
        with contextlib.suppress(Exception):
            self._record(
                "change_confirm_code_issued",
                "kernel",
                pending["id"],
                {"confirm_until": stamp(applied + timedelta(seconds=seconds))},
            )

    def tick(self) -> None:
        """One pass: marks, a hold's late entry, confirm files, a superseded
        change, the deadline, expiry and withdrawals. Run at least each 60 s.
        A step that fails does not stop the deadline's revert."""
        self.process_marks()
        with self._locked():
            if (
                self._mem_hold is not None or self._scan().held is not None
            ) and self._lift_hold():
                return
            self._drop_stale_hold()
            state = self._scan()
            if self._repair_pointer(state):
                self._revert_locked(state.pending["id"], POINTER_REASON, "kernel")
            self._settle_pending(self._scan())
            confirmed = self._confirm_quietly(self._scan())
            state = self._scan()
            pending = state.pending
            if (
                confirmed is None
                and pending is not None
                and state.held is None
                and state.expected == pending["to_version"]
                and pending["id"] in self._deadlines
                and self._boot() >= self._deadlines[pending["id"]]
            ):
                self._confirm_quietly(state)  # a file already in is verified first
                state = self._scan()
                if state.pending is not None:
                    self._revert_locked(state.pending["id"], "not confirmed", "kernel")
            with contextlib.suppress(Exception):
                self._flush_refusals()
            self._expire_and_withdraw()

    def _confirm_quietly(self, state: cs.Scan) -> str | None:
        """_check_confirms_locked, with any error taken as no confirm."""
        try:
            return self._check_confirms_locked(state)
        except Exception:  # noqa: BLE001 - the deadline's revert must still run
            return None

    def _drop_stale_hold(self) -> None:
        """Set aside a hold file the entries do not support."""
        from . import _keep_aside

        if os.path.lexists(cs.held_path(self.store)) and self._scan().held is None:
            with contextlib.suppress(OSError):
                _keep_aside(cs.held_path(self.store), "set-aside")

    # -- marks, withdrawal, expiry ------------------------------------------------------------------------------------------

    def process_marks(self) -> None:
        """Act on each mark once. A mark carries no authority: it only asks
        for what the checks of that action allow. A mark stays when the call
        lock was not free, and is tried at the next tick."""
        directory = folder(self.store, MARKS)
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            return
        for name in names:
            if name.startswith("."):
                continue
            path = directory / name
            try:
                data = read_limited(path, MAX_RECORD_BYTES)
            except OSError:
                data = b""
            mark = parse_mark(data)
            try:
                if mark is not None:
                    if mark["kind"] == "apply":
                        self.apply(mark["change"], "mark")
                    elif mark["kind"] == "revert":
                        self.revert(mark["change"], "operator", mark["user"])
                    else:
                        self.abort_pending(mark["user"], mark["change"])
            except LockBusy:
                continue
            except (ChangeError, cs.SettingsError, OSError):
                pass
            with contextlib.suppress(OSError):
                os.unlink(path)  # a mark acts once, unless the lock was busy

    def cancel(self, change_id: str, by: str) -> None:
        """Cancel a request nobody has signed. A signed request is withdrawn,
        never cancelled."""
        with self._locked():
            state = self._scan()
            request = read_request(self.store, change_id)
            if self._consumed(change_id, state):
                raise Refusal("the request was used", "consumed")
            if read_signatures(self.store, change_id):
                raise Refusal("a signed request is withdrawn, not cancelled", "signed")
            self._record(
                "change_cancelled",
                by,
                change_id,
                {"by": by, "created_at": request["created_at"]},
            )

    def withdrawal(
        self,
        request: dict,
        records: list[SignatureRecord],
        state: cs.Scan | None = None,
    ) -> tuple[list[str], bool] | None:
        """(who, verified) when the request is withdrawn, else None. A request
        that does not reduce exposure is withdrawn by an admin's file. One that
        does is withdrawn only by signatures that check: one of its own signers,
        or two admins of different persons."""
        store = self.store
        if not any(r.role == "withdraw" for r in records) and not os.path.lexists(
            withdraw_mark_path(store, request["id"])
        ):
            return None  # nothing asks to withdraw it
        state = state or self._scan()
        try:
            idents = identities_by_user(store)
            pinned = load_pinned(store / "operators")
            file_roles = load_roles(store) or {}
        except (OperatorAuthError, OSError):
            return None
        try:
            node = node_id.read_node(store)
        except node_id.NodeIdError:
            return None
        if node is None:
            return None
        sha = change_sha256(request)
        reducing = self._reduces(request, state)
        marked = withdraw_mark(store, request, state, reducing)
        if marked is not None:
            return marked, False

        def valid(r: SignatureRecord) -> bool:
            ident = idents.get(r.user)
            cert = pinned.get(ident["fingerprint"]) if ident else None
            if cert is None or key_problem(cert):
                return False
            if self._signer_problem(r.user, ident["fingerprint"], reducing):
                return False
            body = signature_body(
                r.role, sha, node, r.user, ident["name"], ident["fingerprint"],
                r.record["signed_at"], r.nonce, r.record["apply_after"], r.record["apply_before"],
            )  # fmt: skip
            try:
                _check_validity(cert, r.user)
                CardAuthenticator._verify(
                    cert,
                    bytes.fromhex(r.signature),
                    signature_message(body),
                    ident["fingerprint"],
                )
            except (OperatorAuthError, ValueError):
                return False
            return True

        own = {
            r.user for r in records if r.role in ("requester", "approver") and valid(r)
        }
        drawn = [r for r in records if r.role == "withdraw" and valid(r)]
        by_own = [r.user for r in drawn if r.user in own]
        if by_own:
            return by_own, True
        admins = {
            idents[r.user]["person"]: r.user
            for r in drawn
            if ADMIN in file_roles.get(r.user, [])
        }
        if len(admins) >= 2:
            return sorted(admins.values()), True
        return None

    def _expire_and_withdraw(self) -> None:
        """One final entry for each request that expired or was withdrawn."""
        state = self._scan()
        directory = folder(self.store, PENDING)
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            return
        now = self._now()
        for name in names:
            change_id = name[:-5]
            if not name.endswith(".json") or not id_ok(change_id):
                continue
            if self._consumed(change_id, state):
                continue
            try:
                request = read_request(self.store, change_id)
                records = read_signatures(self.store, change_id)
                found = self.withdrawal(request, records, state)
                if found is not None:
                    self._record(
                        "change_withdrawn", found[0][0], change_id,
                        {"by": found[0], "verified": found[1]},
                    )  # fmt: skip
                elif now > parse_time(request["expires_at"]):
                    self._record(
                        "change_expired", "kernel", change_id,
                        {"by": "kernel", "created_at": request["created_at"]},
                    )  # fmt: skip
            except Exception:  # noqa: BLE001,S112 - one bad request does not stop the rest
                continue
