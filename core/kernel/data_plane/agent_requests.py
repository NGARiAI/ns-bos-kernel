"""Requests and one-time grants for what an agent's manifest does not list.

A call the kernel refuses because the target is not in the agent's manifest
is filed as a request: the agent, the manifest list, the target and the
manifest's SHA-256, with no payload. An operator who holds the sponsor role
approves or denies it with their card (agents_cli). An approval is a grant
for exactly that agent, list and target under that manifest, good for a set
number of hours and used up by the first matching call. The kernel never
acts for the agent: the agent calls again.

Files, all under `sovereign/agents/`, mode 0600 in directories of mode 0700:

    requests/<id>.json          a pending request
    requests/denied/<id>.json   a denial; no new request is filed for that id
    grants/<id>.json            an approval not yet used
    grants/used/                grants that were used, kept

The id is derived from the agent, the list, the target and the manifest, so
a call an agent repeats files one request, and a renewed manifest starts
afresh.
"""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .agent_manifest import (
    PERMISSIONS,
    TIME_FORMAT,
    ManifestError,
    agent_name_problem,
    agents_dir,
    canonical,
    check_signer,
    read_record,
)
from .keys import _sync_directory, _write_synced, make_private_dir
from .operator_auth import APPROVAL_LABEL, OperatorAuthError

REQUEST_VERSION = 1
REQUESTS_DIR = "requests"
DENIED_DIR = "denied"
GRANTS_DIR = "grants"
USED_DIR = "used"
QUEUE_LOCK = ".lock"  # in requests/, held while a request is counted and filed
VOID_DIR = "void"  # grants that did not hold when they were tried, kept
DEFAULT_HOURS = 24
MAX_HOURS = 168  # a grant lasts a week at most
MAX_PENDING = 16  # requests waiting for one agent; more are not filed
TARGET_MAX = 256  # bytes of a target a request holds
MAX_BYTES = 16 * 1024  # a request or grant file
# A request id: the letter r and 15 hex digits. The letter keeps an id that
# happens to be all digits from reading as a card number, which the audit
# log would mask.
_ID = re.compile(r"r[0-9a-f]{15}", re.ASCII)


def spent(store: Path, rid: str) -> bool:
    """Whether a grant for this request was used already: its record is in
    grants/used/. The same signed grant, put back where grants wait, is not
    a second one."""
    try:
        used = os.listdir(_dir(store, GRANTS_DIR, USED_DIR))
    except FileNotFoundError:
        return False
    return any(name.startswith(f"{rid}.") for name in used)


def request_id(agent: str, kind: str, target: str, manifest: str) -> str:
    """The id of the request for this agent, list and target under the
    manifest with that SHA-256."""
    key = canonical(
        {"agent": agent, "list": kind, "target": target, "manifest": manifest}
    )
    return "r" + hashlib.sha256(key).hexdigest()[:15]


def _dir(store: Path, *parts: str) -> Path:
    return agents_dir(store).joinpath(*parts)


def _read(path: Path) -> dict | None:
    """The JSON object in path, or None when it is absent or not one."""
    try:
        data = json.loads(read_record(path, MAX_BYTES))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _publish(path: Path, record: dict) -> bool:
    """Write record to path, whole or not at all. False if path exists."""
    make_private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_synced(fd, canonical(record) + b"\n")
        try:
            os.link(tmp, path)
        except FileExistsError:
            return False
        _sync_directory(path.parent)
        return True
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def _requestable(agent, kind, target, manifest) -> bool:
    return (
        agent_name_problem(agent) is None
        and kind in PERMISSIONS
        and isinstance(target, str)
        and bool(target)
        and target.isprintable()
        and len(target.encode("utf-8", "surrogatepass")) <= TARGET_MAX
        and isinstance(manifest, str)
        and bool(manifest)
    )


def file_request(
    store: Path, agent: str, kind: str, target: str, manifest: str
) -> str | None:
    """File a request for a refused call and return its id, or None when
    none is filed: the same request is already waiting, was denied or
    approved, the agent has MAX_PENDING waiting, or the call cannot be put
    in a request. Never raises: the refusal the caller is about to make
    must not turn into another error."""
    try:
        if not _requestable(agent, kind, target, manifest):
            return None
        rid = request_id(agent, kind, target, manifest)
        pending = _dir(store, REQUESTS_DIR)
        for taken in (
            pending / f"{rid}.json",
            pending / DENIED_DIR / f"{rid}.json",
            _dir(store, GRANTS_DIR, f"{rid}.json"),
        ):
            if os.path.lexists(taken):
                return None
        record = {
            "version": REQUEST_VERSION,
            "id": rid,
            "agent": agent,
            "list": kind,
            "target": target,
            "manifest_sha256": manifest,
            "requested_at": datetime.now(timezone.utc).strftime(TIME_FORMAT),
        }
        # Counted and filed under one lock: of calls that arrive together,
        # only as many file a request as the queue has room for.
        with _queue_lock(pending):
            waiting = sum(1 for r in pending_requests(store) if r["agent"] == agent)
            if waiting >= MAX_PENDING:
                return None
            return rid if _publish(pending / f"{rid}.json", record) else None
    except OSError:
        return None


@contextlib.contextmanager
def _queue_lock(pending: Path):
    """Hold the request queue for one count and one write. The lock is on a
    file of its own in the queue's directory and ends with the block."""
    make_private_dir(pending)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(pending / QUEUE_LOCK, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _well_formed(record: dict | None, rid: str) -> bool:
    return (
        record is not None
        and record.get("id") == rid
        and _requestable(
            record.get("agent"),
            record.get("list"),
            record.get("target"),
            record.get("manifest_sha256"),
        )
        and request_id(
            record["agent"], record["list"], record["target"], record["manifest_sha256"]
        )
        == rid
        and _moment(record.get("requested_at")) is not None
    )


def _moment(value) -> datetime | None:
    """The time a TIME_FORMAT string gives, or None when it is not one."""
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def grant_expiry(grant: dict) -> str | None:
    """When a grant runs out, from the signing time and hours the card
    signed, or None when it has neither. The expires_at a grant file also
    carries is not under the signature and is not used."""
    signed_at, hours = _moment(grant.get("signed_at")), grant.get("hours")
    if signed_at is None or type(hours) is not int or not 1 <= hours <= MAX_HOURS:
        return None
    return (signed_at + timedelta(hours=hours)).strftime(TIME_FORMAT)


def _is_a_grant(record: dict | None, rid: str) -> bool:
    """Whether record has the fields of a grant filed under rid. Its
    signature is checked when it is used."""
    if record is None or record.get("id") != rid or record.get("action") != "approve":
        return False
    by = record.get("by")
    return (
        _requestable(
            record.get("agent"),
            record.get("list"),
            record.get("target"),
            record.get("manifest_sha256"),
        )
        and isinstance(by, dict)
        and isinstance(by.get("user"), str)
        and grant_expiry(record) is not None
    )


def pending_requests(store: Path) -> list[dict]:
    """The requests that wait for a decision, oldest first. A file that is
    not a request under its own id is left out."""
    folder = _dir(store, REQUESTS_DIR)
    found = []
    if folder.is_dir():
        for path in folder.glob("*.json"):
            record = _read(path)
            if _ID.fullmatch(path.stem) and _well_formed(record, path.stem):
                found.append(record)
    return sorted(found, key=lambda r: (str(r.get("requested_at")), r["id"]))


def read_request(store: Path, rid: str) -> dict:
    """The pending request with that id, or ManifestError."""
    if not isinstance(rid, str) or not _ID.fullmatch(rid):
        raise ManifestError(
            "a request id is the letter r and 15 hex digits", "malformed"
        )
    record = _read(_dir(store, REQUESTS_DIR, f"{rid}.json"))
    if not _well_formed(record, rid):
        raise ManifestError(f"no pending request {rid}", "missing")
    return record


def approval_message(body: dict) -> bytes:
    """What the card signs to approve or deny a request."""
    return APPROVAL_LABEL + b"\0" + canonical(body)


def decision_body(request: dict, action: str, hours: int | None = None) -> dict:
    """The fields of an approval or a denial, before the card adds the
    signer, the time and a nonce."""
    body = {
        "version": REQUEST_VERSION,
        "action": action,
        "id": request["id"],
        "agent": request["agent"],
        "list": request["list"],
        "target": request["target"],
        "manifest_sha256": request["manifest_sha256"],
    }
    if hours is not None:
        body["hours"] = hours
    return body


def file_decision(store: Path, body: dict, signature: str) -> Path:
    """File a signed approval as a grant, or a signed denial, and take the
    request out of the queue. ManifestError when one is filed already."""
    record = {**body, "signature": signature}
    rid = body["id"]
    if body["action"] == "approve":
        start = datetime.strptime(body["signed_at"], TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
        expires = start + timedelta(hours=body["hours"])
        record["expires_at"] = expires.strftime(TIME_FORMAT)
        path = _dir(store, GRANTS_DIR, f"{rid}.json")
    else:
        path = _dir(store, REQUESTS_DIR, DENIED_DIR, f"{rid}.json")
    if not _publish(path, record):
        raise ManifestError(f"request {rid} was decided meanwhile", "decided")
    with contextlib.suppress(FileNotFoundError):
        _dir(store, REQUESTS_DIR, f"{rid}.json").unlink()
    return path


def open_grants(store: Path) -> list[dict]:
    """Grants filed, not used and still within their hours, by expiry. The
    signature is not checked here: use_grant checks it when one is used."""
    folder = _dir(store, GRANTS_DIR)
    now = datetime.now(timezone.utc)
    found = []
    if folder.is_dir():
        for path in folder.glob("*.json"):
            record = _read(path)
            if (
                _ID.fullmatch(path.stem)
                and _is_a_grant(record, path.stem)
                and _in_its_hours(record, now)
                and not spent(store, path.stem)
            ):
                found.append(record)
    return sorted(found, key=lambda g: (grant_expiry(g), g["id"]))


def use_grant(
    store: Path, agent: str, kind: str, target: str, manifest: str, now=None
) -> dict | None:
    """Use up the grant for this agent, list and target under this manifest,
    and return who approved it (`approved_by`) and its id (`request`). None
    when there is none that holds: no grant, one for another manifest, an
    expired one, or one whose signature or signer does not check. A grant
    is used once: it is moved to grants/used/ before the call goes on, of
    two calls that race for it one gets None, and a grant with a record
    there already lets nothing through. A grant that does not hold is set
    aside (set_aside_grant), so the call can be asked for again."""
    try:
        if not _requestable(agent, kind, target, manifest):
            return None
        rid = request_id(agent, kind, target, manifest)
        path = _dir(store, GRANTS_DIR, f"{rid}.json")
        if not os.path.lexists(path):
            return None
        now = now or datetime.now(timezone.utc)
        approver = _approver(
            store, _read(path), rid, agent, kind, target, manifest, now
        )
        if approver is None or spent(store, rid):
            set_aside_grant(store, rid)
            return None
        used = path.parent / USED_DIR
        make_private_dir(used)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        os.rename(path, used / f"{rid}.{stamp}.{secrets.token_hex(2)}.json")
        _sync_directory(used)
        return {"approved_by": approver, "request": rid}
    except OSError:
        return None


def _approver(store, grant, rid, agent, kind, target, manifest, now) -> str | None:
    """The user id of the operator whose grant this is, or None when it does
    not hold now: not a grant for exactly this call, outside its hours, or
    signed by someone who may not approve."""
    try:
        body = {k: v for k, v in grant.items() if k not in ("signature", "expires_at")}
        expected = decision_body(
            {"id": rid, "agent": agent, "list": kind, "target": target,
             "manifest_sha256": manifest},
            "approve", grant.get("hours"),
        )  # fmt: skip
        if {k: body.get(k) for k in expected} != expected:
            return None
        if not _in_its_hours(grant, now):
            return None
        check_signer(store, body["by"], grant["signature"], approval_message(body))
        return body["by"]["user"]
    except (ManifestError, OperatorAuthError, AttributeError, ValueError, KeyError, TypeError):  # fmt: skip
        return None


def _in_its_hours(grant: dict, now: datetime) -> bool:
    """Whether now falls within the hours the grant was signed for."""
    hours = grant.get("hours")
    if type(hours) is not int or not 1 <= hours <= MAX_HOURS:
        return False
    try:
        signed_at = datetime.strptime(grant["signed_at"], TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
    except (KeyError, TypeError, ValueError):
        return False
    return signed_at <= now and now - signed_at <= timedelta(hours=hours)


def set_aside_grant(store: Path, rid: str) -> None:
    """Move a grant that does not hold out of the way, into grants/void/,
    where it is kept. While it sat where grants wait, the call it was for
    could not be asked for again."""
    path = _dir(store, GRANTS_DIR, f"{rid}.json")
    void = path.parent / VOID_DIR
    try:
        make_private_dir(void)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        os.rename(path, void / f"{rid}.{stamp}.{secrets.token_hex(2)}.json")
        _sync_directory(void)
    except OSError:
        pass
