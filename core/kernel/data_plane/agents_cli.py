"""ns-bos agents: sponsor AI agents with an operator's card, and check them
(docs/AGENT_IDENTITY.md)."""

import argparse
import contextlib
import fcntl
import functools
import hashlib
import json
import os
import re
import secrets
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from . import append_audit, card_checks, fips
from .agent_manifest import (
    CEILINGS,
    DEFAULT_DAYS,
    LIFTED_DIR,
    LIMITS,
    LIMITS_FIELD,
    MANIFEST_VERSION,
    MAX_BYTES,
    MAX_DAYS,
    MODELS,
    MODELS_VERSION,
    PAUSED,
    PERMISSIONS,
    RANGES,
    REASON_MAX,
    SPONSOR_ROLE,
    SUPERSEDED_DIR,
    SUSPENSION_VERSION,
    TASK_DEFAULTS,
    TIME_FORMAT,
    ManifestError,
    agent_name_problem,
    agent_type_problem,
    agents_dir,
    canonical,
    check_agent,
    filed_agents,
    limits_problem,
    manifest_path,
    manifest_sha256,
    model_lines,
    paused_agents,
    permissions_problem,
    read_record,
    signed_message,
    strict_json,
    superseded_name,
    suspended_agents,
    suspension,
    suspension_message,
    suspension_path,
    verify,
)
from .agent_requests import (
    DEFAULT_HOURS,
    MAX_HOURS,
    approval_message,
    decision_body,
    file_decision,
    grant_expiry,
    open_grants,
    pending_requests,
    read_request,
)
from .agent_trips import ENDED, RESUMED, end_held, release, trips
from .keys import KeyProviderError, _sync_directory, _write_synced, make_private_dir
from .keys_cli import MigrationError, describe_os_error, read_passphrase, sovereign_dir
from .operator_auth import (
    NAME_MAX,
    CardAuthenticator,
    OperatorAuthError,
    key_problem,
    load_pinned,
)
from .roles import load_roles


def _audit_log(store: Path) -> Path:
    return store / "audit" / "sovereign_audit.log"


def sponsor(
    store: Path,
    environ: Mapping[str, str],
    agent: str,
    agent_type: str,
    permissions: dict,
    days: int,
    pin_file: str | None,
    replace: bool = False,
    models: Sequence[str] | None = None,
    limits: dict | None = None,
) -> list[str]:
    """Sign a manifest for agent with the operator's card and file it. The
    request is checked before the PIN is asked for; a card refusal is
    recorded as agent_sponsor_refused, a sponsorship as agent_sponsored.
    With models or limits the manifest is version 2 and holds both; with
    neither it is version 1 and names no model."""
    version, more = MANIFEST_VERSION, {}
    if models is not None or limits is not None:
        version = MODELS_VERSION
        permissions = {**permissions, MODELS: list(models or [])}
        more = {LIMITS_FIELD: limits or {}}
    problem = (
        agent_name_problem(agent)
        or permissions_problem(permissions, version)
        or (limits_problem(more[LIMITS_FIELD], permissions[MODELS]) if more else None)
        or (None if 1 <= days <= MAX_DAYS else f"--days must be 1 to {MAX_DAYS}")
    )
    if not problem and agent_type_problem(agent_type):
        problem = f"--type {agent_type_problem(agent_type)}"
    if problem:
        raise MigrationError(problem)
    path = manifest_path(store, agent)
    if path.exists() and not replace:
        raise MigrationError(
            f"{agent} already has a manifest ({path}); give --replace to renew it"
        )
    signed = {}

    def body_for(user, name, fp, signed_at, nonce):
        start = datetime.strptime(signed_at, TIME_FORMAT).replace(tzinfo=timezone.utc)
        return dict(
            more,
            version=version,
            agent=agent,
            agent_type=agent_type,
            permissions=permissions,
            not_before=signed_at,
            not_after=(start + timedelta(days=days)).strftime(TIME_FORMAT),
            sponsor={"user": user, "name": name, "fingerprint": fp},
            signed_at=signed_at,
            nonce=nonce,
        )

    def message_for(user, name, fp, signed_at, nonce):
        signed.update(body_for(user, name, fp, signed_at, nonce))
        return signed_message(signed)

    audit_log = _audit_log(store)
    try:
        load_roles(store)  # checked before the PIN, so a broken file costs no try
        # The longest manifest any card here could sign for this request:
        # checked before the PIN, so a card never signs one too large to file.
        longest = {
            **body_for(*_LONGEST_SIGNER, _LONGEST_TIME, "0" * 32),
            "signature": "0" * _longest_signature_hex(store / "operators"),
        }
        if len(canonical(longest) + b"\n") > MAX_BYTES:
            raise ManifestError(
                f"the manifest could be over {MAX_BYTES} bytes, the most the kernel "
                "reads, and is not signed; list fewer names",
                "too large",
            )
        try:
            pin = read_passphrase(
                pin_file, confirm=False, prompt="Card PIN: ", option="--pin-file"
            )
        except MigrationError as exc:
            raise OperatorAuthError(str(exc), "no pin") from None
        # Read again: a role taken away while the PIN was typed must count.
        roles = load_roles(store)
        facts = CardAuthenticator.from_env(store / "operators", environ).sign_named(
            message_for, pin, roles, SPONSOR_ROLE, purpose=f"sponsor agent {agent}"
        )
    except OperatorAuthError as exc:
        append_audit(
            audit_log, "agent_sponsor_refused", exc.fingerprint, agent,
            {"reason": exc.reason},
        )  # fmt: skip
        raise
    except ManifestError as exc:  # too large, found before the PIN
        append_audit(
            audit_log, "agent_sponsor_refused", "unknown", agent,
            {"reason": exc.reason},
        )  # fmt: skip
        raise
    except Exception as exc:  # noqa: BLE001 - refuse and record whatever failed
        append_audit(
            audit_log, "agent_sponsor_refused", "unknown", agent, {"reason": "error"}
        )
        raise OperatorAuthError(
            f"the sponsorship failed with {type(exc).__name__}", "error"
        ) from None
    manifest = {**signed, "signature": facts["signature"]}
    data = canonical(manifest) + b"\n"
    try:
        verify(manifest, store)  # the check the kernel will make, before it is filed
        if len(data) > MAX_BYTES:  # the most the kernel reads of a manifest
            raise ManifestError(
                f"the manifest is over {MAX_BYTES} bytes and is not filed; list "
                "fewer names",
                "too large",
            )
    except ManifestError as exc:
        append_audit(
            audit_log, "agent_sponsor_refused", facts["fingerprint"], agent,
            {"reason": exc.reason},
        )  # fmt: skip
        raise
    except Exception as exc:  # noqa: BLE001 - refuse and record whatever failed
        append_audit(
            audit_log, "agent_sponsor_refused", facts["fingerprint"], agent,
            {"reason": "error"},
        )  # fmt: skip
        raise OperatorAuthError(
            f"the check of the signed manifest failed with {type(exc).__name__}",
            "error",
        ) from None
    unsynced = False
    try:
        replaced, old = _file(store, agent, data, replace)
    except _Unsynced as exc:  # filed, so the sponsorship is recorded below
        replaced, old, unsynced = exc.replaced, None, True
    except _Exists:
        append_audit(
            audit_log, "agent_sponsor_refused", facts["fingerprint"], agent,
            {"reason": "exists"},
        )  # fmt: skip
        raise
    except Exception:
        append_audit(
            audit_log, "agent_sponsor_refused", facts["fingerprint"], agent,
            {"reason": "error"},
        )  # fmt: skip
        raise
    sha = manifest_sha256(manifest)
    try:
        append_audit(
            audit_log, "agent_sponsored", facts["user"], agent,
            {"agent_type": agent_type, "not_after": manifest["not_after"],
             "manifest_sha256": sha, "fingerprint": facts["fingerprint"],
             "replaced": replaced},
        )  # fmt: skip
    except OSError as exc:
        unsynced_too = (
            " The agents directory could not be synced to disk either; run "
            f"`agents check {agent}` once the disk is sound."
            if unsynced
            else ""
        )
        error = FiledUnsynced if unsynced else MigrationError
        raise error(
            f"{agent}'s manifest is filed, but the audit entry could not be written "
            f"({describe_os_error(exc)}). Fix the audit log; the sponsorship stands "
            f"on the manifest's own signature.{unsynced_too}"
        ) from None
    if unsynced:
        raise FiledUnsynced(
            f"{agent}'s manifest is filed and its sponsorship is recorded, but the "
            "agents directory could not be synced to disk; run `agents check "
            f"{agent}` once the disk is sound"
        )
    by = f"{facts['name']} ({facts['user']})"
    named = ", ".join(permissions.get(MODELS, [])) or "none"
    lines = [
        f"{agent} sponsored by {by} until {manifest['not_after']}: {path}",
        f"version {version}, models: {named}",
        f"manifest sha256 {sha}",
    ]
    if replaced:
        count = _models_named(old)
        lines.append(
            "the replaced manifest could not be read"
            if count is None
            else f"the replaced file says it named {count} models"
        )
    return lines


# The longest sponsor a manifest can name: a user id of 64 ASCII characters,
# a printed name of NAME_MAX characters that JSON writes as 12 bytes each
# (a character outside the Basic Multilingual Plane, as two \u escapes),
# and a fingerprint. Times have one length.
_LONGEST_SIGNER = ("u" * 64, "\U00010000" * NAME_MAX, "0" * 64)
_LONGEST_TIME = "2000-01-01T00:00:00Z"
# The longest DER ECDSA signature on an accepted curve, P-521: two 66-byte
# integers in a sequence, 139 bytes. An RSA signature is as long as its
# modulus.
_LONGEST_EC_SIGNATURE_HEX = 278


def _longest_signature_hex(operators: Path) -> int:
    """The hex length of the longest signature a pinned certificate with a
    key the kernel accepts can give. No card is asked."""
    longest = _LONGEST_EC_SIGNATURE_HEX
    for cert in load_pinned(operators).values():
        if key_problem(cert) is None:
            key = cert.public_key()
            if isinstance(key, rsa.RSAPublicKey):
                longest = max(longest, 2 * ((key.key_size + 7) // 8))
    return longest


def _models_named(old: bytes | None) -> int | None:
    """How many models the manifest in old names, as its file says, or None
    when it is not a manifest of version 1 or 2 that can be read."""
    try:
        manifest = strict_json(old)
    except (TypeError, ValueError, RecursionError):
        return None
    version = manifest.get("version") if isinstance(manifest, dict) else None
    if type(version) is not int or version not in (MANIFEST_VERSION, MODELS_VERSION):
        return None
    if version == MANIFEST_VERSION:
        return 0
    permissions = manifest.get("permissions")
    models = permissions.get(MODELS) if isinstance(permissions, dict) else None
    return len(models) if isinstance(models, list) else None


# Held while a manifest is kept under superseded/ and replaced, so that two
# replacements at once keep each manifest the other replaces.
_REPLACE_LOCK = ".replace.lock"


@contextlib.contextmanager
def _replacing(folder: Path):
    """The agents directory's replace lock, waited for. It goes with the
    process."""
    fd = os.open(folder / _REPLACE_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


class FiledUnsynced(MigrationError):
    """The manifest is filed, and the agents directory could not be synced:
    `agents sponsor` exits with FILED_UNSYNCED, not 1, so a script does not
    take it for a refusal and sponsor again without --replace."""


FILED_UNSYNCED = 3


class _Exists(MigrationError):
    """Another manifest was filed under the name while the card signed."""


class _Unsynced(Exception):
    """The new manifest is in place under the agent's name, and the agents
    directory could not be synced afterwards."""

    def __init__(self, replaced: bool):
        super().__init__("the agents directory could not be synced")
        self.replaced = replaced


def _file(
    store: Path, agent: str, data: bytes, replace: bool
) -> tuple[bool, bytes | None]:
    """File a manifest, complete or not at all. A manifest it replaces is
    kept under superseded/. Returns whether one was replaced, and the bytes
    of the one replaced, or None when it could not be read."""
    folder = agents_dir(store)
    make_private_dir(folder)
    if not replace:
        return _file_under(store, agent, data, replace)
    with _replacing(folder):
        return _file_under(store, agent, data, replace)


def _file_under(
    store: Path, agent: str, data: bytes, replace: bool
) -> tuple[bool, bytes | None]:
    folder = agents_dir(store)
    path = manifest_path(store, agent)
    tmp = folder / f".{agent}.json.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_synced(fd, data)
        if not replace:
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise _Exists(
                    f"{agent} got a manifest meanwhile ({path}); nothing was changed"
                ) from None
            _synced_after_filing(folder, False)
            return False, None
        replaced, old, made = path.exists(), None, None
        try:
            if replaced:
                kept = folder / SUPERSEDED_DIR
                make_private_dir(kept)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                with contextlib.suppress(OSError):
                    old = read_record(path)
                name = superseded_name(agent, old or b"", stamp)
                with contextlib.suppress(FileExistsError):
                    os.link(path, kept / name)
                    made = kept / name
                _sync_directory(kept)
            os.replace(tmp, path)
        except BaseException:
            # While tmp is there the new manifest is not in place and the one
            # under the name is still the earlier one: its copy made here is
            # taken away again, so it is not counted replaced.
            if made is not None and os.path.lexists(tmp):
                _take_back(agent, made)
            raise
        _synced_after_filing(folder, replaced)
        return replaced, old
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def _take_back(agent: str, made: Path) -> None:
    """Remove the superseded copy made of a manifest that stays in place, and
    sync superseded/. A copy that is still there afterwards raises
    MigrationError: the earlier manifest then refuses as superseded."""
    with contextlib.suppress(OSError):
        os.unlink(made)
    with contextlib.suppress(OSError):
        _sync_directory(made.parent)
    if os.path.lexists(made):
        raise MigrationError(
            f"{agent}'s manifest was not replaced, but the copy of it kept under "
            "agents/superseded/ could not be taken away, so it may refuse as "
            f"superseded; run `agents check {agent}`, and if it does not check, "
            f"sponsor it again with `agents sponsor {agent} --replace`"
        ) from None


def _synced_after_filing(folder: Path, replaced: bool) -> None:
    """Sync folder once the new manifest is in place, or raise _Unsynced:
    the manifest is filed either way, and is recorded as filed."""
    try:
        _sync_directory(folder)
    except OSError:
        raise _Unsynced(replaced) from None


def _signed_by_card(
    store, environ, pin_file, body, agent, refused, role=None, purpose="sign this",
    message=suspension_message, check_tries=True, final_try_ok=False,
) -> dict:  # fmt: skip
    """Have the operator's card sign message(body), with the signer's name,
    time and nonce filled into body. With role, the operator must hold it
    when roles are set. Unless check_tries is false, the card's tries are
    read before the PIN is asked for and the PIN is not sent to a blocked
    card, nor to one on its last tries unless final_try_ok (card_checks.py).
    A refusal is recorded under the action in refused before it is raised,
    with the trip when body names one, else with the task when it names one."""

    def message_for(user, name, fp, signed_at, nonce):
        body.update(
            by={"user": user, "name": name, "fingerprint": fp},
            signed_at=signed_at,
            nonce=nonce,
        )
        return message(body)

    audit_log = _audit_log(store)
    trip = {"trip": body["trip"]} if "trip" in body else {}
    if not trip and "task" in body:
        trip = {"task": body["task"]}
    try:
        load_roles(store)  # checked before the PIN, so a broken file costs no try
        if check_tries:
            card_checks.require_tries(environ, final_try_ok=final_try_ok)
        try:
            pin = read_passphrase(
                pin_file, confirm=False, prompt="Card PIN: ", option="--pin-file"
            )
        except MigrationError as exc:
            raise OperatorAuthError(str(exc), "no pin") from None
        roles = load_roles(store) if role else None
        return CardAuthenticator.from_env(store / "operators", environ).sign_named(
            message_for, pin, roles, role, purpose=purpose
        )
    except OperatorAuthError as exc:
        append_audit(
            audit_log, refused, exc.fingerprint, agent, {"reason": exc.reason, **trip}
        )
        raise
    except Exception as exc:  # noqa: BLE001 - refuse and record whatever failed
        append_audit(audit_log, refused, "unknown", agent, {"reason": "error", **trip})
        raise OperatorAuthError(
            f"the card check failed with {type(exc).__name__}", "error"
        ) from None


def suspend(
    store: Path,
    environ: Mapping[str, str],
    agent: str,
    reason: str,
    pin_file: str | None,
) -> list[str]:
    """Stop agent with the operator's card: from the next call on the kernel
    does not register it, let it act or run its tasks, whatever its manifest
    says. Any named operator may suspend; no role is needed to stop. The
    card's tries are not read first: an emergency stop is not held back by
    a card on its last tries."""
    problem = agent_name_problem(agent)
    if not problem and (len(reason) > REASON_MAX or not reason.isprintable()):
        problem = f"--reason must be printable text of at most {REASON_MAX} characters"
    if problem:
        raise MigrationError(problem)
    if suspension(store, agent) is not None:
        raise MigrationError(f"{agent} is already suspended")
    body = {
        "version": SUSPENSION_VERSION,
        "action": "suspend",
        "agent": agent,
        "reason": reason,
    }
    facts = _signed_by_card(
        store, environ, pin_file, body, agent, "agent_suspend_refused",
        purpose=f"suspend agent {agent}", check_tries=False,
    )  # fmt: skip
    record = {
        **body,
        "suspended_at": body["signed_at"],
        "signature": facts["signature"],
    }
    data = canonical(record) + b"\n"
    path = suspension_path(store, agent)
    make_private_dir(path.parent)
    tmp = path.with_name(f".{agent}.json.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_synced(fd, data)
        try:
            os.link(tmp, path)
        except FileExistsError:
            raise MigrationError(f"{agent} was suspended meanwhile") from None
        _sync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    sha = hashlib.sha256(data).hexdigest()
    by = f"{facts['name']} ({facts['user']})"
    audit_log = _audit_log(store)
    try:
        append_audit(
            audit_log, "agent_suspended", facts["user"], agent,
            {"fingerprint": facts["fingerprint"], "suspension_sha256": sha},
        )  # fmt: skip
    except OSError as exc:
        raise MigrationError(
            f"{agent} is suspended, but the audit entry could not be written "
            f"({describe_os_error(exc)}). Fix the audit log; the suspension stands."
        ) from None
    return [f"{agent} suspended by {by} at {record['suspended_at']}: {path}"]


def _record_sha256(path: Path) -> str | None:
    """The SHA-256 of the suspension record at path, or None when what is
    there is not a file that can be read."""
    try:
        return hashlib.sha256(read_record(path)).hexdigest()
    except OSError:
        return None


def resume(
    store: Path,
    environ: Mapping[str, str],
    agent: str,
    pin_file: str | None,
    final_try_ok: bool = False,
) -> list[str]:
    """Lift agent's suspension with the card of an operator who holds the
    sponsor role when roles are set. The suspension record is kept under
    suspended/lifted/. The agent's manifest still has to check."""
    problem = agent_name_problem(agent)
    if problem:
        raise MigrationError(problem)
    path = suspension_path(store, agent)
    if suspension(store, agent) is None:
        raise MigrationError(f"{agent} is not suspended")
    sha = _record_sha256(path)
    body = {
        "version": SUSPENSION_VERSION,
        "action": "resume",
        "agent": agent,
        "suspension_sha256": sha,
    }
    facts = _signed_by_card(
        store, environ, pin_file, body, agent, "agent_resume_refused",
        role=SPONSOR_ROLE, purpose=f"resume agent {agent}",
        final_try_ok=final_try_ok,
    )  # fmt: skip
    # The card signed for the record that was there before the PIN. Another
    # suspension made since is another decision, and is not lifted by it.
    if suspension(store, agent) is None or _record_sha256(path) != sha:
        raise MigrationError(
            f"{agent}'s suspension changed while the card signed; nothing was "
            "lifted. Run the command again."
        )
    kept = path.parent / LIFTED_DIR
    make_private_dir(kept)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.replace(path, kept / f"{agent}.{stamp}.{secrets.token_hex(2)}.json")
    _sync_directory(kept)
    _sync_directory(path.parent)
    by = f"{facts['name']} ({facts['user']})"
    audit_log = _audit_log(store)
    try:
        append_audit(
            audit_log, "agent_resumed", facts["user"], agent,
            {"fingerprint": facts["fingerprint"], "suspension_sha256": sha},
        )  # fmt: skip
    except OSError as exc:
        raise MigrationError(
            f"{agent} is resumed, but the audit entry could not be written "
            f"({describe_os_error(exc)}). Fix the audit log."
        ) from None
    return [f"{agent} resumed by {by}; its manifest decides what it may do."]


def requests(store: Path) -> list[str]:
    """The requests that wait for a decision, and the grants not used yet."""
    lines = [
        f"{r['id']}  {r['agent']}  {r['list']}  {_shown(r['target'])}  "
        f"requested {r['requested_at']}"
        for r in pending_requests(store)
    ]
    lines += [
        f"{g['id']}  {g['agent']}  {g['list']}  {_shown(g['target'])}  "
        f"granted by {_shown(g['by']['user'])} until {grant_expiry(g)}"
        for g in open_grants(store)
    ]
    return lines or ["no requests waiting and no grants open"]


def _shown(value) -> str:
    """A string as it is when every character is printable; anything else as
    JSON, which escapes control characters and bytes that are no text. What
    a file holds is then never able to move the cursor, add a line or stop
    the output."""
    if isinstance(value, str) and value and value.isprintable():
        return value
    return json.dumps(value, sort_keys=True)


def decide(
    store: Path,
    environ: Mapping[str, str],
    rid: str,
    approve: bool,
    hours: int,
    pin_file: str | None,
    final_try_ok: bool = False,
) -> list[str]:
    """Approve or deny a pending request with the card of an operator who
    holds the sponsor role when roles are set. An approval is a grant for
    one call, for that many hours; a denial keeps the request from being
    filed again under the same manifest."""
    if approve and not 1 <= hours <= MAX_HOURS:
        raise MigrationError(f"--hours must be 1 to {MAX_HOURS}")
    request = read_request(store, rid)
    agent = request["agent"]
    body = decision_body(
        request, "approve" if approve else "deny", hours if approve else None
    )
    facts = _signed_by_card(
        store, environ, pin_file, body, agent, "agent_approval_refused",
        role=SPONSOR_ROLE, purpose=f"decide request {rid}", message=approval_message,
        final_try_ok=final_try_ok,
    )  # fmt: skip
    path = file_decision(store, body, facts["signature"])
    details = {
        "request": rid,
        "list": request["list"],
        "target": request["target"],
        "fingerprint": facts["fingerprint"],
    }
    audit_log = _audit_log(store)
    by = f"{facts['name']} ({facts['user']})"
    what = f"{agent} {request['list']} {request['target']}"
    try:
        if approve:
            append_audit(
                audit_log, "agent_request_approved", facts["user"], agent,
                {**details, "hours": hours},
            )  # fmt: skip
        else:
            append_audit(
                audit_log, "agent_request_denied", facts["user"], agent, details
            )
    except OSError as exc:
        raise MigrationError(
            f"request {rid} is decided ({path}), but the audit entry could not be "
            f"written ({describe_os_error(exc)}). Fix the audit log."
        ) from None
    if approve:
        return [f"request {rid} approved by {by}: {what}, once, within {hours} hours"]
    return [f"request {rid} denied by {by}: {what}"]


def _checked(store: Path, agent: str) -> dict:
    """check_agent's facts, with a file of the check that cannot be read (an
    operator file, the roles file, a pinned certificate) given as the
    manifest problem it is: its reason, as a manifest's own are. An error of
    the operating system is `unreadable` and names no path."""
    try:
        return check_agent(store, agent)
    except OperatorAuthError as exc:
        raise ManifestError(str(exc), exc.reason) from None
    except OSError as exc:
        raise ManifestError(
            f"a file of the check cannot be read ({exc.strerror})", "unreadable"
        ) from None


def check(store: Path, agent: str) -> list[str]:
    facts = _checked(store, agent)
    return [
        (
            f"{agent} ({facts['agent_type']}): sponsored by {facts['sponsor_name']} "
            f"({facts['sponsor']}) until {facts['not_after']}"
        ),
        *(
            f"  {key}: {', '.join(facts['permissions'][key]) or 'none'}"
            for key in PERMISSIONS
        ),
        *(
            f"  {line}"
            for line in model_lines(
                facts["version"], facts["permissions"].get(MODELS), facts["limits"]
            )
        ),
        f"manifest sha256 {facts['sha256']}",
    ]


_WHOLE = re.compile(r"[1-9][0-9]*", re.ASCII)


def whole_number(text: str) -> int:
    """The whole number text writes in the digits 0 to 9 with no sign, space,
    underscore or leading zero, or ValueError. int() alone also takes " 5",
    "+5", "1_000" and digits of other scripts."""
    if not _WHOLE.fullmatch(text):
        raise ValueError("not a whole number from 1")
    return int(text)


def whole_option(text: str) -> int:
    """whole_number for an option of the command: a refusal names the rule."""
    try:
        return whole_number(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "must be a whole number from 1 in the digits 0 to 9, with no sign, "
            "space, underscore or leading zero"
        ) from None


def limits_given(args) -> dict:
    """The limits object the sponsor options give: each limit that was set,
    and under `models` what --model-limit gives each model."""
    limits = {
        key: getattr(args, key) for key in RANGES if getattr(args, key) is not None
    }
    for model, key, number in args.model_limit:
        own = limits.setdefault(MODELS, {}).setdefault(model, {})
        if key in own:
            raise MigrationError(f"--model-limit gives {key} for one model twice")
        try:
            own[key] = whole_number(number)
        except ValueError:
            raise MigrationError(
                "--model-limit takes a model, a limit and a whole number"
            ) from None
    return limits


# The commands that read pause records, release records and the audit log
# as they are: an error none of them names exits FAILED with one fixed line.
_TRIP_COMMANDS = ("trips", "release", "end-held")
FAILED = 2


def _extend_given(given) -> tuple[str, int] | None:
    """--extend LIMIT N as (limit, whole number), or MigrationError."""
    if given is None:
        return None
    key, number = given
    if key not in CEILINGS:
        raise MigrationError(f"--extend raises one of {', '.join(CEILINGS)}")
    try:
        return key, whole_number(number)
    except ValueError:
        raise MigrationError(
            "--extend takes a limit and a whole number from 1"
        ) from None


def listing(store: Path) -> tuple[list[str], bool]:
    """A line per filed manifest, and whether every one checks now."""
    names = sorted(
        set(filed_agents(store))
        | set(suspended_agents(store))
        | set(paused_agents(store))
    )
    if not names:
        return [f"no agent manifests in {agents_dir(store)}"], True
    lines, ok = [], True
    for agent in names:
        try:
            facts = _checked(store, agent)
        except ManifestError as exc:
            state = (
                "PAUSED" if exc.reason == PAUSED else f"NOT SPONSORED ({exc.reason})"
            )
            lines.append(f"{_shown(agent)}: {state}: {_shown(str(exc))}")
            ok = False
            continue
        lines.append(
            f"{agent}: sponsored by {facts['sponsor_name']} ({facts['sponsor']}) "
            f"until {facts['not_after']}"
        )
    return lines, ok


_FINAL_TRY_HELP = (
    "send the PIN once when the card is on its last tries (never to a blocked "
    "card); without it the card is refused before the PIN"
)


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos agents", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sponsoring = sub.add_parser(
        "sponsor", help="sign an agent's manifest with your card"
    )
    sponsoring.add_argument("agent", help="the agent's name")
    sponsoring.add_argument("--type", required=True, help="the agent's type")
    for key, what in (
        ("tool", "a tool the agent may call"),
        ("data", "a data key prefix the agent may read and write"),
        ("publish", "a topic the agent may publish on"),
        ("subscribe", "a topic the agent may subscribe to"),
        ("task-for", "an agent the agent may create tasks for"),
    ):
        sponsoring.add_argument(
            f"--{key}", action="append", default=[], help=f"{what} (repeat)"
        )
    sponsoring.add_argument(
        "--model", action="append", default=[],
        help="a model the agent may use, by its name in the signed model manifest "
        "(repeat); with it or a limit the manifest is version 2",
    )  # fmt: skip
    for key, what in (
        ("tokens_per_day", "tokens the agent may use in one day"),
        ("requests_per_minute", "requests the agent may make in one minute"),
        ("max_tokens", "tokens one request may ask for"),
        ("concurrent", "requests the agent may have in progress at once"),
        ("task_steps", "model requests in one task"),
        ("task_tool_calls", "tools dispatched in one task"),
        ("task_tokens", "prompt and output tokens in one task"),
        ("task_seconds", "wall-clock seconds of one task"),
        ("tasks_per_day", "tasks the agent creates in one UTC day"),
        ("repeat_calls", "identical calls with identical results in one task"),
        ("idle_calls", "calls in a row with no new result in one task"),
        ("tool_errors", "failed or refused calls in a row in one task"),
    ):
        least, most = RANGES[key]
        default = TASK_DEFAULTS.get(key)
        sponsoring.add_argument(
            f"--{key.replace('_', '-')}", type=whole_option, metavar="N",
            help=f"{what} ({least} to {most}"
            + (f"; left out, the kernel's {default})" if default else ")"),
        )  # fmt: skip
    sponsoring.add_argument(
        "--model-limit", action="append", default=[], nargs=3,
        metavar=("MODEL", "LIMIT", "N"),
        help=f"a limit for one listed model: LIMIT is one of {', '.join(LIMITS)} "
        "(repeat)",
    )  # fmt: skip
    sponsoring.add_argument(
        "--days", type=whole_option, default=DEFAULT_DAYS,
        help=f"days the sponsorship lasts (default {DEFAULT_DAYS}, at most {MAX_DAYS})",
    )  # fmt: skip
    sponsoring.add_argument(
        "--replace", action="store_true", help="renew an existing manifest"
    )
    sponsoring.add_argument(
        "--pin-file", help="file holding the card PIN (else the terminal)"
    )
    suspending = sub.add_parser(
        "suspend",
        help="stop an agent at once with your card; an emergency stop, so the "
        "card's tries are not read first",
    )
    suspending.add_argument("agent", help="the agent's name")
    suspending.add_argument("--reason", default="", help="why, kept with the record")
    resuming = sub.add_parser(
        "resume", help="lift an agent's suspension with your card"
    )
    resuming.add_argument("agent", help="the agent's name")
    for gated in (suspending, resuming):
        gated.add_argument(
            "--pin-file", help="file holding the card PIN (else the terminal)"
        )
    resuming.add_argument("--final-try-ok", action="store_true", help=_FINAL_TRY_HELP)
    sub.add_parser(
        "requests", help="refused calls that wait for a decision, and open grants"
    )
    approving = sub.add_parser(
        "approve", help="let an agent make one refused call, with your card"
    )
    approving.add_argument("request", help="the request's id (agents requests)")
    approving.add_argument(
        "--hours", type=whole_option, default=DEFAULT_HOURS,
        help=f"hours the grant lasts (default {DEFAULT_HOURS}, at most {MAX_HOURS})",
    )  # fmt: skip
    denying = sub.add_parser("deny", help="turn a request down, with your card")
    denying.add_argument("request", help="the request's id (agents requests)")
    for gated in (approving, denying):
        gated.add_argument(
            "--pin-file", help="file holding the card PIN (else the terminal)"
        )
        gated.add_argument("--final-try-ok", action="store_true", help=_FINAL_TRY_HELP)
    sub.add_parser(
        "trips",
        help="each agent a runaway trip paused, with its held task (exit 1 while "
        "any trip is open)",
    )
    releasing = sub.add_parser(
        "release", help="resume or end the task a runaway trip holds, with your card"
    )
    releasing.add_argument("trip", help="the trip's id (agents trips)")
    how = releasing.add_mutually_exclusive_group(required=True)
    how.add_argument(
        "--resume", action="store_true",
        help="return the task to pending (needs the sponsor role)",
    )  # fmt: skip
    how.add_argument("--end", action="store_true", help="end the task")
    releasing.add_argument(
        "--extend", nargs=2, metavar=("LIMIT", "N"),
        help=f"with --resume after a ceiling trip: raise LIMIT ({', '.join(CEILINGS)}) "
        "by N, at most its own value, once for this task",
    )  # fmt: skip
    releasing.add_argument(
        "--pin-file", help="file holding the card PIN (else the terminal)"
    )
    releasing.add_argument("--final-try-ok", action="store_true", help=_FINAL_TRY_HELP)
    ending = sub.add_parser(
        "end-held",
        help="end a task held with no trip, with your card (agents trips lists them)",
    )
    ending.add_argument("task", help="the task's id (agents trips)")
    ending.add_argument(
        "--pin-file", help="file holding the card PIN (else the terminal)"
    )
    ending.add_argument("--final-try-ok", action="store_true", help=_FINAL_TRY_HELP)
    sub.add_parser("list", help="every filed manifest and whether it checks now")
    checking = sub.add_parser("check", help="check one agent's manifest")
    checking.add_argument("agent", help="the agent's name")
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    ok = True
    try:
        fips.require(env)
        if args.command == "sponsor":
            permissions = {
                "tools": args.tool,
                "data": args.data,
                "publish": args.publish,
                "subscribe": args.subscribe,
                "tasks_for": args.task_for,
            }
            limits = limits_given(args)
            asked = bool(args.model or limits)  # else version 1, with no model
            lines = sponsor(
                store, env, args.agent, args.type, permissions, args.days,
                args.pin_file, args.replace,
                args.model if asked else None, limits if asked else None,
            )  # fmt: skip
        elif args.command == "suspend":
            lines = suspend(store, env, args.agent, args.reason, args.pin_file)
        elif args.command == "resume":
            lines = resume(store, env, args.agent, args.pin_file, args.final_try_ok)
        elif args.command == "requests":
            lines = requests(store)
        elif args.command == "approve":
            lines = decide(
                store, env, args.request, True, args.hours, args.pin_file,
                args.final_try_ok,
            )  # fmt: skip
        elif args.command == "deny":
            lines = decide(
                store, env, args.request, False, 0, args.pin_file, args.final_try_ok
            )
        elif args.command == "check":
            lines = check(store, args.agent)
        elif args.command == "trips":
            lines, open_now = trips(store)
            ok = not open_now
        elif args.command == "release":
            lines = release(
                store, env, args.trip, RESUMED if args.resume else ENDED,
                _extend_given(args.extend), args.pin_file,
                functools.partial(_signed_by_card, final_try_ok=args.final_try_ok),
            )  # fmt: skip
        elif args.command == "end-held":
            lines = end_held(
                store, env, args.task, args.pin_file,
                functools.partial(_signed_by_card, final_try_ok=args.final_try_ok),
            )  # fmt: skip
        else:
            lines, ok = listing(store)
    except ManifestError as exc:
        if args.command in ("approve", "deny"):  # about a request, not a manifest
            print(f"{args.command}: {exc}", file=sys.stderr)
        elif args.command in _TRIP_COMMANDS:
            print(
                f"{args.command}: a pause record cannot be read ({exc.reason})",
                file=sys.stderr,
            )
        else:
            print(
                f"{args.command}: NOT SPONSORED ({exc.reason}): {exc}", file=sys.stderr
            )
        return 1
    except FiledUnsynced as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return FILED_UNSYNCED
    except (MigrationError, KeyProviderError) as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"{args.command}: {describe_os_error(exc)}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.command not in _TRIP_COMMANDS:
            raise
        print(f"{args.command}: failed with {type(exc).__name__}", file=sys.stderr)
        return FAILED
    for line in lines:
        print(line)
    return 0 if ok else 1
