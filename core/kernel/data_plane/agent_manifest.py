"""Agent manifests (docs/AGENT_IDENTITY.md): an AI agent's identity and what
it may do, signed by the card of the named operator who sponsors it.

A manifest is one JSON object in sovereign/agents/<agent>.json. The
sponsor's card signs MANIFEST_LABEL, a NUL byte and the manifest's
canonical JSON without its signature, so a change to any field, the
permissions and dates included, breaks the signature. A manifest checks
only while its sponsor's certificate is pinned and valid, the operator
files still give that certificate to that person, the sponsor still holds
the sponsor role (when roles are set) and the time is within its dates:
taking any of these away takes the agent's sponsorship away with it.

A version 2 manifest also names the models its agent may use (the `models`
permission) and holds `limits`, both under the same signature. A version 1
manifest names no model and is never read as if it did.
"""

import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from model_names import name_problem as name_problem_of_model

from .keys import _sync_directory, _write_synced, make_private_dir
from .operator_auth import (
    MANIFEST_LABEL,
    SUSPENSION_LABEL,
    CardAuthenticator,
    OperatorAuthError,
    _check_validity,
    key_problem,
    load_identities,
    load_pinned,
    name_problem,
    plainly_absent,
    user_id_problem,
)
from .redact import redact
from .roles import load_roles

logger = logging.getLogger(__name__)

MANIFEST_VERSION = 1
MODELS_VERSION = 2  # adds the models permission and the limits
VERSIONS = (MANIFEST_VERSION, MODELS_VERSION)
AGENTS_DIR = "agents"
SPONSOR_ROLE = "sponsor"
DEFAULT_DAYS = 90
MAX_DAYS = 366  # a sponsorship is reviewed at least once a year
MAX_BYTES = 64 * 1024  # a manifest file
SUPERSEDED_DIR = "superseded"  # earlier manifests of a sponsored agent, kept
SUSPENDED_DIR = "suspended"  # under agents/: one file per suspended agent
LIFTED_DIR = "lifted"  # under suspended/: suspensions that were lifted, kept
SUSPENSION_VERSION = 1
PAUSED_DIR = "paused"  # under agents/: one file per agent a runaway trip paused
RELEASED_DIR = "released"  # under paused/: one file per trip a person released
PAUSE_VERSION = 1
ENDED_DIR = "ended"  # under agents/: one file per held task a person ended
ENDED_VERSION = 1
# The reason a check gives for an agent a runaway trip paused.
PAUSED = "paused"
# Each reason a runaway trip gives, with the limit it passed, as
# inference.runaway.REASONS has them. The first four are ceilings: a release
# that resumes the task raises the ceiling once (`agents release --extend`).
TRIP_REASONS = {
    "steps": "task_steps",
    "tool_calls": "task_tool_calls",
    "tokens": "task_tokens",
    "seconds": "task_seconds",
    "repeat": "repeat_calls",
    "no_progress": "idle_calls",
    "errors": "tool_errors",
    "fault": "-",
}
CEILINGS = ("task_steps", "task_tool_calls", "task_tokens", "task_seconds")
# Where a trip's limit came from: the agent's signed manifest, the kernel's
# default, or a release that raised it.
LIMIT_SOURCES = ("manifest", "default", "extended")
# A trip's id: 16 lowercase hex digits, random.
TRIP_ID = re.compile(r"[0-9a-f]{16}", re.ASCII)
# A task id as create_task makes one.
TASK_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII
)
REASON_MAX = 256  # characters of the reason an operator gives
# What an agent may do, each a list of names; an empty list allows nothing.
PERMISSIONS = ("tools", "data", "publish", "subscribe", "tasks_for")
MODELS = "models"  # the permission of a version 2 manifest, and a key of limits
LIMITS_FIELD = "limits"
# The limits a version 2 manifest may set, each a whole number from 1 to the
# most given here: tokens in one day, requests in one minute, the tokens one
# request may ask for, and requests in progress at once.
LIMITS = {
    "tokens_per_day": 1_000_000_000_000,
    "requests_per_minute": 60_000,
    "max_tokens": 10_000_000,
    "concurrent": 256,
}
# The limits of one agent's tasks a version 2 manifest may set, for the agent
# alone and never for one model, each a whole number from the least to the
# most given here: model requests in one task, tools dispatched in one task,
# prompt and output tokens in one task, wall-clock seconds of one task, tasks
# the agent creates in one UTC day, identical calls with identical results,
# calls in a row with no new result, and failed or refused calls in a row.
TASK_LIMITS = {
    "task_steps": (1, 1000),
    "task_tool_calls": (1, 10_000),
    "task_tokens": (1, 100_000_000),
    "task_seconds": (1, 86_400),
    "tasks_per_day": (1, 1_000_000),
    "repeat_calls": (2, 100),
    "idle_calls": (2, 1000),
    "tool_errors": (1, 100),
}
# The kernel's value of each task limit a manifest leaves out. It is the
# kernel's, never written into a manifest.
TASK_DEFAULTS = {
    "task_steps": 25,
    "task_tool_calls": 50,
    "task_tokens": 200_000,
    "task_seconds": 900,
    "tasks_per_day": 1000,
    "repeat_calls": 3,
    "idle_calls": 8,
    "tool_errors": 3,
}
# Every limit an agent may be given, with its least and most.
RANGES = {**{key: (1, most) for key, most in LIMITS.items()}, **TASK_LIMITS}
MAX_ITEMS = 256
ITEM_MAX_BYTES = 256
FIELDS = {
    "version", "agent", "agent_type", "permissions", "not_before", "not_after",
    "sponsor", "signed_at", "nonce", "signature",
}  # fmt: skip
SPONSOR_FIELDS = {"user", "name", "fingerprint"}
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_AGENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_HEX = re.compile(r"(?:[0-9a-f]{2})+", re.ASCII)


class ManifestError(Exception):
    """A manifest that cannot be written or does not check; reason is a short
    fixed word for the audit log and for `agents list`."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.reason = reason


def agent_name_problem(agent) -> str | None:
    """Why agent cannot name a sponsored agent, or None. The name is also its
    manifest's file name."""
    if not isinstance(agent, str) or not _AGENT.fullmatch(agent):
        return (
            "an agent name is 1 to 64 letters, digits or the characters . _ -, "
            "starting with a letter or digit"
        )
    if redact(agent) != agent:
        return (
            "the agent name looks like personal data and would be masked in the "
            "audit log"
        )
    return None


def agent_type_problem(agent_type) -> str | None:
    """Why agent_type cannot be a manifest's agent type, or None; worded to
    follow the name of the field or option."""
    if (
        not isinstance(agent_type, str)
        or not agent_type
        or not agent_type.isprintable()
    ):
        return "must be a non-empty printable string"
    if len(agent_type.encode("utf-8", "surrogatepass")) > ITEM_MAX_BYTES:
        return f"is over {ITEM_MAX_BYTES} bytes"
    return None


# Why a name cannot name a model, or None: the rule of the signed model
# manifest (docs/MODEL_SIGNING.md), whose names a manifest's models are
# matched with.
model_name_problem = name_problem_of_model


def permission_keys(version: int) -> tuple:
    """The lists a manifest of this version holds under permissions."""
    return PERMISSIONS if version == MANIFEST_VERSION else (*PERMISSIONS, MODELS)


def permissions_problem(permissions, version: int = MANIFEST_VERSION) -> str | None:
    """Why permissions cannot be the permissions of a manifest of this
    version, or None: exactly that version's keys, each a list of distinct
    names. '*' is not taken: what an agent may do is listed one by one."""
    keys = permission_keys(version)
    if not isinstance(permissions, dict) or set(permissions) != set(keys):
        return f"permissions must hold exactly {', '.join(keys)}"
    for key in keys:
        items = permissions[key]
        if not isinstance(items, list) or len(items) > MAX_ITEMS:
            return f"permissions.{key} must be a list of at most {MAX_ITEMS} names"
        if len(set(map(str, items))) != len(items):
            return f"permissions.{key} names an item twice"
        for item in items:
            if not isinstance(item, str) or not item or not item.isprintable():
                return f"permissions.{key} holds an empty or unprintable name"
            if len(item.encode("utf-8", "surrogatepass")) > ITEM_MAX_BYTES:
                return f"permissions.{key} holds a name over {ITEM_MAX_BYTES} bytes"
            if item == "*":
                return f"permissions.{key}: '*' is not taken; list each name"
            if key == "tasks_for" and agent_name_problem(item):
                return f"permissions.tasks_for: {item[:64]!r} is not an agent name"
            if key == MODELS and model_name_problem(item):
                return f"permissions.models: {item[:64]!r} is not a model name"
    return None


def _numbers_problem(limits: dict, where: str) -> str | None:
    """Why a limit in limits is not a whole number within its range, or None."""
    for key, (least, most) in RANGES.items():
        if key in limits:
            value = limits[key]
            if type(value) is not int or not least <= value <= most:
                return f"{where}.{key} must be a whole number from {least} to {most}"
    return None


def limits_problem(limits, models) -> str | None:
    """Why limits cannot be the limits of a version 2 manifest whose models
    permission is models, or None. Limits holds any of the RANGES keys, for
    the agent, and may hold `models`: an object giving one or more of the
    LIMITS keys to a model the manifest lists; a task limit is the agent's
    alone. A model's value of a limit is at most the agent's value of the
    same limit, where the agent's is set: both hold, so the smaller holds,
    and a model's value over the agent's is refused rather than left to
    say nothing. A limit that is left out is not set by the manifest; 0 is
    not taken, as a model that is not listed is how an agent is given
    nothing."""
    names = ", ".join(LIMITS)
    if not isinstance(limits, dict) or not set(limits) <= {*RANGES, MODELS}:
        return f"limits may hold only {', '.join(RANGES)} and {MODELS}"
    problem = _numbers_problem(limits, LIMITS_FIELD)
    if problem or MODELS not in limits:
        return problem
    per_model = limits[MODELS]
    if not isinstance(per_model, dict) or not per_model:
        return "limits.models must name a model; leave it out to set no such limit"
    for name, own in per_model.items():
        if name not in models:
            return f"limits.models: {name[:64]!r} is not in permissions.models"
        if isinstance(own, dict) and set(own) & set(TASK_LIMITS):
            return (
                f"limits.models.{name}: a task limit is set for the agent, not "
                "for one model"
            )
        if not isinstance(own, dict) or not own or not set(own) <= set(LIMITS):
            return f"limits.models.{name} must hold one or more of {names}"
        problem = _numbers_problem(own, f"limits.models.{name}")
        if problem:
            return problem
        for key, value in own.items():
            if key in limits and value > limits[key]:
                return f"limits.models.{name}.{key} is over limits.{key}"
    return None


def _time(value, field: str) -> datetime:
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise ManifestError(
            f"{field} must be a UTC time like 2026-11-14T09:30:00Z", "malformed"
        ) from None


def _is_a_time(value) -> bool:
    try:
        _time(value, "time")
    except ManifestError:
        return False
    return True


def check_shape(manifest) -> None:
    """ManifestError("malformed") unless manifest has the shape of its
    version: version 1, or version 2 with the models permission and limits.
    Any other version is refused, and a field of one version is refused in
    the other, so a manifest is only ever read as the version it was signed
    as."""

    def bad(why: str) -> ManifestError:
        return ManifestError(f"the manifest is malformed: {why}", "malformed")

    version = manifest.get("version") if isinstance(manifest, dict) else None
    if type(version) is not int or version not in VERSIONS:
        raise bad(f"version {repr(version)[:32]} is not 1 or 2")
    fields = FIELDS if version == MANIFEST_VERSION else FIELDS | {LIMITS_FIELD}
    if set(manifest) != fields:
        raise bad(f"version {version} must hold exactly {', '.join(sorted(fields))}")
    problem = agent_name_problem(manifest["agent"])
    if problem:
        raise bad(problem)
    problem = agent_type_problem(manifest["agent_type"])
    if problem:
        raise bad(f"agent_type {problem}")
    problem = permissions_problem(manifest["permissions"], version)
    if not problem and version == MODELS_VERSION:
        problem = limits_problem(
            manifest[LIMITS_FIELD], manifest["permissions"][MODELS]
        )
    if problem:
        raise bad(problem)
    sponsor = manifest["sponsor"]
    if not isinstance(sponsor, dict) or set(sponsor) != SPONSOR_FIELDS:
        raise bad(f"sponsor must hold exactly {', '.join(sorted(SPONSOR_FIELDS))}")
    problem = user_id_problem(sponsor["user"]) or name_problem(sponsor["name"])
    if problem:
        raise bad(f"sponsor: {problem}")
    fp = sponsor["fingerprint"]
    if not isinstance(fp, str) or not re.fullmatch(r"[0-9a-f]{64}", fp, re.ASCII):
        raise bad("sponsor.fingerprint must be 64 lowercase hex digits")
    start = _time(manifest["not_before"], "not_before")
    end = _time(manifest["not_after"], "not_after")
    _time(manifest["signed_at"], "signed_at")
    # Compared as a difference: adding to a date near the year 9999 overflows.
    if not start < end or end - start > timedelta(days=MAX_DAYS):
        raise bad(f"not_after must fall after not_before, by at most {MAX_DAYS} days")
    nonce = manifest["nonce"]
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce, re.ASCII):
        raise bad("nonce must be 32 lowercase hex digits")
    signature = manifest["signature"]
    if not isinstance(signature, str) or not _HEX.fullmatch(signature):
        raise bad("signature must be lowercase hex")


def body(manifest: dict) -> dict:
    """The manifest without its signature: what the card signs."""
    return {k: v for k, v in manifest.items() if k != "signature"}


def canonical(value: dict) -> bytes:
    """One byte string per value: keys sorted, no spaces, ASCII only."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def signed_message(manifest_body: dict) -> bytes:
    return MANIFEST_LABEL + b"\0" + canonical(manifest_body)


def manifest_sha256(manifest: dict) -> str:
    """The manifest's identity in the audit log, in requests and in grants:
    the SHA-256 of the canonical JSON of what the card signed. The signature
    is left out: an ECDSA signature (r, s) has a second form (r, n - s) that
    also verifies, so anyone could give a manifest that includes it a new
    identity without the card. The signing time and nonce are signed, so
    two manifests never share one."""
    return hashlib.sha256(canonical(body(manifest))).hexdigest()


def agents_dir(store: Path) -> Path:
    return Path(store) / AGENTS_DIR


def manifest_path(store: Path, agent: str) -> Path:
    return agents_dir(store) / f"{agent}.json"


def read_record(path: Path, limit: int = MAX_BYTES) -> bytes:
    """Up to limit + 1 bytes of the regular file at path. Anything else
    under that name is refused with OSError and never waited on: opening a
    FIFO to read blocks until someone writes to it, and a link could lead
    out of the directory."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return f.read(limit + 1)


def read_manifest(path: Path) -> dict:
    """The manifest in path, or ManifestError: missing, unreadable, too large
    or not JSON. Missing is a name plainly not there; a link to nothing on the
    way, such as a volume not mounted, is unreadable. Its shape is checked by
    verify."""
    try:
        data = read_record(path)
    except FileNotFoundError:
        if plainly_absent(path):
            raise ManifestError(f"no manifest at {path}", "missing") from None
        raise ManifestError(f"{path} cannot be read", "unreadable") from None
    except OSError as exc:
        raise ManifestError(
            f"{path} cannot be read ({exc.strerror})", "unreadable"
        ) from None
    if len(data) > MAX_BYTES:
        raise ManifestError(f"{path} is over {MAX_BYTES} bytes", "malformed")
    try:
        return strict_json(data)
    except (ValueError, RecursionError):
        raise ManifestError(f"{path} is not JSON", "malformed") from None


def _distinct_keys(pairs: list) -> dict:
    """An object whose keys are all different: a parser that keeps the first
    of two equal keys and one that keeps the last must never read a
    manifest differently."""
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a key is given twice")
        found[key] = value
    return found


def _no_constant(name: str):
    """NaN, Infinity and -Infinity are not JSON numbers."""
    raise ValueError(f"{name} is not a JSON number")


def strict_json(data: bytes):
    """The JSON value in data, or ValueError: an object that gives one key
    twice and NaN or Infinity are refused."""
    return json.loads(
        data, object_pairs_hook=_distinct_keys, parse_constant=_no_constant
    )


def verify(manifest, store: Path, now: datetime | None = None) -> dict:
    """Facts about a manifest that checks now, or ManifestError naming the
    first thing that does not: its shape, the sponsor's certificate (pinned,
    given to that person, a key the kernel accepts, valid now), the
    signature, the sponsor role, and the manifest's own dates."""
    check_shape(manifest)
    store = Path(store)
    check_signer(
        store,
        manifest["sponsor"],
        manifest["signature"],
        signed_message(body(manifest)),
    )
    sponsor = manifest["sponsor"]
    user, name, fp = sponsor["user"], sponsor["name"], sponsor["fingerprint"]
    now = now or datetime.now(timezone.utc)
    if now < _time(manifest["not_before"], "not_before"):
        raise ManifestError(
            f"the manifest is valid from {manifest['not_before']}", "not yet valid"
        )
    if now > _time(manifest["not_after"], "not_after"):
        raise ManifestError(
            f"the manifest expired at {manifest['not_after']}", "expired"
        )
    return {
        "version": manifest["version"],
        "agent": manifest["agent"],
        "agent_type": manifest["agent_type"],
        "permissions": manifest["permissions"],
        "limits": manifest.get(LIMITS_FIELD),
        "sponsor": user,
        "sponsor_name": name,
        "fingerprint": fp,
        "not_after": manifest["not_after"],
        "signed_at": manifest["signed_at"],
        "sha256": manifest_sha256(manifest),
    }


def _checked(store: Path, agent: str, now: datetime | None) -> dict:
    """check_agent's facts for agent, read and checked for this call alone,
    or ManifestError with check_agent's reason and a message of set words
    that names no path. An error of the operating system (a folder that
    cannot be listed) refuses as `unreadable`, and any other error as
    `error`: neither lets a grant through, and neither names a path. The
    type of an error of the second kind is logged at warning level, with no
    message and no path, so a fault in the code is not silent."""
    try:
        return check_agent(store, agent, now)
    except (ManifestError, OperatorAuthError) as exc:
        reason = exc.reason
    except OSError:
        reason = "unreadable"
    except Exception as exc:  # noqa: BLE001 - an error not named here refuses too
        logger.warning("an agent manifest check failed with %s", type(exc).__name__)
        reason = "error"
    raise ManifestError(f"the agent has no manifest that checks ({reason})", reason)


def model_grant(store: Path, agent: str, model, now: datetime | None = None) -> dict:
    """What the manifest filed for agent gives it for model: the four model
    limits (LIMITS) it sets for the agent, and those it sets for that model,
    read for this call alone, so a caller that changes them changes nothing
    else. Where both set a limit, both hold and the smaller holds; the
    model's is never over the agent's (limits_problem). The task limits are
    given by task_limits. Each call checks the manifest again with
    check_agent, so a suspension, a sponsor who lost the role, an expired
    manifest and a replaced one refuse at once; ManifestError carries
    check_agent's reason. ManifestError("no models") for a version 1
    manifest, which gives no model; ManifestError("model not listed")
    unless the models permission holds exactly that name. The messages are
    set words and the name of an agent whose manifest checks, never a path
    or the model asked for."""
    facts = _checked(store, agent, now)
    if facts["version"] != MODELS_VERSION:
        raise ManifestError(
            f"the manifest of {agent} is version {facts['version']} and names no "
            "model; sponsor the agent again with --model",
            "no models",
        )
    if model not in facts["permissions"][MODELS]:
        raise ManifestError(
            f"the manifest of {agent} does not list that model", "model not listed"
        )
    limits = facts[LIMITS_FIELD]  # read for this call alone
    return {
        "agent": {key: limits[key] for key in LIMITS if key in limits},
        "model": limits.get(MODELS, {}).get(model, {}),
    }


def task_limits(store: Path, agent: str, now: datetime | None = None) -> dict:
    """The eight task limits (TASK_LIMITS) of agent: each value its manifest
    signs, and TASK_DEFAULTS for each it leaves out, so a signed value is
    never replaced by a default. A version 1 manifest sets none and gets
    every default. Checked for each call as model_grant is, with the same
    refusals; the result is a new dict."""
    facts = _checked(store, agent, now)
    signed = facts[LIMITS_FIELD] or {}
    return {key: signed.get(key, default) for key, default in TASK_DEFAULTS.items()}


def limits_text(limits: dict) -> str:
    """The limits in limits on one line, in the order of RANGES."""
    return ", ".join(f"{k} {limits[k]}" for k in RANGES if k in limits) or "none set"


def model_lines(version, models, limits) -> list[str]:
    """Lines that say which models a manifest names and the limits it sets,
    for the commands that show a manifest. limits is None where a version 2
    manifest's limits do not have their shape."""
    if version != MODELS_VERSION:
        return ["models: none (a version 1 manifest names no model)"]
    lines = [f"models: {', '.join(models) or 'none'}"]
    if limits is None:
        return [*lines, "limits: not valid"]
    lines.append(f"limits: {limits_text(limits)}")
    for name, own in sorted(limits.get(MODELS, {}).items()):
        lines.append(f"limits for {name}: {limits_text(own)}")
    return lines


def check_signer(store: Path, signer: dict, signature: str, message: bytes) -> None:
    """ManifestError unless signature (hex) over message is by the card of
    signer (`user`, `name`, `fingerprint`), a named operator who is pinned
    here, holds a key the kernel accepts and a certificate valid now, and,
    with roles set, holds the sponsor role now."""
    operators = Path(store) / "operators"
    user, name, fp = signer["user"], signer["name"], signer["fingerprint"]
    cert = load_pinned(operators).get(fp)
    if cert is None:
        raise ManifestError(
            f"the sponsor's certificate {fp[:16]} is not pinned in {operators}",
            "not pinned",
        )
    # A certificate pinned with no operator file belongs to nobody: without
    # this, a signer given as no user and no name would match it.
    identity = load_identities(operators).get(fp)
    if identity is None or (identity.get("user"), identity.get("name")) != (
        user,
        name,
    ):
        raise ManifestError(
            f"the operator files do not give certificate {fp[:16]} to {user} ({name})",
            "not the sponsor",
        )
    problem = key_problem(cert)
    if problem:
        raise ManifestError(f"certificate {fp[:16]} has {problem}", "weak key")
    try:
        _check_validity(cert, fp)
        CardAuthenticator._verify(cert, bytes.fromhex(signature), message, fp)
        roles = load_roles(store)
    except OperatorAuthError as exc:
        raise ManifestError(str(exc), exc.reason) from None
    if roles is not None and SPONSOR_ROLE not in roles.get(user, []):
        raise ManifestError(
            f"{user} does not hold the {SPONSOR_ROLE} role", "no sponsor role"
        )


def check_agent(store: Path, agent: str, now: datetime | None = None) -> dict:
    """verify() for the manifest filed under agent's name, which must be the
    agent it names: a manifest copied under another name does not check."""
    problem = agent_name_problem(agent)
    if problem:
        raise ManifestError(problem, "malformed")
    held = suspension(store, agent)
    if held is not None:
        # The record is not checked here: any file suspends. Who and when
        # are repeated only when they have the form of a user id and a time.
        by = held.get("by", {}).get("user")
        since = held.get("suspended_at")
        known = user_id_problem(by) is None and _is_a_time(since)
        detail = f" by {by} at {since}" if known else ""
        raise ManifestError(f"{agent} is suspended{detail}", "suspended")
    stopped = pause(store, agent)
    if stopped is not None:
        # Any file pauses, as a suspension does. Its trip and reason are
        # repeated only when they have the form of a trip id and a reason.
        trip, why = stopped.get("trip"), stopped.get("reason")
        known = isinstance(why, str) and why in TRIP_REASONS
        detail = f" by trip {trip} ({why})" if known else ""
        raise ManifestError(
            f"{agent} is paused{detail}; a person releases it with `agents release`",
            "paused",
        )
    manifest = read_manifest(manifest_path(store, agent))
    facts = verify(manifest, store, now)
    if facts["agent"] != agent:
        raise ManifestError(
            f"the manifest filed as {agent} is for {facts['agent']}", "wrong agent"
        )
    if was_replaced(store, facts["sha256"]):
        raise ManifestError(
            f"the manifest filed as {agent} was replaced by a later one", "superseded"
        )
    return facts


def superseded_name(agent: str, manifest: bytes, stamp: str) -> str:
    """The file name a replaced manifest is kept under in superseded/. It
    ends in the manifest's SHA-256, so the manifest is known as replaced
    from the name alone; one that is not a manifest's JSON object is named
    after its bytes."""
    try:
        sha = manifest_sha256(json.loads(manifest))
    except (ValueError, RecursionError, AttributeError, TypeError):
        sha = "raw-" + hashlib.sha256(manifest).hexdigest()
    return f"{agent}.{stamp}.{sha}.json"


def was_replaced(store: Path, sha256: str) -> bool:
    """Whether the manifest with this SHA-256 was replaced with a later one
    (`agents sponsor --replace`). A replaced manifest is a signed file like
    any other; put back under the agent's name, it does not check. A
    directory of kept copies that is there but cannot be listed is
    ManifestError("unreadable"): it may hold this one."""
    folder = agents_dir(store) / SUPERSEDED_DIR
    if plainly_absent(folder):
        return False
    try:
        kept = os.listdir(folder)
    except OSError as exc:
        raise ManifestError(
            f"{folder} cannot be listed ({exc.strerror})", "unreadable"
        ) from None
    return any(name.endswith(f".{sha256}.json") for name in kept)


def suspension_path(store: Path, agent: str) -> Path:
    return agents_dir(store) / SUSPENDED_DIR / f"{agent}.json"


def suspension_message(body: dict) -> bytes:
    """What the card signs to suspend or resume an agent."""
    return SUSPENSION_LABEL + b"\0" + canonical(body)


def suspension(store: Path, agent: str) -> dict | None:
    """The record that suspends agent, or None when it is not suspended. Any
    file under its name suspends it: one that cannot be read as a record
    gives an empty dict, so damaging the file never lifts a suspension. Only
    a name that is plainly not there is no suspension. One that cannot be
    looked at, below a directory that cannot be searched, a file where the
    directory belongs or a link to nothing, is ManifestError("unreadable"):
    whether the agent is suspended cannot be told."""
    path = suspension_path(store, agent)
    if plainly_absent(path):
        return None
    try:
        os.lstat(path)
    except OSError as exc:
        raise ManifestError(
            f"the suspension record of {agent} cannot be looked at ({exc.strerror})",
            "unreadable",
        ) from None
    try:
        record = json.loads(read_record(path))
    except (OSError, ValueError, RecursionError):
        return {}
    by = record.get("by") if isinstance(record, dict) else None
    if not isinstance(by, dict) or not isinstance(record.get("suspended_at"), str):
        return {}
    return record


def suspended_agents(store: Path) -> list[str]:
    """The names of the agents that are suspended, sorted. It only lists: a
    folder that cannot be looked at lists nothing, and the check of each
    agent (check_agent) refuses it on its own."""
    folder = agents_dir(store) / SUSPENDED_DIR
    if not folder.is_dir():
        return []
    return sorted(p.stem for p in folder.glob("*.json") if not p.name.startswith("."))


def filed_agents(store: Path) -> list[str]:
    """The names manifests are filed under, sorted. It only lists, as
    suspended_agents does."""
    folder = agents_dir(store)
    if not folder.is_dir():
        return []
    return sorted(p.stem for p in folder.glob("*.json") if not p.name.startswith("."))


def pause_path(store: Path, agent: str) -> Path:
    return agents_dir(store) / PAUSED_DIR / f"{agent}.json"


def release_path(store: Path, trip: str) -> Path:
    return agents_dir(store) / PAUSED_DIR / RELEASED_DIR / f"{trip}.json"


def ended_path(store: Path, task: str) -> Path:
    return agents_dir(store) / ENDED_DIR / f"{task}.json"


def ended_record(store: Path, task: str) -> dict | None:
    """The end a person filed for task, as the hold it names (its `reason`
    and `since`), or None while no file is there. OSError when the file
    cannot be read, and ValueError when it is not the end of this task or
    names no hold: the kernel's scheduler and `agents trips` read an end
    through this one check."""
    path = ended_path(store, task)
    if plainly_absent(path):
        return None
    record = strict_json(read_record(path))
    if not isinstance(record, dict) or record.get("task") != task:
        raise ValueError("an end record names another task")
    reason, since = record.get("reason"), record.get("since")
    if not isinstance(reason, str) or not (since is None or isinstance(since, str)):
        raise ValueError("an end record names no hold")
    return {"reason": reason, "since": since}


def _is_trip(value) -> bool:
    return isinstance(value, str) and TRIP_ID.fullmatch(value) is not None


def pause(store: Path, agent: str) -> dict | None:
    """The record of the runaway trip that pauses agent, or None when it is
    not paused. Any file under its name pauses it, as a suspension does: one
    that cannot be read as a record, or names no trip id, gives an empty
    dict. A record whose trip a person released (a file under its trip id in
    paused/released/) pauses nothing: the release is filed before the record
    is removed. Only a name that is plainly not there is no pause; one that
    cannot be looked at is ManifestError("unreadable")."""
    path = pause_path(store, agent)
    if plainly_absent(path):
        return None
    _look_at(path, agent)
    try:
        record = strict_json(read_record(path))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(record, dict) or not _is_trip(record.get("trip")):
        return {}
    released = release_path(store, record["trip"])
    if plainly_absent(released):
        return record
    _look_at(released, agent)
    return None


def _look_at(path: Path, agent: str) -> None:
    try:
        os.lstat(path)
    except OSError as exc:
        raise ManifestError(
            f"the pause record of {agent} cannot be looked at ({exc.strerror})",
            "unreadable",
        ) from None


def paused_agents(store: Path) -> list[str]:
    """The names pause records are filed under, sorted. It only lists, as
    suspended_agents does; pause() tells whether each still pauses."""
    folder = agents_dir(store) / PAUSED_DIR
    if not folder.is_dir():
        return []
    return sorted(p.stem for p in folder.glob("*.json") if not p.name.startswith("."))


def file_pause(store: Path, record: dict) -> bool:
    """File record as the pause of its agent, complete or not at all: owner
    only (0600) in an owner-only directory (0700), synced with its
    directory. False, with nothing changed, when another record pauses the
    agent already: one open trip per agent. A record of a released trip
    left under the name is replaced. The pause lock is asked for, never
    waited on past PAUSE_LOCK_SECONDS; a record is filed with it or, when it
    cannot be had, without it, so a trip always pauses its agent."""
    agent = record["agent"]
    path = pause_path(store, agent)
    make_private_dir(path.parent)
    tmp = path.with_name(f".{agent}.json.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        _write_synced(fd, canonical(record) + b"\n")
        with pause_lock(store):
            try:
                os.link(tmp, path)
            except FileExistsError:
                if pause(store, agent) is not None:
                    return False
                os.replace(tmp, path)
            _sync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    return True


PAUSE_LOCK = ".lock"  # under paused/: held while a record is filed or removed
PAUSE_LOCK_SECONDS = 2  # the most the lock is waited for


def _take_pause_lock(store: Path) -> int | None:
    """A descriptor holding the exclusive lock of paused/, or None when it
    cannot be had: held by another for PAUSE_LOCK_SECONDS, polled without
    blocking, or a lock file that cannot be opened or is not a regular
    file (a link, a directory, a FIFO, a file this user cannot open). The
    open does not follow a link, does not wait on a FIFO and does not
    outlive an exec; a fork shares the lock until the child closes it or
    execs."""
    try:
        fd = os.open(
            agents_dir(store) / PAUSED_DIR / PAUSE_LOCK,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            0o600,
        )
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        deadline = time.monotonic() + PAUSE_LOCK_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
    except OSError:
        os.close(fd)
        return None


@contextlib.contextmanager
def pause_lock(store: Path):
    """The exclusive lock of paused/, held only while a pause record is put
    in place (file_pause) or a released one is removed (agent_trips), so a
    removal never takes away a record filed after it looked. Gives True
    while it is held and False when it could not be had (_take_pause_lock):
    the caller decides. It goes with the process."""
    fd = _take_pause_lock(store)
    try:
        yield fd is not None
    finally:
        if fd is not None:
            os.close(fd)
