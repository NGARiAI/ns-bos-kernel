"""ns-bos changes: draft, sign, approve, apply, confirm, revert and withdraw
change requests for the console's settings (docs/CHANGE_REQUESTS.md).

The command line is the trusted display and the signer: it reads a request
from the store, recomputes its digest, derived facts and preview, prints them
with every string escaped, and only then asks for the PIN, once. The kernel
checks every signature again from values it holds when it applies a request.
"""

import argparse
import contextlib
import getpass
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path

from . import append_audit, card_checks, node_id
from . import console_settings as cs
from .agent_manifest import canonical, strict_json
from .changes import (
    ADMIN,
    CLASSES,
    CONFIRMS,
    ROLES_FOR_CLASS,
    TEST_LOGIN_CLASS,
    WINDOW_LIMIT,
    WITHDRAWN,
    ChangeError,
    SignatureRecord,
    build_preview,
    change_sha256,
    code_problem,
    confirm_body,
    confirm_message,
    default_apply_before,
    derive,
    file_request,
    folder,
    governing_window,
    id_ok,
    identities_by_user,
    make_folders,
    make_request,
    merged_roles,
    parse_time,
    preview_sha256,
    publish,
    publish_mark,
    read_request,
    read_signatures,
    record_bytes,
    signature_body,
    signature_message,
    signature_path,
    signature_problem,
    stamp,
    timer_problem,
    understated,
    utc_now,
    withdraw_mark,
)
from .keys import KeyProviderError
from .keys_cli import (
    MigrationError,
    describe_os_error,
    operator_gate,
    read_passphrase,
    sovereign_dir,
)
from .operator_auth import CardAuthenticator, OperatorAuthError, load_pinned
from .roles import load_roles

_DURATION = re.compile(r"([0-9]{1,5})([smhd])", re.ASCII)
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def try_state_check(
    store: Path, environ: Mapping[str, str], final_try_ok: bool
) -> None:
    """Read the card in the reader before its PIN is asked for, and refuse a
    PIN that is blocked, on its final try or down to two tries, where the card
    model allows the tries to be read (card_checks.py). With final_try_ok the
    emergency exits (console disable, changes abort-pending, changes withdraw)
    go on with one presentation when the PIN is not blocked. A card whose tries
    cannot be read is warned of and never refused here."""
    try:
        card_checks.require_tries(environ, final_try_ok=final_try_ok)
    except OperatorAuthError as exc:
        raise ChangeError(str(exc), exc.reason) from None


def _log(store: Path) -> Path:
    return store / "audit" / "sovereign_audit.log"


def _record(store: Path, action: str, actor: str, resource: str, details: dict) -> None:
    """A keyless entry for a step the command line took."""
    try:
        append_audit(_log(store), action, actor, resource, details)
    except OSError as exc:
        raise MigrationError(
            f"{action.replace('_', ' ')}: done, but the audit entry could not be "
            f"written ({describe_os_error(exc)}). Fix the audit log."
        ) from None


def _esc(value) -> str:
    """value as text with every control and non-ASCII character escaped: a
    string in Python's ascii() form, anything else as ASCII-only JSON."""
    if isinstance(value, str):
        return ascii(value)
    return json.dumps(value, sort_keys=True)


def duration(text: str) -> timedelta:
    match = _DURATION.fullmatch(text.strip())
    if match is None:
        raise ChangeError(f"{text!r} is not a duration such as 30m, 2h or 1d")
    span = timedelta(seconds=int(match.group(1)) * _UNITS[match.group(2)])
    if span > WINDOW_LIMIT:
        raise ChangeError("a window is at most 24 hours")
    return span


CODE_FILE_BYTES = 64


def read_code(path: str | None) -> str:
    """The confirm code, asked for on the terminal or read once from a file.
    The file must be a regular file of the caller's own, readable by no one
    else and of a few bytes; a link, a FIFO or anything else is refused, and
    is never waited on."""
    if path is None:
        if not sys.stdin.isatty():
            raise ChangeError(
                "no terminal: give the confirm code with --code-file", "code"
            )
        return getpass.getpass("Confirm code: ")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ChangeError(
            f"cannot read the confirm code file {path}: {exc.strerror}", "code"
        ) from None
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode):
            raise ChangeError(
                f"the confirm code file {path} is not a regular file", "code"
            )
        if status.st_uid != os.geteuid() or status.st_mode & 0o077:
            raise ChangeError(
                f"the confirm code file {path} must be yours and readable by no "
                "one else (mode 0600)",
                "code",
            )
        if status.st_size > CODE_FILE_BYTES:
            raise ChangeError(f"the confirm code file {path} is too large", "code")
        data = os.read(fd, CODE_FILE_BYTES + 1)
    finally:
        os.close(fd)
    return data.decode("utf-8", "replace").strip()


def _pin(pin_file: str | None) -> bytes:
    try:
        return read_passphrase(
            pin_file, confirm=False, prompt="Card PIN: ", option="--pin-file"
        )
    except MigrationError as exc:
        raise OperatorAuthError(str(exc), "no pin") from None


def _card(store: Path, environ: Mapping[str, str]) -> CardAuthenticator:
    return CardAuthenticator.from_env(store / "operators", environ)


# -- what a signer is shown --------------------------------------------------------------------


def describe(
    request: dict,
    derived: dict,
    preview: dict,
    records: list[SignatureRecord],
    idents: Mapping[str, dict],
    window,
    digest: str,
    pinned: Mapping[str, object] | None = None,
    node: str | None = None,
) -> list[str]:
    """The lines printed before the PIN. Every string the request supplies is
    escaped; the digest is the last line. With pinned (the pinned certificates
    by fingerprint) and node (this device's node id, None when it has none),
    each signature line says whether the card signature over this digest
    verifies, and a request for another node says so."""
    declared = request["declared"]
    lines = [f"class: {request['class']}"]
    lines.append(
        f"dangerous: derived {derived['dangerous']}, declared {declared['dangerous']}"
    )
    lines.append(
        f"approvals: derived {derived['approvals']}, declared {declared['approvals']}"
    )
    lines.append(
        f"reduces exposure: derived {derived['reduces_exposure']}, declared "
        f"{declared['reduces_exposure']}"
    )
    span = (
        f"{derived['confirm_min']} to {derived['confirm_max']} seconds"
        if derived["confirm_needed"]
        else "none"
    )
    lines.append(
        f"confirm timer: range {span}, declared {declared['confirm_seconds']} seconds"
    )
    for op in request["ops"]:
        lines.append(f"op: {_esc(canonical(op).decode())}")
    for item in preview["diff"]:
        lines.append(
            f"diff: {_esc(item['path'])} {_esc(item['before'])} -> {_esc(item['after'])}"
        )
    for test in preview["tests"]:
        lines.append(
            f"test: {test['result']}: {_esc(test['name'])} {_esc(test['detail'])}".rstrip()
        )
    lines.append(f"summary (the requester's words): {_esc(request['summary'])}")
    by = request["requested_by"]
    lines.append(f"drafted by: {_esc(by['user'])} (person {_esc(by['person'])})")
    if window is None:
        lines.append("apply window: empty")
    else:
        lines.append(f"apply window: {stamp(window[0])} to {stamp(window[1])}")
    if pinned is not None and node != request["node"]:
        lines.append("node: the request is for another node than this one")
    for r in records:
        who = idents.get(r.user)
        person = who["person"] if who else "unknown"
        line = f"signed: {r.role} {_esc(r.user)} (person {_esc(person)}) at {stamp(r.signed_at)}"
        if pinned is not None:
            problem = (
                signature_problem(r, idents, pinned, digest, node)
                if node is not None
                else "node"
            )
            line += (
                ", signature verifies"
                if problem is None
                else f", signature does not verify ({problem})"
            )
        lines.append(line)
    lines.append(f"digest: {digest}")
    return lines


# -- reading a request the way the kernel will -----------------------------------------------------


class _Loaded:
    def __init__(self, store: Path, change_id: str, mac_key=None, state=None):
        self.request = read_request(store, change_id)
        self.sha = change_sha256(self.request)
        self.base = cs.in_force(store, mac_key, state)
        self.derived = derive(
            self.request["class"], self.request["ops"], self.base.settings
        )
        self.preview = build_preview(
            store, self.request["class"], self.request["ops"], self.base.settings
        )


def _checked(
    store: Path, change_id: str, now: datetime, mac_key=None, state=None
) -> _Loaded:
    """The stored request with its facts and preview recomputed, or ChangeError
    saying which check refuses it. With mac_key the log is read under it, as
    the kernel reads it; state is a scan of the log already made."""
    state = state or cs.scan(store, mac_key)
    if change_id in state.consumed or os.path.lexists(
        folder(store, "applied") / f"{change_id}.json"
    ):
        raise ChangeError("the request was used or withdrawn", "consumed")
    try:
        loaded = _Loaded(store, change_id, mac_key, state)
    except cs.SettingsError as exc:
        raise ChangeError(str(exc), "held") from None
    request = loaded.request
    if withdraw_mark(store, request, state):
        raise ChangeError("the request was withdrawn", "withdrawn")
    if now > parse_time(request["expires_at"]):
        raise ChangeError("the request has expired", "expired")
    try:
        node = node_id.read_node(store)
    except node_id.NodeIdError:
        node = None
    if node is None or request["node"] != node:
        raise ChangeError("the request is for another node", "node")
    if request["base_version"] != loaded.base.number or request["base_sha256"] != (
        loaded.base.sha or hashlib.sha256(canonical({})).hexdigest()
    ):
        raise ChangeError("the request starts from another version", "stale")
    if understated(request["declared"], loaded.derived):
        raise ChangeError(
            "the request declares less danger than the kernel derives: it is not signed",
            "understated",
        )
    if preview_sha256(loaded.preview) != request["preview_sha256"]:
        raise ChangeError(
            "the preview recomputed here differs from the request's", "preview"
        )
    if timer_problem(request["declared"], loaded.derived):
        raise ChangeError(
            "the declared confirm timer is outside the class's range", "timer"
        )
    return loaded


# -- draft -------------------------------------------------------------------------------------------


def _requester(store: Path, user: str) -> dict:
    ident = identities_by_user(store).get(user)
    if ident is None:
        raise ChangeError(f"{user} is not a named operator here", "not named")
    return {
        "user": user,
        "person": ident["person"],
        "fingerprint": ident["fingerprint"],
    }


def draft(
    store: Path,
    cls: str,
    ops: list,
    by: str,
    summary: str,
    confirm_seconds: int | None,
    second: str | None,
    witnessed_by: str | None,
) -> list[str]:
    """File a request for ops, as the kernel's user, with the same code the
    kernel runs: it works with the kernel stopped."""
    return draft_request(
        store, cls, ops, by, summary, confirm_seconds, second, witnessed_by
    )[1]


def draft_request(
    store: Path,
    cls: str,
    ops: list,
    by: str,
    summary: str,
    confirm_seconds: int | None,
    second: str | None,
    witnessed_by: str | None,
) -> tuple[dict, list[str]]:
    """draft, with the request it filed."""
    requester = _requester(store, by)
    grant = None
    if second is not None or witnessed_by is not None:
        other = identities_by_user(store).get(second or "")
        if other is None or not witnessed_by:
            raise ChangeError(
                "--second names a named operator and --witnessed-by says who "
                "witnessed the grant",
                "first grant",
            )
        grant = {
            "first": {"user": by, "fingerprint": requester["fingerprint"]},
            "second": {"user": second, "fingerprint": other["fingerprint"]},
            "witnessed_by": witnessed_by,
        }
    request = make_request(
        store, cls, ops, requester, summary, confirm_seconds=confirm_seconds,
        first_grant=grant,
    )  # fmt: skip
    file_request(store, request)
    loaded = _Loaded(store, request["id"])
    counts = {
        k: sum(1 for t in loaded.preview["tests"] if t["result"] == k)
        for k in ("pass", "fail", "warn")
    }
    _record(
        store, "change_filed", by, request["id"],
        {
            "class": cls, "change_sha256": loaded.sha,
            "base_version": request["base_version"],
            "derived": {k: loaded.derived[k] for k in ("dangerous", "approvals", "reduces_exposure")},
            "confirm_seconds": request["declared"]["confirm_seconds"],
            "tests": counts, "via": "cli", "fingerprint": requester["fingerprint"],
        },
    )  # fmt: skip
    lines = [f"filed {request['id']}", f"digest: {loaded.sha}"]
    if counts["fail"]:
        lines.append(
            f"{counts['fail']} policy test(s) fail now: the request cannot be applied"
        )
    return request, lines


# -- sign and approve ---------------------------------------------------------------------------------------


def _refuse_sign(store: Path, change_id: str, fingerprint: str, reason: str) -> None:
    with contextlib.suppress(MigrationError):
        _record(
            store,
            "change_sign_refused",
            "local",
            change_id,
            {"reason": reason, "fingerprint": fingerprint},
        )


def sign(
    store: Path,
    environ: Mapping[str, str],
    change_id: str,
    role: str,
    pin_file: str | None,
    within: str | None = None,
    after: str | None = None,
    apply_now: bool = False,
    out=print,
) -> list[str]:
    """Sign a request as requester or approver with the operator's card."""
    if not id_ok(change_id):
        raise ChangeError("that is not a change id", "not found")
    fingerprint = "-"
    try:
        lines = _sign(
            store, environ, change_id, role, pin_file, within, after, apply_now, out
        )
    except OperatorAuthError as exc:
        _refuse_sign(store, change_id, exc.fingerprint, exc.reason)
        raise
    except ChangeError as exc:
        _refuse_sign(store, change_id, fingerprint, exc.reason)
        raise
    return lines


def _sign(store, environ, change_id, role, pin_file, within, after, apply_now, out):
    now = utc_now()
    file_roles = load_roles(store)
    if file_roles is None:
        raise ChangeError("there is no roles file, so nothing is signed", "no roles")
    loaded = _checked(store, change_id, now)
    request, derived = loaded.request, loaded.derived
    roles = merged_roles(store, loaded.base.settings)
    idents = identities_by_user(store)
    pinned = load_pinned(store / "operators")
    records = read_signatures(store, change_id)
    held = [r for r in records if r.role in ("requester", "approver")]
    card = _card(store, environ).presented()
    if card["problem"]:
        raise ChangeError(card["problem"], "card")
    if "user" not in card:
        raise ChangeError("the card in the reader has no named operator", "not named")
    user, person = card["user"], card.get("person", card["user"])
    if any(r.user == user for r in records):
        raise ChangeError(f"{user} has signed this request already", "signed")
    if role == "requester":
        needed = ROLES_FOR_CLASS[request["class"]]
        if any(r.role == "requester" for r in records):
            raise ChangeError(
                "the request has its requester's signature already", "signed"
            )
        if person != request["requested_by"]["person"]:
            raise ChangeError(
                "the requester's signature must come from the drafter's person",
                "not drafter",
            )
    else:
        needed = ADMIN if derived["first_grant"] else cs.APPROVER
        if derived["approvals"] < 1:
            raise ChangeError("this change needs no approval", "approvals")
        requesters = [r for r in held if r.role == "requester"]
        if not requesters:
            raise ChangeError("the requester has not signed yet", "unsigned")
        failing = sorted(
            r.user
            for r in held
            if signature_problem(r, idents, pinned, loaded.sha, request["node"])
        )
        if failing:
            raise ChangeError(
                "a signature on this request does not verify ("
                + ", ".join(_esc(u) for u in failing)
                + "), so the kernel would refuse this change",
                "unverified",
            )
        persons = {idents[r.user]["person"] for r in requesters if r.user in idents}
        persons.add(request["requested_by"]["person"])
        if person in persons:
            raise ChangeError(
                "a person cannot approve their own request", "self approval"
            )
    holders = roles.get(user, [])
    if needed not in holders:
        raise ChangeError(f"{user} does not hold the {needed} role", "role")
    if role == "approver" and derived["first_grant"]:
        grant = request.get("first_grant") or {}
        if (user, card["fingerprint"]) != (
            grant.get("second", {}).get("user"),
            grant.get("second", {}).get("fingerprint"),
        ):
            raise ChangeError(
                "the card is not the second signer the grant names", "first grant"
            )
    span = duration(within) if within else None
    delay = duration(after) if after else None
    needs_second = derived["approvals"] > 0

    def window_for(signed: datetime):
        before = (
            min(parse_time(request["expires_at"]), signed + span)
            if span is not None
            else default_apply_before(request, role, signed, needs_second)
        )
        return (signed + delay if delay else None), before

    prospective = governing_window([*held, _Times(now, *window_for(now))])
    if prospective is None:
        raise ChangeError(
            "the apply window would be empty with this signature", "window"
        )
    for line in describe(
        request, derived, loaded.preview, held, idents, prospective, loaded.sha,
        pinned, request["node"],
    ):  # fmt: skip
        out(line)
    try_state_check(store, environ, False)
    pin = _pin(pin_file)
    node, state = request["node"], {}

    def message_for(u, name, fp, signed_at, nonce):
        signed = parse_time(signed_at)
        state["after"], state["before"] = window_for(signed)
        body = signature_body(
            role, loaded.sha, node, u, name, fp, signed_at, nonce,
            None if state["after"] is None else stamp(state["after"]),
            stamp(state["before"]),
        )  # fmt: skip
        state["body"] = body
        return signature_message(body)

    facts = _card(store, environ).sign_named(
        message_for, pin, roles, needed,
        purpose=f"sign change {change_id} as {role}", expect=card["fingerprint"],
    )  # fmt: skip
    if facts["user"] != user or facts["fingerprint"] != card["fingerprint"]:
        raise ChangeError(
            "the card in the reader changed while the PIN was typed", "card"
        )
    body = state["body"]
    signed = parse_time(body["signed_at"])
    if (
        governing_window([*held, _Times(signed, state["after"], state["before"])])
        is None
    ):
        raise ChangeError("the apply window is empty with this signature", "window")
    make_folders(store)
    (folder(store, "signatures") / change_id).mkdir(mode=0o700, exist_ok=True)
    try:
        publish(
            signature_path(store, change_id, role, user),
            record_bytes(body, facts["signature"]),
        )
    except FileExistsError:
        raise ChangeError(f"{user} has signed this request already", "signed") from None
    _record(
        store, "change_signed", user, change_id,
        {
            "role": role, "change_sha256": loaded.sha, "user": user, "person": person,
            "fingerprint": facts["fingerprint"],
            "apply_after": body["apply_after"], "apply_before": body["apply_before"],
        },
    )  # fmt: skip
    result = [f"signed {change_id} as {role} by {user}"]
    if apply_now:
        publish_mark(store, {"kind": "apply", "change": change_id})
        result.append("apply mark published: the kernel acts on it at its next tick")
    return result


class _Times:
    """A signature's times, for the window check before the file is made."""

    def __init__(self, signed_at, apply_after, apply_before):
        self.signed_at, self.apply_after, self.apply_before = (
            signed_at, apply_after, apply_before,
        )  # fmt: skip


# -- confirm ---------------------------------------------------------------------------------------------


def confirm(
    store: Path,
    environ: Mapping[str, str],
    change_id: str,
    code: str,
    pin_file: str | None,
) -> list[str]:
    """Sign the confirm code of the change pending confirm."""
    if load_roles(store) is None:
        raise ChangeError("there is no roles file, so nothing is confirmed", "no roles")
    typed = re.sub(r"[\s-]", "", code or "").upper()
    problem = code_problem(typed)
    if problem:
        raise ChangeError(problem, "code")
    if not id_ok(change_id):
        raise ChangeError("that is not a change id", "not found")
    state = cs.scan(store)
    pending = state.pending
    if pending is None or pending["id"] != change_id:
        raise ChangeError("that change is not pending confirm", "not pending")
    request = read_request(store, change_id)
    sha = change_sha256(request)
    try:
        base = cs.in_force(store)
    except cs.SettingsError as exc:
        raise ChangeError(str(exc), "held") from None
    roles = merged_roles(store, base.settings) or {}
    idents = identities_by_user(store)
    card = _card(store, environ).presented()
    if card["problem"]:
        raise ChangeError(card["problem"], "card")
    user = card.get("user")
    if user is None:
        raise ChangeError("the card in the reader has no named operator", "not named")
    by_role = {s["user"]: s["role"] for s in pending.get("signers", [])}
    requester_persons = {
        idents[u]["person"]
        for u, r in by_role.items()
        if r == "requester" and u in idents
    }
    if card.get("person", user) in requester_persons:
        needed = ROLES_FOR_CLASS[request["class"]]
    elif by_role.get(user) == "approver":
        needed = cs.APPROVER
    else:
        raise ChangeError(
            "only the requester or an approver of that change confirms it", "signer"
        )
    if needed not in roles.get(user, []):
        raise ChangeError(f"{user} does not hold the {needed} role", "role")
    try_state_check(store, environ, False)
    pin = _pin(pin_file)
    node = request["node"]

    def message_for(u, name, fp, signed_at, nonce):
        return confirm_message(
            confirm_body(sha, typed, node, u, name, fp, signed_at, nonce)
        )

    try:
        facts = _card(store, environ).sign_named(
            message_for, pin, roles, needed, purpose=f"confirm change {change_id}",
            expect=card["fingerprint"],
        )  # fmt: skip
    except OperatorAuthError as exc:
        with contextlib.suppress(MigrationError):
            _record(
                store,
                "change_sign_refused",
                "local",
                change_id,
                {"reason": exc.reason, "fingerprint": exc.fingerprint},
            )
        raise
    make_folders(store)
    name = f"{change_id}-{facts['user']}-{facts['nonce']}.json"
    data = canonical(
        {
            "user": facts["user"], "signed_at": facts["signed_at"],
            "nonce": facts["nonce"], "signature": facts["signature"],
        }
    ) + b"\n"  # fmt: skip
    publish(folder(store, CONFIRMS) / name, data)
    _record(
        store, "change_confirm_signed", facts["user"], change_id,
        {"user": facts["user"], "fingerprint": facts["fingerprint"], "nonce": facts["nonce"]},
    )  # fmt: skip
    return [f"confirm signed by {facts['user']}: the kernel checks it at its next tick"]


# -- withdraw, abort, revert, apply --------------------------------------------------------------------


def withdraw(
    store: Path,
    environ: Mapping[str, str],
    change_id: str,
    pin_file: str | None,
    final_try_ok: bool = False,
) -> list[str]:
    """Void a signed request that has not been applied. One that does not
    reduce exposure is withdrawn on any admin's card. One that does is
    withdrawn only by a signature the kernel verifies, from one of its own
    signers or from an admin: the kernel acts once one signer's or two admins'
    signatures are in."""
    if not id_ok(change_id):
        raise ChangeError("that is not a change id", "not found")
    loaded = _Loaded(store, change_id)
    state = cs.scan(store)
    if change_id in state.consumed or os.path.lexists(
        folder(store, "applied") / f"{change_id}.json"
    ):
        raise ChangeError("the request was used or withdrawn", "consumed")
    try_state_check(store, environ, final_try_ok)
    try:  # judged against the version the request starts from
        base = cs.load_backed(store, state, loaded.request["base_version"])
        reduces = derive(loaded.request["class"], loaded.request["ops"], base.settings)[
            "reduces_exposure"
        ]
    except (ChangeError, cs.SettingsError):
        reduces = False
    if not reduces:
        facts = operator_gate(
            "withdraw", store, environ, pin_file, family="changes", tries_read=True
        )
        user = facts["user"] if facts and "user" in facts else "local"
        make_folders(store)
        try:
            publish(
                folder(store, WITHDRAWN) / change_id,
                canonical({"user": user}) + b"\n",
            )
        except FileExistsError:
            raise ChangeError("the request is withdrawn already", "consumed") from None
        _record(store, "change_withdraw_signed", user, change_id,
                {"user": user, "fingerprint": (facts or {}).get("fingerprint", "-"), "reduces_exposure": False})  # fmt: skip
        return [f"{change_id} withdrawn by {user}"]
    roles = load_roles(store)
    if roles is None:
        raise ChangeError("there is no roles file, so nothing is signed", "no roles")
    card = _card(store, environ).presented()
    if card["problem"]:
        raise ChangeError(card["problem"], "card")
    user = card.get("user")
    records = read_signatures(store, change_id)
    if user is None or not (
        any(r.user == user for r in records if r.role in ("requester", "approver"))
        or ADMIN in roles.get(user, [])
    ):
        raise ChangeError(
            "only one of its signers or an admin withdraws this request", "role"
        )
    pin = _pin(pin_file)
    node = loaded.request["node"]
    sha = loaded.sha

    def message_for(u, name, fp, signed_at, nonce):
        return signature_message(
            signature_body(
                "withdraw", sha, node, u, name, fp, signed_at, nonce, None, None
            )
        )

    # The role was checked above from roles.json, so the card is not asked again.
    facts = _card(store, environ).sign_named(
        message_for, pin, purpose=f"withdraw change {change_id}",
        expect=card["fingerprint"],
    )  # fmt: skip
    body = signature_body(
        "withdraw", sha, node, facts["user"], facts["name"], facts["fingerprint"],
        facts["signed_at"], facts["nonce"], None, None,
    )  # fmt: skip
    make_folders(store)
    (folder(store, "signatures") / change_id).mkdir(mode=0o700, exist_ok=True)
    try:
        publish(
            signature_path(store, change_id, "withdraw", facts["user"]),
            record_bytes(body, facts["signature"]),
        )
    except FileExistsError:
        raise ChangeError("you signed this withdrawal already", "signed") from None
    _record(store, "change_withdraw_signed", facts["user"], change_id,
            {"user": facts["user"], "fingerprint": facts["fingerprint"], "reduces_exposure": True})  # fmt: skip
    return [
        f"withdrawal of {change_id} signed by {facts['user']}: the kernel checks it at its next tick"
    ]


def abort_pending(
    store: Path,
    environ: Mapping[str, str],
    pin_file: str | None,
    final_try_ok: bool = False,
) -> list[str]:
    """Ask the kernel to revert the change pending confirm (an admin's card).
    The mark carries no authority: the kernel reverts only that change."""
    state = cs.scan(store)
    if state.pending is None:
        raise ChangeError("no change is pending confirm", "not pending")
    try_state_check(store, environ, final_try_ok)
    facts = operator_gate(
        "abort-pending", store, environ, pin_file, family="changes", tries_read=True
    )
    user = facts["user"] if facts and "user" in facts else "local"
    publish_mark(store, {"kind": "abort", "change": state.pending["id"], "user": user})
    _record(store, "change_abort_requested", user, state.pending["id"],
            {"user": user, "fingerprint": (facts or {}).get("fingerprint", "-")})  # fmt: skip
    return [
        f"abort requested by {user}: the kernel reverts {state.pending['id']} at its next tick"
    ]


def revert(
    store: Path, environ: Mapping[str, str], change_id: str, pin_file: str | None
) -> list[str]:
    """Ask the kernel to revert the change pending confirm, as its requester
    or one of its approvers."""
    state = cs.scan(store)
    pending = state.pending
    if pending is None or pending["id"] != change_id:
        raise ChangeError("that change is not pending confirm", "not pending")
    if load_roles(store) is None:
        raise ChangeError("there is no roles file", "no roles")
    try_state_check(store, environ, False)
    pin = _pin(pin_file)
    facts = _card(store, environ).authenticate("changes revert", store, pin)
    user = facts.get("user")
    if user is None or user not in {s["user"] for s in pending.get("signers", [])}:
        raise ChangeError(
            "only the requester or an approver reverts the change", "signer"
        )
    publish_mark(store, {"kind": "revert", "change": change_id, "user": user})
    return [f"revert requested by {user}: the kernel acts on it at its next tick"]


def apply_mark(store: Path, change_id: str) -> list[str]:
    """Ask the kernel to apply a fully signed request. The kernel runs every
    check; the mark only asks."""
    if not id_ok(change_id):
        raise ChangeError("that is not a change id", "not found")
    read_request(store, change_id)
    publish_mark(store, {"kind": "apply", "change": change_id})
    return ["apply mark published: the kernel acts on it at its next tick"]


# -- show and list -------------------------------------------------------------------------------------------


def show(store: Path, change_id: str) -> list[str]:
    loaded = _Loaded(store, change_id)
    records = read_signatures(store, change_id)
    held = [r for r in records if r.role in ("requester", "approver")]
    try:
        node = node_id.read_node(store)
    except node_id.NodeIdError:
        node = None
    return describe(
        loaded.request, loaded.derived, loaded.preview, held, identities_by_user(store),
        governing_window(held), loaded.sha, load_pinned(store / "operators"), node,
    )  # fmt: skip


def listing(store: Path) -> list[str]:
    state = cs.scan(store)
    directory = folder(store, "pending")
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return ["no requests"]
    lines = []
    for name in names:
        change_id = name[:-5]
        if not name.endswith(".json") or not id_ok(change_id):
            continue
        try:
            request = read_request(store, change_id)
            signed = sorted({r.role for r in read_signatures(store, change_id)})
        except (ChangeError, OSError):
            lines.append(f"{change_id}  unreadable")
            continue
        if state.pending and state.pending["id"] == change_id:
            status = "pending confirm"
        elif change_id in state.consumed:
            status = "closed"
        else:
            status = "signed: " + ",".join(signed) if signed else "draft"
        lines.append(f"{change_id}  {request['class']}  {status}")
    return lines or ["no requests"]


# -- the command ---------------------------------------------------------------------------------------------------


class _Op(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        ops = list(getattr(namespace, "ops", None) or [])
        kind = option_string.lstrip("-")
        path, equals, text = values.partition("=")
        op = {"op": kind, "path": path}
        if equals:
            try:
                op["value"] = strict_json(text.encode())
            except (ValueError, RecursionError):
                parser.error(f"{option_string} {path}: the value after = is not JSON")
        elif kind != "remove":
            parser.error(f"{option_string} needs PATH=JSON")
        ops.append(op)
        namespace.ops = ops


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos changes", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    d = sub.add_parser("draft", help="file a change request for the console's settings")
    # A test login is drafted only by `console test-login enable`, which makes
    # the PIN and its verifier.
    d.add_argument(
        "cls",
        metavar="CLASS",
        choices=[c for c in CLASSES if c != TEST_LOGIN_CLASS],
    )
    d.add_argument("--by", required=True, help="the user id of the requester")
    d.add_argument(
        "--set", action=_Op, dest="_set", metavar="PATH=JSON", help="set a value"
    )
    d.add_argument(
        "--add", action=_Op, dest="_add", metavar="PATH=JSON", help="add a list item"
    )
    d.add_argument(
        "--remove",
        action=_Op,
        dest="_remove",
        metavar="PATH[=JSON]",
        help="remove a value or item",
    )
    d.add_argument(
        "--summary", default="", help="what the change is for (shown, never trusted)"
    )
    d.add_argument(
        "--confirm-seconds",
        type=int,
        help="the confirm timer, where the class takes one",
    )
    d.add_argument("--second", help="a first grant: the second signer's user id")
    d.add_argument(
        "--witnessed-by", help="a first grant: who witnessed it, in the site's words"
    )
    for name, text in (
        ("sign", "sign as the requester"),
        ("approve", "approve as a second person"),
    ):
        s = sub.add_parser(name, help=text)
        s.add_argument("change")
        s.add_argument("--pin-file")
        s.add_argument(
            "--apply-within",
            help="how long after signing the request may be applied (30m, 2h)",
        )
        s.add_argument(
            "--apply-after", help="how long after signing before it may be applied"
        )
        s.add_argument(
            "--apply",
            action="store_true",
            help="ask the kernel to apply it once signed",
        )
    sub.add_parser("show", help="show a request as a signer sees it").add_argument(
        "change"
    )
    sub.add_parser("list", help="list requests")
    sub.add_parser(
        "apply", help="ask the kernel to apply a signed request"
    ).add_argument("change")
    c = sub.add_parser(
        "confirm", help="sign the confirm code of the change pending confirm"
    )
    c.add_argument("change")
    c.add_argument(
        "--code-file",
        help="file holding the confirm code (mode 0600, read once); "
        "without it the code is asked for on the terminal",
    )
    c.add_argument("--pin-file")
    r = sub.add_parser(
        "revert",
        help="revert the change pending confirm, as its requester or an approver",
    )
    r.add_argument("change")
    r.add_argument("--pin-file")
    w = sub.add_parser(
        "withdraw", help="void a signed request that has not been applied"
    )
    w.add_argument("change")
    w.add_argument("--pin-file")
    w.add_argument("--final-try-ok", action="store_true")
    a = sub.add_parser(
        "abort-pending", help="revert the change pending confirm (an admin's card)"
    )
    a.add_argument("--pin-file")
    a.add_argument("--final-try-ok", action="store_true")
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    try:
        if args.command == "draft":
            ops = [o for o in (getattr(args, "ops", None) or [])]
            if not ops:
                parser.error("give at least one --set, --add or --remove")
            lines = draft(
                store, args.cls, ops, args.by, args.summary, args.confirm_seconds,
                args.second, args.witnessed_by,
            )  # fmt: skip
        elif args.command in ("sign", "approve"):
            lines = sign(
                store, env, args.change,
                "requester" if args.command == "sign" else "approver",
                args.pin_file, args.apply_within, args.apply_after, args.apply,
            )  # fmt: skip
        elif args.command == "show":
            lines = show(store, args.change)
        elif args.command == "list":
            lines = listing(store)
        elif args.command == "apply":
            lines = apply_mark(store, args.change)
        elif args.command == "confirm":
            code = read_code(args.code_file)
            lines = confirm(store, env, args.change, code, args.pin_file)
        elif args.command == "revert":
            lines = revert(store, env, args.change, args.pin_file)
        elif args.command == "withdraw":
            lines = withdraw(store, env, args.change, args.pin_file, args.final_try_ok)
        else:
            lines = abort_pending(store, env, args.pin_file, args.final_try_ok)
    except ChangeError as exc:
        print(f"{args.command}: refused ({exc.reason}): {exc}", file=sys.stderr)
        return 1
    except (
        MigrationError,
        KeyProviderError,
        cs.SettingsError,
        node_id.NodeIdError,
    ) as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"{args.command}: {describe_os_error(exc)}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0
