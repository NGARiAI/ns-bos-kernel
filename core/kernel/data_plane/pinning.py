"""Records of two admins for pinning an operator and for granting admin, and the
kernel's check of them (docs/CHANGE_REQUESTS.md).

Once a console version exists, a new operator identity and a new `admin` grant
count for a console signature, approval or role only with a record that the
kernel verifies itself: two admins of different persons, each of whom signed,
under label ngari-operator-pinning-v1, a body naming the subject. A record is
stored beside the identity (operators/<user>.pinning.json) or the grant
(roles.grants/<user>/<sha256>.json, one file per grant and never overwritten;
roles.grants/<user>.json, a single record, is read too). The kernel rebuilds each signed body from values it
holds (the subject's pinned fingerprint, its own node id, each signer's pinned
name and certificate) and never from the record's own fields.

An identity or a grant that the audit log shows from before the first console
version needs no record. Everything else does, and a file written by hand
without one counts for nothing.
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import card_proofs, command_entries, node_id
from . import console_settings as cs
from .agent_manifest import TIME_FORMAT, canonical, strict_json
from .operator_auth import (
    PINNING_LABEL,
    RECORD_SUFFIX,
    CardAuthenticator,
    OperatorAuthError,
    key_problem,
    load_identities,
    load_pinned,
)
from .roles import load_roles

RECORD_VERSION = 1
PIN, GRANT = "pin", "admin grant"
KINDS = (PIN, GRANT)
GRANTS_DIR = "roles.grants"
MAX_RECORD_BYTES = 8 * 1024
ADMIN = "admin"
# What the proof of a pin or card check came to: it verifies; it is there and
# does not; it is absent in a log from before the start marker that requires
# proofs; it is absent after that marker.
PROOF_HOLDS = "verifies"
PROOF_FAILS = "does not verify"
PROOF_NONE = "none"
PROOF_REQUIRED = "none, and one is required"
REASON = "pinning"
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_RECORD_KEYS = {"version", "kind", "subject_user", "subject_fingerprint", "signatures"}
_SIGNATURE_KEYS = {"user", "signed_at", "nonce", "signature"}


class PinningError(Exception):
    """A record is missing or does not verify. The message names no content."""


def pinning_body(
    kind: str,
    subject_user: str,
    subject_fingerprint: str,
    node: str,
    user: str,
    name: str,
    fingerprint: str,
    signed_at: str,
    nonce: str,
) -> dict:
    return {
        "version": RECORD_VERSION,
        "kind": kind,
        "subject_user": subject_user,
        "subject_fingerprint": subject_fingerprint,
        "node": node,
        "user": user,
        "name": name,
        "fingerprint": fingerprint,
        "signed_at": signed_at,
        "nonce": nonce,
    }


def pinning_message(body: dict) -> bytes:
    return PINNING_LABEL + b"\0" + canonical(body)


def record_path(store: Path, kind: str, user: str) -> Path:
    """The pinning record of user, or the single-file grant record that
    earlier stores hold (a grant is looked up by grant_record_path)."""
    if kind == PIN:
        return Path(store) / "operators" / f"{user}{RECORD_SUFFIX}.json"
    return Path(store) / GRANTS_DIR / f"{user}.json"


def grant_record_path(store: Path, user: str, sha256: str) -> Path:
    """Where the grant record whose SHA-256 is sha256 is kept: one file for
    each grant, so a later grant of the same user overwrites none."""
    return Path(store) / GRANTS_DIR / user / f"{sha256}.json"


def record_bytes(
    kind: str, subject_user: str, subject_fingerprint: str, signatures: list[dict]
) -> bytes:
    """The record's file: the subject and, for each of the two admins, the
    user, the time, the nonce and the signature (hex)."""
    kept = [
        {k: s[k] for k in ("user", "signed_at", "nonce", "signature")}
        for s in signatures
    ]
    record = {
        "version": RECORD_VERSION,
        "kind": kind,
        "subject_user": subject_user,
        "subject_fingerprint": subject_fingerprint,
        "signatures": kept,
    }
    return canonical(record) + b"\n"


def record_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _moment(text) -> datetime:
    if not isinstance(text, str):
        raise PinningError("a time is not text")
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise PinningError("a time is not valid") from None


def read_record(
    store: Path, kind: str, user: str, sha256: str | None = None
) -> tuple[dict, str]:
    """The record for user and its SHA-256, or PinningError when there is none
    or it is not exactly a record. A grant record is the one whose SHA-256 is
    sha256 (the file of that name, or the single file an earlier store holds
    when its bytes hash to it)."""
    if kind == GRANT:
        paths = [grant_record_path(store, user, sha256), record_path(store, kind, user)]
    else:
        paths = [record_path(store, kind, user)]
    data = None
    for path in paths:
        try:
            found = cs.read_regular(path, MAX_RECORD_BYTES)
        except OSError:
            continue
        if kind != GRANT or record_sha256(found) == sha256:
            data = found
            break
    if data is None:
        raise PinningError("there is no record")
    if len(data) > MAX_RECORD_BYTES:
        raise PinningError("the record is too large")
    try:
        record = strict_json(data)
    except (ValueError, RecursionError):
        raise PinningError("the record is not JSON") from None
    signatures = record.get("signatures") if isinstance(record, dict) else None
    if (
        not isinstance(record, dict)
        or set(record) != _RECORD_KEYS
        or record["version"] != RECORD_VERSION
        or type(record["version"]) is not int
        or record["kind"] != kind
        or not isinstance(signatures, list)
        or len(signatures) != 2
        or not all(
            isinstance(s, dict)
            and set(s) == _SIGNATURE_KEYS
            and isinstance(s["user"], str)
            and isinstance(s["nonce"], str)
            and _NONCE.fullmatch(s["nonce"])
            and isinstance(s["signature"], str)
            for s in signatures
        )
    ):
        raise PinningError("the record is not valid")
    return record, record_sha256(data)


# (kind of record, the action whose entries name it, the detail that holds its SHA-256)
_NAMING = (
    (PIN, "operator_pinned", "pinning_sha256"),
    (GRANT, "roles_changed", "grant_sha256"),
)


@dataclass
class _Event:
    index: int
    moment: datetime
    admin: bool
    entry: dict


def _entry_time(entry: dict) -> datetime | None:
    try:
        moment = datetime.fromisoformat(entry["timestamp"])
    except (KeyError, ValueError, TypeError):
        return None
    return moment if moment.tzinfo is not None else None


def _versions_on_disk(store: Path) -> bool:
    """Whether a console version file or a pointer above 0 is there, which no
    log entry may be needed to see: a log that is missing or cut does not show
    a console off."""
    try:
        return bool(cs.version_numbers(store)) or (cs.read_pointer(store) or 0) > 0
    except (OSError, cs.SettingsError):
        return True


class View:
    """The audit log's account of who was pinned and who held admin, and where
    the first console version stands. Read once per check. With mac_key (the
    audit key, or the ring of a store with several), a line that carries a MAC
    counts only when the MAC checks under the key its entry names; without
    one, a line counts when it carries a `mac` field, whatever its value, so a
    caller that can hold the key passes it. A pin, card check, role change or
    reactivation line is read through command_entries.counted_at: with no
    `mac` field it counts only before the store's cut-over for its action, and
    a MAC an earlier line carried counts once. A pin or card check that keeps
    a proof counts for possession only when the proof verifies
    (card_proofs.py). One that claims possession with none counts as it was
    written before the keyed marker that requires proofs, and for nothing
    after it.
    Positions are those of the list given."""

    def __init__(
        self,
        store: Path,
        entries: list[dict] | None = None,
        mac_key: bytes | None = None,
    ):
        if entries is None:
            entries = cs.audit_entries(store, mac_key)
        self.first: int | None = None
        self.pins: dict[tuple[str, str], int] = {}
        # (user, fingerprint) -> when and with what the identity was pinned
        self.pin_info: dict[tuple[str, str], tuple[datetime, dict]] = {}
        # (user, fingerprint) -> whether the log's latest word is that the card
        # was proved to hold its key
        self.possession: dict[tuple[str, str], bool] = {}
        # (user, fingerprint) -> whether the latest pin or card check that
        # gives them possession carries a proof that verifies (False: one from
        # before proofs were required)
        self.card_proof: dict[tuple[str, str], bool] = {}
        # position -> what became of the proof of each pin and card check that
        # claims possession and was read
        self.proof_verdicts: dict[int, str] = {}
        proofs = card_proofs.Proofs(store)
        self.roles: dict[str, list[_Event]] = {}
        self._stood: set[tuple[str, str]] = set()
        self._grants_stood: set[tuple[str, int]] = set()
        # (kind, subject, record SHA-256) -> the first entry for that subject
        # that names it, and for each pin the entry whose record counts: a
        # record backs the first entry that names it and no later line, so one
        # that names an old record revives nothing
        self.named: dict[tuple[str, str, str], int] = {}
        self.pin_index: dict[tuple[str, str], int] = {}
        cut = command_entries.Cut()
        for index, entry in enumerate(entries):
            if cut.step(entry) != command_entries.COUNTS:
                continue
            action, details = entry["action"], entry["details"]
            proofs.note(entry)
            for kind, named_in, field in _NAMING:
                if action == named_in and isinstance(details.get(field), str):
                    self.named.setdefault(
                        (kind, entry["resource"], details[field]), index
                    )
            if action == "change_applied" and cs.keyed(entry):
                if (
                    self.first is None
                    and cs._int(details.get("to_version"))
                    and cs._is_hex64(details.get("version_sha256"))
                    and details.get("from_version") == 0
                ):
                    self.first = index
            elif action == "operator_pinned":
                fp = details.get("fingerprint")
                if isinstance(fp, str):
                    key = (entry["resource"], fp)
                    self.pins.setdefault(key, index)
                    if details.get("possession") == "checked":
                        self._judge(proofs, cut, index, entry, key)
                    else:
                        self.possession[key] = False
                    moment = _entry_time(entry)
                    if moment is not None:
                        self.pin_info[key] = (moment, details)
                        self.pin_index[key] = index
            elif action == "operator_card_checked":
                fp = details.get("fingerprint")
                if isinstance(fp, str) and details.get("possession") == "checked":
                    self._judge(proofs, cut, index, entry, (entry["resource"], fp))
            elif action == "roles_changed":
                after = details.get("to")
                if isinstance(after, list):
                    moment = _entry_time(entry)
                    if moment is None:
                        continue
                    self.roles.setdefault(entry["resource"], []).append(
                        _Event(index, moment, ADMIN in after, entry)
                    )
        if self.first is None and _versions_on_disk(store):
            self.first = -1  # versions with no entry: nothing counts as earlier

    def _judge(self, proofs, cut, index: int, entry: dict, key) -> None:
        """A pin or card check that claims possession: a proof that is there
        must verify; with none the claim counts only before the marker that
        requires proofs, and is then the kind of line posture asks to be
        redone. A claim that does not count changes nothing."""
        if "proof" in entry["details"]:
            if not proofs.verifies(entry, _entry_time(entry)):
                self.proof_verdicts[index] = PROOF_FAILS
                self.possession.setdefault(key, False)
                return
            self.card_proof[key] = True
            self.proof_verdicts[index] = PROOF_HOLDS
        elif cut.proofs:
            self.proof_verdicts[index] = PROOF_REQUIRED
            self.possession.setdefault(key, False)
            return
        else:
            self.card_proof[key] = False
            self.proof_verdicts[index] = PROOF_NONE
        self.possession[key] = True

    def possession_checked(self, user: str, fingerprint: str) -> bool:
        return self.possession.get((user, fingerprint), False)

    def admin_at(self, user: str, moment: datetime) -> bool:
        """Whether the log shows user holding admin at moment (to the second)."""
        held = False
        for event in self.roles.get(user, []):
            if event.moment.replace(microsecond=0) <= moment:
                held = event.admin
        return held

    def admin_in_force_before(self, user: str, index: int) -> _Event | None:
        """The entry that began the admin user holds in the log's order just
        before the entry at index, whatever times the entries state."""
        since = None
        for event in self.roles.get(user, []):
            if event.index >= index:
                break
            if event.admin and since is None:
                since = event
            elif not event.admin:
                since = None
        return since

    def admin_grant_at(self, user: str, moment: datetime) -> _Event | None:
        """The entry that began the admin user held at moment (to the second),
        or None when the log shows them without it then."""
        since = None
        for event in self.roles.get(user, []):
            if event.moment.replace(microsecond=0) > moment:
                continue
            if event.admin and since is None:
                since = event
            elif not event.admin:
                since = None
        return since

    def admin_since(self, user: str) -> _Event | None:
        """The entry that gave user the admin they hold now, if the log's last
        word on them is a grant."""
        since = None
        for event in self.roles.get(user, []):
            if event.admin and since is None:
                since = event
            elif not event.admin:
                since = None
        return since


def console_exists(store: Path, mac_key: bytes | None = None) -> bool:
    """Whether the log holds a first console version, or a version file is
    there. Without mac_key a line that only carries a `mac` field counts, so a
    forged line can make this answer true and never false."""
    return View(store, mac_key=mac_key).first is not None


def _identities(store: Path) -> dict[str, dict]:
    found = {}
    for fingerprint, record in load_identities(Path(store) / "operators").items():
        found[record["user"]] = {
            "name": record["name"],
            "fingerprint": fingerprint,
            "person": record.get("person", record["user"]),
        }
    return found


def verify_record(
    store: Path,
    record: dict,
    kind: str,
    subject_user: str,
    subject_fingerprint: str,
    view: View,
    seen: frozenset = frozenset(),
    written: datetime | None = None,
    written_index: int | None = None,
) -> None:
    """Raise PinningError unless record is the two-admin record for this
    subject: each signer a named operator, other than the subject, whose
    certificate was pinned (or retired, its file kept) and in date when they
    signed, with a key the kernel accepts, whose signature verifies over a body
    the kernel rebuilds, who held admin when they signed, no later than written
    (when the audit entry that records it is known), with that same grant still
    in force in the log's order just before that entry (written_index), and
    whose own pinning and admin grant stand; and the two of different persons. A signer is judged at
    the time of signing, so retiring or expiring a card later voids nothing."""
    if (
        record["subject_user"] != subject_user
        or record["subject_fingerprint"] != subject_fingerprint
    ):
        raise PinningError("the record is for another subject")
    try:
        node = node_id.read_node(store)
    except node_id.NodeIdError:
        node = None
    if node is None:
        raise PinningError("the node id does not read")
    idents = _identities(store)
    pinned = load_pinned(Path(store) / "operators")
    pinned.update(load_pinned(Path(store) / "operators" / "retired"))
    users, persons = set(), set()
    for signature in record["signatures"]:
        user = signature["user"]
        ident = idents.get(user)
        if user == subject_user or user in users or ident is None:
            raise PinningError("a signer is not valid")
        cert = pinned.get(ident["fingerprint"])
        if cert is None:
            raise PinningError("a signer is not pinned")
        if key_problem(cert):
            raise PinningError("a signer's key is not accepted")
        signed_at = _moment(signature["signed_at"])
        if not cert.not_valid_before_utc <= signed_at <= cert.not_valid_after_utc:
            raise PinningError("a signer's certificate was out of date when used")
        if written is not None and signed_at > written.replace(microsecond=0):
            raise PinningError("a signature is dated after the entry that records it")
        body = pinning_body(
            kind, subject_user, subject_fingerprint, node, user, ident["name"],
            ident["fingerprint"], signature["signed_at"], signature["nonce"],
        )  # fmt: skip
        try:
            CardAuthenticator._verify(
                cert,
                bytes.fromhex(signature["signature"]),
                pinning_message(body),
                ident["fingerprint"],
            )
        except (OperatorAuthError, ValueError):
            raise PinningError("a signature does not verify") from None
        admin_stood(
            store, user, ident["fingerprint"], view, seen, signed_at, written_index
        )
        if not view.possession_checked(user, ident["fingerprint"]):
            raise PinningError("a signer's card was not proved to hold its key")
        _stands(store, user, ident["fingerprint"], view, seen)
        users.add(user)
        persons.add(ident["person"])
    if len(persons) != 2:
        raise PinningError("the two signers are one person")


def _named_first(view: View, kind: str, user: str, sha: str, index: int) -> None:
    """Raise PinningError unless the entry at index is the first in the log
    that names, for user, the record of this kind with this SHA-256."""
    if view.named.get((kind, user, sha)) != index:
        raise PinningError("an earlier entry names the record")


def admin_stood(
    store: Path,
    user: str,
    fingerprint: str,
    view: View,
    seen: frozenset,
    moment: datetime,
    until: int | None = None,
) -> None:
    """Raise PinningError unless user held admin at moment on a grant that
    stands by itself: the log's grant in force then is from before the first
    console version (or no console version exists), or it has the two-admin
    record that verifies, is the one the entry names (the first entry to name
    it), and was signed no later than that entry. With until (the index of the
    entry that records the signed record), the grant counted is the one in
    force in the log's order just before that entry, whatever times the
    entries state, and it must have begun no later than moment (to the second,
    a tie counting as earlier): an admin removed before the record was entered
    does not count, nor does one granted again after the signature's date.
    Without until, the grant in force at moment by stated time counts. A roles
    entry alone, whatever its time and MAC, and the roles file as it is now,
    never make a signer an admin."""
    if until is None:
        event = view.admin_grant_at(user, moment)
    else:
        event = view.admin_in_force_before(user, until)
        if event is not None and event.moment.replace(microsecond=0) > moment:
            raise PinningError("a signer's admin began after the signature")
    if event is None:
        raise PinningError("a signer did not hold admin")
    if view.first is None or event.index <= view.first:
        return
    memo = (user, event.index)
    if memo in view._grants_stood:
        return
    sha = event.entry["details"].get("grant_sha256")
    mark = (GRANT, user, sha)
    if mark in seen:
        raise PinningError("a record rests on itself")
    record, sha = read_record(store, GRANT, user, sha)
    _named_first(view, GRANT, user, sha, event.index)
    verify_record(
        store, record, GRANT, user, fingerprint, view, seen | {mark},
        written=event.moment, written_index=event.index,
    )  # fmt: skip
    view._grants_stood.add(memo)


def _stands(
    store: Path, user: str, fingerprint: str, view: View, seen: frozenset
) -> None:
    """Raise PinningError unless user's identity and, if they hold admin, their
    admin grant stand: from before the first console version, or with a record
    that verifies, is the one the log's entry names, and was signed no later
    than that entry."""
    if view.first is None:
        return
    key = (user, fingerprint)
    if key in view._stood:
        return
    if key in seen:
        raise PinningError("a record rests on itself")
    seen = seen | {key}
    ident = _identities(store).get(user)
    if ident is None or ident["fingerprint"] != fingerprint:
        raise PinningError("the identity is not the pinned one")
    pinned_at = view.pins.get(key)
    if pinned_at is None or pinned_at > view.first:
        record, sha = read_record(store, PIN, user)
        info = view.pin_info.get(key)
        if info is None or info[1].get("pinning_sha256") != sha:
            raise PinningError("the pinning is not the one recorded")
        _named_first(view, PIN, user, sha, view.pin_index[key])
        verify_record(
            store, record, PIN, user, fingerprint, view, seen, written=info[0],
            written_index=view.pin_index[key],
        )  # fmt: skip
    roles = load_roles(store)
    if roles is not None and ADMIN in roles.get(user, []):
        since = view.admin_since(user)
        if since is None or since.index > view.first:
            if since is None:
                raise PinningError("the grant is not the one recorded")
            record, sha = read_record(
                store, GRANT, user, since.entry["details"].get("grant_sha256")
            )
            _named_first(view, GRANT, user, sha, since.index)
            verify_record(
                store, record, GRANT, user, fingerprint, view, seen,
                written=since.moment, written_index=since.index,
            )  # fmt: skip
    view._stood.add(key)


def pinning_check(
    store: Path, user: str, fingerprint: str, mac_key: bytes | None = None
) -> str | None:
    """The kernel's check, in the form the change engine takes: None when user
    (with the certificate fingerprint) may sign, approve, confirm or be given a
    console role, "pinning" when the log does not show their card proved to hold
    its key (the entry that pinned them or a later card check says possession
    checked), when an identity or an admin grant made after the first console
    version has no record that verifies, or the state cannot be read. With
    mac_key, a log line that carries a MAC counts only when it checks. The
    command line writes the pin and card-check entries without a MAC, so a
    shell as the kernel's user can still write them."""
    try:
        view = View(Path(store), mac_key=mac_key)
        if not view.possession_checked(user, fingerprint):
            return REASON
        _stands(Path(store), user, fingerprint, view, frozenset())
    except (
        PinningError,
        OperatorAuthError,
        cs.SettingsError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
    ):
        return REASON
    return None
