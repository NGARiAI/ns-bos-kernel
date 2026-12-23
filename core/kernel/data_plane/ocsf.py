"""Audit entries as OCSF 1.10.0 events (docs/AUDIT_EXPORT.md).

`to_ocsf` turns one entry of the audit log, the JSON object a line of
`sovereign_audit.log` holds, into one OCSF event. It is a pure function:
it reads nothing but its arguments, changes none of them, and gives the
same event for the same arguments. The audit export (export.py) sends
the events it gives to a syslog receiver on this machine.

The class and activity ids, the severity and status ids and the attributes
each class requires are copied from the OCSF 1.10.0 schema as served at
https://schema.ocsf.io/1.10.0/api/classes/<class> and
https://schema.ocsf.io/1.10.0/api/objects/<object>, fetched 2026-11-25.
Attributes a class requires only under a profile (`cloud`, `osint`) are
left out: the event declares no profile.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import NamedTuple

SCHEMA_VERSION = "1.10.0"
PRODUCT = "ns-bos-kernel"
# The kernel's version (core.kernel.VERSION); a test holds the two equal.
PRODUCT_VERSION = "0.1.0"
LOG_NAME = "sovereign_audit"

# An event's JSON, compact and ASCII, is at most this many bytes. RFC 5425
# receivers must take 2048 octets and should take 8192. Over the limit
# raw_data goes first, then the details; the hashes stay.
EVENT_LIMIT = 8192
MESSAGE_LIMIT = 1024  # bytes of JSON text the message takes
FIELD_LIMIT = 256  # bytes of JSON text any other string takes
PART_LIMIT = 128  # bytes of JSON text one field takes inside the message
DEPTH_LIMIT = 8  # nesting of the details carried in unmapped

BASE = 0  # Base Event: the class for an action no other class fits

CLASSES = {
    0: "Base Event",
    1008: "Event Log Activity",
    3002: "Authentication",
    3003: "Authorize Session",
    3004: "Entity Management",
    3007: "User Management",
    6002: "Application Lifecycle",
    6003: "API Activity",
    6005: "Datastore Activity",
}

ACTIVITIES = {
    0: {0: "Unknown", 99: "Other"},
    1008: {0: "Unknown", 1: "Clear", 2: "Delete", 3: "Export", 4: "Archive",
           5: "Rotate", 6: "Start", 7: "Stop", 8: "Restart", 9: "Enable",
           10: "Disable", 99: "Other"},
    3002: {0: "Unknown", 1: "Logon", 2: "Logoff", 3: "Authentication Ticket",
           4: "Service Ticket Request", 5: "Service Ticket Renew", 6: "Preauth",
           7: "Account Switch", 99: "Other"},
    3003: {0: "Unknown", 1: "Assign Privileges", 2: "Assign Groups",
           3: "Assign Roles", 99: "Other"},
    3004: {0: "Unknown", 1: "Create", 2: "Read", 3: "Update", 4: "Delete",
           5: "Move", 6: "Enroll", 7: "Unenroll", 8: "Enable", 9: "Disable",
           10: "Activate", 11: "Deactivate", 12: "Suspend", 13: "Resume",
           99: "Other"},
    3007: {0: "Unknown", 1: "Create", 2: "Update", 3: "Delete", 4: "Enable",
           5: "Disable", 6: "Lock", 7: "Unlock", 8: "Password Change",
           9: "Password Reset", 10: "Attach Policies", 11: "Detach Policies",
           12: "Enable MFA Factors", 13: "Disable MFA Factors",
           14: "Assign Privileges", 15: "Remove Privileges", 16: "Assign Roles",
           17: "Remove Roles", 18: "Add Programmatic Credentials",
           19: "Remove Programmatic Credentials", 99: "Other"},
    6002: {0: "Unknown", 1: "Install", 2: "Remove", 3: "Start", 4: "Stop",
           5: "Restart", 6: "Enable", 7: "Disable", 8: "Update", 99: "Other"},
    6003: {0: "Unknown", 1: "Create", 2: "Read", 3: "Update", 4: "Delete",
           5: "List", 99: "Other"},
    6005: {0: "Unknown", 1: "Read", 2: "Update", 3: "Connect", 4: "Query",
           5: "Write", 6: "Create", 7: "Delete", 8: "List", 9: "Encrypt",
           10: "Decrypt", 99: "Other"},
}  # fmt: skip

SEVERITIES = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High",
              5: "Critical", 6: "Fatal", 99: "Other"}  # fmt: skip
STATUSES = {0: "Unknown", 1: "Success", 2: "Failure", 99: "Other"}

# What each class requires outside a profile (base_event's seven, and the
# class's own), and what metadata requires.
_BASE_REQUIRED = ("time", "metadata", "category_uid", "class_uid", "type_uid",
                  "activity_id", "severity_id")  # fmt: skip
REQUIRED = {
    0: _BASE_REQUIRED,
    1008: _BASE_REQUIRED,
    3002: (*_BASE_REQUIRED, "user"),
    3003: (*_BASE_REQUIRED, "user"),
    3004: (*_BASE_REQUIRED, "entity"),
    3007: (*_BASE_REQUIRED, "user"),
    6002: _BASE_REQUIRED,
    6003: (*_BASE_REQUIRED, "src_endpoint", "actor", "api"),
    6005: (*_BASE_REQUIRED, "src_endpoint", "actor"),
}
METADATA_REQUIRED = ("product", "version")
CATEGORIES = {0: "Uncategorized", 1: "System Activity",
              3: "Identity & Access Management", 6: "Application Activity"}  # fmt: skip

# Each class's at_least_one constraint: an event of the class holds one of
# these at its top level. The other classes have none.
CONSTRAINTS = {
    1008: ("file", "log_name", "log_provider", "log_type", "log_type_id"),
    3002: ("service", "dst_endpoint"),
    3003: ("privileges", "groups", "iam_roles"),
    6002: ("app", "application"),
    6005: ("database", "databucket", "table"),
}

# API Activity's action_id and disposition_id for a policy decision.
ACTIONS_TAKEN = {1: "Allowed", 2: "Denied"}
DISPOSITIONS = {1: "Allowed", 2: "Blocked"}
POLICY = {
    "agent_denied": (2, 2),
    "agent_would_deny": (1, 1),
    "agent_grant_used": (1, 1),
    "tool_permitted": (1, 1),
}

# The kernel store a Datastore Activity entry is about, as databucket.name.
STORES = {
    "store_encrypted": "records",
    "retrieve_decrypted": "records",
    "delete": "records",
    "state_encrypted": "agent state",
    "state_decrypted": "agent state",
    "twin_updated": "digital twin",
    "retention_expired": "messages",
}


class Mapping(NamedTuple):
    """How one action maps. activities, severities and statuses list every
    value the action can take; the first is the one it takes unless its
    details decide (_outcome)."""

    class_uid: int
    activities: tuple
    severities: tuple
    statuses: tuple
    message: str


def _m(class_uid, activity, message, severity=1, status=1):
    return Mapping(class_uid, (activity,), (severity,), (status,), message)


def _refused(class_uid, activity, message, severity=2):
    return _m(class_uid, activity, message, severity, 2)


MAPPINGS = {
    # Application Lifecycle 6002
    "kernel_started": _m(6002, 3, "kernel {resource} started"),
    "kernel_stopped": _m(6002, 4, "kernel {resource} stopped after {uptime_seconds} s"),
    "key_provider": Mapping(6002, (3,), (1, 3), (1, 2),
                            "data plane started on key provider {resource}"),
    # Datastore Activity 6005
    "store_encrypted": _m(6005, 5, "{actor} stored {resource} ({size} bytes)"),
    "retrieve_decrypted": _m(6005, 1, "{actor} read {resource}"),
    "delete": _m(6005, 7, "{actor} deleted {resource}"),
    "state_encrypted": _m(6005, 9, "{actor} encrypted {resource}"),
    "state_decrypted": _m(6005, 10, "{actor} decrypted {resource}"),
    "twin_updated": _m(6005, 2, "{actor} updated twin {resource}"),
    "retention_expired": _m(6005, 7, "{removed} messages in {resource} expired"),
    # Authentication 3002
    "operator_auth": Mapping(3002, (1,), (1, 3), (1, 2, 0),
                             "operator {actor} checked for {resource}"),
    # User Management 3007
    "operator_pinned": _m(3007, 1, "{actor} pinned operator {resource}"),
    "operator_reactivated": _m(3007, 4, "{actor} reactivated operator {resource}"),
    "operator_card_checked": _m(3007, 99, "{actor} had the card of operator {resource} checked"),
    "operator_pin_refused": _refused(3007, 1, "pinning operator {resource} refused: {reason}"),
    "roles_changed": Mapping(3007, (99, 16, 17), (1,), (1,),
                             "{actor} changed the roles of {resource}"),
    # Entity Management 3004
    "agent_registered": Mapping(3004, (6, 3), (1,), (1,),
                                "{actor} registered agent {resource} ({outcome})"),
    "agent_state_changed": _m(3004, 3, "agent {resource} went from {from} to {to}"),
    "agent_sponsored": _m(3004, 1, "{actor} sponsored agent {resource}"),
    "agent_sponsor_refused": _refused(3004, 1, "sponsoring agent {resource} refused: {reason}"),
    "agent_suspended": _m(3004, 12, "{actor} suspended agent {resource}"),
    "agent_suspend_refused": _refused(3004, 12, "suspending agent {resource} refused: {reason}"),
    "agent_resumed": _m(3004, 13, "{actor} resumed agent {resource}"),
    "agent_resume_refused": _refused(3004, 13, "resuming agent {resource} refused: {reason}"),
    # Authorize Session 3003
    "agent_request_approved": _m(3003, 1, "{actor} approved request {request} of agent {resource}"),
    "agent_request_denied": _refused(3003, 1, "{actor} denied request {request} of agent {resource}"),
    # API Activity 6003
    "agent_denied": _refused(6003, 99, "{actor} denied {resource} {target}: {reason}"),
    "agent_would_deny": _m(6003, 99, "{actor} let through {resource} {target} in monitor mode: {reason}", 3),
    "agent_grant_used": _m(6003, 99, "{actor} used grant {request} for {resource} {target}"),
    "tool_permitted": _m(6003, 99, "{actor} let through to tool {resource}"),
    "api_call": Mapping(6003, (99,), (1, 2), (1, 2),
                        "API call {resource} by uid {uid}: {outcome}"),
    "api_refused": _refused(6003, 99, "API call {resource} refused for uid {uid}: {reason}"),
    "task_created": _m(6003, 1, "{actor} created task {resource} ({action})"),
    "task_state_changed": _m(6003, 3, "task {resource} went from {from} to {to}"),
    "event_published": _m(6003, 1, "{actor} published to {resource} ({subscribers} subscribers)"),
    # Event Log Activity 1008
    "audit_checkpoint": _m(1008, 99, "checkpoint {resource} signed for {entries} entries"),
    "audit_checkpoint_failed": _refused(1008, 99, "checkpoint failed: {reason}", 4),
    "audit_checkpoint_skipped": _refused(1008, 99, "checkpoints skipped: {count}", 3),
    "audit_anchor_signed": _m(1008, 99, "{actor} signed an anchor for {entries} entries"),
    "audit_anchor_refused": _refused(1008, 99, "signing an anchor refused: {reason}"),
    "audit_tail_set_aside": _m(1008, 4, "damaged end of the log set aside as {resource}", 3),
    "legacy_history": _m(1008, 99, "{actor} attested {entries} entries written without the key"),
    "audit_appends_failed": _refused(1008, 99, "{count} audit appends failed", 4),
    "gateway_audit_failed": _refused(1008, 99, "gateway stopped for the audit log; {calls} call entries could not be written", 4),
    "command_entries_keyed": _m(
        1008, 99, "{actor} began keyed pin, card check, role and reactivation entries"
    ),
    "tick_skipped": _refused(1008, 99, "{count} ticks skipped", 3),
    "audit_checkpoints_set_aside": _m(
        1008, 99, "{actor} set aside {count} checkpoint files as {resource}", 3
    ),
    "audit_targets_changed": _m(1008, 99, "{actor} set the audit export target ({kind})"),
    "audit_export_started": _m(1008, 3, "audit export to a {kind} target started after entry {from}"),
    "audit_export_failed": _refused(1008, 3, "audit export failed: {reason}", 4),
    "audit_export_resumed": _m(1008, 3, "audit export resumed after {attempts} attempts"),
    "audit_export_stopped": _m(1008, 3, "audit export stopped after {sent} entries"),
    # Base Event 0: no 1.10.0 class covers keys, signatures or models, and an
    # approval refused names no privilege
    "key_migrated": _m(BASE, 99, "{actor} moved the key to another TPM"),
    "keystore_change": Mapping(BASE, (99,), (1, 3), (1, 2),
                               "keystore change by {actor}: {reason}"),
    "key_rotation_failed": _refused(BASE, 99, "rotating the {resource} key failed: {reason}", 4),
    "recovery_exported": _m(BASE, 99, "{actor} exported a recovery bundle"),
    "key_restored": _m(BASE, 99, "{actor} restored the key from a recovery bundle"),
    "keystore_accepted": Mapping(BASE, (99,), (1, 4), (1,),
                                 "{actor} accepted keystore serial {serial}"),
    "records_rewritten": Mapping(BASE, (99,), (1, 3), (1,),
                                 "{actor} rewrote {rewritten} records"),
    "state_rewritten": Mapping(BASE, (99,), (1, 3), (1,),
                               "{actor} rewrote {rewritten} state files"),
    "esignature": _m(BASE, 99, "{actor} signed {resource}"),
    "esignature_refused": _refused(BASE, 99, "signing {resource} refused: {reason}"),
    "agent_approval_refused": _refused(BASE, 99, "approval for agent {resource} refused: {reason}"),
    "model_refused": _refused(BASE, 99, "model {resource} refused: {reason}"),
    "model_key_missing": _refused(BASE, 99, "model signing key missing", 4),
    "output_check_refused": _refused(BASE, 99, "tool call {resource} refused: {reason}"),
    "gateway_key_minted": _m(BASE, 99, "{actor} minted a gateway key for agent {resource}"),
    "gateway_key_renewed": _m(BASE, 99, "{actor} renewed the gateway key of agent {resource}"),
    "gateway_key_revoked": Mapping(BASE, (99,), (1, 3), (1,),
                                   "{actor} revoked a gateway key of agent {resource}"),
    "gateway_key_mint_refused": _refused(BASE, 99, "minting a gateway key for agent {resource} refused: {reason}"),
    "gateway_refused": _refused(BASE, 99, "gateway key {resource} refused: {reason}"),
    "gateway_started": _m(6002, 3, "gateway {resource} started"),
    "gateway_stopped": _m(6002, 4, "gateway {resource} stopped"),
    "gateway_models_listed": _m(6003, 99, "{actor} listed {count} models"),
    "gateway_request": _m(6003, 99, "{actor} sent a request for model {model} to the {engine} engine"),
    "gateway_call": Mapping(6003, (99,), (1, 2, 3), (1, 2),
                            "{actor} request {id} ended: {outcome}"),
    "gateway_tool_removed": _refused(BASE, 99, "tool {tool} removed from the reply to request {id}: {reason}", 3),
    "gateway_meter_rebuilt": Mapping(BASE, (99,), (3,), (1,),
                                     "the gateway counted the day again from the audit log: {reason}"),
    "node_id_created": _m(BASE, 99, "node id {resource} made"),
    "change_filed": _m(BASE, 99, "{actor} filed change request {resource} ({class})"),
    "change_signed": _m(BASE, 99, "{actor} signed change request {resource} as {role}"),
    "change_sign_refused": _refused(BASE, 99, "signing change request {resource} refused: {reason}"),
    "change_applied": _m(BASE, 99, "change {resource} applied: version {from_version} to {to_version}"),
    "change_apply_refused": _refused(BASE, 99, "applying change {resource} refused: {reason}"),
    "change_confirm_signed": _m(BASE, 99, "{actor} signed the confirm of change {resource}"),
    "change_confirm_code_issued": _m(BASE, 99, "a confirm code was issued for change {resource}"),
    "change_confirmed": _m(BASE, 99, "{actor} confirmed change {resource}"),
    "change_confirm_refused": _refused(BASE, 99, "{count} confirms of change {resource} refused: {reason}"),
    "change_reverted": _m(BASE, 99, "change {resource} reverted: {reason}", 3),
    "change_revert_refused": _refused(BASE, 99, "reverting change {resource} refused: {reason}"),
    "change_superseded": _m(BASE, 99, "change {resource} superseded by version {by}"),
    "change_cancelled": _m(BASE, 99, "{actor} cancelled change request {resource}"),
    "change_expired": _m(BASE, 99, "change request {resource} expired"),
    "change_withdraw_signed": _m(BASE, 99, "{actor} signed the withdrawal of change request {resource}"),
    "change_withdrawn": _m(BASE, 99, "change request {resource} withdrawn"),
    "change_abort_requested": _m(BASE, 99, "{actor} asked to revert the change pending confirm"),
    "console_emergency_disabled": _m(BASE, 99, "{actor} turned the console off: version {from_version} to {to_version}", 3),
    "console_first_grant_acknowledged": _m(BASE, 99, "first console role grant of change {resource} witnessed by {witnessed_by}"),
    "console_crl_imported": _m(BASE, 99, "{actor} imported a CRL for CA {resource}"),
    "console_crl_refused": _refused(BASE, 99, "import of a CRL for CA {resource} refused: {reason}"),
    "console_clock_acknowledged": _m(BASE, 99, "{actor} acknowledged the clock", 3),
    "console_started": _m(BASE, 99, "the console process said hello"),
    "console_stopped": _m(BASE, 99, "the console process stopped: {reason}"),
    "console_refused": _refused(BASE, 99, "console connections refused: {reason} (count {count})"),
    "console_session_opened": _m(BASE, 99, "{actor} opened a console session"),
    "console_session_refused": _refused(BASE, 99, "console calls refused: {reason} (count {count})"),
    "console_session_closed": _m(BASE, 99, "{actor} closed a console session: {reason}"),
    "console_reads": _m(BASE, 99, "{actor} read through a console session"),
    "console_export": _m(BASE, 99, "{actor} exported from the console"),
    "console_audit_verified": _m(BASE, 99, "{actor} verified the audit log from the console"),
    "console_held": _refused(BASE, 99, "the console is held: the revert of change {change} is not recorded", 3),
    "console_test_login_enabled": _m(BASE, 99, "{actor} enabled a test login for {resource} until {expires_at}", 3),
    "console_test_login_disabled": _m(BASE, 99, "the test login for {resource} was turned off: {reason}", 3),
    "console_test_login": Mapping(BASE, (99,), (1, 3), (1, 2),
                                  "test login attempt for {resource} from {source}: {reason}"),
    "console_test_login_active": _m(BASE, 99, "the test login for {resource} is on until {expires_at}", 3),
    "console_current_set_aside": _refused(BASE, 99, "the console pointer was set aside: it named {named} and the entries leave {in_force}", 3),
    "intake_received": _m(BASE, 99, "intake received file {resource}"),
    "intake_finding": Mapping(BASE, (99,), (1, 2, 3), (1, 2),
                              "intake rule {rule} found {count} in file {resource} ({outcome})"),
    "intake_held": _refused(BASE, 99, "intake held file {resource}: {reason}", 3),
    "intake_refused": _refused(BASE, 99, "intake refused file {resource}: {reason}"),
    "intake_rebuilt": _m(BASE, 99, "intake rebuilt file {resource}"),
    "runaway_tripped": _refused(BASE, 99, "runaway guard held the loop: {reason} ({limit}: {count} of {value})", 3),
    "runaway_released": _m(BASE, 99, "{actor} released runaway trip {trip} of agent {agent}: {outcome}"),
    "runaway_release_refused": _refused(BASE, 99, "releasing runaway trip {trip} refused: {reason}"),
    "held_task_ended": _m(BASE, 99, "{actor} ended held task {resource}: {reason}"),
    "held_task_end_refused": _refused(BASE, 99, "ending held task {resource} refused: {reason}"),
}  # fmt: skip

# An action this table does not hold: Base Event, nothing known about it.
UNKNOWN = Mapping(
    BASE, (0,), (0,), (0,), "an audit entry of an action this mapper does not know"
)

# The classes that define src_endpoint. Application Lifecycle and Base Event
# do not: their events carry the host name in unmapped.ngari.hostname.
SOURCE_CLASSES = frozenset({1008, 3002, 3003, 3004, 3007, 6003, 6005})
# A host name as RFC 1123 writes one: labels of letters, digits and inner
# hyphens, 1 to 63 bytes each, joined by dots, 253 bytes at most, with an
# optional final dot.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"(?=.{{1,253}}\.?\Z){_LABEL}(?:\.{_LABEL})*\.?")

_ENTITY_BY_ID = frozenset({"agent_registered", "agent_state_changed"})
_LIST_IN_RESOURCE = frozenset({"agent_denied", "agent_would_deny", "agent_grant_used"})
_OPERATIONS = {"tool_permitted": "tools", "event_published": "publish"}

_TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,6}))?(?:\+00:00|Z)"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_FIELDS = {"timestamp": str, "action": str, "actor": str, "resource": str,
           "details": dict, "hash": str}  # fmt: skip
# prev_hash is absent from entries v0.1.0 wrote, with no link.
_OPTIONAL = {"prev_hash": str, "key": str, "mac": str}
WIDTH_LIMIT = 64  # items of one object or list carried in unmapped
_LONG = 2**63  # an integer outside the signed 64 bits shows as "-"
# Escaped: control, format, surrogate, private-use and line or paragraph
# separator characters, every space but U+0020, and the Hangul fillers,
# which draw nothing. Combining marks and variation selectors are kept:
# names are written with them.
_ESCAPED = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp", "Zs"})
_INVISIBLE = frozenset({"\u115f", "\u1160", "\u3164", "\uffa0"})


class OcsfError(ValueError):
    """An entry or argument the mapper refuses. The text is constant and holds
    nothing from the entry."""


def _escape(text: str, limit: int, escape: bool = True) -> str:
    """text with every backslash doubled and every character _ESCAPED or
    _INVISIBLE names written as a \\u escape, cut so that its JSON form is at
    most limit bytes. With escape false, text that is already escaped is only
    cut."""
    out, used = [], 2  # the quotes
    for ch in text:
        if not escape or ch == " ":
            part = ch
        elif ch == "\\":
            part = "\\\\"
        elif ch in _INVISIBLE or unicodedata.category(ch) in _ESCAPED:
            code = ord(ch)
            part = f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"
        else:
            part = ch
        cost = len(json.dumps(part)) - 2
        if used + cost > limit:
            break
        out.append(part)
        used += cost
    return "".join(out)


def _scalar(value):
    """A number, true, false or null as unmapped holds it: an integer outside
    64 bits as "-", and NaN or an infinity as its name, which JSON lacks."""
    if value is None:
        return value
    if isinstance(value, int):  # true and false too
        return value if -_LONG <= value < _LONG else "-"
    return value if math.isfinite(value) else json.dumps(value)


def _key(key) -> str:
    """A key as JSON writes it: text as it is, a number, true, false or null
    as its JSON text, anything else as "-"."""
    if isinstance(key, str):
        return key
    if key is None or isinstance(key, (bool, int, float)):
        scalar = _scalar(key)
        return scalar if isinstance(scalar, str) else json.dumps(scalar)
    return "-"


def _clean(value, depth: int = 0):
    """A copy of a JSON value with every string escaped and bounded, at most
    WIDTH_LIMIT items in each object or list, nesting past DEPTH_LIMIT shown
    as "-", and two keys that come out the same kept apart by a ~N suffix."""
    if isinstance(value, str):
        return _escape(value, FIELD_LIMIT)
    if value is None or isinstance(value, (bool, int, float)):
        return _scalar(value)
    if depth >= DEPTH_LIMIT:
        return "-"
    if isinstance(value, dict):
        out = {}
        for k, v in islice(value.items(), WIDTH_LIMIT):
            name = _escape(_key(k), FIELD_LIMIT)
            if name in out:
                base, n = _escape(_key(k), FIELD_LIMIT - 8), 2
                while f"{base}~{n}" in out:
                    n += 1
                name = f"{base}~{n}"
            out[name] = _clean(v, depth + 1)
        return out
    if isinstance(value, list):
        return [_clean(v, depth + 1) for v in value[:WIDTH_LIMIT]]
    return "-"


def _part(value) -> str:
    """One field as the message shows it."""
    if isinstance(value, str):
        return _escape(value, PART_LIMIT)
    try:
        text = json.dumps(value, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        text = "-"
    return _escape(text, PART_LIMIT)


class _Parts(dict):
    """The fields a message names, each looked up when the message needs it."""

    def __init__(self, entry: dict):
        super().__init__(actor=_part(entry["actor"]), resource=_part(entry["resource"]))
        self.details = entry["details"]

    def __missing__(self, name):
        return _part(self.details[name]) if name in self.details else "-"


def _message(template: str, entry: dict) -> str:
    return _escape(template.format_map(_Parts(entry)), MESSAGE_LIMIT, escape=False)


def _time(timestamp: str) -> int:
    """Milliseconds since the epoch of a UTC ISO 8601 time as the kernel
    writes it."""
    match = _TIMESTAMP.fullmatch(timestamp)
    if not match:
        raise OcsfError("malformed timestamp")
    *fields, fraction = match.groups()
    try:
        when = datetime(*map(int, fields), int((fraction or "0").ljust(6, "0")),
                        tzinfo=timezone.utc)  # fmt: skip
    except ValueError:
        raise OcsfError("malformed timestamp") from None
    return (when - _EPOCH) // timedelta(milliseconds=1)


def _shape(entry) -> None:
    if not isinstance(entry, dict):
        raise OcsfError("not an audit entry")
    for name, kind in _FIELDS.items():
        if not isinstance(entry.get(name), kind):
            raise OcsfError("not an audit entry")
    for name in entry.keys() - _FIELDS.keys():
        if not isinstance(entry[name], _OPTIONAL.get(name, ())):
            raise OcsfError("not an audit entry")


def _count(value) -> bool:
    """Whether value is a whole number above 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _outcome(action: str, mapping: Mapping, details: dict) -> tuple[int, int, int]:
    """(activity_id, severity_id, status_id): the mapping's first values,
    unless the entry's details show another outcome."""
    activity, severity, status = (
        mapping.activities[0], mapping.severities[0], mapping.statuses[0]
    )  # fmt: skip
    if action == "roles_changed":
        old, new = details.get("from"), details.get("to")
        if isinstance(old, list) and isinstance(new, list):
            old = {r for r in old if isinstance(r, str)}
            new = {r for r in new if isinstance(r, str)}
            if new - old and not old - new:
                activity = 16
            elif old - new and not new - old:
                activity = 17
    elif action == "agent_registered":
        if details.get("outcome") == "updated":
            activity = 3
    elif action == "console_test_login":
        if details.get("ok") is False:
            severity, status = 3, 2
    elif action == "operator_auth":
        ok = details.get("ok")
        if ok is False:
            severity, status = 3, 2
        elif ok is not True:
            status = 0
    elif action == "gateway_key_revoked":
        if details.get("reason") == "reuse":
            severity = 3
    elif action == "gateway_call":
        outcome = details.get("outcome")
        if outcome == "client gone":
            status = 2
        elif outcome == "refused":
            severity, status = 2, 2
        elif outcome in ("engine failed", "timeout"):
            severity, status = 3, 2
    elif action == "intake_finding":
        outcome = details.get("outcome")
        if outcome == "held":
            severity, status = 3, 2
        elif outcome == "flagged":
            severity = 2
        elif outcome == "refused":
            severity, status = 2, 2
    elif action == "key_provider":
        if details.get("ok") is False:
            severity, status = 3, 2
    elif action == "api_call":
        if details.get("outcome") in ("refused", "failed", "result withheld"):
            severity, status = 2, 2
    elif action == "keystore_change":
        if details.get("reason") == "not completed":
            severity, status = 3, 2
    elif action == "keystore_accepted":
        lost = details.get("audit_keys_lost")
        if isinstance(lost, list) and lost:
            severity = 4
    elif action in ("records_rewritten", "state_rewritten"):
        if _count(details.get("unreadable")):
            severity = 3
    return activity, severity, status


def _size(event: dict) -> int:
    return len(json.dumps(event, separators=(",", ":")))


def to_ocsf(entry: dict, *, sequence: int | None = None,
            hostname: str = "localhost") -> dict:  # fmt: skip
    """The OCSF 1.10.0 event for one audit entry.

    sequence is the entry's number in the log (metadata.sequence) and
    hostname the name of the machine that wrote it (src_endpoint, or
    unmapped.ngari.hostname for a class without one); both are
    given by the caller, as the entry holds neither. raw_data is the entry
    as the kernel serialises it, json.dumps of the entry, which a receiver
    rehashes to the entry's hash. An action the table does not hold maps to
    Base Event with a constant message. Raises OcsfError for anything that
    is not an entry the kernel writes, and for a timestamp that is not a UTC
    ISO 8601 time; nothing else."""
    _shape(entry)
    if sequence is not None and (
        isinstance(sequence, bool)
        or not isinstance(sequence, int)
        or not 1 <= sequence < _LONG
    ):
        raise OcsfError("malformed sequence")
    if not isinstance(hostname, str) or not _HOSTNAME.fullmatch(hostname):
        raise OcsfError("malformed hostname")
    time = _time(entry["timestamp"])
    action = entry["action"]
    details = entry["details"]
    mapping = MAPPINGS.get(action, UNKNOWN)
    activity, severity, status = _outcome(action, mapping, details)
    class_uid = mapping.class_uid
    actor = _escape(entry["actor"], FIELD_LIMIT)
    resource = _escape(entry["resource"], FIELD_LIMIT)
    code = _escape(action, FIELD_LIMIT)
    metadata = {
        "version": SCHEMA_VERSION,
        "product": {"name": PRODUCT, "version": PRODUCT_VERSION},
        "log_name": LOG_NAME,
        "event_code": code,
        "uid": _escape(entry["hash"], FIELD_LIMIT),
        "original_time": entry["timestamp"],  # checked by _time
    }
    if sequence is not None:
        metadata["sequence"] = sequence
    chain = {"hash": metadata["uid"]}
    if "prev_hash" in entry:
        chain["prev_hash"] = _escape(entry["prev_hash"], FIELD_LIMIT)
    else:
        chain["unchained"] = True
    for name in ("mac", "key"):
        if name in entry:
            chain[name] = _escape(entry[name], FIELD_LIMIT)
    chain["resource"] = resource
    chain["details"] = _clean(details, 1)
    event = {
        "class_uid": class_uid,
        "class_name": CLASSES[class_uid],
        "category_uid": class_uid // 1000,
        "category_name": CATEGORIES[class_uid // 1000],
        "activity_id": activity,
        "activity_name": code if activity == 99 else ACTIVITIES[class_uid][activity],
        "type_uid": class_uid * 100 + activity,
        "severity_id": severity,
        "status_id": status,
        "time": time,
        "message": _message(mapping.message, entry),
        "metadata": metadata,
        "actor": {"user": {"uid": actor}},
    }  # fmt: skip
    if class_uid in SOURCE_CLASSES:
        event["src_endpoint"] = {"hostname": hostname}
    else:
        chain["hostname"] = hostname
    agent = {"type_id": 99, "type": "agent"}
    if class_uid == 1008:
        event["log_name"] = LOG_NAME
    elif class_uid == 3002:
        event["user"] = {"uid": actor}
        event["service"] = {"name": PRODUCT}
    elif class_uid == 3003:
        event["user"] = {"name": resource, **agent}
        wanted = _Parts(entry)
        event["privileges"] = [
            _escape(f"{wanted['list']} {wanted['target']}", FIELD_LIMIT, escape=False)
        ]
    elif class_uid == 3004:
        key = "uid" if action in _ENTITY_BY_ID else "name"
        event["entity"] = {key: resource, **agent}
    elif class_uid == 3007:
        event["user"] = {"uid": resource}
    elif class_uid == 6002:
        event["application"] = {"name": PRODUCT}
    elif class_uid == 6003:
        target = details.get("target")
        if action in _LIST_IN_RESOURCE:
            event["api"] = {"operation": resource}
            if isinstance(target, str):
                event["resources"] = [{"name": _escape(target, FIELD_LIMIT)}]
        else:
            event["api"] = {"operation": _OPERATIONS.get(action, code)}
            event["resources"] = [{"name": resource}]
        if action in POLICY:
            event["action_id"], event["disposition_id"] = POLICY[action]
    elif class_uid == 6005:
        event["databucket"] = {
            "name": STORES[action],
            "type_id": 99,
            "type": "kernel store",
        }
    event["unmapped"] = {"ngari": chain}
    try:
        event["raw_data"] = json.dumps(entry)
    except (TypeError, ValueError, RecursionError):
        metadata["is_truncated"] = True  # no line holds such a value
    whole = _size(event)
    if whole > EVENT_LIMIT:
        # untruncated_size is in kilobytes (OCSF 1.10.0 metadata).
        metadata.update(is_truncated=True, untruncated_size=-(-whole // 1024))
        event.pop("raw_data", None)
        if _size(event) > EVENT_LIMIT:
            del chain["details"]  # every string left is bounded: it fits
    return event
