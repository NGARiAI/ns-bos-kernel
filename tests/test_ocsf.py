"""The OCSF mapper (docs/AUDIT_EXPORT.md): every audit action maps to an
OCSF 1.10.0 class and activity, the page's table is the code's, real
entries of each family map with their required attributes and a raw_data
that rehashes to the entry, and a malformed entry is refused or bounded
without raising for an action the mapper does not know."""

import asyncio
import copy
import datetime
import hashlib
import json
import random
import re
import shutil
import string
import unicodedata
from pathlib import Path

import pytest
from test_docs import _kernel_rows, _written_entries
from test_model_audit import engine, site  # noqa: F401 - fixtures used below
from test_operator_roles import _cert, _store, _write

from core.kernel import VERSION
from core.kernel.data_plane import ocsf
from core.kernel.data_plane.ocsf import (
    ACTIVITIES,
    BASE,
    CLASSES,
    EVENT_LIMIT,
    MAPPINGS,
    METADATA_REQUIRED,
    REQUIRED,
    SEVERITIES,
    STATUSES,
    UNKNOWN,
    OcsfError,
    to_ocsf,
)

ROOT = Path(__file__).resolve().parent.parent
AUDIT_DOC = (ROOT / "docs" / "AUDIT_LOG.md").read_text()
PAGE = (ROOT / "docs" / "AUDIT_EXPORT.md").read_text()

# Words AUDIT_LOG.md puts in backticks that are not actions: fields, detail
# names, values, commands and providers. Every other word there is an action.
NOT_ACTIONS = frozenset({
    "agent", "counters", "damaged", "delegation", "ended", "filed", "typed", "extend", "extend_by", "extended", "paused", "rate", "released", "resumed", "trip",
    "errors", "fault", "idle_calls", "limit", "no_progress", "repeat", "repeat_calls", "steps", "task_seconds", "task_steps", "task_tokens", "task_tool_calls", "tokens", "tool_calls", "tool_errors", "value",
    "block", "chars", "check", "clean_sha256", "finding", "flagged", "held", "mode", "ms", "origin", "refused", "rule",
    "body_sha256", "nonce", "operator", "record_sha256", "renew_until", "renews", "reuse", "successor", "uid", "uids",
    "error", "exists", "files", "interval_entries", "interval_minutes", "why",
    "attempts", "exporter", "kind", "sent", "since", "suppressed", "tcp", "unix",
    "failed", "incomplete", "malformed", "ok", "pid", "started", "tick", "seconds",
    "access", "gateway", "group", "owner", "socket", "ids", "probes", "refused_ids",
    "arguments", "bytes_in", "bytes_out", "closed", "engine", "id", "key", "llama_cpp",
    "max_tokens", "model", "ollama", "oversized", "output_tokens", "outcome",
    "prompt_tokens", "status", "stream", "timeout", "tool", "tools_removed", "unreachable", "vllm",
    "counted", "superseded", "suspended", "failures", "expires_at", "actions",
    "aborted", "apply_after", "apply_before", "approvals", "base_version", "by", "card", "change", "change_sha256", "class",
    "confirm_seconds", "confirm_until", "console", "created_at", "dangerous", "derived", "fail", "from_version", "in_force",
    "late", "named", "pass", "pin", "reduces_exposure", "second", "signers", "start", "tests", "to_version", "user",
    "verified", "version_sha256", "via", "warn", "witnessed_by",
    "checked", "factory_pin", "grant_sha256", "locked", "pinning_sha256", "possession",
    "reserved", "charged", "epoch", "seq", "older", "foreign", "edited", "ahead", "at", "day",
    "attempt", "budget", "depth", "duplicate_key", "enum", "finite", "maximum", "minimum", "required", "schema", "undeclared",
    "act", "action", "actor", "admin", "agent_enforcement", "agent_id",
    "agent_type", "agents", "agents_sponsored", "air_gap", "already", "approved_by", "audit",
    "audit_append_only", "audit_checkpoints", "audit_entries", "audit_integrity",
    "audit_keys_lost", "audit_tail", "automatic", "bytes", "chattr", "comm",
    "completed", "count", "created", "data", "delegated_by", "destroyed",
    "details", "enforce", "entries", "expired", "false", "file",
    "fingerprint", "fips", "first", "format", "from", "hash", "hours", "kernel",
    "keys", "keystore", "last", "list", "local", "mac", "manifest",
    "manifest_sha256", "messages", "migrated", "missing", "monitor", "name",
    "newest", "node", "not_after", "null", "oldest", "passphrase",
    "pcrs", "person", "platform", "prev_hash", "previous", "priority",
    "publish", "purpose", "reason", "rebound", "record", "records", "register",
    "removed", "replaced", "replaces", "request", "resource", "restored",
    "retention_days", "retired", "rewritten", "role", "rotated", "run",
    "serial", "set_aside", "sha256", "signature", "signed_at", "size",
    "sponsor", "state", "subscribe", "subscribers", "suspension_sha256",
    "system", "tail", "target", "task", "tasks_for", "create_task", "tasks_per_day", "tcti", "timestamp", "to",
    "tools", "tpm2", "true", "type", "unknown", "unreadable", "unsponsored",
    "unsponsored_agents_allowed", "updated", "uptime_seconds",
    "violations_detected",
    "banner_sha256", "bind", "calls", "config_version", "console_pid", "console_uid",
    "counts", "exit", "factor", "first_hash", "idle", "job", "last_hash", "lifetime",
    "logout", "providers", "result", "revoked", "roles", "session", "source",
    "superseded_by", "supersedes",
    "tls_library", "tls_version", "version", "what", "chain",
})  # fmt: skip

# The classes and activities this module uses, as the 1.10.0 schema at
# schema.ocsf.io gives them (fetched 2026-11-25).
SCHEMA = {
    0: ("Base Event", 0), 1008: ("Event Log Activity", 1),
    3002: ("Authentication", 3), 3003: ("Authorize Session", 3),
    3004: ("Entity Management", 3), 3007: ("User Management", 3),
    6002: ("Application Lifecycle", 6), 6003: ("API Activity", 6),
    6005: ("Datastore Activity", 6),
}  # fmt: skip

# Typed in again from the schema pages, apart from the module, so that a
# wrong id in the module fails here: https://schema.ocsf.io/1.10.0/api/classes/
# base_event, event_log_actvity, authentication, authorize_session,
# entity_management, user_management, application_lifecycle, api_activity
# and datastore_activity, fetched 2026-11-25.
SCHEMA_ACTIVITIES = {
    0: {0, 99},
    1008: {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99},
    3002: {0, 1, 2, 3, 4, 5, 6, 7, 99},
    3003: {0, 1, 2, 3, 99},
    3004: {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 99},
    3007: {0, *range(1, 20), 99},
    6002: {0, 1, 2, 3, 4, 5, 6, 7, 8, 99},
    6003: {0, 1, 2, 3, 4, 5, 99},
    6005: {0, *range(1, 11), 99},
}
SCHEMA_CAPTIONS = {
    (1008, 3): "Export", (1008, 4): "Archive", (1008, 99): "Other", (3002, 1): "Logon",
    (3003, 1): "Assign Privileges", (3004, 1): "Create", (3004, 3): "Update",
    (3004, 6): "Enroll", (3004, 12): "Suspend", (3004, 13): "Resume",
    (3007, 1): "Create", (3007, 4): "Enable", (3007, 16): "Assign Roles",
    (3007, 17): "Remove Roles", (6002, 3): "Start", (6002, 4): "Stop",
    (6003, 1): "Create", (6003, 3): "Update", (6005, 1): "Read",
    (6005, 2): "Update", (6005, 5): "Write", (6005, 7): "Delete",
    (6005, 9): "Encrypt", (6005, 10): "Decrypt",
}  # fmt: skip
SCHEMA_CATEGORIES = {0: "Uncategorized", 1: "System Activity",
                     3: "Identity & Access Management", 6: "Application Activity"}  # fmt: skip
_BASE = {"time", "metadata", "category_uid", "class_uid", "type_uid",
         "activity_id", "severity_id"}  # fmt: skip
SCHEMA_REQUIRED = {0: _BASE, 1008: _BASE, 3002: _BASE | {"user"},
                   3003: _BASE | {"user"}, 3004: _BASE | {"entity"},
                   3007: _BASE | {"user"}, 6002: _BASE,
                   6003: _BASE | {"src_endpoint", "actor", "api"},
                   6005: _BASE | {"src_endpoint", "actor"}}  # fmt: skip
SCHEMA_AT_LEAST_ONE = {
    1008: {"file", "log_name", "log_provider", "log_type", "log_type_id"},
    3002: {"service", "dst_endpoint"},
    3003: {"privileges", "groups", "iam_roles"},
    6002: {"app", "application"},
    6005: {"database", "databucket", "table"},
}
# The objects' own at_least_one constraints (objects/<name>, same date).
OBJECT_AT_LEAST_ONE = {
    "user": {"account", "name", "uid"}, "entity": {"name", "uid"},
    "service": {"name", "uid"}, "application": {"name", "uid"},
    "databucket": {"name", "uid"}, "src_endpoint": {"hostname"},
}  # fmt: skip

# (class, activity, severity, status) of each action for an entry whose
# details decide nothing, written out by meaning.
EXPECTED = {
    "kernel_started": (6002, 3, 1, 1), "kernel_stopped": (6002, 4, 1, 1),
    "key_provider": (6002, 3, 1, 1), "command_entries_keyed": (1008, 99, 1, 1),
    "store_encrypted": (6005, 5, 1, 1), "retrieve_decrypted": (6005, 1, 1, 1),
    "delete": (6005, 7, 1, 1), "state_encrypted": (6005, 9, 1, 1),
    "state_decrypted": (6005, 10, 1, 1), "twin_updated": (6005, 2, 1, 1),
    "retention_expired": (6005, 7, 1, 1),
    "operator_auth": (3002, 1, 1, 0),
    "operator_pinned": (3007, 1, 1, 1), "operator_reactivated": (3007, 4, 1, 1),
    "operator_card_checked": (3007, 99, 1, 1), "operator_pin_refused": (3007, 1, 2, 2),
    "roles_changed": (3007, 99, 1, 1),
    "agent_registered": (3004, 6, 1, 1), "agent_state_changed": (3004, 3, 1, 1),
    "agent_sponsored": (3004, 1, 1, 1), "agent_sponsor_refused": (3004, 1, 2, 2),
    "agent_suspended": (3004, 12, 1, 1), "agent_suspend_refused": (3004, 12, 2, 2),
    "agent_resumed": (3004, 13, 1, 1), "agent_resume_refused": (3004, 13, 2, 2),
    "agent_request_approved": (3003, 1, 1, 1),
    "agent_request_denied": (3003, 1, 2, 2),
    "agent_denied": (6003, 99, 2, 2), "agent_would_deny": (6003, 99, 3, 1),
    "agent_grant_used": (6003, 99, 1, 1), "tool_permitted": (6003, 99, 1, 1),
    "api_call": (6003, 99, 1, 1), "api_refused": (6003, 99, 2, 2),
    "task_created": (6003, 1, 1, 1), "task_state_changed": (6003, 3, 1, 1),
    "event_published": (6003, 1, 1, 1),
    "audit_checkpoint": (1008, 99, 1, 1), "audit_checkpoint_failed": (1008, 99, 4, 2),
    "audit_checkpoint_skipped": (1008, 99, 3, 2),
    "audit_anchor_signed": (1008, 99, 1, 1), "audit_anchor_refused": (1008, 99, 2, 2),
    "audit_tail_set_aside": (1008, 4, 3, 1), "legacy_history": (1008, 99, 1, 1),
    "audit_appends_failed": (1008, 99, 4, 2), "tick_skipped": (1008, 99, 3, 2),
    "gateway_audit_failed": (1008, 99, 4, 2),
    "key_migrated": (0, 99, 1, 1), "keystore_change": (0, 99, 1, 1),
    "key_rotation_failed": (0, 99, 4, 2), "recovery_exported": (0, 99, 1, 1),
    "key_restored": (0, 99, 1, 1), "keystore_accepted": (0, 99, 1, 1),
    "records_rewritten": (0, 99, 1, 1), "state_rewritten": (0, 99, 1, 1),
    "esignature": (0, 99, 1, 1), "esignature_refused": (0, 99, 2, 2),
    "agent_approval_refused": (0, 99, 2, 2), "model_refused": (0, 99, 2, 2),
    "model_key_missing": (0, 99, 4, 2), "output_check_refused": (0, 99, 2, 2),
    "gateway_key_minted": (0, 99, 1, 1), "gateway_key_renewed": (0, 99, 1, 1),
    "gateway_key_revoked": (0, 99, 1, 1), "gateway_key_mint_refused": (0, 99, 2, 2),
    "gateway_refused": (0, 99, 2, 2),
    "gateway_started": (6002, 3, 1, 1), "gateway_stopped": (6002, 4, 1, 1),
    "gateway_models_listed": (6003, 99, 1, 1),
    "gateway_request": (6003, 99, 1, 1), "gateway_call": (6003, 99, 1, 1),
    "gateway_tool_removed": (0, 99, 3, 2),
    "gateway_meter_rebuilt": (0, 99, 3, 1),
    "intake_received": (0, 99, 1, 1), "intake_finding": (0, 99, 1, 1),
    "intake_held": (0, 99, 3, 2), "intake_refused": (0, 99, 2, 2),
    "intake_rebuilt": (0, 99, 1, 1), "runaway_tripped": (0, 99, 3, 2),
    "runaway_released": (0, 99, 1, 1), "runaway_release_refused": (0, 99, 2, 2),
    "held_task_ended": (0, 99, 1, 1), "held_task_end_refused": (0, 99, 2, 2),
    "audit_targets_changed": (1008, 99, 1, 1), "audit_checkpoints_set_aside": (1008, 99, 3, 1), "audit_export_started": (1008, 3, 1, 1),
    "audit_export_failed": (1008, 3, 4, 2), "audit_export_resumed": (1008, 3, 1, 1),
    "audit_export_stopped": (1008, 3, 1, 1),
    "node_id_created": (0, 99, 1, 1), "change_filed": (0, 99, 1, 1),
    "change_signed": (0, 99, 1, 1), "change_sign_refused": (0, 99, 2, 2),
    "change_applied": (0, 99, 1, 1), "change_apply_refused": (0, 99, 2, 2),
    "change_confirm_signed": (0, 99, 1, 1), "change_confirm_code_issued": (0, 99, 1, 1),
    "change_confirmed": (0, 99, 1, 1), "change_confirm_refused": (0, 99, 2, 2),
    "change_reverted": (0, 99, 3, 1), "change_revert_refused": (0, 99, 2, 2),
    "change_superseded": (0, 99, 1, 1), "change_cancelled": (0, 99, 1, 1),
    "change_expired": (0, 99, 1, 1), "change_withdraw_signed": (0, 99, 1, 1),
    "change_withdrawn": (0, 99, 1, 1), "change_abort_requested": (0, 99, 1, 1),
    "console_emergency_disabled": (0, 99, 3, 1),
    "console_first_grant_acknowledged": (0, 99, 1, 1), "console_held": (0, 99, 3, 2),
    "console_current_set_aside": (0, 99, 3, 2),
    "console_crl_imported": (0, 99, 1, 1), "console_crl_refused": (0, 99, 2, 2),
    "console_clock_acknowledged": (0, 99, 3, 1),
    "console_started": (0, 99, 1, 1), "console_stopped": (0, 99, 1, 1),
    "console_refused": (0, 99, 2, 2), "console_session_opened": (0, 99, 1, 1),
    "console_session_refused": (0, 99, 2, 2), "console_session_closed": (0, 99, 1, 1),
    "console_reads": (0, 99, 1, 1), "console_export": (0, 99, 1, 1),
    "console_audit_verified": (0, 99, 1, 1),
    "console_test_login_enabled": (0, 99, 3, 1),
    "console_test_login_disabled": (0, 99, 3, 1),
    "console_test_login_active": (0, 99, 3, 1),
    "console_test_login": (0, 99, 1, 1),
}  # fmt: skip

EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
CHAIN = {
    "prev_hash",
    "unchained",
    "hash",
    "mac",
    "key",
    "resource",
    "details",
    "hostname",
}
_ESCAPED = {"Cc", "Cf", "Cs", "Co", "Zl", "Zp", "Zs"}
_INVISIBLE = {"\u115f", "\u1160", "\u3164", "\uffa0"}


def _satisfies(event):
    """Whether an event holds what its class requires, what its class's and
    its objects' at_least_one constraints ask for, and names that match the
    schema's."""
    uid = event["class_uid"]
    assert SCHEMA_REQUIRED[uid] <= set(event), uid
    if uid in SCHEMA_AT_LEAST_ONE:
        assert SCHEMA_AT_LEAST_ONE[uid] & set(event), uid
    for name, wanted in OBJECT_AT_LEAST_ONE.items():
        if name in event:
            assert wanted & set(event[name]), name
    if "databucket" in event:
        assert "type_id" in event["databucket"]
    if "api" in event:
        assert isinstance(event["api"]["operation"], str)
    for item in event.get("resources", []):
        assert {"name", "uid"} & set(item)
    assert event["metadata"]["product"]["name"] and event["metadata"]["version"]
    assert event["activity_id"] in SCHEMA_ACTIVITIES[uid]
    assert event["category_uid"] == uid // 1000
    assert event["category_name"] == SCHEMA_CATEGORIES[uid // 1000]
    assert event["type_uid"] == uid * 100 + event["activity_id"]
    if event["activity_id"] == 99:
        assert event["activity_name"] == event["metadata"]["event_code"]
    elif (uid, event["activity_id"]) in SCHEMA_CAPTIONS:
        assert event["activity_name"] == SCHEMA_CAPTIONS[uid, event["activity_id"]]


def _entry(action="delete", **fields):
    entry = {
        "timestamp": "2026-11-25T14:48:54.344690+00:00",
        "action": action,
        "actor": "system",
        "resource": "record",
        "details": {},
        "hash": "a" * 64,
        "prev_hash": "0" * 64,
    }
    entry.update(fields)
    return entry


def _strings(value, path=()):
    """(path, string) for every string in a JSON value, keys included."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield path + ("<key>",), k
            yield from _strings(v, path + (k,))
    elif isinstance(value, list):
        for n, v in enumerate(value):
            yield from _strings(v, path + (n,))


def _json_bytes(text: str) -> int:
    return len(json.dumps(text))


def _assert_clean(event):
    for path, text in _strings(event):
        if path == ("raw_data",):
            assert text.isascii()
            assert not any(unicodedata.category(c) == "Cc" for c in text)
            continue
        shown = {unicodedata.category(c) for c in text if c != " "}
        assert not shown & _ESCAPED and not set(text) & _INVISIBLE, path
        limit = ocsf.MESSAGE_LIMIT if path == ("message",) else ocsf.FIELD_LIMIT
        assert _json_bytes(text) <= limit, path
    assert len(json.dumps(event, separators=(",", ":"))) <= EVENT_LIMIT


def _rehash(raw: str) -> str:
    body = json.loads(raw)
    body.pop("hash")
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


# -- the table against AUDIT_LOG.md and the page -------------------------------------


def _documented_actions():
    return set(re.findall(r"`([a-z][a-z0-9_]*)`", AUDIT_DOC)) - NOT_ACTIONS


def test_every_action_audit_log_md_names_has_a_mapping():
    documented = _documented_actions()
    assert len(documented) >= 50
    assert documented - set(MAPPINGS) == set()
    assert set(MAPPINGS) - documented == set()


def test_the_words_that_are_not_actions_hide_no_action():
    tokens = set(re.findall(r"`([a-z][a-z0-9_]*)`", AUDIT_DOC))
    assert NOT_ACTIONS <= tokens  # each is still in the page
    written = set(_written_entries()) | set(_kernel_rows())
    written |= {"model_refused", "model_key_missing", "output_check_refused"}
    assert NOT_ACTIONS & written == set()
    assert written - set(MAPPINGS) == set()


def _cell(names, ids):
    return ", ".join(f"{names[i]} {i}" for i in ids)


def _code_rows():
    return {
        action: (
            f"{CLASSES[m.class_uid]} {m.class_uid}",
            _cell(ACTIVITIES[m.class_uid], m.activities),
            _cell(SEVERITIES, m.severities),
            _cell(STATUSES, m.statuses),
        )
        for action, m in MAPPINGS.items()
    }


def _page_rows():
    part = PAGE.split("## The mapping", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(
        r"^\| `([a-z_]+)` \| ([^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$",
        part,
        re.MULTILINE,
    )
    page = {}
    for action, *cells in rows:
        assert action not in page, action
        page[action] = tuple(c.strip() for c in cells)
    return page


def test_the_page_table_is_the_code_table():
    assert _page_rows() == _code_rows()


def test_the_page_names_every_action_sent_as_base_event_and_the_unknown_message():
    part = " ".join(
        PAGE.split("## Actions with no class", 1)[1].split("\n## ")[0].split()
    )
    named = set(re.findall(r"`([a-z_]+)`", part.split(" go as Base Event")[0]))
    assert named == {a for a, m in MAPPINGS.items() if m.class_uid == BASE}
    assert f"the message `{UNKNOWN.message}`" in part


def test_every_class_and_activity_is_one_the_schema_has():
    assert {uid: CLASSES[uid] for uid in SCHEMA} == {
        u: n for u, (n, _) in SCHEMA.items()
    }
    assert set(CLASSES) == set(SCHEMA) == set(ACTIVITIES) == set(REQUIRED)
    for m in (*MAPPINGS.values(), UNKNOWN):
        assert m.class_uid in CLASSES
        assert set(m.activities) <= set(ACTIVITIES[m.class_uid])
        assert set(m.severities) <= set(SEVERITIES)
        assert set(m.statuses) <= set(STATUSES)
    # Account Change 3001 and User Access Management 3005 are deprecated.
    assert not {3001, 3005} & set(CLASSES)


def test_every_action_fits_a_syslog_msgid():
    for action in MAPPINGS:
        assert len(action.encode()) <= 32 and action.isascii() and action.isprintable()


def test_the_product_version_is_the_kernels():
    from core.kernel import VERSION

    assert ocsf.PRODUCT_VERSION == VERSION


def test_the_page_names_the_exporter_and_the_receivers_check_as_the_mapper_callers():
    text = " ".join(PAGE.split())
    assert "The local exporter (`SIEM_EXPORT.md`) and the receiver's check" in text
    kernel = ROOT / "core" / "kernel"
    callers = [
        p.name for p in kernel.rglob("*.py")
        if p.name != "ocsf.py" and re.search(r"\bocsf\b", p.read_text())
    ]  # fmt: skip
    assert sorted(callers) == ["export.py", "export_check.py"]


# -- real entries, one family at a time ------------------------------------------------


def _log_lines(log: Path):
    return [line for line in log.read_bytes().split(b"\n") if line.strip()]


def _check_family(log: Path, expected: set):
    seen = set()
    for number, line in enumerate(_log_lines(log), 1):
        entry = json.loads(line)
        kept = copy.deepcopy(entry)
        event = to_ocsf(entry, sequence=number, hostname="node-1")
        assert entry == kept
        m = MAPPINGS[entry["action"]]
        seen.add(entry["action"])
        assert event["class_uid"] == m.class_uid == EXPECTED[entry["action"]][0]
        assert event["category_uid"] == SCHEMA[m.class_uid][1]
        assert event["class_name"] == SCHEMA[m.class_uid][0]
        _satisfies(event)
        assert event["activity_id"] in m.activities
        assert event["type_uid"] == m.class_uid * 100 + event["activity_id"]
        assert event["severity_id"] in m.severities
        assert event["status_id"] in m.statuses
        for name in REQUIRED[m.class_uid]:
            assert name in event, (entry["action"], name)
        for name in METADATA_REQUIRED:
            assert event["metadata"][name]
        assert event["metadata"]["version"] == "1.10.0"
        assert event["metadata"]["product"] == {
            "name": "ns-bos-kernel",
            "version": VERSION,
        }
        assert event["metadata"]["log_name"] == "sovereign_audit"
        when = datetime.datetime.fromisoformat(entry["timestamp"])
        assert event["time"] == (when - EPOCH) // datetime.timedelta(milliseconds=1)
        assert event["metadata"]["uid"] == entry["hash"]
        assert event["metadata"]["sequence"] == number
        assert event["metadata"]["original_time"] == entry["timestamp"]
        assert event["metadata"]["event_code"] == entry["action"]
        assert event["actor"] == {"user": {"uid": entry["actor"]}}
        if m.class_uid in (0, 6002):
            assert "src_endpoint" not in event
            assert event["unmapped"]["ngari"].pop("hostname") == "node-1"
        else:
            assert event["src_endpoint"] == {"hostname": "node-1"}
        assert event["raw_data"].encode() == line
        assert _rehash(event["raw_data"]) == entry["hash"]
        chain = event["unmapped"]["ngari"]
        assert chain == {k: entry[k] for k in CHAIN if k in entry} | (
            {} if "prev_hash" in entry else {"unchained": True}
        )
        assert "is_truncated" not in event["metadata"]
        _assert_clean(event)
    assert expected <= seen, expected - seen
    return seen


def test_key_and_anchor_entries_map(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    from core.kernel.data_plane import SovereignDataPlane, keys_cli, recovery

    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("record", {"n": 1})
    plane.retrieve_decrypted("record")
    plane.delete("record")
    assert plane.checkpoint()
    bundle = tmp_path / "bundle.json"
    keys_cli.migrate_keystore(store, env, bundle, b"a passphrase")
    secret = tmp_path / "pass"
    secret.write_bytes(b"a passphrase")
    secret.chmod(0o600)
    restore = ["restore", "--bundle", str(bundle), "--passphrase-file", str(secret)]
    (store / "keys" / "kek.sealed").unlink()  # the seal lost: restore makes it again
    assert keys_cli.cli(restore, env) == 0
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("record", {"n": 2})
    del plane
    assert keys_cli.cli(["rotate", "--rewrite"], env) == 0
    log = store / "audit" / "sovereign_audit.log"
    with log.open("ab") as f:
        f.write(b'{"cut sh')  # a write a crash cut short
    SovereignDataPlane(str(store))
    seen = _check_family(log, {"key_provider", "store_encrypted", "retrieve_decrypted",
                               "delete", "audit_checkpoint", "recovery_exported",
                               "keystore_change", "audit_tail_set_aside",
                               "key_restored", "records_rewritten"})  # fmt: skip
    events = {json.loads(x)["action"]: to_ocsf(json.loads(x)) for x in _log_lines(log)}
    assert events["store_encrypted"]["message"] == "system stored record (100 bytes)"
    assert events["store_encrypted"]["databucket"] == {
        "name": "records", "type_id": 99, "type": "kernel store"}  # fmt: skip
    assert events["audit_checkpoint"]["activity_id"] == 99
    assert events["audit_checkpoint"]["activity_name"] == "audit_checkpoint"
    assert events["audit_checkpoint"]["log_name"] == "sovereign_audit"
    assert events["key_provider"]["application"] == {"name": "ns-bos-kernel"}
    assert events["key_restored"]["message"] == (
        "local restored the key from a recovery bundle")  # fmt: skip
    assert events["records_rewritten"]["severity_id"] == 1
    assert events["audit_tail_set_aside"]["severity_id"] == 3
    assert events["keystore_change"]["type_uid"] == 99
    assert "key" in events["key_provider"]["unmapped"]["ngari"]
    assert seen


def test_operator_entries_map(tmp_path):
    from core.kernel.data_plane import keys_cli

    store = _store(tmp_path)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    cert = _write(tmp_path, _cert())
    assert (
        keys_cli.cli(
            ["pin-operator", "--without-card", "--cert", str(cert), "--user", "jdoe"],
            env,
        )
        == 0
    )
    assert keys_cli.cli(["reactivate", "--user", "jdoe"], env) == 0
    assert keys_cli.cli(["set-roles", "--user", "jdoe", "--roles", "admin"], env) == 0
    log = store / "audit" / "sovereign_audit.log"
    _check_family(log, {"operator_pinned", "roles_changed", "operator_reactivated"})
    events = [to_ocsf(json.loads(x)) for x in _log_lines(log)]
    assert [e["user"] for e in events] == [{"uid": "jdoe"}] * 3
    assert [e["activity_id"] for e in events] == [1, 4, 16]
    assert events[2]["message"] == "local changed the roles of jdoe"


def _kernel_run(tmp_path, monkeypatch):
    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("NGARI_RETENTION_DAYS", "never")
    kernel = NSBOSKernel()
    agent_id = kernel.register_agent("CEO", "strategic", "a description")
    kernel.agent_runtime.scheduler.register_handler("ok", lambda p: 1)
    kernel.create_task(agent_id, "ok", {}, by=agent_id)
    kernel.publish_event("topic", {"m": 1}, by=agent_id)
    kernel.permit_tool("search", by=agent_id)
    with kernel._as(agent_id):
        kernel._deny("publish", "topic", "not listed")
        kernel.monitor = True
        assert kernel._monitored("publish", "topic", "not listed")
        kernel.monitor = False
        kernel._audit("agent_grant_used", "publish",
                      {"target": "t", "request": "0", "approved_by": "jdoe"})  # fmt: skip
    kernel.start()
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    kernel.stop()
    return kernel


def test_agent_and_task_entries_map(tmp_path, monkeypatch):
    kernel = _kernel_run(tmp_path, monkeypatch)
    log = kernel.data_plane.audit_log
    _check_family(log, {"kernel_started", "kernel_stopped", "agent_registered",
                        "agent_state_changed", "agent_denied", "agent_would_deny",
                        "agent_grant_used", "tool_permitted", "task_created",
                        "task_state_changed", "event_published", "node_id_created"})  # fmt: skip
    events = {}
    for line in _log_lines(log):
        entry = json.loads(line)
        events.setdefault(entry["action"], (entry, to_ocsf(entry)))
    entry, denied = events["agent_denied"]
    assert (denied["status_id"], denied["severity_id"]) == (2, 2)
    assert denied["api"] == {"operation": "publish"}
    assert denied["resources"] == [{"name": "topic"}]
    assert (denied["action_id"], denied["disposition_id"]) == (2, 2)
    assert denied["message"] == "agent:CEO denied publish topic: not listed"
    _, would = events["agent_would_deny"]
    assert (would["status_id"], would["severity_id"]) == (1, 3)
    assert (would["action_id"], would["disposition_id"]) == (1, 1)
    _, tool = events["tool_permitted"]
    assert tool["api"] == {"operation": "tools"}
    assert (tool["action_id"], tool["disposition_id"]) == (1, 1)
    assert tool["resources"] == [{"name": "search"}]
    _, published = events["event_published"]
    assert published["api"] == {"operation": "publish"}
    assert "action_id" not in published
    entry, registered = events["agent_registered"]
    assert registered["entity"] == {
        "uid": entry["resource"],
        "type_id": 99,
        "type": "agent",
    }
    entry, task = events["task_created"]
    assert task["message"] == f"agent:CEO created task {entry['resource']} (ok)"
    assert events["kernel_started"][1]["activity_id"] == 3
    assert events["kernel_stopped"][1]["activity_id"] == 4


def test_model_entries_map(site, engine):  # noqa: F811 - the imported fixtures
    from core.kernel import NSBOSKernel
    from core.kernel.inference import model_manifest as mm

    data, models, _ = site
    kernel = NSBOSKernel(data_dir=str(data))
    manager = kernel.inference_manager()
    with pytest.raises(Exception, match="not in the signed manifest"):
        manager.generate("other:1b", "hi")
    assert manager.generate("qwen3:32b", "hi") == "answer"
    (models / mm.KEY_FILE).unlink()
    with pytest.raises(Exception):  # noqa: B017 - ModelRefused, from either copy
        manager.generate("qwen3:32b", "hi")
    log = kernel.data_plane.audit_log
    _check_family(log, {"model_refused", "model_key_missing"})
    events = {}
    for line in _log_lines(log):
        events.setdefault(json.loads(line)["action"], to_ocsf(json.loads(line)))
    assert events["model_refused"]["message"] == "model other:1b refused: not listed"
    assert (events["model_key_missing"]["severity_id"],
            events["model_key_missing"]["status_id"]) == (4, 2)  # fmt: skip


# -- outcomes the details decide ---------------------------------------------------------


@pytest.mark.parametrize(
    "old, new, activity",
    [([], ["admin"], 16), (["admin", "author"], ["admin"], 17),
     (["admin"], ["author"], 99), (["admin"], ["admin"], 99),
     ("admin", ["admin"], 99), (["admin"], None, 99), ([1], ["1", "2"], 16),
     (["a"], ["a", 1], 99)],
)  # fmt: skip
def test_a_role_change_is_assign_remove_or_other(old, new, activity):
    details = {"from": old, "to": new}
    event = to_ocsf(_entry("roles_changed", resource="jdoe", details=details))
    assert event["activity_id"] == activity
    assert event["type_uid"] == 300700 + activity


@pytest.mark.parametrize(
    "ok, severity, status",
    [(True, 1, 1), (False, 3, 2), (None, 1, 0), ("yes", 1, 0), (1, 1, 0)],
)
def test_an_operator_check_succeeds_or_fails_by_its_ok(ok, severity, status):
    details = {} if ok is None else {"ok": ok}
    event = to_ocsf(_entry("operator_auth", actor="jdoe", details=details))
    assert (event["class_uid"], event["activity_id"]) == (3002, 1)
    assert (event["severity_id"], event["status_id"]) == (severity, status)
    assert event["user"] == {"uid": "jdoe"}


def test_each_class_gets_the_object_it_requires():
    approved = to_ocsf(_entry("agent_request_approved", resource="CEO",
                              details={"request": "r1"}))  # fmt: skip
    assert approved["user"] == {"name": "CEO", "type_id": 99, "type": "agent"}
    assert approved["message"] == "system approved request r1 of agent CEO"
    sponsored = to_ocsf(_entry("agent_sponsored", resource="CEO"))
    assert sponsored["entity"] == {"name": "CEO", "type_id": 99, "type": "agent"}
    changed = to_ocsf(_entry("agent_state_changed", resource="id-1"))
    assert changed["entity"]["uid"] == "id-1"
    assert to_ocsf(_entry("operator_pinned", resource="jdoe"))["user"] == {
        "uid": "jdoe"
    }
    for action, m in MAPPINGS.items():
        event = to_ocsf(_entry(action))
        assert set(REQUIRED[m.class_uid]) <= set(event), action
        assert ({"user", "entity", "api"} & set(event)) == (
            {"user", "entity", "api"} & set(REQUIRED[m.class_uid])
        ), action


# -- malformed entries -------------------------------------------------------------------


@pytest.mark.parametrize("name", ["timestamp", "action", "actor", "resource",
                                  "details", "hash"])  # fmt: skip
def test_an_entry_missing_a_field_is_refused(name):
    entry = _entry()
    del entry[name]
    with pytest.raises(OcsfError) as refused:
        to_ocsf(entry)
    assert str(refused.value) == "not an audit entry"


@pytest.mark.parametrize(
    "fields",
    [{"actor": 7}, {"resource": None}, {"details": []}, {"details": "x"},
     {"hash": None}, {"prev_hash": 0}, {"action": None}, {"timestamp": 1},
     {"mac": 1}, {"key": None}, {"payload": "x"}, {"secret": "x"}, {"hash2": "x"}],
)  # fmt: skip
def test_an_entry_with_a_wrong_or_extra_field_is_refused(fields):
    with pytest.raises(OcsfError) as refused:
        to_ocsf(_entry(**fields))
    assert str(refused.value) == "not an audit entry"


@pytest.mark.parametrize("value", [None, [], "entry", 1, b"{}"])
def test_what_is_not_an_object_is_refused(value):
    with pytest.raises(OcsfError) as refused:
        to_ocsf(value)
    assert str(refused.value) == "not an audit entry"


def test_an_entry_with_a_mac_and_key_is_accepted():
    event = to_ocsf(_entry(mac="b" * 64, key="k1"))
    assert event["unmapped"]["ngari"]["mac"] == "b" * 64
    assert event["unmapped"]["ngari"]["key"] == "k1"


@pytest.mark.parametrize(
    "timestamp",
    ["", "2026-11-25", "2026-11-25T14:48:54", "2026-11-25T14:48:54+01:00",
     "2026-11-25 14:48:54+00:00", "2026-13-01T00:00:00+00:00",
     "2026-02-30T00:00:00+00:00", "2026-11-25T24:00:00+00:00",
     "2026-11-25T14:48:54.1234567+00:00", "2026-11-25T14:48:54.0000001+00:00",
     "2026-11-25T14:48:54.+00:00",
     "2026-11-25T14:48:54+00:00\n", " 2026-11-25T14:48:54+00:00",
     "２０２６-11-25T14:48:54+00:00", "0000-01-01T00:00:00+00:00",
     "2026-11-25T14:48:54+00:00x"],
)  # fmt: skip
def test_a_malformed_timestamp_is_refused_with_a_fixed_error(timestamp):
    with pytest.raises(OcsfError) as refused:
        to_ocsf(_entry(timestamp=timestamp))
    assert str(refused.value) == "malformed timestamp"


@pytest.mark.parametrize(
    "timestamp, ms",
    [("1970-01-01T00:00:00+00:00", 0), ("1970-01-01T00:00:01.5+00:00", 1500),
     ("1970-01-01T00:00:01.000999Z", 1000), ("1970-01-02T00:00:00.001+00:00", 86400001),
     ("2026-11-25T14:48:54.344690+00:00", 1795618134344),
     ("1969-12-31T23:59:59.999+00:00", -1)],
)  # fmt: skip
def test_the_time_is_milliseconds_since_the_epoch(timestamp, ms):
    event = to_ocsf(_entry(timestamp=timestamp))
    assert event["time"] == ms
    assert event["metadata"]["original_time"] == timestamp


@pytest.mark.parametrize("sequence", [0, -1, True, False, "1", 1.0])
def test_a_malformed_sequence_is_refused(sequence):
    with pytest.raises(OcsfError) as refused:
        to_ocsf(_entry(), sequence=sequence)
    assert str(refused.value) == "malformed sequence"


def test_the_sequence_is_carried_only_when_given():
    assert "sequence" not in to_ocsf(_entry())["metadata"]
    assert to_ocsf(_entry(), sequence=1)["metadata"]["sequence"] == 1


@pytest.mark.parametrize(
    "hostname",
    ["", None, 5, "node 1", "node\n1", "node\x1b[2J", "-node", "node-", "a..b",
     "x" * 64, ".".join(["x" * 63] * 4), "node" + chr(0xE9), "node_1", "_node", "node\n",
     ".".join(["x" * 63] * 3 + ["x" * 62]),
     "node.."],
)  # fmt: skip
def test_a_malformed_hostname_is_refused(hostname):
    with pytest.raises(OcsfError) as refused:
        to_ocsf(_entry(), hostname=hostname)
    assert str(refused.value) == "malformed hostname"


def test_the_default_hostname_is_localhost():
    assert to_ocsf(_entry())["src_endpoint"] == {"hostname": "localhost"}


@pytest.mark.parametrize(
    "hostname",
    ["localhost", "node-1", "Node1.example.com", "mx.example.com.", "x" * 63, "1",
     ".".join(["x" * 63] * 3 + ["x" * 61])],
)  # fmt: skip
def test_a_host_name_as_rfc_1123_writes_it_is_carried(hostname):
    assert to_ocsf(_entry(), hostname=hostname)["src_endpoint"] == {
        "hostname": hostname
    }
    base = to_ocsf(_entry("esignature"), hostname=hostname)
    assert base["unmapped"]["ngari"]["hostname"] == hostname


# Every attribute each class defines, copied from
# https://schema.ocsf.io/1.10.0/api/classes/<name>, fetched 2026-11-25.
_COMMON = {
    "confidence", "timezone_offset", "enrichments", "authorizations",
    "start_time_dt", "confidence_score", "disposition_id", "time",
    "status_detail", "attacks", "action_id", "firewall_rule", "metadata",
    "confidence_id", "start_time", "class_name", "duration", "action",
    "risk_details", "category_name", "type_name", "activity_name", "status_code",
    "device", "status_id", "risk_level", "type_uid", "severity", "end_time_dt",
    "activity_id", "raw_data", "disposition", "is_alert", "raw_data_size",
    "policy", "actor", "message", "end_time", "unmapped", "cloud",
    "additional_firewall_rules", "category_uid", "time_dt", "count",
    "raw_data_hash", "api", "osint", "observables", "malware_scan_info",
    "severity_id", "risk_level_id", "risk_score", "class_uid", "malware",
    "status", "attestation_list",
}  # base_event's own list  # fmt: skip
_AI = {"message_context", "ai_status", "delegation", "ai_model", "ai_agent",
       "ai_capability"}  # fmt: skip
CLASS_ATTRIBUTES = {
    0: _COMMON,
    6002: _COMMON | _AI | {"app", "application"},
    1008: _COMMON | _AI | {"src_endpoint", "dst_endpoint", "log_type_id",
                           "log_type", "log_name", "log_provider", "file"},
    3002: _COMMON | _AI | {"is_new_logon", "account_switch_type", "auth_protocol",
                           "auth_factors", "http_response", "user", "certificate",
                           "authentication_token", "is_cleartext", "logon_type_id",
                           "service", "physical_site", "src_endpoint", "logon_process",
                           "dst_endpoint", "auth_protocol_id", "logon_type",
                           "http_request", "is_remote", "is_mfa", "session",
                           "account_switch_type_id"},
    3003: _COMMON | _AI | {"privileges", "http_response", "user", "group",
                           "iam_roles", "physical_site", "src_endpoint",
                           "dst_endpoint", "http_request", "session", "groups"},
    3004: _COMMON | _AI | {"access_list", "comment", "http_response", "entity",
                           "physical_site", "src_endpoint", "access_mask",
                           "http_request", "entity_result", "updated_entity"},
    3007: _COMMON | _AI | {"privileges", "auth_factors", "http_response", "user",
                           "resources", "iam_roles", "updated_user", "physical_site",
                           "policies", "src_endpoint", "http_request"},
    6003: _COMMON | _AI | {"http_response", "resources", "src_endpoint", "trace",
                           "dst_endpoint", "http_request"},
    6005: _COMMON | _AI | {"query_info", "http_response", "type", "database",
                           "src_endpoint", "dst_endpoint", "type_id", "table",
                           "http_request", "databucket"},
}  # fmt: skip


@pytest.mark.parametrize("action", [*MAPPINGS, "unknown_action"])
def test_every_attribute_of_an_event_is_one_its_class_defines(action):
    for details in ({}, {"list": "publish", "target": "t"}):
        event = to_ocsf(_entry(action, details=details), hostname="node-1")
        defined = CLASS_ATTRIBUTES[event["class_uid"]]
        assert set(event) - defined == set(), (action, set(event) - defined)
        assert ("src_endpoint" in event) == ("src_endpoint" in defined)


@pytest.mark.parametrize("action", ["", "new_action", "x" * 100_000, "\x1b[31mred\n",
                                    "kernel_started ", "KERNEL_STARTED"])  # fmt: skip
def test_an_unknown_action_is_a_base_event_with_a_fixed_message(action):
    event = to_ocsf(_entry(action, resource="r\nr", details={"reason": "x"}))
    assert (event["class_uid"], event["category_uid"], event["activity_id"],
            event["type_uid"], event["severity_id"], event["status_id"]) == (
        0, 0, 0, 0, 0, 0)  # fmt: skip
    assert event["message"] == UNKNOWN.message
    assert event["metadata"]["event_code"] == ocsf._escape(action, ocsf.FIELD_LIMIT)
    assert {"user", "entity", "api"} & set(event) == set()
    _assert_clean(event)


def test_control_characters_are_escaped_everywhere():
    nasty = "a\nb\r\x1b[2J\x00\x7f\x85\u202e\u2028\u2029\ud800\U000e0041\\c"
    entry = _entry("agent_denied", actor=nasty, resource=nasty, hash=nasty,
                   prev_hash=nasty, mac=nasty, key=nasty, timestamp="1970-01-01T00:00:00Z",
                   details={nasty: nasty, "reason": nasty, "target": [nasty]})  # fmt: skip
    event = to_ocsf(entry, hostname="node-1")
    _assert_clean(event)
    shown = (r"a\u000ab\u000d\u001b[2J\u0000\u007f\u0085\u202e\u2028\u2029"
             r"\ud800\U000e0041\\c")  # fmt: skip
    assert event["actor"]["user"]["uid"] == shown
    assert event["message"] == f"{shown} denied {shown} {ocsf._part([nasty])}: {shown}"
    with pytest.raises(OcsfError, match="^malformed hostname$"):
        to_ocsf(entry, hostname=nasty)
    assert event["unmapped"]["ngari"]["details"][shown] == shown
    assert "\n" not in json.dumps(event) and "\x1b" not in json.dumps(event)


def test_printable_text_passes_unchanged():
    name = "Zoë Ångström, 東京 (R&D) <ops> 'q' \"dq\" {braces} %s"
    event = to_ocsf(_entry("operator_pinned", actor=name, resource=name))
    assert event["user"]["uid"] == name
    assert event["message"] == f"{name} pinned operator {name}"


def test_each_string_is_bounded():
    big = "é" * 5000
    event = to_ocsf(_entry("delete", actor="a" * 5000, resource=big,
                           details={"k" * 5000: "v" * 5000}))  # fmt: skip
    _assert_clean(event)
    assert event["actor"]["user"]["uid"] == "a" * (ocsf.FIELD_LIMIT - 2)
    # Each field in the message takes at most PART_LIMIT bytes of JSON.
    assert event["message"] == f"{'a' * 126} deleted {'é' * 21}"
    assert _json_bytes(event["message"]) <= ocsf.MESSAGE_LIMIT


def test_the_message_is_bounded_as_a_whole(monkeypatch):
    monkeypatch.setitem(MAPPINGS, "delete", MAPPINGS["delete"]._replace(
        message="{actor}" * 20))  # fmt: skip
    event = to_ocsf(_entry("delete", actor="a" * 500))
    assert event["message"] == "a" * (ocsf.MESSAGE_LIMIT - 2)


def test_an_event_over_the_limit_drops_raw_data_first():
    entry = _entry("delete", details={"n": "x" * 4500, "m": "y" * 4500})
    event = to_ocsf(entry)
    assert "raw_data" not in event
    assert set(event["unmapped"]["ngari"]["details"]) == {"n", "m"}
    assert event["metadata"]["is_truncated"] is True
    assert event["metadata"]["untruncated_size"] in (10, 11)  # kilobytes
    assert event["metadata"]["uid"] == entry["hash"]
    _assert_clean(event)


def test_an_event_of_exactly_the_limit_keeps_raw_data():
    sizes = {}
    for size in range(6000, 8000):
        event = to_ocsf(_entry("delete", details={"n": "x" * size}))
        compact = len(json.dumps(event, separators=(",", ":")))
        assert compact <= EVENT_LIMIT
        if "raw_data" in event:
            assert "is_truncated" not in event["metadata"]
            sizes[size] = compact
        else:
            assert event["metadata"]["untruncated_size"] in (9, 10)  # kilobytes
    assert EVENT_LIMIT in sizes.values()  # the event of exactly the limit kept it
    assert 6000 in sizes and 7999 not in sizes


def test_an_event_still_over_drops_the_details_then_the_resource():
    many = {f"k{n}": "v" * 200 for n in range(60)}
    event = to_ocsf(_entry("delete", resource="r" * 250, details=many))
    chain = event["unmapped"]["ngari"]
    assert "details" not in chain and chain["resource"] == "r" * 250
    long_name = "é" * 4000
    event = to_ocsf(_entry("delete", actor=long_name, resource=long_name,
                           details=many, mac=long_name, key=long_name,
                           hash=long_name, prev_hash=long_name),
                    hostname="x" * 63)  # fmt: skip
    chain = event["unmapped"]["ngari"]
    assert set(chain) == {"prev_hash", "hash", "mac", "key", "resource"}
    _assert_clean(event)
    assert chain["hash"] == event["metadata"]["uid"]


def test_deep_or_odd_details_do_not_raise():
    deep = current = {}
    for _ in range(50):
        current["d"] = {}
        current = current["d"]
    event = to_ocsf(_entry("agent_denied", details={"reason": deep}))
    level, depth = event["unmapped"]["ngari"]["details"]["reason"], 2
    while isinstance(level, dict):
        level, depth = level["d"], depth + 1
    assert level == "-" and depth == ocsf.DEPTH_LIMIT
    assert "raw_data" in event
    very = current = {}
    for _ in range(50_000):  # past what json.dumps can nest
        current["d"] = {}
        current = current["d"]
    event = to_ocsf(_entry("agent_denied", details={"reason": very}))
    assert "raw_data" not in event and event["metadata"]["is_truncated"] is True
    assert event["message"] == "system denied record -: -"
    odd = to_ocsf(_entry("agent_denied", details={"reason": {1, 2}, 3: b"x",
                                                  "target": 1.5}))  # fmt: skip
    assert odd["unmapped"]["ngari"]["details"] == {
        "reason": "-",
        "3": "-",
        "target": 1.5,
    }
    assert odd["message"] == "system denied record 1.5: -"
    assert "raw_data" not in odd and odd["metadata"]["is_truncated"] is True
    assert "untruncated_size" not in odd["metadata"]


def test_a_field_the_message_names_and_the_entry_lacks_shows_as_a_dash():
    event = to_ocsf(_entry("agent_denied"))
    assert event["message"] == "system denied record -: -"
    listed = to_ocsf(
        _entry("agent_denied", details={"reason": ["a", 1], "target": None})
    )
    assert listed["message"] == 'system denied record null: ["a", 1]'


# -- payloads and secrets ----------------------------------------------------------------

_ALLOWED_IN_MESSAGES = {"actor", "resource", "reason", "from", "to", "target",
                        "request", "size", "removed", "outcome", "uptime_seconds",
                        "subscribers", "action", "entries", "count", "serial",
                        "rewritten", "rule", "uid", "limit", "value", "trip", "agent",
                        "kind", "attempts", "sent", "id", "engine", "model",
                        "tool", "class", "role", "from_version", "to_version", "by",
                        "change", "named", "in_force", "witnessed_by", "expires_at",
                        "source", "calls"}  # fmt: skip


def test_messages_name_only_identity_and_outcome_fields():
    named = set()
    for m in (*MAPPINGS.values(), UNKNOWN):
        named |= {f for _, f, _, _ in string.Formatter().parse(m.message) if f}
    assert named <= _ALLOWED_IN_MESSAGES


def test_a_secret_or_payload_detail_goes_only_where_the_design_puts_it():
    marks = {"payload": "MARK-P", "password": "MARK-W", "secret": "MARK-S",
             "passphrase": "MARK-F", "pin": "MARK-N", "key_material": "MARK-K",
             "body": "MARK-B", "prompt": "MARK-R"}  # fmt: skip
    for action in (*MAPPINGS, "unknown_action"):
        entry = _entry(action, details=dict(marks))
        event = to_ocsf(entry)
        assert set(event["unmapped"]) == {"ngari"}
        assert set(event["unmapped"]["ngari"]) <= CHAIN
        assert set(event) <= {"class_uid", "class_name", "category_uid",
                              "category_name", "activity_id", "activity_name",
                              "type_uid", "severity_id", "status_id", "time",
                              "message", "metadata", "actor", "src_endpoint", "user",
                              "entity", "api", "resources", "action_id",
                              "disposition_id", "service", "privileges",
                              "application", "databucket", "log_name",
                              "unmapped", "raw_data"}  # fmt: skip
        for path, text in _strings(event):
            if any(mark in text for mark in marks.values()):
                assert path[:3] == ("unmapped", "ngari", "details") or path == (
                    "raw_data",
                ), (action, path)


# -- purity ------------------------------------------------------------------------------

_ALPHABET = 'ab\n\x1b\\"{}%é東\u202e\x00 :'


def _random_value(rng, depth=0):
    kind = rng.randrange(7 if depth < 4 else 4)
    if kind == 0:
        return "".join(rng.choice(_ALPHABET) for _ in range(rng.randrange(12)))
    if kind == 1:
        return rng.randrange(-(10**6), 10**6)
    if kind == 2:
        return rng.choice([None, True, False, 1.25])
    if kind == 3:
        return "x" * rng.randrange(400)
    if kind in (4, 5):
        return {
            str(_random_value(rng, 9)): _random_value(rng, depth + 1)
            for _ in range(rng.randrange(4))
        }
    return [_random_value(rng, depth + 1) for _ in range(rng.randrange(4))]


def _random_entry(rng):
    actions = [*MAPPINGS, "unknown", ""]
    second = rng.randrange(10**9)
    stamp = datetime.datetime.fromtimestamp(second, datetime.timezone.utc)
    entry = _entry(
        rng.choice(actions),
        timestamp=stamp.isoformat(),
        actor=str(_random_value(rng, 9)),
        resource=str(_random_value(rng, 9)),
        details={str(k): v for k, v in dict(enumerate(
            [_random_value(rng) for _ in range(rng.randrange(5))])).items()},
    )  # fmt: skip
    if rng.random() < 0.5:
        entry["details"]["from"] = [_random_value(rng, 9)]
        entry["details"]["ok"] = rng.choice([True, False, None])
    if rng.random() < 0.5:
        entry["mac"] = "c" * 64
    return entry


def test_the_mapper_is_pure():
    rng = random.Random(20261125)
    for _ in range(400):
        entry = _random_entry(rng)
        kept = copy.deepcopy(entry)
        first = to_ocsf(entry, sequence=3)
        assert entry == kept
        second = to_ocsf(copy.deepcopy(entry), sequence=3)
        assert first == second
        assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
        first["metadata"]["uid"] = "changed"  # the event shares nothing with the entry
        first["unmapped"]["ngari"].setdefault("details", {})["new"] = 1
        assert entry == kept
        assert to_ocsf(entry, sequence=3) == second
        _assert_clean(second)
        if "raw_data" in second:
            assert json.loads(second["raw_data"]) == entry


# -- the schema, typed in apart from the module -----------------------------------------


def test_the_modules_ids_and_constraints_are_the_schemas():
    assert {u: set(a) for u, a in ACTIVITIES.items()} == SCHEMA_ACTIVITIES
    for (uid, activity), caption in SCHEMA_CAPTIONS.items():
        assert ACTIVITIES[uid][activity] == caption
    assert {u: set(r) for u, r in REQUIRED.items()} == SCHEMA_REQUIRED
    assert {u: set(c) for u, c in ocsf.CONSTRAINTS.items()} == SCHEMA_AT_LEAST_ONE
    assert ocsf.CATEGORIES == SCHEMA_CATEGORIES
    assert {u: c for u, c in CLASSES.items()} == {u: n for u, (n, _) in SCHEMA.items()}
    assert ocsf.ACTIONS_TAKEN == {1: "Allowed", 2: "Denied"}
    assert ocsf.DISPOSITIONS == {1: "Allowed", 2: "Blocked"}


def test_every_action_maps_as_its_meaning_says():
    assert set(EXPECTED) == set(MAPPINGS)
    for action, (uid, activity, severity, status) in EXPECTED.items():
        event = to_ocsf(_entry(action))
        got = (event["class_uid"], event["activity_id"], event["severity_id"],
               event["status_id"])  # fmt: skip
        assert got == (uid, activity, severity, status), action


@pytest.mark.parametrize("action", [*MAPPINGS, "unknown_action"])
def test_every_event_satisfies_its_class(action):
    for details in ({}, {"list": "publish", "target": "t", "outcome": "updated",
                         "ok": False, "reason": "not completed"}):  # fmt: skip
        event = to_ocsf(_entry(action, details=details))
        _satisfies(event)
        assert event["class_name"] == CLASSES[event["class_uid"]]
        if event["activity_id"] == 99:
            assert event["activity_name"] == action


def test_each_store_and_policy_decision_is_named():
    assert set(ocsf.STORES) == {a for a, m in MAPPINGS.items() if m.class_uid == 6005}
    assert set(ocsf.POLICY) <= {a for a, m in MAPPINGS.items() if m.class_uid == 6003}
    assert to_ocsf(_entry("state_decrypted"))["databucket"]["name"] == "agent state"
    assert to_ocsf(_entry("twin_updated"))["databucket"]["name"] == "digital twin"
    assert to_ocsf(_entry("retention_expired"))["databucket"]["name"] == "messages"
    granted = to_ocsf(_entry("agent_grant_used", resource="data",
                             details={"target": "k"}))  # fmt: skip
    assert granted["api"] == {"operation": "data"}
    assert (granted["action_id"], granted["disposition_id"]) == (1, 1)
    odd = to_ocsf(_entry("agent_denied", details={"target": "t\nx"}))
    assert odd["resources"] == [{"name": "t\\u000ax"}]
    bare = to_ocsf(_entry("agent_denied", resource="run"))
    assert bare["api"] == {"operation": "run"} and "resources" not in bare
    task = to_ocsf(_entry("task_created", resource="t-1"))
    assert task["api"] == {"operation": "task_created"}
    assert task["resources"] == [{"name": "t-1"}]
    assert "action_id" not in task and "disposition_id" not in task


def test_an_authorization_names_the_privilege_asked_for():
    approved = to_ocsf(_entry("agent_request_approved", resource="CEO",
                              details={"list": "publish", "target": "orders"}))  # fmt: skip
    assert approved["privileges"] == ["publish orders"]
    assert to_ocsf(_entry("agent_request_denied"))["privileges"] == ["- -"]
    auth = to_ocsf(_entry("operator_auth", actor="jdoe"))
    assert auth["service"] == {"name": "ns-bos-kernel"}


# -- outcomes the details decide, again --------------------------------------------------


@pytest.mark.parametrize(
    "action, details, severity, status",
    [("key_provider", {"ok": False}, 3, 2), ("key_provider", {"ok": True}, 1, 1),
     ("key_provider", {"ok": None}, 1, 1),
     ("keystore_change", {"reason": "not completed"}, 3, 2),
     ("keystore_change", {"reason": "completed"}, 1, 1),
     ("keystore_accepted", {"audit_keys_lost": ["k1"]}, 4, 1),
     ("keystore_accepted", {"audit_keys_lost": []}, 1, 1),
     ("keystore_accepted", {"audit_keys_lost": "k1"}, 1, 1),
     ("records_rewritten", {"unreadable": 2}, 3, 1),
     ("records_rewritten", {"unreadable": 0}, 1, 1),
     ("records_rewritten", {"unreadable": True}, 1, 1),
     ("records_rewritten", {"unreadable": "2"}, 1, 1),
     ("state_rewritten", {"unreadable": 1}, 3, 1)],
)  # fmt: skip
def test_a_problem_in_the_details_raises_the_severity(
    action, details, severity, status
):
    event = to_ocsf(_entry(action, details=details))
    assert (event["severity_id"], event["status_id"]) == (severity, status)


@pytest.mark.parametrize(
    "outcome, activity", [("updated", 3), ("created", 6), (None, 6)]
)
def test_an_agent_registered_again_is_an_update(outcome, activity):
    event = to_ocsf(_entry("agent_registered", details={"outcome": outcome}))
    assert event["activity_id"] == activity
    assert event["activity_name"] == {3: "Update", 6: "Enroll"}[activity]


# -- entries with no link --------------------------------------------------------------


def test_an_entry_with_no_prev_hash_maps_and_says_it_is_unchained():
    entry = _entry()
    del entry["prev_hash"]
    event = to_ocsf(entry)
    chain = event["unmapped"]["ngari"]
    assert chain["unchained"] is True and "prev_hash" not in chain
    assert "unchained" not in to_ocsf(_entry())["unmapped"]["ngari"]


def test_legacy_entries_and_their_attestation_map(tmp_path, monkeypatch):
    from core.kernel.data_plane import SovereignDataPlane, audit_cli

    store = tmp_path / "sovereign"
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True)
    old = []
    for i in range(2):
        entry = {"timestamp": f"2026-01-01T00:00:0{i}+00:00", "action": "store_encrypted",
                 "actor": "system", "resource": f"old{i}", "details": {}}  # fmt: skip
        body = json.dumps(entry, sort_keys=True).encode()
        entry["hash"] = hashlib.sha256(body).hexdigest()
        old.append(entry)
    log.write_text("".join(json.dumps(e) + "\n" for e in old))
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    SovereignDataPlane(str(store))
    assert audit_cli.cli(["adopt-legacy"], {"NGARI_DATA_DIR": str(tmp_path)}) == 0
    _check_family(log, {"store_encrypted", "key_provider", "legacy_history"})
    events = [to_ocsf(json.loads(x)) for x in _log_lines(log)]
    assert [e["unmapped"]["ngari"].get("unchained") for e in events[:3]] == [
        True, True, None]  # fmt: skip
    attested = events[-1]
    assert attested["metadata"]["event_code"] == "legacy_history"
    assert attested["activity_name"] == "legacy_history"


def test_export_entries_map(tmp_path, monkeypatch):
    from test_audit_export import Receiver, _wait, trusted_socket_dir

    from core.kernel.data_plane import SovereignDataPlane, audit_cli, export

    data = tmp_path / "data"
    monkeypatch.setenv("NGARI_DATA_DIR", str(data))
    store = data / "sovereign"
    SovereignDataPlane(str(store))
    short = trusted_socket_dir()
    if short is None:
        pytest.skip("no directory here that only root or this user can write")
    log = store / "audit" / "sovereign_audit.log"
    try:
        receiver = Receiver("unix", str(short / "r.sock"))
        env = {"NGARI_DATA_DIR": str(data)}
        assert audit_cli.cli(["export", "target", "set", "--unix",
                              str(short / "r.sock")], env) == 0  # fmt: skip
        assert export.Exporter(store, say=lambda *_: None).run(until_idle=True) == 0
        assert _wait(lambda: len(receiver.messages) >= 3)
        receiver.close()
        (store / "audit" / "export" / "target.json").unlink()
        assert export.Exporter(store, say=lambda *_: None).run(until_idle=True) == 1
    finally:
        shutil.rmtree(short, ignore_errors=True)
    seen = _check_family(log, {"audit_targets_changed", "audit_export_started",
                               "audit_export_failed", "audit_export_stopped"})  # fmt: skip
    events = [to_ocsf(json.loads(line)) for line in _log_lines(log)]
    events = {e["metadata"]["event_code"]: e for e in events}
    assert "audit_export_failed" in seen
    assert events["audit_export_failed"]["message"] == "audit export failed: no target"
    assert events["audit_export_started"]["activity_name"] == "Export"


# -- card-signed entries ---------------------------------------------------------------


def test_card_signed_entries_map(soft_card, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import hashes

    from core.kernel.data_plane import (
        SovereignDataPlane,
        agents_cli,
        audit_cli,
        keys_cli,
        records_cli,
    )
    from core.kernel.data_plane.operator_auth import identity_bytes

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store)).store_encrypted("record", 1)
    cert = soft_card.issue()
    ops = store / "operators"
    ops.mkdir()
    (ops / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (ops / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_PKCS11_MODULE": soft_card.module,
           "NGARI_PKCS11_TOKEN": soft_card.token}  # fmt: skip
    pin, wrong = tmp_path / "pin", tmp_path / "wrong"
    pin.write_text(soft_card.pin)
    wrong.write_text("000000")
    for path in (pin, wrong):
        path.chmod(0o600)
    report = tmp_path / "report.txt"
    report.write_text("Batch 42\n")
    sign = ["sign", str(report), "--meaning", "approval", "--pin-file"]
    assert records_cli.cli([*sign, str(pin)], env) == 0
    assert records_cli.cli([*sign, str(wrong)], env) == 1
    assert agents_cli.cli(["sponsor", "CEO", "--type", "core", "--pin-file", str(pin)],
                          env) == 0  # fmt: skip
    assert agents_cli.cli(["suspend", "CEO", "--pin-file", str(pin)], env) == 0
    assert agents_cli.cli(["resume", "CEO", "--pin-file", str(pin)], env) == 0
    assert agents_cli.cli(["suspend", "CEO", "--pin-file", str(wrong)], env) == 1
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(pin)], env) == 0
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(wrong)], env) == 1
    secret = tmp_path / "pass"
    secret.write_bytes(b"correct horse battery staple")
    secret.chmod(0o600)
    gated = {**env, "NGARI_OPERATOR_AUTH": "card"}
    export = ["export-recovery", "--out", str(tmp_path / "bundle.json"),
              "--passphrase-file", str(secret), "--pin-file", str(pin)]  # fmt: skip
    assert keys_cli.cli(export, gated) == 0
    log = store / "audit" / "sovereign_audit.log"
    _check_family(log, {"esignature", "esignature_refused", "agent_sponsored",
                        "agent_suspended", "agent_resumed", "agent_suspend_refused",
                        "audit_anchor_signed", "audit_anchor_refused",
                        "operator_auth", "recovery_exported"})  # fmt: skip
    events = {}
    for line in _log_lines(log):
        entry = json.loads(line)
        events.setdefault(entry["action"], (entry, to_ocsf(entry)))
    entry, signed = events["esignature"]
    assert signed["message"] == f"jdoe signed {entry['resource']}"
    assert signed["unmapped"]["ngari"]["details"]["name"] == "Jane Doe"
    assert "Jane Doe" not in signed["message"]
    assert events["esignature_refused"][1]["status_id"] == 2
    assert events["agent_sponsored"][1]["entity"] == {
        "name": "CEO", "type_id": 99, "type": "agent"}  # fmt: skip
    assert events["agent_suspended"][1]["activity_name"] == "Suspend"
    assert events["agent_resumed"][1]["activity_name"] == "Resume"
    assert events["agent_suspend_refused"][1]["status_id"] == 2
    assert events["audit_anchor_signed"][1]["message"].startswith(
        "jdoe signed an anchor"
    )
    assert events["audit_anchor_refused"][1]["status_id"] == 2
    auth = events["operator_auth"][1]
    assert (auth["status_id"], auth["user"], auth["service"]) == (
        1, {"uid": "jdoe"}, {"name": "ns-bos-kernel"})  # fmt: skip


# -- hostile values ----------------------------------------------------------------------


def _hostile_corpus():
    deep = current = {}
    for _ in range(50_000):
        current["d"] = {}
        current = current["d"]
    huge = 10**5000
    yield _entry(details={"n": float("nan"), "i": float("inf"), "j": -float("inf")})
    yield _entry(details={"n": huge, "m": [huge, -huge], "k": {"x": huge}})
    yield _entry(details={huge: 1, 1.5: 2, None: 3, True: 4, float("nan"): 5})
    yield _entry(details={"d": deep})
    yield _entry(details={"s": {1, 2}, "b": b"x", "o": object(), (1, 2): 3})
    yield _entry(details={str(n): n for n in range(5000)})
    yield _entry(details={"l": list(range(5000))})
    yield _entry("roles_changed", details={"from": [huge, object()], "to": [{}, "a"]})
    yield _entry("agent_request_approved", details={"list": huge, "target": deep})
    yield _entry("operator_auth", details={"ok": float("nan")})
    yield _entry("records_rewritten", details={"unreadable": huge})
    yield _entry("agent_denied", details={"target": deep, "reason": object()})
    yield _entry(
        actor=chr(0xDFFF) * 3000, resource=chr(0x202E) * 3000, hash=chr(0) * 900
    )
    yield _entry("task_created", details={"action": huge})
    yield {**_entry(), "prev_hash": huge}
    yield {**_entry(), "details": {"x": 1}, "key": object()}
    yield ["not", "an", "entry"]


def test_a_hostile_entry_gives_an_event_or_an_ocsf_error():
    for entry in _hostile_corpus():
        try:
            event = to_ocsf(entry)
        except OcsfError as refused:
            assert str(refused) == "not an audit entry"
            continue
        json.dumps(event, allow_nan=False)  # valid JSON, no bare NaN or Infinity
        _assert_clean(event)
        _satisfies(event)
    for sequence in (10**5000, 2**63, -(2**63)):
        with pytest.raises(OcsfError):
            to_ocsf(_entry(), sequence=sequence)
    assert to_ocsf(_entry(), sequence=2**63 - 1)["metadata"]["sequence"] == 2**63 - 1


def test_numbers_json_cannot_hold_become_text():
    event = to_ocsf(_entry(details={"n": float("nan"), "i": float("inf"),
                                    "j": -float("inf"), "big": 2**63,
                                    "edge": 2**63 - 1, "low": -(2**63), "f": 1.5}))  # fmt: skip
    assert event["unmapped"]["ngari"]["details"] == {
        "n": "NaN", "i": "Infinity", "j": "-Infinity", "big": "-",
        "edge": 2**63 - 1, "low": -(2**63), "f": 1.5}  # fmt: skip
    keys = to_ocsf(_entry(details={2**64: 1, True: 2, None: 3, 2.5: 4,
                                   float("inf"): 5, object(): 6}))  # fmt: skip
    assert keys["unmapped"]["ngari"]["details"] == {
        "-": 1, "true": 2, "null": 3, "2.5": 4, "Infinity": 5, "-~2": 6}  # fmt: skip


def test_keys_that_come_out_the_same_are_kept_apart():
    event = to_ocsf(_entry(details={1: "a", "1": "b", "1~2": "c"}))
    assert event["unmapped"]["ngari"]["details"] == {"1": "a", "1~2": "b", "1~2~2": "c"}
    event = to_ocsf(_entry(details={"1~2": "c", 1: "a", "1": "b"}))
    assert event["unmapped"]["ngari"]["details"] == {"1~2": "c", "1": "a", "1~3": "b"}
    long_a, long_b = "k" * 300, "k" * 300 + "x"
    event = to_ocsf(_entry(details={long_a: 1, long_b: 2}))
    details = event["unmapped"]["ngari"]["details"]
    assert list(details.values()) == [1, 2]
    assert list(details) == ["k" * 254, "k" * 246 + "~2"]
    _assert_clean(event)


def test_each_object_and_list_carries_at_most_64_items():
    wide = {f"k{n}": n for n in range(100_000)}
    event = to_ocsf(_entry(details={"w": wide, "l": list(range(1000))}))
    details = event["unmapped"]["ngari"]["details"]
    assert list(details["w"]) == [f"k{n}" for n in range(64)]
    assert details["l"] == list(range(64))
    flat = to_ocsf(_entry(details=wide))
    assert "raw_data" not in flat and flat["metadata"]["is_truncated"] is True
    assert len(flat["unmapped"]["ngari"]["details"]) == 64
    small = to_ocsf(_entry(details={f"k{n}": n for n in range(64)}))
    assert len(small["unmapped"]["ngari"]["details"]) == 64


@pytest.mark.parametrize(
    "code",
    [0x00A0, 0x3000, 0x3164, 0x115F, 0x1160, 0xFFA0, 0xE000, 0xF0000, 0x200B,
     0xFEFF, 0x2028, 0x2029, 0x202E, 0x1B, 0x85],
)  # fmt: skip
def test_invisible_characters_are_shown_as_escapes(code):
    event = to_ocsf(_entry("delete", actor=f"a{chr(code)}b"))
    escape = f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"
    assert event["actor"]["user"]["uid"] == f"a{escape}b"


@pytest.mark.parametrize("text", [" ", "e" + chr(0x301), chr(0x2764) + chr(0xFE0F),
                                  chr(0x3042), "Zo" + chr(0xEB)])  # fmt: skip
def test_spaces_marks_and_letters_are_kept(text):
    event = to_ocsf(_entry("delete", actor=f"a{text}b"))
    assert event["actor"]["user"]["uid"] == f"a{text}b"


# -- size, in kilobytes and in both orders -----------------------------------------------


def _constant_part():
    """Bytes of the event of an entry whose one detail is n x's, less n."""
    for n in range(6000, 8000):
        event = to_ocsf(_entry("delete", details={"n": "x" * n}))
        if "raw_data" in event and _json_bytes_compact(event) == EVENT_LIMIT:
            return EVENT_LIMIT - n
    raise AssertionError("no event of exactly the limit")


def _json_bytes_compact(event):
    return len(json.dumps(event, separators=(",", ":")))


def test_the_untruncated_size_is_in_kilobytes_rounded_up():
    constant = _constant_part()
    for whole, kilobytes in ((10275, 11), (10240, 10), (10241, 11), (8193, 9)):
        event = to_ocsf(_entry("delete", details={"n": "x" * (whole - constant)}))
        assert event["metadata"]["untruncated_size"] == kilobytes, whole
        assert "raw_data" not in event


def test_raw_data_and_the_details_are_dropped_apart():
    # raw_data over the limit, the details small: only raw_data goes.
    event = to_ocsf(_entry("delete", details={"n": "x" * 9000}))
    assert "raw_data" not in event and "details" in event["unmapped"]["ngari"]
    # No raw_data to drop and the details over the limit: the details go.
    many = {f"k{n}": "v" * 250 for n in range(40)} | {"s": {1}}
    event = to_ocsf(_entry("delete", details=many))
    assert "raw_data" not in event and "details" not in event["unmapped"]["ngari"]
    assert event["metadata"]["is_truncated"] is True
    assert event["metadata"]["untruncated_size"] > EVENT_LIMIT // 1024
    # No raw_data and the details within the limit: nothing more goes.
    event = to_ocsf(_entry("delete", details={"s": {1}}))
    assert "raw_data" not in event and "details" in event["unmapped"]["ngari"]
    assert "untruncated_size" not in event["metadata"]
    _assert_clean(event)


# -- what the page says leaves the machine ----------------------------------------------


def test_the_identity_the_page_lists_is_what_entries_hold():
    part = PAGE.split("## What leaves the machine with an event", 1)[1]
    part = part.split("\n## ", 1)[0]
    listed = set(re.findall(r"`([a-z_]+)`", part.split("Nothing is removed")[0]))
    held = set()
    for details in _written_entries().values():
        held |= set(details)
    for details in _kernel_rows().values():
        held |= details
    held |= {
        "key",
        "actor",
        "resource",
        "subject",
        "role",
        "set_aside",
        "tcti",
        "audit_keys_lost",
        "replaces",
        "person",
        "nonce",
        "signature",
        "file",
        "source",  # the console entries (AUDIT_LOG.md, Console entries)
    }
    actions = set(MAPPINGS)
    assert (
        listed - held - actions - {"unmapped", "raw_data", "payload", "password"}
        == set()
    )
    text = " ".join(part.split())
    assert "Nothing is removed from these." in text
    assert "No setting replaces" in text
    assert "applies no field filter" in text


def test_names_and_fingerprints_reach_only_unmapped_and_raw_data():
    entry = _entry("operator_pinned", resource="jdoe",
                   details={"name": "Jane Doe", "fingerprint": "f" * 64,
                            "person": "Jane Q. Doe"})  # fmt: skip
    event = to_ocsf(entry)
    for path, text in _strings(event):
        if "Jane" in text or "f" * 64 in text:
            assert path[:3] == ("unmapped", "ngari", "details") or path == ("raw_data",)


def test_a_refused_tool_call_is_a_failed_base_event_naming_the_tool_and_the_reason():
    entry = {
        "timestamp": "2026-11-25T12:00:00+00:00",
        "action": "output_check_refused",
        "actor": "kernel",
        "resource": "get_weather",
        "details": {"reason": "type", "attempt": 2},
        "prev_hash": "0" * 64,
        "hash": "1" * 64,
    }
    event = to_ocsf(entry)
    assert event["message"] == "tool call get_weather refused: type"
    assert (event["class_uid"], event["severity_id"], event["status_id"]) == (0, 2, 2)
    assert json.loads(event["raw_data"])["details"] == {"reason": "type", "attempt": 2}


def _gateway_entry(action, resource, details, actor="kernel"):
    return {
        "timestamp": "2026-11-25T12:00:00+00:00", "action": action, "actor": actor,
        "resource": resource, "details": details,
        "prev_hash": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip


@pytest.mark.parametrize(
    ("entry", "message", "severity", "status"),
    [
        (_gateway_entry("gateway_key_minted", "agent7", {"key": "ab"}, "1000"),
         "1000 minted a gateway key for agent agent7", 1, 1),
        (_gateway_entry("gateway_key_renewed", "agent7", {"key": "ab"}, "agent:agent7"),
         "agent:agent7 renewed the gateway key of agent agent7", 1, 1),
        (_gateway_entry("gateway_key_revoked", "agent7", {"key": "ab", "reason": "operator"}, "operator"),
         "operator revoked a gateway key of agent agent7", 1, 1),
        (_gateway_entry("gateway_key_revoked", "agent7", {"key": "ab", "reason": "reuse"}),
         "kernel revoked a gateway key of agent agent7", 3, 1),
        (_gateway_entry("gateway_key_mint_refused", "agent7", {"reason": "not sponsored"}, "unknown"),
         "minting a gateway key for agent agent7 refused: not sponsored", 2, 2),
        (_gateway_entry("gateway_refused", "ab", {"reason": "revoked", "uid": 1000, "count": 1}),
         "gateway key ab refused: revoked", 2, 2),
    ],
)  # fmt: skip
def test_a_gateway_key_entry_maps_to_a_base_event_that_says_what_happened(
    entry, message, severity, status
):
    event = to_ocsf(entry)
    assert event["message"] == message
    assert (event["class_uid"], event["severity_id"], event["status_id"]) == (
        0,
        severity,
        status,
    )


def _intake_entry(action, resource, details):
    return {
        "timestamp": "2026-11-25T12:00:00+00:00", "action": action, "actor": "local",
        "resource": resource, "details": details,
        "prev_hash": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip


@pytest.mark.parametrize(
    ("entry", "message", "severity", "status"),
    [
        (_intake_entry("intake_received", "ab12", {"format": "txt"}),
         "intake received file ab12", 1, 1),
        (_intake_entry("intake_finding", "ab12", {"rule": "tag_chars", "count": 3, "outcome": "held"}),
         "intake rule tag_chars found 3 in file ab12 (held)", 3, 2),
        (_intake_entry("intake_finding", "ab12", {"rule": "zero_width", "count": 1, "outcome": "flagged"}),
         "intake rule zero_width found 1 in file ab12 (flagged)", 2, 1),
        (_intake_entry("intake_finding", "ab12", {"rule": "mark_run", "count": 1, "outcome": "refused"}),
         "intake rule mark_run found 1 in file ab12 (refused)", 2, 2),
        (_intake_entry("intake_held", "ab12", {"reason": "finding"}),
         "intake held file ab12: finding", 3, 2),
        (_intake_entry("intake_refused", "-", {"reason": "unsupported"}),
         "intake refused file -: unsupported", 2, 2),
        (_intake_entry("intake_rebuilt", "ab12", {"chars": 5}),
         "intake rebuilt file ab12", 1, 1),
    ],
)  # fmt: skip
def test_an_intake_entry_maps_to_a_base_event_that_says_what_happened(
    entry, message, severity, status
):
    event = to_ocsf(entry)
    assert event["message"] == message
    assert (event["class_uid"], event["severity_id"], event["status_id"]) == (
        0,
        severity,
        status,
    )


@pytest.mark.parametrize(
    ("outcome", "severity", "status"),
    [("started", 1, 1), ("ok", 1, 1), ("refused", 2, 2), ("failed", 2, 2),
     ("result withheld", 2, 2)],
)  # fmt: skip
def test_an_api_call_is_a_failure_only_when_its_outcome_says_so(
    outcome, severity, status
):
    entry = {
        "timestamp": "2026-11-25T12:00:00+00:00", "action": "api_call", "actor": "kernel",
        "resource": "read_data", "details": {"uid": 1000, "pid": 42, "outcome": outcome},
        "prev_hash": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    event = to_ocsf(entry)
    assert (event["class_uid"], event["severity_id"], event["status_id"]) == (
        6003,
        severity,
        status,
    )
    assert event["message"] == f"API call read_data by uid 1000: {outcome}"


def test_a_refused_api_call_with_no_credentials_still_maps():
    entry = {
        "timestamp": "2026-11-25T12:00:00+00:00", "action": "api_refused", "actor": "kernel",
        "resource": "-", "details": {"uid": None, "pid": None, "reason": "no credentials"},
        "prev_hash": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    event = to_ocsf(entry)
    assert (event["class_uid"], event["severity_id"], event["status_id"]) == (
        6003,
        2,
        2,
    )
    assert "no credentials" in event["message"]


@pytest.mark.parametrize(
    ("details", "message"),
    [
        ({"reason": "repeat", "limit": "repeat_calls", "count": 3, "value": 3},
         "runaway guard held the loop: repeat (repeat_calls: 3 of 3)"),
        ({"reason": "tokens", "limit": "task_tokens", "count": 250000, "value": 200000},
         "runaway guard held the loop: tokens (task_tokens: 250000 of 200000)"),
        ({"reason": "fault", "limit": "-", "count": 0, "value": 0},
         "runaway guard held the loop: fault (-: 0 of 0)"),
    ],
)  # fmt: skip
def test_a_runaway_trip_maps_to_a_medium_failed_base_event_that_names_its_limit(
    details, message
):
    entry = {
        "timestamp": "2026-11-25T12:00:00+00:00", "action": "runaway_tripped",
        "actor": "kernel", "resource": "-", "details": details,
        "prev_hash": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    event = to_ocsf(entry)
    assert event["message"] == message
    assert (event["class_uid"], event["severity_id"], event["status_id"]) == (0, 3, 2)


@pytest.mark.parametrize(
    ("entry", "message", "class_uid", "activity"),
    [
        (_gateway_entry("gateway_started", "gateway", {"socket": "unix", "access": "owner"}),
         "gateway gateway started", 6002, 3),
        (_gateway_entry("gateway_stopped", "gateway", {"socket": "unix"}),
         "gateway gateway stopped", 6002, 4),
        (_gateway_entry("gateway_models_listed", "agent7", {"key": "ab", "count": 2}, "agent:agent7"),
         "agent:agent7 listed 2 models", 6003, 99),
    ],
)  # fmt: skip
def test_a_gateway_service_entry_maps_to_its_class_and_says_what_happened(
    entry, message, class_uid, activity
):
    event = to_ocsf(entry)
    assert event["message"] == message
    assert (event["class_uid"], event["activity_id"]) == (class_uid, activity)
    assert (event["severity_id"], event["status_id"]) == (1, 1)


@pytest.mark.parametrize(
    ("entry", "message", "class_uid", "severity", "status"),
    [
        (_gateway_entry("gateway_request", "agent7", {"model": "llama3.1:8b", "engine": "ollama"},
                        "agent:agent7"),
         "agent:agent7 sent a request for model llama3.1:8b to the ollama engine", 6003, 1, 1),
        (_gateway_entry("gateway_call", "agent7", {"id": "ab", "outcome": "ok"}, "agent:agent7"),
         "agent:agent7 request ab ended: ok", 6003, 1, 1),
        (_gateway_entry("gateway_call", "agent7", {"id": "ab", "outcome": "client gone"},
                        "agent:agent7"),
         "agent:agent7 request ab ended: client gone", 6003, 1, 2),
        (_gateway_entry("gateway_call", "agent7", {"id": "ab", "outcome": "refused"},
                        "agent:agent7"),
         "agent:agent7 request ab ended: refused", 6003, 2, 2),
        (_gateway_entry("gateway_call", "agent7", {"id": "ab", "outcome": "engine failed"},
                        "agent:agent7"),
         "agent:agent7 request ab ended: engine failed", 6003, 3, 2),
        (_gateway_entry("gateway_call", "agent7", {"id": "ab", "outcome": "timeout"},
                        "agent:agent7"),
         "agent:agent7 request ab ended: timeout", 6003, 3, 2),
        (_gateway_entry("gateway_tool_removed", "agent7",
                        {"id": "ab", "tool": "delete_files", "reason": "not declared"},
                        "agent:agent7"),
         "tool delete_files removed from the reply to request ab: not declared", 0, 3, 2),
        (_gateway_entry("gateway_meter_rebuilt", "gateway", {"reason": "older"}),
         "the gateway counted the day again from the audit log: older", 0, 3, 1),
    ],
)  # fmt: skip
def test_a_gateway_proxy_entry_maps_to_its_class_and_says_what_happened(
    entry, message, class_uid, severity, status
):
    event = to_ocsf(entry)
    assert event["message"] == message
    assert (event["class_uid"], event["activity_id"]) == (class_uid, 99)
    assert (event["severity_id"], event["status_id"]) == (severity, status)


# -- what the page states of escapes, outcomes and the host name -------------------------


def test_del_and_characters_past_the_bmp_are_escaped_in_the_event_and_raw_data():
    event = to_ocsf(_entry("delete", resource="a\x7fb\U000e0001c"))
    assert event["unmapped"]["ngari"]["resource"] == "a\\u007fb\\U000e0001c"
    assert "\x7f" not in event["raw_data"]
    assert json.loads(event["raw_data"])["resource"] == "a\x7fb\U000e0001c"


def test_the_outcomes_the_page_lists():
    def of(action, **details):
        event = to_ocsf(_entry(action, details=details))
        return event["severity_id"], event["status_id"]

    assert of("console_test_login") == (1, 1)
    assert of("console_test_login", ok="no") == (1, 1)
    assert of("console_test_login", ok=False) == (3, 2)
    assert of("operator_auth", ok="yes")[1] == 0
    assert of("gateway_key_revoked", reason="reuse") == (3, 1)
    assert of("gateway_call", outcome="client gone") == (1, 2)
    assert of("gateway_call", outcome="refused") == (2, 2)
    assert of("gateway_call", outcome="timeout") == (3, 2)
    assert of("intake_finding", outcome="held") == (3, 2)
    assert of("intake_finding", outcome="flagged") == (2, 1)
    assert of("intake_finding", outcome="refused") == (2, 2)
    assert of("api_call", outcome="result withheld") == (2, 2)


def test_the_time_and_the_host_name_the_page_gives():
    for stamp in ("2026-11-25T14:48:54Z", "2026-11-25T14:48:54.5Z"):
        assert to_ocsf(_entry("delete", timestamp=stamp))["time"]
    name = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
    assert len(name) == 253 and to_ocsf(_entry("delete"), hostname=name)
    assert to_ocsf(_entry("delete"), hostname=name + ".")
    with pytest.raises(OcsfError):
        to_ocsf(_entry("delete"), hostname="d" * 62 + "." + name[:191])


def test_a_details_object_is_shown_to_the_seventh_level_and_the_eighth_is_a_dash():
    deep = current = {}
    for _ in range(9):
        current["n"] = {}
        current = current["n"]
    shown = to_ocsf(_entry("delete", details=deep))["unmapped"]["ngari"]["details"]
    levels = 1
    while isinstance(shown, dict) and "n" in shown:
        shown, levels = shown["n"], levels + 1
    assert levels == 8 and shown == "-"
