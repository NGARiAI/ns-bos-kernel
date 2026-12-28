"""docs/CONSOLE_API.md against the code: the methods and their roles, the
reasons, the numbers and the entries."""

import re
from pathlib import Path

import core.kernel.console_api as api
import core.kernel.data_plane.audit_reader as reader
import core.kernel.data_plane.console_sessions as sessions
from core.kernel.data_plane import KEYLESS_ACTIONS, ocsf
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane import console_test_login as test_login

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "CONSOLE_API.md").read_text()
FLAT = " ".join(PAGE.split())
CODE = (ROOT / "core" / "kernel" / "console_api.py").read_text()


def section(heading: str) -> str:
    return PAGE.split(f"\n## {heading}", 1)[1].split("\n## ", 1)[0]


def test_the_methods_table_is_the_method_table():
    rows = re.findall(
        r"^\| ([^|]+) \| ([^|]+) \| [^|]+ \|$", section("Methods"), re.MULTILINE
    )
    names = {}
    for cell, role in rows:
        for method in re.findall(r"`([a-z_]+)`", cell):
            names[method] = role.strip().strip("`")
    assert set(names) == set(api.METHODS)
    shown = {
        "the console process": api.PROCESS,
        "session": api.SESSION,
        "console-viewer": api.VIEWER,
        "console-operator": api.OPERATOR,
        "admin": api.ADMIN,
        "`console-operator` or `console-approver`": api.EITHER,
    }
    for method, role in names.items():
        if role.startswith("console-operator") and "approver" in role:
            role = "`console-operator` or `console-approver`"
        assert shown[role] == api.CONSOLE_METHOD_ROLES[method], method


def test_every_reason_the_code_may_give_is_in_the_refusal_table():
    table = section("Refusals").split("| Reason | Meaning |", 1)[1]
    first = [row.split("|")[1] for row in table.splitlines() if row.startswith("| `")]
    words = {w for cell in first for w in re.findall(r"`([a-z ]+)`", cell)}
    assert words == set(api.REASONS)
    used = set(re.findall(r'Refused\(\s*"([a-z ]+)"', CODE))
    used |= set(
        re.findall(
            r'Refused\(\s*"([a-z ]+)"',
            (ROOT / "core/kernel/data_plane/console_sessions.py").read_text(),
        )
    )
    assert used <= set(api.REASONS)


def test_the_numbers_the_page_gives_are_the_codes():
    assert api.WORKERS == 4 and api.QUEUED == 16 and api.CONNECTION_SECONDS == 5.0
    assert "4 worker threads and queues 16 connections" in FLAT
    assert "5 seconds to arrive" in FLAT
    assert api.RETRY_SECONDS == 60.0 and "every 60 seconds" in FLAT
    assert api.VERIFY_INTERVAL_SECONDS == 600.0 and "at most one in 10 minutes" in FLAT
    assert api.POSTURE_INTERVAL_SECONDS == 60.0 and api.CACHE_SECONDS == 60.0
    assert "at most once a minute" in FLAT and "kept 60 seconds" in FLAT
    assert "no other call builds one" in FLAT
    assert api.POSTURE_STALE_SECONDS == 600.0 and "older than 10 minutes" in FLAT
    assert "refused `posture stale` unless a report younger than 10 minutes" in FLAT
    assert "never a scan of the log" in FLAT
    assert api.BRIEF_SECONDS == 1.0 and "more than a second" in FLAT
    assert sessions.VERDICT_SECONDS == 2.0 and "2 seconds for each session" in FLAT
    assert (cs.IDLE_DEFAULT, cs.LIFETIME_DEFAULT) == (300, 28800)
    assert (cs.PER_OPERATOR_DEFAULT, cs.TOTAL_DEFAULT) == (2, 8)
    assert sessions.IDLE_WARNING_SECONDS == 60 and "the last 60 seconds" in FLAT
    assert sessions.FOLD_SECONDS == 60.0 and sessions.MAX_FOLDED == 256
    assert "At most 256 different ones" in FLAT
    assert reader.PAGE_MAX == 200 and reader.PAGE_DEFAULT == 50
    assert reader.SCAN_BYTES == 8 * 1024 * 1024 and reader.REPLY_BYTES == 512 * 1024
    assert "from 1 to 200 (default 50)" in FLAT and "512 KiB" in FLAT
    assert "once it has read 8 MiB of the log" in FLAT
    assert sessions.SID_BYTES == 32 and "32 random bytes as 64 hex digits" in FLAT
    assert "first 16 digits" in FLAT


def test_the_rate_limits_and_the_stop_deadline_are_the_codes():
    assert api.OPENS_PER_CERTIFICATE == 5 and api.OPENS_IN_ALL == 30
    assert api.OPENS_UNKNOWN_PER_CERTIFICATE == 5 and api.OPENS_UNKNOWN_IN_ALL == 30
    assert api.HELLOS_PER_MINUTE == 6 and api.EXPORTS_PER_MINUTE == 1
    assert api.PEOPLE_SECONDS == 5.0 and api.STOP_SECONDS == 5.0
    for words in (
        "more than 5 opens for one enrolled certificate or 30 for all enrolled ones in a minute",
        "more than 6 hellos from new processes in a minute",
        "a second export in a minute for a session",
        "kept 5 seconds",
        "waits at most 5 seconds",
        "`CLOCK_BOOTTIME`",
        "holds no lock on the log while it reads",
        "The page is not a verification of the log",
        "One page scan runs at a time",
        "and the last-seen times of operators) hold",
        "Once the caches are warm",
        "(`unreadable entry`)",
        "certificates that are not enrolled have their own limits, 5 each and 30 in all",
    ):
        assert words in FLAT, words
    assert "A page call stops reading once it has read 8 MiB" in FLAT
    assert "costs the same on a log of any size" not in FLAT


def test_the_audit_page_and_the_checks_the_page_adds_are_the_codes():
    assert reader.LINE_MAX == 256 * 1024 and "A line over 256 KiB" in FLAT
    assert (
        reader.REPLY_BYTES // 4 == 128 * 1024 and "more than 128 KiB of a page" in FLAT
    )
    assert reader.MAX_DEPTH == 8 and "nested more than 8 levels deep" in FLAT
    assert (
        reader._CURSOR.pattern == "[0-9]{1,15}"
        and "`end` or 1 to 15 decimal digits" in FLAT
    )
    assert "len(text) > 40" in Path(reader.__file__).read_text()
    assert "at most 40 characters" in FLAT
    words = (
        re.search(r"is `pin`, (.*?) or `mac`\.", FLAT)
        .group(1)
        .replace("`", "")
        .replace(" or ", ", ")
    )
    listed = {w.strip() for w in words.split(",")} | {"pin", "mac"}
    assert listed == set(reader._SECRET_WORDS)
    assert test_login.ATTEMPT_INTERVAL_SECONDS == 2.0
    assert "a test login attempt inside 2 seconds of the last" in FLAT
    assert "len(path) > 512" in CODE and "of at most 512 characters" in FLAT
    for item in ("running", "uptime_seconds", "agent_enforcement", "retention_days"):
        assert f'"{item}"' in CODE and f"`{item}`" in FLAT, item
    for item in ("readable", "registered", "manifest", "paused", "budget_used_today"):
        assert f"`{item}`" in FLAT, item
    assert (
        '"test login off"' in CODE and "`test login off`\n(the test login ended" in PAGE
    )
    assert (
        "`console_emergency_disabled`" in PAGE
        and "console_emergency_disabled" in str(KEYLESS_ACTIONS)
    )


def test_the_order_of_the_checks_puts_held_before_a_console_that_is_off():
    first = FLAT.split("1. the kernel is not held", 1)[1][:140]
    assert "`held`" in first and "`console off`" in first
    code = (ROOT / "core" / "kernel" / "console_api.py").read_text()
    assert code.index("if self._held():") < code.index('if not settings["enabled"]:')


def test_no_file_of_the_change_says_the_banned_phrase():
    for path in (
        "core/kernel/console_api.py",
        "core/kernel/data_plane/console_sessions.py",
        "core/kernel/data_plane/audit_reader.py",
        "docs/CONSOLE_API.md",
        "tests/test_console_api.py",
        "tests/test_console_api_load.py",
    ):
        assert "no" + " longer" not in (ROOT / path).read_text(), path


def test_the_names_of_the_files_and_variables_are_the_codes():
    assert api.RUN_DIR_ENV == "NGARI_CONSOLE_RUN_DIR" and api.GROUP_ENV in PAGE
    assert (
        api.DEFAULT_RUN_DIR == "/run/ns-bos/console"
        and api.SOCKET_NAME == "kernel.sock"
    )
    assert api.RUN_DIR_ENV in PAGE and api.DEFAULT_RUN_DIR in PAGE
    assert "| 0710 |" in PAGE and "| 0660 |" in PAGE


def test_the_entries_the_service_writes_are_documented_mapped_and_keyed():
    written = set(re.findall(r'"(console_[a-z_]+)"(?!:)', CODE))
    written -= {"console_hello", "console_banner", "console_off"}
    assert written == {
        "console_started", "console_stopped", "console_refused",
        "console_session_opened", "console_session_refused",
        "console_session_closed", "console_reads", "console_export",
        "console_audit_verified", "console_test_login",
    }  # fmt: skip
    audit = (ROOT / "docs" / "AUDIT_LOG.md").read_text()
    export = (ROOT / "docs" / "AUDIT_EXPORT.md").read_text()
    for action in written:
        assert f"`{action}`" in PAGE, action
        assert f"| `{action}` | kernel" in audit, action
        assert action in ocsf.MAPPINGS and f"| `{action}` |" in export
        assert action not in KEYLESS_ACTIONS


def test_the_page_says_no_method_writes_governed_state():
    assert "None of them changes governed state" in FLAT
    assert "No method takes a signature or a confirm" in FLAT
    assert "The one PIN the API takes is the test login's" in FLAT
    for action in ("write_pointer", "stage_cas", "import_crl", "write_roles"):
        assert action not in CODE


def test_the_page_follows_the_house_style():
    for mark in ("\u2014", "\u2013"):
        assert mark not in PAGE
    banned = [
        "leverage",
        "navigate",
        "robust",
        "seamless",
        "foster",
        "delve",
        "landscape",
        "tapestry",
        "vibrant",
        "nestled",
        "underscore",
        "harness",
        "unleash",
        "unlock",
        "elevate",
        "empower",
        "streamline",
        "pivotal",
        "paradigm",
        "holistic",
        "synergy",
        "ecosystem",
        "journey",
        "realm",
        "sphere",
        "arena",
        "fabric",
        "beacon",
        "cornerstone",
        "testament",
    ]
    for word in banned:
        assert not re.search(rf"\b{word}\b", PAGE, re.IGNORECASE), word
    for claim in ("compliant", "certified", "validated"):
        assert claim not in PAGE.lower().replace(
            "no compliance and no fips validation", ""
        )


def test_the_readme_security_and_known_limitations_name_the_page():
    readme = (ROOT / "README.md").read_text()
    assert "[`docs/CONSOLE_API.md`](docs/CONSOLE_API.md)" in readme
    assert "docs/CONSOLE_API.md" in (ROOT / "SECURITY.md").read_text()
    assert "docs/CONSOLE_API.md" in (ROOT / "KNOWN_LIMITATIONS.md").read_text()


def test_the_page_describes_the_fields_of_the_overview_agents_and_approvals():
    text = section("Methods").split("### Fields of", 1)[1].split("\n### ", 1)[0]
    flat = " ".join(text.split())
    for field in (
        "version", "node", "manifest_sha256", "signed_at", "not_after",
        "agent_type", "tools", "sponsor", "suspended", "trip", "agent", "reason",
        "since", "limit", "count", "value", "task", "change_sha256", "class",
        "summary", "summary_ascii", "derived", "expires_at", "signatures",
        "signature_verifies", "unread", "models", "limits", "detail", "name",
    ):  # fmt: skip
        assert f"`{field}`" in flat, field
    assert "signers" not in flat
    assert "At most 200 are listed" in flat and api.LIST_MAX == 200
    assert "kept 5 seconds" in flat
    assert "Every console role reads all of it" in flat
    assert '"pending changes", self._pending_changes, 5.0' in CODE
    for reason in (
        "not found", "digest", "consumed", "withdrawn", "held", "expired", "node",
        "stale", "understated", "preview", "timer", "ops", "malformed", "unreadable",
        "not named", "not pinned", "signature", "changed",
    ):  # fmt: skip
        assert f"`{reason}`" in flat, reason
    assert "is refused `busy`" in flat and "A request that fails one is listed" in flat
    assert "never text from an exception or a path" in flat
    assert "does not check the certificate's chain, dates, key strength" in flat
    assert "no withdraw mark closes" in flat and "named by the id alone" in flat
    assert "`approvals.pending_omitted` counts the rest, and is `null`" in flat
    assert "at most 400 names and 4 MiB of files are read" in flat
    assert api.READ_ATTEMPTS == 400 and api.READ_BYTES == 4 * 1024 * 1024
    assert "the two can differ" in flat
