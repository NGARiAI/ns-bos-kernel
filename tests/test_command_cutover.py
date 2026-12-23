"""A pin, a card check, a role change and a reactivation count only with a MAC
once the store has cut over for that action: at its first line that carries
one, or at the `command_entries_keyed` entry the kernel writes at its first
start on this version. A line from before it counts as written; after it a line
with no MAC counts for nothing and fails `audit verify`, and a MAC an earlier
line carried counts once (docs/AUDIT_LOG.md, KNOWN_LIMITATIONS.md)."""

import hashlib
import importlib
import io
import json
import re
import types

import pytest

from core.kernel import posture
from core.kernel.data_plane import (
    ALWAYS_KEYED,
    COMMAND_ENTRIES_KEYED,
    ReplacedAuditKey,
    SovereignDataPlane,
    _check_appended,
    _last_entry,
    _write_entry,
    append_audit,
    audit_cli,
    check_audit_chain,
    command_entries,
    export,
    export_check,
    keys_cli,
    ocsf,
    pinning,
    scan_audit_chain,
)
from core.kernel.data_plane import console_settings as cs

KEY = bytes(range(32))
OTHER = bytes(range(1, 33))
FP = "ab" * 32
FP2 = "cd" * 32
PINNED = {"name": "U", "fingerprint": FP, "possession": "checked"}
CHECKED = {"fingerprint": FP, "possession": "checked", "factory_pin": "not accepted"}
GRANT = {"from": [], "to": ["admin"]}
REMOVE = {"from": ["admin"], "to": []}
FIRST = {"to_version": 1, "from_version": 0, "version_sha256": "c" * 64}


def forge(store, action, resource, details, key=None, actor="x"):
    """Append an entry that chains to the log's last, written the way a
    person with a hand on the file writes it (append_audit refuses some of
    these)."""
    log = store / "audit" / "sovereign_audit.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a+b") as f:
        _end, prev, _terminated = _last_entry(f)
        _write_entry(f, prev, action, actor, resource, details, key)
    return log


@pytest.fixture
def store(tmp_path):
    return tmp_path / "sovereign"


def counted(store, key=KEY):
    return [e["action"] for e in command_entries.counted(cs.audit_entries(store, key))]


# -- the marker ------------------------------------------------------------------------------


@pytest.fixture
def started(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    plane = SovereignDataPlane(str(tmp_path / "data" / "sovereign"))
    return plane, tmp_path / "data" / "sovereign"


def _markers(store):
    log = store / "audit" / "sovereign_audit.log"
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if e["action"] == COMMAND_ENTRIES_KEYED]


def test_the_kernel_writes_command_entries_keyed_once_per_log(started, monkeypatch):
    plane, store = started
    (marker,) = _markers(store)
    assert marker["actor"] == "system" and marker["resource"] == "audit"
    assert marker["details"] == {
        "actions": sorted(command_entries.KEYED_COMMAND_ACTIONS),
        "card_proofs": True,
    }
    assert "mac" in marker
    SovereignDataPlane(str(store))
    SovereignDataPlane(str(store))
    assert len(_markers(store)) == 1  # not written again
    assert (
        check_audit_chain(store / "audit" / "sovereign_audit.log", plane._audit_mac_key)
        is None
    )


def _restart_log(plane, store, *entries):
    """The plane's log emptied and given these entries, then the plane asked
    to write its marker as at a start."""
    log = store / "audit" / "sovereign_audit.log"
    log.unlink()
    for action, details, key in entries:
        forge(store, action, "audit", details, key)
    plane._audit_command_entries_keyed()
    return [e for e in _markers(store)]


def test_a_marker_under_another_key_does_not_stop_a_new_one(started):
    plane, store = started
    four = {"actions": sorted(command_entries.KEYED_COMMAND_ACTIONS)}
    assert len(_restart_log(plane, store, (COMMAND_ENTRIES_KEYED, four, OTHER))) == 2


def test_a_marker_with_no_mac_does_not_stop_a_new_one(started):
    plane, store = started
    four = {"actions": sorted(command_entries.KEYED_COMMAND_ACTIONS)}
    assert len(_restart_log(plane, store, (COMMAND_ENTRIES_KEYED, four, None))) == 2


def test_a_marker_that_lists_fewer_actions_does_not_stop_a_new_one(started):
    plane, store = started
    key = plane._audit_mac_key
    three = {"actions": ["roles_changed", "operator_pinned", "operator_reactivated"]}
    assert len(_restart_log(plane, store, (COMMAND_ENTRIES_KEYED, three, key))) == 2


def test_a_marker_that_lists_all_four_and_more_is_not_written_again(started):
    plane, store = started
    key = plane._audit_mac_key
    more = {
        "actions": [*sorted(command_entries.KEYED_COMMAND_ACTIONS), "esignature"],
        "card_proofs": True,
    }
    assert len(_restart_log(plane, store, (COMMAND_ENTRIES_KEYED, more, key))) == 1


def test_a_marker_under_the_key_that_lists_all_four_is_not_written_again(started):
    plane, store = started
    key = plane._audit_mac_key
    four = {
        "actions": sorted(command_entries.KEYED_COMMAND_ACTIONS),
        "card_proofs": True,
    }
    assert len(_restart_log(plane, store, (COMMAND_ENTRIES_KEYED, four, key))) == 1


def test_a_marker_that_does_not_require_card_proofs_does_not_stop_a_new_one(started):
    plane, store = started
    key = plane._audit_mac_key
    older = {"actions": sorted(command_entries.KEYED_COMMAND_ACTIONS)}
    found = _restart_log(plane, store, (COMMAND_ENTRIES_KEYED, older, key))
    assert [m["details"].get("card_proofs") for m in found] == [None, True]
    assert command_entries.requires_proofs(found[1])
    assert not command_entries.requires_proofs(found[0])
    # a marker that says it and carries no MAC requires nothing
    bare = {k: v for k, v in found[1].items() if k != "mac"}
    assert not command_entries.requires_proofs(bare)
    # and the same marker, said false or as another type, requires nothing
    for value in (False, "true", 1):
        odd = {**found[1], "details": {**found[1]["details"], "card_proofs": value}}
        assert not command_entries.requires_proofs(odd)


def test_the_marker_is_always_keyed_and_the_kernel_alone_writes_it(started):
    plane, _store = started
    assert COMMAND_ENTRIES_KEYED in ALWAYS_KEYED
    with pytest.raises(ValueError):
        plane.record(COMMAND_ENTRIES_KEYED, "x", "audit", {})


def test_command_entries_keyed_without_a_mac_fails_verify(started):
    plane, store = started
    log = forge(store, COMMAND_ENTRIES_KEYED, "audit", {"actions": ["roles_changed"]})
    reason = check_audit_chain(log, plane._audit_mac_key)
    assert reason is not None and "(command_entries_keyed) has no MAC" in reason


def test_a_marker_with_no_mac_cuts_over_nothing(store):
    forge(
        store, COMMAND_ENTRIES_KEYED, "audit",
        {"actions": sorted(command_entries.KEYED_COMMAND_ACTIONS)},
    )  # fmt: skip
    forge(store, "operator_pinned", "u", PINNED)
    assert counted(store, None) == [COMMAND_ENTRIES_KEYED, "operator_pinned"]
    assert counted(store) == [COMMAND_ENTRIES_KEYED, "operator_pinned"]


def test_a_keyed_marker_cuts_over_each_action_it_lists(store):
    forge(
        store, COMMAND_ENTRIES_KEYED, "audit", {"actions": ["roles_changed", "x"]}, KEY
    )
    forge(store, "operator_pinned", "u", PINNED)
    forge(store, "roles_changed", "u", GRANT)
    assert counted(store) == [COMMAND_ENTRIES_KEYED, "operator_pinned"]


# -- verify ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "action,details",
    [
        ("operator_pinned", PINNED),
        ("operator_card_checked", CHECKED),
        ("roles_changed", GRANT),
        ("operator_reactivated", {}),
    ],
)
def test_a_no_mac_line_after_the_marker_fails_verify_and_counts_for_nothing(
    started, action, details
):
    plane, store = started
    key = plane._audit_mac_key
    log = forge(store, action, "u", details)
    reason = check_audit_chain(log, key)
    assert reason is not None
    assert f"({action}) has no MAC after keyed entries of its kind" in reason
    assert scan_audit_chain(log, key)[0] == reason
    assert action not in [
        e["action"] for e in command_entries.counted(cs.audit_entries(store, key))
    ]


def test_a_no_mac_card_check_after_the_marker_fails_verify(started):
    plane, store = started
    log = forge(store, "operator_card_checked", "u", CHECKED)
    assert "has no MAC" in check_audit_chain(log, plane._audit_mac_key)
    assert (
        pinning.View(store, mac_key=plane._audit_mac_key).possession_checked("u", FP)
        is False
    )


def test_a_no_mac_card_check_before_the_marker_verifies_and_counts(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    store = tmp_path / "data" / "sovereign"
    forge(store, "operator_pinned", "u", {**PINNED, "possession": "not checked"})
    forge(store, "operator_card_checked", "u", CHECKED)
    plane = SovereignDataPlane(str(store))
    log = store / "audit" / "sovereign_audit.log"
    assert check_audit_chain(log, plane._audit_mac_key) is None
    assert pinning.View(store, mac_key=plane._audit_mac_key).possession_checked("u", FP)


def test_an_upgraded_store_keeps_its_keyless_operators(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    store = tmp_path / "data" / "sovereign"
    forge(store, "operator_pinned", "u", PINNED)
    forge(store, "roles_changed", "u", GRANT)
    forge(store, "operator_reactivated", "u", {})
    plane = SovereignDataPlane(str(store))
    key = plane._audit_mac_key
    log = store / "audit" / "sovereign_audit.log"
    assert check_audit_chain(log, key) is None
    view = pinning.View(store, mac_key=key)
    assert view.possession_checked("u", FP) and view.admin_since("u") is not None


def test_adopt_legacy_does_not_count_pre_key_command_entries(store):
    for action, details in (
        ("operator_pinned", PINNED), ("operator_card_checked", CHECKED),
        ("roles_changed", GRANT), ("operator_reactivated", {}),
    ):  # fmt: skip
        log = forge(store, action, "u", details)
    reason, chain = scan_audit_chain(log, KEY)
    assert reason is None and chain.unkeyed == 0 and chain.cut == frozenset()


def test_a_keyed_line_cuts_over_its_own_action_in_the_check(store):
    forge(store, "operator_pinned", "u", PINNED)  # before: fine
    forge(store, "operator_pinned", "u", {**PINNED, "name": "V"}, KEY)
    log = forge(store, "operator_card_checked", "u", CHECKED)  # its action is not cut
    assert check_audit_chain(log, KEY) is None
    log = forge(store, "operator_pinned", "u", {**PINNED, "name": "W"})
    assert check_audit_chain(log, KEY) == (
        "entry 4 (operator_pinned) has no MAC after keyed entries of its kind"
    )


def test_a_line_with_a_bad_mac_does_not_cut_over_the_check(store):
    forge(store, "operator_pinned", "u", PINNED, OTHER)
    log = forge(store, "roles_changed", "u", GRANT)
    reason = check_audit_chain(log, KEY)
    assert reason == "entry 1 has a bad MAC"
    # and the line after it is judged on its own once the first is gone
    log.write_text(log.read_text().split("\n", 1)[1])
    assert "no MAC after keyed entries of its kind" not in str(
        check_audit_chain(log, None)
    )


def test_a_check_without_a_key_does_not_apply_the_cut_over(store):
    forge(store, "operator_pinned", "u", PINNED, KEY)
    log = forge(store, "operator_pinned", "u", PINNED)
    assert check_audit_chain(log, None) is None


def test_the_cut_over_survives_a_resumed_check(store):
    log = forge(store, "operator_pinned", "u", PINNED, KEY)
    reason, mark = _check_appended(log, KEY, None)
    assert reason is None and mark is not None
    forge(store, "operator_pinned", "u", PINNED)
    reason, _mark = _check_appended(log, KEY, mark)
    assert reason is not None and "has no MAC after keyed entries of its kind" in reason
    assert mark[2].cut == {"operator_pinned"}  # the saved state was not changed


# -- what counts -----------------------------------------------------------------------------


def test_a_no_mac_pin_after_a_keyed_pin_counts_for_nothing(store):
    forge(store, "operator_pinned", "u", PINNED, KEY)
    forge(store, "operator_pinned", "v", {**PINNED, "fingerprint": FP2})
    view = pinning.View(store, mac_key=KEY)
    assert ("u", FP) in view.pins and ("v", FP2) not in view.pins
    assert not view.possession_checked("v", FP2)


def test_a_no_mac_pin_before_a_keyed_pin_counts(store):
    forge(store, "operator_pinned", "v", {**PINNED, "fingerprint": FP2})
    forge(store, "operator_pinned", "u", PINNED, KEY)
    view = pinning.View(store, mac_key=KEY)
    assert ("v", FP2) in view.pins and view.possession_checked("v", FP2)


def test_a_keyed_pin_does_not_cut_over_card_checks(store):
    forge(store, "operator_pinned", "u", {**PINNED, "possession": "not checked"}, KEY)
    forge(store, "operator_card_checked", "u", CHECKED)
    forge(store, "roles_changed", "u", GRANT)
    view = pinning.View(store, mac_key=KEY)
    assert view.possession_checked("u", FP)
    assert view.admin_since("u") is not None


def test_a_forged_mac_field_does_not_cut_over_under_the_key(store):
    forge(store, "operator_pinned", "u", PINNED, OTHER)  # a MAC that does not check
    forge(store, "operator_pinned", "v", {**PINNED, "fingerprint": FP2})
    view = pinning.View(store, mac_key=KEY)
    assert ("u", FP) not in view.pins and ("v", FP2) in view.pins


def test_a_copied_keyed_pin_neither_counts_nor_denies(store):
    log = forge(store, "operator_pinned", "u", PINNED, KEY)
    first = log.read_text()
    forge(store, "operator_pinned", "u", {**PINNED, "name": "Later"}, KEY)
    with open(log, "a") as f:
        f.write(first)  # the first line again, byte for byte
    view = pinning.View(store, mac_key=KEY)
    assert view.pin_index[("u", FP)] == 1  # the later line, not the copy
    assert view.pin_info[("u", FP)][1]["name"] == "Later"
    assert counted(store).count("operator_pinned") == 2


def test_a_copied_keyed_grant_does_not_restore_a_removed_admin(store):
    log = forge(store, "roles_changed", "u", GRANT, KEY)
    grant = log.read_text()
    forge(store, "roles_changed", "u", REMOVE, KEY)
    with open(log, "a") as f:
        f.write(grant)
    assert pinning.View(store, mac_key=KEY).admin_since("u") is None


def test_a_no_mac_removal_after_the_cut_over_denies_nothing(store):
    forge(store, "roles_changed", "u", GRANT, KEY)
    forge(store, "roles_changed", "u", REMOVE)
    assert pinning.View(store, mac_key=KEY).admin_since("u") is not None


def test_a_no_mac_line_naming_a_record_first_after_the_cut_over_denies_nothing(store):
    forge(store, "operator_pinned", "u", {**PINNED, "pinning_sha256": "1" * 64}, KEY)
    forge(store, "operator_pinned", "u", {**PINNED, "pinning_sha256": "2" * 64})
    forge(store, "roles_changed", "u", {**GRANT, "grant_sha256": "3" * 64})
    named = pinning.View(store, mac_key=KEY).named
    assert ("pin", "u", "2" * 64) not in named
    assert named[("pin", "u", "1" * 64)] == 0


def test_a_pin_under_an_audit_key_the_store_lost_counts_for_nothing(store):
    forge(store, "operator_pinned", "u", PINNED, OTHER)
    assert ("u", FP) not in pinning.View(store, mac_key=KEY).pins
    assert counted(store) == []


def test_positions_are_those_of_the_entries_given(store):
    forge(store, "operator_pinned", "u", PINNED, KEY)
    forge(store, "operator_pinned", "v", {**PINNED, "fingerprint": FP2})
    forge(store, "roles_changed", "u", GRANT, KEY)
    view = pinning.View(store, mac_key=KEY)
    assert view.roles["u"][0].index == 2


def test_the_first_console_version_is_read_whatever_the_cut_over(store):
    forge(store, "operator_pinned", "u", PINNED, KEY)
    forge(store, "change_applied", "console", FIRST, KEY)
    assert pinning.View(store, mac_key=KEY).first == 1


# -- the shared filter -----------------------------------------------------------------------


def test_the_filter_gives_each_verdict(store):
    cut = command_entries.Cut()
    keyed = {"action": "roles_changed", "mac": "a" * 64, "details": {}}
    assert (
        cut.step({"action": "roles_changed", "details": {}}) == command_entries.COUNTS
    )
    assert cut.step(keyed) == command_entries.COUNTS
    assert cut.step(dict(keyed)) == command_entries.COPY
    assert (
        cut.step({"action": "roles_changed", "details": {}}) == command_entries.KEYLESS
    )
    assert (
        cut.step({"action": "operator_pinned", "details": {}}) == command_entries.COUNTS
    )
    assert cut.step({**keyed, "mac": ["a"]}) == command_entries.COPY
    assert cut.step({"action": "esignature", "details": {}}) == command_entries.COUNTS


def _spy(monkeypatch):
    """The actions the filter is asked about, in either copy of the module
    (the kernel's readers import it flat, the data plane's by package)."""
    seen = []
    for name in (
        "core.kernel.data_plane.command_entries",
        "data_plane.command_entries",
    ):
        cls = importlib.import_module(name).Cut
        real = cls.step

        def step(self, entry, real=real):
            seen.append(entry.get("action"))
            return real(self, entry)

        monkeypatch.setattr(cls, "step", step)
    return seen


def test_pinning_view_reads_through_the_shared_filter(store, monkeypatch):
    forge(store, "operator_pinned", "u", PINNED, KEY)
    seen = _spy(monkeypatch)
    pinning.View(store, mac_key=KEY)
    assert seen == ["operator_pinned"]


# what the proofs of a view's lines came to: none were judged
NO_VERDICTS = types.SimpleNamespace(proof_verdicts={})


def test_posture_reads_cards_through_the_shared_filter(monkeypatch):
    seen = _spy(monkeypatch)
    entries = [
        {"action": "operator_certificate_found", "resource": "u", "details": {"fingerprint": FP}},
        {"action": "operator_card_checked", "resource": "u", "details": CHECKED},
    ]  # fmt: skip
    assert posture._unchecked_cards(entries, NO_VERDICTS) == []
    assert seen == ["operator_certificate_found", "operator_card_checked"]


def test_posture_unchecked_cards_ignores_a_line_that_does_not_count():
    found = {
        "action": "operator_certificate_found",
        "resource": "u",
        "details": {"fingerprint": FP},
    }
    keyed = {
        "action": "operator_card_checked",
        "resource": "v",
        "mac": "a" * 64,
        "details": {"fingerprint": "e" * 64, "possession": "checked"},
    }
    late = {"action": "operator_card_checked", "resource": "u", "details": CHECKED}
    assert posture._unchecked_cards([found, keyed, late], NO_VERDICTS) == [("u", FP)]
    assert posture._unchecked_cards([found, late], NO_VERDICTS) == []


def test_verify_export_reads_through_the_shared_filter(tmp_path, monkeypatch):
    seen = _spy(monkeypatch)
    _export(
        tmp_path,
        [("operator_pinned", PINNED, True), ("operator_pinned", PINNED, False)],
    )
    assert seen == ["operator_pinned", "operator_pinned"]


# -- verify-export ---------------------------------------------------------------------------


def _export(tmp_path, lines):
    """The output of `audit verify-export` for an export of entries chained in
    order: (action, details, keyed) each. The check cannot read a MAC, so a
    keyed line carries any 64 hex digits."""
    prev, entries = GENESIS, []
    for number, (action, details, keyed) in enumerate(lines, 1):
        entry = {
            "timestamp": "2026-01-01T00:00:00.123456+00:00", "action": action,
            "actor": "x", "resource": "u", "details": details, "hash": "",
            "prev_hash": prev,
        }  # fmt: skip
        if keyed:
            entry["mac"] = hashlib.sha256(str(number).encode()).hexdigest()
        entry["hash"] = SovereignDataPlane._entry_hash(entry)
        prev = entry["hash"]
        entries.append(entry)
    path = tmp_path / "export.json"
    path.write_bytes(
        b"".join(m.split(b"\xef\xbb\xbf", 1)[1] + b"\n"
                 for n, e in enumerate(entries, 1) for m in [export.message(e, n, "node-1")])
    )  # fmt: skip
    out, err = io.StringIO(), io.StringIO()
    export_check.run(str(path), out, err, no_anchor=True)
    return out.getvalue()


def _found(out):
    return re.findall(r"^finding keyless_command: entry (\d+)$", out, re.MULTILINE)


GENESIS = "0" * 64


def test_verify_export_reports_a_keyless_command_entry_after_a_keyed_one(tmp_path):
    out = _export(
        tmp_path,
        [
            ("operator_pinned", PINNED, False),
            ("operator_pinned", PINNED, True),
            ("operator_pinned", PINNED, False),
            ("roles_changed", GRANT, False),
        ],
    )
    assert _found(out) == ["3"] and "findings: keyless_command 1" in out


def test_verify_export_reports_a_keyless_line_after_the_marker(tmp_path):
    marker = {"actions": sorted(command_entries.KEYED_COMMAND_ACTIONS)}
    out = _export(
        tmp_path,
        [
            (COMMAND_ENTRIES_KEYED, marker, True),
            ("roles_changed", GRANT, False),
            ("operator_card_checked", CHECKED, True),
            ("operator_reactivated", {}, False),
        ],
    )
    assert _found(out) == ["2", "4"]


def test_verify_export_does_not_count_a_marker_with_no_mac(tmp_path):
    marker = {"actions": sorted(command_entries.KEYED_COMMAND_ACTIONS)}
    out = _export(
        tmp_path,
        [(COMMAND_ENTRIES_KEYED, marker, False), ("roles_changed", GRANT, False)],
    )
    assert _found(out) == []


def test_verify_export_reads_an_export_with_no_marker_as_before(tmp_path):
    out = _export(
        tmp_path,
        [("operator_pinned", PINNED, False), ("roles_changed", GRANT, False)],
    )
    assert _found(out) == [] and "findings" not in out


def test_verify_export_holds_only_what_the_rule_reads():
    check = export_check._Check(export_check.Report(), False, None)
    entry = {
        "action": "operator_pinned", "mac": "a" * 64, "actor": "x" * 5000,
        "details": {"name": "n" * 5000},
    }  # fmt: skip
    check._command_line(entry, 1)
    check._command_line({"action": "operator_pinned", "mac": "b" * 5000}, 2)
    check._command_line({"action": ["operator_pinned"]}, 3)
    check._command_line({"action": "esignature", "mac": "c" * 64}, 4)
    assert check.commands == {
        1: ("operator_pinned", True, "a" * 64, ()),
        2: ("operator_pinned", True, None, ()),
    }
    marker = {"action": COMMAND_ENTRIES_KEYED, "mac": "d" * 64,
              "details": {"actions": ["roles_changed", "x"]}}  # fmt: skip
    check._command_line(marker, 5)
    assert check.commands[5] == (
        COMMAND_ENTRIES_KEYED,
        True,
        "d" * 64,
        ("roles_changed",),
    )


def test_verify_export_reports_the_command_limit_under_its_own_word(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(export_check, "COMMAND_LIMIT", 2)
    lines = [("operator_pinned", PINNED, i == 1) for i in range(3)]
    out = _export(tmp_path, lines)
    assert "findings: command_limit 1" in out and "claim" not in out
    assert (
        _found(out) == []
    )  # the lines it holds are judged: none is keyless after a keyed
    out = _export(tmp_path, lines[:2])
    assert "command_limit" not in out


def test_verify_export_orders_by_entry_number_not_by_arrival(tmp_path):
    check = export_check._Check(export_check.Report(), False, None)
    for number, keyed in ((3, False), (1, True)):
        entry = {"action": "roles_changed", "details": {}}
        if keyed:
            entry["mac"] = "a" * 64
        check._command_line(entry, number)
    check._keyless_commands()
    assert check.report.details == [(export_check.KEYLESS_COMMAND, "entry", 3, 0)]


# -- the readers that look at the log --------------------------------------------------------


def test_the_marker_maps_to_an_event():
    event = ocsf.to_ocsf(
        {
            "timestamp": "2026-01-01T00:00:00+00:00", "action": COMMAND_ENTRIES_KEYED,
            "actor": "system", "resource": "audit",
            "details": {"actions": ["roles_changed"]}, "hash": "a" * 64,
            "prev_hash": "0" * 64, "mac": "b" * 64,
        },
        sequence=1,
    )  # fmt: skip
    assert event["class_uid"] == 1008 and event["status_id"] == 1


def test_the_settings_reader_loads_the_marker(store):
    forge(store, COMMAND_ENTRIES_KEYED, "audit", {"actions": ["roles_changed"]}, KEY)
    assert [e["action"] for e in cs.audit_entries(store, KEY)] == [
        COMMAND_ENTRIES_KEYED
    ]


# -- the first-start race --------------------------------------------------------------------


def test_a_keyless_command_entry_is_refused_beside_a_keyed_line(store):
    log = forge(store, "operator_card_checked", "u", CHECKED, KEY)
    before = log.read_bytes()
    for action in command_entries.KEYED_COMMAND_ACTIONS:
        with pytest.raises(ReplacedAuditKey):
            append_audit(log, action, "x", "u", {})
    assert log.read_bytes() == before


def test_a_keyless_entry_of_another_action_is_not_refused(store):
    log = forge(store, "operator_card_checked", "u", CHECKED, KEY)
    append_audit(log, "operator_pin_refused", "x", "u", {"reason": "possession"})
    assert log.read_text().count("operator_pin_refused") == 1


def test_a_keyless_command_entry_is_written_when_no_keyed_line_is_near(store):
    log = forge(store, "operator_pinned", "u", PINNED)
    append_audit(log, "roles_changed", "x", "u", GRANT)
    assert check_audit_chain(log, None) is None


def test_a_keyed_command_entry_is_written_beside_keyed_lines(store):
    log = forge(store, "operator_card_checked", "u", CHECKED, KEY)
    append_audit(log, "roles_changed", "x", "u", GRANT, KEY)
    assert check_audit_chain(log, KEY) is None


def test_the_window_for_the_race_is_the_last_64_kib(store):
    log = forge(store, "operator_card_checked", "u", CHECKED, KEY)
    for _ in range(80):
        forge(store, "operator_pin_refused", "u", {"reason": "x" * 1000})
    append_audit(
        log, "roles_changed", "x", "u", GRANT
    )  # the keyed line is out of the window


def test_a_command_started_before_the_kernel_writes_keyed_after_one_reload(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    store = tmp_path / "data" / "sovereign"
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    entries = keys_cli.CommandEntries(store, env, None)
    real = entries._reload
    calls = []

    def reload():
        calls.append(1)
        if len(calls) == 1:
            SovereignDataPlane(str(store))  # the kernel starts, the key stays unread
            return
        real()

    monkeypatch.setattr(entries, "_reload", reload)
    entries.append("roles_changed", "local", "u", GRANT)
    assert len(calls) == 2
    log = store / "audit" / "sovereign_audit.log"
    last = json.loads(log.read_text().splitlines()[-1])
    assert last["action"] == "roles_changed" and "mac" in last
    assert check_audit_chain(log, audit_cli._mac_key(store, env)) is None
