"""Console settings: versions backed by audit entries, the pointer, the lock,
the node id and the emergency disable (docs/CHANGE_REQUESTS.md)."""

import json
import os
import stat
import threading

import pytest
from change_site import CERT_A, CERT_B, Site, setop
from pin_login_values import op_value, stored

from core.kernel import NSBOSKernel
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane import node_id
from core.kernel.data_plane.changes import ChangeError, apply_ops, derive


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


# -- node id ---------------------------------------------------------------------------


def test_the_node_id_is_16_random_bytes_made_once(tmp_path):
    store = tmp_path / "sovereign"
    seen = []
    node, made = node_id.ensure_node(store, seen.append)
    assert made and seen == [node] and len(node) == 32 and int(node, 16) >= 0
    path = node_id.node_path(store)
    assert path.stat().st_mode & 0o777 == 0o600
    assert node_id.ensure_node(store, seen.append) == (node, False)
    assert seen == [node]
    assert json.loads(path.read_text()) == {"version": 1, "node": node}


def test_an_unreadable_node_file_is_an_error_and_no_new_id_is_made(tmp_path):
    store = tmp_path / "sovereign"
    store.mkdir()
    node_id.node_path(store).write_text('{"version": 1, "node": "zz"}')
    with pytest.raises(node_id.NodeIdError):
        node_id.ensure_node(store)
    assert json.loads(node_id.node_path(store).read_text())["node"] == "zz"


def test_a_node_path_that_cannot_be_read_is_an_error_and_no_new_id_is_made(tmp_path):
    store = tmp_path / "sovereign"
    store.mkdir()
    node_id.node_path(store).mkdir()  # read as a file it fails, not as missing
    with pytest.raises(node_id.NodeIdError, match="cannot be read"):
        node_id.read_node(store)
    seen = []
    with pytest.raises(node_id.NodeIdError, match="cannot be read"):
        node_id.ensure_node(store, seen.append)
    assert seen == [] and node_id.node_path(store).is_dir()


def test_a_node_file_that_appears_while_the_id_is_made_is_kept_and_refused(tmp_path):
    store = tmp_path / "sovereign"
    other = "ab" * 16

    def appears(node):
        node_id.node_path(store).write_text(
            json.dumps({"version": 1, "node": other}) + "\n"
        )

    store.mkdir()
    with pytest.raises(node_id.NodeIdError, match="appeared while it was being made"):
        node_id.ensure_node(store, appears)
    assert node_id.read_node(store) == other


def test_a_failed_record_leaves_no_node_file(tmp_path):
    store = tmp_path / "sovereign"

    def refuse(node):
        raise OSError("disk full")

    with pytest.raises(OSError):
        node_id.ensure_node(store, refuse)
    assert not node_id.node_path(store).exists()


def test_the_kernel_makes_its_node_id_at_first_start_and_records_it(
    soft_card, tmp_path, monkeypatch
):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    kernel.start()
    try:
        store = kernel.data_plane.data_dir
        node = node_id.read_node(store)
        log = (store / "audit" / "sovereign_audit.log").read_text()
        created = [json.loads(x) for x in log.splitlines() if "node_id_created" in x]
        assert [e["resource"] for e in created] == [node]
        kernel.stop()
        kernel2 = NSBOSKernel()
        kernel2.start()
        assert node_id.read_node(store) == node
        log = (store / "audit" / "sovereign_audit.log").read_text()
        assert log.count("node_id_created") == 1
        kernel2.stop()
    finally:
        kernel.stop()


# -- versions --------------------------------------------------------------------------


def test_no_version_file_means_off(site):
    base = site.in_force()
    assert base.number == 0 and base.record is None
    assert cs.effective(base.settings)["enabled"] is False
    assert cs.console_roles(base.settings) == {}
    assert not cs.version_numbers(site.store)


def test_a_version_is_backed_by_its_audit_entry_and_hash(site):
    change, done = site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    base = site.in_force()
    assert base.number == 1 and base.sha == done["version_sha256"]
    (entry,) = site.entries("change_applied")
    assert (
        entry["details"]["version_sha256"] == base.sha and entry["resource"] == change
    )
    path = cs.version_path(site.store, 1)
    assert path.stat().st_mode & 0o777 == 0o600
    assert cs.read_pointer(site.store) == 1


def test_a_version_without_its_audit_entry_is_set_aside(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    stray = {
        "version": 1, "number": 2, "change": None, "from_version": 1,
        "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0,
        "settings": {"console": {"enabled": True}},
    }  # fmt: skip
    cs.version_path(site.store, 2).write_bytes(cs.version_bytes(stray))
    site.engine.recover()
    assert cs.version_numbers(site.store) == [1]
    assert any(".set-aside-" in n for n in os.listdir(cs.versions_dir(site.store)))
    assert site.in_force().number == 1


def test_a_filesystem_with_no_hard_links_is_refused_and_leaves_nothing(
    tmp_path, monkeypatch
):
    import errno

    def no_links(src, dst, **kw):
        raise OSError(errno.EPERM, "no hard links here")

    monkeypatch.setattr(os, "link", no_links)
    path = tmp_path / "file"
    with pytest.raises(OSError):
        cs.write_atomic(path, b"one", exclusive=True)
    assert os.listdir(tmp_path) == []


def test_a_version_whose_file_differs_from_its_entry_is_kept_where_it_is(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    record, _ = cs.read_version_file(site.store, 1)
    record["settings"]["console"]["enabled"] = True
    cs.version_path(site.store, 1).write_bytes(cs.version_bytes(record))
    site.engine.recover()
    assert cs.version_numbers(site.store) == [1]
    with pytest.raises(cs.SettingsError):
        site.in_force()


def test_a_version_whose_file_differs_from_its_entry_is_not_in_force(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    record, _ = cs.read_version_file(site.store, 1)
    record["settings"]["console"]["enabled"] = True
    cs.version_path(site.store, 1).write_bytes(cs.version_bytes(record))
    with pytest.raises(cs.SettingsError):
        site.in_force()


def test_a_keyless_line_named_change_applied_makes_no_version(site):
    log = site.store / "audit" / "sovereign_audit.log"
    forged = {"timestamp": "2026-01-01T00:00:00+00:00", "action": "change_applied",
              "actor": "x", "resource": "0" * 16, "details": {"to_version": 1, "version_sha256": "0" * 64},
              "hash": "0" * 64, "prev_hash": "0" * 64}  # fmt: skip
    with open(log, "a") as f:
        f.write(json.dumps(forged) + "\n")
    assert site.in_force().number == 0


def test_the_pointer_is_finished_after_an_entry_with_no_switch(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    os.unlink(cs.current_path(site.store))
    site.engine.recover()
    assert cs.read_pointer(site.store) == 1
    assert not site.entries("console_current_set_aside")


def test_a_pointer_the_entries_do_not_support_is_set_aside_and_recorded(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    cs.write_pointer(site.store, 7)
    site.engine.recover()
    assert cs.read_pointer(site.store) == 1
    (entry,) = site.entries("console_current_set_aside")
    assert entry["details"] == {"named": 7, "in_force": 1}


# -- the settings document ----------------------------------------------------------------


def test_a_settings_document_with_a_value_no_change_could_make_does_not_read(site):
    for doc in (
        {"console": {"bind": {"interface": "x", "address": "0.0.0.0/8", "port": 1}}},
        {"console": {"allow": ["192.0.2.1/24"]}},
        {"console": {"session": {"idle_seconds": 5}}},
        {"console": {"roles": {"jdoe": ["admin"]}}},
        {"console": {"unknown": True}},
        {"other": {}},
    ):
        assert cs.settings_problem(doc), doc
    assert cs.settings_problem({}) is None


def test_ops_are_checked_against_the_class_and_the_schema():
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.access",
            [{"op": "set", "path": "/console/banner", "value": "x"}],
        )
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.access",
            [{"op": "set", "path": "/console/enabled", "value": 1}],
        )
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.trust",
            [{"op": "remove", "path": "/console/trust/cas", "value": CERT_A}],
        )
    out = apply_ops(
        {},
        "console.trust",
        [
            {"op": "add", "path": "/console/trust/cas", "value": CERT_B},
            {"op": "add", "path": "/console/trust/cas", "value": CERT_A},
        ],
    )
    assert out == {"console": {"trust": {"cas": [CERT_A, CERT_B]}}}
    assert (
        apply_ops(
            out, "console.trust", [{"op": "remove", "path": "/console/trust/cas"}]
        )
        == {}
    )


def test_every_enable_and_disable_clears_the_test_login():
    base = {"console": {"enabled": True, "test_login": stored()}}
    off = apply_ops(
        base,
        "console.access",
        [{"op": "set", "path": "/console/enabled", "value": False}],
    )
    assert "test_login" not in off["console"]
    on = apply_ops(
        {"console": {"test_login": stored()}},
        "console.access",
        [{"op": "set", "path": "/console/enabled", "value": True}],
    )
    assert "test_login" not in on["console"]
    other = apply_ops(
        base,
        "console.session",
        [{"op": "set", "path": "/console/banner", "value": "hi"}],
    )
    assert "test_login" in other["console"]


# -- the emergency disable ------------------------------------------------------------------


def _on(site):
    """Version 1 with the console on and a test login present."""
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    site.applied(
        "alice", "console.session", *setop("/console/banner", "Authorized use only")
    )
    site.applied(
        "alice",
        "console.access",
        *setop("/console/server_cert_sha256", CERT_A),
        *setop("/console/enabled", True),
    )
    assert cs.effective(site.in_force().settings)["enabled"]


def test_the_emergency_disable_needs_an_admin_card_and_only_turns_off(site):
    _on(site)
    site.set_roles({"alice": ["admin"], "bob": ["author"]})
    rc, _out, err = site.console("bob", "disable", "PIN")
    assert rc == 1 and "admin" in err
    assert cs.effective(site.in_force().settings)["enabled"]
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 0, err
    base = site.in_force()
    assert base.number == 4 and cs.effective(base.settings)["enabled"] is False
    assert cs.effective(base.settings)["server_cert_sha256"] == CERT_A
    (entry,) = site.entries("console_emergency_disabled")
    assert entry["actor"] == "alice" and "mac" not in entry
    assert entry["details"]["from_version"] == 3 and entry["details"]["to_version"] == 4


def _backed(site, settings):
    """A version with an entry, as an applied change makes."""
    base = site.in_force()
    number = cs.next_number(site.store, base.number)
    record = {
        "version": 1, "number": number, "change": None, "from_version": base.number,
        "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0, "settings": settings,
    }  # fmt: skip
    cs.version_path(site.store, number).write_bytes(cs.version_bytes(record))
    site.audit("change_applied", "alice", "f" * 16, {
        "to_version": number, "from_version": base.number,
        "version_sha256": cs.version_sha256(record), "confirm_until": None,
    })  # fmt: skip
    cs.write_pointer(site.store, number)
    return number


def test_the_emergency_disable_works_with_the_kernel_stopped_and_clears_test_login(
    site,
):
    _on(site)
    on = json.loads(json.dumps(site.in_force().settings))
    on["console"]["test_login"] = stored()
    assert _backed(site, on) == 4
    assert "test_login" in site.in_force().settings["console"]
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 0, err
    base = site.in_force()
    assert base.number == 5 and "test_login" not in base.settings["console"]
    assert cs.effective(base.settings)["enabled"] is False
    assert cs.effective(base.settings)["banner"] == "Authorized use only"


def test_an_emergency_disable_version_is_accepted_only_as_the_previous_one_with_enabled_false_and_no_test_login(
    site,
):
    _on(site)
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 0, err
    good, _ = cs.read_version_file(site.store, 4)
    # another disable entry for a version that differs in a third way
    bad = dict(good, number=5, from_version=4)
    bad["settings"] = json.loads(json.dumps(good["settings"]))
    bad["settings"]["console"]["banner"] = "changed"
    cs.version_path(site.store, 5).write_bytes(cs.version_bytes(bad))
    from core.kernel.data_plane import append_audit

    append_audit(
        site.store / "audit" / "sovereign_audit.log",
        "console_emergency_disabled",
        "x",
        "console",
        {
            "from_version": 4,
            "to_version": 5,
            "version_sha256": cs.version_sha256(bad),
            "fingerprint": "-",
        },
    )
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.expected == 4 and state.refused_disables == 1
    site.engine.recover()
    assert cs.version_numbers(site.store) == [1, 2, 3, 4]


def test_the_disable_refuses_when_the_version_in_force_does_not_check(site):
    _on(site)
    cs.version_path(site.store, 3).write_bytes(b"{}")
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 1 and "does not check" in err
    assert not site.entries("console_emergency_disabled")


def test_a_failed_disable_entry_leaves_no_version(site, monkeypatch):
    _on(site)
    from core.kernel.data_plane import console_cli

    def fail(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(console_cli, "append_audit", fail)
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 1 and "nothing was changed" in err
    assert cs.version_numbers(site.store) == [1, 2, 3]
    assert cs.read_pointer(site.store) == 3


def test_final_try_ok_is_accepted_by_the_emergency_exits(site, monkeypatch):
    _on(site)
    calls = []
    from core.kernel.data_plane import console_cli

    monkeypatch.setattr(
        console_cli, "try_state_check", lambda s, e, ok: calls.append(ok)
    )
    rc, _out, err = site.console("alice", "disable", "--final-try-ok", "PIN")
    assert rc == 0, err
    assert calls == [True]


def test_console_status_names_the_version_and_whether_it_is_on(site):
    assert site.console("alice", "status")[1].splitlines()[:2] == [
        "version: 0",
        "console: off",
    ]
    _on(site)
    assert site.console("alice", "status")[1].splitlines()[:2] == [
        "version: 3",
        "console: on",
    ]


def test_the_lock_serialises_the_kernel_and_the_command_line(site):
    order = []
    with cs.current_lock(site.store):
        started = threading.Event()

        def other():
            started.set()
            with cs.current_lock(site.store):
                order.append("second")

        t = threading.Thread(target=other)
        t.start()
        started.wait()
        t.join(0.3)
        assert t.is_alive() and order == []
        order.append("first")
    t.join(5)
    assert order == ["first", "second"]


# -- what a change derives -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cls", "ops", "base", "second", "timer", "reduces"),
    [
        (
            "console.access",
            [{"op": "set", "path": "/console/enabled", "value": True}],
            {},
            False,
            False,
            False,
        ),
        (
            "console.access",
            [{"op": "set", "path": "/console/enabled", "value": False}],
            {"console": {"enabled": True}},
            False,
            False,
            True,
        ),
        (
            "console.access",
            [
                {
                    "op": "set",
                    "path": "/console/bind",
                    "value": {
                        "interface": "mgmt0",
                        "address": "192.0.2.10",
                        "port": 443,
                    },
                }
            ],
            {},
            True,
            True,
            False,
        ),
        (
            "console.access",
            [{"op": "set", "path": "/console/server_cert_sha256", "value": CERT_B}],
            {"console": {"server_cert_sha256": CERT_A}},
            False,
            True,
            False,
        ),
        (
            "console.access",
            [{"op": "add", "path": "/console/allow", "value": "192.0.2.0/24"}],
            {"console": {"allow": ["192.0.2.32/28"]}},
            True,
            True,
            False,
        ),
        (
            "console.access",
            [{"op": "set", "path": "/console/allow", "value": ["192.0.2.32/29"]}],
            {"console": {"allow": ["192.0.2.32/28"]}},
            False,
            False,
            True,
        ),
        (
            "console.session",
            [{"op": "set", "path": "/console/banner", "value": "x"}],
            {},
            False,
            False,
            False,
        ),
        (
            "console.session",
            [{"op": "set", "path": "/console/session/idle_seconds", "value": 600}],
            {},
            True,
            False,
            False,
        ),
        (
            "console.session",
            [{"op": "set", "path": "/console/session/idle_seconds", "value": 120}],
            {},
            False,
            False,
            True,
        ),
        (
            "console.session",
            [
                {
                    "op": "set",
                    "path": "/console/session/lifetime_seconds",
                    "value": 40000,
                }
            ],
            {},
            True,
            False,
            False,
        ),
        (
            "console.session",
            [{"op": "set", "path": "/console/session/max_total", "value": 9}],
            {},
            True,
            False,
            False,
        ),
        (
            "console.session",
            [
                {
                    "op": "set",
                    "path": "/console/session/tls12_for_rsa_cards",
                    "value": True,
                }
            ],
            {},
            True,
            False,
            False,
        ),
        (
            "console.trust",
            [{"op": "add", "path": "/console/trust/cas", "value": CERT_A}],
            {},
            True,
            False,
            False,
        ),
        (
            "console.trust",
            [{"op": "remove", "path": "/console/trust/cas", "value": CERT_A}],
            {"console": {"trust": {"cas": [CERT_A, CERT_B]}}},
            False,
            False,
            True,
        ),
        (
            "console.trust",
            [{"op": "remove", "path": "/console/trust/cas", "value": CERT_A}],
            {"console": {"trust": {"cas": [CERT_A]}}},
            True,
            True,
            False,
        ),
        (
            "console.trust",
            [{"op": "set", "path": "/console/trust/crl_max_age_hours", "value": 720}],
            {},
            True,
            False,
            False,
        ),
        (
            "console.trust",
            [{"op": "set", "path": "/console/trust/crl_max_age_hours", "value": 48}],
            {},
            False,
            False,
            True,
        ),
        (
            "console.trust",
            [{"op": "add", "path": "/console/trust/crl_reset", "value": CERT_B}],
            {},
            True,
            False,
            False,
        ),
        (
            "console.roles",
            [{"op": "set", "path": "/console/roles/jdoe", "value": ["console-viewer"]}],
            {},
            False,
            False,
            False,
        ),
        (
            "console.roles",
            [
                {
                    "op": "set",
                    "path": "/console/roles/jdoe",
                    "value": ["console-operator"],
                }
            ],
            {},
            True,
            False,
            False,
        ),
        (
            "console.roles",
            [{"op": "remove", "path": "/console/roles/jdoe"}],
            {"console": {"roles": {"jdoe": ["console-approver"]}}},
            False,
            False,
            True,
        ),
    ],
)
def test_the_kernel_derives_who_signs_and_whether_a_timer_applies(
    cls, ops, base, second, timer, reduces
):
    facts = derive(cls, ops, base)
    assert (facts["dangerous"], facts["confirm_needed"], facts["reduces_exposure"]) == (
        second,
        timer,
        reduces,
    )
    assert facts["approvals"] == (1 if second else 0)
    if timer:
        assert (facts["confirm_min"], facts["confirm_max"]) == (
            60,
            3600 if second else 600,
        )


def test_a_mixed_request_is_not_exposure_reducing():
    base = {"console": {"enabled": True, "banner": "x"}}
    mixed = derive(
        "console.access",
        [
            {"op": "set", "path": "/console/enabled", "value": False},
            {"op": "set", "path": "/console/server_cert_sha256", "value": CERT_A},
        ],
        base,
    )
    assert mixed["reduces_exposure"] is False
    only = derive(
        "console.access",
        [{"op": "set", "path": "/console/enabled", "value": False}],
        base,
    )
    assert only["reduces_exposure"] is True


def test_the_first_operator_or_approver_grant_is_marked_until_an_approver_exists():
    grant = [
        {"op": "set", "path": "/console/roles/jdoe", "value": ["console-approver"]}
    ]
    assert derive("console.roles", grant, {})["first_grant"] is True
    held = {"console": {"roles": {"asmith": ["console-approver"]}}}
    assert derive("console.roles", grant, held)["first_grant"] is False
    assert derive("console.roles", grant, held)["dangerous"] is True


def test_adding_a_ca_needs_two_persons_and_removing_one_needs_one():
    add = derive(
        "console.trust",
        [{"op": "add", "path": "/console/trust/cas", "value": CERT_A}],
        {},
    )
    assert add["approvals"] == 1
    base = {"console": {"trust": {"cas": [CERT_A, CERT_B]}}}
    remove = derive(
        "console.trust",
        [{"op": "remove", "path": "/console/trust/cas", "value": CERT_A}],
        base,
    )
    assert remove["approvals"] == 0 and remove["reduces_exposure"]


def test_removing_the_only_ca_needs_a_second_person_and_a_confirm_timer():
    only = {"console": {"trust": {"cas": [CERT_A]}}}
    empty = derive(
        "console.trust",
        [{"op": "remove", "path": "/console/trust/cas", "value": CERT_A}],
        only,
    )
    assert empty["approvals"] == 1 and not empty["reduces_exposure"]
    assert empty["confirm_needed"]
    both = derive(
        "console.trust",
        [
            {"op": "remove", "path": "/console/trust/cas", "value": CERT_A},
            {"op": "remove", "path": "/console/trust/cas", "value": CERT_B},
        ],
        {"console": {"trust": {"cas": [CERT_A, CERT_B]}}},
    )
    assert both["approvals"] == 1 and both["confirm_needed"]


# -- each setting takes only its range ---------------------------------------------------------------


GOOD_BIND = {"interface": "mgmt0", "address": "192.0.2.10", "port": 443}


@pytest.mark.parametrize(
    ("cls", "path", "good", "bad"),
    [
        ("console.access", "/console/enabled", [True, False], [1, "true", None]),
        (
            "console.access",
            "/console/bind",
            [GOOD_BIND, {**GOOD_BIND, "port": 65535}],
            [
                {**GOOD_BIND, "port": 0},
                {**GOOD_BIND, "port": 65536},
                {**GOOD_BIND, "port": True},
                {**GOOD_BIND, "address": "192.0.2.010"},
                {**GOOD_BIND, "address": "nope"},
                {**GOOD_BIND, "interface": "a" * 16},
                {**GOOD_BIND, "interface": "-x"},
                {**GOOD_BIND, "interface": 5},
                {"interface": "x"},
                "text",
            ],
        ),
        (
            "console.access",
            "/console/server_cert_sha256",
            [CERT_A],
            [CERT_A.upper(), "a" * 63, 5],
        ),
        (
            "console.session",
            "/console/banner",
            ["x", "y" * 2000],
            ["", "y" * 2001, "a\nb", 5],
        ),
        ("console.session", "/console/marking", ["x", "y" * 200], ["", "y" * 201]),
        (
            "console.session",
            "/console/session/idle_seconds",
            [30, 900],
            [29, 901, True, "30"],
        ),
        (
            "console.session",
            "/console/session/lifetime_seconds",
            [300, 86400],
            [299, 86401],
        ),
        ("console.session", "/console/session/max_per_operator", [1, 16], [0, 17]),
        ("console.session", "/console/session/max_total", [1, 64], [0, 65]),
        ("console.session", "/console/session/tls12_for_rsa_cards", [True], ["yes"]),
        ("console.trust", "/console/trust/crl_max_age_hours", [24, 720], [23, 721]),
    ],
)
def test_each_setting_takes_only_its_range(cls, path, good, bad):
    for value in good:
        out = apply_ops({}, cls, [{"op": "set", "path": path, "value": value}])
        assert cs.get_path(out, path) == value
    for value in bad:
        with pytest.raises(ChangeError):
            apply_ops({}, cls, [{"op": "set", "path": path, "value": value}])


def test_lists_take_only_their_items_and_stay_sorted():
    for path, cls, good, bad in (
        (
            "/console/allow",
            "console.access",
            "192.0.2.0/24",
            ["192.0.2.1/24", "192.0.2.0", "x", 5],
        ),
        ("/console/trust/cas", "console.trust", CERT_A, ["A" * 64, "a" * 10]),
        ("/console/roles/jdoe", "console.roles", "console-viewer", ["admin", "viewer"]),
    ):
        out = apply_ops({}, cls, [{"op": "add", "path": path, "value": good}])
        assert cs.get_path(out, path) == [good]
        for item in bad:
            with pytest.raises(ChangeError):
                apply_ops({}, cls, [{"op": "add", "path": path, "value": item}])
        with pytest.raises(ChangeError):
            apply_ops({}, cls, [{"op": "set", "path": path, "value": "not a list"}])
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.roles",
            [
                {
                    "op": "set",
                    "path": "/console/roles/bad user",
                    "value": ["console-viewer"],
                }
            ],
        )
    assert cs.settings_problem({"console": {"trust": {"cas": [CERT_B, CERT_A]}}})
    assert cs.settings_problem({"console": {"trust": {"cas": [CERT_A, CERT_A]}}})
    assert cs.settings_problem({"console": {"trust": {"cas": [CERT_A] * 65}}})
    assert cs.settings_problem({"console": {"roles": {"jdoe": []}}})
    assert cs.settings_problem({"console": {"session": {"nope": 1}}})
    assert cs.settings_problem({"console": {"test_login": 5}})
    assert cs.settings_problem({"console": {"test_login": {"a": 1}}})
    assert cs.settings_problem({"console": {"test_login": stored()}}) is None
    assert cs.settings_problem({"console": {"test_login": op_value()}}) is None


def test_a_remove_of_an_item_that_is_not_there_or_a_scalar_item_is_refused():
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.trust",
            [{"op": "remove", "path": "/console/trust/cas", "value": CERT_A}],
        )
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.session",
            [{"op": "add", "path": "/console/banner", "value": "x"}],
        )
    with pytest.raises(ChangeError):
        apply_ops(
            {},
            "console.session",
            [{"op": "set", "path": "/console/marking", "value": "x"}] * 0
            + [{"op": "set", "path": "/console/nothing", "value": 1}],
        )


def test_a_dropped_branch_leaves_the_same_settings_as_never_setting_it():
    base = apply_ops(
        {},
        "console.session",
        [{"op": "set", "path": "/console/session/idle_seconds", "value": 120}],
    )
    assert base == {"console": {"session": {"idle_seconds": 120}}}
    assert (
        apply_ops(
            base,
            "console.session",
            [{"op": "remove", "path": "/console/session/idle_seconds"}],
        )
        == {}
    )
    both = apply_ops(
        base,
        "console.session",
        [{"op": "set", "path": "/console/banner", "value": "b"}],
    )
    assert apply_ops(
        both,
        "console.session",
        [{"op": "remove", "path": "/console/session/idle_seconds"}],
    ) == {"console": {"banner": "b"}}


# -- the log: only keyed entries move the settings -----------------------------------------------------------


def test_a_keyless_line_cannot_revert_confirm_or_supersede(site):
    base = _pending_settings(site)
    log = site.store / "audit" / "sovereign_audit.log"
    from core.kernel.data_plane import append_audit

    for action, details in (
        (
            "change_reverted",
            {
                "to_version": 0,
                "from_version": 1,
                "reason": "operator",
                "by": "x",
                "late": False,
            },
        ),
        (
            "change_confirmed",
            {"nonce": "n", "user": "x", "fingerprint": "f", "to_version": 1},
        ),
        ("change_superseded", {"by": 1}),
    ):
        append_audit(log, action, "x", base, details)
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.expected == 1 and state.pending is not None
    assert state.confirm_nonces == set()
    append_audit(log, "change_withdrawn", "x", "9" * 16, {})
    assert "9" * 16 not in cs.scan(site.store, site.plane._audit_mac_key).consumed


def _pending_settings(site):
    """Version 1 pending confirm, as an apply with a timer leaves it."""
    change = "a1" * 8
    settings = {"console": {"server_cert_sha256": CERT_A}}
    record = {"version": 1, "number": 1, "change": change, "from_version": 0,
              "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 60, "settings": settings}  # fmt: skip
    cs.make_private_dir(cs.versions_dir(site.store))
    cs.version_path(site.store, 1).write_bytes(cs.version_bytes(record))
    site.audit("change_applied", "alice", change, {"to_version": 1, "from_version": 0,
        "version_sha256": cs.version_sha256(record), "confirm_until": "2026-01-01T00:01:00Z"})  # fmt: skip
    return change


def test_a_disable_entry_for_a_version_that_does_not_follow_or_match_is_refused(site):
    _on(site)
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 0, err
    good, _sha = cs.read_version_file(site.store, 4)
    from core.kernel.data_plane import append_audit

    log = site.store / "audit" / "sovereign_audit.log"
    tampered = dict(good, number=5, from_version=4)
    cs.version_path(site.store, 5).write_bytes(cs.version_bytes(tampered))
    entries = (
        {
            "from_version": 3,
            "to_version": 5,
            "version_sha256": cs.version_sha256(tampered),
        },  # not what follows
        {
            "from_version": 4,
            "to_version": 5,
            "version_sha256": "0" * 64,
        },  # not the file
        {
            "from_version": 4,
            "to_version": 9,
            "version_sha256": cs.version_sha256(tampered),
        },  # no such file
        {
            "from_version": "4",
            "to_version": 5,
            "version_sha256": cs.version_sha256(tampered),
        },
        {"from_version": 4, "to_version": 5, "version_sha256": 5},
    )
    for details in entries:
        append_audit(log, "console_emergency_disabled", "x", "console", details)
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.expected == 4 and state.refused_disables == len(entries)
    # one that is exactly a disable of version 4 is accepted
    append_audit(log, "console_emergency_disabled", "x", "console",
                 {"from_version": 4, "to_version": 5, "version_sha256": cs.version_sha256(tampered)})  # fmt: skip
    assert cs.scan(site.store, site.plane._audit_mac_key).expected == 5


def test_a_disable_over_a_previous_version_that_does_not_match_its_entry_is_refused(
    site,
):
    _on(site)
    assert site.console("alice", "disable", "PIN")[0] == 0
    record, _ = cs.read_version_file(site.store, 3)
    record["settings"]["console"]["banner"] = "edited"
    cs.version_path(site.store, 3).write_bytes(cs.version_bytes(record))
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.expected == 3 and state.refused_disables == 1


def test_a_hold_file_that_is_not_exactly_a_hold_is_not_read(site):
    change = _pending_settings(site)
    good = {"change": change, "from": 1, "to": 0, "reason": "operator", "by": "alice"}
    path = cs.held_path(site.store)
    cs.make_private_dir(cs.console_dir(site.store))
    path.write_text(json.dumps(good))
    assert cs.scan(site.store, site.plane._audit_mac_key).held == good
    for bad in (
        [],
        {**good, "extra": 1},
        {**good, "from": "1"},
        {**good, "to": -1},
        {**good, "change": 5},
        {**good, "reason": 5},
        {**good, "by": 5},
        {k: v for k, v in good.items() if k != "by"},
    ):
        path.write_text(json.dumps(bad))
        assert cs.scan(site.store, site.plane._audit_mac_key).held is None
    path.write_text("{")
    assert cs.read_held(site.store) is None


def test_a_node_file_must_be_exactly_a_version_and_a_lowercase_hex_id(tmp_path):
    store = tmp_path / "s"
    store.mkdir()
    path = node_id.node_path(store)
    for bad in (
        '{"version": 2, "node": "' + "a" * 32 + '"}',
        '{"version": true, "node": "' + "a" * 32 + '"}',
        '{"version": 1, "node": "' + "A" * 32 + '"}',
        '{"version": 1, "node": "' + "a" * 31 + '"}',
        '{"version": 1, "node": "' + "a" * 32 + '", "x": 1}',
        "[]",
        "nope",
    ):
        path.write_text(bad)
        with pytest.raises(node_id.NodeIdError):
            node_id.read_node(store)
    path.write_text('{"version": 1, "node": "' + "a" * 32 + '"}')
    assert node_id.read_node(store) == "a" * 32


def test_a_disable_whose_previous_file_changed_only_in_what_a_disable_clears_is_refused(
    site,
):
    _on(site)
    assert site.console("alice", "disable", "PIN")[0] == 0
    record, _ = cs.read_version_file(site.store, 3)
    record["settings"]["console"]["enabled"] = (
        False  # a disable of this gives the same settings
    )
    cs.version_path(site.store, 3).write_bytes(cs.version_bytes(record))
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.expected == 3 and state.refused_disables == 1


def test_a_hold_is_taken_only_for_the_move_of_the_change_pending_and_in_force(site):
    change = _pending_settings(site)
    path = cs.held_path(site.store)
    cs.make_private_dir(cs.console_dir(site.store))
    path.write_text(
        json.dumps(
            {"change": change, "from": 9, "to": 0, "reason": "operator", "by": "a"}
        )
    )
    assert cs.scan(site.store, site.plane._audit_mac_key).held is None
    assert site.console("alice", "disable", "PIN")[0] == 0
    path.write_text(
        json.dumps(
            {"change": change, "from": 1, "to": 0, "reason": "operator", "by": "a"}
        )
    )
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.held is None and state.expected == 2


def test_a_backed_version_with_settings_no_change_could_make_is_not_loaded(site):
    from test_change_requests import _backed_login  # noqa: F401

    base = site.in_force()
    number = cs.next_number(site.store, base.number)
    record = {"version": 1, "number": number, "change": None, "from_version": 0,
              "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0,
              "settings": {"console": {"unknown": 1}}}  # fmt: skip
    cs.make_private_dir(cs.versions_dir(site.store))
    cs.version_path(site.store, number).write_bytes(cs.version_bytes(record))
    site.audit("change_applied", "alice", "d" * 16, {"to_version": number, "from_version": 0,
        "version_sha256": cs.version_sha256(record), "confirm_until": None})  # fmt: skip
    with pytest.raises(cs.SettingsError, match="not valid"):
        site.in_force()


def test_a_pointer_or_version_file_that_is_not_one_is_refused(site):
    cs.make_private_dir(cs.versions_dir(site.store))
    for text in (
        '{"version": 1, "number": -1}',
        '{"version": 1, "number": true}',
        '{"version": 1, "number": "1"}',
        "[]",
        "{",
    ):
        cs.current_path(site.store).write_text(text)
        with pytest.raises(cs.SettingsError):
            cs.read_pointer(site.store)
    cs.version_path(site.store, 3).write_text(json.dumps({"number": 7}))
    with pytest.raises(cs.SettingsError, match="name itself"):
        cs.read_version_file(site.store, 3)
    cs.version_path(site.store, 4).write_text(
        json.dumps({"number": 4, "pad": "x" * cs.MAX_VERSION_BYTES})
    )
    with pytest.raises(cs.SettingsError, match="too large"):
        cs.read_version_file(site.store, 4)


def test_a_bind_address_must_be_in_its_shortest_form():
    assert cs.bind_problem({"interface": "m", "address": "::1", "port": 1}) is None
    assert cs.bind_problem({"interface": "m", "address": "0:0:0:0:0:0:0:1", "port": 1})
    assert cs.bind_problem({"interface": "m", "address": "2001:DB8::1", "port": 1})


# -- reads that do not follow links, the log cache, a forged MAC ------------------------------------------


def test_the_pointer_the_hold_and_the_lock_are_not_followed_through_a_link(
    site, tmp_path
):
    cs.make_private_dir(cs.versions_dir(site.store))
    target = tmp_path / "elsewhere"
    target.write_text('{"version": 1, "number": 0}')
    os.symlink(target, cs.current_path(site.store))
    with pytest.raises(cs.SettingsError):
        cs.read_pointer(site.store)
    os.symlink(target, cs.held_path(site.store))
    assert cs.read_held(site.store) is None
    os.symlink(target, cs.version_path(site.store, 1))
    with pytest.raises(cs.SettingsError):
        cs.read_version_file(site.store, 1)
    lock = cs.console_dir(site.store) / cs.LOCK_FILE
    os.symlink(target, lock)
    with pytest.raises(OSError), cs.current_lock(site.store):
        pass


def test_the_log_is_read_again_only_for_what_was_appended(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    first = cs.audit_entries(site.store, site.plane._audit_mac_key)
    log = cs.audit_log_path(site.store)
    held = cs._READ[(str(log), None)]["offset"]
    assert held > 0
    site.applied("alice", "console.session", *setop("/console/banner", "x"))
    second = cs.audit_entries(site.store, site.plane._audit_mac_key)
    assert len(second) == len(first) + 3 and cs._READ[(str(log), None)]["offset"] > held
    assert [e["hash"] for e in second[: len(first)]] == [e["hash"] for e in first]
    # a log that shrank is read from the start
    data = log.read_bytes()
    cut = data[: data.rfind(b"\n", 0, len(data) - 1) + 1]
    log.write_bytes(cut)
    assert len(cs.audit_entries(site.store, site.plane._audit_mac_key)) < len(second)


def test_a_keyed_line_whose_mac_does_not_check_is_dropped_when_the_key_is_known(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    log = cs.audit_log_path(site.store)
    lines = log.read_text().splitlines()
    forged = json.loads(next(x for x in lines if '"change_applied"' in x))
    forged["mac"] = "0" * 64
    forged["details"] = {**forged["details"], "from_version": 1, "to_version": 2,
                         "version_sha256": "1" * 64}  # fmt: skip
    with open(log, "a") as f:
        f.write(json.dumps(forged) + "\n")
    key = site.plane._audit_mac_key
    kept = [
        e
        for e in cs.audit_entries(site.store, key)
        if e["details"].get("to_version") == 2
    ]
    assert kept == []
    assert [
        e
        for e in cs.audit_entries(site.store, None)
        if e["details"].get("to_version") == 2
    ]


def test_a_log_line_rewritten_in_place_is_read_again_from_the_start(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    before = cs.audit_entries(site.store, None)
    log = cs.audit_log_path(site.store)
    data = log.read_bytes()
    last = data.rstrip(b"\n").rsplit(b"\n", 1)[-1]
    assert b"change_applied" in last
    altered = last.replace(b"change_applied", b"change_applieX")
    assert len(altered) == len(last)
    log.write_bytes(data.replace(last, altered))  # the same size, the same inode
    after = cs.audit_entries(site.store, None)
    assert before[-1]["action"] == "change_applied"
    assert after[-1]["action"] == "change_applieX"


def _edit_an_earlier_applied_line(site):
    """Two applied changes, the cache filled, then the first keyed
    change_applied line altered in place to the same length."""
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    site.applied("alice", "console.session", *setop("/console/banner", "x"))
    key = site.plane._audit_mac_key
    cs.audit_entries(site.store, key)
    log = cs.audit_log_path(site.store)
    data = log.read_bytes()
    lines = data.split(b"\n")
    index = next(i for i, x in enumerate(lines) if b'"change_applied"' in x)
    assert index < len(lines) - 2
    lines[index] = lines[index].replace(b"change_applied", b"change_applieX")
    log.write_bytes(b"\n".join(lines))
    assert len(log.read_bytes()) == len(data)
    return key, log


def _fresh(site, key):
    cs._READ.pop((str(cs.audit_log_path(site.store)), None), None)
    return cs.audit_entries(site.store, key)


def test_an_in_place_edit_of_an_earlier_line_is_seen_at_the_periodic_recheck(site):
    key, _ = _edit_an_earlier_applied_line(site)
    stale = cs.audit_entries(site.store, key)
    after = stale
    for _ in range(cs.RECHECK_PASSES):
        after = cs.audit_entries(site.store, key)
        if after != stale:
            break
    assert after != stale
    assert after == _fresh(site, key)


def test_an_unchanged_log_is_not_read_again_at_a_recheck(site, monkeypatch):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    cs.audit_entries(site.store, None)
    parsed = []
    real = cs._is_entry_line
    monkeypatch.setattr(cs, "_is_entry_line", lambda x: parsed.append(x) or real(x))
    for _ in range(2 * cs.RECHECK_PASSES + 1):
        cs.audit_entries(site.store, None)
    assert parsed == []


def test_an_in_place_edit_of_an_earlier_line_is_seen_when_a_disable_entry_arrives(site):
    key, log = _edit_an_earlier_applied_line(site)
    stale = cs.audit_entries(site.store, key)
    line = b'{"action": "console_emergency_disabled", "resource": "r", "details": {}}\n'
    with open(log, "ab") as f:
        f.write(line)
    after = cs.audit_entries(site.store, key)
    assert after == _fresh(site, key)
    assert after != stale


def _disable_line(escaped=False):
    action = "console_emergency_disabled"
    if escaped:
        action = action.replace("emergency", "\\u0065mergency")
    return (
        b'{"action": "' + action.encode() + b'", "resource": "console", '
        b'"details": {"from_version": 1, "to_version": 2}}\n'
    )


def test_an_escaped_disable_entry_is_not_counted(site):
    log = cs.audit_log_path(site.store)
    cs.audit_entries(site.store, None)
    with open(log, "ab") as f:
        f.write(_disable_line(escaped=True))
    assert json.loads(_disable_line(escaped=True))["action"] == (
        "console_emergency_disabled"
    )
    assert [
        e
        for e in cs.audit_entries(site.store, None)
        if e["action"] == "console_emergency_disabled"
    ] == []
    with open(log, "ab") as f:
        f.write(_disable_line())
    assert [
        e
        for e in cs.audit_entries(site.store, None)
        if e["action"] == "console_emergency_disabled"
    ]


def test_a_tail_that_stays_unconsumed_forces_one_recheck_not_one_per_pass(
    site, monkeypatch
):
    cs.audit_entries(site.store, None)
    log = cs.audit_log_path(site.store)
    with open(log, "ab") as f:
        f.write(b"not an entry\n" + _disable_line())
    checks = []
    real = cs._prefix_digest
    monkeypatch.setattr(
        cs, "_prefix_digest", lambda f, n: checks.append(n) or real(f, n)
    )
    for _ in range(cs.RECHECK_PASSES - 2):
        cs.audit_entries(site.store, None)
    assert len(checks) == 1


def _count_rechecks(monkeypatch):
    checks = []
    real = cs._prefix_digest
    monkeypatch.setattr(
        cs, "_prefix_digest", lambda f, n: checks.append(n) or real(f, n)
    )
    return checks


def test_a_disable_entry_written_in_two_parts_is_searched_for_when_it_is_whole(
    site, monkeypatch
):
    cs.audit_entries(site.store, None)
    log = cs.audit_log_path(site.store)
    line = _disable_line()
    cut = line.index(b"emergency") + 3  # inside the pair
    with open(log, "ab") as f:
        f.write(line[:cut])
    checks = _count_rechecks(monkeypatch)
    cs.audit_entries(site.store, None)
    assert checks == []
    with open(log, "ab") as f:
        f.write(line[cut:])
    cs.audit_entries(site.store, None)
    assert len(checks) == 1


def test_an_unfinished_line_is_not_searched_until_it_has_its_newline(site, monkeypatch):
    cs.audit_entries(site.store, None)
    log = cs.audit_log_path(site.store)
    line = _disable_line()
    with open(log, "ab") as f:
        f.write(line[:-1])  # the whole pair, no newline yet
    checks = _count_rechecks(monkeypatch)
    cs.audit_entries(site.store, None)
    cs.audit_entries(site.store, None)
    assert checks == []
    with open(log, "ab") as f:
        f.write(b"\n")
    cs.audit_entries(site.store, None)
    assert len(checks) == 1


def test_a_disable_entry_that_lands_below_a_tail_set_aside_is_searched_for(
    site, monkeypatch
):
    from core.kernel.data_plane import append_audit

    key = site.plane._audit_mac_key
    log = cs.audit_log_path(site.store)
    cs.audit_entries(site.store, key)
    with open(log, "ab") as f:
        f.write(b"x" * 6000 + b"\n" + b"y" * 3000)  # cut short, not an entry
    cs.audit_entries(site.store, key)
    searched = cs._READ[(str(log), hash(bytes(key)))]["searched"]
    checks = _count_rechecks(monkeypatch)
    append_audit(
        log,
        "console_emergency_disabled",
        "x",
        "console",
        {"from_version": 1, "to_version": 2},
        mac_key=key,
    )
    assert log.stat().st_size < searched  # the new lines sit below the old offset
    cs.audit_entries(site.store, key)
    assert len(checks) == 1


def test_a_tail_replaced_by_one_of_the_same_length_is_searched_for_again(
    site, monkeypatch
):
    log = cs.audit_log_path(site.store)
    cs.audit_entries(site.store, None)
    junk = b"z" * (len(_disable_line()) - 1) + b"\n"
    with open(log, "ab") as f:
        f.write(junk)
    cs.audit_entries(site.store, None)
    base = log.stat().st_size - len(junk)
    with open(log, "r+b") as f:
        f.seek(base)
        f.write(_disable_line())
    checks = _count_rechecks(monkeypatch)
    cs.audit_entries(site.store, None)
    assert len(checks) == 1


def test_a_log_that_was_swapped_for_another_file_is_read_again_from_the_start(
    site, monkeypatch
):
    key = site.plane._audit_mac_key
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    log = cs.audit_log_path(site.store)
    before = cs.audit_entries(site.store, key)
    copy = log.with_name("copy")
    copy.write_bytes(log.read_bytes())
    cs._READ[(str(log), hash(bytes(key)))]["passes"] = (
        cs.RECHECK_PASSES
    )  # the next pass rechecks
    real = cs._prefix_unchanged
    held = cs._READ[(str(log), hash(bytes(key)))]

    def swapped(path, state):
        os.rename(copy, path)  # another file with the same bytes
        return real(path, state)

    monkeypatch.setattr(cs, "_prefix_unchanged", swapped)
    after = cs.audit_entries(site.store, key)
    assert after == before
    assert (
        cs._READ[(str(log), hash(bytes(key)))]["ino"] != held["ino"]
    )  # read again, from the start


def test_a_reopened_log_that_is_another_file_is_not_the_prefix_that_was_read(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    log = cs.audit_log_path(site.store)
    cs.audit_entries(site.store, None)
    held = cs._READ[(str(log), None)]
    assert cs._prefix_unchanged(log, held)
    copy = log.with_name("copy")
    copy.write_bytes(log.read_bytes())
    os.rename(copy, log)  # the same bytes under a new file
    assert not cs._prefix_unchanged(log, held)


def test_a_reopened_log_on_another_device_is_not_the_prefix_that_was_read(
    site, monkeypatch
):
    import types

    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    log = cs.audit_log_path(site.store)
    cs.audit_entries(site.store, None)
    held = cs._READ[(str(log), None)]
    assert cs._prefix_unchanged(log, held)
    real = os.fstat

    def other_device(fd):
        status = real(fd)
        if stat.S_ISREG(status.st_mode):
            return types.SimpleNamespace(st_ino=status.st_ino, st_dev=status.st_dev + 1)
        return status

    monkeypatch.setattr(os, "fstat", other_device)
    assert not cs._prefix_unchanged(log, held)


def test_the_prefix_is_hashed_after_the_log_lock_is_released(site, monkeypatch):
    import fcntl

    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    cs.audit_entries(site.store, None)
    log = cs.audit_log_path(site.store)
    free = []
    real = cs._prefix_digest

    def spy(f, n):
        with open(log, "ab") as w:  # an appender takes the exclusive lock
            try:
                fcntl.flock(w, fcntl.LOCK_EX | fcntl.LOCK_NB)
                free.append(True)
            except OSError:
                free.append(False)
        return real(f, n)

    monkeypatch.setattr(cs, "_prefix_digest", spy)
    with open(log, "ab") as f:
        f.write(_disable_line())
    cs.audit_entries(site.store, None)
    assert free == [True]


def test_the_cache_stops_at_a_line_that_is_not_an_entry_and_still_returns_what_follows(
    site,
):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    log = cs.audit_log_path(site.store)
    first = cs.audit_entries(site.store, None)
    offset = cs._READ[(str(log), None)]["offset"]
    last = log.read_bytes().rstrip(b"\n").rsplit(b"\n", 1)[-1]
    with open(log, "ab") as f:
        f.write(b"this is not an entry\n" + last + b"\n")
    again = cs.audit_entries(site.store, None)
    assert len(again) == len(first) + 1  # the line after the bad one is read
    assert (
        cs._READ[(str(log), None)]["offset"] == offset
    )  # the cache did not move past it
    with open(log, "ab") as f:
        f.write(b'{"action": "change_applied", "resource"')  # a torn last line
    assert len(cs.audit_entries(site.store, None)) == len(first) + 1


def test_two_readers_of_the_log_do_not_change_each_others_lists(site):
    import threading as th

    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    key = site.plane._audit_mac_key
    first = cs.audit_entries(site.store, key)
    held = list(first)
    site.applied("alice", "console.session", *setop("/console/banner", "x"))
    errors = []

    def read():
        try:
            for _ in range(20):
                assert len(cs.audit_entries(site.store, key)) >= len(held)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [th.Thread(target=read) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == [] and first == held  # a list handed out is never grown in place


def test_console_disable_never_opens_the_stores_key(site, monkeypatch):
    from core.kernel.data_plane import keys

    _on(site)

    def refuse(*a, **k):
        raise AssertionError("the key provider was opened")

    monkeypatch.setattr(keys, "provider_from_env", refuse)
    rc, _out, err = site.console("alice", "disable", "PIN")
    assert rc == 0, err


def test_a_reader_of_the_log_waits_for_the_one_before_it(site):
    import threading as th

    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    done = th.Event()
    with cs._READ_LOCK:
        t = th.Thread(target=lambda: (cs.audit_entries(site.store, None), done.set()))
        t.start()
        t.join(0.3)
        assert t.is_alive() and not done.is_set()
    t.join(10)
    assert done.is_set()
