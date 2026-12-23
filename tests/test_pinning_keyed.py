"""The log lines that count as pins, card proofs, admin grants and a first
console version are read under the audit key where the caller holds it: a line
that carries a `mac` field counts only when the MAC checks (docs/PIV_CAC.md,
docs/CHANGE_REQUESTS.md, KNOWN_LIMITATIONS.md)."""

import hashlib
import json

import pytest
from console_site import ConsoleSite

from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane import pinning
from core.kernel.data_plane.__init__ import _entry_mac
from core.kernel.data_plane.keys import AuditKey

KEY = bytes(range(32))
FP = "ab" * 32
BOGUS = "0" * 64


def line(
    action, resource, details, *, key=KEY, mac="good", stamp="2026-01-01T00:00:00+00:00"
):
    """One log line as the kernel writes it: with the MAC the key gives, with
    a MAC that does not check, or with none."""
    entry = {
        "timestamp": stamp, "action": action, "actor": "x", "resource": resource,
        "details": details, "hash": hashlib.sha256(action.encode()).hexdigest(),
        "prev_hash": "0" * 64,
    }  # fmt: skip
    if key is not None and getattr(key, "id", None):
        entry["key"] = key.id
    if mac == "good":
        entry["mac"] = _entry_mac(key, entry)
    elif mac == "bogus":
        entry["mac"] = BOGUS
    return json.dumps(entry) + "\n"


@pytest.fixture
def store(tmp_path):
    (tmp_path / "audit").mkdir()
    cs.audit_log_path(tmp_path).write_text("")
    return tmp_path


def write(store, *lines):
    with open(cs.audit_log_path(store), "a") as f:
        f.write("".join(lines))


PINNED = {"fingerprint": FP, "possession": "checked"}
FIRST = {"to_version": 1, "from_version": 0, "version_sha256": "c" * 64}


def test_a_forged_pin_is_not_a_card_proof_under_the_key(store):
    write(store, line("operator_pinned", "u", PINNED, mac="bogus"))
    assert pinning.pinning_check(store, "u", FP) is None  # a keyless read
    assert pinning.pinning_check(store, "u", FP, KEY) == "pinning"
    assert not pinning.View(store, mac_key=KEY).possession_checked("u", FP)


def test_a_pin_with_the_right_mac_is_a_card_proof(store):
    write(store, line("operator_pinned", "u", PINNED))
    assert pinning.pinning_check(store, "u", FP, KEY) is None
    assert pinning.View(store, mac_key=KEY).possession_checked("u", FP)


def test_a_pin_under_another_key_is_not_a_card_proof(store):
    write(store, line("operator_pinned", "u", PINNED, key=bytes(32)))
    assert pinning.pinning_check(store, "u", FP, KEY) == "pinning"


def test_a_pin_with_no_mac_counts_as_the_command_line_writes_it(store):
    write(store, line("operator_pinned", "u", PINNED, mac=None))
    assert pinning.pinning_check(store, "u", FP, KEY) is None


def test_a_forged_card_check_does_not_prove_a_card_under_the_key(store):
    write(
        store,
        line("operator_pinned", "u", {"fingerprint": FP, "possession": "not checked"}, mac=None),
        line("operator_card_checked", "u", PINNED, mac="bogus"),
    )  # fmt: skip
    assert pinning.pinning_check(store, "u", FP) is None
    assert pinning.pinning_check(store, "u", FP, KEY) == "pinning"


def test_a_card_check_with_the_right_mac_proves_a_card(store):
    write(
        store,
        line("operator_pinned", "u", {"fingerprint": FP, "possession": "not checked"}, mac=None),
        line("operator_card_checked", "u", PINNED),
    )  # fmt: skip
    assert pinning.pinning_check(store, "u", FP, KEY) is None


def test_a_forged_admin_grant_is_not_in_the_view_under_the_key(store):
    write(store, line("roles_changed", "u", {"from": [], "to": ["admin"]}, mac="bogus"))
    assert pinning.View(store).admin_since("u") is not None
    assert pinning.View(store, mac_key=KEY).admin_since("u") is None
    assert not pinning.View(store, mac_key=KEY).roles


def test_an_admin_grant_with_the_right_mac_is_in_the_view(store):
    write(store, line("roles_changed", "u", {"from": [], "to": ["admin"]}))
    view = pinning.View(store, mac_key=KEY)
    assert view.admin_since("u") is not None
    assert view.admin_at("u", pinning._entry_time(json.loads(line("a", "u", {}))))


def test_a_forged_first_version_is_not_a_console_under_the_key(store):
    write(store, line("change_applied", "r", FIRST, mac="bogus"))
    assert pinning.console_exists(store) is True  # a keyless read errs toward a console
    assert pinning.console_exists(store, KEY) is False


def test_a_first_version_with_the_right_mac_is_a_console(store):
    write(store, line("change_applied", "r", FIRST))
    assert pinning.console_exists(store, KEY) is True
    assert pinning.View(store, mac_key=KEY).first == 0


def test_an_unkeyed_change_entry_is_not_a_first_version_either_way(store):
    write(store, line("change_applied", "r", FIRST, mac=None))
    assert pinning.console_exists(store) is False
    assert pinning.console_exists(store, KEY) is False


def test_a_pin_under_an_older_key_of_the_ring_counts(store):
    old = AuditKey(bytes(32), "a" * 32)
    current = AuditKey(KEY, "b" * 32, ring=(("a" * 32, bytes(32)), ("b" * 32, KEY)))
    write(store, line("operator_pinned", "u", PINNED, key=old))
    assert pinning.pinning_check(store, "u", FP, current) is None
    write(store, line("operator_pinned", "v", PINNED, mac="bogus", key=old))
    assert pinning.pinning_check(store, "v", FP, current) == "pinning"
    unknown = AuditKey(bytes(32), "c" * 32)
    write(store, line("operator_pinned", "w", PINNED, key=unknown))
    assert pinning.pinning_check(store, "w", FP, current) == "pinning"


# -- the kernel's own callers ----------------------------------------------------------------


@pytest.fixture
def site(tmp_path, monkeypatch):
    made = ConsoleSite(tmp_path, monkeypatch)
    yield made
    made.stop()


def key_of(site):
    return site.kernel.data_plane._audit_mac_key


def replace_pin(site, user, mac):
    """The user's pin entry where it stood, as a forged line carrying a MAC
    that does not check, or as one with the MAC the kernel gives."""
    log = cs.audit_log_path(site.store)
    kept = []
    for text in log.read_text().splitlines():
        entry = json.loads(text)
        if entry["action"] == "operator_pinned" and entry["resource"] == user:
            text = line(
                "operator_pinned", user, entry["details"], key=key_of(site), mac=mac,
                stamp=entry["timestamp"],
            ).rstrip("\n")  # fmt: skip
        kept.append(text)
    log.write_text("\n".join(kept) + "\n")


def test_the_kernel_counts_a_pin_only_when_its_mac_checks(site):
    fp = site.fingerprints["bob"]
    check = site.kernel._changes._pinning_check
    assert check(site.store, "bob", fp) is None
    replace_pin(site, "bob", "bogus")
    assert check(site.store, "bob", fp) == "pinning"


def test_the_kernel_counts_a_pin_whose_mac_checks(site):
    fp = site.fingerprints["bob"]
    check = site.kernel._changes._pinning_check
    assert check(site.store, "bob", fp) is None
    replace_pin(site, "bob", "good")
    assert check(site.store, "bob", fp) is None


def test_a_console_session_is_not_opened_on_a_forged_pin(site):
    site.serve()
    site.hello()
    replace_pin(site, "bob", "bogus")
    assert site.open("bob")["reason"] == "enrolment unchecked"


def test_a_console_session_is_opened_on_a_pin_whose_mac_checks(site):
    site.serve()
    site.hello()
    replace_pin(site, "bob", "good")
    assert site.open("bob")["ok"] is True


def test_a_session_verdict_is_taken_again_on_a_forged_pin(site):
    site.serve()
    site.hello()
    sid = site.login("bob")
    held = site.service.table._open[site.service.table._ref(sid)]
    _n, settings = site.service.table.settings()
    replace_pin(site, "bob", "bogus")
    held.verdict = None
    with pytest.raises(Exception) as caught:
        site.service.table.verdict(held, settings)
    assert caught.value.reason == "enrolment unchecked"


def test_the_kernel_check_fails_closed_when_the_key_cannot_be_had(site, monkeypatch):
    monkeypatch.delattr(site.kernel.data_plane, "_audit_mac_key")
    assert (
        site.kernel._changes._pinning_check(site.store, "bob", site.fingerprints["bob"])
        == "pinning"
    )


def test_the_kernel_holds_the_clock_check_to_its_audit_key(site, monkeypatch):
    import sys
    from datetime import datetime, timezone

    seen = []
    kernel_side = sys.modules["data_plane.console_trust"]
    monkeypatch.setattr(
        kernel_side,
        "clock_problem",
        lambda store, now, environ=None, mac_key=None: seen.append(mac_key),
    )
    site.kernel._changes._clock_check(datetime.now(timezone.utc))
    assert seen == [key_of(site)]


@pytest.fixture
def clock_seen(site, monkeypatch):
    """The audit key each clock check of the console API is made under; every
    check answers `clock`."""
    from core.kernel import console_api

    seen = []

    def check(store, now, environ=None, mac_key=None):
        seen.append(mac_key)
        return "clock"

    monkeypatch.setattr(console_api, "clock_problem", check)
    site.serve(start=False)
    return seen


def test_the_warm_up_reads_the_clock_under_the_audit_key(site, clock_seen):
    site.service._warm_up()
    assert clock_seen == [key_of(site)]


def test_a_test_login_session_is_held_to_the_clock_under_the_audit_key(
    site, clock_seen, monkeypatch
):
    from types import SimpleNamespace

    held = SimpleNamespace(login="c1", identity=SimpleNamespace(user="alice"))
    settings = {"test_login": {"change": "c1", "user": "alice"}}
    monkeypatch.setattr(
        site.service, "_pin", SimpleNamespace(refresh=lambda s: {"on": True})
    )
    with pytest.raises(Exception, match="test login off|Refused"):
        site.service._pin_verdict(held, settings)
    assert clock_seen == [key_of(site)]


def test_a_pin_login_is_held_to_the_clock_under_the_audit_key(site, clock_seen):
    login = {"change": "c1", "user": "alice"}
    with pytest.raises(Exception) as caught:
        site.service._test_login_checked(None, "0000", "127.0.0.1", {}, login)
    assert caught.value.reason == "clock"
    assert clock_seen == [key_of(site)]
