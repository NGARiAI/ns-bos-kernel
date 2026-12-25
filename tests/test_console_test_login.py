"""The PIN-only test login: the change that enables it, its guardrails, its
attempts, its sessions and its end (docs/CONSOLE_API.md,
docs/CHANGE_REQUESTS.md)."""

import hashlib
import json
import logging
import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from change_site import CERT_A, Site, setop
from console_site import BIND, ConsoleSite
from pin_login_values import PBKDF2, PIN, SALT, back_login, op_value, stored

from core.kernel import console_api, posture
from core.kernel.data_plane import KEYLESS_ACTIONS, console_cli, ocsf, rng
from core.kernel.data_plane import changes as ch
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane import console_test_login as ctl
from core.kernel.data_plane.console_sessions import settings_in_force

ROOT = Path(__file__).resolve().parent.parent
LOOPBACK = "127.0.0.1"
WRONG = "ZZZZZZZZZZZZZZZZ"


# -- a kernel with the console on, and a test login the log backs ------------------------


@pytest.fixture
def site(tmp_path, monkeypatch):
    made = ConsoleSite(tmp_path, monkeypatch)
    yield made
    made.stop()
    made.kernel.stop()


@pytest.fixture
def live(site):
    site.serve()
    site.hello()
    return site


def kernel_ctl(site):
    """The copy of the module the kernel under test runs: the kernel imports
    its parts flat, so a patch of the test's own copy would change nothing."""
    return sys.modules[type(site.kernel._pin_login).__module__]


def stamp_at(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def turn_on(site, user="alice", hours=1):
    """A version that holds a test login for user, with the enabling entry and
    a clean state file, as an applied change leaves them. The login's clock is
    the site's."""
    login = site.kernel._pin_login
    login._wall, login._mono, login._timers = site.clock.wall, site.clock.mono, False
    change = rng.random_hex(8)
    ends = stamp_at(site.clock.wall() + hours * 3600)
    value = stored(change, ends, user=user, hours=hours)
    site.change(test_login=value)
    site.kernel._changes_audit(
        "console_test_login_enabled",
        "alice",
        user,
        {"change": change, "expires_at": ends, "hours": hours, "reason": "a trial"},
    )
    ctl.init_state(site.store, change)
    login.enabled(change, user, ends)
    return change


def attempt(site, pin=PIN, source=LOOPBACK, wait=True):
    """One attempt, after the interval the limiter asks for."""
    if wait:
        site.clock.advance(ctl.ATTEMPT_INTERVAL_SECONDS + 0.1)
    return site.raw("test_login", {"pin": pin, "source": source})


def reason_of(reply) -> str:
    assert reply["ok"] is False, reply
    return reply["reason"]


def state_of(site) -> dict:
    return json.loads(ctl.state_path(site.store).read_text())


def log_text(site) -> str:
    return (site.store / "audit" / "sovereign_audit.log").read_text()


# -- off by default ----------------------------------------------------------------------------


def test_test_login_is_off_by_default(live):
    hello = live.hello()
    assert hello["test_login"] is False and hello["test_expires_at"] is None
    assert live.ok("console_banner")["test_login"] is False
    assert reason_of(attempt(live)) == "test login off"
    assert live.kernel._pin_login.refresh(cs.effective({})) == {
        "on": False, "user": None, "expires_at": None, "why": None,
    }  # fmt: skip
    assert live.kernel._test_login_status() == {
        "on": False, "user": None, "expires_at": None,
    }  # fmt: skip
    assert not ctl.state_path(live.store).exists()
    assert (
        live.raw("overview", {"sid": live.login("bob")})["result"]["console"][
            "test_login"
        ]
        is False
    )
    assert live.raw("console_hello", {})["test_mode"] is False


# -- a verifier counts only inside an audited version -----------------------------------------------


def test_a_verifier_outside_an_audited_version_enables_nothing(live):
    # a version file with a test login and a pointer, and no entry for it
    base = cs.in_force(live.store, live.kernel.data_plane._audit_mac_key)
    number = cs.next_number(live.store, base.number)
    console = json.loads(json.dumps(base.settings["console"]))
    console["test_login"] = stored()
    record = {
        "version": 1, "number": number, "change": None, "from_version": base.number,
        "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0,
        "settings": {"console": console},
    }  # fmt: skip
    cs.version_path(live.store, number).write_bytes(cs.version_bytes(record))
    cs.write_pointer(live.store, number)
    ctl.init_state(live.store, stored()["change"])
    assert reason_of(attempt(live)) == "test login off"
    assert live.hello()["test_login"] is False


def test_a_version_with_no_enabling_entry_or_another_end_time_enables_nothing(live):
    login = stored(
        change="a" * 16, expires_at=stamp_at(live.clock.wall() + 3600), user="alice"
    )
    live.change(test_login=login)  # the version is backed, the login's entry is not
    ctl.init_state(live.store, login["change"])
    assert reason_of(attempt(live)) == "test login off"
    # an entry for an end time that is not the version's counts for nothing
    live.kernel._changes_audit(
        "console_test_login_enabled", "alice", "alice",
        {"change": login["change"], "expires_at": stamp_at(live.clock.wall() + 99999)},
    )  # fmt: skip
    live.kernel._pin_login._enabled.clear()
    live.kernel._pin_login._loaded = False
    assert reason_of(attempt(live)) == "test login off"
    # an entry that is not keyed counts for nothing either
    live.log(
        "console_test_login_enabled", "alice",
        {"change": login["change"], "expires_at": login["expires_at"]},
    )  # fmt: skip
    live.kernel._pin_login._loaded = False
    assert reason_of(attempt(live)) == "test login off"


def test_the_settings_schema_takes_only_a_whole_login(live):
    assert cs.test_login_problem(op_value()) is None
    assert cs.test_login_problem(op_value(), stored=True) is None
    assert cs.test_login_problem(stored(), stored=True) is None
    assert cs.test_login_problem(stored())  # a request names no end time
    for bad in (
        {**op_value(), "hours": 25},
        {**op_value(), "hours": 0},
        {**op_value(), "hours": True},
        {**op_value(), "hours": 1.5},
        {**op_value(), "iterations": 1000},
        {**op_value(), "iterations": 600001},
        {**op_value(), "salt": "00" * 8},
        {**op_value(), "salt": SALT.upper()},
        {**op_value(), "pbkdf2": PBKDF2[:-2]},
        {**op_value(), "user": "bad user"},
        {**op_value(), "reason": ""},
        {**op_value(), "reason": "x" * 201},
        {**op_value(), "reason": "a\nb"},
        {**op_value(), "extra": 1},
        {k: v for k, v in op_value().items() if k != "salt"},
        {**stored(), "change": "XYZ"},
        {**stored(), "expires_at": "tomorrow"},
        {**op_value(), "change": "a" * 16},
        "text",
    ):
        assert cs.test_login_problem(bad, stored=True), bad
    assert cs.settings_problem({"console": {"test_login": {**op_value(), "hours": 99}}})
    assert cs.path_spec("/console/test_login")[0] == "console.test_login"


# -- the PIN and its verifier -----------------------------------------------------------------------


def test_the_pin_is_kept_as_pbkdf2_sha256_600000_with_a_16_byte_salt(monkeypatch):
    seen = []
    real = rng.random_bytes
    monkeypatch.setattr(
        rng, "random_bytes", lambda n, env=None: seen.append(n) or real(n, env)
    )
    pin = ctl.mint_pin()
    value = ctl.make_value("bob", 3, "a trial", pin)
    assert seen == [10, 16]  # 80 bits for the PIN, 16 bytes of salt
    assert len(pin) == 16 and set(pin) <= set(ctl.PIN_ALPHABET)
    assert len(set(ctl.PIN_ALPHABET)) == 32 and not set("ILOU") & set(ctl.PIN_ALPHABET)
    assert value["iterations"] == 600000 == cs.TEST_LOGIN_ITERATIONS
    assert len(bytes.fromhex(value["salt"])) == 16
    assert bytes.fromhex(value["pbkdf2"]) == hashlib.pbkdf2_hmac(
        "sha256", pin.encode(), bytes.fromhex(value["salt"]), 600000, dklen=32
    )
    assert len(value["pbkdf2"]) == 64
    assert pin not in json.dumps(value)
    assert set(value) == {"user", "hours", "reason", "salt", "iterations", "pbkdf2"}
    assert ctl.mint_pin() != pin and ctl.mint_pin() != ctl.mint_pin()
    assert ctl.display_pin(pin).replace("-", "") == pin
    assert len(ctl.display_pin(pin)) == 19


def test_a_pin_is_compared_in_constant_time_as_typed_or_pasted(monkeypatch):
    login = op_value()
    calls = []
    real = ctl.hmac.compare_digest
    monkeypatch.setattr(
        ctl.hmac, "compare_digest", lambda a, b: calls.append((a, b)) or real(a, b)
    )
    assert ctl.pin_matches(login, PIN)
    assert ctl.pin_matches(login, "abcd-efgh jkmn-pqrs")
    assert not ctl.pin_matches(login, PIN[:-1])
    assert not ctl.pin_matches(login, PIN + "0")
    assert not ctl.pin_matches(login, "\udc80" * 4)
    assert len(calls) == 5 and all(len(a) == len(b) == 32 for a, b in calls)


def test_the_module_uses_no_scrypt_or_argon_and_keeps_no_pin():
    text = (ROOT / "core/kernel/data_plane/console_test_login.py").read_text()
    for word in ("scrypt", "argon", "md5", "sha1", "urandom", "secrets", "random."):
        assert word not in text.lower().replace("rng.random_bytes", ""), word
    assert "hashlib.pbkdf2_hmac" in text and "hmac.compare_digest" in text


# -- three failures lock it -------------------------------------------------------------------------


def test_three_failures_lock_until_a_new_enable(live):
    change = turn_on(live)
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert state_of(live)["failures"] and not state_of(live)["locked"]
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert state_of(live)["locked"] is True
    # the right PIN does not help now
    assert reason_of(attempt(live, PIN)) == "test login locked"
    assert reason_of(attempt(live, PIN)) == "test login locked"
    (gone,) = live.entries("console_test_login_disabled")
    assert gone["details"] == {"change": change, "reason": "locked"}
    assert gone["resource"] == "alice" and "mac" in gone
    # the lock is in the log: a state file put back clean changes nothing, and
    # neither does a fresh kernel reading the log
    ctl.init_state(live.store, change)
    assert reason_of(attempt(live, PIN)) == "test login locked"
    ctl.state_path(live.store).unlink()
    assert reason_of(attempt(live, PIN)) == "test login locked"
    again = ctl.PinLogin(
        live.store,
        audit=live.kernel._changes_audit,
        mac_key=lambda: live.kernel.data_plane._audit_mac_key,
        settings=lambda: settings_in_force(
            live.store, live.kernel.data_plane._audit_mac_key
        ),
        wall=live.clock.wall,
        mono=live.clock.mono,
        timers=False,
    )
    _n, settings = settings_in_force(live.store, live.kernel.data_plane._audit_mac_key)
    assert again.refresh(settings)["on"] is False
    # a new enable makes a new login with a clean count
    turn_on(live)
    assert live.hello()["test_login"] is True
    assert attempt(live, PIN)["ok"] is True


def test_failures_count_only_when_consecutive_and_inside_15_minutes(live):
    turn_on(live)
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert attempt(live, PIN)["ok"] is True  # a success clears the count
    assert state_of(live)["failures"] == []
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    live.clock.advance(ctl.FAILURE_WINDOW_SECONDS)  # the first two are too old
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert len(state_of(live)["failures"]) == 1 and not state_of(live)["locked"]
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert not state_of(live)["locked"]
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert state_of(live)["locked"] is True


def test_the_count_is_written_before_the_pin_is_compared_and_before_the_reply(
    live, monkeypatch
):
    turn_on(live)
    seen = []
    kctl = kernel_ctl(live)
    real = kctl.pin_matches

    def spy(login, text):
        seen.append(json.loads(ctl.state_path(live.store).read_text())["failures"])
        return real(login, text)

    monkeypatch.setattr(kctl, "pin_matches", spy)
    assert attempt(live, PIN)["ok"] is True
    assert len(seen[0]) == 1  # the attempt was already counted as a failure
    assert state_of(live)["failures"] == []  # and a match clears it
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert len(state_of(live)["failures"]) == 1
    mode = ctl.state_path(live.store).stat().st_mode
    assert stat.S_IMODE(mode) == 0o600


def test_an_attempt_whose_count_cannot_be_written_is_refused(live, monkeypatch):
    turn_on(live)
    kctl = kernel_ctl(live)
    real = kctl.write_state

    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(kctl, "write_state", broken)
    assert reason_of(attempt(live, PIN)) == "not recorded"
    assert reason_of(attempt(live, WRONG)) == "not recorded"
    assert not live.entries("console_session_opened")
    assert not [e for e in live.entries("console_test_login") if e["details"]["ok"]]
    # the count written, the reset after a match not: the attempt is refused
    calls = []

    def second_fails(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise OSError("disk full")
        return real(*args, **kwargs)

    monkeypatch.setattr(kctl, "write_state", second_fails)
    assert reason_of(attempt(live, PIN)) == "not recorded"
    assert len(state_of(live)["failures"]) == 1  # the attempt stays counted
    monkeypatch.setattr(kctl, "write_state", real)
    assert attempt(live, PIN)["ok"] is True


def test_an_unreadable_state_file_means_off(live):
    change = turn_on(live)
    path = ctl.state_path(live.store)
    good = path.read_text()
    for damaged in (
        None,  # missing
        "",
        "not json",
        "[]",
        good.replace('"version": 1', '"version": 2'),
        good.replace('"off": false', '"off": 0'),
        json.dumps({**json.loads(good), "extra": 1}),
        json.dumps({**json.loads(good), "failures": [1, 2, 3, 4]}),
        json.dumps({**json.loads(good), "failures": [-1]}),
        json.dumps({**json.loads(good), "change": "b" * 16}),
        '{"a":1,"a":2}',
    ):
        path.unlink(missing_ok=True)
        if damaged is not None:
            path.write_text(damaged)
        assert ctl.read_state(live.store) is None or damaged is not None
        assert reason_of(attempt(live, PIN)) == "test login off", damaged
        assert live.hello()["test_login"] is False
    path.unlink(missing_ok=True)
    target = live.tmp_path / "elsewhere"
    target.write_text(good)
    path.symlink_to(target)  # a link is not read
    assert reason_of(attempt(live, PIN)) == "test login off"
    path.unlink()
    ctl.init_state(live.store, change)
    assert attempt(live, PIN)["ok"] is True


# -- the source ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "192.0.2.1",
        "127.0.0.2",
        "::ffff:127.0.0.1",
        "localhost",
        "::",
        "203.0.113.9",
        "0:0:0:0:0:0:0:1",
    ],
)
def test_an_attempt_from_any_source_but_127_0_0_1_or_loopback_ipv6_is_refused(
    live, source
):
    turn_on(live)
    assert reason_of(attempt(live, PIN, source)) == "source"
    assert state_of(live)["failures"] == []  # not counted: it never reached the PIN
    assert not live.entries("console_session_opened")[1:]


def test_127_0_0_1_and_loopback_ipv6_are_served(live):
    turn_on(live)
    assert attempt(live, PIN, "::1")["ok"] is True
    assert attempt(live, PIN, "127.0.0.1")["ok"] is True


def test_a_bind_off_loopback_is_an_off_login_even_with_a_valid_version(live):
    turn_on(live)
    wide = {"interface": "mgmt0", "address": "192.0.2.10", "port": 443}
    settings = live.service.table.settings()[1]
    with pytest.raises(kernel_ctl(live).PinRefusal) as caught:
        live.kernel._pin_login.attempt({**settings, "bind": wide}, PIN)
    assert caught.value.reason == "test login off"
    assert state_of(live)["failures"] == []
    assert BIND["address"] == "127.0.0.1"


def test_attempts_are_limited_to_one_in_each_interval(live):
    turn_on(live)
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert reason_of(attempt(live, WRONG, wait=False)) == "rate"
    live.clock.advance(1.0)
    assert reason_of(attempt(live, WRONG, wait=False)) == "rate"
    live.clock.advance(1.2)
    assert reason_of(attempt(live, WRONG, wait=False)) == "wrong pin"
    assert ctl.ATTEMPT_INTERVAL_SECONDS == 2.0
    assert len(state_of(live)["failures"]) == 2  # a refused attempt is not counted


def test_an_attempt_that_is_not_two_text_arguments_is_a_bad_request(live):
    turn_on(live)
    for args in (
        {"pin": 5, "source": LOOPBACK},
        {"pin": PIN},
        {"pin": PIN, "source": LOOPBACK, "extra": 1},
        {"pin": "", "source": LOOPBACK},
        {"pin": "x" * 65, "source": LOOPBACK},
    ):
        live.clock.advance(3)
        assert live.raw("test_login", args)["error"] == "bad request"


# -- opening a session ------------------------------------------------------------------------------


def test_a_test_session_holds_viewer_only(live):
    turn_on(live, user="alice")  # alice holds console-operator and admin
    reply = attempt(live)
    assert reply["ok"] is True
    opened = reply["result"]
    assert opened["roles"] == ["console-viewer"] and opened["admin"] is False
    assert opened["user"] == "alice" and opened["test_mode"] is True
    sid = opened["sid"]
    assert live.ok("overview", sid=sid)["console"]["test_login"] is True
    for method in ("agents", "approvals", "audit_state", "posture", "people", "models",
                   "aibom", "settings"):  # fmt: skip
        assert live.raw(method, {"sid": sid})["ok"] is True, method
    for method in ("audit_verify_start", "posture_run", "evidence", "sessions"):
        assert live.refused(method, sid=sid) == "role", method
    # a card session of the same operator still has its own roles
    card = live.login("alice")
    assert live.raw("sessions", {"sid": card})["ok"] is True
    assert live.raw("audit_verify_start", {"sid": card})["ok"] is True
    assert live.service.table.get(sid).factor == "pin only"


def test_a_test_session_has_the_viewer_role_and_no_other_whoever_the_user(live):
    turn_on(live, user="carol")  # carol holds console-approver
    opened = attempt(live)["result"]
    assert opened["roles"] == ["console-viewer"] and opened["user"] == "carol"
    assert (
        live.refused("change_confirm_code", sid=opened["sid"], change="a" * 16)
        == "role"
    )


def test_a_test_session_never_receives_a_confirm_code(live):
    turn_on(live, user="alice")
    sid = attempt(live)["result"]["sid"]
    assert live.refused("change_confirm_code", sid=sid, change="a" * 16) == "role"
    # even for the change its own user requested
    assert live.service.table.get(sid).identity.roles == ("console-viewer",)


def test_a_test_session_can_never_draft_apply_revert_cancel_sign_or_confirm(live):
    turn_on(live)
    sid = attempt(live)["result"]["sid"]
    for method in (
        "change_draft", "change_apply", "change_revert", "change_cancel",
        "change_sign", "change_confirm", "sign", "confirm", "set_roles",
    ):  # fmt: skip
        assert live.raw(method, {"sid": sid})["error"] == "unknown method"
    assert "test_login" not in {
        m for m, role in console_api.CONSOLE_METHOD_ROLES.items() if role == "session"
    }
    assert console_api.CONSOLE_METHOD_ROLES["test_login"] == console_api.PROCESS


def test_a_session_is_refused_for_a_user_who_is_not_a_named_pinned_operator(live):
    turn_on(live, user="alice")
    (live.store / "operators" / "alice.json").unlink()
    assert reason_of(attempt(live)) == "not named"
    (live.store / "operators" / "alice.json").write_bytes(b"{}")
    assert reason_of(attempt(live)) in ("not named", "not enrolled")


def test_a_test_session_ends_when_its_operator_is_unnamed_or_unpinned(live):
    turn_on(live)
    sid = attempt(live)["result"]["sid"]
    assert live.ok("overview", sid=sid)
    (live.store / "operators" / "alice.pem").unlink()
    assert live.refused("overview", sid=sid) == "session ended"
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "test login off"
    assert closed["details"]["factor"] == "pin only"


def test_the_per_operator_and_total_caps_apply_to_test_sessions(live):
    turn_on(live, user="alice")
    assert attempt(live)["ok"] and attempt(live)["ok"]
    assert reason_of(attempt(live)) == "busy"


# -- every entry a test session causes says so ------------------------------------------------------


def test_every_entry_a_test_session_causes_says_pin_only(live):
    change = turn_on(live)
    sid = attempt(live)["result"]["sid"]
    live.ok("overview", sid=sid)
    live.refused("sessions", sid=sid)
    live.clock.advance(61)
    live.call("session_close", sid=sid, reason="logout")
    live.service.flush(force=True)
    opened = live.entries("console_session_opened")[-1]
    reads = live.entries("console_reads")[-1]
    closed = live.entries("console_session_closed")[-1]
    refused = live.entries("console_session_refused")[-1]
    tried = live.entries("console_test_login")[-1]
    for entry in (opened, reads, closed, refused, tried):
        assert entry["details"]["factor"] == "pin only", entry["action"]
        assert entry["details"]["via"] == "console-test", entry["action"]
    assert opened["details"]["fingerprint"] == "-"
    assert tried["details"]["ok"] is True and tried["details"]["source"] == LOOPBACK
    assert tried["details"]["change"] == change
    card = live.login("bob")
    assert live.entries("console_session_opened")[-1]["details"]["factor"] == "card"
    assert card


def test_every_attempt_is_recorded(live):
    change = turn_on(live)
    assert reason_of(attempt(live, PIN, "192.0.2.1")) == "source"
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert reason_of(attempt(live, WRONG, wait=False)) == "rate"
    assert attempt(live)["ok"] is True
    for _ in range(3):  # the third locks
        assert reason_of(attempt(live, WRONG)) == "wrong pin"
    for _ in range(4):
        assert reason_of(attempt(live, PIN)) == "test login locked"
    live.service.flush(force=True)
    tries = live.entries("console_test_login")
    assert [(t["details"]["ok"], t["details"]["reason"]) for t in tries] == [
        (False, "wrong pin"), (True, "ok"), (False, "wrong pin"),
        (False, "wrong pin"), (False, "wrong pin"),
    ]  # fmt: skip
    assert [t["details"]["failures"] for t in tries] == [1, 0, 1, 2, 3]
    assert tries[-1]["details"]["locked"] is True
    assert {t["details"]["source"] for t in tries} == {LOOPBACK}
    assert "mac" in tries[0] and tries[0]["resource"] == "alice"
    folded = {
        e["details"]["reason"]: e["details"]["count"]
        for e in live.entries("console_session_refused")
    }
    assert folded["test login locked"] == 4  # after the lock: one folded entry
    assert folded["source"] == 1 and folded["rate"] == 1
    assert change in log_text(live)
    for text in (PIN, ctl.display_pin(PIN), WRONG, PBKDF2):
        assert text not in log_text(live)


def test_an_attempt_entry_that_cannot_be_written_holds_the_next_reads(
    live, monkeypatch
):
    turn_on(live)
    sid = live.login("bob")
    real = live.kernel._changes_audit

    def refuse(action, *args):
        if action == "console_test_login":
            raise OSError("no room")
        return real(action, *args)

    monkeypatch.setattr(live.kernel, "_changes_audit", refuse)
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    monkeypatch.setattr(live.kernel, "_changes_audit", real)
    live.clock.advance(61)
    assert live.service.flush()
    assert live.entries("console_test_login")
    assert live.ok("overview", sid=sid)


def test_a_success_that_cannot_be_recorded_opens_no_session(live, monkeypatch):
    turn_on(live)
    real = live.kernel._changes_audit

    def refuse(action, *args):
        if action in ("console_test_login", "console_session_opened"):
            raise OSError("no room")
        return real(action, *args)

    monkeypatch.setattr(live.kernel, "_changes_audit", refuse)
    assert reason_of(attempt(live)) == "not recorded"
    assert not live.service.table.sessions()
    monkeypatch.setattr(live.kernel, "_changes_audit", real)
    live.service.flush(force=True)
    calls = []

    def second(action, *args):
        calls.append(action)
        if action == "console_session_opened":
            raise OSError("no room")
        return real(action, *args)

    monkeypatch.setattr(live.kernel, "_changes_audit", second)
    assert reason_of(attempt(live)) == "not recorded"
    assert not live.service.table.sessions()


# -- every reply carries test_mode ---------------------------------------------------------------------


def test_every_reply_carries_test_mode_and_the_end_time(live):
    ends = stamp_at(live.clock.wall() + 3600)
    sid = live.login("bob")
    assert live.raw("overview", {"sid": sid})["test_mode"] is False
    turn_on(live)
    for reply in (
        live.raw("overview", {"sid": sid}),
        live.raw("console_banner"),
        live.raw("nothing_like_it"),
        live.raw("overview", {"sid": "0" * 64}),
        live.raw("overview", {"sid": sid, "bogus": 1}),
        attempt(live, WRONG),
    ):
        assert reply["test_mode"] is True, reply
        assert reply["test_expires_at"] == ends
    hello = live.hello()
    assert hello["test_login"] is True and hello["test_expires_at"] == ends
    overview = live.ok("overview", sid=sid)
    assert overview["console"]["test_login"] is True
    assert overview["console"]["test_expires_at"] == ends
    assert live.ok("settings", sid=sid)["settings"]["test_login"] is True
    assert live.kernel._test_login_status() == {
        "on": True, "user": "alice", "expires_at": ends,
    }  # fmt: skip
    assert live.kernel.get_status()["console"]["test_login"]["on"] is True
    live.clock.advance(3601)
    assert live.raw("overview", {"sid": sid})["test_mode"] is False


# -- the end ------------------------------------------------------------------------------------------------


def test_test_login_turns_off_at_expiry_and_ends_its_sessions(live):
    change = turn_on(live, hours=1)
    sid = attempt(live)["result"]["sid"]
    for _ in range(12):  # an operator at work: the idle time never runs out
        live.clock.advance(290)
        assert live.ok("overview", sid=sid)
    live.clock.advance(100)
    assert live.ok("overview", sid=sid)
    live.clock.advance(30)  # past the hour
    live.service.tick()
    assert live.refused("overview", sid=sid) == "session ended"
    (gone,) = live.entries("console_test_login_disabled")
    assert gone["details"] == {"change": change, "reason": "expired"}
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "test login off"
    assert reason_of(attempt(live)) == "test login expired"
    assert len(live.entries("console_test_login_disabled")) == 1


def test_an_attempt_alone_turns_an_ended_login_off(live):
    change = turn_on(live, hours=1)
    live.clock.advance(3601)
    assert reason_of(attempt(live)) == "test login expired"
    (gone,) = live.entries("console_test_login_disabled")
    assert (
        gone["details"]["change"] == change and gone["details"]["reason"] == "expired"
    )


def test_the_kernel_tick_turns_an_ended_login_off(live):
    turn_on(live, hours=1)
    sid = attempt(live)["result"]["sid"]
    live.clock.advance(3601)
    live.kernel.tick()
    assert live.entries("console_test_login_disabled")
    live.service.tick()
    assert live.refused("overview", sid=sid) == "session ended"


def test_a_clock_set_back_does_not_stretch_the_login(live):
    turn_on(live, hours=1)
    assert attempt(live)["ok"] is True
    live.clock.mono_value += 3601  # the boot clock kept counting
    live.clock.wall_value -= 200  # the wall clock was set back, inside the slack
    assert reason_of(attempt(live)) == "test login expired"


def test_the_timer_is_set_for_the_end_of_the_login(live, monkeypatch):
    armed = []

    class Timer:
        def __init__(self, left, fn):
            armed.append(left)
            self.daemon = False

        def start(self):
            armed.append("started")

        def cancel(self):
            armed.append("cancelled")

    monkeypatch.setattr(ctl.threading, "Timer", lambda left, fn: Timer(left, fn))
    live.kernel._pin_login._timers = True
    ends = stamp_at(live.clock.wall() + 600)
    live.kernel._pin_login._wall = live.clock.wall
    live.kernel._pin_login._arm(ends)
    assert armed[0] == pytest.approx(600 + ctl.TIMER_SLACK_SECONDS, abs=1.5)
    assert armed[1] == "started"
    live.kernel._pin_login.close()
    assert armed[-1] == "cancelled"
    live.kernel._pin_login._timers = False


def test_the_timer_runs_the_tick(live, monkeypatch):
    turn_on(live, hours=1)
    live.clock.advance(3601)
    live.kernel._pin_login._fired()
    assert (
        live.entries("console_test_login_disabled")[0]["details"]["reason"] == "expired"
    )


# -- the off switch ---------------------------------------------------------------------------------------------


def test_the_off_switch_needs_no_card_and_cannot_turn_it_on(live, capsys):
    change = turn_on(live)
    sid = attempt(live)["result"]["sid"]
    env = {"NGARI_DATA_DIR": str(live.store.parent)}  # no card, no PIN
    assert (
        console_cli.cli(
            ["--data-dir", str(live.store.parent), "test-login", "disable"], env
        )
        == 0
    )
    assert "switched off" in capsys.readouterr().out
    assert state_of(live)["off"] is True and state_of(live)["change"] == change
    live.service.tick()
    assert live.refused("overview", sid=sid) == "session ended"
    assert reason_of(attempt(live)) == "test login off"
    (gone,) = live.entries("console_test_login_disabled")
    assert gone["details"] == {"change": change, "reason": "operator"}
    # again: still off, nothing turned on, nothing else changed
    before = ctl.state_path(live.store).read_bytes()
    assert (
        console_cli.cli(
            ["--data-dir", str(live.store.parent), "test-login", "disable"], env
        )
        == 0
    )
    assert "already" in capsys.readouterr().out
    assert ctl.state_path(live.store).read_bytes() == before
    # no state file: it makes none
    ctl.state_path(live.store).unlink()
    assert (
        console_cli.cli(
            ["--data-dir", str(live.store.parent), "test-login", "disable"], env
        )
        == 0
    )
    assert not ctl.state_path(live.store).exists()
    # nothing in the module writes the off switch to false
    text = (ROOT / "core/kernel/data_plane/console_test_login.py").read_text()
    assert text.count("off=True") == 1
    assert "off=False" not in text.replace("off=False,", "")


def test_the_off_switch_with_no_test_login_says_so(live, capsys):
    env = {}
    assert (
        console_cli.cli(
            ["--data-dir", str(live.store.parent), "test-login", "disable"], env
        )
        == 0
    )
    assert "not on" in capsys.readouterr().out
    assert not ctl.state_path(live.store).exists()


def test_the_off_switch_keeps_a_lock_and_the_failures(live, capsys):
    turn_on(live)
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    before = state_of(live)
    assert (
        console_cli.cli(
            ["--data-dir", str(live.store.parent), "test-login", "disable"], {}
        )
        == 0
    )
    after = state_of(live)
    assert after["failures"] == before["failures"] and after["off"] is True


# -- clear on enable and disable ----------------------------------------------------------------------------------


def test_a_version_without_the_login_turns_it_off_and_ends_sessions(live):
    change = turn_on(live)
    sid = attempt(live)["result"]["sid"]
    live.change(test_login=None, enabled=True)  # a later version without it
    live.service.tick()
    live.kernel.tick()
    assert live.refused("overview", sid=sid) == "session ended"
    (gone,) = live.entries("console_test_login_disabled")
    assert gone["details"] == {"change": change, "reason": "version"}
    assert reason_of(attempt(live)) == "test login off"


# -- the engine: a signed change, the bind, the end time --------------------------------------------------------------


@pytest.fixture
def csite(soft_card, tmp_path, monkeypatch):
    made = Site(tmp_path, soft_card, monkeypatch)
    made.pin = ctl.PinLogin(
        made.store,
        audit=made.audit,
        mac_key=lambda: made.plane._audit_mac_key,
        settings=lambda: settings_in_force(made.store, made.plane._audit_mac_key),
        wall=lambda: made.clock.now().timestamp(),
        mono=made.clock.boot,
        timers=False,
    )
    made.engine = made.make_engine(on_test_login=made.pin.enabled)
    monkeypatch.setattr(console_cli, "stdout_is_tty", lambda: True)
    made.real_trust_problem = console_cli.trust_problem
    monkeypatch.setattr(console_cli, "trust_problem", lambda store, env, user: None)
    return made


def console_on(site):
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


def enable_cli(site, *extra, user="alice", hours="2", by="alice"):
    return site.console(
        by, "test-login", "enable", "--user", user, "--hours", hours,
        "--reason", "testing the console", *extra, "PIN",
    )  # fmt: skip


def pin_of(out: str) -> str:
    found = re.search(r"PIN ([0-9A-Z]{4}(?:-[0-9A-Z]{4}){3})", out)
    assert found, out
    return found.group(1).replace("-", "")


def applied_login(site, hours="2"):
    rc, out, err = enable_cli(site, hours=hours)
    assert rc == 0, err
    (mark,) = sorted((site.store / "changes" / "marks").iterdir())
    change = json.loads(mark.read_text())["change"]
    result = site.engine.apply(change)
    return pin_of(out), change, result


def test_enabling_needs_a_signed_change_and_a_loopback_bind(csite):
    # nothing is on, the console is off: the command refuses before it makes a PIN
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "console is off" in err and "PIN " not in out
    console_on(csite)
    # a request for the class cannot be drafted by hand
    with pytest.raises(SystemExit):
        csite.changes("alice", "draft", "console.test_login", "--by", "alice",
                      *setop("/console/test_login", op_value("alice")))  # fmt: skip
    # a request made by the same code as the command line, unsigned: refused
    request = ch.make_request(
        csite.store, "console.test_login",
        [{"op": "set", "path": "/console/test_login", "value": op_value("alice")}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "by hand", now=csite.clock.now(),
    )  # fmt: skip
    ch.file_request(csite.store, request)
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(request["id"])
    assert caught.value.reason == "unsigned"
    # signed and applied
    rc, _out, err = csite.sign("alice", request["id"])
    assert rc == 0, err
    csite.engine.apply(request["id"])
    login = cs.effective(csite.in_force().settings)["test_login"]
    assert login["change"] == request["id"] and login["user"] == "alice"
    assert ctl.read_state(csite.store)["change"] == request["id"]


def test_enabling_is_refused_for_a_bind_off_loopback(csite):
    console_on(csite)

    def ok(bind):
        return {"name": "bind is loopback or an address of a named interface",
                "result": "pass", "detail": ""}  # fmt: skip

    wide = {"interface": "mgmt0", "address": "192.0.2.10", "port": 443}
    base = csite.in_force().settings
    after = {"console": {**base["console"], "bind": wide, "allow": ["192.0.2.32/28"]}}
    tests = ch.policy_tests(
        csite.store, after, {"console": {**after["console"], "test_login": op_value("alice")}},
        interface_check=ok,
    )  # fmt: skip
    failed = {t["name"] for t in tests if t["result"] == "fail"}
    assert failed == {"test login needs a loopback bind"}
    assert ch.TEST_LOGIN_CLASS == "console.test_login"


def test_the_command_makes_the_pin_shows_it_once_and_keeps_it_nowhere(csite, capsys):
    console_on(csite)
    rc, out, err = enable_cli(csite)
    assert rc == 0, err
    pin = pin_of(out)
    assert out.count(ctl.display_pin(pin)) == 1 and pin not in err
    assert "single factor" in out
    everything = ""
    for path in sorted(csite.data.rglob("*")):
        if path.is_file() and path.name != "sovereign_audit.log.lock":
            everything += path.read_text(errors="replace")
    assert pin not in everything and ctl.display_pin(pin) not in everything
    (mark,) = (csite.store / "changes" / "marks").iterdir()
    change = json.loads(mark.read_text())["change"]
    request = ch.read_request(csite.store, change)
    (op,) = request["ops"]
    assert set(op["value"]) == {
        "user",
        "hours",
        "reason",
        "salt",
        "iterations",
        "pbkdf2",
    }
    assert (
        op["value"]["pbkdf2"]
        == ctl.derive(pin, bytes.fromhex(op["value"]["salt"])).hex()
    )
    assert request["declared"] == {
        "dangerous": False, "approvals": 0, "confirm_seconds": 0, "reduces_exposure": False,
    }  # fmt: skip
    filed = csite.entries("change_filed")[-1]
    assert filed["details"]["class"] == "console.test_login"
    # the signed record is the card's, from the admin who ran the command
    signed = csite.entries("change_signed")[-1]
    assert signed["actor"] == "alice" and signed["details"]["role"] == "requester"


def test_the_command_refuses_what_a_login_cannot_be(csite):
    console_on(csite)
    filed = len(csite.entries("change_filed"))
    for extra, text in (
        ({"hours": "0"}, "hours"),
        ({"hours": "25"}, "hours"),
        ({"user": "nobody"}, "named operator"),
    ):
        rc, out, err = enable_cli(csite, **extra)
        assert rc == 1 and text in err and "PIN " not in out, (extra, err)
    rc, out, err = csite.console(
        "alice", "test-login", "enable", "--user", "alice", "--hours", "1",
        "--reason", "", "PIN",
    )  # fmt: skip
    assert rc == 1 and "PIN " not in out
    assert len(csite.entries("change_filed")) == filed


def test_only_an_admin_s_card_signs_the_enable(csite):
    console_on(csite)
    csite.set_roles({"alice": ["admin"], "bob": ["author"], "carol": ["admin"]})
    rc, out, err = enable_cli(csite, by="bob")
    assert rc == 1 and "PIN " not in out and "admin" in err


def test_a_signed_enable_is_one_signature_with_no_second_person_and_no_timer(csite):
    console_on(csite)
    pin, _change, result = applied_login(csite)
    assert result["confirm_until"] is None and len(pin) == 16
    (entry,) = csite.entries("change_applied")[-1:]
    assert entry["details"]["derived"] == {
        "dangerous": False, "approvals": 0, "reduces_exposure": False, "confirm_seconds": 0,
    }  # fmt: skip
    assert len(entry["details"]["signers"]) == 1


def test_expiry_is_fixed_at_apply_and_at_most_24_hours(csite):
    console_on(csite)
    rc, _out, err = enable_cli(csite, hours="24")
    assert rc == 0, err
    (mark,) = sorted((csite.store / "changes" / "marks").iterdir())
    change = json.loads(mark.read_text())["change"]
    request = ch.read_request(csite.store, change)
    csite.clock.advance(20 * 60)  # inside the single signer's window
    applied_at = csite.clock.now()
    csite.engine.apply(change)
    login = cs.effective(csite.in_force().settings)["test_login"]
    ends = datetime.strptime(login["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    drafted = datetime.strptime(request["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    assert abs((ends - (applied_at + timedelta(hours=24))).total_seconds()) < 2
    assert ends - drafted >= timedelta(hours=24, minutes=19)  # not the draft's time
    assert login["hours"] == 24
    assert request["ops"][0]["value"].keys().isdisjoint({"expires_at", "change"})
    # the settings can never hold more than 24 hours
    assert cs.test_login_problem({**stored(), "hours": 25}, stored=True)
    entry = csite.entries("console_test_login_enabled")[-1]
    assert entry["details"]["expires_at"] == login["expires_at"]
    assert entry["details"]["change"] == change and entry["resource"] == "alice"
    assert entry["details"]["reason"] == "testing the console"
    assert "mac" in entry


def test_a_request_may_not_name_its_own_end_time_or_change_id(csite):
    console_on(csite)
    for extra in ({"expires_at": "2099-01-01T00:00:00Z"}, {"change": "a" * 16}):
        with pytest.raises(ch.ChangeError):
            ch.make_request(
                csite.store, "console.test_login",
                [{"op": "set", "path": "/console/test_login",
                  "value": {**op_value("alice"), **extra}}],
                {"user": "alice", "person": "alice",
                 "fingerprint": csite.fingerprints["alice"]},
                "by hand", now=csite.clock.now(),
            )  # fmt: skip


def test_a_login_for_a_user_who_is_not_a_named_operator_is_refused_at_apply(csite):
    console_on(csite)
    request = ch.make_request(
        csite.store, "console.test_login",
        [{"op": "set", "path": "/console/test_login", "value": op_value("ghost")}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "by hand", now=csite.clock.now(),
    )  # fmt: skip
    ch.file_request(csite.store, request)
    assert csite.sign("alice", request["id"])[0] == 0
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(request["id"])
    assert caught.value.reason == "not named"


def _pass(bind):
    return {
        "name": "bind is loopback or an address of a named interface",
        "result": "pass",
        "detail": "",
    }


def _wide_bind(csite):
    """A signed request for a bind off loopback, which needs a second person,
    who holds console-approver in a version made for the purpose."""
    base = csite.in_force()
    number = cs.next_number(csite.store, base.number)
    settings = json.loads(json.dumps(base.settings))
    settings["console"]["roles"]["bob"] = ["console-approver", "console-viewer"]
    record = {
        "version": 1, "number": number, "change": None, "from_version": base.number,
        "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0, "settings": settings,
    }  # fmt: skip
    cs.version_path(csite.store, number).write_bytes(cs.version_bytes(record))
    csite.audit(
        "change_applied", "alice", "d" * 16,
        {"to_version": number, "from_version": base.number,
         "version_sha256": cs.version_sha256(record), "confirm_until": None},
    )  # fmt: skip
    cs.write_pointer(csite.store, number)
    request = ch.make_request(
        csite.store, "console.access",
        [{"op": "set", "path": "/console/bind",
          "value": {"interface": "mgmt0", "address": "192.0.2.10", "port": 443}},
         {"op": "set", "path": "/console/allow", "value": ["192.0.2.32/28"]}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "wide", now=csite.clock.now(), interface_check=_pass,
    )  # fmt: skip
    ch.file_request(csite.store, request)
    from change_site import forged_record

    window = ch.stamp(csite.clock.now() + timedelta(hours=2))
    forged_record(csite, "alice", request, "requester", before=window)
    forged_record(csite, "bob", request, "approver", before=window)
    return request


def test_a_bind_off_loopback_is_refused_while_test_login_is_on(csite):
    console_on(csite)
    csite.engine = csite.make_engine(
        interface_check=_pass, on_test_login=csite.pin.enabled
    )
    applied_login(csite)
    request = _wide_bind(csite)
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(request["id"])
    assert caught.value.reason == "test login on"
    assert cs.is_loopback(cs.effective(csite.in_force().settings)["bind"]["address"])


def test_a_bind_off_loopback_is_allowed_once_the_login_has_ended(csite):
    console_on(csite)
    csite.engine = csite.make_engine(
        interface_check=_pass, on_test_login=csite.pin.enabled
    )
    applied_login(csite, hours="1")
    request = _wide_bind(csite)
    csite.clock.advance(3601)
    assert csite.engine.apply(request["id"])["to_version"]
    assert cs.effective(csite.in_force().settings)["bind"]["address"] == "192.0.2.10"


def test_a_bind_off_loopback_is_allowed_once_the_login_was_turned_off(csite):
    console_on(csite)
    csite.engine = csite.make_engine(
        interface_check=_pass, on_test_login=csite.pin.enabled
    )
    applied_login(csite)
    request = _wide_bind(csite)
    assert (
        console_cli.cli(["--data-dir", str(csite.data), "test-login", "disable"], {})
        == 0
    )
    csite.pin.tick()  # the kernel records the switch
    assert csite.engine.apply(request["id"])["to_version"]


def test_every_console_enable_and_disable_clears_test_login(csite):
    console_on(csite)
    applied_login(csite)
    assert cs.effective(csite.in_force().settings)["test_login"] is not None
    csite.applied("alice", "console.access", *setop("/console/enabled", False))
    assert cs.effective(csite.in_force().settings)["test_login"] is None
    csite.pin.tick()
    (gone,) = csite.entries("console_test_login_disabled")
    assert gone["details"]["reason"] == "console off"
    # enabling again does not bring the old login back
    csite.applied("alice", "console.access", *setop("/console/enabled", True))
    assert cs.effective(csite.in_force().settings)["test_login"] is None
    assert csite.pin.refresh(cs.effective(csite.in_force().settings))["on"] is False


def test_the_emergency_disable_turns_the_login_off_at_the_next_tick(csite):
    console_on(csite)
    applied_login(csite)
    rc, _out, err = csite.console("alice", "disable", "PIN")
    assert rc == 0, err
    assert cs.effective(csite.in_force().settings)["test_login"] is None
    csite.pin.tick()
    (gone,) = csite.entries("console_test_login_disabled")
    assert gone["details"]["reason"] == "console off"


def test_a_signed_remove_takes_the_login_away_with_one_signature(csite):
    console_on(csite)
    applied_login(csite)
    facts = ch.derive(
        "console.test_login",
        [{"op": "remove", "path": "/console/test_login"}],
        csite.in_force().settings,
    )
    assert facts["reduces_exposure"] is True and not facts["dangerous"]
    assert facts["approvals"] == 0 and facts["confirm_needed"] is False
    request = ch.make_request(
        csite.store, "console.test_login",
        [{"op": "remove", "path": "/console/test_login"}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "off", now=csite.clock.now(),
    )  # fmt: skip
    ch.file_request(csite.store, request)
    assert csite.sign("alice", request["id"])[0] == 0
    csite.engine.apply(request["id"])
    assert cs.effective(csite.in_force().settings)["test_login"] is None
    csite.pin.tick()
    assert (
        csite.entries("console_test_login_disabled")[-1]["details"]["reason"]
        == "version"
    )


def test_no_enable_applies_while_a_change_is_pending_confirm(csite):
    console_on(csite)
    csite.applied(
        "alice",
        "console.access",
        *setop("/console/server_cert_sha256", "b" * 64),
        extra=["--confirm-seconds", "60"],
    )
    rc, _out, err = enable_cli(csite)
    assert rc == 0, err
    (mark,) = sorted((csite.store / "changes" / "marks").iterdir())
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(json.loads(mark.read_text())["change"])
    assert caught.value.reason == "busy"


def test_a_failed_state_write_stops_the_apply_and_leaves_nothing_in_force(
    csite, monkeypatch
):
    console_on(csite)
    rc, _out, err = enable_cli(csite)
    assert rc == 0, err
    (mark,) = sorted((csite.store / "changes" / "marks").iterdir())
    change = json.loads(mark.read_text())["change"]
    before = csite.in_force().number

    def broken(store, change):
        raise OSError("disk full")

    monkeypatch.setattr(ctl, "init_state", broken)
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(change)
    assert caught.value.reason == "not recorded"
    assert csite.in_force().number == before


def test_the_login_made_by_the_command_opens_a_session_on_its_pin(csite, tmp_path):
    """The whole path: the command, the card's signature, the kernel's apply,
    the attempt."""
    console_on(csite)
    pin, _change, _result = applied_login(csite)
    csite.pin._wall = lambda: csite.clock.now().timestamp()
    _n, settings = settings_in_force(csite.store, csite.plane._audit_mac_key)
    assert csite.pin.refresh(settings)["on"] is True
    attempt_ = csite.pin.attempt(settings, ctl.display_pin(pin).lower())
    assert attempt_.ok is True and attempt_.user == "alice"
    wrong = csite.pin.attempt(settings, "0" * 16)
    assert wrong.ok is False and wrong.failures == 1


def test_a_bad_pin_three_times_locks_the_login_the_command_made(csite):
    console_on(csite)
    pin, _change, _result = applied_login(csite)
    _n, settings = settings_in_force(csite.store, csite.plane._audit_mac_key)
    for count in (1, 2, 3):
        result = csite.pin.attempt(settings, "0" * 16)
        assert result.failures == count
    assert result.locked is True
    with pytest.raises(ctl.PinRefusal) as caught:
        csite.pin.attempt(settings, pin)
    assert caught.value.reason == "test login locked"
    assert (
        csite.entries("console_test_login_disabled")[-1]["details"]["reason"]
        == "locked"
    )


# -- start ---------------------------------------------------------------------------------------------------


def test_a_start_warns_and_records_a_login_that_is_on(live, caplog):
    change = turn_on(live)
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        live.kernel._start_test_login()
    assert "Test login is ON" in caplog.text and "alice" in caplog.text
    (active,) = live.entries("console_test_login_active")
    assert active["details"]["change"] == change and active["resource"] == "alice"
    assert active["actor"] == "kernel" and "mac" in active
    assert PIN not in caplog.text


def test_a_start_with_no_login_says_nothing(live, caplog):
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        live.kernel._start_test_login()
    assert "Test login" not in caplog.text
    assert not live.entries("console_test_login_active")


def test_a_start_after_the_end_records_it_off_and_warns_of_nothing(live, caplog):
    turn_on(live, hours=1)
    live.clock.advance(7200)
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        live.kernel._start_test_login()
    assert "Test login is ON" not in caplog.text
    assert (
        live.entries("console_test_login_disabled")[0]["details"]["reason"] == "expired"
    )
    assert not live.entries("console_test_login_active")


def test_the_kernel_start_runs_the_start_step(live, monkeypatch):
    seen = []
    monkeypatch.setattr(live.kernel, "_start_test_login", lambda: seen.append(1))
    live.kernel.running = False
    live.kernel.start()
    live.kernel.stop()
    assert seen == [1]


# -- entries --------------------------------------------------------------------------------------------------------


def test_the_entries_are_mapped_documented_and_keyed():
    audit = (ROOT / "docs" / "AUDIT_LOG.md").read_text()
    export = (ROOT / "docs" / "AUDIT_EXPORT.md").read_text()
    api = (ROOT / "docs" / "CONSOLE_API.md").read_text()
    for action in (
        "console_test_login_enabled", "console_test_login_disabled",
        "console_test_login", "console_test_login_active",
    ):  # fmt: skip
        assert action in ocsf.MAPPINGS and action not in KEYLESS_ACTIONS
        assert f"| `{action}` | kernel" in audit, action
        assert f"| `{action}` |" in export, action
        assert f"`{action}`" in api, action
    failed = {"action": "console_test_login", "details": {"ok": False}}
    assert ocsf._outcome(
        failed["action"], ocsf.MAPPINGS["console_test_login"], failed["details"]
    ) == (99, 3, 2)
    assert ocsf._outcome(
        "console_test_login", ocsf.MAPPINGS["console_test_login"], {"ok": True}
    ) == (99, 1, 1)


def test_the_reasons_a_login_is_turned_off_for_are_the_listed_ones():
    assert set(ctl.OFF_REASONS) == {
        "expired",
        "operator",
        "locked",
        "version",
        "console off",
    }
    assert "test login off" in console_api.REASONS
    assert {"test login expired", "test login locked", "wrong pin"} <= set(
        console_api.REASONS
    )


def test_no_file_of_the_change_says_the_banned_phrase_or_a_dash():
    for path in (
        "core/kernel/data_plane/console_test_login.py",
        "tests/test_console_test_login.py",
        "tests/pin_login_values.py",
        "docs/CONSOLE_API.md",
    ):
        text = (ROOT / path).read_text()
        assert not re.search(r"no[\s_]+longer", text), path
        assert "\u2014" not in text and "\u2013" not in text, path


def test_a_wall_clock_set_forward_ends_the_login_though_the_boot_clock_has_not_moved(
    live,
):
    turn_on(live, hours=1)
    assert attempt(live)["ok"] is True
    live.clock.wall_value += 3601
    assert reason_of(attempt(live, wait=False)) in ("rate", "test login expired")
    live.clock.mono_value += (
        3  # past the rate interval, the boot clock far from the end
    )
    assert reason_of(attempt(live, wait=False)) == "test login expired"


def test_a_session_of_one_enable_ends_when_another_enable_replaces_it(live):
    turn_on(live)
    old = attempt(live)["result"]["sid"]
    live.clock.advance(1)
    turn_on(live)
    assert live.refused("overview", sid=old) == "session ended"
    assert attempt(live)["ok"] is True


def test_a_login_for_an_operator_with_no_pinned_certificate_is_refused_at_apply(csite):
    from core.kernel.data_plane.operator_auth import identity_bytes

    console_on(csite)
    (csite.store / "operators" / "ghost.json").write_bytes(
        identity_bytes("ghost", "Ghost", "f" * 64, None)
    )
    request = ch.make_request(
        csite.store, "console.test_login",
        [{"op": "set", "path": "/console/test_login", "value": op_value("ghost")}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "by hand", now=csite.clock.now(),
    )  # fmt: skip
    ch.file_request(csite.store, request)
    assert csite.sign("alice", request["id"])[0] == 0
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(request["id"])
    assert caught.value.reason == "not pinned"


def test_the_policy_tests_name_a_login_the_console_cannot_use(csite):
    off = {"console": {"enabled": False}}
    wide = {
        "console": {
            "enabled": True,
            "bind": {"interface": "mgmt0", "address": "192.0.2.10", "port": 443},
        }
    }
    on = {"console": {"enabled": True}}
    login = {"test_login": op_value("alice")}

    def failed(before, after):
        tests = ch.policy_tests(csite.store, before, after, interface_check=_pass)
        return {
            t["name"]
            for t in tests
            if t["result"] == "fail" and t["name"].startswith("test login")
        }

    assert failed(on, {"console": {**on["console"], **login}}) == set()
    assert failed(off, {"console": {**off["console"], **login}}) == {
        "test login needs the console on"
    }
    assert failed(wide, {"console": {**wide["console"], **login}}) == {
        "test login needs a loopback bind"
    }
    # a login that is already there and unchanged is not tested again
    held = {"console": {**wide["console"], **login}}
    assert failed(held, held) == set()


def test_the_command_refuses_before_a_pin_when_the_bind_is_off_loopback(csite):
    console_on(csite)
    base = csite.in_force()
    number = cs.next_number(csite.store, base.number)
    settings = json.loads(json.dumps(base.settings))
    settings["console"]["bind"] = {
        "interface": "mgmt0", "address": "192.0.2.10", "port": 443,
    }  # fmt: skip
    settings["console"]["allow"] = ["192.0.2.32/28"]
    record = {
        "version": 1, "number": number, "change": None, "from_version": base.number,
        "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0, "settings": settings,
    }  # fmt: skip
    cs.version_path(csite.store, number).write_bytes(cs.version_bytes(record))
    csite.audit(
        "change_applied", "alice", "c" * 16,
        {"to_version": number, "from_version": base.number,
         "version_sha256": cs.version_sha256(record), "confirm_until": None},
    )  # fmt: skip
    cs.write_pointer(csite.store, number)
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "loopback" in err and "PIN " not in out


# -- a later change leaves a carried login alone ----------------------------------------------


def test_a_later_change_of_another_class_leaves_the_login_as_it_was(csite):
    console_on(csite)
    _pin, change, _result = applied_login(csite, hours="1")
    before = cs.effective(csite.in_force().settings)["test_login"]
    ctl.write_state(csite.store, change, locked=True, failures=[1, 2, 3])
    csite.applied(
        "alice", "console.roles", *setop("/console/roles/carol", ["console-viewer"])
    )
    after = cs.effective(csite.in_force().settings)["test_login"]
    assert after == before and after["change"] == change
    assert ctl.read_state(csite.store)["locked"] is True
    assert len(csite.entries("console_test_login_enabled")) == 1


def test_only_a_test_login_change_stamps_a_login(csite):
    console_on(csite)
    login = op_value("alice")
    plain = ch._fix_test_login(
        {"console": {"test_login": login}},
        {"id": "a" * 16, "class": "console.session"},
        csite.clock.now(),
    )
    assert plain == {"console": {"test_login": login}}
    stamped = ch._fix_test_login(
        {"console": {"test_login": login}},
        {"id": "a" * 16, "class": "console.test_login"},
        csite.clock.now(),
    )
    assert stamped["console"]["test_login"]["change"] == "a" * 16


# -- races between the status read and the attempt --------------------------------------------


def _race_after_status(live, monkeypatch, action):
    login = live.kernel._pin_login
    original_status, original_attempt = login._status, login.attempt
    inside = []

    def status(item, fresh=False):
        why = original_status(item, fresh)
        if inside and not inside[-1]:
            inside[-1] = True
            action()  # lands after _status read "on", before the attempt locks
        return why

    def attempt_(settings, pin):
        inside.append(False)
        try:
            return original_attempt(settings, pin)
        finally:
            inside.pop()

    monkeypatch.setattr(login, "_status", status)
    monkeypatch.setattr(login, "attempt", attempt_)


def test_an_off_switch_that_lands_inside_the_attempt_is_kept(live, monkeypatch):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    _race_after_status(
        live, monkeypatch, lambda: kctl.write_state(live.store, change, off=True)
    )
    reply = attempt(live)
    assert reply["ok"] is False and reply["reason"] == "test login off"
    assert state_of(live)["off"] is True


def test_a_new_enable_that_lands_inside_the_attempt_is_kept(live, monkeypatch):
    turn_on(live)
    kctl = kernel_ctl(live)
    other = "f" * 16
    _race_after_status(live, monkeypatch, lambda: kctl.write_state(live.store, other))
    reply = attempt(live)
    assert reply["ok"] is False and reply["reason"] == "test login off"
    assert state_of(live)["change"] == other and state_of(live)["failures"] == []


def test_a_lock_that_lands_inside_the_attempt_is_kept(live, monkeypatch):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    _race_after_status(
        live,
        monkeypatch,
        lambda: kctl.write_state(live.store, change, locked=True, failures=[1, 2, 3]),
    )
    reply = attempt(live)
    assert reply["ok"] is False and reply["reason"] == "test login locked"
    assert state_of(live)["locked"] is True


def test_a_reset_after_a_match_keeps_the_switch_and_the_lock_it_read(live):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    login = live.kernel._pin_login
    settings = live.service.table.settings()[1]
    held = state_of(live)
    assert held["off"] is False
    assert login.attempt(settings, PIN).ok is True
    assert state_of(live) == {**held, "failures": []}
    assert kctl.read_state(live.store)["change"] == change


def test_failures_stamped_in_the_future_count_as_recent(live):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    far = int(live.clock.wall()) + 10**6
    kctl.write_state(live.store, change, failures=[far, far])
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert state_of(live)["locked"] is True


# -- the clock ------------------------------------------------------------------------------


def test_the_clock_floor_applies_to_a_test_login_as_to_a_card(live):
    turn_on(live, hours=24)
    sid = attempt(live)["result"]["sid"]
    live.clock.wall_value -= 7200  # two hours before the newest entry
    assert live.open("bob")["reason"] == "clock"
    assert reason_of(attempt(live)) == "clock"
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == (
        "test login off"
    )


def _restarted(live):
    old = live.kernel._pin_login
    old.close()
    kctl = kernel_ctl(live)
    fresh = kctl.PinLogin(
        old.store,
        audit=old._audit,
        mac_key=old._mac_key,
        settings=old._settings,
        wall=live.clock.wall,
        mono=live.clock.mono,
        timers=False,
    )
    live.kernel._pin_login = fresh
    live.service._pin = fresh
    return fresh


def test_a_restart_with_the_clock_set_back_does_not_stretch_the_login(live):
    change = turn_on(live, hours=1)
    assert attempt(live)["ok"] is True
    live.clock.mono_value += 3000  # 50 minutes of boot time
    live.clock.wall_value -= 10 * 3600  # the clock is set back 10 hours
    _restarted(live)
    live.clock.mono_value += 2 * 3600  # 2 h 50 min of boot time after the enable
    live.clock.wall_value += 10 * 3600  # the clock is put right
    assert reason_of(attempt(live)) in ("test login expired", "clock")
    fresh = live.kernel._pin_login
    _n, settings = live.service.table.settings()
    assert fresh.refresh(settings)["on"] is False
    gone = [
        e for e in live.entries("console_test_login_disabled")
        if e["details"]["change"] == change
    ]  # fmt: skip
    assert gone and gone[0]["details"]["reason"] == "expired"


def test_the_boot_deadline_is_kept_in_the_state_file_for_the_boot(live):
    turn_on(live, hours=1)
    held = state_of(live)
    assert held["boot_id"] == kernel_ctl(live).boot_id()
    assert held["deadline"] == pytest.approx(live.clock.mono() + 3600, abs=5)
    # a restart in the same boot takes that deadline, not a new one
    live.clock.advance(1800)
    fresh = _restarted(live)
    _n, settings = live.service.table.settings()
    assert fresh.refresh(settings)["on"] is True
    assert state_of(live)["deadline"] == held["deadline"]
    # a restart in another boot works the deadline out again from the time left
    other = kernel_ctl(live).PinLogin(
        live.store,
        audit=live.kernel._changes_audit,
        mac_key=lambda: live.kernel.data_plane._audit_mac_key,
        settings=lambda: settings_in_force(
            live.store, live.kernel.data_plane._audit_mac_key
        ),
        wall=live.clock.wall,
        mono=live.clock.mono,
        timers=False,
        boot=lambda: "another boot",
    )
    assert other.refresh(settings)["on"] is True
    assert state_of(live)["boot_id"] == "another boot"
    assert state_of(live)["deadline"] == pytest.approx(live.clock.mono() + 1800, abs=5)


def test_a_clock_that_reads_before_the_enabling_entry_ends_the_login(live):
    turn_on(live, hours=24)
    login = live.kernel._pin_login
    _n, settings = live.service.table.settings()
    assert login.refresh(settings)["on"] is True
    live.clock.wall_value -= 3600  # before the entry, past the slack of a minute
    state = login.refresh(settings)
    assert state["on"] is False and state["why"] == "expired"


def test_a_state_file_with_a_bad_deadline_is_off(live):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    for bad in (True, -1, "soon", [1]):
        record = {**state_of(live), "deadline": bad}
        kctl.state_path(live.store).write_text(json.dumps(record))
        assert kctl.read_state(live.store) is None
    kctl.state_path(live.store).write_text(
        json.dumps({**state_of(live), "deadline": 5.5, "boot_id": None})
    )
    assert kctl.read_state(live.store)["deadline"] == 5.5
    assert change


# -- an operator who is revoked, expired or unknown keeps no login --------------------------------


def test_a_revoked_operator_keeps_no_test_login(live):
    turn_on(live, user="bob")
    sid_before = attempt(live)["result"]["sid"]
    live.import_crl(number=2, revoked=[live.certs["bob"].serial_number])
    assert live.refused("overview", sid=sid_before) == "session ended"
    assert reason_of(attempt(live)) == "revoked"
    live.service.flush(force=True)
    tries = live.entries("console_test_login")
    assert tries[-1]["details"] == {
        **tries[-1]["details"], "ok": False, "reason": "revoked",
    }  # fmt: skip


def test_an_operator_with_no_trust_to_stand_on_keeps_no_test_login(live):
    turn_on(live, user="bob")
    live.kernel._trust.configured = lambda: False
    assert reason_of(attempt(live)) == "chain"


def test_a_matched_pin_that_is_then_refused_is_still_an_attempt(live):
    turn_on(live, user="bob")
    (live.store / "operators" / "bob.json").unlink()
    assert reason_of(attempt(live)) == "not named"
    live.service.flush(force=True)
    (entry,) = live.entries("console_test_login")
    assert entry["details"]["ok"] is False and entry["details"]["reason"] == "not named"
    assert entry["details"]["source"] == LOOPBACK and entry["resource"] == "bob"
    assert state_of(live)["failures"] == []


def test_a_matched_pin_refused_for_room_is_recorded_too(live):
    turn_on(live, user="alice")
    assert attempt(live)["ok"] and attempt(live)["ok"]
    assert reason_of(attempt(live)) == "busy"
    live.service.flush(force=True)
    assert live.entries("console_test_login")[-1]["details"]["reason"] == "busy"


def test_a_pinning_not_recorded_refuses_the_login_at_apply(csite):
    console_on(csite)
    csite.engine = csite.make_engine(
        on_test_login=csite.pin.enabled,
        pinning_check=lambda s, u, f: "unrecorded" if u == "bob" else None,
    )
    request = ch.make_request(
        csite.store, "console.test_login",
        [{"op": "set", "path": "/console/test_login", "value": op_value("bob")}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "by hand", now=csite.clock.now(),
    )  # fmt: skip
    ch.file_request(csite.store, request)
    assert csite.sign("alice", request["id"])[0] == 0
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(request["id"])
    assert caught.value.reason == "pinning"


# -- the PIN is shown on a terminal only ------------------------------------------------------------


def test_the_pin_is_not_shown_unless_standard_output_is_a_terminal(csite, monkeypatch):
    console_on(csite)
    monkeypatch.setattr(console_cli, "stdout_is_tty", lambda: False)
    filed = len(csite.entries("change_filed"))
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "terminal" in err and "PIN " not in out
    assert len(csite.entries("change_filed")) == filed
    assert not (csite.store / "changes" / "marks").exists() or not list(
        (csite.store / "changes" / "marks").iterdir()
    )


def test_the_terminal_check_reads_standard_output(monkeypatch):
    class Out:
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdout", Out())
    assert console_cli.stdout_is_tty() is True
    monkeypatch.setattr(sys, "stdout", object())
    assert console_cli.stdout_is_tty() is False


# -- replies ---------------------------------------------------------------------------------------


def test_a_reply_says_test_mode_as_it_stands_after_the_call(live):
    turn_on(live)
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    assert reason_of(attempt(live, WRONG)) == "wrong pin"
    third = attempt(live, WRONG)  # this attempt locks the login
    assert third["reason"] == "wrong pin" and third["test_mode"] is False
    assert "test_expires_at" not in third


def test_a_connection_turned_away_is_told_test_mode_too(live):
    turn_on(live)
    reply = live.raw("console_hello", {}, peer=(1, 65534))
    assert reply["ok"] is False and reply["test_mode"] is True


# -- the end, seen only by the tick and by the lock -----------------------------------------------


def test_the_tick_alone_ends_an_expired_test_session_and_writes_its_close(live):
    turn_on(live, hours=1)
    sid = attempt(live)["result"]["sid"]
    for _ in range(12):
        live.clock.advance(290)
        assert live.ok("overview", sid=sid)
    live.clock.advance(130)  # past the hour, inside the idle time
    live.service.tick()
    closed = live.entries("console_session_closed")
    assert [c["details"]["reason"] for c in closed] == ["test login off"]
    assert not live.service.table.sessions()


def test_the_locking_attempt_closes_open_test_sessions_itself(live):
    turn_on(live)
    attempt(live)
    for _ in range(3):
        attempt(live, WRONG)
    closed = live.entries("console_session_closed")
    assert [c["details"]["reason"] for c in closed] == ["test login off"]


def test_the_locking_attempt_writes_the_lock_entry_itself(live):
    change = turn_on(live)
    for _ in range(3):
        attempt(live, WRONG)
    gone = live.entries("console_test_login_disabled")
    assert [g["details"] for g in gone] == [{"change": change, "reason": "locked"}]


def test_a_lock_found_only_in_the_state_file_reads_as_off_after_a_restart(live):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    kctl.write_state(live.store, change, locked=True, failures=[1, 2, 3])
    fresh = _restarted(live)
    _n, settings = live.service.table.settings()
    state = fresh.refresh(settings)
    assert state["on"] is False and state["why"] == "locked"
    assert live.entries("console_test_login_disabled")[-1]["details"] == {
        "change": change, "reason": "locked",
    }  # fmt: skip


# -- the preview says the login goes ---------------------------------------------------------------


def test_the_preview_says_an_access_change_clears_a_login_even_when_already_on(csite):
    on = {"console": {"enabled": True, "test_login": stored(user="alice")}}
    after = {"console": {"enabled": True}}
    names = {
        t["name"]
        for t in ch.policy_tests(csite.store, on, after, interface_check=_pass)
    }
    assert "test login is cleared" in names
    kept = {
        t["name"] for t in ch.policy_tests(csite.store, on, on, interface_check=_pass)
    }
    assert "test login is cleared" not in kept


def test_a_test_session_ends_when_the_clock_reads_before_the_floor(live, monkeypatch):
    turn_on(live, hours=24)
    sid = attempt(live)["result"]["sid"]
    assert live.ok("overview", sid=sid)
    monkeypatch.setattr(console_api, "clock_problem", lambda *a, **k: "clock")
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == (
        "test login off"
    )


# -- the boot deadline is only ever tightened ----------------------------------------------------


def test_an_edited_later_deadline_does_not_loosen_the_bound(live):
    turn_on(live, hours=1)
    kctl = kernel_ctl(live)
    held = state_of(live)
    kctl.write_state(
        live.store, held["change"], boot_id=held["boot_id"], deadline=10**9
    )
    fresh = _restarted(live)
    _n, settings = live.service.table.settings()
    assert fresh.refresh(settings)["on"] is True
    live.clock.mono_value += 3601
    live.clock.wall_value -= 200  # the wall clock set back, inside the slack
    assert fresh.refresh(settings)["on"] is False


def test_an_unreadable_boot_id_is_never_stored_or_trusted(live):
    change = turn_on(live, hours=1)
    kctl = kernel_ctl(live)
    kctl.write_state(live.store, change, boot_id="-", deadline=10**9)
    old = live.kernel._pin_login
    fresh = kctl.PinLogin(
        old.store, audit=old._audit, mac_key=old._mac_key, settings=old._settings,
        wall=live.clock.wall, mono=live.clock.mono, timers=False,
        boot=lambda: "-",
    )  # fmt: skip
    _n, settings = live.service.table.settings()
    assert fresh.refresh(settings)["on"] is True
    held = state_of(live)
    assert held["boot_id"] is None  # `-` is not written
    assert held["deadline"] == pytest.approx(live.clock.mono() + 3600, abs=5)


# -- a test login needs a trusted CA -------------------------------------------------------------


def test_the_command_refuses_before_a_pin_when_no_ca_is_trusted(csite, monkeypatch):
    console_on(csite)
    monkeypatch.setattr(console_cli, "trust_problem", csite.real_trust_problem)
    filed = len(csite.entries("change_filed"))
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "no CA is trusted" in err and "PIN " not in out
    assert len(csite.entries("change_filed")) == filed


def test_the_command_refuses_before_a_pin_when_the_certificate_fails_the_check(
    csite, monkeypatch
):
    console_on(csite)

    class Checker:
        verdict = "revoked"

        def __init__(self, *args, **kwargs):
            pass

        def configured(self):
            return True

        def problem(self, cert):
            return Checker.verdict

    monkeypatch.setattr(console_cli, "trust_problem", csite.real_trust_problem)
    monkeypatch.setattr(console_cli.ct, "TrustChecker", Checker)
    monkeypatch.setattr(console_cli.ct, "Openssl", lambda env: None)
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "revoked" in err and "PIN " not in out
    Checker.verdict = None
    rc, out, err = enable_cli(csite)
    assert rc == 0, err
    assert csite.real_trust_problem(csite.store, {}, "nobody") is not None


def test_the_command_refuses_before_a_pin_when_the_trust_check_cannot_be_made(
    csite, monkeypatch
):
    console_on(csite)

    class Broken:
        def __init__(self, *args, **kwargs):
            pass

        def configured(self):
            raise RuntimeError("the verifier cannot run")

    monkeypatch.setattr(console_cli, "trust_problem", csite.real_trust_problem)
    monkeypatch.setattr(console_cli.ct, "TrustChecker", Broken)
    monkeypatch.setattr(console_cli.ct, "Openssl", lambda env: None)
    filed = len(csite.entries("change_filed"))
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "the trust check cannot be made" in err and "PIN " not in out
    assert len(csite.entries("change_filed")) == filed


def test_the_command_refuses_before_a_pin_for_an_operator_whose_certificate_is_gone(
    csite, monkeypatch
):
    console_on(csite)
    monkeypatch.setattr(console_cli, "trust_problem", csite.real_trust_problem)
    (csite.store / "operators" / "bob.pem").unlink()
    filed = len(csite.entries("change_filed"))
    rc, out, err = enable_cli(csite, user="bob")
    assert rc == 1 and "bob has no pinned certificate" in err and "PIN " not in out
    assert len(csite.entries("change_filed")) == filed


def test_the_command_refuses_before_a_pin_when_the_version_in_force_does_not_check(
    csite, monkeypatch
):
    console_on(csite)

    def broken(*args, **kwargs):
        raise cs.SettingsError("it does not match its entry")

    monkeypatch.setattr(console_cli.cs, "in_force", broken)
    filed = len(csite.entries("change_filed"))
    rc, out, err = enable_cli(csite)
    assert rc == 1 and "refused (held)" in err and "does not check" in err
    assert "PIN " not in out and len(csite.entries("change_filed")) == filed


def test_the_command_refuses_before_a_pin_for_a_card_that_is_not_usable_or_not_named(
    csite, capsys
):
    console_on(csite)
    filed = len(csite.entries("change_filed"))
    pin = str(csite.tmp_path / "pin")
    args = ["test-login", "enable", "--user", "alice", "--hours", "2",
            "--reason", "testing the console", "--pin-file", pin]  # fmt: skip
    held = (csite.store / "operators" / "alice.pem").read_bytes()
    (csite.store / "operators" / "alice.pem").unlink()  # the card is not pinned
    assert console_cli.cli(args, csite.env("alice")) == 1
    assert "refused (card)" in capsys.readouterr().err
    # a card whose certificate is pinned and whose holder is not a named operator
    (csite.store / "operators" / "alice.pem").write_bytes(held)
    (csite.store / "operators" / "alice.json").unlink()
    assert console_cli.cli(args, csite.env("alice")) == 1
    err = capsys.readouterr().err
    assert "refused (not named)" in err and "no named operator" in err
    assert len(csite.entries("change_filed")) == filed


def test_a_login_for_an_operator_who_fails_the_trust_check_is_refused_at_apply(csite):
    console_on(csite)
    csite.engine = csite.make_engine(
        on_test_login=csite.pin.enabled,
        trust_check=lambda s, u, f, reduces: "revoked" if u == "bob" else None,
    )
    request = ch.make_request(
        csite.store, "console.test_login",
        [{"op": "set", "path": "/console/test_login", "value": op_value("bob")}],
        {"user": "alice", "person": "alice", "fingerprint": csite.fingerprints["alice"]},
        "by hand", now=csite.clock.now(),
    )  # fmt: skip
    ch.file_request(csite.store, request)
    assert csite.sign("alice", request["id"])[0] == 0
    with pytest.raises(ch.Refusal) as caught:
        csite.engine.apply(request["id"])
    assert caught.value.reason == "revoked"


# -- one attempt, one entry ------------------------------------------------------------------------


def test_a_session_entry_that_fails_after_the_attempt_entry_adds_no_second_attempt(
    live, monkeypatch
):
    turn_on(live)
    real = live.kernel._changes_audit

    def refuse(action, *args):
        if action == "console_session_opened":
            raise OSError("no room")
        return real(action, *args)

    monkeypatch.setattr(live.kernel, "_changes_audit", refuse)
    assert reason_of(attempt(live)) == "not recorded"
    monkeypatch.setattr(live.kernel, "_changes_audit", real)
    live.service.flush(force=True)
    (entry,) = live.entries("console_test_login")
    assert entry["details"]["ok"] is True
    assert not live.service.table.sessions()


def test_an_off_switch_that_lands_before_the_session_opens_refuses_it(
    live, monkeypatch
):
    change = turn_on(live)
    kctl = kernel_ctl(live)
    real = live.service._pin_identity

    def identity(user):
        found = real(user)
        kctl.write_state(live.store, change, off=True)  # the gap after the attempt
        return found

    monkeypatch.setattr(live.service, "_pin_identity", identity)
    assert reason_of(attempt(live)) == "test login off"
    live.service.flush(force=True)
    assert not live.service.table.sessions()
    assert not live.entries("console_session_opened")
    (entry,) = live.entries("console_test_login")
    assert entry["details"]["ok"] is False
    assert entry["details"]["reason"] == "test login off"


# -- the certificate of the operator --------------------------------------------------------------


def test_an_operator_whose_certificate_has_expired_gets_no_session(live):
    turn_on(live, user="bob")
    live.clock.advance(20 * 365 * 86400)
    with pytest.raises(console_api.Refused) as caught:
        live.service._pin_identity("bob")
    assert caught.value.reason == "certificate dates"


def test_an_operator_with_a_weak_key_gets_no_session(live, monkeypatch):
    turn_on(live, user="bob")
    monkeypatch.setattr(console_api, "key_problem", lambda cert: "weak")
    with pytest.raises(console_api.Refused) as caught:
        live.service._pin_identity("bob")
    assert caught.value.reason == "weak key"


@pytest.mark.parametrize(
    "verdict, reason",
    [("revoked", "revoked"), ("an invented reason", "chain"), (None, None)],
)
def test_a_trust_check_decides_whether_a_test_login_opens_a_session(
    live, monkeypatch, verdict, reason
):
    turn_on(live, user="bob")
    monkeypatch.setattr(live.kernel._trust, "problem", lambda cert: verdict)
    if reason is None:
        assert live.service._pin_identity("bob").user == "bob"
        return
    with pytest.raises(console_api.Refused) as caught:
        live.service._pin_identity("bob")
    assert caught.value.reason == reason


def test_a_trust_check_that_cannot_be_made_refuses_the_test_login_as_a_chain(
    live, monkeypatch
):
    turn_on(live, user="bob")

    def broken(cert):
        raise RuntimeError("the verifier cannot run")

    monkeypatch.setattr(live.kernel._trust, "problem", broken)
    with pytest.raises(console_api.Refused) as caught:
        live.service._pin_identity("bob")
    assert caught.value.reason == "chain"
    monkeypatch.setattr(live.kernel._trust, "configured", lambda: False)
    with pytest.raises(console_api.Refused) as caught:
        live.service._pin_identity("bob")
    assert caught.value.reason == "chain"


def test_a_stopped_service_writes_no_entry_and_a_refused_entry_is_not_written(
    live, monkeypatch
):
    assert live.service._write("console_banner", "kernel", "x", {}) is True
    written = log_text(live)
    live.service._closed = True
    assert live.service._write("console_banner", "kernel", "y", {}) is False
    assert log_text(live) == written
    live.service._closed = False
    monkeypatch.setattr(
        live.kernel,
        "_changes_audit",
        lambda *a: (_ for _ in ()).throw(OSError("no room")),
    )
    assert live.service._write("console_banner", "kernel", "y", {}) is False
    assert log_text(live) == written


def test_a_pinned_certificate_or_a_name_that_cannot_be_read_is_not_enrolled_or_named(
    live, monkeypatch
):
    fingerprint = live.fingerprints["bob"]
    assert live.service._enrolled(fingerprint) is True
    assert live.service._named(fingerprint) == "bob"
    assert live.service._enrolled("0" * 64) is False
    assert live.service._named("0" * 64) == "-"

    def broken(path):
        raise OSError("unreadable")

    monkeypatch.setattr(console_api, "load_pinned", broken)
    monkeypatch.setattr(console_api, "load_identities", broken)
    assert live.service._enrolled(fingerprint) is False
    assert live.service._named(fingerprint) == "-"


def test_a_sweep_that_cannot_read_the_settings_ends_no_session(live, monkeypatch):
    sid = live.login("bob")
    live.clock.advance(10**6)
    real = live.service.table.settings

    def broken():
        raise OSError("unreadable")

    monkeypatch.setattr(live.service.table, "settings", broken)
    live.service._sweep()
    assert [s.sid for s in live.service.table.sessions()] == [sid]
    monkeypatch.setattr(live.service.table, "settings", real)
    live.service._sweep()
    assert live.service.table.sessions() == []


def test_a_new_enable_that_lands_before_the_session_opens_refuses_the_old_match(
    live, monkeypatch
):
    turn_on(live)
    real = live.service._pin_identity

    def identity(user):
        found = real(user)
        turn_on(live)  # another enable, with its own PIN, lands in the gap
        return found

    monkeypatch.setattr(live.service, "_pin_identity", identity)
    assert reason_of(attempt(live)) == "test login off"
    assert not live.service.table.sessions()


# -- the posture check -----------------------------------------------------------------------


def console_check(site, check):
    """A posture check on the site's store, with empty stand-ins for /proc and
    /sys that these checks do not read."""
    proc, sys_dir = site.tmp_path / "proc", site.tmp_path / "sys"
    (proc / "net").mkdir(parents=True, exist_ok=True)
    sys_dir.mkdir(exist_ok=True)
    return check(
        posture.Store(
            site.store, dict(os.environ), "pid 99", sys_dir, None, proc / "net"
        )
    )


def test_posture_fails_while_test_login_is_on(live):
    back_login(live, user="bob", expires_at="2099-01-01T00:00:00Z")
    found = console_check(live, posture.check_console_test_login)
    assert found.status == posture.FAIL
    assert found.reason == (
        "the test login is on: a single factor, a PIN with no card, admits bob "
        "until 2099-01-01T00:00:00Z"
    )


def test_posture_passes_once_a_login_has_ended(live):
    login = back_login(live, user="bob", expires_at="2020-01-01T00:00:00Z")
    found = console_check(live, posture.check_console_test_login)
    assert found.status == posture.PASS
    assert found.reason.startswith("off: the version holds a test login for bob")
    assert login["change"]


def test_posture_passes_once_a_login_is_locked_or_switched_off(live):
    for why in ("locked", "operator"):
        login = back_login(live, user="bob")
        assert (
            console_check(live, posture.check_console_test_login).status == posture.FAIL
        )
        live.kernel._changes_audit(
            "console_test_login_disabled",
            "kernel",
            "bob",
            {"change": login["change"], "reason": why},
        )
        assert (
            console_check(live, posture.check_console_test_login).status == posture.PASS
        ), why


def test_posture_does_not_count_a_login_the_log_does_not_back(live):
    live.change(test_login=stored(user="bob"))  # no enabling entry
    assert console_check(live, posture.check_console_test_login).status == posture.PASS


def test_posture_reads_a_test_login_and_writes_nothing(live):
    back_login(live, user="bob")
    before = (live.store / "audit" / "sovereign_audit.log").read_bytes()
    state_before = ctl.state_path(live.store).exists()
    console_check(live, posture.check_console_test_login)
    assert (live.store / "audit" / "sovereign_audit.log").read_bytes() == before
    assert ctl.state_path(live.store).exists() == state_before


def test_posture_check_names_the_in_force_function():
    text = (ROOT / "core/kernel/posture.py").read_text()
    assert "login_log.in_force(login, facts.state, _now())" in text


def test_an_enabling_entry_cut_from_the_log_ends_the_login_for_the_kernel_and_posture(
    live,
):
    turn_on(live)
    assert attempt(live)["ok"] is True
    log = live.store / "audit" / "sovereign_audit.log"
    kept = [
        line
        for line in log.read_text().splitlines(keepends=True)
        if '"console_test_login_enabled"' not in line
    ]
    log.write_text("".join(kept))
    assert reason_of(attempt(live)) == "test login off"
    assert console_check(live, posture.check_console_test_login).status == posture.PASS


# -- the refusals and fail-closed reads of the kernel's side -----------------------------------------


def _settings_now(live):
    _n, settings = live.service.table.settings()
    return settings


def test_an_attempt_when_the_settings_hold_no_test_login_is_refused(live):
    login = ctl.PinLogin(
        live.store,
        audit=live.kernel._changes_audit,
        settings=lambda: (0, {}),
        timers=False,
    )
    with pytest.raises(ctl.PinRefusal) as caught:
        login.attempt({"test_login": None}, PIN)
    assert caught.value.reason == "test login off" and caught.value.user == "-"
    assert not ctl.state_path(live.store).exists()


def test_an_ended_login_whose_entry_cannot_be_written_is_written_at_a_later_tick(live):
    change = turn_on(live)
    login = live.kernel._pin_login
    real = login._audit

    def refuse(*args):
        raise OSError("no room")

    login._audit = refuse
    live.clock.advance(7200)
    assert login.refresh(_settings_now(live))["why"] == "expired"
    assert not live.entries("console_test_login_disabled")
    assert login._unwritten == [(change, "alice", "expired")]
    login.tick()  # still cannot be written: it is kept
    assert login._unwritten == [(change, "alice", "expired")]
    login._audit = real
    login.tick()
    (gone,) = live.entries("console_test_login_disabled")
    assert gone["details"] == {"change": change, "reason": "expired"}
    assert login._unwritten == []
    login.tick()
    assert len(live.entries("console_test_login_disabled")) == 1


def test_a_login_turned_off_twice_is_recorded_once_with_its_first_reason(live):
    change = turn_on(live)
    login = live.kernel._pin_login
    login._mark_off(change, "alice", "operator")
    login._mark_off(change, "alice", "locked")
    (gone,) = live.entries("console_test_login_disabled")
    assert gone["details"] == {"change": change, "reason": "operator"}
    assert login._off[change] == "operator"


def test_a_login_that_is_not_a_whole_stored_login_is_a_version_refusal(live):
    change = turn_on(live)
    login = live.kernel._pin_login
    good = _settings_now(live)["test_login"]
    assert login.refresh({"test_login": good})["on"] is True
    login._off[change] = "operator"  # a malformed value is not read as this
    damaged = {**good, "salt": "00" * 8}
    assert login._status(damaged) == "version"
    assert login._status({k: v for k, v in good.items() if k != "change"}) == (
        "version"
    )
    assert login._status(good) == "operator"


def test_a_login_the_kernel_holds_for_another_user_or_end_is_a_version_refusal(live):
    change = turn_on(live)
    login = live.kernel._pin_login
    good = _settings_now(live)["test_login"]
    other_user = {**good, "user": "bob"}
    other_end = {**good, "expires_at": stamp_at(live.clock.wall() + 99999)}
    assert login._status(other_user) == "version"
    assert login._status(other_end) == "version"
    assert login._status({**good, "change": "c" * 16}) == "version"
    # what the kernel was told of the enable is held apart from the log
    held = login._enabled[change]
    held["user"] = "bob"
    assert login._status(good) == "version"
    held["user"] = "alice"
    held["expires_at"] = other_end["expires_at"]
    assert login._status(good) == "version"
    held["expires_at"] = good["expires_at"]
    assert login._status(good) is None


def test_a_log_that_cannot_be_read_backs_no_login_and_refuses_the_attempt(
    live, monkeypatch
):
    turn_on(live)
    login = live.kernel._pin_login

    def broken():
        raise OSError("unreadable")

    monkeypatch.setattr(login, "_rescan", broken)
    assert login._status(_settings_now(live)["test_login"], fresh=True) == "version"
    assert reason_of(attempt(live, PIN)) == "test login off"
    assert not live.entries("console_session_opened")


def test_a_tick_that_cannot_read_the_settings_changes_nothing(live):
    change = turn_on(live)
    login = live.kernel._pin_login

    def broken():
        raise OSError("unreadable")

    login._settings = broken
    login.tick()
    assert login.live() == [change]
    assert not live.entries("console_test_login_disabled")


def test_a_start_that_cannot_read_the_settings_warns_and_records_nothing(live, caplog):
    turn_on(live)
    login = live.kernel._pin_login
    real = login._settings
    calls = []

    def second_fails():
        calls.append(1)
        if len(calls) > 1:
            raise OSError("unreadable")
        return real()

    login._settings = second_fails
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        login.start()
    assert len(calls) == 2
    assert "Test login is ON" not in caplog.text
    assert not live.entries("console_test_login_active")


def test_a_deadline_that_cannot_be_kept_in_the_state_file_is_still_bound(
    live, monkeypatch
):
    change = turn_on(live, hours=1)
    kctl = kernel_ctl(live)
    old = live.kernel._pin_login

    def no_lock(store):
        raise OSError("no lock")

    monkeypatch.setattr(kctl, "state_lock", no_lock)
    fresh = kctl.PinLogin(
        old.store, audit=old._audit, mac_key=old._mac_key, settings=old._settings,
        wall=live.clock.wall, mono=live.clock.mono, timers=False,
    )  # fmt: skip
    now = datetime.fromtimestamp(live.clock.wall(), timezone.utc)
    end = now + timedelta(seconds=600)
    assert fresh._deadline_for(change, end, now) == pytest.approx(
        live.clock.mono() + 600, abs=1
    )


def test_a_login_with_an_end_time_that_does_not_parse_has_ended(live):
    turn_on(live)
    login = live.kernel._pin_login
    good = _settings_now(live)["test_login"]
    assert login._expired(good) is False
    for text in ("soon", "", None, 5, "2099-01-01 00:00:00"):
        assert login._expired({**good, "expires_at": text}) is True, text


def test_a_time_that_does_not_parse_is_none_and_a_boot_id_that_cannot_be_read_is_dash(
    monkeypatch,
):
    assert ctl.parse_entry_time("2026-01-02T03:04:05Z") == datetime(
        2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc
    )
    assert ctl.parse_entry_time("2026-01-02T03:04:05") == datetime(
        2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc
    )
    assert ctl.parse_entry_time("yesterday") is None
    assert ctl.parse_entry_time(None) is None
    assert ctl.parse_end("2026-01-02T03:04:05Z") is not None
    for bad in ("2026-01-02", "yesterday", None, 7, "2026-01-02T03:04:05+00:00"):
        assert ctl.parse_end(bad) is None, bad

    def no_file(*args, **kwargs):
        raise OSError("gone")

    monkeypatch.setattr(ctl, "open", no_file, raising=False)
    assert ctl.boot_id() == "-"
    assert isinstance(ctl._boot(), float)


# -- a test login that replaces a session of the same operator ---------------------------


def replacing(site, old, pin=PIN, **over):
    """One attempt that names the session it replaces."""
    site.clock.advance(ctl.ATTEMPT_INTERVAL_SECONDS + 0.1)
    args = {"pin": pin, "source": LOOPBACK, "replaces": old, **over}
    return site.raw("test_login", args)


def closed_reasons(site):
    return [e["details"]["reason"] for e in site.entries("console_session_closed")]


def test_a_test_login_that_names_its_old_session_ends_it_as_superseded(live):
    turn_on(live)
    live.change(session={"max_per_operator": 1, "max_total": 8})
    old = attempt(live)["result"]["sid"]
    assert attempt(live)["reason"] == "busy"
    reply = replacing(live, old)
    assert reply["ok"] is True
    new = reply["result"]["sid"]
    assert live.refused("overview", sid=old) == "session ended"
    assert live.ok("overview", sid=new)
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "superseded"
    assert closed["details"]["superseded_by"] == new[:16]
    assert closed["details"]["factor"] == "pin only"
    assert closed["details"]["via"] == "console-test"


def test_a_wrong_pin_leaves_the_session_it_names_untouched(live):
    turn_on(live)
    old = attempt(live)["result"]["sid"]
    reply = replacing(live, old, pin=WRONG)
    assert reply["reason"] == "wrong pin"
    assert live.ok("overview", sid=old)
    assert closed_reasons(live) == []


def test_a_test_login_refused_for_its_source_leaves_the_named_session_alone(live):
    turn_on(live)
    old = attempt(live)["result"]["sid"]
    assert replacing(live, old, source="203.0.113.9")["reason"] == "source"
    assert live.ok("overview", sid=old)
    assert closed_reasons(live) == []


def test_a_locked_login_ends_its_sessions_but_not_by_a_replacement(live):
    turn_on(live)
    old = attempt(live)["result"]["sid"]
    for _ in range(3):
        replacing(live, old, pin=WRONG)
    assert closed_reasons(live) == ["test login off"]


def test_a_test_login_that_cannot_be_recorded_leaves_the_named_session_alone(
    live, monkeypatch
):
    turn_on(live)
    live.change(session={"max_per_operator": 1, "max_total": 8})
    old = attempt(live)["result"]["sid"]
    real = live.kernel._changes_audit

    def failing(action, *rest):
        if action == "console_session_opened":
            raise OSError("disk full")
        return real(action, *rest)

    with monkeypatch.context() as patch:
        patch.setattr(live.kernel, "_changes_audit", failing)
        assert replacing(live, old)["reason"] == "not recorded"
    assert live.ok("overview", sid=old)
    assert closed_reasons(live) == []


def test_a_test_login_replaces_a_card_session_of_the_same_user(live):
    turn_on(live)
    live.change(session={"max_per_operator": 1, "max_total": 8})
    card = live.login("alice")
    reply = replacing(live, card, cert_sha256=live.fingerprints["alice"])
    assert reply["ok"] is True
    assert live.refused("overview", sid=card) == "session ended"
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "superseded"
    assert closed["details"]["factor"] == "card"
    assert closed["details"]["superseded_by"] == reply["result"]["sid"][:16]
    opened = live.entries("console_session_opened")[-1]
    assert opened["details"]["supersedes"] == card[:16]


def test_a_test_login_leaves_a_card_session_of_another_user_open_and_unrecorded(live):
    turn_on(live)
    other = live.login("bob")
    reply = replacing(live, other)
    assert reply["ok"] is True
    assert live.ok("overview", sid=other)
    assert closed_reasons(live) == []
    assert live.entries("console_session_refused") == []


def test_a_test_login_that_names_a_dead_session_of_another_user_ends_it_for_its_reason(
    live,
):
    turn_on(live)
    other = live.login("bob")
    live.clock.advance(301)
    reply = replacing(live, other)
    assert reply["ok"] is True
    assert closed_reasons(live) == ["idle"]


def test_a_card_login_replaces_a_test_session_of_the_same_user(live):
    turn_on(live)
    live.change(session={"max_per_operator": 1, "max_total": 8})
    pin_sid = attempt(live)["result"]["sid"]
    reply = live.open("alice", replaces=pin_sid)
    assert reply["ok"] is True
    assert live.refused("overview", sid=pin_sid) == "session ended"
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "superseded"
    assert closed["details"]["factor"] == "pin only"
    assert closed["details"]["via"] == "console-test"
    assert closed["details"]["superseded_by"] == reply["result"]["sid"][:16]


def test_a_card_login_of_another_user_leaves_a_test_session_open_and_unrecorded(live):
    turn_on(live)
    pin_sid = attempt(live)["result"]["sid"]
    assert live.open("bob", replaces=pin_sid)["ok"] is True
    assert live.ok("overview", sid=pin_sid)
    assert closed_reasons(live) == []


def test_a_test_login_replaces_that_names_nothing_live_or_a_bad_id(live):
    turn_on(live)
    assert replacing(live, "f" * 64)["ok"] is True
    assert closed_reasons(live) == []
    assert replacing(live, "zz")["error"] == "bad request"


def test_a_test_session_of_another_enable_is_ended_for_it_when_named(live):
    turn_on(live)
    live.change(session={"max_per_operator": 1, "max_total": 8})
    old = attempt(live)["result"]["sid"]
    live.service.table.get(old).login = "0" * 16
    assert replacing(live, old)["ok"] is True
    assert closed_reasons(live) == ["test login off"]


def test_the_opened_entry_of_a_test_login_names_the_session_it_replaces(live):
    turn_on(live)
    old = attempt(live)["result"]["sid"]
    new = replacing(live, old)["result"]["sid"]
    first, second = live.entries("console_session_opened")
    assert "supersedes" not in first["details"]
    assert second["details"]["supersedes"] == old[:16]
    assert second["details"]["session"] == new[:16]


def test_a_test_session_never_gets_a_confirm_code_whatever_roles_it_holds(
    live, monkeypatch
):
    import dataclasses

    turn_on(live)
    sid = attempt(live)["result"]["sid"]
    real = live.service._pin_identity
    monkeypatch.setattr(
        live.service,
        "_pin_identity",
        lambda user: dataclasses.replace(real(user), roles=("console-operator",)),
    )
    change = "c" * 16
    engine = live.kernel._changes
    monkeypatch.setattr(engine, "pending", lambda: {"id": change, "confirm_until": "u"})
    monkeypatch.setattr(engine, "may_read_confirm_code", lambda c, u, f: True)
    monkeypatch.setattr(engine, "confirm_code", lambda c: "CODE0001")
    assert live.refused("change_confirm_code", sid=sid, change=change) == "role"


@pytest.mark.parametrize("shown", ["bob", "-", None])
def test_a_test_login_that_did_not_present_the_cards_certificate_leaves_it_open(
    live, shown
):
    turn_on(live)
    live.change(session={"max_per_operator": 4, "max_total": 8})
    card = live.login("alice")
    cert = live.fingerprints["bob"] if shown == "bob" else shown
    over = {} if cert is None else {"cert_sha256": cert}
    reply = replacing(live, card, **over)
    assert reply["ok"] is True
    assert live.ok("overview", sid=card)
    assert closed_reasons(live) == []
    assert live.entries("console_session_refused") == []
    assert "supersedes" not in live.entries("console_session_opened")[-1]["details"]


@pytest.mark.parametrize("bad", ["zz", "A" * 64, "f" * 63, 5, ""])
def test_a_certificate_digest_that_is_not_one_is_a_bad_request(live, bad):
    turn_on(live)
    assert replacing(live, "f" * 64, cert_sha256=bad)["error"] == "bad request"
    assert live.entries("console_session_opened") == []
