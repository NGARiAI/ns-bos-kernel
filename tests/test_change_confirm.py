"""The pending-confirm lock, the confirm code and card, revert, withdraw and
the exits (docs/CHANGE_REQUESTS.md)."""

import fcntl
import json
import os
import threading
import time
from datetime import timedelta

import pytest
from change_site import CERT_A, CERT_B, Site, setop

from core.kernel.data_plane import changes as ch
from core.kernel.data_plane import changes_cli
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.agent_manifest import canonical
from core.kernel.data_plane.operator_auth import (
    CHANGE_LABEL,
    CardAuthenticator,
    challenge,
)


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


def refusal(site, change):
    with pytest.raises(ch.Refusal) as caught:
        site.engine.apply(change)
    return caught.value.reason


def on(site):
    """The console on with certificate A: version 3."""
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    site.applied(
        "alice", "console.session", *setop("/console/banner", "Authorized use only")
    )
    site.applied("alice", "console.access", *setop("/console/server_cert_sha256", CERT_A),
                 *setop("/console/enabled", True))  # fmt: skip


def pending(site, seconds=60, cert=CERT_B):
    """A change with a confirm timer, applied and waiting: version 4."""
    on(site)
    change = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", cert),
                        extra=["--confirm-seconds", str(seconds)])  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    done = site.engine.apply(change)
    assert done["to_version"] == 4 and done["confirm_until"]
    return change


def confirm(site, change, user="alice", code=None):
    code = code or site.engine.confirm_code(change)
    return site.confirm(user, change, code)


# -- the pending-confirm lock ----------------------------------------------------------------------


def test_a_change_with_a_timer_waits_for_its_confirm_and_holds_the_lock(site):
    change = pending(site)
    state = cs.scan(site.store)
    assert state.pending["id"] == change and state.pending["from_version"] == 3
    other = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", other)[0] == 0
    assert refusal(site, other) == "busy"
    assert site.engine.confirm_code(change) is not None
    assert site.engine.confirm_code(other) is None


def test_no_other_change_applies_while_a_confirm_is_pending(site):
    pending(site)
    narrowing = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", narrowing)[0] == 0
    assert refusal(site, narrowing) == "busy"
    assert cs.scan(site.store).expected == 4
    assert site.in_force().number == 4 and cs.read_pointer(site.store) == 4


def test_a_change_that_is_not_pending_confirm_cannot_be_reverted(site):
    on(site)
    narrowing = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", narrowing)[0] == 0
    site.engine.apply(narrowing)
    with pytest.raises(ch.Refusal) as caught:
        site.engine.revert(narrowing, "operator", "alice")
    assert caught.value.reason == "not pending"
    assert cs.effective(site.in_force().settings)["enabled"] is False
    (entry,) = site.entries("change_revert_refused")
    assert entry["details"] == {"reason": "not pending"}


def test_a_revert_of_another_change_is_refused(site):
    change = pending(site)
    with pytest.raises(ch.Refusal):
        site.engine.revert("0" * 16, "operator", "alice")
    assert cs.scan(site.store).pending["id"] == change


# -- the deadline -----------------------------------------------------------------------------------


def test_an_unconfirmed_change_reverts_at_its_deadline(site):
    change = pending(site, seconds=60)
    site.engine.tick()
    assert cs.scan(site.store).pending["id"] == change
    site.clock.advance(61)
    site.engine.tick()
    base = site.in_force()
    assert base.number == 3 and cs.read_pointer(site.store) == 3
    assert cs.effective(base.settings)["server_cert_sha256"] == CERT_A
    (entry,) = site.entries("change_reverted")
    assert entry["details"] == {"reason": "not confirmed", "from_version": 4, "to_version": 3,
                                "by": "kernel", "late": False}  # fmt: skip
    assert entry["actor"] == "kernel" and entry["resource"] == change
    assert cs.scan(site.store).pending is None
    assert site.engine.confirm_code(change) is None
    assert refusal(site, change) == "consumed"


def test_a_revert_writes_no_new_content(site):
    pending(site)
    before = sorted(os.listdir(cs.versions_dir(site.store)))
    site.clock.advance(61)
    site.engine.tick()
    assert sorted(os.listdir(cs.versions_dir(site.store))) == before


def test_the_window_is_timed_with_the_monotonic_clock_while_running(site):
    change = pending(site, seconds=60)
    site.clock.advance(
        3600, wall=False
    )  # the boot clock moves, the wall clock does not
    site.engine.tick()
    assert site.entries("change_reverted")[0]["details"]["reason"] == "not confirmed"
    change = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_B),
                        extra=["--confirm-seconds", "60"])  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    site.engine.apply(change)
    site.clock.offset += 7200  # a wall clock set forward moves nothing
    site.engine.tick()
    assert cs.scan(site.store).pending["id"] == change


def test_the_window_counts_through_a_suspend(site, monkeypatch):
    assert ch._CLOCK == getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)
    real = time.clock_gettime
    jump = {"boot": 0.0}

    def fake(clock):
        value = real(clock)
        return value + jump["boot"] if clock == ch._CLOCK else value

    monkeypatch.setattr(ch.time, "clock_gettime", fake)
    site.engine = site.make_engine(boot=ch.boot_time)
    change = pending(site, seconds=60)
    site.engine.tick()
    assert cs.scan(site.store).pending["id"] == change
    jump["boot"] = 600.0  # the machine was suspended: only the boot clock counts it
    site.engine.tick()
    assert cs.scan(site.store).pending is None


# -- the confirm: a card event under its own label ---------------------------------------------------------------


def test_a_confirm_is_a_sign_named_signature_under_its_own_label_rebuilt_from_kernel_held_values(
    site,
):
    change = pending(site)
    code = site.engine.confirm_code(change)
    rc, _out, err = confirm(site, change)
    assert rc == 0, err
    (name,) = os.listdir(site.store / "changes" / "confirms")
    record = json.loads((site.store / "changes" / "confirms" / name).read_text())
    assert set(record) == {"user", "signed_at", "nonce", "signature"}
    assert (
        code not in json.dumps(record)
        and name == f"{change}-alice-{record['nonce']}.json"
    )
    site.engine.tick()
    (entry,) = site.entries("change_confirmed")
    assert entry["details"] == {"user": "alice", "fingerprint": site.fingerprints["alice"],
                                "nonce": record["nonce"], "to_version": 4}  # fmt: skip
    assert cs.scan(site.store).pending is None
    site.clock.advance(3600)
    site.engine.tick()
    assert site.in_force().number == 4 and not site.entries("change_reverted")
    (signed,) = site.entries("change_confirm_signed")
    assert (
        code not in json.dumps(signed) and signed["details"]["nonce"] == record["nonce"]
    )


def test_a_gate_challenge_or_a_change_signature_does_not_verify_as_a_confirm(site):
    change = pending(site)
    code = site.engine.confirm_code(change)
    request = ch.read_request(site.store, change)
    sha = ch.change_sha256(request)
    env = site.env("alice")
    card = CardAuthenticator.from_env(site.store / "operators", env)
    for make in (
        lambda u, n, f, t, nonce: challenge(
            "changes confirm", site.store, f, b"n" * 32
        ),
        lambda u, n, f, t, nonce: ch.signature_message(
            ch.signature_body(
                "requester", sha, request["node"], u, n, f, t, nonce, None, None
            )
        ),
        lambda u, n, f, t, nonce: (
            CHANGE_LABEL
            + b"\0"
            + canonical(ch.confirm_body(sha, code, request["node"], u, n, f, t, nonce))
        ),
    ):
        facts = card.sign_named(make, b"123456")
        name = f"{change}-alice-{facts['nonce']}.json"
        (site.store / "changes" / "confirms" / name).write_bytes(canonical({
            "user": "alice", "signed_at": facts["signed_at"], "nonce": facts["nonce"],
            "signature": facts["signature"]}) + b"\n")  # fmt: skip
    site.engine.tick()
    assert cs.scan(site.store).pending["id"] == change and not site.entries(
        "change_confirmed"
    )
    (refused,) = site.entries("change_confirm_refused")
    assert refused["details"] == {
        "reason": "code or signature",
        "user": "alice",
        "count": 3,
    }
    assert len(os.listdir(site.store / "changes" / "refused")) == 3


def test_a_confirm_with_a_wrong_code_is_refused_and_the_cli_catches_a_mistyped_check_character_before_the_pin(
    site,
):
    change = pending(site)
    code = site.engine.confirm_code(change)
    assert ch.code_problem(code) is None
    wrong = ch.new_code()
    while wrong == code:
        wrong = ch.new_code()
    assert (
        confirm(site, change, code=wrong)[0] == 0
    )  # a whole code the kernel does not hold
    site.engine.tick()
    assert not site.entries("change_confirmed")
    assert (
        site.entries("change_confirm_refused")[0]["details"]["reason"]
        == "code or signature"
    )
    mistyped = code[:-1] + ch.CODE_ALPHABET[(ch.CODE_ALPHABET.index(code[-1]) + 1) % 32]
    before = site.entries("change_sign_refused")
    rc, out, err = site.confirm(
        "alice", change, mistyped, pin=False
    )  # no PIN file: not asked
    assert rc == 1 and "mistyped" in err and "Card PIN" not in out + err
    assert site.entries("change_sign_refused") == before


def test_the_code_check_catches_any_single_wrong_character_and_a_swap_of_neighbours():
    code = ch.new_code()
    assert ch.code_problem(code) is None and len(code) == 9
    assert all(c in ch.CODE_ALPHABET for c in code)
    for i in range(9):
        for other in ch.CODE_ALPHABET:
            if other != code[i]:
                assert ch.code_problem(code[:i] + other + code[i + 1 :]) is not None
    swaps = missed = 0
    for a in ch.CODE_ALPHABET:
        for b in ch.CODE_ALPHABET:
            if a == b:
                continue
            body = "ABCDEFG"
            full = body + a + b
            full += ch.check_character(full)
            swapped = full[:7] + b + a + full[9]
            swaps += 1
            missed += ch.code_problem(swapped) is None
    assert missed * 8 < swaps  # most swaps of neighbours are caught
    assert (
        ch.code_problem("A" * 8 + "?")
        and ch.code_problem("short")
        and ch.code_problem(None)
    )
    assert ch.code_problem("0OIL0000" + "0")  # no O, I or L


class _Skewed:
    """The card's clock, moved: a signature is dated by the card's own time."""

    def __init__(self, monkeypatch, seconds):
        from core.kernel.data_plane import operator_auth

        real = operator_auth.datetime

        class Moved(real):
            @classmethod
            def now(cls, tz=None):
                return real.now(tz) + timedelta(seconds=seconds)

        monkeypatch.setattr(operator_auth, "datetime", Moved)


@pytest.mark.parametrize("shift", [-3600, 3600])
def test_a_confirm_signed_before_the_apply_or_after_the_deadline_is_refused_late(
    site, monkeypatch, shift
):
    change = pending(site, seconds=60)
    code = site.engine.confirm_code(change)
    _Skewed(monkeypatch, shift)
    rc, _out, err = confirm(site, change, code=code)
    assert rc == 0, err
    site.engine.tick()
    assert not site.entries("change_confirmed")
    (refused,) = site.entries("change_confirm_refused")
    assert refused["details"]["reason"] == "late"
    assert cs.scan(site.store).pending["id"] == change


def test_a_used_nonce_is_refused_after_a_kernel_restart(site, monkeypatch):
    from core.kernel.data_plane import operator_auth

    change = pending(site, seconds=600)
    assert confirm(site, change)[0] == 0
    site.engine.tick()
    (entry,) = site.entries("change_confirmed")
    nonce = entry["details"]["nonce"]
    engine = site.make_engine()  # a restart rebuilds the used nonces from the entries
    assert nonce in engine._scan().confirm_nonces
    second = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_A),
                        extra=["--confirm-seconds", "600"])  # fmt: skip
    assert site.sign("alice", second)[0] == 0
    engine.apply(second)
    site.engine = engine
    monkeypatch.setattr(
        operator_auth.rng, "random_hex", lambda count, environ=None: nonce
    )
    assert confirm(site, second)[0] == 0  # a valid card signature that reuses the nonce
    engine.tick()
    assert len(site.entries("change_confirmed")) == 1
    (refused,) = site.entries("change_confirm_refused")
    assert refused["details"]["reason"] == "nonce"


def test_no_file_entry_or_reply_but_change_confirm_code_holds_a_confirm_code_or_its_hash(
    site,
):
    import hashlib

    change = pending(site)
    code = site.engine.confirm_code(change)
    rc, out, err = confirm(site, change)
    assert rc == 0 and code not in out + err
    site.engine.tick()
    site.clock.advance(61)
    site.engine.tick()
    needles = {code.encode(), code.lower().encode()}
    for algorithm in (hashlib.sha256, hashlib.sha1, hashlib.md5, hashlib.sha512):
        needles |= {
            algorithm(code.encode()).hexdigest().encode(),
            algorithm(code.encode()).digest(),
        }
    for root, _, files in os.walk(site.data):
        for name in files:
            with open(os.path.join(root, name), "rb") as f:
                data = f.read()
            for needle in needles:
                assert needle not in data, (root, name)
    for entry in site.entries():
        assert code not in json.dumps(entry)
    assert code not in json.dumps(site.engine.pending() or {})
    assert code not in json.dumps(vars(cs.scan(site.store)), default=str)


def test_a_restart_inside_the_window_issues_a_new_code_and_keeps_the_deadline(site):
    change = pending(site, seconds=600)
    old = site.engine.confirm_code(change)
    site.clock.advance(100)
    engine = site.make_engine()
    engine.recover()
    new = engine.confirm_code(change)
    assert new and new != old and ch.code_problem(new) is None
    (issued,) = site.entries("change_confirm_code_issued")
    assert issued["resource"] == change and "confirm_until" in issued["details"]
    assert old not in json.dumps(issued) and new not in json.dumps(issued)
    site.engine = engine
    # the old code is dead: a confirm over it is refused; the deadline is the version's
    assert confirm(site, change, code=old)[0] == 0
    engine.tick()
    assert not site.entries("change_confirmed")
    site.clock.advance(501)
    engine.tick()
    assert site.entries("change_reverted")[0]["details"]["reason"] == "not confirmed"


def test_a_start_after_the_deadline_applies_the_same_revert_rule_before_the_socket_is_built(
    site,
):
    change = pending(site, seconds=60)
    site.clock.advance(3600)
    engine = site.make_engine()
    engine.recover()
    (entry,) = site.entries("change_reverted")
    assert entry["details"]["reason"] == "start" and entry["details"]["to_version"] == 3
    assert cs.read_pointer(site.store) == 3 and engine.confirm_code(change) is None


def test_a_start_after_the_deadline_with_an_emergency_disable_between_supersedes(site):
    change = pending(site, seconds=60)
    assert site.console("alice", "disable", "PIN")[0] == 0
    site.clock.advance(3600)
    engine = site.make_engine()
    engine.recover()
    assert not site.entries("change_reverted")
    (entry,) = site.entries("change_superseded")
    assert entry["resource"] == change and entry["details"] == {"by": 5}
    base = site.in_force()
    assert base.number == 5 and cs.effective(base.settings)["enabled"] is False
    assert cs.effective(base.settings)["server_cert_sha256"] == CERT_B


def test_a_start_clock_earlier_than_the_apply_time_reverts_at_once(site):
    pending(site, seconds=600)
    site.clock.advance(-7200)
    engine = site.make_engine()
    engine.recover()
    (entry,) = site.entries("change_reverted")
    assert entry["details"]["reason"] == "start"
    assert cs.read_pointer(site.store) == 3


def test_a_revert_is_exempt_from_the_clock_floor_and_the_recording_check(site):
    pending(site, seconds=60)
    site.engine = site.make_engine(clock_check=lambda now: "early")
    site.clock.advance(61)
    site.engine.tick()
    assert site.entries("change_reverted")
    other = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", other)[0] == 0
    assert refusal(site, other) == "clock"


def test_an_emergency_disable_supersedes_the_pending_change_and_its_deadline_reverts_nothing(
    site,
):
    change = pending(site, seconds=60)
    assert site.console("alice", "disable", "PIN")[0] == 0
    site.engine.tick()
    (entry,) = site.entries("change_superseded")
    assert entry["resource"] == change
    assert cs.scan(site.store).pending is None
    site.clock.advance(120)
    site.engine.tick()
    assert not site.entries("change_reverted")
    base = site.in_force()
    assert base.number == 5 and cs.effective(base.settings)["enabled"] is False
    # the disable version still copies the change, applied_at and confirm_seconds
    assert base.record["change"] == change and base.record["confirm_seconds"] == 60


def test_a_revert_when_the_version_in_force_has_moved_is_refused_superseded(site):
    change = pending(site)
    assert site.console("alice", "disable", "PIN")[0] == 0
    with pytest.raises(ch.Refusal) as caught:
        site.engine.revert(change, "operator", "alice")
    assert caught.value.reason == "superseded"
    (entry,) = site.entries("change_revert_refused")
    assert entry["details"] == {"reason": "superseded"}
    assert site.in_force().number == 5


def test_a_deadline_revert_interleaved_with_an_emergency_disable_leaves_the_disable(
    site,
):
    change = pending(site, seconds=60)
    results = {}
    started = threading.Event()

    def revert():
        started.wait()
        try:
            results["revert"] = site.engine.revert(change, "not confirmed", "kernel")
        except ch.Refusal as exc:
            results["revert"] = exc.reason

    def disable():
        started.wait()
        results["disable"] = site.console("alice", "disable", "PIN")[0]

    with cs.current_lock(site.store):
        threads = [threading.Thread(target=revert), threading.Thread(target=disable)]
        for t in threads:
            t.start()
        started.set()
        time.sleep(0.3)
    for t in threads:
        t.join(30)
    assert results["disable"] == 0
    base = site.in_force()
    assert cs.effective(base.settings)["enabled"] is False
    assert cs.read_pointer(site.store) == base.number
    assert base.number in (5, 6)
    site.engine.tick()
    assert cs.scan(site.store).pending is None
    assert cs.read_pointer(site.store) == site.in_force().number


def test_a_deadline_revert_then_an_emergency_disable_leaves_the_disable(site):
    change = pending(site, seconds=60)
    site.clock.advance(61)
    site.engine.tick()
    assert site.in_force().number == 3
    assert site.console("alice", "disable", "PIN")[0] == 0
    base = site.in_force()
    assert base.number == 5 and cs.effective(base.settings)["enabled"] is False
    assert cs.effective(base.settings)["server_cert_sha256"] == CERT_A
    assert base.record["from_version"] == 3 and cs.read_pointer(site.store) == 5
    del change


# -- the hold: a revert never waits on the audit log -------------------------------------------------------------


def test_a_revert_happens_when_its_audit_entry_fails_and_the_console_is_held(site):
    change = pending(site, seconds=60)
    failing = {"on": True}
    real = site.audit

    def audit(action, actor, resource, details):
        if failing["on"] and action in ("change_reverted", "console_held"):
            raise OSError(28, "No space left on device")
        real(action, actor, resource, details)

    site.engine._audit = audit
    site.clock.advance(61)
    site.engine.tick()
    assert cs.read_pointer(site.store) == 3
    assert site.engine.held() is True
    held = json.loads(cs.held_path(site.store).read_text())
    assert held == {
        "change": change,
        "from": 4,
        "to": 3,
        "reason": "not confirmed",
        "by": "kernel",
    }
    assert site.in_force().number == 3
    assert refusal(site, change) in ("held", "consumed")
    other = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", other)[0] == 0
    assert refusal(site, other) == "held"
    site.engine.tick()
    assert site.engine.held() is True
    failing["on"] = False
    site.engine.tick()
    assert site.engine.held() is False and not cs.held_path(site.store).exists()
    held_entry, reverted = (
        site.entries("console_held")[0],
        site.entries("change_reverted")[0],
    )
    assert held_entry["details"] == {"change": change}
    assert (
        reverted["details"]["late"] is True and reverted["details"]["to_version"] == 3
    )
    log = [e["action"] for e in site.entries()]
    assert log.index("console_held") < log.index("change_reverted")
    assert site.engine.apply(other)["to_version"] == 5


def test_a_held_file_is_accepted_only_when_the_entries_name_the_same_move(site):
    change = pending(site)
    path = cs.held_path(site.store)
    for bad in (
        {"change": change, "from": 4, "to": 2, "reason": "operator", "by": "x"},
        {"change": "0" * 16, "from": 4, "to": 3, "reason": "operator", "by": "x"},
        {"change": change, "from": 3, "to": 4, "reason": "operator", "by": "x"},
    ):
        path.write_text(json.dumps(bad))
        assert cs.scan(site.store).held is None
        site.engine.recover()
        assert not path.exists()
    good = {"change": change, "from": 4, "to": 3, "reason": "operator", "by": "alice"}
    path.write_text(json.dumps(good))
    assert cs.scan(site.store).held == good
    assert cs.scan(site.store).expected == 3


def test_a_start_that_finds_a_hold_lifts_it_once_the_log_takes_entries(site):
    change = pending(site)
    cs.write_pointer(site.store, 3)
    cs.held_path(site.store).write_text(json.dumps(
        {"change": change, "from": 4, "to": 3, "reason": "not confirmed", "by": "kernel"}))  # fmt: skip
    engine = site.make_engine()
    engine.recover()
    engine.tick()
    assert not cs.held_path(site.store).exists()
    assert site.entries("change_reverted")[0]["details"]["late"] is True


# -- exits ---------------------------------------------------------------------------------------------------------


def test_any_admin_can_withdraw_a_non_reducing_request_and_abort_the_pending_change(
    site,
):
    on(site)
    change = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.changes("carol", "withdraw", change, "PIN")
    assert rc == 0, err
    assert os.path.exists(site.store / "changes" / "withdrawn" / change)
    assert refusal(site, change) == "consumed"
    site.engine.tick()
    (entry,) = site.entries("change_withdrawn")
    assert entry["details"] == {"by": ["carol"], "verified": False}
    (signed,) = site.entries("change_withdraw_signed")
    assert signed["details"]["reduces_exposure"] is False
    timed = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_B),
                       extra=["--confirm-seconds", "600"])  # fmt: skip
    assert site.sign("alice", timed)[0] == 0
    site.engine.apply(timed)
    rc, _out, err = site.changes("carol", "abort-pending", "PIN")
    assert rc == 0, err
    site.engine.tick()
    (reverted,) = site.entries("change_reverted")
    assert (
        reverted["details"]["reason"] == "aborted"
        and reverted["details"]["by"] == "carol"
    )
    assert reverted["actor"] == "carol"
    assert site.entries("change_abort_requested")[0]["actor"] == "carol"


def test_abort_pending_with_nothing_pending_is_refused_by_the_cli(site):
    rc, _out, err = site.changes("carol", "abort-pending", "PIN")
    assert rc == 1 and "not pending" in err


def test_a_non_admin_cannot_withdraw_or_abort(site):
    on(site)
    site.set_roles({"alice": ["admin"], "bob": ["author"], "carol": ["admin"]})
    change = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.changes("bob", "withdraw", change, "PIN")
    assert rc == 1 and "admin" in err
    assert not os.path.exists(site.store / "changes" / "withdrawn" / change)


def test_withdrawing_an_exposure_reducing_request_needs_its_own_signer_or_two_admins(
    site,
):
    on(site)
    change = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", change)[0] == 0
    # a file in withdrawn/ voids nothing that reduces exposure
    (site.store / "changes" / "withdrawn").mkdir(exist_ok=True)
    (site.store / "changes" / "withdrawn" / change).write_text("{}")
    request = ch.read_request(site.store, change)
    records = ch.read_signatures(site.store, change)
    assert site.engine.withdrawal(request, records) is None
    # one admin who is not a signer is not enough
    rc, _out, err = site.changes("bob", "withdraw", change, "PIN")
    assert rc == 0, err
    assert (
        site.engine.withdrawal(request, ch.read_signatures(site.store, change)) is None
    )
    # a second admin of another person is
    rc, _out, err = site.changes("carol", "withdraw", change, "PIN")
    assert rc == 0, err
    found = site.engine.withdrawal(request, ch.read_signatures(site.store, change))
    assert found == (["bob", "carol"], True)
    assert refusal(site, change) == "consumed"
    site.engine.tick()
    (entry,) = site.entries("change_withdrawn")
    assert entry["details"] == {"by": ["bob", "carol"], "verified": True}


def test_a_withdraw_by_the_command_line_closes_the_request_for_the_checks_and_lists(
    site,
):
    on(site)
    change = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    rc, _out, err = site.changes("carol", "withdraw", change, "PIN")
    assert rc == 0, err
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert change not in ch.open_requests(site.store, state)
    with pytest.raises(ch.ChangeError) as caught:
        changes_cli._checked(site.store, change, site.clock.now())
    assert caught.value.reason == "withdrawn"
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "withdrawn" in err


def test_a_mark_that_is_misnamed_or_for_a_reducing_request_closes_nothing(site):
    on(site)
    change = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    folder = site.store / "changes" / "withdrawn"
    folder.mkdir(exist_ok=True)
    (folder / f"{change}.json").write_text("{}")
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert change in ch.open_requests(site.store, state)
    changes_cli._checked(site.store, change, site.clock.now())
    reducing = site.draft("alice", "console.access", *setop("/console/enabled", False))
    (folder / reducing).write_text("{}")
    assert reducing in ch.open_requests(site.store, state)
    changes_cli._checked(site.store, reducing, site.clock.now())


def test_one_of_the_requests_own_signers_withdraws_it_alone(site):
    on(site)
    change = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.changes("alice", "withdraw", change, "PIN")
    assert rc == 0, err
    request = ch.read_request(site.store, change)
    assert site.engine.withdrawal(request, ch.read_signatures(site.store, change)) == (
        ["alice"],
        True,
    )
    assert refusal(site, change) == "consumed"


def test_a_withdraw_signature_for_another_request_does_not_withdraw(site):
    on(site)
    one = site.draft("alice", "console.access", *setop("/console/enabled", False))
    two = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", one)[0] == 0 and site.sign("alice", two)[0] == 0
    assert site.changes("alice", "withdraw", one, "PIN")[0] == 0
    request = ch.read_request(site.store, two)
    forged = ch.signature_path(site.store, one, "withdraw", "alice").read_text()
    path = ch.signature_path(site.store, two, "withdraw", "alice")
    path.write_text(forged.replace(one, two))
    assert site.engine.withdrawal(request, ch.read_signatures(site.store, two)) is None


def test_agent_actions_at_the_cli_are_not_blocked_by_a_pending_confirm(site):
    from core.kernel.data_plane import agents_cli

    change = pending(site)
    out = site.env("alice")
    rc = agents_cli.cli(
        [
            "suspend",
            "Worker",
            "--reason",
            "odd",
            "--pin-file",
            str(site.tmp_path / "pin"),
        ],
        out,
    )
    assert rc == 0
    assert cs.scan(site.store).pending["id"] == change


def test_a_request_signed_against_the_restored_version_applies_again_inside_its_window(
    site,
):
    on(site)
    waiting = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", waiting)[0] == 0
    timed = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_B),
                       extra=["--confirm-seconds", "60"])  # fmt: skip
    assert site.sign("alice", timed)[0] == 0
    site.engine.apply(timed)
    assert refusal(site, waiting) == "stale"  # the version in force has moved on
    site.clock.advance(61)
    site.engine.tick()
    assert site.engine.apply(waiting)["to_version"] == 5
    assert cs.effective(site.in_force().settings)["marking"] == "CUI"


def test_a_withdraw_voids_a_request_a_revert_made_applicable_again(site):
    on(site)
    waiting = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", waiting)[0] == 0
    timed = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_B),
                       extra=["--confirm-seconds", "60"])  # fmt: skip
    assert site.sign("alice", timed)[0] == 0
    site.engine.apply(timed)
    site.clock.advance(61)
    site.engine.tick()
    assert site.changes("bob", "withdraw", waiting, "PIN")[0] == 0
    assert refusal(site, waiting) == "consumed"


# -- the lock order, marks and the folded refusals -------------------------------------------------------------


def test_the_current_lock_is_taken_before_the_call_lock(site):
    order = []

    class Recorder:
        def acquire(self, timeout=None):
            fd = os.open(cs.console_dir(site.store) / cs.LOCK_FILE, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                order.append("call lock without the console lock")
            except BlockingIOError:
                order.append("console lock then call lock")
            finally:
                os.close(fd)
            return True

        def release(self):
            pass

    site.engine = site.make_engine(call_lock=Recorder())
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change)[0] == 0
    site.engine.apply(change)
    site.engine.tick()
    assert order and set(order) == {"console lock then call lock"}


def test_refused_confirms_are_folded_per_change_per_minute(site):
    change = pending(site, seconds=600)
    for _ in range(3):
        assert confirm(site, change, code=ch.new_code())[0] == 0
    site.engine.tick()
    (entry,) = site.entries("change_confirm_refused")
    assert entry["details"]["count"] == 3
    for _ in range(2):
        assert confirm(site, change, code=ch.new_code())[0] == 0
    site.engine.tick()
    assert len(site.entries("change_confirm_refused")) == 1  # inside the same minute
    site.clock.advance(61, wall=False)
    site.engine.tick()
    assert [e["details"]["count"] for e in site.entries("change_confirm_refused")] == [
        3,
        2,
    ]


def test_a_mark_is_acted_on_once_and_carries_no_authority(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.changes("alice", "apply", change)[0] == 0
    site.engine.tick()
    assert not os.listdir(site.store / "changes" / "marks")
    assert site.entries("change_apply_refused")[-1]["details"] == {
        "reason": "unsigned",
        "via": "mark",
    }
    assert site.in_force().number == 0
    assert site.sign("alice", change, "--apply")[0] == 0
    site.engine.tick()
    assert (
        site.in_force().number == 1
        and site.entries("change_applied")[0]["details"]["via"] == "mark"
    )
    (site.store / "changes" / "marks" / "junk.json").write_text("{not json")
    (site.store / "changes" / "marks" / "apply-x.json").write_text(
        json.dumps({"kind": "apply", "change": "zz"})
    )
    site.engine.tick()
    assert not os.listdir(site.store / "changes" / "marks")


def test_a_revert_mark_from_the_requester_reverts_the_pending_change(site):
    change = pending(site)
    rc, _out, err = site.changes("bob", "revert", change, "PIN")
    assert rc == 1 and "requester" in err
    rc, _out, err = site.changes("alice", "revert", change, "PIN")
    assert rc == 0, err
    site.engine.tick()
    (entry,) = site.entries("change_reverted")
    assert (
        entry["details"]["reason"] == "operator" and entry["details"]["by"] == "alice"
    )


def test_the_kernel_applies_a_mark_and_reverts_at_a_missed_deadline(
    soft_card, tmp_path, monkeypatch
):
    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    kernel.start()
    try:
        site = Site(tmp_path, soft_card, monkeypatch, plane=kernel.data_plane)
        site.engine = kernel._changes
        # the kernel's own check wants the log to show the card proved
        from core.kernel.data_plane import append_audit

        append_audit(
            site.store / "audit" / "sovereign_audit.log", "operator_card_checked",
            "alice", "alice",
            {"fingerprint": site.fingerprints["alice"], "possession": "checked",
             "proof": site.proof("alice", "card check")},
            kernel.data_plane._audit_mac_key,
        )  # fmt: skip
        change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
        assert site.sign("alice", change, "--apply")[0] == 0
        kernel.tick()
        assert site.in_force().number == 1
        assert any(e["action"] == "change_applied" for e in site.entries())
        assert kernel.audited_actions["change_applied"] == 1
    finally:
        kernel.stop()


def test_the_change_engine_holds_the_kernel_weakly_and_refuses_once_it_is_gone(
    tmp_path, monkeypatch
):
    import gc
    import weakref

    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    engine = kernel._changes
    held = [
        cell.cell_contents
        for hook in (engine._audit, engine._mac_key)
        for cell in (getattr(hook, "__closure__", None) or ())
    ]
    assert held and not any(x is kernel for x in held)
    assert not any(getattr(x, "__self__", None) is kernel for x in held)
    assert not any(
        getattr(hook, "__self__", None) is kernel
        for hook in (engine._audit, engine._mac_key)
    )
    assert not any(hook is kernel for hook in (engine._audit, engine._mac_key))
    log = cs.audit_log_path(engine.store)
    before = log.read_bytes() if log.exists() else b""
    ref = weakref.ref(kernel)
    del kernel
    gc.collect()  # the gateway and the runtime hooks still make cycles
    assert ref() is None
    # the kernel's engine is the flat-import copy of the module: match by name
    for call in (
        lambda: engine._audit("change_applied", "alice", "x", {}),
        engine._mac_key,
    ):
        with pytest.raises(Exception, match="the kernel is gone") as raised:
            call()
        assert type(raised.value).__name__ == "KernelGone"
    assert (log.read_bytes() if log.exists() else b"") == before


def test_a_dead_kernels_engine_keeps_a_valid_mark_and_stops_its_timer(
    soft_card, tmp_path, monkeypatch
):
    import gc
    import weakref

    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    engine = kernel._changes
    closed = []
    real_close = type(engine).close
    monkeypatch.setattr(type(engine), "close", lambda self: closed.append(1))
    kernel2 = NSBOSKernel()  # built with the patched close: its finalizer calls it
    del kernel2
    monkeypatch.setattr(type(engine), "close", real_close)
    kernel.start()
    site = Site(tmp_path, soft_card, monkeypatch, plane=kernel.data_plane)
    site.engine = engine
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change, "--apply")[0] == 0
    store = site.store
    marks = store / "changes" / "marks"
    names = os.listdir(marks)
    assert len(names) == 1
    kernel.stop()
    ref = weakref.ref(kernel)
    del kernel, site, change
    gc.collect()
    assert ref() is None
    tree = sorted(str(p) for p in store.rglob("*"))
    with pytest.raises(Exception, match="the kernel is gone"), engine._locked():
        pass
    engine.process_marks()
    assert os.listdir(marks) == names
    after = sorted(str(p) for p in store.rglob("*"))
    assert after == tree  # nothing is created: not even the console lock
    gc.collect()
    assert closed  # the finalizer ran the engine's close when its kernel was collected


def test_the_kernel_makes_no_console_directory_when_nothing_is_configured(
    soft_card, tmp_path, monkeypatch
):
    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    kernel.start()
    kernel.tick()
    kernel.stop()
    assert not (kernel.data_plane.data_dir / "console").exists()
    assert not (kernel.data_plane.data_dir / "changes").exists()


def test_a_hold_file_the_entries_do_not_support_still_refuses_an_apply_until_a_start_sets_it_aside(
    site,
):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change)[0] == 0
    cs.make_private_dir(cs.console_dir(site.store))
    cs.held_path(site.store).write_text(
        json.dumps(
            {"change": "0" * 16, "from": 4, "to": 3, "reason": "operator", "by": "x"}
        )
    )
    assert refusal(site, change) == "held"
    site.engine.recover()
    assert not cs.held_path(site.store).exists()
    assert site.engine.apply(change)["to_version"] == 1


def test_a_revert_while_the_console_is_held_is_refused_held(site):
    change = pending(site, seconds=60)
    real = site.audit

    def audit(action, actor, resource, details):
        if action in ("change_reverted", "console_held"):
            raise OSError(28, "No space left on device")
        real(action, actor, resource, details)

    site.engine._audit = audit
    site.clock.advance(61)
    site.engine.tick()
    with pytest.raises(ch.Refusal) as caught:
        site.engine.revert(change, "operator", "alice")
    assert caught.value.reason == "held"


# -- a disable made during a hold, a bad certificate file, a full disk ------------------------------------


def _failing_log(site):
    state = {"on": True}
    real = site.audit

    def audit(action, actor, resource, details):
        if state["on"] and action in ("change_reverted", "console_held"):
            raise OSError(28, "No space left on device")
        real(action, actor, resource, details)

    site.engine._audit = audit
    return state


def test_a_disable_made_during_a_hold_stands_when_the_log_recovers(site):
    change = pending(site, seconds=60)
    state = _failing_log(site)
    site.clock.advance(61)
    site.engine.tick()
    assert site.engine.held() and cs.read_pointer(site.store) == 3
    assert site.console("alice", "disable", "PIN")[0] == 0
    assert site.in_force().number == 5
    state["on"] = False
    site.engine.tick()
    site.engine.tick()
    base = site.in_force()
    assert base.number == 5 and cs.effective(base.settings)["enabled"] is False
    assert cs.read_pointer(site.store) == 5 and site.engine.held() is False
    assert not cs.held_path(site.store).exists()
    assert cs.version_numbers(site.store) == [1, 2, 3, 4, 5]
    assert [e["resource"] for e in site.entries("change_superseded")] == [change]
    site.engine.recover()  # a start keeps it too
    assert site.in_force().number == 5 and cs.version_numbers(site.store) == [
        1,
        2,
        3,
        4,
        5,
    ]


def test_a_late_revert_entry_after_a_disable_does_not_move_the_version(site):
    change = pending(site, seconds=60)
    assert site.console("alice", "disable", "PIN")[0] == 0
    site.audit("change_reverted", "kernel", change, {"reason": "not confirmed", "from_version": 4,
        "to_version": 3, "by": "kernel", "late": True})  # fmt: skip
    assert cs.scan(site.store, site.plane._audit_mac_key).expected == 5


def test_a_replayed_applied_entry_cannot_roll_the_version_back(site):
    on(site)
    first = site.entries("change_applied")[0]
    site.audit("change_applied", first["actor"], first["resource"], first["details"])
    assert cs.scan(site.store, site.plane._audit_mac_key).expected == 3


def test_a_bad_certificate_file_does_not_stop_the_deadline_revert(site):
    change = pending(site, seconds=60)
    assert confirm(site, change, code=ch.new_code())[0] == 0  # a well-formed file
    (site.store / "operators" / "broken.pem").write_bytes(b"")
    site.clock.advance(61)
    site.engine.tick()
    assert site.entries("change_reverted")[0]["details"]["reason"] == "not confirmed"
    assert cs.read_pointer(site.store) == 3


def test_a_confirm_that_cannot_be_recorded_does_not_block_the_deadline_revert(site):
    change = pending(site, seconds=60)
    assert confirm(site, change)[0] == 0
    real = site.audit

    def audit(action, actor, resource, details):
        if action == "change_confirmed":
            raise OSError(5, "I/O error")
        real(action, actor, resource, details)

    site.engine._audit = audit
    site.clock.advance(61)
    site.engine.tick()
    assert site.entries("change_reverted")
    del change


def test_a_revert_on_a_disk_that_takes_nothing_still_holds_the_console(
    site, monkeypatch
):
    change = pending(site, seconds=60)
    state = _failing_log(site)

    def no_disk(*a, **k):
        raise OSError(28, "No space left on device")

    other = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", other)[0] == 0
    monkeypatch.setattr(cs, "write_pointer", no_disk)
    monkeypatch.setattr(cs, "write_atomic", no_disk)
    site.clock.advance(61)
    site.engine.tick()
    assert site.engine.held() is True and not cs.held_path(site.store).exists()
    monkeypatch.undo()
    assert refusal(site, other) == "held"
    state["on"] = False
    site.engine.tick()
    assert site.engine.held() is False
    assert cs.read_pointer(site.store) == 3
    assert site.entries("change_reverted")[0]["details"]["late"] is True
    del change


def test_a_start_after_a_revert_stopped_before_its_entry_reverts_again(site):
    change = pending(site, seconds=600)
    cs.write_pointer(site.store, 3)  # the pointer moved, the entry never came
    engine = site.make_engine()
    engine.recover()
    (entry,) = site.entries("change_reverted")
    assert entry["resource"] == change
    assert entry["details"]["reason"] == "pointer not written"
    assert cs.read_pointer(site.store) == 3 and site.in_force().number == 3


def test_a_mark_stays_when_the_call_lock_is_not_free_and_is_acted_on_later(site):
    import threading as th

    class Slow:
        busy = True

        def acquire(self, timeout=None):
            return not self.busy

        def release(self):
            pass

    slow = Slow()
    site.engine = site.make_engine(call_lock=slow)
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change, "--apply")[0] == 0
    site.engine.process_marks()
    assert len(os.listdir(site.store / "changes" / "marks")) == 1
    slow.busy = False
    site.engine.process_marks()
    assert os.listdir(site.store / "changes" / "marks") == []
    assert site.in_force().number == 1
    del th


def test_a_stale_abort_mark_is_ignored(site):
    change = pending(site, seconds=600)
    assert site.changes("carol", "abort-pending", "PIN")[0] == 0
    (mark,) = os.listdir(site.store / "changes" / "marks")
    assert (
        json.loads((site.store / "changes" / "marks" / mark).read_text())["change"]
        == change
    )
    site.engine.tick()
    assert cs.scan(site.store).pending is None
    # a later pending change is not touched by a mark made for the first
    site.applied("alice", "console.session", *setop("/console/marking", "x"))
    second = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_B),
                        extra=["--confirm-seconds", "600"])  # fmt: skip
    assert site.sign("alice", second)[0] == 0
    site.engine.apply(second)
    with pytest.raises(ch.Refusal):
        site.engine.abort_pending("carol", change)
    assert cs.scan(site.store).pending["id"] == second


def test_a_non_signer_cannot_confirm_and_a_requesters_other_card_can(site):
    change = pending(site)
    code = site.engine.confirm_code(change)
    assert site.confirm("bob", change, code)[0] == 1  # refused by the command line
    request = ch.read_request(site.store, change)
    from change_site import forged_record  # noqa: F401

    # a confirm file made by bob's card anyway: the kernel refuses it
    from core.kernel.data_plane.operator_auth import CardAuthenticator

    sha = ch.change_sha256(request)
    card = CardAuthenticator.from_env(site.store / "operators", site.env("bob"))
    facts = card.sign_named(
        lambda u, n, f, t, nonce: ch.confirm_message(
            ch.confirm_body(sha, code, request["node"], u, n, f, t, nonce)
        ),
        b"123456",
    )
    path = site.store / "changes" / "confirms" / f"{change}-bob-{facts['nonce']}.json"
    path.write_bytes(canonical({"user": "bob", "signed_at": facts["signed_at"], "nonce": facts["nonce"],
                                "signature": facts["signature"]}) + b"\n")  # fmt: skip
    site.engine.tick()
    assert not site.entries("change_confirmed")
    assert site.entries("change_confirm_refused")[0]["details"]["reason"] == "signer"


def test_two_withdraw_cards_of_one_person_count_as_one_admin(site):
    on(site)
    site.add_operator("bob2", "04", person="bob", cn="bob reissued")
    site.set_roles(
        {"alice": ["admin"], "bob": ["admin"], "bob2": ["admin"], "carol": ["admin"]}
    )
    change = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", change)[0] == 0
    assert site.changes("bob", "withdraw", change, "PIN")[0] == 0
    assert site.changes("bob2", "withdraw", change, "PIN")[0] == 0
    request = ch.read_request(site.store, change)
    assert (
        site.engine.withdrawal(request, ch.read_signatures(site.store, change)) is None
    )
    assert site.changes("carol", "withdraw", change, "PIN")[0] == 0
    assert (
        site.engine.withdrawal(request, ch.read_signatures(site.store, change))
        is not None
    )


def test_a_refused_nonce_is_remembered_for_the_window(site):
    change = pending(site, seconds=600)
    path = site.tmp_path / "keep.json"
    assert confirm(site, change, code=ch.new_code())[0] == 0
    (name,) = os.listdir(site.store / "changes" / "confirms")
    original = (site.store / "changes" / "confirms" / name).read_bytes()
    path.write_bytes(original)
    site.engine.tick()  # refused: a wrong code
    assert site.engine._refused_nonces
    # the same bytes published again: its nonce is known as refused
    (site.store / "changes" / "confirms" / name).write_bytes(original)
    box: dict = {}
    state = cs.scan(site.store, site.plane._audit_mac_key)
    version, _ = cs.read_version_file(site.store, 4)
    reason = site.engine._confirm_problem(
        site.store / "changes" / "confirms" / name, name, state, version, box
    )
    assert reason == "code or signature"  # the wrong code fails first
    assert json.loads(original)["nonce"] in site.engine._refused_nonces


def test_the_confirm_hooks_are_asked(site):
    change = pending(site, seconds=600)
    asked = []

    def trust(store, user, fingerprint, reduces):
        asked.append(user)
        return "revoked"

    site.engine._trust_check = trust
    assert confirm(site, change)[0] == 0
    site.engine.tick()
    assert "alice" in asked and not site.entries("change_confirmed")
    assert site.entries("change_confirm_refused")[0]["details"]["reason"] == "signer"


def test_a_bad_withdrawn_file_does_not_stop_the_other_expiries(site):
    on(site)
    old = filed_old(site)
    bad = site.draft("alice", "console.session", *setop("/console/marking", "x"))
    assert site.sign("alice", bad)[0] == 0
    withdrawn = site.store / "changes" / "withdrawn"
    withdrawn.mkdir(exist_ok=True)
    (withdrawn / bad).write_bytes(b"x" * 100000)  # far over what is read
    site.clock.advance(25 * 3600)
    site.engine.tick()
    assert {
        e["resource"] for e in site.entries("change_expired", "change_withdrawn")
    } >= {old}
    expired = site.entries("change_expired")
    assert all(e["details"]["by"] == "kernel" for e in expired)


def filed_old(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "old"))
    assert site.sign("alice", change)[0] == 0
    return change


def test_a_withdrawal_is_judged_against_the_version_the_request_starts_from(site):
    on(site)
    narrowing = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", narrowing)[0] == 0
    # the version in force moves on: the request is stale but still a narrowing
    site.applied("alice", "console.session", *setop("/console/marking", "x"))
    request = ch.read_request(site.store, narrowing)
    assert site.engine._reduces(request, cs.scan(site.store)) is True
    rc, _out, err = site.changes("bob", "withdraw", narrowing, "PIN")
    assert rc == 0, err
    assert not os.path.exists(
        site.store / "changes" / "withdrawn" / narrowing
    )  # signed, not a file


def test_a_withdrawal_by_a_signer_a_check_refuses_does_not_count(site):
    on(site)
    change = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", change)[0] == 0
    assert site.changes("alice", "withdraw", change, "PIN")[0] == 0
    request = ch.read_request(site.store, change)
    records = ch.read_signatures(site.store, change)
    assert site.engine.withdrawal(request, records) is not None
    site.engine._trust_check = lambda store, user, fingerprint, reduces: "revoked"
    assert site.engine.withdrawal(request, records) is None
    site.engine._trust_check = ch.default_trust_check
    site.engine._pinning_check = lambda store, user, fingerprint: "unrecorded"
    assert site.engine.withdrawal(request, records) is None


def test_a_confirm_file_dated_in_the_future_or_landing_after_the_deadline_is_refused(
    site,
):
    import time as t

    change = pending(site, seconds=60)
    assert confirm(site, change)[0] == 0
    (name,) = os.listdir(site.store / "changes" / "confirms")
    path = site.store / "changes" / "confirms" / name
    later = t.time() + 3600
    os.utime(path, (later, later))  # it landed long after the window closed
    site.engine.tick()
    assert not site.entries("change_confirmed")
    assert site.entries("change_confirm_refused")[0]["details"]["reason"] == "late"


def test_a_confirm_signed_a_moment_ahead_of_the_clock_is_refused(site, monkeypatch):
    change = pending(site, seconds=600)
    _Skewed(monkeypatch, 30)
    assert confirm(site, change)[0] == 0
    site.engine.tick()
    assert not site.entries("change_confirmed")
    assert site.entries("change_confirm_refused")[0]["details"]["reason"] == "late"


def test_a_stale_hold_file_is_set_aside_at_the_next_tick(site):
    on(site)
    change = site.draft("alice", "console.session", *setop("/console/marking", "x"))
    assert site.sign("alice", change)[0] == 0
    cs.held_path(site.store).write_text(
        json.dumps(
            {"change": "0" * 16, "from": 4, "to": 3, "reason": "operator", "by": "x"}
        )
    )
    assert refusal(site, change) == "held"
    site.engine.tick()
    assert not cs.held_path(site.store).exists()
    assert site.engine.apply(change)["to_version"] == 4


def test_a_failing_refusal_count_does_not_stop_the_expiries(site):
    change = pending(site, seconds=600)
    old = filed_old_after(site)
    real = site.audit

    def audit(action, actor, resource, details):
        if action == "change_confirm_refused":
            raise OSError(5, "I/O error")
        real(action, actor, resource, details)

    site.engine._audit = audit
    assert confirm(site, change, code=ch.new_code())[0] == 0
    site.clock.advance(25 * 3600, wall=True)
    site.engine.tick()
    assert old in [e["resource"] for e in site.entries("change_expired")]


def filed_old_after(site):
    change = site.draft("alice", "console.session", *setop("/console/marking", "old"))
    assert site.sign("alice", change)[0] == 0
    return change


def test_a_broken_certificate_file_is_a_signer_refusal_not_an_error(site):
    change = pending(site, seconds=600)
    assert confirm(site, change)[0] == 0
    (site.store / "operators" / "broken.pem").write_bytes(b"")
    (name,) = os.listdir(site.store / "changes" / "confirms")
    state = cs.scan(site.store, site.plane._audit_mac_key)
    version, _ = cs.read_version_file(site.store, 4)
    reason = site.engine._confirm_problem(
        site.store / "changes" / "confirms" / name, name, state, version, {}
    )
    assert reason == "signer"


def test_a_withdrawal_is_judged_by_the_requests_own_base_not_the_version_in_force(site):
    on(site)
    narrowing = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", narrowing)[0] == 0
    assert site.console("alice", "disable", "PIN")[0] == 0
    request = ch.read_request(site.store, narrowing)
    assert (
        site.engine._reduces(request, cs.scan(site.store, site.plane._audit_mac_key))
        is True
    )


def test_a_replayed_revert_entry_to_another_version_moves_nothing(site):
    change = pending(site, seconds=600)
    site.audit("change_reverted", "kernel", change, {"reason": "x", "from_version": 4,
        "to_version": 1, "by": "kernel", "late": False})  # fmt: skip
    state = cs.scan(site.store, site.plane._audit_mac_key)
    assert state.expected == 4 and state.pending["id"] == change


# -- the pointer, the hold and the refused nonce -----------------------------------------------------------


def test_a_missing_pointer_where_a_pending_change_starts_from_version_0_reverts(site):
    change = "ab" * 8
    record = {"version": 1, "number": 1, "change": change, "from_version": 0,
              "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 600,
              "settings": {"console": {"server_cert_sha256": CERT_A}}}  # fmt: skip
    cs.make_private_dir(cs.versions_dir(site.store))
    cs.version_path(site.store, 1).write_bytes(cs.version_bytes(record))
    site.audit("change_applied", "alice", change, {"to_version": 1, "from_version": 0,
        "version_sha256": cs.version_sha256(record), "confirm_until": "2026-01-01T00:10:00Z"})  # fmt: skip
    assert not cs.current_path(site.store).exists()
    site.engine.recover()
    (entry,) = site.entries("change_reverted")
    assert entry["details"]["reason"] == "pointer not written"
    assert entry["details"]["to_version"] == 0 and cs.read_pointer(site.store) == 0
    assert site.in_force().number == 0


def test_no_confirm_is_taken_while_the_console_is_held_in_memory(site):
    change = pending(site, seconds=600)
    assert confirm(site, change)[0] == 0
    site.engine._mem_hold = {
        "change": change,
        "from": 4,
        "to": 3,
        "reason": "operator",
        "by": "x",
    }
    assert site.engine.check_confirms() is None
    assert not site.entries("change_confirmed")
    site.engine._mem_hold = None


def test_a_refused_nonce_is_met_when_the_same_valid_file_comes_again(site):
    change = pending(site, seconds=600)
    assert confirm(site, change)[0] == 0
    (name,) = os.listdir(site.store / "changes" / "confirms")
    path = site.store / "changes" / "confirms" / name
    original = path.read_bytes()
    site.engine._trust_check = lambda store, user, fingerprint, reduces: "revoked"
    site.engine.tick()  # refused for a reason that passes
    assert json.loads(original)["nonce"] in site.engine._refused_nonces
    site.engine._trust_check = ch.default_trust_check
    path.write_bytes(original)
    site.clock.advance(61, wall=False)
    site.engine.tick()
    reasons = [e["details"]["reason"] for e in site.entries("change_confirm_refused")]
    assert reasons == ["signer", "nonce"]
    assert not site.entries("change_confirmed")


def test_a_running_kernel_that_finds_the_pointer_behind_a_pending_change_reverts_it(
    site,
):
    change = pending(site, seconds=600)
    cs.write_pointer(site.store, 3)  # an apply whose pointer write was lost
    site.engine.tick()
    (entry,) = site.entries("change_reverted")
    assert (
        entry["resource"] == change
        and entry["details"]["reason"] == "pointer not written"
    )
    assert site.in_force().number == 3


# -- a confirm made to get past the checks, and what a damaged store does to it -----------------------------------


def _confirm_file(site, change, user="alice", edit=None, name=None):
    """A confirm file for the pending change, signed by user's card with the
    code the engine holds, with edit applied to its record and name first."""
    from core.kernel.data_plane.operator_auth import CardAuthenticator

    request = ch.read_request(site.store, change)
    sha, code = ch.change_sha256(request), site.engine.confirm_code(change)
    card = CardAuthenticator.from_env(site.store / "operators", site.env(user))
    facts = card.sign_named(
        lambda u, n, f, t, nonce: ch.confirm_message(
            ch.confirm_body(sha, code, request["node"], u, n, f, t, nonce)
        ),
        b"123456",
    )
    record = {"user": user, "signed_at": facts["signed_at"], "nonce": facts["nonce"],
              "signature": facts["signature"]}  # fmt: skip
    path = (
        site.store
        / "changes"
        / "confirms"
        / (name or f"{change}-{user}-{facts['nonce']}.json")
    )
    path.write_bytes(canonical(edit(record) if edit else record) + b"\n")
    return path


def _problem(site, path, engine=None, version=None):
    state = cs.scan(site.store, site.plane._audit_mac_key)
    if version is None:
        version, _ = cs.read_version_file(site.store, state.pending["to_version"])
    return (engine or site.engine)._confirm_problem(path, path.name, state, version, {})


def test_attack_a_confirm_that_checks_is_accepted_and_one_made_of_other_parts_is_not(
    site,
):
    change = pending(site, seconds=600)
    good = _confirm_file(site, change)
    assert _problem(site, good) is None
    good.unlink()
    for edit in (
        lambda r: [r],
        lambda r: "text",
        lambda r: {**r, "extra": 1},
        lambda r: {k: v for k, v in r.items() if k != "nonce"},
        lambda r: {**r, "nonce": "zz"},
        lambda r: {**r, "signature": 5},
        lambda r: {**r, "user": "no spaces"},
    ):
        path = _confirm_file(site, change, edit=edit)
        assert _problem(site, path) == "code or signature"
        path.unlink()
    wrong_name = _confirm_file(site, change, name=f"{change}-bob-{'a' * 32}.json")
    assert _problem(site, wrong_name) == "code or signature"


def test_attack_a_confirm_file_or_store_that_does_not_read_is_refused_not_raised(site):
    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    kept = path.read_bytes()
    path.unlink()
    assert _problem(site, path, version={}) == "code or signature"
    for damaged in (b"", b"{not json", b"[" * 5000):
        path.write_bytes(damaged)
        assert _problem(site, path) == "code or signature"
    path.write_bytes(kept.replace(json.loads(kept)["signed_at"].encode(), b"yesterday"))
    assert _problem(site, path) == "code or signature"
    path.write_bytes(kept)
    assert _problem(site, path) is None
    for victim in (
        ch.request_path(site.store, change),
        site.store / "operators" / "alice.json",
        site.store / "node.json",
    ):
        original = victim.read_bytes()
        victim.write_bytes(b"{not json")
        assert _problem(site, path) == "code or signature"
        victim.write_bytes(original)
    assert _problem(site, path) is None


def test_attack_a_confirm_that_names_no_known_signer_or_code_or_node_is_refused(site):
    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    nonce = json.loads(path.read_bytes())["nonce"]
    ghost = site.store / "changes" / "confirms" / f"{change}-ghost-{nonce}.json"
    ghost.write_bytes(
        canonical({"user": "ghost", "signed_at": "2026-01-01T00:00:00Z", "nonce": nonce,
                   "signature": "00"}) + b"\n"
    )  # fmt: skip
    assert _problem(site, ghost) == "code or signature"
    restarted = site.make_engine()  # a restart forgets the code
    assert _problem(site, path, engine=restarted) == "code or signature"
    pem = site.store / "operators" / "alice.pem"
    kept = pem.read_bytes()
    pem.unlink()
    assert _problem(site, path) == "code or signature"
    pem.write_bytes(kept)
    node = site.store / "node.json"
    node_kept = node.read_bytes()
    node.unlink()
    assert _problem(site, path) == "code or signature"
    node.write_bytes(node_kept)
    assert _problem(site, path) is None


def test_attack_a_confirm_from_a_signer_who_does_not_count_now_is_refused_signer(
    site, monkeypatch
):
    from core.kernel.data_plane.operator_auth import OperatorAuthError

    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    roles = site.store / "roles.json"
    kept = roles.read_bytes()
    roles.write_bytes(b"{not json")
    assert _problem(site, path) == "signer"
    roles.unlink()
    assert _problem(site, path) == "signer"
    roles.write_bytes(kept)
    with monkeypatch.context() as patch:

        def expired(cert, user):
            raise OperatorAuthError("expired", "expired", user)

        patch.setattr(ch, "_check_validity", expired)
        assert _problem(site, path) == "signer"
    with monkeypatch.context() as patch:
        patch.setattr(ch, "key_problem", lambda cert: "a key the kernel refuses")
        assert _problem(site, path) == "signer"
    assert _problem(site, path) is None


def test_attack_a_requester_who_lost_the_role_cannot_confirm_it(site):
    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    site.set_roles({"alice": ["author"], "bob": ["admin"], "carol": ["admin"]})
    assert _problem(site, path) == "role"


def test_attack_an_approver_who_lost_console_approver_cannot_confirm(site):
    import copy

    on(site)
    grant = site.draft(
        "alice", "console.roles", *setop("/console/roles/carol", ["console-approver"]),
        extra=["--second", "bob", "--witnessed-by", "J. Witness"],
    )  # fmt: skip
    assert site.sign("alice", grant)[0] == 0
    assert site.sign("bob", grant, verb="approve")[0] == 0
    site.engine.apply(grant)
    change = site.draft(
        "alice", "console.access", *setop("/console/allow", ["198.51.100.0/24"]),
        extra=["--confirm-seconds", "600"],
    )  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    assert site.sign("carol", change, verb="approve")[0] == 0
    assert site.engine.apply(change)["confirm_until"]
    path = _confirm_file(site, change, user="carol")
    assert _problem(site, path) is None
    state = cs.scan(site.store, site.plane._audit_mac_key)
    version, _ = cs.read_version_file(site.store, state.pending["to_version"])
    stripped = copy.deepcopy(version)
    del stripped["settings"]["console"]["roles"]["carol"]
    assert _problem(site, path, version=stripped) == "role"


def test_attack_a_confirm_file_that_vanishes_before_its_time_is_read_is_refused(
    site, monkeypatch
):
    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    real = os.stat

    def gone(target, *a, **kw):
        if str(target) == str(path):
            raise FileNotFoundError(2, "No such file", str(target))
        return real(target, *a, **kw)

    with monkeypatch.context() as patch:
        patch.setattr(ch.os, "stat", gone)
        assert _problem(site, path) == "code or signature"
    assert _problem(site, path) is None


def test_attack_an_idle_setting_that_does_not_read_or_an_unseen_signer_does_not_count(
    site,
):
    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    fingerprint = site.fingerprints["bob"]
    site.engine._environ = {"NGARI_OPERATOR_IDLE_DAYS": "soon"}
    assert site.engine._signer_problem("alice", fingerprint) == "idle operator"
    assert _problem(site, path) == "signer"
    limited = site.make_engine(environ={"NGARI_OPERATOR_IDLE_DAYS": "30"})
    assert limited._signer_problem("alice", site.fingerprints["alice"]) is None
    assert limited._signer_problem("carol", site.fingerprints["carol"]) == (
        "idle operator"
    )
    site.clock.advance(31 * 86400)
    assert limited._signer_problem("alice", site.fingerprints["alice"]) == (
        "idle operator"
    )


def test_attack_with_no_audit_log_nobody_has_been_seen(site):
    log = site.store / "audit" / "sovereign_audit.log"
    if log.exists():
        log.unlink()
    assert site.engine._idle("alice", 30) is True
    assert site.engine._seen[0] is None
    assert site.engine._idle("alice", None) is False


def test_attack_a_confirm_folder_or_version_that_cannot_be_read_confirms_nothing(site):
    change = pending(site, seconds=600)
    path = _confirm_file(site, change)
    directory = path.parent
    kept = path.read_bytes()
    path.unlink()
    directory.rmdir()
    assert site.engine.check_confirms() is None
    directory.mkdir(mode=0o700)
    path.write_bytes(kept)
    version = cs.version_path(site.store, 4)
    original = version.read_bytes()
    version.unlink()
    assert site.engine.check_confirms() is None
    assert path.exists() and not site.entries("change_confirmed")
    version.write_bytes(original)
    assert site.engine.check_confirms() == change


def test_attack_a_confirm_file_nobody_can_read_is_set_aside_and_counted_as_refused(
    site,
):
    change = pending(site, seconds=600)
    directory = site.store / "changes" / "confirms"
    for index, content in enumerate((b"{not json", b"[]", b"")):
        (directory / f"{change}-x-{index}.json").write_bytes(content)
    site.engine.tick()
    assert os.listdir(directory) == []
    assert len(os.listdir(site.store / "changes" / "refused")) == 3
    (entry,) = site.entries("change_confirm_refused")
    assert entry["details"] == {"reason": "code or signature", "user": "-", "count": 3}
    assert not site.entries("change_confirmed")


# -- a start, a mark, a cancel and a withdrawal met with damaged state --------------------------------------------


def test_attack_a_pointer_that_does_not_read_is_set_aside_and_made_again(site):
    site.applied("alice", "console.session", *setop("/console/banner", "one"))
    site.applied("alice", "console.session", *setop("/console/marking", "CUI"))
    cs.current_path(site.store).write_bytes(b"junk")
    site.engine.recover()
    assert cs.read_pointer(site.store) == 2
    (entry,) = site.entries("console_current_set_aside")
    assert entry["details"] == {"named": None, "in_force": 2}
    assert [
        n for n in os.listdir(cs.current_path(site.store).parent) if "set-aside" in n
    ]


@pytest.mark.parametrize("damage", ["gone", "applied_at", "confirm_seconds"])
def test_attack_a_pending_change_whose_version_does_not_read_at_start_is_reverted(
    site, damage
):
    change = pending(site, seconds=600)
    path = cs.version_path(site.store, 4)
    if damage == "gone":
        path.unlink()
    else:
        record = json.loads(path.read_bytes())
        record[damage] = "soon"
        path.write_bytes(canonical(record) + b"\n")
    site.make_engine().recover()
    (entry,) = site.entries("change_reverted")
    assert entry["resource"] == change and entry["details"]["reason"] == "start"
    assert cs.read_pointer(site.store) == 3


def test_attack_a_mark_that_is_hidden_or_a_link_is_not_acted_on(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    marks = ch.folder(site.store, ch.MARKS)
    marks.mkdir(exist_ok=True)
    body = canonical({"kind": "apply", "change": change}) + b"\n"
    (marks / ".apply-partial.json").write_bytes(body)
    real = marks.parent / "real-mark"
    real.write_bytes(body)
    (marks / "apply-link.json").symlink_to(real)
    site.engine.process_marks()
    assert site.in_force().number == 0
    assert sorted(os.listdir(marks)) == [".apply-partial.json"]
    (marks / "apply-1.json").write_bytes(body)
    site.engine.process_marks()
    assert site.in_force().number == 1


def test_attack_a_request_used_before_is_not_cancelled_again(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    site.engine.cancel(change, "alice")
    with pytest.raises(ch.Refusal) as caught:
        site.engine.cancel(change, "alice")
    assert str(caught.value) == "the request was used"
    assert caught.value.reason == "consumed"
    assert len(site.entries("change_cancelled")) == 1


def test_attack_one_bad_pending_file_does_not_stop_the_other_expiries(site):
    old = filed_old(site)
    pending_dir = site.store / "changes" / "pending"
    (pending_dir / "notes.txt").write_bytes(b"x")
    (pending_dir / "short.json").write_bytes(b"{}")
    (pending_dir / "0123456789abcdef.json").write_bytes(b"{not json")
    site.clock.advance(25 * 3600)
    site.engine.tick()
    (entry,) = site.entries("change_expired")
    assert entry["resource"] == old


def test_attack_a_withdrawal_is_not_found_when_the_stores_files_do_not_read(site):
    on(site)
    change = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", change)[0] == 0
    assert site.changes("carol", "withdraw", change, "PIN")[0] == 0
    request = ch.read_request(site.store, change)
    records = ch.read_signatures(site.store, change)
    assert site.engine.withdrawal(request, records) == (["carol"], False)
    for victim in (
        site.store / "operators" / "alice.json",
        site.store / "roles.json",
        site.store / "node.json",
    ):
        original = victim.read_bytes()
        victim.write_bytes(b"{not json")
        assert site.engine.withdrawal(request, records) is None
        victim.write_bytes(original)
    node = site.store / "node.json"
    original = node.read_bytes()
    node.unlink()
    assert site.engine.withdrawal(request, records) is None
    node.write_bytes(original)
    assert site.engine.withdrawal(request, records) == (["carol"], False)


def test_attack_a_withdraw_by_a_signer_with_no_certificate_or_a_weak_key_is_not_one(
    site, monkeypatch
):
    on(site)
    change = site.draft("alice", "console.access", *setop("/console/enabled", False))
    assert site.sign("alice", change)[0] == 0
    assert site.changes("alice", "withdraw", change, "PIN")[0] == 0
    request = ch.read_request(site.store, change)
    records = ch.read_signatures(site.store, change)
    assert site.engine.withdrawal(request, records) == (["alice"], True)
    with monkeypatch.context() as patch:
        patch.setattr(ch, "key_problem", lambda cert: "a key the kernel refuses")
        assert site.engine.withdrawal(request, records) is None
    pem = site.store / "operators" / "alice.pem"
    kept = pem.read_bytes()
    pem.unlink()
    assert site.engine.withdrawal(request, records) is None
    pem.write_bytes(kept)
    assert site.engine.withdrawal(request, records) == (["alice"], True)


# -- who may read the confirm code ----------------------------------------------------------------


def _may_read(site, change, user, fingerprint=None):
    fingerprint = fingerprint or site.fingerprints.get(user, "f" * 64)
    return site.engine.may_read_confirm_code(change, user, fingerprint)


def _checks(site, change, user):
    """Whether the confirm check accepts a confirm file of this user's card."""
    path = _confirm_file(site, change, user=user)
    try:
        return _problem(site, path) is None
    finally:
        path.unlink()


def _approved_pending(site):
    """A pending change that carol approved as a console-approver."""
    on(site)
    grant = site.draft(
        "alice", "console.roles", *setop("/console/roles/carol", ["console-approver"]),
        extra=["--second", "bob", "--witnessed-by", "J. Witness"],
    )  # fmt: skip
    assert site.sign("alice", grant)[0] == 0
    assert site.sign("bob", grant, verb="approve")[0] == 0
    site.engine.apply(grant)
    change = site.draft(
        "alice", "console.access", *setop("/console/allow", ["198.51.100.0/24"]),
        extra=["--confirm-seconds", "600"],
    )  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    assert site.sign("carol", change, verb="approve")[0] == 0
    assert site.engine.apply(change)["confirm_until"]
    return change


def test_the_drafter_may_read_the_code_and_a_non_signer_may_not(site):
    change = pending(site, seconds=600)
    assert _may_read(site, change, "alice") is True
    assert _may_read(site, change, "bob") is False
    assert _may_read(site, change, "nobody") is False
    for user in ("alice", "bob"):
        assert _may_read(site, change, user) == _checks(site, change, user)


def test_the_drafter_on_a_reissued_card_may_read_the_code_if_the_card_holds_the_role(
    site,
):
    change = pending(site, seconds=600)
    site.add_operator("alice2", "05", person="alice", cn="alice reissued")
    site.set_roles(
        {"alice": ["admin"], "alice2": ["admin"], "bob": ["admin"], "carol": ["admin"]}
    )
    assert _may_read(site, change, "alice2") is True
    assert _checks(site, change, "alice2") is True
    site.set_roles({"alice": ["admin"], "alice2": ["author"], "bob": ["admin"]})
    assert _may_read(site, change, "alice2") is False
    assert _checks(site, change, "alice2") is False


def test_a_drafter_who_holds_only_console_approver_may_not_read_the_code(site):
    change = pending(site, seconds=600)
    site.set_roles({"alice": ["author"], "bob": ["admin"], "carol": ["admin"]})
    assert _may_read(site, change, "alice") is False
    assert _checks(site, change, "alice") is False
    site.set_roles({"alice": ["admin"], "bob": ["admin"], "carol": ["admin"]})
    assert _may_read(site, change, "alice") is True


def test_a_signing_approver_with_console_approver_may_read_the_code(site):
    change = _approved_pending(site)
    assert _may_read(site, change, "carol") is True
    assert _checks(site, change, "carol") is True
    assert _may_read(site, change, "bob") is False
    assert _checks(site, change, "bob") is False


def test_no_one_may_read_the_code_of_a_change_that_is_not_pending(site):
    change = pending(site, seconds=600)
    assert _may_read(site, "0" * 16, "alice") is False
    assert _may_read(site, change, "alice") is True
    site.clock.advance(601)
    site.engine.tick()
    assert _may_read(site, change, "alice") is False


def test_the_code_of_another_change_or_with_no_roles_file_is_not_readable(site):
    change = pending(site, seconds=600)
    other = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert _may_read(site, other, "alice") is False
    kept = (site.store / "roles.json").read_bytes()
    (site.store / "roles.json").unlink()
    assert _may_read(site, change, "alice") is False
    (site.store / "roles.json").write_bytes(kept)
    assert _may_read(site, change, "alice") is True


def test_the_code_is_read_only_on_the_card_the_engine_verifies_against(site):
    change = pending(site, seconds=600)
    assert _may_read(site, change, "alice") is True
    assert _may_read(site, change, "alice", site.fingerprints["bob"]) is False
    assert _may_read(site, change, "alice", "f" * 64) is False


def test_the_code_is_not_read_by_a_signer_the_engine_would_not_count(site):
    change = pending(site, seconds=600)
    limited = site.make_engine(environ={"NGARI_OPERATOR_IDLE_DAYS": "30"})
    assert limited.may_read_confirm_code(change, "alice", site.fingerprints["alice"])
    site.clock.advance(31 * 86400)
    assert not limited.may_read_confirm_code(
        change, "alice", site.fingerprints["alice"]
    )
    assert _checks(site, change, "alice") is True


def test_the_code_is_not_read_on_a_certificate_outside_its_dates_or_with_a_weak_key(
    site, monkeypatch
):
    from core.kernel.data_plane.operator_auth import OperatorAuthError

    change = pending(site, seconds=600)

    def expired(cert, user):
        raise OperatorAuthError("expired", "expired", user)

    with monkeypatch.context() as patch:
        patch.setattr(ch, "_check_validity", expired)
        assert _may_read(site, change, "alice") is False
    with monkeypatch.context() as patch:
        patch.setattr(ch, "key_problem", lambda cert: "a key the kernel refuses")
        assert _may_read(site, change, "alice") is False
    with monkeypatch.context() as patch:
        patch.setattr(
            site.engine, "_pinning_check", lambda store, user, fingerprint: "unchecked"
        )
        assert _may_read(site, change, "alice") is False
    assert _may_read(site, change, "alice") is True
