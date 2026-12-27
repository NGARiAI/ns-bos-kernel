"""Console sessions: the certificate the console presents, the source it
names, the table and its time rules, the verdict cache and the folded
entries (docs/CONSOLE_API.md)."""

import base64
import time
from datetime import timedelta

import pytest
from console_site import ConsoleSite
from trust_pki import CA, new_key

from core.kernel.data_plane import console_sessions as cses


class Clock:
    def __init__(self):
        self.now = 100.0
        self.base = time.time()

    def mono(self):
        return self.now

    def wall(self):
        return self.base + self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def site(tmp_path, monkeypatch):
    made = ConsoleSite(tmp_path, monkeypatch)
    yield made
    made.kernel.stop()


def der_of(cert) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return cert.public_bytes(serialization.Encoding.DER)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# -- the certificate --------------------------------------------------------------------------


def test_a_certificate_is_read_with_the_sha256_of_its_bytes():
    import hashlib

    cert = CA("Root", "p384").issue(new_key("p256").public_key(), cn="x")
    der = der_of(cert)
    found, fingerprint = cses.parse_certificate(b64(der))
    assert found == cert and fingerprint == hashlib.sha256(der).hexdigest()


@pytest.mark.parametrize(
    "make",
    [
        lambda der: b64(der + b"\x00"),
        lambda der: b64(der[:-1]),
        lambda der: b64(der[:10]),
        lambda der: b64(b"\x30\x03\x02\x01\x01"),
        lambda der: "!" + b64(der),
        lambda der: b64(der)[:-4],
        lambda der: b64(der) + "\n",
        lambda der: " " + b64(der),
        lambda der: "",
        lambda der: b64(b"x" * (cses.MAX_CERT_BYTES + 1)),
        lambda der: "A" * (2 * cses.MAX_CERT_BYTES + 1),
        lambda der: der,
        lambda der: None,
        lambda der: 5,
        lambda der: [b64(der)],
    ],
)
def test_anything_that_is_not_exactly_one_certificate_is_not_enrolled(make):
    der = der_of(CA("Root", "p384").issue(new_key("p256").public_key(), cn="x"))
    with pytest.raises(cses.Refused) as caught:
        cses.parse_certificate(make(der))
    assert caught.value.reason == "not enrolled"


def test_the_sid_has_to_be_64_lower_case_hex_digits():
    assert cses.sid_ok("0123456789abcdef" * 4)
    for bad in ("", "0" * 63, "0" * 65, "G" * 64, "A" * 64, 5, None, b"0" * 64):
        assert not cses.sid_ok(bad)


# -- the source -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source, allow, bad",
    [
        ("127.0.0.1", [], False),
        ("127.5.5.5", [], False),
        ("::1", [], False),
        ("8.8.8.8", [], True),
        ("192.0.2.1", [], True),
        ("not an address", [], True),
        ("", [], True),
        ("127.0.0.1/8", [], True),
        ("1" * 65, [], True),
        (5, [], True),
        (None, [], True),
        ("192.0.2.9", ["192.0.2.0/24"], False),
        ("192.0.3.9", ["192.0.2.0/24"], True),
        ("127.0.0.1", ["192.0.2.0/24"], True),
        ("192.0.2.9", ["198.51.100.0/24", "192.0.2.0/24"], False),
        ("192.0.2.9", ["not a network"], True),
        ("2001:db8::5", ["2001:db8::/32"], False),
    ],
)
def test_the_source_is_loopback_without_an_allowlist_and_inside_it_with_one(
    source, allow, bad
):
    assert cses.source_problem(source, {"allow": allow}) is bad


# -- the table --------------------------------------------------------------------------------


def make_table(site, clock):
    table = cses.SessionTable(
        site.store,
        site.kernel._trust,
        lambda: site.kernel.data_plane._audit_mac_key,
        environ={},
        mono=clock.mono,
        wall=clock.wall,
    )
    return table


def session(table, clock, user="alice", n=0):
    identity = cses.Identity(user, user, user, "f" * 64, ("console-viewer",), False)
    held = cses.Session(
        f"{n:064x}", identity, "127.0.0.1", "card", "TLSv1.3", "c", 1,
        clock.mono(), clock.wall(), clock.mono(), clock.wall(),
    )  # fmt: skip
    table.add(held)
    return held


RULES = {
    "idle_seconds": 300,
    "lifetime_seconds": 1000,
    "max_per_operator": 2,
    "max_total": 3,
}


def test_a_session_ends_at_its_idle_time_exactly(site, clock):
    table = make_table(site, clock)
    held = session(table, clock)
    assert table.expired(held, RULES) is None
    clock.now += 299.9
    assert table.expired(held, RULES) is None
    clock.now += 0.1
    assert table.expired(held, RULES) == "idle"


def test_a_session_ends_at_its_lifetime_exactly(site, clock):
    table = make_table(site, clock)
    held = session(table, clock)
    clock.now += 999.9
    held.last_activity = clock.now
    assert table.expired(held, RULES) is None
    clock.now += 0.1
    held.last_activity = clock.now
    assert table.expired(held, RULES) == "lifetime"


def test_the_lifetime_is_counted_from_the_open_not_from_the_last_call(site, clock):
    table = make_table(site, clock)
    held = session(table, clock)
    for _ in range(9):
        clock.now += 100
        held.last_activity = clock.now
        assert table.expired(held, RULES) is None
    clock.now += 100
    held.last_activity = clock.now
    assert table.expired(held, RULES) == "lifetime"


def test_the_caps_count_each_operator_and_all(site, clock):
    table = make_table(site, clock)
    assert table.room("alice", RULES)
    session(table, clock, "alice", 1)
    assert table.room("alice", RULES)
    session(table, clock, "alice", 2)
    assert not table.room("alice", RULES)
    assert table.room("bob", RULES)
    session(table, clock, "bob", 3)
    assert not table.room("carol", RULES)
    assert table.counts() == (3, {"alice": 2, "bob": 1})


def test_an_ended_session_is_remembered_and_the_memory_is_bounded(site, clock):
    table = make_table(site, clock)
    first = session(table, clock, n=1)
    assert table.end(first.sid, "idle") is first
    assert table.end(first.sid, "idle") is None
    assert table.was_ended(first.sid) and table.get(first.sid) is None
    assert not table.was_ended("e" * 64)
    for n in range(2, cses.ENDED_MEMORY + 5):
        held = session(table, clock, n=n)
        table.end(held.sid, "idle")
    assert not table.was_ended(first.sid)
    assert table.was_ended(f"{cses.ENDED_MEMORY + 4:064x}")
    assert len(table._ended) == cses.ENDED_MEMORY


def test_sessions_of_one_pid_are_found(site, clock):
    table = make_table(site, clock)
    held = session(table, clock)
    assert table.of_pid(1) == [held] and table.of_pid(2) == []


def test_the_sid_is_32_random_bytes_as_hex(site, clock):
    table = make_table(site, clock)
    first, second = table.new_sid(), table.new_sid()
    assert cses.sid_ok(first) and first != second and len(first) == 2 * cses.SID_BYTES


# -- the verdict ------------------------------------------------------------------------------


def test_the_settings_and_the_verdict_are_kept_until_a_file_changes(site, clock):
    table = make_table(site, clock)
    calls = []
    real = cses.settings_in_force
    cses.settings_in_force = lambda *a: calls.append(1) or real(*a)
    try:
        first = table.settings()
        assert table.settings() == first and len(calls) == 1
        site.change(marking="X")
        assert table.settings()[0] == first[0] + 1 and len(calls) == 2
    finally:
        cses.settings_in_force = real


def test_a_verdict_is_taken_again_after_two_seconds(site, clock):
    table = make_table(site, clock)
    _number, settings = table.settings()
    identity = cses.identity_check(
        site.store, site.kernel._trust, site.fingerprints["alice"], settings,
        now=table.now(), environ={}, opening=True,
    )  # fmt: skip
    held = session(table, clock)
    held.identity = identity
    held.verdict = (clock.mono(), table.signature(), identity)
    clock.now += 1.5
    assert table.verdict(held, settings) is identity
    clock.now += 0.5
    assert table.verdict(held, settings) is not identity


def test_a_refused_verdict_is_kept_for_the_same_two_seconds(site, clock):
    table = make_table(site, clock)
    _number, settings = table.settings()
    held = session(table, clock)
    held.identity = cses.Identity(
        "bob", "Bob", "bob", "0" * 64, ("console-viewer",), False
    )
    held.verdict = None
    with pytest.raises(cses.Refused) as caught:
        table.verdict(held, settings)
    assert caught.value.reason == "not enrolled"
    assert held.verdict[2] == "not enrolled"
    with pytest.raises(cses.Refused):
        table.verdict(held, settings)


# -- the identity ------------------------------------------------------------------------------


def check(site, name, settings=None, later=0, **kw):
    table = make_table(site, Clock())
    _n, found = table.settings()
    return cses.identity_check(
        site.store, site.kernel._trust, site.fingerprints[name], settings or found,
        now=table.now() + timedelta(seconds=later), environ=kw.pop("environ", {}), **kw,
    )  # fmt: skip


def test_an_identity_holds_who_the_certificate_names_and_what_the_version_grants(site):
    found = check(site, "alice")
    assert found.user == "alice" and found.name == "Alice" and found.person == "alice"
    assert found.roles == ("console-operator",) and found.admin is True
    assert found.fingerprint == site.fingerprints["alice"]
    assert found.not_after.endswith("Z") and found.subject
    assert check(site, "bob").admin is False


def test_the_person_is_the_one_the_identity_file_gives(site):
    from core.kernel.data_plane import operator_auth

    fp = site.fingerprints["bob"]
    (site.store / "operators" / "bob.json").write_bytes(
        operator_auth.identity_bytes("bob", "Bob", fp, "robert")
    )
    assert check(site, "bob").person == "robert"


def test_the_user_a_session_was_opened_for_is_held_to(site):
    with pytest.raises(cses.Refused) as caught:
        check(site, "bob", user="alice")
    assert caught.value.reason == "not named"
    assert check(site, "bob", user="bob").user == "bob"


def test_an_idle_limit_in_the_environment_refuses_an_operator_not_seen_for_longer(site):
    limit = {"NGARI_OPERATOR_IDLE_DAYS": "1"}
    assert check(site, "bob", environ=limit).user == "bob"
    with pytest.raises(cses.Refused) as caught:
        check(site, "bob", environ=limit, later=3 * 86400)
    assert caught.value.reason == "idle operator"
    assert check(site, "bob", environ=limit, later=86400 - 600).user == "bob"


def test_an_idle_limit_that_is_not_a_number_of_days_refuses(site):
    with pytest.raises(cses.Refused) as caught:
        check(site, "bob", environ={"NGARI_OPERATOR_IDLE_DAYS": "x"})
    assert caught.value.reason == "idle operator"


def test_a_weak_key_is_refused(site, monkeypatch):
    monkeypatch.setattr(cses, "key_problem", lambda cert: "an RSA key of 512 bits")
    with pytest.raises(cses.Refused) as caught:
        check(site, "alice")
    assert caught.value.reason == "weak key"


def test_a_trust_check_that_raises_or_says_something_unknown_is_chain(
    site, monkeypatch
):
    class Broken:
        def configured(self):
            raise RuntimeError("no")

    site.kernel._trust = Broken()
    with pytest.raises(cses.Refused) as caught:
        check(site, "alice")
    assert caught.value.reason == "chain"

    class Odd:
        def configured(self):
            return True

        def problem(self, cert):
            return "something unlisted"

    site.kernel._trust = Odd()
    with pytest.raises(cses.Refused) as caught:
        check(site, "alice")
    assert caught.value.reason == "chain"


def test_no_trusted_ca_is_chain(site):
    class Empty:
        def configured(self):
            return False

        def problem(self, cert):
            return None

    site.kernel._trust = Empty()
    with pytest.raises(cses.Refused) as caught:
        check(site, "alice")
    assert caught.value.reason == "chain"


def test_an_unreadable_roles_file_refuses_the_identity(site):
    (site.store / "roles.json").write_text("not json")
    with pytest.raises(cses.Refused) as caught:
        check(site, "alice")
    assert caught.value.reason == "enrolment unchecked"


def test_the_clock_is_checked_at_an_open_only(site):
    table = make_table(site, Clock())
    _n, settings = table.settings()
    kw = {"environ": {}}

    behind = table.now() - timedelta(seconds=1000)
    with pytest.raises(cses.Refused) as caught:
        cses.identity_check(
            site.store, site.kernel._trust, site.fingerprints["alice"], settings,
            now=behind, opening=True, **kw,
        )  # fmt: skip
    assert caught.value.reason == "clock"
    ok = cses.identity_check(
        site.store, site.kernel._trust, site.fingerprints["alice"], settings,
        now=behind, opening=False, **kw,
    )  # fmt: skip
    assert ok.user == "alice"


# -- the folds --------------------------------------------------------------------------------


def test_a_read_fold_closes_a_window_after_its_first_read(clock):
    folds = cses.Folds(clock.mono, clock.wall)
    folds.read("s1", "alice", "s1tag", "overview")
    clock.now += 30
    folds.read("s1", "alice", "s1tag", "overview")
    folds.read("s1", "alice", "s1tag", "agents")
    assert folds.take() == ({}, {})
    clock.now += 29.9
    assert folds.take() == ({}, {})
    clock.now += 0.1
    reads, refusals = folds.take()
    assert refusals == {}
    fold = reads["s1"]
    assert fold.counts == {"overview": 2, "agents": 1} and fold.user == "alice"
    assert fold.last - fold.first == 30
    assert folds.take(force=True) == ({}, {})
    assert not folds.pending()


def test_take_by_sid_and_force_give_what_is_not_yet_due(clock):
    folds = cses.Folds(clock.mono, clock.wall)
    folds.read("s1", "alice", "t1", "overview")
    folds.read("s2", "bob", "t2", "overview")
    folds.refusal("role", "127.0.0.1", "f" * 64, "bob")
    reads, refusals = folds.take(sid="s2")
    assert list(reads) == ["s2"] and refusals == {}
    reads, refusals = folds.take(force=True)
    assert list(reads) == ["s1"] and len(refusals) == 1


def test_refusals_fold_by_reason_source_fingerprint_and_user_and_close_after_a_window(
    clock,
):
    folds = cses.Folds(clock.mono, clock.wall)
    folds.refusal("role", "192.0.2.1", "f" * 64, "bob")
    folds.refusal("role", "192.0.2.1", "f" * 64, "bob")
    folds.refusal("role", "192.0.2.2", "f" * 64, "bob")
    folds.refusal("busy", "192.0.2.1", "f" * 64, "bob")
    assert folds.take() == ({}, {})
    clock.now += 60
    _reads, refusals = folds.take()
    counts = {k: v.count for k, v in refusals.items()}
    assert counts == {
        ("role", "192.0.2.1", "f" * 64, "bob", "card"): 2,
        ("role", "192.0.2.2", "f" * 64, "bob", "card"): 1,
        ("busy", "192.0.2.1", "f" * 64, "bob", "card"): 1,
    }
    assert folds.take(force=True) == ({}, {})


def test_more_refusals_than_the_limit_are_counted_under_their_reason_alone(clock):
    folds = cses.Folds(clock.mono, clock.wall, limit=2)
    for n in range(5):
        folds.refusal("role", f"192.0.2.{n}", "f", "bob")
    folds.refusal("role", "192.0.2.0", "f", "bob")
    _reads, refusals = folds.take(force=True)
    counts = {k: v.count for k, v in refusals.items()}
    assert counts[("role", "192.0.2.0", "f", "bob", "card")] == 2
    assert counts[("role", "-", "-", "-", "card")] == 3
    assert len(refusals) == 3


def test_what_could_not_be_written_is_put_back_and_added_to_what_came_since(clock):
    folds = cses.Folds(clock.mono, clock.wall)
    folds.read("s1", "alice", "t1", "overview")
    folds.refusal("role", "192.0.2.1", "f", "bob")
    clock.now += 61
    reads, refusals = folds.take()
    folds.read("s1", "alice", "t1", "agents")
    folds.refusal("role", "192.0.2.1", "f", "bob")
    folds.restore(reads, refusals)
    reads, refusals = folds.take(force=True)
    assert reads["s1"].counts == {"overview": 1, "agents": 1}
    assert next(iter(refusals.values())).count == 2
    folds.restore({}, {})
    assert not folds.pending()


def test_a_restored_window_is_due_at_once_and_refusals_wait_a_window(clock):
    folds = cses.Folds(clock.mono, clock.wall)
    folds.read("s1", "alice", "t1", "overview")
    folds.refusal("role", "192.0.2.1", "f", "bob")
    clock.now += 61
    reads, refusals = folds.take()
    folds.restore(reads, refusals)
    again, none = folds.take()
    assert list(again) == ["s1"] and none == {}
    clock.now += 61
    assert len(folds.take()[1]) == 1
