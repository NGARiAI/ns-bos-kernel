"""Idle operators (docs/PIV_CAC.md): with NGARI_OPERATOR_IDLE_DAYS set, an
operator the audit log has not seen for that long is refused everywhere a
card is accepted, until an administrator reactivates them."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel.data_plane import agents_cli, keys_cli, records_cli
from core.kernel.data_plane.keys_cli import MigrationError, list_operators, reactivate
from core.kernel.data_plane.operator_auth import (
    IDLE_ENV,
    CardAuthenticator,
    OperatorAuthError,
    identity_bytes,
    idle_days,
    idle_problem,
    last_seen,
)
from core.kernel.data_plane.roles import roles_bytes

NOW = datetime(2026, 11, 20, 12, tzinfo=timezone.utc)


def _log(store):
    return store / "audit" / "sovereign_audit.log"


def _entries(store):
    return [json.loads(line) for line in _log(store).read_text().splitlines()]


def _write(store, *entries):
    """An audit log holding these (action, actor, resource, details, time)."""
    _log(store).parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({"action": a, "actor": who, "resource": res, "details": d,
                    "timestamp": when.isoformat(), "hash": "0" * 64})
        for a, who, res, d, when in entries
    ]  # fmt: skip
    _log(store).write_text("".join(line + "\n" for line in lines))


def _age(store, days):
    """Move every entry in the log that many days into the past, and seal
    each again (its hash link, and its MAC under the store's audit key)."""
    from core.kernel.data_plane import SovereignDataPlane, _entry_mac, state

    key = state.audit_key((store / "keys" / "master.key").read_bytes())
    out, prev = [], None
    for entry in _entries(store):
        when = datetime.fromisoformat(entry["timestamp"]) - timedelta(days=days)
        entry["timestamp"] = when.isoformat()
        if prev is not None and "prev_hash" in entry:
            entry["prev_hash"] = prev
        if "mac" in entry:
            entry["mac"] = _entry_mac(key, entry)
        entry["hash"] = prev = SovereignDataPlane._entry_hash(entry)
        out.append(json.dumps(entry))
    _log(store).write_text("".join(line + "\n" for line in out))


@pytest.fixture
def site(soft_card, tmp_path):
    """A store whose first operator, jdoe, was pinned with the soft card."""
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "encrypted").mkdir()
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    soft_card.issue()
    cert_file = tmp_path / "jdoe.pem"
    cert_file.write_bytes(soft_card.pem())
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_OPERATOR_AUTH": "card",
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    pin_file = tmp_path / "pin"
    pin_file.write_text("123456")
    pin_file.chmod(0o600)
    args = ["pin-operator", "--without-card", "--cert", str(cert_file), "--user", "jdoe",
            "--name", "Jane Doe"]  # fmt: skip
    assert keys_cli.cli(args, env) == 0
    return store, env, str(pin_file)


def _gated(env, pin_file, *argv):
    return keys_cli.cli([*argv, "--pin-file", pin_file], env)


def _auth(store):
    return [e for e in _entries(store) if e["action"] == "operator_auth"]


# -- the setting -----------------------------------------------------------------------


@pytest.mark.parametrize(("value", "days"), [(None, None), ("", None), (" ", None),
                                              ("1", 1), ("30", 30), (" 90 ", 90)])  # fmt: skip
def test_the_limit_is_a_whole_number_of_days_or_unset(value, days):
    assert idle_days({} if value is None else {IDLE_ENV: value}) == days


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "thirty", "30d", "٣٠", "1e3"])
def test_a_limit_that_cannot_be_read_is_refused_not_ignored(value):
    with pytest.raises(OperatorAuthError, match="whole number of days") as caught:
        idle_days({IDLE_ENV: value})
    assert caught.value.reason == "idle setting"


# -- what the audit log shows ------------------------------------------------------------


def test_last_seen_is_the_latest_time_an_operator_was_in_use(tmp_path):
    day = lambda n: NOW - timedelta(days=n)
    _write(
        tmp_path,
        ("operator_pinned", "local", "jdoe", {"name": "Jane Doe"}, day(90)),
        ("operator_auth", "jdoe", "keys migrate", {"ok": True}, day(60)),
        (
            "operator_auth",
            "jdoe",
            "keys restore",
            {"ok": False, "reason": "pin"},
            day(1),
        ),
        ("esignature", "asmith", "report.pdf", {}, day(40)),
        ("agent_sponsored", "asmith", "CEO", {}, day(50)),
        ("operator_reactivated", "jdoe", "bob", {}, day(5)),
        ("operator_pinned", "jdoe", "bob", {}, day(70)),
        ("operator_auth", "ab" * 32, "keys migrate", {"ok": True}, day(3)),
        ("store_encrypted", "carol", "x", {}, day(0)),
        ("roles_changed", "jdoe", "carol", {}, day(0)),
    )
    assert last_seen(tmp_path) == {
        "jdoe": day(60),
        "asmith": day(40),
        "bob": day(5),
        "ab" * 32: day(3),
    }


def test_lines_that_are_not_such_entries_are_passed_over(tmp_path):
    _write(tmp_path, ("operator_auth", "jdoe", "keys migrate", {"ok": True}, NOW))
    with _log(tmp_path).open("a") as f:
        f.write("not json\n[]\n{}\n")
        f.write(
            json.dumps({"action": "operator_auth", "actor": "x", "details": None})
            + "\n"
        )
        f.write(json.dumps({"action": "esignature", "actor": ["x"], "details": {},
                            "timestamp": NOW.isoformat()}) + "\n")  # fmt: skip
        f.write(json.dumps({"action": "esignature", "actor": "naive", "details": {},
                            "timestamp": "2026-11-20T12:00:00"}) + "\n")  # fmt: skip
        f.write(json.dumps({"action": "esignature", "actor": "y", "details": {},
                            "timestamp": "yesterday"}) + "\n")  # fmt: skip
    assert last_seen(tmp_path) == {"jdoe": NOW}
    assert last_seen(tmp_path / "nowhere") == {}


@pytest.mark.parametrize(
    ("days_ago", "limit", "idle"),
    [(0, 30, False), (30, 30, False), (31, 30, True), (400, None, False), (2, 1, True)],
)
def test_an_operator_is_idle_past_the_limit_and_not_at_it(
    tmp_path, days_ago, limit, idle
):
    seen = NOW - timedelta(days=days_ago)
    _write(tmp_path, ("operator_auth", "jdoe", "keys migrate", {"ok": True}, seen))
    problem = idle_problem(tmp_path, "jdoe", limit, now=NOW)
    assert (problem is not None) is idle
    if idle:
        assert f"jdoe was last seen on {seen:%Y-%m-%d}" in problem
        assert f"not seen for {limit} days is disabled" in problem
        assert "keys reactivate --user jdoe" in problem


def test_an_operator_with_no_record_is_idle_once_there_is_a_limit(tmp_path):
    assert idle_problem(tmp_path, "ghost", None) is None
    assert "ghost has no record of use" in idle_problem(tmp_path, "ghost", 30)


# -- at the gate -------------------------------------------------------------------------


def test_without_a_limit_an_operator_not_seen_for_a_year_passes(site):
    store, env, pin_file = site
    _age(store, 365)
    assert _gated(env, pin_file, "set-roles", "--user", "jdoe", "--roles", "admin") == 0


def test_an_idle_operator_is_refused_and_recorded_before_the_pin_is_used(
    site, soft_card, tmp_path, capsys
):
    store, env, _pin_file = site
    _age(store, 45)
    wrong = tmp_path / "wrong"
    wrong.write_text("999999")
    wrong.chmod(0o600)
    env = {**env, IDLE_ENV: "30"}
    assert (
        _gated(env, str(wrong), "set-roles", "--user", "jdoe", "--roles", "admin") == 1
    )
    err = capsys.readouterr().err
    assert "jdoe was last seen on" in err and "is disabled" in err
    (auth,) = _auth(store)
    # Under the certificate: the card made no signature, so nobody is proven.
    assert auth["actor"] == soft_card.cert.fingerprint(hashes.SHA256()).hex()
    assert auth["details"] == {"ok": False, "reason": "idle"}
    assert not (store / "roles.json").exists()


def test_each_use_starts_the_idle_time_again(site):
    store, env, pin_file = site
    env = {**env, IDLE_ENV: "30"}
    for _ in range(3):  # 60 days in all, never more than 20 without a use
        _age(store, 20)
        assert (
            _gated(env, pin_file, "set-roles", "--user", "jdoe", "--roles", "admin")
            == 0
        )
    _age(store, 31)
    assert _gated(env, pin_file, "set-roles", "--user", "jdoe", "--roles", "admin") == 1


def test_a_refused_attempt_does_not_count_as_a_use(site):
    store, env, pin_file = site
    env = {**env, IDLE_ENV: "30"}
    _age(store, 45)
    for _ in range(2):
        assert (
            _gated(env, pin_file, "set-roles", "--user", "jdoe", "--roles", "admin")
            == 1
        )
    assert [e["details"]["reason"] for e in _auth(store)] == ["idle", "idle"]


def test_a_limit_that_cannot_be_read_refuses_every_gated_command(site, capsys):
    store, env, pin_file = site
    env = {**env, IDLE_ENV: "soon"}
    assert _gated(env, pin_file, "set-roles", "--user", "jdoe", "--roles", "admin") == 1
    assert "whole number of days" in capsys.readouterr().err
    assert _auth(store)[-1]["details"] == {"ok": False, "reason": "idle setting"}


def test_an_operator_with_no_name_is_followed_by_their_certificate(site, soft_card):
    store, env, pin_file = site
    (store / "operators" / "jdoe.json").unlink()  # pinned, with no name
    env = {**env, IDLE_ENV: "30"}
    assert _gated(env, pin_file, "migrate") == 1  # no record under the fingerprint
    assert _auth(store)[-1]["details"]["reason"] == "idle"


# -- reactivating ------------------------------------------------------------------------


def test_an_administrator_reactivates_an_idle_operator(site, capsys):
    store, env, pin_file = site
    env = {**env, IDLE_ENV: "30"}
    _age(store, 45)
    assert reactivate(store, "jdoe", "asmith") == [
        "operator jdoe reactivated; their idle time starts again now."
    ]
    entry = _entries(store)[-1]
    assert (entry["action"], entry["actor"], entry["resource"], entry["details"]) == (
        "operator_reactivated", "asmith", "jdoe", {},
    )  # fmt: skip
    assert _gated(env, pin_file, "set-roles", "--user", "jdoe", "--roles", "admin") == 0


def test_reactivate_is_a_gated_command_that_needs_admin(site, capsys):
    store, env, pin_file = site
    fp = next(iter(json.loads(p.read_text())["fingerprint"]
                   for p in (store / "operators").glob("jdoe.json")))  # fmt: skip
    (store / "operators" / "bob.json").write_bytes(
        identity_bytes("bob", "Bob Roe", "cd" * 32)
    )
    assert fp
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["reviewer"]}))
    assert _gated(env, pin_file, "reactivate", "--user", "bob") == 1
    assert "admin role that keys reactivate needs" in capsys.readouterr().err
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    assert _gated(env, pin_file, "reactivate", "--user", "bob") == 0
    entry = _entries(store)[-1]
    assert (entry["action"], entry["actor"], entry["resource"]) == (
        "operator_reactivated", "jdoe", "bob",
    )  # fmt: skip


def test_an_idle_administrator_cannot_reactivate_themselves(site):
    store, env, pin_file = site
    env = {**env, IDLE_ENV: "30"}
    _age(store, 45)
    assert _gated(env, pin_file, "reactivate", "--user", "jdoe") == 1
    assert _auth(store)[-1]["details"]["reason"] == "idle"
    assert all(e["action"] != "operator_reactivated" for e in _entries(store))


@pytest.mark.parametrize("user", ["nobody", "../jdoe", ""])
def test_only_a_named_operator_can_be_reactivated(site, user):
    store, _env, _pin_file = site
    with pytest.raises(MigrationError):
        reactivate(store, user, "asmith")
    assert all(e["action"] != "operator_reactivated" for e in _entries(store))


# -- signatures, sponsorship and the card preview ----------------------------------------


def test_an_idle_operator_cannot_sign_a_record(site, tmp_path, capsys):
    store, env, pin_file = site
    record = tmp_path / "report.txt"
    record.write_text("quarterly figures\n")
    env = {**env, IDLE_ENV: "30"}
    args = ["sign", str(record), "--meaning", "approval", "--pin-file", pin_file]
    assert records_cli.cli(args, env) == 0
    _age(store, 45)
    assert records_cli.cli(args, env) == 1
    assert "is disabled" in capsys.readouterr().err
    refused = [e for e in _entries(store) if e["action"] == "esignature_refused"]
    assert refused[-1]["details"]["reason"] == "idle"


def test_an_idle_operator_cannot_sponsor_an_agent(site, capsys):
    store, env, pin_file = site
    env = {**env, IDLE_ENV: "30"}
    _age(store, 45)
    args = ["sponsor", "CEO", "--type", "core", "--pin-file", pin_file]
    assert agents_cli.cli(args, env) == 1
    assert "is disabled" in capsys.readouterr().err
    refused = [e for e in _entries(store) if e["action"] == "agent_sponsor_refused"]
    assert refused[-1]["details"]["reason"] == "idle"
    assert not (store / "agents" / "CEO.json").exists()


def test_the_card_preview_says_an_operator_is_idle(site):
    store, env, _pin_file = site
    card = CardAuthenticator.from_env(store / "operators", {**env, IDLE_ENV: "30"})
    assert card.presented()["problem"] is None
    _age(store, 45)
    assert "is disabled" in card.presented()["problem"]
    assert (
        CardAuthenticator.from_env(store / "operators", env).presented()["problem"]
        is None
    )


# -- keys operators ----------------------------------------------------------------------


def test_operators_lists_when_each_was_last_seen(site):
    store, env, _pin_file = site
    (store / "operators" / "bob.json").write_bytes(
        identity_bytes("bob", "Bob Roe", "cd" * 32)
    )
    _age(store, 45)
    lines = list_operators(store, env)
    assert lines[0] == f"no idle limit ({IDLE_ENV} is not set)"
    assert lines[1] == "bob: Bob Roe; no record of use"
    assert lines[2].startswith("jdoe: Jane Doe; last seen 20") and lines[2].endswith(
        "(45 days ago)"
    )
    lines = list_operators(store, {**env, IDLE_ENV: "30"})
    assert lines[0] == f"idle limit: 30 days ({IDLE_ENV})"
    assert lines[1] == "bob: Bob Roe; no record of use; DISABLED as idle"
    assert lines[2].endswith("(45 days ago); DISABLED as idle")
    assert not list_operators(store, {**env, IDLE_ENV: "60"})[2].endswith("idle")


def test_operators_needs_no_card_and_reports_a_bad_limit(site, capsys):
    store, env, _pin_file = site
    open_env = {"NGARI_DATA_DIR": env["NGARI_DATA_DIR"]}
    before = _entries(store)
    assert keys_cli.cli(["operators"], open_env) == 0
    assert "jdoe: Jane Doe; last seen" in capsys.readouterr().out
    assert keys_cli.cli(["operators"], {**open_env, IDLE_ENV: "soon"}) == 1
    assert "whole number of days" in capsys.readouterr().err
    assert _entries(store) == before


def test_a_store_with_no_named_operator_says_so(tmp_path):
    assert list_operators(tmp_path, {})[-1] == "no named operators."
