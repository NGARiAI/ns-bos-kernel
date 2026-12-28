"""Two admins for a new operator and for an admin grant once a console version
exists, and the kernel's check of the record (docs/PIV_CAC.md,
docs/CHANGE_REQUESTS.md). The cards are keys on one SoftHSM token, told apart
by object id; the admins' history is in the audit log as the commands write it."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import hashes

from core.kernel.data_plane import _entry_mac, append_audit, keys_cli, pinning, roles
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.command_entries import KEYED_COMMAND_ACTIONS
from core.kernel.data_plane.operator_auth import CardAuthenticator, identity_bytes
from tests.change_site import Site, setop

PIN = "123456"  # the token's PIN; gates take any PIN


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


def carded(site, action, resource, details):
    """The details of a pin or card check that claims possession for a user
    whose card the site holds, with the card's proof of it."""
    kind = {"operator_pinned": "enrolment", "operator_card_checked": "card check"}
    if (
        action in kind
        and details.get("possession") == "checked"
        and "proof" not in details
        and resource in site.key_ids
    ):
        proof = site.proof(resource, kind[action], details.get("fingerprint"))
        if proof:
            details = {**details, "proof": proof}
    return details


def log(site, action, resource, details, actor="local"):
    """An entry as the commands write it: a pin or card check that claims
    possession for a user whose card the site holds carries the card's proof."""
    details = carded(site, action, resource, details)
    append_audit(
        site.store / "audit" / "sovereign_audit.log",
        action,
        actor,
        resource,
        details,
        site.plane._audit_mac_key if action in KEYED_COMMAND_ACTIONS else None,
    )


def history(site):
    """What `keys pin-operator` and `keys set-roles` wrote for the three
    operators the site made by hand, before any console version."""
    for user, fp in site.fingerprints.items():
        log(
            site,
            "operator_pinned",
            user,
            {"name": user.capitalize(), "fingerprint": fp, "possession": "checked"},
        )
        log(site, "roles_changed", user, {"from": [], "to": ["admin"]})


@pytest.fixture
def live(site):
    """Three admins with a history, and a first console version."""
    history(site)
    site.engine = site.make_engine(pinning_check=pinning.pinning_check)
    site.applied("alice", "console.session", *setop("/console/banner", "first"))
    assert pinning.console_exists(site.store)
    return site


def proved(site, user, fp):
    """What `keys card-check --record` writes for a card that was checked."""
    log(site, "operator_card_checked", user, {
        "fingerprint": fp, "possession": "checked", "factory_pin": "partly tested",
    }, actor=user)  # fmt: skip


def new_card(site, user, key_id):
    cert = site.card.issue(key_id=key_id, cn=user)
    site.key_ids[user] = key_id
    path = site.tmp_path / f"{user}.pem"
    path.write_bytes(site.card.pem())
    return path, cert.fingerprint(hashes.SHA256()).hex()


def env(site, first="alice", second="bob"):
    return {
        **site.env(first),
        "NGARI_SECOND_PKCS11_KEY_ID": site.key_ids[second],
    }


def pin_files(site, second="bob"):
    return ["--second-user", second, "--pin-file", str(site.tmp_path / "pin"), "--second-pin-file",
            str(site.tmp_path / "pin")]  # fmt: skip


def pin(site, user, path, *extra, **who):
    argv = ["pin-operator", "--cert", str(path), "--user", user, "--without-card",
            *pin_files(site, who.get("second", "bob")), *extra]  # fmt: skip
    return keys_cli.cli(argv, env(site, **who))


def grant(site, user, roles_text="admin", **who):
    argv = ["set-roles", "--user", user, "--roles", roles_text,
            *pin_files(site, who.get("second", "bob"))]  # fmt: skip
    return keys_cli.cli(argv, env(site, **who))


def entries(site, *actions):
    return site.entries(*actions)


# -- nothing changes before a console exists -----------------------------------------------------


def test_before_a_console_version_one_admin_pins_and_the_check_asks_nothing(
    site, capsys
):
    history(site)
    path, fp = new_card(site, "dave", "04")
    argv = ["pin-operator", "--cert", str(path), "--user", "dave", "--without-card",
            "--pin-file", str(site.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(argv, site.env("alice")) == 0
    assert not pinning.console_exists(site.store)
    # pinned without its card checked: no signature, approval or console role
    assert pinning.pinning_check(site.store, "dave", fp) == "pinning"
    proved(site, "dave", fp)
    assert pinning.pinning_check(site.store, "dave", fp) is None
    assert not (site.store / "operators" / "dave.pinning.json").exists()
    (pinned,) = [e for e in entries(site, "operator_pinned") if e["resource"] == "dave"]
    assert "second" not in pinned["details"]


# -- two admins pin a new operator -----------------------------------------------------------------


def test_two_admins_pin_an_operator_and_the_kernel_accepts_the_record(live, capsys):
    path, fp = new_card(live, "dave", "04")
    assert pin(live, "dave", path) == 0
    proved(live, "dave", fp)
    record_file = live.store / "operators" / "dave.pinning.json"
    assert record_file.exists()
    record = json.loads(record_file.read_text())
    assert record["kind"] == "pin" and record["subject_user"] == "dave"
    assert [s["user"] for s in record["signatures"]] == ["alice", "bob"]
    assert pinning.pinning_check(live.store, "dave", fp) is None
    (pinned,) = [e for e in entries(live, "operator_pinned") if e["resource"] == "dave"]
    assert pinned["actor"] == "alice"
    assert pinned["details"]["second"] == {
        "user": "bob", "fingerprint": live.fingerprints["bob"],
    }  # fmt: skip
    assert pinned["details"]["pinning_sha256"] == pinning.record_sha256(
        record_file.read_bytes()
    )
    auths = [
        e
        for e in entries(live, "operator_auth")
        if e["resource"] == "keys pin-operator"
    ]
    assert [(e["actor"], e["details"]["ok"], e["details"]["role"]) for e in auths] == [
        ("alice", True, "admin"),
        ("bob", True, "admin"),
    ]
    assert PIN not in capsys.readouterr().out


def test_the_kernel_applies_a_change_signed_by_the_new_operator(live):
    path, fp = new_card(live, "dave", "04")
    assert pin(live, "dave", path) == 0
    live.key_ids["dave"] = "04"
    live.fingerprints["dave"] = fp
    live.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "dave")})
    log(live, "roles_changed", "dave", {"from": [], "to": ["admin"]})
    # dave holds admin by a hand edit, which does not count: a record is needed
    change = live.draft("dave", "console.session", *setop("/console/banner", "x"))
    assert live.sign("dave", change)[0] == 0
    from core.kernel.data_plane import changes as ch

    with pytest.raises(ch.Refusal) as caught:
        live.engine.apply(change)
    assert caught.value.reason == "pinning"


def test_an_identity_copied_in_by_hand_counts_for_nothing(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    live.set_roles({"alice": ["admin"], "erin": ["admin"]})
    change = live.draft("erin", "console.session", *setop("/console/banner", "x"))
    assert live.sign("erin", change)[0] == 0
    from core.kernel.data_plane import changes as ch

    with pytest.raises(ch.Refusal) as caught:
        live.engine.apply(change)
    assert caught.value.reason == "pinning"


def test_an_operator_from_before_the_first_version_needs_no_record(live):
    for user in ("alice", "bob", "carol"):
        assert pinning.pinning_check(live.store, user, live.fingerprints[user]) is None


def test_a_pin_the_log_shows_after_the_first_version_needs_a_record(live):
    live.add_operator("erin", "05")
    log(live, "operator_pinned", "erin", {
        "name": "Erin", "fingerprint": live.fingerprints["erin"],
    })  # fmt: skip
    assert (
        pinning.pinning_check(live.store, "erin", live.fingerprints["erin"])
        == "pinning"
    )


def test_with_no_console_version_only_the_card_proof_is_asked_for(site):
    assert pinning.pinning_check(site.store, "nobody", "f" * 64) == "pinning"
    history(site)
    assert (
        pinning.pinning_check(site.store, "alice", site.fingerprints["alice"]) is None
    )


# -- what refuses the second admin -------------------------------------------------------------------


def refused_second(live, user):
    reasons = [e["details"]["reason"] for e in entries(live, "operator_pin_refused")]
    assert reasons == ["second admin"]
    assert not (live.store / "operators" / f"{user}.json").exists()
    assert not (live.store / "operators" / f"{user}.pinning.json").exists()


def test_the_same_person_cannot_be_the_second_admin(live, capsys):
    live.add_operator("alice2", "06", person="alice")
    live.set_roles({u: ["admin"] for u in ("alice", "alice2", "bob", "carol")})
    log(
        live,
        "operator_pinned",
        "alice2",
        {"name": "x", "fingerprint": live.fingerprints["alice2"]},
    )
    path, _ = new_card(live, "dave", "04")
    assert pin(live, "dave", path, second="alice2") == 1
    assert "same person" in capsys.readouterr().err
    refused_second(live, "dave")


def test_one_card_cannot_sign_twice(live, capsys):
    path, _ = new_card(live, "dave", "04")
    assert pin(live, "dave", path, second="alice") == 1
    refused_second(live, "dave")


def test_a_second_card_that_is_not_an_admin_is_refused(live, capsys):
    live.set_roles({"alice": ["admin"], "bob": ["admin"], "carol": ["reviewer"]})
    path, _ = new_card(live, "dave", "04")
    assert pin(live, "dave", path, second="carol") == 1
    assert "does not hold the admin role" in capsys.readouterr().err
    refused_second(live, "dave")


def test_no_second_pin_and_no_named_second_admin_mean_no_pinning(live, capsys):
    path, _ = new_card(live, "dave", "04")
    base = ["pin-operator", "--cert", str(path), "--user", "dave", "--without-card",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(base, env(live)) == 1
    assert "named by --second-user" in capsys.readouterr().err
    assert keys_cli.cli([*base, "--second-user", "bob"], env(live)) == 1
    assert "second-pin-file" in capsys.readouterr().err
    reasons = [e["details"]["reason"] for e in entries(live, "operator_pin_refused")]
    assert reasons == ["second admin", "second admin"]
    assert not (live.store / "operators" / "dave.json").exists()


def test_the_second_card_must_be_the_admin_the_command_names(live, capsys):
    path, _ = new_card(live, "dave", "04")
    assert pin(live, "dave", path, second="bob") == 0
    path2, _ = new_card(live, "gus", "07")
    argv = ["pin-operator", "--cert", str(path2), "--user", "gus", "--without-card",
            "--second-user", "carol", *pin_files(live, "carol")[2:]]  # fmt: skip
    assert keys_cli.cli(argv, env(live)) == 1  # bob's card is in, carol is named
    assert "named by --second-user" in capsys.readouterr().err


def test_a_first_admin_who_is_not_one_is_refused(live, capsys):
    live.set_roles({"alice": ["reviewer"], "bob": ["admin"], "carol": ["admin"]})
    path, _ = new_card(live, "dave", "04")
    assert pin(live, "dave", path) == 1
    assert "does not hold the admin role" in capsys.readouterr().err
    assert not (live.store / "operators" / "dave.json").exists()


def test_the_direct_function_refuses_when_a_console_exists(live):
    path, _ = new_card(live, "dave", "04")
    with pytest.raises(keys_cli.MigrationError, match="two admins"):
        keys_cli.pin_operator(live.store, path, "dave", None, "alice")
    assert not (live.store / "operators" / "dave.json").exists()


# -- the kernel reads the record from what it holds --------------------------------------------------------


def make_pinned(live, user="dave", key_id="04"):
    path, fp = new_card(live, user, key_id)
    assert pin(live, user, path) == 0
    proved(live, user, fp)
    return fp


def rewrite(live, user, change):
    file = live.store / "operators" / f"{user}.pinning.json"
    record = json.loads(file.read_text())
    change(record)
    file.write_text(json.dumps(record))


def test_a_signature_from_another_body_is_refused(live):
    fp = make_pinned(live)
    rewrite(live, "dave", lambda r: r["signatures"][0].update(nonce="0" * 32))
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_record_for_another_subject_is_refused(live):
    fp = make_pinned(live)
    rewrite(live, "dave", lambda r: r.update(subject_user="mallory"))
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"
    other = pinning.pinning_check(live.store, "dave", "f" * 64)
    assert other == "pinning"


def test_a_record_with_the_signatures_swapped_between_kinds_is_refused(live):
    fp = make_pinned(live)
    rewrite(live, "dave", lambda r: r.update(kind="admin grant"))
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_record_with_one_signature_is_refused(live):
    fp = make_pinned(live)
    rewrite(live, "dave", lambda r: r["signatures"].pop())
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_record_signed_twice_by_one_admin_is_refused(live):
    fp = make_pinned(live)
    rewrite(live, "dave", lambda r: r["signatures"].__setitem__(1, r["signatures"][0]))
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_record_that_is_not_a_record_is_refused(live):
    fp = make_pinned(live)
    (live.store / "operators" / "dave.pinning.json").write_text("[]")
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"
    (live.store / "operators" / "dave.pinning.json").unlink()
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def _raw_log(store, lines):
    log_file = store / "audit" / "sovereign_audit.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.write_text("".join(json.dumps(line) + "\n" for line in lines))


def _roles_entry(when, user, before, after):
    return {
        "timestamp": when, "action": "roles_changed", "actor": "local",
        "resource": user, "details": {"from": before, "to": after},
    }  # fmt: skip


def test_the_log_says_who_held_admin_when(tmp_path):
    _raw_log(tmp_path, [
        _roles_entry("2026-01-01T10:00:00.500000+00:00", "bob", [], ["admin"]),
        _roles_entry("2026-01-02T10:00:00+00:00", "bob", ["admin"], []),
        _roles_entry("2026-01-03T10:00:00+00:00", "bob", [], ["admin", "author"]),
    ])  # fmt: skip
    view = pinning.View(tmp_path)

    def at(day, hour=10, second=0):
        return datetime(2026, 1, day, hour, 0, second, tzinfo=timezone.utc)

    assert not view.admin_at("bob", at(1, 9))
    assert view.admin_at("bob", at(1, 10))  # to the second: the grant's 10:00:00
    assert view.admin_at("bob", at(1, 23))
    assert not view.admin_at("bob", at(2, 10))
    assert not view.admin_at("bob", at(2, 23))
    assert view.admin_at("bob", at(3, 10))
    assert not view.admin_at("nobody", at(3, 10))
    assert view.admin_grant_at("bob", at(1, 9)) is None
    assert view.admin_grant_at("bob", at(1, 23)).index == 0
    assert view.admin_grant_at("bob", at(2, 23)) is None
    assert view.admin_grant_at("bob", at(3, 10)).index == 2
    assert view.admin_grant_at("nobody", at(3, 10)) is None
    since = view.admin_since("bob")
    assert since is not None and since.index == 2
    _raw_log(tmp_path, [_roles_entry("2026-01-02T10:00:00+00:00", "bob", [], ["admin"]),
                        _roles_entry("2026-01-03T10:00:00+00:00", "bob", ["admin"], ["author"])])  # fmt: skip
    assert pinning.View(tmp_path).admin_since("bob") is None


def test_an_entry_with_no_zone_or_a_bad_time_is_not_taken(tmp_path):
    _raw_log(tmp_path, [
        _roles_entry("2026-01-01T10:00:00", "bob", [], ["admin"]),
        _roles_entry("not a time", "bob", [], ["admin"]),
    ])  # fmt: skip
    assert pinning.View(tmp_path).admin_since("bob") is None


def test_the_first_version_is_the_first_applied_entry_that_follows_version_zero(
    tmp_path,
):
    def applied(frm, to, sha="a" * 64, mac=True):
        entry = {"timestamp": "2026-01-01T10:00:00+00:00", "action": "change_applied",
                 "actor": "kernel", "resource": "r",
                 "details": {"from_version": frm, "to_version": to, "version_sha256": sha}}  # fmt: skip
        return {**entry, "mac": "m"} if mac else entry

    _raw_log(tmp_path, [applied(3, 4), applied(0, 1, mac=False), applied(0, 1, "bad")])
    assert pinning.View(tmp_path).first is None
    _raw_log(
        tmp_path,
        [_roles_entry("2026-01-01T10:00:00+00:00", "a", [], []), applied(0, 1)],
    )
    assert pinning.View(tmp_path).first == 1


def test_a_signer_whose_own_pinning_has_no_record_does_not_make_one(live):
    # a signer pinned after the first version by hand
    live.add_operator("erin", "05")
    log(live, "roles_changed", "erin", {"from": [], "to": ["admin"]})
    live.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "erin")})
    path, _ = new_card(live, "dave", "04")
    live.key_ids["erin"] = "05"
    assert pin(live, "dave", path, first="erin") == 1
    assert not (live.store / "operators" / "dave.json").exists()


def test_a_record_that_rests_on_itself_is_refused(live):
    fp = make_pinned(live)
    # dave is made the second signer of his own record: a signer is never the subject
    file = live.store / "operators" / "dave.pinning.json"
    record = json.loads(file.read_text())
    record["signatures"][1]["user"] = "dave"
    file.write_text(json.dumps(record))
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_an_unreadable_log_or_roles_file_fails_closed(live):
    fp = make_pinned(live)
    (live.store / "roles.json").write_text("{")
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"
    assert (
        pinning.pinning_check(live.store, "alice", live.fingerprints["alice"])
        == "pinning"
    )


# -- an admin grant -------------------------------------------------------------------------------------------


def grant_file(live, user="dave", last=True):
    """The grant record file of user (the newest, or the oldest)."""
    found = sorted(
        (live.store / "roles.grants" / user).glob("*.json"),
        key=lambda f: f.stat().st_mtime_ns,
    )
    return found[-1 if last else 0]


def test_two_admins_grant_admin_and_the_kernel_accepts_the_record(live):
    fp = make_pinned(live)
    assert grant(live, "dave") == 0
    assert roles.load_roles(live.store)["dave"] == ["admin"]
    file = grant_file(live)
    assert file.name == pinning.record_sha256(file.read_bytes()) + ".json"
    record = json.loads(file.read_text())
    assert record["kind"] == "admin grant"
    (changed,) = [e for e in entries(live, "roles_changed") if e["resource"] == "dave"]
    assert changed["details"]["grant_sha256"] == pinning.record_sha256(
        file.read_bytes()
    )
    assert changed["details"]["second"]["user"] == "bob"
    assert pinning.pinning_check(live.store, "dave", fp) is None


def test_a_grant_whose_entry_fails_leaves_no_record_and_can_be_run_again(
    live, monkeypatch
):
    fp = make_pinned(live)
    before = (live.store / "roles.json").read_bytes()
    real = keys_cli.append_audit

    def refuse_roles(log, action, *args, **kwargs):
        if action == "roles_changed":
            raise OSError(28, "No space left on device")
        return real(log, action, *args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(keys_cli, "append_audit", refuse_roles)
        assert grant(live, "dave") == 1
    assert (live.store / "roles.json").read_bytes() == before
    assert not list((live.store / "roles.grants").glob("dave/*.json"))
    assert grant(live, "dave") == 0
    assert pinning.pinning_check(live.store, "dave", fp) is None


def test_an_admin_grant_by_hand_counts_for_nothing(live):
    fp = make_pinned(live)
    live.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "dave")})
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"
    log(live, "roles_changed", "dave", {"from": [], "to": ["admin"]})
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_grant_record_does_not_serve_a_second_grant(live):
    fp = make_pinned(live)
    assert grant(live, "dave") == 0
    saved = grant_file(live).read_bytes()
    argv = ["set-roles", "--user", "dave", "--roles", "none",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(argv, live.env("alice")) == 0  # one admin removes it
    # put back by hand, with the old record and an entry that names no record
    live.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "dave")})
    pinning.record_path(live.store, "admin grant", "dave").write_bytes(saved)
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"
    log(live, "roles_changed", "dave", {"from": [], "to": ["admin"]})
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_an_entry_that_names_an_earlier_grants_record_revives_nothing(live):
    fp = make_pinned(live)
    assert grant(live, "dave") == 0
    saved = grant_file(live).read_bytes()
    argv = ["set-roles", "--user", "dave", "--roles", "none",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(argv, live.env("alice")) == 0
    live.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "dave")})
    log(live, "roles_changed", "dave", {"from": [], "to": ["admin"],
                                         "grant_sha256": pinning.record_sha256(saved)})  # fmt: skip
    # the record is the genuine one, but the first entry to name it is the grant
    # that was removed
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_removing_a_role_needs_one_admin_and_no_record(live):
    argv = ["set-roles", "--user", "carol", "--roles", "none",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(argv, live.env("alice")) == 0
    assert "carol" not in (roles.load_roles(live.store) or {})


def test_granting_a_role_that_is_not_admin_needs_one_admin(live):
    argv = ["set-roles", "--user", "carol", "--roles", "admin,reviewer",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    # carol already holds admin: this adds reviewer only
    assert keys_cli.cli(argv, live.env("alice")) == 0
    argv = ["set-roles", "--user", "bob", "--roles", "reviewer",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(argv, live.env("alice")) == 0


def test_set_roles_refuses_adding_admin_with_one_admin_once_a_console_exists(live):
    live.set_roles({"alice": ["admin"], "bob": ["admin"]})
    live.add_operator("dave", "04")
    log(
        live,
        "operator_pinned",
        "dave",
        {"name": "Dave", "fingerprint": live.fingerprints["dave"]},
    )
    with pytest.raises(keys_cli.MigrationError, match="two admins"):
        keys_cli.set_roles(live.store, "dave", "admin", "alice", gated=True)
    assert "dave" not in roles.load_roles(live.store)


def test_the_direct_function_adds_admin_with_one_admin_before_a_console(site):
    history(site)
    keys_cli.set_roles(site.store, "carol", "admin,reviewer", "alice", gated=True)
    assert roles.load_roles(site.store)["carol"] == ["admin", "reviewer"]


def test_an_unnamed_subject_cannot_be_granted_admin(live, capsys):
    assert grant(live, "ghost") == 1
    assert "not a named operator" in capsys.readouterr().err


# -- a console role is not set here -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "given",
    ["console-viewer", "admin,console-operator", "console-approver", "console-x"],
)
def test_set_roles_refuses_any_console_role(site, capsys, given):
    argv = ["set-roles", "--user", "alice", "--roles", given]
    env_off = {k: v for k, v in site.env("alice").items() if k != "NGARI_OPERATOR_AUTH"}
    (site.store / "roles.json").unlink()
    assert keys_cli.cli(argv, env_off) == 1
    err = capsys.readouterr().err
    assert "console role" in err and "console.roles" in err
    assert not (site.store / "roles.json").exists()


def test_parse_roles_refuses_the_prefix_and_load_roles_does_not_take_it(site):
    with pytest.raises(ValueError, match="console role"):
        roles.parse_roles("console-viewer")
    assert roles.parse_roles("admin, reviewer") == ["admin", "reviewer"]
    (site.store / "roles.json").write_text(
        json.dumps({"version": 1, "roles": {"alice": ["console-viewer"]}})
    )
    from core.kernel.data_plane.operator_auth import OperatorAuthError

    with pytest.raises(OperatorAuthError):
        roles.load_roles(site.store)
    assert roles.CONSOLE_PREFIX == "console-"
    assert all(r.startswith(roles.CONSOLE_PREFIX) for r in cs.CONSOLE_ROLES)
    assert not any(r.startswith(roles.CONSOLE_PREFIX) for r in roles.ROLES)


# -- user ids and files --------------------------------------------------------------------------------------


def test_a_user_id_cannot_end_in_the_record_suffix(site):
    from core.kernel.data_plane.operator_auth import user_id_problem

    assert user_id_problem("dave.pinning") is not None
    assert user_id_problem("dave.pinning2") is None


def test_a_pinning_record_is_not_read_as_an_identity(live):
    make_pinned(live)
    from core.kernel.data_plane.operator_auth import load_identities

    users = {i["user"] for i in load_identities(live.store / "operators").values()}
    assert users == {"alice", "bob", "carol", "dave"}


def test_the_kernel_installs_the_record_check_bound_to_its_audit_key():
    from pathlib import Path

    kernel = (
        Path(__file__).resolve().parent.parent / "core/kernel/__init__.py"
    ).read_text()
    assert "pinning_check=engine_pinning_check" in kernel
    assert "pinning_check(store, user, fingerprint, key)" in kernel


def test_the_gate_challenge_is_not_a_pinning_signature(live):
    """A gate signature cannot stand in for a pinning one: the labels differ."""
    from core.kernel.data_plane.operator_auth import CHALLENGE_LABEL, PINNING_LABEL

    assert PINNING_LABEL == b"ngari-operator-pinning-v1"
    assert PINNING_LABEL != CHALLENGE_LABEL
    body = pinning.pinning_body(
        "pin", "u", "f" * 64, "n" * 32, "a", "A", "f" * 64, "t", "0" * 32
    )
    assert pinning.pinning_message(body).startswith(PINNING_LABEL + b"\0")
    assert set(body) == {
        "version", "kind", "subject_user", "subject_fingerprint", "node", "user",
        "name", "fingerprint", "signed_at", "nonce",
    }  # fmt: skip
    assert CardAuthenticator  # the signing path is the one the other labels use


# -- records made with no command line checks ------------------------------------------------------------------


def forge(live, kind, subject, subject_fp, signers, entry=None):
    """A record signed by the named users' cards over the right body, written
    where the kernel reads it, without the command line's checks."""
    from core.kernel.data_plane import node_id

    node = node_id.read_node(live.store)
    signatures = []
    for user in signers:

        def message_for(u, name, fp, signed_at, nonce):
            return pinning.pinning_message(
                pinning.pinning_body(
                    kind, subject, subject_fp, node, u, name, fp, signed_at, nonce
                )
            )

        facts = CardAuthenticator.from_env(
            live.store / "operators", live.env(user)
        ).sign_named(message_for, PIN.encode())
        signatures.append(
            {k: facts[k] for k in ("user", "signed_at", "nonce", "signature")}
        )
    data = pinning.record_bytes(kind, subject, subject_fp, signatures)
    path = pinning.record_path(live.store, kind, subject)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if entry is None:
        entry = kind == "pin"
    sha = pinning.record_sha256(data)
    if entry and kind == "pin":
        log(live, "operator_pinned", subject, {
            "name": subject, "fingerprint": subject_fp, "possession": "checked",
            "pinning_sha256": sha,
        })  # fmt: skip
    elif entry:
        log(
            live,
            "roles_changed",
            subject,
            {"from": [], "to": ["admin"], "grant_sha256": sha},
        )
    return data


def test_a_record_the_kernel_would_accept_is_what_forge_makes(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, ["alice", "bob"])
    assert pinning.pinning_check(live.store, "erin", fp) is None


def test_two_signers_of_one_person_do_not_make_a_record(live):
    live.add_operator("alice2", "06", person="alice")
    live.set_roles({u: ["admin"] for u in ("alice", "alice2", "bob", "carol")})
    log(
        live,
        "operator_pinned",
        "alice2",
        {"name": "x", "fingerprint": live.fingerprints["alice2"]},
    )
    log(live, "roles_changed", "alice2", {"from": [], "to": ["admin"]})
    # alice2 was pinned and made admin after the first version: first make it stand
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "alice2", live.fingerprints["alice2"], ["alice", "bob"])
    forge(live, "admin grant", "alice2", live.fingerprints["alice2"], ["alice", "bob"])
    assert (
        pinning.pinning_check(live.store, "alice2", live.fingerprints["alice2"])
        == "pinning"
    )
    forge(live, "pin", "erin", fp, ["alice", "alice2"])
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_signer_who_was_not_admin_when_signing_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    live.add_operator("frank", "06")
    live.set_roles(
        {"alice": ["admin"], "bob": ["admin"], "carol": ["admin"], "frank": ["admin"]}
    )
    # frank signs before the log shows him an admin
    forge(live, "pin", "erin", fp, ["alice", "frank"])
    log(live, "roles_changed", "frank", {"from": [], "to": ["admin"]})
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_signer_whose_certificate_is_not_pinned_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, ["alice", "bob"])
    (live.store / "operators" / "bob.pem").rename(live.store / "operators" / "bob.old")
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def refusal(site, user, fingerprint):
    """The reason the kernel's check of user's standing is refused."""
    with pytest.raises(pinning.PinningError) as caught:
        pinning._stands(
            site.store, user, fingerprint, pinning.View(site.store), frozenset()
        )
    return str(caught.value)


def test_a_cycle_of_records_ends_and_refuses(site, monkeypatch):
    history(site)
    for user, key in (("erin", "05"), ("frank", "06")):
        site.add_operator(user, key)
        log(site, "roles_changed", user, {"from": [], "to": ["admin"]})
    site.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "erin", "frank")})
    site.engine = site.make_engine(pinning_check=pinning.pinning_check)
    site.applied("alice", "console.session", *setop("/console/banner", "first"))
    erin, frank = site.fingerprints["erin"], site.fingerprints["frank"]
    forge(site, "pin", "erin", erin, ["alice", "frank"])
    forge(site, "pin", "frank", frank, ["alice", "erin"])
    reads = []
    real = pinning.read_record
    monkeypatch.setattr(
        pinning, "read_record", lambda *a: (reads.append(a), real(*a))[1]
    )
    assert pinning.pinning_check(site.store, "erin", erin) == "pinning"
    assert refusal(site, "erin", erin) == "a record rests on itself"
    assert len(reads) < 8


def test_no_roles_file_or_no_node_id_means_no_two_admin_record(live, capsys):
    path, _ = new_card(live, "dave", "04")
    (live.store / "roles.json").rename(live.store / "roles.away")
    assert pin(live, "dave", path) == 1
    (live.store / "roles.away").rename(live.store / "roles.json")
    (live.store / "node.json").rename(live.store / "node.away")
    assert pin(live, "dave", path) == 1
    reasons = [e["details"]["reason"] for e in entries(live, "operator_pin_refused")]
    assert reasons == ["second admin", "second admin"]
    assert not (live.store / "operators" / "dave.json").exists()


def test_a_subject_cannot_sign_for_itself(live):
    carol = live.fingerprints["carol"]
    forge(live, "admin grant", "carol", carol, ["alice", "carol"])
    sha = pinning.record_sha256(
        pinning.record_path(live.store, "admin grant", "carol").read_bytes()
    )
    record, _ = pinning.read_record(live.store, "admin grant", "carol", sha)
    with pytest.raises(pinning.PinningError):
        pinning.verify_record(
            live.store, record, "admin grant", "carol", carol, pinning.View(live.store)
        )


def test_the_same_person_under_two_standing_ids_is_one_signer(site):
    site.add_operator("alice2", "06", person="alice")
    site.set_roles({u: ["admin"] for u in ("alice", "alice2", "bob", "carol")})
    history(site)
    log(
        site,
        "operator_pinned",
        "alice2",
        {"name": "x", "fingerprint": site.fingerprints["alice2"],
         "possession": "checked"},
    )  # fmt: skip
    log(site, "roles_changed", "alice2", {"from": [], "to": ["admin"]})
    site.engine = site.make_engine(pinning_check=pinning.pinning_check)
    site.applied("alice", "console.session", *setop("/console/banner", "first"))
    site.add_operator("erin", "05")
    fp = site.fingerprints["erin"]
    forge(site, "pin", "erin", fp, ["alice", "alice2"])
    assert pinning.pinning_check(site.store, "erin", fp) == "pinning"
    assert refusal(site, "erin", fp) == "the two signers are one person"
    forge(site, "pin", "erin", fp, ["alice", "bob"])
    assert pinning.pinning_check(site.store, "erin", fp) is None


@pytest.fixture
def live_with_frank(site):
    """The live site, and frank: pinned with his card checked before the first
    console version and never made an admin."""
    history(site)
    fp = site.add_operator("frank", "06")
    log(site, "operator_pinned", "frank", {"name": "Frank", "fingerprint": fp,
                                           "possession": "checked"})  # fmt: skip
    site.engine = site.make_engine(pinning_check=pinning.pinning_check)
    site.applied("alice", "console.session", *setop("/console/banner", "first"))
    return site


def append_dated(site, when, action, resource, details, keyed=True):
    """A line appended now, stamped when. It carries the MAC the audit key
    gives, as the commands write these actions: a line of them with none
    counts for nothing once the store has cut over, so it would test nothing
    about the order and the time the checks read."""
    details = carded(site, action, resource, details)
    entry = {"timestamp": when, "action": action, "actor": "x", "resource": resource,
             "details": details, "hash": "0" * 64, "prev_hash": "0" * 64}  # fmt: skip
    if keyed:
        key = site.plane._audit_mac_key
        if getattr(key, "id", None):
            entry["key"] = key.id
        entry["mac"] = _entry_mac(key, entry)
    with open(cs.audit_log_path(site.store), "a") as f:
        f.write(json.dumps(entry) + "\n")


def test_a_backdated_roles_entry_does_not_make_a_card_holder_a_second_admin(
    live_with_frank,
):
    live = live_with_frank
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, ["alice", "frank"])
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    append_dated(
        live, "2001-01-01T00:00:00+00:00", "roles_changed", "frank",
        {"from": [], "to": ["admin"]},
    )  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    key = live.plane._audit_mac_key
    assert pinning.pinning_check(live.store, "erin", fp, key) == "pinning"


def test_a_dated_line_with_no_mac_counts_for_nothing_after_the_cut_over(
    live_with_frank,
):
    live = live_with_frank
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, ["alice", "frank"])
    before = pinning.View(live.store, mac_key=live.plane._audit_mac_key)
    append_dated(
        live, "2001-01-01T00:00:00+00:00", "roles_changed", "frank",
        {"from": [], "to": ["admin"]}, keyed=False,
    )  # fmt: skip
    after = pinning.View(live.store, mac_key=live.plane._audit_mac_key)
    assert after.roles == before.roles
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_signer_whose_admin_grant_has_its_record_counts(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    dave_fp = make_pinned(live)
    live.key_ids["dave"] = "04"
    assert grant(live, "dave") == 0
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    assert pinning.pinning_check(live.store, "dave", dave_fp) is None
    assert pinning.pinning_check(live.store, "erin", fp) is None


def granted_dave(live):
    """Dave, granted admin by two admins after the first console version, and
    the file of roles as it is now not naming him an admin."""
    dave_fp = make_pinned(live)
    live.key_ids["dave"] = "04"
    assert grant(live, "dave") == 0
    live.set_roles({u: ["admin"] for u in ("alice", "bob", "carol")})
    return dave_fp


def test_a_signer_whose_grant_record_is_not_the_one_the_entry_names_does_not_count(
    live,
):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    dave_fp = granted_dave(live)
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    assert pinning.pinning_check(live.store, "erin", fp) is None
    forge(live, "admin grant", "dave", dave_fp, ["alice", "carol"], entry=False)
    other = pinning.record_path(live.store, "admin grant", "dave")
    grant_file(live).write_bytes(other.read_bytes())  # not the bytes the entry hashes
    with pytest.raises(pinning.PinningError, match="no record"):
        pinning.read_record(live.store, "admin grant", "dave", grant_file(live).stem)
    with pytest.raises(pinning.PinningError, match="no record"):
        pinning.read_record(live.store, "admin grant", "dave", "../dave")
    with pytest.raises(pinning.PinningError, match="no record"):
        pinning.read_record(live.store, "admin grant", "dave", None)
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_signer_whose_grant_was_signed_after_its_entry_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    granted_dave(live)
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    view = pinning.View(live.store)
    since = view.admin_grant_at("dave", datetime.now(timezone.utc))
    since.moment = datetime(2001, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(pinning.PinningError, match="dated after"):
        pinning._stands(live.store, "erin", fp, view, frozenset())


def test_a_grant_that_rests_on_itself_is_refused_and_is_marked_while_checked(
    live, monkeypatch
):
    dave_fp = granted_dave(live)
    view = pinning.View(live.store)
    now = datetime.now(timezone.utc)
    sha = grant_file(live).stem
    with pytest.raises(pinning.PinningError, match="rests on itself"):
        pinning.admin_stood(
            live.store,
            "dave",
            dave_fp,
            view,
            frozenset({("admin grant", "dave", sha)}),
            now,
        )
    seen = []
    real = pinning.verify_record
    monkeypatch.setattr(
        pinning, "verify_record", lambda *a, **kw: seen.append(a[6]) or real(*a, **kw)
    )
    pinning.admin_stood(live.store, "dave", dave_fp, view, frozenset(), now)
    assert seen == [frozenset({("admin grant", "dave", sha)})]


def remove_admin(live, user):
    argv = ["set-roles", "--user", user, "--roles", "none",
            "--pin-file", str(live.tmp_path / "pin")]  # fmt: skip
    assert keys_cli.cli(argv, live.env("alice")) == 0


def test_an_admin_removed_and_granted_again_keeps_what_they_signed(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    dave_fp = make_pinned(live)
    live.key_ids["dave"] = "04"
    assert grant(live, "dave") == 0
    first = grant_file(live)
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    remove_admin(live, "dave")
    assert grant(live, "dave") == 0
    second = grant_file(live)
    assert first != second and first.exists() and second.exists()
    assert pinning.pinning_check(live.store, "erin", fp) is None
    assert pinning.pinning_check(live.store, "dave", dave_fp) is None
    # an earlier store kept one record for a user, and it is read as that grant
    legacy = pinning.record_path(live.store, "admin grant", "dave")
    legacy.write_bytes(first.read_bytes())
    first.unlink()
    assert pinning.pinning_check(live.store, "erin", fp) is None


def test_a_removed_admin_who_signs_with_a_clock_set_back_does_not_count(live):
    """The removal stands before the entry in the log, whatever times the
    entries state: the signature, and the entry with no MAC, are dated before
    the removal."""
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    data = forge(live, "pin", "erin", fp, ["alice", "carol"], entry=False)
    now = datetime.now(timezone.utc)
    live.set_roles({"alice": ["admin"], "bob": ["admin"]})
    append_dated(
        live, (now + timedelta(hours=1)).isoformat(), "roles_changed", "carol",
        {"from": ["admin"], "to": []},
    )  # fmt: skip
    append_dated(
        live, (now + timedelta(seconds=2)).isoformat(), "operator_pinned", "erin",
        {"name": "erin", "fingerprint": fp, "possession": "checked",
         "pinning_sha256": pinning.record_sha256(data)},
    )  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    assert pinning.pinning_check(live.store, "erin", fp, live.plane._audit_mac_key) == (
        "pinning"
    )
    assert refusal(live, "erin", fp) == "a signer did not hold admin"


def test_an_entry_that_names_a_record_for_another_subject_or_kind_takes_nothing(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    data = forge(live, "pin", "erin", fp, ["alice", "bob"], entry=False)
    sha = pinning.record_sha256(data)
    # lines ahead of the genuine entry that name the record's hash
    log(
        live,
        "roles_changed",
        "carol",
        {"from": [], "to": ["admin"], "grant_sha256": sha},
    )
    log(
        live,
        "roles_changed",
        "erin",
        {"from": [], "to": ["admin"], "grant_sha256": sha},
    )
    log(live, "operator_pinned", "bob", {"name": "x", "fingerprint": live.fingerprints["bob"],
                                         "possession": "checked", "pinning_sha256": sha})  # fmt: skip
    log(live, "operator_pinned", "erin", {"name": "erin", "fingerprint": fp,
                                          "possession": "checked", "pinning_sha256": sha})  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) is None


def test_a_line_naming_a_removed_admins_record_does_not_make_them_sign_again(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    make_pinned(live)
    live.key_ids["dave"] = "04"
    assert grant(live, "dave") == 0
    saved = grant_file(live).read_bytes()
    remove_admin(live, "dave")
    live.set_roles({"alice": ["admin"], "bob": ["admin"], "carol": ["admin"]})
    log(live, "roles_changed", "dave", {"from": [], "to": ["admin"],
                                         "grant_sha256": pinning.record_sha256(saved)})  # fmt: skip
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_line_naming_an_earlier_pinning_record_revives_nothing(live):
    path, fp = new_card(live, "dave", "04")
    assert pin(live, "dave", path) == 0
    proved(live, "dave", fp)
    assert pinning.pinning_check(live.store, "dave", fp) is None
    (named,) = [e for e in entries(live, "operator_pinned") if e["resource"] == "dave"]
    log(live, "operator_pinned", "dave", {
        "name": "Dave", "fingerprint": fp, "possession": "checked",
        "pinning_sha256": named["details"]["pinning_sha256"],
    })  # fmt: skip
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_user_with_two_grants_may_stand_in_one_chain(live):
    live.add_operator("erin", "05")
    erin_fp = live.fingerprints["erin"]
    make_pinned(live, "dave", "04")
    make_pinned(live, "ella", "07")
    live.key_ids.update({"dave": "04", "ella": "07"})
    assert grant(live, "dave") == 0
    assert grant(live, "ella", first="alice", second="dave") == 0
    remove_admin(live, "dave")
    assert grant(live, "dave", first="alice", second="ella") == 0
    forge(live, "pin", "erin", erin_fp, ["alice", "dave"])
    remove_admin(live, "dave")  # no current grant of dave's is asked for
    assert pinning.pinning_check(live.store, "erin", erin_fp) is None


def test_a_renewed_operator_keeps_every_record_they_signed(live):
    live.add_operator("erin", "05")
    erin_fp = live.fingerprints["erin"]
    make_pinned(live, "dave", "04")
    make_pinned(live, "ella", "07")
    live.key_ids.update({"dave": "04", "ella": "07"})
    assert grant(live, "dave") == 0
    assert grant(live, "ella", first="alice", second="dave") == 0  # a grant record
    forge(live, "pin", "erin", erin_fp, ["alice", "dave"])  # a pin record
    ella_fp = (
        live.fingerprints.get("ella")
        or pinning._identities(live.store)["ella"]["fingerprint"]
    )
    assert pinning.pinning_check(live.store, "erin", erin_fp) is None
    assert pinning.pinning_check(live.store, "ella", ella_fp) is None
    # dave's card is renewed: a new user id that replaces dave, the old
    # certificate retired with its identity file kept
    path, new_fp = new_card(live, "dave2", "08")
    assert pin(live, "dave2", path, "--replaces", "dave") == 0
    proved(live, "dave2", new_fp)
    retired = live.store / "operators" / "retired"
    retired.mkdir()
    (live.store / "operators" / "dave.pem").rename(retired / "dave.pem")
    remove_admin(live, "dave")
    assert pinning.pinning_check(live.store, "dave2", new_fp) is None
    assert pinning.pinning_check(live.store, "erin", erin_fp) is None
    assert pinning.pinning_check(live.store, "ella", ella_fp) is None


def test_a_removal_in_the_same_second_as_the_signing_keeps_the_record(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    make_pinned(live)
    live.key_ids["dave"] = "04"
    assert grant(live, "dave") == 0
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    remove_admin(live, "dave")  # at once: the log's times are to the second
    assert pinning.pinning_check(live.store, "erin", fp) is None
    assert grant(live, "dave") == 0
    assert pinning.pinning_check(live.store, "erin", fp) is None


def test_a_grant_that_began_after_the_signature_is_dated_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    data = forge(live, "pin", "erin", fp, ["alice", "carol"], entry=False)
    carol_fp = live.fingerprints["carol"]
    again = forge(live, "admin grant", "carol", carol_fp, ["alice", "bob"], entry=False)
    now = datetime.now(timezone.utc)
    live.set_roles({"alice": ["admin"], "bob": ["admin"]})
    append_dated(
        live, (now + timedelta(minutes=30)).isoformat(), "roles_changed", "carol",
        {"from": ["admin"], "to": []},
    )  # fmt: skip
    append_dated(
        live, (now + timedelta(hours=1)).isoformat(), "roles_changed", "carol",
        {"from": [], "to": ["admin"], "grant_sha256": pinning.record_sha256(again)},
    )  # fmt: skip
    append_dated(
        live, (now + timedelta(seconds=2)).isoformat(), "operator_pinned", "erin",
        {"name": "erin", "fingerprint": fp, "possession": "checked",
         "pinning_sha256": pinning.record_sha256(data)},
    )  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    assert refusal(live, "erin", fp) == "a signer's admin began after the signature"


def removed_signer_of_a_grant(live, roles_for_ella):
    """Ella's admin grant, with a record signed by alice and carol, entered
    after carol's removal in the log, though everything is dated before it."""
    ella_fp = make_pinned(live, "ella", "07")
    live.key_ids["ella"] = "07"
    data = forge(live, "admin grant", "ella", ella_fp, ["alice", "carol"], entry=False)
    now = datetime.now(timezone.utc)
    live.set_roles(roles_for_ella)
    append_dated(
        live, (now + timedelta(hours=1)).isoformat(), "roles_changed", "carol",
        {"from": ["admin"], "to": []},
    )  # fmt: skip
    append_dated(
        live, now.isoformat(), "roles_changed", "ella",
        {"from": [], "to": ["admin"], "grant_sha256": pinning.record_sha256(data)},
    )  # fmt: skip
    return ella_fp


def test_a_grant_record_signed_by_a_removed_admin_does_not_stand(live):
    ella_fp = removed_signer_of_a_grant(
        live, {"alice": ["admin"], "bob": ["admin"], "ella": ["admin"]}
    )
    assert pinning.pinning_check(live.store, "ella", ella_fp) == "pinning"
    assert refusal(live, "ella", ella_fp) == "a signer did not hold admin"


def test_a_signer_whose_grant_record_was_signed_by_a_removed_admin_does_not_count(live):
    live.add_operator("erin", "05")
    erin_fp = live.fingerprints["erin"]
    removed_signer_of_a_grant(live, {"alice": ["admin"], "bob": ["admin"]})
    forge(live, "pin", "erin", erin_fp, ["alice", "ella"])
    assert pinning.pinning_check(live.store, "erin", erin_fp) == "pinning"
    assert refusal(live, "erin", erin_fp) == "a signer did not hold admin"


def test_a_grant_that_stood_is_not_verified_again_for_one_view(live, monkeypatch):
    dave_fp = granted_dave(live)
    view = pinning.View(live.store)
    now = datetime.now(timezone.utc)
    real = pinning.verify_record
    calls = []
    monkeypatch.setattr(
        pinning, "verify_record", lambda *a, **kw: calls.append(1) or real(*a, **kw)
    )
    pinning.admin_stood(live.store, "dave", dave_fp, view, frozenset(), now)
    pinning.admin_stood(live.store, "dave", dave_fp, view, frozenset(), now)
    assert len(calls) == 1


def test_a_signer_whose_grant_record_is_gone_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    make_pinned(live)
    live.key_ids["dave"] = "04"
    assert grant(live, "dave") == 0
    forge(live, "pin", "erin", fp, ["alice", "dave"])
    grant_file(live).unlink()
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_signer_who_had_lost_admin_before_signing_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    # the log shows bob's admin taken away before his card signs
    log(live, "roles_changed", "bob", {"from": ["admin"], "to": []})
    forge(live, "pin", "erin", fp, ["alice", "bob"])
    live.set_roles({"alice": ["admin"], "carol": ["admin"], "bob": ["reviewer"]})
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_the_checks_on_who_is_asked_about(live):
    assert pinning.pinning_check(live.store, "alice", "f" * 64) == "pinning"
    assert (
        pinning.pinning_check(live.store, "nobody", live.fingerprints["alice"])
        == "pinning"
    )


def test_a_record_naming_another_fingerprint_is_refused(live):
    fp = make_pinned(live)
    rewrite(live, "dave", lambda r: r.update(subject_fingerprint="f" * 64))
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


# -- a signer is judged when they signed ---------------------------------------------------------------------


def test_retiring_a_signer_later_voids_nothing_they_signed(live):
    fp = make_pinned(live)
    retired = live.store / "operators" / "retired"
    retired.mkdir()
    (live.store / "operators" / "bob.pem").rename(retired / "bob.pem")
    assert pinning.pinning_check(live.store, "dave", fp) is None


def test_a_signer_whose_certificate_did_not_cover_the_signing_time_does_not_count(
    live, monkeypatch
):
    fp = make_pinned(live)
    monkeypatch.setattr(
        pinning, "_moment", lambda text: datetime(2001, 1, 1, tzinfo=timezone.utc)
    )
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_a_signer_who_left_the_pinned_files_for_good_does_not_count(live):
    fp = make_pinned(live)
    (live.store / "operators" / "bob.pem").unlink()
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"


def test_the_entry_must_name_the_record_it_rests_on(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, ["alice", "bob"], entry=False)
    log(live, "operator_pinned", "erin", {
        "name": "Erin", "fingerprint": fp, "possession": "checked",
        "pinning_sha256": "0" * 64,
    })  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    log(live, "operator_pinned", "erin", {
        "name": "Erin", "fingerprint": fp, "possession": "checked",
    })  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"


def test_a_signature_dated_after_its_entry_does_not_count(live):
    fp = make_pinned(live)
    view = pinning.View(live.store)
    _moment, details = view.pin_info[("dave", fp)]
    view.pin_info[("dave", fp)] = (datetime(2001, 1, 1, tzinfo=timezone.utc), details)
    with pytest.raises(pinning.PinningError, match="dated after"):
        pinning._stands(live.store, "dave", fp, view, frozenset())
    view = pinning.View(live.store)
    pinning._stands(live.store, "dave", fp, view, frozenset())  # the real entry


def test_a_grant_signed_after_its_entry_does_not_count(live):
    fp = make_pinned(live)
    assert grant(live, "dave") == 0
    view = pinning.View(live.store)
    since = view.admin_since("dave")
    since.moment = datetime(2001, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(pinning.PinningError, match="dated after"):
        pinning._stands(live.store, "dave", fp, view, frozenset())


def test_a_view_remembers_who_stood(live, monkeypatch):
    fp = make_pinned(live)
    calls = []
    real = pinning.verify_record
    monkeypatch.setattr(
        pinning, "verify_record", lambda *a, **k: (calls.append(1), real(*a, **k))[1]
    )
    view = pinning.View(live.store)
    pinning._stands(live.store, "dave", fp, view, frozenset())
    first = len(calls)
    assert first >= 1
    pinning._stands(live.store, "dave", fp, view, frozenset())
    assert len(calls) == first


# -- the tries are read before each admin's PIN ------------------------------------------------------------------


class _Sequence:
    """An inspector whose answers come one per card, in order."""

    def __init__(self, *states):
        self.states = list(states)

    def __call__(self, module, token):
        return self

    def inspect(self):
        return self.states.pop(0)


def _count_logins(monkeypatch):
    seen = []
    real = CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            seen.append(1)
        return real(self, work, *args, **kw)

    monkeypatch.setattr(CardAuthenticator, "_tool", counting)
    return seen


def test_the_tries_of_each_admin_are_read_before_that_admins_pin(
    live, monkeypatch, capsys
):
    from core.kernel.data_plane import card_checks as cc

    path, _ = new_card(live, "dave", "04")
    logins = _count_logins(monkeypatch)
    healthy = cc.CardState(tries=3, total=3)
    monkeypatch.setattr(cc, "make_inspector", _Sequence(cc.CardState(tries=0, total=3)))
    assert pin(live, "dave", path) == 1
    assert logins == []
    monkeypatch.setattr(
        cc,
        "make_inspector",
        _Sequence(healthy, cc.CardState(flags=frozenset({"locked"}))),
    )
    assert pin(live, "dave", path) == 1
    assert len(logins) == 1  # the first admin signed; the second was never asked
    reasons = [e["details"]["reason"] for e in entries(live, "operator_pin_refused")]
    assert reasons == ["locked"]
    assert not (live.store / "operators" / "dave.json").exists()
    monkeypatch.setattr(cc, "make_inspector", _Sequence(healthy, healthy))
    assert pin(live, "dave", path) == 0


def test_a_signer_whose_card_was_not_proved_does_not_count(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, ["alice", "bob"])
    assert pinning.pinning_check(live.store, "erin", fp) is None
    # the log's latest word on bob is a pin with no proof
    log(live, "operator_pinned", "bob", {
        "name": "Bob", "fingerprint": live.fingerprints["bob"],
    })  # fmt: skip
    assert pinning.pinning_check(live.store, "erin", fp) == "pinning"
    proved(live, "bob", live.fingerprints["bob"])
    assert pinning.pinning_check(live.store, "erin", fp) is None


def test_an_admin_whose_card_was_not_proved_is_not_asked_for_a_pin(
    live, monkeypatch, capsys
):
    path, _ = new_card(live, "dave", "04")
    logins = _count_logins(monkeypatch)
    log(live, "operator_pinned", "bob", {
        "name": "Bob", "fingerprint": live.fingerprints["bob"],
    })  # fmt: skip
    assert pin(live, "dave", path) == 1
    assert len(logins) == 1  # alice signed; bob's card was not sent a PIN
    assert "keys card-check --record" in capsys.readouterr().err
    reasons = [e["details"]["reason"] for e in entries(live, "operator_pin_refused")]
    assert reasons == ["second admin"]
    logins.clear()
    live_log = live.store / "audit" / "sovereign_audit.log"
    log(live, "operator_pinned", "alice", {
        "name": "Alice", "fingerprint": live.fingerprints["alice"],
    })  # fmt: skip
    assert pin(live, "dave", path) == 1
    assert logins == []  # the first admin is held to it before the PIN too
    assert live_log.exists()


@pytest.mark.parametrize(
    "error", [OSError("x"), ValueError("x"), cs.SettingsError("x")]
)
def test_a_log_that_cannot_be_read_records_no_possession(live, monkeypatch, error):
    card = {"user": "alice", "fingerprint": live.fingerprints["alice"]}
    assert keys_cli._possession_recorded(live.store, card)

    def broken(store, **_):
        raise error

    monkeypatch.setattr(pinning, "View", broken)
    assert not keys_cli._possession_recorded(live.store, card)


@pytest.mark.legacy_proofs
def test_sign_pinning_does_not_count_a_forged_mac_field_possession(live, capsys):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forged = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "operator_card_checked",
        "actor": "erin", "resource": "erin", "prev_hash": "0" * 64,
        "details": {"fingerprint": fp, "possession": "checked"},
        "mac": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    with open(cs.audit_log_path(live.store), "a") as f:
        f.write(json.dumps(forged) + "\n")
    append_audit(
        cs.audit_log_path(live.store), "operator_auth", "x", "keys test",
        {"ok": True}, live.plane._audit_mac_key,
    )  # fmt: skip
    card = {"user": "erin", "fingerprint": fp}
    assert keys_cli._possession_recorded(live.store, card)  # a keyless read
    path, _ = new_card(live, "dave", "04")
    capsys.readouterr()
    assert pin(live, "dave", path, first="erin") == 1
    assert "was not proved to hold its key" in capsys.readouterr().err
    assert not (live.store / "operators" / "dave.pinning.json").exists()


def test_sign_pinning_reads_the_signers_grants_under_the_key(site, capsys):
    history(site)
    fp = site.add_operator("frank", "06")
    log(site, "operator_pinned", "frank", {"name": "Frank", "fingerprint": fp,
                                           "possession": "checked"})  # fmt: skip
    forged = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "roles_changed",
        "actor": "x", "resource": "frank", "prev_hash": "0" * 64,
        "details": {"from": [], "to": ["admin"]}, "mac": "0" * 64, "hash": "1" * 64,
    }  # fmt: skip
    with open(cs.audit_log_path(site.store), "a") as f:
        f.write(json.dumps(forged) + "\n")
    append_audit(
        cs.audit_log_path(site.store), "operator_auth", "x", "keys test",
        {"ok": True}, site.plane._audit_mac_key,
    )  # fmt: skip
    site.engine = site.make_engine(pinning_check=pinning.pinning_check)
    site.applied("alice", "console.session", *setop("/console/banner", "first"))
    site.set_roles({u: ["admin"] for u in ("alice", "bob", "carol", "frank")})
    path, _ = new_card(site, "dave", "04")
    capsys.readouterr()
    assert pin(site, "dave", path, second="frank") == 1
    assert "do not make a record the kernel accepts" in capsys.readouterr().err
    assert not (site.store / "operators" / "dave.pinning.json").exists()


def test_the_second_card_swapped_at_the_pin_prompt_is_not_sent_the_pin(
    live, monkeypatch, capsys
):
    from tests.test_card_gates import swap_at_the_prompt

    path, _ = new_card(live, "dave", "04")
    logins = _count_logins(monkeypatch)
    swap_at_the_prompt(monkeypatch, live.key_ids["carol"], "Second")
    assert pin(live, "dave", path) == 1
    assert len(logins) == 1  # the first admin's; carol's card was not sent one
    assert "not the one that was checked" in capsys.readouterr().err
    assert not (live.store / "operators" / "dave.json").exists()


def test_a_card_check_that_did_not_prove_possession_is_no_proof(live):
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    log(live, "operator_pinned", "erin", {"name": "Erin", "fingerprint": fp})
    log(live, "operator_card_checked", "erin", {
        "fingerprint": fp, "possession": "not checked",
    })  # fmt: skip
    assert not pinning.View(live.store).possession_checked("erin", fp)


def test_a_signer_whose_certificate_did_not_cover_the_time_is_refused_by_the_dates(
    live, monkeypatch
):
    fp = make_pinned(live)
    record, _ = pinning.read_record(live.store, "pin", "dave")
    monkeypatch.setattr(
        pinning, "_moment", lambda text: datetime(2100, 1, 1, tzinfo=timezone.utc)
    )
    with pytest.raises(pinning.PinningError, match="out of date"):
        pinning.verify_record(
            live.store, record, "pin", "dave", fp, pinning.View(live.store)
        )


def test_an_unreadable_version_pointer_counts_as_a_console(site, monkeypatch):
    def broken(store):
        raise cs.SettingsError("no")

    monkeypatch.setattr(cs, "read_pointer", broken)
    assert pinning.console_exists(site.store)


# -- the refusals of a record that is forged or damaged -------------------------------------------


def made(live, signers=("alice", "bob")):
    """erin, her certificate's fingerprint and a record of her pin signed by
    signers, read back as the kernel reads it."""
    live.add_operator("erin", "05")
    fp = live.fingerprints["erin"]
    forge(live, "pin", "erin", fp, list(signers), entry=False)
    record, _ = pinning.read_record(live.store, "pin", "erin")
    return fp, record


def verdict(live, record, fp, user="erin", kind="pin", **kw):
    """The reason verify_record refuses record for this subject."""
    with pytest.raises(pinning.PinningError) as caught:
        pinning.verify_record(
            live.store, record, kind, user, fp, pinning.View(live.store), **kw
        )
    return str(caught.value)


def test_a_record_is_accepted_by_verify_record_before_it_is_damaged(live):
    fp, record = made(live)
    pinning.verify_record(
        live.store, record, "pin", "erin", fp, pinning.View(live.store)
    )


@pytest.mark.parametrize(
    "when, reason",
    [(20261213, "a time is not text"), ("last tuesday", "a time is not valid")],
)
def test_a_signature_whose_time_is_not_a_time_is_refused(live, when, reason):
    fp, record = made(live)
    record["signatures"][0]["signed_at"] = when
    assert verdict(live, record, fp) == reason


def test_a_record_that_grew_past_the_size_limit_while_it_was_read_is_refused(
    live, monkeypatch
):
    made(live)
    data = pinning.record_path(live.store, "pin", "erin").read_bytes()
    data += b" " * pinning.MAX_RECORD_BYTES
    monkeypatch.setattr(pinning.cs, "read_regular", lambda path, limit: data)
    with pytest.raises(pinning.PinningError, match="the record is too large"):
        pinning.read_record(live.store, "pin", "erin")


@pytest.mark.parametrize(
    "junk",
    [b"this is not json", b"[" * 8000, b""],
    ids=["text", "nested too deep", "empty"],
)
def test_a_record_file_that_is_not_json_is_refused(live, junk):
    made(live)
    pinning.record_path(live.store, "pin", "erin").write_bytes(junk)
    with pytest.raises(pinning.PinningError, match="the record is not JSON"):
        pinning.read_record(live.store, "pin", "erin")


@pytest.mark.parametrize("field", ["subject_user", "subject_fingerprint"])
def test_a_record_made_for_another_subject_is_refused_by_verify_record(live, field):
    fp, record = made(live)
    record[field] = "mallory" if field == "subject_user" else "f" * 64
    assert verdict(live, record, fp) == "the record is for another subject"


@pytest.mark.parametrize("damage", ["missing", "not json", "wrong digits"])
def test_a_record_is_refused_when_the_node_id_does_not_read(live, damage):
    fp, record = made(live)
    node = live.store / "node.json"
    if damage == "missing":
        node.unlink()
    elif damage == "not json":
        node.write_bytes(b"{")
    else:
        node.write_bytes(b'{"version": 1, "node": "xyz"}')
    assert verdict(live, record, fp) == "the node id does not read"


def weak_operator(live, user="weak"):
    """An operator whose pinned certificate holds a 1024-bit RSA key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, user)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    fp = cert.fingerprint(hashes.SHA256()).hex()
    operators = live.store / "operators"
    (operators / f"{user}.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    (operators / f"{user}.json").write_bytes(identity_bytes(user, "Weak", fp))
    return fp


def test_a_signer_whose_pinned_key_is_too_weak_is_refused(live):
    fp, record = made(live)
    weak_operator(live)
    record["signatures"][0] = {
        **record["signatures"][0],
        "user": "weak",
        "signature": "00",
    }
    assert verdict(live, record, fp) == "a signer's key is not accepted"


@pytest.mark.parametrize("signature", ["zz", "00", "a" * 128])
def test_a_signature_that_does_not_verify_is_refused(live, signature):
    fp, record = made(live)
    record["signatures"][0]["signature"] = signature
    assert verdict(live, record, fp) == "a signature does not verify"


def test_a_signature_over_another_record_does_not_verify_for_this_one(live):
    fp, record = made(live)
    record["signatures"][0]["nonce"] = "0" * 32
    assert verdict(live, record, fp) == "a signature does not verify"


@pytest.mark.parametrize("change", ["another certificate", "no identity"])
def test_a_card_whose_identity_is_not_the_pinned_one_is_refused(live, change):
    fp = make_pinned(live)
    operators = live.store / "operators"
    if change == "no identity":
        (operators / "dave.json").unlink()
    else:
        _, other = new_card(live, "spare", "08")
        (operators / "spare.pem").write_bytes(
            (live.tmp_path / "spare.pem").read_bytes()
        )
        (operators / "dave.json").write_bytes(identity_bytes("dave", "Dave", other))
    assert pinning.View(live.store).possession_checked("dave", fp)
    assert refusal(live, "dave", fp) == "the identity is not the pinned one"
    assert pinning.pinning_check(live.store, "dave", fp) == "pinning"
