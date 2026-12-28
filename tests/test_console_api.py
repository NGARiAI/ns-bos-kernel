"""The console API (docs/CONSOLE_API.md): the socket and who may connect, the
hello, sessions made from a certificate the console presents, the roles of the
read methods, the folded entries and the refusals that fail closed."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from console_site import BANNER, BIND, CONSOLE_PID, CONSOLE_UID, USERS, ConsoleSite
from trust_pki import CA, new_key, pem

from core.kernel import api_service, console_api
from core.kernel.data_plane import console_settings as cs

ROOT = Path(__file__).resolve().parent.parent
NOBODY = 65534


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


def sessions_of(site):
    return {s.identity.user: s for s in site.service.table.sessions()}


def flush_reads(site, seconds=61):
    site.clock.advance(seconds)
    assert site.service.flush()


def governed(site) -> dict:
    """The files that hold governed state, by content."""
    found = {}
    for part in ("console", "changes", "operators", "roles.json", "api_policy.json"):
        base = site.store / part
        paths = [base] if base.is_file() else sorted(base.rglob("*"))
        for path in paths:
            if path.is_file() and path.name not in ("current.lock", ".lock"):
                found[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


# -- the socket and who may connect ---------------------------------------------------------


def test_the_console_socket_is_0660_in_its_group_in_a_0710_directory(site):
    site.serve()
    run = site.tmp_path / "run" / "console"
    folder, sock = os.stat(run), os.stat(run / "kernel.sock")
    assert stat.S_IMODE(folder.st_mode) == 0o710 and folder.st_gid == os.getegid()
    assert stat.S_ISSOCK(sock.st_mode) and stat.S_IMODE(sock.st_mode) == 0o660
    assert sock.st_gid == os.getegid() and sock.st_uid == os.geteuid()


def test_a_directory_with_the_wrong_mode_or_owner_is_not_taken(site, monkeypatch):
    run = site.tmp_path / "run" / "console"
    run.mkdir(mode=0o755)
    os.chmod(run, 0o755)
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "directory mode"
    assert not (run / "kernel.sock").exists()


def test_the_group_must_be_named_and_exist(site, monkeypatch):
    monkeypatch.delenv("NGARI_CONSOLE_GROUP")
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "group unset"
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", "no-such-group-here")
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "group unknown"
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", "99999999999")
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "group unknown"


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o702])
def test_a_directory_above_the_socket_that_others_can_write_is_refused(
    site, mode, monkeypatch
):
    above = site.tmp_path / "above"
    above.mkdir()
    os.chmod(above, mode)
    monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", str(above / "console"))
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "directory mode"


def test_a_sticky_directory_above_the_socket_passes_and_a_link_does_not(
    site, monkeypatch
):
    above = site.tmp_path / "sticky"
    above.mkdir()
    os.chmod(above, 0o1777)
    monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", str(above / "console"))
    site.serve()
    site.stop()
    link = site.tmp_path / "link"
    link.symlink_to(site.tmp_path / "run")
    monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", str(link / "console"))
    with pytest.raises(console_api.ConsoleApiError):
        site.serve()


@pytest.mark.parametrize("path", ["relative/dir", "/a/../b", "/./b", "/"])
def test_a_run_directory_that_is_not_a_plain_absolute_path_is_refused(
    site, monkeypatch, path
):
    monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", path)
    with pytest.raises(console_api.ConsoleApiError):
        site.serve()


def test_the_check_of_a_parent_names_who_may_own_and_write_it():
    me = os.geteuid()

    def info(mode, uid):
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    console_api.check_parent(info(stat.S_IFDIR | 0o755, 0), me)
    console_api.check_parent(info(stat.S_IFDIR | 0o755, me), me)
    console_api.check_parent(info(stat.S_IFDIR | 0o1777, 0), me)
    for bad, reason in (
        (info(stat.S_IFDIR | 0o755, me + 1000), "directory owner"),
        (info(stat.S_IFREG | 0o755, me), "directory owner"),
        (info(stat.S_IFDIR | 0o775, me), "directory mode"),
        (info(stat.S_IFDIR | 0o757, me), "directory mode"),
        (info(stat.S_IFDIR | 0o1777, me + 1000), "directory owner"),
    ):
        with pytest.raises(console_api.ConsoleApiError) as caught:
            console_api.check_parent(bad, me)
        assert caught.value.reason == reason


def test_a_uid_without_the_console_group_is_refused_before_its_request_is_read(live):
    for uid in (0, os.geteuid(), 31337):
        live.peer = (CONSOLE_PID, uid)
        reply = live.raw("console_hello", {"junk": 1})
        assert reply == {"ok": False, "error": "refused", "test_mode": False}
    live.peer = (CONSOLE_PID, CONSOLE_UID)
    assert live.service.allowed == [CONSOLE_UID]
    # Nothing was read: a peer that sends nothing gets its refusal at once.
    live.peer = (CONSOLE_PID, 31337)
    from core.kernel.api_client import connect_under

    dir_fd = os.open(live.tmp_path / "run" / "console", os.O_RDONLY | os.O_DIRECTORY)
    with connect_under(dir_fd, "kernel.sock", 5) as conn:
        os.close(dir_fd)
        conn.settimeout(5)
        head = conn.recv(4)
        assert len(head) == 4
        assert json.loads(conn.recv(int.from_bytes(head, "big")))["ok"] is False
    live.service.flush(force=True)
    refused = live.entries("console_refused")
    assert {e["details"]["reason"] for e in refused} == {"uid not allowed"}
    assert sum(e["details"]["count"] for e in refused) == 4


def test_a_peer_with_no_credentials_is_refused(live, monkeypatch):
    monkeypatch.setattr(console_api, "peer_credentials", lambda conn: None)
    assert live.raw("console_hello", {}) == {
        "ok": False,
        "error": "refused",
        "test_mode": False,
    }
    live.service.flush(force=True)
    assert live.entries("console_refused")[-1]["details"]["reason"] == "no credentials"


def test_the_console_group_cannot_go_to_uid_0_or_the_kernels_own_uid():
    def policy(uid, groups):
        data = {"version": 1, "clients": [{"uid": uid, "groups": groups}]}
        return json.dumps(data).encode()

    for uid in (0, 1000):
        with pytest.raises(api_service.ApiServiceError) as caught:
            api_service.parse_policy(policy(uid, ["console"]), 1000)
        assert caught.value.reason == "policy console uid"
    assert api_service.parse_policy(policy(1001, ["console"]), 1000) == {
        1001: frozenset({"console"})
    }
    # A policy read for no particular kernel user still refuses uid 0.
    with pytest.raises(api_service.ApiServiceError):
        api_service.parse_policy(policy(0, ["console"]))


def test_a_console_uid_with_another_group_is_refused_at_load(tmp_path):
    for other in ("read", "write", "agents", "gateway"):
        data = {"version": 1, "clients": [{"uid": 4000, "groups": ["console", other]}]}
        with pytest.raises(api_service.ApiServiceError) as caught:
            api_service.parse_policy(json.dumps(data).encode(), 1000)
        assert caught.value.reason == "policy console groups"
    folder = tmp_path / "store"
    folder.mkdir(mode=0o700)
    path = folder / "api_policy.json"
    path.write_text(json.dumps(data))
    path.chmod(0o600)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(api_service.ApiServiceError) as caught:
            api_service.load_policy(fd, os.geteuid())
    finally:
        os.close(fd)
    assert caught.value.reason == "policy console groups"


def test_a_policy_that_gives_the_console_group_to_a_bad_uid_stops_the_service(site):
    path = site.store / "api_policy.json"
    data = {"version": 1, "clients": [{"uid": 4000, "groups": ["console", "read"]}]}
    path.write_text(json.dumps(data))
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "policy console groups"


def test_with_no_policy_file_nobody_reaches_the_console_socket(site):
    (site.store / "api_policy.json").unlink()
    site.serve()
    assert site.service.allowed == []
    assert site.raw("console_hello", {}) == {
        "ok": False,
        "error": "refused",
        "test_mode": False,
    }


def test_the_console_group_holds_no_api_method_and_no_api_group_holds_a_console_method():
    assert "console" in api_service.GROUPS
    assert "console" not in set(api_service.METHODS.values())
    assert not set(api_service.METHODS) & set(console_api.METHODS)
    for name, spec in console_api.METHODS.items():
        assert spec.role not in api_service.GROUPS, name


# -- the method table -------------------------------------------------------------------------


def test_every_console_method_names_its_least_role():
    assert set(console_api.CONSOLE_METHOD_ROLES) == set(console_api.METHODS)
    allowed = {
        console_api.PROCESS, console_api.SESSION, console_api.VIEWER,
        console_api.OPERATOR, console_api.EITHER, console_api.ADMIN,
    }  # fmt: skip
    for name, role in console_api.CONSOLE_METHOD_ROLES.items():
        assert role in allowed, name
    for name, spec in console_api.METHODS.items():
        assert callable(getattr(console_api.ConsoleApiService, spec.handler)), name
    assert console_api.CONSOLE_METHOD_ROLES["sessions"] == "admin"
    assert console_api.CONSOLE_METHOD_ROLES["audit_page"] == cs.VIEWER
    for name in ("audit_verify_start", "posture_run", "evidence"):
        assert console_api.CONSOLE_METHOD_ROLES[name] == cs.OPERATOR


def test_the_phase_one_table_has_no_method_that_changes_governed_state():
    assert set(console_api.METHODS) == {
        "console_hello", "console_banner", "session_open", "session_close",
        "session_activity", "overview", "agents", "agent", "approvals",
        "audit_page", "audit_state", "audit_verify_start", "posture",
        "posture_run", "people", "models", "aibom", "evidence", "settings",
        "sessions", "change_confirm_code", "test_login",
    }  # fmt: skip
    assert console_api.STATE_CHANGING <= set(console_api.METHODS)
    text = (ROOT / "core" / "kernel" / "console_api.py").read_text()
    # The module reaches no writer of settings, roles, trust or the change
    # engine's files.
    for name in (
        "write_pointer", "write_atomic", "stage_cas", "import_crl", "write_roles",
        "file_request", "publish_mark", "apply(", "revert(", "emergency_disable",
        "set_roles", "pin_operator",
    ):  # fmt: skip
        assert name not in text, name


def test_no_console_method_takes_a_signature_or_confirms():
    import inspect

    for name, spec in console_api.METHODS.items():
        handler = getattr(console_api.ConsoleApiService, spec.handler)
        arguments = set(inspect.signature(handler).parameters)
        for word in ("signature", "sig", "confirm", "pin", "secret", "nonce", "code"):
            if name == "test_login" and word == "pin":
                continue  # the one method that takes the test PIN
            assert not any(word == a or a.startswith(f"{word}_") for a in arguments), (
                name,
                arguments,
            )
        assert "confirm" not in name.replace("change_confirm_code", "")
        assert "sign" not in name


def test_a_forged_session_cannot_change_settings_roles_or_trust(live):
    before = governed(live)
    mine = live.login("alice")
    for user in ("bob", "carol", "dave"):
        live.open(user)
    calls = [
        ("overview", {}), ("agents", {}), ("approvals", {}), ("audit_page", {}),
        ("audit_state", {}), ("posture", {}), ("people", {}), ("models", {}),
        ("aibom", {}), ("settings", {}), ("sessions", {}),
    ]  # fmt: skip
    for method, args in calls:
        live.call(method, sid=mine, **args)
    live.call("evidence", sid=mine)
    for sid in ("0" * 64, "f" * 64, mine[::-1]):
        for method, _ in calls:
            assert live.refused(method, sid=sid) in ("no session", "role")
    # A certificate that no enrolment backs opens nothing.
    stranger = CA("Other Root", "p384")
    cert = stranger.issue(new_key("p256").public_key(), cn="alice")
    import base64

    from cryptography.hazmat.primitives import serialization

    der = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    assert live.open("alice", cert_der=der)["reason"] == "not enrolled"
    # Methods that are not in the table do nothing.
    for method in (
        "change_apply", "change_draft", "change_revert", "change_cancel",
        "console_enable", "set_roles", "import_crl", "confirm", "sign",
        "get_status", "store_data",
    ):  # fmt: skip
        assert live.raw(method, {"sid": mine})["error"] == "unknown method"
    live.service.flush(force=True)
    assert governed(live) == before


def test_a_forged_session_cannot_confirm_a_change(live):
    live.login("alice")
    sid = live.login("bob")
    assert live.refused("change_confirm_code", sid=sid, change="a" * 16) == (
        "not pending"
    )
    for word in ("confirm", "change_confirm", "changes_confirm", "confirm_change"):
        assert (
            live.raw(word, {"sid": sid, "code": "0" * 8})["error"] == "unknown method"
        )
    live.service.flush(force=True)
    assert not live.entries("change_confirmed", "change_confirm_signed")
    assert not list((live.store / "changes" / "confirms").glob("*"))


# -- hello ----------------------------------------------------------------------------------


def test_a_call_from_a_pid_that_did_not_say_hello_is_refused(site):
    site.serve()
    assert site.refused("console_banner") == "not hello"
    assert site.refused("session_open", cert_der="", source="127.0.0.1") == "not hello"
    site.hello()
    assert site.ok("console_banner")["banner"] == BANNER
    sid = site.login("alice")
    # Another process of the same uid is refused until it says hello.
    site.peer = (CONSOLE_PID + 1, CONSOLE_UID)
    assert site.refused("overview", sid=sid) == "not hello"
    assert site.refused("console_banner") == "not hello"
    site.hello()
    assert site.refused("overview", sid=sid) == "session ended"
    site.peer = (CONSOLE_PID, CONSOLE_UID)
    assert site.refused("overview", sid=sid) == "not hello"


def test_a_new_hello_ends_the_sessions_of_the_old_pid_and_records_both(live):
    sid = live.login("alice")
    second = live.login("bob")
    live.peer = (CONSOLE_PID + 5, CONSOLE_UID)
    live.hello()
    live.service.flush(force=True)
    closed = live.entries("console_session_closed")
    assert sorted(e["details"]["reason"] for e in closed) == ["console exit"] * 2
    stopped = live.entries("console_stopped")
    assert stopped[-1]["details"] == {"console_pid": CONSOLE_PID, "reason": "replaced"}
    started = live.entries("console_started")
    assert [e["details"]["console_pid"] for e in started] == [
        CONSOLE_PID,
        CONSOLE_PID + 5,
    ]
    assert started[0]["details"]["console_uid"] == CONSOLE_UID
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.refused("overview", sid=second) == "session ended"


def test_a_second_hello_from_the_same_pid_writes_nothing_new(live):
    live.hello()
    live.hello()
    assert len(live.entries("console_started")) == 1


def test_a_hello_that_cannot_be_recorded_is_refused_and_leaves_no_peer(
    site, monkeypatch
):
    site.serve()
    real = site.kernel._changes_audit

    def failing(*args):
        raise OSError("disk full")

    monkeypatch.setattr(site.kernel, "_changes_audit", failing)
    reply = site.raw(
        "console_hello",
        {"version": "1", "bind": BIND, "tls": {"library": "x", "providers": []}},
    )
    assert reply["reason"] == "not recorded"
    monkeypatch.setattr(site.kernel, "_changes_audit", real)
    assert site.refused("console_banner") == "not hello"


def test_a_console_that_takes_over_a_process_id_is_a_new_hello(site, monkeypatch):
    site.serve()
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 111)
    site.hello()
    sid = site.login("alice")
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 222)
    site.hello()
    assert site.refused("overview", sid=sid) in ("session ended", "no session")
    site.service.flush(force=True)
    assert len(site.entries("console_started")) == 2
    assert [e["details"]["reason"] for e in site.entries("console_stopped")] == [
        "replaced"
    ]


def test_a_start_time_that_cannot_be_read_is_not_a_new_console(site, monkeypatch):
    site.serve()
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 111)
    site.hello()
    sid = site.login("alice")
    monkeypatch.setattr(console_api, "_start_time", lambda pid: None)
    site.hello()
    site.ok("overview", sid=sid)  # the session stands
    site.service.flush(force=True)
    assert len(site.entries("console_started")) == 1
    assert site.entries("console_stopped") == []
    # and the stored start time is kept: the next good read is the same process
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 111)
    site.hello()
    site.ok("overview", sid=sid)
    site.service.flush(force=True)
    assert len(site.entries("console_started")) == 1
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 333)
    site.hello()
    assert len(site.entries("console_started")) == 2


def test_a_start_time_stored_as_none_is_filled_in_by_the_next_good_read(
    site, monkeypatch
):
    site.serve()
    monkeypatch.setattr(console_api, "_start_time", lambda pid: None)
    site.hello()
    sid = site.login("alice")
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 111)
    site.hello()
    site.ok("overview", sid=sid)
    assert site.service._peer.started == 111
    site.service.flush(force=True)
    assert len(site.entries("console_started")) == 1
    monkeypatch.setattr(console_api, "_start_time", lambda pid: 222)
    site.hello()
    assert len(site.entries("console_started")) == 2


def test_the_start_time_of_a_process_is_read_from_proc():
    assert isinstance(console_api._start_time(os.getpid()), int)
    assert console_api._start_time(2**30) is None


def test_a_hello_records_the_manifest_digest_and_returns_what_it_recorded(site):
    site.serve()
    digest = "cd" * 32
    args = {
        "version": "1", "bind": BIND, "tls": {"library": "x", "providers": []},
        "asset_manifest_sha256": digest,
    }  # fmt: skip
    reply = site.raw("console_hello", args)
    assert reply["result"]["asset_manifest_sha256"] is None  # the pin: no setting
    assert reply["result"]["asset_manifest_sha256_recorded"] == digest
    site.service.flush(force=True)
    assert (
        site.entries("console_started")[-1]["details"]["asset_manifest_sha256"]
        == digest
    )
    # a refresh by the same process is not recorded again and returns the record
    again = site.raw("console_hello", {**args, "asset_manifest_sha256": "ef" * 32})
    assert again["result"]["asset_manifest_sha256_recorded"] == digest
    assert len(site.entries("console_started")) == 1


def test_a_hello_without_a_manifest_digest_records_none(site):
    site.serve()
    reply = site.raw(
        "console_hello",
        {"version": "1", "bind": BIND, "tls": {"library": "x", "providers": []}},
    )
    assert reply["result"]["asset_manifest_sha256_recorded"] is None
    site.service.flush(force=True)
    assert (
        site.entries("console_started")[-1]["details"]["asset_manifest_sha256"] is None
    )


@pytest.mark.parametrize("digest", ["AB" * 32, "ab" * 31, "g" * 64, 5, "", ["ab" * 32]])
def test_a_manifest_digest_that_is_not_64_lowercase_hex_is_a_bad_request(site, digest):
    site.serve()
    reply = site.raw(
        "console_hello",
        {
            "version": "1", "bind": BIND, "tls": {"library": "x", "providers": []},
            "asset_manifest_sha256": digest,
        },
    )  # fmt: skip
    assert reply["error"] == "bad request"
    assert site.entries("console_started") == []


def test_a_hello_with_another_bind_is_refused_bind_mismatch(site):
    site.serve()
    other = {**BIND, "port": 9444}
    reply = site.raw(
        "console_hello",
        {"version": "1", "bind": other, "tls": {"library": "x", "providers": []}},
    )
    assert reply["reason"] == "bind mismatch"
    assert site.refused("console_banner") == "not hello"


@pytest.mark.parametrize(
    "args",
    [
        {"version": 1, "bind": BIND, "tls": {"library": "x", "providers": []}},
        {
            "version": "1",
            "bind": {"interface": "lo"},
            "tls": {"library": "x", "providers": []},
        },
        {"version": "1", "bind": BIND, "tls": {"library": "x"}},
        {"version": "1", "bind": BIND, "tls": {"library": "x", "providers": "no"}},
        {
            "version": "1",
            "bind": {**BIND, "port": "9443"},
            "tls": {"library": "x", "providers": []},
        },
        {"version": "1" * 40, "bind": BIND, "tls": {"library": "x", "providers": []}},
        {"version": "1", "bind": BIND},
    ],
)
def test_a_hello_with_arguments_that_are_not_the_methods_is_a_bad_request(site, args):
    site.serve()
    assert site.raw("console_hello", args)["error"] == "bad request"
    site.service.flush(force=True)
    assert {e["details"]["reason"] for e in site.entries("console_refused")} == {
        "bad request"
    }


def test_the_hello_tells_the_console_what_it_needs(live):
    reply = live.hello()
    assert reply["enabled"] is True and reply["bind"] == BIND
    assert reply["session"] == {
        "idle_seconds": 300, "warning_seconds": 60, "lifetime_seconds": 28800,
        "max_per_operator": 2, "max_total": 8, "tls12_for_rsa_cards": False,
    }  # fmt: skip
    assert reply["test_login"] is False and reply["config_version"] == live.version
    assert [c["sha256"] for c in reply["cas"]] == [live.ca.sha]
    assert reply["cas"][0]["pem"].startswith("-----BEGIN CERTIFICATE-----")
    (crl,) = reply["crls"]
    assert crl["fresh"] is True and crl["pem"].startswith("-----BEGIN X509 CRL-----")
    banner = live.ok("console_banner")
    assert banner == {
        "banner": BANNER,
        "banner_sha256": hashlib.sha256(BANNER.encode()).hexdigest(),
        "marking": "CUI",
        "test_login": False,
        "test_expires_at": None,
    }


def test_an_unknown_method_and_a_wrong_argument_list_are_refused_with_words(live):
    assert live.raw("no_such_method", {})["error"] == "unknown method"
    assert live.raw("overview", {"sid": "0" * 64, "extra": 1})["error"] == "bad request"
    assert live.raw("overview", {})["error"] == "bad request"
    assert live.raw("overview", {"sid": 5})["error"] == "bad request"
    assert live.raw("overview", {"sid": "g" * 64})["error"] == "bad request"
    assert (
        live.raw("overview", {"sid": "0" * 64, "poll": "yes"})["error"] == "bad request"
    )


# -- sessions -------------------------------------------------------------------------------


def test_a_session_is_made_from_an_enrolled_certificate_and_recorded(live):
    reply = live.open("alice")["result"]
    assert reply["user"] == "alice" and reply["roles"] == ["console-operator"]
    assert reply["admin"] is True and reply["idle_seconds"] == 300
    assert reply["test_mode"] is False and len(reply["sid"]) == 64
    (entry,) = live.entries("console_session_opened")
    assert entry["actor"] == "alice" and entry["resource"] == "alice"
    details = entry["details"]
    assert details["session"] == reply["sid"][:16] and "sid" not in details
    assert details["fingerprint"] == live.fingerprints["alice"]
    assert details["factor"] == "card" and details["source"] == "127.0.0.1"
    assert details["console_uid"] == CONSOLE_UID and details["tls_version"] == "TLSv1.3"
    assert details["banner_sha256"] == hashlib.sha256(BANNER.encode()).hexdigest()
    assert reply["sid"] not in json.dumps(live.entries())


def test_session_ids_are_distinct_and_random(live):
    first, second = live.login("alice"), live.login("bob")
    assert first != second and set(first + second) <= set("0123456789abcdef")


@pytest.mark.parametrize(
    "change, reason",
    [
        ({"source": "not an address"}, "source"),
        ({"source": "8.8.8.8"}, "source"),
        ({"source": "::1"}, None),
        ({"source": "x" * 80}, "bad request"),
    ],
)
def test_the_source_must_be_a_loopback_address_when_nothing_is_allowed(
    live, change, reason
):
    reply = live.open("alice", **change)
    if reason is None:
        assert reply["ok"] is True
    elif reason == "bad request":
        assert reply["error"] == reason
    else:
        assert reply["reason"] == reason


def test_a_source_in_the_allowlist_is_served_and_one_outside_is_not(live):
    live.change(allow=["192.0.2.0/24"])
    assert live.open("alice", source="192.0.2.9")["ok"] is True
    assert live.open("bob", source="192.0.3.9")["reason"] == "source"
    assert live.open("bob", source="127.0.0.1")["reason"] == "source"


def test_a_banner_hash_that_is_not_the_banners_is_a_bad_request(live):
    assert live.open("alice", banner_sha256="0" * 64)["error"] == "bad request"
    assert live.entries("console_session_opened") == []


def test_no_banner_means_no_session(live):
    live.change(banner=None)
    assert live.open("alice")["reason"] == "console off"
    assert live.refused("console_banner") == "console off"


@pytest.mark.parametrize("cert", ["", "!!!", "QUJD", "A" * 40000, 5, None])
def test_a_certificate_that_is_not_one_is_not_enrolled(live, cert):
    assert live.open("alice", cert_der=cert)["reason"] == "not enrolled"


def test_a_certificate_with_bytes_after_it_is_not_enrolled(live):
    import base64

    from cryptography.hazmat.primitives import serialization

    der = live.certs["alice"].public_bytes(serialization.Encoding.DER) + b"\x00"
    assert live.open("alice", cert_der=base64.b64encode(der).decode())["reason"] == (
        "not enrolled"
    )


def test_a_certificate_is_checked_by_its_own_hash_not_by_what_the_console_says(live):
    # The console names no fingerprint: the kernel hashes the bytes it is given.
    reply = live.open("alice", fingerprint=live.fingerprints["bob"])
    assert reply["error"] == "bad request"


def test_an_enrolled_but_unnamed_certificate_is_refused(live):
    (live.store / "operators" / "bob.json").unlink()
    assert live.open("bob")["reason"] == "not named"


def test_a_pinned_certificate_from_outside_the_bundle_is_refused_chain(live):
    other = CA("Other Root", "p384")
    cert = other.issue(new_key("p256").public_key(), cn="bob")
    from core.kernel.data_plane import console_trust, operator_auth

    fp = console_trust.sha256_of(cert)
    (live.store / "operators" / "bob.pem").write_bytes(pem(cert))
    (live.store / "operators" / "bob.json").write_bytes(
        operator_auth.identity_bytes("bob", "Bob", fp, None)
    )
    live.certs["bob"] = cert
    assert live.open("bob")["reason"] == "chain"


def test_an_expired_certificate_is_refused_certificate_dates(live):
    live.clock.wall_value += 40 * 86400
    assert live.open("alice")["reason"] == "certificate dates"


def test_a_revoked_certificate_is_refused_and_ends_its_session_at_the_next_call(live):
    sid = live.login("alice")
    bob = live.login("bob")
    live.import_crl(number=2, revoked=[live.certs["alice"].serial_number])
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.ok("overview", sid=bob)
    live.service.flush(force=True)
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "revoked"
    assert live.open("alice")["reason"] == "revoked"


def test_stale_or_missing_revocation_data_refuses_every_open(live):
    live.clock.wall_value += 4 * 86400
    assert live.open("alice")["reason"] in ("revocation stale", "certificate dates")
    for path in (live.store / "console" / "trust" / "crls").glob("*.crl"):
        path.unlink()
    assert live.open("alice")["reason"] in ("revocation missing", "certificate dates")


def test_an_operator_with_no_console_role_cannot_open_a_session(live):
    live.change(roles={"alice": ["console-operator"]})
    assert live.open("bob")["reason"] == "no console role"
    assert live.open("alice")["ok"] is True


def test_an_enrolment_with_no_possession_on_record_cannot_open_a_session(site):
    log = site.store / "audit" / "sovereign_audit.log"
    kept = [
        line
        for line in log.read_text().splitlines()
        if not ('"operator_pinned"' in line and '"bob"' in line)
    ]
    log.write_text("\n".join(kept) + "\n")
    site.serve()
    site.hello()
    assert site.open("bob")["reason"] in ("enrolment unchecked", "no console role")
    site.log(
        "operator_pinned",
        "bob",
        {"name": "Bob", "fingerprint": site.fingerprints["bob"]},
    )
    assert site.open("bob")["reason"] in ("enrolment unchecked", "no console role")


def test_the_clock_refuses_an_open_but_not_a_session_that_is_open(live):
    sid = live.login("alice")
    live.clock.wall_value -= 1000
    reason = live.open("bob")["reason"]
    assert reason == "clock"
    assert live.ok("overview", sid=sid)


def test_a_session_open_that_cannot_be_recorded_is_refused_not_recorded(
    live, monkeypatch
):
    def failing(*args):
        raise OSError("disk full")

    monkeypatch.setattr(live.kernel, "_changes_audit", failing)
    assert live.open("alice")["reason"] == "not recorded"
    assert live.service.table.sessions() == []


def test_the_caps_per_operator_and_in_all_are_the_settings(live):
    live.login("alice")
    live.login("alice")
    assert live.open("alice")["reason"] == "busy"
    live.change(session={"max_per_operator": 1, "max_total": 4})
    assert live.open("bob")["ok"] is True
    assert live.open("carol")["ok"] is True
    assert live.open("dave")["reason"] == "busy"


def test_the_total_cap_counts_every_operator(live):
    live.change(session={"max_per_operator": 4, "max_total": 2})
    live.login("alice")
    live.login("bob")
    assert live.open("carol")["reason"] == "busy"


def test_a_closed_session_gives_its_place_back(live):
    live.change(session={"max_per_operator": 1, "max_total": 8})
    sid = live.login("alice")
    assert live.open("alice")["reason"] == "busy"
    live.ok("session_close", sid=sid, reason="logout")
    assert live.open("alice")["ok"] is True


def test_session_close_records_its_reason_and_the_calls_made(live):
    sid = live.login("alice")
    live.ok("overview", sid=sid)
    live.ok("audit_state", sid=sid)
    assert live.call("session_close", sid=sid, reason="logout")["ok"] is True
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "logout" and closed["details"]["calls"] == 3
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.refused("overview", sid="1" * 64) == "no session"


@pytest.mark.parametrize(
    "reason", ["idle", "revoked", "other", "", 5, None, "replaced", "superseded"]
)
def test_the_console_may_close_a_session_only_for_its_own_reasons(live, reason):
    sid = live.login("alice")
    assert live.call("session_close", sid=sid, reason=reason)["error"] == "bad request"
    assert live.ok("overview", sid=sid)
    for good in ("certificate changed", "console exit", "logout"):
        again = live.login("bob") if good == "console exit" else live.login("carol")
        assert live.call("session_close", sid=again, reason=good)["ok"] is True


# -- time ------------------------------------------------------------------------------------


def test_the_idle_time_ends_a_session_and_records_idle(live):
    sid = live.login("alice")
    live.clock.advance(299)
    assert live.ok("overview", sid=sid)
    live.clock.advance(300)
    assert live.refused("overview", sid=sid) == "session ended"
    live.service.flush(force=True)
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "idle"


def test_a_poll_does_not_reset_the_idle_time_and_a_user_action_does(live):
    sid = live.login("alice")
    live.clock.advance(200)
    assert live.ok("overview", sid=sid, poll=True)
    live.clock.advance(150)
    assert live.refused("overview", sid=sid, poll=True) == "session ended"
    sid = live.login("bob")
    live.clock.advance(200)
    assert live.ok("session_activity", sid=sid)["idle_seconds"] == 300
    live.clock.advance(200)
    assert live.ok("overview", sid=sid)


def test_the_absolute_lifetime_ends_a_session(live):
    sid = live.login("alice")
    for _ in range(120):
        live.clock.advance(290)
        if live.call("overview", sid=sid)["ok"] is False:
            break
    else:
        pytest.fail("the session never ended")
    assert live.clock.mono_value - 1000 >= 28800 - 290
    live.service.flush(force=True)
    (closed,) = live.entries("console_session_closed")
    assert closed["details"]["reason"] == "lifetime"


def test_a_lower_idle_setting_applies_to_a_session_that_is_open(live):
    sid = live.login("alice")
    live.change(session={"idle_seconds": 60})
    live.clock.advance(61)
    assert live.refused("overview", sid=sid) == "session ended"


def test_a_session_that_nobody_calls_is_ended_by_the_sweep(live):
    live.login("alice")
    live.clock.advance(400)
    live.service.tick()
    assert live.service.table.sessions() == []
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == "idle"


def test_role_removal_ends_the_session_at_its_next_call(live):
    sid = live.login("alice")
    other = live.login("dave")
    live.change(roles={"dave": ["console-operator", "console-viewer"]})
    assert live.refused("overview", sid=sid) == "session ended"
    assert live.ok("overview", sid=other)
    live.service.flush(force=True)
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == "role"


def test_a_role_change_is_seen_within_the_cache_at_once(live):
    sid = live.login("carol")
    assert live.refused("posture_run", sid=sid) == "role"
    live.change(
        roles={
            **live.current()["roles"],
            "carol": ["console-approver", "console-operator"],
        }
    )
    assert live.ok("posture_run", sid=sid)


def test_a_verdict_is_kept_for_two_seconds_unless_a_file_changes(live):
    sid = live.login("alice")
    calls = []
    real = console_api_identity()

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    import data_plane.console_sessions as flat

    flat_identity = flat.identity_check
    flat.identity_check = counting
    try:
        for _ in range(3):
            live.ok("audit_state", sid=sid)
        assert len(calls) == 0
        live.clock.advance(3)
        live.ok("audit_state", sid=sid)
        live.ok("audit_state", sid=sid)
        assert len(calls) == 1
    finally:
        flat.identity_check = flat_identity


def console_api_identity():
    import data_plane.console_sessions as flat

    return flat.identity_check


def test_a_session_whose_certificate_file_is_removed_ends_at_the_next_call(live):
    sid = live.login("bob")
    (live.store / "operators" / "bob.pem").unlink()
    assert live.refused("overview", sid=sid) == "session ended"


def test_the_console_being_turned_off_refuses_every_call(live):
    sid = live.login("alice")
    live.change(enabled=False)
    assert live.refused("overview", sid=sid) == "console off"
    assert live.refused("console_banner") == "console off"
    live.change(enabled=True)
    assert live.ok("overview", sid=sid)


def test_a_held_console_refuses_every_call(live, monkeypatch):
    sid = live.login("alice")
    monkeypatch.setattr(live.kernel._changes, "held", lambda: True)
    assert live.refused("overview", sid=sid) == "held"
    assert live.refused("console_banner") == "held"
    assert (
        live.raw(
            "console_hello",
            {"version": "1", "bind": BIND, "tls": {"library": "x", "providers": []}},
        )["reason"]
        == "held"
    )


def test_a_hold_that_cannot_be_read_is_a_hold(live, monkeypatch):
    def broken():
        raise OSError("no")

    monkeypatch.setattr(live.kernel._changes, "held", broken)
    assert live.refused("console_banner") == "held"


def test_a_settings_version_that_does_not_read_is_an_off_console(live):
    sid = live.login("alice")
    path = cs.version_path(live.store, live.version)
    path.write_text(path.read_text().replace("true", "false"))
    live.service.table._settings_seen = None
    assert live.refused("overview", sid=sid) == "console off"


# -- roles ------------------------------------------------------------------------------------


def test_a_viewer_cannot_call_an_operator_method(live):
    viewer = live.login("bob")
    approver = live.login("carol")
    for sid in (viewer, approver):
        for method in ("audit_verify_start", "posture_run", "evidence"):
            assert live.refused(method, sid=sid) == "role"
        assert live.refused("sessions", sid=sid) == "role"
        assert live.ok("overview", sid=sid)
    assert not live.entries("console_export")


def test_an_operator_who_is_not_admin_cannot_list_sessions_and_an_admin_can(live):
    assert live.refused("sessions", sid=live.login("dave")) == "role"
    sid = live.login("alice")
    listed = live.ok("sessions", sid=sid)["sessions"]
    assert [s["user"] for s in listed] == ["dave", "alice"] or {
        s["user"] for s in listed
    } == {"dave", "alice"}
    assert all(
        set(s) == {"user", "source", "opened_at", "last_call", "factor", "session"}
        for s in listed
    )


def test_admin_comes_from_roles_json_and_is_read_again_at_each_call(live):
    sid = live.login("alice")
    assert live.ok("sessions", sid=sid)
    live.set_files_roles({})
    assert live.refused("sessions", sid=sid) == "role"
    assert live.ok("overview", sid=sid)


def test_a_refusal_of_a_role_is_counted_and_written_folded(live):
    sid = live.login("bob")
    for _ in range(3):
        live.refused("evidence", sid=sid)
    live.clock.advance(61)
    live.service.flush()
    (entry,) = live.entries("console_session_refused")
    assert entry["actor"] == "bob" and entry["resource"] == "bob"
    assert entry["details"]["reason"] == "role" and entry["details"]["count"] == 3
    assert entry["details"]["source"] == "127.0.0.1"
    assert entry["details"]["fingerprint"] == live.fingerprints["bob"]


def test_refusals_fold_by_reason_source_and_fingerprint(live):
    live.open("alice", source="8.8.8.8")
    live.open("alice", source="8.8.8.8")
    live.open("alice", source="8.8.4.4")
    live.open("bob", source="8.8.8.8")
    live.service.flush(force=True)
    found = {
        (e["details"]["source"], e["details"]["fingerprint"]): e["details"]["count"]
        for e in live.entries("console_session_refused")
    }
    assert (
        found
        == {
            ("8.8.8.8", "-"): 3,
            ("8.8.4.4", "-"): 1,
        }
        or sum(found.values()) == 4
    )


def test_a_reason_in_a_reply_is_always_on_the_list(live):
    for reason in (
        live.open("alice", source="x")["reason"],
        live.refused("overview", sid="0" * 64),
        live.refused("sessions", sid=live.login("bob")),
    ):
        assert reason in console_api.REASONS


def test_the_reasons_are_the_listed_ones():
    assert len(set(console_api.REASONS)) == len(console_api.REASONS)
    for word in (
        "console off", "not hello", "no session", "session ended", "role",
        "not enrolled", "not named", "no console role", "enrolment unchecked",
        "revoked", "revocation stale", "revocation missing", "chain",
        "certificate dates", "weak key", "idle operator", "clock", "busy", "rate",
        "not recorded", "source", "held",
    ):  # fmt: skip
        assert word in console_api.REASONS


# -- the folded entries ----------------------------------------------------------------------


def test_reads_fold_into_one_entry_per_session_per_minute(live):
    a, b = live.login("alice"), live.login("bob")
    for _ in range(3):
        live.ok("overview", sid=a)
    live.ok("audit_state", sid=a)
    live.ok("overview", sid=b)
    assert live.entries("console_reads") == []
    live.clock.advance(59)
    live.service.flush()
    assert live.entries("console_reads") == []
    live.clock.advance(2)
    live.service.flush()
    entries = live.entries("console_reads")
    assert len(entries) == 2
    by_user = {e["actor"]: e for e in entries}
    assert by_user["alice"]["details"]["counts"] == {"audit_state": 1, "overview": 3}
    assert by_user["alice"]["details"]["session"] == a[:16]
    assert by_user["bob"]["details"]["counts"] == {"overview": 1}
    assert {"first", "last"} <= set(by_user["bob"]["details"])
    assert a not in json.dumps(entries)
    live.service.flush()
    assert len(live.entries("console_reads")) == 2


def test_the_next_window_starts_with_the_next_read(live):
    sid = live.login("alice")
    live.ok("overview", sid=sid)
    live.clock.advance(61)
    live.ok("overview", sid=sid)
    live.service.flush(sid=None)
    first = live.entries("console_reads")
    assert len(first) == 1 and first[0]["details"]["counts"] == {"overview": 1}
    live.clock.advance(61)
    live.service.flush()
    assert len(live.entries("console_reads")) == 2


def test_closing_a_session_writes_its_reads_before_its_close(live):
    sid = live.login("alice")
    live.ok("overview", sid=sid)
    live.ok("session_close", sid=sid, reason="logout")
    actions = [e["action"] for e in live.entries()]
    assert actions.index("console_reads") < actions.index("console_session_closed")


def test_a_failed_flush_refuses_the_next_reads(live, monkeypatch):
    sid = live.login("alice")
    live.ok("overview", sid=sid)
    live.clock.advance(61)
    real = live.kernel._changes_audit

    def failing(*args):
        raise OSError("disk full")

    monkeypatch.setattr(live.kernel, "_changes_audit", failing)
    assert live.refused("overview", sid=sid) == "not recorded"
    assert live.refused("audit_state", sid=sid) == "not recorded"
    assert live.service._failed is True
    monkeypatch.setattr(live.kernel, "_changes_audit", real)
    assert live.ok("overview", sid=sid)
    reads = live.entries("console_reads")
    assert len(reads) == 1 and reads[0]["details"]["counts"] == {"overview": 1}
    assert live.service._failed is False


def test_a_refused_read_is_not_counted_as_a_read(live, monkeypatch):
    sid = live.login("alice")
    live.ok("approvals", sid=sid)
    live.clock.advance(61)

    def failing(*args):
        raise OSError("disk full")

    real = live.kernel._changes_audit
    monkeypatch.setattr(live.kernel, "_changes_audit", failing)
    live.refused("overview", sid=sid)
    live.refused("overview", sid=sid)
    monkeypatch.setattr(live.kernel, "_changes_audit", real)
    live.ok("audit_state", sid=sid)
    live.clock.advance(61)
    live.service.flush()
    (_, reads) = live.entries("console_reads")
    assert reads["details"]["counts"] == {"audit_state": 1}


def test_an_entry_that_fails_at_close_is_kept_and_refuses_reads_until_written(
    live, monkeypatch
):
    sid = live.login("alice")
    other = live.login("bob")
    real = live.kernel._changes_audit
    monkeypatch.setattr(
        live.kernel, "_changes_audit", lambda *a: (_ for _ in ()).throw(OSError("full"))
    )
    live.call("session_close", sid=sid, reason="logout")
    assert live.refused("overview", sid=other) == "not recorded"
    assert live.service._pending
    monkeypatch.setattr(live.kernel, "_changes_audit", real)
    assert live.ok("overview", sid=other)
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == "logout"
    assert not live.service._pending


def test_stop_writes_what_is_folded_ends_sessions_and_removes_the_socket(live):
    sid = live.login("alice")
    live.ok("overview", sid=sid)
    live.service.stop()
    assert not (live.tmp_path / "run" / "console" / "kernel.sock").exists()
    actions = [e["action"] for e in live.entries()]
    assert actions.index("console_reads") < actions.index("console_session_closed")
    assert (
        live.entries("console_session_closed")[-1]["details"]["reason"] == "kernel stop"
    )
    assert live.entries("console_stopped")[-1]["details"]["reason"] == "exit"
    live.service.stop()
    live.service = None


def test_refusals_of_one_window_are_held_to_the_limit(live):
    from core.kernel.data_plane.console_sessions import MAX_FOLDED, Folds

    assert MAX_FOLDED == 256
    folds = Folds(live.clock.mono, live.clock.wall, limit=3)
    for n in range(10):
        folds.refusal("role", f"10.0.0.{n}", "f" * 64, "bob")
    _reads, refusals = folds.take(force=True)
    assert len(refusals) == 4
    assert refusals[("role", "-", "-", "-", "card")].count == 7


# -- the methods -----------------------------------------------------------------------------


def test_every_read_method_answers_a_viewer_or_an_operator(live):
    admin = live.login("alice")
    for method in (
        "overview", "agents", "approvals", "audit_page", "audit_state", "posture",
        "people", "models", "aibom", "settings", "sessions",
    ):  # fmt: skip
        result = live.ok(method, sid=admin)
        assert isinstance(result, dict)


def test_overview_reports_the_state_of_the_kernel(live):
    result = live.ok("overview", sid=live.login("alice"))
    assert result["kernel"]["agent_enforcement"] == "enforce"
    assert (
        result["console"]["sessions"] == 1 and result["console"]["test_login"] is False
    )
    assert result["pending_confirm"] is None and result["audit"] == {"result": "none"}
    assert result["recent_sessions"][0]["factor"] == "card"
    assert result["console"]["crl_hours_left"] is not None


def test_the_overview_counts_the_checks_that_are_not_applicable(live):
    sid = live.login("alice")
    assert live.ok("overview", sid=sid)["posture"] == {"available": False}
    assert live.ok("posture_run", sid=sid)
    posture = live.ok("overview", sid=sid)["posture"]
    assert set(posture) == {
        "generated_at", "passed", "failed", "unverified", "not_applicable", "ok",
        "age_seconds", "stale",
    }  # fmt: skip
    assert isinstance(posture["not_applicable"], int)


def test_the_settings_page_shows_versions_trust_and_roles(live):
    result = live.ok("settings", sid=live.login("bob"))
    assert result["version"] == live.version
    assert result["settings"]["banner"] == BANNER
    assert result["settings"]["roles"]["alice"] == ["console-operator"]
    assert [c["sha256"] for c in result["cas"]] == [live.ca.sha]
    assert result["cas"][0]["trusted"] is True
    assert result["crls"][0]["fresh"] is True and result["crls"][0]["number"] == 1
    assert result["history"][0]["version"] == 1
    assert result["history"][0]["change"] == f"{1:016x}"


def test_the_people_page_names_operators_without_key_material(live):
    result = live.ok("people", sid=live.login("bob"))
    assert [p["user"] for p in result["operators"]] == sorted(USERS)
    alice = next(p for p in result["operators"] if p["user"] == "alice")
    assert alice["fingerprint"] == live.fingerprints["alice"]
    assert alice["roles"] == ["admin"] and alice["console_roles"] == [
        "console-operator"
    ]
    assert alice["key_type"].startswith("EC ")
    assert alice["enrolment"]["operator_pinned"]["possession"] == "checked"
    text = json.dumps(result)
    assert "PRIVATE" not in text and "BEGIN" not in text


def _keyless_line(live, action, resource, details, actor="local"):
    """A line with no MAC, as a person with a hand on the file writes it."""
    from core.kernel.data_plane import _last_entry, _write_entry

    with open(live.store / "audit" / "sovereign_audit.log", "a+b") as f:
        prev = _last_entry(f)[1]
        _write_entry(f, prev, action, actor, resource, details, None)


def test_the_people_page_says_which_lines_count(live):
    fingerprint = live.fingerprints["alice"]
    sid = live.login("bob")
    live.clock.advance(10)  # the page is kept a few seconds
    result = live.ok("people", sid=sid)
    alice = next(p for p in result["operators"] if p["user"] == "alice")
    assert alice["enrolment"]["operator_pinned"]["counts"] is True
    _keyless_line(
        live, "operator_card_checked", "alice",
        {"fingerprint": fingerprint, "possession": "checked"}, actor="alice",
    )  # fmt: skip
    live.log(
        "operator_card_checked", "alice",
        {"fingerprint": fingerprint, "possession": "checked", "factory_pin": "x",
         "proof": live.proof("alice", "card check")},
        actor="alice",
    )  # fmt: skip
    live.clock.advance(10)  # the page is kept a few seconds
    result = live.ok("people", sid=sid)
    alice = next(p for p in result["operators"] if p["user"] == "alice")
    assert alice["enrolment"]["operator_card_checked"]["counts"] is True
    _keyless_line(
        live, "operator_card_checked", "alice",
        {"fingerprint": fingerprint, "possession": "checked"}, actor="alice",
    )  # fmt: skip
    live.clock.advance(10)  # the page is kept a few seconds
    result = live.ok("people", sid=sid)
    alice = next(p for p in result["operators"] if p["user"] == "alice")
    assert alice["enrolment"]["operator_card_checked"]["counts"] is False
    assert alice["enrolment"]["operator_pinned"]["counts"] is True


def test_the_people_page_says_what_became_of_a_card_checks_proof(live):
    fingerprint = live.fingerprints["alice"]
    sid = live.login("bob")
    live.log(
        "operator_card_checked", "alice",
        {"fingerprint": fingerprint, "possession": "checked"}, actor="alice",
    )  # fmt: skip
    live.clock.advance(10)  # the page is kept a few seconds
    alice = next(
        p for p in live.ok("people", sid=sid)["operators"] if p["user"] == "alice"
    )
    checked = alice["enrolment"]["operator_card_checked"]
    assert (checked["counts"], checked["proof"]) == (
        False,
        "none, and one is required",
    )
    live.log(
        "operator_card_checked", "alice",
        {"fingerprint": fingerprint, "possession": "checked",
         "proof": {"signed_at": "2026-01-01T00:00:00Z", "nonce": "0" * 32,
                   "node": None, "signature": "00"}},
        actor="alice",
    )  # fmt: skip
    live.clock.advance(10)
    alice = next(
        p for p in live.ok("people", sid=sid)["operators"] if p["user"] == "alice"
    )
    checked = alice["enrolment"]["operator_card_checked"]
    assert (checked["counts"], checked["proof"]) == (False, "does not verify")
    # a line the kernel does not read at all carries a proof it did not judge
    _keyless_line(
        live, "operator_card_checked", "alice",
        {"fingerprint": fingerprint, "possession": "checked",
         "proof": {"signed_at": "2026-01-01T00:00:00Z", "nonce": "1" * 32,
                   "node": None, "signature": "00"}},
        actor="alice",
    )  # fmt: skip
    live.clock.advance(10)
    alice = next(
        p for p in live.ok("people", sid=sid)["operators"] if p["user"] == "alice"
    )
    checked = alice["enrolment"]["operator_card_checked"]
    assert (checked["counts"], checked["proof"]) == (False, "not judged")


def test_the_people_page_shows_a_proof_that_verifies(live):
    live.log(
        "operator_card_checked", "alice",
        {"fingerprint": live.fingerprints["alice"], "possession": "checked",
         "proof": live.proof("alice", "card check")},
        actor="alice",
    )  # fmt: skip
    sid = live.login("bob")
    live.clock.advance(10)
    alice = next(
        p for p in live.ok("people", sid=sid)["operators"] if p["user"] == "alice"
    )
    checked = alice["enrolment"]["operator_card_checked"]
    assert (checked["counts"], checked["proof"]) == (True, "verifies")
    pinned = alice["enrolment"]["operator_pinned"]
    assert (pinned["counts"], pinned["proof"]) == (True, "verifies")


def test_the_people_page_reads_through_the_shared_filter(live, monkeypatch):
    import importlib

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
    live.ok("people", sid=live.login("bob"))
    assert "operator_pinned" in seen


def test_the_approvals_page_lists_what_waits(live):
    result = live.ok("approvals", sid=live.login("bob"))
    assert result["trips"] == [] and result["requests"] == []
    assert set(result["changes"]) == {"pending", "applied", "refused", "withdrawn"}
    assert result["pending_changes"] == []


def test_a_method_that_fails_inside_is_failed_and_says_nothing_else(live, monkeypatch):
    sid = live.login("alice")

    def boom(*args, **kwargs):
        raise RuntimeError("secret detail /etc/shadow")

    monkeypatch.setattr(console_api.ConsoleApiService, "_audit_state", boom)
    reply = live.call("audit_state", sid=sid)
    assert reply == {"ok": False, "error": "failed", "test_mode": False}


def test_a_result_over_the_message_size_is_failed(live, monkeypatch):
    sid = live.login("alice")
    monkeypatch.setattr(
        console_api.ConsoleApiService,
        "_audit_state",
        lambda s, c: {"x": "a" * (2 << 20)},
    )
    assert live.call("audit_state", sid=sid) == {
        "ok": False,
        "error": "failed",
        "test_mode": False,
    }
    monkeypatch.setattr(
        console_api.ConsoleApiService, "_audit_state", lambda s, c: {"x": float("nan")}
    )
    assert live.call("audit_state", sid=sid) == {
        "ok": False,
        "error": "failed",
        "test_mode": False,
    }


def test_the_audit_page_is_bounded_and_filtered(live):
    sid = live.login("alice")
    page = live.ok("audit_page", sid=sid, limit=2)
    assert len(page["entries"]) == 2 and page["next_cursor"] is not None
    walked, cursor = [], None
    while True:
        part = live.ok("audit_page", sid=sid, cursor=cursor, limit=5)
        walked += part["entries"]
        cursor = part["next_cursor"]
        if cursor is None:
            break
    names = [e["action"] for e in walked]
    assert "change_applied" in names and "console_session_opened" in names
    only = live.ok("audit_page", sid=sid, action="change_applied")["entries"]
    assert only and {e["action"] for e in only} == {"change_applied"}
    assert live.refused("audit_page", sid=sid, limit=201) == "bad request"
    assert live.refused("audit_page", sid=sid, cursor="x") == "bad request"
    assert live.refused("audit_page", sid=sid, cursor="99999999999") == "bad request"
    assert live.refused("audit_page", sid=sid, action="a b") == "bad request"
    assert live.refused("audit_page", sid=sid, since="yesterday") == "bad request"


def test_the_audit_state_and_the_verification_job(live):
    sid = live.login("alice")
    assert live.ok("audit_state", sid=sid) == {"result": "none"}
    job = live.ok("audit_verify_start", sid=sid)["job"]
    for _ in range(100):
        state = live.ok("audit_state", sid=sid)
        if state["result"] != "none":
            break
        threading.Event().wait(0.05)
    assert state["result"] == "ok" and state["job"] == job and state["by"] == "job"
    assert state["entries"] > 5 and state["first_hash"] and state["last_hash"]
    for _ in range(100):
        verified = live.entries("console_audit_verified")
        if verified:
            break
        threading.Event().wait(0.05)
    assert verified[-1]["details"]["job"] == job and verified[-1]["actor"] == "alice"
    assert live.refused("audit_verify_start", sid=sid) == "rate"
    live.clock.advance(601)
    sid = live.login("alice")
    assert live.ok("audit_verify_start", sid=sid)["job"] != job


def test_only_one_verification_runs_at_a_time(live, monkeypatch):
    sid = live.login("alice")
    started, release = threading.Event(), threading.Event()
    import data_plane.audit_reader as flat_reader

    real = flat_reader.verify

    def slow(*args, **kwargs):
        started.set()
        release.wait(10)
        return real(*args, **kwargs)

    monkeypatch.setattr(flat_reader, "verify", slow)
    live.ok("audit_verify_start", sid=sid)
    assert started.wait(10)
    live.clock.advance(700)
    sid = live.login("alice")
    assert live.refused("audit_verify_start", sid=sid) == "busy"
    release.set()


def test_a_verification_that_finds_a_broken_log_says_failed(live):
    sid = live.login("alice")
    log = live.store / "audit" / "sovereign_audit.log"
    lines = log.read_text().splitlines()
    first = json.loads(lines[1])
    first["resource"] = "tampered"
    lines[1] = json.dumps(first)
    log.write_text("\n".join(lines) + "\n")
    live.ok("audit_verify_start", sid=sid)
    for _ in range(100):
        state = live.ok("audit_state", sid=sid)
        if state["result"] != "none":
            break
        threading.Event().wait(0.05)
    assert state["result"] == "failed" and state["reason"]


def test_posture_is_only_built_by_a_run_and_a_run_is_limited_to_one_a_minute(live):
    sid = live.login("alice")
    assert live.ok("posture", sid=sid) == {"available": False}
    assert live.ok("overview", sid=sid)["posture"] == {"available": False}
    run = live.ok("posture_run", sid=sid)
    assert "checks" in run and run["environment"].startswith("pid ")
    assert run["age_seconds"] == 0.0 and run["stale"] is False
    kept = live.ok("posture", sid=sid)
    assert kept["generated_at"] == run["generated_at"] and kept["stale"] is False
    seen = live.ok("overview", sid=sid)["posture"]
    assert seen["generated_at"] == run["generated_at"] and seen["stale"] is False
    assert live.refused("posture_run", sid=sid) == "rate"
    live.clock.advance(61)
    sid = live.login("alice")
    again = live.ok("posture_run", sid=sid)
    assert again["generated_at"] != run["generated_at"]
    assert live.ok("posture", sid=sid)["generated_at"] == again["generated_at"]
    assert (
        live.ok("evidence", sid=sid)["posture"]["generated_at"] == again["generated_at"]
    )


def test_a_posture_report_older_than_ten_minutes_is_shown_stale_and_no_export_is_made_from_it(
    live,
):
    sid = live.login("alice")
    assert live.refused("evidence", sid=sid) == "posture stale"
    live.ok("posture_run", sid=sid)
    live.clock.advance(300)
    live.service.tick()
    sid = live.login("alice")
    kept = live.ok("posture", sid=sid)
    assert kept["stale"] is False and 299 < kept["age_seconds"] < 301
    live.clock.advance(301)
    live.service.tick()
    sid = live.login("alice")
    kept = live.ok("posture", sid=sid)
    assert kept["stale"] is True and kept["age_seconds"] == 601.0
    assert live.ok("overview", sid=sid)["posture"]["stale"] is True
    assert live.refused("evidence", sid=sid) == "posture stale"
    assert not live.entries("console_export")
    live.clock.advance(61)
    live.service.tick()
    sid = live.login("alice")
    live.ok("posture_run", sid=sid)
    assert live.ok("evidence", sid=sid)["sha256"]
    assert len(live.entries("console_export")) == 1


def test_the_warm_up_primes_the_kernels_incremental_check(site):
    plane = site.kernel.data_plane
    assert plane._audit_mark is None
    site.serve()
    assert plane._audit_mark is not None


def test_a_second_posture_run_reads_only_what_was_added_to_the_log(live, monkeypatch):
    import data_plane as flat_plane

    sid = live.login("alice")
    live.ok("posture_run", sid=sid)
    counted = []
    real = flat_plane._check_entries

    def counting(lines, chain, key):
        lines = list(lines)
        counted.append(len(lines))
        return real(iter(lines), chain, key)

    monkeypatch.setattr(flat_plane, "_check_entries", counting)
    live.clock.advance(61)
    sid = live.login("alice")
    live.ok("posture_run", sid=sid)
    assert sum(counted) <= 6


def test_evidence_is_recorded_with_the_hash_of_what_was_returned(live):
    sid = live.login("alice")
    live.ok("posture_run", sid=sid)
    result = live.ok("evidence", sid=sid)
    assert {"aibom", "posture", "audit_anchor", "console", "sha256"} <= set(result)
    (entry,) = live.entries("console_export")
    assert entry["actor"] == "alice"
    assert entry["details"]["what"] == "evidence"
    body = {k: v for k, v in result.items() if k != "sha256"}
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert entry["details"]["sha256"] == digest == result["sha256"]


def test_evidence_that_cannot_be_recorded_is_not_given(live, monkeypatch):
    sid = live.login("alice")

    def failing(*args):
        raise OSError("disk full")

    live.ok("posture_run", sid=sid)
    monkeypatch.setattr(live.kernel, "_changes_audit", failing)
    reply = live.call("evidence", sid=sid)
    assert reply["reason"] == "not recorded" and "result" not in reply


def test_a_confirm_code_goes_to_whoever_the_engine_lets_confirm_the_change(
    live, monkeypatch
):
    change = "c" * 16
    until = "2027-01-01T00:00:00Z"
    asked = []

    def may(c, user, fingerprint):
        asked.append((c, user, fingerprint))
        return user in ("alice", "carol")

    monkeypatch.setattr(
        live.kernel._changes, "pending", lambda: {"id": change, "confirm_until": until}
    )
    monkeypatch.setattr(live.kernel._changes, "confirm_code", lambda c: "ABCD1234")
    monkeypatch.setattr(live.kernel._changes, "may_read_confirm_code", may)
    alice, carol, bob = live.login("alice"), live.login("carol"), live.login("bob")
    dave = live.login("dave")
    got = live.ok("change_confirm_code", sid=alice, change=change)
    assert got == {"change": change, "code": "ABCD1234", "confirm_until": until}
    assert (
        live.ok("change_confirm_code", sid=carol, change=change)["code"] == "ABCD1234"
    )
    assert live.refused("change_confirm_code", sid=bob, change=change) == "role"
    assert live.refused("change_confirm_code", sid=dave, change=change) == "role"
    assert [(c, u) for c, u, _ in asked] == [
        (change, "alice"), (change, "carol"), (change, "bob"), (change, "dave"),
    ]  # fmt: skip
    assert [f for _, _, f in asked] == [
        live.fingerprints[u] for u in ("alice", "carol", "bob", "dave")
    ]
    assert live.refused("change_confirm_code", sid=alice, change="zz") == "bad request"
    monkeypatch.setattr(live.kernel._changes, "pending", lambda: None)
    assert (
        live.refused("change_confirm_code", sid=alice, change=change) == "not pending"
    )
    monkeypatch.setattr(
        live.kernel._changes, "pending", lambda: {"id": "d" * 16, "confirm_until": "x"}
    )
    assert (
        live.refused("change_confirm_code", sid=alice, change=change) == "not pending"
    )
    monkeypatch.setattr(
        live.kernel._changes, "pending", lambda: {"id": change, "confirm_until": until}
    )
    monkeypatch.setattr(live.kernel._changes, "confirm_code", lambda c: None)
    assert (
        live.refused("change_confirm_code", sid=alice, change=change) == "not pending"
    )
    live.service.flush(force=True)
    assert "ABCD1234" not in json.dumps(live.entries())


def test_a_viewer_whom_the_engine_lets_confirm_may_read_the_code(live, monkeypatch):
    change = "c" * 16
    engine = live.kernel._changes
    monkeypatch.setattr(engine, "pending", lambda: {"id": change, "confirm_until": "u"})
    monkeypatch.setattr(engine, "confirm_code", lambda c: "ABCD1234")
    monkeypatch.setattr(
        engine, "may_read_confirm_code", lambda c, user, fp: user == "bob"
    )
    bob = live.login("bob")
    assert live.ok("change_confirm_code", sid=bob, change=change)["code"] == "ABCD1234"
    assert (
        live.refused("change_confirm_code", sid=live.login("alice"), change=change)
        == "role"
    )


def test_a_confirm_code_for_a_change_that_does_not_exist_is_not_pending(live):
    sid = live.login("alice")
    assert (
        live.refused("change_confirm_code", sid=sid, change="e" * 16) == "not pending"
    )


# -- the call lock and the kernel ---------------------------------------------------------------


def test_no_console_method_holds_the_call_lock_over_one_second(live, monkeypatch):
    held = []
    lock = live.kernel._call_lock
    real_acquire, real_release = lock.acquire, lock.release
    stamp = {}

    def acquire(*args, **kwargs):
        taken = real_acquire(*args, **kwargs)
        if taken:
            stamp[threading.get_ident()] = __import__("time").monotonic()
        return taken

    def release():
        began = stamp.pop(threading.get_ident(), None)
        real_release()
        if began is not None:
            held.append(__import__("time").monotonic() - began)

    monkeypatch.setattr(lock, "acquire", acquire)
    monkeypatch.setattr(lock, "release", release)
    sid = live.login("alice")
    live.ok("posture_run", sid=sid)
    for method in (
        "overview", "agents", "approvals", "audit_page", "audit_state", "posture",
        "people", "models", "aibom", "settings", "sessions", "evidence",
    ):  # fmt: skip
        live.ok(method, sid=sid)
    assert held and max(held) < 1.0
    assert console_api.BRIEF_SECONDS <= 1.0


def test_a_read_of_the_runtimes_memory_that_cannot_get_the_lock_is_busy(
    live, monkeypatch
):
    sid = live.login("alice")
    monkeypatch.setattr(console_api, "BRIEF_SECONDS", 0.05)
    with live.kernel._call_lock:
        pass
    taken = threading.Event()
    done = threading.Event()

    def hold():
        with live.kernel._call_lock:
            taken.set()
            done.wait(10)

    thread = threading.Thread(target=hold)
    thread.start()
    taken.wait(10)
    try:
        assert live.refused("overview", sid=sid) == "busy"
    finally:
        done.set()
        thread.join()


def test_the_queue_is_full_busy_and_four_workers_serve(live):
    assert console_api.WORKERS == 4 and console_api.QUEUED == 16
    assert (
        len([t for t in live.service._threads if t.name == "ngari-console-call"]) == 4
    )


def test_the_console_socket_is_not_built_while_the_version_says_off(
    tmp_path, monkeypatch
):
    site = ConsoleSite(tmp_path, monkeypatch)
    try:
        site.change(enabled=False)
        host = site.kernel._console
        host.tick()
        assert host.service is None
        assert not (tmp_path / "run" / "console").exists()
        site.change(enabled=True)
        host.tick()
        assert host.service is not None
        assert (tmp_path / "run" / "console" / "kernel.sock").exists()
        site.change(enabled=False)
        host.tick()
        assert host.service is None
        assert not (tmp_path / "run" / "console" / "kernel.sock").exists()
    finally:
        site.kernel._console.stop()
        site.kernel.stop()


def test_a_kernel_with_no_console_directory_builds_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", str(os.getegid()))
    from core.kernel import NSBOSKernel

    kernel = NSBOSKernel()
    try:
        kernel.start()
        kernel.tick()
        assert kernel._console.service is None
        assert not (tmp_path / "run").exists()
    finally:
        kernel.stop()


def test_a_console_socket_that_cannot_be_built_leaves_the_kernel_running(
    tmp_path, monkeypatch, caplog
):
    site = ConsoleSite(tmp_path, monkeypatch)
    try:
        monkeypatch.setenv("NGARI_CONSOLE_GROUP", "no-such-group-here")
        site.kernel.start()
        site.kernel.tick()
        assert site.kernel.running is True
        assert site.kernel._console.service is None
        refused = site.entries("console_refused")
        assert [e["details"]["reason"] for e in refused] == ["group unknown"]
        site.kernel._console._next_try = 0.0
        site.kernel.tick()
        assert len(site.entries("console_refused")) == 1
        monkeypatch.setenv("NGARI_CONSOLE_GROUP", str(os.getegid()))
        site.kernel._console._next_try = 0.0
        site.kernel.tick()
        assert site.kernel._console.service is not None
    finally:
        site.kernel.stop()


def test_a_retry_waits_for_the_interval(tmp_path, monkeypatch):
    site = ConsoleSite(tmp_path, monkeypatch)
    try:
        monkeypatch.setenv("NGARI_CONSOLE_GROUP", "no-such-group-here")
        host = site.kernel._console
        host.tick()
        monkeypatch.setenv("NGARI_CONSOLE_GROUP", str(os.getegid()))
        host.tick()
        assert host.service is None
    finally:
        site.kernel.stop()


def test_the_kernels_stop_ends_the_console_socket(tmp_path, monkeypatch):
    site = ConsoleSite(tmp_path, monkeypatch)
    site.kernel.start()
    site.kernel.tick()
    assert site.kernel._console.service is not None
    site.kernel.stop()
    assert site.kernel._console.service is None
    assert not (tmp_path / "run" / "console" / "kernel.sock").exists()


# -- real root ---------------------------------------------------------------------------------


def _real_root() -> bool:
    if os.geteuid() != 0:
        return False
    with tempfile.NamedTemporaryFile() as probe:
        try:
            os.chown(probe.name, NOBODY, NOBODY)
        except OSError:
            return False
    return True


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_process_of_the_console_uid_cannot_open_the_store(site):
    site.serve()
    run = site.tmp_path / "run" / "console"
    os.chmod(site.tmp_path, 0o755)
    for parent in Path(site.store).parents:
        if parent == Path("/"):
            break
        if not os.access(parent, os.X_OK, effective_ids=False):
            pytest.skip("the store is not reachable to look at")
    code = (
        "import os, sys\n"
        "os.setgroups([]); os.setgid(65534); os.setuid(65534)\n"
        "out = []\n"
        "for path in sys.argv[1:]:\n"
        "    try:\n"
        "        os.listdir(path); out.append('open')\n"
        "    except OSError as exc:\n"
        "        out.append(type(exc).__name__)\n"
        "print(','.join(out))\n"
    )
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            code,
            str(site.store),
            str(site.store / "console"),
            str(run),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.strip() == "PermissionError,PermissionError,PermissionError"


def test_the_agent_pages_name_what_is_registered(live):
    live.kernel.register_agent("Worker", "execution", "d")
    live.service._cache.clear()
    sid = live.login("bob")
    listed = live.ok("agents", sid=sid)
    assert listed["readable"] is True
    (found,) = [a for a in listed["agents"] if a["name"] == "Worker"]
    assert found["registered"] is True and found["budget_used_today"] is None
    assert live.ok("agent", sid=sid, name="Worker") == found
    assert live.refused("agent", sid=sid, name="Nobody") == "bad request"
    assert live.refused("agent", sid=sid, name="x" * 65) == "bad request"
    assert live.refused("agent", sid=sid, name=5) == "bad request"
    assert set(found) == {
        "name", "registered", "manifest", "detail", "sponsor", "manifest_sha256",
        "signed_at", "not_after", "models", "limits", "suspended", "paused",
        "agent_type", "tools", "unread", "budget_used_today",
    }  # fmt: skip


def test_the_budget_of_an_agent_comes_from_the_gateways_meter(live):
    class Meter:
        def usage(self):
            return {
                "Worker": {"tokens": 5, "requests": 2, "day": "d", "models": {"m": 1}}
            }

    live.kernel._gateway = type("G", (), {"meter": Meter()})()
    live.kernel.register_agent("Worker", "execution", "d")
    sid = live.login("bob")
    found = live.ok("agent", sid=sid, name="Worker")
    assert found["budget_used_today"] == {"tokens": 5, "requests": 2, "day": "d"}
    live.kernel._gateway = None
    assert live.ok("agent", sid=sid, name="Worker")["budget_used_today"] is None


def test_uid_0_and_the_kernels_own_uid_are_refused_even_if_a_policy_lists_them(live):
    live.service.policy[0] = frozenset({"console"})
    live.service.policy[31337] = frozenset({"console"})
    live.service._own_uid = 31337
    for uid in (0, 31337):
        live.peer = (CONSOLE_PID, uid)
        assert live.raw("console_hello", {}) == {
            "ok": False,
            "error": "refused",
            "test_mode": False,
        }
    assert live.service.allowed == [CONSOLE_UID]


def test_a_reason_outside_the_list_is_given_as_chain(live, monkeypatch):
    sid = live.login("alice")

    def odd(self, ctx):
        raise console_api.Refused("made up")

    monkeypatch.setattr(console_api.ConsoleApiService, "_audit_state", odd)
    assert live.refused("audit_state", sid=sid) == "chain"


def test_a_session_of_another_process_than_the_one_that_said_hello_is_ended(live):
    sid = live.login("alice")
    live.service.table.get(sid).pid = CONSOLE_PID + 9
    assert live.refused("overview", sid=sid) == "session ended"
    live.service.flush(force=True)
    assert (
        live.entries("console_session_closed")[-1]["details"]["reason"]
        == "console exit"
    )


def test_a_role_that_was_lost_is_closed_as_role(live):
    sid = live.login("dave")
    roles = live.current()["roles"]
    del roles["dave"]
    live.change(roles=roles)
    assert live.refused("overview", sid=sid) == "session ended"
    live.service.flush(force=True)
    assert live.entries("console_session_closed")[-1]["details"]["reason"] == "role"


def test_settings_that_do_not_read_are_an_off_console_even_with_a_service(
    site, monkeypatch
):
    import types

    host = console_api.ConsoleHost(site.kernel)
    host.service = types.SimpleNamespace()
    assert host._enabled() is True

    def broken(*args, **kwargs):
        raise console_api.cs.SettingsError("the version does not match its entry")

    monkeypatch.setattr(console_api.cs, "in_force", broken)
    assert host._enabled() is False
    host.service = None
    assert host._enabled() is False


def test_a_busy_audit_log_leaves_the_console_as_it_is(site, monkeypatch):
    """What is in force is not known while the log's lock is held, so the host
    neither builds the socket nor ends one it has."""
    import errno
    import types

    host = console_api.ConsoleHost(site.kernel)
    busy = OSError(errno.EAGAIN, "the audit log's lock is held")

    def raises(*args, **kwargs):
        raise busy

    monkeypatch.setattr(console_api.cs, "in_force", raises)
    assert host._enabled() is False  # no service: it stays unbuilt
    host.service = types.SimpleNamespace()
    assert host._enabled() is True  # a service: it is kept
    monkeypatch.setattr(
        console_api.cs, "in_force", lambda *a: (_ for _ in ()).throw(OSError(5, "io"))
    )
    assert host._enabled() is False  # any other error is an off console, as before


# -- the directory and the socket that cannot be used ----------------------------------------


def _open_descriptors() -> int:
    return len(os.listdir("/proc/self/fd"))


def _bind_only(monkeypatch, *paths: str) -> None:
    """The directories the sandbox binds, for the copy of the module the
    console loaded."""
    where = console_api._opened_in_sandbox_binds.__globals__
    monkeypatch.setitem(where, "SANDBOX_BOUND", tuple(paths))


def _bound_run_directory(site, monkeypatch, *, existing: bool) -> Path:
    """A run directory under a directory the sandbox binds, made or already
    there with the mode and group the console asks for."""
    bound = site.tmp_path / "bound"
    bound.mkdir(mode=0o755)
    _bind_only(monkeypatch, str(bound))
    run = bound / "console"
    if existing:
        run.mkdir(mode=0o710)
        os.chmod(run, 0o710)
    monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", str(run))
    return run


def test_a_run_directory_the_sandbox_binds_is_not_made_and_nothing_listens(
    site, monkeypatch
):
    run = _bound_run_directory(site, monkeypatch, existing=False)
    before = _open_descriptors()
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "directory in the sandbox"
    assert not run.exists()
    assert _open_descriptors() == before


def test_a_run_directory_that_is_there_and_in_the_sandbox_is_kept_and_unused(
    site, monkeypatch
):
    run = _bound_run_directory(site, monkeypatch, existing=True)
    before = _open_descriptors()
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "directory in the sandbox"
    assert run.is_dir() and os.listdir(run) == []
    assert _open_descriptors() == before


def test_a_run_directory_outside_the_sandbox_binds_is_taken(site, monkeypatch):
    _bind_only(monkeypatch, str(site.tmp_path / "other"))
    site.serve()
    assert (site.tmp_path / "run" / "console" / "kernel.sock").exists()


def test_a_socket_that_cannot_be_bound_stops_the_console_with_nothing_left(
    site, monkeypatch
):
    import errno
    import socket
    import types

    class Unbindable(socket.socket):
        def bind(self, address):
            raise OSError(errno.EADDRINUSE, "in use")

    fake = types.SimpleNamespace(
        AF_UNIX=socket.AF_UNIX,
        SOCK_STREAM=socket.SOCK_STREAM,
        SHUT_RDWR=socket.SHUT_RDWR,
        socket=Unbindable,
    )
    monkeypatch.setattr(console_api, "socket", fake)
    before = _open_descriptors()
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "socket unusable"
    assert not (site.tmp_path / "run" / "console" / "kernel.sock").exists()
    assert _open_descriptors() == before


def test_a_socket_whose_group_or_mode_cannot_be_set_is_removed_and_refused(
    site, monkeypatch
):
    real = os.chown

    def refuses(path, *args, **kwargs):
        if path == console_api.SOCKET_NAME:
            raise NotImplementedError("no chown here")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "chown", refuses)
    before = _open_descriptors()
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "socket unusable"
    assert not (site.tmp_path / "run" / "console" / "kernel.sock").exists()
    assert _open_descriptors() == before


def test_a_socket_that_does_not_check_after_the_bind_is_removed_and_not_served(
    site, monkeypatch
):
    real = os.chmod

    def leaves_mode(path, mode, *args, **kwargs):
        if path == console_api.SOCKET_NAME:
            return None
        return real(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", leaves_mode)
    before = _open_descriptors()
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "socket mode"
    assert not (site.tmp_path / "run" / "console" / "kernel.sock").exists()
    assert _open_descriptors() == before


def test_a_data_directory_that_cannot_be_opened_stops_the_console(site, monkeypatch):
    real = console_api._open_directory

    def refuses(path, *args, **kwargs):
        if path == site.store:
            raise PermissionError("no access")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(console_api, "_open_directory", refuses)
    with pytest.raises(console_api.ConsoleApiError) as caught:
        site.serve()
    assert caught.value.reason == "directory unusable"
    assert not (site.tmp_path / "run" / "console" / "kernel.sock").exists()


def test_stop_in_a_thread_that_holds_the_call_lock_is_refused_and_changes_nothing(
    live,
):
    sid = live.login("alice")
    with live.kernel._call_lock, pytest.raises(RuntimeError):
        live.service.stop()
    assert live.service.table.get(sid) is not None
    assert (live.tmp_path / "run" / "console" / "kernel.sock").exists()
    assert live.ok("console_banner")


def test_a_brief_read_from_a_thread_that_holds_the_call_lock_is_busy(live):
    with (
        live.kernel._call_lock,
        pytest.raises(console_api.Refused) as caught,
        live.service._brief(),
    ):
        raise AssertionError("the read ran")
    assert caught.value.reason == "busy"
    with live.service._brief():
        pass


def test_a_cached_page_being_built_with_no_older_copy_is_busy(live):
    built = []
    lock = live.service._build_locks.setdefault("page", threading.Lock())
    with lock:
        with pytest.raises(console_api.Refused) as caught:
            live.service._cached("page", lambda: built.append(1) or "new")
        assert caught.value.reason == "busy"
        assert built == []
        live.service._cache["page"] = (live.clock.mono(), "older")
        assert live.service._cached("page", lambda: "new", fresh=True) == "older"
    assert live.service._cached("page", lambda: "new", fresh=True) == "new"


def test_an_audit_page_whose_log_cannot_be_read_is_busy(live, monkeypatch):
    sid = live.login("bob")

    def unreadable(*args, **kwargs):
        raise OSError(5, "io error")

    monkeypatch.setattr(console_api.audit_reader, "page", unreadable)
    assert live.refused("audit_page", sid=sid) == "busy"


# -- parts and jobs that cannot be read ---------------------------------------------------------


def test_an_overview_part_that_cannot_be_read_shows_unreadable_and_no_error_text(
    live, monkeypatch
):
    def broken():
        raise RuntimeError("secret detail /etc/path")

    monkeypatch.setattr(live.kernel, "_sponsored_agents", broken)
    sid = live.login("bob")
    reply = live.raw("overview", {"sid": sid})
    assert reply["ok"] is True
    assert reply["result"]["agents"]["sponsored"] == {"error": "unreadable"}
    assert reply["result"]["kernel"]["running"] in (True, False)
    assert "secret detail" not in json.dumps(reply)


def test_a_usage_meter_that_cannot_be_read_shows_no_usage(live):
    import types

    def broken():
        raise RuntimeError("meter damaged")

    live.kernel._gateway = types.SimpleNamespace(
        meter=types.SimpleNamespace(usage=broken)
    )
    assert live.service._usage() == {}
    live.kernel._gateway = types.SimpleNamespace(
        meter=types.SimpleNamespace(
            usage=lambda: {"agent": {"tokens": 5, "detail": {"x": 1}, "name": "n"}}
        )
    )
    assert live.service._usage() == {"agent": {"tokens": 5, "name": "n"}}


def test_a_verification_that_cannot_run_is_a_failed_check_not_a_pass(live, monkeypatch):
    import data_plane.audit_reader as flat_reader

    def broken(*args, **kwargs):
        raise OSError(5, "io error")

    monkeypatch.setattr(flat_reader, "verify", broken)
    sid = live.login("alice")
    job = live.ok("audit_verify_start", sid=sid)["job"]
    for _ in range(100):
        state = live.ok("audit_state", sid=sid)
        if state["result"] != "none":
            break
        threading.Event().wait(0.05)
    assert state["job"] == job
    assert (state["result"], state["reason"]) == ("failed", "unreadable")
    assert (state["first_hash"], state["last_hash"], state["entries"]) == (
        None,
        None,
        None,
    )


def test_the_posture_read_carries_each_checks_related_requirements(live):
    from core.kernel import posture

    sid = live.login("alice")
    run = live.ok("posture_run", sid=sid)
    for read in (run, live.ok("posture", sid=sid)):
        assert read["checks"]
        for check in read["checks"]:
            assert check["related_requirements"] == list(
                posture.related_requirements(check["name"])
            )
    assert any(c["related_requirements"] for c in run["checks"])
    for check in run["checks"]:
        assert ("related_requirements_note" in check) == (
            not check["related_requirements"]
        )
    assert live.ok("evidence", sid=sid)["posture"]["checks"] == run["checks"]


# -- a login that replaces a session of the same identity ---------------------------------------


def one_each(live):
    live.change(session={"max_per_operator": 1, "max_total": 8})


def refusals(live):
    live.service.flush(force=True)
    return [e["details"] for e in live.entries("console_session_refused")]


def test_a_login_that_names_its_old_session_ends_it_when_the_new_one_opens(live):
    one_each(live)
    old = live.login("alice")
    reply = live.open("alice", replaces=old)
    assert reply["ok"] is True
    new = reply["result"]["sid"]
    assert live.refused("overview", sid=old) == "session ended"
    assert live.ok("overview", sid=new)
    log = live.entries("console_session_opened", "console_session_closed")
    assert [e["action"] for e in log] == [
        "console_session_opened",
        "console_session_opened",
        "console_session_closed",
    ]
    details = log[2]["details"]
    assert details["reason"] == "superseded"
    assert details["session"] == old[:16] and details["superseded_by"] == new[:16]
    assert details["factor"] == "card" and details["via"] == "console"


def test_a_login_without_replaces_under_a_cap_of_one_is_busy_and_keeps_the_old(live):
    one_each(live)
    old = live.login("alice")
    assert live.open("alice")["reason"] == "busy"
    assert live.ok("overview", sid=old)


def test_a_cap_of_one_total_lets_the_same_identity_replace_its_own_session(live):
    live.change(session={"max_per_operator": 4, "max_total": 1})
    old = live.login("alice")
    assert live.open("bob")["reason"] == "busy"
    assert live.open("alice", replaces=old)["ok"] is True
    assert len(live.service.table.sessions()) == 1


@pytest.mark.parametrize(
    "over, reason",
    [
        ({"banner_sha256": "0" * 64}, "bad request"),
        ({"source": "203.0.113.9"}, "source"),
    ],
)
def test_a_refused_login_leaves_the_session_it_names_untouched(live, over, reason):
    one_each(live)
    old = live.login("alice")
    reply = live.open("alice", replaces=old, **over)
    assert reply.get("reason", reply.get("error")) == reason
    assert live.ok("overview", sid=old)
    assert live.entries("console_session_closed") == []


def test_a_login_the_rate_limit_refuses_leaves_the_named_session_untouched(
    live, monkeypatch
):
    one_each(live)
    old = live.login("alice")
    monkeypatch.setattr(live.service, "_opens", console_api.Limiter(0))
    assert live.open("alice", replaces=old)["reason"] == "rate"
    assert live.ok("overview", sid=old)
    assert live.entries("console_session_closed") == []


def test_a_login_the_kernel_cannot_record_leaves_the_named_session_untouched(
    live, monkeypatch
):
    one_each(live)
    old = live.login("alice")

    def failing(*args):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(live.kernel, "_changes_audit", failing)
        assert live.open("alice", replaces=old)["reason"] == "not recorded"
    assert live.ok("overview", sid=old)
    assert live.entries("console_session_closed") == []


def test_a_login_that_names_another_identitys_live_session_is_refused_and_recorded(
    live,
):
    alice = live.login("alice")
    reply = live.open("bob", replaces=alice)
    assert (reply["ok"], reply["reason"]) == (False, "replace refused")
    assert live.ok("overview", sid=alice)
    assert live.entries("console_session_closed") == []
    (held,) = refusals(live)
    assert held["reason"] == "replace refused" and held["factor"] == "card"
    (entry,) = live.entries("console_session_refused")
    assert entry["actor"] == "bob"
    assert [s.identity.user for s in live.service.table.sessions()] == ["alice"]


def test_a_dead_session_of_another_identity_is_ended_for_its_reason_not_refused(live):
    old = live.login("alice")
    live.clock.advance(301)
    reply = live.open("bob", replaces=old)
    assert reply["ok"] is True
    live.service.flush(force=True)
    assert [e["details"]["reason"] for e in live.entries("console_session_closed")] == [
        "idle"
    ]
    assert live.entries("console_session_refused") == []


def test_a_session_whose_card_fails_the_checks_is_ended_for_that_reason_when_named(
    live,
):
    old = live.login("alice")
    roles = live.current()["roles"]
    del roles["alice"]
    live.change(roles=roles)
    assert live.open("bob", replaces=old)["ok"] is True
    reasons = [e["details"]["reason"] for e in live.entries("console_session_closed")]
    assert reasons == ["role"]
    assert live.entries("console_session_refused") == []


def test_a_login_that_names_a_session_on_another_certificate_is_refused(live):
    import dataclasses

    sid = live.login("alice")
    held = live.service.table.get(sid)
    held.identity = dataclasses.replace(held.identity, fingerprint="f" * 64)
    assert live.open("alice", replaces=sid)["reason"] == "replace refused"
    assert live.service.table.get(sid) is held


def test_a_replaces_that_names_no_live_session_is_ignored_and_not_recorded(live):
    one_each(live)
    reply = live.open("alice", replaces="f" * 64)
    assert reply["ok"] is True
    assert live.entries("console_session_closed") == []
    assert refusals(live) == []
    ended = live.login("bob")
    live.ok("session_close", sid=ended, reason="logout")
    assert live.open("bob", replaces=ended)["ok"] is True
    assert [e["details"]["reason"] for e in live.entries("console_session_closed")] == [
        "logout"
    ]


def test_a_stale_replaces_does_not_lift_the_cap(live):
    one_each(live)
    live.login("alice")
    assert live.open("alice", replaces="f" * 64)["reason"] == "busy"


@pytest.mark.parametrize("bad", ["zz", "A" * 64, "f" * 63, 5, ["f" * 64], ""])
def test_a_replaces_that_is_not_a_session_id_is_a_bad_request(live, bad):
    one_each(live)
    old = live.login("alice")
    assert live.open("alice", replaces=bad)["error"] == "bad request"
    assert live.ok("overview", sid=old)
    assert len(live.entries("console_session_opened")) == 1


def test_the_close_and_the_open_are_one_step_for_a_reader_of_the_table(live):
    one_each(live)
    table = live.service.table
    held = table.get(live.login("alice"))
    seen, stop = [], threading.Event()

    def reader():
        while not stop.is_set():
            seen.append(
                len([s for s in table.sessions() if s.identity.user == "alice"])
            )

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        for _ in range(300):
            new = type(held)(
                table.new_sid(), held.identity, held.source, held.factor, "-", "-",
                held.pid, 1.0, 1.0, 1.0, 1.0,
            )  # fmt: skip
            assert table.swap(held.sid, "superseded", new) is held
            held = new
    finally:
        stop.set()
        thread.join()
    assert seen and set(seen) == {1}


def test_two_logins_that_name_one_session_leave_one_session_and_the_others_busy(live):
    one_each(live)
    old = live.login("alice")
    args = {
        "cert_der": live.der("alice"),
        "source": "127.0.0.1",
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "banner_sha256": hashlib.sha256(BANNER.encode()).hexdigest(),
        "replaces": old,
    }
    replies, gate = [], threading.Barrier(4)

    def attempt():
        gate.wait()
        replies.append(
            json.loads(
                live.service.handle(
                    CONSOLE_PID, CONSOLE_UID, "session_open", dict(args)
                )
            )
        )

    threads = [threading.Thread(target=attempt) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(r["ok"] for r in replies) == [False, False, False, True]
    assert {r["reason"] for r in replies if not r["ok"]} == {"busy"}
    assert len(live.service.table.sessions()) == 1
    assert len(live.entries("console_session_closed")) == 1


def test_a_session_that_has_run_out_is_ended_for_it_and_the_login_still_opens(live):
    one_each(live)
    old = live.login("alice")
    live.clock.advance(301)
    reply = live.open("alice", replaces=old)
    assert reply["ok"] is True
    assert live.refused("overview", sid=old) == "session ended"
    live.service.flush(force=True)
    closed = live.entries("console_session_closed")
    assert [e["details"]["reason"] for e in closed] == ["idle"]
    assert "superseded_by" not in closed[0]["details"]
    (_first, second) = live.entries("console_session_opened")
    assert "supersedes" not in second["details"]


def test_a_session_of_an_older_console_process_is_ended_for_it_when_named(live):
    one_each(live)
    old = live.login("alice")
    live.service.table.get(old).pid = CONSOLE_PID + 9
    assert live.open("alice", replaces=old)["ok"] is True
    reasons = [e["details"]["reason"] for e in live.entries("console_session_closed")]
    assert reasons == ["console exit"]


def test_the_opened_entry_names_the_session_it_replaces(live):
    one_each(live)
    old = live.login("alice")
    new = live.open("alice", replaces=old)["result"]["sid"]
    first, second = live.entries("console_session_opened")
    assert "supersedes" not in first["details"]
    assert second["details"]["supersedes"] == old[:16]
    assert second["details"]["session"] == new[:16]


def test_a_room_check_does_not_count_a_session_that_is_already_gone(live):
    one_each(live)
    table = live.service.table
    _number, settings = table.settings()
    gone = table.get(live.login("alice"))
    table.end(gone.sid, "logout")
    assert table.room("alice", settings, freeing=gone) is True
    live.login("alice")
    assert table.room("alice", settings, freeing=gone) is False
    assert table.room("alice", settings, freeing=table.sessions()[0]) is True


def test_a_test_session_of_one_user_is_not_replaced_by_a_login_of_another(
    live, monkeypatch
):
    import types

    sid = live.login("alice")
    held = live.service.table.get(sid)
    held.factor = console_api.FACTOR_PIN
    monkeypatch.setattr(live.service, "_pin_verdict", lambda h, s: h.identity)
    bob = live.service.table.get(live.login("bob")).identity
    _number, settings = live.service.table.settings()
    ctx = types.SimpleNamespace(pid=held.pid)
    with pytest.raises(console_api.Refused) as caught:
        live.service._replaced(ctx, sid, bob, console_api.FACTOR_PIN, settings)
    assert caught.value.reason == "replace refused"
    own = live.service._replaced(
        ctx, sid, held.identity, console_api.FACTOR_PIN, settings
    )
    assert own is held


def test_a_reader_of_the_table_waits_while_the_swap_is_between_close_and_add(live):
    table = live.service.table
    held = table.get(live.login("alice"))
    new = type(held)(
        table.new_sid(), held.identity, held.source, held.factor, "-", "-",
        held.pid, 1.0, 1.0, 1.0, 1.0,
    )  # fmt: skip
    seen, real_add = {}, table.add
    reader = threading.Thread(target=lambda: seen.update(count=len(table.sessions())))

    def reading(session):
        reader.start()
        reader.join(0.3)
        seen["waited"] = reader.is_alive()
        real_add(session)

    table.add = reading
    try:
        table.swap(held.sid, "superseded", new)
    finally:
        table.add = real_add
    reader.join()
    assert seen == {"waited": True, "count": 1}


PREPARE_AS_OTHER_USER = """
import os, stat, sys
sys.path.insert(0, sys.argv[1])
from core.kernel import console_api
os.setgroups([])
os.setgid(65534)
os.setuid(65534)
fd = console_api._prepare_directory(sys.argv[2], 65534, 65534)
print(oct(stat.S_IMODE(os.fstat(fd).st_mode)))
"""


def _search_only_parent(tmp_mode=0o711):
    top = Path(tempfile.mkdtemp(dir="/var/tmp"))
    top.chmod(tmp_mode)
    return top


@pytest.mark.skipif(not _real_root(), reason="needs real root: it runs as another user")
def test_a_user_below_a_parent_it_can_only_search_makes_the_socket_directory():
    top = _search_only_parent()
    try:
        own = top / "own"
        own.mkdir(mode=0o700)
        os.chown(own, NOBODY, NOBODY)
        done = subprocess.run(
            [sys.executable, "-c", PREPARE_AS_OTHER_USER, str(ROOT), str(own / "run")],
            capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == "0o710"
    finally:
        shutil.rmtree(top, ignore_errors=True)


@pytest.mark.parametrize("target", ["outer", "mid"])
@pytest.mark.parametrize(
    "mode, owner, reason",
    [(0o711, 4242, "directory owner"), (0o731, 0, "directory mode")],
)
def test_a_parent_held_for_search_only_is_checked_for_owner_and_mode(
    tmp_path, target, mode, owner, reason, monkeypatch
):
    (tmp_path / "outer" / "mid").mkdir(parents=True)
    real_fstat = os.fstat
    real_open = os.open
    held = []

    def claims(fd):
        info = real_fstat(fd)
        if fd in held:
            held.remove(fd)  # only the check made on this open descriptor
            return type(
                "S",
                (),
                {"st_mode": stat.S_IFDIR | mode, "st_uid": owner, "st_gid": 0},
            )()
        return info

    def note(path, flags, *rest, **named):
        fd = real_open(path, flags, *rest, **named)
        if path == target:
            held.append(fd)
        return fd

    real_close = os.close

    def close(fd):
        if fd in held:
            held.remove(fd)  # a number the next open can be given again
        real_close(fd)

    monkeypatch.setattr(os, "open", note)
    monkeypatch.setattr(os, "fstat", claims)
    monkeypatch.setattr(os, "close", close)
    with pytest.raises(console_api.ConsoleApiError) as caught:
        console_api._prepare_directory(
            str(tmp_path / "outer" / "mid" / "run"), os.geteuid(), 0
        )
    assert caught.value.reason == reason


def test_a_parent_that_is_a_link_is_not_climbed(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    with pytest.raises(OSError):
        console_api._prepare_directory(
            str(tmp_path / "link" / "run"), os.geteuid(), os.getegid()
        )
    assert not (real / "run").exists()


def test_the_consoles_posture_run_reads_the_kernels_start_record(live):
    sid = live.login("alice")
    run = live.ok("posture_run", sid=sid)
    by_id = {c["name"]: c for c in run["checks"]}
    for name in ("key_provider", "air_gap"):
        assert "when the process started is not read" not in json.dumps(by_id[name])
    assert by_id["key_provider"]["status"] == "pass"
    assert by_id["air_gap"]["status"] == "pass"


def _posture_checks(live, sid=None):
    run = live.ok("posture_run", sid=sid or live.login("alice"))
    return {c["name"]: c for c in run["checks"]}


def test_the_consoles_posture_run_does_not_depend_on_the_process_start_time_of_the_system(
    live, monkeypatch
):
    import importlib

    flat = importlib.import_module("posture")
    monkeypatch.setattr(flat, "process_start", lambda pid, *a: time.time() + 86400.0)
    checks = _posture_checks(live)
    assert checks["air_gap"]["status"] == "pass"
    assert checks["key_provider"]["status"] == "pass"


def test_the_consoles_posture_run_without_the_kernels_start_entry_is_unverified(live):
    live.kernel.data_plane.start_entry_hash = None
    checks = _posture_checks(live)
    assert checks["air_gap"]["status"] == "unverified"
    assert "when the process started is not read" in checks["air_gap"]["reason"]
    assert checks["key_provider"]["status"] == "unverified"


def test_a_start_entry_that_is_not_in_the_log_is_unverified(live):
    live.kernel.data_plane.start_entry_hash = "0" * 64
    checks = _posture_checks(live)
    assert checks["air_gap"]["status"] == "unverified"
    assert "is not in the audit log" in checks["air_gap"]["reason"]


def _restarted_with_the_air_gap_off(live, monkeypatch):
    """A second kernel on the same store, started with the air gap off, with
    the environment then set to on."""
    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    restarted = NSBOSKernel()
    monkeypatch.setenv("NGARI_AIR_GAP", "1")
    monkeypatch.setattr(live.service, "_kernel", restarted)
    return restarted


def _assert_it_reads_the_restarted_kernels_entry(live, sid):
    checks = _posture_checks(live, sid)
    assert checks["air_gap"]["status"] == "fail"
    assert checks["sandbox_requires_bwrap"]["status"] == "fail"


def test_the_consoles_run_reads_its_own_kernels_record_not_an_earlier_one(
    live, monkeypatch
):
    sid = live.login("alice")
    restarted = _restarted_with_the_air_gap_off(live, monkeypatch)
    try:
        _assert_it_reads_the_restarted_kernels_entry(live, sid)
    finally:
        restarted.stop()


def test_a_restart_whose_clock_reads_behind_the_last_run_reads_its_own_record(
    live, monkeypatch
):
    import datetime as dt
    import sys

    class Behind(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return super().now(tz) - dt.timedelta(days=2)

    sid = live.login("alice")
    monkeypatch.setattr(sys.modules["data_plane"], "datetime", Behind)
    restarted = _restarted_with_the_air_gap_off(live, monkeypatch)
    try:
        _assert_it_reads_the_restarted_kernels_entry(live, sid)
    finally:
        restarted.stop()


def test_an_entry_between_the_start_and_the_kernels_own_record_is_not_taken(
    live, monkeypatch
):
    import sys

    plane = sys.modules["data_plane"]
    real = plane.SovereignDataPlane._audit

    def with_another_record_first(self, action, actor, resource, details, held=None):
        if action == "key_provider":
            plane.append_audit(
                self.audit_log, "key_provider", "system", "file",
                {"hardware_bound": False, "ok": True, "air_gap": False, "fips": False},
                self._audit_mac_key,
            )  # fmt: skip
        return real(self, action, actor, resource, details, held=held)

    sid = live.login("alice")
    monkeypatch.setattr(plane.SovereignDataPlane, "_audit", with_another_record_first)
    from core.kernel import NSBOSKernel

    restarted = NSBOSKernel()  # air gap on, as its own record says
    monkeypatch.setattr(plane.SovereignDataPlane, "_audit", real)
    monkeypatch.setattr(live.service, "_kernel", restarted)
    try:
        checks = _posture_checks(live, sid)
    finally:
        restarted.stop()
    assert checks["air_gap"]["status"] == "pass"
    assert checks["key_provider"]["status"] == "pass"
