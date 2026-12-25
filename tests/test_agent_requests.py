"""Requests and grants (docs/AGENT_IDENTITY.md): a call an agent's manifest
does not list waits as a request, an operator who holds the sponsor role
approves or denies it with their card, and an approval lets that one call
through once."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel import NSBOSKernel, PermissionDeniedError, UnsponsoredAgentError
from core.kernel.data_plane import agent_requests, agents_cli
from core.kernel.data_plane.agent_manifest import ManifestError, agents_dir, check_agent
from core.kernel.data_plane.agent_requests import (
    MAX_PENDING,
    file_request,
    open_grants,
    pending_requests,
    read_request,
    request_id,
    use_grant,
)
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """One named operator, jdoe, and two sponsored agents: CEO, which may
    publish on orders only, and Worker, which may do nothing."""
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    cert = soft_card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    (tmp_path / "pin").write_text("123456")
    (tmp_path / "pin").chmod(0o600)
    assert (
        _run(tmp_path, env, "sponsor", "CEO", "--type", "core", "--publish", "orders")
        == 0
    )
    assert _run(tmp_path, env, "sponsor", "Worker", "--type", "core") == 0
    return store, env


def _run(tmp_path, env, *argv, pin="pin"):
    return agents_cli.cli([*argv, "--pin-file", str(tmp_path / pin)], env)


def _log(store, *actions):
    log = store / "audit" / "sovereign_audit.log"
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if e["action"] in actions]


@pytest.fixture
def kernel(site):
    kernel = NSBOSKernel()
    kernel.ceo = kernel.register_agent("CEO", "core")
    kernel.worker = kernel.register_agent("Worker", "core")
    return kernel


def _refused(kernel, topic="alerts"):
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event(topic, {"n": 1}, by=kernel.ceo)


def _sha(store, agent="CEO"):
    return check_agent(store, agent)["sha256"]


# -- a refused call becomes a request --------------------------------------------------


def test_a_call_the_manifest_does_not_list_is_filed_as_a_request(kernel, site):
    store, _env = site
    _refused(kernel)
    (request,) = pending_requests(store)
    rid = request_id("CEO", "publish", "alerts", _sha(store))
    assert request == {
        "version": 1,
        "id": rid,
        "agent": "CEO",
        "list": "publish",
        "target": "alerts",
        "manifest_sha256": _sha(store),
        "requested_at": request["requested_at"],
    }
    path = agents_dir(store) / "requests" / f"{rid}.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    (denied,) = [e for e in kernel.data_plane.get_audit_log(10**6)
                 if e["action"] == "agent_denied"]  # fmt: skip
    assert denied["details"]["request"] == rid
    assert denied["details"]["reason"] == "not listed"


def test_a_repeated_call_files_one_request(kernel, site):
    store, _env = site
    for _ in range(4):
        _refused(kernel)
    assert len(pending_requests(store)) == 1
    denied = [e for e in kernel.data_plane.get_audit_log(10**6)
              if e["action"] == "agent_denied"]  # fmt: skip
    assert ["request" in e["details"] for e in denied] == [True, False, False, False]


def test_each_list_and_target_is_its_own_request(kernel, site):
    store, _env = site
    _refused(kernel, "alerts")
    _refused(kernel, "news")
    with pytest.raises(PermissionDeniedError):
        kernel.create_task(kernel.worker, "x", {}, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError):
        kernel.store_data("reports.q3", 1, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError):
        kernel.permit_tool("search", by=kernel.ceo)
    found = {(r["list"], r["target"]) for r in pending_requests(store)}
    assert found == {("publish", "alerts"), ("publish", "news"), ("tasks_for", "Worker"),
                     ("data", "reports.q3"), ("tools", "search")}  # fmt: skip


def test_calls_that_cannot_be_approved_file_nothing(kernel, site):
    store, _env = site
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {})  # names no agent
    with pytest.raises(PermissionDeniedError):
        kernel.create_task("ghost", "x", {}, by=kernel.ceo)  # no such agent
    assert pending_requests(store) == []


def test_an_agent_can_have_only_so_many_requests_waiting(kernel, site):
    store, _env = site
    for n in range(MAX_PENDING + 5):
        _refused(kernel, f"topic{n}")
    assert len(pending_requests(store)) == MAX_PENDING
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event(
            "alerts", {}, by=kernel.worker
        )  # another agent still files
    assert len(pending_requests(store)) == MAX_PENDING + 1


@pytest.mark.parametrize(
    ("agent", "kind", "target"),
    [("a b", "publish", "t"), ("CEO", "run", "t"), ("CEO", "publish", ""),
     ("CEO", "publish", "two\nlines"), ("CEO", "publish", "x" * 257), ("CEO", "publish", 7)],
)  # fmt: skip
def test_what_cannot_be_put_in_a_request_is_not_filed(tmp_path, agent, kind, target):
    assert file_request(tmp_path, agent, kind, target, "ab" * 32) is None
    assert file_request(tmp_path, "CEO", "publish", "t", None) is None
    assert pending_requests(tmp_path) == []


def test_filing_a_request_never_raises(tmp_path):
    (tmp_path / "agents").write_text("a file where the folder should be")
    assert file_request(tmp_path, "CEO", "publish", "alerts", "ab" * 32) is None


def test_files_that_are_not_requests_are_left_out_of_the_queue(site):
    store, _env = site
    folder = agents_dir(store) / "requests"
    folder.mkdir(parents=True)
    (folder / "nothex.json").write_text("{}")
    (folder / ("ab" * 8 + ".json")).write_text("not json")
    other = {"id": "cd" * 8, "agent": "CEO", "list": "publish", "target": "alerts",
             "manifest_sha256": "ab" * 32}  # fmt: skip
    (folder / ("cd" * 8 + ".json")).write_text(json.dumps(other))  # not its own id
    assert pending_requests(store) == []
    for rid in ("cd" * 8, "nothex", "../x", ""):
        with pytest.raises(ManifestError):
            read_request(store, rid)


# -- approving -------------------------------------------------------------------------


def test_an_approved_call_goes_through_once(kernel, site, tmp_path, capsys):
    store, env = site
    _refused(kernel)
    (request,) = pending_requests(store)
    assert _run(tmp_path, env, "approve", request["id"]) == 0
    out = capsys.readouterr().out
    assert (
        f"request {request['id']} approved by Jane Doe (jdoe): CEO publish alerts"
        in out
    )
    assert "once, within 24 hours" in out
    assert pending_requests(store) == []
    (grant,) = open_grants(store)
    assert grant["by"]["user"] == "jdoe" and grant["hours"] == 24
    kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)  # the grant
    assert open_grants(store) == []
    (used,) = (agents_dir(store) / "grants" / "used").iterdir()
    assert used.name.startswith(request["id"])
    _refused(kernel)  # used up: refused again, and a request waits again
    assert len(pending_requests(store)) == 1


def test_an_approval_and_its_use_are_recorded(kernel, site, tmp_path):
    store, env = site
    _refused(kernel)
    rid = pending_requests(store)[0]["id"]
    assert _run(tmp_path, env, "approve", rid, "--hours", "2") == 0
    (approved,) = _log(store, "agent_request_approved")
    assert (approved["actor"], approved["resource"]) == ("jdoe", "CEO")
    assert approved["details"] == {
        "request": rid, "list": "publish", "target": "alerts", "hours": 2,
        "fingerprint": open_grants(store)[0]["by"]["fingerprint"],
    }  # fmt: skip
    kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    (used,) = [e for e in kernel.data_plane.get_audit_log(10**6)
               if e["action"] == "agent_grant_used"]  # fmt: skip
    assert (used["actor"], used["resource"]) == ("agent:CEO", "publish")
    assert used["details"]["target"] == "alerts" and used["details"]["request"] == rid
    assert (
        used["details"]["approved_by"] == "jdoe"
        and used["details"]["sponsor"] == "jdoe"
    )
    (published,) = [e for e in kernel.data_plane.get_audit_log(10**6)
                    if e["action"] == "event_published"]  # fmt: skip
    assert published["actor"] == "agent:CEO"
    assert kernel.data_plane.verify_audit_integrity()


def test_a_grant_covers_only_its_own_agent_list_and_target(kernel, site, tmp_path):
    store, env = site
    _refused(kernel, "alerts")
    assert _run(tmp_path, env, "approve", pending_requests(store)[0]["id"]) == 0
    _refused(kernel, "news")
    with pytest.raises(PermissionDeniedError):
        kernel.subscribe_event("alerts", print, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {}, by=kernel.worker)
    assert len(open_grants(store)) == 1
    kernel.publish_event("alerts", {}, by=kernel.ceo)


def test_approving_needs_the_sponsor_role_and_is_recorded_when_refused(
    kernel, site, tmp_path, capsys
):
    store, env = site
    _refused(kernel)
    rid = pending_requests(store)[0]["id"]
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin", "approver"]}))
    for command in ("approve", "deny"):
        assert _run(tmp_path, env, command, rid) == 1
    assert "does not hold the sponsor role" in capsys.readouterr().err
    assert len(pending_requests(store)) == 1 and open_grants(store) == []
    refused = _log(store, "agent_approval_refused")
    assert [e["details"] for e in refused] == [{"reason": "role"}] * 2
    (tmp_path / "wrong").write_text("999999")
    (tmp_path / "wrong").chmod(0o600)
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["sponsor"]}))
    assert _run(tmp_path, env, "approve", rid, pin="wrong") == 1
    assert open_grants(store) == []


@pytest.mark.parametrize("hours", ["169", "1000"])
def test_a_grant_lasts_between_an_hour_and_a_week(
    kernel, site, tmp_path, capsys, hours
):
    store, env = site
    _refused(kernel)
    rid = pending_requests(store)[0]["id"]
    assert _run(tmp_path, env, "approve", rid, "--hours", hours) == 1
    assert "--hours must be 1 to 168" in capsys.readouterr().err
    assert open_grants(store) == []


@pytest.mark.parametrize("hours", ["0", "-1", "+2", " 2", "02", "1_0", "\u0662", "2.0"])
def test_hours_that_are_no_whole_number_are_not_parsed(
    kernel, site, tmp_path, capsys, hours
):
    store, env = site
    _refused(kernel)
    rid = pending_requests(store)[0]["id"]
    with pytest.raises(SystemExit) as stopped:
        _run(tmp_path, env, "approve", rid, "--hours", hours)
    assert stopped.value.code == 2
    assert "argument --hours: must be a whole number from 1" in capsys.readouterr().err
    assert open_grants(store) == []


def test_only_a_pending_request_can_be_decided(site, tmp_path, capsys):
    _store, env = site
    assert _run(tmp_path, env, "approve", "r" + "ab" * 7 + "c") == 1
    assert "approve: no pending request" in capsys.readouterr().err
    assert _run(tmp_path, env, "deny", "not-an-id") == 1
    assert "deny: a request id is the letter r and 15 hex digits" in (
        capsys.readouterr().err
    )


# -- when a grant does not hold --------------------------------------------------------


def _set_aside(store):
    void = agents_dir(store) / "grants" / "void"
    return sorted(void.iterdir()) if void.is_dir() else []


def _granted(kernel, site, tmp_path, *extra):
    store, env = site
    _refused(kernel)
    rid = pending_requests(store)[0]["id"]
    assert _run(tmp_path, env, "approve", rid, *extra) == 0
    return rid


def test_a_grant_expires(kernel, site, tmp_path):
    store, _env = site
    _granted(kernel, site, tmp_path, "--hours", "1")
    sha = _sha(store)
    assert len(open_grants(store)) == 1
    later = datetime.now(timezone.utc) + timedelta(hours=1, minutes=1)
    assert use_grant(store, "CEO", "publish", "alerts", sha, now=later) is None
    # A grant that did not hold when it was tried is set aside and kept.
    assert open_grants(store) == [] and len(_set_aside(store)) == 1
    assert use_grant(store, "CEO", "publish", "alerts", sha) is None


def test_a_grant_tried_before_its_signing_time_does_not_hold(kernel, site, tmp_path):
    store, _env = site
    _granted(kernel, site, tmp_path, "--hours", "1")
    before = datetime.now(timezone.utc) - timedelta(minutes=1)
    assert use_grant(store, "CEO", "publish", "alerts", _sha(store), now=before) is None
    assert len(_set_aside(store)) == 1


def test_a_grant_within_its_hours_is_used(kernel, site, tmp_path):
    store, _env = site
    _granted(kernel, site, tmp_path, "--hours", "1")
    soon = datetime.now(timezone.utc) + timedelta(minutes=59)
    used = use_grant(store, "CEO", "publish", "alerts", _sha(store), now=soon)
    assert used["approved_by"] == "jdoe" and _set_aside(store) == []


def test_a_renewed_manifest_cancels_a_grant(kernel, site, tmp_path):
    _store, env = site
    _granted(kernel, site, tmp_path)
    args = ["sponsor", "CEO", "--type", "core", "--publish", "orders", "--replace"]
    assert _run(tmp_path, env, *args) == 0
    _refused(kernel)


def test_a_suspended_agent_cannot_use_a_grant(kernel, site, tmp_path):
    store, env = site
    _granted(kernel, site, tmp_path)
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    with pytest.raises(UnsponsoredAgentError, match="suspended"):
        kernel.publish_event("alerts", {}, by=kernel.ceo)
    assert len(open_grants(store)) == 1


def test_a_grant_from_an_approver_who_lost_the_role_does_not_hold(
    kernel, site, tmp_path
):
    store, _env = site
    _granted(kernel, site, tmp_path)
    sha = _sha(store)
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    assert use_grant(store, "CEO", "publish", "alerts", sha) is None


@pytest.mark.parametrize(
    "change",
    [
        lambda g: g.update(target="news"),
        lambda g: g.update(agent="Worker"),
        lambda g: g.update(list="subscribe"),
        lambda g: g.update(hours=168),
        lambda g: g.update(hours=10**13),
        lambda g: g.update(hours="24"),
        lambda g: g.update(hours=0),
        lambda g: g.update(signed_at="2030-01-01T00:00:00Z"),
        lambda g: g["by"].update(user="mallory"),
        lambda g: g.update(signature="00" * 70),
        lambda g: g.update(action="deny"),
        lambda g: g.pop("signature"),
    ],
)
def test_an_edited_grant_does_not_hold(kernel, site, tmp_path, change):
    store, _env = site
    rid = _granted(kernel, site, tmp_path)
    path = agents_dir(store) / "grants" / f"{rid}.json"
    grant = json.loads(path.read_text())
    change(grant)
    path.write_text(json.dumps(grant))
    _refused(kernel)
    # Not used: set aside, so the call can be asked for again.
    assert not path.exists() and len(_set_aside(store)) == 1
    assert not (path.parent / "used").exists()
    assert [r["id"] for r in pending_requests(store)] == [rid]


def test_a_grant_filed_under_another_requests_id_does_not_hold(kernel, site, tmp_path):
    store, _env = site
    rid = _granted(kernel, site, tmp_path)  # a real grant: CEO may publish on alerts
    _refused(kernel, "news")
    other = request_id("CEO", "publish", "news", _sha(store))
    grants = agents_dir(store) / "grants"
    (grants / f"{other}.json").write_bytes((grants / f"{rid}.json").read_bytes())
    _refused(kernel, "news")
    assert not (grants / f"{other}.json").exists() and len(_set_aside(store)) == 1
    kernel.publish_event(
        "alerts", {}, by=kernel.ceo
    )  # the grant still holds for its own call


def test_stored_data_can_be_granted_once(kernel, site, tmp_path):
    store, env = site
    with pytest.raises(PermissionDeniedError):
        kernel.store_data("reports.q3", {"n": 1}, by=kernel.ceo)
    rid = request_id("CEO", "data", "reports.q3", _sha(store))
    assert _run(tmp_path, env, "approve", rid) == 0
    kernel.store_data("reports.q3", {"n": 1}, by=kernel.ceo)
    with pytest.raises(PermissionDeniedError):
        kernel.read_data("reports.q3", by=kernel.ceo)  # one call, not the key


def test_a_grant_is_used_by_one_call_of_two(kernel, site, tmp_path):
    store, _env = site
    _granted(kernel, site, tmp_path)
    sha = _sha(store)
    first = use_grant(store, "CEO", "publish", "alerts", sha)
    assert first is not None
    assert use_grant(store, "CEO", "publish", "alerts", sha) is None


# -- denying, and listing --------------------------------------------------------------


def test_a_denied_request_is_not_filed_again_under_the_same_manifest(
    kernel, site, tmp_path, capsys
):
    store, env = site
    _refused(kernel)
    rid = pending_requests(store)[0]["id"]
    assert _run(tmp_path, env, "deny", rid) == 0
    assert f"request {rid} denied by Jane Doe (jdoe): CEO publish alerts" in (
        capsys.readouterr().out
    )
    (denied,) = _log(store, "agent_request_denied")
    assert (denied["actor"], denied["resource"]) == ("jdoe", "CEO")
    assert denied["details"]["request"] == rid and "hours" not in denied["details"]
    for _ in range(2):
        _refused(kernel)
    assert pending_requests(store) == [] and open_grants(store) == []
    record = json.loads(
        (agents_dir(store) / "requests" / "denied" / f"{rid}.json").read_text()
    )
    assert record["action"] == "deny" and record["by"]["user"] == "jdoe"
    args = ["sponsor", "CEO", "--type", "core", "--publish", "orders", "--replace"]
    assert _run(tmp_path, env, *args) == 0
    _refused(kernel)  # a new manifest: the question can be asked again
    assert len(pending_requests(store)) == 1


def test_requests_lists_what_waits_and_what_is_granted(kernel, site, tmp_path, capsys):
    store, env = site
    assert agents_cli.cli(["requests"], env) == 0
    assert capsys.readouterr().out.strip() == "no requests waiting and no grants open"
    _refused(kernel, "alerts")
    _refused(kernel, "news")
    news = request_id("CEO", "publish", "news", _sha(store))
    assert _run(tmp_path, env, "approve", news) == 0
    capsys.readouterr()
    assert agents_cli.cli(["requests"], env) == 0
    waiting, granted = capsys.readouterr().out.strip().splitlines()
    assert "CEO  publish  alerts  requested 20" in waiting
    assert f"{news}  CEO  publish  news  granted by jdoe until 20" in granted


def test_the_module_keeps_no_payload_in_a_request():
    fields = {
        "version",
        "id",
        "agent",
        "list",
        "target",
        "manifest_sha256",
        "requested_at",
    }
    assert agent_requests.REQUEST_VERSION == 1 and len(fields) == 7
    assert (agent_requests.DEFAULT_HOURS, agent_requests.MAX_HOURS) == (24, 168)
