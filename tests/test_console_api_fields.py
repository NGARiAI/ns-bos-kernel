"""The read methods of the console API that carry the kernel's version and node
id, the facts of each agent's manifest, the digest and signature verdicts of each pending
change, and the figures of each open trip (docs/CONSOLE_API.md)."""

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from console_site import ConsoleSite
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import core.kernel as kernel_module
from core.kernel import console_api
from core.kernel.data_plane import agent_manifest as am
from core.kernel.data_plane import changes as ch
from core.kernel.data_plane import changes_cli, node_id

NOW = "%Y-%m-%dT%H:%M:%SZ"
LIST_MAX_PLUS = console_api.LIST_MAX + 5
TASK = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def site(tmp_path, monkeypatch):
    made = ConsoleSite(tmp_path, monkeypatch)
    node_id.ensure_node(made.store)
    yield made
    made.stop()
    made.kernel.stop()


@pytest.fixture
def flat_am(site):
    """The copy of the manifest module the console API imports."""
    import data_plane.agent_manifest as flat

    return flat


@pytest.fixture
def live(site):
    site.serve()
    site.hello()
    return site


def stamp(delta=timedelta(0)):
    return (datetime.now(timezone.utc) + delta).strftime(NOW)


def sponsor(site, name, *, tools=("search", "mail"), days=90, tamper=False):
    """A manifest for `name`, signed by alice's key as a sponsor."""
    site.set_files_roles({"alice": ["admin", "sponsor"]})
    signed = stamp()
    body = {
        "version": 1,
        "agent": name,
        "agent_type": "strategic",
        "permissions": {
            "tools": list(tools), "data": [], "publish": [], "subscribe": [],
            "tasks_for": [],
        },
        "not_before": signed,
        "not_after": stamp(timedelta(days=days)),
        "sponsor": {
            "user": "alice",
            "name": "Alice",
            "fingerprint": site.fingerprints["alice"],
        },
        "signed_at": signed,
        "nonce": "ab" * 16,
    }  # fmt: skip
    signature = site.keys["alice"].sign(
        am.signed_message(body), ec.ECDSA(hashes.SHA256())
    )
    manifest = {**body, "signature": signature.hex()}
    if tamper:
        manifest["permissions"]["tools"].append("shell")
    path = am.manifest_path(site.store, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(am.canonical(manifest) + b"\n")
    site.service._cache.clear()
    return manifest


def agent(site, sid, name):
    return site.ok("agent", sid=sid, name=name)


def pause(site, agent_name="Worker", **over):
    record = {
        "version": 1, "trip": "ab" * 8, "agent": agent_name, "reason": "steps",
        "limit": "task_steps", "count": 25, "value": 25, "task": TASK,
        "source": "manifest", "paused_at": stamp(),
    }  # fmt: skip
    record = {**record, **over}
    assert am.file_pause(site.store, record)
    return record


def raw_pause(site, agent_name, data: bytes):
    path = am.pause_path(site.store, agent_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def draft(site, summary="a change", cls="console.session", ops=None):
    ops = ops or [{"op": "set", "path": "/console/marking", "value": "CUI//SP"}]
    request, lines = changes_cli.draft_request(
        site.store, cls, ops, "alice", summary, None, None, None
    )
    site.service._cache.clear()
    return request, lines[1].split()[1]


def sign_file(site, request, role, user, *, real=False, sha=None, fp=None, key=None):
    """A signature file of user for the request, as the command line files one:
    signed with the operator's key when real, else with the signature 00."""
    node = request["node"]
    fp = fp or site.fingerprints[user]
    sha = sha or ch.change_sha256(request)
    body = ch.signature_body(
        role, sha, node, user, user.capitalize(), fp, stamp(), "cd" * 16, None,
        stamp(timedelta(minutes=30)),
    )  # fmt: skip
    signature = "00"
    if real:
        signature = (
            (key or site.keys[user])
            .sign(ch.signature_message(body), ec.ECDSA(hashes.SHA256()))
            .hex()
        )
    path = ch.signature_path(site.store, request["id"], role, user)
    path.parent.mkdir(parents=True, exist_ok=True)
    ch.publish(path, ch.record_bytes(body, signature))
    site.service._cache.clear()


def rewrite(site, request):
    ch.request_path(site.store, request["id"]).write_bytes(ch.request_bytes(request))
    site.service._cache.clear()


def pending(site, sid):
    return site.ok("approvals", sid=sid)["pending_changes"]


# -- the version and the node id -----------------------------------------------


def test_the_overview_gives_the_kernel_version_and_the_node_id(live):
    kernel = live.ok("overview", sid=live.login("bob"))["kernel"]
    assert kernel["version"] == kernel_module.VERSION
    assert kernel["node"] == node_id.read_node(live.store)
    assert re.fullmatch(r"[0-9a-f]{32}", kernel["node"])
    assert kernel["unread"] == {}


def test_a_node_id_that_is_missing_or_damaged_is_none_with_its_reason(live):
    sid = live.login("bob")
    path = node_id.node_path(live.store)
    path.write_text("{ not json")
    kernel = live.ok("overview", sid=sid)["kernel"]
    assert kernel["node"] is None and kernel["unread"] == {"node": "unreadable"}
    path.unlink()
    kernel = live.ok("overview", sid=sid)["kernel"]
    assert kernel["node"] is None and kernel["unread"] == {"node": "none"}
    assert kernel["version"] == kernel_module.VERSION


def test_a_version_that_cannot_be_read_is_none_with_its_reason(live, monkeypatch):
    import aibom as flat

    monkeypatch.setattr(flat, "_kernel_version", lambda: None)
    kernel = live.ok("overview", sid=live.login("bob"))["kernel"]
    assert kernel["version"] is None and kernel["unread"] == {"version": "unavailable"}
    assert kernel["node"] is not None


# -- the manifest facts of an agent -------------------------------------------


def test_a_sponsored_agent_gives_the_facts_of_the_manifest_that_checks(live):
    manifest = sponsor(live, "Worker")
    live.kernel.register_agent("Worker", "strategic", "d")
    live.service._cache.clear()
    sid = live.login("bob")
    found = agent(live, sid, "Worker")
    assert found["manifest"] == "checks"
    assert found["manifest_sha256"] == am.manifest_sha256(manifest)
    assert found["signed_at"] == manifest["signed_at"]
    assert found["not_after"] == manifest["not_after"]
    assert found["agent_type"] == "strategic" and found["tools"] == ["mail", "search"]
    assert found["suspended"] is False and found["unread"] == {}
    (listed,) = [
        a for a in live.ok("agents", sid=sid)["agents"] if a["name"] == "Worker"
    ]
    assert listed == found


def test_a_manifest_that_does_not_check_gives_no_fact_and_says_why(live):
    sponsor(live, "Worker", tamper=True)
    sid = live.login("bob")
    found = agent(live, sid, "Worker")
    assert found["manifest"] == "does not check"
    facts = ("manifest_sha256", "signed_at", "not_after", "agent_type", "tools")
    for field in facts:
        assert found[field] is None
        assert found["unread"][field] == "signature"
    assert found["suspended"] is False and "suspended" not in found["unread"]


def test_an_agent_with_no_manifest_gives_no_fact(live):
    live.kernel.register_agent("Bare", "execution", "d")
    live.service._cache.clear()
    reply = live.raw("agent", {"sid": live.login("bob"), "name": "Bare"})
    found = reply["result"]
    assert found["manifest_sha256"] is None and found["tools"] is None
    assert found["unread"]["manifest_sha256"] == "missing"
    assert found["suspended"] is False
    assert found["detail"] == "missing"
    assert str(live.store) not in json.dumps(reply)


def test_the_sponsor_of_a_manifest_that_does_not_check_is_not_given(live):
    manifest = sponsor(live, "Worker", tamper=True)
    path = am.manifest_path(live.store, "Worker")
    manifest["sponsor"]["name"] = "Car\u202eol"
    manifest["signature"] = "00"
    path.write_bytes(am.canonical(manifest) + b"\n")
    live.service._cache.clear()
    reply = live.raw("agent", {"sid": live.login("bob"), "name": "Worker"})
    found = reply["result"]
    assert found["manifest"] == "does not check"
    assert found["sponsor"] is None and found["unread"]["sponsor"] == "malformed"
    assert found["detail"] == "malformed"
    assert "Car" not in json.dumps(reply)


def test_the_sponsor_of_a_manifest_that_checks_is_given(live):
    sponsor(live, "Worker")
    found = agent(live, live.login("bob"), "Worker")
    assert found["sponsor"] == {
        "user": "alice", "name": "Alice", "fingerprint": live.fingerprints["alice"],
    }  # fmt: skip
    assert found["detail"].startswith("sponsored by Alice (alice) until ")


def test_a_name_that_cannot_name_an_agent_is_not_looked_for_in_the_store(live):
    facts = live.service._manifest_facts(
        {"name": "../../../probe", "manifest": "does not check"}
    )
    assert facts["suspended"] is None
    assert facts["unread"]["suspended"] == "malformed"
    assert facts["unread"]["manifest_sha256"] == "malformed"


def test_an_expired_manifest_gives_no_fact(live):
    sponsor(live, "Worker", days=1)
    path = am.manifest_path(live.store, "Worker")
    manifest = json.loads(path.read_text())
    manifest["not_after"] = manifest["not_before"]
    path.write_bytes(am.canonical(manifest) + b"\n")
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Worker")
    assert found["manifest_sha256"] is None
    assert found["unread"]["not_after"] in ("malformed", "signature", "expired")


def test_a_suspended_agent_is_suspended_and_gives_no_manifest_fact(live):
    sponsor(live, "Worker")
    record = {"by": {"user": "alice"}, "suspended_at": stamp()}
    path = am.suspension_path(live.store, "Worker")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record))
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Worker")
    assert found["suspended"] is True
    assert found["manifest_sha256"] is None
    assert found["unread"]["manifest_sha256"] == "suspended"


def test_a_suspension_file_that_is_not_a_record_still_suspends(live):
    sponsor(live, "Worker")
    path = am.suspension_path(live.store, "Worker")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x00 damaged")
    live.service._cache.clear()
    assert agent(live, live.login("bob"), "Worker")["suspended"] is True


def test_a_suspension_that_cannot_be_looked_at_is_none_with_its_reason(live):
    sponsor(live, "Worker")
    folder = am.suspension_path(live.store, "Worker").parent
    folder.write_text("a file where the directory belongs")
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Worker")
    assert found["suspended"] is None
    assert found["unread"]["suspended"] == "unreadable"


def test_a_check_that_fails_in_another_way_gives_no_fact(live, flat_am, monkeypatch):
    sponsor(live, "Worker")
    sid = live.login("bob")

    def broken(store, name, now=None):
        raise OSError(5, "io error /secret/path")

    monkeypatch.setattr(flat_am, "check_agent", broken)
    live.service._cache.clear()
    reply = live.raw("agent", {"sid": sid, "name": "Worker"})
    found = reply["result"]
    assert found["unread"]["manifest_sha256"] == "changed"  # the list said it checks
    assert "secret" not in json.dumps(reply)

    def odd(store, name, now=None):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(flat_am, "check_agent", odd)
    live.kernel.register_agent("Bare", "execution", "d")
    live.service._cache.clear()
    found = agent(live, sid, "Bare")
    assert found["unread"]["manifest_sha256"] == "error"
    assert found["manifest_sha256"] is None


def test_an_io_error_in_the_check_is_unreadable(live, flat_am, monkeypatch):
    live.kernel.register_agent("Bare", "execution", "d")

    def broken(store, name, now=None):
        raise OSError(5, "io error")

    monkeypatch.setattr(flat_am, "check_agent", broken)
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Bare")
    assert found["unread"]["manifest_sha256"] == "unreadable"


def test_a_manifest_that_checks_for_the_read_but_not_the_list_is_not_trusted(
    live, flat_am, monkeypatch
):
    live.kernel.register_agent("Bare", "execution", "d")
    manifest = sponsor(live, "Other")
    facts = {
        "sha256": "f" * 64, "signed_at": manifest["signed_at"],
        "not_after": manifest["not_after"], "agent_type": "x",
        "permissions": {"tools": ["a"]},
    }  # fmt: skip
    monkeypatch.setattr(flat_am, "check_agent", lambda store, name, now=None: facts)
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Bare")
    assert found["manifest"] == "does not check"
    assert found["manifest_sha256"] is None
    assert found["unread"]["tools"] == "changed"


def test_every_fact_of_a_manifest_comes_from_the_one_read(live, flat_am, monkeypatch):
    sponsor(live, "Worker")
    real = flat_am.check_agent(live.store, "Worker")
    facts = {**real, "not_after": "2099-01-01T00:00:00Z", "sha256": "f" * 64}
    monkeypatch.setattr(flat_am, "check_agent", lambda store, name, now=None: facts)
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Worker")
    assert found["manifest_sha256"] == "f" * 64
    assert found["not_after"] == "2099-01-01T00:00:00Z"
    assert "until 2099-01-01T00:00:00Z" in found["detail"]
    assert found["unread"] == {}


@pytest.mark.parametrize(
    "change",
    [
        {"agent_type": "other"}, {"tools": ["other"]}, {"fingerprint": "e" * 64},
        {"models": ["m"]}, {"limits": {"tokens_per_day": 5}},
    ],
)  # fmt: skip
def test_two_reads_that_give_different_manifests_are_not_mixed(
    live, flat_am, monkeypatch, change
):
    sponsor(live, "Worker")
    real = flat_am.check_agent(live.store, "Worker")
    facts = {**real, "permissions": {**real["permissions"]}}
    for key, value in change.items():
        if key == "tools":
            facts["permissions"]["tools"] = value
        elif key == "models":
            facts["permissions"]["models"] = value
        else:
            facts[key] = value
    monkeypatch.setattr(flat_am, "check_agent", lambda store, name, now=None: facts)
    live.service._cache.clear()
    found = agent(live, live.login("bob"), "Worker")
    assert found["manifest"] == "checks"
    assert found["manifest_sha256"] is None
    assert found["unread"]["manifest_sha256"] == "changed"
    assert found["sponsor"] is None and found["detail"] == "changed"
    assert found["models"] is None and found["limits"] is None
    assert found["unread"]["models"] == found["unread"]["limits"] == "changed"


# -- the figures of a trip ---------------------------------------------------------


def test_a_trip_gives_its_limit_count_value_and_task(live):
    record = pause(live)
    (trip,) = live.ok("approvals", sid=live.login("bob"))["trips"]
    assert trip == {
        "trip": record["trip"], "agent": "Worker", "reason": "steps",
        "since": record["paused_at"], "limit": "task_steps", "count": 25,
        "value": 25, "task": TASK, "unread": {},
    }  # fmt: skip


def test_a_pause_file_that_is_not_a_record_gives_no_figure(live):
    raw_pause(live, "Worker", b"\x00 damaged")
    (trip,) = live.ok("approvals", sid=live.login("bob"))["trips"]
    names = ("reason", "since", "limit", "count", "value", "task")
    assert trip["trip"] is None and trip["agent"] == "Worker"
    for name in names:
        assert trip[name] is None and trip["unread"][name] == "malformed"


@pytest.mark.parametrize(
    "over",
    [
        {"count": "25"}, {"count": True}, {"count": -1}, {"value": None},
        {"limit": "task_tokens"}, {"reason": "other"}, {"task": 5},
        {"task": "x" * 129}, {"task": "bad\x07task"}, {"task": "not-a-task-id"}, {"source": "guess"},
        {"paused_at": "yesterday"}, {"paused_at": 5},
    ],
)  # fmt: skip
def test_a_pause_record_with_a_wrong_field_gives_no_figure_but_its_trip(live, over):
    record = pause(live, **over)
    (trip,) = live.ok("approvals", sid=live.login("bob"))["trips"]
    assert trip["trip"] == record["trip"]
    for name in ("reason", "since", "limit", "count", "value", "task"):
        assert trip[name] is None and trip["unread"][name] == "malformed"


def test_a_trip_id_that_is_not_one_is_not_given(live):
    pause(live, trip="not a trip id")
    (trip,) = live.ok("approvals", sid=live.login("bob"))["trips"]
    assert trip["trip"] is None


# -- the pending changes --------------------------------------------------------


def test_a_pending_change_gives_the_digest_the_command_line_prints(live):
    request, digest = draft(live, "raise the marking")
    (found,) = pending(live, live.login("bob"))
    derived = changes_cli._Loaded(live.store, request["id"]).derived
    assert found == {
        "id": request["id"], "change_sha256": digest, "class": "console.session",
        "summary": "raise the marking", "summary_ascii": "'raise the marking'",
        "derived": {
            k: derived[k] for k in ("dangerous", "approvals", "reduces_exposure")
        },
        "expires_at": request["expires_at"], "signatures": [], "unread": {},
    }  # fmt: skip
    assert digest == ch.change_sha256(ch.read_request(live.store, request["id"]))
    assert live.ok("approvals", sid=live.login("bob"))["changes"]["pending"] == [
        request["id"]
    ]


def verdicts(site):
    (found,) = pending(site, site.login("bob"))
    return {
        (x["role"], x["user"]): (x["signature_verifies"], x["reason"])
        for x in found["signatures"]
    }


def test_a_signature_that_checks_against_the_pinned_certificate_verifies(live):
    request, _ = draft(live)
    sign_file(live, request, "requester", "alice", real=True)
    sign_file(live, request, "approver", "carol", real=True)
    assert verdicts(live) == {
        ("requester", "alice"): (True, None),
        ("approver", "carol"): (True, None),
    }


def test_a_signature_file_with_a_bad_signature_does_not_verify(live):
    request, _ = draft(live)
    sign_file(live, request, "requester", "alice")
    assert verdicts(live) == {("requester", "alice"): (False, "signature")}


def test_a_signature_by_another_key_does_not_verify(live):
    request, _ = draft(live)
    sign_file(live, request, "requester", "alice", real=True, key=live.keys["bob"])
    assert verdicts(live) == {("requester", "alice"): (False, "signature")}


def test_a_signature_that_names_another_requests_digest_does_not_verify(live):
    _first, digest = draft(live, "first")
    second, _ = draft(live, "second")
    sign_file(live, second, "approver", "carol", real=True, sha=digest)
    (a, b) = pending(live, live.login("bob"))
    other = a if a["id"] == second["id"] else b
    assert other["signatures"] == [
        {
            "role": "approver",
            "user": "carol",
            "signature_verifies": False,
            "reason": "digest",
        }
    ]


def test_a_signature_by_a_name_that_is_no_operator_does_not_verify(live):
    request, _ = draft(live)
    sign_file(live, request, "approver", "zed", real=False, fp="e" * 64)
    assert verdicts(live) == {("approver", "zed"): (False, "not named")}


def test_a_signature_by_an_operator_with_no_pinned_certificate_does_not_verify(live):
    request, _ = draft(live)
    sign_file(live, request, "approver", "carol", real=True)
    (live.store / "operators" / "carol.pem").unlink()
    live.service._cache.clear()
    assert verdicts(live) == {("approver", "carol"): (False, "not pinned")}


def test_a_signature_file_that_is_not_a_record_hides_the_signatures_only(live):
    request, digest = draft(live)
    folder = ch.folder(live.store, ch.SIGNATURES) / request["id"]
    folder.mkdir(parents=True)
    (folder / "requester-alice.json").write_text("not json")
    live.service._cache.clear()
    (found,) = pending(live, live.login("bob"))
    assert found["signatures"] is None
    assert found["unread"] == {"signatures": "signature"}
    assert found["change_sha256"] == digest


def test_signatures_that_cannot_be_judged_have_no_verdict(live, monkeypatch):
    import data_plane.changes as flat

    request, _ = draft(live)
    sign_file(live, request, "requester", "alice", real=True)

    def broken(store):
        raise OSError(5, "io error")

    monkeypatch.setattr(flat, "identities_by_user", broken)
    (found,) = pending(live, live.login("bob"))
    assert found["signatures"] is None
    assert found["unread"] == {"signatures": "unreadable"}


def test_a_withdraw_signature_is_not_listed_as_a_signature(live):
    request, _ = draft(live)
    sign_file(live, request, "withdraw", "alice")
    assert pending(live, live.login("bob"))[0]["signatures"] == []


def unreadable(found, reason):
    names = (
        "change_sha256", "class", "summary", "summary_ascii", "derived",
        "expires_at", "signatures",
    )  # fmt: skip
    assert all(found[n] is None for n in names)
    assert found["unread"] == dict.fromkeys(names, reason)


def test_a_request_that_was_changed_in_the_store_is_unreadable(live):
    request, _ = draft(live)
    path = ch.request_path(live.store, request["id"])
    path.write_bytes(json.dumps(request, indent=1).encode())
    live.service._cache.clear()
    (found,) = pending(live, live.login("bob"))
    assert found["id"] == request["id"]
    unreadable(found, "digest")


def test_a_request_for_another_node_is_unreadable(live):
    request, _ = draft(live)
    rewrite(live, {**request, "node": "0" * 32})
    (found,) = pending(live, live.login("bob"))
    unreadable(found, "node")


def test_a_request_that_expired_is_unreadable(live):
    request, _ = draft(live)
    past = {
        **request,
        "created_at": stamp(timedelta(hours=-5)),
        "expires_at": stamp(timedelta(hours=-1)),
    }
    rewrite(live, past)
    unreadable(pending(live, live.login("bob"))[0], "expired")


def test_a_request_drafted_on_an_older_version_is_unreadable(live):
    draft(live)
    live.change(marking="CUI//CHANGED")
    live.service._cache.clear()
    unreadable(pending(live, live.login("bob"))[0], "stale")


def test_a_request_whose_check_fails_in_another_way_is_unreadable(live, monkeypatch):
    draft(live)

    def odd(*args, **kwargs):
        raise RuntimeError("secret detail /etc/path")

    import data_plane.changes_cli as flat

    monkeypatch.setattr(flat, "_checked", odd)
    sid = live.login("bob")
    reply = live.raw("approvals", {"sid": sid})
    unreadable(reply["result"]["pending_changes"][0], "unreadable")
    assert "secret detail" not in json.dumps(reply)


def test_a_reason_that_is_not_a_short_word_is_given_as_unreadable(live, monkeypatch):
    draft(live)
    import data_plane.changes as flat_changes
    import data_plane.changes_cli as flat

    def long(*args, **kwargs):
        raise flat_changes.ChangeError("m", "x" * 33)

    monkeypatch.setattr(flat, "_checked", long)
    unreadable(pending(live, live.login("bob"))[0], "unreadable")

    def odd(*args, **kwargs):
        raise flat_changes.ChangeError("m", 5)

    monkeypatch.setattr(flat, "_checked", odd)
    live.service._cache.clear()
    unreadable(pending(live, live.login("bob"))[0], "unreadable")


def test_the_pending_changes_are_read_under_the_audit_key(live, monkeypatch):
    import data_plane.console_settings as flat_cs

    draft(live)
    seen = []
    real = flat_cs.scan

    def spy(store, mac_key=None, wait=None):
        seen.append(mac_key)
        return real(store, mac_key, wait)

    monkeypatch.setattr(flat_cs, "scan", spy)
    live.service._cache.clear()
    pending(live, live.login("bob"))
    key = live.kernel.data_plane._audit_mac_key
    assert seen and all(k == key and k is not None for k in seen)


def test_the_pending_changes_are_kept_a_few_seconds(live):
    draft(live)
    sid = live.login("bob")
    assert len(pending(live, sid)) == 1
    live.service._cache.clear()
    draft(live, "another")
    assert len(pending(live, sid)) == 2


def test_a_change_pending_gives_no_confirm_code(live):
    request, _ = draft(live)
    reply = live.raw("approvals", {"sid": live.login("bob")})
    assert "code" not in json.dumps(reply["result"]).lower().replace("class", "")
    assert request["id"] in json.dumps(reply["result"])


def close(site, change_id):
    """A file in applied/, as the engine leaves one."""
    path = ch.folder(site.store, ch.APPLIED) / f"{change_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}")


def withdraw_mark(site, change_id, name=None):
    """The file `changes withdraw` leaves for a request that does not reduce
    exposure."""
    path = ch.folder(site.store, ch.WITHDRAWN) / (name or change_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(am.canonical({"user": "alice"}) + b"\n")
    site.service._cache.clear()


def test_closed_requests_do_not_hide_a_live_one(live):
    request, _ = draft(live)
    for n in range(LIST_MAX_PLUS):
        junk = f"{n + 0x100:016x}"
        ch.request_path(live.store, junk).write_bytes(b"{}")
        close(live, junk)
    live.service._cache.clear()
    sid = live.login("bob")
    listed = live.ok("approvals", sid=sid)
    assert [x["id"] for x in listed["pending_changes"]] == [request["id"]]
    assert listed["changes"]["pending"] == [request["id"]]


def test_a_name_that_is_not_an_id_is_not_a_request(live):
    request, _ = draft(live)
    folder = ch.folder(live.store, ch.PENDING)
    for name in ("notanid.json", f"{request['id']}.txt", ".hidden.json"):
        (folder / name).write_text("{}")
    live.service._cache.clear()
    listed = live.ok("approvals", sid=live.login("bob"))
    assert [x["id"] for x in listed["pending_changes"]] == [request["id"]]
    assert listed["changes"]["pending"] == [request["id"]]


def test_a_request_the_log_shows_applied_is_closed(live):
    request, _ = draft(live)
    number = live.change(marking="CUI//NEXT")
    junk = f"{number:016x}"
    ch.request_path(live.store, junk).write_bytes(b"{}")
    live.service._cache.clear()
    key = live.kernel.data_plane._audit_mac_key
    import data_plane.changes as flat
    import data_plane.console_settings as flat_cs

    state = flat_cs.scan(live.store, key)
    assert junk in state.consumed
    assert flat.open_requests(live.store, state) == [request["id"]]


def test_a_withdrawn_request_gives_the_reason_withdrawn(live):
    request, _ = draft(live)
    withdraw_mark(live, request["id"])
    with pytest.raises(ch.ChangeError) as caught:
        changes_cli._checked(live.store, request["id"], datetime.now(timezone.utc))
    assert caught.value.reason == "withdrawn"
    listed = live.ok("approvals", sid=live.login("bob"))
    assert listed["pending_changes"] == []
    assert listed["changes"]["pending"] == []
    assert listed["changes"]["withdrawn"] == [request["id"]]


def test_a_withdraw_mark_with_another_name_closes_nothing(live):
    request, _ = draft(live)
    withdraw_mark(live, request["id"], f"{request['id']}.json")
    changes_cli._checked(live.store, request["id"], datetime.now(timezone.utc))
    listed = live.ok("approvals", sid=live.login("bob"))
    assert [x["id"] for x in listed["pending_changes"]] == [request["id"]]
    assert listed["pending_changes"][0]["unread"] == {}
    assert listed["changes"]["pending"] == [request["id"]]


def test_a_withdraw_mark_does_not_close_a_request_that_reduces_exposure(live):
    request, _ = draft(
        live, cls="console.access",
        ops=[{"op": "set", "path": "/console/enabled", "value": False}],
    )  # fmt: skip
    assert changes_cli._Loaded(live.store, request["id"]).derived["reduces_exposure"]
    withdraw_mark(live, request["id"])
    changes_cli._checked(live.store, request["id"], datetime.now(timezone.utc))
    listed = live.ok("approvals", sid=live.login("bob"))
    assert [x["id"] for x in listed["pending_changes"]] == [request["id"]]
    assert listed["changes"]["pending"] == [request["id"]]


def test_a_mark_for_a_request_that_does_not_read_closes_nothing(live):
    junk = "0" * 13 + "100"
    ch.make_folders(live.store)
    ch.request_path(live.store, junk).write_bytes(b"{}")
    withdraw_mark(live, junk)
    listed = live.ok("approvals", sid=live.login("bob"))
    assert listed["changes"]["pending"] == [junk]


def test_more_requests_than_the_list_holds_are_counted_and_the_readable_come_first(
    live,
):
    request, _ = draft(live)
    for n in range(LIST_MAX_PLUS):
        ch.request_path(live.store, f"{n + 0x100:016x}").write_bytes(b"{}")
    live.service._cache.clear()
    listed = live.ok("approvals", sid=live.login("bob"))
    assert len(listed["pending_changes"]) == console_api.LIST_MAX
    assert listed["pending_changes"][0]["id"] == request["id"]
    assert listed["pending_changes"][0]["unread"] == {}
    assert listed["pending_changes"][1]["unread"]["change_sha256"] == "digest"
    assert listed["changes"]["pending"][0] == request["id"]
    assert len(listed["changes"]["pending"]) == console_api.LIST_MAX
    assert listed["pending_omitted"] == LIST_MAX_PLUS + 1 - console_api.LIST_MAX


def test_the_pending_build_uses_the_listing_kept_for_it(live, monkeypatch):
    draft(live)
    calls = []
    real = console_api.ConsoleApiService._open_requests

    def counted(self):
        calls.append(1)
        return real(self)

    monkeypatch.setattr(console_api.ConsoleApiService, "_open_requests", counted)
    live.service._cache.clear()
    live.ok("approvals", sid=live.login("bob"))
    assert len(calls) == 1


def test_a_file_that_does_not_start_like_a_request_is_not_read_whole(live, monkeypatch):
    import data_plane.changes as flat

    request, _ = draft(live)
    ch.request_path(live.store, "0" * 13 + "100").write_bytes(b"[{}," * 1000)
    seen = []
    real = flat.read_request

    def spy(store, change_id):
        seen.append(change_id)
        return real(store, change_id)

    monkeypatch.setattr(flat, "read_request", spy)
    live.service._cache.clear()
    shown, _omitted, _state = live.service._open_requests()
    assert shown == [request["id"], "0" * 13 + "100"]
    assert seen == [request["id"]]


def test_reading_stops_after_the_bytes_it_may_spend(live, monkeypatch):
    import data_plane.changes as flat

    monkeypatch.setattr(console_api, "READ_BYTES", 100)
    request, _ = draft(live)
    junk = [f"{n + 0x100:016x}" for n in range(3)]
    for change_id in junk:
        ch.request_path(live.store, change_id).write_bytes(b'{"' + b"x" * 200)
    seen = []
    real = flat.read_request

    def spy(store, change_id):
        seen.append(change_id)
        return real(store, change_id)

    monkeypatch.setattr(flat, "read_request", spy)
    live.service._cache.clear()
    shown, omitted, _state = live.service._open_requests()
    assert seen == junk[:1]
    assert shown == [*junk, request["id"]] and omitted == 0


def test_the_withdrawn_list_holds_only_ids(live):
    ch.make_folders(live.store)
    folder = ch.folder(live.store, ch.WITHDRAWN)
    for name in (
        "notanid",
        ".hidden",
        "ABCDEF0123456789",
        "0" * 16,
        "0" * 16 + ".json",
    ):
        (folder / name).write_text("{}")
    live.service._cache.clear()
    listed = live.ok("approvals", sid=live.login("bob"))
    assert listed["changes"]["withdrawn"] == ["0" * 16]


def test_requests_are_listed_when_the_closed_folders_are_not_there(live):
    import shutil

    request, _ = draft(live)
    for closed in (ch.APPLIED, ch.WITHDRAWN):
        shutil.rmtree(ch.folder(live.store, closed), ignore_errors=True)
    live.service._cache.clear()
    listed = live.ok("approvals", sid=live.login("bob"))
    assert listed["changes"]["pending"] == [request["id"]]
    assert listed["changes"]["withdrawn"] == []


def test_a_few_requests_omit_none(live):
    draft(live)
    assert live.ok("approvals", sid=live.login("bob"))["pending_omitted"] == 0


def test_the_readable_requests_are_found_among_more_files_than_are_read(
    live, monkeypatch
):
    monkeypatch.setattr(console_api, "READ_ATTEMPTS", 3)
    request, _ = draft(live)
    for n in range(6):
        ch.request_path(live.store, f"{n + 0x100:016x}").write_bytes(b"{}")
    live.service._cache.clear()
    shown, omitted, _state = live.service._open_requests()
    assert shown == [f"{n + 0x100:016x}" for n in range(6)] + [request["id"]]
    assert omitted == 0


def test_a_build_reads_the_log_once(live, monkeypatch):
    import data_plane.console_settings as flat_cs

    for n in range(5):
        draft(live, f"change {n}")
    seen = []
    real = flat_cs.scan

    def counted(store, mac_key=None, wait=None):
        seen.append(1)
        return real(store, mac_key, wait)

    monkeypatch.setattr(flat_cs, "scan", counted)
    assert len(live.service._pending_changes()) == 5
    assert len(seen) == 1


def test_a_request_on_another_base_digest_is_stale(live):
    request, _ = draft(live)
    rewrite(live, {**request, "base_sha256": "1" * 64})
    unreadable(pending(live, live.login("bob"))[0], "stale")


def test_a_summary_with_confusable_characters_is_also_given_escaped(live):
    request, _ = draft(live, "the \u0430dmin\u0301 role")
    (found,) = pending(live, live.login("bob"))
    assert found["summary"] == request["summary"]
    assert found["summary_ascii"] == ascii(request["summary"])
    assert "\\u0430" in found["summary_ascii"] and found["summary"].isprintable()


def test_a_busy_build_is_refused_busy_and_a_failed_one_says_unreadable(
    live, monkeypatch
):
    draft(live)
    sid = live.login("bob")

    def busy(self):
        raise console_api.Refused("busy")

    monkeypatch.setattr(console_api.ConsoleApiService, "_pending_changes", busy)
    live.service._cache.clear()
    assert live.refused("approvals", sid=sid) == "busy"

    def broken(self):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(console_api.ConsoleApiService, "_pending_changes", broken)
    live.service._cache.clear()
    reply = live.raw("approvals", {"sid": sid})
    assert reply["result"]["pending_changes"] == {"error": "unreadable"}
    assert "secret" not in json.dumps(reply)


# -- who may see them ---------------------------------------------------------------


@pytest.mark.parametrize("user", ["bob", "alice", "carol", "dave"])
def test_every_console_role_reads_the_new_fields(live, user):
    sponsor(live, "Worker")
    pause(live, "Stopped")
    draft(live)
    sid = live.login(user)
    assert live.ok("overview", sid=sid)["kernel"]["node"]
    assert agent(live, sid, "Worker")["manifest_sha256"]
    approvals = live.ok("approvals", sid=sid)
    assert approvals["trips"][0]["count"] == 25
    assert approvals["pending_changes"][0]["change_sha256"]


def test_no_session_reads_nothing(live):
    assert live.refused("overview", sid="0" * 64) == "no session"
    assert live.refused("approvals", sid="0" * 64) == "no session"
    assert live.refused("agent", sid="0" * 64, name="Worker") == "no session"


def test_the_reads_change_nothing_in_the_store(live):
    sponsor(live, "Worker")
    pause(live)
    draft(live)
    sid = live.login("bob")

    def state():
        found = {}
        for part in ("agents", "changes", "operators", "console"):
            for path in sorted((live.store / part).rglob("*")):
                if path.is_file() and path.name not in ("current.lock", ".lock"):
                    found[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        return found

    before = state()
    for _ in range(2):
        live.ok("overview", sid=sid)
        live.ok("agents", sid=sid)
        live.ok("approvals", sid=sid)
    assert state() == before


def test_the_methods_are_still_read_only():
    assert console_api.CONSOLE_METHOD_ROLES["approvals"] == console_api.VIEWER
    assert console_api.CONSOLE_METHOD_ROLES["agent"] == console_api.VIEWER
    assert "approvals" not in console_api.STATE_CHANGING
