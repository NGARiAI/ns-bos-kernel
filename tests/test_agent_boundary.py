"""The agent authorization boundary under hostile input: files under
sovereign/agents/ that someone without a card placed or altered, arguments
an agent chose, and calls that race. Whatever is tried, a check ends in the
documented refusal and the other agents are served (docs/AGENT_IDENTITY.md)."""

import asyncio
import json
import logging
import os
import shutil
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.x509.oid import NameOID

import core.kernel as kernel_module
from core.kernel import NSBOSKernel, PermissionDeniedError, UnsponsoredAgentError
from core.kernel.data_plane import agent_requests, agents_cli
from core.kernel.data_plane.agent_manifest import (
    ManifestError,
    agents_dir,
    check_agent,
    manifest_path,
    manifest_sha256,
    read_record,
    superseded_name,
    suspension,
    was_replaced,
)
from core.kernel.data_plane.agent_requests import pending_requests
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.data_plane.redact import redact
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """(store, env): one named operator, jdoe, with a software card, and two
    sponsored agents. CEO may publish on `orders`; Worker may do nothing."""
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
    for argv in (
        ["sponsor", "CEO", "--type", "core", "--publish", "orders"],
        ["sponsor", "Worker", "--type", "core"],
    ):
        assert agents_cli.cli([*argv, "--pin-file", str(tmp_path / "pin")], env) == 0
    return store, env


@pytest.fixture
def cli(site, tmp_path):
    """Run `agents ARGV` with jdoe's card and PIN; returns the exit code."""
    _store, env = site

    def run(*argv):
        return agents_cli.cli([*argv, "--pin-file", str(tmp_path / "pin")], env)

    return run


@pytest.fixture
def entries(site):
    """The audit entries with one of the given actions, oldest first."""
    store, _env = site

    def read(*actions):
        log = store / "audit" / "sovereign_audit.log"
        found = [json.loads(line) for line in log.read_text().splitlines()]
        return [e for e in found if e["action"] in actions]

    return read


@pytest.fixture
def kernel(site):
    kernel = NSBOSKernel()
    kernel.ceo = kernel.register_agent("CEO", "core")
    kernel.worker = kernel.register_agent("Worker", "core")
    return kernel


def _sha(store, agent):
    return manifest_sha256(json.loads(manifest_path(store, agent).read_text()))


# -- dates no calendar holds -----------------------------------------------------------


def _unsigned_manifest(store, agent="CEO", agent_type="core"):
    """What someone with no card can write: any JSON of a manifest's shape,
    here with dates at the end of the last year a date can hold."""
    lists = ("tools", "data", "publish", "subscribe", "tasks_for")
    forged = {
        "version": 1,
        "agent": agent,
        "agent_type": agent_type,
        "permissions": {name: [] for name in lists},
        "not_before": "9999-12-30T00:00:00Z",
        "not_after": "9999-12-31T00:00:00Z",
        "sponsor": {"user": "nobody", "name": "No Body", "fingerprint": "0" * 64},
        "signed_at": "2026-01-01T00:00:00Z",
        "nonce": "0" * 32,
        "signature": "00",
    }
    (agents_dir(store) / f"{agent}.json").write_text(json.dumps(forged))


def test_a_manifest_dated_at_the_end_of_time_is_refused_like_any_other(site):
    store, _env = site
    _unsigned_manifest(store)
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "not pinned"
    with pytest.raises(UnsponsoredAgentError):
        NSBOSKernel().register_agent("CEO", "core")


def test_agents_list_still_lists_every_agent_beside_such_a_manifest(site, capsys):
    store, env = site
    _unsigned_manifest(store)
    assert agents_cli.cli(["list"], env) == 1
    out = capsys.readouterr().out
    assert "CEO: NOT SPONSORED" in out
    assert "Worker: sponsored by Jane Doe (jdoe)" in out


def test_another_agents_queued_task_still_runs_beside_such_a_manifest(site, cli):
    store, _env = site
    for agent in ("CEO", "Worker"):
        assert (
            cli("sponsor", agent, "--type", "core", "--task-for", agent, "--replace")
            == 0
        )
    kernel = NSBOSKernel()
    ceo = kernel.register_agent("CEO", "core")
    worker = kernel.register_agent("Worker", "core")
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    kernel.create_task(ceo, "x", {"for": "ceo"}, by=ceo)
    kernel.create_task(worker, "x", {"for": "worker"}, by=worker)
    _unsigned_manifest(store)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == [{"for": "worker"}]
    tasks = kernel.agent_runtime.scheduler.tasks.values()
    assert {t.payload["for"]: t.status for t in tasks} == {
        "ceo": "error",
        "worker": "completed",
    }


def test_the_kernel_starts_beside_such_a_manifest(site, tmp_path, monkeypatch, caplog):
    store, _env = site
    _unsigned_manifest(store, agent="CEO", agent_type="strategic")

    def stop_at_the_first_tick(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(kernel_module.time, "sleep", stop_at_the_first_tick)
    try:
        with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
            kernel_module.main([])
    finally:
        root = logging.getLogger()
        for handler in list(root.handlers):
            if isinstance(handler, logging.FileHandler) and (
                str(tmp_path) in handler.baseFilename
            ):
                root.removeHandler(handler)
                handler.close()
    assert "agent 'CEO' is not registered" in caplog.text


def test_a_span_longer_than_a_year_is_still_malformed(site):
    store, _env = site
    path = manifest_path(store, "CEO")
    manifest = json.loads(path.read_text())
    manifest["not_before"], manifest["not_after"] = (
        "2026-01-01T00:00:00Z",
        "2027-01-03T00:00:00Z",
    )
    path.write_text(json.dumps(manifest))
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "malformed"


def test_a_grant_dated_at_the_end_of_time_lets_nothing_through(site, kernel):
    store, _env = site
    rid = agent_requests.request_id(
        "Worker", "publish", "alerts", _sha(store, "Worker")
    )
    body = agent_requests.decision_body(
        {"id": rid, "agent": "Worker", "list": "publish", "target": "alerts",
         "manifest_sha256": _sha(store, "Worker")},
        "approve", 168,
    )  # fmt: skip
    body.update(
        by={"user": "jdoe", "name": "Jane Doe", "fingerprint": "0" * 64},
        signed_at="9999-12-31T23:00:00Z",
        nonce="0" * 32,
    )
    grants = agents_dir(store) / "grants"
    grants.mkdir(exist_ok=True)
    (grants / f"{rid}.json").write_text(json.dumps({**body, "signature": "00"}))
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.worker)


# -- one approval, one call ------------------------------------------------------------


def _approved_and_used(kernel, store, cli):
    """CEO publishes once on `alerts` under an approval; returns the request
    id and the path of the used grant's record."""
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 0}, by=kernel.ceo)
    (request,) = pending_requests(store)
    assert cli("approve", request["id"]) == 0
    kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    (used,) = (agents_dir(store) / "grants" / "used").iterdir()
    return request["id"], used


def test_a_used_grant_put_back_lets_no_second_call_through(kernel, site, cli, entries):
    store, _env = site
    rid, used = _approved_and_used(kernel, store, cli)
    shutil.copy(used, agents_dir(store) / "grants" / f"{rid}.json")
    assert agent_requests.open_grants(store) == []  # it is not listed as waiting
    # The record alone is enough, for a caller without the kernel's log.
    assert agent_requests.spent(store, rid) is True
    assert (
        agent_requests.use_grant(store, "CEO", "publish", "alerts", _sha(store, "CEO"))
        is None
    )
    shutil.copy(used, agents_dir(store) / "grants" / f"{rid}.json")
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 2}, by=kernel.ceo)
    assert len(entries("agent_grant_used")) == 1


def test_a_used_grant_put_back_with_its_record_removed_is_still_spent(
    kernel, site, cli, entries
):
    # The record of the use is a file like the grant. The audit entry is keyed.
    store, _env = site
    rid, used = _approved_and_used(kernel, store, cli)
    shutil.move(used, agents_dir(store) / "grants" / f"{rid}.json")
    assert agent_requests.spent(store, rid) is False
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 2}, by=kernel.ceo)
    assert len(entries("agent_grant_used")) == 1
    # It is set aside, so the call can be asked for again.
    assert not (agents_dir(store) / "grants" / f"{rid}.json").exists()
    assert len(list((agents_dir(store) / "grants" / "void").iterdir())) == 1


def test_no_grant_is_spent_before_it_is_used(site):
    store, _env = site
    assert agent_requests.spent(store, "r" + "0" * 15) is False
    (agents_dir(store) / "grants" / "used").mkdir(parents=True)
    (agents_dir(store) / "grants" / "used" / ("r" + "1" * 15 + ".x.json")).write_text(
        "{}"
    )
    assert agent_requests.spent(store, "r" + "1" * 15) is True
    assert agent_requests.spent(store, "r" + "1" * 14) is False


def test_the_log_is_asked_for_an_entry_by_action_and_detail(kernel, site, cli):
    store, _env = site
    plane = kernel.data_plane
    rid, _used = _approved_and_used(kernel, store, cli)
    assert plane.audit_holds("agent_grant_used", "request", rid) is True
    assert plane.audit_holds("agent_denied", "request", rid) is True
    assert plane.audit_holds("agent_grant_used", "target", rid) is False
    assert plane.audit_holds("agent_registered", "request", rid) is False
    assert plane.audit_holds("agent_grant_used", "request", rid[:-1]) is False
    assert plane.audit_holds("agent_grant_used", "request", "r" + "0" * 15) is False


# -- who may approve -------------------------------------------------------------------


def _pinned_without_a_name(store):
    """A certificate pinned under operators/ with no operator file, and its key."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Unnamed Card")])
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
    (store / "operators" / "unnamed.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    return key, cert.fingerprint(hashes.SHA256()).hex()


@pytest.mark.parametrize(
    "signer", [{"user": None, "name": None}, {"user": "", "name": ""}]
)
def test_a_grant_signed_with_a_certificate_no_operator_holds_lets_nothing_through(
    kernel, site, entries, signer
):
    store, _env = site
    key, fp = _pinned_without_a_name(store)
    sha = _sha(store, "CEO")
    rid = agent_requests.request_id("CEO", "publish", "alerts", sha)
    body = agent_requests.decision_body(
        {"id": rid, "agent": "CEO", "list": "publish", "target": "alerts",
         "manifest_sha256": sha},
        "approve", 24,
    )  # fmt: skip
    signed_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    body.update(
        by={**signer, "fingerprint": fp},
        signed_at=signed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        nonce="00" * 16,
    )
    signature = key.sign(
        agent_requests.approval_message(body), ec.ECDSA(hashes.SHA256())
    )
    grants = agents_dir(store) / "grants"
    grants.mkdir(mode=0o700)
    (grants / f"{rid}.json").write_text(
        json.dumps({**body, "signature": signature.hex()})
    )
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    assert entries("agent_grant_used") == []


# -- a subscriber is not its publisher -------------------------------------------------


@pytest.fixture
def listening(kernel, cli):
    """Worker's manifest lists `orders` under subscribe; returns what a
    callback Worker subscribed with has received."""
    assert cli(
        "sponsor", "Worker", "--type", "core", "--subscribe", "orders", "--replace"
    ) == 0  # fmt: skip
    received = []
    kernel.subscribe_event("orders", received.append, by=kernel.worker)
    return received


def test_an_agent_registered_from_a_subscriber_is_recorded_on_its_own(
    kernel, site, cli, entries, listening
):
    store, _env = site
    assert cli("sponsor", "Third", "--type", "core") == 0
    registered = []
    kernel.subscribe_event(
        "orders",
        lambda message: registered.append(kernel.register_agent("Third", "core")),
        by=kernel.worker,
    )
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    (third,) = registered
    (entry,) = [e for e in entries("agent_registered") if e["resource"] == third]
    assert (entry["actor"], entry["details"]["name"]) == ("kernel", "Third")
    assert entry["details"]["manifest"] == _sha(store, "Third")
    assert entry["details"]["sponsor"] == "jdoe"


def test_a_call_that_names_no_agent_is_refused_inside_a_subscriber_too(
    kernel, entries, listening
):
    outcome = []

    def subscriber(message):
        if message.get("echo"):
            return
        for call in (
            lambda: kernel.agent_runtime.publish_event("orders", {"echo": True}),
            lambda: kernel.data_plane.store_encrypted("orders.note", {"n": 1}),
            lambda: kernel.publish_event("orders", {"echo": True}),
        ):
            try:
                call()
                outcome.append("let through")
            except PermissionError:
                outcome.append("refused")

    kernel.subscribe_event("orders", subscriber, by=kernel.worker)
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert outcome == ["refused", "refused", "refused"]
    assert listening == [{"n": 1}]
    assert len(entries("event_published")) == 1  # the publisher's own, no other
    refused = [
        e for e in entries("agent_denied") if e["details"]["reason"] == "no agent named"
    ]
    # Both publishes on orders are one refusal, recorded once (AUDIT_LOG.md).
    assert [(e["actor"], e["resource"]) for e in refused] == [
        ("kernel", "publish"), ("kernel", "data"),
    ]  # fmt: skip


def test_a_subscriber_that_names_itself_acts_as_itself(kernel, cli, entries, listening):
    assert cli(
        "sponsor", "Worker", "--type", "core", "--subscribe", "orders",
        "--publish", "done", "--replace",
    ) == 0  # fmt: skip
    kernel.subscribe_event(
        "orders",
        lambda message: kernel.publish_event("done", {"n": 1}, by=kernel.worker),
        by=kernel.worker,
    )
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    kernel.publish_event("orders", {"n": 2}, by=kernel.ceo)
    actors = [e["actor"] for e in entries("event_published")]
    # The publisher's context is whole again after each delivery.
    assert actors == ["agent:CEO", "agent:Worker", "agent:CEO", "agent:Worker"]


def test_a_delivery_leaves_the_publishers_own_context_as_it_was(kernel):
    seen = []
    with kernel._as(kernel.ceo):
        publisher = kernel._acting.get()
        kernel._deliver(
            lambda message: seen.append(kernel._acting.get()), {}, "t", None
        )
        assert kernel._acting.get() is publisher
    assert seen == [None]


# -- a subscription is held to its agent at every message ------------------------------


def _held_back(entries):
    return [
        (e["actor"], e["details"]["target"], e["details"]["reason"])
        for e in entries("agent_denied")
        if e["resource"] == "subscribe"
    ]


def test_a_suspended_agent_receives_no_more_messages(kernel, cli, entries, listening):
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert cli("suspend", "Worker") == 0
    for n in (2, 3, 4):
        kernel.publish_event("orders", {"n": n}, by=kernel.ceo)
    assert listening == [{"n": 1}]
    # Recorded once, under the agent, and not once a message.
    assert _held_back(entries) == [("agent:Worker", "orders", "suspended")]
    assert cli("resume", "Worker") == 0
    kernel.publish_event("orders", {"n": 5}, by=kernel.ceo)
    assert listening == [{"n": 1}, {"n": 5}]
    assert cli("suspend", "Worker") == 0
    kernel.publish_event("orders", {"n": 6}, by=kernel.ceo)
    assert listening == [{"n": 1}, {"n": 5}]
    assert _held_back(entries) == [("agent:Worker", "orders", "suspended")] * 2


def test_an_agent_whose_manifest_does_not_list_the_topic_receives_no_more(
    kernel, cli, entries, listening
):
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert cli("sponsor", "Worker", "--type", "core", "--replace") == 0
    kernel.publish_event("orders", {"n": 2}, by=kernel.ceo)
    kernel.publish_event("orders", {"n": 3}, by=kernel.ceo)
    assert listening == [{"n": 1}]
    assert _held_back(entries) == [("agent:Worker", "orders", "not listed")]
    assert cli(
        "sponsor", "Worker", "--type", "core", "--subscribe", "orders", "--replace"
    ) == 0  # fmt: skip
    kernel.publish_event("orders", {"n": 4}, by=kernel.ceo)
    assert listening == [{"n": 1}, {"n": 4}]


def test_an_agent_whose_sponsorship_ended_receives_no_more(
    kernel, site, entries, listening
):
    store, _env = site
    (store / "operators" / "jdoe.pem").rename(store / "operators" / "jdoe.pem.gone")
    with pytest.raises(UnsponsoredAgentError):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    (store / "operators" / "jdoe.pem.gone").rename(store / "operators" / "jdoe.pem")
    manifest_path(store, "Worker").unlink()
    kernel.publish_event("orders", {"n": 2}, by=kernel.ceo)
    assert listening == []
    assert _held_back(entries) == [("agent:Worker", "orders", "not sponsored")]


def test_the_other_subscribers_still_receive(kernel, cli, listening):
    assert cli(
        "sponsor", "CEO", "--type", "core", "--publish", "orders",
        "--subscribe", "orders", "--replace",
    ) == 0  # fmt: skip
    own = []
    kernel.subscribe_event("orders", own.append, by=kernel.ceo)
    assert cli("suspend", "Worker") == 0
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert (listening, own) == ([], [{"n": 1}])


def test_an_approval_of_one_call_does_not_make_a_subscription(
    kernel, site, cli, entries
):
    store, _env = site
    received = []
    with pytest.raises(PermissionDeniedError):
        kernel.subscribe_event("orders", received.append, by=kernel.ceo)
    (request,) = pending_requests(store)
    assert (request["list"], request["target"]) == ("subscribe", "orders")
    assert cli("approve", request["id"]) == 0
    with pytest.raises(PermissionDeniedError):
        kernel.subscribe_event("orders", received.append, by=kernel.ceo)
    assert entries("agent_grant_used") == []
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert received == []
    # The approval is for one reading of the topic, and is still there for it.
    assert len(kernel.read_events("orders", by=kernel.ceo)) == 1
    assert len(entries("agent_grant_used")) == 1
    with pytest.raises(PermissionDeniedError):
        kernel.read_events("orders", by=kernel.ceo)


def test_with_unsponsored_agents_allowed_a_subscription_is_still_held_to_suspension(
    site, cli, monkeypatch
):
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    kernel = NSBOSKernel()
    stray = kernel.register_agent("Stray", "core")
    received, unnamed = [], []
    kernel.subscribe_event("anything", received.append, by=stray)
    kernel.subscribe_event("anything", unnamed.append)
    kernel.publish_event("anything", {"n": 1})
    assert cli("suspend", "Stray") == 0
    kernel.publish_event("anything", {"n": 2})
    assert received == [{"n": 1}]
    assert unnamed == [{"n": 1}, {"n": 2}]


def test_a_subscription_made_inside_a_subscriber_is_not_the_publishers(
    site, cli, monkeypatch
):
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    kernel = NSBOSKernel()
    stray = kernel.register_agent("Stray", "core")
    later = []
    kernel.subscribe_event(
        "first", lambda m: kernel.agent_runtime.subscribe_event("second", later.append)
    )
    kernel.publish_event("first", {"n": 1}, by=stray)
    assert cli("suspend", "Stray") == 0
    kernel.publish_event("second", {"n": 2})
    assert later == [{"n": 2}]


def test_a_subscription_of_an_agent_that_is_gone_receives_nothing(
    kernel, listening, caplog
):
    del kernel.agent_runtime.registry.agents[kernel.worker]
    with caplog.at_level(logging.ERROR):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert listening == []
    assert "Subscriber callback failed" not in caplog.text


# -- a name that is not a file ---------------------------------------------------------

WAIT = 3  # seconds a read of a FIFO is given before it counts as stuck


def _outcome(call, fifo):
    """(whether call was still running after WAIT, what it raised). The FIFO
    is then given a writer and closed, so the thread always ends."""
    raised = []

    def run():
        try:
            call()
        except Exception as exc:  # noqa: BLE001 - handed to the test
            raised.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(WAIT)
    stuck = thread.is_alive()
    for _ in range(50):
        if not thread.is_alive():
            break
        try:
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass
        thread.join(0.1)
    return stuck, (raised[0] if raised else None)


def test_a_fifo_in_place_of_a_manifest_is_refused_not_waited_on(site):
    store, _env = site
    path = manifest_path(store, "Worker")
    path.unlink()
    os.mkfifo(path)
    stuck, raised = _outcome(lambda: check_agent(store, "Worker"), path)
    assert not stuck
    assert isinstance(raised, ManifestError) and raised.reason == "unreadable"


def test_a_fifo_among_the_requests_does_not_stop_another_agents_refusal(kernel, site):
    store, _env = site
    requests = agents_dir(store) / "requests"
    requests.mkdir(mode=0o700)
    fifo = requests / ("r" + "0" * 15 + ".json")
    os.mkfifo(fifo)
    stuck, raised = _outcome(
        lambda: kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo), fifo
    )
    assert not stuck
    assert isinstance(raised, PermissionDeniedError)
    assert [r["target"] for r in pending_requests(store)] == ["alerts"]


def test_a_fifo_in_place_of_a_suspension_still_suspends(kernel, site):
    store, _env = site
    suspended = agents_dir(store) / "suspended"
    suspended.mkdir(mode=0o700)
    fifo = suspended / "CEO.json"
    os.mkfifo(fifo)
    stuck, raised = _outcome(lambda: suspension(store, "CEO"), fifo)
    assert (stuck, raised) == (False, None)
    assert suspension(store, "CEO") == {}
    with pytest.raises(UnsponsoredAgentError, match="suspended"):
        kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)


def test_only_a_regular_file_is_read_and_no_more_than_asked(site, tmp_path):
    store, _env = site
    real = manifest_path(store, "CEO")
    assert read_record(real) == real.read_bytes()
    assert read_record(real, 10) == real.read_bytes()[:11]
    link = tmp_path / "link.json"
    link.symlink_to(real)
    for not_a_file in (link, tmp_path, "/dev/null"):
        with pytest.raises(OSError):
            read_record(not_a_file)
    with pytest.raises(FileNotFoundError):
        read_record(tmp_path / "missing.json")


# -- one identity for each signed manifest ---------------------------------------------

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _rewrite_signature(store, agent="CEO"):
    """Replace the filed manifest's signature (r, s) with (r, n - s), which
    verifies too. No key is used."""
    path = manifest_path(store, agent)
    manifest = json.loads(path.read_text())
    r, s = decode_dss_signature(bytes.fromhex(manifest["signature"]))
    manifest["signature"] = encode_dss_signature(r, P256_ORDER - s).hex()
    path.write_text(json.dumps(manifest))
    return manifest


def test_a_rewritten_signature_gives_a_manifest_no_second_identity(site, entries):
    store, _env = site
    recorded = [
        e["details"]["manifest_sha256"]
        for e in entries("agent_sponsored")
        if e["resource"] == "CEO"
    ]
    before = json.loads(manifest_path(store, "CEO").read_text())
    assert recorded == [check_agent(store, "CEO")["sha256"]]
    after = _rewrite_signature(store)
    assert after["signature"] != before["signature"]
    assert check_agent(store, "CEO")["sha256"] == recorded[0]


def test_a_denied_request_is_not_filed_again_after_the_signature_is_rewritten(
    kernel, site, cli
):
    store, _env = site
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    (request,) = pending_requests(store)
    assert cli("deny", request["id"]) == 0
    _rewrite_signature(store)
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    assert pending_requests(store) == []


def test_two_signings_of_the_same_permissions_are_two_manifests(site, cli):
    store, _env = site
    first = _sha(store, "Worker")
    assert cli("sponsor", "Worker", "--type", "core", "--replace") == 0
    assert _sha(store, "Worker") != first


def test_any_signed_field_changes_the_identity(site):
    store, _env = site
    manifest = json.loads(manifest_path(store, "CEO").read_text())
    one = manifest_sha256(manifest)
    assert manifest_sha256({**manifest, "signature": "00"}) == one
    for field in ("agent", "agent_type", "not_after", "nonce", "signed_at"):
        assert manifest_sha256({**manifest, field: "x"}) != one, field


# -- a replaced manifest stays replaced ------------------------------------------------


def _replace_with_nothing_allowed(kernel, store, cli):
    """CEO's manifest is renewed with no permission at all; returns the path
    of the copy that was kept of the one it replaced."""
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert cli("sponsor", "CEO", "--type", "core", "--replace") == 0
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("orders", {"n": 2}, by=kernel.ceo)
    (kept,) = (agents_dir(store) / "superseded").iterdir()
    return kept


def test_a_replaced_manifest_put_back_gives_nothing(kernel, site, cli, capsys):
    store, env = site
    kept = _replace_with_nothing_allowed(kernel, store, cli)
    old_sha = manifest_sha256(json.loads(kept.read_text()))
    assert kept.name.startswith("CEO.") and kept.name.endswith(f".{old_sha}.json")
    shutil.copy(kept, manifest_path(store, "CEO"))
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "superseded"
    with pytest.raises(UnsponsoredAgentError, match=r"\(superseded\)"):
        kernel.publish_event("orders", {"n": 3}, by=kernel.ceo)
    with pytest.raises(UnsponsoredAgentError):
        NSBOSKernel().register_agent("CEO", "core")
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 1
    assert "replaced by a later one" in capsys.readouterr().err


def test_a_running_kernel_does_not_go_back_to_an_earlier_manifest(
    kernel, site, cli, monkeypatch
):
    # With the kept copy gone too, the files alone do not tell. The
    # kernel that accepted the later manifest still does.
    store, _env = site
    kept = _replace_with_nothing_allowed(kernel, store, cli)
    # Both were signed within this test's second; the mark is moved on as
    # if the later one had been signed after the clock's next step.
    assert kernel._newest_manifest["CEO"] < "2999"
    kernel._newest_manifest["CEO"] = "2999-01-01T00:00:00Z"
    shutil.move(kept, manifest_path(store, "CEO"))
    assert check_agent(store, "CEO")["permissions"]["publish"] == ["orders"]
    with pytest.raises(UnsponsoredAgentError, match=r"\(superseded\)"):
        kernel.publish_event("orders", {"n": 3}, by=kernel.ceo)
    # Another agent's mark is its own.
    assert kernel._newest_manifest["Worker"] < "2999"


def test_the_kernel_keeps_the_newest_signing_time_it_accepted(kernel, site, cli):
    store, _env = site
    first = kernel._newest_manifest["CEO"]
    assert first == json.loads(manifest_path(store, "CEO").read_text())["signed_at"]
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert kernel._newest_manifest["CEO"] == first  # the same manifest again


def test_how_a_kept_copy_is_named(site):
    store, _env = site
    manifest = manifest_path(store, "CEO").read_bytes()
    sha = _sha(store, "CEO")
    assert superseded_name("CEO", manifest, "20261120T000000Z") == (
        f"CEO.20261120T000000Z.{sha}.json"
    )
    for not_a_manifest in (b"", b"not json", b"[1, 2]", b'"text"'):
        name = superseded_name("CEO", not_a_manifest, "S")
        assert (
            name.startswith("CEO.S.raw-") and len(name) == len("CEO.S.raw-.json") + 64
        )
    assert was_replaced(store, sha) is False
    kept = agents_dir(store) / "superseded"
    kept.mkdir()
    (kept / f"CEO.S.{sha}.json").write_bytes(manifest)
    assert was_replaced(store, sha) is True
    assert was_replaced(store, sha[:-1]) is False
    (kept / f"CEO.S.{sha}.json").rename(kept / f"CEO-S-{sha}.json")
    assert was_replaced(store, sha) is False  # the SHA-256 is a part of its own


def test_the_signing_time_of_a_manifest_is_its_own_field(site, monkeypatch):
    from core.kernel.data_plane import agent_manifest

    store, _env = site
    manifest = json.loads(manifest_path(store, "CEO").read_text())
    manifest["signed_at"] = "2020-01-01T00:00:00Z"  # not what was signed
    monkeypatch.setattr(agent_manifest, "check_signer", lambda *a, **k: None)
    facts = agent_manifest.verify(manifest, store)
    assert facts["signed_at"] == "2020-01-01T00:00:00Z" != manifest["not_before"]


# -- names and ids reach the audit log as they are -------------------------------------


@pytest.mark.parametrize("name", ["415-555-0132", "123-45-6789"])
def test_an_agent_name_the_audit_log_would_mask_is_refused(cli, entries, capsys, name):
    assert redact(name) != name
    assert cli("sponsor", name, "--type", "core") == 1
    assert "looks like personal data" in capsys.readouterr().err
    assert [e["resource"] for e in entries("agent_sponsored")] == ["CEO", "Worker"]


def test_a_request_id_is_never_masked(kernel, site, entries):
    store, _env = site
    sha = _sha(store, "CEO")

    def all_digits(n):
        return agent_requests.request_id("CEO", "publish", f"topic{n}", sha)[
            1:
        ].isdigit()

    # An id whose hex digits are all decimal: without its letter, the kind
    # of string that reads as a card number.
    topic = next(f"topic{n}" for n in range(2_000_000) if all_digits(n))
    rid = agent_requests.request_id("CEO", "publish", topic, sha)
    assert rid[0] == "r" and len(rid) == 16 and redact(rid) == rid
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event(topic, {"n": 1}, by=kernel.ceo)
    (request,) = pending_requests(store)
    (denied,) = entries("agent_denied")
    assert denied["details"]["request"] == request["id"] == rid


# -- a grant that does not hold is out of the way --------------------------------------


def test_a_call_whose_grant_expired_can_be_asked_for_and_approved_again(
    kernel, site, cli, monkeypatch
):
    store, _env = site
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    (request,) = pending_requests(store)
    assert cli("approve", request["id"], "--hours", "1") == 0
    assert pending_requests(store) == []
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    use_grant = kernel_module.use_grant
    with monkeypatch.context() as clock:
        clock.setattr(
            kernel_module, "use_grant", lambda *args: use_grant(*args, now=later)
        )
        with pytest.raises(PermissionDeniedError):
            kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    assert [r["id"] for r in pending_requests(store)] == [request["id"]]
    assert cli("approve", request["id"]) == 0
    kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)


def test_the_listing_shows_only_grants_that_still_wait(site, cli, kernel, capsys):
    store, env = site
    for topic in ("alerts", "news"):
        with pytest.raises(PermissionDeniedError):
            kernel.publish_event(topic, {"n": 1}, by=kernel.ceo)
    for request in pending_requests(store):
        assert cli("approve", request["id"], "--hours", "1") == 0
    assert len(agent_requests.open_grants(store)) == 2
    # One runs out of its hours; the other is used.
    grants = agents_dir(store) / "grants"
    expired = (
        grants
        / f"{agent_requests.request_id('CEO', 'publish', 'news', _sha(store, 'CEO'))}.json"
    )
    grant = json.loads(expired.read_text())
    grant["signed_at"] = "2020-01-01T00:00:00Z"
    expired.write_text(json.dumps(grant))
    assert [g["target"] for g in agent_requests.open_grants(store)] == ["alerts"]
    kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    assert agent_requests.open_grants(store) == []
    capsys.readouterr()
    assert agents_cli.cli(["requests"], env) == 0
    assert "news" not in capsys.readouterr().out


def test_setting_aside_a_grant_that_is_not_there_changes_nothing(site):
    store, _env = site
    agent_requests.set_aside_grant(store, "r" + "0" * 15)
    assert not (agents_dir(store) / "grants" / "void").exists() or not list(
        (agents_dir(store) / "grants" / "void").iterdir()
    )


# -- an approval is used by the call it lets through, not by one that fails ------------


def _approve(kernel, store, cli, kind, target, refused_call):
    with pytest.raises(PermissionDeniedError):
        refused_call()
    rid = agent_requests.request_id("CEO", kind, target, _sha(store, "CEO"))
    assert cli("approve", rid) == 0
    assert len(agent_requests.open_grants(store)) == 1


@pytest.mark.parametrize(
    ("kind", "target", "good", "bad", "error"),
    [
        (
            "tasks_for", "Worker",
            lambda k: k.create_task(k.worker, "x", {}, by=k.ceo),
            lambda k: k.create_task(k.worker, "x", {}, 99, by=k.ceo),
            ValueError,
        ),
        (
            "publish", "alerts",
            lambda k: k.publish_event("alerts", {"n": 1}, by=k.ceo),
            lambda k: k.publish_event("alerts", {"n": {1, 2}}, by=k.ceo),
            TypeError,
        ),
        (
            "subscribe", "alerts",
            lambda k: k.read_events("alerts", by=k.ceo),
            lambda k: k.read_events("alerts", limit="5", by=k.ceo),
            TypeError,
        ),
        (
            "subscribe", "alerts",
            lambda k: k.read_events("alerts", by=k.ceo),
            lambda k: k.read_events("alerts", limit=True, by=k.ceo),
            TypeError,
        ),
        (
            "data", "notes.one",
            lambda k: k.store_data("notes.one", {"n": 1}, by=k.ceo),
            lambda k: k.store_data("notes.one", _circular(), by=k.ceo),
            ValueError,
        ),
    ],
    ids=["task priority", "message not JSON", "limit text", "limit bool", "value circular"],
)  # fmt: skip
def test_a_call_refused_for_its_arguments_does_not_use_the_approval(
    kernel, site, cli, entries, kind, target, good, bad, error
):
    store, _env = site
    _approve(kernel, store, cli, kind, target, lambda: good(kernel))
    with pytest.raises(error):
        bad(kernel)
    assert entries("agent_grant_used") == []
    assert len(agent_requests.open_grants(store)) == 1
    good(kernel)  # the approved call
    assert len(entries("agent_grant_used")) == 1


def _circular():
    value = {}
    value["self"] = value
    return value


# -- allowing unsponsored agents frees no agent that has a manifest --------------------


def test_allowed_an_agent_whose_manifest_stops_checking_gains_nothing(
    site, entries, monkeypatch
):
    store, _env = site
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    kernel = NSBOSKernel()
    ceo = kernel.register_agent("CEO", "core")
    stray = kernel.register_agent("Stray", "core")
    kernel.publish_event("orders", {"n": 1}, by=ceo)
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("results", {}, by=ceo)  # held to its manifest
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    with pytest.raises(ManifestError, match="sponsor role"):
        check_agent(store, "CEO")
    # What it never listed is not allowed now either, nor what it did list.
    for call in (
        lambda: kernel.publish_event("results", {}, by=ceo),
        lambda: kernel.permit_tool("shell", by=ceo),
        lambda: kernel.publish_event("orders", {"n": 2}, by=ceo),
    ):
        with pytest.raises(UnsponsoredAgentError, match="may not act"):
            call()
    with pytest.raises(UnsponsoredAgentError):
        kernel.register_agent("CEO", "core")
    # An agent with no manifest at all is what the setting is for.
    kernel.publish_event("anything", {}, by=stray)
    kernel.register_agent("Another", "core")
    assert len(entries("event_published")) == 2


def test_allowed_removing_the_manifest_makes_the_agent_unsponsored_again(
    site, entries, monkeypatch
):
    store, _env = site
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    kernel = NSBOSKernel()
    ceo = kernel.register_agent("CEO", "core")
    manifest_path(store, "CEO").unlink()
    kernel.publish_event("results", {}, by=ceo)
    (entry,) = entries("event_published")
    assert (entry["details"]["sponsor"], entry["details"]["unsponsored"]) == (
        None,
        "missing",
    )


def test_allowed_a_queued_task_of_an_agent_whose_manifest_stopped_checking_fails(
    site, cli, monkeypatch
):
    store, _env = site
    assert (
        cli("sponsor", "Worker", "--type", "core", "--task-for", "Worker", "--replace")
        == 0
    )
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    kernel = NSBOSKernel()
    worker = kernel.register_agent("Worker", "core")
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    kernel.create_task(worker, "x", {}, by=worker)
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert (ran, task.status) == ([], "error")


def test_allowed_a_name_that_points_at_another_file_is_no_manifest(site, monkeypatch):
    # The name cannot be a manifest's, so no file it might point at counts.
    store, _env = site
    assert (agents_dir(store) / ".." / "operators" / "jdoe.json").exists()
    monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")
    kernel = NSBOSKernel()
    odd = kernel.register_agent("../operators/jdoe", "core")
    kernel.publish_event("anything", {}, by=odd)


# -- the request is checked before the card is asked -----------------------------------


@pytest.mark.parametrize(
    ("agent_type", "said"),
    [
        ("t" * 257, "--type is over 256 bytes"),
        ("\u00e9" * 129, "--type is over 256 bytes"),
        ("", "--type must be a non-empty printable string"),
        ("a\nb", "--type must be a non-empty printable string"),
    ],
)
def test_a_type_no_manifest_can_hold_is_refused_before_the_pin(
    site, entries, tmp_path, capsys, agent_type, said
):
    _store, env = site
    # The PIN file does not exist: reading it would be another error.
    argv = [
        "sponsor",
        "New",
        "--type",
        agent_type,
        "--pin-file",
        str(tmp_path / "none"),
    ]
    assert agents_cli.cli(argv, env) == 1
    err = capsys.readouterr().err
    assert said in err and "cannot read" not in err
    assert entries("agent_sponsor_refused") == []  # the card was never reached


def test_a_type_at_the_limit_is_sponsored(cli, site):
    store, _env = site
    assert cli("sponsor", "New", "--type", "t" * 256) == 0
    assert check_agent(store, "New")["agent_type"] == "t" * 256


# -- a resume lifts the suspension it was signed for -----------------------------------


def test_a_resume_does_not_lift_a_suspension_made_while_the_pin_was_typed(
    site, cli, entries, capsys, monkeypatch
):
    store, _env = site
    assert cli("suspend", "Worker", "--reason", "first") == 0
    sign = agents_cli._signed_by_card
    meanwhile = []

    def while_the_pin_is_typed(*args, **kwargs):
        if not meanwhile:  # once: two other commands run in the meantime
            meanwhile.append(True)
            assert cli("resume", "Worker") == 0
            assert cli("suspend", "Worker", "--reason", "second, urgent") == 0
        return sign(*args, **kwargs)

    monkeypatch.setattr(agents_cli, "_signed_by_card", while_the_pin_is_typed)
    capsys.readouterr()
    assert cli("resume", "Worker") == 1
    assert (
        "changed while the card signed; nothing was lifted" in capsys.readouterr().err
    )
    held = suspension(store, "Worker")
    assert held is not None and held["reason"] == "second, urgent"
    assert len(entries("agent_resumed")) == 1
    monkeypatch.setattr(agents_cli, "_signed_by_card", sign)
    assert cli("resume", "Worker") == 0
    assert suspension(store, "Worker") is None


def test_a_resume_of_a_suspension_lifted_meanwhile_lifts_nothing(
    site, cli, entries, monkeypatch
):
    store, _env = site
    assert cli("suspend", "Worker") == 0
    sign = agents_cli._signed_by_card

    def lifted_meanwhile(*args, **kwargs):
        facts = sign(*args, **kwargs)
        for record in (agents_dir(store) / "suspended").glob("Worker.json"):
            record.unlink()
        return facts

    monkeypatch.setattr(agents_cli, "_signed_by_card", lifted_meanwhile)
    assert cli("resume", "Worker") == 1
    assert entries("agent_resumed") == []


def test_a_resume_of_a_suspension_that_is_no_file_and_went_away_lifts_nothing(
    site, cli, capsys, monkeypatch
):
    store, _env = site
    held = agents_dir(store) / "suspended" / "Worker.json"
    held.mkdir(parents=True)  # any name there suspends; this one has no bytes
    assert suspension(store, "Worker") == {}
    sign = agents_cli._signed_by_card

    def gone_meanwhile(*args, **kwargs):
        facts = sign(*args, **kwargs)
        held.rmdir()
        return facts

    monkeypatch.setattr(agents_cli, "_signed_by_card", gone_meanwhile)
    capsys.readouterr()
    assert cli("resume", "Worker") == 1
    assert "nothing was lifted" in capsys.readouterr().err


# -- the cap on waiting requests holds for calls made at once --------------------------


def test_calls_made_at_once_file_no_more_requests_than_the_cap(tmp_path):
    calls = 64
    together = threading.Barrier(calls)
    filed = []

    def refused_call(n):
        together.wait()
        filed.append(
            agent_requests.file_request(
                tmp_path, "CEO", "publish", f"topic{n}", "ab" * 32
            )
        )

    threads = [threading.Thread(target=refused_call, args=(n,)) for n in range(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    waiting = pending_requests(tmp_path)
    assert len(waiting) == agent_requests.MAX_PENDING
    assert sorted(r["id"] for r in waiting) == sorted(rid for rid in filed if rid)
    # The lock is a file of its own and is not taken for a request.
    lock = agents_dir(tmp_path) / "requests" / agent_requests.QUEUE_LOCK
    assert lock.is_file() and lock.stat().st_mode & 0o777 == 0o600
    # Another agent's queue has room of its own.
    assert agent_requests.file_request(tmp_path, "Worker", "publish", "t", "ab" * 32)


# -- a listing shows what was checked, as text -----------------------------------------


@pytest.fixture
def waiting(kernel, site):
    """One real request waits: CEO asked to publish on `alerts`. Its id."""
    store, _env = site
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("alerts", {"n": 1}, by=kernel.ceo)
    return agent_requests.request_id("CEO", "publish", "alerts", _sha(store, "CEO"))


def _planted_grant(store, target="news", **fields):
    """A grant file with every field of a real one and no card behind it."""
    sha = _sha(store, "CEO")
    rid = agent_requests.request_id("CEO", "publish", target, sha)
    grant = {
        "version": 1, "action": "approve", "id": rid, "agent": "CEO",
        "list": "publish", "target": target, "manifest_sha256": sha, "hours": 24,
        "by": {"user": "jdoe", "name": "Jane Doe", "fingerprint": "0" * 64},
        "signed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nonce": "0" * 32, "signature": "00", **fields,
    }  # fmt: skip
    grants = agents_dir(store) / "grants"
    grants.mkdir(mode=0o700, exist_ok=True)
    (grants / f"{rid}.json").write_text(json.dumps(grant))
    return rid


def test_a_request_file_without_its_time_is_left_out_of_the_listing(
    site, waiting, capsys
):
    store, env = site
    sha = _sha(store, "CEO")
    rid = agent_requests.request_id("CEO", "publish", "planted", sha)
    planted = {"version": 1, "id": rid, "agent": "CEO", "list": "publish",
               "target": "planted", "manifest_sha256": sha}  # fmt: skip
    for requested_at in (None, 5, "noon", "2026-13-01T00:00:00Z"):
        (agents_dir(store) / "requests" / f"{rid}.json").write_text(
            json.dumps({**planted, "requested_at": requested_at})
        )
        assert [r["id"] for r in pending_requests(store)] == [waiting]
    capsys.readouterr()
    assert agents_cli.cli(["requests"], env) == 0
    out = capsys.readouterr().out
    assert f"{waiting}  CEO  publish  alerts  requested 20" in out
    assert "planted" not in out


@pytest.mark.parametrize(
    "fields",
    [
        {"by": "nobody"},
        {"by": {"user": None}},
        {"id": "r" + "0" * 15},
        {"action": "deny"},
        {"agent": "no such/agent"},
        {"list": "everything"},
        {"hours": "24"},
        {"signed_at": "noon"},
    ],
)
def test_a_file_that_is_not_a_grant_is_left_out_of_the_listing(
    site, waiting, capsys, fields
):
    store, env = site
    _planted_grant(store, **fields)
    assert agent_requests.open_grants(store) == []
    assert agents_cli.cli(["requests"], env) == 0
    out = capsys.readouterr().out
    assert f"{waiting}  CEO  publish  alerts" in out and "granted by" not in out


def test_a_grant_file_cannot_add_lines_to_the_listing(site, waiting, capsys):
    store, env = site
    forged = "r123456789abcdef  Worker  tools  shell  requested 2026-11-20T00:00:00Z"
    hostile = {"user": f"jdoe\n{forged}\x1b[1A", "name": "x", "fingerprint": "0" * 64}
    _planted_grant(store, by=hostile, expires_at=f"never\n{forged}")
    capsys.readouterr()
    assert agents_cli.cli(["requests"], env) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "never" not in out
    assert len(out.splitlines()) == 2  # the request, and the grant on one line
    assert not any(line.startswith("r123456789abcdef") for line in out.splitlines())
    assert "\\n" in out  # the newline is shown, escaped, where it was


def test_the_expiry_shown_is_the_one_the_card_signed(site, cli, waiting, capsys):
    store, env = site
    assert cli("approve", waiting, "--hours", "2") == 0
    path = agents_dir(store) / "grants" / f"{waiting}.json"
    grant = json.loads(path.read_text())
    signed = datetime.strptime(grant["signed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    expiry = (signed + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert agent_requests.grant_expiry(grant) == expiry
    path.write_text(json.dumps({**grant, "expires_at": "2099-01-01T00:00:00Z"}))
    capsys.readouterr()
    assert agents_cli.cli(["requests"], env) == 0
    assert f"granted by jdoe until {expiry}" in capsys.readouterr().out
    assert agent_requests.grant_expiry({}) is None
    assert agent_requests.grant_expiry({**grant, "hours": 169}) is None


def test_a_suspension_file_cannot_add_lines_to_agents_list(site, capsys):
    store, env = site
    forged = "CEO: sponsored by Root (root) until 2099-01-01T00:00:00Z"
    suspended = agents_dir(store) / "suspended"
    suspended.mkdir(mode=0o700)
    for by, since in (
        ({"user": "jdoe"}, f"noon\n{forged}\x1b[1A"),
        ({"user": f"jdoe\n{forged}"}, "2026-11-20T00:00:00Z"),
        ({"user": ["jdoe"]}, "2026-11-20T00:00:00Z"),
    ):
        (suspended / "Worker.json").write_text(
            json.dumps({"by": by, "suspended_at": since})
        )
        capsys.readouterr()
        assert agents_cli.cli(["list"], env) == 1
        out = capsys.readouterr().out
        assert "Worker: NOT SPONSORED (suspended): Worker is suspended\n" in out
        assert "\x1b" not in out and forged not in out.splitlines()
        assert len(out.splitlines()) == 2


def test_a_suspension_names_who_and_when_once_they_have_the_right_form(site, cli):
    store, _env = site
    assert cli("suspend", "Worker") == 0
    with pytest.raises(ManifestError, match=r"Worker is suspended by jdoe at 20\d\d-"):
        check_agent(store, "Worker")


def test_a_file_name_that_is_no_text_does_not_stop_agents_list(site, capsys):
    store, env = site
    for folder in (agents_dir(store), agents_dir(store) / "suspended"):
        folder.mkdir(exist_ok=True)
        name = os.fsencode(folder) + b"/\xff.json"
        os.close(os.open(name, os.O_CREAT | os.O_WRONLY, 0o600))
    capsys.readouterr()
    assert agents_cli.cli(["list"], env) == 1  # one name is not an agent's
    out = capsys.readouterr().out
    assert "CEO: sponsored by Jane Doe (jdoe)" in out
    assert "Worker: sponsored by Jane Doe (jdoe)" in out
    assert '"\\udcff": NOT SPONSORED (malformed)' in out
    out.encode("utf-8")  # every line can be written to a strict terminal
