"""Suspension (docs/AGENT_IDENTITY.md): any named operator stops an agent
at once with their card, the kernel then refuses it everywhere, and only an
operator who holds the sponsor role lets it run again."""

import asyncio
import hashlib
import json

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel import NSBOSKernel, UnsponsoredAgentError
from core.kernel.agent_runtime import TASK_REFUSED
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.agent_manifest import (
    ManifestError,
    check_agent,
    manifest_path,
    suspended_agents,
    suspension,
    suspension_message,
    suspension_path,
)
from core.kernel.data_plane.operator_auth import CardAuthenticator, identity_bytes
from core.kernel.data_plane.roles import roles_bytes

pytestmark = pytest.mark.sponsorship
ALLOW = "NGARI_ALLOW_UNSPONSORED_AGENTS"


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """One named operator, jdoe, and two sponsored agents: CEO, which may
    task Worker and publish on orders, and Worker."""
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
    may = ["--task-for", "Worker", "--publish", "orders"]
    for agent in ("CEO", "Worker"):
        assert _run(tmp_path, env, "sponsor", agent, "--type", "core", *may) == 0
    return store, env


def _run(tmp_path, env, *argv, pin="pin"):
    return agents_cli.cli([*argv, "--pin-file", str(tmp_path / pin)], env)


def _entries(store, *actions):
    log = store / "audit" / "sovereign_audit.log"
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if e["action"] in actions]


@pytest.fixture
def kernel(site):
    kernel = NSBOSKernel()
    kernel.ceo = kernel.register_agent("CEO", "core")
    kernel.worker = kernel.register_agent("Worker", "core")
    return kernel


# -- suspending ------------------------------------------------------------------------


def test_a_suspension_is_signed_filed_and_recorded(site, tmp_path, capsys):
    store, env = site
    assert _run(tmp_path, env, "suspend", "CEO", "--reason", "odd orders") == 0
    out = capsys.readouterr().out
    assert "CEO suspended by Jane Doe (jdoe) at " in out
    path = suspension_path(store, "CEO")
    assert path.stat().st_mode & 0o777 == 0o600
    record = json.loads(path.read_text())
    assert record["action"] == "suspend" and record["agent"] == "CEO"
    assert record["reason"] == "odd orders" and record["by"]["user"] == "jdoe"
    assert record["suspended_at"] == record["signed_at"]
    body = {k: v for k, v in record.items() if k not in ("signature", "suspended_at")}
    CardAuthenticator._verify(
        _pinned(store), bytes.fromhex(record["signature"]), suspension_message(body),
        record["by"]["fingerprint"],
    )  # fmt: skip
    (entry,) = _entries(store, "agent_suspended")
    assert (entry["actor"], entry["resource"]) == ("jdoe", "CEO")
    assert entry["details"] == {
        "fingerprint": record["by"]["fingerprint"],
        "suspension_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    assert "odd orders" not in json.dumps(entry)
    assert suspended_agents(store) == ["CEO"]


def _pinned(store):
    from cryptography import x509

    return x509.load_pem_x509_certificate(
        (store / "operators" / "jdoe.pem").read_bytes()
    )


def test_no_role_is_needed_to_stop_an_agent(site, tmp_path):
    store, env = site
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["reviewer"]}))
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    assert suspension(store, "CEO")["by"]["user"] == "jdoe"


def test_a_wrong_pin_suspends_nothing_and_is_recorded(site, tmp_path):
    store, env = site
    (tmp_path / "wrong").write_text("999999")
    (tmp_path / "wrong").chmod(0o600)
    assert _run(tmp_path, env, "suspend", "CEO", pin="wrong") == 1
    assert suspension(store, "CEO") is None
    (refused,) = _entries(store, "agent_suspend_refused")
    assert refused["resource"] == "CEO" and refused["details"]["reason"] in (
        "pin",
        "card",
    )
    check_agent(store, "CEO")


@pytest.mark.parametrize(
    "argv",
    [["suspend", "../CEO"], ["suspend", "a b"], ["suspend", "CEO", "--reason", "x" * 257],
     ["suspend", "CEO", "--reason", "two\nlines"]],
)  # fmt: skip
def test_a_malformed_request_is_refused_before_the_card_is_used(site, tmp_path, argv):
    store, env = site
    assert _run(tmp_path, env, *argv) == 1
    assert _entries(store, "agent_suspended", "agent_suspend_refused") == []


def test_an_agent_cannot_be_suspended_twice(site, tmp_path, capsys):
    _store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    assert _run(tmp_path, env, "suspend", "CEO") == 1
    assert "CEO is already suspended" in capsys.readouterr().err


def test_an_agent_with_no_manifest_can_be_suspended_and_is_listed(
    site, tmp_path, capsys
):
    store, env = site
    assert _run(tmp_path, env, "suspend", "Stray") == 0
    with pytest.raises(ManifestError) as caught:
        check_agent(store, "Stray")
    assert caught.value.reason == "suspended"
    capsys.readouterr()
    assert agents_cli.cli(["list"], env) == 1
    assert "Stray: NOT SPONSORED (suspended)" in capsys.readouterr().out


# -- what a suspension stops -----------------------------------------------------------


def test_a_suspended_agents_manifest_does_not_check(site, tmp_path, capsys):
    store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    with pytest.raises(ManifestError, match="CEO is suspended by jdoe at 20") as caught:
        check_agent(store, "CEO")
    assert caught.value.reason == "suspended"
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 1
    assert "NOT SPONSORED (suspended)" in capsys.readouterr().err
    assert agents_cli.cli(["list"], env) == 1
    out = capsys.readouterr().out
    assert "CEO: NOT SPONSORED (suspended)" in out and "Worker: sponsored by" in out


def test_the_kernel_refuses_a_suspended_agent_from_its_next_call(
    kernel, site, tmp_path
):
    _store, env = site
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    with pytest.raises(UnsponsoredAgentError, match=r"may not act \(suspended\)"):
        kernel.publish_event("orders", {"n": 2}, by=kernel.ceo)
    with pytest.raises(UnsponsoredAgentError):
        kernel.create_task(kernel.worker, "x", {}, by=kernel.ceo)
    with pytest.raises(UnsponsoredAgentError, match="is not registered"):
        kernel.register_agent("CEO", "core", "again")
    kernel.publish_event("orders", {"n": 3}, by=kernel.worker)  # others carry on


def test_a_suspended_agents_queued_task_does_not_run(kernel, site, tmp_path):
    _store, env = site
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    task_id = kernel.create_task(kernel.worker, "x", {}, by=kernel.ceo)
    assert _run(tmp_path, env, "suspend", "Worker") == 0
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == []
    assert kernel.agent_runtime.scheduler.tasks[task_id].error == TASK_REFUSED
    (denied,) = [e for e in kernel.data_plane.get_audit_log(10**6)
                 if e["action"] == "agent_denied"]  # fmt: skip
    assert (denied["actor"], denied["resource"], denied["details"]["reason"]) == (
        "agent:Worker", "run", "suspended",
    )  # fmt: skip


def test_a_suspension_holds_even_with_unsponsored_agents_allowed(
    site, tmp_path, monkeypatch
):
    _store, env = site
    monkeypatch.setenv(ALLOW, "1")
    kernel = NSBOSKernel()
    stray = kernel.register_agent("Stray", "core")  # no manifest, let through
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    kernel.create_task(stray, "x", {}, by=stray)
    assert _run(tmp_path, env, "suspend", "Stray") == 0
    with pytest.raises(UnsponsoredAgentError, match=r"\(suspended\)"):
        kernel.publish_event("orders", {}, by=stray)
    with pytest.raises(UnsponsoredAgentError):
        kernel.register_agent("Stray", "core", "again")
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    assert ran == []
    kernel.publish_event("orders", {})  # calls that name no agent still pass


@pytest.mark.parametrize("content", [b"", b"not json", b"[]", b"{}", b'{"by": 1}'])
def test_any_file_under_the_agents_name_suspends_it(site, content):
    store, _env = site
    path = suspension_path(store, "CEO")
    path.parent.mkdir(parents=True)
    path.write_bytes(content)
    assert suspension(store, "CEO") == {}
    with pytest.raises(ManifestError, match="^CEO is suspended$") as caught:
        check_agent(store, "CEO")
    assert caught.value.reason == "suspended"


def test_a_link_to_nothing_under_the_agents_name_suspends_it(site):
    store, _env = site
    path = suspension_path(store, "CEO")
    path.parent.mkdir(parents=True)
    path.symlink_to(store / "nowhere")
    assert suspension(store, "CEO") == {}


# -- resuming --------------------------------------------------------------------------


def test_resuming_lets_the_agent_act_again_and_keeps_the_record(
    kernel, site, tmp_path, capsys
):
    store, env = site
    assert _run(tmp_path, env, "suspend", "CEO", "--reason", "odd orders") == 0
    held = suspension_path(store, "CEO").read_bytes()
    assert _run(tmp_path, env, "resume", "CEO") == 0
    assert "CEO resumed by Jane Doe (jdoe)" in capsys.readouterr().out
    assert suspension(store, "CEO") is None and suspended_agents(store) == []
    (kept,) = (suspension_path(store, "CEO").parent / "lifted").iterdir()
    assert kept.read_bytes() == held and kept.name.startswith("CEO.")
    (entry,) = _entries(store, "agent_resumed")
    assert (entry["actor"], entry["resource"]) == ("jdoe", "CEO")
    assert entry["details"]["suspension_sha256"] == hashlib.sha256(held).hexdigest()
    kernel.publish_event("orders", {"n": 1}, by=kernel.ceo)


def test_resuming_needs_the_sponsor_role_once_roles_are_set(site, tmp_path, capsys):
    store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin", "approver"]}))
    assert _run(tmp_path, env, "resume", "CEO") == 1
    assert "does not hold the sponsor role needed to resume agent CEO" in (
        capsys.readouterr().err
    )
    assert suspension(store, "CEO") is not None
    (refused,) = _entries(store, "agent_resume_refused")
    assert refused["details"] == {"reason": "role"}
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["sponsor"]}))
    assert _run(tmp_path, env, "resume", "CEO") == 0


def test_a_wrong_pin_resumes_nothing(site, tmp_path):
    store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    (tmp_path / "wrong").write_text("999999")
    (tmp_path / "wrong").chmod(0o600)
    assert _run(tmp_path, env, "resume", "CEO", pin="wrong") == 1
    assert suspension(store, "CEO") is not None
    assert len(_entries(store, "agent_resume_refused")) == 1


def test_an_agent_that_is_not_suspended_cannot_be_resumed(site, tmp_path, capsys):
    store, env = site
    assert _run(tmp_path, env, "resume", "CEO") == 1
    assert "CEO is not suspended" in capsys.readouterr().err
    assert _entries(store, "agent_resumed", "agent_resume_refused") == []


def test_a_file_that_is_not_a_record_can_still_be_lifted(site, tmp_path):
    store, env = site
    path = suspension_path(store, "CEO")
    path.parent.mkdir(parents=True)
    path.write_bytes(b"not json")
    assert _run(tmp_path, env, "resume", "CEO") == 0
    assert suspension(store, "CEO") is None
    check_agent(store, "CEO")


def test_resuming_does_not_restore_a_manifest_that_does_not_check(
    kernel, site, tmp_path
):
    store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    assert _run(tmp_path, env, "resume", "CEO") == 0
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    with pytest.raises(UnsponsoredAgentError, match=r"\(no sponsor role\)"):
        kernel.publish_event("orders", {}, by=kernel.ceo)


# -- a refusal before the card signs is recorded too ------------------------------------


def test_a_pin_file_others_can_read_suspends_nothing_and_is_recorded(
    site, tmp_path, capsys
):
    store, env = site
    (tmp_path / "shared").write_text("123456")
    (tmp_path / "shared").chmod(0o644)
    assert _run(tmp_path, env, "suspend", "CEO", pin="shared") == 1
    assert "can be read or changed by others" in capsys.readouterr().err
    assert suspension(store, "CEO") is None
    (refused,) = _entries(store, "agent_suspend_refused")
    assert (refused["resource"], refused["details"]) == ("CEO", {"reason": "no pin"})
    check_agent(store, "CEO")


def test_a_suspension_that_fails_any_other_way_is_refused_and_recorded(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site

    def broken(*args, **kwargs):
        raise RuntimeError("the card tool went away")

    monkeypatch.setattr(agents_cli.CardAuthenticator, "from_env", broken)
    assert _run(tmp_path, env, "suspend", "CEO") == 1
    said = capsys.readouterr().err
    assert "the card check failed with RuntimeError" in said and "went away" not in said
    assert suspension(store, "CEO") is None
    (refused,) = _entries(store, "agent_suspend_refused")
    assert (refused["actor"], refused["details"]) == ("unknown", {"reason": "error"})
    check_agent(store, "CEO")


def test_a_suspended_agents_refusal_names_resume_and_not_the_unsponsored_setting(
    kernel, site, tmp_path
):
    _store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    with pytest.raises(UnsponsoredAgentError, match="is not registered") as caught:
        kernel.register_agent("CEO", "core", "again")
    text = str(caught.value)
    assert "(suspended)" in text
    assert "`python -m core.kernel agents resume`" in text
    assert ALLOW not in text and "agents sponsor" not in text


def _engine(monkeypatch, on_post=None):
    """An Ollama that answers each chat with one tool call, and the tools it
    may call: (the request bodies posted, the tools)."""
    import inference  # the copy the kernel's manager is built from

    posted = []
    reply = {
        "message": {
            "content": "",
            "tool_calls": [
                {"function": {"name": "get_weather", "arguments": {"city": "Oslo"}}}
            ],
        }
    }

    class Response:
        status_code = 200

        def __init__(self, body):
            self._body = body
            self.pieces = [json.dumps(body).encode()]
            self.raw = type(
                "Raw", (), {"connection": type("C", (), {"sock": None})()}
            )()
            self.raw.read1 = lambda amt: self.pieces.pop(0) if self.pieces else b""

        def json(self):
            return self._body

        def close(self):
            pass

        def iter_content(self, chunk_size=1):
            while self.pieces:
                yield self.pieces.pop(0)

    def post(url, json=None, **kwargs):
        posted.append(json)
        if on_post is not None:
            on_post()
        call = reply["message"]["tool_calls"][0]["function"]["arguments"]
        call["city"] = f"c{len(posted)}"
        return Response(reply)

    def get(url, **kwargs):
        if url.endswith("/api/tags"):
            return Response({"models": []})
        raise inference.requests.ConnectionError("nothing there")

    monkeypatch.setattr(inference.requests, "post", post)
    monkeypatch.setattr(inference.requests, "get", get)
    tools = [
        {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "weather",
                "parameters": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                    "required": ["city"],
                },
            },
        }
    ]
    return posted, tools


def _loop_as(kernel, tools, dispatcher, before=None):
    """Run a tool loop in a task of the agent (Worker), through a manager of
    the kernel; the errors the handler saw."""
    import inference

    errors = []

    async def handler(task):
        if before is not None:
            before()
        manager = kernel.inference_manager()
        try:
            manager.chat_with_tools("m", [], tools, max_iterations=5)
        except Exception as exc:  # noqa: BLE001 - kept to compare
            errors.append(exc)

    inference.set_tool_dispatcher(dispatcher)
    try:
        kernel.agent_runtime.scheduler.register_handler("loop", handler)
        kernel.create_task(kernel.worker, "loop", {}, by=kernel.ceo)
        asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    finally:
        inference.set_tool_dispatcher(None)
    return errors


def _results(calls):
    return [{"role": "tool", "content": "{}"} for _ in calls]


@pytest.mark.parametrize(
    "kind", ["trip record", "damaged record", "suspension", "damaged suspension"]
)
def test_a_pause_stops_a_running_tool_loop_at_its_next_round(
    kernel, site, tmp_path, monkeypatch, kind
):
    """An agent that is suspended, or that a runaway trip pauses, while its
    tool loop runs makes no further model request: the loop ends as a call
    refused at entry does."""
    from core.kernel.data_plane.agent_manifest import (
        file_pause,
        pause_path,
        suspension_path,
    )

    store, env = site
    posted, tools = _engine(monkeypatch)

    def dispatcher(calls):
        if kind == "trip record":
            assert file_pause(
                store, {"version": 1, "trip": "a" * 16, "agent": "Worker"}
            )
        elif kind == "suspension":
            assert _run(tmp_path, env, "suspend", "Worker") == 0
        else:
            path = (pause_path if kind == "damaged record" else suspension_path)(
                store, "Worker"
            )
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"not json")
        return _results(calls)

    (refused,) = _loop_as(kernel, tools, dispatcher)
    assert len(posted) == 1
    assert type(refused).__name__ == "PermissionDeniedError"
    held = "suspended" if "suspension" in kind else "paused"
    assert f"may not act ({held})" in str(refused)
    assert ("agents resume" in str(refused)) == (held == "suspended")


def test_a_suspended_agents_call_is_refused_at_entry_and_resume_lets_it_through(
    kernel, site, tmp_path, monkeypatch
):
    _store, env = site
    posted, tools = _engine(monkeypatch)
    (refused,) = _loop_as(
        kernel, tools, _results,
        before=lambda: _run(tmp_path, env, "suspend", "Worker"),
    )  # fmt: skip
    assert posted == []
    assert "may not act (suspended)" in str(refused)
    denied = [
        e for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_denied" and e["resource"] == "act"
    ]  # fmt: skip
    assert [e["details"]["reason"] for e in denied] == ["suspended"]
    assert _run(tmp_path, env, "resume", "Worker") == 0
    # The loop makes its five requests, none refused.
    errors = _loop_as(kernel, tools, _results)
    assert len(posted) == 5 and errors == []


def test_an_agent_never_suspended_is_not_refused(kernel, site, monkeypatch):
    posted, tools = _engine(monkeypatch)
    assert _loop_as(kernel, tools, _results) == []
    assert len(posted) == 5


def test_a_suspension_that_cannot_be_read_refuses_the_request(
    kernel, site, monkeypatch
):
    import core.kernel as kernel_module

    posted, tools = _engine(monkeypatch)

    def unreadable(store, agent):
        raise ManifestError("no", "unreadable")

    monkeypatch.setattr(kernel_module, "suspension", unreadable)
    (refused,) = _loop_as(kernel, tools, _results)
    assert posted == [] and "may not act (check failed)" in str(refused)


def _stop(kind, store, tmp_path, env, agent="Worker"):
    """Stop agent the way kind says: a suspension, or a runaway pause record."""
    from core.kernel.data_plane.agent_manifest import file_pause

    if kind == "suspension":
        assert _run(tmp_path, env, "suspend", agent) == 0
    else:
        assert file_pause(store, {"version": 1, "trip": "b" * 16, "agent": agent})


@pytest.mark.parametrize("kind", ["suspension", "pause record"])
def test_a_stop_that_comes_while_a_request_is_out_runs_none_of_its_round(
    kernel, site, tmp_path, monkeypatch, kind
):
    store, env = site
    posted, tools = _engine(
        monkeypatch, on_post=lambda: _stop(kind, store, tmp_path, env)
    )
    ran = []

    def dispatcher(calls):
        ran.extend(calls)
        return _results(calls)

    (refused,) = _loop_as(kernel, tools, dispatcher)
    assert len(posted) == 1 and ran == []
    (task,) = kernel.agent_runtime.scheduler.tasks.values()
    assert task.counters["tool_calls"] == 0
    assert type(refused).__name__ == "PermissionDeniedError"
    assert "may not act" in str(refused)


def test_a_suspension_that_comes_while_the_loop_waits_for_its_turn_stops_the_request(
    kernel, site, tmp_path, monkeypatch
):
    import inference

    _store, env = site
    posted, tools = _engine(monkeypatch)
    waited = inference._wait_for_turn

    def wait(turn, guard, history):
        waited(turn, guard, history)
        assert _run(tmp_path, env, "suspend", "Worker") == 0

    monkeypatch.setattr(inference, "_wait_for_turn", wait)
    (refused,) = _loop_as(kernel, tools, _results)
    assert posted == [] and "may not act (suspended)" in str(refused)


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("call", ["generate", "chat"])
def test_a_stop_that_comes_while_the_model_is_checked_reaches_no_engine(
    kernel, site, tmp_path, named, call
):
    import inference

    _store, env = site
    sent = []

    class Engine:
        def generate(self, model, prompt):
            sent.append(prompt)
            return "x"

        def chat(self, model, messages):
            sent.append(messages)
            return "x"

    errors = []

    async def handler(task):
        manager = kernel.inference_manager()
        manager.engines = {inference.InferenceEngine.OLLAMA: Engine()}
        manager._require_signed = lambda model, engine: _run(
            tmp_path, env, "suspend", "Worker"
        )
        kwargs = {"engine": inference.InferenceEngine.OLLAMA} if named else {}
        try:
            if call == "generate":
                manager.generate("m", "hi", **kwargs)
            else:
                manager.chat("m", [], **kwargs)
        except Exception as exc:  # noqa: BLE001 - kept to compare
            errors.append(exc)

    kernel.agent_runtime.scheduler.register_handler("ask", handler)
    kernel.create_task(kernel.worker, "ask", {}, by=kernel.ceo)
    asyncio.run(kernel.agent_runtime.scheduler.process_queue())
    (refused,) = errors
    assert sent == [] and "may not act (suspended)" in str(refused)


@pytest.mark.parametrize("kind", ["suspension", "pause record"])
def test_a_request_is_refused_when_an_agent_that_delegated_the_task_is_stopped(
    kernel, site, tmp_path, monkeypatch, kind
):
    store, env = site
    posted, tools = _engine(monkeypatch)
    (refused,) = _loop_as(
        kernel, tools, _results,
        before=lambda: _stop(kind, store, tmp_path, env, "CEO"),
    )  # fmt: skip
    held = "suspended" if kind == "suspension" else "paused"
    assert posted == [] and f"may not act (delegator {held})" in str(refused)
    reason = [
        e["details"]["reason"]
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_denied" and e["resource"] == "act"
    ]  # fmt: skip
    assert reason == [f"delegator {held}"]


def test_a_by_call_of_a_suspended_agent_names_resume_and_not_sponsor(
    kernel, site, tmp_path
):
    _store, env = site
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    with pytest.raises(UnsponsoredAgentError) as raised:
        kernel.publish_event("orders", {}, by=kernel.ceo)
    assert "agents resume" in str(raised.value)
    assert "agents sponsor" not in str(raised.value)


def _queue_delegated(kernel):
    """A task for Worker that CEO delegated, queued and not run, and the
    list its handler fills."""
    ran = []
    kernel.agent_runtime.scheduler.register_handler("x", ran.append)
    task_id = kernel.create_task(kernel.worker, "x", {}, by=kernel.ceo)
    return task_id, ran


def _let_through(kernel, store, how):
    """Make the run permit's own checks of the task's agent let it through:
    in monitor mode with its manifest missing, or for an agent that is not
    registered."""
    if how == "plain":
        return
    kernel.monitor = True
    if how == "own problem":
        manifest_path(store, "Worker").unlink()
    else:
        for task in kernel.agent_runtime.scheduler.tasks.values():
            task.agent_id = "nobody"


@pytest.mark.parametrize("how", ["plain", "own problem", "unknown agent"])
def test_a_queued_task_waits_under_a_paused_delegator_and_runs_after_the_release(
    kernel, site, how
):
    from core.kernel.data_plane.agent_manifest import file_pause, release_path

    store, _env = site
    task_id, ran = _queue_delegated(kernel)
    _let_through(kernel, store, how)
    sched = kernel.agent_runtime.scheduler
    assert file_pause(store, {"version": 1, "trip": "c" * 16, "agent": "CEO"})
    asyncio.run(sched.process_queue())
    assert ran == [] and sched.tasks[task_id].status == "pending"
    assert sched.tasks[task_id].error is None
    # The release of the trip lets it run.
    release_path(store, "c" * 16).parent.mkdir(parents=True, exist_ok=True)
    release_path(store, "c" * 16).write_text("{}")
    asyncio.run(sched.process_queue())
    assert len(ran) == 1 and sched.tasks[task_id].status == "completed"


@pytest.mark.parametrize("how", ["plain", "own problem", "unknown agent"])
def test_a_queued_task_is_refused_under_a_suspended_delegator(
    kernel, site, tmp_path, how
):
    store, env = site
    task_id, ran = _queue_delegated(kernel)
    _let_through(kernel, store, how)
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    sched = kernel.agent_runtime.scheduler
    asyncio.run(sched.process_queue())
    assert ran == [] and sched.tasks[task_id].error == TASK_REFUSED
    denied = [
        e["details"]["reason"]
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_denied" and e["resource"] == "run"
    ]
    assert denied == ["delegator suspended"]


def test_a_run_refused_for_an_unregistered_agent_is_recorded_under_the_kernel(
    kernel, site, tmp_path
):
    store, env = site
    _queue_delegated(kernel)
    _let_through(kernel, store, "unknown agent")
    sched = kernel.agent_runtime.scheduler
    assert _run(tmp_path, env, "suspend", "CEO") == 0
    asyncio.run(sched.process_queue())
    assert _run(tmp_path, env, "resume", "CEO") == 0
    from core.kernel.data_plane.agent_manifest import file_pause

    for task in sched.tasks.values():
        task.status = "pending"
    assert file_pause(store, {"version": 1, "trip": "c" * 16, "agent": "CEO"})
    asyncio.run(sched.process_queue())
    runs = [
        (e["actor"], e["details"]["reason"])
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_denied" and e["resource"] == "run"
    ]
    assert runs == [("kernel", "delegator suspended"), ("kernel", "delegator paused")]


def test_a_request_of_an_unregistered_agents_task_stops_with_its_delegator(
    kernel, site, tmp_path, monkeypatch
):
    store, env = site
    posted, tools = _engine(monkeypatch)
    kernel.monitor = True
    sched = kernel.agent_runtime.scheduler

    def forget_and_suspend():
        for task in sched.tasks.values():
            task.agent_id = "nobody"
        _stop("suspension", store, tmp_path, env, "CEO")

    (refused,) = _loop_as(kernel, tools, _results, before=forget_and_suspend)
    assert posted == [] and "may not act (delegator suspended)" in str(refused)
    acts = [
        (e["actor"], e["details"]["reason"])
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_denied" and e["resource"] == "act"
    ]
    assert acts == [("kernel", "delegator suspended")]


def test_the_refusal_for_a_delegator_names_it_and_the_way_back(
    kernel, site, tmp_path, monkeypatch
):
    store, env = site
    _posted, tools = _engine(monkeypatch)
    for kind, advice in (
        ("suspension", "agents resume"),
        ("pause record", "agents release"),
    ):
        (refused,) = _loop_as(
            kernel, tools, _results,
            before=lambda kind=kind: _stop(kind, store, tmp_path, env, "CEO"),
        )  # fmt: skip
        assert "'CEO' delegated its task" in str(refused) and advice in str(refused)
        entry = [
            e for e in kernel.data_plane.get_audit_log(10**6)
            if e["action"] == "agent_denied" and e["actor"] == "agent:Worker"
        ][-1]  # fmt: skip
        # The agent's own facts are recorded, not the unsponsored ones.
        assert entry["details"].get("sponsor") == "jdoe"
        if kind == "suspension":
            assert _run(tmp_path, env, "resume", "CEO") == 0
        else:
            from core.kernel.data_plane.agent_manifest import pause_path

            pause_path(store, "CEO").unlink()


def test_a_delegator_that_is_unknown_is_let_through_in_monitor_mode_only(
    kernel, site, monkeypatch
):
    posted, tools = _engine(monkeypatch)
    sched = kernel.agent_runtime.scheduler

    def forget():
        for task in sched.tasks.values():
            task.delegated_by = ["no-such-agent"]

    # Forgotten before the queue runs too, so the run permit's monitor branch
    # for an unknown delegator is asked.
    _queue_delegated(kernel)
    forget()
    kernel.monitor = True
    asyncio.run(sched.process_queue())
    runs = [
        e["details"]["reason"]
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_would_deny" and e["resource"] == "run"
    ]
    assert runs == ["delegator unknown"]
    kernel.monitor = False
    sched.tasks.clear()

    # Monitor mode: the run and the request go on, and are recorded.
    kernel.monitor = True
    assert _loop_as(kernel, tools, _results, before=forget) == []
    assert len(posted) == 5
    would = [
        e["details"]["reason"]
        for e in kernel.data_plane.get_audit_log(10**6)
        if e["action"] == "agent_would_deny"
    ]
    assert set(would) == {"delegator unknown"}
    # Enforcement: refused, and the message says the check could not run.
    kernel.monitor = False
    posted.clear()
    (refused,) = _loop_as(kernel, tools, _results, before=forget)
    assert posted == [] and "delegator unknown" in str(refused)


def test_a_delegated_by_that_does_not_read_refuses_a_request_even_in_monitor_mode(
    kernel, monkeypatch
):
    posted, tools = _engine(monkeypatch)
    kernel.monitor = True
    sched = kernel.agent_runtime.scheduler
    for value in (1, [""]):

        def damage(value=value):
            for task in sched.tasks.values():
                task.delegated_by = value

        (refused,) = _loop_as(kernel, tools, _results, before=damage)
        assert "check failed" in str(refused)
        assert posted == []
        sched.tasks.clear()
