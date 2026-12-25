"""scripts/walkthrough.py: the whole story of the kernel run end to end in one
test (a software TPM store, a SoftHSM card, the gateway against a fake engine,
agent code in bubblewrap, a runaway trip and its release, the audit log, its
export and the pilot checklist's offline commands), and the parts of the
script that decide whether a step passes, fails or is skipped.

The end-to-end run needs tpm2-tools, SoftHSM and bubblewrap. A step that
lacks its tool is skipped and the test is then skipped after the rest has
held; NGARI_REQUIRE_TPM_SIM, NGARI_REQUIRE_PKCS11_SIM and NGARI_REQUIRE_BWRAP
set to 1 turn each skip into a failure. NGARI_WALKTHROUGH_TIMEOUT_SCALE
stretches the timeouts on a slow machine."""

import errno
import importlib
import importlib.util
import io
import json
import os
import re
import signal
import socket
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "walkthrough.py"
_spec = importlib.util.spec_from_file_location("walkthrough", SCRIPT)
walkthrough = importlib.util.module_from_spec(_spec)
sys.modules["walkthrough"] = walkthrough
_spec.loader.exec_module(walkthrough)

pytestmark = pytest.mark.sponsorship
HEX64 = re.compile(r"[0-9a-f]{64}")


@pytest.fixture(autouse=True)
def never_hangs():
    """A run that waits too long is ended, not the suite."""

    def late(signum, frame):
        raise AssertionError("the walkthrough waited too long")

    previous = signal.signal(signal.SIGALRM, late)
    signal.alarm(int(walkthrough.scaled(300)))
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, previous)


# -- the story, end to end ---------------------------------------------------------------


def test_the_whole_story_runs_end_to_end(tmp_path):
    before = dict(os.environ)
    out = io.StringIO()
    work = tmp_path / "walk"
    flat = importlib.import_module("inference")
    sentinel = lambda calls: []
    flat.set_tool_dispatcher(sentinel)
    try:
        report = walkthrough.run(work, out)
        assert flat.get_tool_dispatcher() is sentinel
    finally:
        flat.set_tool_dispatcher(None)
    text = out.getvalue()
    assert not report.failed, text
    assert os.environ == before  # the run leaves the environment as it was

    assert [r.step for r in report.results] == list(range(1, 12)), text
    for result in report.results:
        assert re.search(
            rf"^ ?{result.step}\. {result.status}  {re.escape(result.name)}: ",
            text,
            re.MULTILINE,
        ), text
    summary = json.loads((work / "walkthrough.json").read_text())
    assert summary["ok"] is True
    assert [(s["step"], s["status"]) for s in summary["steps"]] == [
        (r.step, r.status) for r in report.results
    ]
    # Use cases 1 and 12 cannot run in a script, and 9 needs an openssl whose
    # pkcs8 takes -saltlen, so the run says it is not whole.
    assert summary["complete"] is False
    skipped = "1, 12" if walkthrough.openssl_has_saltlen() else "1, 9, 12"
    assert any(f"skipped: {skipped}" in note for note in summary["notes"])
    assert "; the run is not complete" in text.splitlines()[-1]
    # The PIN file and the pilot's passphrase file are removed when the run ends.
    assert not (work / "pin").exists()
    assert not (work / "pilot" / "models" / "pass").exists()
    log = work / "data" / "sovereign" / "audit" / "sovereign_audit.log"
    head = json.loads(log.read_text().splitlines()[-1])["hash"]
    assert HEX64.fullmatch(head)
    assert summary["audit_head"] == head == report.head
    assert f"audit log head: {head}" in text
    # The operator the story pins carries the card's proof, and it verifies.
    from core.kernel.data_plane import pinning

    entries = [json.loads(x) for x in log.read_text().splitlines()]
    view = pinning.View(work / "data" / "sovereign", entries)
    pins = [
        i
        for i, e in enumerate(entries)
        if e["action"] == "operator_pinned" and e["resource"] == walkthrough.OPERATOR
    ]
    assert [view.proof_verdicts.get(i) for i in pins] == [pinning.PROOF_HOLDS], text

    # What the pitch shows: the posture checks by name, as the report gives
    # them, including the two this machine cannot pass: a software TPM is not
    # hardware, and the fake engine listens where a host process can reach it.
    for name in ("key_hardware_bound", "engines_bypass", "audit_log", "runaway_trips"):
        assert f"  {name}: " in text, text
    assert "fail  key_hardware_bound: " in text and "fail  engines_bypass: " in text
    assert "pass  audit_log: " in text and "pass  runaway_trips: " in text

    by = {r.step: r for r in report.results}
    assert "engine's port was refused (refused:E" in by[5].reason
    if by[1].status == "PASS" and "software TPM store" in by[1].reason:
        # The export is tied to the node by a checkpoint its TPM key signed.
        assert "signed with the node's TPM key" in by[9].reason
        assert len(summary["notes"]) == 1  # only the use cases that were skipped
    else:
        assert "links only" in by[9].reason
        assert any("file store" in n for n in summary["notes"])
        assert any("links only" in n for n in summary["notes"])
    assert len(by[11].details) == 13
    assert {d["status"] for d in by[11].details} <= {"PASS", "SKIP"}
    skipped_cases = [d["name"] for d in by[11].details if d["status"] == "SKIP"]
    assert "use case 1, install from the offline kit" in skipped_cases
    assert "use case 12, recover a store with a bundle" in skipped_cases
    needs = ("NGARI_REQUIRE_TPM_SIM", "NGARI_REQUIRE_PKCS11_SIM", "NGARI_REQUIRE_BWRAP")
    if all(os.environ.get(name) == "1" for name in needs):
        # With every tool required, only the cases that cannot run in a script
        # (and the one that needs a network namespace, and the one that needs
        # an openssl whose pkcs8 takes -saltlen) may be skipped.
        allowed = {
            "use case 1, install from the offline kit",
            "use case 2, no off-machine socket",
            "use case 12, recover a store with a bundle",
        }
        if not walkthrough.openssl_has_saltlen():
            allowed.add("use case 9, check a model against the signed manifest")
        assert set(skipped_cases) <= allowed

    # No PIN and no gateway key in anything the run wrote for a reader.
    kept = [text, json.dumps(summary)]
    steps_log = work / "steps.log"
    if steps_log.exists():
        kept.append(steps_log.read_text())
    for found in kept:
        assert not re.search(r"(?<![0-9A-Za-z])123456(?![0-9A-Za-z])", found)
        assert "ngk_" not in found
    assert not (work / "owner" / "signer.key").exists()  # the owner's key is gone

    skipped = [f"{r.step}: {r.reason}" for r in report.skipped]
    if skipped:
        pytest.skip("steps skipped, the rest held: " + "; ".join(skipped))


def test_a_store_that_is_not_new_fails_the_install_and_the_rest_is_not_run(tmp_path):
    work = tmp_path / "walk"
    (work / "data").mkdir(parents=True)
    out = io.StringIO()
    report = walkthrough.run(work, out)
    assert [(r.step, r.status) for r in report.results] == [(1, "FAIL")]
    assert "the data directory is not new" in report.results[0].reason
    assert "the later steps are not run" in out.getvalue()
    assert not report.ok
    assert json.loads((work / "walkthrough.json").read_text())["ok"] is False


# -- what decides a step's status ------------------------------------------------------------


def walk(tmp_path, **options):
    return walkthrough.Walk(tmp_path / "w", io.StringIO(), **options)


def test_a_step_that_returns_passes_with_its_reason(tmp_path):
    w = walk(tmp_path)
    result = w.step(2, lambda: "the card signed")
    assert (result.status, result.reason) == ("PASS", "the card signed")
    assert " 2. PASS  enrol an operator with a card: the card signed" in (
        w.out.getvalue()
    )


def test_a_step_that_raises_skip_is_skipped_and_fail_or_any_error_is_a_failure(
    tmp_path,
):
    w = walk(tmp_path)

    def skipped():
        raise walkthrough.Skip("no tool")

    def failed():
        raise walkthrough.Fail("it did not hold")

    def broken():
        raise ZeroDivisionError("division by zero")

    assert (w.step(2, skipped).status, w.results[-1].reason) == ("SKIP", "no tool")
    assert (w.step(3, failed).status, w.results[-1].reason) == (
        "FAIL",
        "it did not hold",
    )
    result = w.step(4, broken)
    assert result.status == "FAIL"
    assert result.reason.startswith("ZeroDivisionError: division by zero")


def test_a_step_that_needs_another_runs_only_when_that_one_passed(tmp_path):
    w = walk(tmp_path)
    ran = []
    w.step(2, lambda: "ok")
    w.step(3, lambda: ran.append(3) or "ok", needs=(2,))
    assert w.status_of(3) == "PASS" and ran == [3]

    w.step(4, lambda: (_ for _ in ()).throw(walkthrough.Skip("none")))
    w.step(5, lambda: ran.append(5), needs=(4,))
    assert (w.status_of(5), w.results[-1].reason) == (
        "SKIP",
        "not run: step 4 was skipped",
    )

    w.step(6, lambda: (_ for _ in ()).throw(walkthrough.Fail("broke")))
    w.step(7, lambda: ran.append(7), needs=(6,))
    assert (w.status_of(7), w.results[-1].reason) == (
        "SKIP",
        "not run: step 6 failed",
    )
    assert ran == [3]  # a blocked step's function is never called
    assert w.status_of(9) is None


def test_the_logging_of_a_step_is_kept_in_a_file_and_not_printed(tmp_path):
    w = walk(tmp_path)
    w.work.mkdir()

    def noisy():
        print("a library warns", file=sys.stderr)
        return "ok"

    w.step(2, noisy)
    assert "a library warns" not in w.out.getvalue()
    assert "a library warns" in (w.work / "steps.log").read_text()


def test_a_missing_tool_skips_unless_the_run_requires_it(tmp_path, monkeypatch):
    for name in (
        "NGARI_REQUIRE_PKCS11_SIM",
        "NGARI_REQUIRE_BWRAP",
        "NGARI_REQUIRE_TPM_SIM",
    ):
        monkeypatch.delenv(name, raising=False)
    w = walk(tmp_path)
    with pytest.raises(walkthrough.Skip, match="SoftHSM is not available"):
        w.missing("card", "SoftHSM")
    for kind, option in (("card", "require_card"), ("bwrap", "require_bwrap"),
                         ("tpm", "require_tpm")):  # fmt: skip
        required = walk(tmp_path, **{option: True})
        with pytest.raises(walkthrough.Fail, match="is required and is not available"):
            required.missing(kind, "a tool")
        # One requirement does not turn the other skips into failures.
        other = "bwrap" if kind != "bwrap" else "card"
        with pytest.raises(walkthrough.Skip):
            required.missing(other, "a tool")


@pytest.mark.parametrize(
    ("variable", "kind"),
    [
        ("NGARI_REQUIRE_PKCS11_SIM", "card"),
        ("NGARI_REQUIRE_BWRAP", "bwrap"),
        ("NGARI_REQUIRE_TPM_SIM", "tpm"),
    ],
)
def test_the_requirement_variables_of_the_tests_are_obeyed(
    tmp_path, monkeypatch, variable, kind
):
    monkeypatch.setenv(variable, "1")
    with pytest.raises(walkthrough.Fail):
        walk(tmp_path).missing(kind, "a tool")
    monkeypatch.setenv(variable, "0")
    with pytest.raises(walkthrough.Skip):
        walk(tmp_path).missing(kind, "a tool")


def test_a_report_is_ok_when_no_step_fails_even_with_skips():
    make = walkthrough.Result
    ok = walkthrough.Report([make(1, "a", "PASS", ""), make(2, "b", "SKIP", "")], "h")
    assert ok.ok and [r.step for r in ok.skipped] == [2] and ok.failed == []
    bad = walkthrough.Report([make(1, "a", "PASS", ""), make(2, "b", "FAIL", "")], "h")
    assert not bad.ok and [r.step for r in bad.failed] == [2]


def test_the_exit_status_is_0_without_a_failure_and_1_with_one(tmp_path, monkeypatch):
    make = walkthrough.Result
    reports = [
        walkthrough.Report([make(1, "a", "PASS", ""), make(2, "b", "SKIP", "")], "h"),
        walkthrough.Report([make(1, "a", "FAIL", "")], "h"),
    ]
    seen = []

    def fake(workdir, out, **options):
        seen.append(options)
        return reports.pop(0)

    monkeypatch.setattr(walkthrough, "run", fake)
    assert walkthrough.main(["--workdir", str(tmp_path / "one")]) == 0
    options = ["--require-card", "--require-bwrap", "--require-tpm"]
    assert walkthrough.main(["--workdir", str(tmp_path / "two"), *options]) == 1
    assert seen == [
        {"require_card": False, "require_bwrap": False, "require_tpm": False},
        {"require_card": True, "require_bwrap": True, "require_tpm": True},
    ]


def test_a_work_directory_that_holds_something_is_refused(
    tmp_path, monkeypatch, capsys
):
    (tmp_path / "held").mkdir()
    (tmp_path / "held" / "file").write_text("x")
    monkeypatch.setattr(walkthrough, "run", lambda *a, **k: pytest.fail("ran"))
    assert walkthrough.main(["--workdir", str(tmp_path / "held")]) == 2
    assert "is not an empty directory" in capsys.readouterr().err


def test_the_default_work_directory_is_a_new_one_on_disk_not_in_ram():
    path = walkthrough.default_workdir()
    try:
        assert path.is_dir() and not any(path.iterdir())
        assert str(path).startswith(("/var/tmp/", "/tmp/"))
        if os.path.isdir("/var/tmp"):
            assert str(path).startswith("/var/tmp/")
    finally:
        path.rmdir()


@pytest.mark.parametrize(
    ("setting", "factor"),
    [
        (None, 1),
        ("3", 3),
        ("1", 1),
        ("0", 1),
        ("0.1", 1),
        ("-3", 1),
        ("many", 1),
        ("nan", 1),
        ("inf", 1),
        ("-inf", 1),
        ("20", 20),
        ("21", 20),
        ("1e300", 20),
    ],
)
def test_timeouts_stretch_with_the_scale_between_1_and_20_and_a_mistake_is_1(
    monkeypatch, setting, factor
):
    if setting is None:
        monkeypatch.delenv("NGARI_WALKTHROUGH_TIMEOUT_SCALE", raising=False)
    else:
        monkeypatch.setenv("NGARI_WALKTHROUGH_TIMEOUT_SCALE", setting)
    assert walkthrough.scaled(10) == 10 * factor


def test_a_wait_with_a_condition_that_never_holds_ends_whatever_the_scale(monkeypatch):
    monkeypatch.setenv("NGARI_WALKTHROUGH_TIMEOUT_SCALE", "nan")
    started = walkthrough.time.monotonic()
    assert walkthrough.wait_until(lambda: False, 0.3) is None
    assert walkthrough.time.monotonic() - started < 5


def test_the_secrets_a_run_knows_are_hidden_in_what_it_prints(tmp_path):
    w = walk(tmp_path)
    w.secrets.add("hunter2-secret")
    w.say(f"pin {walkthrough.CARD_PIN} and hunter2-secret, not 1234567 or x123456")
    assert w.out.getvalue() == "pin <hidden> and <hidden>, not 1234567 or x123456\n"


def test_the_pilot_cases_are_recorded_by_what_each_raises(tmp_path):
    w = walk(tmp_path)
    w.work.mkdir()
    pilot = walkthrough._Pilot(w)

    def skip():
        raise walkthrough.Skip("a reason")

    def fail():
        raise walkthrough.Fail("it broke")

    def error():
        raise KeyError("k")

    assert pilot.record(1, "a", lambda: "fine") == "PASS"
    assert pilot.record(2, "b", skip) == "SKIP"
    assert pilot.record(3, "c", fail) == "FAIL"
    assert pilot.record(4, "d", error) == "FAIL"
    assert pilot.record(5, "e", lambda: "fine", needs_card=True) == "SKIP"
    w.card_ready = True
    assert pilot.record(6, "f", lambda: "fine", needs_card=True) == "PASS"
    assert [(s["name"], s["status"]) for s in w.sub] == [
        ("use case 1, a", "PASS"),
        ("use case 2, b", "SKIP"),
        ("use case 3, c", "FAIL"),
        ("use case 4, d", "FAIL"),
        ("use case 5, e", "SKIP"),
        ("use case 6, f", "PASS"),
    ]
    assert w.sub[1]["reason"] == "a reason" and w.sub[2]["reason"] == "it broke"
    assert w.sub[4]["reason"] == "needs the card of step 2"
    assert w.sub[3]["reason"].startswith("KeyError")


@pytest.mark.parametrize(
    ("outcomes", "status", "reason"),
    [
        (["PASS", "SKIP", "PASS"], "PASS", "2 passed, 11 skipped, none failed"),
        (["PASS", "FAIL"], "FAIL", "1 of 13 use cases failed, 1 passed"),
        ([], "SKIP", "no use case could run here"),
    ],
)
def test_the_pilot_step_passes_when_no_case_fails_and_one_ran(
    tmp_path, monkeypatch, outcomes, status, reason
):
    w = walk(tmp_path)
    w.work.mkdir()
    pilot = walkthrough._Pilot(w)
    for number in range(1, 14):
        outcome = outcomes[number - 1] if number <= len(outcomes) else "SKIP"

        def case(outcome=outcome):
            if outcome == "SKIP":
                raise walkthrough.Skip("not here")
            if outcome == "FAIL":
                raise walkthrough.Fail("broke")
            return "fine"

        monkeypatch.setattr(pilot, f"uc{number}", case)
    w.card_ready = True
    step = w.step(11, pilot.run)
    assert (step.status, step.reason) == (status, reason)
    assert len(step.details) == 13


# -- the fake engine and the receiver -------------------------------------------------------


def fetch(port, path, body=None):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=None if body is None else json.dumps(body).encode(),
    )
    with urllib.request.urlopen(request, timeout=10) as reply:
        return json.loads(reply.read())


def test_the_fake_engine_answers_as_ollama_does_and_keeps_what_it_was_asked():
    engine = walkthrough.FakeEngine("m:1b", "ab" * 32, 7, "hello")
    try:
        tags = fetch(engine.port, "/api/tags")
        assert tags["models"][0]["name"] == "m:1b"
        assert (tags["models"][0]["digest"], tags["models"][0]["size"]) == (
            "ab" * 32,
            7,
        )
        chat = fetch(engine.port, "/v1/chat/completions", {"model": "m:1b"})
        assert chat["choices"][0]["message"]["content"] == "hello"
        assert chat["usage"]["prompt_tokens"] == walkthrough.TOKENS_REPORTED[0]
        first = fetch(engine.port, "/api/chat", {"model": "m:1b"})
        second = fetch(engine.port, "/api/chat", {"model": "m:1b"})
        calls = [r["message"]["tool_calls"][0]["function"] for r in (first, second)]
        assert [c["name"] for c in calls] == ["get_weather"] * 2
        assert calls[0]["arguments"] != calls[1]["arguments"]  # a new city each time
        assert first["done"] is True and first["message"]["content"] == ""
        assert engine.count("GET", "/api/tags") == 1
        assert engine.count("POST", "/api/chat") == 2
        assert engine.count("POST", "/v1/chat/completions") == 1
        assert engine.count("POST", "/api/tags") == 0
        with pytest.raises(urllib.error.HTTPError) as caught:
            fetch(engine.port, "/nowhere")
        assert caught.value.code == 404
    finally:
        engine.close()


def frame(uid, tail=b""):
    message = (
        b"<110>1 2026-01-01T00:00:00Z host ns-bos-kernel - act - \xef\xbb\xbf"
        + json.dumps({"metadata": {"uid": uid}}).encode()
        + tail
    )
    return str(len(message)).encode() + b" " + message


def test_the_receiver_stores_what_it_is_sent_and_names_the_last_entry_held(tmp_path):
    receiver = walkthrough.Receiver(tmp_path / "got.log")
    try:
        assert receiver.last_uid() is None
        first, second = frame("a" * 64), frame("b" * 64, tail=b" ")
        sent = first + second[:-1]  # the second frame is one byte short
        with socket.create_connection(("127.0.0.1", receiver.port)) as sock:
            sock.sendall(sent)
            assert walkthrough.wait_until(
                lambda: receiver.path.stat().st_size == len(sent), 10
            )
        assert receiver.path.read_bytes() == sent
        assert receiver.last_uid() == "a" * 64
    finally:
        receiver.close()


def test_the_last_entry_held_ignores_a_frame_that_is_not_an_event(tmp_path):
    receiver = walkthrough.Receiver(tmp_path / "got.log")
    try:
        one = frame("a" * 64)
        heartbeat = b"<110>1 t h ns-bos-kernel - audit_export_heartbeat - no bom"
        receiver.path.write_bytes(one + str(len(heartbeat)).encode() + b" " + heartbeat)
        assert receiver.last_uid() == "a" * 64
        receiver.path.write_bytes(b"not a frame")
        assert receiver.last_uid() is None
        receiver.path.write_bytes(frame("e" * 64) + frame("f" * 64))
        assert receiver.last_uid() == "f" * 64
    finally:
        receiver.close()


def test_the_script_and_its_test_have_no_dash_and_no_ticket_id():
    text = SCRIPT.read_text() + Path(__file__).read_text()
    assert "\u2014" not in text and "\u2013" not in text
    assert not re.search(r"\b(?:G|M|K|SA|B|R|S)\d{1,3}[a-z]?\b", text)


# -- the checks of each step, against what a wrong outcome looks like -----------------------

RATE = [
    [403, "model not verified"],
    [403, "model not permitted"],
    [200, ""],
    [200, ""],
    [429, "rate limit exceeded"],
]
BUDGET = [[200, ""], [429, "token budget exceeded"]]


def refuses(check, *args, match=None):
    with pytest.raises(walkthrough.Fail, match=match):
        check(*args)


def test_a_rate_that_refuses_after_what_it_allows_passes_and_each_other_outcome_fails():
    walkthrough.check_rate(RATE)
    walkthrough.check_rate(RATE[:3] + RATE[4:])  # a window that allowed one
    refuses(walkthrough.check_rate, RATE[:2], match="too few")
    refuses(
        walkthrough.check_rate, RATE[:4], match="rate limit did not refuse"
    )  # no 429
    wrong = [[200, ""], *RATE[1:]]  # the unsigned model served
    refuses(walkthrough.check_rate, wrong, match="signed list")
    wrong = [RATE[0], [403, "model not verified"], *RATE[2:]]  # the wrong words
    refuses(walkthrough.check_rate, wrong, match="does not grant")
    wrong = [*RATE[:4], [429, "too many requests"]]  # a refusal for a place
    refuses(walkthrough.check_rate, wrong, match="rate limit did not refuse")
    wrong = [*RATE[:3], [503, "unavailable"], RATE[4]]
    refuses(walkthrough.check_rate, wrong, match="before the rate limit")
    wrong = [*RATE[:2], [429, "rate limit exceeded"]]  # refused at the first
    refuses(walkthrough.check_rate, wrong, match="rate limit did not refuse")


def test_a_budget_that_serves_one_request_and_refuses_the_next_passes():
    walkthrough.check_budget(BUDGET)
    for wrong in (
        [[200, ""]],
        [[200, ""], [200, ""]],
        [[200, ""], [200, ""], [429, "token budget exceeded"]],
        [[200, ""], [429, "rate limit exceeded"]],
        [[200, ""], [429, "too many requests"]],
        [[429, "token budget exceeded"]],
        [],
    ):
        refuses(walkthrough.check_budget, wrong, match="token budget")


def test_a_trip_is_the_step_ceiling_of_the_task_with_two_requests_to_the_engine():
    held = {"task": "t1", "limit": "task_steps", "trip": "x"}
    walkthrough.check_trip(held, "t1", 2)
    refuses(walkthrough.check_trip, None, "t1", 2, match="did not pause")
    refuses(walkthrough.check_trip, {}, "t1", 2, match="did not pause")
    refuses(walkthrough.check_trip, {**held, "limit": "task_tokens"}, "t1", 2,
            match="step ceiling")  # fmt: skip
    refuses(
        walkthrough.check_trip, {**held, "task": "t2"}, "t1", 2, match="step ceiling"
    )
    refuses(walkthrough.check_trip, held, "t1", 3, match="3 times")
    refuses(walkthrough.check_trip, held, "t1", 1, match="1 times")


def test_an_open_trip_is_listed_and_pauses_the_agent():
    walkthrough.check_open_trip("abc", 1, "Worker: paused by abc", 1)
    refuses(walkthrough.check_open_trip, "abc", 0, "Worker: paused by abc", 1,
            match="does not list")  # fmt: skip
    refuses(
        walkthrough.check_open_trip, "abc", 1, "no open trips", 1, match="does not list"
    )
    refuses(walkthrough.check_open_trip, "abc", 1, "Worker: paused by abc", 0,
            match="still checks")  # fmt: skip


def test_an_export_on_a_tpm_store_must_be_anchored_and_one_on_a_file_store_links_only():
    anchored = "audit verify-export: verified\nanchor: 1 signed checkpoint(s) match, the latest at entry 9\n"
    links = "audit verify-export: verified, links only\nanchor: none asked for; links only\n"
    loose = "audit verify-export: verified, not anchored\nanchor: none; the tail is not tied to the node\n"
    walkthrough.check_export(0, anchored, True)
    walkthrough.check_export(0, links, False)
    # A links-only check does not pass where a signed checkpoint is owed.
    not_anchored = (
        "audit verify-export: verified, not anchored\n"
        "anchor: 1 signed checkpoint(s) match, the latest at entry 3\n"
    )
    refuses(walkthrough.check_export, 0, not_anchored, True, match="signed checkpoint")
    refuses(walkthrough.check_export, 0, links, True, match="signed checkpoint")
    refuses(walkthrough.check_export, 0, loose, True, match="signed checkpoint")
    refuses(walkthrough.check_export, 0, "audit verify-export: verified\n", True,
            match="signed checkpoint")  # fmt: skip
    refuses(walkthrough.check_export, 3, loose, True, match="exited 3")
    refuses(walkthrough.check_export, 1, "audit verify-export: findings\n", False,
            match="exited 1")  # fmt: skip
    refuses(walkthrough.check_export, 0, anchored, False, match="not checked for links")
    refuses(walkthrough.check_export, 0, "", False, match="not checked for links")


def checks(**changes):
    found = {
        "key_provider": "unverified",
        "key_hardware_bound": "fail",
        "keystore": "unverified",
        "air_gap": "unverified",
        "audit_log": "pass",
        "runaway_trips": "pass",
        "engines_bypass": "fail",
    }
    found.update(changes)
    return [
        {"name": name, "status": status, "reason": "r"}
        for name, status in found.items()
        if status is not None
    ]


def test_the_posture_report_is_what_it_gives_on_this_machine():
    walkthrough.check_posture(checks())
    for name in walkthrough.POSTURE_NAMED:
        refuses(
            walkthrough.check_posture, checks(**{name: None}), match=f"no {name} check"
        )
    for name, wrong in (
        ("key_hardware_bound", "pass"),
        ("key_hardware_bound", "unverified"),
        ("engines_bypass", "pass"),
        ("engines_bypass", "unverified"),
        ("audit_log", "fail"),
        ("audit_log", "unverified"),
        ("runaway_trips", "fail"),
        ("runaway_trips", "unverified"),
    ):
        refuses(walkthrough.check_posture, checks(**{name: wrong}),
                match=f"{name} as {wrong}")  # fmt: skip


def test_the_sandbox_must_be_refused_where_the_host_connects_and_the_engine_saw_no_more():
    check = walkthrough.check_direct
    for refusal in walkthrough.REFUSALS:
        check("connected", 1, refusal, 1)
    # The host's probe is the control: without it the refusal shows nothing.
    for control in (
        "refused:ECONNREFUSED",
        "timeout",
        "error:EPERM",
        "",
        "no answer (1)",
    ):
        refuses(check, control, 0, "refused:ECONNREFUSED", 0, match="shows nothing")
    refuses(check, "connected", 0, "refused:ECONNREFUSED", 0, match="exactly once")
    refuses(check, "connected", 2, "refused:ECONNREFUSED", 2, match="exactly once")
    # The sandbox's answer is a refusal and nothing else.
    refuses(check, "connected", 1, "connected", 2, match="reached the engine")
    refuses(check, "connected", 1, "connected", 1, match="reached the engine")
    for other in (
        "timeout",
        "error:EMFILE",
        "error:EPERM",
        "refused:EPERM",
        "refused",
        "",
    ):
        refuses(check, "connected", 1, other, 1, match="did not end in a refusal")
    refuses(
        check, "connected", 1, "refused:ECONNREFUSED", 2, match="did not come through"
    )


class Fake:
    """A socket module whose connection does what a test says."""

    class Link:
        def __init__(self, fail_send=None):
            self.fail_send = fail_send

        def sendall(self, data):
            if self.fail_send:
                raise self.fail_send

        def recv(self, size):
            raise ConnectionResetError(errno.ECONNRESET, "reset")

    def __init__(self, outcome):
        self.outcome = outcome

    def create_connection(self, address, timeout=None):
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def probe_module(folder):
    """The probe's text as a module of its own, as the sandbox and the host
    run it."""
    path = folder / "probe_under_test.py"
    path.write_text(walkthrough.PROBE_CODE)
    spec = importlib.util.spec_from_file_location("probe_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def probed(folder, outcome):
    module = probe_module(folder)
    module.socket = Fake(outcome)
    return module.probe(1)


@pytest.mark.parametrize(
    ("outcome", "said"),
    [
        (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), "refused:ECONNREFUSED"),
        (OSError(errno.ENETUNREACH, "no route"), "refused:ENETUNREACH"),
        (OSError(errno.EHOSTUNREACH, "no route"), "refused:EHOSTUNREACH"),
        (TimeoutError("timed out"), "timeout"),
        (OSError(errno.EMFILE, "too many files"), "error:EMFILE"),
        (PermissionError(errno.EPERM, "no"), "error:EPERM"),
        (OSError(), "error:unknown"),
        (Fake.Link(), "connected"),
        # A connection that was made is a connection, whatever follows.
        (Fake.Link(ConnectionResetError(errno.ECONNRESET, "reset")), "connected"),
        (Fake.Link(BrokenPipeError(errno.EPIPE, "pipe")), "connected"),
    ],
)
def test_the_probe_names_what_became_of_its_connection(tmp_path, outcome, said):
    assert probed(tmp_path, outcome) == said


def closed_port(tries=5):
    """A loopback port that nothing listens on: one that was bound to port 0
    and closed, tried again when something answers on it."""
    for _ in range(tries):
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except OSError:
            return port
    raise AssertionError("every port tried had a listener")


def test_a_closed_port_is_picked_again_while_something_listens_on_it(monkeypatch):
    real = socket.create_connection
    asked = []

    def answered(address, timeout=None):
        asked.append(address[1])
        if len(asked) < 3:
            return socket.socket()  # a connection that succeeds
        return real(address, timeout=timeout)

    monkeypatch.setattr(socket, "create_connection", answered)
    port = closed_port()
    assert len(asked) == 3 and asked[-1] == port
    monkeypatch.setattr(
        socket, "create_connection", lambda address, timeout=None: socket.socket()
    )
    with pytest.raises(AssertionError, match="every port tried"):
        closed_port()


def test_the_probe_connects_to_a_listener_and_is_refused_by_a_closed_port(tmp_path):
    port = closed_port()
    module = probe_module(tmp_path)
    assert module.probe(port) == "refused:ECONNREFUSED"
    engine = walkthrough.FakeEngine("m", "ab" * 32, 1, "x")
    try:
        assert module.probe(engine.port) == "connected"
        assert engine.count("GET", "/direct-probe") == 1
    finally:
        engine.close()


def test_the_log_check_and_the_need_check_fail_with_their_reasons(tmp_path):
    w = walk(tmp_path)
    w.log.parent.mkdir(parents=True)
    w.log.write_text(json.dumps({"action": "a_done", "hash": "h"}) + "\n")
    w.logged("a_done")
    w.logged()
    with pytest.raises(walkthrough.Fail, match="no b_done entry"):
        w.logged("a_done", "b_done")
    w.need(0, "a command")
    with pytest.raises(walkthrough.Fail, match="a command exited 2: it said so"):
        w.need(2, "a command", "it  said\nso")


def governed(monkeypatch, tmp_path, rate, budget):
    w = walk(tmp_path)
    seen = {"Analyst": rate, "Capped": budget}
    monkeypatch.setattr(
        walkthrough.Walk, "run_agent", lambda self, agent, code: {"seen": seen[agent]}
    )
    return w


def test_the_governance_step_passes_on_the_right_replies_and_fails_on_a_wrong_one(
    monkeypatch, tmp_path
):
    w = governed(monkeypatch, tmp_path, RATE, BUDGET)
    assert "rate limit 429" in w.governance()
    assert w.refusals == {"rate", "budget", "model refused", "model not listed"}
    for rate, budget in (
        (RATE[:4], BUDGET),  # no 429 at all
        ([RATE[0], [403, "model not verified"], *RATE[2:]], BUDGET),
        ([*RATE[:4], [429, "too many requests"]], BUDGET),
        (RATE, [[200, ""], [200, ""]]),
        (RATE, [[200, ""], [429, "rate limit exceeded"]]),
    ):
        w = governed(monkeypatch, tmp_path, rate, budget)
        with pytest.raises(walkthrough.Fail):
            w.governance()
        assert w.refusals == set()


def test_the_posture_step_reads_the_report_and_fails_on_a_wrong_one(
    monkeypatch, tmp_path
):
    def report(shown, code=1):
        body = {"passed": 2, "failed": 2, "unverified": 3, "checks": shown}
        return lambda cli, argv, typed=None: (code, json.dumps(body), "")

    w = walk(tmp_path)
    monkeypatch.setattr(w, "call", report(checks()))
    assert "2 pass, 2 fail, 3 unverified" in w.read_posture()
    assert [c["name"] for c in w.sub] == [c["name"] for c in checks()]
    monkeypatch.setattr(w, "call", report(checks(), code=2))
    with pytest.raises(walkthrough.Fail, match="exited 2"):
        w.read_posture()
    monkeypatch.setattr(w, "call", report(checks(engines_bypass="pass")))
    with pytest.raises(walkthrough.Fail, match="engines_bypass as pass"):
        w.read_posture()
    monkeypatch.setattr(w, "call", report(checks(key_hardware_bound=None)))
    with pytest.raises(walkthrough.Fail, match="no key_hardware_bound"):
        w.read_posture()


# -- what is left running and what is left behind -------------------------------------------


def test_a_kernel_that_never_comes_up_or_whose_wait_breaks_is_not_left_running(
    monkeypatch, tmp_path
):
    w = walk(tmp_path)
    w.work.mkdir()
    sleeper = [sys.executable, "-c", "import time; time.sleep(600)"]
    monkeypatch.setattr(walkthrough, "KERNEL_START", sleeper)
    started = []
    real = walkthrough.subprocess.Popen

    def spy(*args, **kwargs):
        started.append(real(*args, **kwargs))
        return started[-1]

    monkeypatch.setattr(walkthrough.subprocess, "Popen", spy)

    def broken(test, seconds, pause=0.1):
        raise RuntimeError("the wait broke")

    try:
        monkeypatch.setattr(walkthrough, "wait_until", lambda *a, **k: None)
        with w.run_kernel(None, tmp_path / "d") as proc:
            assert proc is None
        assert started[0].poll() is not None  # a start that never came up
        monkeypatch.setattr(walkthrough, "wait_until", broken)
        with (
            pytest.raises(RuntimeError, match="wait broke"),
            w.run_kernel(None, tmp_path / "d"),
        ):
            pytest.fail("the block must not run")
        assert started[1].poll() is not None  # a wait that raised
    finally:
        for proc in started:
            if proc.poll() is None:
                proc.kill()
            proc.wait()


def test_the_pin_file_is_removed_even_when_the_run_fails_early(tmp_path):
    work = tmp_path / "walk"
    (work / "data").mkdir(parents=True)
    (work / "pin").write_text("123456\n")
    walkthrough.run(work, io.StringIO())
    assert not (work / "pin").exists()


def test_the_summary_line_counts_and_says_what_made_the_run_incomplete():
    counts = {"PASS": 11, "SKIP": 0, "FAIL": 0}
    assert walkthrough.summary_line(counts, []) == "11 pass, 0 skip, 0 fail"
    assert walkthrough.summary_line({**counts, "SKIP": 2}, []) == (
        "11 pass, 2 skip, 0 fail; the run is not complete"
    )
    note = ["the store is a file store, not a software TPM store"]
    assert walkthrough.summary_line(counts, note) == (
        "11 pass, 0 skip, 0 fail; the store is a file store, not a software TPM "
        "store; the run is not complete"
    )
    assert walkthrough.summary_line({**counts, "FAIL": 1}, []).endswith("1 fail")


def test_the_notes_name_the_degraded_steps_and_the_use_cases_skipped():
    make = walkthrough.Result
    cases = [
        {"name": "use case 1, a", "status": "SKIP", "reason": ""},
        {"name": "use case 2, b", "status": "PASS", "reason": ""},
        {"name": "use case 12, c", "status": "SKIP", "reason": ""},
        {"name": "use case 9, d", "status": "SKIP", "reason": ""},
    ]
    results = [make(10, "x", "PASS", "", cases), make(11, "y", "PASS", "", cases)]
    notes = walkthrough.completeness_notes(
        ["the export was checked for links only"], results
    )
    assert notes == [
        "the export was checked for links only",
        "3 use case(s) of step 11 skipped: 1, 9, 12",
    ]
    assert walkthrough.completeness_notes([], [make(11, "y", "PASS", "", [])]) == []


def test_a_file_store_and_a_links_only_export_are_noted(tmp_path):
    w = walk(tmp_path)
    assert w.degraded == []
    w.degraded.append("x")
    assert walkthrough.completeness_notes(w.degraded, []) == ["x"]


def test_a_work_directory_that_is_a_file_is_refused_cleanly(
    tmp_path, monkeypatch, capsys
):
    held = tmp_path / "file"
    held.write_text("x")
    monkeypatch.setattr(walkthrough, "run", lambda *a, **k: pytest.fail("ran"))
    assert walkthrough.main(["--workdir", str(held)]) == 2
    assert "is not an empty directory" in capsys.readouterr().err


def test_the_signing_passphrase_of_the_pilot_is_a_secret_and_its_file_is_made(
    tmp_path, monkeypatch
):
    if not (walkthrough.shutil.which("openssl")):
        pytest.skip("openssl is not installed")
    if not walkthrough.openssl_has_saltlen():
        pytest.skip("needs an openssl whose pkcs8 takes -saltlen (3.2 and later)")
    w = walk(tmp_path)
    w.work.mkdir()
    monkeypatch.setenv("NGARI_DATA_DIR", str(w.data))
    walkthrough._Pilot(w).uc9()
    assert "walkthrough signing passphrase" in w.secrets
    w.say("pass: walkthrough signing passphrase")
    assert "walkthrough signing passphrase" not in w.out.getvalue()


def sandboxed(monkeypatch, tmp_path, direct):
    w = walk(tmp_path)
    w.engine = walkthrough.FakeEngine(
        walkthrough.MODEL, "ab" * 32, 7, walkthrough.REPLY
    )
    said = {
        "content": walkthrough.REPLY,
        "models": [walkthrough.MODEL],
        "direct": direct,
    }
    monkeypatch.setattr(walkthrough.Walk, "run_agent", lambda self, a, c: said)
    return w


def test_the_sandbox_step_makes_the_host_probe_first_and_judges_the_sandbox_by_it(
    monkeypatch, tmp_path
):
    w = sandboxed(monkeypatch, tmp_path, "refused:ECONNREFUSED")
    try:
        # The refusal is accepted, and the step goes on to the engine, which this
        # walk never asked for a chat.
        with pytest.raises(walkthrough.Fail, match="the engine was not asked"):
            w.sandbox_run()
        assert w.engine.count("GET", "/direct-probe") == 1  # the host's, once
    finally:
        w.engine.close()


def test_the_host_probe_runs_in_isolated_mode(monkeypatch, tmp_path):
    w = sandboxed(monkeypatch, tmp_path, "refused:ECONNREFUSED")
    seen = []

    def run(argv, **kwargs):
        seen.append(argv)
        return types.SimpleNamespace(stdout="connected\n", returncode=0)

    monkeypatch.setattr(walkthrough.subprocess, "run", run)
    try:
        assert w.host_probe()[0] == "connected"
    finally:
        w.engine.close()
    assert seen[0][:4] == [sys.executable, "-I", "-c", seen[0][3]]
    assert f"probe({w.engine.port})" in seen[0][3]


def test_the_sandbox_step_checks_for_bubblewrap_before_it_starts_anything(
    monkeypatch, tmp_path
):
    for name in ("NGARI_REQUIRE_BWRAP", "NGARI_REQUIRE_PKCS11_SIM"):
        monkeypatch.delenv(name, raising=False)
    started = []
    monkeypatch.setattr(walkthrough.shutil, "which", lambda name: None)
    for required, error, match in (
        (False, walkthrough.Skip, "bubblewrap is not available"),
        (True, walkthrough.Fail, "bubblewrap is required"),
    ):
        w = sandboxed(monkeypatch, tmp_path, "refused:ECONNREFUSED")
        w.require["bwrap"] = required
        monkeypatch.setattr(w, "host_probe", lambda: started.append("probe"))
        monkeypatch.setattr(
            walkthrough.subprocess, "run", lambda *a, **k: started.append("run")
        )
        monkeypatch.setattr(
            walkthrough.subprocess, "Popen", lambda *a, **k: started.append("popen")
        )
        try:
            with pytest.raises(error, match=match):
                w.sandbox_run()
        finally:
            w.engine.close()
    assert started == []


@pytest.mark.parametrize(
    ("direct", "match"),
    [
        ("connected", "reached the engine's port"),
        ("timeout", "did not end in a refusal"),
        ("error:EPERM", "did not end in a refusal"),
        ("refused:EPERM", "did not end in a refusal"),
        ("", "did not end in a refusal"),
    ],
)
def test_the_sandbox_step_fails_on_any_answer_that_is_not_a_refusal(
    monkeypatch, tmp_path, direct, match
):
    w = sandboxed(monkeypatch, tmp_path, direct)
    try:
        with pytest.raises(walkthrough.Fail, match=match):
            w.sandbox_run()
    finally:
        w.engine.close()


def test_the_sandbox_step_fails_when_the_host_cannot_reach_the_engine(
    monkeypatch, tmp_path
):
    w = sandboxed(monkeypatch, tmp_path, "refused:ECONNREFUSED")
    w.engine.close()  # nothing listens: the probe proves nothing
    with pytest.raises(walkthrough.Fail, match="shows nothing"):
        w.sandbox_run()


def test_the_sandbox_step_fails_when_the_engine_sees_a_second_probe(
    monkeypatch, tmp_path
):
    w = sandboxed(monkeypatch, tmp_path, "refused:ECONNREFUSED")

    def run_agent(self, agent, code):
        with pytest.raises(urllib.error.HTTPError):  # the sandbox's probe got through
            fetch(w.engine.port, "/direct-probe")
        return {"content": walkthrough.REPLY, "models": [walkthrough.MODEL],
                "direct": "refused:ECONNREFUSED"}  # fmt: skip

    monkeypatch.setattr(walkthrough.Walk, "run_agent", run_agent)
    try:
        with pytest.raises(walkthrough.Fail, match="did not come through"):
            w.sandbox_run()
    finally:
        w.engine.close()


def test_the_export_step_checks_the_receivers_file_the_way_the_store_calls_for(
    monkeypatch, tmp_path
):
    anchored = (
        "audit verify-export: verified\nanchor: 2 signed checkpoint(s) match, x\n"
    )
    links = "audit verify-export: verified, links only\n"
    w = walk(tmp_path)
    w.work.mkdir()
    w.receiver = types.SimpleNamespace(path=w.work / "received.log")
    w.receiver.path.write_bytes(b"1 \xef\xbb\xbf{}2 \xef\xbb\xbf{}")
    asked = []

    def call(cli, argv, typed=None):
        asked.append(argv)
        if argv[0] == "node-key":
            return 0, "-----BEGIN PUBLIC KEY-----\nkey\nnode abc\n", ""
        return 0, shown[0], ""

    monkeypatch.setattr(w, "call", call)
    shown = [anchored]
    reason = w.verify_received(True)
    assert "2 messages" in reason and "signed with the node's TPM key" in reason
    assert asked[-1][2:3] == ["--node-key"] and "--no-anchor" not in asked[-1]
    assert asked[-1][4:5] == ["--checkpoint-dir"]
    assert asked[-1][5] == str(w.store / "audit" / "checkpoints")
    assert (w.work / "node.pem").read_text() == "-----BEGIN PUBLIC KEY-----\nkey\n"
    assert w.degraded == []
    shown[0] = links  # a TPM store whose export verifies with links only
    with pytest.raises(walkthrough.Fail, match="signed checkpoint"):
        w.verify_received(True)
    assert w.degraded == []
    assert "links only" in w.verify_received(False)
    assert asked[-1][2:] == ["--no-anchor"]
    assert w.degraded == ["the export was checked for links only"]
    shown[0] = anchored  # a file store cannot be given an anchored result
    with pytest.raises(walkthrough.Fail, match="not checked for links"):
        w.verify_received(False)


def runaway_kernel(held, asked, monkeypatch, tmp_path):
    """A walk whose kernel is a stand-in and whose engine is real: the loop of
    step 7 runs against the fake engine's port, and the pause and the engine's
    count are what the test sets."""
    w = walk(tmp_path)
    w.engine = walkthrough.FakeEngine(walkthrough.MODEL, "ab" * 32, 7, "x")

    class Scheduler:
        def register_handler(self, name, handler):
            pass

        async def process_queue(self):
            pass

    w.kernel = types.SimpleNamespace(
        inference_manager=lambda: types.SimpleNamespace(engines={}),
        agent_runtime=types.SimpleNamespace(scheduler=Scheduler()),
        create_task=lambda agent, action, payload, by=None: "task-1",
    )
    w.agents = {"Worker": "w1"}
    monkeypatch.setattr(walkthrough.agent_manifest, "pause", lambda store, agent: held)
    monkeypatch.setattr(w.engine, "count", lambda method, path: asked)
    return w


@pytest.mark.parametrize(
    ("held", "asked", "match"),
    [
        (None, 2, "did not pause"),
        ({"task": "task-1", "limit": "task_tokens", "trip": "t"}, 2, "step ceiling"),
        ({"task": "other", "limit": "task_steps", "trip": "t"}, 2, "step ceiling"),
        ({"task": "task-1", "limit": "task_steps", "trip": "t"}, 3, "3 times"),
        (
            {"task": "task-1", "limit": "task_steps", "trip": "t"},
            2,
            "no runaway_tripped",
        ),
    ],
)
def test_the_runaway_step_fails_unless_the_trip_is_the_ceiling_with_two_requests(
    monkeypatch, tmp_path, held, asked, match
):
    w = runaway_kernel(held, asked, monkeypatch, tmp_path)
    flat = walkthrough.importlib.import_module("inference")
    before = lambda calls: []
    flat.set_tool_dispatcher(before)
    try:
        # The last case passes the trip check and stops at the log, which this
        # walk never asked for a chat.
        with pytest.raises(walkthrough.Fail, match=match):
            w.runaway()
        assert flat.get_tool_dispatcher() is before  # the one that was set is put back
    finally:
        w.engine.close()
        flat.set_tool_dispatcher(None)


def test_a_store_on_the_file_provider_is_noted_and_a_required_tpm_that_is_missing_fails(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("NGARI_DATA_DIR", "")
    monkeypatch.delenv("NGARI_REQUIRE_TPM_SIM", raising=False)
    monkeypatch.setattr(walkthrough.Walk, "software_tpm", lambda self: None)
    w = walk(tmp_path, require_tpm=True)
    with pytest.raises(walkthrough.Fail, match="software TPM is required"):
        w.install()
    assert not w.data.exists() and w.degraded == []
    w = walk(tmp_path, require_tpm=False)
    reason = w.install()
    assert "file-key store" in reason and "audit log OK" in reason
    assert w.provider == "file"
    assert w.degraded == ["the store is a file store, not a software TPM store"]
    assert (w.store / "keys" / "master.key").exists()


def test_the_runaway_step_fails_when_the_trip_is_not_open_for_the_trips_command(
    monkeypatch, tmp_path
):
    held = {"task": "task-1", "limit": "task_steps", "trip": "trip-1"}
    w = runaway_kernel(held, 2, monkeypatch, tmp_path)
    monkeypatch.setenv("NGARI_DATA_DIR", str(w.data))
    w.log.parent.mkdir(parents=True)
    w.log.write_text(json.dumps({"action": "runaway_tripped", "hash": "h"}) + "\n")
    try:
        # The store has no pause record, so `agents trips` lists no open trip.
        with pytest.raises(walkthrough.Fail, match="does not list the open trip"):
            w.runaway()
    finally:
        w.engine.close()


def test_the_runaway_step_fails_unless_the_log_holds_the_release(monkeypatch, tmp_path):
    held = {"task": "task-1", "limit": "task_steps", "trip": "trip-1"}
    w = runaway_kernel(held, 2, monkeypatch, tmp_path)
    w.log.parent.mkdir(parents=True)
    w.log.write_text(json.dumps({"action": "runaway_tripped", "hash": "h"}) + "\n")
    answers = {
        "trips": [(1, "Worker: paused by trip-1", ""), (0, "no open trips", "")],
        "check": [(1, "", "paused"), (0, "Worker: sponsored", "")],
        "release": [(0, "released", "")],
    }

    def call(cli, argv, typed=None):
        return answers[argv[0]].pop(0)

    monkeypatch.setattr(w, "call", call)
    try:
        with pytest.raises(walkthrough.Fail, match="no runaway_released entry"):
            w.runaway()
        for name, rows in {
            "trips": [(1, "Worker: paused by trip-1", ""), (0, "no open trips", "")],
            "check": [(1, "", "paused"), (0, "Worker: sponsored", "")],
            "release": [(0, "released", "")],
        }.items():
            answers[name] = list(rows)
        w.log.write_text(
            w.log.read_text() + json.dumps({"action": "runaway_released"}) + "\n"
        )
        assert "released trip trip-1" in w.runaway()
    finally:
        w.engine.close()


def test_a_kernel_that_ignores_its_interrupt_is_killed_when_the_wait_is_interrupted(
    tmp_path,
):
    w = walk(tmp_path)
    w.work.mkdir()
    stubborn = (
        "import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); "
        "time.sleep(600)"
    )
    proc = walkthrough.subprocess.Popen([sys.executable, "-c", stubborn])
    try:
        walkthrough.time.sleep(0.5)  # the child has set its handler
        running = walkthrough._RunningKernel(w, {}, tmp_path / "d")
        running.proc = proc
        real = proc.wait
        calls = []

        def interrupted(timeout=None):
            calls.append(timeout)
            if len(calls) == 1:
                raise AssertionError("an alarm went off in the wait")
            return real(timeout)

        proc.wait = interrupted
        with pytest.raises(AssertionError, match="an alarm"):
            running.stop()
        assert proc.poll() is not None  # killed and reaped
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def test_the_export_step_fails_when_the_node_key_cannot_be_read(monkeypatch, tmp_path):
    w = walk(tmp_path)
    w.work.mkdir()
    w.receiver = types.SimpleNamespace(path=w.work / "received.log")
    w.receiver.path.write_bytes(b"")
    monkeypatch.setattr(w, "call", lambda cli, argv, typed=None: (1, "", "no key"))
    with pytest.raises(walkthrough.Fail, match="audit node-key exited 1"):
        w.verify_received(True)
    assert not (w.work / "node.pem").exists()
