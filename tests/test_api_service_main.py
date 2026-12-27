"""`python -m core.kernel` and the API service (docs/API_SERVICE.md): it is
offered only when NGARI_API_SERVICE is 1, any value but 1, 0 or empty stops
the start, a kernel asked to offer it does not start without it, and it
ends with the kernel."""

import importlib.util
import json
import logging
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import core.kernel as kernel_mod
from core.kernel.api_client import ApiClient, socket_path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "zero_egress", ROOT / "scripts" / "zero_egress.py"
)
zero_egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zero_egress)

STARTED = f"{kernel_mod.KERNEL_FULL_NAME} v{kernel_mod.VERSION} started"
SERVING = "API service: on, 1 uid(s) in its policy"
EVENTS = []


class FakeKernel:
    def __init__(self):
        self.running = False

    def start(self):
        EVENTS.append("kernel started")
        self.running = True

    def stop(self):
        EVENTS.append("kernel stopped")
        self.running = False

    def register_agent(self, name, agent_type, description):
        EVENTS.append("agent registered")
        return name

    def get_status(self):
        hw = {
            "platform": "x", "cpu": "x", "cpu_cores": 1, "memory_gb": 1, "gpu": "x",
            "gpu_memory_gb": 0, "storage_available_gb": 1.0,
        }  # fmt: skip
        return {
            "hardware": hw,
            "agents": {"agents": 6, "sponsored": 4},
            "fleet": {"total_nodes": 1},
            "data_sovereignty": {"data_sovereignty": "enforced"},
        }


class FakeService:
    reason = None

    def __init__(self, kernel):
        assert isinstance(kernel, FakeKernel)
        if self.reason:
            raise kernel_mod.ApiServiceError(self.reason)
        EVENTS.append("service bound")

    def start(self):
        EVENTS.append("service started")


@pytest.fixture
def main(monkeypatch, tmp_path, caplog):
    """Run main() to the first sleep of its loop, with a kernel and a
    service that only say what was done to them. Gives the log lines."""
    EVENTS.clear()
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(kernel_mod, "NSBOSKernel", FakeKernel)
    monkeypatch.setattr(kernel_mod, "ApiService", FakeService)
    monkeypatch.setattr(FakeService, "reason", None)

    def sleep(seconds):
        EVENTS.append("loop")
        raise KeyboardInterrupt

    monkeypatch.setattr(kernel_mod.time, "sleep", sleep)

    def run(value):
        if value is None:
            monkeypatch.delenv("NGARI_API_SERVICE", raising=False)
        else:
            monkeypatch.setenv("NGARI_API_SERVICE", value)
        with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
            kernel_mod.main([])
        return [r.getMessage() for r in caplog.records]

    return run


def test_main_binds_the_service_first_and_serves_once_the_kernel_has_started(main):
    main("1")
    assert EVENTS == [
        "service bound",
        "kernel started",
        *["agent registered"] * 6,
        "service started",
        "loop",
        "kernel stopped",
    ]


@pytest.mark.parametrize("value", [None, "", "0", " 0 "])
def test_main_offers_no_service_unasked_and_says_nothing(main, value):
    lines = main(value)
    assert "service bound" not in EVENTS and "service started" not in EVENTS
    assert EVENTS[0] == "kernel started" and EVENTS[-1] == "kernel stopped"
    assert [line for line in lines if "API" in line] == []


@pytest.mark.parametrize("value", ["true", "yes", "on", "2", "11", "1x", "marker"])
def test_a_value_other_than_1_or_0_stops_the_start_before_a_kernel_is_built(
    main, monkeypatch, value, caplog
):
    def built():
        raise AssertionError("a kernel is built")

    monkeypatch.setattr(kernel_mod, "NSBOSKernel", built)
    with pytest.raises(SystemExit) as caught:
        main(value)
    assert caught.value.code == 2
    assert EVENTS == []
    said = [(r.levelname, r.getMessage()) for r in caplog.records]
    assert said[-1] == (
        "ERROR",
        "Cannot start: NGARI_API_SERVICE must be 1, 0 or unset",
    )
    assert "marker" not in caplog.text


def test_a_service_that_cannot_be_offered_stops_the_start(main, monkeypatch, caplog):
    monkeypatch.setattr(FakeService, "reason", "policy malformed")
    with pytest.raises(SystemExit) as caught:
        main("1")
    assert caught.value.code == 2
    assert EVENTS == []  # the kernel is never started
    said = [(r.levelname, r.getMessage()) for r in caplog.records]
    words = "NGARI_API_SERVICE=1 and the API service cannot be offered"
    assert said[-1] == ("ERROR", f"Cannot start: {words} (policy malformed)")


def test_main_uses_the_service_of_the_kernel_module():
    import api_service

    assert kernel_mod.ApiService is api_service.ApiService
    assert kernel_mod.ApiServiceError is api_service.ApiServiceError
    assert kernel_mod.API_SERVICE_ENV == "NGARI_API_SERVICE"


# -- the real kernel -------------------------------------------------------------------


class Running:
    """`python -m core.kernel` in a process of its own."""

    def __init__(self, data_dir: Path, **env):
        environ = {**os.environ, "NGARI_DATA_DIR": str(data_dir), "PYTHONUNBUFFERED": "1"}  # fmt: skip
        environ.pop("NGARI_API_SERVICE", None)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "core.kernel"], cwd=ROOT, env={**environ, **env},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )  # fmt: skip
        self.lines = queue.Queue()
        self.seen = []
        threading.Thread(
            target=lambda: [self.lines.put(line) for line in self.proc.stdout],
            daemon=True,
        ).start()

    def wait_for(self, ending: str) -> None:
        deadline = time.monotonic() + 60
        while not any(line.rstrip().endswith(ending) for line in self.seen):
            self.seen.append(
                self.lines.get(timeout=max(0.1, deadline - time.monotonic()))
            )

    def end(self, sig=signal.SIGTERM) -> int:
        if self.proc.poll() is None and sig is not None:
            self.proc.send_signal(sig)
        try:
            self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        time.sleep(0.2)
        while not self.lines.empty():
            self.seen.append(self.lines.get())
        return self.proc.returncode

    @property
    def output(self) -> str:
        return "".join(self.seen)


def audit_actions(data_dir: Path) -> list[str]:
    log = data_dir / "sovereign" / "audit" / "sovereign_audit.log"
    return [json.loads(line)["action"] for line in log.read_text().splitlines()]


def test_the_kernel_serves_when_asked_and_removes_the_socket_when_it_stops(tmp_path):
    kernel = Running(tmp_path, NGARI_API_SERVICE="1")
    found = []
    try:
        kernel.wait_for(SERVING)
        client = ApiClient(socket_path(tmp_path), timeout=30)
        for _ in range(5):
            assert client.get_status()["kernel"]["status"] == "running"
            assert client.store_data("k", {"v": 1}) is None
            assert client.read_data("k") == {"v": 1}
            # No TCP socket that listens, no UDP socket, none off the machine.
            found += zero_egress.sockets_off_the_machine(kernel.proc.pid)
            time.sleep(0.1)
    finally:
        status = kernel.end()
    assert found == []
    assert status == 0, kernel.output
    assert kernel.seen[-1].rstrip().endswith("Kernel stopped")
    assert "API service: off" in kernel.output
    assert os.listdir(tmp_path / "sovereign" / "run") == []
    actions = audit_actions(tmp_path)
    # Each call is an entry as it starts and one with its outcome.
    assert actions.count("api_call") == 30
    assert actions.index("kernel_started") < actions.index("api_call")
    assert max(i for i, a in enumerate(actions) if a == "api_call") < actions.index(
        "kernel_stopped"
    )


def test_a_kernel_that_is_not_asked_holds_no_socket_at_all(tmp_path):
    kernel = Running(tmp_path)
    try:
        kernel.wait_for(STARTED)
        time.sleep(0.5)
        held = {
            os.readlink(fd)
            for fd in Path(f"/proc/{kernel.proc.pid}/fd").iterdir()
            if os.path.islink(fd)
        }
    finally:
        status = kernel.end()
    assert status == 0, kernel.output
    assert [name for name in held if name.startswith("socket:")] == []
    assert not (tmp_path / "sovereign" / "run").exists()
    assert "API service" not in kernel.output


@pytest.mark.parametrize(
    ("policy", "mode", "reason"),
    [
        (
            '{"version": 1, "clients": "marker-in-the-policy"}',
            0o600,
            "policy malformed",
        ),
        ('{"version": 1, "clients": []}', 0o644, "policy mode"),
    ],
)
def test_a_kernel_asked_to_serve_does_not_start_on_a_policy_that_does_not_check(
    tmp_path, policy, mode, reason
):
    store = tmp_path / "sovereign"
    store.mkdir(mode=0o700)
    (store / "api_policy.json").write_text(policy)
    (store / "api_policy.json").chmod(mode)
    kernel = Running(tmp_path, NGARI_API_SERVICE="1")
    status = kernel.end(sig=None)
    assert status == 2, kernel.output
    assert (
        kernel.seen[-1]
        .rstrip()
        .endswith(
            "Cannot start: NGARI_API_SERVICE=1 and the API service cannot be "
            f"offered ({reason})"
        )
    )
    assert "marker" not in kernel.output and "api_policy" not in kernel.output
    assert STARTED not in kernel.output
    assert "kernel_started" not in audit_actions(tmp_path)
    assert not (store / "run" / "api.sock").exists()
    # The same store starts once the kernel is not asked to serve.
    again = Running(tmp_path)
    try:
        again.wait_for(STARTED)
    finally:
        assert again.end() == 0


def test_a_kernel_given_a_mistyped_value_exits_with_2_and_writes_no_entry(tmp_path):
    kernel = Running(tmp_path, NGARI_API_SERVICE="true")
    status = kernel.end(sig=None)
    assert status == 2, kernel.output
    assert (
        kernel.seen[-1]
        .rstrip()
        .endswith("Cannot start: NGARI_API_SERVICE must be 1, 0 or unset")
    )
    assert STARTED not in kernel.output
    log = tmp_path / "sovereign" / "audit" / "sovereign_audit.log"
    assert not log.exists() or "kernel_started" not in audit_actions(tmp_path)
    assert not (tmp_path / "sovereign" / "run").exists()


def test_a_tick_that_gives_up_leaves_the_loop_going(monkeypatch, tmp_path, caplog):
    EVENTS.clear()
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("NGARI_API_SERVICE", raising=False)

    class Ticking(FakeKernel):
        def tick(self):
            EVENTS.append("tick")
            raise kernel_mod.CallLockBusy(kernel_mod.TICK_WAITED)

    monkeypatch.setattr(kernel_mod, "NSBOSKernel", Ticking)
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(kernel_mod.time, "sleep", sleep)
    kernel_mod.main([])
    assert EVENTS.count("tick") == 2
    assert EVENTS[-1] == "kernel stopped"


def test_a_timeout_in_a_tick_that_is_not_the_lock_wait_ends_the_loop(
    monkeypatch, tmp_path
):
    EVENTS.clear()
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("NGARI_API_SERVICE", raising=False)

    class Ticking(FakeKernel):
        def tick(self):
            EVENTS.append("tick")
            raise TimeoutError("a device timed out")

    monkeypatch.setattr(kernel_mod, "NSBOSKernel", Ticking)
    sleeps = []

    def sleep(seconds):
        # A loop that took the timeout for its own is ended here, not hung.
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(kernel_mod.time, "sleep", sleep)
    assert issubclass(kernel_mod.CallLockBusy, TimeoutError)
    with pytest.raises(TimeoutError) as caught:
        kernel_mod.main([])
    assert type(caught.value) is TimeoutError
    assert EVENTS.count("tick") == 1
    assert EVENTS[-1] == "kernel stopped"
