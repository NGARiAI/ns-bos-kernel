"""scripts/zero_egress.py: the counters it reads, the sockets it judges, the
verdicts it gives, and a real run of the kernel on the host and in a network
namespace with no interface but loopback.

The real run needs `unshare --net --map-root-user`. Where that is refused it
is skipped, and NGARI_REQUIRE_NETNS=1 turns the skip into a failure."""

import errno
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "zero_egress.py"
_spec = importlib.util.spec_from_file_location("zero_egress", SCRIPT)
zero_egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zero_egress)

PROC_NET_DEV = """\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  111111     1000    0    0    0     0          0         0   111111    1000    0    0    0     0       0          0
  eth0:    4430       30    0    0    0     0          0         0    11566      40    0    0    0     0       0          0
 wlan0:       5        1    0    0    0     0          0         0        7       1    0    0    0     0       0          0
"""


def test_interface_counters_leave_out_loopback_and_read_receive_and_transmit(tmp_path):
    sample = tmp_path / "dev"
    sample.write_text(PROC_NET_DEV)
    assert zero_egress.interface_counters(sample) == {
        "eth0": {"rx_bytes": 4430, "tx_bytes": 11566},
        "wlan0": {"rx_bytes": 5, "tx_bytes": 7},
    }


def test_the_change_is_the_difference_and_leaves_out_an_interface_that_is_gone():
    before = {
        "eth0": {"rx_bytes": 10, "tx_bytes": 20},
        "gone": {"rx_bytes": 1, "tx_bytes": 1},
    }
    after = {
        "eth0": {"rx_bytes": 15, "tx_bytes": 20},
        "new": {"rx_bytes": 9, "tx_bytes": 9},
    }
    assert zero_egress.counter_change(before, after) == {
        "eth0": {"rx_bytes": 5, "tx_bytes": 0}
    }


@pytest.mark.parametrize(
    ("remote", "expected"),
    [
        ("0100007F", True),  # 127.0.0.1
        ("00000000", True),  # 0.0.0.0
        ("0100A8C0", False),  # a private IPv4 address
        ("00000000000000000000000001000000", True),  # ::1
        ("0000000000000000FFFF00000100007F", True),  # ::ffff:127.0.0.1
        ("B80D0120000000000000000001000000", False),  # 2001:db8::1
    ],
)
def test_a_remote_address_is_on_this_machine_when_it_is_loopback_or_unset(
    remote, expected
):
    assert zero_egress.on_this_machine(remote) is expected


def test_a_listening_socket_and_a_udp_socket_are_found_and_a_loopback_client_is_not():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    client = socket.create_connection(listener.getsockname())
    served, _ = listener.accept()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    try:
        found = zero_egress.sockets_off_the_machine(os.getpid())
        listening = [
            line for line in found if line.startswith("tcp:") and " 0A " in line
        ]
        assert listening, found  # the listener
        assert any(line.startswith("udp:") for line in found), found
        # The client and served ends are established to loopback: not reported.
        established = [line for line in found if " 01 " in line]
        assert established == []
    finally:
        for sock in (listener, client, served, udp):
            sock.close()
    assert zero_egress.sockets_off_the_machine(os.getpid()) == []


def _own_address() -> str | None:
    """This machine's address on the interface a route to the outside would
    use, found without sending a packet, or None where there is no route."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()
    return None if address.startswith("127.") else address


def test_a_connection_to_an_address_off_the_loopback_is_found_though_it_never_leaves():
    address = _own_address()
    if address is None:
        pytest.skip("this machine has no address but loopback")
    listener = socket.socket()
    listener.bind((address, 0))
    listener.listen()
    client = socket.create_connection(listener.getsockname())
    served, _ = listener.accept()
    try:
        found = zero_egress.sockets_off_the_machine(os.getpid())
        established = [
            line for line in found if line.startswith("tcp:") and " 01 " in line
        ]
        assert established, found
    finally:
        for sock in (listener, client, served):
            sock.close()


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (OSError(errno.ENETUNREACH, "unreachable"), None),
        (OSError(errno.EHOSTUNREACH, "no route"), None),
        (OSError(errno.ECONNREFUSED, "refused"), None),
        (TimeoutError("timed out"), "failed with"),
        (OSError(errno.EACCES, "denied"), "failed with EACCES, not unreachable"),
    ],
)
def test_the_control_connection_is_cut_off_only_when_it_cannot_be_routed(
    monkeypatch, error, expected
):
    def refused(*args, **kwargs):
        raise error

    monkeypatch.setattr(zero_egress.socket, "create_connection", refused)
    got = zero_egress.control_connection_fails()
    assert got == expected if expected is None else got.startswith(expected)


def test_a_connection_that_succeeds_is_reported(monkeypatch):
    class Open:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(zero_egress.socket, "create_connection", lambda *a, **k: Open())
    assert zero_egress.control_connection_fails() == "connected"


GOOD = {
    "started": True, "stopped_cleanly": True, "looks": 15, "exit_status": 0,
    "sockets_off_the_machine": [], "tail": [],
}  # fmt: skip


@pytest.mark.parametrize(
    "change",
    [
        {"started": False},
        {"stopped_cleanly": False},
        {"looks": 4},
        {"sockets_off_the_machine": ["tcp: 5: connected off the machine"]},
    ],
)
def test_the_host_run_holds_only_when_the_kernel_started_stopped_and_stayed_home(
    monkeypatch, change
):
    monkeypatch.setattr(
        zero_egress, "run_kernel", lambda data, seconds: {**GOOD, **change}
    )
    monkeypatch.setattr(zero_egress, "interface_counters", lambda *a: {})
    assert zero_egress.host_run(1)["ok"] is False
    monkeypatch.setattr(zero_egress, "run_kernel", lambda data, seconds: dict(GOOD))
    assert zero_egress.host_run(1)["ok"] is True


@pytest.mark.parametrize(
    ("interfaces", "control", "change"),
    [
        (["eth0"], None, {}),  # an interface besides lo: not isolated
        ([], "connected", {}),  # the control connection got out
        ([], None, {"started": False}),
        ([], None, {"stopped_cleanly": False}),
        ([], None, {"looks": 2}),
        ([], None, {"sockets_off_the_machine": ["udp: 7: bound"]}),
    ],
)
def test_the_isolated_run_holds_only_when_it_is_cut_off_and_the_kernel_works(
    monkeypatch, interfaces, control, change
):
    monkeypatch.setattr(
        zero_egress, "interface_counters", lambda *a: {name: {} for name in interfaces}
    )
    monkeypatch.setattr(zero_egress, "control_connection_fails", lambda: control)
    monkeypatch.setattr(
        zero_egress, "run_kernel", lambda data, seconds: {**GOOD, **change}
    )
    assert zero_egress.isolated_run(1)["ok"] is False
    # The same run with nothing wrong holds.
    monkeypatch.setattr(zero_egress, "interface_counters", lambda *a: {})
    monkeypatch.setattr(zero_egress, "control_connection_fails", lambda: None)
    monkeypatch.setattr(zero_egress, "run_kernel", lambda data, seconds: dict(GOOD))
    assert zero_egress.isolated_run(1)["ok"] is True


def _verdict(monkeypatch, host_ok, isolated, capsys):
    monkeypatch.setattr(zero_egress, "host_run", lambda seconds: {"ok": host_ok})
    monkeypatch.setattr(zero_egress, "namespace_run", lambda seconds: isolated)
    code = zero_egress.main(["--seconds", "1"])
    return code, json.loads(capsys.readouterr().out)["verdict"]


def test_the_verdict_holds_only_when_both_runs_hold(monkeypatch, capsys):
    assert _verdict(monkeypatch, True, {"ok": True}, capsys) == (0, "holds")
    assert _verdict(monkeypatch, False, {"ok": True}, capsys) == (1, "fails")
    assert _verdict(monkeypatch, True, {"ok": False}, capsys) == (1, "fails")


def test_a_machine_without_a_namespace_is_reported_not_passed(monkeypatch, capsys):
    assert _verdict(monkeypatch, True, None, capsys) == (2, "no namespace")
    monkeypatch.setattr(zero_egress, "host_run", lambda seconds: {"ok": True})
    monkeypatch.setattr(zero_egress, "namespace_run", lambda seconds: None)
    assert zero_egress.main(["--seconds", "1", "--require-namespace"]) == 1
    capsys.readouterr()
    # A host run that fails is a failure whether or not a namespace was made.
    assert _verdict(monkeypatch, False, None, capsys) == (1, "fails")


def _namespace_works() -> bool:
    try:
        run = subprocess.run(
            ["unshare", "--net", "--map-root-user", "true"],
            capture_output=True, timeout=30, check=False,
        )  # fmt: skip
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return run.returncode == 0


def test_the_kernel_stays_home_on_the_host_and_runs_with_no_network_at_all():
    if not _namespace_works():
        if os.environ.get("NGARI_REQUIRE_NETNS") == "1":
            pytest.fail("a network namespace is required and cannot be made")
        pytest.skip("unshare --net --map-root-user is refused here")
    run = subprocess.run(
        [sys.executable, str(SCRIPT), "--seconds", "2", "--require-namespace"],
        cwd=ROOT, capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr
    report = json.loads(run.stdout)
    assert report["verdict"] == "holds"
    isolated = report["isolated"]
    assert isolated["interfaces_other_than_lo"] == []
    assert isolated["control_connection"] == "refused or unreachable"
    assert isolated["stopped_cleanly"] and isolated["sockets_off_the_machine"] == []
    assert report["host"]["sockets_off_the_machine"] == []


def _unshare_gives(monkeypatch, *, stdout="", stderr="", error=None):
    def run(*args, **kwargs):
        if error is not None:
            raise error
        return subprocess.CompletedProcess(args[0], 1, stdout, stderr)

    monkeypatch.setattr(zero_egress.subprocess, "run", run)
    return zero_egress.namespace_run(1)


def test_a_namespace_that_cannot_be_made_is_none_and_one_that_crashed_is_a_failure(
    monkeypatch,
):
    assert _unshare_gives(monkeypatch, error=FileNotFoundError()) is None
    refused = "unshare: unshare failed: Operation not permitted\n"
    assert _unshare_gives(monkeypatch, stderr=refused) is None
    crashed = _unshare_gives(
        monkeypatch, stderr="Traceback (most recent call last):\nboom"
    )
    assert crashed["ok"] is False and "boom" in crashed["error"]
    empty = _unshare_gives(monkeypatch)
    assert empty == {"ok": False, "error": "no report"}
    hung = _unshare_gives(monkeypatch, error=subprocess.TimeoutExpired("unshare", 300))
    assert hung["ok"] is False and "in time" in hung["error"]
    report = {"ok": True, "started": True}
    assert _unshare_gives(monkeypatch, stdout=json.dumps(report)) == report
