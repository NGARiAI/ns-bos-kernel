"""Show that a running kernel sends nothing off the machine.

Two runs of `python -m core.kernel`, each started, watched while its agents
register and its loop runs, then stopped with SIGTERM:

  host      on this machine's network. The sockets the kernel holds are read
            from /proc: none may listen, none may be UDP, and none may have a
            remote address that is not loopback or unset. The byte counters
            of every interface but `lo` in /proc/net/dev are read before and
            after and reported. They are shared with every process on the
            machine, so they are a measurement, not a verdict.

  isolated  in a network namespace with no interface but `lo`, made with
            `unshare --net --map-root-user`. A control connection to a
            non-loopback address must fail, which shows the namespace is cut
            off. The kernel must still start, run and stop cleanly, and hold
            no socket off the machine: it needs no network to work.

The exit status is 0 when both runs hold, and 1 when either does not. A
machine that cannot make the namespace is reported and exits 2, or 1 with
--require-namespace. The report goes to stdout as JSON.

    python scripts/zero_egress.py [--seconds N] [--require-namespace]
"""

import argparse
import errno
import ipaddress
import json
import os
import queue
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROC_NET_DEV = Path("/proc/net/dev")
# An address in TEST-NET-1 (RFC 5737): never routed, used only as the target
# of the control connection.
CONTROL_ADDRESS = ("192.0.2.1", 9)


def interface_counters(path: Path = PROC_NET_DEV) -> dict[str, dict[str, int]]:
    """Receive and transmit bytes of every interface but `lo`, from a file
    in the format of /proc/net/dev."""
    counters = {}
    for line in path.read_text().splitlines()[2:]:
        name, _, rest = line.partition(":")
        name, fields = name.strip(), rest.split()
        if name and name != "lo" and len(fields) >= 9:
            counters[name] = {"rx_bytes": int(fields[0]), "tx_bytes": int(fields[8])}
    return counters


def counter_change(before: dict, after: dict) -> dict[str, dict[str, int]]:
    """What each interface's counters moved by. An interface gone since the
    first reading is not counted: it may have carried traffic."""
    return {
        name: {key: after[name][key] - before[name][key] for key in before[name]}
        for name in before
        if name in after
    }


def on_this_machine(remote_hex: str) -> bool:
    """Whether a remote address as /proc/net gives it is loopback or unset.
    Each 32-bit word is printed as the host's integer of bytes in network
    order: 8 hex digits for IPv4, four words for IPv6."""
    words = [int(remote_hex[i : i + 8], 16) for i in range(0, len(remote_hex), 8)]
    raw = b"".join(word.to_bytes(4, sys.byteorder) for word in words)
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_unspecified


def sockets_off_the_machine(pid: int) -> list[str]:
    """The sockets a process holds that listen, are UDP, or have a remote
    address that is not on this machine, as the lines /proc gives for them."""
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue  # closed meanwhile
        if target.startswith("socket:["):
            inodes.add(target[len("socket:[") : -1])
    found = []
    for table in ("tcp", "tcp6", "udp", "udp6"):
        lines = Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]
        for line in lines:
            fields = line.split()
            if fields[9] not in inodes:
                continue
            listening = table.startswith("udp") or fields[3] == "0A"
            if listening or not on_this_machine(fields[2].split(":")[0]):
                found.append(f"{table}: {line.strip()}")
    return sorted(set(found))


def control_connection_fails() -> str | None:
    """None when a connection to the control address is refused or cannot be
    routed, as it must be from a namespace with no route off the machine.
    Otherwise what the attempt did."""
    try:
        with socket.create_connection(CONTROL_ADDRESS, timeout=2):
            return "connected"
    except OSError as exc:
        if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED):
            return None
        return (
            f"failed with {errno.errorcode.get(exc.errno, exc.errno)}, not unreachable"
        )


def run_kernel(data_dir: Path, seconds: float) -> dict:
    """Start the kernel, look at its sockets for `seconds` once it says it has
    started, stop it, and say how it ended."""
    sys.path.insert(0, str(ROOT))
    from core import kernel as kernel_mod

    env = {**os.environ, "NGARI_DATA_DIR": str(data_dir), "PYTHONUNBUFFERED": "1"}
    proc = subprocess.Popen(
        [sys.executable, "-m", "core.kernel"], cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )  # fmt: skip
    lines: queue.Queue = queue.Queue()
    threading.Thread(
        target=lambda: [lines.put(line) for line in proc.stdout], daemon=True
    ).start()
    started = f"{kernel_mod.KERNEL_FULL_NAME} v{kernel_mod.VERSION} started"
    seen, found, looks = [], [], 0
    try:
        deadline = time.monotonic() + 60
        while not any(line.rstrip().endswith(started) for line in seen):
            seen.append(lines.get(timeout=max(0.1, deadline - time.monotonic())))
        until = time.monotonic() + seconds
        while time.monotonic() < until and proc.poll() is None:
            found += sockets_off_the_machine(proc.pid)
            looks += 1
            time.sleep(0.2)
    except queue.Empty:
        pass
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    while not lines.empty():
        seen.append(lines.get())
    return {
        "started": any(line.rstrip().endswith(started) for line in seen),
        "stopped_cleanly": proc.returncode == 0
        and bool(seen)
        and seen[-1].rstrip().endswith("Kernel stopped"),
        "exit_status": proc.returncode,
        "looks": looks,
        "sockets_off_the_machine": sorted(set(found)),
        "tail": [line.rstrip() for line in seen[-5:]],
    }


def host_run(seconds: float) -> dict:
    """The kernel on this machine's network."""
    before = interface_counters()
    with tempfile.TemporaryDirectory(prefix="ngari-egress-") as data:
        result = run_kernel(Path(data), seconds)
    after = interface_counters()
    result["interface_change"] = counter_change(before, after)
    result["ok"] = (
        result["started"]
        and result["stopped_cleanly"]
        and result["looks"] >= 5
        and not result["sockets_off_the_machine"]
    )
    return result


def isolated_run(seconds: float) -> dict:
    """The kernel in a namespace with no interface but `lo`. Run inside it."""
    others = sorted(interface_counters())
    control = control_connection_fails()
    with tempfile.TemporaryDirectory(prefix="ngari-egress-") as data:
        result = run_kernel(Path(data), seconds)
    result["interfaces_other_than_lo"] = others
    result["control_connection"] = control or "refused or unreachable"
    result["ok"] = (
        not others
        and control is None
        and result["started"]
        and result["stopped_cleanly"]
        and result["looks"] >= 5
        and not result["sockets_off_the_machine"]
    )
    return result


def namespace_run(seconds: float) -> dict | None:
    """isolated_run in a new network namespace. None where one cannot be made:
    no `unshare`, or `unshare` refusing. A run that was made and then crashed
    or hung is a failure, and says so."""
    command = [
        "unshare", "--net", "--map-root-user", sys.executable,
        str(Path(__file__).resolve()), "--isolated", "--seconds", str(seconds),
    ]  # fmt: skip
    try:
        run = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, timeout=300, check=False
        )
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "the isolated run did not finish in time"}
    try:
        return json.loads(run.stdout)
    except ValueError:
        pass
    if run.stderr.startswith("unshare:"):
        return None  # refused: no namespace was made
    return {"ok": False, "error": run.stderr.strip()[-500:] or "no report"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--seconds", type=float, default=3.0)
    parser.add_argument("--require-namespace", action="store_true")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.isolated:
        report = isolated_run(args.seconds)
        print(json.dumps(report))
        return 0 if report["ok"] else 1
    host = host_run(args.seconds)
    isolated = namespace_run(args.seconds)
    report = {"host": host, "isolated": isolated}
    report["verdict"] = (
        "holds"
        if host["ok"] and isolated and isolated["ok"]
        else "no namespace"
        if isolated is None and host["ok"]
        else "fails"
    )
    print(json.dumps(report, indent=2))
    if report["verdict"] == "holds":
        return 0
    if report["verdict"] == "no namespace":
        print("a network namespace could not be made here", file=sys.stderr)
        return 1 if args.require_namespace else 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
