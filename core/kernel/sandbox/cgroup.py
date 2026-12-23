"""
A cgroup v2 group for one sandbox run.

The per-process limits (address space, processes for one user) do not bound
a run that starts several processes, and Linux does not apply the process
limit to root. A cgroup bounds the run as a whole: memory.max for all of its
memory, pids.max for all of its tasks. It is used only when the operator
names a cgroup the kernel may create children in (NGARI_SANDBOX_CGROUP).

    group = RunGroup(parent, memory_max=..., pids_max=...)   # CgroupError says why not
    cmd = group.command(cmd)        # joins the group, then runs cmd
    ... run cmd with pass_fds=group.pass_fds ...
    outcome = group.finish()        # kills what is left, removes the group

The run joins its group before its program starts, so no process of the run
is ever outside it.
"""

import contextlib
import logging
import os
import secrets
import signal
import sys
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# The directory of a cgroup v2 group the kernel may create children in.
CGROUP_ENV = "NGARI_SANDBOX_CGROUP"
CONTROLLERS = ("memory", "pids")
# How long finish() waits for a killed group to empty before it gives up on
# removing it.
REMOVE_WAIT = 2.0

# Run by a fresh interpreter in front of the run's own command. Writing 0 to
# cgroup.procs moves the writer. The status descriptor gets "j" once the
# process is in the group and is closed by a successful exec; "x" follows
# when the command could not be started.
_JOIN = (
    "import os, sys\n"
    "procs, status = int(sys.argv[1]), int(sys.argv[2])\n"
    "os.write(procs, b'0')\n"
    "os.close(procs)\n"
    "os.write(status, b'j')\n"
    "os.set_inheritable(status, False)\n"
    "try:\n"
    "    os.execv(sys.argv[3], sys.argv[3:])\n"
    "except OSError:\n"
    "    os.write(status, b'x')\n"
    "    raise SystemExit(127)\n"
)


class CgroupError(RuntimeError):
    """A run's cgroup could not be made. The message says why."""


@dataclass(frozen=True)
class Outcome:
    """What finish() found. joined: the run entered its group before its
    command started. started: the command was started. oom_kills: processes
    of the run the kernel killed at the memory limit. removed: the group is
    gone."""

    joined: bool
    started: bool
    oom_kills: int
    removed: bool


def configured(environ=None) -> str | None:
    """The parent cgroup the environment names, or None."""
    value = (os.environ if environ is None else environ).get(CGROUP_ENV, "")
    return value or None


def _read(path: str) -> str:
    with open(path, encoding="ascii", errors="replace") as handle:
        return handle.read()


def _write(path: str, value: str) -> None:
    """Write value to a control file that already exists; never create one."""
    fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    try:
        os.write(fd, value.encode("ascii"))
    finally:
        os.close(fd)


def problem(parent: str) -> str | None:
    """Why parent cannot hold run groups, or None. Enables the memory and
    pids controllers for its children when they are not yet enabled, which
    the kernel refuses while parent holds processes of its own."""
    if not os.path.isabs(parent):
        return f"{CGROUP_ENV} must be an absolute path"
    control = os.path.join(parent, "cgroup.subtree_control")
    try:
        enabled = set(_read(control).split())
        missing = [name for name in CONTROLLERS if name not in enabled]
        if missing:
            _write(control, " ".join(f"+{name}" for name in missing))
    except FileNotFoundError:
        return f"{parent} is not a cgroup v2 group"
    except OSError as exc:
        return (
            f"the memory and pids controllers cannot be enabled under {parent} "
            f"({exc.strerror or exc})"
        )
    return None


class RunGroup:
    """One run's cgroup: a child of parent with memory.max and pids.max set,
    swap refused and the whole group killed together at the memory limit
    where the kernel offers those files."""

    def __init__(self, parent: str, *, memory_max: int, pids_max: int):
        why = problem(parent)
        if why is not None:
            raise CgroupError(why)
        self.path = os.path.join(parent, f"run-{os.getpid()}-{secrets.token_hex(4)}")
        self._procs_fd = -1
        self._pipe: tuple[int, int] | None = None
        self._outcome: Outcome | None = None
        try:
            os.mkdir(self.path, 0o700)
        except OSError as exc:
            raise CgroupError(
                f"cannot create a cgroup under {parent} ({exc.strerror or exc})"
            ) from None
        try:
            _write(os.path.join(self.path, "memory.max"), str(memory_max))
            _write(os.path.join(self.path, "pids.max"), str(pids_max))
            for name, value in (("memory.swap.max", "0"), ("memory.oom.group", "1")):
                if os.path.exists(os.path.join(self.path, name)):
                    _write(os.path.join(self.path, name), value)
            self._procs_fd = os.open(
                os.path.join(self.path, "cgroup.procs"), os.O_WRONLY
            )
            self._pipe = os.pipe()
        except OSError as exc:
            self._close_fds()
            _remove(self.path)
            raise CgroupError(
                f"cannot set the limits of a cgroup under {parent} "
                f"({exc.strerror or exc})"
            ) from None

    @property
    def pass_fds(self) -> tuple[int, int]:
        """The descriptors the command from command() must inherit."""
        return (self._procs_fd, self._pipe[1])

    def command(self, cmd: list) -> list:
        """cmd behind a step that joins this group first. cmd[0] is a path."""
        return [
            sys.executable, "-I", "-S", "-c", _JOIN,
            str(self._procs_fd), str(self._pipe[1]), *cmd,
        ]  # fmt: skip

    def _close_fds(self) -> bytes:
        """Close what this object holds and return what the join step reported."""
        status = b""
        if self._procs_fd >= 0:
            os.close(self._procs_fd)
            self._procs_fd = -1
        if self._pipe is not None:
            read_end, write_end = self._pipe
            self._pipe = None
            os.close(write_end)
            try:
                # Not waited for: a process that holds the write end and has
                # not reported has not joined.
                os.set_blocking(read_end, False)
                try:
                    status = os.read(read_end, 2)
                except BlockingIOError:
                    status = b""
            finally:
                os.close(read_end)
        return status

    def finish(self) -> Outcome:
        """Once the run is over: kill every process still in the group, read
        how many the kernel killed at the memory limit, and remove the group.
        Calling it again returns the same outcome."""
        if self._outcome is None:
            status = self._close_fds()
            oom_kills = _oom_kills(self.path)
            removed = _remove(self.path)
            if not removed:
                logger.error("The run cgroup %s could not be removed", self.path)
            self._outcome = Outcome(
                joined=status.startswith(b"j"),
                started=status == b"j",
                oom_kills=oom_kills,
                removed=removed,
            )
        return self._outcome


def _kill(path: str) -> None:
    """SIGKILL every process in the group: through cgroup.kill where the
    kernel has it (Linux 5.14), one by one from cgroup.procs otherwise."""
    try:
        _write(os.path.join(path, "cgroup.kill"), "1")
        return
    except OSError:
        pass
    try:
        pids = [int(pid) for pid in _read(os.path.join(path, "cgroup.procs")).split()]
    except (OSError, ValueError):
        return
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _oom_kills(path: str) -> int:
    try:
        fields = dict(
            line.split()
            for line in _read(os.path.join(path, "memory.events")).splitlines()
        )
        return int(fields.get("oom_kill", 0))
    except (OSError, ValueError):
        return 0


def _remove(path: str) -> bool:
    """Remove the group and any group a run made inside it, killing what is
    in them and waiting up to REMOVE_WAIT for the last processes to go. True
    when it is gone."""
    deadline = time.monotonic() + REMOVE_WAIT
    while True:
        try:
            _remove_children(path)
            os.rmdir(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            _kill(path)
            time.sleep(0.01)


def _remove_children(path: str) -> None:
    """Remove the groups below path, deepest first. A group can only be
    removed once it has none, and a run with no filter can make one in its
    own."""
    for root, names, _files in os.walk(path, topdown=False):
        for name in names:
            with contextlib.suppress(OSError):
                os.rmdir(os.path.join(root, name))


def probe(parent: str | None) -> dict:
    """Whether a run can be put in a cgroup under parent, measured by doing
    it: a group is made with limits, a process joins it and the group is
    removed. {"configured", "ok", "error", "parent"}."""
    import subprocess

    report = {
        "configured": parent is not None,
        "ok": False,
        "error": "",
        "parent": parent,
    }
    if parent is None:
        report["error"] = f"{CGROUP_ENV} is not set"
        return report
    try:
        group = RunGroup(parent, memory_max=64 << 20, pids_max=8)
    except CgroupError as exc:
        report["error"] = str(exc)
        return report
    try:
        cmd = group.command([sys.executable, "-I", "-S", "-c", "pass"])
        run = subprocess.run(
            cmd, pass_fds=group.pass_fds, env={}, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=10, check=False,
        )  # fmt: skip
        detail = run.stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
    except (OSError, subprocess.SubprocessError) as exc:
        run, detail = None, [str(exc)]
    outcome = group.finish()
    if run is not None and run.returncode == 0 and outcome.started and outcome.removed:
        report["ok"] = True
    elif not outcome.joined:
        report["error"] = "a process could not join its cgroup" + (
            f" ({detail[0]})" if detail else ""
        )
    elif not outcome.removed:
        report["error"] = "the cgroup could not be removed"
    else:
        report["error"] = "the probe did not run" + (
            f" ({detail[0]})" if detail else ""
        )
    return report
