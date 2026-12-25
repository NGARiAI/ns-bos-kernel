"""Limits on a sandbox run as a whole (docs/SANDBOX.md): CPU time for each
process, and, where the operator names a cgroup, memory and tasks for the
run together. The cgroup tests that need a real one run only where the test
process may create a cgroup."""

import contextlib
import glob
import logging
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from fallback_room import need_fallback_room

from core.kernel.sandbox import bwrap, cgroup

CPUS = len(os.sched_getaffinity(0))
SPIN = "while True:\n    pass\n"


@pytest.fixture(params=["bubblewrap", "fallback"])
def make(request, monkeypatch):
    """A function that builds a sandbox on one of the two run paths."""
    if request.param == "fallback":
        monkeypatch.setenv("NGARI_AIR_GAP", "0")
        monkeypatch.setattr(bwrap, "_BWRAP_PATH", None)
        return lambda **kwargs: bwrap.BwrapSandbox(require_bwrap=False, **kwargs)
    if not bwrap.probe_bwrap()["ok"]:
        pytest.skip("bubblewrap cannot run here")
    return lambda **kwargs: bwrap.BwrapSandbox(require_bwrap=True, **kwargs)


# -- CPU time --------------------------------------------------------------------------

READ_CPU = "import resource\nprint(*resource.getrlimit(resource.RLIMIT_CPU))\n"


def test_the_cpu_limit_follows_the_timeout_and_the_cpus(make):
    out = make(timeout=7).execute_python(READ_CPU).stdout.split()
    assert [int(x) for x in out] == [7 * CPUS, 7 * CPUS + bwrap.CPU_GRACE]
    out = make(timeout=7).execute_python(READ_CPU, timeout=3).stdout.split()
    assert [int(x) for x in out] == [3 * CPUS, 3 * CPUS + bwrap.CPU_GRACE]


def test_the_cpu_limit_can_be_set(make):
    out = make(cpu_seconds=5, timeout=60).execute_python(READ_CPU).stdout.split()
    assert [int(x) for x in out] == [5, 5 + bwrap.CPU_GRACE]


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "2"])
def test_a_cpu_limit_that_is_not_a_count_of_seconds_is_refused(value):
    with pytest.raises(ValueError, match="cpu_seconds must be a whole number"):
        bwrap.BwrapSandbox(cpu_seconds=value)


def test_a_process_that_uses_its_cpu_time_is_stopped(make):
    start = time.monotonic()
    result = make(cpu_seconds=1, timeout=30).execute_python(
        "print('on', flush=True)\n" + SPIN
    )
    assert time.monotonic() - start < 10
    assert (result.stdout.strip(), result.error) == ("on", bwrap.CPU_LIMIT)
    assert result.exit_code in (-signal.SIGXCPU, 128 + signal.SIGXCPU)


def test_a_process_that_ignores_the_signal_is_killed_a_second_later(make):
    start = time.monotonic()
    result = make(cpu_seconds=1, timeout=30).execute_python(
        "import signal\nsignal.signal(signal.SIGXCPU, signal.SIG_IGN)\n" + SPIN
    )
    assert time.monotonic() - start < 10
    assert result.exit_code in (-signal.SIGKILL, 128 + signal.SIGKILL)
    assert result.error == ""


def test_a_run_that_waits_does_not_use_cpu_time(make):
    result = make(cpu_seconds=1, timeout=30).execute_python(
        "import time\ntime.sleep(2.5)\nprint('done')"
    )
    assert (result.exit_code, result.error, result.stdout.strip()) == (0, "", "done")


def test_the_bootstrap_sets_the_hard_cpu_limit_above_the_soft_one():
    wrapped = bwrap._wrap_python("", set(), limits={"RLIMIT_CPU": 5, "RLIMIT_AS": 9})
    assert "[('RLIMIT_AS', 9, 9), ('RLIMIT_CPU', 5, 6)]" in wrapped
    assert bwrap.CPU_GRACE == 1


def test_the_limits_of_a_run():
    box = bwrap.BwrapSandbox(timeout=10)
    assert box._run_limits(10) == {**box.limits, "RLIMIT_CPU": 10 * CPUS}
    assert box._run_limits(0.2)["RLIMIT_CPU"] == CPUS  # rounded up
    assert bwrap.BwrapSandbox(cpu_seconds=3)._run_limits(10)["RLIMIT_CPU"] == 3
    assert "RLIMIT_CPU" not in box.limits


# -- the error of a finished run -------------------------------------------------------


def _outcome(joined=True, started=True, oom_kills=0, removed=True):
    return cgroup.Outcome(joined, started, oom_kills, removed)


@pytest.mark.parametrize(
    ("reported", "pipe", "exit_code", "group", "error"),
    [
        ("", None, -24, None, "cpu_limit"),
        ("", (3, 4), 152, None, "cpu_limit"),
        ("", None, 24, None, ""),
        ("", None, -9, None, ""),
        ("seccomp_not_installed", (3, 4), -24, None, "seccomp_not_installed"),
        ("", (3, 4), 0, _outcome(), ""),
        ("", (3, 4), -9, _outcome(oom_kills=2), "out_of_memory"),
        ("", (3, 4), -31, _outcome(oom_kills=1), "out_of_memory"),
        ("", (3, 4), -31, _outcome(), "seccomp_killed"),
        ("", None, -24, _outcome(), "cpu_limit"),
        ("sandbox_not_started", (3, 4), 1, _outcome(joined=False, started=False),
         "cgroup_not_joined"),
        ("", None, 1, _outcome(joined=False, started=False), "cgroup_not_joined"),
        ("", None, 127, _outcome(started=False), "sandbox_not_started"),
        ("sandbox_not_started", (3, 4), 1, _outcome(oom_kills=1), "sandbox_not_started"),
    ],
)  # fmt: skip
def test_the_error_of_a_finished_run(reported, pipe, exit_code, group, error):
    assert bwrap._run_error(reported, pipe, exit_code, group) == error


def test_a_run_that_raises_sigxcpu_itself_is_reported_the_same_way(make):
    result = make().execute_python(
        "import signal\nsignal.raise_signal(signal.SIGXCPU)\n", seccomp_level=""
    )
    assert result.error == bwrap.CPU_LIMIT


# -- the cgroup setting ----------------------------------------------------------------


def test_no_cgroup_is_used_unless_one_is_named(monkeypatch):
    monkeypatch.delenv(cgroup.CGROUP_ENV, raising=False)
    assert cgroup.CGROUP_ENV == "NGARI_SANDBOX_CGROUP"
    assert cgroup.configured() is None and cgroup.configured({}) is None
    assert cgroup.configured({cgroup.CGROUP_ENV: ""}) is None
    box = bwrap.BwrapSandbox()
    assert box.cgroup is None and box._group() is None
    report = cgroup.probe(None)
    assert report == {
        "configured": False, "ok": False, "parent": None,
        "error": "NGARI_SANDBOX_CGROUP is not set",
    }  # fmt: skip


def test_the_environment_names_the_cgroup_and_an_argument_overrides_it(
    monkeypatch, tmp_path, caplog
):
    monkeypatch.setenv(cgroup.CGROUP_ENV, str(tmp_path / "a"))
    with caplog.at_level(logging.ERROR):
        assert bwrap.BwrapSandbox().cgroup == str(tmp_path / "a")
        assert bwrap.BwrapSandbox(cgroup=str(tmp_path / "b")).cgroup == str(
            tmp_path / "b"
        )
    # A cgroup that cannot be used is said at once, not at the first run.
    assert caplog.text.count("Agent code will not run: NGARI_SANDBOX_CGROUP") == 2
    assert "is not a cgroup v2 group" in caplog.text


def _fake_parent(tmp_path, controllers="memory pids"):
    parent = tmp_path / "parent"
    parent.mkdir()
    (parent / "cgroup.subtree_control").write_text(controllers + "\n")
    return parent


def test_why_a_directory_cannot_hold_run_groups(tmp_path, monkeypatch):
    assert cgroup.problem("relative/path") == (
        "NGARI_SANDBOX_CGROUP must be an absolute path"
    )
    assert cgroup.problem(str(tmp_path / "missing")).endswith(
        "is not a cgroup v2 group"
    )
    assert cgroup.problem(str(tmp_path)).endswith("is not a cgroup v2 group")
    assert cgroup.problem(str(_fake_parent(tmp_path))) is None

    def refuse(path, value):
        raise OSError(16, "Device or resource busy")

    (tmp_path / "parent" / "cgroup.subtree_control").write_text("cpu\n")
    monkeypatch.setattr(cgroup, "_write", refuse)
    assert cgroup.problem(str(tmp_path / "parent")) == (
        "the memory and pids controllers cannot be enabled under "
        f"{tmp_path / 'parent'} (Device or resource busy)"
    )


def test_a_controller_that_is_not_enabled_is_asked_for(tmp_path):
    # A control file takes one write; this ordinary file keeps what follows it.
    parent = _fake_parent(tmp_path, "memory")
    assert cgroup.problem(str(parent)) is None
    assert (parent / "cgroup.subtree_control").read_text().startswith("+pids")
    (parent / "cgroup.subtree_control").write_text("")
    assert cgroup.problem(str(parent)) is None
    assert (parent / "cgroup.subtree_control").read_text() == "+memory +pids"


def test_a_control_file_is_never_created(tmp_path):
    with pytest.raises(FileNotFoundError):
        cgroup._write(str(tmp_path / "memory.max"), "1")
    assert not (tmp_path / "memory.max").exists()


def test_a_group_whose_limits_cannot_be_set_is_refused_and_removed(tmp_path):
    # An ordinary directory with the right file passes the first look; its
    # children have no memory.max, so nothing would be limited.
    parent = _fake_parent(tmp_path)
    with pytest.raises(cgroup.CgroupError, match="cannot set the limits of a cgroup"):
        cgroup.RunGroup(str(parent), memory_max=1 << 20, pids_max=4)
    assert [p.name for p in parent.iterdir()] == ["cgroup.subtree_control"]


def test_a_group_that_cannot_be_created_is_refused(tmp_path, monkeypatch):
    parent = _fake_parent(tmp_path)

    def refuse(path, mode=0o777):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(cgroup.os, "mkdir", refuse)
    with pytest.raises(
        cgroup.CgroupError,
        match=r"cannot create a cgroup under .* \(Permission denied\)",
    ):
        cgroup.RunGroup(str(parent), memory_max=1 << 20, pids_max=4)
    with pytest.raises(cgroup.CgroupError, match="is not a cgroup v2 group"):
        cgroup.RunGroup(str(tmp_path / "missing"), memory_max=1 << 20, pids_max=4)


def test_a_run_that_cannot_have_its_cgroup_is_refused(make, tmp_path):
    marker = tmp_path / "ran"
    box = make(cgroup=str(_fake_parent(tmp_path)))
    result = box.execute_python(f"import os\nos.mkdir({str(marker)!r})\nprint('ran')")
    assert (result.exit_code, result.error) == (-1, bwrap.CGROUP_UNAVAILABLE)
    assert result.stdout == "" and "the code was not run" in result.stderr
    assert not marker.exists()
    report = box.get_capabilities()
    assert report["cgroup_limits"] is False
    assert report["cgroup_probe"]["configured"] is True
    assert "cannot set the limits" in report["cgroup_probe"]["error"]


def test_capabilities_say_no_cgroup_is_configured(monkeypatch):
    monkeypatch.delenv(cgroup.CGROUP_ENV, raising=False)
    report = bwrap.BwrapSandbox().get_capabilities()
    assert report["cgroup_limits"] is False
    assert report["cgroup_probe"]["configured"] is False


# -- the step that joins a group -------------------------------------------------------


def _join(tmp_path, command, procs_fd=None):
    """Run the join step in front of command, with a file standing in for
    cgroup.procs. (exit code, stdout, what it reported, what it wrote)."""
    procs = tmp_path / "cgroup.procs"
    procs.write_text("")
    fd = os.open(procs, os.O_WRONLY) if procs_fd is None else procs_fd
    read_end, write_end = os.pipe()
    try:
        fds = (write_end,) if procs_fd is not None else (fd, write_end)
        run = subprocess.run(
            [sys.executable, "-I", "-S", "-c", cgroup._JOIN, str(fd), str(write_end),
             *command],
            pass_fds=fds, capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
    finally:
        os.close(write_end)
        if procs_fd is None:
            os.close(fd)
    status = os.read(read_end, 8)
    os.close(read_end)
    return run.returncode, run.stdout.strip(), status, procs.read_text()


def test_the_join_step_enters_the_group_and_then_runs_the_command(tmp_path):
    code, out, status, wrote = _join(
        tmp_path,
        [sys.executable, "-c", "import os; print(sorted(os.listdir('/proc/self/fd')))"],
    )
    # 0 moves the writer; the command inherits neither descriptor.
    assert (code, status, wrote) == (0, b"j", "0")
    assert out == "['0', '1', '2', '3']"  # 3 is listdir's own


def test_the_join_step_reports_a_command_that_cannot_start(tmp_path):
    code, out, status, wrote = _join(tmp_path, [str(tmp_path / "missing")])
    assert (code, out, status, wrote) == (127, "", b"jx", "0")


def test_the_join_step_runs_nothing_when_it_cannot_enter_the_group(tmp_path):
    marker = tmp_path / "ran"
    code, _out, status, wrote = _join(
        tmp_path, [sys.executable, "-c", f"open({str(marker)!r}, 'w')"], procs_fd=987
    )
    assert code == 1 and (status, wrote) == (b"", "")
    assert not marker.exists()


# -- ending a group, without a real one ------------------------------------------------


def test_the_oom_count_is_read_from_memory_events(tmp_path):
    assert cgroup._oom_kills(str(tmp_path)) == 0
    (tmp_path / "memory.events").write_text(
        "low 0\nhigh 0\nmax 37\noom 1\noom_kill 3\n"
    )
    assert cgroup._oom_kills(str(tmp_path)) == 3
    (tmp_path / "memory.events").write_text("oom_kill many\n")
    assert cgroup._oom_kills(str(tmp_path)) == 0


def test_a_group_is_killed_through_cgroup_kill_where_it_exists(tmp_path):
    # This directory is no cgroup, so the write kills nothing: the process
    # listed must still be running, as no second way of killing is tried.
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (tmp_path / "cgroup.kill").write_text("")
        (tmp_path / "cgroup.procs").write_text(f"{sleeper.pid}\n")
        cgroup._kill(str(tmp_path))
        assert (tmp_path / "cgroup.kill").read_text() == "1"
        time.sleep(0.2)
        assert sleeper.poll() is None
    finally:
        sleeper.kill()
        sleeper.wait()


def test_without_cgroup_kill_each_process_is_killed(tmp_path):
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (tmp_path / "cgroup.procs").write_text(f"{sleeper.pid}\n")
        cgroup._kill(str(tmp_path))
        assert sleeper.wait(timeout=10) == -signal.SIGKILL
        cgroup._kill(str(tmp_path))  # a pid that is gone is passed over
        cgroup._kill(str(tmp_path / "missing"))
    finally:
        sleeper.kill()
        sleeper.wait()


def test_a_group_that_does_not_empty_is_reported_not_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(cgroup, "REMOVE_WAIT", 0.05)
    assert cgroup._remove(str(tmp_path / "gone")) is True
    (tmp_path / "busy").mkdir()
    (tmp_path / "busy" / "file").write_text("")
    assert cgroup._remove(str(tmp_path / "busy")) is False
    (tmp_path / "empty").mkdir()
    assert cgroup._remove(str(tmp_path / "empty")) is True
    assert not (tmp_path / "empty").exists()


# -- a real cgroup ---------------------------------------------------------------------


@pytest.fixture
def parent():
    """A cgroup the test process may create run groups in, removed after."""
    path = f"/sys/fs/cgroup/ngari-test-{os.getpid()}-{os.urandom(4).hex()}"
    try:
        os.mkdir(path)
    except OSError as exc:
        pytest.skip(f"cannot create a cgroup here ({exc.strerror})")
    try:
        report = cgroup.probe(path)
        if not report["ok"]:
            pytest.skip(f"cgroup limits cannot be used here ({report['error']})")
        yield path
    finally:
        # Removed here by the test's own means, deepest first, so that a
        # fault in the code under test cannot leave a group on the machine.
        deadline = time.monotonic() + 5
        while True:
            for root, names, _files in os.walk(path, topdown=False):
                for name in names:
                    group = os.path.join(root, name)
                    try:
                        with open(os.path.join(group, "cgroup.kill"), "w") as kill:
                            kill.write("1")
                    except OSError:
                        pass
                    try:
                        os.rmdir(group)
                    except OSError:
                        pass
            try:
                os.rmdir(path)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.02)


def _groups(parent):
    return [name for name in os.listdir(parent) if name.startswith("run-")]


READ_CGROUP = (
    "import os\n"
    "fd = os.open('/proc/self/cgroup', os.O_RDONLY)\n"
    "print(os.read(fd, 4096).decode().strip())\n"
)


def test_a_run_stuck_before_it_joins_its_group_does_not_hold_the_result_back(
    parent, monkeypatch
):
    monkeypatch.setattr(cgroup, "_JOIN", "import time\ntime.sleep(6)\n" + cgroup._JOIN)
    group = cgroup.RunGroup(parent, memory_max=64 << 20, pids_max=8)
    proc = subprocess.Popen(
        group.command(["/bin/sleep", "1"]), pass_fds=group.pass_fds, env={},
        stdin=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        start = time.monotonic()
        outcome = group.finish()
        assert time.monotonic() - start < 3
        assert not outcome.joined and not outcome.started
    finally:
        proc.kill()
        proc.wait()


def test_a_run_gets_a_group_of_its_own_that_is_removed_after(make, parent):
    box = make(cgroup=parent)
    seen = set()
    for _ in range(2):
        result = box.execute_python(READ_CGROUP)
        assert (result.exit_code, result.error) == (0, ""), result.to_dict()
        group = result.stdout.rsplit("/", 1)[1]
        assert result.stdout == f"0::/{os.path.basename(parent)}/{group}"
        assert group.startswith(f"run-{os.getpid()}-")
        seen.add(group)
    assert len(seen) == 2 and _groups(parent) == []
    report = box.get_capabilities()
    assert report["cgroup_limits"] is True
    assert report["cgroup_probe"] == {
        "configured": True, "ok": True, "error": "", "parent": parent,
    }  # fmt: skip
    assert _groups(parent) == []


MANY_PROCESSES = """
import os, time
kids = []
for i in range(4):
    pid = os.fork()
    if pid == 0:
        block = bytearray(60 << 20)
        for at in range(0, len(block), 4096):
            block[at] = 1
        time.sleep(20)
        os._exit(0)
    kids.append(pid)
for kid in kids:
    os.waitpid(kid, 0)
print("all four ran")
"""


def test_memory_is_bounded_for_the_processes_of_a_run_together(make, parent):
    # Each process stays under the limit; the four together do not.
    box = make(cgroup=parent, memory_limit=128 << 20, timeout=30)
    start = time.monotonic()
    result = box.execute_python(MANY_PROCESSES)
    assert time.monotonic() - start < 15
    assert result.error == bwrap.OUT_OF_MEMORY, result.to_dict()
    assert result.exit_code in (-signal.SIGKILL, 128 + signal.SIGKILL)
    assert "all four ran" not in result.stdout
    assert _groups(parent) == []


def test_without_a_cgroup_the_same_processes_all_run(make, request):
    if request.node.callspec.params.get("make") == "fallback":
        need_fallback_room(8)
    box = make(memory_limit=128 << 20, timeout=30)
    result = box.execute_python(MANY_PROCESSES.replace("time.sleep(20)", "pass"))
    assert (result.stdout.strip(), result.error) == ("all four ran", "")


MANY_THREADS = """
import threading, time
started = 0
try:
    for i in range(40):
        threading.Thread(target=time.sleep, args=(3,), daemon=True).start()
        started += 1
    print("started", started)
except RuntimeError:
    print("refused after", started)
"""


def test_tasks_are_bounded_for_the_run_whoever_the_kernel_runs_as(make, parent):
    result = make(cgroup=parent, max_processes=16).execute_python(MANY_THREADS)
    assert result.error == "", result.to_dict()
    how, _, count = result.stdout.strip().rpartition(" ")
    assert how == "refused after" and int(count) < 16


LEAVE_ONE_BEHIND = """
import os, time
pid = os.fork()
if pid == 0:
    os.setsid()
    for fd in (0, 1, 2):
        os.close(fd)
    time.sleep(120)
    os._exit(0)
print(pid)
"""


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def _gone_within(pid: int, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while _alive(pid):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


def test_a_process_left_behind_is_killed_when_the_run_ends(monkeypatch, parent):
    # Without namespaces, a process that leaves the session and outlives the
    # run is found only through its cgroup.
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", None)
    plain = bwrap.BwrapSandbox(require_bwrap=False).execute_python(LEAVE_ONE_BEHIND)
    left = int(plain.stdout)
    try:
        assert plain.error == "" and not _gone_within(left, 0.3)
    finally:
        os.kill(left, signal.SIGKILL)
    grouped = bwrap.BwrapSandbox(require_bwrap=False, cgroup=parent)
    result = grouped.execute_python(LEAVE_ONE_BEHIND)
    assert result.error == "", result.to_dict()
    assert _gone_within(int(result.stdout), 5)
    assert _groups(parent) == []


def test_a_run_that_times_out_leaves_no_group(make, parent):
    result = make(cgroup=parent).execute_python(SPIN, timeout=1)
    assert result.error == "timeout:1s"
    assert _groups(parent) == []


def test_a_group_that_holds_processes_cannot_be_a_parent(parent):
    busy = os.path.join(parent, "busy")
    os.mkdir(busy)
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        cgroup._write(os.path.join(busy, "cgroup.procs"), str(sleeper.pid))
        why = cgroup.problem(busy)
        assert why is not None and "cannot be enabled" in why
        with pytest.raises(cgroup.CgroupError, match="cannot be enabled"):
            cgroup.RunGroup(busy, memory_max=1 << 20, pids_max=4)
        assert cgroup.probe(busy)["ok"] is False
    finally:
        sleeper.kill()
        sleeper.wait()


def test_a_real_group_carries_its_limits_and_reports_how_it_ended(parent):
    group = cgroup.RunGroup(parent, memory_max=96 << 20, pids_max=12)
    try:
        files = Path(group.path)
        assert (files / "memory.max").read_text().strip() == str(96 << 20)
        assert (files / "pids.max").read_text().strip() == "12"
        for name, value in (("memory.swap.max", "0"), ("memory.oom.group", "1")):
            if (files / name).exists():
                assert (files / name).read_text().strip() == value
        cmd = group.command([sys.executable, "-c", "print('in')"])
        assert cmd[:4] == [sys.executable, "-I", "-S", "-c"]
        run = subprocess.run(cmd, pass_fds=group.pass_fds, capture_output=True, text=True,
                             timeout=30, check=False)  # fmt: skip
        assert run.stdout.strip() == "in"
    finally:
        outcome = group.finish()
    assert outcome == cgroup.Outcome(
        joined=True, started=True, oom_kills=0, removed=True
    )
    assert group.finish() is outcome and not files.exists()


def test_a_command_that_cannot_start_is_told_apart_from_one_that_did(parent):
    group = cgroup.RunGroup(parent, memory_max=96 << 20, pids_max=12)
    run = subprocess.run(group.command(["/nonexistent/program"]), pass_fds=group.pass_fds,
                         capture_output=True, timeout=30, check=False)  # fmt: skip
    outcome = group.finish()
    assert run.returncode == 127
    assert (outcome.joined, outcome.started, outcome.removed) == (True, False, True)


def test_what_is_left_in_a_group_is_killed_when_it_is_finished(parent):
    group = cgroup.RunGroup(parent, memory_max=96 << 20, pids_max=12)
    sleeper = subprocess.Popen(
        group.command([sys.executable, "-c", "import time; time.sleep(60)"]),
        pass_fds=group.pass_fds,
    )
    try:
        deadline = time.monotonic() + 10
        while not (Path(group.path) / "cgroup.procs").read_text().strip():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert group.finish().removed is True
        assert sleeper.wait(timeout=10) == -signal.SIGKILL
    finally:
        sleeper.kill()
        sleeper.wait()


@pytest.mark.parametrize(
    ("join", "command", "error"),
    [
        ("raise SystemExit(1)", None, "a process could not join its cgroup"),
        (None, ["/nonexistent/program"], "the probe did not run"),
        (None, [sys.executable, "-c", "raise SystemExit('broken')"],
         "the probe did not run (broken)"),
    ],
)  # fmt: skip
def test_the_probe_reports_a_group_it_could_not_use(
    parent, monkeypatch, join, command, error
):
    if join is not None:
        monkeypatch.setattr(cgroup, "_JOIN", join)
    if command is not None:
        real = cgroup.RunGroup.command
        monkeypatch.setattr(
            cgroup.RunGroup, "command", lambda self, cmd: real(self, command)
        )
    report = cgroup.probe(parent)
    assert (report["ok"], report["configured"]) == (False, True)
    assert report["error"] == error
    assert _groups(parent) == []


def test_bubblewrap_that_cannot_be_started_is_handled_as_without_a_cgroup(
    parent, monkeypatch
):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", "/nonexistent/bwrap")
    refused = bwrap.BwrapSandbox(require_bwrap=True, cgroup=parent).execute_python(
        "print(1)"
    )
    assert (refused.error, refused.stdout) == ("sandbox_unavailable", "")
    ran = bwrap.BwrapSandbox(require_bwrap=False, cgroup=parent).execute_python(
        "print(1)"
    )
    assert (ran.error, ran.stdout.strip()) == ("", "1")
    assert _groups(parent) == []


def test_a_group_nothing_joined_says_so(parent):
    group = cgroup.RunGroup(parent, memory_max=96 << 20, pids_max=12)
    outcome = group.finish()
    assert (outcome.joined, outcome.started, outcome.removed) == (False, False, True)


# -- code that does not compile --------------------------------------------------------

BROKEN = {
    "unclosed": "print('one'\n",
    "indent": "x = 1\n    y = 2\n",
    "not python": "this is not python\n",
}


@pytest.mark.parametrize("level", ["restricted", "allowlist", ""])
@pytest.mark.parametrize("name", sorted(BROKEN))
def test_code_that_does_not_compile_is_an_ordinary_failed_run(make, name, level):
    # The sandbox started and the filter is in place; the mistake is the
    # code's, and the result says so in the same way at every level.
    result = make().execute_python(BROKEN[name], seccomp_level=level)
    assert (result.exit_code, result.error) == (1, ""), result.to_dict()
    assert "Error" in result.stderr and bwrap.AGENT_CODE_NAME in result.stderr


def test_a_future_import_is_taken_as_the_first_statement_it_is(make):
    code = "from __future__ import annotations\ndef f(x: Undefined): return 1\nprint(f(0))\n"
    result = make().execute_python(code)
    assert (result.exit_code, result.error, result.stdout.strip()) == (0, "", "1")


def test_a_traceback_gives_the_codes_own_line_numbers(make):
    result = make().execute_python("x = 1\ny = 2\nraise ValueError('third line')\n")
    assert result.exit_code == 1 and result.error == ""
    assert f'File "{bwrap.AGENT_CODE_NAME}", line 3, in <module>' in result.stderr
    assert "ValueError: third line" in result.stderr


def test_code_runs_as_the_main_module_and_can_end_the_run(make):
    result = make().execute_python(
        "import sys\nif __name__ == '__main__':\n    print('main')\n    sys.exit(7)\n"
    )
    assert (result.exit_code, result.error, result.stdout.strip()) == (7, "", "main")


# -- a run that fails before it starts leaves nothing ----------------------------------


def _workdirs() -> set[str]:
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "ngari-sandbox-*")))


def _open_fds() -> set[int]:
    return {int(name) for name in os.listdir("/proc/self/fd")}


def _with_three_descriptors_to_spare(call):
    """Run call with the process three descriptors from its limit, and
    return what it returned."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    held = []
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(_open_fds()) + 32, hard))
    try:
        try:
            while True:
                held.append(os.open("/dev/null", os.O_RDONLY))
        except OSError:
            pass
        for fd in held[-3:]:
            os.close(fd)
        del held[-3:]
        return call()
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_a_run_that_cannot_make_its_status_pipe_leaves_nothing(make, parent):
    # The group takes the three descriptors; the pipe for the filter's
    # report then cannot be made.
    box = make(cgroup=parent, timeout=8)
    assert box.execute_python("pass").error == ""
    assert _groups(parent) == []
    before, workdirs = _open_fds(), _workdirs()
    result = _with_three_descriptors_to_spare(lambda: box.execute_python("pass"))
    left = {fd: os.readlink(f"/proc/self/fd/{fd}") for fd in _open_fds() - before}
    for fd in left:
        os.close(fd)
    kept = sorted(_workdirs() - workdirs)
    for path in kept:
        os.rmdir(path)
    assert "Too many open files" in result.error, result.to_dict()
    assert (_groups(parent), left, kept) == ([], {}, [])
    # And the next run, with descriptors to spare again, is an ordinary one.
    assert box.execute_python("print(1)").stdout.strip() == "1"


def test_without_a_cgroup_such_a_run_leaves_no_directory(monkeypatch):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", None)
    box = bwrap.BwrapSandbox(require_bwrap=False, timeout=8)
    assert box.execute_python("pass").error == ""
    before, workdirs = _open_fds(), _workdirs()

    def refuse(level):
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(bwrap, "_filter_pipe", refuse)
    monkeypatch.setattr(bwrap.shutil, "rmtree", lambda path, ignore_errors=False: None)
    result = box.execute_python("pass")
    kept = sorted(_workdirs() - workdirs)
    for path in kept:
        os.rmdir(path)
    assert "Too many open files" in result.error
    assert (kept, _open_fds() - before) == ([], set())


# -- a group a run made inside its own -------------------------------------------------


def test_a_group_is_removed_with_the_groups_made_inside_it(parent):
    group = cgroup.RunGroup(parent, memory_max=96 << 20, pids_max=12)
    os.makedirs(os.path.join(group.path, "inner", "deeper"))
    os.mkdir(os.path.join(group.path, "second"))
    outcome = group.finish()
    assert outcome.removed is True and _groups(parent) == []


def test_groups_made_inside_are_removed_deepest_first(tmp_path, monkeypatch):
    # Ordinary directories stand in: the order is what is checked, in one
    # pass with no time to try again.
    monkeypatch.setattr(cgroup, "REMOVE_WAIT", 0)
    for name in ("a/b/c", "a/d", "e"):
        (tmp_path / "run" / name).mkdir(parents=True)
    assert cgroup._remove(str(tmp_path / "run")) is True
    assert not (tmp_path / "run").exists()


NEST = """
import importlib
ctypes = importlib.import_module('ctypes'); os = importlib.import_module('os')
libc = ctypes.CDLL(None, use_errno=True)
def put(path, text):
    fd = os.open(path, os.O_WRONLY); os.write(fd, text.encode()); os.close(fd)
uid, gid = os.getuid(), os.getgid()
if libc.unshare(0x10000000 | 0x00020000 | 0x02000000) != 0:  # NEWUSER, NEWNS, NEWCGROUP
    raise SystemExit('unshare: ' + os.strerror(ctypes.get_errno()))
put('/proc/self/setgroups', 'deny')
put('/proc/self/uid_map', f'0 {uid} 1'); put('/proc/self/gid_map', f'0 {gid} 1')
os.mkdir('/tmp/cg')
if libc.mount(b'none', b'/tmp/cg', b'cgroup2', 0, None) != 0:
    raise SystemExit('mount: ' + os.strerror(ctypes.get_errno()))
os.mkdir('/tmp/cg/kept')
print('nested')
"""


def test_the_default_level_refuses_the_namespaces_a_nested_group_needs(parent):
    if not bwrap.probe_bwrap()["ok"]:
        pytest.skip("bubblewrap cannot run here")
    box = bwrap.BwrapSandbox(require_bwrap=True, cgroup=parent, timeout=8)
    result = box.execute_python(NEST)
    assert "unshare: Operation not permitted" in result.stderr
    assert _groups(parent) == []


# -- the end of a run group on an ordinary directory -----------------------------------


@pytest.fixture
def plain_parent(tmp_path, monkeypatch):
    """A parent whose run groups are ordinary directories that hold the files
    a group is given, so no real cgroup is needed."""
    parent = _fake_parent(tmp_path)
    real = os.mkdir

    def mkdir(path, mode=0o777, **kwargs):
        real(path, mode, **kwargs)
        if os.path.dirname(path) == str(parent):
            for name in ("memory.max", "pids.max", "cgroup.procs"):
                Path(path, name).write_text("")

    def remove(path):
        shutil.rmtree(path, ignore_errors=True)
        return not os.path.exists(path)

    monkeypatch.setattr(cgroup.os, "mkdir", mkdir)
    monkeypatch.setattr(cgroup, "_remove", remove)
    return parent


def _joined_run(joined):
    """A stand-in for the probe's command: it reports on the pipe the group
    gave it the way the join step does, and exits 0."""

    def run(cmd, **kwargs):
        if joined:
            os.write(int(cmd[6]), b"j")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    return run


def _left(parent):
    return sorted(p.name for p in parent.iterdir())


def test_a_group_that_cannot_be_removed_is_logged_and_reported(
    plain_parent, monkeypatch, caplog
):
    monkeypatch.setattr(cgroup, "_remove", lambda path: False)
    group = cgroup.RunGroup(str(plain_parent), memory_max=1 << 20, pids_max=4)
    with caplog.at_level(logging.ERROR):
        outcome = group.finish()
    assert outcome.removed is False
    assert f"The run cgroup {group.path} could not be removed" in caplog.text
    assert group.finish() is outcome


def test_the_probe_of_a_group_that_works_is_ok_and_leaves_nothing(
    plain_parent, monkeypatch
):
    monkeypatch.setattr(subprocess, "run", _joined_run(True))
    report = cgroup.probe(str(plain_parent))
    assert (report["ok"], report["error"]) == (True, "")
    assert _left(plain_parent) == ["cgroup.subtree_control"]


def test_the_probe_reports_a_command_that_could_not_be_run(plain_parent, monkeypatch):
    def broken(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 10)

    monkeypatch.setattr(subprocess, "run", broken)
    report = cgroup.probe(str(plain_parent))
    assert report["ok"] is False
    assert report["error"].startswith("a process could not join its cgroup (Command")
    assert "timed out after 10 seconds" in report["error"]
    assert _left(plain_parent) == ["cgroup.subtree_control"]


def test_the_probe_reports_a_group_that_could_not_be_removed(plain_parent, monkeypatch):
    monkeypatch.setattr(subprocess, "run", _joined_run(True))
    monkeypatch.setattr(cgroup, "_remove", lambda path: False)
    report = cgroup.probe(str(plain_parent))
    assert (report["ok"], report["error"]) == (
        False,
        "the cgroup could not be removed",
    )


# -- a run whose kill fails ------------------------------------------------------------


@pytest.fixture
def unkillable(monkeypatch):
    """Every Popen the module starts is recorded, and a SIGKILL sent to one of
    them fails; the real signal is sent to them when the test ends."""
    started = []
    real_kill, real_pidfd = os.kill, signal.pidfd_send_signal

    class Spy(subprocess.Popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            started.append(self.pid)

    def kill(pid, sig):
        if pid in started and sig == signal.SIGKILL:
            raise PermissionError(1, "refused")
        return real_kill(pid, sig)

    def pidfd(fd, sig, *args):
        if sig == signal.SIGKILL:
            raise PermissionError(1, "refused")
        return real_pidfd(fd, sig, *args)

    monkeypatch.setattr(bwrap.subprocess, "Popen", Spy)
    monkeypatch.setattr(os, "kill", kill)
    monkeypatch.setattr(signal, "pidfd_send_signal", pidfd)
    monkeypatch.setattr(bwrap, "KILL_WAIT_SECONDS", 0.3)
    try:
        yield started
    finally:
        for pid in started:
            with contextlib.suppress(OSError):
                real_kill(pid, signal.SIGKILL)
            with contextlib.suppress(OSError):
                os.waitpid(pid, 0)


@pytest.mark.parametrize("new_session", [False, True])
def test_a_timed_out_run_that_cannot_be_killed_is_not_waited_for_for_ever(
    unkillable, caplog, new_session
):
    start = time.monotonic()
    with (
        caplog.at_level(logging.ERROR, logger=bwrap.logger.name),
        pytest.raises(bwrap.RunNotStopped),
    ):
        bwrap._run_capped(
            ["sleep", "30"], timeout=0.3, env={}, cwd="/", max_output=100,
            new_session=new_session,
        )  # fmt: skip
    assert time.monotonic() - start < 10
    (pid,) = unkillable
    assert f"pid {pid}" in caplog.text and "TimeoutExpired" in caplog.text
    assert "sleep" not in caplog.text


def test_a_run_that_cannot_be_stopped_is_reported_failed(unkillable, make):
    result = make().execute_python("import time\ntime.sleep(30)\n", timeout=1)
    assert result.exit_code == -1
    assert result.error == "the run could not be stopped"
    assert result.stdout == ""


def test_a_piped_run_that_cannot_be_killed_is_not_waited_for_for_ever(unkillable):
    start = time.monotonic()
    with pytest.raises(bwrap.RunNotStopped):
        bwrap._run_piped(
            ["sleep", "30"], data=b"", timeout=0.3, env={}, cwd="/", max_stdout=100
        )
    assert time.monotonic() - start < 10


def test_a_run_stuck_before_it_reports_is_returned_failed_in_bounded_time(
    unkillable, monkeypatch
):
    # The run holds the status pipe's write end and has not reported, as one
    # stuck in the interpreter's start does; its kill is refused.
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setattr(bwrap, "_BWRAP_PATH", None)
    real = bwrap._wrap_python
    monkeypatch.setattr(
        bwrap, "_wrap_python",
        lambda *a, **k: "import time\ntime.sleep(6)\n" + real(*a, **k),
    )  # fmt: skip
    box = bwrap.BwrapSandbox(require_bwrap=False)
    start = time.monotonic()
    result = box.execute_python("print(1)\n", timeout=1, seccomp_level="restricted")
    assert time.monotonic() - start < 4
    assert result.exit_code == -1 and result.stdout == ""


def test_the_status_read_does_not_wait_for_a_write_end_that_is_still_open():
    pipe = os.pipe()
    keep = os.dup(pipe[1])
    try:
        start = time.monotonic()
        assert bwrap._filter_error(pipe) == bwrap.SANDBOX_NOT_STARTED
        assert time.monotonic() - start < 2
    finally:
        os.close(keep)


def test_the_cgroup_of_a_run_is_finished_before_its_status_is_read(make, monkeypatch):
    order = []

    class Group:
        pass_fds = ()

        def command(self, cmd):
            return cmd

        def finish(self):
            order.append("finish")
            return cgroup.Outcome(True, True, 0, True)

    real = bwrap._filter_error
    monkeypatch.setattr(
        bwrap, "_filter_error", lambda pipe: order.append("read") or real(pipe)
    )
    box = make()
    monkeypatch.setattr(box, "_group", lambda: Group())
    box.execute_python("print(1)\n", timeout=5, seccomp_level="restricted")
    assert order[:2] == ["finish", "read"]
