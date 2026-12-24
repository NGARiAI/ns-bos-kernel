"""The allowlist seccomp level (docs/SANDBOX.md): only the system calls
Python code needs to compute, use files and run threads get through, and
any other call kills the process. The filter is checked two ways: by
evaluating its instructions for both architectures, and by real runs on
this machine."""

import platform

import pytest
from fallback_room import need_fallback_room

from core.kernel.sandbox import bwrap, seccomp

ARCHES = {
    "x86_64": (seccomp.ARCH_X86_64, seccomp._X86_64_NUMBERS),
    "aarch64": (seccomp.ARCH_AARCH64, seccomp._AARCH64_NUMBERS),
}
ALLOW = seccomp.SECCOMP_RET_ALLOW
KILL = seccomp.SECCOMP_RET_KILL_PROCESS
EPERM = seccomp.SECCOMP_RET_ERRNO | 1
ENOSYS = seccomp.SECCOMP_RET_ERRNO | 38
CLONE_VM, CLONE_THREAD, CLONE_NEWUSER, CLONE_NEWNET = (
    0x100, 0x10000, 0x10000000, 0x40000000,
)  # fmt: skip
HAS_TABLE = pytest.mark.skipif(
    seccomp.current_arch() is None, reason="no syscall table here"
)


def _run(program, arch: int, nr: int, arg0: int = 0) -> int:
    """What the kernel answers: classic BPF over a seccomp_data holding this
    architecture, syscall number and first argument."""
    data = {seccomp.OFFSET_NR: nr, seccomp.OFFSET_ARCH: arch, seccomp.OFFSET_ARG0: arg0}
    acc, pc = 0, 0
    while True:
        code, jt, jf, k = program[pc]
        pc += 1
        if code == seccomp.BPF_RET:
            return k
        if code == seccomp.BPF_LD | seccomp.BPF_W | seccomp.BPF_ABS:
            acc = data[k]
        elif code == seccomp.BPF_JMP | seccomp.BPF_JEQ:
            pc += jt if acc == k else jf
        elif code == seccomp.BPF_JMP | seccomp.BPF_JGE:
            pc += jt if acc >= k else jf
        elif code == seccomp.BPF_JMP | seccomp.BPF_JSET:
            pc += jt if acc & k else jf
        else:
            raise AssertionError(f"instruction {code:#x} is not one the filters use")


def _program(arch: str):
    return seccomp.allowlist_program(*ARCHES[arch])


# -- the list --------------------------------------------------------------------------


def test_no_call_a_blocklist_refuses_is_allowed():
    refused = set(
        seccomp.DANGEROUS_SYSCALLS + seccomp.NETWORK_SYSCALLS + seccomp.PROCESS_SYSCALLS
    )
    assert refused & set(seccomp.ALLOWED_SYSCALLS) == set()
    assert refused & set(seccomp.ALLOWLIST_OWN_PROCESS) == set()
    assert seccomp.ALLOWLIST_ENOSYS == ["clone3"]
    assert seccomp.ALLOWLIST_OWN_PROCESS == ["prlimit64"]


def test_the_list_names_each_call_once_and_no_way_out():
    names = seccomp.ALLOWED_SYSCALLS
    assert len(names) == len(set(names))
    # A new process, a program, a socket, another process's memory or
    # signals, an identity change, a mount or a namespace.
    out = {
        "fork", "vfork", "clone", "clone3", "execve", "execveat", "socket", "connect",
        "bind", "socketpair", "sendto", "sendmsg", "ptrace", "process_vm_readv",
        "kill", "tkill", "tgkill", "prlimit64", "getpriority", "setuid", "setgid", "setsid", "prctl", "seccomp", "mount",
        "unshare", "setns", "chroot", "bpf", "io_uring_setup", "memfd_create",
        "open_by_handle_at", "mknod", "mknodat", "chown", "wait4", "waitid",
    }  # fmt: skip
    assert out & set(names) == set()


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_each_architecture_can_open_read_map_wait_and_exit(arch):
    # The calls no Python process runs without, under the name each
    # architecture gives them.
    numbers = ARCHES[arch][1]
    allowed = {name for name in seccomp.ALLOWED_SYSCALLS if name in numbers}
    assert {
        "openat", "read", "write", "close", "mmap", "munmap", "brk", "futex",
        "exit_group", "rt_sigaction", "getdents64", "ppoll", "pipe2", "lseek",
    } <= allowed  # fmt: skip
    assert ("newfstatat" if arch == "x86_64" else "fstatat") in allowed
    assert numbers["clone"] not in {numbers[name] for name in allowed}


# -- the filter, instruction by instruction --------------------------------------------


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_every_number_gets_the_answer_the_list_gives(arch):
    audit, numbers = ARCHES[arch]
    program = _program(arch)
    allowed = {numbers[n] for n in seccomp.ALLOWED_SYSCALLS if n in numbers}
    assert len(allowed) > 100
    for nr in range(1024):
        if nr == numbers["clone"]:
            continue
        expected = ALLOW if nr in allowed | {numbers["prlimit64"]} else KILL
        if nr == numbers["clone3"]:
            expected = ENOSYS
        assert _run(program, audit, nr) == expected, nr
    for name in ("execve", "socket", "ptrace", "mount", "kill", "prctl"):
        assert _run(program, audit, _header_number(arch, name)) == KILL, name


def _header_number(arch: str, name: str) -> int:
    """A number for a call the tables may not hold, from the tables first."""
    known = {
        "x86_64": {"execve": 59, "kill": 62, "prctl": 157},
        "aarch64": {"execve": 221, "kill": 129, "prctl": 167},
    }
    return ARCHES[arch][1].get(name, known[arch].get(name))


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_clone_gets_through_only_for_a_thread(arch):
    audit, numbers = ARCHES[arch]
    program, clone = _program(arch), numbers["clone"]
    assert _run(program, audit, clone, CLONE_VM | CLONE_THREAD) == ALLOW
    assert _run(program, audit, clone, 0) == KILL  # fork
    assert _run(program, audit, clone, CLONE_VM) == KILL  # vfork, a process
    assert _run(program, audit, clone, CLONE_THREAD | CLONE_NEWUSER) == KILL
    assert _run(program, audit, clone, CLONE_THREAD | CLONE_NEWNET) == KILL
    for bit in range(32):
        flag = 1 << bit
        if flag & seccomp.CLONE_NAMESPACE_FLAGS:
            assert _run(program, audit, clone, CLONE_THREAD | flag) == KILL, bit
        elif flag != CLONE_THREAD:
            assert _run(program, audit, clone, flag) == KILL, bit


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_prlimit64_gets_through_only_for_the_calling_process(arch):
    audit, numbers = ARCHES[arch]
    program, prlimit = _program(arch), numbers["prlimit64"]
    assert _run(program, audit, prlimit, 0) == ALLOW
    for pid in (1, 2, 4242, 0x7FFFFFFF, 0xFFFFFFFF):
        assert _run(program, audit, prlimit, pid) == KILL, pid
    # The calls compared after it still get their own answer.
    assert _run(program, audit, numbers["clone"], CLONE_VM | CLONE_THREAD) == ALLOW
    assert _run(program, audit, numbers["clone"], 0) == KILL


def test_a_list_that_names_a_checked_call_still_checks_it():
    import struct

    raw = seccomp._build_allowlist_filter([0, 7, 56], clone_nr=56, own_process_nrs=[7])
    program = [struct.unpack("HBBI", raw[o : o + 8]) for o in range(0, len(raw), 8)]
    assert (_run(program, 0, 7, 0), _run(program, 0, 7, 9)) == (ALLOW, KILL)
    assert _run(program, 0, 56, 0) == KILL


def test_a_list_that_names_clone_still_allows_it_only_for_a_thread():
    import struct

    raw = seccomp._build_allowlist_filter([0, 56], clone_nr=56)
    program = [struct.unpack("HBBI", raw[o : o + 8]) for o in range(0, len(raw), 8)]
    assert _run(program, 0, 0) == ALLOW
    assert _run(program, 0, 56, CLONE_VM | CLONE_THREAD) == ALLOW
    assert _run(program, 0, 56, 0) == KILL


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_a_call_through_another_abi_never_gets_through(arch):
    audit, numbers = ARCHES[arch]
    other = ARCHES["aarch64" if arch == "x86_64" else "x86_64"][0]
    program = _program(arch)
    for nr in (numbers["read"], numbers["write"], numbers["exit_group"]):
        assert _run(program, other, nr) == KILL
        assert _run(program, 0x40000003, nr) == KILL  # i386
    if arch == "x86_64":
        assert _run(program, audit, seccomp.X32_SYSCALL_BIT | numbers["read"]) == EPERM


def test_a_blocklist_program_still_allows_what_it_does_not_name():
    numbers = seccomp._X86_64_NUMBERS
    program = seccomp.filter_program([numbers["ptrace"]], seccomp.ARCH_X86_64)
    assert _run(program, seccomp.ARCH_X86_64, numbers["ptrace"]) == EPERM
    assert _run(program, seccomp.ARCH_X86_64, 59) == ALLOW  # execve
    assert _run(_program("x86_64"), seccomp.ARCH_X86_64, 59) == KILL


def test_the_program_fits_what_the_kernel_takes():
    for arch in ARCHES:
        program = _program(arch)
        assert len(program) < 4096  # BPF_MAXINSNS
        assert all(jt < 256 and jf < 256 for _, jt, jf, _ in program)
        assert program[-1] == (seccomp.BPF_RET, 0, 0, KILL)


def test_numbers_given_alone_are_the_numbers_used():
    _machine, audit, here = seccomp.current_arch()
    few = {name: here[name] for name in ("read", "write", "exit_group")}
    program = seccomp.allowlist_program(numbers=few)
    allowed = sorted(
        name for name, nr in here.items() if _run(program, audit, nr) == ALLOW
    )
    assert allowed == sorted(few)


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_an_architecture_given_alone_brings_its_own_table(arch):
    audit, numbers = ARCHES[arch]
    assert seccomp.allowlist_program(audit) == seccomp.allowlist_program(audit, numbers)
    assert _run(seccomp.allowlist_program(audit), audit, numbers["read"]) == ALLOW
    other = ARCHES["aarch64" if arch == "x86_64" else "x86_64"][0]
    assert _run(seccomp.allowlist_program(audit), other, numbers["read"]) == KILL


def test_an_architecture_with_no_table_is_refused():
    with pytest.raises(
        ValueError, match="no syscall table for architecture 0x40000003"
    ):
        seccomp.allowlist_program(0x40000003)  # i386


def test_an_unknown_machine_has_no_allowlist(monkeypatch):
    monkeypatch.setattr(seccomp, "current_arch", lambda: None)
    with pytest.raises(ValueError, match="no syscall table"):
        seccomp.allowlist_program()
    assert bwrap._level_program("allowlist") is None
    assert bwrap._filter_pipe("allowlist") is None


# -- how the sandbox uses it -----------------------------------------------------------


def test_allowlist_is_a_level_and_restricted_stays_the_default():
    assert bwrap.SECCOMP_LEVELS == ("", "restricted", "strict", "allowlist")
    assert bwrap.DEFAULT_SECCOMP_LEVEL == "restricted"
    with pytest.raises(ValueError, match="is not one of"):
        bwrap.BwrapSandbox().execute_python("print(1)", seccomp_level="Allowlist")


@HAS_TABLE
def test_the_sandbox_installs_the_allowlist_program():
    program = seccomp.allowlist_program()
    assert bwrap._level_program("allowlist") == program
    assert f"_prog = {program!r}" in bwrap._wrap_python(
        "", set(), seccomp_level="allowlist"
    )
    assert bwrap._level_program("") is None
    assert bwrap._level_program("restricted") != program


@HAS_TABLE
def test_the_profile_lists_what_the_filter_allows():
    profile = seccomp.get_profile("allowlist")
    numbers = seccomp.SYSCALL_NUMBERS
    assert profile["profile"] == "allowlist"
    assert profile["allowed_syscalls"] == [
        name for name in seccomp.ALLOWED_SYSCALLS if name in numbers
    ]
    assert profile["allowed_numbers"] == sorted(
        numbers[name] for name in profile["allowed_syscalls"]
    )
    assert (profile["enosys_syscalls"], profile["clone_threads_only"]) == (
        ["clone3"], True,
    )  # fmt: skip
    assert profile["own_process_syscalls"] == ["prlimit64"]
    assert profile["default_action"] == "kill_process"
    assert profile["bpf_instruction_count"] == len(seccomp.allowlist_program())
    assert profile["arch"] == platform.machine().lower()
    assert "allowlist" in seccomp.get_seccomp_profile("allowlist")


@HAS_TABLE
def test_capabilities_list_the_allowlist():
    listed = bwrap.BwrapSandbox().get_capabilities()["seccomp_profiles"]
    assert set(listed) == {"allowlist", "restricted", "strict"}
    assert listed["allowlist"] == {
        "syscalls_allowed": seccomp.get_profile("allowlist")["allowed_syscalls"],
        "count": len(seccomp.get_profile("allowlist")["allowed_syscalls"]),
        "clone_threads_only": True,
        "default_action": "kill_process",
    }


# -- real runs -------------------------------------------------------------------------


@pytest.fixture(scope="module", params=["bubblewrap", "fallback"])
def box(request):
    if request.param == "fallback":
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(bwrap, "_has_bwrap", lambda: False)
            yield bwrap.BwrapSandbox(require_bwrap=False)
        return
    if not bwrap.probe_bwrap()["ok"]:
        pytest.skip("bubblewrap cannot run here")
    yield bwrap.BwrapSandbox(require_bwrap=True)


WORK = """
import hashlib, json, math, os, random, re, resource, tempfile, threading, time, zlib
from concurrent.futures import ThreadPoolExecutor
out = {"sha": hashlib.sha256(b"x").hexdigest()[:8], "sqrt": math.sqrt(16)}
out["rand"] = 0 <= random.random() < 1 and len(os.urandom(8)) == 8
d = tempfile.mkdtemp()
p = os.path.join(d, "a.txt")
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, b"hello\\n" * 100); os.fsync(fd); os.close(fd)
os.rename(p, p + ".2")
fd = os.open(p + ".2", os.O_RDONLY); out["read"] = len(os.read(fd, 10**6)); os.close(fd)
out["dir"] = os.listdir(d); os.unlink(p + ".2"); os.rmdir(d)
t = threading.Thread(target=lambda: out.__setitem__("thread", True)); t.start(); t.join()
with ThreadPoolExecutor(4) as pool:
    out["pool"] = sum(pool.map(lambda n: n * n, range(10)))
time.sleep(0.01); out["clock"] = time.monotonic() > 0 and time.time() > 0
out["zip"] = zlib.crc32(b"abc"); out["re"] = re.sub(r"\\d", "#", "a1b2")
out["big"] = len(bytearray(32 << 20)) >> 20
out["limit"] = resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 0
print(json.dumps(out, sort_keys=True))
"""


@HAS_TABLE
def test_ordinary_work_runs_under_the_allowlist(box, request):
    if request.node.callspec.params.get("box") == "fallback":
        need_fallback_room(8)
    import json

    result = box.execute_python(WORK, seccomp_level="allowlist")
    assert (result.exit_code, result.error) == (0, ""), result.to_dict()
    assert json.loads(result.stdout) == {
        "big": 32, "clock": True, "dir": ["a.txt.2"], "limit": True, "pool": 285,
        "rand": True,
        "re": "a#b#", "read": 600, "sha": "2d711642", "sqrt": 4.0, "thread": True,
        "zip": 891568578,
    }  # fmt: skip


@HAS_TABLE
def test_an_exit_code_and_a_traceback_come_back_as_usual(box):
    result = box.execute_python(
        "import sys\nprint('out')\nprint('err', file=sys.stderr)\nraise SystemExit(3)",
        seccomp_level="allowlist",
    )
    assert (result.exit_code, result.error) == (3, "")
    assert (result.stdout.strip(), result.stderr.strip()) == ("out", "err")
    result = box.execute_python("1 / 0", seccomp_level="allowlist")
    assert result.exit_code == 1 and "ZeroDivisionError" in result.stderr
    assert result.error == ""


@HAS_TABLE
@pytest.mark.parametrize(
    "call",
    [
        "os.fork()",
        "os.execv('/bin/true', ['true'])",
        "os.posix_spawn('/bin/true', ['true'], {})",
        "socket.socket()",
        "socket.socketpair()",
        "os.kill(os.getpid(), 0)",
        "signal.pthread_kill(threading.get_ident(), signal.SIGUSR1)",
        "resource.prlimit(os.getppid(), resource.RLIMIT_NOFILE)",
        "os.setsid()",
        "os.chroot('/tmp')",
        "os.mkfifo('/tmp/fifo')",
        "os.waitpid(-1, os.WNOHANG)",
        "ctypes.CDLL(None).unshare(0x10000000)",
        "ctypes.CDLL(None).ptrace(0, 0, 0, 0)",
        "ctypes.CDLL(None).prctl(22, 0, 0, 0, 0)",
    ],
)
def test_a_call_that_is_not_listed_kills_the_run(box, call):
    code = (
        "import os, resource, signal, socket, threading, importlib\n"
        "ctypes = importlib.import_module('ctypes')\n"
        "signal.signal(signal.SIGUSR1, signal.SIG_IGN)\n"
        "print('before', flush=True)\n"
        f"{call}\n"
        "print('after', flush=True)\n"
    )
    result = box.execute_python(code, seccomp_level="allowlist")
    assert result.stdout.strip() == "before", result.to_dict()
    assert result.error == bwrap.SECCOMP_KILLED
    assert result.exit_code in (-31, 159)
    # The same call under the default level does not end the run this way.
    assert box.execute_python(code).error == ""


@HAS_TABLE
def test_a_thread_cannot_be_made_in_a_new_namespace(box):
    code = (
        "import importlib, sys\n"
        "ct = importlib.import_module('ctypes')\n"
        "print('before', flush=True)\n"
        f"ct.CDLL(None).syscall({seccomp.SYSCALL_NUMBERS['clone']}, "
        f"{CLONE_THREAD | CLONE_NEWUSER}, 0, 0, 0, 0)\n"
        "print('after', flush=True)\n"
    )
    result = box.execute_python(code, seccomp_level="allowlist")
    assert (result.stdout.strip(), result.error) == ("before", bwrap.SECCOMP_KILLED)


# -- the error for a run a filter killed -----------------------------------------------

RAISE_SIGSYS = "import signal\nsignal.raise_signal(signal.SIGSYS)\n"


@HAS_TABLE
def test_a_run_that_ends_on_sigsys_under_a_filter_is_reported(box):
    # Agent code can end itself this way, so the error says how the run
    # ended, under any level that installs a filter.
    for level in ("allowlist", "restricted", "strict"):
        result = box.execute_python(RAISE_SIGSYS, seccomp_level=level)
        assert result.error == bwrap.SECCOMP_KILLED, level


def test_a_run_with_no_filter_is_never_reported_as_killed_by_one(box):
    result = box.execute_python(RAISE_SIGSYS, seccomp_level="")
    assert result.error == "" and result.exit_code in (-31, 159)


@pytest.mark.parametrize(
    ("reported", "pipe", "exit_code", "error"),
    [
        ("", (3, 4), -31, "seccomp_killed"),
        ("", (3, 4), 159, "seccomp_killed"),
        ("", (3, 4), 0, ""),
        ("", (3, 4), 31, ""),
        ("", (3, 4), -9, ""),
        ("", None, -31, ""),
        ("seccomp_not_installed", (3, 4), 159, "seccomp_not_installed"),
        ("sandbox_not_started", (3, 4), -31, "sandbox_not_started"),
    ],
)
def test_the_error_of_a_finished_run(reported, pipe, exit_code, error):
    assert bwrap._run_error(reported, pipe, exit_code) == error
