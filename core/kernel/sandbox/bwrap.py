"""
Bubblewrap sandbox: Linux namespace isolation for agent code execution.

Uses bubblewrap (bwrap) to create a sandboxed process with:
- User namespace (UID/GID mapping, runs as nobody)
- Mount namespace (read-only system paths, tmpfs for /tmp)
- Network namespace (no network access)
- PID namespace (process isolation)
- UTS namespace (hidden hostname)
- IPC namespace (no shared memory/semaphores)
- Seccomp-bpf syscall filtering (configurable levels)

Architecture:
    BwrapSandbox
    ├── execute_python(code, timeout, seccomp_level) -> Result
    └── get_capabilities() -> dict

Seccomp levels (seccomp_level; None means the default, "restricted"):
    ""           No seccomp filter
    "restricted" Blocks dangerous syscalls (ptrace, bpf, module loading, etc.)
    "strict"     Also blocks networking and process creation
    "allowlist"  Allows only the calls it names and kills on any other

Dependencies: bubblewrap (bwrap) >= 0.4.0; the tmpfs mounts are sized from
0.7.0, which added --size, and unsized before it (tmpfs_sized in
get_capabilities()).
"""

import contextlib
import io
import json
import logging
import math
import os
import platform
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tokenize
from typing import Any

from . import cgroup as run_cgroup

logger = logging.getLogger(__name__)

_BWRAP_PATH = shutil.which("bwrap")
# Set to 1 to refuse agent code when bubblewrap is missing, rather than run it
# in a plain subprocess with no namespace isolation.
REQUIRE_BWRAP_ENV = "NGARI_SANDBOX_REQUIRE_BWRAP"

AIR_GAP_ENV = "NGARI_AIR_GAP"
_AIR_GAP_OFF = frozenset({"0", "false", "no", "off"})
_AIR_GAP_ON = frozenset({"", "1", "true", "yes", "on"})


def air_gap_enabled(environ=None) -> bool:
    """On unless NGARI_AIR_GAP is 0, false, no or off (case and whitespace
    ignored). Any other value keeps it on and logs one warning naming the
    accepted values."""
    env = os.environ if environ is None else environ
    raw = (env.get(AIR_GAP_ENV) or "").strip().lower()
    if raw in _AIR_GAP_OFF:
        return False
    if raw not in _AIR_GAP_ON:
        logger.warning(
            "%s=%r is not a known value; air gap stays on (0, false, no or off turn it off)",
            AIR_GAP_ENV,
            raw[:32],
        )
    return True


DEFAULT_TIMEOUT = 30
# Seccomp profile for agent code unless the caller names one; "" runs without
# a filter. The import blocklist is a guard against accidents, not a
# boundary: Python offers too many ways round it (importlib, for one).
DEFAULT_SECCOMP_LEVEL = "restricted"
# The levels there are; any other name is refused rather than run unfiltered.
SECCOMP_LEVELS = ("", "restricted", "strict", "allowlist")
MAX_OUTPUT = 10000
# What one run may take. The memory limit is per process: only with a
# cgroup (cgroup.py) are several processes together bounded by it.
MEMORY_LIMIT = 1 << 30  # RLIMIT_AS, bytes of address space; memory.max
TMPFS_SIZE = 64 << 20  # /tmp, and the largest file written (RLIMIT_FSIZE)
SMALL_TMPFS_SIZE = 1 << 20  # /home, /mnt, /root, /var, /run, /dev/shm
# RLIMIT_NPROC, which Linux does not apply to root's processes; pids.max
MAX_PROCESSES = 64
MAX_OPEN_FILES = 256  # RLIMIT_NOFILE; pipes hold kernel memory too
# RLIMIT_CPU: a process gets SIGXCPU at its limit and SIGKILL this many
# seconds later, so one that handles the first signal still ends.
CPU_GRACE = 1

BLOCKED_MODULES = {
    "subprocess",
    "multiprocessing",
    "ctypes",
    "fcntl",
    "pickle",
    "shelve",
    "crypt",
    "cffi",
}

BLOCKED_KEYWORDS = [
    "eval(",
    "exec(",
    "open(",
    "compile(",
    "__import__",
    "__builtins__",
]


class SandboxResult:
    __slots__ = (
        "elapsed_seconds",
        "error",
        "exit_code",
        "stderr",
        "stdout",
        "truncated",
    )

    def __init__(
        self,
        stdout: str = "",
        stderr: str = "",
        exit_code: int = 0,
        elapsed_seconds: float = 0.0,
        truncated: bool = False,
        error: str = "",
    ):
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code
        self.elapsed_seconds = elapsed_seconds
        self.truncated = truncated
        self.error = error

    def to_dict(self) -> dict[str, Any]:
        return {
            "stdout": self.stdout,
            "stderr": self.stderr,
            "exit_code": self.exit_code,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "truncated": self.truncated,
            "error": self.error,
        }


def _has_bwrap() -> bool:
    return _BWRAP_PATH is not None


PROBE_TIMEOUT = 10


def probe_bwrap(extra_ro_binds: list | None = None) -> dict:
    """Run `true` under the same bwrap arguments agent code gets. Isolation
    is reported from this result, never from configuration alone: bwrap can
    be installed and still fail, for example when unprivileged user
    namespaces are blocked."""
    if not _has_bwrap():
        return {"ok": False, "error": "bwrap not found"}
    try:
        result = subprocess.run(
            [*_build_bwrap_args(extra_ro_binds=extra_ro_binds), "true"],
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT,
            env={"PATH": "/usr/bin:/bin"},
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timed out after {PROBE_TIMEOUT}s"}
    except OSError as exc:
        return {"ok": False, "error": exc.strerror or str(exc)}
    if result.returncode != 0:
        lines = [ln.strip() for ln in result.stderr.splitlines() if ln.strip()]
        detail = lines[-1][:200] if lines else "no error output"
        return {"ok": False, "error": f"exit {result.returncode}: {detail}"}
    return {"ok": True, "error": ""}


# Builtins agent code may not use, and the name each is renamed to.
_RENAMED = {
    "eval": "_sanitized_eval_",
    "exec": "_sanitized_exec_",
    "open": "_sanitized_open_",
    "compile": "_sanitized_compile_",
    "__import__": "_sanitized___import__",
    "__builtins__": "_sanitized___builtins__",
}


def _sanitize_code(code: str) -> str:
    """Rename the blocked builtins where they are names in the code. Strings
    and comments are left alone, and so is attribute access such as
    re.compile or gzip.open. Code that does not tokenize is returned as is,
    so Python reports the error itself."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(code).readline))
    except (tokenize.TokenError, SyntaxError):
        return code
    edits = []
    previous = None
    for tok in tokens:
        if (
            tok.type == tokenize.NAME
            and tok.string in _RENAMED
            and not (previous is not None and previous.string == ".")
        ):
            edits.append((tok.start, tok.end, _RENAMED[tok.string]))
        if tok.type not in (tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT):
            previous = tok
    lines = code.splitlines(keepends=True)
    for (row, col), (_, end), name in reversed(edits):
        line = lines[row - 1]
        lines[row - 1] = line[:col] + name + line[end:]
    return "".join(lines)


def _descendants(pid: int) -> dict[int, int]:
    """pid's children, theirs and so on, and every process in the session
    pid leads, read from /proc, each with its start time. A child that left
    the session with setsid is still found through its parent, and one
    whose parent exited (it then belongs to init) through its session."""
    children: dict[int, list[int]] = {}
    started: dict[int, int] = {}
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            fields = _stat_fields(int(entry))
            parent, session = int(fields[1]), int(fields[3])
            started[int(entry)] = int(fields[19])
        except (OSError, IndexError, ValueError):
            continue  # gone meanwhile
        children.setdefault(parent, []).append(int(entry))
        if session == pid and int(entry) != pid:
            found.append(int(entry))
    todo = list(children.get(pid, []))
    while todo:
        child = todo.pop()
        found.append(child)
        todo.extend(children.get(child, []))
    return {child: started[child] for child in found}


def _stat_fields(pid: int) -> list[bytes]:
    """The fields of /proc/<pid>/stat after the name, which is in
    parentheses and may hold any character: [0] is the state, [1] the
    parent, [3] the session and [19] the start time, in clock ticks."""
    with open(f"/proc/{pid}/stat", "rb") as f:
        return f.read().rsplit(b")", 1)[1].split()


def _kill(pid: int, started: int) -> None:
    """SIGKILL pid if it is still the process that started at started. The
    kernel can run as root, and a pid read from /proc may since have exited
    and been given to another process. A pidfd holds the process itself, so
    the start time is checked once it is open and the signal goes to that
    process; without pidfd_open, os.kill follows the same check."""
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    except (OSError, AttributeError):  # Linux before 5.3, or no os.pidfd_open
        fd = None
    try:
        if int(_stat_fields(pid)[19]) != started:
            return  # another process has this pid now
        if fd is not None:
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                return
            except ProcessLookupError:
                return
            except OSError:
                pass  # refused (a seccomp profile can allow pidfd_open alone)
        # While the pidfd is open its pid is not given to another process.
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, FileNotFoundError, IndexError, ValueError):
        pass  # gone meanwhile
    finally:
        if fd is not None:
            os.close(fd)


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the process and everything it started. Twice, for a child that
    forked while the tree was read. proc itself is not reaped until it is
    waited for, so its pid cannot be reused before then."""
    for _ in range(2):
        for pid, started in _descendants(proc.pid).items():
            try:
                _kill(pid, started)
            except OSError as exc:  # one refusal must not spare the rest
                logger.error("Cannot kill pid %d of a timed-out run: %s", pid, exc)
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            logger.error("Cannot kill a timed-out run (pid %d): %s", proc.pid, exc)


# Seconds to wait for a run to exit after it was killed. A run that has not
# exited by then is reported failed, never as having succeeded.
KILL_WAIT_SECONDS = 5.0


class RunNotStopped(RuntimeError):
    """A run was killed and the process has still not exited."""


def _stop(proc: subprocess.Popen, cause: BaseException, *, tree: bool = False) -> None:
    """Kill proc (and with tree its descendants) and wait KILL_WAIT_SECONDS
    for it to exit. RunNotStopped, when cause is an Exception and the process
    has not exited by then; the pid and the error type are logged, nothing
    else."""
    try:
        _kill_tree(proc) if tree else proc.kill()
    except OSError as exc:
        logger.error("Cannot kill a run (pid %d, %s)", proc.pid, type(exc).__name__)
    try:
        proc.wait(timeout=KILL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        logger.error(
            "A run that was stopped did not exit (pid %d, %s)",
            proc.pid,
            type(cause).__name__,
        )
        if isinstance(cause, Exception):
            raise RunNotStopped("the run could not be stopped") from None


def _run_capped(cmd: list, *, timeout: float, env: dict, cwd: str, max_output: int,
                new_session: bool = False, pass_fds=()) -> tuple[int, str, str, bool]:  # fmt: skip
    """Run cmd and read its output while it runs, keeping only the last
    max_output characters of each stream, so a run that prints gigabytes
    costs the kernel no more memory than that. (returncode, stdout, stderr,
    truncated); after the timeout the process is killed and
    subprocess.TimeoutExpired raised, or RunNotStopped when it has not exited
    KILL_WAIT_SECONDS after the kill. Output is decoded with replacement
    characters: agent output need not be UTF-8."""
    keep = 4 * max_output  # bytes: a UTF-8 character is at most four
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, cwd=cwd, start_new_session=new_session, pass_fds=pass_fds,
    )  # fmt: skip
    streams = (proc.stdout.fileno(), proc.stderr.fileno())
    tails = {fd: bytearray() for fd in streams}
    dropped = dict.fromkeys(streams, False)
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for pipe in (proc.stdout, proc.stderr):
                selector.register(pipe, selectors.EVENT_READ)
            while selector.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                for key, _ in selector.select(left):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    tail = tails[key.fd]
                    tail += chunk
                    if len(tail) > keep:
                        del tail[: len(tail) - keep]
                        dropped[key.fd] = True
        returncode = proc.wait(timeout=max(deadline - time.monotonic(), 0))
    except BaseException as exc:
        # bubblewrap's PID namespace ends with it; the fallback has none, so
        # its whole tree is killed (new_session is only asked for there).
        _stop(proc, exc, tree=new_session)
        raise
    finally:
        proc.stdout.close()
        proc.stderr.close()
    texts = []
    for fd in streams:
        text = tails[fd].decode("utf-8", "replace")
        dropped[fd] = dropped[fd] or len(text) > max_output
        texts.append(text[-max_output:] if len(text) > max_output else text)
    return returncode, texts[0], texts[1], any(dropped.values())


# Files of /proc that show the kernel's own memory layout, keys and modules.
# The owner may read them, and nobody in the sandbox is the kernel's user.
PROC_MASKED = (
    "/proc/iomem",
    "/proc/ioports",
    "/proc/kallsyms",
    "/proc/kcore",
    "/proc/key-users",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/modules",
    "/proc/sched_debug",
    "/proc/slabinfo",
    "/proc/timer_list",
    "/proc/vmallocinfo",
)


def _proc_masks() -> list[str]:
    """bwrap arguments that put /dev/null over each PROC_MASKED file this
    kernel has. One it lacks is left out: bubblewrap cannot make a file in
    /proc to bind over."""
    args = []
    for path in PROC_MASKED:
        if os.path.exists(path):
            args.extend(["--ro-bind", "/dev/null", path])
    return args


def _build_bwrap_args(
    uid: int = 65534,
    gid: int = 65534,
    hostname: str = "sandbox",
    extra_ro_binds: list | None = None,
    extra_tmpfs: list | None = None,
    tmpfs_size: int = TMPFS_SIZE,
) -> list:
    """The bwrap argument list. Every writable mount is a sized tmpfs, so
    agent code cannot fill the machine's memory with file data: /tmp holds
    tmpfs_size, the rest a little; /dev is read-only but for a small
    /dev/shm. The size bounds data, not the number of files: bubblewrap has
    no option for that, and the memory empty files and directories cost is
    bounded only by a run cgroup."""
    small = str(SMALL_TMPFS_SIZE)
    args = [
        _BWRAP_PATH,
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--uid",
        str(uid),
        "--gid",
        str(gid),
        "--hostname",
        hostname,
        "--die-with-parent",
        # No controlling terminal: agent code cannot write to the caller's
        # terminal, change its modes or push keystrokes into it (TIOCSTI).
        "--new-session",
        "--proc",
        "/proc",
        *_proc_masks(),
        # nobody in the sandbox is the kernel's own user outside, and /proc
        # asks who owns a file, not what the process may do: when the kernel
        # runs as root, agent code could otherwise write kernel settings
        # under /proc/sys (the core dump handler among them).
        "--remount-ro",
        "/proc",
        "--dev",
        "/dev",
        "--remount-ro",
        "/dev",
        "--size",
        small,
        "--tmpfs",
        "/dev/shm",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        # x86_64 keeps the ELF interpreter (ld-linux-x86-64.so.2) in /lib64;
        # bind-try so aarch64 targets (no /lib64) are unaffected.
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind",
        "/bin",
        "/bin",
        "--ro-bind",
        "/sbin",
        "/sbin",
        # Two files from /etc, not the tree: the interpreter runs without
        # any of it, ld.so.cache speeds library lookup and localtime gives
        # local time instead of UTC. /opt is not bound: it can hold the
        # kernel itself and other software's data.
        "--ro-bind-try",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--ro-bind-try",
        "/etc/localtime",
        "/etc/localtime",
        "--size",
        str(tmpfs_size),
        "--tmpfs",
        "/tmp",  # nosec B108 - namespace-internal tmpfs, not host /tmp
    ]
    for path in ("/home", "/mnt", "/root", "/var", "/run"):
        args.extend(["--size", small, "--tmpfs", path])
    if extra_ro_binds:
        for src, dst in extra_ro_binds:
            args.extend(["--ro-bind", src, dst])
    if extra_tmpfs:
        for path in extra_tmpfs:
            args.extend(["--size", str(tmpfs_size), "--tmpfs", path])
    # Last: bwrap's own root is a tmpfs as large as half the host's memory,
    # holding the /etc it made for the two files above, and writable by uid
    # nobody. It is remounted read-only; the sized mounts on it stay writable.
    args.extend(["--remount-ro", "/"])
    if not _sizes_tmpfs(_BWRAP_PATH):
        args = _without_sizes(args)
    return args


def _without_sizes(args: list) -> list:
    """args without each "--size N" pair."""
    kept, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg == "--size":
            skip = True
        else:
            kept.append(arg)
    return kept


_SIZES_TMPFS: dict[str, bool] = {}


def _sizes_tmpfs(bwrap: str | None) -> bool:
    """Whether this bwrap takes --size, read once from its --help. 0.7.0
    added it; an older bwrap refuses every run that passes it, so the
    mounts go unsized there, with a warning. If --help cannot be read the
    sizes stay, and a bwrap without them fails loudly, not unsized."""
    if bwrap is None:
        return True
    if bwrap not in _SIZES_TMPFS:
        try:
            out = subprocess.run(
                [bwrap, "--help"], capture_output=True, text=True,
                timeout=PROBE_TIMEOUT, env={"PATH": "/usr/bin:/bin"}, check=False,
            )  # fmt: skip
            sized = out.returncode != 0 or "--size" in out.stdout + out.stderr
        except (OSError, subprocess.TimeoutExpired):
            sized = True
        if not sized:
            logger.warning(
                "%s does not take --size (bubblewrap 0.7.0 or later does): the "
                "sandbox's /tmp, /dev/shm and other tmpfs mounts are unsized, and "
                "a run can fill them up to the host's memory; RLIMIT_FSIZE still "
                "caps each file",
                bwrap,
            )
        _SIZES_TMPFS[bwrap] = sized
    return _SIZES_TMPFS[bwrap]


def _refusal(status_fd: int | None) -> str:
    """Bootstrap code defining _refused(), which reports a refused filter
    through status_fd before the run stops."""
    if status_fd is None:
        return "def _refused():\n    pass\n"
    return (
        "def _refused():\n"
        "    try:\n"
        f"        _os.write({status_fd}, b'0')\n"
        "    except OSError:\n"
        "        pass\n"
    )


def _wrap_python(
    code: str,
    blocked: set,
    seccomp_level: str = "",
    status_fd: int | None = None,
    limits: dict[str, int] | None = None,
) -> str:
    """The program the sandbox runs: the seccomp bootstrap, the import guard,
    then code. The code is compiled by that program, after the bootstrap, so
    code that does not compile fails as code does and not as a sandbox that
    did not start, and a traceback gives the code's own line numbers. With status_fd, the bootstrap writes one byte to it once the
    filter is in place and closes it before any agent code runs, so the
    caller can tell a refused filter from agent code that prints the same
    words and exits 1."""
    from .seccomp import PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER

    program = _level_program(seccomp_level)
    seccomp_bootstrap = ""
    if program is not None:
        # Fail closed: if the filter asked for is not in place, the agent code
        # after this block never runs.
        seccomp_bootstrap = f"""
import ctypes, os as _os
_seccomp_error = None
{_refusal(status_fd)}
try:
    _libc = ctypes.CDLL(None, use_errno=True)
    _libc.prctl({PR_SET_NO_NEW_PRIVS}, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS

    _SF = type('SF', (ctypes.Structure,), {{
        '_fields_': [('c', ctypes.c_ushort), ('jt', ctypes.c_ubyte),
                     ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint)]
    }})
    _FP = type('FP', (ctypes.Structure,), {{
        '_fields_': [('len', ctypes.c_ushort), ('f', ctypes.POINTER(_SF))]
    }})

    _prog = {program!r}
    _a = (_SF * len(_prog))()
    for _i, (_c, _jt, _jf, _k) in enumerate(_prog):
        _a[_i].c, _a[_i].jt, _a[_i].jf, _a[_i].k = _c, _jt, _jf, _k
    _p = _FP(len(_prog), _a)
    if _libc.prctl({PR_SET_SECCOMP}, {SECCOMP_MODE_FILTER}, ctypes.byref(_p), 0, 0) != 0:
        _seccomp_error = _os.strerror(ctypes.get_errno())
except Exception as _e:
    _seccomp_error = f'{{type(_e).__name__}}: {{_e}}'
if _seccomp_error is not None:
    _refused()
    raise SystemExit(
        f'seccomp: the filter was not installed ({{_seccomp_error}}); the code was not run'
    )
"""
        if status_fd is not None:
            seccomp_bootstrap += (
                f"_os.write({status_fd}, b'1')\n_os.close({status_fd})\n"
            )

    if limits:
        # Before anything else; a hard limit already lower is kept. The CPU
        # limit's hard value is CPU_GRACE above its soft one.
        pairs = [
            (name, value, value + (CPU_GRACE if name == "RLIMIT_CPU" else 0))
            for name, value in sorted(limits.items())
        ]
        seccomp_bootstrap = (
            "import resource as _resource\n"
            f"for _name, _soft, _hard in {pairs!r}:\n"
            "    _limit = _resource.getrlimit(getattr(_resource, _name))[1]\n"
            "    if _limit != _resource.RLIM_INFINITY:\n"
            "        _soft, _hard = min(_soft, _limit), min(_hard, _limit)\n"
            "    _resource.setrlimit(getattr(_resource, _name), (_soft, _hard))\n"
        ) + seccomp_bootstrap

    noops = """
def _sanitized_blocked_(*a, **kw):
    raise PermissionError("eval, exec, open, compile and __import__ are not available in the sandbox")
_sanitized_eval_ = _sanitized_exec_ = _sanitized_open_ = _sanitized_blocked_
_sanitized_compile_ = _sanitized___import__ = _sanitized_blocked_
_sanitized___builtins__ = None
"""
    return f"""{seccomp_bootstrap}
import builtins as __b
_old_import = __b.__import__
_blocked = {sorted(blocked)!r}
def _restricted_import(name, *args, **kw):
    base = name.split('.')[0]
    if base in _blocked:
        raise ImportError(f"Module '{{name}}' is blocked")
    return _old_import(name, *args, **kw)
__b.__import__ = _restricted_import
{noops}
exec(__b.compile({code!r}, {AGENT_CODE_NAME!r}, "exec"))
"""


def _resolve_seccomp_nrs(level: str) -> list:
    from .seccomp import (
        DANGEROUS_SYSCALLS,
        NETWORK_SYSCALLS,
        PROCESS_SYSCALLS,
        SYSCALL_NUMBERS,
    )

    if level == "restricted":
        blocked_names = DANGEROUS_SYSCALLS
    elif level == "strict":
        blocked_names = DANGEROUS_SYSCALLS + NETWORK_SYSCALLS + PROCESS_SYSCALLS
    else:
        return []

    nrs = []
    for name in blocked_names:
        if name in SYSCALL_NUMBERS:
            nrs.append(SYSCALL_NUMBERS[name])
    return sorted(set(nrs))


def _level_program(level: str) -> list | None:
    """The filter a level installs on this machine, as (code, jt, jf, k)
    tuples, or None when the level asks for none or the machine has no
    syscall table. For a blocklist level it is the program the bootstrap
    installs: ABI check, x32 refusal on x86_64, then the list."""
    from .seccomp import allowlist_program, current_arch, filter_program, level_rules

    here = current_arch()
    if here is None:
        return None
    if level == "allowlist":
        return allowlist_program(here[1], here[2])
    nrs = _resolve_seccomp_nrs(level)
    if not nrs:
        return None
    return filter_program(nrs, here[1], **level_rules(level, here[2]))


# The file name a traceback gives for agent code.
AGENT_CODE_NAME = "<agent code>"

# The error a result carries when a filter was asked for and not installed.
SECCOMP_NOT_INSTALLED = "seccomp_not_installed"
# The error when the run never reached the bootstrap that installs it:
# bubblewrap or Python could not start.
SANDBOX_NOT_STARTED = "sandbox_not_started"
# The error when a run with a filter ended on SIGSYS, the signal a filter
# kills with. bubblewrap reports its child's signal as 128 plus the number.
SECCOMP_KILLED = "seccomp_killed"
_SIGSYS_EXITS = (-signal.SIGSYS, 128 + signal.SIGSYS)
# The error when a run ended on SIGXCPU, the signal a process gets at its
# CPU time limit.
CPU_LIMIT = "cpu_limit"
_SIGXCPU_EXITS = (-signal.SIGXCPU, 128 + signal.SIGXCPU)
# The errors a run cgroup adds: it could not be made, the run could not join
# it (the code was not run either way), or the kernel killed a process of the
# run at the group's memory limit.
CGROUP_UNAVAILABLE = "cgroup_unavailable"
CGROUP_NOT_JOINED = "cgroup_not_joined"
OUT_OF_MEMORY = "out_of_memory"


def _run_error(
    filter_error: str,
    pipe: tuple[int, int] | None,
    exit_code: int,
    group: run_cgroup.Outcome | None = None,
) -> str:
    """The result's error once the run is over: that it never joined its
    cgroup, what the bootstrap reported, OUT_OF_MEMORY when the kernel killed
    a process at the group's memory limit, SECCOMP_KILLED when a filter was
    in place and the run ended on SIGSYS, or CPU_LIMIT when it ended on
    SIGXCPU."""
    if group is not None and not group.joined:
        return CGROUP_NOT_JOINED
    if filter_error:
        return filter_error
    if group is not None and not group.started:
        return SANDBOX_NOT_STARTED
    if group is not None and group.oom_kills:
        return OUT_OF_MEMORY
    if pipe is not None and exit_code in _SIGSYS_EXITS:
        return SECCOMP_KILLED
    if exit_code in _SIGXCPU_EXITS:
        return CPU_LIMIT
    return ""


def _filter_pipe(seccomp_level: str) -> tuple[int, int] | None:
    """A pipe for the bootstrap to report through, when a filter will be built."""
    if _level_program(seccomp_level) is None:
        return None
    return os.pipe()


def _filter_error(pipe: tuple[int, int] | None) -> str:
    """The result's error from what the bootstrap reported: "" when the
    filter is in place or none was asked for, SECCOMP_NOT_INSTALLED when it
    said the filter was refused, SANDBOX_NOT_STARTED when it never reported.
    Read once the run is over, with the write end closed here. The read does
    not wait: a process that holds the write end and has not reported is a
    run that never started."""
    if pipe is None:
        return ""
    read_end, write_end = pipe
    os.close(write_end)
    try:
        os.set_blocking(read_end, False)
        try:
            status = os.read(read_end, 1)
        except BlockingIOError:
            status = b""
    finally:
        os.close(read_end)
    if status == b"1":
        return ""
    return SECCOMP_NOT_INSTALLED if status == b"0" else SANDBOX_NOT_STARTED


# -- kernel modules on untrusted input (run_module) -----------------------------------

# What one run_module run may take. A caller may lower each; none can be raised.
MODULE_LIMITS = {
    "timeout": 20,  # seconds of wall time; also RLIMIT_CPU
    "memory": 512 << 20,  # RLIMIT_AS, bytes of address space; memory.max
    "tmpfs": 16 << 20,  # /tmp, and the largest file written (RLIMIT_FSIZE)
    "input": 32 << 20,  # bytes on standard input
    "output": 8 << 20,  # bytes of the JSON document on standard output
}
MODULE_MAX_STDERR = 2 << 10  # bytes of standard error read, never logged
MODULE_PROCESSES = 16  # RLIMIT_NPROC; pids.max with a run cgroup
MODULE_OPEN_FILES = 64  # RLIMIT_NOFILE
# The allowlist level: only the calls it names; any other kills the run.
MODULE_SECCOMP_LEVEL = "allowlist"
MODULE_MAX_INT_DIGITS = 20  # digits of one integer in the document
MODULE_MAX_NUMBER = 64  # characters of one other number in the document
# Where the bound package's parent is inside the sandbox.
MODULE_ROOT = "/ngari"
# The package run_module binds by default: core/kernel/intake.
INTAKE_PACKAGE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "intake"
)

# The reasons a run_module run fails, each a fixed word. Nothing the module
# writes is ever part of one.
MODULE_TIMEOUT = "timeout"
MODULE_KILLED = "killed"
MODULE_NOT_STOPPED = "not_stopped"
MODULE_TOO_LARGE = "too_large"
MODULE_BAD_EXIT = "bad_exit"
MODULE_BAD_OUTPUT = "bad_output"
MODULE_REASONS = (
    "sandbox_unavailable",
    SANDBOX_NOT_STARTED,
    SECCOMP_NOT_INSTALLED,
    SECCOMP_KILLED,
    CPU_LIMIT,
    CGROUP_UNAVAILABLE,
    CGROUP_NOT_JOINED,
    OUT_OF_MEMORY,
    MODULE_TIMEOUT,
    MODULE_KILLED,
    MODULE_NOT_STOPPED,
    MODULE_TOO_LARGE,
    MODULE_BAD_EXIT,
    MODULE_BAD_OUTPUT,
)
_KILLED_EXITS = (-signal.SIGKILL, 128 + signal.SIGKILL)
_NAME = re.compile(r"[a-z_][a-z0-9_]*")
_ARG = re.compile(r"[a-z0-9_]{1,32}")


class ModuleResult:
    """What run_module gives back: ok and the parsed JSON document as output,
    or ok False, output None and reason, one of MODULE_REASONS. It holds no
    text from the module's standard error."""

    __slots__ = ("elapsed_seconds", "ok", "output", "reason")

    def __init__(self, ok: bool, output: Any = None, reason: str = "",
                 elapsed_seconds: float = 0.0):  # fmt: skip
        self.ok = ok
        self.output = output
        self.reason = reason
        self.elapsed_seconds = elapsed_seconds


def _module_limits(limits: dict | None) -> dict[str, int]:
    """MODULE_LIMITS with the caller's lower values. ValueError for a name
    that is not a limit, or a value that is not a whole number from 1 to
    the default."""
    merged = dict(MODULE_LIMITS)
    for name, value in (limits or {}).items():
        if name not in MODULE_LIMITS:
            raise ValueError(f"{name!r} is not one of {sorted(MODULE_LIMITS)}")
        if (isinstance(value, bool) or not isinstance(value, int)
                or not 1 <= value <= MODULE_LIMITS[name]):  # fmt: skip
            raise ValueError(
                f"{name} must be a whole number from 1 to {MODULE_LIMITS[name]}"
            )
        merged[name] = value
    return merged


def _module_code(module: str, args: tuple) -> str:
    """The program that runs module as __main__ with args as sys.argv[1:],
    from the bound package under MODULE_ROOT."""
    return (
        "import sys\n"
        f"sys.path.insert(0, {MODULE_ROOT!r})\n"
        f"sys.argv = [{module!r}, *{list(args)!r}]\n"
        "import runpy\n"
        f"runpy.run_module({module!r}, run_name='__main__', alter_sys=True)\n"
    )


class _TooLarge(Exception):
    """Standard output went over its cap; the run was killed."""


def _run_piped(cmd: list, *, data: bytes, timeout: float, env: dict, cwd: str,
               max_stdout: int, pass_fds=()) -> tuple[int, bytes, bytes]:  # fmt: skip
    """Run cmd with data on its standard input through a pipe, and read its
    output while it runs: all of standard output up to max_stdout bytes,
    and the last MODULE_MAX_STDERR bytes of standard error. (returncode,
    stdout, stderr). More standard output kills the run and raises
    _TooLarge; after the timeout the run is killed and
    subprocess.TimeoutExpired raised."""
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, cwd=cwd, pass_fds=pass_fds,
    )  # fmt: skip
    out, err = bytearray(), bytearray()
    view, sent = memoryview(data), 0
    deadline = time.monotonic() + timeout
    try:
        os.set_blocking(proc.stdin.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            selector.register(proc.stderr, selectors.EVENT_READ)
            selector.register(proc.stdin, selectors.EVENT_WRITE)
            while selector.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                for key, _ in selector.select(left):
                    if key.fileobj is proc.stdin:
                        try:
                            sent += os.write(key.fd, view[sent : sent + 65536])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            sent = len(data)  # it stopped reading; it says why
                        if sent >= len(data):
                            selector.unregister(proc.stdin)
                            proc.stdin.close()
                        continue
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    elif key.fileobj is proc.stdout:
                        out += chunk
                        if len(out) > max_stdout:
                            raise _TooLarge
                    else:
                        err += chunk
                        del err[: max(len(err) - MODULE_MAX_STDERR, 0)]
        returncode = proc.wait(timeout=max(deadline - time.monotonic(), 0))
    except BaseException as exc:
        _stop(proc, exc)
        raise
    finally:
        view.release()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            with contextlib.suppress(OSError):
                pipe.close()
    return returncode, bytes(out), bytes(err)


def _refuse_constant(name: str):
    raise ValueError("not JSON")


def _unique(pairs: list) -> dict:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("a key is repeated")
    return dict(pairs)


def _integer(digits: str) -> int:
    # Checked before int() reads it: a long integer costs time to read.
    if len(digits.lstrip("-")) > MODULE_MAX_INT_DIGITS:
        raise ValueError("an integer is too long")
    return int(digits)


def _real(digits: str) -> float:
    if len(digits) > MODULE_MAX_NUMBER:
        raise ValueError("a number is too long")
    return float(digits)


def _module_output(stdout: bytes) -> Any:
    """The one JSON document stdout holds. ValueError when it is not UTF-8,
    not one document, repeats a key, holds NaN or an infinity, an integer
    of more than MODULE_MAX_INT_DIGITS digits or another number of more
    than MODULE_MAX_NUMBER characters, or nests too deep for the parser."""
    try:
        return json.loads(
            stdout.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_refuse_constant,
            parse_int=_integer,
            parse_float=_real,
        )
    except RecursionError as exc:  # a UnicodeDecodeError is a ValueError
        raise ValueError("not JSON") from exc


def _module_reason(group_error: str, exit_code: int, stderr: bytes) -> str:
    """The reason a run that ended on its own failed, or "": what the
    sandbox found first, then a kill, then the exit code. Standard error
    only tells a module out of memory from other failures."""
    if group_error:
        return group_error
    if exit_code in _KILLED_EXITS:
        return MODULE_KILLED
    if exit_code != 0:
        return OUT_OF_MEMORY if b"MemoryError" in stderr else MODULE_BAD_EXIT
    return ""


# What a run may be given beyond its code (execute_python): descriptors it
# inherits, environment variables, and files bound read-only under
# EXTRA_ROOT. The gateway's client uses all three (docs/SANDBOX.md).
EXTRA_ROOT = "/ngari/"
MAX_INHERITED = 8
MAX_ENV_VALUE = 4096
_ENV_NAME = re.compile(r"NGARI_[A-Z0-9_]{1,64}", re.ASCII)
ENV_PATH = "PYTHONPATH"


def _run_extras(
    inherit_fds, env, bind_files
) -> tuple[tuple[int, ...], dict[str, str], list[tuple[str, str]]]:
    """The descriptors, environment and file binds of one run, checked:
    ValueError for a descriptor that is not a whole number from 3 up (the
    run's own 0, 1 and 2 are not given away) or is named twice, more than
    MAX_INHERITED of them, a variable that is not `NGARI_` and capitals or
    PYTHONPATH, a value that is not text of at most MAX_ENV_VALUE characters
    with no NUL, and a bind whose destination is not an absolute path under
    EXTRA_ROOT without `..` or whose source is not an absolute path."""
    fds = tuple(inherit_fds)
    if (
        len(fds) > MAX_INHERITED
        or len(set(fds)) != len(fds)
        or any(type(fd) is not int or fd < 3 for fd in fds)
    ):
        raise ValueError("inherit_fds are whole numbers from 3, each once")
    variables = dict(env or {})
    for name, value in variables.items():
        if not (
            isinstance(name, str)
            and (_ENV_NAME.fullmatch(name) or name == ENV_PATH)
            and isinstance(value, str)
            and len(value) <= MAX_ENV_VALUE
            and "\0" not in value
        ):
            raise ValueError("env names NGARI_ variables or PYTHONPATH, with text")
    binds = []
    for source, target in bind_files:
        if not (
            isinstance(source, str)
            and os.path.isabs(source)
            and "\0" not in source
            and isinstance(target, str)
            and target.startswith(EXTRA_ROOT)
            and ".." not in target.split("/")
            and "\0" not in target
        ):
            raise ValueError("a bound file goes to an absolute path under /ngari/")
        binds.append((source, target))
    return fds, variables, binds


class BwrapSandbox:
    """Linux namespace sandbox using bubblewrap for agent code execution."""

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        max_output: int = MAX_OUTPUT,
        require_bwrap: bool | None = None,
        extra_ro_binds: list[tuple[str, str]] | None = None,
        memory_limit: int = MEMORY_LIMIT,
        tmpfs_size: int = TMPFS_SIZE,
        max_processes: int = MAX_PROCESSES,
        cpu_seconds: int | None = None,
        cgroup: str | None = None,
    ):
        """extra_ro_binds: (host path, sandbox path) pairs bound read-only,
        for agent code that needs a host directory such as a dataset. nobody
        in the sandbox is the kernel's own user outside, so agent code reads
        any file there the kernel's user can, whatever its mode says.
        memory_limit (bytes of address space per process), tmpfs_size (bytes
        of /tmp, and of the largest file) and max_processes bound one run.
        cpu_seconds is the CPU time one process may use; None is the run's
        timeout times the CPUs the kernel may use, the most a process could
        use before the timeout. cgroup is a cgroup v2 group the kernel may
        create children in (default: NGARI_SANDBOX_CGROUP); with one, each run
        gets its own group, memory_limit and max_processes bound the run as a
        whole, and a run that cannot have its group is refused."""
        if cpu_seconds is not None and (
            isinstance(cpu_seconds, bool)
            or not isinstance(cpu_seconds, int)
            or cpu_seconds < 1
        ):
            raise ValueError("cpu_seconds must be a whole number of seconds, 1 or more")
        self.cpu_seconds = cpu_seconds
        self.cgroup = cgroup if cgroup is not None else run_cgroup.configured()
        self._group_limits = {"memory_max": memory_limit, "pids_max": max_processes}
        if self.cgroup is not None:
            why = run_cgroup.problem(self.cgroup)
            if why is not None:
                logger.error(
                    "Agent code will not run: %s names a cgroup that cannot be "
                    "used (%s)",
                    run_cgroup.CGROUP_ENV,
                    why,
                )
        self.timeout = timeout
        self.max_output = max_output
        self.tmpfs_size = tmpfs_size
        self.limits = {
            "RLIMIT_AS": memory_limit,
            "RLIMIT_FSIZE": tmpfs_size,
            "RLIMIT_NPROC": max_processes,
            "RLIMIT_NOFILE": MAX_OPEN_FILES,
        }
        self.extra_ro_binds = list(extra_ro_binds or [])
        self.air_gap = air_gap_enabled()
        # The fallback runs agent code in a plain subprocess with the host's
        # network, the one kernel path with egress. Under the air gap it needs
        # an explicit require_bwrap=False.
        self.require_bwrap = (
            os.environ.get(REQUIRE_BWRAP_ENV) == "1" or self.air_gap
            if require_bwrap is None
            else require_bwrap
        )
        if not _has_bwrap():
            if self.require_bwrap:
                logger.error(
                    "bubblewrap (bwrap) not found and %s=1 or air-gap mode is on: "
                    "agent code will not run (install bubblewrap, or set %s=0)",
                    REQUIRE_BWRAP_ENV,
                    AIR_GAP_ENV,
                )
            else:
                logger.warning(
                    "bubblewrap (bwrap) not found; agent code will run in a plain subprocess"
                )
                if self.air_gap:
                    logger.warning(
                        "air gap is on and bubblewrap is not available; agent code "
                        "runs with the host's network because require_bwrap=False "
                        "was passed"
                    )

    def _run_limits(self, timeout: float) -> dict[str, int]:
        """The limits for one run: the fixed ones and the CPU time, which
        follows the run's timeout unless cpu_seconds was given."""
        cpu = self.cpu_seconds
        if cpu is None:
            cpu = math.ceil(timeout) * len(os.sched_getaffinity(0))
        return {**self.limits, "RLIMIT_CPU": max(cpu, 1)}

    def _group(self) -> run_cgroup.RunGroup | None:
        """A cgroup for one run, or None when none is configured.
        CgroupError when one is configured and cannot be made."""
        if self.cgroup is None:
            return None
        return run_cgroup.RunGroup(self.cgroup, **self._group_limits)

    @staticmethod
    def _refuse_cgroup(start: float, why: Exception) -> SandboxResult:
        return SandboxResult(
            stderr=f"The run's cgroup could not be made ({why}); the code was not run",
            exit_code=-1,
            elapsed_seconds=time.monotonic() - start,
            error=CGROUP_UNAVAILABLE,
        )

    def _refuse(self, start: float, extras: bool = False) -> SandboxResult:
        reason = (
            "bubblewrap is not available and the run was given descriptors, "
            "variables or files that only a sandbox may take"
            if extras
            else "bubblewrap is not available and "
            f"{REQUIRE_BWRAP_ENV}=1 or air-gap mode is on"
        )
        return SandboxResult(
            stderr=f"{reason}; the code was not run",
            exit_code=-1,
            elapsed_seconds=time.monotonic() - start,
            error="sandbox_unavailable",
        )

    def execute_python(
        self,
        code: str,
        timeout: int | None = None,
        seccomp_level: str | None = None,
        *,
        inherit_fds=(),
        env: dict | None = None,
        bind_files=(),
    ) -> SandboxResult:
        """Run code and give its result. inherit_fds are descriptors of the
        caller that the run inherits under the same numbers and that stay the
        caller's to close; env adds `NGARI_` variables and PYTHONPATH to the
        run's environment; bind_files are (host file, path under /ngari/)
        pairs bound read-only. All three need bubblewrap: without it the run
        is refused (`sandbox_unavailable`), since a descriptor or a file
        handed to a plain subprocess would reach the host's network and
        files. A seccomp_level or an argument that is not valid raises
        ValueError before anything runs."""
        start = time.monotonic()
        fds, variables, binds = _run_extras(inherit_fds, env, bind_files)
        extras = bool(fds or variables or binds)
        if seccomp_level is None:
            seccomp_level = DEFAULT_SECCOMP_LEVEL
        if seccomp_level not in SECCOMP_LEVELS:
            # "Strict" or " strict" would otherwise run with no filter at all.
            raise ValueError(
                f"seccomp_level {seccomp_level!r} is not one of {SECCOMP_LEVELS}"
            )
        if not _has_bwrap():
            if self.require_bwrap or extras:
                return self._refuse(start, extras and not self.require_bwrap)
            return self._fallback_subprocess(
                code, timeout or self.timeout, start, seccomp_level=seccomp_level
            )

        sanitized = _sanitize_code(code)
        effective_timeout = timeout or self.timeout
        bwrap_args = _build_bwrap_args(
            extra_ro_binds=[*self.extra_ro_binds, *binds], tmpfs_size=self.tmpfs_size
        )

        try:
            group = self._group()
        except run_cgroup.CgroupError as exc:
            return self._refuse_cgroup(start, exc)
        try:
            # Made inside the try, so every way out closes it.
            pipe = _filter_pipe(seccomp_level)
            outcome = None
            try:
                wrapped = _wrap_python(
                    sanitized, BLOCKED_MODULES, seccomp_level=seccomp_level,
                    status_fd=pipe[1] if pipe else None,
                    limits=self._run_limits(effective_timeout),
                )  # fmt: skip
                cmd = bwrap_args + ["python3", "-c", wrapped]
                held = (*fds, *(pipe[1:] if pipe else ()))
                if group is not None:
                    cmd, held = group.command(cmd), (*held, *group.pass_fds)
                code_, stdout, stderr, truncated = _run_capped(
                    cmd,
                    timeout=effective_timeout,
                    env={
                        "PATH": "/usr/bin:/bin",
                        "HOME": "/tmp",  # nosec B108 - sandboxed HOME on namespace tmpfs
                        **variables,
                    },
                    cwd="/tmp",  # nosec B108 - sandboxed process cwd on its own tmpfs
                    max_output=self.max_output,
                    pass_fds=held,
                )
            finally:
                try:
                    if group is not None:
                        outcome = group.finish()
                finally:
                    error = _filter_error(pipe)
            if outcome is not None and outcome.joined and not outcome.started:
                raise FileNotFoundError(bwrap_args[0])
            return SandboxResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=code_,
                elapsed_seconds=time.monotonic() - start,
                truncated=truncated,
                error=_run_error(error, pipe, code_, outcome),
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                stderr=f"Execution timed out after {effective_timeout}s",
                exit_code=-1,
                elapsed_seconds=effective_timeout,
                error=f"timeout:{effective_timeout}s",
            )
        except FileNotFoundError:
            if self.require_bwrap or extras:
                return self._refuse(start, extras and not self.require_bwrap)
            return self._fallback_subprocess(
                code, effective_timeout, start, seccomp_level=seccomp_level
            )
        except Exception as e:  # noqa: BLE001 - sandbox boundary: the result carries it
            elapsed = time.monotonic() - start
            return SandboxResult(
                stderr=f"Sandbox error: {e}",
                exit_code=-1,
                elapsed_seconds=elapsed,
                error=str(e),
            )
        finally:
            # Whatever stopped the run, its group goes, with the descriptors
            # it holds.
            if group is not None:
                group.finish()

    def run_module(
        self,
        module: str,
        data: bytes,
        limits: dict | None = None,
        *,
        args: tuple = (),
        package: str | None = None,
    ) -> ModuleResult:
        """Run a kernel module on untrusted input: module (a dotted name in
        package, which defaults to INTAKE_PACKAGE) runs as __main__ in
        bubblewrap under the allowlist seccomp profile, with data on its
        standard input through a pipe and args, fixed words, as sys.argv[1:].
        The package directory is the only host path bound beyond the system
        ones, read-only. Its standard output must be one JSON document of
        at most limits["output"] bytes, which is returned parsed.

        This is kernel code, so it is not renamed as agent code is. The
        sandbox's own extra_ro_binds are not bound. Every failure gives
        ok False and a fixed reason word; there is no run without
        bubblewrap. limits lowers MODULE_LIMITS. ValueError for a module
        name, an argument or a limit that is refused; TypeError when data
        is not bytes."""
        start = time.monotonic()
        package = os.path.abspath(package or INTAKE_PACKAGE)
        name = os.path.basename(package)
        parts = module.split(".") if isinstance(module, str) else []
        if (len(parts) < 2 or parts[0] != name
                or not all(_NAME.fullmatch(part) for part in parts)):  # fmt: skip
            raise ValueError("module must be a dotted name inside the package")
        args = tuple(args)
        if not all(isinstance(arg, str) and _ARG.fullmatch(arg) for arg in args):
            raise ValueError("each argument must be a word of a-z, 0-9 and _")
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        cap = _module_limits(limits)

        def failed(reason: str) -> ModuleResult:
            return ModuleResult(
                False, reason=reason, elapsed_seconds=time.monotonic() - start
            )

        if len(data) > cap["input"]:
            return failed(MODULE_TOO_LARGE)
        if not _has_bwrap():
            return failed("sandbox_unavailable")
        if _level_program(MODULE_SECCOMP_LEVEL) is None:
            return failed(SECCOMP_NOT_INSTALLED)  # no filter for this machine
        bwrap_args = _build_bwrap_args(
            extra_ro_binds=[(package, f"{MODULE_ROOT}/{name}")], tmpfs_size=cap["tmpfs"]
        )
        rlimits = {
            "RLIMIT_AS": cap["memory"],
            "RLIMIT_FSIZE": cap["tmpfs"],
            "RLIMIT_NPROC": MODULE_PROCESSES,
            "RLIMIT_NOFILE": MODULE_OPEN_FILES,
            "RLIMIT_CPU": cap["timeout"],
        }
        group = None
        try:
            if self.cgroup is not None:
                group = run_cgroup.RunGroup(
                    self.cgroup, memory_max=cap["memory"], pids_max=MODULE_PROCESSES
                )
        except run_cgroup.CgroupError:
            return failed(CGROUP_UNAVAILABLE)
        try:
            pipe = _filter_pipe(MODULE_SECCOMP_LEVEL)
            outcome = None
            try:
                wrapped = _wrap_python(
                    _module_code(module, args), set(), seccomp_level=MODULE_SECCOMP_LEVEL,
                    status_fd=pipe[1], limits=rlimits,
                )  # fmt: skip
                # -I: no environment or user site; -S: no site module and
                # no .pth files; -B: no bytecode written.
                cmd = bwrap_args + ["python3", "-I", "-S", "-B", "-c", wrapped]
                fds = pipe[1:]
                if group is not None:
                    cmd, fds = group.command(cmd), (*fds, *group.pass_fds)
                code_, stdout, stderr = _run_piped(
                    cmd,
                    data=data,
                    timeout=cap["timeout"],
                    env={"PATH": "/usr/bin:/bin", "HOME": "/tmp"},  # nosec B108 - sandboxed HOME on namespace tmpfs
                    cwd="/tmp",  # nosec B108 - sandboxed process cwd on its own tmpfs
                    max_stdout=cap["output"],
                    pass_fds=fds,
                )
            finally:
                try:
                    if group is not None:
                        outcome = group.finish()
                finally:
                    error = _filter_error(pipe)
            if outcome is not None and outcome.joined and not outcome.started:
                return failed("sandbox_unavailable")
            reason = _module_reason(
                _run_error(error, pipe, code_, outcome), code_, stderr
            )
            if reason:
                return failed(reason)
            try:
                output = _module_output(stdout)
            except ValueError:
                return failed(MODULE_BAD_OUTPUT)
            return ModuleResult(True, output, elapsed_seconds=time.monotonic() - start)
        except subprocess.TimeoutExpired:
            return failed(MODULE_TIMEOUT)
        except _TooLarge:
            return failed(MODULE_TOO_LARGE)
        except RunNotStopped:
            return failed(MODULE_NOT_STOPPED)
        except FileNotFoundError:
            return failed("sandbox_unavailable")
        except Exception:  # noqa: BLE001 - sandbox boundary: a fixed reason, no text
            return failed(SANDBOX_NOT_STARTED)
        finally:
            if group is not None:
                group.finish()

    def _fallback_subprocess(
        self, code: str, timeout: int, start: float, seccomp_level: str = ""
    ) -> SandboxResult:
        sanitized = _sanitize_code(code)
        workdir = None
        try:
            group = self._group()
        except run_cgroup.CgroupError as exc:
            return self._refuse_cgroup(start, exc)
        try:
            # A private working directory and -I (no current directory on
            # sys.path): from host /tmp, a ctypes.py anyone planted there
            # would run as the kernel's user before the filter is in place.
            workdir = tempfile.mkdtemp(prefix="ngari-sandbox-")
            # Made inside the try, so every way out closes it.
            pipe = _filter_pipe(seccomp_level)
            outcome = None
            try:
                wrapped = _wrap_python(
                    sanitized, BLOCKED_MODULES, seccomp_level=seccomp_level,
                    status_fd=pipe[1] if pipe else None,
                    limits=self._run_limits(timeout),
                )  # fmt: skip
                cmd = [sys.executable, "-I", "-c", wrapped]
                fds = pipe[1:] if pipe else ()
                if group is not None:
                    cmd, fds = group.command(cmd), (*fds, *group.pass_fds)
                code_, stdout, stderr, truncated = _run_capped(
                    cmd,
                    timeout=timeout,
                    env={},
                    cwd=workdir,
                    max_output=self.max_output,
                    new_session=True,  # no controlling terminal
                    pass_fds=fds,
                )
            finally:
                try:
                    if group is not None:
                        outcome = group.finish()
                finally:
                    error = _filter_error(pipe)
            return SandboxResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=code_,
                elapsed_seconds=time.monotonic() - start,
                truncated=truncated,
                error=_run_error(error, pipe, code_, outcome),
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                stderr=f"Execution timed out after {timeout}s",
                exit_code=-1,
                elapsed_seconds=timeout,
                error=f"timeout:{timeout}s",
            )
        except Exception as e:  # noqa: BLE001 - sandbox boundary: the result carries it
            elapsed = time.monotonic() - start
            return SandboxResult(
                stderr=str(e),
                exit_code=-1,
                elapsed_seconds=elapsed,
                error=str(e),
            )
        finally:
            # Whatever stopped the run, its group and its directory go. The
            # group first: it holds descriptors, and with none to spare the
            # tree cannot be walked; an empty directory needs none.
            if group is not None:
                group.finish()
            if workdir is not None:
                shutil.rmtree(workdir, ignore_errors=True)
                with contextlib.suppress(OSError):
                    os.rmdir(workdir)

    _SECCOMP_PROBE = (
        "import socket\n"
        "try:\n"
        "    socket.socket().close()\n"
        "    print('open')\n"
        "except PermissionError:\n"
        "    print('blocked')\n"
    )

    def probe_seccomp(self) -> dict:
        """Run a socket() call under the strict profile, the way agent code
        runs. EPERM means a filter was installed; a filter that cannot be
        installed stops the run, and its reason is reported here."""
        from .seccomp import current_arch

        here = current_arch()
        if here is None:
            return {"ok": False, "error": f"no syscall table for {platform.machine()}"}
        result = self.execute_python(
            self._SECCOMP_PROBE, timeout=10, seccomp_level="strict"
        )
        if result.error and result.error != SECCOMP_NOT_INSTALLED:
            return {"ok": False, "error": result.error}
        if result.stdout.strip() == "blocked":
            return {"ok": True, "error": "", "arch": here[0]}
        detail = result.stdout.strip() or result.stderr.strip()[-200:] or "no output"
        return {"ok": False, "error": f"filter not in effect ({detail})"}

    def batch_execute(self, code_snippets: list, timeout: int | None = None) -> list:
        return [self.execute_python(code, timeout) for code in code_snippets]

    def get_capabilities(self) -> dict:
        from .seccomp import (
            DANGEROUS_SYSCALLS,
            NETWORK_SYSCALLS,
            PROCESS_SYSCALLS,
            get_profile,
        )

        allowed = get_profile("allowlist")["allowed_syscalls"]
        probe = probe_bwrap(self.extra_ro_binds)
        works = probe["ok"]
        seccomp_probe = self.probe_seccomp()
        cgroup_probe = run_cgroup.probe(self.cgroup)
        if works:
            kind = "bubblewrap"
        elif _has_bwrap():
            kind = "bubblewrap-not-working"
        else:
            kind = "unavailable" if self.require_bwrap else "subprocess-fallback"
        caps = {
            "sandbox": kind,
            "require_bwrap": self.require_bwrap,
            "air_gap": self.air_gap,
            "bwrap_probe": probe,
            "namespace_isolation": works,
            "network_isolation": works,
            "filesystem_isolation": works,
            "process_isolation": works,
            "user_isolation": works,
            # The writable mounts have sizes: bubblewrap 0.7.0 or later.
            "tmpfs_sized": works and _sizes_tmpfs(_BWRAP_PATH),
            "seccomp_enabled": seccomp_probe["ok"],
            "seccomp_probe": seccomp_probe,
            # Whether a run gets a cgroup of its own, from a real one.
            "cgroup_limits": cgroup_probe["ok"],
            "cgroup_probe": cgroup_probe,
            "seccomp_profiles": {
                "allowlist": {
                    "syscalls_allowed": allowed,
                    "count": len(allowed),
                    "clone_threads_only": True,
                    "default_action": "kill_process",
                },
                "restricted": {
                    "syscalls_blocked": DANGEROUS_SYSCALLS,
                    "count": len(DANGEROUS_SYSCALLS),
                },
                "strict": {
                    "syscalls_blocked": DANGEROUS_SYSCALLS
                    + NETWORK_SYSCALLS
                    + PROCESS_SYSCALLS,
                    "count": len(
                        DANGEROUS_SYSCALLS + NETWORK_SYSCALLS + PROCESS_SYSCALLS
                    ),
                },
            },
        }
        if works:
            caps["uid"] = 65534
            caps["gid"] = 65534
        return caps


_sandboxes: dict[int, BwrapSandbox] = {}


def get_sandbox(timeout: int = DEFAULT_TIMEOUT) -> BwrapSandbox:
    """A shared sandbox with this timeout. Callers asking for the same
    timeout share one; a different timeout gets its own, so one caller's
    choice never changes another's."""
    if timeout not in _sandboxes:
        _sandboxes[timeout] = BwrapSandbox(timeout=timeout)
    return _sandboxes[timeout]
