"""
Seccomp-bpf profile generator for agent code execution sandbox.

Generates Berkeley Packet Filter (BPF) bytecode for seccomp(2) syscall filtering.
Compatible with Linux kernel seccomp() and bubblewrap --seccomp FD.

Architecture:
    generate_bpf_bytes(blocked_nrs, arch) -> bytes  (raw sock_filter instructions)
    filter_program(blocked_nrs, arch) -> list       (the same, as (code, jt, jf, k))
    allowlist_program(arch, numbers) -> list        (the allowlist level's filter)
    get_profile(name) -> dict                       (JSON documentation)

The sandbox installs filter_program()'s or allowlist_program()'s output in
front of agent code, so each kind of filter has one builder.
"""

import json
import platform
import struct

# Seccomp return values
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_KILL_THREAD = 0x00000000
SECCOMP_RET_TRAP = 0x00030000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_TRACE = 0x7FF00000
SECCOMP_RET_LOG = 0x7FFC0000
SECCOMP_RET_ALLOW = 0x7FFF0000

# BPF opcodes
BPF_LD = 0x00
BPF_LDX = 0x01
BPF_JMP = 0x05
BPF_RET = 0x06

BPF_W = 0x00
BPF_ABS = 0x20

BPF_JEQ = 0x10
BPF_JGT = 0x20
BPF_JGE = 0x30
BPF_JSET = 0x40

# prctl(2) options
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_MODE_FILTER = 2

# seccomp_data offsets (the same on every architecture)
OFFSET_NR = 0  # offsetof(struct seccomp_data, nr) = 0
OFFSET_ARCH = 4  # offsetof(struct seccomp_data, arch) = 4
OFFSET_ARG0 = 16  # offsetof(struct seccomp_data, args[0]); low 32 bits, little-endian
ENOSYS = 38
# CLONE_NEWTIME, NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID and NEWNET:
# all in the low 32 bits of clone's flags.
CLONE_NAMESPACE_FLAGS = 0x7E020080

ARCH_AARCH64 = 0xC00000B7  # AUDIT_ARCH_AARCH64 (little-endian)

# sock_filter struct: struct.pack('HBBI', code, jt, jf, k)
_FILTER_FMT = "HBBI"


def _bpf_stmt(code: int, k: int) -> bytes:
    """BPF statement: no jump."""
    return struct.pack(_FILTER_FMT, code & 0xFFFF, 0, 0, k & 0xFFFFFFFF)


def _bpf_jump(code: int, k: int, jt: int, jf: int) -> bytes:
    """BPF jump instruction."""
    return struct.pack(_FILTER_FMT, code & 0xFFFF, jt & 0xFF, jf & 0xFF, k & 0xFFFFFFFF)


def _validate_arch(arch_val: int) -> bytes:
    """BPF that kills a process making a syscall through another ABI. Three
    instructions; a match jumps over the one KILL, to the next block."""
    insns = b""
    insns += _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH)
    insns += _bpf_jump(BPF_JMP | BPF_JEQ, arch_val, 1, 0)
    insns += _bpf_stmt(BPF_RET, SECCOMP_RET_KILL_PROCESS)
    if arch_val == ARCH_X86_64:
        # x32 syscalls share AUDIT_ARCH_X86_64 and set bit 30 in nr.
        insns += _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR)
        insns += _bpf_jump(BPF_JMP | BPF_JGE, X32_SYSCALL_BIT, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ERRNO | 1)
    return insns


def _build_blocklist_filter(
    blocked_nrs: list[int], enosys_nrs=(), clone_nr: int | None = None
) -> bytes:
    """BPF that answers each blocked syscall with EPERM and each enosys one
    with ENOSYS, by linear comparison:

        JEQ nr, jt=0, jf=1   (a match falls through to the RET; else skip it)
        RET ERRNO|EPERM

    With clone_nr, clone itself is let through unless its flags ask for a new
    namespace (CLONE_NAMESPACE_FLAGS), which gets EPERM. Everything else is
    allowed."""
    insns = _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR)
    for nr in sorted(set(blocked_nrs)):
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, nr, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ERRNO | 1)  # EPERM = 1
    for nr in sorted(set(enosys_nrs) - set(blocked_nrs)):
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, nr, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ERRNO | ENOSYS)
    if clone_nr is not None and clone_nr not in blocked_nrs:
        # Not clone: jump over the next three to ALLOW. clone: load its flags
        # and refuse any namespace bit.
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, clone_nr, 0, 3)
        insns += _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0)
        insns += _bpf_jump(BPF_JMP | BPF_JSET, CLONE_NAMESPACE_FLAGS, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ERRNO | 1)
    insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW)
    return insns


def generate_bpf_bytes(
    blocked_nrs: list[int],
    arch: int | None = None,
    *,
    enosys_nrs=(),
    clone_nr: int | None = None,
) -> bytes:
    """Generate the complete seccomp-bpf filter as raw bytes for prctl(PR_SET_SECCOMP).
    arch defaults to this machine's; numbers must be from the same table."""
    if arch is None:
        here = current_arch()
        if here is None:
            raise ValueError(f"no syscall table for {platform.machine()!r}")
        arch = here[1]
    insns = b""
    insns += _validate_arch(arch)
    insns += _build_blocklist_filter(blocked_nrs, enosys_nrs, clone_nr)
    return insns


def filter_program(
    blocked_nrs: list[int],
    arch: int | None = None,
    *,
    enosys_nrs=(),
    clone_nr: int | None = None,
) -> list[tuple[int, int, int, int]]:
    """generate_bpf_bytes() as (code, jt, jf, k) tuples, the form ctypes takes."""
    raw = generate_bpf_bytes(
        blocked_nrs, arch, enosys_nrs=enosys_nrs, clone_nr=clone_nr
    )
    return [struct.unpack(_FILTER_FMT, raw[o : o + 8]) for o in range(0, len(raw), 8)]


def level_rules(level: str, numbers: dict[str, int] | None = None) -> dict:
    """What a level does besides its blocklist, by number: restricted keeps
    threads and fork but no new namespace, so clone with a namespace flag is
    refused and clone3, whose flags sit in memory a filter cannot read, gets
    ENOSYS (the C library then falls back to clone). strict blocks both."""
    numbers = SYSCALL_NUMBERS if numbers is None else numbers
    if level != "restricted" or "clone" not in numbers:
        return {}
    rules = {"clone_nr": numbers["clone"]}
    if "clone3" in numbers:
        rules["enosys_nrs"] = [numbers["clone3"]]
    return rules


# x86_64 numbers from <asm/unistd_64.h> (Linux uapi), for the syscalls the
# profiles name. A name missing here does not exist on that architecture.
_X86_64_NUMBERS: dict[str, int] = {
    "accept": 43,
    "accept4": 288,
    "access": 21,
    "acct": 163,
    "add_key": 248,
    "alarm": 37,
    "arch_prctl": 158,
    "bind": 49,
    "bpf": 321,
    "brk": 12,
    "chdir": 80,
    "chmod": 90,
    "clock_getres": 229,
    "clock_gettime": 228,
    "clock_nanosleep": 230,
    "clone": 56,
    "clone3": 435,
    "close": 3,
    "close_range": 436,
    "connect": 42,
    "copy_file_range": 326,
    "creat": 85,
    "delete_module": 176,
    "dup": 32,
    "dup2": 33,
    "dup3": 292,
    "epoll_create": 213,
    "epoll_create1": 291,
    "epoll_ctl": 233,
    "epoll_pwait": 281,
    "epoll_pwait2": 441,
    "epoll_wait": 232,
    "eventfd": 284,
    "eventfd2": 290,
    "exit": 60,
    "exit_group": 231,
    "faccessat": 269,
    "faccessat2": 439,
    "fadvise64": 221,
    "fallocate": 285,
    "fchdir": 81,
    "fchmod": 91,
    "fchmodat": 268,
    "fcntl": 72,
    "fdatasync": 75,
    "flock": 73,
    "fork": 57,
    "fsconfig": 431,
    "fsmount": 432,
    "fsopen": 430,
    "fspick": 433,
    "fstat": 5,
    "fstatfs": 138,
    "fsync": 74,
    "ftruncate": 77,
    "futex": 202,
    "futimesat": 261,
    "get_robust_list": 274,
    "getcpu": 309,
    "getcwd": 79,
    "getdents": 78,
    "getdents64": 217,
    "getegid": 108,
    "geteuid": 107,
    "getgid": 104,
    "getgroups": 115,
    "getitimer": 36,
    "getpgrp": 111,
    "getpid": 39,
    "getppid": 110,
    "getrandom": 318,
    "getresgid": 120,
    "getresuid": 118,
    "getrlimit": 97,
    "getrusage": 98,
    "gettid": 186,
    "gettimeofday": 96,
    "getuid": 102,
    "init_module": 175,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "io_uring_setup": 425,
    "ioctl": 16,
    "kcmp": 312,
    "kexec_file_load": 320,
    "kexec_load": 246,
    "keyctl": 250,
    "link": 86,
    "linkat": 265,
    "listen": 50,
    "lseek": 8,
    "lstat": 6,
    "madvise": 28,
    "membarrier": 324,
    "memfd_create": 319,
    "mincore": 27,
    "mkdir": 83,
    "mkdirat": 258,
    "mmap": 9,
    "mount": 165,
    "mount_setattr": 442,
    "move_mount": 429,
    "mprotect": 10,
    "mremap": 25,
    "msgctl": 71,
    "msgget": 68,
    "msgrcv": 70,
    "msgsnd": 69,
    "msync": 26,
    "munmap": 11,
    "nanosleep": 35,
    "newfstatat": 262,
    "open": 2,
    "open_tree": 428,
    "openat": 257,
    "openat2": 437,
    "perf_event_open": 298,
    "pipe": 22,
    "pipe2": 293,
    "pivot_root": 155,
    "poll": 7,
    "ppoll": 271,
    "pread64": 17,
    "preadv": 295,
    "preadv2": 327,
    "prlimit64": 302,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "pselect6": 270,
    "ptrace": 101,
    "pwrite64": 18,
    "pwritev": 296,
    "pwritev2": 328,
    "read": 0,
    "readlink": 89,
    "readlinkat": 267,
    "readv": 19,
    "reboot": 169,
    "recvfrom": 45,
    "recvmmsg": 299,
    "recvmsg": 47,
    "rename": 82,
    "renameat": 264,
    "renameat2": 316,
    "request_key": 249,
    "restart_syscall": 219,
    "rmdir": 84,
    "rseq": 334,
    "rt_sigaction": 13,
    "rt_sigpending": 127,
    "rt_sigprocmask": 14,
    "rt_sigreturn": 15,
    "rt_sigsuspend": 130,
    "rt_sigtimedwait": 128,
    "sched_getaffinity": 204,
    "sched_yield": 24,
    "select": 23,
    "semctl": 66,
    "semget": 64,
    "semop": 65,
    "semtimedop": 220,
    "sendfile": 40,
    "sendmmsg": 307,
    "sendmsg": 46,
    "sendto": 44,
    "set_robust_list": 273,
    "set_tid_address": 218,
    "setitimer": 38,
    "setns": 308,
    "setrlimit": 160,
    "shmat": 30,
    "shmctl": 31,
    "shmdt": 67,
    "shmget": 29,
    "shutdown": 48,
    "sigaltstack": 131,
    "socket": 41,
    "socketpair": 53,
    "stat": 4,
    "statfs": 137,
    "statx": 332,
    "swapoff": 168,
    "swapon": 167,
    "symlink": 88,
    "symlinkat": 266,
    "sync_file_range": 277,
    "sysfs": 139,
    "sysinfo": 99,
    "time": 201,
    "times": 100,
    "truncate": 76,
    "umask": 95,
    "umount2": 166,
    "uname": 63,
    "unlink": 87,
    "unlinkat": 263,
    "unshare": 272,
    "userfaultfd": 323,
    "utime": 132,
    "utimensat": 280,
    "utimes": 235,
    "vfork": 58,
    "vhangup": 153,
    "write": 1,
    "writev": 20,
}

# aarch64 numbers from <asm-generic/unistd.h> (Linux uapi), for the syscalls the
# profiles name. A name missing here does not exist on that architecture. The
# header calls newfstatat `fstatat`.
_AARCH64_NUMBERS: dict[str, int] = {
    "accept": 202,
    "accept4": 242,
    "acct": 89,
    "add_key": 217,
    "bind": 200,
    "bpf": 280,
    "brk": 214,
    "chdir": 49,
    "clock_getres": 114,
    "clock_gettime": 113,
    "clock_nanosleep": 115,
    "clone": 220,
    "clone3": 435,
    "close": 57,
    "close_range": 436,
    "connect": 203,
    "copy_file_range": 285,
    "delete_module": 106,
    "dup": 23,
    "dup3": 24,
    "epoll_create1": 20,
    "epoll_ctl": 21,
    "epoll_pwait": 22,
    "epoll_pwait2": 441,
    "eventfd2": 19,
    "exit": 93,
    "exit_group": 94,
    "faccessat": 48,
    "faccessat2": 439,
    "fadvise64": 223,
    "fallocate": 47,
    "fchdir": 50,
    "fchmod": 52,
    "fchmodat": 53,
    "fcntl": 25,
    "fdatasync": 83,
    "flock": 32,
    "fsconfig": 431,
    "fsmount": 432,
    "fsopen": 430,
    "fspick": 433,
    "fstat": 80,
    "fstatat": 79,
    "fstatfs": 44,
    "fsync": 82,
    "ftruncate": 46,
    "futex": 98,
    "get_robust_list": 100,
    "getcpu": 168,
    "getcwd": 17,
    "getdents64": 61,
    "getegid": 177,
    "geteuid": 175,
    "getgid": 176,
    "getgroups": 158,
    "getitimer": 102,
    "getpid": 172,
    "getppid": 173,
    "getrandom": 278,
    "getresgid": 150,
    "getresuid": 148,
    "getrlimit": 163,
    "getrusage": 165,
    "gettid": 178,
    "gettimeofday": 169,
    "getuid": 174,
    "init_module": 105,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "io_uring_setup": 425,
    "ioctl": 29,
    "kcmp": 272,
    "kexec_file_load": 294,
    "kexec_load": 104,
    "keyctl": 219,
    "linkat": 37,
    "listen": 201,
    "lseek": 62,
    "madvise": 233,
    "membarrier": 283,
    "memfd_create": 279,
    "mincore": 232,
    "mkdirat": 34,
    "mmap": 222,
    "mount": 40,
    "mount_setattr": 442,
    "move_mount": 429,
    "mprotect": 226,
    "mremap": 216,
    "msgctl": 187,
    "msgget": 186,
    "msgrcv": 188,
    "msgsnd": 189,
    "msync": 227,
    "munmap": 215,
    "nanosleep": 101,
    "open_tree": 428,
    "openat": 56,
    "openat2": 437,
    "perf_event_open": 241,
    "pipe2": 59,
    "pivot_root": 41,
    "ppoll": 73,
    "pread64": 67,
    "preadv": 69,
    "preadv2": 286,
    "prlimit64": 261,
    "process_vm_readv": 270,
    "process_vm_writev": 271,
    "pselect6": 72,
    "ptrace": 117,
    "pwrite64": 68,
    "pwritev": 70,
    "pwritev2": 287,
    "read": 63,
    "readlinkat": 78,
    "readv": 65,
    "reboot": 142,
    "recvfrom": 207,
    "recvmmsg": 243,
    "recvmsg": 212,
    "renameat": 38,
    "renameat2": 276,
    "request_key": 218,
    "restart_syscall": 128,
    "rseq": 293,
    "rt_sigaction": 134,
    "rt_sigpending": 136,
    "rt_sigprocmask": 135,
    "rt_sigreturn": 139,
    "rt_sigsuspend": 133,
    "rt_sigtimedwait": 137,
    "sched_getaffinity": 123,
    "sched_yield": 124,
    "semctl": 191,
    "semget": 190,
    "semop": 193,
    "semtimedop": 192,
    "sendfile": 71,
    "sendmmsg": 269,
    "sendmsg": 211,
    "sendto": 206,
    "set_robust_list": 99,
    "set_tid_address": 96,
    "setitimer": 103,
    "setns": 268,
    "setrlimit": 164,
    "shmat": 196,
    "shmctl": 195,
    "shmdt": 197,
    "shmget": 194,
    "shutdown": 210,
    "sigaltstack": 132,
    "socket": 198,
    "socketpair": 199,
    "statfs": 43,
    "statx": 291,
    "swapoff": 225,
    "swapon": 224,
    "symlinkat": 36,
    "sync_file_range": 84,
    "sysinfo": 179,
    "times": 153,
    "truncate": 45,
    "umask": 166,
    "umount2": 39,
    "uname": 160,
    "unlinkat": 35,
    "unshare": 97,
    "userfaultfd": 282,
    "utimensat": 88,
    "vhangup": 58,
    "write": 64,
    "writev": 66,
}

ARCH_X86_64 = 0xC000003E  # AUDIT_ARCH_X86_64
X32_SYSCALL_BIT = 0x40000000  # x32 ABI syscalls on x86_64 set this bit

# platform.machine() -> (audit arch, syscall numbers). Seccomp filters compare
# raw numbers, which differ per architecture; using one architecture's table
# on another blocks unrelated syscalls and lets the intended ones through.
_ARCHES: dict[str, tuple[int, dict[str, int]]] = {
    "x86_64": (ARCH_X86_64, _X86_64_NUMBERS),
    "amd64": (ARCH_X86_64, _X86_64_NUMBERS),
    "aarch64": (ARCH_AARCH64, _AARCH64_NUMBERS),
    "arm64": (ARCH_AARCH64, _AARCH64_NUMBERS),
}


def current_arch() -> tuple[str, int, dict[str, int]] | None:
    """(machine, audit arch, syscall numbers) for this machine, or None when
    no table exists for it, in which case no filter can be built."""
    machine = platform.machine().lower()
    if machine not in _ARCHES:
        return None
    audit, numbers = _ARCHES[machine]
    return machine, audit, numbers


_here = current_arch()
SYSCALL_NUMBERS: dict[str, int] = dict(_here[2]) if _here else {}


def _resolve_blocked(names: list[str]) -> tuple[list[int], list[str]]:
    nums = []
    unresolved = []
    for name in names:
        if name in SYSCALL_NUMBERS:
            nums.append(SYSCALL_NUMBERS[name])
        else:
            unresolved.append(name)
    return nums, unresolved


# --- High-level profiles ---

DANGEROUS_SYSCALLS = [
    "acct",
    # The kernel keyrings: the sandbox shares its caller's session keyring,
    # which can hold Kerberos tickets and disk encryption keys.
    "add_key",
    "keyctl",
    "request_key",
    "bpf",
    "delete_module",
    "init_module",
    "kcmp",
    "kexec_file_load",
    "kexec_load",
    "perf_event_open",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "reboot",
    "setns",
    "swapoff",
    "swapon",
    "sysfs",
    "userfaultfd",
    "vhangup",
    # A memfd's pages are outside the address space limit until mapped and
    # outside every sized tmpfs, so one process could hold memory without
    # bound. Python and the C library fall back to a file without it.
    "memfd_create",
    # System V shared memory, message queues and semaphores hold memory the
    # same way: a segment's pages stay after it is unmapped, outside the
    # address space limit, until the IPC namespace ends with the run.
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    # No new namespace, where agent code would hold every capability again,
    # and no mounts (with clone and clone3 handled in level_rules).
    "unshare",
    "mount",
    "umount2",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "move_mount",
    "open_tree",
    "mount_setattr",
]

NETWORK_SYSCALLS = [
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "recvmmsg",
    "sendmmsg",
    "socketpair",
    "shutdown",
]

PROCESS_SYSCALLS = [
    "clone",
    "fork",
    "vfork",
    "clone3",
]


# The allowlist level: what Python code needs once the filter is in place, to
# compute, use the files and pipes it can reach, run threads and keep time.
# Traced from sandboxed runs on x86_64 (Python 3.13, glibc 2.41) and widened to
# the calls of the same kind that other C library versions and aarch64 use in
# their place. Anything not named kills the process: no new process, no
# program run, no socket call of any kind, no tracing, mounting or namespace.
ALLOWED_SYSCALLS = [
    # Ending, its own signal handlers, and what a thread or the C library sets up.
    "exit",
    "exit_group",
    "rt_sigreturn",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigpending",
    "rt_sigtimedwait",
    "rt_sigsuspend",
    "sigaltstack",
    "restart_syscall",
    "set_robust_list",
    "get_robust_list",
    "set_tid_address",
    "rseq",
    "arch_prctl",
    "membarrier",
    # Reading who and where it is; its own limits.
    "getpid",
    "getppid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getgroups",
    "getresuid",
    "getresgid",
    "getpgrp",
    "uname",
    "sysinfo",
    "times",
    "getrusage",
    "getrlimit",
    "setrlimit",
    "umask",
    "getcpu",
    "sched_yield",
    "sched_getaffinity",
    # Memory.
    "brk",
    "mmap",
    "munmap",
    "mprotect",
    "mremap",
    "madvise",
    "msync",
    "mincore",
    # Time, sleeping, timers, locks and random bytes.
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "nanosleep",
    "gettimeofday",
    "time",
    "alarm",
    "setitimer",
    "getitimer",
    "futex",
    "getrandom",
    # Files it can already reach.
    "read",
    "write",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "preadv",
    "pwritev",
    "preadv2",
    "pwritev2",
    "close",
    "close_range",
    "lseek",
    "open",
    "openat",
    "openat2",
    "creat",
    "stat",
    "lstat",
    "fstat",
    "newfstatat",
    "fstatat",
    "statx",
    "statfs",
    "fstatfs",
    "access",
    "faccessat",
    "faccessat2",
    "readlink",
    "readlinkat",
    "getcwd",
    "chdir",
    "fchdir",
    "getdents",
    "getdents64",
    "mkdir",
    "mkdirat",
    "rmdir",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "chmod",
    "fchmod",
    "fchmodat",
    "utime",
    "utimes",
    "utimensat",
    "futimesat",
    "truncate",
    "ftruncate",
    "fallocate",
    "fsync",
    "fdatasync",
    "sync_file_range",
    "fadvise64",
    "fcntl",
    "flock",
    "dup",
    "dup2",
    "dup3",
    "pipe",
    "pipe2",
    "ioctl",
    "copy_file_range",
    "sendfile",
    # Waiting on descriptors.
    "poll",
    "ppoll",
    "select",
    "pselect6",
    "epoll_create",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
    "epoll_pwait",
    "epoll_pwait2",
    "eventfd",
    "eventfd2",
]
# Answered with ENOSYS, not a kill: the C library tries clone3 for a new thread
# and falls back to clone, whose flags a filter can read.
ALLOWLIST_ENOSYS = ["clone3"]
# Allowed only with 0 as the first argument, which names the calling process.
ALLOWLIST_OWN_PROCESS = ["prlimit64"]
CLONE_THREAD = 0x00010000  # clone is allowed only with this flag: a thread


def _build_allowlist_filter(
    allowed_nrs: list[int],
    enosys_nrs=(),
    clone_nr: int | None = None,
    own_process_nrs=(),
) -> bytes:
    """BPF that lets each allowed syscall through, answers each enosys one
    with ENOSYS, lets each own-process one through only with a first argument
    of 0, lets clone through only for a thread (CLONE_THREAD set and no
    namespace flag), and kills the process on anything else."""
    insns = _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR)
    checked = {clone_nr, *own_process_nrs}
    for nr in sorted(set(allowed_nrs) - checked):
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, nr, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW)
    for nr in sorted(set(enosys_nrs) - set(allowed_nrs)):
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, nr, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ERRNO | ENOSYS)
    for nr in sorted(set(own_process_nrs) - {clone_nr}):
        # Another call: jump over the next four. This one: load the low half
        # of its first argument, a pid; 0 is allowed, anything else killed
        # here, as the number is not in the accumulator for the comparisons below.
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, nr, 0, 4)
        insns += _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0)
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, 0, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_KILL_PROCESS)
    if clone_nr is not None:
        # Not clone: jump over the next four to the KILL. clone: load its
        # flags; a namespace flag, or no CLONE_THREAD, jumps to the KILL.
        insns += _bpf_jump(BPF_JMP | BPF_JEQ, clone_nr, 0, 4)
        insns += _bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0)
        insns += _bpf_jump(BPF_JMP | BPF_JSET, CLONE_NAMESPACE_FLAGS, 2, 0)
        insns += _bpf_jump(BPF_JMP | BPF_JSET, CLONE_THREAD, 0, 1)
        insns += _bpf_stmt(BPF_RET, SECCOMP_RET_ALLOW)
    insns += _bpf_stmt(BPF_RET, SECCOMP_RET_KILL_PROCESS)
    return insns


def allowlist_program(
    arch: int | None = None, numbers: dict[str, int] | None = None
) -> list[tuple[int, int, int, int]]:
    """The allowlist level's filter as (code, jt, jf, k) tuples: the ABI
    check, then _build_allowlist_filter over the names in ALLOWED_SYSCALLS
    that exist on the architecture. arch defaults to this machine's, and
    numbers to the table of arch."""
    if arch is None:
        here = current_arch()
        if here is None:
            raise ValueError(f"no syscall table for {platform.machine()!r}")
        arch = here[1]
    if numbers is None:
        tables = dict(_ARCHES.values())
        if arch not in tables:
            raise ValueError(f"no syscall table for architecture {arch:#x}")
        numbers = tables[arch]
    raw = _validate_arch(arch) + _build_allowlist_filter(
        [numbers[n] for n in ALLOWED_SYSCALLS if n in numbers],
        [numbers[n] for n in ALLOWLIST_ENOSYS if n in numbers],
        numbers.get("clone"),
        [numbers[n] for n in ALLOWLIST_OWN_PROCESS if n in numbers],
    )
    return [struct.unpack(_FILTER_FMT, raw[o : o + 8]) for o in range(0, len(raw), 8)]


def get_profile(name: str = "restricted") -> dict:
    """Get a seccomp profile as a dict with syscall list + BPF info."""
    if name == "allowlist":
        allowed = [n for n in ALLOWED_SYSCALLS if n in SYSCALL_NUMBERS]
        return {
            "profile": name,
            "arch": _here[0] if _here else platform.machine(),
            "arch_id": _here[1] if _here else None,
            "allowed_syscalls": allowed,
            "allowed_numbers": sorted(SYSCALL_NUMBERS[n] for n in allowed),
            "enosys_syscalls": [n for n in ALLOWLIST_ENOSYS if n in SYSCALL_NUMBERS],
            "own_process_syscalls": [
                n for n in ALLOWLIST_OWN_PROCESS if n in SYSCALL_NUMBERS
            ],
            "clone_threads_only": True,
            "default_action": "kill_process",
            "bpf_instruction_count": (
                len(allowlist_program(_here[1], _here[2])) if _here else None
            ),
        }
    if name == "restricted":
        blocked = DANGEROUS_SYSCALLS
    elif name == "strict":
        blocked = DANGEROUS_SYSCALLS + NETWORK_SYSCALLS + PROCESS_SYSCALLS
    else:
        return {"error": f"Unknown profile: {name}"}

    nums, unresolved = _resolve_blocked(blocked)
    return {
        "profile": name,
        "arch": _here[0] if _here else platform.machine(),
        "arch_id": _here[1] if _here else None,
        "blocked_syscalls": blocked,
        "blocked_numbers": sorted(nums),
        "unresolved": unresolved,
        "clone_namespace_flags_refused": name == "restricted",
        "bpf_instruction_count": (
            len(filter_program(nums, **level_rules(name))) if _here else None
        ),
    }


def get_seccomp_profile(name: str = "restricted") -> str | None:
    """Get seccomp profile as JSON string for documentation."""
    p = get_profile(name)
    if "error" in p:
        return None
    return json.dumps(p, indent=2)
