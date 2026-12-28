# Sandbox

Agent code runs through `core/kernel/sandbox`: `BwrapSandbox.execute_python`
runs a Python program in bubblewrap with a seccomp filter, and returns its
output, exit code and an `error` that says whether the sandbox itself failed.
This page says what a run gets and what it does not. The boundary is
bubblewrap plus the seccomp filter; the Python import blocklist and the
renamed builtins are guards against accidents, not part of it.

## What a run gets

- New user, PID, network, IPC, UTS and mount namespaces, and a new session:
  no controlling terminal, so agent code cannot write to the caller's
  terminal, change its modes or push keystrokes into it. Standard input is
  `/dev/null`. Only standard input, output and error are open, and the
  descriptors the caller hands over (Descriptors, variables and files).
- Inside, the user is `nobody` (65534) with no capabilities and
  `no_new_privs` set.
- `/usr`, `/lib`, `/lib64`, `/bin` and `/sbin` read-only, and two files
  from `/etc` (`ld.so.cache`, `localtime`). Nothing else from the host,
  unless the caller binds a directory with `extra_ro_binds`.
- Writable places are fresh tmpfs mounts with a size: `/tmp` 64 MiB
  (`tmpfs_size`), `/home`, `/mnt`, `/root`, `/var`, `/run` and `/dev/shm`
  1 MiB each. `/dev` and the root are otherwise read-only. Nothing written survives the
  run.
- `/proc` is the run's own, mounted read-only, with the files that show
  the kernel's memory layout, keys and modules covered (`PROC_MASKED`).
  `nobody` inside is the kernel's own user outside, and `/proc` asks who
  owns a file: without this, a kernel run as root would let agent code
  write kernel settings under `/proc/sys`.
- The environment holds `PATH` and `HOME=/tmp`, and nothing from the
  caller's but the variables it names (Descriptors, variables and files).

The sizes need bubblewrap 0.7.0 or later, which added `--size`. An older
bubblewrap (Ubuntu 22.04, and so JetPack 6, ships 0.6.1) refuses any mount
with a size, so there the mounts are unsized: a run can fill them up to the
host's memory, though `tmpfs_size` still caps each file. The kernel logs a
warning and `get_capabilities()` reports `tmpfs_sized: false`. Whether
--size is taken is read from `bwrap --help`; if that cannot be read the
sizes stay, and an older bubblewrap then fails every run.

## The seccomp filter

`restricted` is the default; `strict` adds the network and process
creation; `allowlist` turns the filter round and lets through only the
calls it names; `""` runs without a filter. Any other `seccomp_level`
raises `ValueError` before the code runs.

`restricted` refuses with EPERM: `acct`, the keyrings (`add_key`, `keyctl`,
`request_key`), `bpf`, `init_module` and `delete_module`, `kcmp`, `kexec_load` and
`kexec_file_load`, `memfd_create`, System V IPC (`shmget`, `shmat`, `shmdt`,
`shmctl`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`, `semget`, `semop`,
`semtimedop`, `semctl`), `perf_event_open`, `pivot_root`, `process_vm_readv` and
`process_vm_writev`, `ptrace`, `reboot`, `setns`, `swapon` and `swapoff`,
`sysfs`, `userfaultfd`, `vhangup`, `io_uring`, `unshare`, and the mount
calls (`mount`, `umount2`, `fsopen`, `fsconfig`, `fsmount`, `fspick`,
`move_mount`, `open_tree`, `mount_setattr`). It refuses `clone` with any
namespace flag and answers `clone3`, whose flags a filter cannot read,
with ENOSYS, so the C library falls back to `clone`: threads, `fork` and
subprocesses work, a new namespace (where agent code would hold every
capability again) does not. `get_capabilities()` lists each profile.

`allowlist` names 139 system calls, 138 of which exist on x86_64 and 110 on
aarch64, and kills the process on any other. The list is what Python code
makes once the filter is in place: memory, time and sleeping, locks, random
bytes, its own signal handlers, reading its ids and limits, waiting on
descriptors, and the file calls, which reach only what the sandbox mounts.
Three more calls get through in part: `clone` only for a thread, with no
namespace flag; `prlimit64` only for the calling process; and `clone3` is
answered with ENOSYS. So a run under it can start no process and run no
program, make no socket of any kind, call neither `kill` nor `ptrace`, and
change neither its identity nor its session. A run the filter kills ends
with `seccomp_killed`.

Three limits. The level is opt-in: `restricted` stays the default. Apart
from `clone` and `prlimit64`, a call that is listed is allowed with any
arguments, `ioctl` and `fcntl` included. And the list was traced on x86_64 with Python 3.13
and glibc 2.41; the aarch64 filter is built from that architecture's
headers and checked instruction by instruction, and has not run on aarch64
hardware. Code that works under `restricted` and is killed under
`allowlist` is making a call the list lacks, and `stderr` does not say
which.

Every filter first checks the system call ABI: a call through another one
kills the process, and an x32 call on x86_64 is refused. Syscall numbers
come from each architecture's own headers. On a machine with no table
(riscv64, 32-bit ARM) no filter is built and the code runs without one;
`get_capabilities()` reports `seccomp_enabled: false`.

A filter that cannot be installed stops the run before agent code starts.
The bootstrap reports through a private pipe it closes first, so the result
says `seccomp_not_installed` and agent code can neither fake that nor hide
it. A run that never reaches the bootstrap reports nothing, and says
`sandbox_not_started`.

## Limits

| Limit | Default | Set with |
|-------|---------|----------|
| Wall time; the whole run is killed after it | 30 s | `timeout` |
| Output kept, per stream; read while the code runs, the last part kept | 10,000 characters | `max_output` |
| Address space, per process | 1 GiB | `memory_limit` |
| Largest file written, and the size of `/tmp` | 64 MiB | `tmpfs_size` |
| Processes | 64 | `max_processes` |
| Open files, per process | 256 | `MAX_OPEN_FILES` |
| CPU time, per process | the wall time times the CPUs | `cpu_seconds` |

The size of a tmpfs bounds the data in its files. It does not bound how
many files and directories there are: an empty one costs kernel memory and
no data, up to the mount's inode limit, which follows the machine's memory.
bubblewrap has no option to lower it. A run cgroup counts that memory; without
one it is bounded by the timeout.

A memfd would hold memory outside the address space limit and every sized
tmpfs, and so would a System V shared memory segment, a message queue or a
semaphore set, so `restricted` refuses them; pipes, which hold kernel memory
too, are bounded by the open files.

A process gets SIGXCPU when it has used its CPU time and SIGKILL one second
later, so one that handles the signal still ends. By default the limit is
the most one process could use before the timeout, so it never ends a run
the timeout would not; what it bounds is a process that outlives its run.
`cpu_seconds` sets a lower one.

The memory and process limits are per process and per user. Linux does not
apply the process limit to root, and `nobody` inside the sandbox is the
kernel's own user outside it, so when the kernel runs as root the number of
processes is bounded by the timeout alone, and several processes together
can use more than one process's limit. A cgroup bounds the run as a whole.

## A cgroup for each run

`NGARI_SANDBOX_CGROUP` (or `BwrapSandbox(cgroup=...)`) names a cgroup v2
group the kernel may create children in. With it, every run gets a group of
its own:

| In the run's group | Set to |
|--------------------|--------|
| `memory.max` | `memory_limit`: all the memory of all the run's processes |
| `memory.swap.max` | 0, where the kernel has the file |
| `memory.oom.group` | 1, where the kernel has the file: at the limit the whole run is killed |
| `pids.max` | `max_processes`: every process and thread of the run, bubblewrap's own two included, whoever the kernel runs as |

The run joins its group before bubblewrap or Python starts, so no process
of it is ever outside. When the run is over, every process still in the
group is killed and the group is removed, which also ends a process the
code left behind. A run the kernel killed at the memory limit reports
`out_of_memory`.

A run that cannot have its group does not run: the result says
`cgroup_unavailable`, or `cgroup_not_joined` when the group was made and
could not be entered. `get_capabilities()` reports `cgroup_limits` from a
real group, made and removed for the purpose, and `cgroup_probe` gives the
reason when it is false. Without the setting no cgroup is used and the
limits are per process, as above.

The group named must hold no processes of its own, as cgroup v2 gives
memory and task limits only to the children of such a group. Under systemd
that is a unit with a delegated subtree:

    [Service]
    Delegate=memory pids
    DelegateSubgroup=kernel
    Environment=NGARI_SANDBOX_CGROUP=/sys/fs/cgroup/system.slice/ns-bos.service

`DelegateSubgroup` (systemd 254 or newer) puts the kernel in a child of the
unit's cgroup and leaves the unit's own group for the runs. The kernel
enables the two controllers there itself. This was run on systemd 257 with
Linux 7.0, as root and as an unprivileged user. cgroup v1 is not supported.

## Files bound in

`nobody` inside is the kernel's own user outside. A file in a directory
given to `extra_ro_binds` can be read by agent code whenever the kernel's
user could read it, whatever its mode says about `nobody`. Bind only what
agent code may read. Running the kernel under its own unprivileged account
would change this.

## Descriptors, variables and files

`execute_python(code, timeout, seccomp_level, *, inherit_fds=(), env=None,
bind_files=())` can give one run more than its code, for the callers that
build a run for a purpose: the gateway's launcher hands a run a connection to
the gateway this way (`GATEWAY.md`, Starting the gateway).

- `inherit_fds` are descriptors of the caller that the run inherits under the
  same numbers, each a whole number from 3 up, at most 8. The caller keeps its
  copy and closes it. A descriptor a run inherits is read with `os.read` and
  written with `os.write`, which no seccomp level refuses, so a socket made by
  the caller works at `strict` and `allowlist` too. The run's own `socket`,
  `connect` and the rest stay refused where the level refuses them.
- `env` adds variables named `NGARI_` and capitals, or `PYTHONPATH`, with text
  values of at most 4096 characters and no NUL. A value is in the run's own
  environment, which the code can read and print: it holds no secret that is
  more than the run's.
- `bind_files` are (host file, path) pairs bound read-only at a path under
  `/ngari/`, which is absent from a run that binds none.

All three need bubblewrap. Without it the run is refused (`sandbox_unavailable`,
and the code is not run) even where `require_bwrap` is false: a descriptor or a
file handed to a plain subprocess would reach the host's network and files.
An argument that is not valid raises `ValueError` before anything runs.

## Kernel modules

`BwrapSandbox.run_module(module, data, limits)` runs kernel code on
untrusted input: content intake's parsers (`CONTENT_INTAKE.md`). The module
is a dotted name inside one package, by default `core/kernel/intake`, and
runs as `__main__` with fixed words of `a` to `z`, `0` to `9` and `_` as its
arguments. It is kernel code, so its builtins are not renamed. The run gets
what agent code gets (above), with these differences:

- Always the `allowlist` seccomp level, which allows only the calls it
  names and kills the run on any other (a socket, a program run, a new
  process). It checks the arguments of `clone` (threads only) and
  `prlimit64` (the calling process only) and of no other call. It was
  traced on x86_64 only: on an aarch64 board a module may be killed on a
  call the list lacks, which makes intake unusable there until the level
  is traced on that architecture. The run cgroup is used where one is
  configured. A machine with no filter for its architecture runs nothing.
- The interpreter runs as `python3 -I -S -B`: no environment variables,
  no user or system site directory, no `.pth` files, no bytecode written.
- The input arrives on standard input through a pipe; the file it came
  from is on no path the run can see.
- The package directory is the one host directory bound, read-only, at
  `/ngari/<package>`. The sandbox's own `extra_ro_binds` are not bound.
- Standard output must be one JSON document: UTF-8, no key repeated, no
  NaN or infinity, no integer of more than 20 digits and no other number
  of more than 64 characters (checked before the number is read). It is
  returned parsed. Standard error is read, its last
  2 KiB only, to tell a `MemoryError` apart; it is never logged or
  returned.
- There is no run without bubblewrap, whatever `require_bwrap` or the air
  gap says.

| Parse limit | Default | Name |
|-------------|---------|------|
| Wall time, and CPU time | 20 s | `timeout` |
| Address space | 512 MiB | `memory` |
| `/tmp`, and the largest file written | 16 MiB | `tmpfs` |
| Input | 32 MiB | `input` |
| Output | 8 MiB | `output` |

A caller may lower each limit and none can be raised; a name that is not a
limit, a value that is not a whole number or one above the default raises
`ValueError`. The run also gets 16 processes and 64 open files.

A run either gives `ok` and the document, or `ok` false and one fixed
reason word: `sandbox_unavailable` (no bubblewrap, or it could not be
started), `too_large` (input or output over its limit; output over it
kills the run), `timeout`, `killed` (ended on SIGKILL), `not_stopped` (the run was killed
after a timeout or another error that ended it, and its process had not
exited 5 seconds later), `out_of_memory`
(a `MemoryError`, or the cgroup's limit), `cpu_limit`, `bad_exit` (any
other exit that is not 0), `bad_output` (not one JSON document),
`seccomp_killed`, `seccomp_not_installed`, `sandbox_not_started`,
`cgroup_unavailable` or `cgroup_not_joined`, as for agent code. No text
the module wrote is part of a reason.

## Without bubblewrap

With air-gap mode on, or `NGARI_SANDBOX_REQUIRE_BWRAP=1`, agent code is
refused when bubblewrap is missing (`error` is `sandbox_unavailable`). With
both off, or `require_bwrap=False`, it runs in a plain subprocess: the same
filter, limits, new session and empty standard input, from a private
working directory with `python -I`, so nothing on its import path is
writable by anyone else. It has no namespaces: the host's filesystem and
network are reachable as the kernel's user. When that user is root, the
code can also raise the limits it was given, which only root may. A timeout kills every process
the run started, read from `/proc` by parent and by session; one that both
leaves the session and loses its parent is not found. Each is signalled
only while it is still the process `/proc` showed (same start time, through
a pidfd where the kernel has them), so a pid given to another process in the
meantime is spared. A process the code
leaves running after it exits on its own is stopped only when the run has
a cgroup.

## The result

`error` is empty for a run that ended on its own, whatever its exit code.
Code that does not compile is such a run: exit code 1 and Python's own
message. A traceback names agent code as `<agent code>` and gives the
code's own line numbers. Otherwise:

| `error` | Meaning |
|---------|---------|
| `timeout:<N>s` | The run took longer than the timeout and was killed |
| `sandbox_unavailable` | bubblewrap is required and missing; the code was not run |
| `seccomp_not_installed` | A filter was asked for and not installed; the code was not run |
| `cgroup_unavailable` | A cgroup is configured and the run's group could not be made; the code was not run, and `stderr` says why |
| `cgroup_not_joined` | The run's group was made and the run could not enter it; the code was not run |
| `out_of_memory` | The kernel killed a process of the run at its cgroup's memory limit |
| `cpu_limit` | The run ended on SIGXCPU, the signal a process gets at its CPU time limit. Agent code can end itself the same way |
| `seccomp_killed` | A filter was in place and the run ended on SIGSYS, the signal a filter kills with. Agent code can end itself the same way, so this says how the run ended |
| `sandbox_not_started` | A filter was asked for and the run stopped before installing it (bubblewrap or Python could not start); the code was not run, and `stderr` says why |
| anything else | The sandbox could not start the run, or the run started and could not be stopped; the text says why |

A killed run is waited for at most 5 seconds (`KILL_WAIT_SECONDS`), for agent
code and for a module alike. A process that has not exited by then makes the
run a failed one (exit code -1, `error` and `stderr` say `the run could not be
stopped`; a module's reason is `not_stopped`), and the log names its pid and the
error type. The report of the filter and the cgroup's report of the join are read without
waiting, after the run's cgroup has been ended, so a process stuck before it
reports does not hold the result back: the run says `sandbox_not_started` or the error above.

Output that is not UTF-8 is kept, with replacement characters.
