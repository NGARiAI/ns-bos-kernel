"""
NS-BOS Kernel Sandbox: isolated execution of agent code.

BwrapSandbox: Linux namespace isolation via bubblewrap:
- User, PID, net, mount, IPC, UTS namespace isolation
- Runs as nobody (uid 65534)
- Read-only system filesystem, writable /tmp
- No network access
- A seccomp-bpf filter on every run: `restricted` by default, `strict`, or
  the `allowlist` level that kills on any call it does not name
- Limits on time, CPU time, output, memory, file size, processes and open
  files, and a cgroup for each run where NGARI_SANDBOX_CGROUP names one

Without bubblewrap, agent code is refused when air-gap mode is on or
NGARI_SANDBOX_REQUIRE_BWRAP=1. Otherwise it runs in a plain subprocess with
the same filter and limits and no namespaces (docs/SANDBOX.md).

Usage:
    from core.kernel.sandbox import BwrapSandbox, get_sandbox
    sandbox = get_sandbox()
    result = sandbox.execute_python("print(2+2)")
"""

from .bwrap import BwrapSandbox, SandboxResult, get_sandbox
from .seccomp import (
    DANGEROUS_SYSCALLS,
    NETWORK_SYSCALLS,
    PROCESS_SYSCALLS,
    get_profile,
    get_seccomp_profile,
)

__all__ = [
    "DANGEROUS_SYSCALLS",
    "NETWORK_SYSCALLS",
    "PROCESS_SYSCALLS",
    "BwrapSandbox",
    "SandboxResult",
    "get_profile",
    "get_sandbox",
    "get_seccomp_profile",
]
