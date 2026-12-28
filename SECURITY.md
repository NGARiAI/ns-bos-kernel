# NS-BOS Kernel Security

## Security Posture

The NS-BOS (NGARi Sovereign Business Operating System) Kernel is built for
edge deployment on hardware the user owns, with no cloud dependency.

### Supported Configurations

- **Platform**: aarch64 (Jetson Orin, Raspberry Pi 5), x86_64
- **Memory**: 4GB minimum (8GB+ recommended)
- **Storage**: 512MB minimum for kernel + metadata
- **Network**: Fully air-gapped operation supported
- **OS**: Ubuntu 22.04+, Debian 12+, Fedora 38+

### Security Properties

- No external telemetry
- No cloud dependency for core operation
- Records stored through the data plane are encrypted at rest: with Fernet (AES-128-CBC + HMAC-SHA256) under one master key, and with AES-256-GCM under the records keys of a store with a keystore
- Keyed, hash-chained audit logging
- Role-based access control for operators, identified by PIV/CAC cards
- Air-gap mode on by default, with interface counters measured from `/proc/net/dev`

## Reporting a Vulnerability

**DO NOT** file a public GitHub issue for security vulnerabilities.

Contact the security team at `support@ngari.xyz`.

Reports are acknowledged within 48 hours. A fix is developed within 30 days
for a critical issue and within 90 days for any other, and disclosed in
coordination with the reporter.

### Scope

- `core/kernel/*`: in scope (kernel code)
- `core/kernel/sandbox/*`: in scope (agent code execution sandbox)
- `sbom/` and `scripts/sbom.py`: in scope (supply chain)
- Applications built on the kernel: out of scope here
- Third-party dependencies: reported to their maintainers

### Bug Bounty

This project does not currently offer a bug bounty. Security researchers are
credited in SECURITY.md upon request.

## Security Controls

### Code Level

- All Python dependencies pinned to exact versions with sha256 hashes
  (`core/kernel/requirements.txt`; enforced by `scripts/sbom.py --verify-requirements`)
- No shell: every subprocess call passes an argument list, never a command string
- No eval/exec of caller-provided code outside the sandbox
- Application code the kernel loads, which is not caller-provided code: the
  application supplies `core/tools/dispatch.py` (this tree has none), and with
  no dispatcher set the tool loop loads it from the directory that holds
  `core/kernel`, from no other path entry. A file that loads is loaded once,
  under a lock. A refusal is checked again on every call and warned of once
  for each state of the file; only a file that failed to load is remembered,
  by device, inode, change and modification time and size, and by the newest
  change time in `core/tools`. The file must be a regular file of at most
  1 MiB owned by root or the kernel's user and not writable by group or
  others, under directories from `/` down that are each owned by root or that
  user and not writable by group or others (a sticky directory of root's
  passes above the directory that holds `core/tools`, not that directory or
  `core/tools`). Every entry in `core/tools`, with `__pycache__` and any
  subdirectory down to four levels and at most 4096 entries in all, must be
  owned by root or that user and closed to group and others, and any link in
  it is refused. Each is checked on a descriptor opened without following a
  link, and the code run is the bytes read from the file's descriptor. The
  file runs in a package `core.tools` whose only search path is the checked
  directory, so its relative imports find the files that were checked, and a
  `core.tools` already loaded from another directory, or an `__init__` in it
  with any suffix but `.py`, is refused. A file it
  imports from another package is Python's normal import, and the files of
  `core/tools` are read by Python after the check. It runs in the kernel's
  process outside the sandbox (`core/kernel/README.md`)

### Sandbox Level

- Agent code runs in `core/kernel/sandbox`: bubblewrap namespaces (user, PID,
  network, mount, IPC, UTS), running as `nobody` (uid 65534), a read-only
  root, sized temporary file systems and no network interface
- Seccomp-bpf filters block 48 system calls (`restricted`, the default) or 66
  including network and process creation (`strict`), with syscall numbers
  from each architecture's own headers
- An opt-in `allowlist` level lets through 139 named system calls and kills
  the process on any other: no new process, no program and no socket
- A run is bounded: 30 s by default, 10,000 characters of output per stream,
  and limits on CPU time, memory, file size, processes and open files.
  With `NGARI_SANDBOX_CGROUP` set, each run has a cgroup that bounds its
  memory and tasks as a whole
- Without bubblewrap, agent code is refused when air-gap mode is on or
  `NGARI_SANDBOX_REQUIRE_BWRAP=1`; otherwise it runs in a plain subprocess
  with the same filter and limits and no namespaces (`docs/SANDBOX.md`)
- The Python import blocklist inside the sandbox guards against accidents;
  it is not the boundary

### Inference Endpoint Security

- The inference clients default to loopback addresses. With air-gap mode
  on, any other address is refused before a request is sent
- The kernel talks to engines over HTTP without authentication: keep engine
  ports on loopback
- Redirects from an engine are never followed, and loopback calls never go
  through an environment proxy
- `InferenceEngineManager` never auto-loads models; pulling a model is
  refused in air-gap mode

### Data Level

- Encryption at rest using `cryptography.fernet.Fernet` (AES-128-CBC + HMAC-SHA256)
  in a store with one master key, the default, and AES-256-GCM, each record
  bound to its name, in a store with a keystore (`docs/KEY_PROVIDERS.md`)
- The master key is held in a file readable only by its owner, or sealed to
  a TPM 2.0 chip. A keystore's working keys are wrapped under a
  key-encryption key that is sealed to a TPM 2.0 chip or derived from a
  passphrase (`docs/KEY_PROVIDERS.md`)
- Audit log hash-chained: each entry holds the SHA-256 of the previous one
  and an HMAC under the audit key, derived from the master key or held in
  the keystore
- PII redaction by pattern (email, phone, SSN, card number, address) in the
  audit log and the kernel's log lines
- Inter-agent messages are kept 21 years by default and then removed
  (`docs/RETENTION.md`)
- The agent registry, tasks and messages are plaintext by default and
  encrypted with `NGARI_ENCRYPT_STATE=1` (`docs/AGENT_STATE.md`)

### Operator Level

- Operators are named people whose PIV/CAC certificates are pinned on the
  machine; with `NGARI_OPERATOR_AUTH=card`, key commands need the card and PIN
- Roles (`admin`, `author`, `reviewer`, `approver`, `sponsor`) decide which
  commands and signatures an operator may make
- Electronic signatures are bound to the record's SHA-256 and the signer's
  certificate
- An AI agent is sponsored by a named operator through a card-signed
  manifest, and the kernel registers an agent only when its manifest checks
  (`docs/AGENT_IDENTITY.md`). It holds an agent to the topics, task targets,
  data and tools its manifest lists and records each refusal; a tool is
  checked when the application's dispatcher asks. A task one agent creates
  for another runs with only what every delegator holds. Signed ceilings on
  a task's requests, tool calls, tokens and time, and a breaker for repeated
  calls, hold a task that runs away and pause its agent until a person
  releases it with a card (`docs/RUNAWAY.md`). A suspended or paused agent's
  model requests are refused through the kernel's manager, at entry, between
  rounds and before a round's tools, and through the gateway; a request
  already out is not cut, and an engine an application calls itself is not
  checked
- Among the commands that read a card's tries before the PIN are `agents
  resume`, `approve`, `deny`, `release` and `end-held`, `gateway keys mint`, `console
  clock-ack` and `console disable`, the `changes` commands and the operator
  gate's commands; they do not send it to a blocked card or one on its last
  tries unless `--final-try-ok` is given. For a card whose tries the reader
  cannot report, the PIN is sent with a warning (`docs/PIV_CAC.md`).
  `agents suspend`, `agents sponsor`, `records sign` and `audit anchor --sign`
  send the PIN without that check: a suspension is not held back by a card on
  its last tries, and a loop of the others with a wrong PIN file can block a
  card (`docs/PIV_CAC.md`)

### Network Level

- The kernel's process listens on no network port. The console, a separate
  process off until a signed change enables it, serves TLS 1.3 on one port
  systemd holds (127.0.0.1:9443 as shipped; `docs/CONSOLE_PROCESS.md`).
  Systemd holds the port whenever the socket unit is enabled; with the
  settings off the console serves nothing
- The API service, off by default, listens on a Unix socket in an owner-only
  directory, checks each peer's uid against a policy file and records every
  call. Only the kernel's own user and root can connect, so it separates no
  other user from the kernel (`docs/API_SERVICE.md`)
- The console's API socket, built only while the settings in force say the
  console is enabled, is a Unix socket in a directory outside the data
  directory, opened to one group. A peer needs a uid that holds the group
  `console` in the policy file, and no other group. The console starts only
  with `NGARI_CONSOLE_KERNEL_USER` naming the kernel's user, not its own, and
  trusts the run directory, the socket and the peer only when that user owns
  them and every directory above only when root or that user does; it reaches
  them for search only. A setting that names another user moves that trust
  (`docs/CONSOLE_PROCESS.md`). Sessions are made by the
  kernel from an enrolled operator's certificate or, while a signed test login
  is on, from a PIN alone for a read-only session on loopback, for at most 24
  hours, and are checked again at every call; no method changes settings, roles or trust, and what the console reads
  is recorded folded, one entry per session per minute, with reads refused
  while an entry cannot be written (`docs/CONSOLE_API.md`). The kernel's
  process listens on no TCP or UDP port; its outbound connections are to an
  audit export receiver on loopback, and to an inference engine, on loopback
  only in air-gap mode
- The gateway service, which the kernel starts only when `NGARI_GATEWAY=1` is
  set (with it unset nothing is started), listens on a Unix socket only,
  checks each peer's uid against the same policy file and each request
  against a gateway key, and answers every refusal of the uid or the key with
  one fixed 401. Refusals are recorded folded, up to a minute late, and counts
  held when the process is killed are lost; a malformed, late, oversized or
  too busy request gets another status. While an audit entry cannot be
  written the service stops serving, answers a new connection from an allowed
  uid with a 503 and `Retry-After`, probes the log and serves again when it
  takes an entry, so a failing log denies service to the gateway's callers
  (`docs/GATEWAY.md`). Its proxy sends a
  model request to one engine on loopback only for a model the agent's manifest
  grants and the signed model manifest vouches for, removes a tool call the
  manifest does not list from a reply, and is not a boundary against a process
  that calls the engine's port itself
- No external DNS resolution in air-gap mode
- Sync between machines is not implemented; only the `local_only` sync mode
  is accepted in air-gap mode

### Build Level

- SBOM generated at build time (SPDX 2.3)
- Dependency scanning via `pip-audit` in CI
- Static analysis via `bandit` and `ruff` in CI, and CodeQL on GitHub. The
  project's own semgrep rules (`make semgrep`) are run by hand (`CI.md`)
- No secrets committed (gitleaks pre-commit hook)
- Release builds are byte-for-byte reproducible and checked against a
  detached signature (`RELEASING.md`)
- CI runs the suite as an ordinary user and the tests that need root under
  `sudo` in one job (`CI.md`)
- The offline kit installer installs only from the kit's hash-pinned wheels,
  with no index, and removes its scratch directory when the steps end or fail
  or on SIGTERM or SIGINT; a run killed outright (SIGKILL, loss of power)
  removes nothing and leaves its environment directory holding
  `INSTALL-INCOMPLETE` (`docs/OFFLINE_INSTALL.md`)

## Responsible Disclosure Timeline

1. Report received: acknowledged within 48 hours
2. Validation: within 5 business days
3. Fix development: within 30 days (critical) or 90 days (other)
4. Coordinated disclosure: fix published with an advisory

## Acknowledgments

Security researchers who have contributed to the security of this project
are listed here (with permission).
