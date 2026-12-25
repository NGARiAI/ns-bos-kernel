# NS-BOS Kernel Threat Model

## Overview

This threat model covers the NS-BOS Kernel. The kernel runs on edge hardware
the user owns (aarch64 or x86_64) with no cloud dependency. The primary
trust boundary lies between the kernel's components (the data plane, agent
runtime, inference clients and sandbox) and what they handle: the file
system, agent code, model output and local inference engines.

## Assets

| Asset | Sensitivity | Location |
|-------|-------------|----------|
| Records stored through the data plane | High | `sovereign/encrypted/`, encrypted at rest: Fernet, or AES-256-GCM under a keystore's rotated records keys |
| Data-plane master key | Critical | `keys/master.key` (file provider) or sealed to the TPM in `keys/master.key.sealed` (tpm2 provider) |
| Keystore and its key-encryption key | Critical | `keys/keystore.json`, each working key wrapped; the key-encryption key sealed to the TPM in `keys/kek.sealed` (tpm2 provider: a new store, or one moved with `keys migrate --keystore`) or derived from a passphrase with the salt in `keys/kek.passphrase.json` (passphrase provider) |
| Recovery bundle | Critical | Off the machine, in the operator's custody; opens with a passphrase |
| Audit log | High | `sovereign/audit/`, plaintext, hash-chained and keyed |
| Operator certificates, names and roles | High | `sovereign/operators/`, `sovereign/roles.json` |
| Agent manifests | High | `sovereign/agents/`, signed by the sponsor's card |
| Agent registry, tasks and messages | Medium | `agents/`, plaintext by default; encrypted with `NGARI_ENCRYPT_STATE=1` |
| Digital twin and sync ledger | Medium | `sync/`, plaintext; the ledger is hash-chained |
| Inference model weights | Medium | Local Ollama, llama.cpp or vLLM instances |
| Kernel configuration | Medium | Environment variables |

## Trust Boundaries

```
[Agent code] ──→ [Sandbox: bubblewrap + seccomp] ──→ [Linux kernel]
[Model output] ──→ [Tool loop: declared tools only] ──→ [Application tools]
[Operator + card] ──→ [Operator gate: certificate, PIN, role] ──→ [Key commands, signatures]
[File system] ──→ [Data plane: Fernet or AES-256-GCM, audit chain]
[Local engine] ←── [Inference clients: loopback only in air-gap mode]
[Other process] ──→ [API service, off by default: peer uid, policy file, method groups] ──→ [Kernel calls]
```

1. **File system and data plane**: records are encrypted at rest; plaintext exists only in memory.
2. **Agent code and the sandbox**: agent code runs only inside `core/kernel/sandbox`.
3. **Sandbox and system calls**: bounded by the seccomp-bpf profiles (`restricted`, `strict`, `allowlist`).
4. **Model output and tools**: only tools the caller declared are dispatched, up to a fixed number.
5. **Kernel and network**: the kernel's process listens on no network port, and the console, off until a signed change enables it, is a separate process with one listener; in air-gap mode the inference clients reach loopback only.
6. **Operators and the kernel**: gated commands and signatures need a pinned card, its PIN and the role.
7. **Other processes and the kernel**: off by default; with the API service on, a peer on its Unix socket is identified by its uid, held to a policy file and recorded. The socket is in the owner-only data directory, so only the kernel's own user and root can connect, and the service separates no other user from the kernel (`docs/API_SERVICE.md`).

## Threat Scenarios

### T1: Malicious Agent Code Execution (HIGH)

- **Risk**: Agent code compromises the host (escape, system call abuse, resource exhaustion).
- **Controls implemented**: `core/kernel/sandbox/bwrap.py` runs the code in
  bubblewrap namespaces (user, PID, network, mount, IPC, UTS) as `nobody`,
  with a read-only root, sized temporary file systems, no network interface
  and limits on time, CPU time, output, memory, file size, processes and
  open files. With a cgroup configured, memory and tasks are bounded for
  the run as a whole.
  `core/kernel/sandbox/seccomp.py` builds a seccomp-bpf filter per
  architecture: 48 system calls refused by `restricted` (the default), 66 by
  `strict`. The opt-in `allowlist` level allows 139 named calls and kills
  the process on any other. A filter that cannot be installed stops the run.
- **Residual gap**: Without bubblewrap the code is refused when air-gap mode
  is on or `NGARI_SANDBOX_REQUIRE_BWRAP=1`; otherwise it runs in a subprocess
  with the filter and limits and no namespaces. When the kernel runs as root,
  the per-user process limit does not apply. A machine with no syscall table
  (riscv64, 32-bit ARM) runs without a filter and reports it. The default
  filter is a denylist, and the `allowlist` level has not run on aarch64
  hardware. The Python
  import blocklist is a guard against accidents, not a boundary.
- **Verification**: `tests/test_sandbox.py`, `tests/test_sandbox_boundary.py`,
  `tests/test_seccomp_arch.py`, `tests/test_seccomp_allowlist.py`.

### T2: Unauthorized Access to Persisted Data

- **Risk**: Someone with a copy of the data directory, or another local user, reads stored records.
- **Controls implemented**: Fernet encryption under one master key per store,
  or AES-256-GCM under the rotated records keys of a keystore, chosen through
  a key provider (`NGARI_KEY_PROVIDER`). The `tpm2` provider
  seals the key to the TPM, so a copy of the data directory does not decrypt
  elsewhere. Providers fail closed and never create a new key over existing
  data. A new `tpm2` store holds separate records, state and audit keys in a
  keystore under a TPM-sealed key-encryption key from its first start, a
  `tpm2` store on one sealed master key can be moved to one, and a
  `passphrase` store
  holds one under a key derived from its passphrase; a start refuses a
  keystore file the audit log did not record. The data directory is owner-only (0700). See `docs/KEY_PROVIDERS.md`.
- **Gap**: The `file` provider (default) keeps the key in plaintext at mode
  0600, readable by root and by the kernel's user. Without a TPM the
  `passphrase` provider keeps the key-encryption key off the disk, at the
  price of a start that needs the passphrase from a person or a file kept
  elsewhere. A sealed key without a PCR
  policy unseals for any local process that can open the TPM. The agent
  registry, tasks and messages are plaintext unless `NGARI_ENCRYPT_STATE=1`.
- **Residual risk**: A sealed key is lost with its TPM (board swap, TPM
  clear). The recovery bundle covers this and is itself a secret: bundle plus
  passphrase decrypts everything.

### T3: Compromised Model

- **Risk**: A malicious or substituted model steers agents or leaks data through its output.
- **Controls implemented**: Models are never loaded or pulled automatically.
  Model output reaches tools only through declared tool names and a bounded
  number of calls. In air-gap mode a model cannot be pulled.
- **Gap**: No model signing or integrity verification at load time.
- **Mitigation**: Planned: a signed manifest per model, verified before use.

### T4: Audit or Sync Ledger Tampering

- **Risk**: An attacker edits, removes or reorders entries to cover traces.
- **Controls implemented**: Each audit entry holds the previous entry's hash
  and an HMAC under the audit key, derived from the master key or held in
  the keystore. `audit verify` names
  the first entry that fails. An anchor (entry count and last hash) kept off
  the machine exposes entries removed from the end. With the `tpm2` key
  provider the kernel signs checkpoints with a key the TPM holds, so a kept
  copy also shows which node made it and cannot be edited; without a TPM an
  operator's card can sign an anchor. The sync ledger is
  hash-chained, and a digital twin that fails its checksum is not loaded.
- **Gap**: The log and the kernel share a file system. Anyone holding the
  master key can rewrite the log with valid hashes and MACs; only an anchor
  or a signed checkpoint kept elsewhere exposes that, and someone who can use
  the node's TPM can have a new checkpoint signed (`docs/AUDIT_LOG.md`).
- **Mitigation**: Keep anchors off the machine; ship the log to separate
  media; have an administrator set the log append-only (`chattr +a`), so
  the kernel's own user can add entries and change none.

### T5: Inference Side Channel

- **Risk**: Inference timing or size reveals data patterns on shared hardware.
- **Controls implemented**: None.
- **Mitigation**: Accepted residual risk for single-tenant edge deployment.

### T6: Supply Chain Compromise

- **Risk**: A compromised dependency or build introduces a backdoor.
- **Controls implemented**: The runtime lock pins every dependency to an
  exact version with sha256 hashes; `scripts/sbom.py --verify-requirements`
  fails CI on any unpinned or hashless dependency; an SPDX 2.3 SBOM is
  generated from the lock; CI runs `pip-audit` and `bandit`; release builds
  are byte-for-byte reproducible and checked against a detached signature.
- **Gap**: The inference engines and their models are outside the lock.

### T7: Memory Scraping

- **Risk**: Another local process reads kernel memory (prompts, outputs, keys).
- **Controls implemented**: None.
- **Mitigation**: Planned: `mlock()` for key material and `PR_SET_DUMPABLE=0`.

### T8: Unaccountable or Over-Privileged Agent

- **Risk**: An agent acts with no person answerable for it, or beyond what was intended.
- **Controls implemented**: A manifest per agent, signed with the card of a
  named operator who holds the `sponsor` role, lists what the agent may do
  and expires within a year. A manifest stops checking when its sponsor's
  card, role or dates do not hold (`docs/AGENT_IDENTITY.md`).
  The kernel registers an agent only when its manifest checks, records what
  an agent does under the agent and its sponsor, and refuses an agent whose
  sponsorship ended.
  It holds an agent to the topics, task targets, data and tools its manifest
  lists, records each refusal, and does not run a queued task for an agent
  that may not act. A call outside the manifest waits as a request an
  operator can approve once with their card, and any named operator can
  suspend an agent at once. A task one agent creates for another runs with
  only what every delegator holds, a call outside it is refused, and while a
  delegator is suspended or paused the delegated task is held or refused. A
  suspension refuses the agent's model requests as a pause does (T9).
  `agents resume`, `approve`, `deny`, `release` and `end-held`,
  among other commands, read the card's tries before the PIN and do not send
  it to a blocked card or one on its last tries unless `--final-try-ok` is
  given; for a card whose tries the reader cannot report, the PIN is sent
  with a warning (`docs/PIV_CAC.md`).
- **Gap**: An agent is named by its caller, not authenticated, and a tool is
  checked only when the application's dispatcher asks.
  `agents suspend`, `agents sponsor`, `records sign` and `audit anchor --sign`
  send the PIN without reading the card's tries; for `suspend` this is
  deliberate, so a card on its last tries does not hold back an emergency
  stop. A loop of the others with a wrong PIN file can block a card. The
  narrowing applies to a handler the scheduler runs, and a task is a file:
  whoever can write the agents directory can change who it is for and who
  delegated it. `NGARI_ALLOW_UNSPONSORED_AGENTS=1` turns the refusals off.
- **Mitigation**: Keeping agents apart from each other inside the
  application; not setting `NGARI_ALLOW_UNSPONSORED_AGENTS` in production.

### T9: Runaway Agent

- **Risk**: An agent in a loop spends model time and tokens with no end: it
  repeats a call, cycles between calls that change nothing, or retries a call
  that keeps failing.
- **Controls implemented**: A manifest signs ceilings for one task: model
  requests, tool calls, tokens and seconds, with kernel defaults where it
  signs none, so no agent is unlimited (`docs/RUNAWAY.md`). The scheduler
  makes a guard for each task it runs and saves its counters before each
  request and round, so a restart does not give the budget back. A breaker
  holds a call repeated with the same result, a cycle that gives no new
  result and a run of failed calls. A trip holds the task, which is not
  retried, records `runaway_tripped` and pauses the agent until a person
  releases it with a card: `agents release TRIP --resume` needs the
  `sponsor` role, and a ceiling resumes only with `--extend`; `--end` needs
  any named operator. The operator types the agent's name, makes at most 5
  releases an hour, and can only end the agent's third trip in 24 hours.
  A suspension or a pause refuses the agent's model requests through a
  manager from `NSBOSKernel.inference_manager()` before any engine is asked:
  at entry, before each request and between a reply and its round, so none of
  that round's tools run; a request already out is not cut. The gateway
  refuses the agent's key while it is suspended or paused, and cuts a request
  under way within about a second (`docs/GATEWAY.md`). A task delegated by a
  suspended or paused agent is refused or held the same way. `agents trips`
  lists each open trip and each task held with no trip, and `agents end-held`
  ends such a task with a card and never resumes it.
- **Gap**: Not detected: calls whose arguments or results always differ, the
  same work in other words, a cycle of over 4,096 different pairs, and text
  with no tool call, which only the ceilings bound. The guard binds the
  kernel's tool loop in a task: not a manager the application builds, an
  engine client called directly, a call outside a task, a thread started
  without the task's context, a host process that calls an engine itself or
  the application's own tools. A task already running keeps its tools going
  until its next model request. The pause, the release and the task file are
  files that are not keyed, and the counts of releases come from log lines
  whose MACs are not checked (`KNOWN_LIMITATIONS.md`).
- **Mitigation**: Run the application's agents through the scheduler and the
  kernel's manager; keep the gateway on for agents that must be stopped from
  outside the process; set a signed ceiling for each agent; poll `agents
  trips`, which exits 1 while a trip is open.

## Attack Surface Summary

| Surface | Exposure | Risk | Controls |
|---------|----------|------|----------|
| Agent code execution | Local | High | Namespaces, seccomp filter, resource limits (T1) |
| Model output | Local | Medium | Declared tools only, bounded tool calls (T3) |
| Inference engine HTTP | Loopback | Medium | Loopback only in air-gap mode, no redirects, no proxy (T3) |
| Stored records | Local | Medium | Fernet, or AES-256-GCM under a keystore, at rest (T2) |
| Master key or key-encryption key at rest | Local | High | 0600 file, TPM-sealed with optional PCR policy, or derived from a passphrase; recovery bundle off the machine (T2) |
| Audit log | Local | High | Hash chain, HMAC, off-machine anchor (T4) |
| Operator commands | Local | High | PIV/CAC card, PIN, roles (T2, T8, T9) |
| Agent model requests | Local | Medium | Signed task ceilings, repeated-call breaker, pause until a card releases it; a suspended or paused agent's requests refused through the kernel's manager and the gateway (T9) |
| API service socket (off by default) | Local, Unix socket | Medium | Owner-only directory and socket, so only the kernel's own user and root connect; peer uid against a policy file, method groups, every call recorded (`docs/API_SERVICE.md`) |
| Console listener (systemd's, open while the socket unit is enabled; served only while the signed settings enable the console) | Loopback TCP 9443, remote through the organization's tunnel | High | TLS 1.3 with AES-GCM, PIV/CAC client certificate, kernel-side sessions, allowlist and connection caps; any local account can keep operators out; a signed test login admits a PIN alone with no client certificate on loopback for at most 24 hours, and posture fails meanwhile (`docs/CONSOLE_PROCESS.md`) |
| Console API socket | Local, Unix socket | Medium | Group `console`, `SO_PEERCRED`, read-only methods, folded audit (`docs/CONSOLE_API.md`). The console does not start without `NGARI_CONSOLE_KERNEL_USER` and trusts the run directory, the socket and the peer only when that user owns them, and every directory above only when root or that user does, reaching them for search only; a setting that names the wrong user moves that trust (`docs/CONSOLE_PROCESS.md`) |
| Gateway service socket (started only with `NGARI_GATEWAY=1`) | Local, Unix socket | Medium | Peer uid against the policy file, gateway key, one fixed 401 for a refused uid or key; the service stops while an audit entry cannot be written, answers 503 with `Retry-After`, and serves again when one is written, so a failing audit log denies service to its callers (`docs/GATEWAY.md`) |
| Legacy tool dispatch file (`core/tools/dispatch.py` beside `core/kernel`) | Local, code run in the kernel's process | Medium | The application supplies the file; this tree has none. Used only when no dispatcher is set and read only from beside the kernel; a file that loads is loaded once under a lock. A refusal is checked again on every call and warned of once for each state of the file; only a file that failed to load is remembered, by device, inode, times, size and the newest change time in `core/tools`. The file must be a regular file of at most 1 MiB owned by root or the kernel's user and not writable by group or others, under directories from `/` down that are each owned by root or that user and not writable by group or others (a sticky directory of root's passes above the directory that holds `core/tools`, not that directory or `core/tools`). Every entry in `core/tools`, with `__pycache__` and any subdirectory down to four levels and at most 4096 entries in all, must be owned by root or that user and closed to group and others, and any link in it is refused. Each is checked on a descriptor opened without following a link, and the code run is the bytes read from the file's descriptor. It runs in a package `core.tools` whose only search path is the checked directory, and a `core.tools` already loaded from another directory, or an `__init__` in it with any suffix but `.py`, is refused. A file or entry that fails is refused with one warning that names it and says whether its owner or its mode failed. Imports from another package are Python's normal import, and Python reads the files of `core/tools` after the check (`KNOWN_LIMITATIONS.md`). It runs as the kernel's user, outside the sandbox (`core/kernel/README.md`) |
| Hardware probing (HAL) | Local | Low | Read-only `/proc` and `/sys` reads |
| Dependency ingestion | Build time | High | Hash pins, SBOM, pip-audit, bandit, reproducible builds (T6) |

## Control Mapping

The kernel's controls support the following NIST SP 800-53 Rev. 5 controls.
This is a guide for an assessor, not an assessment: no authorization or
certification is claimed. The NIST SP 800-171 requirements are mapped one by
one in `docs/NIST_800_171.md`.

| Kernel control | NIST SP 800-53 Rev. 5 |
|----------------|-----------------------|
| Audit log of kernel, key, operator and signature events | AU-2, AU-12 |
| Hash-chained, keyed audit log; off-machine anchor | AU-9, AU-10 |
| Message retention | AU-11 |
| Operator identification with PIV/CAC cards | IA-2, IA-2(12) |
| Roles for gated commands and signatures | AC-3, AC-6 |
| Encryption of stored records | SC-28 |
| Keys in a TPM or under a passphrase, rotation, recovery bundle | SC-12 |
| Air-gap mode, the kernel's process listens on no network port | SC-7 |
| Sandbox for agent code | SC-39 |
| Task ceilings, repeated-call breaker, agent pause and suspension | AC-6, SC-5, SI-4 |
| Pinned dependencies, SBOM, reproducible builds | SR-4, SI-7 |

## Reviewer Notes

- Review this document on any change to the sandbox, the data plane, the
  operator gate or agent identity.
