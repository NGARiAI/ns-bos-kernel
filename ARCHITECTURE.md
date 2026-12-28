# NS-BOS Kernel Architecture

## Design Principles

1. **Sovereign by default.** No cloud dependency. Air-gap mode is on unless
   it is turned off (`docs/AIR_GAP.md`).
2. **Minimal kernel.** The kernel stores, isolates, records and enforces.
   Agent behavior, tools and user interfaces belong to the application.
3. **Auditable.** Every kernel action, key operation, operator sign-in and
   electronic signature is recorded in a keyed, hash-chained audit log
   (`docs/AUDIT_LOG.md`).
4. **Hardware-agnostic.** One codebase for aarch64 and x86_64.
5. **Accountable.** Operators are named people identified by PIV/CAC cards
   and hold roles. An AI agent is sponsored by a named operator
   (`docs/AGENT_IDENTITY.md`).

## Layers

```
+------------------------------------------------------+
|  Application                                         |
|  Agent behavior, tools, user interface               |
+------------------------------------------------------+
|  NS-BOS Kernel                                       |
|  Data plane      encryption, keys, audit log,        |
|                  operators, roles, signatures        |
|  Agent runtime   registry, task scheduler,           |
|                  message bus                         |
|  Network sync    digital twin, sync ledger           |
|  Libraries       inference clients, sandbox,         |
|                  generative UI                       |
+------------------------------------------------------+
|  Hardware abstraction layer                          |
|  Platform detection, utilization, temperature        |
+------------------------------------------------------+
|  Linux, bubblewrap, TPM 2.0, PKCS#11                 |
+------------------------------------------------------+
```

### Kernel and Application Boundary

| Concern | Owner | Division of work |
|---------|-------|------------------|
| Encryption at rest | Kernel | The kernel encrypts and decrypts; the application reads and writes through it |
| Master key custody | Kernel | One master key in a file or sealed to a TPM 2.0 chip; or a keystore, its working keys wrapped under a key-encryption key sealed to a TPM 2.0 chip or derived from a passphrase (`docs/KEY_PROVIDERS.md`) |
| Audit logging | Kernel | The kernel writes and verifies; the application reads |
| Operator identity and roles | Kernel | PIV/CAC cards, named operators and roles (`docs/PIV_CAC.md`) |
| Electronic signatures | Kernel | Bound to the record and the signer's card (`docs/ESIGNATURES.md`) |
| Agent sponsorship | Kernel | A card-signed manifest per agent (`docs/AGENT_IDENTITY.md`) |
| Agent lifecycle | Kernel | The kernel keeps the registry and state; the application defines behavior |
| Code isolation | Kernel | The kernel provides the sandbox; the application supplies the code |
| Inference | Shared | The kernel provides clients bound to this machine; the application chooses the model and the prompt |
| Model calls from agent code | Kernel | With `NGARI_GATEWAY=1`, a gateway on a Unix socket gives each agent its own key, lists only signed models, applies the budgets and rate limits its manifest sets and filters tool calls. It governs the calls that go through it: a process that reaches the engine's loopback port directly skips it until the operating system confines the engine (`docs/GATEWAY.md`) |
| Running tasks | Application | The kernel stores tasks; the application runs the queue |
| Tools | Application | The application implements and dispatches tools |
| User interface | Application | The kernel's own interface is its command line, where changes are drafted and signed. The optional console in this repository is a separate process (row below); an application builds any other |
| Reading state in a browser | Console | An optional process of its own, off until a signed change enables it and its socket unit is enabled (both ship disabled): nine pages over TLS 1.3 with a PIV/CAC client certificate, none of which changes a setting or an agent, sessions held by the kernel, a loopback bind as shipped. A test login, off unless a signed change turns it on, takes a PIN on the loopback address instead of a card and opens a read-only session (`docs/CONSOLE_PROCESS.md`, `docs/CONSOLE_API.md`) |

## Modules

```
NSBOSKernel
 ├── HAL (hardware detection, monitoring)
 │    └── PlatformType enum (JETSON_NANO, JETSON_AGX_ORIN, JETSON_THOR, X86_64,
 │                          ARM64, RASPBERRY_PI, CLOUD_VM, UNKNOWN)
 ├── SovereignDataPlane
 │    ├── Fernet (AES-128-CBC + HMAC-SHA256) under one master key, or
 │    │   AES-256-GCM under a keystore's rotated records keys
 │    ├── Keyed, hash-chained audit log
 │    ├── Key provider (file, TPM 2.0 sealed, or passphrase)
 │    └── Operators, roles, electronic signatures, agent manifests
 ├── Gateway (off unless NGARI_GATEWAY=1; in the kernel's process)
 │    ├── Unix socket service, a gateway key per agent
 │    ├── Signed-model check, budgets and rate limits where the manifest sets them
 │    └── Proxy to one local engine, tool-call filter
 ├── AgentRuntime
 │    ├── AgentRegistry (persistent agent state)
 │    ├── TaskScheduler (priority queue)
 │    └── InterAgentCommunication (publish and subscribe, one file per message)
 └── NetworkSynchronization
      ├── Digital twin (versioned, checksummed)
      ├── Hash-chained sync ledger
      └── SyncMode (LOCAL_ONLY, PEER_TO_PEER, CLOUD_SYNC, HYBRID)

Console (core/console; a separate process outside the kernel's process, optional)
 ├── Nine pages in a browser, TLS 1.3, PIV/CAC client certificate (or a loopback PIN test login, read-only); none changes a setting or an agent
 └── Asks the kernel's console API on a Unix socket; the kernel holds the authoritative sessions; the console keeps only a hash of each cookie

Libraries an application builds itself
 ├── InferenceEngineManager (Ollama, llama.cpp, vLLM clients; model registry)
 ├── BwrapSandbox (bubblewrap namespaces, seccomp filter)
 └── GenerativeUIEngine (layout generation, behavior tracking)
```

Only `LOCAL_ONLY` is accepted while air-gap mode is on. No sync mode sends
data today: the kernel has no peer discovery and no transport between
nodes.

## Data Flow

### Task Execution

```
Application → NSBOSKernel.create_task(agent_id, action, payload)
  → TaskScheduler.create_task()        the task is saved and audited
Application → TaskScheduler.process_queue()
  → TaskScheduler.execute_task()
    → handler registered for the action
  → result stored in the task
```

The kernel stores tasks and does not run them. An application registers a
handler for each action and calls `process_queue()`.

### Tool Calls From a Model

`chat_with_tools` sends a prompt to a local engine and dispatches the tool
calls in the reply through a dispatcher the application supplies. Only
tools the caller declared are dispatched, up to a fixed number per
conversation, and only with arguments that fit the tool's declared
parameters, a subset of JSON Schema checked in
`inference/schema_check.py`. A reply with a refused call runs none of its
calls. After 2 repairs the loop raises `OutputCheckFailed` to the
application, and each refusal reaches the manager's audit hook as
`output_check_refused` (`docs/AGENT_RUNTIME.md`).

## Data Layout

Under `$NGARI_DATA_DIR`, mode 0700:

| Path | Holds | Protection |
|------|-------|------------|
| `sovereign/keys/` | The master key or its TPM-sealed form; or a keystore with its key-encryption key sealed, or the salt it is derived from with a passphrase | Mode 0600; sealed to the TPM with the `tpm2` provider |
| `sovereign/encrypted/` | Records stored through the data plane | Encrypted |
| `sovereign/audit/sovereign_audit.log` | The audit log | Plaintext, hash-chained, keyed |
| `sovereign/operators/`, `sovereign/roles.json` | Operator certificates, names and roles | Mode 0600 |
| `sovereign/agents/` | Agent manifests | Card-signed, mode 0600 |
| `sovereign/api_policy.json`, `sovereign/run/api.sock` | With the API service on: the uids that may call and their groups, and the socket it listens on (`docs/API_SERVICE.md`) | Mode 0600; the socket's directory mode 0700 |
| `sovereign/run/gateway/gateway.sock` | With the gateway service built: the socket it listens on (`docs/GATEWAY.md`) | Mode 0600 in a directory of mode 0700; 0660 and 0710 in a group when `NGARI_GATEWAY_GROUP` is set |
| `agents/registry/`, `agents/tasks/`, `agents/comm/` | Agent registry, tasks and messages | Plaintext by default; encrypted with `NGARI_ENCRYPT_STATE=1` (`docs/AGENT_STATE.md`) |
| `sync/` | Digital twin, fleet file, sync ledger | Plaintext; the ledger is hash-chained |
| `logs/kernel.log` | The kernel's log | Mode 0600; personal data masked |

A component constructed directly, outside `NSBOSKernel`, takes its
directory as an argument. Given none, it uses its own default under the
data directory, which is not always the kernel's path for it; pass the
directory explicitly to share the kernel's files.

## Configuration

The kernel is configured through environment variables. `python -m
core.kernel` takes no options; its `keys`, `audit`, `state`, `records` and
`agents` commands take `--data-dir`.

| Variable | Default | Description |
|----------|---------|-------------|
| `NGARI_DATA_DIR` | `~/.ngari/kernel/` | Root data directory |
| `NGARI_AIR_GAP` | `true` | Keep the kernel's network calls on this machine (`docs/AIR_GAP.md`) |
| `NGARI_KEY_PROVIDER` | `file` | Where the keys live: `file`, `tpm2` or `passphrase` |
| `NGARI_PASSPHRASE_FILE` | none | The owner-only file the `passphrase` provider reads the store passphrase from; without it the passphrase is typed at the terminal |
| `NGARI_TPM_TCTI` | `device:/dev/tpmrm0` | TPM connection for the `tpm2` provider |
| `NGARI_TPM_TIMEOUT` | `30` | Seconds per tpm2-tools call |
| `NGARI_TPM_PCRS` | unset | PCR selection for the key-encryption key a new `tpm2` store seals at its first start, and for `keys restore` |
| `NGARI_KEY_ROTATION_DAYS`, `NGARI_KEY_REWRITE_BATCH` | `90`, `64` | For a store with a keystore: the age at which a running kernel rotates its records, state and audit keys (`0` for never), and how many old records it moves to the new key at each tick (`docs/KEY_PROVIDERS.md`) |
| `NGARI_PASSPHRASE_FILE` | unset | With the `passphrase` key provider: the path of a file holding the store passphrase; unset, it is typed at the terminal (`docs/KEY_PROVIDERS.md`) |
| `NGARI_OPERATOR_AUTH` | `off` | `card`: key commands need the operator's PIV/CAC card |
| `NGARI_OPERATOR_IDLE_DAYS` | unset | Days without use after which an operator's card is refused (`docs/PIV_CAC.md`) |
| `NGARI_PKCS11_MODULE`, `NGARI_PKCS11_TOKEN`, `NGARI_PKCS11_KEY_ID` | see `docs/PIV_CAC.md` | Which card and key to use |
| `NGARI_ALLOW_UNSPONSORED_AGENTS` | unset | `1`: register an agent whose manifest does not check (`docs/AGENT_IDENTITY.md`) |
| `NGARI_ENCRYPT_STATE` | unset | `1`: encrypt the agent registry, tasks and messages |
| `NGARI_API_SERVICE` | unset | `1`: offer some of the kernel's calls to other processes of the kernel's user and root on a Unix socket, by uid; a value other than `1`, `0` or empty stops the start (`docs/API_SERVICE.md`) |
| `NGARI_FIPS` | unset | `1`: refuse to start unless the cryptographic libraries are FIPS-only (`docs/FIPS.md`) |
| `NGARI_RETENTION_DAYS` | `7671` | Days inter-agent messages are kept (`docs/RETENTION.md`) |
| `NGARI_REDACT_PII` | on | Mask personal data in the kernel's log lines |
| `NGARI_SANDBOX_REQUIRE_BWRAP` | unset | `1`: refuse agent code when bubblewrap is missing |
| `NGARI_AUDIT_CHECKPOINT_ENTRIES`, `NGARI_AUDIT_CHECKPOINT_MINUTES` | `1000`, `60` | How often a node with the `tpm2` key provider signs an audit checkpoint; `0` turns one off (`docs/AUDIT_LOG.md`) |
| `NGARI_SANDBOX_CGROUP` | unset | A cgroup v2 group for the kernel to make one child per sandbox run in, bounding each run's memory and tasks (`docs/SANDBOX.md`) |

## Sandbox

Agent code runs through `BwrapSandbox.execute_python()`: bubblewrap
namespaces (user, PID, network, IPC, UTS, mount), the user `nobody`, no
network interface, a read-only root, sized temporary file systems, a
seccomp filter and resource limits. `docs/SANDBOX.md` gives every limit and
what a run can and cannot reach. The Python import blocklist inside the
sandbox guards against accidents and is not the boundary; bubblewrap and
the seccomp filter are.

## Status

| Area | State |
|------|-------|
| Encryption at rest, key providers (file, TPM 2.0), recovery bundles | Built |
| Keyed, hash-chained audit log with verification and anchors | Built |
| Operator identity (PIV/CAC), roles, electronic signatures | Built |
| Sandbox with seccomp filters for x86_64 and aarch64 | Built |
| Air-gap mode | Built |
| Agent manifests signed by a sponsor; unsponsored agents refused; actions recorded under the agent and its sponsor; manifest permissions enforced | Built |
| Suspension of an agent, and one-time approval of a call outside its manifest, with an operator's card | Built |
| Sync between nodes, peer discovery | Planned |
| Model signing and verification at load | Planned |

## Related Documents

- `THREAT_MODEL.md`: security threat model
- `SECURITY.md`: security controls and reporting
- `CONTRIBUTING.md`: development workflow
- `core/kernel/README.md`: kernel module reference
- `docs/`: one page per feature, listed in `README.md`
