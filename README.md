<div align="center">

<a href="https://ngari.ai">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg">
  <img alt="NGARi NS-BOS Kernel. Sovereign Business Operating System. A minimal, auditable runtime for AI agents on hardware you own." src="docs/assets/banner-light.svg" width="100%">
</picture>
</a>

<br>
<br>

[![Website](https://img.shields.io/badge/website-ngari.ai-262626?style=flat-square&labelColor=0A0A0A)](https://ngari.ai)
[![Release](https://img.shields.io/github/v/tag/NGARiAI/ns-bos-kernel?style=flat-square&label=release&labelColor=0A0A0A&color=262626)](CHANGELOG.md)
[![CI](https://img.shields.io/github/actions/workflow/status/NGARiAI/ns-bos-kernel/ci.yml?branch=master&style=flat-square&label=CI&labelColor=0A0A0A&color=262626)](https://github.com/NGARiAI/ns-bos-kernel/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/NGARiAI/ns-bos-kernel/codeql.yml?branch=master&style=flat-square&label=CodeQL&labelColor=0A0A0A&color=262626)](https://github.com/NGARiAI/ns-bos-kernel/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/NGARiAI/ns-bos-kernel?style=flat-square&label=OpenSSF%20Scorecard&labelColor=0A0A0A&color=262626)](https://scorecard.dev/viewer/?uri=github.com/NGARiAI/ns-bos-kernel)
<br>
[![License](https://img.shields.io/badge/license-Apache_2.0-262626?style=flat-square&labelColor=0A0A0A)](LICENSE)
[![Python](https://img.shields.io/badge/python-%E2%89%A5_3.10-262626?style=flat-square&labelColor=0A0A0A)](#quick-start)
[![Platform](https://img.shields.io/badge/linux-aarch64_%7C_x86__64-262626?style=flat-square&labelColor=0A0A0A)](#supported-platforms)
[![Air gap](https://img.shields.io/badge/air--gap-on_by_default-262626?style=flat-square&labelColor=0A0A0A)](docs/AIR_GAP.md)
[![SBOM](https://img.shields.io/badge/SBOM-SPDX_2.3-262626?style=flat-square&labelColor=0A0A0A)](sbom/ns-bos-kernel.spdx.json)

**[Website](https://ngari.ai)** &nbsp;·&nbsp;
**[Quick start](#quick-start)** &nbsp;·&nbsp;
**[Architecture](#architecture)** &nbsp;·&nbsp;
**[Security](#security)** &nbsp;·&nbsp;
**[Documentation](#documentation)** &nbsp;·&nbsp;
**[Known limitations](KNOWN_LIMITATIONS.md)**

</div>

<br>

## Overview

The **NS-BOS Kernel** is the core of the NGARi Sovereign Business Operating System. It is a minimal, auditable runtime for AI agents on edge hardware the user owns. It provides encryption at rest, a keyed audit log, operator identity with PIV/CAC cards, a sandbox for agent code, local inference clients and inter-agent messaging, with no cloud dependency.

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>Sovereign data plane</h4>
      Records are encrypted at rest. Every kernel action lands in a keyed, hash-chained audit log you can verify and anchor off the machine.
    </td>
    <td width="50%" valign="top">
      <h4>Accountable operators</h4>
      Operators are named people with PIV/CAC cards and roles. An AI agent is sponsored by one, through a signed manifest.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>Isolated agent code</h4>
      Agent code runs in a sandbox built on namespaces and seccomp profiles, with resource limits and a documented fallback.
    </td>
    <td width="50%" valign="top">
      <h4>Local inference</h4>
      The kernel orchestrates Ollama, llama.cpp or vLLM on the device. Air-gap mode is on unless it is turned off.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>Local AI gateway</h4>
      With <code>NGARI_GATEWAY=1</code>, agent code reaches a local engine through a Unix socket service in the kernel: a key per agent, a signed-model check, the budgets and rate limits its manifest sets and a tool-call filter. It governs the calls that go through it; a process that reaches the engine's port directly skips it. See <a href="docs/GATEWAY.md"><code>docs/GATEWAY.md</code></a>.
    </td>
    <td width="50%" valign="top">
      <h4>Management console</h4>
      An optional process of its own, off until a signed change enables it and its socket unit is enabled (both ship disabled). Nine pages in a browser over TLS 1.3 with a PIV/CAC client certificate; a test login, off unless a signed change turns it on, takes a PIN on the loopback address and opens a read-only session. No page changes a setting or an agent: changes are drafted and signed at the command line. See <a href="docs/CONSOLE_PROCESS.md"><code>docs/CONSOLE_PROCESS.md</code></a>.
    </td>
  </tr>
</table>

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img alt="NS-BOS Kernel architecture: the application layer (agents, UI, API) runs on the kernel, which holds the Inference Engine, Agent Runtime, Sovereign Data Plane, Network Sync, Generative UI and HAL, on Linux." src="docs/assets/architecture-light.svg" width="100%">
</picture>

<details>
<summary>Text version</summary>

```
┌──────────────────────────────────────┐
│  Application Layer (Agents, UI, API) │
├──────────────────────────────────────┤
│  NS-BOS Kernel                       │
│  ├── Inference Engine   (Ollama,     │
│  │                      llama.cpp,   │
│  │                      vLLM)        │
│  ├── Agent Runtime     (registry,    │
│  │                      scheduler,   │
│  │                      message bus) │
│  ├── Sovereign Data     (encryption, │
│  │   Plane               audit,      │
│  │                      compliance)  │
│  ├── Network Sync      (digital      │
│  │                      twin, ledger)│
│  ├── Generative UI     (adaptive     │
│  │                      layout gen)  │
│  └── HAL               (platform     │
│                         detection,   │
│                         monitoring)  │
├──────────────────────────────────────┤
│  Linux (Ubuntu/Debian/Fedora)        │
└──────────────────────────────────────┘
```

</details>

The kernel's command line is its own interface. Two parts sit beside the layers above. The gateway runs in the kernel's process when `NGARI_GATEWAY=1` and stands between agent code that uses it and a local engine; a process that reaches the engine's port directly skips it ([`docs/GATEWAY.md`](docs/GATEWAY.md)). The console, `core/console`, is a separate optional process outside the kernel's process, off until a signed change enables it and its socket unit is enabled (both ship disabled). It reads the kernel through a Unix socket API and shows nine pages; no page changes a setting or an agent ([`docs/CONSOLE_PROCESS.md`](docs/CONSOLE_PROCESS.md), [`docs/CONSOLE_API.md`](docs/CONSOLE_API.md)). The kernel works the same with the console off.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for boundaries and data flows.

## Quick start

Requires **Linux** and **Python >= 3.10**.

```bash
# One-shot installer. Read it first, it is short: ./install.sh
./install.sh

# ...or by hand:
python3 -m venv .venv && . .venv/bin/activate
pip install -r core/kernel/requirements.txt
NGARI_DATA_DIR=~/.ngari/kernel python -m core.kernel
```

The installer sets `umask 022`. A tree made by hand, or by an earlier install under a umask such as 002, has group-writable files that the kernel refuses to load as application code. `$PREFIX` is the install prefix (default `~/.ngari/kernel`); close the tree and the directories above it with `chmod -R go-w "${PREFIX:?set PREFIX to the install prefix}/src"` and `chmod go-w "${PREFIX:?set PREFIX to the install prefix}" "$(dirname "${PREFIX:?set PREFIX to the install prefix}")"`.

The kernel runs until it is stopped with Ctrl-C (SIGINT) or SIGTERM. A first start on an empty data directory logs six warnings, one for each default agent (`CEO`, `CRO`, `Engineer`, `Worker`, `Email`, `Communications`), that the agent is not registered because no signed manifest sponsors it; [`docs/AGENT_IDENTITY.md`](docs/AGENT_IDENTITY.md) shows how to sponsor one.

> [!IMPORTANT]
> The kernel orchestrates inference. **It ships no model.** Point it at a runtime (Ollama, llama.cpp, vLLM) and weights you supply.

> [!NOTE]
> Python 3.9 will not work: the kernel's annotations use `X | None` unions, evaluated at import time with no `from __future__ import annotations`, which raises `TypeError` below 3.10. macOS and Windows are not supported.

## Supported Platforms

| Platform | Architecture | RAM | Status |
|:--|:--|:--|:--|
| NVIDIA Jetson Orin Nano / Super | `aarch64` | 8 GB+ | Beta |
| NVIDIA Jetson AGX Orin | `aarch64` | 32 GB+ | Beta |
| Raspberry Pi 5 | `aarch64` | 8 GB+ | Beta |
| x86_64 Linux | `amd64` | 8 GB+ | Beta |

Every platform is Beta. The test suite runs on x86_64 and on arm64 CI runners; no test in this repository runs on a Jetson or a Raspberry Pi board ([`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md)).

## Design principles

| | Principle |
|:--:|:--|
| **01** | **Sovereign by default**: air-gap mode is on unless it is turned off |
| **02** | **Minimal kernel**: it stores, isolates, records and enforces; behavior is layered above |
| **03** | **Auditable**: every kernel action is recorded in a keyed, hash-chained audit log |
| **04** | **Hardware-agnostic**: runs on aarch64 and x86_64 |
| **05** | **Accountable**: operators are named people with PIV/CAC cards and roles; an AI agent is sponsored by one |

## Security

- No external telemetry, and no cloud dependency for core operation
- Records stored through the data plane are encrypted at rest: with Fernet (AES-128-CBC + HMAC-SHA256) under one master key, and with AES-256-GCM under the records keys of a store with a keystore
- The default master key is a plaintext file; sealing it to a TPM 2.0 chip is opt-in ([`docs/KEY_PROVIDERS.md`](docs/KEY_PROVIDERS.md))
- Keyed, hash-chained audit logging
- Role-based access control for operators, identified by PIV/CAC cards; roles cover the gated commands and signatures only
- Air-gap mode on by default; it is a policy setting, not a network boundary ([`docs/AIR_GAP.md`](docs/AIR_GAP.md))
- SPDX 2.3 Software Bill of Materials in [`sbom/`](sbom/ns-bos-kernel.spdx.json)

Read [`SECURITY.md`](SECURITY.md) for the full posture and [`THREAT_MODEL.md`](THREAT_MODEL.md) for threat scenarios and mitigations. [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) lists what the kernel does not do today.

> [!CAUTION]
> **Please do not open a public issue for a security vulnerability.** Follow the reporting process in [`SECURITY.md`](SECURITY.md).

## Documentation

**Start here**

| Document | Description |
|:--|:--|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System architecture, boundaries, data flows |
| [`SECURITY.md`](SECURITY.md) | Security posture, controls, reporting |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Threat scenarios, attack surface, mitigations |
| [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) | What the kernel does not do today, with the page that gives the detail |
| [`core/kernel/README.md`](core/kernel/README.md) | Kernel module reference |
| [`docs/PILOT_CHECKLIST.md`](docs/PILOT_CHECKLIST.md) | Pilot checklist for one machine: each use case with its commands, success criterion, priority and a pass or fail box; the network rules for a pilot; what a pilot does not show |
| [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) | `scripts/walkthrough.py`: the whole story in eleven steps on one machine (a fresh store, a card, signed agents, the gateway, the sandbox, a runaway trip and its release, the audit log and its export, posture, the pilot commands), what each step passes on, what is skipped without a tool, and what it does not show |

**Keys, identity and cryptography**

| Document | Description |
|:--|:--|
| [`docs/KEY_PROVIDERS.md`](docs/KEY_PROVIDERS.md) | Key storage: file, TPM 2.0 or passphrase; the keystore, rotation, migration, recovery |
| [`docs/PIV_CAC.md`](docs/PIV_CAC.md) | PIV/CAC card check before key commands (opt-in) |
| [`docs/CHANGE_REQUESTS.md`](docs/CHANGE_REQUESTS.md) | Change requests for the console's settings: versions backed by audit entries, card-signed requests, a second person where a class needs one, the confirm timer and code, revert, withdraw and the emergency disable |
| [`docs/CONSOLE_TRUST.md`](docs/CONSOLE_TRUST.md) | Console trust material: the CA bundle, offline CRL import and its rollback checks, the chain and revocation check through the `openssl` program, freshness, caches, the clock floor and its acknowledgement; what is not verified |
| [`docs/CONSOLE_API.md`](docs/CONSOLE_API.md) | The console's read-only API on a Unix socket: who may connect, kernel-side sessions and their limits, the methods and their roles, the refusal reasons, the folded audit entries and the paged audit reader; what the kernel believes of the console |
| [`docs/CONSOLE_TESTS.md`](docs/CONSOLE_TESTS.md) | The console's claim tests: each claim, the test that shows it, how to run the browser tests, and what the tests do not show |
| [`docs/CONSOLE_PROCESS.md`](docs/CONSOLE_PROCESS.md) | The management console process: socket activation, idle exit, TLS 1.3 with a client certificate, sessions, the request limits and headers, the key command, the units |
| [`docs/ESIGNATURES.md`](docs/ESIGNATURES.md) | Electronic signatures on records with the PIV/CAC card, and the Part 11 clauses they meet |
| [`docs/FIPS.md`](docs/FIPS.md) | Every cryptographic primitive the kernel uses and what a FIPS 140-3 deployment would need; no compliance claimed |

**Audit, data and retention**

| Document | Description |
|:--|:--|
| [`docs/AUDIT_LOG.md`](docs/AUDIT_LOG.md) | Audit log entries, `audit verify` and `audit anchor`, what a check cannot see |
| [`docs/AUDIT_EXPORT.md`](docs/AUDIT_EXPORT.md) | Audit entries as OCSF 1.10.0 events: the mapping, what is not carried |
| [`docs/SIEM_EXPORT.md`](docs/SIEM_EXPORT.md) | The audit export: OCSF events in syslog messages to a receiver on this machine, at least once and in order; the target, the cursor, what a receiver can check |
| [`docs/SYNC_LEDGER.md`](docs/SYNC_LEDGER.md) | The chained sync ledger, and what happens to a twin that fails its checksum |
| [`docs/AGENT_STATE.md`](docs/AGENT_STATE.md) | Opt-in encryption of the agent registry, tasks and messages (`NGARI_ENCRYPT_STATE`) |
| [`docs/RETENTION.md`](docs/RETENTION.md) | Message retention: 21 years by default and at the least (`NGARI_RETENTION_DAYS`) |
| [`docs/PII_REDACTION.md`](docs/PII_REDACTION.md) | PII redaction in the audit log and the kernel's log lines (`NGARI_REDACT_PII`) |

**Agents and isolation**

| Document | Description |
|:--|:--|
| [`docs/AIR_GAP.md`](docs/AIR_GAP.md) | Air-gap mode: what `NGARI_AIR_GAP` refuses and how to turn it off |
| [`docs/SANDBOX.md`](docs/SANDBOX.md) | What agent code runs in: namespaces, the seccomp profiles, limits, the fallback |
| [`docs/AGENT_RUNTIME.md`](docs/AGENT_RUNTIME.md) | What the kernel accepts from agents and models: names, sizes, tool calls, layouts |
| [`docs/AGENT_IDENTITY.md`](docs/AGENT_IDENTITY.md) | Sponsoring an AI agent with an operator's card: the signed manifest, its permissions and when it stops checking |
| [`docs/RUNAWAY.md`](docs/RUNAWAY.md) | The runaway guard: ceilings on one task's model requests, tool calls, tokens and time, the breaker for repeated calls, what a trip is and what it does not detect |
| [`docs/API_SERVICE.md`](docs/API_SERVICE.md) | The opt-in API service (`NGARI_API_SERVICE`): a Unix socket, the peer's uid against a policy file, the methods offered, the wire format, and what it does not stop |
| [`docs/GATEWAY.md`](docs/GATEWAY.md) | The local AI gateway: a Unix socket, the peer's uid and a gateway key checked for every request, the models listing, the proxy to one engine with the signed-model check, streaming and tool-call filtering, the limits and refusal reasons, and what it does not stop |
| [`docs/MODEL_SIGNING.md`](docs/MODEL_SIGNING.md) | Signed model manifests: the owner's key pinned on the machine, the check when a model is selected, and what it cannot see |
| [`docs/CONTENT_INTAKE.md`](docs/CONTENT_INTAKE.md) | `intake check`: a text, Markdown, CSV or JSON file rebuilt as text in the sandbox, hidden characters removed and counted; HTML refused; what it does not do |

**Compliance and supply chain**

| Document | Description |
|:--|:--|
| [`docs/NIST_800_171.md`](docs/NIST_800_171.md) | NIST SP 800-171 Rev. 2 control map: what the kernel does for each requirement, with the tests that show it |
| [`docs/validation/TRACE.md`](docs/validation/TRACE.md) | Each 21 CFR Part 11 clause the kernel addresses and the tests that show it, generated by `make trace` |
| [`docs/validation/CMMC_TRACE.md`](docs/validation/CMMC_TRACE.md) | CMMC Levels 1, 2 and 3: each requirement labelled Meets, Supports, Gap, Customer responsibility or Not addressed, with its points and tests, generated by `make trace` from the control map |
| [`docs/POSTURE.md`](docs/POSTURE.md) | `posture`: named checks of the key, air gap, sandbox, state, manifests and console, each pass, fail, unverified or n/a, with the environment that was read; `aibom`: models with their SHA-256, agents with their sponsors and tools, and the console; what each does not measure |
| [`docs/OFFLINE_INSTALL.md`](docs/OFFLINE_INSTALL.md) | Installing with no network from one kit: the wheels, checksums and signature, and what it needs to match |
| [`sbom/ns-bos-kernel.spdx.json`](sbom/ns-bos-kernel.spdx.json) | SPDX 2.3 Software Bill of Materials |

**Contributing**

| Document | Description |
|:--|:--|
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development workflow, conventions, pre-commit |
| [`CI.md`](CI.md) | CI jobs, dependency locks, repository settings |
| [`RELEASING.md`](RELEASING.md) | Cutting, verifying and rebuilding a release |
| [`CHANGELOG.md`](CHANGELOG.md) | Notable changes in each release |

## Related repositories

- [`NGARiAI/ns-bos-kernel`](https://github.com/NGARiAI/ns-bos-kernel): this repository (kernel only, Apache 2.0)

## License

Licensed under the [Apache License 2.0](LICENSE). A copy also ships at [`core/kernel/LICENSE`](core/kernel/LICENSE).

<br>

<div align="center">
<a href="https://ngari.ai">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ngari-logo-white.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/ngari-logo-black.svg">
  <img alt="NGARi" src="docs/assets/ngari-logo-black.svg" height="28">
</picture>
</a>
<br>
<sub>Sovereign AI. Sovereign infrastructure. Security as the foundation.</sub>
<br>
<sub><a href="https://ngari.ai">ngari.ai</a></sub>
</div>
