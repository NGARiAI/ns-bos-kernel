# End-to-end walkthrough

`scripts/walkthrough.py` runs the whole story of the kernel on one machine, in
eleven steps, and prints one line for each: its number, PASS, FAIL or SKIP,
and a reason. Every step runs the kernel's own code: its entry point, its
commands, its gateway, its sandbox, its runaway guard and its audit export.
The inference engine is a small server of the script's own on a loopback
port, and the card is a SoftHSM token. On the 4-core development machine the
script takes about 38 seconds and the test file also takes about 38 seconds. In
the script step 11 is about 30 of them, and use case 2 alone about 7. A slower
machine takes longer.
`tests/test_walkthrough.py` runs the same steps through the script's `run`
function, so the page, the script and the test describe one thing.

The run is a demonstration and a test of what the kernel does on this
machine. It states no result about any deployment, and it shows none of the
limits in `KNOWN_LIMITATIONS.md` lifted. The last section says what it does
not show.

## Running it

    python scripts/walkthrough.py [--workdir DIR] [--require-card]
                                  [--require-bwrap] [--require-tpm]
    make walkthrough [WORKDIR=DIR]

The work directory must be new or empty. Without `--workdir` the script makes
one under `/var/tmp`, on disk, and prints its path. It holds the store, the
software TPM's state, the SoftHSM token, the received export and
`walkthrough.json`; delete it with `rm -rf` when the run is looked at. It
holds test keys only, made for the run, and the run puts none of them
anywhere else:

- the SoftHSM token under `card/` with the private key of the operator's card,
  and the software TPM's state under `tpm/`, which seals the store's keys;
- the store's keys under `data/sovereign/keys/` (the sealed key-encryption key
  and the keystore on a TPM store, `master.key` on a file store) and its
  operator's certificate;
- the pilot's stores under `pilot/`, which are on the file provider and hold a
  plaintext `master.key` each (`data`, `monitor` and `data-copy`), and a copy of
  the walkthrough's keystore (`keystore-copy`);
- the pilot's model signing key `pilot/models/signer.key`, encrypted;
- the card's PIN file `pin` and the passphrase file `pilot/models/pass`, which
  the run removes when it ends, on a failure too;
- the model owner's key of step 3, whose private half is removed once it has
  signed; only `owner/signer.pub` stays.

The PIN of the test token and the other test secrets of the run are given to
the tools they belong to on their command lines (`pkcs11-tool --pin`,
`softhsm2-util --pin`), where any process of the machine can read them for the
moment each runs. The token holds nothing but the keys of the run, so the
script accepts this; do not point it at a token that matters.

| Option | Effect |
|--------|--------|
| `--workdir DIR` | Where the run works and writes. |
| `--require-card` | A missing SoftHSM is a failure, not a skip (`NGARI_REQUIRE_PKCS11_SIM=1` does the same). |
| `--require-bwrap` | A missing bubblewrap is a failure (`NGARI_REQUIRE_BWRAP=1`). |
| `--require-tpm` | A software TPM that cannot be made is a failure (`NGARI_REQUIRE_TPM_SIM=1`). |

`NGARI_WALKTHROUGH_TIMEOUT_SCALE` multiplies every wait and timeout of the
run by a number from 1 to 20, for a slow machine; a value that is not a finite
number is 1. The run clears every
`NGARI_` setting of the shell first, so the kernel runs as shipped, and puts
the environment back when it ends.

The exit status is 0 when no step fails and 1 when one does. A skipped step
is not a failure unless a `--require` option or its variable asks for the
tool. The last line counts the passes, skips and failures and names what
falls short of the whole story: a store that is a file store and not a
software TPM store, an export checked for links only, and the use cases of
step 11 that were skipped. It ends "the run is not complete" when anything is
skipped or named. Use cases 1 and 12 cannot run in a script, so the note is
always there. `walkthrough.json` in the work directory holds the run's `ok`
and `complete`, the notes, the audit log's final head hash and, for each step,
its number, name, status, reason and seconds. The run never
prints the card's PIN, a gateway key or a key of the store, and replaces the
PIN with `<hidden>` if a message would carry it. What the libraries logged
during a step goes to `steps.log` in the work directory.

## The Python environment

Run the script from the repository root, with the interpreter of a virtual
environment that holds the runtime lock (`pip install -r
core/kernel/requirements.txt`, as the README's Quick start does). The test file
needs the dev lock as well (`pip install -r core/kernel/requirements-dev.txt`).

## What the machine needs

| Needs | Used by | Without it |
|-------|---------|------------|
| `tpm2-tools` with the libtpms TCTI | Step 1: the store is a software TPM store | The store is a file-key store, step 9 checks the links only, use case 13 of step 11 is skipped; with `--require-tpm` step 1 fails |
| SoftHSM, `pkcs11-tool` | Steps 2 to 7, and use cases 5, 6, 8 and 10 of step 11 | Step 2 is SKIP and the steps that need the card say so; with `--require-card` step 2 fails |
| bubblewrap | Steps 5 and 6 | Both are SKIP; with `--require-bwrap` they fail |
| `unshare` with user namespaces | Use case 2 of step 11 | That use case is SKIP |
| `openssl` | Use case 9 of step 11 | That use case is SKIP |

The script never opens `/dev/tpm0` or `/dev/tpmrm0`, never runs `tpm2_clear`
and writes no NV index: the software TPM is a state file in the work
directory, named by an explicit TCTI.

## The steps

1. **Install a fresh store.** `python -m core.kernel` starts on a new data
   directory with `NGARI_KEY_PROVIDER=tpm2` and the software TPM, records
   its start and is stopped with SIGINT. The step passes when the store has a
   keystore sealed under the TPM (an AES-256-GCM records key, an AES-256-GCM
   state key and an HMAC-SHA-256 audit key), `keys status` reads it, and
   `audit verify` passes. It stops the run when it fails. Where tpm2-tools
   cannot make a software TPM the store is a file store, the step says so and
   the last line notes it.
2. **Enrol an operator with a card.** The script makes a SoftHSM token with
   an EC P-256 key and its certificate. `keys card-check` has the card sign a
   fresh challenge and writes its certificate; `keys pin-operator` pins it for
   the operator `walk-op`. The step passes when the check shows the
   certificate pinned and the log holds `operator_pinned`.
3. **Sponsor agents with signed limits.** A model owner's key signs a list
   with one model; the list is pinned and the gateway's policy file is
   written. `agents sponsor`, with the card, signs version 2 manifests for
   three agents: Analyst (two models, 2 requests a minute), Capped (900
   tokens a day) and Worker (a ceiling of 2 steps a task). The step passes
   when each manifest checks, carries its limits and names the operator as
   its sponsor.
4. **Start the gateway against the fake engine.** With `NGARI_GATEWAY=1` and
   `NGARI_ENGINE_ADDRESS` set, the script builds a kernel, registers the
   three agents and builds and starts the gateway the way
   `python -m core.kernel` does (`docs/GATEWAY.md`, Starting the gateway). It
   passes when the socket exists and `gateway_started` is in the log.
5. **Run agent code in the sandbox through the gateway.**
   `Gateway.launcher.run` runs code as Analyst in bubblewrap at the
   `restricted` seccomp profile. The code sends a chat request through its
   inherited descriptor with the client the run is given, and gets the fake
   engine's reply. The code then makes one connection to the engine's
   loopback port itself. Before the run, the same probe is made from the host
   in a process of its own as a control: it must connect and the engine must
   see it exactly once, so the probe is known to work. The sandbox's probe must
   then be refused (`ECONNREFUSED`, `ENETUNREACH` or `EHOSTUNREACH`), not time
   out or fail some other way, and the engine's count of the probe must not
   rise. The step passes when the reply is the engine's, the engine was asked,
   the probes behave so, the run's model list holds only the signed model it
   may use, the log holds `gateway_request` and `gateway_call`, and the run's
   key was revoked when the run ended.
6. **Show the governance.** Three refusals of the gateway, each from agent
   code in the sandbox: a model the agent's manifest grants and the signed
   list does not hold (403, `model not verified`), a model its manifest does
   not grant (403, `model not permitted`), and, for Analyst, a request over
   its rate (served until the rate of 2 a minute is used, then 429, `rate limit
   exceeded`). Capped is served once and its second request is refused 429,
   `token budget exceeded`. The step passes on exactly those statuses and
   words, within five tries for the rate limit, and fails on any other, a 429
   with other words included. The refusals are folded into the log when the
   gateway stops; step 8 checks them there.
7. **Trip the runaway guard and release it.** A scripted agent, Worker, runs
   a task whose handler is the kernel's tool loop against the fake engine,
   which answers every request with a tool call for a new city. The script
   points the kernel's own Ollama client at the fake engine's loopback port,
   and its tool dispatcher answers `{}` to every call. The loop is
   stopped at Worker's ceiling of 2 steps; the engine was asked twice, and
   the agent is paused. `agents trips` lists the open trip. The operator's
   card releases it with `agents release --resume --extend task_steps 2`,
   with the agent's name typed. The step passes when the pause is gone, the
   agent's manifest checks again and the log holds `runaway_tripped` and
   `runaway_released`.
8. **Verify the audit log chain.** The kernel and the gateway are stopped
   (which writes the folded refusals, `gateway_stopped` and `kernel_stopped`)
   and `audit verify` checks the hashes, the chain and the MACs. It passes
   when the log verifies and holds the entries of each earlier step that
   passed, and each refusal reason of step 6.
9. **Export the audit log and verify the export.** `audit export target set`
   points the export at a TCP listener of the script on loopback; `audit
   export run` sends each entry as an OCSF event in an RFC 5424 message
   (`docs/SIEM_EXPORT.md`). On a software TPM store a signed checkpoint is
   made once the receiver has the whole log, and the receiver has its entry
   too; `audit verify-export` then checks the stored messages with the
   node's public key and the checkpoints, so the last entry held is covered
   by a signature of the TPM key. On a file store the check is links only
   (`--no-anchor`). The step passes when `audit verify-export` exits 0 and,
   on a software TPM store, reports the export verified with a signed
   checkpoint matching: a links-only result does not pass there.
10. **Read the posture report.** `posture --json` runs on the store and the
    script prints every check with its status and reason, as the report gives
    them. On a software TPM store the report fails `key_hardware_bound` (the TPM is
    software), `pcr_policy`, `agent_state_encryption` (state encryption is
    off) and `engines_bypass` (the fake engine listens on loopback, where a
    process of the host can reach it), and leaves `unverified` the checks
    that rest on the shell's environment. The step passes when the report
    holds the named checks and gives `audit_log` and `runaway_trips` as pass
    and `key_hardware_bound` and `engines_bypass` as fail, which is what it
    says on this machine. It is a printout, not a verdict, and says nothing
    about any standard.
11. **Run the pilot checklist's commands that run offline.** The commands of
    `docs/PILOT_CHECKLIST.md`, use case by use case, each on a data directory
    of its own in the work directory (the walkthrough's store is left as it
    is), each with the page's success test. Where the page has a person type
    a PIN, the script gives `--pin-file`, which the same commands take.

    | Use case | Result |
    |----------|--------|
    | 1 Install from the offline kit | SKIP: the kit is built with the network and installed as root with the network cut |
    | 2 No off-machine socket | `scripts/zero_egress.py --require-namespace` |
    | 3 Air-gap mode recorded | The kernel is started and stopped; `audit show` |
    | 4 Unsponsored agents recorded, then refused | Monitor mode, then enforcement, on a store of its own |
    | 5 Enrol a card and sponsor an agent | Needs the card of step 2 |
    | 6 Suspend and resume | Needs the card |
    | 7 Verify the log and keep an anchor | A copy with its last entries removed passes alone and fails against the anchor |
    | 8 Sign an anchor with the card | Needs the card |
    | 9 Check a model against the signed manifest | An encrypted key made with `openssl`, as `docs/MODEL_SIGNING.md` shows |
    | 10 Posture and the AI bill of materials | `posture --pid` of a running kernel; needs the card |
    | 11 Encrypt agent state | `NGARI_ENCRYPT_STATE=1`; the plaintext state of the earlier starts is recorded as encrypted |
    | 12 Recover a store with a bundle | SKIP: it asks for passphrases at a terminal |
    | 13 Rotate a key | On a copy of the walkthrough's whole data directory (audit log and sealed keys included); needs the software TPM store |

    The step passes when no use case fails and at least one ran. A use case
    that is skipped says why.

## What it does not show

- **No hardware key storage.** The TPM is software, in a file the script
  made, and the card is SoftHSM. Posture says so: `key_hardware_bound`
  fails. Nothing here tests a physical TPM, a PIV or CAC card and reader, or
  a Jetson or other board.
- **No engine confinement.** The gateway governs what the agents it runs
  send. A process of the host can still reach the engine's port directly,
  which is the posture failure of step 10, and the run does not close the
  port. What step 5 tests is narrower: one connection from agent code in the
  sandbox to the engine's port is refused, where the same probe from the host
  connects, and the engine's count of the probe does not rise. The refusal
  comes from the network namespace bubblewrap gives the run, which has no
  route to the host's loopback; the `restricted` seccomp profile does not
  block `socket` or `connect` (only `strict` does). It is one probe on one
  port, not a scan.
- **A fake engine.** The engine answers fixed replies. The run shows
  nothing about a real model's answers, speed, memory use or tool-calling.
  The model's digest is the one the fake engine reports.
- **One machine.** There is no second node, no sync and no fleet.
- **No standard is shown to be met.** The run states no result for NIST
  SP 800-171, CMMC, FIPS 140-3 or any other framework, and the kernel's
  cryptography runs in no module that has been through FIPS 140-3 validation
  (`docs/FIPS.md`). The posture
  and the pilot lines are what the commands print.
- **The pilot's limits stand.** `docs/PILOT_CHECKLIST.md`, What this pilot
  does not show, applies to step 11.
- **The log is not proof against its keyholder.** A holder of the store's
  keys can rewrite the log; the checks in steps 8 and 9 catch a log cut,
  edited or reordered by someone without them (`docs/AUDIT_LOG.md`, What a
  check cannot see).

## The test

`tests/test_walkthrough.py` runs the script's `run` in a temporary
directory and fails on any FAIL line. It also checks the summary file, the
log head, the posture lines, the removal of the PIN file and that no PIN or
gateway key is in what the run printed or wrote. A step skipped for a missing
tool skips the test after the rest has held. A time limit of 300 seconds,
stretched by `NGARI_WALKTHROUGH_TIMEOUT_SCALE`, ends a run that waits too long.

The same file tests what decides a step's status: a skip or a failure, a step
that needs another, the `--require` options, the exit status, the summary
line, the fake engine and the receiver. It also gives each step's check the
outcomes that must fail it: no 429 where the rate limit is shown, a 403 with
the wrong words, a 429 with the words of another refusal, a trip that is not
the step ceiling, an engine asked 3 times, an export on a TPM store that
verifies with links only, a posture report that passes `key_hardware_bound`
or `engines_bypass` or lacks a named check, and sandboxed code that reaches
the engine's port.
