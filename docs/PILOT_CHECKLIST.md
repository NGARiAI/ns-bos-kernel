# Pilot checklist

A pilot runs the kernel on one machine for a set time and checks what it
does against this list. It is written for two readers: the customer's
security team, who decide what counts as a pass, and the operator who runs
the commands. Every use case below is something the kernel does in this
release. Each one names the commands, the result a person can check, and
the page and tests that state it.

The kernel is Beta on every platform (`README.md`). A pass here shows what
the kernel did on the pilot machine. It does not show that a deployment
meets a standard, and the kernel claims no compliance (`docs/FIPS.md`,
`docs/NIST_800_171.md`).

## The sheet

| # | Use case | Priority | Pass | Fail |
|---|----------|----------|------|------|
| 1 | Install from the offline kit with the network cut | must-have | [ ] | [ ] |
| 2 | Start with no network and show the kernel holds no off-machine socket | must-have | [ ] | [ ] |
| 3 | See air-gap mode on and recorded | must-have | [ ] | [ ] |
| 4 | Watch unsponsored agents recorded, then refused | must-have | [ ] | [ ] |
| 5 | Enrol an operator card and sponsor an agent | must-have | [ ] | [ ] |
| 6 | Suspend and resume an agent with a card | must-have | [ ] | [ ] |
| 7 | Verify the audit log and keep an anchor | must-have | [ ] | [ ] |
| 8 | Sign an audit anchor with the operator's card | nice-to-have | [ ] | [ ] |
| 9 | Check a model against the owner's signed manifest | must-have | [ ] | [ ] |
| 10 | Read the posture report and the AI bill of materials | must-have | [ ] | [ ] |
| 11 | Encrypt agent state | nice-to-have | [ ] | [ ] |
| 12 | Recover a store with a recovery bundle | must-have | [ ] | [ ] |
| 13 | Rotate a key | must-have | [ ] | [ ] |
| 14 | Call a model through the gateway with an agent's key | must-have | [ ] | [ ] |
| 15 | Trip the runaway guard on a signed ceiling and release the agent with a card | must-have | [ ] | [ ] |
| 16 | Export the audit log to a local receiver and check the copy | nice-to-have | [ ] | [ ] |
| 17 | Read the console in a browser over TLS 1.3 and export evidence | nice-to-have | [ ] | [ ] |

Pilot record, filled in by hand:

- Machine and architecture:
- Kernel version (the start banner shows it):
- Start date and end date:
- Card used: SoftHSM, or a physical card and reader (say which):
- Signed off by the customer's security team (role and date):

## What the pilot needs

The build machine, for use case 1 (`docs/OFFLINE_INSTALL.md`, Build the
kit):

- The network, `make`, `git` and a clean checkout of the release.
- The same Python minor version and implementation, the same machine and
  system as the pilot machine, and a C library that is the pilot machine's
  or older.

The pilot machine:

- Linux and Python 3.10 or newer (`README.md`), with the `venv` module
  (Debian and Ubuntu: `python3-venv`).
- A root shell opened with `sudo -i` or `su -` for the install
  (`docs/OFFLINE_INSTALL.md`, Install on the target).
- `sha256sum` for a kit with no signature, or `ssh-keygen` for a signed kit.
- bubblewrap, for agent code with air-gap mode on (`docs/AIR_GAP.md`).
  The offline kit does not carry it (`docs/OFFLINE_INSTALL.md`).
- `unshare` from util-linux, and user namespaces allowed, for use case 2.
- `pgrep`, for use cases 10 and 11.
- For use case 9: `openssl` on the model owner's machine, and a model file
  to sign.
- For use case 14: an inference engine on loopback that the kernel's proxy
  serves (Ollama), holding one model, owned by the kernel's user or root or
  named in `NGARI_ENGINE_UID` (Ollama's Linux service runs as `ollama`), and
  an HTTP client that can use a Unix socket. For use case 15: an application the pilot writes, which runs a task
  through the kernel's scheduler; this release ships none, and no command
  runs a task. The script of `docs/WALKTHROUGH.md` shows use cases 14 and 15
  with a fake engine.
- For use case 16: a receiver on loopback, run as the kernel's user, that
  stores the messages it is sent byte for byte in a file, with no header of
  its own (`docs/SIEM_EXPORT.md`, The file). rsyslog's default file template
  rewrites a message and does not do this.
- For use case 17: root, `systemd`, a second operator with a card, the CA
  that issued the cards and its CRL, a browser that presents a card's
  certificate, the console's own environment and UI files, and the system
  OpenSSL's FIPS provider with `/etc/ns-bos/fipsmodule.cnf`,
  `/etc/ns-bos/kernel-openssl.cnf` and `/etc/ns-bos/console-openssl.cnf`
  (the steps are in the use case).
- For the card steps (use cases 5, 6, 8, 14, 15 and 17): OpenSC (`pkcs11-tool`) and
  either SoftHSM (`softhsm2-util`) or a PIV/CAC card and a reader with
  `pcscd` (`docs/PIV_CAC.md`, Reader setup and Settings).
- Install these when the machine is prepared, from the operating system's
  packages or its offline media. The pilot itself runs with the network
  cut.
- A new, empty data directory owned by the user who runs the pilot. Every
  command below reads it from the shell.
- Test data only. Nothing in the pilot holds production data.

Make the data directories once, as root (`USER` is the user who runs the
pilot). A user who is not root cannot make a directory under `/srv`, and the
kernel stops with `Permission denied` when it cannot write its data
directory. Use cases 4, 7 and 12 use the other three, and use case 12 writes
to a directory on removable media, here `/media/usb`, which the same user
must be able to write:

```sh
install -d -m 700 -o USER /srv/ngari-pilot /srv/ngari-pilot-monitor /srv/ngari-pilot-copy /srv/ngari-pilot-keys
```

Then, as that user, put the installed environment first on the path and set
the data directory once:

```sh
export PATH=/opt/ns-bos/bin:$PATH
export NGARI_DATA_DIR=/srv/ngari-pilot
```

Run the commands from the environment use case 1 installs: `python` below
is `/opt/ns-bos/bin/python`, which the `PATH` line above puts first (Debian
13 has no `python` of its own), and `/opt/ns-bos/bin/ns-bos` is the same
entry point as `python -m core.kernel`.

## Cards

Every card step is tested against SoftHSM, a software token, and not with
a physical PIV/CAC card and reader (`KNOWN_LIMITATIONS.md`,
`docs/PIV_CAC.md`). A physical card replaces SoftHSM in the steps below,
and that has not been tested: such a run is a hand test, and `keys
card-check` is its first step.

For SoftHSM, make a token with `softhsm2-util --init-token`, and write an
EC P-256 key and its certificate to it under object ID `01` with
`pkcs11-tool --write-object`, as `tests/conftest.py` does. Give the token a
user PIN that is not a factory value (`123456`, `12345678` or `00000000`):
`keys pin-operator` refuses one, and so does use case 5. The kernel's
default module is OpenSC's, so name the SoftHSM library (the Debian and
Ubuntu path is shown), the token's label, and the object ID:

```sh
export NGARI_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
export NGARI_PKCS11_TOKEN=operator
export NGARI_PKCS11_KEY_ID=01
```

With SoftHSM `keys card-check` and `keys pin-operator` print `no card could be
found in a reader`, and every command that reads the card's tries before its
PIN says the tries left are unknown: SoftHSM has no reader and does not report
its tries, and the commands go on. Those that read the tries are the gate
commands (`keys pin-operator` among them), `changes sign`, `approve`,
`confirm` and `revert`, `agents resume`, `agents release`, `agents approve`,
`agents deny`, `gateway keys mint` and `console clock-ack`. `agents sponsor`,
`agents suspend`, `records sign` and `audit anchor --sign` send the PIN
without reading them and print neither warning (`docs/PIV_CAC.md`, Checks on a
card before its PIN). `keys pin-operator` asks `Insert the new operator's
card, then press Enter.` before it asks for the PIN: press Enter (use cases 5
and 17).

With a physical card, leave `NGARI_PKCS11_MODULE` unset (OpenSC's module
is the default) and set `NGARI_PKCS11_KEY_ID` only for a slot other than
9A.

## Use cases

### 1. Install from the offline kit with the network cut

**Priority:** must-have

**Do:** on the build machine, build the kit from a clean checkout of the
release. Carry the archive to the pilot machine on removable media, and
carry its checksum (a kit with no signature) or the release key and
`scripts/release.py` (a signed kit) by another way. Cut the pilot
machine's network, then follow `docs/OFFLINE_INSTALL.md` (A kit with no
signature, or A signed kit) word for word, in a root shell. The procedure
ends by running `ns-bos --help` and removing what it unpacked:

```sh
# on the build machine, with the network
make build
make offline-kit
# on the pilot machine, the last step of the procedure
/opt/ns-bos/bin/ns-bos --help
```

Run `make build` first: it clears `dist/`, so run after `make offline-kit` it
deletes the kit that command wrote in `dist/offline-kit`. If it has been run
after, build the kit again, or carry the kit off before.

Use case 2 needs the source tree of the same release, which the installed
environment does not hold. A kit with no signature carries no source tree:
bring the release's source tarball, `ns-bos-kernel-X.Y.Z.tar.gz` (`make
build` writes it in `dist/` on the build machine), and `dist/SHA256SUMS` by
another way, as for the kit. `SHA256SUMS` also lists the wheel and the SBOM,
which the pilot machine does not hold, so check the tarball alone, then
unpack it as the user who runs the pilot:

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf ns-bos-kernel-X.Y.Z.tar.gz
```

A signed kit carries that tarball in `release/`, and the procedure checks it
with `release.py verify`, but its last step removes the unpacked copy. Take
`release/` out of the archive on the medium again into a new directory, run
`release.py verify` on it as the procedure does, and unpack the source
tarball from that directory, again as the user who runs the pilot.

**Success when:** on the pilot machine, with no network, the procedure
prints `KIT-OK` and `/opt/ns-bos/bin/ns-bos --help` exits 0. A procedure
that prints `STOP` has failed, and nothing after that step ran.

**Audit entries:** none

**Source:** `docs/OFFLINE_INSTALL.md`, `tests/test_offline_kit.py`,
`tests/test_offline_kit_e2e.py`

**Result:** [ ] pass [ ] fail

### 2. Start with no network and show the kernel holds no off-machine socket

**Priority:** must-have

**Do:** from the source tree of use case 1, with the installed Python:

```sh
/opt/ns-bos/bin/python scripts/zero_egress.py --require-namespace
```

The script starts the kernel twice, for a few seconds each: once on the
machine's own network and once in a network namespace with no interface
but loopback. It reads the sockets the kernel's own process holds. It runs
no agent code and no inference engine, and it does not look at a process
the kernel starts. The interface counters it reports are a measurement,
shared with every process on the machine (`docs/AIR_GAP.md`, Running with
no network).

`NGARI_AIR_GAP` is a policy setting, not a security boundary
(`docs/AIR_GAP.md`). What keeps traffic from leaving the pilot machine is
the customer's own network cut.

**Success when:** the command exits 0 and its JSON report ends with
`"verdict": "holds"`. In both runs `sockets_off_the_machine` is `[]`, and
in the isolated run `control_connection` is `refused or unreachable`.

**Audit entries:** none

**Source:** `docs/AIR_GAP.md` (Running with no network),
`tests/test_zero_egress.py`

**Result:** [ ] pass [ ] fail

### 3. See air-gap mode on and recorded

**Priority:** must-have

**Do:** leave `NGARI_AIR_GAP` unset. Start the kernel, wait for the banner,
stop it with Ctrl+C, then read its start entry:

```sh
python -m core.kernel
python -m core.kernel audit show --action key_provider
```

**Success when:** the kernel logs `Air gap: on` at start, and each
`key_provider` line shows `air_gap=true`.

**Audit entries:** `key_provider`

**Source:** `docs/AIR_GAP.md` (What it records and reports),
`tests/test_air_gap.py`

**Result:** [ ] pass [ ] fail

### 4. Watch unsponsored agents recorded, then refused

**Priority:** must-have

**Do:** use a data directory of its own for this use case, since the agents
monitor mode lets in stay in its registry. With no manifest filed, start
the kernel in monitor mode first and stop it with Ctrl+C. Then start it
with enforcement, the default, and stop it again. Go back to the pilot's
data directory at the end:

```sh
export NGARI_DATA_DIR=/srv/ngari-pilot-monitor
NGARI_AGENT_ENFORCEMENT=monitor python -m core.kernel
python -m core.kernel audit show --action agent_would_deny --action kernel_started
python -m core.kernel
python -m core.kernel audit show --action kernel_started
python -m core.kernel agents check CEO
export NGARI_DATA_DIR=/srv/ngari-pilot
```

**Success when:** in monitor mode there is one `agent_would_deny` line for
each of the six agents built into the kernel, with the resource `register`
and `reason=missing`, and that start's `kernel_started` line shows
`agent_enforcement=monitor`. With enforcement the kernel logs, for each of
the six, a warning that begins `agent 'CEO' is not registered` (with that
agent's name) and records an `agent_denied` line with the resource
`register` and `reason=missing`, the last `kernel_started` line shows
`agent_enforcement=enforce`, and `agents check CEO` exits 1.

**Audit entries:** `agent_would_deny`, `agent_denied`, `kernel_started`

**Source:** `docs/AGENT_IDENTITY.md` (Registration, Monitor mode),
`tests/test_agent_monitor.py`, `tests/test_agent_sponsorship.py`

**Result:** [ ] pass [ ] fail

### 5. Enrol an operator card and sponsor an agent

**Priority:** must-have

**Do:** with the card settings above, check the card, pin its certificate
for a named operator, sponsor the built-in agent `CEO` (type `strategic`)
for 30 days, then start the kernel and stop it with Ctrl+C:

```sh
python -m core.kernel keys card-check --out operator.pem
python -m core.kernel keys pin-operator --cert operator.pem --user pilot-op --name "Pilot Operator"
python -m core.kernel agents sponsor CEO --type strategic --days 30
python -m core.kernel agents check CEO
python -m core.kernel
python -m core.kernel audit show --action operator_pinned --action agent_sponsored --action agent_registered
```

**Success when:** `keys card-check` prints several lines, of which the
`card:` line is the certificate's summary (the PEM goes to the file `--out`
names), and exits 0;
`agents check CEO` exits 0 and prints its sponsor and expiry; the log holds
an `operator_pinned` line for `pilot-op`, an `agent_sponsored` line for
`CEO` with the actor `pilot-op`, and an `agent_registered` line for `CEO`
with `sponsor=pilot-op`.

**Audit entries:** `operator_pinned`, `agent_sponsored`, `agent_registered`

**Source:** `docs/PIV_CAC.md` (Checking a card and pinning it),
`docs/AGENT_IDENTITY.md` (Commands, Registration),
`tests/test_card_check.py`, `tests/test_operator_identity.py`,
`tests/test_agent_sponsorship.py`

**Result:** [ ] pass [ ] fail

### 6. Suspend and resume an agent with a card

**Priority:** must-have

**Do:** after use case 5, suspend `CEO` with the card, start the kernel and
stop it, then resume it:

```sh
python -m core.kernel agents suspend CEO --reason "pilot drill"
python -m core.kernel agents check CEO
python -m core.kernel
python -m core.kernel agents resume CEO
python -m core.kernel agents check CEO
python -m core.kernel audit show --action agent_suspended --action agent_resumed
```

**Success when:** while suspended, `agents check CEO` exits 1 with the
reason `suspended` and the kernel logs a warning that begins `agent 'CEO'
is not registered`; after `agents resume`, `agents check CEO` exits 0; the
log holds one `agent_suspended` and one `agent_resumed` line for `CEO`.

A suspension also stops the agent's model requests through the kernel,
and those of the tasks it delegated: they are refused before an engine is
asked, with the reason `suspended` (`delegator suspended` for a task another
agent delegated), at entry and before each round of a tool loop. A request
already sent to an engine is not cut, and the tools of the next round do not
run. The sheet's commands do not show this: an application that calls the
kernel's inference manager does (`docs/AGENT_IDENTITY.md`, Suspension).

**Audit entries:** `agent_suspended`, `agent_resumed`

**Source:** `docs/AGENT_IDENTITY.md` (Suspension),
`tests/test_agent_suspension.py`

**Result:** [ ] pass [ ] fail

### 7. Verify the audit log and keep an anchor

**Priority:** must-have

**Do:** verify the log, take an anchor and copy it off the machine. Later,
verify against it. Then make a copy of the data directory (`cp -a
/srv/ngari-pilot/. /srv/ngari-pilot-copy`), remove the last lines of the copy's
`sovereign/audit/sovereign_audit.log`, and check the copy:

```sh
python -m core.kernel audit verify
python -m core.kernel audit anchor > anchor.json
python -m core.kernel audit verify --anchor anchor.json
python -m core.kernel audit --data-dir /srv/ngari-pilot-copy verify
python -m core.kernel audit --data-dir /srv/ngari-pilot-copy verify --anchor anchor.json
```

**Success when:** the first and third commands print `audit log OK` and
exit 0, the third adding `matches the anchor`. On the cut copy, the plain
check still exits 0, and the check against the anchor exits 1 with `log
has N entries, the anchor recorded M`. This is why the anchor is kept off
the machine.

**Audit entries:** none (the checks append nothing)

**Source:** `docs/AUDIT_LOG.md` (Checking it, Keeping an anchor, What it
cannot see), `tests/test_audit_keyed.py`, `tests/test_audit_show.py`

**Result:** [ ] pass [ ] fail

### 8. Sign an audit anchor with the operator's card

**Priority:** nice-to-have

**Do:** after use case 5, have the card sign an anchor and check it against
the operator's certificate, a copy of which is kept off the machine:

```sh
python -m core.kernel audit anchor --sign > anchor-signed.json
python -m core.kernel audit verify --anchor anchor-signed.json --certificate operator.pem
python -m core.kernel audit show --action audit_anchor_signed
```

**Success when:** the verify exits 0 and names who signed; the log holds an
`audit_anchor_signed` line with the operator as the actor.

**Audit entries:** `audit_anchor_signed`

**Source:** `docs/AUDIT_LOG.md` (Anchors signed by a card),
`tests/test_audit_card_anchor.py`

**Result:** [ ] pass [ ] fail

### 9. Check a model against the owner's signed manifest

**Priority:** must-have

**Do:** on the model owner's machine, which is not the pilot machine and
has the kernel installed, make a signing key as `docs/MODEL_SIGNING.md`
(Keys and commands) shows, and sign a manifest for the model file:

```sh
python -m core.kernel models sign --key signer.key --out manifest.json --model tiny.gguf=./tiny.gguf
```

`models sign` asks for the key's passphrase at the terminal, or reads it from
`--passphrase-file FILE`; with neither it refuses.

Carry `manifest.json`, `signer.pub` and `tiny.gguf` to the pilot machine.
There, make a changed copy of the file (`cp tiny.gguf changed.gguf` and
`printf x >> changed.gguf`), check the manifest against both files, pin
the owner's public key, copy the manifest into the data directory, and read
the status:

```sh
python -m core.kernel models verify --key signer.pub --manifest manifest.json --model tiny.gguf=./tiny.gguf
python -m core.kernel models verify --key signer.pub --manifest manifest.json --model tiny.gguf=./changed.gguf
python -m core.kernel models pin --key signer.pub
mkdir -p "$NGARI_DATA_DIR/sovereign/models"
cp manifest.json "$NGARI_DATA_DIR/sovereign/models/manifest.json"
python -m core.kernel models status
```

**Success when:** the first verify prints `manifest checks` and exits 0;
the verify of the changed copy prints `does not match the signed entry` and
exits 1; `models pin` prints `place the signed manifest at`, and
`models status` then shows `"enforced": true` and `"key_pinned": true`.
From the pin on, checking is on: until the signed manifest is in place,
every model an application selects is refused as `no manifest`.

**Audit entries:** none (these commands write none; a refusal when an
application selects a model is `model_refused`, which needs an inference
engine and is not part of this use case)

**Source:** `docs/MODEL_SIGNING.md`, `tests/test_model_signing.py`

**Result:** [ ] pass [ ] fail

### 10. Read the posture report and the AI bill of materials

**Priority:** must-have

**Do:** start the kernel and, while it runs, read its posture from a second
terminal. PID is the kernel's process id. `pgrep -f core.kernel` matches every process
whose command line holds that text (2 to 5 of them here: a shell or an
editor that was given it), and `posture --pid` takes one id, so match the whole command line:
`pgrep -fx 'python -m core.kernel'` for a kernel started as `python -m
core.kernel`, and `pgrep -fx '/opt/ns-bos/bin/python /opt/ns-bos/bin/ns-bos'`
for one started as `/opt/ns-bos/bin/ns-bos`, which the first form does not
find. Then list the bill of materials:

```sh
python -m core.kernel posture --pid PID
python -m core.kernel aibom
```

**Success when:** `posture` prints `pass` for `air_gap` and `audit_log`,
and each `FAIL` line is one the security team expected and wrote down. On
the `file` and `passphrase` providers `key_hardware_bound` fails, so this
pilot's `posture` exits 1. On a `tpm2` store that check is `unverified`
and names the maker the TPM reported, or fails for a simulator, and with
`--strict` `posture` exits 1 on every store (`KNOWN_LIMITATIONS.md`, "`key_hardware_bound` never
passes"). With the gateway on and an inference engine running on its default
port, the check engines_bypass fails: a process of the host can reach the
engine directly (`KNOWN_LIMITATIONS.md`, Network and models). `aibom` exits 0
and lists the agent `CEO` with its sponsor.

**Audit entries:** none (both commands are read-only)

**Source:** `docs/POSTURE.md`, `tests/test_posture.py`, `tests/test_aibom.py`

**Result:** [ ] pass [ ] fail

### 11. Encrypt agent state

**Priority:** nice-to-have

**Do:** start the kernel with state encryption on and, while it runs, read
its posture from a second terminal; then stop it:

```sh
NGARI_ENCRYPT_STATE=1 python -m core.kernel
python -m core.kernel posture --pid PID
python -m core.kernel audit show --action state_encrypted
```

**Success when:** `posture` prints `pass` for `agent_state_encryption`; a
store that held plaintext agent state shows a `state_encrypted` line for
each file the start encrypted.

**Audit entries:** `state_encrypted`

**Source:** `docs/AGENT_STATE.md`, `tests/test_state_encryption.py`

**Result:** [ ] pass [ ] fail

### 12. Recover a store with a recovery bundle

**Priority:** must-have

**Do:** use a second new data directory on the `passphrase` provider. Every
command on this store asks for the store passphrase at the terminal, and a
passphrase is at least 12 characters (`docs/KEY_PROVIDERS.md`, The
passphrase provider). Start the kernel once (it asks for a new store
passphrase twice) and stop it. Export a bundle to removable media;
`keys export-recovery` also asks for a bundle passphrase, twice, which is a
second passphrase to write down. Then act as if the store passphrase is
lost: restore from the bundle, which asks for the bundle's passphrase and a
new store passphrase (twice). Start the kernel
with the new one and stop it. Last, give the old passphrase to a check:

```sh
export NGARI_DATA_DIR=/srv/ngari-pilot-keys
export NGARI_KEY_PROVIDER=passphrase
python -m core.kernel
python -m core.kernel keys export-recovery --out /media/usb/pilot-bundle.json
python -m core.kernel keys restore --bundle /media/usb/pilot-bundle.json
python -m core.kernel
python -m core.kernel audit verify
python -m core.kernel audit show --action recovery_exported --action key_restored
# give the old store passphrase
python -m core.kernel audit verify
```

**Success when:** `keys restore` exits 0 and says the keys are wrapped
under a key the new store passphrase gives; the kernel starts with the new
passphrase; `audit verify` with it exits 0; the log holds a
`recovery_exported` and a `key_restored` entry. Given the old passphrase,
`audit verify` exits 1 with `the passphrase does not open`.

**Audit entries:** `recovery_exported`, `key_restored`, `keystore_change`

**Source:** `docs/KEY_PROVIDERS.md` (The passphrase provider, A forgotten
passphrase, Recovery bundle), `tests/test_passphrase_provider.py`,
`tests/test_recovery_keystore.py`

**Result:** [ ] pass [ ] fail

### 13. Rotate a key

**Priority:** must-have

**Do:** on the store of use case 12, with the kernel stopped, give the
store a new records key and a new audit key, then look at the keystore and
the log. Each command but `keys status` asks for the store passphrase, the
new one set in use case 12 (`keys status` reads no key and asks for none).
Go back to the
pilot's data directory and the default provider at the end:

```sh
python -m core.kernel keys rotate
python -m core.kernel keys rotate --purpose audit
python -m core.kernel keys status
python -m core.kernel audit show --action keystore_change
python -m core.kernel audit verify
export NGARI_DATA_DIR=/srv/ngari-pilot
unset NGARI_KEY_PROVIDER
```

**Success when:** `keys rotate` prints `new records key` and `is
read-only and still opens what it wrote`, and exits 0; `keys rotate
--purpose audit` prints `new audit key` and `still checks the entries it
wrote` (an audit key checks entries and opens nothing); `keys status` lists
the earlier records key with the state `read-only`; the log holds
`keystore_change` lines with `reason=rotated` and `reason=completed`;
`audit verify` exits 0. A running kernel also rotates these keys by age
once a recovery bundle is on record (`docs/KEY_PROVIDERS.md`, Automatic
rotation); that takes 90 days by default and is not part of a short pilot.

**Audit entries:** `keystore_change`

**Source:** `docs/KEY_PROVIDERS.md` (Rotating the records key),
`docs/AUDIT_LOG.md` (Rotating the audit key), `tests/test_keystore_rotate.py`

**Result:** [ ] pass [ ] fail

### 14. Call a model through the gateway with an agent's key

**Priority:** must-have

**Do:** after use cases 5 and 9, with an inference engine that the kernel's
proxy serves (Ollama) listening on `127.0.0.1:11434` and holding one model,
called `llama3.1:8b` below (use the engine's own name for it). No command
makes a call: an application's agent code does (`docs/GATEWAY.md`, Runs of
agent code), and a process of the host can send the agent's key to the
gateway's socket, which needs only an HTTP client that can use a Unix
socket. The script of `docs/WALKTHROUGH.md` makes these calls against a fake
engine, with the same code.

On the model owner's machine, sign a manifest that lists the model by the
digest and size the engine's model list reports for it
(`docs/GATEWAY.md`, The model; `docs/MODEL_SIGNING.md`, Keys and commands),
and file it on the pilot machine as
`$NGARI_DATA_DIR/sovereign/models/manifest.json`, in place of the one of
use case 9:

```sh
python -m core.kernel models sign --key signer.key --out manifest.json --entry llama3.1:8b=DIGEST:SIZE
```

`models sign` asks for the key's passphrase at the terminal, or reads it from
`--passphrase-file FILE`; with neither it refuses.

`curl -s http://127.0.0.1:11434/api/tags` gives the digest (a hex string, with
no `sha256:` prefix) and the size in bytes for DIGEST and SIZE.

On the pilot machine, sponsor the built-in agent `Worker` with two models,
one the signed manifest lists and one it does not, and a rate of 2 requests a
minute. Mint the agent's gateway key with the card for the user id of the
process that will call, which is the kernel's own user id in the default
owner mode (1000 below; `docs/GATEWAY.md`, The socket and who may connect).
Make the policy file as the kernel's user, with mode 0600
(`install -m 600 /dev/null "$NGARI_DATA_DIR/sovereign/api_policy.json"`), and
write into it `{"version": 1, "clients": [{"uid": 1000, "groups":
["gateway"]}]}` (`docs/API_SERVICE.md`, The policy file). The proxy serves
only an engine whose port is owned by the kernel's user or root, unless
`NGARI_ENGINE_UID` names the user that runs it (`docs/GATEWAY.md`, The
engine). Ollama's service on Linux runs as the user `ollama`, so name it, or
run `ollama serve` as the kernel's user. Start the kernel with the gateway
on:

```sh
python -m core.kernel agents sponsor Worker --type execution --days 30 --model llama3.1:8b --model unlisted:1b --requests-per-minute 2
python -m core.kernel gateway keys mint Worker --uid 1000 --out worker.key
export NGARI_GATEWAY=1
export NGARI_ENGINE_UID="$(id -u ollama)"
python -m core.kernel
```

Set `NGARI_ENGINE_UID` only when the engine runs as the user `ollama`; leave
it out when the engine runs as the kernel's user.

While it runs, from a second terminal and as that user id, send the key in
`worker.key` as `Authorization: Bearer KEY` to
`$NGARI_DATA_DIR/sovereign/run/gateway/gateway.sock`
(`docs/GATEWAY.md`, The key; each connection carries one request). Send
`GET /v1/models`, then `POST /v1/chat/completions` with the model
`llama3.1:8b`, with `unlisted:1b`, and with a model the manifest of `Worker`
does not name, then the request for `llama3.1:8b` twice more within the minute
(six requests in all: the refused requests and the model list do not count
toward the rate, so the first of the two is answered and the second is
refused with 429). Stop the kernel with Ctrl+C, which writes the
refusals and `gateway_stopped`, and read the results. Then revoke the key
(`gateway keys list` gives its id) and run the script, which needs the source
tree of use case 2:

```sh
unset NGARI_GATEWAY
unset NGARI_ENGINE_UID
python -m core.kernel gateway keys list
python -m core.kernel gateway usage
python -m core.kernel audit show --action gateway_started --action gateway_models_listed --action gateway_request --action gateway_call --action gateway_refused --action gateway_stopped
python -m core.kernel gateway keys revoke KEYID
python -m core.kernel audit show --action gateway_key_revoked
python scripts/walkthrough.py --require-card --require-bwrap
```

**Success when:** the kernel's start records `gateway_started`. A request
for the model list answers 200 with `llama3.1:8b` in the list and not
`unlisted:1b`, and the log holds `gateway_models_listed`. The chat request for
`llama3.1:8b` is answered with the engine's reply, and the log holds
`gateway_request` and then `gateway_call`. The request for `unlisted:1b`,
which the manifest of `Worker` grants and the signed manifest does not list,
is refused with 403 and `model not verified`; the request for the model the
manifest of `Worker` does not name is refused with 403 and `model not
permitted`; and the third request for `llama3.1:8b` in the minute is refused
with 429 and `rate limit exceeded`. After the stop, the log holds
`gateway_refused` lines with the reasons `model refused`, `model not listed`
and `rate`, and `gateway_stopped`. `gateway usage` prints the tokens and
requests of `Worker` and `the audit log agrees with the file`. The revoke
writes `gateway_key_revoked`. The script prints `PASS` for its steps 4 to 6.
The gateway in this use case governs only the callers that use it: a process
of the host that calls the engine's port reaches it with no key and no entry
in the log (`KNOWN_LIMITATIONS.md`). The proxy knows a model by what the
engine reports, not by the weights it loads (`KNOWN_LIMITATIONS.md`). The
script's engine is a fake one and shows nothing about a real model's answers
(`docs/WALKTHROUGH.md`, What it does not show).

**Audit entries:** `agent_sponsored`, `gateway_key_minted`, `gateway_started`,
`gateway_models_listed`, `gateway_request`, `gateway_call`, `gateway_refused`,
`gateway_stopped`, `gateway_key_revoked`

**Source:** `docs/GATEWAY.md`, `docs/AGENT_IDENTITY.md` (Models and limits,
Gateway keys), `docs/MODEL_SIGNING.md`, `docs/WALKTHROUGH.md` (steps 4 to 6),
`tests/test_gateway_proxy.py`, `tests/test_gateway_keys.py`,
`tests/test_walkthrough.py`

**Result:** [ ] pass [ ] fail

### 15. Trip the runaway guard on a signed ceiling and release the agent with a card

**Priority:** must-have

**Do:** after use case 5. This release ships no application that runs a task
on the pilot's store. The pilot writes one: a scheduler task for the agent
`Engineer`, whose handler calls the kernel's tool loop
(`chat_with_tools`), against an engine that answers every request with a tool
call, so that the loop reaches the ceiling (`docs/RUNAWAY.md`, Tasks the
scheduler runs). Without such an application the use case is shown only by
step 7 of the script of use case 14, for the agent `Worker`, with a fake
engine. The kernel stores tasks and does not run them, and
`NSBOSKernel().start()` registers no agent: the application calls
`kernel.register_agent("Engineer", "system")` once the agent is sponsored.
`docs/RUNAWAY.md` (A small application) gives one to copy, and `runaway` in
`scripts/walkthrough.py` is the same shape against the fake engine.

Sponsor `Engineer` with a ceiling of 2 model requests in one task, and with
the permission to create tasks for itself: the application creates the task
with `by` set to `Engineer`, and the kernel checks that agent's `tasks_for`
(`docs/AGENT_IDENTITY.md`, Permissions). When the application's task has
tripped, list the trip, check the agent, and release it with the card, which
asks for the agent's name at the terminal ahead of the PIN. TRIP is the id
that `agents trips` prints:

```sh
python -m core.kernel agents sponsor Engineer --type system --days 30 --task-steps 2 --task-for Engineer
python -m core.kernel agents trips
python -m core.kernel agents check Engineer
python -m core.kernel agents release TRIP --resume --extend task_steps 2
python -m core.kernel agents trips
python -m core.kernel agents check Engineer
python -m core.kernel audit show --action runaway_tripped --action runaway_released
```

**Success when:** the engine was asked twice and the third request was never
sent. `agents trips` lists the trip for `Engineer` and exits 1 while it is
open, and `agents check Engineer` exits 1 with the reason `paused`. After
`agents release`, `agents trips` exits 0 and `agents check Engineer` exits 0.
The log holds a `runaway_tripped` line with the limit `task_steps` and a
`runaway_released` line with the operator as the one who released it. The
script of use case 14 prints `PASS` for its step 7. A ceiling is raised once
for a task, by at most its own value (`docs/RUNAWAY.md`, The release). The
guard binds only the kernel's tool loop, in a task or given a guard, and a
host process that calls an engine itself is not stopped by a pause
(`KNOWN_LIMITATIONS.md`).

A pause also stops the agent's model requests through the kernel, and those
of the tasks it delegated: they are refused before an engine is asked, with
the reason `paused` (`delegator paused` for a task another agent delegated),
at entry and before each round of a tool loop. A request already sent to an
engine is not cut, and the tools of the next round do not run. The sheet's
commands do not show this: an application that calls the kernel's inference
manager does (`docs/RUNAWAY.md`, A trip).

**Audit entries:** `agent_sponsored`, `runaway_tripped`, `runaway_released`

**Source:** `docs/RUNAWAY.md` (A trip, The pause and the release),
`docs/AGENT_IDENTITY.md` (Pause), `tests/test_runaway_release.py`,
`tests/test_runaway_scheduler.py`

**Result:** [ ] pass [ ] fail

### 16. Export the audit log to a local receiver and check the copy

**Priority:** nice-to-have

**Do:** the export is off until a target is set, and it sends only to a Unix
socket or a loopback TCP port (`docs/SIEM_EXPORT.md`, The target). Start a
receiver on `127.0.0.1:5514`, as the kernel's user, that stores what it is
sent in the file `received.log` byte for byte, with no header or time stamp
of its own (`docs/SIEM_EXPORT.md`, The file). A log shipper can do this when it is set to
write the raw message (not tested here); rsyslog's default file template
rewrites the message, and the check reports it as a `syntax` finding. Each stored message is an OCSF event in an RFC 5424
message (`docs/AUDIT_EXPORT.md`). Set the target, which asks for the card
only when `NGARI_OPERATOR_AUTH` is `card`. Run the export in a second
terminal until `audit export status` shows no lag, then stop it with Ctrl+C
(the status then shows `lag: 1 entries`, the `audit_export_stopped` entry the
stop wrote).
Check the received file, make a copy with one character of a message's text
changed (the same length, in an editor), and check that:

```sh
python -m core.kernel audit export target set --tcp 127.0.0.1:5514 --hostname pilot-node
python -m core.kernel audit export show
python -m core.kernel audit export run
python -m core.kernel audit export status
python -m core.kernel audit verify-export received.log --no-anchor --hostname pilot-node
python -m core.kernel audit verify-export received-edited.log --no-anchor --hostname pilot-node
python -m core.kernel audit show --action audit_targets_changed --action audit_export_started --action audit_export_stopped
```

Step 9 of the script of use case 14 does the same against a receiver of its
own.

**Success when:** `audit export show` prints `recorded: yes`, and `audit
export status` prints `lag: 0 entries` once the receiver holds the log. The
check of `received.log` prints `verified, links only` and exits 0. The check
of the edited copy prints `findings` and exits 1. The log holds
`audit_targets_changed`, `audit_export_started` and `audit_export_stopped`.
The check on this sheet's `file` provider has no signed checkpoint to rest
on, so it shows that the copy agrees with itself and not that it is the
node's log, and it does not see a rewrite with its hashes made again or a cut
at the end (`KNOWN_LIMITATIONS.md`). The target is on this machine, with no
TLS and none on another machine (`KNOWN_LIMITATIONS.md`).

**Audit entries:** `audit_targets_changed`, `audit_export_started`,
`audit_export_stopped`

**Source:** `docs/SIEM_EXPORT.md` (The target, Running it, Checking an
export), `docs/AUDIT_EXPORT.md`, `tests/test_audit_export.py`,
`tests/test_audit_verify_export.py`

**Result:** [ ] pass [ ] fail

### 17. Read the console in a browser over TLS 1.3 and export evidence

**Priority:** nice-to-have

**Do:** run this use case last: the roles set here gate every command of the
others. It needs two named operators of different persons, each with a card
(`pilot-op` of use case 5 and `pilot-op2`; with SoftHSM, a second token
named `approver`, since a token label that is the start of another's, such
as `operator` and `operator2`, is refused), each with a PIN that is not a
factory value (`pin-operator` refuses `123456`), a CA certificate that
issued both cards and a current CRL for it as files, and a browser that can
present a card's certificate. With SoftHSM the browser needs the PKCS#11
module in its NSS database.

The console is a process of its own (`docs/CONSOLE_PROCESS.md`). As root, set
up the machine side. None of it is in the offline kit (`KNOWN_LIMITATIONS.md`),
so it needs the network or media made for it:

- The user and group `nsbos-console`, with the kernel's user in that group,
  and `/run/ns-bos` made by root with mode 0755 and owned by the kernel's
  user (`mkdir -m 755 /run/ns-bos`, then `chown` to the kernel's user;
  `docs/CONSOLE_API.md`, Files and modes). The unit ships no kernel user:
  set it in a drop-in, `systemctl edit nsbos-console.service`, with
  `[Service]` and `Environment=NGARI_CONSOLE_KERNEL_USER=<the kernel's user>`,
  the same user as in use case 14. The console does not start without it
  (`docs/CONSOLE_PROCESS.md`, Environment).
- The console's virtual environment at `/opt/ns-bos/console-venv`, where
  `packaging/systemd/nsbos-console.service` runs it: built from the hash
  pinned `core/console/requirements.txt`, with the `ns-bos-console` package
  of `core/console/setup.py` installed in it. `make console-venv` builds
  `.venv-console` from the network with the dependencies only, so it is not
  that environment. `pip install ./core/console` does not work with no
  network (it fetches setuptools to build, and `--require-hashes` refuses a
  directory). On the build machine, from the repository root, with a virtual
  environment `wheel-venv` that holds setuptools, build the wheel and install
  it with its dependencies left out, since the lock already installed them:

  ```sh
  python3 -m venv /opt/ns-bos/console-venv
  /opt/ns-bos/console-venv/bin/pip install --require-hashes --only-binary :all: -r core/console/requirements.txt
  wheel-venv/bin/pip wheel --no-deps --no-build-isolation --no-index ./core/console -w wheels
  /opt/ns-bos/console-venv/bin/pip install --no-deps --no-index wheels/ns_bos_console-0.1.0-py3-none-any.whl
  ```

  `wheel-venv` is `python3 -m venv wheel-venv` with `setuptools` installed
  in it (version 70.1 or later; an earlier one also needs `wheel`). The
  build leaves `core/console/build` and, at the repository root,
  `ns_bos_console.egg-info`: build from a copy of the tree to keep it clean.
  A virtual environment made on the build machine works on the pilot machine
  only at the same path and with the same Python minor version. Otherwise
  carry the lock's wheels and this wheel as a wheelhouse and build the
  environment on the pilot machine with `pip install --no-index --find-links
  WHEELHOUSE --require-hashes -r core/console/requirements.txt`, then the
  wheel with `--no-deps --no-index`.
  The offline kit does not carry the wheel (`KNOWN_LIMITATIONS.md`), and its
  `python` has no `core.console`, so every console command below runs with the
  console venv's interpreter.
- The built UI of `packaging/console-ui` in `/usr/share/nsbos-console/ui`, the
  default of `NGARI_CONSOLE_UI_DIR` (`docs/CONSOLE_PROCESS.md`, Environment).
- A FIPS provider, because the unit sets `NGARI_FIPS=1` and the kernel runs
  `openssl` with `-provider fips` for every CRL and chain check
  (`docs/CONSOLE_TRUST.md`, The openssl program): the system OpenSSL's
  `fips.so`, and `openssl fipsinstall -out /etc/ns-bos/fipsmodule.cnf`
  (`docs/FIPS.md`). Install `packaging/openssl/console-openssl.cnf` as
  `/etc/ns-bos/console-openssl.cnf`, and a configuration of the same
  providers as `/etc/ns-bos/kernel-openssl.cnf` for the kernel's checks (the
  `openssl-fips.cnf` of `docs/FIPS.md`, with its include naming
  `/etc/ns-bos/fipsmodule.cnf`). Each of the three files is owned by root,
  mode 0644 (writable by root only), in directories root owns that group and
  others cannot write, and readable by the kernel's user and `nsbos-console`:
  a 0600 file is refused (`the openssl configuration cannot be read`).
- In `$NGARI_DATA_DIR/sovereign/api_policy.json` (mode 0600), the entry
  `{"uid": UID, "groups": ["console"]}` for the uid of `nsbos-console`, beside
  the gateway entry, ahead of the enable. The kernel reads it when it builds the
  console socket; without it no uid is allowed and the console's hello is
  refused (`docs/CONSOLE_API.md`, Who may connect).
- The console's state directory, which the service makes only when systemd
  first starts it: as root, `install -d -o nsbos-console -g nsbos-console -m
  700 /var/lib/nsbos-console`. Then, as `nsbos-console` and with the console
  venv's interpreter and the console's openssl configuration, run keygen,
  which prints the server certificate's SHA-256 (`docs/CONSOLE_PROCESS.md`,
  The server key):

  ```sh
  runuser -u nsbos-console -- env OPENSSL_CONF=/etc/ns-bos/console-openssl.cnf /opt/ns-bos/console-venv/bin/python -I -m core.console keygen
  ```

  Its certificate is self-signed: compare the SHA-256 the browser shows with
  the one keygen printed before trusting it.

Enrol the second operator and give both operators the role `admin`
(`pilot-op` also `sponsor`, so the agents of the earlier use cases stay
sponsored under the roles file). The first line of the block below starts
the kernel with the console group: run it in a second terminal and leave it
running; the lines after it run in the first. The kernel applies a signed request
at its next tick, within 60 seconds (`docs/CHANGE_REQUESTS.md`, Apply), and
each draft starts from the version in force. After each `--apply`, wait until
`console status` shows the next version ahead of the next draft or `console crl
import`, or the next one is refused (`first grant`, `stale`, `banner is
set`). ID is the id that `changes draft` prints. The first change gives
`pilot-op2` the role `console-approver`: both admins sign it, as the first
grant (`docs/CHANGE_REQUESTS.md`, The first operator or approver grant).
Each `changes approve` is signed with the second card, and the others with
the first:

```sh
# in a second terminal
NGARI_CONSOLE_GROUP=nsbos-console python -m core.kernel
# in the first terminal
export NGARI_PKCS11_TOKEN=approver
python -m core.kernel keys card-check --out operator2.pem
python -m core.kernel keys pin-operator --cert operator2.pem --user pilot-op2 --name "Pilot Operator Two"
export NGARI_PKCS11_TOKEN=operator
python -m core.kernel keys set-roles --user pilot-op --roles admin,sponsor
export NGARI_OPERATOR_AUTH=card
python -m core.kernel keys set-roles --user pilot-op2 --roles admin
python -m core.kernel changes draft console.roles --by pilot-op --set '/console/roles/pilot-op2=["console-approver"]' --second pilot-op2 --witnessed-by "pilot lead" --summary "first approver"
python -m core.kernel changes sign ID
export NGARI_PKCS11_TOKEN=approver
python -m core.kernel changes approve ID --apply
python -m core.kernel console status
```

Then give `pilot-op` the role `console-operator`, which needs the approver's
signature, and trust the CA by the SHA-256 that `console trust show` prints
after the CA's file is staged. Import the CRL once the CA is trusted, which
is when `console status` shows the version of the trust change:

```sh
export NGARI_PKCS11_TOKEN=operator
python -m core.kernel changes draft console.roles --by pilot-op --set '/console/roles/pilot-op=["console-operator"]' --summary "operator role"
python -m core.kernel changes sign ID
export NGARI_PKCS11_TOKEN=approver
python -m core.kernel changes approve ID --apply
python -m core.kernel console status
python -m core.kernel console trust stage ca.pem
python -m core.kernel console trust show
export NGARI_PKCS11_TOKEN=operator
python -m core.kernel changes draft console.trust --by pilot-op --add '/console/trust/cas="CASHA256"' --summary "trust the card CA"
python -m core.kernel changes sign ID
export NGARI_PKCS11_TOKEN=approver
python -m core.kernel changes approve ID --apply
python -m core.kernel console status
python -m core.kernel console crl import ca.crl
```

Set the consent text, which needs the CRL, and then enable the console with
the server certificate's SHA-256 once the banner's version shows (the enable
on loopback needs one signature):

```sh
export NGARI_PKCS11_TOKEN=operator
python -m core.kernel changes draft console.session --by pilot-op --set '/console/banner="Authorized use only"' --summary "consent text"
python -m core.kernel changes sign ID --apply
python -m core.kernel console status
python -m core.kernel changes draft console.access --by pilot-op --set '/console/server_cert_sha256="CERTSHA256"' --set /console/enabled=true --summary "enable the console"
python -m core.kernel changes sign ID --apply
python -m core.kernel console status
```

As root, install the two units of `packaging/systemd/` and enable the
socket, `nsbos-console.socket`, which holds `127.0.0.1:9443`
(`docs/CONSOLE_PROCESS.md`, Units). In the browser, open
`https://127.0.0.1:9443/` with the operator's card certificate, read the
consent text and accept it. Read the nine pages: Overview, Agents,
Approvals, Audit log, Posture, AI-BOM and exports, People and keys, Models
and budgets and Settings. A browser may warn on each load that the
Permissions-Policy header names features it does not know (ambient-light-sensor,
battery, bluetooth, document-domain and web-share, in a current Chromium). The
header denies the 27 features it lists to each browser that enforces a name, the tests pin
only two of them, and a warning for an unknown name is not a violation. On Posture, run posture; on AI-BOM and exports,
download the evidence file, which is refused unless a posture report younger
than 10 minutes exists (`docs/CONSOLE_API.md`, Methods). Sign out. Then
build a new report from the command line (PID is the kernel's process id,
`pgrep -f core.kernel`), read what the console recorded, and turn the
console off with the card:

```sh
python -m core.kernel posture --json --pid PID
python -m core.kernel audit show --action console_started --action console_session_opened --action console_export --action console_session_closed
python -m core.kernel console disable
python -m core.kernel console status
```

**Success when:** `console status` prints `console: on` after the enable.
The log holds a `change_applied` line for each change, and a
`console_first_grant_acknowledged` line for the first. The browser shows the
consent text, and after the card's PIN the Overview. The log holds
`console_started` and a `console_session_opened` line for `pilot-op` with the
factor `card` and the TLS version `TLSv1.3` (the console refuses TLS 1.2,
`docs/CONSOLE_PROCESS.md`, TLS). All nine pages load. The Posture page lists
each check with the status the kernel gave it. The evidence file holds the
node id, the AI-BOM, the posture report with each check's
`related_requirements`, the audit anchor and the settings, and the
`sha256` field inside it is the one in the `console_export` line. A hash of
the downloaded file is another value: the digest is of the
result without that field, and `docs/CONSOLE_API.md` (What is recorded) gives
the command that recomputes it. Each check in `posture --json` carries `related_requirements`, a
pointer for an assessor and not a statement that a requirement is met
(`docs/POSTURE.md`, Related requirements). After `console disable`,
`console status` prints `console: off` and the log holds
`console_emergency_disabled`. The console's accessibility is checked by
automated tests and by no person: no screen reader pass has been done
(`KNOWN_LIMITATIONS.md`, `docs/CONSOLE_TESTS.md`). A local account, or a
host the allowlist admits, can keep every operator out of the console
(`KNOWN_LIMITATIONS.md`). The kernel believes the console about who is
logged in (`KNOWN_LIMITATIONS.md`). A change is signed with a card reader at
the device (`KNOWN_LIMITATIONS.md`). The CRL and chain checks run only with a
configured FIPS provider (`KNOWN_LIMITATIONS.md`).

**Audit entries:** `operator_pinned`, `operator_auth`, `roles_changed`,
`change_filed`, `change_signed`, `change_applied`,
`console_first_grant_acknowledged`, `console_crl_imported`, `console_started`,
`console_session_opened`, `console_export`, `console_session_closed`,
`console_emergency_disabled`

**Source:** `docs/CONSOLE_PROCESS.md`, `docs/CHANGE_REQUESTS.md`,
`docs/CONSOLE_API.md`, `docs/CONSOLE_TRUST.md`, `docs/CONSOLE_TESTS.md`,
`docs/POSTURE.md` (Related requirements), `tests/test_console_process.py`,
`tests/test_console_browser.py`, `tests/test_change_requests.py`

**Result:** [ ] pass [ ] fail

## Network rules for a pilot

- The kernel needs no network to run. Use case 2 starts it in a namespace
  with no interface but loopback, and it starts, runs and stops there
  (`docs/AIR_GAP.md`).
- Air-gap mode is on by default. Leave `NGARI_AIR_GAP` unset for the whole
  pilot. With it on, the kernel's inference clients call loopback
  addresses only, model pulls are refused, and agent code without
  bubblewrap is refused (`docs/AIR_GAP.md`). It is a policy setting, not a
  boundary: whoever can edit the service's environment can turn it off.
  The customer's network cut is what blocks traffic.
- The pilot machine may reach loopback only. An inference engine, if the
  pilot uses one, runs on the same machine on `127.0.0.1`.
- The pilot machine must not reach the internet, the customer's production
  network, or any production system, directory, identity service or data
  store. It needs no inbound connection: use case 2 checks that the kernel's
  process holds no socket off the machine; with the console off (the default)
  nothing listens on a network port for the kernel. In use case 17 the
  console's own process serves loopback port 9443 through systemd's socket,
  and the kernel's process holds no TCP or UDP listener
  (`docs/CONSOLE_PROCESS.md`). In use case 16 the audit export sends to
  loopback only (`docs/SIEM_EXPORT.md`).
- Air-gap mode does not cover the inference engine's own traffic, other
  processes on the machine, or what an application does
  (`docs/AIR_GAP.md`, What it does not cover). Bring the model to the machine
  on removable media, and keep the engine off the network.
- The offline kit needs the network while it is built, on a separate build
  machine (`make offline-kit` downloads the locked wheels). It needs no
  network when it installs (`docs/OFFLINE_INSTALL.md`).
- Anchors, recovery bundles and the operator's certificate leave the
  machine on removable media, not over a network.
- A card needs the machine's clock to be right (`docs/PIV_CAC.md`). Set it
  by hand when there is no time source.
- Nothing in the pilot is connected to a production system: no production
  data, no production credentials, and no production card or certificate.

## What this pilot does not show

These are limits in `KNOWN_LIMITATIONS.md` that matter to a buyer. A pass on
every use case above does not lift any of them.

- **No board is a tested platform.** Every platform is Beta. The tests run
  on x86_64 and arm64 CI runners, not on a Jetson or a Raspberry Pi.
- **Card support is tested against SoftHSM**, not with a physical PIV/CAC
  card and reader.
- **TPM sealing is tested on a software TPM.** This sheet uses the `file`
  and `passphrase` providers; the `tpm2` provider is not part of it.
- **The default key is a plaintext file.** Every use case but 12 and 13
  runs on the `file` provider, whose key is on the disk beside the data.
- **By default there is one key, and no key is rotated.** Use case 13
  works only on a store with a keystore, which use case 12 makes.
- **Agent state is plaintext by default.** Use case 11 turns encryption on.
- **No validated cryptographic module as shipped.**
- **The zero egress check watches the kernel's own process.** Use case 2
  runs no agent code and no inference engine, and air-gap mode is a policy
  setting, not a boundary.
- **Agents are named, not authenticated.** The policy checks run inside
  the application's process: the kernel records the agent its caller
  names, and code in that process can name any registered agent.
- **A tool is checked only when the application asks.** The kernel does
  not run tools, and a dispatcher that never asks is not held to the
  manifest.
- **Monitor mode is a setting, not a boundary.** Whoever can edit the
  service's environment can turn it on; every start records it.
- **Entries removed from the end are not detected by the log alone.** Use
  case 7 shows the anchor that detects them.
- **Inference engines are reached over HTTP without authentication**, on
  loopback, and air-gap mode does not cover the engine's own traffic.
- **The gateway is off unless `NGARI_GATEWAY` is 1, and it is a governed
  endpoint, not a boundary for host processes.** The gateway in use case 14
  governs only the callers that use it; a process of the host reaches the engine's port with
  no key and no entry in the log.
- **The proxy knows a model by what the engine reports.** Use case 14 compares
  the digest and size the engine's model list gives; the weights it loads are
  not read.
- **The runaway guard binds only the kernel's tool loop, in a task or given a
  guard.** Use case 15 trips it in a task the kernel's scheduler runs.
- **The audit export sends only to this machine.** Use case 16 sends to
  loopback, with no TLS.
- **The receiver's check does not see a rewrite or a quiet cut.** Use case 16
  runs on the `file` provider, which gives the check no signed checkpoint.
- **The offline kit does not carry the console.** Use case 17 needs the
  console's environment built with the network or from media made for it.
- **The `openssl` checks need a configured FIPS provider.** Use case 17
  imports a CRL and checks a chain only with one.
- **The kernel believes the console about who is logged in.** Use case 17
  shows the sessions it records.
- **A local account, or a host the allowlist admits, can keep every operator
  out of the console.** Use case 17 does not test it.
- **The console's accessibility is checked by automated tests and by no
  person.** Use case 17 is a reading by the operator, not an audit.
- **Signing and confirming a change needs a card reader at the device.** Use
  case 17 signs each change where the card is.
- **The kernel stores tasks and does not run them.** An application runs
  the queue.
