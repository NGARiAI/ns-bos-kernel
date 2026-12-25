# Posture report and AI bill of materials

Two commands report what the kernel and a store are set up to do, from the
store as it is when they run:

    python -m core.kernel posture [--data-dir DIR] [--pid N] [--strict] [--json]
    python -m core.kernel aibom   [--data-dir DIR] [--json]

Both are read-only. They write no file, make no audit entry and need no
operator card, so a person who is not an operator can run them. They never
create a key: a store with no key gives failing checks, not a new key. The
data directory is `--data-dir`, else `$NGARI_DATA_DIR`, else
`~/.ngari/kernel`.

A report is a measurement of this moment. Nothing in it is kept, signed or
asserted by the kernel, and nothing in it says that a deployment meets a
standard.

Exit status, for both commands:

| Status | Meaning |
|--------|---------|
| 0 | `posture`: no check fails. `aibom`: every source was read, the console's settings included |
| 1 | `posture`: a check fails, or with `--strict` a check is unverified. `aibom`: a registry or the console's settings were not read |
| 2 | The command line is refused: an option the command does not take, or a `--pid` that cannot be used. No report is made |
| 3 | An error the command does not expect. One fixed line goes to standard error, with no detail of what was being read |

## posture

One line per check: the status, the check's name, and a one-line reason. A
status is `pass`, `fail` (printed `FAIL`), `unverified` or `not applicable`
(printed `n/a`). A line counts each status, and one more follows it when a
check is unverified because the shell's environment was read.

`not applicable` says the check is about something that is switched off. It is
not a pass and not a failure: the exit status ignores it, and `--strict` does
not count it. The console checks use it while the console is off. A check that
cannot read what it needs is never `not applicable`.

### Which environment is read

Several settings of the kernel are environment variables. The command can
read its own environment, the shell's, and a kernel that a service manager
started may have another. A result that rests on an environment variable is
therefore reported in one of two ways:

- Without `--pid`, the shell's environment is read. A check that fails with
  those settings is `fail`. A check that holds with them is `unverified`,
  never `pass`: the shell does not show what the kernel was started with.
- With `--pid N`, the environment process N was started with is read from
  `/proc/N/environ`, and the shell's is not used. A check that holds is
  `pass`, unless the kernel's record of its start says otherwise (see
  below).

Each such line ends with `[environment: shell]` or `[environment: pid N]`,
and in `--json` the check's `environment` is `"shell"` or `"pid N"`. A check
that rests on no environment variable has no such mark, and its
`environment` is null.

`--pid N` is refused, with exit status 2 and no report, when:

- `/proc/N/cmdline` or `/proc/N/environ` cannot be read (no such process, or
  a process of another user);
- the process is not a Python interpreter started as the kernel:
  `python [options] -m core.kernel` or the `ns-bos` script, with no argument
  after it. A command of the kernel, such as `keys` or `posture` itself, is
  not the kernel;
- its environment names no data directory (neither `NGARI_DATA_DIR` nor
  `HOME`), or names one that is not an absolute path;
- `--data-dir` is given and is not the kernel's data directory;
- `/proc/locks` does not show process N holding the exclusive `flock()` on
  `kernel.lock` in that data directory, the lock a running kernel takes, or
  the lock file or `/proc/locks` cannot be read. A lock another process
  waits for does not count;
- its environment names a passphrase file by a relative path and
  `/proc/N/cwd`, the directory the kernel opens it from, cannot be read.

Nothing is guessed in place of what could not be read. With `--pid` the
report is of the kernel's data directory, and the key is read with the
provider and the settings the kernel's environment names. The environment is
the one the process was started with: a variable it set for itself later is
not in it.

A result read with `--pid` is also compared with the record the kernel
writes to the audit log when it starts (`key_provider`): the provider and
whether the air gap was on. `key_provider`, `air_gap` and, when it rests on
the air gap, `sandbox_requires_bwrap` fail when the record says otherwise,
and are `unverified` when no record is taken. The line then says why: the
log holds no record of a start, every record is older than the process, or
the first record is not taken because its link to the entry before it is
broken, its hash is not its own, it has no MAC, its MAC does not check, it
has no timestamp, or it is from before the log had links. Once the first
`key_provider` entry of a log is one of these, every report with `--pid` on
that store says so until the log is restored: the entry is not passed over.

The record is the kernel's own: the first `key_provider` entry of the log
dated at or after the start of process N (the boot time in `/proc/stat` plus
the start time in `/proc/N/stat`). Every start of a data plane writes such an
entry, a command's included, so a later one is a command's and is not looked
at. An entry is taken only when it links to the entry before it, its hash is
its own and its MAC checks under the audit key. When a `key_provider` entry
that fails one of these comes first, no record is taken: a copy of an older
record put into the log is not passed over to reach a later one.

What `--pid` establishes: process N has the kernel's command line, holds the
lock a kernel holds on this data directory, and was started with the
environment that was read; and the record of its start agrees with it.

What it does not establish:

- That process N runs the kernel's code. A process that copies the command
  line and takes the lock while no kernel runs is taken for one.
- That the record is of this process's start. It is the first start of a
  data plane on the store since the process began. A command that opened
  the store in the moment between the start of the process and the kernel's
  own record wrote the first one.
- That the start time is right. It is the boot time plus the process's
  ticks since boot, and the boot time `/proc/stat` gives is the wall clock
  now less the time since boot: in whole seconds, so a record up to a second
  older than the process is taken, and moved by every step of the clock. A
  clock that was fast at boot and was set back later makes the process look
  older than it is, and a record of an earlier start can then be taken for
  its own. A process in another time namespace may be dated by another
  clock.
- A file system on which `/proc/locks` names the lock file by other device
  numbers than `stat` gives (some overlay and btrfs mounts) gives a refusal,
  not a report.

The exit status is 1 when any check fails and 0 otherwise. An `unverified`
check is not a pass and is not a fail: `--strict` makes any `unverified`
check give exit status 1.

`key_hardware_bound` never passes. It fails what is shown not to be
hardware and otherwise is `unverified`, naming the maker the TPM reported. A
pass needs the TPM to prove what it is (see "What each check does not
measure"), so with `--strict` every store exits 1, and `ok` in the JSON
output is false for every store. `--strict` cannot gate anything on its own
until that check can pass: a script that gates on the report reads the
`status` of the checks it requires from `--json`, by name, and the maker in
the reason of `key_hardware_bound`.

`--json` prints one JSON object with `ok` (true only when every check is
`pass` or `not applicable`), `passed`, `failed`, `unverified`,
`not_applicable`, `environment`, `data_directory`, `generated_at` and `checks`, a list of
objects with `name`, `status`, `reason`, `environment`, `related_requirements`
and, when that list is empty, `related_requirements_note`.

### The checks

The names are fixed. A script matches on them.

| Check | Holds when | Measured from | Environment variables it rests on |
|-------|------------|---------------|-----------------------------------|
| `key_provider` | The selected provider reads the store's keys and holds them as it promises: the file provider's key file and `keys` directory give group and others no access, a `tpm2` key unseals with no plaintext `master.key` beside it, a keystore opens. The reason says how the key is held at rest; for the file provider it is "plaintext on disk, protected by file modes only" | the key file's mode, or the provider's own `describe()` after it has read the keys | `NGARI_KEY_PROVIDER`, `NGARI_PASSPHRASE_FILE`, `NGARI_TPM_TCTI` |
| `key_hardware_bound` | Never `pass`. It fails when the `tpm2` provider is not the one selected, does not hold the key as it promises, a file in `keys/` named as a key is not a sealed blob, `keys/` holds a directory, the TCTI does not name a TPM device the operating system lists (anything but `device:` with the absolute path of a character device, not a link, that `/sys/class/tpm` or `/sys/class/tpmrm` lists outside `/sys/devices/virtual`), the manufacturer the TPM reported in the provider's unseal session is a simulator or test ID, or the vendor string it reported is `SW TPM` whatever the manufacturer ID. It is `unverified` for a `tabrmd` TCTI, for a manufacturer that was not read, is not in the registry read, or is an ID that software or virtual TPMs use as well as chips, and for a listed device with a product ID, where the reason says that the key is sealed by a TPM reached through a platform device that reports maker X (vendor Y), that the maker is self-reported and not authenticated, and that this is not a proof that the key is bound to hardware. A TCTI given as its library (`libtss2-tcti-device.so.0:/dev/tpm0`) is read as the TCTI it names | the provider's `describe()`, the device's numbers, `/sys`, the files in `keys/`, and the manufacturer read at the unseal | `NGARI_KEY_PROVIDER`, `NGARI_TPM_TCTI` |
| `keystore` | The store has a keystore file, the selected provider opened it, and it is the file the audit log last vouched for, by the rule the kernel applies at a start. An older keystore put back in place fails, as it stops the kernel. A keystore file that parses while the key is not read fails as "not opened". The reason gives its serial and the purposes of its keys | `keys/keystore.json`, the keys, and the keystore records in the audit log | `NGARI_KEY_PROVIDER`, `NGARI_PASSPHRASE_FILE`, `NGARI_TPM_TCTI` |
| `pcr_policy` | The `tpm2` provider is selected and holds the key as it promises; every file in `keys/` with `master.key` or `kek.sealed` in its name is a sealed blob that records a PCR selection, under any suffix, such as the `master.key.sealed.migrated-<time>` a migration keeps. A file so named that is not a sealed blob fails, a hidden temporary file included: its content is read, and a plaintext key a killed write left there fails. A sealed blob with no selection fails. A sealed blob with no selection fails under a temporary name too, whoever writes it. A temporary file (`.<name>.<pid>.<hex>.tmp` or `.new`) makes the check `unverified` in two cases only: its writer, the process whose id is in the name, is running and the file is empty or a sealed blob under a PCR selection; or the writer is gone and the file is a sealed blob under a PCR selection. Any directory in `keys/` fails the check: the kernel makes none there, and what one holds is not read | the provider's own `describe()` after it has unsealed, and the content of every such file in `keys/` | `NGARI_KEY_PROVIDER`, `NGARI_TPM_TCTI` |
| `air_gap` | Air-gap mode is on | the function the kernel uses | `NGARI_AIR_GAP` |
| `sandbox_requires_bwrap` | The sandbox refuses to run agent code without bubblewrap | the rule `BwrapSandbox` applies; the reason adds whether `bwrap` is on the path of the command | `NGARI_SANDBOX_REQUIRE_BWRAP`, `NGARI_AIR_GAP` |
| `agent_state_encryption` | State encryption is on, no registry, task or message file under `agents/` is plaintext, every message named `*.enc.json` begins as an encrypted envelope, and no set-aside file (`*.corrupt-*`) or temporary file (`.*.tmp`) is left under `agents/` | `state status`, and the first bytes of each message named as encrypted | `NGARI_ENCRYPT_STATE`, only while no state file is encrypted yet. A store that holds encrypted state is encrypted whatever the setting, and the check then rests on no variable |
| `audit_log` | The log has entries and verifies as `audit verify` verifies it: hashes, chain and MACs, with no appends recorded as failed, and, for a node that signs checkpoints, its newest signed checkpoint beside the log is not older than 3 checkpoint intervals while entries follow it, however many, and the log is not shorter than any signed checkpoint, entry N of the log has the hash that every checkpoint counting N entries names as its tail (the check is on entry N, not on where the log ends), and no checkpoint is signed ahead of the clock by more than 5 minutes (the newest is the one with the most entries among those not ahead; the check fails when the log was cut, replaced or restored from an older copy, or when a checkpoint is signed more than an hour ahead of the clock (less than an hour ahead, a clock that ran fast and was corrected, is unverified until real time passes it); at most the 64 checkpoint files with the most entries are looked at; the signatures, the tails and the log's length are checked in a shell too, with the node's public key read once through the key provider; the age is judged by the interval the kernel recorded in the checkpoint's entry (its MAC is checked with the audit key), a running kernel allows the longer of that interval and the one it runs with now, so a longer interval set since does not fail a checkpoint made under the shorter, and a shell judges by the recorded interval alone, so it can fail after the interval was lengthened until the kernel makes a checkpoint under the new one; a checkpoint whose entry holds no interval (an older one, or one the `audit checkpoint` command made) is judged by the shell's own interval: in time passes, naming the interval it used and saying the kernel's was not read, with the shell's environment tag, and late is unverified; unverified when none is found, when the node's key could not be read, when the entry a tail names is too long to read, and when checkpoints by time are off). After a legitimate restore of an older log the check fails until the checkpoint files made after that copy are set aside (including, once the log has grown past their counts, those whose tail is not the hash of the entry they count), and a checkpoint signed an hour or more ahead of the clock fails until it is too, after the clock is corrected; while an entry records files set aside, the reason names the latest one's time, the operator and the number of files: `audit checkpoint --set-aside-older` lists them and `--apply` records and moves them into a dated folder beside the others, never deleting one (`docs/AUDIT_LOG.md`) | the audit key, the log and the failure count beside it, and `NGARI_AUDIT_CHECKPOINT_MINUTES` | none |
| `runaway_trips` | No runaway trip pauses an agent, and every trip the audit log records with a trip id is open or released: one whose pause record is gone with neither a `runaway_released` entry nor a release record fails, and so does a pause record with no `runaway_tripped` entry, which a crash between the two leaves. A trip with a release record and no entry, which a failed append leaves, passes and is named in the reason, but only when the record reads as the release of that trip of that agent with an outcome: an empty or forged file fails as no record. The last 1,000 trips of each agent are compared. The log is read without holding appends back; its lock is waited for 2 seconds at most, and a log that cannot be read fails the check. The reason names each agent and trip; it passes with "no runaway trip is open" (`docs/RUNAWAY.md`) | the pause and release records under `agents/paused/` and the log's `runaway_tripped` and `runaway_released` entries | none |
| `engines_bypass` | No inference engine is reachable on loopback by any user of this host. It reads `/proc/net/tcp` and `tcp6` and connects to nothing, and looks for a socket in LISTEN on port 11434 (Ollama), 8080 (llama.cpp's server) or 8000 (vLLM), or the port of `NGARI_ENGINE_ADDRESS`, bound to any address of `127.0.0.0/8`, to `::1`, or to the unspecified address (an IPv6 socket's mapped IPv4 form of these counts). A listener fails the check when `NGARI_GATEWAY` is `1` in the environment read, and its reason names each port and the user that owns it and says that, until engines are confined by the operating system, a process of this host can reach the engine directly and only sandboxed code is held to the gateway by the network namespace it runs in. With the gateway not on in that environment a listener is `unverified`: no gateway claims the calls. No listener passes, whatever the setting, and so does a machine with no IPv6 table. A table that cannot be read, is not a regular file, is over 8 MiB or is not in the form fails the check: no engine is then known to be out of reach (`docs/GATEWAY.md`) | `/proc/net/tcp` and `tcp6` | `NGARI_GATEWAY`, `NGARI_ENGINE_ADDRESS` |
| `engine_uid` | The users that may own the engine's port are named. With `NGARI_GATEWAY` not `1` it passes, as the gateway is off and no engine is called. With the gateway on and `NGARI_ENGINE_UID` unset it is `unverified` with a warning: NGARI_ENGINE_UID is unset, so the kernel's own user and root are taken for the owner of the engine's port, and any process of either that listens there while the engine is down is sent the prompt. Set to a list of user ids it passes (from a running kernel's environment) and names them; any other value fails, as the gateway does not start with it | `NGARI_GATEWAY`, `NGARI_ENGINE_UID` | `NGARI_GATEWAY`, `NGARI_ENGINE_UID` |
| `console` | The console's listener, user, socket and group are as the settings in force say. Off: no socket listens on the signed port (default 9443) or on any port an earlier version signed, and any listener there fails. On: exactly one socket listens, at the signed bind address, and none listens on a port an earlier version signed; it was made by root (the socket unit) or by the console's user; every process that holds it (found by its inode in `/proc/*/fd` and in the descriptor table of each thread) is the console's user or is process 1 running as root with the executable `/usr/lib/systemd/systemd` or `/lib/systemd/systemd` (a trailing " (deleted)" from a replaced file is ignored), the socket unit that passes it on, so a console run as root does not pass; a process 1 whose executable cannot be read is `unverified`, since its command name is something a process sets for itself; the console's user is the one user `api_policy.json` gives the `console` group, and no other group; the account `nsbos-console`, where there is one, is that user; the socket directory, each directory above it and the socket are as the kernel builds them (mode 0710 and 0660 in the console group); and the group (`NGARI_CONSOLE_GROUP`) holds no user but the kernel's and the console's. A listener on another address of the port, on a wildcard or on an earlier signed port, a console held after a revert whose entry is not written, a socket or process of another user, a second user holding `console`, or a policy the API service would refuse fails. On with no listener is `unverified`, and so is a listener whose holding process was not found (`/proc/*/fd` of another user's process cannot be listed without privilege). The group, directory and policy checks read `NGARI_CONSOLE_GROUP` and `NGARI_CONSOLE_RUN_DIR` (which must be an absolute path with no `.` or `..`, as the kernel requires): run from a shell where they are unset, the check fails with "the console group is not usable (group unset)"; with `--pid` it reads the kernel's. The reason names the RSA-card exception while it is on and a clock that may have jumped (an entry of the log stamped later than the clock reads after a gap of a day; an acknowledgement of the jump is not counted, so this is conservative) | `/proc/net/tcp` and `tcp6`, `/proc/*/fd`, the console settings in force, the file system, the account database, `api_policy.json`, the audit log, `changes/applied` | `NGARI_CONSOLE_GROUP`, `NGARI_CONSOLE_RUN_DIR`, while the console is on |
| `console_trust` | Every CA the settings trust is inside its dates, every CA on the path of an enrolled operator certificate has a CRL held, fresh by `crl_max_age_hours` and naming that CA as its issuer; the reason gives the hours left on the soonest. A stale, missing or mismatched CRL, any trusted CA past its end date, or an enrolled certificate with no path to a trusted CA fails. `not applicable` while the console is off. What is verified is that each certificate on the path is signed by the next, in process, and the dates; no path rule, key use or CRL signature is checked and no program is run (the kernel's own check does those when a session opens) | the CA bundle, the held CRLs, the pinned certificates, the console settings | none |
| `console_test_login` | The settings in force hold no test login (`pass`, "off"). One in force fails: it admits an operator on a PIN alone, and the reason names the user and the expiry. In force means the log holds its enabling entry, no entry turned it off and its end time has not come; a version that still holds one that ended, was locked or was switched off passes ("off: ..."). The setting and the log's entries are read, nothing is written | the console settings | none |
| `console_admins` | While the console is on: two or more persons hold `admin` with certificates that are pinned, not on a held CRL, valid and valid 30 more days, with their card proved to hold the key; no pinned certificate lacks its `operator_pinned` entry (a certificate copied in by hand counts for nothing until two admins pin it, and the reason says so); every identity and every `admin` grant made after the first console version has a two-admin record that verifies; and no `operator_certificate_found` entry lacks a later card check for the same fingerprint, whatever the entry names (the user or the file); and `roles.json` and the audit log agree on whether each user whose roles the log records holds `admin` (a hand edit of `roles.json`, a deleted file or an entry that was not written fails it; `keys set-roles` for the user writes the missing entry once the key can be loaded, and the file must hold the roles asked for, as `docs/PIV_CAC.md` says). A holder of `admin` or of a console role whose latest line that gave their card possession is a pin or card check with no proof from the card (one written before the start marker that requires proofs) fails it, naming the person, until they run `keys card-check --record`; after that marker a line with no proof, or whose proof does not verify, gives no possession, and a card check whose proof fails does not answer a certificate the kernel found. A line of a pin, card check or role change that counts for nothing after the store's cut-over (no MAC, or a MAC an earlier line carried) is not read. Fewer admins, or any of the rest, fails. `not applicable` while the console is off | the roles file, the operator files, the held CRLs, the audit log | none |
| `console_changes` | Every version file of the console settings is backed by the audit entry that made it, with the SHA-256 it records, and no change pending confirm is more than 2 minutes past its deadline. A version with no entry, a file that does not match its entry, or a deadline passed while the kernel was down fails; inside the 2 minutes the check passes and says the change is waiting for the kernel's revert. `not applicable` while the console is off and no version was ever written | the version files and the audit log | none |
| `agent_manifest:<name>` | The registered agent's manifest checks now, as `agents check` checks it; the reason of one that checks names its models and limits, or says a version 1 manifest names no model | the manifest filed under the agent's name | none |

There is one `agent_manifest:<name>` check for each name in the agent
registry (`agents/registry/registry.json`), in name order. With no agent
registered the check `agent_manifests` passes and says so. When the registry
cannot be read, `agent_manifests` fails and says why. A registry that is
encrypted is opened with the state key, which is read the same way as the
audit key.

A check that cannot read what it needs fails and says so. The console checks wait at most 2 seconds for the audit log's shared lock, as `runaway_trips` does, and fail with "the audit log's lock is held" when a writer keeps it longer. The `console` block of `aibom` is bounded the same way: its settings are then not read, and its hello is reported as not read. The checks take the lock only for the raw read of the log, so the kernel's appends do not wait for the parse or for a key read. The kernel's own readers of the log are not bounded and wait for the lock as they always did. In `aibom` the read of the hello that follows the check that the lock is free waits for the lock as the console API's audit page does. With no `console` directory the checks read the audit log without the key: the console is off only when the log records no version and `changes/applied` holds no record (a file named for a change id that reads as the record the change engine writes; other files are not counted); otherwise all five fail, since the files that say what is in force are gone. A key that cannot
be read fails `key_provider`, and `key_hardware_bound`, `keystore`,
`audit_log` and an encrypted agent registry then fail with it.

A missing or empty audit log fails `audit_log` when the store holds a key (a
master key, a sealed key or a sealed key-encryption key), a keystore, an
encrypted record, an agent registry or a filed manifest. It passes, with "no
entries yet", only on a store that holds none of these.

### Related requirements

In the JSON of `posture --json`, each check carries `related_requirements`: a
list of the NIST SP 800-171 Revision 2 requirement ids (such as `"3.13.10"`)
whose assessment that check's result can inform. A check whose subject the
control map (`NIST_800_171.md`) does not describe has an empty list, and then
`related_requirements_note` gives the reason. An empty list means the control
map does not yet describe the check's subject, not that no requirement bears
on it. A list is not exhaustive. Every `agent_manifest:<name>` check carries
the list of `agent_manifests`. The text output does not show either field.

It is a pointer for an assessor to a result that may bear on a requirement's
assessment. It is not a statement about the requirement. A check that passes
does not mean a requirement is met or satisfied, and a check that fails does
not mean one is not. The organization's assessment decides, and
`NIST_800_171.md` says, for each requirement, what the kernel's part is or what
it leaves undone. A requirement is listed for a check only where that page
describes what the kernel does for the requirement in the subject the check
measures.

To retrieve it, run `posture --json` and read `related_requirements` of each
entry of `checks`. The console's `posture` read carries the same fields for the
report it holds, and its `evidence` export embeds that report with them. The
table is `RELATED_REQUIREMENTS` in `core/kernel/posture.py`, and a test fails
when a check has no entry.

### What the command reads and leaves behind

The command writes nothing under the data directory.

- With the file provider the key file is read directly, not through the
  provider, which sets the mode of the `keys` directory and tightens the key
  file whenever it reads. No mode and no change time is altered. A key file
  or `keys` directory that gives group or others any access fails
  `key_provider` and is left as it is; a mode stricter than 0600 or 0700
  passes.
- With the `tpm2` provider the key is unsealed once, through the provider,
  as a start of the kernel unseals it. That runs `tpm2_createprimary`,
  `tpm2_readpublic`, `tpm2_load` and `tpm2_unseal`, then, in the same
  session, one `tpm2_getcap properties-fixed` for the TPM's manufacturer ID
  and vendor string, with
  `tpm2_startauthsession` and `tpm2_policypcr` for a key under a PCR policy,
  in a private directory under the system's temporary directory (`$TMPDIR`,
  else `/tmp`) that is made and removed by the run. On a TCTI with no
  resource manager (`device:/dev/tpm0`, a simulator) the provider also runs
  `tpm2_flushcontext` after each tool and at the end, which flushes the
  transient objects and sessions of every user of that TPM. On
  `/dev/tpmrm0` and `tabrmd` it does not. The report runs no other tool
  against the TPM besides the one read of the node's public key, which the
  provider makes once for the whole run, as `audit verify` and `audit
  checkpoint` do, to check the checkpoint signatures. The property read adds
  no session and writes nothing to the TPM; a read that fails leaves the
  unseal as it was and the check `unverified`.
- With the passphrase provider and no passphrase file, the passphrase is
  asked for at the terminal. Ctrl-C or end of input at the prompt is taken
  as a key that is not read: `key_provider` fails and the report is still
  made.
- The audit log is checked as `audit verify` checks it, to the end it has when the
  read starts and with no lock held after the moment that end is found; a running
  kernel's own report takes the result of its incremental check instead.
- Before any file is opened, the command looks at the audit log, the count
  of failed appends beside it, every file in `keys/` and the passphrase file
  the environment names. Each must be a regular file, not a symbolic link,
  and (the audit log apart) at most 1 MiB, or 64 KiB for the passphrase file
  and the count. When one is not, none of them is opened: `key_provider`,
  `keystore`, `pcr_policy` and `audit_log` fail and name the file. A
  registry, task file or message under `agents/` that is not a regular file
  fails `agent_state_encryption` the same way. Where the report opens a
  file itself (the master key file, the sealed files it inspects, a message,
  and its first look at the audit log) it opens without following a link or
  waiting, and reads only a regular file. The providers, `keys status` and
  the check of the audit chain open by name after the look: a file replaced
  by a FIFO between the look and that opening is waited on.

### What each check does not measure

- `key_provider` shows the key is held as the provider promises and that it
  opens. It does not show that the key is safe from root on the machine.
  With the file provider the key is plaintext on disk: a pass says only that
  the file modes keep other users out.
- `key_hardware_bound` does not show that a TPM is a chip, and never
  passes. What it reads of the TPM is the manufacturer ID and vendor string
  (TPM2_PT_MANUFACTURER and TPM2_PT_VENDOR_STRING_1 to 4, read with
  `tpm2_getcap properties-fixed` inside the provider's unseal session). Those
  are what the TPM says of itself: a software TPM can report any ID, so the
  result is evidence, never proof. A pass would need endorsement-key
  attestation: the TPM's EK certificate chained to a pinned vendor root, and
  TPM2_ActivateCredential on that EK in the same session as the unseal. That
  is not built. A discrete TPM, a firmware TPM (fTPM, Intel PTT, Pluton) and
  the virtual TPM of QEMU, Hyper-V or a cloud all appear as the same kind of
  platform device (ACPI `MSFT0101` or `PNP0C31`); `/sys` sets apart only a
  vtpm proxy, which is under `/sys/devices/virtual`, and a device no TPM
  class lists, such as swtpm behind CUSE. A result does not show that the TPM
  is not shared: a container or a virtual machine can be given the host's
  chip, and other guests or the host may then use the same TPM. The check
  does not use the `hardware_bound` flag the kernel records at a start: the
  provider sets it from the first word of the TCTI, and a TCTI given as its
  library records it false.

  The maker sets are data in `core/kernel/posture.py`, from the TCG TPM
  Vendor ID Registry, Family 1.2 and 2.0, version 1.08 (2026-07-20),
  <https://trustedcomputinggroup.org/resource/vendor-id-registry/>. A test
  pins the three sets. Table 3 (simulator and testing implementations: `SIM0`
  to `SIM7`, `TST0` to `TST7`) fails, and so does the vendor string `SW TPM`
  with any ID, such as a rebuilt libtpms that reports a chip maker's ID.
  Table 2 (product implementations) lists the IDs of chip makers and of
  firmware TPMs on security processors (`INTC` for Intel's, `AMD` for AMD's)
  and in a TrustZone secure world (`QCOM`, `SMSN`), which are not discrete
  chips; these report product IDs and are in the product set. Makers of
  mixed lines, such as `HPE`, `HPI`, `LEN`, `CSCO` and `ANT`, are in it too.
  Four Table 2 IDs are kept out of the product set because the registry
  says production virtual and software TPMs use Table 2 values and these are
  used that way: `IBM` (the IBM software TPM and libtpms), `MSFT` (the TCG
  reference implementation, Hyper-V's virtual TPM and the firmware TPMs built
  on it), `GOOG` (Google's virtual TPM) and `ARM` (Arm's firmware TPM). An ID
  the registry does not list is `unverified`. The ID is read from the raw
  property word with only trailing NUL and space padding dropped.
- On a Jetson Orin the TPM is NVIDIA's firmware TPM, which runs in OP-TEE
  (the secure world of the SoC) and is built on the TCG reference
  implementation (NVIDIA's Jetson Linux developer guide, "Firmware TPM"). An
  fTPM there is bound to the SoC's secure world and not to a discrete chip.
  The manufacturer an Orin reports is *unverified* until seen on the board:
  the reference implementation's default is `MSFT`, and NVIDIA is not in the
  registry's Table 2. The check is `unverified` there whatever it reports.
- `keystore` shows that the keystore opened for the provider in use and is
  the one on record. Whether keys are rotated, or when, is not measured. A
  new `tpm2` store has a keystore from its first start and passes; a `tpm2`
  store on one sealed master key fails until `keys migrate --keystore`
  (`docs/KEY_PROVIDERS.md`).
- `pcr_policy` reads the selection each sealed file records, after the key
  in use unsealed under its own. It does not unseal the other sealed files,
  does not show that a selection is a good one, and does not look for
  copies of a key outside `keys/` or under a name without `master.key`. A
  store whose key is not sealed (file or passphrase provider) fails: there
  is no policy to have. A new `tpm2` store passes when its first start had
  `NGARI_TPM_PCRS` set, and fails when it had not: its `kek.sealed` then
  records no selection. A sealed file a command kept and that is not needed
  (`master.key.sealed.migrated-*`, `master.key.sealed.unusable-*`) fails the
  check for as long as it is in `keys/` with no PCR selection: move it off
  the machine. A temporary file is judged by what it holds: a plaintext
  key fails, a sealed blob whose writer runs or that is under a PCR
  selection is `unverified` until the change is done or the file is
  removed. A process id that another process has taken since counts as a
  writer that runs. A directory in `keys/`, such as a `backup` folder made
  by hand, fails the check and `key_hardware_bound` whatever it holds: it
  is not walked, and a copy of a key may be in it. Move it out of `keys/`.
- `air_gap` does not show that the machine has no route out;
  `docs/AIR_GAP.md` says what the setting refuses.
  `sandbox_requires_bwrap` reports the requirement, and whether `bwrap` is
  on the path of the process that runs the command, which may not be the
  kernel's path. It does not run a sandbox; `get_capabilities()` does.
- `agent_state_encryption` reads file names and first bytes. It does not
  open the files, so it does not show that an encrypted file opens with the
  key in use. A set-aside or temporary file fails the check because it may
  hold plaintext; the check does not read it to see.
- `audit_log` shows the log is intact as far as the key shows. It does not
  show that nothing was cut from its end: keep an anchor off the machine and
  check against it with `audit verify --anchor` (`docs/AUDIT_LOG.md`).
  It does not show whether a running gateway has stopped for the audit log:
  that state is in the kernel's memory and, once the log takes entries
  again, in a `gateway_audit_failed` entry (`docs/GATEWAY.md`).
- `runaway_trips` shows the pause records and the entries agree. A pause
  record is a file, as a suspension is: one removed by hand with its entry
  removed from the log too is not seen, and the log's integrity is
  `audit_log`'s to show.
- `engines_bypass` shows that no socket listens on the ports it knows. An
  engine on another port, on a Unix socket or on an address that is not
  loopback (one of another interface) is not seen. It reads the tables of the
  process that runs the command, not those of the kernel's: a kernel in
  another network namespace is misread, and the check says nothing of it. It
  does not show that the gateway is running, only whether the environment it
  read asks for one, and it stops nothing.
- `engine_uid` shows what is set, not who owns the engine's port at a
  request: the proxy checks that for each connection (`docs/GATEWAY.md`, The
  engine).
- `console` reads the tables of the process that runs the command and the
  account database of its machine. A kernel in another network namespace, or
  a console unit that listens on a port other than the signed one, is not
  seen. Another user's process descriptors are listed only with privilege,
  so the holder of a socket is `unverified` without it. It does not look at the console's TLS settings, its
  certificate or its libraries: only the console process knows them.
- `console_trust` compares dates and checks, in process, that each certificate
  on a path is signed by the next. It does not verify key use, path rules or a
  CRL's signature (the kernel does when a session opens), and it counts an
  enrolled certificate by its pin, not by whether it can sign in.
- `console_test_login` reads the setting in force and the log's entries. The
  test login's state file is not read, so an off switch or a lock that the
  kernel has not yet recorded (at its next tick) still shows the login as on.
- `console_admins` counts persons by the `person` the operator file asserts.
  An `operator_certificate_found` entry is read when the log has one; the
  kernel does not yet write it.
- `console_changes` shows the files and the entries agree. It does not show
  that a change was the one that was signed: the change engine checks that.
- `agent_manifest:<name>` shows the manifest checks. It does not show that
  the agent behaves within it, and it does not read
  `NGARI_ALLOW_UNSPONSORED_AGENTS`: an agent with no manifest fails whether or
  not the kernel is set to register it anyway.

A passing report is not a claim that the store meets a standard, and a failing
one does not always mean harm: a store with one master key fails `keystore`,
`key_hardware_bound` and `pcr_policy` by design.

## aibom

A list of what the kernel runs and calls on, with `--json` as one JSON object
with `data_directory`, `generated_at`, `complete`, `models`, `agents`,
`tools`, `gateway` and `console`. The exit status is 0 when every source was read and 1 when the model
registry or the agent registry could not be (`complete` is false and the
output says which). A manifest that does not check does not change the exit
status: the list reports it. The command reads the environment of the
process that runs it and takes no `--pid`.

### Models

Every model in the model registry, the file `ModelRegistry` keeps. It is
`registry.json` directly in `$NGARI_DATA_DIR` (or `--data-dir`) when one is
set, and `~/.ngari/kernel/models/registry.json` when none is. Each entry holds
the fields of `ModelInfo` (name, engine, size, parameters, context length,
quantization, status, last used), and with them:

- `sha256`: the SHA-256 of the model's weights file, or the words `not
  readable`;
- `file`: the file that was hashed, or null;
- `note`: why the hash is `not readable`, or what differs;
- `matches_ollama_manifest`: true when the hash is the digest Ollama's
  manifest names for the file, false when it is another, and null when no
  file was hashed;
- `provenance_checked`: always false. No hash is compared with a digest a
  vendor published.

The registry records no path to a model's file, so the kernel cannot say where
a model is from the registry alone. The one file it can locate is an Ollama
model's: the manifest in Ollama's store (`$OLLAMA_MODELS`, else
`~/.ollama/models`) names the weights layer, and the command hashes that blob.
The hash is of the bytes read now and identifies that file. When it differs
from the digest the manifest names, `matches_ollama_manifest` is false, `sha256`
still holds the hash of the file as it is, and the text output marks the line
`DOES NOT MATCH Ollama's manifest`. The text output says under the models
that a hash is not compared to any vendor digest. The manifest is read only
when it is a regular file of at most 1 MiB: a symbolic link is not followed,
and is reported as one, and a FIFO is not waited on. For any other engine, and for an Ollama
model whose manifest or blob is missing or is not a regular file, the hash is
`not readable` and no value is guessed. Hashing reads every model file in
full, so the command takes as long as the files are large.

The owner's signed model manifest (`docs/MODEL_SIGNING.md`) is read as the
kernel reads it, from `sovereign/models` in the data directory, and nothing is
written. `models.manifest` holds:

- `directory`, and `state`: `no key pinned`, `verified` or `not verified`;
- `required_by_environment`: true when `NGARI_REQUIRE_SIGNED_MODELS` is set in
  the environment this command reads. With no key pinned the kernel then
  refuses every model, and the text output says so; the models are still
  shown as `no manifest`;
- `reason`: null, or a fixed word for why the pinned key does not check the
  manifest: `missing` or `unreadable` (the key or the manifest, the text
  names neither), `malformed`, `duplicate` (a model listed twice),
  `wrong key`, `bad signature` or `bad key`;
- `signer`: the SHA-256 fingerprint of the pinned public key, and
  `signed_at`, when the manifest checks;
- `entries`: each signed model with its `sha256` and `size`, and
  `in_registry`, which is false for a signed model the registry does not
  hold. A manifest that does not check gives no entries.

Each model in the registry also has `signed`: `listed`, `not listed`,
`manifest not usable` (the key does not check the manifest) or `no manifest`
(no key is pinned), with `signed_sha256` and `signed_size` when it is listed.
An Ollama name with no tag is looked up as its `:latest`, as the kernel's
check reads it, and any other engine's name is looked up as it stands. That
choice follows the engine in the registry. The kernel follows the engine it
checks the model on, which for a call that names none is Ollama whenever
Ollama is running, so a model registered under another engine can read
`listed` here and be refused there as `not listed` under its `:latest` name.
A registry name that is not text is `not listed`. The
digest a manifest signs for an Ollama model is the digest Ollama reports in
its tag list, which this command does not ask for, so `sha256` and
`signed_sha256` are shown and never compared. A manifest that does not check
does not change the exit status. The key and the manifest are read only when
they are regular files of at most 1 MiB, opened without waiting: a link to a
regular file is followed, as the kernel follows it, and a pipe or a device is
`unreadable` and is never opened.

The command does not see a model file an application registered with a
running kernel: whether the kernel accepts a model is shown by `models verify`
and `models status`, not here.

The command does not show that a model is the one a vendor published, nor
that it is safe. A model that is not in the registry is not listed: an
engine's own models are registered only when an application starts the
inference manager. A registry file that cannot be read fails the command; it
is not set aside, as the kernel sets it aside when it starts. The registry is
read only when it is a regular file of at most 4 MiB: a symbolic link is not
followed and a FIFO is not waited on.

### Agents

Every agent that is registered, has a manifest filed, or is suspended or
paused, with: `registered`; `paused`, the reason word of the runaway trip
that pauses it (`steps`, `repeat` and the others of `docs/RUNAWAY.md`),
`unknown` for a pause record that does not read, or null, which the text
shows as `paused (<word>)` on the agent's line; `manifest` (`checks` or `does not check`) and `detail`, the same
words `posture` gives; `agent_type`, `sponsor` (user, name and certificate
fingerprint) and `tools`, as the filed manifest names them;
`manifest_version` (1, 2, or null for no manifest or any other version);
and `models`, `limits` and `unchecked_claims` (`docs/AGENT_IDENTITY.md`).
For a manifest that checks, `agent_type`, `sponsor`, `tools`,
`manifest_version`, `models` and `limits` are all those of the manifest the
check read, and `unchecked_claims` is null. For one that does not check,
`models` and `limits` are null and `unchecked_claims` holds `models` and
`limits` as the file says them: `models` only names a model can have, and
`limits` null unless the filed limits have the shape a version 2 manifest
takes. The text shows them under each agent that has a manifest of version
1 or 2, and for a manifest that does not check begins each of those lines
with `unverified (the manifest does not check):`.

For a manifest that does not check, the sponsor and the tools are what the
manifest file says, and so are the claims in `unchecked_claims`. A manifest that does
not check does not make its sponsor a sponsor;
read `manifest` first. A registered name that cannot be an agent's name (it
is also the manifest's file name) is listed with no sponsor and no tools, and
no file is read for it.

### Tools

Every tool named in the `tools` of any agent manifest, with `agents`, the
agents whose manifest names it, and `agents_whose_manifest_checks`, those of
them whose manifest checks. A tool named
only by a manifest that does not check is still listed. A tool is checked only
when an application's dispatcher asks the kernel (`docs/AGENT_IDENTITY.md`);
the list is what manifests allow, not what ran.

### The gateway

`gateway`, an object, says how the local AI gateway (`docs/GATEWAY.md`) is set
up, from the environment this command reads and the models and agents above.
It holds no key, no run key and no address but the engine's loopback literal,
it starts nothing and connects to nothing, and its fields are these:

| Field | Holds |
|-------|-------|
| `on` | True when `NGARI_GATEWAY` is `1` in the environment this command reads. The kernel the report is about may have another |
| `version` | The kernel's version, or null when its package cannot be loaded |
| `engine` | `kind` (`ollama`), `address` (`127.0.0.1:11434` unless `NGARI_ENGINE_ADDRESS` names another, `[::1]:PORT` for IPv6; null when it is not valid) and `problem` (null, or `engine address`) |
| `engine_user_ids` | `set` (whether `NGARI_ENGINE_UID` is set), `users` (the sorted user ids, or null) and `problem` (null, or `engine uid`): the value of an unusable setting is never repeated |
| `signing` | The state of the signed model manifest: `no key pinned`, `verified` or `not verified` |
| `meter` | `period` (`UTC day`) and `rate_window_seconds` (60): what `tokens_per_day` and `requests_per_minute` are counted over |
| `agents` | One object for each agent whose version 2 manifest checks now: `name`, `models_named` (the models of its manifest), `models_signed` (those the verified signed manifest lists by name; none when it is not verified), `tokens_per_day` and `requests_per_minute` (the agent's limits, null where unset) and `model_limits` (the same two limits for each model that has them) |

The text output prints the same under `gateway`. A model in `models_named` and
not in `models_signed` is refused by the proxy; one in both is served when the
engine reports the digest and size the signed manifest holds. The keys of this
block are stable and named here: a script reads them from `--json`.

### The console

`console`, an object, says what the kernel holds of the management console
(`docs/CONSOLE_API.md`). It reads the settings in force, as `posture` does, and
the audit log, and it connects to nothing. A console that cannot be read
(`readable` false, with `error`; `on`, `config_version`, `bind`, `test_login` and `server_certificate_sha256_in_settings` are then null, not off or a default) makes `complete` false. The fields:

| Field | Holds |
|-------|-------|
| `on` | True when the settings in force enable the console |
| `config_version` | The number of the version of the settings in force; 0 when none was ever applied |
| `bind` | `interface`, `address` and `port` of the signed bind |
| `server_certificate_sha256_in_settings` | The SHA-256 the settings name for the console's server certificate, or null. It is what the settings expect, not what a process serves |
| `test_login` | `on` (true when the login is in force by the log), and with it `user` and `expires_at`, null when it is off |
| `reported_by_the_console_process` | What the newest `console_started` entry of the audit log holds, taken only when its MAC checks under the audit key: `label` (the words "reported by the console process"), `read` (false, with `reason`, when the log could not be read; true with a `reason` when the newest hello does not verify or the last 8 MiB of the log hold none), `reported_at`, `package_version`, `openssl_version`, `openssl_providers` and `ui_asset_manifest_sha256` (the SHA-256 of the web UI's `asset-manifest.json` that the console hashed before it said hello). The kernel records them as the console process said them and does not check them |
| `absent` | The names of the facts of the console process that no value is held for |

The same object holds the facts only a console process knows, each null until
a process reports it: `package_lock_sha256`, `package_lock_packages`,
`frontend_sbom`, `frontend_sbom_sha256`,
`server_certificate_sha256`, `server_certificate_not_after` and
`tls_versions_offered`, inside `reported_by_the_console_process`. The kernel
makes up none of them: a null is a fact that is not held, and `absent` lists it.
A console that never said hello has every one of them null. The console is not
an AI component; the block is where an assessor looks for what runs beside the
kernel. The text output prints the same under `console`.
