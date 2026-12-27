# Key providers

The data plane encrypts everything under `sovereign/encrypted/` with one
44-byte Fernet master key. A key provider decides where that key lives. Three
ship today: `file` (the default, and the only behavior before this change),
`tpm2` (the key sealed to a TPM 2.0) and `passphrase` (for a machine with no
TPM: a keystore under a key derived from an operator's passphrase). A new
`tpm2` store starts on a keystore, where records, agent state and the audit
log each have a key of their own under one key-encryption key that the TPM
seals, and a `tpm2` store on one sealed master key can be moved to one
(Keystore, below).

A key that cannot be unsealed is data that is gone. Every rule below
follows from that.

## Choosing a provider

| Variable | Default | Meaning |
|----------|---------|---------|
| `NGARI_KEY_PROVIDER` | `file` | `file`, `tpm2` or `passphrase`. Any other name stops the kernel. |
| `NGARI_KEY_ROTATION_DAYS` | `90` | For a store with a keystore: the age at which a running kernel gives the records, state and audit keys a successor. `0` turns automatic rotation off. |
| `NGARI_KEY_REWRITE_BATCH` | `64` | How many records an older key wrote the kernel moves to the active key at each tick (one a minute). |
| `NGARI_PASSPHRASE_FILE` | unset | For `passphrase`: the path of a file that holds the store passphrase. Unset, it is asked for at the terminal. Never the passphrase itself. |
| `NGARI_TPM_TCTI` | `device:/dev/tpmrm0` | How tpm2-tools reach the TPM. Always explicit. |
| `NGARI_TPM_TIMEOUT` | `30` | Seconds allowed per tpm2-tools call. |
| `NGARI_TPM_PCRS` | unset | PCR selection, e.g. `sha256:7`, for the key-encryption key a new `tpm2` store seals at its first start, and for `keys restore`. `none` is no selection. |

There is no fallback between providers. If the selected provider cannot
produce the key, the kernel logs one line and exits with status 2. It never
falls back to a plaintext key, and it never creates a new key while
encrypted files exist.

## Files

All under `$NGARI_DATA_DIR/sovereign/keys/`, directory mode 0700.

| File | Provider | Contents |
|------|----------|----------|
| `master.key` | `file` | The Fernet key in plaintext, mode 0600. |
| `master.key.sealed` | `tpm2`, on one master key | JSON: format version, parent key name, sealed public and private parts, optional PCR selection. Mode 0600. Holds no key bytes. |
| `master.key.sealed.unusable-<UTC time>` | `tpm2` | A sealed file that does not unseal here, set aside by `keys restore`. Never deleted by the kernel. |
| `keystore.json` | `tpm2`, with a keystore | JSON: the working keys, each wrapped under the key-encryption key, with an id, a purpose, a state and a creation time, and an HMAC over the file. Mode 0600. Holds no key in the clear. |
| `kek.sealed` | `tpm2`, with a keystore | The key-encryption key, sealed like `master.key.sealed`, under format version 2. Mode 0600. |
| `master.key.sealed.migrated-<UTC time>` | `tpm2`, with a keystore | The sealed master key a keystore was made of, kept by `keys migrate --keystore`. Never deleted by the kernel. |
| `kek.sealed.unused-<UTC time>`, `kek.sealed.unusable-<UTC time>` | `tpm2` | A sealed key-encryption key left by a migration that was cut short, or one that does not unseal here. Never deleted by the kernel. |
| `kek.sealed.next`, `kek.passphrase.json.next` | `tpm2`, `passphrase` | A new key-encryption key, held beside the one in use while `keys rotate --kek` runs. One left by a run that was cut short is given its name, or set aside, by the same command run again. |
| `kek.sealed.replaced-<UTC time>`, `kek.passphrase.json.replaced-<UTC time>` | `tpm2`, `passphrase` | What held the key-encryption key before `keys rotate --kek` replaced it. Never deleted by the kernel. |
| `kek.passphrase.json` | `passphrase` | JSON: the salt and the PBKDF2 iteration count the key-encryption key is derived with. Mode 0600. Holds no key and no passphrase. |
| `keystore.json.first` | `tpm2`, `passphrase` | A store's first keystore, written before the audit log records it and moved to `keystore.json` after. One left by a start that was cut short is opened with the sealed key or the salt beside it and put in place by the next start, which makes no other; one that does not open stops the start and is left as it is. |
| `.lock` | `tpm2`, `passphrase` | Empty. Held while a command changes these files, so two never do at once, and while `keys export-recovery` reads them and records the bundle, so none changes them in between. A command that finds it held is refused with nothing changed. |

New files are written under a temporary name, synced, and linked into place,
so a crash or a second kernel starting at the same moment never leaves a
partial key or two different keys.

## The interface

`core/kernel/data_plane/keys.py` defines `KeyProvider`:

- `name`: the value of `NGARI_KEY_PROVIDER` that selects it.
- `load_or_create(*, may_create=True) -> bytes`: the Fernet key. With
  `may_create=False` (the data plane passes this whenever an `.enc` file
  exists) a missing key raises `KeyNotProvisionedError` instead of being
  created. Every other failure raises `KeyProviderError`.
- `working_keys(*, may_create=True) -> WorkingKeys`: what the data plane
  runs on: the Fernet keys for records (the first encrypts, each is tried
  to read), the audit MAC key, and the state key with its id. By default
  these are the master key and the two keys derived from it; a provider
  with a keystore returns the keystore's.
- `describe() -> dict`: facts measured at call time, never the key. Always
  `provider`, `hardware_bound` and `ok`. The compliance report includes it,
  and every kernel start writes a `key_provider` audit entry with the name,
  `hardware_bound` and `ok`.

A provider is registered by name in `_FACTORIES` with a constructor taking
the keys directory and the environment. `SovereignDataPlane(key_provider=...)`
takes an instance directly.

## The tpm2 provider

It drives the tpm2-tools command line (5.x), so it adds no Python
dependency. Install `tpm2-tools`; on Debian and Ubuntu that pulls in the
device TCTI.

- **Parent**: an ECC P-256 storage key in the owner hierarchy, recreated from
  a pinned template on every use. Nothing is made persistent and nothing is
  written to TPM NV memory. All objects are transient.
- **Sealed object**: a keyedhash data object (`fixedtpm|fixedparent|noda`,
  plus `userwithauth` when there is no PCR policy). The key goes in on
  tpm2_create's stdin and comes out on tpm2_unseal's stdout. It is never in
  argv, a file, a log line or an error message.
- **New keys**: generated, sealed, unsealed and compared before the sealed
  file is published. The provider refuses to create a key when a plaintext
  `master.key` is beside it; use `keys migrate` for that. A new store gets
  a keystore and a sealed key-encryption key (A new store, below). A store
  that holds a stored record or a keyed audit entry and has no key in
  `keys/` gets no key, whatever other files `keys/` holds: it is refused.
  Beside a passphrase salt file with no keystore, the provider seals a
  master key only when the store holds nothing a key made. The provider
  asks the data plane what the store holds before it seals any key. A link
  (a dangling one included), a directory or a device under the name of a key
  (`master.key`, `master.key.sealed`, `keystore.json`, `kek.passphrase.json`,
  `kek.sealed`, `keystore.json.first`) stops the start and no key is made.
- **Resource manager**: use `/dev/tpmrm0` (the kernel's) or tpm2-abrmd. On a
  TCTI without one (`libtpms:`, `swtpm:`, `mssim:`, a raw `/dev/tpm0`) the
  provider flushes every transient object and session after each step, which
  also clears objects other programs left in that TPM.
- **Cost**: about 1.2 s to provision and 1.0 s to unseal on a Nuvoton NPCT
  TPM 2.0 through `/dev/tpmrm0`. The kernel unseals once per start.
- **Device access**: the kernel's user must be able to read and write the
  device. Debian and Ubuntu make `/dev/tpmrm0` group `tss` (tpm-udev), so add
  that user to `tss`; a container sees whatever the host passes through. When
  a `device:` TCTI cannot be opened, the error names the path and, as the TPM
  stack's own message does not, whether it is missing or which owner, group
  and mode keep this user out.

`ok` in `describe()` is true only when the sealed file is mode 0600, it was
unsealed by this process, and no plaintext `master.key` remains beside it.

### A new store

A new store on the `tpm2` provider gets a keystore at its first start
(Keystore, below): three random keys, one each for records, agent state and
the audit log, wrapped under a random 256-bit key-encryption key that the
TPM seals in `kek.sealed`. No master key is made and nothing is derived.
Records and agent state are AES-256-GCM from the first one, and every audit
entry, the first included, is under the keystore's audit key and names it.

The first kernel start makes the keys. Commands that run before it (`keys
pin-operator`, `models pin`, `agents sponsor`, `gateway keys mint`, `keys
status`, `posture`, `aibom`, `audit verify`) make none, and what they write
does not stop the store from being new, so a store can be enrolled, its
model signer pinned and its agents sponsored before the first start.

A store is new when all of this holds at the start:

- `keys/` holds no key: no `master.key`, no `master.key.sealed`, no
  `keystore.json` and no passphrase salt file `kek.passphrase.json`. Any
  other name is no key: a kept copy such as `master.key.sealed.unusable-*`,
  a file of any size, a directory, a link, the lock file and a temporary
  file a killed first start left. A first start beside them makes its
  keystore and leaves them as they are. This rule wins over a master key:
  a store with nothing a key made gets a keystore beside a kept copy. A name
  in that list that is a link, a directory or a device is refused instead.
- `encrypted/` holds nothing.
- No encrypted agent state names a key.
- `audit/` holds no entry that carries a MAC, no entry of an action that
  is written without a key only by a command (operator and agent
  enrolment, for one), and no line that is not an entry. No log, an empty
  log, or a log of such keyless command entries is nothing.

Operator certificates and roles, a model signer key and manifest, signed
agent manifests and plain agent state hold nothing a key made and do not
count. The audit log is read without waiting and must be a regular file;
more than 64 MiB of it, or a line over 1 MiB, counts as a keyed entry, and
so does a line in the middle of it that is not an entry. A last line that a
write cut short (a `keys pin-operator` that was killed) and that holds no
MAC is nothing: the first start sets it aside, as every append does, and
the store is new. A cut line that holds a MAC is a keyed entry.

A directory that is not there holds nothing. A directory or log that cannot
be read stops the start, and no key is made. Agent state that cannot be
read does the same: the kernel counts the encrypted state files at its
start, and a file that cannot be read stops the start with the reason the
system gives, since it may be encrypted. A store that is not new is
started as it was made: a sealed master key is unsealed, and a keystore is
opened. A store that holds what a key made (a stored record, encrypted agent
state, a keyed audit entry, or any of the cases above that count as one)
and has no key in `keys/` is refused, whatever other files `keys/` holds: its
keys are not on disk, and no start makes new ones beside it. The message names `keys restore`, for a store
with a recovery bundle, and the procedure at the end of A tpm2 first start
that was cut short, for a store whose first start never finished. `keys
migrate --keystore` is the way for every store made on a sealed master
key: a start never moves one.

The audit log of a new store starts with the keyless entries of the
commands above, and its first keyed entry is the `keystore_change` entry of
the first start. `audit verify` passes on it.

The first start makes its files in this order, under the lock of the keys
directory:

1. The key-encryption key is sealed, unsealed and compared, and published
   as `kek.sealed`. With `NGARI_TPM_PCRS` set it is sealed under that PCR
   selection (PCR policy, below); a selection that is malformed, or in a
   bank the TPM has not allocated, stops the start before any key is made.
   The sealed object is transient, as every object the provider makes:
   nothing is written to TPM NV memory.
2. The key is unsealed again from `kek.sealed`, the keystore is wrapped
   under it and written to `keystore.json.first`.
3. A `keystore_change` entry with the reason `created` and the file's
   SHA-256 is written to the audit log, under the keystore's audit key.
   Not written again when the log's last keystore entry already names that
   file and checks under that key.
4. `keystore.json.first` is renamed to `keystore.json`, and the kernel
   opens it from there with the key unsealed from `kek.sealed`.

A start that is refused writes nothing: the question what the store holds is
asked before the lock file is made, so no lock file is made and no temporary
file is removed. It is asked again under the lock.

Under the same lock, a temporary file a killed first start left (a regular
file of this user whose whole name is one of the two forms above) is
removed before step 1. The keys directory is made owner-only (0700) when it
is not, as the data, `encrypted/` and `audit/` directories are; the data
directory is owner-only too, so no other user could enter it before. The
keystore, the sealed files and a first keystore are read without waiting,
without following a link, and only when they are regular files of the user
running the kernel. A file of another user, a backup restored as root for
one, is refused: change its owner to the user the kernel runs as. A link is
refused only as the last part of the path: a link in `sovereign/` or
`sovereign/keys` itself is followed, and the 0700 tightening of the keys
directory changes the directory the link points to.

No recovery bundle is written at the first start, on this provider as on
the `passphrase` provider: a bundle needs a passphrase, and the store holds
nothing yet. So a first start needs nobody and can run unattended. From
then on what the store holds is lost with the TPM, a cleared owner
hierarchy, or a changed PCR under a selection, until a bundle is exported:
run `keys export-recovery` once the store is made and keep the bundle and
its passphrase apart, off the machine. The start that makes the keystore
logs a warning that says so. Until one is on record the kernel
rotates no key and the report shows `waiting_for_recovery_bundle`
(Automatic rotation, below), and `keys status` shows that no bundle holds
the keystore.

### A tpm2 first start that was cut short

A start that finds `kek.sealed` or `keystore.json.first` in a `keys/`
directory that holds no other key finishes what a first start left, with
the same keys:

- `kek.sealed` alone, in a store that holds nothing else: the key is
  unsealed and the keystore is made under it. No second key-encryption key
  is sealed.
- `keystore.json.first` with `kek.sealed`: the keystore is opened with the
  unsealed key, recorded (once: a start cut short after the record does not
  write it again) and put in place. No other keystore is made. This is done
  whether or not the store holds records, since it makes no key: a start
  that had to go on without the directory synced, and found the file at its
  first name afterwards, finishes the move even when the kernel's own state
  record is already in `encrypted/`.

It refuses, and leaves every file as it is, when:

- `kek.sealed` is alone and the store holds what a key made (a record in
  `encrypted/`, a keyed audit entry): the keys the store ran on are not on
  disk. If a recovery bundle of the store exists, `keys restore` puts the
  keys back. If no start of the store ever finished, none exists: see the
  end of this section.
- `keystore.json.first` and `kek.sealed` are there and open together, and
  the store is not theirs: an entry of the audit log carries a MAC that
  does not check under the keystore's audit key (the log is read to its
  end, keyless entries and a last line a write cut short apart), or the
  first stored record, by name, does not open under its records key. This
  is another store's backup put in the wrong place. Both files are kept and
  no entry is written.
- `kek.sealed` does not unseal on this TPM, or `keystore.json.first` is
  there without it or does not open with it. Put the missing file back, or
  start on the TPM that sealed the key.

When that cannot be done, no record or agent state was ever written under
those keys, since no start of the store finished. The audit log may hold an
entry under the audit key of the keystore that was left, so moving one file
aside alone does not give a new store: a store with a keyed audit entry is not
new, and a start is refused rather than given a key the entry is not under. To make
the store afresh, stop the kernel and move aside, together,
`keys/keystore.json.first`, `keys/kek.sealed` and
`audit/sovereign_audit.log`. Nothing is deleted, and the next start makes a
new keystore and a new log.

When `kek.sealed` holds a bundle's key-encryption key and nothing else is in
`keys/` on an empty machine (the sealed file put back by hand, for one), a
start before the data is copied back makes a fresh keystore under that key.
The bundle still holds the real keystore, so nothing is lost, but `keys
restore` run as it is keeps the fresh keystore and the stored records then
do not open. Before restoring, stop the kernel and move `keys/keystore.json`
and `audit/sovereign_audit.log` aside (the log holds only what that start
wrote), run `keys restore` with the bundle, and copy the data back.

### Bound to one chip

The sealed key can only be unsealed by the TPM that sealed it, under the
same owner hierarchy. A replaced board, a cleared TPM, or copying the data
directory to another machine all make it unusable on its own. Keep a
recovery bundle (below) somewhere other than the machine.

On a VM or container the TPM belongs to the host. Its owner hierarchy and its
PCRs are the host's, so host maintenance can affect the guest's key.

## The passphrase provider

For a machine with no TPM. With `NGARI_KEY_PROVIDER=passphrase` the store's
keys are in a keystore (Keystore, below), and the key-encryption key that
wraps them is on no disk: each start derives it from the store passphrase
with PBKDF2-HMAC-SHA256 (SP 800-132, 600,000 iterations) and the 16-byte
random salt in `kek.passphrase.json`. A copy of the data directory opens
nothing without the passphrase. A new store on this provider gets its
keystore at the first start, with three random keys, and that keystore is
recorded in the audit log before it is put in place.

The passphrase is at least 12 characters. It comes from one of two places,
and never from an environment variable:

- typed at the terminal the kernel or the command runs on (twice when it is
  a new one), or
- read from the file `NGARI_PASSPHRASE_FILE` names, without its line
  ending. The file must be readable by its owner only; one that others can
  read is refused.

It cannot start unattended on its own. With no terminal and no passphrase
file the kernel stops and says so. A passphrase file makes an unattended
start possible, and is only as good as where it is kept: a credential the
service manager supplies from elsewhere, or removable media, keeps it apart
from the data; a file on the same disk as the data protects nothing, and
the kernel cannot tell the two apart. A machine that must start with nobody
there, with no TPM and nowhere else to keep the passphrase, gets no
protection at rest from this provider. The compliance report says where the
passphrase came from (`passphrase_from`) and whether the start needed
nobody (`starts_unattended`).

A wrong passphrase, a missing or changed salt file, or a keystore that does
not open stops the start, and no key is made in its place. The key commands
below (`rotate`, `rewrite`, `retire`, `destroy`, `accept-keystore`,
`export-recovery`) work on a passphrase store as on a `tpm2` one and ask for
the store passphrase the same way.

### A forgotten passphrase

Nothing on the machine opens the store without it. The way back is the
recovery bundle, which has a passphrase of its own:

    python -m core.kernel keys export-recovery --out /media/usb/ngari-keystore.json
    python -m core.kernel keys restore --bundle /media/usb/ngari-keystore.json

`keys restore` asks for the bundle's passphrase and for a new store
passphrase (or reads it from `NGARI_PASSPHRASE_FILE`). The old one cannot
be read out of the bundle, so every working key is wrapped again under a
key the new one gives, with a new salt. The keys are those of the keystore
on disk when the bundle's key opens it, and of the bundle's copy when the
keys directory is gone. The salt is written before the keystore: a run cut
short between the two leaves a store neither passphrase opens, and the same
command run again finishes it. Export a bundle when the store is made and
keep it and its passphrase apart, off the machine.

### A first start that was cut short

A store's first keystore is written to `keystore.json.first`, recorded in
the audit log, and moved to `keystore.json`. A start that finds
`keystore.json.first` finishes that keystore and makes no other. It needs
the passphrase the store was first started with and the salt beside it,
`kek.passphrase.json`; without either it stops, and the file is left as it
is. Give the passphrase, or put the salt back, and start again.

When neither can be had, no record or agent state was ever written under
that keystore, since no start of the store finished. Its audit key is in
no file, and the audit log may hold an entry under it, so a new keystore
alone gives a store no start accepts. To make the store afresh, stop the
kernel and move aside, together, `keys/keystore.json.first`,
`keys/kek.passphrase.json` and `audit/sovereign_audit.log`. Nothing is
deleted, and the next start makes a new keystore and a new log.

### Moving a store off master.key

    NGARI_KEY_PROVIDER=passphrase python -m core.kernel keys migrate --keystore \
        --bundle-out /media/usb/ngari-keystore.json

For a store on the `file` provider. The master key becomes the records
key, and the audit and state keys it derived become keys of their own, so
every record opens as it did and no stored file is rewritten. A recovery
bundle is written and read back first, and the keystore is opened with the
key the passphrase and the salt give, derived afresh, and compared key for
key before it is put in place. A step that fails, or a run cut short before
that, leaves the store on `master.key`.

`master.key` is not removed, and the command says so: it is still on the
disk in plain text and opens every record written so far, so until it is
moved off the machine the passphrase protects nothing, and the report shows
the provider as not ok. Once it is gone, rotate the keys (`keys rotate
--rewrite`, then `--purpose state` and `--purpose audit`): the ones in use
were in plain text on this disk.

## Commands

All run as `python -m core.kernel keys <command>` (or `ns-bos keys ...`) and
take `--data-dir`. None of them starts the kernel. With `NGARI_OPERATOR_AUTH=card`,
`migrate`, `rotate`, `rewrite`, `retire`, `destroy`, `accept-keystore`, `export-recovery` and `restore` first need the operator's PIV/CAC card
(PIN from `--pin-file` or the terminal) and record the result, pass or fail, as an
`operator_auth` audit entry; see `PIV_CAC.md`. Either way, a migrate, export or
restore that changes something is recorded in the audit log, keyed like any
other entry; `pin-operator` and `set-roles` record unkeyed `operator_pinned`
and `roles_changed` entries, and `status`, `selftest`, `roles` and
`card-check` never write to it. With a roles file, each gated command needs
the `admin` role and the gate cannot be off.
`AUDIT_LOG.md` lists the entries and covers checking the log.

| Command | Does |
|---------|------|
| `keys status` | Prints what is on disk: selected provider, `master.key` and `master.key.sealed` presence and mode, PCR selection, number of encrypted files, and for a keystore its presence, mode, serial, SHA-256 and each key's id, purpose, state, creation time and origin, read from the file and not proven, and whether the last recovery bundle the audit log shows holds this keystore file. Reads only; does not use the TPM. |
| `keys migrate` | Seals the existing `master.key` into the TPM. Checks first that the key decrypts one stored file, then seals, unseals with a fresh provider and compares. Leaves `master.key` untouched. |
| `keys migrate --keystore --bundle-out FILE [--passphrase-file FILE]` | Turns the sealed master key into a keystore (Keystore, below), or with `NGARI_KEY_PROVIDER=passphrase` the plaintext `master.key` into a keystore under a passphrase (The passphrase provider, above). Writes a recovery bundle to `FILE` first and proves every step before the keystore is put in place. Rewrites no stored file. |
| `keys rotate [--purpose records\|state\|audit] [--rewrite]` | Gives a store with a keystore a new records key, or with `--purpose` a new state or audit key (Keystore, below). The key that was active stays, read-only, and opens what it wrote (an audit key checks the entries it wrote). Rewrites no stored file unless `--rewrite` is given, which then does what `keys rewrite` does. The kernel must be stopped. |
| `keys rotate --kek --bundle-out FILE [--passphrase-file FILE] [--new-passphrase-file FILE]` | Gives a store with a keystore a new key-encryption key and wraps every working key under it (Keystore, below). Writes a recovery bundle of the new key to `FILE` first. On the `passphrase` provider the new key is the one a new store passphrase gives, read from `--new-passphrase-file` or the terminal. The kernel must be stopped. |
| `keys rewrite` | Re-encrypts under the active records key every stored record an older key wrote, one file at a time. Can be stopped and run again. The kernel must be stopped. |
| `keys retire ID` | Marks a read-only key as not needed. It stays in the keystore, wrapped, and is used for nothing. Refused while a stored record opens only under it. The kernel must be stopped. |
| `keys destroy ID --confirm ID` | Removes a retired key from the keystore, for good. The id is given twice. Refused while a stored record opens only under it. The kernel must be stopped. |
| `keys accept-keystore` | Records the keystore in place as the one the store runs on, after a start refused it (Keystore, below). The keystore must open on this TPM. |
| `keys export-recovery --out FILE` | Writes a passphrase-wrapped copy of the key in use to a new file (mode 0600, never overwritten). For a store with a keystore, the key-encryption key and the keystore as it is now. |
| `keys restore --bundle FILE [--pcrs SEL]` | Seals the bundle's key into the current TPM, optionally bound to PCRs. With a format version 3 bundle, the key-encryption key, and the bundle's keystore where the store has none. |
| `keys selftest [--json] [--pcrs SEL]` | Runs the tpm2 lifecycle against the TPM in a scratch directory: a probe stored under a new file key, `migrate`, the probe read back through the sealed key with `master.key` deleted, `export-recovery`, `restore` into a second store, and a sealed blob with one byte changed refused. With `--pcrs` (default `$NGARI_TPM_PCRS`), also a `restore` bound to those PCRs that must read back; PCRs are only read, never extended. Prints the TPM's maker, model, firmware and allocated PCR banks and one line per step; a selection the TPM has no bank for stops before any step. Never reads the data directory or its key, so it needs no card; exits 1 at the first failed step. |
| `keys pin-operator --cert FILE --user ID [--name NAME] [--replaces OLD] [--card-pin-file F] [--second-user ID] [--second-pin-file F] [--count-low-ok] [--without-card]` | Checks the new card (tries left, factory values, possession) and pins a certificate for a named operator (with `--replaces`, the same person as `OLD`, for a reissued card): writes `<user>.pem` and `<user>.json` (user id and printed name, default the certificate's common name) into `sovereign/operators/`, never overwriting, and records `operator_pinned`. With the gate on, needs a pinned operator's card unless none is pinned yet; see `PIV_CAC.md`. |
| `keys roles` | Lists named operators and their roles from `sovereign/roles.json`. Reads only; needs no card. |
| `keys operators` | Lists named operators with when the audit log last shows each in use, and whether `NGARI_OPERATOR_IDLE_DAYS` has disabled them. Reads only; needs no card. |
| `keys reactivate --user ID` | Lets an operator disabled as idle in again and records `operator_reactivated`. Gated; with roles set it needs `admin` (`PIV_CAC.md`). |
| `keys set-roles --user ID --roles LIST [--second-user ID] [--second-pin-file F]` | Replaces a named operator's roles (`admin`, `author`, `reviewer`, `approver`, `sponsor`, comma-separated, or `none`) and records `roles_changed`. Refuses a change that leaves no `admin`. Gated; needs `admin` once a roles file exists; see `PIV_CAC.md`. |
| `keys card-check [--pin-file FILE] [--out FILE] [--record] [--count-low-ok]` | Has the PIV/CAC card sign a fresh challenge with the PIN and verifies it against the card's certificate; prints the certificate and whether it is pinned. With `--out`, writes the verified certificate for pinning. Changes nothing, and writes no entry unless `--record` is given, which checks a pinned operator's card as at enrolment and writes `operator_card_checked`; see `PIV_CAC.md`. |

Exit status is 0 on success, 1 on a refused or failed command, 2 on bad
arguments. A passphrase comes from `--passphrase-file` or the terminal,
never from argv or the environment. A passphrase or PIN file
(`--passphrase-file`, `--new-passphrase-file`, `--pin-file`) must be
owner-only, mode 0600 or 0400, and belong to the user the kernel runs as,
as `NGARI_PASSPHRASE_FILE` must: one that group or others can read or
write, or that another user owns, is refused, and so is one over 4096
bytes. The file is checked again once it is open, so the file read is the
one checked. Nothing is read from a refused file.

### Moving an existing install to tpm2

Run `keys selftest` first. It proves this TPM seals, unseals, recovers and
refuses a tampered blob, without touching the data.

1. `keys status` and confirm `master.key` is present and the file count is
   what you expect.
2. `NGARI_TPM_TCTI=device:/dev/tpmrm0 python -m core.kernel keys migrate`.
3. `keys export-recovery --out /media/usb/ngari-recovery.json` and store the
   passphrase separately from the file.
4. Start the kernel with `NGARI_KEY_PROVIDER=tpm2` and check the data.
5. Move `master.key` off the machine yourself. Until then the compliance
   report shows the tpm2 provider as not ok, because the key is also on disk
   in plaintext. The kernel never deletes it.

To go back, set `NGARI_KEY_PROVIDER=file` while `master.key` still exists.

### After a board swap, with master.key still on the disk

If `master.key` was never removed, `keys export-recovery` works without the
sealed file: when `master.key.sealed` cannot be unsealed on this TPM and
`master.key` decrypts a stored file, the bundle is made from `master.key` and
the command says so. It still refuses when there is no stored file to prove the
key against, or when `master.key` does not decrypt one. Then `keys restore
--bundle` seals the key into the new TPM as below.

### After a board swap

1. The kernel stops with "sealed under a different TPM owner hierarchy".
2. `keys restore --bundle ngari-recovery.json`. The bundle's key must
   decrypt a stored file. The old sealed file is kept as
   `master.key.sealed.unusable-<time>`; it stays in place until the new one
   is proven and swapped in, so an interrupted restore leaves the store as it
   was.
3. Start the kernel with `NGARI_KEY_PROVIDER=tpm2`.

## Keystore

A store on the `tpm2` or the `passphrase` provider holds its keys in a
keystore: a `tpm2` store from its first start when it was new then (A new
store, above), a `tpm2` store made on one sealed master key after `keys
migrate --keystore`, a `passphrase` store always. What follows describes the `tpm2` case; on the `passphrase`
provider the key-encryption key is derived from the passphrase instead of
sealed in `kek.sealed`, and everything else is the same. Records,
agent state and the audit log then each have a key of their own, with an id
and a state (`active`, `read-only`, `retired`), and all of them are wrapped
with AES-256 Key Wrap (SP 800-38F) under one 256-bit key-encryption key.
That key is never on disk in the clear: the TPM seals it in `kek.sealed`.
`keystore.json` carries an HMAC-SHA256 over the whole file under a key
wrapped like the others, so a purpose, a state or an id cannot be edited
without the key-encryption key.

### Moving a tpm2 store to a keystore

    python -m core.kernel keys migrate --keystore --bundle-out /media/usb/ngari-keystore.json

For a `tpm2` store on one sealed master key. The master key becomes the records key. The audit MAC key and the state key
that were derived from it become keys of their own, with the same bytes, so
every record, every audit MAC and every encrypted state file opens as it
did. No stored file is rewritten.

Nothing in the store changes until each step is proved:

1. The sealed master key is unsealed, decrypts a stored record, and its
   audit key checks the last keyed audit entry.
2. A recovery bundle of the new key-encryption key and the keystore is
   written to `--bundle-out` and read back. A keystore is never made
   without one.
3. The key-encryption key is sealed, with the PCR selection the master key
   had, and unsealed again from its file.
4. The keystore is opened with it and each key is compared byte for byte
   with the one in use. A stored record is decrypted and the last keyed
   audit entry is checked again.
5. A `keystore_change` entry with the keystore's SHA-256 is written to the
   audit log.
6. `keystore.json` is put in place in one step. From then on the store runs
   on the keystore.
7. `master.key.sealed` is renamed to `master.key.sealed.migrated-<time>`
   and kept.

A step that fails leaves the store as it was and says so; the bundle it
wrote then holds a key no store uses. A run that is cut short (power loss, a
killed process) before step 6 leaves the store on its sealed master key, and
one cut short after it leaves a store that starts on the keystore. Running
the command again finishes either. Move the bundle off the machine and keep
its passphrase apart from it.

### Rotating the records key

    python -m core.kernel keys rotate

A new random records key becomes the active one, and new records are
written under it. It is an AES-256 key, and the records it writes are
AES-256-GCM (Record formats, below). The key that was active stays in the keystore as
`read-only` and still opens every record it wrote: a read tries each
records key that is not retired. No key is removed and no stored file is
rewritten. The audit and state keys are not touched. Stop the kernel first;
the command refuses while one runs, because that kernel would go on writing
under the key it started with.

Before anything changes, the new keystore is opened with the
key-encryption key unsealed afresh and compared with the old one: every key
that was there is there, with the same bytes. The change is recorded in the
audit log with the SHA-256 of the file before and after, the file is
replaced in one step, and a second record says it is in place. A run cut
short on either side of the replacement leaves a keystore that the next
start takes, and that start writes the second record. From then on the
other of the two files is refused like any older copy.

A recovery bundle written before a rotation holds a copy of the keystore
without the new key. The key-encryption key is the same, so that bundle
still restores the store as long as `keystore.json` from the disk is there:
`keys restore` keeps a keystore on disk that is newer than the bundle's.
Back up `keystore.json` with the data (it holds no key in the clear), or
run `keys export-recovery` again after a rotation.

`keys rotate --purpose state` does the same for the state key, which
encrypts agent state when `NGARI_ENCRYPT_STATE` is on. Each encrypted state
file names the key it is under, so files written before the rotation are
opened with the old key, which stays read-only, and new ones are written
under the new key. `state rewrite` moves the old files to the new key
(`AGENT_STATE.md`). The new state key is an AES-256 key, as a new
records key is.

`keys rotate --purpose audit` gives the audit log a new MAC key. Entries
from then on are under it and name it; the old key stays, read-only, to
check the entries it signed, and is never retired. Nothing is rewritten
(`AUDIT_LOG.md`, Rotating the audit key).

### Automatic rotation

A running kernel rotates the keys of a store with a keystore itself. Once
an hour it looks at the age of the active records, state and audit keys,
and gives each one that has reached `NGARI_KEY_ROTATION_DAYS` (90 by
default) a successor, as `keys rotate` does, without the kernel being
stopped: it goes on at once under the new keys, and reads what the old
ones wrote. Then, at each tick, it moves up to `NGARI_KEY_REWRITE_BATCH`
records that an older key wrote to the active key, each replaced whole in
one rename, until none is left, and records one `records_rewritten` entry.
A kernel that is restarted part way goes on with what is left.

What it keeps to:

- No key is removed. The key that was active stays, read-only. Retiring
  and destroying a key stay commands.
- Nothing changes until the new keystore is opened with the key-encryption
  key read afresh and holds every key the old one did, with the same bytes.
- The change is recorded before the keystore file is replaced, the file is
  replaced in one rename, and a second record says it is in place. A
  process that dies between any two of these leaves a store the next start
  takes and reads in full.
- It does not rotate without a recovery bundle of the key-encryption key
  in use on record in the audit log: a `recovery_exported` entry, MAC'd
  under the store's audit key, for a keystore file under that key. The
  bundle a `keys rotate --kek` wrote does not count when the change did
  not complete. Until `keys export-recovery` has been
  run for that key, the report shows `waiting_for_recovery_bundle` and the
  log says so once.
- A rotation that cannot be made leaves the key in use the active one, is
  recorded as `key_rotation_failed`, counted in the report, and tried
  again an hour later. A key command holding the lock of the keys
  directory puts it off without a failure.

The compliance report's `key_rotation` says whether rotation is automatic
for this store, the age, how many rotations were made and failed since the
start, the last failure, and how many records are still to move.

What it does not do. The key-encryption key is rotated only by `keys rotate
--kek`, which needs a new recovery bundle and so an operator. A store with
one master key has nothing to rotate. Encrypted messages of agent state
stay under the state key that wrote them, which is kept, until `state
rewrite` is run with the kernel stopped; the registry and the task file
move to the new state key the next time the kernel saves them. A recovery
bundle written before a rotation holds a copy of the keystore without the
new keys: back up `keystore.json` with the data, as after `keys rotate`.

### Rotating the key-encryption key

    python -m core.kernel keys rotate --kek --bundle-out /media/usb/ngari-keystore-2.json

Every working key is wrapped again under a new key-encryption key. On the
`tpm2` provider that is a new random key, sealed with the PCR selection the
old one had; on the `passphrase` provider it is the key a new store
passphrase gives with a new salt (the same passphrase may be given again:
the salt changes the key). No working key changes and no stored file is
rewritten. Stop the kernel first.

Recovery bundles written before hold the old key-encryption key, which
does not open the keystore in place. So the command writes a bundle of the
new one to `--bundle-out` and reads it back before anything changes, and
does nothing without it. Replace the earlier bundles with it.

The keystore and the file that holds its key cannot be replaced in one
step, so the new key is first held beside the old one (`kek.sealed.next`,
or `kek.passphrase.json.next`). It is unsealed or derived again from that
file and must open the new keystore, which must hold the same keys. Then
the keystore is replaced, in one rename, and the new key's file is given
the name of the old one, which is kept as `...replaced-<time>`. A run cut
short before the keystore is replaced leaves the store on the old key, and
one cut short after it leaves a store that opens with the new key: a start
tries the key in use and then the one beside it. The report shows
`kek_change_pending` and the provider as not ok until the command is run
again, which finishes the change or sets the unused key aside. A
`kek.sealed.next` that is only a stray file beside a keystore, a copy from
another store for one, gives the same report: run the command again, or move
the file aside.

On the `passphrase` provider the store opens with the new passphrase from
then on; a passphrase file has to be given the new one.

### Moving old records to the new key

    python -m core.kernel keys rewrite

After a rotation the records written before it are still under the key
that wrote them. `keys rewrite` (or `keys rotate --rewrite`, which rotates
first) re-encrypts each of them under the active key. One file at a time:
the record is decrypted, encrypted under the active key, decrypted again
and compared, and then put in place of the old file in a single rename, so
a record is the old file or the new one, whole, at every moment. A record
already under the active key is passed over, so a run that was stopped is
finished by running it again. A record that no key in the keystore opens is
left as it is, named and counted, and the command then exits with status 1
after rewriting the rest. A run that rewrote anything records one
`records_rewritten` entry. Stop the kernel first.

Agent state encrypted with `NGARI_ENCRYPT_STATE` is under the state key and
is not rewritten by this command.

### Record formats

A file under `sovereign/encrypted/` is one of two things. A Fernet token
(AES-128-CBC with HMAC-SHA256) is what a store with one master key writes,
and what every record written before a keystore's first rotation is. A
record under a records key made since (by `keys rotate`, or for a new
`tpm2` or `passphrase` store) is AES-256-GCM (SP 800-38D):

    "NGA1" | key id (16 bytes) | nonce (12 bytes) | ciphertext and tag (16 bytes)

The key id names the records key, so such a record is opened with that key
and no other is tried. The tag covers the header and the record's name as
well as the ciphertext: a record file renamed, or copied over another, does
not open as the other record. A Fernet token names no record, so for as
long as a Fernet records key is kept to read old records, a Fernet token
saved from one record and copied over another record's file opens there.
`keys rewrite` says when no record needs such a key any more; `keys retire`
it then, once no backup of older records needs it. The nonce is 12 random bytes, from the
approved generator in FIPS mode. With random nonces one key should encrypt
no more than 2^32 records; a rotation starts the count again.

A key is used with one algorithm only, which `keys status` shows for each
key. The key a keystore got from a master key stays a Fernet key, and its
records are read for as long as it is kept. `keys rewrite` moves them to
the active key and so to AES-256-GCM. Agent state encrypted with
`NGARI_ENCRYPT_STATE` is under the state key, which follows the same rule:
a state key a keystore made seals AES-256-GCM, bound to the name of the
state file, and `state rewrite` moves older state to it
(`AGENT_STATE.md`).

### Retiring and destroying a key

    python -m core.kernel keys retire ID
    python -m core.kernel keys destroy ID --confirm ID

The ids are the ones `keys status` prints. Once `keys rewrite` has moved
every record off an old records key, `keys retire` marks that key
`retired`: it stays in the keystore, wrapped, and a read does not try
it. The command first tries every stored record under the keys that stay
in use and refuses, naming up to three, while any would not open without it; for
a state key it refuses while any encrypted state file names the key. The
active key of a purpose cannot be retired, and neither can an audit key.

`keys destroy` removes a retired key from the keystore. It cannot be
undone, so the id is given a second time with `--confirm`, and the same
check of every stored record runs again. Copies of the keystore made
before, in backups and in recovery bundles, still hold the key wrapped
under the key-encryption key; a backup of records taken before the rewrite
needs one of those copies to be read.

Both are recorded as a `keystore_change` before and after the file is
replaced, like a rotation, and need the kernel stopped.

### What a start checks

A keystore file is whole and opens whether it is the newest or an older
copy put back in its place. So every keystore put in place is recorded in
the audit log first, and a start compares the file's SHA-256 with the last
such record, which must carry a MAC under the keystore's own audit key,
follow the entry before it in the chain (a record copied to the end of the
log vouches for nothing), and not be under an audit key older than one an
entry before it used. On a difference the kernel stops with "is not
vouched for". A keystore that does not hold an audit key some entry of the
log is under is older than the log, and stops the start the same way. If the file is the
right one (the audit log was replaced, a keystore was restored from a
backup), an administrator records it with `keys accept-keystore`, which
writes a `keystore_accepted` entry. For a keystore older than the log, the
entry names the audit keys it lacks (`audit_keys_lost`), and the entries
under them cannot be checked: `audit verify` says so from then on.

A keystore that was edited, is under another key-encryption key, sits on
another TPM, or lacks `kek.sealed` also stops the start, and no key is ever
made in its place. With a keystore in the keys directory the `file` provider
refuses to start: `master.key`, if a copy is still there, is not read.

### After a board swap, with a keystore

1. The kernel stops with "sealed under a different TPM owner hierarchy".
2. `keys restore --bundle ngari-keystore.json`. The bundle's key-encryption
   key must open the keystore on disk, which is kept: it is the same as the
   bundle's copy or newer. The old `kek.sealed` is kept as
   `kek.sealed.unusable-<time>`. Where the keys directory is gone, the
   bundle's copy of the keystore is put in place, so the bundle alone
   restores the store.
3. Start the kernel with `NGARI_KEY_PROVIDER=tpm2`.

A keystore on disk that the bundle's key does not open is never replaced:
move it aside first if it is damaged. A bundle of one master key (format
version 1 or 2) is refused while a keystore is in place.

A bundle older than the keystore it replaces holds only the keys there
were when it was written. The restore names and counts the stored records
its keys do not open, and the encrypted agent state files that name a
state key it does not hold, and changes none of them: a newer bundle, or a
backup of `keystore.json`, opens them.

Wherever a key command proves that keys are the store's own, any one
stored record they decrypt is the proof, and the command is refused only
when they open none. A damaged record, or one from another store, does not
stop it.

## Recovery bundle

For a store with a keystore the bundle is format version 3: the
key-encryption key, wrapped with AES-256 Key Wrap under a key derived from
the passphrase with PBKDF2-HMAC-SHA256 (600,000 iterations, a 16-byte random
salt), and a copy of `keystore.json` as it was at export. `keys
export-recovery` writes one whenever the store has a keystore. The rest of
this section is about a store with one master key.

A JSON file holding the master key encrypted under a key derived from the
passphrase: PBKDF2-HMAC-SHA256 with 600,000 iterations and a 16-byte random
salt (SP 800-132), then Fernet. This is format version 2. The passphrase
must be at least 12 characters. A wrong passphrase or an edited bundle fails
closed. The iteration count read from a bundle is bounded (100,000 to
5,000,000), so a crafted file cannot demand unbounded time.

Format version 1 derived the key with scrypt (N=2^15, r=8, p=1), which is
not a FIPS-approved algorithm. A version 1 bundle still restores, with its
parameters bounded (N up to 2^17, r up to 16, p up to 4), and `keys restore`
then says to export a new one. `keys export-recovery` writes version 2 only.
With `NGARI_FIPS=1` a version 1 bundle is refused (`docs/FIPS.md`).

The bundle also recovers agent state encrypted with `NGARI_ENCRYPT_STATE`:
its key is derived from the master key (`docs/AGENT_STATE.md`).

Anyone holding both the bundle and the passphrase can read every encrypted
file. Store them apart.

## PCR policy

Off by default. A key sealed under a PolicyPCR policy has no auth value and
unseals only while the selected PCRs keep their current values. There are
two ways in:

- A new `tpm2` store started with `NGARI_TPM_PCRS` set seals its
  key-encryption key under that selection at the first start. No recovery
  bundle exists at that moment: export one before anything changes a
  selected PCR, or what the store holds by then is lost with the change.
- `keys restore --pcrs sha256:7` (or `NGARI_TPM_PCRS`) seals the bundle's
  key under the selection, which means the operator already holds a bundle
  that opens and matches the data. `--pcrs none` removes the policy.

A sealed master key that the provider makes beside a passphrase salt file is
never PCR-bound, and a start never changes the selection of a key that exists:
`NGARI_TPM_PCRS` is read by a start only when it makes a new store. `keys
rotate --kek` keeps the selection the old key-encryption key had.
Some chips leave the sha256 bank unallocated; restore checks for it first and
changes nothing if it is missing, and `keys selftest --pcrs` reports the
allocated banks.

Any firmware, bootloader or kernel update that changes a selected PCR makes
the key fail closed at the next start. It then comes back only through `keys
restore` with the bundle, which can bind it to the new values. On a VM or
container, the PCRs are the host's boot measurements: a host update the
guest never sees can lock the guest's key.

## Testing

`tests/test_tpm.py`, `test_keys_cli.py`, `test_recovery.py` and
`test_pcr_policy.py` run against a software TPM (the `swtpm:` TCTI, with a
state manufactured by `swtpm_setup` in the test's tmp directory), never a
hardware chip. `swtpm_setup` allocates the sha256 PCR bank the PCR policy
tests need and gives each state its own seed, so two fixtures are two
different TPMs. They skip when tpm2-tools or the TCTI are missing.
`NGARI_REQUIRE_TPM_SIM=1` (set in CI) turns the skip into a failure. Every
provider has a same-boot round trip test and a test that data written by
v0.1.0 (`tests/vectors/v0.1.0`) decrypts after the change.

`tests/test_tpm_first_start.py` covers a new store's first start: what
makes a store new, each way it is not, the PCR selection, and a start cut
short at each of its steps. `tests/test_crash_points.py` stops, fails and
kills that start at every durable step (`CI.md`).

`tests/test_main_tpm.py` runs `python -m core.kernel` itself on the tpm2
provider: two boots share one keystore, its sealed key and its data. It exits with status 2
and leaves every key file as it was when the TPM is unreachable, when a
plaintext key exists and nothing is sealed, when the sealed key was altered,
and when it was sealed by another TPM.
