# Known Limitations

What the NS-BOS Kernel does not do today. Each item names the page that
gives the detail. `tests/test_known_limitations.py` checks this page against
the code, so an item that is fixed fails the suite until it is removed here.

## Keys

- **The default key is a plaintext file.** The `file` provider keeps the
  master key in `sovereign/keys/master.key`, mode 0600, beside the data it
  protects. Anyone who can read that file, or who copies the data directory,
  can decrypt it. The `tpm2` provider seals the key to a TPM 2.0 chip and is
  opt-in (`docs/KEY_PROVIDERS.md`).
- **A sealed key has no PCR policy unless one is set.** Without one, any
  local process that can open the TPM can unseal the key. A selection is
  set with `NGARI_TPM_PCRS` at a new `tpm2` store's first start, or with
  `keys restore --pcrs`; a start never binds a key that exists.
- **By default there is one key, and no key is rotated.** Records are
  encrypted directly under the master key, and the audit and state keys are
  derived from it. A keystore, with a key each for records, agent state and
  the audit log under a key-encryption key that a TPM seals or a passphrase
  gives, is not the default: it takes the `tpm2` provider or the
  `passphrase` provider, where a new store starts on one
  (`docs/KEY_PROVIDERS.md`).
  On a keystore, `keys rotate` gives records, agent state or the audit log
  a new key, and `keys rewrite` and `state rewrite` move what older keys
  wrote to it; audit entries stay under the key that signed them. A
  running kernel rotates these keys by age itself, but not without a
  recovery bundle on record, never the key-encryption key, and not the
  one key of a store without a keystore. A key removed with `keys destroy`
  is still in every copy of the keystore made before, and what held a
  key-encryption key before `keys rotate --kek` is kept on the disk.
- **Only a new `tpm2` or `passphrase` store starts on a keystore.** A `tpm2`
  store that holds a stored record, encrypted agent state or a keyed audit
  entry and has no key in its keys directory is refused, whatever other
  files that directory holds: its keys are not on disk, and the start makes
  none. Pinning operators or a model signer, sponsoring agents, plain agent
  state and keyless audit entries before the first start do not make a store
  old. A store made on a sealed master key stays on it at every start, and
  `keys migrate --keystore` moves it; no start does. A kept copy of a key
  under another name, a directory or a link in the keys directory is no key:
  a store that holds nothing a key made starts on a keystore beside it. A
  `passphrase` store is refused for a stored record or encrypted agent
  state, and for keyed audit entries once its first keystore is made (next
  entry).
- **The `file` provider does not read the audit log before it makes a key.**
  Only stored records and encrypted agent state stop it. A store with keyed
  audit entries and no records, and no key on disk, gets a new key, and its
  log then fails to verify. The `passphrase` provider makes its first
  keystore before it reads the log, refuses when the log holds entries under
  another audit key and leaves the keystore as `keystore.json.first`. The
  `tpm2` provider refuses before it makes a key.
- **A new store has no recovery bundle until one is exported.** The first
  start of a `tpm2` or a `passphrase` store writes none, so that it needs
  nobody. Until `keys export-recovery` is run, a replaced board, a cleared
  TPM, a forgotten passphrase or, with `NGARI_TPM_PCRS` set, an update that
  changes a selected PCR loses everything the store holds. The kernel
  rotates no key before a bundle is on record, and starts and stores
  records without one.
- **Without a TPM, protection at rest needs a person or a second place.**
  The `passphrase` provider keeps the key-encryption key off the disk, so it
  cannot start unattended unless a file hands it the passphrase, and a
  passphrase file kept on the same disk as the data protects nothing. A
  store moved to it from `master.key` is not protected until that file is
  removed, which the kernel never does (`docs/KEY_PROVIDERS.md`).
- **TPM sealing is tested on a software TPM.** It has not been tested on
  Jetson secure storage (firmware TPM or OP-TEE).
- **No board is a tested platform.** The suite runs on x86_64 and on arm64
  CI runners. The arm64 job runs only while the repository is public, on
  Python 3.12; the tests that need root run on x86_64 with Python 3.13 only.
  No test in the repository runs on a Jetson or a Raspberry Pi, so the
  README marks every platform Beta, and the seccomp profile for aarch64 has
  been checked on those runners only.

## Cryptography

- **No validated cryptographic module as shipped.** No part of the kernel
  runs inside a module validated under FIPS 140-3: the locked `cryptography`
  wheel uses its own OpenSSL, and `NGARI_FIPS=1` refuses to start with it.
  Built from source against the system OpenSSL, every call runs in that
  system's FIPS provider (`docs/FIPS.md` records such a build and its test
  run); whether that provider holds a certificate is the deployment's.
  The algorithms in use are listed in `docs/FIPS.md`. One of them, scrypt, is not an approved
  algorithm; it is used only to open recovery bundles of format version 1.
- **Outside FIPS mode, random numbers come from the operating system.**
  With `NGARI_FIPS=1` keys, IVs, salts and nonces come from OpenSSL's
  generator, which is a validated module's only when the OpenSSL under
  Python is that module.
- **Fernet uses AES-128**, in CBC mode with HMAC-SHA256, and it is what a
  default install encrypts records and agent state with. They are
  AES-256-GCM only in a store with a keystore, under a records key or a
  state key the keystore made (by a rotation, or from the start in a new
  `tpm2` or `passphrase` store), and what older keys wrote only after `keys
  rewrite` and `state rewrite`. Recovery bundles of one master key are
  Fernet in every case (`docs/KEY_PROVIDERS.md`). A record or state file is
  bound to its name only under AES-256-GCM: while a Fernet key is kept to
  read older data, a Fernet token copied over another file opens there,
  until that key is retired by hand.

## Audit log

- **Rotating the audit key protects what comes after it.** Whoever held
  the old key can still cut the log back to before the rotation and go on
  under the old key with an older copy of the keystore, or, with write
  access to the files, add a `keystore_accepted` entry that names the
  newer keys as lost, which is how an administrator brings back an older
  bundle on purpose. A start then runs on the older keystore; `audit
  verify` fails on such a log, and an anchor or a signed checkpoint kept
  off the machine shows what was there (`docs/AUDIT_LOG.md`).
- **Entries removed from the end are not detected by the log alone.** They
  are detected against an anchor or a signed checkpoint kept off the
  machine. A node signs checkpoints only with the `tpm2` key provider, and
  copying them off the machine is done by hand (`docs/AUDIT_LOG.md`).
- **A shell judges the age of an older checkpoint by its own interval.** The
  kernel records the checkpoint interval it runs with in each checkpoint entry
  it makes, and a shell judges by that. A checkpoint whose entry holds none (one
  made before the interval was recorded, or by the `audit checkpoint` command)
  is judged against the interval of the shell's environment, and the result
  says so and carries the shell's environment tag. A shell whose interval is
  longer than the kernel's can pass such a checkpoint when the kernel fails it;
  `posture --pid` reads the kernel's own (`docs/POSTURE.md`).
- **A signed checkpoint is the TPM's word, not a person's.** Anyone who can
  use the node's TPM can have a checkpoint signed. On the `file` provider
  there is no node key: an operator's card can sign an anchor by hand
  (`audit anchor --sign`), and the kernel signs none on its own. Such an
  anchor is checked against a certificate pinned on the machine unless the
  checker gives one kept elsewhere.
- **Some entries carry no MAC.** The `keys`, `records` and `agents` commands
  write their entries without one, and nothing keyed covers them until the
  next kernel start. The `operator_pinned`, `operator_card_checked`,
  `roles_changed` and `operator_reactivated` entries of `keys pin-operator`,
  `keys card-check --record`, `keys set-roles` and `keys reactivate` are the
  exception, on a store that has a key; those commands still write
  `operator_auth` and `operator_pin_refused` with no MAC.
- **The idle limit reads the log without its key.** An `operator_auth` or
  `operator_reactivated` line, which the idle check reads with no MAC check,
  resets an operator's idle time, so a person who can append to the log can keep
  an idle operator in, and `audit verify` does not show it.
- **Anyone holding the master key can rewrite the log** with valid hashes
  and MACs. On a `file` install that is anyone who can read `master.key`.
- **A log v0.1.0 has written to again cannot be verified.** v0.1.0
  appends entries with neither a link nor a MAC. Run on a store a later
  kernel has started on, it leaves entries the chain cannot hold: `audit
  verify` fails from then on, and `adopt-legacy` does not repair it. The
  way back to v0.1.0 is a copy of the store taken before the upgrade
  (`docs/AUDIT_LOG.md`).
- **The log shares a file system with the kernel.** It is append-only at
  the file system level only where an administrator sets the flag
  (`chattr +a`); the kernel cannot set it, and with it set a log damaged by
  a crash needs the administrator before the kernel starts again.

## Audit export

- **The audit export sends only to this machine.** Its target is a Unix
  socket or a TCP port on a loopback address. There is no TLS and no target
  on another machine; a shipper on the socket can forward what it gets
  (`docs/SIEM_EXPORT.md`).
- **Export entries carry no MAC.** `audit export run` holds no key, so its
  own entries can be rewritten without the key until a keyed entry follows.
  It takes the last `audit_targets_changed` entry that has a MAC field as
  the target's record without checking that MAC; `audit verify` checks it.
- **Delivery is at least once.** An entry whose send was done and whose
  cursor was not is sent again by the next run: the receiver drops it by
  `metadata.uid`. A receiver that fails after its socket took a message
  loses it, and the next `prev_hash` it gets shows the gap.
- **Every field of an entry goes out.** There is no field filter: identity
  data and names reach the receiver with each event.
- **A receiver can lose the one message it has read.** The export sends
  the next entry only once nothing of the last is left in its socket, and
  on TCP in the receiving socket, so a receiver that fails after a read
  and before it stores the message loses that one entry; the next
  `prev_hash` it gets shows the gap. A Unix datagram socket's queue also
  empties when the receiver closes it with a datagram unread, which the
  export cannot tell from a read: a datagram receiver loses at most that
  one. On loopback TCP the receiving socket is found in `/proc/net/tcp`
  and must be owned by root or the kernel's user, and nothing is sent
  until a process has accepted the connection, so that is the accepting
  process's. A socket accepted by one process and then handed to another is
  checked as the one that accepted it; another process of those users
  could still take the port.
- **Failure entries are rate limited.** In 300 seconds at most one entry
  for a retried failure and one for a final stop are written; the others
  are counted in the next one's `suppressed`, so a receiver sees when
  failures began and that they last, not each attempt. When the record of
  the windows cannot be used, the limit holds within each run only.
  Across restarts the windows rest on the wall clock: a clock put back
  or running slow between runs moves them, by at most one window.
  One window serves every final stop, whatever its reason, and the
  record of the windows is kept in the export directory, so a directory
  that cannot be used loses it; `audit_export_started` does not carry the
  count. A resumed whose record could not be written is owed again, and
  written again, by the next run.
- **The export checks the log from its cursor on.** An entry edited before
  the cursor's line is not detected by the export, and the cursor's entry
  number is taken as written, so a cursor edited by hand gives wrong
  sequence numbers. `audit verify` checks the whole log;
  `audit verify-export` checks the receiver's copy.
- **The receiver's check does not see a rewrite or a quiet cut.**
  `audit verify-export` has no audit key, so it does not check the MAC:
  entries rewritten with their hashes and links made again pass the links
  until a signed checkpoint or a tail kept elsewhere covers them, which is
  why an export no checkpoint covers exits 3 and not 0. A truncated tail
  is found only against a heartbeat or a checkpoint that names a later
  entry. The entry that records a signed checkpoint rests on its link and
  on exact matches (system actor, the checkpoint's file name, its entries,
  tail and node and nothing else, made within 60 seconds, in the fields,
  order and forms the kernel writes), not on the signature: the check
  cannot check the MAC, so someone without the audit key can write an
  entry that matches all of them. The export exits 3, not 0, for a real
  recording entry when the clock steps back between signing and writing, when the log first writes an
  `audit_appends_failed` or `audit_tail_set_aside` entry that moves the
  recording entry to the entry after, or when 100,000 earlier checkpoint
  entries fill the claim table. An event over 8192 bytes carries no
  `raw_data` and is `unchecked`. It reads only the exporter's own message
  layout, from a kernel that maps actions as the checker does
  (`docs/SIEM_EXPORT.md`).
- **The receiver's check vouches for the entries, not for the messages
  around them.** In an export that exits 0, someone who controls the file
  can still choose, in every message, the host name (up to 253 characters
  of text, unless `--hostname NAME` fixes it, which is recommended wherever
  the file is not trusted) and `metadata.product.version` (about 54 bits per
  event); the time of every heartbeat; and any number of extra heartbeats
  and of duplicate entries. In the recording entry they can choose about 48
  bytes (hex in `mac` and `key`) and about 26 bits of time. Read no meaning
  into those fields.
- **A SIGINT before `audit verify-export` starts,** while the interpreter
  starts up, prints Python's traceback and exits with the signal's status,
  not 2.

## Operators and agents

- **Card support is tested against SoftHSM**: no physical PIV/CAC card and
  reader has been used (`docs/PIV_CAC.md`).
- **The command line's gate checks no certificate chain or revocation.** It
  trusts the certificate pinned on the machine; chains and CRLs are checked
  for console sessions and, once a CA is trusted, for the signers of console
  changes and for the operator of a test login (`docs/CONSOLE_TRUST.md`). Key, state, agent and record
  commands take one card; a second person is needed only for the console
  changes the kernel derives as dangerous and, once a console version exists,
  for pinning and admin grants.
- **Roles cover the gated commands and signatures only.** There is no
  access control over the kernel's Python API: code that can import the
  kernel can call it. A library call is not authenticated. The API service,
  off by default, records each call over its Unix socket with the caller's
  uid and pid and holds the caller to the groups a policy file gives that
  uid (`docs/API_SERVICE.md`).
- **The API service separates no other user from the kernel.** Its socket
  is in the owner-only data directory, so only the kernel's own user and
  root can connect, and both can read the kernel's files without it. A
  policy entry for any uid other than the kernel's own or 0 cannot connect.
  A client under another uid needs the socket outside the data directory,
  opened to it through a group. That is built for the console's own socket
  (`docs/CONSOLE_API.md`) and not for this service (`docs/API_SERVICE.md`).
- **The API service identifies a uid, not a program or a person.** It does
  not stop code in the kernel's own process, which calls the library; code
  running as the same uid as an allowed client, which the uid check cannot
  tell apart from that client; or root (`docs/API_SERVICE.md`).
- **A call over the API service delays the kernel's own upkeep.** A call
  holds the call lock while it runs, its subscribers and inference
  included, so a retention sweep, a signed checkpoint or a key rotation
  that falls due meanwhile is late by up to the longest call plus about 90
  seconds (a tick waits 30 seconds for the lock, and the run loop sleeps 60
  between ticks). The lock is not fair, so calls that follow one another
  can skip several ticks in a row. Each tick skipped is counted and
  recorded in one `tick_skipped` entry when a tick next runs or the kernel
  stops; a count pending when the process ends without a stop is lost
  (`docs/API_SERVICE.md`).
- **One stalled client holds up the API service.** Connections are served
  one at a time, so a client that sends nothing holds up every other one
  for up to 5 seconds, and up to 5 more while it takes no reply. Only the
  kernel's own user and root can connect (`docs/API_SERVICE.md`).
- **A client of the API service never gets** key commands, signatures,
  operator or role changes, or `subscribe_event`. Those stay at the command
  line and in the library (`docs/API_SERVICE.md`).
- **A tool is checked only when the application asks.** The kernel holds an
  agent to the topics, task targets and data its manifest lists. It does not
  run tools: a tool dispatcher that never calls `permit_tool` is not held to
  the manifest. `NGARI_ALLOW_UNSPONSORED_AGENTS=1` turns the refusals off
  (`docs/AGENT_IDENTITY.md`).
- **The application's dispatch file is checked, and what it imports from
  elsewhere is not.** With no dispatcher set the kernel runs
  `core/tools/dispatch.py` after checking its owner and mode and those of
  everything in `core/tools`, in a package `core.tools` whose search path is
  that directory. A module it imports from another package is Python's
  normal import, and the files in `core/tools` are imported by Python after
  the check, not from the checked descriptors. Reloading or replacing
  `core.tools` in the process undoes the pin, and a sibling package
  `core.<other>` is not covered (`SECURITY.md`, `THREAT_MODEL.md`).
- **A manifest's models and limits are signed, and only the gateway
  enforces them.** A version 2 manifest names the models its agent may use
  and its limits under the sponsor's card signature. The kernel checks and
  shows them. `inference_manager()` needs nothing of its caller and
  refuses no call on them, and a call that does not go through the gateway,
  or that is made while the gateway is off, is counted for no agent, model,
  day or minute. `model_grant` says what a manifest gives for one
  model; the gateway proxy asks it for each request and applies the models
  permission, `max_tokens` and `concurrent`, its meter holds
  `tokens_per_day` and `requests_per_minute` for the agent and for each model
  (`docs/GATEWAY.md`), and no other code asks. The
  eight task limits (`task_steps` to `tool_errors`)
  and their kernel defaults bind the tasks the kernel's scheduler runs and
  the tool loop calls inside them, through the runaway guard the
  scheduler makes from `task_limits` (`docs/RUNAWAY.md`), and nothing reads
  `sovereign/limits.json` (`docs/AGENT_IDENTITY.md`).
- **A task's delegation is a field in a file.** A task is saved in the agents
  directory with the agents it was delegated by, and the narrowing is applied
  only while the scheduler runs the task's handler. Whoever can write that
  directory can change who a task is for and drop its delegators, and a
  handler the application runs itself is not narrowed
  (`docs/AGENT_IDENTITY.md`).
- **Monitor mode is a setting, not a boundary.** With
  `NGARI_AGENT_ENFORCEMENT=monitor` a call outside an agent's manifest is
  recorded and let through. Whoever can edit the service's environment can
  turn it on; every start records it and the kernel warns of it, and a
  suspension still holds (`docs/AGENT_IDENTITY.md`).
- **A pipe among the sponsor's files makes the agent check wait.** The
  manifest and the suspension record are read without waiting. The pinned
  certificates, the operator files and the roles file are read plainly: a
  FIFO put in place of one, by someone who can write under `sovereign/`,
  makes the check, and the kernel call that needs it, wait for a writer
  instead of refusing (`docs/AGENT_IDENTITY.md`).
- **Refusals past the budget are counted, not named.** A refused
  registration, an agent that may not act, an unknown id and a call that
  names no agent are recorded by name up to a budget a minute: 100 for names
  and ids no registered agent has, 10 for each registered agent. Past it
  they are counted in one entry a minute, with no name. A flood of
  unregistered names cannot use up a registered agent's budget. The budget
  belongs to the name in the call, not to the caller: calls that name a
  registered agent, whoever makes them, can use up only that agent's own
  (`docs/AUDIT_LOG.md`). A task handler that raises the kernel's own refusal
  class puts its words, and so any text it chose, in the task's error; any
  other error, a plain `PermissionError` included, puts its type name only.
- **A damaged agents directory stops every agent.** A check that cannot read
  a file it needs refuses, and records the refusal as `check failed`.
  Whoever can change the permissions under `sovereign/`, or put a file or a
  link where `agents/suspended/` belongs, stops every agent until it is put
  right. So does a damaged operator file or certificate: an operator file
  that is not JSON (`operators/bob.json`), two operator files naming one
  certificate, a pinned certificate file that is not a certificate, or a
  roles file that is not valid stops every sponsored agent, in every mode.
  These files are written by the kernel's owner and root
  (`docs/AGENT_IDENTITY.md`).
- **Agents are named, not authenticated.** An action is recorded under the
  agent its caller names. Code in the application's process can name any
  registered agent, and a call that names none is recorded under `kernel`.
- **Only an agent manifest refuses a key given twice.** An agent manifest
  whose JSON gives one key twice in an object, or holds `NaN` or
  `Infinity`, is malformed. The roles file, an operator file, a request or
  grant under `agents/`, a suspension record and the name a replaced
  manifest is kept under are read with the last of two equal keys, as
  Python's JSON reader gives it (`docs/AGENT_IDENTITY.md`).
- **Agent records are files.** A manifest, a grant and a suspension are
  checked by signature, and a file cannot say that a later one replaced it.
  A replaced manifest that is put back is refused while the copy kept in
  `agents/superseded/` is there, and by a running kernel that accepted the
  later one. Someone who can remove files under `sovereign/agents/` and
  restart the kernel can bring back a replaced manifest that is still
  within its dates, and lifts a suspension by removing its record.
- **Gateway keys are checked only by the gateway, which is off unless
  asked for.** `gateway keys` mints, renews and revokes keys and `check_key`
  checks one. Only the gateway service calls it, and the kernel starts that
  service only when `NGARI_GATEWAY` is 1: with it unset an agent is still
  named by its caller. A key is a bearer secret in a
  file of mode 0600. Whoever reads that file as one of the key's user ids
  can use the key until it ends or is revoked; a copy shows only when one
  holder renews and the other presents the retired key
  (`docs/AGENT_IDENTITY.md`).
- **A key record is a file, vouched for by the audit log.** Whoever holds
  the audit key can add a record and its mint entry. Whoever can write the
  data directory can revoke any key, and can remove the store, which stops
  every key. A revocation whose audit entry could not be written stands in
  `keys.json` alone until the store is next read with the audit key, which
  writes the entry, or `gateway keys revoke` is run again; until then
  putting the file back as it was lets the key through. A process that
  holds the store open sees a revocation when `keys.json` or the log
  changes. A log that only grew is read on from where the last read
  stopped, once the line read last is found where it was; a change to
  the entries ahead of it then goes unseen by that process, which keeps
  what it read of them.
- **Whoever holds the audit key can mint a key without a card.**
  `gateway keys renew` runs as the agent's user and needs the store's
  audit key, so that user can read it. With the audit key anyone can write
  a keyed `gateway_key_minted` entry and a record for any agent, and
  `check_key` does not check the card's signature the entry keeps: such a
  key works like one a sponsor minted. The kernel's launcher mints a run's
  key with no renewal (`docs/GATEWAY.md`); a key an agent renews with
  `gateway keys renew` is renewed in the agent's own process, which reads
  the audit key (`docs/AGENT_IDENTITY.md`).
- **Cutting the end of the audit log can undo a revocation.** An entry
  taken out of the middle of the log breaks its chain, and then no key is
  let through. Entries cut off the end leave a chain that holds: whoever
  can write the log can remove a `gateway_key_revoked` entry together with
  every entry after it, set the record back in `keys.json`, and the key
  works again. An append-only log (`chattr +a`), signed checkpoints and an
  anchor kept off the machine show the cut (`docs/AUDIT_LOG.md`);
  `check_key` does not compare the log with them.
- **A large audit log stops every key.** A log larger than 1 GiB, or
  one line longer than 1 MiB, lets no key through. The kernel has no
  command that rotates or shortens the audit log: none moves old entries
  out, so a log that reaches the cap stops every gateway key until one
  exists. A process reads the log whole once and then only what was
  appended; another process reads it whole again.
- **A signature check cannot show the past.** It cannot show that the
  signer held the role, or that the card was not yet retired, when it
  signed (`docs/ESIGNATURES.md`).
- **The two-person rule for console changes holds against a stolen card or a
  compromised console, not against an administrator with a shell as the
  kernel's user.** Such a user can read the audit key and the store and write
  any file, keyed entries included. `console disable`, `changes
  abort-pending` and the withdrawal of a request that does not reduce
  exposure are checked by the card gate and recorded, and the kernel acts on
  what they write without verifying a signature
  (`docs/CHANGE_REQUESTS.md`).
- **The command that acknowledges the clock reads the audit log without its
  key.** It does not unseal it, so a forged line that merely carries a `mac`
  field can make it see an acknowledgement that the kernel, which reads under
  its key, does not accept (`docs/CHANGE_REQUESTS.md`). The commands that pin an
  operator, record a card check, set roles or reactivate an operator load the
  key and read under it.
- **The held CRL files are read as they are found.** A file in the CRL
  folder is not bound to the SHA-256 that its `console_crl_imported` entry
  records, so a shell as the kernel's user, or someone editing the disk
  offline, can put back an older CRL that is still fresh, and both the gate
  and card proofs then use it (`docs/CONSOLE_TRUST.md`).
- **A card check shows a signature, not a card.** A pin or card check keeps
  the card's signature, which the kernel verifies against the pinned
  certificate; it shows that the key signed, not that the key is on a card, nor
  that the PIN, PUK and management key checks ran. A line from before the
  kernel's start marker that requires proofs counts for possession with none,
  and posture `console_admins` fails while the person holding admin or a
  console role rests on one. After the marker only a proof that verifies gives
  possession. Whoever holds the audit key can write a pin or card check before
  the marker exists without a proof. A device cloned from another's disk
  shares its node id, so a proof made on one clone can be replayed on the other
  by whoever holds the audit key there (`docs/PIV_CAC.md`).
- **Pins, card checks and role changes from before the store's cut-over count
  with no MAC.** The cut-over of an action is the first line of it that carries
  a MAC, or the `command_entries_keyed` entry the kernel writes at its first
  start on this version, whichever the log shows first. A pin, card check, role
  change or reactivation written before it counts as it was written, so a
  person who could append to the log then could have forged one, and a card
  check from before it still counts. After it, a line of these actions with no
  MAC counts for nothing and `audit verify`, the kernel's audit check and
  posture fail on it, and a copy of a line that carries a MAC counts once, so a
  copy neither forges nor denies. Whoever holds the audit key (a shell as the
  kernel's user, root, and on a `file` store anyone with a copy of the disk)
  can still write these entries keyed. A person who can edit the log offline
  can remove a line from the middle or move one; `audit verify`, the kernel's
  audit check and posture's audit check show it, and the kernel's pin, card and
  role checks still count what is left. A command of an earlier version run
  after the cut-over writes a line with no MAC, which fails `audit verify` for
  good and stops the kernel signing further checkpoints: do not run those
  commands of an earlier version on a store a later kernel has started. A line
  that carries a MAC counts only when it checks. Once a
  console version exists, lines appended to the log do not make an admin: a
  signer must hold admin both when they signed and when the record was
  entered, on a grant from before that version or on the two-admin record that
  the first entry to name it carries, and the grant must be the one in force in
  the log's order before that entry, whatever times the entries state. Before
  the cut-over, a writer who can append without the key can also deny: a line
  that copies a valid pin or grant entry, or names a record's hash ahead of its
  entry for the same subject, makes the kernel refuse it (fail closed), and so
  does a removal line.
- **A clock acknowledgement stops counting when the certificate of the card that
  signed it is retired.** A pinning or grant record the card signed keeps
  verifying (judged at the time of signing), but an acknowledgement is judged
  from the certificates pinned now, so after a renewal the clock refuses until a
  current admin acknowledges again.
- **The first operator or approver grant is trust on first use.** Before any
  person holds `console-approver`, the second signer of a grant of
  `console-operator` or `console-approver` holds `admin`, and nothing the
  kernel can read tells a colleague from a second card of the requester. The
  request names both signers and who witnessed the grant, and both cards sign
  that statement; it shows who vouched and prevents nothing. `person` is the
  user id an operator first had and is asserted by whoever pins them, so two
  pinned identities of one human count as two persons.
- **Signing and confirming a change needs a card reader at the device.** The
  command line reads the card through `pkcs11-tool` where it runs. A
  workstation's card works only through a forwarded PKCS#11 module that the
  site sets up (`docs/CHANGE_REQUESTS.md`).
- **A confirm code is shown by one page, on request, and by no command.** The
  code of a change with a timer is held in the kernel's memory and read through
  the change engine only. The console's Approvals page asks for it through
  `change_confirm_code` (`docs/CONSOLE_API.md`) and shows it to a card session of
  whoever may confirm that change, by the confirm check's own rule; a session on
  a test PIN is refused. The page keeps it in memory for 60 seconds at most and
  drops it when the window loses focus or the page is left; its copy button puts
  the code on the system clipboard, where it stays until the clipboard changes.
  A change with a timer that nobody confirms before its deadline reverts.
- **The console runs only as a user other than the kernel's.** It does not
  start unless `NGARI_CONSOLE_KERNEL_USER` names the kernel's user, which
  has no default: it stops with status 5 when the variable is unset, names no
  user or names the console's own user, so an existing install needs it set.
  The console uses the kernel's socket only when root or that user owns each
  directory above the run directory, that user owns the run directory and the
  socket, and the process behind the socket runs as that user
  (`docs/CONSOLE_PROCESS.md`).
- **The kernel believes the console about who is logged in.** It cannot see
  the TLS handshake, so a console process that is taken over can name any
  enrolled operator whose certificate it holds and read what that operator's
  role reads, until the certificate is revoked or the role removed. The kernel
  checks the certificate, the chain, the revocation, the enrolment and the
  role itself at the open and at each call, and no method writes settings,
  roles or trust. The TLS version in a session entry is the console's report,
  and no cipher is recorded (`docs/CONSOLE_API.md`).
- **The console socket answers `busy` while it warms after a start.** The
  kernel reads the audit log once for each reader the calls use before it
  answers, which takes seconds on a log of hundreds of megabytes; the console
  process tries again (`docs/CONSOLE_API.md`).
- **Pinned operators share one open limit.** Sessions are opened at most 30 a
  minute for all pinned operators and 5 for one certificate, so six pinned card
  holders can use up the minute's opens; a certificate that is not pinned has
  limits of its own and takes nothing from them (`docs/CONSOLE_API.md`).
- **Each cache of the audit log hashes what it read before, outside the log's
  lock, every 16 calls.** On a log of hundreds of megabytes that costs
  processor time in the call that does it; no append waits for it
  (`docs/CONSOLE_API.md`).
- **A kernel that is killed loses the console reads of its last minute.**
  Reads and refusals are counted in memory and written once a minute for each
  session, so the counts of an open window are lost with the process; an entry
  that cannot be written is kept, and reads are refused until it is written
  (`docs/CONSOLE_API.md`).
- **The console's policy file is read once.** A uid is added to the group
  `console`, or removed from it, at the next start of the kernel, and a session
  of a uid that was removed lasts until it ends (`docs/CONSOLE_API.md`).
- **The console's accessibility is checked by automated tests and by no
  person.** axe-core finds a subset of WCAG 2.2 A and AA failures, and the
  keyboard, focus, reflow, zoom, reduced-motion and forced-colour checks cover
  the pages and states the tests name, in one browser engine. No screen reader
  pass and no accessibility audit have been done, and the console makes no claim
  to meet WCAG or Section 508 (`docs/CONSOLE_TESTS.md`).
- **Some console pages hold less than a page could.** The audit state reads
  `none` after a restart until a verification runs, the people page gives no
  count of gateway keys, and the audit page reads forward from a cursor or the
  newest entries within its last 8 MiB, never backward from a cursor
  (`docs/CONSOLE_API.md`).
- **The audit page withholds what it cannot show safely.** A detail in a
  field whose name contains the word pin, password, passphrase, secret,
  cookie, csrf, token, seed, private, privkey, material, code or mac, at any
  depth, and a string that holds PEM or looks like a Fernet key, reads
  `[withheld]`. A line over 256 KiB, a line that is not an entry and an
  entry whose page form is over 128 KiB are withheld at their offset, and
  the entries of a page total at most 512 KiB (`docs/CONSOLE_API.md`).
- **A test login is a single factor.** While one is on, an 80-bit PIN, with no
  card, opens a read-only console session for one named operator from the
  loopback address. Anyone who holds the PIN and can reach `127.0.0.1` or `::1`
  can use it, which includes a user with an SSH account and port forwarding
  (`sshd`'s `AllowTcpForwarding` is the site's control). It lasts at most 24
  hours, locks after 3 wrong PINs in 15 minutes and can be signed again each
  day with one admin card, so what bounds it is the daily signed enable, the
  audit entries and a failing posture check, not the ceiling alone. The kernel
  sees only the verifier, so it cannot tell how strong a PIN made by hand is;
  `changes draft` refuses the class so that `console test-login enable` makes
  the PIN, and refuses before it makes one unless a CA is trusted and the
  operator's certificate passes the trust check, since the console would refuse
  that login at every attempt (`docs/CONSOLE_API.md`).
- **A test login that has ended stays in the settings.** A version is never
  rewritten and the kernel cannot sign one, so an ended, locked or switched-off
  login is turned off by its entries in the log and by its state file, and its
  verifier stays in the version until a console enable or disable, or a signed
  removal, clears it. The off switch and a lock reach an open session within a
  tick; a state file that is missing or damaged means off. A check that reads
  only the setting reports the login as on until then, and one that reads its
  entries does not (`docs/CONSOLE_API.md`).
- **A reload of the console's page opens a new session, and the tabs of one
  browser share one cookie.** The page keeps the
  session's CSRF token in memory only, so a reload shows the consent text
  again and opens a new session, and a refused login leaves the old session as
  it was. A test login as another user over a card session leaves that session
  open, holding its place under the limits until it idles. The tabs of one
  browser share one cookie, so a session opened in one tab ends the session
  another tab was using, and the older tab's sign-out says that a newer session holds the cookie. The Audit
  log holds at most 200 entries. Without a Since time it shows the newest
  matching entries of the last 8 MiB of the log, and the kernel gives no cursor
  for that read, so older entries need a Since time; with one it reads forward
  from the start of the log with the kernel's cursor, at most 16 calls of 8 MiB
  each for one press of its button. The
  kernel puts `test_mode` and the end time in every reply and gives the
  `test_login` method. The console process serves
  a second page shell with a band, asks for no certificate while a test login
  is on and the bind is loopback, and has the `POST /api/session/test` route
  (`docs/CONSOLE_PROCESS.md`). The kernel takes the source address as the
  console process says it, so the console process passes the peer address of
  the accepted connection and never a header; the kernel's own backstop is the
  signed loopback bind, which it checks again at each attempt
  (`docs/CONSOLE_API.md`).
- **A local account, or a host the allowlist admits, can keep every operator
  out of the console.** The worst case, measured on 2026-12-13: one process on
  the machine holds 8 sockets to the console from 127.0.0.1, each sending one
  byte (0x16) and then nothing, and replaces each as the 10 second handshake
  limit drops it, which is about one connect a second. One operator trying
  once a second for 30 seconds was served 0 of 30 on Python 3.13 and 1 of 30
  on 3.10; the same from four addresses (127.0.0.2 to .5) 1 and 1; no attack
  30 of 30. The first-byte watch drops only connects that send nothing: after
  5 seconds, and with it a flood of such connects left the operator 1 of 30 on
  both Pythons. A connect that sends one byte holds a pending slot for the
  whole handshake limit. Every loopback
  client, operators through an SSH tunnel included, is 127.0.0.1, and one IPv6
  /64 is one source, so the per-source budgets (16 connections or 8 pending
  handshakes, and 20 connections in 10 seconds) are shared by every operator
  behind a source; a few operators loading pages while their browsers wait on
  the PIN prompt can reach the pending cap with no attacker. The console
  serves up to 64 connections and 32 pending handshakes in all. A source
  outside the allowlist is cut off before the handshake, and the command line
  is not affected. No command shows a confirm code, so a lockout during the
  confirm window of a change makes that change revert at its deadline, which is
  the safe direction (`docs/CONSOLE_PROCESS.md`).
- **A wall clock set back across a reboot can stretch a test login.** Within
  one boot the end is kept on the boot clock and in the state file, and an
  edited later deadline never loosens it; after a reboot only the wall clock is
  left. A clock that reads earlier than the enabling entry (by more than 300
  seconds) ends the login for good, as `expired`; a clock before the floor only
  refuses attempts and ends sessions until the clock is right again. A clock set
  back by less than that stretches the login across a reboot. The boot bound
  needs a readable `/proc/sys/kernel/random/boot_id`: the kernel's unit must not
  use `ProcSubset=pid`, or only the wall clock is used (`docs/CONSOLE_API.md`).
- **A signer's certificate chain and revocation are checked only once a CA is
  trusted.** With no CA ever trusted, the engine checks the pinned certificate
  alone: pinned identities and no revocation, except that a held CRL naming
  the certificate refuses it. With a CA named, a CRL for every CA on the path
  must be held and fresh (`docs/CONSOLE_TRUST.md`).
- **The `openssl` checks need a configured FIPS provider.** The program is run
  with `-provider fips -provider base -propquery fips=yes` under the kernel's
  `OPENSSL_CONF`, so a host with no FIPS provider cannot import a CRL or check
  a chain. The flags on `verify` and `crl`, and that `-auth_level 2` refuses
  SHA-1 and MD5 chains, are shown only against the OpenSSL 3.5.7 FIPS provider
  in the test environment, not the 3.1.2 module a validation names and not the
  target boards.
- **A clock acknowledgement can still move the floor back by the length of
  the gap plus seven days.** `console clock-ack` answers only the most recent
  jump and only when the entries after it span at most seven days, and the
  kernel checks the signer as it checks a change signature. The floor never
  falls below the newest entry before that jump, so a person with root and an
  admin card can put it back by up to the length of that gap (a unit that was
  off for 60 days, used for 2, can be moved back 61 days) plus seven days. A
  monotonic reference (the boot id and `CLOCK_BOOTTIME` in keyed
  entries) would close it and is not built. The record of counted nonces is
  kept in memory per log file (`docs/CONSOLE_TRUST.md`).
- **A CRL with no CRL Number is refused, and a delta CRL is not applied.** The
  rollback check needs the number; whether the CAs a site uses publish one is
  not known. No real PIV or CAC certificate or CRL has been run through the
  strict path check.
- **The tries left on a card are unknown for any model not on the verified list.**
  A YubiKey of firmware 5.3 or later gives its PIN tries through its metadata;
  for any other card the PKCS#11 token flags are read only for a model whose ATR
  is on the list, which is empty until a model has been tried, because reading
  them makes the PIV driver send an empty VERIFY. For every other card the
  command line says the tries are unknown and sends the PIN once, and a wrong
  PIN counts against the card. A card that gives no metadata is enrolled as
  partly tested (an identified YubiKey whose slot cannot be tied to its reader is
  refused instead) for a factory PIN: the PIN is compared with the factory values,
  and its PUK is never tested. The checks have run against SoftHSM and fake
  readers only (`docs/PIV_CAC.md`). Reading a token's info and looking a token
  up by label may make OpenSC's PIV driver send the empty VERIFY on any model
  (not shown either way), so no command here can promise that no try is spent.
  `records sign`, `agents sponsor`, `agents release` and `audit anchor --sign`
  present a PIN with no try check. An operator or admin made by hand, with no
  entry in the log from before the first console version, needs a two-admin
  record afterwards.

## Sandbox

- **The default seccomp filter is a denylist.** It refuses 48 system calls
  (`restricted`) or 66 (`strict`) and allows the rest. The `allowlist`
  level is opt-in, does not check the arguments of the calls it allows,
  and has not run on aarch64 hardware (`docs/SANDBOX.md`).
- **Without bubblewrap and with air-gap mode off**, agent code runs in a
  subprocess with the filter and limits, no namespaces and the host's
  network, unless
  `NGARI_SANDBOX_REQUIRE_BWRAP=1`. When the kernel runs as root, that code
  is root: it can raise the limits again, among everything else. As an
  ordinary user, its process limit of 64 counts every process and thread
  that user already runs, so under a user with that many running the code
  cannot start a process or a thread and its run fails.
- **A run's output is cut to its last 10,000 characters per stream.** The
  standard output and the standard error of a run each keep the last
  10,000 characters; what came before is dropped while the code runs
  (`docs/SANDBOX.md`).
- **A tmpfs size bounds file data, not the number of files.** A run can
  make empty files and directories up to the mount's inode limit, and the
  kernel memory they cost is outside every limit unless a cgroup is
  configured.
- **Limits are per process unless a cgroup is configured.** Memory and
  tasks are bounded for a run as a whole only with `NGARI_SANDBOX_CGROUP`
  set; without it, when the kernel runs as root the process limit does not
  apply. cgroup v1 is not supported.
- **A process the kernel cannot kill outlives its run.** After a timeout the
  run is waited for 5 seconds and then reported failed (`not_stopped` for a
  module); a process that ignores SIGKILL, for example one stuck in the
  kernel, stays until it exits; with a cgroup, `cgroup.kill` cannot end it either, and
  the removal of the group gives up after 2 seconds and logs the group as not
  removed. The probes with fixed commands (`probe_bwrap`, the check of
  bubblewrap's `--size` and the cgroup probe) are run by `subprocess.run`,
  whose timeout kills the child and then waits for it without limit.
- **No filter on architectures other than x86_64 and aarch64.**
- **The Python import blocklist is not a boundary.**

## Content intake

- **HTML is refused as `unsupported`.** An html or htm file is not read.
  The standard library's tokenizer does not read markup the way a browser
  does, and no hidden-text removal for HTML is built or tested
  (`docs/CONTENT_INTAKE.md`).
- **Intake reads four formats and refuses what is larger than its limits.**
  Only txt, md, csv and json are read; text is taken as UTF-8, or UTF-16 with
  a byte order mark, and a file with a NUL or any other encoding is refused as
  `unsupported`. A file over 32 MiB, or clean text over 4 MiB, is refused as
  `too_large`. JSON nested over 64 deep, a number of more than 4,300 digits,
  and a CSV field over 1 Mi characters or a quote left open are refused as
  `parse_failed` (`docs/CONTENT_INTAKE.md`).
- **Intake detects concealment, not intent.** Text a reader can see, an
  instruction included, is kept and the file is clean; a model may follow
  it.
- **Only `tag_chars` holds a file by default.** Zero-width, bidi,
  invisible format, mark run and private use findings are recorded and
  the file is delivered without them. No false positive rate has been
  measured.
- **One bit per position passes.** The choice between characters that
  each pass (U+200E or U+200F, U+FE0E or U+FE0F, a joiner or none) can
  carry a message.
- **Markdown is not rendered.** An HTML comment or raw HTML in an md file
  is kept as text and not counted.
- **Intake runs only from `intake check`.** No agent's file goes through
  it, there is no store of originals and clean copies, and there is no
  owner file of modes: the command applies the defaults.
- **Intake entries carry no MAC.** `intake check` writes them with no key
  at hand, so they can be rewritten without the key until a keyed entry
  follows (`docs/AUDIT_LOG.md`).
- **Look-alike letters and spaces are not a rule.** Letters of another
  script that look like Latin ones, and the visible spaces U+2002 to
  U+200A and U+3000, are kept and not counted.
- **Unassigned means unassigned to the Python that reads it.** The worker
  removes a character its Unicode tables call unassigned. When the kernel
  runs another Python, a character the worker keeps and the kernel's
  tables call unassigned makes the file refused as `bad_output`.
- **The parse's seccomp filter is the `allowlist` level.** It checks the
  arguments of `clone` and `prlimit64` only, and it was traced on x86_64
  only: intake may be unusable on aarch64 boards, every file refused as
  `seccomp_killed`, until it is traced there.

## Data at rest

- **Agent state is plaintext by default.** The registry, tasks and messages
  are encrypted only with `NGARI_ENCRYPT_STATE=1`, and file names, sizes and
  times stay visible (`docs/AGENT_STATE.md`).
- **The digital twin and the sync ledger are plaintext.**
- **`delete()` is a best-effort overwrite**, not a secure erase.
- **Key material is not locked in memory.**

## Network and models

- **No sync between machines.** There is no peer discovery, no transport
  and no mesh. The sync modes other than `local_only` send nothing.
- **The zero egress check watches the kernel's own process.**
  `scripts/zero_egress.py` reads the sockets of `python -m core.kernel` for
  a few seconds as it starts and runs. It runs no agent code and no
  inference engine, and it does not look at a process the kernel starts.
  Air-gap mode is a policy setting, not a boundary: what keeps traffic on
  the machine is a network that is cut (`docs/AIR_GAP.md`).
- **Inference engines are reached over HTTP without authentication**, on
  loopback. With the gateway on, sandboxed code reaches an engine only through
  it; a process of the host can still reach an engine directly, with no key
  and no entry in the audit log, until the operating system confines the
  engines. Air-gap mode does not cover the engine's own network traffic
  (`docs/AIR_GAP.md`).
- **The gateway is off unless `NGARI_GATEWAY` is 1, and it is a governed
  endpoint, not a boundary for host processes.** The kernel builds and
  starts it only when asked, and serves `POST /v1/chat/completions` and
  `POST /v1/completions` to one engine. Agent code run through the launcher
  has no network, so its one way to a model is the gateway. A process of the
  host reaches an engine by its loopback port, and the library reaches one
  too: the key check, the model check and the tool filter govern only the
  callers that use the service. `posture` fails `engines_bypass` while an
  engine listens where a host process can reach it. A service built with
  no proxy answers every request that is not `GET /v1/models` with 501
  (`docs/GATEWAY.md`).
- **A run's gateway key is in the run's environment.** The key of a run is
  in `NGARI_GATEWAY_KEY` for the agent's code, which can read and print it. It
  is the key of one run of one agent for the kernel's own user id, it is
  revoked when the run ends, and a kernel that is killed in the middle of a
  run cannot revoke it: it expires 60 seconds after the run's timeout, and the
  next start of the gateway revokes it. While the run lasts the key is valid on
  the socket's path for any process of the kernel's user id that the policy
  lists, as every key is. The run's output is not scrubbed of the key: it is
  revoked before the result is returned. Every run adds two audit entries, a
  mint and a revocation, so a heavy rate of runs reaches the audit log's limit
  of 1 GiB sooner, after which no key is let through and the gateway serves
  nothing. No card signs it: the kernel's process mints it, as it holds the
  audit key (`docs/GATEWAY.md`, Runs of agent code).
- **The sandbox client is minimal, and the kernel starts the proxy for Ollama
  only.** The client sends one request at a time, retries nothing, and a
  stream that is not read to its end leaves the connection of the run
  unusable. The launcher starts at most 8 runs at once. `python -m
  core.kernel` serves the gateway and starts no run: an application that holds
  the `Gateway` runs agent code through its launcher. The kernel builds
  the proxy with no registered model files, so llama.cpp's server and vLLM
  are served only by a proxy an application builds with files
  (`docs/GATEWAY.md`, The client).
- **The proxy takes any process of an allowed user for the engine.** On each
  connection it makes to the engine, before any byte is sent, it reads the
  owner of the engine's end of that connection from `/proc/net` (the process
  that accepted it: a connection nothing has accepted is not counted) and
  refuses one that no allowed user owns. Any process of an
  allowed user (the kernel's own user and root unless `NGARI_ENGINE_UID`
  names others) that listens at the engine's port, while the engine is down or
  restarting, is sent the prompt. The user checked is the accepting process's
  filesystem user id at the time of the accept: an engine that accepts as one
  user and hands the connection to a process of another is checked as the
  first. A busy engine, which has not accepted within half a second, is told
  from a wrong owner by its own reason (`not accepted`). A connection that is not listed in
  `/proc/net`, or not accepted, within half a second refuses, so a kernel that
  does not list it stops the proxy, and so does an engine too busy to accept. The engine is on loopback TCP only: no engine is
  reached over a Unix socket (`docs/GATEWAY.md`).
- **The proxy knows a model by what the engine reports.** Ollama's model list
  gives the digest and size it is compared with, and for llama.cpp and vLLM a
  file the operator registers is hashed, once for each file at a time, on
  the thread of the first request, which holds its place and has no look at its
  peer while it reads. The weights an engine loads are not
  read, so an engine that reports one model and loads another is not seen. A
  name matches exactly: `llama3` is not `llama3:latest` for the grant, though
  the engine's list is read under the name with `:latest` added
  (`docs/GATEWAY.md`).
- **A slow request holds its place and is cut at its derived total.** A
  request holds one of an agent's 2 places and one of the 8 for as long as it
  lasts, up to 3600 seconds, so slow requests limit how many run at once, and
  the next request of the agent is refused at once with a 429. A request that
  outlasts its derived total (its output tokens over
  `NGARI_GATEWAY_MIN_TOKENS_PER_SECOND`, 2 by default, plus 120 seconds, from
  600 to 3600) is cut: a stream ends with an `engine timeout` event after the
  text already sent, and a request that does not stream is a 504 and its work
  is lost (`docs/GATEWAY.md`).
- **A hung engine holds places until the request's total.** The places of an
  agent (2) and the 8 in all are held up to the total of each request: 3600
  seconds at the most, 2168 by default and 600 for a small request. A request
  in flight is a `gateway_request` entry with no matching `gateway_call`;
  suspending or pausing the agent, or revoking its key, cuts it within about
  a second, and stopping the engine ends it. Places are counted per agent and
  not per key, so 4 agents (or one manifest with `concurrent` set to 8) fill
  the 8 places, and in owner mode every agent has the kernel's user id
  (`docs/GATEWAY.md`).
- **The budget counts the engine's report, and a reservation is an allowance.**
  A request reserves its output tokens, a token for each byte sent and 512
  tokens for the request and 32 for each message, and requests that ask
  together are admitted only while their reservations fit the day's budget. A
  request is charged the prompt and output tokens the engine reports, no less
  than an eighth of the bytes sent and received and no more than it reserved;
  an engine that under-reports is charged that floor, which is a bound and not
  a count. An engine whose template or system prompt adds more than the
  allowance can make a request use more tokens than it was charged: the charge
  is what was reserved, and the engine's real use is not capped by the meter.
  A request that fits the budget alone can be refused while other requests hold
  their reservations. A request that did not finish is charged in full, and no
  reservation is given back for a request that reached the engine.
  `tokens_per_day` must be at least `max_tokens` plus the bytes of the largest
  body plus 512 plus 32 for each message of the largest request, or that
  request is refused for good (`request too large for budget`). Only
  `tokens_per_day` and `requests_per_minute` are held here; `max_tokens` and
  `concurrent` are held by the proxy, and no default budget exists for an
  agent whose manifest sets none (`docs/GATEWAY.md`).
- **The meter counts for an agent and not for a key or a user id.** Two keys
  of one agent share its counts, and in owner mode every agent runs as the
  kernel's user, so no user id separates one agent from another. There is no
  budget for a key, a user id or the gateway as a whole, and a process that
  calls the engine without the gateway is not counted (`docs/GATEWAY.md`).
- **The rate window is in memory.** A fixed window of 60 seconds on the
  monotonic clock: a restart gives each agent a new window, and an agent can
  use its limit at the end of one window and again at the start of the next, up
  to twice the limit across the edge (`docs/GATEWAY.md`).
- **A crash charges a request that did not finish in full, and counts again
  only from what the log holds.** A request in flight when the gateway is
  killed stays charged at its whole reservation for the rest of the day. A
  file put back from before, or from another store, is found at the next
  start and the day is counted again from the audit log, which holds no
  reservation whose entry was never written: a file lost together with a kill
  between a file and its entry counts that request as nothing. A file ahead of
  the log, by any number of changes, is kept at the greater of its counts and
  the log's; a file when the log holds no meter entry (a log lost or
  replaced, or a file copied in) is kept at its counts and recorded (`not in
  the log`);
  a process of the kernel's own user can still write a file whose counts are
  above the log's, which only makes a budget smaller, or whose time is up to 300
  seconds past the greatest time the log's entries carry, which moves the edge
  of the day by no more, and can write the log, and a person who can replace or
  cut the log and remove the file starts the day from zero; that is found only
  against an anchor or a signed checkpoint kept off the machine (Audit log). A request whose settling fails is charged in full
  and the call entry says so; a file that a start refuses is cleared by moving
  `sovereign/gateway/usage.json` aside, and the day is counted again from the
  log.
  The check of the file against the log is made at the start only. Each start,
  each rollover at midnight and each `gateway usage` reads the whole log under
  its shared lock, which holds off audit appends for the read, and at a rollover
  every other request of the gateway waits at most 120 seconds for it, then is
  refused with `meter failed`, while the request that reads waits for the whole
  read and, before it, with no time limit for the shared lock on the audit log.
  A request that reserves just after a midnight that came after its check does
  that read while it holds its place of the engine. The read takes about 8 seconds for 100 MB here, some 85 seconds
  at the limit of 1 GiB, and several times that on a Jetson; a read that
  outlasts the 120 seconds the other requests wait refuses them with
  `meter failed`. A log over 1 GiB is
  not read, so a gateway that is running when its log passes 1 GiB refuses every
  request from the next midnight on, and the log is not rotated. A read that
  fails, for any reason, is held against the requests that follow for 5
  seconds, which are refused at once. A line that names a request, a call or a
  rebuild and is not an entry, with an entry after it, or whose hash is not its
  own, makes the log unreadable: the requests are refused, and with
  `NGARI_GATEWAY=1` the kernel does not start (exit 2). Nothing mends such a
  line (`docs/AUDIT_LOG.md`). A line whose action word was edited to another is
  not read by the meter, and the key check's chain check stops the log
  (`log broken`) before a request is served on the undercount. The counts of a
  day the meter has rolled into show in `Meter.usage()` and the file only after
  the first request of that day (`docs/GATEWAY.md`).
- **The day follows the monotonic clock after the start, and the gateway
  starts only with the clock set.** A step of the wall clock while the gateway
  runs moves no day, so a day can end at a time that differs from midnight by
  the corrections the wall clock took, and a start with the clock a little
  behind the latest time seen keeps the later day, which shifts the day by up to
  a day from UTC midnight. With the file in place, a start with the clock more
  than a day behind the time it names, or before 2026-01-01 UTC, is refused
  (`clock`): a board with no battery-backed clock starts the gateway after the
  time is set, and the refusal is a line of the process's log and no audit
  entry. With the file moved aside the start day follows the clock, and every day
  the meter is on, at the start or by a rollover at midnight, is counted from the
  audit log, once for the day, at the greater of the counts in memory and the
  log's, so a clock that is set back or put right does not give a day's budget
  again; a log that cannot be read at a rollover turns requests away. The gateway does
  not ask whether the clock is synchronised: a clock that begins at a stale time
  after 2026-01-01 and is then stepped forward, with a restart after the step,
  is on a day with a new name, and the real day can start with a whole budget on
  top of what was spent, up to one extra budget. Start the gateway after the
  clock is set and synchronised (under systemd, after `time-sync.target`). The
  entries carry the meter's own time and day, so a clock that was set back, or
  was wrong when an entry was written, neither moves the time the file is
  believed to name nor changes the day a request is counted on. Requests made
  under a clock a year ahead carry a day a year ahead and are counted by a meter
  that runs into that day, a year later, which only over-counts. A process of the kernel's own
  user can write a file naming a time up to 300 seconds past the greatest `at`
  again after a clearing of a clock that was ahead; moving the file aside
  clears it again. An interrupt that falls inside the change of an agent's
  counts, before its write, can leave that partial change in memory: the file and
  the entries are whole, and a restart counts from them (`docs/GATEWAY.md`).
- **The proxy filters tool calls and reads no text.** A call that is not
  declared, not listed, over 16 in a reply or with arguments that fail the
  declared schema is removed, and the calls that pass go on. A stream's tool
  calls arrive in one piece when the choice ends, not as the engine sends
  them. The text of a reply, a refusal and reasoning pass as the engine wrote
  them: the proxy detects no prompt injection and checks no answer
  (`docs/GATEWAY.md`).
- **The proxy sees a closed client only when nothing follows its request.**
  It looks at the client's connection every quarter second and takes a
  connection that gives the end of the stream as closed. A client that sends
  bytes after its request and then closes is not seen as gone: a request
  that does not stream runs to its end, up to its derived total (600 to 3600
  seconds, 2168 by default), and holds its place. A client that shuts only its
  sending side after its request is taken for gone (`docs/GATEWAY.md`).
- **A gateway listing does not check weights.** `GET /v1/models` reads the
  agent's manifest and the signed model manifest and asks no engine, so it
  cannot say that the weights an engine would load are the signed ones. A
  name matches exactly: `qwen3` is not `qwen3:latest`. With no signing key
  pinned and `NGARI_REQUIRE_SIGNED_MODELS` unset, every model the manifest
  names is listed (`docs/GATEWAY.md`).
- **A gateway refusal reaches the audit log up to a minute late.** Refusals
  are counted for each uid, reason and key, with the time of the first and
  of the last, and written once in each 60-second window and at the stop, so
  an entry can follow the entry of a grant that came after it. Counts held when the process ends
  without a stop are lost, and refusals counted while the gateway is stopped
  for the audit log are written right after its `gateway_audit_failed` entry
  (`docs/GATEWAY.md`).
- **The gateway stops for an entry it cannot write and starts again on its
  own.** A passing fault in the audit log stops every agent's calls for at
  least 5 seconds: new connections get a 503 with `Retry-After`, and the
  service probes the log with one entry 5 seconds after the stop, then at
  intervals that double up to 60 seconds. Calls under way run on, and their
  end entries can be missing; the entry that records the stop names those
  calls by request id, up to 32, and the requests whose start entry failed
  in a second list. The refusals of a stop are counted by uid, not by key.
  The state is in memory, so a kernel killed during a stop leaves no entry
  for it, and a gateway stopped while the log still refuses entries leaves
  none either. `posture` cannot see the stop, and no alert leaves the machine
  (`docs/GATEWAY.md`, When the audit log cannot be written).
- **The gateway limits connections and nothing else.** At most 16
  connections are served at once, a user id other than the kernel's may hold
  4, and the last 2 places go to a user id that holds none. A peer sends its head within 3
  seconds before any key is checked; a connection whose key passed can last
  that, plus 30 seconds for the body, the handler's time and 10 seconds to
  take the reply. In owner mode every agent runs as the kernel's user, which
  the cap does not bind, so the cap does not separate one agent from another:
  one agent can occupy every place but the 2 kept for as long as it re-opens
  connections, and the cap protects only other user ids. The budget and the rate
  hold requests to the proxy, not connections, and each granted listing writes an entry, so a caller with a
  key can fill the audit log with them (`docs/GATEWAY.md`).
- **The gateway refuses a request or a reply over a fixed size.** A body over
  4 MiB is refused as `request too large` (413); more than 256 messages or
  64 tools is a 400 (`too many messages`, `too many tools`), and so are more
  than 4 stop sequences (`invalid field`). A reply from the engine over
  8 MiB, a stream over 32 MiB and a stream line over 256 KiB end as
  `engine failed`, and tool calls after the 16th in one reply are removed
  and counted. The sizes are constants of the code and no setting changes
  them (`docs/GATEWAY.md`).
- **Group access to the gateway needs the data directory opened.** The
  socket is mode 0660 in a group only when `NGARI_GATEWAY_GROUP` is set, and
  a client in the group reaches it only when the operator gives the group
  search permission on `sovereign/` and `sovereign/run/`. The API service
  refuses to start on a `run/` directory open to the group
  (`docs/GATEWAY.md`).
- **Model checks cover what the kernel can see.** A model is refused when
  it is selected unless a signed manifest lists it with the digest and size
  Ollama reports, or the hash of the file registered for it on llama.cpp or
  vLLM. The kernel does not read the weights an engine loads, so weights
  changed under an engine's own metadata, or a server started on another
  file, pass. Checking is off until a signing key is pinned, and off again
  for a manager started after the key file is removed, unless
  `NGARI_REQUIRE_SIGNED_MODELS=1` is set. A refusal is a warning in the log;
  it reaches the audit log when the manager comes from
  `NSBOSKernel.inference_manager()` or is given an audit hook, and a manager
  built directly has none. A model listed for
  llama.cpp or vLLM is refused when no engine is named and Ollama is running
  (`docs/MODEL_SIGNING.md`).

## Runtime

- **The kernel stores tasks and does not run them.** An application runs
  the queue.
- **The tool call check is of shape only.** A tool call's arguments are
  checked against a subset of JSON Schema ahead of the call. Arguments that fit
  can still be wrong: the kernel does not tell whether a value is true, and
  it does not find every wrong answer (`docs/AGENT_RUNTIME.md`).
- **Only the kernel's tool loop checks tool calls.** The check runs in
  `OllamaInterface.chat_with_tools`, which `InferenceEngineManager`
  reaches. llama.cpp and vLLM have no tool loop. An application that runs
  its own loop, or an agent that runs as a host process and calls an
  engine on loopback itself, is not checked.
- **A suspension or a runaway pause is checked only for a request in a
  task the scheduler runs, through a manager from
  `NSBOSKernel.inference_manager()`.** A manager an application builds
  itself (`InferenceEngineManager()` from either name of the module), an
  engine client called directly, a call made outside a task and a thread
  started without `runaway.in_task_context` are not checked for a suspension
  or a pause. The gateway is the boundary that enforces keys and budgets
  (`docs/GATEWAY.md`).
- **A tool loop stopped by the check holds no task.** `OutputCheckFailed`
  goes to the application that called the loop, and the kernel does not
  mark a task held.
- **The runaway guard binds only the kernel's tool loop, in a task or
  given a guard.** The scheduler makes a guard for each task it runs, and
  `chat_with_tools` takes it inside the task's handler. Outside a task the
  loop applies the task limits only when its caller passes a `Guard`; with
  none, it is bounded by `max_iterations` and `max_tool_calls` alone. A
  guard the caller passes replaces the task's for that call. A handler
  that hands work to a thread without its context loses the guard:
  `threading.Thread(target=fn)`, `ThreadPoolExecutor.submit(fn)`,
  `loop.run_in_executor(None, fn)` and `contextvars.Context().run(fn)` run
  fn unguarded, while `asyncio.to_thread`, `asyncio.create_task`,
  `contextvars.copy_context().run` and `runaway.in_task_context(fn)` keep
  it. A coroutine the handler leaves running, or an `in_task_context`
  callable run later, keeps the guard and the acting agent after the task
  ends, and a trip in it holds nothing. The requests of one task go one at
  a time, and a request waiting for its turn waits against
  `task_seconds`. A task stopped by a cancellation stays `running`, and
  `process_queue` never runs it again. Code that calls an engine
  directly, a task an application runs without the scheduler, and an
  agent that runs as a host process and calls an engine on loopback
  itself are not bounded by one (`docs/RUNAWAY.md`).
- **Runaway counters, held tasks and pauses are fields in files.** A
  task's counters, its `held` status, the ceiling a release raised for it
  and the tasks each agent created today are kept in `tasks.json`, which is
  not keyed: whoever can write the agents directory can lower them or set
  a held task pending. A pause is a file under `sovereign/agents/paused/`,
  trusted as a suspension is: whoever can write that directory can lift a
  pause by removing the file, or release a trip by filing a release record,
  with no card; `posture` fails for a trip the audit log records whose
  pause record is gone with no `runaway_released` entry. A crash after the
  pause record is filed and before its `runaway_tripped` entry leaves the
  agent paused with no entry: `posture` names it, and nothing writes the
  entry later. A task of the agent that is running when the pause comes is
  refused at its next model request and ends as error. A request is counted
  in full before it is sent, but the time the application's tools take
  after the last save, and prompt tokens an engine reports past a request's
  reservation, are not counted when the process dies before the next save.
  A `tasks.json` that does not read is set aside, and every counter, hold
  and day count goes with it. `by` is not verified, so code in the process
  can name another agent and use up its `tasks_per_day`, and a task created
  with no agent named, a handler's included, is not counted. A trip in a
  task of no registered agent holds the task and pauses nothing, and such a
  held task has no trip to release: `agents end-held` ends it and never
  resumes it (`docs/RUNAWAY.md`).
- **The runaway release counts lines whose MACs it does not check.** At
  most 5 releases an operator makes in an hour, the third trip of an agent
  in 24 hours and a ceiling raised once for a task are counted from the
  audit log's `runaway_released` and `runaway_tripped` lines and from the
  release records, with no MAC checked: a line appended by hand counts,
  and a forward clock step empties both windows. The agent's name is read
  from the terminal device, which a pseudo-terminal a program drives
  satisfies. Whoever can write `agents/paused/` can pause any agent, and a
  record planted ahead of a real trip keeps that trip's `runaway_tripped`
  entry from being written. A running task of a paused agent runs its
  tools until its next model request, a manager call outside a task is not
  checked for a pause, and with no roles file any named operator can
  resume. The pause lock is waited for 2 seconds at most: a trip that
  cannot have it files its pause record without it, and a release removing
  a record at that moment can remove the new one, which `posture` then
  shows. Release records are counted from the newest 5,000, and one whose
  time does not read counts at its file's time (`docs/RUNAWAY.md`).
- **An end record is trusted without its signature being checked.**
  `agents end-held` files `agents/ended/<task>.json` with the card's
  signature in it, and the scheduler checks only that the record names the
  task and the hold the task has now (its reason and its time), as it does
  for a release record. Whoever can write `agents/ended/` can end a task
  held with no trip with no card. A `tasks.json` that is encrypted cannot be
  listed or ended by command (`docs/RUNAWAY.md`).
- **The runaway guard does not bound the application's tools.** It bounds
  the engine: a reply is cut when `task_seconds` runs out. The dispatcher
  runs a round's calls in the application's own code, and a tool that never
  returns holds the loop; the time is checked ahead of the next request and
  round only (`docs/RUNAWAY.md`).
- **An abandoned guarded request can outlive its deadline.** The loop stops
  waiting at `task_seconds`, but the worker that holds the exchange ends
  only when its read ends: an engine that keeps sending header bytes keeps
  a thread and a socket alive. At most 8 such workers may be alive for one
  engine, and while they are, every guarded request to that engine, from
  any agent or manager in the process, is refused as `fault` until they
  end or the process restarts; other engines are not held by it. At most
  32 may be alive in the process, and past that no guarded request is
  started at all (`docs/RUNAWAY.md`).
- **The runaway breaker sees identical calls only.** A call with varied
  arguments (a timestamp, a nonce, a page offset), a result that always
  differs, and work repeated in other words are new each time, and results
  that agree in their first 4 MiB or their first 100,000 values look
  identical. A cycle of more than 4,096 different pairs is not seen, and a
  round of different calls that all fail runs whole before the next is held. A model that writes text
  and calls no tool is bounded only by the output tokens of each request
  and `task_tokens`. The ceilings bound all of these (`docs/RUNAWAY.md`).
- **Linux only**, with Python 3.10 or newer. The x86_64 test job runs Python
  3.10 to 3.13; the other jobs run 3.12.
- **An offline kit installs only where its Python minor version,
  implementation, free-threaded flag, machine, system and C library family
  match the machine that built it, and where glibc is that machine's version
  or newer.** There is no cross-build: the kit's wheels are chosen for the
  building interpreter, so build it on a machine like the target. The
  installer compares the build machine's glibc and not the tags of the
  wheels, so it refuses an older glibc even when every wheel would run
  there. The musl version is not compared, and where the C library of either
  machine cannot be determined the installer says that it was not compared
  and a wrong wheel fails at the pip step (`docs/OFFLINE_INSTALL.md`).
- **An offline kit with no signature is authenticated only by the archive
  checksum the operator compares with a value from outside the medium.** Its
  own checksums and its own installer show damage, not substitution. A signed
  kit is authenticated only when the key, `release.py` and the installer come
  from outside the kit. The installer refuses `--key` otherwise, unless
  `--unauthenticated-kit-code` is given; its output then says that the
  signature is not authenticated.
- **An offline install that is killed outright leaves a partial
  environment.** `SIGKILL` or a loss of power removes nothing. The directory
  then holds the file `INSTALL-INCOMPLETE`; remove it by hand
  (`docs/OFFLINE_INSTALL.md`).
- **The offline kit does not carry the console.** The kit holds the kernel
  wheel and the wheels of the kernel's lock only: no wheel of the console's
  lock (`core/console/requirements.txt`) and no `ns-bos-console` wheel. The
  console's environment is built with the network or from wheels brought on
  media; a signed kit's source tarball holds the console's source, lock, built
  UI and unit files. `make console-venv` builds a test environment with the
  dependencies and not the package (`scripts/offline_kit.py`,
  `docs/OFFLINE_INSTALL.md`).
- **The offline kit's cloud SDK check is a list of names.** The build stops
  on a lock entry that starts with a listed name and on a kernel wheel path
  that contains `connector`. It does not inspect what a wheel does.

## Reports

- **`posture` cannot pass a setting from the shell's environment.** The key
  provider, the hardware binding, the PCR policy, the air gap, the sandbox
  requirement and, on a store with no encrypted state yet, state encryption
  rest on environment variables. Read from the shell that runs the command
  they are `unverified`, not `pass`; they pass only with `--pid N`, which
  reads the environment a running kernel was started with from `/proc`. The
  process is known as the kernel by its command line and by the lock it
  holds on the data directory, not by its code: a process that copies both
  while no kernel runs is taken for one. A variable the kernel set for
  itself after it started is not seen. `aibom` reads the environment of the
  process that runs it (`docs/POSTURE.md`).
- **`key_hardware_bound` never passes.** The maker a TPM names is
  self-reported and nothing authenticates it, so the check fails what is
  shown not to be hardware (another provider, a simulator TCTI, a vtpm proxy,
  a device no TPM class lists, a simulator ID, the vendor string `SW TPM`)
  and is `unverified` otherwise, naming the maker the TPM reported inside
  the provider's own unseal session. A pass needs endorsement-key
  attestation: an EK certificate chained to a pinned vendor root, and
  TPM2_ActivateCredential in the same session; that is not built. A result
  does not show that the TPM is not shared with a host or other guests. No
  Jetson Orin has been tested, and a TPM that reports `MSFT`, the maker ID
  of the reference implementation that firmware and virtual TPMs also use,
  is unverified (`docs/POSTURE.md`).
- **`posture` unseals the key as a start does.** On a TPM reached without a
  resource manager, that unseal flushes the transient objects and sessions
  of every user of the TPM (`docs/POSTURE.md`).
- **`pcr_policy` looks only in `keys/`.** It fails for a sealed file there
  with no PCR selection, a kept copy included, for a file named as a key
  that is not a sealed blob, and for any directory there, which it does not
  walk. A copy of a key kept elsewhere, or under
  another name, is not seen (`docs/POSTURE.md`).
- **The start record `--pid` compares with can be another start's.** It is
  the first linked, MACed `key_provider` entry dated since the process
  began. The start of the process is dated by the wall clock, in whole
  seconds: after a step of the clock, or within a second, a record of an
  earlier start can be taken for the kernel's (`docs/POSTURE.md`).
- **`posture --strict` exits 1 for every store.** `key_hardware_bound` can
  only fail or be unverified, so `--strict` gates nothing on its own and
  `ok` in the JSON output is always false; a script reads the status of the
  checks it requires by name (`docs/POSTURE.md`).
- **`aibom` checks no provenance.** A model's hash identifies the file that
  was read and is compared only with the digest in Ollama's own manifest;
  `provenance_checked` is always false (`docs/POSTURE.md`).
- **`aibom` can hash only an Ollama model's weights.** The model registry
  records no path to a model's file, so the file is found only through
  Ollama's own manifest. A model of any other engine, or one whose manifest
  or blob is missing, is listed with the hash `not readable`
  (`docs/POSTURE.md`). The signed digest of an Ollama model is the digest
  Ollama reports, which `aibom` does not ask for, so the two are shown and
  not compared.
- **The console checks read the kernel's files and `/proc`, not the console
  process.** `console` reads the tables of sockets of the process that runs
  the command and the account database of its machine, so a kernel in
  another network namespace is not seen, and the owner of a listener is
  known only by the user id the table gives. `console_trust` compares the
  dates of the CA bundle and the held CRLs and checks in process that each
  certificate on a path is signed by the next; it verifies no key use, path
  rule or CRL signature. `console_test_login` reads the setting in force and
  the log's entries, and not the test login's state file. No posture check
  reads the console's certificate, TLS library or UI files; one reads the
  RSA-card TLS 1.2 setting to add a note. The AI-BOM's `console` block holds
  the version, TLS library, providers and UI asset manifest digest that the
  console process reported at its last hello, taken only from an entry whose
  MAC verifies and not checked against the process. The block also holds the
  certificate digest that the console's settings name, as
  `server_certificate_sha256_in_settings`. The package lock, front-end SBOM,
  server certificate and its end date, and the TLS versions offered are null
  and listed as absent (`docs/POSTURE.md`).
- **A store whose audit log was cut and whose `console` directory was removed
  can read as a console that was never set up.** The checks read the log and
  the directory, and cross-check `changes/applied`; a person with the kernel's
  user who also removes those records leaves nothing to compare. The audit
  anchor (`docs/AUDIT_LOG.md`) is what shows a cut log (`docs/POSTURE.md`).
- **`console_admins` counts persons by what the operator file asserts.** The
  `person` of an identity is written by whoever made the file. The kernel
  writes no `operator_certificate_found` entry, so the part of the check that
  reads one fails nothing (`docs/POSTURE.md`).

## Fixed since v0.1.0

Defects in the v0.1.0 release that are fixed in this tree are listed under
"Security" and "Fixed" in `CHANGELOG.md`.
