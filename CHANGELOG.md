# Changelog

All notable changes to the NS-BOS Kernel are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-23

**Upgrade from v0.2.0.** v0.2.0 has two security defects. With the kernel
running as root, agent code in the sandbox could write host kernel settings
under `/proc/sys`, which is a way to run a program as root on the host; the
sandbox's `/proc` is now read-only. And `--passphrase-file` and `--pin-file`
were read whatever the file's owner and mode. A user who kept either in a
file another local user could read should change the card's PIN and export
the recovery bundle again under a new passphrase.

Agents are now held to their signed manifests. The kernel registers an agent
only when the manifest filed under its name checks, and refuses a call that
names no agent, so an agent with no manifest is refused unless
`NGARI_ALLOW_UNSPONSORED_AGENTS=1` is set. Before starting v0.3.0 on a machine
that runs agents, pin an operator's card (`keys pin-operator`) and sponsor
each agent with `agents sponsor`; `NGARI_AGENT_ENFORCEMENT=monitor` records
what would be refused and lets it through meanwhile
(`docs/AGENT_IDENTITY.md`). Every task the scheduler runs is held to ceilings:
where the agent's manifest signs none, the kernel's defaults of 25 model
requests, 50 tool calls, 200,000 tokens and 900 seconds a task and 1,000 tasks
a day, with a breaker for a call repeated 3 times with the same result; a task
past one is held and its agent paused until a person releases it with a card
(`docs/RUNAWAY.md`). Three other refusals are new: every sandboxed run at the
default `restricted` level, and at `strict`, refuses System V shared memory,
message queues and semaphores, a passphrase or PIN file must be owner-only,
owned by the user who runs the command and at most 4096 bytes, and the kernel
loads `core/tools/dispatch.py` only after checking its owner and mode. An
existing data directory needs no step: v0.2.0 already keys the audit log, and
records stay under the `file` provider's key until a keystore is chosen. The
first start writes a `command_entries_keyed` entry, after which `keys
pin-operator`, `keys card-check` and the role commands of v0.2.0 write lines
with no MAC that fail `audit verify` for good, and v0.2.0 has no keystore, so
a store moved onto one cannot go back. Try the upgrade on a copy, and keep a
copy taken before it (`docs/AUDIT_LOG.md`, `KNOWN_LIMITATIONS.md`).

New and used only when set up: the gateway (`docs/GATEWAY.md`), the
management console (`docs/CONSOLE_PROCESS.md`), the `posture` checks
(`docs/POSTURE.md`), the keystore,
key rotation and the `passphrase` provider (`docs/KEY_PROVIDERS.md`), signed
models (`docs/MODEL_SIGNING.md`), the FIPS-only check `NGARI_FIPS=1`
(`docs/FIPS.md`), audit export (`docs/AUDIT_EXPORT.md`) and the offline
installer kit (`docs/OFFLINE_INSTALL.md`).

### Added

- Console pages: Overview, Audit log and Posture, with the shell, the consent
  screen and the test-login band, built from `ui/console` into
  `packaging/console-ui` (`docs/CONSOLE_PROCESS.md`). The audit table moves
  between rows with the arrow keys and opens an entry on Enter.
- Console pages: Agents (list and one agent), Approvals and People and keys.
  They show what the kernel returns, offer a command only where the kernel
  would take it, decide nothing in the browser, and show the confirm code of a
  change pending confirm to a card session of its requester or an approver.
  Copy buttons in table cells keep a 24 by 24 pixel size, and the Approvals
  tables are at least 640 pixels wide, with identifiers in them wrapping.
- The console process, `python -m core.console` (`docs/CONSOLE_PROCESS.md`).
  It serves a browser over TLS 1.3 on the one listener systemd opens and binds
  nothing itself. It reaches the kernel's socket directory with search
  permission only, and requires the directory and the socket to be in its own
  group, the one the kernel gave them (`NGARI_CONSOLE_GROUP` on the kernel's
  side; the console does not read it). It trusts only the user named in
  `NGARI_CONSOLE_KERNEL_USER`, which has no default and which the unit does
  not set: an install sets it in a drop-in, and the console stops with status 5
  while it is unset, names no user or names the console's own user
  (`docs/PILOT_CHECKLIST.md`, use case 17). A client certificate is required,
  except for the signed loopback test login. Each request's host, origin and
  size are checked (a header block of 16 KiB, a body of 64 KiB, 30 seconds a
  request). It reads its TLS key from its own state directory, holds its
  sessions in memory, asks the kernel for everything it shows, and exits after
  600 seconds with no session and no connection.
- The console checks what it connects to before it sends the kernel a byte
  (`core/console/kernel_client.py`, `docs/CONSOLE_PROCESS.md`). Every
  directory from `/` down to the kernel's socket directory is opened relative
  to the one above it without following a link, and must be a directory that
  root or the kernel's user owns, with no group or other write unless sticky.
  The socket directory must belong to the kernel's user, be in the console's
  group and have mode 0710; `kernel.sock` must be a socket of the kernel's
  user in that group with mode 0660; and the process at the other end, read
  with `SO_PEERCRED`, must run as the kernel's user. A check that fails is
  logged with its reason, `run directory path`, `run directory parent`,
  `run directory owner`, `run directory mode` or `run directory socket`; a
  peer of another user gets nothing and is logged as a kernel that does not
  answer.
- The console listener's limits (`core/console/guard.py`, `tls.py`): a
  connection that sends no byte in 5 seconds is dropped before TLS starts; at
  most 32 handshakes are pending in all and 8 from one source, an IPv6 source
  counted by its /64; at most 64 connections are open or pending in all and 16
  from one source, and 20 new ones from a source in 10 seconds; a connection
  older than 60 seconds is asked to close with its next reply and is closed at
  90.
- The reply that opens a console session carries what the console saw of the
  connection: its TLS version, the SHA-256 of the client certificate, the
  sign-in time and the session's lifetime in seconds
  (`docs/CONSOLE_PROCESS.md`).
- The console API's `overview` gives the kernel's version and node id, `agents`
  gives each manifest's digest, signing and end times, type, tools, sponsor,
  models and limits as the check that passes now returns them, and `approvals`
  gives each open trip's limit, count, value and task and each pending
  change's digest, class and derived facts. A value that cannot be read is
  null, with a reason word in `unread` (`docs/CONSOLE_API.md`).
- `packaging/systemd/` holds `nsbos-console.socket` (127.0.0.1:9443, loopback
  source only, a backlog of 32) and `nsbos-console.service` (its own user, no
  capabilities, `AF_UNIX` only, 256 MiB, 32 tasks, 256 open files, restarted
  after 2 seconds on failure and at most 5 starts in 60 seconds). Both ship
  disabled (`docs/CONSOLE_PROCESS.md`, Units).
- The console has a hash-pinned lock of its own (`core/console/requirements.txt`,
  `make lock-console`, releases 14 days old or older), an SBOM
  (`sbom/ns-bos-console.spdx.json`, `make sbom`), a venv its tests run the
  process in (`make console-venv`, wheels only) and tests of the console under
  the FIPS provider (`make test-console-fips`). `make ci` runs the FIPS tests,
  the SBOM check and the audit of its lock (`CI.md`).
- The kernel knows a console process by its process id, user and start time, so
  a console that restarts under the process id the old one had is a new hello
  (`docs/CONSOLE_API.md`).
- Console claim tests: every page under axe, keyboard and focus, reflow, zoom,
  reduced motion and forced colours, the idle and absolute limits, copy
  buttons, browser storage and an expired certificate, listed with how to run
  them and what they leave undone in `docs/CONSOLE_TESTS.md`.
- Console pages: Models and budgets, AI-BOM and exports and Settings, which
  complete the nine. Settings only reads and gives the CLI commands for a
  change; the evidence export is a same-origin download of the file that
  carries `related_requirements` for every posture check.
- The console hashes its UI's `asset-manifest.json` before it says hello and
  sends the digest; the kernel records it in the `console_started` entry and
  the AI-BOM lists it as reported by the console process, not checked
  (`docs/CONSOLE_API.md`). The console stops with status 5 if the manifest it
  loads is not the one it sent.
- The console's evidence export is named `evidence-NODE-UTCSTAMP.json`, is
  taken only from the console's own page (`Sec-Fetch-Site` `same-origin`), and
  its result carries the node id; `docs/CONSOLE_API.md` gives the line that
  recomputes its digest from the downloaded file.
- A console login on a live cookie names the session it replaces: `session_open`
  and `test_login` take an optional `replaces`, and the kernel ends that session
  as `superseded` only after the new login passes its checks, so a refused
  re-login keeps the old session; `replaced` is not a reason the console
  may give (`docs/CONSOLE_API.md`).
- `change_confirm_code` gives the code on a card session to whoever the confirm
  check would accept, by the same person and role rule (`docs/CONSOLE_API.md`).
- Console checks in `posture`, a state for a check that does not apply, and a
  `console` block in `aibom` (`docs/POSTURE.md`). `not applicable` (shown as
  `n/a`) is a fourth status: the exit status ignores it, `--strict` does not
  count it, and the JSON gains `not_applicable` while `ok` is true when every
  check passes or does not apply. Five checks are added: `console`
  (the listener on the signed port, read from `/proc/net/tcp` and `tcp6`; the
  console's user, socket directory, socket, group and `api_policy.json`;
  `unverified` when the settings say on and nothing listens), `console_trust`
  (a fresh CRL for every CA that issued an enrolled certificate, and no CA past
  its end date), `console_test_login` (fails while the settings hold a test
  login), `console_admins` (two persons with usable admin certificates and the
  pinning records the kernel verifies) and `console_changes` (every version
  backed by its entry, no confirm deadline missed). All five read files and
  `/proc` and write, connect and run nothing. The `console` block of the AI-BOM
  holds what the kernel keeps (on, settings version, bind, test login) and what
  the console process reported at its last hello, marked as its own word; the
  rest of what only a process knows is null and listed as absent. The console
  API's overview counts `not_applicable` in its posture summary.
- A steady writer cannot starve the audit checkpoints. This process's
  appends wait on their lock from the integrity check through the signing to
  the entry, the tick after a skipped one is made under the log's exclusive
  lock end to end, skipped ticks are counted and recorded as one
  `audit_checkpoint_skipped` entry in a window, the compliance report gives the
  skip count and the newest checkpoint's age, and the posture audit log check
  fails when the newest checkpoint is over 3 intervals old while entries follow,
  when the log is shorter than a signed checkpoint, when a checkpoint's tail
  is not the hash of its entry, or when a checkpoint is signed an hour or
  more ahead of the clock.
  `audit checkpoint` makes its checkpoint the same way. The integrity check
  hashes what it read before outside the log's lock, a failure count noted
  during a write-off is kept, and an append inside the lock a checkpoint holds
  raises whatever way the path is spelled.
- `audit checkpoint --set-aside-older [--apply]` lists the signed checkpoint
  files that count more entries than the log holds, whose tail is not the hash
  of the entry they count, or that are signed an hour or more ahead of the
  clock, and changes nothing. `--apply`, gated like a key command (the `admin`
  role with a card), records a keyed `audit_checkpoints_set_aside` entry and
  then moves them into a dated folder; nothing is deleted, a file whose
  signature does not check is left, and the posture audit log check names the
  latest set-aside (`docs/AUDIT_LOG.md`).
- A checkpoint's entry records the interval the kernel runs with
  (`interval_minutes` and `interval_entries`, under the entry's MAC), and the
  posture audit log check judges the checkpoint's age by that interval. An
  entry that `audit checkpoint` made holds none and is judged by the
  command's own (`docs/AUDIT_LOG.md`, `docs/POSTURE.md`).
- A time-limited PIN-only test login for the console (`docs/CONSOLE_API.md`,
  `docs/CHANGE_REQUESTS.md`). It is off unless the version in force holds one.
  `ns-bos console test-login enable --user ID --hours H --reason TEXT` makes an
  80-bit PIN, shows it once on that terminal, and files and signs, with an
  admin's card, a `console.test_login` change that carries only the user, the
  hours, the reason, a 16-byte salt and the PBKDF2-HMAC-SHA-256 output (600,000
  iterations). The kernel applies it only on a loopback bind, fixes the end time
  at the apply as the apply time plus the hours (at most 24), refuses a bind
  change while it is on, and ends it, and its sessions, at the end time, at a
  lock or at the off switch. A new `test_login` method opens a session with the
  role `console-viewer` only, for that one operator, from `127.0.0.1` or `::1`
  only, at most one attempt in 2 seconds; 3 consecutive wrong PINs in 15
  minutes lock it until a new enable, counted in `test_login_state.json` and
  written before the reply. `ns-bos console test-login disable` switches it off
  with no card. Every reply carries `test_mode`, entries a test session causes
  carry `factor` `pin only`, and a start while it is on writes a warning and an
  entry. New entries: `console_test_login_enabled`,
  `console_test_login_disabled`, `console_test_login`,
  `console_test_login_active`.
- The console's read-only API (`docs/CONSOLE_API.md`). While the settings in
  force say the console is enabled, the kernel serves a Unix socket in a
  directory of its own (mode 0710, group `NGARI_CONSOLE_GROUP`). Each directory
  above it is root's or the kernel's, with no group or other write unless
  sticky, and is held for search only. The socket is opened only to
  a uid that holds the new policy group `console` and no other, never uid 0 or
  the kernel's own. The console process says hello, then opens sessions by
  presenting an operator's certificate: the kernel hashes it, checks the pin,
  name, dates, key, chain, revocation, enrolment and console role, keeps 2
  sessions per operator and 8 in all, ends a session at 300 seconds idle or 8
  hours, and checks it again at every call. The reads are `overview`,
  `agents`, `approvals`, `audit_page`, `posture`, `people`, `models`,
  `aibom`, `settings`, `sessions` and the operator methods `evidence`,
  `posture_run` and `audit_verify_start`, each held to a role; none changes
  governed state. Reads are written as one `console_reads` entry per session
  per minute, and an entry that cannot be written refuses the reads that
  follow. The audit page returns at most 200 entries from a byte-offset cursor
  and never a MAC, a PIN or a secret. New entries: `console_started`,
  `console_stopped`, `console_refused`, `console_session_opened`,
  `console_session_refused`, `console_session_closed`, `console_reads`,
  `console_export`, `console_audit_verified`. A call reads the audit log from
  where the last call stopped, opens, hellos and exports are rate limited,
  entries are written without the kernel's call lock, readers of the log hold
  its lock only to find its end, and a stop ends within 5 seconds.
- Checks on a card before its PIN is asked for, and two admins for a new
  operator once a console exists (`docs/PIV_CAC.md`,
  `docs/CHANGE_REQUESTS.md`). `keys pin-operator` now reads the new card: its
  certificate must be `--cert`'s, its tries left are read where the card model
  allows (a YubiKey of firmware 5.3 or later through its metadata after the PIV
  applet is selected, any other model only when its ATR is on the verified list),
  a PIN that is blocked or has two tries or fewer left is not asked for,
  a card whose PIN is still the factory value is refused, and so is a PUK or
  management key where the card reports it, and the PIN, sent once, signs a
  challenge that proves possession and must not be a factory value. The kernel
  refuses a console role, a change signature, an approval and a confirm for an
  identity whose card the log does not show proved. `--count-low-ok`, `--final-try-ok` on the
  emergency exits and `--without-card` are new; `keys card-check --record`
  writes `operator_card_checked`; a refusal writes `operator_pin_refused`. Once a console
  version exists, pinning a new operator and granting `admin` take two admins of
  different persons, each signing under the label `ngari-operator-pinning-v1`;
  the record is stored with the identity and the kernel verifies it, refusing
  `pinning` for an identity or a grant made after the first version without one.
  `keys set-roles` refuses any `console-` role by name.
- Follow-ups to the card checks (`docs/PIV_CAC.md`): with more than one card
  inserted the gate and `changes` commands read the tries of the card in the
  reader of the PIN's token; an enrolment of an identified YubiKey whose slot
  cannot be tied to its reader is refused with the reason; the gate and the
  second admin's signature refuse a card that is not the one read before the
  PIN, without sending it the PIN (reason `card changed`); the signers of a
  pinning record must have their possession recorded; a slot matches a reader
  by its whole name; the `opensc-tool` dump is read in its real layout, never
  reading the ASCII column as bytes. Every `pkcs11-tool` call of a command names
  the slot of the token found once by its whole label, so labels that start one
  another are refused; the possession proof and the `changes` commands refuse a
  swapped card before the PIN. Migration: an operator pinned before
  possession was recorded runs `keys card-check --record` once before signing,
  approving, confirming or holding a console role, or the kernel refuses them.
- Operator pins, card checks, role changes and reactivations are written with
  a MAC under the audit key, and a line counts only when it carries one after
  the store's cut-over; a line written before it counts as it was written. A
  card check or a pin counts for possession only when the card's signed proof
  in its entry verifies (`docs/PIV_CAC.md`).
- Console trust material (`docs/CONSOLE_TRUST.md`): a CA bundle that counts
  only the CAs a signed `console.trust` change names; `console crl import`,
  which keeps a CRL only when a trusted CA signed it, it has a CRL Number, is
  complete, is not past its nextUpdate and is newer than the one held;
  `console crl reset`, a two-person change that lets one CA's next CRL be
  older; a chain and revocation check of a signer's certificate through the
  `openssl` program (absolute root-owned path, only the kernel's
  `OPENSSL_CONF`, FIPS provider arguments, security level 2) that the change
  engine now runs; refusal while a CRL is missing, past its nextUpdate or older
  than the age limit; result caches that end on any change to the files they
  were made from; the clock floor and `console clock-ack`, which an `admin`
  card signs with a signature the kernel checks as it checks a change
  signature, which answers only the most recent jump and only while the entries
  after it span at most seven days, and which never lowers the floor below the
  newest stamp seen before that jump (a person with root and an admin card can
  still move it back by the length of that gap plus seven days); removing the
  last trusted CA takes two persons and a confirm timer. Three keyless audit entries:
  `console_crl_imported`, `console_crl_refused`, `console_clock_acknowledged`.
- Console settings and card-signed change requests at the command line
  (`docs/CHANGE_REQUESTS.md`): a random node id in `sovereign/node.json`;
  versioned console settings, each backed by its audit entry, under one lock
  the kernel and the command line share; `changes draft`, `show`, `list`,
  `sign`, `approve`, `apply`, `confirm`, `revert`, `withdraw` and
  `abort-pending`; `console status` and `console disable`, which works with the
  kernel stopped. The kernel derives who must sign and whether a confirm timer
  applies, refuses a request that declares less, applies inside the window every
  signer allowed, holds a change with a timer until a card signs its code
  (label `ngari-change-confirm-v1`) and otherwise returns to the version in
  force before it. The gate challenge names the store's real path. Nothing
  opens a network socket.
- An end-to-end walkthrough: `scripts/walkthrough.py` (`make walkthrough`)
  installs a software TPM store (a file store where tpm2-tools cannot make
  one, which the summary notes), enrols an operator with a SoftHSM card,
  sponsors agents with signed limits, starts the gateway against a fake engine,
  runs agent code in the sandbox through it, shows a rate limit, a token budget
  and an unsigned model refused, trips the runaway guard and releases it with
  the card, verifies the audit log, exports it to a loopback receiver and
  verifies the export, prints the posture report and runs the pilot checklist's
  offline commands, one numbered PASS, FAIL or SKIP line for each step and a
  `walkthrough.json` summary. `tests/test_walkthrough.py` runs the same steps
  (`docs/WALKTHROUGH.md`).
- Start the gateway from the kernel: `python -m core.kernel` with
  `NGARI_GATEWAY=1` builds the service, the proxy with its meter and the
  launcher, and serves once the kernel has started; it is off unless asked for,
  and any value but 1, 0 or empty stops the start. `NGARI_ENGINE_ADDRESS`
  (a loopback literal, `127.0.0.1:11434` by default), `NGARI_ENGINE_UID`,
  `NGARI_GATEWAY_GROUP` and `NGARI_GATEWAY_MIN_TOKENS_PER_SECOND` are the
  settings. A gateway that cannot be built stops the start with status 2 and one
  fixed reason (`signing off`, `policy missing`, `engine address`, `engine uid`,
  `min rate`, `clock`, `meter`, `not recorded` or one of the service's) and
  leaves no socket, no lock on the store and no thread. `kernel.stop()` ends
  the runs' connections, the service, the proxy and the meter, each whatever the
  one before it did, before it takes its call lock (`docs/GATEWAY.md`,
  Starting the gateway).
- Runs of agent code with a connection to the gateway: the launcher
  (`core/kernel/gateway/launch.py`) gives a sandboxed run one end of a socket
  pair, the descriptor's number and a key minted for the run, and serves its
  requests through `GatewayService.serve_connection`. The descriptor works at
  every seccomp level, `strict` included; the run reaches neither the socket's
  path nor an engine's loopback port. The key is good for the run's timeout and
  60 seconds more, is revoked, with the reason `run`, and its record dropped
  when the run ends, whatever ended it, and the next start of the gateway
  revokes any run key a killed kernel left (`run keys` is the reason the start
  stops when it cannot). The client
  (`core/kernel/gateway/client.py`, bound into the run as `ngari_gateway`)
  gives `chat`, `complete` and `models`, and a stream as an iterator.
- `execute_python` takes `inherit_fds`, `env` and `bind_files`
  (`docs/SANDBOX.md`, Descriptors, variables and files); a run given any of
  them is refused without bubblewrap.
- Posture checks `engines_bypass`, which fails while an engine listens on
  loopback port 11434, 8080, 8000 or the configured engine's where a host
  process can reach it, with the gateway on, and reads `/proc` only, and
  `engine_uid`, which warns while `NGARI_ENGINE_UID` is unset with the gateway
  on. The AI bill of materials has a `gateway` block: whether it is on, its
  version, the engine address, the users that may own the engine's port, the
  meter's period and, for each agent with a version 2 manifest, its models, the
  signed ones among them and its limits (`docs/POSTURE.md`).
- Gateway proxy: `Proxy`
  (`core/kernel/gateway/proxy.py`, `wire.py`) serves
  `POST /v1/chat/completions` and `POST /v1/completions` to one Ollama,
  llama.cpp or vLLM engine at a loopback address, as a handler of the gateway
  service. The key and the manifest are checked again before the engine is
  reached and each second of a stream; a path is a route only as sent; the body
  is strict JSON with known fields and the engine's body is built again from
  them; the model must be in the agent's grant and in the signed model manifest
  with the digest the engine or a registered file shows, and a request with
  signing off is refused; the engine's end of every connection to it must be
  owned by a user in `NGARI_ENGINE_UID` (the kernel's user and root by
  default), read from `/proc/net` once the engine has accepted it and before
  any byte is sent on the connection; a connection no process has accepted
  within half a second is refused as `not accepted`, apart from a wrong owner.
  A request may last from 600 to 3600 seconds, derived from its output tokens
  over `NGARI_GATEWAY_MIN_TOKENS_PER_SECOND` (2 by default) plus 120 seconds,
  and holds its place as long, and a reply that does not stream is waited for
  as long as the request may last; the head of a stream is waited for 420
  seconds, since Ollama is expected to send it with its first piece; the proxy
  waits for either, and no real engine was run. Replies are
  read within deadlines and size limits, rebuilt from the fields the gateway
  knows and, for a stream, relayed as server-sent events as they arrive; a
  malformed stream ends with an error event. A tool call that is not declared,
  not listed, over 16 or with arguments that fail the schema is removed. A
  client that closes ends the engine's request. Requests with the engine are
  held to 2 for an agent and 8 in all. `gateway_request`, `gateway_call` and
  `gateway_tool_removed` are written, and no prompt or reply
  (`docs/GATEWAY.md`).
- Gateway budgets and rate limits, with the proxy: `Meter`
  (`core/kernel/gateway/meter.py`) counts the tokens and requests of each agent
  and model for the UTC day and holds them to the manifest's `tokens_per_day`
  and `requests_per_minute`. A request reserves its output tokens, a token for
  each byte sent and an allowance of 512 tokens for the request and 32 for each
  message, on disk, before the engine is asked anything, and requests that ask
  together are admitted only while their reservations fit the budget. It is
  charged the engine's counts, never below an eighth of the bytes and never
  above its reservation, when it finishes; any other request keeps its whole
  reservation. A request over a rate is a 429 `rate limit exceeded`, over a
  budget a 429 `token budget exceeded` with a `Retry-After`, and over the whole
  budget a 400 `request too large for budget`. `usage.json` is replaced whole at
  each change, tied to the audit log by an epoch, a sequence number and a hash,
  and locked, with an open file description lock, so two meters of a store are
  never both built; a file that is missing, older, from another store, edited or
  ahead with lower counts is counted again from the log (`gateway_meter_rebuilt`). A start with the clock before
  2026-01-01 UTC or more than a day behind the file's latest time, which is
  believed no further than 300 seconds past the meter's own time in the audit log's entries (`at`, with the `day` each request is counted on, which the wall clock does not move), is refused. A request whose
  settling fails is charged in full and its place is given back.
  Every day the meter is on, at the start or by a rollover at midnight, is counted
  from the audit log, once for the day, so a clock that is set back or put right
  does not give a day's budget again. `gateway usage` lists each agent's day.
  A line of the audit log that names a request, a call or a rebuild and is not
  an entry, with an entry after it, or an entry whose hash is not its own,
  makes the log unreadable: requests are refused and no proxy is built on it.
  A torn last line is not read.
- Gateway service, started by the kernel only when `NGARI_GATEWAY=1`: `GatewayService`
  (`core/kernel/gateway/`) serves HTTP/1.1 on
  `sovereign/run/gateway/gateway.sock` (directory 0700, socket 0600; 0710 and
  0660 in the group `NGARI_GATEWAY_GROUP` names). A peer's uid, read with
  `SO_PEERCRED`, must hold the new group `gateway` in `api_policy.json`.
  Every request needs a gateway key the key store accepts for that uid;
  each refusal is the same fixed 401, recorded in one `gateway_refused`
  entry for each uid, reason and key in each 60-second window, with a count.
  `GET /v1/models` lists the models the agent's manifest names and the
  signed model manifest lists, with no engine asked, and records
  `gateway_models_listed`; any other request goes to the handler, the proxy when
  the kernel starts the gateway and a fixed 501 with none. The hand-written
  parser refuses chunked bodies, a head over 16 KiB
  (431), a body over 4 MiB (413), a head not sent within 3 seconds (408),
  more than 16 connections at once, more than 4 from one user id, or the last
  2 places while the user id holds one (503); one request is served for each
  connection. A refusal entry carries the times of its first and last
  refusal. Start and stop are recorded as `gateway_started` and
  `gateway_stopped`, the stop last (`docs/GATEWAY.md`). A paused agent's key
  is refused as `paused`, not `not sponsored`.
- The gateway stops serving while an audit entry cannot be written, and serves
  again when one can be (`docs/GATEWAY.md`, When the audit log cannot be
  written). The first entry the service fails to write stops it, except the
  entries the stop itself writes. While it is stopped a new connection from an allowed uid gets
  a 503 `unavailable` with `Retry-After` set to the seconds to the next probe
  (1 to 60), counted under the reason `audit failed`, with no thread, key
  check, meter write or entry; a uid the policy does not allow still gets the
  401. An entry that begins a request or a listing is refused and the request
  is not given (`not recorded`); calls under way run to their end, and their
  end entries are tried.
- The gateway's probe and its record of a stop (`docs/GATEWAY.md`). The service
  probes the log with one `gateway_audit_failed` entry 5 seconds after the
  stop, then at intervals that double up to 60 seconds; a stop that begins
  within 60 seconds of a resume starts at twice the interval the last one ended
  with. When the entry is written the service serves again, writes the refusals
  it held and logs one warning. An entry that fails to write logs an error, and
  the stop logs one more with the error's type. The entry holds `first`,
  `last`, `entries`, `calls`, `ids` and `refused_ids` (request ids, at most 32
  each; a request in `refused_ids` never reached the engine) and `probes`. An
  entry whose values the data plane refuses before it touches the log refuses
  only the request it begins; the same refusal of any other entry stops the
  service as a failed one does. `posture` does not show the stop
  (`docs/AUDIT_LOG.md`, `docs/POSTURE.md`, `docs/AUDIT_EXPORT.md`).
- `audit verify-export FILE [--node-key node.pem (--checkpoint FILE | --checkpoint-dir DIR)] [--partial] [--require-checkpoint] [--no-anchor] [--hostname NAME]`
  checks the messages the audit export sent, as a receiver stored them,
  with no audit key and no data directory. Hashes and links alone do not
  show the export is the node's log, so it exits 0 only when the last entry
  held is covered by a signed checkpoint, checked against the node's public
  key: the checkpoint's own entry, or the entry that records the checkpoint
  when it matches the checkpoint exactly (system actor, the checkpoint's
  file name, its entries, tail and node and nothing else, made within 60
  seconds of it, in the fields, order and forms the kernel writes). A
  consistent export that none covers exits 3 (`verified, not anchored`),
  and `--no-anchor` asks for the links-only check (exit 0, `links only`).
  Each entry must rehash to its hash, link to the one before it and sit in
  the exact event the mapper makes of it; heartbeats are rebuilt the same
  way; one host name holds for the whole export. Gaps, reordering,
  conflicting copies, a cut tail named by a heartbeat or a checkpoint, and
  checkpoints with a wrong node, signature or tail are findings (exit 1),
  and a repeated entry is counted as a duplicate. It vouches for the
  entries, not for the messages around them: a forger who controls the file
  can still choose the host name (pin it with `--hostname`), the version,
  heartbeat times and extra heartbeats and duplicates, and in the recording
  entry about 48 bytes and 26 bits of time. The report holds fixed words
  and numbers; exit 2 means it cannot check, also when the output is closed
  or full. It reads octet-counted frames, syslog lines or event lines from
  a regular file of at most 2 GiB, in bounded memory
  (`docs/SIEM_EXPORT.md`, Checking an export).
- A runaway trip in a task of a registered agent pauses the agent and hands the
  decision to a person. The kernel files `sovereign/agents/paused/<agent>.json`
  (0600, fixed words and numbers and a random trip id) before the
  `runaway_tripped` entry, which gains `trip` and `agent`, and logs a warning.
  One trip is open per agent. A paused agent is refused with the reason
  `paused` in every mode, its model requests through the kernel's manager are
  refused before any engine is asked, its queued tasks stay `pending`, and
  other agents run. `agents trips` lists open trips, and the tasks held with no
  trip id, and exits 1 while any is open; `agents release TRIP --resume
  [--extend LIMIT N]` (sponsor role) or `--end` (any named operator) is signed
  with a card, files the release, returns the held task to `pending` with a
  ceiling raised once by at most its own value, or ends it (new status
  `ended`), and records `runaway_released`. A ceiling trip resumes only with
  `--extend`; one operator makes at most 5 releases an hour; the agent's name
  is typed at the terminal before the PIN; a third trip of one agent in 24
  hours can only be ended. Refusals are recorded as `runaway_release_refused`.
  The posture check `runaway_trips` fails while a trip is open or a trip's
  pause record is gone with no release entry, `agents list` shows `PAUSED`, and
  the AI bill of materials gives each agent `paused`. The audit log is read for
  these counts and checks without holding appends back. A pause record is filed
  and removed under one lock, so a release never removes a later trip's record.
  A raise goes only to the task the release names. Releases whose entry could
  not be written still count. `agents trips`, `agents release` and `agents
  end-held` end an error they do not name with one fixed line and exit 2. The
  pause lock is never waited for past 2 seconds, and a trip that cannot have it
  files its pause record without it. It limits what a looping agent can cost;
  it does not make a model right (`docs/RUNAWAY.md`).
- Audit export to a receiver on this machine (`docs/SIEM_EXPORT.md`):
  `audit export run`, a process of its own that holds no key, reads the
  audit log as its queue and sends each entry, mapped to OCSF 1.10.0, as
  one RFC 5424 message to a Unix socket (stream, octet-counted, or
  datagram) or a loopback TCP port, in log order and at least once. A
  durable cursor (temporary file, fsync, rename, directory fsync) follows
  each entry sent; a stop, failure or kill at any step leaves no gap and at
  most one entry sent twice, which the receiver drops by `metadata.uid`.
  The log is read under its shared lock 256 KiB at a time, so a slow or
  dead receiver holds up only the export. `audit export target set`,
  gated like a key command, refuses anything but a Unix socket path or a
  loopback address (`target not local`, `udp refused`) and records the
  target file's SHA-256 in a keyed `audit_targets_changed` entry before
  writing it; the export refuses a file with no such record. A log cut
  back or replaced, an entry that does not link, and an unreadable cursor
  stop it with a fixed reason. Its own entries, `audit_export_started`,
  `audit_export_failed` (once per failure), `audit_export_resumed` and
  `audit_export_stopped`, are keyless and hold fixed words and counts. A
  heartbeat message every 300 seconds of quiet names the cursor and is not
  logged. `audit export show` and `audit export status` print the target,
  the cursor, the lag and the last failure. A Unix socket target must be
  owned by root or the kernel's user, every directory above it writable by
  no one else (`/tmp` is refused), and a stream receiver must run as one
  of them (`SO_PEERCRED`); otherwise `socket not trusted`. The socket is
  connected to through a descriptor opened without following a link, and
  a socket that is missing is tried again with the backoff. A connection
  that delivered is made again once without a record, and the backoff
  starts again only after 100 messages or 60 seconds without a failure.
  In 300 seconds at most one failure entry for a retried failure is
  written, and while it lasts one again between 300 and about 600
  seconds after the last, measured on a clock the wall clock does not
  move (boot time on Linux), with the record's wall clock age at most 300
  seconds across restarts; at most one for a
  final stop,
  which a retried failure never holds back; and one resumed per written
  failure. The windows hold across runs through `failures.json` beside the
  cursor; an unusable record makes each run start afresh, so it never
  hides a failure. One run per store holds a lock on the export
  directory, refused when it is not that run's own directory or is
  replaced while held, and a run that cannot lock it records its stop
  under a lock on the audit directory; a second exits 2. A receiver that is not
  trusted, and a cursor that cannot be written, are waited out like a
  failed send, and nothing is sent before the cursor has been written
  once. A message counts as delivered once nothing of it is left in the
  export's socket, and on loopback TCP in the receiving socket's queue in
  `/proc/net/tcp` too, whose owner must be root or the kernel's user at
  the connect and again before each message counts; a Unix datagram
  receiver that closes with a datagram unread loses that one.
- Runaway guard: `chat_with_tools(..., guard=Guard(limits))` holds one
  task's tool loop to the eight task limits of its agent, the defaults for
  any left out and none unlimited. Ahead of each model request it reserves a
  step, the request's tokens and the time, sends nothing a ceiling would
  pass, and cuts the HTTP timeout to the time left; after the reply it
  settles the tokens Ollama reports, never fewer than the reply's bytes / 8.
  Ahead of each round of calls it holds the round when a call repeats with
  the same result `repeat_calls` times, when `idle_calls` calls in a row
  give nothing new, when `tool_errors` calls in a row fail or are refused,
  or at `task_tool_calls`; a poll whose answer changes does not trip. A trip
  raises `RunawayTripped` with fixed words and whole numbers only, and the
  manager records each trip once as `runaway_tripped`. Identical calls in
  one reply count as identical results, so a reply of 16 identical calls
  runs none. A guarded exchange with the engine runs in a worker thread
  that the loop waits for at most the time left, so an engine that
  trickles its headers or body, or stalls, holds the loop for at most
  `task_seconds`, to within one poll of 0.05 s; the abandoned worker ends
  when its read ends, and at most 8 may be alive for one engine and 32 in
  the process before guarded requests are refused as `fault`. A step is
  charged at least the request's and reply's
  bytes / 8, and a half Ollama leaves out is charged its reservation. A
  guard that fails stops the loop with the reason `fault`, and an object
  without a guard's methods is refused ahead of any request. The guard does
  not bound the application's own tools. The guard limits what a looping
  or wrong agent can cost; it does not make a model right
  (`docs/RUNAWAY.md`).
- The task scheduler runs each task's handler under a runaway guard made
  from its agent's task limits: the manifest's signed values over the
  kernel defaults, and the defaults for a version 1 manifest or an agent
  with no manifest, so no task runs unlimited. `chat_with_tools` called
  with no guard inside the handler takes the task's from a context
  variable set around the handler; a guard passed wins. The task keeps the
  guard's counters (steps, tool calls, tokens, seconds used) in
  `tasks.json`, saved before each model request and each round of tool
  calls, so a restart resumes them and a crash in a request counts it in
  full. A trip holds the task: the new status `held` keeps the trip's fixed
  fields, the task is not failed or retried, and `process_queue` never runs
  it again; a task whose counters do not read is held unrun. The
  `runaway_tripped` entry names the task. `create_task` refuses a task
  delegated by more than 4 agents (`delegation too deep`) and one past the
  creating agent's `tasks_per_day` in a UTC day (`tasks per day`), both
  recorded as `agent_denied` with resource `task`; the day's count is
  seeded from the tasks on disk. A task runs once at a time: a second run
  while one executes is refused (`already running`), `process_queue`
  claims each pending task before it runs it, and a direct `execute_task`
  runs only a pending task or one left running by a stop. A trip holds
  the task also when the handler then ends by a cancellation, and a hold
  is never overwritten. A status a task file holds that the scheduler does
  not set is held. `runaway.in_task_context(fn)` hands work to a thread
  with the task's guard; a plain thread loses it, as the page lists. A
  guard's methods take its lock, and the tool loop sends one guarded
  request of a guard at a time, the wait counted against `task_seconds`
  (`docs/RUNAWAY.md`).
- Content intake: `python -m core.kernel intake check FILE` rebuilds a txt,
  md, csv or json file as plain text in the sandbox and prints the
  verdict, the counts and the findings per rule, never the file's text,
  with exit 0 for a clean or flagged file, 1 for a held one and 2 for a
  refusal. HTML is refused as `unsupported`: the
  standard library's tokenizer does not read markup the way a browser
  does. The file is opened without following a link or waiting on a pipe,
  must be regular, and is refused over 32 MiB before it is read. The
  character rules `tag_chars`, `zero_width`, `bidi_control`,
  `invisible_format`, `mark_run` and `private_use` remove what they flag
  from the clean copy and count it, in time linear in the text, running
  again until a pass removes nothing; emoji tag, ZWJ and presentation
  sequences, joiners in Arabic and Indic scripts and balanced embeddings
  and isolates in right-to-left text pass, and bidi overrides never do.
  Only `tag_chars` holds a file by default. The kernel checks the
  document the sandbox returns, bounds its counts by the input's size,
  refuses a long run of combining marks before it checks NFC, and runs the
  character rules on its text again within 10 s. Checks are recorded as
  `intake_received` before the run, then `intake_finding`, then
  `intake_held`, `intake_refused` or `intake_rebuilt`, where the data
  directory exists; `audit verify` accepts them after keyed entries, as keyless
  actions of the audit log (`docs/CONTENT_INTAKE.md`).
- `BwrapSandbox.run_module` runs a kernel module on untrusted input under
  bubblewrap and the `allowlist` seccomp level, as `python3 -I -S -B`, with
  the input on a pipe, one JSON document of at most 8 MiB out with short
  numbers only, 512 MiB, 20 s, a 16 MiB `/tmp`, and a fixed reason word
  for every failure; it never runs without bubblewrap
  (`docs/SANDBOX.md`).
- Checked tool arguments: the tool loop checks a call's arguments, ahead
  of running it, against the `parameters` the tool was declared with, using a
  subset of JSON Schema in `core/kernel/inference/schema_check.py` (standard
  library only, with caps on depth, size and schema size). A keyword outside
  the subset refuses the schema, and a tool whose parameters are refused
  raises `ValueError` ahead of any request. Arguments given as text with a
  key repeated in any object are refused. A reply with a refused call runs
  none of its calls; the model gets `[_tool_call_refused]` with a fixed
  reason word and a path of schema property names for each refused call and
  `[_tool_call_not_run]` for the others, and the reply's native calls are
  not sent back to the engine. The dispatcher gets a copy of each call
  rebuilt from its id, its name and the checked arguments, and an id is used
  once in a loop. A request that fails after a refused round raises
  `OutputCheckFailed`. The model has 2 repairs; the third refused
  round in a row raises `OutputCheckFailed`, which carries the history of
  the calls that ran, and limits that run out on a refused round raise it
  with the reason `budget`. The exception is one class under both names the
  package loads as. Each refusal is a warning in the log and, through
  `InferenceEngineManager`, an `output_check_refused` audit entry with the
  tool name, the reason and the attempt. The check is of shape only and
  covers the kernel's own tool loop (`docs/AGENT_RUNTIME.md`,
  `KNOWN_LIMITATIONS.md`).
- The tool loop logs an engine's error status without the text of its
  reply.
- `docs/PILOT_CHECKLIST.md`: a checklist for a pilot of the kernel on one
  machine. Each use case names the commands to run, a result a person can
  check (an exit status, a line of output or an audit entry), whether it is
  must-have or nice-to-have, and a pass or fail box. It gives the network
  rules for a pilot and the limits from `KNOWN_LIMITATIONS.md` a pilot does
  not lift. `tests/test_pilot_checklist.py` checks every command against the
  kernel's commands, make targets and scripts, every audit action against
  `docs/AUDIT_LOG.md` and every listed limit against `KNOWN_LIMITATIONS.md`,
  checks each output string and exit status a use case promises against the
  code or page that gives it, and checks the order of the steps.
- `docs/PILOT_CHECKLIST.md`: four more use cases for the story of the
  release: a call through the gateway with an agent's key, the runaway guard
  tripped on a signed ceiling and released with a card, the audit log
  exported to a local receiver and checked with `audit verify-export`, and the
  console read in a browser with its evidence export.
- `KNOWN_LIMITATIONS.md` states that the zero egress check watches the
  kernel's own process only, runs no agent code and no inference engine,
  and that air-gap mode is a policy setting, not a boundary.
- OCSF mapper: `core/kernel/data_plane/ocsf.py` turns one audit log entry
  into one OCSF 1.10.0 event, with the class, activity, severity and status
  of each action `docs/AUDIT_LOG.md` names, a set message per action, the
  chain fields in `unmapped` and the entry as the kernel serialises it in
  `raw_data`. Each event holds what its class requires and what its
  at-least-one constraint asks for, its class, category and activity names,
  and an outcome the details decide where they show a problem. Actions no
  1.10.0 class fits, and actions it does not know, go as Base Event; an
  entry with no `prev_hash` maps as unchained. Every string but `raw_data`
  is escaped and bounded, the details carried are bounded in width and
  depth, and an event is at most 8192 bytes, its full size given in
  kilobytes when cut. It is a pure function that raises only its own
  error. The audit export calls it for each entry it sends, and `audit
  verify-export` calls it again to rebuild the event each entry should have
  made. The page lists the identity data an event carries
  (`docs/AUDIT_EXPORT.md`).
- Agent manifest version 2: `agents sponsor` takes `--model`,
  `--tokens-per-day`, `--requests-per-minute`, `--max-tokens`, `--concurrent`
  and `--model-limit`, and signs the models an agent may use and its limits
  with the sponsor's card. They are in the manifest's SHA-256, so a change
  to any of them breaks the signature. Model names follow the rule of the
  signed model manifest, and every limit is a whole number within a set
  range. A version 1 manifest checks by the version 1 rules, is never read as
  version 2, and names no model: an agent gets models only when an operator
  sponsors it again with a card (`agents sponsor --replace --model ...`),
  and an agent that needs none needs no change. `agents check`, `posture`
  and `aibom` show the models and limits. The gateway enforces them: its
  meter holds `tokens_per_day` and `requests_per_minute`, its proxy the model
  grant, `max_tokens` and `concurrent`, and the runaway guard holds the task
  limits. `inference_manager()` applies none of them
  (`docs/AGENT_IDENTITY.md`, `KNOWN_LIMITATIONS.md`).
- `agents sponsor` refuses, before the PIN is asked for, a manifest that
  could be over 65536 bytes, the most the kernel reads of one, sized with
  the longest sponsor and the longest signature a pinned certificate can
  give. The signed manifest is sized and checked again before it is filed;
  each of these refusals is recorded as `agent_sponsor_refused`. A limit is
  taken only in the digits 0 to 9. The output gives the new manifest's
  version and models, and how many models the manifest it replaces named.
- Eight limits on an agent's tasks in a version 2 manifest's `limits`:
  `task_steps`, `task_tool_calls`, `task_tokens`, `task_seconds`,
  `tasks_per_day`, `repeat_calls`, `idle_calls` and `tool_errors`, each a
  whole number in a set range, signed by the sponsor's card, set for the
  agent and never for one model, and given by the `agents sponsor` options
  of the same names. `task_limits(store, agent)` gives each signed value
  and the kernel's default for each limit left out; the default is never
  written into the manifest. The runaway guard enforces them (below).
- A model's value of a model limit over the agent's value of the same limit
  is refused when sponsored and malformed when checked: the smaller holds.
- A refusal after the card signs is recorded as `agent_sponsor_refused`
  when another manifest took the name meanwhile (`exists`) or filing fails
  (`error`). A refusal leaves the earlier state: with `--replace` the
  earlier manifest stays filed and is not counted replaced. A manifest in
  place whose directory cannot be synced is recorded as `agent_sponsored`
  and the command exits 3. A superseded copy that cannot be taken away
  again is said, with the commands to run. `--days`, `--hours` and the limit options take
  only ASCII digits, and their error names the rule.
- `model_grant` and `task_limits` refuse with `unreadable` on an error of
  the operating system and `error` on any other error, naming no path; the
  type of the other error is logged at warning level.
- `model_grant(store, agent, model)` checks the agent's manifest on each
  call, so a suspension, a lost sponsor role, an expired manifest and a
  replaced one refuse at once. Its refusals name no path.
- A manifest whose JSON gives a key twice in one object, or holds `NaN` or
  `Infinity`, is malformed.
- `aibom` gives a manifest's models and limits as `models` and `limits` only
  when it checks; for one that does not check they are under
  `unchecked_claims`, and each text line begins with
  `unverified (the manifest does not check):`.
- The rule for a model's name is in `core/kernel/model_names.py`, which both
  manifests import; checking an agent manifest loads no inference client.
- Gateway keys: `gateway keys mint AGENT --uid UID --out FILE` mints a key
  for a sponsored agent with the card of an operator who holds the
  `sponsor` role. A key is `ngk_<id>_<secret>` from the kernel's random
  source; the store keeps the SHA-256 of the secret in
  `sovereign/gateway/keys.json` and never the secret. A key is bound to one
  agent, one manifest SHA-256 and up to 16 user ids, lasts 24 hours by
  default and 168 at most, and is renewed without a card for 30 days by
  default (`gateway keys renew`). A retired key presented again revokes its
  successors. `gateway keys revoke` needs no card and no key. A record
  counts only when the audit log holds its keyed `gateway_key_minted`
  entry, which keeps the card's signature over the key's id and verifier.
  The log's chain is checked whole ahead of letting any key through,
  entries are taken by the action they parse to, a chained entry not
  written as the data plane writes it refuses the log, and a revocation or
  a keyed renewal in the log holds whatever `keys.json` says. The log is
  read without holding its lock, and a process reads on from where it
  stopped when the log grew.
  `GatewayKeys.check_key(presented, now, uid=UID)` takes the caller's user
  id as a keyword it must give and refuses a malformed, unknown,
  unrecorded, revoked, retired or expired key, a key from a user id it
  does not name, a time earlier than the minting, a log that does not hold
  or cannot be read, and a key whose agent is suspended, does not check or
  has another manifest, each with its own reason. The gateway service
  checks every request's key with it (`docs/GATEWAY.md`,
  `docs/AGENT_IDENTITY.md`, Gateway keys).
- API service, off by default: with `NGARI_API_SERVICE=1` the kernel offers
  `get_status`, `read_data`, `read_events`, `store_data`, `delete_data`,
  `publish_event`, `create_task`, `permit_tool` and `register_agent` to other
  processes on a Unix socket, `sovereign/run/api.sock` (directory mode 0700,
  socket mode 0600). The operating system gives each peer's uid
  (`SO_PEERCRED`), and `sovereign/api_policy.json` lists the uids that may
  call and the groups (`read`, `write`, `agents`) each holds; with no policy
  file the kernel's own uid may read and write. The socket is in the
  owner-only data directory, so only the kernel's own user and root can
  connect: the service records and limits their calls and separates no
  other user from the kernel. A message is a 4-byte length and JSON, at
  most 1 MiB, and a refusal answers with one of four words. Each call is
  written to the audit log as `api_call` before it runs and again with its
  outcome, and a call whose first entry is not written is not made. Each
  refusal is written as `api_refused`. The entries hold the method, uid and
  pid and no argument or result. A kernel asked to offer the service exits
  with status 2 when the policy, the directory or the socket does not
  check, and any value of `NGARI_API_SERVICE` other than `1`, `0` or empty
  stops the start. The kernel's `stop` takes the call lock once the service
  is off, and `tick` and `stop` are refused in the thread that holds the
  call lock; a `tick` waits for that lock up to 30 seconds, and the ticks
  skipped are recorded as one `tick_skipped` entry when a tick next runs.
  A request or a policy with a number that is not finite is refused, and
  so is a data directory under one the sandbox binds read-only.
  `core.kernel.api_client.ApiClient` is the client. The kernel still holds
  no TCP or UDP socket (`docs/API_SERVICE.md`).
- Signed models: the owner signs a manifest of model names, SHA-256 digests
  and sizes with ECDSA over SHA-256, and the machine pins the owner's public
  key in `sovereign/models/signer.pem`. When a model is selected through
  `InferenceEngineManager`, the kernel refuses one the manifest does not list
  or whose digest or size does not match, before any request reaches the
  engine. Each refusal is logged as a warning with its reason and engine,
  and is written as `model_refused` to the audit log when the manager comes from
  `NSBOSKernel.inference_manager()` or the application gives it an audit hook;
  a manager built with no hook writes no audit entry. Ollama's reported
  digest and size are compared; for llama.cpp and vLLM the file registered
  with `register_model_file` is hashed. Checking is off until a key is
  pinned; `NGARI_REQUIRE_SIGNED_MODELS=1`, the setting for production,
  refuses every model until one is listed in a signed manifest.
- Signed models fail closed: a key whose place cannot be examined (no
  permission, a link loop, a file where a directory belongs) counts as
  pinned and refuses every model as `bad key`. A manager that has seen
  checking on keeps it on; a key removed while it runs refuses every model
  as `no key`, with one warning and a `model_key_missing` call to the audit
  hook. A digest that is not a SHA-256, or a model name that is not text, is
  refused as `unverifiable`.
- A registered model file is opened once; its hash and the stamp the hash is
  kept under come from that open file, and the hash is not kept for a file
  that changed during the read or in the last two seconds, by its change
  time; a modification time a copy preserved does not count. A file whose
  change time is ahead of the system clock is read at every selection until
  the clock passes it.
- `models_cli pin` writes the checked key as one `PUBLIC KEY` block, refuses
  a file with more than one PEM block, makes missing directories with mode
  0700 and refuses a data directory, `sovereign` or `sovereign/models` that
  is a link, that another user owns or that group or others can write.
  `models_cli sign` accepts a key encrypted with PBES2 (PBKDF2 over HMAC
  with SHA-2, 600,000 to 5,000,000 rounds, a salt of 16 bytes or more,
  AES-256-CBC), refuses other key encryption, and takes an unencrypted key
  only with `--unencrypted-key`.
- `aibom` reads the signed model manifest the way the kernel does: each model
  is shown as listed in it or not, with the signed digest and size, and a
  manifest that does not check gives a fixed reason and no entries
  (`docs/POSTURE.md`). The pinned public key and the manifest are opened
  without waiting and read only as regular files, so a pipe in their place is
  refused and never waited on, by the kernel as well
- The start entry and the start banner count the registered agents whose manifest
  checks beside the registered agents (`agents_sponsored`): after a run in
  monitor mode the registry still holds agents that enforcement refuses
- `NSBOSKernel.inference_manager()`: an inference manager that writes each
  refusal and a missing signing key to the kernel's keyed audit chain and reads
  the key and manifest from the kernel's own data directory
- `ns-bos models`, the same commands as below under the kernel's name
- `python -m core.kernel.inference.models_cli` with `digest`, `sign`,
  `verify`, `pin` and `status`, offline (`docs/MODEL_SIGNING.md`)
- `ModelInfo.digest` and `ModelInfo.size_bytes`, read from Ollama's tag list
- Offline install kit: `make offline-kit` builds, on a connected machine, one
  medium holding the reproducible kernel wheel, every locked dependency as a
  wheel (`pip download --require-hashes`), a `SHA256SUMS`, the release
  signature when a signed release is given, an installer and a README. The
  same inputs give the same archive. The build stops on a lock line that is
  not a pin, on a lock entry that starts with one of a named list of cloud
  SDK names, and on a kernel wheel path that contains `connector`. The
  installer checks every checksum, the version asked for with
  `--expect-version`, the Python, implementation, C library and platform of
  the target, and that `wheels/` holds only wheels the lock pins; then it
  makes a virtual environment, installs with `pip install --no-index
  --require-hashes`, and runs `ns-bos --help`. For a signed kit, the release
  key, `release.py` and the installer come from outside the kit: `release.py
  verify` authenticates the release files, the installer is taken from the
  signed source tarball, and `--key` refuses a verifier, a key or an
  installer that is a file of the kit. It stops with nothing installed on a
  tampered or missing wheel, a wrong checksum, another Python or platform, an
  older glibc, or a signature that does not verify, and removes the directory
  it made on a failure, `SIGTERM` or `SIGINT` (`docs/OFFLINE_INSTALL.md`).
  The archive is copied off the medium once and only the copy is read
  after that, `find` stops on a link or a special file in the unpacked kit,
  and no command runs with the kit as its directory. `tar` unpacks without
  the recorded owners and modes, and two `test` commands stop on a set-id or
  writable entry, another owner, or an unpack directory that is not 700. An
  install that is killed outright leaves `INSTALL-INCOMPLETE` in the
  directory. Each documented procedure is one `bash -euo pipefail` command
  with an empty environment and a fixed `PATH`, which takes the medium and
  the version as arguments, prints `STOP` and the failed step and runs
  nothing after it, and prints `KIT-OK` before the installer runs. `make offline-kit-e2e`
  follows both documented procedures with the network cut
- `release.py verify` looks for `ssh-keygen` in `/usr/bin` and `/bin` only,
  so a file of that name in the current directory or elsewhere on `PATH`
  does not run
- Recovery bundles are format version 2, derived with PBKDF2-HMAC-SHA256 at
  600,000 iterations in place of scrypt, which is not an approved function. A
  version 1 bundle still restores, and `keys restore` then says to export a
  new one
- `read_events` takes `by=AGENT_ID`: the audit entry is recorded under
  `agent:<name>` with its sponsor. An agent whose manifest does not check may
  not act
- An agent is held to its manifest: the topics it may publish on and
  subscribe to, the agents it may create tasks for, the data key prefixes it
  may use (`store_data`, `read_data`, `delete_data`) and the tools it may
  call (`permit_tool`). Anything else, and a call that names no agent, is
  refused and recorded as `agent_denied`. A subscription is held to its
  agent at every message, and a subscriber's callback runs as a call of its
  own, not its publisher's
- A call an agent's manifest does not list is filed as a request. `agents
  requests` lists them, and `agents approve` or `agents deny`, with the card
  of an operator who holds `sponsor`, lets that one call through once within
  a set number of hours, or turns it down. A used approval stays used
  whatever is done to its file, one that does not hold is set aside in
  `agents/grants/void/`, and an approval does not make a subscription
- `agents suspend` stops an agent at once with any named operator's card,
  and `agents resume`, which needs the `sponsor` role, lets it run again. A
  suspension holds whatever the manifest and the opt-out say
- A queued task does not run once its agent may not act.
  `NGARI_ALLOW_UNSPONSORED_AGENTS=1` lets unnamed calls and agents with no
  manifest through; an agent that has a manifest is held to it, and
  refused when it stops checking
- A manifest's SHA-256 is that of the fields the card signed, a replaced
  manifest that is put back is refused as `superseded`, and an agent name
  the audit log's masking would change is refused. Agent records are read
  only from regular files, and a listing escapes what it prints from one
- `NGARI_OPERATOR_IDLE_DAYS`: an operator the audit log has not seen for
  that many days is refused at the gate, for signatures and for
  sponsorship. `keys operators` lists when each was last seen, and `keys
  reactivate`, which needs `admin`, lets one in again
- `make lock` compiles the runtime lock for every supported Python, 3.10
  and up, so it pins what only an older one needs (`typing-extensions`,
  below 3.11) and installs alone with `--require-hashes` on each. Both locks
  install with the pip a new Python 3.10 environment brings
- `docs/validation/CMMC_TRACE.md`: a trace of the CMMC Level 1, 2 and 3
  requirements, written by `scripts/cmmc_trace.py` (`make trace`) from the
  control map. Each requirement is labelled Meets, Supports, Gap, Customer
  responsibility or Not addressed, with the points the DoD Assessment
  Methodology 1.2.1 gives it, what the kernel does, the tests that show it
  and what the organization does. Level 1 follows FAR 52.204-21, Level 2 the
  110 requirements of SP 800-171 Rev. 2, Level 3 the 24 SP 800-172
  requirements 32 CFR 170.14(c)(4) selects; most Level 3 requirements are
  the organization's or not addressed. Each Meets names its scope, and a
  cited test that can be skipped at run time is marked so. A test fails when
  the trace is out of date. The page says what a label means; it is not an
  assessment and does not change an SPRS score
- `docs/NIST_800_171.md`: a control map of the 110 NIST SP 800-171 Rev. 2
  requirements, written by `scripts/controls.py` (`make controls`), with the
  tests behind each row. It maps the console, the runaway guard and the
  engine-port owner check. It is not an assessment and claims none. 3.5.3,
  3.5.4, 3.5.5, 3.5.6, 3.5.10 and 3.13.6 are Partial, each with what the tests do not show:
  the card gate is off by default and tested with a software token, the PIN
  and passphrase files are plaintext, identifiers are held only while pinned,
  the idle limit is unset by default, and air-gap mode covers only the
  kernel's own calls. 3.13.13 (mobile code) is left to the organization; the kernel runs agent
  code only in its sandbox.
  3.3.1 cites the retention tests for what the sweep leaves
- `NGARI_FIPS=1`: the kernel and its commands refuse to run unless Python's
  hashlib and `cryptography` are both FIPS-only, measured at each start and
  shown by `keys status` and the compliance report (`docs/FIPS.md`)
- A new store on the `tpm2` key provider starts on a keystore: its first
  start makes random records, state and audit keys, wraps them under a
  random key-encryption key sealed to the TPM in `kek.sealed` (under the
  PCR selection `NGARI_TPM_PCRS` names, when set), and records the keystore
  in the audit log before it is put in place. Operators pinned, a model
  signer pinned and agents sponsored before that start do not stop it. A
  store that holds a record, encrypted agent state or a keyed audit entry
  and has no key in its keys directory is refused whatever other files it
  holds, and one with a sealed master key starts on it
  (`keys migrate --keystore` moves it). A first keystore found in the keys
  directory is put in place only when the log's MACs and a stored record
  are under its keys. Agent state that cannot be read stops a start. A first start cut short at any step is
  finished by the next one with the same keys, or refused; no key is made
  in the place of one. The first start writes no recovery bundle: export
  one with `keys export-recovery` (`docs/KEY_PROVIDERS.md`, A new store)
- Keystore for the `tpm2` key provider: `keys migrate --keystore` gives
  records, agent state and the audit log a key each, wrapped with AES-256
  Key Wrap under a 256-bit key-encryption key that the TPM seals. The
  sealed master key becomes the records key and no stored file is
  rewritten. The migration writes a recovery bundle first (format version
  3: the key-encryption key and the keystore, restoring the store on its
  own), proves every step before the keystore is put in place, and a run
  cut short at any point leaves a store that starts. Each keystore put in
  place is recorded in the audit log, a start refuses a keystore file the
  log did not record, and `keys accept-keystore` records the one in place
  (`docs/KEY_PROVIDERS.md`)
- `keys rotate`: a store with a keystore gets a new records key. The key
  that was active stays, read-only, and opens what it wrote; no stored
  file is rewritten and no key is removed. The change is recorded in the
  audit log before and after the keystore file is replaced, and a run cut
  short at any point leaves a store that starts (`docs/KEY_PROVIDERS.md`)
- `keys rewrite` and `keys rotate --rewrite`: every stored record an older
  key wrote is re-encrypted under the active records key, one file at a
  time and each replaced whole. A run that was stopped is finished by
  running it again
- `keys retire ID` marks a read-only key as not needed, kept and
  used for nothing, and `keys destroy ID --confirm ID` removes a retired
  key for good. Both are refused while a stored record opens only under
  the key. `keys status` says whether the last recovery bundle holds the
  keystore in place
- `keys rotate --purpose state` rotates the state key of a keystore.
  Encrypted agent state is opened with the key its `key_id` names, `state
  rewrite` moves it to the key in use, and a state key is not retired
  while any state file names it (`docs/AGENT_STATE.md`)
- `keys rotate --purpose audit` rotates the audit MAC key of a keystore.
  Each keyed entry of such a store names the audit key it is under, a
  check looks that key up among the keys the store holds, and an entry
  under an older key than the one before it fails, so an old key signs
  nothing after a rotation (`docs/AUDIT_LOG.md`)
- Anchors signed by an operator's card, for a machine with no TPM:
  `audit anchor --sign` has a named operator's PIV/CAC card sign the
  anchor, and `audit verify --anchor FILE [--certificate CERT]` checks the
  signature against the operator's certificate, kept off the machine or
  pinned on it, before it checks the log (`docs/AUDIT_LOG.md`)
- Automatic key rotation: a running kernel gives the records, state and
  audit keys of a keystore a successor when they reach
  `NGARI_KEY_ROTATION_DAYS` (90 by default, `0` for never), goes on under
  the new keys without a restart, and moves older records to the new key
  a few at each tick. No key is removed, it does not start without a
  recovery bundle on record, a rotation that fails leaves the old key
  active and is recorded and reported, and a process that dies at any
  step leaves a store that starts (`docs/KEY_PROVIDERS.md`)
- The compliance report's `encryption` says what a record written now is
  encrypted with, and `key_rotation` what the automatic rotation did
- AES-256-GCM records: a records key a keystore makes (by `keys rotate`,
  or for a new `passphrase` store) is an AES-256 key, and the records it
  writes are AES-256-GCM, each naming its key and bound to its own name by
  the tag. Fernet records are read for as long as their key is kept, and
  `keys rewrite` moves them to the new format. A store with one master key
  writes Fernet as before (`docs/KEY_PROVIDERS.md`)
- Agent state under a state key a keystore makes is AES-256-GCM too, with
  the name of the state file under the tag, so state copied from one file
  into another does not open there. `state rewrite` moves older state to
  it (`docs/AGENT_STATE.md`)
- `keys rotate --kek` gives a keystore a new key-encryption key (a new
  sealed one on `tpm2`, a new store passphrase and salt on `passphrase`)
  and wraps every working key under it. A recovery bundle of the new key
  is written first, and a run cut short at any point leaves a store that
  starts (`docs/KEY_PROVIDERS.md`)
- The `passphrase` key provider, for a machine with no TPM: the store's
  keys are in a keystore under a key-encryption key derived from an
  operator passphrase with PBKDF2-HMAC-SHA256 (600,000 iterations, a
  16-byte salt), which is on no disk. The passphrase is typed at a terminal
  or read from the file `NGARI_PASSPHRASE_FILE` names, never from an
  environment variable, and without either the kernel says it cannot start
  unattended. `keys migrate --keystore` moves a store off `master.key`,
  and `keys restore` gives a store with a forgotten passphrase its keys
  back under a new one. The first keystore is written before the audit log
  records it, and the next start puts one a cut-short start left in place;
  when it cannot be opened, the start says to give the first passphrase or
  put the salt back (`docs/KEY_PROVIDERS.md`)
- Signed audit checkpoints: with the `tpm2` key provider the kernel signs
  an anchor of its log with an ECDSA P-256 key the TPM holds, every
  `NGARI_AUDIT_CHECKPOINT_ENTRIES` entries, every
  `NGARI_AUDIT_CHECKPOINT_MINUTES` minutes and at stop. `audit node-key`
  prints the node's public key to record elsewhere, `audit checkpoint`
  makes one on demand, and `audit verify --anchor FILE --node-key KEY`
  checks a kept copy's signature and then the log against it
  (`docs/AUDIT_LOG.md`)
- `docs/FIPS.md` records a FIPS-only build: `cryptography` built from the
  locked source archive against the system OpenSSL, the FIPS provider made
  the only source of algorithms, the kernel started with `NGARI_FIPS=1` and
  the whole test suite run under it
- A format version 1 recovery bundle that cannot be opened because the
  library refuses scrypt is said to be that, with where to restore it
- With `NGARI_FIPS=1` the master key, every Fernet IV, the recovery salt
  and the challenge and signature nonces come from OpenSSL's random bit
  generator instead of the operating system's. Stored files keep their
  format: the kernel builds the same Fernet token with the IV it drew
- An audit entry that cannot be written is counted beside the log. While
  entries are missing, the compliance report shows `audit_appends_failed`
  and `audit verify` fails; the next start records the gap as an
  `audit_appends_failed` entry
- `KNOWN_LIMITATIONS.md` states that the kernel does not read the weights an
  engine loads, so the signed model check covers the engine's reported digest
  or a registered file
- `.semgrep/kernel.yml`: eleven semgrep rules of the project's own (no
  shell, no code from data, approved algorithms only, no unsafe loading, TLS
  checks on, no secret in a log line, and others), with cases for each.
  `make semgrep` runs them offline with a semgrep you installed. It is not
  a CI job; `CI.md` says why
- A task one agent creates for another runs with only what both hold, and
  with a chain of tasks only what every agent in it holds. The task records
  the agents it is delegated by, `task_created` shows them, and a call
  outside what a delegator holds is refused as `not held by delegator`
  (`docs/AGENT_IDENTITY.md`)
- `NGARI_AGENT_ENFORCEMENT=monitor`: a call outside an agent's manifest is
  recorded as `agent_would_deny` and let through, so a deployment can see what
  enforcement would refuse before it turns it on. A suspension still holds,
  every start records the mode, and the kernel warns of it
  (`docs/AGENT_IDENTITY.md`)
- The agent check fails closed. An error in the manifest check that is not
  a manifest problem (a read the system refuses, a value that cannot be
  parsed, a malformed record) refuses registration, every call made with
  `by=`, a queued task, a delegated call and a message to a subscriber, and
  records the refusal as `agent_denied` with the reason `check failed`, no
  path and no error text. Monitor mode and
  `NGARI_ALLOW_UNSPONSORED_AGENTS=1` do not let it through. The scheduler
  goes on to the next task. With unsponsored agents allowed, only a manifest
  that is plainly not there makes an agent unsponsored, and a suspension
  record whose name cannot be looked at refuses as `check failed`. An agent
  that acts with no manifest, and a call that names no agent, are held to
  the agents its task is delegated by. A file the check cannot read (the
  manifest, an operator file, the roles file, a pinned certificate, the
  suspended and superseded directories, a link to nothing on the way) is
  `check failed` too, in monitor mode as well. Every refused registration and
  call is recorded as `agent_denied` with a reason word, and the error names
  the reason, never a path; a subscriber's failure is logged by type. A grant
  that cannot be checked refuses as `check failed`. Refusals of a
  registration, of an agent that may not act, of an unknown id and of a call
  that names no agent are recorded the first time each is made, within a
  budget a minute kept apart for registered agents and for other names, the
  rest counted once a minute, at each tick and at the stop, so a caller that
  loops cannot fill the disk; an unknown id is not repeated in the error. A
  task that fails records a kernel refusal's own words (`KernelRefusal`) or
  the error's type, never its text (`docs/AGENT_IDENTITY.md`)
- `make zero-egress` (`scripts/zero_egress.py`), run by `make ci` and the
  py3.13 test job: the kernel run on the machine's network, with its sockets
  read from `/proc`, and in a network namespace with no interface but
  loopback, where it must start, run and stop cleanly (`docs/AIR_GAP.md`)
- `make crash-points`, run by `make ci` and the py3.13 test job: each key,
  card and record command stopped, failed as a full disk fails it, and
  killed at every durable step, and the store required to start with every
  record readable and its audit chain whole (`CI.md`)
- The audit log works under the file system's append-only flag
  (`chattr +a`, set by an administrator): the compliance report shows it as
  `audit_append_only`, and a damaged end that cannot be cut from such a log
  stops the append with the steps to take and leaves no copy behind
  (`docs/AUDIT_LOG.md`)
- Sandbox runs have a CPU time limit for each process (`cpu_seconds`; by
  default the timeout times the CPUs), and a run that ends at it reports
  `cpu_limit`
- `NGARI_SANDBOX_CGROUP`: with a cgroup v2 group named, each sandbox run
  gets a group of its own with `memory.max` and `pids.max`, so memory and
  tasks are bounded for the run as a whole, also when the kernel runs as
  root. What the run leaves behind is killed when it ends, a run at the
  memory limit reports `out_of_memory`, and a run that cannot have its
  group is refused. `get_capabilities()` reports `cgroup_limits` from a
  real group (`docs/SANDBOX.md`)
- Agent code that does not compile ends as a failed run (exit code 1, an
  empty `error`) at every seccomp level, and a traceback gives the code's
  own line numbers under the name `<agent code>`
- `seccomp_level="allowlist"`: a sandbox level that lets through 139 named
  system calls and kills the process on any other, so agent code can start
  no process, run no program and make no socket. It is opt-in; `restricted`
  stays the default. A run a filter kills reports `seccomp_killed`
  (`docs/SANDBOX.md`)
- `posture`: named checks, each `pass`, `fail` or `unverified` with a
  one-line reason, of the key provider, whether the key is bound to a
  hardware TPM, the keystore, the PCR policy, the air gap, whether the
  sandbox requires bubblewrap, agent state encryption, the audit log and the
  manifest of every registered agent. A check that holds by an environment
  variable is `unverified` when the variable is the shell's and `pass` only
  with `--pid N`, which reads the environment of a running kernel from
  `/proc`; each such line names the environment read. `--pid` takes only a
  process that holds the kernel's lock on the data directory, and compares
  what it reads with the kernel's record of its start in the audit log:
  the first one dated since the process began, taken only when it links
  into the chain. `key_hardware_bound` never passes, so `--strict` exits 1
  for every store and JSON `ok` is always false: it fails what is shown
  not to be a hardware TPM and is unverified for a TPM device the operating
  system lists, and the report runs no tool against the TPM beyond the
  unseal that reads the key; `pcr_policy` fails when any sealed file in
  `keys/` has no PCR selection or a file named as a key is not a sealed
  blob, a plaintext key in a temporary file included, or `keys/` holds a
  directory, and is unverified while a running key change holds a sealed
  temporary file; `keystore` fails for a keystore the audit log does not vouch for. No file
  that is not a regular file is opened. It exits 1 when any check fails,
  and with `--strict` when any is unverified. A store that holds keys or
  agents and has no audit entries fails `audit_log`; a set-aside or
  temporary agent state file, or a message named as encrypted that is not
  an envelope, fails `agent_state_encryption`. `--json` prints
  the same. Read-only: no file, no audit entry and no card
  (`docs/POSTURE.md`)
- `key_hardware_bound` names the TPM's maker as the TPM reports itself, with
  the note that nothing authenticates it, and fails a software or test TPM: a
  simulator or test manufacturer ID, or the vendor string `SW TPM`
  (`docs/POSTURE.md`).
- `posture --json` gives each check `related_requirements`, the NIST SP
  800-171 requirement ids its result can inform, and `related_requirements_note`
  with the reason when that list is empty. It points an assessor to a result
  and says nothing of whether a requirement is met (`docs/POSTURE.md`,
  Related requirements).
- `aibom`: the models in the model registry with the SHA-256 of their file
  (an Ollama model's weights, through Ollama's manifest; `not readable` for
  any file the kernel cannot locate or read), whether that hash is the digest
  Ollama's manifest names (`matches_ollama_manifest`), every agent with its
  manifest state and sponsor, and every tool a manifest names. No hash is
  compared with a vendor's digest (`provenance_checked` is false). The model
  registry and Ollama's manifest are read as regular files within a size
  limit. `--json` as above (`docs/POSTURE.md`)
- `posture` and `aibom` exit with status 3 and one fixed line on an error
  they do not expect
- `agents end-held TASK` ends a task held with no trip id: a hold for counters,
  status or delegation that do not read, or for a trip reason whose trip id was
  never filed. It is signed with an operator's card, asks for the first 8
  characters of the task id at the terminal before the PIN, reads the card's
  tries first and files the end as `sovereign/agents/ended/<task>.json`; the
  scheduler ends the task at its next pass, only while it is still held with
  that reason and time, and never sets it to pending. Ends are recorded as
  `held_task_ended`, refusals as `held_task_end_refused`, and are outside the
  5 releases an hour (`docs/RUNAWAY.md`, `docs/AUDIT_LOG.md`).
- `agents trips` lists every task held with no trip id, with its agent, reason
  and age, after the open trips, and exits 1 while a trip or such a hold is
  open; it did not for a hold for counters, status or delegation. A hold whose
  end is filed is listed and does not count. A hold set at the load of
  `tasks.json` has `since` in `held`, is saved at once and is recorded once as
  `task_state_changed`, even when the save at load fails.
- `agents trips` and `agents end-held` read a filed end as the scheduler does,
  through one check: an end that does not read, names another task or carries
  another reason or time is listed as open (`its end record does not match the
  hold: remove it`) and refused as `filed, does not match`. A trip text that is
  not a trip id is no trip: its task is listed, endable, and only ever ended by
  the scheduler. A task held whose `held` is no object is listed as one that
  cannot be ended by command (`docs/RUNAWAY.md` says how it is cleared). A
  `since` that does not parse is listed as `time does not read`. The audit
  entry of an end carries the hold's reason only when it is one the kernel
  sets, else `(not a reason)`. The private file of an end has a random part in
  its name.

### Changed

- `create_task`, `publish_event` and `subscribe_event` take `by=AGENT_ID`: the
  audit entry is recorded under `agent:<name>` with its sponsor, as are a
  task's state changes. An agent whose manifest does not check may not act
- The README marks every platform Beta. The Jetson boards were marked
  Production, and no test runs on a board (`README.md`,
  `KNOWN_LIMITATIONS.md`).
- A native tool call to an undeclared tool is a refusal that counts toward
  the 2 repairs and toward `max_tool_calls`, and its name is not logged. A
  JSON object in a reply's text is read as a call only when it names a
  declared tool. A tool declared with no `parameters` takes no arguments
- The kernel registers an agent only when a manifest signed by a sponsoring
  operator checks for it (`docs/AGENT_IDENTITY.md`). An application that has
  not sponsored its agents sets `NGARI_ALLOW_UNSPONSORED_AGENTS=1`, which is
  logged and recorded at every start
- `audit adopt-legacy` is gated like a key command: the operator's card with
  `NGARI_OPERATOR_AUTH=card`, and the `admin` role once roles are set

### Removed

- `apply_seccomp()` in `core/kernel/sandbox/seccomp.py`. The sandbox installs
  its filter through the bootstrap that `_wrap_python` writes and never called
  it; a caller that wants a filter on its own process builds one with
  `filter_program()`

### Fixed

- A `tasks.json` with a task whose `delegated_by` is not a list of agent ids,
  or lists more than four agents, was set aside whole at the load. That task is
  now held with the reason `delegation` and never run, the rest of the file is
  kept, and the hold is saved and recorded at once. It is held again at its
  run, also after a release of a trip hold. A task that is `ended`, `completed`
  or `error` is left as it was filed, so a task a person ended is not held
  again by a restart.
- A runaway trip or release entry whose time ends in Z is read as UTC on every
  supported Python, so it ages out of the 24-hour and 1-hour windows on 3.10 as
  on 3.11 and up; a time that does not read still counts as recent.
- An Ollama model list that fails, times out, has another status, is over 4 MiB
  or is not in the form is refused as a 502 `engine unavailable` with the
  refusal `engine list failed`, where it was a 403 `model not verified`; a list
  in the form that lacks the model is still a 403.
- A gateway usage file that the audit log holds no meter entry for (a log lost
  or replaced, a file copied in, or a kill before the first entry) is kept at
  its counts of the day, in its own epoch and number, and recorded as
  `gateway_meter_rebuilt` with `not in the log`, with one warning, instead of
  being kept without a record; `gateway usage` reports it.
- `install.sh` sets `umask 022`, so a tree it makes under a umask such as 002
  (the default of user private groups) is closed to group and others and the
  kernel accepts the application code in it. The README gives the `chmod` that
  closes a tree made by hand and the directories above it, and the command
  stops when `PREFIX` is not set.
- The offline installer writes `INSTALL-INCOMPLETE` in the same hold of
  `SIGTERM` and `SIGINT` as the environment directory it marks, so neither
  signal can leave the directory without its marker, and a marker that cannot
  be written removes the directory made. A kill between the two leaves an
  empty directory, which a later run refuses.
- The kernel imports on Python 3.10, 3.11 and 3.12, where `threading.Lock` is a
  function, as on 3.13.
- The audit reader and `audit show` read a UTC time written with a trailing Z on
  Python 3.10, as on 3.13, and refuse the same malformed forms on both. An entry
  time at the edge of the calendar leaves a time-filtered page working, and an
  entry time with no zone is read as UTC, as `audit show` reads it.
- A task creation time written with a trailing Z in `tasks.json` is read as UTC
  on Python 3.10, so the task counts toward `tasks_per_day`.
- A retention clock time written with a trailing Z is read as UTC on Python
  3.10, so a clock behind it holds message expiry.
- A new store's directories and its audit log were made without syncing the
  directory they are in, so a power cut soon after the first start could
  keep the keys and lose the log, or the reverse. Each directory the kernel
  makes is now synced in its parent and owner-only from the start, and the
  log's directory is synced when the log is created.
- A run killed after a timeout was waited for without limit, so a process the
  kill did not reach held the call, the status pipe and the run's cgroup for as
  long as it lived. The wait is bounded (`KILL_WAIT_SECONDS`, 5 seconds), the
  run is reported failed (`the run could not be stopped`; `not_stopped` for
  `run_module`), and the filter's status is read without waiting after the
  cgroup has been ended
- An audit query of more than 8 fields at the console is refused as a 400 `bad
  request`, where it was a 500 with a plain-text body.
- The console's posture run takes the kernel's start record by the hash the
  data plane kept when it wrote it, so a restart on a clock behind the last
  run's entries, or an entry another process appends just before it, is not
  taken for it, and the key provider, the air gap and the bwrap requirement
  show as `posture --pid` shows them, not as unverified
- `python -m core.console keygen` says why it cannot make its directory or
  write an existing one, with the reason the system gives, and exits 2 as for
  its other refusals, where it printed a traceback
- `set_tool_dispatcher` sets one dispatcher for both copies of the inference
  module, so a dispatcher set through `core.kernel.inference` reaches the
  manager `kernel.inference_manager()` builds, and the runaway guard trips
  there as it does when the flat `inference` is used. `get_tool_dispatcher()`
  returns it, and the module has no `_tool_dispatcher` name
- With no dispatcher set, `chat_with_tools` reads `core/tools/dispatch.py` only
  from beside this distribution's `core/kernel`, not from any other path entry
  and not through a link, honours a blocked `core.tools.dispatch` in
  `sys.modules`, loads it once under a lock, and tries a file that failed to
  load again only after it changes. The package `core.tools` it runs in is set
  on `core`, holds `dispatch`, serves the checked directory's files as its
  resources, and is removed with its modules when the load fails.
- `keys restore` on a passphrase store, at a terminal, asked for the new store
  passphrase under the prompt of the one in use. It asks `New store
  passphrase:` and then `Again:`.
- The refusal of a suspended agent, at registration and for a call made with
  `by`, pointed at sponsoring it or at `NGARI_ALLOW_UNSPONSORED_AGENTS`, which
  a suspension holds against. It names `agents resume`, and the refusal of a
  paused agent names `agents release`.
- `agents resume`, `agents release`, `agents approve`, `agents deny` and
  `gateway keys mint` read the card's tries before the PIN is asked for, as
  `console clock-ack` does: a blocked card is refused, and a card on its last
  tries is refused unless `--final-try-ok` is given. `agents suspend` still
  sends the PIN without that read, so an emergency stop is not held back.
- `keys restore` on a passphrase store with no terminal said to give the new
  passphrase in a file, though the command has no file option. It names
  `NGARI_PASSPHRASE_FILE`.
- `keys rotate --purpose audit` said the earlier key still opens what it wrote.
  An audit key checks entries, and the line now says it still checks the
  entries it wrote.
- The offline installer's scratch directory under the temporary directory is
  made and removed with SIGTERM and SIGINT held, and the steps use it as their
  own temporary directory, so a stop at any step leaves no `ns-bos-kit-`
  directory behind; a stop that arrives while a removal fails is the error
  reported.

### Security

- A queued task and the model requests in it were not stopped by the state of
  the agents that delegated it. A task whose delegator is paused by a runaway
  trip now stays pending and runs once the trip is released, as the agent's own
  queued tasks do. A task whose delegator is suspended or unknown, or whose
  state cannot be told, is refused at its run as a run its agent may not do,
  also where its own manifest problem or its agent is let through in monitor
  mode or by the unsponsored setting. `delegator unknown` is let through in
  monitor mode as `permit_tool` does, and a request in such a task is recorded
  once a minute per agent and delegator. The refusal of a request names the
  delegator and the way back (`agents resume` or `agents release`) and records
  the agent's own sponsor facts. A run or a request refused for an agent that
  is not registered is recorded under the kernel, its delegators stop its
  requests, and the refusal for a delegator that is not registered says so.
- A suspended agent's model requests, and a paused agent's, were stopped only
  when a call began. Through a manager from `inference_manager()` they are now
  refused at entry, again right before each request to an engine, and before
  each request and each round of a tool loop that is running, with the reason
  `suspended` or `paused`. A suspension or a runaway pause that comes while a
  request is out, or while a guarded request waits for its turn, runs none of
  that round's tools and sends nothing, and the loop ends as a call refused at
  entry ends. A request in a task that a suspended or paused agent delegated is
  refused with the reason `delegator suspended` or `delegator paused`. A
  suspension or a pause that cannot be read refuses as a check that could not
  run.
- The legacy tool dispatch file, `core/tools/dispatch.py` beside `core/kernel`,
  was run as the kernel's user whatever its owner and mode. It is now read
  only when it is a regular file of at most 1 MiB owned by root or the
  kernel's user and not writable by group or others, under directories that
  are each owned by root or that user and not writable by group or others (a
  sticky directory of root's passes above the directory that holds
  `core/tools`, not that directory or `core/tools`), and when every entry in
  `core/tools`, `__pycache__` and subdirectories included, is owned by root
  or that user and closed to group and others, with no link among them, at
  most 4096 entries and four levels. Each is checked on a descriptor opened
  without following a link, and the code run is the bytes read from the
  file's descriptor, in a package `core.tools` whose only search path is the
  checked directory; a `core.tools` already loaded from another directory is
  refused. A file or entry that fails is refused with one warning that names
  it and says whether its owner or its mode failed. A refusal is checked again
  on every call, so a `chmod` or `chown` takes effect without a change to the
  file's content, and only a file that failed to load is remembered.
- A kernel started under a umask such as 002 wrote files that group could
  write, among them the cache that an import from `core/tools` leaves. The
  kernel now takes group and other write out of its umask at the start of
  `main()`, and keeps any stricter bit the operator set.
- A recovery passphrase or card PIN given in a file (`--passphrase-file`,
  `--new-passphrase-file`, `--pin-file`) was read whatever the file's mode
  and size. Such a file must now be owner-only, belong to the user who runs
  the command, and hold at most 4096 bytes, and the store's own passphrase
  file must belong to that user as well. Each is checked again once open,
  so the file read is the file checked.
- In v0.2.0, with the kernel running as root, agent code in the sandbox
  could write kernel settings under `/proc/sys`, the core dump handler among
  them, and read the host's key list and symbol addresses. The sandbox's
  `/proc` is now read-only and the kernel's internal files are covered
- `restricted` and `strict` refuse System V shared memory, message queues
  and semaphores, which held memory outside a run's limit: 48 and 66 calls
  in all

## [0.2.0] - 2026-11-22

**Upgrade from v0.1.0.** v0.1.0 has two security defects. Its audit log was
not a hash chain, so entries could be edited, removed, reordered or cut from
the end without detection; and its seccomp filter used aarch64 system-call
numbers on every architecture, so on x86_64 it blocked the wrong calls and
let `ptrace`, `bpf` and `kexec` through. Both are fixed here, and the log now
carries an HMAC under a key derived from the master key. After upgrading, run
`python -m core.kernel audit adopt-legacy` once on each existing data
directory to bring the log v0.1.0 wrote forward.

Air-gap mode is now on by default. A LAN inference endpoint, a model pull, a
sync mode other than `local_only`, and agent code on a machine without
bubblewrap are refused unless `NGARI_AIR_GAP=0` is set deliberately. See
"Changed" and "Security" below, and `KNOWN_LIMITATIONS.md` for what the
kernel still does not do.

### Added

- Key providers: the data plane takes its Fernet master key from a
  `KeyProvider` chosen with `NGARI_KEY_PROVIDER`. `file`, the existing
  `master.key`, stays the default. Each is tested against data v0.1.0 wrote
- `tpm2` key provider: the master key sealed to a TPM 2.0 through tpm2-tools
  (`NGARI_TPM_TCTI`, `NGARI_TPM_TIMEOUT`), with transient objects only and no
  NV writes. A sealed key is lost with the chip that sealed it
- Each provider refuses to start beside the other's key file, and each start
  writes a `key_provider` audit entry: the provider's name and whether it
  holds the key in hardware (`docs/KEY_PROVIDERS.md`)
- `keys status` and `keys migrate`. Migrate seals `master.key` into the TPM,
  unseals and compares it, trial-decrypts one stored file, and leaves
  `master.key` in place for the operator to remove
- `keys export-recovery` and `keys restore`: a passphrase-wrapped copy of the
  master key (scrypt N=2^15, r=8, p=1; Fernet), restored into a new TPM after
  a board swap. An unusable old sealed file is renamed, never deleted
- Optional PCR policy for the sealed key: `keys restore --pcrs sha256:7` or
  `NGARI_TPM_PCRS`, only with a recovery bundle in hand; new keys are never
  PCR-bound. A host update can leave the key recoverable only from the bundle
- `keys selftest [--json] [--pcrs SEL]` runs the tpm2 provider's lifecycle
  against a TPM in a scratch directory and prints the TPM's maker, model,
  firmware and PCR banks. It never reads the kernel's data or key
- `keys migrate`, `keys export-recovery` and `keys restore` record
  `key_migrated`, `recovery_exported` and `key_restored` in the audit log.
  No key material, passphrase or PIN is recorded
- Opt-in PIV/CAC operator check (`NGARI_OPERATOR_AUTH=card`) before those
  three commands: the card signs a challenge bound to the command and data
  directory, checked against a certificate pinned in `sovereign/operators/`
- Card settings `NGARI_PKCS11_MODULE`, `NGARI_PKCS11_TOKEN` and
  `NGARI_PKCS11_KEY_ID`. Each pass and refusal is recorded as `operator_auth`.
  Tested against SoftHSM, not yet with a physical card (`docs/PIV_CAC.md`)
- `keys card-check [--out FILE]` tests a card before it is pinned. A
  certificate must hold an EC key on P-256, P-384 or P-521, or an RSA key of
  at least 2048 bits, and be within its dates, or it is refused
- `keys pin-operator --cert FILE --user ID [--name NAME]` pins a certificate
  for a named operator, who is then recorded as the actor of what a gated
  command changes. `--replaces OLD` pins a reissued card as the same person
- Operator roles in `sovereign/roles.json`: once the file exists the card
  gate is required and every gated command needs `admin`. `keys set-roles`
  changes roles and `keys roles` lists them
- Electronic signatures: `records sign FILE --meaning M` has the operator's
  card sign the file's SHA-256 with the meaning, the signer and the UTC time,
  PIN every time, recorded as `esignature` (`docs/ESIGNATURES.md`)
- `records signatures FILE` checks every signature on the file as it is now;
  a changed file or another card's signature does not check. Applications
  get `records_cli.checked_signatures` and `CardAuthenticator.presented()`
- `agents sponsor` signs a manifest for an AI agent with its sponsor's card:
  what it may do and until when, at most a year. `agents list` and `agents
  check` check it; it is not yet enforced (`docs/AGENT_IDENTITY.md`)
- Audit entries carry the previous entry's hash and an HMAC-SHA256 under a
  key derived from the master key (HKDF, info `ngari-audit-v1`). Appends are
  locked and synced (`docs/AUDIT_LOG.md`)
- `audit verify` checks every entry's hash, chain link and MAC. `audit
  anchor` prints the entry count and tail hash to keep off the machine, and
  `audit verify --anchor` checks a later log against it
- `audit show` prints the audit trail, one line per entry or `--json`,
  selected by `--action`, `--actor`, `--since` and `--until`. It checks the
  log first; a log that fails is shown only with `--unverified` and exits 1
- The kernel records its own state changes, actor `kernel`: `kernel_started`,
  `kernel_stopped`, `agent_registered`, `agent_state_changed`, `task_created`,
  `task_state_changed`, `event_published` and `twin_updated`
- Those entries hold ids, names, topics, sizes and state names only, never a
  payload, result, error text, message body or twin value. `get_status()`
  counts them in `kernel.audited_actions`
- PII redaction by pattern: email addresses, phone, SSN and card numbers and
  street addresses are replaced by their kind in every audit entry, and in
  log lines unless `NGARI_REDACT_PII=0`. Best effort (`docs/PII_REDACTION.md`)
- `NGARI_AIR_GAP` air-gap mode: the inference clients call loopback addresses
  only and raise `AirGapError`, without making a request, for any other
  endpoint, and `pull_model` is refused (`docs/AIR_GAP.md`)
- The compliance report gains `key_provider`, `key_file_mode`, `audit_tail`
  and `air_gap`: the setting at call time and the host's network interface
  counters since the data plane started. It measures; it verifies nothing
- `NGARI_ENCRYPT_STATE` (off by default) encrypts the agent registry, the
  task file and inter-agent messages under a key derived from the master
  key. Once encrypted, state stays encrypted with the setting off
- `state status`, `state encrypt` and `state decrypt` show, encrypt and
  decrypt agent state. They refuse while the kernel runs and under another
  master key; `state decrypt` is card-gated (`docs/AGENT_STATE.md`)
- Inter-agent messages are removed after 21 years (7671 days), each sweep
  recorded as `retention_expired`. `NGARI_RETENTION_DAYS` can lengthen that
  or be `never`, not shorten it (`docs/RETENTION.md`)
- `sync/sync.log` is a hash chain checked by `verify_sync_ledger()`. A v0.1.0
  log is kept byte for byte, with its length and SHA-256 recorded in a
  `ledger_chained` entry (`docs/SYNC_LEDGER.md`)
- One `python -m core.kernel` per data directory: it holds a lock on
  `kernel.lock`, and a second one exits with status 2 naming the first one's
  pid. A crash leaves no lock behind
- `ns-bos` and `python -m core.kernel` take the commands `keys`, `audit`,
  `state`, `records` and `agents`, each with `--help`; an unknown command
  exits 2 with the usage. v0.1.0 started the kernel whatever the arguments
- `NGARI_SANDBOX_REQUIRE_BWRAP=1` refuses agent code (`sandbox_unavailable`)
  when bubblewrap is missing. `BwrapSandbox(extra_ro_binds=[(host,
  sandbox_path)])` binds host directories read-only into agent code's view
- `install.sh` clones a ref (`master` by default, or `--ref` a tag or
  branch), creates a virtualenv from the hash-pinned dependencies and checks
  the import. The repository root also installs with `pip install .`
- A Makefile holding every check, a GitHub Actions workflow built on its
  targets (lint, tests on Python 3.10 to 3.13, security, build), CodeQL, and
  hash-pinned locks for the runtime and for the dev and CI tools (`CI.md`)
- Release tooling: the wheel builds byte for byte the same on Python 3.10 to
  3.13 (`make repro`), a smoke test installs and starts it, and a tag
  workflow publishes the wheel, source tarball, checksums and provenance
- `scripts/release.py verify --dir DIR --key KEY.pub` (`make verify-release`)
  checks a downloaded release offline: an OpenSSH signature of `SHA256SUMS`
  by the release key, and each file against its line (`RELEASING.md`)
- `docs/validation/TRACE.md`: each 21 CFR Part 11 clause the kernel
  addresses, how, and the tests that show it, generated by `make trace`. A
  starting point for a buyer's validation, not that validation
- `docs/FIPS.md`: every cryptographic primitive the kernel uses, which
  library or device provides it and its FIPS 140-3 status, kept current by
  a test. No FIPS compliance is claimed
- `KNOWN_LIMITATIONS.md`: what the kernel does not do today, each item with
  the page that gives the detail, checked against the code by a test

### Changed

- Air-gap mode is on by default; `NGARI_AIR_GAP=0` (or `false`, `no`, `off`)
  turns it off. With it on, a LAN engine URL, `pull_model`, a sync mode other
  than `local_only`, and agent code on a machine without bubblewrap are refused
- Agent code runs under the `restricted` seccomp profile by default, with
  limits on each run and without `/opt` or most of `/etc` in view (see
  Security). `seccomp_level=""` turns the filter off
- Python 3.9 is no longer supported. The package metadata requires 3.10 or
  newer, which the v0.1.0 code already needed, and tests run on 3.10 to 3.13
- beautifulsoup4 is no longer a dependency; nothing in the kernel used it.
  soupsieve and typing-extensions go with it
- The data directory, `logs/`, `sovereign/`, `encrypted/` and `audit/` are
  owner-only (0700), and `kernel.log` and stored files are 0600. Existing
  directories and the log are tightened at start
- The task, message and registry files are written compact, not indented
- Input from agents and models is bounded (`docs/AGENT_RUNTIME.md`):
  payloads, results and messages 256 KiB and 64 levels deep, descriptions
  4 KiB, topics 214 bytes, names, types, ids and actions 256 bytes
- After upgrading, run `python -m core.kernel audit adopt-legacy` once. It
  checks the entries v0.1.0 wrote and appends a keyed `legacy_history` entry;
  until then `audit verify` and the compliance report say not verified
- When encrypted files exist and no key is found, the data plane raises
  `KeyProviderError` instead of creating a new master key, and
  `python -m core.kernel` exits with status 2 and logs the reason
- A digital twin whose checksum does not match is no longer loaded after a
  warning. It is renamed `digital_twin.json.rejected-<UTC time>`, recorded in
  the sync ledger, and the kernel starts with an empty twin
- Module demos run as `python -m core.kernel.<package>`. The data plane's was
  `python core/kernel/data_plane/__init__.py`; the agent runtime's, which
  failed on a relative import, now runs

### Fixed

- `python -m core.kernel`, the documented quick start, failed with "No module
  named core.kernel.__main__". A data directory it cannot use now gives
  `Cannot start:` and exit status 2. An empty `NGARI_DATA_DIR` counts as unset
- SIGTERM, which systemd sends, never ran `stop()`, and Ctrl+C before the
  run loop skipped it and ended in a traceback. Both now shut down through
  `stop()` and exit 0, and a second signal does not cut the shutdown short
- `create_task` and `register_node` always failed (an enum is not JSON
  serializable) and left a truncated `tasks.json` or `fleet.json` that
  stopped every later start. A result that is not JSON is stored as text
- State files were written over in place, and one cut short by a crash
  stopped every later start. Each is written to a temporary file, synced and
  renamed, and an unreadable one is renamed `<name>.corrupt-<UTC time>`
- A twin, UI layout or behavior record with fields of the wrong type was
  saved on import, and then every later update, rendering or start raised.
  Such input is refused, and `import_layout` returns `False` for it
- `register_agent` minted a new id on every call, so each kernel start added
  six more agents to the registry. Registering an existing name now returns
  its id and keeps its state and memory
- Inter-agent messages: two on one topic in the same second overwrote each
  other, and `get_messages("alerts")` also returned `alerts_low`. Each has
  its own file, topics match exactly, and each subscriber gets its own copy
- `TaskPriority`, `SyncMode` and `AgentStateEnum` members are accepted from
  either import path of their modules. An agent set to `INITIALIZING`
  through `core.kernel.agent_runtime` was never started by `start()`
- `store_encrypted` wrote over the old file in place, so a crash mid-write
  could lose the old value; it now writes a synced temporary file and
  renames it. A `delete()` cut short leaves the old value or nothing
- Two kernels starting at once on a new data directory could end up with
  different master keys, and a crash during creation could leave an empty
  `master.key`. The key file is now linked into place complete or not at all
- An empty, cut-short or non-object `telemetry_config.json` stopped the data
  plane from starting. It is renamed aside and replaced with telemetry off,
  and rewrites go through a synced temporary file
- An audit log ending in part of a line or in zero bytes, as a crash or
  power loss leaves, made its readers raise. The next append moves those
  bytes to a file beside the log and records `audit_tail_set_aside`
- `get_audit_log` and `get_sync_history` read the whole log for a few
  entries. Both stream, and a limit of 0 returns nothing. `get_sync_history`
  skips a line cut short or not UTF-8, where it raised
- `uptime_seconds` in `get_status()` counted from construction on the wall
  clock and kept counting after `stop()`. It and the sandbox's
  `elapsed_seconds` use a monotonic clock; uptime is 0 while stopped
- Every sandboxed run failed on x86_64 with "execvp python3: No such file or
  directory" because `/lib64` was not bound. Output that is not UTF-8 no
  longer discards a run's result
- The sandbox rewrote `eval(`, `exec(`, `open(` and `compile(` as text, so
  `re.compile(...)` and `gzip.open(...)` failed while `f = open` went
  through. Only the names are renamed, and calling one raises PermissionError
- `get_capabilities()` reported isolation whenever `bwrap` was on PATH; it
  now runs bubblewrap and a filter and reports `bwrap_probe` and
  `seccomp_probe`. `get_sandbox(timeout=...)` ignored a later timeout
- `generate`, `chat` and `list_models` raised when an engine answered 200
  with a body of another shape or nested too deep. They return the empty
  answer of a failed call, and bad `list_models` entries are skipped
- A tool call written in a model's prose was dropped when a string argument
  held a brace, and calls parsed together shared an id. Calls are read with
  a JSON decoder and ids are random
- A tool dispatcher that fails, or a reply the tool loop cannot read, ends
  the loop with the history of the calls that ran. The manager used to
  report "No available inference engine"
- `InferenceEngineManager` sent llama.cpp the model name as the prompt, sent
  a vLLM tool conversation to Ollama without saying so, and passed `chat`
  options an engine does not take. The last two raise `ValueError`
- A Raspberry Pi or other ARM board was reported as x86_64. The device-tree
  model identifies the board, and an AGX Thor is a Thor
- CPU utilisation read 0% with BusyBox `top` or a decimal-comma locale, and
  the x86 GPU name was wrong when lspci prints a PCI domain. Two thermal
  zones of one type overwrote each other; the second is `<type> (<zone>)`
- Jetson GPU utilisation and power always read 0: tegrastats output was
  discarded and `jtop --json` does not exist. One tegrastats line is read,
  power also from `POM_5V_IN`, and GPU memory is the board's, not 64 GB
- Adapting a generative UI layout to one user's habits reordered the shared
  stored layout for every later user. Adaptation works on a copy
- `LICENSE` holds the full Apache 2.0 text. Documentation and the compliance
  report said AES-256; Fernet uses AES-128-CBC with HMAC-SHA256. `delete()`
  is documented as a best-effort overwrite, not a secure delete

### Security

- In v0.1.0 each audit entry was hashed on its own, so entries could be
  edited, removed or reordered without detection. The log is now a hash
  chain keyed with HMAC-SHA256, checked by `audit verify` and against anchors
- In v0.1.0 the seccomp filter used aarch64 system-call numbers on every
  architecture and had no architecture check, so on x86_64 it blocked the
  wrong calls and let ptrace, bpf and kexec through
- Seccomp numbers now come from each architecture's headers (x86_64 and
  aarch64); other architectures get no filter, as `get_capabilities()`
  reports. Every filter checks the ABI first and refuses x32 calls
- Agent code ran with no seccomp filter by default. It now runs under
  `restricted` unless the caller names another profile, and an unknown
  `seccomp_level` raises `ValueError` instead of running unfiltered
- A seccomp filter that could not be installed was logged and the agent code
  ran anyway. The run now stops before agent code starts, and the result
  says `seccomp_not_installed`
- Under `restricted`, agent code could create a user namespace and hold
  every capability in it. `unshare`, the mount calls, `keyctl`,
  `request_key`, `memfd_create` and `clone` with a namespace flag are refused
- The sandbox bound all of `/etc` and `/opt` and shared the caller's
  terminal, standard input and session keyring. Of `/etc` only `ld.so.cache`
  and `localtime` are bound, `/opt` is not, and a run has its own session
- A sandboxed run had no resource bounds. Output is capped while it is read,
  writable mounts have a size (bubblewrap 0.7.0 or later), and each run has
  memory, file size, process and open file limits (`docs/SANDBOX.md`)
- Without bubblewrap, a timeout killed only the first process and agent code
  could import from the host's `/tmp`. A timeout now kills every process the
  run started, and the run has a private working directory
- Key names, generative UI ids and message topics were used as file names
  unchecked, so `../name` reached files outside `encrypted/`, `ui/` and
  `comm/`. Names that are empty or hold `/` or NUL are refused
- Generative UI HTML rendering put layout text into the page unescaped, so
  an imported layout could inject script. Every value is HTML-escaped, and
  agent-supplied text is escaped in log lines
- `chat_with_tools` dispatched any JSON object with a `"name"` key in a
  model reply as a tool call, declared or not. Only declared tools are
  dispatched, at most `max_tool_calls` (16 by default) over all rounds
- The inference clients followed HTTP redirects and sent loopback calls
  through an environment proxy, either of which could carry a prompt to
  another host. Redirects are not followed and loopback calls go direct
- `master.key` was written with the default mode and tightened afterwards,
  and the data directories were created 0755, stored files 0644. The key is
  created 0600, and the rest is owner-only (see Changed)
- The compliance report returned `data_sovereignty: enforced` and
  `external_telemetry: False` as constants. Both are computed at call time
  from the audit check, the key provider and the telemetry setting
- certifi 2026.10.23 (from 2026.7.22, PYSEC-2026-4320) and urllib3 2.8.0
  (from 2.7.0, PYSEC-2026-4175, -4176 and -4177); pip-audit runs on both
  locks in CI. soupsieve 2.9.1, open to four advisories, is not installed

## [0.1.0] - 2026-08-23

These notes first listed "RBAC at kernel level". v0.1.0 has no access
control; operator roles are added after it (see 0.2.0).

### Added

- Initial public release (Apache-2.0)
- Minimal auditable kernel for air-gapped autonomous edge AI agents:
  inference orchestration (Ollama, llama.cpp, vLLM), sovereign-by-default
  operation with zero cloud dependency
- Sandbox isolation: bubblewrap (bwrap) and seccomp modules
- SPDX 2.3 Software Bill of Materials (`sbom/ns-bos-kernel.spdx.json`)
  with generation script (`scripts/sbom.py`)
- Security posture (`SECURITY.md`), threat model (`THREAT_MODEL.md`),
  architecture documentation (`ARCHITECTURE.md`)
- Contributor guide (`core/kernel/CONTRIBUTING.md`)
- CI workflow, gitleaks secret scanning, pre-commit hooks
- Test suite: smoke, sandbox, and SBOM tests
- Production support: Jetson Orin Nano/Super and AGX Orin (aarch64)
- Beta support: Raspberry Pi 5 (aarch64) and x86_64 Linux
