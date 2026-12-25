# Console API

The kernel offers a read-only API to the management console on a Unix
socket. The console process is a separate program under its own user; it
shows the pages to a browser and asks the kernel for what they hold. The
kernel does not believe the console about anything a card signs. It believes
it about one thing: which enrolled operator is logged in. This page covers
the socket, who may connect, how a session is made and ended, the methods, the
refusals and the entries. It claims no compliance and no FIPS validation.

The socket is a Unix socket. The kernel's process listens on no TCP or UDP
port; its outbound connections are to an audit export receiver on loopback,
and to an inference engine, on loopback only in air-gap mode. Nothing here
changes that
(`SECURITY.md`).

## When it is on

It is off unless the settings in force say the console is enabled
(`CHANGE_REQUESTS.md`). No environment variable turns it on. While they say
enabled, the kernel builds the socket at its start and at the next tick after
a change; when they say disabled, the next tick ends the socket and every
session. The console process itself is not part of the kernel and is not
described here.

`ns-bos console disable` turns the console off and clears the test login with
the kernel stopped or running, under the lock the kernel takes, and needs an
admin's card where the card gate is on. It reads the card's tries before it asks
for the PIN, refuses a blocked PIN and a card on its final try or with two
tries or fewer, and takes `--final-try-ok`, which sends the PIN once to a card
that is not blocked. It writes `console_emergency_disabled`, one of the entries
the command line writes without the audit key.

A socket that cannot be built does not stop the kernel. The kernel logs the
reason, writes one `console_refused` entry for it, and tries again every 60
seconds while the settings say enabled.

## Files and modes

| Path | Owner and group | Mode |
|------|-----------------|------|
| `$NGARI_CONSOLE_RUN_DIR` (default `/run/ns-bos/console`) | the kernel's user, `$NGARI_CONSOLE_GROUP` | 0710 |
| `kernel.sock` in it | the kernel's user, `$NGARI_CONSOLE_GROUP` | 0660 |

`NGARI_CONSOLE_GROUP` is a group name or number. It has no default: with none
set, or a name or number that is no group, the socket is not built.

The default directory is outside the data directory; no check enforces that
for another. Every directory above it must be owned by the kernel's user or
root, reached without a link, and not writable by the group or others; a sticky
directory that others can write (the temporary directory) passes. Each of them
is held as a path descriptor, so the kernel's user needs only the search
permission on it (mode 0711 passes), and the last directory is opened for
reading. The last directory is made with its group and mode when it is not
there. One that is there must already be the kernel's own, in that
group, with mode 0710, and is changed in no way. A socket left by a kernel that
was killed is removed only when it is a socket of the kernel's user and a
connection to it is refused. The directory is refused when it is under `/usr`,
`/lib`, `/lib64`, `/bin` or `/sbin`, which agent code can see.

| Reason | What does not check |
|--------|---------------------|
| `group unset` | `NGARI_CONSOLE_GROUP` is empty |
| `group unknown` | The group is not one, or its number is over 4294967294 |
| `directory unusable` | The run directory is not an absolute path of at most 512 characters without `.` or `..`, a directory above it is a link or cannot be opened, or it cannot be made |
| `directory owner` | A directory above, or the run directory, belongs to another user |
| `directory mode` | A directory above can be written by the group or others, or the run directory is not mode 0710 in the group |
| `directory in the sandbox` | The run directory is under a path the sandbox binds |
| `socket path taken`, `socket in use`, `socket unusable`, `socket mode` | As for the API service (`API_SERVICE.md`), with mode 0660 and the group |
| the `policy` reasons | As for the API service |

## Who may connect

For each connection the kernel reads the peer's process id and user id from
the operating system (`SO_PEERCRED`) before it reads a byte of the request. A
peer with no credentials, or a uid that does not hold the group `console` in
`api_policy.json`, is turned away with `{"ok": false, "error": "refused"}`
and no reason, and the refusal is counted. The group `console` is refused
for uid 0 and for the kernel's own uid (`policy console uid`), and a uid that
holds it may hold no other group (`policy console groups`): a console under
either uid would be the kernel, and one with other groups would reach their
methods. The group holds no method of the API service, and no group of the API
service holds a method of this socket.

With no policy file nobody reaches the console socket. A policy file replaces
the API service's default, so a site that also runs the API service lists the
kernel's own uid in it too. The file is read once, when the socket is built.

The service answers with 4 worker threads and queues 16 connections; one more
is answered `busy` at once. Each connection carries one call, in the framing
of the API service (`API_SERVICE.md`), and a request has 5 seconds to arrive.

The console process says `console_hello` first. The kernel keeps its process
id: a call from another process of that uid is refused `not hello` until that
process says hello, and a new hello ends the sessions of the old process.
The kernel knows a console process by its process id, its user and the
process's start time read from `/proc`. A hello from the same process id and
user with another start time is a new process (a console that starts again with
a process id the old one had): it is recorded, and the sessions of the old
process end. A start time that cannot be read is no evidence of a new process:
the kernel keeps the one it stored, fills it in when it had none, and with a
`/proc` that is hidden it goes by process id and user alone.

The hello may carry `asset_manifest_sha256`, the SHA-256 of the web UI's
`asset-manifest.json`, as 64 lowercase hex digits; any other value is a bad
request. The kernel writes it into the `console_started` entry. It is recorded
under the audit MAC and is not checked: no setting names it. The reply's
`asset_manifest_sha256` is the kernel's pin for the manifest, null until a
signed setting exists, and the reply gives what was recorded for the running
process under its own key, `asset_manifest_sha256_recorded` (null when the
process sent none).

## Sessions

`session_open` takes the operator's certificate as base64 DER, the source
address, the TLS version and cipher the console saw, and the SHA-256 of the
banner the operator accepted, and optionally `replaces`, the id of a session the
new one takes the place of (below). The kernel never takes a fingerprint, a user or a
role from the console: it hashes the bytes itself, and the certificate must be
exactly one certificate with nothing after it. It then checks, in this order,
and the first that fails is the reason:

1. the kernel is not held (`held`), and the console is enabled and has a
   banner (`console off`);
2. the source is an address: loopback with an empty allowlist, otherwise in the
   allowlist (`source`); the banner hash is the banner's (else `bad request`);
   the certificate is exactly one certificate (else `not enrolled`);
3. the opens are inside their limits (`rate`);
4. the clock is not before the floor (`clock`);
5. the certificate is pinned in `operators/` (`not enrolled`) and named
   (`not named`);
6. it is inside its dates (`certificate dates`) and its key is accepted
   (`weak key`);
7. it chains to a trusted CA and no held CRL names it, and the CRLs are fresh
   (`chain`, `revoked`, `revocation stale`, `revocation missing`;
   `CONSOLE_TRUST.md`);
8. the operator is not idle past `NGARI_OPERATOR_IDLE_DAYS` (`idle operator`);
9. the log shows their card proved to hold its key, and an identity or an
   `admin` grant made after the first console version has its two-admin record
   (`enrolment unchecked`);
10. the version in force gives them a console role (`no console role`);
11. `replaces`, when given, names no live session of the same factor that is
    another user's, and no card session of the same user on another
    certificate (`replace refused`);
12. there is room: 2 sessions for the operator and 8 in all by default, from
    the settings, with the session `replaces` names counted as gone (`busy`);
13. the entry `console_session_opened` is written (`not recorded`).

`replaces` lets one login take the place of an earlier session of the same
operator, so that a refused login ends nothing. It is a session id of 64
lower-case hex digits (anything else is `bad request`). The old session is
ended only after every check above has passed, in the same step in which the
new session is added, under the lock that serialises opens: no reader of the
session table sees both sessions or neither, and a cap of 1 for the operator
still lets the operator replace their own session. The old session is
recorded as closed with the reason `superseded` and `superseded_by`, the new
session's tag. The rule for what may be replaced is the same operator: a card
login replaces a card session of the same certificate (SHA-256 of the bytes)
or a test login session of the same user, and a test login replaces a test
login session of the same user or a card session of the same user whose
certificate the connection presented. `test_login` carries that certificate as
`cert_sha256`, the SHA-256 of the certificate the connection presented or `-`
when it presented none (64 lower-case hex digits or `-`, else `bad request`; an
absent argument is `-`), and the kernel supersedes a card session from a test
login only when it equals that session's fingerprint. A card session that it
does not equal is ignored, as another user's session of the other factor is:
it stays open and nothing is recorded. A `replaces` that names no
live session (it ended, it never existed, or it is the id of a session
already replaced) is ignored: the login goes ahead or is refused exactly as
it would without it, and nothing is recorded about the id. A `replaces` that
names a live session of another user is ignored when that session is of the
other factor, because the console cannot know a card's user before the call:
the session stays open and is not recorded as closed, and it ends by its own
limits. It is refused `replace refused`, and the refusal is recorded as any
other refused login, when the session is of the same factor and another user,
or a card session of the same user on another certificate; the named session
is left as it is. A session that is open but that the next call or the sweep
would end (it ran out, its console process is gone, its card fails
the identity, trust and role checks, or its test login is off or is another
one) is ended with that reason and not replaced, whoever it belongs to, so it
does not count against the caps. A refused login leaves a live named session
untouched. The opened entry names the session it replaces as `supersedes`.

The session id is 32 random bytes as 64 hex digits, from the generator the
kernel uses for keys (`FIPS.md`). Only its first 16 digits are ever in an
entry or a log line.

A session is checked again at every call. The identity, trust, enrolment and
role are read again through a cache of 2 seconds for each session, and the
cache ends at once when the version in force, the CA bundle, a CRL,
`roles.json` or an operator's file changes. A role removed, a certificate
revoked or an operator unpinned therefore ends the session at its next call.

| Rule | Value | Where it comes from |
|------|-------|---------------------|
| Idle time | 300 seconds | `console.session` setting, 30 to 900 |
| Absolute lifetime | 8 hours | `console.session` setting, 300 seconds to 24 hours |
| Idle warning | the last 60 seconds | fixed |
| Sessions for one operator, in all | 2, 8 | `console.session` settings |

A call is an action that resets the idle time unless it carries `poll`: true,
which a background refresh sends. `session_activity` resets it and does
nothing else. The settings in force are read at each call, so a lower idle time
applies to a session that is open. A session ends with one of these reasons in
its `console_session_closed` entry: `logout`, `certificate changed` or
`console exit` (the console says these), `superseded` (the kernel's, when a
login that passed its checks named the session in `replaces`), `idle` or
`lifetime` (the time), `role` (the console role was removed), `test login off`
(the test login ended or was switched off), `kernel stop`,
`console exit` when the
process that opened it is replaced, or the reason the check that ended it gave
(`revoked`, `revocation stale`, `revocation missing`, `chain`,
`certificate dates`, `weak key`, `not enrolled`, `not named`,
`enrolment unchecked`, `idle operator`). Idle time and lifetime are counted on
the clock that keeps running while the machine is suspended
(`CLOCK_BOOTTIME`). Sessions live in memory and end when the kernel stops.

## Methods

A method not in this table cannot be called (`unknown method`). None of them
changes governed state: settings, roles, trust and the change engine's files
are written only by the command line. The methods that change anything change
a session or a job. No method takes a signature or a confirm. The one PIN the
API takes is the test login's, in `test_login` (below).

| Method | Least role | What it gives |
|--------|------------|---------------|
| `console_hello` | the console process | the settings the console needs, and the CA and CRL certificates |
| `console_banner` | the console process | the consent text, its SHA-256 and the marking |
| `session_open` | the console process | a session, which may take the place of one of the same certificate (`replaces`) |
| `test_login` | the console process | a read-only session on a test PIN, while a test login is on, which may take the place of one of the same user (`replaces`) |
| `session_close`, `session_activity` | `session` | nothing, or the idle numbers |
| `overview` | `console-viewer` | the kernel (version, node id), agents, trips, requests, pending confirm, posture counts (pass, fail, unverified and not applicable) of the last report (`available: false` when none), audit state, rotation, air gap, FIPS probe, console sessions, CRL hours left and this operator's last five sessions |
| `agents`, `agent` | `console-viewer` | each agent's manifest state and facts, sponsor, type, tools, models, limits, suspension and budget used today |
| `approvals` | `console-viewer` | open trips with their figures, pending agent requests, the change requests by state and each pending change with its digest |
| `audit_page` | `console-viewer` | a page of the audit log |
| `audit_state` | `console-viewer` | the last verification of the log |
| `audit_verify_start` | `console-operator` | starts a verification of the log |
| `posture` | `console-viewer` | the last posture report with its `age_seconds` and `stale` (older than 10 minutes), or `available: false` when none was run. Each check carries `related_requirements`, the same list `posture --json` gives (`POSTURE.md`) |
| `posture_run` | `console-operator` | builds a new posture report, at most once a minute; no other call builds one |
| `people` | `console-viewer` | operators and their enrolment checks (each pin and card check with `counts`, whether the kernel counts the line, and for each its `proof`: `verifies`, `does not verify`, `none`, `none, and one is required` or `not judged`, a line the kernel does not read), roles, key provider and rotation |
| `models`, `aibom` | `console-viewer` | the models, the budgets and the AI-BOM, kept 60 seconds |
| `evidence` | `console-operator` | the node id, the AI-BOM, the last posture report, audit anchor and settings, with the SHA-256 of what was returned; refused `posture stale` unless a report younger than 10 minutes exists |
| `settings` | `console-viewer` | the settings in force, the CAs, the CRLs and the versions applied |
| `sessions` | `admin` | the open sessions: user, source, opened, last call, factor |
| `change_confirm_code` | `session` | the confirm code of the change pending confirm, to those who may confirm it |

### Fields of `overview`, `agents` and `approvals`

Every value below is read for the call from the records the kernel itself
acts on. A value that cannot be read is `null`, and `unread` names the reason
beside it as a short word, never text from an exception or a path. The values
that are text from a record are the requester's `summary`, the `sponsor` of a
manifest that checks with the `detail` that goes with it, and the `name` of an
agent, which a registry may hold as any text. Every console role reads all of
it, and reading it changes nothing.

`overview.kernel` holds `running`, `uptime_seconds`, `agent_enforcement`
(`monitor` or `enforce`), `retention_days`, `version`, the kernel's own version,
and `node`, the
32 hex digits of this device's node id (`CHANGE_REQUESTS.md`). The node id is
here and not in `console_hello` because the hello is answered before any
operator has a session, and the id is shown only to one. `unread` is `{}`, or
names `version` (`unavailable`) or `node` (`none` when the device has no node
id yet, `unreadable` when `node.json` does not read).

`agents` gives `readable` (whether the registry read) and the list `agents`;
`agent` gives one item, and a name that is no agent's is `bad request`. Each
item holds `name`, `registered`, `manifest` (`checks` or `does not check`),
`paused` (the trip that pauses it) and `budget_used_today`, and, for each agent,
`manifest_sha256`, `signed_at`,
`not_after`, `agent_type`, `tools`, `sponsor`, `models`, `limits` and `detail` from the facts
one `check_agent` returns for a manifest that checks now, and `suspended` from the agent's
suspension record: `true` for any file there, as the kernel treats it, `false`
for none. When the manifest does not check, `manifest_sha256`, `signed_at`,
`not_after`, `agent_type`, `tools`, `sponsor`, `models` and `limits` are `null`,
`detail` is the reason word alone, and `unread` holds the check's reason for each
(`suspended`, `paused`, `missing`, `signature`, `expired`, `not pinned` and the
others `check_agent` gives). `changed` is the reason when the listing and the
read disagreed about whether it checks, or about its type, tools, sponsor,
models or limits. A name that
cannot be an agent's gives `suspended` as `null` with `malformed`, and one whose
suspension record cannot be looked at gives `unreadable`. The file's own claims
are never given as facts.

`approvals.trips` gives, for each open trip, `trip`, `agent`, `reason`,
`since`, `limit`, `count`, `value` and `task` from its pause record, the record
a release is made from. A record that does not have the form the kernel writes
(the fields, their types, the limit that belongs to the reason, a task id in the
form the kernel writes, a time) gives `null` for all of those but `trip`, which
is `null` when the record names none, and `agent`, which is kept; `unread`
names `malformed` for each.

`approvals.pending_changes` lists the requests not yet closed: those
in the pending folder that the log does not show consumed and that have no file
among the applied ones, and that no withdraw mark closes (the file `changes
withdraw` leaves, named by the id alone, for a request that does not reduce
exposure; one that does is withdrawn by signatures and is closed when the kernel
records it). At most 200 are listed, those that read before those that do not;
to tell them apart at most 400 names and 4 MiB of files are read, a file that
does not start the way a request does is not read whole, and the names after
that follow unread. `approvals.pending_omitted` counts the rest, and is `null`
when `changes` could not be read. `changes.pending` lists the same
ids from a build kept separately, so for up to 5 seconds the two can differ. Each
has `id`, `change_sha256` (the digest the command line prints last before it
asks for a PIN), `class`, `expires_at`, `derived` (`dangerous`, `approvals` and
`reduces_exposure`, as the kernel derives them), `summary` (the requester's
words, not the kernel's), `summary_ascii` (the same words as the command line
prints them, with every control and non-ASCII character escaped) and
`signatures`. Show the escaped form where the words could mislead.

The request is read with the command line's own checks, under the audit key,
from one scan of the log: its form, its id, that it is not consumed or
withdrawn, not expired, for this node, on the version in force (its number and
its base digest), not understating what the kernel derives, and with the
preview the kernel recomputes. A request that fails one is listed with its
`id` and every other value `null`, and `unread` gives the reason for each: `not
found`, `digest` (the stored request is not the canonical form of the request
with that id), `consumed`, `withdrawn`, `held`, `expired`, `node`, `stale`,
`understated`, `preview`, `timer`, `ops` (the operations do not apply),
`malformed` or `unreadable`.

`signatures` has, for each requester or approver signature file, `role`, `user`,
`signature_verifies` and `reason`. `signature_verifies` is true when the file
names this request's digest, the operator is named, the operator's certificate is
pinned, and the card signature checks against that pinned certificate. Otherwise
it is false and `reason` is `digest`, `not named`, `not pinned` or `signature`.
It does not check the certificate's chain, dates, key strength or revocation,
the pinning record, the card checks, the role, the window or the two persons:
the kernel checks all of those when the change is applied, so a true value is
not a statement that the change will apply. A signature file that is not a
record gives `signatures` as `null` with `signature`, and signatures that could
not be judged give `unreadable`.

The list is kept 5 seconds. A build that another call is making, with none
kept, is refused `busy`, as for the other kept lists; a build that fails gives
`{"error": "unreadable"}` in place of the list, as the other parts of the reply
do.

`console-operator` and `console-approver` include the reads of
`console-viewer`. `admin` is a role of `roles.json`, read at each call, and a
session needs a console role too. A role short of the method's is `role`.

`change_confirm_code` shows the code while the change is pending confirm and
confirms nothing: a confirm is a card signature written by the command line.
It is the only place the kernel's memory of the code leaves the change engine.
It is given on a card session to the user whom the confirm check would accept,
by the same rule and the same reading of the files: a user whose person is the
requester's person and who holds the role of the change's class in
`roles.json` (`admin`), or a signing approver of the change who holds
`console-approver` in the version the change makes. The card of the session
must be the one the engine verifies a confirm against (the fingerprint named
for the user), inside its dates with an accepted key, and the engine's signer
checks (trust, idle limit, pinning record) must pass. A drafter who holds only
`console-approver`, an approver without that role and a user who signed
nothing are refused `role`; so is a test login session.
The method asks for no console role beyond the session: the rule decides, so a
requester's person who holds `admin` in `roles.json` and only `console-viewer`
here may read the code, as they may confirm at the command line.

`posture_run` builds the report inside the kernel's process, with the
kernel's own environment and its own start record, taken by its hash, so the
key provider and the air gap read as `posture --pid` of this kernel reads them
(`POSTURE.md`).

`audit_verify_start` runs one verification at a time (`busy`) and at most one
in 10 minutes (`rate`), on a thread of its own, and writes
`console_audit_verified`. It reads the log up to the end of the last whole
entry that it found when it began, through the descriptor that found it, and
holds no lock on the log while it reads: the log is append-only, so an append
never waits for it. Entries added during the check are not part of it. It checks
each entry's hash, the chain and each MAC, and no anchor or checkpoint; bytes
after the last whole entry that are not an entry are a problem
(`unreadable entry`), as `audit verify` finds them.

No method holds the kernel's call lock for more than a second: a read of the
runtime's memory that cannot get it in a second is `busy`. The service writes
its entries without that lock, and the readers of the log (a page, a tail, a
verification, and the last-seen times of operators) hold the log's shared lock only for the moment it takes to find
the end of the last whole entry, then read to that end with no lock held. An
append therefore waits for no reader, and no append holds up a call of the
kernel. One page scan runs at a time; another `audit_page` is `busy`.

Once the caches are warm, the cost of a call does not grow with the log. When
the socket is built, a thread reads the log once for each reader the calls use
(a log of 183 MiB takes seconds), and every call is `busy` until it is done.
The settings, the enrolment
checks, the last-seen times of operators and the clock floor are each read from
where the previous call stopped, and the lines added since are parsed once. The
people page and the operator's last sessions are kept 5 seconds (the last sessions are null, not available, when the page scan is busy and none was kept). An audit page
and a tail stop reading once they have read 8 MiB, and a tail checks the MAC of only the entries it
returns. A verification reads the whole log without holding a lock on it. A posture run
takes the audit log's soundness from the kernel's own incremental check, which
re-hashes the bytes the last check covered and checks only the entries added
since, with no lock held, so after the first check (the warm-up thread makes it)
a run costs a hash of the log and no more checking as the log grows. The newest
checkpoint it compares is the signed file beside the log, never a scan of the
log. Each
reader checks again, every 16 calls, that what it read before is unchanged, and
reads from the start when it is not; a cache kept for an audit key that was
replaced is let go.

### The audit page

`audit_page(cursor, limit, action, actor, since, until)` gives `entries`,
`next_cursor`, `scanned` (bytes read) and `size` (the log's size up to its last
whole entry): at most
`limit` entries, `limit` being a whole number from 1 to 200 (default 50), and
at most 512 KiB of JSON. A page call stops reading once it has read 8 MiB of the log, so it reads about that much and the line it ends on; it gives `next_cursor` to go on from, which is
the offset of a line (null at the end of the log). A cursor is `end` or 1 to 15
decimal digits that are the offset of a line start; any other is `bad request`. With cursor `end` it gives
the newest matching entries of the last 8 MiB, oldest first. The filters are
exact: `action` and `actor` are words of at most 128 characters from letters,
digits and `_ . : @ / -`; `since` and `until` are at most 40 characters and
carry a zone, either an offset or a single trailing `Z` or `z` (read as UTC on
every supported Python; a `Z` that follows no digit is refused), and a time
with no zone is `bad request`.

An entry has its stored fields (timestamp, action, actor, resource, details,
hash, prev_hash and the key id) and its offset, never its MAC. It also says
whether it carries a MAC (`keyed`), whether that MAC checks under the kernel's
key (`verified`), and whether it is keyless although its action is not one that
the command line writes without the key (`keyless_unlisted`). The page is not a
verification of the log: the chain is not checked, and `audit_verify_start` is. The details are
scrubbed: a field is replaced by `[withheld]` when a word of its name, split at
every character that is not an ASCII letter or digit, is `pin`, `pins`, `password`,
`passwords`, `passphrase`, `secret`, `secrets`, `cookie`, `csrf`, `token`,
`tokens`, `seed`, `private`, `privkey`, `material`, `code` or `mac`. A string
that holds PEM or looks like a Fernet key is replaced too, and so is a value
nested more than 8 levels deep. A line over 256 KiB, one that is not an entry
and an entry that would take more than 128 KiB of a page are shown as
`{"offset", "withheld"}` with `line too long`, `not an entry` or `too large`.
A tail that a crash cut short is not read.

## The test login

A test login admits one named operator to a read-only session on a PIN alone,
for testing a console on a machine with no card reader. It is off unless the
version in force holds one. It is made by `ns-bos console test-login enable`,
which makes the PIN, shows it once on that terminal and sends it nowhere, and
drafts a `console.test_login` change whose value holds the user, the hours, a
reason, a 16-byte salt, the iteration count and the 32-byte PBKDF2-HMAC-SHA-256
output (`CHANGE_REQUESTS.md`). An admin signs it with a card and the kernel
applies it. The PIN is 16 symbols from a 32-symbol alphabet without I, L, O
and U (80 bits), and the console reads it as typed, with or without hyphens or
spaces.

The version's verifier counts only while the log holds its `change_applied`
entry and a `console_test_login_enabled` entry for the same change, user and
end time. The end time is the time of the apply plus the hours, at most 24,
and no request names it. `test_login(pin, source)`, with the optional `replaces` and `cert_sha256`
above, checks, in this order:

1. a test login is in the settings (`test login off`);
2. the source is exactly `127.0.0.1` or `::1` (`source`): the console process
   passes the address of the accepted connection's peer and never a header
   value, since the kernel takes the source on its word;
2a. the clock is not before the floor (`clock`), as for a card open;
3. at most one attempt in 2 seconds, from any source (`rate`);
4. the bind in force is loopback (`test login off`); the login has not ended
   (`test login expired`), been switched off (`test login off`) or been locked
   (`test login locked`), and its state file is there, reads, and names the
   same change (`test login off`);
5. the failure is counted in `console/test_login_state.json`, written and
   synced, and a count that cannot be written is `not recorded`;
6. the PIN is compared, with `hmac.compare_digest`, against
   PBKDF2-HMAC-SHA-256 with the login's salt and 600,000 iterations (the count
   of operator passphrases); a wrong PIN is `wrong pin`, and a match writes the
   count back to nothing;
7. the user is a named operator whose certificate is pinned and is held to the
   dates, key, chain and revocation checks of a card open (`not named`,
   `not enrolled`, `certificate dates`, `weak key`, `chain`, `revoked`,
   `revocation stale`, `revocation missing`), `replaces`, when given, names no
   live test session of another user (`replace refused`; a card session is
   ignored), there is room
   with the session `replaces` names counted as gone (`busy`); a matched
   PIN that is then refused is written as a `console_test_login` entry with
   `ok` false and the reason; and the entries
   `console_test_login` and `console_session_opened` are written
   (`not recorded`). A wrong PIN, and every other refusal, leaves the session
   `replaces` names as it was; after the checks, the old session is ended as
   `superseded` in the step that adds the new one (`session_open`, above).

Three wrong PINs in a row inside 15 minutes lock the login until a new enable:
the failure is counted before the PIN is compared, so an attempt that is cut
short counts as a failure, and the lock is recorded as
`console_test_login_disabled` with the reason `locked`, which the kernel reads
at start. A state file that is missing, cannot be read or names another change
means the login is off. `ns-bos console test-login disable` sets the off switch
in the state file with no card, and nothing sets it back; the kernel notices at
its next tick.

The session is the named operator's with the role `console-viewer` and nothing
else, whatever console roles or `admin` they hold, and its `factor` is
`pin only`. It cannot call `audit_verify_start`, `posture_run`, `evidence`,
`sessions` or `change_confirm_code`, and no method of the table lets any
session draft, apply, revert, cancel, sign or confirm. It ends, with the reason
`test login off`, when the login ends, is switched off or locked, when the
version in force does not hold it, or when its operator is not a named,
pinned one, or when the clock reads before the floor or its certificate is
revoked. The end is timed on the wall clock and on the clock that keeps
counting through a suspend. The boot clock reading at which it ends is made when
the login is first seen and kept in the state file with the boot id, so a
restart within one boot keeps it and a wall clock set back does not stretch the
login; a wall clock that reads earlier than the enabling entry ends it. Across
a reboot only the wall clock is left. A later deadline written into the state
file never loosens the bound (the lesser of the two is used), and the boot bound
needs a readable `/proc/sys/kernel/random/boot_id`: an id that cannot be read is
never stored or trusted, and the kernel's unit must not use `ProcSubset=pid`.
A test login needs a trusted CA: the command refuses to make one when none is
trusted or the operator's certificate fails the trust check, and the console
holds the operator to the same check at every attempt and call. A timer fires at the end, and every tick
and every attempt check it too.

Every reply of the API carries `test_mode`, true while a test login is on, and
`test_expires_at` when it is. `console_hello`, `console_banner` and `overview`
carry `test_login` and `test_expires_at` too, `settings` says whether it is
on, and the kernel's `get_status()` has a `console` section whose `test_login`
holds `on`, `user` and `expires_at`. A start while a login is on writes a warning line and a
`console_test_login_active` entry. The posture check `console_test_login` fails
while a test login is in force by the log (its enabling entry is there, no entry
turned it off and its end time has not come), and passes once it has ended, been
locked or been switched off (`POSTURE.md`).

## Refusals

A refusal is `{"ok": false, "error": "refused", "reason": R}`. The other words
are those of the API service: `unknown method`, `bad request` (the arguments
are not the method's, and the reply says no more) and `failed` (an error inside
a method, a result over 1 MiB or one JSON cannot hold). A reply holds nothing
from a request, a file or an exception.

| Reason | Meaning |
|--------|---------|
| `console off` | the settings say disabled, hold no banner, or do not read |
| `not hello` | the caller's process has not said hello |
| `no session`, `session ended` | the session id is unknown, or was a session that ended |
| `role` | the session's roles are short of the method's |
| `not enrolled`, `not named`, `no console role`, `enrolment unchecked`, `idle operator` | the operator, as in the order above |
| `revoked`, `revocation stale`, `revocation missing`, `chain`, `certificate dates`, `weak key` | the certificate, as above |
| `clock` | the clock reads before the floor (`CONSOLE_TRUST.md`) |
| `source` | the source is not an address the console may serve |
| `busy` | a limit: sessions, the queue, the call lock, a running verification |
| `replace refused` | `replaces` names a live session of the same factor that is another user's, or, for a card login, a card session of the same user on another certificate; a session of the other factor is ignored |
| `rate` | too soon: more than 5 opens for one enrolled certificate or 30 for all enrolled ones in a minute (certificates that are not enrolled have their own limits, 5 each and 30 in all, so a flood of them takes nothing from an enrolled operator), more than 6 hellos from new processes in a minute, a second export in a minute for a session, a verification inside 10 minutes of the last, a posture run inside a minute of the last, a test login attempt inside 2 seconds of the last |
| `not recorded` | an entry the call needs, or an earlier flush, could not be written |
| `held` | a revert is waiting for its entry: every call is refused |
| `bind mismatch` | the console says it listens elsewhere than the settings say |
| `posture stale` | `evidence` was asked for and no posture report younger than 10 minutes exists: run `posture_run` first |
| `test login off`, `test login expired`, `test login locked`, `wrong pin` | the test login: it is not on, it ended, it is locked, or the PIN is wrong |
| `not pending`, `superseded`, `window`, `signed`, `withdrawn` | `not pending` is given by `change_confirm_code` for a change that is not the one pending confirm; `superseded` is a reason a session closes with and no call is refused with it; no method gives `window`, `signed` or `withdrawn` |

## What is recorded

The kernel writes these entries with its audit key (`AUDIT_LOG.md`). None is
written by the command line, so none is in the set of keyless actions.

- `console_session_opened` and `console_session_closed`: one each for every
  session.
- `console_export`: one for every `evidence`, with `what`, `sha256` and `via`.
  The digest is of the result without its `sha256` field, written as JSON with
  sorted keys, no spaces after `,` or `:` and non-ASCII characters escaped.
  From the downloaded file (`{"ok", "result", "test_mode"}`) it is recomputed
  with
  `python3 -c 'import json,hashlib,sys; r=json.load(open(sys.argv[1],encoding="utf-8"))["result"]; d=r.pop("sha256"); print(d == hashlib.sha256(json.dumps(r,sort_keys=True,separators=(",",":")).encode()).hexdigest())' evidence-NODE-STAMP.json`
  and is the one the entry holds.
- Reads: a call to a method that needs a session, other than `session_close`
  and `session_activity`, is counted for its session, and one
  `console_reads` entry per session per minute holds the counts by method. The
  minute opens at the session's first read in it. The reads of a session are
  written before its `console_session_closed`.
- Refusals: counted for each reason, source and fingerprint, and written once
  a minute as `console_session_refused`. At most 256 different ones are held in
  a window; more are counted under their reason alone.
- `console_refused`: connections turned away (uid, credentials, queue, a call
  that was not a request), a call whose request or arguments are not the
  method's (`bad request`), a hello whose bind is not the signed one
  (`bind mismatch`), folded the same way, and a socket that could not be built.
  A call to an unknown method is recorded nowhere.
- `console_started`, `console_stopped`, `console_audit_verified`.
- The test login: `console_test_login_enabled` (written by the change engine
  with the change's `change_applied`: the change, the end time, the hours and
  the reason), `console_test_login` (one for an attempt that reached the PIN:
  `ok`, `reason`, `source`, `failures`, `locked`), `console_test_login_disabled`
  (`expired`, `operator`, `locked`, `version` or `console off`, once for each
  login) and `console_test_login_active` (at a start while it is on). An
  attempt refused before the PIN (source, rate, off, expired, locked) is a
  folded `console_session_refused`, so a flood after a lock is one entry a
  minute. Every entry a test session causes carries `factor` `pin only` and
  `via` `console-test`; the others carry `card` and `console`.

Nothing in an entry is a PIN, a confirm code, a cookie, a whole session id,
certificate bytes, a request body beyond the fields named, or error text.

The service fails closed. A session open, an export and a hello whose entry
cannot be written are refused `not recorded`. When a write of any folded entry
or of a close fails, the entry is kept and tried again at every flush (twice a
second, and at each call), and every call that needs a session is refused
`not recorded` until one flush writes everything it holds. A kernel that is
killed loses the reads counted in the last minute. A stop waits at most 5
seconds for the connections it has, closes those still queued, and logs what it
could not write.

## What it does not do

- The kernel believes the console about who is logged in. A console process
  that is taken over can claim any enrolled operator whose certificate it can
  obtain and read what that operator's role reads. It cannot sign, confirm,
  or change settings, roles or trust: nothing here writes them, and the kernel
  checks every identity, role and revocation itself.
- The TLS version is recorded as the console reports it, and no cipher is
  recorded; the kernel cannot see the handshake.
- The policy file is read once, so a uid is added or removed at the next start.
- `console_audit_verified` is written to the log; the audit state of the
  process (`audit_state` and the overview's `audit`) is in memory only: after a
  restart it reads `none` until a verification runs.
- Posture, the AI-BOM and the people page report what the kernel's own
  commands report. The people page gives no count of gateway keys.
- A confirm code is shown to a session of its requester or an approver; a test
  session is never given one.
- A test login is a single factor. It admits whoever holds the PIN and can
  reach the loopback address, which includes any user with an SSH account and
  port forwarding (`sshd`'s `AllowTcpForwarding` is the site's control). The
  kernel cannot tell how strong a PIN made by hand is: `ns-bos changes draft`
  refuses the class so that the command makes it. An administrator with a shell
  as the kernel's user can write a state file or a version; the log's entries
  are what the kernel trusts. The console process's own banner, its second page
  shell and its handling of `test_mode` belong to the console process, which is
  not part of the kernel.
