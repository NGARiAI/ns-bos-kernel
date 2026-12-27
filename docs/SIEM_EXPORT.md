# SIEM export

The audit export sends each audit log entry (`AUDIT_LOG.md`), as an OCSF
1.10.0 event (`AUDIT_EXPORT.md`), in one RFC 5424 syslog message to a
receiver on this machine: a Unix socket, or a TCP port on a loopback
address. A log shipper listening there (rsyslog, Fluent Bit, Vector) can
take it further; the kernel sends nothing off the machine. The export is
optional and off by default: with no target set, nothing runs and nothing
is sent.

    python -m core.kernel audit export target set (--unix PATH | --tcp ADDRESS:PORT) [--hostname NAME] [--pin-file FILE]
    python -m core.kernel audit export show
    python -m core.kernel audit export run [--from-start]
    python -m core.kernel audit export status

Each takes `--data-dir` before `export` (default `$NGARI_DATA_DIR`).

## The target

`audit export target set` names the receiver:

- `--unix PATH`: an absolute path that is a Unix socket now, with no link in
  it. A stream socket gets octet-counted frames; a datagram socket, such as
  `/dev/log`, one message per datagram. The socket must be owned by root or
  the kernel's user, and every directory above it, up to `/`, owned by root
  or the kernel's user and writable by no one else. A directory others can
  write, `/tmp` and `/var/tmp` included although they are sticky, is
  refused with `socket not trusted`: another user could put a socket there
  first, or after the receiver restarts, and get every entry. Put the
  socket under `/run` (as `/run/rsyslog/ns-bos.sock`, made by root) or in a
  directory of the kernel's user, such as one beside the data directory.
- `--tcp ADDRESS:PORT`: an address in 127.0.0.0/8, `[::1]`, or
  `[::ffff:127.x.x.x]` (kept as the IPv4 address), and a port from 1 to
  65535. TCP is plain: there is no TLS in this version. The receiving
  socket must be owned by root or the kernel's user: the export finds it
  in `/proc/net/tcp` or `/proc/net/tcp6` by its address and port, an
  established connection only, and reads its owner's uid. Until a process
  has accepted the connection the table lists it with the inode 0 and the
  uid of the process that made the listening socket, which says nothing
  of who will accept it, so nothing is sent until it is listed as
  accepted, which is waited for half a second at most; the owner is then
  the uid of the process that accepted it, and is read again before each
  message counts as delivered. A receiver owned by another user, or a
  connection to itself, is `socket not trusted`; one that cannot be found
  there or has not accepted within the wait, whoever owns it, is
  `not accepted`. Either way nothing more is
  sent to it. A Unix socket in a directory only its owner can write is
  still the safer target: another process of root or the kernel's user
  could take the port.

Anything else is refused with `target not local`, before the card gate and
with nothing written: a LAN or public address, `0.0.0.0`, `[::]`, an
IPv4-mapped address that is not loopback, a host name (`localhost` too:
nothing is looked up), a short form such as `127.1`, a path that is not a
socket, a link, or a path through a link. `--udp` is refused with `udp
refused`: syslog over UDP has no delivery. `--hostname` sets the HOSTNAME
the messages carry (default this machine's name when it is a host name as
RFC 1123 writes one, else `localhost`); one that is not is refused with
`hostname not valid`.

The command is gated like a key command: with `NGARI_OPERATOR_AUTH=card`
the operator's card signs for `audit export-target`, and with a roles file
the operator needs `admin` (`PIV_CAC.md`). It reads the master key, writes
a keyed `audit_targets_changed` entry with the SHA-256 of the new file and
of the one it replaces, and then replaces
`sovereign/audit/export/target.json` (mode 0600, in a 0700 directory). A
crash between the two leaves a record the file does not match, which the
export refuses until the command is run again.

`audit export show` prints the target, its host name, the file's SHA-256
and whether the last keyed `audit_targets_changed` entry names it. It exits
1 when it does not.

## Running it

`audit export run` is a process of its own, to run as a service under the
kernel's user; the kernel's main process does not start it. It stops on
SIGTERM or SIGINT, after the entry it is sending, and records that. It
holds no key: it reads neither `master.key` nor the keystore.

At start it refuses, records `audit_export_failed` with the reason and
exits 1, when:

- there is no target file (`no target`), or it is not a regular file of
  this user with mode 0600 or stricter, in a directory open to nobody else,
  of at most 4096 bytes and of strict JSON with exactly the fields the
  command writes (`target unreadable`); it is opened without following a
  link or waiting on a pipe;
- the file names a target that is not local (`target not local`, `udp
  refused`), whatever wrote it;
- the last keyed `audit_targets_changed` entry does not name the file's
  SHA-256 (`target not recorded`): a file written or edited by hand, or one
  whose record has no MAC field, is refused;
- the cursor cannot be read (`cursor unreadable`, below), or the log does
  not hold the entry it names (`log does not hold cursor`).

Then it sends every entry after the cursor, one at a time and in log
order, then waits for more; it records `audit_export_started` just before
its first send. The target is checked again before every connection: a
file that does not match its record any more stops it. A socket that
another user owns, or a directory above it that others can write, is
`socket not trusted`: the export sends nothing to it and waits it out as
a failed connect (below). The socket is opened once
without following a link, its owner checked by that descriptor (root or
the kernel's user), and connected to through it, so it cannot be swapped
between the check and the connect: a link put in its place gets no
message and stops the export (`target not local`). On a stream socket the receiving
process must run as root or the kernel's user, as the socket's peer
credentials show (`SO_PEERCRED`), or the connect is `socket not trusted`
and nothing is sent. A datagram socket has no peer
credentials: its owner and directories are checked only. A socket that is
missing, at the start or later, is not a refusal: a receiver that removes
its socket to restart, or one that starts after the export, gets a
`connect failed` and the retries below.

Only one `audit export run` works on a store at a time. It holds a lock on
the directory `sovereign/audit/export` itself for as long as it runs, taken
before anything is recorded; a second one exits 2 with `another export
runs on this store` and writes nothing. The directory must be the kernel
user's, not a link and open to no one else, and still the one at its path
once locked. Before each attempt to send, heartbeat or write the cursor,
and before the failure record is written, the run checks it still is,
and stops (`target unreadable`) when it was renamed or replaced: from
then on it writes nothing more into the directory at that path, and a
second run that locks the new one may start. The run reads and writes the
cursor, the failure record and the target through the descriptor of the
directory it locked, never by its path, so between one check and the next
the old run can still finish the step it is on, in the directory it locked,
and in no other. A run that cannot lock the
export directory locks the audit directory instead, records its stop
(`target unreadable`) under that lock, reads and writes no failure record,
and exits 1. A keyed
`audit_targets_changed` entry written while it runs stops it once that
entry is sent, with `audit_export_stopped`; run it again for the new
target.

`--from-start` sets the cursor aside (as `target.cursor.json.replaced-<time>`)
and sends the whole log again. The receiver gets each entry it has a second
time.

Air-gap mode (`AIR_GAP.md`) does not change any of this. A Unix socket or a
loopback port leaves nothing off the machine, so local targets work with
`NGARI_AIR_GAP` on or off, and no other target works with either.

## The message

One RFC 5424 message per entry:

    <PRI>1 TIMESTAMP HOSTNAME ns-bos-kernel - MSGID - BOM{...OCSF event...}

- PRI is facility 13 (log audit) with a severity from the event's:
  Informational and Unknown 6, Low 5, Medium 4, High 3, Critical 2, Fatal 1.
- TIMESTAMP is the entry's `timestamp`; HOSTNAME the target's host name.
- PROCID and STRUCTURED-DATA are `-`. An SD-ID of the kernel's own would
  need an IANA Private Enterprise Number.
- MSGID is the action when it is 1 to 32 printable ASCII characters, else
  `-`. Every action the kernel writes fits.
- MSG is the UTF-8 BOM, then the event as compact JSON with every
  non-ASCII and control character escaped, so it holds no newline.

The message is a pure function of the entry, its number in the log and the
target's host name; a test pins its bytes. On a stream it is framed by
octet counting (RFC 6587): the length in bytes, a space, the message. The
event is at most 8192 bytes (`AUDIT_EXPORT.md`, Size) and the header at
most 346, so a message is at most 8541 bytes.

While there is nothing new to send, a heartbeat goes every 300 seconds:
MSGID `audit_export_heartbeat`, an Event Log Activity event with activity
Other whose `unmapped.ngari` holds `entries` and `hash`, the number and
hash of the last entry sent. It has no `metadata.uid` and is not written
to the log. A receiver can alert when neither entries nor heartbeats
arrive.

## Delivery

The log is the queue: entries are read from `sovereign_audit.log` itself,
and no copy is kept anywhere else. For each entry the export:

1. reads the log from the cursor under the shared lock, at most 256 KiB at
   a time and only up to the end of its last whole entry;
2. checks, without the lock, that the entry is strict JSON whose `hash` is
   its own and whose `prev_hash` is the hash of the entry before it;
3. sends it, and waits until nothing of it is left in the export's
   socket and, on TCP, nothing in the receiving socket's queue as
   `/proc/net/tcp` shows it. On a Unix stream socket that means the
   receiver has read it, and a receiver that closed its end with it
   unread fails the send. On a Unix datagram socket it means the receiver
   has read it or closed its socket with it unread: the export cannot
   tell the two apart, so a datagram receiver that closes loses at most
   the one datagram it had. On TCP it means the receiving process has
   read it;
4. writes the cursor, `sovereign/audit/export/target.cursor.json` (mode
   0600): the entry's number, hash and the offset after its line, through a
   temporary file that is synced and renamed, then the directory is synced.
   A cursor that cannot be written is `cursor not written` and is waited
   out like a failed send: the entry is not sent again. Nothing is sent in
   a run before its cursor has been written once.

A stop at any of these steps, a power cut or a kill included, leaves the
cursor on the entry before or on this one, never past an entry that was
not sent: delivery is at least once. The next run sends the entry again
when the stop came after the send; each of the two carries the entry's
`hash` as `metadata.uid`, so a receiver drops the second. A test stops,
fails and kills each step and finds every entry in order with at most one
sent twice. A receiver that has not read a message after 10 seconds gets
it again on every attempt, so a slow receiver can get one entry many
times: delivery is at least once, not at most twice.

A message the receiver has read is not one it has kept: a receiver that
fails after reading a message, before it stores it, loses that message,
and only that one, since the next is not sent until it is read. The next
`prev_hash` it gets then names an entry it does not have. The appends of the kernel never wait for the
receiver: the lock is held only for one read, and a slow or dead receiver
holds up only the export. A reader of the log that stops while it holds
the shared lock holds up the appends, as any reader of the log does
(`AUDIT_LOG.md`, Checking it).

A connection that has delivered and then fails, as one does when the
receiver closes it after each message, is made again once with nothing
recorded. When that fails too, or a new connection or its send fails, or
the receiver is not trusted or has not accepted, or the cursor is not
written, the export records one `audit_export_failed` (`connect failed`,
`send failed`, `socket not trusted`, `not accepted` or `cursor not written`)
and tries again after 1 second, then 2, doubling up to 300 seconds. A connect or send that takes more than 10 seconds fails. When the
thing that failed works again, it records one `audit_export_resumed` with
the number of attempts and the time of the failure. The wait goes back to
1 second only after 100 messages, or 60 seconds, with no failure.

Which of these entries are written, with a window of 300 seconds:

| Event | Entries per window | What is guaranteed |
|-------|--------------------|--------------------|
| A retry failure (`connect failed`, `send failed`, `socket not trusted`, `not accepted`, `cursor not written`) | At most one, whatever its reason and whichever run meets it. The 300 seconds are measured on a clock no setting of the wall clock moves, which on Linux goes on through a suspend. Across restarts the record gives the wall clock age of the last one, taken as at least 0 and at most 300 seconds (one dated ahead of the clock, which was put back since, counts as 300), so a run's first one comes at most 300 seconds after it starts, whatever the wall clock does | A failure that lasts is written again on the first retry 300 seconds or more after the last one written; retries are at most 300 seconds apart, so that is between 300 and about 600 seconds after it |
| A final stop (the list below) | At most one, measured as for a retry failure | It is written unless another final stop was written less than 300 seconds before; a retry failure never holds one back |
| `audit_export_resumed` | At most one per `audit_export_failed` of a retry failure | Only after a written failure, once what it stopped (sending, or the cursor) works again; each kind is owed apart. A record that cannot be written after a resumed can owe it again to the next run |
| A failure record that is missing, cannot be read or written, or is not one (a time that is not a number of at least 0 and less than 10^12) | At most one retry failure and one final stop per run | Each run starts afresh: an unusable record never hides a failure, it only loses the window across runs. A record that could not be read now, for want of file descriptors or memory, is left as it is for the next run, with what it owes and counts; one that is not a record (not a private regular file, a link, a pipe, not JSON of its fields) or that any other error stops reading, an I/O error included, is written over at the first change, which a rename puts on other blocks |

Failures not written are counted, and the next `audit_export_failed`
carries the count as `suppressed`. The times of the last retry failure
and final stop written, the count, and whether a resumed is owed are kept
in `sovereign/audit/export/failures.json` (mode 0600, replaced as the
cursor is, never through a link or in a directory open to others): it is
read when a run starts, so the windows hold across runs and restarts.
Each entry is written before the record, so a crash between the two
repeats an entry and never loses one. A receiver that fails every other
message writes two entries at most every 300 seconds.

It stops, records `audit_export_failed` and exits 1, and skips nothing,
when:

- a check at the start fails (above);

- the log does not hold the entry the cursor names, at its offset (`log
  does not hold cursor`): the log was cut back or replaced. A log replaced
  by a copy that still holds it goes on;
- an entry after the cursor does not link or rehash (`chain broken`), is
  one the mapper refuses (`entry not mappable`), or is longer than 16 MiB
  (`entry too large`);
- anything it does not expect goes wrong (`error`).

An unreadable cursor (not a private regular file, not JSON, a field
missing, extra or of the wrong type) is set aside as
`target.cursor.json.unreadable-<time>` and stops the export with `cursor
unreadable`. The next run starts from the first entry.

A run that stops before it connects writes no `audit_export_started` or
`audit_export_stopped`.

The export writes the log only through `append_audit`, with its own
entries, and none per entry sent: `audit_export_started` and
`audit_export_stopped` once a run that connects, and the failure entries
of the table above (`AUDIT_LOG.md`, Export entries). They hold fixed words, counts and times,
never a path, an address or anything from an entry. They are in the log,
so they are sent too. A test with a receiver that closes after every
message writes no failure over 200 messages, and one with a receiver that
fails every other message writes one pair per 300 seconds. The output of
`audit export run` holds fixed words only; `target set` and `show` print
the operator's own paths.

## Status

`audit export status` prints the cursor's entry and hash, the lag (entries
in the log after the cursor), when the last entry was sent, and the reason
of the last `audit_export_failed` the export wrote, with `(resumed since)`
when an `audit_export_resumed` or `audit_export_started` came after it. It
reads no key, sets nothing aside, and exits 1 when the cursor cannot be
read.

## What a receiver can check

Each event's `raw_data` is the stored line: its SHA-256 without `hash`, in
`json.dumps(..., sort_keys=True)` form, is the event's `metadata.uid`, and
each `unmapped.ngari.prev_hash` is the `metadata.uid` of the event before.
So a receiver with every event from the first on can check that it has
each entry once, in order, and as written (`AUDIT_EXPORT.md`).
`audit verify-export` makes these checks (Checking an export, below).

It cannot check the MAC: the audit key never leaves the machine. The
export itself checks only the line its cursor names and each entry after
it: an entry edited before the cursor is sent as it was and not
detected, and the cursor's entry number is taken as written, so a cursor
edited by hand gives the events the wrong `metadata.sequence`
(`KNOWN_LIMITATIONS.md`). `audit verify` checks the whole log. It cannot
see entries not yet sent, which a master key holder can still rewrite. An
event over the size limit has no `raw_data` and cannot be rehashed.

## Checking an export

    python -m core.kernel audit verify-export FILE [--node-key node.pem (--checkpoint FILE ... | --checkpoint-dir DIR)] [--partial] [--require-checkpoint] [--no-anchor] [--hostname NAME]

A passing check of hashes and links alone does not show that an export is
the node's log. Someone who rewrites an entry and recomputes every hash and
link after it needs no key, and the receiver cannot check the MAC. Only a
signed checkpoint, made by the node's TPM and checked against the node's
public key, ties the tail to the node, so an export that no signed
checkpoint covers up to its last entry exits 3 and says `verified, not
anchored`. `--no-anchor` asks for the links-only check and says `links
only`.

`audit verify-export` checks the messages a receiver stored, on the receiver
or on any machine with the kernel's code. It reads FILE, the node's public
key and the checkpoint files named, and nothing else: it holds no audit key,
reads no data directory and sends nothing. Exit status:

- 0 verified: no finding, and the last entry held is covered by a signed
  checkpoint (its own entry, or the entry that records it); or no finding
  with `--no-anchor`;
- 1 findings;
- 2 cannot check;
- 3 verified, not anchored: no finding, and the last entry held is not
  covered by a signed checkpoint.

### The file

The first byte of FILE picks one of three layouts, and the whole file is in
that layout:

- octet-counted frames (RFC 6587): the length, a space and the message, as
  the exporter writes them to a stream socket and as a receiver that stores
  the stream keeps them;
- one syslog message per line, as a receiver that stores each datagram or
  frame on a line keeps them;
- one event per line, the JSON after the BOM, for a shipper that stores only
  that.

A message is what the exporter writes, byte for byte: the header of The
message above, with APP-NAME `ns-bos-kernel`, the BOM and the event as
compact JSON. A shipper that rewrites the header or the event is not
supported; its messages are `syntax` findings. A message is at most 8541
bytes, so a line or frame over that is `oversize`. A frame count the check
cannot follow, or a file that stops inside a frame, is `framing`. A file
with no message that is an entry is `empty`.

### What it checks

For each entry the event carries (`raw_data`, `metadata.uid`,
`metadata.sequence`, `unmapped.ngari.prev_hash`) it recomputes, with the
kernel's own functions and no key:

- the entry's hash from its fields: a mismatch is `edited`;
- the event from the entry, with the mapper, and the header from the event:
  the bytes must be the ones the exporter writes. A difference anywhere,
  such as a severity, a message, a number written as another type, the time
  or the host name, is `fields`. Only the kernel version in the event may
  differ, and it must look like a version. A node that runs a different
  mapping from the checker's gives `fields`. The order of the keys inside
  `raw_data` is not checked, as the hash does not cover it;
- the host name: one for the whole export. The first an event names is the
  one, or `--hostname NAME` fixes it, and an event that names another is
  `fields`. The host name, like `metadata.sequence`, is not covered by the
  entry's hash: it is checked only for being the same everywhere, so an
  export whose every message was changed together passes. The report prints
  it;
- each entry's link to the entry before it, by number: a mismatch is
  `link`. The first entry must link to the start of the log, unless the
  export is `--partial`, which takes the first entry it holds as its start;
- the numbers: those missing are a `gap`, naming each run of them; an entry
  that arrives after a later one is `reordered`, and fills its place; two
  different entries with one number are a `conflict`.

An entry with no `prev_hash` has no link to check and is `unchained`. An
event with no `raw_data`, as one over 8192 bytes has (`AUDIT_EXPORT.md`,
Size), cannot be rehashed and is `unchecked`; its link is still checked.

A duplicate is counted and is not a finding: the exporter sends an entry
again after a stop (Delivery above), and a run from the start sends the log
again. A copy is a duplicate when its hash, its link and its number are the
first copy's; otherwise it is a `conflict`.

### Heartbeats and checkpoints

A heartbeat is the message the exporter sends while it has nothing new. The
check builds it again from the entry number and hash it names and the host
name, and the bytes must be the same, apart from its time (which must match
the header's within a millisecond) and the kernel version; the header must
carry that host name and the heartbeat's MSGID. Anything else is `syntax`.
No entry has the heartbeat's action name: the data plane refuses it, and an
event with a `metadata.uid` is read as an entry.

A heartbeat and an `audit_checkpoint` entry each name an entry number and
its hash. Neither is signed, so they can show a cut or an edit and cannot
clear one. A number past the last entry the export holds is `truncated`; a
hash that is not the held entry's, or an entry the export does not hold, is
`claim`. In a `--partial` export a number before the first entry held is
skipped: the file does not hold that part of the log.

A signed checkpoint is the one anchor the node's TPM vouches for
(`AUDIT_LOG.md`, Signed checkpoints). The export does not carry the signed
file: the `audit_checkpoint` entry names it (its resource) with `entries`,
`tail` and `node`, and the node keeps the file in `audit/checkpoints/`. The
operator copies the files off the machine, and the node's public key once
(`audit node-key`), and gives them here. A checkpoint is never taken on its
own word: `--checkpoint` and `--checkpoint-dir` need `--node-key`, and
`--node-key` needs one of them. Each is checked with the code `audit verify
--anchor` uses:

- a file that is not a checkpoint, or cannot be read safely (a link, a pipe,
  over 4096 bytes), is `bad_checkpoint`;
- one made by another node than the key's is `wrong_node`;
- one whose signature does not check, or that was edited after it was
  signed, is `bad_signature`;
- one for an entry past the end of the export is `truncated`; one for an
  entry the export does not hold, including one before the first entry of a
  `--partial` export, is `not_covered`; one whose `tail` is not that entry's
  hash is `tail_mismatch`.

A checkpoint of entry 0, the empty log, must carry the start-of-log hash and
covers no entry. A checkpoint that matches covers entries up to its own, and
the entry after it too when that entry is the one that records this
checkpoint. The node writes that entry straight after signing, so an export
that ends there is anchored. The entry counts only when all of these hold:
its own hash and link hold; its actor is `system`; its resource is the
checkpoint's file name; its details are exactly the checkpoint's `entries`
(an integer), `tail` and `node`, with no other key but, in an entry made after
the node recorded its checkpoint settings, `interval_minutes` and
`interval_entries` after them, each a whole number from 0 to 1,000,000,000
(an entry made before has neither); its time is no earlier
than the checkpoint's `at` and at most 60 seconds after it, which bounds how
long the node takes between signing and recording; it has the fields, order
and forms the kernel writes: `timestamp`, `action`, `actor`, `resource`,
`details`, `hash`, `prev_hash`, then a `key` where a key store adds one,
then `mac`, in that order and with the details keys in the order `entries`,
`tail`, `node` and, where present, `interval_minutes`, `interval_entries`; a time as `isoformat` writes a UTC time (a six digit
fraction unless it is zero, and the suffix `+00:00`), a `mac` of 64
lowercase hex digits and a `key` of 32.

The recording entry rests on its link and these exact matches, not on the
signature. The check does not and cannot check the MAC, so someone without
the audit key can write an entry that matches all of them: see What the
check shows and what it does not, below, for what that leaves free. The export is
anchored when the last entry held is covered. The report lists the entries
that nothing covers.

`--checkpoint-dir` reads the files whose names begin `checkpoint-` in a
folder, at most 10000, without following a link. `--require-checkpoint` makes
an export whose last entry no checkpoint covers a `no_checkpoint`
finding, so it exits 1.

### The report

    audit verify-export: findings
    records: 123
    entries: 120 held, numbers 1 to 120
    tail: 4db9...
    host: node-1
    duplicates: 2
    heartbeats: 1
    anchor: 1 signed checkpoint(s) match, the latest at entry 100
    not anchored: entries 102 to 120
    finding gap: entries 7 to 9
    finding edited: entry 14
    findings: gap 1, edited 1

The first line is `findings`, `verified`, `verified, not anchored` or
`verified, links only`. The report holds fixed words, numbers, the host name
(only a name RFC 1123 writes) and a hash that matched 64 hex digits, and
nothing else from the file or its name, so a hostile file cannot put a
control character in it. At most 50 findings are listed; the last line
counts every one by word. The words are `edited`, `fields`, `link`, `gap`,
`reordered`, `conflict`, `unchained`, `unchecked`, `syntax`, `framing`,
`oversize`, `empty`, `truncated`, `claim`, `bad_checkpoint`, `wrong_node`,
`bad_signature`, `tail_mismatch`, `not_covered`, `no_checkpoint`,
`keyless_command` and `command_limit`. `keyless_command` is one entry number for each
`operator_pinned`, `operator_card_checked`, `roles_changed` or
`operator_reactivated` entry with no `mac` field that follows, in entry
number order, an entry of its action that has one or a
`command_entries_keyed` entry that lists it; the check cannot read a MAC, so
it does not tell a MAC that checks from one that does not. An export with
neither reads as before.

When the check cannot run it prints one line to stderr and exits 2:
`cannot check:` and one of `file not readable` (missing, a link, a pipe, a
device or a folder), `file over the size limit`, `over a limit`, `node key
not usable` (not a P-256 public key), `options not usable` (a checkpoint
without a key, a key without a checkpoint, `--no-anchor` with either, or a
`--hostname` that is not a host name), `output not writable` (the report
could not be written: the output is closed or full), `interrupted` and
`internal error`. A closed error stream does not change the status. An
unrecognised or unexpected input is a finding or a refusal, never a pass.

### Limits

The file is opened without following a link or waiting on a pipe, must be a
regular file and is read in chunks, never whole. It is refused after 2 GiB
(`file over the size limit`), after 4,000,000 messages, or when an entry
number is 2,000,000 or more past the first (`over a limit`). A line or frame
over 8541 bytes is skipped as `oversize` without being held. The work is one
pass and one walk over the numbers. Memory is 65 bytes for each number held,
130 MB at the limit, at most 100,000 distinct claims and recorded
checkpoints, about 30 MB more, and at most 100,000 lines of `operator_pinned`,
`operator_card_checked`, `roles_changed`, `operator_reactivated` and
`command_entries_keyed`, each held as its action, whether it has a MAC and
the MAC when it is short text, about 35 MB more. A line past the last limit is
the finding `command_limit`. Split a larger export and check each part
with `--partial`.

### What the check shows and what it does not

A run that exits 0 with a signed checkpoint shows that the entries in FILE
agree with each other and with the mapper, that none is missing from the
numbers the file holds, and that the checkpoint's tail hash and entry count
equal those of the entry the export holds at that number. Where the entry
that records the checkpoint follows, it is matched on its fields, not on its
MAC. The check reports the last entry and its hash, so a tail can be
compared with one kept elsewhere.

It does not check the MAC: the audit key never leaves the machine, and a
receiver that held it could forge entries. Someone who rewrites an entry and
recomputes every hash and link after it needs no key, and the check does not
find that; a signed checkpoint, or a tail kept elsewhere, for an entry at or
after the rewrite does. A truncated tail is found only against a heartbeat
or a checkpoint that names a later entry; without one the check reports the
last entry it saw. Entries after the last matching signed checkpoint rest on
the links alone, and the report says so. A signed checkpoint does not show
that the node's log was not rewritten: whoever can use the node's TPM can
have a checkpoint signed for a rewritten log (`AUDIT_LOG.md`, Signed
checkpoints). A kernel that maps an action differently from the checker
gives `fields`. The check does not say who sent FILE, and a shipper between
the node and the file is outside it.

The check vouches for the entries: their hashes, links and order and, with a
signed checkpoint, their tail. It does not vouch for the messages around
them. In an export that exits 0, someone who controls the file can still
choose, in every message, the host name (up to 253 characters of text, unless
`--hostname NAME` fixes it, which is recommended wherever the file is not
trusted) and `metadata.product.version` (about 54 bits per event); the time
of every heartbeat; and any number of extra heartbeats and of duplicate
entries. In the recording entry they can choose about 48 bytes (hex in `mac`
and `key`) and about 26 bits of time. The two interval numbers of an entry that holds
them are held to a range and not matched. Read no meaning into those fields.

## What it does not do

- It sends nowhere but this machine: there is no TLS, no LAN or remote
  target and no allow-list.
- Every field of an entry goes out, identity data included (`AUDIT_EXPORT.md`,
  What leaves the machine with an event): there is no field filter.
- It has one target, and does not rate-limit its sends.
- Its own entries carry no MAC (`AUDIT_LOG.md`, What it cannot see).
- A shipper that takes the messages from the socket can send them anywhere;
  what it does is outside the kernel.
