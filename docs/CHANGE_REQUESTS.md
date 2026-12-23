# Change requests and console settings

The console's settings are governed state. They change only through a
change request that operators sign with their PIV/CAC cards, that the kernel
checks again from values it holds, and that it applies under a confirm timer
where the change could cut access. This page covers the settings, the request,
the commands, the checks and the exits. The kernel's process and the command
line listen on no network port, and the command line only reads and writes
files. A change that enables the console lets the console process, a separate
program, serve the one port systemd holds for it (`CONSOLE_PROCESS.md`).

What is built is the settings store, the change engine and the commands, the
console's API with its sessions and its certificate chain and revocation
checks (`CONSOLE_API.md`, `CONSOLE_TRUST.md`), and the console process
(`CONSOLE_PROCESS.md`). The pages a browser shows are all nine; where this
page names a check that needs the real ones it says what refuses in the
meantime.

## The settings

`sovereign/console/versions/<n>.json` holds one version of the settings and is
never rewritten. `sovereign/console/current` names the version in force.
`sovereign/node.json` holds the device's id: 16 random bytes in hex, made once
at the first start with `O_EXCL`, recorded as `node_id_created`, never shipped
in an image. A device cloned from another one's disk shares its node id and a
request signed for one applies on the other, so a cloning procedure removes
`node.json`; the kernel then makes a new id and every pending signature fails
`node`. A `node.json` that is there and does not read is an error, and no new
id is made over it.

A version counts only while the audit log holds the entry that made it
(`change_applied`, or `console_emergency_disabled`) with the SHA-256 of the
version's file. With no entry there is no version: version 0 is the console
off, with no console role, no trust and no test login. A version file no entry
backs is set aside at the next start. The settings are:

| Path | Value | Class |
|------|-------|-------|
| `/console/enabled` | true or false | `console.access` |
| `/console/bind` | interface, address and port | `console.access` |
| `/console/allow` | CIDR networks | `console.access` |
| `/console/server_cert_sha256` | SHA-256 of the server certificate | `console.access` |
| `/console/banner`, `/console/marking` | consent and marking text | `console.session` |
| `/console/session/idle_seconds` | 30 to 900, default 300 | `console.session` |
| `/console/session/lifetime_seconds` | 300 to 86400, default 28800 | `console.session` |
| `/console/session/max_per_operator`, `max_total` | 1 to 16, 1 to 64; defaults 2 and 8 | `console.session` |
| `/console/session/tls12_for_rsa_cards` | true or false | `console.session` |
| `/console/trust/cas` | SHA-256 of each CA | `console.trust` |
| `/console/trust/crl_max_age_hours` | 24 to 720, default 168 | `console.trust` |
| `/console/trust/crl_reset` | issuer SHA-256 | `console.trust` |
| `/console/roles/<user>` | `console-viewer`, `console-operator`, `console-approver` | `console.roles` |
| `/console/test_login` | the user, 1 to 24 hours, a reason, a salt, the iteration count and the PBKDF2 output of a test PIN (below) | `console.test_login` |

A setting not set has its default. A version file that holds any other name, or
a value outside its range, does not read. Every enable and every disable of
the console clears the test login setting.

The kernel and the command line take an exclusive `flock` on
`console/current.lock` around every read of `current`, every version write,
every pointer switch and every supersede. The kernel takes that lock before its
call lock and never after it.

## The request

A request is one canonical JSON file in `sovereign/changes/pending/<id>.json`,
mode 0600, made with `O_EXCL`: version, kind, a 16-digit hex id from the
approved generator, the node id, the class, the operations (`set`, `add`,
`remove` on the paths above), a summary of at most 200 characters, the
version it starts from and that version's SHA-256, the SHA-256 of its preview,
the facts it declares, who drafted it, and its creation and expiry times (at most 24
hours apart). Only integers are allowed, every string must be printable text,
at most 64 KiB is read, a key given twice is refused, and a field that is not
named is refused. A request that is not byte for byte its own canonical form
is refused.

Its identity is `change_sha256`, the SHA-256 of its canonical form. The
preview, `{"diff", "tests"}`, is inside the request by its SHA-256, so a signer
signs what was previewed. A warning is shown to signers and left out of that
digest, so a change in who holds `admin` does not void a signed request.
Signatures stay out of every digest, because an ECDSA
signature has a second valid form.

### Facts the kernel derives

From the operations and the version it starts from, with the same code when a
request is drafted, signed and applied, the kernel derives whether the change is
dangerous (it needs a second person), how many approvals it needs (0 or 1),
whether it takes a confirm timer and its range, and whether every operation only
reduces exposure. Nothing in the request is read for this. A request whose
declared values are lower than the derived ones is refused `understated`, and
`changes sign` refuses to sign it. The one declared value the kernel uses is
`confirm_seconds`, which must be 0 where no timer applies and inside the range
where one does (60 to 600 seconds when no second person is needed, 60 to 3600
when one is).

| Class and change | Requester holds | Second person | Confirm timer |
|------------------|-----------------|---------------|---------------|
| `console.access`: enable on loopback | `admin` | no | no |
| `console.access`: replace the server certificate | `admin` | no | 60 to 600 s |
| `console.access`: bind off loopback, widen the allowlist, enable with such a bind | `admin` | yes | 60 to 3600 s |
| `console.access`: disable, narrow the allowlist, back to loopback | `admin` | no | no |
| `console.session`: banner and marking text, lower a timeout or a cap | `admin` | no | no |
| `console.session`: idle above 300 s, lifetime above 8 h, a higher cap, `tls12_for_rsa_cards` on | `admin` | yes | no |
| `console.trust`: remove a CA while another stays, lower the CRL age limit | `admin` | no | no |
| `console.trust`: remove the last CA | `admin` | yes | 60 to 3600 s |
| `console.trust`: add a CA, raise the CRL age limit, `crl_reset` | `admin` | yes | no |
| `console.roles`: grant `console-viewer`, remove any console role | `admin` | no | no |
| `console.roles`: grant `console-operator` or `console-approver` | `admin` | yes | no |
| `console.test_login`: enable a test login; the class is drafted only by `console test-login enable` | `admin` | no | no |
| `console.test_login`: remove it | `admin` | no | no |

The requester holds the role in `roles.json`. The second person is another
`person` (see below) and holds `console-approver` in the version in force.
A change that reduces exposure needs one signature, no approver and no timer,
and a request that mixes reducing and other operations is not one that
reduces exposure. Classes of other kinds, such as releasing a paused agent, are
not changed by this engine.

### Policy tests

The preview holds named tests that the kernel runs again at apply: the bind is
not a wildcard, the bind is loopback or an address of a named interface, the
allowlist is not empty off loopback, a banner, a server certificate and a
console role holder exist when the console is on, a change that sets a test
login leaves a loopback bind and the console on, and two persons hold
`admin` (a warning). A test that fails stops the apply. No check of a named
interface is built yet, so a bind off loopback fails its test and cannot apply.

## Signatures

`changes sign` and `changes approve` have the card sign, through `sign_named`
with the label `ngari-change-signature-v1`, the message that label, a NUL byte
and the canonical form of a body: version, `change_sha256`, role (`requester`,
`approver` or `withdraw`), the node id, the signer's user id, printed name and
certificate fingerprint, the signing time, a nonce, and the signer's apply
window (`apply_after`, `apply_before`). A change signature does not verify as a
gate challenge, a manifest, a suspension, an approval or a confirm, because
each has its own label. The record is `changes/signatures/<id>/<role>-<user>.json`.

The kernel rebuilds the body from values it holds: the digest of the stored
request, its own node id, and the signer's name and fingerprint from the pinned
`<user>.json`. It takes only the role, the time, the nonce, the window and the
signature from the file, so a file whose other fields differ still checks
against the kernel's values and a changed time or window fails.

The window that governs is the intersection of every required signature's
window, so no later signer widens an earlier signer's consent. It starts at the
latest `apply_after` (the signing time where none is set) and ends at the
earliest `apply_before`; each `apply_before` is at most the request's expiry and
24 hours after its signing time. The default is 30 minutes after signing, and
for a requester whose change needs a second person, until the request expires.
`--apply-within` and `--apply-after` set them. A signer is refused when the
window would be empty. Nothing applies before every required signature exists or
outside the window.

## Commands

All of them take `--data-dir`. A card needs `NGARI_OPERATOR_AUTH=card`, and
without a roles file nothing is signed or applied.

| Command | What it does |
|---------|--------------|
| `changes draft CLASS --by USER --set PATH=JSON --add PATH=JSON --remove PATH[=JSON] [--summary TEXT] [--confirm-seconds N] [--second USER --witnessed-by TEXT]` | files a request as the kernel's user with the kernel's own code, so it works with the kernel stopped; prints the id and the digest |
| `changes show ID`, `changes list` | the request as a signer sees it; the requests and where they stand |
| `changes sign ID`, `changes approve ID` `[--pin-file F] [--apply-within D] [--apply-after D] [--apply]` | signs as requester or as a second person |
| `changes apply ID` | publishes a mark asking the kernel to apply a request that is fully signed |
| `changes confirm ID [--code-file F] [--pin-file F]` | signs the confirm code of the change pending confirm; the code is asked for on the terminal, or read once from a file of mode 0600, and is never an argument |
| `changes revert ID [--pin-file F]` | asks the kernel to revert the change pending confirm, as its requester or one of its approvers |
| `changes withdraw ID [--pin-file F] [--final-try-ok]` | voids a signed request that has not been applied |
| `changes abort-pending [--pin-file F] [--final-try-ok]` | asks the kernel to revert the change pending confirm, on an `admin` card |
| `console status` | the version in force, whether the console is on, any change pending confirm or held, and a test login that is on |
| `console test-login enable --user ID --hours H --reason TEXT [--by USER] [--pin-file F]` | makes a test PIN, drafts the `console.test_login` change that carries its verifier, signs it with an `admin` card and asks the kernel to apply it; prints the PIN once |
| `console test-login disable` | switches the test login in force off, with no card |
| `console disable [--pin-file F] [--final-try-ok]` | the emergency off switch, on an `admin` card |
| `console crl import FILE...`, `console crl reset ISSUER --by USER`, `console clock-ack`, `console trust show`, `console trust stage FILE...` | trust material and the clock floor (`CONSOLE_TRUST.md`) |

`changes sign` reads the request from the store, never from a file given to
it. Before it asks for the PIN it recomputes the digest, the derived facts and
the preview from the version the request starts from and refuses `understated`,
`preview`, `stale`, `expired`, `node` or `timer` on a difference, refuses an
empty window, refuses `withdrawn` for a request a withdraw mark closes, and
checks that the card in the reader is a named, pinned operator who holds the
role. `changes approve` also refuses `unverified` when any signature already on
the request does not verify, since the kernel would refuse that change when it
is applied. The command then prints, with every string escaped so that no
control character or non-ASCII character is shown raw: the class; each derived
fact beside the declared one; each operation as canonical JSON; the diff; the
policy tests; the summary, labelled as the requester's words; who drafted it;
the apply window this signature gives; each signer so far with their person and
whether that signature verifies (the file names this digest, the operator is
named and pinned, and the card signature checks against the pinned certificate;
the rest is checked when the change is applied); and last, on a line of its
own, `digest:` and the digest. The PIN is presented once. Before the PIN the
card's tries left are read where its model allows (`PIV_CAC.md`, Checks on a
card before its PIN): a blocked PIN or two tries or fewer stop the command, and
the three exits take `--final-try-ok`, which warns and sends one presentation
when the PIN is not blocked. `changes sign`, `approve`, `confirm` and `revert`
are held to the same check.

A requester signs only as the person who drafted the request. An approver is
another person than the requester and the drafter, and the same person cannot
approve their own request. `person` is the user id a person first had; only
`keys pin-operator --replaces` sets it, so a reissued card of the requester has
the requester's person and cannot approve. `person` is asserted by whoever
pins, not proved.

### The test login

`console test-login enable` is the only way the class is drafted:
`changes draft` does not take it. It refuses before it makes a PIN unless the
console is on and bound to loopback, `--user` is a named operator and the hours
are 1 to 24. It makes the PIN from the generator the kernel uses for keys,
16 symbols from the 32 of the confirm codes (80 bits), derives
PBKDF2-HMAC-SHA-256 with a 16-byte salt and 600,000 iterations (the count of
operator passphrases, `FIPS.md`), and files a request that carries the user,
the hours, the reason, the salt, the iteration count and the 32-byte output.
The card in the reader (or `--by`) signs it after the usual display, and the
PIN is printed once, after the signature is made, in the last lines of the
output, and the command refuses unless standard output is a terminal. It is
never written to a file, an entry or a log, and the kernel is told only the
verifier. The request, and every later version that holds the login, keep the
verifier.

At apply the kernel adds two fields to the setting that no request can name:
the id of the change and the end time, the time of the apply plus the hours.
Nothing is measured from the request's own expiry, so an apply an hour into a
24 hour request still gives the full hours and never more than 24. The change
engine writes `test_login_state.json` (the failure count, keyed by the change
id) before the entry, and `console_test_login_enabled` after the pointer is
switched; without that entry the login counts for nothing. A change that is
pending confirm refuses every apply, so it also refuses an enable (`busy`).

The apply refuses a test login for a user who is not a named operator with a
pinned certificate, and for one whose certificate fails the trust check when a
CA is trusted (with no CA trusted that check passes, and the console then
refuses the login with `chain` at every attempt), and `test login on` refuses a change that leaves the
console enabled on a bind off loopback while a login is on: on means the log
holds its enabling entry, no entry has turned it off and its end time has not
come. Every enable and every disable of the console, signed or emergency,
clears the setting, so a later enable never brings an old login back, and the
kernel records `console_test_login_disabled` for it at its next tick. An admin
can remove it with a signed `remove` of `/console/test_login`, and
`console test-login disable` switches it off with no card.

### The first operator or approver grant

While no person holds `console-approver`, the second signer of a grant of
`console-operator` or `console-approver` holds `admin`, and nothing the kernel
can read tells a colleague from a second card of the requester. The grant is
trust on first use. Its request carries a `first_grant` statement that names
both signers by user id and fingerprint and says who witnessed it, so both
cards sign that statement; the kernel refuses `first grant` when the signers are
not those two and records `console_first_grant_acknowledged`. The statement
shows who vouched; it prevents nothing. Sites witness the grant in person.

## Apply

`changes apply`, or `changes sign --apply`, publishes a file in
`sovereign/changes/marks/`. The kernel acts on it at its next tick, within 60
seconds, and acts on each mark once. A mark carries no authority: it asks the
kernel to run the checks below on a request whose signatures are already
complete. The checks run in this order, and a refusal is recorded as
`change_apply_refused` with its reason:

`not found`, `consumed`, `expired`, `held`, `no roles`, `node`, `digest`,
`stale`, `busy`, `unsigned`, `signature`, `signature time`, `window`, `timer`,
`not pinned`, `not named`, `certificate dates`, `weak key`, `revoked`,
`revocation stale`, `idle operator`, `role`, `not drafter`, `self approval`,
`first grant`, `pinning`, `understated`, `approvals`, `preview`, `tests`,
`test login on`, `clock`, `not recorded`.

An id that was applied, reverted, cancelled, expired or withdrawn is never
applied again. A signer's certificate must be pinned, named, in date and hold an
accepted key now, not only when it signed, and the signer must not be disabled
as idle. `revoked`, `revocation stale`, `revocation missing`, `chain`, `weak key`
and `clock` come from the trust and clock checks the kernel installs
(`CONSOLE_TRUST.md`); `chain` and the revocation reasons apply once a CA is
trusted. An engine built with no checks refuses `revocation stale` when a CA
bundle is in the store, and the others refuse nothing. `pinning` is asked of the
kernel's own check of the two-admin records (below).

### Pinning records

Once a first console version exists, a new operator identity and a new `admin`
grant count for a signature, an approval or a role only with a record of two
admins of different persons that the kernel verifies itself
(`pinning.py`; `PIV_CAC.md`, Two admins once a console exists). Each admin's
card signs, under the label `ngari-operator-pinning-v1`, a body of `version`,
`kind` (`pin` or `admin grant`), `subject_user`, `subject_fingerprint`, `node`,
and the signer's `user`, `name`, `fingerprint`, `signed_at` and `nonce`. The
command line stores both signatures beside the identity
(`operators/<user>.pinning.json`) or the grant (`roles.grants/<user>/<sha256>.json`, one file
for each grant; a single `roles.grants/<user>.json` of an earlier store is read as one record), and
writes the SHA-256 of the record into the `operator_pinned` or `roles_changed`
entry (`pinning_sha256`, `grant_sha256`). At apply and at confirm the kernel
rebuilds each body from values it holds (the subject's pinned fingerprint, its
node id, each signer's pinned name and fingerprint), checks each signature
against the signer's pinned certificate, and requires of each signer: pinned,
named, in date, an accepted key, not the subject, `admin` at `signed_at` and still when the entry that records the record was written, by the
audit log's `roles_changed` entries on a grant that stands (from before the first console version, or with its own two-admin record), and a pinning and a grant of their own that
stand, judged when they signed (a card retired or expired later voids nothing). The two must be of different persons. The record's SHA-256 must equal the one the entry names, the entry must be the first in the log to name it, and no signature may be dated after that entry. A console role, a signature, an approval and a confirm also need the log to show the identity's card proved to hold its key (`possession: checked`, `PIV_CAC.md`). The kernel refuses `pinning` for a
signer whose identity, or whose `admin` grant, was made after the first console
version and has no record that verifies, or whose grant entry does not carry the
record's SHA-256. An identity or a grant that the audit log shows from before the
first console version needs no record. A file written by hand without one makes
no identity the kernel accepts; an administrator with a shell as the kernel's
user can still write the entries as well (KNOWN_LIMITATIONS.md).

The apply writes the version file (a temporary name, a sync, a rename, a sync
of the directory), then appends `change_applied` with the file's SHA-256, then
switches `current` the same way. An audit entry that cannot be written
refuses the apply `not recorded` and removes the version file. A crash after
the entry and before the switch is finished at the next start. A start sets a
pointer the entries do not support aside and records `console_current_set_aside`.

## The confirm timer

A change with a timer makes a version that holds `change`, `applied_at` and
`confirm_seconds`, and is pending confirm until a `change_confirmed`,
`change_reverted` or `change_superseded` entry names it. While one is pending
the kernel refuses every other apply of every class (`busy`). Not blocked:
actions of other commands such as `agents suspend`, which write no version;
`changes withdraw`; `changes abort-pending`; and `console disable`.

At apply the kernel draws a confirm code: 8 characters from a 32-symbol
alphabet (digits and capital letters without I, L, O and U), 40 bits from the
approved generator, and a ninth check character computed with the Luhn mod 32
algorithm, which catches any single wrong character and most swaps of
neighbours. The code lives in the kernel's memory only: no version, file or
audit entry holds it or a hash of it. `changes confirm` checks the check
character and refuses a mistyped code before it asks for the PIN, then has the
card sign, under the label `ngari-change-confirm-v1`, a body of the version, the
digest, the code, the node id, the signer and the time and nonce. It publishes
`changes/confirms/<id>-<user>-<nonce>.json` holding the user, time, nonce and
signature, and no code. The kernel verifies each file at its tick and before it
acts on a deadline, from values it holds, with the code from memory: the
signature (`code or signature`), the signer, who is the requester's person
holding the class role or an approver of that change holding `console-approver`
(`signer`, `role`), the time, which must be at or after the apply and before the
deadline (`late`), and a nonce not used before (`nonce`). Used nonces are kept in
`change_confirmed` entries and rebuilt at a start. Refused files move to
`changes/refused/`, and refusals are folded into one `change_confirm_refused`
entry per change per minute with a count.

The code is held in kernel memory and is read through the engine only. The
console's Approvals page shows it, on request, to a card session of the
change's requester or of an approver who signed it (`CONSOLE_API.md`,
`change_confirm_code`). A change with a timer reverts at its deadline unless
someone is shown the code and confirms at the command line before then.

The window is timed with `CLOCK_BOOTTIME` while the kernel runs, which counts
through a suspend. Across a restart only the wall clock is left: a start that
reads a time at or after `applied_at` plus `confirm_seconds`, or before
`applied_at`, treats the window as over and reverts at once; otherwise it times
the remainder, draws a new code (the old one is dead) and records
`change_confirm_code_issued` with no code.

### Revert

A revert moves `current` back to the `from_version` of the change pending
confirm, a version already backed by its entry, so it writes no new content. It
is refused `not pending` for anything but the change pending confirm and
`superseded` when the version in force has moved. It happens at the deadline,
at a start, on `changes revert` by the requester or an approver, and on
`changes abort-pending` by any `admin`. A revert never waits on the audit log. The hold is set in the kernel's memory
first, so it holds whatever the disk takes: every apply is refused `held`, and
`ChangeEngine.held()` says so for the console. Then the pointer and the file
`console/held` are written as far as the disk allows, and `change_reverted` is
tried. A tick that can write entries writes `console_held` and then the late
`change_reverted` (`late` true), rewrites what could not be written, and lifts
the hold. A restart that finds the change still pending after a disk that took
nothing reverts it again at once; but an operator revert or abort that wrote
nothing before the restart is lost, and the change then runs to its deadline. A `held` file is accepted only when the move it
records is the revert of the change the entries name as pending and in force.
A start that finds the pointer one version behind a change pending confirm
(a revert or an apply that stopped half way, or no pointer file where the change
starts from version 0) reverts that change with the reason `pointer not
written` and never rolls the pointer forward to it.

A revert can make an older request applicable again: one signed against the
version the revert restores, and not applied while the lock held, matches its
base again and may apply inside its own window. `changes withdraw` voids it. A
change that narrows exposure has no timer, so nobody reverts it: undoing it takes
a new signed change.

## Withdraw, cancel and expiry

A request that does not reduce exposure is withdrawn on any `admin` card:
`changes withdraw` publishes `changes/withdrawn/<id>` and the kernel records
`change_withdrawn`. A request that reduces exposure is withdrawn only with
signatures the kernel verifies, under the change label with the role
`withdraw`, from one of its own signers or from two admins of different
persons, because withdrawing it widens exposure; a file in `withdrawn/` does
not void such a request. An unsigned request can be cancelled by the engine
(`change_cancelled`), and a signed one cannot. A request past its expiry is
recorded as `change_expired` at the next tick.

## Emergency disable

`console disable` takes the lock, writes a version equal to the version in force
with `enabled` false and no test login, records the keyless entry
`console_emergency_disabled` and moves the pointer, and works with the kernel
stopped. The kernel accepts that version only if it differs from the previous
one in exactly those two ways; any other difference sets it aside. A change
pending confirm is closed `change_superseded` at the next tick or start, its
timer is cancelled, and nothing reverts the disable. The disable version still
copies the pending change's `change`, `applied_at` and `confirm_seconds`; the
`change_superseded` entry ends the pending state. A version in force that does
not match its entry cannot be disabled this way, and the command says so.

## What it does not stop

The two-person rule holds against a stolen card and against a compromised
console. It does not hold against an administrator with a shell as the kernel's
user: that user can read the audit key and the store and write any file, as
`API_SERVICE.md` says. The commands that only narrow (`console disable`,
`changes abort-pending`, and the withdrawal of a request that does not reduce
exposure) are checked by the card gate and recorded, and the kernel acts on what
they write without verifying a signature. Their card adds attribution. The
kernel also does not verify who sent a revert mark: a revert only returns to the
signed version in force before an unconfirmed change, and the command line checks
the card of its requester or approver. Removing the last holder of
`console-approver` makes the next grant of `console-operator` or
`console-approver` a first grant again, with the trust on first use above.

The kernel reads the audit log to learn which versions it backs, from where it
last read, and reads it again from the start if the last line it read changed.
A same-length edit of an earlier line is caught at the next periodic or disable
recheck of what it has read, not at once.
The command line never opens the store's key, so that `console disable` cannot
be stopped by a key error or a passphrase prompt: it accepts an entry the kernel
writes only when it carries a MAC, and only the kernel, which holds the key,
checks the MAC. Forging a line that carries one takes the kernel's user.

The store needs a filesystem with hard links: requests, signatures and versions
are published with a hard link so that no file is replaced; a filesystem without
them is refused. A file given to `--code-file` is the confirm code in plain text:
delete it after use.
