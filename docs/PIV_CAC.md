# PIV/CAC operator authentication

Status: built as designed below (`core/kernel/data_plane/operator_auth.py`),
tested against SoftHSM. Not yet tried with a physical card and reader;
`keys card-check` (below) is the hand test for one.

The kernel can already hold its master key in a TPM (see `KEY_PROVIDERS.md`).
The TPM proves which machine is running. It says nothing about which person
ran `keys restore` or `keys export-recovery`, and those two commands can
hand the master key to whoever runs them. A PIV or CAC card adds that: a
key that never leaves the card, unlocked by a PIN, tied to a certificate the
operator was issued.

## Decision

1. **Build an operator authentication gate first.** Before a gated command
   runs, the operator's card signs a fresh challenge. The kernel checks the
   signature against a certificate pinned on the machine and records the
   result in the audit chain. A failure stops the command.
2. **Do not wrap the master key with the card yet.** A card-wrapped key (ECDH
   with the card's key management key, slot 9D) would make the card a second
   point of permanent loss next to the TPM, and lost or reissued cards are
   routine. Revisit once the gate has run in the field.
3. **No new Python dependency.** The card is driven through `pkcs11-tool`
   from OpenSC, the same way the TPM provider drives tpm2-tools. Signatures
   are verified with `cryptography`, which the kernel already pins.

## What was verified

OpenSC 0.26.1 and SoftHSM 2.6.1 (Debian 13). Ubuntu 24.04 ships OpenSC
0.25.0 and SoftHSM 2.6.1 as `opensc`, `opensc-pkcs11` and `softhsm2`.

| Check | Result |
|-------|--------|
| PIN through `--pin env:NAME` | Works for login, write and sign. The PIN stays out of argv, where any local user could read it. |
| `env:NAME` with the variable unset and no terminal | Exits after 9 ms with "util_getpass error". No hang. |
| Wrong PIN | `CKR_PIN_INCORRECT (0xa0)`, non-zero exit. |
| Mechanism `ECDSA-SHA256` on SoftHSM | `CKR_MECHANISM_INVALID`. Only raw `ECDSA` is offered, which is also what PIV cards expose. |
| SHA-256 in the kernel, raw `ECDSA` on the token, `--signature-format openssl` | DER signature that `cryptography` verifies over the original challenge. |
| Reading the certificate | `--read-object --type cert` needs no login. |

## The gate

Opt-in with `NGARI_OPERATOR_AUTH=card`. Default `off`, so nothing changes
for existing installs.

Gated commands: `keys migrate`, `keys export-recovery`, `keys restore`,
`keys reactivate`, `state decrypt`, `audit adopt-legacy`, `audit checkpoint
--set-aside-older --apply` (signed for as `audit checkpoint-set-aside`), `audit export
target set` (signed for as `audit export-target`), and `keys
pin-operator` once one operator is pinned. The card signs for the command by name (`state decrypt`), and
that name is the `resource` of its `operator_auth` entry.
Gating kernel start is possible later but would make an unattended reboot
need a person at the machine, so it is not part of the first version.

Steps for one gated command:

1. Read the certificate from the card (no PIN needed). Its SHA-256
   fingerprint must match a certificate in a file (PEM, which may hold
   several, or DER) in `$NGARI_DATA_DIR/sovereign/operators/`. The pinned file is what gets
   trusted, not the copy on the card. Its validity dates must cover now;
   a refusal gives the dates and this machine's clock. Its key must be EC
   on P-256, P-384 or P-521, or RSA of at least 2048 bits with an exponent
   from 65537 up to below 2^256 (FIPS 186-5; PIV cards use P-256, P-384 and
   RSA-2048; a huge exponent can make any padded message a signature);
   any other is refused with reason `weak key`, before the card signs, and
   `pin-operator` and `card-check` refuse it too. A board without a
   real-time clock or network time needs its clock set before a card can
   pass.
2. Build the challenge: a fixed label (`ngari-operator-auth-v1`), the
   command name, the data directory as its real path (so a link to the
   directory and the directory itself give the same bytes), the pinned
   fingerprint and 32 random bytes. A signature for one command cannot be
   replayed for another, or on another store.
3. Hash it with SHA-256 and have the card sign the digest with raw ECDSA.
   The PIN reaches `pkcs11-tool` only through `NGARI_CARD_PIN` in the
   child's environment. A value in the kernel's own environment is dropped,
   so it is not a setting.
4. Verify the signature with the pinned certificate's public key.
5. With a roles file, check that the operator is named and holds the role
   the command needs (see Roles).
6. Append an `operator_auth` entry to the audit chain: actor is the named
   operator's user id (see Named operators), or the certificate fingerprint
   for a certificate pinned without a name; resource is the command; details
   are `subject` (the certificate's) and `ok`, plus `name` (the printed name)
   and `fingerprint` for a named operator, and `role` when roles are set.
   What the command then records has the same actor. Failures are recorded
   too, by fingerprint, with `ok` false and a `reason` (Refusal reasons). No
   PIN, no challenge bytes, no signature.

Any failure stops the command before it reads a key. An operator file that
cannot be read or is not valid stops it before the card is asked anything,
so it costs no PIN try. A wrong PIN is never
retried automatically: PIV cards block after a few wrong tries (usually 3),
and unblocking needs the PUK or a reissue.

### Refusal reasons

A refusal recorded as `operator_auth` (by the gate) or `esignature_refused`
(by `records sign`) carries one of these in `reason`. The message printed
with it says more; the entry holds only the code.

| Reason | Refused because |
|--------|-----------------|
| `no pin` | No PIN could be read: no `--pin-file` and no terminal, a file that cannot be read, or a PIN that is not UTF-8 text or holds a NUL byte |
| `pin` | The card says the PIN is wrong, or that it is locked |
| `card` | The card could not be used: `pkcs11-tool` missing, failing or timing out, or no certificate it can read under the key ID |
| `no pinned certificates` | `operators/` holds no certificate |
| `bad pinned certificate` | A certificate file in `operators/` does not parse |
| `bad operator file` | An operator `.json` cannot be read or is not valid (Named operators) |
| `bad roles file` | `roles.json` cannot be read or is not valid (Roles) |
| `not pinned` | The card's certificate is not in `operators/`; a retired one is not |
| `not named` | `records sign`: the card's certificate is pinned without an operator file |
| `not yet valid`, `expired` | The certificate's dates do not cover this machine's clock |
| `weak key` | The key is below the limits in step 1 |
| `unsupported key` | The key is neither EC nor RSA |
| `signature` | The card's signature does not verify against the pinned certificate |
| `second admin` | Once a console version exists, the second admin of a pin or an admin grant is the first admin's person, or is not a named admin (Two admins once a console exists). A card refused before its PIN for its tries left carries the reason `locked`, `final try` or `count low` |
| `possession` | Enrolment: more than one card is inserted, so the new card cannot be told from the others; or an identified card could not be tied to the token the PIN goes to (Checks on a card before its PIN). Also a card that fails the possession proof |
| `card changed` | The card in the reader when the PIN was to be sent is not the one read before the PIN was asked for; the PIN was not sent |
| `idle` | `NGARI_OPERATOR_IDLE_DAYS` is set and the operator has not been seen for that long (Idle operators) |
| `idle setting` | `NGARI_OPERATOR_IDLE_DAYS` is not a whole number of 1 or more |
| `rate` | `agents release`: the operator made 5 releases in the last hour (`RUNAWAY.md`) |
| `role` | Roles are set, and the operator does not hold the role the command or meaning needs, or is not named, or the command has none (Roles) |
| `error` | Anything else; the message gives the exception's type only, never its text |

## Checking a card and pinning it

    python -m core.kernel keys card-check [--pin-file FILE] [--out FILE]

reads the card's certificate, has the card sign a fresh challenge with the
PIN, and verifies the signature against that certificate, which proves the
card holds the private key. It prints the certificate's name, key type,
fingerprint and validity dates, and whether it is pinned on this store. The
challenge names `keys card-check`, so the signature cannot open a gated
command. It needs no pinned certificate and writes no audit entry.

To pin an operator, run it with `--out operator.pem` (mode 0600, never
overwritten), then

    python -m core.kernel keys pin-operator --cert operator.pem --user ID [--name NAME] [--pin-file FILE] [--card-pin-file FILE] [--count-low-ok] [--without-card]

which pins the certificate under a user id and printed name (next section)
after the new card has been checked (below). `--pin-file` is the PIN of the
administrator whose card passes the gate; `--card-pin-file` is the PIN of the
card being enrolled.
Copying the file into `$NGARI_DATA_DIR/sovereign/operators/` still works too;
that operator is recorded by fingerprint, with no name.

## Checks on a card before its PIN

A card counts wrong PINs and blocks itself, so the command line looks at the
card before it asks for a PIN, chooses no command meant to spend a try, never
guesses a PIN and never touches the PUK. It cannot promise that no command
spends one: `pkcs11-tool` asks the module for the token info before every login
and when it looks a token up by label, and `opensc-tool` matches OpenSC's drivers
first. If OpenSC answers the token info with the PIV driver's empty VERIFY
(not shown either way on any model), every PIN presentation and token lookup
sends one, whatever the verified list holds. The checks run for the PIN of the
gate, of both admins of a two-admin pin, of the possession signature below,
of `changes sign`, `approve`, `confirm` and `revert`, and of `agents resume`,
`agents release`, `agents approve`, `agents deny`, `gateway keys mint` and
`console clock-ack`.
What is read depends on the card:

| Card | Before the PIN | Result |
|------|----------------|--------|
| A YubiKey, known by the USB vendor id (`0x1050`) of its reader or by its ATR | The PIV applet is selected alone; only if it answers with a PIV template are GET VERSION (INS `FD`) and, at firmware 5.3.0 or later, GET METADATA (INS `F7`) sent, for the PIN, the PUK and the management key | The PIN's tries left, and whether the PIN, the PUK and the management key are still the factory values |
| A card model whose ATR is on the verified list (`FLAG_ATRS` in `card_checks.py`, empty until a model has been tried) | The PKCS#11 token flags: `count low`, `final try`, `locked`. OpenSC's PIV driver sends an empty VERIFY to fill them, which reports the tries left without spending one on a model that has been tried | Refused when the PIN is locked or on its final try |
| Any other card | Nothing | The command says the tries left are unknown and goes on; a missing flag is never read as safe |

No other card ever gets a vendor command: a reader whose USB device cannot be
found, a second card in another reader, or an ATR not on the list is not a
YubiKey. The PIN is not asked for when two tries or fewer are left (reason
`final try`) or when the PIN is blocked (`locked`). The emergency exits `console
disable`, `changes abort-pending` and `changes withdraw`, and `agents resume`,
`agents approve`, `agents deny`, `agents release`, `gateway keys mint` and
`console clock-ack`, take `--final-try-ok`, which warns and sends the PIN once
when the PIN is not blocked. Every PIN is sent once and never retried, whether
it came from the terminal or a PIN file (a PIN is never read from the
environment). For the commands that read the tries, a script cannot loop a card
into a block; a loop of a command that does not (`agents suspend`, `agents
sponsor`, `records sign` or `audit anchor --sign` with a wrong PIN file) still
can.

The token the PIN goes to is found once for each authenticator, by its whole label
(`NGARI_PKCS11_TOKEN`, else the only token), and every `pkcs11-tool` call that
reaches a token (the certificate read, the signature, the inspection) names its slot,
not its label. With no label and more than one token present, or none, the call
is refused (reason `card`) before any PIN is sent, and the setting is the way to
choose. A label with leading or trailing spaces is refused, since the labels in the
slot listing are read without surrounding spaces and so never equal it.
`pkcs11-tool --token-label` takes the first token whose label starts with the
value, so a label that is the start of another inserted token's label
(`op3` and `op3-long`) is refused, and token labels must not be the start of
one another. The inspection is tied to that token: the description of its
PKCS#11 slot must be
the reader's name as `opensc-tool --list-readers` prints it, in full; a
description of 64 characters, the width of the field, may be the start of a longer
name. A part of the name is not enough. With more than one card inserted the
card read is the one in the reader whose name is that slot's description, and
the gate and `changes` commands act on its tries as they do for a single card,
so a YubiKey on its last try is not sent the PIN; where no reader or several
match, no card is read, the tries are unknown and the PIN is sent once. An
enrolment or a `card-check` still needs exactly one card inserted, since the
card being enrolled cannot otherwise be told from the others (reason
`possession`). An enrolment is also refused (reason `possession`, the reason
shown) when the card is identified as a YubiKey, or is on the verified list, and
its slot cannot be found or is not its reader's, because its tries and factory
values could not be read, and when a YubiKey of firmware 5.3 or later cannot give
its metadata. Whatever else could not be read of the card (the PIV applet's select,
the version, a card that `opensc-tool` does not see) is shown as a warning on
stderr before the PIN is asked for. The reader rows of `opensc-tool
--list-readers` are read by their fixed columns, so a reader with a PIN pad
keeps its whole name, and a response whose hex dump has a line that does not
parse is dropped whole. `records sign`, `agents sponsor` and `audit anchor
--sign` present a PIN without this try check. So does `agents suspend`, on
purpose: it is an emergency stop, and a card on its last tries does not hold
it back. `agents release` reads the tries: the trip has already paused the
agent, so a release is not an emergency stop.

Enrolment goes further, in this order, with the new card alone in the reader (the
only card inserted; `NGARI_ENROL_PKCS11_TOKEN` and `NGARI_ENROL_PKCS11_KEY_ID` give
its token label and object ID when they are not those in use; on a terminal the
command asks for the swap):

1. The card's certificate is read without a PIN, and its SHA-256 must equal
   `--cert`'s.
2. The tries are read as above. A count that is low (a wrong PIN was entered
   since the last right one) refuses the enrolment; the holder clears it with
   one right entry elsewhere, or passes `--count-low-ok`, which warns and goes on.
3. For a YubiKey, metadata that says the PIN, the PUK or the management key is
   still the factory value refuses the card. A default PUK lets whoever holds the
   card block the PIN and set a new one, which would make the PIN worth nothing.
4. The PIN is sent once, to sign a fresh challenge naming `keys pin-operator
   possession`; the signature must verify against `--cert`.
5. The PIN just proved must not be one of the factory values `123456`,
   `12345678` and `00000000` (a constant-time comparison; the card is asked
   nothing more).

A refusal is recorded as `operator_pin_refused`. The operator is recorded with
`possession: checked` and `factory_pin: not accepted`, or `partly tested` when the
card could not say whether its PUK and management key are the factory values
(any card but a YubiKey of firmware 5.3 or later): the PIN was compared with
the list, and the rest is untested. A PUK or management key is refused as a factory
value only where the card reports it (a YubiKey of firmware 5.3 or later). A pin
made with `--without-card` records `possession: not checked`. The kernel refuses
a console role, a change signature, an approval and a confirm (reason `pinning`)
for an identity whose latest `operator_pinned` entry, and any later
`operator_card_checked` entry, does not say `possession: checked`; an identity
with no entry at all (a certificate copied in by hand) has none either. These
entries are written with a MAC under the audit key (a store with no key at
all, before its first start, gets them with none). A shell as the kernel's
user holds the audit key, so it can still write them. A line of these actions
with no MAC written before the store's cut-over (the first line of its action that
carries a MAC, or the `command_entries_keyed` entry the kernel writes at its
first start on this version) still counts, a card check among them. After it,
a line with no MAC counts for nothing and fails `audit verify`, and a copy of
a line that carries a MAC counts once. Do not run the commands of an earlier
version on a store a later kernel has started: the line they write has no MAC
and fails `audit verify` for good.

A pin that `keys pin-operator` writes with the card's check, and a card check
that `keys card-check --record` writes, keep the card's own signature, which
the kernel verifies each time it reads the log. After the PIN, the card signs,
in place of the gate's challenge, the label `ngari-card-proof-v1`, a NUL byte
and a body of `version`, `kind` (`enrolment` for a pin, `card check` for a
check), `user`, `fingerprint`, `node` (this node's id, or null before the node
has one), `signed_at` and a 32-digit `nonce`, as JSON with sorted keys and no
spaces. The entry's `details.proof` holds `signed_at`, `nonce`, `node` and the
`signature` (hex). The kernel builds the body from the entry's own action, user
and fingerprint and the node's file, never from the entry's claim of what was
signed. The line counts for possession only when the certificate for the
fingerprint is pinned or retired, its key is one the kernel accepts, it was in
date at `signed_at`, no CRL the kernel holds lists its serial number (whatever
the date of the CRL or of the proof; a retired certificate is judged the same
way), the signature verifies, `node` is this node's id (or null, on a line
before the keyed `node_id_created` entry), `signed_at` is within 300 seconds of
the entry's own time, and no earlier line carried the nonce. No path to a
trusted CA is checked and no program is run: the gate checks the path at every
use, and a CA certificate re-issued since the proof was made does not void
it. Every reader, posture included, makes the same judgement. A proof that is
there and fails counts for nothing.

The kernel's start marker, `command_entries_keyed`, says `card_proofs`: from
that keyed marker on, a pin or card check that claims `possession: checked`
counts for it only with a proof that verifies, and a line with none counts for
nothing. A line before the marker counts as it was written, proof or none (an
earlier kernel's pins and checks have none), so on an upgraded store no one
loses a console role; a kernel that starts on a log with no marker under the
store's keys that lists the four actions and says `card_proofs` writes one,
and a marker that says it stays in force. Posture `console_admins` fails,
naming each person who holds admin or a console role, while the latest line
that gave their card possession is one with no proof; that person runs `keys
card-check --record` again.

What a proof shows: the key of that certificate signed this body, after the PIN
if the card asks for one, on this node, near that time. It does not show that
the key is on a card (a key held in software signs the same way), that the PIN,
PUK and management key are not factory values, or who holds the card. Card
attestation is a separate item that is not built. The proof does not bind the
store's path, so a store moved to another path keeps its proofs. A device
cloned from another's disk shares its node id, so a proof made on one clone
can be replayed on the other by whoever holds the audit key there. Whoever holds
the audit key can write these entries keyed. After the marker, one that claims
possession then needs a signature by a pinned certificate's key, so the audit
key alone is not enough; before the marker exists, a line with no proof can be
written.

Migration: an operator pinned before possession was recorded has no
`possession: checked` entry, so the kernel refuses them as signer, approver,
confirmer, holder of a console role, and as one of the two admins of a pinning
record. Each such operator runs `keys card-check --record` once, with their card,
before signing, approving, confirming or holding a console role.
`keys card-check --record` runs the same checks on the card of an operator
pinned earlier, bound to the certificate it first read, and writes
`operator_card_checked`; without `--record` it only reports (the line `factory
PIN:`), refuses nothing for a factory value and writes no entry. `keys card-check` also takes `--count-low-ok`.

What these checks have not been run against: a physical card of any model.
They are tested with SoftHSM and with fake readers, ATRs and replies. The APDUs,
the ATRs of YubiKeys and the verified list stay to be settled on each card model
before the card checks are relied on with real cards.

## Named operators

21 CFR 11.10(e) asks the audit trail to say which person did what. A named
operator is a pinned certificate plus `<user>.json` beside it:

    {"fingerprint": "<SHA-256 of the certificate, hex>", "name": "Jane Q. Doe", "user": "jdoe", "version": 1}

`keys pin-operator` writes `<user>.pem` and `<user>.json`, both new files,
mode 0600, never overwritten. For a certificate already pinned by copying it
writes only the `.json`. A certificate that already has a name, or a user id
in use, is refused and nothing changes.

| Field | Rule |
|-------|------|
| `user` | 1 to 64 letters, digits, `.`, `_` or `-`, starting with a letter or digit; also the file name |
| `name` | `--name`, else the certificate's common name; 1 to 128 printable characters, no spaces at either end |
| `person` | Only with `--replaces OLD`: the user id this person first had (OLD's `person`, else OLD); the same rule as `user` |

Each must reach the audit log unchanged, and the log masks emails and
anything shaped like a phone, SSN or card number (`PII_REDACTION.md`). A
CAC common name such as `DOE.JANE.Q.1234567890` passes; `jane.doe@example.com`
is refused with a hint to give `--name`.

On a store that has never had an operator (nothing in `operators/`,
`retired/` included, and no `roles.json`), the first operator is pinned
with no gate card, since nobody can sign for it yet; the new operator's card
is still checked. After that, pinning goes
through the gate like a key command, and the challenge names `keys
pin-operator`. Once a console version exists the gate is two admins instead
(Two admins, below). If the last pinned certificate has been retired, nobody can
pin through the gate until an administrator copies a certificate into
`operators/` by hand. A user id that still has roles in `roles.json` is
refused until they are cleared with `keys set-roles --roles none`, so a
new person never inherits an earlier operator's roles. Each pin
writes an `operator_pinned` entry: actor `local` or the operator who signed,
resource the user id, details `name` (the printed name) and `fingerprint`,
with `--replaces` the earlier user id (`replaces`) and the `person`, the card
check's `possession` and `factory_pin`, and with two admins `second` and
`pinning_sha256`. The command loads the audit key before it asks for any PIN
and writes the entry with a MAC under it (the same provider settings as the
kernel: `NGARI_KEY_PROVIDER`, and `NGARI_PASSPHRASE_FILE` for a passphrase
store). It refuses, changing nothing, when the store has a key that cannot be
loaded or one that does not check the log's last keyed entry, and records the
refusal (reason "audit key" or "other audit key") with no MAC; `keys set-roles`
and `keys reactivate` print the refusal and record none. "other audit key" means
the shell's provider is not the store's, or the log's last keyed entry is
damaged or forged (`audit verify` says which); the way out of a forged last
entry is the kernel's next keyed entry at its start, and for removing an admin
while the key cannot be loaded it is an edit of `roles.json` by whoever runs
the machine. That edit leaves posture's
`console_admins` failing, since the log still shows the admin: once the key can
be loaded, `keys set-roles --user U --roles none` (or the roles the file now
holds) writes the missing `roles_changed` entry, from the roles the log gives to
the roles asked for, under the rules of any change. It reconciles a removal
or a hand-added role; a hand-added `admin` is brought into the log only as any
grant is, so once a console version exists it needs its two-admin record. A
`roles.json` that is deleted is not an exit: the file then names no admin while
the log shows them, posture fails, and `set-roles` refuses, since it would leave
no admin; put the file back from a copy or write it again, then reconcile. A store with no key
file and no keyed line gets the entry with no MAC. If the key was replaced
while the command waited for a PIN, it is loaded again once and the entry
written again. If the entry cannot be written (a second replacement, a failed
reload, a full disk) the command removes the files it made, syncs their
directories and says so, and running it again records the pin. If the append
fails after the entry is in the log (a failed sync) the pin is kept and the
message says to run `audit verify`. A file this command did not make, such as an
equal pinning record that was already there, is left. The same applies
to `keys card-check --record`, `keys set-roles` and `keys reactivate`, and the
checks they make of the log (whether a console version exists, whether a card
was proved) read it under that key. A line with no MAC from before the
store's cut-over still counts.

The gate reads every `.json` in `operators/` (names starting with a dot are
skipped) and fails closed if one is unreadable, does not hold exactly
`version`, `user`, `name` and `fingerprint` (and `person` or not) with valid
values, is not named after its user, or names a
certificate another file already names. A file whose certificate is not
pinned names nobody who can pass. A reissued card is pinned under a new
user id, since the old one stays taken, with `--replaces OLD`: the new file
then carries `"person"`, the user id this person first had, so an
application can tell one individual from two (`checked_signatures` and
`presented()` report it; it is the user id when there is none). To remove
an operator, move their `.pem`
into `operators/retired/` and keep their `.json`: the certificate cannot
pass the gate or sign, their signatures still check
(`ESIGNATURES.md`), and the user id stays taken. Past entries keep the user
id and, in `operator_auth`, the printed name.

## Two admins once a console exists

Once the audit log holds a first console version (`CHANGE_REQUESTS.md`),
`keys pin-operator` for a new user id (`--replaces` included) and `keys
set-roles` when it adds `admin` need two admins of different persons, whatever
the gate setting. Each admin's card signs, with the PIN presented once, a body
naming the subject under the label `ngari-operator-pinning-v1`: the kind (`pin`
or `admin grant`), the subject's user id and certificate fingerprint, the
node id, the signer's user id, name and fingerprint, the time and a nonce.
That signature stands in for the gate's challenge for both admins, and each is
recorded as `operator_auth`.

    python -m core.kernel keys pin-operator --cert operator.pem --user ID --pin-file FIRST --second-user ADMIN2 --second-pin-file SECOND --card-pin-file NEW
    python -m core.kernel keys set-roles --user ID --roles admin --pin-file FIRST --second-user ADMIN2 --second-pin-file SECOND

The first admin's card is the one in use. The second's is named by
`NGARI_SECOND_PKCS11_TOKEN` and `NGARI_SECOND_PKCS11_KEY_ID`, or swapped into the
reader when the command asks on a terminal. `--second-user` names the second
admin, and the card in the reader must be theirs before their PIN is asked for
and again when the PIN is about to be sent: a card swapped while the PIN was
typed is refused (reason `card changed`) without receiving it. The gate, the
possession proof of an enrolment or a `card-check`, and `changes sign`,
`approve`, `confirm` and the withdrawal of a request that reduces exposure do
the same for the card they read before the PIN. Each admin of a pinning record
must also have their possession recorded before their PIN is asked for.
A refusal for the second admin is recorded as `second admin`, or as `locked` or
`final try` when their card's tries stopped it. Both signatures are stored with the
identity (`operators/<user>.pinning.json`) or the grant
(`roles.grants/<user>/<sha256>.json`, one file for each grant and never overwritten; a single `roles.grants/<user>.json` from an earlier store is read as one record), and the audit entry names the second admin and the
record's SHA-256. The kernel verifies a record itself, from values it holds: each
signer a named operator whose certificate was pinned (or retired, its file kept)
and in date when they signed, with an accepted key, who was not the subject, who
held `admin` when they signed, whose own pinning and grant stand, whose card the
log shows proved to hold its key (`possession: checked`, as for any operator), and
the two of different persons; the subject's fingerprint equal to the pinned one; the
record's SHA-256 equal to the one the audit entry names; and no signature dated
after that entry. A signer is judged at the time of signing, so retiring or
expiring a card later voids nothing they signed. A console version file with no
log entry counts as a console, and then nothing is earlier than it. An identity pinned, or an `admin` role granted, after the first
console version without a record that verifies counts for no console signature,
approval or role (reason `pinning`). A file written by hand makes no second
identity the kernel accepts. An identity or a grant the audit log shows from
before the first console version needs no record, and removing a role stays one
admin. A user id cannot end in `.pinning`.

`keys set-roles` never sets a console role: a name that starts with `console-` is
refused, since those are granted only by a signed `console.roles` change.

A site with one admin can pin no replacement card through the command line once a
console exists; that recovery is root's (copy the certificate into `operators/`
and edit `roles.json`), and the kernel counts such an identity for nothing.

An operator or an admin whose pinning or grant has no entry in the log from
before the first console version (a certificate copied in, or `roles.json` written,
by hand) counts as made after it, and so needs a record, which only another admin
with a standing pinning can make. Before the first console change, pin such an
operator again through `keys pin-operator` and give admin through `keys set-roles`
(clear the role first when it is already there), so the log shows them.

## Roles

21 CFR 11.10(d) and (g) ask that only authorized people use the system,
and that each action be checked against what that person may do.
`$NGARI_DATA_DIR/sovereign/roles.json` gives named operators roles from a
fixed set:

    {"roles": {"jdoe": ["admin", "reviewer"]}, "version": 1}

| Role | Needed for |
|------|------------|
| `admin` | `keys migrate`, `keys accept-keystore`, `keys rotate`, `keys rewrite`, `keys retire`, `keys destroy`, `keys export-recovery`, `keys restore`, `keys pin-operator`, `keys set-roles`, `keys reactivate`, `state decrypt`, `audit adopt-legacy`, `audit checkpoint-set-aside` (`audit checkpoint --set-aside-older --apply`), `audit export-target` (`audit export target set`), `changes withdraw`, `changes abort-pending`, `console disable`, `console clock-ack` |
| `author`, `reviewer`, `approver` | Electronic signatures with the meaning authorship, review, approval or responsibility (`ESIGNATURES.md`) |
| `sponsor` | Sponsoring an AI agent: signing its manifest (`AGENT_IDENTITY.md`); resuming a task a runaway trip held, `agents release --resume` (`RUNAWAY.md`) |

Signing an audit anchor (`audit anchor --sign`, `AUDIT_LOG.md`) needs a
named operator and no role: an anchor adds a check and grants nothing.
Ending a task a runaway trip held, `agents release --end`, needs a named
operator and no role, as stopping an agent does: it lifts the agent's
pause and runs nothing. Either release asks the operator to type the
agent's name at the terminal before the PIN, and one operator makes at
most 5 releases in an hour (`RUNAWAY.md`).

With no roles file, any pinned operator passes the gate, as before. Once
the file exists, a gated command with `NGARI_OPERATOR_AUTH` off is refused,
since roles nothing checks would read as a control that is not there.
After the card signs, the operator must be named and hold the command's
role. A refusal is recorded as `operator_auth` with reason `role` and the
operator as actor; a pass records the role. A roles file that cannot be
read or is not valid stops the gate before the PIN is read (reason
`bad roles file`).

    python -m core.kernel keys roles
    python -m core.kernel keys set-roles --user ID --roles admin,reviewer [--pin-file FILE]

`keys roles` lists named operators and their roles; it only reads and needs
no card. `keys set-roles` replaces one operator's roles, comma-separated or
`none`, and is gated: while there is no roles file any pinned operator may
set the first roles, and after that it needs `admin`. Roles go only to
named operators, though roles left for a user id whose operator file was
deleted can be cleared with `none`. A change that would leave no `admin`
who can pass the gate (a named operator whose certificate is pinned, not
retired, in date and with a key the gate accepts) is refused, since nobody
could change roles again. The roles in force
are read again once the roles lock is held: if roles were set after this
command's card check, as by another operator setting the first roles at
the same moment, the operator must hold `admin` in them, and with the gate
off the change is refused. Changes are made
under a lock and recorded as `roles_changed` (resource the user id, details
`from` and `to`), with a MAC under the audit key (see `keys pin-operator`
above for when the key is needed and what a refusal says). If that entry
cannot be written the roles file is put back as it was (the file that was
there, or none) unless it was changed by someone else meanwhile, in which case
it is kept and named; a failure after the entry is in the log keeps the change
and says to run `audit verify`. The same command run again once the log and the key are fixed records the
change.

Deleting `roles.json` returns the store to any pinned operator. That takes
write access to the data directory, the same access that pins operators,
and no entry records it; later `operator_auth` entries simply carry no
`role`.

## Idle operators

With `NGARI_OPERATOR_IDLE_DAYS` set to a number of days, an operator the
audit log has not seen for longer than that is disabled: the gate, `records
sign` and `agents sponsor` refuse their card before it is asked to sign.
The refusal is recorded with the reason `idle`, under the card's
certificate, since no signature was made. Unset, the default, nobody is
disabled. A value that is not a whole number of 1 or more refuses every
card: a limit that cannot be read is not treated as no limit.

An operator is seen when their card passes the gate, signs a record or
sponsors an agent, and when an administrator pins or reactivates them. A
refused attempt does not count. An operator with no such entry in the log
counts as never seen.

    python -m core.kernel keys operators
    python -m core.kernel keys reactivate --user ID [--pin-file FILE]

`keys operators` lists each named operator with when they were last seen and
whether the limit has disabled them. It needs no card. `keys reactivate` is
a gated command that needs `admin`: it records `operator_reactivated` for
the operator, and their idle time starts again. An administrator the limit
has disabled cannot reactivate themselves; another administrator does it,
or whoever runs the machine raises or unsets the limit.

The times come from the audit log as it is read, so the limit is as sound
as the log. The idle check reads `operator_reactivated` and `operator_auth`
lines without the audit key, so keying `keys reactivate` does not protect it:
a person who can append to the log can reset an operator's idle time, and
`audit verify` does not show such a line. A machine whose clock is far
ahead sees every operator as idle.

## Reader setup

OpenSC reaches readers through PC/SC: the `pcscd` daemon and its library,
`libpcsclite1` (Debian and Ubuntu: `apt install pcscd`, then `pcsc_scan`
from `pcsc-tools` should list the reader). In a container the reader's USB
device has to be passed through and `pcscd` run inside it. Without these,
OpenSC fails with only `CKR_GENERAL_ERROR`; `card-check` and the gate say
which part is missing: the library, `pcscd`, its socket
(`/run/pcscd/pcscd.comm`, or `PCSCLITE_CSOCK_NAME`), the module, or a card
in the reader.

## Settings

| Variable | Default | Meaning |
|----------|---------|---------|
| `NGARI_OPERATOR_AUTH` | `off` | `card` turns the gate on. |
| `NGARI_OPERATOR_IDLE_DAYS` | unset | Days without use after which an operator is disabled (Idle operators). |
| `NGARI_PKCS11_MODULE` | OpenSC's `opensc-pkcs11.so` for the running architecture | PKCS#11 module path. |
| `NGARI_PKCS11_TOKEN` | unset (only card present) | Token label, in full, when more than one card is inserted. No inserted token's label may start with it unless it is that label. |
| `NGARI_ENROL_PKCS11_TOKEN`, `NGARI_ENROL_PKCS11_KEY_ID` | unset | The token label and object ID of the card being enrolled, which must be the only card inserted, when they are not those in use. |
| `NGARI_SECOND_PKCS11_TOKEN`, `NGARI_SECOND_PKCS11_KEY_ID` | unset | The same for the second admin of a two-admin pin or grant. |
| `NGARI_PKCS11_KEY_ID` | `01` | Object ID. OpenSC maps PIV slot 9A (PIV Authentication) to `01`, 9C to `02`, 9D to `03`, 9E to `04`. |

The PIN comes from the terminal or `--pin-file`, never argv or the
environment of the kernel itself. A PIN file group or others can read or
write, or that another user owns, is refused: make it mode 0600 and owned
by the user who runs the command before it is used.

## Slot choice

Slot 9A (PIV Authentication) is the right one: it exists for logging a
person in, and it asks for the PIN once per session. Slot 9C (Digital
Signature) asks for the PIN on every signature and implies a signature the
person meant to make on a document. Slot 9E (Card Authentication) needs no
PIN, so it proves the card is present, not that its holder is.

## Not covered

- Certificate chains and revocation. The machines run air-gapped with no CRL
  or OCSP reachable, so trust is the pinned certificate. Removing a person
  means moving their certificate into `operators/retired/`.
- A physical card and reader. Tests run against SoftHSM
  with a key and certificate imported into a token in the test's tmp
  directory. A real card needs `pcscd` and a reader, and is a hand test.
- The tries left of a card model that is not on the verified list, and the PUK
  of a card that gives no metadata. The command line says the tries are
  unknown and records the card as partly tested; it never reads them by
  spending one, and never tests a PUK.
- Several operators approving a key command other than `keys pin-operator`
  and `keys set-roles` adding `admin` once a console version exists (two-person
  rule). The rule exists for those and for the console changes the kernel
  derives as dangerous, where the kernel compares `person` and refuses an
  approval by the requester's person (`CHANGE_REQUESTS.md`); `person` is
  asserted by whoever pins an operator, not proved.

## Tests

These all pass (`tests/test_operator_auth.py`). Signature from the pinned card's key accepted, for EC and RSA keys. A certificate that is not
pinned, an expired one, a signature over another command or another data
directory, and a wrong PIN all fail closed. The PIN never appears in argv
(checked from inside a fake `pkcs11-tool`), a log line, an exception or the
audit entry. A failed and a successful attempt both appear in the audit
chain. `NGARI_REQUIRE_PKCS11_SIM=1` turns a missing SoftHSM into a failure,
and CI installs `softhsm2` and `opensc`.
