# Console trust material

The management console admits a session only for a certificate that chains to
a CA the owner trusts and that no held revocation list names. This page covers
the files the kernel keeps for that, the commands that change them, how a
certificate is checked, when a check refuses and what is not verified. It
claims no compliance and no FIPS validation: the check asks OpenSSL for its
FIPS provider and refuses when the host has none configured (`docs/FIPS.md`).

Nothing here opens a network socket. Revocation lists arrive on media and are
imported by hand.

## Files

All of them are under `sovereign/console/trust/`, owner-only.

| Path | Holds |
|------|-------|
| `ca-bundle.pem` | CA certificates (PEM), roots and every intermediate that issues operator certificates |
| `crls/<issuer>.crl` | the CRL held for one CA (DER); `<issuer>` is the SHA-256 of that CA's certificate in lower-case hex |

The bundle file may hold more than is trusted. A CA counts only when its
SHA-256 is in the `cas` setting of the version in force (`CHANGE_REQUESTS.md`),
which only a signed `console.trust` change sets: adding a CA takes two persons,
removing one of several takes one, and removing the last one takes two and a
confirm timer. A certificate placed in the bundle file by hand admits
nothing. A certificate is also never trusted for a session unless it is pinned
in `operators/`, so a new CA admits nobody who is not enrolled.

## Commands

| Command | What it does |
|---------|--------------|
| `console trust show` | the CRL age limit; each CA in the bundle (trusted or staged only) with its subject and `not_after`; for each trusted CA its CRL (number, dates, fresh or stale, hours to the next update, revoked count) and a note when a CRL reset is pending; each CA the settings name that the bundle lacks; the clock floor and the newest entry; read-only |
| `console trust stage FILE...` | adds the CA certificates in PEM files to the bundle file; trusts none of them until a change names their SHA-256; it refuses a file over 4 MiB and a certificate that is not a CA (no basic constraints, or CA false) |
| `console crl import FILE...` | imports CRL files offline, with no card; each file is recorded as imported or refused, and the command exits 1 if any was refused; a file that cannot be kept (an operating system error) stops the command, and the files after it are not read |
| `console crl reset ISSUER --by USER [--summary TEXT]` | files the `console.trust` change that adds `ISSUER` (the CA's SHA-256) to `crl_reset`; it needs two persons, as every change that adds to `crl_reset` does |
| `console clock-ack [--pin-file F] [--yes] [--final-try-ok]` | records that the clock is right after a forward jump that was corrected; needs an `admin` card, a roles file (`no roles`) and a node id (`node`) |

## Importing a CRL

An import can only add revocations or refresh dates, so it needs no card: the
CRL is signed by its CA, and the signature is checked by the `openssl`
program (see below) against each trusted CA that has the CRL's issuer name.
The kernel refuses, and records `console_crl_refused` with the reason:

| Reason | When |
|--------|------|
| `not a CRL` | the file is not a readable CRL, in DER or PEM |
| `delta` | the CRL is a delta CRL |
| `scoped` | the CRL has an issuing distribution point extension (a partitioned, CA-only, reason-limited or indirect list); only a CRL with no such extension is taken |
| `weak digest` | the CRL is not signed with SHA-256, SHA-384 or SHA-512; the verifier's security level does not cover a CRL signature, so the kernel checks the digest itself |
| `not recorded` | the audit entry for the import could not be written; nothing is kept |
| `no number` | the CRL has no CRL Number extension, which the rollback check needs |
| `no next update` | the CRL has no nextUpdate |
| `signature` | no trusted CA with that name signed it |
| `expired` | the time is at or past its nextUpdate |
| `not yet valid` | its thisUpdate is later than the time |
| `older` | its CRL Number is not above the one held, its thisUpdate is earlier, or it has the held number with other content |

A CRL file over 32 MiB is refused `not a CRL`. Importing the identical file
again is accepted. An accepted CRL replaces the
held one atomically and `console_crl_imported` records its number, dates,
SHA-256 and revoked count. A CA that restarts its numbering or rekeys would be
refused `older` for ever. `console crl reset` files a two-person change that
puts the CA in `crl_reset`; the next import for that CA may then be older than
the one held, and that import uses the reset up: its entry, which carries
`reset_change` (the id of the change), is written under the import lock before
the file is replaced, and an import whose entry cannot be written is refused.
A reset names a CA certificate. The rollback history is every held CRL with
the CA's issuer name and key identifier, whichever certificate of the CA it was
imported for and whether that certificate is still trusted, so a renewed or
removed CA certificate does not start it again. Adding the CA to `crl_reset` again after
removing it arms a new reset. The reset is dangerous because it admits an older
list, which can hide a later revocation.

## Freshness

A CRL is fresh when the time is no earlier than its thisUpdate, before its
nextUpdate and no more than `crl_max_age_hours` after thisUpdate (default 168,
24 to 720). Every CA on a certificate's path, the root included, needs a fresh
CRL. A path with a CA that has none refuses `revocation missing`; one with a
stale CRL refuses `revocation stale`. No setting bypasses nextUpdate. A change
that only reduces exposure still applies while a CRL is missing or stale, and
the certificate must still chain to the bundle and not be named on a held CRL.

## The check of a certificate

The kernel's engine runs this check for each signer of a change through
`TrustChecker.trust_check`. A console login calls `TrustChecker.problem`
(session open, the identity check of a session, the test login and the
command line's test-login check), which refuses `chain` when no CA is trusted,
and never `trust_check`, which passes a certificate when no CA is trusted
(below). In order:

1. The version in force trusts at least one CA. If it trusts none, `trust_check`
   builds no path: it refuses `revoked` for a pinned certificate that a held
   CRL with the certificate's issuer name lists (a CRL whose authority key
   identifier differs from the certificate's is skipped; one that cannot be
   told counts), and otherwise passes it. A bundle or settings that cannot be
   read refuse `chain`.
2. The CAs from the certificate's issuer up to a self-issued root are found in
   the trusted set. A certificate whose path does not reach one, or whose path
   holds more than 6 CAs, refuses `chain`. The bundle file is read up to 4 MiB;
   one that cannot be read refuses `chain`.
3. A certificate named on the held CRL of its issuer, at any level, refuses
   `revoked`, even when that CRL is stale.
4. Freshness, above.
5. `openssl verify -x509_strict -purpose sslclient -auth_level 2 -attime T
   -crl_check_all -CRLfile ... -CAfile ... -no-CApath -no-CAstore` runs on the
   certificate. The only trust anchors are the bundle's trusted CAs. Level 2
   refuses keys under 112 bits of security and SHA-1 and MD5 signatures on the
   certificates, which refuse `weak key`; dates refuse `certificate dates`.

Output that is not exactly the success line refuses with the reason its error
numbers give: `revoked` for 23, `weak key` for 66 to 68, `certificate dates`
for 9 and 10, `revocation stale` for 11 and 12 and `revocation missing` for 3,
and `chain` when none of them is there. A failure to run the program, a
timeout, output over 1 MiB (standard output or standard error) or an
unexpected error refuses `chain`.

## The openssl program

All checks run through one driver (`core/kernel/data_plane/console_trust.py`):

- The program is the absolute path in `NGARI_OPENSSL` (default
  `/usr/bin/openssl`). It is checked every time it runs: a regular file owned
  by root that neither group nor others can write, under directories that are
  each owned by root and closed to group and others (a sticky directory of
  root's, such as `/tmp`, passes).
- The environment holds `OPENSSL_CONF` and nothing else. Its value is the
  kernel's own `OPENSSL_CONF`, or `/etc/ns-bos/kernel-openssl.cnf` when that
  is unset, and the file is checked like the program, as is every file it
  names with `.include`, `module =` or `dynamic_path =`, through nested
  includes of at most 8 levels; deeper ones are refused. A
  configuration that cannot be read to the end is refused: a line continued
  with a backslash, a variable in a path, a relative path or a directory
  include. A configuration that mentions the FIPS provider and names no
  module loads it from the program's own module directory (read with `openssl
  version -m`, run with an empty configuration so that it loads nothing, and
  kept), and that module file is checked too.
- No shell, a fixed argument list, no standard input, working directory `/`,
  a 20 second timeout and output of at most 1 MiB on each of standard output
  and standard error: more is refused.
- The provider arguments follow the subcommand: `-provider fips -provider base
  -propquery fips=yes`. A host whose OpenSSL has no FIPS provider configured
  therefore cannot import a CRL or run a check, and refuses.

## Caches

The result of the path check is kept for 60 seconds per certificate. It is
dropped as soon as any of these changes: the version the audit log leaves in
force (read from the log, not from the pointer file, which a failed write can
leave behind), the pointer file, the bundle, a CRL, `roles.json` or a file in
`operators/`. Freshness and revocation by serial number are
decided again on every call and are never read from the cache, so an imported
CRL takes effect at the next call.

## Clock floor

The floor is the newest timestamp in the audit log since the last valid
acknowledgement, minus 300 seconds. While the clock reads earlier than the
floor an apply refuses `clock`, and the same check is there for a session open,
so an early clock cannot make an old CRL look fresh. `clock` is also given
when the log cannot be read.

A clock that jumped forward and was corrected leaves entries stamped in the
future. `console clock-ack` shows the clock, the floor and the newest entry,
asks for confirmation, and records `console_clock_acknowledged` with a card
signature (label `ngari-clock-ack-v1`) made by an `admin` in one PIN
presentation. The signed body holds a version and a kind, the node id, the
floor being acknowledged, the signer's user, name and fingerprint, the time
and a nonce. The command reads the log without the audit key, so what it
shows is not what the kernel counts: the kernel counts the entry only under
the rules below. `no jump`, `jump too old` and `clock early` are raised before
the confirmation. After it, the command reads the card's tries before it asks
for the PIN: it refuses a blocked PIN and a card on its final try or with two
tries or fewer, unless `--final-try-ok` is given, which sends the PIN once to a
card that is not blocked; a card whose tries cannot be read gets a warning and
is not refused.

The kernel counts the entry only when all of these hold:

- It answers the most recent jump: an entry stamped more than 24 hours after
  its predecessor and later than the acknowledgement. A gap that is the most
  recent jump, such as a weekend the unit was off, is answered while at most
  seven days of entries follow it; an older gap, with more than that written
  since, is not.
- The entries written after that jump span no more than seven days
  (`ACK_WINDOW`), so a gap months ago followed by months of entries cannot be
  used to lower the floor.
- The signature checks against the signer's pinned certificate, the signer is
  named, and the node is this one.
- The signer stands as the change engine requires of a signer: the card is
  shown proved and, once a console version exists, an identity or an admin grant
  made after it has the record of two admins that the kernel verifies. An
  identity written by hand counts for nothing.
- The signer's card is in date at the signed time with a key the kernel
  accepts, is not named on a held CRL and chains to the trusted CAs (the same
  check as a change signature, with stale lists tolerated), and the signer is
  not idle.
- The log, read up to the acknowledgement's own entry, shows the signer holding
  `admin` (from `roles.json` when the log has no word on the signer's roles)
  and the card proved. A card check or a role change written after the entry
  changes nothing about it. These are read as of the entry: the log entries
  (card checks, pins, role changes). These are read as they stand now: the
  pinned certificate and identity files, the `roles.json` fallback, the held
  CRLs, the `cas` setting and `node.json`. A later edit of those inputs (putting `admin` back in `roles.json`, or
  removing or replacing a held CRL that listed the signer) can make a past
  acknowledgement count or stop it counting at the next fresh scan of the log,
  within the floor bound above. Making such an edit needs root or the kernel's
  user.
- The entry is within five minutes of the signed time and its node and nonce
  were not counted before.

Anything else counts for nothing. The check uses the driver and the idle limit of the caller's environment. A
counted acknowledgement sets the floor to
the newest timestamp seen up to that jump (the running maximum, not the entry
just before it), minus the slack, or to the newest entry written since,
whichever is later; the entries written after the jump are dropped. The command
refuses when no jump shows (`no jump`), when the jump is older than the window
(`jump too old`) and when the clock still reads earlier than that bound
(`clock early`). Setting the clock still needs root.

What remains: the floor never falls below the newest entry before the most
recent jump, so a person with root and an admin card can move it back by up to
the length of that gap plus seven days (a unit that was off for 60 days and
used for 2 can be moved back 62 days). A monotonic reference
(the boot id and `CLOCK_BOOTTIME` in keyed entries) would close that, and is
not built. The nonce record is kept in memory per log file, so it does not
survive a replaced log.

## Audit entries

| Entry | Written by | Resource | Details |
|-------|------------|----------|---------|
| `console_crl_imported` | keyless | the SHA-256 of the issuing CA | `number`, `this_update`, `next_update`, `sha256`, `revoked`, and `reset_change` when a reset was used |
| `console_crl_refused` | keyless | the SHA-256 of the issuing CA, or `-` | `reason` |
| `console_clock_acknowledged` | keyless | `clock` | `old_floor`, `now`, `fingerprint`, `user`, `node`, `signed_at`, `nonce`, `signature` |

## Recovering

| Situation | What to do |
|-----------|------------|
| Every operator refused `revocation stale` or `revocation missing` | import a fresh CRL from media; the command line needs no card for it |
| `clock-ack` refuses `jump too old` | the clock did not jump recently; the floor stays until the log's newest entry is behind the clock, or root sets the clock right |
| A CA's new CRL is refused `older` | `console crl reset`, two persons sign, then import |
| A CRL is refused `no number` | ask the issuer for a list with a CRL Number; until then that CA's operators cannot pass |
| Applies refused `clock` after a corrected clock | `console clock-ack` with an admin card |

## What is not verified

- The `-provider fips -provider base -propquery fips=yes` arguments on `verify`
  and `crl`, and what `-auth_level 2` refuses under the FIPS provider, are
  tested only against the OpenSSL 3.5.7 FIPS provider in the FIPS test
  environment. They are not tested against the 3.1.2 provider that the
  validated module names, or on the target boards.
- Certificates and lists from real PIV and CAC issuers have not been run
  through `-x509_strict` and `-purpose sslclient`, and a real CA's CRL set has
  not been timed or sized.
- A CRL with no CRL Number is refused. RFC 5280 asks issuers to include one;
  whether the CAs a site uses do is not known, and a CA that does not cannot be
  used with the console.
- Delta CRLs are refused, not applied.
- A site that has never trusted a CA has pinned identities only and no
  revocation check: `trust_check` passes a pinned certificate unless a held
  CRL names it. Emptying the `cas` setting after a CA was trusted takes two
  persons and a confirm timer for that reason.
- The acknowledgement's signature is checked against the roles and the card
  records as they stand when the log is first read, and the result is kept for
  the entries already read. A person with a shell as the kernel's user can
  still write files and entries directly.
- The held CRL files are read as they are found and are not bound to the
  SHA-256 that `console_crl_imported` records. A shell as the kernel's user, or
  an edit of the disk offline, can put back an older CRL that is still fresh,
  and the gate and the proofs of pins and card checks then use it.
