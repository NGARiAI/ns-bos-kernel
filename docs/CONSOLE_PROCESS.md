# Console process

The management console is a process of its own, `python -m core.console`. It
serves a browser over TLS 1.3 and asks the kernel's console API
(`CONSOLE_API.md`) for everything it shows. It holds its TLS server key and
the sessions it has made, in memory, and nothing else: no store, no other key,
no write to governed state. A console that is taken over can open a session
as any enrolled operator with a console role whose certificate it holds, and
read what that operator's role reads, until the certificate is revoked or the
role removed; it cannot sign, confirm or change settings, roles or trust,
because no method of the kernel takes a signature and the kernel checks every
call itself. This page claims no compliance and no FIPS validation.

The kernel's process listens on no TCP or UDP port; its outbound connections
are to an audit export receiver on loopback, and to an inference engine, on
loopback only in air-gap mode. Nothing here changes that: the listener belongs to systemd and
the console process serves it.

## Start, idle exit and stop

systemd holds the listener (`nsbos-console.socket`, loopback port 9443 by
default) and starts `nsbos-console.service` on the first connection. The
process takes that listener as descriptor 3 and nothing else: with no
`LISTEN_PID` that names it, a `LISTEN_FDS` other than 1, or a descriptor 3 that
is not a listening TCP socket, it stops with status 5. It never binds and opens no
socket but the Unix socket to the kernel; asyncio's `create_server`, which uvicorn calls,
calls `listen` on descriptor 3 again, with a backlog of 32, and on no other
socket
(`tests/test_console_unit.py` reads the code for this).

Before it serves a byte it:

1. checks the TLS library (below); the kernel's socket is trusted only when the
   process behind it runs as the kernel's user, named by
   `NGARI_CONSOLE_KERNEL_USER` (below). It reaches the socket's directory from
   `/` one component at a time, each opened relative to the one above without
   following a link and each checked before the next is opened: a directory
   above it must be one that root or the kernel's user owns, with no group or
   other write unless sticky, as the kernel checks the directories above the
   one it makes. A link or a file where a directory above it should be, or any of these
   checks failing, is refused and logged as `run directory parent`; the run
   directory itself being a link or a file is a kernel that does not answer,
   with no reason. A path that
   is not absolute, has a `.` or `..` component or is over 512 characters is
   refused as `run directory path`. The directory itself must belong to the
   kernel's user, be in the console's group and have mode 0710 (`run directory
   owner`, `run directory mode`). It
   holds that directory as an `O_PATH` descriptor, which needs no read
   permission, and connects to `kernel.sock` through it; that lookup needs the
   search permission mode 0710 gives the console's group. `kernel.sock` must be
   a socket, not a link, owned by the kernel's user, in the console's group,
   with mode 0660, else it is refused as `run directory socket`; a socket that
   is missing or refuses the connection is a kernel that does not answer, with
   no further reason. The connection is made through that socket's descriptor.
   It sends nothing until `SO_PEERCRED` shows the process at the other end
   runs as the kernel's user; another user there is also a kernel that does
   not answer, with no reason;
2. says `console_hello` to the kernel with the listener's interface, address
   and port and the SHA-256 of the UI's `asset-manifest.json`, which it hashed
   first. The kernel refuses unless the address is the signed bind
   (`bind mismatch`); the console stops with status 3 and its listener closes
   with it. The journal says `the kernel refused the hello: <reason>`, or `the
   kernel does not answer`, with `: <reason>` only for the five `run directory`
   reasons of step 1. The kernel records the digest and does not check it;
3. checks the server key (opened without following a link, owned by the
   console's user, with no group or other permission), that the certificate
   is in date, matches the key and is the one the signed settings name by
   SHA-256. With no SHA-256 in the settings
   a certificate is accepted on a loopback bind only;
4. reads every file of the UI against its manifest (below), and stops with
   status 5 if the manifest is not the one it sent in the hello, or it sent none;
5. makes the runtime directory with mode 0700 when it is missing, checks that
   it is not a link, belongs to the console's user and has no group or other
   permission, writes the CA and CRL certificates the kernel sent to
   `$RUNTIME_DIRECTORY/trust.pem` (mode 0600) and builds the TLS context.

Every 15 seconds it says hello again. When the CAs or CRLs changed it builds
a new TLS context from them, and the next handshake uses that one. A context
only ever adds CRLs, so a changed trust is never loaded into the old one: an
older CRL that is still in date would otherwise be preferred to a newer one
that has lapsed, and a revoked card would pass. The console serves only while
this follow-up works: an error in it, or the end of the task that runs it,
stops the console with status 5. It stops with status 4 when a CA was removed,
the bind or the server certificate SHA-256 changed, or the TLS 1.2 exception
for RSA cards appeared, and with status 3 when the kernel does not answer or
refuses. It also stops with status 4 when the kernel names a manifest SHA-256
other than the one served, but this kernel names none: its hello reply holds
`null` there and the digest it recorded is in `asset_manifest_sha256_recorded`,
so that check does not fire against it. Nothing is served without the kernel. The
settings that apply to sessions (idle time, lifetime, caps) are the kernel's, and
the console takes them from each `session_open` reply.

It exits with status 0 when no session and no connection has been open for 600
seconds, or on SIGTERM or SIGINT. On the way out it tells the kernel each open
session ended (`console exit`) and writes one JSON line to the journal with the
reason and four counts: `connections` accepted, `refused_connections`,
`requests` (every request the web layer saw, those answered 421 or 431
included) and `slow_heads` (connections dropped because a request head did not
arrive in time).

| Status | Meaning |
|--------|---------|
| 0 | idle, or a signal |
| 1 | an error the console did not expect (a traceback in the journal) |
| 2 | usage: an argument the command does not take, or a `keygen` refusal |
| 3 | the kernel does not answer or will not have this console |
| 4 | the signed settings changed under it |
| 5 | something local: the listener, the library, the key or certificate, the UI files |

The start limit of the service (5 in 60 seconds, set in its `[Unit]` section,
where systemd reads it) ends a loop of refused starts.

## Environment

All of these are read at start. None can widen what the signed settings or the
kernel allow. The four time variables are honoured only when
`NGARI_CONSOLE_TEST_TUNING=1` is set, which the tests set and a unit does not,
and only as a finite number inside the range given; the idle time can also be
raised within its range, the refresh interval, the handshake and request times
only lowered.

| Variable | Default | Meaning |
|----------|---------|---------|
| `NGARI_CONSOLE_RUN_DIR` | `/run/ns-bos/console` | where the kernel's `kernel.sock` is |
| `NGARI_CONSOLE_KERNEL_USER` | none; the console does not start without it, and the shipped service sets none | the kernel's user, a name or a number; the only user whose run directory, socket and process the console trusts, and the one other than root who may own a directory above it. The console stops with status 5 when it is unset, names no user or is the console's own user |
| `NGARI_CONSOLE_STATE_DIR`, else `STATE_DIRECTORY` | `/var/lib/nsbos-console` | holds `tls/server.key` and `tls/server.pem` |
| `RUNTIME_DIRECTORY`, else `NGARI_CONSOLE_RUNTIME_DIR` | `/run/nsbos-console` | holds `trust.pem` |
| `NGARI_CONSOLE_UI_DIR` | `/usr/share/nsbos-console/ui` | the UI files and `asset-manifest.json` |
| `NGARI_CONSOLE_TEST_TUNING` | unset | `1` lets the four time variables below act |
| `NGARI_CONSOLE_IDLE_SECONDS` | 600 | idle exit, 1 to 86400 |
| `NGARI_CONSOLE_REFRESH_SECONDS` | 15 | hello interval, 1 to 15 (it can only be lowered) |
| `NGARI_CONSOLE_HANDSHAKE_SECONDS` | 10 | the TLS handshake limit, 0.5 to 10 (it can only be lowered) |
| `NGARI_CONSOLE_REQUEST_SECONDS` | 30 | the time one request may take, 0.5 to 30 (it can only be lowered) |
| `NGARI_FIPS` | unset | `1` makes the library and provider checks below fatal |
| `OPENSSL_CONF` | the system's | `packaging/openssl/console-openssl.cnf` on a device |

## TLS

The context (`tls.py`) is `PROTOCOL_TLS_SERVER` with its minimum and maximum
version TLS 1.3, `CERT_REQUIRED` (`CERT_OPTIONAL` while a test login is on and
the bind is loopback), `VERIFY_CRL_CHECK_CHAIN` and `VERIFY_X509_STRICT`, no
session tickets (`num_tickets` 0 and `OP_NO_TICKET`), no compression
(`OP_NO_COMPRESSION`) and ALPN `http/1.1`. A CRL
past its next update, a chain with no CRL held for one of its authorities and a
revoked certificate each end the handshake with an alert; no HTTP byte is read.
Every connection carries the client certificate again (a test session's
connection carries none), so the card signs a fresh CertificateVerify for each;
a saved session is not resumed (a test tries). After 60 seconds a connection gets
`Connection: close` on its next reply; the console does this itself.

Python has no call for the TLS 1.3 suites, groups or signature algorithms. The
configuration file does that: `packaging/openssl/console-openssl.cnf` allows
`TLS_AES_256_GCM_SHA384` and `TLS_AES_128_GCM_SHA256`, P-384 and P-256, ECDSA
and RSA-PSS. In the process, each finished handshake is checked again for TLS
1.3 and one of those two suites, and a connection that fails the check is
aborted before its first request, so a configuration file that allows more
does not widen what is served.

The TLS 1.2 exception for RSA cards that the signed settings can carry is not
served: a console that sees it set at start stops with status 5, and one that
sees it appear while serving stops with status 4.

The listener's protocol is plain asyncio, not uvicorn's. It checks each
connection before it reads a TLS byte: the source must be loopback with an
empty signed allowlist or inside a listed network, the source may hold 16
connections and open 20 in 10 seconds, 32 handshakes may be pending and 64
connections open. A connection that fails is aborted; one that passes starts
its handshake with the context of that moment and 10 seconds to finish it, and
only then is handed to uvicorn's HTTP protocol. A connection that sends no
byte in 5 seconds is dropped before TLS starts (an `ssh -L` link delivers the
first byte about one round trip after the connect, so the time stays well above
a slow link's), a source may hold 8 pending handshakes, and an IPv6 source is
counted by its /64 network (an IPv4-mapped address as its IPv4 address). The
first-byte watch uses the selector loop's reader calls, so uvloop and the
proactor loop are not supported. A request head must finish within 10 seconds
(the request time when that is lower) of the first byte, and a connection that
sends nothing is closed after the same time.

Any local account, and any host the allowlist admits, can keep every operator
out. The worst case: one process holds 8 sockets to the console from
127.0.0.1, each sending one byte and then nothing, and replaces each as the 10
second handshake limit drops it, under one connect a second. One operator
trying once a second for 30 seconds was served 0 of 30 on Python 3.13 and 1 of
30 on 3.10. The first-byte watch filters only connects that send nothing; one
byte holds a pending slot for the whole handshake limit. Every loopback client,
operators through an SSH tunnel included, is 127.0.0.1, and one IPv6 /64 is one
source, so the per-source budgets (16 open, 8 pending, 20 new in 10 seconds)
are shared by every operator behind a source: a few operators loading pages
while their browsers wait on the PIN prompt can reach the pending cap with no
attacker. The command line is not affected, and no command shows a confirm
code, so a lockout during the confirm window of a change makes the change
revert at its deadline, the safe direction. The other measurements, and the
limit itself, are in `KNOWN_LIMITATIONS.md`.

Every CA that issued a certificate on the path needs a CRL held, not only the
one that issued the operator's: with a root, an intermediate and an operator
certificate, the root's CRL is needed too, because the intermediate's
certificate is checked against it. A test builds the three levels.

### The library

With `NGARI_FIPS=1` the console starts only when the libssl and libcrypto it
has mapped (read from `/proc/self/maps`) are files under the system library
directories and Python's `hashlib` is FIPS-only: the `fips=yes` property is on,
SHA-256 works and MD5 is refused. A TLS library inside a standalone
interpreter or a wheel is a second OpenSSL and stops the start (`library`). The
console's venv is made with the system `python3 -m venv`. The probe shows that
the library is restricted to a provider, not that the provider is a validated
module (`FIPS.md`).

### The server key

`python -m core.console keygen` makes an EC P-384 key with the system
`openssl` under the process's `OPENSSL_CONF`, mode 0600, and a certificate. Its
options are `--dir` (default `tls/` in the state directory), `--address`
(default 127.0.0.1, which must be an IP address), `--name` (a DNS name for the
certificate's names and subject) and `--days` (default 365, from 1 to 3650).
For a loopback address the certificate is self-signed, valid `--days`, with the
address, `--name` when given, `127.0.0.1`, `::1` and `localhost` as names. For
any other address it writes a certificate request for the site's CA and no
certificate. It makes the directory with mode 0700 when it is absent, and the
certificate or request is mode 0644. It never replaces a key, a certificate or
a request that exists: when a certificate or request exists, the key it just
made is removed again. It prints `key:` and the path, then `certificate:`, its
path and `certificate SHA-256:`, which is the value the signed settings name,
or `certificate request:` with its path and a line to have the site's CA sign
it and place the certificate beside the key as `server.pem`; a request has no
SHA-256. A refusal prints `keygen: <message>` and exits 2: an address that is
not an IP address, days out of range, a directory that cannot be made or
written (it must be owned by the user that runs keygen), a file that exists, or
an `openssl` that is missing or fails. It prints no key material. Run it as
`nsbos-console`, so the key and certificate are that user's own: at start the
process refuses a key that another user owns or that others can read. A certificate that is not yet valid is refused as one
that has expired is. With no SHA-256 in the signed settings a certificate is
accepted on a loopback bind, as the default for a loopback console; on any
other bind the settings must name one.

Renewing the certificate. `keygen` stops when a key exists, so a certificate
for the existing key is made with `openssl` as `nsbos-console`, in the `tls/`
directory. For a loopback console:

    openssl req -new -x509 -key server.key -sha384 -days 365 -subj /CN=127.0.0.1 \
      -addext subjectAltName=IP:127.0.0.1,IP:::1,DNS:localhost \
      -addext basicConstraints=critical,CA:FALSE \
      -addext keyUsage=critical,digitalSignature \
      -addext extendedKeyUsage=serverAuth -out server.pem.new

For another address, `openssl req -new -key server.key -sha384 -subj
/CN=<address> -addext subjectAltName=IP:<address> -out server.csr` makes the
request for the site's CA. With a SHA-256 in the signed settings, the console
serves only the certificate those settings name, so either order of the two
changes causes an outage. Place the new certificate as `server.pem`, apply the
signed change that names its SHA-256 at once, and the running console, which
sees the change, stops with status 4; the next connection starts it with the
new pair. If the start limit tripped, `systemctl reset-failed
nsbos-console.service`. A change with a timer needs its confirm code, which the
console gives to the requester or an approver, and the confirmation at the
command line before the deadline. With no SHA-256 on a loopback bind a replaced
file costs one restart: the running console stops at its next rebuild of the
TLS context and the next connection starts it with the new file.

## Sessions and requests

A browser logs in with `POST /api/session` carrying the SHA-256 of the consent
text. The console sends the connection's client certificate, the peer address
of the accepted connection (never a header) and the TLS version and suite to
`session_open`, and sets the cookie `__Host-nsbos_session`: 32 random bytes
(`ssl.RAND_bytes`), base64url, `Secure; HttpOnly; SameSite=Strict; Path=/`,
no `Domain`, no `Max-Age`. The reply carries a 32-byte CSRF token, once, with the session's
fields from the kernel and three facts the console itself saw: `tls_version`
and `cert_sha256` of the connection (null when the connection presented no
certificate) and `signed_in_at`, with `lifetime_seconds`, the limit on the session's
life. The
console keeps only the SHA-256 of the cookie. A login that arrives with the
cookie of a live session bound to the same certificate, by card or by test PIN,
names that session's id in `replaces` on the call that opens the new one. The
kernel makes its own checks of the new login first (the banner digest, the PIN,
the lockout, the identity, the trust and the rate limits) and ends the old
session only when they pass, in the step that adds the new one, so its limit per
operator counts one session. It is recorded as `superseded`, not as a sign-out.
A login the kernel refuses, for a wrong PIN, a changed banner, a rate or a cap
or any other reason, leaves an old session bound to this certificate as it was,
and the console keeps its own record of it. The test login call carries the
SHA-256 of the certificate the connection presented, or `-`, so that the kernel
states the same-certificate rule itself. If the kernel cannot be reached, the login is refused
(`503 unavailable`) and the old session stays. The cookie's session is named
whatever its factor (a card login on a test session's cookie, or the reverse),
and the kernel ends it, as `superseded`, when it is the same operator's. A
session of another operator on the cookie is not ended by the kernel: the
console cannot know a card's user before the call, so the kernel ignores the
id and that session ends by its own limits: until its idle time or its
lifetime it keeps its place under the kernel's limits per operator and in all,
and nothing sooner can end it. The console drops its record of
the old session once the kernel has opened the new one, so one cookie holds
one session. A cookie bound to another certificate, or to none, is ended as
`certificate changed` before the kernel is asked, as on every other route, so
a test login with no certificate over a card cookie opens under a limit of 1.

A session is bound to the SHA-256 of the certificate its connection presented.
A request whose connection presents another certificate, or none, ends the
session (`certificate changed`) and is refused. A session ends here at the idle
and absolute limits the kernel gave (300 seconds idle and 8 hours by default);
a request with `X-NSBOS-Poll: 1` does not count as activity and the kernel is
told so. Logout closes the session in the kernel and clears the cookie. The console
drops its own record of a session at logout and at exit whether or not the
kernel answers, and when the kernel refuses a call for the session with a
reason that means the kernel does not hold it (`no session`, `session ended`, the
certificate, revocation and enrolment reasons, `idle operator`,
`no console role` and the test login reasons). A forged or replayed cookie, or
one for a session that ended, is `no session`.

| Route | Before a session | Does |
|-------|------------------|------|
| `GET /` and the page paths of the UI | yes | the shell, or the test-mode shell while a test login is on |
| `GET /assets/<name>` | yes | a file of the manifest |
| `GET /api/banner` | yes | `console_banner` |
| `POST /api/session`, `POST /api/session/test` | yes | `session_open`, `test_login` |
| `POST /api/session/activity`, `POST /api/logout` | no | `session_activity`, `session_close` |
| `GET /api/overview`, `agents`, `approvals`, `posture`, `people`, `models`, `aibom`, `settings`, `sessions` | no | the kernel method of that name |
| `GET /api/agents/{name}`, `GET /api/audit`, `GET /api/audit/state` | no | `agent`, `audit_page`, `audit_state` |
| `POST /api/audit/verify`, `POST /api/posture/run`, `GET /api/export/evidence`, `GET /api/changes/{id}/confirm-code` | no | `audit_verify_start`, `posture_run`, `evidence`, `change_confirm_code` |

Every other path is 404. No route reads a file named by a request, and none
changes governed state. A kernel refusal is passed on with its reason (the
list in `CONSOLE_API.md`) and a status: 403 for the operator and session
reasons, 429 with `Retry-After` for `busy` and `rate`, 503 for `console off`,
`not hello`, `not recorded`, `held` and `bind mismatch`. A reason outside that
list is passed on as `refused` with 403. The console adds its own reasons
`csrf`, `origin`, `host` and `test login off`.

`GET /api/audit` takes only `action`, `actor`, `since`, `until`, `cursor` and
`limit`: no key twice, a value at most 256 characters, `limit` at most 4
digits, a blank value dropped. An agent or asset name is 1 to 64 characters of
`A-Za-z0-9._-` that start with a letter or digit; a change id is 1 to 64
characters of `A-Za-z0-9_-`.

| Status | When |
|--------|------|
| 400 | a body that is not one JSON object, a login body with other keys than it takes, an audit query of more than 8 fields, a name, id or query key that does not match, a kernel `bad request` |
| 403 | a kernel reason; the console's own `not enrolled` (a card login on a connection with no certificate), `no session`, `session ended`, `csrf`, `origin`, `test login off` |
| 404 | a path that is not listed, a method the path does not take, a file not in the manifest |
| 408 | a request over 30 seconds |
| 413 | a body over 64 KiB |
| 415 | a POST that is not `application/json` |
| 421 | a `Host` the console does not serve |
| 429 | `busy` and the kernel's `rate` (`Retry-After` 5 and 60 seconds), the console's own limits (`Retry-After` the seconds left in the window, at least 1) |
| 431 | a header block over 16 KiB |
| 500 | a failure of the console's own, or a kernel `failed` or `unknown method` |
| 503 | the kernel cannot be reached (`unavailable`), or one of those five reasons |

### What every request is checked against

| Rule | Value |
|------|-------|
| `Host` | the bind address and port, and for a loopback bind also `localhost`; anything else is 421 |
| POST | `Origin` is the console's own origin, `Sec-Fetch-Site` (when sent) is `same-origin`, `Content-Type` is `application/json`, `X-CSRF-Token` equals the session's (constant time) |
| GET under `/api` | `Sec-Fetch-Site`, when sent, is `same-origin` or `none`; `GET /api/export/evidence` takes `same-origin` only, since a download starts from the console's own page |
| Header block | 16 KiB (431) |
| Body | 64 KiB (413); one JSON object with no key twice and no NaN |
| Time | 30 seconds a request (408); 10 seconds for a request head to arrive; 10 seconds a handshake; 90 seconds a connection at most |
| Per source | 20 new connections in 10 seconds, 16 open |
| Pending handshakes | 32 |
| Open connections | 64 |
| Per session | 50 requests in 2.5 seconds (a sustained 20 a second) |
| Session opens | 5 a minute for one certificate, 30 a minute in all |
| Test PIN | 1 every 2 seconds |
| Exports, verifications and posture runs | 1 export a minute, 2 jobs a minute for a session |

`GET /api/banner` needs no session and has no `Sec-Fetch-Site` check; it is
limited to 50 requests in 2.5 seconds for each source address. The kernel adds
limits of its own: a posture run is refused as `rate` when any session ran
one in the last 60 seconds, evidence is refused as `posture stale` when the
kept posture is older than 600 seconds, the kernel's own limit is 1 export a
minute for a session, and a hello from a new console process is limited to 6 a minute.

Every reply carries `Content-Security-Policy` (`default-src 'none'`, scripts,
styles, images, fonts, connections, manifests and forms from the console's own
origin only, no framing, no `base` element, no objects, Trusted Types required
and none allowed), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` and
`Cross-Origin-Resource-Policy: same-origin`, a `Permissions-Policy` that denies
the 27 features it lists, `Strict-Transport-Security`, and
`Cache-Control: no-store` (`private, max-age=31536000, immutable` for a 200
reply under `/assets/`; the shell is `no-store`). No reply
carries a `Server` header or a CORS header.

### Files

The UI is read at start from a directory and `asset-manifest.json`: version 1
and 1 to 512 entries of exactly path, size and SHA-256. A path is at most 200
ASCII characters of letters, digits and `-_./`, with no `.` or `..` component
and no leading `/`; it ends in `.html`, `.js`, `.mjs`, `.css`, `.json`, `.svg`,
`.png`, `.woff2`, `.txt`, `.ico`, `.map` or `.webmanifest`; the manifest does
not list itself. Each file is opened without following a link, must be a
regular file and must match; the console reads a file up to 8 MiB plus one
byte, so a larger one differs from its manifest. One that does not match stops
the start (`assets`). The manifest must list `index.html` and
`index-test.html`. The files are then served from memory by exact path. `packaging/console-ui/` holds the built web UI (the
sources are in `ui/console`, built by `make ui`; `CI.md`, "Console web UI"):
the consent screen and the shell with the nine pages: Overview, Agents,
Approvals, Audit log, Posture, AI-BOM and exports, People and keys, Models and
budgets and Settings. No page changes a setting or an agent. Running posture,
starting a verification and exporting evidence write audit entries; the AI-BOM
and exports page links to `GET /api/export/evidence`, which answers as an
attachment named `evidence-<node>-<UTC stamp>.json`, the node cut to 16
characters of `A-Za-z0-9._-`.

### The test login

While the kernel says a test login is on and the bind is loopback, the
context asks for a client certificate but does not require one, the console
serves `index-test.html`, and `POST /api/session/test` takes the PIN and passes
the peer address to `test_login`. A card holder is still served. A test
session is bound to "no certificate": it works only on a connection that
presented none, and ends if a request on it comes from a connection that
presented one. The kernel makes
the session read-only and puts `test_mode` in every reply; the console copies
it into every reply it makes.

## Browser tests

`tests/test_console_browser.py` starts the console as the other console tests
do and drives it with headless Chromium through Playwright, with a client
certificate from the test authority (P-256 for one operator, RSA 3072 for
another). What it checks in the browser:

- The console's page loads, the operator acknowledges the consent text, the
  kernel opens a session recorded with TLS 1.3, and the overview shows.
- The cookie as Chromium stores it: `__Host-nsbos_session` on `127.0.0.1`,
  path `/`, `Secure`, `HttpOnly`, `SameSite=Strict`, a session cookie with no
  expiry, 43 characters, not readable from `document.cookie`, and removed by
  logout. Chromium accepts the `__Host-` prefix on an IP literal origin.
- A browser with no certificate, with a revoked one, or with one from another
  authority (P-256 and RSA) gets no page, and the console counts no
  connection and no request.
- A session cookie copied to a context that holds another operator's
  certificate is refused as `session ended`, the owner's session ends too, and
  the kernel records `certificate changed`.
- The pages. Overview shows a paused agent in the red of its failing
  `runaway_trips` check, with the release commands and the count of what waits.
  Posture, after a run, lists each check with the status the kernel gave it,
  has no requirement-mapping column, filters by status from the keyboard and
  opens a check's note on what a pass leaves out. The Audit log lists the
  newest entries first, verifies from the page, opens an entry from the keyboard
  and returns focus to its row on Escape, and selects the entry whose hash the
  address names. A viewer is offered neither Run posture nor Verify now. The
  Agents lists each agent with its state, manifest check, sponsor, models and
  meter, a paused one in red, and opens one agent with its facts, limits,
  trip and release commands. Approvals lists the open trips, agent requests
  and change requests with each signature's verdict and the commands that
  settle them, offering a command only where the kernel would take it, and
  decides nothing; a card session of a change's requester or approver can ask
  it to show the confirm code of the change pending confirm. People and keys lists the operators with
  their pinned certificates and enrolment proofs, the key provider and
  rotation, and the open sessions to an admin only. The operator menu sets the theme
  (kept in `localStorage`, the only value the UI stores) and signs out. With a
  test login on, the band sits between the marking and the header and the PIN
  opens a read-only session.
- A link to another page moves inside the page and keeps the session; a
  modified click keeps the browser's own behaviour. With one session for each
  operator, a reload shows the consent text and accepting it opens a session
  and supersedes the old one. Signing out in a tab that a newer session replaced says
  so, and a sign-out that fails says the session may still be open. A command
  to copy is shown only for a record whose ids and limit match the kernel's
  patterns. A pass draws neutral once the read that backs it is refused.
- Each of those pages, the consent screen and the page list pass axe-core
  (WCAG 2.2 A and AA tags, the version pinned in `ui/console/package-lock.json`)
  with no violation, in the light and the dark colour scheme, and record no
  policy violation.
- Every reply, shell, script and API alike, carries the headers listed under
  "What every request is checked against" with the exact policy string, and
  the shell and API replies are `no-store`.
- The policy is enforced. An inline script, markup that sets `innerHTML`, an
  event-handler attribute, `eval`, `new Function`, a string timer, a Trusted
  Types policy, a WebAssembly compile, a module imported from another origin
  and a `javascript:` link do not run, and a fetch, image, frame and
  stylesheet to another origin are blocked. The set of violations the browser
  reports is checked exactly, and the page's own load records none. The
  attempts run as the console's own script, to which the test appends a probe
  as it arrives, because a string that the test driver evaluates (`eval`,
  `new Function`) is exempt from the page's policy. A banner that holds markup
  is shown as text.
- A page at another https origin that frames the console shows an error page
  and not the console.
- The kernel's process makes no TCP or UDP socket while a browser is logged
  in (none is held at the end, and none is created even if closed again), and
  holds no UDP socket, no listener and no connection off the machine;
  the console's process holds the one listening socket. Sockets the process
  already held are not counted: the kernel's own audit export can target
  loopback TCP.

The exact header comparison is what holds each directive of the policy. Some
have a behaviour check as well (script, connect, img, style, trusted types,
frame ancestors and default; the policy has no `frame-src`, so the check of a
frame to another origin exercises `default-src`); `object-src`, `base-uri`,
`form-action`, `font-src` and `manifest-src` have none.

How Chromium reports these: a refused script, markup or handler is a
Trusted Types violation (`require-trusted-types-for`) and a `TypeError`; a
refused `eval` is an `EvalError` and is reported as the same Trusted Types
violation, not as a `script-src` one; a refused WebAssembly compile is a
`CompileError` with a `script-src` violation for `wasm-eval`; a request
stopped by the policy fails with the text `csp`; a blocked frame is reported
with its origin only. Chromium ignores `X-Frame-Options` when the policy has
`frame-ancestors`, so that directive is what refuses a frame.

The tests need Playwright (the dev lock) and Chromium's headless shell, and
skip without them; `NGARI_REQUIRE_BROWSER=1` makes that a failure. `make
browser` installs the build and runs them (`CI.md`, Browser tests). Playwright
presents a client certificate through its own TLS proxy, so the handshake the
console sees is made by Playwright's driver and not by Chromium; the page,
cookie and policy behaviour are Chromium's. A browser with no certificate is
the one case where Chromium's own TLS makes the handshake, and the others
fail because the proxy closes the connection, so the error the browser shows
differs from case to case and is not checked. The tests do not use a card, a
PIN or the real pages, and they run on one browser engine.

The claims the browser tests show, each with the test that shows it, and what
the tests leave undone (no screen reader pass, no accessibility audit), are in
`docs/CONSOLE_TESTS.md`.

## Units

`packaging/systemd/` holds `nsbos-console.socket` and `nsbos-console.service`
as files: nothing in the repository enables or disables either, and
`docs/PILOT_CHECKLIST.md` has the operator enable the socket. The socket
listens on 127.0.0.1:9443 and allows only that source; it has an `[Install]`
section for `sockets.target`, and the service has none. The service runs as
`nsbos-console` after `ns-bos-kernel.service`, with no capabilities, a
read-only system, no home, a private `/tmp` and `/dev`,
`RestrictAddressFamilies=AF_UNIX` (so the console can make no network socket
of its own), no namespaces, no writable-and-executable memory,
`@system-service` minus `@privileged` and `@resources`, 256 MiB, 32 tasks, 256
open files, `UMask=0077`, runtime and state directories of mode 0700, and the
same source allowlist as the socket. It restarts on failure after 2 seconds.
It runs `/opt/ns-bos/console-venv/bin/python -I -m core.console` with
`NGARI_FIPS=1` and `OPENSSL_CONF=/etc/ns-bos/console-openssl.cnf`. It sets no
`NGARI_CONSOLE_KERNEL_USER`: the console stops with status 5 until a drop-in
sets it. `ReadWritePaths` names the default socket directory,
`/run/ns-bos/console`, and no other, so a different `NGARI_CONSOLE_RUN_DIR`
needs a drop-in that adds its path. A bind to a management interface is a
root-installed drop-in on both units that repeats the signed bind and
allowlist.

## Measured

On 2026-12-13, on the x86_64 development machine (Intel i5-7500T, Debian 13)
with test authorities, SoftHSM-free certificates made by `cryptography`, and a
kernel console API in the test process. The TLS rows were measured on Python
3.13.5 with the system OpenSSL 3.5.7, Starlette 1.10.0 and uvicorn 0.54.0. The
Python 3.10 rows and the 3.10 memory figures come from a standalone interpreter
(3.10.22, Starlette 1.7.0) with its own static OpenSSL 3.5.9; the console's
library check refuses that library under `NGARI_FIPS=1`, and a deployment does
not use one. The console tests also pass on it:

| Measure | Result |
|---------|--------|
| Resident memory, idle | 32.1 MiB on Python 3.13.5, 29.7 MiB on 3.10.22 |
| Resident memory, 4 sessions each after a request | 34.0 MiB on Python 3.13.5, 30.6 MiB on 3.10.22 |
| TLS 1.3 with an EC P-256 client certificate | succeeds; `TLS_AES_256_GCM_SHA384` |
| TLS 1.3 with an RSA 3072 client certificate | succeeds |
| Client certificates from an RSA 3072 authority (SHA-256 and SHA-384) under the shipped configuration | succeed |
| TLS 1.2 client, no certificate, a certificate from another authority, a revoked certificate, a CRL past its next update, no CRL held | each fails in the handshake; the requests counter stays 0 |
| A client that offers only `TLS_CHACHA20_POLY1305_SHA256` | gets no answer, with and without the configuration file |
| The same checks under the FIPS provider (3.5.7, `NGARI_FIPS=1`) | the console starts, EC and RSA clients are served with AES-GCM, TLS 1.2 and ChaCha20 clients fail |

These are one machine's figures, not a limit. The Jetson Orin figures are not
measured here.

## What it does not do

- It cannot see who is at the keyboard or whether a card is still in its
  reader: a session ends at its limits, at logout and when its connection's
  certificate changes, and a new connection after 60 seconds needs the card
  again. How long a browser keeps a card's connection or PIN is the browser's.
- A reply that uvicorn makes itself, a 400 for a request that is not HTTP or a
  503 over its concurrency limit, carries none of the security headers; it
  carries no data either.
- The X25519 exclusion rests on the configuration file alone: the check after
  each handshake sees the protocol and the suite, not the key exchange group.
  The ChaCha20 exclusion rests on the file and on that check. Neither is a call
  of the interpreter.
- The kernel believes the console about who is logged in (`CONSOLE_API.md`).
