# FIPS 140-3

No part of the kernel runs inside a FIPS 140-3 validated module as shipped,
and one primitive it uses, scrypt, is not an approved algorithm; it is used
only to open recovery bundles of format version 1. This
document claims no FIPS 140-3 compliance for the kernel. It lists what the
kernel uses and what a FIPS deployment would have to change. Validation
belongs to a cryptographic module and its certificate on the
[CMVP list](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search),
never to an application that calls it.

Measured on 2026-10-31 on Debian 13, Python 3.13.5, against the locked
dependencies:

| Library | OpenSSL it uses | FIPS |
|---------|-----------------|------|
| Python `hashlib`, `hmac` | the system's, 3.5.7 | providers `default` and `legacy` only; `openssl-provider-fips` (3.5.7) is available from Debian but not installed |
| `cryptography` 50.0.0 (PyPI wheel, as locked) | its own, 4.0.1, built into the wheel | off; `backend._enable_fips()` fails with an OpenSSL error, because the wheel carries no FIPS provider |

## Inventory

Every cryptographic call under `core/`, read from the code by
`tests/test_fips_inventory.py`: a new one fails that test until it is
listed here.

| Use | Algorithm and purpose | Where | Provided by | FIPS 140-3 |
|-----|-----------------------|-------|-------------|------------|
| `Fernet` | AES-128-CBC with HMAC-SHA256 (Fernet spec): stored data, agent state, recovery bundle wrapping. Outside FIPS mode the library builds each token and draws its IV from `os.urandom`; it reads every token | `data_plane` | `cryptography` | Approved algorithms (SP 800-38A, FIPS 198-1); not in a validated module as shipped |
| `MultiFernet` | The Fernet keys of a store after a key rotation, each tried in turn, for a caller that reads a Fernet token itself. Nothing is written with it | `data_plane/__init__.py` | `cryptography` | Not an algorithm of its own |
| `AESGCM` | AES-256-GCM (SP 800-38D) with a 12-byte random nonce and a 16-byte tag: the records and the agent state that the records and state keys a keystore makes write. The tag also covers the header and the name of the record or state file | `data_plane/record_cipher.py`, called from `state.py` | `cryptography` | Approved (SP 800-38D). With random nonces, at most 2^32 records under one key |
| `InvalidTag` | The error an AES-256-GCM record raises when its key, name, header or ciphertext is not what was sealed | `data_plane/record_cipher.py` | `cryptography` | Not an algorithm |
| `Cipher` | The AES-128-CBC encryption of a Fernet token built in FIPS mode, with the IV from OpenSSL's generator | `data_plane/rng.py` | `cryptography` | Approved (SP 800-38A) |
| `algorithms.AES` | AES with the 128-bit encryption half of a Fernet key, for that token | `data_plane/rng.py` | `cryptography` | Approved (FIPS 197) |
| `modes.CBC` | CBC mode with a 16-byte random IV, for that token | `data_plane/rng.py` | `cryptography` | Approved (SP 800-38A) |
| `padding.PKCS7` | PKCS#7 padding to the AES block, as the Fernet format has it | `data_plane/rng.py` | `cryptography` | Not an algorithm |
| `aes_key_wrap` | AES-256 Key Wrap (SP 800-38F, KW) under the key-encryption key: each working key in the keystore, and the keystore's own MAC key. Under the key PBKDF2 gives from the passphrase: the key-encryption key in a recovery bundle (format version 3) | `data_plane/keystore.py`, `recovery.py` | `cryptography` | Approved (SP 800-38F) |
| `aes_key_unwrap` | Opening the same wrappings; a wrong key-encryption key, a wrong passphrase or a changed wrapping is refused | `data_plane/keystore.py`, `recovery.py` | `cryptography` | Approved (SP 800-38F) |
| `InvalidUnwrap` | The error a refused unwrap raises | `data_plane/keystore.py`, `recovery.py` | `cryptography` | Not an algorithm |
| `hmac.HMAC` | HMAC-SHA256 with the signing half of a Fernet key over the token's version, time, IV and ciphertext | `data_plane/rng.py` | `cryptography` | Approved (FIPS 198-1) |
| `HKDF` | HKDF-SHA256 of the master key: the audit MAC key and the state key, each with its own info string, in a store with one master key | `data_plane/state.py` | `cryptography` | HKDF is in the OpenSSL FIPS provider; deriving keys from a stored key, not a key-agreement secret, is SP 800-108 territory, a question for the testing lab |
| `hashes.SHA256` | SHA-256 for HKDF, certificate fingerprints (the operators' and the console's CAs, `data_plane/console_trust.py`) and signature checks, and the hash under the model manifest's ECDSA signature | `data_plane`, `inference/model_manifest.py` | `cryptography` | Approved (FIPS 180-4) |
| `hashes.Hash` | A SHA-256 and an MD5 hash object, created and discarded with no data: the FIPS mode check, which expects the first to work and the second to be refused | `data_plane/fips.py` | `cryptography` | Not a security function; nothing is hashed |
| `hashes.MD5` | MD5, named only in that check | `data_plane/fips.py` | `cryptography` | **Not approved**, and never applied to data: a FIPS-only library refuses it, which is what the check looks for |
| `backend` | The OpenSSL backend object of `cryptography`, read for whether its FIPS default property is on | `data_plane/fips.py` | `cryptography` | Not an algorithm |
| `backend.openssl_version_text` | The version of the OpenSSL that `cryptography` uses, for the FIPS mode report | `data_plane/fips.py` | `cryptography` | Not an algorithm |
| `hashlib.sha256` | SHA-256: audit chain and sync ledger hashes, twin checksum, record digests for e-signatures, the digest a card signs, model file digests and the fingerprint of the model signing key, the hash of a model file in `aibom`, the SHA-256 the store keeps of a gateway key's secret and of a key record's fields, the SHA-256 of a file and of its clean copy in content intake, the fingerprint of a tool call and the digest of its result in the runaway guard (not a security function: a key for counting repeats), the digest of the gateway meter's counts that ties its file to the audit log, and the SHA-256 of a console change request, of its preview and of a console settings version (`data_plane/changes.py`, `data_plane/console_settings.py`), the SHA-256 of a CA certificate and of a CRL (`data_plane/console_trust.py`), and, in the console process, of a session cookie (the key its sessions are held under), of the client certificate a session is bound to, of each file and the manifest it serves and of its server certificate | `data_plane`, `network_sync`, `inference/model_manifest.py`, `inference/runaway.py`, `aibom.py`, `intake/parent.py`, `gateway/meter.py`, `console` | Python, system OpenSSL | Approved (FIPS 180-4) |
| `hmac.new` | HMAC-SHA256 with the audit MAC key: each audit entry's MAC. With the keystore's MAC key: the keystore file | `data_plane/__init__.py`, `keystore.py` | Python, system OpenSSL | Approved (FIPS 198-1) |
| `hmac.compare_digest` | Constant-time comparison of keys and digests, and of a test PIN's PBKDF2 output with the verifier, and in the console process of a CSRF token and of the certificate digest a session is bound to | `data_plane`, `inference/model_manifest.py`, `console` | Python | Not an algorithm |
| `hashlib.pbkdf2_hmac` | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt, of the operator passphrase: the key a recovery bundle is under (format versions 2 and 3), and the key-encryption key of a store on the `passphrase` provider. With a 16-byte salt and 600,000 iterations the 32-byte output of a test PIN, the verifier of the console's test login | `data_plane/recovery.py`, `passphrase.py`, `console_test_login.py` | Python, system OpenSSL | Approved (SP 800-132); in the OpenSSL FIPS provider |
| `hashlib.scrypt` | scrypt with the parameters a format version 1 recovery bundle names (N=2^15, r=8, p=1 as written): opening such a bundle; never used to make one | `data_plane/recovery.py` | Python, system OpenSSL | **Not approved.** The OpenSSL FIPS provider has no scrypt (`OSSL_PROVIDER-FIPS(7)`), so a version 1 bundle cannot be opened with FIPS on |
| `ec.ECDSA` | ECDSA with SHA-256: checking card signatures (gate, e-signatures, the proof a pin or card check keeps), a node's signature on an audit checkpoint, signing and checking the model manifest (`docs/MODEL_SIGNING.md`), and the signatures on a console change request and the confirm of a change (`docs/CHANGE_REQUESTS.md`) | `data_plane/operator_auth.py`, `checkpoint.py`, `inference/model_manifest.py` | `cryptography` | Approved (FIPS 186-5) for P-256, P-384, P-521, the only curves accepted |
| `ec.SECP256R1` | The curve a node signing key must be on: a checkpoint is checked only against a P-256 key | `data_plane/checkpoint.py` | `cryptography` | Not an algorithm; P-256 is an approved curve (FIPS 186-5) |
| `utils.Prehashed` | Says that the SHA-256 digest of a checkpoint is given, as the TPM signed the digest and not the text | `data_plane/checkpoint.py` | `cryptography` | Not an algorithm |
| `ec.EllipticCurvePublicKey` | Accepts EC certificates, and the pinned model signing key, on P-256, P-384 or P-521 | `data_plane/operator_auth.py`, `inference/model_manifest.py` | `cryptography` | Not an algorithm; other curves are refused |
| `ec.EllipticCurvePrivateKey` | Accepts the model signing key, on P-256, P-384 or P-521, when `models_cli sign` loads it; the kernel never generates it | `inference/model_manifest.py` | `cryptography` | Not an algorithm; other curves and key types are refused |
| `rsa.RSAPublicKey` | Accepts RSA certificates of at least 2048 bits, exponent from 65537 up to below 2^256 | `data_plane/operator_auth.py` | `cryptography` | Not an algorithm; smaller keys are refused (FIPS 186-5) |
| `padding.PKCS1v15` | RSA PKCS#1 v1.5 with SHA-256: checking RSA card signatures, the proof of a pin or card check among them | `data_plane/operator_auth.py` | `cryptography` | Approved (FIPS 186-5) |
| `--mechanism ECDSA` | The card signs a SHA-256 digest with raw ECDSA, for the gate and for the proof a pin or card check keeps (label `ngari-card-proof-v1`, no new primitive) | `data_plane/operator_auth.py` | the PIV/CAC card, through OpenSC | The card's own certificate |
| `--mechanism SHA256-RSA-PKCS` | The card signs with RSA PKCS#1 v1.5 and SHA-256 | `data_plane/operator_auth.py` | the PIV/CAC card, through OpenSC | The card's own certificate |
| `-G ecc256:null:aes128cfb` | Storage primary key: ECC P-256 with AES-128-CFB for the objects under it | `data_plane/tpm.py` | the TPM | Approved algorithms inside the TPM; the chip's own certificate |
| `-G ecc256:ecdsa-sha256:null` | The node signing key: an ECC P-256 primary that signs with ECDSA and SHA-256, for audit checkpoints | `data_plane/tpm.py` | the TPM | Approved algorithms inside the TPM (FIPS 186-5); the chip's own certificate |
| `-g sha256` | SHA-256 name algorithm for the primary and the sealed object; PCR policies use the sha256 bank | `data_plane/tpm.py` | the TPM | Approved algorithm inside the TPM; the chip's own certificate |
| `secrets.token_hex` | Random hex for temporary file, record and group name suffixes | all packages | Python, `os.urandom` | Not a security function |
| `secrets.choice` | One letter from a to f, the first character of a gateway request's identifier and of the meter's epoch | `gateway/meter.py` | Python, `os.urandom` | Not a security function |
| `secrets.token_urlsafe` | The scratch passphrase `keys selftest` uses in its own directory | `data_plane/selftest.py` | Python, `os.urandom` | Test data, not a security function |
| `os.urandom` | Outside FIPS mode: the master key, the recovery bundle salt, gate challenge and signature nonces, the id and secret of a gateway key, the id of a change request, the node id, a change's confirm code and a test login's PIN and salt (`rng.py`). In every mode: the random fill written over a file before `delete()` removes it (best effort) | `data_plane/rng.py`, `data_plane/__init__.py` | the Linux kernel | An approved generator only where the operating system's kernel is itself a validated module; in FIPS mode these values come from OpenSSL's generator instead (`ssl.RAND_bytes`) |
| `ssl.RAND_bytes` | OpenSSL's random bit generator: in FIPS mode the values `os.urandom` gives outside it (`data_plane/rng.py`), and in every mode the console's session cookies and CSRF tokens (`core/console`) | `data_plane/rng.py`, `console` | Python, system OpenSSL | Approved (SP 800-90A) where it is the FIPS provider's, as FIPS mode checks |
| `uuid.uuid4` | Agent, task and tool call ids | `agent_runtime`, `inference` | Python, `os.urandom` | Not a security function |

### The `openssl` program

The console's certificate path, CRL signature and revocation checks run the
system `openssl` program (`verify` and `crl`; `docs/CONSOLE_TRUST.md`), which
is outside the Python libraries above. It is run from an absolute, root-owned
path with an environment of `OPENSSL_CONF` alone, and with `-provider fips
-provider base -propquery fips=yes` and `-auth_level 2`, so the algorithms it
uses are the ones the configured FIPS provider offers. The arguments were run
against the 3.5.7 provider in the FIPS-only environment below, and a SHA-1 and
an MD5 chain were refused there. They have not been run against the 3.1.2
provider that CMVP certificate names, and nothing here shows that the program
itself is in a validated boundary.

### The console's TLS

The console process (`docs/CONSOLE_PROCESS.md`) terminates TLS with Python's
`ssl`, over the same system libssl and libcrypto as `hashlib`, and has no
cryptography library of its own. It serves TLS 1.3 only, with
`TLS_AES_256_GCM_SHA384` and `TLS_AES_128_GCM_SHA256`, key exchange on P-384
or P-256 and ECDSA or RSA-PSS signatures; the shipped configuration file
(`packaging/openssl/console-openssl.cnf`) sets these, and the process checks
the protocol and suite of every finished handshake again and closes one that
is not in that set. It offers no ChaCha20 suite, no X25519 and no session
ticket; the exclusion of ChaCha20 rests on the configuration file and on the
check of each finished handshake, and that of X25519 on the configuration file
alone (the check sees the protocol and suite, not the group), since Python has
no call for either. Its session cookies and CSRF tokens are 32 bytes from `ssl.RAND_bytes`
(OpenSSL's generator, the provider's under FIPS mode). Its server key is EC P-384, made by `python -m core.console keygen`
with the `openssl` program. With `NGARI_FIPS=1` it starts only when the
libraries it has loaded are the system's and `hashlib` is FIPS-only, as above.
Under the 3.5.7 provider of the FIPS-only environment it completed handshakes
with EC P-256 and RSA 3072 client certificates and refused a TLS 1.2 client
and a client that offered only ChaCha20. That shows the configuration;
whether the provider in a deployment is a validated module is the
certificate's to say.

## FIPS mode

`NGARI_FIPS=1` makes the kernel and the `keys`, `audit`, `state`, `records`
and `agents` commands refuse to run unless both libraries are FIPS-only.
Three things are measured for each library at every start: the `fips=yes`
default property is on, SHA-256 is still provided, and MD5 is refused. The
property alone is not enough, because it can be on while no algorithm loads.
Unset, `0`, `false`, `no` and `off` leave the mode off. Any other value turns
it on, so a misspelling does not run without the check.

`keys status` and `keys roles` do no cryptography and stay available.
`keys status` and the compliance report show the measurements under `fips`,
and the `key_provider` entry in the audit log records whether the mode was
required at that start. With the mode on, `keys restore` refuses a format
version 1 recovery bundle, since scrypt is not available.

The check shows that the libraries are restricted to a FIPS provider. It
cannot show that the provider is a validated module: that is a matter of the
exact version and build its CMVP certificate names.

Measured on 2026-11-20 on Debian 13, Python 3.13.5, with Debian's
`openssl-provider-fips` 3.5.7 unpacked beside the system and not installed,
`openssl fipsinstall` run on it, and an OpenSSL configuration with
`default_properties = fips=yes` given through `OPENSSL_CONF` and
`OPENSSL_MODULES`:

| Library | Result under that provider |
|---------|----------------------------|
| Python `hashlib` (system OpenSSL 3.5.7) | FIPS-only. SHA-256, HMAC-SHA256 and PBKDF2 work; OpenSSL refuses MD5 and scrypt |
| `cryptography` 50.0.0 (PyPI wheel, its own OpenSSL 4.0.1) | The property is on and no algorithm loads, SHA-256 and AES-128-CBC included: the wheel's OpenSSL does not use the system's provider. The kernel refuses to start and names this library |
| `cryptography` 50.0.0 built from source against the system OpenSSL 3.5.7 | FIPS-only, as `hashlib` is. The kernel starts |

So with the locked wheel, FIPS mode refuses to start, and with
`cryptography` built against the system OpenSSL it starts (the next
section). Python's `hashlib.md5()` falls back to Python's own
implementation when OpenSSL refuses MD5, which is why the check asks OpenSSL
directly. The kernel calls no digest that OpenSSL would refuse.

## A FIPS-only build, run and tested

Run on 2026-11-21 on Debian 13 (x86_64), Python 3.13.5, with Debian's
packages `libssl-dev`, `rustc`, `cargo` (1.85.1) and
`openssl-provider-fips` (3.5.7). They were unpacked into a directory and
named with `OPENSSL_INCLUDE_DIR`, `OPENSSL_LIB_DIR` and `OPENSSL_MODULES`
rather than installed. The commands below are that build as it is written
for packages installed in the usual way, where those variables are not
needed; that form was not the one run:

    python3 -m venv venv
    venv/bin/pip install --no-binary cryptography --require-hashes \
        -r core/kernel/requirements.txt

`--no-binary cryptography` makes pip build it from the source archive whose
hash the lock already pins, against the system's OpenSSL, so `hashlib` and
`cryptography` share one libcrypto. The provider is then set up once and
made the only source of algorithms:

    openssl fipsinstall -module /usr/lib/x86_64-linux-gnu/ossl-modules/fips.so \
        -out /etc/ssl/fipsmodule.cnf

    # openssl-fips.cnf
    openssl_conf = openssl_init
    .include /etc/ssl/fipsmodule.cnf
    [openssl_init]
    providers = provider_sect
    alg_section = algorithm_sect
    [provider_sect]
    fips = fips_sect
    base = base_sect
    [base_sect]
    activate = 1
    [algorithm_sect]
    default_properties = fips=yes

    export OPENSSL_CONF=/etc/ssl/openssl-fips.cnf NGARI_FIPS=1
    export CRYPTOGRAPHY_OPENSSL_NO_LEGACY=1   # no legacy provider to look for

What that build did:

| Check | Result |
|-------|--------|
| FIPS mode's own check | Both libraries FIPS-only: OpenSSL 3.5.7 under each, SHA-256 works, MD5 refused |
| The kernel with `NGARI_FIPS=1` | Starts; stores and reads a record, publishes an event, verifies its audit chain; the compliance report says `fips.ok: true` |
| Recovery bundle | Written and opened again (PBKDF2-HMAC-SHA256) |
| Random values | Drawn from OpenSSL's generator |
| The test suite, with the mode on | 2,742 pass, none fails, 40 are skipped |

The 40 skipped tests cannot run under such a library, and say so: 16 make a
format version 1 recovery bundle with scrypt, which the provider refuses;
11 make a card with a key the kernel refuses (secp256k1, brainpool,
RSA-1024), which the provider will not make or sign with either; 13 check
what happens on a machine whose libraries are not FIPS-only.

What this shows is that every cryptographic call the kernel makes can run
inside the system's FIPS provider, with nothing falling back. It does not
make the provider a validated module: Debian builds this one from the
3.5.7 source, and a module is validated only as the version and build a
CMVP certificate names. A deployment picks an operating system whose
provider has such a certificate and repeats the build there. The hash-pinned
lock holds for the source archive; the wheel it otherwise pins is not used.

`models_cli sign` reads the owner's signing key from a PEM file. The commands
in `MODEL_SIGNING.md` encrypt it with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC),
and `cryptography` decrypts it when the key loads; that call is not listed
above because the inventory does not see it. Before the key loads, `sign`
reads the algorithm identifiers in the file and accepts one encryption:
PKCS #8 PBES2 with PBKDF2 over HMAC with SHA-256, SHA-384 or SHA-512, and
AES-256-CBC, with 600,000 to 5,000,000 rounds and a salt of 16 bytes or more,
the figures the kernel's own PBKDF2 use has. It refuses fewer or more rounds, a shorter
salt, the legacy PEM encryption (a key derived with MD5),
scrypt, PBKDF2 with HMAC-SHA-1, PBES1 and every other cipher, so
`cryptography` is not asked to run them. A key that is not encrypted is
refused unless `--unencrypted-key` is given; no decryption runs for such a
key, and its protection is the file's. The kernel never generates the
signing key.

The manifest signature is ECDSA with SHA-256 on every accepted curve. On
P-384 and P-521 the hash, not the curve, sets the strength: 128 bits, the
same as on P-256.

## What a FIPS deployment needs

1. **A validated module under every call.** Build `cryptography` from
   source against the system OpenSSL instead of the PyPI wheel, so both it
   and Python's `hashlib` use one libcrypto, and configure that OpenSSL to
   load its FIPS provider by default (`default_properties = fips=yes`); the
   section above gives the commands and what a run of them showed. A
   provider is validated only as the exact version and build its CMVP
   certificate names, so check the certificate before relying on a package.
   Then set `NGARI_FIPS=1`, so a machine without that setup does not start.
2. **A recovery bundle without scrypt.** In place: `keys export-recovery`
   writes format version 2, derived with PBKDF2-HMAC-SHA256 (SP 800-132).
   A version 1 bundle, derived with scrypt, still restores on a machine
   without FIPS on; export a new bundle after restoring from one.
3. **Approved random numbers.** In place for what the kernel draws: with
   `NGARI_FIPS=1` the master key, every Fernet IV, the recovery salt,
   the challenge and signature nonces and the id and secret of a gateway
   key come from OpenSSL's random bit
   generator (`ssl.RAND_bytes`), which is the FIPS provider's once Python's
   OpenSSL is restricted to it, as FIPS mode checks. Fernet draws its IV
   inside the library with no way to supply one, so in FIPS mode the kernel
   builds the token itself from AES-128-CBC and HMAC-SHA256
   (`data_plane/rng.py`); the format is the same, and a test compares the
   two byte for byte. A generator that fails stops the operation; the
   operating system's is never used in its place. Outside FIPS mode these
   values come from `os.urandom`. A master key made before FIPS mode was
   turned on is not replaced by this.
4. **Algorithm limits**, already in place: card certificates on curves
   other than P-256, P-384 and P-521, RSA under 2048 bits or with an
   exponent under 65537 or of 2^256 or more, and other key types are
   refused when pinning, at
   the gate and when signing, and reported invalid when checking.
5. **Hardware with its own certificates.** The TPM and the PIV/CAC card do
   their own cryptography. Look up each chip's certificate on the CMVP list,
   and check that the TPM runs in its FIPS mode: `tpm2_getcap
   properties-fixed` shows `TPM2_PT_MODES` (the software TPM used in tests
   reports `0x0`). SoftHSM and the software TPM used in tests are not
   validated.
6. **A lab's view of HKDF.** In a store with one master key the audit MAC
   key and the state key are derived from it with HKDF. Whether that use is
   approved, or needs an SP 800-108 KDF, is for the testing lab. A store
   with a keystore derives nothing: its records, state and audit keys are
   random and independent, and so are those of a new `tpm2` store.

Release verification (`scripts/release.py verify`, `RELEASING.md`) runs
outside the kernel with OpenSSH and is not covered here.

The offline install kit (`scripts/offline_kit.py`, `docs/OFFLINE_INSTALL.md`)
also runs outside the kernel. It checks files and prints the fingerprint of
the release public key with SHA-256 from `hashlib`, lets pip check the wheel
hashes in the lock (SHA-256), and calls `release.py verify` for a signature.
It adds no cryptographic call to the kernel.
