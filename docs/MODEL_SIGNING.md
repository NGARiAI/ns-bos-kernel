# Signed models

A model's owner signs a list of the models released: name, SHA-256 digest
and size. The machine pins the owner's public key. When an application
selects a model through `InferenceEngineManager`, the kernel refuses it
unless the signed list names it with the digest and size the kernel can
learn for it. Nothing is fetched: the key and the list are files on the
machine, and the check uses no network beyond the loopback call the
inference client already makes.

This page says what the check covers and what it does not. The kernel does
not load model weights; the inference engine (Ollama, llama.cpp, vLLM) does.
The check sits where the kernel chooses a model, and it can verify only what
the kernel can see at that point.

## Where the kernel checks

`InferenceEngineManager.generate`, `chat` and `chat_with_tools` check the
model before the first request to an engine. The manager never loads, pulls
or creates a model (`tests/test_security_claims.py`), and the check does not
change that.

| Engine | What the kernel learns | Compared with the signed entry |
|--------|------------------------|--------------------------------|
| Ollama | The digest and size Ollama reports for the model in its tag list (loopback, `/api/tags`), read at each selection | Digest and size |
| llama.cpp, vLLM | Nothing from the server. The kernel hashes the file registered with `register_model_file(name, path)` or the `model_files` argument | SHA-256 and size of that file |

A model name with no tag is looked up as `name:latest` on Ollama. A model
on llama.cpp or vLLM with no registered file is refused, because the kernel
has nothing to compare. A refused model is not tried on another engine. A
digest that is not 64 hex digits, a size that is not a whole number, or a
model name that is not text is no evidence, and the model is refused.

A registered path may be a symbolic link; the kernel follows it. The file is
opened once, and the hash, the size and the stamp the hash is kept under all
come from that one open file, so a link moved meanwhile cannot attach one
file's hash to another.

The clients (`OllamaInterface`, `LlamaCppInterface`, `VLLMInterface`) called
directly do not check; the manager is the selection point.

## Turning it on

Checking is off until a signing key is pinned. With a key pinned, or with
`NGARI_REQUIRE_SIGNED_MODELS=1`, every selection is checked. A pinned key
that cannot be read, or a manifest that is missing or does not check,
refuses every model; it never turns checking off. With the variable set and
no key pinned, every model is refused. The manager logs `Model signing: off`
at start when checking is off, and `get_status()` reports
`model_signing` with `enforced`, `key_pinned` and `required_by_environment`.

Set `NGARI_REQUIRE_SIGNED_MODELS=1` in production. Without it, checking
depends on the key file being there when the manager starts: a manager
started after the key file is removed checks nothing.

Only a key file that is plainly absent counts as not pinned. When the kernel
cannot examine the place the key belongs (no permission to search the
directory, a link loop, a file where a directory belongs, a path the system
refuses), the key counts as pinned and unusable, and every model is refused
as `bad key`. Run `pin` as the user the kernel runs as, so that user can
read the key. The key and the manifest are opened without waiting and read
only when they are regular files: a pipe or a device in their place is
refused and never waited on, and a link to a regular file is followed.

Once a manager has seen checking on, checking stays on for the life of that
manager. If the key file is then removed, every model is refused as
`no key`. The manager logs one warning and calls the audit hook with
`model_key_missing`, the resource `signer.pem` and the detail `reason`:
`key missing`, once each time the key goes.

| Variable | Default | Meaning |
|----------|---------|---------|
| `NGARI_REQUIRE_SIGNED_MODELS` | unset | `1`, `true`, `yes` or `on`: check even when no key is pinned, which refuses every model until one is |
| `NGARI_DATA_DIR` | `~/.ngari/kernel` | The key and the manifest live in `sovereign/models/` below it |

Both files are read on every selection, so a key pinned or a manifest
replaced takes effect at the next call.

The hash of a registered file is kept under the file's device, inode, size,
modification time and change time, so a large model is read once. It is not
kept when any of these moved while the file was read, or when the file
changed in the last two seconds: such a file is read again at the next
selection.

A file has settled when its change time is two seconds or more behind the
system clock. The change time is set by this machine when the file is
written or copied, so a modification time that a copy preserved, even one
ahead of the clock, does not count. The kernel asks this each time it would
use a kept hash, not only when it stores one. The clock is read before the
file is read, so a read that takes longer than two seconds does not settle
a file that had just changed when the read began.

A machine whose clock is behind a file's change time reads that file again
at every selection until the clock passes the change time by two seconds.
This is deliberate: while the clock is behind, a write can give the file
the same times it had, and a kept hash would cover the changed content. A
clock set back below the change time drops the kept hash for the same
reason. Set the clock right to stop the reads. A hash that is not kept is
logged once for each file, as a warning with no path.

## The manifest

One JSON object in `sovereign/models/manifest.json`, at most 1 MiB:

    {
      "version": 1,
      "signed_at": "2026-11-24T09:30:00Z",
      "key": "<SHA-256 of the signer's public key, DER, in hex>",
      "models": [
        {"name": "qwen3:32b", "sha256": "<64 hex digits>", "size": 19841234567}
      ],
      "signature": "<hex>"
    }

The owner signs `ngari-model-manifest-v1`, a NUL byte and the manifest's
canonical JSON without `signature` (keys sorted, no spaces, ASCII), with
ECDSA over SHA-256. A change to any field breaks the signature. A manifest
is refused when:

- it has a field more or fewer than the six above, a version other than 1,
  a bad time, key or signature, or no models, or more than 4096;
- an entry has other fields than `name`, `sha256` and `size`, a name outside
  1 to 128 letters, digits and `. _ : / @ + -` starting with a letter or
  digit, a digest that is not 64 lowercase hex digits, or a size that is not
  a whole number of bytes;
- two entries have the same name;
- `key` is not the fingerprint of the pinned key;
- the signature does not check against the pinned key.

For an Ollama model, `sha256` is the digest Ollama reports for it (the ID
`ollama list` shows, in full) and `size` is the size it reports. For a
model served from a file, `sha256` and `size` are those of the file.
Keys are EC on P-256, P-384 or P-521. The manifest has no expiry and no
revocation: replace it with a newly signed one, and an older signed
manifest still checks if it is put back.

## Keys and commands

The owner makes the signing key once, on a machine that is not the
inference host, and keeps the private key off the deployed machines. The
commands need OpenSSL 3.2 or later: OpenSSL 3.0 and 3.1 have no `-saltlen`
and write an 8-byte salt, which `sign` refuses (`key encryption`), so on a
machine with one of those the key is made on another machine.

    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
      | openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 \
        -iter 600000 -saltlen 16 -out signer.key
    openssl pkey -in signer.key -pubout -out signer.pub

The commands run offline from the installed kernel, as `ns-bos models` or as
`python -m core.kernel.inference.models_cli`:

    ns-bos models digest FILE...
    ns-bos models sign --key signer.key \
        --out manifest.json --model tiny.gguf=./tiny.gguf \
        --entry qwen3:32b=<digest>:<size>
    ns-bos models verify --key signer.pub \
        --manifest manifest.json --model tiny.gguf=./tiny.gguf
    ns-bos models pin --key signer.pub
    ns-bos models status

`digest` prints `SHA256:SIZE` for each file. `sign` hashes each `--model`
file, takes each `--entry` as given, and writes the manifest through a
synced temporary file and a rename, so a failed run leaves the old file. The
key's passphrase comes from `--passphrase-file` or the terminal, never from
argv or the environment. `verify` checks the manifest against a public key
and, for each `--model`, the file against its entry. `status` prints
whether checking is on. The commands exit 0 when done, 1 when refused or
failed, and 2 on a usage error.

`sign` takes a private key file that holds one PEM block, encrypted as
PKCS #8 PBES2 with PBKDF2 over HMAC with SHA-256, SHA-384 or SHA-512 and
AES-256-CBC, with 600,000 to 5,000,000 rounds and a salt of 16 bytes or more,
which is what the `openssl pkcs8` command above writes with its
`-iter 600000 -saltlen 16`. It refuses fewer or more rounds, a shorter salt, a length or
round count not in DER's one encoding, the legacy PEM
encryption, any block with PEM header lines, scrypt, PBKDF2 with SHA-1 and
any other cipher (`key encryption`), and a key that is not encrypted
(`unencrypted key`) unless `--unencrypted-key` is given for a key kept in a
protected file. A key encrypted by a tool that uses fewer rounds is
converted with the same `openssl pkcs8` command.

`pin` reads the key file once, refuses a file that holds more than one PEM
block or anything but an EC public key, and writes the key it checked, as
one `PUBLIC KEY` block, to `sovereign/models/signer.pem`, mode 0600. The
bytes of the input file are not copied. It makes each missing directory on
the way with mode 0700, and refuses when the data directory, `sovereign` or
`sovereign/models` is a link, is owned by another user, or can be written by
group or others. It opens the data directory by its path, then `sovereign`
inside it and `models` inside that, never following a link, checks each one
it opened, whether found or made by this run, and writes the key through
the open `models` directory. The path above the data directory is taken as
the system resolves it; keep it out of other users' reach. `pin` refuses
when a key is there: to replace the pinned key, remove that file by hand.

`pin` needs `NGARI_DATA_DIR` set to the resolved path of the data
directory: a data directory that is a symbolic link is refused, and a bind
mount works. It must run as the user that owns the data directory; root
cannot pin into a directory a service user owns. `sign` does not check the
directories of `--out`: it writes the manifest where it is told.

When the key or the manifest is in place and its directory cannot be
synced, the command says so and exits 1 (`not synced`); a later `pin` syncs
the directory before it answers that a key is already pinned. When `pin`
cannot remove its temporary file beside the key, it names that file and
exits 1 (`temporary file`).

`sign` prints the first 16 digits of the key's fingerprint and never the key. Copy the signed
manifest to `sovereign/models/manifest.json` on each machine.

## What a refusal looks like

`ModelRefused`, a `RuntimeError` with a `reason`, is raised before any request
reaches the engine. The reason is one of these fixed words:

| Reason | Meaning |
|--------|---------|
| `no key` | No key is pinned, and `NGARI_REQUIRE_SIGNED_MODELS` is set or the manager has seen checking on |
| `bad key` | The pinned key cannot be read, its place cannot be examined, or it is not one EC public key on an accepted curve |
| `no manifest` | No manifest file |
| `bad manifest` | The manifest cannot be read, is not JSON, has the wrong shape or repeats an entry |
| `wrong key` | The manifest names a different signing key than the pinned one |
| `bad signature` | The signature does not check |
| `not listed` | The manifest does not name the model |
| `unverifiable` | The engine reports no digest for the model or one that is not a SHA-256, or a size that is not a whole number, no file is registered for it, or the model name is not text |
| `unreadable` | The registered file cannot be read or is not a regular file |
| `digest mismatch` | The digest differs from the signed one |
| `size mismatch` | The size differs from the signed one |

Every refusal is logged as a warning: `Model refused:` with the reason, the
engine and the model name, or `-` for a name a manifest could not list.
That line is the default record of a refusal.

A refusal reaches the audit log when the manager comes from
`NSBOSKernel.inference_manager()`, which reads the key and the manifest from
the kernel's own data directory and passes the kernel's audit method, or when
the application passes a hook: `InferenceEngineManager(audit=...)`. The
manager calls
`audit(action, resource, details)` with `model_refused`, the model name as
the resource, or `-` for a name a manifest could not list, and the details
`reason` and `engine`. A
hook that calls the data plane's `record` with actor `kernel` writes a keyed
entry (`AUDIT_LOG.md`). With no hook, no audit entry is written. If the hook
fails, the failure is logged and the model stays refused.

No key, signature, digest or path goes into the entry, the message or the
log.

## What it does not cover

- The kernel does not read the weights an engine loads. For Ollama, the
  digest is the engine's own report: an engine that reports a signed digest
  while serving other weights, or a blob changed on disk under an unchanged
  manifest, is not detected.
- For llama.cpp and vLLM, the kernel hashes the file the application
  registered. It cannot tell which file the server was started with, so a
  server started on another file passes.
- A file's hash is kept until its device, inode, size, modification time or
  change time moves, or the clock falls behind the change time. A clock set
  back and forward again between two selections is not seen. A change more than two seconds after the last one that
  keeps all five is not seen. A write through a shared writable memory
  mapping to a page that is already dirty does not move the modification or
  change time until the page is written back, so a kept hash can cover
  content that has changed since; this is the same kind of gap as the one
  between the check and the engine's use.
- A model the manifest lists for llama.cpp or vLLM is not selected when no
  engine is named and Ollama is running: Ollama comes first, the name is
  looked up there, and the refusal is not followed by a try on another
  engine. Name the engine for such a model.
- Checking that is on only because a key is pinned is off for a manager
  started after the key file is removed. `NGARI_REQUIRE_SIGNED_MODELS=1`
  closes that.
- The check happens at selection. A model replaced between the check and the
  engine's use is not caught.
- Code that calls an engine client directly does not pass through the check.
- An application that never sets a key and never sets
  `NGARI_REQUIRE_SIGNED_MODELS` gets no check.
- Whoever can write `sovereign/models/` can pin another key. Keep that
  directory owner-only.
- The pin and replacement of the key are not audited. A key that goes
  missing while a manager runs, and each refusal, reach the audit log when
  the manager comes from `NSBOSKernel.inference_manager()` or the application
  passes a hook.

## Cryptography

ECDSA with SHA-256 over P-256, P-384 or P-521 (FIPS 186-5) checks and
makes the signature; SHA-256 (FIPS 180-4) hashes model files and fingerprints
the key. The hash is SHA-256 on every curve, so a P-384 or P-521 key gives
the 128 bits of strength SHA-256 gives, no more. Both are in `FIPS.md`. This
page claims no FIPS 140-3 compliance.
