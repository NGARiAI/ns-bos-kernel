"""Signed model manifests (docs/MODEL_SIGNING.md): the models a machine may
use, listed by the owner who releases them.

A manifest is one JSON object: a version, the time it was signed, the
fingerprint of the signing key, and a list of models, each a name, a SHA-256
digest and a size in bytes. The owner signs MANIFEST_LABEL, a NUL byte and
the manifest's canonical JSON without its signature, with ECDSA over
SHA-256, so a change to any field breaks the signature. The machine pins the
owner's public key in sovereign/models/signer.pem and keeps the manifest in
sovereign/models/manifest.json; nothing is fetched.

ModelPolicy decides, for each model an application selects, whether the
manifest lists it. Once it has seen checking on it keeps it on, so a key that
goes missing refuses every model. The caller supplies what it learned about the model (a
digest and size the engine reports, or a file it hashed), and compare()
checks that against the signed entry. The kernel never reads the weights an
engine loads; docs/MODEL_SIGNING.md says what that leaves unchecked.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from model_names import name_problem

logger = logging.getLogger(__name__)

MANIFEST_VERSION = 1
MANIFEST_LABEL = b"ngari-model-manifest-v1"
REQUIRE_ENV = "NGARI_REQUIRE_SIGNED_MODELS"
_REQUIRE_ON = frozenset({"1", "true", "yes", "on"})
MODELS_DIR = "models"
KEY_FILE = "signer.pem"
MANIFEST_FILE = "manifest.json"
MAX_BYTES = 1024 * 1024  # a manifest or a key file
MAX_MODELS = 4096
CURVES = frozenset({"secp256r1", "secp384r1", "secp521r1"})
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FIELDS = {"version", "signed_at", "key", "models", "signature"}
ENTRY_FIELDS = {"name", "sha256", "size"}
HASH_BLOCK = 1024 * 1024
# A file changed this recently can change again inside one timestamp tick, so
# its hash is not kept until the file has stayed the same this long.
SETTLE_NS = 2_000_000_000
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HEX = re.compile(r"(?:[0-9a-f]{2})+", re.ASCII)
_PEM_BEGIN = b"-----BEGIN "
_PEM_BLOCK = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL
)
# The one encryption `sign` accepts on a private key file: PKCS #8 PBES2, with
# PBKDF2 over HMAC with SHA-256, SHA-384 or SHA-512, and AES-256-CBC.
_PBES2 = bytes.fromhex("2a864886f70d01050d")
_PBKDF2 = bytes.fromhex("2a864886f70d01050c")
_HMAC_SHA2 = frozenset(
    {
        bytes.fromhex("2a864886f70d0209"),  # hmacWithSHA256
        bytes.fromhex("2a864886f70d020a"),  # hmacWithSHA384
        bytes.fromhex("2a864886f70d020b"),  # hmacWithSHA512
    }
)
_AES_256_CBC = bytes.fromhex("60864801650304012a")
KEY_ITERATIONS = 600_000
KEY_MAX_ITERATIONS = 5_000_000
KEY_SALT_BYTES = 16
DER_DEPTH = 8
_CONVERT = (
    f"openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter {KEY_ITERATIONS}"
)


class ModelManifestError(Exception):
    """A manifest or key that cannot be used; reason is a short fixed word
    for the audit log and for the commands."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.reason = reason


class ModelRefused(RuntimeError):
    """A model the kernel will not use; reason is a short fixed word."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.reason = reason


def require_signed_models(environ=None) -> bool:
    """Whether NGARI_REQUIRE_SIGNED_MODELS is 1, true, yes or on."""
    env = os.environ if environ is None else environ
    return (env.get(REQUIRE_ENV) or "").strip().lower() in _REQUIRE_ON


def models_dir(environ=None) -> Path:
    """sovereign/models under $NGARI_DATA_DIR (default ~/.ngari/kernel)."""
    env = os.environ if environ is None else environ
    base = env.get("NGARI_DATA_DIR") or str(Path.home() / ".ngari" / "kernel")
    return Path(base) / "sovereign" / MODELS_DIR


def canonical(value: dict) -> bytes:
    """One byte string per value: keys sorted, no spaces, ASCII only."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def body(manifest: dict) -> dict:
    """The manifest without its signature: what the owner signs."""
    return {k: v for k, v in manifest.items() if k != "signature"}


def signed_message(manifest_body: dict) -> bytes:
    return MANIFEST_LABEL + b"\0" + canonical(manifest_body)


def key_fingerprint(public_key) -> str:
    """SHA-256 of the key's DER SubjectPublicKeyInfo, in hex."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _read_limited(path: Path, what: str, *, regular: bool = True) -> bytes:
    """At most MAX_BYTES of the file at path, plus one byte to show it is too
    long. With regular set the file must be a regular file: the path is looked
    at before it is opened, so a pipe or a device is never opened, and the
    descriptor that is read is looked at again. It is opened without waiting
    and without a controlling terminal. A link to a regular file is followed."""
    try:
        if regular and not stat.S_ISREG(os.stat(path).st_mode):
            raise ModelManifestError(
                f"{path!s:.200} is not a regular file", "unreadable"
            )
        fd = os.open(
            path,
            os.O_RDONLY
            | os.O_CLOEXEC
            | (os.O_NONBLOCK | os.O_NOCTTY if regular else 0),
        )
    except FileNotFoundError:
        raise ModelManifestError(f"no {what} at {path}", "missing") from None
    except (OSError, ValueError) as exc:  # ValueError: a NUL in the path
        raise ModelManifestError(
            f"{path!s:.200} cannot be read ({_why(exc)})", "unreadable"
        ) from None
    try:
        if regular and not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ModelManifestError(
                f"{path!s:.200} is not a regular file", "unreadable"
            )
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(MAX_BYTES + 1)
    except OSError as exc:
        raise ModelManifestError(
            f"{path!s:.200} cannot be read ({_why(exc)})", "unreadable"
        ) from None
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise ModelManifestError(f"{path} is over {MAX_BYTES} bytes", "malformed")
    return data


def _why(exc: Exception) -> str:
    return getattr(exc, "strerror", None) or "not a usable path"


def load_public_key(path: Path):
    """The EC public key in a PEM file, on P-256, P-384 or P-521, or
    ModelManifestError. The file is read once. A file that holds a private
    key, a certificate, any other kind of key or more than one PEM block is
    refused."""
    data = _read_limited(Path(path), "public key")
    if data.count(_PEM_BEGIN) != 1:
        raise ModelManifestError(
            f"{path} must hold one PEM block, a public key", "bad key"
        )
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, UnsupportedAlgorithm):
        raise ModelManifestError(f"{path} is not a PEM public key", "bad key") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name not in CURVES:
        raise ModelManifestError(
            f"{path} is not an EC public key on P-256, P-384 or P-521", "bad key"
        )
    return key


def public_pem(public_key) -> bytes:
    """The key as one PEM SubjectPublicKeyInfo block: what `pin` writes."""
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _der(data: bytes, depth: int = 0) -> list[tuple[int, object]]:
    """The values in DER data as (tag, bytes), and a SEQUENCE as (tag, the
    values inside it). ValueError or IndexError when a value is cut short, a
    length is not written the one way DER allows (the short form below 128,
    no leading zero octet, never indefinite), or SEQUENCEs nest deeper than
    DER_DEPTH."""
    if depth > DER_DEPTH:
        raise ValueError("nested too deep")
    found = []
    at = 0
    while at < len(data):
        tag, length = data[at], data[at + 1]
        at += 2
        if length & 0x80:
            octets = data[at : at + (length & 0x7F)]
            length = int.from_bytes(octets, "big")
            if length < 0x80 or octets[0] == 0:
                raise ValueError("length")
            at += len(octets)
        value = data[at : at + length]
        if len(value) != length:
            raise ValueError("cut short")
        at += length
        found.append((tag, _der(value, depth + 1) if tag == 0x30 else value))
    return found


def _accepted_key_encryption(der: bytes) -> bool:
    """Whether der is a PKCS #8 EncryptedPrivateKeyInfo under PBES2 with
    PBKDF2 (a salt of KEY_SALT_BYTES or more, KEY_ITERATIONS to
    KEY_MAX_ITERATIONS rounds in DER's one encoding, HMAC with SHA-256,
    SHA-384 or SHA-512) and AES-256-CBC."""
    try:
        tree = _der(der)
    except (ValueError, IndexError):
        return False
    match tree:
        case [
            (
                0x30,
                [
                    (
                        0x30,
                        [
                            (0x06, scheme),
                            (
                                0x30,
                                [
                                    (
                                        0x30,
                                        [
                                            (0x06, kdf),
                                            (
                                                0x30,
                                                [
                                                    (0x04, salt),
                                                    (0x02, rounds),
                                                    *key_length,
                                                    (0x30, [(0x06, prf), *_]),
                                                ],
                                            ),
                                        ],
                                    ),
                                    (0x30, [(0x06, cipher), (0x04, _)]),
                                ],
                            ),
                        ],
                    ),
                    (0x04, _),
                ],
            )
        ]:
            pass
        case _:
            return False
    return (
        scheme == _PBES2
        and kdf == _PBKDF2
        and prf in _HMAC_SHA2
        and cipher == _AES_256_CBC
        and len(salt) >= KEY_SALT_BYTES
        and [tag for tag, _ in key_length] in ([], [0x02])
        # DER writes a whole number one way, and no count in the accepted
        # range begins with a zero octet.
        and rounds[:1] != b"\0"
        and KEY_ITERATIONS
        <= int.from_bytes(rounds, "big", signed=True)
        <= KEY_MAX_ITERATIONS
    )


def check_key_encryption(data: bytes, path, *, allow_unencrypted: bool) -> None:
    """ModelManifestError unless data is one PEM private key block that is
    encrypted with PKCS #8 PBES2 (PBKDF2 with a salt of 16 bytes or more and
    600,000 to 5,000,000 rounds over HMAC with SHA-256, SHA-384 or SHA-512, and
    AES-256-CBC), or is not encrypted and allow_unencrypted is set. The
    reasons: "bad key" for anything but one private key block, "key
    encryption" for any other encryption and for a block with PEM header
    lines, "unencrypted key"."""
    blocks = _PEM_BLOCK.findall(data)
    if (
        len(blocks) != 1
        or data.count(_PEM_BEGIN) != 1
        or not blocks[0][0].endswith(b"PRIVATE KEY")
    ):
        raise ModelManifestError(
            f"{path} must hold one PEM block, a private key", "bad key"
        )
    label, text = blocks[0]
    if label == b"ENCRYPTED PRIVATE KEY":
        try:
            der = base64.b64decode(b"".join(text.split()), validate=True)
        except ValueError:
            der = b""
        if not _accepted_key_encryption(der):
            raise ModelManifestError(
                f"{path} is encrypted with something other than PBES2 with "
                f"PBKDF2-HMAC-SHA-256, SHA-384 or SHA-512 ({KEY_ITERATIONS} to "
                f"{KEY_MAX_ITERATIONS} rounds, a salt of {KEY_SALT_BYTES} bytes or "
                "more) and "
                f"AES-256-CBC; convert it with: {_CONVERT}",
                "key encryption",
            )
    elif b":" in text:
        # Base64 has no colon: a line with one is a PEM header, which is how
        # the legacy encryption names its cipher.
        raise ModelManifestError(
            f"{path} has PEM header lines, as the legacy PEM encryption does; "
            f"convert it with: {_CONVERT}",
            "key encryption",
        )
    elif not allow_unencrypted:
        raise ModelManifestError(
            f"{path} is not encrypted; encrypt it, or pass --unencrypted-key for "
            "a key kept in a protected file",
            "unencrypted key",
        )


def load_private_key(
    path: Path, passphrase: bytes | None, *, allow_unencrypted: bool = False
):
    """The EC private key in a PEM file, or ModelManifestError. The file is
    read once and must pass check_key_encryption."""
    data = _read_limited(Path(path), "private key", regular=False)
    check_key_encryption(data, path, allow_unencrypted=allow_unencrypted)
    try:
        key = serialization.load_pem_private_key(data, passphrase)
    except TypeError:
        if passphrase is not None:
            raise ModelManifestError(
                f"{path} is not encrypted, but a passphrase was given", "bad key"
            ) from None
        raise ModelManifestError(
            f"{path} is encrypted: give its passphrase", "passphrase"
        ) from None
    except (ValueError, UnsupportedAlgorithm):
        raise ModelManifestError(
            f"{path} is not a PEM private key, or the passphrase is wrong", "bad key"
        ) from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name not in CURVES:
        raise ModelManifestError(
            f"{path} is not an EC private key on P-256, P-384 or P-521", "bad key"
        )
    return key


def _time(value) -> datetime:
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise ModelManifestError(
            "signed_at must be a UTC time like 2026-11-14T09:30:00Z", "malformed"
        ) from None


def check_entries(models) -> None:
    """ModelManifestError("malformed") unless models is a non-empty list of
    entries, each exactly a valid name, SHA-256 and size, with no name twice."""

    def bad(why: str) -> ModelManifestError:
        return ModelManifestError(f"the manifest is malformed: {why}", "malformed")

    if not isinstance(models, list) or not 0 < len(models) <= MAX_MODELS:
        raise bad(f"models must be a list of 1 to {MAX_MODELS} entries")
    seen = set()
    for entry in models:
        if not isinstance(entry, dict) or set(entry) != ENTRY_FIELDS:
            raise bad("each model must hold exactly name, sha256 and size")
        problem = name_problem(entry["name"])
        if problem:
            raise bad(problem)
        if entry["name"] in seen:
            raise ModelManifestError(
                f"the manifest lists {entry['name']!r} twice", "duplicate"
            )
        seen.add(entry["name"])
        digest = entry["sha256"]
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise bad("sha256 must be 64 lowercase hex digits")
        size = entry["size"]
        if type(size) is not int or size < 0:
            raise bad("size must be a whole number of bytes, 0 or more")


def check_shape(manifest) -> None:
    """ModelManifestError("malformed" or "duplicate") unless manifest has the
    version 1 shape."""

    def bad(why: str) -> ModelManifestError:
        return ModelManifestError(f"the manifest is malformed: {why}", "malformed")

    if not isinstance(manifest, dict) or set(manifest) != FIELDS:
        raise bad(f"it must hold exactly {', '.join(sorted(FIELDS))}")
    version = manifest["version"]
    if type(version) is not int or version != MANIFEST_VERSION:
        raise bad(f"version {version!r} is not {MANIFEST_VERSION}")
    _time(manifest["signed_at"])
    if not isinstance(manifest["key"], str) or not _SHA256.fullmatch(manifest["key"]):
        raise bad("key must be 64 lowercase hex digits")
    check_entries(manifest["models"])
    signature = manifest["signature"]
    if not isinstance(signature, str) or not _HEX.fullmatch(signature):
        raise bad("signature must be lowercase hex")


def read_manifest(path: Path) -> dict:
    """The manifest in path, or ModelManifestError: missing, too large or not
    JSON. Its shape is checked by verify_manifest."""
    data = _read_limited(Path(path), "manifest")
    try:
        return json.loads(data)
    except (ValueError, RecursionError):
        raise ModelManifestError(f"{path} is not JSON", "malformed") from None


def verify_manifest(manifest, public_key) -> dict[str, dict]:
    """The manifest's entries by name, or ModelManifestError naming the first
    thing wrong: its shape, a repeated entry, a signing key other than
    public_key, or the signature."""
    check_shape(manifest)
    if not hmac.compare_digest(manifest["key"], key_fingerprint(public_key)):
        raise ModelManifestError(
            "the manifest names a different signing key than the pinned one",
            "wrong key",
        )
    try:
        public_key.verify(
            bytes.fromhex(manifest["signature"]),
            signed_message(body(manifest)),
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError):
        raise ModelManifestError(
            "the manifest's signature does not check", "bad signature"
        ) from None
    return {entry["name"]: entry for entry in manifest["models"]}


def sign_manifest(private_key, entries: list[dict], signed_at: datetime | None = None):
    """A signed manifest for entries (name, sha256, size), or
    ModelManifestError if the entries do not form a valid list."""
    check_entries(entries)
    when = (signed_at or datetime.now(timezone.utc)).strftime(TIME_FORMAT)
    unsigned = {
        "version": MANIFEST_VERSION,
        "signed_at": when,
        "key": key_fingerprint(private_key.public_key()),
        "models": [dict(entry) for entry in entries],
    }
    signature = private_key.sign(signed_message(unsigned), ec.ECDSA(hashes.SHA256()))
    return {**unsigned, "signature": signature.hex()}


def _open_for_hashing(path) -> int:
    """A read-only descriptor for path. A symbolic link is followed: the
    file it names at this moment is the one the descriptor holds."""
    return os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)


def _hash_descriptor(fd: int) -> tuple[str, int]:
    """The SHA-256 and the number of the bytes read from fd to its end."""
    digest, size = hashlib.sha256(), 0
    while block := os.read(fd, HASH_BLOCK):
        digest.update(block)
        size += len(block)
    return digest.hexdigest(), size


def _stamp(info: os.stat_result) -> tuple:
    """What identifies one state of one file."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def file_digest(path: Path) -> tuple[str, int]:
    """The SHA-256 and size of a regular file, opened once and read once.
    ModelManifestError if it cannot be read or is not a regular file."""
    try:
        fd = _open_for_hashing(path)
    except (OSError, ValueError) as exc:
        raise ModelManifestError(
            f"{path!s:.200} cannot be read ({_why(exc)})", "unreadable"
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ModelManifestError(f"{path} is not a regular file", "unreadable")
        return _hash_descriptor(fd)
    except OSError as exc:
        raise ModelManifestError(
            f"{path} cannot be read ({_why(exc)})", "unreadable"
        ) from None
    finally:
        os.close(fd)


# Every reason a ModelRefused carries (docs/MODEL_SIGNING.md).
REFUSAL_REASONS = frozenset(
    {
        "no key", "bad key", "no manifest", "bad manifest", "wrong key",
        "bad signature", "not listed", "unverifiable", "unreadable",
        "digest mismatch", "size mismatch",
    }
)  # fmt: skip

# What a manifest that cannot be read or has the wrong shape is refused as.
_MANIFEST_REASONS = {
    "missing": "no manifest",
    "unreadable": "bad manifest",
    "malformed": "bad manifest",
    "duplicate": "bad manifest",
}


class ModelPolicy:
    """Whether a model may be used, by the pinned key and the signed manifest
    in one directory.

    Checking is on when a key is pinned there, or when
    NGARI_REQUIRE_SIGNED_MODELS is set. Both files are read on every call, so
    a key pinned or a manifest replaced takes effect at the next selection.
    A pinned key that cannot be used refuses every model; it never turns
    checking off. Only a key file that is plainly absent counts as not
    pinned: a key whose place cannot be examined counts as pinned and
    unusable. Once this object has seen checking on, checking stays on for
    its life, and a key that has gone refuses every model.
    """

    def __init__(self, directory: Path | None = None, environ=None, clock=None):
        self.environ = environ
        self.directory = Path(directory) if directory else models_dir(environ)
        self.clock = clock or time.time_ns
        self._files: dict[Path, tuple[tuple, str, int]] = {}
        # The paths whose hash was not kept and has been logged as such.
        self._logged_unkept: set[Path] = set()
        self._lock = threading.Lock()
        self._seen_on = False

    @property
    def key_path(self) -> Path:
        return self.directory / KEY_FILE

    @property
    def manifest_path(self) -> Path:
        return self.directory / MANIFEST_FILE

    def _key_state(self) -> str:
        """absent when the key file is plainly not there, unusable when its
        place cannot be examined (no permission, a link loop, a file where a
        directory belongs, a path the system refuses), else pinned."""
        try:
            os.lstat(self.key_path)
        except FileNotFoundError:
            return "absent"
        except (OSError, ValueError):
            return "unusable"
        return "pinned"

    def key_pinned(self) -> bool:
        """False only when the key file is plainly absent."""
        return self._key_state() != "absent"

    def _on_now(self) -> bool:
        return self.key_pinned() or require_signed_models(self.environ)

    def enforced(self) -> bool:
        """Whether models are checked: a key is pinned, the environment
        requires it, or an earlier call found either."""
        if self._on_now():
            self._seen_on = True
        return self._seen_on

    def held_on(self) -> bool:
        """Whether checking is on only because it was on earlier: no key is
        pinned now and the environment does not require checking."""
        return self._seen_on and not self._on_now()

    def status(self) -> dict:
        return {
            "enforced": self.enforced(),
            "key_pinned": self.key_pinned(),
            "required_by_environment": require_signed_models(self.environ),
        }

    def entry(self, name: str) -> dict:
        """The signed entry for name, or ModelRefused: no pinned key, a key or
        manifest that does not check, or a model the manifest does not list."""
        state = self._key_state()
        if state == "absent":
            raise ModelRefused("no signing key is pinned", "no key")
        if state == "unusable":
            raise ModelRefused("the pinned signing key cannot be used", "bad key")
        try:
            key = load_public_key(self.key_path)
        except ModelManifestError:
            raise ModelRefused(
                "the pinned signing key cannot be used", "bad key"
            ) from None
        try:
            entries = verify_manifest(read_manifest(self.manifest_path), key)
        except ModelManifestError as exc:
            reason = _MANIFEST_REASONS.get(exc.reason, exc.reason)
            raise ModelRefused(
                f"the model manifest does not check ({reason})", reason
            ) from None
        found = entries.get(name)
        if found is None:
            raise ModelRefused(
                f"model {name[:64]!r} is not in the signed manifest", "not listed"
            )
        return found

    @staticmethod
    def compare(entry: dict, digest: str, size: int) -> None:
        """ModelRefused unless digest and size are the entry's. A digest that
        is not 64 lowercase hex digits, or a size that is not a whole number,
        is no evidence: unverifiable."""
        if (
            not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
            or type(size) is not int
        ):
            raise ModelRefused(
                "what was learned about the model is not a digest and a size",
                "unverifiable",
            )
        if not hmac.compare_digest(digest, entry["sha256"]):
            raise ModelRefused(
                f"model {entry['name'][:64]!r} does not match its signed digest",
                "digest mismatch",
            )
        if size != entry["size"]:
            raise ModelRefused(
                f"model {entry['name'][:64]!r} does not match its signed size",
                "size mismatch",
            )

    def hash_file(self, path: Path) -> tuple[str, int]:
        """The SHA-256 and size of the regular file at path. ModelRefused if
        it cannot be read.

        The file is opened once and a symbolic link is followed; the hash and
        the stamp (device, inode, size, modification and change time) both
        come from that descriptor, so a link moved meanwhile cannot attach
        one file's hash to another.

        The hash is kept, so a model of many gigabytes is read once, only
        while the file is settled: its change time is SETTLE_NS or more
        behind the system clock, read before the file is read, so a read
        that outlasts the wait does not settle a file by itself. That is
        asked each time a kept hash would be used, so a clock set back below the change time drops the kept hash
        and the file is read at every call until the clock passes it. The
        change time is set by this machine when the file is written or
        copied, so a modification time a copy preserved does not count. A
        hash read while the stamp moved is not kept. A hash that is not kept
        is logged once for each path."""
        path = Path(path)
        try:
            fd = _open_for_hashing(path)
        except (OSError, ValueError):
            raise ModelRefused("the model file cannot be read", "unreadable") from None
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ModelRefused("the model file cannot be read", "unreadable")
            stamp = _stamp(before)
            settled = self.clock() - before.st_ctime_ns >= SETTLE_NS
            with self._lock:
                if not settled:
                    self._files.pop(path, None)
                kept = self._files.get(path)
            if kept and kept[0] == stamp:
                return kept[1], kept[2]
            digest, size = _hash_descriptor(fd)
            after = os.fstat(fd)
        except OSError:
            raise ModelRefused("the model file cannot be read", "unreadable") from None
        finally:
            os.close(fd)
        keep = settled and _stamp(after) == stamp
        with self._lock:
            if keep:
                self._files[path] = (stamp, digest, size)
            log = not keep and path not in self._logged_unkept
            if log:
                self._logged_unkept.add(path)
        if log:
            logger.warning(
                "Model file hash not kept: the file changed in the last two "
                "seconds by the system clock or while it was read, and is read "
                "again at the next selection"
            )
        return digest, size
