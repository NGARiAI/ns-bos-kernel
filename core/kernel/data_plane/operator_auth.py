"""Operator check with a PIV/CAC card before a key command (docs/PIV_CAC.md).

The card signs a challenge bound to the command, the data directory and the
certificate. The signature is verified with a certificate pinned in
sovereign/operators/, never with the copy the card presents. The card is
driven through OpenSC's pkcs11-tool; the PIN reaches it only through a
variable in the child process's environment, never argv.

A pinned certificate may have a named operator beside it, <user>.json with
the user id and printed name (`keys pin-operator`), which the gate then
records in place of the card's fingerprint.
"""

import ctypes.util
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from . import rng
from .keys import KeyProviderError
from .redact import redact

AUTH_ENV = "NGARI_OPERATOR_AUTH"
MODULE_ENV = "NGARI_PKCS11_MODULE"
TOKEN_ENV = "NGARI_PKCS11_TOKEN"
OBJECT_ID_ENV = "NGARI_PKCS11_KEY_ID"
DEFAULT_KEY_ID = "01"  # PIV slot 9A, PIV Authentication, in OpenSC
CHALLENGE_LABEL = b"ngari-operator-auth-v1"
# A different label, so a signature made to pass the gate can never stand in
# for a signature on a record, or the other way round.
ESIGN_LABEL = b"ngari-esignature-v1"
MANIFEST_LABEL = b"ngari-agent-manifest-v1"  # an agent manifest (agent_manifest.py)
SUSPENSION_LABEL = b"ngari-agent-suspension-v1"  # suspending or resuming an agent
APPROVAL_LABEL = b"ngari-agent-approval-v1"  # approving or denying a request
CHANGE_LABEL = b"ngari-change-signature-v1"  # a change request (changes.py)
CONFIRM_LABEL = b"ngari-change-confirm-v1"  # the confirm of a pending change
PROOF_LABEL = b"ngari-card-proof-v1"  # the card's proof kept in a card check entry
PINNING_LABEL = (
    b"ngari-operator-pinning-v1"  # an admin's part in a pin or an admin grant
)
RECORD_SUFFIX = ".pinning"  # <user>.pinning.json holds the two admins' signatures
CARD_CHECK = "keys card-check"  # the command a card-check signature is bound to
TIMEOUT = 60.0  # a card reader can be slow, and the user may be typing
_PIN_VAR = "NGARI_CARD_PIN"
PCSC_SOCKET = "/run/pcscd/pcscd.comm"  # pcsc-lite's default
PCSCD_PATHS = ("/usr/sbin/pcscd",)  # where Debian and Ubuntu install it
IDENTITY_VERSION = 1
# A whole number of days, 1 or more: an operator who has not used their card,
# been pinned or been reactivated for longer is refused. Unset, nobody is.
IDLE_ENV = "NGARI_OPERATOR_IDLE_DAYS"
# Audit actions that show an operator in use: the actor's card and PIN were
# accepted, or an administrator vouched for the operator the entry names.
_USED_CARD = (
    "esignature",
    "agent_sponsored",
    "change_signed",
    "change_confirm_signed",
)
_VOUCHED_FOR = ("operator_pinned", "operator_reactivated")
NAME_MAX = 128  # characters in a printed name
# A user id is a file name in operators/ and an audit actor: no path
# characters, no leading dot or dash.
_USER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_FINGERPRINT = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MODULE_CANDIDATES = (
    "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib64/opensc-pkcs11.so",
    "/usr/lib/opensc-pkcs11.so",
)


class OperatorAuthError(KeyProviderError):
    """The operator could not be authenticated. Carries a short reason."""

    def __init__(self, message: str, reason: str, fingerprint: str = "unknown"):
        super().__init__(message)
        self.reason = reason
        self.fingerprint = fingerprint


def idle_days(environ) -> int | None:
    """The idle limit in days, or None when NGARI_OPERATOR_IDLE_DAYS is unset.
    Anything but a whole number of 1 or more raises: a limit that cannot be
    read must not turn into no limit."""
    raw = (environ.get(IDLE_ENV) or "").strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit()) or int(raw) < 1:
        raise OperatorAuthError(
            f"{IDLE_ENV} must be a whole number of days, 1 or more, got {raw[:32]!r}",
            "idle setting",
        )
    return int(raw)


# What last_seen has read of each log: where it stopped, the file it read, the
# last line it consumed (to know the file only grew) and what it found.
_SEEN: dict[str, dict] = {}
_SEEN_LOCK = threading.Lock()


def _seen_in(seen: dict, line: bytes) -> None:
    """Take what one log line says of an operator into seen."""
    try:
        entry = json.loads(line)
        action, details = entry["action"], entry["details"]
        if (
            action == "operator_auth"
            and details.get("ok") is True
            or action in _USED_CARD
        ):
            who = entry["actor"]
        elif action in _VOUCHED_FOR:
            who = entry["resource"]
        else:
            return
        when = datetime.fromisoformat(entry["timestamp"])
        if when.tzinfo is None or not isinstance(who, str):
            return
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return  # not an entry this reads; `audit verify` reports it
    if who not in seen or when > seen[who]:
        seen[who] = when


# How many calls of last_seen go by before the whole of what was read is hashed
# again and compared with what it was.
SEEN_RECHECK_PASSES = 16


def _prefix_digest(f, length: int) -> bytes:
    """The SHA-256 of the first length bytes of the open file, or b"" when the
    file is shorter."""
    f.seek(0)
    h = hashlib.sha256()
    left = length
    while left > 0:
        chunk = f.read(min(left, 1 << 20))
        if not chunk:
            return b""
        h.update(chunk)
        left -= len(chunk)
    return h.digest()


def last_seen(store: Path) -> dict[str, datetime]:
    """When each operator was last seen, by user id (or certificate
    fingerprint for one with no name), read from the audit log in store: a
    card check that passed, a signature, a sponsorship, or an administrator
    pinning or reactivating them. Entries are taken as they are read; the
    log is checked by `audit verify`, not here. A log that only grew since the
    last call is read from where that call stopped; one that is another file,
    or whose last line read changed, or (every SEEN_RECHECK_PASSES calls) whose
    bytes read before have changed anywhere, is read again from the start."""
    log = Path(store) / "audit" / "sovereign_audit.log"
    if not log.exists():
        return {}
    with _SEEN_LOCK:
        f = open(log, "rb")  # noqa: SIM115 - closed below
        try:
            # The shared lock is held only to see how far the log reaches. Every
            # read after is through this descriptor and stops there: the log is
            # append-only, so no append waits for the check of what was read
            # before or for the parse of the lines added.
            fcntl.flock(f, fcntl.LOCK_SH)
            try:
                status = os.fstat(f.fileno())
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
            return _last_seen_to(f, log, status)
        finally:
            f.close()


def _last_seen_to(f, log: Path, status) -> dict[str, datetime]:
    """last_seen over the open log f up to status.st_size bytes."""
    end = status.st_size
    held = _SEEN.get(str(log))
    offset, seen = 0, {}
    tail_start, tail_digest = 0, b""
    passes, prefix = 0, hashlib.sha256()
    if (
        held
        and (held["ino"], held["dev"]) == (status.st_ino, status.st_dev)
        and held["offset"] <= end
    ):
        f.seek(held["tail_start"])
        last = f.read(held["offset"] - held["tail_start"])
        passes = held["passes"] + 1
        checked = hashlib.sha256(last).digest() == held["tail_digest"]
        if checked and passes >= SEEN_RECHECK_PASSES:
            checked = _prefix_digest(f, held["offset"]) == held["prefix"].digest()
            passes = 0
        if checked:
            offset, seen = held["offset"], dict(held["seen"])
            tail_start, tail_digest = held["tail_start"], held["tail_digest"]
            prefix = held["prefix"].copy()
        else:
            passes = 0
    f.seek(offset)
    partial = None
    while offset < end:
        line = f.readline(end - offset)
        if not line:
            break
        if not line.endswith(b"\n"):
            partial = line
            break
        _seen_in(seen, line)
        tail_start, offset = offset, offset + len(line)
        tail_digest = hashlib.sha256(line).digest()
        prefix.update(line)
    _SEEN[str(log)] = {
        "ino": status.st_ino, "dev": status.st_dev, "offset": offset,
        "tail_start": tail_start, "tail_digest": tail_digest, "seen": dict(seen),
        "passes": passes, "prefix": prefix,
    }  # fmt: skip
    if partial is not None:
        _seen_in(seen, partial)
    return seen


def idle_problem(store: Path, who: str, limit: int | None, now=None) -> str | None:
    """Why the operator who is refused as idle, or None: with a limit, one
    last seen more than that many days ago, or never."""
    if limit is None:
        return None
    seen = last_seen(store).get(who)
    now = now or datetime.now(timezone.utc)
    if seen is not None and now - seen <= timedelta(days=limit):
        return None
    last = f"was last seen on {seen:%Y-%m-%d}" if seen else "has no record of use"
    return (
        f"{who} {last}, and an operator not seen for {limit} days is disabled "
        f"({IDLE_ENV}). An administrator reactivates them with "
        f"`keys reactivate --user {who}`"
    )


def default_module() -> str:
    for path in _MODULE_CANDIDATES:
        if Path(path).exists():
            return path
    return _MODULE_CANDIDATES[0]


def plainly_absent(path) -> bool:
    """True only when nothing is at path and the nearest name above it that
    exists is a directory. A link to nothing (a volume not mounted), a file
    where a directory belongs, and any error looking are not an absence."""
    path = Path(path)
    try:
        os.lstat(path)
        return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    for parent in path.parents:
        try:
            return stat.S_ISDIR(os.stat(parent).st_mode)
        except FileNotFoundError:
            try:
                os.lstat(parent)
            except FileNotFoundError:
                continue
            except OSError:
                return False
            return False  # a link to nothing
        except OSError:
            return False
    return False


def _listing(operators_dir: Path) -> list[Path]:
    """The names in operators_dir, sorted; none when it is plainly not there.
    A directory that cannot be listed raises OSError."""
    if plainly_absent(operators_dir):
        return []
    return sorted(operators_dir.iterdir())


def load_pinned(operators_dir: Path) -> dict[str, x509.Certificate]:
    """Pinned certificates by SHA-256 fingerprint (hex). PEM or DER files."""
    pinned = {}
    try:
        names = _listing(operators_dir)
    except OSError as exc:
        raise OperatorAuthError(
            f"{operators_dir} cannot be listed ({exc.strerror})",
            "bad pinned certificate",
        ) from None
    for path in names:
        if path.suffix.lower() not in (".pem", ".crt", ".cer", ".der"):
            continue
        data = path.read_bytes()
        try:
            certs = (
                x509.load_pem_x509_certificates(data)  # every block in the file
                if b"-----BEGIN" in data
                else [x509.load_der_x509_certificate(data)]
            )
        except ValueError:
            raise OperatorAuthError(
                f"{path} is not a certificate", "bad pinned certificate"
            ) from None
        for cert in certs:
            pinned[cert.fingerprint(hashes.SHA256()).hex()] = cert
    return pinned


def user_id_problem(user) -> str | None:
    """Why user cannot be an operator's user id, or None."""
    if not isinstance(user, str) or not _USER_ID.fullmatch(user):
        return (
            "a user id is 1 to 64 letters, digits or the characters . _ -, "
            "starting with a letter or digit"
        )
    if redact(user) != user:
        return (
            "the user id looks like personal data and would be masked in the audit log"
        )
    if user.endswith(RECORD_SUFFIX):
        return (
            f"a user id cannot end in {RECORD_SUFFIX}: that name holds a pinning record"
        )
    return None


def name_problem(name) -> str | None:
    """Why name cannot be an operator's printed name, or None. The name is
    what an audit entry and a signature show, so it must reach the audit log
    unchanged: PII redaction would replace an email or a number in it."""
    if not isinstance(name, str) or not name.strip():
        return "the printed name is empty"
    if name != name.strip() or len(name) > NAME_MAX:
        return f"the printed name has spaces at an end or is over {NAME_MAX} characters"
    if not name.isprintable():
        return "the printed name holds a control character"
    if redact(name) != name:
        return (
            f"the printed name {name!r} would be masked by PII redaction in the "
            f"audit log as {redact(name)!r}; give it with --name"
        )
    return None


def identity_bytes(
    user: str, name: str, fingerprint: str, person: str | None = None
) -> bytes:
    """An operator file. person, for a reissued card, is the user id this
    person first had: the new id carries it, so the two are one individual."""
    record = {
        "version": IDENTITY_VERSION,
        "user": user,
        "name": name,
        "fingerprint": fingerprint,
    }
    if person is not None:
        record["person"] = person
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()


def _identity(path: Path) -> dict:
    """The identity in path, or OperatorAuthError saying what is wrong."""

    def bad(why: str) -> OperatorAuthError:
        return OperatorAuthError(f"{path} {why}", "bad operator file")

    try:
        record = json.loads(path.read_bytes())
    except OSError as exc:
        raise bad(f"cannot be read ({exc.strerror})") from None
    except (ValueError, RecursionError):
        raise bad("is not JSON") from None
    if not isinstance(record, dict) or set(record) - {"person"} != {
        "version", "user", "name", "fingerprint",
    }:  # fmt: skip
        raise bad(
            "must hold exactly version, user, name and fingerprint, and person or not"
        )
    if "person" in record and user_id_problem(record["person"]):
        raise bad(f"names person {record['person']!r}, which is not a user id")
    if type(record["version"]) is not int or record["version"] != IDENTITY_VERSION:
        raise bad(f"has version {record['version']!r}, not {IDENTITY_VERSION}")
    for problem in (user_id_problem(record["user"]), name_problem(record["name"])):
        if problem:
            raise bad(f"is not valid: {problem}")
    if record["user"] != path.stem:
        raise bad(
            f"names user {record['user']!r}; the file must be {record['user']}.json"
        )
    fp = record["fingerprint"]
    if not isinstance(fp, str) or not _FINGERPRINT.fullmatch(fp):
        raise bad("has no SHA-256 certificate fingerprint (64 lowercase hex)")
    return record


def load_identities(operators_dir: Path) -> dict[str, dict]:
    """Named operators by certificate fingerprint: {"user", "name"} from each
    <user>.json in operators_dir. A file that is unreadable or not a valid
    identity, or two files naming one certificate, raise OperatorAuthError,
    so the gate fails closed rather than record a card without its name. A
    file whose certificate is not pinned names nobody who can pass."""
    identities: dict[str, dict] = {}
    try:
        names = _listing(operators_dir)
    except OSError as exc:
        raise OperatorAuthError(
            f"{operators_dir} cannot be listed ({exc.strerror})", "bad operator file"
        ) from None
    for path in names:
        # Exactly <user>.json: with jdoe.JSON read too, two files could both
        # name jdoe, since a file must be named after its user.
        if path.suffix != ".json" or path.name.startswith("."):
            continue
        if path.stem.endswith(RECORD_SUFFIX):
            continue  # a pinning record, read by pinning.py
        record = _identity(path)
        fp = record["fingerprint"]
        if fp in identities:
            raise OperatorAuthError(
                f"{path} and {identities[fp]['user']}.json name the same "
                f"certificate {fp[:16]}",
                "bad operator file",
            )
        identities[fp] = {"user": record["user"], "name": record["name"]}
        if "person" in record:
            identities[fp]["person"] = record["person"]
    return identities


def challenge(command: str, store: Path, fingerprint: str, nonce: bytes) -> bytes:
    return b"\0".join(
        (
            CHALLENGE_LABEL,
            command.encode(),
            os.path.realpath(store).encode(),
            fingerprint.encode(),
            nonce,
        )
    )


def esign_message(
    record: str,
    meaning: str,
    user: str,
    name: str,
    fingerprint: str,
    signed_at: str,
    nonce: str,
) -> bytes:
    """What the card signs for an electronic signature: the record's SHA-256
    (hex), the meaning, the signer's user id and printed name, the
    certificate fingerprint, the UTC time and a nonce. None of these can hold
    a NUL byte, so the fields cannot run into each other."""
    fields = (record, meaning, user, name, fingerprint, signed_at, nonce)
    return b"\0".join((ESIGN_LABEL, *(f.encode() for f in fields)))


PROOF_KIND = "card check"  # a card check entry
PROOF_ENROLMENT = "enrolment"  # the entry that pins an operator
PROOF_KINDS = (PROOF_KIND, PROOF_ENROLMENT)


def proof_body(
    user: str,
    fingerprint: str,
    node: str | None,
    signed_at: str,
    nonce: str,
    kind: str = PROOF_KIND,
) -> dict:
    """What a proof says: this card (its certificate), for this user, on this
    node (none before the node has an id), at this time, with this nonce, for
    the kind of entry that keeps it."""
    return {
        "version": 1,
        "kind": kind,
        "user": user,
        "fingerprint": fingerprint,
        "node": node,
        "signed_at": signed_at,
        "nonce": nonce,
    }


def proof_message(body: dict) -> bytes:
    """The label, a NUL byte and the body as JSON with sorted keys, no spaces
    and ASCII only, so the label cannot be taken for a body or the reverse."""
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return PROOF_LABEL + b"\0" + text.encode()


_SLOT_HEAD = re.compile(r"^Slot (\d+) \((0x[0-9a-fA-F]+)\):\s*(.*)$")


def parse_token_slots(text: str) -> list[dict]:
    """The slots pkcs11-tool --list-token-slots prints, each as a dict of its
    "slot_id" (the id in parentheses, which --slot takes), its "description"
    and the fields under it by name ("token label", "token flags")."""
    blocks: list[dict] = []
    current = None
    for line in text.splitlines():
        head = _SLOT_HEAD.match(line)
        if head:
            current = {"slot_id": head.group(2), "description": head.group(3).strip()}
            blocks.append(current)
        elif line.startswith("Slot "):
            current = {"slot_id": None, "description": line.partition(":")[2].strip()}
            blocks.append(current)
        elif current is not None and ":" in line:
            key, _, value = line.partition(":")
            current[key.strip()] = value.strip()
    return blocks


def pick_token(blocks: list[dict], label: str | None) -> dict | None:
    """The one token the label names: its label equal to label, and no other
    present token's label starting with label (pkcs11-tool's --token-label
    takes the first label that starts with its value, so such a pair cannot be
    told apart by it). Without a label, the only token. Else None."""
    tokens = [b for b in blocks if "token label" in b]
    if label is None:
        return tokens[0] if len(tokens) == 1 else None
    exact = [b for b in tokens if b["token label"] == label]
    clash = [
        b
        for b in tokens
        if b["token label"] != label and b["token label"].startswith(label)
    ]
    return exact[0] if len(exact) == 1 and not clash else None


def card_problem(module: str, output: str) -> str | None:
    """Why pkcs11-tool could not reach a card, from its output and this
    machine, or None. Looks at files and the library search path only."""
    if "Failed to load pkcs11 module" in output:
        if Path(module).exists():
            return None
        return (
            f"the PKCS#11 module {module} does not exist (Debian and Ubuntu "
            f"package: opensc-pkcs11; or set {MODULE_ENV})"
        )
    if "C_Initialize failed" in output and "opensc" in Path(module).name:
        # OpenSC loads libpcsclite and talks to pcscd; without either it
        # fails to initialise with only CKR_GENERAL_ERROR.
        if ctypes.util.find_library("pcsclite") is None:
            missing = "the PC/SC library is not installed (apt install pcscd)"
        elif not (shutil.which("pcscd") or any(Path(p).exists() for p in PCSCD_PATHS)):
            missing = "pcscd is not installed (apt install pcscd)"
        else:
            socket = os.environ.get("PCSCLITE_CSOCK_NAME") or PCSC_SOCKET
            if Path(socket).exists():
                return None
            missing = (
                f"pcscd is not running ({socket} is missing; "
                "systemctl start pcscd.socket)"
            )
        return f"OpenSC cannot reach a card reader: {missing}"
    if "No slots." in output or "No slot with a token was found." in output:
        return (
            "no card was found: check that the reader is connected (pcsc_scan "
            "lists it) and the card is inserted"
        )
    if "CKR_PIN_LOCKED" in output:
        return "the card's PIN is blocked; unblock it with the PUK or have it reissued"
    return None


def _check_validity(cert: x509.Certificate, fp: str) -> None:
    """Refuse a certificate outside its dates, saying which way and what this
    machine's clock reads: on a board with no real-time clock and no network
    time, a wrong clock is the likelier cause."""
    now = datetime.now(timezone.utc)
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    if start <= now <= end:
        return
    dates = f"valid {start:%Y-%m-%d} to {end:%Y-%m-%d}; this machine's clock reads {now:%Y-%m-%d %H:%M} UTC"
    if now < start:
        raise OperatorAuthError(
            f"certificate {fp[:16]} is not valid yet ({dates}). If the clock is "
            "wrong, set it: a board without a real-time clock can start from an old time",
            "not yet valid",
            fp,
        )
    raise OperatorAuthError(
        f"certificate {fp[:16]} has expired ({dates})", "expired", fp
    )


# Keys a certificate may hold (FIPS 186-5; PIV cards use P-256, P-384 and
# RSA-2048). Anything else is refused wherever a certificate is used.
CURVES = ("secp256r1", "secp384r1", "secp521r1")
RSA_MIN_BITS = 2048
RSA_MIN_EXPONENT = 65537
# FIPS 186-5: 2^16 < e < 2^256. A huge exponent admits forgery: with
# e = 1 + lambda(n), s^e = s mod n, and any padded message is a signature.
RSA_EXPONENT_LIMIT = 2**256


def key_problem(cert: x509.Certificate) -> str | None:
    """Why the certificate's key is not accepted, or None."""
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return (
            "a key that cannot be read (an unknown curve, explicit curve "
            "parameters or an even RSA exponent)"
        )
    if isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.name not in CURVES:
            return (
                f"an EC key on {key.curve.name}; only P-256, P-384 and P-521 are "
                "accepted"
            )
        return None
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < RSA_MIN_BITS:
            return (
                f"an RSA key of {key.key_size} bits; at least {RSA_MIN_BITS} are needed"
            )
        exponent = key.public_numbers().e
        if exponent < RSA_MIN_EXPONENT:
            return (
                f"an RSA key with exponent {exponent}; at least {RSA_MIN_EXPONENT} "
                "is needed"
            )
        if exponent >= RSA_EXPONENT_LIMIT:
            return (
                f"an RSA key with a {exponent.bit_length()}-bit exponent; it must be "
                "below 2^256"
            )
        return None
    return f"an unsupported key type ({_key_type(key)})"


def _check_key(cert: x509.Certificate, fp: str) -> None:
    problem = key_problem(cert)
    if problem:
        raise OperatorAuthError(f"certificate {fp[:16]} has {problem}", "weak key", fp)


def _key_type(key) -> str:
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}"
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    return type(key).__name__


def subject(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if names else cert.subject.rfc4514_string()


class CardAuthenticator:
    def __init__(
        self,
        operators_dir: Path,
        *,
        module: str | None = None,
        token: str | None = None,
        key_id: str = DEFAULT_KEY_ID,
        timeout: float = TIMEOUT,
        idle_limit: int | None = None,
    ):
        self.idle_limit = idle_limit
        self.operators_dir = Path(operators_dir)
        self.module = module or default_module()
        self.token = token or None
        self.key_id = key_id
        self.timeout = timeout
        self._slot_id: str | None = None

    @classmethod
    def from_env(cls, operators_dir: Path, environ) -> "CardAuthenticator":
        return cls(
            operators_dir,
            module=environ.get(MODULE_ENV) or None,
            token=environ.get(TOKEN_ENV) or None,
            key_id=environ.get(OBJECT_ID_ENV) or DEFAULT_KEY_ID,
            idle_limit=idle_days(environ),
        )

    @staticmethod
    def _expected(fp: str, expect: str | None) -> None:
        """Refuse, before the card is sent the PIN, a card whose certificate is
        not the one expected: the card read earlier may have been swapped for
        another while the PIN was asked for."""
        if expect is not None and fp != expect:
            raise OperatorAuthError(
                "the card in the reader is not the one that was checked; it was "
                "not sent the PIN",
                "card changed",
                fp,
            )

    def _check_idle(self, who: str, fp: str) -> None:
        """Refuse an operator the idle limit has disabled, before the card is
        asked to sign."""
        problem = idle_problem(self.operators_dir.parent, who, self.idle_limit)
        if problem:
            raise OperatorAuthError(problem, "idle", fp)

    def authenticate(
        self, command: str, store: Path, pin: bytes, expect: str | None = None
    ) -> dict:
        """Facts about the operator who signed, or OperatorAuthError: the
        fingerprint and subject, and user and name for a named operator. With
        expect, a fingerprint, a card with another certificate is refused
        before it is sent the PIN."""
        pinned = load_pinned(self.operators_dir)
        if not pinned:
            raise OperatorAuthError(
                f"no pinned operator certificates in {self.operators_dir}",
                "no pinned certificates",
            )
        # Before the card is asked for anything, so a broken file costs no PIN try.
        identities = load_identities(self.operators_dir)
        with tempfile.TemporaryDirectory(prefix="ngari-card-") as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            _, fp = self._presented(work)
            self._expected(fp, expect)
            cert = pinned.get(fp)
            if cert is None:
                raise OperatorAuthError(
                    f"the card's certificate {fp[:16]} is not pinned in "
                    f"{self.operators_dir}",
                    "not pinned",
                    fp,
                )
            _check_validity(cert, fp)
            _check_key(cert, fp)
            self._check_idle(identities.get(fp, {}).get("user") or fp, fp)
            message = challenge(command, store, fp, rng.random_bytes(32))
            signature = self._sign(work, cert, message, pin, fp)
        self._verify(cert, signature, message, fp)
        return {"fingerprint": fp, "subject": subject(cert), **identities.get(fp, {})}

    def esign(
        self,
        record: str,
        meaning: str,
        pin: bytes,
        roles: dict | None = None,
        role: str | None = None,
    ) -> dict:
        """The card signs record (a SHA-256 hex digest) with meaning. The
        card's certificate must be pinned and named, and with roles set the
        operator must hold role: both are checked before the card is asked
        to sign. Facts for the esignature entry, or OperatorAuthError."""
        pinned = load_pinned(self.operators_dir)
        if not pinned:
            raise OperatorAuthError(
                f"no pinned operator certificates in {self.operators_dir}",
                "no pinned certificates",
            )
        identities = load_identities(self.operators_dir)
        with tempfile.TemporaryDirectory(prefix="ngari-card-") as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            _, fp = self._presented(work)
            cert = pinned.get(fp)
            if cert is None:
                raise OperatorAuthError(
                    f"the card's certificate {fp[:16]} is not pinned in "
                    f"{self.operators_dir}",
                    "not pinned",
                    fp,
                )
            _check_validity(cert, fp)
            _check_key(cert, fp)
            identity = identities.get(fp)
            if identity is None:
                raise OperatorAuthError(
                    f"certificate {fp[:16]} has no named operator, and a signature "
                    "must show the signer's name (keys pin-operator)",
                    "not named",
                    fp,
                )
            user, name = identity["user"], identity["name"]
            self._check_idle(user, fp)
            if roles is not None and role not in roles.get(user, []):
                raise OperatorAuthError(
                    f"{user} does not hold the {role} role needed to sign for "
                    f"{meaning}",
                    "role",
                    fp,
                )
            signed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            nonce = rng.random_hex(16)
            message = esign_message(record, meaning, user, name, fp, signed_at, nonce)
            signature = self._sign(work, cert, message, pin, fp)
        self._verify(cert, signature, message, fp)
        return {
            "user": user,
            "name": name,
            "fingerprint": fp,
            "signed_at": signed_at,
            "nonce": nonce,
            "signature": signature.hex(),
        }

    def sign_named(
        self,
        message_for: Callable[[str, str, str, str, str], bytes],
        pin: bytes,
        roles: dict | None = None,
        role: str | None = None,
        purpose: str = "sign this",
        expect: str | None = None,
    ) -> dict:
        """The card signs message_for(user, name, fingerprint, signed_at,
        nonce), with the same checks as esign: a pinned, named certificate,
        valid now, with a key the kernel accepts, and with roles set the
        operator must hold role; all before the card is asked to sign. With expect,
        a fingerprint, a card with another certificate is refused before it is
        sent the PIN. Facts
        about the signer and the signature (hex), or OperatorAuthError."""
        pinned = load_pinned(self.operators_dir)
        if not pinned:
            raise OperatorAuthError(
                f"no pinned operator certificates in {self.operators_dir}",
                "no pinned certificates",
            )
        identities = load_identities(self.operators_dir)
        with tempfile.TemporaryDirectory(prefix="ngari-card-") as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            _, fp = self._presented(work)
            self._expected(fp, expect)
            cert = pinned.get(fp)
            if cert is None:
                raise OperatorAuthError(
                    f"the card's certificate {fp[:16]} is not pinned in "
                    f"{self.operators_dir}",
                    "not pinned",
                    fp,
                )
            _check_validity(cert, fp)
            _check_key(cert, fp)
            identity = identities.get(fp)
            if identity is None:
                raise OperatorAuthError(
                    f"certificate {fp[:16]} has no named operator, and only a named "
                    "operator can sign (keys pin-operator)",
                    "not named",
                    fp,
                )
            user, name = identity["user"], identity["name"]
            self._check_idle(user, fp)
            if roles is not None and role not in roles.get(user, []):
                raise OperatorAuthError(
                    f"{user} does not hold the {role} role needed to {purpose}",
                    "role",
                    fp,
                )
            signed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            nonce = rng.random_hex(16)
            message = message_for(user, name, fp, signed_at, nonce)
            signature = self._sign(work, cert, message, pin, fp)
        self._verify(cert, signature, message, fp)
        return {
            "user": user,
            "name": name,
            "fingerprint": fp,
            "signed_at": signed_at,
            "nonce": nonce,
            "signature": signature.hex(),
        }

    def presented(self) -> dict:
        """Whose card is in the reader, read without the PIN: the
        certificate's fingerprint and subject, whether it is pinned here, for
        a named operator their user and name, and problem: why the gate and
        records sign would refuse the card (not pinned, out of date, a key
        they do not accept), or None. It proves nothing about who holds the
        card, only a signature does; an application uses it to refuse a step
        before asking for the PIN."""
        pinned = load_pinned(self.operators_dir)
        identities = load_identities(self.operators_dir)
        with tempfile.TemporaryDirectory(prefix="ngari-card-") as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            cert, fp = self._presented(work)
        facts = {"fingerprint": fp, "subject": subject(cert), "pinned": fp in pinned}
        facts.update(identities.get(fp, {}))
        if "user" in facts:
            facts.setdefault("person", facts["user"])
        problem = None
        if fp not in pinned:
            problem = f"certificate {fp[:16]} is not pinned in {self.operators_dir}"
        else:
            try:
                _check_validity(pinned[fp], fp)
                _check_key(pinned[fp], fp)
            except OperatorAuthError as exc:
                problem = str(exc)
        if problem is None:
            who = facts.get("user") or fp
            problem = idle_problem(self.operators_dir.parent, who, self.idle_limit)
        facts["problem"] = problem
        return facts

    def certificate(self) -> tuple[x509.Certificate, str]:
        """The certificate on the card and its SHA-256 fingerprint (hex), read
        without the PIN."""
        with tempfile.TemporaryDirectory(prefix="ngari-card-") as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            return self._presented(work)

    def check(
        self,
        store: Path,
        pin: bytes,
        command: str = CARD_CHECK,
        expect: str | None = None,
        proof_for: tuple[str, str, str | None] | None = None,
    ) -> dict:
        """Prove the card holds the key for the certificate it presents,
        whether or not it is pinned: a fresh challenge for `keys card-check`
        (or the command named) signed with the PIN, verified against the card's
        own certificate. With expect, a fingerprint, a card with another
        certificate is refused before it is sent the PIN. With proof_for, a
        kind (PROOF_KINDS), a user and a node id (or None), the card signs a
        proof body under ngari-card-proof-v1 in place of the challenge, with
        the same single PIN presentation, and the facts carry `proof`:
        signed_at, nonce, node and the signature (hex). Facts about the card, or OperatorAuthError.
        Changes nothing."""
        with tempfile.TemporaryDirectory(prefix="ngari-card-") as tmp:
            work = Path(tmp)
            os.chmod(work, 0o700)
            cert, fp = self._presented(work)
            self._expected(fp, expect)
            _check_validity(cert, fp)
            _check_key(cert, fp)
            proof = None
            if proof_for is None:
                message = challenge(command, store, fp, rng.random_bytes(32))
            else:
                proof = {
                    "signed_at": datetime.now(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "nonce": rng.random_hex(16),
                    "node": proof_for[2],
                }
                message = proof_message(
                    proof_body(
                        proof_for[1], fp, proof["node"], proof["signed_at"],
                        proof["nonce"], proof_for[0],
                    )
                )  # fmt: skip
            signature = self._sign(work, cert, message, pin, fp)
        self._verify(cert, signature, message, fp, against="its own")
        if proof is not None:
            proof["signature"] = signature.hex()
        facts = {
            "fingerprint": fp,
            "subject": subject(cert),
            "key": _key_type(cert.public_key()),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "pinned": fp in load_pinned(self.operators_dir),
            "pem": cert.public_bytes(serialization.Encoding.PEM),
        }
        if proof is not None:
            facts["proof"] = proof
        return facts

    def _presented(self, work: Path) -> tuple[x509.Certificate, str]:
        """The certificate on the card and its SHA-256 fingerprint. No PIN."""
        self._tool(
            work, "--read-object", "--type", "cert", "--id", self.key_id,
            "-o", "card.der",
        )  # fmt: skip
        try:
            cert = x509.load_der_x509_certificate((work / "card.der").read_bytes())
        except (OSError, ValueError):
            raise OperatorAuthError(
                "the card's certificate could not be read", "card"
            ) from None
        return cert, cert.fingerprint(hashes.SHA256()).hex()

    def _sign(self, work, cert, message, pin, fp) -> bytes:
        key = cert.public_key()
        if isinstance(key, ec.EllipticCurvePublicKey):
            # PIV cards and SoftHSM offer raw ECDSA only: hash here.
            (work / "in.bin").write_bytes(hashlib.sha256(message).digest())
            mechanism = ("--mechanism", "ECDSA", "--signature-format", "openssl")
        elif isinstance(key, rsa.RSAPublicKey):
            (work / "in.bin").write_bytes(message)
            mechanism = ("--mechanism", "SHA256-RSA-PKCS")
        else:
            raise OperatorAuthError(
                f"certificate {fp[:16]} has an unsupported key type",
                "unsupported key",
                fp,
            )
        self._tool(
            work, "--login", "--pin", f"env:{_PIN_VAR}", "--sign",
            "--id", self.key_id, *mechanism, "-i", "in.bin", "-o", "sig.bin",
            pin=pin, fingerprint=fp,
        )  # fmt: skip
        return (work / "sig.bin").read_bytes()

    @staticmethod
    def _verify(cert, signature, message, fp, against: str = "the pinned") -> None:
        key = cert.public_key()
        try:
            if isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            elif isinstance(key, rsa.RSAPublicKey):
                key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            else:
                raise OperatorAuthError(
                    f"certificate {fp[:16]} has an unsupported key type "
                    f"({_key_type(key)})",
                    "unsupported key",
                    fp,
                )
        except (InvalidSignature, ValueError):
            raise OperatorAuthError(
                f"the card's signature does not verify against {against} "
                f"certificate {fp[:16]}",
                "signature",
                fp,
            ) from None

    def _slot(self, work: Path) -> str:
        """The id of the slot of the token the settings name, or of the only
        token when they name none, found once and used for every call of this
        authenticator, so the certificate, the signature and the PIN all go to
        the slot that was looked at. With no label and not exactly one token
        present, nothing is chosen and the call is refused."""
        if self._slot_id is None:
            listing = self._tool(work, "--list-token-slots", labelled=False)
            text = listing.decode("utf-8", "replace")
            found = pick_token(parse_token_slots(text), self.token)
            if found is None or not found.get("slot_id"):
                if self.token is None:
                    reason = (
                        "no single token is present; with several, set "
                        f"{TOKEN_ENV} to the label of the one to use"
                    )
                else:
                    reason = (
                        "no single token has exactly the label "
                        f"{self.token!r}, or its label is the start of another "
                        "token's label; token labels must not be the start of "
                        "one another"
                    )
                raise OperatorAuthError(
                    card_problem(self.module, text) or reason, "card"
                )
            self._slot_id = found["slot_id"]
        return self._slot_id

    def _tool(
        self,
        work,
        *args,
        pin: bytes | None = None,
        fingerprint="unknown",
        labelled: bool = True,
    ):
        tool = shutil.which("pkcs11-tool")
        if tool is None:
            raise OperatorAuthError(
                "pkcs11-tool not found on PATH (Debian and Ubuntu package: opensc)",
                "card",
                fingerprint,
            )
        argv = [tool, "--module", self.module]
        env = {k: v for k, v in os.environ.items() if k != _PIN_VAR}
        if pin is not None:
            try:
                text = pin.decode("utf-8", "strict")
            except UnicodeDecodeError:
                raise OperatorAuthError(
                    "the PIN is not UTF-8 text (a PIN file saved as UTF-16 or "
                    "Latin-1?)",
                    "no pin",
                    fingerprint,
                ) from None
            if "\0" in text:
                raise OperatorAuthError(
                    "the PIN holds a NUL byte", "no pin", fingerprint
                )
            env[_PIN_VAR] = text
        if labelled:
            argv += ["--slot", self._slot(Path(work))]
        try:
            proc = subprocess.run(
                [*argv, *args],
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise OperatorAuthError(
                f"pkcs11-tool did not finish within {self.timeout:g}s",
                "card",
                fingerprint,
            ) from None
        if proc.returncode != 0:
            text = proc.stderr.decode("utf-8", "replace")
            if pin:
                text = text.replace(pin.decode("utf-8", "replace"), "[pin]")
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            errors = [ln for ln in lines if ln.lower().startswith("error")]
            line = (errors or lines or ["no error output"])[0][:200]
            reason = (
                "pin" if "PIN_INCORRECT" in text or "PIN_LOCKED" in text else "card"
            )
            problem = card_problem(self.module, text)
            if problem:
                line = f"{line}; {problem}"
            raise OperatorAuthError(f"pkcs11-tool failed: {line}", reason, fingerprint)
        return proc.stdout
