"""Signed audit checkpoints.

A checkpoint is an audit anchor (how many entries the log holds and the hash
of the last one) with the time, the node that made it and that node's
signature. The signing key is held by the node's TPM (tpm.py) and its public
half is recorded off the machine once. A copy of a checkpoint kept elsewhere
then proves two things about a log shown later: that it still holds those
entries, and that the checkpoint was made by that node and not written by
whoever presents it.

It proves nothing against someone who can use the node's own TPM: that
person can have a new checkpoint signed for a log they rewrote. What it
catches is a log cut short, replaced with an older copy or rewritten away
from the node, and a checkpoint that was edited.
"""

import hashlib
import json
import os
import re
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .keys import KeyProviderError, _sync_directory, _write_synced, make_private_dir

CHECKPOINT_VERSION = 1
CHECKPOINT_LABEL = b"ngari-audit-checkpoint-v1"
CHECKPOINTS_DIR = "checkpoints"  # beside the audit log
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FIELDS = {"version", "entries", "tail", "at", "node", "signature"}
MAX_BYTES = 4096
_HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)
_SIGNATURE = re.compile(r"(?:[0-9a-f]{2}){8,80}", re.ASCII)


class CheckpointError(KeyProviderError):
    """A checkpoint that cannot be made, read or trusted. The message says why."""


class CheckpointBusy(CheckpointError):
    """The log changed under every attempt to add the checkpoint's entry: none
    was made this time, and the next tick tries again."""


def canonical(value: dict) -> bytes:
    """One byte string per value: keys sorted, no spaces, ASCII only."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def _public_key(pem: bytes) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError):
        raise CheckpointError("the node key is not a PEM public key") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise CheckpointError("the node key is not an EC key on P-256")
    return key


def node_id(pem: bytes) -> str:
    """The node's identity: the SHA-256 of its public key (DER,
    SubjectPublicKeyInfo), in hex. PEM text may vary; this does not."""
    der = _public_key(pem).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _digest(body: dict) -> bytes:
    """What the node signs: the SHA-256 of the label, a NUL byte and the
    checkpoint's canonical JSON without its signature."""
    return hashlib.sha256(CHECKPOINT_LABEL + b"\0" + canonical(body)).digest()


def make(
    anchor: dict,
    public_pem: bytes,
    sign: Callable[[bytes], bytes],
    now: datetime | None = None,
) -> dict:
    """A checkpoint for anchor (`entries`, `tail`), signed with sign, which
    takes a SHA-256 digest and returns a DER signature by the key whose
    public half is public_pem. Checked against that key before it is
    returned."""
    body = {
        "version": CHECKPOINT_VERSION,
        "entries": anchor["entries"],
        "tail": anchor["tail"],
        "at": (now or datetime.now(timezone.utc)).strftime(TIME_FORMAT),
        "node": node_id(public_pem),
    }
    checkpoint = {**body, "signature": sign(_digest(body)).hex()}
    verify(checkpoint, public_pem)
    return checkpoint


def is_checkpoint(record) -> bool:
    """Whether record claims to be a signed checkpoint and not a plain anchor."""
    return isinstance(record, dict) and "signature" in record


def check_shape(checkpoint) -> None:
    """CheckpointError unless checkpoint has exactly a checkpoint's fields,
    each of the right kind."""
    if not isinstance(checkpoint, dict) or set(checkpoint) != FIELDS:
        raise CheckpointError("not a signed checkpoint")
    version, entries = checkpoint["version"], checkpoint["entries"]
    if type(version) is not int or version != CHECKPOINT_VERSION:
        raise CheckpointError(f"checkpoint version {version!r} is not known")
    if type(entries) is not int or entries < 0:
        raise CheckpointError("a checkpoint's entries is a count")
    for field in ("tail", "node"):
        value = checkpoint[field]
        if not isinstance(value, str) or not _HASH.fullmatch(value):
            raise CheckpointError(f"a checkpoint's {field} is 64 hex digits")
    signature = checkpoint["signature"]
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise CheckpointError("a checkpoint's signature is hex")
    try:
        datetime.strptime(checkpoint["at"], TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise CheckpointError("a checkpoint's time is not a UTC time") from None


def verify(checkpoint, public_pem: bytes) -> dict:
    """The anchor (`entries`, `tail`) a checkpoint vouches for, once its
    signature checks against public_pem, the node key the caller holds on
    record. CheckpointError when it names another node, or when any field
    was changed after it was signed."""
    check_shape(checkpoint)
    key = _public_key(public_pem)
    if checkpoint["node"] != node_id(public_pem):
        raise CheckpointError(
            f"the checkpoint was made by node {checkpoint['node'][:16]}, not by the "
            f"node whose key was given ({node_id(public_pem)[:16]})"
        )
    body = {k: v for k, v in checkpoint.items() if k != "signature"}
    try:
        key.verify(
            bytes.fromhex(checkpoint["signature"]),
            _digest(body),
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
    except InvalidSignature:
        raise CheckpointError(
            "the checkpoint's signature does not check: it was changed after the "
            "node signed it, or the node did not sign it"
        ) from None
    return {"entries": checkpoint["entries"], "tail": checkpoint["tail"]}


def folder(audit_log: Path) -> Path:
    """Where a node keeps the checkpoints it made: beside its audit log."""
    return Path(audit_log).parent / CHECKPOINTS_DIR


def file_name(checkpoint: dict) -> str:
    return f"checkpoint-{checkpoint['entries']:012d}-{checkpoint['at'].replace(':', '')}.json"


def write(audit_log: Path, checkpoint: dict) -> Path:
    """Keep a checkpoint beside the log, whole or not at all, and return its
    path. One for the same count and second replaces the one before."""
    where = folder(audit_log)
    make_private_dir(where)
    path = where / file_name(checkpoint)
    tmp = where / f".{path.name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        _write_synced(fd, canonical(checkpoint) + b"\n")
        os.replace(tmp, path)
        _sync_directory(where)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)
    return path


def latest(audit_log: Path, public_pem: bytes | None = None) -> dict | None:
    """The newest checkpoint kept beside the log, by entry count then time,
    or None. With public_pem, the newest whose signature checks against
    that node key: a file anyone with write access put in the folder is
    passed over. Without it, the signature is not checked."""
    where = folder(audit_log)
    try:
        names = sorted(n for n in os.listdir(where) if n.startswith("checkpoint-"))
    except (FileNotFoundError, NotADirectoryError):
        return None
    for name in reversed(names):
        try:
            with open(where / name, "rb") as f:
                record = json.loads(f.read(MAX_BYTES + 1))
            check_shape(record)
            if public_pem is not None:
                verify(record, public_pem)
        except (OSError, ValueError, RecursionError, CheckpointError):
            continue
        return {**record, "file": name}
    return None


# The most checkpoint files one look at the folder reads: more than this are
# reported, not read, so the folder cannot be filled to make a look slow.
VERIFY_LIMIT = 64


def verified(
    audit_log: Path, public_pem: bytes | None = None, limit: int = VERIFY_LIMIT
) -> tuple[list[dict], bool]:
    """(the well formed checkpoints beside the log, whether there were files
    not looked at). With public_pem only those whose signature checks against
    that node key are given. The files with the most entries are looked at
    first, and at most `limit` of them."""
    where = folder(audit_log)
    try:
        names = sorted(
            (n for n in os.listdir(where) if n.startswith("checkpoint-")), reverse=True
        )
    except (FileNotFoundError, NotADirectoryError):
        return [], False
    found = []
    for name in names[:limit]:
        try:
            with open(where / name, "rb") as f:
                record = json.loads(f.read(MAX_BYTES + 1))
            check_shape(record)
            if public_pem is not None:
                verify(record, public_pem)
        except (OSError, ValueError, RecursionError, CheckpointError):
            continue
        found.append({**record, "file": name})
    return found, len(names) > limit


# How far ahead of the clock a checkpoint's signed time may be: a clock
# that was set back, or read a little differently, is not a forgery.
AHEAD_SKEW_SECONDS = 300


def lead_seconds(record: dict, now: datetime) -> float:
    """How many seconds the checkpoint's signed time is ahead of now."""
    made = datetime.strptime(record["at"], TIME_FORMAT).replace(tzinfo=timezone.utc)
    return (made - now).total_seconds()


def is_ahead(record: dict, now: datetime) -> bool:
    """Whether the checkpoint's signed time is later than now by more than
    AHEAD_SKEW_SECONDS."""
    return lead_seconds(record, now) > AHEAD_SKEW_SECONDS


def usable(records: list[dict], now: datetime, entries: int | None) -> list[dict]:
    """The checkpoints to judge a log by, the one with the most entries (then
    the latest signed time) first: those not signed ahead of now and, when the
    log's entry count is given, not counting more entries than it has."""
    return sorted(
        (
            r
            for r in records
            if not is_ahead(r, now) and (entries is None or r["entries"] <= entries)
        ),
        key=lambda r: (r["entries"], r["at"]),
        reverse=True,
    )


def newest(
    records: list[dict], now: datetime, entries: int | None = None
) -> dict | None:
    """The checkpoint to judge a log by: of those not signed ahead of now and
    not counting more entries than the log has (when `entries` is given), the
    one with the most entries, then the latest signed time. The time is signed
    with the rest, the file name is not."""
    found = usable(records, now, entries)
    return found[0] if found else None


def judge(
    audit_log: Path,
    public_pem: bytes,
    entries: int | None,
    problem: str | None,
    hashes_of,
    now: datetime | None = None,
) -> dict:
    """What the checkpoints beside the log, whose signature checks against the
    node key `public_pem`, say of a log of `entries` entries (`problem` the
    first fault of its integrity check, if any), the same for a running kernel
    and for a command line. `hashes_of(numbers)` gives the hash of each of
    those entries it finds (None for one it cannot read, nothing for one past
    the log's end). The facts: `checkpoint`, the one to judge the log by
    (usable); `ahead`, the most seconds any is signed ahead of the clock (0
    for none beyond the skew); `shorter`, whether any counts more entries than
    the log has; `tail_ok`, whether the chosen one's tail is the hash of the
    entry it counts (False when any usable one is not, None when that entry
    cannot be read); `more`, whether there were files not looked at."""
    now = now or datetime.now(timezone.utc)
    records, more = verified(audit_log, public_pem, VERIFY_LIMIT)
    ahead = max((lead_seconds(r, now) for r in records if is_ahead(r, now)), default=0)
    shorter = entries is not None and any(r["entries"] > entries for r in records)
    chosen, tail_ok = None, None
    if entries is not None and not problem:
        within = usable(records, now, entries)
        held = hashes_of({r["entries"] for r in within})
        wrong = [
            r for r in within if held.get(r["entries"], False) not in (None, r["tail"])
        ]
        if wrong:
            chosen, tail_ok = wrong[0], False
        elif within:
            chosen = within[0]
            tail_ok = True if held.get(chosen["entries"]) == chosen["tail"] else None
    return {
        "checkpoint": chosen,
        "ahead": ahead,
        "shorter": shorter,
        "tail_ok": tail_ok,
        "more": more,
    }
