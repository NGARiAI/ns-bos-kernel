"""Set aside the signed checkpoint files that do not match a log.

After a log is restored from an older copy, the checkpoints made after that
copy count more entries than the log holds, and a checkpoint signed while the
clock was far ahead stays newest until real time catches up. Either one fails
the audit log check of `posture`. This moves such files, never deletes them,
into a dated folder beside them, and records in a keyed entry each file moved
and its SHA-256, written before any file is moved. Only a file whose signature
checks against the node's key is moved: a file anyone put in the folder is
left where it is and named.
"""

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import audit_reader, checkpoint
from .keys_cli import describe_os_error

ACTION = "audit_checkpoints_set_aside"
# The most files one run moves and records in one entry.
MOST_FILES = 200
# A checkpoint signed this many seconds or more ahead of the clock is set aside.
AHEAD_SECONDS = 3600
# The most checkpoint files one run reads.
LOOK_AT = 10_000


@dataclass
class Plan:
    """What a run would move: each as {name, sha256, entries, why}; the files
    left alone because their signature does not check; and whether there were
    more files than one run moves or reads."""

    move: list = field(default_factory=list)
    unsigned: list = field(default_factory=list)
    more: bool = False


def _sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read(checkpoint.MAX_BYTES + 1)).hexdigest()


def plan(
    audit_log: Path, public_pem: bytes, entries: int, now: datetime | None = None
) -> Plan:
    """The checkpoint files to set aside for a log of `entries` entries: those
    that count more, and those signed AHEAD_SECONDS or more ahead of now."""
    now = now or datetime.now(timezone.utc)
    where = checkpoint.folder(audit_log)
    try:
        names = sorted(n for n in os.listdir(where) if n.startswith("checkpoint-"))
    except (FileNotFoundError, NotADirectoryError):
        return Plan()
    result = Plan(more=len(names) > LOOK_AT)
    checked, _more = checkpoint.verified(audit_log, public_pem, LOOK_AT)
    good = {r["file"]: r for r in checked}
    held = audit_reader.entry_hashes_at(
        audit_log, {r["entries"] for r in checked if 0 < r["entries"] <= entries}
    )
    for name in names[:LOOK_AT]:
        record = good.get(name)
        if record is None:
            result.unsigned.append(name)
            continue
        if record["entries"] > entries:
            why = "counts more entries than the log holds"
        elif checkpoint.lead_seconds(record, now) >= AHEAD_SECONDS:
            why = "signed an hour or more ahead of the clock"
        elif held.get(record["entries"], record["tail"]) not in (None, record["tail"]):
            why = f"its tail is not the hash of entry {record['entries']}"
        else:
            continue
        if len(result.move) == MOST_FILES:
            result.more = True
            break
        result.move.append(
            {
                "name": name,
                "sha256": _sha256(where / name),
                "entries": record["entries"],
                "why": why,
            }
        )
    return result


def apply(
    audit_log: Path,
    chosen: Plan,
    actor: str,
    mac_key,
    append,
    now: datetime | None = None,
) -> str:
    """Record the move in a keyed entry, then move each file into a new dated
    folder beside them, and give the folder's name. Nothing is moved when the
    entry cannot be written. A file that changed since it was read is not moved
    and stops the run (OSError)."""
    now = now or datetime.now(timezone.utc)
    where = checkpoint.folder(audit_log)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    target, tries = where / f"set-aside-{stamp}", 0
    while os.path.lexists(target):
        tries += 1
        target = where / f"set-aside-{stamp}-{tries}"
    details = {"count": len(chosen.move), "files": chosen.move}
    append(audit_log, ACTION, actor, target.name, details, mac_key)
    try:
        os.mkdir(target, 0o700)
        for item in chosen.move:
            source = where / item["name"]
            if _sha256(source) != item["sha256"]:
                raise OSError(f"{item['name']} changed after it was read")
            os.rename(source, target / item["name"])
        _sync(where)
        _sync(target)
    except OSError as exc:
        raise OSError(
            f"the entry naming {len(chosen.move)} files was written but not all "
            f"were moved ({describe_os_error(exc)}); run the command again"
        ) from None
    return target.name


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def describe(chosen: Plan) -> list[str]:
    """The plan as lines for an operator."""
    lines = [
        f"{item['name']}  entries {item['entries']}  sha256 {item['sha256']}  "
        f"{item['why']}"
        for item in chosen.move
    ]
    lines += [
        f"{name}  left alone: its signature does not check" for name in chosen.unsigned
    ]
    if chosen.more:
        lines.append("more files remain than one run handles; run the command again")
    return lines
