"""ns-bos intake: rebuild one file as text in the sandbox and report what
the rules found (docs/CONTENT_INTAKE.md).

`intake check FILE` prints the verdict, the counts and the findings per
rule, never any of the file's text, and exits 0 when the file is clean or
its findings are all in monitor, 1 when it is held, and 2 when it is
refused or the check fails. Where the kernel's data directory exists, the
check is recorded in its audit log.
"""

import argparse
import errno
import os
import stat
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from data_plane import append_audit
from data_plane.keys_cli import sovereign_dir
from intake.limits import MAX_INPUT, TOO_LARGE, UNSUPPORTED
from intake.parent import (
    BLOCK,
    CLEAN,
    DEFAULT_MODES,
    FLAGGED,
    HELD,
    REFUSED,
    Intake,
    check,
    sha256_hex,
)
from intake.worker import FORMATS
from sandbox.bwrap import BwrapSandbox

EXIT_DELIVERED, EXIT_HELD, EXIT_REFUSED = 0, 1, 2
EXTENSIONS = {
    ".txt": "txt",
    ".text": "txt",
    ".md": "md",
    ".markdown": "md",
    ".csv": "csv",
    ".json": "json",
}
# Why a file was not read, each a fixed word.
LINK, NOT_REGULAR, MISSING, UNREADABLE = "link", "not_regular", "missing", "unreadable"
ERROR = "error"  # the check itself failed
ACTOR = "local"
ORIGIN = "check"


class NotRead(Exception):
    """The file was not read. reason is a fixed word."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def read_file(path: str, limit: int = MAX_INPUT) -> bytes:
    """The bytes of path, a regular file of at most limit bytes. It is
    opened without following a link in its path or waiting on a pipe or
    device, and
    its size is checked before it is read. NotRead says why not."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    # O_NOFOLLOW refuses a link as the last part of the path; a link in a
    # directory above it is refused here, as far as a check before the open
    # can tell.
    if os.path.realpath(path) != os.path.abspath(path):
        raise NotRead(LINK)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise NotRead(LINK) from None
        raise NotRead(MISSING if exc.errno == errno.ENOENT else UNREADABLE) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise NotRead(NOT_REGULAR)
        if info.st_size > limit:
            raise NotRead(TOO_LARGE)
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(1 << 20, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:  # it grew while being read
                raise NotRead(TOO_LARGE)
        return b"".join(chunks)
    except OSError:
        raise NotRead(UNREADABLE) from None
    finally:
        os.close(fd)


def _format(path: str, given: str | None) -> str | None:
    if given is not None:
        return given
    return EXTENSIONS.get(os.path.splitext(path)[1].lower())


def _received(audit_log: Path | None, sha: str, fmt: str, size: int) -> None:
    """intake_received, written before the file is sent to the sandbox."""
    if audit_log is not None:
        append_audit(
            audit_log, "intake_received", ACTOR, sha,
            {"sha256": sha, "format": fmt, "bytes": size, "origin": ORIGIN},
        )  # fmt: skip


def _not_read(audit_log: Path | None, reason: str) -> None:
    if audit_log is not None:
        append_audit(
            audit_log, "intake_refused", ACTOR, "-", {"sha256": "-", "reason": reason}
        )


def _record(audit_log: Path | None, outcome) -> None:
    """The entries after intake_received: an intake_finding per rule, then
    one that ends the check: intake_held, intake_refused, or intake_rebuilt
    for a clean copy that is delivered. Each is written before the next,
    so a log that ends early never shows a delivery that did not happen.
    Fixed words, counts and SHA-256s only."""
    if audit_log is None:
        return
    sha = outcome.sha256
    for rule, count in sorted(outcome.findings.items()):
        mode = outcome.modes.get(rule) or DEFAULT_MODES[rule]
        if outcome.verdict == REFUSED:
            result = "refused"
        else:
            result = "held" if mode == BLOCK else "flagged"
        append_audit(
            audit_log, "intake_finding", ACTOR, sha,
            {"sha256": sha, "rule": rule, "count": count, "mode": mode, "outcome": result},
        )  # fmt: skip
    if outcome.verdict == REFUSED:
        append_audit(
            audit_log,
            "intake_refused",
            ACTOR,
            sha,
            {"sha256": sha, "reason": outcome.reason},
        )
    elif outcome.verdict == HELD:
        append_audit(
            audit_log, "intake_held", ACTOR, sha,
            {"sha256": sha, "clean_sha256": outcome.clean_sha256, "reason": "finding"},
        )  # fmt: skip
    else:
        append_audit(
            audit_log, "intake_rebuilt", ACTOR, sha,
            {"sha256": sha, "clean_sha256": outcome.clean_sha256, "chars": outcome.chars,
             "ms": outcome.ms},
        )  # fmt: skip


def _report(outcome) -> list[str]:
    lines = [f"intake check: {outcome.verdict}"]
    if outcome.verdict == REFUSED:
        lines[0] += f" ({outcome.reason})"
    lines += [f"format: {outcome.format}", f"bytes: {outcome.bytes}",
              f"sha256: {outcome.sha256}"]  # fmt: skip
    if outcome.verdict != REFUSED:
        lines += [f"clean_sha256: {outcome.clean_sha256}", f"chars: {outcome.chars}"]
    for rule, count in sorted(outcome.findings.items()):
        mode = outcome.modes.get(rule)
        lines.append(f"finding: {rule} {count}" + (f" ({mode})" if mode else ""))
    return lines


def _audit_failed() -> int:
    print("intake check: the audit log could not be written", file=sys.stderr)
    return EXIT_REFUSED


def check_file(args, environ: Mapping[str, str]) -> int:
    store = sovereign_dir(environ, args.data_dir)
    if args.data_dir is not None and not store.is_dir():
        print(
            "intake check: --data-dir holds no kernel data directory", file=sys.stderr
        )
        return EXIT_REFUSED
    audit_log = store / "audit" / "sovereign_audit.log" if store.is_dir() else None
    fmt = _format(args.file, args.format)
    try:
        if fmt is None:
            raise NotRead(UNSUPPORTED)
        data = read_file(args.file)
    except NotRead as exc:
        try:
            _not_read(audit_log, exc.reason)
        except Exception:  # noqa: BLE001 - refuse when the check cannot be recorded
            return _audit_failed()
        print(f"intake check: refused ({exc.reason})")
        _say_unrecorded(audit_log)
        return EXIT_REFUSED
    sha = sha256_hex(data)
    try:
        _received(audit_log, sha, fmt, len(data))
    except Exception:  # noqa: BLE001 - nothing runs unrecorded
        return _audit_failed()
    try:
        outcome = check(data, fmt, BwrapSandbox(require_bwrap=True))
    except Exception:  # noqa: BLE001 - a fixed word, no detail of the file
        outcome = Intake(REFUSED, fmt, sha, len(data), reason=ERROR)
    try:
        _record(audit_log, outcome)
    except Exception:  # noqa: BLE001 - refuse when the check cannot be recorded
        return _audit_failed()
    if outcome.reason == ERROR:
        print("intake check: error; the file was not checked", file=sys.stderr)
    else:
        print("\n".join(_report(outcome)))
    _say_unrecorded(audit_log)
    if outcome.verdict == HELD:
        return EXIT_HELD
    return EXIT_DELIVERED if outcome.verdict in (FLAGGED, CLEAN) else EXIT_REFUSED


def _say_unrecorded(audit_log: Path | None) -> None:
    if audit_log is None:
        print("nothing was recorded; no data directory")


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    parser = argparse.ArgumentParser(
        prog="ns-bos intake",
        description="Rebuild a file as text in the sandbox and report what the "
        "rules found, never its text (docs/CONTENT_INTAKE.md).",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser(
        "check",
        help="rebuild one file and print the verdict, counts and findings per rule",
        description="Exit 0: clean, or findings all in monitor. 1: held. "
        "2: refused or the check failed.",
    )
    one.add_argument("file", metavar="FILE")
    one.add_argument(
        "--format", choices=FORMATS, help="the format; default from the extension"
    )
    one.add_argument(
        "--data-dir", help="the kernel's data directory (default: NGARI_DATA_DIR)"
    )
    args = parser.parse_args(argv)
    return check_file(args, os.environ if environ is None else environ)
