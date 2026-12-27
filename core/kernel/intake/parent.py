"""The kernel's side of an intake: run the worker in the sandbox, check
what it returns, and decide.

check() sends the file to intake.worker through BwrapSandbox.run_module.
A parser that an input took over can write anything, so the document that
comes back is checked again here: its keys and types, counts that add up
to no more than the input's bytes, the size of the text, no run of more
than chars.MAX_MARK_RUN combining marks, its NFC form, and
the character detector run on the text once more, within RESCAN_SECONDS.
A document that fails any of this is refused as bad_output, with what
the detector found here added to the findings.

decide() applies a mode table to the findings: a rule in block holds the
file, a rule in monitor records its finding and lets it through. A rule
the table does not name is treated as block. A refusal is not a finding
and is never let through.
"""

import hashlib
import time
import unicodedata
from dataclasses import dataclass, field

from . import chars
from .limits import MAX_CLEAN, MAX_INPUT, REFUSALS, TOO_LARGE
from .worker import FORMATS

FINDING_RULES = chars.RULES
MONITOR, BLOCK = "monitor", "block"
MODES = (MONITOR, BLOCK)
# The modes intake ships with: hidden tag characters hold the file; the
# other rules record what they find and let it through.
DEFAULT_MODES = {
    "tag_chars": BLOCK,
    "zero_width": MONITOR,
    "bidi_control": MONITOR,
    "invisible_format": MONITOR,
    "mark_run": MONITOR,
    "private_use": MONITOR,
}
CLEAN, FLAGGED, HELD, REFUSED = "clean", "flagged", "held", "refused"
# The worker's document did not check.
BAD_OUTPUT = "bad_output"
WORKER = "intake.worker"
# Seconds the kernel gives the detector's second run on the clean text.
RESCAN_SECONDS = 10


@dataclass(frozen=True)
class Intake:
    """The outcome of one intake. verdict is CLEAN, FLAGGED (findings, all
    in monitor), HELD (a finding in block) or REFUSED (reason says why;
    there is no text). findings counts per rule; modes gives the mode
    applied to each rule that found something. text is the clean copy."""

    verdict: str
    format: str
    sha256: str
    bytes: int
    reason: str = ""
    text: str | None = None
    clean_sha256: str = ""
    chars: int = 0
    ms: int = 0
    findings: dict = field(default_factory=dict)
    modes: dict = field(default_factory=dict)


def check_modes(modes) -> dict:
    """modes as a dict. TypeError when it is not a mapping, ValueError for
    a rule or a mode that is not one."""
    if not isinstance(modes, dict):
        raise TypeError("the mode table must be a mapping of rule to mode")
    for rule, mode in modes.items():
        if rule not in FINDING_RULES:
            raise ValueError(f"{rule!r} is not a rule")
        if mode not in MODES:
            raise ValueError(f"the mode of {rule} must be monitor or block")
    return dict(modes)


def decide(findings: dict, modes: dict) -> tuple[str, dict]:
    """(verdict, mode per rule found) for findings, a count per rule: HELD
    when any rule with a count is in block or not in modes, FLAGGED when
    all are in monitor, CLEAN when none has a count."""
    modes = check_modes(modes)
    applied = {rule: modes.get(rule, BLOCK) for rule, n in findings.items() if n}
    if BLOCK in applied.values():
        return HELD, applied
    return (FLAGGED if applied else CLEAN), applied


class _BadDocument(Exception):
    """The worker's document is not one of the shapes it may have."""


def _count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _document(output, fmt: str, size: int) -> tuple[str, str | None, dict]:
    """("refused", reason, {}) or ("rebuilt", text, findings) from the
    worker's document; _BadDocument when it is not one of those shapes, or
    its counts add up to more than size, the bytes of the input: each
    finding is at least one byte of it."""
    if not isinstance(output, dict) or output.get("format") != fmt:
        raise _BadDocument
    if set(output) == {"format", "refused"}:
        if output["refused"] not in REFUSALS:
            raise _BadDocument
        return "refused", output["refused"], {}
    if set(output) != {"format", "text", "findings"}:
        raise _BadDocument
    text, findings = output["text"], output["findings"]
    if not isinstance(text, str) or not isinstance(findings, dict):
        raise _BadDocument
    if not all(rule in FINDING_RULES and _count(n) for rule, n in findings.items()):
        raise _BadDocument
    if sum(findings.values()) > size:
        raise _BadDocument
    return "rebuilt", text, dict(findings)


def sha256_hex(data: bytes) -> str:
    """The SHA-256 of data, in hex."""
    return hashlib.sha256(data).hexdigest()


def check(
    data: bytes,
    fmt: str,
    sandbox,
    modes: dict | None = None,
    *,
    worker: str = WORKER,
    package: str | None = None,
) -> Intake:
    """Rebuild data, a file in format fmt (one of FORMATS), in sandbox (a
    BwrapSandbox) and decide with modes (DEFAULT_MODES when None). worker
    and package name another worker to run, for tests."""
    modes = check_modes(DEFAULT_MODES if modes is None else modes)
    if fmt not in FORMATS:
        raise ValueError(f"the format must be one of {', '.join(FORMATS)}")
    start = time.monotonic()
    digest = sha256_hex(data)

    def refused(reason: str, findings: dict | None = None) -> Intake:
        return Intake(
            REFUSED, fmt, digest, len(data), reason=reason, findings=findings or {},
            ms=int((time.monotonic() - start) * 1000),
        )  # fmt: skip

    if len(data) > MAX_INPUT:
        return refused(TOO_LARGE)
    result = sandbox.run_module(worker, data, args=(fmt,), package=package)
    if not result.ok:
        return refused(result.reason)
    try:
        kind, value, findings = _document(result.output, fmt, len(data))
    except _BadDocument:
        return refused(BAD_OUTPUT)
    if kind == "refused":
        return refused(value)
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return refused(BAD_OUTPUT)
    if len(encoded) > MAX_CLEAN:
        return refused(BAD_OUTPUT)
    # A long run of combining marks first: normalising one takes time in
    # proportion to the square of its length.
    if chars.cap_mark_runs(value)[1] or not unicodedata.is_normalized("NFC", value):
        return refused(BAD_OUTPUT)
    # Run here again: what the worker says it removed is not trusted.
    try:
        _, again = chars.scan(value, time.monotonic() + RESCAN_SECONDS)
    except chars.ScanTimeout:
        return refused(BAD_OUTPUT)
    if again:
        merged = {rule: findings.get(rule, 0) + again.get(rule, 0)
                  for rule in {*findings, *again}}  # fmt: skip
        return refused(BAD_OUTPUT, merged)
    verdict, applied = decide(findings, modes)
    return Intake(
        verdict,
        fmt,
        digest,
        len(data),
        text=value,
        clean_sha256=sha256_hex(encoded),
        chars=len(value),
        ms=int((time.monotonic() - start) * 1000),
        findings=findings,
        modes=applied,
    )
