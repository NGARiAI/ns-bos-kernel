"""Audit anchors signed by an operator's card, for a machine with no TPM.

A plain anchor (`audit anchor`) is the entry count and the hash of the last
entry, and is only as good as the word of whoever presents it. A signed
checkpoint needs the node's TPM. On a machine without one, a named
operator's PIV/CAC card can sign the anchor instead:

    {"version": 1, "entries": 1204, "tail": "4db9...c96",
     "user": "jdoe", "name": "Jane Doe", "fingerprint": "7f3a...e01",
     "signed_at": "2026-11-21T09:30:00Z", "nonce": "...", "signature": "3045..."}

The card signs this format's label and every field but the signature,
each separated by a NUL byte (none of them can hold one). It is checked
against the operator's certificate: one kept off the machine, given by the
checker, or the one pinned on the machine, or a retired one. Nothing here
holds or logs a PIN.
"""

import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .operator_auth import (
    CardAuthenticator,
    OperatorAuthError,
    key_problem,
    load_identities,
    load_pinned,
    name_problem,
    user_id_problem,
)

VERSION = 1
LABEL = b"ngari-audit-anchor-v1"
FIELDS = frozenset(
    {"version", "entries", "tail", "user", "name", "fingerprint", "signed_at",
     "nonce", "signature"}
)  # fmt: skip
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
RETIRED = "retired"  # operators/retired/: certificates that only verify
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_SIGNATURE = re.compile(r"(?:[0-9a-f]{2}){8,1024}\Z")


class AnchorError(ValueError):
    """The signed anchor is not one, or does not check."""


def message(
    entries: int,
    tail: str,
    user: str,
    name: str,
    fingerprint: str,
    signed_at: str,
    nonce: str,
) -> bytes:
    """What the card signs for an anchor."""
    fields = (str(entries), tail, user, name, fingerprint, signed_at, nonce)
    return b"\0".join((LABEL, *(f.encode() for f in fields)))


def is_card_anchor(anchor) -> bool:
    """Whether a parsed anchor file says a card signed it: it names a
    certificate. Such a file is checked as a signed anchor and refused when
    it is not a whole one, never read as a plain anchor."""
    return isinstance(anchor, dict) and "fingerprint" in anchor


def _is_time(text) -> bool:
    if not isinstance(text, str):
        return False
    try:
        moment = datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return moment.strftime(TIME_FORMAT) == text


def check_shape(anchor) -> None:
    """Raise AnchorError naming the first field that is not what this format
    holds."""
    problem = None
    if not isinstance(anchor, dict) or set(anchor) != FIELDS:
        problem = "its fields are not those of a signed anchor"
    elif type(anchor["version"]) is not int or anchor["version"] != VERSION:
        problem = "unknown format version"
    elif type(anchor["entries"]) is not int or anchor["entries"] < 0:
        problem = "entries is not a whole number"
    elif not isinstance(anchor["tail"], str) or not _HEX64.match(anchor["tail"]):
        problem = "tail is not a SHA-256 in hex"
    elif user_id_problem(anchor["user"]) or name_problem(anchor["name"]):
        problem = "the user id or the name is not one an operator can have"
    elif not isinstance(anchor["fingerprint"], str) or not _HEX64.match(
        anchor["fingerprint"]
    ):
        problem = "fingerprint is not a SHA-256 in hex"
    elif not _is_time(anchor["signed_at"]):
        problem = "signed_at is not a UTC time"
    elif not isinstance(anchor["nonce"], str) or not _NONCE.match(anchor["nonce"]):
        problem = "nonce is not 16 bytes in hex"
    elif not isinstance(anchor["signature"], str) or not _SIGNATURE.match(
        anchor["signature"]
    ):
        problem = "signature is not in hex"
    if problem:
        raise AnchorError(f"not a signed anchor: {problem}")


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def certificate_for(anchor: dict, operators_dir: Path, given: Path | None = None):
    """The certificate a signed anchor is checked against, where it came
    from, and the named operator the machine's operator files give it to:
    the file given (it must be the anchor's; who holds it is the checker's
    to know, so no operator), else the pinned or retired certificate with
    the anchor's fingerprint and the operator file beside it."""
    fp = anchor["fingerprint"]
    if given is not None:
        try:
            cert = x509.load_pem_x509_certificate(Path(given).read_bytes())
        except OSError as exc:
            raise AnchorError(
                f"cannot read the certificate {given}: {exc.strerror}"
            ) from None
        except ValueError:
            raise AnchorError(f"{given} is not a PEM certificate") from None
        if fingerprint(cert) != fp:
            raise AnchorError(
                f"the anchor was signed with certificate {fp[:16]}, not with the "
                f"certificate in {given} ({fingerprint(cert)[:16]})"
            )
        return cert, "the certificate given", None
    for where, source in (
        (operators_dir, "the certificate pinned on this machine"),
        (operators_dir / RETIRED, "a retired certificate on this machine"),
    ):
        cert = load_pinned(where).get(fp)
        if cert is not None:
            try:
                holder = load_identities(where).get(fp)
            except OperatorAuthError as exc:
                raise AnchorError(f"the operator files cannot be read: {exc}") from None
            return cert, source, holder
    raise AnchorError(
        f"certificate {fp[:16]} is neither pinned nor in operators/{RETIRED}/; give "
        "the operator's certificate with --certificate"
    )


def check(anchor, operators_dir: Path, given: Path | None = None) -> dict:
    """The entry count and tail of a signed anchor, after its signature is
    checked and its signer named, and under signed_by who signed it and what
    it was checked against. A card signs whatever its holder asks, so the
    user and name the anchor carries count only when the operator files give
    the certificate to that person; against a certificate given, the checker
    knows whose it is and the anchor's own claim is shown as such."""
    check_shape(anchor)
    cert, source, holder = certificate_for(anchor, operators_dir, given)
    checked = verify(anchor, cert)
    claimed = (anchor["user"], anchor["name"])
    fp = anchor["fingerprint"][:16]
    if given is not None:
        checked["signed_by"] = (
            f"the holder of the certificate given ({fp}), who signed as "
            f"{claimed[0]} ({claimed[1]}) at {anchor['signed_at']}"
        )
        return checked
    if holder is None:
        raise AnchorError(
            f"certificate {fp} names no operator on this machine, so who signed "
            "the anchor is not known; give the operator's certificate with "
            "--certificate"
        )
    if (holder["user"], holder["name"]) != claimed:
        raise AnchorError(
            f"the anchor says it was signed by {claimed[0]} ({claimed[1]}), and "
            f"certificate {fp} is {holder['user']}'s ({holder['name']})"
        )
    checked["signed_by"] = (
        f"{claimed[0]} ({claimed[1]}) at {anchor['signed_at']}, checked against "
        f"{source}"
    )
    return checked


def verify(anchor, cert: x509.Certificate) -> dict:
    """The entry count and tail of a signed anchor whose signature checks
    against cert. Raises AnchorError when it is not one or does not check,
    and when cert has a key the kernel refuses wherever a certificate is
    used (an EC curve other than P-256, P-384 and P-521, or RSA under 2048
    bits)."""
    check_shape(anchor)
    problem = key_problem(cert)
    if problem:
        raise AnchorError(
            f"certificate {anchor['fingerprint'][:16]} has {problem}, which the "
            "kernel refuses"
        )
    signed = message(
        anchor["entries"], anchor["tail"], anchor["user"], anchor["name"],
        anchor["fingerprint"], anchor["signed_at"], anchor["nonce"],
    )  # fmt: skip
    try:
        CardAuthenticator._verify(
            cert, bytes.fromhex(anchor["signature"]), signed, anchor["fingerprint"],
            against="the",
        )  # fmt: skip
    except OperatorAuthError:
        raise AnchorError(
            "the signature does not check against the operator's certificate"
        ) from None
    return {"entries": anchor["entries"], "tail": anchor["tail"]}


def sign(card: CardAuthenticator, anchor: dict, pin: bytes) -> dict:
    """The anchor signed by the card in the reader, whose certificate must be
    pinned, named and valid now. Raises OperatorAuthError otherwise."""
    entries, tail = anchor["entries"], anchor["tail"]

    def message_for(user, name, fp, signed_at, nonce):
        return message(entries, tail, user, name, fp, signed_at, nonce)

    facts = card.sign_named(message_for, pin, purpose="sign an audit anchor")
    return {
        "version": VERSION,
        "entries": entries,
        "tail": tail,
        "user": facts["user"],
        "name": facts["name"],
        "fingerprint": facts["fingerprint"],
        "signed_at": facts["signed_at"],
        "nonce": facts["nonce"],
        "signature": facts["signature"],
    }
