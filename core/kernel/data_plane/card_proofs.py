"""The kernel's check of the proof a pin or card check entry keeps
(docs/PIV_CAC.md).

`keys card-check --record` and `keys pin-operator` have the card sign, under
ngari-card-proof-v1, a body naming the kind of entry, the user, the
certificate, the node, the time and a nonce, and keep the signature in the
entry. The kernel rebuilds the body from the entry and the files it holds and
counts the entry for possession only when the signature verifies
against the pinned (or retired) certificate, the certificate was in date when
it signed and its key is accepted, no held CRL lists its serial number, the
node is this one (or none, on a line before the node id was made), the signed
time is close to the entry's own, and no earlier line carried the nonce. No
path to a trusted CA is checked here: the gate checks that at every use, and a
CA certificate replaced since the proof was made must not void it.

A proof shows that the key of that certificate signed this body, after the PIN
if the card asks for one, on this node. It does not show that the key is on a
card.
"""

import re
from datetime import datetime, timezone
from pathlib import Path

from . import console_settings as cs
from . import node_id
from .operator_auth import (
    PROOF_ENROLMENT,
    PROOF_KIND,
    CardAuthenticator,
    OperatorAuthError,
    key_problem,
    load_pinned,
    proof_body,
    proof_message,
)

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# How far the signed time may lie from the entry's own time. It binds honest
# writers only: whoever holds the audit key writes the entry's time too.
PROOF_SKEW = 300.0
PROOF_KEYS = frozenset({"signed_at", "nonce", "node", "signature"})
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_FINGERPRINT = re.compile(r"[0-9a-f]{64}", re.ASCII)
NODE_CREATED = "node_id_created"
# The kind a proof names for each action that keeps one.
KINDS = {"operator_card_checked": PROOF_KIND, "operator_pinned": PROOF_ENROLMENT}

# Verdicts of the signature alone, by what was signed and by whom, so a log
# read again does not verify each line again. The chain, the dates, the node
# and the nonce are judged on each read.
_SIGNATURES: dict[tuple[str, bytes, bytes], bool] = {}
_SIGNATURES_MAX = 4096


def _signature_holds(cert, fingerprint: str, message: bytes, signature: bytes) -> bool:
    key = (fingerprint, message, signature)
    held = _SIGNATURES.get(key)
    if held is None:
        try:
            CardAuthenticator._verify(cert, signature, message, fingerprint)
            held = True
        except OperatorAuthError:
            held = False
        if len(_SIGNATURES) >= _SIGNATURES_MAX:
            _SIGNATURES.clear()
        _SIGNATURES[key] = held
    return held


def _moment(text) -> datetime | None:
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


class Proofs:
    """The proofs of one reading of the log, judged in log order: the nonces
    seen, whether the node id has been made yet, and the files each judgement
    needs, read once. No program is run."""

    def __init__(self, store: Path):
        self.store = Path(store)
        self._nonces: set[str] = set()
        self._node_made = False
        self._files: tuple | None = None

    def note(self, entry: dict) -> None:
        """Take in an entry of the log. The node id counts as made once a
        keyed entry says so."""
        if entry.get("action") == NODE_CREATED and cs.keyed(entry):
            self._node_made = True

    def _read_files(self) -> tuple:
        if self._files is None:
            operators = self.store / "operators"
            certs = load_pinned(operators / "retired")
            certs.update(load_pinned(operators))
            try:
                node = node_id.read_node(self.store)
            except node_id.NodeIdError:
                node = None
            from . import console_trust  # it imports the module that imports this one

            self._files = (certs, node, console_trust.held_crls(self.store))
        return self._files

    def verifies(self, entry: dict, entered: datetime | None) -> bool:
        """Whether the proof in this pin or card check entry counts. The entry
        has a `proof` in its details; entered is the entry's own time. Anything
        that does not check counts for nothing."""
        try:
            return self._verifies(entry, entered)
        except Exception:  # noqa: BLE001 - nothing that fails to check counts
            return False

    def _verifies(self, entry: dict, entered: datetime | None) -> bool:
        details = entry["details"]
        proof, user = details["proof"], entry["resource"]
        fingerprint = details.get("fingerprint")
        kind = KINDS[entry["action"]]
        if (
            not isinstance(proof, dict)
            or set(proof) != PROOF_KEYS
            or not isinstance(user, str)
            or not isinstance(fingerprint, str)
            or not _FINGERPRINT.fullmatch(fingerprint)
        ):
            return False
        nonce, node, text = proof["nonce"], proof["node"], proof["signed_at"]
        if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
            return False
        if nonce in self._nonces:
            return False  # the first line to carry a nonce is the only one it serves
        self._nonces.add(nonce)
        if node is not None and not node_id.valid(node):
            return False
        signature = proof["signature"]
        signed = _moment(text)
        if signed is None or entered is None or not isinstance(signature, str):
            return False
        if abs((entered - signed).total_seconds()) > PROOF_SKEW:
            return False
        certs, current, crls = self._read_files()
        if node is None:
            if self._node_made:
                return False
        elif node != current:
            return False
        cert = certs.get(fingerprint)
        if cert is None or key_problem(cert):
            return False
        if not cert.not_valid_before_utc <= signed <= cert.not_valid_after_utc:
            return False
        message = proof_message(proof_body(user, fingerprint, node, text, nonce, kind))
        if not _signature_holds(cert, fingerprint, message, bytes.fromhex(signature)):
            return False
        from . import console_trust

        return not console_trust.revoked_by_held(cert, crls)
