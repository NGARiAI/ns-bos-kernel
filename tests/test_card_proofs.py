"""A pin or card check keeps the card's signed proof, and the kernel counts it
for possession only when the proof verifies against the pinned certificate
(docs/PIV_CAC.md, docs/AUDIT_LOG.md). The proof is a body naming the kind of
entry, the user, the certificate, the node, the time and a nonce, signed under
ngari-card-proof-v1.
The checks of the log run on entries built by hand and signed with software
keys; the command itself runs against a SoftHSM token."""

import copy
import os
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from trust_pki import CA, new_key, pem

from core.kernel.data_plane import (
    append_audit,
    card_proofs,
    command_entries,
    keys_cli,
    node_id,
    operator_auth,
    pinning,
)
from core.kernel.data_plane import console_trust as ct
from core.kernel.data_plane.operator_auth import (
    CardAuthenticator,
    OperatorAuthError,
    challenge,
    identity_bytes,
    proof_body,
    proof_message,
)
from tests import test_keyed_command_entries as base
from tests.test_keyed_command_entries import (
    GOOD_PIN,
    _cert_file,
    _entries,
    _key,
    _keyed,
    _log,
    _pin,
    _secret,
)

# the fixtures of that file, for this one
card = base.card
quicker = base.quicker
site = base.site

NOW = datetime.now(timezone.utc).replace(microsecond=0)
STAMP = "%Y-%m-%dT%H:%M:%SZ"


class Signer:
    """A software key and a certificate for it, valid from a day ago."""

    def __init__(self, kind="ec", days=30, start=None, bits=2048):
        if kind == "ec":
            self.key = ec.generate_private_key(ec.SECP256R1())
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Jane Q. Doe")])
        start = start or NOW - timedelta(days=1)
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + timedelta(days=days))
            .sign(self.key, hashes.SHA256())
        )
        self.fp = self.cert.fingerprint(hashes.SHA256()).hex()

    def sign(self, message: bytes) -> str:
        if isinstance(self.key, ec.EllipticCurvePrivateKey):
            return self.key.sign(message, ec.ECDSA(hashes.SHA256())).hex()
        return self.key.sign(message, padding.PKCS1v15(), hashes.SHA256()).hex()

    def pin(self, store, user, retired=False):
        folder = store / "operators" / ("retired" if retired else "")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{user}.pem").write_bytes(
            self.cert.public_bytes(serialization.Encoding.PEM)
        )
        if not retired:
            (store / "operators" / f"{user}.json").write_bytes(
                identity_bytes(user, user.capitalize(), self.fp)
            )


@pytest.fixture
def world(tmp_path):
    store = tmp_path / "sovereign"
    (store / "operators").mkdir(parents=True)
    node, _ = node_id.ensure_node(store)
    return store, node


def line(
    signer,
    user="alice",
    *,
    node="same",
    signed=None,
    at=None,
    nonce="a" * 32,
    signed_by=None,
    resource=None,
    fingerprint=None,
    proof=True,
    store_node=None,
    action="operator_card_checked",
    kind=None,
):
    """A card check entry as the command writes it, signed by signed_by (the
    signer unless another is given). node "same" is the store's, which the
    caller gives as store_node. Entry fields may then differ from what was
    signed: resource, fingerprint, and the time the entry carries (at)."""
    if node == "same":
        node = store_node
    signed = signed or NOW
    text = signed.strftime(STAMP)
    details = {
        "fingerprint": fingerprint or signer.fp,
        "possession": "checked",
        "factory_pin": "not accepted",
    }
    if action == "operator_pinned":
        details = {"name": user.capitalize(), **details}
    kind = kind or ("enrolment" if action == "operator_pinned" else "card check")
    if proof:
        body = proof_body(user, signer.fp, node, text, nonce, kind)
        details["proof"] = {
            "signed_at": text,
            "nonce": nonce,
            "node": node,
            "signature": (signed_by or signer).sign(proof_message(body)),
        }
    return {
        "mac": os.urandom(32).hex(),  # a line the commands wrote keyed
        "timestamp": (at or signed).isoformat(),
        "action": action,
        "actor": user,
        "resource": resource or user,
        "details": details,
    }


MARKER = {
    "action": "command_entries_keyed",
    "actor": "system",
    "resource": "audit",
    "mac": "m" * 64,
    "details": {
        "actions": sorted(command_entries.KEYED_COMMAND_ACTIONS),
        "card_proofs": True,
    },
}


def view(store, *entries, **kw):
    return pinning.View(store, list(entries), **kw)


def counts(store, user, signer, *entries):
    return view(store, *entries).possession_checked(user, signer.fp)


@pytest.fixture(params=["ec", "rsa"])
def alice(request, world):
    store, _ = world
    signer = Signer(request.param)
    signer.pin(store, "alice")
    return signer


def test_a_card_check_with_a_valid_proof_counts(world, alice):
    store, node = world
    entry = line(alice, store_node=node)
    found = view(store, entry)
    assert found.possession_checked("alice", alice.fp)
    assert found.card_proof == {("alice", alice.fp): True}


def test_a_proof_signed_by_another_certificate_proves_nothing(world, alice):
    store, node = world
    other = Signer()
    other.pin(store, "bob")
    entry = line(alice, store_node=node, signed_by=other)
    assert not counts(store, "alice", alice, entry)
    # the entry names the other certificate, whose key signed what names alice's
    named = line(alice, store_node=node, signed_by=other, fingerprint=other.fp)
    assert not view(store, named).possession_checked("alice", other.fp)
    # a certificate that is not pinned has no key to check against
    stranger = Signer()
    assert not counts(store, "alice", stranger, line(stranger, store_node=node))


def test_a_proof_for_another_user_or_fingerprint_proves_nothing(world, alice):
    store, node = world
    bob = Signer()
    bob.pin(store, "bob")
    entry = line(alice, store_node=node)
    moved = copy.deepcopy(entry)
    moved["resource"] = "bob"  # alice's proof under bob's name
    assert not view(store, moved).possession_checked("bob", alice.fp)
    refit = copy.deepcopy(entry)
    refit["details"]["fingerprint"] = bob.fp  # and under bob's certificate
    assert not view(store, refit).possession_checked("alice", bob.fp)
    assert view(store, entry).possession_checked("alice", alice.fp)


def test_a_proof_naming_another_node_proves_nothing(world, alice):
    store, node = world
    elsewhere = "0" * 32 if node != "0" * 32 else "1" * 32
    assert not counts(store, "alice", alice, line(alice, node=elsewhere))
    assert counts(store, "alice", alice, line(alice, store_node=node))


def test_a_proof_nonce_counts_at_its_first_line_only(world, alice):
    store, node = world
    bob = Signer()
    bob.pin(store, "bob")
    first = line(alice, store_node=node, nonce="d" * 32)
    second = line(bob, "bob", store_node=node, nonce="d" * 32)
    found = view(store, first, second)
    assert found.possession_checked("alice", alice.fp)
    assert not found.possession_checked("bob", bob.fp)
    # the same card with the same line again gains nothing a first line lacked
    assert not view(store, second, first).possession_checked("alice", alice.fp)


def test_a_proof_far_from_its_entry_time_proves_nothing(world, alice):
    store, node = world
    for seconds, held in ((290, True), (-290, True), (310, False), (-310, False)):
        entry = line(alice, store_node=node, at=NOW + timedelta(seconds=seconds))
        assert counts(store, "alice", alice, entry) is held, seconds
    assert not counts(
        store, "alice", alice, {**line(alice, store_node=node), "timestamp": "x"}
    )


def test_a_proof_outside_the_certificate_validity_proves_nothing(world, tmp_path):
    store, node = world
    old = Signer(days=2, start=NOW - timedelta(days=10))  # ended eight days ago
    old.pin(store, "alice")
    assert not counts(store, "alice", old, line(old, store_node=node))
    # signed before it began
    future = Signer(start=NOW + timedelta(days=2))
    future.pin(store, "alice")
    assert not counts(store, "alice", future, line(future, store_node=node))
    # in date when it was signed, though out of date now
    past = Signer(days=2, start=NOW - timedelta(days=10))
    past.pin(store, "alice")
    then = NOW - timedelta(days=9)
    assert counts(store, "alice", past, line(past, store_node=node, signed=then))


def test_a_retired_certificate_still_checks_a_proof_it_signed(world):
    store, node = world
    retired = Signer()
    retired.pin(store, "alice", retired=True)
    assert counts(store, "alice", retired, line(retired, store_node=node))


@pytest.mark.parametrize("what", ["signature", "nonce", "signed_at", "node", "shape"])
def test_a_tampered_body_proves_nothing(world, alice, what):
    store, node = world
    entry = line(alice, store_node=node)
    proof = entry["details"]["proof"]
    if what == "signature":
        proof["signature"] = proof["signature"][:-2] + (
            "00" if proof["signature"][-2:] != "00" else "01"
        )
    elif what == "nonce":
        proof["nonce"] = "e" * 32
    elif what == "signed_at":
        proof["signed_at"] = (NOW + timedelta(seconds=5)).strftime(STAMP)
    elif what == "node":
        proof["node"] = None
    else:
        proof["extra"] = 1
    assert not counts(store, "alice", alice, entry)


@pytest.mark.parametrize("bad", [None, "x", [], {}, {"signature": "zz"}])
def test_a_proof_that_is_not_one_proves_nothing(world, alice, bad):
    store, node = world
    entry = line(alice, store_node=node)
    entry["details"]["proof"] = bad
    assert not counts(store, "alice", alice, entry)


def test_a_proof_signature_cannot_pass_the_gate_and_a_gate_signature_is_no_proof(
    world, alice
):
    store, node = world
    assert operator_auth.PROOF_LABEL == b"ngari-card-proof-v1"
    assert proof_message({"b": 1, "a": "é"}) == (
        b'ngari-card-proof-v1\0{"a":"\\u00e9","b":1}'
    )
    labels = {
        operator_auth.CHALLENGE_LABEL,
        operator_auth.ESIGN_LABEL,
        operator_auth.MANIFEST_LABEL,
        operator_auth.SUSPENSION_LABEL,
        operator_auth.APPROVAL_LABEL,
        operator_auth.CHANGE_LABEL,
        operator_auth.CONFIRM_LABEL,
        operator_auth.PINNING_LABEL,
    }
    assert operator_auth.PROOF_LABEL not in labels
    body = proof_body("alice", alice.fp, node, NOW.strftime(STAMP), "a" * 32)
    proved = alice.sign(proof_message(body))
    gate = challenge("keys card-check", store, alice.fp, b"n" * 32)
    # what the card signs for the gate is not a proof of any body
    entry = line(alice, store_node=node)
    entry["details"]["proof"]["signature"] = alice.sign(gate)
    assert not counts(store, "alice", alice, entry)
    # and a proof's signature does not verify as the answer to the gate
    with pytest.raises(OperatorAuthError):
        CardAuthenticator._verify(alice.cert, bytes.fromhex(proved), gate, alice.fp)
    CardAuthenticator._verify(
        alice.cert, bytes.fromhex(proved), proof_message(body), alice.fp
    )


def test_a_new_card_check_with_a_proof_clears_the_old_one(world, alice):
    store, node = world
    found = view(store, line(alice, proof=False))
    assert found.card_proof[("alice", alice.fp)] is False
    found = view(store, line(alice, proof=False), line(alice, store_node=node))
    assert found.card_proof[("alice", alice.fp)] is True


def test_proof_verdicts_are_cached_per_line(world, alice, monkeypatch):
    store, node = world
    calls = []
    real = CardAuthenticator._verify

    def counted(cert, signature, message, fp, against="the pinned"):
        calls.append(signature)
        return real(cert, signature, message, fp, against)

    monkeypatch.setattr(card_proofs.CardAuthenticator, "_verify", staticmethod(counted))
    entry = line(alice, store_node=node, nonce="9" * 32)
    for _ in range(3):
        assert view(store, entry).possession_checked("alice", alice.fp)
    assert len(calls) == 1
    other = line(alice, store_node=node, nonce="8" * 32)
    assert view(store, entry, other).possession_checked("alice", alice.fp)
    assert len(calls) == 2


# -- revocation, by the CRLs the kernel holds ------------------------------------------


def issued(ca, store, user="alice", retired=False):
    """A signer whose certificate the CA issued, pinned."""
    signer = Signer()
    key = new_key("p256")
    signer.key = key
    signer.cert = ca.issue(key.public_key(), cn=user)
    signer.fp = ct.sha256_of(signer.cert)
    signer.pin(store, user, retired=retired)
    return signer


# -- the command, a card and the kernel ---------------------------------------------


def _record(store, env, card, tmp_path):
    env = {**env, "NGARI_PKCS11_MODULE": card.module, "NGARI_PKCS11_TOKEN": card.token}
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 0
    return env


@pytest.mark.parametrize("has_node", [True, False])
def test_card_check_record_keeps_the_cards_proof(
    site, card, tmp_path, capsys, has_node
):
    store, env = site
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    made = node_id.ensure_node(store)[0] if has_node else None
    env = _record(store, env, card, tmp_path)
    (entry,) = _entries(store, "operator_card_checked")
    proof = entry["details"]["proof"]
    assert set(proof) == {"signed_at", "nonce", "node", "signature"}
    assert proof["node"] == made
    assert _keyed(store, env, entry)
    # the body the kernel rebuilds is the one the card signed
    fp = cert.fingerprint(hashes.SHA256()).hex()
    body = {
        "version": 1,
        "kind": "card check",
        "user": "jdoe",
        "fingerprint": fp,
        "node": made,
        "signed_at": proof["signed_at"],
        "nonce": proof["nonce"],
    }
    assert body == proof_body(
        "jdoe", fp, proof["node"], proof["signed_at"], proof["nonce"]
    )
    CardAuthenticator._verify(
        cert, bytes.fromhex(proof["signature"]), proof_message(body), fp
    )
    key = _key(store, env)
    found = pinning.View(store, mac_key=key)
    assert found.card_proof == {("jdoe", fp): True}
    assert pinning.pinning_check(store, "jdoe", fp, key) is None
    # another check carries another nonce, and no PIN is kept anywhere
    _record(store, env, card, tmp_path)
    nonces = {
        e["details"]["proof"]["nonce"] for e in _entries(store, "operator_card_checked")
    }
    assert len(nonces) == 2
    out = capsys.readouterr()
    assert GOOD_PIN not in out.out + out.err + _log(store).read_text()


def test_a_check_with_no_proof_after_the_marker_counts_for_nothing_until_one_is_recorded(
    site, card, tmp_path
):
    store, env = site
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0  # --without-card: no possession
    fp = cert.fingerprint(hashes.SHA256()).hex()
    key = _key(store, env)
    append_audit(
        _log(store), "operator_card_checked", "jdoe", "jdoe",
        {"fingerprint": fp, "possession": "checked", "factory_pin": "not accepted"},
        key,
    )  # fmt: skip
    assert pinning.pinning_check(store, "jdoe", fp, key) == "pinning"
    _record(store, env, card, tmp_path)
    assert pinning.View(store, mac_key=key).card_proof == {("jdoe", fp): True}
    assert pinning.pinning_check(store, "jdoe", fp, key) is None


def test_pin_operator_keeps_the_new_cards_proof(site, card, tmp_path, capsys):
    store, env = site
    cert = card.issue()
    made = node_id.ensure_node(store)[0]
    env = {**env, "NGARI_PKCS11_MODULE": card.module, "NGARI_PKCS11_TOKEN": card.token}
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    argv = [
        "pin-operator", "--cert", _cert_file(tmp_path, cert), "--user", "jdoe",
        "--card-pin-file", pin,
    ]  # fmt: skip
    assert keys_cli.cli(argv, env) == 0
    (entry,) = _entries(store, "operator_pinned")
    proof = entry["details"]["proof"]
    assert set(proof) == {"signed_at", "nonce", "node", "signature"}
    assert proof["node"] == made
    fp = cert.fingerprint(hashes.SHA256()).hex()
    body = {
        "version": 1,
        "kind": "enrolment",
        "user": "jdoe",
        "fingerprint": fp,
        "node": made,
        "signed_at": proof["signed_at"],
        "nonce": proof["nonce"],
    }
    CardAuthenticator._verify(
        cert, bytes.fromhex(proof["signature"]), proof_message(body), fp
    )
    key = _key(store, env)
    found = pinning.View(store, mac_key=key)
    assert list(found.proof_verdicts.values()) == [pinning.PROOF_HOLDS]
    assert pinning.pinning_check(store, "jdoe", fp, key) is None
    out = capsys.readouterr()
    assert GOOD_PIN not in out.out + out.err + _log(store).read_text()


def test_the_proof_is_signed_and_verified_here(card, tmp_path):
    """The signing and the verifying run in whichever crypto environment the
    suite is in, FIPS-only included."""
    cert = card.issue()
    operators = tmp_path / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    env = {"NGARI_PKCS11_MODULE": card.module, "NGARI_PKCS11_TOKEN": card.token}
    auth = CardAuthenticator.from_env(operators, env)
    facts = auth.check(
        tmp_path, GOOD_PIN.encode(), proof_for=("card check", "jdoe", None)
    )
    proof = facts["proof"]
    body = proof_body(
        "jdoe", facts["fingerprint"], None, proof["signed_at"], proof["nonce"]
    )
    CardAuthenticator._verify(
        cert,
        bytes.fromhex(proof["signature"]),
        proof_message(body),
        facts["fingerprint"],
    )


def test_card_check_record_refuses_a_node_file_that_does_not_read(
    site, card, tmp_path, capsys
):
    store, env = site
    cert = card.issue()
    assert _pin(tmp_path, env, cert) == 0
    node_id.ensure_node(store)
    node_id.node_path(store).write_text("not json")
    env = {
        **env,
        "NGARI_PKCS11_MODULE": card.module,
        "NGARI_PKCS11_TOKEN": card.token,
    }
    pin = _secret(tmp_path, "pin", GOOD_PIN)
    assert keys_cli.cli(["card-check", "--record", "--pin-file", pin], env) == 1
    assert not _entries(store, "operator_card_checked")
    assert "node.json" in capsys.readouterr().err


# -- the node id, read as the kernel reads the log ---------------------------------


def current():
    return datetime.now(timezone.utc).replace(microsecond=0)


def written(site_store, key, signer, user, *, action="operator_card_checked", **kw):
    """The entry, as the command writes it, appended under the audit key."""
    entry = line(signer, user, signed=current(), action=action, **kw)
    append_audit(
        _log(site_store), action, user, user, entry["details"], key
    )  # fmt: skip


def test_a_proof_with_no_node_counts_only_before_the_node_id_entry(site):
    store, env = site
    key = _key(store, env)
    alice, bob = Signer(), Signer()
    alice.pin(store, "alice")
    bob.pin(store, "bob")
    written(store, key, alice, "alice", node=None, nonce="b" * 32)
    node_id.ensure_node(
        store,
        lambda n: append_audit(_log(store), "node_id_created", "kernel", n, {}, key),
    )
    written(store, key, bob, "bob", node=None, nonce="c" * 32)
    found = pinning.View(store, mac_key=key)
    assert found.possession_checked("alice", alice.fp)
    assert not found.possession_checked("bob", bob.fp)
    assert pinning.pinning_check(store, "bob", bob.fp, key) == "pinning"
    # the node's own id is what a proof of this node names
    mine = Signer()
    mine.pin(store, "carol")
    written(store, key, mine, "carol", node=node_id.read_node(store), nonce="d" * 32)
    assert pinning.pinning_check(store, "carol", mine.fp, key) is None


def test_a_node_id_line_without_a_mac_does_not_end_the_null_node_rule(world, alice):
    store, node = world
    made = {"action": "node_id_created", "details": {}, "resource": node}
    early = line(alice, node=None)
    assert counts(store, "alice", alice, made, early)
    assert not counts(store, "alice", alice, {**made, "mac": "a" * 64}, early)


@pytest.mark.parametrize(
    "nonce", ["A" * 32, "a" * 31, "a" * 33, "g" * 32, "a" * 32 + "\n", " " + "a" * 31]
)
def test_a_proof_nonce_that_is_not_32_lower_case_hex_proves_nothing(
    world, alice, nonce
):
    store, node = world
    assert counts(store, "alice", alice, line(alice, store_node=node))
    assert not counts(store, "alice", alice, line(alice, store_node=node, nonce=nonce))


def test_a_proof_that_is_not_a_32_hex_node_or_null_proves_nothing(world, alice):
    store, node = world
    for bad in (node.upper(), node[:-1], node + "0", "x" * 32, 7, ""):
        entry = line(alice, node=bad)
        assert not counts(store, "alice", alice, entry), bad
    proofs = card_proofs.Proofs(store)
    entry = line(alice, node="z" * 32)
    assert proofs.verifies(entry, NOW) is False


def test_a_proof_whose_signature_check_raises_proves_nothing(world, alice, monkeypatch):
    store, node = world
    entry = line(alice, store_node=node)
    assert counts(store, "alice", alice, entry)
    card_proofs._SIGNATURES.clear()

    def raises(*args, **kwargs):
        raise RuntimeError("the check failed")

    monkeypatch.setattr(card_proofs, "_signature_holds", raises)
    assert counts(store, "alice", alice, entry) is False
    assert card_proofs.Proofs(store).verifies(entry, NOW) is False


@pytest.mark.parametrize("signature", ["zz", "abc", "", 5, None])
def test_a_proof_signature_that_is_not_hex_proves_nothing(world, alice, signature):
    store, node = world
    entry = line(alice, store_node=node)
    entry["details"]["proof"]["signature"] = signature
    assert not counts(store, "alice", alice, entry)


def test_a_signed_time_that_does_not_parse_is_none_and_proves_nothing(world, alice):
    store, node = world
    good = NOW.strftime(STAMP)
    assert card_proofs._moment(good) == NOW
    for bad in ("yesterday", "", None, 5, good.replace("Z", "+00:00"), good[:-1]):
        assert card_proofs._moment(bad) is None, bad
    entry = line(alice, store_node=node)
    entry["details"]["proof"]["signed_at"] = "yesterday"
    assert not counts(store, "alice", alice, entry)


def test_a_node_file_that_does_not_read_trusts_no_named_node(world, alice):
    store, node = world
    named = line(alice, store_node=node, nonce="1" * 32)
    unnamed = line(alice, node=None, nonce="2" * 32)
    made = {
        "action": "node_id_created", "details": {}, "resource": node, "mac": "a" * 64,
    }  # fmt: skip
    node_id.node_path(store).write_text("not json")
    assert not counts(store, "alice", alice, named)
    # no node is known: the proof that names none counts only before the id was made
    assert counts(store, "alice", alice, unnamed)
    assert not counts(store, "alice", alice, made, unnamed)
    node_id.node_path(store).unlink()
    node_id.node_path(store).mkdir()  # a path that is not a file reads as an error
    assert not counts(store, "alice", alice, named)
    assert not counts(store, "alice", alice, made, unnamed)


# -- the marker that requires proofs ---------------------------------------------------


@pytest.mark.parametrize("action", ["operator_card_checked", "operator_pinned"])
def test_after_the_marker_a_claim_of_possession_needs_a_proof_that_verifies(
    world, alice, action
):
    store, node = world
    bare = line(alice, proof=False, action=action)
    # before the marker, as it was written; after it, for nothing
    before = view(store, bare, MARKER)
    assert before.possession_checked("alice", alice.fp)
    assert before.card_proof == {("alice", alice.fp): False}
    after = view(store, MARKER, bare)
    assert not after.possession_checked("alice", alice.fp)
    assert after.proof_verdicts == {1: pinning.PROOF_REQUIRED}
    # a proof that verifies counts after it, one that does not never does
    proved = view(store, MARKER, line(alice, store_node=node, action=action))
    assert proved.possession_checked("alice", alice.fp)
    assert proved.proof_verdicts == {1: pinning.PROOF_HOLDS}
    other = Signer()
    forged = line(alice, store_node=node, action=action, signed_by=other)
    for entries in ((forged,), (MARKER, forged), (forged, MARKER)):
        found = view(store, *entries)
        assert not found.possession_checked("alice", alice.fp)
        assert pinning.PROOF_FAILS in found.proof_verdicts.values()


def test_a_marker_that_does_not_say_card_proofs_or_has_no_mac_requires_nothing(
    world, alice
):
    store, _ = world
    bare = line(alice, proof=False)
    older = {**MARKER, "details": {"actions": MARKER["details"]["actions"]}}
    unkeyed = {k: v for k, v in MARKER.items() if k != "mac"}
    for marker in (older, unkeyed):
        assert counts(store, "alice", alice, marker, bare)


def test_a_proof_from_before_the_marker_keeps_counting_after_it(world, alice):
    store, node = world
    found = view(store, line(alice, store_node=node), MARKER)
    assert found.possession_checked("alice", alice.fp)
    assert found.card_proof == {("alice", alice.fp): True}


def test_a_card_check_proof_is_no_enrolment_proof_and_the_reverse(world, alice):
    store, node = world
    wrong_pin = line(
        alice, store_node=node, action="operator_pinned", kind="card check"
    )
    assert not counts(store, "alice", alice, wrong_pin)
    wrong_check = line(
        alice, store_node=node, action="operator_card_checked", kind="enrolment"
    )
    assert not counts(store, "alice", alice, wrong_check)


def test_a_pin_that_claims_no_possession_needs_no_proof(world, alice):
    store, _ = world
    entry = line(alice, proof=False, action="operator_pinned")
    entry["details"]["possession"] = "not checked"
    found = view(store, MARKER, entry)
    assert found.pins and not found.possession_checked("alice", alice.fp)
    assert found.proof_verdicts == {}


def test_a_pin_that_does_not_count_for_possession_leaves_what_was_proved(world, alice):
    store, node = world
    bare = line(alice, proof=False, action="operator_pinned")
    found = view(store, line(alice, store_node=node), MARKER, bare)
    assert found.possession_checked("alice", alice.fp)


WEAK = """-----BEGIN CERTIFICATE-----
MIIBnDCCAQWgAwIBAgIBBzANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDDAhXZWFr
IEtleTAgFw0yMDAxMDEwMDAwMDBaGA8yMTAwMDEwMTAwMDAwMFowEzERMA8GA1UE
AwwIV2VhayBLZXkwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAKTDTZKY4MI1
+IYQqxRlY/u3k7uu8lVJzdf3xihfJDuifuiVsSBVLsjYdXQ+6g+FACo1+k2GaWyE
uAbRDH0YFHOXARsS8txlFojnRpmWrt9+/887ij8j77faQq2jFyCszLVaxTzTmE7E
M3BiS9roEDQN1SZYOJGHCyxiF31tMvYtAgMBAAEwDQYJKoZIhvcNAQELBQADgYEA
O3WHQonCY2RixT3t1WzeaAgY2O/BPEkhpuXEC8BRGqS5m2tQfYoW8x4G9YIgmsBZ
2I568W70MlYPE7QVOS2xsZOC3bdQOT7qwfRFa5acitd3eUCCBq0/q6nAcsFKCulR
wYqVgHNdNP5d+kN+83CJT7+uwD+xmAVAUdF5NtF/k+I=
-----END CERTIFICATE-----
"""


def test_a_key_the_kernel_does_not_accept_proves_nothing(world, monkeypatch):
    store, node = world
    cert = x509.load_pem_x509_certificate(WEAK.encode())
    weak = Signer()
    weak.cert, weak.fp = cert, cert.fingerprint(hashes.SHA256()).hex()
    weak.pin(store, "alice")
    # the signature is taken as good, so only the key can refuse the proof
    monkeypatch.setattr(card_proofs, "_signature_holds", lambda *a: True)
    entry = line(weak, store_node=node, proof=False)
    entry["details"]["proof"] = {
        "signed_at": NOW.strftime(STAMP),
        "nonce": "a" * 32,
        "node": node,
        "signature": "00",
    }
    assert not counts(store, "alice", weak, entry)
    good = Signer()
    good.pin(store, "alice")
    entry["details"]["fingerprint"] = good.fp
    assert counts(store, "alice", good, entry)


def test_the_signature_verdicts_kept_are_bounded(world, alice, monkeypatch):
    store, node = world
    monkeypatch.setattr(card_proofs, "_SIGNATURES_MAX", 2)
    for number in range(5):
        entry = line(alice, store_node=node, nonce=f"{number}" * 32)
        assert counts(store, "alice", alice, entry)
        assert len(card_proofs._SIGNATURES) <= 2


# -- revocation by a held CRL, and no check of a path to a CA --------------------------


def hold(store, ca, **kw):
    """The CRL of ca as the kernel holds it."""
    ct.crl_dir(store).mkdir(parents=True, exist_ok=True)
    ct.crl_path(store, ca.sha).write_bytes(ca.crl(**kw))


@pytest.mark.parametrize("retired", [False, True])
def test_a_held_crl_that_lists_the_serial_refuses_the_proof(world, retired):
    store, node = world
    ca = CA("Test Root", "p384")
    signer = issued(ca, store, retired=retired)
    entry = line(signer, store_node=node)
    assert counts(store, "alice", signer, entry)
    hold(store, ca, number=1)
    assert counts(store, "alice", signer, entry)
    hold(store, ca, number=2, revoked=[signer.cert.serial_number])
    assert not counts(store, "alice", signer, entry)
    # another serial on the list refuses nothing
    hold(store, ca, number=3, revoked=[signer.cert.serial_number + 1])
    assert counts(store, "alice", signer, entry)


def test_a_proof_does_not_depend_on_a_path_to_a_ca_or_on_a_program(world, monkeypatch):
    """The CA certificate re-issued under the same name and key with a later
    start, another CA trusted, the settings unread: a proof made before still
    counts, and a held CRL of that CA still refuses it."""
    store, node = world
    ca = CA("Test Root", "p384")
    signer = issued(ca, store)
    entry = line(signer, store_node=node)
    reissued = (
        x509.CertificateBuilder()
        .subject_name(ca.cert.subject)
        .issuer_name(ca.cert.subject)
        .public_key(ca.key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW + timedelta(hours=1))
        .not_valid_after(NOW + timedelta(days=300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(ca.key, ca.digest)
    )
    ct.stage_cas(store, pem(reissued))

    def never(*args, **kwargs):
        raise AssertionError("the proof check read the trust settings or ran a program")

    monkeypatch.setattr(ct, "settings_in_force", never)
    monkeypatch.setattr(ct.Openssl, "run", never)
    hold(store, ca, number=1)
    assert counts(store, "alice", signer, entry)
    hold(store, ca, number=2, revoked=[signer.cert.serial_number])
    assert not counts(store, "alice", signer, entry)


def test_a_later_marker_that_does_not_say_card_proofs_does_not_end_the_requirement(
    world, alice
):
    store, _ = world
    older = {
        **MARKER,
        "mac": "n" * 64,
        "details": {"actions": MARKER["details"]["actions"]},
    }
    bare = line(alice, proof=False)
    found = view(store, MARKER, older, bare)
    assert not found.possession_checked("alice", alice.fp)
    assert found.proof_verdicts == {2: pinning.PROOF_REQUIRED}


def test_a_line_whose_proof_fails_leaves_the_possession_an_earlier_proof_gave(
    world, alice
):
    store, node = world
    good = line(alice, store_node=node, nonce="1" * 32)
    forged = line(alice, store_node=node, nonce="2" * 32, signed_by=Signer())
    found = view(store, MARKER, good, forged)
    assert found.possession_checked("alice", alice.fp)
    assert found.proof_verdicts == {
        1: pinning.PROOF_HOLDS,
        2: pinning.PROOF_FAILS,
    }
    assert found.card_proof == {("alice", alice.fp): True}
