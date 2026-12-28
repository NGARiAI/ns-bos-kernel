"""Audit anchors signed by an operator's card, for a machine with no TPM
(core/kernel/data_plane/card_anchor.py): `audit anchor --sign` has a named
operator's card sign the anchor, and `audit verify --anchor` checks the
signature against the operator's certificate, kept off the machine or
pinned on it, before it checks the log against the anchor. The card is a
SoftHSM token."""

import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from tamper import flip_last_byte

from core.kernel.data_plane import SovereignDataPlane, audit_cli, card_anchor
from core.kernel.data_plane.card_anchor import AnchorError
from core.kernel.data_plane.operator_auth import identity_bytes


def _fp(cert) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _pin_operator(store, cert, user="jdoe", name="Jane Doe", where=""):
    ops = store / "operators" / where if where else store / "operators"
    ops.mkdir(parents=True, exist_ok=True)
    (ops / f"{user}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (ops / f"{user}.json").write_bytes(identity_bytes(user, name, _fp(cert)))


@pytest.fixture
def node(soft_card, tmp_path, monkeypatch):
    """(store, env, cert, pin file): a store on the file provider, as a
    machine with no TPM runs, with three records and a named operator whose
    card is in the reader."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    cert = soft_card.issue()
    _pin_operator(store, cert)
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    pin = tmp_path / "pin"
    pin.write_text(soft_card.pin)
    pin.chmod(0o600)
    return store, env, cert, pin


def _sign(node, capsys) -> dict:
    _store, env, _cert, pin = node
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(pin)], env) == 0
    return json.loads(capsys.readouterr().out)


def _saved(tmp_path, name, value) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(value))
    return str(path)


def _cert_file(tmp_path, cert) -> str:
    path = tmp_path / "operator.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


def _entries(store, action) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


# -- signing ---------------------------------------------------------------------------


def test_a_named_operators_card_signs_the_anchor(node, capsys):
    store, _env, cert, _pin = node
    from core.kernel.data_plane import audit_anchor

    before = audit_anchor(store / "audit" / "sovereign_audit.log")
    signed = _sign(node, capsys)
    assert set(signed) == card_anchor.FIELDS and signed["version"] == 1
    assert (signed["entries"], signed["tail"]) == (before["entries"], before["tail"])
    assert (signed["user"], signed["name"]) == ("jdoe", "Jane Doe")
    assert signed["fingerprint"] == _fp(cert) and len(signed["nonce"]) == 32
    message = card_anchor.message(
        signed["entries"], signed["tail"], "jdoe", "Jane Doe", _fp(cert),
        signed["signed_at"], signed["nonce"],
    )  # fmt: skip
    assert message.startswith(b"ngari-audit-anchor-v1\0")
    from cryptography.hazmat.primitives.asymmetric import ec

    cert.public_key().verify(
        bytes.fromhex(signed["signature"]), message, ec.ECDSA(hashes.SHA256())
    )
    assert card_anchor.verify(signed, cert) == {
        "entries": before["entries"], "tail": before["tail"],
    }  # fmt: skip
    # Recorded, keyed, after the point it anchors; the PIN is nowhere.
    (entry,) = _entries(store, "audit_anchor_signed")
    assert (entry["actor"], entry["resource"]) == ("jdoe", "audit")
    assert entry["details"] == {
        k: signed[k] for k in ("entries", "tail", "fingerprint", "signed_at")
    }
    assert "mac" in entry
    log = (store / "audit" / "sovereign_audit.log").read_text()
    assert "123456" not in log and signed["signature"] not in log


def test_a_card_that_is_not_pinned_or_not_named_signs_nothing(node, soft_card, capsys):
    store, env, _cert, pin = node
    soft_card.issue(cn="Mallory")  # another certificate on the card
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(pin)], env) == 1
    assert "is not pinned" in capsys.readouterr().err
    (refused,) = _entries(store, "audit_anchor_refused")
    assert refused["details"] == {"reason": "not pinned"} and "mac" in refused
    # Pinned, with no name: not an operator who can sign.
    cert = soft_card.issue()
    ops = store / "operators"
    (ops / "anon.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(pin)], env) == 1
    assert "has no named operator" in capsys.readouterr().err
    assert _entries(store, "audit_anchor_refused")[-1]["details"] == {
        "reason": "not named",
    }  # fmt: skip
    assert _entries(store, "audit_anchor_signed") == []


def test_a_wrong_pin_or_no_pin_signs_nothing(node, tmp_path, capsys, monkeypatch):
    store, env, _cert, _pin = node
    wrong = tmp_path / "wrong"
    wrong.write_text("000000")
    wrong.chmod(0o600)
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(wrong)], env) == 1
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert audit_cli.cli(["anchor", "--sign"], env) == 1
    assert "no terminal: give the PIN with --pin-file" in capsys.readouterr().err
    reasons = [e["details"]["reason"] for e in _entries(store, "audit_anchor_refused")]
    assert reasons[-1] == "no pin" and len(reasons) == 2
    assert _entries(store, "audit_anchor_signed") == []
    assert audit_cli.cli(["anchor", "--pin-file", str(wrong)], env) == 1
    assert "--pin-file goes with --sign" in capsys.readouterr().err


def test_a_log_that_does_not_verify_is_not_signed(node, capsys):
    store, env, _cert, pin = node
    log = store / "audit" / "sovereign_audit.log"
    lines = log.read_bytes().split(b"\n")
    lines[2] = lines[2].replace(b"record0", b"recordX")
    log.write_bytes(b"\n".join(lines))
    assert audit_cli.cli(["anchor", "--sign", "--pin-file", str(pin)], env) == 1
    assert "FAILED" in capsys.readouterr().err
    assert b"audit_anchor" not in log.read_bytes()


# -- checking --------------------------------------------------------------------------


def test_a_log_that_went_on_matches_the_signed_anchor(node, tmp_path, capsys):
    store, env, cert, _pin = node
    saved = _saved(tmp_path, "anchor.json", _sign(node, capsys))
    SovereignDataPlane(str(store)).store_encrypted("later", {"n": 9})
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 0
    out = capsys.readouterr().out
    assert "entries verified and matches the anchor" in out
    assert "signed by jdoe (Jane Doe) at" in out
    assert "checked against the certificate pinned on this machine" in out
    certificate = _cert_file(tmp_path, cert)
    assert audit_cli.cli(["verify", "--anchor", saved, "--certificate", certificate],
                         env) == 0  # fmt: skip
    out = capsys.readouterr().out
    # The checker knows whose certificate it is; the name is the signer's claim.
    assert "signed by the holder of the certificate given" in out
    assert "who signed as jdoe (Jane Doe)" in out
    assert audit_cli.cli(["show", "--anchor", saved, "--certificate", certificate],
                         env) == 0  # fmt: skip
    out = capsys.readouterr().out
    assert "matches the anchor" in out and "who signed as jdoe" in out


def test_a_log_cut_short_fails_against_the_signed_anchor(node, tmp_path, capsys):
    store, env, _cert, _pin = node
    signed = _sign(node, capsys)
    saved = _saved(tmp_path, "anchor.json", signed)
    log = store / "audit" / "sovereign_audit.log"
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[: signed["entries"] - 1]))
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    err = capsys.readouterr().err
    assert f"the anchor recorded {signed['entries']}" in err


def test_flipping_the_last_byte_changes_every_signature_ending():
    for last in range(256):
        signature = "ab" * 8 + f"{last:02x}"
        flipped = flip_last_byte(signature)
        assert flipped != signature and len(flipped) == len(signature)


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.update(entries=a["entries"] - 1),
        lambda a: a.update(tail="0" * 64),
        lambda a: a.update(user="mallory"),
        lambda a: a.update(name="Mallory"),
        lambda a: a.update(signed_at="2020-01-01T00:00:00Z"),
        lambda a: a.update(nonce="0" * 32),
        lambda a: a.update(signature=flip_last_byte(a["signature"])),
    ],
    ids=["entries", "tail", "user", "name", "time", "nonce", "signature"],
)
def test_an_anchor_changed_after_signing_does_not_check(node, tmp_path, capsys, change):
    _store, env, _cert, _pin = node
    signed = _sign(node, capsys)
    change(signed)
    saved = _saved(tmp_path, "anchor.json", signed)
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    assert "the signature does not check against the operator's certificate" in (
        capsys.readouterr().err
    )


def test_an_anchor_made_up_with_another_card_does_not_pass_for_the_operators(
    node, soft_card, tmp_path, capsys
):
    store, env, cert, _pin = node
    signed = _sign(node, capsys)
    # Mallory pins a card of her own on the machine, signs, and labels her
    # anchor as the operator's.
    mallory = soft_card.issue(cn="Mallory")
    _pin_operator(store, mallory, user="mallory", name="Mallory")
    forged = _sign(node, capsys)
    assert forged["fingerprint"] == _fp(mallory)
    forged.update(fingerprint=signed["fingerprint"], user="jdoe", name="Jane Doe")
    saved = _saved(tmp_path, "forged.json", forged)
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    assert "does not check" in capsys.readouterr().err
    # Her own anchor checks against her certificate on the machine, and not
    # against the operator's certificate kept elsewhere.
    honest = _saved(tmp_path, "mallory.json", _sign(node, capsys))
    assert audit_cli.cli(["verify", "--anchor", honest], env) == 0
    capsys.readouterr()
    certificate = _cert_file(tmp_path, cert)
    assert audit_cli.cli(["verify", "--anchor", honest, "--certificate", certificate],
                         env) == 1  # fmt: skip
    assert "not with the certificate in" in capsys.readouterr().err


def test_a_reissued_card_keeps_old_anchors_checkable_through_its_retired_certificate(
    node, tmp_path, capsys
):
    store, env, cert, _pin = node
    saved = _saved(tmp_path, "anchor.json", _sign(node, capsys))
    ops = store / "operators"
    (ops / "jdoe.pem").unlink()
    (ops / "jdoe.json").unlink()
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    err = capsys.readouterr().err
    assert "is neither pinned nor in operators/retired/" in err
    assert "--certificate" in err
    _pin_operator(store, cert, where="retired")
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 0
    assert "checked against a retired certificate on this machine" in (
        capsys.readouterr().out
    )


def test_the_options_that_do_not_fit_an_anchor_are_refused(node, tmp_path, capsys):
    store, env, cert, _pin = node
    from core.kernel.data_plane import audit_anchor

    signed = _saved(tmp_path, "signed.json", _sign(node, capsys))
    plain = _saved(tmp_path, "plain.json",
                   audit_anchor(store / "audit" / "sovereign_audit.log"))  # fmt: skip
    key = tmp_path / "node.pem"
    key.write_text("unused")
    assert audit_cli.cli(["verify", "--anchor", signed, "--node-key", str(key)],
                         env) == 1  # fmt: skip
    assert "signed by an operator's card, not by a node" in capsys.readouterr().err
    certificate = _cert_file(tmp_path, cert)
    assert audit_cli.cli(["verify", "--anchor", plain, "--certificate", certificate],
                         env) == 1  # fmt: skip
    assert "--certificate has nothing to check" in capsys.readouterr().err
    assert audit_cli.cli(["verify", "--anchor", signed, "--certificate",
                          str(tmp_path / "none.pem")], env) == 1  # fmt: skip
    assert "cannot read the certificate" in capsys.readouterr().err
    assert audit_cli.cli(["verify", "--anchor", signed, "--certificate", str(key)],
                         env) == 1  # fmt: skip
    assert "is not a PEM certificate" in capsys.readouterr().err


@pytest.mark.parametrize(
    "change",
    [
        lambda a: a.update(version=2),
        lambda a: a.update(version=True),
        lambda a: a.update(extra=1),
        lambda a: a.pop("nonce"),
        lambda a: a.update(entries=-1),
        lambda a: a.update(entries="3"),
        lambda a: a.update(tail="A" * 64),
        lambda a: a.update(user="has space"),
        lambda a: a.update(user=""),
        lambda a: a.update(name=" Jane"),
        lambda a: a.update(name="Jane\0Doe"),
        lambda a: a.update(fingerprint="short"),
        lambda a: a.update(signed_at="yesterday"),
        lambda a: a.update(signed_at="2026-11-21T09:30:00+00:00"),
        lambda a: a.update(signed_at="2026-1-21T09:30:00Z"),
        lambda a: a.update(nonce="zz" * 16),
        lambda a: a.update(signature="xyz"),
        lambda a: a.update(signature=7),
    ],
)
def test_what_is_not_a_signed_anchor_is_refused_before_any_key(node, capsys, change):
    signed = _sign(node, capsys)
    card_anchor.check_shape(signed)
    change(signed)
    with pytest.raises(AnchorError, match="not a signed anchor"):
        card_anchor.check_shape(signed)
    with pytest.raises(AnchorError):
        card_anchor.verify(signed, node[2])


@pytest.mark.parametrize("dropped", ["user", "name", "signature", "nonce"])
def test_a_signed_anchor_stripped_of_a_field_is_refused_not_read_as_plain(
    node, tmp_path, capsys, dropped
):
    _store, env, _cert, _pin = node
    signed = _sign(node, capsys)
    del signed[dropped]
    saved = _saved(tmp_path, "anchor.json", signed)
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    assert "not a signed anchor" in capsys.readouterr().err
    # With every signed field gone it is a plain anchor, and says nothing of
    # who vouched for it.
    plain = {"entries": signed["entries"], "tail": signed["tail"]}
    assert audit_cli.cli(["verify", "--anchor", _saved(tmp_path, "p.json", plain)],
                         env) == 0  # fmt: skip
    assert "signed by" not in capsys.readouterr().out


# -- the name an anchor carries is the one the operator files give its card -------------


def _signed_with(store, key, cert, user, name) -> dict:
    """An anchor signed with key directly, as a card holding it signs
    whatever bytes its holder hands it."""
    import datetime

    from cryptography.hazmat.primitives.asymmetric import ec

    from core.kernel.data_plane import audit_anchor

    base = audit_anchor(store / "audit" / "sovereign_audit.log")
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fields = {"version": 1, "entries": base["entries"], "tail": base["tail"],
              "user": user, "name": name, "fingerprint": _fp(cert),
              "signed_at": when, "nonce": "ab" * 16}  # fmt: skip
    message = card_anchor.message(
        fields["entries"], fields["tail"], user, name, _fp(cert), when, fields["nonce"]
    )
    return {**fields, "signature": key.sign(message, ec.ECDSA(hashes.SHA256())).hex()}


def _self_signed(cn, key):
    import datetime

    from cryptography import x509
    from cryptography.x509.oid import NameOID

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )  # fmt: skip


@pytest.mark.parametrize("where", ["", "retired"])
def test_an_anchor_that_names_someone_other_than_its_cards_holder_is_refused(
    node, tmp_path, capsys, where
):
    from cryptography.hazmat.primitives.asymmetric import ec

    store, env, _cert, _pin = node
    key = ec.generate_private_key(ec.SECP256R1())
    mallory = _self_signed("Mallory", key)
    _pin_operator(store, mallory, user="mallory", name="Mallory", where=where)
    # Her own card, her own fingerprint, and Jane Doe's name.
    forged = _signed_with(store, key, mallory, "jdoe", "Jane Doe")
    saved = _saved(tmp_path, "forged.json", forged)
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    err = capsys.readouterr().err
    assert "says it was signed by jdoe (Jane Doe)" in err
    assert "is mallory's (Mallory)" in err
    # Her own user id with another person's printed name: refused too.
    renamed = _saved(tmp_path, "renamed.json",
                     _signed_with(store, key, mallory, "mallory", "Jane Doe"))  # fmt: skip
    assert audit_cli.cli(["verify", "--anchor", renamed], env) == 1
    assert "says it was signed by mallory (Jane Doe)" in capsys.readouterr().err
    # Signed under her own name, it checks, and says it is hers.
    honest = _saved(tmp_path, "honest.json",
                    _signed_with(store, key, mallory, "mallory", "Mallory"))  # fmt: skip
    assert audit_cli.cli(["verify", "--anchor", honest], env) == 0
    assert "signed by mallory (Mallory)" in capsys.readouterr().out


def test_a_certificate_that_names_no_operator_tells_nobody_who_signed(
    node, tmp_path, capsys
):
    from cryptography.hazmat.primitives.asymmetric import ec

    store, env, _cert, _pin = node
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _self_signed("Nobody", key)
    (store / "operators" / "nobody.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    saved = _saved(
        tmp_path, "a.json", _signed_with(store, key, cert, "jdoe", "Jane Doe")
    )
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    assert "names no operator on this machine" in capsys.readouterr().err
    # Given by the checker, it checks, and the name is shown as a claim.
    pem = tmp_path / "nobody.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    assert audit_cli.cli(["verify", "--anchor", saved, "--certificate", str(pem)],
                         env) == 0  # fmt: skip
    assert "who signed as jdoe (Jane Doe)" in capsys.readouterr().out


def test_operator_files_that_cannot_be_read_check_no_anchor(node, tmp_path, capsys):
    store, env, _cert, _pin = node
    saved = _saved(tmp_path, "anchor.json", _sign(node, capsys))
    (store / "operators" / "jdoe.json").write_text("not json")
    assert audit_cli.cli(["verify", "--anchor", saved], env) == 1
    assert "the operator files cannot be read" in capsys.readouterr().err


def _refused_key(kind):
    """(certificate, sign) for a card key the kernel refuses. A FIPS provider
    will neither make nor use such a key: there the certificate is the one in
    tests/vectors/weak-keys and the signature is not one, as the kernel must
    refuse the key before it looks at the signature."""
    from cryptography.exceptions import InternalError, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    try:
        key = (
            ec.generate_private_key(ec.SECP256K1())
            if kind == "secp256k1"
            else rsa.generate_private_key(public_exponent=65537, key_size=1024)
        )
        cert = _self_signed("Weak", key)
    except (InternalError, UnsupportedAlgorithm, ValueError):
        stored = Path(__file__).parent / "vectors" / "weak-keys" / f"{kind}.pem"
        return x509.load_pem_x509_certificate(stored.read_bytes()), lambda m: bytes(64)
    if kind == "rsa-1024":
        return cert, lambda m: key.sign(m, padding.PKCS1v15(), hashes.SHA256())
    return cert, lambda m: key.sign(m, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("how", ["given", "retired"])
@pytest.mark.parametrize("kind", ["secp256k1", "rsa-1024"])
def test_an_anchor_under_a_key_the_kernel_refuses_does_not_verify(
    node, tmp_path, capsys, how, kind
):
    from cryptography.hazmat.primitives.asymmetric import ec

    store, env, _cert, _pin = node
    cert, sign = _refused_key(kind)
    anchor = _signed_with(store, ec.generate_private_key(ec.SECP256R1()), cert,
                          "weak", "Weak Key")  # fmt: skip
    message = card_anchor.message(
        anchor["entries"], anchor["tail"], "weak", "Weak Key", _fp(cert),
        anchor["signed_at"], anchor["nonce"],
    )  # fmt: skip
    anchor["signature"] = sign(message).hex()
    saved = _saved(tmp_path, "weak.json", anchor)
    argv = ["verify", "--anchor", saved]
    if how == "given":
        pem = tmp_path / "weak.pem"
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        argv += ["--certificate", str(pem)]
    else:
        _pin_operator(store, cert, user="weak", name="Weak Key", where="retired")
    assert audit_cli.cli(argv, env) == 1
    assert "which the kernel refuses" in capsys.readouterr().err
