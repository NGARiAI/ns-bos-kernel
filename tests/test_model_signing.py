"""Signed model manifests (docs/MODEL_SIGNING.md): the manifest format, the
pinned key, the check when a model is selected, the audit entry and the
offline commands. No engine and no network: the HTTP layer is a fake."""

import ast
import base64
import copy
import errno
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import time
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from core.kernel import inference
from core.kernel.inference import (
    InferenceEngine,
    InferenceEngineManager,
    models_cli,
)
from core.kernel.inference import (
    model_manifest as mm,
)

ROOT = Path(__file__).resolve().parent.parent

_DOC_ROW = re.compile(
    r"^\| (?:`(?P<plain>[^`]+)`|\[`(?P<label>[^`]+)`\]\((?P=label)\)) \|",
    re.MULTILINE,
)


def _has_doc_row(text, path):
    """A README documentation row: `path` or [`path`](path)."""
    return path in [m["plain"] or m["label"] for m in _DOC_ROW.finditer(text)]


WEIGHTS = b"weights " * 100
SHA = hashlib.sha256(WEIGHTS).hexdigest()
OLLAMA_DIGEST = hashlib.sha256(b"ollama manifest").hexdigest()
OLLAMA_SIZE = 4_000_000_000


def _pem_public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


_ENCRYPTED = {}


def _pem_private(key, passphrase=None, rounds=600_000):
    """The key as PEM: PKCS #8, and with a passphrase under PBES2 with
    PBKDF2-HMAC-SHA-256 over that many rounds and AES-256-CBC."""
    if passphrase is None:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    kept = (id(key), passphrase, rounds)
    if kept not in _ENCRYPTED:
        plain = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        salt, iv = os.urandom(16), os.urandom(16)
        secret = hashlib.pbkdf2_hmac("sha256", passphrase, salt, rounds, 32)
        padder = padding.PKCS7(128).padder()
        cipher = Cipher(algorithms.AES(secret), modes.CBC(iv)).encryptor()
        sealed = cipher.update(padder.update(plain) + padder.finalize())
        _ENCRYPTED[kept] = _pem(
            "ENCRYPTED PRIVATE KEY",
            _encrypted_key(rounds=rounds, salt=salt, iv=iv, sealed=sealed),
        )
    return _ENCRYPTED[kept]


@pytest.fixture(scope="module")
def owner():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def other():
    return ec.generate_private_key(ec.SECP256R1())


ENTRIES = [
    {"name": "qwen3:32b", "sha256": OLLAMA_DIGEST, "size": OLLAMA_SIZE},
    {"name": "tiny.gguf", "sha256": SHA, "size": len(WEIGHTS)},
]


@pytest.fixture
def store(tmp_path, monkeypatch):
    """A data dir with the owner's key pinned and a signed manifest."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.delenv(mm.REQUIRE_ENV, raising=False)
    return tmp_path / "sovereign" / "models"


def pin(store, key, entries=ENTRIES, *, manifest=True):
    store.mkdir(parents=True, exist_ok=True)
    (store / mm.KEY_FILE).write_bytes(_pem_public(key))
    if manifest:
        (store / mm.MANIFEST_FILE).write_text(
            json.dumps(mm.sign_manifest(key, entries))
        )


# -- the format -----------------------------------------------------------------


@pytest.mark.parametrize("name", [mm.MANIFEST_FILE, mm.KEY_FILE])
def test_a_pipe_in_place_of_the_key_or_the_manifest_refuses_and_is_not_waited_on(
    store, owner, name
):
    import signal

    pin(store, owner)
    (store / name).unlink()
    os.mkfifo(store / name)

    def late(*_):
        raise AssertionError("waited on a pipe")

    signal.signal(signal.SIGALRM, late)
    signal.alarm(5)
    try:
        with pytest.raises(mm.ModelRefused):
            mm.ModelPolicy(store).entry("qwen3:32b")
    finally:
        signal.alarm(0)


def test_the_key_and_the_manifest_are_opened_without_waiting_and_not_inherited(
    store, owner, monkeypatch
):
    pin(store, owner)
    flags = []
    real = os.open

    def record(path, flag, *args, **kwargs):
        if Path(path).name in (mm.KEY_FILE, mm.MANIFEST_FILE):
            flags.append(flag)
        return real(path, flag, *args, **kwargs)

    monkeypatch.setattr(os, "open", record)
    mm.ModelPolicy(store).entry("qwen3:32b")
    assert len(flags) == 2
    assert all(
        f & os.O_NONBLOCK and f & os.O_CLOEXEC and f & os.O_NOCTTY for f in flags
    )


def test_the_owners_private_key_may_be_read_from_a_pipe(owner, tmp_path):
    import threading

    path = tmp_path / "key.pem"
    os.mkfifo(path)
    pem = owner.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    def feed():
        with open(path, "wb") as f:
            f.write(pem)

    writer = threading.Thread(target=feed, daemon=True)
    writer.start()
    key = mm.load_private_key(path, None, allow_unencrypted=True)
    writer.join(5)
    assert key.private_numbers() == owner.private_numbers()


def test_a_signed_manifest_checks_and_gives_its_entries_by_name(owner):
    manifest = mm.sign_manifest(owner, ENTRIES)
    entries = mm.verify_manifest(manifest, owner.public_key())
    assert entries == {e["name"]: e for e in ENTRIES}
    assert manifest["key"] == mm.key_fingerprint(owner.public_key())
    assert manifest["version"] == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m["models"][0].update(size=1),
        lambda m: m["models"][0].update(sha256="0" * 64),
        lambda m: m["models"][0].update(name="other:1b"),
        lambda m: m["models"].pop(),
        lambda m: m.update(signed_at="2030-01-01T00:00:00Z"),
        lambda m: m.update(signature="00" + m["signature"][2:]),
    ],
)
def test_any_changed_field_breaks_the_signature(owner, change):
    manifest = mm.sign_manifest(owner, ENTRIES)
    change(manifest)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.verify_manifest(manifest, owner.public_key())
    assert err.value.reason == "bad signature"


def test_a_manifest_signed_by_another_key_is_refused_as_the_wrong_key(owner, other):
    manifest = mm.sign_manifest(other, ENTRIES)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.verify_manifest(manifest, owner.public_key())
    assert err.value.reason == "wrong key"


def test_the_key_field_cannot_be_rewritten_to_the_pinned_key(owner, other):
    manifest = mm.sign_manifest(other, ENTRIES)
    manifest["key"] = mm.key_fingerprint(owner.public_key())
    with pytest.raises(mm.ModelManifestError) as err:
        mm.verify_manifest(manifest, owner.public_key())
    assert err.value.reason == "bad signature"


def test_a_repeated_entry_is_refused_even_when_signed(owner):
    twice = [*ENTRIES, dict(ENTRIES[0])]
    unsigned = mm.sign_manifest(owner, ENTRIES)
    unsigned["models"] = twice
    unsigned["signature"] = owner.sign(
        mm.signed_message(mm.body(unsigned)), ec.ECDSA(mm.hashes.SHA256())
    ).hex()
    with pytest.raises(mm.ModelManifestError) as err:
        mm.verify_manifest(unsigned, owner.public_key())
    assert err.value.reason == "duplicate"
    with pytest.raises(mm.ModelManifestError):
        mm.sign_manifest(owner, twice)


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m.update(extra=1),
        lambda m: m.pop("signed_at"),
        lambda m: m.update(version=2),
        lambda m: m.update(version=True),
        lambda m: m.update(signed_at="yesterday"),
        lambda m: m.update(key="AB" * 32),
        lambda m: m.update(signature="xyz"),
        lambda m: m.update(models=[]),
        lambda m: m.update(models="qwen"),
        lambda m: m["models"][0].update(extra=1),
        lambda m: m["models"][0].pop("size"),
        lambda m: m["models"][0].update(sha256="ABC"),
        lambda m: m["models"][0].update(sha256="A" * 64),
        lambda m: m["models"][0].update(size=-1),
        lambda m: m["models"][0].update(size=1.5),
        lambda m: m["models"][0].update(size=True),
        lambda m: m["models"][0].update(name="../escape"),
        lambda m: m["models"][0].update(name=""),
        lambda m: m["models"][0].update(name="x" * 129),
        lambda m: m["models"].append("qwen"),
    ],
)
def test_a_manifest_of_the_wrong_shape_is_refused(owner, change):
    manifest = mm.sign_manifest(owner, ENTRIES)
    change(manifest)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.verify_manifest(manifest, owner.public_key())
    assert err.value.reason == "malformed"


def test_a_manifest_that_lists_too_many_models_is_refused(owner):
    many = [
        {"name": f"m{i}", "sha256": SHA, "size": 1} for i in range(mm.MAX_MODELS + 1)
    ]
    with pytest.raises(mm.ModelManifestError):
        mm.sign_manifest(owner, many)
    assert mm.sign_manifest(owner, many[: mm.MAX_MODELS])["models"][0]["name"] == "m0"


def test_each_accepted_curve_signs_and_checks():
    for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()):
        key = ec.generate_private_key(curve)
        manifest = mm.sign_manifest(key, ENTRIES)
        assert mm.verify_manifest(manifest, key.public_key())


def test_the_signature_covers_a_label_so_it_is_not_a_plain_signature(owner):
    manifest = mm.sign_manifest(owner, ENTRIES)
    plain = owner.sign(mm.canonical(mm.body(manifest)), ec.ECDSA(mm.hashes.SHA256()))
    manifest["signature"] = plain.hex()
    with pytest.raises(mm.ModelManifestError) as err:
        mm.verify_manifest(manifest, owner.public_key())
    assert err.value.reason == "bad signature"


def test_read_manifest_refuses_a_missing_oversize_or_unparsable_file(tmp_path):
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest(tmp_path / "none.json")
    assert err.value.reason == "missing"
    big = tmp_path / "big.json"
    big.write_bytes(b"{}" + b" " * mm.MAX_BYTES)  # JSON, but over the limit
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest(big)
    assert err.value.reason == "malformed"
    bad = tmp_path / "bad.json"
    bad.write_text("{" * 100000)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest(bad)
    assert err.value.reason == "malformed"
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest(tmp_path)
    assert err.value.reason == "unreadable"


def test_only_ec_public_keys_on_the_accepted_curves_can_be_pinned(tmp_path, owner):
    good = tmp_path / "good.pem"
    good.write_bytes(_pem_public(owner))
    assert mm.load_public_key(good).curve.name == "secp256r1"
    weak = ec.generate_private_key(ec.SECP256K1())
    rsa_key = rsa.generate_private_key(65537, 3072)
    for name, data in {
        "k1": _pem_public(weak),
        "rsa": _pem_public(rsa_key),
        "private": _pem_private(owner),
        "text": b"hello",
        "empty": b"",
        "public then private": _pem_public(owner) + _pem_private(owner),
        "two public": _pem_public(owner) + _pem_public(owner),
    }.items():
        path = tmp_path / name
        path.write_bytes(data)
        with pytest.raises(mm.ModelManifestError) as err:
            mm.load_public_key(path)
        assert err.value.reason == "bad key", name


def test_a_private_key_needs_the_right_passphrase(tmp_path, owner):
    plain, locked = tmp_path / "plain.pem", tmp_path / "locked.pem"
    plain.write_bytes(_pem_private(owner))
    locked.write_bytes(_pem_private(owner, b"pw"))
    assert mm.load_private_key(plain, None, allow_unencrypted=True)
    assert mm.load_private_key(locked, b"pw")
    assert mm.load_private_key(locked, b"pw", allow_unencrypted=True)
    for path, secret, allow, reason in [
        (locked, None, False, "passphrase"),
        (locked, b"nope", False, "bad key"),
        (plain, None, False, "unencrypted key"),
        (plain, b"pw", False, "unencrypted key"),
        (plain, b"pw", True, "bad key"),
    ]:
        with pytest.raises(mm.ModelManifestError) as err:
            mm.load_private_key(path, secret, allow_unencrypted=allow)
        assert err.value.reason == reason


def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _oid(text: str) -> bytes:
    return _tlv(0x06, bytes.fromhex(text))


PBES2 = "2a864886f70d01050d"
PBKDF2 = "2a864886f70d01050c"
SCRYPT = "2b06010401da47040b"
HMAC_SHA1 = "2a864886f70d0207"
HMAC_SHA256 = "2a864886f70d0209"
HMAC_SHA384 = "2a864886f70d020a"
HMAC_SHA512 = "2a864886f70d020b"
AES_128_CBC = "608648016503040102"
AES_256_CBC = "60864801650304012a"
PBES1_SHA1_3DES = "2a864886f70d010c0103"


def _whole(number: int) -> bytes:
    """A DER INTEGER, zero or more."""
    return _tlv(0x02, number.to_bytes(number.bit_length() // 8 + 1, "big"))


def _encrypted_key(
    scheme=PBES2, kdf=PBKDF2, prf=HMAC_SHA256, cipher=AES_256_CBC, *,
    rounds=600_000, salt=b"s" * 16, iv=b"i" * 16, sealed=b"c" * 144,
    key_length=None, rounds_der=None, extra=b"",
):  # fmt: skip
    """The DER of a PKCS #8 EncryptedPrivateKeyInfo that names these
    algorithms and parameters; by default around bytes that are no key."""
    salt_part, rounds_part = _tlv(0x04, salt), rounds_der or _whole(rounds)
    if scheme != PBES2:
        params = _tlv(0x30, salt_part, rounds_part)
    else:
        length = (_whole(key_length) if key_length else b"") + extra
        prf_part = _tlv(0x30, _oid(prf), _tlv(0x05)) if prf else b""
        params = _tlv(
            0x30,
            _tlv(0x30, _oid(kdf), _tlv(0x30, salt_part, rounds_part, length, prf_part)),
            _tlv(0x30, _oid(cipher), _tlv(0x04, iv)),
        )
    return _tlv(0x30, _tlv(0x30, _oid(scheme), params), _tlv(0x04, sealed))


def _pem(label: str, der: bytes) -> bytes:
    body = base64.encodebytes(der).decode()
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n".encode()


@pytest.mark.parametrize("prf", [HMAC_SHA256, HMAC_SHA384, HMAC_SHA512])
def test_a_key_under_pbes2_with_pbkdf2_sha2_and_aes_256_passes_the_encryption_check(
    tmp_path, owner, prf
):
    data = _pem("ENCRYPTED PRIVATE KEY", _encrypted_key(prf=prf))
    mm.check_key_encryption(data, "k", allow_unencrypted=False)
    # The check reads the algorithm names only: what follows is still loaded.
    path = tmp_path / "k.pem"
    path.write_bytes(data)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.load_private_key(path, b"pw")
    assert err.value.reason == "bad key"
    assert _whole(600_000) == _tlv(0x02, b"\x09\x27\xc0")


@pytest.mark.parametrize(
    "der",
    [
        _encrypted_key(rounds=mm.KEY_ITERATIONS, salt=b"s" * mm.KEY_SALT_BYTES),
        _encrypted_key(rounds=2_000_000, salt=b"s" * 32),
        _encrypted_key(rounds=mm.KEY_MAX_ITERATIONS),
    ],
)
def test_a_key_under_enough_rounds_and_salt_passes_the_encryption_check(der):
    assert (mm.KEY_ITERATIONS, mm.KEY_SALT_BYTES) == (600_000, 16)
    from core.kernel.data_plane import passphrase

    assert mm.KEY_MAX_ITERATIONS == passphrase.MAX_ITERATIONS == 5_000_000
    mm.check_key_encryption(
        _pem("ENCRYPTED PRIVATE KEY", der), "k", allow_unencrypted=False
    )


@pytest.mark.parametrize(
    "der",
    [
        _encrypted_key(rounds=1),
        _encrypted_key(rounds=2048),  # what the library writes by default
        _encrypted_key(rounds=599_999),
        _encrypted_key(rounds=0),
        _encrypted_key(rounds=5_000_001),
        _encrypted_key(rounds=0x7FFFFFFF),
        _encrypted_key(rounds=2**40),
        # 600,000 with leading zero octets, which DER does not allow.
        _encrypted_key(rounds_der=_tlv(0x02, b"\x00\x00\x09\x27\xc0")),
        _encrypted_key(rounds_der=_tlv(0x02, b"\x00\x09\x27\xc0")),
        _encrypted_key(rounds_der=_tlv(0x02, b"\x00")),
        _encrypted_key(rounds_der=_tlv(0x02, b"\xff\x09\x27\xc0")),  # negative
        _encrypted_key(rounds_der=_tlv(0x02)),
        _encrypted_key(rounds_der=_tlv(0x04, b"\x09\x27\xc0")),
        _encrypted_key(salt=b"s" * 8),
        _encrypted_key(salt=b"s" * 15),
        _encrypted_key(salt=b""),
    ],
)
def test_a_key_under_too_few_rounds_or_too_short_a_salt_is_refused(der):
    with pytest.raises(mm.ModelManifestError) as err:
        mm.check_key_encryption(
            _pem("ENCRYPTED PRIVATE KEY", der), "k", allow_unencrypted=True
        )
    assert err.value.reason == "key encryption"
    assert "-iter 600000" in str(err.value)


def test_the_encryption_the_library_writes_by_default_has_too_few_rounds(
    tmp_path, owner
):
    weak = owner.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"),
    )
    path = tmp_path / "weak.pem"
    path.write_bytes(weak)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.load_private_key(path, b"pw")
    assert err.value.reason == "key encryption"
    path.write_bytes(_pem_private(owner, b"pw", rounds=599_999))
    with pytest.raises(mm.ModelManifestError) as err:
        mm.load_private_key(path, b"pw")
    assert err.value.reason == "key encryption"
    path.write_bytes(_pem_private(owner, b"pw"))
    loaded = mm.load_private_key(path, b"pw")
    assert mm.key_fingerprint(loaded.public_key()) == mm.key_fingerprint(
        owner.public_key()
    )


def test_no_accepted_round_count_begins_with_a_zero_octet():
    # DER puts a zero octet before a number whose top bit is set; the
    # smallest such count of three octets is over the limit.
    assert _whole(0x800000) == _tlv(0x02, b"\x00\x80\x00\x00")
    assert 0x800000 > mm.KEY_MAX_ITERATIONS
    assert not mm._accepted_key_encryption(_encrypted_key(rounds=0x800000))
    for rounds in (mm.KEY_ITERATIONS, mm.KEY_MAX_ITERATIONS):
        assert _whole(rounds)[2] != 0
        assert mm._accepted_key_encryption(_encrypted_key(rounds=rounds))


@pytest.mark.parametrize(
    "der",
    [
        b"\x30\x81\x03\x02\x01\x05",  # the long form for a length under 128
        b"\x04\x82\x00\x81" + b"x" * 129,  # a leading zero octet in the length
        b"\x04\x80",  # indefinite
        b"\x04\x81",  # the length itself cut short
        b"\x04",
    ],
)
def test_a_length_not_written_the_one_way_der_allows_is_refused(der):
    with pytest.raises((ValueError, IndexError)):
        mm._der(der)
    assert mm._der(b"\x04\x81\x81" + b"x" * 129) == [(0x04, b"x" * 129)]
    assert mm._der(b"\x04\x82\x01\x00" + b"x" * 256) == [(0x04, b"x" * 256)]
    assert mm._der(b"\x30\x03\x02\x01\x05") == [(0x30, [(0x02, b"\x05")])]


def _nested(levels: int) -> bytes:
    der = _encrypted_key()
    for _ in range(levels):
        der = _tlv(0x30, der)
    return der


def test_a_key_file_nested_deeper_than_the_limit_is_refused_without_a_deep_walk():
    assert mm.DER_DEPTH == 8
    for levels in (2000, 9, 4):
        with pytest.raises(mm.ModelManifestError) as err:
            mm.check_key_encryption(
                _pem("ENCRYPTED PRIVATE KEY", _nested(levels)),
                "k",
                allow_unencrypted=True,
            )
        assert err.value.reason == "key encryption"
    # The accepted shape is six deep; the walk stops past the limit and goes
    # no deeper, whatever the file holds.
    assert len(mm._der(_encrypted_key())) == 1
    assert mm._der(_nested(mm.DER_DEPTH - 6))
    with pytest.raises(ValueError, match="length"):
        mm._der(b"\x30\x80")  # an indefinite length is not DER
    for levels in (mm.DER_DEPTH - 5, 2000):
        with pytest.raises(ValueError, match="nested too deep"):
            mm._der(_nested(levels))


def test_a_header_line_in_an_encrypted_block_is_refused():
    good = _pem("ENCRYPTED PRIVATE KEY", _encrypted_key())
    mm.check_key_encryption(good, "k", allow_unencrypted=False)
    head, rest = good.split(b"\n", 1)
    for extra in (b"Comment: a note\n\n", b"!!!!\n"):
        with pytest.raises(mm.ModelManifestError) as err:
            mm.check_key_encryption(
                head + b"\n" + extra + rest, "k", allow_unencrypted=True
            )
        assert err.value.reason == "key encryption"


def _openssl_has_saltlen():
    if shutil.which("openssl") is None:
        return False
    shown = subprocess.run(
        ["openssl", "pkcs8", "-help"], capture_output=True, check=False
    )
    return b"-saltlen" in shown.stdout + shown.stderr


@pytest.mark.skipif(
    not _openssl_has_saltlen(),
    reason="needs an openssl whose pkcs8 takes -saltlen (3.2 and later)",
)
def test_the_key_the_documented_openssl_commands_make_signs(tmp_path, capsys):
    # The flags the page gives, with the passphrase on the command line here
    # so that the command does not ask for it.
    for flag in ("-topk8", "-v2 aes-256-cbc", "-v2prf hmacWithSHA256", "-iter 600000",
                 "-saltlen 16"):  # fmt: skip
        assert flag in " ".join(DOC.split()), flag
    key, secret, out = tmp_path / "signer.key", tmp_path / "secret", tmp_path / "m.json"
    made = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        capture_output=True, check=True,
    )  # fmt: skip
    subprocess.run(
        ["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
         "-iter", "600000", "-saltlen", "16", "-passout", "pass:correct horse",
         "-out", str(key)],
        input=made.stdout, capture_output=True, check=True,
    )  # fmt: skip
    secret.write_text("correct horse\n")
    code, _, err = run(capsys, "sign", "--key", str(key), "--passphrase-file",
                       str(secret), "--out", str(out), "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 0, err
    # The same command with fewer rounds makes a key `sign` refuses.
    subprocess.run(
        ["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
         "-iter", "10000", "-saltlen", "16", "-passin", "pass:correct horse",
         "-passout", "pass:correct horse", "-in", str(key),
         "-out", str(tmp_path / "weak.key")],
        capture_output=True, check=True,
    )  # fmt: skip
    code, _, err = run(capsys, "sign", "--key", str(tmp_path / "weak.key"),
                       "--passphrase-file", str(secret), "--out", str(out),
                       "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and "key encryption" in err


@pytest.mark.parametrize(
    "der",
    [
        _encrypted_key(kdf=SCRYPT),
        _encrypted_key(prf=None),  # PBKDF2's default: HMAC with SHA-1
        _encrypted_key(prf=HMAC_SHA1),
        _encrypted_key(cipher=AES_128_CBC),
        _encrypted_key(scheme=PBES1_SHA1_3DES),
        _encrypted_key()[:40],
        _encrypted_key()[:100],  # every name is there, the rest is cut short
        _tlv(0x30, _encrypted_key()[3:], _oid(AES_256_CBC)),  # one name more
        _encrypted_key()[:1],
        b"",
        # An indefinite length, and a length in five octets.
        b"\x30\x80" + _encrypted_key()[3:],
        b"\x30\x85\x00\x00\x00\x00" + _encrypted_key()[2:],
        # The right names after one more.
        _tlv(0x30, _oid(PBES2), _encrypted_key()[3:]),
        # The salt named by an algorithm, not given; a second octet string.
        _encrypted_key().replace(
            _tlv(0x04, b"s" * 16), _tlv(0x30, _oid(PBKDF2)) + b"\x05\x00" * 5
        ),
        _tlv(0x30, _encrypted_key()[3:], _tlv(0x04, b"more")),
        _encrypted_key() + _encrypted_key(),
        _encrypted_key()[:-10],  # cut short inside the encrypted key
        # The same shape under another scheme's name.
        _encrypted_key().replace(bytes.fromhex(PBES2), bytes.fromhex(PBKDF2)),
        # More in the PBKDF2 parameters than a key length.
        _encrypted_key(extra=_tlv(0x04, b"x")),
        _encrypted_key(key_length=32, extra=_whole(32)),
        # No initialization vector for the cipher.
        _encrypted_key().replace(_tlv(0x04, b"i" * 16), b"\x05\x00" * 9),
    ],
)
def test_a_key_under_any_other_encryption_is_refused(der):
    assert len(_encrypted_key()) > 130 and _encrypted_key()[1] == 0x81
    with pytest.raises(mm.ModelManifestError) as err:
        mm.check_key_encryption(
            _pem("ENCRYPTED PRIVATE KEY", der), "k", allow_unencrypted=True
        )
    assert err.value.reason == "key encryption"


def test_a_key_under_the_legacy_pem_encryption_is_refused(tmp_path, owner):
    legacy = owner.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(b"pw"),
    )
    assert b"Proc-Type: 4,ENCRYPTED" in legacy
    path = tmp_path / "legacy.pem"
    path.write_bytes(legacy)
    for allow in (False, True):
        with pytest.raises(mm.ModelManifestError) as err:
            mm.load_private_key(path, b"pw", allow_unencrypted=allow)
        assert err.value.reason == "key encryption"
    # Any header line is refused, however it is spelled.
    plain = _pem_private(owner)
    head, rest = plain.split(b"\n", 1)
    for header in (b"proc-type: 4,ENCRYPTED", b"DEK-Info: AES-256-CBC,00", b"Note: x"):
        path.write_bytes(head + b"\n" + header + b"\n\n" + rest)
        with pytest.raises(mm.ModelManifestError) as err:
            mm.load_private_key(path, None, allow_unencrypted=True)
        assert err.value.reason == "key encryption"


def test_a_private_key_file_holds_one_private_key_block_and_nothing_else(owner):
    plain, locked = _pem_private(owner), _pem_private(owner, b"pw")
    mm.check_key_encryption(plain, "k", allow_unencrypted=True)
    # A block that begins and does not end.
    unended = _pem("PRIVATE KEY", b"\0" * 3).split(b"-----END")[0]
    assert unended.count(b"-----BEGIN ") == 1
    for data in (
        locked + plain,
        plain + _pem_public(owner),
        _pem_public(owner),
        unended,
        plain + unended,
        b"hello",
        b"",
    ):
        with pytest.raises(mm.ModelManifestError) as err:
            mm.check_key_encryption(data, "k", allow_unencrypted=True)
        assert err.value.reason == "bad key"


def test_file_digest_gives_sha256_and_size_of_a_regular_file_only(tmp_path):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    assert mm.file_digest(path) == (SHA, len(WEIGHTS))
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for bad in (fifo, tmp_path, tmp_path / "none", "nul\0in/path"):
        with pytest.raises(mm.ModelManifestError) as err:
            mm.file_digest(bad)
        assert err.value.reason == "unreadable"
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest("nul\0in/path")
    assert err.value.reason == "unreadable"


# -- the policy -----------------------------------------------------------------


def test_nothing_is_checked_until_a_key_is_pinned_or_required(store):
    policy = mm.ModelPolicy()
    assert policy.enforced() is False
    assert policy.status() == {
        "enforced": False,
        "key_pinned": False,
        "required_by_environment": False,
    }
    env = {mm.REQUIRE_ENV: "1"}
    assert mm.ModelPolicy(environ=env).enforced() is True
    for value in ("true", "YES", " on "):
        assert mm.require_signed_models({mm.REQUIRE_ENV: value}) is True
    for value in ("", "0", "off", "maybe"):
        assert mm.require_signed_models({mm.REQUIRE_ENV: value}) is False


def test_a_required_policy_with_no_pinned_key_refuses_every_model(store):
    policy = mm.ModelPolicy(environ={mm.REQUIRE_ENV: "1"})
    with pytest.raises(mm.ModelRefused) as err:
        policy.entry("qwen3:32b")
    assert err.value.reason == "no key"


def test_a_listed_model_gives_its_entry(store, owner):
    pin(store, owner)
    policy = mm.ModelPolicy()
    assert policy.enforced() is True
    assert policy.entry("tiny.gguf") == ENTRIES[1]


def test_an_unlisted_model_is_refused(store, owner):
    pin(store, owner)
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy().entry("llama3:8b")
    assert err.value.reason == "not listed"


def test_a_pinned_key_without_a_manifest_refuses_and_does_not_turn_checking_off(
    store, owner
):
    pin(store, owner, manifest=False)
    policy = mm.ModelPolicy()
    assert policy.enforced() is True
    with pytest.raises(mm.ModelRefused) as err:
        policy.entry("qwen3:32b")
    assert err.value.reason == "no manifest"


@pytest.mark.parametrize(
    ("write", "reason"),
    [
        (lambda p: p.write_text("not json"), "bad manifest"),
        (lambda p: p.write_text("[]"), "bad manifest"),
        (lambda p: p.unlink(), "no manifest"),
    ],
)
def test_an_unusable_manifest_is_refused(store, owner, write, reason):
    pin(store, owner)
    write(store / mm.MANIFEST_FILE)
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy().entry("qwen3:32b")
    assert err.value.reason == reason


def test_a_manifest_signed_by_another_key_is_refused(store, owner, other):
    pin(store, owner)
    (store / mm.MANIFEST_FILE).write_text(json.dumps(mm.sign_manifest(other, ENTRIES)))
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy().entry("qwen3:32b")
    assert err.value.reason == "wrong key"


def test_a_tampered_manifest_is_refused(store, owner):
    pin(store, owner)
    path = store / mm.MANIFEST_FILE
    manifest = json.loads(path.read_text())
    manifest["models"][0]["sha256"] = "1" * 64
    path.write_text(json.dumps(manifest))
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy().entry("qwen3:32b")
    assert err.value.reason == "bad signature"


@pytest.mark.parametrize("content", [b"junk", b""])
def test_a_pinned_key_that_is_not_a_key_refuses_every_model(store, owner, content):
    pin(store, owner)
    (store / mm.KEY_FILE).write_bytes(content)
    policy = mm.ModelPolicy()
    assert policy.enforced() is True
    with pytest.raises(mm.ModelRefused) as err:
        policy.entry("qwen3:32b")
    assert err.value.reason == "bad key"


def _lstat_fails_with(monkeypatch, code):
    """Make os.lstat of the key file fail with code, as it does for a user
    who may not search the directory."""
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if Path(path).name == mm.KEY_FILE:
            raise OSError(code, os.strerror(code))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(mm.os, "lstat", lstat)


def _no_permission(store, monkeypatch):
    if os.geteuid() == 0:  # root may search any directory
        _lstat_fails_with(monkeypatch, errno.EACCES)
    else:
        store.chmod(0)


def _a_link_loop(store, monkeypatch):
    for path in store.iterdir():
        path.unlink()
    store.rmdir()
    store.symlink_to(store)


def _a_file_where_the_directory_belongs(store, monkeypatch):
    for path in store.iterdir():
        path.unlink()
    store.rmdir()
    store.write_text("not a directory")


def _an_input_output_error(store, monkeypatch):
    _lstat_fails_with(monkeypatch, errno.EIO)


def _the_key_is_a_directory(store, monkeypatch):
    (store / mm.KEY_FILE).unlink()
    (store / mm.KEY_FILE).mkdir()


def _the_key_may_not_be_read(store, monkeypatch):
    if os.geteuid() != 0:
        (store / mm.KEY_FILE).chmod(0)
        return
    real = os.open

    def refuse(path, *args, **kwargs):
        if Path(path).name == mm.KEY_FILE:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", refuse)


UNUSABLE = [
    _no_permission,
    _a_link_loop,
    _a_file_where_the_directory_belongs,
    _an_input_output_error,
    _the_key_is_a_directory,
    _the_key_may_not_be_read,
]


@pytest.fixture
def restore_modes(store):
    yield
    if store.is_dir() and not store.is_symlink():
        store.chmod(0o700)
        key = store / mm.KEY_FILE
        if key.is_file():
            key.chmod(0o600)


@pytest.mark.parametrize("damage", UNUSABLE, ids=lambda f: f.__name__)
def test_a_key_place_that_cannot_be_examined_refuses_every_model(
    store, owner, monkeypatch, restore_modes, damage
):
    pin(store, owner)
    damage(store, monkeypatch)
    policy = mm.ModelPolicy()
    assert policy.key_pinned() is True
    assert policy.enforced() is True
    assert policy.status()["enforced"] is True
    with pytest.raises(mm.ModelRefused) as err:
        policy.entry("qwen3:32b")
    assert err.value.reason == "bad key"


@pytest.mark.parametrize(
    "directory", ["nul\0in/the/path", "x" * 300], ids=["nul", "name too long"]
)
def test_a_data_directory_the_system_refuses_counts_as_an_unusable_key(
    tmp_path, directory
):
    for policy in (
        mm.ModelPolicy(tmp_path / directory, environ={}),
        mm.ModelPolicy(environ={"NGARI_DATA_DIR": str(tmp_path / directory)}),
    ):
        assert policy.enforced() is True
        with pytest.raises(mm.ModelRefused) as err:
            policy.entry("qwen3:32b")
        assert err.value.reason == "bad key"


def test_only_a_key_file_that_is_plainly_absent_counts_as_not_pinned(store):
    policy = mm.ModelPolicy()
    assert policy.key_pinned() is False  # no directory at all
    store.mkdir(parents=True)
    assert policy.key_pinned() is False  # a directory with no key in it
    assert policy.enforced() is False
    assert policy.held_on() is False  # checking was never on


def test_checking_once_seen_on_stays_on_when_the_key_is_removed(store, owner):
    pin(store, owner)
    policy = mm.ModelPolicy()
    assert policy.held_on() is False
    assert policy.enforced() is True and policy.held_on() is False
    (store / mm.KEY_FILE).unlink()
    assert policy.enforced() is True
    assert policy.held_on() is True
    assert policy.status() == {
        "enforced": True,
        "key_pinned": False,
        "required_by_environment": False,
    }
    with pytest.raises(mm.ModelRefused) as err:
        policy.entry("qwen3:32b")
    assert err.value.reason == "no key"
    assert mm.REQUIRE_ENV not in str(err.value)
    # A policy that never saw the key has nothing to hold on to.
    assert mm.ModelPolicy().enforced() is False
    pin(store, owner)
    assert policy.held_on() is False and policy.entry("qwen3:32b")


def test_checking_required_by_the_environment_is_not_held_on(store):
    env = {mm.REQUIRE_ENV: "1", "NGARI_DATA_DIR": str(store.parent.parent)}
    policy = mm.ModelPolicy(environ=env)
    assert policy.enforced() is True and policy.held_on() is False
    del env[mm.REQUIRE_ENV]
    assert policy.enforced() is True and policy.held_on() is True


def test_a_pinned_key_that_is_a_dangling_link_still_counts_as_pinned(store, owner):
    store.mkdir(parents=True)
    (store / mm.KEY_FILE).symlink_to(store / "gone.pem")
    policy = mm.ModelPolicy()
    assert policy.enforced() is True
    with pytest.raises(mm.ModelRefused) as err:
        policy.entry("x")
    assert err.value.reason == "bad key"


def test_compare_refuses_a_digest_or_a_size_that_differs():
    entry = ENTRIES[1]
    mm.ModelPolicy.compare(entry, SHA, len(WEIGHTS))
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy.compare(entry, "0" * 64, len(WEIGHTS))
    assert err.value.reason == "digest mismatch"
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy.compare(entry, SHA, len(WEIGHTS) + 1)
    assert err.value.reason == "size mismatch"


@pytest.mark.parametrize(
    ("digest", "size"),
    [
        ("\u00e9" * 64, len(WEIGHTS)),
        (SHA.upper(), len(WEIGHTS)),
        (SHA[:-1], len(WEIGHTS)),
        (SHA.encode(), len(WEIGHTS)),
        (None, len(WEIGHTS)),
        (SHA, str(len(WEIGHTS))),
        (SHA, float(len(WEIGHTS))),
        (SHA, True),
    ],
)
def test_compare_refuses_what_is_not_a_digest_and_a_size_as_unverifiable(digest, size):
    with pytest.raises(mm.ModelRefused) as err:
        mm.ModelPolicy.compare(ENTRIES[1], digest, size)
    assert err.value.reason == "unverifiable"


LATER = 10 * mm.SETTLE_NS


def later():
    """A clock for which a file written now changed long ago."""
    return time.time_ns() + LATER


@pytest.fixture
def reads(monkeypatch):
    """Each read of a whole file by hash_file."""
    seen = []
    real = mm._hash_descriptor
    monkeypatch.setattr(mm, "_hash_descriptor", lambda fd: seen.append(fd) or real(fd))
    return seen


def test_a_file_is_hashed_once_until_it_changes(store, tmp_path, reads):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    policy = mm.ModelPolicy(clock=later)
    assert policy.hash_file(path) == (SHA, len(WEIGHTS))
    assert policy.hash_file(path) == (SHA, len(WEIGHTS))
    assert len(reads) == 1
    path.write_bytes(WEIGHTS + b"x")
    assert policy.hash_file(path) == (
        hashlib.sha256(WEIGHTS + b"x").hexdigest(),
        len(WEIGHTS) + 1,
    )
    assert len(reads) == 2
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for bad in (tmp_path / "none", fifo, tmp_path, "nul\0in/path"):
        with pytest.raises(mm.ModelRefused) as err:
            policy.hash_file(bad)
        assert err.value.reason == "unreadable"
    assert len(reads) == 2


def test_the_hash_of_a_file_changed_in_the_last_two_seconds_is_not_kept(
    store, tmp_path, reads
):
    assert mm.SETTLE_NS == 2_000_000_000
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    changed = path.stat().st_ctime_ns
    now = [changed + mm.SETTLE_NS - 1]
    policy = mm.ModelPolicy(clock=lambda: now[0])
    policy.hash_file(path)
    policy.hash_file(path)
    assert len(reads) == 2
    now[0] = changed + mm.SETTLE_NS
    policy.hash_file(path)
    policy.hash_file(path)
    assert len(reads) == 3
    # The clock is the system's unless one is given.
    assert mm.ModelPolicy().clock is time.time_ns


def test_a_file_copied_with_a_modification_time_in_the_future_is_hashed_once(
    store, tmp_path, reads, caplog
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    ahead = time.time_ns() + 400 * 24 * 3600 * 10**9
    os.utime(path, ns=(ahead, ahead))  # as cp -p keeps it on a slow clock
    assert path.stat().st_mtime_ns == ahead
    changed = path.stat().st_ctime_ns
    policy = mm.ModelPolicy(clock=lambda: changed + mm.SETTLE_NS)
    for _ in range(3):
        assert policy.hash_file(path) == (SHA, len(WEIGHTS))
    assert len(reads) == 1
    assert caplog.messages == []


NOT_KEPT = (
    "Model file hash not kept: the file changed in the last two seconds by "
    "the system clock or while it was read, and is read again at the next "
    "selection"
)


def test_a_file_stamped_after_the_system_clock_is_read_at_every_call_until_it_passes(
    store, tmp_path, reads, caplog
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    changed = path.stat().st_ctime_ns
    now = [changed - 10**15]  # the system clock is behind the change time
    policy = mm.ModelPolicy(clock=lambda: now[0])
    for _ in range(4):
        assert policy.hash_file(path) == (SHA, len(WEIGHTS))
    assert len(reads) == 4
    assert caplog.messages == [NOT_KEPT]  # once, and no path
    assert str(tmp_path) not in caplog.text
    now[0] = changed + mm.SETTLE_NS
    policy.hash_file(path)
    policy.hash_file(path)
    assert len(reads) == 5


def test_a_read_that_outlasts_the_two_seconds_does_not_settle_the_file(
    store, tmp_path, monkeypatch, reads
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    changed = path.stat().st_ctime_ns
    now = [changed + mm.SETTLE_NS - 1]
    real = mm._hash_descriptor

    def slow(fd):
        result = real(fd)
        now[0] = changed + LATER  # the read ends long after it began
        return result

    monkeypatch.setattr(mm, "_hash_descriptor", slow)
    policy = mm.ModelPolicy(clock=lambda: now[0])
    policy.hash_file(path)  # begun inside the two seconds: not kept
    policy.hash_file(path)  # begun after them: kept
    policy.hash_file(path)
    assert len(reads) == 2


def test_a_clock_set_back_below_the_change_time_drops_the_kept_hash(
    store, tmp_path, reads, caplog
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    changed = path.stat().st_ctime_ns
    now = [changed + LATER]
    policy = mm.ModelPolicy(clock=lambda: now[0])
    policy.hash_file(path)
    policy.hash_file(path)
    assert len(reads) == 1 and caplog.messages == []
    now[0] = changed + mm.SETTLE_NS - 1  # set back: a write could repeat the stamp
    policy.hash_file(path)
    assert len(reads) == 2 and caplog.messages == [NOT_KEPT]
    # Forward again: what was kept before the clock went back is not used.
    now[0] = changed + LATER
    policy.hash_file(path)
    assert len(reads) == 3
    policy.hash_file(path)
    assert len(reads) == 3


def _fstat_as(monkeypatch, path, change):
    """Make os.fstat of path's file report change(call number, real result)."""
    real = os.fstat
    inode = path.stat().st_ino
    calls = []

    def fstat(fd):
        info = real(fd)
        if info.st_ino != inode:
            return info
        calls.append(fd)
        fields = (
            "st_mode",
            "st_dev",
            "st_ino",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        seen = types.SimpleNamespace(**{name: getattr(info, name) for name in fields})
        change(len(calls), seen)
        return seen

    monkeypatch.setattr(mm.os, "fstat", fstat)


@pytest.mark.parametrize(
    "field", ["st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"]
)
def test_a_kept_hash_is_dropped_when_any_part_of_the_stamp_moves(
    store, tmp_path, monkeypatch, reads, field
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)

    def moves_after_the_first_hash(call, seen):
        if call > 2:
            setattr(seen, field, getattr(seen, field) + 1)

    _fstat_as(monkeypatch, path, moves_after_the_first_hash)
    policy = mm.ModelPolicy(clock=later)
    policy.hash_file(path)
    assert len(reads) == 1
    policy.hash_file(path)
    assert len(reads) == 2
    policy.hash_file(path)
    assert len(reads) == 2


@pytest.mark.parametrize(("recent", "read"), [("st_ctime_ns", 2), ("st_mtime_ns", 1)])
def test_the_change_time_and_not_the_modification_time_says_when_a_file_settled(
    store, tmp_path, monkeypatch, reads, recent, read
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    now = 10**18

    def one_time_is_recent(call, seen):
        seen.st_mtime_ns = seen.st_ctime_ns = now - LATER
        setattr(seen, recent, now - 1)

    _fstat_as(monkeypatch, path, one_time_is_recent)
    policy = mm.ModelPolicy(clock=lambda: now)
    policy.hash_file(path)
    policy.hash_file(path)
    assert len(reads) == read


def test_a_file_rewritten_in_place_within_one_timestamp_tick_is_hashed_again(
    store, tmp_path, monkeypatch
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)
    first = path.stat()

    def same_tick(call, seen):
        seen.st_mtime_ns, seen.st_ctime_ns = first.st_mtime_ns, first.st_ctime_ns

    _fstat_as(monkeypatch, path, same_tick)
    policy = mm.ModelPolicy()
    assert policy.hash_file(path) == (SHA, len(WEIGHTS))
    other = WEIGHTS[::-1]
    with open(path, "r+b") as f:  # same inode, same size, same times
        f.write(other)
    assert path.stat().st_ino == first.st_ino
    assert policy.hash_file(path) == (hashlib.sha256(other).hexdigest(), len(other))


def test_a_hash_is_not_kept_when_the_file_changed_while_it_was_read(
    store, tmp_path, monkeypatch, reads
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)

    def grows_during_the_first_read(call, seen):
        if call == 2:  # the look after the read
            seen.st_size += 1

    _fstat_as(monkeypatch, path, grows_during_the_first_read)
    policy = mm.ModelPolicy(clock=later)
    policy.hash_file(path)
    policy.hash_file(path)  # the stamp is the first one again: read again
    assert len(reads) == 2
    policy.hash_file(path)
    assert len(reads) == 2


@pytest.mark.parametrize("moment", ["_open_for_hashing", "_hash_descriptor"])
def test_a_link_moved_while_a_file_is_hashed_does_not_give_one_file_the_others_hash(
    store, tmp_path, monkeypatch, moment
):
    good, bad, link = tmp_path / "good", tmp_path / "bad", tmp_path / "model"
    good.write_bytes(WEIGHTS)
    bad.write_bytes(WEIGHTS[::-1])
    of_good = (SHA, len(WEIGHTS))
    of_bad = (hashlib.sha256(WEIGHTS[::-1]).hexdigest(), len(WEIGHTS))

    def point_at(target):
        link.unlink(missing_ok=True)
        link.symlink_to(target)

    point_at(good)
    policy = mm.ModelPolicy(clock=later)
    real = getattr(mm, moment)

    def moved(arg):
        # After the open, or as the read begins, the link names the other file.
        result = real(arg) if moment == "_open_for_hashing" else None
        point_at(bad)
        return result if moment == "_open_for_hashing" else real(arg)

    with monkeypatch.context() as patch:
        patch.setattr(mm, moment, moved)
        assert policy.hash_file(link) == of_good  # the file that was opened
    assert policy.hash_file(link) == of_bad
    point_at(good)
    assert policy.hash_file(link) == of_good
    point_at(bad)
    assert policy.hash_file(link) == of_bad

    # The link moved between two looks at it: the hash is the opened file's.
    def moved_before(path):
        point_at(good)
        return real(path)

    if moment == "_open_for_hashing":
        with monkeypatch.context() as patch:
            patch.setattr(mm, moment, moved_before)
            assert policy.hash_file(link) == of_good
        point_at(bad)
        assert policy.hash_file(link) == of_bad


# -- the check when a model is selected ------------------------------------------


@pytest.fixture
def llama_cpp():
    """Asked for with `engines`: the llama.cpp server answers too."""


@pytest.fixture
def engines(store, monkeypatch, request):
    """Ollama and vLLM answering on loopback, and llama.cpp when the test
    asks for `llama_cpp`. `served` holds what Ollama's tag list says; `posted`
    the POSTs that reached an engine."""
    served = [
        {"name": "qwen3:32b", "digest": OLLAMA_DIGEST, "size": OLLAMA_SIZE},
        {"name": "llama3:latest", "digest": "f" * 64, "size": 1},
    ]
    posted = []

    class Reply:
        status_code = 200

        def __init__(self, body):
            self._body = body

        def json(self):
            return self._body

        def iter_lines(self):
            return iter(())

    def get(url, **kwargs):
        if url.endswith("/api/tags"):
            return Reply({"models": served})
        if url.endswith("/v1/models"):
            return Reply({"data": [{"id": "tiny.gguf"}]})
        if url.endswith("/health"):
            if "llama_cpp" in request.fixturenames:
                return Reply({"status": "ok"})
            raise requests.ConnectionError("no llama.cpp")
        raise requests.ConnectionError(url)

    def post(url, json=None, **kwargs):
        posted.append((url.rsplit("/", 1)[-1], json))
        if url.endswith("/api/generate"):
            return Reply({"response": "from ollama"})
        if url.endswith("/api/chat"):
            return Reply({"message": {"content": "chat from ollama"}, "done": True})
        if url.endswith("/v1/chat/completions"):
            return Reply({"choices": [{"message": {"content": "chat from vllm"}}]})
        if url.endswith("/v1/completions"):
            return Reply({"choices": [{"text": "from vllm"}]})
        if url.endswith("/completion"):
            return Reply({"content": "from llama.cpp"})
        raise requests.ConnectionError(url)

    monkeypatch.setattr(inference.requests, "get", get)
    monkeypatch.setattr(inference.requests, "post", post)
    return served, posted


@pytest.fixture
def recorded():
    return []


def manager(recorded, **kwargs):
    return InferenceEngineManager(
        audit=lambda action, resource, details: recorded.append(
            (action, resource, details)
        ),
        **kwargs,
    )


def test_without_a_pinned_key_any_model_is_used_and_the_status_says_so(
    engines, recorded
):
    _, posted = engines
    m = manager(recorded)
    assert m.generate("anything:1b", "hi", engine=InferenceEngine.OLLAMA)
    assert posted and recorded == []
    assert m.get_status()["model_signing"]["enforced"] is False


def test_the_line_logged_at_start_names_no_directory(engines, store, owner, caplog):
    caplog.set_level(logging.INFO, logger=inference.logger.name)
    InferenceEngineManager()
    assert "Model signing: off (no signing key is pinned)" in caplog.messages
    pin(store, owner)
    InferenceEngineManager()
    assert "Model signing: on" in caplog.messages
    assert str(store.parent.parent) not in caplog.text
    assert "sovereign" not in caplog.text


@pytest.mark.parametrize("damage", UNUSABLE, ids=lambda f: f.__name__)
def test_a_key_place_that_cannot_be_examined_lets_no_model_through(
    engines, store, owner, recorded, monkeypatch, restore_modes, damage
):
    _, posted = engines
    pin(store, owner)
    damage(store, monkeypatch)
    m = manager(recorded)
    assert m.get_status()["model_signing"]["enforced"] is True
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("qwen3:32b", "hi")
    assert err.value.reason == "bad key"
    assert posted == []
    assert recorded == [
        ("model_refused", "qwen3:32b", {"reason": "bad key", "engine": "ollama"})
    ]


def test_a_models_directory_with_a_nul_in_it_lets_no_model_through(engines, recorded):
    _, posted = engines
    m = manager(recorded, models_directory="nul\0in/the/path")
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("qwen3:32b", "hi")
    assert err.value.reason == "bad key"
    assert posted == []


def test_removing_the_key_while_the_manager_runs_refuses_every_model(
    engines, store, owner, recorded, caplog
):
    _, posted = engines
    pin(store, owner)
    m = manager(recorded)
    assert m.generate("qwen3:32b", "hi") == "from ollama"
    posted.clear()
    (store / mm.KEY_FILE).unlink()
    for _ in range(2):
        with pytest.raises(mm.ModelRefused) as err:
            m.generate("qwen3:32b", "hi")
        assert err.value.reason == "no key"
    assert posted == []
    assert m.get_status()["model_signing"]["enforced"] is True
    missing = ("model_key_missing", "signer.pem", {"reason": "key missing"})
    refused = ("model_refused", "qwen3:32b", {"reason": "no key", "engine": "ollama"})
    assert recorded == [missing, refused, refused]
    warning = (
        "Model signing: the signing key is missing; checking stays on and "
        "every model is refused"
    )
    assert caplog.messages.count(warning) == 1
    assert str(store.parent.parent) not in caplog.text
    # The key comes back and goes again: the second loss is recorded too.
    pin(store, owner)
    assert m.generate("qwen3:32b", "hi") == "from ollama"
    (store / mm.KEY_FILE).unlink()
    with pytest.raises(mm.ModelRefused):
        m.chat("qwen3:32b", [{"role": "user", "content": "hi"}])
    assert recorded.count(missing) == 2
    assert caplog.messages.count(warning) == 2


def test_a_manager_that_starts_with_the_key_holds_checking_on_before_any_selection(
    engines, store, owner, recorded
):
    _, posted = engines
    pin(store, owner)
    m = manager(recorded)
    (store / mm.KEY_FILE).unlink()
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("anything:1b", "hi", engine=InferenceEngine.OLLAMA)
    assert err.value.reason == "no key"
    assert posted == []


def test_a_missing_key_refuses_even_when_the_audit_hook_fails(
    engines, store, owner, caplog
):
    _, posted = engines
    pin(store, owner)

    def broken(action, resource, details):
        raise OSError("disk full")

    m = InferenceEngineManager(audit=broken)
    (store / mm.KEY_FILE).unlink()
    with pytest.raises(mm.ModelRefused):
        m.generate("qwen3:32b", "hi")
    assert posted == []
    assert "model_key_missing could not be recorded" in caplog.messages
    assert "model_refused could not be recorded" in caplog.messages
    assert "disk full" not in caplog.text


def test_a_refusal_is_logged_when_no_audit_hook_is_given(engines, store, owner, caplog):
    _, posted = engines
    pin(store, owner)
    m = InferenceEngineManager()
    with pytest.raises(mm.ModelRefused):
        m.generate("llama3:latest", "hi")
    assert caplog.messages[-1] == (
        "Model refused: reason=not listed engine=ollama model=llama3:latest"
    )
    assert caplog.records[-1].levelno == logging.WARNING
    # A name no manifest could list is not written to the log.
    for name in ("x\nModel signing: on", "m" * 129, ""):
        with pytest.raises(mm.ModelRefused):
            m.generate(name, "hi", engine=InferenceEngine.OLLAMA)
        assert caplog.messages[-1] == (
            "Model refused: reason=not listed engine=ollama model=-"
        )
    assert posted == []


@pytest.mark.parametrize(
    "digest", ["\u00e9" * 64, "g" * 64, "a" * 63, "a" * 65, "sha256:" + "a" * 63]
)
def test_an_engine_digest_that_is_not_a_sha256_is_refused_as_unverifiable(
    engines, store, owner, recorded, digest
):
    served, posted = engines
    pin(store, owner)
    served[0]["digest"] = digest
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("qwen3:32b", "hi")
    assert err.value.reason == "unverifiable"
    assert posted == []
    assert recorded == [
        ("model_refused", "qwen3:32b", {"reason": "unverifiable", "engine": "ollama"})
    ]


@pytest.mark.parametrize("model", [5, None, b"qwen3:32b", ["qwen3:32b"]])
@pytest.mark.parametrize("engine", [InferenceEngine.OLLAMA, InferenceEngine.VLLM])
def test_a_model_name_that_is_not_text_is_refused_as_unverifiable(
    engines, store, owner, recorded, caplog, model, engine
):
    _, posted = engines
    pin(store, owner)
    m = manager(recorded)
    for call in (
        lambda: m.generate(model, "hi", engine=engine),
        lambda: m.chat(model, [{"role": "user", "content": "hi"}], engine=engine),
    ):
        with pytest.raises(mm.ModelRefused) as err:
            call()
        assert err.value.reason == "unverifiable"
    assert posted == []
    assert recorded[0] == (
        "model_refused", "-", {"reason": "unverifiable", "engine": engine.value},
    )  # fmt: skip
    assert caplog.messages[-1] == (
        f"Model refused: reason=unverifiable engine={engine.value} model=-"
    )


def test_a_signed_model_with_the_reported_digest_is_used(
    engines, store, owner, recorded
):
    _, posted = engines
    pin(store, owner)
    m = manager(recorded)
    assert m.get_status()["model_signing"]["enforced"] is True
    assert m.generate("qwen3:32b", "hi") == "from ollama"
    assert m.chat("qwen3:32b", [{"role": "user", "content": "hi"}])
    assert [p[0] for p in posted] == ["generate", "chat"]
    assert recorded == []


@pytest.mark.parametrize("named", [True, False])
def test_a_signed_model_is_used_by_the_tool_loop(
    engines, store, owner, recorded, named
):
    _, posted = engines
    pin(store, owner)
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    reply = manager(recorded).chat_with_tools(
        "qwen3:32b", [{"role": "user", "content": "hi"}], [], **kwargs
    )
    assert reply["content"] == "chat from ollama"
    assert [(kind, sent["model"]) for kind, sent in posted] == [("chat", "qwen3:32b")]
    assert recorded == []


def test_a_signed_file_is_used_for_chat_on_vllm_and_a_changed_one_is_refused(
    engines, store, owner, recorded, tmp_path
):
    _, posted = engines
    pin(store, owner)
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    m = manager(recorded, model_files={"tiny.gguf": weights})
    hello = [{"role": "user", "content": "hi"}]
    assert m.chat("tiny.gguf", hello, engine=InferenceEngine.VLLM) == "chat from vllm"
    # With no engine named, Ollama comes first: the name is looked up there
    # as tiny.gguf:latest, refused, and not tried on vLLM.
    for call in (
        lambda: m.chat("tiny.gguf", hello),
        lambda: m.generate("tiny.gguf", "hi"),
    ):
        with pytest.raises(mm.ModelRefused) as err:
            call()
        assert err.value.reason == "not listed"
    assert [r[2]["engine"] for r in recorded] == ["ollama", "ollama"]
    assert [kind for kind, _ in posted] == ["completions"]
    assert posted[0][1]["messages"] == hello
    weights.write_bytes(WEIGHTS[::-1])
    with pytest.raises(mm.ModelRefused) as err:
        m.chat("tiny.gguf", hello, engine=InferenceEngine.VLLM)
    assert err.value.reason == "digest mismatch"
    assert len(posted) == 1
    assert recorded[-1] == (
        "model_refused", "tiny.gguf", {"reason": "digest mismatch", "engine": "vllm"},
    )  # fmt: skip


def test_llama_cpp_serves_a_signed_registered_file_and_nothing_else(
    llama_cpp, engines, store, owner, recorded, tmp_path
):
    _, posted = engines
    pin(store, owner)
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    m = manager(recorded)
    engine = InferenceEngine.LLAMA_CPP
    assert engine in m.engines
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("tiny.gguf", "hi", engine=engine)
    assert err.value.reason == "unverifiable"
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("unlisted.gguf", "hi", engine=engine)
    assert err.value.reason == "not listed"
    assert posted == []
    m.register_model_file("tiny.gguf", weights)
    assert m.generate("tiny.gguf", "hi", engine=engine) == "from llama.cpp"
    assert [kind for kind, _ in posted] == ["completion"]
    weights.write_bytes(WEIGHTS[::-1])
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("tiny.gguf", "hi", engine=engine)
    assert err.value.reason == "digest mismatch"
    assert len(posted) == 1
    assert recorded[-1] == (
        "model_refused",
        "tiny.gguf",
        {"reason": "digest mismatch", "engine": "llama_cpp"},
    )


@pytest.mark.parametrize(
    "call",
    [
        lambda m, **k: m.generate("llama3:latest", "hi", **k),
        lambda m, **k: m.chat(
            "llama3:latest", [{"role": "user", "content": "hi"}], **k
        ),
        lambda m, **k: m.chat_with_tools(
            "llama3:latest", [{"role": "user", "content": "hi"}], [], **k
        ),
    ],
)
@pytest.mark.parametrize("named", [True, False])
def test_a_model_the_manifest_does_not_list_is_refused_before_any_request(
    engines, store, owner, recorded, call, named
):
    _, posted = engines
    pin(store, owner)
    kwargs = {"engine": InferenceEngine.OLLAMA} if named else {}
    with pytest.raises(mm.ModelRefused) as err:
        call(manager(recorded), **kwargs)
    assert err.value.reason == "not listed"
    assert posted == []
    assert recorded == [
        ("model_refused", "llama3:latest", {"reason": "not listed", "engine": "ollama"})
    ]


def test_a_listed_model_whose_digest_differs_is_refused(
    engines, store, owner, recorded
):
    served, posted = engines
    pin(store, owner)
    served[0]["digest"] = "a" * 64
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("qwen3:32b", "hi")
    assert err.value.reason == "digest mismatch"
    assert posted == []
    assert recorded[0][2] == {"reason": "digest mismatch", "engine": "ollama"}


def test_a_listed_model_whose_size_differs_is_refused(engines, store, owner, recorded):
    served, posted = engines
    pin(store, owner)
    served[0]["size"] = OLLAMA_SIZE + 1
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("qwen3:32b", "hi")
    assert err.value.reason == "size mismatch"
    assert posted == []


@pytest.mark.parametrize(
    ("update", "reason"),
    [
        ({"digest": None}, "unverifiable"),
        ({"digest": ""}, "unverifiable"),
        ({"digest": 5}, "unverifiable"),
        ({"size": "big"}, "unverifiable"),
        ({"size": True}, "unverifiable"),
        ({"size": None}, "unverifiable"),
        ({"size": float(OLLAMA_SIZE)}, "unverifiable"),
        ({"size": [OLLAMA_SIZE]}, "unverifiable"),
        ({"size": OLLAMA_SIZE - 1}, "size mismatch"),
        ({"size": 0}, "size mismatch"),
    ],
)
def test_an_engine_that_reports_no_usable_digest_or_size_is_refused(
    engines, store, owner, recorded, update, reason
):
    served, posted = engines
    pin(store, owner)
    for key, value in update.items():
        if value is None:
            served[0].pop(key)
        else:
            served[0][key] = value
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("qwen3:32b", "hi")
    assert err.value.reason == reason
    assert posted == []


def test_a_model_the_engine_does_not_have_is_refused_as_unverifiable(
    engines, store, owner, recorded
):
    served, posted = engines
    pin(store, owner)
    served.clear()
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("qwen3:32b", "hi")
    assert err.value.reason == "unverifiable"
    assert posted == []


def test_a_digest_with_the_sha256_prefix_and_capitals_is_read_as_the_digest(
    engines, store, owner, recorded
):
    served, _ = engines
    pin(store, owner)
    served[0]["digest"] = "sha256:" + OLLAMA_DIGEST.upper()
    assert manager(recorded).generate("qwen3:32b", "hi") == "from ollama"


def test_a_name_without_a_tag_is_looked_up_as_latest(engines, store, owner, recorded):
    pin(
        store,
        owner,
        [{"name": "llama3:latest", "sha256": "f" * 64, "size": 1}],
    )
    assert manager(recorded).generate("llama3", "hi") == "from ollama"
    assert inference._ollama_name("hf.co/org/m") == "hf.co/org/m:latest"
    assert inference._ollama_name("a:b") == "a:b"
    assert inference._ollama_name("host:5000/m") == "host:5000/m:latest"


def test_a_refused_model_is_not_tried_on_the_next_engine(
    engines, store, owner, recorded
):
    _, posted = engines
    pin(store, owner)
    with pytest.raises(mm.ModelRefused):
        manager(recorded, model_files={"llama3:latest": store / "x"}).generate(
            "llama3:latest", "hi"
        )
    assert posted == []
    assert len(recorded) == 1


def test_a_registered_file_is_hashed_for_an_engine_that_reports_no_digest(
    engines, store, owner, recorded, tmp_path
):
    _, posted = engines
    pin(store, owner)
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    m = manager(recorded)
    m.register_model_file("tiny.gguf", weights)
    assert m.generate("tiny.gguf", "hi", engine=InferenceEngine.VLLM) == "from vllm"
    weights.write_bytes(WEIGHTS + b"tampered")
    posted.clear()
    with pytest.raises(mm.ModelRefused) as err:
        m.generate("tiny.gguf", "hi", engine=InferenceEngine.VLLM)
    assert err.value.reason == "digest mismatch"
    assert posted == []
    assert recorded[-1] == (
        "model_refused",
        "tiny.gguf",
        {"reason": "digest mismatch", "engine": "vllm"},
    )


def test_a_file_of_the_wrong_size_is_refused_even_when_listed_with_its_digest(
    engines, store, owner, recorded, tmp_path
):
    pin(store, owner, [{"name": "tiny.gguf", "sha256": SHA, "size": 1}])
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded, model_files={"tiny.gguf": weights}).generate(
            "tiny.gguf", "hi", engine=InferenceEngine.VLLM
        )
    assert err.value.reason == "size mismatch"


def test_an_engine_with_no_digest_and_no_registered_file_is_refused(
    engines, store, owner, recorded
):
    _, posted = engines
    pin(store, owner)
    posted.clear()
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("tiny.gguf", "hi", engine=InferenceEngine.VLLM)
    assert err.value.reason == "unverifiable"
    assert posted == []


def test_a_registered_file_that_cannot_be_read_is_refused(
    engines, store, owner, recorded, tmp_path
):
    pin(store, owner)
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded, model_files={"tiny.gguf": tmp_path / "gone"}).generate(
            "tiny.gguf", "hi", engine=InferenceEngine.VLLM
        )
    assert err.value.reason == "unreadable"


def _may_not_be_opened(path, monkeypatch):
    if os.geteuid() != 0:
        path.chmod(0)
        return
    real = mm._open_for_hashing

    def refuse(target):
        if Path(target) == path:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return real(target)

    monkeypatch.setattr(mm, "_open_for_hashing", refuse)


@pytest.mark.parametrize("kind", ["directory", "fifo", "no permission", "link loop"])
def test_a_registered_file_that_is_no_readable_regular_file_is_refused(
    engines, store, owner, recorded, tmp_path, monkeypatch, kind
):
    _, posted = engines
    pin(store, owner)
    path = tmp_path / "tiny.gguf"
    if kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "link loop":
        path.symlink_to(path)
    else:
        path.write_bytes(WEIGHTS)
        _may_not_be_opened(path, monkeypatch)
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded, model_files={"tiny.gguf": path}).generate(
            "tiny.gguf", "hi", engine=InferenceEngine.VLLM
        )
    assert err.value.reason == "unreadable"
    assert str(tmp_path) not in str(err.value)
    assert posted == []
    assert recorded == [
        ("model_refused", "tiny.gguf", {"reason": "unreadable", "engine": "vllm"})
    ]


def test_a_failing_audit_hook_does_not_let_the_model_through(
    engines, store, owner, caplog
):
    _, posted = engines
    pin(store, owner)

    def broken(action, resource, details):
        raise OSError("disk full")

    m = InferenceEngineManager(audit=broken)
    with pytest.raises(mm.ModelRefused):
        m.generate("llama3:latest", "hi")
    assert posted == []
    assert "model_refused could not be recorded" in caplog.text
    assert "disk full" not in caplog.text


@pytest.mark.parametrize(
    "name", ["m" * 500, "x\nmodel_refused", "a b", "\u00e9", "../x", ""]
)
def test_a_name_no_manifest_could_list_is_not_written_to_the_audit_entry(
    engines, store, owner, recorded, name
):
    pin(store, owner)
    with pytest.raises(mm.ModelRefused):
        manager(recorded).generate(name, "hi", engine=InferenceEngine.OLLAMA)
    assert recorded == [
        ("model_refused", "-", {"reason": "not listed", "engine": "ollama"})
    ]


def test_the_longest_name_a_manifest_can_list_is_recorded_whole(
    engines, store, owner, recorded
):
    pin(store, owner)
    with pytest.raises(mm.ModelRefused):
        manager(recorded).generate("m" * 128, "hi", engine=InferenceEngine.VLLM)
    assert recorded[0][1] == "m" * 128


def test_requiring_signed_models_with_no_key_refuses_and_records_no_key(
    engines, store, monkeypatch, recorded
):
    monkeypatch.setenv(mm.REQUIRE_ENV, "1")
    with pytest.raises(mm.ModelRefused) as err:
        manager(recorded).generate("qwen3:32b", "hi")
    assert err.value.reason == "no key"
    assert recorded[0][2]["reason"] == "no key"


def test_the_refusal_reaches_the_keyed_audit_log_without_key_material(
    engines, store, owner, tmp_path, caplog
):
    from core.kernel.data_plane import SovereignDataPlane

    served, posted = engines
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    pin(store, owner)
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS[::-1])
    reported, hashed = "a" * 64, hashlib.sha256(WEIGHTS[::-1]).hexdigest()
    served[0]["digest"] = reported
    m = InferenceEngineManager(
        audit=lambda action, resource, details: plane.record(
            action, "kernel", resource, details
        ),
        model_files={"tiny.gguf": weights},
    )
    caplog.set_level(logging.DEBUG)
    with pytest.raises(mm.ModelRefused) as by_report:
        m.generate("qwen3:32b", "hi")
    with pytest.raises(mm.ModelRefused) as by_file:
        m.generate("tiny.gguf", "hi", engine=InferenceEngine.VLLM)
    assert posted == []
    log = plane.audit_log.read_text()
    entries = [json.loads(line) for line in log.splitlines()]
    first, second = [e for e in entries if e["action"] == "model_refused"]
    assert first["actor"] == "kernel" and first["resource"] == "qwen3:32b"
    assert first["details"] == {"engine": "ollama", "reason": "digest mismatch"}
    assert second["resource"] == "tiny.gguf"
    assert second["details"] == {"engine": "vllm", "reason": "digest mismatch"}
    assert first["mac"] and second["mac"]
    manifest = json.loads((store / mm.MANIFEST_FILE).read_text())
    pem = (store / mm.KEY_FILE).read_text().splitlines()[1]
    assert caplog.text.count("Model refused: reason=digest mismatch") == 2
    for text in (log, caplog.text, str(by_report.value), str(by_file.value)):
        assert "BEGIN" not in text and pem not in text
        assert manifest["signature"] not in text
        assert manifest["key"] not in text
        # Neither the signed digests nor the ones that were found.
        for digest in (OLLAMA_DIGEST, SHA, reported, hashed):
            assert digest not in text and digest[:16] not in text
        assert str(weights) not in text and str(tmp_path) not in text


def test_the_manager_still_never_loads_or_pulls_a_model_when_it_checks(
    llama_cpp, engines, store, owner, recorded, tmp_path, monkeypatch
):
    _, posted = engines
    fetched = []
    real = inference.requests.get

    def watch(url, **kwargs):
        fetched.append(url.rsplit("/", 1)[-1])
        return real(url, **kwargs)

    monkeypatch.setattr(inference.requests, "get", watch)
    pin(store, owner)
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    m = manager(recorded, model_files={"tiny.gguf": weights})
    hello = [{"role": "user", "content": "hi"}]
    start = len(fetched)
    # Accepted models, so the check runs to its end on every engine.
    m.generate("qwen3:32b", "hi")
    m.chat("qwen3:32b", hello)
    m.chat_with_tools("qwen3:32b", hello, [])
    m.generate("tiny.gguf", "hi", engine=InferenceEngine.VLLM)
    m.chat("tiny.gguf", hello, engine=InferenceEngine.VLLM)
    m.generate("tiny.gguf", "hi", engine=InferenceEngine.LLAMA_CPP)
    with pytest.raises(mm.ModelRefused):
        m.generate("llama3:latest", "hi")
    assert recorded == [
        ("model_refused", "llama3:latest", {"reason": "not listed", "engine": "ollama"})
    ]
    # One POST per accepted call, each the inference request itself, and the
    # check reads Ollama's tag list and nothing else.
    assert [kind for kind, _ in posted] == [
        "generate", "chat", "chat", "completions", "completions", "completion",
    ]  # fmt: skip
    assert set(fetched[start:]) == {"tags"}


def test_checking_adds_no_call_outside_loopback(
    engines, store, owner, recorded, monkeypatch
):
    urls = []
    real = inference.requests.get

    def watch(url, **kwargs):
        urls.append(url)
        return real(url, **kwargs)

    monkeypatch.setattr(inference.requests, "get", watch)
    pin(store, owner)
    with pytest.raises(mm.ModelRefused):
        manager(recorded).generate("llama3:latest", "hi")
    assert urls
    assert all(inference.loopback_problem(u) is None for u in urls)


def test_model_info_carries_the_engines_digest_and_exact_size(engines):
    [info] = [
        m for m in inference.OllamaInterface().list_models() if m.name == "qwen3:32b"
    ]
    assert (info.digest, info.size_bytes) == (OLLAMA_DIGEST, OLLAMA_SIZE)
    served, _ = engines
    for size in ("big", True, 1.5, [1]):
        served[0]["size"] = size
        assert inference.OllamaInterface().list_models()[0].size_bytes is None
    del served[0]["size"]
    assert inference.OllamaInterface().list_models()[0].size_bytes is None
    old = {
        "name": "a:b", "engine": "ollama", "size_gb": 1.0, "parameters": "x",
        "context_length": 1, "quantization": "q", "status": "available",
    }  # fmt: skip
    assert inference.ModelInfo(**old).digest == ""
    assert inference.ModelInfo(**old).size_bytes is None


# -- the commands -------------------------------------------------------------


@pytest.fixture
def keys(tmp_path, owner):
    private = tmp_path / "owner.key"
    private.write_bytes(_pem_private(owner, b"correct horse"))
    secret = tmp_path / "secret"
    secret.write_text("correct horse\n")
    public = tmp_path / "owner.pub"
    public.write_bytes(_pem_public(owner))
    return private, secret, public


@pytest.fixture
def signer(tmp_path, owner):
    """Arguments that give `sign` the owner's key with nothing to decrypt,
    for tests that are not about the passphrase."""
    plain = tmp_path / "owner.plain.key"
    plain.write_bytes(_pem_private(owner))
    return ["--key", str(plain), "--unencrypted-key"]


def run(capsys, *argv, env=None):
    code = models_cli.cli(list(argv), env or {})
    out = capsys.readouterr()
    return code, out.out, out.err


def test_sign_then_verify_round_trip_offline(tmp_path, capsys, keys):
    private, secret, public = keys
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    out = tmp_path / "manifest.json"
    code, stdout, _ = run(
        capsys, "sign", "--key", str(private), "--passphrase-file", str(secret),
        "--out", str(out), "--model", f"tiny.gguf={weights}",
        "--entry", f"qwen3:32b={OLLAMA_DIGEST}:{OLLAMA_SIZE}",
    )  # fmt: skip
    assert code == 0 and "signed 2 models" in stdout
    manifest = json.loads(out.read_text())
    assert {e["name"]: (e["sha256"], e["size"]) for e in manifest["models"]} == {
        "tiny.gguf": (SHA, len(WEIGHTS)),
        "qwen3:32b": (OLLAMA_DIGEST, OLLAMA_SIZE),
    }
    code, stdout, _ = run(
        capsys, "verify", "--key", str(public), "--manifest", str(out),
        "--model", f"tiny.gguf={weights}",
    )  # fmt: skip
    assert code == 0 and "manifest checks: 2 models" in stdout
    assert datetime.strptime(manifest["signed_at"], mm.TIME_FORMAT).replace(
        tzinfo=timezone.utc
    ) <= datetime.now(timezone.utc)


def test_verify_refuses_a_changed_file_a_missing_name_and_a_wrong_key(
    tmp_path, capsys, keys, other, signer
):
    _, _, public = keys
    weights = tmp_path / "tiny.gguf"
    weights.write_bytes(WEIGHTS)
    out = tmp_path / "manifest.json"
    run(capsys, "sign", *signer,
        "--out", str(out), "--model", f"tiny.gguf={weights}")  # fmt: skip
    weights.write_bytes(WEIGHTS + b"!")
    code, _, err = run(capsys, "verify", "--key", str(public), "--manifest", str(out),
                       "--model", f"tiny.gguf={weights}")  # fmt: skip
    assert code == 1 and "does not match" in err
    code, _, err = run(capsys, "verify", "--key", str(public), "--manifest", str(out),
                       "--model", f"nope={weights}")  # fmt: skip
    assert code == 1 and "not in the manifest" in err
    wrong = tmp_path / "wrong.pub"
    wrong.write_bytes(_pem_public(other))
    code, _, err = run(capsys, "verify", "--key", str(wrong), "--manifest", str(out))
    assert code == 1 and "wrong key" in err
    tampered = json.loads(out.read_text())
    tampered["models"][0]["size"] = 7
    out.write_text(json.dumps(tampered))
    code, _, err = run(capsys, "verify", "--key", str(public), "--manifest", str(out))
    assert code == 1 and "bad signature" in err


def test_sign_refuses_a_wrong_passphrase_a_repeated_name_and_no_entries(
    tmp_path, capsys, keys
):
    private, secret, _ = keys
    wrong = tmp_path / "wrong"
    wrong.write_text("nope\n")
    out = tmp_path / "m.json"
    entry = f"a={SHA}:1"
    base = ["sign", "--key", str(private), "--out", str(out)]
    code, _, err = run(capsys, *base, "--passphrase-file", str(wrong), "--entry", entry)
    assert code == 1 and "bad key" in err
    code, _, err = run(
        capsys,
        *base,
        "--passphrase-file",
        str(secret),
        "--entry",
        entry,
        "--entry",
        entry,
    )
    assert code == 1 and "duplicate" in err
    code, _, err = run(capsys, *base, "--passphrase-file", str(secret))
    assert code == 1 and "malformed" in err
    code, _, err = run(capsys, *base, "--passphrase-file", str(tmp_path / "none"),
                       "--entry", entry)  # fmt: skip
    assert code == 1 and "passphrase" in err
    assert not out.exists()


def test_sign_needs_a_passphrase_for_an_encrypted_key_when_there_is_no_terminal(
    tmp_path, capsys, keys, monkeypatch
):
    private, _, _ = keys
    monkeypatch.setattr(models_cli.sys.stdin, "isatty", lambda: False, raising=False)

    def no_prompt(prompt):
        raise AssertionError("asked for a passphrase with no terminal")

    monkeypatch.setattr(models_cli.getpass, "getpass", no_prompt)
    code, _, err = run(capsys, "sign", "--key", str(private), "--out",
                       str(tmp_path / "m.json"), "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and "passphrase" in err


def test_sign_asks_on_the_terminal_when_the_key_is_encrypted(
    tmp_path, capsys, keys, monkeypatch
):
    private, _, public = keys
    monkeypatch.setattr(models_cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(models_cli.getpass, "getpass", lambda prompt: "correct horse")
    out = tmp_path / "m.json"
    code, _, _ = run(capsys, "sign", "--key", str(private), "--out", str(out),
                     "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 0
    assert mm.verify_manifest(mm.read_manifest(out), mm.load_public_key(public))


@pytest.mark.parametrize(
    "entry",
    ["noequals", "=x:1", "a=", f"a={SHA}", f"a={SHA}:x", f"a={SHA}:-1", f"a={SHA}:١"],
)
def test_sign_refuses_a_malformed_entry(tmp_path, capsys, keys, entry, signer):
    code, _, err = run(capsys, "sign", *signer, "--out", str(tmp_path / "m.json"),
                       "--entry", entry)  # fmt: skip
    assert code == 1 and err.startswith("models:")


def test_digest_prints_sha256_and_size(tmp_path, capsys):
    weights = tmp_path / "w"
    weights.write_bytes(WEIGHTS)
    code, out, _ = run(capsys, "digest", str(weights))
    assert code == 0 and out == f"{SHA}:{len(WEIGHTS)}  {weights}\n"
    code, _, err = run(capsys, "digest", str(tmp_path / "none"))
    assert code == 1 and "unreadable" in err


def test_pin_puts_the_key_where_the_kernel_reads_it_and_never_replaces_one(
    tmp_path, capsys, keys, other
):
    _, _, public = keys
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    code, out, _ = run(capsys, "pin", "--key", str(public), env=env)
    target = tmp_path / "data" / "sovereign" / "models" / mm.KEY_FILE
    assert code == 0 and target.read_bytes() == public.read_bytes()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert str(target) in out
    second = tmp_path / "second.pub"
    second.write_bytes(_pem_public(other))
    code, _, err = run(capsys, "pin", "--key", str(second), env=env)
    assert code == 1 and "already pinned" in err
    assert target.read_bytes() == public.read_bytes()
    assert not [p for p in target.parent.iterdir() if p.name.endswith(".tmp")]


def test_pin_refuses_anything_that_is_not_a_public_key(tmp_path, capsys, keys):
    private, _, _ = keys
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    code, _, err = run(capsys, "pin", "--key", str(private), env=env)
    assert code == 1 and "bad key" in err
    assert not (tmp_path / "data").exists()


def test_pin_refuses_a_file_that_holds_a_private_key_after_the_public_one(
    tmp_path, capsys, owner
):
    both = tmp_path / "both.pem"
    both.write_bytes(_pem_public(owner) + _pem_private(owner))
    assert serialization.load_pem_public_key(both.read_bytes())  # the library takes it
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    code, _, err = run(capsys, "pin", "--key", str(both), env=env)
    assert code == 1 and "bad key" in err and "one PEM block" in err
    assert not (tmp_path / "data").exists()


def test_pin_writes_the_key_it_checked_and_not_the_bytes_of_the_file(
    tmp_path, capsys, owner, monkeypatch
):
    source = tmp_path / "owner.pub"
    source.write_bytes(b"a note before the key\n" + _pem_public(owner) + b"and after\n")
    reads = []
    real = mm._read_limited

    def read_once(path, what):
        reads.append(path)
        data = real(path, what)
        source.write_bytes(b"something else is here at a second read")
        return data

    monkeypatch.setattr(mm, "_read_limited", read_once)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    code, out, _ = run(capsys, "pin", "--key", str(source), env=env)
    target = tmp_path / "data" / "sovereign" / "models" / mm.KEY_FILE
    assert code == 0 and reads == [source]
    assert target.read_bytes() == _pem_public(owner)
    assert mm.key_fingerprint(owner.public_key())[:16] in out


def test_pin_makes_each_missing_directory_owner_only(tmp_path, capsys, keys):
    _, _, public = keys
    data = tmp_path / "a" / "data"
    before = os.umask(0)
    try:
        code, _, _ = run(capsys, "pin", "--key", str(public),
                         env={"NGARI_DATA_DIR": str(data)})  # fmt: skip
    finally:
        os.umask(before)
    assert code == 0
    for made in (data.parent, data, data / "sovereign", data / "sovereign" / "models"):
        assert stat.S_IMODE(made.stat().st_mode) == 0o700, made


def _owned_by_another(monkeypatch, directory):
    """Make os.fstat report another user as the owner of directory."""
    real = os.fstat
    inode = directory.stat().st_ino

    def fstat(fd):
        info = real(fd)
        if info.st_ino != inode:
            return info
        return types.SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1)

    monkeypatch.setattr(models_cli.os, "fstat", fstat)


@pytest.mark.parametrize(
    "problem",
    [
        "group may write",
        "others may write",
        "another owner",
        "a link",
        "a file",
        "a fifo",
    ],
)
def test_pin_refuses_a_models_directory_that_others_control(
    tmp_path, capsys, keys, monkeypatch, problem
):
    _, _, public = keys
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    models = tmp_path / "data" / "sovereign" / "models"
    models.parent.mkdir(parents=True)
    if problem == "a link":
        (tmp_path / "elsewhere").mkdir(mode=0o700)
        models.symlink_to(tmp_path / "elsewhere")
    elif problem == "a file":
        models.write_text("not a directory")
        models.chmod(0o600)
    elif problem == "a fifo":  # opening one as a file would wait for a writer
        os.mkfifo(models, 0o600)
    else:
        models.mkdir()
        models.chmod(
            {"group may write": 0o720, "others may write": 0o702}.get(problem, 0o700)
        )
    if problem == "another owner":
        _owned_by_another(monkeypatch, models)
    code, _, err = run(capsys, "pin", "--key", str(public), env=env)
    assert code == 1 and "(directory)" in err
    assert not os.path.lexists(models / mm.KEY_FILE)
    assert not (tmp_path / "elsewhere" / mm.KEY_FILE).exists()


@pytest.mark.parametrize("which", ["data", "sovereign"])
@pytest.mark.parametrize(
    "problem",
    ["group may write", "others may write", "another owner", "a link", "a file"],
)
def test_pin_refuses_a_data_or_sovereign_directory_that_others_control(
    tmp_path, capsys, keys, monkeypatch, which, problem
):
    _, _, public = keys
    data = tmp_path / "data"
    target = data if which == "data" else data / "sovereign"
    if problem == "a link":
        real = tmp_path / "elsewhere"
        real.mkdir(mode=0o700)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(real)
    elif problem == "a file":
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("not a directory")
        target.chmod(0o600)
    else:
        target.mkdir(parents=True)
        target.chmod(
            {"group may write": 0o720, "others may write": 0o702}.get(problem, 0o700)
        )
    if problem == "another owner":
        _owned_by_another(monkeypatch, target)
    code, _, err = run(capsys, "pin", "--key", str(public),
                       env={"NGARI_DATA_DIR": str(data)})  # fmt: skip
    assert code == 1 and "(directory)" in err and str(target) in err
    assert not list(tmp_path.rglob(mm.KEY_FILE))


def test_pin_does_not_follow_a_link_put_in_place_of_the_models_directory(
    tmp_path, capsys, keys, monkeypatch
):
    _, _, public = keys
    models = tmp_path / "data" / "sovereign" / "models"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    real = os.open

    def swap(path, flags, *args, **kwargs):
        if path == "models" and models.is_dir() and not models.is_symlink():
            models.rmdir()
            models.symlink_to(elsewhere)
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(models_cli.os, "open", swap)
    code, _, err = run(capsys, "pin", "--key", str(public),
                       env={"NGARI_DATA_DIR": str(tmp_path / "data")})  # fmt: skip
    assert code == 1 and "(directory)" in err
    assert models.is_symlink() and list(elsewhere.iterdir()) == []


@pytest.mark.parametrize("swapped", ["data", "sovereign"])
def test_pin_does_not_follow_a_link_swapped_in_above_the_models_directory(
    tmp_path, capsys, keys, monkeypatch, swapped
):
    _, _, public = keys
    data = tmp_path / "data"
    (data / "sovereign").mkdir(parents=True, mode=0o700)
    data.chmod(0o700)
    target = data if swapped == "data" else data / "sovereign"
    theirs = tmp_path / "theirs"
    (theirs / "sovereign" / "models").mkdir(parents=True, mode=0o700)
    (theirs / "models").mkdir(mode=0o700)
    real = os.open

    def swap(path, flags, *args, **kwargs):
        # The checked directory is open; before the next one is looked up
        # inside it, a link takes its place.
        below = "sovereign" if swapped == "data" else "models"
        if path == below and not target.is_symlink():
            target.rename(tmp_path / "checked")
            target.symlink_to(theirs)
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(models_cli.os, "open", swap)
    code, _, _ = run(capsys, "pin", "--key", str(public),
                     env={"NGARI_DATA_DIR": str(data)})  # fmt: skip
    assert code == 0 and target.is_symlink()
    assert not list(theirs.rglob(mm.KEY_FILE))
    assert len(list((tmp_path / "checked").rglob(mm.KEY_FILE))) == 1


@pytest.mark.parametrize("made", ["data", "sovereign", "models"])
def test_pin_checks_a_directory_it_made_itself(
    tmp_path, capsys, keys, monkeypatch, made
):
    _, _, public = keys
    data = tmp_path / "data"
    real = os.mkdir

    def mkdir(path, mode=0o777, **kwargs):
        real(path, mode, **kwargs)
        if Path(path).name == made:  # as if another took its place
            where = {"data": data, "sovereign": data / "sovereign"}.get(
                made, data / "sovereign" / "models"
            )
            where.chmod(0o777)

    monkeypatch.setattr(models_cli.os, "mkdir", mkdir)
    code, _, err = run(capsys, "pin", "--key", str(public),
                       env={"NGARI_DATA_DIR": str(data)})  # fmt: skip
    assert code == 1 and "(directory)" in err
    assert not list(tmp_path.rglob(mm.KEY_FILE))


def test_a_directory_that_cannot_be_synced_is_reported_as_not_synced(
    tmp_path, capsys, keys, signer, monkeypatch
):
    _, _, public = keys
    real = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real(fd)

    monkeypatch.setattr(models_cli.os, "fsync", fsync)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    code, out, err = run(capsys, "pin", "--key", str(public), env=env)
    assert code == 1 and "(not synced)" in err and "is in place" in err
    assert "pinned key" not in out and str(tmp_path) not in err
    assert (tmp_path / "data" / "sovereign" / "models" / mm.KEY_FILE).is_file()
    # The key is there, so a second run pins nothing; it syncs the directory
    # and fails the same way while that cannot be done.
    code, _, err = run(capsys, "pin", "--key", str(public), env=env)
    assert code == 1 and "(not synced)" in err and "already pinned" not in err
    synced = []

    def counted(fd):
        synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        return real(fd)

    monkeypatch.setattr(models_cli.os, "fsync", counted)
    code, _, err = run(capsys, "pin", "--key", str(public), env=env)
    assert code == 1 and "already pinned" in err and "(not synced)" not in err
    assert synced == [False, True]  # the temporary file, then the directory
    assert str(tmp_path) not in err and "signer.pem from sovereign/models" in err
    monkeypatch.setattr(models_cli.os, "fsync", fsync)
    code, _, err = run(capsys, "sign", *signer, "--out", str(tmp_path / "m.json"),
                       "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and "(not synced)" in err
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_a_temporary_file_left_beside_a_pinned_key_is_reported(
    tmp_path, capsys, keys, monkeypatch
):
    _, _, public = keys

    def unlink(*args, **kwargs):
        raise OSError(errno.EROFS, os.strerror(errno.EROFS))

    monkeypatch.setattr(models_cli.os, "unlink", unlink)
    synced = []
    real = os.fsync
    monkeypatch.setattr(
        models_cli.os, "fsync", lambda fd: synced.append(fd) or real(fd)
    )
    code, out, err = run(capsys, "pin", "--key", str(public),
                         env={"NGARI_DATA_DIR": str(tmp_path / "data")})  # fmt: skip
    models = tmp_path / "data" / "sovereign" / "models"
    [left] = [p.name for p in models.iterdir() if p.name != mm.KEY_FILE]
    assert code == 1 and "(temporary file)" in err and left in err
    assert os.strerror(errno.EROFS) in err and "pinned key" not in out
    assert (models / mm.KEY_FILE).is_file()
    assert len(synced) == 2  # the directory is synced before the report


def test_pin_opens_a_directory_another_process_made_first(
    tmp_path, capsys, keys, monkeypatch
):
    _, _, public = keys
    real = os.mkdir
    lost = []

    def mkdir(path, mode=0o777, **kwargs):
        real(path, mode, **kwargs)
        if Path(path).name in ("sovereign", "models"):
            lost.append(path)
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST))

    monkeypatch.setattr(models_cli.os, "mkdir", mkdir)
    code, _, err = run(capsys, "pin", "--key", str(public),
                       env={"NGARI_DATA_DIR": str(tmp_path / "data")})  # fmt: skip
    assert code == 0, err
    assert lost == ["sovereign", "models"]
    assert (tmp_path / "data" / "sovereign" / "models" / mm.KEY_FILE).is_file()


def test_a_cleanup_that_fails_does_not_hide_the_error_that_came_first(
    tmp_path, capsys, signer, monkeypatch
):
    def replace(*args, **kwargs):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    def unlink(*args, **kwargs):
        raise OSError(errno.EROFS, os.strerror(errno.EROFS))

    monkeypatch.setattr(models_cli.os, "replace", replace)
    monkeypatch.setattr(models_cli.os, "unlink", unlink)
    code, _, err = run(capsys, "sign", *signer, "--out", str(tmp_path / "m.json"),
                       "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and os.strerror(errno.EIO) in err
    assert os.strerror(errno.EROFS) not in err


def test_pin_writes_into_the_directory_it_checked(tmp_path, capsys, keys, monkeypatch):
    _, _, public = keys
    models = tmp_path / "data" / "sovereign" / "models"
    moved = tmp_path / "data" / "sovereign" / "checked"
    real = models_cli._write

    def swap(path, data, **kwargs):
        models.rename(moved)
        models.mkdir()
        return real(path, data, **kwargs)

    monkeypatch.setattr(models_cli, "_write", swap)
    code, _, _ = run(capsys, "pin", "--key", str(public),
                     env={"NGARI_DATA_DIR": str(tmp_path / "data")})  # fmt: skip
    assert code == 0
    assert [p.name for p in moved.iterdir()] == [mm.KEY_FILE]
    assert stat.S_IMODE((moved / mm.KEY_FILE).stat().st_mode) == 0o600
    assert list(models.iterdir()) == []


def _open_descriptors() -> int:
    return len(os.listdir("/proc/self/fd"))


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
def test_the_commands_leave_no_directory_open(tmp_path, capsys, keys, signer):
    _, _, public = keys
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    models = tmp_path / "data" / "sovereign" / "models"
    before = _open_descriptors()
    assert run(capsys, "pin", "--key", str(public), env=env)[0] == 0
    assert run(capsys, "pin", "--key", str(public), env=env)[0] == 1  # one is there
    (models / mm.KEY_FILE).unlink()
    models.chmod(0o770)
    assert run(capsys, "pin", "--key", str(public), env=env)[0] == 1
    code, _, _ = run(capsys, "sign", *signer, "--out", str(tmp_path / "m.json"),
                     "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 0
    assert _open_descriptors() == before


def test_a_write_that_fails_leaves_no_temporary_file(
    tmp_path, capsys, keys, monkeypatch, signer
):
    out = tmp_path / "out" / "m.json"
    out.parent.mkdir()

    def fails(*args, **kwargs):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(models_cli.os, "replace", fails)
    code, _, err = run(capsys, "sign", *signer, "--out", str(out), "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and err.startswith("models:")
    assert list(out.parent.iterdir()) == []


def test_sign_does_not_wait_on_an_output_directory_that_is_a_fifo(
    tmp_path, capsys, keys, signer
):
    os.mkfifo(tmp_path / "pipe")
    code, _, err = run(capsys, "sign", *signer, "--out", str(tmp_path / "pipe" / "m.json"),
                       "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and err.startswith("models:")


def test_pin_accepts_an_owner_only_directory_that_is_already_there(
    tmp_path, capsys, keys
):
    _, _, public = keys
    models = tmp_path / "data" / "sovereign" / "models"
    models.mkdir(parents=True)
    for mode in (0o755, 0o700):
        for part in (models, models.parent, models.parent.parent):
            part.chmod(mode)
        (models / mm.KEY_FILE).unlink(missing_ok=True)
        code, _, _ = run(capsys, "pin", "--key", str(public),
                         env={"NGARI_DATA_DIR": str(tmp_path / "data")})  # fmt: skip
        assert code == 0 and (models / mm.KEY_FILE).is_file()


def test_sign_takes_an_unencrypted_key_only_when_told_to(tmp_path, capsys, owner):
    plain = tmp_path / "plain.key"
    plain.write_bytes(_pem_private(owner))
    out = tmp_path / "m.json"
    base = ["sign", "--key", str(plain), "--out", str(out), "--entry", f"a={SHA}:1"]
    code, _, err = run(capsys, *base)
    assert code == 1 and "unencrypted key" in err and "--unencrypted-key" in err
    assert not out.exists()
    code, _, _ = run(capsys, *base, "--unencrypted-key")
    assert code == 0
    assert mm.verify_manifest(mm.read_manifest(out), owner.public_key())


def test_sign_refuses_a_key_under_the_legacy_pem_encryption(tmp_path, capsys, owner):
    legacy = tmp_path / "legacy.key"
    legacy.write_bytes(
        owner.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.BestAvailableEncryption(b"correct horse"),
        )
    )
    secret = tmp_path / "secret"
    secret.write_text("correct horse\n")
    out = tmp_path / "m.json"
    code, _, err = run(capsys, "sign", "--key", str(legacy), "--passphrase-file",
                       str(secret), "--out", str(out), "--unencrypted-key",
                       "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and "key encryption" in err
    assert not out.exists()


def test_status_reports_whether_checking_is_on(tmp_path, capsys, keys):
    _, _, public = keys
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    _, out, _ = run(capsys, "status", env=env)
    assert json.loads(out)["enforced"] is False
    run(capsys, "pin", "--key", str(public), env=env)
    _, out, _ = run(capsys, "status", env=env)
    assert json.loads(out)["enforced"] is True


def test_a_pinned_key_and_a_signed_manifest_from_the_commands_gate_a_model(
    tmp_path, capsys, keys, engines, monkeypatch, recorded, signer
):
    _, _, public = keys
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    run(
        capsys,
        "pin",
        "--key",
        str(public),
        env={"NGARI_DATA_DIR": str(tmp_path / "data")},
    )
    models = tmp_path / "data" / "sovereign" / "models"
    code, _, _ = run(capsys, "sign", *signer, "--out", str(models / mm.MANIFEST_FILE),
                     "--entry", f"qwen3:32b={OLLAMA_DIGEST}:{OLLAMA_SIZE}")  # fmt: skip
    assert code == 0
    m = manager(recorded)
    assert m.generate("qwen3:32b", "hi") == "from ollama"
    with pytest.raises(mm.ModelRefused):
        m.generate("llama3:latest", "hi")


def test_sign_replaces_an_older_manifest_whole(
    tmp_path, capsys, keys, monkeypatch, signer
):
    out = tmp_path / "m.json"
    out.write_text("old")
    synced = []
    real = os.fsync
    monkeypatch.setattr(
        models_cli.os, "fsync", lambda fd: synced.append(fd) or real(fd)
    )
    code, _, _ = run(capsys, "sign", *signer, "--out", str(out), "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 0 and json.loads(out.read_text())["version"] == 1
    assert len(synced) == 2  # the file, then its directory
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_a_command_that_cannot_write_says_so(tmp_path, capsys, keys, signer):
    code, _, err = run(capsys, "sign", *signer, "--out", str(tmp_path / "no" / "m.json"),
                       "--entry", f"a={SHA}:1")  # fmt: skip
    assert code == 1 and err.startswith("models:")


def test_the_manifest_the_kernel_reads_is_not_changed_by_a_copy_of_the_check(owner):
    manifest = mm.sign_manifest(owner, ENTRIES)
    before = copy.deepcopy(manifest)
    mm.verify_manifest(manifest, owner.public_key())
    assert manifest == before


# -- the page ---------------------------------------------------------------------

DOC = (ROOT / "docs" / "MODEL_SIGNING.md").read_text()


def test_the_page_lists_exactly_the_reasons_the_code_gives():
    table = DOC.split("## What a refusal looks like", 1)[1].split("\n## ", 1)[0]
    documented = set(re.findall(r"^\| `([^`]+)` \|", table, re.MULTILINE))
    assert documented == mm.REFUSAL_REASONS
    given = set()
    for path in (ROOT / "core" / "kernel" / "inference").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            # A reason held in a variable comes from _MANIFEST_REASONS.
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "id", None) == "ModelRefused"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
            ):
                given.add(node.args[1].value)
    assert given <= mm.REFUSAL_REASONS
    assert set(mm._MANIFEST_REASONS.values()) <= mm.REFUSAL_REASONS
    assert {"wrong key", "bad signature"} <= mm.REFUSAL_REASONS


def test_the_page_states_the_settings_and_limits_the_code_has():
    text = " ".join(DOC.split())
    assert mm.REQUIRE_ENV in DOC
    assert mm.MANIFEST_LABEL.decode() in DOC
    assert f"{mm.MAX_MODELS}" in DOC and "1 MiB" in DOC and mm.MAX_BYTES == 1024 * 1024
    assert f"`sovereign/{mm.MODELS_DIR}/{mm.MANIFEST_FILE}`" in DOC
    assert f"`sovereign/{mm.MODELS_DIR}/{mm.KEY_FILE}`" in DOC
    assert "1 to 128 letters" in DOC and mm.name_problem("x" * 129)
    assert not mm.name_problem("x" * 128)
    assert "mode 0600" in DOC
    assert "model_refused" in DOC and "`reason`" in DOC and "`engine`" in DOC
    assert "never loads, pulls or creates a model" in text
    assert "A refused model is not tried on another engine" in text
    for command in ("digest", "sign", "verify", "pin", "status"):
        assert f"ns-bos models {command}" in DOC
        with pytest.raises(SystemExit) as exit_:
            models_cli.cli([command, "--help"])
        assert exit_.value.code == 0


def test_the_page_states_when_checking_stays_on_and_what_is_recorded():
    text = " ".join(DOC.split())
    assert "Set `NGARI_REQUIRE_SIGNED_MODELS=1` in production." in text
    assert "a manager started after the key file is removed checks nothing" in text
    assert "checking stays on for the life of that manager" in text
    assert "`model_key_missing`, the resource `signer.pem`" in text
    assert "`reason`: `key missing`" in text and mm.KEY_FILE == "signer.pem"
    assert "Every refusal is logged as a warning: `Model refused:`" in text
    assert "That line is the default record of a refusal." in text
    assert "reaches the audit log when the manager comes from" in text
    assert "`NSBOSKernel.inference_manager()`" in text
    assert "With no hook, no audit entry is written." in text
    assert "counts as pinned and unusable" in text
    assert "changed in the last two seconds" in text and mm.SETTLE_NS == 2 * 10**9
    assert "A registered path may be a symbolic link; the kernel follows it." in text
    assert "Name the engine for such a model." in text
    assert "`--unencrypted-key`" in text and "one `PUBLIC KEY` block" in text
    assert "with mode 0700" in text
    assert "each time it would use a kept hash" in text
    assert "reads that file again at every selection until the clock passes" in text
    assert "This is deliberate" in text
    assert "`pin` needs `NGARI_DATA_DIR` set to the resolved path" in text
    assert "a bind mount works" in text
    assert "root cannot pin into a directory a service user owns" in text
    assert "`sign` does not check the directories of `--out`" in text
    assert "then `sovereign` inside it and `models` inside that" in text
    assert "exits 1 (`not synced`)" in text
    assert "a later `pin` syncs the directory before it answers" in text
    assert "(`temporary file`)" in text
    assert "The clock is read before the file is read" in text
    assert "a modification time that a copy preserved" in text
    assert "logged once for each file, as a warning with no path" in text
    assert "shared writable memory mapping" in text
    assert "or `-` for a name a manifest could not list" in text
    assert "the data directory, `sovereign` or `sovereign/models` is a link" in text
    assert "writes the key through the open `models` directory" in text
    assert "any block with PEM header lines" in text
    audit = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
    assert "`model_key_missing`" in audit
    assert "`NSBOSKernel.inference_manager()`" in audit
    assert "A manager built with no hook logs a refusal" in audit
    # Only the kernel's own factory builds the manager with a hook.
    builders = [
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "core").rglob("*.py")
        if "InferenceEngineManager(audit=self._audit" in path.read_text()
    ]
    assert builders == ["core/kernel/__init__.py"]
    changelog = " ".join((ROOT / "CHANGELOG.md").read_text().split())
    assert "a manager built with no hook writes no audit entry" in changelog
    assert "`NSBOSKernel.inference_manager()`" in changelog


def test_the_fips_page_states_what_key_encryption_sign_accepts():
    fips = " ".join((ROOT / "docs" / "FIPS.md").read_text().split())
    assert (
        "PKCS #8 PBES2 with PBKDF2 over HMAC with SHA-256, SHA-384 or SHA-512" in fips
    )
    assert "AES-256-CBC" in fips and "`--unencrypted-key`" in fips
    assert "sets the strength: 128 bits" in fips
    assert "128 bits of strength" in " ".join(DOC.split())
    with pytest.raises(SystemExit):
        models_cli.cli(["sign", "--no-such-option"])
    assert "600,000 to 5,000,000 rounds and a salt of 16 bytes or more" in fips
    assert "600,000 to 5,000,000 rounds" in " ".join(DOC.split())


def test_the_page_is_listed_in_the_readme_and_the_changelog_names_it():
    assert _has_doc_row((ROOT / "README.md").read_text(), "docs/MODEL_SIGNING.md")
    assert "docs/MODEL_SIGNING.md" in (ROOT / "CHANGELOG.md").read_text()
    assert "`model_refused`" in (ROOT / "docs" / "AUDIT_LOG.md").read_text()


# -- a file that cannot be read once it is open --------------------------------------------


def _reading_fails(monkeypatch):
    """Every read through a file object made by the manifest module fails."""

    class Broken:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(mm.os, "fdopen", lambda *a, **k: Broken())


def test_a_file_that_stops_being_regular_once_open_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    path.write_text("{}")
    _fstat_as(
        monkeypatch,
        path,
        lambda n, seen: setattr(seen, "st_mode", stat.S_IFIFO | 0o600),
    )
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest(path)
    assert (err.value.reason, str(err.value)) == (
        "unreadable",
        f"{path} is not a regular file",
    )


def test_a_manifest_that_fails_while_it_is_read_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    path.write_text("{}")
    _reading_fails(monkeypatch)
    with pytest.raises(mm.ModelManifestError) as err:
        mm.read_manifest(path)
    assert (err.value.reason, str(err.value)) == (
        "unreadable",
        f"{path} cannot be read (Input/output error)",
    )


def test_a_private_key_that_is_not_an_ec_key_is_refused(tmp_path):
    path = tmp_path / "rsa.pem"
    path.write_bytes(
        rsa.generate_private_key(65537, 2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(mm.ModelManifestError) as err:
        mm.load_private_key(path, None, allow_unencrypted=True)
    assert (err.value.reason, str(err.value)) == (
        "bad key",
        f"{path} is not an EC private key on P-256, P-384 or P-521",
    )


def test_a_model_that_fails_while_it_is_hashed_is_refused_and_not_kept(
    tmp_path, monkeypatch
):
    path = tmp_path / "w.bin"
    path.write_bytes(WEIGHTS)

    def failing(fd):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    with monkeypatch.context() as patch:
        patch.setattr(mm, "_hash_descriptor", failing)
        with pytest.raises(mm.ModelManifestError) as err:
            mm.file_digest(path)
        assert (err.value.reason, str(err.value)) == (
            "unreadable",
            f"{path} cannot be read (Input/output error)",
        )
        policy = mm.ModelPolicy(clock=later)
        with pytest.raises(mm.ModelRefused) as refused:
            policy.hash_file(path)
        assert (refused.value.reason, str(refused.value)) == (
            "unreadable",
            "the model file cannot be read",
        )
    assert policy.hash_file(path) == (SHA, len(WEIGHTS))


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (PermissionError(errno.EACCES, "Permission denied"), "Permission denied"),
        (OSError("no code"), "OSError"),
    ],
)
def test_an_os_error_a_command_does_not_name_is_reported_and_writes_nothing(
    tmp_path, capsys, keys, monkeypatch, error, shown
):
    _, _, public = keys

    def mkdir(path, *args, **kwargs):
        raise error

    monkeypatch.setattr(models_cli.os, "mkdir", mkdir)
    data = tmp_path / "missing" / "data"
    code, out, err = run(
        capsys, "pin", "--key", str(public), env={"NGARI_DATA_DIR": str(data)}
    )
    assert (code, out, err) == (1, "", f"models: {shown}\n")
    assert not (tmp_path / "missing").exists()
