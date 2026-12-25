"""Where keys, IVs, salts and nonces come from (docs/FIPS.md, item 3): the
operating system outside FIPS mode, OpenSSL's generator with NGARI_FIPS=1,
and never the one in place of the other. The Fernet token the kernel builds
in FIPS mode is the library's own format, byte for byte."""

import base64
import json
import os
import ssl

import pytest
from cryptography.fernet import Fernet, InvalidToken

from core.kernel.data_plane import SovereignDataPlane, fips, recovery, rng
from core.kernel.data_plane.state import StateCipher

GOOD = {"openssl": "OpenSSL 3.5.7", "fips_property": True, "approved_works": True,
        "unapproved_refused": True}  # fmt: skip


class Source:
    """A stand-in generator that hands out bytes no other draw repeats and
    remembers each draw."""

    def __init__(self, fill: int):
        self.fill, self.draws = fill, []

    def __call__(self, count: int) -> bytes:
        data = bytes([self.fill, len(self.draws) % 256]) * count
        self.draws.append(data[:count])
        return data[:count]


@pytest.fixture
def sources(monkeypatch):
    """(operating system, OpenSSL): the two generators, replaced."""
    system, openssl = Source(0xA0), Source(0xB0)
    monkeypatch.setattr(rng, "_system", system)
    monkeypatch.setattr(rng, "_openssl", openssl)
    return system, openssl


@pytest.fixture
def fips_mode(monkeypatch):
    """NGARI_FIPS=1 on a machine whose libraries report as FIPS-only."""
    monkeypatch.setattr(fips, "_hashlib_state", lambda: dict(GOOD))
    monkeypatch.setattr(fips, "_cryptography_state", lambda: dict(GOOD))
    monkeypatch.setenv(rng.FIPS_ENV, "1")


def _iv(token: bytes | str) -> bytes:
    return base64.urlsafe_b64decode(token)[9:25]


# -- the token -------------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 1000, 65537])
def test_a_token_built_here_is_the_librarys_byte_for_byte(size):
    key, data, iv = Fernet.generate_key(), os.urandom(size), os.urandom(16)
    for now in (0, 1, 1_795_000_000, 2**40):
        built = rng.fernet_token(key, data, now, iv)
        assert built == Fernet(key)._encrypt_from_parts(data, now, iv)
    assert Fernet(key).decrypt(built) == data
    assert _iv(built) == iv


def test_a_token_built_here_is_refused_under_another_key_or_when_changed():
    key, iv = Fernet.generate_key(), os.urandom(16)
    token = rng.fernet_token(key, b"record", 1_795_000_000, iv)
    with pytest.raises(InvalidToken):
        Fernet(Fernet.generate_key()).decrypt(token)
    raw = bytearray(base64.urlsafe_b64decode(token))
    raw[30] ^= 1
    with pytest.raises(InvalidToken):
        Fernet(key).decrypt(base64.urlsafe_b64encode(bytes(raw)))


@pytest.mark.parametrize(
    ("key", "iv"),
    [
        (base64.urlsafe_b64encode(b"k" * 31), b"i" * 16),
        (base64.urlsafe_b64encode(b"k" * 33), b"i" * 16),
        (base64.urlsafe_b64encode(b"k" * 32), b"i" * 15),
        (base64.urlsafe_b64encode(b"k" * 32), b"i" * 17),
    ],
)
def test_a_key_or_an_iv_of_the_wrong_length_is_refused(key, iv):
    with pytest.raises(ValueError, match="a Fernet key is 32 bytes and its IV 16"):
        rng.fernet_token(key, b"data", 0, iv)


# -- which generator -------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "0", "false", "no", "off", " OFF "])
def test_outside_fips_mode_values_come_from_the_operating_system(
    sources, monkeypatch, value
):
    system, openssl = sources
    if value is None:
        monkeypatch.delenv(rng.FIPS_ENV, raising=False)
    else:
        monkeypatch.setenv(rng.FIPS_ENV, value)
    assert rng.random_bytes(8) == system.draws[-1] and len(system.draws[-1]) == 8
    assert rng.random_hex(4) == system.draws[-1].hex()
    assert base64.urlsafe_b64decode(rng.fernet_key()) == system.draws[-1]
    assert openssl.draws == []


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "maybe"])
def test_in_fips_mode_values_come_from_openssl(sources, monkeypatch, value):
    system, openssl = sources
    monkeypatch.setenv(rng.FIPS_ENV, value)
    assert rng.random_bytes(8) == openssl.draws[-1] and len(openssl.draws[-1]) == 8
    assert rng.random_hex(4) == openssl.draws[-1].hex()
    key = rng.fernet_key()
    assert base64.urlsafe_b64decode(key) == openssl.draws[-1] and len(key) == 44
    token = rng.fernet_encrypt(key, b"record")
    assert _iv(token) == openssl.draws[-1] and len(openssl.draws[-1]) == 16
    assert Fernet(key).decrypt(token) == b"record"
    assert system.draws == []


def test_the_mapping_given_decides_not_the_process_environment(sources, monkeypatch):
    system, openssl = sources
    monkeypatch.setenv(rng.FIPS_ENV, "1")
    rng.random_bytes(4, {})
    rng.fernet_encrypt(Fernet.generate_key(), b"x", {})
    assert (len(system.draws), openssl.draws) == (1, [])  # the library drew the IV
    monkeypatch.delenv(rng.FIPS_ENV)
    rng.random_bytes(4, {rng.FIPS_ENV: "1"})
    assert len(openssl.draws) == 1


def test_a_generator_that_fails_in_fips_mode_is_an_error_not_a_fallback(
    sources, monkeypatch
):
    system, _openssl = sources
    monkeypatch.setenv(rng.FIPS_ENV, "1")

    def fails(count):
        raise ssl.SSLError("the generator is not seeded")

    monkeypatch.setattr(rng, "_openssl", fails)
    with pytest.raises(rng.RandomSourceError, match="failed in FIPS mode"):
        rng.random_bytes(16)
    with pytest.raises(rng.RandomSourceError):
        rng.fernet_key()
    monkeypatch.setattr(rng, "_openssl", lambda count: b"short")
    with pytest.raises(rng.RandomSourceError, match="too few bytes"):
        rng.random_bytes(16)
    assert system.draws == []


def test_the_real_generators_give_what_is_asked_for():
    assert len(rng._system(24)) == len(rng._openssl(24)) == 24
    assert rng._system(24) != rng._system(24) and rng._openssl(24) != rng._openssl(24)
    assert fips.requested is rng.requested and fips.FIPS_ENV == "NGARI_FIPS"


# -- every value the kernel draws ------------------------------------------------------


def test_in_fips_mode_the_master_key_and_every_iv_come_from_openssl(
    sources, fips_mode, tmp_path
):
    system, openssl = sources
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    key = (tmp_path / "sovereign" / "keys" / "master.key").read_bytes()
    assert base64.urlsafe_b64decode(key) == openssl.draws[0]
    plane.store_encrypted("k", {"v": 1})
    token = (tmp_path / "sovereign" / "encrypted" / "k.enc").read_bytes()
    assert _iv(token) in openssl.draws
    assert plane.retrieve_decrypted("k") == {"v": 1}
    sealed = plane.state_cipher.encrypt(b"agent state")
    assert _iv(sealed) == openssl.draws[-1]
    assert plane.state_cipher.decrypt(sealed) == b"agent state"
    assert system.draws == []


def test_in_fips_mode_the_recovery_salt_and_iv_come_from_openssl(sources, fips_mode):
    system, openssl = sources
    master = Fernet.generate_key()
    bundle = json.loads(recovery.wrap(master, b"a passphrase of some length"))
    assert base64.b64decode(bundle["salt"]) == openssl.draws[0]
    assert _iv(bundle["token"]) == openssl.draws[1]
    assert (
        recovery.unwrap(json.dumps(bundle).encode(), b"a passphrase of some length")
        == master
    )
    assert system.draws == []


def test_outside_fips_mode_openssl_is_not_asked(sources, tmp_path, monkeypatch):
    system, openssl = sources
    monkeypatch.delenv(rng.FIPS_ENV, raising=False)
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    plane.store_encrypted("k", {"v": 1})
    assert plane.retrieve_decrypted("k") == {"v": 1}
    StateCipher(Fernet.generate_key()).encrypt(b"x")
    recovery.wrap(Fernet.generate_key(), b"a passphrase of some length")
    key = (tmp_path / "sovereign" / "keys" / "master.key").read_bytes()
    assert base64.urlsafe_b64decode(key) == system.draws[0]
    assert openssl.draws == []


def test_a_new_tpm_key_comes_from_the_same_source(sources, monkeypatch, tmp_path):
    from core.kernel.data_plane.tpm import TPMKeyProvider

    _system, openssl = sources
    monkeypatch.setenv(rng.FIPS_ENV, "1")
    provider = object.__new__(TPMKeyProvider)
    sealed = []
    provider.store_holds = None  # nothing to ask: no data plane
    provider.keys_dir = tmp_path  # an empty keys directory
    provider.seal = lambda key, pcrs=None: (sealed.append(key) or key, True)
    assert base64.urlsafe_b64decode(provider._provision()) == openssl.draws[-1]
    assert sealed and len(openssl.draws[-1]) == 32


def test_in_fips_mode_a_cards_challenge_and_signature_nonces_come_from_openssl(
    sources, fips_mode, soft_card, tmp_path, monkeypatch
):
    from cryptography.hazmat.primitives import hashes

    from core.kernel.data_plane import agents_cli
    from core.kernel.data_plane.operator_auth import identity_bytes

    system, openssl = sources
    store = tmp_path / "data" / "sovereign"
    (store / "operators").mkdir(parents=True)
    cert = soft_card.issue()
    (store / "operators" / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (store / "operators" / "jdoe.json").write_bytes(
        identity_bytes("jdoe", "Jane Doe", fp)
    )
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token, rng.FIPS_ENV: "1",
    }  # fmt: skip
    (tmp_path / "pin").write_text("123456")
    (tmp_path / "pin").chmod(0o600)
    argv = ["sponsor", "CEO", "--type", "core", "--pin-file", str(tmp_path / "pin")]
    assert agents_cli.cli(argv, env) == 0
    manifest = json.loads((store / "agents" / "CEO.json").read_text())
    assert bytes.fromhex(manifest["nonce"]) in openssl.draws
    assert len(manifest["nonce"]) == 32 and system.draws == []


def test_in_fips_mode_every_card_path_draws_from_openssl(
    sources, fips_mode, soft_card, tmp_path
):
    from cryptography.hazmat.primitives import hashes

    from core.kernel.data_plane.operator_auth import CardAuthenticator, identity_bytes

    system, openssl = sources
    store = tmp_path / "sovereign"
    (store / "operators").mkdir(parents=True)
    cert = soft_card.issue()
    (store / "operators" / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (store / "operators" / "jdoe.json").write_bytes(
        identity_bytes("jdoe", "Jane Doe", fp)
    )
    card = CardAuthenticator(
        store / "operators", module=soft_card.module, token=soft_card.token
    )

    def drawn(call) -> list[int]:
        before = len(openssl.draws)
        call()
        return [len(draw) for draw in openssl.draws[before:]]

    # The gate's challenge and the card check's: 32 bytes each.
    assert drawn(lambda: card.authenticate("keys restore", store, b"123456")) == [32]
    assert drawn(lambda: card.check(store, b"123456")) == [32]
    # An electronic signature's nonce: 16 bytes, shown as hex.
    signed = {}
    assert drawn(
        lambda: signed.update(card.esign("ab" * 32, "approved", b"123456"))
    ) == [16]
    assert bytes.fromhex(signed["nonce"]) == openssl.draws[-1]
    assert system.draws == []
