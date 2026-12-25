"""The AES-256-GCM record format and the cipher that reads both kinds of
record (core/kernel/data_plane/record_cipher.py): a record names its key,
its tag covers its name and its header, and a Fernet record is still read
for as long as its key is kept."""

import base64

import pytest
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.kernel.data_plane import record_cipher
from core.kernel.data_plane.record_cipher import RecordCipher, RecordKey

KEY = bytes(range(32))
KEY_ID = "ab" * 16


def _aes(secret=KEY, key_id=KEY_ID) -> RecordKey:
    return RecordKey(secret, key_id, "aes-256-gcm")


def test_what_a_record_holds_and_how():
    blob = record_cipher.seal(KEY, KEY_ID, "orders", b"plaintext")
    assert blob[:4] == b"NGA1" and blob[4:20] == bytes.fromhex(KEY_ID)
    nonce, body = blob[20:32], blob[32:]
    assert len(nonce) == 12 and len(body) == len(b"plaintext") + 16
    assert record_cipher.HEADER_BYTES == 32 and len(blob) == 32 + 9 + 16
    # AES-256-GCM, with the label, the header and the name under the tag.
    aad = b"ngari-record-v1\0" + blob[:20] + b"\0" + b"orders"
    assert AESGCM(KEY).decrypt(nonce, body, aad) == b"plaintext"
    assert record_cipher.unseal(KEY, "orders", blob) == b"plaintext"
    assert record_cipher.key_id_of(blob) == KEY_ID
    assert b"plaintext" not in blob and KEY not in blob


def test_each_record_gets_a_nonce_of_its_own():
    blobs = {record_cipher.seal(KEY, KEY_ID, "orders", b"same") for _ in range(50)}
    assert len(blobs) == 50 and len({b[20:32] for b in blobs}) == 50


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b[:40] + bytes([b[40] ^ 1]) + b[41:],  # the ciphertext
        lambda b: b[:-1] + bytes([b[-1] ^ 1]),  # the tag
        lambda b: b[:25] + bytes([b[25] ^ 1]) + b[26:],  # the nonce
        lambda b: b[:10] + bytes([b[10] ^ 1]) + b[11:],  # the key id
        lambda b: b[:-1],  # cut short
        lambda b: b + b"\0",
    ],
    ids=["ciphertext", "tag", "nonce", "key id", "cut short", "one byte more"],
)
def test_a_record_changed_in_any_part_does_not_open(change):
    blob = record_cipher.seal(KEY, KEY_ID, "orders", b"a record of some length")
    with pytest.raises(InvalidToken):
        record_cipher.unseal(KEY, "orders", change(blob))


def test_a_record_does_not_open_under_another_name_or_another_key():
    blob = record_cipher.seal(KEY, KEY_ID, "orders", b"plaintext")
    for name in ("orders2", "Orders", "", "orders\0"):
        with pytest.raises(InvalidToken):
            record_cipher.unseal(KEY, name, blob)
    with pytest.raises(InvalidToken):
        record_cipher.unseal(bytes(32), "orders", blob)
    assert record_cipher.unseal(KEY, "orders", blob) == b"plaintext"
    # A name that is not ASCII is bound as its UTF-8 bytes.
    blob = record_cipher.seal(KEY, KEY_ID, "bestellungen-ä", b"x")
    assert record_cipher.unseal(KEY, "bestellungen-ä", blob) == b"x"


def test_what_is_not_such_a_record_is_told_apart():
    token = Fernet(Fernet.generate_key()).encrypt(b"x")
    for other in (token, b"", b"NGA1", b"NGA1" + bytes(40), b"NGA2" + bytes(60),
                  b"x" * 100):  # fmt: skip
        if other.startswith(b"NGA1") and len(other) >= 48:
            continue
        assert record_cipher.key_id_of(other) is None
        with pytest.raises(InvalidToken):
            record_cipher.unseal(KEY, "orders", other)
    assert record_cipher.key_id_of(b"NGA1" + bytes(44)) == "00" * 16
    with pytest.raises(InvalidToken):
        record_cipher.unseal(KEY, "orders", b"NGA1" + bytes(44))


@pytest.mark.parametrize(
    ("key", "key_id"),
    [(b"k" * 16, KEY_ID), (b"k" * 31, KEY_ID), (KEY, "ab" * 15), (KEY, "ab" * 17)],
)
def test_a_key_is_32_bytes_and_an_id_16(key, key_id):
    with pytest.raises(ValueError, match="32 bytes|16 bytes in hex"):
        record_cipher.seal(key, key_id, "orders", b"x")


def test_a_records_key_knows_its_id_and_algorithm_and_shows_neither_its_bytes():
    key = _aes()
    assert key == KEY and (key.id, key.algorithm) == (KEY_ID, "aes-256-gcm")
    assert repr(key) == str(key) == f"RecordKey(id='{KEY_ID}', algorithm='aes-256-gcm')"
    plain = RecordKey(Fernet.generate_key())
    assert (plain.id, plain.algorithm) == (None, "fernet")
    assert KEY.hex() not in repr(RecordCipher([key])) and KEY_ID in repr(
        RecordCipher([key])
    )


# -- the cipher of a store -------------------------------------------------------------


def test_a_store_with_one_fernet_key_writes_and_reads_fernet_as_before():
    master = Fernet.generate_key()
    cipher = RecordCipher([master])  # plain bytes: one master key
    assert (cipher.algorithm, cipher.key_id) == ("fernet", None)
    token = cipher.encrypt("orders", b"plaintext")
    assert Fernet(master).decrypt(token) == b"plaintext"
    assert cipher.decrypt("orders", token) == b"plaintext"
    # A Fernet token is not bound to a name.
    assert cipher.decrypt("another", token) == b"plaintext"
    with pytest.raises(InvalidToken):
        RecordCipher([Fernet.generate_key()]).decrypt("orders", token)
    with pytest.raises(ValueError, match="at least one records key"):
        RecordCipher([])


def test_after_a_rotation_new_records_are_aes_256_gcm_and_fernet_ones_still_open():
    master = Fernet.generate_key()
    old = RecordCipher([master]).encrypt("orders", b"before")
    cipher = RecordCipher([_aes(), RecordKey(master, "cd" * 16, "fernet")])
    assert (cipher.algorithm, cipher.key_id) == ("aes-256-gcm", KEY_ID)
    new = cipher.encrypt("orders", b"after")
    assert record_cipher.key_id_of(new) == KEY_ID
    assert record_cipher.unseal(KEY, "orders", new) == b"after"
    assert cipher.decrypt("orders", new) == b"after"
    assert cipher.decrypt("orders", old) == b"before"
    with pytest.raises(InvalidToken):
        cipher.decrypt("invoices", new)  # the record of another name


def test_a_record_is_opened_with_the_key_it_names_and_no_other():
    first, second = _aes(), _aes(bytes(range(32, 64)), "ef" * 16)
    under_first = RecordCipher([first]).encrypt("orders", b"one")
    under_second = RecordCipher([second]).encrypt("orders", b"two")
    both = RecordCipher([second, first])
    assert both.decrypt("orders", under_first) == b"one"
    assert both.decrypt("orders", under_second) == b"two"
    with pytest.raises(InvalidToken):
        RecordCipher([second]).decrypt("orders", under_first)  # a key it lacks
    # The id of one key on a record sealed under another: the tag covers it.
    forged = under_first[:4] + bytes.fromhex("ef" * 16) + under_first[20:]
    with pytest.raises(InvalidToken):
        both.decrypt("orders", forged)
    # A Fernet token is never opened with an AES key's bytes.
    fernet_key = base64.urlsafe_b64encode(KEY)
    token = Fernet(fernet_key).encrypt(b"x")
    with pytest.raises(InvalidToken):
        RecordCipher([first]).decrypt("orders", token)


# -- in a store ------------------------------------------------------------------------


import dataclasses
import json

from core.kernel.data_plane import (
    SovereignDataPlane,
    keys_cli,
    keystore,
    passphrase,
    recovery,
)
from core.kernel.data_plane.keystore import KeystoreError
from core.kernel.data_plane.passphrase import PassphraseKeyProvider

STORE_PASS = b"a store passphrase"


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


@pytest.fixture
def typed(tmp_path, monkeypatch):
    """(store, env): a new store on the passphrase provider, whose records
    key was made for it and is an AES-256 key."""
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    secret = tmp_path / "store.pass"
    secret.write_bytes(STORE_PASS)
    secret.chmod(0o600)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_KEY_PROVIDER": "passphrase",
           "NGARI_PASSPHRASE_FILE": str(secret)}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return store, env


def _opened(store, env) -> keystore.Keystore:
    return PassphraseKeyProvider.from_env(store / "keys", env).open_keystore()


def test_each_key_of_a_keystore_has_the_one_algorithm_it_is_used_with():
    migrated = keystore.from_master(Fernet.generate_key())
    assert {k.purpose: k.algorithm for k in migrated.keys} == {
        "records": "fernet", "state": "fernet", "audit": "hmac-sha256",
    }  # fmt: skip
    rotated = keystore.rotated(migrated, "records")
    assert rotated.active("records").algorithm == "aes-256-gcm"
    assert (
        keystore.rotated(migrated, "audit").active("audit").algorithm == "hmac-sha256"
    )
    new = [keystore.make_key(p) for p in keystore.PURPOSES]
    assert [k.algorithm for k in new] == ["aes-256-gcm", "aes-256-gcm", "hmac-sha256"]
    # The records keys the data plane is given say which is which.
    first, second = keystore.working_keys(rotated).records
    assert (first.algorithm, first.id) == ("aes-256-gcm", rotated.active("records").id)
    assert bytes(first) == rotated.active("records").secret and len(first) == 32
    assert second.algorithm == "fernet" and len(second) == 44
    for purpose, algorithm in (("records", "hmac-sha256"), ("audit", "fernet"),
                               ("state", "hmac-sha256"), ("records", "aes-128")):  # fmt: skip
        with pytest.raises(KeystoreError, match="has an algorithm it is not used with"):
            keystore.make_key(purpose, algorithm=algorithm)


def test_the_algorithm_of_a_key_cannot_be_edited_in_the_file():
    kek = bytes(range(32))
    data = keystore.dump(keystore.from_master(Fernet.generate_key()), kek)
    body = json.loads(data)
    assert body["keys"][0]["algorithm"] == "fernet"
    body["keys"][0]["algorithm"] = "aes-256-gcm"
    with pytest.raises(KeystoreError, match="was changed after it was written"):
        keystore.load(json.dumps(body).encode(), kek)
    del body["keys"][0]["algorithm"]
    with pytest.raises(KeystoreError, match="not a valid keystore"):
        keystore.load(json.dumps(body).encode(), kek)
    assert keystore.summary(data)["keys"][0]["algorithm"] == "fernet"


def test_a_store_made_with_a_keystore_writes_aes_256_gcm_records(typed):
    store, env = typed
    key = _opened(store, env).active("records")
    assert key.algorithm == "aes-256-gcm"
    for path in (store / "encrypted").glob("*.enc"):
        blob = path.read_bytes()
        assert blob[:4] == b"NGA1" and record_cipher.key_id_of(blob) == key.id
        name = path.name.removesuffix(".enc")
        assert json.loads(record_cipher.unseal(key.secret, name, blob))["n"] in (
            0,
            1,
            2,
        )
    plane = SovereignDataPlane(str(store))
    assert plane.retrieve_decrypted("record1") == {"n": 1}
    assert plane.records.algorithm == "aes-256-gcm" and plane.fernet is None
    facts = keys_cli.status(store, env)["keystore"]["contents"]["keys"]
    assert facts[0]["algorithm"] == "aes-256-gcm"


def test_a_record_put_in_another_records_place_does_not_open(typed):
    store, _env = typed
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("limit", {"amount": 10})
    plane.store_encrypted("balance", {"amount": 9000})
    encrypted = store / "encrypted"
    (encrypted / "limit.enc").write_bytes((encrypted / "balance.enc").read_bytes())
    assert plane.retrieve_decrypted("limit") is None  # not the balance
    assert plane.retrieve_decrypted("balance") == {"amount": 9000}


def test_a_rewrite_moves_fernet_records_to_aes_256_gcm(
    soft_tpm, master_key_sealed, tmp_path, monkeypatch
):
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_KEY_PROVIDER": "tpm2",
           "NGARI_TPM_TCTI": soft_tpm}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    keys_cli.migrate_keystore(store, env, tmp_path / "b.json", b"correct horse battery")
    files = sorted((store / "encrypted").glob("*.enc"))
    assert all(p.read_bytes().startswith(b"gAAAAA") for p in files)  # Fernet tokens
    keys_cli.rotate(store, env, hold_lock=_no_kernel)
    assert all(p.read_bytes().startswith(b"gAAAAA") for p in files)  # still read
    plane = SovereignDataPlane(str(store))
    assert plane.retrieve_decrypted("record0") == {"n": 0}
    assert plane.records.algorithm == "aes-256-gcm" and plane.fernet is not None
    keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)
    assert all(p.read_bytes().startswith(b"NGA1") for p in files)
    plane = SovereignDataPlane(str(store))
    assert [plane.retrieve_decrypted(f"record{n}") for n in range(3)] == [
        {"n": 0}, {"n": 1}, {"n": 2},
    ]  # fmt: skip
    # With the Fernet key retired, the store reads with AES-256 keys alone.
    from core.kernel.data_plane.tpm import TPMKeyProvider

    opened = TPMKeyProvider.from_env(store / "keys", env).open_keystore()
    old = next(
        k for k in opened.keys if k.algorithm == "fernet" and k.purpose == "records"
    )
    keys_cli.retire(store, env, old.id, hold_lock=_no_kernel)
    plane = SovereignDataPlane(str(store))
    assert plane.fernet is None and plane.retrieve_decrypted("record2") == {"n": 2}
    # A record renamed by hand does not open, and is named by a rewrite.
    (store / "encrypted" / "record0.enc").rename(store / "encrypted" / "moved.enc")
    lines = []
    with pytest.raises(keys_cli.MigrationError, match="1 stored record could not"):
        keys_cli.rewrite_records(store, env, hold_lock=_no_kernel, lines=lines)
    assert lines[0].startswith("moved.enc: no records key in the keystore opens it")


def test_a_keystore_with_a_records_key_of_the_wrong_kind_is_refused():
    store = keystore.from_master(Fernet.generate_key())
    keys = (
        dataclasses.replace(store.keys[0], algorithm="hmac-sha256"),
        *store.keys[1:],
    )
    with pytest.raises(KeystoreError, match="a records key has an algorithm"):
        keystore.dump(dataclasses.replace(store, keys=keys), bytes(32))


def test_a_fernet_record_copied_over_another_opens_until_its_key_is_retired(
    soft_tpm, master_key_sealed, tmp_path, monkeypatch
):
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_KEY_PROVIDER": "tpm2",
           "NGARI_TPM_TCTI": soft_tpm}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("limit", {"amount": 10})
    plane.store_encrypted("balance", {"amount": 9000})
    encrypted = store / "encrypted"
    old_balance = (encrypted / "balance.enc").read_bytes()
    keys_cli.migrate_keystore(store, env, tmp_path / "b.json", b"correct horse battery")
    keys_cli.rotate(store, env, hold_lock=_no_kernel)
    lines = keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)
    from core.kernel.data_plane.tpm import TPMKeyProvider

    opened = TPMKeyProvider.from_env(store / "keys", env).open_keystore()
    old = next(
        k for k in opened.keys if k.purpose == "records" and k.state == "read-only"
    )
    assert f"no stored records needs key {old.id} any more" in lines[0]
    assert "a Fernet token names no file" in lines[1]
    assert lines[-1].startswith("2 rewritten")
    # The known limit: the old token in another record's place opens.
    limit = (encrypted / "limit.enc").read_bytes()
    (encrypted / "limit.enc").write_bytes(old_balance)
    assert SovereignDataPlane(str(store)).retrieve_decrypted("limit") == {
        "amount": 9000
    }
    # Retired (with nothing under the key, so the planted file goes first),
    # the key does not open it, and the hint is gone.
    (encrypted / "limit.enc").write_bytes(limit)
    keys_cli.retire(store, env, old.id, hold_lock=_no_kernel)
    (encrypted / "limit.enc").write_bytes(old_balance)
    assert SovereignDataPlane(str(store)).retrieve_decrypted("limit") is None
    (encrypted / "limit.enc").write_bytes(limit)
    (summary,) = keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)
    assert summary.startswith("0 rewritten")
