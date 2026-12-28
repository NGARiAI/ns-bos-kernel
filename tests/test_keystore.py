"""The keystore file (core/kernel/data_plane/keystore.py): working keys by
purpose, each wrapped under a key-encryption key with AES-256 Key Wrap, and
an HMAC over the whole file. A wrong KEK, an edited field and a file that is
not a keystore are each refused, and no error holds key bytes."""

import base64
import dataclasses
import hashlib
import hmac
import json
from datetime import datetime, timezone

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from core.kernel.data_plane import keystore
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keystore import KeystoreError

KEK = bytes(range(32))
WHEN = datetime(2026, 11, 21, 9, 30, tzinfo=timezone.utc)


def _three(now=WHEN):
    return [keystore.make_key(purpose, now=now) for purpose in keystore.PURPOSES]


@pytest.fixture
def store():
    return keystore.create(_three(), now=WHEN)


@pytest.fixture
def data(store):
    return keystore.dump(store, KEK)


def _edited(data, change) -> bytes:
    body = json.loads(data)
    change(body)
    return json.dumps(body).encode()


def _resigned(data, change) -> bytes:
    """The file changed by someone who holds the KEK and so can redo its MAC:
    what load() still has to check for itself."""
    body = json.loads(data)
    change(body)
    mac_key = aes_key_unwrap(KEK, base64.b64decode(body["mac_key"]))
    unsigned = {k: v for k, v in body.items() if k != "mac"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
    body["mac"] = hmac.new(mac_key, canonical, hashlib.sha256).hexdigest()
    return json.dumps(body).encode()


# -- making and opening ----------------------------------------------------------------


def test_a_keystore_opens_to_the_keys_it_was_made_of(store, data):
    opened = keystore.load(data, KEK)
    assert (
        opened == store
        and opened.serial == 1
        and opened.changed == "2026-11-21T09:30:00Z"
    )
    assert [k.purpose for k in opened.keys] == ["records", "state", "audit"]
    assert all(k.state == "active" and k.origin == "generated" for k in opened.keys)
    assert len({k.secret for k in opened.keys} | {opened.mac_key}) == 4
    assert all(len(k.secret) == 32 and len(k.id) == 32 for k in opened.keys)


def test_the_file_is_the_same_bytes_each_time_and_holds_no_key(store, data):
    assert keystore.dump(store, KEK) == data  # key wrap takes no random number
    body = json.loads(data)
    assert set(body) == keystore.FIELDS and (body["version"], body["wrap"]) == (
        1,
        "aes-256-kw",
    )
    for key in store.keys:
        for form in (key.secret, key.secret.hex().encode(), key.fernet_key(),
                     base64.b64encode(key.secret)):  # fmt: skip
            assert form not in data
    assert (
        base64.b64encode(store.mac_key) not in data and KEK.hex().encode() not in data
    )
    assert keystore.digest(data) == hashlib.sha256(data).hexdigest()


def test_each_key_is_wrapped_with_aes_key_wrap_under_the_kek(store, data):
    body = json.loads(data)
    for entry, key in zip(body["keys"], store.keys, strict=True):
        wrapped = base64.b64decode(entry["wrapped"])
        assert wrapped == aes_key_wrap(KEK, key.secret) and len(wrapped) == 40
    assert base64.b64decode(body["mac_key"]) == aes_key_wrap(KEK, store.mac_key)
    unsigned = {k: v for k, v in body.items() if k != "mac"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
    assert body["mac"] == hmac.new(store.mac_key, canonical, hashlib.sha256).hexdigest()


def test_a_records_key_is_a_fernet_key(store):
    key = store.active("records")
    assert key.fernet_key() == base64.urlsafe_b64encode(key.secret)
    assert (
        Fernet(key.fernet_key()).decrypt(Fernet(key.fernet_key()).encrypt(b"x")) == b"x"
    )


def test_a_key_given_is_kept_as_given_and_a_new_one_is_random():
    secret = bytes(range(100, 132))
    given = keystore.make_key(
        "records", secret, origin="migrated", key_id="ab" * 16, now=WHEN
    )
    assert (given.secret, given.id, given.origin) == (secret, "ab" * 16, "migrated")
    assert (given.state, given.created) == ("active", "2026-11-21T09:30:00Z")
    one, two = keystore.make_key("audit"), keystore.make_key("audit")
    assert one.secret != two.secret and one.id != two.id
    assert len(keystore.new_kek()) == 32 and keystore.new_kek() != keystore.new_kek()
    made = datetime.strptime(one.created, keystore.TIME_FORMAT).replace(
        tzinfo=timezone.utc
    )
    assert abs((made - datetime.now(timezone.utc)).total_seconds()) < 60


def test_keys_and_keystores_do_not_show_their_secrets(store):
    shown = repr(store) + repr(store.keys[0])
    assert "secret" not in shown and "mac_key" not in shown
    for key in store.keys:
        assert repr(key.secret) not in shown and key.secret.hex() not in shown
    assert store.keys[0].id in shown


# -- which key is used -----------------------------------------------------------------


def test_the_active_key_writes_and_read_only_keys_still_read(store):
    first = store.active("records")
    second = keystore.make_key("records")
    third = keystore.make_key("records")
    gone = dataclasses.replace(keystore.make_key("records"), state="retired")
    rotated = dataclasses.replace(
        store,
        serial=2,
        keys=(
            dataclasses.replace(first, state="read-only"),
            dataclasses.replace(second, state="read-only"),
            gone,
            third,
            *(k for k in store.keys if k.purpose != "records"),
        ),
    )
    opened = keystore.load(keystore.dump(rotated, KEK), KEK)
    assert opened.active("records").id == third.id
    # The active key first, then the read-only ones, newest first; no retired key.
    assert [k.id for k in opened.readable("records")] == [third.id, second.id, first.id]
    assert [k.id for k in opened.readable("audit")] == [store.active("audit").id]
    assert opened.serial == 2 and gone.id in {k.id for k in opened.keys}


# -- what is refused -------------------------------------------------------------------


def test_another_kek_does_not_open_it(data):
    other = bytes(range(1, 33))
    with pytest.raises(KeystoreError, match="key-encryption key does not open") as info:
        keystore.load(data, other)
    assert isinstance(info.value, KeyProviderError)


@pytest.mark.parametrize("kek", [b"", b"k" * 16, b"k" * 31, b"k" * 33, "k" * 32, None])
def test_a_kek_is_32_bytes(store, data, kek):
    for call in (lambda: keystore.load(data, kek), lambda: keystore.dump(store, kek)):
        with pytest.raises(KeystoreError, match="must be 32 bytes"):
            call()


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["keys"][0].update(purpose="audit"),
        lambda b: b["keys"][0].update(state="retired"),
        lambda b: b["keys"][0].update(id="0" * 32),
        lambda b: b["keys"][0].update(created="2020-01-01T00:00:00Z"),
        lambda b: b["keys"][0].update(origin="migrated"),
        lambda b: b.update(serial=7),
        lambda b: b.update(changed="2020-01-01T00:00:00Z"),
        lambda b: b["keys"].reverse(),
        lambda b: b["keys"].pop(),
        lambda b: b["keys"].append(dict(b["keys"][0])),
        lambda b: b["keys"][0].update(wrapped=b["keys"][1]["wrapped"]),
        lambda b: b.update(mac="0" * 64),
    ],
    ids=[
        "purpose",
        "state",
        "id",
        "created",
        "origin",
        "serial",
        "changed",
        "order",
        "key removed",
        "key added",
        "wrapping swapped",
        "mac",
    ],
)
def test_any_field_edited_after_writing_is_refused(data, change):
    with pytest.raises(KeystoreError, match="was changed after it was written"):
        keystore.load(_edited(data, change), KEK)


def test_a_wrapping_that_is_damaged_is_refused(data):
    def damage(body):
        raw = bytearray(base64.b64decode(body["keys"][1]["wrapped"]))
        raw[5] ^= 1
        body["keys"][1]["wrapped"] = base64.b64encode(bytes(raw)).decode()

    # With the MAC redone, the key wrap itself is what refuses it.
    with pytest.raises(KeystoreError, match="was changed after it was written"):
        keystore.load(_resigned(data, damage), KEK)


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (lambda b: b["keys"][0].update(state="read-only"), "0 active records keys"),
        (lambda b: b["keys"].append({**b["keys"][2], "id": "c" * 32}),
         "2 active audit keys"),
        (lambda b: b["keys"].append({**b["keys"][2], "state": "retired"}),
         "two keys share an id"),
        (lambda b: b["keys"][0].update(purpose="backups"), "unknown purpose"),
        (lambda b: b["keys"][0].update(state="lost"), "unknown state"),
        (lambda b: b["keys"][0].update(origin="found"), "unknown origin"),
        (lambda b: b["keys"][0].update(id="A" * 32), "not 32 hex characters"),
        (lambda b: b["keys"][0].update(id=5), "not 32 hex characters"),
        (lambda b: b["keys"][0].update(created="yesterday"), "creation time"),
        (lambda b: b["keys"][0].update(created="2026-11-21T09:30:00+00:00"),
         "creation time"),
        (lambda b: b.update(serial=0), "serial"),
        (lambda b: b.update(serial=True), "serial"),
        (lambda b: b.update(serial="1"), "serial"),
        (lambda b: b.update(changed=None), "time of the last change"),
    ],
)  # fmt: skip
def test_a_keystore_that_breaks_its_own_rules_is_refused_even_with_a_good_mac(
    data, change, problem
):
    with pytest.raises(KeystoreError, match=problem):
        keystore.load(_resigned(data, change), KEK)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not json",
        b"[]",
        b"{}",
        b"[" * 100_000,
        lambda b: b.update(version=2),
        lambda b: b.update(version=True),
        lambda b: b.update(wrap="aes-128-kw"),
        lambda b: b.update(extra=1),
        lambda b: b.pop("serial"),
        lambda b: b.update(mac="zz"),
        lambda b: b.update(mac=5),
        lambda b: b.update(keys={}),
        lambda b: b.update(keys=[[]]),
        lambda b: b["keys"][0].update(extra=1),
        lambda b: b["keys"][0].pop("origin"),
        lambda b: b["keys"][0].update(wrapped="%%%"),
        lambda b: b["keys"][0].update(wrapped=7),
        lambda b: b["keys"][0].update(wrapped=base64.b64encode(b"x" * 24).decode()),
        lambda b: b.update(mac_key=base64.b64encode(b"x" * 48).decode()),
        lambda b: b.update(mac_key=None),
    ],
)
def test_what_is_not_a_keystore_is_refused_by_kind(data, raw):
    candidate = raw if isinstance(raw, bytes) else _edited(data, raw)
    for read in (
        lambda: keystore.load(candidate, KEK),
        lambda: keystore.summary(candidate),
    ):
        with pytest.raises(KeystoreError, match=r"not a valid keystore \(\w+\)"):
            read()


def test_size_and_count_are_bounded(store, data):
    with pytest.raises(KeystoreError, match="not a valid keystore"):
        keystore.load(data + b" " * keystore.MAX_BYTES, KEK)
    many = dataclasses.replace(
        store,
        keys=store.keys
        + tuple(
            dataclasses.replace(keystore.make_key("records"), state="retired")
            for _ in range(keystore.MAX_KEYS)
        ),
    )
    with pytest.raises(KeystoreError, match=f"more than {keystore.MAX_KEYS} keys"):
        keystore.dump(many, KEK)
    with pytest.raises(KeystoreError, match="not a valid keystore"):
        keystore.load(_edited(data, lambda b: b.update(keys=b["keys"] * 400)), KEK)


@pytest.mark.parametrize("secret", [b"", b"k" * 16, b"k" * 31, b"k" * 33, "k" * 32])
def test_a_working_key_is_32_bytes(secret):
    with pytest.raises(KeystoreError, match="a key is not 32 bytes"):
        keystore.make_key("records", secret)


def test_a_keystore_is_never_made_without_one_active_key_per_purpose(store):
    with pytest.raises(KeystoreError, match="0 active audit keys"):
        keystore.create(_three()[:2])
    with pytest.raises(KeystoreError, match="2 active state keys"):
        keystore.create([*_three(), keystore.make_key("state")])
    short = dataclasses.replace(store, mac_key=b"short")
    with pytest.raises(KeystoreError, match="MAC key is not 32 bytes"):
        keystore.dump(short, KEK)


def test_no_error_holds_key_bytes(store, data):
    seen = []
    for attempt in (
        lambda: keystore.load(data, bytes(32)),
        lambda: keystore.load(_edited(data, lambda b: b.update(serial=9)), KEK),
        lambda: keystore.load(data[:50], KEK),
        lambda: keystore.make_key("records", b"k" * 31),
    ):
        with pytest.raises(KeystoreError) as info:
            attempt()
        seen.append(str(info.value))
    text = " ".join(seen)
    for key in store.keys:
        assert key.secret.hex() not in text and repr(key.secret) not in text
    assert KEK.hex() not in text and "kkkk" not in text


# -- what it says without the KEK ------------------------------------------------------


def test_the_summary_reads_the_file_without_the_kek(store, data):
    assert keystore.summary(data) == {
        "serial": 1,
        "changed": "2026-11-21T09:30:00Z",
        "sha256": hashlib.sha256(data).hexdigest(),
        "keys": [
            {"id": k.id, "purpose": k.purpose, "state": "active",
             "created": "2026-11-21T09:30:00Z", "origin": "generated",
             "algorithm": k.algorithm}
            for k in store.keys
        ],
    }  # fmt: skip
    # It is read, not proven: an edit shows in it, and only load() refuses.
    edited = _edited(data, lambda b: b["keys"][0].update(state="retired"))
    assert keystore.summary(edited)["keys"][0]["state"] == "retired"


def test_a_file_that_would_not_open_to_the_same_keys_is_never_handed_out(
    store, monkeypatch
):
    wrong = keystore.new_secret()

    def faulty(kek, secret):
        # A wrapping that is whole and holds another key than the one given.
        return aes_key_wrap(kek, wrong if secret == store.keys[0].secret else secret)

    monkeypatch.setattr(keystore, "aes_key_wrap", faulty)
    with pytest.raises(KeystoreError, match="did not open to the same keys"):
        keystore.dump(store, KEK)


# -- what counts as one rotation -----------------------------------------------------


def _after_one_rotation(store, purpose="records"):
    return keystore.rotated(store, purpose, now=WHEN)


def test_a_keystore_one_rotation_on_is_a_rotation_of_the_old_one(store):
    assert keystore.is_rotation_of(store, _after_one_rotation(store), "records")


def test_a_keystore_that_drops_an_old_key_is_not_a_rotation(store):
    new = _after_one_rotation(store)
    dropped = store.keys[0].id
    kept = tuple(k for k in new.keys if k.id != dropped)
    other = keystore.make_key("records", now=WHEN)
    swapped = dataclasses.replace(new, keys=(*kept, other))
    assert len(swapped.keys) == len(new.keys)
    assert not keystore.is_rotation_of(store, swapped, "records")


def test_a_keystore_that_changes_the_purpose_of_a_key_is_not_a_rotation(store):
    new = _after_one_rotation(store)
    first = store.keys[0]
    other = next(p for p in keystore.PURPOSES if p != first.purpose)
    changed = tuple(
        dataclasses.replace(k, purpose=other) if k.id == first.id else k
        for k in new.keys
    )
    assert not keystore.is_rotation_of(
        store, dataclasses.replace(new, keys=changed), "records"
    )


def test_a_keystore_that_changes_the_bytes_of_a_key_is_not_a_rotation(store):
    new = _after_one_rotation(store)
    first = store.keys[0]
    changed = tuple(
        dataclasses.replace(k, secret=keystore.new_secret()) if k.id == first.id else k
        for k in new.keys
    )
    assert not keystore.is_rotation_of(
        store, dataclasses.replace(new, keys=changed), "records"
    )


def test_a_keystore_that_leaves_the_old_key_active_is_not_a_rotation(store):
    new = _after_one_rotation(store)
    old = store.active("records")
    changed = tuple(
        dataclasses.replace(k, state=keystore.ACTIVE) if k.id == old.id else k
        for k in new.keys
    )
    assert not keystore.is_rotation_of(
        store, dataclasses.replace(new, keys=changed), "records"
    )


def test_a_keystore_that_skips_a_serial_is_not_a_rotation(store):
    new = _after_one_rotation(store)
    assert not keystore.is_rotation_of(
        store, dataclasses.replace(new, serial=new.serial + 1), "records"
    )


def test_keeping_a_file_aside_with_no_free_name_renames_nothing(tmp_path, monkeypatch):
    target = tmp_path / "kek.sealed"
    target.write_bytes(b"sealed")
    monkeypatch.setattr(keystore.os.path, "lexists", lambda path: True)
    with pytest.raises(KeystoreError, match="cannot find a free name to keep"):
        keystore.keep_aside(target, "replaced")
    monkeypatch.undo()
    assert [p.name for p in tmp_path.iterdir()] == ["kek.sealed"]
    assert target.read_bytes() == b"sealed"
