"""The keys the data plane works with come from its key provider as a set
(core/kernel/data_plane/keys.py). A provider of one master key gives that
key and the two derived from it, exactly as before; a provider that holds
each key on its own gives those, and nothing is derived from the records
key then."""

import base64
import json

import pytest
from cryptography.fernet import Fernet

from core.kernel.data_plane import (
    SovereignDataPlane,
    audit_cli,
    audit_key,
    check_audit_chain,
)
from core.kernel.data_plane.keys import (
    FileKeyProvider,
    KeyProvider,
    KeyProviderError,
    WorkingKeys,
    keys_of_master,
)
from core.kernel.data_plane.state import StateCipher, state_key, state_key_id


class Separate(KeyProvider):
    """A provider whose three keys have nothing to do with each other."""

    name = "separate"

    def __init__(self):
        self.keys = WorkingKeys(
            records=(Fernet.generate_key(),),
            audit=bytes(range(32)),
            state=Fernet.generate_key(),
            state_id="5e" * 16,
        )
        self.asked = []

    def load_or_create(self, *, may_create=True):
        raise AssertionError("a provider with keys of its own is not asked for one")

    def working_keys(self, *, may_create=True):
        self.asked.append(may_create)
        return self.keys

    def describe(self):
        return {"provider": self.name, "hardware_bound": False, "ok": True}


def test_one_master_key_gives_the_key_and_the_two_derived_from_it():
    master = Fernet.generate_key()
    keys = keys_of_master(master)
    assert keys.records == (master,)
    assert keys.audit == audit_key(master) and len(keys.audit) == 32
    assert keys.state == state_key(master) != master
    assert keys.state_id == state_key_id(master) == StateCipher(master).key_id
    cipher = StateCipher.of(keys.state, keys.state_id)
    assert StateCipher(master).decrypt(cipher.encrypt(b"state")) == b"state"
    assert cipher.key_id == keys.state_id


@pytest.mark.parametrize("not_a_key", [b"", b"short", b"x" * 44, None])
def test_what_is_not_a_fernet_key_is_not_a_master_key(not_a_key):
    with pytest.raises(KeyProviderError, match="not a valid Fernet key"):
        keys_of_master(not_a_key)


def test_working_keys_do_not_show_themselves():
    keys = keys_of_master(Fernet.generate_key())
    shown = repr(keys)
    assert shown == f"WorkingKeys(state_id='{keys.state_id}')"
    for secret in (keys.records[0], keys.audit, keys.state):
        assert repr(secret) not in shown and secret.hex() not in shown


def test_the_file_provider_gives_the_keys_of_its_master_key(tmp_path):
    provider = FileKeyProvider(tmp_path / "master.key")
    (tmp_path).chmod(0o700)
    keys = provider.working_keys()
    master = (tmp_path / "master.key").read_bytes()
    assert keys == keys_of_master(master)
    assert provider.working_keys(may_create=False) == keys


def test_the_data_plane_uses_each_key_the_provider_gives_for_its_purpose(tmp_path):
    provider = Separate()
    plane = SovereignDataPlane(str(tmp_path / "sovereign"), key_provider=provider)
    assert provider.asked == [True]  # nothing stored yet: a key may be made
    plane.store_encrypted("note", {"text": "kept"})
    # The record opens under the records key and nothing else.
    token = (tmp_path / "sovereign" / "encrypted" / "note.enc").read_bytes()
    assert json.loads(Fernet(provider.keys.records[0]).decrypt(token))["text"] == "kept"
    assert plane.retrieve_decrypted("note") == {"text": "kept"}
    # The log checks under the audit key given, not one derived from the records key.
    assert check_audit_chain(plane.audit_log, provider.keys.audit) is None
    assert check_audit_chain(plane.audit_log, audit_key(provider.keys.records[0]))
    # Agent state is encrypted under the state key given, with its id.
    assert plane.state_cipher.key_id == "5e" * 16
    sealed = plane.state_cipher.encrypt(b"state")
    assert Fernet(provider.keys.state).decrypt(sealed) == b"state"
    assert StateCipher(provider.keys.records[0]).key_id != "5e" * 16


def test_a_store_with_data_is_never_given_leave_to_make_a_key(tmp_path):
    first = Separate()
    SovereignDataPlane(str(tmp_path / "sovereign"), key_provider=first).store_encrypted(
        "note", {"n": 1}
    )
    again = Separate()
    again.keys = first.keys
    SovereignDataPlane(str(tmp_path / "sovereign"), key_provider=again)
    assert again.asked == [False]


def test_state_written_under_another_state_key_still_stops_the_start(tmp_path):
    provider = Separate()
    with pytest.raises(
        KeyProviderError, match="agent state was encrypted under another"
    ):
        SovereignDataPlane(
            str(tmp_path / "sovereign"),
            key_provider=provider,
            state_key_ids={"aa" * 16},
        )
    SovereignDataPlane(
        str(tmp_path / "sovereign"), key_provider=provider, state_key_ids={"5e" * 16}
    )


def test_the_audit_commands_take_the_audit_key_from_the_working_keys(
    tmp_path, monkeypatch, capsys
):
    provider = Separate()
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store), key_provider=provider)
    plane.store_encrypted("note", {"n": 1})
    monkeypatch.setattr(audit_cli, "provider_from_env", lambda keys_dir, env: provider)
    assert audit_cli.cli(["verify"], {"NGARI_DATA_DIR": str(tmp_path / "data")}) == 0
    assert "entries verified" in capsys.readouterr().out
    assert provider.asked[-1] is False  # a command never makes a key
    provider.keys = WorkingKeys(
        records=provider.keys.records,
        audit=base64.b64decode(base64.b64encode(bytes(32))),
        state=provider.keys.state,
        state_id=provider.keys.state_id,
    )
    assert audit_cli.cli(["verify"], {"NGARI_DATA_DIR": str(tmp_path / "data")}) == 1
