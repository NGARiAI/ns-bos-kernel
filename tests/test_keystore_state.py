"""The state key of a store with a keystore can be rotated like the records
key. Encrypted agent state names the key it is under, so a file is opened
with that key for as long as the keystore keeps it, `state rewrite` moves
the files to the key in use, and a state key is not retired while any file
names it. Every TPM here is a software one."""

import json

import pytest
from cryptography.fernet import Fernet
from tamper import change_char

from core.kernel import NSBOSKernel, state_cli
from core.kernel.agent_runtime import (
    InterAgentCommunication,
    StateKeyError,
    _open_state,
    _sealed_key_id,
    state_key_ids,
)
from core.kernel.data_plane import SovereignDataPlane, keys_cli, keystore, recovery
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.state import StateCipher
from core.kernel.data_plane.tpm import TPMKeyProvider

PASS = b"correct horse battery"


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


@pytest.fixture(autouse=True)
def quicker_bundles(monkeypatch):
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)


@pytest.fixture
def data(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(data directory, env): a store with a keystore whose agent state is
    encrypted: an agent, a task and three messages."""
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
        "NGARI_ENCRYPT_STATE": "1",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    kernel = NSBOSKernel()
    agent_id = kernel.register_agent("CEO", "strategic")
    kernel.create_task(agent_id, "report", {"q": "payload"})
    for n in range(3):
        kernel.publish_event("orders", {"n": n})
    kernel.data_plane.store_encrypted("record", {"n": 1})
    store = tmp_path / "data" / "sovereign"
    keys_cli.migrate_keystore(store, env, tmp_path / "bundle.json", PASS)
    return tmp_path / "data", env


def _store(data):
    return data[0] / "sovereign"


def _opened(data) -> keystore.Keystore:
    return TPMKeyProvider.from_env(_store(data) / "keys", data[1]).open_keystore()


def _rotate_state(data):
    return keys_cli.rotate(_store(data), data[1], "state", hold_lock=_no_kernel)


def _rewrite(data, **kwargs):
    return state_cli.rewrite(data[0], data[1], hold_lock=_no_kernel, **kwargs)


def _ids(data) -> dict[str, int]:
    return state_key_ids(data[0] / "agents")


def _orders(data) -> list:
    cipher = SovereignDataPlane(str(_store(data))).state_cipher
    bus = InterAgentCommunication(str(data[0] / "agents" / "comm"), cipher=cipher)
    return sorted(m["message"]["n"] for m in bus.get_messages("orders", limit=100))


def _entries(data, action) -> list[dict]:
    log = _store(data) / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


# -- the cipher ------------------------------------------------------------------------


def test_a_state_cipher_opens_a_file_with_the_key_its_id_names():
    new, old, older = (Fernet.generate_key() for _ in range(3))
    cipher = StateCipher.of(new, "aa" * 16, [("bb" * 16, old), ("cc" * 16, older)])
    assert cipher.key_id == "aa" * 16
    assert cipher.key_ids == {"aa" * 16, "bb" * 16, "cc" * 16}
    token = cipher.encrypt(b"now")
    assert Fernet(new).decrypt(token) == b"now"  # written under the key in use
    assert cipher.decrypt(token) == cipher.decrypt(token, "aa" * 16) == b"now"
    before = Fernet(old).encrypt(b"before").decode()
    assert cipher.decrypt(before, "bb" * 16) == b"before"
    assert cipher.opens("cc" * 16) and not cipher.opens("dd" * 16)
    with pytest.raises(KeyError):
        cipher.decrypt(before, "dd" * 16)
    # A cipher of one key reads that key only, as before.
    alone = StateCipher.of(new, "aa" * 16)
    assert alone.key_ids == {"aa" * 16} and not alone.opens("bb" * 16)
    assert "aa" * 16 in repr(cipher) and new.decode() not in repr(cipher)


def test_the_working_keys_carry_the_older_state_keys_newest_first():
    first = keystore.from_master(Fernet.generate_key())
    second = keystore.rotated(first, "state")
    third = keystore.rotated(second, "state")
    keys = keystore.working_keys(third)
    assert keys.state_id == third.active("state").id
    assert [key_id for key_id, _ in keys.state_older] == [
        second.active("state").id, first.active("state").id,
    ]  # fmt: skip
    assert keys.state_older[1][1] == first.active("state").fernet_key()
    assert keystore.working_keys(first).state_older == ()
    assert "state_older" not in repr(keys)


def test_a_cipher_that_knows_one_key_id_still_opens_its_own_files(tmp_path):
    class OneKey:
        key_id = "ee" * 16
        fernet = Fernet(Fernet.generate_key())

        def encrypt(self, data):
            return self.fernet.encrypt(data).decode()

        def decrypt(self, token):
            return self.fernet.decrypt(token)

    cipher = OneKey()
    path = tmp_path / "registry.json"
    envelope = {"format": "ngari-encrypted-v1", "key_id": "ee" * 16,
                "token": cipher.encrypt(b"{}")}  # fmt: skip
    path.write_text(json.dumps(envelope))
    assert _open_state(path, cipher) == (b"{}", True)
    envelope["key_id"] = "ff" * 16
    path.write_text(json.dumps(envelope))
    with pytest.raises(StateKeyError, match="another master key"):
        _open_state(path, cipher)


# -- rotating the state key ------------------------------------------------------------


def test_state_written_before_a_rotation_opens_and_new_state_goes_under_the_new_key(
    data,
):
    was = _opened(data).active("state")
    assert _ids(data) == {was.id: 5}  # registry, tasks and three messages
    lines = _rotate_state(data)
    now = _opened(data).active("state")
    assert now.id != was.id and f"new state key {now.id} is active" in lines[0]
    assert _ids(data) == {was.id: 5}  # no stored file was rewritten
    assert _orders(data) == [0, 1, 2]
    # A kernel starts on it, reads what the old key wrote, and writes under the new.
    kernel = NSBOSKernel()
    assert kernel.data_plane.state_cipher.key_ids == {now.id, was.id}
    kernel.publish_event("orders", {"n": 3})
    assert _orders(data) == [0, 1, 2, 3]
    ids = _ids(data)
    assert ids[now.id] >= 1 and ids[was.id] >= 3 and sum(ids.values()) == 6
    assert kernel.data_plane.retrieve_decrypted("record") == {"n": 1}
    # The records key did not change.
    assert len([k for k in _opened(data).keys if k.purpose == "records"]) == 1


def test_state_under_a_key_the_keystore_does_not_hold_still_stops_the_start(data):
    _rotate_state(data)
    registry = data[0] / "agents" / "registry" / "registry.json"
    envelope = json.loads(registry.read_text())
    envelope["key_id"] = "ab" * 16
    registry.write_text(json.dumps(envelope))
    # The kernel loads the data plane under its other import name, so the
    # error is matched by its name and not by its class.
    with pytest.raises(Exception, match="agent state was encrypted under") as info:
        NSBOSKernel()
    assert type(info.value).__name__ == "KeyProviderError"


# -- moving state to the key in use ----------------------------------------------------


def test_state_rewrite_moves_every_file_to_the_key_in_use(data):
    was = _opened(data).active("state").id
    _rotate_state(data)
    now = _opened(data).active("state").id
    NSBOSKernel().publish_event("orders", {"n": 3})
    before = _ids(data)
    lines, problems = _rewrite(data, actor="operator:ana")
    assert problems == []
    line = lines[-1]  # the summary; before it, which old key nothing needs
    assert any(f"no stored state needs key {was} any more" in x for x in lines[:-1])
    assert line == (
        f"{before[was]} rewritten under state key {now}, {before[now]} already "
        "under it, 0 that could not be read."
    )
    assert _ids(data) == {now: 6}
    assert _orders(data) == [0, 1, 2, 3]
    NSBOSKernel()  # and a kernel starts on it
    (entry,) = _entries(data, "state_rewritten")
    assert (entry["actor"], entry["resource"]) == ("operator:ana", now)
    assert entry["details"] == {
        "rewritten": before[was], "already": before[now], "unreadable": 0,
    }  # fmt: skip
    assert "mac" in entry
    # Nothing is left to do, and nothing is recorded for doing nothing.
    lines, problems = _rewrite(data)
    assert lines[-1].startswith(f"0 rewritten under state key {now}, 6 already")
    assert len(_entries(data, "state_rewritten")) == 1


def test_a_state_rewrite_that_was_stopped_is_finished_by_running_it_again(
    data, monkeypatch
):
    was = _opened(data).active("state").id
    _rotate_state(data)
    now = _opened(data).active("state").id

    class PowerCut(BaseException):
        pass

    real = state_cli._write_durably
    done = []

    def stop_after_two(path, content):
        if len(done) == 2:
            raise PowerCut
        done.append(path.name)
        real(path, content)

    with monkeypatch.context() as patch:
        patch.setattr(state_cli, "_write_durably", stop_after_two)
        with pytest.raises(PowerCut):
            _rewrite(data)
    assert _ids(data) == {now: 2, was: 3}
    assert _orders(data) == [0, 1, 2]  # some under each key, all read
    NSBOSKernel()
    (entry,) = _entries(data, "state_rewritten")
    assert entry["details"] == {"rewritten": 2, "already": 0, "unreadable": 0}
    lines, problems = _rewrite(data)
    assert problems == [] and lines[-1].startswith("3 rewritten")
    assert _ids(data) == {now: 5} and _orders(data) == [0, 1, 2]


def test_a_state_file_that_does_not_open_is_left_and_named(data, capsys):
    _rotate_state(data)
    tasks = data[0] / "agents" / "tasks" / "tasks.json"
    envelope = json.loads(tasks.read_text())
    envelope["token"] = change_char(envelope["token"], -5)
    tasks.write_text(json.dumps(envelope))
    damaged = tasks.read_bytes()
    lines, problems = _rewrite(data)
    assert problems == ["tasks/tasks.json: cannot be read (ValueError); left as is"]
    assert (
        lines[-1].startswith("4 rewritten") and "1 that could not be read" in lines[-1]
    )
    assert tasks.read_bytes() == damaged
    assert state_cli.cli(["rewrite"], data[1], hold_lock=_no_kernel) == 1
    shown = capsys.readouterr()
    assert (
        "0 rewritten" in shown.out and "tasks/tasks.json: cannot be read" in shown.err
    )


def test_a_state_rewrite_needs_a_stopped_kernel_and_leaves_plaintext_state_alone(
    data, monkeypatch, capsys
):
    with pytest.raises(state_cli.MigrationError, match="a kernel is running"):
        state_cli.rewrite(data[0], data[1], hold_lock=lambda data_dir: None)
    _rotate_state(data)
    # State in the clear is not this command's to touch.
    assert state_cli.cli(["decrypt"], data[1], hold_lock=_no_kernel) == 0
    capsys.readouterr()
    plain = {p: p.read_bytes() for p in (data[0] / "agents").rglob("*.json")}
    lines, problems = _rewrite(data)
    assert (
        problems == []
        and lines[-1].startswith("0 rewritten")
        and "0 already" in lines[-1]
    )
    assert {p: p.read_bytes() for p in (data[0] / "agents").rglob("*.json")} == plain
    assert _entries(data, "state_rewritten") == []


# -- retiring a state key --------------------------------------------------------------


def test_a_state_key_is_not_retired_while_any_state_file_names_it(data):
    store = _store(data)
    was = _opened(data).active("state").id
    _rotate_state(data)
    before = (store / "keys" / "keystore.json").read_bytes()
    with pytest.raises(MigrationError) as info:
        keys_cli.retire(store, data[1], was, hold_lock=_no_kernel)
    text = str(info.value)
    assert f"5 encrypted agent state files would not open without key {was}" in text
    assert "`state rewrite` first" in text and "Nothing was changed" in text
    assert (store / "keys" / "keystore.json").read_bytes() == before
    _rewrite(data)
    # One message put back under the old key is enough to refuse.
    cipher = SovereignDataPlane(str(store)).state_cipher
    message = next((data[0] / "agents" / "comm").glob("*.enc.json"))
    kept = message.read_bytes()
    plain = _open_state(message, cipher)[0]
    old_key = dict(keystore.working_keys(_opened(data)).state_older)[was]
    envelope = {"format": "ngari-encrypted-v1", "key_id": was,
                "token": Fernet(old_key).encrypt(plain).decode()}  # fmt: skip
    message.write_text(json.dumps(envelope))
    with pytest.raises(MigrationError, match="1 encrypted agent state file would no"):
        keys_cli.retire(store, data[1], was, hold_lock=_no_kernel)
    message.write_bytes(kept)
    lines = keys_cli.retire(store, data[1], was, hold_lock=_no_kernel)
    assert f"key {was} is retired" in lines[0]
    assert _orders(data) == [0, 1, 2]
    kernel = NSBOSKernel()
    assert kernel.data_plane.state_cipher.key_ids == {_opened(data).active("state").id}
    # The store does not open a file under the retired key.
    message.write_text(json.dumps(envelope))
    assert _sealed_key_id(message.read_bytes()) == was
    with pytest.raises(StateKeyError, match="another master key"):
        _open_state(message, kernel.data_plane.state_cipher)
    message.write_bytes(kept)
    lines = keys_cli.destroy(store, data[1], was, was, hold_lock=_no_kernel)
    assert f"key {was} is removed from the keystore" in lines[0]
    NSBOSKernel()


# -- the command line ------------------------------------------------------------------


def test_the_command_line(data, capsys):
    env = data[1]
    assert keys_cli.cli(["rotate", "--purpose", "state", "--rewrite"], env) == 1
    assert "agent state is moved to a new state key with `state rewrite`" in (
        capsys.readouterr().err
    )
    assert _opened(data).serial == 1
    assert keys_cli.cli(["rotate", "--purpose", "state"], env) == 0
    assert "new state key" in capsys.readouterr().out
    assert state_cli.cli(["rewrite"], env) == 0
    assert "5 rewritten under state key" in capsys.readouterr().out
    assert state_cli.cli(["status"], env) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["key_ids"] == [_opened(data).active("state").id]


def test_nothing_is_rewritten_while_a_state_file_names_a_key_the_store_lacks(data):
    _rotate_state(data)
    tasks = data[0] / "agents" / "tasks" / "tasks.json"
    envelope = json.loads(tasks.read_text())
    envelope["key_id"] = "ab" * 16
    tasks.write_text(json.dumps(envelope))
    before = _ids(data)
    with pytest.raises(state_cli.MigrationError, match="belong to another master key"):
        _rewrite(data)
    assert _ids(data) == before and _entries(data, "state_rewritten") == []


def test_only_state_files_are_asked_which_key_they_name(data):
    was = _opened(data).active("state").id
    comm = data[0] / "agents" / "comm"
    envelope = {"format": "ngari-encrypted-v1", "key_id": was, "token": "x"}
    (comm / "notes.enc.json").write_text(json.dumps(envelope))
    (comm / "orders_backup.enc.json.bak").write_text(json.dumps(envelope))
    assert _ids(data) == {was: 5}


# -- agent state under an AES-256 state key ---------------------------------------------


def _token(path) -> bytes:
    import base64

    return base64.urlsafe_b64decode(json.loads(path.read_text())["token"])


def test_a_state_key_made_by_a_rotation_is_an_aes_256_key_and_seals_for_a_name():
    from cryptography.fernet import InvalidToken

    from core.kernel.data_plane import record_cipher

    first = keystore.from_master(Fernet.generate_key())
    second = keystore.rotated(first, "state")
    assert first.active("state").algorithm == "fernet"
    assert second.active("state").algorithm == "aes-256-gcm"
    keys = keystore.working_keys(second)
    cipher = StateCipher.of(keys.state, keys.state_id, keys.state_older)
    assert cipher.algorithm == "aes-256-gcm" and cipher.binds_names
    token = cipher.encrypt(b"state", "registry")
    assert cipher.decrypt(token, None, "registry") == b"state"
    assert cipher.decrypt(token, keys.state_id, "registry") == b"state"
    for name in ("tasks", "", "Registry"):
        with pytest.raises(InvalidToken):
            cipher.decrypt(token, None, name)
    for damaged in (change_char(token, -5), "not base64 !!", "", 7):
        with pytest.raises(InvalidToken):
            cipher.decrypt(damaged, None, "registry")
    # The record it is: AES-256-GCM that names the state key, sealed as
    # agent state and not as a stored record.
    import base64

    blob = base64.urlsafe_b64decode(token)
    key = second.active("state")
    assert record_cipher.key_id_of(blob) == key.id
    assert (
        record_cipher.unseal(key.secret, "registry", blob, b"ngari-state-v1")
        == b"state"
    )
    with pytest.raises(InvalidToken):
        record_cipher.unseal(key.secret, "registry", blob)  # as a record
    # State the Fernet key wrote is read by its id, whatever name is given.
    old_id, old_key = keys.state_older[0]
    before = Fernet(bytes(old_key)).encrypt(b"before").decode()
    assert cipher.decrypt(before, old_id, "registry") == b"before"
    assert cipher.decrypt(before, old_id, "anything") == b"before"
    # A cipher of one master key writes Fernet as it did.
    master = Fernet.generate_key()
    plain = StateCipher(master)
    assert plain.algorithm == "fernet"
    assert plain.decrypt(plain.encrypt(b"x", "registry"), None, "tasks") == b"x"


def test_the_name_a_state_file_is_sealed_for_ignores_whether_it_is_encrypted():
    from core.kernel.agent_runtime import _state_name

    assert _state_name("agents/registry/registry.json") == "registry"
    assert _state_name("agents/tasks/tasks.json") == "tasks"
    name = "orders_20261121_101010_123456_0a1b2c3d"
    assert (
        _state_name(f"comm/{name}.json") == _state_name(f"comm/{name}.enc.json") == name
    )
    assert _state_name("comm/notes.txt") == "notes.txt"


def test_after_a_state_rotation_new_state_is_aes_256_gcm_and_old_state_is_read(data):
    was = _opened(data).active("state")
    _rotate_state(data)
    now = _opened(data).active("state")
    assert (was.algorithm, now.algorithm) == ("fernet", "aes-256-gcm")
    kernel = NSBOSKernel()
    kernel.publish_event("orders", {"n": 3})
    assert _orders(data) == [0, 1, 2, 3]
    comm = data[0] / "agents" / "comm"
    kinds = {}
    for path in comm.glob("*.enc.json"):
        envelope = json.loads(path.read_text())
        assert envelope["format"] == "ngari-encrypted-v1"
        kinds.setdefault(envelope["key_id"], []).append(envelope["token"][:5])
    assert set(kinds) == {was.id, now.id}
    assert all(t == "gAAAA" for t in kinds[was.id])  # Fernet tokens
    assert all(t == "TkdBM" for t in kinds[now.id])  # "NGA1" in base64
    _rewrite(data)
    for path in comm.glob("*.enc.json"):
        blob = _token(path)
        assert blob[:4] == b"NGA1" and blob[4:20] == bytes.fromhex(now.id)
    assert _orders(data) == [0, 1, 2, 3]
    NSBOSKernel()


def test_state_copied_from_one_file_into_another_does_not_open_there(data):
    _rotate_state(data)
    _rewrite(data)
    agents = data[0] / "agents"
    cipher = SovereignDataPlane(str(_store(data))).state_cipher
    registry = agents / "registry" / "registry.json"
    tasks = agents / "tasks" / "tasks.json"
    good = tasks.read_bytes()
    assert _open_state(tasks, cipher)[1] is True
    tasks.write_bytes(registry.read_bytes())  # the registry, in the task file's place
    with pytest.raises(ValueError, match=r"damaged encrypted state \(InvalidToken\)"):
        _open_state(tasks, cipher)
    tasks.write_bytes(good)
    # One message's contents under another message's name.
    first, second = sorted((agents / "comm").glob("*.enc.json"))[:2]
    kept = second.read_bytes()
    second.write_bytes(first.read_bytes())
    with pytest.raises(ValueError, match="damaged encrypted state"):
        _open_state(second, cipher)
    second.write_bytes(kept)
    assert _orders(data) == [0, 1, 2]


def test_decrypting_and_encrypting_again_keeps_each_file_sealed_for_its_own_name(
    data, capsys
):
    _rotate_state(data)
    _rewrite(data)
    before = _orders(data)
    assert state_cli.cli(["decrypt"], data[1], hold_lock=_no_kernel) == 0
    assert _ids(data) == {}
    assert state_cli.cli(["encrypt"], data[1], hold_lock=_no_kernel) == 0
    capsys.readouterr()
    now = _opened(data).active("state").id
    assert _ids(data) == {now: 5}
    assert _orders(data) == before
    # The registry and the task file open as themselves, and a start sets
    # nothing aside as damaged.
    agents = data[0] / "agents"
    cipher = SovereignDataPlane(str(_store(data))).state_cipher
    for path in (
        agents / "registry" / "registry.json",
        agents / "tasks" / "tasks.json",
    ):
        raw, sealed = _open_state(path, cipher)
        assert sealed and json.loads(raw)
    NSBOSKernel()
    assert state_cli.status(data[0], data[1])["set_aside"] == []


def test_state_that_would_not_open_again_is_never_written(data, monkeypatch):
    from core.kernel.agent_runtime import _seal

    _rotate_state(data)
    cipher = SovereignDataPlane(str(_store(data))).state_cipher
    path = data[0] / "agents" / "registry" / "registry.json"
    assert json.loads(_seal(b"{}", cipher, path))["key_id"] == cipher.key_id
    monkeypatch.setattr(
        type(cipher), "decrypt", lambda self, token, key_id=None, name="": b"other"
    )
    with pytest.raises(RuntimeError, match="did not decrypt to what was written"):
        _seal(b"{}", cipher, path)


def test_a_new_passphrase_store_seals_its_state_with_aes_256_gcm(tmp_path, monkeypatch):
    from core.kernel.data_plane import passphrase

    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    secret = tmp_path / "store.pass"
    secret.write_bytes(b"a store passphrase")
    secret.chmod(0o600)
    for name, value in {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "passphrase",
        "NGARI_PASSPHRASE_FILE": str(secret),
        "NGARI_ENCRYPT_STATE": "1",
    }.items():
        monkeypatch.setenv(name, value)
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    assert kernel.data_plane.state_cipher.algorithm == "aes-256-gcm"
    registry = tmp_path / "data" / "agents" / "registry" / "registry.json"
    assert _token(registry)[:4] == b"NGA1"
    NSBOSKernel()  # and it is read back at the next start


def test_a_state_save_that_crosses_a_state_key_rotation_names_the_key_it_used(data):
    from core.kernel.agent_runtime import _seal

    cipher = SovereignDataPlane(str(_store(data))).state_cipher
    old_id = cipher.key_id
    real = cipher.decrypt
    turned = []

    def decrypt(*args, **kwargs):
        out = real(*args, **kwargs)
        if not turned:
            # The state key changes, as the kernel's rotation on another
            # thread does, after the token is made and before it is named.
            turned.append(True)
            keys_cli.rotate(_store(data), data[1], "state", hold_lock=_no_kernel)
            fresh = SovereignDataPlane(str(_store(data))).state_cipher
            cipher._use(fresh._now[1], fresh.key_id,
                        [(i, k) for i, k in fresh._keys.items() if i != fresh.key_id])  # fmt: skip
        return out

    cipher.decrypt = decrypt
    path = data[0] / "agents" / "registry" / "registry.json"
    sealed = json.loads(_seal(b'{"agents": {}}', cipher, path))
    cipher.decrypt = real
    assert cipher.key_id != old_id
    assert sealed["key_id"] == old_id  # the key the token is under
    path.write_text(json.dumps(sealed))
    assert _open_state(path, cipher) == (b'{"agents": {}}', True)


def test_a_key_change_while_the_token_is_made_does_not_split_key_and_id(data):
    from core.kernel.agent_runtime import _seal

    cipher = SovereignDataPlane(str(_store(data))).state_cipher
    old_id = cipher.key_id
    keys_cli.rotate(_store(data), data[1], "state", hold_lock=_no_kernel)
    fresh = SovereignDataPlane(str(_store(data))).state_cipher
    real = cipher._encrypt_with

    def encrypt_with(key_id, key, payload, name):
        token = real(key_id, key, payload, name)
        # The kernel's rotation lands here, on another thread: after the
        # token is made under the old key and before the save goes on.
        older = [(i, k) for i, k in fresh._keys.items() if i != fresh.key_id]
        cipher._use(fresh._now[1], fresh.key_id, older)
        return token

    cipher._encrypt_with = encrypt_with
    path = data[0] / "agents" / "registry" / "registry.json"
    sealed = json.loads(_seal(b'{"agents": {}}', cipher, path))
    del cipher._encrypt_with
    assert cipher.key_id == fresh.key_id != old_id
    assert sealed["key_id"] == old_id
    path.write_text(json.dumps(sealed))
    assert _open_state(path, cipher) == (b'{"agents": {}}', True)


def test_a_restore_names_state_under_a_state_key_it_does_not_restore(data, tmp_path):
    store, env = _store(data), data[1]
    older = tmp_path / "older.json"
    keys_cli.export_recovery(store, env, older, b"correct horse battery")
    _rotate_state(data)
    _rewrite(data)  # every state file under the new state key now
    new_id = _opened(data).active("state").id
    for path in (store / "keys").iterdir():
        path.unlink()
    lines = keys_cli.restore(store, env, older, b"correct horse battery")
    (said,) = [x for x in lines if "state key this keystore does not hold" in x]
    assert said.startswith("5 encrypted agent state files name a state key")
    assert new_id[:16] in said


def test_a_restore_that_holds_every_state_key_says_nothing_of_state(data, tmp_path):
    store, env = _store(data), data[1]
    bundle = tmp_path / "now.json"  # the fixture wrote bundle.json
    keys_cli.export_recovery(store, env, bundle, b"correct horse battery")
    for path in (store / "keys").iterdir():
        path.unlink()
    lines = keys_cli.restore(store, env, bundle, b"correct horse battery")
    assert not any("state key this keystore does not hold" in x for x in lines)
    assert _orders(data) == [0, 1, 2]
