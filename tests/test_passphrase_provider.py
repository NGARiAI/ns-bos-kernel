"""The passphrase key provider (core/kernel/data_plane/passphrase.py): a
keystore under a key-encryption key that is on no disk, derived from an
operator's passphrase with PBKDF2-HMAC-SHA256. The passphrase comes from a
terminal or a file whose path is given, never from an environment variable;
without either the provider says it cannot start unattended. A wrong
passphrase opens nothing and no key is made in its place."""

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.kernel import NSBOSKernel
from core.kernel.data_plane import (
    SovereignDataPlane,
    check_audit_chain,
    keys_cli,
    keystore,
    passphrase,
    recovery,
)
from core.kernel.data_plane.keys import (
    KeyProviderError,
    create_provider,
    provider_from_env,
)
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.passphrase import PassphraseKeyProvider

STORE_PASS = b"a store passphrase"
BUNDLE_PASS = b"correct horse battery"


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


@pytest.fixture(autouse=True)
def quicker(monkeypatch):
    """The fewest PBKDF2 iterations the files may name, to keep the run short."""
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)


def _secret_file(tmp_path, name, value) -> str:
    path = tmp_path / name
    path.write_bytes(value + b"\n")
    path.chmod(0o600)
    return str(path)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """The settings of a store on the passphrase provider, its passphrase
    in a file only the owner can read."""
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "passphrase",
        "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "store.pass", STORE_PASS),
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return env


@pytest.fixture
def store(env, tmp_path):
    """A store made on the passphrase provider, with three records."""
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return store


def _keys(store) -> set[str]:
    return {p.name for p in (store / "keys").iterdir()} - {".lock"}


def _entries(store, action=None) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if action is None or e["action"] == action]


def _reads_everything(store) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    assert plane.verify_audit_integrity()
    return plane


def _provider(store, env) -> PassphraseKeyProvider:
    return PassphraseKeyProvider.from_env(store / "keys", env)


# -- a store made on it ----------------------------------------------------------------


def test_the_first_start_makes_a_keystore_and_a_salt_and_no_key_is_on_disk(
    store, env, tmp_path
):
    assert _keys(store) == {"keystore.json", passphrase.PARAMS_NAME}
    for name in _keys(store):
        assert (store / "keys" / name).stat().st_mode & 0o777 == 0o600
    params = json.loads((store / "keys" / passphrase.PARAMS_NAME).read_text())
    assert set(params) == passphrase.PARAMS_FIELDS and params["version"] == 1
    assert params["kdf"] == {"name": "pbkdf2-hmac-sha256",
                             "iterations": passphrase.ITERATIONS}  # fmt: skip
    salt = base64.b64decode(params["salt"])
    assert len(salt) == 16
    # The key-encryption key is PBKDF2-HMAC-SHA256 of the passphrase and the salt.
    kek = hashlib.pbkdf2_hmac("sha256", STORE_PASS, salt, passphrase.ITERATIONS, 32)
    provider = _provider(store, env)
    assert provider.kek() == kek
    opened = keystore.load((store / "keys" / "keystore.json").read_bytes(), kek)
    assert [(k.purpose, k.origin, k.state) for k in opened.keys] == [
        ("records", "generated", "active"), ("state", "generated", "active"),
        ("audit", "generated", "active"),
    ]  # fmt: skip
    assert len({k.secret for k in opened.keys}) == 3
    # Neither that key, nor a working key, nor the passphrase is in the data.
    data = b"".join(p.read_bytes() for p in store.rglob("*") if p.is_file())
    for secret in (kek, kek.hex().encode(), base64.b64encode(kek), STORE_PASS,
                   *(k.secret for k in opened.keys),
                   *(k.fernet_key() for k in opened.keys)):  # fmt: skip
        assert secret not in data
    _reads_everything(store)


def test_the_real_cost_of_a_guess_is_600000_rounds(monkeypatch):
    monkeypatch.undo()
    assert passphrase.ITERATIONS == 600_000 and passphrase.MIN_PASSPHRASE == 12
    data, salt, iterations = passphrase.new_params()
    assert iterations == 600_000 and len(salt) == 16
    assert json.loads(data)["kdf"]["iterations"] == 600_000
    assert passphrase.new_params()[1] != salt
    assert passphrase.derive(b"x" * 12, salt, 100_000) == hashlib.pbkdf2_hmac(
        "sha256", b"x" * 12, salt, 100_000, 32
    )


def test_the_keystore_is_recorded_before_it_is_put_in_place(store, env):
    digest = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    entries = _entries(store)
    assert [e["action"] for e in entries[:2]] == ["keystore_change", "key_provider"]
    made = entries[0]
    assert made["actor"] == "system" and made["resource"] == "keystore.json"
    assert made["details"] == {
        "sha256": digest, "previous": None, "serial": 1, "reason": "created",
    }  # fmt: skip
    audit = keystore.working_keys(_provider(store, env).open_keystore()).audit
    assert made["key"] == audit.id and "mac" in made
    assert check_audit_chain(store / "audit" / "sovereign_audit.log", audit) is None
    assert entries[1]["details"]["hardware_bound"] is False
    assert entries[1]["details"]["ok"] is True
    # A second start makes nothing and records no keystore.
    _reads_everything(store)
    assert len(_entries(store, "keystore_change")) == 1


def test_the_provider_is_chosen_by_name_and_reports_how_the_keys_are_held(store, env):
    assert isinstance(provider_from_env(store / "keys", env), PassphraseKeyProvider)
    assert isinstance(create_provider("PassPhrase", store / "keys", env),
                      PassphraseKeyProvider)  # fmt: skip
    plane = SovereignDataPlane(str(store))
    facts = plane.key_provider.describe()
    data = (store / "keys" / "keystore.json").read_bytes()
    assert facts["provider"] == "passphrase" and facts["hardware_bound"] is False
    assert "derived from an operator passphrase" in facts["at_rest"]
    assert "not on disk" in facts["at_rest"]
    assert (facts["salt_file_mode"], facts["keystore_file_mode"]) == ("0o600", "0o600")
    assert facts["keystore"] == {
        "serial": 1, "changed": keystore.summary(data)["changed"],
        "sha256": keystore.digest(data), "keys": 3,
    }  # fmt: skip
    assert (facts["passphrase_from"], facts["starts_unattended"]) == ("file", True)
    assert facts["opened_this_process"] is True and facts["ok"] is True
    assert plane.export_compliance_report()["key_provider"]["ok"] is True
    assert STORE_PASS.decode() not in json.dumps(facts)
    # Not ok until opened, with a file others can read, or beside a plaintext key.
    assert _provider(store, env).describe()["ok"] is False
    (store / "keys" / "keystore.json").chmod(0o644)
    assert plane.key_provider.describe()["ok"] is False
    (store / "keys" / "keystore.json").chmod(0o600)
    (store / "keys" / "master.key").write_bytes(b"x")
    facts = plane.key_provider.describe()
    assert facts["plaintext_key_present"] is True and facts["ok"] is False
    (store / "keys" / "master.key").unlink()
    typed = PassphraseKeyProvider(store / "keys", prompt=lambda new: STORE_PASS)
    typed.working_keys()
    assert (typed.describe()["passphrase_from"], typed.describe()["starts_unattended"]) == (
        "terminal", False,
    )  # fmt: skip


def test_a_kernel_runs_on_it_with_its_state_encrypted(env, tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    kernel.publish_event("orders", {"n": 1})
    kernel.data_plane.store_encrypted("note", {"n": 1})
    again = NSBOSKernel()
    assert again.data_plane.retrieve_decrypted("note") == {"n": 1}
    assert again.data_plane.key_provider.name == "passphrase"
    registry = tmp_path / "data" / "agents" / "registry" / "registry.json"
    assert json.loads(registry.read_text())["format"] == "ngari-encrypted-v1"


# -- the passphrase --------------------------------------------------------------------


def test_another_passphrase_opens_nothing_and_changes_nothing(store, env, tmp_path):
    before = {p: p.read_bytes() for p in (store / "keys").iterdir()}
    wrong = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "w", b"x" * 20)}
    with pytest.raises(KeyProviderError, match="the passphrase does not open .*it is "
                       "wrong, or the keystore is under another passphrase"):  # fmt: skip
        PassphraseKeyProvider.from_env(store / "keys", wrong).working_keys()
    os.environ["NGARI_PASSPHRASE_FILE"] = wrong["NGARI_PASSPHRASE_FILE"]
    with pytest.raises(KeyProviderError, match="the passphrase does not open"):
        SovereignDataPlane(str(store))
    assert {p: p.read_bytes() for p in (store / "keys").iterdir()} == before
    os.environ["NGARI_PASSPHRASE_FILE"] = env["NGARI_PASSPHRASE_FILE"]
    _reads_everything(store)


def test_without_a_terminal_or_a_file_it_says_it_cannot_start_unattended(
    store, env, monkeypatch
):
    monkeypatch.delenv("NGARI_PASSPHRASE_FILE")
    # A passphrase in the environment is not looked at.
    monkeypatch.setenv("NGARI_PASSPHRASE", STORE_PASS.decode())
    monkeypatch.setenv("NGARI_STORE_PASSPHRASE", STORE_PASS.decode())
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    with pytest.raises(KeyProviderError) as info:
        SovereignDataPlane(str(store))
    text = str(info.value)
    assert (
        "cannot start unattended" in text
        and "NGARI_PASSPHRASE_FILE naming a file" in text
    )
    assert "has no TPM gets no protection at rest from this provider" in text
    assert STORE_PASS.decode() not in text


def test_at_a_terminal_a_new_passphrase_is_typed_twice_and_an_old_one_once(
    tmp_path, monkeypatch
):
    asked = []
    answers = iter([STORE_PASS.decode()] * 5)

    def typed(prompt):
        asked.append(prompt)
        return next(answers)

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(passphrase.getpass, "getpass", typed)
    keys_dir = tmp_path / "sovereign" / "keys"
    first = PassphraseKeyProvider(keys_dir)
    first.working_keys()
    assert asked == ["Store passphrase: ", "Again: "]
    first.kek(), first.fresh().kek(), first.working_keys()  # asked once, kept
    assert len(asked) == 2
    PassphraseKeyProvider(keys_dir).working_keys()
    assert asked[2:] == ["Store passphrase: "]


def test_two_passphrases_that_differ_make_nothing(tmp_path, monkeypatch):
    answers = iter([STORE_PASS.decode(), "something else typed"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(passphrase.getpass, "getpass", lambda prompt: next(answers))
    keys_dir = tmp_path / "sovereign" / "keys"
    with pytest.raises(KeyProviderError, match="the passphrases did not match"):
        PassphraseKeyProvider(keys_dir).working_keys()
    assert not keys_dir.exists() or _keys(tmp_path / "sovereign") == set()


@pytest.mark.parametrize("given", [b"", b"short", b"eleven char"])
def test_a_passphrase_under_twelve_characters_is_refused(tmp_path, given):
    keys_dir = tmp_path / "sovereign" / "keys"
    path = _secret_file(tmp_path, "p", given)
    with pytest.raises(KeyProviderError, match="at least 12 characters"):
        PassphraseKeyProvider(keys_dir, passphrase_file=path).working_keys()
    assert not keys_dir.exists()
    assert len(b"twelve chars") == 12
    PassphraseKeyProvider(
        keys_dir, passphrase_file=_secret_file(tmp_path, "q", b"twelve chars")
    ).working_keys()


def test_a_passphrase_file_others_can_read_is_no_passphrase(store, env, tmp_path):
    path = tmp_path / "store.pass"
    for mode in (0o644, 0o640, 0o604):
        path.chmod(mode)
        with pytest.raises(
            KeyProviderError, match="can be read or changed by others .*0600"
        ):
            _provider(store, env).working_keys()
    path.chmod(0o400)
    _provider(store, env).working_keys()
    path.chmod(0o600)
    with pytest.raises(KeyProviderError, match="cannot read the passphrase file"):
        PassphraseKeyProvider(
            store / "keys", passphrase_file=tmp_path / "none"
        ).working_keys()
    path.write_bytes(b"x" * 5000)
    with pytest.raises(KeyProviderError, match="too large to be a passphrase"):
        _provider(store, env).working_keys()


def test_the_line_ending_of_the_file_is_not_part_of_the_passphrase(tmp_path):
    keys_dir = tmp_path / "sovereign" / "keys"
    plain = tmp_path / "plain"
    plain.write_bytes(STORE_PASS)
    plain.chmod(0o600)
    PassphraseKeyProvider(keys_dir, passphrase_file=plain).working_keys()
    for ending in (b"\n", b"\r\n"):
        other = tmp_path / "ending"
        other.write_bytes(STORE_PASS + ending)
        other.chmod(0o600)
        PassphraseKeyProvider(keys_dir, passphrase_file=other).working_keys()
    other.write_bytes(STORE_PASS + b" \n")  # a space is a character
    with pytest.raises(KeyProviderError, match="does not open"):
        PassphraseKeyProvider(keys_dir, passphrase_file=other).working_keys()


# -- failing closed --------------------------------------------------------------------


def _refused(store, match):
    before = {p.name: p.read_bytes() for p in (store / "keys").iterdir()}
    with pytest.raises(KeyProviderError, match=match):
        SovereignDataPlane(str(store))
    assert {p.name: p.read_bytes() for p in (store / "keys").iterdir()} == before


def test_a_keystore_without_its_salt_stops_the_start(store, tmp_path):
    (store / "keys" / passphrase.PARAMS_NAME).rename(tmp_path / "salt.away")
    _refused(store, "the salt its key-encryption key is derived with is not at")
    (store / "keys" / "kek.sealed").write_text("{}")
    _refused(store, r"kek.sealed is there: the tpm2 provider's")


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b.update(version=2),
        lambda b: b.update(extra=1),
        lambda b: b.pop("kdf"),
        lambda b: b["kdf"].update(name="scrypt"),
        lambda b: b["kdf"].update(iterations=1000),
        lambda b: b["kdf"].update(iterations=10**9),
        lambda b: b["kdf"].update(iterations="600000"),
        lambda b: b["kdf"].update(n=1),
        lambda b: b.update(salt="AAAA"),
        lambda b: b.update(salt="%%%"),
        lambda b: b.update(salt=5),
    ],
)
def test_a_salt_file_that_is_not_one_stops_the_start(store, change):
    path = store / "keys" / passphrase.PARAMS_NAME
    body = json.loads(path.read_text())
    change(body)
    path.write_text(json.dumps(body))
    _refused(store, r"is not a valid salt file \(\w+\)")
    path.write_text("not json")
    _refused(store, "is not a valid salt file")


def test_a_changed_salt_or_keystore_stops_the_start(store):
    path = store / "keys" / passphrase.PARAMS_NAME
    good = path.read_bytes()
    body = json.loads(good)
    body["salt"] = base64.b64encode(bytes(16)).decode()
    path.write_text(json.dumps(body))
    _refused(store, "the passphrase does not open")
    path.write_bytes(good)
    stored = store / "keys" / "keystore.json"
    body = json.loads(stored.read_text())
    body["keys"][0]["state"] = "retired"
    stored.write_text(json.dumps(body))
    _refused(store, "keystore was changed after it was written")


def test_a_store_with_data_and_no_keystore_is_not_given_a_new_one(store, tmp_path):
    for path in (store / "keys").iterdir():
        path.rename(tmp_path / f"away-{path.name}")
    with pytest.raises(KeyProviderError, match="has no key, and encrypted data exists"):
        SovereignDataPlane(str(store))
    assert _keys(store) == set()


@pytest.mark.parametrize("other", ["master.key", "master.key.sealed"])
def test_no_keystore_is_made_beside_another_providers_key(env, tmp_path, other):
    keys_dir = tmp_path / "data" / "sovereign" / "keys"
    keys_dir.mkdir(parents=True)
    (keys_dir / other).write_bytes(b"another provider's")
    with pytest.raises(KeyProviderError, match="a key of another provider exists at"):
        SovereignDataPlane(str(tmp_path / "data" / "sovereign"))
    assert {p.name for p in keys_dir.iterdir()} == {other}


def test_there_is_no_single_master_key_to_ask_for(store, env):
    with pytest.raises(KeyProviderError, match="no single master key"):
        _provider(store, env).load_or_create()


# -- the key commands on a passphrase store ---------------------------------------------


def test_the_keystore_commands_work_on_a_passphrase_store(store, env, tmp_path):
    first = _provider(store, env).open_keystore().active("records").id
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    keys_cli.rotate(store, env, "state", hold_lock=_no_kernel)
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    plane = _reads_everything(store)
    plane.store_encrypted("after", {"n": 9})
    assert _provider(store, env).open_keystore().serial == 4
    lines = keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)
    assert lines[-1].startswith("3 rewritten")
    keys_cli.retire(store, env, first, hold_lock=_no_kernel)
    keys_cli.destroy(store, env, first, first, hold_lock=_no_kernel)
    assert first not in {k.id for k in _provider(store, env).open_keystore().keys}
    assert keys_cli.current_keys(store, env).state_id
    facts = keys_cli.status(store, env)
    assert facts["selected_provider"] == "passphrase"
    assert facts["keystore"]["contents"]["serial"] == 6
    _reads_everything(store)
    # An older keystore put back is refused, and the one in place can be accepted.
    path = store / "keys" / "keystore.json"
    kek = _provider(store, env).kek()
    import dataclasses

    opened = keystore.load(path.read_bytes(), kek)
    path.write_bytes(keystore.dump(dataclasses.replace(opened, serial=9), kek))
    with pytest.raises(KeyProviderError, match="last recorded another keystore file"):
        SovereignDataPlane(str(store))
    keys_cli.accept_keystore(store, env)
    _reads_everything(store)


# -- the recovery bundle ----------------------------------------------------------------


def test_a_forgotten_passphrase_is_recovered_with_the_bundle_and_a_new_one(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    lines = keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    assert "restores the store on its own" in lines[1]
    assert recovery.format_version(bundle.read_bytes()) == 3
    old_kek = _provider(store, env).kek()
    # The passphrase is gone. A new one, in its own file, and the bundle.
    new = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "new.pass",
                                                        b"a new store passphrase")}  # fmt: skip
    said = keys_cli.restore(store, new, bundle, BUNDLE_PASS, actor="operator:ana")
    assert "wrapped under a key the new store passphrase gives" in said[0]
    assert said[-1] == "Start the kernel with NGARI_KEY_PROVIDER=passphrase."
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", new["NGARI_PASSPHRASE_FILE"])
    plane = _reads_everything(store)
    assert _provider(store, new).kek() != old_kek
    assert _provider(store, new).open_keystore().serial == 2
    # The old passphrase opens nothing any more.
    with pytest.raises(KeyProviderError, match="the passphrase does not open"):
        _provider(store, env).working_keys()
    digest = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    announced, done = _entries(store, "keystore_change")[-2:]
    assert announced["details"]["reason"] == "restored"
    assert announced["details"]["sha256"] == digest and announced["details"]["previous"]
    assert done["details"]["reason"] == "completed"
    (restored,) = _entries(store, "key_restored")
    assert (restored["actor"], restored["resource"]) == ("operator:ana", "passphrase")
    assert restored["details"] == {"keystore": digest} and "mac" in restored
    plane.store_encrypted("after", {"n": 1})
    assert plane.verify_audit_integrity()


def test_at_a_terminal_a_restore_asks_for_a_new_store_passphrase(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    asked = []
    answers = iter(["a new store passphrase"] * 2)

    def typed(prompt):
        asked.append(prompt)
        return next(answers)

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(passphrase.getpass, "getpass", typed)
    monkeypatch.delenv("NGARI_PASSPHRASE_FILE")
    at_terminal = {k: v for k, v in env.items() if k != "NGARI_PASSPHRASE_FILE"}
    keys_cli.restore(store, at_terminal, bundle, BUNDLE_PASS)
    assert asked == ["New store passphrase: ", "Again: "]
    # The store opens with the passphrase that was typed.
    typed = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(
        tmp_path, "typed.pass", b"a new store passphrase")}  # fmt: skip
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", typed["NGARI_PASSPHRASE_FILE"])
    _reads_everything(store)
    assert _provider(store, typed).kek()


def _snapshot(root):
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_two_new_passphrases_that_differ_leave_the_store_as_it_was(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    before = _snapshot(store)
    answers = iter(["a new store passphrase", "another one typed instead"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(passphrase.getpass, "getpass", lambda prompt: next(answers))
    at_terminal = {k: v for k, v in env.items() if k != "NGARI_PASSPHRASE_FILE"}
    monkeypatch.delenv("NGARI_PASSPHRASE_FILE")
    with pytest.raises(KeyProviderError, match="the passphrases did not match"):
        keys_cli.restore(store, at_terminal, bundle, BUNDLE_PASS)
    assert _snapshot(store) == before


def test_a_restore_with_no_terminal_and_no_file_names_the_setting(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    monkeypatch.delenv("NGARI_PASSPHRASE_FILE")
    at_terminal = {k: v for k, v in env.items() if k != "NGARI_PASSPHRASE_FILE"}
    with pytest.raises(KeyProviderError, match="NGARI_PASSPHRASE_FILE"):
        keys_cli.restore(store, at_terminal, bundle, BUNDLE_PASS)


def test_the_bundle_alone_restores_a_store_whose_keys_directory_is_gone(
    store, env, tmp_path
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    said = keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert "keys restored to" in said[0]
    assert _keys(store) == {"keystore.json", passphrase.PARAMS_NAME}
    _reads_everything(store)
    assert _entries(store, "keystore_change")[-1]["details"]["previous"] is None


def test_a_restore_cut_short_is_finished_by_running_it_again(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    new = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "new.pass",
                                                        b"a new store passphrase")}  # fmt: skip

    class PowerCut(BaseException):
        pass

    def cut(self, data):
        raise PowerCut

    with monkeypatch.context() as patch:
        # The new salt is beside the old one; the keystore is still the old one.
        patch.setattr(PassphraseKeyProvider, "replace_keystore", cut)
        with pytest.raises(PowerCut):
            keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    # The store opens as it did, with the passphrase it had.
    assert _provider(store, env).working_keys()
    with pytest.raises(KeyProviderError, match="the passphrase does not open"):
        _provider(store, new).working_keys()
    lines = keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    assert any("a salt no keystore uses was set aside as" in x for x in lines)
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", new["NGARI_PASSPHRASE_FILE"])
    _reads_everything(store)


def test_a_restore_never_replaces_what_it_cannot_prove(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    before = {p.name: p.read_bytes() for p in (store / "keys").iterdir()}

    def unchanged():
        return {p.name: p.read_bytes() for p in (store / "keys").iterdir()} == before

    with pytest.raises(KeyProviderError, match="passphrase is wrong or the bundle"):
        keys_cli.restore(store, env, bundle, b"another bundle passphrase")
    with pytest.raises(MigrationError, match="--pcrs binds a key to a TPM"):
        keys_cli.restore(store, env, bundle, BUNDLE_PASS, "sha256:7")
    older = tmp_path / "v2.json"
    from cryptography.fernet import Fernet

    older.write_bytes(recovery.wrap(Fernet.generate_key(), BUNDLE_PASS))
    with pytest.raises(MigrationError, match="restores a version 3 bundle"):
        keys_cli.restore(store, env, older, BUNDLE_PASS)
    assert unchanged()
    # A keystore on disk the bundle's key does not open.
    path = store / "keys" / "keystore.json"
    opened = _provider(store, env).open_keystore()
    path.write_bytes(keystore.dump(opened, keystore.new_kek()))
    with pytest.raises(MigrationError, match="does not open with the bundle's key-enc"):
        keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    path.write_bytes(before["keystore.json"])
    # A new keystore that would not hold the same keys.
    real = keystore.rewrapped

    def loses_a_key(base, **kwargs):
        import dataclasses

        after = real(base, **kwargs)
        keys = (keystore.make_key("records"), *after.keys[1:])
        return dataclasses.replace(after, keys=keys)

    monkeypatch.setattr(keys_cli.keystore, "rewrapped", loses_a_key)
    with pytest.raises(MigrationError, match="does not hold the keys the bundle"):
        keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert unchanged()
    monkeypatch.setattr(keys_cli.keystore, "rewrapped", real)
    _reads_everything(store)


def test_a_keystore_on_disk_older_than_the_bundles_is_not_built_on(
    store, env, tmp_path
):
    path = store / "keys" / "keystore.json"
    first = path.read_bytes()
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    path.write_bytes(first)  # the keystore from before the rotation
    before = {p.name: p.read_bytes() for p in (store / "keys").iterdir()}
    with pytest.raises(MigrationError, match=r"\(serial 1\) is older than the bundle"):
        keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert {p.name: p.read_bytes() for p in (store / "keys").iterdir()} == before


def test_the_command_line(store, env, tmp_path, capsys):
    secret = _secret_file(tmp_path, "bundle.pass", BUNDLE_PASS)
    out = tmp_path / "b.json"
    argv = ["export-recovery", "--out", str(out), "--passphrase-file", secret]
    assert keys_cli.cli(argv, env) == 0
    assert "recovery bundle written to" in capsys.readouterr().out
    assert keys_cli.cli(["rotate"], env) == 0
    assert "new records key" in capsys.readouterr().out
    argv = ["restore", "--bundle", str(out), "--passphrase-file", secret]
    assert keys_cli.cli(argv, env) == 0
    shown = capsys.readouterr().out
    assert "which is newer than the bundle's copy" in shown
    assert STORE_PASS.decode() not in shown and BUNDLE_PASS.decode() not in shown
    _reads_everything(store)


# -- moving a store off a plaintext master key ------------------------------------------


@pytest.fixture
def plain(tmp_path, monkeypatch):
    """(store, env, master key): a store on the file provider, as every
    install without a TPM is: three records and an audit log. env is what
    the passphrase provider will be given."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "passphrase",
        "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "store.pass", STORE_PASS),
    }
    return store, env, (store / "keys" / "master.key").read_bytes()


def _snapshot(store) -> dict:
    return {
        str(p.relative_to(store)): p.read_bytes()
        for p in sorted(store.rglob("*"))
        if p.is_file() and p.parent.name != "audit" and p.name != ".lock"
    }


def _on_passphrase(store, env, monkeypatch) -> SovereignDataPlane:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return _reads_everything(store)


def _on_file(store, monkeypatch) -> SovereignDataPlane:
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    return _reads_everything(store)


def _migrate(store, env, tmp_path, name="bundle.json"):
    return keys_cli.migrate_keystore(store, env, tmp_path / name, BUNDLE_PASS)


def test_what_the_file_provider_wrote_opens_under_the_passphrase_provider(
    plain, tmp_path, monkeypatch
):
    from core.kernel.data_plane.keys import keys_of_master

    store, env, master = plain
    records = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    state_id = SovereignDataPlane(str(store)).state_cipher.key_id
    lines = _migrate(store, env, tmp_path)
    assert _keys(store) == {"keystore.json", passphrase.PARAMS_NAME, "master.key"}
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == records
    assert (tmp_path / "bundle.json").stat().st_mode & 0o777 == 0o600
    provider = _provider(store, env)
    assert provider.working_keys() == keys_of_master(master)
    plane = _on_passphrase(store, env, monkeypatch)
    assert plane.state_cipher.key_id == state_id
    plane.store_encrypted("after", {"n": 9})
    assert SovereignDataPlane(str(store)).retrieve_decrypted("after") == {"n": 9}
    text = " ".join(lines)
    assert "record0.enc decrypts" in text and "That key is on no disk" in text
    assert "the passphrase and the salt give the key again" in text
    assert lines[-1] == "Start the kernel with NGARI_KEY_PROVIDER=passphrase."
    for secret in (master.decode(), STORE_PASS.decode(), BUNDLE_PASS.decode()):
        assert secret not in text


def test_the_plaintext_key_left_behind_is_said_and_reported_until_it_is_gone(
    plain, tmp_path, monkeypatch
):
    store, env, master = plain
    lines = _migrate(store, env, tmp_path)
    text = " ".join(lines)
    assert f"{store / 'keys' / 'master.key'} is still on the disk in plain text" in text
    assert "until it is moved off this machine the passphrase protects nothing" in text
    assert "The kernel never deletes it." in text and "rotate the keys" in text
    assert (store / "keys" / "master.key").read_bytes() == master
    plane = _on_passphrase(store, env, monkeypatch)
    facts = plane.key_provider.describe()
    assert facts["plaintext_key_present"] is True and facts["ok"] is False
    # The file provider does not read it: the keystore's keys may move on.
    monkeypatch.delenv("NGARI_KEY_PROVIDER")
    with pytest.raises(KeyProviderError, match="this store has a keystore"):
        SovereignDataPlane(str(store))
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "passphrase")
    (store / "keys" / "master.key").unlink()
    plane = _reads_everything(store)
    assert plane.key_provider.describe()["ok"] is True
    # And then the keys that were in plain text are replaced.
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)
    keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
    plane = _reads_everything(store)
    from cryptography.fernet import Fernet, InvalidToken

    with pytest.raises(InvalidToken):
        Fernet(master).decrypt((store / "encrypted" / "record0.enc").read_bytes())


def test_the_migration_is_recorded_under_the_key_the_store_had(plain, tmp_path):
    from core.kernel.data_plane import audit_key

    store, env, master = plain
    _migrate(store, env, tmp_path)
    digest = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    (exported,) = _entries(store, "recovery_exported")
    (changed,) = _entries(store, "keystore_change")
    assert exported["details"] == {"format": 3, "keystore": digest}
    assert changed["details"] == {
        "sha256": digest, "previous": None, "serial": 1, "reason": "migrated",
    }  # fmt: skip
    assert "key" not in exported and "key" not in changed and "mac" in changed
    assert (
        check_audit_chain(store / "audit" / "sovereign_audit.log", audit_key(master))
        is None
    )


def test_the_bundle_written_first_restores_the_migrated_store(
    plain, tmp_path, monkeypatch
):
    store, env, _master = plain
    _migrate(store, env, tmp_path)
    for path in (store / "keys").iterdir():
        path.unlink()
    keys_cli.restore(store, env, tmp_path / "bundle.json", BUNDLE_PASS)
    _on_passphrase(store, env, monkeypatch)


def test_a_second_run_changes_nothing(plain, tmp_path):
    store, env, _master = plain
    _migrate(store, env, tmp_path)
    before = _snapshot(store)
    lines = _migrate(store, env, tmp_path, "second.json")
    assert len(lines) == 1 and "Nothing to migrate" in lines[0]
    assert _snapshot(store) == before and not (tmp_path / "second.json").exists()


def test_what_is_refused_leaves_the_store_on_its_master_key(
    plain, tmp_path, monkeypatch
):
    from cryptography.fernet import Fernet

    from core.kernel.data_plane import append_audit

    store, env, _master = plain
    before = _snapshot(store)

    def refused(match, error=MigrationError, **kwargs):
        with pytest.raises(error, match=match):
            keys_cli.migrate_keystore(
                store, kwargs.get("env", env), tmp_path / "refused.json",
                kwargs.get("bundle_pass", BUNDLE_PASS),
            )  # fmt: skip
        assert _snapshot(store) == before
        assert not (tmp_path / "refused.json").exists()

    refused("at least 12 characters", KeyProviderError, bundle_pass=b"short")
    short = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "s", b"short")}
    refused("at least 12 characters", KeyProviderError, env=short)
    (store / "keys" / "master.key.sealed").write_text("{}")
    before = _snapshot(store)
    refused("this store's key is sealed in a TPM")
    (store / "keys" / "master.key.sealed").unlink()
    before = _snapshot(store)
    kept = {p: p.read_bytes() for p in (store / "encrypted").glob("*.enc")}
    for path in kept:
        path.write_bytes(Fernet(Fernet.generate_key()).encrypt(b"{}"))
    before = _snapshot(store)
    refused("master.key is not a key that decrypts any of the 3 stored records")
    for path, data in kept.items():
        path.write_bytes(data)
    before = _snapshot(store)
    (tmp_path / "refused.json").write_text("mine")
    with pytest.raises(MigrationError, match="already exists; it was not overwritten"):
        _migrate(store, env, tmp_path, "refused.json")
    assert (tmp_path / "refused.json").read_text() == "mine"
    assert _snapshot(store) == before
    (tmp_path / "refused.json").unlink()
    log = store / "audit" / "sovereign_audit.log"
    kept = log.read_bytes()
    append_audit(log, "store_encrypted", "system", "x", {}, bytes(32))
    refused("last keyed audit entry does not check")
    log.write_bytes(kept)
    (store / "keys" / "master.key").rename(tmp_path / "key.away")
    with pytest.raises(MigrationError, match="no master key at .*nothing to migrate"):
        _migrate(store, env, tmp_path)
    (tmp_path / "key.away").rename(store / "keys" / "master.key")
    _on_file(store, monkeypatch)


def _fail_audit(monkeypatch):
    def no_log(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", no_log)


def _fail_proof(monkeypatch):
    from cryptography.fernet import Fernet

    from core.kernel.data_plane.keys import keys_of_master

    other = keys_of_master(Fernet.generate_key())
    monkeypatch.setattr(keys_cli.keystore, "working_keys", lambda opened: other)


def _fail_salt(monkeypatch):
    def no_salt(self, data):
        raise KeyProviderError("cannot write the salt")

    monkeypatch.setattr(PassphraseKeyProvider, "write_params", no_salt)


def _wrong_salt(monkeypatch):
    real = PassphraseKeyProvider.write_params
    monkeypatch.setattr(
        PassphraseKeyProvider,
        "write_params",
        lambda self, data: real(self, passphrase.new_params()[0]),
    )


def _lose_publish(monkeypatch):
    real = keys_cli.publish_new_file
    monkeypatch.setattr(
        keys_cli,
        "publish_new_file",
        lambda path, data: False if path.name == "keystore.json" else real(path, data),
    )


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        (_fail_audit, "audit entry could not be written"),
        (_fail_proof, "not the keys the store runs on"),
        (_fail_salt, "cannot write the salt"),
        (_wrong_salt, "the salt written does not give the key again"),
        (_lose_publish, "another process wrote a keystore meanwhile"),
    ],
    ids=[
        "audit entry",
        "proof",
        "writing the salt",
        "a salt that differs",
        "a lost race",
    ],
)
def test_a_step_that_fails_leaves_the_store_as_it_was(
    plain, tmp_path, monkeypatch, fail, message
):
    store, env, _master = plain
    before = _snapshot(store)
    with monkeypatch.context() as patch:
        fail(patch)
        with pytest.raises(MigrationError, match=message) as info:
            _migrate(store, env, tmp_path)
    assert _snapshot(store) == before  # no keystore, and no salt left behind
    assert "Nothing in the store was changed" in str(info.value)
    assert "holds a key no store uses: delete it" in str(info.value)
    _on_file(store, monkeypatch)
    _migrate(store, env, tmp_path, "again.json")
    _on_passphrase(store, env, monkeypatch)


class PowerCut(BaseException):
    """Not an error the command handles: the process is gone."""


@pytest.mark.parametrize(
    "point", ["after the bundle", "after the salt", "after the keystore"]
)
def test_a_migration_cut_short_leaves_a_store_that_starts_and_reads_everything(
    plain, tmp_path, monkeypatch, point
):
    store, env, _master = plain
    with monkeypatch.context() as patch:
        if point == "after the salt":
            real_salt = PassphraseKeyProvider.write_params

            def cut_salt(self, data):
                real_salt(self, data)
                raise PowerCut

            patch.setattr(PassphraseKeyProvider, "write_params", cut_salt)
        else:
            real = keys_cli.publish_new_file
            wanted = "bundle.json" if point == "after the bundle" else "keystore.json"

            def cut(path, data):
                made = real(path, data)
                if path.name == wanted:
                    raise PowerCut
                return made

            patch.setattr(keys_cli, "publish_new_file", cut)
        with pytest.raises(PowerCut):
            _migrate(store, env, tmp_path)
    if point == "after the keystore":
        plane = _on_passphrase(store, env, monkeypatch)
    else:
        assert "keystore.json" not in _keys(store)
        plane = _on_file(store, monkeypatch)  # on the provider it had
    plane.store_encrypted("after the cut", {"n": 7})
    lines = _migrate(store, env, tmp_path, "again.json")
    assert ("Nothing to migrate" in lines[0]) == (point == "after the keystore")
    plane = _on_passphrase(store, env, monkeypatch)
    assert plane.retrieve_decrypted("after the cut") == {"n": 7}


def test_migrating_from_the_command_line(plain, tmp_path, capsys):
    _store, env, _master = plain
    secret = _secret_file(tmp_path, "bundle.pass", BUNDLE_PASS)
    argv = ["migrate", "--keystore", "--bundle-out", str(tmp_path / "b.json"),
            "--passphrase-file", secret]  # fmt: skip
    assert keys_cli.cli(argv, env) == 0
    out = capsys.readouterr().out
    assert "keystore written to" in out and "is still on the disk in plain text" in out
    assert STORE_PASS.decode() not in out and BUNDLE_PASS.decode() not in out
    assert keys_cli.cli(["status"], env) == 0
    facts = json.loads(capsys.readouterr().out)
    assert (
        facts["keystore"]["present"] is True and facts["master_key"]["present"] is True
    )


def test_a_migration_whose_keystore_landed_says_so_and_keeps_the_bundle(
    plain, tmp_path, monkeypatch
):
    import errno

    from core.kernel.data_plane import keys

    store, env, _master = plain
    real = keys._sync_directory

    def sync(directory):
        if (directory / "keystore.json").exists():
            raise OSError(errno.EIO, "Input/output error")
        return real(directory)

    with monkeypatch.context() as patch:
        patch.setattr(keys, "_sync_directory", sync)
        lines = _migrate(store, env, tmp_path)
    assert "the keystore is in place, and the step after it failed" in lines[0]
    assert not any("delete it" in line for line in lines)
    assert (tmp_path / "bundle.json").exists()
    _on_passphrase(store, env, monkeypatch)


# -- a restore keeps the salt it replaces ------------------------------------------------


def test_a_restore_keeps_the_salt_the_keystore_it_replaces_opens_with(
    store, env, tmp_path, monkeypatch
):
    first = tmp_path / "first.json"
    keys_cli.export_recovery(store, env, first, BUNDLE_PASS)
    keys_cli.rotate_kek(
        store, env, tmp_path / "second.json", BUNDLE_PASS,
        hold_lock=_no_kernel, new_passphrase=STORE_PASS,
    )  # fmt: skip
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    # Named to sort after the records the older bundle opens, so the
    # restore's check of a stored record is not what refuses it.
    SovereignDataPlane(str(store)).store_encrypted("zlater", {"n": 9})
    salt_in_use = (store / "keys" / passphrase.PARAMS_NAME).read_bytes()
    with pytest.raises(MigrationError, match="move it aside and run this again"):
        keys_cli.restore(store, env, first, BUNDLE_PASS)
    aside = store.parent / "keystore.aside"
    (store / "keys" / "keystore.json").rename(aside)
    new = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "n", b"x" * 20)}
    lines = keys_cli.restore(store, new, first, BUNDLE_PASS)
    assert any("the salt found without a keystore is kept as" in x for x in lines)
    kept = [p for p in (store / "keys").iterdir() if ".replaced-" in p.name]
    # The key-encryption key change kept the first salt; the restore keeps
    # the one the moved-aside keystore opens with.
    assert salt_in_use in [p.read_bytes() for p in kept]
    # The keystore moved aside still opens, with that salt and its passphrase.
    salt = json.loads(salt_in_use)
    kek = passphrase.derive(
        STORE_PASS, base64.b64decode(salt["salt"]), salt["kdf"]["iterations"]
    )
    opened = keystore.load(aside.read_bytes(), kek)
    records = [k for k in opened.keys if k.purpose == "records"]
    assert len(records) == 2  # the records key "zlater" was written under


def test_a_restore_over_a_keystore_in_place_keeps_the_salt_and_survives_a_cut(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    salt_in_use = (store / "keys" / passphrase.PARAMS_NAME).read_bytes()
    new_pass = _secret_file(tmp_path, "n", b"a new store passphrase")
    new = {**env, "NGARI_PASSPHRASE_FILE": new_pass}
    lines = keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    assert any("the salt it replaces is kept as" in x for x in lines)
    kept = [p for p in (store / "keys").iterdir() if ".replaced-" in p.name]
    assert [p.read_bytes() for p in kept] == [salt_in_use]
    assert f"{passphrase.PARAMS_NAME}.next" not in {
        p.name for p in (store / "keys").iterdir()
    }
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", new_pass)
    SovereignDataPlane(str(store)).retrieve_decrypted("record0")


class _Cut(BaseException):
    pass


@pytest.mark.parametrize(
    "point", ["before the keystore", "after the keystore", "after the old salt is kept"]
)
def test_a_restore_cut_short_leaves_a_store_that_opens_and_is_finished_again(
    store, env, tmp_path, monkeypatch, point
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    new_pass = _secret_file(tmp_path, "n", b"a new store passphrase")
    new = {**env, "NGARI_PASSPHRASE_FILE": new_pass}
    with monkeypatch.context() as patch:
        if point == "after the old salt is kept":
            real = keystore.keep_aside

            def cut(path, kind):
                made = real(path, kind)
                if kind == "replaced":
                    raise _Cut
                return made

            patch.setattr(keys_cli.keystore, "keep_aside", cut)
        else:
            real = PassphraseKeyProvider.replace_keystore

            def cut(self, data):
                if point == "after the keystore":
                    real(self, data)
                raise _Cut

            patch.setattr(PassphraseKeyProvider, "replace_keystore", cut)
        with pytest.raises(_Cut):
            keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    which = env if point == "before the keystore" else new
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", which["NGARI_PASSPHRASE_FILE"])
    plane = SovereignDataPlane(str(store))
    assert plane.retrieve_decrypted("record1") == {"n": 1}
    keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", new_pass)
    assert SovereignDataPlane(str(store)).retrieve_decrypted("record2") == {"n": 2}
    names = {p.name for p in (store / "keys").iterdir()}
    assert f"{passphrase.PARAMS_NAME}.next" not in names


def test_no_keystore_is_made_beside_the_tpm2_providers_key_encryption_key(
    env, tmp_path
):
    keys_dir = tmp_path / "data" / "sovereign" / "keys"
    keys_dir.mkdir(parents=True)
    (keys_dir / "kek.sealed").write_bytes(b"the tpm2 provider's")
    with pytest.raises(KeyProviderError, match="a key of another provider exists at"):
        SovereignDataPlane(str(tmp_path / "data" / "sovereign"))
    assert {p.name for p in keys_dir.iterdir()} - {".lock"} == {"kek.sealed"}


def test_the_tpm2_provider_on_a_passphrase_store_names_the_passphrase_provider(
    store, env, tmp_path, monkeypatch, soft_tpm
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    with pytest.raises(KeyProviderError, match="is a passphrase store's.*"
                       "NGARI_KEY_PROVIDER=passphrase"):  # fmt: skip
        SovereignDataPlane(str(store))
    # A restore on tpm2 would seal the passphrase's key into the TPM, so that
    # the store opened with no passphrase: refused.
    tpm_env = {**env, "NGARI_KEY_PROVIDER": "tpm2", "NGARI_TPM_TCTI": soft_tpm}
    before = {p.name: p.read_bytes() for p in (store / "keys").iterdir()}
    with pytest.raises(MigrationError, match="comes from a passphrase.*Nothing"):
        keys_cli.restore(store, tpm_env, bundle, BUNDLE_PASS)
    assert {p.name: p.read_bytes() for p in (store / "keys").iterdir()} == before
    assert "kek.sealed" not in before


def test_a_temporary_file_a_killed_process_left_blocks_no_later_change(store, env):
    """A service started at each boot gets the same process id, so a name
    made of it alone would meet the file its earlier run was killed with."""
    for name in ("keystore.json", "kek.passphrase.json"):
        (store / "keys" / f".{name}.{os.getpid()}.new").write_bytes(b"{")
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    keys_cli.rotate_kek(
        store, env, store.parent / "b.json", BUNDLE_PASS,
        hold_lock=_no_kernel, new_passphrase=STORE_PASS,
    )  # fmt: skip
    _reads_everything(store)
    # The salt is written directly when a restore finds no keystore.
    for path in (store / "keys").iterdir():
        path.unlink()
    (store / "keys" / f".kek.passphrase.json.{os.getpid()}.new").write_bytes(b"{")
    keys_cli.restore(store, env, store.parent / "b.json", BUNDLE_PASS)
    _reads_everything(store)


# -- the stored data that proves keys, and what a restore leaves -------------------------


def test_one_record_no_key_opens_does_not_stop_a_key_command(store, env, tmp_path):
    from cryptography.fernet import Fernet

    # Damaged, or from another store, and the first by name.
    (store / "encrypted" / "aaa.enc").write_bytes(
        Fernet(Fernet.generate_key()).encrypt(b"{}")
    )
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    keys_cli.export_recovery(store, env, tmp_path / "b.json", BUNDLE_PASS)
    keys_cli.accept_keystore(store, env)
    assert keys_cli.current_keys(store, env).state_id
    _reads_everything(store)


def test_a_restore_names_the_records_its_keys_do_not_open_and_changes_none(
    store, env, tmp_path
):
    older = tmp_path / "older.json"
    keys_cli.export_recovery(store, env, older, BUNDLE_PASS)
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    plane = SovereignDataPlane(str(store))
    for name in ("zlater", "zlatest"):
        plane.store_encrypted(name, {"n": 9})
    written = {p: p.read_bytes() for p in (store / "encrypted").glob("z*.enc")}
    for path in (store / "keys").iterdir():
        path.unlink()
    lines = keys_cli.restore(store, env, older, BUNDLE_PASS)
    (said,) = [x for x in lines if "do not open under the restored keys" in x]
    assert said.startswith("2 stored records (zlater.enc, zlatest.enc) do not open")
    assert "A newer recovery bundle or a backup of keystore.json of this store" in said
    assert "unless the bundle restored is another store's" in said
    assert {p: p.read_bytes() for p in written} == written
    _reads_everything(store)  # what the older bundle's keys hold still opens


def test_a_restore_that_opens_everything_says_nothing_of_unopened_records(
    store, env, tmp_path
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    lines = keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert not any("do not open" in x or "state key this keystore" in x for x in lines)


# -- two processes starting a new store at once ----------------------------------------


def test_two_first_starts_at_once_make_one_keystore_that_both_open(
    tmp_path, monkeypatch
):
    import threading

    keys_dir = tmp_path / "data" / "sovereign" / "keys"
    secret = _secret_file(tmp_path, "both.pass", STORE_PASS)
    both_past_the_check = threading.Barrier(2, timeout=30)
    waited = threading.local()
    real_derive = passphrase.derive

    def derive(given, salt, iterations):
        # Each start derives its new key only after both have found no
        # keystore, so both reach the lock with a keystore of their own.
        if not getattr(waited, "done", False):
            waited.done = True
            both_past_the_check.wait()
        return real_derive(given, salt, iterations)

    monkeypatch.setattr(passphrase, "derive", derive)
    made, results, errors = [], {}, []

    def start(name):
        provider = PassphraseKeyProvider(keys_dir, passphrase_file=secret)
        provider.announce = lambda digest, *rest: made.append(digest)
        try:
            results[name] = provider.working_keys()
        except (KeyProviderError, threading.BrokenBarrierError, OSError) as exc:
            errors.append((name, exc))

    threads = [threading.Thread(target=start, args=(n,)) for n in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert errors == []
    assert results["a"] == results["b"]
    (digest,) = made  # one keystore was made, and only its maker said so
    on_disk = (keys_dir / "keystore.json").read_bytes()
    assert digest == hashlib.sha256(on_disk).hexdigest()
    monkeypatch.setattr(passphrase, "derive", real_derive)
    again = PassphraseKeyProvider(keys_dir, passphrase_file=secret).working_keys()
    assert again == results["a"]
    assert {p.name for p in keys_dir.iterdir()} == {
        "keystore.json", "kek.passphrase.json", ".lock",
    }  # fmt: skip


# -- a first start that is cut short --------------------------------------------------


def _first_start_cut(store, monkeypatch, where):
    """Start a new store and stop it where named: "write" fails writing the
    keystore it makes, "place" stops it after the audit log recorded that
    keystore and before it is moved into place."""
    import errno

    if where == "write":
        real = passphrase.publish_new_file

        def publish(path, data):
            if path.name == passphrase.FIRST_NAME:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, data)

        monkeypatch.setattr(passphrase, "publish_new_file", publish)
        target, name = passphrase, "publish_new_file"
    else:
        real = passphrase.os.replace

        def replace(src, dst, *args, **kwargs):
            if os.path.basename(dst) == "keystore.json":
                raise OSError(errno.EIO, "Input/output error")
            return real(src, dst, *args, **kwargs)

        monkeypatch.setattr(passphrase.os, "replace", replace)
        target, name = passphrase.os, "replace"
    with pytest.raises(KeyProviderError, match="No space left|Input/output"):
        SovereignDataPlane(str(store))
    monkeypatch.setattr(target, name, real)


@pytest.mark.parametrize("where", ["write", "place"])
def test_a_first_start_cut_short_leaves_a_store_the_next_start_makes(
    env, tmp_path, monkeypatch, where
):
    store = tmp_path / "data" / "sovereign"
    _first_start_cut(store, monkeypatch, where)
    log = store / "audit" / "sovereign_audit.log"
    recorded = _entries(store, "keystore_change") if log.exists() else []
    if where == "write":
        assert recorded == []  # nothing is recorded before the keystore is on disk
    else:
        (cut,) = recorded
        left = (store / "keys" / passphrase.FIRST_NAME).read_bytes()
        assert cut["details"]["sha256"] == hashlib.sha256(left).hexdigest()
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    _reads_everything(store)
    on_disk = hashlib.sha256((store / "keys" / "keystore.json").read_bytes())
    named = {e["details"]["sha256"] for e in _entries(store, "keystore_change")}
    assert named == {on_disk.hexdigest()}  # the keystore the cut start recorded
    assert _keys(store) == {"keystore.json", "kek.passphrase.json"}
    assert keys_cli.cli(["status"], env) == 0


def test_a_first_keystore_left_that_does_not_open_is_refused_and_kept(
    env, tmp_path, monkeypatch
):
    store = tmp_path / "data" / "sovereign"
    _first_start_cut(store, monkeypatch, "place")
    left = store / "keys" / passphrase.FIRST_NAME
    kept = left.read_bytes()
    other = _secret_file(tmp_path, "other.pass", b"another passphrase here")
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", other)
    with pytest.raises(KeyProviderError, match="cut short and does not open"):
        SovereignDataPlane(str(store))
    assert left.read_bytes() == kept and not (store / "keys" / "keystore.json").exists()
    (store / "keys" / "kek.passphrase.json").unlink()
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", env["NGARI_PASSPHRASE_FILE"])
    with pytest.raises(KeyProviderError, match="the salt it needs is not at"):
        SovereignDataPlane(str(store))
    assert left.read_bytes() == kept


def test_a_first_keystore_is_synced_once_it_is_in_place(env, tmp_path, monkeypatch):
    keys_dir = tmp_path / "data" / "sovereign" / "keys"
    real = passphrase._sync_directory
    seen = []

    def sync(path):
        seen.append(
            (Path(path), (keys_dir / "keystore.json").exists(),
             (keys_dir / passphrase.FIRST_NAME).exists())
        )  # fmt: skip
        return real(path)

    monkeypatch.setattr(passphrase, "_sync_directory", sync)
    SovereignDataPlane(str(keys_dir.parent))
    assert (keys_dir, True, False) in seen


def _unreadable(monkeypatch, *paths):
    """Make reading these stored records fail as a file the process may
    not read does."""
    real = Path.read_bytes

    def read_bytes(self):
        if self in paths:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)


def test_a_record_that_cannot_be_read_is_named_and_the_restore_still_succeeds(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    _unreadable(monkeypatch, store / "encrypted" / "record2.enc")
    lines = keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    (said,) = [x for x in lines if "could not be read" in x]
    assert said.startswith("1 stored record (record2.enc) could not be read")
    assert not any("do not open under the restored keys" in x for x in lines)
    monkeypatch.undo()
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    _reads_everything(store)


def test_a_record_removed_while_the_restore_looks_is_left_out(
    store, env, tmp_path, monkeypatch
):
    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    for path in (store / "keys").iterdir():
        path.unlink()
    gone = store / "encrypted" / "record2.enc"
    real = Path.read_bytes

    def read_bytes(self):
        if self == gone and not (store / "keys" / "keystore.json").exists():
            return real(self)  # the proof, before the keystore is in place
        if self == gone:
            raise FileNotFoundError(2, "No such file or directory", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    lines = keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    assert not any("record2.enc" in x for x in lines)


def test_a_record_name_that_is_not_utf8_neither_stops_nor_proves_keys(
    store, env, tmp_path
):
    import os

    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    odd = os.fsencode(str(store / "encrypted")) + b"/\xff.enc"
    with open(odd, "wb") as f:
        f.write((store / "encrypted" / "record0.enc").read_bytes())
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    for path in (store / "keys").iterdir():
        path.unlink()
    lines = keys_cli.restore(store, env, bundle, BUNDLE_PASS)
    (said,) = [x for x in lines if "do not open under the restored keys" in x]
    assert said.startswith("1 stored record (")
    os.unlink(odd)
    _reads_everything(store)


def test_a_retire_that_cannot_read_a_record_retires_nothing(store, env, monkeypatch):
    old = _provider(store, env).open_keystore().active("records").id
    keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)
    keys_cli.rewrite_records(store, env, hold_lock=_no_kernel)
    before = (store / "keys" / "keystore.json").read_bytes()
    _unreadable(monkeypatch, store / "encrypted" / "record1.enc")
    with pytest.raises(MigrationError, match="could not be read, so whether they"):
        keys_cli.retire(store, env, old, hold_lock=_no_kernel)
    assert (store / "keys" / "keystore.json").read_bytes() == before


def test_a_proof_that_meets_a_record_name_that_is_not_utf8_refuses_cleanly(store, env):
    import os

    from cryptography.fernet import Fernet

    odd = os.fsencode(str(store / "encrypted")) + b"/\xff.enc"
    with open(odd, "wb") as f:  # this store's key, a name no key opens it under
        f.write((store / "encrypted" / "record0.enc").read_bytes())
    for path in (store / "encrypted").glob("record*.enc"):
        path.write_bytes(Fernet(Fernet.generate_key()).encrypt(b"{}"))
    with pytest.raises(MigrationError, match="decrypts any of the 4 stored records"):
        keys_cli.rotate(store, env, "records", hold_lock=_no_kernel)


@pytest.mark.skipif(
    os.geteuid() != 0, reason="giving a file to another user needs root"
)
def test_a_store_passphrase_file_another_user_owns_is_refused(tmp_path, monkeypatch):
    path = Path(_secret_file(tmp_path, "theirs.pass", STORE_PASS))
    os.chown(path, 65534, 65534)
    keys_dir = tmp_path / "data" / "sovereign" / "keys"
    provider = PassphraseKeyProvider(keys_dir, passphrase_file=str(path))
    with pytest.raises(KeyProviderError, match="belongs to another user .uid 65534."):
        provider.passphrase()


def test_the_store_passphrase_file_read_is_the_one_checked(tmp_path, monkeypatch):
    private = Path(_secret_file(tmp_path, "private.pass", b"not this passphrase"))
    public = tmp_path / "public.pass"
    public.write_bytes(STORE_PASS)
    public.chmod(0o644)
    link = tmp_path / "store.link"
    link.symlink_to(private)
    real_stat = Path.stat

    def stat(self, *args, **kwargs):
        result = real_stat(self, *args, **kwargs)
        if self == link:  # changed after the check, before the open
            link.unlink()
            link.symlink_to(public)
        return result

    monkeypatch.setattr(Path, "stat", stat)
    provider = PassphraseKeyProvider(tmp_path / "keys", passphrase_file=str(link))
    with pytest.raises(KeyProviderError, match="can be read or changed by others"):
        provider.passphrase()


# -- what a first start makes durable, and in what order --------------------------------


def _fsyncs_until_in_place(store, monkeypatch):
    """Start a new store, and return the paths fsync was called on before
    keystore.json was moved into place."""
    events = []
    real_fsync, real_replace = os.fsync, passphrase.os.replace

    def fsync(fd):
        path = os.readlink(f"/proc/self/fd/{fd}")
        if path == str(store):  # named so only once both directories are in it
            made = (store / "audit").exists() and (store / "keys").exists()
            path += " with audit and keys" if made else ""
        events.append(("fsync", path))
        return real_fsync(fd)

    def replace(src, dst, *args, **kwargs):
        events.append(("replace", os.path.basename(dst)))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(passphrase.os, "replace", replace)
    SovereignDataPlane(str(store))
    placed = events.index(("replace", "keystore.json"))
    return {path for kind, path in events[:placed] if kind == "fsync"}


def test_the_new_audit_log_and_its_directory_are_durable_before_the_keystore_is(
    env, tmp_path, monkeypatch
):
    store = tmp_path / "data" / "sovereign"
    synced = _fsyncs_until_in_place(store, monkeypatch)
    assert str(store / "audit" / "sovereign_audit.log") in synced
    assert str(store / "audit") in synced  # the log's name in its directory
    assert f"{store} with audit and keys" in synced  # their names in the store


def test_a_directory_made_for_a_store_is_synced_in_the_one_it_is_made_in(
    tmp_path, monkeypatch
):
    from core.kernel.data_plane import keys as keys_module

    synced = []
    real = keys_module._sync_directory
    monkeypatch.setattr(
        keys_module, "_sync_directory", lambda d: (synced.append(Path(d)), real(d))
    )
    keys_module.make_private_dir(tmp_path / "a" / "b" / "c")
    assert synced == [tmp_path, tmp_path / "a", tmp_path / "a" / "b"]
    synced.clear()
    keys_module.make_private_dir(tmp_path / "a" / "b" / "c")  # there already
    assert synced == []


def test_an_entry_added_to_a_log_that_exists_does_not_sync_its_directory(
    store, env, monkeypatch
):
    import core.kernel.data_plane as plane_module
    from core.kernel.data_plane import _sync_directory as _unused  # noqa: F401

    synced = []
    real = plane_module._sync_directory
    monkeypatch.setattr(
        plane_module, "_sync_directory", lambda d: (synced.append(Path(d)), real(d))
    )
    SovereignDataPlane(str(store)).store_encrypted("another", {"n": 4})
    assert store / "audit" not in synced


# -- a left first keystore that cannot be opened ---------------------------------------


def _cut_and_unopenable(env, tmp_path, monkeypatch, how):
    """A first start cut short after its keystore was recorded, then made
    unopenable: its salt lost, or another passphrase given."""
    store = tmp_path / "data" / "sovereign"
    _first_start_cut(store, monkeypatch, "place")
    if how == "salt lost":
        (store / "keys" / passphrase.PARAMS_NAME).unlink()
    else:
        other = _secret_file(tmp_path, "other.pass", b"another passphrase here")
        monkeypatch.setenv("NGARI_PASSPHRASE_FILE", other)
    return store


@pytest.mark.parametrize("how", ["salt lost", "other passphrase"])
def test_a_left_first_keystore_that_does_not_open_says_how_to_go_on(
    env, tmp_path, monkeypatch, how
):
    store = _cut_and_unopenable(env, tmp_path, monkeypatch, how)
    with pytest.raises(KeyProviderError) as refused:
        SovereignDataPlane(str(store))
    said = str(refused.value)
    assert ("put that file back" if how == "salt lost" else
            "Start with the passphrase the store was first started with") in said  # fmt: skip
    assert '"A first start that was cut short" in docs/KEY_PROVIDERS.md' in said
    assert "moving this file aside alone does not make a store that starts" in said


def test_the_right_passphrase_finishes_the_left_first_keystore(
    env, tmp_path, monkeypatch
):
    store = _cut_and_unopenable(env, tmp_path, monkeypatch, "other passphrase")
    with pytest.raises(KeyProviderError):
        SovereignDataPlane(str(store))
    left = (store / "keys" / passphrase.FIRST_NAME).read_bytes()
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", env["NGARI_PASSPHRASE_FILE"])
    SovereignDataPlane(str(store)).store_encrypted("r", {"n": 1})
    assert (store / "keys" / "keystore.json").read_bytes() == left
    assert SovereignDataPlane(str(store)).verify_audit_integrity()


@pytest.mark.parametrize("how", ["salt lost", "other passphrase"])
def test_the_documented_way_makes_a_store_afresh_that_starts(
    env, tmp_path, monkeypatch, how
):
    store = _cut_and_unopenable(env, tmp_path, monkeypatch, how)
    with pytest.raises(KeyProviderError):
        SovereignDataPlane(str(store))
    for path in (
        store / "keys" / passphrase.FIRST_NAME,
        store / "keys" / passphrase.PARAMS_NAME,
        store / "audit" / "sovereign_audit.log",
    ):
        if path.exists():
            path.rename(path.with_name(path.name + ".aside"))
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    _reads_everything(store)


def test_moving_only_the_left_keystore_aside_is_refused_for_what_it_is(
    env, tmp_path, monkeypatch
):
    store = _cut_and_unopenable(env, tmp_path, monkeypatch, "salt lost")
    left = store / "keys" / passphrase.FIRST_NAME
    left.rename(left.with_name("keystore.json.first.aside"))
    for _ in range(2):  # the same refusal at every start, not "run it again"
        with pytest.raises(KeyProviderError) as refused:
            SovereignDataPlane(str(store))
        said = str(refused.value)
        assert (
            "holds entries under an audit key this new keystore does not hold" in said
        )
        assert "Restore them with `keys restore`" in said
        assert "run the command again" not in said


def test_only_a_first_keystore_turns_a_replaced_audit_key_into_that_refusal(
    store, env, monkeypatch
):
    import core.kernel.data_plane as plane_module

    plane = SovereignDataPlane(str(store))

    def replaced(*args, **kwargs):
        raise plane_module.ReplacedAuditKey("the audit key was replaced")

    monkeypatch.setattr(plane_module, "append_audit", replaced)
    with pytest.raises(plane_module.ReplacedAuditKey):
        plane._announce_keystore("0" * 64, 2, b"k" * 32, "rotated")
    with pytest.raises(KeyProviderError, match="the store had keys before") as refused:
        plane._announce_keystore("0" * 64, 1, b"k" * 32, "created")
    assert not isinstance(refused.value, plane_module.ReplacedAuditKey)


def test_a_restore_finished_by_running_it_again_still_names_what_it_does_not_open(
    store, env, tmp_path, monkeypatch
):
    from cryptography.fernet import Fernet

    bundle = tmp_path / "bundle.json"
    keys_cli.export_recovery(store, env, bundle, BUNDLE_PASS)
    (store / "encrypted" / "zforeign.enc").write_bytes(
        Fernet(Fernet.generate_key()).encrypt(b"{}")
    )
    new = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "n", b"a new pass 1")}
    real = PassphraseKeyProvider.replace_keystore

    def cut(self, data):
        real(self, data)
        raise _Cut  # after the keystore, before the new salt takes its name

    with monkeypatch.context() as patch:
        patch.setattr(PassphraseKeyProvider, "replace_keystore", cut)
        with pytest.raises(_Cut):
            keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    lines = keys_cli.restore(store, new, bundle, BUNDLE_PASS)
    assert any("the keys were restored. Nothing else to do." in x for x in lines)
    (said,) = [x for x in lines if "do not open under the restored keys" in x]
    assert said.startswith("1 stored record (zforeign.enc) do not open")


def test_a_first_keystore_in_place_is_run_on_when_its_directory_cannot_be_synced(
    env, tmp_path, monkeypatch, caplog
):
    import errno

    store = tmp_path / "data" / "sovereign"
    keys_dir = store / "keys"
    real = passphrase._sync_directory

    def sync(path):
        if Path(path) == keys_dir and (keys_dir / "keystore.json").exists():
            raise OSError(errno.EIO, "Input/output error")
        return real(path)

    monkeypatch.setattr(passphrase, "_sync_directory", sync)
    plane = SovereignDataPlane(str(store))  # does not stop
    assert "is in place and" in caplog.text and "could not be synced" in caplog.text
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    monkeypatch.setattr(passphrase, "_sync_directory", real)
    assert not (keys_dir / passphrase.FIRST_NAME).exists()
    _reads_everything(store)


# -- an export and another key command at the same time --------------------------------


def test_a_key_change_while_an_export_runs_is_refused_and_the_export_is_recorded(
    store, env, tmp_path, monkeypatch
):
    real = recovery.wrap_keystore
    refused = []

    def meanwhile(*args, **kwargs):
        try:  # another process, while the export holds what it read
            keys_cli.rotate(store, env, "audit", hold_lock=_no_kernel)
        except MigrationError as exc:
            refused.append(str(exc))
        return real(*args, **kwargs)

    monkeypatch.setattr(recovery, "wrap_keystore", meanwhile)
    out = tmp_path / "b.json"
    keys_cli.export_recovery(store, env, out, BUNDLE_PASS)
    assert refused == [
        "another key command is running on this store; nothing was changed"
    ]
    (entry,) = _entries(store, "recovery_exported")
    assert (
        entry["details"]["keystore"]
        == hashlib.sha256((store / "keys" / "keystore.json").read_bytes()).hexdigest()
    )
    assert recovery.unwrap_keystore(out.read_bytes(), BUNDLE_PASS)


@pytest.mark.parametrize("keystore_in_place", [True, False])
def test_an_export_while_another_key_command_runs_is_refused_and_writes_nothing(
    tmp_path, monkeypatch, keystore_in_place
):
    import fcntl

    if keystore_in_place:
        env = {
            "NGARI_DATA_DIR": str(tmp_path / "data"),
            "NGARI_KEY_PROVIDER": "passphrase",
            "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "s.pass", STORE_PASS),
        }
    else:
        env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_KEY_PROVIDER": "file"}
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store)).store_encrypted("record0", {"n": 0})
    out = tmp_path / "b.json"
    with open(store / "keys" / ".lock", "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)  # another key command's
        with pytest.raises(MigrationError, match="another key command is running"):
            keys_cli.export_recovery(store, env, out, BUNDLE_PASS)
    assert not out.exists()
    assert _entries(store, "recovery_exported") == []


# -- the refusals of a salt file, a keystore and a keys directory that fail ----------------


def test_a_salt_path_that_cannot_be_read_stops_the_start_and_changes_nothing(
    store, env
):
    path = store / "keys" / passphrase.PARAMS_NAME
    path.unlink()
    path.mkdir()  # read as a file it fails for another reason than a missing one
    with pytest.raises(KeyProviderError, match="cannot read .*kek.passphrase.json"):
        _provider(store, env)._read_params()
    with pytest.raises(KeyProviderError, match="cannot read"):
        SovereignDataPlane(str(store))
    assert path.is_dir() and (store / "keys" / "keystore.json").exists()


def test_a_new_salt_that_cannot_be_written_is_refused_and_leaves_none_behind(
    store, env, monkeypatch
):
    provider = _provider(store, env)
    _kek, write, _read_back = provider.prepare_kek(b"another store passphrase")
    before = _keys(store)

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(passphrase, "publish_new_file", full)
    with pytest.raises(KeyProviderError, match="cannot write .*No space left"):
        write()
    assert _keys(store) == before
    assert not provider.next_kek_file().exists()


def test_a_salt_that_cannot_be_put_in_place_is_refused_and_the_old_one_stays(
    store, env, monkeypatch
):
    provider = _provider(store, env)
    path = store / "keys" / passphrase.PARAMS_NAME
    kept = path.read_bytes()

    def fails(fd, data):
        os.close(fd)
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(passphrase, "_write_synced", fails)
    with pytest.raises(KeyProviderError, match="cannot write .*Input/output error"):
        provider.write_params(b"x" * 64)
    assert path.read_bytes() == kept
    assert _keys(store) == {"keystore.json", passphrase.PARAMS_NAME}
    # a directory that is not there: nothing was made to be removed
    gone = PassphraseKeyProvider(
        store.parent / "missing", passphrase_file=env["NGARI_PASSPHRASE_FILE"]
    )
    with pytest.raises(KeyProviderError, match="cannot write"):
        gone.write_params(b"x" * 64)
    assert not (store.parent / "missing").exists()


def test_a_keys_directory_that_cannot_be_used_makes_no_keystore(env, tmp_path):
    keys = tmp_path / "data" / "sovereign" / "keys"
    keys.mkdir(parents=True)
    (keys / keystore.LOCK_NAME).mkdir()  # the lock cannot be opened as a file
    provider = PassphraseKeyProvider.from_env(keys, env)
    with pytest.raises(KeyProviderError, match="cannot use .*keys"):
        provider.working_keys()
    assert sorted(p.name for p in keys.iterdir()) == [keystore.LOCK_NAME]


def test_a_first_keystore_left_that_cannot_be_read_is_refused_and_kept(env, tmp_path):
    keys = tmp_path / "data" / "sovereign" / "keys"
    keys.mkdir(parents=True)
    (keys / passphrase.FIRST_NAME).mkdir()  # there, and not a file to read
    provider = PassphraseKeyProvider.from_env(keys, env)
    with pytest.raises(KeyProviderError, match="cannot read .*keystore.json.first"):
        provider.working_keys()
    assert (keys / passphrase.FIRST_NAME).is_dir()
    assert not (keys / "keystore.json").exists()
    assert not (keys / passphrase.PARAMS_NAME).exists()


def test_a_keystore_that_does_not_read_is_reported_with_no_facts_and_not_ok(store, env):
    provider = _provider(store, env)
    provider.working_keys()
    assert provider.describe()["ok"] is True
    assert provider.describe()["keystore"]["keys"] == 3
    (store / "keys" / "keystore.json").write_text("not a keystore")
    report = provider.describe()
    assert report["keystore"] is None and report["ok"] is False


def test_the_provider_names_no_passphrase_in_its_representation(store, env):
    provider = _provider(store, env)
    provider.working_keys()
    text = repr(provider)
    assert text == f"PassphraseKeyProvider({str(store / 'keys')!r})"
    assert STORE_PASS.decode() not in text
