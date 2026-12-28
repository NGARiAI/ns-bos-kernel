"""`keys rotate --kek`: a store with a keystore gets a new key-encryption
key, and every working key is wrapped again under it. No working key
changes and no stored file is rewritten. A recovery bundle of the new key
is written first, and the new key is held beside the old one until the
keystore wrapped under it is in place, so a run cut short at any point
leaves a store that starts. On the tpm2 provider (a software TPM here) and
on the passphrase provider."""

import json

import pytest

from core.kernel.data_plane import (
    SovereignDataPlane,
    keys_cli,
    keystore,
    passphrase,
    recovery,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.passphrase import PassphraseKeyProvider
from core.kernel.data_plane.tpm import KEK_NAME, TPMKeyProvider

PASS = b"correct horse battery"
OLD = b"the old store passphrase"
NEW = b"a new store passphrase"
SALT = passphrase.PARAMS_NAME


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


class PowerCut(BaseException):
    """Not an error the command handles: the process is gone."""


@pytest.fixture(autouse=True)
def quicker(monkeypatch):
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)


def _secret_file(tmp_path, name, value) -> str:
    path = tmp_path / name
    path.write_bytes(value + b"\n")
    path.chmod(0o600)
    return str(path)


def _records(store):
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})


@pytest.fixture
def sealed(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(store, env): a tpm2 store with a keystore and three records."""
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"), "NGARI_KEY_PROVIDER": "tpm2",
           "NGARI_TPM_TCTI": soft_tpm}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    _records(store)
    keys_cli.migrate_keystore(store, env, tmp_path / "first.json", PASS)
    return store, env


@pytest.fixture
def typed(tmp_path, monkeypatch):
    """(store, env): a passphrase store with three records."""
    env = {"NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_KEY_PROVIDER": "passphrase",
           "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "store.pass", OLD)}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    _records(store)
    return store, env


def _keys(store) -> set[str]:
    return {p.name for p in (store / "keys").iterdir()} - {".lock"}


def _snapshot(store) -> dict:
    return {
        str(p.relative_to(store)): p.read_bytes()
        for p in sorted(store.rglob("*"))
        if p.is_file() and p.parent.name != "audit" and p.name != ".lock"
    }


def _entries(store, action) -> list[dict]:
    log = store / "audit" / "sovereign_audit.log"
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in lines if e["action"] == action]


def _reads_everything(store) -> SovereignDataPlane:
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        assert plane.retrieve_decrypted(f"record{n}") == {"n": n}
    assert plane.verify_audit_integrity()
    return plane


def _tpm(store, env) -> TPMKeyProvider:
    return TPMKeyProvider.from_env(store / "keys", env)


def _rotate(store, env, tmp_path, name="second.json", **kwargs):
    return keys_cli.rotate_kek(
        store, env, tmp_path / name, PASS, hold_lock=_no_kernel, **kwargs
    )


# -- on the tpm2 provider ---------------------------------------------------------------


def test_every_key_is_wrapped_under_a_new_kek_and_none_of_them_changes(
    sealed, tmp_path
):
    store, env = sealed
    old_kek = _tpm(store, env).kek()
    before = _tpm(store, env).open_keystore()
    records = {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()}
    lines = _rotate(store, env, tmp_path, actor="operator:ana")
    provider = _tpm(store, env)
    new_kek = provider.kek()
    after = provider.open_keystore()
    assert new_kek != old_kek and len(new_kek) == 32
    assert after.keys == before.keys and after.serial == before.serial + 1
    assert {p.name: p.read_bytes() for p in (store / "encrypted").iterdir()} == records
    (kept,) = [n for n in _keys(store) if n.startswith(f"{KEK_NAME}.replaced-")]
    assert _keys(store) >= {"keystore.json", KEK_NAME, kept}
    assert f"{KEK_NAME}.next" not in _keys(store)
    assert provider.kek_from(store / "keys" / kept) == old_kek  # kept, not deleted
    data = (store / "keys" / "keystore.json").read_bytes()
    assert not keystore.opened_by(data, old_kek) and keystore.opened_by(data, new_kek)
    # The bundle written first holds the new key and the new keystore.
    assert recovery.unwrap_keystore((tmp_path / "second.json").read_bytes(), PASS) == (
        new_kek, data,
    )  # fmt: skip
    assert (tmp_path / "second.json").stat().st_mode & 0o777 == 0o600
    text = " ".join(lines)
    assert "No key changed and no stored file was rewritten" in text
    assert "do not open the keystore in place" in text
    plane = _reads_everything(store)
    facts = plane.key_provider.describe()
    assert facts["ok"] is True and facts["kek_change_pending"] is False
    for secret in (old_kek.hex(), new_kek.hex(), PASS.decode()):
        assert secret not in text


def test_the_change_is_recorded_with_its_bundle(sealed, tmp_path):
    store, env = sealed
    old = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    _rotate(store, env, tmp_path, actor="operator:ana")
    new = keystore.digest((store / "keys" / "keystore.json").read_bytes())
    exported = _entries(store, "recovery_exported")[-1]
    announced, done = _entries(store, "keystore_change")[-2:]
    assert exported["resource"] == str(tmp_path / "second.json")
    assert exported["details"] == {"format": 3, "keystore": new}
    assert announced["actor"] == "operator:ana" and announced["details"] == {
        "sha256": new, "previous": old, "serial": 2,
        "reason": "key-encryption key changed",
    }  # fmt: skip
    assert done["details"] == {
        "sha256": new, "previous": None, "serial": 2, "reason": "completed",
    }  # fmt: skip
    assert keys_cli.status(store, env)["keystore"]["recovery_bundle"] == {
        "last_export_of_keystore": new, "holds_this_keystore": True,
    }  # fmt: skip


def test_the_new_kek_keeps_the_pcr_policy_of_the_old(sealed, tmp_path):
    store, env = sealed
    keys_cli.restore(store, env, tmp_path / "first.json", PASS, "sha256:7")
    _rotate(store, env, tmp_path)
    assert _tpm(store, env).kek_holder().pcrs() == "sha256:7"
    _reads_everything(store)


def test_an_earlier_bundle_does_not_open_the_keystore_and_the_new_one_restores(
    sealed, other_tpm, tmp_path, monkeypatch
):
    store, env = sealed
    _rotate(store, env, tmp_path)
    before = _snapshot(store)
    with pytest.raises(MigrationError, match="does not open with the bundle's key-enc"):
        keys_cli.restore(store, env, tmp_path / "first.json", PASS)
    assert _snapshot(store) == before
    new_env = {**env, "NGARI_TPM_TCTI": other_tpm}
    monkeypatch.setenv("NGARI_TPM_TCTI", other_tpm)
    keys_cli.restore(store, new_env, tmp_path / "second.json", PASS)
    _reads_everything(store)


def test_what_is_refused_changes_nothing(sealed, soft_tpm, tmp_path):
    store, env = sealed
    before = _snapshot(store)
    with pytest.raises(KeyProviderError, match="at least 12 characters"):
        keys_cli.rotate_kek(store, env, tmp_path / "x.json", b"short")
    with pytest.raises(MigrationError, match="a kernel is running"):
        keys_cli.rotate_kek(
            store, env, tmp_path / "x.json", PASS, hold_lock=lambda data_dir: None
        )
    with pytest.raises(MigrationError, match="already exists; it was not overwritten"):
        _rotate(store, env, tmp_path, "first.json")
    assert _snapshot(store) == before and not (tmp_path / "x.json").exists()
    empty = tmp_path / "plain" / "sovereign"
    with pytest.raises(MigrationError, match="no keystore at .*no key-encryption key"):
        _rotate(empty, {**env, "NGARI_DATA_DIR": str(tmp_path / "plain")}, tmp_path)
    assert not (tmp_path / "second.json").exists()
    # A keystore the audit log does not vouch for.
    import dataclasses

    provider = _tpm(store, env)
    kek = provider.kek()
    path = store / "keys" / "keystore.json"
    opened = keystore.load(path.read_bytes(), kek)
    path.write_bytes(keystore.dump(dataclasses.replace(opened, serial=7), kek))
    with pytest.raises(MigrationError, match="not vouched for"):
        _rotate(store, env, tmp_path)
    assert not (tmp_path / "second.json").exists()


def _fail_sealing(monkeypatch):
    real = TPMKeyProvider.seal

    def seal(self, key, pcrs=None):
        if self.sealed_file.name.endswith(".next"):
            raise KeyProviderError("the TPM did not answer")
        return real(self, key, pcrs)

    monkeypatch.setattr(TPMKeyProvider, "seal", seal)


def _fail_proof(monkeypatch):
    import dataclasses

    real = keystore.rewrapped

    def loses_a_key(base, **kwargs):
        after = real(base, **kwargs)
        keys = (keystore.make_key("records"), *after.keys[1:])
        return dataclasses.replace(after, keys=keys)

    monkeypatch.setattr(keys_cli.keystore, "rewrapped", loses_a_key)


def _fail_audit(monkeypatch):
    def no_log(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keys_cli, "append_audit", no_log)


def _fail_replace(monkeypatch):
    def full(self, data):
        raise KeyProviderError("cannot write the keystore")

    monkeypatch.setattr(TPMKeyProvider, "replace_keystore", full)


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        (_fail_sealing, "the TPM did not answer"),
        (_fail_proof, "does not hold the keys the old one does"),
        (_fail_audit, "audit entry could not be written"),
        (_fail_replace, "cannot write the keystore"),
    ],
    ids=["sealing", "proof", "audit entry", "replacing the keystore"],
)
def test_a_step_that_fails_leaves_the_store_on_its_old_kek(
    sealed, tmp_path, monkeypatch, fail, message
):
    store, env = sealed
    old_kek = _tpm(store, env).kek()
    keystore_before = (store / "keys" / "keystore.json").read_bytes()
    with monkeypatch.context() as patch:
        fail(patch)
        with pytest.raises(MigrationError, match=message) as info:
            _rotate(store, env, tmp_path)
    assert "Nothing in the store was changed" in str(info.value)
    assert "holds a key no store uses: delete it" in str(info.value)
    assert (store / "keys" / "keystore.json").read_bytes() == keystore_before
    assert _tpm(store, env).kek() == old_kek
    assert f"{KEK_NAME}.next" not in _keys(store)  # set aside, not left pending
    plane = _reads_everything(store)
    assert plane.key_provider.describe()["kek_change_pending"] is False
    _rotate(store, env, tmp_path, "again.json")
    _reads_everything(store)
    assert _tpm(store, env).kek() != old_kek


def _cut_at(monkeypatch, point):
    """Arrange for the run to be cut at point: a (target, name, when, test)."""
    target, name, when, wanted = point
    real = getattr(target, name)
    armed = [True]

    def cut(*args, **kwargs):
        if not (armed[0] and wanted(*args, **kwargs)):
            return real(*args, **kwargs)
        armed[0] = False
        if when == "after":
            real(*args, **kwargs)
        raise PowerCut

    monkeypatch.setattr(target, name, cut)


def _is_next(self, *args, **kwargs):
    return self.sealed_file.name.endswith(".next")


CUTS = {
    "after the bundle": (
        keys_cli, "publish_new_file", "after", lambda path, data: True),
    "after the new key is sealed": (TPMKeyProvider, "seal", "after", _is_next),
    "before the keystore is replaced": (
        TPMKeyProvider, "replace_keystore", "before", lambda self, data: True),
    "after the keystore is replaced": (
        TPMKeyProvider, "replace_keystore", "after", lambda self, data: True),
    "after the old key is set aside": (
        keystore, "keep_aside", "after", lambda path, kind: kind == "replaced"),
    "before the change is said done": (
        keys_cli, "_record", "before",
        lambda store, key, action, *rest: action == "keystore_change"),
}  # fmt: skip
ON_THE_NEW_KEY = {
    "after the keystore is replaced",
    "after the old key is set aside",
    "before the change is said done",
}


@pytest.mark.parametrize("point", CUTS)
def test_a_run_cut_short_anywhere_leaves_a_store_that_starts_and_reads_everything(
    sealed, tmp_path, monkeypatch, point
):
    store, env = sealed
    old_kek = _tpm(store, env).kek()
    working = _tpm(store, env).open_keystore().keys
    with monkeypatch.context() as patch:
        _cut_at(patch, CUTS[point])
        with pytest.raises(PowerCut):
            _rotate(store, env, tmp_path)
    # It starts, on whichever key the keystore in place is under, and the
    # working keys are the ones it had.
    plane = _reads_everything(store)
    assert (_tpm(store, env).kek() != old_kek) == (point in ON_THE_NEW_KEY)
    assert _tpm(store, env).open_keystore().keys == working
    pending = f"{KEK_NAME}.next" in _keys(store)
    assert plane.key_provider.describe()["kek_change_pending"] is pending
    assert plane.key_provider.describe()["ok"] is not pending
    plane.store_encrypted("after the cut", {"n": 7})
    # The command run again finishes what was left and rotates once more.
    lines = _rotate(store, env, tmp_path, "again.json")
    if pending:
        assert "key-encryption key" in lines[0] and (
            "was finished" in lines[0] or "was set aside" in lines[0]
        )
    assert f"{KEK_NAME}.next" not in _keys(store)
    plane = _reads_everything(store)
    assert plane.retrieve_decrypted("after the cut") == {"n": 7}
    assert plane.key_provider.describe()["ok"] is True
    assert _tpm(store, env).open_keystore().keys == working
    # Nothing was deleted: every key file this went through is still there.
    assert not [n for n in _keys(store) if n.endswith((".new", ".tmp"))]


def test_two_keys_and_a_keystore_neither_opens_is_said_and_nothing_is_renamed(
    sealed, tmp_path, monkeypatch
):
    import base64

    store, env = sealed
    provider = _tpm(store, env)
    provider.kek_holder(f"{KEK_NAME}.next").seal(
        base64.urlsafe_b64encode(keystore.new_kek())
    )
    path = store / "keys" / "keystore.json"
    opened = provider.open_keystore()
    path.write_bytes(keystore.dump(opened, keystore.new_kek()))
    before = _keys(store)
    with pytest.raises(
        KeyProviderError, match="neither kek.sealed nor kek.sealed.next"
    ):
        _rotate(store, env, tmp_path)
    assert _keys(store) == before and not (tmp_path / "second.json").exists()
    with pytest.raises(KeyProviderError, match="does not open this keystore"):
        SovereignDataPlane(str(store))


# -- on the passphrase provider ---------------------------------------------------------


def _typed(store, tmp_path, value, name="p") -> PassphraseKeyProvider:
    return PassphraseKeyProvider(
        store / "keys", passphrase_file=_secret_file(tmp_path, name, value)
    )


def test_a_new_store_passphrase_takes_the_place_of_the_old(
    typed, tmp_path, monkeypatch
):
    store, env = typed
    before = _typed(store, tmp_path, OLD).open_keystore()
    old_salt = (store / "keys" / SALT).read_bytes()
    lines = _rotate(store, env, tmp_path, new_passphrase=NEW)
    assert "The store opens with the new store passphrase from now on" in lines[-1]
    after = _typed(store, tmp_path, NEW).open_keystore()
    assert after.keys == before.keys and after.serial == before.serial + 1
    assert (store / "keys" / SALT).read_bytes() != old_salt
    (kept,) = [n for n in _keys(store) if n.startswith(f"{SALT}.replaced-")]
    assert (store / "keys" / kept).read_bytes() == old_salt
    assert f"{SALT}.next" not in _keys(store)
    with pytest.raises(KeyProviderError, match="the passphrase does not open"):
        _typed(store, tmp_path, OLD).working_keys()
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", _secret_file(tmp_path, "new", NEW))
    plane = _reads_everything(store)
    assert plane.key_provider.describe()["ok"] is True
    kek, data = recovery.unwrap_keystore((tmp_path / "second.json").read_bytes(), PASS)
    assert kek == _typed(store, tmp_path, NEW).kek()
    assert data == (store / "keys" / "keystore.json").read_bytes()
    text = " ".join(lines)
    assert OLD.decode() not in text and NEW.decode() not in text


def test_the_same_passphrase_with_a_new_salt_gives_another_key(typed, tmp_path):
    store, env = typed
    old_kek = _typed(store, tmp_path, OLD).kek()
    _rotate(store, env, tmp_path, new_passphrase=OLD)
    assert _typed(store, tmp_path, OLD).kek() != old_kek
    _reads_everything(store)


def test_a_passphrase_change_cut_short_before_the_keystore_stays_on_the_old_one(
    typed, tmp_path, monkeypatch
):
    store, env = typed

    def cut(self, data):
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(PassphraseKeyProvider, "replace_keystore", cut)
        with pytest.raises(PowerCut):
            _rotate(store, env, tmp_path, new_passphrase=NEW)
    assert f"{SALT}.next" in _keys(store)
    plane = _reads_everything(store)  # with the old passphrase
    assert plane.key_provider.describe()["kek_change_pending"] is True
    with pytest.raises(KeyProviderError, match="the passphrase does not open"):
        _typed(store, tmp_path, NEW).working_keys()
    lines = _rotate(store, env, tmp_path, "again.json", new_passphrase=NEW)
    assert "never reached the keystore was set aside" in lines[0]
    assert _typed(store, tmp_path, NEW).working_keys()
    assert [n for n in _keys(store) if n.startswith(f"{SALT}.next.unused-")]


def test_a_passphrase_change_cut_short_after_the_keystore_opens_with_the_new_one(
    typed, tmp_path, monkeypatch
):
    store, env = typed
    real = PassphraseKeyProvider.replace_keystore

    def cut(self, data):
        real(self, data)
        raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(PassphraseKeyProvider, "replace_keystore", cut)
        with pytest.raises(PowerCut):
            _rotate(store, env, tmp_path, new_passphrase=NEW)
    assert f"{SALT}.next" in _keys(store)
    with pytest.raises(KeyProviderError, match="the passphrase does not open"):
        _typed(store, tmp_path, OLD).working_keys()
    new_env = {**env, "NGARI_PASSPHRASE_FILE": _secret_file(tmp_path, "new", NEW)}
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", new_env["NGARI_PASSPHRASE_FILE"])
    plane = _reads_everything(store)  # the new passphrase and the new salt
    assert plane.key_provider.describe()["kek_change_pending"] is True
    # Run again with the passphrase the store now has: it finishes the change.
    lines = _rotate(store, new_env, tmp_path, "again.json", new_passphrase=NEW)
    assert "was cut short was finished" in lines[0]
    assert f"{SALT}.next" not in _keys(store)
    _reads_everything(store)


def test_a_new_passphrase_is_as_long_as_any_and_is_asked_for_twice(
    typed, tmp_path, monkeypatch
):
    store, env = typed
    provider = PassphraseKeyProvider.from_env(store / "keys", env)
    with pytest.raises(KeyProviderError, match="at least 12 characters"):
        provider.new_passphrase(_secret_file(tmp_path, "s", b"short"))
    assert provider.new_passphrase(_secret_file(tmp_path, "n", NEW)) == NEW
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    with pytest.raises(KeyProviderError, match="no terminal: give the new store pass"):
        provider.new_passphrase()
    asked = []
    answers = iter([NEW.decode(), NEW.decode(), NEW.decode(), "something else"])

    def typed_in(prompt):
        asked.append(prompt)
        return next(answers)

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(passphrase.getpass, "getpass", typed_in)
    assert provider.new_passphrase() == NEW
    assert asked == ["New store passphrase: ", "Again: "]
    with pytest.raises(KeyProviderError, match="the passphrases did not match"):
        provider.new_passphrase()
    with pytest.raises(KeyProviderError, match="a new store passphrase is needed"):
        provider.prepare_kek(None)


# -- the command line ------------------------------------------------------------------


def test_the_command_line(typed, tmp_path, capsys, monkeypatch):
    store, env = typed
    bundle_pass = _secret_file(tmp_path, "bundle.pass", PASS)
    assert keys_cli.cli(["rotate", "--kek"], env) == 1
    assert "--kek needs --bundle-out" in capsys.readouterr().err
    argv = ["rotate", "--kek", "--rewrite", "--bundle-out", str(tmp_path / "b.json")]
    assert keys_cli.cli(argv, env) == 1
    assert "--kek rotates the key-encryption key alone" in capsys.readouterr().err
    assert keys_cli.cli(["rotate", "--bundle-out", str(tmp_path / "b.json")], env) == 1
    assert "go with --kek" in capsys.readouterr().err
    assert not (tmp_path / "b.json").exists()
    argv = ["rotate", "--kek", "--bundle-out", str(tmp_path / "b.json"),
            "--passphrase-file", bundle_pass,
            "--new-passphrase-file", _secret_file(tmp_path, "new", NEW)]  # fmt: skip
    assert keys_cli.cli(argv, env) == 0
    out = capsys.readouterr().out
    assert "wrapped under a new key-encryption key" in out
    assert NEW.decode() not in out and PASS.decode() not in out
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", str(tmp_path / "new"))
    _reads_everything(store)


# -- the new key as it is held, not as it was meant --------------------------------------


def test_a_sealed_key_that_is_not_the_one_meant_is_caught_before_the_keystore(
    sealed, tmp_path, monkeypatch
):
    import base64

    store, env = sealed
    before = (store / "keys" / "keystore.json").read_bytes()
    real = TPMKeyProvider.seal

    def seals_another(self, key, pcrs=None):
        if not self.sealed_file.name.endswith(".next"):
            return real(self, key, pcrs)
        real(self, base64.urlsafe_b64encode(keystore.new_kek()), pcrs)
        return key, True  # says it sealed what it was given

    monkeypatch.setattr(TPMKeyProvider, "seal", seals_another)
    with pytest.raises(MigrationError, match="does not open this keystore"):
        _rotate(store, env, tmp_path)
    assert (store / "keys" / "keystore.json").read_bytes() == before
    monkeypatch.setattr(TPMKeyProvider, "seal", real)
    _reads_everything(store)


def test_a_salt_that_is_not_the_one_meant_is_caught_before_the_keystore(
    typed, tmp_path, monkeypatch
):
    store, env = typed
    before = (store / "keys" / "keystore.json").read_bytes()
    real = passphrase.publish_new_file
    monkeypatch.setattr(
        passphrase,
        "publish_new_file",
        lambda path, data: real(path, passphrase.new_params()[0]),
    )
    with pytest.raises(MigrationError, match="does not open this keystore"):
        _rotate(store, env, tmp_path, new_passphrase=NEW)
    assert (store / "keys" / "keystore.json").read_bytes() == before
    _reads_everything(store)


@pytest.mark.parametrize("which", ["tpm2", "passphrase"])
def test_a_new_key_file_that_is_already_there_is_not_this_runs_to_use_or_move(
    which, request, tmp_path, monkeypatch
):
    store, env = request.getfixturevalue("sealed" if which == "tpm2" else "typed")
    cls = TPMKeyProvider if which == "tpm2" else PassphraseKeyProvider
    name = f"{KEK_NAME if which == 'tpm2' else SALT}.next"
    real = cls.settle_kek

    def appears_after(self):
        import base64

        said = real(self)
        if which == "tpm2":  # a whole sealed key, of someone else's making
            self.kek_holder(name).seal(base64.urlsafe_b64encode(keystore.new_kek()))
        else:
            (store / "keys" / name).write_bytes(passphrase.new_params()[0])
        return said

    monkeypatch.setattr(cls, "settle_kek", appears_after)
    kwargs = {} if which == "tpm2" else {"new_passphrase": NEW}
    before = (store / "keys" / "keystore.json").read_bytes()
    with pytest.raises(MigrationError, match=r"\.next already exists"):
        _rotate(store, env, tmp_path, **kwargs)
    # Left where it was: only a file this run wrote is this run's to set aside.
    assert name in _keys(store)
    assert not [n for n in _keys(store) if ".unused-" in n]
    assert (store / "keys" / "keystore.json").read_bytes() == before


# -- a step that fails after the keystore is in place ------------------------------------


def _sync_fails_once(monkeypatch):
    """The directory sync after the keystore's rename fails once (EIO): the
    rename has landed, and the error comes after it."""
    import errno

    real = keystore._sync_directory
    calls = []

    def sync(directory):
        calls.append(directory)
        if len(calls) == 1:
            raise OSError(errno.EIO, "Input/output error")
        return real(directory)

    monkeypatch.setattr(keystore, "_sync_directory", sync)


def test_a_kek_change_whose_keystore_landed_keeps_the_new_key_on_tpm2(
    sealed, tmp_path, monkeypatch
):
    store, env = sealed
    working = _tpm(store, env).open_keystore().keys
    with monkeypatch.context() as patch:
        _sync_fails_once(patch)
        lines = _rotate(store, env, tmp_path)
    assert "the keystore is in place, and the step after it failed" in lines[0]
    assert "Input/output error" in lines[0]
    assert f"{KEK_NAME}.next" not in _keys(store)
    assert not [n for n in _keys(store) if ".unused-" in n]
    assert _tpm(store, env).open_keystore().keys == working
    assert (
        recovery.unwrap_keystore((tmp_path / "second.json").read_bytes(), PASS)[0]
        == _tpm(store, env).kek()
    )
    _reads_everything(store)


def test_a_passphrase_change_whose_keystore_landed_opens_with_the_new_passphrase(
    typed, tmp_path, monkeypatch
):
    store, env = typed
    with monkeypatch.context() as patch:
        _sync_fails_once(patch)
        lines = _rotate(store, env, tmp_path, new_passphrase=NEW)
    assert "the keystore is in place" in lines[0]
    assert _typed(store, tmp_path, NEW).working_keys()
    assert f"{SALT}.next" not in _keys(store)
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", _secret_file(tmp_path, "new", NEW))
    _reads_everything(store)


def test_a_temporary_sealed_file_a_killed_process_left_blocks_no_reseal(
    sealed, tmp_path
):
    import os

    store, env = sealed
    (store / "keys" / f".kek.sealed.{os.getpid()}.new").write_bytes(b"{")
    lines = keys_cli.restore(store, env, tmp_path / "first.json", PASS, "sha256:7")
    assert "is bound to PCRs sha256:7" in lines[0]
    _reads_everything(store)
