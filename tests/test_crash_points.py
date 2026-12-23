"""Every key command stopped at each durable step leaves a store that starts.

Each command runs once on a fresh store to count its durable steps: the calls
to os.replace, os.link, os.rename and os.fsync that put a file or its name on
the disk. Then, on a fresh store each time, the command is stopped at each
step in turn, once before it and once after it, as a power cut or a killed
process stops it. The store must then start with every record it held readable
and its audit chain whole, after the command is run once more where the first
start refuses, as KEY_PROVIDERS.md tells an operator to.

A stop is an exception no handler in the kernel catches, so the cleanup a
`finally` block does still runs; a real power cut runs none.

Each step is also made to fail, as a full disk makes it, with the command
going on to handle the error. The command must then refuse with an error the
kernel words, and the store must start as above.

And the command is killed at each step: run in a forked child that leaves
through os._exit there, so no finally block or cleanup runs and its locks go
with it. The store must start as above, and the command run once more must not
be blocked by a file the killed run left.

The enumeration takes minutes, so it runs only with NGARI_CRASH_POINTS=1
(`make crash-points`, part of `make ci`).
"""

import errno
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    keys_cli,
    passphrase,
    recovery,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.passphrase import PassphraseKeyProvider

pytestmark = pytest.mark.skipif(
    os.environ.get("NGARI_CRASH_POINTS") != "1",
    reason="the crash point enumeration runs with NGARI_CRASH_POINTS=1",
)

STORE_PASS = b"a store passphrase"
BUNDLE_PASS = b"correct horse battery"
NEW_PASS = b"a new store passphrase"
DURABLE = ("replace", "link", "rename", "fsync")
RECORDS = 3


class _Stopped(BaseException):
    """A command stopped where nothing in the kernel can catch it."""


class _Free:
    def close(self):
        pass


def _no_kernel(data_dir):
    return _Free()


def _secret(path: Path, value: bytes) -> str:
    path.write_bytes(value + b"\n")
    path.chmod(0o600)
    return str(path)


class _Case:
    """A store for one run, the settings it starts with, and any other
    settings a start may need after the command (a new passphrase)."""

    def __init__(self, root: Path, env: dict, records: int = RECORDS, **extra):
        self.root = root
        self.env = env
        self.store = root / "data" / "sovereign"
        self.records = records
        self.other_env = extra.get("other_env")
        self.key_id = extra.get("key_id")
        # The values a record may read back as after a stop, by name, where
        # the command changes it; None for a record that may be gone.
        self.may_read = {}
        # A further check of the store once it starts: None, or what is wrong.
        self.also = None

    def readable(self, name: str, value) -> bool:
        n = int(name.removeprefix("record"))
        return value in self.may_read.get(name, [{"n": n}])

    def out(self, prefix: str) -> Path:
        """A bundle path no earlier run of the command used."""
        return self.root / f"{prefix}-{len(list(self.root.glob(prefix + '-*')))}.json"


def _use(monkeypatch, env: dict) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)


def _passphrase_env(root: Path) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    return {
        "NGARI_DATA_DIR": str(root / "data"),
        "NGARI_KEY_PROVIDER": "passphrase",
        "NGARI_PASSPHRASE_FILE": _secret(root / "store.pass", STORE_PASS),
    }


def _with_records(root: Path, env: dict, monkeypatch) -> None:
    _use(monkeypatch, env)
    plane = SovereignDataPlane(str(root / "data" / "sovereign"))
    for n in range(RECORDS):
        plane.store_encrypted(f"record{n}", {"n": n})


def _passphrase_store(root: Path, monkeypatch) -> _Case:
    """A passphrase store with three records and a recovery bundle."""
    case = _Case(root, _passphrase_env(root))
    _with_records(root, case.env, monkeypatch)
    keys_cli.export_recovery(case.store, case.env, root / "bundle.json", BUNDLE_PASS)
    return case


def _file_store(root: Path, monkeypatch) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    _with_records(
        root, {"NGARI_DATA_DIR": str(root / "data"), "NGARI_KEY_PROVIDER": "file"},
        monkeypatch,
    )  # fmt: skip
    return root / "data" / "sovereign"


def _new_passphrase(case: _Case) -> _Case:
    case.other_env = {
        **case.env,
        "NGARI_PASSPHRASE_FILE": _secret(case.root / "new.pass", NEW_PASS),
    }
    return case


def _keys_gone(case: _Case) -> _Case:
    for path in (case.store / "keys").iterdir():
        path.unlink()
    return case


# -- the commands, each a way to make its store and the command itself -----------------


def _first_start(root, monkeypatch):
    case = _Case(root, _passphrase_env(root), records=0)
    _use(monkeypatch, case.env)
    return case


def _start(case):
    SovereignDataPlane(str(case.store))


def _rotate(purpose):
    def run(case):
        keys_cli.rotate(case.store, case.env, purpose, hold_lock=_no_kernel)

    return run


def _rotate_kek_new_passphrase(case):
    keys_cli.rotate_kek(
        case.store, case.env, case.out("kek"), BUNDLE_PASS,
        hold_lock=_no_kernel, new_passphrase=NEW_PASS,
    )  # fmt: skip


def _rotated(root, monkeypatch):
    case = _passphrase_store(root, monkeypatch)
    keys_cli.rotate(case.store, case.env, "records", hold_lock=_no_kernel)
    return case


def _rewrite(case):
    keys_cli.rewrite_records(case.store, case.env, hold_lock=_no_kernel)


def _rewritten(root, monkeypatch):
    case = _passphrase_store(root, monkeypatch)
    provider = PassphraseKeyProvider.from_env(case.store / "keys", case.env)
    case.key_id = provider.open_keystore().active("records").id
    keys_cli.rotate(case.store, case.env, "records", hold_lock=_no_kernel)
    keys_cli.rewrite_records(case.store, case.env, hold_lock=_no_kernel)
    return case


def _retire(case):
    keys_cli.retire(case.store, case.env, case.key_id, hold_lock=_no_kernel)


def _restore(case):
    env = case.other_env or case.env
    keys_cli.restore(case.store, env, case.root / "bundle.json", BUNDLE_PASS)


def _export(case):
    keys_cli.export_recovery(case.store, case.env, case.out("export"), BUNDLE_PASS)


def _automatic_rotation(case):
    plane = SovereignDataPlane(str(case.store))
    later = datetime.now(timezone.utc) + timedelta(days=91)
    plane.rotation._now = lambda: later
    plane.rotation._next_look = 0.0
    plane.rotate_keys_if_due()


def _master_key_store_for_passphrase(root, monkeypatch):
    _file_store(root, monkeypatch)
    case = _Case(root, _passphrase_env(root))
    _use(monkeypatch, case.env)
    return case


def _migrate_keystore(case):
    keys_cli.migrate_keystore(case.store, case.env, case.out("migrated"), BUNDLE_PASS)


def _overwritten(root, monkeypatch):
    case = _passphrase_store(root, monkeypatch)
    case.may_read["record1"] = [{"n": 1}, {"n": "new"}]
    return case


def _overwrite(case):
    SovereignDataPlane(str(case.store)).store_encrypted("record1", {"n": "new"})


def _deleted(root, monkeypatch):
    case = _passphrase_store(root, monkeypatch)
    case.may_read["record2"] = [{"n": 2}, None]
    return case


def _delete(case):
    SovereignDataPlane(str(case.store)).delete("record2")


def _to_pin(root, monkeypatch):
    """A file store with three records and the certificate of an operator
    to pin, made on a P-256 key."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    store = _file_store(root, monkeypatch)
    case = _Case(
        root, {"NGARI_DATA_DIR": str(root / "data"), "NGARI_KEY_PROVIDER": "file"}
    )
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Ann Example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    (root / "ann.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    assert store == case.store
    case.also = _pinned_with_a_name
    return case


def _pin(case):
    keys_cli.pin_operator(case.store, case.root / "ann.pem", "ann", None)


def _pinned_with_a_name(case) -> str | None:
    """None when the operator files read back and a pinned certificate has
    its operator's name beside it."""
    from core.kernel.data_plane.operator_auth import load_identities

    operators = case.store / "operators"
    try:
        named = {i["user"] for i in load_identities(operators).values()}
    except Exception as exc:  # noqa: BLE001 - reported as the failure
        return f"the operator files cannot be read: {exc}"
    if (operators / "ann.pem").exists() and "ann" not in named:
        return "the certificate is pinned without its operator's name"
    return None


def _older_keystore_back(root, monkeypatch):
    """A store whose keystore.json was put back from before a rotation: it
    does not start until accept-keystore records that on purpose."""
    case = _passphrase_store(root, monkeypatch)
    older = (case.store / "keys" / "keystore.json").read_bytes()
    keys_cli.rotate(case.store, case.env, "records", hold_lock=_no_kernel)
    (case.store / "keys" / "keystore.json").write_bytes(older)
    return case


def _accept(case):
    keys_cli.accept_keystore(case.store, case.env)


COMMANDS = {
    "first start": (_first_start, _start),
    "keys rotate records": (_passphrase_store, _rotate("records")),
    "keys rotate state": (_passphrase_store, _rotate("state")),
    "keys rotate audit": (_passphrase_store, _rotate("audit")),
    "keys rotate --kek, new passphrase": (
        lambda r, m: _new_passphrase(_passphrase_store(r, m)),
        _rotate_kek_new_passphrase,
    ),
    "keys rewrite": (_rotated, _rewrite),
    "keys retire": (_rewritten, _retire),
    "keys restore, keys directory gone": (
        lambda r, m: _keys_gone(_passphrase_store(r, m)),
        _restore,
    ),
    "keys restore, keys directory gone, new passphrase": (
        lambda r, m: _new_passphrase(_keys_gone(_passphrase_store(r, m))),
        _restore,
    ),
    "keys restore over the keystore, new passphrase": (
        lambda r, m: _new_passphrase(_passphrase_store(r, m)),
        _restore,
    ),
    "keys export-recovery": (_passphrase_store, _export),
    "automatic rotation": (_passphrase_store, _automatic_rotation),
    "keys migrate --keystore, master.key to passphrase": (
        _master_key_store_for_passphrase,
        _migrate_keystore,
    ),
    "a record written over": (_overwritten, _overwrite),
    "a record deleted": (_deleted, _delete),
    "keys accept-keystore": (_older_keystore_back, _accept),
    "keys pin-operator": (_to_pin, _pin),
}


def _tpm_commands(tcti):
    def env(root):
        root.mkdir(parents=True, exist_ok=True)
        return {"NGARI_DATA_DIR": str(root / "data"), "NGARI_KEY_PROVIDER": "tpm2",
                "NGARI_TPM_TCTI": tcti}  # fmt: skip

    def first(root, monkeypatch):
        case = _Case(root, env(root), records=0)
        _use(monkeypatch, case.env)
        return case

    def first_under_pcrs(root, monkeypatch):
        case = _Case(root, {**env(root), "NGARI_TPM_PCRS": "sha256:7"}, records=0)
        _use(monkeypatch, case.env)
        return case

    def master_key_sealed(case):
        """One master key sealed for the store before anything starts it,
        so that every start takes it as a store on a sealed master key."""
        from core.kernel.data_plane.tpm import TPMKeyProvider

        TPMKeyProvider.from_env(case.store / "keys", case.env).load_or_create()

    def first_on_a_master_key(root, monkeypatch):
        case = first(root, monkeypatch)
        master_key_sealed(case)
        return case

    def sealed(root, monkeypatch):
        case = _Case(root, env(root))
        master_key_sealed(case)
        _with_records(root, case.env, monkeypatch)
        return case

    def new_store(root, monkeypatch):
        """A store the tpm2 provider made at its first start, with three
        records and a recovery bundle."""
        case = _Case(root, env(root))
        _with_records(root, case.env, monkeypatch)
        keys_cli.export_recovery(
            case.store, case.env, root / "bundle.json", BUNDLE_PASS
        )
        return case

    def master_key(root, monkeypatch):
        _file_store(root, monkeypatch)
        case = _Case(root, env(root))
        _use(monkeypatch, case.env)
        return case

    def migrate(case):
        keys_cli.migrate(case.store, case.env)

    def keystore(root, monkeypatch):
        case = sealed(root, monkeypatch)
        keys_cli.migrate_keystore(
            case.store, case.env, root / "bundle.json", BUNDLE_PASS
        )
        return case

    def encrypted_state(root, monkeypatch):
        """A tpm2 store with a keystore, agent state encrypted under a
        state key rotated since, and three messages to read back."""
        from core.kernel import NSBOSKernel

        case = _Case(root, {**env(root), "NGARI_ENCRYPT_STATE": "1"}, records=0)
        _use(monkeypatch, case.env)
        monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
        master_key_sealed(case)
        kernel = NSBOSKernel()
        kernel.register_agent("CEO", "strategic")
        for n in range(3):
            kernel.publish_event("orders", {"n": n})
        keys_cli.migrate_keystore(
            case.store, case.env, root / "bundle.json", BUNDLE_PASS
        )
        keys_cli.rotate(case.store, case.env, "state", hold_lock=_no_kernel)
        case.also = _orders_read_back
        return case

    def state_rewrite(case):
        from core.kernel import state_cli

        state_cli.rewrite(case.store.parent, case.env, hold_lock=_no_kernel)

    def rotate_kek(case):
        keys_cli.rotate_kek(
            case.store, case.env, case.out("kek"), BUNDLE_PASS, hold_lock=_no_kernel
        )

    return {
        "tpm2 first start": (first, _start),
        "tpm2 first start under a PCR selection": (first_under_pcrs, _start),
        "tpm2 start of a store on a sealed master key": (first_on_a_master_key, _start),
        "tpm2 keys rotate --kek, a store made on a keystore": (new_store, rotate_kek),
        "tpm2 keys restore, keys directory gone, a store made on a keystore": (
            lambda r, m: _keys_gone(new_store(r, m)),
            _restore,
        ),
        "tpm2 keys migrate, master.key": (master_key, migrate),
        "tpm2 keys migrate --keystore": (sealed, _migrate_keystore),
        "tpm2 keys rotate --kek": (keystore, rotate_kek),
        "tpm2 keys rotate records": (keystore, _rotate("records")),
        "tpm2 keys restore, keys directory gone": (
            lambda r, m: _keys_gone(keystore(r, m)),
            _restore,
        ),
        "tpm2 state rewrite": (encrypted_state, state_rewrite),
    }


TPM_COMMANDS = list(_tpm_commands("unused"))


def _card_commands(card):
    """Commands that need the operator's card, on a file store with three
    records, one named operator who holds every role, and a PIN file."""
    from cryptography.hazmat.primitives import hashes

    from core.kernel.data_plane import agents_cli, records_cli
    from core.kernel.data_plane.agent_manifest import (
        check_agent,
        manifest_path,
        suspension,
    )
    from core.kernel.data_plane.operator_auth import identity_bytes
    from core.kernel.data_plane.roles import load_roles, roles_bytes

    cert = card.issue()
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    pem = card.pem()

    def store(root, monkeypatch):
        root.mkdir(parents=True, exist_ok=True)
        env = {
            "NGARI_DATA_DIR": str(root / "data"), "NGARI_KEY_PROVIDER": "file",
            "NGARI_PKCS11_MODULE": card.module, "NGARI_PKCS11_TOKEN": card.token,
        }  # fmt: skip
        case = _Case(root, env)
        _with_records(root, env, monkeypatch)
        operators = case.store / "operators"
        operators.mkdir()
        (operators / "jdoe.pem").write_bytes(pem)
        (operators / "jdoe.json").write_bytes(
            identity_bytes("jdoe", "Jane Doe", fingerprint)
        )
        roles = {"jdoe": ["admin", "sponsor", "approver"], "ann": ["author"]}
        (case.store / "roles.json").write_bytes(roles_bytes(roles))
        case.pin = _secret(root / "pin", card.pin.encode())
        return case

    def agent_checks(case) -> str | None:
        if not manifest_path(case.store, "CEO").exists():
            return None
        try:
            check_agent(case.store, "CEO")
        except Exception as exc:  # noqa: BLE001 - reported as the failure
            if getattr(exc, "reason", None) != "suspended":
                return f"the manifest does not check: {exc}"
        try:
            suspension(case.store, "CEO")
        except Exception as exc:  # noqa: BLE001 - reported as the failure
            return f"the suspension cannot be read: {exc}"
        return None

    def sponsored(root, monkeypatch):
        case = store(root, monkeypatch)
        case.also = agent_checks
        return case

    def sponsor(case):
        agents_cli.cli(
            ["sponsor", "CEO", "--type", "strategic", "--pin-file", case.pin], case.env
        )

    def to_suspend(root, monkeypatch):
        case = sponsored(root, monkeypatch)
        sponsor(case)
        return case

    def suspend(case):
        agents_cli.cli(["suspend", "CEO", "--pin-file", case.pin], case.env)

    def roles_check(case) -> str | None:
        try:
            roles = load_roles(case.store)
        except Exception as exc:  # noqa: BLE001 - reported as the failure
            return f"roles.json cannot be read: {exc}"
        before, after = ["admin", "approver", "sponsor"], ["admin", "approver"]
        if sorted(roles.get("jdoe", [])) not in (before, after):
            return f"jdoe's roles read back as {roles.get('jdoe')}"
        return None

    def with_roles(root, monkeypatch):
        case = store(root, monkeypatch)
        case.also = roles_check
        return case

    def set_roles(case):
        keys_cli.set_roles(case.store, "jdoe", "admin,approver", actor="jdoe")

    def signatures_check(case) -> str | None:
        try:
            _, found = records_cli.checked_signatures(
                case.store, case.root / "report.txt"
            )
        except Exception as exc:  # noqa: BLE001 - reported as the failure
            return f"the signatures cannot be checked: {exc}"
        bad = [s for s in found if not s["valid"]]
        return f"signatures that do not check: {bad}" if bad else None

    def to_sign(root, monkeypatch):
        case = store(root, monkeypatch)
        (root / "report.txt").write_text("Batch 42 deviation report, rev 3\n")
        case.also = signatures_check
        return case

    def sign(case):
        records_cli.cli(
            ["sign", str(case.root / "report.txt"), "--meaning", "approval",
             "--pin-file", case.pin], case.env,
        )  # fmt: skip

    def key_files_check(case) -> str | None:
        """None when the gateway key store reads and the key in each key
        file works or is revoked. A key file a stopped mint left may hold a
        key the store never took; the file of a key that was minted may
        not. A key file that holds a retired key is a renewal the next run
        finishes."""
        from core.kernel.data_plane import gateway_keys

        keys = gateway_keys.GatewayKeys(
            case.store, gateway_keys.audit_key(case.store, case.env)
        )
        try:
            records = keys.records()
        except Exception as exc:  # noqa: BLE001 - reported as the failure
            return f"the gateway key store does not read: {exc}"
        for path in sorted(case.root.glob("key-*.json")):
            presented = path.read_text().strip()
            held = records.get(presented.split("_")[1] if "_" in presented else "")
            if held is not None and held["state"] == "retired":
                return f"{path.name} holds a retired key"
            try:
                keys.check_key(presented, uid=os.getuid())
            except gateway_keys.KeyRefused as exc:
                minted = held is not None or path.name in case.minted
                allowed = ("revoked",) if minted else ("bad key", "malformed")
                if exc.reason not in allowed:
                    return f"the key in {path.name} is refused: {exc.reason}"
        return None

    def to_mint(root, monkeypatch):
        case = to_suspend(root, monkeypatch)
        case.also = key_files_check
        case.minted = set()
        return case

    def mint_key(case):
        from core.kernel.data_plane import gateway_cli

        code = gateway_cli.cli(
            ["keys", "mint", "CEO", "--uid", str(os.getuid()), "--out",
             str(case.out("key")),
             "--pin-file", case.pin], case.env,
        )  # fmt: skip
        return code

    def with_key(root, monkeypatch):
        case = to_mint(root, monkeypatch)
        assert mint_key(case) == 0
        case.minted = {"key-0.json"}
        return case

    def revoke_key(case):
        from core.kernel.data_plane import gateway_cli

        key_id = (case.root / "key-0.json").read_text().split("_")[1]
        gateway_cli.cli(["keys", "revoke", key_id], case.env)

    def renew_key(case):
        from core.kernel.data_plane import gateway_cli

        gateway_cli.cli(
            ["keys", "renew", "--key-file", str(case.root / "key-0.json")], case.env
        )

    return {
        "agents sponsor": (sponsored, sponsor),
        "agents suspend": (to_suspend, suspend),
        "keys set-roles": (with_roles, set_roles),
        "records sign": (to_sign, sign),
        "gateway keys mint": (to_mint, mint_key),
        "gateway keys revoke": (with_key, revoke_key),
        "gateway keys renew": (with_key, renew_key),
    }


CARD_COMMANDS = [
    "agents sponsor",
    "agents suspend",
    "keys set-roles",
    "records sign",
    "gateway keys mint",
    "gateway keys revoke",
    "gateway keys renew",
]


def _orders_read_back(case) -> str | None:
    """None when the kernel starts and its three messages read back."""
    from core.kernel import NSBOSKernel
    from core.kernel.agent_runtime import InterAgentCommunication

    NSBOSKernel()
    cipher = SovereignDataPlane(str(case.store)).state_cipher
    bus = InterAgentCommunication(
        str(case.store.parent / "agents" / "comm"), cipher=cipher
    )
    read = sorted(m["message"]["n"] for m in bus.get_messages("orders", limit=100))
    return None if read == [0, 1, 2] else f"messages read back as {read}"


# -- stopping a command and checking the store ----------------------------------------


class _Steps:
    """Count the durable steps made while it is on, and stop the one at
    stop_at, before or after it is made, or have it fail as a full disk
    does ("fails")."""

    def __init__(self, monkeypatch, stop_at=None, when=None):
        self.made = []
        self.stop_at, self.when = stop_at, when
        self.real = {name: getattr(os, name) for name in DURABLE}
        for name in DURABLE:
            monkeypatch.setattr(os, name, self._step(name))

    def _step(self, name):
        real = self.real[name]

        def step(*args, **kwargs):
            index = len(self.made)
            self.made.append(name)
            if index == self.stop_at and self.when == "before":
                raise _Stopped
            if index == self.stop_at and self.when == "fails":
                raise OSError(errno.ENOSPC, "No space left on device")
            if index == self.stop_at and self.when == "killed":
                os._exit(_KILLED)  # no finally block, no cleanup, as a kill
            result = real(*args, **kwargs)
            if index == self.stop_at and self.when == "after":
                raise _Stopped
            return result

        return step

    def off(self, monkeypatch):
        for name in DURABLE:
            monkeypatch.setattr(os, name, self.real[name])


def _starts(case: _Case, monkeypatch) -> str | None:
    """None when the store starts, under its settings or the other ones,
    with every record readable, its audit chain whole, and a new record
    still there at the next start. Otherwise what went wrong."""
    problems = []
    for env in (case.env, case.other_env):
        if env is None:
            continue
        _use(monkeypatch, env)
        try:
            plane = SovereignDataPlane(str(case.store))
            read = {
                f"record{n}": plane.retrieve_decrypted(f"record{n}")
                for n in range(case.records)
            }
            if not all(case.readable(name, value) for name, value in read.items()):
                problems.append(f"records read back as {read}")
                continue
            if case.also is not None:
                problem = case.also(case)
                if problem is not None:
                    problems.append(problem)
                    continue
            if not plane.verify_audit_integrity():
                problems.append("the audit chain does not verify")
                continue
            plane.store_encrypted("written after", {"n": 9})
            later = SovereignDataPlane(str(case.store))
            if later.retrieve_decrypted("written after") != {"n": 9}:
                problems.append("a record written after is gone at the next start")
                continue
            return None
        except (KeyProviderError, OSError, ValueError) as exc:
            problems.append(f"{type(exc).__name__}: {exc}")
    return "; ".join(problems)


_KILLED = 77


def _blocked_by_a_left_file(exc: BaseException) -> str | None:
    """What is wrong when a later run fails on a file a killed run left: an
    EEXIST anywhere in the error, which the commands word as their own
    refusal ("cannot write ...: File exists"). None for any other refusal,
    such as one saying the work is done already."""
    seen = exc
    while seen is not None:
        if isinstance(seen, OSError) and seen.errno == errno.EEXIST:
            return f"a later run is blocked: {exc}"
        seen = seen.__cause__ or seen.__context__
    if os.strerror(errno.EEXIST) in str(exc):
        return f"a later run is blocked: {exc}"
    return None


def _killed_at(index, command, case, monkeypatch, failures, name) -> None:
    """Run the command in a forked child that leaves through os._exit at
    the step, as a killed process does: no finally block or cleanup runs,
    and its file locks go with it."""
    pid = os.fork()
    if pid == 0:
        code = 0
        try:
            _Steps(monkeypatch, index, "killed")
            command(case)
        except BaseException:  # noqa: BLE001 - the child only reports how it ended
            code = 1
        os._exit(code)
    _, status = os.waitpid(pid, 0)
    if os.WEXITSTATUS(status) != _KILLED:
        failures.append(f"killed at step {index} ({name}): the step was not reached")


# What a command may raise when a step fails: a refusal the kernel words.
# Matched by name as well: a module loaded twice (core/kernel/__init__.py
# imports its siblings flat) has its own copy of each exception class.
_REFUSALS = (KeyProviderError, OSError, keys_cli.MigrationError)
_REFUSAL_NAMES = {cls.__name__ for cls in _REFUSALS} | {"ReplacedAuditKey"}


def _a_refusal(exc: BaseException) -> bool:
    return isinstance(exc, _REFUSALS) or any(
        cls.__name__ in _REFUSAL_NAMES for cls in type(exc).__mro__
    )


def _every_stop(make, command, tmp_path, monkeypatch, whens=("before", "after")):
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    case = make(tmp_path / "uncut", monkeypatch)
    steps = _Steps(monkeypatch)
    command(case)
    made = list(steps.made)
    steps.off(monkeypatch)
    assert made, "the command made no durable step"
    failures = []
    for index, name in enumerate(made):
        for when in whens:
            root = tmp_path / f"{index}-{when}"
            case = make(root, monkeypatch)
            if when == "killed":
                _killed_at(index, command, case, monkeypatch, failures, name)
                steps = None
            else:
                steps = _Steps(monkeypatch, index, when)
            try:
                if steps is not None:
                    command(case)
            except _Stopped:
                pass
            except Exception as exc:  # noqa: BLE001 - reported as the failure
                if not _a_refusal(exc):
                    failures.append(
                        f"failed at step {index} ({name}), raised "
                        f"{type(exc).__name__}: {exc}"
                    )
            finally:
                if steps is not None:
                    steps.off(monkeypatch)
            started = _starts(case, monkeypatch) is None
            if started and when != "killed":
                shutil.rmtree(root)
                continue
            blocked = None
            try:
                command(case)  # once more, as an operator would
            except Exception as exc:  # noqa: BLE001 - reported as the failure
                blocked = _blocked_by_a_left_file(exc)
            why = blocked or _starts(case, monkeypatch)
            if why is None:
                shutil.rmtree(root)
                continue
            if why is not None:
                what = {"fails": "failed at", "killed": "killed at"}.get(
                    when, f"stopped {when}"
                )
                failures.append(f"{what} step {index} ({name}): {why}")
    assert not failures, "\n".join(failures)


@pytest.mark.parametrize("name", list(COMMANDS))
def test_a_command_stopped_at_any_step_leaves_a_store_that_starts(
    name, tmp_path, monkeypatch
):
    _every_stop(*COMMANDS[name], tmp_path, monkeypatch)


@pytest.mark.parametrize("name", TPM_COMMANDS)
def test_a_tpm2_command_stopped_at_any_step_leaves_a_store_that_starts(
    name, soft_tpm, tmp_path, monkeypatch
):
    _every_stop(*_tpm_commands(soft_tpm)[name], tmp_path, monkeypatch)


@pytest.mark.parametrize("name", CARD_COMMANDS)
def test_a_card_command_stopped_at_any_step_leaves_a_store_that_starts(
    name, soft_card, tmp_path, monkeypatch
):
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    _every_stop(*_card_commands(soft_card)[name], tmp_path, monkeypatch)


# -- each durable step failing, as a full disk makes it ---------------------------------


@pytest.mark.parametrize("name", list(COMMANDS))
def test_a_command_whose_step_fails_refuses_and_leaves_a_store_that_starts(
    name, tmp_path, monkeypatch
):
    _every_stop(*COMMANDS[name], tmp_path, monkeypatch, whens=("fails",))


@pytest.mark.parametrize("name", TPM_COMMANDS)
def test_a_tpm2_command_whose_step_fails_refuses_and_leaves_a_store_that_starts(
    name, soft_tpm, tmp_path, monkeypatch
):
    _every_stop(*_tpm_commands(soft_tpm)[name], tmp_path, monkeypatch, whens=("fails",))


@pytest.mark.parametrize("name", CARD_COMMANDS)
def test_a_card_command_whose_step_fails_refuses_and_leaves_a_store_that_starts(
    name, soft_card, tmp_path, monkeypatch
):
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    _every_stop(
        *_card_commands(soft_card)[name], tmp_path, monkeypatch, whens=("fails",)
    )


# -- each command killed at each durable step ---------------------------------------------


@pytest.mark.parametrize("name", list(COMMANDS))
def test_a_command_killed_at_any_step_leaves_a_store_that_starts(
    name, tmp_path, monkeypatch
):
    _every_stop(*COMMANDS[name], tmp_path, monkeypatch, whens=("killed",))


@pytest.mark.parametrize("name", TPM_COMMANDS)
def test_a_tpm2_command_killed_at_any_step_leaves_a_store_that_starts(
    name, soft_tpm, tmp_path, monkeypatch
):
    _every_stop(
        *_tpm_commands(soft_tpm)[name], tmp_path, monkeypatch, whens=("killed",)
    )


@pytest.mark.parametrize("name", CARD_COMMANDS)
def test_a_card_command_killed_at_any_step_leaves_a_store_that_starts(
    name, soft_card, tmp_path, monkeypatch
):
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    _every_stop(
        *_card_commands(soft_card)[name], tmp_path, monkeypatch, whens=("killed",)
    )


# -- the audit export stopped, failed and killed at each step -----------------------------
#
# E1 reads the log (export._chunk), E2 checks an entry (export._checked), E3
# sends it, and E4 writes the cursor (the fsync, rename and directory fsync of
# _replace_file); the export's own entries are appended with an fsync. Each
# step is stopped before and after, made to fail, and killed. A second run
# then sends the rest, and the receiver must hold every entry in log order,
# each at least once, with at most one sent twice.

_EXPORT_STEPS = ("_chunk", "_checked")


class _ExportSteps(_Steps):
    """_Steps over the durable calls and the export's read, check and send."""

    def __init__(self, monkeypatch, sink, stop_at=None, when=None):
        from core.kernel.data_plane import export

        super().__init__(monkeypatch, stop_at, when)
        for name in _EXPORT_STEPS:
            self.real[name] = getattr(export, name)
            monkeypatch.setattr(export, name, self._step(name))
        self.real["send"] = sink.send
        monkeypatch.setattr(sink, "send", self._step("send"))
        self._export, self._sink = export, sink

    def off(self, monkeypatch):
        super().off(monkeypatch)
        for name in _EXPORT_STEPS:
            monkeypatch.setattr(self._export, name, self.real[name])
        monkeypatch.setattr(self._sink, "send", self.real["send"])


def _export_case(root: Path, monkeypatch):
    """A file store with three records and a recorded Unix socket target,
    and a sink class that appends each frame to a file, which a killed
    process leaves as it was."""
    import socket

    from core.kernel.data_plane import audit_cli, export

    store = _file_store(root, monkeypatch)
    env = {"NGARI_DATA_DIR": str(root / "data"), "NGARI_KEY_PROVIDER": "file"}
    from test_audit_export import trusted_socket_dir

    short = trusted_socket_dir()
    if short is None:
        pytest.skip("no directory here that only root or this user can write")
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(short / "r.sock"))
    sock.close()  # the socket file stays: the sink below never connects
    data = export.target_bytes("unix", str(short / "r.sock"), "node-1")
    export.set_target(store, data, "operator", audit_cli._mac_key(store, env))
    received = root / "received"

    class FileSink:
        def __init__(self, target, timeout):
            self.sock, self.delivered = None, 0

        def connect(self):
            self.sock, self.delivered = True, 0

        def send(self, msg):
            fd = os.open(received, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, export.frame(msg))
            finally:
                os.close(fd)

        def close(self):
            self.sock = None

    monkeypatch.setattr(export, "_Sink", FileSink)
    case = _Case(root, env)
    case.short, case.received, case.sink = short, received, FileSink
    return case


def _export_run(case) -> int:
    from core.kernel.data_plane import export

    return export.Exporter(
        case.store, timeout=1.0, backoff=(0.001, 0.002), poll=0.001, say=lambda *_: None
    ).run(until_idle=True)


def _uids_received(case) -> list[str]:
    import json

    data = case.received.read_bytes() if case.received.exists() else b""
    uids = []
    while data:
        space = data.index(b" ")
        length = int(data[:space])
        msg = data[space + 1 : space + 1 + length]
        assert len(msg) == length, "a frame was cut"
        data = data[space + 1 + length :]
        event = json.loads(msg.split(b"\xef\xbb\xbf", 1)[1])
        uids.append(event["metadata"]["uid"])
    return uids


def _export_complete(case) -> str | None:
    """None when the receiver holds every entry but the last run's stop, in
    log order, with at most one sent twice, and the log verifies."""
    import json

    from core.kernel.data_plane import audit_cli, check_audit_chain

    log = case.store / "audit" / "sovereign_audit.log"
    entries = [
        json.loads(line) for line in log.read_bytes().splitlines() if line.strip()
    ]
    hashes = [e["hash"] for e in entries]
    got = _uids_received(case)
    once = [h for n, h in enumerate(got) if n == 0 or got[n - 1] != h]
    # Everything but the stop of the last run, written after its last send.
    unsent = [e["action"] for e in entries[len(once) :]]
    if once != hashes[: len(once)] or unsent not in ([], ["audit_export_stopped"]):
        return f"received {len(once)} entries in an order or with a gap the log does not have"
    if len(got) - len(once) > 1:
        return f"{len(got) - len(once)} entries sent twice"
    problem = check_audit_chain(log, audit_cli._mac_key(case.store, case.env))
    return f"the audit chain does not verify: {problem}" if problem else None


@pytest.mark.parametrize("when", ["before", "after", "fails", "killed"])
def test_the_audit_export_stopped_at_any_step_leaves_no_gap(
    when, tmp_path, monkeypatch
):
    import shutil as _shutil

    case = _export_case(tmp_path / "uncut", monkeypatch)
    steps = _ExportSteps(monkeypatch, case.sink)
    assert _export_run(case) == 0
    made = list(steps.made)
    steps.off(monkeypatch)
    _shutil.rmtree(case.short, ignore_errors=True)
    assert {"_chunk", "_checked", "send", "fsync", "replace"} <= set(made)
    failures = []
    for index, name in enumerate(made):
        root = tmp_path / f"{index}-{when}"
        case = _export_case(root, monkeypatch)
        try:
            if when == "killed":
                pid = os.fork()
                if pid == 0:
                    try:
                        _ExportSteps(monkeypatch, case.sink, index, "killed")
                        _export_run(case)
                    except BaseException:  # noqa: BLE001 - the child only reports how it ended
                        os._exit(1)
                    os._exit(0)
                _, status = os.waitpid(pid, 0)
                if os.WEXITSTATUS(status) != _KILLED:
                    failures.append(f"killed at step {index} ({name}): not reached")
            else:
                steps = _ExportSteps(monkeypatch, case.sink, index, when)
                try:
                    _export_run(case)
                except _Stopped:
                    pass
                finally:
                    steps.off(monkeypatch)
            if _export_run(case) != 0:
                failures.append(f"{when} at step {index} ({name}): the next run failed")
            why = _export_complete(case)
            if why is not None:
                failures.append(f"{when} at step {index} ({name}): {why}")
        finally:
            _shutil.rmtree(case.short, ignore_errors=True)
        if not failures:
            _shutil.rmtree(root)
    assert not failures, "\n".join(failures)


# -- the gateway's meter stopped, failed and killed at each step -----------------------------
#
# The meter replaces its file and the proxy then appends an audit entry for
# each reservation and each settling (the file first). Each durable step of
# a run that reserves, settles and gives back is stopped before and after,
# made to fail, and killed. A start after it must find a file it can read,
# agreeing with the audit log (never behind it), whose tokens are no fewer
# than the requests that returned from the meter hold (each at its charge
# when it was settled and at its reservation until then) and no more than the
# requests started could have held, and it must go on to admit a request.

METER_OPS = (
    (100, 40),
    (200, None),
    (30, 30),
    (70, 5),
)  # (reserved, charged or in flight)
METER_GRANT = {"agent": {"max_tokens": 1000}, "model": {}}


def _meter_case(root: Path, monkeypatch):
    store = root / "data" / "sovereign"
    store.mkdir(parents=True, mode=0o700)
    case = _Case(root, {"NGARI_DATA_DIR": str(root / "data")}, records=0)
    case.progress = os.open(
        root / "progress", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
    )
    return case


def _meter_run(case) -> None:
    from core.kernel.gateway.meter import Meter, MeterError, Refused

    log = case.store / "audit" / "sovereign_audit.log"
    try:
        meter = Meter(case.store)
    except MeterError:
        return  # a start that cannot make its directory is refused

    try:

        def note(text: str) -> None:
            os.write(case.progress, text.encode() + b"\n")

        for number, (amount, charged) in enumerate(METER_OPS):
            note(f"start {number}")
            try:
                held, fields = meter.reserve("CEO", "m", METER_GRANT, amount)
            except Refused:
                continue
            note(f"reserved {number}")
            try:
                append_audit(
                    log, "gateway_request", "agent:CEO", "CEO",
                    {"id": f"{number:016x}", "model": "m", **fields},
                )  # fmt: skip
            except OSError:
                meter.release(held)
                note(f"released {number}")
                continue
            if charged is None:
                continue
            ended = meter.settle(held, charged)
            note(f"settled {number} {ended['charged']}")
            try:
                append_audit(
                    log, "gateway_call", "agent:CEO", "CEO", {"id": f"{number:016x}", **ended}
                )  # fmt: skip
            except OSError:
                pass
    finally:
        meter.close()


def _meter_bounds(case) -> tuple[int, int]:
    """(the least, the most) tokens the file may hold after the run stopped
    where it did, from what the run noted."""
    noted: dict[int, dict[str, list[str]]] = {}
    for line in (case.root / "progress").read_text().splitlines():
        kind, number, *rest = line.split()
        noted.setdefault(int(number), {})[kind] = rest
    lower = upper = 0
    for number, (amount, charged) in enumerate(METER_OPS):
        words = noted.get(number, {})
        if "start" not in words:
            continue
        upper += max(amount, charged or 0)
        if "released" in words:
            continue
        if "reserved" in words:
            # A settling may have lowered the count to its charge, also when
            # the step that stopped it came after its file was replaced.
            lower += amount if charged is None else min(amount, charged)
    return lower, upper


def _meter_after(case) -> str | None:
    """None when the meter starts on what the run left, agrees with the log,
    holds tokens within the bounds and admits one more request."""
    from core.kernel.data_plane import check_audit_chain
    from core.kernel.gateway.meter import Meter, MeterError

    try:
        meter = Meter(case.store)
    except MeterError as exc:
        return f"the meter does not start: {exc.reason}"
    # A settling whose file was replaced and whose call entry was never
    # written leaves the file below the log: it is kept at the log's counts.
    # A stop between the first reservations' file writes and their entries
    # leaves a file for a log with no meter entry: it is kept and recorded.
    log = case.store / "audit" / "sovereign_audit.log"
    no_request = not log.exists() or "gateway_request" not in log.read_text()
    allowed = (None, "ahead", "not in the log") if no_request else (None, "ahead")
    if meter.replayed not in allowed:
        return f"the file does not agree with the audit log: {meter.replayed}"
    lower, upper = _meter_bounds(case)
    held = meter.usage().get("CEO", {}).get("tokens", 0)
    if not lower <= held <= upper:
        return f"the file holds {held} tokens, not from {lower} to {upper}"
    if log.exists():
        problem = check_audit_chain(log, None)
        if problem:
            return f"the audit chain does not verify: {problem}"
    try:
        _, fields = meter.reserve("CEO", "m", METER_GRANT, 1)
        append_audit(
            log, "gateway_request", "agent:CEO", "CEO",
            {"id": "f" * 16, "model": "m", **fields},
        )  # fmt: skip
    except Exception as exc:  # noqa: BLE001 - reported as the failure
        return f"the meter does not admit a request: {type(exc).__name__}"
    meter.close()
    last = Meter(case.store)
    admitted = last.usage()["CEO"]["tokens"]
    last.close()
    if admitted != held + 1:
        return "the request admitted after the stop is not on disk"
    leftovers = [p.name for p in (case.store / "gateway").glob(".usage.json.*.tmp")]
    return f"temporary files are left: {leftovers}" if leftovers else None


@pytest.mark.parametrize("when", ["before", "after", "fails", "killed"])
def test_the_meter_stopped_at_any_step_never_counts_less_than_it_admitted(
    when, tmp_path, monkeypatch
):
    case = _meter_case(tmp_path / "uncut", monkeypatch)
    steps = _Steps(monkeypatch)
    _meter_run(case)
    made = list(steps.made)
    steps.off(monkeypatch)
    # Four reservations and the two settlings that change the count.
    assert made.count("replace") == 6 and "fsync" in made
    assert _meter_after(case) is None
    failures = []
    for index, name in enumerate(made):
        case = _meter_case(tmp_path / f"{index}-{when}", monkeypatch)
        if when == "killed":
            pid = os.fork()
            if pid == 0:
                try:
                    _Steps(monkeypatch, index, "killed")
                    _meter_run(case)
                except BaseException:  # noqa: BLE001 - the child only reports how it ended
                    os._exit(1)
                os._exit(0)
            _, status = os.waitpid(pid, 0)
            if os.WEXITSTATUS(status) != _KILLED:
                failures.append(f"killed at step {index} ({name}): not reached")
        else:
            steps = _Steps(monkeypatch, index, when)
            try:
                _meter_run(case)
            except _Stopped:
                pass
            finally:
                steps.off(monkeypatch)
        why = _meter_after(case)
        if why is not None:
            failures.append(f"{when} at step {index} ({name}): {why}")
        os.close(case.progress)
    assert not failures, "\n".join(failures)
