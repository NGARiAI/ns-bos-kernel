"""ns-bos keys: manage the store's keys, operator certificates and roles.

`keys status` reads the key store without loading a key. `keys migrate` seals
an existing plaintext master.key into the TPM: it seals that key, unseals it,
compares, trial-decrypts stored data, and stops. It never deletes or rewrites
master.key; removing the plaintext copy is the operator's decision. `keys
migrate --keystore` turns a sealed master key into a keystore, proved before
it is put in place and never without a recovery bundle. `keys
export-recovery` and `keys restore` keep or use a passphrase-wrapped recovery
copy of the keys. No command opens the store through a SovereignDataPlane.
"""

import argparse
import base64
import contextlib
import fcntl
import getpass
import hmac
import json
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization

from . import (
    COMPLETED,
    GENESIS_HASH,
    KEYSTORE_ACCEPTED,
    KEYSTORE_CHANGE,
    ReplacedAuditKey,
    _last_entry,
    _parse_entry,
    _replace_file,
    _vouching_record,
    append_audit,
    audit_key,
    card_checks,
    entry_mac_checks,
    fips,
    keystore,
    keystore_record_problem,
    last_audit_entry,
    node_id,
    record_cipher,
    recovery,
)
from . import console_settings as cs
from . import passphrase as passphrases
from . import pinning as pinning_records
from .keys import (
    KEYSTORE_NAME,
    PROVIDER_ENV,
    SEALED_NAME,
    KeyProviderError,
    WorkingKeys,
    _sync_directory,
    keys_of_master,
    make_private_dir,
    provider_from_env,
    publish_new_file,
    validate_key,
)
from .operator_auth import (
    AUTH_ENV,
    CARD_CHECK,
    IDLE_ENV,
    OBJECT_ID_ENV,
    PROOF_ENROLMENT,
    PROOF_KIND,
    TOKEN_ENV,
    CardAuthenticator,
    OperatorAuthError,
    _check_key,
    _check_validity,
    identity_bytes,
    idle_days,
    last_seen,
    load_identities,
    load_pinned,
    name_problem,
    subject,
    user_id_problem,
)
from .record_cipher import RecordCipher
from .redact import redact_values
from .roles import (
    authorize,
    load_roles,
    parse_roles,
    roles_bytes,
    roles_lock,
    roles_path,
    write_roles,
)
from .tpm import (
    FIRST_NAME,
    KEK_NAME,
    LOCK_NAME,
    PASSPHRASE_SALT_NAME,
    PCRS_ENV,
    TPMKeyProvider,
    missing_pcr_bank,
    parse_pcrs,
)


def describe_os_error(exc: OSError) -> str:
    """One line for a file a command could not use."""
    where = f"{exc.filename}: " if exc.filename else ""
    line = f"{where}{exc.strerror or exc}"
    if isinstance(exc, PermissionError):
        line += "; run this as the user that owns the data directory"
    return line


def sovereign_dir(environ: Mapping[str, str], data_dir: str | None = None) -> Path:
    base = (
        data_dir
        or environ.get("NGARI_DATA_DIR")
        or str(Path.home() / ".ngari" / "kernel")
    )
    return Path(base) / "sovereign"


def _mode(path: Path) -> str | None:
    try:
        return oct(path.stat().st_mode & 0o777)
    except OSError:
        return None


def _sealed_pcrs(sealed: Path) -> str | None:
    try:
        value = json.loads(sealed.read_bytes()).get("pcrs")
    except (OSError, ValueError, AttributeError, RecursionError):
        return None
    return value if isinstance(value, str) else None


def _keystore_facts(path: Path) -> dict | None:
    """What the keystore file says of itself, read without its
    key-encryption key and so not proven; None when it is not a keystore."""
    try:
        with open(path, "rb") as f:
            return keystore.summary(f.read(keystore.MAX_BYTES + 1))
    except (OSError, KeyProviderError):
        return None


def _bundle_facts(store: Path, contents: dict | None) -> dict | None:
    """Whether the last recovery bundle the audit log shows was written for
    the keystore file in place. Read from the log as it is, not proven: no
    key is loaded to check the entry's MAC."""
    if contents is None:
        return None
    entry = last_audit_entry(
        store / "audit" / "sovereign_audit.log",
        b'"recovery_exported"',
        lambda e: (
            e.get("action") == "recovery_exported"
            and isinstance(e.get("details"), dict)
            and "keystore" in e["details"]
        ),
    )
    exported = entry["details"]["keystore"] if entry else None
    return {
        "last_export_of_keystore": exported,
        "holds_this_keystore": exported == contents["sha256"],
    }


def status(store: Path, environ: Mapping[str, str]) -> dict:
    """Facts read from disk. No key is loaded and the TPM is not used."""
    keys_dir = store / "keys"
    plain = keys_dir / "master.key"
    sealed = keys_dir / "master.key.sealed"
    kek = keys_dir / KEK_NAME
    stored = keys_dir / keystore.FILE_NAME
    enc = sorted((store / "encrypted").glob("*.enc"))
    contents = _keystore_facts(stored) if stored.exists() else None
    return {
        "data_directory": str(store),
        "selected_provider": (environ.get(PROVIDER_ENV) or "file").strip().lower(),
        "master_key": {"present": plain.exists(), "mode": _mode(plain)},
        "sealed_key": {
            "present": sealed.exists(),
            "mode": _mode(sealed),
            "pcrs": _sealed_pcrs(sealed),
        },
        "keystore": {
            "present": stored.exists(),
            "mode": _mode(stored),
            "contents": contents,
            "recovery_bundle": _bundle_facts(store, contents),
            "sealed_kek": {
                "present": kek.exists(),
                "mode": _mode(kek),
                "pcrs": _sealed_pcrs(kek),
            },
        },
        "encrypted_files": len(enc),
        "fips": fips.probe(environ),
    }


class MigrationError(Exception):
    pass


def migrate(store: Path, environ: Mapping[str, str], actor: str = "local") -> list[str]:
    """Seal master.key into the TPM. Returns report lines; raises
    MigrationError with nothing changed except a blob this run removed."""
    keys_dir = store / "keys"
    plain = keys_dir / "master.key"
    if not plain.exists():
        raise MigrationError(f"no plaintext key at {plain}; nothing to migrate")
    try:
        key = validate_key(plain.read_bytes())
        provider = TPMKeyProvider.from_env(keys_dir, environ)
    except (OSError, KeyProviderError) as exc:
        raise MigrationError(f"cannot read {plain}: {exc}") from None

    try:
        opened = _master_opens(store, key)
    except _NoneOpened as none:
        raise MigrationError(
            f"{plain} does not decrypt {none}. Refusing to seal a key that does "
            "not open the stored data."
        ) from None

    try:
        in_effect, created = provider.seal(key)
    except KeyProviderError as exc:
        raise MigrationError(f"sealing failed: {exc}") from None
    published = provider.sealed_file.read_bytes() if created else None

    try:
        if not hmac.compare_digest(in_effect, key):
            raise MigrationError(
                f"{provider.sealed_file} already holds a different key than {plain}. "
                "Nothing was changed. Find out which key the data needs first."
            )
        unsealed = TPMKeyProvider.from_env(keys_dir, environ).unseal()
        # Equal to a key that already decrypted the trial file, so no second
        # trial decrypt is needed.
        if not hmac.compare_digest(unsealed, key):
            raise MigrationError("the sealed key did not unseal to master.key")
    except (MigrationError, KeyProviderError) as exc:
        if created and provider.sealed_file.read_bytes() == published:
            provider.sealed_file.unlink()
        if isinstance(exc, MigrationError):
            raise
        raise MigrationError(f"verification failed: {exc}") from None

    checked = f"decrypts {opened}" if opened else "no encrypted files to test"
    state = "sealed" if created else "was already sealed"
    if created:  # a second run that finds the key sealed changes nothing
        _record(
            store,
            audit_key(key),
            "key_migrated",
            actor,
            "tpm2",
            {"tcti": provider.tcti},
        )
    return [
        (
            f"master.key {state} into the TPM at {provider.sealed_file} "
            f"(TCTI {provider.tcti}); unseal matches; {checked}."
        ),
        f"{plain} is unchanged. Start the kernel with {PROVIDER_ENV}=tpm2.",
        (
            "The compliance report shows the tpm2 provider as not ok while the "
            "plaintext copy exists. A sealed key is lost with this TPM: run "
            "`keys export-recovery` and store the bundle off this machine before "
            "removing master.key."
        ),
    ]


class _NoneOpened(Exception):
    """A master key opens none of the stored records; text names how many."""


def _master_opens(store: Path, key: bytes) -> str | None:
    """The name of a stored record this master key decrypts, or None when
    nothing is stored. Any one record will do, so that a record that is
    damaged, or that no key opens, does not stop a command. _NoneOpened,
    naming how many records there are, when the key opens none."""
    paths = sorted((store / "encrypted").glob("*.enc"))
    if not paths:
        return None
    fernet = Fernet(key)
    for path in paths:
        try:
            fernet.decrypt(path.read_bytes())
        except (InvalidToken, OSError):
            continue
        return path.name
    if len(paths) == 1:
        raise _NoneOpened(f"{paths[0].name}, the one stored record")
    raise _NoneOpened(f"any of the {len(paths)} stored records ({paths[0].name} first)")


def current_key(store: Path, environ: Mapping[str, str]) -> bytes:
    """The key the store runs on: the sealed one, else master.key. It must
    decrypt a stored file when there is one."""
    return _current_key(store, environ)[0]


def _holder(store: Path, environ: Mapping[str, str]):
    """The provider that holds the store's keystore: the passphrase
    provider when it is the one selected, else the tpm2 provider."""
    selected = (environ.get(PROVIDER_ENV) or "").strip().lower()
    if selected == passphrases.NAME:
        return passphrases.PassphraseKeyProvider.from_env(store / "keys", environ)
    return TPMKeyProvider.from_env(store / "keys", environ)


def current_keys(store: Path, environ: Mapping[str, str]) -> WorkingKeys:
    """The keys the store works with, for a command that reads or writes
    what the kernel does."""
    provider = _holder(store, environ)
    if not provider.has_keystore():
        return keys_of_master(current_key(store, environ))
    keys = provider.working_keys(may_create=False)
    _opens_a_record(store, keys.records, "the keystore holds no records key that")
    return keys


def _current_key(store: Path, environ: Mapping[str, str]) -> tuple[bytes, str | None]:
    """The key, and a note when it had to come from master.key because the
    sealed file cannot be unsealed on this TPM (a replaced board, a reset TPM).
    master.key is used then only if it decrypts a stored file: that is the
    proof it is the key the data needs."""
    keys_dir = store / "keys"
    plain = keys_dir / "master.key"
    provider = TPMKeyProvider.from_env(keys_dir, environ)
    note = None
    if provider.sealed_file.exists():
        try:
            key = provider.unseal()
        except KeyProviderError as exc:
            if not plain.exists():
                raise
            candidate = validate_key(plain.read_bytes())
            try:
                opened = _master_opens(store, candidate)
            except _NoneOpened:
                raise exc from None
            if opened is None:
                raise
            key, note = (
                candidate,
                (
                    f"{provider.sealed_file} cannot be unsealed on this TPM, so the key "
                    f"is master.key, which decrypts {opened}."
                ),
            )
        else:
            if plain.exists() and not hmac.compare_digest(
                validate_key(plain.read_bytes()), key
            ):
                raise MigrationError(
                    f"{plain} and {provider.sealed_file} hold different keys. "
                    "Find out which key the data needs first."
                )
    elif plain.exists():
        key = validate_key(plain.read_bytes())
    else:
        raise MigrationError(f"no master key in {keys_dir}")
    try:
        _master_opens(store, key)
    except _NoneOpened as none:
        raise MigrationError(f"the master key does not decrypt {none}") from None
    return key, note


def _opens_a_record(store: Path, records: Sequence[bytes], what: str) -> str | None:
    """The name of a stored record one of these records keys decrypts, or
    None when nothing is stored. What proves keys are a store's own is
    that they open its data: any one record will do, so a record that is
    damaged, or that no key opens, does not stop a command. MigrationError
    when records are stored and these keys open none of them."""
    paths = sorted((store / "encrypted").glob("*.enc"))
    if not paths:
        return None
    cipher = RecordCipher(records)
    for path in paths:
        try:
            cipher.decrypt(_record_name(path), path.read_bytes())
        except (InvalidToken, ValueError, OSError):
            # ValueError: a name that is not UTF-8, which no key opens.
            continue
        return path.name
    raise MigrationError(
        f"{what} decrypts any of the {len(paths)} stored "
        f"record{'s' if len(paths) != 1 else ''} ({paths[0].name} first). "
        "Nothing was changed."
    )


def _record_name(path: Path) -> str:
    """The name a stored record was written under: its file's, without
    the suffix. An AES-256-GCM record opens under that name only."""
    return path.name.removesuffix(".enc")


@contextlib.contextmanager
def _keys_lock(store: Path):
    """One command at a time changes the files in the keys directory. The
    lock goes with the process: a command that is cut short leaves none."""
    keys_dir = store / "keys"
    make_private_dir(keys_dir)
    fd = os.open(keys_dir / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MigrationError(
                "another key command is running on this store; nothing was changed"
            ) from None
        yield
    finally:
        os.close(fd)


def _kept_as(path: Path, kind: str) -> Path:
    """Rename path to a name of its own beside it, never over another file,
    and return that name. Nothing is deleted."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(100):
        target = path.with_name(f"{path.name}.{kind}-{stamp}" + (f".{n}" if n else ""))
        if not os.path.lexists(target):
            os.rename(path, target)
            _sync_directory(path.parent)
            return target
    raise MigrationError(f"cannot find a free name to keep {path} under")


def _last_mac_problem(store: Path, mac_key: bytes) -> str | None:
    """None when the last audit entry that carries a MAC checks under
    mac_key, or when no entry carries one."""
    entry = last_audit_entry(
        store / "audit" / "sovereign_audit.log", b'"mac"', lambda e: "mac" in e
    )
    if entry is None or entry_mac_checks(mac_key, entry):
        return None
    return "the last keyed audit entry does not check under the store's audit key"


# What in the keys directory shows that the store has a key: a store with none
# of these, and no keyed line in its log, has never been started.
KEY_FILES = (
    "master.key",
    SEALED_NAME,
    KEYSTORE_NAME,
    FIRST_NAME,
    KEK_NAME,
    PASSPHRASE_SALT_NAME,
)


class CommandKeyError(MigrationError):
    """The audit key a command writes under cannot be used. reason is the
    word an operator_pin_refused entry records."""

    def __init__(self, why: str, reason: str):
        super().__init__(f"{why} Nothing was changed.")
        self.why = why
        self.reason = reason


_UNKNOWN = object()


class _EntryFailed(Exception):
    """The audit entry of a change could not be written; why says why."""

    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


class EntryNotWritten(KeyProviderError):
    """The entry of a change that is made could not be written because the
    audit key could not be loaded again."""


def _store_has_a_key(store: Path) -> bool:
    """Whether the store holds a key file, or its log a line with a MAC."""
    keys_dir = store / "keys"
    for name in KEY_FILES:
        try:
            os.lstat(keys_dir / name)
        except FileNotFoundError:
            continue
        except OSError:
            return True  # what cannot be looked at is taken to be a key
        return True
    log = store / "audit" / "sovereign_audit.log"
    return last_audit_entry(log, b'"mac"', lambda e: "mac" in e) is not None


def command_key(store: Path, environ: Mapping[str, str]) -> bytes | None:
    """The audit key a command writes its entries under, loaded the way
    `audit verify` loads it and never created. None only for a store that
    holds no key and no keyed line (a first operator pinned before the first
    start), whose entries are written without one. CommandKeyError when the
    store has a key that cannot be loaded, or one that does not check the
    log's last keyed entry (the provider in this shell is not the store's)."""
    if not _store_has_a_key(store):
        return None
    try:
        key = (
            provider_from_env(store / "keys", environ)
            .working_keys(may_create=False)
            .audit
        )
    except KeyProviderError as exc:
        raise CommandKeyError(
            f"the audit key cannot be loaded ({exc}). Set {PROVIDER_ENV} (and "
            "NGARI_PASSPHRASE_FILE for a passphrase store) as the kernel has "
            "them.",
            "audit key",
        ) from None
    except OSError as exc:
        raise CommandKeyError(
            f"the audit key cannot be loaded ({describe_os_error(exc)}).",
            "audit key",
        ) from None
    problem = _last_mac_problem(store, key)
    if problem:
        raise CommandKeyError(
            f"{problem}: either {PROVIDER_ENV} in this shell is not the one the "
            "store uses, or the log's last keyed entry is damaged or forged "
            "(run audit verify).",
            "other audit key",
        )
    return key


class CommandEntries:
    """The audit entries one command writes, under the audit key it loaded
    before it asked for anything. A key replaced since it was loaded (the
    running kernel rotated it) is loaded again once and the entry written
    again; a second replacement is raised."""

    def __init__(self, store: Path, environ: Mapping[str, str], key):
        self.store = store
        self.environ = environ
        self.key = key

    @classmethod
    def load(cls, store: Path, environ: Mapping[str, str]) -> "CommandEntries":
        return cls(store, environ, command_key(store, environ))

    _attempt = None

    def _reload(self) -> None:
        try:
            self.key = command_key(self.store, self.environ)
        except CommandKeyError as exc:
            raise EntryNotWritten(
                f"{exc.why.rstrip('.')} (loaded again after it was replaced)"
            ) from None

    def _log(self) -> Path:
        return self.store / "audit" / "sovereign_audit.log"

    def _tail(self):
        """The hash of the log's last entry (the genesis hash for a log with
        none), read from the end, and _UNKNOWN when the log cannot be read."""
        try:
            with open(self._log(), "rb") as f:
                fcntl.flock(f, fcntl.LOCK_SH)
                return _last_entry(f)[1]
        except FileNotFoundError:
            return GENESIS_HASH
        except OSError:
            return _UNKNOWN

    def _since(self, before: str) -> list[dict] | None:
        """The entries after the one whose hash is before, oldest first,
        read from the end of the log; None when no entry has that hash."""
        with open(self._log(), "rb") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            size = f.seek(0, os.SEEK_END)
            window = 4096
            while True:
                start = max(0, size - window)
                f.seek(start)
                lines = f.read(size - start).split(b"\n")
                found, reached = [], False
                # A window that does not start the file may cut its first line.
                for part in reversed(lines[1:] if start else lines):
                    entry = _parse_entry(part) if part.strip() else None
                    if entry is None:
                        continue
                    if entry["hash"] == before:
                        reached = True
                        break
                    found.append(entry)
                if reached or (start == 0 and before == GENESIS_HASH):
                    return found[::-1]
                if start == 0:
                    return None
                window *= 2

    def begin(self) -> None:
        """Forget the last append: a command that reuses these entries asks
        about its own."""
        self._attempt = None

    def _write(self, action: str, actor: str, resource: str, details: dict) -> None:
        self._attempt = (self._tail(), action, actor, resource, redact_values(details))
        append_audit(self._log(), action, actor, resource, details, self.key)

    def append(self, action: str, actor: str, resource: str, details: dict) -> None:
        if self.key is None:
            self._reload()  # a kernel may have started and made the key
        try:
            self._write(action, actor, resource, details)
        except ReplacedAuditKey:
            self._reload()
            self._write(action, actor, resource, details)

    def wrote(self) -> bool | None:
        """Whether the last append left its entry in the log, even though it
        raised: False when it did not, None when that cannot be told. An
        append can fail after the line is written (the sync of the file or
        its directory)."""
        if self._attempt is None:
            return False
        before, action, actor, resource, details = self._attempt
        if before is _UNKNOWN:
            return None
        try:
            tail = self._tail()
            if tail is _UNKNOWN:
                return None
            if tail == before:
                return False
            later = self._since(before)
        except OSError:
            return None
        if later is None:
            return None
        return any(
            (e.get("action"), e.get("actor"), e.get("resource"), e.get("details"))
            == (action, actor, resource, details)
            for e in later
        )


def _entry_failure(exc: Exception) -> str:
    """One line for an audit entry that could not be written."""
    return describe_os_error(exc) if isinstance(exc, OSError) else str(exc)


def _append_or_fail(entries: "CommandEntries", *entry) -> None:
    """entries.append, with the failures that mean the entry is not there as
    one error."""
    try:
        entries.append(*entry)
    except (OSError, KeyProviderError) as exc:
        raise _EntryFailed(_entry_failure(exc)) from None


def _why(exc: Exception) -> str:
    if isinstance(exc, _EntryFailed):
        return exc.why
    return _entry_failure(exc)


def _maybe_written(what: str, exc: Exception) -> MigrationError:
    """The error for a change that stands because its audit entry may be in
    the log although the append failed."""
    return MigrationError(
        f"{what}, and its audit entry may be in the log ({_why(exc)}) but not "
        "durable: run audit verify, and do not run the command again before "
        "it passes."
    )


def load_command_entries(
    store: Path,
    environ: Mapping[str, str],
    user: str | None = None,
    fingerprint: str | None = None,
) -> CommandEntries:
    """The command's entries under the loaded audit key. When the key cannot
    be used and a user and fingerprint are given, the refusal is recorded
    (keyless, as every refusal is) before the error is raised."""
    try:
        return CommandEntries.load(store, environ)
    except CommandKeyError as exc:
        if user is not None and fingerprint is not None:
            _record_refusal(store, exc.reason, user, fingerprint)
        raise


def _record_first(
    store: Path,
    mac_key: bytes,
    action: str,
    actor: str,
    resource: str,
    details: dict,
    older_key_ok: bool = False,
) -> None:
    """A keyed audit entry written before the change it announces. When it
    cannot be written the change is not made."""
    try:
        append_audit(
            store / "audit" / "sovereign_audit.log", action, actor, resource, details,
            mac_key, older_key_ok=older_key_ok,
        )  # fmt: skip
    except OSError as exc:
        raise MigrationError(
            f"the audit entry could not be written ({describe_os_error(exc)})"
        ) from None


NOT_SYNCED = (
    "the keystore is in place, and the step after it failed ({}): the "
    "directory may not be on disk yet, so a power loss before the next sync "
    "can bring back the earlier keystore, which the next start takes and "
    "records."
)


def _landed(provider, data: bytes, exc: BaseException) -> str | None:
    """A note for the report when the keystore data is in place although
    the step that put it there raised; None when it is not in place."""
    if not provider.holds(data):
        return None
    reason = describe_os_error(exc) if isinstance(exc, OSError) else str(exc)
    return NOT_SYNCED.format(reason.rstrip("."))


def _same_keys(a: WorkingKeys, b: WorkingKeys) -> bool:
    """Byte for byte, in constant time for each key."""
    return (
        len(a.records) == len(b.records)
        and all(
            hmac.compare_digest(x, y) for x, y in zip(a.records, b.records, strict=True)
        )
        and hmac.compare_digest(a.audit, b.audit)
        and hmac.compare_digest(a.state, b.state)
        and a.state_id == b.state_id
    )


def migrate_keystore(
    store: Path,
    environ: Mapping[str, str],
    bundle_out: Path,
    passphrase: bytes,
    actor: str = "local",
) -> list[str]:
    """Turn a store that runs on a sealed master key into one with a
    keystore. No record, audit entry or state file is rewritten: the master
    key becomes the records key, and the audit and state keys it derived
    become keys of their own.

    Nothing in the store changes until every step is proved. A recovery
    bundle of the new key-encryption key is written and read back first.
    Then the key-encryption key is sealed, unsealed again from its file,
    the keystore is opened with it, each key is compared byte for byte with
    the one in use, a stored record is decrypted and the last keyed audit
    entry is checked. Only then is the keystore put in place, in one step:
    a run cut short before it leaves the store as it was, and one cut short
    after it leaves a store that starts on the keystore. The sealed master
    key is renamed and kept."""
    recovery.check_passphrase(passphrase)
    keys_dir = store / "keys"
    holder = _holder(store, environ)
    if isinstance(holder, passphrases.PassphraseKeyProvider):
        return _migrate_to_passphrase(store, holder, bundle_out, passphrase, actor)
    provider = TPMKeyProvider.from_env(keys_dir, environ)
    with _keys_lock(store):
        if provider.has_keystore():
            return _migrated_already(provider)
        if not provider.sealed_file.exists():
            if provider.plain_file.exists():
                raise MigrationError(
                    f"{provider.plain_file} is not sealed yet. Seal it with `keys "
                    "migrate` first, then run this again."
                )
            raise MigrationError(
                f"no sealed master key at {provider.sealed_file}; nothing to migrate"
            )
        master = provider.unseal()
        if provider.plain_file.exists() and not hmac.compare_digest(
            validate_key(provider.plain_file.read_bytes()), master
        ):
            raise MigrationError(
                f"{provider.plain_file} and {provider.sealed_file} hold different "
                "keys. Find out which key the data needs first. Nothing was changed."
            )
        expected = keys_of_master(master)
        _opens_a_record(
            store, expected.records, "the sealed master key is not a key that"
        )
        problem = _last_mac_problem(store, expected.audit)
        if problem:
            raise MigrationError(f"{problem}. Nothing was changed.")
        exists = (
            f"{bundle_out} already exists; it was not overwritten. Nothing was changed."
        )
        kek = keystore.new_kek()
        data = keystore.dump(keystore.from_master(master), kek)
        bundle = recovery.wrap_keystore(kek, data, passphrase)
        try:
            written = publish_new_file(bundle_out, bundle)
        except OSError as exc:
            raise MigrationError(
                f"cannot write {bundle_out}: {exc.strerror}. Nothing was changed."
            ) from None
        if not written:
            raise MigrationError(exists)
        holder = provider.kek_holder()
        published = None
        landed = None
        try:
            if recovery.unwrap_keystore(bundle_out.read_bytes(), passphrase) != (
                kek,
                data,
            ):
                raise MigrationError("the bundle did not read back as it was written")
            if holder.sealed_file.exists():
                # Left by a run that was cut short: no keystore uses it.
                _kept_as(holder.sealed_file, "unused")
            sealed = base64.urlsafe_b64encode(kek)
            in_effect, sealed_here = holder.seal(sealed, provider.pcrs())
            if not sealed_here or not hmac.compare_digest(in_effect, sealed):
                raise MigrationError("another process sealed a key meanwhile")
            published = holder.sealed_file.read_bytes()
            # The proof, from what is on disk and in the TPM now.
            fresh = TPMKeyProvider.from_env(keys_dir, environ)
            proved = keystore.working_keys(keystore.load(data, fresh.unseal_kek()))
            if not _same_keys(proved, expected):
                raise MigrationError(
                    "the keystore's keys are not the keys the store runs on"
                )
            checked = _opens_a_record(
                store, proved.records, "the keystore's records key is not a key that"
            )
            problem = _last_mac_problem(store, proved.audit)
            if problem:
                raise MigrationError(problem)
            digest = keystore.digest(data)
            # Both under the audit key as the store has it now, which names
            # no key: until the keystore is in place this is a store with
            # one master key, and it stays one if the next step fails.
            _record_first(
                store, expected.audit, "recovery_exported", actor, str(bundle_out),
                {"format": recovery.KEYSTORE_VERSION, "keystore": digest},
            )  # fmt: skip
            _record_first(
                store, expected.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                {"sha256": digest, "previous": None, "serial": 1, "reason": "migrated"},
            )  # fmt: skip
            if not publish_new_file(provider.keystore_file, data):
                raise MigrationError("another process wrote a keystore meanwhile")
        except (MigrationError, KeyProviderError, OSError) as exc:
            landed = _landed(provider, data, exc)
            if landed is None:
                # The store is as it was. The sealed key-encryption key this
                # run made protects nothing and goes; the bundle is the
                # operator's file.
                if (
                    published is not None
                    and not provider.has_keystore()
                    and holder.sealed_file.read_bytes() == published
                ):
                    holder.sealed_file.unlink()
                text = describe_os_error(exc) if isinstance(exc, OSError) else str(exc)
                raise MigrationError(
                    f"{text.rstrip('.')}. Nothing in the store was changed. "
                    f"{bundle_out} holds a key no store uses: delete it."
                ) from None
        kept = _kept_as(provider.sealed_file, "migrated")
    lines = [
        *([landed] if landed else []),
        (
            f"recovery bundle written to {bundle_out} (mode 0600); it opens with "
            "the passphrase."
        ),
        (
            f"keystore written to {provider.keystore_file}: records, state and "
            "audit keys, wrapped under a new key-encryption key sealed into the "
            f"TPM at {holder.sealed_file} (TCTI {provider.tcti})."
        ),
        (
            "proved before it was put in place: the key-encryption key unseals, "
            "every key unwraps and is the key the store ran on, "
            + (f"{checked} decrypts" if checked else "no encrypted files to test")
            + ", the last keyed audit entry checks."
        ),
        f"the sealed master key is kept as {kept}. No stored file was rewritten.",
        (
            "Move the bundle off this machine and keep the passphrase apart from "
            "it. Anyone with both can read every encrypted file."
        ),
    ]
    if provider.plain_file.exists():
        lines.append(
            f"{provider.plain_file} is still there: the compliance report shows the "
            "provider as not ok while a plaintext copy exists."
        )
    return lines


def _migrate_to_passphrase(
    store: Path,
    provider: "passphrases.PassphraseKeyProvider",
    bundle_out: Path,
    bundle_passphrase: bytes,
    actor: str,
) -> list[str]:
    """Turn a store that runs on a plaintext master.key into one with a
    keystore under a passphrase. As with a sealed master key, the master
    key becomes the records key and the audit and state keys it derived
    become keys of their own, so no stored file is rewritten; a recovery
    bundle is written and read back first; and the keystore is opened with
    the key the passphrase gives, derived afresh, and compared key for key
    before it is put in place, in one step.

    master.key is not removed: that is the operator's to do, and until it
    is done the passphrase protects nothing, which the lines returned say."""
    plain = provider.plain_file
    sealed = provider.keys_dir / "master.key.sealed"
    with _keys_lock(store):
        if provider.has_keystore():
            opened = provider.open_keystore()
            return [
                (
                    f"{provider.keystore_file} is in place (serial {opened.serial}) "
                    "and opens. Nothing to migrate."
                )
            ]
        if sealed.exists():
            raise MigrationError(
                f"{sealed} is there: this store's key is sealed in a TPM, and it "
                f"is moved to a keystore with {PROVIDER_ENV}=tpm2. Nothing was "
                "changed."
            )
        if not plain.exists():
            raise MigrationError(f"no master key at {plain}; nothing to migrate")
        try:
            master = validate_key(plain.read_bytes())
        except OSError as exc:
            raise MigrationError(f"cannot read {plain}: {exc.strerror}") from None
        expected = keys_of_master(master)
        _opens_a_record(store, expected.records, "master.key is not a key that")
        problem = _last_mac_problem(store, expected.audit)
        if problem:
            raise MigrationError(f"{problem}. Nothing was changed.")
        given = provider.passphrase(new=True)
        params, salt, iterations = passphrases.new_params()
        data = keystore.dump(
            keystore.from_master(master), passphrases.derive(given, salt, iterations)
        )
        kek = passphrases.derive(given, salt, iterations)
        bundle = recovery.wrap_keystore(kek, data, bundle_passphrase)
        exists = (
            f"{bundle_out} already exists; it was not overwritten. Nothing was changed."
        )
        try:
            written = publish_new_file(bundle_out, bundle)
        except OSError as exc:
            raise MigrationError(
                f"cannot write {bundle_out}: {exc.strerror}. Nothing was changed."
            ) from None
        if not written:
            raise MigrationError(exists)
        wrote_params = False
        landed = None
        try:
            if recovery.unwrap_keystore(bundle_out.read_bytes(), bundle_passphrase) != (
                kek,
                data,
            ):
                raise MigrationError("the bundle did not read back as it was written")
            proved = keystore.working_keys(keystore.load(data, kek))
            if not _same_keys(proved, expected):
                raise MigrationError(
                    "the keystore's keys are not the keys the store runs on"
                )
            checked = _opens_a_record(
                store, proved.records, "the keystore's records key is not a key that"
            )
            digest = keystore.digest(data)
            # Under the audit key as the store has it now, which names no
            # key: it is a store with one master key until the last step.
            _record_first(
                store, expected.audit, "recovery_exported", actor, str(bundle_out),
                {"format": recovery.KEYSTORE_VERSION, "keystore": digest},
            )  # fmt: skip
            _record_first(
                store, expected.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                {"sha256": digest, "previous": None, "serial": 1, "reason": "migrated"},
            )  # fmt: skip
            provider.write_params(params)
            wrote_params = True
            # The salt on disk and the passphrase must give the key again.
            if not hmac.compare_digest(provider.fresh().kek(), kek):
                raise MigrationError("the salt written does not give the key again")
            if not publish_new_file(provider.keystore_file, data):
                raise MigrationError("another process wrote a keystore meanwhile")
        except (MigrationError, KeyProviderError, OSError) as exc:
            landed = _landed(provider, data, exc)
            if landed is None:
                # The store is as it was: the salt this run wrote names no
                # keystore.
                if wrote_params and not provider.has_keystore():
                    with contextlib.suppress(OSError):
                        provider.params_file.unlink()
                text = describe_os_error(exc) if isinstance(exc, OSError) else str(exc)
                raise MigrationError(
                    f"{text.rstrip('.')}. Nothing in the store was changed. "
                    f"{bundle_out} holds a key no store uses: delete it."
                ) from None
    return [
        *([landed] if landed else []),
        (
            f"recovery bundle written to {bundle_out} (mode 0600); it opens with "
            "its passphrase."
        ),
        (
            f"keystore written to {provider.keystore_file}: records, state and "
            "audit keys, wrapped under a key the store passphrase gives. That key "
            "is on no disk."
        ),
        (
            "proved before it was put in place: the passphrase and the salt give "
            "the key again, every key unwraps and is the key the store ran on, "
            + (f"{checked} decrypts" if checked else "no encrypted files to test")
            + ", the last keyed audit entry checks."
        ),
        (
            f"{plain} is still on the disk in plain text, and it opens every record "
            "written so far: until it is moved off this machine the passphrase "
            "protects nothing. The kernel never deletes it."
        ),
        (
            "Once it is gone, rotate the keys (`keys rotate --rewrite`, and "
            "`--purpose state` and `--purpose audit`): the ones in use were in "
            "plain text on this disk."
        ),
        f"Start the kernel with {PROVIDER_ENV}={passphrases.NAME}.",
    ]


def _migrated_already(provider: TPMKeyProvider) -> list[str]:
    """A store that has a keystore: nothing to migrate. A sealed master key
    a cut-short migration left in place is set aside, when it is the key
    the keystore's records key came from."""
    opened = provider.open_keystore()
    lines = [
        (
            f"{provider.keystore_file} is in place (serial {opened.serial}) and "
            "opens. Nothing to migrate."
        )
    ]
    if provider.sealed_file.exists():
        migrated = [
            k.fernet_key()
            for k in opened.keys
            if k.purpose == "records" and k.origin == keystore.MIGRATED
        ]
        try:
            master = provider.unseal()
        except KeyProviderError:
            master = None
        if master is not None and any(hmac.compare_digest(master, k) for k in migrated):
            kept = _kept_as(provider.sealed_file, "migrated")
            lines.append(f"the sealed master key it was made of is kept as {kept}.")
        else:
            lines.append(
                f"{provider.sealed_file} is not the key this keystore was made of "
                "and was left as it is."
            )
    return lines


ROTATABLE = ("records", "state", "audit")


def _kernel_lock(data_dir: Path):
    """The kernel's instance lock, held, or None while a kernel runs."""
    from core.kernel import _hold_instance_lock

    return _hold_instance_lock(data_dir)


def _change_keystore(
    store: Path,
    environ: Mapping[str, str],
    actor: str,
    reason: str,
    make,
    proof,
    hold_lock=None,
    why_stopped: str = "it holds the keys it started with",
    notes: list[str] | None = None,
) -> tuple[keystore.Keystore, keystore.Keystore]:
    """Replace the keystore of a store with the one make(old) gives, and
    return (old, new). make returns the new keystore and the details that
    name the change in the audit log.

    Nothing changes until the new keystore is proved: it is opened with the
    key-encryption key unsealed afresh, proof(old, new) must not raise, and
    it must still open a stored record. Then the change is recorded with
    the SHA-256 of the file before and after, the file is replaced in one
    step, and a second record says it is in place. A run cut short on
    either side of the replacement leaves a keystore the next start takes,
    and that start writes the second record. The kernel must be stopped,
    and one such command runs at a time."""
    provider = _holder(store, environ)
    if not provider.has_keystore():
        raise MigrationError(
            f"no keystore at {provider.keystore_file}: a store with one master key "
            "has no keys to change. Make a keystore with `keys migrate "
            "--keystore` first."
        )
    kernel = (hold_lock or _kernel_lock)(store.parent)
    if kernel is None:
        raise MigrationError(
            f"a kernel is running on {store.parent}; stop it first, {why_stopped}"
        )
    try:
        with _keys_lock(store):
            kek = provider.kek()
            old_data = provider.read_keystore()
            old = keystore.load(old_data, kek)
            keys = keystore.working_keys(old)
            _opens_a_record(
                store, keys.records, "the keystore holds no records key that"
            )
            problem, _ = keystore_record_problem(
                store / "audit" / "sovereign_audit.log",
                keys.audit,
                keystore.digest(old_data),
            )
            if problem:
                raise MigrationError(
                    f"the keystore in place is not vouched for: {problem}. Nothing "
                    "was changed."
                )
            new, details = make(old)
            new_data = keystore.dump(new, kek)
            proved = keystore.load(new_data, provider.fresh().kek())
            proof(old, proved)
            _opens_a_record(
                store,
                keystore.working_keys(proved).records,
                "the new keystore holds no records key that",
            )
            _record_first(
                store, keys.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                {"sha256": keystore.digest(new_data),
                 "previous": keystore.digest(old_data), "serial": proved.serial,
                 "reason": reason, **details},
            )  # fmt: skip
            try:
                provider.replace_keystore(new_data)
            except (KeyProviderError, OSError) as exc:
                landed = _landed(provider, new_data, exc)
                if landed is None:
                    raise
                if notes is not None:
                    notes.append(landed)
            # In place. Said, so that a start does not take the file before it;
            # a start says it instead when this run is cut short here.
            # Under the audit key of the keystore now in place: after a
            # rotation of that key, the first entry under the new one.
            _record(
                store, keystore.working_keys(proved).audit, KEYSTORE_CHANGE, actor,
                keystore.FILE_NAME,
                {"sha256": keystore.digest(new_data), "previous": None,
                 "serial": proved.serial, "reason": COMPLETED},
            )  # fmt: skip
    finally:
        kernel.close()
    return old, proved


def rotate(
    store: Path,
    environ: Mapping[str, str],
    purpose: str = "records",
    actor: str = "local",
    hold_lock=None,
) -> list[str]:
    """Give a store with a keystore a new key for purpose. New writes use
    it from the next start; the key that was active stays in the keystore,
    read-only, and still opens everything it wrote. No key is removed and
    no stored file is rewritten. Before anything changes, the new keystore
    must hold every key that was there, with the same bytes."""
    if purpose not in ROTATABLE:
        raise MigrationError(
            f"cannot rotate the {purpose} key; this command rotates: "
            f"{', '.join(ROTATABLE)}"
        )

    def make(old):
        new = keystore.rotated(old, purpose)
        return new, {"purpose": purpose, "key": new.active(purpose).id}

    def proof(old, new):
        if not keystore.is_rotation_of(old, new, purpose):
            raise MigrationError(
                "the new keystore does not hold every key the old one did. "
                "Nothing was changed."
            )

    notes: list[str] = []
    old, new = _change_keystore(
        store, environ, actor, "rotated", make, proof, hold_lock,
        "it would go on writing under the key it started with", notes,
    )  # fmt: skip
    # An audit key checks the entries it signed; the others open what they sealed.
    does = (
        "checks the entries it wrote" if purpose == "audit" else "opens what it wrote"
    )
    return [
        *notes,
        (
            f"new {purpose} key {new.active(purpose).id} is active (keystore "
            f"serial {new.serial}); key {old.active(purpose).id} is read-only "
            f"and still {does}."
        ),
        "No stored file was rewritten.",
        (
            "Recovery bundles written before this hold a copy of the keystore "
            "without the new key. Keep a copy of "
            f"{store / 'keys' / keystore.FILE_NAME} with every backup of the data, "
            "or run `keys export-recovery` again."
        ),
    ]


def rotate_kek(
    store: Path,
    environ: Mapping[str, str],
    bundle_out: Path,
    bundle_passphrase: bytes,
    actor: str = "local",
    hold_lock=None,
    new_passphrase: bytes | None = None,
) -> list[str]:
    """Give a store with a keystore a new key-encryption key: a new random
    one sealed in the TPM, or on the passphrase provider the one a new
    store passphrase gives with a new salt. Every working key is wrapped
    again under it; none of them changes, and no stored file is rewritten.

    Recovery bundles written before hold the old key-encryption key and
    stop opening the keystore in place, so a bundle of the new one is
    written and read back first, and the command does nothing without it.

    The new key is held beside the old one until the keystore wrapped
    under it is in place, which happens in one step. A run cut short
    before that step leaves the store on the old key, and one cut short
    after it leaves a store that opens with the new one; this command, run
    again, finishes either."""
    recovery.check_passphrase(bundle_passphrase)
    provider = _holder(store, environ)
    if not provider.has_keystore():
        raise MigrationError(
            f"no keystore at {provider.keystore_file}: a store with one master key "
            "has no key-encryption key. Make a keystore with `keys migrate "
            "--keystore` first."
        )
    on_passphrase = isinstance(provider, passphrases.PassphraseKeyProvider)
    kernel = (hold_lock or _kernel_lock)(store.parent)
    if kernel is None:
        raise MigrationError(
            f"a kernel is running on {store.parent}; stop it first, so no other "
            "change to the keys crosses this one"
        )
    notes = []
    try:
        with _keys_lock(store):
            settled = provider.settle_kek()
            if settled:
                notes.append(settled + ".")
            old_kek = provider.kek()
            old_data = provider.read_keystore()
            old = keystore.load(old_data, old_kek)
            keys = keystore.working_keys(old)
            _opens_a_record(
                store, keys.records, "the keystore holds no records key that"
            )
            problem, _ = keystore_record_problem(
                store / "audit" / "sovereign_audit.log",
                keys.audit,
                keystore.digest(old_data),
            )
            if problem:
                raise MigrationError(
                    f"the keystore in place is not vouched for: {problem}. Nothing "
                    "was changed."
                )
            if on_passphrase and new_passphrase is None:
                new_passphrase = provider.new_passphrase()
            new_kek, write, read_back = provider.prepare_kek(new_passphrase)
            new_data = keystore.dump(keystore.rewrapped(old), new_kek)
            bundle = recovery.wrap_keystore(new_kek, new_data, bundle_passphrase)
            exists = (
                f"{bundle_out} already exists; it was not overwritten. Nothing was "
                "changed."
            )
            try:
                written = publish_new_file(bundle_out, bundle)
            except OSError as exc:
                raise MigrationError(
                    f"cannot write {bundle_out}: {exc.strerror}. Nothing was changed."
                ) from None
            if not written:
                raise MigrationError(exists)
            wrote = False
            landed = None
            try:
                if recovery.unwrap_keystore(
                    bundle_out.read_bytes(), bundle_passphrase
                ) != (new_kek, new_data):
                    raise MigrationError(
                        "the bundle did not read back as it was written"
                    )
                write()
                wrote = True
                # The proof, from what is on disk now: the new key as it is
                # held opens the new keystore, and that holds the same keys.
                proved = keystore.load(new_data, read_back())
                if proved.keys != old.keys or proved.serial != old.serial + 1:
                    raise MigrationError(
                        "the new keystore does not hold the keys the old one does"
                    )
                digest = keystore.digest(new_data)
                _record_first(
                    store, keys.audit, "recovery_exported", actor, str(bundle_out),
                    {"format": recovery.KEYSTORE_VERSION, "keystore": digest},
                )  # fmt: skip
                _record_first(
                    store, keys.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                    {"sha256": digest, "previous": keystore.digest(old_data),
                     "serial": proved.serial, "reason": "key-encryption key changed"},
                )  # fmt: skip
                provider.replace_keystore(new_data)
            except (MigrationError, KeyProviderError, OSError) as exc:
                # The keystore on disk, not the error, says what happened: a
                # rename can land and the sync after it fail, and then the new
                # key is the one the store runs on and must be kept.
                landed = _landed(provider, new_data, exc)
                if landed is None:
                    # The store is as it was: the new key, held beside the
                    # old one, protects nothing and is set aside.
                    if wrote and provider.next_kek_file().exists():
                        with contextlib.suppress(KeyProviderError, OSError):
                            keystore.keep_aside(provider.next_kek_file(), "unused")
                    text = (
                        describe_os_error(exc) if isinstance(exc, OSError) else str(exc)
                    )
                    raise MigrationError(
                        f"{text.rstrip('.')}. Nothing in the store was changed. "
                        f"{bundle_out} holds a key no store uses: delete it."
                    ) from None
                notes.append(landed)
            # In place. The new key's file takes the name of the old one,
            # which is kept, and the log says the change is done.
            if on_passphrase:
                provider.use_passphrase(new_passphrase)
            provider.settle_kek()
            _record(
                store, keys.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                {"sha256": digest, "previous": None, "serial": proved.serial,
                 "reason": COMPLETED},
            )  # fmt: skip
    finally:
        kernel.close()
    lines = [
        *notes,
        (
            f"recovery bundle written to {bundle_out} (mode 0600); it opens with "
            "its passphrase."
        ),
        (
            f"every working key is wrapped under a new key-encryption key "
            f"(keystore serial {proved.serial}). No key changed and no stored file "
            "was rewritten."
        ),
        (
            "Recovery bundles written before this hold the old key-encryption "
            "key and do not open the keystore in place: replace them with "
            "this one, off this machine, its passphrase kept apart from it."
        ),
    ]
    if on_passphrase:
        lines.append(
            "The store opens with the new store passphrase from now on: put it "
            f"where {passphrases.PASSPHRASE_FILE_ENV} points, if a file holds it."
        )
    return lines


def _left_unopened(store: Path, opened: keystore.Keystore) -> list[str]:
    """Lines for a restore's report on the stored records and agent state
    files the keys it restored do not open: written under a key the
    restored keystore does not hold, which a newer bundle or keystore of
    this store holds, unless the bundle is another store's. None of them is
    changed. A record that cannot be read is named apart."""
    lines = []
    lost, unread = _unopened(store, opened)
    if lost:
        lines.append(
            f"{_count_of(lost)} do not open under the restored keys: they were "
            "written under a key this keystore does not hold. A newer recovery "
            "bundle or a backup of keystore.json of this store holds it, unless "
            "the bundle restored is another store's. They were left as they are."
        )
    if unread:
        lines.append(
            f"{_count_of(unread)} could not be read, so whether the restored keys "
            "open them is not known. They were left as they are."
        )
    from core.kernel.agent_runtime import state_key_ids

    readable = {k.id for k in opened.readable("state")}
    other = {
        key_id: count
        for key_id, count in state_key_ids(store.parent / "agents").items()
        if key_id not in readable
    }
    if other:
        count = sum(other.values())
        lines.append(
            f"{count} encrypted agent state file{'s' if count != 1 else ''} name "
            f"a state key this keystore does not hold "
            f"({', '.join(k[:16] for k in sorted(other))}); the kernel will not "
            "start on them until the keystore that holds it is restored."
        )
    return lines


def _count_of(names: list[str]) -> str:
    """ "N stored records (a.enc, b.enc, ...)", the first three named."""
    shown = ", ".join(names[:3]) + (", ..." if len(names) > 3 else "")
    return f"{len(names)} stored record{'s' if len(names) != 1 else ''} ({shown})"


def _unopened(store: Path, opened: keystore.Keystore) -> tuple[list[str], list[str]]:
    """(the stored records no readable records key of this keystore opens,
    the stored records that could not be read), by file name. A record
    removed while they are looked through is in neither."""
    readers = RecordCipher([k.record_key() for k in opened.readable("records")])
    lost, unread = [], []
    for path in sorted((store / "encrypted").glob("*.enc")):
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            continue
        except OSError:
            unread.append(path.name)
            continue
        try:
            readers.decrypt(_record_name(path), data)
        except (InvalidToken, ValueError):
            # ValueError: a name that is not UTF-8, which no key opens.
            lost.append(path.name)
    return lost, unread


def _state_under(store: Path, key_id: str) -> int:
    """How many encrypted agent state files name this key id."""
    from core.kernel.agent_runtime import state_key_ids

    return state_key_ids(store.parent / "agents").get(key_id, 0)


def _still_needed(store: Path, new: keystore.Keystore, key_id: str) -> None:
    """MigrationError when something stored would not open without
    the key: every record is tried under the keys that stay readable, and
    every encrypted agent state file is asked which key it names."""
    under = _state_under(store, key_id)
    if under:
        raise MigrationError(
            f"{under} encrypted agent state file{'s' if under != 1 else ''} "
            f"would not open without key {key_id}. Move them to the state "
            "key in use with `state rewrite` first. Nothing was changed."
        )
    lost, unread = _unopened(store, new)
    if unread:
        raise MigrationError(
            f"{_count_of(unread)} could not be read, so whether they need key "
            f"{key_id} is not known. Nothing was changed."
        )
    if lost:
        raise MigrationError(
            f"{_count_of(lost)} would not open without key {key_id}. Move "
            "them to the active key with `keys rewrite` first. Nothing was changed."
        )


def retire(
    store: Path,
    environ: Mapping[str, str],
    key_id: str,
    actor: str = "local",
    hold_lock=None,
) -> list[str]:
    """Mark a read-only key as not needed. It stays in the keystore,
    wrapped, and is used for nothing: a read does not try it. Refused
    for the active key of a purpose, for an audit key, which the history it
    signed is checked with, and while any stored record opens only under
    the key."""

    def make(old):
        return keystore.retired(old, key_id), {"key": key_id, "state": keystore.RETIRED}

    def proof(old, new):
        if not _differs_by_one_state(old, new, key_id, keystore.RETIRED):
            raise MigrationError(
                "the new keystore is not the old one with that key retired. "
                "Nothing was changed."
            )
        _still_needed(store, new, key_id)

    notes: list[str] = []
    _, new = _change_keystore(
        store, environ, actor, "retired", make, proof, hold_lock, notes=notes
    )
    return [
        *notes,
        (
            f"key {key_id} is retired (keystore serial {new.serial}). It stays in "
            "the keystore, wrapped, and is used for nothing."
        ),
        "Every stored record opens under a key that is still in use.",
    ]


def destroy(
    store: Path,
    environ: Mapping[str, str],
    key_id: str,
    confirm: str | None,
    actor: str = "local",
    hold_lock=None,
) -> list[str]:
    """Remove a retired key from the keystore, for good. Refused unless the
    key is retired, the id is given a second time, and every stored record
    opens without it. Copies of the keystore made before, in backups and
    recovery bundles, still hold the key."""
    if confirm != key_id:
        raise MigrationError(
            "destroying a key cannot be undone: give its id a second time with "
            f"--confirm {key_id}. Nothing was changed."
        )

    def make(old):
        return keystore.without(old, key_id), {"key": key_id, "state": "destroyed"}

    def proof(old, new):
        kept = {k.id: k for k in new.keys}
        gone = [k for k in old.keys if k.id not in kept]
        same = all(
            k.id in kept
            and kept[k.id].state == k.state
            and kept[k.id].purpose == k.purpose
            and hmac.compare_digest(kept[k.id].secret, k.secret)
            for k in old.keys
            if k.id != key_id
        )
        if (
            not same
            or [k.id for k in gone] != [key_id]
            or gone[0].state != keystore.RETIRED
            or len(new.keys) != len(old.keys) - 1
            or new.serial != old.serial + 1
        ):
            raise MigrationError(
                "the new keystore is not the old one without that key. Nothing "
                "was changed."
            )
        _still_needed(store, new, key_id)

    notes: list[str] = []
    _, new = _change_keystore(
        store, environ, actor, "destroyed", make, proof, hold_lock, notes=notes
    )
    return [
        *notes,
        f"key {key_id} is removed from the keystore (serial {new.serial}).",
        (
            "Copies of the keystore made before this, in backups and in recovery "
            "bundles, still hold it wrapped under the key-encryption key."
        ),
    ]


def _differs_by_one_state(
    old: keystore.Keystore, new: keystore.Keystore, key_id: str, state: str
) -> bool:
    """Whether new is old with the state of one key changed and nothing else
    but the serial."""
    if new.serial != old.serial + 1 or len(new.keys) != len(old.keys):
        return False
    for was, now in zip(old.keys, new.keys, strict=True):
        if (was.id, was.purpose) != (now.id, now.purpose):
            return False
        if not hmac.compare_digest(was.secret, now.secret):
            return False
        if now.state != (state if was.id == key_id else was.state):
            return False
    return True


def rewrite_records(
    store: Path,
    environ: Mapping[str, str],
    actor: str = "local",
    hold_lock=None,
    lines: list[str] | None = None,
) -> list[str]:
    """Re-encrypt under the active records key every stored record that an
    older key wrote. One file at a time: the record is decrypted, encrypted
    under the active key, decrypted again and compared, and only then put
    in place of the old file in a single rename. A record already under the
    active key is passed over, so a run that was stopped is finished by
    running it again. A record no key opens is left as it is and counted.

    Lines are appended to the given list as the run goes, so a caller can
    still show them when the run stops on an error."""
    lines = [] if lines is None else lines
    provider = _holder(store, environ)
    if not provider.has_keystore():
        raise MigrationError(
            f"no keystore at {provider.keystore_file}: a store with one master key "
            "has one key, and nothing to rewrite records under"
        )
    kernel = (hold_lock or _kernel_lock)(store.parent)
    if kernel is None:
        raise MigrationError(
            f"a kernel is running on {store.parent}; stop it first, it reads and "
            "writes the records this command replaces"
        )
    try:
        with _keys_lock(store):
            opened = provider.open_keystore()
            keys = keystore.working_keys(opened)
            problem, _ = keystore_record_problem(
                store / "audit" / "sovereign_audit.log",
                keys.audit,
                provider.keystore_sha256,
            )
            if problem:
                raise MigrationError(
                    f"the keystore in place is not vouched for: {problem}. Nothing "
                    "was changed."
                )
            active = opened.active("records")
            newest = RecordCipher([active.record_key()])
            every = RecordCipher(keys.records)
            counts = {"rewritten": 0, "already": 0, "unreadable": 0}
            try:
                for path in sorted((store / "encrypted").glob("*.enc")):
                    token = path.read_bytes()
                    outcome = _rewritten(path, token, newest, every)
                    counts[outcome] += 1
                    if outcome == "unreadable":
                        lines.append(
                            f"{path.name}: no records key in the keystore opens it; "
                            "left as it is"
                        )
            finally:
                # What was done is recorded even when the run stops on an error.
                if counts["rewritten"]:
                    _record(
                        store, keys.audit, "records_rewritten", actor, active.id,
                        dict(counts),
                    )  # fmt: skip
                lines.append(
                    f"{counts['rewritten']} rewritten under records key {active.id}, "
                    f"{counts['already']} already under it, "
                    f"{counts['unreadable']} that no key opens."
                )
    finally:
        kernel.close()
    if counts["unreadable"]:
        raise MigrationError(
            f"{counts['unreadable']} stored "
            f"record{'s' if counts['unreadable'] != 1 else ''} could not be read "
            "under any records key in the keystore and were left as they are"
        )
    hint = _retire_hint(opened, "records")
    return [*lines[:-1], *hint, *lines[-1:]]


def _retire_hint(opened: keystore.Keystore, purpose: str) -> list[str]:
    """After a rewrite that left nothing under older keys: the read-only
    keys of purpose that nothing needs, which a read still tries. A Fernet
    key among them opens a token copied from another file in any file's
    place, since a Fernet token names no file; retiring it ends that."""
    left = [
        k for k in opened.keys if k.purpose == purpose and k.state == keystore.READ_ONLY
    ]
    if not left:
        return []
    fernet = [k.id for k in left if k.algorithm == record_cipher.FERNET]
    lines = [
        f"no stored {purpose} needs key{'s' if len(left) != 1 else ''} "
        f"{', '.join(k.id for k in left)} any more; `keys retire ID` stops a "
        "read trying "
        + ("them" if len(left) != 1 else "it")
        + ", once no backup of older data needs "
        + ("them." if len(left) != 1 else "it.")
    ]
    if fernet:
        lines.append(
            "Until a Fernet key is retired, a Fernet token copied from one file "
            "over another opens there: a Fernet token names no file."
        )
    return lines


def _rewritten(
    path: Path, token: bytes, newest: RecordCipher, every: RecordCipher
) -> str:
    """Put the record at path under the active key, in the form that key
    writes, unless it is under it already or no key opens it. Returns which
    of the three happened."""
    name = _record_name(path)
    try:
        newest.decrypt(name, token)
    except InvalidToken:
        pass
    else:
        return "already"
    try:
        plain = every.decrypt(name, token)
    except InvalidToken:
        return "unreadable"
    again = newest.encrypt(name, plain)
    if not hmac.compare_digest(newest.decrypt(name, again), plain):
        raise MigrationError(
            f"{path.name} did not decrypt to the same bytes under the active "
            "key; it was left as it is"
        )
    _replace_file(path, again)
    return "rewritten"


def accept_keystore(
    store: Path, environ: Mapping[str, str], actor: str = "local"
) -> list[str]:
    """Record the keystore that is in place as the one the store runs on,
    after a start refused it for not being the one the audit log last
    recorded. It must open with the key-encryption key the provider holds."""
    provider = _holder(store, environ)
    if not provider.has_keystore():
        raise MigrationError(f"no keystore at {provider.keystore_file}")
    with _keys_lock(store):
        opened = provider.open_keystore()
        keys = keystore.working_keys(opened)
        _opens_a_record(store, keys.records, "the keystore holds no records key that")
        digest = provider.keystore_sha256
        lost = list(
            _vouching_record(
                store / "audit" / "sovereign_audit.log", keys.audit.ring
            ).unheld
        )
        details = {"sha256": digest, "serial": opened.serial}
        if lost:
            details["audit_keys_lost"] = lost
        _record(
            store, keys.audit, KEYSTORE_ACCEPTED, actor, keystore.FILE_NAME, details,
            older_key_ok=True,
        )  # fmt: skip
    lines = [
        (
            f"{provider.keystore_file} (serial {opened.serial}, SHA-256 {digest}) "
            "is recorded as the keystore this store runs on."
        )
    ]
    if lost:
        lines.append(
            f"The audit log has entries under {len(lost)} audit "
            f"key{'s' if len(lost) != 1 else ''} this keystore does not hold "
            f"({', '.join(k[:16] for k in lost)}): it is older than the log. Those "
            "entries cannot be checked, and `audit verify` will say so; "
            "an anchor or a signed checkpoint kept off the machine is what still "
            "covers them."
        )
    return lines


def export_recovery(
    store: Path,
    environ: Mapping[str, str],
    out: Path,
    passphrase: bytes,
    actor: str = "local",
) -> list[str]:
    recovery.check_passphrase(passphrase)
    # Held to the end: a key command that changed the keys between the read
    # and the record would leave a bundle written and its record refused.
    with _keys_lock(store):
        return _export(store, environ, out, passphrase, actor)


def _export(
    store: Path, environ: Mapping[str, str], out: Path, passphrase: bytes, actor: str
) -> list[str]:
    provider = _holder(store, environ)
    if provider.has_keystore():
        return _export_keystore(store, provider, out, passphrase, actor)
    key, note = _current_key(store, environ)
    data = recovery.wrap(key, passphrase)
    try:
        created = publish_new_file(out, data)
    except OSError as exc:
        raise MigrationError(f"cannot write {out}: {exc.strerror}") from None
    if not created:
        raise MigrationError(f"{out} already exists; it was not overwritten")
    _record(store, audit_key(key), "recovery_exported", actor, str(out), {})
    return [
        *([note] if note else []),
        f"recovery bundle written to {out} (mode 0600); it opens with the passphrase.",
        (
            "Move it off this machine and keep the passphrase apart from it. "
            "Anyone with both can read every encrypted file."
        ),
    ]


def _export_keystore(
    store: Path, provider, out: Path, passphrase: bytes, actor: str
) -> list[str]:
    """A format version 3 bundle of a store with a keystore: the
    key-encryption key the provider holds and the keystore file as it is now,
    which must open with it and decrypt a stored record."""
    kek = provider.kek()
    data = provider.read_keystore()
    opened = keystore.load(data, kek)
    keys = keystore.working_keys(opened)
    _opens_a_record(store, keys.records, "the keystore holds no records key that")
    bundle = recovery.wrap_keystore(kek, data, passphrase)
    try:
        created = publish_new_file(out, bundle)
    except OSError as exc:
        raise MigrationError(f"cannot write {out}: {exc.strerror}") from None
    if not created:
        raise MigrationError(f"{out} already exists; it was not overwritten")
    _record(
        store, keys.audit, "recovery_exported", actor, str(out),
        {"format": recovery.KEYSTORE_VERSION, "keystore": keystore.digest(data)},
    )  # fmt: skip
    return [
        (
            f"recovery bundle written to {out} (mode 0600); it opens with the "
            "passphrase."
        ),
        (
            "It holds the key-encryption key and the keystore as it is now "
            f"(serial {opened.serial}), and restores the store on its own."
        ),
        (
            "Move it off this machine and keep the passphrase apart from it. "
            "Anyone with both can read every encrypted file."
        ),
    ]


def _restore_keystore(
    store: Path,
    environ: Mapping[str, str],
    kek: bytes,
    data: bytes,
    pcrs: str | None,
    actor: str,
) -> list[str]:
    """Seal a bundle's key-encryption key into this TPM and, where the
    store has no keystore, put the bundle's copy in place. A keystore on
    disk that the bundle's key opens is kept: it is the same or newer. One
    the key does not open is never replaced.

    The keystore goes in place before the key is sealed, so a run cut short
    between the two leaves a store that refuses to start and asks for this
    command again, never one that could make a key of its own."""
    keys_dir = store / "keys"
    salt = keys_dir / passphrases.PARAMS_NAME
    if salt.exists():
        # Sealing the key a passphrase gives into the TPM would let the
        # store open with no passphrase at all.
        raise MigrationError(
            f"{salt} is there: this store's key-encryption key comes from a "
            f"passphrase. Restore it with {PROVIDER_ENV}={passphrases.NAME}. "
            "Nothing was changed."
        )
    make_private_dir(keys_dir)
    provider = TPMKeyProvider.from_env(keys_dir, environ)
    holder = provider.kek_holder()
    sealed = base64.urlsafe_b64encode(kek)
    notes = []
    with _keys_lock(store):
        in_place = provider.has_keystore()
        use = data
        if in_place:
            on_disk = provider.read_keystore()
            try:
                current = keystore.load(on_disk, kek)
            except keystore.KeystoreError:
                raise MigrationError(
                    f"{provider.keystore_file} does not open with the bundle's "
                    "key-encryption key. Nothing was changed. If the keystore on "
                    "disk is damaged or belongs to another store, move it aside "
                    "and run this again: the bundle's copy is then put in its place."
                ) from None
            bundled = keystore.load(data, kek)
            if current.serial < bundled.serial:
                raise MigrationError(
                    f"{provider.keystore_file} (serial {current.serial}) is older "
                    f"than the bundle's copy (serial {bundled.serial}). Nothing was "
                    "changed. Move it aside and run this again to put the bundle's "
                    "copy in its place."
                )
            use = on_disk
            if on_disk != data:
                notes.append(
                    f"the keystore on disk (serial {current.serial}) is newer than "
                    "the bundle's copy and is kept; the bundle supplied the "
                    "key-encryption key."
                )
        opened = keystore.load(use, kek)
        keys = keystore.working_keys(opened)
        _opens_a_record(store, keys.records, "no records key in the keystore")
        if holder.sealed_file.exists():
            try:
                held = holder.unseal()
            except KeyProviderError:
                held = None  # sealed on another TPM: set aside when sealing
            if held is not None and not hmac.compare_digest(held, sealed):
                raise MigrationError(
                    f"{holder.sealed_file} already holds a different key that "
                    "unseals on this TPM. Nothing was changed."
                )
        problem = missing_pcr_bank(
            pcrs, provider.identity()["pcr_banks"] if pcrs else []
        )
        if problem:
            raise MigrationError(f"{problem}. Nothing was changed.")
        digest = keystore.digest(use)
        if not in_place:
            _record_first(
                store, keys.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                {"sha256": digest, "previous": None, "serial": opened.serial,
                 "reason": "restored"}, older_key_ok=True,
            )  # fmt: skip
            try:
                written = publish_new_file(provider.keystore_file, use)
            except OSError as exc:
                landed = _landed(provider, use, exc)
                if landed is None:
                    raise
                notes.append(landed)
                written = True
            if not written:
                raise MigrationError("another process wrote a keystore meanwhile")
            notes.append(
                f"keystore from the bundle written to {provider.keystore_file} "
                f"(serial {opened.serial})."
            )
            if provider.sealed_file.exists():
                notes.append(
                    f"{provider.sealed_file} is not used and was left as it is."
                )
        lines, details = _seal_into(holder, sealed, pcrs)
        if details is not None:
            _record(
                store, keys.audit, "key_restored", actor, "tpm2",
                {**details, "keystore": digest}, older_key_ok=True,
            )  # fmt: skip
    notes.extend(_left_unopened(store, opened))
    return [*lines[:-1], *notes, *lines[-1:]] if details else [*lines, *notes]


def _restore_passphrase(
    store: Path,
    provider: "passphrases.PassphraseKeyProvider",
    kek: bytes,
    data: bytes,
    actor: str,
) -> list[str]:
    """Give a passphrase store back its keys from a bundle, under a new
    store passphrase: the passphrase that was forgotten cannot be read out
    of the bundle, so every working key is wrapped again under a key the
    new one gives, with a new salt.

    The keys come from the keystore on disk when the bundle's key opens it
    (it is the same as the bundle's copy or newer), else from the bundle's
    copy. Before anything changes the new keystore is opened with the new
    key, derived afresh, and must hold every key with the same bytes.

    No salt is overwritten. Where a keystore is in place, the new salt is
    written beside the one in use, the keystore is replaced, and then the
    new salt takes the old one's name, the old one kept under another: the
    steps of a change of the key-encryption key, so a run cut short at any
    point leaves a store the keys directory still opens, and this command
    run again finishes. Where none is, a salt left without a keystore is
    kept under another name before the new one is written."""
    notes = []
    with _keys_lock(store):
        on_disk = provider.read_keystore() if provider.has_keystore() else None
        pending = provider.next_kek_file()
        if on_disk is not None and pending.exists():
            # A restore or a change of the key-encryption key cut short.
            if keystore.opened_by(on_disk, kek):
                # It never reached the keystore: the salt it left is unused.
                kept = keystore.keep_aside(pending, "unused")
                notes.append(f"a salt no keystore uses was set aside as {kept.name}.")
            else:
                try:
                    opens = keystore.opened_by(on_disk, provider.kek())
                except KeyProviderError:
                    opens = False
                if opens:
                    # It reached the keystore, under the passphrase given now.
                    settled = provider.settle_kek()
                    restored = keystore.load(on_disk, provider.kek())
                    return [
                        *([settled + "."] if settled else []),
                        (
                            f"{provider.keystore_file} already opens with the store "
                            "passphrase given: the keys were restored. Nothing else "
                            "to do."
                        ),
                        *_left_unopened(store, restored),
                    ]
        if on_disk is not None:
            try:
                base = keystore.load(on_disk, kek)
            except keystore.KeystoreError:
                raise MigrationError(
                    f"{provider.keystore_file} does not open with the bundle's "
                    "key-encryption key. Nothing was changed. If the keystore on "
                    "disk is damaged or belongs to another store, move it aside "
                    "and run this again: the bundle's copy is then put in its place."
                ) from None
            bundled = keystore.load(data, kek)
            if base.serial < bundled.serial:
                raise MigrationError(
                    f"{provider.keystore_file} (serial {base.serial}) is older "
                    f"than the bundle's copy (serial {bundled.serial}). Nothing was "
                    "changed. Move it aside and run this again to put the bundle's "
                    "copy in its place."
                )
            if on_disk != data:
                notes.append(
                    f"the keys are those of the keystore on disk (serial "
                    f"{base.serial}), which is newer than the bundle's copy."
                )
        else:
            base = keystore.load(data, kek)
        keys = keystore.working_keys(base)
        _opens_a_record(store, keys.records, "no records key in the keystore")
        given = provider.new_passphrase(provider.passphrase_file)
        provider.use_passphrase(given)
        params, salt, iterations = passphrases.new_params()
        new = keystore.rewrapped(base)
        new_data = keystore.dump(new, passphrases.derive(given, salt, iterations))
        proved = keystore.load(new_data, passphrases.derive(given, salt, iterations))
        if proved.keys != base.keys or proved.serial != base.serial + 1:
            raise MigrationError(
                "the new keystore does not hold the keys the bundle opened. "
                "Nothing was changed."
            )
        digest = keystore.digest(new_data)
        _record_first(
            store, keys.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
            {"sha256": digest,
             "previous": keystore.digest(on_disk) if on_disk is not None else None,
             "serial": proved.serial, "reason": "restored"}, older_key_ok=True,
        )  # fmt: skip
        make_private_dir(provider.keys_dir)
        if on_disk is not None:
            try:
                written = publish_new_file(pending, params)
            except OSError as exc:
                raise MigrationError(
                    f"cannot write {pending}: {exc.strerror}. Nothing was changed."
                ) from None
            if not written:
                raise MigrationError(f"{pending} already exists. Nothing was changed.")
        else:
            if provider.params_file.exists():
                kept = keystore.keep_aside(provider.params_file, "replaced")
                notes.append(
                    f"the salt found without a keystore is kept as {kept.name}."
                )
            provider.write_params(params)
        try:
            provider.replace_keystore(new_data)
        except (KeyProviderError, OSError) as exc:
            landed = _landed(provider, new_data, exc)
            if landed is None:
                raise
            notes.append(landed)
        if on_disk is not None:
            # The new salt takes the name of the old one, which is kept. A
            # run cut short in between leaves a store that opens: the
            # provider takes the salt beside the old one when that is the one
            # the keystore in place opens with.
            kept = None
            if provider.params_file.exists():
                kept = keystore.keep_aside(provider.params_file, "replaced")
            os.replace(pending, provider.params_file)
            _sync_directory(provider.keys_dir)
            if kept is not None:
                notes.append(f"the salt it replaces is kept as {kept.name}.")
            _record(
                store, keys.audit, KEYSTORE_CHANGE, actor, keystore.FILE_NAME,
                {"sha256": digest, "previous": None, "serial": proved.serial,
                 "reason": COMPLETED}, older_key_ok=True,
            )  # fmt: skip
        _record(store, keys.audit, "key_restored", actor, passphrases.NAME,
                {"keystore": digest}, older_key_ok=True)  # fmt: skip
    notes.extend(_left_unopened(store, proved))
    return [
        (
            f"keys restored to {provider.keystore_file} (serial {proved.serial}), "
            "wrapped under a key the new store passphrase gives."
        ),
        *notes,
        (
            "Recovery bundles written before this hold the old key-encryption "
            "key: they still open, and restore the keys they hold. Write a new "
            "one with `keys export-recovery`."
        ),
        f"Start the kernel with {PROVIDER_ENV}={passphrases.NAME}.",
    ]


def restore(
    store: Path,
    environ: Mapping[str, str],
    bundle: Path,
    passphrase: bytes,
    pcrs: str | None = None,
    actor: str = "local",
) -> list[str]:
    """Seal the bundle's key into this TPM, optionally bound to PCRs. An
    unusable old blob is kept under another name, never deleted, and stays
    in place until the new one is proven and swapped in. This is the only
    way to a PCR-bound key: the operator has to hold a bundle that opens and
    matches the data."""
    pcrs = parse_pcrs(pcrs)
    try:
        raw = bundle.read_bytes()
    except OSError as exc:
        raise MigrationError(f"cannot read {bundle}: {exc.strerror}") from None
    if fips.requested(environ) and (
        recovery.format_version(raw) == recovery.SCRYPT_VERSION
    ):
        raise MigrationError(
            f"{bundle} is a format version 1 bundle, derived with scrypt, which is "
            f"not an approved algorithm and cannot be opened with {fips.FIPS_ENV} "
            "set. Restore it on a machine without that setting and export a new "
            "bundle there. Nothing was changed."
        )
    version = recovery.format_version(raw)
    provider = _holder(store, environ)
    if isinstance(provider, passphrases.PassphraseKeyProvider):
        if version != recovery.KEYSTORE_VERSION:
            raise MigrationError(
                f"{bundle} is a format version {version} bundle of one master key; "
                "the passphrase provider restores a version 3 bundle. Nothing was "
                "changed."
            )
        if pcrs:
            raise MigrationError(
                "--pcrs binds a key to a TPM; the passphrase provider has none. "
                "Nothing was changed."
            )
        kek, data = recovery.unwrap_keystore(raw, passphrase)
        return _restore_passphrase(store, provider, kek, data, actor)
    if version == recovery.KEYSTORE_VERSION:
        kek, data = recovery.unwrap_keystore(raw, passphrase)
        return _restore_keystore(store, environ, kek, data, pcrs, actor)
    if provider.has_keystore():
        raise MigrationError(
            f"this store has a keystore, and {bundle} is a format version {version} "
            "bundle of one master key. Restore with a version 3 bundle, written "
            "when the keystore was made or since. Nothing was changed."
        )
    key = recovery.unwrap(raw, passphrase)
    lines = _seal_restored(store, environ, key, pcrs, actor)
    if recovery.format_version(raw) == recovery.SCRYPT_VERSION:
        lines.append(
            "This bundle is format version 1, derived with scrypt. Export a new one "
            "with `keys export-recovery`: new bundles use PBKDF2-HMAC-SHA256."
        )
    return lines


def _seal_restored(
    store: Path,
    environ: Mapping[str, str],
    key: bytes,
    pcrs: str | None,
    actor: str,
) -> list[str]:
    """Seal a key opened from a bundle into this TPM, after checking it is
    the key the stored data needs."""
    try:
        _master_opens(store, key)
    except _NoneOpened as none:
        raise MigrationError(
            f"the bundle's key does not decrypt {none}. Nothing was changed."
        ) from None
    keys_dir = store / "keys"
    plain = keys_dir / "master.key"
    if plain.exists() and not hmac.compare_digest(
        validate_key(plain.read_bytes()), key
    ):
        raise MigrationError(
            f"{plain} holds a different key than the bundle. Nothing was changed."
        )
    make_private_dir(keys_dir)
    provider = TPMKeyProvider.from_env(keys_dir, environ)
    lines, details = _seal_into(provider, key, pcrs)
    if details is not None:
        _record(store, audit_key(key), "key_restored", actor, "tpm2", details)
    return lines


def _seal_into(
    provider: TPMKeyProvider, key: bytes, pcrs: str | None
) -> tuple[list[str], dict | None]:
    """Seal key into the provider's sealed file on this TPM, optionally
    bound to PCRs. Returns the report lines and the details to record, or
    None for the details when the file already held this key as asked.
    A sealed file that unseals here to another key is never replaced; one
    that does not unseal here is kept under another name."""
    # Before anything is renamed or sealed: a bank the chip has not allocated
    # would otherwise fail halfway with the TPM tool's own message.
    problem = missing_pcr_bank(pcrs, provider.identity()["pcr_banks"] if pcrs else [])
    if problem:
        raise MigrationError(f"{problem}. Nothing was changed.")
    if provider.sealed_file.exists():
        try:
            sealed = provider.unseal()
        except KeyProviderError:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            aside = provider.sealed_file.with_name(
                f"{provider.sealed_file.name}.unusable-{stamp}"
            )
            # A leftover link from an interrupted run is the same file and is
            # reused; anything else under that name is not touched.
            if aside.exists() and not os.path.samefile(aside, provider.sealed_file):
                raise MigrationError(f"{aside} already exists") from None
            provider.seal_over(key, pcrs, aside)
            lines = [
                (
                    f"key restored and sealed into the TPM at {provider.sealed_file} "
                    f"(TCTI {provider.tcti})."
                ),
            ]
            if pcrs:
                lines.append(_bound(provider, pcrs))
            lines.append(f"the old sealed file did not unseal here; kept as {aside}.")
            lines.append(f"Start the kernel with {PROVIDER_ENV}=tpm2.")
            return lines, {"pcrs": pcrs, "rebound": False, "set_aside": aside.name}
        if not hmac.compare_digest(sealed, key):
            raise MigrationError(
                f"{provider.sealed_file} already holds a different key that "
                "unseals on this TPM. Nothing was changed."
            )
        if provider.pcrs() == pcrs:
            return [
                f"{provider.sealed_file} already holds this key. Nothing changed."
            ], None
        provider.reseal(key, pcrs)
        return [_bound(provider, pcrs)], {
            "pcrs": pcrs,
            "rebound": True,
            "set_aside": None,
        }
    in_effect, _ = provider.seal(key, pcrs)
    if not hmac.compare_digest(in_effect, key):
        raise MigrationError("another process sealed a different key meanwhile")
    lines = [
        (
            f"key restored and sealed into the TPM at {provider.sealed_file} "
            f"(TCTI {provider.tcti})."
        ),
    ]
    if pcrs:
        lines.append(_bound(provider, pcrs))
    lines.append(f"Start the kernel with {PROVIDER_ENV}=tpm2.")
    return lines, {"pcrs": pcrs, "rebound": False, "set_aside": None}


def _record(
    store: Path,
    mac_key: bytes,
    action: str,
    actor: str,
    resource: str,
    details: dict,
    older_key_ok: bool = False,
):
    """A keyed audit entry for a key command that changed something, under
    the audit MAC key of the keys the command just used; no key material is
    written."""
    try:
        append_audit(
            store / "audit" / "sovereign_audit.log", action, actor, resource, details,
            mac_key, older_key_ok=older_key_ok,
        )  # fmt: skip
    except OSError as exc:
        # The change is made; only its record failed. Say both.
        raise MigrationError(
            f"{action.replace('_', ' ')}: done, but the audit entry could not be "
            f"written ({describe_os_error(exc)}). Fix the audit log, then record it "
            "by hand or keep this output."
        ) from None


def _bound(provider: TPMKeyProvider, pcrs: str | None) -> str:
    if not pcrs:
        return f"{provider.sealed_file} resealed with no PCR policy."
    return (
        f"{provider.sealed_file} is bound to PCRs {pcrs}. If they change (a "
        "firmware, bootloader or kernel update; on a VM or container, the "
        "host's), the key comes back only from the recovery bundle."
    )


def operator_gate(
    command: str,
    store: Path,
    environ: Mapping[str, str],
    pin_file: str | None,
    family: str = "keys",
    tries_read: bool = False,
) -> dict | None:
    """With NGARI_OPERATOR_AUTH=card, the operator's card must sign for this
    command ("<family> <command>") first, and with a roles file the operator
    must hold the role the command needs. Pass and fail both go into the
    audit chain. A roles file with the gate off refuses the command: roles
    that nothing checks would read as a control that is not there. The card's
    tries left are read before the PIN is asked for, unless tries_read says the
    caller did."""
    mode = (environ.get(AUTH_ENV) or "off").strip().lower()
    if mode == "off":
        if os.path.lexists(roles_path(store)):
            raise MigrationError(
                f"roles are set in {roles_path(store)}, so {family} {command} "
                f"needs {AUTH_ENV}=card"
            )
        return None
    if mode != "card":
        raise MigrationError(f"{AUTH_ENV} must be off or card, got {mode!r}")
    action = f"{family} {command}"
    audit_log = store / "audit" / "sovereign_audit.log"
    facts = None
    try:
        load_roles(store)  # checked before the PIN, so a broken file costs no try
        auth = CardAuthenticator.from_env(store / "operators", environ)
        _, expected = auth.certificate()
        if not tries_read:
            card_checks.require_tries(environ)
        try:
            pin = read_passphrase(
                pin_file, confirm=False, prompt="Card PIN: ", option="--pin-file"
            )
        except MigrationError as exc:
            raise OperatorAuthError(str(exc), "no pin") from None
        facts = auth.authenticate(action, store, pin, expect=expected)
        # Read again: a PIN prompt can wait any length of time, and a role
        # taken away meanwhile must count.
        role = authorize(load_roles(store), facts, action)
    except OperatorAuthError as exc:
        # A role refusal comes after the card signed: the operator is known.
        actor = operator_actor(facts) if facts else exc.fingerprint
        append_audit(
            audit_log, "operator_auth", actor, action,
            {"ok": False, "reason": exc.reason},
        )  # fmt: skip
        raise
    except Exception as exc:  # noqa: BLE001 - refuse and record whatever failed
        # Anything else is still a refusal, and still recorded. The type is
        # enough: an exception's text can hold what was being decoded.
        append_audit(
            audit_log, "operator_auth", "unknown", action,
            {"ok": False, "reason": "error"},
        )  # fmt: skip
        raise OperatorAuthError(
            f"the operator check failed with {type(exc).__name__}", "error"
        ) from None
    details = {"ok": True, "subject": facts["subject"]}
    if "user" in facts:  # a named operator: the person is the actor
        details.update(name=facts["name"], fingerprint=facts["fingerprint"])
    if role:
        details["role"] = role
    append_audit(audit_log, "operator_auth", operator_actor(facts), action, details)
    return facts


def operator_actor(operator: dict | None) -> str:
    """The audit actor for what a gated command does: the named operator's
    user id, else the card's fingerprint, else `local` with no gate."""
    if not operator:
        return "local"
    return operator.get("user") or operator["fingerprint"]


def operator_line(operator: dict) -> str:
    fp = operator["fingerprint"][:16]
    if "user" in operator:
        return f"operator: {operator['name']} ({operator['user']}, certificate {fp})"
    return f"operator: {operator['subject']} ({fp})"


def _one_certificate(path: Path):
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise MigrationError(f"cannot read {path}: {exc.strerror}") from None
    try:
        certs = (
            x509.load_pem_x509_certificates(data)
            if b"-----BEGIN" in data
            else [x509.load_der_x509_certificate(data)]
        )
    except ValueError:
        raise MigrationError(f"{path} is not a certificate") from None
    if len(certs) != 1:
        raise MigrationError(
            f"{path} holds {len(certs)} certificates; pin one at a time"
        )
    return certs[0]


def _no_operators_yet(store: Path) -> bool:
    """A store that never had an operator: nothing in operators/, retired/
    included, and no roles file. Only there may an operator be pinned with
    no card to sign for it. A store whose last certificate was retired is
    not one: pinning there would hand its roles to whoever came first."""
    if os.path.lexists(roles_path(store)):
        return False
    operators = store / "operators"
    if not os.path.lexists(operators):
        return True
    return not any(not p.name.startswith(".") for p in operators.iterdir())


ENROL_TOKEN_ENV = (
    "NGARI_ENROL_PKCS11_TOKEN"  # the new operator's token, when not the one in use
)
ENROL_OBJECT_ENV = "NGARI_ENROL_PKCS11_KEY_ID"
SECOND_TOKEN_ENV = "NGARI_SECOND_PKCS11_TOKEN"  # the second admin's card
SECOND_OBJECT_ENV = "NGARI_SECOND_PKCS11_KEY_ID"
POSSESSION_COMMAND = "keys pin-operator possession"


def _card_env(
    environ: Mapping[str, str], token_env: str, key_env: str, prompt: str
) -> dict[str, str]:
    """The settings for another card than the one in use: the token and key id
    the named variables give, else the same reader after the person has swapped
    cards (asked for on a terminal; with none, the card in the reader is read
    as it is, and a wrong card is refused by what is checked next)."""
    env = dict(environ)
    if environ.get(token_env) or environ.get(key_env):
        if environ.get(token_env):
            env[TOKEN_ENV] = environ[token_env]
        if environ.get(key_env):
            env[OBJECT_ID_ENV] = environ[key_env]
    elif sys.stdin.isatty():
        print(prompt, file=sys.stderr)
        input()
    return env


def _record_refusal(
    store: Path, reason: str, user: str, fingerprint: str, quiet: bool = False
) -> None:
    """An operator_pin_refused entry. Not written when quiet (a card-check that
    records nothing)."""
    if quiet:
        return
    with contextlib.suppress(OSError):
        append_audit(
            store / "audit" / "sovereign_audit.log", "operator_pin_refused", "local",
            user, {"reason": reason, "fingerprint": fingerprint},
        )  # fmt: skip


def check_card(
    store: Path,
    environ: Mapping[str, str],
    pin_file: str | None,
    *,
    expect: str | None,
    user: str,
    count_low_ok: bool,
    command: str,
    record: bool,
    strict: bool = True,
    pin_option: str = "--card-pin-file",
    proof_for: tuple[str, str, str | None] | None = None,
) -> tuple[dict, dict, list[str]]:
    """The checks on a card that is to be enrolled or recorded, in the order
    that spends nothing before the PIN: its certificate (equal to expect, a
    fingerprint, when one is given); its tries left; whether a factory PIN,
    PUK or management key is set where the card says so; then, with the PIN
    sent once and never again, a signature that proves it holds the key; and
    last, that the PIN just proved is not a factory value. Returns the card's
    facts, what goes into the audit entry and the factory findings of a check
    that is not strict (a strict one refuses on any of them). MigrationError
    when the card is refused, after an operator_pin_refused entry (kept only
    when record says so). With proof_for (a kind, a user and a node id or None), the
    signature is the card's proof under ngari-card-proof-v1 and the entry
    details carry it as `proof`."""
    auth = CardAuthenticator.from_env(store / "operators", environ)
    fp = "-"

    def refuse(reason: str, message: str):
        _record_refusal(store, reason, user, fp, quiet=not record)
        raise MigrationError(message)

    try:
        _, fp = auth.certificate()
    except OperatorAuthError as exc:
        refuse("possession", str(exc))
    if expect is not None and fp != expect:
        refuse("possession", f"the card's certificate {fp[:16]} is not the one given")
    try:
        state = card_checks.require_tries(
            environ, enrolment=True, count_low_ok=count_low_ok
        )
    except OperatorAuthError as exc:
        refuse(exc.reason, str(exc))
    notes: list[str] = []
    problem = card_checks.factory_problem(state)
    if problem and strict:
        refuse(*problem)
    if problem:
        notes.append(problem[1])
    try:
        pin = read_passphrase(
            pin_file, confirm=False, prompt="Card PIN: ", option=pin_option
        )
    except MigrationError as exc:
        refuse("possession", str(exc))
    try:
        facts = auth.check(store, pin, command, expect=fp, proof_for=proof_for)
    except OperatorAuthError as exc:
        refuse("possession", str(exc))
    if facts["fingerprint"] != fp:
        refuse("possession", "the card in the reader is not the one that was checked")
    if card_checks.is_factory_pin(pin):
        message = "the card's PIN is a factory value; change it with the card's tools"
        if strict:
            refuse("factory pin", message)
        notes.append(message)
    if not state.fully_read:
        notes.append(
            "the PUK and the management key could not be read, so a factory PIN "
            "is only partly tested for"
        )
    audit = {
        "possession": "checked",
        "factory_pin": "not accepted" if state.fully_read else "partly tested",
    }
    if "proof" in facts:
        audit["proof"] = facts["proof"]
    return facts, audit, notes


def _possession_recorded(store: Path, card: dict, mac_key: bytes | None = None) -> bool:
    """Whether the audit log shows the card, as presented, proved to hold its
    key. A log that cannot be read says no. Read under mac_key, a line whose
    MAC does not check does not count; without it (a store that has no key) a
    line that only carries a `mac` field counts. A line with no MAC counts in
    both, as the kernel reads it too."""
    try:
        return pinning_records.View(store, mac_key=mac_key).possession_checked(
            card["user"], card["fingerprint"]
        )
    except (OSError, ValueError, KeyError, TypeError, cs.SettingsError):
        return False


def sign_pinning(
    store: Path,
    environ: Mapping[str, str],
    kind: str,
    subject_user: str,
    subject_fingerprint: str,
    pin_file: str | None,
    second_pin_file: str | None,
    command: str,
    second_user: str | None = None,
    mac_key: bytes | None = None,
) -> tuple[dict, dict]:
    """Two admins of different persons, each with a card, sign the record for
    a pin or an admin grant, each presenting a PIN once. The first admin's card
    is the one in use and this stands in for the gate; the second admin's is
    named by NGARI_SECOND_PKCS11_TOKEN and _KEY_ID, or swapped in at the
    reader, and must be the operator second_user names, which is checked before
    their PIN is asked for. The record is verified as the kernel will before it
    is returned (read under mac_key, as for _possession_recorded):
    (the first admin's facts, {record, sha256, second}) or MigrationError."""
    roles = load_roles(store)
    audit_log = store / "audit" / "sovereign_audit.log"
    action = f"keys {command}"
    try:
        node = node_id.read_node(store)
    except node_id.NodeIdError:
        node = None
    if roles is None or node is None:
        _record_refusal(store, "second admin", subject_user, subject_fingerprint)
        raise MigrationError(
            "a console version exists, and a record by two admins needs a roles "
            "file and a node id here. Nothing was changed."
        )
    signatures, firsts, persons = [], [], set()
    for number, label in enumerate(("first", "second")):
        env = environ
        if number:
            env = _card_env(
                environ, SECOND_TOKEN_ENV, SECOND_OBJECT_ENV,
                "Insert the second admin's card, then press Enter.",
            )  # fmt: skip
        auth = CardAuthenticator.from_env(store / "operators", env)
        facts = None

        def message_for(user, name, fingerprint, signed_at, nonce):
            return pinning_records.pinning_message(
                pinning_records.pinning_body(
                    kind, subject_user, subject_fingerprint, node, user, name,
                    fingerprint, signed_at, nonce,
                )
            )  # fmt: skip

        try:
            card = auth.presented()
            if card["problem"]:
                raise OperatorAuthError(card["problem"], "not pinned")
            if "user" not in card:
                raise OperatorAuthError(
                    "the card in the reader has no named operator", "not named"
                )
            if number and card["user"] != second_user:
                raise OperatorAuthError(
                    "the card in the reader is not the second admin named by "
                    "--second-user",
                    "second admin",
                )
            if card["person"] in persons:
                raise OperatorAuthError(
                    "the second admin is the same person as the first", "second admin"
                )
            if not _possession_recorded(store, card, mac_key):
                raise OperatorAuthError(
                    f"the card of {card['user']} was not proved to hold its key; "
                    "run keys card-check --record with it first",
                    "possession",
                    card["fingerprint"],
                )
            card_checks.require_tries(env)
            try:
                pin = read_passphrase(
                    pin_file if number == 0 else second_pin_file,
                    confirm=False,
                    prompt=f"{label.capitalize()} admin's card PIN: ",
                    option="--pin-file" if number == 0 else "--second-pin-file",
                )
            except MigrationError as exc:
                raise OperatorAuthError(str(exc), "no pin") from None
            facts = auth.sign_named(
                message_for, pin, roles, pinning_records.ADMIN,
                purpose=f"vouch for {subject_user}", expect=card["fingerprint"],
            )  # fmt: skip
        except OperatorAuthError as exc:
            actor = operator_actor(facts) if facts else exc.fingerprint
            append_audit(
                audit_log, "operator_auth", actor, action,
                {"ok": False, "reason": exc.reason},
            )  # fmt: skip
            if number or exc.reason == "second admin":
                reason = (
                    exc.reason
                    if exc.reason in ("locked", "final try")
                    else "second admin"
                )
                _record_refusal(store, reason, subject_user, subject_fingerprint)
            raise
        append_audit(
            audit_log, "operator_auth", facts["user"], action,
            {
                "ok": True, "name": facts["name"], "fingerprint": facts["fingerprint"],
                "role": pinning_records.ADMIN,
            },
        )  # fmt: skip
        persons.add(card["person"])
        firsts.append(facts)
        signatures.append(
            {k: facts[k] for k in ("user", "signed_at", "nonce", "signature")}
        )
    data = pinning_records.record_bytes(
        kind, subject_user, subject_fingerprint, signatures
    )
    try:
        pinning_records.verify_record(
            store,
            json.loads(data),
            kind,
            subject_user,
            subject_fingerprint,
            pinning_records.View(store, mac_key=mac_key),
        )
    except (pinning_records.PinningError, OperatorAuthError, OSError, ValueError):
        _record_refusal(store, "second admin", subject_user, subject_fingerprint)
        raise MigrationError(
            "the two signatures do not make a record the kernel accepts (each "
            "signer must be an admin, of a different person, whose own pinning and "
            "grant stand). Nothing was changed."
        ) from None
    second = {
        "user": firsts[1]["user"],
        "fingerprint": firsts[1]["fingerprint"],
    }
    return firsts[0], {
        "record": data,
        "sha256": pinning_records.record_sha256(data),
        "second": second,
    }


def _admin_grant_subject(
    store: Path, user: str, given: str, mac_key: bytes | None = None
):
    """(kind, user, fingerprint) of the grant that needs two admins, or None
    when this set-roles is not an admin grant or no console version exists.
    MigrationError for a user who is not a named operator. Whether a console
    version exists is read under mac_key, as in pin_operator and set_roles."""
    problem = user_id_problem(user)
    if problem:
        raise MigrationError(problem)
    try:
        after = parse_roles(given)
    except ValueError as exc:
        raise MigrationError(str(exc)) from None
    try:
        held = (load_roles(store) or {}).get(user, [])
    except OperatorAuthError:
        return None  # the gate refuses a roles file that does not read
    if "admin" not in after or "admin" in held:
        return None
    if not pinning_records.console_exists(store, mac_key):
        return None
    for fingerprint, ident in load_identities(store / "operators").items():
        if ident["user"] == user:
            return pinning_records.GRANT, user, fingerprint
    raise MigrationError(
        f"{user} is not a named operator; pin them first (keys pin-operator)"
    )


def pin_plan(
    store: Path,
    cert_file: Path,
    user: str,
    name: str | None,
    replaces: str | None = None,
    cert=None,
):
    """Everything pin_operator checks before it writes: the certificate and its
    fingerprint, the printed name and the person, or MigrationError. It makes
    no change and asks for no PIN, so a card is asked for nothing that a bad
    option would have refused."""
    cert = _one_certificate(cert_file) if cert is None else cert
    fp = cert.fingerprint(hashes.SHA256()).hex()
    _check_validity(cert, fp)
    _check_key(cert, fp)
    problem = user_id_problem(user)
    if problem:
        raise MigrationError(problem)
    name = subject(cert).strip() if name is None else name.strip()
    problem = name_problem(name)
    if problem:
        raise MigrationError(problem)
    operators = store / "operators"
    identities = load_identities(operators)
    person = None
    if replaces is not None:
        if user_id_problem(replaces) or replaces == user:
            raise MigrationError(f"--replaces {replaces!r} is not another user id")
        earlier = [i for i in identities.values() if i["user"] == replaces]
        if not earlier:
            raise MigrationError(
                f"there is no operator {replaces} to replace (their .json must be "
                "kept, retired or not). Nothing was changed."
            )
        person = earlier[0].get("person", replaces)
    named = identities.get(fp)
    if named:
        raise MigrationError(
            f"certificate {fp[:16]} is already pinned for {named['user']} "
            f"({named['name']}). Nothing was changed."
        )
    if (operators / f"{user}.json").exists():
        raise MigrationError(
            f"{operators / f'{user}.json'} already exists. Nothing was changed."
        )
    left = (load_roles(store) or {}).get(user)
    if left:
        raise MigrationError(
            f"{user} still has roles in {roles_path(store)} ({', '.join(left)}) "
            f"from an earlier operator; clear them first (keys set-roles --user "
            f"{user} --roles none). Nothing was changed."
        )
    return cert, fp, name, person


def pin_operator(
    store: Path,
    cert_file: Path,
    user: str,
    name: str | None,
    actor: str = "local",
    replaces: str | None = None,
    *,
    card: dict | None = None,
    pinning: dict | None = None,
    cert=None,
    entries: CommandEntries | None = None,
) -> list[str]:
    """Pin a certificate for a named operator: <user>.pem (unless the
    certificate is already pinned in another file) and <user>.json with the
    user id and printed name, both new files, mode 0600, never overwritten.
    The printed name defaults to the certificate's common name. replaces
    names the user id of the same person's earlier card: the new id carries
    that person, so applications can tell the two apart from two people.

    card holds what the card check found (possession, factory_pin) and goes
    into the audit entry. Once a console version exists the pin needs pinning,
    the two admins' record (bytes, the second admin's user and fingerprint):
    the record is written first and the kernel refuses an identity without
    it. Whether a console version exists is read under the entries' key.
    cert is the certificate already read and checked against the card, so
    the file is not read again. entries writes the audit entry under the
    audit key the command loaded; without it the key is loaded here from the
    environment, as the command line does."""
    entries = entries or CommandEntries.load(store, os.environ)
    entries.begin()
    operators = store / "operators"
    cert, fp, name, person = pin_plan(store, cert_file, user, name, replaces, cert)
    if pinning is None and pinning_records.console_exists(store, entries.key):
        raise MigrationError(
            "a console version exists, so a new operator needs two admins of "
            "different persons. Nothing was changed."
        )
    pinned = load_pinned(operators)
    make_private_dir(operators)
    lines = []
    made: list[Path] = []
    details = {"name": name, "fingerprint": fp}
    if person:
        details.update(replaces=replaces, person=person)
    if card:
        details.update(card)
    if pinning:
        details.update(second=pinning["second"], pinning_sha256=pinning["sha256"])
    try:
        if pinning:
            record_file = pinning_records.record_path(store, pinning_records.PIN, user)
            existed = os.path.lexists(record_file)
            try:
                cs.write_atomic(record_file, pinning["record"], exclusive=True)
            except FileExistsError:
                if record_file.read_bytes() != pinning["record"]:
                    raise MigrationError(
                        f"{record_file} already exists. Nothing was changed."
                    ) from None
            except BaseException:
                # The link may have been made before the directory sync failed.
                if not existed and os.path.lexists(record_file):
                    made.append(record_file)
                raise
            else:
                made.append(record_file)
            lines.append(f"pinning record for {user} written by two admins.")
        if fp in pinned:
            lines.append(
                f"certificate {fp[:16]} was already pinned; adding its operator."
            )
        else:
            pem = operators / f"{user}.pem"
            if not publish_new_file(pem, cert.public_bytes(serialization.Encoding.PEM)):
                raise MigrationError(f"{pem} already exists. Nothing was changed.")
            made.append(pem)
            lines.append(f"certificate {fp[:16]} pinned as {pem}.")
        identity = operators / f"{user}.json"
        if not publish_new_file(identity, identity_bytes(user, name, fp, person)):
            raise MigrationError(f"{identity} appeared meanwhile. Nothing was changed.")
        made.append(identity)
        lines.append(f"operator {user}: {name}, recorded in {identity}.")
        _append_or_fail(entries, "operator_pinned", actor, user, details)
    except BaseException as exc:
        if entries.wrote() is not False:
            if not isinstance(exc, Exception):
                raise
            raise _maybe_written("operator pinned", exc) from None
        left = _undo_files(made)
        if not isinstance(exc, Exception):
            raise
        if left:
            raise MigrationError(
                f"operator not pinned ({_why(exc)}), but these could not be "
                f"removed: {', '.join(map(str, left))}. Remove them, then pin again."
            ) from None
        if isinstance(exc, _EntryFailed):
            raise MigrationError(
                f"operator not pinned: the audit entry could not be written "
                f"({exc.why}). The files it made were removed; run the "
                "command again once the audit log and key are fixed."
            ) from None
        raise
    return lines


def _undo_files(made: list[Path]) -> list[Path]:
    """Remove the files a command made, newest first, then sync the
    directories they were in. The paths that could not be removed, or whose
    directory could not be synced."""
    left = []
    folders = []
    for path in reversed(made):
        try:
            os.unlink(path)
        except FileNotFoundError:
            continue
        except OSError:
            left.append(path)
            continue
        if path.parent not in folders:
            folders.append(path.parent)
    for folder in folders:
        try:
            _sync_directory(folder)
        except OSError:
            left.append(folder)
    return left


def _read_if_there(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _restore_roles(store: Path, prior, updated: dict, loaded) -> list[Path]:
    """Put roles.json back as it was before a change whose entry was not
    written: the file that was there (or none) in place of this call's content.
    A file that holds neither, because someone else wrote it meanwhile, is
    left and named."""
    path = roles_path(store)
    try:
        now = _read_if_there(path)
        if now == prior:
            return []
        if now != roles_bytes(updated):
            return [path]
        if loaded is None:
            os.unlink(path)
            with contextlib.suppress(OSError):
                _sync_directory(path.parent)  # the content is back
        else:
            write_roles(store, loaded)
    except OSError:
        return [path]
    return []


def _gate_takes(cert, fp: str) -> bool:
    try:
        _check_validity(cert, fp)
        _check_key(cert, fp)
    except OperatorAuthError:
        return False
    return True


def _shown(granted: list[str]) -> str:
    return ", ".join(granted) if granted else "no roles"


def list_operators(store: Path, environ: Mapping[str, str], now=None) -> list[str]:
    """Each named operator with when the audit log last shows them in use,
    and whether the idle limit has disabled them."""
    identities = sorted(
        load_identities(store / "operators").values(), key=lambda i: i["user"]
    )
    limit = idle_days(environ)
    seen = last_seen(store)
    now = now or datetime.now(timezone.utc)
    lines = [
        f"idle limit: {limit} days ({IDLE_ENV})"
        if limit
        else f"no idle limit ({IDLE_ENV} is not set)"
    ]
    for identity in identities:
        user = identity["user"]
        when = seen.get(user)
        if when is None:
            line = f"{user}: {identity['name']}; no record of use"
            idle = True
        else:
            days = (now - when).days
            line = (
                f"{user}: {identity['name']}; last seen "
                f"{when:%Y-%m-%dT%H:%M:%SZ} ({days} days ago)"
            )
            idle = limit is not None and now - when > timedelta(days=limit)
        lines.append(f"{line}; DISABLED as idle" if limit and idle else line)
    if not identities:
        lines.append("no named operators.")
    return lines


def reactivate(
    store: Path,
    user: str,
    actor: str = "local",
    entries: CommandEntries | None = None,
) -> list[str]:
    """Record that an administrator vouches for a named operator again, which
    starts their idle time afresh. Changes no file but the audit log. The
    entry is written under the audit key entries holds, else the one loaded
    here from the environment, as the command line does."""
    entries = entries or CommandEntries.load(store, os.environ)
    entries.begin()
    problem = user_id_problem(user)
    if problem:
        raise MigrationError(problem)
    named = {i["user"] for i in load_identities(store / "operators").values()}
    if user not in named:
        raise MigrationError(
            f"{user} is not a named operator; pin them first (keys pin-operator)"
        )
    try:
        entries.append("operator_reactivated", actor, user, {})
    except (OSError, KeyProviderError) as exc:
        if entries.wrote() is not False:
            raise _maybe_written(f"{user} reactivated", exc) from None
        raise MigrationError(
            f"{user} was not reactivated: the audit entry could not be written "
            f"({_entry_failure(exc)})"
        ) from None
    return [f"operator {user} reactivated; their idle time starts again now."]


def _roles_the_log_names(
    store: Path, user: str, after: list[str], key
) -> list[str] | None:
    """The roles the log's last counted roles_changed entry for user gives,
    when the log and a file that holds `after` disagree on whether user is an
    admin; None when the log names user in no entry or agrees."""
    view = pinning_records.View(store, mac_key=key)
    events = view.roles.get(user)
    if not events or (view.admin_since(user) is not None) == ("admin" in after):
        return None
    last = events[-1].entry["details"].get("to")
    return [r for r in last if isinstance(r, str)] if isinstance(last, list) else []


def set_roles(
    store: Path,
    user: str,
    given: str,
    actor: str = "local",
    *,
    gated: bool = False,
    grant: dict | None = None,
    entries: CommandEntries | None = None,
) -> list[str]:
    """Set a named operator's roles (comma-separated, or none) in roles.json,
    recorded with the roles before and after. Refused when it would leave no
    admin, since then nobody could change roles again.

    gated: the command line checked actor at the card gate before this was
    called. The roles in force are read again under the lock, and if roles
    were set meanwhile, actor must hold admin in them.

    When roles.json already holds the roles asked for but the log's last
    counted word on the user disagrees on admin, the change is written to the
    log (from the log's roles to the asked ones), so posture's check of the
    two can pass again.

    Once a console version exists, adding admin needs grant: the two admins'
    record (bytes, sha256 and the second admin), which is stored with the grant
    and which the kernel verifies. The console's own roles are never set here
    (parse_roles refuses them). Whether a console
    version exists is read under the key entries holds (see
    _admin_grant_subject), and the entry is written under it; without
    entries it is loaded here, as the command line does."""
    entries = entries or CommandEntries.load(store, os.environ)
    entries.begin()
    problem = user_id_problem(user)
    if problem:
        raise MigrationError(problem)
    try:
        after = parse_roles(given)
    except ValueError as exc:
        raise MigrationError(str(exc)) from None
    operators = store / "operators"
    identities = load_identities(operators)
    pinned = load_pinned(operators)
    named = {i["user"] for i in identities.values()}
    # Only a named operator whose pinned certificate the gate would take,
    # in date and with a key it accepts, can pass it.
    active = {
        i["user"]
        for fp, i in identities.items()
        if fp in pinned and _gate_takes(pinned[fp], fp)
    }
    with roles_lock(store):
        loaded = load_roles(store)
        if gated and loaded is not None and "admin" not in loaded.get(actor, []):
            if actor == "local":
                raise MigrationError(
                    f"roles were set in {roles_path(store)} while this ran, so keys "
                    f"set-roles needs {AUTH_ENV}=card. Nothing changed."
                )
            raise MigrationError(
                f"roles were set in {roles_path(store)} after the card check, and "
                f"{actor} does not hold admin in them. Nothing changed."
            )
        current = loaded or {}
        before = current.get(user, [])
        if before == after:
            # The file already holds these roles. When the log's last counted
            # word on this user disagrees on admin (the file was edited by
            # hand, or its entry was not written), an entry is written that
            # brings the log to the file, under the rules of any change.
            before = _roles_the_log_names(store, user, after, entries.key)
            if before is None:
                return [f"{user} already has {_shown(after)}. Nothing changed."]
        if after and user not in named:
            raise MigrationError(
                f"{user} is not a named operator; pin them first (keys pin-operator)"
            )
        adding_admin = "admin" in after and "admin" not in before
        if (
            adding_admin
            and grant is None
            and pinning_records.console_exists(store, entries.key)
        ):
            raise MigrationError(
                "a console version exists, so granting admin needs two admins of "
                "different persons. Nothing changed."
            )
        updated = {**current, user: after}
        if not any("admin" in updated.get(user, []) for user in active):
            raise MigrationError(
                "that would leave no admin who can pass the gate (a named "
                "operator with a pinned certificate that is in date and has a key "
                "the gate accepts), and nobody could change roles again. Nothing "
                "changed."
            )
        details = {"from": before, "to": after}
        made: list[Path] = []
        prior = _read_if_there(roles_path(store))
        try:
            if adding_admin and grant is not None:
                make_private_dir(store / pinning_records.GRANTS_DIR)
                make_private_dir(store / pinning_records.GRANTS_DIR / user)
                grant_file = pinning_records.grant_record_path(
                    store, user, grant["sha256"]
                )
                if publish_new_file(grant_file, grant["record"]):
                    made.append(grant_file)
                details.update(second=grant["second"], grant_sha256=grant["sha256"])
            write_roles(store, updated)
            _append_or_fail(entries, "roles_changed", actor, user, details)
        except BaseException as exc:
            if entries.wrote() is not False:
                if not isinstance(exc, Exception):
                    raise
                raise _maybe_written("roles changed", exc) from None
            left = _undo_files(made) + _restore_roles(store, prior, updated, loaded)
            if not isinstance(exc, Exception):
                raise
            if left:
                raise MigrationError(
                    f"roles not changed ({_why(exc)}), but these could not be put "
                    f"back: {', '.join(map(str, left))}. Put the roles file back "
                    "by hand, then run set-roles again."
                ) from None
            if isinstance(exc, _EntryFailed):
                raise MigrationError(
                    f"roles not changed: the audit entry could not be written "
                    f"({exc.why}). Run the same set-roles again once the audit "
                    "log and key are fixed."
                ) from None
            raise
    return [f"{user}: {_shown(before)} -> {_shown(after)}."]


def list_roles(store: Path) -> list[str]:
    """Each named operator with their roles, and roles left for a user id
    whose operator file is gone."""
    identities = sorted(
        load_identities(store / "operators").values(), key=lambda i: i["user"]
    )
    roles = load_roles(store)
    lines = []
    if roles is None:
        lines.append(
            f"no roles file ({roles_path(store)}): with {AUTH_ENV}=card any "
            "pinned operator passes the gate."
        )
        roles = {}
    for identity in identities:
        user = identity["user"]
        lines.append(f"{user}: {identity['name']}; {_shown(roles.get(user, []))}")
    for user in sorted(set(roles) - {i["user"] for i in identities}):
        lines.append(f"{user}: no operator file; {_shown(roles[user])}")
    if not identities and not roles:
        lines.append("no named operators.")
    return lines


def _chosen_pcrs(given: str | None, environ: Mapping[str, str]) -> str | None:
    """--pcrs, else NGARI_TPM_PCRS; 'none' in either means no PCR policy."""
    chosen = given if given is not None else environ.get(PCRS_ENV)
    if chosen is not None and chosen.strip().lower() == "none":
        return None
    return chosen


def card_check(
    store: Path,
    environ: Mapping[str, str],
    pin_file: str | None,
    out: str | None,
    *,
    record: bool = False,
    count_low_ok: bool = False,
) -> list[str]:
    """The card signs a fresh challenge with the PIN and the signature is
    checked against the card's certificate. With out, the verified
    certificate is written there (mode 0600, never overwritten). The card's
    tries left are read first where its model allows, and a PIN that is down
    to two tries, blocked or (when the count is low) after a wrong entry is not
    asked for. With record, the card must be a pinned operator's, a factory PIN
    is refused as at enrolment, and operator_card_checked is written with the
    card's signed proof (a body naming the node, the user, the certificate, the
    time and a fresh nonce), which the card signs in place of the challenge."""
    operators = store / "operators"
    user = "-"
    entries = None
    node = None
    if record:
        try:
            _, fp0 = CardAuthenticator.from_env(operators, environ).certificate()
        except OperatorAuthError as exc:
            raise MigrationError(str(exc)) from None
        named = load_identities(operators).get(fp0)
        if named is None or fp0 not in load_pinned(operators):
            raise MigrationError(
                f"certificate {fp0[:16]} is not a named operator here; pin it first "
                "(keys pin-operator)"
            )
        user = named["user"]
        entries = load_command_entries(store, environ, user, fp0)
        try:
            node = node_id.read_node(store)
        except node_id.NodeIdError as exc:
            raise MigrationError(str(exc)) from None
    try:
        facts, audit, notes = check_card(
            store, environ, pin_file,
            expect=fp0 if record else None, user=user, count_low_ok=count_low_ok,
            command=CARD_CHECK, record=record, strict=record, pin_option="--pin-file",
            proof_for=(PROOF_KIND, user, node) if record else None,
        )  # fmt: skip
    except OperatorAuthError as exc:
        raise MigrationError(str(exc)) from None
    fp = facts["fingerprint"]
    if record:
        try:
            entries.append(
                "operator_card_checked", user, user, {"fingerprint": fp, **audit}
            )
        except (OSError, KeyProviderError) as exc:
            if entries.wrote() is not False:
                raise _maybe_written("card checked", exc) from None
            raise MigrationError(
                f"card checked, but the audit entry could not be written "
                f"({_entry_failure(exc)}). Fix the audit log and key, then run the "
                "check again."
            ) from None
    lines = [
        (
            f"card: {facts['subject']} ({facts['key']}), certificate {fp[:16]}, "
            f"valid {facts['not_before'][:10]} to {facts['not_after'][:10]}"
        ),
        (
            "signature: the card signed a fresh challenge with the PIN, and it "
            "verifies against the card's certificate"
        ),
        f"pinned on this store: {'yes' if facts['pinned'] else 'no'} ({operators})",
    ]
    if out:
        try:
            created = publish_new_file(Path(out), facts["pem"])
        except OSError as exc:
            raise MigrationError(f"cannot write {out}: {exc.strerror}") from None
        if not created:
            raise MigrationError(f"{out} already exists; it was not overwritten")
        lines.append(
            f"certificate written to {out}. To pin it: keys pin-operator --cert "
            f"{out} --user ID (or copy it into {operators}/ with mode 0600)."
        )
    elif not facts["pinned"]:
        lines.append(
            f"To pin it, run again with --out FILE and copy the file into {operators}/."
        )
    lines.append(f"factory PIN: {audit['factory_pin']}")
    lines.extend(f"note: {n}" for n in notes)
    if record:
        lines.append(f"recorded for {user}: possession checked.")
    return lines


# The most a passphrase or PIN file may hold, as for the store's own
# passphrase file.
MAX_SECRET_FILE_BYTES = 4096


def read_passphrase(
    path: str | None,
    *,
    confirm: bool,
    prompt: str = "Recovery passphrase: ",
    option: str = "--passphrase-file",
) -> bytes:
    """From a file (one trailing newline dropped) or the terminal. Never from
    argv or the environment. A file group or others can read or write, or
    that another user owns, is refused, as is one larger than any
    passphrase: a secret others can read is none. It is checked by name, so
    that a shared FIFO is never waited on, and again once open, so that the
    file read is the file checked."""
    what = "PIN" if "PIN" in prompt else "passphrase"
    if path:
        try:
            problem = passphrases.secret_file_problem(path, os.stat(path), what)
            if problem:
                raise MigrationError(problem)
            with open(path, "rb") as f:
                problem = passphrases.secret_file_problem(
                    path, os.fstat(f.fileno()), what
                )
                if problem:
                    raise MigrationError(problem)
                data = f.read(MAX_SECRET_FILE_BYTES + 1)
        except OSError as exc:
            raise MigrationError(f"cannot read {path}: {exc.strerror}") from None
        if len(data) > MAX_SECRET_FILE_BYTES:
            raise MigrationError(f"{path} is too large to hold a {what}")
        return data.removesuffix(b"\n").removesuffix(b"\r")
    if not sys.stdin.isatty():
        raise MigrationError(f"no terminal: give the {what} with {option}")
    first = getpass.getpass(prompt).encode()
    if confirm and getpass.getpass("Again: ").encode() != first:
        raise MigrationError("the passphrases did not match")
    return first


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos keys", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="show where the master key is held")
    check = sub.add_parser(
        "selftest",
        help="run the tpm2 key lifecycle against the TPM in a scratch directory",
    )
    check.add_argument("--json", action="store_true", help="print the report as JSON")
    check.add_argument(
        "--pcrs",
        default=None,
        help=f"also test a PCR policy, e.g. sha256:7 (default ${PCRS_ENV}; 'none' for no PCR step)",
    )
    card = sub.add_parser(
        "card-check",
        help="prove the PIV/CAC card signs with its certificate's key; changes nothing",
    )
    card.add_argument(
        "--pin-file", help="file holding the card PIN (else the terminal)"
    )
    card.add_argument("--out", help="write the verified certificate here, for pinning")
    card.add_argument(
        "--record",
        action="store_true",
        help="for a pinned operator: refuse a factory PIN as at enrolment and "
        "record the check (operator_card_checked)",
    )
    card.add_argument(
        "--count-low-ok",
        action="store_true",
        help="go on when a wrong PIN was entered since the last right one",
    )
    pin = sub.add_parser(
        "pin-operator",
        help="pin a certificate for a named operator (user id and printed name)",
    )
    pin.add_argument(
        "--cert", required=True, help="certificate file, as card-check --out writes it"
    )
    pin.add_argument(
        "--user", required=True, help="user id: 1 to 64 letters, digits, . _ -"
    )
    pin.add_argument(
        "--name", help="printed name (default the certificate's common name)"
    )
    pin.add_argument(
        "--replaces",
        help="user id of this person's earlier card (a reissue); the new id is the same person",
    )
    pin.add_argument(
        "--card-pin-file", help="file holding the PIN of the card being enrolled"
    )
    pin.add_argument(
        "--second-pin-file",
        help="file holding the second admin's PIN, once a console version exists",
    )
    pin.add_argument(
        "--second-user",
        help="user id of the second admin, once a console version exists",
    )
    pin.add_argument(
        "--count-low-ok",
        action="store_true",
        help="go on when a wrong PIN was entered on the new card since the last right one",
    )
    pin.add_argument(
        "--without-card",
        action="store_true",
        help="pin the certificate with no card check; the operator is recorded as "
        "not checked and holds no console role",
    )
    sub.add_parser("roles", help="list named operators and their roles")
    sub.add_parser("operators", help="list named operators and when each was last seen")
    react = sub.add_parser(
        "reactivate", help=f"let an operator disabled as idle in again ({IDLE_ENV})"
    )
    react.add_argument("--user", required=True, help="the operator's user id")
    setr = sub.add_parser(
        "set-roles",
        help="set a named operator's roles (admin, author, reviewer, approver, sponsor)",
    )
    setr.add_argument("--user", required=True, help="the operator's user id")
    setr.add_argument("--roles", required=True, help="comma-separated roles, or none")
    setr.add_argument(
        "--second-user",
        help="user id of the second admin, when granting admin once a console "
        "version exists",
    )
    setr.add_argument(
        "--second-pin-file",
        help="file holding the second admin's PIN, when granting admin once a "
        "console version exists",
    )
    migrate_cmd = sub.add_parser(
        "migrate",
        help="seal master.key into the TPM, keeping it; with --keystore, turn "
        "the sealed master key into a keystore",
    )
    migrate_cmd.add_argument(
        "--keystore",
        action="store_true",
        help="make a keystore of the sealed master key (needs --bundle-out)",
    )
    migrate_cmd.add_argument(
        "--bundle-out", help="with --keystore: recovery bundle file to create first"
    )
    migrate_cmd.add_argument(
        "--passphrase-file", help="with --keystore: file holding the passphrase"
    )
    sub_rotate = sub.add_parser(
        "rotate",
        help="give a store with a keystore a new records key; the old one "
        "stays to read what it wrote",
    )
    sub_rotate.add_argument(
        "--purpose",
        choices=ROTATABLE,
        default="records",
        help="which key to rotate (default records)",
    )
    sub_rotate.add_argument(
        "--kek",
        action="store_true",
        help="rotate the key-encryption key instead: every working key is "
        "wrapped under a new one (needs --bundle-out)",
    )
    sub_rotate.add_argument(
        "--bundle-out", help="with --kek: recovery bundle file to create first"
    )
    sub_rotate.add_argument(
        "--passphrase-file", help="with --kek: file holding the bundle's passphrase"
    )
    sub_rotate.add_argument(
        "--new-passphrase-file",
        help="with --kek on the passphrase provider: file holding the new store "
        "passphrase (else the terminal)",
    )
    sub_rotate.add_argument(
        "--rewrite",
        action="store_true",
        help="with the records key: then re-encrypt every stored record under it",
    )
    sub_retire = sub.add_parser(
        "retire",
        help="mark a read-only key as not needed; it stays, wrapped",
    )
    sub_retire.add_argument("key_id", metavar="ID", help="the key's id")
    sub_destroy = sub.add_parser(
        "destroy", help="remove a retired key from the keystore, for good"
    )
    sub_destroy.add_argument("key_id", metavar="ID", help="the key's id")
    sub_destroy.add_argument(
        "--confirm", metavar="ID", help="the same id again: this cannot be undone"
    )
    sub_rewrite = sub.add_parser(
        "rewrite",
        help="re-encrypt under the active records key every record an older key wrote",
    )
    accept = sub.add_parser(
        "accept-keystore",
        help="record the keystore in place as the one this store runs on",
    )
    export = sub.add_parser(
        "export-recovery", help="write a passphrase-wrapped copy of the key"
    )
    export.add_argument("--out", required=True, help="bundle file to create")
    export.add_argument("--passphrase-file", help="file holding the passphrase")
    rest = sub.add_parser("restore", help="seal the key from a bundle into this TPM")
    rest.add_argument("--bundle", required=True, help="recovery bundle to read")
    rest.add_argument("--passphrase-file", help="file holding the passphrase")
    rest.add_argument(
        "--pcrs",
        default=None,
        help=f"bind to PCRs, e.g. sha256:7 (default ${PCRS_ENV}; 'none' for no policy)",
    )
    for gated in (
        pin, setr, react, migrate_cmd, sub_rotate, sub_rewrite, sub_retire,
        sub_destroy, accept, export, rest,
    ):  # fmt: skip
        gated.add_argument(
            "--pin-file", help=f"card PIN, when {AUTH_ENV}=card (else the terminal)"
        )
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    # status, roles and operators do no cryptography and stay available to
    # diagnose a machine that FIPS mode refuses.
    if args.command not in ("status", "roles", "operators"):
        try:
            fips.require(env)
        except KeyProviderError as exc:
            print(f"{args.command}: {exc}", file=sys.stderr)
            return 1

    if args.command == "status":
        try:
            facts = status(store, env)
        except OSError as exc:
            print(f"status: {describe_os_error(exc)}", file=sys.stderr)
            return 1
        print(json.dumps(facts, indent=2))
        return 0
    if args.command in ("roles", "operators"):
        try:
            if args.command == "roles":
                lines = list_roles(store)
            else:
                lines = list_operators(store, env)
        except (MigrationError, KeyProviderError) as exc:
            print(f"{args.command}: {exc}", file=sys.stderr)
            return 1
        except OSError as exc:
            print(f"{args.command}: {describe_os_error(exc)}", file=sys.stderr)
            return 1
        for line in lines:
            print(line)
        return 0
    if args.command == "card-check":
        # Reads only the card and the list of pinned certificates, so it needs
        # no gate; pinning stays a file an administrator copies.
        try:
            lines = card_check(
                store, env, args.pin_file, args.out,
                record=args.record, count_low_ok=args.count_low_ok,
            )  # fmt: skip
        except (MigrationError, KeyProviderError) as exc:
            print(f"card-check: {exc}", file=sys.stderr)
            return 1
        except OSError as exc:
            print(f"card-check: {describe_os_error(exc)}", file=sys.stderr)
            return 1
        for line in lines:
            print(line)
        return 0
    if args.command == "selftest":
        # Never reads the store or its key, so the operator gate does not apply.
        from .selftest import format_report, run_selftest

        if args.json:
            report = run_selftest(env, _chosen_pcrs(args.pcrs, env))
            print(json.dumps(report, indent=2))
        else:
            # Each line as soon as it is known; the summary at the end.
            report = run_selftest(
                env, _chosen_pcrs(args.pcrs, env), lambda line: print(line, flush=True)
            )
            print(format_report(report)[-1])
        return 0 if report["passed"] else 1
    lines: list[str] = []  # shown also when a run that reports as it goes stops
    try:
        # The first operator is pinned with no card to sign for it; after
        # that, pinning another is gated like a key command, and once a console
        # version exists it and any admin grant need two admins instead.
        first = args.command == "pin-operator" and _no_operators_yet(store)
        plan = None
        needs_two = None
        record = None
        entries = None
        if args.command == "pin-operator":
            # Read and checked before any PIN is asked for, and not read again.
            plan = pin_plan(store, Path(args.cert), args.user, args.name, args.replaces)
            entries = load_command_entries(store, env, args.user, plan[1])
            if pinning_records.console_exists(store, entries.key):
                needs_two = (pinning_records.PIN, args.user, plan[1])
        elif args.command in ("set-roles", "reactivate"):
            # The audit key is loaded before the gate asks for a PIN.
            entries = CommandEntries.load(store, env)
            if args.command == "set-roles":
                needs_two = _admin_grant_subject(
                    store, args.user, args.roles, entries.key
                )
        if needs_two:
            operator, record = sign_pinning(
                store, env, *needs_two, args.pin_file, args.second_pin_file,
                args.command, args.second_user, entries.key,
            )  # fmt: skip
        else:
            operator = (
                None
                if first
                else operator_gate(args.command, store, env, args.pin_file)
            )
        actor = operator_actor(operator)
        if operator:
            print(operator_line(operator))
        if args.command == "pin-operator":
            if args.without_card:
                print(
                    "warning: the new card was not checked: no proof that its holder "
                    "has its key, and no check for a factory PIN",
                    file=sys.stderr,
                )
                card = {"possession": "not checked"}
            else:
                card_env = _card_env(
                    env, ENROL_TOKEN_ENV, ENROL_OBJECT_ENV,
                    "Insert the new operator's card, then press Enter.",
                )  # fmt: skip
                try:
                    node = node_id.read_node(store)
                except node_id.NodeIdError as exc:
                    raise MigrationError(str(exc)) from None
                _, card, notes = check_card(
                    store, card_env, args.card_pin_file,
                    expect=plan[1], user=args.user, count_low_ok=args.count_low_ok,
                    command=POSSESSION_COMMAND, record=True,
                    proof_for=(PROOF_ENROLMENT, args.user, node),
                )  # fmt: skip
                for note in notes:
                    print(f"warning: {note}", file=sys.stderr)
            lines = pin_operator(
                store, Path(args.cert), args.user, args.name, actor, args.replaces,
                card=card, pinning=record, cert=plan[0], entries=entries,
            )  # fmt: skip
        elif args.command == "set-roles":
            lines = set_roles(
                store,
                args.user,
                args.roles,
                actor,
                gated=True,
                grant=record,
                entries=entries,
            )
        elif args.command == "reactivate":
            lines = reactivate(store, args.user, actor, entries)
        elif args.command == "migrate" and args.keystore:
            if not args.bundle_out:
                raise MigrationError(
                    "--keystore needs --bundle-out: a keystore is never made "
                    "without a recovery bundle of its key-encryption key"
                )
            secret = read_passphrase(args.passphrase_file, confirm=True)
            lines = migrate_keystore(store, env, Path(args.bundle_out), secret, actor)
        elif args.command == "migrate":
            if args.bundle_out or args.passphrase_file:
                raise MigrationError(
                    "--bundle-out and --passphrase-file go with --keystore"
                )
            lines = migrate(store, env, actor)
        elif args.command == "accept-keystore":
            lines = accept_keystore(store, env, actor)
        elif args.command == "rotate" and args.kek:
            if args.rewrite or args.purpose != "records":
                raise MigrationError(
                    "--kek rotates the key-encryption key alone; --purpose and "
                    "--rewrite are for a working key"
                )
            if not args.bundle_out:
                raise MigrationError(
                    "--kek needs --bundle-out: earlier recovery bundles stop "
                    "opening the keystore, so a new one is written first"
                )
            fresh = None
            if args.new_passphrase_file:
                fresh = passphrases.PassphraseKeyProvider(
                    store / "keys"
                ).new_passphrase(args.new_passphrase_file)
            secret = read_passphrase(args.passphrase_file, confirm=True)
            lines = rotate_kek(
                store, env, Path(args.bundle_out), secret, actor, new_passphrase=fresh
            )
        elif args.command == "rotate":
            if args.bundle_out or args.passphrase_file or args.new_passphrase_file:
                raise MigrationError(
                    "--bundle-out, --passphrase-file and --new-passphrase-file go "
                    "with --kek"
                )
            if args.rewrite and args.purpose != "records":
                raise MigrationError(
                    "--rewrite moves stored records; agent state is moved to a "
                    "new state key with `state rewrite`"
                )
            lines = rotate(store, env, args.purpose, actor)
            if args.rewrite:
                rewrite_records(store, env, actor, lines=lines)
        elif args.command == "rewrite":
            rewrite_records(store, env, actor, lines=lines)
        elif args.command == "retire":
            lines = retire(store, env, args.key_id, actor)
        elif args.command == "destroy":
            lines = destroy(store, env, args.key_id, args.confirm, actor)
        elif args.command == "export-recovery":
            secret = read_passphrase(args.passphrase_file, confirm=True)
            lines = export_recovery(store, env, Path(args.out), secret, actor)
        else:
            secret = read_passphrase(args.passphrase_file, confirm=False)
            chosen = _chosen_pcrs(args.pcrs, env)
            lines = restore(store, env, Path(args.bundle), secret, chosen, actor)
    except (MigrationError, KeyProviderError) as exc:
        for line in lines:
            print(line)
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        for line in lines:
            print(line)
        print(f"{args.command}: {describe_os_error(exc)}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0
