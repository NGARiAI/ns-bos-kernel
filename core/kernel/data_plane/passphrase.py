"""The passphrase key provider, for a machine with no TPM.

The store's working keys are in a keystore, wrapped under a key-encryption
key that is on no disk: it is derived each time from an operator's
passphrase with PBKDF2-HMAC-SHA256 (SP 800-132) and a random salt kept
beside the keystore. A copy of the data directory opens nothing without the
passphrase.

The passphrase is typed at a terminal, or read from a file whose path is
given, such as a credential the service manager supplies or removable
media. It is never taken from an environment variable. A store on this
provider therefore cannot start with nobody there unless something outside
the kernel hands it the passphrase, and a passphrase file kept on the same
disk as the data protects nothing: both are said in the errors and the
report, not left to be found out.

A forgotten passphrase is opened by nothing here. The recovery bundle is
the way back, as it is for a TPM that is gone.
"""

import base64
import binascii
import contextlib
import fcntl
import getpass
import hashlib
import json
import logging
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from . import keystore, rng
from .keys import (
    SEALED_NAME,
    KeyNotProvisionedError,
    KeyProvider,
    KeyProviderError,
    WorkingKeys,
    _sync_directory,
    _write_synced,
    make_private_dir,
    publish_new_file,
)

logger = logging.getLogger(__name__)

NAME = "passphrase"
PASSPHRASE_FILE_ENV = "NGARI_PASSPHRASE_FILE"
PARAMS_NAME = "kek.passphrase.json"
# A store's first keystore, written here before the audit log records it
# and moved to keystore.json after: the log never names a keystore whose
# keys are not on disk.
FIRST_NAME = "keystore.json.first"
# How to go on when the keystore a cut-short first start left cannot be
# opened. Moving that file aside alone gives a store no start accepts: the
# audit log holds an entry under the audit key it held.
_CUT_SHORT = (
    'see "A first start that was cut short" in docs/KEY_PROVIDERS.md; moving '
    "this file aside alone does not make a store that starts."
)
PARAMS_VERSION = 1
PARAMS_FIELDS = frozenset({"version", "kdf", "salt"})
KDF_NAME = "pbkdf2-hmac-sha256"
ITERATIONS = 600_000
# Bounds on what the salt file may ask for, so a crafted one costs bounded time.
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000
SALT_BYTES = 16
MIN_PASSPHRASE = 12
MAX_PASSPHRASE_BYTES = 4096
PROMPT = "Store passphrase: "
NEW_PROMPT = "New store passphrase: "
UNATTENDED = (
    "the passphrase provider cannot start unattended: it needs the passphrase "
    f"typed at a terminal, or {PASSPHRASE_FILE_ENV} naming a file that holds it. "
    "A machine that must start with nobody there and has no TPM gets no "
    "protection at rest from this provider."
)


def _from_terminal(confirm: bool) -> bytes:
    if not sys.stdin.isatty():
        raise KeyProviderError(UNATTENDED)
    first = getpass.getpass(PROMPT).encode()
    if confirm and getpass.getpass("Again: ").encode() != first:
        raise KeyProviderError("the passphrases did not match")
    return first


def secret_file_problem(path, st: os.stat_result, what: str) -> str | None:
    """Why the file with this status must not be taken as a secret, or None.
    Group and others may neither read nor write it, and it must belong to
    the user this process runs as: its owner can read and change it
    whatever its mode."""
    mode = st.st_mode & 0o777
    if mode & 0o077:
        return (
            f"{path} can be read or changed by others (mode {oct(mode)}); "
            f"make it owner-only (0600) before it is used as a {what}"
        )
    if st.st_uid != os.geteuid():
        return (
            f"{path} belongs to another user (uid {st.st_uid}), who can read and "
            f"change it; a {what} file must belong to the user the kernel runs as"
        )
    return None


def _from_file(path: Path) -> bytes:
    """The passphrase in a file only its owner can read, without the line
    ending. A file others can read, or another user owns, is refused: it is
    no secret. It is checked by name, so that a shared FIFO is never waited
    on, and again once open, so that the file read is the file checked."""
    try:
        problem = secret_file_problem(path, path.stat(), "passphrase")
        if problem:
            raise KeyProviderError(problem)
        with open(path, "rb") as f:
            problem = secret_file_problem(path, os.fstat(f.fileno()), "passphrase")
            if problem:
                raise KeyProviderError(problem)
            data = f.read(MAX_PASSPHRASE_BYTES + 1)
    except OSError as exc:
        raise KeyProviderError(
            f"cannot read the passphrase file {path}: {exc.strerror}"
        ) from None
    if len(data) > MAX_PASSPHRASE_BYTES:
        raise KeyProviderError(f"{path} is too large to be a passphrase")
    return data.removesuffix(b"\n").removesuffix(b"\r")


def derive(passphrase: bytes, salt: bytes, iterations: int) -> bytes:
    """The 32-byte key-encryption key a passphrase gives."""
    return hashlib.pbkdf2_hmac("sha256", passphrase, salt, iterations, dklen=32)


def new_params() -> tuple[bytes, bytes, int]:
    """(file bytes, salt, iterations) for a new key-encryption key."""
    salt = rng.random_bytes(SALT_BYTES)
    body = {
        "version": PARAMS_VERSION,
        "kdf": {"name": KDF_NAME, "iterations": ITERATIONS},
        "salt": base64.b64encode(salt).decode(),
    }
    return (json.dumps(body, sort_keys=True) + "\n").encode(), salt, ITERATIONS


class PassphraseKeyProvider(keystore.KeystoreHolder, KeyProvider):
    """A keystore under a key-encryption key derived from a passphrase.
    Fails closed: a wrong passphrase, a missing salt or a keystore that does
    not open stops the start, and no key is made in its place."""

    name = NAME

    def __init__(self, keys_dir: Path, *, passphrase_file=None, prompt=None):
        self.keys_dir = Path(keys_dir)
        self.keystore_file = self.keys_dir / keystore.FILE_NAME
        self.params_file = self.keys_dir / PARAMS_NAME
        self.kek_file = self.params_file
        self.plain_file = self.keys_dir / "master.key"
        self.passphrase_file = Path(passphrase_file) if passphrase_file else None
        self._prompt = prompt or _from_terminal
        self._passphrase: bytes | None = None
        self._opened = False
        # Called with (sha256, serial, audit key, reason) before a keystore
        # this provider makes is put in place, so it is in the audit log
        # first. The data plane sets it.
        self.announce = None

    @classmethod
    def from_env(
        cls, keys_dir: Path, environ: Mapping[str, str] | None = None
    ) -> "PassphraseKeyProvider":
        env = os.environ if environ is None else environ
        return cls(keys_dir, passphrase_file=env.get(PASSPHRASE_FILE_ENV, "").strip())

    def __repr__(self) -> str:
        return f"PassphraseKeyProvider({str(self.keys_dir)!r})"

    # -- the passphrase ------------------------------------------------------

    def passphrase(self, *, new: bool = False) -> bytes:
        """The passphrase, read once: from the file when one is named, else
        at the terminal, twice when it is a new one. At least
        MIN_PASSPHRASE characters."""
        if self._passphrase is None:
            if self.passphrase_file is not None:
                given = _from_file(self.passphrase_file)
            else:
                given = self._prompt(new)
            if len(given) < MIN_PASSPHRASE:
                raise KeyProviderError(
                    f"the passphrase must be at least {MIN_PASSPHRASE} characters"
                )
            self._passphrase = given
        return self._passphrase

    def new_passphrase(self, path=None) -> bytes:
        """A passphrase to replace the store's: from the file at path, else
        typed twice at the terminal. At least MIN_PASSPHRASE characters."""
        if path:
            given = _from_file(Path(path))
        else:
            if not sys.stdin.isatty():
                raise KeyProviderError(
                    "no terminal: give the new store passphrase in a file named "
                    f"by {PASSPHRASE_FILE_ENV}"
                )
            given = getpass.getpass(NEW_PROMPT).encode()
            if getpass.getpass("Again: ").encode() != given:
                raise KeyProviderError("the passphrases did not match")
        if len(given) < MIN_PASSPHRASE:
            raise KeyProviderError(
                f"the passphrase must be at least {MIN_PASSPHRASE} characters"
            )
        return given

    def use_passphrase(self, given: bytes) -> None:
        """Take given as the store passphrase from here on: after the
        key-encryption key was changed to the one it gives."""
        self._passphrase = given

    def _read_params(self, path: Path | None = None) -> tuple[bytes, int]:
        """(salt, iterations) from a salt file, the one in use when none is
        named. Raises KeyProviderError when it is missing or is not one."""
        path = self.params_file if path is None else path
        try:
            with open(path, "rb") as f:
                raw = f.read(4097)
        except FileNotFoundError:
            other = self.keys_dir / "kek.sealed"
            held = (
                " (kek.sealed is there: the tpm2 provider's)" if other.exists() else ""
            )
            raise KeyProviderError(
                f"{self.keystore_file} is in place and the salt its "
                f"key-encryption key is derived with is not at {path}"
                f"{held}. Restore the store from a recovery bundle."
            ) from None
        except OSError as exc:
            raise KeyProviderError(f"cannot read {path}: {exc.strerror}") from None
        try:
            body = json.loads(raw)
            if not isinstance(body, dict) or set(body) != PARAMS_FIELDS:
                raise ValueError("fields")
            if type(body["version"]) is not int or body["version"] != PARAMS_VERSION:
                raise ValueError("unknown format version")
            kdf = body["kdf"]
            if not isinstance(kdf, dict) or set(kdf) != {"name", "iterations"}:
                raise ValueError("kdf")
            iterations = kdf["iterations"]
            if kdf["name"] != KDF_NAME or type(iterations) is not int:
                raise ValueError("unsupported kdf")
            if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
                raise ValueError("kdf parameters out of range")
            salt = base64.b64decode(body["salt"], validate=True)
            if len(salt) < SALT_BYTES:
                raise ValueError("salt too short")
        except (ValueError, TypeError, binascii.Error, RecursionError) as exc:
            raise KeyProviderError(
                f"{path} is not a valid salt file ({type(exc).__name__})"
            ) from None
        return salt, iterations

    # -- KeystoreHolder ------------------------------------------------------

    def kek_from(self, path: Path) -> bytes:
        """The key the store passphrase gives with the salt in path."""
        salt, iterations = self._read_params(path)
        return derive(self.passphrase(), salt, iterations)

    def prepare_kek(self, new_passphrase: bytes | None = None):
        """The key-encryption key new_passphrase gives with a new salt, and
        how to hold it: write() puts the salt beside the one in use, and
        read_back() derives the key again from what was written."""
        if new_passphrase is None:
            raise KeyProviderError("a new store passphrase is needed")
        params, salt, iterations = new_params()
        pending = self.next_kek_file()

        def write() -> None:
            try:
                made = publish_new_file(pending, params)
            except OSError as exc:
                raise KeyProviderError(
                    f"cannot write {pending}: {exc.strerror}"
                ) from None
            if not made:
                raise KeyProviderError(f"{pending} already exists")

        def read_back() -> bytes:
            return derive(new_passphrase, *self._read_params(pending))

        return derive(new_passphrase, salt, iterations), write, read_back

    def fresh(self) -> "PassphraseKeyProvider":
        """A provider that reads the salt and derives the key again. It
        keeps the passphrase already given, so nobody is asked twice."""
        again = PassphraseKeyProvider(
            self.keys_dir, passphrase_file=self.passphrase_file, prompt=self._prompt
        )
        again._passphrase = self._passphrase
        return again

    def open_keystore(self) -> keystore.Keystore:
        try:
            return super().open_keystore()
        except keystore.KeystoreError as exc:
            if "does not open this keystore" not in str(exc):
                raise
            raise KeyProviderError(
                f"the passphrase does not open {self.keystore_file}: it is wrong, "
                "or the keystore is under another passphrase"
            ) from None

    def write_params(self, data: bytes) -> None:
        """Put the salt file in place in one rename, synced."""
        tmp = self.params_file.with_name(
            f".{PARAMS_NAME}.{os.getpid()}.{rng.random_hex(4)}.new"
        )
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            _write_synced(fd, data)
            os.replace(tmp, self.params_file)
            _sync_directory(self.keys_dir)
        except OSError as exc:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise KeyProviderError(
                f"cannot write {self.params_file}: {exc.strerror}"
            ) from None

    # -- KeyProvider ---------------------------------------------------------

    def load_or_create(self, *, may_create: bool = True) -> bytes:
        raise KeyProviderError(
            "the passphrase provider holds a keystore; there is no single master "
            "key to return"
        )

    def working_keys(self, *, may_create: bool = True) -> WorkingKeys:
        if not self.has_keystore():
            if not may_create:
                raise KeyNotProvisionedError(f"no keystore at {self.keystore_file}")
            self._create()
        keys = keystore.working_keys(self.open_keystore())
        self._opened = True
        return keys

    def _create(self) -> None:
        """Make a store's first keystore: three random keys under a key the
        passphrase gives with a new salt. Never beside another provider's
        key, which would leave two keys and nothing to tell which the data
        needs."""
        from .tpm import KEK_NAME  # the tpm2 provider's key-encryption key

        for other in (
            self.plain_file,
            self.keys_dir / SEALED_NAME,
            self.keys_dir / KEK_NAME,
        ):
            if other.exists():
                raise KeyProviderError(
                    f"a key of another provider exists at {other}. Refusing to "
                    "make a keystore beside it."
                )
        passphrase = self.passphrase(new=True)
        params, salt, iterations = new_params()
        store = keystore.create(keystore.make_key(p) for p in keystore.PURPOSES)
        data = keystore.dump(store, derive(passphrase, salt, iterations))
        try:
            make_private_dir(self.keys_dir)
            fd = os.open(
                self.keys_dir / keystore.LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600
            )
        except OSError as exc:
            raise KeyProviderError(
                f"cannot use {self.keys_dir}: {exc.strerror}"
            ) from None
        try:
            # One maker at a time: the salt and the keystore go together.
            fcntl.flock(fd, fcntl.LOCK_EX)
            if self.has_keystore():
                return  # another process made it meanwhile; that one is opened
            first = self.keys_dir / FIRST_NAME
            if first.exists():
                # A first start that was cut short wrote this keystore and
                # may have recorded it: it is finished, never replaced.
                data, store = self._left_first(first)
            else:
                self.write_params(params)
                try:
                    publish_new_file(first, data)
                except OSError as exc:
                    raise KeyProviderError(
                        f"cannot write {first}: {exc.strerror}"
                    ) from None
            if self.announce is not None:
                self.announce(
                    keystore.digest(data), store.serial,
                    keystore.working_keys(store).audit, "created",
                )  # fmt: skip
            try:
                os.replace(first, self.keystore_file)
            except OSError as exc:
                raise KeyProviderError(
                    f"cannot write {self.keystore_file}: {exc.strerror}"
                ) from None
            try:
                _sync_directory(self.keys_dir)
            except OSError as exc:
                # In place, and recorded: the kernel runs on it. A power cut
                # before the directory reaches the disk leaves the file at
                # its first name, and the next start moves it again.
                logger.warning(
                    "%s is in place and %s could not be synced: %s",
                    self.keystore_file, self.keys_dir, exc.strerror,
                )  # fmt: skip
        finally:
            os.close(fd)

    def _left_first(self, first: Path) -> tuple[bytes, keystore.Keystore]:
        """The keystore a cut-short first start left at first, opened with
        the passphrase and the salt that start wrote before it."""
        try:
            data = first.read_bytes()
        except OSError as exc:
            raise KeyProviderError(f"cannot read {first}: {exc.strerror}") from None
        if not self.params_file.exists():
            raise KeyProviderError(
                f"{first} was left by a first start that was cut short, and the "
                f"salt it needs is not at {self.params_file}: put that file back. "
                "If it is lost, " + _CUT_SHORT
            )
        salt, iterations = self._read_params()
        try:
            store = keystore.load(data, derive(self.passphrase(), salt, iterations))
        except keystore.KeystoreError as exc:
            raise KeyProviderError(
                f"{first} was left by a first start that was cut short and does "
                f"not open: {exc}. Start with the passphrase the store was first "
                "started with. If it is lost, " + _CUT_SHORT
            ) from None
        return data, store

    def describe(self) -> dict:
        modes = []
        for path in (self.params_file, self.keystore_file):
            try:
                modes.append(path.stat().st_mode & 0o777)
            except OSError:
                modes.append(None)
        try:
            facts = keystore.summary(self.read_keystore())
        except KeyProviderError:
            facts = None
        plaintext = self.plain_file.exists()
        return {
            "provider": self.name,
            "hardware_bound": False,
            "at_rest": (
                "working keys in a keystore, wrapped under a key-encryption key "
                "derived from an operator passphrase (PBKDF2-HMAC-SHA256); that "
                "key is not on disk"
            ),
            "salt_file": str(self.params_file),
            "salt_file_mode": oct(modes[0]) if modes[0] is not None else None,
            "keystore_file": str(self.keystore_file),
            "keystore_file_mode": oct(modes[1]) if modes[1] is not None else None,
            "keystore": facts
            and {
                "serial": facts["serial"],
                "changed": facts["changed"],
                "sha256": facts["sha256"],
                "keys": len(facts["keys"]),
            },
            "passphrase_from": "file" if self.passphrase_file else "terminal",
            # A file hands the passphrase over with nobody there; whether
            # that file is kept apart from the data is not something the
            # kernel can see.
            "starts_unattended": self.passphrase_file is not None,
            "plaintext_key_present": plaintext,
            "opened_this_process": self._opened,
            # A change of the key-encryption key that was cut short: the
            # store opens, and `keys rotate --kek` run again finishes it.
            "kek_change_pending": self.next_kek_file().exists(),
            "ok": (
                modes == [0o600, 0o600]
                and facts is not None
                and not plaintext
                and self._opened
                and not self.next_kek_file().exists()
            ),
        }
