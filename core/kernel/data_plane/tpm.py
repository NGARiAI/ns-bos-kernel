"""Master key sealed to a TPM 2.0 through the tpm2-tools command line.

The key is sealed in a keyedhash object under an ECC P-256 storage primary in
the owner hierarchy. The primary is recreated from a pinned template on every
use, so nothing is written to TPM NV memory and all objects are transient. The
sealed public and private parts are kept in <keys dir>/master.key.sealed.

The key passes through tool stdin and stdout only: never argv, never a file,
never a log line or an exception. A sealed key is bound to the chip's owner
seed. A replaced board or a reset owner hierarchy makes it unrecoverable
without a recovery bundle.

A new store gets a keystore at its first start: random records, state and
audit keys, wrapped under a random key-encryption key sealed in kek.sealed.
A store that holds anything already is started as it was made.
"""

import base64
import binascii
import contextlib
import fcntl
import grp
import hmac
import json
import logging
import math
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import final

from . import keystore, rng
from .keys import (
    PROVIDER_ENV,
    SEALED_NAME,
    KeyNotProvisionedError,
    KeyProvider,
    KeyProviderError,
    WorkingKeys,
    _sync_directory,
    _write_synced,
    make_private_dir,
    publish_new_file,
    validate_key,
)

logger = logging.getLogger(__name__)

TCTI_ENV = "NGARI_TPM_TCTI"
TIMEOUT_ENV = "NGARI_TPM_TIMEOUT"
DEFAULT_TCTI = "device:/dev/tpmrm0"
DEFAULT_TIMEOUT = 30.0
FORMAT_VERSION = 1
# A keystore's key-encryption key is sealed in a file of its own, in the
# same format under another version number, so neither is taken for the other.
KEK_NAME = "kek.sealed"
KEK_FORMAT_VERSION = 2
LOCK_NAME = keystore.LOCK_NAME
# A new store's first keystore, written here before the audit log records it
# and moved to keystore.json after: the log never names a keystore whose
# keys are not on disk.
FIRST_NAME = "keystore.json.first"
# What a first start that was killed while it wrote one of its two files
# leaves beside them: the name the file is written under before it is linked
# into place. Such a file is in use by nothing.
_LEFT_TEMPORARY = re.compile(
    r"\.(?:kek\.sealed|keystore\.json\.first)\.[0-9]+\.[0-9a-f]{8}\.tmp"
)
# How to go on when what a cut-short first start left cannot be opened.
# Moving one file aside alone gives a store no start accepts: the audit log
# may hold an entry under the audit key the keystore held.
_CUT_SHORT = (
    'see "A tpm2 first start that was cut short" in docs/KEY_PROVIDERS.md; moving '
    "this file aside alone does not make a store that starts."
)
# Where an operator goes when a store holds what a key made and no key is
# in its keys directory.
_KEYS_LOST = 'see "A tpm2 first start that was cut short" in docs/KEY_PROVIDERS.md.'
# The most that is read of a sealed file: one is a few hundred bytes.
MAX_SEALED_BYTES = 64 * 1024
# The passphrase provider's salt file: a keystore beside it is not this
# provider's to open or to seal a key for.
PASSPHRASE_SALT_NAME = "kek.passphrase.json"
# What is a key of a store made another way, as far as a first start is
# concerned: a file under one of these names.
_OTHER_KEYS = frozenset(
    {"master.key", SEALED_NAME, keystore.FILE_NAME, PASSPHRASE_SALT_NAME}
)

# Pinned so that a tpm2-tools upgrade cannot change the parent and orphan the
# sealed key. Changing any of these values orphans every key sealed before.
PRIMARY_TEMPLATE = (
    "-C", "o", "-g", "sha256", "-G", "ecc256:null:aes128cfb", "-a",
    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt",
)  # fmt: skip
# The node's signing key: an ECDSA P-256 primary under the owner hierarchy.
# The chip derives a primary from its seed and this template, so the same key
# comes back each time it is made and nothing is stored, in the chip or on
# disk. It signs and does nothing else; the storage primary cannot sign.
NODE_KEY_TEMPLATE = (
    "-C", "o", "-g", "sha256", "-G", "ecc256:ecdsa-sha256:null", "-a",
    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|sign",
)  # fmt: skip
SEALED_ATTRIBUTES = "fixedtpm|fixedparent|userwithauth|noda"
# With a PCR policy the key opens only through a policy session: no auth value.
POLICY_ATTRIBUTES = "fixedtpm|fixedparent|noda"
PCRS_ENV = "NGARI_TPM_PCRS"
_PCRS = re.compile(r"sha256:(?:[0-9]|1[0-9]|2[0-3])(?:,(?:[0-9]|1[0-9]|2[0-3]))*")

TOOLS = (
    "tpm2_createprimary",
    "tpm2_readpublic",
    "tpm2_create",
    "tpm2_load",
    "tpm2_unseal",
    "tpm2_flushcontext",
    "tpm2_startauthsession",
    "tpm2_policypcr",
    "tpm2_getcap",
    "tpm2_sign",
)

_PROPERTY = re.compile(
    r"^(TPM2_PT_[A-Z0-9_]+):\n\s+raw: (\S+)(?:\n\s+value: (.*))?", re.MULTILINE
)


_BANK = re.compile(r"^\s*-\s*(\w+):\s*\[([^\]]*)\]", re.MULTILINE)


def parse_pcr_banks(getcap: str) -> list[str]:
    """The PCR banks with at least one PCR allocated, from `tpm2_getcap pcrs`.
    A bank listed with an empty selection is not allocated."""
    return [bank for bank, pcrs in _BANK.findall(getcap) if pcrs.strip()]


def missing_pcr_bank(pcrs: str | None, banks: list[str]) -> str | None:
    """Why a PCR selection cannot be used on a TPM with these allocated banks,
    or None. Some chips leave a bank, often sha256, unallocated."""
    if not pcrs:
        return None
    bank = pcrs.split(":", 1)[0]
    if bank in banks:
        return None
    return (
        f"the TPM has no allocated {bank} PCR bank, so a {bank} PCR policy cannot "
        f"be used (allocated: {', '.join(banks) or 'none'})"
    )


def parse_identity(getcap: str) -> dict:
    """Maker, model and firmware from `tpm2_getcap properties-fixed` output.
    Firmware is reported as raw words: their layout is vendor-specific."""
    props = {
        name: (raw, (value or "").strip().strip('"'))
        for name, raw, value in _PROPERTY.findall(getcap)
    }

    def value(name: str) -> str:
        return props.get(name, ("", ""))[1]

    vendor = "".join(value(f"TPM2_PT_VENDOR_STRING_{i}") for i in range(1, 5))
    return {
        "manufacturer": value("TPM2_PT_MANUFACTURER"),
        "vendor": vendor.strip(),
        "family": value("TPM2_PT_FAMILY_INDICATOR"),
        "revision": value("TPM2_PT_REVISION"),
        "firmware": " ".join(
            props[name][0]
            for name in ("TPM2_PT_FIRMWARE_VERSION_1", "TPM2_PT_FIRMWARE_VERSION_2")
            if name in props
        ),
    }


def _word_text(raw: str, *, padded_only: bool) -> str | None:
    """The ASCII of a 32-bit property word given as 0x..., or None when it is
    not one. With padded_only only trailing NUL and space padding is dropped,
    and a NUL left in the text (a leading or embedded one) gives None;
    otherwise every NUL is dropped."""
    try:
        if not raw.lower().startswith("0x"):
            return None
        data = int(raw, 16).to_bytes(4, "big")
        if not padded_only:
            return data.replace(b"\0", b"").decode("ascii")
        data = data.rstrip(b"\0 ")
        return None if b"\0" in data else data.decode("ascii")
    except (ValueError, OverflowError, UnicodeDecodeError):
        return None


def parse_maker(getcap: str) -> dict | None:
    """The TPM's manufacturer ID and vendor string from `tpm2_getcap
    properties-fixed` output, or None when the manufacturer is not there. Both
    are read from the raw words, not from the quoted text: the ID is
    TPM2_PT_MANUFACTURER with its trailing NUL and space padding dropped (a
    leading or embedded NUL is not an ID), and the vendor string is
    TPM2_PT_VENDOR_STRING_1 to 4 joined, with runs of spaces made one."""
    words = {name: raw for name, raw, _ in _PROPERTY.findall(getcap)}
    ident = _word_text(words.get("TPM2_PT_MANUFACTURER", ""), padded_only=True)
    if not ident or not ident.isprintable():
        return None
    parts = [
        _word_text(words.get(f"TPM2_PT_VENDOR_STRING_{i}", "0x0"), padded_only=False)
        for i in range(1, 5)
    ]
    vendor = " ".join(("".join(p or "" for p in parts)).split())
    return {"id": ident, "vendor": vendor}


def parse_pcrs(value: str | None) -> str | None:
    """A PCR selection in the sha256 bank ("sha256:7" or "sha256:0,7"), or None.

    On a VM or container the TPM's PCRs are the host's boot measurements, so a
    host firmware or kernel update changes them. A key sealed against them then
    comes back only from a recovery bundle.
    """
    if value is None or not value.strip():
        return None
    value = value.strip().lower()
    if not _PCRS.fullmatch(value):
        raise KeyProviderError(
            f"PCR selection must look like sha256:7 or sha256:0,7 (PCRs 0-23), "
            f"got {value!r}"
        )
    indexes = value.split(":", 1)[1].split(",")
    if len(set(indexes)) != len(indexes):
        raise KeyProviderError(f"PCR selection repeats a PCR: {value!r}")
    return value


def chosen_pcrs(value: str | None) -> str | None:
    """The PCR selection a setting asks for: "none", like no value, asks for
    no PCR policy."""
    if value is not None and value.strip().lower() == "none":
        return None
    return parse_pcrs(value)


def resource_managed(tcti: str) -> bool:
    """True when transient objects die with the client: the kernel resource
    manager (/dev/tpmrm*) or tpm2-abrmd. Everything else is flushed by hand."""
    kind, _, conf = tcti.partition(":")
    if kind == "tabrmd":
        return True
    return kind == "device" and Path(conf.split(",")[0]).name.startswith("tpmrm")


def device_problem(tcti: str) -> str | None:
    """Why this process cannot open a device TCTI's path, or None. Checks
    the file only; nothing is sent to a TPM."""
    kind, _, conf = tcti.partition(":")
    if kind != "device":
        return None
    path = Path(conf or "/dev/tpm0")  # the device TCTI's own default
    try:
        st = path.stat()
    except FileNotFoundError:
        return (
            f"{path} does not exist: no TPM is exposed there (in a container, pass "
            "the host's /dev/tpmrm0 through; on a board, enable the TPM or fTPM)"
        )
    except OSError as exc:
        return f"cannot inspect {path}: {exc.strerror}"
    if os.access(path, os.R_OK | os.W_OK):
        return None
    owner = _name(pwd.getpwuid, st.st_uid)
    group = _name(grp.getgrgid, st.st_gid)
    return (
        f"this process (uid {os.getuid()}) cannot open {path} ({owner}:{group}, "
        f"mode {oct(st.st_mode & 0o777)}); run the kernel as a user in the "
        f"{group} group, or as {owner}"
    )


def _name(lookup, number: int) -> str:
    try:
        return lookup(number)[0]
    except KeyError:
        return str(number)


def _error_line(stderr: bytes, secret: bytes | None) -> str:
    """The tool's own ERROR line, printable and short, with no key bytes."""
    text = stderr.decode("utf-8", "replace")
    if secret:
        text = text.replace(secret.decode("ascii", "replace"), "[key]")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    errors = [ln for ln in lines if ln.startswith("ERROR")]
    line = (errors or lines or ["no error output"])[0]
    line = line.removeprefix("ERROR:").strip()
    return "".join(ch if ch.isprintable() else "?" for ch in line)[:200]


class KeystoreInPlace(KeyProviderError):
    """The store's keys are in a keystore: there is no single master key."""


class TPMKeyProvider(keystore.KeystoreHolder, KeyProvider):
    """Fernet key sealed to a TPM 2.0. Fails closed: there is no fallback."""

    name = "tpm2"

    def __init__(
        self,
        keys_dir: Path,
        *,
        tcti: str = DEFAULT_TCTI,
        timeout: float = DEFAULT_TIMEOUT,
        sealed_name: str = SEALED_NAME,
        version: int = FORMAT_VERSION,
    ):
        self.keys_dir = Path(keys_dir)
        self.sealed_file = self.keys_dir / sealed_name
        self.version = version
        self.keystore_file = self.keys_dir / keystore.FILE_NAME
        self.kek_file = self.keys_dir / KEK_NAME
        self.plain_file = self.keys_dir / "master.key"
        self.tcti = tcti
        self.timeout = timeout
        self._unsealed = False
        # What the TPM named as its maker in the session of the last unseal
        # this provider made: {"id", "vendor"}, or None when none was read.
        # It is read inside that session and never asks the TPM again.
        self.tpm_maker: dict | None = None
        # The PCR selection a new store's key-encryption key is sealed
        # under, as the setting gives it. Read only when a store is made.
        self.first_pcrs: str | None = None
        # Set by the data plane. announce(sha256, serial, audit key, reason)
        # is called before a keystore this provider makes is put in place,
        # so it is in the audit log first. store_holds() says what the
        # store holds outside the keys directory, or None for nothing, and
        # raises KeyProviderError when it cannot tell. store_accepts(keys)
        # raises KeyProviderError when a first keystore found in place is not
        # this store's: its audit key does not check every MAC in the log, or
        # the stored records do not open under its records key. With any of
        # the three unset no keystore is made: nothing would record it.
        self.announce = None
        self.store_holds = None
        self.store_accepts = None

    @classmethod
    def from_env(
        cls, keys_dir: Path, environ: Mapping[str, str] | None = None
    ) -> "TPMKeyProvider":
        env = os.environ if environ is None else environ
        tcti = env.get(TCTI_ENV, "").strip() or DEFAULT_TCTI
        raw = env.get(TIMEOUT_ENV, "").strip()
        try:
            timeout = float(raw) if raw else DEFAULT_TIMEOUT
        except ValueError:
            timeout = -1.0
        if not (math.isfinite(timeout) and timeout > 0):
            raise KeyProviderError(
                f"{TIMEOUT_ENV} must be a positive number of seconds, got {raw!r}"
            )
        provider = cls(keys_dir, tcti=tcti, timeout=timeout)
        provider.first_pcrs = env.get(PCRS_ENV)
        return provider

    def __repr__(self) -> str:
        return f"TPMKeyProvider({str(self.keys_dir)!r}, tcti={self.tcti!r})"

    # -- KeyProvider ---------------------------------------------------------

    def load_or_create(self, *, may_create: bool = True) -> bytes:
        self._no_keystore()
        blob = self._read_blob()
        if blob is not None:
            key = self._unseal(blob)
            # Still the store's key only if no keystore took its place while
            # it was being unsealed.
            self._no_keystore()
        elif self.has_keystore():
            # A migration finished between the two looks: the sealed master
            # key was renamed after the keystore was put in place.
            raise KeystoreInPlace(f"{self.keystore_file} holds this store's keys")
        elif self.plain_file.exists():
            raise KeyProviderError(
                f"a plaintext key exists at {self.plain_file} and nothing is sealed "
                "yet. Refusing to create a second key. Seal the existing key with "
                f"`python -m core.kernel keys migrate`, or set {PROVIDER_ENV}=file "
                "to keep using it."
            )
        elif not may_create:
            raise KeyNotProvisionedError(f"no sealed key at {self.sealed_file}")
        else:
            key = self._provision()
        self._unsealed = True
        return key

    # -- a store with a keystore ---------------------------------------------

    def _no_keystore(self) -> None:
        if self.has_keystore():
            raise KeystoreInPlace(
                f"{self.keystore_file} holds this store's keys; there is no "
                "single master key to return"
            )

    def kek_holder(self, name: str = KEK_NAME) -> "TPMKeyProvider":
        """The same TPM holding the keystore's key-encryption key, sealed in
        its own file as a Fernet-shaped key is (32 bytes in urlsafe base64)."""
        return TPMKeyProvider(
            self.keys_dir,
            tcti=self.tcti,
            timeout=self.timeout,
            sealed_name=name,
            version=KEK_FORMAT_VERSION,
        )

    def kek_from(self, path: Path) -> bytes:
        """The key-encryption key sealed in path, unsealed on this TPM."""
        holder = self.kek_holder(path.name)
        try:
            key = base64.urlsafe_b64decode(holder.unseal())
            self.tpm_maker = holder.tpm_maker
            return key
        except KeyNotProvisionedError:
            # Not "no key yet": the keystore is there and its key is not.
            if (self.keys_dir / PASSPHRASE_SALT_NAME).exists():
                raise KeyProviderError(
                    f"{self.keystore_file} is a passphrase store's: "
                    f"{PASSPHRASE_SALT_NAME} is there and no sealed key-encryption "
                    f"key. Start with {PROVIDER_ENV}=passphrase."
                ) from None
            raise KeyProviderError(
                f"{self.keystore_file} is in place and the sealed key-encryption "
                f"key it needs is not at {holder.sealed_file}. Restore it from a "
                "recovery bundle."
            ) from None

    def prepare_kek(self, new_passphrase: bytes | None = None):
        """A new random key-encryption key, and how to hold it: write()
        seals it beside the one in use, under the same PCR selection, and
        read_back() unseals what was written."""
        new = keystore.new_kek()
        pending = self.kek_holder(self.next_kek_file().name)

        def write() -> None:
            sealed = base64.urlsafe_b64encode(new)
            in_effect, made = pending.seal(sealed, self.kek_holder().pcrs())
            if not made or not hmac.compare_digest(in_effect, sealed):
                raise KeyProviderError(f"{pending.sealed_file} already exists")

        return new, write, lambda: self.kek_from(pending.sealed_file)

    def fresh(self) -> "TPMKeyProvider":
        return TPMKeyProvider(
            self.keys_dir,
            tcti=self.tcti,
            timeout=self.timeout,
            sealed_name=self.sealed_file.name,
            version=self.version,
        )

    def unseal_kek(self) -> bytes:
        """The key-encryption key sealed in kek.sealed, unsealed on this TPM."""
        return self.kek_from(self.kek_file)

    def working_keys(self, *, may_create: bool = True) -> WorkingKeys:
        self._first_start(may_create)
        if not self.has_keystore():
            try:
                return super().working_keys(may_create=may_create)
            except KeystoreInPlace:
                pass  # a migration finished meanwhile: the keystore it is
        keys = keystore.working_keys(self.open_keystore())
        self._unsealed = True
        return keys

    # -- a new store's first keystore ------------------------------------------

    def _first_start_files(self) -> set[str] | None:
        """Which of the two files a first start writes before its keystore
        is in place are in the keys directory, or None when a key of a store
        made another way is: a plaintext or a sealed master key, a keystore,
        or a passphrase salt. Any other file, a kept copy of a key under
        another name for one, is no key: the lock file, a temporary file a
        killed first start left and every such file count for nothing."""
        try:
            names = os.listdir(self.keys_dir)
        except FileNotFoundError:
            return set()
        except OSError as exc:
            raise KeyProviderError(
                f"cannot list the keys directory: {exc.strerror}"
            ) from None
        found = set()
        for name in names:
            if name in (KEK_NAME, FIRST_NAME):
                self._regular_file(name)
                found.add(name)
            elif name in _OTHER_KEYS:
                self._regular_file(name)
                return None
        return found

    def _regular_file(self, name: str) -> None:
        """Refuse a key's name that is not a regular file: a link, a
        directory or a device under it. No key is made beside one, since
        the checks that look for a key follow a link and a dangling one
        shows nothing."""
        try:
            found = os.lstat(self.keys_dir / name)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise KeyProviderError(f"cannot look at {name}: {exc.strerror}") from None
        if not stat.S_ISREG(found.st_mode):
            raise KeyProviderError(
                f"{name} in the keys directory is not a regular file (it is a "
                "link, a directory or a device). No key is made beside it. If it "
                "is not a key, move it aside by hand."
            )

    def _first_start(self, may_create: bool) -> None:
        """Give a new store its first keystore, or finish the one a first
        start that was cut short left. Nothing is done for a store that is
        not a new one: it is then started as it was made.

        A store is new when the data plane says it holds nothing a key made
        (no stored record, no encrypted agent state, no keyed audit entry)
        and the keys directory holds no key. A sealed key-encryption key or
        a first keystore found there was left by a first start: it is
        finished with those same keys or refused, and no key is made in
        their place. A first keystore is finished whether or not a key may
        be made, since finishing makes none: a start that counts a record
        the cut-short one wrote must still move it into place."""
        if None in (self.announce, self.store_holds, self.store_accepts):
            return
        files = self._first_start_files()
        if files is None or (not may_create and FIRST_NAME not in files):
            return
        if FIRST_NAME not in files:
            # Asked before anything is written, so a store that is refused
            # is left as it was: no lock file, no temporary file removed.
            # Asked again under the lock.
            held = self.store_holds()
            if held is not None:
                raise self._keys_lost(held, bool(files))
        try:
            make_private_dir(self.keys_dir)
            fd = os.open(self.keys_dir / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot use the keys directory: {exc.strerror}"
            ) from None
        try:
            # One maker at a time: the sealed key and the keystore go together.
            fcntl.flock(fd, fcntl.LOCK_EX)
            # Looked at again under the lock: a key or a keystore another
            # process put there meanwhile is the store's, and is started on.
            left = self._first_start_files()
            if left is None or (not may_create and FIRST_NAME not in left):
                return
            self._remove_left_temporaries()
            first = self.keys_dir / FIRST_NAME
            if FIRST_NAME in left:
                # Written by a first start that was cut short, which may
                # have recorded it: it is finished, never replaced.
                data, store = self._left_first(first, KEK_NAME in left)
                # Another store's first keystore, put here with its sealed
                # key, opens and is not this store's: it is put in place only
                # when everything this store holds is under its keys.
                self.store_accepts(keystore.working_keys(store))
            else:
                held = self.store_holds()
                if held is not None:
                    raise self._keys_lost(held, bool(left))
                kek = self._left_kek() if left else self._seal_first_kek()
                store = keystore.create(keystore.make_key(p) for p in keystore.PURPOSES)
                data = keystore.dump(store, kek)
                try:
                    publish_new_file(first, data)
                except OSError as exc:
                    raise KeyProviderError(
                        f"cannot write {FIRST_NAME}: {exc.strerror}"
                    ) from None
            self.announce(
                keystore.digest(data), store.serial,
                keystore.working_keys(store).audit, "created",
            )  # fmt: skip
            try:
                os.replace(first, self.keystore_file)
            except OSError as exc:
                raise KeyProviderError(
                    f"cannot write {keystore.FILE_NAME}: {exc.strerror}"
                ) from None
            try:
                _sync_directory(self.keys_dir)
            except OSError as exc:
                # In place, and recorded: the kernel runs on it. A power cut
                # before the directory reaches the disk leaves the file at
                # its first name, and the next start moves it again.
                logger.warning(
                    "%s is in place and the keys directory could not be synced: %s",
                    keystore.FILE_NAME, exc.strerror,
                )  # fmt: skip
            logger.warning(
                "this store starts on a new keystore, and no recovery bundle of "
                "its key-encryption key exists: run `keys export-recovery` and "
                "keep the bundle off this machine"
            )
        finally:
            os.close(fd)

    def _remove_left_temporaries(self) -> None:
        """Remove what a killed first start left under a temporary name:
        regular files of this user whose whole name is one a first start
        gives. Called with the lock held, which the writer of such a file
        holds as long as it runs."""
        try:
            names = os.listdir(self.keys_dir)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot list the keys directory: {exc.strerror}"
            ) from None
        for name in names:
            if not _LEFT_TEMPORARY.fullmatch(name):
                continue
            path = self.keys_dir / name
            try:
                found = os.lstat(path)
                if stat.S_ISREG(found.st_mode) and found.st_uid == os.geteuid():
                    os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise KeyProviderError(
                    f"cannot remove a file a killed first start left: {exc.strerror}"
                ) from None

    def _seal_first_kek(self) -> bytes:
        """Seal a new key-encryption key in kek.sealed, under the PCR
        selection the setting names, and return it as that file unseals.
        The selection is checked before any key is made."""
        pcrs = chosen_pcrs(self.first_pcrs)
        if pcrs:
            problem = missing_pcr_bank(pcrs, self.identity()["pcr_banks"])
            if problem:
                raise KeyProviderError(f"{problem}. No key was made.")
        kek = keystore.new_kek()
        self.kek_holder().seal(base64.urlsafe_b64encode(kek), pcrs)
        if not hmac.compare_digest(self._left_kek(), kek):
            raise KeyProviderError(
                f"{KEK_NAME} does not hold the key this start sealed: another "
                "process wrote it meanwhile"
            )
        return kek

    def _left_kek(self) -> bytes:
        """The key-encryption key in kek.sealed while no keystore is in
        place: the one this start sealed, or one a cut-short start left."""
        try:
            return self.kek_from(self.kek_file)
        except KeyProviderError as exc:
            raise KeyProviderError(
                f"{KEK_NAME} holds the key-encryption key of a first start that "
                f"did not finish, and it does not unseal here: {exc} If it cannot "
                "be unsealed again, " + _CUT_SHORT
            ) from None

    def _left_first(self, first: Path, kek_there: bool):
        """The keystore a cut-short first start left at first, opened with
        the key-encryption key that start sealed before it."""
        try:
            data = keystore.read_regular(first, keystore.MAX_BYTES)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot read {FIRST_NAME}: {exc.strerror}"
            ) from None
        if not kek_there:
            raise KeyProviderError(
                f"{FIRST_NAME} was left by a first start that was cut short, and "
                f"the sealed key-encryption key it needs, {KEK_NAME}, is not "
                "beside it: put that file back. If it is lost, " + _CUT_SHORT
            )
        kek = self._left_kek()
        try:
            return data, keystore.load(data, kek)
        except keystore.KeystoreError as exc:
            raise KeyProviderError(
                f"{FIRST_NAME} was left by a first start that was cut short and "
                f"does not open: {exc}. " + _CUT_SHORT
            ) from None

    def _describe_keystore(self) -> dict:
        holder = self.kek_holder()
        modes = []
        for path in (holder.sealed_file, self.keystore_file):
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
            "hardware_bound": self.tcti.partition(":")[0] in ("device", "tabrmd"),
            "at_rest": (
                "working keys in a keystore, wrapped under a key-encryption key "
                "sealed to a TPM 2.0 owner-hierarchy key, bound to this chip"
            ),
            "tcti": self.tcti,
            "sealed_file": str(holder.sealed_file),
            "sealed_file_mode": oct(modes[0]) if modes[0] is not None else None,
            "keystore_file": str(self.keystore_file),
            "keystore_file_mode": oct(modes[1]) if modes[1] is not None else None,
            "keystore": facts
            and {
                "serial": facts["serial"],
                "changed": facts["changed"],
                "sha256": facts["sha256"],
                "keys": len(facts["keys"]),
            },
            "plaintext_key_present": plaintext,
            "pcrs": holder._pcrs_quiet(),
            "unsealed_this_process": self._unsealed,
            # A change of the key-encryption key that was cut short: the
            # store opens, and `keys rotate --kek` run again finishes it.
            "kek_change_pending": self.next_kek_file().exists(),
            "ok": (
                modes == [0o600, 0o600]
                and facts is not None
                and not plaintext
                and self._unsealed
                and not self.next_kek_file().exists()
            ),
        }

    def describe(self) -> dict:
        if self.has_keystore():
            return self._describe_keystore()
        try:
            mode = self.sealed_file.stat().st_mode & 0o777
        except OSError:
            mode = None
        plaintext = self.plain_file.exists()
        return {
            "provider": self.name,
            "hardware_bound": self.tcti.partition(":")[0] in ("device", "tabrmd"),
            "at_rest": "sealed to a TPM 2.0 owner-hierarchy key, bound to this chip",
            "tcti": self.tcti,
            "sealed_file": str(self.sealed_file),
            "sealed_file_mode": oct(mode) if mode is not None else None,
            "plaintext_key_present": plaintext,
            "pcrs": self._pcrs_quiet(),
            "unsealed_this_process": self._unsealed,
            "ok": mode == 0o600 and not plaintext and self._unsealed,
        }

    def identity(self) -> dict:
        """The TPM's maker, model, firmware and allocated PCR banks. Reads
        fixed properties and the PCR allocation only."""
        with self._session() as run:
            fixed = run("tpm2_getcap", "properties-fixed", secret_out=True)
            banks = run("tpm2_getcap", "pcrs", secret_out=True)
        facts = parse_identity(fixed.decode(errors="replace"))
        facts["pcr_banks"] = parse_pcr_banks(banks.decode(errors="replace"))
        return facts

    # -- the node's signing key ----------------------------------------------

    def node_public_key(self) -> bytes:
        """The public half of the node's signing key, as PEM. An operator
        records it off the machine once; what the node signs is checked
        against that record."""
        with self._session() as run:
            run("tpm2_createprimary", "-Q", *NODE_KEY_TEMPLATE, "-c", "node.ctx")
            run(
                "tpm2_readpublic", "-Q", "-c", "node.ctx", "-f", "pem", "-o", "node.pem"
            )
            return run.read("node.pem")

    def node_sign(self, digest: bytes) -> bytes:
        """The node key's ECDSA signature over a SHA-256 digest, DER encoded.
        The private half never leaves the TPM."""
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError("the node key signs a 32-byte SHA-256 digest")
        with self._session() as run:
            run("tpm2_createprimary", "-Q", *NODE_KEY_TEMPLATE, "-c", "node.ctx")
            run.write("digest.bin", digest)
            run(
                "tpm2_sign", "-Q", "-c", "node.ctx", "-g", "sha256", "-s", "ecdsa",
                "-f", "plain", "-d", "-o", "node.sig", "digest.bin",
            )  # fmt: skip
            return run.read("node.sig")

    def _pcrs_quiet(self) -> str | None:
        try:
            return self.pcrs()
        except KeyProviderError:
            return None

    # -- sealing -------------------------------------------------------------

    def _keys_lost(self, held: str, left: bool) -> KeyProviderError:
        """The refusal to make a key for a store that holds what a key made
        and has none in its keys directory; left when a sealed
        key-encryption key is there with no keystore."""
        where = (
            f"{KEK_NAME} is in the keys directory with no keystore"
            if left
            else "the keys directory holds no key"
        )
        if os.path.lexists(self.keys_dir / PASSPHRASE_SALT_NAME):
            where += f" ({PASSPHRASE_SALT_NAME} is a passphrase store's salt file)"
        return KeyProviderError(
            f"{where}, and the store holds {held}: the keys it ran on are not on "
            "disk. Refusing to make new ones. If a recovery bundle of the store "
            "exists, `keys restore` puts the keys back. If no start of this store "
            "ever finished, " + (_CUT_SHORT if left else _KEYS_LOST)
        )

    def _provision(self) -> bytes:
        """Seal a new master key, unless the store holds what a key made: a
        key made now would not open it. When the data plane has said how to
        tell, it is asked first, whatever else the keys directory holds. If
        another process published first, its key wins."""
        for name in sorted((*_OTHER_KEYS, KEK_NAME, FIRST_NAME)):
            self._regular_file(name)
        if self.store_holds is not None:
            held = self.store_holds()
            if held is not None:
                raise self._keys_lost(held, False)
        key, _ = self.seal(rng.fernet_key())
        return key

    def seal(self, key: bytes, pcrs: str | None = None) -> tuple[bytes, bool]:
        """Seal key, prove it unseals, then publish the blob.

        Returns the key now in effect and whether this call wrote the blob.
        When a blob already exists it is left alone and its key is returned.
        """
        data = self._sealed_blob(key, parse_pcrs(pcrs))
        try:
            make_private_dir(self.keys_dir)
            created = publish_new_file(self.sealed_file, data)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot write {self.sealed_file}: {exc.strerror}"
            ) from None
        if created:
            return key, True
        return self.unseal(), False

    def reseal(self, key: bytes, pcrs: str | None) -> None:
        """Replace the blob with key sealed under a new PCR selection. The old
        blob must already hold key; the new one is proven before it replaces
        the old one in a single rename."""
        if not hmac.compare_digest(self.unseal(), key):
            raise KeyProviderError(f"{self.sealed_file} holds a different key")
        self._publish_over(self._sealed_blob(key, parse_pcrs(pcrs)))

    def seal_over(self, key: bytes, pcrs: str | None, keep_old_as: Path) -> None:
        """Replace a sealed file that does not unseal here with key sealed
        afresh, keeping the old file under keep_old_as. The new blob is
        proven first, the old file gets its second name, and then one rename
        swaps the new blob in: at no moment is there no sealed file, so an
        interrupted run, or a kernel starting meanwhile, still fails closed
        on the old one instead of provisioning a new key."""
        data = self._sealed_blob(key, parse_pcrs(pcrs))
        try:
            if keep_old_as.exists():
                if not os.path.samefile(keep_old_as, self.sealed_file):
                    raise KeyProviderError(f"{keep_old_as} already exists")
            else:
                os.link(self.sealed_file, keep_old_as)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot keep {keep_old_as}: {exc.strerror}"
            ) from None
        try:
            self._publish_over(data)
        except BaseException:
            with contextlib.suppress(OSError):
                if os.path.samefile(keep_old_as, self.sealed_file):
                    os.unlink(keep_old_as)
            raise

    def _publish_over(self, data: bytes) -> None:
        """Put data in place of the sealed file in a single rename, synced."""
        tmp = self.sealed_file.with_name(
            f".{self.sealed_file.name}.{os.getpid()}.{rng.random_hex(4)}.new"
        )
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            _write_synced(fd, data)
            os.replace(tmp, self.sealed_file)
            _sync_directory(self.keys_dir)
        except OSError as exc:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise KeyProviderError(
                f"cannot write {self.sealed_file}: {exc.strerror}"
            ) from None

    def _sealed_blob(self, key: bytes, pcrs: str | None) -> bytes:
        validate_key(key)
        with self._session() as run:
            parent = self._primary(run)
            if pcrs:
                run("tpm2_startauthsession", "-S", "trial.ctx")
                run("tpm2_policypcr", "-Q", "-S", "trial.ctx", "-l", pcrs,
                    "-L", "policy.digest")  # fmt: skip
                policy = ("-a", POLICY_ATTRIBUTES, "-L", "policy.digest")
            else:
                policy = ("-a", SEALED_ATTRIBUTES)
            run(
                "tpm2_create", "-Q", "-C", "primary.ctx", "-g", "sha256", *policy,
                "-i", "-", "-u", "sealed.pub", "-r", "sealed.priv",
                stdin=key, secret=key,
            )  # fmt: skip
            blob = {
                "version": self.version,
                "parent": parent,
                "pub": base64.b64encode(run.read("sealed.pub")).decode(),
                "priv": base64.b64encode(run.read("sealed.priv")).decode(),
            }
            if pcrs:
                blob["pcrs"] = pcrs
            check = self._load_and_unseal(run, "sealed.pub", "sealed.priv", pcrs)
        if not hmac.compare_digest(check, key):
            raise KeyProviderError("sealed key did not unseal to the same key")
        return (json.dumps(blob, sort_keys=True) + "\n").encode()

    def pcrs(self) -> str | None:
        """The PCR selection the published blob is bound to, or None."""
        blob = self._read_blob()
        return blob["pcrs"] if blob else None

    def unseal(self) -> bytes:
        """Unseal the published blob, ignoring any plaintext key beside it."""
        blob = self._read_blob()
        if blob is None:
            raise KeyNotProvisionedError(f"no sealed key at {self.sealed_file}")
        return self._unseal(blob)

    def _unseal(self, blob: dict) -> bytes:
        self.tpm_maker = None
        with self._session() as run:
            parent = self._primary(run)
            if not hmac.compare_digest(parent, blob["parent"]):
                raise KeyProviderError(
                    f"{self.sealed_file} was sealed under a different TPM owner "
                    "hierarchy (replaced board, reset TPM, or another machine). The "
                    "key cannot be unsealed here; restore it from a recovery bundle."
                )
            run.write("sealed.pub", blob["pub"])
            run.write("sealed.priv", blob["priv"])
            key = self._load_and_unseal(run, "sealed.pub", "sealed.priv", blob["pcrs"])
            self.tpm_maker = self._read_maker(run)
        return validate_key(key)

    @staticmethod
    def _read_maker(run: "_Session") -> dict | None:
        """The TPM's manufacturer, read in the session that has just
        unsealed. A read that fails gives None and never fails the unseal."""
        try:
            fixed = run("tpm2_getcap", "properties-fixed", secret_out=True)
            return parse_maker(fixed.decode(errors="replace"))
        except KeyProviderError:
            return None

    @staticmethod
    def _primary(run: "_Session") -> str:
        run("tpm2_createprimary", "-Q", *PRIMARY_TEMPLATE, "-c", "primary.ctx")
        run("tpm2_readpublic", "-Q", "-c", "primary.ctx", "-n", "primary.name")
        return run.read("primary.name").hex()

    @staticmethod
    def _load_and_unseal(
        run: "_Session", pub: str, priv: str, pcrs: str | None = None
    ) -> bytes:
        run(
            "tpm2_load", "-Q", "-C", "primary.ctx", "-u", pub, "-r", priv,
            "-c", "sealed.ctx",
        )  # fmt: skip
        if not pcrs:
            return run("tpm2_unseal", "-c", "sealed.ctx", secret_out=True)
        run("tpm2_startauthsession", "--policy-session", "-S", "policy.ctx")
        run("tpm2_policypcr", "-Q", "-S", "policy.ctx", "-l", pcrs)
        return run(
            "tpm2_unseal", "-c", "sealed.ctx", "-p", "session:policy.ctx",
            secret_out=True,
        )  # fmt: skip

    def _read_blob(self) -> dict | None:
        try:
            raw = keystore.read_regular(self.sealed_file, MAX_SEALED_BYTES)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise KeyProviderError(
                f"cannot read {self.sealed_file}: {exc.strerror}"
            ) from None
        try:
            if len(raw) > MAX_SEALED_BYTES:
                raise ValueError("too large")
            blob = json.loads(raw)
            if not isinstance(blob, dict) or blob.get("version") != self.version:
                raise ValueError("unknown format version")
            parsed = {
                "parent": str(bytes.fromhex(blob["parent"]).hex()),
                "pub": base64.b64decode(blob["pub"], validate=True),
                "priv": base64.b64decode(blob["priv"], validate=True),
                "pcrs": parse_pcrs(blob["pcrs"]) if "pcrs" in blob else None,
            }
            if not (parsed["parent"] and parsed["pub"] and parsed["priv"]):
                raise ValueError("empty field")
        except (
            ValueError, KeyError, TypeError, AttributeError, binascii.Error,
            KeyProviderError, RecursionError,
        ) as exc:  # fmt: skip
            raise KeyProviderError(
                f"{self.sealed_file} is not a valid sealed key ({type(exc).__name__})"
            ) from None
        return parsed

    def _session(self) -> "_Session":
        return _Session(self.tcti, self.timeout)


@final
class _Session:
    """One private working directory and an explicit TCTI for a run of tools.
    On TCTIs without a resource manager, transient objects are flushed after
    every tool and on exit, or the TPM runs out of object slots."""

    def __init__(self, tcti: str, timeout: float):
        self.tcti = tcti
        self.timeout = timeout
        self.flush = not resource_managed(tcti)
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("TPM2TOOLS_", "TSS2_", "TPM2_"))
        }
        env.update(TPM2TOOLS_TCTI=tcti, TSS2_LOG="all+NONE", LC_ALL="C")
        self.env = env
        self.paths = {}
        for tool in TOOLS:
            path = shutil.which(tool)
            if path is None:
                raise KeyProviderError(
                    f"{tool} not found on PATH. The tpm2 key provider needs "
                    "tpm2-tools 5.x (Debian and Ubuntu package: tpm2-tools)."
                )
            self.paths[tool] = path

    def __enter__(self) -> "_Session":
        self._tmp = tempfile.TemporaryDirectory(prefix="ngari-tpm-")
        self.dir = Path(self._tmp.name)
        os.chmod(self.dir, 0o700)
        return self

    def __exit__(self, *exc) -> None:
        try:
            if self.flush:
                try:
                    # Sessions too: a resource manager flushes them when the
                    # client closes, nothing else does.
                    for scope in ("-t", "-l", "-s"):
                        self._exec("tpm2_flushcontext", (scope,), None, None)
                except KeyProviderError:
                    if exc[0] is None:
                        raise
        finally:
            self._tmp.cleanup()

    def __call__(
        self,
        tool: str,
        *args: str,
        stdin: bytes | None = None,
        secret: bytes | None = None,
        secret_out: bool = False,
    ) -> bytes:
        out = self._exec(tool, args, stdin, secret)
        if self.flush:
            self._exec("tpm2_flushcontext", ("-t",), None, None)
        return out if secret_out else b""

    def _exec(self, tool, args, stdin, secret) -> bytes:
        try:
            proc = subprocess.run(
                [self.paths[tool], *args],
                input=stdin if stdin is not None else b"",
                capture_output=True,
                cwd=self.dir,
                env=self.env,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise KeyProviderError(
                f"{tool} did not finish within {self.timeout:g}s (TCTI {self.tcti})"
            ) from None
        except OSError as exc:
            raise KeyProviderError(f"cannot run {tool}: {exc.strerror}") from None
        if proc.returncode != 0:
            reason = _error_line(proc.stderr, secret)
            # TSS2_LOG is off, so a TCTI that cannot be opened only says
            # "Could not load tcti". Find out why for a device TCTI.
            problem = (
                device_problem(self.tcti)
                if b"Could not load tcti" in proc.stderr
                else None
            )
            if problem:
                reason = f"{reason}; {problem}"
            raise KeyProviderError(
                f"{tool} failed (TCTI {self.tcti}): {reason}"
            ) from None
        return proc.stdout

    def read(self, name: str) -> bytes:
        return (self.dir / name).read_bytes()

    def write(self, name: str, data: bytes) -> None:
        fd = os.open(self.dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
