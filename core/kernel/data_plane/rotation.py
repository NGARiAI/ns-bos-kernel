"""Automatic key rotation for a store with a keystore.

A running kernel gives the records, the state and the audit key a
successor when the active one has reached a set age, with nobody there,
and then moves the records the old key wrote to the new one a few at a
time. The rules it keeps:

- A key is never removed. The one that was active stays, read-only, and
  opens what it wrote.
- Nothing changes until the new keystore is proved: it is opened with the
  key-encryption key read afresh and must hold every key the old one did,
  with the same bytes.
- The change is recorded in the audit log before the keystore file is
  replaced, the file is replaced in one rename, and a second record says
  it is in place. A process that dies between any two of these leaves a
  store the next start takes: the old keystore or the new one, whole.
- It does not start without a recovery bundle of the key-encryption key
  in use on record in the audit log: a new key would otherwise exist
  nowhere but in a keystore that only this machine's hardware opens.
- A rotation that fails leaves the old key the active one, is counted,
  recorded and reported, and is tried again later.

The key-encryption key is not rotated here: that needs a new recovery
bundle, which needs an operator (`keys rotate --kek`).
"""

import contextlib
import hmac
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import (
    COMPLETED,
    KEYSTORE_ACCEPTED,
    KEYSTORE_CHANGE,
    NOT_COMPLETED,
    _count_setting,
    _reading,
    _replace_file,
    entry_mac_checks,
    keystore,
    keystore_record_problem,
    record_cipher,
)
from .keys import KeyProviderError

logger = logging.getLogger(__name__)

ROTATION_DAYS_ENV = "NGARI_KEY_ROTATION_DAYS"
REWRITE_BATCH_ENV = "NGARI_KEY_REWRITE_BATCH"
DEFAULT_ROTATION_DAYS = 90
DEFAULT_REWRITE_BATCH = 64
# How often the age of the keys is looked at, and how long after a failure
# a rotation is tried again.
LOOK_SECONDS = 3600
ROTATED = ("records", "state", "audit")
FAILED = "key_rotation_failed"
# The keystore records that start a new key-encryption key: a bundle
# written for an earlier one does not hold the key in use.
NEW_KEK_REASONS = frozenset(
    {"migrated", "created", "restored", "key-encryption key changed"}
)


def bundle_on_record(
    audit_log: Path, digest: str, mac_key: bytes | None = None
) -> bool:
    """Whether the audit log shows a recovery bundle of the key-encryption
    key the keystore file with this SHA-256 is under. A bundle holds a
    keystore file; it holds the key in use when that file is one the log
    shows since the key-encryption key last changed.

    With mac_key, only entries whose MAC checks under it count: an entry
    anyone could have appended vouches for no bundle. A change of the
    key-encryption key that the log later says was not completed did not
    change it, so the files under the key in use are those from before
    that change, and its own bundle is of a key no store uses."""
    audit_log = Path(audit_log)
    if not audit_log.exists():
        return False
    exported: set[str] = set()
    under_this_kek: set[str] = set()
    # The files under the key-encryption key before the last change of it,
    # and the file that change was made from, while it may not be done.
    undo: tuple[set[str], str] | None = None
    with _reading(audit_log) as f:
        for line in f:
            if b'"keystore_' not in line and b'"recovery_exported"' not in line:
                continue
            entry = _entry(line)
            if entry is None:
                continue
            if mac_key is not None and not entry_mac_checks(mac_key, entry):
                continue
            action, details = entry["action"], entry["details"]
            named = details.get("sha256")
            if action == "recovery_exported":
                if isinstance(details.get("keystore"), str):
                    exported.add(details["keystore"])
            elif not isinstance(named, str):
                continue
            elif (
                action == KEYSTORE_ACCEPTED or details.get("reason") in NEW_KEK_REASONS
            ):
                previous = details.get("previous")
                undo = (
                    (set(under_this_kek), previous)
                    if isinstance(previous, str)
                    else None
                )
                under_this_kek = {named}
            elif action == KEYSTORE_CHANGE:
                if (
                    details.get("reason") == NOT_COMPLETED
                    and undo is not None
                    and named == undo[1]
                ):
                    # The change never reached the keystore.
                    under_this_kek = undo[0] | {named}
                    undo = None
                    continue
                under_this_kek.add(named)
    return digest in under_this_kek and bool(exported & under_this_kek)


def _entry(line: bytes) -> dict | None:
    """An audit entry with a string action and dict details, or None."""
    try:
        entry = json.loads(line)
        action, details = entry["action"], entry["details"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(action, str) or not isinstance(details, dict):
        return None
    return entry


class KeysBusy(KeyProviderError):
    """Another command holds the lock of the keys directory."""


class KeyRotation:
    """The automatic rotation of one data plane's keys."""

    def __init__(self, plane):
        self.plane = plane
        self.days = _count_setting(ROTATION_DAYS_ENV, DEFAULT_ROTATION_DAYS)
        self.batch = _count_setting(REWRITE_BATCH_ENV, DEFAULT_REWRITE_BATCH)
        self.rotated = 0
        self.failed = 0
        self.last_failure: dict | None = None
        self.waiting_for_bundle = False
        self._next_look = 0.0
        self._pending: list[Path] = []
        self.rewrite = {"rewritten": 0, "already": 0, "unreadable": 0}
        self._queue_rewrite()

    # -- when ----------------------------------------------------------------

    def enabled(self) -> bool:
        """True for a store with a keystore and a rotation age that is not 0."""
        return self.days > 0 and self._provider_has_keystore()

    def _provider_has_keystore(self) -> bool:
        return getattr(self.plane.key_provider, "keystore_sha256", None) is not None

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def due(self) -> list[str]:
        """The purposes whose active key has reached the rotation age."""
        active = getattr(self.plane.key_provider, "keystore_active", None) or {}
        limit = self._now() - timedelta(days=self.days)
        due = []
        for purpose in ROTATED:
            created = active.get(purpose)
            if created is None:
                continue
            made = datetime.strptime(created, keystore.TIME_FORMAT).replace(
                tzinfo=timezone.utc
            )
            if made <= limit:
                due.append(purpose)
        return due

    # -- one step, from the kernel's tick ------------------------------------

    def step(self) -> None:
        """Rotate what is due, then move a few old records to the active
        key. Never raises: a rotation that cannot be made is counted,
        logged and recorded, and the kernel goes on with the keys it has."""
        try:
            self._rotate_due()
        except Exception as exc:  # noqa: BLE001 - the kernel goes on
            self._failure(None, exc)
        try:
            self.rewrite_some()
        except Exception as exc:  # noqa: BLE001 - the records stay as they are
            logger.error(
                "Moving records to the new key stopped: %s", type(exc).__name__
            )

    def _rotate_due(self) -> None:
        if not self.enabled() or time.monotonic() < self._next_look:
            return
        self._next_look = time.monotonic() + LOOK_SECONDS
        due = self.due()
        if not due:
            return
        digest = self.plane.key_provider.keystore_sha256
        if not bundle_on_record(
            self.plane.audit_log, digest, self.plane._audit_mac_key
        ):
            if not self.waiting_for_bundle:
                logger.warning(
                    "Keys are due for rotation and none is made: the audit log "
                    "shows no recovery bundle of the key-encryption key in use. "
                    "Run `keys export-recovery`."
                )
            self.waiting_for_bundle = True
            return
        self.waiting_for_bundle = False
        for purpose in due:
            try:
                self.rotate(purpose)
            except KeysBusy:
                return  # a key command is running: looked at again later
            except Exception as exc:  # noqa: BLE001 - the old key stays active
                self._failure(purpose, exc)
                return

    def _failure(self, purpose: str | None, exc: Exception) -> None:
        reason = type(exc).__name__
        self.failed += 1
        self.last_failure = {"purpose": purpose, "reason": reason}
        logger.error(
            "Key rotation failed (%s): %s; the key in use stays the active one",
            purpose or "keys",
            reason,
        )
        try:
            self.plane._audit(FAILED, "system", purpose or "keys", {"reason": reason})
        except OSError:
            logger.error("The failed key rotation could not be recorded")

    # -- one rotation --------------------------------------------------------

    def rotate(self, purpose: str) -> None:
        """Give purpose a new key in the running kernel. Raises when the
        rotation cannot be made, with the keystore and the keys in use as
        they were."""
        plane, provider = self.plane, self.plane.key_provider
        with contextlib.ExitStack() as held:
            try:
                held.enter_context(provider.change_lock(wait=False))
            except KeyProviderError:
                raise KeysBusy("another key command is running") from None
            if provider.next_kek_file().exists():
                raise KeyProviderError(
                    "a change of the key-encryption key is not finished"
                )
            kek = provider.kek()
            old_data = provider.read_keystore()
            old_digest = keystore.digest(old_data)
            if old_digest != provider.keystore_sha256:
                raise KeyProviderError(
                    "the keystore on disk is not the one this kernel started on"
                )
            old = keystore.load(old_data, kek)
            problem, _ = keystore_record_problem(
                plane.audit_log, plane._audit_mac_key, old_digest
            )
            if problem:
                raise KeyProviderError(f"the keystore is not vouched for: {problem}")
            new_data = keystore.dump(keystore.rotated(old, purpose), kek)
            proved = keystore.load(new_data, provider.fresh().kek())
            if not keystore.is_rotation_of(old, proved, purpose):
                raise KeyProviderError(
                    "the new keystore does not hold every key the old one did"
                )
            digest = keystore.digest(new_data)
            # Appends by other threads wait from here until the new keys are
            # adopted: between the replace and the adopt they would write
            # under the old key and be refused.
            held.enter_context(plane._append_lock)
            plane._audit(
                KEYSTORE_CHANGE,
                "system",
                keystore.FILE_NAME,
                {
                    "sha256": digest,
                    "previous": old_digest,
                    "serial": proved.serial,
                    "reason": "rotated",
                    "purpose": purpose,
                    "key": proved.active(purpose).id,
                    "automatic": True,
                },
            )
            try:
                provider.replace_keystore(new_data)
            except (KeyProviderError, OSError):
                # The file on disk, not the error, says whether it landed: a
                # rename can be done and the sync after it fail. In place, the
                # kernel must run on it.
                if not provider.holds(new_data):
                    raise
                logger.warning(
                    "The new keystore is in place and the directory could not "
                    "be synced; going on under the new keys"
                )
            # In place. From here the kernel runs on the new keys whatever
            # else happens; a start writes the second record if this cannot.
            try:
                plane._adopt_keystore(proved, digest)
            except BaseException:
                logger.error(
                    "The new keystore is in place and could not be adopted; "
                    "appends to the audit log are refused until the kernel "
                    "is restarted"
                )
                raise
            self.rotated += 1
            try:
                plane._audit(
                    KEYSTORE_CHANGE,
                    "system",
                    keystore.FILE_NAME,
                    {
                        "sha256": digest,
                        "previous": None,
                        "serial": proved.serial,
                        "reason": COMPLETED,
                    },
                )
            except OSError:
                logger.error("The finished key rotation could not be recorded")
        logger.info("Rotated the %s key (keystore serial %d)", purpose, proved.serial)
        if purpose == "records":
            self._queue_rewrite()

    # -- moving old records to the active key --------------------------------

    def _queue_rewrite(self) -> None:
        """Find the records that are not under the active records key. Only
        an AES-256 key names itself in a record, so only a store whose
        active key is one has anything to move here."""
        cipher = getattr(self.plane, "records", None)
        self._pending = []
        if cipher is None or cipher.algorithm != record_cipher.AES_256_GCM:
            return
        if not self._provider_has_keystore() or not self.plane.has_older_record_keys:
            return
        for path in sorted(self.plane.encrypted_dir.glob("*.enc")):
            try:
                with open(path, "rb") as f:
                    head = f.read(record_cipher.HEADER_BYTES + record_cipher.TAG_BYTES)
            except OSError:
                continue
            if record_cipher.key_id_of(head) != cipher.key_id:
                self._pending.append(path)

    def rewrite_some(self) -> int:
        """Move up to a batch of old records to the active key, each read,
        encrypted, read back and put in place of the old file in one
        rename, under the lock every write of a record takes. Returns how
        many were moved. The entry for the whole run is written when the
        last one is done."""
        if not self._pending:
            return 0
        plane = self.plane
        moved = 0
        for _ in range(min(self.batch, len(self._pending))):
            path = self._pending.pop(0)
            name = path.name.removesuffix(".enc")
            with plane._records_lock:
                cipher = plane.records
                try:
                    blob = path.read_bytes()
                except FileNotFoundError:
                    continue  # deleted since it was listed
                if record_cipher.key_id_of(blob) == cipher.key_id:
                    self.rewrite["already"] += 1  # written again since
                    continue
                try:
                    plain = cipher.decrypt(name, blob)
                except record_cipher.InvalidToken:
                    self.rewrite["unreadable"] += 1
                    continue
                again = cipher.encrypt(name, plain)
                if not hmac.compare_digest(cipher.decrypt(name, again), plain):
                    raise KeyProviderError(f"{path.name} did not read back the same")
                _replace_file(path, again)
            self.rewrite["rewritten"] += 1
            moved += 1
        if not self._pending and self.rewrite["rewritten"]:
            plane._audit(
                "records_rewritten", "system", plane.records.key_id, dict(self.rewrite)
            )
        return moved

    # -- what the report says ------------------------------------------------

    def report(self) -> dict:
        return {
            "automatic": self.enabled(),
            "days": self.days,
            "rotated": self.rotated,
            "failed": self.failed,
            "last_failure": self.last_failure,
            "waiting_for_recovery_bundle": self.waiting_for_bundle,
            "records_to_move": len(self._pending),
            "records_moved": dict(self.rewrite),
        }
