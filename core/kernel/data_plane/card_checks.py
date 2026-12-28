"""Checks on a PIV or CAC card made before its PIN is asked for, and on the PIN
afterwards (docs/PIV_CAC.md).

A card counts wrong PINs and blocks itself. Nothing here guesses a PIN,
touches the PUK or chooses a command that is meant to spend a try. What cannot
be promised is that no command does: pkcs11-tool asks the module for the token
info before every login and when it looks a token up by label, and
opensc-tool's driver matching selects applets first. If OpenSC answers the
token info with the PIV driver's empty VERIFY, which has not been shown either
way on any card model, then every PIN presentation and every token lookup sends
one, whatever FLAG_ATRS holds. What is read depends on what the card is:

- A YubiKey is recognised only by the USB vendor id of the reader it sits in
  or by its ATR, and only then does it get a vendor command. The PIV applet is
  selected first; at firmware 5.3 or later GET METADATA gives the PIN's tries
  left and whether the PIN, PUK and management key are still the factory
  values. A lookup that fails means not a YubiKey, and no vendor command.
- The PKCS#11 token flags (count low, final try, locked) are read only for card
  models whose ATR is in FLAG_ATRS, and only from the slot whose description
  is the name of the reader the card sits in. Reading them is the call that
  may make OpenSC's PIV driver send an empty VERIFY, so no other model is
  asked for them here.
- With more than one card inserted, the card read is the one in the reader
  whose name is the description of the PIN's token slot; with none or several
  that match, no card is read.
- Any other card has an unknown try state, and a missing flag is never taken
  as safe.

Every external tool is run with an argument list and a timeout, through the
`run` callable of the inspector, so tests need no card.
"""

import hashlib
import hmac
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .operator_auth import (
    MODULE_ENV,
    TOKEN_ENV,
    OperatorAuthError,
    default_module,
    parse_token_slots,
    pick_token,
)

YUBICO_VENDOR_ID = "1050"
PIV_AID = bytes.fromhex("A000000308")
MIN_METADATA_VERSION = (5, 3, 0)
TOOL_TIMEOUT = 20.0
# The width of a PKCS#11 slot description; a longer reader name is cut to it.
SLOT_DESCRIPTION_LENGTH = 64
USB_SYSFS = "/sys/bus/usb/devices"
# At or below this many tries left the PIN is not asked for.
TRIES_FLOOR = 2

# ATRs (lowercase hex, no separators) of cards known to be YubiKeys. The
# reader's USB vendor id is the first test; these are the second.
YUBIKEY_ATRS = frozenset(
    {
        "3bf81300008131fe15597562696b657934d4",
        "3b8c8001597562696b65794e454f723358",
    }
)
# ATRs (lowercase hex, no separators) of card models checked, one by one, to
# report their tries left without spending one when the token flags are read.
# Empty until a model has been tried.
FLAG_ATRS: frozenset[str] = frozenset()

# Factory PINs of the card models in use. A proved PIN equal to one is refused.
FACTORY_PINS = ("123456", "12345678", "00000000")

PIN_REF, PUK_REF, MGMT_REF = 0x80, 0x81, 0x9B
_TAG_DEFAULT, _TAG_RETRIES = 0x05, 0x06
_DUMP_BYTES = re.compile(r"(?:[0-9A-Fa-f]{2} )+")
_ATR_RUN = re.compile(r"(?:[0-9a-fA-F]{2}[: ]){3,}[0-9a-fA-F]{2}")
_FLAG_NAMES = {
    "user PIN locked": "locked",
    "user PIN final try": "final try",
    "user PIN count low": "count low",
}


def is_factory_pin(pin: bytes) -> bool:
    """Whether pin is one of FACTORY_PINS. Every value is compared, in
    constant time, so the time taken does not say which one matched or how
    many characters agreed."""
    given = hashlib.sha256(pin).digest()
    found = False
    for value in FACTORY_PINS:
        same = hmac.compare_digest(given, hashlib.sha256(value.encode()).digest())
        found = found | same
    return found


@dataclass
class CardState:
    """What could be read of a card without its PIN."""

    model: str = "other"  # "yubikey", "listed" (ATR in FLAG_ATRS) or "other"
    tries: int | None = None  # PIN tries left, where the card says
    total: int | None = None
    flags: frozenset[str] | None = None  # "locked", "final try", "count low"
    pin_default: bool | None = None
    puk_default: bool | None = None
    mgmt_default: bool | None = None
    notes: list[str] = field(default_factory=list)
    # More than one card is inserted.
    ambiguous: bool = False
    # An identified card whose slot could not be tied to the PIN's token, so
    # its tries could not be read.
    slot_problem: bool = False
    # A YubiKey that reports firmware with a metadata command but whose
    # metadata could not be read.
    metadata_failed: bool = False

    @property
    def known(self) -> bool:
        return self.tries is not None or self.flags is not None

    @property
    def fully_read(self) -> bool:
        """Whether the card said, for the PIN, the PUK and the management key,
        whether each is still the factory value."""
        return None not in (self.pin_default, self.puk_default, self.mgmt_default)


def _real_run(argv: list[str], timeout: float) -> tuple[int, str] | None:
    """(exit status, standard output) of argv, or None when it could not run or
    ran too long. Standard error is dropped: it can echo what was sent."""
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def hex_of(text: str) -> str:
    return re.sub(r"[^0-9a-f]", "", text.lower())


def _dump_bytes(line: str) -> bytes | None:
    """The bytes of one line of opensc-tool's hex dump, or None when the line
    is not one. Each byte is two hex digits and a space; the first row is not
    padded and its ASCII column follows the last byte, later rows are padded
    with three spaces for each byte they lack, up to 16. The ASCII column holds
    one character for each byte, so the length of the line says how many bytes
    it has and the column is never read as bytes, whatever it spells."""
    for count in range(1, 17):
        if len(line) == 4 * count:
            pad = 0
        elif len(line) == 48 + count:
            pad = 16 - count
        else:
            continue
        head = line[: 3 * count]
        if not _DUMP_BYTES.fullmatch(head):
            continue
        if line[3 * count : 3 * count + 3 * pad] != " " * (3 * pad):
            continue
        return bytes.fromhex(head.replace(" ", ""))
    return None


def parse_apdus(output: str) -> list[tuple[int, bytes]]:
    """(status word, data) for each APDU opensc-tool -s reports, in order. A
    response with a line that is not a row of the hex dump is left out whole,
    so what is read from it is never partial."""
    found: list[list] = []  # [status word, data, whole]
    current = None
    for line in output.splitlines():
        sw = re.search(
            r"Received \(SW1=0x([0-9A-Fa-f]{2}), SW2=0x([0-9A-Fa-f]{2})\)", line
        )
        if sw:
            current = [int(sw.group(1) + sw.group(2), 16), bytearray(), True]
            found.append(current)
            continue
        if line.startswith("Sending:"):
            current = None
            continue
        if current is None or not line.strip():
            continue
        row = _dump_bytes(line)
        if row is None:
            current[2] = False
        else:
            current[1].extend(row)
    return [(sw, bytes(data)) for sw, data, whole in found if whole]


def parse_tlv(data: bytes) -> dict[int, bytes]:
    """Single-byte tags with single-byte lengths, as GET METADATA returns
    them. A value that runs past the data ends the parse."""
    found: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(data):
        tag, length = data[i], data[i + 1]
        value = data[i + 2 : i + 2 + length]
        if len(value) != length:
            break
        found[tag] = value
        i += 2 + length
    return found


def _version_at_least(version: tuple[int, int, int], floor) -> bool:
    return tuple(version) >= tuple(floor)


class CardInspector:
    def __init__(
        self,
        module: str | None = None,
        token: str | None = None,
        *,
        run: Callable[[list[str], float], tuple[int, str] | None] | None = None,
        usb_sysfs: str | Path = USB_SYSFS,
        flag_atrs: frozenset[str] | None = None,
        yubikey_atrs: frozenset[str] | None = None,
        timeout: float = TOOL_TIMEOUT,
    ):
        self.module = module or default_module()
        self.token = token
        self._run = run or _real_run
        self.usb_sysfs = Path(usb_sysfs)
        self.flag_atrs = FLAG_ATRS if flag_atrs is None else flag_atrs
        self.yubikey_atrs = YUBIKEY_ATRS if yubikey_atrs is None else yubikey_atrs
        self.timeout = timeout

    def _tool(self, name: str, *args: str) -> str | None:
        path = shutil.which(name)
        if path is None:
            return None
        result = self._run([path, *args], self.timeout)
        if result is None or result[0] != 0:
            return None
        return result[1]

    def readers_with_card(self) -> list[tuple[str, str]]:
        """(number, name) of each reader that holds a card. opensc-tool prints a
        row as the number in 5 columns, Yes or No in 6, the features in 10 and
        then the name, which is taken whole from the fixed column."""
        text = self._tool("opensc-tool", "--list-readers")
        found = []
        for line in (text or "").splitlines():
            number, card, name = line[:5].strip(), line[5:11].strip(), line[21:].strip()
            if number.isdigit() and card == "Yes" and name:
                found.append((number, name))
        return found

    def atr(self, reader: str) -> str | None:
        text = self._tool("opensc-tool", "--reader", reader, "--atr")
        match = _ATR_RUN.search(text or "")
        return hex_of(match.group(0)) if match else None

    def usb_vendor_is_yubico(self, reader_name: str) -> bool:
        """Whether the reader named reader_name is a USB device of vendor
        0x1050: the USB device whose product string the reader's name holds.
        A device that cannot be found or read is not Yubico."""
        try:
            devices = sorted(self.usb_sysfs.iterdir())
        except OSError:
            return False
        vendors = set()
        for device in devices:
            try:
                vendor = (device / "idVendor").read_text().strip().lower()
                product = (device / "product").read_text().strip()
            except OSError:
                continue
            if len(product) >= 4 and product in reader_name:
                vendors.add(vendor)
        return vendors == {YUBICO_VENDOR_ID}

    def _picked(self) -> dict | None:
        """The listing of the one token the PIN goes to (operator_auth.
        pick_token: its label equal to the setting, and no other token's label
        starting with it), or None when the listing could not be read or names
        no single token."""
        text = self._tool("pkcs11-tool", "--module", self.module, "--list-token-slots")
        if text is None:
            return None
        return pick_token(parse_token_slots(text), self.token)

    @staticmethod
    def _same_reader(description: str, reader_name: str) -> bool:
        """Whether a slot's description is the PC/SC reader's name: equal, or,
        when the description is as long as the field allows, the start of a
        longer name."""
        return description == reader_name or (
            len(description) == SLOT_DESCRIPTION_LENGTH
            and reader_name.startswith(description)
        )

    def _token(self, reader_name: str) -> dict | None:
        """The listing of the token the PIN would go to, when its slot is the
        one of the reader named reader_name, else None."""
        token = self._picked()
        if token is None or not self._same_reader(token["description"], reader_name):
            return None
        return token

    def _reader_of_token(self, cards: list[tuple[str, str]]) -> tuple[str, str] | None:
        """The one of cards, (number, name), whose reader holds the token the
        PIN goes to, else None."""
        token = self._picked()
        if token is None:
            return None
        found = [c for c in cards if self._same_reader(token["description"], c[1])]
        return found[0] if len(found) == 1 else None

    @staticmethod
    def _flags(token: dict) -> frozenset[str] | None:
        if "token flags" not in token:
            return None
        listed = [f.strip() for f in token["token flags"].split(",")]
        return frozenset(_FLAG_NAMES[f] for f in listed if f in _FLAG_NAMES)

    def _apdus(self, reader: str, *apdus: str) -> list[tuple[int, bytes]]:
        argv = ["--reader", reader]
        for apdu in apdus:
            argv += ["-s", apdu]
        return parse_apdus(self._tool("opensc-tool", *argv) or "")

    def _yubikey(self, reader: str, state: CardState) -> None:
        """The YubiKey in reader, after it was identified: SELECT alone first,
        and no vendor command until the applet answered with a PIV template.
        Each later run selects the applet again, since a new connection
        starts with none selected."""
        select = (b"\x00\xa4\x04\x00" + bytes([len(PIV_AID)]) + PIV_AID).hex()
        replies = self._apdus(reader, select)
        if (
            len(replies) != 1
            or replies[0][0] != 0x9000
            or not replies[0][1].startswith(b"\x61")
        ):
            state.notes.append("the card did not answer the PIV applet's select")
            return
        replies = self._apdus(reader, select, "00fd000000")
        if len(replies) != 2 or replies[0][0] != 0x9000 or replies[1][0] != 0x9000:
            state.notes.append("the YubiKey's version could not be read")
            return
        if len(replies[1][1]) != 3:
            state.notes.append("the YubiKey's version could not be read")
            return
        version = tuple(replies[1][1])
        if not _version_at_least(version, MIN_METADATA_VERSION):
            state.notes.append("this YubiKey's firmware has no metadata command")
            return
        replies = self._apdus(
            reader,
            select,
            *(
                bytes([0x00, 0xF7, 0x00, ref, 0x00]).hex()
                for ref in (PIN_REF, PUK_REF, MGMT_REF)
            ),
        )
        if len(replies) != 4 or replies[0][0] != 0x9000:
            state.metadata_failed = True
            state.notes.append("the YubiKey's metadata could not be read")
            return
        for ref, (sw, data) in zip(
            (PIN_REF, PUK_REF, MGMT_REF), replies[1:], strict=True
        ):
            tags = parse_tlv(data) if sw == 0x9000 else {}
            default = tags.get(_TAG_DEFAULT)
            is_default = default[0] == 1 if default and len(default) == 1 else None
            if ref == PIN_REF:
                retries = tags.get(_TAG_RETRIES)
                if retries and len(retries) == 2:
                    state.total, state.tries = retries[0], retries[1]
                state.pin_default = is_default
            elif ref == PUK_REF:
                state.puk_default = is_default
            else:
                state.mgmt_default = is_default
        if state.tries is None or not state.fully_read:
            state.metadata_failed = True
            state.notes.append("the YubiKey's metadata was not complete")

    def inspect(self) -> CardState:
        """What can be read of the card in the reader without its PIN."""
        state = CardState()
        cards = self.readers_with_card()
        state.ambiguous = len(cards) > 1
        if not cards:
            state.notes.append("no card could be found in a reader")
            return state
        if len(cards) > 1:
            tied = self._reader_of_token(cards)
            if tied is None:
                state.notes.append(
                    "more than one card is inserted, and none could be tied to "
                    "the PIN's token"
                )
                return state
            cards = [tied]
        number, name = cards[0]
        atr = None
        yubikey = self.usb_vendor_is_yubico(name)
        if not yubikey:
            atr = self.atr(number)
            yubikey = atr is not None and atr in self.yubikey_atrs
        listed = not yubikey and atr is not None and atr in self.flag_atrs
        if not (yubikey or listed):
            return state
        state.model = "yubikey" if yubikey else "listed"
        token = self._token(name)
        if token is None:
            state.slot_problem = True
            state.notes.append("the card could not be tied to the PIN's token")
            return state
        if yubikey:
            self._yubikey(number, state)
            return state
        state.flags = self._flags(token)
        if state.flags is None:
            state.notes.append("the token flags could not be read")
        return state


def make_inspector(module: str | None, token: str | None) -> CardInspector:
    """The inspector for the card the settings name. Tests replace this."""
    return CardInspector(module, token)


def inspect_card(environ: Mapping[str, str], token: str | None = None) -> CardState:
    return make_inspector(
        environ.get(MODULE_ENV) or None, token or environ.get(TOKEN_ENV) or None
    ).inspect()


@dataclass
class Verdict:
    reason: str | None = None  # "locked", "final try", "count low", or None
    message: str = ""
    warnings: list[str] = field(default_factory=list)


def assess(
    state: CardState,
    *,
    enrolment: bool = False,
    count_low_ok: bool = False,
    final_try_ok: bool = False,
) -> Verdict:
    """Whether the PIN may be asked for. A locked PIN is never; the last tries
    (TRIES_FLOOR or fewer, or the final try flag) only with final_try_ok; a
    count that is low (a wrong PIN since the last right one) refuses an
    enrolment only, and only without count_low_ok. A card whose tries are not
    known is not refused, and the verdict warns, because a missing flag does
    not mean tries are left."""
    verdict = Verdict()
    if not state.known:
        verdict.warnings.append(
            "the tries left on this card are unknown, so the PIN is sent without "
            "knowing how many remain; a wrong PIN counts against the card"
        )
        return verdict
    flags = set(state.flags or ())
    low = False
    if state.tries is not None:
        if state.tries == 0:
            flags.add("locked")
        elif state.tries <= TRIES_FLOOR:
            flags.add("final try")
        elif state.total is not None and state.tries < state.total:
            low = True
    low = low or "count low" in flags
    if "locked" in flags:
        verdict.reason = "locked"
        verdict.message = (
            "the card's PIN is blocked; unblock it with the PUK or have it reissued"
        )
        return verdict
    if "final try" in flags:
        left = f"{state.tries} tries" if state.tries is not None else "its final try"
        if not final_try_ok:
            verdict.reason = "final try"
            verdict.message = (
                f"the card's PIN has {left} left; enter it right elsewhere to reset "
                "the count, or pass --final-try-ok to a command that takes it"
            )
            return verdict
        verdict.warnings.append(
            f"the card's PIN has {left} left; one presentation is sent"
        )
    if low and enrolment:
        if not count_low_ok:
            verdict.reason = "count low"
            verdict.message = (
                "a wrong PIN was entered on this card since the last right one; enter "
                "it right elsewhere to clear the count, or pass --count-low-ok"
            )
            return verdict
        verdict.warnings.append("the card's PIN count is low; going on as asked")
    return verdict


def require_tries(
    environ: Mapping[str, str],
    *,
    token: str | None = None,
    enrolment: bool = False,
    count_low_ok: bool = False,
    final_try_ok: bool = False,
    show: Callable[[str], None] | None = None,
) -> CardState:
    """Read the card in the reader, say what is not known, and raise
    OperatorAuthError (reason locked, final try or count low) when the PIN must
    not be asked for. Returns what was read."""
    state = inspect_card(environ, token)
    if enrolment and state.ambiguous:
        raise OperatorAuthError(
            "more than one card is inserted, so the card being enrolled cannot be "
            "told from the others; remove the others",
            "possession",
        )
    if enrolment and state.slot_problem:
        raise OperatorAuthError(
            "the card's PIN state could not be read, because the card could not be "
            "tied to the token the PIN goes to; check the token and key id "
            "settings and the reader, then try again",
            "possession",
        )
    if enrolment and state.metadata_failed:
        raise OperatorAuthError(
            "the YubiKey reports firmware with a metadata command, but its "
            "metadata could not be read, so its tries left and factory values "
            "are not known; try again or check the card with its own tools",
            "possession",
        )
    verdict = assess(
        state,
        enrolment=enrolment,
        count_low_ok=count_low_ok,
        final_try_ok=final_try_ok,
    )
    emit = show or (lambda line: print(line, file=sys.stderr))
    for warning in verdict.warnings:
        emit(f"warning: {warning}")
    if enrolment:
        for note in state.notes:
            emit(f"warning: {note}")
    if verdict.reason:
        raise OperatorAuthError(verdict.message, verdict.reason)
    return state


def factory_problem(state: CardState) -> tuple[str, str] | None:
    """(reason, message) when what the card reports before the PIN says a
    factory value is still set, else None."""
    if state.pin_default:
        return (
            "factory pin",
            "the card's PIN is still the factory value; change it first",
        )
    if state.puk_default:
        return (
            "default puk",
            (
                "the card's PUK is still the factory value, which lets anyone who "
                "holds the card block the PIN and set a new one; change it first"
            ),
        )
    if state.mgmt_default:
        return (
            "default management key",
            "the card's management key is still the factory value; change it first",
        )
    return None
