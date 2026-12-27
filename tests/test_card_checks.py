"""What is read from a card before its PIN is asked for (docs/PIV_CAC.md,
core/kernel/data_plane/card_checks.py). Every card here is a fake: the tools
that would talk to one are replaced by a callable that records what it was
asked and answers from a script, and nothing is sent to a reader."""

import os
import shutil
import subprocess

import pytest

from core.kernel.data_plane import card_checks as cc
from core.kernel.data_plane.operator_auth import OperatorAuthError

YUBICO_CARD_ATR = "3bf81300008131fe15597562696b657934d4"
OTHER_ATR = "3b7f96000080318065b0850300ef120fffe82900"
LISTING = "# Detected readers (pcsc)\nNr.  Card  Features  Name\n{rows}\n"


def row(number, name, card="Yes", features=""):
    """A row of opensc-tool --list-readers: %-5d%-6s%-10s%s."""
    return f"{number:<5d}{card:<6s}{features:<10s}{name}"


ONE_READER = (row(0, "Fake Reader 00 00"),)

CARD_TOKEN = (
    "Available slots:\nSlot 0 (0x1): Fake Reader 00 00\n"
    "  token label        : operator\n  token flags        : login required\n"
)


def reply(data: bytes, sw=0x9000) -> str:
    """As opensc-tool prints a response: no offset, each byte followed by a
    space, then the ASCII column; the first row is not padded, later short rows
    are padded to 16 bytes."""
    lines = f"Received (SW1=0x{sw >> 8:02X}, SW2=0x{sw & 255:02X})"
    if data:
        lines += ":\n"
        for i in range(0, len(data), 16):
            chunk = data[i : i + 16]
            hexes = "".join(f"{b:02X} " for b in chunk)
            if i:
                hexes += "   " * (16 - len(chunk))
            ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines += f"{hexes}{ascii_}\n"
    return lines + "\n"


SELECT_OK = reply(bytes.fromhex("61114F06000010000100790" + "74F05A000000308"))


def metadata(default: bool, remaining: int, total: int = 3) -> bytes:
    return bytes([5, 1, int(default), 6, 2, total, remaining])


class Fake:
    """Stands in for opensc-tool and pkcs11-tool. apdus collects every APDU
    sent, in order; calls every argument vector."""

    def __init__(
        self,
        rows=ONE_READER,
        atr=OTHER_ATR,
        version=(5, 4, 3),
        pin=(False, 3),
        puk=False,
        mgmt=False,
        select=SELECT_OK,
        tokens=None,
    ):
        self.rows, self.atr, self.version = rows, atr, version
        self.pin, self.puk, self.mgmt, self.select = pin, puk, mgmt, select
        self.apdus: list[str] = []
        self.calls: list[list[str]] = []
        self.tokens = tokens if tokens is not None else CARD_TOKEN

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        name = os.path.basename(argv[0])
        if name == "opensc-tool":
            if "--list-readers" in argv:
                return 0, LISTING.format(rows="\n".join(self.rows))
            if "--atr" in argv:
                text = ":".join(self.atr[i : i + 2] for i in range(0, len(self.atr), 2))
                return 0, text + "\n"
            out = ""
            for i, arg in enumerate(argv):
                if arg == "-s":
                    apdu = argv[i + 1]
                    self.apdus.append(apdu)
                    out += "Sending: " + apdu + "\n" + self._answer(apdu)
            return 0, out
        if name == "pkcs11-tool":
            return 0, self.tokens
        raise AssertionError(argv)

    def _answer(self, apdu: str) -> str:
        if apdu.startswith("00a40400"):
            return self.select
        if apdu == "00fd000000":
            return reply(bytes(self.version))
        ref = int(apdu[6:8], 16)
        if apdu.startswith("00f700"):
            if ref == cc.PIN_REF:
                return reply(metadata(*self.pin))
            if ref == cc.PUK_REF:
                return reply(metadata(self.puk, 3, 3))
            return reply(bytes([1, 1, 8, 5, 1, int(self.mgmt)]))
        raise AssertionError(apdu)

    def vendor_apdus(self):
        return [a for a in self.apdus if a.startswith(("00fd", "00f7"))]


def usb(tmp_path, vendor="1050", product="Fake Reader"):
    device = tmp_path / "usb" / "1-1"
    device.mkdir(parents=True, exist_ok=True)
    (device / "idVendor").write_text(vendor + "\n")
    (device / "product").write_text(product + "\n")
    return tmp_path / "usb"


def inspector(fake, tmp_path, vendor="1050", **kw):
    return cc.CardInspector(
        "module", None, run=fake, usb_sysfs=usb(tmp_path, vendor), **kw
    )


# -- the helpers ---------------------------------------------------------------


def test_the_factory_pins_are_found_and_nothing_else():
    for pin in (b"123456", b"12345678", b"00000000"):
        assert cc.is_factory_pin(pin)
    for pin in (b"", b"1234567", b"1234567 ", b"482916", b"0000000"):
        assert not cc.is_factory_pin(pin)


def test_the_factory_comparison_goes_through_every_value(monkeypatch):
    seen = []
    real = cc.hmac.compare_digest
    monkeypatch.setattr(
        cc.hmac, "compare_digest", lambda a, b: seen.append(b) or real(a, b)
    )
    assert cc.is_factory_pin(b"123456")
    assert len(seen) == len(cc.FACTORY_PINS)


def test_an_apdu_listing_is_parsed_in_the_format_opensc_tool_prints():
    text = (
        "Using reader with a card: x\nSending: 00 A4\n"
        "Received (SW1=0x90, SW2=0x00):\n61 11 4F a.O\n"
        "Sending: 00 FD\nReceived (SW1=0x6A, SW2=0x82)\n"
        "Sending: 00 F7\nReceived (SW1=0x90, SW2=0x00):\n"
        "05 01 01 06 02 03 03 ......." + "\n"
    )
    assert cc.parse_apdus(text) == [
        (0x9000, b"\x61\x11\x4f"),
        (0x6A82, b""),
        (0x9000, bytes([5, 1, 1, 6, 2, 3, 3])),
    ]


@pytest.mark.parametrize(
    "data",
    [
        b"AB",  # the ASCII column reads "AB", which is also a hex pair
        b"\x61\x11ABCDEF",
        b"0123456789abcdef",
        b"0123456789abcdefAB",  # a padded second row whose ASCII is hex
        b"0123456789abcdef0123456789abcdef01",
        bytes(range(1, 33)) + b"\x41\x42\x43",
    ],
)
def test_the_ascii_column_is_never_read_as_bytes(data):
    assert cc.parse_apdus(reply(data)) == [(0x9000, data)]
    assert cc.parse_apdus(reply(data, 0x6100)) == [(0x6100, data)]


@pytest.mark.parametrize(
    "line",
    [
        "41 42 AB ",  # a trailing space is not an ASCII column
        "41 42 43 44 " + "   " * 12 + "ABCDX",  # a padded row, one character over
        "41 42  AB",  # two spaces after the bytes on a first row
        "41 42 A",  # one character short
        "41 42 ABC",  # one character too many
        "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 0",
        "0F " + "   " * 14 + " .",  # padding short by a space
        "00000000: 61 11 4F  a.O",  # an offset is not part of the format
    ],
)
def test_a_response_with_a_line_that_is_not_a_dump_row_is_left_out_whole(line):
    text = f"Received (SW1=0x90, SW2=0x00):\n{line}\n"
    assert cc.parse_apdus(text) == []
    mixed = (
        "Received (SW1=0x90, SW2=0x00):\n41 42 AB\n" + line + "\n"
        "Sending: 00\nReceived (SW1=0x90, SW2=0x00):\n41 42 AB\n"
    )
    assert cc.parse_apdus(mixed) == [(0x9000, b"AB")]  # only the whole one is kept


def test_a_tlv_that_runs_past_its_data_ends_the_parse():
    assert cc.parse_tlv(bytes([5, 1, 1, 6, 2, 3, 3])) == {5: b"\x01", 6: b"\x03\x03"}
    assert cc.parse_tlv(bytes([5, 1, 1, 6, 9, 3])) == {5: b"\x01"}


# -- who is a YubiKey ---------------------------------------------------------------


def test_a_yubikey_is_known_by_the_reader_vendor_and_gets_the_piv_select_first(
    tmp_path,
):
    fake = Fake()
    state = inspector(fake, tmp_path).inspect()
    assert state.model == "yubikey"
    assert (state.tries, state.total, state.pin_default) == (3, 3, False)
    assert state.puk_default is False and state.mgmt_default is False
    assert state.fully_read
    # The applet is selected alone first, and again before each later run; the
    # version and then the metadata of the PIN, the PUK and the management key
    # follow.
    assert fake.apdus == [
        "00a4040005a000000308",
        "00a4040005a000000308",
        "00fd000000",
        "00a4040005a000000308",
        "00f7008000",
        "00f7008100",
        "00f7009b00",
    ]


def test_a_yubikey_is_known_by_its_atr_when_the_vendor_is_not_found(tmp_path):
    fake = Fake(atr=YUBICO_CARD_ATR)
    state = inspector(fake, tmp_path, vendor="0000").inspect()
    assert state.model == "yubikey" and state.tries == 3


def test_a_card_that_is_not_known_as_a_yubikey_gets_no_vendor_command(tmp_path):
    fake = Fake(atr=OTHER_ATR)
    state = inspector(fake, tmp_path, vendor="076b").inspect()
    assert state.model == "other"
    assert fake.apdus == []
    assert not state.known


def test_a_usb_lookup_that_fails_means_no_vendor_command(tmp_path):
    fake = Fake(atr=OTHER_ATR)
    nowhere = cc.CardInspector("module", None, run=fake, usb_sysfs=tmp_path / "nothing")
    state = nowhere.inspect()
    assert state.model == "other"
    assert fake.vendor_apdus() == [] and fake.apdus == []


def test_a_reader_whose_name_matches_no_usb_device_is_not_a_yubikey(tmp_path):
    fake = Fake(rows=(row(0, "Another Reader 00 00"),))
    assert inspector(fake, tmp_path).inspect().model == "other"
    assert fake.apdus == []


def test_a_name_that_two_vendors_share_is_not_a_yubikey(tmp_path):
    other = tmp_path / "usb" / "1-2"
    inspector(Fake(), tmp_path)  # makes usb/1-1
    other.mkdir()
    (other / "idVendor").write_text("076b\n")
    (other / "product").write_text("Fake Reader\n")
    fake = Fake()
    state = cc.CardInspector(
        "module", None, run=fake, usb_sysfs=tmp_path / "usb"
    ).inspect()
    assert state.model == "other" and fake.apdus == []


def test_two_cards_in_two_readers_cannot_be_told_apart(tmp_path):
    fake = Fake(rows=(row(0, "A reader"), row(1, "Another reader")))
    state = inspector(fake, tmp_path).inspect()
    assert state.model == "other" and not state.known
    assert fake.apdus == [] and state.notes


def test_no_reader_with_a_card_reads_nothing(tmp_path):
    fake = Fake(rows=(row(0, "Fake Reader 00 00", "No"),))
    state = inspector(fake, tmp_path).inspect()
    assert state.model == "other" and fake.apdus == []


def test_a_yubikey_before_firmware_5_3_gets_no_metadata_command(tmp_path):
    fake = Fake(version=(5, 2, 7))
    state = inspector(fake, tmp_path).inspect()
    assert state.model == "yubikey" and not state.known
    assert fake.vendor_apdus() == ["00fd000000"]
    assert "00f7008000" not in fake.apdus
    assert state.pin_default is None and not state.fully_read


def test_firmware_5_3_0_is_the_first_with_metadata(tmp_path):
    fake = Fake(version=(5, 3, 0))
    assert inspector(fake, tmp_path).inspect().tries == 3
    fake = Fake(version=(4, 9, 9))
    assert inspector(fake, tmp_path).inspect().tries is None


@pytest.mark.parametrize(
    "select",
    [
        "Received (SW1=0x6A, SW2=0x82)\n",
        "Received (SW1=0x90, SW2=0x00):\n4F 05 A0 00 00 03 08\n",
    ],
)
def test_no_vendor_command_follows_a_select_that_is_not_the_piv_template(
    tmp_path, select
):
    fake = Fake(select=select)
    state = inspector(fake, tmp_path).inspect()
    assert fake.vendor_apdus() == []
    assert not state.known and state.notes


def test_metadata_says_which_values_are_the_factory_ones(tmp_path):
    fake = Fake(pin=(True, 3), puk=True, mgmt=True)
    state = inspector(fake, tmp_path).inspect()
    assert (state.pin_default, state.puk_default, state.mgmt_default) == (
        True,
        True,
        True,
    )
    assert cc.factory_problem(state)[0] == "factory pin"
    state.pin_default = False
    assert cc.factory_problem(state)[0] == "default puk"
    state.puk_default = False
    assert cc.factory_problem(state)[0] == "default management key"
    state.mgmt_default = False
    assert cc.factory_problem(state) is None


# -- token flags only for a listed model ----------------------------------------------


TOKENS = (
    "Available slots:\nSlot 0 (0x1): Fake Reader 00 00\n"
    "  token label        : operator\n"
    "  token flags        : login required, user PIN count low, user PIN final try\n"
)


def test_the_token_flags_are_read_only_for_a_model_on_the_list(tmp_path):
    fake = Fake(atr=OTHER_ATR, tokens=TOKENS)
    state = inspector(fake, tmp_path, vendor="076b").inspect()
    assert state.flags is None
    assert not any("pkcs11-tool" in c[0] for c in fake.calls)
    listed = inspector(
        fake, tmp_path, vendor="076b", flag_atrs=frozenset({OTHER_ATR})
    ).inspect()
    assert listed.model == "listed"
    assert listed.flags == {"count low", "final try"}
    assert any("pkcs11-tool" in c[0] for c in fake.calls)


def test_the_list_of_verified_models_ships_empty():
    assert cc.FLAG_ATRS == frozenset()


def test_a_token_that_cannot_be_picked_out_has_unknown_flags(tmp_path):
    two = (
        TOKENS
        + "Slot 1 (0x2): Fake Reader 00 00\n  token label        : other\n"
        + "  token flags        : rng\n"
    )
    fake = Fake(atr=OTHER_ATR, tokens=two)
    state = cc.CardInspector(
        "module", None, run=fake, usb_sysfs=usb(tmp_path, "076b"),
        flag_atrs=frozenset({OTHER_ATR}),
    ).inspect()  # fmt: skip
    assert state.flags is None and not state.known
    picked = cc.CardInspector(
        "module", "other", run=fake, usb_sysfs=usb(tmp_path / "b", "076b"),
        flag_atrs=frozenset({OTHER_ATR}),
    ).inspect()  # fmt: skip
    assert picked.flags == frozenset()
    assert picked.known


# -- what the tries allow --------------------------------------------------------------


def state(**kw):
    return cc.CardState(**kw)


def test_a_card_with_unknown_tries_is_warned_of_never_refused_or_trusted():
    verdict = cc.assess(state(), enrolment=True)
    assert verdict.reason is None
    assert "unknown" in verdict.warnings[0]
    assert not state().known


@pytest.mark.parametrize(
    ("tries", "reason"), [(0, "locked"), (1, "final try"), (2, "final try")]
)
def test_two_tries_or_fewer_stop_before_the_pin(tries, reason):
    verdict = cc.assess(state(tries=tries, total=3))
    assert verdict.reason == reason


def test_three_tries_of_three_go_on_silently():
    verdict = cc.assess(state(tries=3, total=3), enrolment=True)
    assert (verdict.reason, verdict.warnings) == (None, [])


def test_a_blocked_pin_is_never_sent_even_with_the_override():
    assert cc.assess(state(tries=0, total=3), final_try_ok=True).reason == "locked"
    assert (
        cc.assess(state(flags=frozenset({"locked"})), final_try_ok=True).reason
        == "locked"
    )


def test_final_try_ok_goes_on_with_a_warning():
    for card in (state(tries=1, total=3), state(flags=frozenset({"final try"}))):
        verdict = cc.assess(card, final_try_ok=True)
        assert verdict.reason is None and "one presentation" in verdict.warnings[0]
        assert cc.assess(card).reason == "final try"


def test_a_low_count_refuses_an_enrolment_only_and_count_low_ok_warns():
    low = state(tries=4, total=5)
    assert cc.assess(low).reason is None
    assert cc.assess(low, enrolment=True).reason == "count low"
    verdict = cc.assess(low, enrolment=True, count_low_ok=True)
    assert verdict.reason is None and verdict.warnings
    flagged = state(flags=frozenset({"count low"}))
    assert cc.assess(flagged, enrolment=True).reason == "count low"
    assert cc.assess(flagged).reason is None


def test_the_flag_for_a_missing_flag_is_not_safe():
    # A listed model whose flags could not be read is as unknown as any other.
    card = state(model="listed", flags=None)
    assert cc.assess(card, enrolment=True).warnings


class _Env(dict):
    pass


def test_require_tries_raises_with_the_reason_and_shows_warnings(monkeypatch):
    shown = []
    monkeypatch.setattr(
        cc,
        "make_inspector",
        lambda m, t: type("I", (), {"inspect": lambda s: state(tries=1, total=3)})(),
    )
    with pytest.raises(OperatorAuthError) as exc:
        cc.require_tries({}, show=shown.append)
    assert exc.value.reason == "final try"
    monkeypatch.setattr(
        cc,
        "make_inspector",
        lambda m, t: type("I", (), {"inspect": lambda s: state()})(),
    )
    cc.require_tries({}, show=shown.append)
    assert shown and shown[0].startswith("warning: ")


def test_the_module_and_token_come_from_the_environment(monkeypatch):
    made = []

    def make(module, token):
        made.append((module, token))
        return type("I", (), {"inspect": lambda s: state()})()

    monkeypatch.setattr(cc, "make_inspector", make)
    cc.inspect_card({"NGARI_PKCS11_MODULE": "m", "NGARI_PKCS11_TOKEN": "t"})
    cc.inspect_card({"NGARI_PKCS11_MODULE": "m"}, token="u")
    assert made == [("m", "t"), ("m", "u")]


# -- the real tools, with a real token ---------------------------------------------------


def _tools_run(atr, module):
    """The real pkcs11-tool and a fake reader holding a card with atr, named as
    the module's slot describes it."""
    listing = cc._real_run(
        ["pkcs11-tool", "--module", module, "--list-token-slots"], 20.0
    )[1]
    slot = next(line for line in listing.splitlines() if line.startswith("Slot "))
    fake = Fake(atr=atr, rows=(row(0, slot.partition(":")[2].strip()),))

    def run(argv, timeout):
        if os.path.basename(argv[0]) == "pkcs11-tool":
            return cc._real_run(argv, timeout)
        return fake(argv, timeout)

    return run


def test_softhsm_flags_follow_wrong_pins(soft_card, monkeypatch, tmp_path):
    if not shutil.which("pkcs11-tool"):
        pytest.skip("pkcs11-tool missing")

    def inspect():
        return cc.CardInspector(
            soft_card.module, soft_card.token, run=_tools_run(OTHER_ATR, soft_card.module),
            usb_sysfs=usb(tmp_path, "076b"), flag_atrs=frozenset({OTHER_ATR}),
        ).inspect()  # fmt: skip

    assert inspect().flags == frozenset()

    def wrong_pin():
        subprocess.run(
            [
                "pkcs11-tool", "--module", soft_card.module,
                "--token-label", soft_card.token,
                "--login", "--pin", "000000", "--list-objects",
            ],
            capture_output=True,
            check=False,
        )  # fmt: skip

    wrong_pin()
    low = inspect()
    assert low.flags == {"count low"}
    assert cc.assess(low, enrolment=True).reason == "count low"
    assert cc.assess(low).reason is None


@pytest.mark.parametrize(
    ("flags", "reason"),
    [("user PIN final try", "final try"), ("user PIN locked", "locked")],
)
def test_a_listed_model_that_reports_its_last_try_or_a_block_is_stopped(
    tmp_path, flags, reason
):
    tokens = TOKENS.replace(
        "user PIN count low, user PIN final try", f"user PIN count low, {flags}"
    )
    fake = Fake(atr=OTHER_ATR, tokens=tokens)
    found = inspector(
        fake, tmp_path, vendor="076b", flag_atrs=frozenset({OTHER_ATR})
    ).inspect()
    assert cc.assess(found).reason == reason


def test_a_token_that_is_not_listed_has_unknown_flags(tmp_path):
    fake = Fake(atr=OTHER_ATR, tokens=TOKENS)
    found = cc.CardInspector(
        "module", "absent", run=fake, usb_sysfs=usb(tmp_path, "076b"),
        flag_atrs=frozenset({OTHER_ATR}),
    ).inspect()  # fmt: skip
    assert found.flags is None and found.notes
    empty = Fake(atr=OTHER_ATR, tokens="No slots.\n")
    found = cc.CardInspector(
        "module", None, run=empty, usb_sysfs=usb(tmp_path, "076b"),
        flag_atrs=frozenset({OTHER_ATR}),
    ).inspect()  # fmt: skip
    assert found.flags is None


def test_a_short_product_name_does_not_make_a_vendor_match(tmp_path):
    fake = Fake()
    found = cc.CardInspector(
        "module", None, run=fake, usb_sysfs=usb(tmp_path, "1050", product="Fak")
    ).inspect()
    assert found.model == "other" and fake.apdus == []


@pytest.mark.parametrize(
    "tokens",
    [
        CARD_TOKEN.replace("Fake Reader 00 00", "Another Reader"),
        CARD_TOKEN.replace(" Fake Reader 00 00", ""),
        "No slots.\n",
    ],
)
def test_a_yubikey_that_is_not_the_token_the_pin_goes_to_is_not_asked(tmp_path, tokens):
    fake = Fake(tokens=tokens)
    found = inspector(fake, tmp_path).inspect()
    assert fake.apdus == [] and not found.known and found.notes


def test_a_token_label_picks_the_slot_that_must_match(tmp_path):
    two = CARD_TOKEN + (
        "Slot 1 (0x2): Another Reader\n  token label        : other\n"
        "  token flags        : login required\n"
    )
    fake = Fake(tokens=two)
    tied = cc.CardInspector(
        "module", "operator", run=fake, usb_sysfs=usb(tmp_path)
    ).inspect()
    assert tied.tries == 3
    loose = Fake(tokens=two)
    untied = cc.CardInspector(
        "module", "other", run=loose, usb_sysfs=usb(tmp_path / "b")
    ).inspect()
    assert not untied.known and loose.apdus == []


def test_two_cards_refuse_an_enrolment_and_only_warn_a_gate(tmp_path, monkeypatch):
    fake = Fake(rows=(row(0, "A reader"), row(1, "Another reader")))
    monkeypatch.setattr(cc, "make_inspector", lambda m, t: inspector(fake, tmp_path))
    found = cc.inspect_card({})
    assert found.ambiguous and not found.known
    with pytest.raises(OperatorAuthError) as exc:
        cc.require_tries({}, enrolment=True, show=lambda line: None)
    assert exc.value.reason == "possession"
    shown = []
    cc.require_tries({}, show=shown.append)
    assert shown and "unknown" in shown[0]
    assert fake.apdus == []


# -- the slot is the reader's, by its whole name ---------------------------------------------


def slot(description):
    return (
        f"Available slots:\nSlot 0 (0x1): {description}\n"
        "  token label        : operator\n  token flags        : login required\n"
    )


@pytest.mark.parametrize("description", ["Reader", "Smart Card", "Generic", "00 00"])
def test_a_part_of_the_reader_name_is_not_the_slot_of_that_reader(
    tmp_path, description
):
    name = "Generic Smart Card Reader 00 00"
    fake = Fake(rows=(row(0, name),), tokens=slot(description))
    found = cc.CardInspector(
        "module", None, run=fake, usb_sysfs=usb(tmp_path, product="Smart Card Reader")
    ).inspect()
    assert found.model == "yubikey" and found.slot_problem
    assert fake.apdus == [] and not found.known


def test_a_reader_name_that_is_the_whole_description_is_the_slot(tmp_path):
    name = "Generic Smart Card Reader 00 00"
    fake = Fake(rows=(row(0, name),), tokens=slot(name))
    found = cc.CardInspector(
        "module", None, run=fake, usb_sysfs=usb(tmp_path, product="Smart Card Reader")
    ).inspect()
    assert found.tries == 3 and not found.slot_problem


def test_a_description_cut_at_64_characters_is_the_start_of_a_longer_name(tmp_path):
    name = "Generic Smart Card Reader With A Very Long Name Indeed 00 00 and more"
    cut = name[: cc.SLOT_DESCRIPTION_LENGTH]
    assert len(cut) == 64
    same = cc.CardInspector._same_reader
    assert same(cut, name)
    assert not same(cut[:63], name)  # a shorter start is not a cut
    assert not same(cut[:-1] + "X", name)
    assert not same(("XX" + name)[2:66], "XX" + name)  # inside the name, not its start
    assert not same(name, cut)  # the description is never the longer one
    assert not same("", name)


def test_a_slot_of_another_reader_with_the_same_start_is_not_taken(tmp_path):
    other = "Generic Smart Card Reader 01 00"
    fake = Fake(
        rows=(row(0, "Generic Smart Card Reader 00 00"),),
        tokens=slot(other),
    )
    found = cc.CardInspector(
        "module", None, run=fake, usb_sysfs=usb(tmp_path, product="Smart Card Reader")
    ).inspect()
    assert found.slot_problem and fake.apdus == []


# -- more than one card inserted -----------------------------------------------------------------


def readers_used(fake):
    return {
        argv[argv.index("--reader") + 1] for argv in fake.calls if "--reader" in argv
    }


TWO = (
    row(0, "Other Reader 00 00"),
    row(1, "Fake Reader 00 00"),
)


def test_with_two_cards_the_one_in_the_tokens_reader_is_read(tmp_path):
    fake = Fake(rows=TWO, pin=(False, 1))
    found = inspector(fake, tmp_path).inspect()
    assert found.ambiguous and found.model == "yubikey"
    assert found.tries == 1 and found.known
    assert readers_used(fake) == {"1"}  # the other card was never asked


def test_with_two_cards_a_last_try_stops_a_gate_before_the_pin(tmp_path, monkeypatch):
    fake = Fake(rows=TWO, pin=(False, 1))
    monkeypatch.setattr(cc, "make_inspector", lambda m, t: inspector(fake, tmp_path))
    with pytest.raises(OperatorAuthError) as exc:
        cc.require_tries({}, show=lambda line: None)
    assert exc.value.reason == "final try"
    assert cc.require_tries({}, final_try_ok=True, show=lambda line: None).tries == 1


def test_with_two_cards_an_enrolment_is_still_refused(tmp_path, monkeypatch):
    fake = Fake(rows=TWO)
    monkeypatch.setattr(cc, "make_inspector", lambda m, t: inspector(fake, tmp_path))
    with pytest.raises(OperatorAuthError) as exc:
        cc.require_tries({}, enrolment=True, show=lambda line: None)
    assert exc.value.reason == "possession" and "more than one" in str(exc.value)


def test_the_reader_of_a_token_needs_the_token_to_be_the_only_one(tmp_path):
    two = CARD_TOKEN + (
        "Slot 1 (0x2): Other Reader 00 00\n  token label        : other\n"
        "  token flags        : login required\n"
    )
    cards = [("0", "Other Reader 00 00"), ("1", "Fake Reader 00 00")]
    fake = Fake(rows=TWO, tokens=two)
    assert inspector(fake, tmp_path)._reader_of_token(cards) is None
    single = Fake(rows=TWO)
    assert inspector(single, tmp_path)._reader_of_token(cards) == cards[1]
    assert (
        inspector(Fake(rows=TWO, tokens="No slots.\n"), tmp_path)._reader_of_token(
            cards
        )
        is None
    )


def test_two_readers_of_one_name_cannot_be_told_apart(tmp_path):
    fake = Fake(rows=(TWO[1], row(2, "Fake Reader 00 00")))
    found = inspector(fake, tmp_path).inspect()
    assert found.ambiguous and not found.known and fake.apdus == []


def test_with_two_cards_and_two_tokens_none_is_picked_without_a_label(tmp_path):
    two = CARD_TOKEN + (
        "Slot 1 (0x2): Other Reader 00 00\n  token label        : other\n"
        "  token flags        : login required\n"
    )
    fake = Fake(rows=TWO, tokens=two)
    assert not inspector(fake, tmp_path).inspect().known
    assert fake.apdus == []
    labelled = cc.CardInspector(
        "module",
        "other",
        run=fake,
        usb_sysfs=usb(tmp_path / "b", product="Other Reader"),
    ).inspect()
    assert labelled.tries == 3 and readers_used(fake) == {"0"}


# -- a card that is identified but cannot be tied to the token ----------------------------------


@pytest.mark.parametrize(
    "tokens",
    [
        CARD_TOKEN.replace("Fake Reader 00 00", "Another Reader"),
        "No slots.\n",
    ],
)
def test_an_identified_card_without_its_slot_refuses_an_enrolment_and_says_why(
    tmp_path, monkeypatch, tokens, capsys
):
    fake = Fake(tokens=tokens)
    monkeypatch.setattr(cc, "make_inspector", lambda m, t: inspector(fake, tmp_path))
    with pytest.raises(OperatorAuthError) as exc:
        cc.require_tries({}, enrolment=True, show=lambda line: None)
    assert exc.value.reason == "possession"
    assert "could not be tied to the token" in str(exc.value)
    shown = []
    state = cc.require_tries({}, show=shown.append)  # a gate warns, as before
    assert state.slot_problem and shown and fake.apdus == []


def test_a_card_that_is_not_identified_is_not_a_slot_problem(tmp_path, monkeypatch):
    fake = Fake(tokens="No slots.\n")
    found = inspector(fake, tmp_path, vendor="076b").inspect()
    assert not found.slot_problem and found.model == "other"


# -- what is read from opensc-tool --list-readers ------------------------------------------------


def test_a_reader_row_is_read_by_its_columns(tmp_path):
    pad = row(0, "ACME PIN Pad Reader 00 00", features="PIN pad")
    plain = row(1, "Yes Reader 01 00")
    none = row(2, "Empty Reader 02 00", card="No")
    fake = Fake(rows=(pad, plain, none))
    readers = inspector(fake, tmp_path).readers_with_card()
    assert readers == [("0", "ACME PIN Pad Reader 00 00"), ("1", "Yes Reader 01 00")]


def test_the_header_and_noise_are_not_reader_rows(tmp_path):
    fake = Fake(
        rows=(
            "Using reader plugin pcsc",
            "0 Yes Reader 00 00",
            "x    Yes       Noise Reader 00 00",
        )
    )
    assert inspector(fake, tmp_path).readers_with_card() == []


# -- a YubiKey whose read fails part way ------------------------------------------------------------


def test_a_metadata_read_that_fails_on_new_firmware_is_flagged(tmp_path):
    broken = Fake()
    real = broken._answer

    def answer(apdu):
        if apdu.startswith("00f700"):
            return reply(b"", 0x6A88)
        return real(apdu)

    broken._answer = answer
    state = inspector(broken, tmp_path).inspect()
    assert state.metadata_failed and not state.known
    assert any("metadata" in n for n in state.notes)
    old = inspector(Fake(version=(4, 9, 9)), tmp_path).inspect()
    assert not old.metadata_failed  # firmware without the command is not a failure
    fine = inspector(Fake(), tmp_path).inspect()
    assert not fine.metadata_failed and fine.fully_read


def test_a_select_that_fails_before_the_metadata_is_a_metadata_failure(tmp_path):
    fake = Fake()
    real = fake._answer
    selects = []

    def answer(apdu):
        if apdu.startswith("00a40400"):
            selects.append(apdu)
            if len(selects) == 3:  # the run that asks for the metadata
                return "Received (SW1=0x6A, SW2=0x82)\n"
        return real(apdu)

    fake._answer = answer
    state = inspector(fake, tmp_path).inspect()
    assert state.metadata_failed and not state.known


def test_a_select_that_fails_is_not_a_metadata_failure(tmp_path):
    state = inspector(
        Fake(select="Received (SW1=0x6A, SW2=0x82)\n"), tmp_path
    ).inspect()
    assert not state.metadata_failed and state.notes
