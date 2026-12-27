"""The token the PIN goes to is found once, by its whole label, and every
pkcs11-tool call of a command names its slot. pkcs11-tool's own --token-label
takes the first token whose label starts with the value, so two tokens whose
labels share a start cannot be told apart by it (docs/PIV_CAC.md). The tokens
are SoftHSM tokens."""

import copy
import subprocess

import pytest
from cryptography.hazmat.primitives import hashes

from core.kernel.data_plane import card_checks as cc
from core.kernel.data_plane import operator_auth as oa
from core.kernel.data_plane.operator_auth import CardAuthenticator, OperatorAuthError


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


@pytest.fixture
def two(soft_card, tmp_path):
    """Tokens op3 and op3-long, each holding its own certificate at key id 01."""
    cards = {}
    for label in ("op3", "op3-long"):
        subprocess.run(
            ["softhsm2-util", "--init-token", "--free", "--label", label,
             "--so-pin", "87654321", "--pin", soft_card.pin],
            capture_output=True, check=True,
        )  # fmt: skip
        card = copy.copy(soft_card)
        card.ids = set()
        card.token = label
        cards[label] = (card, fingerprint(card.issue(cn=label)))
    return cards


def auth(soft_card, tmp_path, token):
    return CardAuthenticator(
        tmp_path / "operators", module=soft_card.module, token=token
    )


def test_a_label_that_starts_another_tokens_label_is_refused(soft_card, tmp_path, two):
    with pytest.raises(OperatorAuthError) as caught:
        auth(soft_card, tmp_path, "op3").certificate()
    assert caught.value.reason == "card"
    assert "start of another token's label" in str(caught.value)


def test_the_longer_label_is_found_whole_and_is_the_card_that_answers(
    soft_card, tmp_path, two
):
    _, fp = auth(soft_card, tmp_path, "op3-long").certificate()
    assert fp == two["op3-long"][1]
    assert fp != two["op3"][1]


def test_every_call_names_the_slot_and_none_the_label(
    soft_card, tmp_path, two, monkeypatch
):
    seen = []
    real = oa.subprocess.run

    def spy(argv, *args, **kw):
        seen.append(list(argv))
        return real(argv, *args, **kw)

    monkeypatch.setattr(oa.subprocess, "run", spy)
    one = auth(soft_card, tmp_path, "op3-long")
    one.certificate()
    one.certificate()
    assert all("--token-label" not in argv for argv in seen)
    listings = [a for a in seen if "--list-token-slots" in a]
    reads = [a for a in seen if "--read-object" in a]
    assert len(listings) == 1  # the slot is looked up once
    assert len(reads) == 2 and all("--slot" in a for a in reads)
    assert {a[a.index("--slot") + 1] for a in reads} == {
        a[a.index("--slot") + 1] for a in reads[:1]
    }


def pin_calls(monkeypatch):
    """Every pkcs11-tool call that is given a PIN, as its argv."""
    seen = []
    real = oa.subprocess.run

    def spy(argv, *args, **kw):
        if oa._PIN_VAR in kw.get("env", {}):
            seen.append(list(argv))
        return real(argv, *args, **kw)

    monkeypatch.setattr(oa.subprocess, "run", spy)
    return seen


def test_with_no_label_and_three_tokens_none_is_chosen_and_no_pin_goes(
    soft_card, tmp_path, two, monkeypatch
):
    cert = soft_card.issue(cn="x")
    seen = pin_calls(monkeypatch)
    for call in (
        lambda a: a.certificate(),
        lambda a: a._sign(tmp_path, cert, b"m", b"1234", "f"),
    ):
        with pytest.raises(OperatorAuthError) as caught:
            call(auth(soft_card, tmp_path, None))
        assert caught.value.reason == "card"
        assert "no single token is present" in str(caught.value)
    assert seen == []


def test_with_no_label_and_one_token_that_token_is_used_and_its_slot_named(
    soft_card, tmp_path, monkeypatch
):
    fp = fingerprint(soft_card.issue(cn="only"))
    calls = []
    real = oa.subprocess.run

    def spy(argv, *args, **kw):
        calls.append(list(argv))
        return real(argv, *args, **kw)

    monkeypatch.setattr(oa.subprocess, "run", spy)
    one = auth(soft_card, tmp_path, None)
    assert one.certificate()[1] == fp
    reads = [a for a in calls if "--read-object" in a]
    assert len(reads) == 1 and "--slot" in reads[0]
    assert all("--token-label" not in a for a in calls)


def test_an_empty_label_is_no_label(soft_card, tmp_path):
    assert auth(soft_card, tmp_path, "").token is None


def test_a_label_with_leading_spaces_is_refused(soft_card, tmp_path):
    fingerprint(soft_card.issue(cn="only"))
    with pytest.raises(OperatorAuthError) as caught:
        auth(soft_card, tmp_path, " " + soft_card.token).certificate()
    assert caught.value.reason == "card"


def test_a_token_that_is_not_there_is_refused_not_guessed(soft_card, tmp_path, two):
    with pytest.raises(OperatorAuthError) as caught:
        auth(soft_card, tmp_path, "op").certificate()  # starts both, is neither
    assert caught.value.reason == "card"
    with pytest.raises(OperatorAuthError):
        auth(soft_card, tmp_path, "nothing").certificate()


def test_the_inspector_ties_the_slot_by_the_whole_label(soft_card, two):
    def picked(label):
        return cc.CardInspector(soft_card.module, label, run=cc._real_run)._picked()

    assert picked("op3") is None
    assert picked("op3-long")["token label"] == "op3-long"
    assert picked("operator")["token label"] == "operator"
    assert picked("op") is None
    assert picked("op3-lon") is None


def test_the_parser_reads_the_slot_id_and_the_fields():
    text = (
        "Available slots:\n"
        "Slot 0 (0x1): Reader A 00 00\n  token label        : one\n"
        "  token flags        : login required\n"
        "Slot 1 (0x2a): Reader B 01 00\n  token label        : one-more\n"
    )
    blocks = oa.parse_token_slots(text)
    assert [b["slot_id"] for b in blocks] == ["0x1", "0x2a"]
    assert blocks[0]["description"] == "Reader A 00 00"
    assert oa.pick_token(blocks, "one") is None  # the start of "one-more"
    assert oa.pick_token(blocks, "one-more")["slot_id"] == "0x2a"
    assert oa.pick_token(blocks, None) is None  # two tokens, no label
    assert oa.pick_token(blocks[1:], None)["slot_id"] == "0x2a"
    assert oa.pick_token([], "one") is None


def test_a_slot_listing_with_no_id_is_refused(tmp_path, monkeypatch):
    listing = b"Slot 0: Reader\n  token label        : op3\n"
    one = CardAuthenticator(tmp_path / "operators", module="m", token="op3")
    monkeypatch.setattr(one, "_tool", lambda work, *args, **kw: listing)
    with pytest.raises(OperatorAuthError) as caught:
        one._slot(tmp_path)
    assert caught.value.reason == "card"
