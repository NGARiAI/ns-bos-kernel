"""docs/CHANGE_REQUESTS.md says what the code does."""

import ast
import re
from pathlib import Path

from core.kernel.data_plane import changes as ch
from core.kernel.data_plane import console_settings as cs

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "CHANGE_REQUESTS.md").read_text()


def _flat(text):
    return " ".join(text.split())


def test_the_page_lists_every_apply_refusal_in_the_order_the_checks_run():
    part = _flat(
        PAGE.split("The checks run in this order", 1)[1].split("An id that")[0]
    )
    listed = re.findall(r"`([a-z ]+)`", part)
    assert tuple(listed) == ch.APPLY_REFUSALS


def test_every_refusal_the_apply_checks_give_is_one_the_page_lists():
    tree = ast.parse((ROOT / "core/kernel/data_plane/changes.py").read_text())
    engine = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ChangeEngine"
    )
    used = set()
    for method in engine.body:
        if not isinstance(method, ast.FunctionDef):
            continue
        if not (
            method.name in ("_apply_locked", "_commit")
            or method.name.startswith("_check_")
        ):
            continue
        for call in ast.walk(method):
            if (
                isinstance(call, ast.Call)
                and getattr(call.func, "id", "") == "Refusal"
                and len(call.args) == 2
                and isinstance(call.args[1], ast.Constant)
            ):
                used.add(call.args[1].value)
    assert used <= set(ch.APPLY_REFUSALS)
    assert len(used) >= 25


def test_the_page_names_every_setting_and_its_default():
    for path in cs._FIXED:
        assert f"`{path}`" in PAGE or path.rsplit("/", 1)[1] in PAGE
    assert f"{cs.IDLE_MAX}" in PAGE and "default 300" in PAGE
    assert "default 168" in PAGE and "default 28800" in PAGE
    assert (cs.IDLE_DEFAULT, cs.LIFETIME_DEFAULT, cs.CRL_AGE_DEFAULT) == (
        300,
        28800,
        168,
    )
    assert (cs.PER_OPERATOR_DEFAULT, cs.TOTAL_DEFAULT) == (2, 8)
    assert "defaults 2 and 8" in PAGE
    assert (ch.TIMER_MIN, ch.TIMER_MAX_ALONE, ch.TIMER_MAX_WITH_SECOND) == (
        60,
        600,
        3600,
    )
    assert "60 to 600 seconds" in PAGE and "60 to 3600" in PAGE
    assert "at most 64 KiB" in PAGE and ch.MAX_REQUEST_BYTES == 64 * 1024
    assert ch.SUMMARY_MAX == 200 and "at most 200 characters" in PAGE


def test_the_page_names_every_command_and_option_the_parser_has():
    for command in ("draft", "show", "list", "sign", "approve", "apply", "confirm", "revert",
                    "withdraw", "abort-pending"):  # fmt: skip
        assert f"changes {command}" in PAGE
    for command in ("status", "disable"):
        assert f"console {command}" in PAGE
    for option in ("--apply-within", "--apply-after", "--apply", "--final-try-ok", "--second",
                   "--witnessed-by", "--confirm-seconds", "--pin-file", "--summary"):  # fmt: skip
        assert option in PAGE
    assert ch.CLASSES == tuple(ch.ROLES_FOR_CLASS)
    for cls in ch.CLASSES:
        assert f"`{cls}`" in PAGE


def test_the_confirm_code_is_eight_symbols_and_a_check_character():
    assert (
        ch.CODE_LENGTH == 8 and len(ch.CODE_ALPHABET) == 32 and len(ch.new_code()) == 9
    )
    assert "8 characters from a 32-symbol" in PAGE and "40 bits" in PAGE
    assert not set("ILOU") & set(ch.CODE_ALPHABET)


def test_the_page_uses_no_dash_the_repository_avoids():
    assert "—" not in PAGE and "–" not in PAGE


def test_the_page_names_the_pointer_reason_the_hard_link_need_and_the_code_file_rule():
    assert (
        ch.POINTER_REASON == "pointer not written"
        and f"`{ch.POINTER_REASON}`" in _flat(PAGE)
    )
    assert "The store needs a filesystem with hard links" in _flat(PAGE)
    assert "delete it after use" in _flat(PAGE)
    audit = _flat((ROOT / "docs" / "AUDIT_LOG.md").read_text())
    assert f"`{ch.POINTER_REASON}`" in audit
