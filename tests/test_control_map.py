"""docs/NIST_800_171.md and scripts/controls.py: the map is current, every
one of the 110 requirements is accounted for once, every test and page it
cites exists, and it claims no assessment result."""

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "controls.py"
PAGE = ROOT / "docs" / "NIST_800_171.md"

_spec = importlib.util.spec_from_file_location("controls", SCRIPT)
controls = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(controls)

ROW = (
    "3.1.1",
    "title",
    controls.PARTIAL,
    "does",
    "remaining",
    "PIV_CAC.md",
    ["test_control_map.py::test_the_map_is_current_and_sound"],
)


def _rest(*mapped: str):
    """An organization list naming every requirement but the mapped ones."""
    left = [r for r in controls.all_requirements() if r not in mapped]
    return [(", ".join(left), "why")]


def test_the_map_is_current_and_sound():
    assert controls.problems() == []
    assert PAGE.read_text(encoding="utf-8") == controls.render()


def test_the_check_command_passes_on_the_committed_map():
    run = subprocess.run(
        [sys.executable, str(SCRIPT), "--check"], cwd=ROOT, capture_output=True,
        text=True, timeout=120, check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr


def test_there_are_110_requirements_and_each_is_counted_once():
    every = controls.all_requirements()
    assert len(every) == len(set(every)) == 110
    assert every[0] == "3.1.1" and every[-1] == "3.14.7"
    text = PAGE.read_text(encoding="utf-8")
    counts = [int(n) for n in re.findall(r"^\| \w+ \| (\d+) \|", text, re.MULTILINE)]
    assert len(counts) == 4 and sum(counts) == 110


def test_every_family_heading_and_requirement_row_is_on_the_page():
    text = PAGE.read_text(encoding="utf-8")
    for requirement, title, status, *_ in controls.ROWS:
        assert f"| {requirement} {title} | {status} |" in text
    for ids, _why in controls.ORGANIZATION:
        assert f"| {ids} |" in text


def test_a_sound_map_has_no_problems():
    assert controls.problems([ROW], _rest("3.1.1")) == []


@pytest.mark.parametrize(
    ("rows", "organization", "problem"),
    [
        ([ROW], _rest("3.1.1", "3.1.2"), "3.1.2: not accounted for"),
        ([ROW], _rest(), "3.1.1: named more than once"),
        ([(("3.1.99",) + ROW[1:])], _rest(), "3.1.99: not a requirement"),
        ([ROW[:2] + ("Met",) + ROW[3:]], _rest("3.1.1"), "unknown status 'Met'"),
        ([ROW[:3] + ("",) + ROW[4:]], _rest("3.1.1"), "both statements are needed"),
        ([ROW[:6] + ([],)], _rest("3.1.1"), "3.1.1: no test shows it"),
        ([ROW[:6] + (["test_x.py::test_gone"],)], _rest("3.1.1"),
         "no such test test_x.py::test_gone"),
        ([ROW[:5] + ("MISSING.md",) + ROW[6:]], _rest("3.1.1"),
         "no such page MISSING.md"),
        ([("3.1.2",) + ROW[1:], ROW], _rest("3.1.1", "3.1.2"), "rows are out of order"),
    ],
)  # fmt: skip
def test_each_kind_of_fault_is_reported(rows, organization, problem):
    assert any(problem in found for found in controls.problems(rows, organization))


def test_a_gap_needs_no_test_and_other_statuses_do():
    gap = ROW[:2] + (controls.GAP,) + ROW[3:6] + ([],)
    assert controls.problems([gap], _rest("3.1.1")) == []


def test_a_stale_page_fails_the_check(tmp_path, monkeypatch, capsys):
    stale = tmp_path / "NIST_800_171.md"
    stale.write_text(controls.render() + "edited by hand\n", encoding="utf-8")
    monkeypatch.setattr(controls, "MAP", stale)
    assert controls.main(["--check"]) == 1
    assert "out of date" in capsys.readouterr().err
    assert controls.main([]) == 0
    assert controls.main(["--check"]) == 0


def test_a_fault_stops_the_page_from_being_written(tmp_path, monkeypatch, capsys):
    target = tmp_path / "NIST_800_171.md"
    monkeypatch.setattr(controls, "MAP", target)
    monkeypatch.setattr(controls, "problems", lambda: ["3.1.1: no such test x"])
    assert controls.main([]) == 1
    assert not target.exists()
    assert controls.main(["--check"]) == 1
    assert "no such test x" in capsys.readouterr().err


def test_the_page_claims_no_assessment_result():
    text = PAGE.read_text(encoding="utf-8")
    assert "not an assessment" in text and "No certification is claimed" in text
    assert not re.search(r"\b(compliant|certified|accredited)\b", text, re.IGNORECASE)
    assert "32 CFR 170.14" in text and "Revision 2" in text


def test_the_makefile_regenerates_the_map():
    makefile = (ROOT / "Makefile").read_text()
    assert re.search(r"^controls:.*\n\t\$\(PYTHON\) scripts/controls\.py$", makefile,
                     re.MULTILINE)  # fmt: skip


_CONSOLE_TEST = re.compile(r"^test_console_\w+\.py::")
_TRACE = ROOT / "docs" / "validation" / "CMMC_TRACE.md"
_NEGATED_CLAIMS = re.compile(
    r"(listens? on no (network )?(port|socket)|no listening port|no logon session"
    r"|kernel has no (logon )?session|sends nothing between machines|no two-person rule"
    r"|opens no (TCP or UDP|network) socket|makes no connection between machines"
    r"|offers none)",
    re.IGNORECASE,
)
_CONSOLE_ROWS = (
    "3.1.9", "3.1.10", "3.1.11", "3.1.12", "3.1.13", "3.1.15",
    "3.13.8", "3.13.9", "3.13.15",
)  # fmt: skip


def _statements():
    for requirement, _title, _status, does, remaining, *_ in controls.ROWS:
        yield requirement, does
        yield requirement, remaining
    yield from controls.ORGANIZATION


def _trace():
    spec = importlib.util.spec_from_file_location(
        "cmmc_trace", ROOT / "scripts" / "cmmc_trace.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_statement_denies_what_the_console_does():
    for where, text in _statements():
        found = _NEGATED_CLAIMS.search(" ".join(text.split()))
        assert not found, (where, found.group(0))
    for page in (PAGE, _TRACE):
        text = " ".join(page.read_text(encoding="utf-8").split())
        assert not _NEGATED_CLAIMS.search(text), page.name


def test_no_level_3_entry_denies_what_the_console_does():
    for requirement, _title, _label, does, customer, *_ in _trace().LEVEL3:
        for text in (does, customer):
            found = _NEGATED_CLAIMS.search(" ".join(text.split()))
            assert not found, (requirement, found.group(0))


def test_the_phrases_that_deny_the_console_are_caught():
    for sentence in (
        "The kernel listens on no network port and offers none",
        "No listening port.",
        "The kernel has no logon session",
        "The kernel sends nothing between machines",
        "there is no two-person rule",
        "The kernel's process opens no TCP or UDP socket",
        "the kernel makes no connection between machines",
    ):
        assert _NEGATED_CLAIMS.search(sentence), sentence
    assert not _NEGATED_CLAIMS.search(
        "The kernel's process listens on no TCP or UDP port"
    )


def test_the_console_has_a_row_for_each_requirement_it_bears_on():
    rows = {row[0]: row for row in controls.ROWS}
    for requirement in _CONSOLE_ROWS:
        assert requirement in rows, requirement
        assert "console" in (rows[requirement][3] + rows[requirement][4]).lower()


def test_each_row_that_describes_the_console_cites_a_console_test():
    for requirement, _title, _status, does, remaining, _pages, tests in controls.ROWS:
        if "console" in (does + " " + remaining).lower():
            assert any(_CONSOLE_TEST.match(t) for t in tests), requirement


def test_a_row_that_gives_the_console_a_part_says_what_enables_it():
    rows = {row[0]: row for row in controls.ROWS}
    for requirement in ("3.1.9", "3.4.6", "3.4.7"):
        text = " ".join(rows[requirement][3:5]).lower()
        assert "signed change" in text or "signed settings" in text, requirement
