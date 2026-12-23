"""docs/validation/CMMC_TRACE.md and scripts/cmmc_trace.py: the trace is
current, generated from the control map, holds each of the 110 Level 2
requirements once with the map's label, the Level 1 and Level 3 lists are
whole, every cited test exists, the points are the methodology's, a blank
value is never shown as zero, and the page claims no assessment result."""

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "cmmc_trace.py"
PAGE = ROOT / "docs" / "validation" / "CMMC_TRACE.md"

_spec = importlib.util.spec_from_file_location("cmmc_trace", SCRIPT)
cmmc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cmmc)
controls = cmmc.controls

# NIST SP 800-171 DoD Assessment Methodology, Version 1.2.1, section 5.d,
# quoted as printed. The 5 and 3 point lists are read from these sentences;
# Annex A gives every other requirement 1, except the two section 5.e scores
# at 3 to 5 (3.5.3 and 3.13.11) and 3.12.4, which it marks NA.
METHODOLOGY_5D = """
(1) Basic Security Requirements with a value of 5 points include 3.1.1, 3.1.2,
3.2.1, 3.2.2, 3.3.1, 3.4.1, 3.4.2, 3.5.1, 3.5.2, 3.6.1, 3.6.2, 3.7.2, 3.8.3, 3.9.2,
3.10.1, 3.10.2, 3.12.1, 3.12.3, 3.13.1, 3.13.2, 3.14.1, 3.14.2, and 3.14.3.
(2) Derived Security Requirements with a value of 5 points include 3.1.12,
3.1.13, 3.1.16, 3.1.17, 3.1.18, 3.3.5, 3.4.5, 3.4.6, 3.4.7, 3.4.8, 3.5.10, 3.7.5,
3.8.7, 3.11.2, 3.13.5, 3.13.6, 3.13.15, 3.14.4, and 3.14.6.
(1) Basic Security Requirements with a value of 3 points include 3.3.2, 3.7.1,
3.8.1, 3.8.2, 3.9.1, 3.11.1, and 3.12.2.
(2) Derived Security Requirements with a value of 3 points include 3.1.5,
3.1.19, 3.7.4, 3.8.8, 3.13.8, 3.14.5, and 3.14.7.
"""
SECTION_5E = {"3.5.3", "3.13.11"}
ANNEX_A_NA = {"3.12.4"}


def _listed(text: str) -> dict[int, list[str]]:
    """Points: the requirements the quoted sentences name at that value."""
    found: dict[int, list[str]] = {}
    flat = " ".join(text.split())
    sentence = r"with a value of (\d) points include (.*?)\.(?=\s|$)"
    for value, names in re.findall(sentence, flat):
        found.setdefault(int(value), []).extend(re.findall(r"3\.\d+\.\d+", names))
    return found


# The requirements the methodology marks as FAR 52.204-21 basic safeguarding.
FAR_MARKED = [
    "3.1.1",
    "3.1.2",
    "3.1.20",
    "3.1.22",
    "3.5.1",
    "3.5.2",
    "3.8.3",
    "3.10.1",
    "3.10.3",
    "3.10.4",
    "3.10.5",
    "3.13.1",
    "3.13.5",
    "3.14.1",
    "3.14.2",
    "3.14.4",
    "3.14.5",
]

# 32 CFR 170.14(c)(4), table 1.
LEVEL3 = [
    "3.1.2e",
    "3.1.3e",
    "3.2.1e",
    "3.2.2e",
    "3.4.1e",
    "3.4.2e",
    "3.4.3e",
    "3.5.1e",
    "3.5.3e",
    "3.6.1e",
    "3.6.2e",
    "3.9.2e",
    "3.11.1e",
    "3.11.2e",
    "3.11.3e",
    "3.11.4e",
    "3.11.5e",
    "3.11.6e",
    "3.11.7e",
    "3.12.1e",
    "3.13.4e",
    "3.14.1e",
    "3.14.3e",
    "3.14.6e",
]

BANNED = re.compile(
    r"\b(certified|compliant|compliance|validated|FIPS[- ]?140(-[23])?[- ]validated|"
    r"100% offline|fully offline|tamper[- ]?proof|zero[- ]trust|authenticates agents)\b",
    re.IGNORECASE,
)

# The only places a banned word may stand, each pinned below: the name of the
# kernel's report, statements that the cryptography is not in a validated
# module, the control map's title for 3.13.11, and Annex A's case for 3.13.11.
ALLOWED = (
    "compliance report",
    "does not run in a validated module",
    "no call runs inside a validated module",
    "Not in a validated module",
    "Validated cryptography protecting the confidentiality of CUI",
    "but is not FIPS validated",
)

CHECKED = (
    PAGE,
    SCRIPT,
    ROOT / "scripts" / "controls.py",
    ROOT / "docs" / "NIST_800_171.md",
)


def _unquoted(text: str) -> str:
    for phrase in ALLOWED:
        text = text.replace(phrase, "")
    return text


def _page() -> str:
    return PAGE.read_text(encoding="utf-8")


def _label(cell: str) -> str:
    """The label in a cell, without the scope a Meets carries."""
    return cell.split(" (", 1)[0]


def _level2_rows(text: str) -> dict[str, list[str]]:
    """Requirement: its cells, for each Level 2 table row on the page."""
    rows = {}
    for line in text.splitlines():
        found = re.match(r"^\| [A-Z]{2}\.L2-(3\.\d+\.\d+) ", line)
        if found:
            assert found.group(1) not in rows, f"{found.group(1)} is listed twice"
            rows[found.group(1)] = [c.strip() for c in line.strip("|").split(" | ")]
    return rows


def test_the_trace_is_current_and_sound():
    assert cmmc.problems() == []
    assert _page() == cmmc.render()


def test_the_check_command_passes_on_the_committed_trace():
    run = subprocess.run(
        [sys.executable, str(SCRIPT), "--check"], cwd=ROOT, capture_output=True,
        text=True, timeout=120, check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr


def test_every_one_of_the_110_is_on_the_page_once():
    rows = _level2_rows(_page())
    assert list(rows) == controls.all_requirements()
    assert len(rows) == 110


def test_each_row_carries_the_maps_label():
    rows = _level2_rows(_page())
    for requirement, _title, status, *_ in controls.ROWS:
        assert _label(rows[requirement][2]) == cmmc.FROM_STATUS[status], requirement
    for ids, _why in controls.ORGANIZATION:
        for requirement in (r.strip() for r in ids.split(",")):
            assert rows[requirement][2] == cmmc.CUSTOMER, requirement


def test_every_meets_shows_its_scope_in_both_tables():
    text = _page()
    rows = _level2_rows(text)
    meets = [r for r, cells in rows.items() if _label(cells[2]) == cmmc.MEETS]
    assert meets and sorted(meets, key=cmmc._key) == sorted(cmmc.SCOPE, key=cmmc._key)
    for requirement in meets:
        assert rows[requirement][2] == f"Meets ({cmmc.SCOPE[requirement]})"
    bare = re.findall(r"^.*\| Meets \|.*$", text, re.MULTILINE)
    assert bare == [f"| Meets | {cmmc.MEANING[cmmc.MEETS]} |"]
    level1 = re.findall(r"^\| \([ivx]+\) \|.*\| (Meets[^|]*) \|$", text, re.MULTILINE)
    assert level1 == ["Meets (the kernel's own connections, with air-gap mode on)"]


@pytest.mark.parametrize(
    ("scope", "problem"),
    [
        ({**cmmc.SCOPE, "3.1.1": "x"}, "3.1.1: a scope goes with Meets and only with it"),
        ({k: v for k, v in cmmc.SCOPE.items() if k != "3.3.6"},
         "3.3.6: a scope goes with Meets and only with it"),
        ({**cmmc.SCOPE, "3.3.6": ""}, "3.3.6: a scope goes with Meets"),
        ({**cmmc.SCOPE, "3.99.1": "x"}, "3.99.1: a scope for no requirement"),
    ],
)  # fmt: skip
def test_a_missing_or_stray_scope_is_reported(monkeypatch, scope, problem):
    monkeypatch.setattr(cmmc, "SCOPE", scope)
    assert any(problem in e for e in cmmc.problems()), cmmc.problems()


def test_the_label_counts_at_the_top_equal_the_maps_counts():
    text = _page()
    line = re.search(r"^\| 2 \| 110 \| (.*) \|$", text, re.MULTILINE).group(1)
    shown = dict(part.split(": ") for part in line.split("; "))
    status = [row[2] for row in controls.ROWS]
    left = sum(len(ids.split(",")) for ids, _ in controls.ORGANIZATION)
    assert shown == {
        cmmc.MEETS: str(status.count(controls.IMPLEMENTED)),
        cmmc.SUPPORTS: str(status.count(controls.PARTIAL)),
        cmmc.GAP: str(status.count(controls.GAP)),
        cmmc.CUSTOMER: str(left),
    }
    assert sum(int(n) for n in shown.values()) == 110


def test_the_counts_follow_the_map_and_are_not_typed():
    rows = list(controls.ROWS)
    first = rows[0]
    rows[0] = first[:2] + (controls.IMPLEMENTED,) + first[3:]
    before = re.search(r"^\| 2 \| 110 \| (.*) \|$", cmmc.render(), re.MULTILINE)
    after = re.search(r"^\| 2 \| 110 \| (.*) \|$", cmmc.render(rows), re.MULTILINE)
    assert before.group(1) != after.group(1)


def test_a_gap_is_never_shown_as_meets():
    gaps = [row[0] for row in controls.ROWS if row[2] == controls.GAP]
    assert gaps, "the map has a gap to show"
    rows = _level2_rows(_page())
    assert all(rows[r][2] == cmmc.GAP for r in gaps)
    assert cmmc.FROM_STATUS[controls.GAP] not in (cmmc.MEETS, cmmc.SUPPORTS)


def test_every_test_cited_as_evidence_exists():
    known = controls.test_names()
    cited = re.findall(r"^- `tests/([^`]+)`", _page(), re.MULTILINE)
    assert cited and set(cited) <= known
    for row in cmmc.LEVEL3:
        assert set(row[6]) <= known


def test_each_row_with_tests_lists_them_under_its_requirement():
    text = _page()
    for requirement, title, _l, _d, _c, _p, tests in cmmc.level2() + cmmc.LEVEL3:
        if tests:
            section = text.split(f"\n### {requirement}\n", 1)[1].split("\n### ", 1)[0]
            assert title in section
            assert [f"tests/{t}" for t in tests] == re.findall(
                r"^- `([^`]+)`", section, re.MULTILINE
            )


def test_the_pages_and_the_scripts_keep_the_wording_rule():
    for path in CHECKED:
        found = BANNED.search(_unquoted(path.read_text(encoding="utf-8")))
        assert not found, f"{path.name}: {found.group(0)}"


@pytest.mark.parametrize(
    "phrase",
    ["certified", "Compliant", "compliance", "FIPS validated", "FIPS-validated",
     "FIPS" + " 1" + "40-validated", "FIPS" + " 1" + "40-3 validated", "validated", "100% offline",
     "fully offline", "tamper-proof", "tamper proof", "tamperproof", "zero trust",
     "authenticates agents"],
)  # fmt: skip
def test_the_wording_rule_catches_each_banned_phrase(phrase):
    assert BANNED.search(_unquoted(f"the kernel is {phrase} here"))


def test_each_allowed_phrase_is_used_and_lets_through_only_itself():
    texts = [path.read_text(encoding="utf-8") for path in CHECKED]
    for phrase in ALLOWED:
        assert any(phrase in text for text in texts), phrase
        assert BANNED.search(phrase), phrase
    assert BANNED.search(_unquoted("a compliance claim and a validated module"))


def test_the_compliance_report_is_the_kernels_report_name():
    code = (ROOT / "core" / "kernel" / "data_plane" / "__init__.py").read_text()
    assert "def export_compliance_report(self)" in code


def test_the_page_says_what_a_label_is_not():
    text = " ".join(_page().split())
    assert "It is not an assessment and not a certification" in text
    assert "does not say that any system meets the requirement" in text
    assert "No certification is claimed." in text
    assert "the organization's boundary may add to what the requirement needs" in text
    assert (
        "A label does not change an SPRS deduction, earns no points and is not an "
        "input to an SPRS score"
    ) in text
    for label, meaning in cmmc.MEANING.items():
        assert f"| {label} | {meaning} |" in _page()


def test_a_stale_trace_fails_the_check_and_is_rewritten(tmp_path, monkeypatch, capsys):
    stale = tmp_path / "validation" / "CMMC_TRACE.md"
    monkeypatch.setattr(cmmc, "TRACE", stale)
    assert cmmc.main(["--check"]) == 1
    assert "out of date" in capsys.readouterr().err
    assert cmmc.main([]) == 0
    assert cmmc.main(["--check"]) == 0
    stale.write_text(cmmc.render() + "edited by hand\n", encoding="utf-8")
    assert cmmc.main(["--check"]) == 1


def test_a_fault_stops_the_trace_from_being_written(tmp_path, monkeypatch, capsys):
    target = tmp_path / "CMMC_TRACE.md"
    monkeypatch.setattr(cmmc, "TRACE", target)
    monkeypatch.setattr(cmmc, "problems", lambda: ["3.1.1: no such test x"])
    assert cmmc.main([]) == 1
    assert not target.exists()
    target.write_text(cmmc.render(), encoding="utf-8")
    assert cmmc.main(["--check"]) == 1
    assert "no such test x" in capsys.readouterr().err


def test_a_fault_in_the_control_map_fails_the_trace():
    rows = [row[:6] + (["test_x.py::test_gone"],) if row[0] == "3.1.1" else row
            for row in controls.ROWS]  # fmt: skip
    assert any("control map: 3.1.1: no such test" in e for e in cmmc.problems(rows))


def test_every_level1_requirement_is_one_of_the_110():
    every = set(controls.all_requirements())
    named = [r for *_, ids in cmmc.LEVEL1 for r in ids]
    assert set(named) <= every
    assert sorted(named, key=cmmc._key) == FAR_MARKED
    assert [p for p, *_ in cmmc.LEVEL1] == cmmc.LEVEL1_PARAGRAPHS
    assert len(cmmc.LEVEL1) == 15 and len(named) == 17


def test_level1_rows_are_marked_on_the_page():
    rows = _level2_rows(_page())
    for requirement, cells in rows.items():
        assert cells[1] == ("1, 2" if requirement in FAR_MARKED else "2"), requirement


def test_the_quoted_lists_hold_42_at_5_and_14_at_3():
    listed = _listed(METHODOLOGY_5D)
    assert sorted(listed) == [3, 5]
    assert len(listed[5]) == len(set(listed[5])) == 42
    assert len(listed[3]) == len(set(listed[3])) == 14


def test_the_points_are_the_methodologys():
    every = controls.all_requirements()
    listed = _listed(METHODOLOGY_5D)
    assert list(cmmc.SPRS) == every
    assert {r for r, v in cmmc.SPRS.items() if v == 5} == set(listed[5]) | SECTION_5E
    assert {r for r, v in cmmc.SPRS.items() if v == 3} == set(listed[3])
    assert {r for r, v in cmmc.SPRS.items() if v is None} == ANNEX_A_NA
    rest = set(every) - set(listed[5]) - set(listed[3]) - SECTION_5E - ANNEX_A_NA
    assert {r for r, v in cmmc.SPRS.items() if v == 1} == rest
    assert set(cmmc.PARTIAL_POINTS) == SECTION_5E
    assert all(value == 3 for value, _case in cmmc.PARTIAL_POINTS.values())


def test_the_page_says_the_values_are_transcribed():
    text = " ".join(_page().split())
    assert "The values are transcribed by hand from Annex A" in text
    assert "the 5 and 3 point lists of section 5.d, stored as quoted text" in text


def test_the_points_are_only_1_3_or_5_and_sum_to_the_whole_deduction():
    valued = [v for v in cmmc.SPRS.values() if v is not None]
    assert set(valued) == {1, 3, 5}
    assert len(valued) == 109
    listed = _listed(METHODOLOGY_5D)
    ones = 110 - len(listed[5]) - len(listed[3]) - len(SECTION_5E) - len(ANNEX_A_NA)
    full = 5 * (len(listed[5]) + len(SECTION_5E)) + 3 * len(listed[3]) + ones
    assert sum(valued) == full == 313
    assert f"The values sum to {sum(valued)}, counting 5 for those two;" in " ".join(
        _page().split()
    )


def test_a_blank_value_is_never_shown_as_zero():
    rows = _level2_rows(_page())
    assert rows["3.12.4"][3] == "not given"
    for requirement, cells in rows.items():
        value = cmmc.SPRS[requirement]
        if value is None:
            assert cells[3] == "not given", requirement
        else:
            assert cells[3].split(" ")[0] == str(value), requirement
        assert not cells[3].startswith("0"), requirement
    assert cmmc.points("3.12.4") == "not given"
    assert cmmc.points("3.5.3") == (
        "5 (3 if MFA is implemented only for remote and privileged users)"
    )
    assert cmmc.points("3.13.11") == (
        "5 (3 if encryption is employed, but is not FIPS validated, which is the "
        "kernel as shipped)"
    )
    assert cmmc.points("3.1.3") == "1"


def test_the_points_section_gives_each_case_of_3():
    text = " ".join(_page().split())
    assert (
        "3.5.3 if MFA is implemented only for remote and privileged users; 3.13.11 "
        "if encryption is employed, but is not FIPS validated, which is the kernel "
        "as shipped"
    ) in text
    assert "when partly in place" not in text


def test_level3_is_the_selected_24_and_none_is_meets():
    assert [row[0] for row in cmmc.LEVEL3] == LEVEL3
    labels = [row[2] for row in cmmc.LEVEL3]
    assert cmmc.MEETS not in labels
    for requirement, _t, label, _d, _c, _p, tests in cmmc.LEVEL3:
        assert (label == cmmc.SUPPORTS) == bool(tests), requirement
    text = _page()
    for requirement in LEVEL3:
        assert re.search(rf"^\| [A-Z]{{2}}\.L3-{re.escape(requirement)} .* \| 1 \|",
                         text, re.MULTILINE), requirement  # fmt: skip
    assert f"{labels.count(cmmc.NOT_ADDRESSED)} are {cmmc.NOT_ADDRESSED}" in text


def _l3(**change):
    row = dict(zip(("id", "title", "label", "does", "customer", "pages", "tests"),
                   cmmc.LEVEL3[-1]))  # fmt: skip
    row.update(change)
    return [*cmmc.LEVEL3[:-1], tuple(row.values())]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"label": cmmc.MEETS}, "Level 3 label 'Meets' is not allowed"),
        ({"label": cmmc.SUPPORTS}, "tests go with Supports and only with it"),
        ({"tests": ["test_x.py::test_gone"]}, "tests go with Supports"),
        ({"customer": ""}, "title and both statements are needed"),
        ({"pages": "MISSING.md"}, "no such page MISSING.md"),
    ],
)  # fmt: skip
def test_each_kind_of_level3_fault_is_reported(change, problem):
    found = cmmc.problems(level3=_l3(**change))
    assert found and any(problem in e for e in found)


def test_a_level3_test_that_does_not_exist_is_reported():
    supported = next(i for i, row in enumerate(cmmc.LEVEL3) if row[2] == cmmc.SUPPORTS)
    rows = list(cmmc.LEVEL3)
    rows[supported] = rows[supported][:6] + (["test_x.py::test_gone"],)
    assert any("no such test test_x.py::test_gone" in e
               for e in cmmc.problems(level3=rows))  # fmt: skip


def test_level3_needs_all_24_in_order():
    assert any("Level 3 needs 24" in e for e in cmmc.problems(level3=cmmc.LEVEL3[:-1]))
    swapped = [cmmc.LEVEL3[1], cmmc.LEVEL3[0], *cmmc.LEVEL3[2:]]
    assert "Level 3 rows are out of order" in cmmc.problems(level3=swapped)


@pytest.mark.parametrize(
    ("attribute", "value", "problem"),
    [
        ("SPRS", {**cmmc.SPRS, "3.1.3": 2}, "3.1.3: points 2 are not 1, 3 or 5"),
        ("SPRS", {**cmmc.SPRS, "3.1.3": 0}, "3.1.3: points 0 are not 1, 3 or 5"),
        ("SPRS", {**cmmc.SPRS, "3.1.3": None}, "3.1.3: no points and no reason"),
        ("SPRS", {k: v for k, v in cmmc.SPRS.items() if k != "3.1.3"},
         "points are not given for exactly the 110"),
        ("PARTIAL_POINTS", {**cmmc.PARTIAL_POINTS, "3.5.3": (1, "x")},
         "3.5.3: partial points"),
        ("PARTIAL_POINTS", {**cmmc.PARTIAL_POINTS, "3.5.3": (3, "")},
         "3.5.3: partial points"),
        ("PARTIAL_POINTS", {"3.1.3": (3, "x")}, "3.1.3: partial points"),
        ("LEVEL1", cmmc.LEVEL1[:-1], "Level 1 paragraphs are not"),
        ("LEVEL1", [*cmmc.LEVEL1[:-1], ("xv", "t", ["3.14.99"])],
         "3.14.99: Level 1 names no such requirement"),
        ("LEVEL1", [*cmmc.LEVEL1[:-1], ("xv", "t", ["3.1.1"])],
         "a Level 1 requirement is named twice"),
        ("TITLES", {k: v for k, v in cmmc.TITLES.items() if k != "3.1.6"},
         "3.1.6: no title"),
        ("TITLES", {**cmmc.TITLES, "3.1.1": "x"},
         "3.1.1: a title for a requirement the map answers with a row"),
        ("FROM_STATUS", {**cmmc.FROM_STATUS, controls.GAP: "Met"},
         "unknown label 'Met'"),
    ],
)  # fmt: skip
def test_each_kind_of_data_fault_is_reported(monkeypatch, attribute, value, problem):
    monkeypatch.setattr(cmmc, attribute, value)
    assert any(problem in e for e in cmmc.problems()), cmmc.problems()


def test_the_sources_are_cited_on_the_page():
    text = " ".join(_page().split())
    for needle in (
        "DoD Assessment Methodology, Version 1.2.1, June 24, 2020",
        "NIST-SP-800-171-Assessment-Methodology-Version-1.2.1-6.24.2020.pdf",
        "32 CFR 170.14(c)(4)", "48 CFR 52.204-21", "32 CFR 170.24(c)(3)",
        "NIST SP 800-171 Revision 2", "NIST SP 800-172, February 2021",
    ):  # fmt: skip
        assert needle in text, needle


def test_the_makefile_regenerates_both_traces():
    makefile = (ROOT / "Makefile").read_text()
    target = re.search(r"^trace:.*\n((?:\t.*\n)+)", makefile, re.MULTILINE).group(1)
    assert target.split("\n")[:2] == [
        "\t$(PYTHON) scripts/trace.py",
        "\t$(PYTHON) scripts/cmmc_trace.py",
    ]


def test_each_level1_paragraph_shows_the_labels_of_its_requirements_once():
    labels = {row[0]: row[2] for row in cmmc.level2()}
    text = _page()
    for paragraph, _text, ids in cmmc.LEVEL1:
        line = re.search(rf"^\| \({paragraph}\) \|.*\|$", text, re.MULTILINE).group(0)
        shown = line.strip("|").split(" | ")[3].strip()
        expected = ", ".join(dict.fromkeys(cmmc.shown(r, labels[r]) for r in ids))
        assert shown == expected, paragraph
    assert re.search(
        r"^\| \(ix\) .* \| Customer responsibility \|$", text, re.MULTILINE
    )


def test_the_level1_pairing_is_called_this_pages_reading():
    text = " ".join(_page().split())
    assert "It marks the set only; the pairing of each requirement to a FAR" in text
    assert "paragraph is this page's reading of the two texts" in text


# -- tests that can be skipped ---------------------------------------------------------


def _skips(tmp_path, files: dict[str, str]) -> dict[str, str]:
    tests = tmp_path / "tests"
    tests.mkdir()
    for name, source in files.items():
        (tests / name).write_text(source)
    return cmmc.skippable(tests)


def test_each_way_a_test_can_skip_is_found(tmp_path):
    conftest = """
import pytest

def _start():
    pytest.skip("no tool")

@pytest.fixture
def tool():
    return _start()

@pytest.fixture
def plain():
    return 1

@pytest.fixture
def site(tool):
    return tool
"""
    module = """
import pytest

def helper():
    pytest.skip("not here")

@pytest.mark.skipif(True, reason="x")
def test_marked():
    pass

def test_by_fixture(site):
    pass

def test_by_helper():
    helper()

def test_by_own_skip():
    pytest.skip("x")

def test_plain(plain, tmp_path):
    pass

@tools.other.skip
def test_with_a_decorator_that_is_not_a_mark():
    pass
"""
    whole = "import pytest\n\npytestmark = pytest.mark.skipif(True, reason='x')\n\n"
    found = _skips(tmp_path, {
        "conftest.py": conftest,
        "test_a.py": module,
        "test_b.py": whole + "def test_any():\n    pass\n",
        "test_c.py": "import pytest\n\npytest.importorskip('nothing')\n\n"
                     "def test_any():\n    pass\n",
    })  # fmt: skip
    assert found == {
        "test_a.py::test_marked": "a skip mark",
        "test_a.py::test_by_fixture": "`tool`",
        "test_a.py::test_by_helper": "`helper`",
        "test_a.py::test_by_own_skip": "a skip in the test",
        "test_b.py::test_any": "a skip mark on its file",
        "test_c.py::test_any": "a skip in its file",
    }


def test_a_file_without_a_conftest_is_read(tmp_path):
    found = _skips(tmp_path, {"test_a.py": "def test_x():\n    pass\n"})
    assert found == {}


def test_cited_tests_that_can_be_skipped_are_marked_on_the_page():
    skips = cmmc.skippable()
    text = _page()
    cited = re.findall(r"^- `tests/([^`]+)`(.*)$", text, re.MULTILINE)
    marked = {test for test, note in cited if "may be skipped" in note}
    assert marked == {test for test, _ in cited if test in skips}
    assert (
        "tests/test_tpm.py::test_a_key_sealed_by_another_tpm_does_not_unseal` " in text
    )
    assert "(may be skipped where `soft_tpm` skips)" in text
    assert "(may be skipped where `soft_card` skips)" in text
    rows = _level2_rows(text)
    for requirement, _t, _l, _d, _c, _p, tests in cmmc.level2():
        may = sum(1 for t in tests if t in skips)
        assert rows[requirement][6] == (f"{len(tests)} ({may} may be skipped)"
                                        if may else str(len(tests)))  # fmt: skip


def test_ci_turns_the_simulator_skips_into_failures():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    for setting in ("NGARI_REQUIRE_TPM_SIM", "NGARI_REQUIRE_PKCS11_SIM",
                    "NGARI_REQUIRE_BWRAP"):  # fmt: skip
        assert f'{setting}: "1"' in workflow
        assert f"`{setting}`" in _page()


def test_only_a_meets_shows_a_scope():
    assert cmmc.SCOPE["3.3.6"]
    assert cmmc.shown("3.3.6", cmmc.MEETS) == f"Meets ({cmmc.SCOPE['3.3.6']})"
    assert cmmc.shown("3.3.6", cmmc.SUPPORTS) == cmmc.SUPPORTS
    assert cmmc.shown("3.1.1", cmmc.MEETS) == cmmc.MEETS
