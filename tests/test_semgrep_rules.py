"""The project's semgrep rules (CI.md, Semgrep) without the engine: the
rules file is well formed, every rule has cases it must and must not
report, the Makefile target runs offline against the local file only, and
the documents describe the rules that exist. `make semgrep` runs the rules
themselves."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / ".semgrep" / "kernel.yml"
CASES = (ROOT / ".semgrep" / "kernel.py").read_text()
RULES = yaml.safe_load(RULES_FILE.read_text())["rules"]
IDS = [rule["id"] for rule in RULES]
MAKEFILE = (ROOT / "Makefile").read_text()
DOC = (ROOT / "CI.md").read_text()
TARGET = re.search(r"^semgrep:.*\n((?:\t.*\n)+)", MAKEFILE, re.MULTILINE).group(1)


def test_there_are_rules_and_each_has_one_name():
    assert len(IDS) == len(set(IDS)) == 11


@pytest.mark.parametrize("rule", RULES, ids=IDS)
def test_a_rule_is_complete(rule):
    assert rule["languages"] == ["python"]
    assert rule["severity"] == "ERROR"  # with --error, a finding fails the run
    assert len(" ".join(rule["message"].split())) > 40
    assert {"pattern", "patterns", "pattern-either"} & set(rule)
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)+", rule["id"])


@pytest.mark.parametrize("rule_id", IDS)
def test_a_rule_has_lines_it_must_report_and_lines_it_must_not(rule_id):
    assert len(re.findall(rf"# ruleid: {rule_id}\n", CASES)) >= 1
    assert len(re.findall(rf"# ok: {rule_id}\n", CASES)) >= 1


def test_every_case_names_a_rule_that_exists():
    named = set(re.findall(r"# (?:ruleid|ok): ([a-z0-9-]+)", CASES))
    assert named == set(IDS)
    # An annotation is followed by the line it speaks of, never by another.
    assert not re.search(r"# (?:ruleid|ok): .*\n\s*#", CASES)


def test_a_path_a_rule_leaves_out_exists():
    left_out = [
        path for rule in RULES for path in rule.get("paths", {}).get("exclude", [])
    ]
    assert sorted(left_out) == [
        "core/kernel/data_plane/recovery.py",
        "core/kernel/sandbox/",
    ]
    assert all((ROOT / path).exists() for path in left_out)
    assert not any("include" in rule.get("paths", {}) for rule in RULES)


def test_the_kernel_exempts_one_line_and_says_which_rule():
    exempt = {
        str(path.relative_to(ROOT)): re.findall(r"#\s*nosemgrep(.*)", path.read_text())
        for base in ("core/kernel", "scripts")
        for path in sorted((ROOT / base).rglob("*.py"))
        if "nosemgrep" in path.read_text()
    }
    assert exempt == {"core/kernel/data_plane/fips.py": [": approved-hashes-only"]}


def test_the_target_runs_offline_against_the_local_rules_only():
    assert ".semgrep/kernel.yml" in TARGET and "test .semgrep" in TARGET
    for flag in ("--metrics=off", "--disable-version-check", "--error"):
        assert flag in TARGET
    assert "core/kernel scripts" in TARGET
    assert TARGET.count("$(SEMGREP_ENV) $(SEMGREP) ") == 2
    assert re.search(
        r"^SEMGREP_ENV\s+:= SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0$",
        MAKEFILE,
        re.MULTILINE,
    )
    # One --config, a file in this repository: no registry pack, no "auto".
    assert re.findall(r"--config (\S+)", TARGET) == [".semgrep/kernel.yml"]


def test_the_engine_is_in_no_lock_and_no_ci_job():
    for lock in ("requirements.txt", "requirements-dev.txt", "requirements-dev.in"):
        text = (ROOT / "core" / "kernel" / lock).read_text()
        assert not re.search(r"^semgrep\b", text, re.MULTILINE | re.IGNORECASE), lock
    ci = re.search(r"^ci: (.*?) ##", MAKEFILE, re.MULTILINE).group(1).split()
    assert "semgrep" not in ci
    for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
        assert "make semgrep" not in workflow.read_text(), workflow.name
    doc = " ".join(DOC.split())
    assert "`make semgrep` is not a CI job and the engine is not in the locks" in doc
    assert "Semgrep Rules License v1.0" in doc


def test_the_document_lists_the_rules_that_exist():
    section = DOC[DOC.index("## Semgrep") : DOC.index("## Scorecard")]
    listed = re.findall(r"^\| `([a-z0-9-]+)` \|", section, re.MULTILINE)
    assert listed == IDS
    assert "`.semgrep/kernel.py` holds cases for every rule" in section


def test_codeql_leaves_out_the_cases_and_the_tests_alone():
    codeql = yaml.safe_load((ROOT / ".github" / "workflows" / "codeql.yml").read_text())
    (init,) = [
        step
        for job in codeql["jobs"].values()
        for step in job["steps"]
        if "codeql-action/init" in step.get("uses", "")
    ]
    # The kernel's own code is analysed whole: only the rule cases and the
    # tests, which make weak keys and open modes on purpose, are left out.
    assert yaml.safe_load(init["with"]["config"]) == {
        "paths-ignore": [".semgrep", "tests"]
    }
