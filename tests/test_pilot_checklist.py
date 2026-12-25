"""docs/PILOT_CHECKLIST.md against the code and the other pages: every
command it shows runs an entry point that exists with options the command
takes, every audit action it cites is in docs/AUDIT_LOG.md, every page and
test it names exists, every use case has its parts, the limits it lists are
in KNOWN_LIMITATIONS.md, each output string and exit status it promises
is in the code or page that gives it, the steps come in the order they
need, and none of the words a claim must not use is in it."""

import argparse
import re
import shlex
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE_PATH = ROOT / "docs" / "PILOT_CHECKLIST.md"
PAGE = PAGE_PATH.read_text()
AUDIT_DOC = (ROOT / "docs" / "AUDIT_LOG.md").read_text()
LIMITS = (ROOT / "KNOWN_LIMITATIONS.md").read_text()

_DOC_ROW = re.compile(
    r"^\| (?:`(?P<plain>[^`]+)`|\[`(?P<label>[^`]+)`\]\((?P=label)\)) \|",
    re.MULTILINE,
)


def _doc_rows(text):
    """Paths in a README documentation table: `path` or [`path`](path)."""
    return [m["plain"] or m["label"] for m in _DOC_ROW.finditer(text)]


def _has_doc_row(text, path):
    return path in _doc_rows(text)


PRIORITIES = {"must-have", "nice-to-have"}
BANNED = (
    "certified",
    "compliant",
    "fips validated",
    "fips-validated",
    "100% offline",
    "tamper-proof",
    "tamperproof",
    "zero trust",
    "zero-trust",
    "authenticates agents",
    "—",
    "–",
)
# Narration and first person: the page states what the kernel does now.
NARRATION = ("used to", "no longer", "fixed", "before the")
FIRST_PERSON = (" we ", " i ", " our ", " us ")

# Each output string a "Success when" promises, and where it comes from: a
# file and the text in it that prints or states it. A backticked string in
# that field is either here, part of a command the use case runs, an audit
# action of docs/AUDIT_LOG.md, or a file that exists.
OUTPUTS = {
    "KIT-OK": ("docs/OFFLINE_INSTALL.md", "echo KIT-OK"),
    "CEO": ("core/kernel/__init__.py", '("CEO", "strategic",'),
    "card:": ("core/kernel/data_plane/keys_cli.py", "f\"card: {facts['subject']}"),
    "STOP": ("docs/OFFLINE_INSTALL.md", "STOP: this step failed"),
    '"verdict": "holds"': ("scripts/zero_egress.py", '"holds"'),
    "sockets_off_the_machine": ("scripts/zero_egress.py", '"sockets_off_the_machine"'),
    "[]": ("scripts/zero_egress.py", "found = []"),
    "control_connection": ("scripts/zero_egress.py", 'result["control_connection"]'),
    "refused or unreachable": ("scripts/zero_egress.py", '"refused or unreachable"'),
    "Air gap: on": ("core/kernel/__init__.py", 'logger.info("Air gap: on")'),
    "air_gap=true": ("docs/AUDIT_LOG.md", "air-gap mode was on, as `air_gap`"),
    "agent 'CEO' is not registered": (
        "core/kernel/__init__.py",
        'f"agent {target!r} is not registered ({problem.reason}). {how}"',
    ),
    "register": ("docs/AGENT_IDENTITY.md", "`register`, `act`, `run`"),
    "reason=missing": ("docs/AGENT_IDENTITY.md", "manifest problem such as `missing`"),
    "agent_enforcement=monitor": (
        "docs/AUDIT_LOG.md",
        "`kernel_started` records `agent_enforcement` as `enforce` or `monitor`",
    ),
    "agent_enforcement=enforce": (
        "docs/AUDIT_LOG.md",
        "`kernel_started` records `agent_enforcement` as `enforce` or `monitor`",
    ),
    "sponsor=pilot-op": (
        "docs/AUDIT_LOG.md",
        "`sponsor` is the user id of the operator who sponsors the agent",
    ),
    "suspended": ("docs/AGENT_IDENTITY.md", "| `suspended` | A person suspended"),
    "audit log OK": ("core/kernel/data_plane/audit_cli.py", 'f"audit log OK:'),
    "matches the anchor": ("core/kernel/data_plane/audit_cli.py", "matches the anchor"),
    "log has N entries, the anchor recorded M": (
        "docs/AUDIT_LOG.md",
        "`log has N entries, the anchor recorded M`",
    ),
    "manifest checks": ("core/kernel/inference/models_cli.py", 'f"manifest checks:'),
    "does not match the signed entry": (
        "core/kernel/inference/models_cli.py",
        "does not match the signed entry for",
    ),
    "place the signed manifest at": (
        "core/kernel/inference/models_cli.py",
        'f"place the signed manifest at',
    ),
    '"enforced": true': ("core/kernel/inference/model_manifest.py", '"enforced":'),
    '"key_pinned": true': ("core/kernel/inference/model_manifest.py", '"key_pinned":'),
    "no manifest": ("docs/MODEL_SIGNING.md", "| `no manifest` | No manifest file |"),
    "pass": ("core/kernel/posture.py", 'PASS: "pass"'),
    "FAIL": ("core/kernel/posture.py", 'FAIL: "FAIL"'),
    "unverified": ("core/kernel/posture.py", 'UNVERIFIED: "unverified"'),
    "air_gap": ("docs/POSTURE.md", "| `air_gap` | Air-gap mode is on |"),
    "audit_log": ("docs/POSTURE.md", "| `audit_log` | The log has entries"),
    "key_hardware_bound": (
        "docs/POSTURE.md",
        "| `key_hardware_bound` | Never `pass`.",
    ),
    "agent_state_encryption": ("docs/POSTURE.md", "| `agent_state_encryption` |"),
    "--strict": ("docs/POSTURE.md", "with `--strict` a check is unverified"),
    "file": ("docs/KEY_PROVIDERS.md", "`file`, `tpm2` or `passphrase`"),
    "tpm2": ("docs/KEY_PROVIDERS.md", "`file`, `tpm2` or `passphrase`"),
    "passphrase": ("docs/KEY_PROVIDERS.md", "`file`, `tpm2` or `passphrase`"),
    "the passphrase does not open": (
        "core/kernel/data_plane/passphrase.py",
        'f"the passphrase does not open',
    ),
    "new records key": ("core/kernel/data_plane/keys_cli.py", 'f"new {purpose} key'),
    "new audit key": ("core/kernel/data_plane/keys_cli.py", 'f"new {purpose} key'),
    "is read-only and still opens what it wrote": (
        "core/kernel/data_plane/keys_cli.py",
        '"opens what it wrote"',
    ),
    "still checks the entries it wrote": (
        "core/kernel/data_plane/keys_cli.py",
        '"checks the entries it wrote"',
    ),
    "read-only": ("docs/KEY_PROVIDERS.md", "(`active`, `read-only`, `retired`)"),
    "reason=rotated": ("docs/AUDIT_LOG.md", "with the reason `rotated`"),
    "reason=completed": ("docs/AUDIT_LOG.md", "with the reason `completed`"),
    "model not verified": ("docs/GATEWAY.md", "| 403 | `model not verified` |"),
    "model not permitted": ("docs/GATEWAY.md", "| 403 | `model not permitted` |"),
    "rate limit exceeded": ("docs/GATEWAY.md", "| 429 | `rate limit exceeded` |"),
    "model refused": ("docs/GATEWAY.md", "| `model refused` | The proxy:"),
    "model not listed": ("docs/GATEWAY.md", "| `model not listed` | The proxy:"),
    "rate": ("docs/GATEWAY.md", "| `rate` | The proxy: the agent's"),
    "the audit log agrees with the file": (
        "docs/GATEWAY.md",
        "    the audit log agrees with the file",
    ),
    "PASS": ("docs/WALKTHROUGH.md", "its number, PASS, FAIL or SKIP"),
    "paused": (
        "docs/AGENT_IDENTITY.md",
        "| `paused` | A runaway trip paused the agent",
    ),
    "task_steps": ("docs/RUNAWAY.md", "| `steps` | `task_steps` |"),
    "recorded: yes": (
        "core/kernel/data_plane/audit_cli.py",
        """f"recorded: {'yes' if recorded == target.sha256 else 'no'}\"""",
    ),
    "lag: 0 entries": (
        "core/kernel/data_plane/audit_cli.py",
        """f"lag: {state['lag']} entries\"""",
    ),
    "verified, links only": (
        "docs/SIEM_EXPORT.md",
        "`verified, not anchored` or `verified, links only`",
    ),
    "findings": ("docs/SIEM_EXPORT.md", "The first line is `findings`, `verified`,"),
    "console: on": (
        "core/kernel/data_plane/console_cli.py",
        """f"console: {'on' if now['enabled'] else 'off'}\"""",
    ),
    "console: off": (
        "core/kernel/data_plane/console_cli.py",
        """f"console: {'on' if now['enabled'] else 'off'}\"""",
    ),
    "TLSv1.3": ("core/console/tls.py", 'APPROVED_VERSION = "TLSv1.3"'),
    "sha256": ("docs/CONSOLE_API.md", "`console_export`: one for every `evidence`"),
    "related_requirements": (
        "docs/POSTURE.md",
        "each check carries `related_requirements`",
    ),
}

# Each exit status a "Success when" promises, in the order it states them,
# and the text of the code or page that gives that status.
_VERIFY_EXITS = (
    "docs/AUDIT_LOG.md",
    (
        "prints `audit log OK: N entries verified` and exits 0, or prints the "
        "problem on stderr and exits 1"
    ),
)
_KEYS_EXITS = (
    "docs/KEY_PROVIDERS.md",
    "Exit status is 0 on success, 1 on a refused or failed command",
)
_CHECK_EXITS = ("docs/AGENT_IDENTITY.md", "exits 1 if it does not check")
_TRIPS_EXITS = ("docs/RUNAWAY.md", "It exits 1 while any trip is open and 0 with none")
_EXPORT_OK = (
    "docs/SIEM_EXPORT.md",
    "- 0 verified: no finding, and the last entry held is covered by a signed checkpoint",
)
_EXPORT_FINDINGS = ("docs/SIEM_EXPORT.md", "- 1 findings;")
_AGENTS_OK = ("core/kernel/data_plane/agents_cli.py", "return 0 if ok else 1")
EXITS = {
    "1": [("core/kernel/__init__.py", "print(USAGE) raise SystemExit(0)")],
    "2": [("docs/AIR_GAP.md", "The exit status is 0 when both hold")],
    "4": [_CHECK_EXITS],
    "5": [_KEYS_EXITS, _AGENTS_OK],
    "6": [_CHECK_EXITS, _AGENTS_OK],
    "7": [_VERIFY_EXITS, _VERIFY_EXITS, _VERIFY_EXITS],
    "8": [_VERIFY_EXITS],
    "9": [
        ("docs/MODEL_SIGNING.md", "The commands exit 0 when done, 1 when refused"),
        ("docs/MODEL_SIGNING.md", "The commands exit 0 when done, 1 when refused"),
    ],
    "10": [
        ("docs/POSTURE.md", "| 1 | `posture`: a check fails"),
        ("docs/POSTURE.md", "| 1 | `posture`: a check fails, or with `--strict`"),
        ("docs/POSTURE.md", "| 0 | `posture`: no check fails. `aibom`: every"),
    ],
    "12": [_KEYS_EXITS, _VERIFY_EXITS, _VERIFY_EXITS],
    "13": [_KEYS_EXITS, _VERIFY_EXITS],
    "15": [_TRIPS_EXITS, _CHECK_EXITS, _TRIPS_EXITS, _AGENTS_OK],
    "16": [_EXPORT_OK, _EXPORT_FINDINGS],
}
EXIT_CLAIM = re.compile(r"\bexits? [0-9]\b")
# Steps that need an earlier one, as text of the command lines, in the order
# the page must give them.
ORDER = (
    ("make offline-kit", "/opt/ns-bos/bin/python scripts/zero_egress.py"),
    ("/opt/ns-bos/bin/ns-bos --help", "python -m core.kernel"),
    ("export NGARI_PKCS11_MODULE", "keys card-check"),
    ("keys card-check --out operator.pem", "keys pin-operator --cert operator.pem"),
    ("keys pin-operator", "agents sponsor CEO"),
    ("agents sponsor CEO", "agents suspend CEO"),
    ("agents suspend CEO", "agents resume CEO"),
    ("audit anchor > anchor.json", "verify --anchor anchor.json"),
    ("keys pin-operator", "audit anchor --sign"),
    ("models sign", "models verify"),
    ("export NGARI_KEY_PROVIDER=passphrase", "keys export-recovery"),
    ("keys export-recovery", "keys restore"),
    ("keys restore", "keys rotate"),
    (
        "models sign --key signer.key --out manifest.json --entry",
        "agents sponsor Worker",
    ),
    ("agents sponsor Worker", "gateway keys mint Worker"),
    ("gateway keys mint Worker", "export NGARI_GATEWAY=1"),
    ("export NGARI_GATEWAY=1", "gateway keys revoke"),
    ("agents sponsor Engineer", "agents release"),
    ("agents trips", "agents release"),
    ("agents release", "audit show --action runaway_tripped"),
    ("audit export target set", "audit export run"),
    ("audit export run", "audit verify-export"),
    ("keys pin-operator --cert operator2.pem", "keys set-roles"),
    ("changes draft console.roles", "changes approve"),
    ("console trust stage", "changes draft console.trust"),
    ("changes draft console.trust", "console crl import"),
    ("changes draft console.access", "console disable"),
    ("console status", "console disable"),
)
# The limits a buyer has to see, by the words KNOWN_LIMITATIONS.md leads with.
REQUIRED_LIMITS = (
    "No board is a tested platform.",
    "Card support is tested against SoftHSM",
    "TPM sealing is tested on a software TPM.",
    "Agents are named, not authenticated.",
)


def _section(text: str, heading: str) -> str:
    """The body of the `## heading` section of text."""
    body = text.split(f"\n## {heading}\n", 1)[1]
    return body.split("\n## ", 1)[0]


def _use_cases(page: str) -> dict[str, str]:
    """`### N. Name` heading -> its body, from the Use cases section."""
    parts = re.split(r"^### ", _section(page, "Use cases"), flags=re.MULTILINE)
    return {
        part.split("\n", 1)[0].strip(): part.split("\n", 1)[1] for part in parts[1:]
    }


def _field(body: str, name: str) -> str | None:
    """The text of a `**Name:**` field, up to the next blank line."""
    match = re.search(rf"^\*\*{re.escape(name)}:\*\*(.*?)(?:\n\s*\n|\Z)", body,
                      re.MULTILINE | re.DOTALL)  # fmt: skip
    return " ".join(match.group(1).split()) if match else None


def _commands(text: str) -> list[str]:
    """Each command line of the sh blocks in text, continuation lines joined,
    with comments and blank lines left out."""
    lines = []
    for block in re.findall(r"^```sh\n(.*?)^```", text, re.MULTILINE | re.DOTALL):
        for line in block.replace("\\\n", " ").splitlines():
            if line.strip() and not line.strip().startswith("#"):
                lines.append(line.strip())
    return lines


def _usage_commands() -> list[str]:
    from core.kernel import USAGE

    return re.findall(r"^  ([a-z]+) ", USAGE.split("Commands:", 1)[1], re.MULTILINE)


def _clis() -> dict:
    """Each command of `python -m core.kernel` and the function that runs it,
    as main() dispatches them."""
    from core.kernel import aibom, intake_cli, posture, state_cli
    from core.kernel.data_plane import (
        agents_cli,
        audit_cli,
        changes_cli,
        console_cli,
        gateway_cli,
        keys_cli,
        records_cli,
    )
    from core.kernel.inference import models_cli

    return {
        "keys": keys_cli.cli,
        "audit": audit_cli.cli,
        "state": state_cli.cli,
        "records": records_cli.cli,
        "agents": agents_cli.cli,
        "models": models_cli.cli,
        "gateway": gateway_cli.cli,
        "posture": posture.cli,
        "aibom": aibom.cli,
        "intake": intake_cli.cli,
        "changes": changes_cli.cli,
        "console": console_cli.cli,
    }


class _Built(Exception):
    """Carries the parser a command built out of parse_args."""


def _parser(cli, monkeypatch) -> argparse.ArgumentParser:
    def caught(self, *args, **kwargs):
        raise _Built(self)

    with monkeypatch.context() as patch:
        patch.setattr(argparse.ArgumentParser, "parse_args", caught)
        with pytest.raises(_Built) as built:
            cli([])
    parser = built.value.args[0]
    _exact(parser)
    return parser


def _exact(parser: argparse.ArgumentParser) -> None:
    """Take an option only as it is spelled, in the parser and every
    subcommand: argparse otherwise takes any prefix of an option."""
    parser.allow_abbrev = False
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                _exact(sub)


def _make_targets() -> set[str]:
    makefile = (ROOT / "Makefile").read_text()
    return set(re.findall(r"^([a-z][a-z0-9-]*):", makefile, re.MULTILINE))


def _other_pages() -> str:
    return "\n".join(
        p.read_text() for p in (ROOT / "docs").glob("*.md") if p != PAGE_PATH
    )


def _documented_script(path: str, options: list[str]) -> bool:
    """A script in scripts/ that exists, that another page in docs/ names,
    and that declares each option given."""
    if not (path.startswith("scripts/") and (ROOT / path).is_file()):
        return False
    declared = set(
        re.findall(r"add_argument\(\s*\"(--[a-z-]+)\"", (ROOT / path).read_text())
    )
    return f"`{path}`" in _other_pages() and set(options) <= declared


def _documented_variable(name: str) -> bool:
    """An NGARI_ setting that another page in docs/ names."""
    return name.startswith("NGARI_") and (
        re.search(rf"`{re.escape(name)}[`=]", _other_pages()) is not None
    )


SETUP_PROGRAMS = {"install", "sha256sum", "tar", "mkdir", "cp"}


def _problems(line: str, parsers: dict, targets: set[str]) -> list[str]:
    """Why a command line does not start an existing entry point with
    arguments it takes; empty when it does."""
    words = shlex.split(line)
    if ">" in words:
        words = words[: words.index(">")]
    if words == ["export", "PATH=/opt/ns-bos/bin:$PATH"]:
        return []  # the installed environment first on the path
    if words[:1] and words[0] in SETUP_PROGRAMS:
        return []  # the operating system's own tools, for the steps around the kernel
    if words[:1] in (["export"], ["unset"]) and len(words) == 2:
        name = words[1].split("=", 1)[0]
        if words[0] == "unset" and "=" in words[1]:
            return [f"{line}: unset takes a name"]
        if words[0] == "export" and "=" not in words[1]:
            return [f"{line}: export sets a value"]
        return [] if _documented_variable(name) else [f"{line}: not a setting"]
    while words and re.fullmatch(r"[A-Z_][A-Z0-9_]*=\S*", words[0]):
        if not _documented_variable(words[0].split("=", 1)[0]):
            return [f"{line}: not a setting"]
        words = words[1:]
    if not words:
        return [f"{line}: no command"]
    program, args = words[0], words[1:]
    if program == "make":
        return [] if args and args[0] in targets else [f"{line}: no such make target"]
    if program in ("ns-bos",) or program.endswith("/ns-bos"):
        kernel_args = args
    elif program in ("python", "python3") or program.endswith("/python"):
        if args[:1] and args[0].endswith(".py"):
            options = [a for a in args[1:] if a.startswith("--")]
            if _documented_script(args[0], options):
                return []
            return [f"{line}: no such script or option"]
        if args[:2] != ["-m", "core.kernel"]:
            return [f"{line}: not an entry point"]
        kernel_args = args[2:]
    else:
        return [f"{line}: not an entry point"]
    if kernel_args in ([], ["--help"]):
        return []
    family = kernel_args[0]
    if family not in parsers:
        return [f"{line}: {family} is not a command in USAGE"]
    values = ["1" if word == "PID" else word for word in kernel_args[1:]]
    try:
        parsers[family].parse_args(values)
    except SystemExit:
        return [f"{line}: the {family} command refuses these arguments"]
    return []


@pytest.fixture
def parsers(monkeypatch):
    clis = _clis()
    assert sorted(clis) == sorted(_usage_commands())
    return {name: _parser(cli, monkeypatch) for name, cli in clis.items()}


def test_every_command_starts_an_entry_point_with_arguments_it_takes(parsers):
    commands = _commands(PAGE)
    assert len(commands) >= 30
    targets = _make_targets()
    wrong = [p for line in commands for p in _problems(line, parsers, targets)]
    assert wrong == []


@pytest.mark.parametrize(
    "line",
    [
        "python -m core.kernel audit verfiy",
        "python -m core.kernel agents suspend CEO --reasons x",
        "python -m core.kernel agents sponsor CEO",
        "python -m core.kernel agents sponsor CEO --type strategic --day 30",
        "python -m core.kernel pilot",
        "python -m core.kernal audit verify",
        "make zero-egres",
        "python scripts/no_such_script.py",
        "python scripts/zero_egress.py --require-namespaces",
        "curl http://example.org",
        "export PATH=/tmp:$PATH",
        "export NGARI_NO_SUCH_SETTING=1",
        "export NGARI_DATA_DIR",
        "unset NGARI_KEY_PROVIDER=passphrase",
        "NGARI_NO_SUCH_SETTING=1 python -m core.kernel",
        "export PATH=/tmp",
    ],
)
def test_a_command_that_does_not_exist_is_caught(parsers, line):
    assert _problems(line, parsers, _make_targets()) != []


def test_every_audit_action_the_page_cites_is_in_the_audit_log_page():
    cited = set()
    for body in _use_cases(PAGE).values():
        cited |= set(re.findall(r"`([a-z_]+)`", _field(body, "Audit entries") or ""))
    for line in _commands(PAGE):
        cited |= set(re.findall(r"--action ([a-z_]+)", line))
    assert len(cited) >= 12
    assert sorted(a for a in cited if f"`{a}`" not in AUDIT_DOC) == []


def test_every_page_and_test_the_page_names_exists():
    named = set(re.findall(r"`((?:docs/|tests/)?[A-Za-z0-9_]+\.(?:md|py))`", PAGE))
    named |= {f"docs/{target}" for target in re.findall(r"\]\(([^)#]+\.md)", PAGE)}
    assert len(named) >= 20
    assert sorted(n for n in named if not (ROOT / n).is_file()) == []


def test_every_use_case_has_its_parts():
    cases = _use_cases(PAGE)
    assert len(cases) >= 10
    for name, body in cases.items():
        assert re.fullmatch(r"\d+\. \S.*", name), name
        assert _field(body, "Priority") in PRIORITIES, name
        assert _field(body, "Do") is not None and _commands(body), name
        success = _field(body, "Success when")
        assert success and "`" in success, name
        assert _field(body, "Audit entries"), name
        source = _field(body, "Source") or ""
        assert re.search(r"`(?:docs/)?[A-Z_]+\.md`", source), name
        assert re.search(r"`tests/test_\w+\.py`", source), name
        assert _field(body, "Result") == "[ ] pass [ ] fail", name


def test_the_sheet_lists_every_use_case_with_its_priority():
    rows = re.findall(
        r"^\| (\d+) \| ([^|]+?) \| ([a-z-]+) \| \[ \] \| \[ \] \|$",
        _section(PAGE, "The sheet"),
        re.MULTILINE,
    )
    sheet = {f"{n}. {name}": priority for n, name, priority in rows}
    cases = {name: _field(body, "Priority") for name, body in _use_cases(PAGE).items()}
    assert sheet == cases
    assert "must-have" in sheet.values() and "nice-to-have" in sheet.values()


def test_every_limit_the_page_lists_is_in_known_limitations():
    def leads_of(text):
        found = re.findall(r"^- \*\*(.+?)\*\*", text, re.MULTILINE | re.DOTALL)
        return [" ".join(lead.split()) for lead in found]

    listed = leads_of(_section(PAGE, "What this pilot does not show"))
    leads = set(leads_of(LIMITS))
    assert len(listed) >= len(REQUIRED_LIMITS)
    assert [lead for lead in listed if lead not in leads] == []
    assert [lead for lead in REQUIRED_LIMITS if lead not in listed] == []


def test_the_network_rules_say_what_a_pilot_needs():
    rules = " ".join(_section(PAGE, "Network rules for a pilot").split())
    for phrase in (
        "needs no network to run",
        "Air-gap mode is on by default",
        "must not reach",
        "needs the network while it is built",
        "needs no network when it installs",
        "Nothing in the pilot is connected to a production system",
    ):
        assert phrase in rules, phrase


def test_the_page_says_where_cards_are_tested():
    text = " ".join(PAGE.split())
    assert "tested against SoftHSM, a software token, and not with a physical" in text


def test_the_page_says_the_card_pin_is_not_a_factory_value():
    text = " ".join(PAGE.split())
    assert (
        "user PIN that is not a factory value (`123456`, `12345678` or `00000000`)"
        in text
    )
    assert "`models sign` asks for the key's passphrase at the terminal" in text


def test_the_page_describes_the_card_check_and_what_a_stop_refuses():
    text = " ".join(PAGE.split())
    assert "prints several lines, of which the `card:` line" in text
    assert "A suspension also stops the agent's model requests" in text
    assert "A pause also stops the agent's model requests" in text
    assert text.count("`models sign` asks for the key's passphrase") == 2


def test_no_banned_word_is_in_the_page():
    text = PAGE.lower()
    assert [word for word in BANNED if word in text] == []


def test_the_page_tells_no_story_and_speaks_in_no_first_person():
    text = " " + " ".join(PAGE.lower().split()) + " "
    assert [w for w in NARRATION + FIRST_PERSON if w in text] == []


def _source_text(path: str) -> str:
    return " ".join((ROOT / path).read_text().split())


def test_every_output_a_use_case_promises_is_in_its_source():
    for name, body in _use_cases(PAGE).items():
        commands = " ".join(_commands(body))
        for token in re.findall(r"`([^`]+)`", _field(body, "Success when")):
            if token in OUTPUTS:
                path, needle = OUTPUTS[token]
                assert " ".join(needle.split()) in _source_text(path), (name, token)
            else:
                assert (
                    token in commands
                    or f"`{token}`" in AUDIT_DOC
                    or (ROOT / token).is_file()
                ), (name, token)


def test_every_exit_status_a_use_case_promises_is_in_its_source():
    claimed = {}
    for name, body in _use_cases(PAGE).items():
        found = EXIT_CLAIM.findall(_field(body, "Success when"))
        if found:
            claimed[name.split(".", 1)[0]] = found
    assert {k: len(v) for k, v in claimed.items()} == {
        k: len(v) for k, v in EXITS.items()
    }
    for case, sources in EXITS.items():
        for (path, needle), claim in zip(sources, claimed[case]):
            assert " ".join(needle.split()) in _source_text(path), (case, needle)
            pattern = rf"(?<![0-9]){claim[-1]}(?![0-9])"
            assert re.search(pattern, needle), (case, claim, needle)


def test_the_steps_come_in_the_order_they_need():
    lines = _commands(PAGE)

    def first(text):
        return next(i for i, line in enumerate(lines) if text in line)

    for earlier, later in ORDER:
        assert first(earlier) < first(later), (earlier, later)
    cases = list(_use_cases(PAGE))
    assert cases[0].endswith("Install from the offline kit with the network cut")


def test_the_readme_and_the_changelog_name_the_page():
    readme = _section((ROOT / "README.md").read_text(), "Documentation")
    assert _has_doc_row(readme, "docs/PILOT_CHECKLIST.md")
    assert "docs/PILOT_CHECKLIST.md" in (ROOT / "CHANGELOG.md").read_text()
