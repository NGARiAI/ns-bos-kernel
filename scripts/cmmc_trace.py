"""Write docs/validation/CMMC_TRACE.md, the CMMC Level 1, 2 and 3 trace.

Each CMMC security requirement with a label for the kernel's part in it, the
point value the DoD scoring gives it, what the kernel does, the tests that
show it and what the organization does. Levels 1 and 2 are generated from
the NIST SP 800-171 control map in scripts/controls.py; Level 3 is listed
here.

    python scripts/cmmc_trace.py           write the file
    python scripts/cmmc_trace.py --check   exit 1 if it is out of date, the
                                           control map is unsound, a cited
                                           test or page is missing, or a
                                           level or point value is incomplete

The trace is input to an organization's system security plan and
assessment. It is not an assessment. Stdlib only; the tests are read, not
run.
"""

import argparse
import ast
import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS = REPO_ROOT / "docs"
TESTS = REPO_ROOT / "tests"
TRACE = DOCS / "validation" / "CMMC_TRACE.md"

_spec = importlib.util.spec_from_file_location(
    "ngari_controls", Path(__file__).resolve().parent / "controls.py"
)
controls = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(controls)

MEETS, SUPPORTS, CUSTOMER = "Meets", "Supports", "Customer responsibility"
GAP, NOT_ADDRESSED = "Gap", "Not addressed"
LABELS = (MEETS, SUPPORTS, GAP, CUSTOMER, NOT_ADDRESSED)

# The control map's status gives the label. An organization requirement is
# not in ROWS and takes CUSTOMER.
FROM_STATUS = {
    controls.IMPLEMENTED: MEETS,
    controls.PARTIAL: SUPPORTS,
    controls.GAP: GAP,
}

MEANING = {
    MEETS: (
        "The kernel's own behaviour for the requirement, within the kernel's "
        "scope, is built and shown by the named tests. The organization's part "
        "is in the customer column"
    ),
    SUPPORTS: (
        "The kernel does part of what the requirement asks; what it does not do "
        "is in the customer column"
    ),
    GAP: (
        "The kernel bears on the requirement and does not do its part; the "
        "customer column says what is missing"
    ),
    CUSTOMER: (
        "The kernel does not address the requirement; the organization meets "
        "all of it in its own system"
    ),
    NOT_ADDRESSED: (
        "A technical requirement on the system's components that the kernel "
        "does not do; the organization meets it with other components"
    ),
}

# CMMC domain for each SP 800-171 family (32 CFR 170.14(b) and (c)(1)).
DOMAINS = {
    "3.1": "AC", "3.2": "AT", "3.3": "AU", "3.4": "CM", "3.5": "IA", "3.6": "IR",
    "3.7": "MA", "3.8": "MP", "3.9": "PS", "3.10": "PE", "3.11": "RA",
    "3.12": "CA", "3.13": "SC", "3.14": "SI",
}  # fmt: skip

SOURCES = [
    (
        "Level 1",
        (
            "48 CFR 52.204-21(b)(1)(i) to (xv), Basic Safeguarding of Covered "
            "Contractor Information Systems (NOV 2021), as named by 32 CFR "
            "170.14(c)(2); text from the eCFR, "
            "https://www.ecfr.gov/current/title-48/section-52.204-21. The DoD "
            "Assessment Methodology (below) marks a set of 17 SP 800-171 "
            "requirements as the FAR 52.204-21 basic safeguarding requirements. "
            "It marks the set only; the pairing of each requirement to a FAR "
            "paragraph is this page's reading of the two texts"
        ),
    ),
    (
        "Level 2",
        (
            "NIST SP 800-171 Revision 2, February 2020, updated January 28, 2021, "
            "https://doi.org/10.6028/NIST.SP.800-171r2, as named by 32 CFR "
            "170.14(c)(3)"
        ),
    ),
    (
        "Level 3",
        (
            "32 CFR 170.14(c)(4), table 1: 24 requirements selected from NIST SP "
            "800-172, February 2021, https://doi.org/10.6028/NIST.SP.800-172; "
            "text from the eCFR, https://www.ecfr.gov/current/title-32/part-170, "
            "section as amended 2024-12-16"
        ),
    ),
    (
        "Level 2 points",
        (
            "NIST SP 800-171 DoD Assessment Methodology, Version 1.2.1, June 24, "
            "2020, Annex A, "
            "https://www.acq.osd.mil/asda/dpc/cp/cyber/docs/safeguarding/"
            "NIST-SP-800-171-Assessment-Methodology-Version-1.2.1-6.24.2020.pdf, "
            "the version the Defense Pricing and Contracting safeguarding page "
            "links; read 2026-11-25. The values are transcribed by hand from Annex "
            "A into `scripts/cmmc_trace.py`; a test compares them with the 5 and 3 "
            "point lists of section 5.d, stored as quoted text. 32 CFR 170.24(c)(2) "
            "gives the same lists"
        ),
    ),
    (
        "Level 3 points",
        "32 CFR 170.24(c)(3): one point for each Level 3 requirement",
    ),
]

# Points the DoD Assessment Methodology subtracts from 110 for a requirement
# that is not met (Annex A). None: the methodology gives no value.
SPRS = {
    "3.1.1": 5, "3.1.2": 5, "3.1.3": 1, "3.1.4": 1, "3.1.5": 3, "3.1.6": 1,
    "3.1.7": 1, "3.1.8": 1, "3.1.9": 1, "3.1.10": 1, "3.1.11": 1, "3.1.12": 5,
    "3.1.13": 5, "3.1.14": 1, "3.1.15": 1, "3.1.16": 5, "3.1.17": 5,
    "3.1.18": 5, "3.1.19": 3, "3.1.20": 1, "3.1.21": 1, "3.1.22": 1,
    "3.2.1": 5, "3.2.2": 5, "3.2.3": 1,
    "3.3.1": 5, "3.3.2": 3, "3.3.3": 1, "3.3.4": 1, "3.3.5": 5, "3.3.6": 1,
    "3.3.7": 1, "3.3.8": 1, "3.3.9": 1,
    "3.4.1": 5, "3.4.2": 5, "3.4.3": 1, "3.4.4": 1, "3.4.5": 5, "3.4.6": 5,
    "3.4.7": 5, "3.4.8": 5, "3.4.9": 1,
    "3.5.1": 5, "3.5.2": 5, "3.5.3": 5, "3.5.4": 1, "3.5.5": 1, "3.5.6": 1,
    "3.5.7": 1, "3.5.8": 1, "3.5.9": 1, "3.5.10": 5, "3.5.11": 1,
    "3.6.1": 5, "3.6.2": 5, "3.6.3": 1,
    "3.7.1": 3, "3.7.2": 5, "3.7.3": 1, "3.7.4": 3, "3.7.5": 5, "3.7.6": 1,
    "3.8.1": 3, "3.8.2": 3, "3.8.3": 5, "3.8.4": 1, "3.8.5": 1, "3.8.6": 1,
    "3.8.7": 5, "3.8.8": 3, "3.8.9": 1,
    "3.9.1": 3, "3.9.2": 5,
    "3.10.1": 5, "3.10.2": 5, "3.10.3": 1, "3.10.4": 1, "3.10.5": 1,
    "3.10.6": 1,
    "3.11.1": 3, "3.11.2": 5, "3.11.3": 1,
    "3.12.1": 5, "3.12.2": 3, "3.12.3": 5, "3.12.4": None,
    "3.13.1": 5, "3.13.2": 5, "3.13.3": 1, "3.13.4": 1, "3.13.5": 5,
    "3.13.6": 5, "3.13.7": 1, "3.13.8": 3, "3.13.9": 1, "3.13.10": 1,
    "3.13.11": 5, "3.13.12": 1, "3.13.13": 1, "3.13.14": 1, "3.13.15": 5,
    "3.13.16": 1,
    "3.14.1": 5, "3.14.2": 5, "3.14.3": 5, "3.14.4": 5, "3.14.5": 3,
    "3.14.6": 5, "3.14.7": 3,
}  # fmt: skip

# The two requirements whose deduction the methodology lowers to 3 when they
# are partly in place (section 5.e), with the case Annex A gives for 3.
PARTIAL_POINTS = {
    "3.5.3": (3, "if MFA is implemented only for remote and privileged users"),
    "3.13.11": (
        3,
        (
            "if encryption is employed, but is not FIPS validated, which is the "
            "kernel as shipped"
        ),
    ),
}

# The scope of each Meets: what the kernel's behaviour covers. Every Meets
# row needs one, and only a Meets row has one.
SCOPE = {
    "3.1.20": "the kernel's own connections, with air-gap mode on",
    "3.3.6": "the kernel's own audit log",
}

# Why a requirement has no value, quoted from the methodology.
NO_POINTS = {
    "3.12.4": (
        "the methodology marks it NA, since without a system security plan "
        "the assessment cannot be completed"
    ),
}

# A short title for each requirement the control map leaves to the
# organization; the map's own rows carry theirs. The full text is in SP
# 800-171 Rev. 2.
TITLES = {
    "3.1.6": "Use non-privileged accounts for nonsecurity functions",
    "3.1.14": "Route remote access through managed access control points",
    "3.1.16": "Authorize wireless access before connection",
    "3.1.17": "Protect wireless access with authentication and encryption",
    "3.1.18": "Control connection of mobile devices",
    "3.1.21": "Limit portable storage devices on external systems",
    "3.1.22": "Control CUI on publicly accessible systems",
    "3.2.1": "Security awareness of risks, policies and procedures",
    "3.2.2": "Train personnel for their security duties",
    "3.2.3": "Insider threat awareness training",
    "3.3.3": "Keep the set of logged events current",
    "3.3.5": "Correlate audit record analysis and reporting",
    "3.3.7": "Synchronize system clocks with an authoritative time source",
    "3.4.4": "Analyze the security impact of changes before they are made",
    "3.4.9": "Control and monitor user-installed software",
    "3.5.8": "Prohibit password reuse for a number of generations",
    "3.5.9": "Temporary passwords changed at first logon",
    "3.6.1": "Operational incident-handling capability",
    "3.6.2": "Track, document and report incidents",
    "3.6.3": "Test the incident response capability",
    "3.7.1": "Perform maintenance on organizational systems",
    "3.7.2": "Control maintenance tools, techniques, mechanisms and personnel",
    "3.7.3": "Sanitize equipment removed for off-site maintenance",
    "3.7.4": "Check diagnostic and test media for malicious code",
    "3.7.5": "Multifactor authentication for nonlocal maintenance",
    "3.7.6": "Supervise maintenance personnel without access authorization",
    "3.8.1": "Protect system media containing CUI",
    "3.8.2": "Limit access to CUI on system media",
    "3.8.3": "Sanitize or destroy media before disposal or reuse",
    "3.8.4": "Mark media with CUI markings and distribution limits",
    "3.8.5": "Control media containing CUI during transport",
    "3.8.6": "Encrypt CUI on digital media during transport",
    "3.8.7": "Control removable media on system components",
    "3.8.8": "Prohibit portable storage devices with no identifiable owner",
    "3.9.1": "Screen individuals before access to CUI",
    "3.9.2": "Protect systems during and after personnel actions",
    "3.10.1": "Limit physical access to authorized individuals",
    "3.10.2": "Protect and monitor the physical facility",
    "3.10.3": "Escort visitors and monitor visitor activity",
    "3.10.4": "Audit logs of physical access",
    "3.10.5": "Control and manage physical access devices",
    "3.10.6": "Safeguard CUI at alternate work sites",
    "3.11.1": "Assess risk periodically",
    "3.11.3": "Remediate vulnerabilities according to risk",
    "3.12.1": "Assess security controls periodically",
    "3.12.2": "Plans of action for deficiencies",
    "3.12.3": "Monitor security controls continuously",
    "3.12.4": "System security plans",
    "3.13.2": "Security engineering principles",
    "3.13.5": "Separate subnetworks for publicly accessible components",
    "3.13.7": "Prevent split tunneling",
    "3.13.12": "Collaborative computing devices",
    "3.13.13": "Control and monitor mobile code",
    "3.13.14": "Control and monitor Voice over IP",
    "3.14.3": "Monitor security alerts and advisories and act on them",
    "3.14.4": "Update malicious code protection",
    "3.14.5": "Periodic and real-time scans",
}

# 48 CFR 52.204-21(b)(1): each paragraph, its text in short, and the SP
# 800-171 requirements the DoD Assessment Methodology marks for it.
LEVEL1 = [
    ("i", "Limit access to authorized users, processes and devices", ["3.1.1"]),
    ("ii", "Limit access to permitted transactions and functions", ["3.1.2"]),
    ("iii", "Verify and control or limit connections to external systems", ["3.1.20"]),
    ("iv", "Control information on publicly accessible systems", ["3.1.22"]),
    ("v", "Identify users, processes and devices", ["3.5.1"]),
    ("vi", "Authenticate users, processes and devices before access", ["3.5.2"]),
    ("vii", "Sanitize or destroy media before disposal or reuse", ["3.8.3"]),
    ("viii", "Limit physical access to authorized individuals", ["3.10.1"]),
    (
        "ix",
        "Escort and monitor visitors; log physical access; control access devices",
        ["3.10.3", "3.10.4", "3.10.5"],
    ),
    ("x", "Monitor, control and protect communications at boundaries", ["3.13.1"]),
    ("xi", "Separate subnetworks for publicly accessible components", ["3.13.5"]),
    ("xii", "Identify, report and correct flaws in a timely manner", ["3.14.1"]),
    ("xiii", "Protect against malicious code", ["3.14.2"]),
    ("xiv", "Update malicious code protection", ["3.14.4"]),
    ("xv", "Periodic scans and real-time scans of external files", ["3.14.5"]),
]  # fmt: skip

LEVEL1_PARAGRAPHS = [
    "i",
    "ii",
    "iii",
    "iv",
    "v",
    "vi",
    "vii",
    "viii",
    "ix",
    "x",
    "xi",
    "xii",
    "xiii",
    "xiv",
    "xv",
]

# 32 CFR 170.14(c)(4), table 1: (requirement, short title, label, what the
# kernel does, what the organization does, pages, tests). A requirement is
# SUPPORTS only where a named test shows the kernel's part.
LEVEL3 = [
    (
        "3.1.2e",
        "Access only to resources the organization owns, provisions or issues",
        NOT_ADDRESSED,
        "Nothing: the kernel does not tell organization-issued resources from others",
        "Restrict access to organization-owned or issued systems and components",
        "",
        [],
    ),
    (
        "3.1.3e",
        "Secure information transfer between security domains",
        NOT_ADDRESSED,
        "Nothing: the kernel offers no transfer between security domains",
        "Employ a transfer solution between the security domains of its systems",
        "",
        [],
    ),
    (
        "3.2.1e",
        "Awareness training on social engineering and advanced threats",
        CUSTOMER,
        "Nothing: training is of people",
        "Train users at hire, after a significant cyber event and at least annually",
        "",
        [],
    ),
    (
        "3.2.2e",
        "Practical exercises in awareness training",
        CUSTOMER,
        "Nothing: training is of people",
        "Run role-based practical exercises and give feedback",
        "",
        [],
    ),
    (
        "3.4.1e",
        "Authoritative source and repository of approved and implemented components",
        SUPPORTS,
        (
            "For the kernel's own models and agents: the owner's signed model "
            "manifest and each agent's sponsor-signed manifest are the approved "
            "lists, and `aibom` lists each registered model and agent against them"
        ),
        (
            "The repository for every other component of the system. Model "
            "checking is off until the owner's key is pinned"
        ),
        "MODEL_SIGNING.md, AGENT_IDENTITY.md, POSTURE.md",
        [
            "test_aibom_manifest.py::test_a_model_is_listed_when_the_checked_manifest_names_it",
            "test_aibom_manifest.py::test_a_manifest_changed_after_it_was_signed_does_not_check",
            "test_aibom.py::test_each_agent_is_listed_with_its_manifest_and_sponsor",
        ],
    ),
    (
        "3.4.2e",
        "Detect misconfigured or unauthorized components and remove or quarantine them",
        SUPPORTS,
        (
            "For the kernel's own settings: `posture` fails a named check when air-gap "
            "mode is off, when bubblewrap is then not required, or when agent state "
            "is not encrypted, and exits 1. Its `console` check fails on a "
            "listener that the signed settings do not allow, and `console_changes` "
            "on a settings version no audit entry backs. The "
            "kernel refuses a model its pinned manifest does not list"
        ),
        (
            "Detection across the system's components, and removal or quarantine. "
            "`posture` reports and changes nothing"
        ),
        "POSTURE.md, MODEL_SIGNING.md",
        [
            "test_posture.py::test_turning_the_air_gap_off_fails_it_and_the_sandbox_requirement",
            "test_posture.py::test_agent_state_encryption_off_fails",
            "test_posture.py::test_one_failing_check_makes_the_exit_status_1",
            "test_posture.py::test_a_listener_on_the_signed_port_while_the_console_is_off_fails",
            "test_posture.py::test_a_version_file_with_no_entry_fails_console_changes",
            "test_model_signing.py::test_an_unlisted_model_is_refused",
        ],
    ),
    (
        "3.4.3e",
        "Automated discovery and inventory of components",
        SUPPORTS,
        (
            "For the kernel's own components: `aibom` lists every registered model "
            "with the SHA-256 of its weights, every agent with its sponsor, and every "
            "tool with the agents that name it"
        ),
        "Discovery and inventory of every other component of the system",
        "POSTURE.md",
        [
            "test_aibom.py::test_an_ollama_model_is_listed_with_the_sha256_of_its_weights",
            "test_aibom.py::test_a_tool_is_listed_with_the_agents_that_name_it",
            "test_aibom.py::test_the_text_lists_models_agents_and_tools",
        ],
    ),
    (
        "3.5.1e",
        "Bidirectional, cryptographic, replay-resistant authentication of systems",
        NOT_ADDRESSED,
        (
            "Nothing: with air-gap mode on the kernel's process connects only to "
            "loopback (an inference engine, the audit export's receiver) and "
            "authenticates neither cryptographically. The console, when on, "
            "authenticates an operator's card certificate and presents a server "
            "certificate: a person to the console, not one system or component to "
            "another"
        ),
        "Authenticate systems and components before network connections",
        "",
        [],
    ),
    (
        "3.5.3e",
        "Admit only known, authenticated and properly configured components",
        NOT_ADDRESSED,
        (
            "Nothing for system components: the kernel admits agents on a signed "
            "manifest, but it does not control which components connect to the "
            "organization's systems"
        ),
        "Prohibit unknown or unauthenticated components from connecting",
        "",
        [],
    ),
    (
        "3.6.1e",
        "Security operations center operating at all hours",
        CUSTOMER,
        "Nothing: a security operations center is people and process",
        "Establish and keep a security operations center",
        "",
        [],
    ),
    (
        "3.6.2e",
        "Cyber-incident response team deployable within 24 hours",
        CUSTOMER,
        "Nothing: a response team is people and process",
        "Establish and keep a response team",
        "",
        [],
    ),
    (
        "3.9.2e",
        "Protect systems when adverse information develops about individuals",
        CUSTOMER,
        "Nothing: personnel actions are the organization's",
        "Act on adverse information about individuals with access to CUI",
        "",
        [],
    ),
    (
        "3.11.1e",
        "Threat intelligence in risk assessment",
        CUSTOMER,
        "Nothing: the kernel takes in no threat intelligence",
        "Use threat intelligence, including DoD-provided sources, in risk assessment",
        "",
        [],
    ),
    (
        "3.11.2e",
        "Cyber threat hunting",
        CUSTOMER,
        "Nothing: threat hunting is people and process",
        "Hunt for indicators of compromise in its systems",
        "",
        [],
    ),
    (
        "3.11.3e",
        "Advanced automation and analytics to predict and identify risks",
        NOT_ADDRESSED,
        "Nothing: the kernel has no risk analytics",
        "Employ analytics in support of its analysts",
        "",
        [],
    ),
    (
        "3.11.4e",
        "Security solution, rationale and risk determination in the system security plan",
        CUSTOMER,
        "Nothing: the system security plan is the organization's",
        "Document the solution, its rationale and the risk in the plan",
        "",
        [],
    ),
    (
        "3.11.5e",
        "Assess the effectiveness of security solutions",
        CUSTOMER,
        "Nothing: assessing solutions is the organization's",
        "Assess at least annually and on relevant threat information or incidents",
        "",
        [],
    ),
    (
        "3.11.6e",
        "Supply chain risk",
        CUSTOMER,
        (
            "Nothing for the organization's supply chain. For the kernel's own "
            "dependencies the SBOM and hash-pinned locks are input to it"
        ),
        "Assess, respond to and monitor supply chain risks",
        "",
        [],
    ),
    (
        "3.11.7e",
        "Supply chain risk management plan",
        CUSTOMER,
        "Nothing: the plan is the organization's",
        "Write the plan and update it at least annually",
        "",
        [],
    ),
    (
        "3.12.1e",
        "Penetration testing",
        CUSTOMER,
        "Nothing: penetration testing is the organization's",
        "Test at least annually or after significant security changes",
        "",
        [],
    ),
    (
        "3.13.4e",
        "Physical or logical isolation",
        SUPPORTS,
        (
            "For agent code: each run is isolated in a sandbox as `nobody`, with no "
            "network interface and a read-only root"
        ),
        "Isolation of the organization's systems, networks and components",
        "SANDBOX.md",
        [
            "test_security_claims.py::test_sandbox_runs_as_nobody_with_no_network",
            "test_sandbox_boundary.py::test_code_past_the_blocklist_still_runs_as_nobody_without_a_network",
            "test_sandbox_boundary.py::test_the_sandbox_root_is_read_only_and_the_sized_mounts_are_not",
        ],
    ),
    (
        "3.14.1e",
        "Verify the integrity of security critical and essential software",
        SUPPORTS,
        (
            "With the owner's key pinned, a model is used only when the signed "
            "manifest lists it with a matching SHA-256 digest and size, and a changed "
            "manifest is refused. An agent is registered only when its "
            "sponsor-signed manifest checks"
        ),
        (
            "Model checking is off until a key is pinned, and it covers what the "
            "engine reports or a registered file, not the weights the engine loads. "
            "The kernel's own code, its dependencies and the host's software are "
            "not checked by the kernel"
        ),
        "MODEL_SIGNING.md, AGENT_IDENTITY.md",
        [
            "test_model_signing.py::test_an_unlisted_model_is_refused",
            "test_model_signing.py::test_a_tampered_manifest_is_refused",
            "test_model_signing.py::test_compare_refuses_a_digest_or_a_size_that_differs",
            "test_agent_manifests.py::test_every_field_is_bound",
            "test_agent_manifests.py::test_a_bit_flipped_signature_does_not_verify",
        ],
    ),
    (
        "3.14.3e",
        "Specialized assets in scope or segregated",
        CUSTOMER,
        "Nothing: scoping assets is the organization's",
        "Bring specialized assets into scope or segregate them",
        "",
        [],
    ),
    (
        "3.14.6e",
        "Threat indicators for intrusion detection and threat hunting",
        CUSTOMER,
        "Nothing: the kernel takes in no threat indicators",
        "Use threat indicators, including DoD-provided sources, in detection",
        "",
        [],
    ),
]

LEVEL3_COUNT = 24


def _key(requirement: str) -> tuple[int, ...]:
    return tuple(int(part) for part in requirement.rstrip("e").split("."))


def _family(requirement: str) -> str:
    return requirement.rstrip("e").rsplit(".", 1)[0]


def level1() -> dict[str, str]:
    """SP 800-171 requirement: the FAR 52.204-21(b)(1) paragraph it carries."""
    return {r: para for para, _text, ids in LEVEL1 for r in ids}


def level2(rows=None, organization=None) -> list[tuple]:
    """(requirement, title, label, kernel, customer, pages, tests) for the 110,
    in order, from the control map."""
    rows = controls.ROWS if rows is None else rows
    organization = controls.ORGANIZATION if organization is None else organization
    out = {}
    for requirement, title, status, does, remaining, pages, tests in rows:
        out[requirement] = (
            requirement, title, FROM_STATUS.get(status, status), does, remaining,
            pages, tests,
        )  # fmt: skip
    for ids, why in organization:
        for requirement in (r.strip() for r in ids.split(",")):
            out[requirement] = (
                requirement, TITLES.get(requirement, ""), CUSTOMER,
                "Nothing: the kernel does not address it", f"All of it. {why}", "", [],
            )  # fmt: skip
    return [out[r] for r in sorted(out, key=_key)]


def points(requirement: str) -> str:
    value = SPRS.get(requirement)
    if value is None:
        return "not given"
    if requirement in PARTIAL_POINTS:
        lower, case = PARTIAL_POINTS[requirement]
        return f"{value} ({lower} {case})"
    return str(value)


def shown(requirement: str, label: str) -> str:
    """The label as the page shows it: a Meets carries its scope."""
    scope = SCOPE.get(requirement) if label == MEETS else None
    return f"{MEETS} ({scope})" if scope else label


def _calls_skip(node: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in ("skip", "importorskip")
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "pytest"
        for n in ast.walk(node)
    )


def _is_skip_mark(node: ast.AST) -> bool:
    """pytest.mark.skip or pytest.mark.skipif, called or not."""
    func = node.func if isinstance(node, ast.Call) else node
    return (
        isinstance(func, ast.Attribute)
        and func.attr in ("skip", "skipif")
        and isinstance(func.value, ast.Attribute)
        and func.value.attr == "mark"
    )


def _is_fixture(func: ast.AST) -> bool:
    for decorator in func.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = getattr(target, "attr", None) or getattr(target, "id", None)
        if name == "fixture":
            return True
    return False


def _functions(tree: ast.Module) -> dict[str, ast.AST]:
    return {
        n.name: n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _skipping(functions: dict[str, ast.AST]) -> dict[str, str]:
    """Function name: the fixture or helper whose skip it reaches. A function
    reaches a skip when it calls pytest.skip, calls a function that does, or
    (a fixture or test) takes a fixture that does."""
    fixtures = {name for name, f in functions.items() if _is_fixture(f)}
    found = {name: name for name, f in functions.items() if _calls_skip(f)}
    changed = True
    while changed:
        changed = False
        for name, func in functions.items():
            if name in found:
                continue
            called = [
                n.func.id
                for n in ast.walk(func)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            ]
            params = [a.arg for a in func.args.args]
            for other in [*called, *(p for p in params if p in fixtures)]:
                if other in found:
                    origin = found[other]
                    found[name] = (
                        name if name in fixtures and origin not in fixtures else origin
                    )
                    changed = True
                    break
    return found


def skippable(tests: Path = TESTS) -> dict[str, str]:
    """Each test id under tests/ that can be skipped at run time: what skips it."""
    conftest = tests / "conftest.py"
    shared = (
        _functions(ast.parse(conftest.read_text(encoding="utf-8")))
        if conftest.is_file()
        else {}
    )
    out = {}
    for path in sorted(tests.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        whole = None
        for statement in tree.body:
            if isinstance(statement, ast.Assign) and any(
                getattr(t, "id", None) == "pytestmark" for t in statement.targets
            ):
                if any(_is_skip_mark(n) for n in ast.walk(statement.value)):
                    whole = "a skip mark on its file"
            elif isinstance(statement, ast.Expr) and _calls_skip(statement):
                whole = "a skip in its file"
        own = _functions(tree)
        found = _skipping({**shared, **own})
        for name, func in own.items():
            if not name.startswith("test_"):
                continue
            reason = whole
            if reason is None and any(_is_skip_mark(d) for d in func.decorator_list):
                reason = "a skip mark"
            if reason is None and name in found:
                origin = found[name]
                reason = "a skip in the test" if origin == name else f"`{origin}`"
            if reason:
                out[f"{path.name}::{name}"] = reason
    return out


def problems(rows=None, organization=None, level3=None, known_tests=None) -> list[str]:
    """What is wrong with the trace's data: an empty list when it is sound."""
    known_tests = controls.test_names() if known_tests is None else known_tests
    level3 = LEVEL3 if level3 is None else level3
    errors = [
        f"control map: {e}"
        for e in controls.problems(
            controls.ROWS if rows is None else rows,
            controls.ORGANIZATION if organization is None else organization,
            known_tests,
        )
    ]
    every = controls.all_requirements()
    trace = level2(rows, organization)
    for requirement, title, label, *_ in trace:
        if not title:
            errors.append(f"{requirement}: no title")
        if label not in LABELS:
            errors.append(f"{requirement}: unknown label {label!r}")
        if (label == MEETS) != bool(SCOPE.get(requirement)):
            errors.append(f"{requirement}: a scope goes with {MEETS} and only with it")
    errors += [f"{r}: a scope for no requirement" for r in SCOPE if r not in every]
    answered = {
        r.strip()
        for ids, _ in (controls.ORGANIZATION if organization is None else organization)
        for r in ids.split(",")
    }
    errors += [
        f"{r}: a title for a requirement the map answers with a row"
        for r in TITLES
        if r not in answered
    ]
    if sorted(SPRS, key=_key) != every:
        errors.append("points are not given for exactly the 110 requirements")
    for requirement, value in SPRS.items():
        if value is None and requirement not in NO_POINTS:
            errors.append(f"{requirement}: no points and no reason")
        if value is not None and value not in (1, 3, 5):
            errors.append(f"{requirement}: points {value!r} are not 1, 3 or 5")
    for requirement, (value, case) in PARTIAL_POINTS.items():
        if SPRS.get(requirement) != 5 or value != 3 or not case:
            errors.append(f"{requirement}: partial points must be 3 of 5, with a case")
    if [para for para, *_ in LEVEL1] != list(LEVEL1_PARAGRAPHS):
        errors.append("Level 1 paragraphs are not (i) to (xv) in order")
    named = [r for *_, ids in LEVEL1 for r in ids]
    if len(named) != len(set(named)):
        errors.append("a Level 1 requirement is named twice")
    errors += [
        f"{r}: Level 1 names no such requirement" for r in named if r not in every
    ]
    ids3 = [row[0] for row in level3]
    if len(ids3) != LEVEL3_COUNT or len(set(ids3)) != LEVEL3_COUNT:
        errors.append(f"Level 3 needs {LEVEL3_COUNT} distinct requirements")
    if ids3 != sorted(ids3, key=_key):
        errors.append("Level 3 rows are out of order")
    for requirement, title, label, does, customer, pages, tests in level3:
        if label not in (SUPPORTS, CUSTOMER, NOT_ADDRESSED):
            errors.append(f"{requirement}: Level 3 label {label!r} is not allowed")
        if not title or not does or not customer:
            errors.append(f"{requirement}: title and both statements are needed")
        if (label == SUPPORTS) != bool(tests):
            errors.append(f"{requirement}: tests go with {SUPPORTS} and only with it")
        errors += [
            f"{requirement}: no such test {t}" for t in tests if t not in known_tests
        ]
        for page in filter(None, pages.split(", ")):
            if not (DOCS / page).is_file():
                errors.append(f"{requirement}: no such page {page}")
    return errors


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _counts(labels: list[str]) -> list[str]:
    return [f"{label}: {labels.count(label)}" for label in LABELS if label in labels]


def _skip_note(reason: str) -> str:
    if reason.startswith("`"):
        return f"may be skipped where {reason} skips"
    return f"may be skipped: {reason}"


def _tests_cell(tests: list[str], skips: dict[str, str]) -> str:
    may = sum(1 for t in tests if t in skips)
    return f"{len(tests)} ({may} may be skipped)" if may else str(len(tests))


def render(rows=None, organization=None, level3=None, skips=None) -> str:
    level3 = LEVEL3 if level3 is None else level3
    skips = skippable() if skips is None else skips
    trace = level2(rows, organization)
    by_id = {row[0]: row for row in trace}
    l1 = level1()
    labels2 = [row[2] for row in trace]
    labels1 = [by_id[r][2] for r in l1]
    labels3 = [row[2] for row in level3]
    valued = [v for v in SPRS.values() if v is not None]
    blank = [r for r, v in SPRS.items() if v is None]
    cited = {t for row in trace for t in row[6]} | {t for row in level3 for t in row[6]}
    lines = [
        "# CMMC trace",
        "",
        "Generated by `python scripts/cmmc_trace.py` (`make trace`) from the NIST",
        "SP 800-171 control map in `scripts/controls.py`; do not edit it by hand. A",
        "test fails when it is out of date or cites a test that does not exist.",
        "",
        "Each CMMC security requirement of Levels 1, 2 and 3 (32 CFR 170.14), with a",
        "label for the kernel's part in it, the points the DoD scoring gives it,",
        "what the kernel does, the tests that show it, and what the organization",
        "does. The fuller statement for each Level 2 row is in `NIST_800_171.md`.",
        "",
        "## What the labels mean and do not mean",
        "",
        "A label is a statement about the kernel's own behaviour for one",
        "requirement, within the kernel's scope, shown by the tests named for it.",
        "It is not an assessment and not a certification, and it does not say that",
        "any system meets the requirement: an organization is assessed, the kernel",
        "is one component of its system, and the organization's boundary may add to",
        "what the requirement needs. No certification is claimed. A label does not",
        "change an SPRS deduction, earns no points and is not an input to an SPRS",
        "score: the points column is the methodology's value for the requirement,",
        "whoever meets it. Each Meets names its scope beside it.",
        "",
        "| Label | Meaning |",
        "|-------|---------|",
    ]
    lines += [f"| {label} | {MEANING[label]} |" for label in LABELS]
    lines += [
        "",
        "Labels for Levels 1 and 2 come from the control map's status:",
        f"{controls.IMPLEMENTED} gives {MEETS}, {controls.PARTIAL} gives {SUPPORTS},",
        f"{controls.GAP} gives {GAP}, and a requirement the map leaves to the",
        f"organization gives {CUSTOMER}. A gap stays a gap: it is never {MEETS}.",
        "",
        "## Counts",
        "",
        "| Level | Requirements | Labels |",
        "|-------|--------------|--------|",
        (
            f"| 1 | {len(l1)} SP 800-171 requirements for {len(LEVEL1)} FAR "
            f"paragraphs | {'; '.join(_counts(labels1))} |"
        ),
        f"| 2 | {len(trace)} | {'; '.join(_counts(labels2))} |",
        f"| 3 | {len(level3)} | {'; '.join(_counts(labels3))} |",
        "",
        f"{len(cited)} tests are cited; {len(cited & set(skips))} of them can be",
        "skipped at run time, where a tool a fixture needs is missing or for a",
        'reason the test gives, and are marked "may be skipped". CI sets',
        "`NGARI_REQUIRE_TPM_SIM`,",
        "`NGARI_REQUIRE_PKCS11_SIM` and `NGARI_REQUIRE_BWRAP` to 1, which turns those",
        "skips into failures there (`CI.md`).",
        "",
        "## Points",
        "",
        "Level 2 points are what the DoD Assessment Methodology subtracts from 110",
        "for a requirement that is not met; a score can be negative. Of the 110,",
        f"{len(valued)} have a value of 1, 3 or 5 and {len(blank)} has none",
        f"({', '.join(blank)}: {'; '.join(NO_POINTS[r] for r in blank)}), shown as",
        '"not given", never as 0. Per section 5.e and Annex A, two requirements',
        "cost 3 instead of 5 in one case each: "
        + "; ".join(f"{r} {case}" for r, (_, case) in PARTIAL_POINTS.items())
        + f". The values sum to {sum(valued)}, counting 5 for those two;",
        "the methodology does not print a lowest score. Level 1 is scored met or",
        "not met in full, with no points (32 CFR 170.24(c)(1)); the points shown on",
        "a Level 1 row are its Level 2 value. Each Level 3 requirement is worth one",
        "point.",
        "",
        "## Sources",
        "",
    ]
    lines += [f"- {name}: {text}." for name, text in SOURCES]
    lines += [
        "",
        "## Level 1",
        "",
        "| FAR 52.204-21(b)(1) | Requirement | SP 800-171 | Label |",
        "|---------------------|-------------|------------|-------|",
    ]
    for para, text, ids in LEVEL1:
        lines.append(
            f"| ({para}) | {text} | {', '.join(ids)} | "
            f"{', '.join(dict.fromkeys(shown(r, by_id[r][2]) for r in ids))} |"
        )
    lines += [
        "",
        "## Level 2",
        "",
        "Level 1 requirements are marked 1, 2 in the Levels column. The Tests",
        "column counts the tests listed for the requirement under Tests below.",
    ]
    for family, (name, _) in controls.FAMILIES.items():
        lines += [
            "",
            f"### {family} {name}",
            "",
            "| Requirement | Levels | Label | Points | The kernel | The customer | Tests |",
            "|-------------|--------|-------|--------|------------|--------------|-------|",
        ]
        for requirement, title, label, does, customer, _pages, tests in trace:
            if _family(requirement) != family:
                continue
            levels = "1, 2" if requirement in l1 else "2"
            cmmc = f"{DOMAINS[family]}.L2-{requirement}"
            lines.append(
                f"| {cmmc} {_cell(title)} | {levels} | {shown(requirement, label)} | "
                f"{points(requirement)} | {_cell(does)} | {_cell(customer)} | "
                f"{_tests_cell(tests, skips)} |"
            )
    lines += [
        "",
        "## Level 3",
        "",
        "The 24 requirements 32 CFR 170.14(c)(4) selects from SP 800-172, each worth",
        "one point. A Level 3 assessment also needs every Level 2 requirement met.",
        f"{labels3.count(NOT_ADDRESSED)} are {NOT_ADDRESSED} and",
        f"{labels3.count(CUSTOMER)} are {CUSTOMER}; {labels3.count(SUPPORTS)} are",
        f"{SUPPORTS} for the kernel's own components only. None is {MEETS}.",
        "",
        "| Requirement | Label | Points | The kernel | The customer | Tests |",
        "|-------------|-------|--------|------------|--------------|-------|",
    ]
    for requirement, title, label, does, customer, _pages, tests in level3:
        cmmc = f"{DOMAINS[_family(requirement)]}.L3-{requirement}"
        lines.append(
            f"| {cmmc} {_cell(title)} | {label} | 1 | {_cell(does)} | "
            f"{_cell(customer)} | {_tests_cell(tests, skips)} |"
        )
    lines += ["", "## Tests", ""]
    for requirement, title, _label, _does, _customer, _pages, tests in [
        *trace,
        *level3,
    ]:
        if not tests:
            continue
        lines += [f"### {requirement}", "", title + ".", ""]
        lines += [
            f"- `tests/{test}`"
            + (f" ({_skip_note(skips[test])})" if test in skips else "")
            for test in tests
        ]
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if out of date")
    args = ap.parse_args(argv)
    errors = problems()
    for error in errors:
        print(f"cmmc_trace: {error}", file=sys.stderr)
    text = render()
    name = TRACE.relative_to(REPO_ROOT) if TRACE.is_relative_to(REPO_ROOT) else TRACE
    if args.check:
        current = TRACE.read_text(encoding="utf-8") if TRACE.exists() else ""
        if current != text:
            print(f"cmmc_trace: {name} is out of date; run "
                  "python scripts/cmmc_trace.py", file=sys.stderr)  # fmt: skip
            return 1
        return 1 if errors else 0
    if errors:
        return 1
    TRACE.parent.mkdir(parents=True, exist_ok=True)
    TRACE.write_text(text, encoding="utf-8")
    print(f"wrote {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
