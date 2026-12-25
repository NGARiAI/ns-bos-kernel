"""Version 2 agent manifests (docs/AGENT_IDENTITY.md) against a SoftHSM token:
the models an agent may use and its limits are under the sponsor's card
signature, and a version 1 manifest names no model."""

import copy
import errno
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

import core.kernel as kernel_mod
from core.kernel import NSBOSKernel, PermissionDeniedError
from core.kernel.data_plane import agents_cli
from core.kernel.data_plane.agent_manifest import (
    FIELDS,
    LIMITS,
    MANIFEST_LABEL,
    MAX_BYTES,
    PERMISSIONS,
    RANGES,
    TASK_DEFAULTS,
    TASK_LIMITS,
    ManifestError,
    canonical,
    check_agent,
    limits_problem,
    manifest_path,
    manifest_sha256,
    model_grant,
    model_lines,
    permissions_problem,
    signed_message,
    task_limits,
)
from core.kernel.data_plane.operator_auth import NAME_MAX, identity_bytes
from core.kernel.data_plane.roles import roles_bytes
from core.kernel.inference import model_manifest

V2 = ["--model", "qwen3:32b", "--model", "llama3.1:8b", "--tokens-per-day", "200000",
      "--requests-per-minute", "30", "--max-tokens", "4096", "--concurrent", "2",
      "--model-limit", "qwen3:32b", "max_tokens", "1024",
      "--model-limit", "qwen3:32b", "tokens_per_day", "50000"]  # fmt: skip
LIMITS_V2 = {
    "tokens_per_day": 200000,
    "requests_per_minute": 30,
    "max_tokens": 4096,
    "concurrent": 2,
    "models": {"qwen3:32b": {"max_tokens": 1024, "tokens_per_day": 50000}},
}


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """A data directory with one named operator, jdoe, whose card is the
    soft card, and the environment a kernel and the agents command need."""
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    cert = soft_card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    return store, env


def _sponsor(tmp_path, env, *extra, agent="CEO"):
    pin_file = tmp_path / "pin"
    pin_file.write_text("123456")
    pin_file.chmod(0o600)
    args = ["sponsor", agent, "--type", "strategic", "--pin-file", str(pin_file)]
    return agents_cli.cli([*args, *extra], env)


def _entries(store, *actions):
    log = store / "audit" / "sovereign_audit.log"
    if not log.exists():
        return []
    found = [json.loads(line) for line in log.read_text().splitlines()]
    return [e for e in found if not actions or e["action"] in actions]


def _manifest(store, agent="CEO"):
    return json.loads(manifest_path(store, agent).read_text())


def _refile(store, manifest, agent="CEO"):
    manifest_path(store, agent).write_bytes(canonical(manifest) + b"\n")


def _reason(store, agent="CEO"):
    with pytest.raises(ManifestError) as refused:
        check_agent(store, agent)
    return refused.value.reason


# -- the format --------------------------------------------------------------------------


def test_a_version_2_manifest_holds_the_models_and_limits_and_checks(
    site, tmp_path, capsys
):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search", *V2) == 0
    manifest = _manifest(store)
    assert manifest["version"] == 2
    assert set(manifest) == FIELDS | {"limits"}
    assert manifest["permissions"] == {
        "tools": ["search"], "data": [], "publish": [], "subscribe": [],
        "tasks_for": [], "models": ["qwen3:32b", "llama3.1:8b"],
    }  # fmt: skip
    assert manifest["limits"] == LIMITS_V2
    facts = check_agent(store, "CEO")
    assert (facts["version"], facts["limits"]) == (2, LIMITS_V2)
    assert facts["sha256"] == manifest_sha256(manifest)
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 0
    out = capsys.readouterr().out.splitlines()
    at = out.index("  models: qwen3:32b, llama3.1:8b")
    assert out[at + 1 : at + 3] == [
        (
            "  limits: tokens_per_day 200000, requests_per_minute 30, "
            "max_tokens 4096, concurrent 2"
        ),
        "  limits for qwen3:32b: tokens_per_day 50000, max_tokens 1024",
    ]
    assert out[at - 1] == "  tasks_for: none"
    assert out[at + 3] == f"manifest sha256 {facts['sha256']}"


def test_the_card_signs_the_models_and_limits_under_the_manifest_label(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    manifest = _manifest(store)
    signed = {k: v for k, v in manifest.items() if k != "signature"}
    message = signed_message(signed)
    assert message == MANIFEST_LABEL + b"\0" + canonical(signed)
    assert b'"limits":{"concurrent":2,' in message
    assert b'"models":["qwen3:32b","llama3.1:8b"]' in message
    assert b'"version":2' in message
    assert manifest_path(store, "CEO").read_bytes() == canonical(manifest) + b"\n"


def test_the_sponsorship_entry_of_a_version_2_manifest_holds_the_same_fields(
    site, tmp_path
):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    [entry] = _entries(store, "agent_sponsored")
    assert (entry["actor"], entry["resource"]) == ("jdoe", "CEO")
    assert set(entry["details"]) == {
        "agent_type", "not_after", "manifest_sha256", "fingerprint", "replaced",
    }  # fmt: skip
    assert entry["details"]["manifest_sha256"] == manifest_sha256(_manifest(store))
    assert "qwen3" not in json.dumps(entry) and "200000" not in json.dumps(entry)


def test_a_manifest_with_no_limit_set_holds_an_empty_limits_object(
    site, tmp_path, capsys
):
    store, env = site
    assert _sponsor(tmp_path, env, "--model", "qwen3:32b") == 0
    assert _manifest(store)["limits"] == {}
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 0
    out = capsys.readouterr().out.splitlines()
    assert "  models: qwen3:32b" in out and "  limits: none set" in out


def test_a_limit_alone_makes_a_version_2_manifest_that_names_no_model(
    site, tmp_path, capsys
):
    store, env = site
    assert _sponsor(tmp_path, env, "--concurrent", "1") == 0
    manifest = _manifest(store)
    assert (manifest["version"], manifest["permissions"]["models"]) == (2, [])
    assert manifest["limits"] == {"concurrent": 1}
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 0
    assert "  models: none\n  limits: concurrent 1\n" in capsys.readouterr().out
    with pytest.raises(ManifestError) as refused:
        model_grant(store, "CEO", "qwen3:32b")
    assert refused.value.reason == "model not listed"


def test_the_limits_of_each_model_are_shown_in_name_order(site, tmp_path, capsys):
    _, env = site
    more = ["--model", "zeta", "--model", "alpha", "--model-limit", "zeta",
            "concurrent", "1", "--model-limit", "alpha", "max_tokens", "9"]  # fmt: skip
    assert _sponsor(tmp_path, env, *more) == 0
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 0
    out = capsys.readouterr().out.splitlines()
    at = out.index("  models: zeta, alpha")
    assert out[at + 1 : at + 4] == [
        "  limits: none set",
        "  limits for alpha: max_tokens 9",
        "  limits for zeta: concurrent 1",
    ]


@pytest.mark.parametrize(
    ("given", "models", "limits"),
    [
        ({"models": ["qwen3:32b"]}, ["qwen3:32b"], {}),
        ({"models": ("qwen3:32b",)}, ["qwen3:32b"], {}),
        ({"models": []}, [], {}),
        ({"limits": {"concurrent": 1}}, [], {"concurrent": 1}),
        ({"limits": {}}, [], {}),
    ],
)
def test_sponsor_given_models_or_limits_signs_version_2(
    site, tmp_path, given, models, limits
):
    store, env = site
    pin = tmp_path / "pin"
    pin.write_text("123456")
    pin.chmod(0o600)
    lists = {key: [] for key in PERMISSIONS}
    agents_cli.sponsor(store, env, "CEO", "strategic", lists, 30, str(pin), **given)
    manifest = _manifest(store)
    assert manifest["version"] == 2
    assert (manifest["permissions"]["models"], manifest["limits"]) == (models, limits)
    assert lists == {key: [] for key in PERMISSIONS}
    assert check_agent(store, "CEO")["limits"] == limits


def test_the_lines_that_show_a_manifest_order_the_models_limits_by_name():
    limits = {"models": {"zeta": {"concurrent": 1}, "alpha": {"max_tokens": 9}}}
    assert model_lines(2, ["zeta", "alpha"], limits) == [
        "models: zeta, alpha",
        "limits: none set",
        "limits for alpha: max_tokens 9",
        "limits for zeta: concurrent 1",
    ]
    assert model_lines(2, [], None) == ["models: none", "limits: not valid"]
    assert model_lines(1, None, None) == [
        "models: none (a version 1 manifest names no model)"
    ]


# -- what the signature and the hash bind ----------------------------------------------


def _own(m):
    return m["limits"]["models"]["qwen3:32b"]


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m["permissions"]["models"].append("phi4"),
        lambda m: m["permissions"]["models"].remove("llama3.1:8b"),
        lambda m: m["permissions"]["models"].reverse(),
        lambda m: m["permissions"]["models"].__setitem__(1, "llama3.1:70b"),
        lambda m: m["limits"].update(tokens_per_day=200001),
        lambda m: m["limits"].update(requests_per_minute=31),
        lambda m: m["limits"].update(max_tokens=4097),
        lambda m: m["limits"].update(concurrent=3),
        lambda m: m["limits"].pop("tokens_per_day"),
        lambda m: m["limits"].pop("concurrent"),
        lambda m: m["limits"].pop("models"),
        lambda m: _own(m).update(max_tokens=1025),
        lambda m: _own(m).update(concurrent=1),
        lambda m: _own(m).pop("tokens_per_day"),
        lambda m: m["limits"]["models"].update({"llama3.1:8b": {"concurrent": 1}}),
        lambda m: m.update(limits={}),
    ],
    ids=[
        "model added", "model removed", "models reordered", "model renamed",
        "tokens_per_day", "requests_per_minute", "max_tokens", "concurrent",
        "limit removed", "another limit removed", "model limits removed",
        "model limit changed", "model limit added", "model limit removed",
        "limits for another model", "limits emptied",
    ],
)  # fmt: skip
def test_a_change_to_a_model_or_a_limit_changes_the_hash_and_breaks_the_signature(
    site, tmp_path, change
):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    manifest = _manifest(store)
    signed = manifest_sha256(manifest)
    assert check_agent(store, "CEO")["sha256"] == signed
    change(manifest)
    assert manifest_sha256(manifest) != signed
    _refile(store, manifest)
    assert _reason(store) == "signature"


# -- one version is never read as the other --------------------------------------------


def test_with_no_model_and_no_limit_the_manifest_is_version_1(site, tmp_path, capsys):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    manifest = _manifest(store)
    assert manifest["version"] == 1
    assert set(manifest) == FIELDS
    assert set(manifest["permissions"]) == set(PERMISSIONS)
    facts = check_agent(store, "CEO")
    assert (facts["version"], facts["limits"]) == (1, None)
    assert facts["permissions"] == manifest["permissions"]
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 0
    out = capsys.readouterr().out
    assert "  models: none (a version 1 manifest names no model)\n" in out
    assert "limits" not in out


def test_a_version_1_manifest_gives_no_model(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "qwen3:32b") == 0
    with pytest.raises(ManifestError) as refused:
        model_grant(store, "CEO", "qwen3:32b")
    assert refused.value.reason == "no models"
    assert "sponsor the agent again with --model" in str(refused.value)


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m.update(version=2),
        lambda m: m.update(version=2, limits={}),
        lambda m: m["permissions"].update(models=["qwen3:32b"]),
        lambda m: m.update(limits={}),
        lambda m: m.update(limits={"concurrent": 1}),
        lambda m: (m.update(version=2), m["permissions"].update(models=[])),
    ],
    ids=[
        "relabelled",
        "relabelled with limits",
        "models added",
        "limits added",
        "a limit added",
        "relabelled with models",
    ],
)
def test_a_version_1_manifest_is_not_read_as_version_2(site, tmp_path, change):
    store, env = site
    assert _sponsor(tmp_path, env) == 0
    manifest = _manifest(store)
    change(manifest)
    _refile(store, manifest)
    assert _reason(store) == "malformed"


def test_a_version_1_manifest_made_into_a_whole_version_2_one_fails_its_signature(
    site, tmp_path
):
    store, env = site
    assert _sponsor(tmp_path, env) == 0
    manifest = _manifest(store)
    manifest.update(version=2, limits={})
    manifest["permissions"]["models"] = ["qwen3:32b"]
    _refile(store, manifest)
    assert _reason(store) == "signature"


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m.update(version=1),
        lambda m: (m.update(version=1), m.pop("limits")),
        lambda m: m.pop("limits"),
        lambda m: m["permissions"].pop("models"),
        lambda m: m.update(version=3),
        lambda m: m.update(version=0),
        lambda m: m.update(version="2"),
        lambda m: m.update(version=2.0),
        lambda m: m.update(version=True),
        lambda m: m.update(version=None),
        lambda m: m.update(version=[2] * 1000),
        lambda m: m.pop("version"),
        lambda m: m.update(extra=1),
    ],
    ids=[
        "relabelled 1",
        "relabelled 1 without limits",
        "no limits",
        "no models",
        "version 3",
        "version 0",
        "version as text",
        "version 2.0",
        "version true",
        "version null",
        "version a list",
        "no version",
        "an unknown field",
    ],
)
def test_a_version_2_manifest_of_another_shape_or_version_is_refused(
    site, tmp_path, change
):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    manifest = _manifest(store)
    change(manifest)
    _refile(store, manifest)
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "malformed"
    assert len(str(refused.value)) < 400


def test_a_reader_of_version_1_alone_refuses_a_version_2_manifest(site, tmp_path):
    # Such a reader takes exactly the version 1 fields and the version 1.
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    manifest = _manifest(store)
    assert set(manifest) != FIELDS and manifest["version"] != 1
    assert set(manifest["permissions"]) != set(PERMISSIONS)
    assert permissions_problem(manifest["permissions"]) is not None


def test_a_manifest_that_is_not_an_object_is_malformed(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    manifest_path(store, "CEO").write_text("[2]\n")
    assert _reason(store) == "malformed"


# -- every limit and every model name is checked ---------------------------------------


def _huge(key):
    return lambda m: m["limits"].update({key: LIMITS[key] + 1})


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m["limits"].update(tokens_per_hour=5),
        lambda m: m["limits"].update(budget=5),
        lambda m: m.update(limits=None),
        lambda m: m.update(limits=[]),
        lambda m: m.update(limits=5),
        lambda m: m["limits"].update(tokens_per_day=0),
        lambda m: m["limits"].update(tokens_per_day=-1),
        lambda m: m["limits"].update(requests_per_minute=-30),
        lambda m: m["limits"].update(max_tokens=4096.0),
        lambda m: m["limits"].update(max_tokens=0.5),
        lambda m: m["limits"].update(concurrent=True),
        lambda m: m["limits"].update(concurrent="2"),
        lambda m: m["limits"].update(concurrent=None),
        lambda m: m["limits"].update(concurrent=[2]),
        lambda m: m["limits"].update(tokens_per_day=10**30),
        _huge("tokens_per_day"),
        _huge("requests_per_minute"),
        _huge("max_tokens"),
        _huge("concurrent"),
        lambda m: m["limits"].update(models={}),
        lambda m: m["limits"].update(models=[]),
        lambda m: m["limits"].update(models=["qwen3:32b"]),
        lambda m: m["limits"].update(models={"phi4": {"concurrent": 1}}),
        lambda m: m["limits"].update(models={"QWEN3:32B": {"concurrent": 1}}),
        lambda m: _own(m).clear(),
        lambda m: m["limits"]["models"].update({"qwen3:32b": 5}),
        lambda m: m["limits"]["models"].update({"qwen3:32b": [1]}),
        lambda m: _own(m).update(models={}),
        lambda m: _own(m).update(budget=1),
        lambda m: _own(m).update(max_tokens=0),
        lambda m: _own(m).update(max_tokens=-5),
        lambda m: _own(m).update(max_tokens=1.5),
        lambda m: _own(m).update(max_tokens=LIMITS["max_tokens"] + 1),
        lambda m: _own(m).update(concurrent=False),
        lambda m: m["permissions"].update(models="qwen3:32b"),
        lambda m: m["permissions"]["models"].append("qwen3:32b"),
        lambda m: m["permissions"]["models"].append("two words"),
        lambda m: m["permissions"]["models"].append(""),
        lambda m: m["permissions"]["models"].append("*"),
        lambda m: m["permissions"]["models"].append("-leading"),
        lambda m: m["permissions"]["models"].append("m" * 129),
        lambda m: m["permissions"]["models"].append("naïve"),
        lambda m: m["permissions"]["models"].append(5),
        lambda m: m["permissions"]["models"].append(None),
        lambda m: m["permissions"].update(models=[f"m{n}" for n in range(257)]),
    ],
)
def test_a_manifest_with_a_limit_or_a_model_out_of_shape_is_malformed(
    site, tmp_path, change
):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    manifest = _manifest(store)
    change(manifest)
    _refile(store, manifest)
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "malformed"
    assert "1" + "0" * 30 not in str(refused.value)


def test_a_limit_is_taken_from_1_to_its_most():
    for key, most in LIMITS.items():
        assert limits_problem({key: 1}, []) is None
        assert limits_problem({key: most}, []) is None
        assert limits_problem({"models": {"a": {key: 1}}}, ["a"]) is None
        assert limits_problem({"models": {"a": {key: most}}}, ["a"]) is None
        said = limits_problem({key: most + 1}, [])
        assert said == f"limits.{key} must be a whole number from 1 to {most}"
        said = limits_problem({"models": {"a": {key: most + 1}}}, ["a"])
        assert said == f"limits.models.a.{key} must be a whole number from 1 to {most}"
    assert set(LIMITS) == {
        "tokens_per_day", "requests_per_minute", "max_tokens", "concurrent",
    }  # fmt: skip
    assert limits_problem({}, []) is None
    assert limits_problem({"models": {"a": {"concurrent": 1}, "b": {}}}, ["a", "b"])
    assert limits_problem({"models": {"a": {"concurrent": 1}}}, ["b"]) == (
        "limits.models: 'a' is not in permissions.models"
    )


NAMES = ["qwen3:32b", "library/llama3.1:8b", "a", "m" * 128, "m" * 129, "", " a",
         "a b", "-a", ".a", "a@sha256+x", "a\n", "naïve", "*", "a*", "a,b", "a=b",
         "hf.co/org/model:Q4_K_M", 5, None, ["a"]]  # fmt: skip


@pytest.mark.parametrize("name", NAMES)
def test_a_model_is_named_by_the_rule_of_the_signed_model_manifest(name):
    permissions = {**{key: [] for key in PERMISSIONS}, "models": [name]}
    taken = permissions_problem(permissions, 2) is None
    assert taken == (model_manifest.name_problem(name) is None)


def test_the_rule_for_a_model_name_is_the_model_manifests_own():
    # Both manifests take the one function of model_names, in each copy of
    # the agent manifest module the kernel and its callers import.
    import data_plane.agent_manifest as flat
    import inference.model_manifest as flat_models
    import model_names

    from core.kernel.data_plane import agent_manifest as dotted

    rule = model_names.name_problem
    assert model_manifest.name_problem is rule
    assert flat_models.name_problem is rule
    assert flat.model_name_problem is rule and dotted.model_name_problem is rule


def test_checking_a_manifest_loads_no_inference_client():
    # The name rule needs no HTTP client: importing the agent manifest and
    # checking a version 2 permissions list loads neither requests nor the
    # inference package.
    root = Path(__file__).resolve().parent.parent
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(root / 'core' / 'kernel')!r})\n"
        "import data_plane.agent_manifest as m\n"
        "keys = m.permission_keys(2)\n"
        "p = {k: [] for k in keys}\n"
        "p['models'] = ['qwen3:32b']\n"
        "assert m.permissions_problem(p, 2) is None\n"
        "p['models'] = ['two words']\n"
        "assert m.permissions_problem(p, 2)\n"
        "print(sorted(n for n in ('requests', 'urllib3', 'inference') "
        "if n in sys.modules))\n"
    )
    run = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=root, capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == "[]"


def test_the_version_1_permissions_take_no_models_list():
    v1 = {key: [] for key in PERMISSIONS}
    assert permissions_problem(v1) is None and permissions_problem(v1, 1) is None
    assert permissions_problem(v1, 2) == (
        "permissions must hold exactly tools, data, publish, subscribe, tasks_for, "
        "models"
    )
    assert permissions_problem({**v1, "models": []}, 2) is None
    assert permissions_problem({**v1, "models": []}) == (
        "permissions must hold exactly tools, data, publish, subscribe, tasks_for"
    )
    # A model's name is held to the rule only under models.
    assert permissions_problem({**v1, "tools": ["two words"], "models": []}, 2) is None


# -- what a manifest gives for a model ---------------------------------------------------


def test_a_listed_model_is_given_with_the_agents_limits_and_its_own(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    agent = {k: v for k, v in LIMITS_V2.items() if k != "models"}
    assert model_grant(store, "CEO", "qwen3:32b") == {
        "agent": agent,
        "model": {"max_tokens": 1024, "tokens_per_day": 50000},
    }
    assert model_grant(store, "CEO", "llama3.1:8b") == {"agent": agent, "model": {}}


def test_a_grant_changed_by_its_caller_changes_no_later_grant(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    first = model_grant(store, "CEO", "qwen3:32b")
    kept = copy.deepcopy(first)
    first["model"]["max_tokens"] = 10**9
    first["agent"]["max_tokens"] = 10**9
    first["model"]["concurrent"] = 1
    assert model_grant(store, "CEO", "qwen3:32b") == kept
    assert check_agent(store, "CEO")["limits"] == LIMITS_V2


def _grant_refused(store, model="qwen3:32b", now=None):
    with pytest.raises(ManifestError) as refused:
        model_grant(store, "CEO", model, now)
    return refused.value


def test_a_grant_is_refused_once_the_agent_is_suspended(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    assert model_grant(store, "CEO", "qwen3:32b")["model"]
    pin = tmp_path / "pin"
    assert agents_cli.cli(["suspend", "CEO", "--pin-file", str(pin)], env) == 0
    refused = _grant_refused(store)
    assert refused.reason == "suspended"
    assert str(refused) == "the agent has no manifest that checks (suspended)"


def test_a_grant_is_refused_once_the_sponsor_loses_the_role(site, tmp_path):
    store, env = site
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["sponsor"]}))
    assert _sponsor(tmp_path, env, *V2) == 0
    assert model_grant(store, "CEO", "qwen3:32b")["model"]
    (store / "roles.json").write_bytes(roles_bytes({"jdoe": ["admin"]}))
    assert _grant_refused(store).reason == "no sponsor role"


def test_a_grant_is_refused_once_the_manifest_expires(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2, "--days", "1") == 0
    end = datetime.strptime(
        _manifest(store)["not_after"], "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=timezone.utc)
    assert model_grant(store, "CEO", "qwen3:32b", end)["model"]
    refused = _grant_refused(store, now=end + timedelta(seconds=1))
    assert refused.reason == "expired"
    assert str(refused) == "the agent has no manifest that checks (expired)"


def test_a_grant_is_refused_once_the_manifest_is_replaced(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    second = manifest_path(store, "CEO").read_bytes()
    assert _sponsor(tmp_path, env, "--replace", "--model", "llama3.1:8b") == 0
    assert _grant_refused(store).reason == "model not listed"
    assert model_grant(store, "CEO", "llama3.1:8b") == {"agent": {}, "model": {}}
    manifest_path(store, "CEO").write_bytes(second)
    refused = _grant_refused(store)
    assert refused.reason == "superseded"
    assert str(refused) == "the agent has no manifest that checks (superseded)"


def test_a_grant_refusal_names_no_path(site, tmp_path):
    store, _ = site
    refused = _grant_refused(store)
    assert refused.reason == "missing"
    assert str(refused) == "the agent has no manifest that checks (missing)"
    assert _grant_refused(store, model="../x").reason == "missing"


def test_a_manifest_that_sets_no_limit_gives_a_model_with_none(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, "--model", "qwen3:32b") == 0
    grant = model_grant(store, "CEO", "qwen3:32b")
    assert grant == {"agent": {}, "model": {}}


@pytest.mark.parametrize(
    "model",
    [
        "phi4",
        "qwen3",
        "qwen3:32",
        "qwen3:32b ",
        "QWEN3:32B",
        "qwen3:32b-fp16",
        "library/qwen3:32b",
        "",
        "*",
        None,
        5,
        ["qwen3:32b"],
    ],
)
def test_a_model_is_matched_by_its_exact_name(site, tmp_path, model):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    with pytest.raises(ManifestError) as refused:
        model_grant(store, "CEO", model)
    assert refused.value.reason == "model not listed"
    assert str(refused.value) == "the manifest of CEO does not list that model"


# -- the command ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "said"),
    [
        (["--model", "two words"], "'two words' is not a model name"),
        (["--model", "*"], "'*' is not taken"),
        (["--model", "a", "--model", "a"], "permissions.models names an item twice"),
        (["--tool", "t" * 257], "permissions.tools holds a name over 256 bytes"),
        (["--tool", "\u00e9" * 129], "permissions.tools holds a name over 256 bytes"),
        (["--requests-per-minute", "60001"], "limits.requests_per_minute must be"),
        (["--max-tokens", "10000001"], "limits.max_tokens must be a whole number"),
        (["--concurrent", "257"], "whole number from 1 to 256"),
        (["--tokens-per-day", "1" + "0" * 40], "from 1 to 1000000000000"),
        (["--model-limit", "a", "max_tokens", "5"], "'a' is not in permissions.models"),
        (["--model", "a", "--model-limit", "a", "budget", "5"],
         "limits.models.a must hold one or more of tokens_per_day"),
        (["--model", "a", "--model-limit", "a", "max_tokens", "10000001"],
         "limits.models.a.max_tokens must be a whole number from 1 to 10000000"),
        (["--model", "a", "--model-limit", "a", "max_tokens", "many"],
         "--model-limit takes a model, a limit and a whole number"),
        (["--model", "a", "--model-limit", "a", "max_tokens", "1.5"],
         "--model-limit takes a model, a limit and a whole number"),
        (["--model", "a", "--model-limit", "a", "max_tokens", "5",
          "--model-limit", "a", "max_tokens", "6"],
         "--model-limit gives max_tokens for one model twice"),
    ],
)  # fmt: skip
def test_a_bad_model_or_limit_is_refused_and_the_pin_is_not_asked_for(
    site, tmp_path, capsys, args, said
):
    # The PIN file does not exist: reading it would be a different error.
    store, env = site
    argv = ["sponsor", "CEO", "--type", "t", *args]
    assert (
        agents_cli.cli([*argv, "--pin-file", str(tmp_path / "no-such-pin")], env) == 1
    )
    assert said in capsys.readouterr().err
    assert _entries(store) == []
    assert not manifest_path(store, "CEO").exists()


NOT_WHOLE = ["1.5", "two", "0", "-5", "05", " 5", "5 ", "+5", "1_000", "\u0665",
             "\uff15", "\u00b2", "5\n", "", "1e3", "0x10", "9" * 5000]  # fmt: skip


@pytest.mark.parametrize("text", NOT_WHOLE)
def test_a_limit_that_is_no_whole_number_is_not_parsed(site, tmp_path, text):
    store, env = site
    with pytest.raises(SystemExit) as stopped:
        agents_cli.cli(["sponsor", "CEO", "--type", "t", "--concurrent", text], env)
    assert stopped.value.code == 2
    assert not manifest_path(store, "CEO").exists()


@pytest.mark.parametrize("text", NOT_WHOLE)
def test_a_model_limit_that_is_no_whole_number_is_refused(site, tmp_path, capsys, text):
    store, env = site
    argv = ["sponsor", "CEO", "--type", "t", "--model", "a", "--model-limit", "a",
            "concurrent", text, "--pin-file", str(tmp_path / "no-such-pin")]  # fmt: skip
    assert agents_cli.cli(argv, env) == 1
    assert (
        "--model-limit takes a model, a limit and a whole number"
        in capsys.readouterr().err
    )
    assert _entries(store) == [] and not manifest_path(store, "CEO").exists()


@pytest.mark.parametrize(("text", "number"), [("1", 1), ("7", 7), ("256", 256)])
def test_a_whole_number_is_taken_in_ascii_digits(text, number):
    assert agents_cli.whole_number(text) == number
    assert type(agents_cli.whole_number(text)) is int


def test_a_limit_with_too_few_values_is_not_parsed(site, tmp_path):
    store, env = site
    with pytest.raises(SystemExit) as stopped:
        agents_cli.cli(
            ["sponsor", "CEO", "--type", "t", "--model-limit", "a", "b"], env
        )
    assert stopped.value.code == 2
    assert not manifest_path(store, "CEO").exists()


def test_the_sponsor_help_names_each_model_and_limit_option(capsys):
    with pytest.raises(SystemExit):
        agents_cli.cli(["sponsor", "--help"], {})
    out = " ".join(capsys.readouterr().out.split())
    for option in ("--model MODEL", "--tokens-per-day N", "--requests-per-minute N",
                   "--max-tokens N", "--concurrent N", "--model-limit MODEL LIMIT N",
                   "(1 to 1000000000000)", "(1 to 60000)", "(1 to 10000000)",
                   "(1 to 256)", "the manifest is version 2"):  # fmt: skip
        assert option in out, option


def test_sponsoring_again_states_everything_again(site, tmp_path):
    # Nothing is carried over: with no model and no limit the next manifest is
    # version 1, and the version 2 one it replaces does not check when put back.
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    second = manifest_path(store, "CEO").read_bytes()
    assert _sponsor(tmp_path, env, "--replace") == 0
    assert _manifest(store)["version"] == 1
    with pytest.raises(ManifestError) as refused:
        model_grant(store, "CEO", "qwen3:32b")
    assert refused.value.reason == "no models"
    manifest_path(store, "CEO").write_bytes(second)
    assert _reason(store) == "superseded"


def test_a_version_1_agent_gets_models_only_by_a_new_card_signature(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env) == 0
    first = _manifest(store)
    assert _sponsor(tmp_path, env, *V2) == 1  # a manifest is there: --replace
    assert _manifest(store) == first
    pin = tmp_path / "wrong"
    pin.write_text("000000")
    pin.chmod(0o600)
    argv = ["sponsor", "CEO", "--type", "strategic", "--replace", *V2]
    assert agents_cli.cli([*argv, "--pin-file", str(pin)], env) == 1
    assert _manifest(store) == first
    [refused] = _entries(store, "agent_sponsor_refused")
    assert refused["resource"] == "CEO"
    assert _sponsor(tmp_path, env, "--replace", *V2) == 0
    manifest = _manifest(store)
    assert manifest["version"] == 2 and manifest["signature"] != first["signature"]
    assert manifest_sha256(manifest) != manifest_sha256(first)
    assert model_grant(store, "CEO", "qwen3:32b")["model"]


WIDE = [f"{n:03d}" + "t" * 250 for n in range(256)]  # over MAX_BYTES with any sponsor


def _no_card(monkeypatch):
    """Record any read of the PIN and any use of the card, and refuse it."""
    touched = []

    def pin(*args, **kwargs):
        touched.append("pin")
        raise AssertionError("the PIN is read")

    def card(*args, **kwargs):
        touched.append("card")
        raise AssertionError("the card is used")

    monkeypatch.setattr(agents_cli, "read_passphrase", pin)
    monkeypatch.setattr(agents_cli.CardAuthenticator, "from_env", card)
    return touched


def test_a_manifest_too_large_to_be_read_is_refused_before_the_pin(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = manifest_path(store, "CEO").read_bytes()
    touched = _no_card(monkeypatch)
    assert _sponsor(tmp_path, env, "--replace", *_args(WIDE)) == 1
    err = capsys.readouterr().err
    assert err.startswith("sponsor: NOT SPONSORED (too large): ")
    assert f"could be over {MAX_BYTES} bytes" in err and "is not signed" in err
    assert touched == []
    assert manifest_path(store, "CEO").read_bytes() == first
    assert check_agent(store, "CEO")["permissions"]["tools"] == ["search"]
    [entry] = _entries(store, "agent_sponsor_refused")
    assert (entry["actor"], entry["resource"]) == ("unknown", "CEO")
    assert entry["details"] == {"reason": "too large"}
    assert _entries(store, "agent_sponsored")[1:] == []


def _bytes(tools, user="u" * 64, name="\U00010000" * NAME_MAX, signature=278):
    """The bytes of a version 1 manifest for CEO with these tools, signed by
    this sponsor with a signature of this many hex digits. With the
    defaults, the longest manifest the check before the PIN allows for with
    the soft card's P-256 key pinned."""
    permissions = {"tools": tools, "data": [], "publish": [], "subscribe": [],
                   "tasks_for": []}  # fmt: skip
    body = {
        "version": 1, "agent": "CEO", "agent_type": "strategic",
        "permissions": permissions, "not_before": "2000-01-01T00:00:00Z",
        "not_after": "2000-03-31T00:00:00Z",
        "sponsor": {"user": user, "name": name, "fingerprint": "0" * 64},
        "signed_at": "2000-01-01T00:00:00Z", "nonce": "0" * 32,
        "signature": "0" * signature,
    }  # fmt: skip
    return len(canonical(body) + b"\n")


def _filled(room_for, **sponsor):
    """Tools that leave room for one more tool name of 1 to 255 characters
    under MAX_BYTES, and that room, for a manifest of _bytes(**sponsor)."""
    tools = WIDE[:-1]
    while True:
        room = MAX_BYTES - _bytes(tools, **sponsor) - len(',""') - room_for
        if 0 < room < 256:
            return tools, room
        tools = tools[:-1]


def _args(tools):
    return [x for tool in tools for x in ("--tool", tool)]


def test_the_check_before_the_pin_counts_the_longest_sponsor_and_signature(
    site, tmp_path, capsys, monkeypatch
):
    # Fill a manifest to exactly the most the check allows: it is signed and
    # filed, and one byte more is refused before the PIN.
    store, env = site
    tools, room = _filled(0)
    fits = [*tools, "x" * room]
    assert _bytes(fits) == MAX_BYTES
    assert _sponsor(tmp_path, env, *_args(fits)) == 0
    assert check_agent(store, "CEO")["permissions"]["tools"] == fits
    touched = _no_card(monkeypatch)
    assert _sponsor(tmp_path, env, "--replace", *_args([*tools, "x" * (room + 1)])) == 1
    assert touched == [] and "is not signed" in capsys.readouterr().err
    assert check_agent(store, "CEO")["permissions"]["tools"] == fits


def test_an_rsa_card_pinned_counts_its_longer_signature(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    operators = tmp_path / "operators"
    operators.mkdir()
    assert agents_cli._longest_signature_hex(operators) == 278

    def pin(name, key):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256())
        )  # fmt: skip
        pem = cert.public_bytes(serialization.Encoding.PEM)
        (operators / f"{name}.pem").write_bytes(pem)

    pin("p521", ec.generate_private_key(ec.SECP521R1()))
    assert agents_cli._longest_signature_hex(operators) == 278
    # A key the kernel does not take signs nothing, so it counts for nothing.
    pin("weak", rsa.generate_private_key(public_exponent=3, key_size=4096))
    assert agents_cli._longest_signature_hex(operators) == 278
    pin("rsa3072", rsa.generate_private_key(public_exponent=65537, key_size=3072))
    assert agents_cli._longest_signature_hex(operators) == 768
    pin("rsa4096", rsa.generate_private_key(public_exponent=65537, key_size=4096))
    assert agents_cli._longest_signature_hex(operators) == 1024


def test_a_signed_manifest_too_large_to_file_is_refused_and_recorded(
    site, tmp_path, capsys, monkeypatch
):
    # The check after the card signs stands behind the one before the PIN.
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = manifest_path(store, "CEO").read_bytes()
    monkeypatch.setattr(agents_cli, "_longest_signature_hex", lambda operators: 0)
    monkeypatch.setattr(agents_cli, "_LONGEST_SIGNER", ("u", "U", "0" * 64))
    # The check before the PIN counts a sponsor shorter than jdoe and no
    # signature: the manifest the card signs is larger than the one counted.
    tools, room = _filled(0, user="u", name="U", signature=0)
    assert _bytes([*tools, "x" * room], user="jdoe", name="Jane Doe") > MAX_BYTES
    assert _sponsor(tmp_path, env, "--replace", *_args([*tools, "x" * room])) == 1
    err = capsys.readouterr().err
    assert "NOT SPONSORED (too large)" in err
    assert f"over {MAX_BYTES} bytes and is not filed" in err
    assert manifest_path(store, "CEO").read_bytes() == first
    [entry] = _entries(store, "agent_sponsor_refused")
    fp = _manifest(store)["sponsor"]["fingerprint"]
    assert (entry["actor"], entry["resource"]) == (fp, "CEO")
    assert entry["details"] == {"reason": "too large"}
    assert _entries(store, "agent_sponsored")[1:] == []


@pytest.mark.parametrize(
    ("raised", "reason"),
    [(ManifestError("the signature does not verify", "signature"), "signature"),
     (OSError(5, "Input/output error"), "error")],
)  # fmt: skip
def test_a_signed_manifest_that_does_not_check_is_refused_and_recorded(
    site, tmp_path, capsys, monkeypatch, raised, reason
):
    store, env = site

    def verify(manifest, store, now=None):
        raise raised

    monkeypatch.setattr(agents_cli, "verify", verify)
    assert _sponsor(tmp_path, env, *V2) == 1
    assert "Input/output" not in capsys.readouterr().err
    assert not manifest_path(store, "CEO").exists()
    [entry] = _entries(store, "agent_sponsor_refused")
    assert entry["resource"] == "CEO" and entry["details"] == {"reason": reason}
    assert len(entry["actor"]) == 64 and entry["actor"] != "unknown"
    assert _entries(store, "agent_sponsored") == []


def test_sponsoring_says_the_version_and_models(site, tmp_path, capsys):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1] == "version 2, models: qwen3:32b, llama3.1:8b"
    assert len(out) == 3 and out[2].startswith("manifest sha256 ")
    assert _sponsor(tmp_path, env, "--replace", "--concurrent", "1") == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1:] == [
        "version 2, models: none",
        f"manifest sha256 {manifest_sha256(_manifest(store))}",
        "the replaced file says it named 2 models",
    ]
    assert _sponsor(tmp_path, env, "--replace") == 0
    out = capsys.readouterr().out.splitlines()
    assert (out[1], out[3]) == (
        "version 1, models: none",
        "the replaced file says it named 0 models",
    )
    assert _sponsor(tmp_path, env, "--replace", "--model", "phi4") == 0
    assert capsys.readouterr().out.splitlines()[3] == (
        "the replaced file says it named 0 models"
    )


@pytest.mark.parametrize(
    "content",
    [b"not json", b"[1]", b'{"version": 3}', b'{"version": true}',
     b'{"version": 2, "permissions": {"models": "x"}}', b'{"version": 2}',
     b'{"version": 2, "version": 2, "permissions": {"models": []}}',
     b"\xff\xfe"],
)  # fmt: skip
def test_sponsoring_again_over_a_file_that_is_no_manifest_says_so(
    site, tmp_path, capsys, content
):
    store, env = site
    assert _sponsor(tmp_path, env) == 0
    manifest_path(store, "CEO").write_bytes(content)
    capsys.readouterr()
    assert _sponsor(tmp_path, env, "--replace", "--model", "phi4") == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1] == "version 2, models: phi4"
    assert out[3] == "the replaced manifest could not be read"


def test_sponsoring_again_over_a_version_2_file_counts_its_models(
    site, tmp_path, capsys
):
    store, env = site
    assert _sponsor(tmp_path, env) == 0
    manifest_path(store, "CEO").write_bytes(
        b'{"version": 2, "permissions": {"models": ["a", "b", "c"]}}'
    )
    capsys.readouterr()
    assert _sponsor(tmp_path, env, "--replace") == 0
    out = capsys.readouterr().out.splitlines()
    assert out[3] == "the replaced file says it named 3 models"


# -- what is read as JSON ----------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda text: text.replace('"version":2', '"version":2,"version":2', 1),
        lambda text: text.replace('"version":2', '"version":1,"version":2', 1),
        lambda text: text.replace('"concurrent":2', '"concurrent":2,"concurrent":3'),
        lambda text: text.replace('"tools":[]', '"tools":[],"tools":["x"]'),
        lambda text: text.replace('"concurrent":2', '"concurrent":NaN'),
        lambda text: text.replace('"concurrent":2', '"concurrent":Infinity'),
        lambda text: text.replace('"concurrent":2', '"concurrent":-Infinity'),
    ],
)
def test_a_manifest_with_a_key_twice_or_a_number_json_lacks_is_malformed(
    site, tmp_path, change
):
    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    text = manifest_path(store, "CEO").read_text()
    changed = change(text)
    assert changed != text
    manifest_path(store, "CEO").write_text(changed)
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "malformed"
    assert str(refused.value).endswith("is not JSON")


def test_the_json_reader_keeps_what_json_allows():
    from core.kernel.data_plane.agent_manifest import strict_json

    assert strict_json(b'{"a": {"a": 1}, "b": [{"a": 2}, {"a": 3}]}') == {
        "a": {"a": 1}, "b": [{"a": 2}, {"a": 3}],
    }  # fmt: skip
    assert strict_json(b'{"a": 1.5e3, "b": -0}') == {"a": 1500.0, "b": 0}


# -- the limits of an agent's tasks -----------------------------------------------------

TASKS = ["--task-steps", "40", "--task-tool-calls", "60", "--task-tokens", "300000",
         "--task-seconds", "600", "--tasks-per-day", "500", "--repeat-calls", "4",
         "--idle-calls", "9", "--tool-errors", "2"]  # fmt: skip
TASK_VALUES = {"task_steps": 40, "task_tool_calls": 60, "task_tokens": 300000,
               "task_seconds": 600, "tasks_per_day": 500, "repeat_calls": 4,
               "idle_calls": 9, "tool_errors": 2}  # fmt: skip


def test_the_task_limits_and_their_ranges():
    assert TASK_LIMITS == {
        "task_steps": (1, 1000),
        "task_tool_calls": (1, 10000),
        "task_tokens": (1, 100_000_000),
        "task_seconds": (1, 86400),
        "tasks_per_day": (1, 1_000_000),
        "repeat_calls": (2, 100),
        "idle_calls": (2, 1000),
        "tool_errors": (1, 100),
    }
    assert TASK_DEFAULTS == {
        "task_steps": 25, "task_tool_calls": 50, "task_tokens": 200000,
        "task_seconds": 900, "tasks_per_day": 1000, "repeat_calls": 3,
        "idle_calls": 8, "tool_errors": 3,
    }  # fmt: skip
    for key, (least, most) in TASK_LIMITS.items():
        assert least <= TASK_DEFAULTS[key] <= most, key
    assert set(RANGES) == set(LIMITS) | set(TASK_LIMITS)


@pytest.mark.parametrize("key", sorted(TASK_LIMITS))
def test_a_task_limit_is_taken_from_its_least_to_its_most(key):
    least, most = TASK_LIMITS[key]
    said = f"limits.{key} must be a whole number from {least} to {most}"
    assert limits_problem({key: least}, []) is None
    assert limits_problem({key: most}, []) is None
    assert limits_problem({key: TASK_DEFAULTS[key]}, []) is None
    for bad in (least - 1, most + 1, 0, -1, True, False, float(least), str(least),
                None, [least]):  # fmt: skip
        assert limits_problem({key: bad}, []) == said, bad


@pytest.mark.parametrize("key", sorted(TASK_LIMITS))
def test_a_task_limit_is_never_given_to_one_model(key):
    said = limits_problem({"models": {"a": {key: 5}}}, ["a"])
    assert (
        said == "limits.models.a: a task limit is set for the agent, not for one model"
    )
    said = limits_problem({"models": {"a": {key: 5, "concurrent": 1}}}, ["a"])
    assert (
        said == "limits.models.a: a task limit is set for the agent, not for one model"
    )


def test_an_unknown_limit_is_refused_with_every_name_given():
    said = limits_problem({"task_budget": 5}, [])
    assert said == f"limits may hold only {', '.join(RANGES)} and models"


def test_sponsor_signs_the_task_limits_and_check_shows_them(site, tmp_path, capsys):
    store, env = site
    assert _sponsor(tmp_path, env, "--model", "qwen3:32b", *TASKS) == 0
    manifest = _manifest(store)
    assert manifest["version"] == 2 and manifest["limits"] == TASK_VALUES
    assert b'"task_steps":40' in signed_message(
        {k: v for k, v in manifest.items() if k != "signature"}
    )
    assert check_agent(store, "CEO")["limits"] == TASK_VALUES
    # A model's grant gives the four model limits; task_limits gives these.
    assert model_grant(store, "CEO", "qwen3:32b") == {"agent": {}, "model": {}}
    assert task_limits(store, "CEO") == TASK_VALUES
    capsys.readouterr()
    assert agents_cli.cli(["check", "CEO"], env) == 0
    assert (
        "  limits: task_steps 40, task_tool_calls 60, task_tokens 300000, "
        "task_seconds 600, tasks_per_day 500, repeat_calls 4, idle_calls 9, "
        "tool_errors 2\n"
    ) in capsys.readouterr().out


def test_a_task_limit_alone_makes_a_version_2_manifest(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, "--repeat-calls", "2") == 0
    manifest = _manifest(store)
    assert (manifest["version"], manifest["limits"]) == (2, {"repeat_calls": 2})


@pytest.mark.parametrize("key", sorted(TASK_LIMITS))
def test_a_changed_task_limit_changes_the_hash_and_breaks_the_signature(
    site, tmp_path, key
):
    store, env = site
    assert _sponsor(tmp_path, env, *TASKS) == 0
    manifest = _manifest(store)
    signed = manifest_sha256(manifest)
    manifest["limits"][key] += 1
    assert manifest_sha256(manifest) != signed
    _refile(store, manifest)
    assert _reason(store) == "signature"
    del manifest["limits"][key]
    _refile(store, manifest)
    assert _reason(store) == "signature"


@pytest.mark.parametrize(
    ("args", "said"),
    [
        (["--repeat-calls", "1"], "limits.repeat_calls must be a whole number from 2 to 100"),
        (["--idle-calls", "1"], "limits.idle_calls must be a whole number from 2 to 1000"),
        (["--task-steps", "1001"], "limits.task_steps must be a whole number from 1 to 1000"),
        (["--task-tokens", "100000001"], "from 1 to 100000000"),
        (["--task-seconds", "86401"], "from 1 to 86400"),
        (["--tasks-per-day", "1000001"], "from 1 to 1000000"),
        (["--task-tool-calls", "10001"], "from 1 to 10000"),
        (["--tool-errors", "101"], "from 1 to 100"),
        (["--model", "a", "--model-limit", "a", "task_steps", "5"],
         "a task limit is set for the agent, not for one model"),
    ],
)  # fmt: skip
def test_a_task_limit_out_of_range_is_refused_before_the_pin(
    site, tmp_path, capsys, args, said
):
    store, env = site
    argv = ["sponsor", "CEO", "--type", "t", *args]
    assert agents_cli.cli([*argv, "--pin-file", str(tmp_path / "no-pin")], env) == 1
    assert said in capsys.readouterr().err
    assert _entries(store) == [] and not manifest_path(store, "CEO").exists()


@pytest.mark.parametrize("text", ["0", "+5", " 5", "1_0", "\u0665"])
def test_a_task_limit_that_is_no_whole_number_is_not_parsed(site, text):
    _, env = site
    with pytest.raises(SystemExit) as stopped:
        agents_cli.cli(["sponsor", "CEO", "--type", "t", "--task-steps", text], env)
    assert stopped.value.code == 2


def test_the_sponsor_help_gives_each_task_limit_its_range_and_default(capsys):
    with pytest.raises(SystemExit):
        agents_cli.cli(["sponsor", "--help"], {})
    out = " ".join(capsys.readouterr().out.split())
    for key, (least, most) in TASK_LIMITS.items():
        assert f"--{key.replace('_', '-')} N" in out, key
        default = TASK_DEFAULTS[key]
        assert f"({least} to {most}; left out, the kernel's {default})" in out, key
    assert "(1 to 256)" in out and "(1 to 256;" not in out


def test_the_page_gives_each_task_limit_its_range_default_and_precedence():
    root = Path(__file__).resolve().parent.parent
    text = " ".join((root / "docs" / "AGENT_IDENTITY.md").read_text().split())
    for key, (least, most) in TASK_LIMITS.items():
        assert f"| `{key}` |" in text, key
        assert f"| {least} to {most} | {TASK_DEFAULTS[key]} |" in text, key
        assert f"`--{key.replace('_', '-')}`" in text, key
    for words in ("`task_limits(store, agent)`", "`sovereign/limits.json`",
                  "the manifest's value, then", "then the kernel's default",
                  "never for one model", "The kernel's scheduler applies them to every task it runs",
                  "is not built", "reads no `sovereign/limits.json`",
                  "the smaller holds", "`exists`", "the replaced file says it named",
                  "The gateway proxy (`GATEWAY.md`) calls it for each model request",
                  "`limits` takes only the twelve limits and `models`: any other key is refused",
                  "exits 3 (not 1,", "cannot be taken away", "| `error` | Given by",
                  "refuses with `unreadable`"):  # fmt: skip
        assert words in text, words


# -- what task_limits gives ---------------------------------------------------------------


def test_task_limits_merge_the_signed_values_over_the_defaults(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, "--task-steps", "5", "--repeat-calls", "2") == 0
    assert task_limits(store, "CEO") == {
        **TASK_DEFAULTS, "task_steps": 5, "repeat_calls": 2,
    }  # fmt: skip
    first = task_limits(store, "CEO")
    first["task_steps"] = 10**6
    assert task_limits(store, "CEO")["task_steps"] == 5
    assert TASK_DEFAULTS["task_steps"] == 25


def test_task_limits_of_a_version_1_manifest_are_the_defaults(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env) == 0
    assert task_limits(store, "CEO") == TASK_DEFAULTS
    assert task_limits(store, "CEO") is not TASK_DEFAULTS


def test_task_limits_are_refused_as_a_grant_is(site, tmp_path):
    store, env = site
    with pytest.raises(ManifestError) as refused:
        task_limits(store, "CEO")
    assert str(refused.value) == "the agent has no manifest that checks (missing)"
    assert _sponsor(tmp_path, env, "--task-steps", "5", "--days", "1") == 0
    end = datetime.strptime(
        _manifest(store)["not_after"], "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=timezone.utc)
    assert task_limits(store, "CEO", end)["task_steps"] == 5
    with pytest.raises(ManifestError) as refused:
        task_limits(store, "CEO", end + timedelta(seconds=1))
    assert refused.value.reason == "expired"
    pin = tmp_path / "pin"
    assert agents_cli.cli(["suspend", "CEO", "--pin-file", str(pin)], env) == 0
    with pytest.raises(ManifestError) as refused:
        task_limits(store, "CEO")
    assert refused.value.reason == "suspended"


# -- a model's limit and the agent's ---------------------------------------------------


@pytest.mark.parametrize("key", sorted(LIMITS))
def test_a_models_limit_over_the_agents_is_refused(key):
    _, most = RANGES[key]
    said = f"limits.models.a.{key} is over limits.{key}"
    assert limits_problem({key: 10, "models": {"a": {key: 11}}}, ["a"]) == said
    assert limits_problem({key: 10, "models": {"a": {key: 10}}}, ["a"]) is None
    assert limits_problem({key: 10, "models": {"a": {key: 9}}}, ["a"]) is None
    # With no agent value the model's stands alone, up to the most.
    assert limits_problem({"models": {"a": {key: most}}}, ["a"]) is None
    other = next(k for k in LIMITS if k != key)
    assert limits_problem({other: 1, "models": {"a": {key: most}}}, ["a"]) is None


def test_sponsor_refuses_a_models_limit_over_the_agents_before_the_pin(
    site, tmp_path, capsys
):
    store, env = site
    argv = ["sponsor", "CEO", "--type", "t", "--max-tokens", "100", "--model",
            "qwen3:32b", "--model-limit", "qwen3:32b", "max_tokens", "10000000",
            "--pin-file", str(tmp_path / "no-pin")]  # fmt: skip
    assert agents_cli.cli(argv, env) == 1
    err = capsys.readouterr().err
    assert "limits.models.qwen3:32b.max_tokens is over limits.max_tokens" in err
    assert _entries(store) == [] and not manifest_path(store, "CEO").exists()


def test_a_signed_manifest_with_a_models_limit_over_the_agents_does_not_check(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    monkeypatch.setattr(agents_cli, "limits_problem", lambda limits, models: None)
    monkeypatch.setattr(agents_cli, "verify", lambda manifest, store, now=None: {})
    args = ["--max-tokens", "100", "--model", "qwen3:32b",
            "--model-limit", "qwen3:32b", "max_tokens", "101"]  # fmt: skip
    assert _sponsor(tmp_path, env, *args) == 0
    assert _manifest(store)["limits"]["models"]["qwen3:32b"] == {"max_tokens": 101}
    with pytest.raises(ManifestError) as refused:
        check_agent(store, "CEO")
    assert refused.value.reason == "malformed"
    assert "limits.models.qwen3:32b.max_tokens is over limits.max_tokens" in str(
        refused.value
    )
    with pytest.raises(ManifestError):
        model_grant(store, "CEO", "qwen3:32b")
    assert model_lines(2, ["qwen3:32b"], None)[-1] == "limits: not valid"


# -- a refusal while filing ------------------------------------------------------------


def _left_over(store):
    return sorted(p.name for p in (store / "agents").glob(".*.tmp"))


def test_a_manifest_filed_meanwhile_is_kept_and_the_refusal_recorded(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    written = agents_cli._write_synced

    def write_then_another_files(fd, data):
        written(fd, data)
        manifest_path(store, "CEO").write_bytes(b"the other sponsorship\n")

    monkeypatch.setattr(agents_cli, "_write_synced", write_then_another_files)
    assert _sponsor(tmp_path, env, *V2) == 1
    assert "got a manifest meanwhile" in capsys.readouterr().err
    assert manifest_path(store, "CEO").read_bytes() == b"the other sponsorship\n"
    assert _left_over(store) == []
    [entry] = _entries(store, "agent_sponsor_refused")
    assert entry["resource"] == "CEO" and entry["details"] == {"reason": "exists"}
    assert len(entry["actor"]) == 64 and entry["actor"] != "unknown"
    assert _entries(store, "agent_sponsored") == []


@pytest.mark.parametrize(
    ("target", "code"),
    [("_write_synced", errno.ENOSPC), ("_write_synced", errno.EACCES),
     ("make_private_dir", errno.EACCES), ("make_private_dir", errno.ENOSPC)],
)  # fmt: skip
def test_a_filing_error_after_the_card_signs_is_recorded(
    site, tmp_path, capsys, monkeypatch, target, code
):
    store, env = site

    def fails(*args, **kwargs):
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr(agents_cli, target, fails)
    assert _sponsor(tmp_path, env, *V2) == 1
    assert capsys.readouterr().err.startswith("sponsor: ")
    assert not manifest_path(store, "CEO").exists()
    if (store / "agents").is_dir():
        assert _left_over(store) == []
    [entry] = _entries(store, "agent_sponsor_refused")
    assert entry["resource"] == "CEO" and entry["details"] == {"reason": "error"}
    assert len(entry["actor"]) == 64 and entry["actor"] != "unknown"
    assert _entries(store, "agent_sponsored") == []


# -- the directory cannot be synced ---------------------------------------------------


def _sync_fails_once_placed(monkeypatch, store):
    """_sync_directory raises for the agents directory once the new
    manifest is under the agent's name, and works everywhere else."""
    synced = agents_cli._sync_directory
    calls = []

    def sync(folder):
        if Path(folder) == store / "agents" and manifest_path(store, "CEO").exists():
            calls.append(folder)
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(folder))
        synced(folder)

    monkeypatch.setattr(agents_cli, "_sync_directory", sync)
    return calls


def test_a_manifest_linked_and_not_synced_is_filed_and_recorded(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    calls = _sync_fails_once_placed(monkeypatch, store)
    assert _sponsor(tmp_path, env, *V2) == agents_cli.FILED_UNSYNCED == 3
    assert calls
    err = capsys.readouterr().err
    assert "is filed and its sponsorship is recorded" in err
    assert "could not be synced" in err and str(store) not in err
    facts = check_agent(store, "CEO")
    [entry] = _entries(store, "agent_sponsored")
    assert entry["details"]["manifest_sha256"] == facts["sha256"]
    assert entry["details"]["replaced"] is False
    assert _entries(store, "agent_sponsor_refused") == []
    assert _left_over(store) == []


def test_a_manifest_replaced_and_not_synced_is_filed_and_recorded(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = _manifest(store)
    _sync_fails_once_placed(monkeypatch, store)
    assert _sponsor(tmp_path, env, "--replace", *V2) == 3
    assert "could not be synced" in capsys.readouterr().err
    facts = check_agent(store, "CEO")
    assert facts["version"] == 2
    [_, entry] = _entries(store, "agent_sponsored")
    assert entry["details"]["manifest_sha256"] == facts["sha256"]
    assert entry["details"]["replaced"] is True
    assert _entries(store, "agent_sponsor_refused") == []
    kept = list((store / "agents" / "superseded").iterdir())
    assert [p.name.endswith(f".{manifest_sha256(first)}.json") for p in kept] == [True]


@pytest.mark.parametrize("fails", ["superseded", "replace"])
def test_a_replacement_stopped_before_it_is_in_place_keeps_the_earlier_one(
    site, tmp_path, capsys, monkeypatch, fails
):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = manifest_path(store, "CEO").read_bytes()
    synced, calls = agents_cli._sync_directory, []

    def sync(folder):
        calls.append(Path(folder).name)
        if fails == "superseded" and Path(folder).name == "superseded":
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        synced(folder)

    monkeypatch.setattr(agents_cli, "_sync_directory", sync)
    if fails == "replace":

        def replace(src, dst):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

        monkeypatch.setattr(agents_cli.os, "replace", replace)
    assert _sponsor(tmp_path, env, "--replace", *V2) == 1
    # superseded/ is synced once for the copy and once after it is taken away.
    assert calls[-2:] == ["superseded", "superseded"]
    assert "could not be taken away" not in capsys.readouterr().err
    assert manifest_path(store, "CEO").read_bytes() == first
    # The earlier manifest still checks: it is not counted replaced.
    assert check_agent(store, "CEO")["permissions"]["tools"] == ["search"]
    assert list((store / "agents" / "superseded").iterdir()) == []
    [entry] = _entries(store, "agent_sponsor_refused")
    assert entry["details"] == {"reason": "error"}
    assert len(_entries(store, "agent_sponsored")) == 1
    assert _left_over(store) == []


@pytest.mark.parametrize("unlink", ["raises", "reverts"])
def test_a_superseded_copy_that_cannot_be_taken_away_is_said(
    site, tmp_path, capsys, monkeypatch, unlink
):
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = manifest_path(store, "CEO").read_bytes()
    kept = store / "agents" / "superseded"
    removes = os.unlink

    def unlinking(path, *args, **kwargs):
        if Path(path).parent == kept:
            if unlink == "raises":
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            return None  # the removal does not last
        return removes(path, *args, **kwargs)

    def replace(src, dst):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(agents_cli.os, "unlink", unlinking)
    monkeypatch.setattr(agents_cli.os, "replace", replace)
    assert _sponsor(tmp_path, env, "--replace", *V2) == 1
    monkeypatch.undo()
    err = capsys.readouterr().err
    assert "the copy of it kept under agents/superseded/ could not be taken away" in err
    assert "run `agents check CEO`" in err
    assert "`agents sponsor CEO --replace`" in err and str(store) not in err
    assert manifest_path(store, "CEO").read_bytes() == first
    assert len(list(kept.iterdir())) == 1
    assert _reason(store) == "superseded"
    [entry] = _entries(store, "agent_sponsor_refused")
    assert entry["details"] == {"reason": "error"}
    assert len(_entries(store, "agent_sponsored")) == 1
    assert _left_over(store) == []


def test_an_interrupt_once_the_new_manifest_is_in_place_keeps_the_copy(
    site, tmp_path, monkeypatch
):
    # The new manifest is in place: the earlier one stays counted replaced.
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = _manifest(store)
    replaces = os.replace

    def replace_then_interrupt(src, dst):
        replaces(src, dst)
        raise KeyboardInterrupt

    monkeypatch.setattr(agents_cli.os, "replace", replace_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        _sponsor(tmp_path, env, "--replace", *V2)
    monkeypatch.undo()
    assert check_agent(store, "CEO")["version"] == 2
    [copy_kept] = (store / "agents" / "superseded").iterdir()
    assert copy_kept.name.endswith(f".{manifest_sha256(first)}.json")
    assert _left_over(store) == []


def test_an_unsynced_filing_whose_entry_cannot_be_written_says_both(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    _sync_fails_once_placed(monkeypatch, store)
    appends = agents_cli.append_audit

    def append(log, action, *args, **kwargs):
        if action == "agent_sponsored":
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return appends(log, action, *args, **kwargs)

    monkeypatch.setattr(agents_cli, "append_audit", append)
    assert _sponsor(tmp_path, env, *V2) == 3
    err = capsys.readouterr().err
    assert "the audit entry could not be written" in err
    assert "could not be synced to disk either" in err
    assert check_agent(store, "CEO")["version"] == 2


def test_an_entry_that_cannot_be_written_alone_exits_1(
    site, tmp_path, capsys, monkeypatch
):
    _store, env = site
    appends = agents_cli.append_audit

    def append(log, action, *args, **kwargs):
        if action == "agent_sponsored":
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        return appends(log, action, *args, **kwargs)

    monkeypatch.setattr(agents_cli, "append_audit", append)
    assert _sponsor(tmp_path, env, *V2) == 1
    err = capsys.readouterr().err
    assert "the audit entry could not be written" in err and "synced" not in err


def test_a_replacement_keeps_a_superseded_copy_it_did_not_make(
    site, tmp_path, monkeypatch
):
    # A copy already kept under the same name is never taken away.
    store, env = site
    assert _sponsor(tmp_path, env, "--tool", "search") == 0
    first = manifest_path(store, "CEO").read_bytes()
    kept = store / "agents" / "superseded"
    kept.mkdir(mode=0o700)
    monkeypatch.setattr(agents_cli, "superseded_name", lambda *a: "CEO.same.json")
    (kept / "CEO.same.json").write_bytes(b"kept before\n")

    def replace(src, dst):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(agents_cli.os, "replace", replace)
    assert _sponsor(tmp_path, env, "--replace", *V2) == 1
    assert (kept / "CEO.same.json").read_bytes() == b"kept before\n"
    assert manifest_path(store, "CEO").read_bytes() == first


# -- a check that meets an error ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raised", "reason"),
    [(PermissionError(errno.EACCES, "Permission denied", "/secret/agents"),
      "unreadable"),
     (RuntimeError("/secret/agents"), "error")],
)  # fmt: skip
def test_an_error_while_checking_refuses_a_grant_with_no_path(
    site, tmp_path, monkeypatch, caplog, raised, reason
):
    from core.kernel.data_plane import agent_manifest

    store, env = site
    assert _sponsor(tmp_path, env, *V2) == 0
    # A folder of kept copies that is there: one plainly not there is no
    # replacement and is not listed.
    (store / "agents" / "superseded").mkdir(exist_ok=True)

    real = agent_manifest.os.listdir

    def listdir(path):
        # The folder of kept copies alone: before Python 3.13, Path.iterdir
        # lists through os.listdir too, and the pinned certificates are read so.
        if Path(path).name == "superseded":
            raise raised
        return real(path)

    monkeypatch.setattr(agent_manifest.os, "listdir", listdir)
    caplog.set_level("WARNING", logger=agent_manifest.logger.name)
    for call in (lambda: model_grant(store, "CEO", "qwen3:32b"),
                 lambda: task_limits(store, "CEO")):  # fmt: skip
        with pytest.raises(ManifestError) as refused:
            call()
        assert refused.value.reason == reason
        assert str(refused.value) == f"the agent has no manifest that checks ({reason})"
        assert refused.value.__cause__ is None
    logged = [r.getMessage() for r in caplog.records]
    if reason == "error":
        assert logged == ["an agent manifest check failed with RuntimeError"] * 2
    else:
        assert logged == []
    assert "/secret" not in caplog.text


@pytest.mark.parametrize("option", ["--days", "--concurrent", "--task-steps"])
def test_an_option_that_is_no_whole_number_says_the_rule(site, capsys, option):
    _, env = site
    with pytest.raises(SystemExit) as stopped:
        agents_cli.cli(["sponsor", "CEO", "--type", "t", option, "007"], env)
    assert stopped.value.code == 2
    assert (
        f"argument {option}: must be a whole number from 1 in the digits 0 to 9, "
        "with no sign, space, underscore or leading zero"
    ) in capsys.readouterr().err


# -- the kernel ----------------------------------------------------------------------------


def _registered(store, kernel):
    entries = kernel.data_plane.get_audit_log(10**6)
    return [e for e in entries if e["action"] == "agent_registered"]


def test_the_kernel_holds_a_version_2_agent_to_its_lists_as_a_version_1_one(
    site, tmp_path
):
    store, env = site
    assert _sponsor(tmp_path, env, "--publish", "alerts", *V2) == 0
    kernel = NSBOSKernel()
    agent_id = kernel.register_agent("CEO", "strategic")
    [entry] = _registered(store, kernel)
    assert entry["details"] == {
        "name": "CEO",
        "type": "strategic",
        "outcome": "created",
        "sponsor": "jdoe",
        "manifest": manifest_sha256(_manifest(store)),
    }
    kernel.publish_event("alerts", {"n": 1}, by=agent_id)
    with pytest.raises(PermissionDeniedError):
        kernel.publish_event("qwen3:32b", {"n": 1}, by=agent_id)
    with pytest.raises(PermissionDeniedError):
        kernel.permit_tool("qwen3:32b", by=agent_id)
    assert kernel.data_plane.verify_audit_integrity()


def test_the_kernel_has_no_method_that_needs_the_models_permission():
    assert "models" not in kernel_mod.KERNEL_POLICY.values()
    assert kernel_mod.KERNEL_POLICY["inference_manager"] == "host"


# -- the page ------------------------------------------------------------------------------


def test_the_page_gives_each_limit_its_range_and_each_option():
    root = Path(__file__).resolve().parent.parent
    text = " ".join((root / "docs" / "AGENT_IDENTITY.md").read_text().split())
    for key, most in LIMITS.items():
        assert f"| `{key}` |" in text, key
        assert f"| 1 to {most} |" in text, key
        assert f"`--{key.replace('_', '-')}`" in text, key
    for word in ("`--model`", "`--model-limit MODEL LIMIT N`", "`permissions.models`",
                 "`limits`", "`no models`", "`model not listed`", "## Models and limits",
                 f"over {MAX_BYTES} bytes", "Before the PIN is asked for",
                 "278 hex digits", "`too large`", "reads the manifest again",
                 "keeps no answer", "exact name", "No `posture` check",
                 "digits 0 to 9", "names no path", "key twice"):  # fmt: skip
        assert word in text, word
