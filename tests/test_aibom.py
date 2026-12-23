"""ns-bos aibom (docs/POSTURE.md): the models the kernel knows with their
SHA-256 where the file can be read, every agent with its manifest and
sponsor, and every tool a manifest names. Read-only, and it asks for no card."""

import hashlib
import json
import os
import stat
import subprocess
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import console_site as console_site_module
import pytest
import trust_pki
from console_site import ConsoleSite
from cryptography.hazmat.primitives import hashes
from pin_login_values import back_login

import core.kernel as kernel_mod
from core.kernel import NSBOSKernel, aibom
from core.kernel.data_plane import SovereignDataPlane, agents_cli, append_audit
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.agent_manifest import canonical, manifest_path
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.inference import InferenceEngine, ModelInfo, ModelRegistry

REPO_ROOT = Path(__file__).resolve().parent.parent
WEIGHTS = b"weights of a model " * 1000
OTHER = b"different weights"


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    for name in (
        "NGARI_KEY_PROVIDER",
        "NGARI_ENCRYPT_STATE",
        "NGARI_OPERATOR_AUTH",
        "NGARI_GATEWAY",
        "NGARI_ENGINE_UID",
        "NGARI_ENGINE_ADDRESS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("OLLAMA_MODELS", str(tmp_path / "ollama"))
    return tmp_path / "data"


def bom(capsys, *args):
    capsys.readouterr()
    code = aibom.cli([*args, "--json"], dict(os.environ))
    return code, json.loads(capsys.readouterr().out)


def tree(root: Path) -> dict:
    found = {}
    for here, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            path = Path(here, name)
            info = path.lstat()
            found[str(path.relative_to(root))] = (
                stat.S_IFMT(info.st_mode),
                stat.S_IMODE(info.st_mode),
                info.st_size,
                info.st_mtime_ns,
                hashlib.sha256(path.read_bytes()).hexdigest()
                if stat.S_ISREG(info.st_mode)
                else None,
            )
    return found


def model(name, engine=InferenceEngine.OLLAMA) -> ModelInfo:
    return ModelInfo(name, engine, 1.5, "7B", 4096, "Q4_K_M", "available", "2026-11-01")


def register(*models):
    """Write the registry as the kernel's own ModelRegistry writes it."""
    registry = ModelRegistry()
    for one in models:
        registry.register_model(one)


def ollama_blob(tmp_path, name="qwen3:32b", content=WEIGHTS, digest=None) -> Path:
    """An Ollama store holding the model name: its manifest, which names the
    weights layer by digest, and the blob."""
    store = tmp_path / "ollama"
    digest = digest or hashlib.sha256(content).hexdigest()
    model_name, _, tag = name.partition(":")
    manifest = store / "manifests" / "registry.ollama.ai" / "library" / model_name / tag
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps(
            {
                "layers": [
                    {"mediaType": "application/vnd.ollama.image.template",
                     "digest": "sha256:" + "0" * 64},
                    {"mediaType": "application/vnd.ollama.image.model",
                     "digest": f"sha256:{digest}"},
                ]
            }
        )
    )  # fmt: skip
    blob = store / "blobs" / f"sha256-{digest}"
    blob.parent.mkdir(parents=True, exist_ok=True)
    blob.write_bytes(content)
    return blob


# -- where models are recorded ------------------------------------------------------------


def test_the_registry_file_is_where_model_registry_keeps_it(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "set"))
    assert aibom.model_registry_file(None, os.environ) == (
        ModelRegistry().registry_file
    )
    assert aibom.model_registry_file(str(tmp_path / "flag"), os.environ) == (
        ModelRegistry(str(tmp_path / "flag")).registry_file
    )
    monkeypatch.delenv("NGARI_DATA_DIR")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert aibom.model_registry_file(None, os.environ) == (
        ModelRegistry().registry_file
    )
    monkeypatch.setenv("NGARI_DATA_DIR", "")
    assert aibom.model_registry_file(None, os.environ) == (
        ModelRegistry().registry_file
    )


def test_a_store_with_no_registry_lists_no_models(data, capsys):
    SovereignDataPlane(str(data / "sovereign"))
    code, found = bom(capsys)
    assert code == 0 and found["complete"] is True
    assert found["models"] == {
        "registry": str(data / "registry.json"),
        "readable": True,
        "error": None,
        "items": [],
        "manifest": {
            "directory": str(data / "sovereign" / "models"),
            "required_by_environment": False,
            "state": "no key pinned",
            "reason": None,
            "signer": None,
            "signed_at": None,
            "entries": [],
        },
    }
    assert not (data / "registry.json").exists()


# -- the hash of a model's file ---------------------------------------------------------------


def test_an_ollama_model_is_listed_with_the_sha256_of_its_weights(
    data, tmp_path, capsys
):
    blob = ollama_blob(tmp_path)
    register(model("qwen3:32b"))
    code, found = bom(capsys)
    [item] = found["models"]["items"]
    assert code == 0
    assert item["sha256"] == hashlib.sha256(WEIGHTS).hexdigest()
    assert item["file"] == str(blob)
    assert item["note"] == ""
    assert item["matches_ollama_manifest"] is True
    assert item["provenance_checked"] is False
    assert (item["name"], item["engine"], item["quantization"]) == (
        "qwen3:32b",
        "ollama",
        "Q4_K_M",
    )


def test_a_model_without_a_tag_is_latest(data, tmp_path, capsys):
    ollama_blob(tmp_path, "mistral:latest")
    register(model("mistral"))
    _, found = bom(capsys)
    assert found["models"]["items"][0]["sha256"] == hashlib.sha256(WEIGHTS).hexdigest()


def test_a_namespaced_model_is_found_under_its_namespace(data, tmp_path, capsys):
    store = tmp_path / "ollama"
    ollama_blob(tmp_path, "x:y")
    manifest = store / "manifests/registry.ollama.ai/library/x/y"
    target = store / "manifests/registry.ollama.ai/acme/tuned/v2"
    target.parent.mkdir(parents=True)
    target.write_bytes(manifest.read_bytes())
    register(model("acme/tuned:v2"))
    _, found = bom(capsys)
    assert found["models"]["items"][0]["sha256"] == hashlib.sha256(WEIGHTS).hexdigest()


def test_a_blob_that_is_not_what_the_manifest_names_is_reported(data, tmp_path, capsys):
    claimed = hashlib.sha256(OTHER).hexdigest()
    ollama_blob(tmp_path, content=WEIGHTS, digest=claimed)
    register(model("qwen3:32b"))
    _, found = bom(capsys)
    [item] = found["models"]["items"]
    assert item["sha256"] == hashlib.sha256(WEIGHTS).hexdigest()
    assert item["note"] == "differs from the digest in Ollama's manifest"
    assert item["matches_ollama_manifest"] is False
    assert item["provenance_checked"] is False
    capsys.readouterr()
    aibom.cli([], dict(os.environ))
    lines = capsys.readouterr().out.splitlines()
    assert lines[1] == (
        f"  qwen3:32b  ollama  sha256 {item['sha256']}  DOES NOT MATCH Ollama's "
        "manifest  no signed manifest  (differs from the digest in Ollama's manifest)"
    )


def test_a_model_that_is_not_hashed_matches_nothing(data, tmp_path, capsys):
    blob = ollama_blob(tmp_path)
    blob.unlink()
    register(model("qwen3:32b"), model("absent:1b"), model("x", InferenceEngine.VLLM))
    _, found = bom(capsys)
    for item in found["models"]["items"]:
        assert item["sha256"] == "not readable"
        assert item["matches_ollama_manifest"] is None
        assert item["provenance_checked"] is False


def _manifest_file(tmp_path) -> Path:
    return tmp_path / "ollama/manifests/registry.ollama.ai/library/qwen3/32b"


def test_an_ollama_manifest_that_is_a_link_is_not_followed(data, tmp_path, capsys):
    ollama_blob(tmp_path)
    manifest = _manifest_file(tmp_path)
    real = tmp_path / "elsewhere.json"
    manifest.rename(real)
    manifest.symlink_to(real)
    register(model("qwen3:32b"))
    _, found = bom(capsys)
    [item] = found["models"]["items"]
    assert (item["sha256"], item["file"]) == ("not readable", None)
    assert item["note"] == (
        f"{manifest} is not read (a symbolic link, which is not followed)"
    )


def test_an_ollama_manifest_that_is_a_pipe_is_not_waited_on(data, tmp_path, capsys):
    ollama_blob(tmp_path)
    manifest = _manifest_file(tmp_path)
    manifest.unlink()
    os.mkfifo(manifest)
    register(model("qwen3:32b"))
    _, found = bom(capsys)
    [item] = found["models"]["items"]
    assert (item["sha256"], item["file"]) == ("not readable", None)
    assert item["note"] == f"{manifest} is not read (not a regular file)"


def test_an_ollama_manifest_over_the_size_limit_is_not_parsed(data, tmp_path, capsys):
    ollama_blob(tmp_path)
    manifest = _manifest_file(tmp_path)
    held = json.loads(manifest.read_text())
    register(model("qwen3:32b"))
    # One byte under the limit with padding is read; over it is not.
    for size, readable in (
        (aibom.MANIFEST_MAX_BYTES, True),
        (aibom.MANIFEST_MAX_BYTES + 1, False),
    ):
        bare = len(json.dumps({**held, "pad": ""}))
        manifest.write_text(json.dumps({**held, "pad": "x" * (size - bare)}))
        assert manifest.stat().st_size == size
        _, found = bom(capsys)
        [item] = found["models"]["items"]
        assert (item["sha256"] != "not readable") is readable
        if not readable:
            assert item["note"] == f"{manifest} is over 1048576 bytes"


@pytest.mark.parametrize(
    ("name", "engine", "note"),
    [
        ("absent:1b", InferenceEngine.OLLAMA, "no Ollama manifest at "),
        ("../../etc/passwd", InferenceEngine.OLLAMA, "the name is not an Ollama model name"),
        ("a/b/c/d:1", InferenceEngine.OLLAMA, "the name is not an Ollama model name"),
        ("m:", InferenceEngine.OLLAMA, "the name is not an Ollama model name"),
        ("m:../x", InferenceEngine.OLLAMA, "the name is not an Ollama model name"),
        ("local.gguf", InferenceEngine.LLAMA_CPP,
         "the registry records no file for the llama_cpp engine"),
        ("served", InferenceEngine.VLLM, "the registry records no file for the vllm engine"),
    ],
)  # fmt: skip
def test_a_model_whose_file_is_not_known_is_not_readable(
    data, tmp_path, capsys, name, engine, note
):
    ollama_blob(tmp_path)  # a store with another model in it
    register(model(name, engine))
    _, found = bom(capsys)
    [item] = found["models"]["items"]
    assert item["sha256"] == "not readable" and item["file"] is None
    assert item["note"].startswith(note)


def test_a_manifest_blob_that_is_missing_is_not_readable(data, tmp_path, capsys):
    ollama_blob(tmp_path).unlink()
    register(model("qwen3:32b"))
    _, found = bom(capsys)
    [item] = found["models"]["items"]
    assert item["sha256"] == "not readable"
    assert item["file"].endswith(hashlib.sha256(WEIGHTS).hexdigest())
    assert "No such file" in item["note"]


def test_a_blob_that_is_a_link_or_a_directory_is_not_readable(data, tmp_path, capsys):
    blob = ollama_blob(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(WEIGHTS)
    blob.unlink()
    blob.symlink_to(elsewhere)
    register(model("qwen3:32b"))
    assert bom(capsys)[1]["models"]["items"][0]["sha256"] == "not readable"
    blob.unlink()
    blob.mkdir()
    assert bom(capsys)[1]["models"]["items"][0]["sha256"] == "not readable"


@pytest.mark.parametrize(
    "manifest",
    [
        "not json",
        "[]",
        '{"layers": 7}',
        '{"layers": []}',
        '{"layers": [{"mediaType": "application/vnd.ollama.image.model"}]}',
        json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model",
                                "digest": "sha256:" + "ab" * 32}] * 2}),
        json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model",
                                "digest": "sha256:../../x"}]}),
    ],
)  # fmt: skip
def test_a_manifest_that_names_no_single_weights_layer_gives_no_hash(
    data, tmp_path, capsys, manifest
):
    path = tmp_path / "ollama" / "manifests/registry.ollama.ai/library/m/1"
    path.parent.mkdir(parents=True)
    path.write_text(manifest)
    register(model("m:1"))
    _, found = bom(capsys)
    [item] = found["models"]["items"]
    assert item["sha256"] == "not readable" and item["file"] is None
    assert (
        "Ollama manifest" in item["note"] or "names no single weights" in item["note"]
    )


def test_the_ollama_store_is_found_under_the_home_directory_by_default(
    data, tmp_path, capsys, monkeypatch
):
    monkeypatch.delenv("OLLAMA_MODELS")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home" / ".ollama").mkdir(parents=True)
    ollama_blob(tmp_path)  # writes under tmp_path/ollama
    (tmp_path / "ollama").rename(tmp_path / "home" / ".ollama" / "models")
    register(model("qwen3:32b"))
    _, found = bom(capsys)
    assert found["models"]["items"][0]["sha256"] == hashlib.sha256(WEIGHTS).hexdigest()


def test_a_registry_that_cannot_be_loaded_is_reported_and_left_in_place(data, capsys):
    data.mkdir(parents=True, exist_ok=True)
    (data / "registry.json").write_text("{nope")
    before = tree(data)
    code, found = bom(capsys)
    assert code == 1 and found["complete"] is False
    assert found["models"]["readable"] is False
    assert found["models"]["error"].endswith("registry.json is not JSON")
    assert found["agents"]["readable"] is True
    assert tree(data) == before


@pytest.mark.parametrize(
    "content",
    [
        "[]",
        '{"a": 5}',
        '{"a": {"name": "a"}}',
        json.dumps({"a": {**asdict(model("a")), "engine": "nope"}}),
    ],
)
def test_a_registry_the_kernel_would_set_aside_is_not_listed(data, capsys, content):
    data.mkdir(parents=True, exist_ok=True)
    (data / "registry.json").write_text(content)
    code, found = bom(capsys)
    assert code == 1
    assert found["models"]["error"].endswith("does not hold model entries")


# -- agents and tools ----------------------------------------------------------------------------


def _sponsored(tmp_path, soft_card, monkeypatch, tools, more=()):
    """CEO sponsored with tools, and with more options of `agents sponsor`;
    CRO registered with no manifest."""
    data = tmp_path / "data"
    store = data / "sovereign"
    monkeypatch.setenv("NGARI_DATA_DIR", str(data))
    SovereignDataPlane(str(store))
    cert = soft_card.issue()
    ops = store / "operators"
    ops.mkdir()
    (ops / "jdoe.pem").write_bytes(soft_card.pem())
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    (ops / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fingerprint))
    monkeypatch.setenv("NGARI_PKCS11_MODULE", soft_card.module)
    monkeypatch.setenv("NGARI_PKCS11_TOKEN", soft_card.token)
    pin = tmp_path / "pin"
    pin.write_text(soft_card.pin)
    pin.chmod(0o600)
    extra = [x for tool in tools for x in ("--tool", tool)]
    code = agents_cli.cli(
        [
            "sponsor",
            "CEO",
            "--type",
            "strategic",
            *extra,
            *more,
            "--pin-file",
            str(pin),
        ],
        dict(os.environ),
    )
    assert code == 0
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    kernel.register_agent("CRO", "sales")
    monkeypatch.delenv("NGARI_PKCS11_MODULE")
    monkeypatch.delenv("NGARI_PKCS11_TOKEN")
    return data, fingerprint


def test_each_agent_is_listed_with_its_manifest_and_sponsor(
    tmp_path, soft_card, capsys, monkeypatch
):
    _, fingerprint = _sponsored(tmp_path, soft_card, monkeypatch, ["search", "mail"])
    code, found = bom(capsys)
    ceo, cro = found["agents"]["items"]
    assert code == 0 and found["complete"] is True
    assert (ceo["name"], ceo["registered"], ceo["manifest"]) == ("CEO", True, "checks")
    assert ceo["agent_type"] == "strategic"
    assert ceo["sponsor"] == {
        "user": "jdoe",
        "name": "Jane Doe",
        "fingerprint": fingerprint,
    }
    assert ceo["tools"] == ["mail", "search"]
    assert ceo["detail"].startswith("sponsored by Jane Doe (jdoe) until ")
    assert (ceo["manifest_version"], ceo["models"], ceo["limits"]) == (1, [], None)
    assert ceo["unchecked_claims"] is None
    assert (cro["manifest_version"], cro["models"], cro["limits"]) == (None,) * 3
    assert cro["unchecked_claims"] == {"models": [], "limits": None}
    assert (cro["name"], cro["registered"], cro["manifest"]) == (
        "CRO",
        True,
        "does not check",
    )
    assert cro["sponsor"] is None and cro["tools"] == []
    assert cro["detail"].startswith("missing: no manifest at ")


def test_a_tool_is_listed_with_the_agents_that_name_it(
    tmp_path, soft_card, capsys, monkeypatch
):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search", "mail"])
    path = manifest_path(data / "sovereign", "CEO")
    other = canonical(json.loads(path.read_text())) + b"\n"
    # A second manifest, filed under another name, naming a tool of its own.
    stray = json.loads(other)
    stray["agent"] = "Scout"
    stray["permissions"]["tools"] = ["search", "shell"]
    manifest_path(data / "sovereign", "Scout").write_bytes(canonical(stray) + b"\n")
    _, found = bom(capsys)
    assert [a["name"] for a in found["agents"]["items"]] == ["CEO", "CRO", "Scout"]
    scout = found["agents"]["items"][2]
    assert scout["registered"] is False and scout["manifest"] == "does not check"
    assert scout["tools"] == ["search", "shell"]
    assert found["tools"] == [
        {"name": "mail", "agents": ["CEO"], "agents_whose_manifest_checks": ["CEO"]},
        {"name": "search", "agents": ["CEO", "Scout"],
         "agents_whose_manifest_checks": ["CEO"]},
        {"name": "shell", "agents": ["Scout"], "agents_whose_manifest_checks": []},
    ]  # fmt: skip


def test_a_manifest_that_does_not_check_still_names_its_sponsor_and_tools(
    tmp_path, soft_card, capsys, monkeypatch
):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"])
    path = manifest_path(data / "sovereign", "CEO")
    manifest = json.loads(path.read_text())
    manifest["permissions"]["tools"].append("shell")
    path.write_bytes(canonical(manifest) + b"\n")
    code, found = bom(capsys)
    ceo = found["agents"]["items"][0]
    assert code == 0  # an inventory reports it, and is still complete
    assert ceo["manifest"] == "does not check"
    assert ceo["tools"] == ["search", "shell"]
    assert ceo["sponsor"]["user"] == "jdoe"


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", '{"sponsor": 5, "permissions": 5, "agent_type": 5}',
     '{"sponsor": {"user": 1}, "permissions": {"tools": "x"}}',
     '{"permissions": {"tools": [1, "ok", null]}}'],
)  # fmt: skip
def test_a_filed_manifest_of_any_shape_gives_only_strings(data, capsys, content):
    store = data / "sovereign"
    SovereignDataPlane(str(store))
    (store / "agents").mkdir(exist_ok=True)
    (store / "agents" / "Odd.json").write_text(content)
    code, found = bom(capsys)
    [odd] = found["agents"]["items"]
    assert code == 0 and odd["manifest"] == "does not check"
    assert odd["agent_type"] is None
    assert odd["sponsor"] in (None, {})
    assert odd["tools"] in ([], ["ok"])
    assert (odd["manifest_version"], odd["models"], odd["limits"]) == (None,) * 3
    assert odd["unchecked_claims"] == {"models": [], "limits": None}


MODEL_OPTIONS = ["--model", "qwen3:32b", "--model", "llama3.1:8b", "--concurrent", "2",
                 "--tokens-per-day", "5000",
                 "--model-limit", "qwen3:32b", "max_tokens", "512"]  # fmt: skip
MODEL_LIMITS = {
    "tokens_per_day": 5000,
    "concurrent": 2,
    "models": {"qwen3:32b": {"max_tokens": 512}},
}


def test_an_agent_is_listed_with_the_models_and_limits_of_its_manifest(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    code, found = bom(capsys)
    ceo = found["agents"]["items"][0]
    assert code == 0 and ceo["manifest"] == "checks"
    assert ceo["manifest_version"] == 2
    assert ceo["models"] == ["llama3.1:8b", "qwen3:32b"]
    assert ceo["limits"] == MODEL_LIMITS
    assert ceo["unchecked_claims"] is None
    assert ceo["detail"].endswith(
        "; models: qwen3:32b, llama3.1:8b; limits: tokens_per_day 5000, concurrent 2; "
        "limits for qwen3:32b: max_tokens 512"
    )
    assert aibom.cli([], dict(os.environ)) == 0
    lines = capsys.readouterr().out.splitlines()
    at = lines.index("  CEO  registered  manifest checks  sponsor Jane Doe (jdoe)")
    assert lines[at + 1 : at + 5] == [
        "    models: llama3.1:8b, qwen3:32b",
        "    limits: tokens_per_day 5000, concurrent 2",
        "    limits for qwen3:32b: max_tokens 512",
        "  CRO  registered  manifest does not check  sponsor none",
    ]
    assert lines[at + 6] == "tools"  # an agent with no manifest has no models line


def test_the_models_and_limits_of_a_manifest_that_does_not_check_are_unverified(
    tmp_path, soft_card, capsys, monkeypatch
):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    path = manifest_path(data / "sovereign", "CEO")
    manifest = json.loads(path.read_text())
    manifest["limits"]["tokens_per_day"] = 10**9
    manifest["permissions"]["models"].append("phi4")
    path.write_bytes(canonical(manifest) + b"\n")
    _, found = bom(capsys)
    ceo = found["agents"]["items"][0]
    assert ceo["manifest"] == "does not check"
    assert ceo["detail"].startswith("signature: ")
    assert (ceo["models"], ceo["limits"]) == (None, None)
    assert ceo["unchecked_claims"] == {
        "models": ["llama3.1:8b", "phi4", "qwen3:32b"],
        "limits": {**MODEL_LIMITS, "tokens_per_day": 10**9},
    }
    aibom.cli([], dict(os.environ))
    lines = capsys.readouterr().out.splitlines()
    at = lines.index(
        "  CEO  registered  manifest does not check  sponsor Jane Doe (jdoe)"
    )
    assert lines[at + 1].startswith("    signature: ")
    unverified = "    unverified (the manifest does not check): "
    assert lines[at + 2 : at + 5] == [
        f"{unverified}models: llama3.1:8b, phi4, qwen3:32b",
        f"{unverified}limits: tokens_per_day 1000000000, concurrent 2",
        f"{unverified}limits for qwen3:32b: max_tokens 512",
    ]


def test_an_agent_is_listed_with_the_task_limits_of_its_manifest(
    tmp_path, soft_card, capsys, monkeypatch
):
    more = ["--task-steps", "40", "--repeat-calls", "2", "--tool-errors", "5"]
    _sponsored(tmp_path, soft_card, monkeypatch, ["search"], more)
    _, found = bom(capsys)
    ceo = found["agents"]["items"][0]
    limits = {"task_steps": 40, "repeat_calls": 2, "tool_errors": 5}
    assert (ceo["manifest"], ceo["limits"]) == ("checks", limits)
    line = "limits: task_steps 40, repeat_calls 2, tool_errors 5"
    assert ceo["detail"].endswith(f"; models: none; {line}")  # the posture line
    assert aibom.cli([], dict(os.environ)) == 0
    assert f"    {line}" in capsys.readouterr().out.splitlines()


def test_the_models_and_limits_shown_are_those_of_the_manifest_that_checked(
    tmp_path, soft_card, capsys, monkeypatch
):
    # The file is replaced once the check has read it: what the inventory
    # gives as checked is what the check read, not the file read after it.
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    path = manifest_path(data / "sovereign", "CEO")
    checked = aibom.manifest_check

    def check_then_replace(store, agent):
        found = checked(store, agent)
        if agent == "CEO":
            path.write_text(
                json.dumps({"version": 3, "agent_type": "other",
                            "permissions": {"models": ["phi4"], "tools": ["shell"]},
                            "sponsor": {"user": "mallory", "name": "M",
                                        "fingerprint": "0" * 64},
                            "limits": {"concurrent": 256}})
            )  # fmt: skip
        return found

    monkeypatch.setattr(aibom, "manifest_check", check_then_replace)
    _, found = bom(capsys)
    ceo = found["agents"]["items"][0]
    assert ceo["manifest"] == "checks" and ceo["manifest_version"] == 2
    assert ceo["models"] == ["llama3.1:8b", "qwen3:32b"]
    assert (ceo["limits"], ceo["unchecked_claims"]) == (MODEL_LIMITS, None)
    assert (ceo["agent_type"], ceo["tools"]) == ("strategic", ["search"])
    fp = ceo["sponsor"]["fingerprint"]
    assert ceo["sponsor"] == {"user": "jdoe", "name": "Jane Doe", "fingerprint": fp}
    assert len(fp) == 64 and fp != "0" * 64
    assert found["tools"][0]["name"] == "search"


@pytest.mark.parametrize(
    ("content", "version", "models", "said"),
    [
        ({"version": 2, "permissions": {"models": [1, "ok", "two words", None, ["x"],
                                                   "a\x1b[2J", "ok"]},
          "limits": {"tokens_per_day": -1}}, 2, ["ok"], "limits: not valid"),
        ({"version": 2, "permissions": {"models": "x"},
          "limits": {"models": {"zz": {"concurrent": 1}}}}, 2, [], "limits: not valid"),
        ({"version": 2, "permissions": {"models": ["a"]}}, 2, ["a"], "limits: not valid"),
        ({"version": 2, "permissions": 5, "limits": {"budget": 1}}, 2, [],
         "limits: not valid"),
        ({"version": 2, "limits": {}}, 2, [], "limits: none set"),
        ({"version": 1, "permissions": {"models": ["a"]}, "limits": {"concurrent": 0}},
         1, ["a"], "models: none (a version 1 manifest names no model)"),
        ({"version": 3, "limits": []}, None, [], None),
        ({"version": True, "limits": "x"}, None, [], None),
        ({"version": "2", "limits": 5}, None, [], None),
        ({"version": 2.0, "limits": None}, None, [], None),
    ],
)  # fmt: skip
def test_models_and_limits_out_of_shape_are_not_given(
    data, capsys, content, version, models, said
):
    store = data / "sovereign"
    SovereignDataPlane(str(store))
    (store / "agents").mkdir(exist_ok=True)
    (store / "agents" / "Odd.json").write_text(json.dumps(content))
    code, found = bom(capsys)
    [odd] = found["agents"]["items"]
    assert code == 0 and odd["manifest"] == "does not check"
    assert (odd["manifest_version"], odd["models"], odd["limits"]) == (
        version, None, None,
    )  # fmt: skip
    assert odd["unchecked_claims"] == {
        "models": models,
        "limits": {} if said == "limits: none set" else None,
    }
    assert aibom.cli([], dict(os.environ)) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    lines = out.splitlines()
    after = lines[lines.index("tools") - 1]
    if said is None:
        assert after.startswith("    malformed: ")
    else:
        assert after == f"    unverified (the manifest does not check): {said}"


def test_a_suspended_agent_is_listed(data, capsys):
    store = data / "sovereign"
    SovereignDataPlane(str(store))
    (store / "agents" / "suspended").mkdir(parents=True)
    (store / "agents" / "suspended" / "CEO.json").write_text("{}")
    _, found = bom(capsys)
    [ceo] = found["agents"]["items"]
    assert ceo["name"] == "CEO" and ceo["detail"].startswith("suspended: ")


def test_an_encrypted_registry_that_cannot_be_opened_makes_the_list_incomplete(
    tmp_path, soft_card, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"])
    (data / "sovereign" / "keys" / "master.key").unlink()
    code, found = bom(capsys)
    assert code == 1 and found["complete"] is False
    assert found["agents"]["readable"] is False
    assert "registry is encrypted" in found["agents"]["error"]
    # The manifest filed under CEO is still listed.
    assert [a["name"] for a in found["agents"]["items"]] == ["CEO"]
    assert found["agents"]["items"][0]["registered"] is False


# -- the text -------------------------------------------------------------------------------------


def test_the_text_lists_models_agents_and_tools(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch, ["search"])
    ollama_blob(tmp_path)
    register(model("qwen3:32b"), model("local.gguf", InferenceEngine.LLAMA_CPP))
    monkeypatch.setenv("OLLAMA_MODELS", str(tmp_path / "ollama"))
    capsys.readouterr()
    assert aibom.cli([], dict(os.environ)) == 0
    lines = capsys.readouterr().out.splitlines()
    digest = hashlib.sha256(WEIGHTS).hexdigest()
    assert lines[0].startswith("models (registry ")
    assert (
        f"  qwen3:32b  ollama  sha256 {digest}  matches Ollama's manifest"
        "  no signed manifest" in lines
    )
    assert lines[3] == (
        "  a sha256 identifies the file that was read; it is not compared to any "
        "vendor digest"
    )
    assert any(
        line.startswith(
            "  local.gguf  llama_cpp  sha256 not readable  no signed manifest  (the registry"
        )
        for line in lines
    )
    assert "  CEO  registered  manifest checks  sponsor Jane Doe (jdoe)" in lines
    at = lines.index("  CRO  registered  manifest does not check  sponsor none")
    assert lines[at + 1].startswith("    missing: no manifest at ")
    assert lines[at - 2].startswith("  CEO  registered  manifest checks")
    assert lines[at - 1] == "    models: none (a version 1 manifest names no model)"
    assert lines[at + 2] == "tools"
    assert lines[at + 3] == "  search  named by CEO"
    assert lines[at + 4] == "gateway"


def test_an_empty_store_says_so(data, capsys):
    SovereignDataPlane(str(data / "sovereign"))
    capsys.readouterr()
    assert aibom.cli([], dict(os.environ)) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1:] == [
        "  none recorded",
        f"signed model manifest ({data / 'sovereign' / 'models'})",
        "  no signing key is pinned: no model is checked against a manifest",
        "agents",
        "  none",
        "tools",
        "  none named",
        "gateway",
        f"  off  version {kernel_mod.VERSION}",
        "  engine ollama at 127.0.0.1:11434",
        "  users that may own the engine's port: unset (the kernel's own user and root)",
        "  meter: tokens and requests for each UTC day, rate window 60 seconds",
        "  no agent has a version 2 manifest that checks",
        "console",
        "  off  settings version 0  bind 127.0.0.1 port 9443",
        "  test login off",
        "  no console process has said hello",
        f"  absent (no value is held): {', '.join(REPORTED)}",
    ]


def test_a_name_that_moves_the_cursor_is_shown_escaped(data, capsys):
    data.mkdir(parents=True, exist_ok=True)
    name = "m\nforged  sha256 " + "0" * 64 + "\x1b[2J"
    (data / "registry.json").write_text(
        json.dumps({"k": {"name": name, "engine": "vllm", "size_gb": 1, "parameters": "",
                          "context_length": 1, "quantization": "", "status": "available"}})
    )  # fmt: skip
    capsys.readouterr()
    aibom.cli([], dict(os.environ))
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert len(out.splitlines()) == 20


def test_an_engine_that_is_not_a_string_is_shown_as_json(data, capsys):
    data.mkdir(parents=True, exist_ok=True)
    (data / "registry.json").write_text(
        json.dumps({"k": {"name": "m", "engine": ["a\nb"], "size_gb": 1, "parameters": "",
                          "context_length": 1, "quantization": "", "status": "available"}})
    )  # fmt: skip
    capsys.readouterr()
    aibom.cli([], dict(os.environ))
    lines = capsys.readouterr().out.splitlines()
    assert lines[1].startswith('  m  ["a\\nb"]  sha256 not readable')


# -- read only ------------------------------------------------------------------------------------


def test_aibom_changes_nothing_on_disk_and_writes_no_audit_entry(
    tmp_path, soft_card, capsys, monkeypatch
):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"])
    ollama_blob(tmp_path)
    register(model("qwen3:32b"))
    before = tree(tmp_path)
    log = (data / "sovereign" / "audit" / "sovereign_audit.log").read_bytes()
    monkeypatch.setenv("OLLAMA_MODELS", str(tmp_path / "ollama"))
    for args in ([], ["--json"]):
        capsys.readouterr()
        assert aibom.cli(args, dict(os.environ)) == 0
    assert tree(tmp_path) == before
    assert (data / "sovereign" / "audit" / "sovereign_audit.log").read_bytes() == log


def test_aibom_asks_for_no_card(data, capsys, monkeypatch):
    SovereignDataPlane(str(data / "sovereign"))
    monkeypatch.setenv("NGARI_OPERATOR_AUTH", "card")
    monkeypatch.setenv("NGARI_PKCS11_MODULE", "/nonexistent/module.so")
    capsys.readouterr()
    assert aibom.cli([], dict(os.environ)) == 0
    assert capsys.readouterr().err == ""


def test_aibom_makes_nothing_in_a_directory_that_has_no_store(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    code, found = bom(capsys, "--data-dir", str(empty))
    assert code == 0 and found["agents"]["items"] == []
    assert list(empty.iterdir()) == []


# -- the command ----------------------------------------------------------------------------------


def test_main_runs_aibom(data, capsys):
    SovereignDataPlane(str(data / "sovereign"))
    capsys.readouterr()
    with pytest.raises(SystemExit) as stop:
        kernel_mod.main(["aibom", "--json"])
    assert stop.value.code == 0
    assert set(json.loads(capsys.readouterr().out)) == {
        "data_directory", "generated_at", "complete", "models", "agents", "tools",
        "gateway", "console",
    }  # fmt: skip


def test_python_dash_m_runs_aibom(data):
    SovereignDataPlane(str(data / "sovereign"))
    done = subprocess.run(
        [sys.executable, "-m", "core.kernel", "aibom"],
        cwd=REPO_ROOT,
        env={**os.environ, "NGARI_DATA_DIR": str(data)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0 and done.stderr == ""
    assert done.stdout.splitlines()[0].startswith("models (registry ")


def test_usage_names_the_command_and_its_page():
    assert "  aibom   models with their SHA-256" in kernel_mod.USAGE
    assert "(docs/POSTURE.md)" in kernel_mod.USAGE.split("aibom", 2)[2]


def test_the_page_gives_the_words_that_begin_an_unverified_line():
    text = " ".join((REPO_ROOT / "docs" / "POSTURE.md").read_text().split())
    assert f"`{aibom.UNVERIFIED.strip()}`" in text


def test_the_page_names_every_option_and_field():
    text = (REPO_ROOT / "docs" / "POSTURE.md").read_text()
    for word in ("aibom", "--data-dir", "--json", "`sha256`", "`file`", "`note`",
                 "not readable", "agents_whose_manifest_checks", "`complete`",
                 "`matches_ollama_manifest`", "`provenance_checked`",
                 "`manifest_version`", "`models`", "`limits`", "`unchecked_claims`",
                 "`unchecked_claims` is null",
                 "`unverified (the manifest does not check):`"):  # fmt: skip
        assert word in text, word


def test_a_blob_that_is_a_pipe_is_not_hashed_as_empty(data, tmp_path, capsys):
    blob = ollama_blob(tmp_path)
    blob.unlink()
    os.mkfifo(blob)
    register(model("qwen3:32b"))
    _, found = bom(capsys)
    assert found["models"]["items"][0]["sha256"] == "not readable"
    assert found["models"]["items"][0]["note"].endswith("not a regular file")


def test_a_model_name_with_a_host_is_found_under_that_host(data, tmp_path, capsys):
    store = tmp_path / "ollama"
    ollama_blob(tmp_path, "x:y")
    manifest = store / "manifests/registry.ollama.ai/library/x/y"
    target = store / "manifests/models.example.org/acme/tuned/v1"
    target.parent.mkdir(parents=True)
    target.write_bytes(manifest.read_bytes())
    register(model("models.example.org/acme/tuned:v1"))
    _, found = bom(capsys)
    assert found["models"]["items"][0]["sha256"] == hashlib.sha256(WEIGHTS).hexdigest()


def test_a_name_cannot_lead_out_of_the_manifests_directory(data, tmp_path, capsys):
    store = tmp_path / "ollama"
    ollama_blob(tmp_path, "x:y")
    outside = store / "acme" / "m" / "1"
    outside.parent.mkdir(parents=True)
    outside.write_bytes(
        (store / "manifests/registry.ollama.ai/library/x/y").read_bytes()
    )
    register(model("../acme/m:1"))
    _, found = bom(capsys)
    assert found["models"]["items"][0]["sha256"] == "not readable"
    assert found["models"]["items"][0]["note"] == "the name is not an Ollama model name"


def test_the_text_says_which_source_could_not_be_read(
    tmp_path, soft_card, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, [])
    (data / "registry.json").write_text("{nope")
    (data / "sovereign" / "keys" / "master.key").unlink()
    capsys.readouterr()
    assert aibom.cli([], dict(os.environ)) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[1].startswith("  NOT READ: ") and lines[1].endswith("is not JSON")
    assert any(line.startswith("  registered agents NOT READ: ") for line in lines)


def test_a_registered_name_that_is_no_agent_name_reads_no_file(data, tmp_path, capsys):
    """A registry entry whose name leads out of the manifests directory: the
    file it points at is a manifest in every way but its place."""
    outside = tmp_path / "outside.json"
    outside.write_text(
        json.dumps(
            {
                "agent_type": "planted",
                "sponsor": {
                    "user": "other",
                    "name": "Another Person",
                    "fingerprint": "ab",
                },
                "permissions": {"tools": ["shell"]},
            }
        )
    )
    name = os.path.relpath(
        outside.with_suffix(""), manifest_path(data / "sovereign", "x").parent
    )
    manifest_path(data / "sovereign", "x").parent.mkdir(parents=True)
    assert manifest_path(data / "sovereign", name).read_bytes() == outside.read_bytes()
    registry = data / "agents" / "registry" / "registry.json"
    registry.parent.mkdir(parents=True)
    registry.write_text(json.dumps({"1": {"config": {"name": name}}}))
    code, found = bom(capsys)
    [agent] = found["agents"]["items"]
    assert agent["name"] == name and agent["manifest"] == "does not check"
    assert (agent["agent_type"], agent["sponsor"], agent["tools"]) == (None, None, [])
    assert found["tools"] == []
    assert code == 0


def _registry(data) -> Path:
    data.mkdir(parents=True, exist_ok=True)
    return data / "registry.json"


def _not_listed(capsys):
    code, found = bom(capsys)
    assert code == 1 and found["complete"] is False
    assert found["models"]["readable"] is False and found["models"]["items"] == []
    return found["models"]["error"]


def test_a_model_registry_that_is_a_pipe_is_not_waited_on(data, capsys):
    os.mkfifo(_registry(data))
    assert _not_listed(capsys) == (
        f"{data / 'registry.json'} is not read (not a regular file)"
    )


def test_a_model_registry_that_is_a_link_is_not_followed(data, tmp_path, capsys):
    register(model("qwen3:32b"))
    path = _registry(data)
    path.rename(tmp_path / "moved.json")
    path.symlink_to(tmp_path / "moved.json")
    assert _not_listed(capsys) == (
        f"{path} is not read (a symbolic link, which is not followed)"
    )


def test_a_model_registry_over_the_size_limit_is_not_parsed(data, capsys):
    path = _registry(data)
    held = {"k": asdict(model("qwen3:32b")) | {"engine": "ollama"}}
    for size, readable in (
        (aibom.REGISTRY_MAX_BYTES, True),
        (aibom.REGISTRY_MAX_BYTES + 1, False),
    ):
        text = json.dumps(held)
        path.write_text(text + " " * (size - len(text)))
        assert path.stat().st_size == size
        if readable:
            _, found = bom(capsys)
            assert found["models"]["readable"] is True
            assert [m["name"] for m in found["models"]["items"]] == ["qwen3:32b"]
        else:
            assert _not_listed(capsys) == f"{path} is over 4194304 bytes"


# -- the gateway ---------------------------------------------------------------------------------


def text_of(capsys) -> str:
    capsys.readouterr()
    aibom.cli([], dict(os.environ))
    return capsys.readouterr().out


GATEWAY_FIELDS = [
    "agents", "engine", "engine_user_ids", "meter", "on", "signing", "version",
]  # fmt: skip


def sign_models(data, *names):
    """A signed model manifest in the store that lists names."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from core.kernel.inference import model_manifest as mm

    models = data / "sovereign" / "models"
    models.mkdir(parents=True, exist_ok=True)
    owner = ec.generate_private_key(ec.SECP256R1())
    (models / mm.KEY_FILE).write_bytes(
        owner.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    entries = [{"name": n, "sha256": "ab" * 32, "size": 1} for n in names]
    (models / mm.MANIFEST_FILE).write_text(json.dumps(mm.sign_manifest(owner, entries)))


def test_the_gateway_block_of_a_store_that_is_not_set_up_for_one(data, capsys):
    code, found = bom(capsys)
    gateway = found["gateway"]
    assert code == 0 and sorted(gateway) == GATEWAY_FIELDS
    assert gateway["on"] is False
    assert gateway["version"] == kernel_mod.VERSION
    assert gateway["engine"] == {
        "kind": "ollama", "address": "127.0.0.1:11434", "problem": None,
    }  # fmt: skip
    assert gateway["engine_user_ids"] == {"set": False, "users": None, "problem": None}
    assert gateway["signing"] == "no key pinned"
    assert gateway["meter"] == {"period": "UTC day", "rate_window_seconds": 60}
    assert gateway["agents"] == []
    shown = text_of(capsys)
    assert "gateway\n  off  version " in shown
    assert "engine ollama at 127.0.0.1:11434" in shown


def test_the_gateway_block_follows_the_settings_of_the_environment(
    data, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_GATEWAY", "1")
    monkeypatch.setenv("NGARI_ENGINE_ADDRESS", "[::1]:8123")
    monkeypatch.setenv("NGARI_ENGINE_UID", "1000, 0")
    gateway = bom(capsys)[1]["gateway"]
    assert gateway["on"] is True
    assert gateway["engine"]["address"] == "[::1]:8123"
    assert gateway["engine_user_ids"] == {
        "set": True, "users": [0, 1000], "problem": None,
    }  # fmt: skip
    monkeypatch.setenv("NGARI_ENGINE_UID", "  ")
    assert bom(capsys)[1]["gateway"]["engine_user_ids"] == {
        "set": False, "users": None, "problem": None,
    }  # fmt: skip
    monkeypatch.setenv("NGARI_GATEWAY", "0")
    assert bom(capsys)[1]["gateway"]["on"] is False
    monkeypatch.setenv("NGARI_GATEWAY", "true")  # the kernel does not start on it
    assert bom(capsys)[1]["gateway"]["on"] is False


def test_a_setting_that_does_not_check_is_a_fixed_word_and_never_the_setting(
    data, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_ENGINE_ADDRESS", "marker-host:1")
    monkeypatch.setenv("NGARI_ENGINE_UID", "marker")
    found = bom(capsys)[1]
    gateway = found["gateway"]
    assert gateway["engine"] == {
        "kind": "ollama",
        "address": None,
        "problem": "engine address",
    }
    assert gateway["engine_user_ids"] == {
        "set": True,
        "users": None,
        "problem": "engine uid",
    }
    assert "marker" not in json.dumps(found)
    shown = text_of(capsys)
    assert "marker" not in shown
    assert "engine ollama at not valid (engine address)" in shown
    assert "users that may own the engine's port: not valid (engine uid)" in shown


def test_an_agent_with_a_manifest_that_checks_is_listed_with_its_models_and_limits(
    tmp_path, soft_card, capsys, monkeypatch
):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    sign_models(data, "qwen3:32b", "not-granted:1b")
    _, found = bom(capsys)
    gateway = found["gateway"]
    assert gateway["signing"] == "verified"
    assert gateway["agents"] == [
        {
            "name": "CEO",
            "models_named": ["llama3.1:8b", "qwen3:32b"],
            "models_signed": ["qwen3:32b"],
            "tokens_per_day": 5000,
            "requests_per_minute": None,
            "model_limits": {
                "qwen3:32b": {"tokens_per_day": None, "requests_per_minute": None}
            },
        }
    ]
    assert aibom.cli([], dict(os.environ)) == 0
    lines = capsys.readouterr().out.splitlines()
    at = lines.index("gateway")
    assert lines[at + 1] == f"  off  version {kernel_mod.VERSION}"
    assert lines[at + 2] == "  engine ollama at 127.0.0.1:11434"
    assert lines[at + 3] == (
        "  users that may own the engine's port: unset (the kernel's own user and root)"
    )
    assert lines[at + 4].startswith("  meter: tokens and requests for each UTC day")
    assert lines[at + 5] == (
        "  CEO  models llama3.1:8b, qwen3:32b  signed qwen3:32b  "
        "tokens_per_day 5000  requests_per_minute none"
    )
    assert (
        lines[at + 6] == "    qwen3:32b  tokens_per_day none  requests_per_minute none"
    )


def test_the_limits_of_the_meter_are_those_the_manifest_gives_per_agent_and_model(
    tmp_path, soft_card, capsys, monkeypatch
):
    more = [
        "--model", "qwen3:32b", "--requests-per-minute", "30", "--tokens-per-day", "9000",
        "--model-limit", "qwen3:32b", "requests_per_minute", "5",
        "--model-limit", "qwen3:32b", "tokens_per_day", "100",
    ]  # fmt: skip
    _sponsored(tmp_path, soft_card, monkeypatch, [], more)
    agent = bom(capsys)[1]["gateway"]["agents"][0]
    assert (agent["tokens_per_day"], agent["requests_per_minute"]) == (9000, 30)
    assert agent["model_limits"] == {
        "qwen3:32b": {"tokens_per_day": 100, "requests_per_minute": 5}
    }
    assert agent["models_signed"] == []  # no signed manifest: none is vouched for


def test_agents_the_gateway_would_not_serve_are_not_listed(
    tmp_path, soft_card, capsys, monkeypatch
):
    # A version 1 manifest names no model, and CRO has no manifest at all.
    _sponsored(tmp_path, soft_card, monkeypatch, ["search"])
    gateway = bom(capsys)[1]["gateway"]
    assert gateway["agents"] == []
    assert "  no agent has a version 2 manifest that checks" in text_of(capsys)


def test_a_manifest_that_does_not_check_is_not_in_the_gateway_block(
    tmp_path, soft_card, capsys, monkeypatch
):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    path = manifest_path(data / "sovereign", "CEO")
    manifest = json.loads(path.read_text())
    manifest["limits"]["tokens_per_day"] = 10**9
    path.write_bytes(canonical(manifest) + b"\n")
    assert bom(capsys)[1]["gateway"]["agents"] == []


def test_the_gateway_block_holds_no_key_and_no_secret(
    tmp_path, soft_card, capsys, monkeypatch
):
    from core.kernel.data_plane import gateway_keys

    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    store = data / "sovereign"
    environ = dict(os.environ)
    mac = gateway_keys.audit_key(store, environ)
    keys = gateway_keys.GatewayKeys(store, mac)
    presented, key_id = keys.mint_run(
        "CEO", os.getuid(), 1, datetime.now(timezone.utc), environ
    )
    out = json.dumps(bom(capsys)[1]) + text_of(capsys)
    assert key_id in keys.records()
    secret = presented.split("_", 2)[2]  # the secret may hold underscores
    assert "ngk_" not in out and secret not in out and key_id not in out
    assert gateway_keys.verifier(secret) not in out
    assert (store / "audit" / "sovereign_audit.log").read_text().count("ngk_") == 0


def test_the_gateway_block_is_read_only(tmp_path, soft_card, capsys, monkeypatch):
    data, _ = _sponsored(tmp_path, soft_card, monkeypatch, ["search"], MODEL_OPTIONS)
    before = tree(data)
    bom(capsys)
    assert tree(data) == before


def test_the_page_documents_the_gateway_block_and_its_fields():
    page = " ".join((REPO_ROOT / "docs" / "POSTURE.md").read_text().split())
    assert "### The gateway" in page
    for name in (*GATEWAY_FIELDS, "models_named", "models_signed", "model_limits",
                 "rate_window_seconds", "engine_user_ids"):  # fmt: skip
        assert f"`{name}`" in page, name
    assert "holds no key" in page


def test_a_manifest_with_models_and_no_limits_has_none_to_hold(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch, [], ["--model", "qwen3:32b"])
    agent = bom(capsys)[1]["gateway"]["agents"][0]
    assert agent["models_named"] == ["qwen3:32b"]
    assert (agent["tokens_per_day"], agent["requests_per_minute"]) == (None, None)
    assert agent["model_limits"] == {}


def test_a_version_that_cannot_be_read_is_none_and_one_that_is_not_text_too(
    data, capsys, monkeypatch
):
    import importlib

    assert bom(capsys)[1]["gateway"]["version"] == kernel_mod.VERSION

    def broken(name):
        raise ImportError(name)

    monkeypatch.setattr(aibom.importlib, "import_module", broken)
    assert bom(capsys)[1]["gateway"]["version"] is None
    monkeypatch.undo()
    monkeypatch.setattr(kernel_mod, "VERSION", 3)
    assert bom(capsys)[1]["gateway"]["version"] is None
    assert importlib.import_module("core.kernel") is kernel_mod


# -- the console block ---------------------------------------------------------------------

REPORTED = [
    "frontend_sbom",
    "frontend_sbom_sha256",
    "openssl_providers",
    "openssl_version",
    "package_lock_packages",
    "package_lock_sha256",
    "package_version",
    "server_certificate_not_after",
    "server_certificate_sha256",
    "tls_versions_offered",
    "ui_asset_manifest_sha256",
]


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.setattr(console_site_module, "CA", trust_pki.CA)
    made = ConsoleSite(tmp_path, monkeypatch)
    yield made
    made.kernel.stop()


def console_block(site) -> dict:
    return aibom.build(site.store, dict(os.environ), str(site.store.parent))["console"]


def said_hello(site, **details):
    body = {
        "console_pid": 777, "console_uid": 4321, "version": "0.1.0",
        "bind": console_site_module.BIND, "tls_library": "OpenSSL 3.5.7",
        "providers": ["fips", "base"], "config_version": site.version,
    }  # fmt: skip
    site.kernel._changes_audit(
        "console_started", "kernel", "console", {**body, **details}
    )


def test_a_store_with_no_console_has_a_console_block_that_is_off_and_empty(data):
    SovereignDataPlane(str(data / "sovereign"))
    found = aibom.build(data / "sovereign", dict(os.environ), str(data))["console"]
    assert found["readable"] is True and found["error"] is None
    assert (found["on"], found["config_version"]) == (False, 0)
    assert found["bind"] == {"interface": "lo", "address": "127.0.0.1", "port": 9443}
    assert found["test_login"] == {"on": False, "user": None, "expires_at": None}
    assert found["server_certificate_sha256_in_settings"] is None
    reported = found["reported_by_the_console_process"]
    assert reported["label"] == "reported by the console process"
    assert (reported["read"], reported["reported_at"]) == (True, None)
    assert found["absent"] == REPORTED


def test_the_block_holds_what_the_settings_in_force_say(site):
    site.change(
        server_cert_sha256="ab" * 32,
        bind={"interface": "lo", "address": "127.0.0.1", "port": 9500},
    )
    back_login(site, user="bob", expires_at="2099-01-01T00:00:00Z")
    found = console_block(site)
    assert found["on"] is True and found["config_version"] == site.version
    assert found["bind"] == {"interface": "lo", "address": "127.0.0.1", "port": 9500}
    assert found["server_certificate_sha256_in_settings"] == "ab" * 32
    assert found["test_login"] == {
        "on": True, "user": "bob", "expires_at": "2099-01-01T00:00:00Z",
    }  # fmt: skip
    site.change(enabled=False, test_login=None)
    found = console_block(site)
    assert (found["on"], found["test_login"]["on"]) == (False, False)


def test_a_console_that_said_hello_is_listed_as_the_console_process_reported_it(site):
    said_hello(site, asset_manifest_sha256="ab" * 32)
    reported = console_block(site)["reported_by_the_console_process"]
    assert reported["label"] == "reported by the console process"
    assert reported["read"] is True and reported["reason"] is None
    assert reported["package_version"] == "0.1.0"
    assert reported["openssl_version"] == "OpenSSL 3.5.7"
    assert reported["openssl_providers"] == ["fips", "base"]
    assert isinstance(reported["reported_at"], str)
    found = console_block(site)
    assert found["absent"] == [
        name for name in REPORTED if name not in aibom._HELLO_FIELDS
    ]


def test_the_newest_hello_is_the_one_listed(site):
    said_hello(site, version="0.1.0")
    said_hello(site, version="0.2.0", tls_library="OpenSSL 3.5.8")
    reported = console_block(site)["reported_by_the_console_process"]
    assert (reported["package_version"], reported["openssl_version"]) == (
        "0.2.0",
        "OpenSSL 3.5.8",
    )


def test_a_hello_that_a_keyless_command_wrote_is_not_taken(site):
    append_audit(
        site.store / "audit" / "sovereign_audit.log",
        "console_started", "kernel", "console",
        {"version": "9.9.9", "tls_library": "forged", "providers": []},
    )  # fmt: skip
    reported = console_block(site)["reported_by_the_console_process"]
    assert reported["read"] is True and reported["reported_at"] is None
    assert reported["package_version"] is None


def test_no_value_is_made_up_for_what_only_the_process_knows(site):
    said_hello(site)
    reported = console_block(site)["reported_by_the_console_process"]
    for name in (
        "package_lock_sha256", "package_lock_packages",
        "frontend_sbom", "frontend_sbom_sha256", "server_certificate_sha256",
        "server_certificate_not_after", "tls_versions_offered",
    ):  # fmt: skip
        assert reported[name] is None, name


def test_the_manifest_digest_a_hello_recorded_is_reported_and_not_checked(site):
    digest = "ab" * 32
    said_hello(site, asset_manifest_sha256=digest)
    reported = console_block(site)["reported_by_the_console_process"]
    assert reported["ui_asset_manifest_sha256"] == digest
    assert "ui_asset_manifest_sha256" not in console_block(site)["absent"]


def test_a_hello_that_records_no_manifest_digest_leaves_it_absent(site):
    said_hello(site)
    block = console_block(site)
    assert block["reported_by_the_console_process"]["ui_asset_manifest_sha256"] is None
    assert "ui_asset_manifest_sha256" in block["absent"]


def test_a_log_that_cannot_be_read_is_said_and_the_block_is_still_made(
    site, monkeypatch
):
    def refuse(*args, **kwargs):
        raise OSError("not a file")

    monkeypatch.setattr(aibom.audit_reader, "page", refuse)
    reported = console_block(site)["reported_by_the_console_process"]
    assert reported["read"] is False and reported["reason"] == "not a file"
    assert reported["package_version"] is None


def test_a_settings_version_that_does_not_read_makes_the_bom_incomplete(site, capsys):
    path = cs.version_path(site.store, site.version)
    record = json.loads(path.read_bytes())
    record["settings"]["console"]["banner"] = "changed"
    path.write_bytes(cs.version_bytes(record))
    bom_ = aibom.build(site.store, dict(os.environ), str(site.store.parent))
    found = bom_["console"]
    assert found["readable"] is False
    assert found["error"] == "version 1 does not match the entry that made it"
    # what the settings say is not known, so none of it is answered
    assert (found["on"], found["config_version"], found["bind"]) == (None, None, None)
    assert found["test_login"] is None
    assert found["server_certificate_sha256_in_settings"] is None
    assert bom_["complete"] is False
    lines = aibom.as_text(bom_)
    assert lines[-2:] == [
        "console",
        "  NOT READ: version 1 does not match the entry that made it",
    ]


def test_the_text_of_the_block_says_what_is_reported_and_what_is_absent(site):
    said_hello(site)
    lines = aibom.as_text(
        aibom.build(site.store, dict(os.environ), str(site.store.parent))
    )
    at = lines.index("console")
    assert lines[at + 1] == "  on  settings version 1  bind 127.0.0.1 port 9443"
    assert lines[at + 2] == "  test login off"
    assert lines[at + 3].startswith("  reported by the console process, at ")
    assert lines[at + 4:at + 7] == [
        "    package_version 0.1.0",
        "    openssl_version OpenSSL 3.5.7",
        '    openssl_providers ["fips", "base"]',
    ]  # fmt: skip
    assert lines[-1].startswith("  absent (no value is held): frontend_sbom, ")


def test_a_hello_that_left_a_field_out_shows_it_as_absent(site):
    said_hello(site, version=None)
    lines = aibom.as_text(
        aibom.build(site.store, dict(os.environ), str(site.store.parent))
    )
    assert "    package_version absent" in lines
    assert "    openssl_version OpenSSL 3.5.7" in lines


def test_the_text_names_a_test_login_that_is_on(site):
    back_login(site, user="bob", expires_at="2099-01-01T00:00:00Z")
    lines = aibom.as_text(
        aibom.build(site.store, dict(os.environ), str(site.store.parent))
    )
    assert "  test login ON for bob until 2099-01-01T00:00:00Z" in lines


def test_a_hello_that_cannot_be_read_is_named_in_the_text(site, monkeypatch):
    monkeypatch.setattr(
        aibom.audit_reader, "page", lambda *a, **k: (_ for _ in ()).throw(OSError("x"))
    )
    lines = aibom.as_text(
        aibom.build(site.store, dict(os.environ), str(site.store.parent))
    )
    assert "  hello NOT READ: x" in lines


def test_a_console_that_never_said_hello_is_named_in_the_text(site):
    lines = aibom.as_text(
        aibom.build(site.store, dict(os.environ), str(site.store.parent))
    )
    assert "  no console process has said hello" in lines


def test_the_console_block_writes_nothing(site):
    said_hello(site)
    before = tree(site.store.parent)
    console_block(site)
    assert tree(site.store.parent) == before


def test_the_page_describes_the_console_block():
    text = " ".join((REPO_ROOT / "docs" / "POSTURE.md").read_text().split())
    for words in (
        "`tools`, `gateway` and `console`",
        "reported by the console process",
        "`absent`",
        "`package_lock_sha256`",
        "`server_certificate_not_after`",
        "The kernel makes up none of them",
    ):
        assert words in text, words


def test_a_store_with_no_console_asks_for_no_key(data, monkeypatch):
    SovereignDataPlane(str(data / "sovereign"))

    def refuse(self):
        raise AssertionError("a key was asked for")

    monkeypatch.setattr(aibom.Store, "keys", refuse)
    found = aibom.console(data / "sovereign", aibom.Store(data / "sovereign", {}))
    assert found["readable"] is True
    assert found["reported_by_the_console_process"]["read"] is True


def test_a_console_directory_moved_aside_makes_the_block_unreadable(site):
    (site.store / "console").rename(site.store / ".console-aside")
    found = console_block(site)
    assert found["readable"] is False
    assert found["error"] == (
        "the console directory is absent and the audit log records version 1"
    )
    assert (found["on"], found["config_version"], found["bind"]) == (None, None, None)


def test_a_hello_that_does_not_verify_says_so_and_a_log_window_with_none_says_that(
    site, monkeypatch
):
    append_audit(
        site.store / "audit" / "sovereign_audit.log",
        "console_started", "kernel", "console",
        {"version": "9.9.9", "tls_library": "forged", "providers": []},
    )  # fmt: skip
    reported = console_block(site)["reported_by_the_console_process"]
    assert reported["reason"] == "the newest hello does not verify under the audit key"
    assert reported["package_version"] is None
    lines = aibom.as_text(
        aibom.build(site.store, dict(os.environ), str(site.store.parent))
    )
    assert "  the newest hello does not verify under the audit key" in lines
    monkeypatch.setattr(aibom.audit_reader, "SCAN_BYTES", 10)
    site_log = site.store / "audit" / "sovereign_audit.log"
    assert site_log.stat().st_size > 10
    reported = console_block_clean(site)["reported_by_the_console_process"]
    assert reported["reason"] == "no hello in the last 8 MiB of the log"


def console_block_clean(site) -> dict:
    """The block with no hello of any kind in the log's last window."""
    return aibom.console(site.store, aibom.Store(site.store, dict(os.environ)))


def test_an_absent_console_directory_whose_log_records_a_version_still_reads_the_hello(
    site,
):
    said_hello(site)
    (site.store / "console").rename(site.store / ".console-aside")
    found = console_block(site)
    assert found["readable"] is False
    reported = found["reported_by_the_console_process"]
    assert reported["read"] is True
    assert reported["package_version"] == "0.1.0"


def test_a_held_audit_log_lock_does_not_hang_the_bill_of_materials(site, monkeypatch):
    import fcntl
    import threading

    monkeypatch.setattr(aibom.cs, "LOG_LOCK_SECONDS", 0.1)
    said_hello(site)
    held = open(site.store / "audit" / "sovereign_audit.log", "rb")  # noqa: SIM115
    fcntl.flock(held, fcntl.LOCK_EX)
    box = []
    worker = threading.Thread(
        target=lambda: box.append(console_block(site)), daemon=True
    )
    worker.start()
    worker.join(1.5)
    held.close()
    assert box, "the bill of materials waited for the lock without a bound"
    found = box[0]
    assert found["readable"] is False
    assert found["error"] == "the audit log's lock is held, so it was not read"
    reported = found["reported_by_the_console_process"]
    assert reported["read"] is False
    assert "lock is held" in reported["reason"]


def test_a_test_login_that_has_ended_is_not_on_in_the_block(site):
    back_login(site, user="bob", expires_at="2020-01-01T00:00:00Z")
    assert console_block(site)["test_login"] == {
        "on": False, "user": None, "expires_at": None,
    }  # fmt: skip
