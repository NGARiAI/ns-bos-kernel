"""ns-bos aibom and the signed model manifest (docs/POSTURE.md,
docs/MODEL_SIGNING.md): each model is shown as listed in the manifest the
pinned key checks, or not; a manifest that does not check gives a reason and
no entries; nothing is written, waited on or followed."""

import json
import os
import signal
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.kernel import aibom
from core.kernel.inference import InferenceEngine, ModelInfo, ModelRegistry
from core.kernel.inference import model_manifest as mm

DIGEST = "ab" * 32
ENTRIES = [
    {"name": "qwen3:32b", "sha256": DIGEST, "size": 7},
    {"name": "llama3:latest", "sha256": "cd" * 32, "size": 9},
]


@pytest.fixture
def site(tmp_path, monkeypatch):
    """(models directory, owner key): an empty data directory."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("OLLAMA_MODELS", str(tmp_path / "ollama"))
    for name in ("NGARI_KEY_PROVIDER", "NGARI_ENCRYPT_STATE", "NGARI_OPERATOR_AUTH"):
        monkeypatch.delenv(name, raising=False)
    models = tmp_path / "data" / "sovereign" / "models"
    models.mkdir(parents=True)
    return models, ec.generate_private_key(ec.SECP256R1())


def pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def pin(models, owner, entries=ENTRIES):
    (models / mm.KEY_FILE).write_bytes(pem(owner))
    (models / mm.MANIFEST_FILE).write_text(json.dumps(mm.sign_manifest(owner, entries)))


def register(*names, engine=InferenceEngine.OLLAMA):
    registry = ModelRegistry()
    for name in names:
        registry.register_model(
            ModelInfo(
                name, engine, 1.5, "7B", 4096, "Q4_K_M", "available", "2026-11-01"
            )
        )


def bom(capsys, *args):
    capsys.readouterr()
    code = aibom.cli([*args, "--json"], dict(os.environ))
    return code, json.loads(capsys.readouterr().out)


def text(capsys):
    capsys.readouterr()
    aibom.cli([], dict(os.environ))
    return capsys.readouterr().out


def standing(found):
    return {i["name"]: i["signed"] for i in found["models"]["items"]}


def test_with_no_key_pinned_no_model_is_checked_against_a_manifest(site, capsys):
    register("qwen3:32b")
    code, found = bom(capsys)
    manifest = found["models"]["manifest"]
    assert code == 0
    assert manifest["state"] == "no key pinned"
    assert manifest["reason"] is None and manifest["entries"] == []
    assert standing(found) == {"qwen3:32b": "no manifest"}
    assert "no signing key is pinned" in text(capsys)


def test_a_model_is_listed_when_the_checked_manifest_names_it(site, capsys):
    models, owner = site
    pin(models, owner)
    register("qwen3:32b", "mistral:7b")
    code, found = bom(capsys)
    manifest = found["models"]["manifest"]
    assert code == 0 and manifest["state"] == "verified"
    assert manifest["signer"] == mm.key_fingerprint(owner.public_key())
    assert standing(found) == {"qwen3:32b": "listed", "mistral:7b": "not listed"}
    listed = next(i for i in found["models"]["items"] if i["name"] == "qwen3:32b")
    assert (listed["signed_sha256"], listed["signed_size"]) == (DIGEST, 7)
    missing = next(i for i in found["models"]["items"] if i["name"] == "mistral:7b")
    assert missing["signed_sha256"] is None and missing["signed_size"] is None


def test_a_required_signature_with_no_key_says_the_kernel_refuses_every_model(
    site, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_REQUIRE_SIGNED_MODELS", "1")
    register("qwen3:32b")
    code, found = bom(capsys)
    manifest = found["models"]["manifest"]
    assert code == 0 and manifest["required_by_environment"] is True
    assert manifest["state"] == "no key pinned"
    assert (
        "no signing key is pinned and NGARI_REQUIRE_SIGNED_MODELS is set: "
        "the kernel refuses every model" in text(capsys)
    )
    monkeypatch.setenv("NGARI_REQUIRE_SIGNED_MODELS", "0")
    _, found = bom(capsys)
    assert found["models"]["manifest"]["required_by_environment"] is False


@pytest.mark.parametrize("name", [["x"], 7, None, {"a": 1}])
def test_a_registry_name_that_is_not_text_is_not_listed_and_does_not_crash(
    site, capsys, name
):
    models, owner = site
    pin(models, owner)
    registry = Path(os.environ["NGARI_DATA_DIR"]) / "registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text(
        json.dumps(
            {
                "k": {
                    "name": name, "engine": "vllm", "size_gb": 1, "parameters": "",
                    "context_length": 1, "quantization": "", "status": "available",
                }
            }
        )
    )  # fmt: skip
    code, found = bom(capsys)
    assert code == 0
    assert [i["signed"] for i in found["models"]["items"]] == ["not listed"]
    assert all(
        e["in_registry"] is False for e in found["models"]["manifest"]["entries"]
    )
    text(capsys)


def test_a_signed_model_that_is_not_in_the_registry_is_listed_as_such(site, capsys):
    models, owner = site
    pin(models, owner)
    register("qwen3:32b")
    _, found = bom(capsys)
    by_name = {
        e["name"]: e["in_registry"] for e in found["models"]["manifest"]["entries"]
    }
    assert by_name == {"qwen3:32b": True, "llama3:latest": False}
    out = text(capsys)
    assert "signed llama3:latest" in out and "not in the registry" in out
    assert "listed in the signed manifest" in out
    assert "is not compared with the sha256 above" in out


def test_an_ollama_name_with_no_tag_is_its_latest_and_another_engine_is_exact(
    site, capsys
):
    models, owner = site
    pin(models, owner)
    register("llama3")
    register("qwen3:32b", engine=InferenceEngine.VLLM)
    _, found = bom(capsys)
    assert standing(found) == {"llama3": "listed", "qwen3:32b": "listed"}


def test_a_name_with_no_tag_on_another_engine_is_not_its_latest(site, capsys):
    models, owner = site
    pin(models, owner)
    register("llama3", engine=InferenceEngine.VLLM)
    _, found = bom(capsys)
    assert standing(found) == {"llama3": "not listed"}


def test_the_name_a_manifest_lists_matches_the_name_the_kernel_checks():
    from core.kernel.inference import _ollama_name

    for name in ("qwen3", "qwen3:32b", "library/qwen3", "host:5000/qwen3", "a/b:c"):
        listed = aibom.listed_name({"name": name, "engine": "ollama"})
        assert listed == _ollama_name(name), name
        assert aibom.listed_name({"name": name, "engine": "vllm"}) == name


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        (lambda m, o, other: (m / mm.MANIFEST_FILE).write_text("{"), "malformed"),
        (lambda m, o, other: (m / mm.MANIFEST_FILE).unlink(), "missing"),
        (
            lambda m, o, other: (m / mm.MANIFEST_FILE).write_text(
                json.dumps(mm.sign_manifest(other, ENTRIES))
            ),
            "wrong key",
        ),
        (lambda m, o, other: (m / mm.KEY_FILE).write_text("junk"), "bad key"),
    ],
)
def test_a_manifest_that_does_not_check_gives_a_reason_and_no_entries(
    site, capsys, break_it, reason
):
    models, owner = site
    pin(models, owner)
    break_it(models, owner, ec.generate_private_key(ec.SECP256R1()))
    register("qwen3:32b")
    code, found = bom(capsys)
    manifest = found["models"]["manifest"]
    assert code == 0
    assert manifest["state"] == "not verified" and manifest["reason"] == reason
    assert manifest["entries"] == [] and manifest["signer"] is None
    assert standing(found) == {"qwen3:32b": "manifest not usable"}
    assert (
        f"NOT VERIFIED: the pinned key does not check the manifest ({reason})"
        in text(capsys)
    )


def test_a_manifest_changed_after_it_was_signed_does_not_check(site, capsys):
    models, owner = site
    pin(models, owner)
    manifest = json.loads((models / mm.MANIFEST_FILE).read_text())
    manifest["models"][0]["size"] = 8
    (models / mm.MANIFEST_FILE).write_text(json.dumps(manifest))
    _, found = bom(capsys)
    shown = found["models"]["manifest"]
    assert (shown["state"], shown["reason"]) == ("not verified", "bad signature")
    assert shown["entries"] == []


def test_the_report_changes_nothing_and_leaks_no_key_or_signature(
    site, capsys, tmp_path
):
    models, owner = site
    pin(models, owner)
    register("qwen3:32b")

    def snapshot():
        return sorted(
            (str(p), p.lstat().st_size, p.lstat().st_mtime_ns)
            for p in tmp_path.rglob("*")
        )

    before = snapshot()
    _, found = bom(capsys)
    out = text(capsys)
    assert snapshot() == before
    manifest = json.loads((models / mm.MANIFEST_FILE).read_text())
    for shown in (json.dumps(found), out):
        assert "BEGIN" not in shown and manifest["signature"] not in shown
    assert not list((tmp_path / "data" / "sovereign").rglob("*audit*"))


def _within(seconds, call):
    def late(*_):
        raise AssertionError("waited on a file that never ends")

    signal.signal(signal.SIGALRM, late)
    signal.alarm(seconds)
    try:
        return call()
    finally:
        signal.alarm(0)


@pytest.mark.parametrize("name", [mm.MANIFEST_FILE, mm.KEY_FILE])
def test_a_manifest_or_key_that_is_a_pipe_is_not_waited_on(site, capsys, name):
    models, owner = site
    pin(models, owner)
    (models / name).unlink()
    os.mkfifo(models / name)
    _, found = _within(5, lambda: bom(capsys))
    manifest = found["models"]["manifest"]
    assert manifest["state"] == "not verified" and manifest["reason"] == "unreadable"


def test_a_manifest_that_is_a_link_to_a_regular_file_is_read_as_the_kernel_reads_it(
    site, capsys, tmp_path
):
    models, owner = site
    pin(models, owner)
    real = tmp_path / "elsewhere.json"
    (models / mm.MANIFEST_FILE).rename(real)
    (models / mm.MANIFEST_FILE).symlink_to(real)
    _, found = bom(capsys)
    assert found["models"]["manifest"]["state"] == "verified"


def test_a_manifest_that_is_a_directory_is_not_read(site, capsys):
    models, owner = site
    pin(models, owner)
    (models / mm.MANIFEST_FILE).unlink()
    (models / mm.MANIFEST_FILE).mkdir()
    _, found = bom(capsys)
    assert found["models"]["manifest"]["reason"] == "unreadable"


@pytest.mark.parametrize("name", [mm.MANIFEST_FILE, mm.KEY_FILE])
def test_a_key_or_manifest_that_is_a_device_is_never_opened(
    site, capsys, monkeypatch, name
):
    models, owner = site
    pin(models, owner)
    (models / name).unlink()
    (models / name).symlink_to("/dev/null")
    real = os.open

    def never(path, *args, **kwargs):
        assert Path(path).name != name, "a device was opened"
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", never)
    _, found = bom(capsys)
    manifest = found["models"]["manifest"]
    assert manifest["state"] == "not verified" and manifest["reason"] == "unreadable"


def test_a_registry_that_cannot_be_read_still_shows_the_manifest(site, capsys):
    models, owner = site
    pin(models, owner)
    registry = Path(os.environ["NGARI_DATA_DIR"]) / "registry.json"
    registry.write_text("not json")
    code, found = bom(capsys)
    assert code == 1 and found["models"]["readable"] is False
    manifest = found["models"]["manifest"]
    assert manifest["state"] == "verified"
    assert all(e["in_registry"] is None for e in manifest["entries"])


def test_the_page_names_what_the_report_holds():
    page = " ".join(
        (Path(__file__).parent.parent / "docs" / "POSTURE.md").read_text().split()
    )
    for word in (
        "`models.manifest` holds",
        "`required_by_environment`",
        "`no key pinned`, `verified` or `not verified`",
        "`listed`, `not listed`, `manifest not usable`",
        "`no manifest`",
        "`signed_sha256` and `signed_size`",
        "`in_registry`",
        "never compared",
        "a pipe or a device is `unreadable` and is never opened",
    ):
        assert word in page, word
    for reason in ("missing", "malformed", "wrong key", "bad signature", "bad key"):
        assert f"`{reason}`" in page, reason
