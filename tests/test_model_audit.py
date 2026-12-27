"""The kernel's inference manager (docs/MODEL_SIGNING.md): a refused model and
a signing key that has gone missing are written to the kernel's keyed audit
chain, and the signing key and manifest come from the kernel's own data
directory."""

import json

import pytest
import requests
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.kernel import NSBOSKernel, main
from core.kernel.inference import model_manifest as mm

DIGEST = "ab" * 32
ENTRY = {"name": "qwen3:32b", "sha256": DIGEST, "size": 7}


class Reply:
    status_code = 200

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body

    def iter_lines(self):
        return iter(())


@pytest.fixture
def engine(monkeypatch):
    """Ollama answering on loopback with the one model the manifest lists."""
    posted = []

    def get(url, **kwargs):
        if url.endswith("/api/tags"):
            return Reply(
                {"models": [{"name": "qwen3:32b", "digest": DIGEST, "size": 7}]}
            )
        raise requests.ConnectionError(url)

    def post(url, json=None, **kwargs):
        posted.append(url)
        return Reply({"response": "answer"})

    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setattr(requests, "post", post)
    return posted


@pytest.fixture
def site(tmp_path, monkeypatch):
    """(data directory, models directory, owner's key): a kernel store with a
    master key, the owner's public key pinned and a manifest listing one
    model. NGARI_DATA_DIR names a different, empty directory so that only the
    kernel's own data directory can supply the key."""
    data = tmp_path / "data"
    (data / "sovereign" / "keys").mkdir(parents=True)
    master = data / "sovereign" / "keys" / "master.key"
    master.write_bytes(Fernet.generate_key())
    master.chmod(0o600)
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.delenv(mm.REQUIRE_ENV, raising=False)
    owner = ec.generate_private_key(ec.SECP256R1())
    models = data / "sovereign" / "models"
    models.mkdir()
    (models / mm.KEY_FILE).write_bytes(
        owner.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    (models / mm.MANIFEST_FILE).write_text(json.dumps(mm.sign_manifest(owner, [ENTRY])))
    return data, models, owner


def entries(kernel):
    return [
        json.loads(line)
        for line in kernel.data_plane.audit_log.read_text().splitlines()
    ]


def test_a_refused_model_is_in_the_kernels_audit_chain(site, engine):
    data, _, _ = site
    kernel = NSBOSKernel(data_dir=str(data))
    manager = kernel.inference_manager()
    with pytest.raises(Exception, match="not in the signed manifest") as raised:
        manager.generate("other:1b", "hi")
    assert type(raised.value).__name__ == "ModelRefused"
    assert engine == []
    entry = [e for e in entries(kernel) if e["action"] == "model_refused"]
    assert len(entry) == 1
    assert entry[0]["resource"] == "other:1b"
    assert entry[0]["details"]["reason"] == "not listed"
    assert entry[0]["actor"] == "kernel" and entry[0]["mac"]
    assert kernel.audited_actions["model_refused"] == 1
    assert kernel.data_plane.verify_audit_integrity()


def test_a_listed_model_is_used_and_writes_no_refusal(site, engine):
    data, _, _ = site
    kernel = NSBOSKernel(data_dir=str(data))
    assert kernel.inference_manager().generate("qwen3:32b", "hi") == "answer"
    assert engine
    assert "model_refused" not in {e["action"] for e in entries(kernel)}


def test_the_key_comes_from_the_kernels_data_directory_not_the_environments(
    site, engine
):
    data, _, _ = site
    manager = NSBOSKernel(data_dir=str(data)).inference_manager()
    assert manager.model_policy.enforced()


def test_a_directory_given_to_the_factory_is_the_one_used(site, engine, tmp_path):
    data, _, _ = site
    other = tmp_path / "other-models"
    other.mkdir()
    kernel = NSBOSKernel(data_dir=str(data))
    manager = kernel.inference_manager(models_directory=other)
    assert not manager.model_policy.enforced()
    assert manager.generate("anything:1b", "hi") == "answer"
    assert kernel.inference_manager().model_policy.enforced()


def test_a_signing_key_that_goes_missing_is_in_the_chain(site, engine):
    data, models, _ = site
    kernel = NSBOSKernel(data_dir=str(data))
    manager = kernel.inference_manager()
    assert manager.generate("qwen3:32b", "hi") == "answer"
    (models / mm.KEY_FILE).unlink()
    with pytest.raises(Exception) as raised:
        manager.generate("qwen3:32b", "hi")
    assert type(raised.value).__name__ == "ModelRefused"
    actions = [e["action"] for e in entries(kernel)]
    assert "model_key_missing" in actions
    missing = next(e for e in entries(kernel) if e["action"] == "model_key_missing")
    assert missing["resource"] == mm.KEY_FILE
    assert kernel.data_plane.verify_audit_integrity()


def test_the_models_command_is_reached_through_main(site, monkeypatch, capsys):
    data, _, _ = site
    monkeypatch.setenv("NGARI_DATA_DIR", str(data))
    with pytest.raises(SystemExit) as stopped:
        main(["models", "status"])
    assert stopped.value.code == 0
    status = json.loads(capsys.readouterr().out)
    assert status["enforced"] is True and status["key_pinned"] is True
    assert status["directory"] == str(data / "sovereign" / "models")


def test_the_usage_text_names_the_models_command():
    from core.kernel import USAGE

    assert "models" in USAGE.splitlines()[0]
    assert any(line.startswith("  models") for line in USAGE.splitlines())
