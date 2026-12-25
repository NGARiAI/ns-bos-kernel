"""ns-bos aibom: the AI bill of materials, listed from what the kernel holds
(docs/POSTURE.md).

Every model in the model registry with the SHA-256 of its file where the file
can be read, every agent with the state of its manifest and its sponsor, every
tool a manifest names, and what the kernel holds of the console. Read-only: it writes no file, makes no audit
entry and asks for no card. A model's file is found only where the kernel
can say where it is; where it cannot be read the hash is "not readable" and
is never guessed. A hash identifies the file that was read. It is compared
with the digest in Ollama's own manifest and with no vendor's.

The signed model manifest (docs/MODEL_SIGNING.md) is read as the kernel reads
it: the pinned key checks it, and each model is shown as listed in it or not.
The digest a manifest signs for an Ollama model is the digest Ollama reports
in its tag list, which this command does not ask for, so the two digests are
shown and not compared.
"""

import argparse
import errno
import hashlib
import importlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from data_plane import audit_reader
from data_plane import console_settings as cs
from data_plane.agent_manifest import (
    LIMITS_FIELD,
    MODELS,
    TRIP_REASONS,
    VERSIONS,
    ManifestError,
    agent_name_problem,
    filed_agents,
    limits_problem,
    manifest_path,
    model_lines,
    model_name_problem,
    pause,
    paused_agents,
    read_manifest,
    read_record,
    suspended_agents,
)
from data_plane.keys_cli import describe_os_error, sovereign_dir
from gateway import gateway_enabled
from gateway.proxy import ENGINE_UID_ENV, ProxyError, owner_uids
from gateway.start import GatewayStartError, engine_address
from inference import InferenceEngine, ModelInfo
from inference.model_manifest import (
    ModelManifestError,
    ModelPolicy,
    key_fingerprint,
    load_public_key,
    require_signed_models,
    verify_manifest,
)
from inference.model_manifest import read_manifest as read_model_manifest
from posture import (
    NotRead,
    Store,
    console_facts,
    login_in_force,
    manifest_check,
    registered_agents,
    shown,
)

NOT_READABLE = "not readable"
OLLAMA_MODELS_ENV = "OLLAMA_MODELS"
OLLAMA_WEIGHTS = "application/vnd.ollama.image.model"
OLLAMA_REGISTRY = "registry.ollama.ai"
_CHUNK = 1024 * 1024
# The most of an Ollama manifest that is read; a larger file is not one.
MANIFEST_MAX_BYTES = 1024 * 1024
# The most of the model registry that is read. It is opened as a regular
# file only: a link is not followed and a FIFO is not waited on.
REGISTRY_MAX_BYTES = 4 * 1024 * 1024
HASH_MEANING = (
    "a sha256 identifies the file that was read; it is not compared to any "
    "vendor digest"
)
_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*", re.ASCII)
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*", re.ASCII)
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})", re.ASCII)


def model_registry_file(data_dir: str | None, env: Mapping[str, str]) -> Path:
    """Where ModelRegistry keeps registry.json: directly in the data
    directory when one is set, else under ~/.ngari/kernel/models."""
    base = data_dir or env.get("NGARI_DATA_DIR")
    if base:
        return Path(base) / "registry.json"
    return Path.home() / ".ngari" / "kernel" / "models" / "registry.json"


def _why(exc: OSError) -> str:
    """Why a file opened without following links was not read. The system
    reports a symbolic link there as a loop of links."""
    if exc.errno == errno.ELOOP:
        return "a symbolic link, which is not followed"
    return exc.strerror


def _read_models(path: Path) -> list[dict]:
    """The models registry.json holds, as ModelRegistry would load them.
    NotRead when the file cannot be loaded. Nothing is written and a damaged
    file is not set aside."""
    try:
        raw = read_record(path, REGISTRY_MAX_BYTES)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise NotRead(f"{path} is not read ({_why(exc)})") from None
    if len(raw) > REGISTRY_MAX_BYTES:
        raise NotRead(f"{path} is over {REGISTRY_MAX_BYTES} bytes")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise NotRead(f"{path} is not JSON") from None
    try:
        models = []
        for entry in data.values():
            entry = dict(entry)
            if isinstance(entry.get("engine"), str):
                entry["engine"] = InferenceEngine(entry["engine"])
            models.append(asdict(ModelInfo(**entry)))
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise NotRead(f"{path} does not hold model entries") from None
    for model in models:
        engine = model["engine"]
        model["engine"] = getattr(engine, "value", engine)
    return models


def _hash_file(path: Path) -> str:
    """SHA-256 of a regular file, read in chunks. A link or anything that is
    not a regular file is refused, and never waited on."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        digest = hashlib.sha256()
        while chunk := f.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _ollama_parts(name: str) -> tuple[str, str, str, str] | None:
    """Host, namespace, model and tag of an Ollama model name, or None when
    the name cannot be a path under the manifests directory."""
    head, _, last = name.rpartition("/")
    model, colon, tag = last.partition(":")
    parts = [*head.split("/"), model] if head else [model]
    if len(parts) > 3 or (colon and not tag):
        return None
    host, namespace = OLLAMA_REGISTRY, "library"
    if len(parts) == 3:
        host, namespace = parts[0], parts[1]
    elif len(parts) == 2:
        namespace = parts[0]
    model = parts[-1]
    tag = tag or "latest"
    if not (
        _HOST.fullmatch(host)
        and all(_PART.fullmatch(p) for p in (namespace, model, tag))
    ):
        return None
    return host, namespace, model, tag


def _ollama_file(
    name: str, env: Mapping[str, str]
) -> tuple[Path | None, str | None, str]:
    """The weights file Ollama keeps for a model, the digest its manifest
    names for it, and, when there is no file, why."""
    parts = _ollama_parts(name)
    if parts is None:
        return None, None, "the name is not an Ollama model name"
    store = Path(env.get(OLLAMA_MODELS_ENV) or Path.home() / ".ollama" / "models")
    manifest = store.joinpath("manifests", *parts)
    try:
        raw = read_record(manifest, MANIFEST_MAX_BYTES)
    except FileNotFoundError:
        return None, None, f"no Ollama manifest at {manifest}"
    except OSError as exc:
        return None, None, f"{manifest} is not read ({_why(exc)})"
    if len(raw) > MANIFEST_MAX_BYTES:
        return None, None, f"{manifest} is over {MANIFEST_MAX_BYTES} bytes"
    try:
        layers = json.loads(raw).get("layers")
        weights = [
            layer["digest"]
            for layer in layers
            if isinstance(layer, dict) and layer.get("mediaType") == OLLAMA_WEIGHTS
        ]
        found = _DIGEST.fullmatch(weights[0]) if len(weights) == 1 else None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return None, None, f"{manifest} is not an Ollama manifest"
    if found is None:
        return None, None, f"{manifest} names no single weights layer"
    return store / "blobs" / f"sha256-{found.group(1)}", found.group(1), ""


def _hashed(sha256: str, file: str | None, note: str, matches: bool | None) -> dict:
    return {
        "sha256": sha256,
        "file": file,
        "note": note,
        # Whether the hash is the digest Ollama's manifest names for the
        # file; None when no file was hashed.
        "matches_ollama_manifest": matches,
        # No hash is compared with a digest a vendor published.
        "provenance_checked": False,
    }


def model_hash(model: dict, env: Mapping[str, str]) -> dict:
    """The "sha256" of the model's file and where the file is, or "not
    readable" and why, and whether the hash is the digest Ollama's manifest
    names. The registry records no path; the only file the kernel can locate
    is an Ollama model's, through Ollama's manifest."""
    if model["engine"] != "ollama":
        return _hashed(
            NOT_READABLE,
            None,
            f"the registry records no file for the {model['engine']} engine",
            None,
        )
    path, recorded, why = _ollama_file(model["name"], env)
    if path is None:
        return _hashed(NOT_READABLE, None, why, None)
    try:
        computed = _hash_file(path)
    except OSError as exc:
        return _hashed(NOT_READABLE, str(path), describe_os_error(exc), None)
    if computed != recorded:
        return _hashed(
            computed, str(path), "differs from the digest in Ollama's manifest", False
        )
    return _hashed(computed, str(path), "", True)


def listed_name(model: dict) -> str | None:
    """The name a signed manifest lists model under, or None for a name that
    is not text: an Ollama name with no tag is its :latest, as the kernel's
    check reads it when it checks the model on Ollama."""
    name = model["name"]
    if not isinstance(name, str):
        return None
    if model["engine"] != InferenceEngine.OLLAMA.value:
        return name
    return name if ":" in name.rsplit("/", 1)[-1] else f"{name}:latest"


def signed_manifest(store: Path, env: Mapping[str, str]) -> dict:
    """What the pinned signing key and the signed manifest in the models
    directory say. state is `no key pinned`, `verified` or `not verified`; a
    manifest that does not check gives a fixed reason word and no entries.
    Nothing is written."""
    policy = ModelPolicy(store / "models")
    found = {
        "directory": str(policy.directory),
        "required_by_environment": require_signed_models(env),
        "state": "no key pinned",
        "reason": None,
        "signer": None,
        "signed_at": None,
        "entries": [],
    }
    if not policy.key_pinned():
        return found
    try:
        key = load_public_key(policy.key_path)
        manifest = read_model_manifest(policy.manifest_path)
        entries = verify_manifest(manifest, key)
    except ModelManifestError as exc:
        return found | {"state": "not verified", "reason": exc.reason}
    return found | {
        "state": "verified",
        "signer": key_fingerprint(key),
        "signed_at": manifest["signed_at"],
        "entries": [
            {"name": e["name"], "sha256": e["sha256"], "size": e["size"]}
            for e in sorted(entries.values(), key=lambda e: e["name"])
        ],
    }


def _signed(model: dict, manifest: dict) -> dict:
    """How model stands against the manifest: `listed` with the signed digest
    and size, `not listed`, `manifest not usable` or `no manifest`."""
    if manifest["state"] == "no key pinned":
        return {"signed": "no manifest", "signed_sha256": None, "signed_size": None}
    if manifest["state"] != "verified":
        return {
            "signed": "manifest not usable",
            "signed_sha256": None,
            "signed_size": None,
        }
    name = listed_name(model)
    for entry in manifest["entries"]:
        if entry["name"] == name:
            return {
                "signed": "listed",
                "signed_sha256": entry["sha256"],
                "signed_size": entry["size"],
            }
    return {"signed": "not listed", "signed_sha256": None, "signed_size": None}


def models(data_dir: str | None, env: Mapping[str, str], store: Path) -> dict:
    path = model_registry_file(data_dir, env)
    manifest = signed_manifest(store, env)
    try:
        found = _read_models(path)
    except NotRead as exc:
        manifest["entries"] = [e | {"in_registry": None} for e in manifest["entries"]]
        return {
            "registry": str(path),
            "readable": False,
            "error": str(exc),
            "items": [],
            "manifest": manifest,
        }
    items = [
        model | model_hash(model, env) | _signed(model, manifest) for model in found
    ]
    names = {listed_name(model) for model in found}
    manifest["entries"] = [
        e | {"in_registry": e["name"] in names} for e in manifest["entries"]
    ]
    return {
        "registry": str(path),
        "readable": True,
        "error": None,
        "items": items,
        "manifest": manifest,
    }


# The start of each line that shows the models and limits of a manifest that
# does not check: they are what its file says, and they hold for nothing.
UNVERIFIED = "unverified (the manifest does not check): "


def _filed(store: Path, agent: str) -> dict:
    """What the manifest filed under the agent's name says of the sponsor,
    the tools, the models and the limits, whether or not it checks. A name
    that cannot name an agent is the name of no manifest file, and nothing
    is read for it. Only model names and limits of the manifest's own shape
    are given: the limits are None where they do not have it."""
    try:
        if agent_name_problem(agent):
            raise ManifestError("not an agent name", "malformed")
        manifest = read_manifest(manifest_path(store, agent))
    except ManifestError:
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    sponsor = manifest.get("sponsor")
    if isinstance(sponsor, dict):
        sponsor = {
            k: sponsor[k]
            for k in ("user", "name", "fingerprint")
            if isinstance(sponsor.get(k), str)
        }
    else:
        sponsor = None
    permissions = manifest.get("permissions")
    tools = permissions.get("tools") if isinstance(permissions, dict) else None
    agent_type = manifest.get("agent_type")
    version = manifest.get("version")
    named = permissions.get(MODELS) if isinstance(permissions, dict) else None
    named = (
        sorted({m for m in named if not model_name_problem(m)})
        if isinstance(named, list)
        else []
    )
    limits = manifest.get(LIMITS_FIELD)
    return {
        "agent_type": agent_type if isinstance(agent_type, str) else None,
        "manifest_version": version
        if type(version) is int and version in VERSIONS
        else None,
        "models": named,
        "limits": None if limits_problem(limits, named) else limits,
        "sponsor": sponsor,
        "tools": sorted({t for t in tools if isinstance(t, str)})
        if isinstance(tools, list)
        else [],
    }


def _checked(facts: dict) -> dict:
    """The fields _filed gives, from the facts of a manifest that checked."""
    return {
        "agent_type": facts["agent_type"],
        "manifest_version": facts["version"],
        "models": sorted(facts["permissions"].get(MODELS, [])),
        "limits": facts["limits"],
        "sponsor": {
            "user": facts["sponsor"],
            "name": facts["sponsor_name"],
            "fingerprint": facts["fingerprint"],
        },
        "tools": sorted(facts["permissions"]["tools"]),
    }


def _paused(store: Path, agent: str) -> str | None:
    """The reason word of the runaway trip that pauses agent, `unknown` for
    a pause record that does not read or cannot be looked at, or None when
    it is not paused."""
    if agent_name_problem(agent):
        return None
    try:
        record = pause(store, agent)
    except ManifestError:
        return "unknown"
    if record is None:
        return None
    reason = record.get("reason")
    return reason if isinstance(reason, str) and reason in TRIP_REASONS else "unknown"


def agents(store: Path, holder: Store) -> dict:
    """Every agent that is registered or has a manifest filed, a suspension
    or a pause, with its manifest's state and the trip that pauses it."""
    try:
        registered = registered_agents(holder.data_dir, holder)
        error = None
    except NotRead as exc:
        registered, error = [], str(exc)
    names = sorted(
        {*registered, *filed_agents(store), *suspended_agents(store),
         *paused_agents(store)}
    )  # fmt: skip
    items = []
    for name in names:
        facts, reason = manifest_check(store, name)
        # For a manifest that checks, all of it from the read that checked.
        filed = _filed(store, name) if facts is None else _checked(facts)
        claims = {"models": filed.pop("models"), "limits": filed.pop("limits")}
        items.append(
            {
                "name": name,
                "registered": name in registered,
                "manifest": "checks" if facts is not None else "does not check",
                "detail": reason,
                **filed,
                **(claims if facts is not None else {"models": None, "limits": None}),
                "unchecked_claims": None if facts is not None else claims,
                "paused": _paused(store, name),
            }
        )
    return {"readable": error is None, "error": error, "items": items}


def tools(agent_items: Sequence[dict]) -> list[dict]:
    """Every tool any manifest names, with the agents whose manifest names it
    and, of those, the ones whose manifest checks."""
    named: dict[str, list[dict]] = {}
    for agent in agent_items:
        for tool in agent["tools"]:
            named.setdefault(tool, []).append(agent)
    return [
        {
            "name": tool,
            "agents": [a["name"] for a in holders],
            "agents_whose_manifest_checks": [
                a["name"] for a in holders if a["manifest"] == "checks"
            ],
        }
        for tool, holders in sorted(named.items())
    ]


# The meter's period and window, as gateway/meter.py counts them.
METER_PERIOD = "UTC day"
METER_WINDOW_SECONDS = 60
GATEWAY_LIMITS = ("tokens_per_day", "requests_per_minute")


def _kernel_version() -> str | None:
    """The kernel's version, or None when its package cannot be loaded."""
    try:
        version = importlib.import_module("core.kernel").VERSION
    except Exception:  # noqa: BLE001 - a version that cannot be read is none
        return None
    return version if isinstance(version, str) else None


def _gateway_limits(limits: dict | None) -> dict:
    return {
        name: limits.get(name) if isinstance(limits, dict) else None
        for name in GATEWAY_LIMITS
    }


def gateway(env: Mapping[str, str], found: dict, listed: dict) -> dict:
    """What the gateway is set up to do, read from the environment this
    command reads and the signed manifest and agents above: whether it is on,
    the engine it would reach, the users allowed to own the engine's port, the
    meter's period and, for each agent whose manifest checks, the models it
    names, those of them the signed manifest lists and the limits the meter
    holds it to. It holds no key, no run key and no address but the engine's
    loopback literal. Nothing is started or connected to."""
    try:
        host, port = engine_address(env)
        engine = {
            "kind": InferenceEngine.OLLAMA.value,
            "address": f"[{host}]:{port}" if ":" in host else f"{host}:{port}",
            "problem": None,
        }
    except GatewayStartError as exc:
        engine = {
            "kind": InferenceEngine.OLLAMA.value,
            "address": None,
            "problem": exc.reason,
        }
    raw = env.get(ENGINE_UID_ENV, "").strip()
    users: list[int] | None = None
    problem = None
    if raw:
        try:
            users = sorted(owner_uids(env))
        except ProxyError as exc:
            problem = exc.reason
    manifest = found["manifest"]
    signed = (
        {entry["name"] for entry in manifest["entries"]}
        if manifest["state"] == "verified"
        else set()
    )
    served = []
    for agent in listed["items"]:
        if agent["manifest"] != "checks" or agent["manifest_version"] != 2:
            continue
        limits = agent["limits"]
        per_model = limits.get("models", {}) if isinstance(limits, dict) else {}
        served.append(
            {
                "name": agent["name"],
                "models_named": agent["models"],
                "models_signed": [m for m in agent["models"] if m in signed],
                **_gateway_limits(limits),
                "model_limits": {
                    name: _gateway_limits(own)
                    for name, own in sorted(per_model.items())
                },
            }
        )
    return {
        "on": gateway_enabled(env),
        "version": _kernel_version(),
        "engine": engine,
        "engine_user_ids": {"set": bool(raw), "users": users, "problem": problem},
        "signing": manifest["state"],
        "meter": {"period": METER_PERIOD, "rate_window_seconds": METER_WINDOW_SECONDS},
        "agents": served,
    }


# What the console process reports to the kernel when it says hello, by the name
# the console block gives it. Every other fact of the console process is None
# until a process reports it: the kernel holds no such value, and none is made up.
CONSOLE_REPORTED = "reported by the console process"
_HELLO_FIELDS = {
    "package_version": "version",
    "openssl_version": "tls_library",
    "openssl_providers": "providers",
    "ui_asset_manifest_sha256": "asset_manifest_sha256",
}
_NOT_REPORTED = (
    "package_lock_sha256",
    "package_lock_packages",
    "frontend_sbom",
    "frontend_sbom_sha256",
    "server_certificate_sha256",
    "server_certificate_not_after",
    "tls_versions_offered",
)


def _hello(store: Path, holder: Store, facts) -> dict:
    """The newest hello the log records for a console process, as the kernel
    wrote it, or what could not be read. Only an entry whose MAC checks under
    the audit key is taken. A store with no console directory and no console
    version in its log has no hello, and the key is not asked for."""
    found = {"read": False, "reason": None, "reported_at": None}
    found.update(dict.fromkeys(_HELLO_FIELDS))
    if not facts.present and facts.problem is None:
        found["read"] = True
        return found
    log = store / "audit" / "sovereign_audit.log"
    try:
        mac_key = holder.keys().audit
        if log.exists():
            # The reader waits for the log's lock without a bound: find out first
            # that it is free, within the time the checks wait.
            with cs._shared_log(log, cs.LOG_LOCK_SECONDS):
                pass
        page = audit_reader.page(
            log,
            audit_reader.TAIL,
            1,
            action="console_started",
            mac_key=mac_key,
        )
    except (NotRead, audit_reader.ReaderError, OSError) as exc:
        found["reason"] = shown(str(exc) or type(exc).__name__)
        return found
    found["read"] = True
    newest = page["entries"]
    entries = [e for e in newest if e.get("verified") is True]
    if not entries:
        if newest:
            found["reason"] = "the newest hello does not verify under the audit key"
        elif page["size"] > audit_reader.SCAN_BYTES:
            found["reason"] = "no hello in the last 8 MiB of the log"
        return found
    details = entries[-1].get("details")
    found["reported_at"] = entries[-1].get("timestamp")
    if isinstance(details, dict):
        for name, source in _HELLO_FIELDS.items():
            found[name] = details.get(source)
    return found


def console(store: Path, holder: Store) -> dict:
    """The console block: what the kernel holds of the console (on, the version
    of its settings, its bind, its test login) and what the console process
    reported at its last hello, marked as the console's own word. The
    facts only the process knows are None and are listed in `absent`."""
    facts = console_facts(holder)
    block = {
        "readable": facts.problem is None,
        "error": None if facts.problem is None else shown(facts.problem),
        "on": facts.enabled,
        "config_version": facts.version,
        "bind": facts.settings["bind"],
        "server_certificate_sha256_in_settings": facts.settings["server_cert_sha256"],
        "test_login": {"on": False, "user": None, "expires_at": None},
    }
    if facts.problem is not None:
        # What the settings say is not known, so no answer is given for it.
        block.update(
            on=None,
            config_version=None,
            bind=None,
            server_certificate_sha256_in_settings=None,
            test_login=None,
        )
    login = facts.settings["test_login"]
    if login is not None and login_in_force(facts):
        block["test_login"] = {
            "on": True,
            "user": login.get("user"),
            "expires_at": login.get("expires_at"),
        }
    reported = {"label": CONSOLE_REPORTED, **_hello(store, holder, facts)}
    reported.update(dict.fromkeys(_NOT_REPORTED))
    block["reported_by_the_console_process"] = reported
    block["absent"] = sorted(
        n for n in (*_HELLO_FIELDS, *_NOT_REPORTED) if reported[n] is None
    )
    return block


def build(store: Path, env: Mapping[str, str], data_dir: str | None = None) -> dict:
    holder = Store(store, env)
    listed = agents(store, holder)
    found = models(data_dir, env, store)
    held = console(store, holder)
    return {
        "data_directory": str(store.parent),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "complete": found["readable"] and listed["readable"] and held["readable"],
        "models": found,
        "agents": listed,
        "tools": tools(listed["items"]),
        "gateway": gateway(env, found, listed),
        "console": held,
    }


def _manifest_lines(manifest: dict) -> list[str]:
    """The text lines for the signed manifest block."""
    lines = [f"signed model manifest ({shown(manifest['directory'])})"]
    if manifest["state"] == "no key pinned":
        if manifest["required_by_environment"]:
            lines.append(
                "  no signing key is pinned and NGARI_REQUIRE_SIGNED_MODELS is "
                "set: the kernel refuses every model"
            )
        else:
            lines.append(
                "  no signing key is pinned: no model is checked against a manifest"
            )
        return lines
    if manifest["state"] != "verified":
        lines.append(
            f"  NOT VERIFIED: the pinned key does not check the manifest "
            f"({shown(manifest['reason'])})"
        )
        return lines
    lines.append(
        f"  verified by the pinned key {manifest['signer']}, signed "
        f"{shown(manifest['signed_at'])}, {len(manifest['entries'])} models"
    )
    for entry in manifest["entries"]:
        absent = "" if entry["in_registry"] is not False else "  not in the registry"
        lines.append(
            f"  signed {shown(entry['name'])}  sha256 {entry['sha256']}  "
            f"size {entry['size']}{absent}"
        )
    lines.append(
        "  an Ollama model's signed digest is the digest Ollama reports, which "
        "this command does not ask for: it is not compared with the sha256 above"
    )
    return lines


def as_text(bom: dict) -> list[str]:
    found, listed = bom["models"], bom["agents"]
    lines = [f"models (registry {shown(found['registry'])})"]
    if not found["readable"]:
        lines.append(f"  NOT READ: {shown(found['error'])}")
    elif not found["items"]:
        lines.append("  none recorded")
    for model in found["items"]:
        note = f"  ({shown(model['note'])})" if model["note"] else ""
        matches = {
            True: "  matches Ollama's manifest",
            False: "  DOES NOT MATCH Ollama's manifest",
            None: "",
        }[model["matches_ollama_manifest"]]
        signed = {
            "listed": "  listed in the signed manifest",
            "not listed": "  NOT in the signed manifest",
            "manifest not usable": "  signed manifest not usable",
            "no manifest": "  no signed manifest",
        }[model["signed"]]
        lines.append(
            f"  {shown(model['name'])}  {shown(model['engine'])}  sha256 {model['sha256']}"
            f"{matches}{signed}{note}"
        )
    if found["items"]:
        lines.append(f"  {HASH_MEANING}")
    lines.extend(_manifest_lines(found["manifest"]))
    lines.append("agents")
    if not listed["readable"]:
        lines.append(f"  registered agents NOT READ: {shown(listed['error'])}")
    elif not listed["items"]:
        lines.append("  none")
    for agent in listed["items"]:
        sponsor = agent["sponsor"]
        who = (
            f"{shown(sponsor.get('name', ''))} ({shown(sponsor.get('user', ''))})"
            if sponsor
            else "none"
        )
        where = "registered" if agent["registered"] else "not registered"
        lines.append(
            f"  {shown(agent['name'])}  {where}  manifest {agent['manifest']}  "
            f"sponsor {who}"
            + (f"  paused ({agent['paused']})" if agent["paused"] else "")
        )
        if agent["manifest"] != "checks":
            lines.append(f"    {shown(agent['detail'])}")
        if agent["manifest_version"] is not None:
            checked = agent["manifest"] == "checks"
            held = agent if checked else agent["unchecked_claims"]
            label = "" if checked else UNVERIFIED
            lines.extend(
                f"    {label}{line}"
                for line in model_lines(
                    agent["manifest_version"], held["models"], held["limits"]
                )
            )
    lines.append("tools")
    for tool in bom["tools"]:
        names = ", ".join(shown(n) for n in tool["agents"])
        lines.append(f"  {shown(tool['name'])}  named by {names}")
    if not bom["tools"]:
        lines.append("  none named")
    lines.extend(_gateway_lines(bom["gateway"]))
    lines.extend(_console_lines(bom["console"]))
    return lines


def _count(value) -> str:
    return "none" if value is None else str(value)


def _gateway_lines(found: dict) -> list[str]:
    """The text lines for the gateway block."""
    engine, users = found["engine"], found["engine_user_ids"]
    where = (
        shown(engine["address"])
        if engine["address"]
        else f"not valid ({shown(engine['problem'])})"
    )
    if users["problem"]:
        owners = f"not valid ({shown(users['problem'])})"
    elif users["set"]:
        owners = ", ".join(str(user) for user in users["users"])
    else:
        owners = "unset (the kernel's own user and root)"
    lines = [
        "gateway",
        f"  {'on' if found['on'] else 'off'}  version {shown(found['version'])}",
        f"  engine {engine['kind']} at {where}",
        f"  users that may own the engine's port: {owners}",
        (
            f"  meter: tokens and requests for each {found['meter']['period']}, "
            f"rate window {found['meter']['rate_window_seconds']} seconds"
        ),
    ]
    for agent in found["agents"]:
        lines.append(
            f"  {shown(agent['name'])}  models {', '.join(map(shown, agent['models_named'])) or 'none'}"
            f"  signed {', '.join(map(shown, agent['models_signed'])) or 'none'}"
            f"  tokens_per_day {_count(agent['tokens_per_day'])}"
            f"  requests_per_minute {_count(agent['requests_per_minute'])}"
        )
        for name, own in agent["model_limits"].items():
            lines.append(
                f"    {shown(name)}  tokens_per_day {_count(own['tokens_per_day'])}"
                f"  requests_per_minute {_count(own['requests_per_minute'])}"
            )
    if not found["agents"]:
        lines.append("  no agent has a version 2 manifest that checks")
    return lines


def _console_lines(found: dict) -> list[str]:
    """The text lines for the console block."""
    if not found["readable"]:
        return ["console", f"  NOT READ: {found['error']}"]
    login = found["test_login"]
    bind = found["bind"]
    lines = [
        "console",
        (
            f"  {'on' if found['on'] else 'off'}  settings version "
            f"{found['config_version']}  bind {shown(bind['address'])} "
            f"port {bind['port']}"
        ),
        "  test login "
        + (
            f"ON for {shown(str(login['user']))} until {shown(str(login['expires_at']))}"
            if login["on"]
            else "off"
        ),
    ]
    reported = found["reported_by_the_console_process"]
    if not reported["read"]:
        lines.append(f"  hello NOT READ: {reported['reason']}")
    elif reported["reported_at"] is None:
        lines.append(f"  {reported['reason'] or 'no console process has said hello'}")
    else:
        lines.append(f"  {CONSOLE_REPORTED}, at {shown(reported['reported_at'])}:")
        for name in _HELLO_FIELDS:
            value = reported[name]
            lines.append(
                f"    {name} {shown(value) if value is not None else 'absent'}"
            )
    lines.append("  absent (no value is held): " + ", ".join(found["absent"]))
    return lines


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos aibom", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    parser.add_argument(
        "--json", action="store_true", help="the bill of materials as one JSON object"
    )
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    bom = build(store, env, args.data_dir)
    if args.json:
        print(json.dumps(bom, sort_keys=True))
    else:
        for line in as_text(bom):
            print(line)
    return 0 if bom["complete"] else 1


if __name__ == "__main__":
    sys.exit(cli())
