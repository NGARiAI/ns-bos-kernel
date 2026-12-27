"""FIPS mode (NGARI_FIPS): the kernel and its commands run only when both
cryptographic libraries are FIPS-only, the state is measured, and it is
recorded and reported."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from core.kernel import state_cli
from core.kernel.data_plane import (
    SovereignDataPlane,
    agents_cli,
    audit_cli,
    fips,
    keys_cli,
    records_cli,
    recovery,
)
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keys_cli import MigrationError, export_recovery, restore

REPO_ROOT = Path(__file__).resolve().parent.parent
ON = {"NGARI_FIPS": "1"}
PASS = b"correct horse battery staple"
GOOD = {"openssl": "OpenSSL 3.5.7", "fips_property": True, "approved_works": True,
        "unapproved_refused": True}  # fmt: skip

# On a machine whose libraries are FIPS-only the refusals below cannot be seen.
not_fips_only = pytest.mark.skipif(
    fips.probe({})["ok"], reason="this machine's libraries are FIPS-only"
)


@pytest.fixture
def fips_only(monkeypatch):
    """Both libraries report as FIPS-only."""
    monkeypatch.setattr(fips, "_hashlib_state", lambda: dict(GOOD))
    monkeypatch.setattr(fips, "_cryptography_state", lambda: dict(GOOD))


# -- the setting -------------------------------------------------------------------


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "ON", " 1 ", "2", "fips"])
def test_these_values_turn_the_mode_on(value):
    assert fips.requested({"NGARI_FIPS": value}) is True


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "OFF", " 0 "])
def test_these_values_leave_the_mode_off(value):
    assert fips.requested({"NGARI_FIPS": value}) is False
    assert fips.requested({}) is False


# -- what is measured --------------------------------------------------------------


def test_the_probe_reports_both_libraries_and_three_measurements_each():
    report = fips.probe({})
    assert set(report) == {"required", "ok", "hashlib", "cryptography"}
    assert report["required"] is False
    for library in ("hashlib", "cryptography"):
        state = report[library]
        assert set(state) == {"openssl", "fips_property", "approved_works",
                              "unapproved_refused"}  # fmt: skip
        assert state["openssl"].startswith("OpenSSL ")
        assert all(type(state[k]) is bool for k in fips._CHECKS)
    measured = [
        report[lib][k] for lib in ("hashlib", "cryptography") for k in fips._CHECKS
    ]
    assert report["ok"] is all(measured)
    json.dumps(report)


@not_fips_only
def test_a_library_that_is_not_fips_only_measures_as_such():
    for state in (fips._hashlib_state(), fips._cryptography_state()):
        assert state["fips_property"] is False
        assert state["approved_works"] is True
        assert state["unapproved_refused"] is False


def test_without_the_openssl_binding_hashlib_counts_as_not_fips_only(monkeypatch):
    monkeypatch.setitem(sys.modules, "_hashlib", None)
    state = fips._hashlib_state()
    assert [state[k] for k in fips._CHECKS] == [False, False, False]


def test_a_measurement_that_raises_counts_as_failed():
    def refuse():
        raise ValueError("unsupported")

    assert fips._works(refuse) is False
    assert fips._works(lambda: None) is True


# -- the check ---------------------------------------------------------------------


def test_with_the_mode_off_nothing_is_required():
    report = fips.require({})
    assert report["required"] is False
    assert report == fips.probe({})


def test_fips_only_libraries_pass(fips_only):
    report = fips.require(ON)
    assert (report["required"], report["ok"]) == (True, True)


@pytest.mark.parametrize("library", ["hashlib", "cryptography"])
@pytest.mark.parametrize(
    ("check", "reason"),
    [
        ("fips_property", "does not have fips=yes as a default property"),
        ("approved_works", "has fips=yes on but cannot provide SHA-256"),
        ("unapproved_refused", "still provides MD5"),
    ],
)
def test_one_failed_measurement_in_one_library_refuses(
    fips_only, monkeypatch, library, check, reason
):
    monkeypatch.setattr(fips, f"_{library}_state", lambda: {**GOOD, check: False})
    with pytest.raises(fips.FipsError) as caught:
        fips.require(ON)
    message = str(caught.value)
    assert f"{library} (OpenSSL 3.5.7) {reason}" in message
    assert message.startswith("NGARI_FIPS is set") and "docs/FIPS.md" in message
    other = "cryptography" if library == "hashlib" else "hashlib"
    assert f"{other} (" not in message
    assert fips.require({})["ok"] is False  # with the mode off it is only reported


def test_the_refusal_is_a_key_provider_error():
    assert issubclass(fips.FipsError, KeyProviderError)


# -- the data plane ----------------------------------------------------------------


@not_fips_only
def test_required_and_not_fips_only_nothing_starts(tmp_path, monkeypatch):
    monkeypatch.setenv("NGARI_FIPS", "1")
    target = tmp_path / "sovereign"
    with pytest.raises(fips.FipsError, match="not FIPS-only"):
        SovereignDataPlane(str(target))
    assert not target.exists()


def test_a_fips_only_start_is_recorded_and_reported(tmp_path, monkeypatch, fips_only):
    monkeypatch.setenv("NGARI_FIPS", "1")
    plane = SovereignDataPlane(str(tmp_path))
    start = plane.get_audit_log(limit=2)[0]
    assert start["action"] == "key_provider" and start["details"]["fips"] is True
    report = plane.export_compliance_report()["fips"]
    assert (report["required"], report["ok"]) == (True, True)
    assert plane.verify_audit_integrity()


def test_without_the_setting_the_start_records_that_and_the_report_measures(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("NGARI_FIPS", raising=False)
    plane = SovereignDataPlane(str(tmp_path))
    assert plane.get_audit_log(limit=2)[0]["details"]["fips"] is False
    assert plane.export_compliance_report()["fips"] == fips.probe(os.environ)


@not_fips_only
def test_the_kernel_exits_2_and_creates_no_key(tmp_path):
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "NGARI_FIPS": "1",
           "NGARI_DATA_DIR": str(tmp_path / "data")}  # fmt: skip
    run = subprocess.run(
        [sys.executable, "-m", "core.kernel"], cwd=REPO_ROOT, env=env,
        capture_output=True, text=True, timeout=90, check=False,
    )  # fmt: skip
    output = run.stdout + run.stderr
    assert run.returncode == 2, output
    assert "Traceback" not in output
    assert (
        "NGARI_FIPS is set and the cryptographic libraries are not FIPS-only" in output
    )
    assert not list((tmp_path / "data").rglob("master.key*"))


# -- the commands ------------------------------------------------------------------


def _store(tmp_path, key=None):
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "encrypted").mkdir()
    if key is not None:
        (store / "keys" / "master.key").write_bytes(key)
        (store / "keys" / "master.key").chmod(0o600)
    return store


@not_fips_only
@pytest.mark.parametrize(
    ("cli", "argv"),
    [
        (keys_cli.cli, ["migrate"]),
        (keys_cli.cli, ["export-recovery", "--out", "bundle.json"]),
        (keys_cli.cli, ["restore", "--bundle", "bundle.json"]),
        (keys_cli.cli, ["card-check"]),
        (keys_cli.cli, ["selftest"]),
        (audit_cli.cli, ["verify"]),
        (audit_cli.cli, ["adopt-legacy"]),
        (records_cli.cli, ["signatures", "record.txt"]),
        (agents_cli.cli, ["list"]),
        (state_cli.cli, ["encrypt"]),
    ],
)
def test_a_command_refuses_to_run_when_required_and_not_fips_only(
    tmp_path, capsys, cli, argv
):
    store = _store(tmp_path, Fernet.generate_key())
    before = sorted(p.name for p in store.rglob("*"))
    env = {**ON, "NGARI_DATA_DIR": str(tmp_path / "data")}
    assert cli(argv, env) == 1
    err = capsys.readouterr().err
    assert "NGARI_FIPS is set and the cryptographic libraries are not FIPS-only" in err
    assert sorted(p.name for p in store.rglob("*")) == before


@pytest.mark.parametrize("argv", [["status"], ["roles"]])
def test_status_and_roles_stay_available(tmp_path, capsys, argv):
    _store(tmp_path, Fernet.generate_key())
    env = {**ON, "NGARI_DATA_DIR": str(tmp_path / "data")}
    assert keys_cli.cli(argv, env) == 0
    out = capsys.readouterr().out
    if argv == ["status"]:
        shown = json.loads(out)["fips"]
        assert shown == fips.probe(env) and shown["required"] is True


# -- recovery bundles --------------------------------------------------------------


def _v1_bundle(key):
    import base64

    salt = b"s" * 16
    try:
        token = recovery._derive_scrypt(PASS, salt, 2**15, 8, 1).encrypt(key)
    except recovery.RecoveryError:
        pytest.skip("a version 1 bundle needs scrypt, which this library refuses")
    return json.dumps({
        "version": 1,
        "kdf": {"name": "scrypt", "n": 2**15, "r": 8, "p": 1},
        "salt": base64.b64encode(salt).decode(),
        "token": token.decode(),
    }).encode()  # fmt: skip


def test_a_version_1_bundle_is_refused_with_the_mode_on(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path)
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(_v1_bundle(key))
    env = {**ON, "NGARI_TPM_TCTI": soft_tpm}
    with pytest.raises(MigrationError, match="format version 1 bundle") as caught:
        restore(store, env, bundle, PASS)
    assert "scrypt" in str(caught.value) and "Nothing was changed" in str(caught.value)
    assert not list((store / "keys").iterdir())
    lines = restore(store, {"NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert any("sealed into the TPM" in line for line in lines)


def test_a_current_bundle_restores_with_the_mode_on(soft_tpm, tmp_path):
    key = Fernet.generate_key()
    store = _store(tmp_path, key)
    bundle = tmp_path / "bundle.json"
    export_recovery(store, {}, bundle, PASS)
    (store / "keys" / "master.key").unlink()
    lines = restore(store, {**ON, "NGARI_TPM_TCTI": soft_tpm}, bundle, PASS)
    assert any("sealed into the TPM" in line for line in lines)


def test_something_that_is_not_a_bundle_is_reported_as_that_with_the_mode_on(tmp_path):
    store = _store(tmp_path)
    bundle = tmp_path / "bundle.json"
    bundle.write_bytes(b"not a bundle")
    with pytest.raises(recovery.RecoveryError, match="not a valid recovery bundle"):
        restore(store, ON, bundle, PASS)


def test_a_keyed_card_check_in_fips_mode(soft_card, tmp_path, monkeypatch, fips_only):
    """With the mode on, the card check loads the audit key and writes its
    entry under it, and `audit verify` accepts the log."""
    from cryptography.hazmat.primitives import serialization

    from core.kernel.data_plane import _entry_mac

    subprocess.run(
        ["pkcs11-tool", "--module", soft_card.module, "--token-label", soft_card.token,
         "--login", "--pin", soft_card.pin, "--change-pin", "--new-pin", "482915"],
        capture_output=True, check=True,
    )  # fmt: skip
    soft_card.pin = "482915"
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    store = tmp_path / "data" / "sovereign"
    SovereignDataPlane(str(store))
    cert = soft_card.issue()
    cert_file = tmp_path / "jdoe.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    env = {**ON, "NGARI_DATA_DIR": str(tmp_path / "data"),
           "NGARI_PKCS11_MODULE": soft_card.module,
           "NGARI_PKCS11_TOKEN": soft_card.token}  # fmt: skip
    pin = tmp_path / "pin"
    pin.write_text("482915\n")
    pin.chmod(0o600)
    pinning_args = ["pin-operator", "--without-card", "--cert", str(cert_file),
                    "--user", "jdoe"]  # fmt: skip
    assert keys_cli.cli(pinning_args, env) == 0
    assert keys_cli.cli(["card-check", "--record", "--pin-file", str(pin)], env) == 0
    log = store / "audit" / "sovereign_audit.log"
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    (checked,) = [e for e in entries if e["action"] == "operator_card_checked"]
    assert checked["mac"] == _entry_mac(audit_cli._mac_key(store, env), checked)
    assert audit_cli.cli(["verify"], env) == 0
