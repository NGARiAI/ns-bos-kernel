"""ns-bos posture (docs/POSTURE.md): named checks measured when the command
runs, on a store with one master key and on a store with a keystore. The
command changes nothing on disk, writes no audit entry and asks for no card,
and a failing check makes the exit status 1. A check that holds on the
strength of the shell's environment is unverified; it is a pass only when
the environment is a running kernel's, read with --pid."""

import base64
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import console_site as console_site_module
import pytest
import trust_pki
from console_site import CONSOLE_UID, ConsoleSite
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

import core.kernel as kernel_mod
from core.kernel import NSBOSKernel, posture
from core.kernel.data_plane import (
    SovereignDataPlane,
    agents_cli,
    append_audit,
    audit_cli,
    audit_key,
    console_trust,
    keys_cli,
    keystore,
    passphrase,
    pinning,
    recovery,
)
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.agent_manifest import canonical, manifest_path
from core.kernel.data_plane.keys import publish_new_file
from core.kernel.data_plane.operator_auth import identity_bytes
from core.kernel.data_plane.tpm import TPMKeyProvider
from core.kernel.sandbox import BwrapSandbox

REPO_ROOT = Path(__file__).resolve().parent.parent
PASS = "pass"
FAIL = "fail"
UNVERIFIED = "unverified"
NOT_APPLICABLE = "not applicable"
KERNEL_PID = 4242
TICKS = os.sysconf("SC_CLK_TCK")
KERNEL = ("/usr/bin/python3", "-m", "core.kernel")
CHECKS = [
    "key_provider",
    "key_hardware_bound",
    "keystore",
    "pcr_policy",
    "air_gap",
    "sandbox_requires_bwrap",
    "agent_state_encryption",
    "audit_log",
    "runaway_trips",
    "engines_bypass",
    "engine_uid",
    "console",
    "console_trust",
    "console_test_login",
    "console_admins",
    "console_changes",
    "agent_manifests",
]
TCP_HEAD = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
)
STORE_PASS = b"a store passphrase"
PCRS = "sha256:16"
NOT_SEALED = "files in keys/ named as a key are not sealed blobs"
UNBOUND = (
    "sealed files in keys/ record no PCR policy; seal the key in use under one, "
    "and take a kept copy that is not needed off the machine"
)
BEING_CHANGED = (
    "temporary files of a key change that is running are in keys/: run the "
    "report again when the change is done"
)
NO_RECORD = "; no record of the kernel's start is compared: "
FIRST_NOT_TAKEN = "the first start record in the audit log is not taken: "
NOT_WALKED = (
    "directories are in keys/; what they hold is not read and may be a copy "
    "of a key: move them out of keys/"
)
LEFT_BEHIND = (
    "sealed temporary files of a key change that is not running are in keys/; "
    "they are under a PCR policy and are not the key in use: remove them"
)
CLAIM = (
    "the key is sealed by a TPM reached through a platform device that reports "
    "maker {maker} (vendor {vendor}); the maker is self-reported and not "
    "authenticated, so this is not a proof that the key is bound to hardware"
)
LISTED = (
    "sealed to the TPM device /dev/null (tpm0); a chip, a firmware TPM and a "
    "hypervisor's virtual TPM are listed alike, and which this is was not read"
)


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    """The settings unset, as shipped, whatever the shell has."""
    for name in (
        "NGARI_KEY_PROVIDER",
        "NGARI_ENCRYPT_STATE",
        "NGARI_OPERATOR_AUTH",
        "NGARI_SANDBOX_REQUIRE_BWRAP",
        "NGARI_TPM_TCTI",
        "NGARI_PASSPHRASE_FILE",
        "NGARI_GATEWAY",
        "NGARI_ENGINE_UID",
        "NGARI_ENGINE_ADDRESS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def proc(tmp_path_factory):
    """Directories that stand for /proc and /sys, holding the processes and
    the TPM devices a test makes."""
    global PROC, SYS, STARTED
    STARTED = None
    PROC = tmp_path_factory.mktemp("proc")
    SYS = tmp_path_factory.mktemp("sys")
    (PROC / "locks").write_text("")
    (PROC / "net").mkdir()
    (PROC / "net" / "tcp").write_text(TCP_HEAD)  # no socket listens
    return PROC


def lock_line(pid, data, mode="WRITE", kind="FLOCK", waiting=False) -> str:
    """The line /proc/locks holds for a lock of pid on the kernel.lock of a
    data directory."""
    held = (Path(data) / "kernel.lock").stat()
    where = f"{os.major(held.st_dev):02x}:{os.minor(held.st_dev):02x}:{held.st_ino}"
    arrow = "-> " if waiting else ""
    return f"1: {arrow}{kind}  ADVISORY  {mode} {pid} {where} 0 EOF\n"


def process(env, pid=KERNEL_PID, argv=KERNEL, locked=True, data=None):
    """An entry for a process in the directory that stands for /proc. With
    locked, the process holds kernel.lock in its data directory, as a running
    kernel does; the file is made when the directory has none."""
    entry = PROC / str(pid)
    entry.mkdir(exist_ok=True)
    (entry / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in argv))
    (entry / "environ").write_bytes(
        b"".join(f"{k}={v}".encode() + b"\0" for k, v in env.items())
    )
    # Started one second after a boot long ago, unless the test said when.
    boot, ticks = 1000000000, TICKS
    if STARTED is not None:
        boot = int(STARTED) - 1000
        ticks = int((STARTED - boot) * TICKS)
    (entry / "stat").write_text(
        f"{pid} (python3 -m x) S 1 " + "0 " * 17 + f"{ticks} 0\n"
    )
    (PROC / "stat").write_text(f"cpu 1 2 3\nbtime {boot}\n")
    data = data or env.get("NGARI_DATA_DIR")
    if locked and data and Path(data).is_dir():
        (Path(data) / "kernel.lock").touch()
        (PROC / "locks").write_text(lock_line(pid, data))
    return pid


def the_kernel_starts_now():
    """From here on the process that stands for the kernel started at this
    moment: every record already in the audit log is older than it."""
    global STARTED
    time.sleep(0.05)
    STARTED = time.time()
    time.sleep(0.02)


def run(args, capsys, shell=False):
    """(exit status, stdout, stderr) of `ns-bos posture` with args. The
    settings of this process are given as those of a running kernel that
    holds the data directory, read with --pid, and the shell's environment is
    empty; with shell they are the shell's and no kernel is named."""
    capsys.readouterr()  # what setup printed is not the command's
    env = dict(os.environ)
    if shell:
        code = posture.cli(args, env, PROC, SYS)
    else:
        if "--data-dir" in args:
            env["NGARI_DATA_DIR"] = args[args.index("--data-dir") + 1]
        process(env)
        code = posture.cli([*args, "--pid", str(KERNEL_PID)], {}, PROC, SYS)
    out = capsys.readouterr()
    return code, out.out, out.err


def report(args, capsys, shell=False):
    code, out, _ = run([*args, "--json"], capsys, shell)
    found = json.loads(out)
    for check in found["checks"]:
        check.pop("related_requirements")
        check.pop("related_requirements_note", None)
    return code, found, {c["name"]: c for c in found["checks"]}


def text_line(check, width):
    label = {
        PASS: "pass",
        FAIL: "FAIL",
        UNVERIFIED: "unverified",
        NOT_APPLICABLE: "n/a",
    }[check["status"]]
    read = f" [environment: {check['environment']}]" if check["environment"] else ""
    return f"{label:<10}  {check['name']:<{width}}  {check['reason']}{read}"


def tree(root: Path) -> dict:
    """Every entry under root with what a change to it would alter: type,
    mode, size, modification time and a hash of the content. The lock file
    of the kernel that stands as running is the test's own."""
    found = {}
    for here, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            path = Path(here, name)
            if path == root / "kernel.lock":
                continue
            info = path.lstat()
            digest = (
                hashlib.sha256(path.read_bytes()).hexdigest()
                if stat.S_ISREG(info.st_mode)
                else None
            )
            found[str(path.relative_to(root))] = (
                stat.S_IFMT(info.st_mode),
                stat.S_IMODE(info.st_mode),
                info.st_size,
                info.st_mtime_ns,
                digest,
            )
    return found


# -- stores ------------------------------------------------------------------------------


@pytest.fixture
def master(tmp_path, monkeypatch):
    """A store with one master key that a kernel has started and stopped."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    return tmp_path / "data"


@pytest.fixture
def with_keystore(tmp_path, monkeypatch):
    """A store on the passphrase provider, which holds a keystore from the
    start."""
    monkeypatch.setattr(passphrase, "ITERATIONS", passphrase.MIN_ITERATIONS)
    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    secret = tmp_path / "store.pass"
    secret.write_bytes(STORE_PASS + b"\n")
    secret.chmod(0o600)
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "passphrase")
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", str(secret))
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    return tmp_path / "data"


HARDWARE_TCTI = "device:/dev/null"
# Nuvoton's ID in the TCG registry: a product implementation.
HARDWARE_MAKER = {"id": "NTC", "vendor": ""}


def tpm_in_sysfs(
    name="tpm0", under="platform/STM0125:00", group="tpm", device="/dev/null"
):
    """List a character device as a TPM in the directory that stands for
    /sys, as the kernel lists one: an entry under class/ that leads into
    devices/, with the device's numbers in `dev`."""
    held = os.stat(device)
    real = SYS / "devices" / under / group / name
    real.mkdir(parents=True)
    (real / "dev").write_text(f"{os.major(held.st_rdev)}:{os.minor(held.st_rdev)}\n")
    (SYS / "class" / group).mkdir(parents=True, exist_ok=True)
    (SYS / "class" / group / name).symlink_to(real)


def maker_named(monkeypatch, maker):
    """The TPM names this maker. The provider still runs its own read in the
    unseal session, so the tool run is counted; only what it makes of the
    answer is replaced."""
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider._read_maker
    monkeypatch.setattr(
        flat.TPMKeyProvider,
        "_read_maker",
        staticmethod(lambda run: (real(run), maker)[1]),
    )


@pytest.fixture
def hardware(monkeypatch):
    """The software TPM stands for a hardware one. The provider names the
    TCTI of a character device, the directory that stands for /sys lists
    that device as a TPM on a platform bus, and the TPM names a maker of
    chips. How the report classes these is the code under test."""
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider.describe
    monkeypatch.setattr(
        flat.TPMKeyProvider,
        "describe",
        lambda self: {**real(self), "hardware_bound": True, "tcti": HARDWARE_TCTI},
    )
    maker_named(monkeypatch, HARDWARE_MAKER)
    tpm_in_sysfs()


@pytest.fixture
def everything(hardware, soft_tpm, tmp_path, monkeypatch):
    """A store on which every check passes: the sealed store, started on a
    TPM the report takes for hardware."""
    return sealed_store(soft_tpm, tmp_path, monkeypatch)


@pytest.fixture
def sealed(soft_tpm, tmp_path, monkeypatch):
    return sealed_store(soft_tpm, tmp_path, monkeypatch)


def sealed_store(soft_tpm, tmp_path, monkeypatch):
    """A store with a keystore whose key-encryption key is sealed to the
    software TPM under a PCR policy, agent state encrypted, no agent
    registered. The sealed master key the keystore was made from is gone."""
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    store = tmp_path / "data" / "sovereign"
    provider = TPMKeyProvider(store / "keys", tcti=soft_tpm)
    provider.load_or_create()  # a store on one sealed master key, then moved
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    master_key = provider.unseal()
    kek = keystore.new_kek()
    provider.kek_holder().seal(base64.urlsafe_b64encode(kek), PCRS)
    data = keystore.dump(keystore.from_master(master_key), kek)
    append_audit(
        store / "audit" / "sovereign_audit.log",
        "keystore_change",
        "local",
        "keystore.json",
        {"sha256": keystore.digest(data), "previous": None, "serial": 1,
         "reason": "migrated"},
        audit_key(master_key),
    )  # fmt: skip
    assert publish_new_file(provider.keystore_file, data)
    provider.sealed_file.unlink()
    return tmp_path / "data"


# -- the report --------------------------------------------------------------------------


def test_a_store_with_one_master_key_gets_every_named_check(master, capsys):
    code, found, checks = report([], capsys)
    assert list(checks) == CHECKS
    assert {n: c["status"] for n, c in checks.items()} == {
        "key_provider": PASS,
        "key_hardware_bound": FAIL,
        "keystore": FAIL,
        "pcr_policy": FAIL,
        "air_gap": PASS,
        "sandbox_requires_bwrap": PASS,
        "agent_state_encryption": FAIL,
        "audit_log": PASS,
        "runaway_trips": PASS,
        "engines_bypass": PASS,
        "engine_uid": PASS,
        "console": PASS,
        "console_trust": NOT_APPLICABLE,
        "console_test_login": PASS,
        "console_admins": NOT_APPLICABLE,
        "console_changes": NOT_APPLICABLE,
        "agent_manifests": PASS,
    }
    assert "file provider" in checks["key_provider"]["reason"]
    assert "one master key" in checks["keystore"]["reason"]
    assert code == 1
    assert (found["ok"], found["passed"], found["failed"]) == (False, 10, 4)
    assert (found["unverified"], found["not_applicable"]) == (0, 3)
    assert found["environment"] == f"pid {KERNEL_PID}"
    assert found["data_directory"] == str(master)


def test_a_store_with_a_keystore_gets_every_named_check(with_keystore, capsys):
    code, _, checks = report([], capsys)
    assert list(checks) == CHECKS
    assert checks["key_provider"]["status"] == PASS
    assert "passphrase provider" in checks["key_provider"]["reason"]
    assert checks["keystore"]["status"] == PASS
    assert "holds 3 keys (audit, records, state)" in checks["keystore"]["reason"]
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"] == (
        "the passphrase provider is in use: no key is unsealed under a PCR policy"
    )
    assert checks["audit_log"]["status"] == PASS
    assert code == 1


def test_every_check_passing_gives_exit_status_0(everything, capsys):
    code, found, checks = report([], capsys)
    # The maker the TPM names is self-reported, so the hardware check never
    # passes.
    assert {n for n, c in checks.items() if c["status"] != PASS} == {
        "key_hardware_bound",
        "console_trust",
        "console_admins",
        "console_changes",
    }
    assert checks["key_hardware_bound"]["status"] == UNVERIFIED
    assert list(checks) == CHECKS
    assert (code, found["ok"], found["failed"]) == (0, False, 0)
    assert (found["passed"], found["unverified"], found["not_applicable"]) == (13, 1, 3)
    assert checks["pcr_policy"]["reason"] == (
        f"the key-encryption key is sealed under a policy on {PCRS}"
    )
    assert run([], capsys)[0] == 0


def test_the_text_report_has_a_line_per_check_and_a_count(master, capsys):
    code, out, err = run([], capsys)
    lines = out.splitlines()
    assert len(lines) == len(CHECKS) + 1 and err == ""
    first = re.fullmatch(r"(pass|FAIL|unverified) +(\w+) +(.+)", lines[0])
    assert first and first.group(2) == "key_provider"
    assert [line.split()[1] for line in lines[:-1]] == CHECKS
    assert lines[-1] == "posture: 10 pass, 4 fail, 0 unverified, 3 n/a of 17 checks"
    assert code == 1


def test_json_and_text_say_the_same(master, capsys):
    _, out, _ = run([], capsys)
    _, found, _ = report([], capsys)
    width = max(len(c["name"]) for c in found["checks"])
    for check, line in zip(found["checks"], out.splitlines(), strict=False):
        assert line == text_line(check, width)
    assert f"[environment: pid {KERNEL_PID}]" in out.splitlines()[0]


# -- each failing check changes the exit status --------------------------------------------


def _break_pcr_policy(store):
    """Seal the key-encryption key again with no PCR policy."""
    keys = store / "sovereign" / "keys"
    holder = TPMKeyProvider(keys, tcti=os.environ["NGARI_TPM_TCTI"]).kek_holder()
    sealed = holder.unseal()
    holder.sealed_file.unlink()
    holder.seal(sealed, None)


def _break_audit(store):
    log = store / "sovereign" / "audit" / "sovereign_audit.log"
    lines = log.read_bytes().split(b"\n")
    lines[2] = lines[2].replace(b'"action": ', b'"action": "x', 1)
    log.write_bytes(b"\n".join(lines))


def _unsponsored_agent(store):
    NSBOSKernel().register_agent("CEO", "strategic")


@pytest.mark.parametrize(
    ("breakage", "failing"),
    [
        (lambda s: None, set()),
        (_break_pcr_policy, {"pcr_policy"}),
        (_break_audit, {"audit_log"}),
        (_unsponsored_agent, {"agent_manifest:CEO"}),
    ],
    ids=["nothing", "pcr", "audit", "manifest"],
)
def test_one_failing_check_makes_the_exit_status_1(
    everything, capsys, breakage, failing
):
    breakage(everything)
    code, _, checks = report([], capsys)
    assert {n for n, c in checks.items() if c["status"] == FAIL} == failing
    assert code == (1 if failing else 0)


def test_turning_the_air_gap_off_fails_it_and_the_sandbox_requirement(
    everything, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    code, _, checks = report([], capsys)
    assert {n for n, c in checks.items() if c["status"] == FAIL} == {
        "air_gap",
        "sandbox_requires_bwrap",
    }
    assert "off (NGARI_AIR_GAP='0')" in checks["air_gap"]["reason"]
    assert code == 1


def test_requiring_bubblewrap_by_setting_passes_with_the_air_gap_off(
    everything, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setenv("NGARI_SANDBOX_REQUIRE_BWRAP", "1")
    _, _, checks = report([], capsys)
    assert checks["sandbox_requires_bwrap"]["status"] == PASS
    assert "NGARI_SANDBOX_REQUIRE_BWRAP=1" in checks["sandbox_requires_bwrap"]["reason"]


def test_agent_state_encryption_off_fails(everything, capsys, monkeypatch):
    monkeypatch.delenv("NGARI_ENCRYPT_STATE")
    _, _, checks = report([], capsys)
    assert checks["agent_state_encryption"]["status"] == FAIL
    assert "off" in checks["agent_state_encryption"]["reason"]


# -- the sandbox check is the rule the sandbox applies -------------------------------------


@pytest.mark.parametrize("require", [None, "1", "0", "yes"])
@pytest.mark.parametrize("air_gap", [None, "0", "1"])
def test_the_check_gives_what_the_sandbox_requires(
    master, capsys, monkeypatch, require, air_gap
):
    for name, value in (
        ("NGARI_SANDBOX_REQUIRE_BWRAP", require),
        ("NGARI_AIR_GAP", air_gap),
    ):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    _, _, checks = report([], capsys)
    assert (checks["sandbox_requires_bwrap"]["status"] == PASS) == (
        BwrapSandbox().require_bwrap
    )


def test_a_required_bubblewrap_that_is_missing_says_agent_code_is_refused(
    master, capsys, monkeypatch
):
    monkeypatch.setattr(posture.bwrap, "_BWRAP_PATH", None)
    _, _, checks = report([], capsys)
    assert checks["sandbox_requires_bwrap"]["status"] == PASS
    assert checks["sandbox_requires_bwrap"]["reason"].endswith(
        "bubblewrap not found on this command's path, so agent code is refused"
    )


def test_a_bubblewrap_that_is_not_required_says_what_runs_instead(
    master, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    monkeypatch.setattr(posture.bwrap, "_BWRAP_PATH", "/usr/bin/bwrap")
    _, _, checks = report([], capsys)
    reason = checks["sandbox_requires_bwrap"]["reason"]
    assert checks["sandbox_requires_bwrap"]["status"] == FAIL
    assert reason.startswith("not required; bubblewrap found at /usr/bin/bwrap")
    assert "plain subprocess" in reason


# -- the PCR policy guards the key only under the tpm2 provider ------------------------------


def _seal_file(store, name, **fields):
    (store / "sovereign" / "keys" / name).write_text(json.dumps(fields))


def test_a_sealed_file_beside_a_key_the_file_provider_reads_is_no_policy(
    master, capsys
):
    _seal_file(master, "master.key.sealed", pcrs="sha256:7")
    _seal_file(master, "kek.sealed", pcrs="sha256:7")
    _, _, checks = report([], capsys)
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"] == (
        "the file provider is in use: no key is unsealed under a PCR policy"
    )


def test_a_plaintext_key_beside_the_sealed_one_fails_the_policy(everything, capsys):
    keys = everything / "sovereign" / "keys"
    (keys / "master.key").write_bytes(Fernet.generate_key())
    (keys / "master.key").chmod(0o600)
    _, _, checks = report([], capsys)
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"] == (
        "1 files in keys/ named as a key are not sealed blobs (master.key)"
    )
    assert checks["key_hardware_bound"]["status"] == FAIL


def _sealed_master_key(data, pcrs, name):
    """A master key sealed on the software TPM, kept in keys/ under name."""
    keys = data / "sovereign" / "keys"
    provider = TPMKeyProvider(keys, tcti=os.environ["NGARI_TPM_TCTI"])
    provider.seal(Fernet.generate_key(), pcrs)
    provider.sealed_file.rename(keys / name)


KEPT = "master.key.sealed.migrated-20261101T000000Z"


def test_a_sealed_master_key_a_migration_kept_with_no_policy_fails_the_policy(
    everything, capsys
):
    """The keystore's key-encryption key is under a PCR policy, and the
    master key the keystore's keys derive from still unseals with none."""
    _sealed_master_key(everything, None, KEPT)
    code, _, checks = report([], capsys)
    assert checks["pcr_policy"] == {
        "name": "pcr_policy",
        "status": FAIL,
        "reason": f"1 {UNBOUND} ({KEPT})",
        "environment": f"pid {KERNEL_PID}",
    }
    assert checks["key_provider"]["status"] == PASS
    assert code == 1


def test_a_kept_sealed_master_key_under_a_policy_passes(everything, capsys):
    _sealed_master_key(everything, PCRS, KEPT)
    assert report([], capsys)[2]["pcr_policy"]["status"] == PASS


@pytest.mark.parametrize(
    "name", ["kek.sealed.kept-2", "kek.sealed.old-1", "master.key.sealed.bak"]
)
def test_any_sealed_file_with_no_policy_fails_the_policy(everything, capsys, name):
    _sealed_master_key(everything, None, name)
    found = report([], capsys)[2]["pcr_policy"]
    assert found["status"] == FAIL
    assert found["reason"] == f"1 {UNBOUND} ({name})"


@pytest.mark.parametrize(
    "name",
    [
        "master.key.bak",
        "master.key.sealed.bak",
        "old-master.key",
        "kek.sealed.bak",
        "old-kek.sealed",
        ".master.key.1.kept",
        "master.key.9.tmp",
    ],
)
def test_a_copy_of_the_master_key_under_any_name_fails_policy_and_hardware(
    everything, capsys, name
):
    """A file named as the master key, or as a sealed one, that is no sealed
    blob."""
    path = everything / "sovereign" / "keys" / name
    path.write_bytes(Fernet.generate_key())
    path.chmod(0o600)
    _, _, checks = report([], capsys)
    wanted = f"1 {NOT_SEALED} ({name})"
    assert (checks["pcr_policy"]["status"], checks["pcr_policy"]["reason"]) == (
        FAIL,
        wanted,
    )
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"] == f"no: {wanted}"


def test_a_sealed_file_whose_selection_is_not_one_has_no_policy(everything, capsys):
    kek = everything / "sovereign" / "keys" / "kek.sealed"
    blob = json.loads(kek.read_text())
    for pcrs in ("", "sha1:7", 7, None):
        (kek.with_name("kek.sealed.copy")).write_text(
            json.dumps({**blob, "pcrs": pcrs})
        )
        assert report([], capsys)[2]["pcr_policy"]["status"] == FAIL, pcrs
    (kek.with_name("kek.sealed.copy")).write_text(json.dumps(blob))
    assert report([], capsys)[2]["pcr_policy"]["status"] == PASS


def test_a_sealed_key_the_provider_does_not_hold_as_it_promises_fails_the_policy(
    everything, capsys
):
    (everything / "sovereign" / "keys" / "kek.sealed").chmod(0o644)
    _, _, checks = report([], capsys)
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"] == (
        "the tpm2 provider does not hold the key as it promises: "
        "sealed file mode is 0o644, not 0o600"
    )


def test_a_sealed_key_that_does_not_unseal_shows_no_policy(everything, capsys):
    (everything / "sovereign" / "keys" / "kek.sealed").write_text(
        json.dumps({"pcrs": PCRS})
    )
    _, _, checks = report([], capsys)
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"].startswith("not shown: the key is not read")


def test_a_sealed_master_key_names_the_master_key(
    soft_tpm, tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    provider = TPMKeyProvider(tmp_path / "data" / "sovereign" / "keys", tcti=soft_tpm)
    provider.load_or_create()
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    _, _, checks = report([], capsys)
    assert checks["keystore"]["status"] == FAIL
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"] == f"1 {UNBOUND} (master.key.sealed)"
    key = provider.unseal()
    provider.sealed_file.unlink()
    provider.seal(key, PCRS)
    _, _, checks = report([], capsys)
    assert checks["pcr_policy"]["status"] == PASS
    assert checks["pcr_policy"]["reason"] == (
        f"the master key is sealed under a policy on {PCRS}"
    )


# -- a store the tpm2 provider made at its first start -----------------------------------


def new_tpm2_store(soft_tpm, tmp_path, monkeypatch, pcrs=None):
    """A store the kernel made on the tpm2 provider at its first start: a
    keystore under a sealed key-encryption key, agent state encrypted."""
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    if pcrs:
        monkeypatch.setenv("NGARI_TPM_PCRS", pcrs)
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    keys = tmp_path / "data" / "sovereign" / "keys"
    assert {p.name for p in keys.iterdir()} == {"keystore.json", "kek.sealed", ".lock"}
    return tmp_path / "data"


def test_a_new_tpm2_store_under_a_pcr_selection_passes_all_but_the_hardware_check(
    hardware, soft_tpm, tmp_path, monkeypatch, capsys
):
    new_tpm2_store(soft_tpm, tmp_path, monkeypatch, PCRS)
    code, found, checks = report([], capsys)
    assert {n: c["status"] for n, c in checks.items() if c["status"] != PASS} == {
        "key_hardware_bound": UNVERIFIED,
        "console_trust": NOT_APPLICABLE,
        "console_admins": NOT_APPLICABLE,
        "console_changes": NOT_APPLICABLE,
    }
    assert checks["keystore"]["reason"] == (
        "keystore serial 1 holds 3 keys (audit, records, state), opened by the "
        "tpm2 provider and vouched for by the audit log"
    )
    assert checks["pcr_policy"]["reason"] == (
        f"the key-encryption key is sealed under a policy on {PCRS}"
    )
    assert (code, found["failed"]) == (0, 0)


def test_a_new_tpm2_store_with_no_pcr_selection_passes_keystore_and_fails_the_policy(
    soft_tpm, tmp_path, monkeypatch, capsys
):
    new_tpm2_store(soft_tpm, tmp_path, monkeypatch)
    code, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == PASS
    assert checks["keystore"]["status"] == PASS
    assert "holds 3 keys (audit, records, state)" in checks["keystore"]["reason"]
    assert checks["audit_log"]["status"] == PASS
    assert checks["pcr_policy"]["status"] == FAIL
    assert checks["pcr_policy"]["reason"] == f"1 {UNBOUND} (kek.sealed)"
    # The software TPM is no hardware, and the check says so.
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert code == 1


@pytest.mark.parametrize("left", ["the sealed key", "the sealed key and the keystore"])
def test_what_a_first_start_cut_short_left_passes_no_key_check_and_is_not_changed(
    soft_tpm, tmp_path, monkeypatch, capsys, left
):
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    keys = tmp_path / "data" / "sovereign" / "keys"
    kek = keystore.new_kek()
    TPMKeyProvider(keys, tcti=soft_tpm).kek_holder().seal(
        base64.urlsafe_b64encode(kek), PCRS
    )
    if left != "the sealed key":
        made = keystore.create(keystore.make_key(p) for p in keystore.PURPOSES)
        (keys / "keystore.json.first").write_bytes(keystore.dump(made, kek))
    (tmp_path / "data" / "kernel.lock").touch()
    before = tree(tmp_path / "data")
    code, _, checks = report([], capsys)
    for name in ("key_provider", "key_hardware_bound", "keystore", "pcr_policy"):
        assert checks[name]["status"] == FAIL, name
    assert "key not read: no sealed key at" in checks["key_provider"]["reason"]
    assert checks["keystore"]["reason"].startswith("no keystore")
    assert checks["audit_log"]["status"] == FAIL
    assert (
        "the store holds a key: what made them is not on record"
        in (checks["audit_log"]["reason"])
    )
    assert code == 1
    assert tree(tmp_path / "data") == before  # no keystore made, no lock taken


# -- the air gap -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "status", "reason"),
    [
        (None, PASS, "on (NGARI_AIR_GAP unset)"),
        ("1", PASS, "on (NGARI_AIR_GAP='1')"),
        ("maybe", PASS, "on (NGARI_AIR_GAP='maybe')"),
        (
            "off",
            FAIL,
            "off (NGARI_AIR_GAP='off'): docs/AIR_GAP.md lists what the kernel then allows",
        ),
    ],
)  # fmt: skip
def test_the_air_gap_check_follows_the_setting(
    master, capsys, monkeypatch, value, status, reason
):
    if value is not None:
        monkeypatch.setenv("NGARI_AIR_GAP", value)
    _, _, checks = report([], capsys)
    assert (checks["air_gap"]["status"], checks["air_gap"]["reason"]) == (
        status,
        reason,
    )


# -- agent state encryption --------------------------------------------------------------------


def test_state_encrypted_by_the_kernel_passes_even_when_the_setting_is_gone(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    kernel = NSBOSKernel()
    agent = kernel.register_agent("CEO", "strategic")
    kernel.create_task(agent, "report", {"q": 1})
    kernel.publish_event("orders", {"n": 1})
    monkeypatch.delenv("NGARI_ENCRYPT_STATE")
    _, _, checks = report([], capsys)
    assert checks["agent_state_encryption"] == {
        "name": "agent_state_encryption",
        "status": PASS,
        "reason": "on: 3 agent state files, none plaintext",
        "environment": None,
    }


def test_a_plaintext_state_file_fails_the_check_and_is_counted(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    kernel = NSBOSKernel()
    agent = kernel.register_agent("CEO", "strategic")
    kernel.create_task(agent, "report", {"q": 1})
    kernel.publish_event("orders", {"n": 1})
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    _, _, checks = report([], capsys)
    assert checks["agent_state_encryption"]["status"] == FAIL
    assert checks["agent_state_encryption"]["reason"] == (
        "on, but 3 agent state files are plaintext (0 encrypted); "
        "`state encrypt` converts them"
    )


def test_the_setting_on_with_no_state_yet_passes(master, capsys, monkeypatch):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    _, _, checks = report([], capsys)
    assert checks["agent_state_encryption"]["status"] == PASS


# -- the audit log -----------------------------------------------------------------------------


def test_the_audit_check_gives_the_reason_audit_verify_gives(master, capsys):
    _break_audit(master)
    assert audit_cli.cli(["verify"], dict(os.environ)) == 1
    verify = capsys.readouterr().err.strip()
    code, _, checks = report([], capsys)
    assert checks["audit_log"]["status"] == FAIL
    assert (
        verify
        == f"audit verify: FAILED: {checks['audit_log']['reason'].split(': ', 1)[1]}"
    )
    assert checks["audit_log"]["reason"].startswith("fails its check: ")
    assert code == 1


def test_a_verified_log_says_how_many_entries(master, capsys):
    log = master / "sovereign" / "audit" / "sovereign_audit.log"
    count = len(log.read_text().splitlines())
    _, _, checks = report([], capsys)
    assert checks["audit_log"]["reason"] == (
        f"{count} entries verified: hashes, chain and MACs"
    )


def test_appends_that_failed_fail_the_check_though_the_chain_holds(master, capsys):
    from core.kernel.data_plane import _note_failure

    _note_failure(master / "sovereign" / "audit" / "sovereign_audit.log")
    assert audit_cli.cli(["verify"], dict(os.environ)) == 1
    capsys.readouterr()
    _, _, checks = report([], capsys)
    assert checks["audit_log"]["status"] == FAIL
    assert "1 entries could not be written" in checks["audit_log"]["reason"]


@pytest.mark.parametrize("log_is", ["absent", "empty"])
def test_a_store_with_a_key_and_no_audit_entries_fails(tmp_path, capsys, log_is):
    SovereignDataPlane(str(tmp_path / "sovereign"))
    log = tmp_path / "sovereign" / "audit" / "sovereign_audit.log"
    log.unlink()
    if log_is == "empty":
        log.write_bytes(b"\n \n")
    _, _, checks = report(["--data-dir", str(tmp_path)], capsys)
    # The key is read, and no record of a start is left to compare with.
    assert checks["key_provider"]["status"] == UNVERIFIED
    assert checks["audit_log"] == {
        "name": "audit_log",
        "status": FAIL,
        "reason": f"the audit log is {log_is} and the store holds a key: what made "
        "them is not on record",
        "environment": None,
    }


def _only_a_keystore(data):
    (data / "sovereign" / "keys").mkdir(parents=True)
    (data / "sovereign" / "keys" / "keystore.json").write_text("{}")


def _only_a_sealed_key(data):
    (data / "sovereign" / "keys").mkdir(parents=True)
    (data / "sovereign" / "keys" / "master.key.sealed").write_text("{}")


def _only_a_sealed_kek(data):
    (data / "sovereign" / "keys").mkdir(parents=True)
    (data / "sovereign" / "keys" / "kek.sealed").write_text("{}")


def _only_a_record(data):
    (data / "sovereign" / "encrypted").mkdir(parents=True)
    (data / "sovereign" / "encrypted" / "a.enc").write_text("x")


def _only_a_registry(data):
    (data / "agents" / "registry").mkdir(parents=True)
    (data / "agents" / "registry" / "registry.json").write_text("{}")


def _only_a_manifest(data):
    path = manifest_path(data / "sovereign", "CEO")
    path.parent.mkdir(parents=True)
    path.write_text("{}")


@pytest.mark.parametrize(
    ("holding", "named"),
    [
        (_only_a_keystore, "a keystore"),
        (_only_a_sealed_key, "a key"),
        (_only_a_sealed_kek, "a key"),
        (_only_a_record, "encrypted records"),
        (_only_a_registry, "agents"),
        (_only_a_manifest, "agents"),
    ],
)
def test_no_audit_log_fails_whatever_the_store_holds(tmp_path, capsys, holding, named):
    holding(tmp_path)
    _, _, checks = report(["--data-dir", str(tmp_path)], capsys)
    assert checks["audit_log"]["status"] == FAIL
    assert (
        f"the audit log is absent and the store holds {named}:"
        in (checks["audit_log"]["reason"])
    )


def test_a_store_with_nothing_in_it_has_no_entries_yet(tmp_path, capsys):
    (tmp_path / "sovereign" / "audit").mkdir(parents=True)
    _, _, checks = report(["--data-dir", str(tmp_path)], capsys)
    assert checks["audit_log"] == {
        "name": "audit_log",
        "status": PASS,
        "reason": "no entries yet: the store holds no key, no keystore and no agent",
        "environment": None,
    }


# -- keys that cannot be read -------------------------------------------------------------------


def test_a_missing_key_fails_the_provider_and_the_audit_check_and_makes_none(
    master, capsys
):
    (master / "sovereign" / "keys" / "master.key").unlink()
    before = tree(master)
    code, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"].startswith("file: key not read: ")
    assert checks["audit_log"]["status"] == FAIL
    assert checks["audit_log"]["reason"].startswith(
        "not verified: the audit key is not read"
    )
    assert code == 1
    assert tree(master) == before


def test_an_unknown_provider_fails_the_check(master, capsys, monkeypatch):
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "vault")
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert "unknown key provider 'vault'" in checks["key_provider"]["reason"]


def test_a_key_file_open_to_others_is_reported_and_left_as_it_is(master, capsys):
    key = master / "sovereign" / "keys" / "master.key"
    key.chmod(0o644)
    before = tree(master)
    code, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"] == (
        "file provider does not hold the key as it promises: master.key has mode "
        "0o644, open to group or others"
    )
    assert checks["audit_log"]["status"] == PASS
    assert code == 1
    assert stat.S_IMODE(key.stat().st_mode) == 0o644
    assert tree(master) == before


def test_a_keys_directory_open_to_others_is_left_as_it_is(master, capsys):
    keys = master / "sovereign" / "keys"
    keys.chmod(0o755)
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert (
        "keys has mode 0o755, open to group or others"
        in (checks["key_provider"]["reason"])
    )
    assert stat.S_IMODE(keys.stat().st_mode) == 0o755


def test_a_keystore_the_file_provider_does_not_read_fails_the_provider(
    with_keystore, capsys, monkeypatch
):
    monkeypatch.delenv("NGARI_KEY_PROVIDER")
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert "the file provider does not read it" in checks["key_provider"]["reason"]
    assert checks["keystore"]["status"] == FAIL
    assert checks["keystore"]["reason"].startswith(
        "not opened: the file says keystore serial 1 holds 3 keys (audit, records, "
        "state), and that is not proven while the key is not read"
    )


def test_a_wrong_passphrase_opens_nothing(with_keystore, tmp_path, capsys, monkeypatch):
    wrong = tmp_path / "wrong.pass"
    wrong.write_bytes(b"not the passphrase\n")
    wrong.chmod(0o600)
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", str(wrong))
    before = tree(with_keystore)
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert checks["audit_log"]["status"] == FAIL
    assert "not that passphrase" not in json.dumps(checks)
    assert tree(with_keystore) == before


def test_a_keystore_file_that_is_not_one_fails_the_check(with_keystore, capsys):
    (with_keystore / "sovereign" / "keys" / "keystore.json").write_text("{}")
    _, _, checks = report([], capsys)
    assert checks["keystore"] == {
        "name": "keystore",
        "status": FAIL,
        "reason": "a keystore file is present and cannot be read",
        "environment": f"pid {KERNEL_PID}",
    }


# -- read only -----------------------------------------------------------------------------------


def _sponsored(tmp_path, soft_card, monkeypatch, with_unsponsored=True, more=()):
    """A store with CEO sponsored, with more options of `agents sponsor`, and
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
    code = agents_cli.cli(
        ["sponsor", "CEO", "--type", "strategic", "--tool", "search",
         "--tool", "calendar", *more, "--pin-file", str(pin)],
        dict(os.environ),
    )  # fmt: skip
    assert code == 0
    kernel = NSBOSKernel()
    kernel.register_agent("CEO", "strategic")
    if with_unsponsored:
        kernel.register_agent("CRO", "sales")
    monkeypatch.delenv("NGARI_PKCS11_MODULE")
    monkeypatch.delenv("NGARI_PKCS11_TOKEN")
    return data


@pytest.mark.parametrize("kind", ["master", "with_keystore", "everything", "sponsored"])
def test_posture_changes_nothing_on_disk_and_writes_no_audit_entry(
    kind, request, capsys, tmp_path, monkeypatch
):
    if kind == "sponsored":
        data = _sponsored(tmp_path, request.getfixturevalue("soft_card"), monkeypatch)
    else:
        data = request.getfixturevalue(kind)
    before = tree(data)
    log = (data / "sovereign" / "audit" / "sovereign_audit.log").read_bytes()
    for args in ([], ["--json"]):
        run(args, capsys)
    assert tree(data) == before
    assert (data / "sovereign" / "audit" / "sovereign_audit.log").read_bytes() == log


def test_posture_leaves_a_damaged_registry_where_it_is(master, capsys):
    registry = master / "agents" / "registry" / "registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text("{not json")
    before = tree(master)
    _, _, checks = report([], capsys)
    assert checks["agent_manifests"]["status"] == FAIL
    assert (
        "the agent registry cannot be read (JSONDecodeError)"
        in (checks["agent_manifests"]["reason"])
    )
    assert tree(master) == before


def test_posture_asks_for_no_card(master, capsys, monkeypatch):
    monkeypatch.setenv("NGARI_OPERATOR_AUTH", "card")
    monkeypatch.setenv("NGARI_PKCS11_MODULE", "/nonexistent/module.so")
    code, out, err = run([], capsys)
    assert code == 1 and err == ""
    assert out.splitlines()[-1] == (
        "posture: 10 pass, 4 fail, 0 unverified, 3 n/a of 17 checks"
    )


def test_posture_makes_nothing_in_a_directory_that_has_no_store(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    code, _, checks = report(["--data-dir", str(empty)], capsys)
    assert code == 1
    assert checks["key_provider"]["status"] == FAIL
    assert checks["audit_log"]["status"] == PASS
    assert list(empty.iterdir()) == [empty / "kernel.lock"]  # the test's own
    capsys.readouterr()
    assert posture.cli(["--data-dir", str(empty)], {}, PROC, SYS) == 1
    assert list(empty.iterdir()) == [empty / "kernel.lock"]


# -- the registered agents -------------------------------------------------------------------------


def test_each_registered_agent_has_a_check_named_for_it(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch)
    code, _, checks = report([], capsys)
    assert list(checks)[-2:] == ["agent_manifest:CEO", "agent_manifest:CRO"]
    assert "agent_manifests" not in checks
    assert checks["agent_manifest:CEO"]["status"] == PASS
    assert checks["agent_manifest:CEO"]["reason"].startswith(
        "sponsored by Jane Doe (jdoe) until "
    )
    assert checks["agent_manifest:CRO"]["status"] == FAIL
    assert checks["agent_manifest:CRO"]["reason"].startswith("missing: no manifest at ")
    assert code == 1


def test_a_manifest_that_checks_is_shown_with_its_models_and_limits(
    tmp_path, soft_card, capsys, monkeypatch
):
    more = ["--model", "qwen3:32b", "--model", "llama3.1:8b", "--max-tokens", "4096",
            "--requests-per-minute", "30",
            "--model-limit", "llama3.1:8b", "concurrent", "1"]  # fmt: skip
    data = _sponsored(tmp_path, soft_card, monkeypatch, False, more)
    _, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == PASS
    reason = checks["agent_manifest:CEO"]["reason"]
    assert reason.startswith("sponsored by Jane Doe (jdoe) until ")
    assert reason.endswith(
        "Z; models: qwen3:32b, llama3.1:8b; limits: requests_per_minute 30, "
        "max_tokens 4096; limits for llama3.1:8b: concurrent 1"
    )
    path = manifest_path(data / "sovereign", "CEO")
    manifest = json.loads(path.read_text())
    manifest["limits"]["max_tokens"] = 8192
    path.write_bytes(canonical(manifest) + b"\n")
    code, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == FAIL
    assert checks["agent_manifest:CEO"]["reason"].startswith(
        "signature: the card's signature does not verify"
    )
    assert "8192" not in checks["agent_manifest:CEO"]["reason"]
    assert code == 1


def test_a_version_1_manifest_that_checks_is_shown_as_naming_no_model(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch, with_unsponsored=False)
    _, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == PASS
    assert checks["agent_manifest:CEO"]["reason"].endswith(
        "Z; models: none (a version 1 manifest names no model)"
    )


def test_a_manifest_that_stops_checking_fails_its_agent(
    tmp_path, soft_card, capsys, monkeypatch
):
    data = _sponsored(tmp_path, soft_card, monkeypatch, with_unsponsored=False)
    _, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == PASS
    path = manifest_path(data / "sovereign", "CEO")
    manifest = json.loads(path.read_text())
    manifest["permissions"]["tools"].append("shell")
    path.write_bytes(canonical(manifest) + b"\n")
    code, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == FAIL
    assert checks["agent_manifest:CEO"]["reason"].startswith(
        "signature: the card's signature does not verify"
    )
    assert code == 1


def test_a_suspended_agent_fails(tmp_path, soft_card, capsys, monkeypatch):
    data = _sponsored(tmp_path, soft_card, monkeypatch, with_unsponsored=False)
    suspended = data / "sovereign" / "agents" / "suspended"
    suspended.mkdir()
    (suspended / "CEO.json").write_text("{}")
    _, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == FAIL
    assert checks["agent_manifest:CEO"]["reason"].startswith(
        "suspended: CEO is suspended"
    )


def test_an_encrypted_registry_is_read_with_the_state_key(
    tmp_path, soft_card, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    data = _sponsored(tmp_path, soft_card, monkeypatch)
    raw = (data / "agents" / "registry" / "registry.json").read_text()
    assert "ngari-encrypted-v1" in raw and '"CEO"' not in raw
    _, _, checks = report([], capsys)
    assert checks["agent_manifest:CEO"]["status"] == PASS
    assert "agent_manifest:CRO" in checks


def test_an_encrypted_registry_whose_key_is_not_read_fails_the_agents_check(
    tmp_path, soft_card, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    data = _sponsored(tmp_path, soft_card, monkeypatch)
    (data / "sovereign" / "keys" / "master.key").unlink()
    _, _, checks = report([], capsys)
    assert checks["agent_manifests"]["status"] == FAIL
    assert checks["agent_manifests"]["reason"].startswith(
        "the registered agents are not read: the agent registry is encrypted and the "
        "key is not read: "
    )


def test_a_name_that_moves_the_cursor_is_shown_escaped(master, capsys):
    registry = master / "agents" / "registry" / "registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    name = "a\nFAIL  forged\x1b[2J"
    registry.write_text(json.dumps({"1": {"config": {"name": name}}}))
    code, out, _ = run([], capsys)
    lines = out.splitlines()
    assert len(lines) == len(CHECKS) + 1 and code == 1
    assert out.count("\x1b") == 0 and "\\u001b" in out
    _, _, checks = report([], capsys)
    assert f"agent_manifest:{name}" in checks


@pytest.mark.parametrize(
    "registry",
    [[], {"1": {}}, {"1": {"config": {"name": 7}}}, {"1": {"config": []}}],
)
def test_a_registry_that_is_not_one_fails_the_agents_check(master, capsys, registry):
    path = master / "agents" / "registry" / "registry.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry))
    _, _, checks = report([], capsys)
    assert checks["agent_manifests"]["status"] == FAIL
    assert "the agent registry cannot be read" in checks["agent_manifests"]["reason"]


# -- the command ------------------------------------------------------------------------------------


def test_main_runs_posture_and_exits_with_its_status(master, capsys):
    with pytest.raises(SystemExit) as stop:
        kernel_mod.main(["posture", "--json"])
    assert stop.value.code == 1
    assert json.loads(capsys.readouterr().out)["checks"][0]["name"] == "key_provider"


def test_python_dash_m_runs_posture(master):
    done = subprocess.run(
        [sys.executable, "-m", "core.kernel", "posture"],
        cwd=REPO_ROOT,
        env={**os.environ, "NGARI_DATA_DIR": str(master)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1
    lines = done.stdout.splitlines()
    # engines_bypass reads this machine's sockets: a pass, or unverified where an
    # engine listens on one of its ports and no gateway is asked for.
    assert lines[-2] in (
        "posture: 6 pass, 4 fail, 4 unverified, 3 n/a of 17 checks",
        "posture: 5 pass, 4 fail, 5 unverified, 3 n/a of 17 checks",
    )
    assert lines[-1].startswith("unverified: the result rests on this shell's")
    assert lines[0].startswith("unverified  key_provider ")
    assert lines[0].endswith("[environment: shell]")
    assert done.stderr == ""


def test_usage_names_the_command_and_its_page():
    assert re.search(
        r"^  posture .*\(docs/POSTURE\.md\)$", kernel_mod.USAGE, re.MULTILINE
    )
    assert "posture | aibom" in kernel_mod.USAGE


def test_the_page_names_every_check_and_option():
    text = (REPO_ROOT / "docs" / "POSTURE.md").read_text()
    for name in [*CHECKS, "agent_manifest:<name>"]:
        assert f"`{name}`" in text, name
    for option in ("--data-dir", "--json", "--pid", "--strict"):
        assert option in text
    for status in ("`pass`", "`fail`", "`unverified`"):
        assert status in text


def test_a_bad_option_is_a_usage_error(master, capsys):
    with pytest.raises(SystemExit) as stop:
        posture.cli(["--nope"], dict(os.environ))
    assert stop.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_the_key_stays_out_of_the_output(master, capsys):
    key = (master / "sovereign" / "keys" / "master.key").read_bytes()
    _, out, err = run(["--json"], capsys)
    assert len(key) == 44  # a key in the form the store holds, so the test can fail
    assert key.decode() not in out + err


# -- a provider that reads the key and does not hold it as it promises ------------------------------


def test_a_plaintext_key_beside_a_sealed_one_fails_the_provider(everything, capsys):
    keys = everything / "sovereign" / "keys"
    (keys / "master.key").write_bytes(Fernet.generate_key())
    (keys / "master.key").chmod(0o600)
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"] == (
        "tpm2 provider does not hold the key as it promises: "
        "a plaintext master.key is also present"
    )


def test_a_keystore_file_open_to_others_fails_the_provider(with_keystore, capsys):
    (with_keystore / "sovereign" / "keys" / "keystore.json").chmod(0o644)
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"].endswith(
        "keystore file mode is 0o644, not 0o600"
    )


def test_a_key_the_file_provider_holds_is_plaintext_and_in_no_hardware(master, capsys):
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["reason"] == (
        "file provider, key read; plaintext on disk, protected by file modes only"
    )
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"] == (
        "no: the file provider keeps the key plaintext on disk, protected by file "
        "modes only"
    )


def test_a_check_that_meets_an_os_error_fails_and_the_others_run(
    master, capsys, monkeypatch
):
    def denied(*args):
        raise PermissionError(13, "Permission denied", "/agents")

    monkeypatch.setattr(posture, "state_status", denied)
    _, _, checks = report([], capsys)
    assert checks["agent_state_encryption"] == {
        "name": "agent_state_encryption",
        "status": FAIL,
        "reason": "/agents: Permission denied; run this as the user that owns the "
        "data directory",
        "environment": None,
    }
    assert list(checks) == CHECKS
    assert checks["audit_log"]["status"] == PASS


def test_the_agents_check_that_meets_an_os_error_fails(master, capsys, monkeypatch):
    def denied(*args):
        raise PermissionError(13, "Permission denied", "/manifests")

    monkeypatch.setattr(posture, "manifest_status", denied)
    registry = master / "agents" / "registry" / "registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text(json.dumps({"1": {"config": {"name": "CEO"}}}))
    _, _, checks = report([], capsys)
    assert checks["agent_manifests"]["status"] == FAIL
    assert checks["agent_manifests"]["reason"].startswith(
        "/manifests: Permission denied"
    )


def test_a_half_made_change_of_the_key_encryption_key_fails_the_provider(
    with_keystore, capsys
):
    provider = passphrase.PassphraseKeyProvider.from_env(
        with_keystore / "sovereign" / "keys", dict(os.environ)
    )
    provider.next_kek_file().write_bytes(passphrase.new_params()[0])
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"].endswith(
        "a change of the key-encryption key is pending"
    )


def test_a_provider_that_meets_an_os_error_reading_the_key_fails_the_check(
    master, capsys, monkeypatch
):
    class Unreadable:
        name = "held elsewhere"

        def working_keys(self, *, may_create):
            raise PermissionError(13, "Permission denied", "/keys/master.key")

    monkeypatch.setattr(posture, "provider_from_env", lambda *args: Unreadable())
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["reason"] == (
        "file: key not read: /keys/master.key: Permission denied; run this as the "
        "user that owns the data directory"
    )


def test_a_registry_encrypted_under_another_key_fails_the_agents_check(master, capsys):
    registry = master / "agents" / "registry" / "registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text(
        json.dumps({"format": "ngari-encrypted-v1", "key_id": "0" * 32, "token": "x"})
    )
    _, _, checks = report([], capsys)
    assert checks["agent_manifests"]["status"] == FAIL
    assert (
        "was encrypted under another master key" in checks["agent_manifests"]["reason"]
    )


# -- the key is in hardware only when a hardware TPM holds it -----------------------------------


def test_a_key_sealed_through_a_listed_device_of_a_chip_maker_is_unverified_and_named(
    everything, capsys
):
    _, _, checks = report([], capsys)
    assert checks["key_hardware_bound"] == {
        "name": "key_hardware_bound",
        "status": UNVERIFIED,
        "reason": CLAIM.format(maker="NTC", vendor='""'),
        "environment": f"pid {KERNEL_PID}",
    }


def test_a_key_sealed_to_a_software_tpm_is_not_hardware_bound(sealed, capsys):
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == PASS
    assert (
        checks["key_provider"]["reason"] == "tpm2 provider, key read; sealed to a TPM"
    )
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"] in {
        f"no: the TPM is reached through {kind}, which is not a hardware device"
        for kind in ("libtpms", "swtpm")
    }


def test_a_key_under_a_passphrase_is_not_hardware_bound(with_keystore, capsys):
    _, _, checks = report([], capsys)
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"].startswith(
        "no: the passphrase provider keeps the key in a keystore under a key derived"
    )


def test_a_key_that_is_not_read_is_not_shown_to_be_hardware_bound(everything, capsys):
    (everything / "sovereign" / "keys" / "kek.sealed").write_text("{}")
    _, _, checks = report([], capsys)
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"].startswith(
        "not shown: the key is not read"
    )


def test_a_tpm_key_not_held_as_promised_is_not_hardware_bound(everything, capsys):
    (everything / "sovereign" / "keys" / "keystore.json").chmod(0o640)
    _, _, checks = report([], capsys)
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"] == (
        "the tpm2 provider does not hold the key as it promises: "
        "keystore file mode is 0o640, not 0o600"
    )


# -- the environment that is read ----------------------------------------------------------------

BY_SETTING = {
    "key_provider",
    "key_hardware_bound",
    "keystore",
    "pcr_policy",
    "air_gap",
    "sandbox_requires_bwrap",
    "engine_uid",
}


def test_what_holds_by_the_shells_settings_is_unverified_and_never_a_pass(
    everything, capsys, monkeypatch
):
    # No state is encrypted yet, so the state check rests on the setting too.
    code, found, checks = report([], capsys, shell=True)
    by_setting = BY_SETTING | {"agent_state_encryption"}
    assert {n for n, c in checks.items() if c["status"] == UNVERIFIED} == by_setting
    assert {n for n, c in checks.items() if c["environment"] == "shell"} == by_setting
    assert {n for n, c in checks.items() if c["status"] == PASS} == {
        "audit_log",
        "runaway_trips",
        "engines_bypass",
        "console",
        "console_test_login",
        "agent_manifests",
    }
    assert (found["ok"], found["passed"], found["failed"]) == (False, 6, 0)
    assert (found["unverified"], found["environment"]) == (8, "shell")
    assert code == 0
    assert report(["--strict"], capsys, shell=True)[0] == 1
    # The same store and settings, read from a running kernel, pass, but
    # for what no environment settles (the console checks do not apply).
    code, found, checks = report([], capsys)
    assert {n for n, c in checks.items() if c["status"] != PASS} == {
        "key_hardware_bound",
        "console_trust",
        "console_admins",
        "console_changes",
    }
    # The audit log's age is asked against the kernel's interval, a setting too.
    assert {n for n, c in checks.items() if c["environment"]} == by_setting | {
        "audit_log"
    }
    assert (code, found["ok"], found["unverified"]) == (0, False, 1)


def test_the_text_report_shows_unverified_and_the_environment(everything, capsys):
    code, out, _ = run([], capsys, shell=True)
    lines = out.splitlines()
    assert lines[0] == (
        "unverified  key_provider            tpm2 provider, key read; sealed to a TPM "
        "[environment: shell]"
    )
    assert lines[7].startswith("pass        audit_log ")
    assert "[environment" not in lines[7]
    assert "the kernel recorded in its entry" in lines[7]
    assert lines[-2] == "posture: 6 pass, 0 fail, 8 unverified, 3 n/a of 17 checks"
    assert lines[-1] == (
        "unverified: the result rests on this shell's environment, which may not be "
        "the kernel's; --pid N reads a running kernel's"
    )
    assert code == 0
    assert run(["--strict"], capsys, shell=True)[0] == 1


def test_a_setting_that_fails_in_the_shell_fails(master, capsys, monkeypatch):
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    code, _, checks = report([], capsys, shell=True)
    assert checks["air_gap"]["status"] == FAIL
    assert checks["air_gap"]["environment"] == "shell"
    assert code == 1


def test_strict_changes_nothing_when_no_check_is_unverified(tmp_path, capsys):
    """A store with nothing in it and a kernel with the air gap off: every
    check passes or fails."""
    (tmp_path / "sovereign").mkdir()
    os.environ["NGARI_AIR_GAP"] = "0"  # the conftest fixture unsets it after
    code, found, _ = report(["--data-dir", str(tmp_path)], capsys)
    assert (code, found["unverified"]) == (1, 0)
    assert report(["--data-dir", str(tmp_path), "--strict"], capsys)[0] == 1


def test_strict_is_the_only_thing_an_unverified_check_changes(everything, capsys):
    assert run([], capsys)[0] == 0
    assert run(["--strict"], capsys)[0] == 1


def test_a_fail_gives_exit_status_1_with_and_without_strict(master, capsys):
    assert run([], capsys)[0] == 1
    assert run(["--strict"], capsys)[0] == 1


def test_the_kernels_settings_are_read_and_the_shells_are_not(master, capsys):
    """The service sets the air gap off and the shell does not: the report
    is of the service."""
    kernel = {"NGARI_DATA_DIR": str(master), "NGARI_AIR_GAP": "0"}
    shell = {"NGARI_DATA_DIR": str(master)}
    process(kernel)
    capsys.readouterr()
    assert posture.cli(["--json", "--pid", str(KERNEL_PID)], shell, PROC, SYS) == 1
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["air_gap"] == {
        "name": "air_gap",
        "status": FAIL,
        "reason": "off (NGARI_AIR_GAP='0'): docs/AIR_GAP.md lists what the kernel "
        "then allows",
        "environment": f"pid {KERNEL_PID}",
        "related_requirements": ["3.1.3", "3.1.20", "3.13.1", "3.13.6"],
    }
    assert checks["sandbox_requires_bwrap"]["status"] == FAIL
    # Without --pid the same shell gives no pass and no fail for the setting.
    assert posture.cli(["--json"], shell, PROC, SYS) == 1
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["air_gap"]["status"] == UNVERIFIED
    # And a shell that turns it off does not fail a kernel that has it on.
    process({"NGARI_DATA_DIR": str(master)})
    posture.cli(["--json", "--pid", str(KERNEL_PID)], kernel, PROC, SYS)
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["air_gap"]["status"] == PASS


def test_the_kernels_key_provider_is_the_one_used(with_keystore, capsys):
    """The shell names no provider; the kernel's environment names the
    passphrase provider and its file, and the keystore opens."""
    process(dict(os.environ))
    capsys.readouterr()
    posture.cli(
        ["--json", "--pid", str(KERNEL_PID)], {"NGARI_KEY_PROVIDER": "file"}, PROC
    )
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["key_provider"]["status"] == PASS
    assert checks["key_provider"]["reason"].startswith("passphrase provider, key read")


def refused(args, capsys, env=None):
    capsys.readouterr()
    code = posture.cli(args, env or {}, PROC, SYS)
    out = capsys.readouterr()
    assert code == 2 and out.out == ""
    assert out.err.startswith("ns-bos posture: ")
    assert out.err.endswith("; no report is made\n") and out.err.count("\n") == 1
    return out.err


@pytest.mark.parametrize(
    "argv",
    [
        ("/usr/bin/python3", "-m", "core.kernel", "posture"),
        ("/usr/bin/python3", "-m", "core.kernel", "keys", "status"),
        ("/usr/bin/python3", "-m", "core.kernelx"),
        ("/usr/bin/python3", "-B", "core.kernel", "-m"),
        ("/usr/bin/python3", "-m", "pytest", "-m", "core.kernel"),
        ("/usr/bin/python3", "serve.py", "-m", "core.kernel"),
        ("/usr/bin/python3", "-c", "pass", "-m", "core.kernel"),
        ("/usr/bin/python3", "-", "-m", "core.kernel"),
        ("/usr/bin/python3", "-X", "-m", "core.kernel"),
        ("/usr/bin/python3", "-W", "-m", "core.kernel"),
        ("/usr/bin/python3", "-Bc", "-m", "core.kernel"),
        ("/usr/bin/python3", "--check-hash-based-pycs", "-m", "core.kernel"),
        ("/usr/bin/python3", "-B", "x", "-m", "core.kernel"),
        ("/usr/bin/python3", "/opt/bin/ns-bos", "posture"),
        ("/usr/bin/python3", "/opt/bin/ns-bos-other"),
        ("/usr/bin/python3",),
        ("/bin/bash", "-m", "core.kernel"),
        ("/usr/bin/pythonista", "-m", "core.kernel"),
        ("/opt/bin/ns-bos",),
        (),
    ],
)
def test_a_process_that_is_not_the_kernel_is_refused(master, capsys, argv):
    process({"NGARI_DATA_DIR": str(master), "NGARI_AIR_GAP": "1"}, argv=argv)
    err = refused(["--pid", str(KERNEL_PID)], capsys)
    assert f"process {KERNEL_PID} is not a Python process running core.kernel" in err


@pytest.mark.parametrize(
    "argv",
    [
        ("python", "-m", "core.kernel"),
        ("/opt/venv/bin/python3.12", "-I", "-X", "dev", "-m", "core.kernel"),
        ("/opt/venv/bin/python3", "-W", "error", "-B", "-m", "core.kernel"),
        ("/opt/venv/bin/python3", "-Xdev", "-IB", "-m", "core.kernel"),
        ("/opt/venv/bin/python3", "/opt/venv/bin/ns-bos"),
    ],
)
def test_a_kernel_is_known_however_python_was_started(master, capsys, argv):
    process({"NGARI_DATA_DIR": str(master)}, argv=argv)
    capsys.readouterr()
    assert posture.cli(["--json", "--pid", str(KERNEL_PID)], {}, PROC, SYS) == 1
    assert json.loads(capsys.readouterr().out)["environment"] == f"pid {KERNEL_PID}"


def test_a_process_that_does_not_exist_is_refused(master, capsys):
    assert "process 99 cannot be read (No such file or directory)" in refused(
        ["--pid", "99"], capsys, dict(os.environ)
    )


@pytest.mark.parametrize("missing", ["environ", "cmdline"])
def test_a_process_whose_files_cannot_be_read_is_refused(master, capsys, missing):
    process({"NGARI_DATA_DIR": str(master)})
    (PROC / str(KERNEL_PID) / missing).unlink()
    err = refused(["--pid", str(KERNEL_PID)], capsys, dict(os.environ))
    assert f"the {missing} of process {KERNEL_PID} cannot be read" in err


@pytest.mark.parametrize("pid", ["0", "-1"])
def test_a_number_that_is_no_process_id_is_refused(master, capsys, pid):
    (PROC / "self").mkdir()
    process({"NGARI_DATA_DIR": str(master)}, pid="-1")
    process({"NGARI_DATA_DIR": str(master)}, pid="0")
    assert f"{pid} is not a process id" in refused(["--pid", pid], capsys)


def test_a_kernel_on_another_data_directory_is_refused(master, tmp_path, capsys):
    process({"NGARI_DATA_DIR": str(tmp_path / "elsewhere")})
    err = refused(["--pid", str(KERNEL_PID), "--data-dir", str(master)], capsys)
    assert f"process {KERNEL_PID} runs on the data directory" in err
    assert "not the one given with --data-dir" in err


def test_the_same_directory_by_another_name_is_taken(master, tmp_path, capsys):
    (tmp_path / "link").symlink_to(master)
    process({"NGARI_DATA_DIR": str(tmp_path / "link")})
    capsys.readouterr()
    assert (
        posture.cli(
            ["--pid", str(KERNEL_PID), "--data-dir", str(master)], {}, PROC, SYS
        )
        == 1
    )


def test_the_report_is_of_the_kernels_data_directory(master, tmp_path, capsys):
    """The shell names another directory, and the kernel's is reported."""
    process({"NGARI_DATA_DIR": str(master)})
    capsys.readouterr()
    posture.cli(
        ["--json", "--pid", str(KERNEL_PID)], {"NGARI_DATA_DIR": str(tmp_path)}, PROC
    )
    assert json.loads(capsys.readouterr().out)["data_directory"] == str(master)


def test_a_kernel_with_no_data_directory_setting_uses_its_home(
    master, tmp_path, capsys
):
    home = tmp_path / "home"
    (home / ".ngari").mkdir(parents=True)
    (home / ".ngari" / "kernel").symlink_to(master)
    process({"HOME": str(home)}, data=master)
    capsys.readouterr()
    posture.cli(["--json", "--pid", str(KERNEL_PID)], {}, PROC, SYS)
    found = json.loads(capsys.readouterr().out)
    assert found["data_directory"] == str(home / ".ngari" / "kernel")
    assert found["checks"][0]["status"] == PASS


def test_a_kernel_whose_data_directory_cannot_be_told_is_refused(master, capsys):
    process({"NGARI_AIR_GAP": "1"})
    args = ["--pid", str(KERNEL_PID), "--data-dir", str(master)]
    assert "names no data directory" in refused(args, capsys, dict(os.environ))
    process({"NGARI_DATA_DIR": "data"})
    assert "is not an absolute path" in refused(args, capsys, dict(os.environ))


def test_a_real_process_that_is_not_the_kernel_is_refused(master, capsys):
    """Read from the real /proc: this test process, and one that only waits."""
    waiting = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        for pid in (os.getpid(), waiting.pid):
            capsys.readouterr()
            assert posture.cli(["--pid", str(pid)], dict(os.environ)) == 2
            assert f"process {pid} is not a Python process running core.kernel" in (
                capsys.readouterr().err
            )
    finally:
        waiting.kill()
        waiting.wait()


# A process with the kernel's command line that takes the lock the kernel
# takes on its data directory, in the same way.
STAND_IN = """
import fcntl, os, time
lock = open(os.path.join(os.environ["NGARI_DATA_DIR"], "kernel.lock"), "a+")
if os.environ.get("TAKE_LOCK", "1") == "1":
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
print("locked", flush=True)
time.sleep(60)
"""


def test_a_real_look_alike_that_does_not_hold_the_lock_is_refused(
    master, tmp_path, capsys
):
    """Read from the real /proc: the command line and the environment are
    the kernel's and the lock on the data directory is not held."""
    package = tmp_path / "stand-in" / "core" / "kernel"
    package.mkdir(parents=True)
    (package / "__main__.py").write_text(STAND_IN)
    running = subprocess.Popen(
        [sys.executable, "-m", "core.kernel"],
        cwd=tmp_path / "stand-in",
        env={"NGARI_DATA_DIR": str(master), "TAKE_LOCK": "0"},
        stdout=subprocess.PIPE,
    )
    try:
        assert running.stdout.readline() == b"locked\n"
        capsys.readouterr()
        assert posture.cli(["--json", "--pid", str(running.pid)], {}) == 2
        out = capsys.readouterr()
    finally:
        running.kill()
        running.wait()
    assert out.out == ""
    assert out.err == (
        f"ns-bos posture: process {running.pid} does not hold the lock on "
        f"{master / 'kernel.lock'}, so it is not the kernel running on that data "
        "directory; no report is made\n"
    )


def test_a_real_process_started_as_the_kernel_is_read(master, tmp_path, capsys):
    """Read from the real /proc: a process whose command line is the
    kernel's, started with the air gap off in a shell that has it on."""
    package = tmp_path / "stand-in" / "core" / "kernel"
    package.mkdir(parents=True)
    (package / "__main__.py").write_text(STAND_IN)
    time.sleep(1.1)  # the store's last start is over a second before this one
    running = subprocess.Popen(
        [sys.executable, "-m", "core.kernel"],
        cwd=tmp_path / "stand-in",
        env={"NGARI_DATA_DIR": str(master), "NGARI_AIR_GAP": "0"},
        stdout=subprocess.PIPE,
    )
    try:
        assert running.stdout.readline() == b"locked\n"
        capsys.readouterr()
        code = posture.cli(["--json", "--pid", str(running.pid)], dict(os.environ))
        found = json.loads(capsys.readouterr().out)
        started = posture.process_start(running.pid)
    finally:
        running.kill()
        running.wait()
    checks = {c["name"]: c for c in found["checks"]}
    assert found["environment"] == f"pid {running.pid}"
    assert checks["air_gap"]["status"] == FAIL
    assert checks["air_gap"]["environment"] == f"pid {running.pid}"
    # The start on record is older than this process, which wrote none.
    assert checks["key_provider"]["status"] == UNVERIFIED
    assert time.time() - 60 < started <= time.time()
    assert code == 1


def test_a_setting_named_twice_is_read_as_the_first(master):
    entry = PROC / str(process({"NGARI_DATA_DIR": str(master)}))
    (entry / "environ").write_bytes(b"A=1\0A=2\0=x\0bare\0B=a=b\0")
    assert posture.kernel_environment(KERNEL_PID, PROC) == {"A": "1", "B": "a=b"}


# -- agent state that may be in the clear ----------------------------------------------------------


@pytest.fixture
def encrypted_state(tmp_path, monkeypatch):
    """A store whose kernel wrote a registry, a task and a message, all
    encrypted."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("NGARI_ENCRYPT_STATE", "1")
    kernel = NSBOSKernel()
    agent = kernel.register_agent("CEO", "strategic")
    kernel.create_task(agent, "report", {"q": 1})
    kernel.publish_event("orders", {"n": 1})
    return tmp_path


def _state(capsys):
    return report([], capsys)[2]["agent_state_encryption"]


def test_a_set_aside_state_file_fails_the_check(encrypted_state, capsys):
    assert _state(capsys)["status"] == PASS
    aside = encrypted_state / "agents" / "registry" / "registry.json.corrupt-20261101"
    aside.write_text('{"1": {"config": {"name": "CEO"}}}')
    assert _state(capsys) == {
        "name": "agent_state_encryption",
        "status": FAIL,
        "reason": "on, but 1 set-aside files may hold plaintext state "
        "(registry/registry.json.corrupt-20261101)",
        "environment": None,
    }


def test_a_temporary_state_file_fails_the_check(encrypted_state, capsys):
    for name in (".tasks.json.1.tmp", ".tasks.json.2.tmp"):
        (encrypted_state / "agents" / "tasks" / name).write_text("{}")
    found = _state(capsys)
    assert found["status"] == FAIL
    assert found["reason"] == (
        "on, but 2 temporary files may hold plaintext state "
        "(tasks/.tasks.json.1.tmp, ...)"
    )


def _message(data: Path) -> Path:
    (found,) = (data / "agents" / "comm").glob("*.enc.json")
    return found


def test_a_message_named_as_encrypted_that_is_plaintext_fails_the_check(
    encrypted_state, capsys
):
    message = _message(encrypted_state)
    message.write_text(json.dumps({"topic": "orders", "payload": {"n": 1}}))
    found = _state(capsys)
    assert found["status"] == FAIL
    assert found["reason"] == (
        "on, but 1 messages named as encrypted are not encrypted envelopes "
        f"({message.name})"
    )


def test_a_message_that_only_mentions_the_format_is_not_an_envelope(
    encrypted_state, capsys
):
    _message(encrypted_state).write_text(
        json.dumps({"payload": {"format": "ngari-encrypted-v1"}})
    )
    assert _state(capsys)["status"] == FAIL


def test_an_envelope_another_tool_rewrote_is_an_envelope(encrypted_state, capsys):
    message = _message(encrypted_state)
    envelope = json.loads(message.read_text())
    padding = {"note": "x" * 1000}
    message.write_text(json.dumps({**padding, **envelope}, indent=2))
    assert _state(capsys)["status"] == PASS


def test_a_message_name_that_is_a_link_is_not_followed(encrypted_state, capsys):
    message = _message(encrypted_state)
    real = message.with_name("kept")
    message.rename(real)
    message.symlink_to(real)
    found = _state(capsys)
    assert found["status"] == FAIL
    assert (
        "1 messages named as encrypted are not encrypted envelopes" in found["reason"]
    )


@pytest.mark.parametrize(
    "where", ["message", "registry/registry.json", "tasks/tasks.json"]
)
def test_state_that_is_a_pipe_is_not_waited_on(encrypted_state, capsys, where):
    path = (
        _message(encrypted_state)
        if where == "message"
        else encrypted_state / "agents" / where
    )
    path.unlink()
    os.mkfifo(path)
    _, _, checks = report([], capsys)
    found = checks["agent_state_encryption"]
    assert found["status"] == FAIL
    assert found["reason"] == (
        "not read: 1 agent state files are not regular files "
        f"({path.relative_to(encrypted_state / 'agents')})"
    )
    if where.startswith("registry"):
        assert checks["agent_manifests"]["status"] == FAIL
        assert checks["agent_manifests"]["reason"].endswith(
            "registry.json is not a regular file"
        )


def test_an_audit_log_that_is_a_pipe_is_not_waited_on(master, capsys):
    log = master / "sovereign" / "audit" / "sovereign_audit.log"
    log.unlink()
    os.mkfifo(log)
    _, _, checks = report([], capsys)
    assert checks["audit_log"]["status"] == FAIL
    assert checks["audit_log"]["reason"] == f"not verified: {log} is not a regular file"


def test_every_state_problem_is_named_in_one_line(encrypted_state, capsys):
    comm = encrypted_state / "agents" / "comm"
    _message(encrypted_state).write_text("{}")
    (comm / "orders_20261101_000000.json").write_text("{}")
    (comm / ".x.tmp").write_text("{}")
    (comm / "y.corrupt-1").write_text("{}")
    reason = _state(capsys)["reason"]
    assert reason.startswith(
        "on, but 1 agent state files are plaintext (3 encrypted); `state encrypt` "
        "converts them; 1 messages named as encrypted"
    )
    assert "; 1 set-aside files may hold" in reason
    assert "; 1 temporary files may hold" in reason


def test_the_setting_alone_is_unverified_in_the_shell_and_files_are_not(
    master, encrypted_state, capsys, monkeypatch
):
    # Encrypted files are there whatever the environment says.
    found = report([], capsys, shell=True)[2]["agent_state_encryption"]
    assert (found["status"], found["environment"]) == (PASS, None)
    # A store with no state yet is encrypted only if the kernel is set so.
    monkeypatch.setenv("NGARI_DATA_DIR", str(master))
    found = report([], capsys, shell=True)[2]["agent_state_encryption"]
    assert (found["status"], found["environment"]) == (UNVERIFIED, "shell")
    found = report([], capsys)[2]["agent_state_encryption"]
    assert (found["status"], found["environment"]) == (PASS, f"pid {KERNEL_PID}")


# -- the key file is read as the file provider would leave it, and left ---------------------------


def test_a_key_file_and_directory_stricter_than_the_provider_asks_pass(master, capsys):
    keys = master / "sovereign" / "keys"
    (keys / "master.key").chmod(0o400)
    keys.chmod(0o500)
    try:
        _, _, checks = report([], capsys)
        assert checks["key_provider"]["status"] == PASS
        assert checks["audit_log"]["status"] == PASS
        assert stat.S_IMODE(keys.stat().st_mode) == 0o500
        assert stat.S_IMODE((keys / "master.key").stat().st_mode) == 0o400
    finally:
        keys.chmod(0o700)


def test_reading_the_key_leaves_the_change_time_of_its_directory(master, capsys):
    keys = master / "sovereign" / "keys"
    before = keys.stat().st_ctime_ns, (keys / "master.key").stat().st_ctime_ns
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == PASS
    assert before == (keys.stat().st_ctime_ns, (keys / "master.key").stat().st_ctime_ns)


def test_a_key_file_that_holds_no_key_fails_the_provider(master, capsys):
    (master / "sovereign" / "keys" / "master.key").write_bytes(b"not a key")
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert "master key is not a valid Fernet key" in checks["key_provider"]["reason"]


# -- the passphrase prompt ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ending", "reason"),
    [
        (EOFError, "no passphrase was given at the prompt"),
        (KeyboardInterrupt, "interrupted before the key was read"),
    ],
)
def test_a_prompt_that_is_ended_fails_the_provider_and_the_report_is_made(
    with_keystore, capsys, monkeypatch, ending, reason
):
    def ended(confirm):
        raise ending

    monkeypatch.delenv("NGARI_PASSPHRASE_FILE")
    monkeypatch.setattr(sys.modules["data_plane.passphrase"], "_from_terminal", ended)
    code, _, checks = report([], capsys)
    assert list(checks) == CHECKS
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"] == f"passphrase: key not read: {reason}"
    assert checks["audit_log"]["status"] == FAIL
    assert code == 1


# -- an error the command does not expect -------------------------------------------------------------


@pytest.mark.parametrize("command", ["posture", "aibom"])
def test_an_internal_error_exits_3_with_one_fixed_line(
    master, capsys, monkeypatch, command
):
    def broken(args):
        raise RuntimeError(f"detail of {master}")

    flat = __import__(command)
    monkeypatch.setattr(flat, "cli", broken)
    capsys.readouterr()
    with pytest.raises(SystemExit) as stop:
        kernel_mod.main([command, "--json"])
    out = capsys.readouterr()
    assert stop.value.code == 3
    assert out.out == ""
    assert out.err == f"ns-bos {command}: internal error; the report is not complete\n"


def test_a_usage_error_through_main_is_still_2(master, capsys):
    with pytest.raises(SystemExit) as stop:
        kernel_mod.main(["posture", "--nope"])
    assert stop.value.code == 2


# -- what can be said of the TPM ---------------------------------------------------------------------


def _bound(capsys):
    return report([], capsys)[2]["key_hardware_bound"]


def _tools_run(monkeypatch) -> list[str]:
    """Every tpm2 tool the provider runs from here on, as it is run."""
    flat = sys.modules["data_plane.tpm"]
    real = flat._Session._exec
    ran = []

    def recording(self, tool, args, stdin, secret):
        ran.append(tool)
        return real(self, tool, args, stdin, secret)

    monkeypatch.setattr(flat._Session, "_exec", recording)
    return ran


def test_the_report_runs_no_tool_against_the_tpm_but_the_unseal(
    everything, capsys, monkeypatch
):
    """What the provider's own unseal of the key-encryption key and its read of
    the node's public key run is all that runs, and the one unseal session
    reads the manufacturer once. The identity read is never run."""
    flat = sys.modules["data_plane.tpm"]

    def never(self):
        raise AssertionError("the TPM is asked for its identity")

    monkeypatch.setattr(flat.TPMKeyProvider, "identity", never)
    ran = _tools_run(monkeypatch)
    provider = flat.TPMKeyProvider.from_env(
        everything / "sovereign" / "keys", dict(os.environ)
    )
    provider.working_keys(may_create=False)
    unseal = list(ran)
    assert "tpm2_unseal" in unseal
    ran.clear()
    provider.node_public_key()
    node_key = list(ran)
    ran.clear()
    code, _, checks = report([], capsys)
    # the one unseal, and one read of the node's public key for the checkpoints
    assert ran == unseal + node_key
    # the manufacturer is read in the unseal's own session: one more call
    assert ran.count("tpm2_getcap") == 1 and unseal.count("tpm2_getcap") == 1
    assert checks["key_hardware_bound"]["status"] == UNVERIFIED
    assert code == 0


def test_a_tpm_device_the_kernel_lists_is_unverified(everything, capsys):
    assert _bound(capsys)["status"] == UNVERIFIED
    assert posture.tpm_device(HARDWARE_TCTI, SYS) == (UNVERIFIED, LISTED)
    assert posture.tpm_device("libtss2-tcti-device.so.0:/dev/null", SYS) == (
        UNVERIFIED,
        LISTED,
    )
    assert posture.tpm_device("libtss2-tcti-device.so:/dev/null", SYS)[0] == UNVERIFIED


def test_a_device_listed_through_the_resource_manager_class_is_unverified():
    tpm_in_sysfs("tpmrm0", group="tpmrm", device="/dev/zero")
    assert posture.tpm_device("device:/dev/zero", SYS)[0] == UNVERIFIED
    assert posture.tpm_device("device:/dev/zero,opt=1", SYS)[0] == UNVERIFIED


@pytest.mark.parametrize(
    "tcti",
    ["tabrmd:bus_type=system", "tabrmd", "libtss2-tcti-tabrmd.so.0:bus_type=system"],
)
def test_tabrmd_hides_the_tpm_and_is_unverified(everything, capsys, monkeypatch, tcti):
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider.describe
    monkeypatch.setattr(
        flat.TPMKeyProvider, "describe", lambda self: {**real(self), "tcti": tcti}
    )
    assert _bound(capsys) == {
        "name": "key_hardware_bound",
        "status": UNVERIFIED,
        "reason": "the TPM is reached through tabrmd, a resource manager that hides "
        "whether a hardware device is behind it",
        "environment": f"pid {KERNEL_PID}",
    }
    assert run(["--strict"], capsys)[0] == 1


@pytest.mark.parametrize(
    ("tcti", "listed_under", "reason"),
    [
        # swtpm behind a CUSE device: a character device no TPM class lists.
        ("device:/dev/zero", "platform/STM0125:00",
         "no: /dev/zero is not a TPM device listed under"),
        # A vtpm proxy: listed, under the virtual devices.
        ("device:/dev/null", "virtual", "no: /dev/null is a virtual device (tpm0)"),
        ("device:/etc/hostname", "platform/x", "no: /etc/hostname is not a character device"),
        ("device:/dev/absent-tpm", "platform/x", "no: /dev/absent-tpm is not read"),
        ("device:tpm0", "platform/x", "no: the device TCTI names no absolute device path"),
        ("device", "platform/x", "no: the device TCTI names no absolute device path"),
        ("swtpm:host=localhost,port=2321", "platform/x",
         "no: the TPM is reached through swtpm, which is not a hardware device"),
        ("mssim:host=localhost", "platform/x",
         "no: the TPM is reached through mssim, which is not a hardware device"),
        ("libtpms:/var/lib/state", "platform/x",
         "no: the TPM is reached through libtpms, which is not a hardware device"),
        ("libtss2-tcti-swtpm.so.0:host=localhost", "platform/x",
         "no: the TPM is reached through swtpm, which is not a hardware device"),
        ("device.so.evil/x:/dev/null", "platform/x",
         "no: the TPM is reached through device.so.evil/x, which is not"),
    ],
)  # fmt: skip
def test_a_tpm_that_is_not_a_listed_device_fails(
    soft_tpm, tmp_path, capsys, monkeypatch, tcti, listed_under, reason
):
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider.describe
    monkeypatch.setattr(
        flat.TPMKeyProvider,
        "describe",
        lambda self: {**real(self), "hardware_bound": True, "tcti": tcti},
    )
    tpm_in_sysfs(under=listed_under)
    sealed_store(soft_tpm, tmp_path, monkeypatch)
    found = _bound(capsys)
    assert found["status"] == FAIL
    assert found["reason"].startswith(reason)


def _listed_device_with(monkeypatch, maker):
    """The provider names a listed device TCTI; the TPM names maker, or, with
    None, what the software TPM really says."""
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider.describe
    monkeypatch.setattr(
        flat.TPMKeyProvider,
        "describe",
        lambda self: {**real(self), "hardware_bound": True, "tcti": HARDWARE_TCTI},
    )
    if maker is not None:
        maker_named(monkeypatch, maker)
    tpm_in_sysfs()


def test_the_software_tpm_behind_a_device_tcti_is_not_a_pass(
    soft_tpm, tmp_path, capsys, monkeypatch
):
    """The software TPM names itself: IBM, with the vendor string of the
    software TPM. Whatever TCTI the provider names, that is a fail."""
    _listed_device_with(monkeypatch, None)
    sealed_store(soft_tpm, tmp_path, monkeypatch)
    found = _bound(capsys)
    assert found["status"] == FAIL
    assert found["reason"] == (
        "no: the TPM reports manufacturer IBM and vendor string SW TPM, the "
        "software TPM"
    )


def test_the_software_tpm_through_its_own_tcti_is_never_a_pass(
    soft_tpm, tmp_path, capsys, monkeypatch
):
    sealed_store(soft_tpm, tmp_path, monkeypatch)
    assert _bound(capsys)["status"] in (FAIL, UNVERIFIED)


@pytest.mark.parametrize(
    ("maker", "status", "reason"),
    [
        ({"id": "SIM0", "vendor": ""}, FAIL, "no: the TPM reports manufacturer SIM0, a simulator or test ID"),
        ({"id": "TST7", "vendor": ""}, FAIL, "no: the TPM reports manufacturer TST7, a simulator or test ID"),
        ({"id": "IBM", "vendor": "SW TPM"}, FAIL,
         "no: the TPM reports manufacturer IBM and vendor string SW TPM, the software TPM"),
        ({"id": "IBM", "vendor": ""}, UNVERIFIED, "an ID that software and virtual TPMs use"),
        ({"id": "MSFT", "vendor": "xCG fTPM"}, UNVERIFIED, "an ID that software and virtual TPMs use"),
        ({"id": "GOOG", "vendor": ""}, UNVERIFIED, "an ID that software and virtual TPMs use"),
        ({"id": "ARM", "vendor": ""}, UNVERIFIED, "an ID that software and virtual TPMs use"),
        ({"id": "NVDA", "vendor": ""}, UNVERIFIED, "which is not in the registry read"),
        ({"id": "", "vendor": ""}, UNVERIFIED, "which is not in the registry read"),
        ({"id": "STM", "vendor": ""}, UNVERIFIED, "reports maker STM (vendor \"\")"),
        ({"id": "IFX", "vendor": "SLB9672"}, UNVERIFIED, "reports maker IFX (vendor SLB9672)"),
        ({"id": "NTC", "vendor": ""}, UNVERIFIED, "reports maker NTC (vendor \"\")"),
        ({"id": "IFX", "vendor": "SW TPM"}, FAIL, "vendor string SW TPM, the software TPM"),
        ({"id": "STM", "vendor": "sw  tpm"}, FAIL, "vendor string sw  tpm, the software TPM"),
    ],
)  # fmt: skip
def test_what_the_maker_shows_of_a_listed_device(
    soft_tpm, tmp_path, capsys, monkeypatch, maker, status, reason
):
    _listed_device_with(monkeypatch, maker)
    sealed_store(soft_tpm, tmp_path, monkeypatch)
    found = _bound(capsys)
    assert found["status"] == status
    assert reason in found["reason"]


def test_the_vendor_sets_are_the_registry_tables():
    """The three sets, as data, against TCG TPM Vendor ID Registry 1.08."""
    assert posture._MAKER_SIMULATOR == {f"SIM{n}" for n in range(8)} | {
        f"TST{n}" for n in range(8)
    }
    assert posture._MAKER_UNDECIDED == {"IBM", "MSFT", "GOOG", "ARM"}
    assert posture._MAKER_PRODUCT == {
        "AMD", "ANT", "ATML", "BRCM", "CSCO", "FLYS", "ROCC", "HPI", "HPE",
        "HISI", "IFX", "INTC", "LEN", "NSM", "NTZ", "NSG", "NTC", "QCOM",
        "SMSN", "SECE", "SNS", "SMSC", "STM", "TXN", "WEC", "SEAL",
    }  # fmt: skip
    assert not posture._MAKER_PRODUCT & posture._MAKER_UNDECIDED
    assert not posture._MAKER_PRODUCT & posture._MAKER_SIMULATOR


@pytest.mark.parametrize("ident", sorted(posture._MAKER_PRODUCT))
def test_no_maker_in_the_product_table_is_a_pass(ident):
    kind = posture.maker_class({"id": ident, "vendor": ""})
    assert kind == "product"
    assert posture.maker_status({"id": ident, "vendor": ""})[0] == UNVERIFIED


def test_a_symlinked_device_path_is_not_a_device(tmp_path):
    tpm_in_sysfs()
    path = tmp_path / "tpm0"
    path.symlink_to("/dev/null")
    assert posture.tpm_device(f"device:{path}", SYS) == (
        FAIL,
        f"no: {path} is a link, not a device node",
    )


def test_a_listed_device_of_a_product_maker_in_a_shell_is_still_only_unverified(
    everything, capsys
):
    found = report([], capsys, shell=True)[2]["key_hardware_bound"]
    assert found["status"] == UNVERIFIED
    assert found["reason"] == CLAIM.format(maker="NTC", vendor='""')


def test_a_maker_that_was_not_read_is_unverified(
    soft_tpm, tmp_path, capsys, monkeypatch
):
    flat = sys.modules["data_plane.tpm"]
    _listed_device_with(monkeypatch, None)
    monkeypatch.setattr(
        flat.TPMKeyProvider, "_read_maker", staticmethod(lambda run: None)
    )
    sealed_store(soft_tpm, tmp_path, monkeypatch)
    found = _bound(capsys)
    assert found["status"] == UNVERIFIED
    assert found["reason"] == f"{LISTED}; the TPM's manufacturer was not read"


def test_a_passing_maker_does_not_pass_a_tabrmd_tcti(everything, capsys, monkeypatch):
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider.describe
    monkeypatch.setattr(
        flat.TPMKeyProvider,
        "describe",
        lambda self: {**real(self), "tcti": "tabrmd:bus_type=system"},
    )
    assert _bound(capsys)["status"] == UNVERIFIED


def _getcap_fails(monkeypatch, how):
    flat = sys.modules[TPMKeyProvider.__module__]
    real = flat._Session._exec

    def exec_(self, tool, args, stdin, secret):
        if tool == "tpm2_getcap":
            return how(tool)
        return real(self, tool, args, stdin, secret)

    monkeypatch.setattr(flat._Session, "_exec", exec_)


def _fails(tool):
    raise sys.modules[TPMKeyProvider.__module__].KeyProviderError(f"{tool} failed")


@pytest.mark.parametrize("how", [_fails, lambda tool: b"not a getcap listing"])
def test_a_maker_read_that_fails_does_not_break_the_unseal(
    soft_tpm, tmp_path, monkeypatch, how
):
    keys = tmp_path / "data" / "sovereign" / "keys"
    provider = TPMKeyProvider(keys, tcti=soft_tpm)
    key = provider.load_or_create()
    _getcap_fails(monkeypatch, how)
    again = TPMKeyProvider(keys, tcti=soft_tpm)
    assert again.unseal() == key
    assert again.tpm_maker is None


def test_the_maker_is_read_in_the_unseal_and_a_failed_unseal_forgets_it(
    soft_tpm, other_tpm, tmp_path
):
    keys = tmp_path / "data" / "sovereign" / "keys"
    provider = TPMKeyProvider(keys, tcti=soft_tpm)
    provider.load_or_create()
    assert provider.tpm_maker is None
    provider.unseal()
    assert provider.tpm_maker == {"id": "IBM", "vendor": "SW TPM"}
    provider.tcti = other_tpm  # another TPM: the key is not its own
    with pytest.raises(sys.modules[TPMKeyProvider.__module__].KeyProviderError):
        provider.unseal()
    assert provider.tpm_maker is None


def test_the_maker_of_a_key_encryption_key_unseal_reaches_the_provider(
    soft_tpm, tmp_path, monkeypatch
):
    sealed_store(soft_tpm, tmp_path, monkeypatch)
    provider = TPMKeyProvider(tmp_path / "data" / "sovereign" / "keys", tcti=soft_tpm)
    assert provider.tpm_maker is None
    provider.unseal_kek()
    assert provider.tpm_maker == {"id": "IBM", "vendor": "SW TPM"}


GETCAP = """TPM2_PT_MANUFACTURER:
  raw: {m}
  value: "x"
TPM2_PT_VENDOR_STRING_1:
  raw: {v1}
  value: "x"
TPM2_PT_VENDOR_STRING_2:
  raw: {v2}
  value: "x"
"""


@pytest.mark.parametrize(
    ("text", "expect"),
    [
        (GETCAP.format(m="0x49424D00", v1="0x53572020", v2="0x2054504D"),
         {"id": "IBM", "vendor": "SW TPM"}),
        (GETCAP.format(m="0x4E544300", v1="0x0", v2="0x0"), {"id": "NTC", "vendor": ""}),
        (GETCAP.format(m="0x53544D20", v1="0x0", v2="0x0"), {"id": "STM", "vendor": ""}),
        (GETCAP.format(m="0x0", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0x20202020", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0xFFFFFFFF", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0x4142430A", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0x49004658", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0x494658", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0x49460058", v1="0x0", v2="0x0"), None),
        (GETCAP.format(m="0x49465820", v1="0x0", v2="0x0"), {"id": "IFX", "vendor": ""}),
        (GETCAP.format(m="IBM", v1="0x0", v2="0x0"), None),
        ("TPM2_PT_FAMILY_INDICATOR:\n  raw: 0x322E3000\n", None),
        ("", None),
    ],
)  # fmt: skip
def test_the_maker_is_read_from_the_raw_words(text, expect):
    assert sys.modules[TPMKeyProvider.__module__].parse_maker(text) == expect


# -- the process is the kernel that holds the data directory -----------------------------------------


def _refused_for_the_lock(master, capsys):
    err = refused(["--pid", str(KERNEL_PID)], capsys)
    assert (
        f"process {KERNEL_PID} does not hold the lock on {master / 'kernel.lock'}"
        in err
    )


def test_a_look_alike_that_does_not_hold_the_lock_is_refused(master, capsys):
    process({"NGARI_DATA_DIR": str(master)}, locked=False)
    (master / "kernel.lock").touch()
    _refused_for_the_lock(master, capsys)


@pytest.mark.parametrize(
    "line",
    [
        {"pid": KERNEL_PID + 1},  # the real kernel holds it
        {"pid": KERNEL_PID, "mode": "READ"},
        {"pid": KERNEL_PID, "kind": "POSIX"},
        {"pid": KERNEL_PID, "waiting": True},
    ],
)
def test_a_lock_that_is_not_the_kernels_does_not_count(master, capsys, line):
    process({"NGARI_DATA_DIR": str(master)})
    (PROC / "locks").write_text(lock_line(data=master, **line))
    _refused_for_the_lock(master, capsys)


def test_a_lock_on_another_file_does_not_count(master, tmp_path, capsys):
    process({"NGARI_DATA_DIR": str(master)})
    (tmp_path / "kernel.lock").touch()
    (PROC / "locks").write_text(lock_line(KERNEL_PID, tmp_path))
    _refused_for_the_lock(master, capsys)


def test_the_kernels_lock_is_found_among_other_locks(master, capsys):
    process({"NGARI_DATA_DIR": str(master)})
    (PROC / "locks").write_text(
        "1: POSIX  ADVISORY  WRITE 7 00:1a:99 0 EOF\n"
        + lock_line(KERNEL_PID, master).replace("1:", "2:", 1)
        + "2: -> FLOCK  ADVISORY  WRITE 8 00:1a:99 0 EOF\n\n"
    )
    capsys.readouterr()
    assert posture.cli(["--pid", str(KERNEL_PID)], {}, PROC, SYS) == 1


def test_a_lock_that_cannot_be_looked_up_is_refused(master, capsys):
    process({"NGARI_DATA_DIR": str(master)})
    (PROC / "locks").unlink()
    assert "cannot be confirmed" in refused(["--pid", str(KERNEL_PID)], capsys)
    (PROC / "locks").write_text(lock_line(KERNEL_PID, master))
    (master / "kernel.lock").unlink()
    assert "cannot be confirmed" in refused(["--pid", str(KERNEL_PID)], capsys)
    os.mkfifo(master / "kernel.lock")
    (PROC / "locks").write_text(lock_line(KERNEL_PID, master))
    assert "kernel.lock is not a regular file" in refused(
        ["--pid", str(KERNEL_PID)], capsys
    )


# -- what the kernel recorded when it started ---------------------------------------------------------


def test_a_kernel_that_recorded_the_air_gap_off_fails_an_environment_that_has_it_on(
    tmp_path, capsys, monkeypatch
):
    """The process named holds the lock and its environment has the air gap
    on, and the start the audit log last records had it off."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NGARI_AIR_GAP", "0")
    kernel = NSBOSKernel()
    kernel.start()
    kernel.stop()
    monkeypatch.delenv("NGARI_AIR_GAP")
    code, _, checks = report([], capsys)
    assert checks["air_gap"] == {
        "name": "air_gap",
        "status": FAIL,
        "reason": "on (NGARI_AIR_GAP unset); the kernel's record of its start has "
        "air_gap False, not True",
        "environment": f"pid {KERNEL_PID}",
    }
    assert checks["sandbox_requires_bwrap"]["status"] == FAIL
    assert code == 1
    # Required by its own setting, the sandbox does not rest on the air gap.
    monkeypatch.setenv("NGARI_SANDBOX_REQUIRE_BWRAP", "1")
    assert report([], capsys)[2]["sandbox_requires_bwrap"]["status"] == PASS


def test_a_start_recorded_under_another_provider_fails_the_provider(
    master, capsys, monkeypatch
):
    the_kernel_starts_now()
    _start(master, air_gap=True, provider="tpm2")
    found = report([], capsys)[2]["key_provider"]
    assert found["status"] == FAIL
    assert found["reason"].endswith(
        "; the kernel's record of its start has provider tpm2, not file"
    )


def test_a_start_record_whose_mac_does_not_check_is_not_taken(master, capsys):
    the_kernel_starts_now()
    _start(master, air_gap=True, key=audit_key(Fernet.generate_key()))
    _, _, checks = report([], capsys)
    for name in ("key_provider", "air_gap", "sandbox_requires_bwrap"):
        assert checks[name]["status"] == UNVERIFIED, name
        assert checks[name]["reason"].endswith(
            f"{NO_RECORD}{FIRST_NOT_TAKEN}its MAC does not check"
        )


def test_the_hardware_check_does_not_rest_on_what_a_start_recorded(
    soft_tpm, tmp_path, capsys, monkeypatch
):
    """The provider calls a key hardware-bound by the first word of the
    TCTI, so a start on `libtss2-tcti-device.so.0:...` records that it is
    not. The check reads the TCTI itself."""
    flat = sys.modules["data_plane.tpm"]
    real = flat.TPMKeyProvider.describe
    monkeypatch.setattr(
        flat.TPMKeyProvider,
        "describe",
        lambda self: {
            **real(self),
            "hardware_bound": False,
            "tcti": "libtss2-tcti-device.so.0:/dev/null",
        },
    )
    maker_named(monkeypatch, HARDWARE_MAKER)
    tpm_in_sysfs()
    data = sealed_store(soft_tpm, tmp_path, monkeypatch)
    assert b'"hardware_bound": false' in _start_lines(data)[-1]
    found = _bound(capsys)
    assert (found["status"], found["reason"]) == (
        UNVERIFIED,
        CLAIM.format(maker="NTC", vendor='""'),
    )


# -- a keystore the audit log does not vouch for ------------------------------------------------------


def test_an_older_keystore_put_back_fails_the_keystore_check(with_keystore, capsys):
    env = dict(os.environ)
    path = with_keystore / "sovereign" / "keys" / "keystore.json"
    older = path.read_bytes()
    assert report([], capsys)[2]["keystore"]["status"] == PASS
    assert keys_cli.cli(["rotate", "--purpose", "audit"], env) == 0
    found = report([], capsys)[2]["keystore"]
    assert found["status"] == PASS
    assert found["reason"].endswith(
        "opened by the passphrase provider and vouched for by the audit log"
    )
    path.write_bytes(older)
    path.chmod(0o600)
    found = report([], capsys)[2]["keystore"]
    assert found["status"] == FAIL
    assert (
        "opened by the passphrase provider, and the audit log does not vouch for "
        in (found["reason"])
    )
    assert found["reason"].endswith("; the kernel refuses to start on it")
    with pytest.raises(Exception, match="Refusing to start"):
        SovereignDataPlane(str(with_keystore / "sovereign"))


def test_the_keystore_check_names_the_environment_it_rests_on(with_keystore, capsys):
    found = report([], capsys, shell=True)[2]["keystore"]
    assert (found["status"], found["environment"]) == (UNVERIFIED, "shell")
    found = report([], capsys)[2]["keystore"]
    assert (found["status"], found["environment"]) == (PASS, f"pid {KERNEL_PID}")


# -- no file is waited on ------------------------------------------------------------------------------


def within(seconds, call, *args):
    """call(*args), failing the test when it takes longer than seconds."""
    import signal

    def late(signum, frame):
        raise AssertionError(f"not done in {seconds} seconds")

    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(seconds)
    try:
        return call(*args)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


def _fifo(path: Path):
    path.unlink(missing_ok=True)
    os.mkfifo(path)


def _to_dev_zero(path: Path):
    path.unlink(missing_ok=True)
    path.symlink_to("/dev/zero")


def _too_large(path: Path):
    with open(path, "wb") as f:
        f.truncate(posture._KEYS_FILE_MAX + 1)


@pytest.mark.parametrize("unsafe", [_fifo, _to_dev_zero])
@pytest.mark.parametrize(
    "where",
    [
        "audit/sovereign_audit.log",
        "audit/append-failed.json",
        "keys/keystore.json",
        "keys/kek.passphrase.json",
        "keys/kek.sealed",
        "keys/master.key.sealed",
        "keys/master.key",
        "keys/anything-else",
    ],
)
def test_a_store_with_a_keystore_and_a_file_that_never_ends_is_not_waited_on(
    with_keystore, capsys, unsafe, where
):
    path = with_keystore / "sovereign" / where
    unsafe(path)
    code, _, checks = within(5, report, [], capsys)
    wanted = f"{path} is not a regular file"
    assert checks["key_provider"]["status"] == FAIL
    assert checks["key_provider"]["reason"] == f"passphrase: key not read: {wanted}"
    assert checks["keystore"]["status"] == FAIL
    assert checks["keystore"]["reason"] == f"not read: {wanted}"
    assert checks["audit_log"]["status"] == FAIL
    assert checks["audit_log"]["reason"] == f"not verified: {wanted}"
    assert checks["pcr_policy"]["status"] == FAIL
    assert code == 1


@pytest.mark.parametrize("unsafe", [_fifo, _to_dev_zero, _too_large])
@pytest.mark.parametrize("name", ["master.key", "master.key.sealed", "kek.sealed"])
def test_a_key_file_that_never_ends_is_not_waited_on(master, capsys, unsafe, name):
    path = master / "sovereign" / "keys" / name
    unsafe(path)
    _, _, checks = within(5, report, [], capsys)
    assert checks["key_provider"]["status"] == FAIL
    assert str(path) in checks["key_provider"]["reason"]
    assert checks["audit_log"]["status"] == FAIL


def test_a_keys_directory_that_is_a_link_is_not_followed(master, tmp_path, capsys):
    keys = master / "sovereign" / "keys"
    keys.rename(tmp_path / "moved")
    keys.symlink_to(tmp_path / "moved")
    _, _, checks = report([], capsys)
    assert checks["key_provider"]["reason"] == f"file: key not read: {keys} is a link"


def test_a_master_key_file_over_the_limit_is_not_read_whole(master, capsys):
    """Within the limit of a file in keys/, and more than a key file holds."""
    key = master / "sovereign" / "keys" / "master.key"
    with open(key, "ab") as f:
        f.truncate(posture._SMALL_FILE_MAX + 1)
    found = report([], capsys)[2]["key_provider"]
    assert found["reason"] == f"file: key not read: {key} is over 65536 bytes"


def test_a_directory_in_keys_is_passed_over(master, capsys):
    (master / "sovereign" / "keys" / "kept").mkdir()
    assert report([], capsys)[2]["key_provider"]["status"] == PASS


# -- a passphrase file named from the kernel's working directory --------------------------------------


def test_a_relative_passphrase_file_is_found_from_the_kernels_directory(
    with_keystore, tmp_path, capsys, monkeypatch
):
    secret = Path(os.environ["NGARI_PASSPHRASE_FILE"])
    monkeypatch.setenv("NGARI_PASSPHRASE_FILE", secret.name)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    process(dict(os.environ))
    (PROC / str(KERNEL_PID) / "cwd").symlink_to(secret.parent)
    capsys.readouterr()
    posture.cli(["--json", "--pid", str(KERNEL_PID)], {}, PROC, SYS)
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["key_provider"]["status"] == PASS
    # Where the kernel was started cannot be read: nothing is guessed.
    (PROC / str(KERNEL_PID) / "cwd").unlink()
    assert f"the working directory of process {KERNEL_PID} cannot be read" in refused(
        ["--pid", str(KERNEL_PID)], capsys
    )


@pytest.mark.parametrize("unsafe", [_fifo, _to_dev_zero])
def test_a_passphrase_file_that_never_ends_is_not_waited_on(
    with_keystore, capsys, unsafe
):
    secret = Path(os.environ["NGARI_PASSPHRASE_FILE"])
    unsafe(secret)
    found = within(5, report, [], capsys)[2]["key_provider"]
    assert found["reason"] == (
        f"passphrase: key not read: {secret} is not a regular file"
    )


@pytest.mark.parametrize("missing", ["pub", "priv"])
def test_a_file_named_as_sealed_that_is_no_sealed_blob_fails_the_policy(
    everything, capsys, missing
):
    kek = everything / "sovereign" / "keys" / "kek.sealed"
    blob = json.loads(kek.read_text())
    assert blob["pcrs"] == PCRS
    del blob[missing]
    kek.with_name("master.key.sealed.copy").write_text(json.dumps(blob))
    found = report([], capsys)[2]["pcr_policy"]
    assert found["status"] == FAIL
    assert found["reason"] == f"1 {NOT_SEALED} (master.key.sealed.copy)"


def test_a_link_to_a_regular_file_is_not_followed_either(master, tmp_path, capsys):
    log = master / "sovereign" / "audit" / "sovereign_audit.log"
    log.rename(tmp_path / "moved.log")
    log.symlink_to(tmp_path / "moved.log")
    found = report([], capsys)[2]["audit_log"]
    assert found["status"] == FAIL
    assert found["reason"] == f"not verified: {log} is not a regular file"


# -- a key change in progress --------------------------------------------------------------------------


def _gone() -> int:
    """The id of a process that has ended."""
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    return done.pid


def _temporary(data, pid, content, name=".master.key.{pid}.ab12cd34.tmp") -> str:
    path = data / "sovereign" / "keys" / name.format(pid=pid)
    path.write_bytes(content)
    path.chmod(0o600)
    return path.name


def _sealed_blob(data, pcrs=PCRS) -> bytes:
    blob = json.loads((data / "sovereign" / "keys" / "kek.sealed").read_text())
    if pcrs is None:
        del blob["pcrs"]
    return json.dumps(blob).encode()


@pytest.mark.parametrize("writer", ["running", "gone"])
@pytest.mark.parametrize(
    "name",
    [".master.key.{pid}.ab12cd34.tmp", ".master.key.sealed.{pid}.ab12cd34.new",
     ".kek.sealed.{pid}.0f.new"],
)  # fmt: skip
def test_a_plaintext_key_in_a_temporary_file_fails_policy_and_hardware(
    everything, capsys, writer, name
):
    """What a killed write of the master key leaves in keys/: the key, in
    the clear, under a hidden name. It fails whether or not a writer runs."""
    pid = os.getpid() if writer == "running" else _gone()
    left = _temporary(everything, pid, Fernet.generate_key(), name)
    code, _, checks = report([], capsys)
    wanted = f"1 {NOT_SEALED} ({left})"
    assert (checks["pcr_policy"]["status"], checks["pcr_policy"]["reason"]) == (
        FAIL,
        wanted,
    )
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"] == f"no: {wanted}"
    assert code == 1


def _signal_refused(monkeypatch, pid):
    """Signalling pid is refused, as it is for another user's process."""
    real = os.kill

    def kill(target, signal):
        if target == pid:
            raise PermissionError(1, "Operation not permitted")
        return real(target, signal)

    monkeypatch.setattr(posture.os, "kill", kill)


@pytest.mark.parametrize("writer", ["init", "zero", "child", "another user's", "gone"])
def test_a_sealed_temporary_file_with_no_policy_fails_whoever_writes_it(
    everything, capsys, monkeypatch, writer
):
    """A blob that unseals on any boot fails under a temporary name too,
    whether or not the process its name gives is running."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        pid = {"init": 1, "zero": 0, "child": child.pid, "gone": _gone()}.get(writer)
        if pid is None:
            pid = 4000000
            _signal_refused(monkeypatch, pid)
        name = _temporary(
            everything,
            pid,
            _sealed_blob(everything, None),
            ".master.key.sealed.{pid}.ab12cd34.new",
        )
        code, _, checks = report([], capsys)
    finally:
        child.kill()
        child.wait()
    assert (checks["pcr_policy"]["status"], checks["pcr_policy"]["reason"]) == (
        FAIL,
        f"1 {UNBOUND} ({name})",
    )
    assert code == 1


@pytest.mark.parametrize("writer", ["this process", "another user's"])
def test_a_sealed_temporary_file_whose_writer_runs_is_a_change_in_progress(
    everything, capsys, monkeypatch, writer
):
    pid = os.getpid()
    if writer == "another user's":
        pid = 4000000
        _signal_refused(monkeypatch, pid)
    name = _temporary(everything, pid, _sealed_blob(everything))
    code, _, checks = report([], capsys)
    for check in ("pcr_policy", "key_hardware_bound"):
        assert checks[check] == {
            "name": check,
            "status": UNVERIFIED,
            "reason": f"1 {BEING_CHANGED} ({name})",
            "environment": f"pid {KERNEL_PID}",
        }
    assert code == 0
    assert run(["--strict"], capsys)[0] == 1


def test_an_empty_temporary_file_is_in_progress_only_while_its_writer_runs(
    everything, capsys
):
    name = _temporary(everything, os.getpid(), b"")
    assert report([], capsys)[2]["pcr_policy"]["reason"] == (
        f"1 {BEING_CHANGED} ({name})"
    )
    (everything / "sovereign" / "keys" / name).unlink()
    name = _temporary(everything, _gone(), b"")
    found = report([], capsys)[2]["pcr_policy"]
    assert (found["status"], found["reason"]) == (FAIL, f"1 {NOT_SEALED} ({name})")


def test_a_sealed_temporary_file_whose_writer_is_gone_is_left_behind(
    everything, capsys
):
    name = _temporary(everything, _gone(), _sealed_blob(everything))
    code, _, checks = report([], capsys)
    assert checks["pcr_policy"] == {
        "name": "pcr_policy",
        "status": UNVERIFIED,
        "reason": f"1 {LEFT_BEHIND} ({name})",
        "environment": f"pid {KERNEL_PID}",
    }
    assert checks["key_hardware_bound"]["reason"] == CLAIM.format(
        maker="NTC", vendor='""'
    )
    assert code == 0


def test_a_sealed_temporary_file_with_no_policy_whose_writer_is_gone_fails(
    everything, capsys
):
    name = _temporary(everything, _gone(), _sealed_blob(everything, None))
    code, _, checks = report([], capsys)
    assert (checks["pcr_policy"]["status"], checks["pcr_policy"]["reason"]) == (
        FAIL,
        f"1 {UNBOUND} ({name})",
    )
    assert code == 1


@pytest.mark.parametrize(
    "name", [".master.key.tmp", ".master.key.x.ab12.tmp", "master.key.{pid}.ab12.tmp"]
)
def test_a_name_that_is_not_a_writers_temporary_name_is_no_change_in_progress(
    everything, capsys, name
):
    """A sealed blob with no policy under a name no command writes."""
    left = _temporary(everything, os.getpid(), _sealed_blob(everything, None), name)
    found = report([], capsys)[2]["pcr_policy"]
    assert (found["status"], found["reason"]) == (FAIL, f"1 {UNBOUND} ({left})")


def test_a_failure_is_reported_before_a_change_in_progress(everything, capsys):
    _temporary(everything, os.getpid(), _sealed_blob(everything))
    _sealed_master_key(everything, None, "master.key.sealed.unusable-20261101T000000Z")
    found = report([], capsys)[2]["pcr_policy"]
    assert found["status"] == FAIL
    assert found["reason"] == (
        f"1 {UNBOUND} (master.key.sealed.unusable-20261101T000000Z)"
    )


# -- the record of a start is one that links and is of this process ---------------------------------


def _log(data):
    return data / "sovereign" / "audit" / "sovereign_audit.log"


def _start_lines(data) -> list[bytes]:
    return [
        line
        for line in _log(data).read_bytes().splitlines(keepends=True)
        if b'"action": "key_provider"' in line
    ]


def _by_the_record(capsys):
    checks = report([], capsys)[2]
    return {n: checks[n]["status"] for n in ("key_provider", "air_gap")}


def _master_audit_key(data):
    return audit_key((data / "sovereign" / "keys" / "master.key").read_bytes())


def _start(data, air_gap, provider="file", key=None):
    """Append the record a start of a data plane writes."""
    append_audit(
        _log(data),
        "key_provider",
        "system",
        provider,
        {"hardware_bound": False, "ok": True, "air_gap": air_gap, "fips": False},
        key or _master_audit_key(data),
    )


def test_the_kernels_own_record_is_taken_and_a_later_commands_is_not(master, capsys):
    """The kernel started with the air gap off. A command run later from a
    shell that has it on opened the store and wrote its own record."""
    the_kernel_starts_now()
    _start(master, air_gap=False)
    _start(master, air_gap=True)
    assert _by_the_record(capsys) == {"key_provider": PASS, "air_gap": FAIL}
    assert report([], capsys)[2]["air_gap"]["reason"] == (
        "on (NGARI_AIR_GAP unset); the kernel's record of its start has "
        "air_gap False, not True"
    )


def test_a_later_commands_record_does_not_fail_the_kernels(master, capsys):
    the_kernel_starts_now()
    _start(master, air_gap=True)
    _start(master, air_gap=False)
    _start(master, air_gap=True, provider="tpm2")
    assert _by_the_record(capsys) == {"key_provider": PASS, "air_gap": PASS}


def test_a_record_from_before_the_process_began_is_passed_over(master, capsys):
    _start(master, air_gap=False)
    the_kernel_starts_now()
    assert _by_the_record(capsys) == {"key_provider": UNVERIFIED, "air_gap": UNVERIFIED}
    _start(master, air_gap=True)
    assert _by_the_record(capsys) == {"key_provider": PASS, "air_gap": PASS}


def test_a_copy_of_an_older_start_record_put_into_the_log_is_not_taken(master, capsys):
    """A copy of an older record, whose MAC checks, is appended where the
    kernel's own would be. It links to nothing: it is not taken, and it is
    not passed over to reach a later record either."""
    older = _start_lines(master)[-1]
    assert b'"air_gap": true' in older
    the_kernel_starts_now()
    with open(_log(master), "ab") as f:
        f.write(older)
    assert _by_the_record(capsys) == {"key_provider": UNVERIFIED, "air_gap": UNVERIFIED}
    _start(master, air_gap=True)
    assert _by_the_record(capsys) == {"key_provider": UNVERIFIED, "air_gap": UNVERIFIED}
    assert report([], capsys)[2]["audit_log"]["status"] == FAIL


def test_a_start_record_that_does_not_link_to_the_entry_before_it_is_not_taken(
    master, capsys
):
    the_kernel_starts_now()
    kernel = NSBOSKernel()  # a start whose record has entries before it
    kernel.start()
    kernel.stop()
    assert _by_the_record(capsys) == {"key_provider": PASS, "air_gap": PASS}
    lines = _log(master).read_bytes().splitlines(keepends=True)
    at = lines.index(_start_lines(master)[-1])
    assert at > 0
    # The entry before the record is taken out: the record's MAC and hash
    # still check, and the entry it names is not the one before it.
    _log(master).write_bytes(b"".join(lines[: at - 1] + lines[at:]))
    assert _by_the_record(capsys) == {"key_provider": UNVERIFIED, "air_gap": UNVERIFIED}


def test_a_start_record_whose_content_is_not_what_was_written_is_not_taken(
    master, capsys
):
    the_kernel_starts_now()
    _start(master, air_gap=True)
    assert _by_the_record(capsys) == {"key_provider": PASS, "air_gap": PASS}
    record = _start_lines(master)[-1]
    entry = json.loads(record)
    entry["timestamp"] = "2099-01-01T00:00:00+00:00"
    _log(master).write_bytes(
        _log(master).read_bytes().replace(record, json.dumps(entry).encode() + b"\n")
    )
    assert _by_the_record(capsys) == {"key_provider": UNVERIFIED, "air_gap": UNVERIFIED}


def test_a_start_record_that_names_another_hash_than_its_own_is_not_taken(
    master, capsys
):
    """The content and the MAC are the record's; the hash it states is not."""
    the_kernel_starts_now()
    _start(master, air_gap=True)
    record = _start_lines(master)[-1]
    stated = json.loads(record)["hash"]
    _log(master).write_bytes(
        _log(master)
        .read_bytes()
        .replace(record, record.replace(stated.encode(), b"0" * 64))
    )
    assert _by_the_record(capsys) == {"key_provider": UNVERIFIED, "air_gap": UNVERIFIED}


def _started(seconds_from_now: float):
    """The process in the directory that stands for /proc started then."""
    boot = int(time.time()) - 1000
    (PROC / "stat").write_text(f"cpu 1 2\nbtime {boot}\nprocesses 5\n")
    ticks = int((time.time() + seconds_from_now - boot) * TICKS)
    (PROC / str(KERNEL_PID) / "stat").write_text(
        f"{KERNEL_PID} (python3) x) S 1 " + "0 " * 17 + f"{ticks} 0\n"
    )


def _with_start(capsys, seconds_from_now):
    process(dict(os.environ))
    _started(seconds_from_now)
    capsys.readouterr()
    posture.cli(["--json", "--pid", str(KERNEL_PID)], {}, PROC, SYS)
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    return checks["key_provider"], checks["air_gap"]


def test_a_start_record_older_than_the_process_is_not_taken(master, capsys):
    """The record is of an earlier start: this process wrote none."""
    provider, air_gap = _with_start(capsys, -60)
    assert (provider["status"], air_gap["status"]) == (PASS, PASS)
    provider, air_gap = _with_start(capsys, +60)
    assert (provider["status"], air_gap["status"]) == (UNVERIFIED, UNVERIFIED)
    assert air_gap["reason"] == (
        f"on (NGARI_AIR_GAP unset){NO_RECORD}every start record in the audit log is "
        "older than the process"
    )


@pytest.mark.parametrize("missing", ["stat", "4242/stat", "btime", "field"])
def test_a_process_whose_start_time_cannot_be_read_takes_no_record(
    master, capsys, missing
):
    process(dict(os.environ))
    _started(-60)
    if missing == "btime":
        (PROC / "stat").write_text("cpu 1 2\n")
    elif missing == "field":
        (PROC / str(KERNEL_PID) / "stat").write_text(f"{KERNEL_PID} (python3) S 1\n")
    else:
        (PROC / missing).unlink()
    assert posture.process_start(KERNEL_PID, PROC) is None
    capsys.readouterr()
    posture.cli(["--json", "--pid", str(KERNEL_PID)], {}, PROC, SYS)
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["air_gap"]["status"] == UNVERIFIED


def test_the_start_time_is_the_boot_time_plus_the_ticks(master):
    process({"NGARI_DATA_DIR": str(master)})
    (PROC / "stat").write_text("btime 1700000000\n")
    (PROC / str(KERNEL_PID) / "stat").write_text(
        f"{KERNEL_PID} (a) b) c) S 1 " + "0 " * 17 + f"{5 * TICKS + TICKS // 2} 9 9\n"
    )
    assert posture.process_start(KERNEL_PID, PROC) == 1700000005.5


# -- the audit log is opened as a regular file ----------------------------------------------------------


def test_the_look_at_the_log_for_entries_waits_on_nothing(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(OSError, match="not a regular file"):
        within(5, posture._has_entries, tmp_path / "pipe")
    (tmp_path / "real").write_text("{}\n")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        posture._has_entries(tmp_path / "link")
    assert posture._has_entries(tmp_path / "real") is True
    assert posture._has_entries(tmp_path / "absent") is False


@pytest.mark.parametrize(
    ("folder", "name"),
    [("backup", "master.key"), ("old", "kek.sealed"), ("master.key.old", None)],
)
def test_a_directory_in_keys_fails_policy_and_hardware_and_is_not_walked(
    everything, capsys, monkeypatch, folder, name
):
    """A copy of a key may be in it: a plaintext master key, or a sealed
    key-encryption key with no policy."""
    keys = everything / "sovereign" / "keys"
    (keys / folder).mkdir()
    if name:
        (keys / folder / name).write_bytes(Fernet.generate_key())
    opened = []
    real = posture.read_record
    monkeypatch.setattr(
        posture,
        "read_record",
        lambda path, limit: opened.append(path) or real(path, limit),
    )
    code, _, checks = report([], capsys)
    wanted = f"1 {NOT_WALKED} ({folder})"
    assert (checks["pcr_policy"]["status"], checks["pcr_policy"]["reason"]) == (
        FAIL,
        wanted,
    )
    assert checks["key_hardware_bound"]["status"] == FAIL
    assert checks["key_hardware_bound"]["reason"] == f"not shown: {wanted}"
    assert not [path for path in opened if (keys / folder) in Path(path).parents]
    assert code == 1


def test_a_directory_the_kernel_makes_in_keys_is_no_failure(
    everything, capsys, monkeypatch
):
    """The kernel makes none today, and the list of them is empty."""
    assert posture._KERNEL_KEY_DIRECTORIES == frozenset()
    (everything / "sovereign" / "keys" / "made-by-the-kernel").mkdir()
    assert report([], capsys)[2]["pcr_policy"]["status"] == FAIL
    monkeypatch.setattr(
        posture, "_KERNEL_KEY_DIRECTORIES", frozenset({"made-by-the-kernel"})
    )
    assert report([], capsys)[2]["pcr_policy"]["status"] == PASS


def test_a_file_named_as_a_key_that_is_not_read_is_not_shown_to_be_sealed(tmp_path):
    (tmp_path / "real").write_text("{}")
    (tmp_path / "master.key.sealed.link").symlink_to(tmp_path / "real")
    (tmp_path / "notes.txt").write_text("x")
    assert posture.key_copies(tmp_path) == posture.KeyCopies(
        unsealed=("master.key.sealed.link",)
    )
    assert posture.key_copies(tmp_path / "absent") == posture.KeyCopies()


@pytest.mark.parametrize(
    "digits", ["99999999999999999999", "4194305", "0", "00", "9" * 200]
)
def test_a_writer_id_no_process_can_have_is_a_writer_that_is_gone(
    everything, capsys, digits
):
    """The report is made, and the file is judged as one nobody is writing."""
    assert posture._writer_runs(digits) is False
    name = _temporary(
        everything, digits, _sealed_blob(everything), ".master.key.sealed.{pid}.a.new"
    )
    code, _, checks = report([], capsys)
    assert checks["pcr_policy"]["reason"] == f"1 {LEFT_BEHIND} ({name})"
    assert code == 0
    assert posture._writer_runs("4194304") is False  # the largest id, not in use
    assert posture._writer_runs("9" * 5000) is False  # more digits than int() takes
    assert posture._writer_runs(str(os.getpid())) is True


# -- why no record of a start is taken ----------------------------------------------------------------


def _first_record_is(master, change):
    """The kernel's own record, changed by change(entry) and written back."""
    the_kernel_starts_now()
    _start(master, air_gap=True)
    record = _start_lines(master)[-1]
    entry = json.loads(record)
    change(entry)
    _log(master).write_bytes(
        _log(master).read_bytes().replace(record, json.dumps(entry).encode() + b"\n")
    )


def _rehash(entry):
    from core.kernel.data_plane import SovereignDataPlane as Plane

    entry["hash"] = Plane._entry_hash(entry)


def _no_mac(entry):
    del entry["mac"]
    _rehash(entry)


def _no_timestamp(entry):
    del entry["timestamp"]
    entry["mac"] = "0" * 64


def _other_link(entry):
    entry["prev_hash"] = "1" * 64


def _other_hash(entry):
    entry["hash"] = "2" * 64


def _other_mac(entry):
    entry["mac"] = "3" * 64
    _rehash(entry)


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (_other_link, "its link to the entry before it is broken"),
        (_other_hash, "its hash is not its own"),
        (_no_mac, "it has no MAC"),
        (_other_mac, "its MAC does not check"),
    ],
)
def test_the_line_says_why_the_first_start_record_is_not_taken(
    master, capsys, change, why
):
    _first_record_is(master, change)
    _start(master, air_gap=True)  # a later record that would check is not reached
    found = report([], capsys)[2]["air_gap"]
    assert found["status"] == UNVERIFIED
    assert (
        found["reason"] == f"on (NGARI_AIR_GAP unset){NO_RECORD}{FIRST_NOT_TAKEN}{why}"
    )


def test_a_start_record_with_no_timestamp_is_not_taken(master, monkeypatch):
    """Its hash and MAC are made to check, as only the writer of the log
    could make them."""
    the_kernel_starts_now()
    _start(master, air_gap=True)
    flat = sys.modules["data_plane"]
    monkeypatch.setattr(flat, "entry_mac_checks", lambda key, entry: True)
    monkeypatch.setattr(posture, "entry_mac_checks", lambda key, entry: True)
    monkeypatch.setattr(
        posture.SovereignDataPlane, "_entry_hash", staticmethod(lambda e: e["hash"])
    )
    record = _start_lines(master)[-1]
    entry = json.loads(record)
    for value in (None, "yesterday", 7):
        entry["timestamp"] = value
        _log(master).write_bytes(
            _log(master)
            .read_bytes()
            .replace(record, json.dumps(entry).encode() + b"\n")
        )
        record = json.dumps(entry).encode() + b"\n"
        assert posture.start_of(_log(master), b"k", STARTED) == (
            None,
            f"{FIRST_NOT_TAKEN}it has no timestamp",
        )


def test_a_start_record_from_before_the_log_had_links_is_not_taken(master):
    the_kernel_starts_now()
    with open(_log(master), "ab") as f:
        f.write(
            json.dumps(
                {"timestamp": "2099-01-01T00:00:00+00:00", "action": "key_provider",
                 "actor": "system", "resource": "file", "details": {"air_gap": True},
                 "hash": "0" * 64}
            ).encode()
            + b"\n"
        )  # fmt: skip
    _start(master, air_gap=True)
    assert posture.start_of(_log(master), _master_audit_key(master), STARTED) == (
        None,
        f"{FIRST_NOT_TAKEN}it is from before the log had links",
    )


def test_the_start_record_is_found_with_no_lock_held_on_the_log(master, monkeypatch):
    the_kernel_starts_now()
    _start(master, air_gap=True)
    free = []
    real = posture._parse_entry

    def parse(line):
        with open(_log(master), "ab") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)  # a writer takes it at once
        free.append(1)
        return real(line)

    monkeypatch.setattr(posture, "_parse_entry", parse)
    entry, why = posture.start_of(_log(master), _master_audit_key(master), STARTED)
    assert why is None and entry["action"] == "key_provider"
    assert free


def test_the_start_record_scan_reads_no_further_than_the_end_it_found(
    master, monkeypatch
):
    the_kernel_starts_now()
    appended = []
    real = posture._parse_entry

    def parse(line):
        if not appended:
            _start(master, air_gap=True)  # written while the scan runs
            appended.append(1)
        return real(line)

    monkeypatch.setattr(posture, "_parse_entry", parse)
    assert posture.start_of(_log(master), _master_audit_key(master), STARTED) == (
        None,
        "every start record in the audit log is older than the process",
    )
    assert appended


def test_a_log_with_no_start_record_says_so(master, capsys):
    lines = [
        line
        for line in _log(master).read_bytes().splitlines(keepends=True)
        if b'"action": "key_provider"' not in line
    ]
    _log(master).write_bytes(b"".join(lines))
    found = report([], capsys)[2]["air_gap"]
    assert found["reason"] == (
        f"on (NGARI_AIR_GAP unset){NO_RECORD}the audit log holds no record of a start"
    )


def test_a_start_record_with_no_details_says_so(master, capsys):
    the_kernel_starts_now()
    append_audit(
        _log(master), "key_provider", "system", "file", None, _master_audit_key(master)
    )
    found = report([], capsys)[2]["air_gap"]
    assert found["reason"].endswith(
        f"{NO_RECORD}the first start record in the audit log holds no details"
    )


def test_a_key_that_is_not_read_is_why_no_record_is_compared(master, capsys):
    holder = posture.Store(master / "sovereign", {}, "pid 1", SYS, 1.0)
    (master / "sovereign" / "keys" / "master.key").unlink()
    assert holder.start_record() is None
    assert holder.start_problem == "the audit key is not read"
    unknown = posture.Store(master / "sovereign", {}, "pid 1", SYS, None)
    assert unknown.start_record() is None
    assert unknown.start_problem == "when the process started is not read"


def test_no_signal_is_sent_for_a_writer_id_no_process_can_have(monkeypatch):
    asked = []
    monkeypatch.setattr(posture.os, "kill", lambda pid, signal: asked.append(pid))
    for digits in ("0", "4194305", "99999999999999999999"):
        assert posture._writer_runs(digits) is False
    assert asked == []
    assert posture._writer_runs("4194304") is True
    assert asked == [4194304]


# -- the engines ---------------------------------------------------------------------------------

BYPASS = "until engines are confined by the operating system"
LISTEN, ESTABLISHED = "0A", "01"


def _hex_of(host: str) -> str:
    import ipaddress

    return sys.modules["gateway.proxy"]._hex_address(ipaddress.ip_address(host))


def sock(host: str, port: int, uid: int = 1000, state: str = LISTEN) -> str:
    """A line of /proc/net/tcp or tcp6 for a socket."""
    return (
        f"   0: {_hex_of(host)}:{port:04X} {_hex_of('0.0.0.0' if '.' in host else '::')}"
        f":0000 {state} 00000000:00000000 00:00000000 00000000 {uid:>5} 0 12345 1\n"
    )


def tables(v4=(), v6=()) -> None:
    """The sockets the system lists: the lines of tcp and of tcp6."""
    (PROC / "net" / "tcp").write_text(TCP_HEAD + "".join(v4))
    (PROC / "net" / "tcp6").write_text(TCP_HEAD + "".join(v6))


def engines_check(store, env=None, source="pid 7"):
    holder = posture.Store(
        store / "sovereign", env or {}, source, SYS, None, PROC / "net"
    )
    return posture.check_engines_bypass(holder)


def test_with_no_socket_on_an_engines_port_the_check_passes(master):
    tables(
        v4=[sock("127.0.0.1", 9999), sock("127.0.0.1", 11434, state=ESTABLISHED)],
        v6=[sock("::1", 80)],
    )
    found = engines_check(master)
    assert (found.status, found.environment) == (PASS, None)
    assert found.reason == (
        "no socket listens on a port of an engine (11434, 8080, 8000) on loopback"
    )


@pytest.mark.parametrize("port", [11434, 8080, 8000])
@pytest.mark.parametrize(
    ("host", "table"),
    [
        ("127.0.0.1", "v4"),
        ("0.0.0.0", "v4"),
        ("::1", "v6"),
        ("::", "v6"),
        ("::ffff:127.0.0.1", "v6"),
        ("127.0.0.2", "v4"),
        ("127.255.255.254", "v4"),
        ("::ffff:127.0.0.2", "v6"),
    ],
)
def test_a_listener_on_an_engines_port_fails_the_check_while_the_gateway_is_on(
    master, port, host, table
):
    tables(**{table: [sock(host, port, uid=1234)]})
    found = engines_check(master, {"NGARI_GATEWAY": "1"})
    assert (found.status, found.environment) == (FAIL, "pid 7")
    assert f"port {port} of user 1234" in found.reason
    assert BYPASS in found.reason and "only sandboxed code" in found.reason
    assert "network namespace" in found.reason


@pytest.mark.parametrize(
    "address",
    [
        "0x000000",  # a prefix int() would take, in a field of the wrong length
        "0x0000007F",
        "+000007F0",
        "0100_07F0",
        "0100007",
        "0100007F0",
        "0100007F" * 3,
        "0100007F" * 5,
        "-100007F",
        " 100007F",
        "",
    ],
)
def test_an_address_that_is_not_8_or_32_hex_digits_fails_the_check(master, address):
    line = sock("127.0.0.1", 11434).replace(_hex_of("127.0.0.1"), address)
    tables(v4=[line])
    for env in ({}, {"NGARI_GATEWAY": "1"}):
        found = engines_check(master, env)
        assert found.status == FAIL
        assert found.reason.startswith("not read: the tables of /proc/net")


def test_an_address_of_8_or_32_hex_digits_in_either_case_is_read(master):
    line = sock("127.0.0.1", 11434).replace(
        _hex_of("127.0.0.1"), _hex_of("127.0.0.1").lower()
    )
    tables(v4=[line])
    found = engines_check(master, {"NGARI_GATEWAY": "1"})
    assert found.status == FAIL and "port 11434 of user 1000" in found.reason
    mapped = sock("::ffff:127.0.0.1", 8000).replace(
        _hex_of("::ffff:127.0.0.1"), _hex_of("::ffff:127.0.0.1").lower()
    )
    tables(v6=[mapped])
    found = engines_check(master, {"NGARI_GATEWAY": "1"})
    assert found.status == FAIL and "port 8000 of user 1000" in found.reason
    upper = sock("127.0.0.1", 8080)  # the kernel prints capitals
    tables(v4=[upper])
    assert (
        "port 8080 of user 1000" in engines_check(master, {"NGARI_GATEWAY": "1"}).reason
    )


def test_the_listeners_are_named_by_port_in_order_with_their_users(master):
    tables(
        v4=[
            sock("127.0.0.1", 11434, uid=3),
            sock("127.0.0.1", 8080, uid=2),
            sock("127.0.0.1", 8000, uid=1),
        ]
    )
    found = engines_check(master, {"NGARI_GATEWAY": "1"})
    assert (
        "(port 8000 of user 1, port 8080 of user 2, port 11434 of user 3)"
        in found.reason
    )


def test_a_listener_is_unverified_while_no_gateway_is_asked_for(master):
    tables(v4=[sock("127.0.0.1", 11434)])
    for env in ({}, {"NGARI_GATEWAY": "0"}, {"NGARI_GATEWAY": ""}):
        found = engines_check(master, env)
        assert found.status == UNVERIFIED
        assert "the gateway is not on in this environment" in found.reason
        assert BYPASS in found.reason
    assert engines_check(master, {"NGARI_GATEWAY": "1"}, "shell").status == FAIL


@pytest.mark.parametrize(
    "line",
    [
        ("v4", sock("192.0.2.9", 11434)),  # an address that is not loopback
        ("v4", sock("127.0.0.1", 11435)),
        ("v4", sock("127.0.0.1", 11434, state=ESTABLISHED)),
        ("v6", sock("2001:db8::1", 8080)),
        ("v6", sock("::1", 8001)),
        ("v4", sock("128.0.0.1", 11434)),
        ("v4", sock("126.255.255.255", 8000)),
        ("v6", sock("::ffff:192.0.2.9", 8080)),
    ],
)
def test_what_is_not_a_listener_on_an_engines_port_at_loopback_does_not_count(
    master, line
):
    tables(**{line[0]: [line[1]]})
    assert engines_check(master, {"NGARI_GATEWAY": "1"}).status == PASS


def test_the_port_of_the_configured_engine_is_looked_at_too(master):
    tables(v4=[sock("127.0.0.1", 9876, uid=77)])
    assert engines_check(master, {"NGARI_GATEWAY": "1"}).status == PASS
    env = {"NGARI_GATEWAY": "1", "NGARI_ENGINE_ADDRESS": "127.0.0.1:9876"}
    found = engines_check(master, env)
    assert found.status == FAIL and "port 9876 of user 77" in found.reason
    assert (
        "9876" in engines_check(master, {"NGARI_ENGINE_ADDRESS": "[::1]:9876"}).reason
    )
    # An address that does not check adds no port, and the defaults stay.
    tables(v4=[sock("127.0.0.1", 8080)])
    bad = {"NGARI_GATEWAY": "1", "NGARI_ENGINE_ADDRESS": "localhost:9876"}
    assert engines_check(master, bad).status == FAIL


def test_a_real_listener_is_seen_in_the_systems_own_tables_and_nothing_is_connected(
    master, monkeypatch
):
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def no_connection(*args, **kwargs):
        raise AssertionError("the check connected to something")

    monkeypatch.setattr(socket.socket, "connect", no_connection)
    monkeypatch.setattr(socket.socket, "connect_ex", no_connection)
    monkeypatch.setattr(socket, "create_connection", no_connection)
    env = {"NGARI_GATEWAY": "1", "NGARI_ENGINE_ADDRESS": f"127.0.0.1:{port}"}
    try:
        holder = posture.Store(master / "sovereign", env, "pid 7", SYS)  # real /proc
        found = posture.check_engines_bypass(holder)
        assert found.status == FAIL
        assert f"port {port} of user {os.getuid()}" in found.reason
    finally:
        listener.close()
    assert f"port {port} " not in posture.check_engines_bypass(holder).reason


def test_the_check_opens_no_socket_and_the_module_imports_no_socket_library():
    import ast

    tree = ast.parse((REPO_ROOT / "core" / "kernel" / "posture.py").read_text())
    imported = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {
        (node.module or "").split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }
    assert not imported & {"socket", "requests", "urllib", "http", "ssl"}


@pytest.mark.parametrize(
    "what", ["no directory", "no tcp", "tcp a directory", "tcp a fifo"]
)
def test_tables_that_cannot_be_read_fail_the_check_whatever_the_gateway_says(
    master, what
):
    net = PROC / "net"
    if what == "no directory":
        import shutil

        shutil.rmtree(net)
    elif what == "no tcp":
        (net / "tcp").unlink()
    elif what == "tcp a directory":
        (net / "tcp").unlink()
        (net / "tcp").mkdir()
    else:
        (net / "tcp").unlink()
        os.mkfifo(net / "tcp")

    def waited(signum, frame):
        raise AssertionError("the check waited on a table")

    previous = signal.signal(signal.SIGALRM, waited)
    signal.alarm(10)  # a table that is a FIFO is never waited on
    try:
        for env in ({}, {"NGARI_GATEWAY": "1"}):
            found = engines_check(master, env)
            assert found.status == FAIL and found.environment is None
            assert found.reason.startswith("not read: the tables of /proc/net")
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@pytest.mark.parametrize("what", ["tcp6 a directory", "garbled", "too large"])
def test_a_table_that_is_there_and_cannot_be_used_fails_the_check(
    master, what, monkeypatch
):
    tables()
    if what == "tcp6 a directory":
        (PROC / "net" / "tcp6").unlink()
        (PROC / "net" / "tcp6").mkdir()
    elif what == "garbled":
        (PROC / "net" / "tcp").write_text(
            TCP_HEAD + "   0: 0100007F:2CAA 00000000:0000 0A 0:0 00:0 0 uid 0 1\n"
        )
    else:
        monkeypatch.setattr(sys.modules["gateway.proxy"], "MAX_PROC_BYTES", 10)
        (PROC / "net" / "tcp").write_text(TCP_HEAD + sock("127.0.0.1", 1))
    assert engines_check(master).status == FAIL


def test_a_store_with_no_tcp6_table_is_read_as_one_with_no_ipv6(master):
    tables(v4=[sock("127.0.0.1", 8000)])
    (PROC / "net" / "tcp6").unlink()
    assert engines_check(master, {"NGARI_GATEWAY": "1"}).status == FAIL
    tables()
    (PROC / "net" / "tcp6").unlink()
    assert engines_check(master, {"NGARI_GATEWAY": "1"}).status == PASS


def test_an_engine_that_listens_fails_posture_with_exit_status_1_when_the_gateway_is_on(
    everything, capsys, monkeypatch
):
    monkeypatch.setenv("NGARI_GATEWAY", "1")
    monkeypatch.setenv("NGARI_ENGINE_UID", "1000")
    code, _, checks = report([], capsys)
    assert code == 0 and checks["engines_bypass"]["status"] == PASS
    tables(v4=[sock("127.0.0.1", 11434)])
    code, found, checks = report([], capsys)
    assert checks["engines_bypass"]["status"] == FAIL
    assert checks["engines_bypass"]["environment"] == f"pid {KERNEL_PID}"
    assert checks["engine_uid"]["status"] == PASS
    assert code == 1 and found["failed"] == 1


def test_the_engines_check_is_read_only(master, capsys):
    tables(v4=[sock("127.0.0.1", 11434)])
    before = tree(master)
    run([], capsys)
    assert tree(master) == before


@pytest.mark.parametrize("source", ["pid 7", "shell"])
def test_with_the_gateway_off_no_engine_is_called_and_the_user_check_says_so(
    master, source
):
    holder = posture.Store(master / "sovereign", {}, source, SYS, None, PROC / "net")
    found = posture.check_engine_uid(holder)
    assert found.status == (PASS if source == "pid 7" else UNVERIFIED)
    assert found.environment == source and "the gateway is off" in found.reason


@pytest.mark.parametrize("source", ["pid 7", "shell"])
@pytest.mark.parametrize("unset", [None, "", "  "])
def test_an_engine_user_that_is_unset_warns_with_the_gateway_on(master, source, unset):
    env = {"NGARI_GATEWAY": "1"} | (
        {} if unset is None else {"NGARI_ENGINE_UID": unset}
    )
    holder = posture.Store(master / "sovereign", env, source, SYS, None, PROC / "net")
    found = posture.check_engine_uid(holder)
    assert (found.status, found.environment) == (UNVERIFIED, source)
    assert found.reason.startswith("NGARI_ENGINE_UID is unset: the kernel's own user")
    assert "set it to the user that runs the engine" in found.reason


@pytest.mark.parametrize(
    ("value", "users"), [("1000", "1000"), ("1000, 0", "0, 1000"), ("0,5,3", "0, 3, 5")]
)
def test_an_engine_user_that_is_set_passes_from_a_kernel_and_is_unverified_from_the_shell(
    master, value, users
):
    env = {"NGARI_GATEWAY": "1", "NGARI_ENGINE_UID": value}
    kernel = posture.check_engine_uid(
        posture.Store(master / "sovereign", env, "pid 7", SYS, None, PROC / "net")
    )
    shell = posture.check_engine_uid(
        posture.Store(master / "sovereign", env, "shell", SYS, None, PROC / "net")
    )
    assert (kernel.status, shell.status) == (PASS, UNVERIFIED)
    assert f"must be owned by user {users} " in kernel.reason


@pytest.mark.parametrize("value", ["abc", "1,,2", "-1", "99999999999", "1 2"])
def test_an_engine_user_that_is_not_a_list_of_user_ids_fails_for_the_gateway_would_not_start(
    master, value
):
    env = {"NGARI_GATEWAY": "1", "NGARI_ENGINE_UID": value}
    for source in ("pid 7", "shell"):
        found = posture.check_engine_uid(
            posture.Store(master / "sovereign", env, source, SYS, None, PROC / "net")
        )
        assert found.status == FAIL
        assert found.reason.startswith("NGARI_ENGINE_UID is not a list of user ids")
        assert value not in found.reason


def test_the_page_says_the_check_reads_the_tables_of_its_own_process_and_all_of_loopback():
    text = " ".join((REPO_ROOT / "docs" / "POSTURE.md").read_text().split())
    assert (
        "bound to any address of `127.0.0.0/8`, to `::1`, or to the unspecified" in text
    )
    assert (
        "It reads the tables of the process that runs the command, not those of the kernel's"
        in text
    )
    assert "a kernel in another network namespace is misread" in text


def test_the_page_lists_the_two_engine_checks_with_their_words():
    text = " ".join((REPO_ROOT / "docs" / "POSTURE.md").read_text().split())
    for words in (
        "| `engines_bypass` |",
        "| `engine_uid` |",
        "port 11434 (Ollama), 8080 (llama.cpp's server) or 8000 (vLLM)",
        BYPASS,
        "reads `/proc/net/tcp` and `tcp6` and connects to nothing",
        "NGARI_ENGINE_UID is unset",
    ):
        assert words in text, words
    assert posture.ENGINE_PORTS == (11434, 8080, 8000)


# -- the console -----------------------------------------------------------------------------

FROZEN = trust_pki.NOW.replace(microsecond=0)
CONSOLE_CHECKS = [
    "console",
    "console_trust",
    "console_test_login",
    "console_admins",
    "console_changes",
]
LONG_LIVED = 90
RECORD_TEXT = '{"change_sha256": "' + "a" * 64 + '", "to_version": 1}'


class _LongLivedCA(trust_pki.CA):
    """A CA whose certificates last longer than the 30 days an admin's must
    have left."""

    def issue(
        self, public_key, cn="operator", digest=None, days=LONG_LIVED, serial=None
    ):
        return super().issue(public_key, cn, digest, days, serial)


@pytest.fixture
def site(tmp_path, monkeypatch):
    """A kernel with a console on, four enrolled operators, one admin and a
    fresh CRL, at a clock the test fixes."""
    monkeypatch.setattr(console_site_module, "CA", _LongLivedCA)
    monkeypatch.setattr(posture, "_now", lambda: FROZEN)
    made = ConsoleSite(tmp_path, monkeypatch)
    yield made
    made.kernel.stop()


@pytest.fixture
def two_admins(tmp_path, monkeypatch):
    monkeypatch.setattr(console_site_module, "CA", _LongLivedCA)
    monkeypatch.setattr(posture, "_now", lambda: FROZEN)
    made = ConsoleSite(
        tmp_path, monkeypatch, roles={"alice": ["admin"], "carol": ["admin"]}
    )
    yield made
    made.kernel.stop()


def holder_of(site, source="pid 99", env=None):
    env = dict(os.environ) if env is None else env
    return posture.Store(site.store, env, source, SYS, None, PROC / "net")


def console_check(site, check, **kept) -> posture.Check:
    return check(holder_of(site, **kept))


def hold_socket(
    uid,
    monkeypatch,
    inode=12345,
    pid=700,
    thread=None,
    exe="/usr/lib/systemd/systemd",
    comm="systemd\n",
):
    """A process of this user holds the socket whose inode the tables give,
    in the directory that stands for /proc (in the table of one of its
    threads, when thread names one)."""
    fds = PROC / str(pid) / "fd"
    if thread is not None:
        fds = PROC / str(pid) / "task" / str(thread) / "fd"
    if pid == 1:
        (PROC / "1").mkdir(exist_ok=True)
        if comm is not None:
            (PROC / "1" / "comm").write_text(comm)
        if exe is not None:
            (PROC / "1" / "exe").symlink_to(exe)
    fds.mkdir(parents=True, exist_ok=True)
    (fds / "3").symlink_to(f"socket:[{inode}]")
    monkeypatch.setattr(posture, "_process_uid", lambda entry: uid)


def pin_console_account(monkeypatch, uid):
    """The console's account is user uid, whether or not the host has an
    account of that name."""
    monkeypatch.setattr(
        posture,
        "pwd",
        types.SimpleNamespace(
            getpwnam=lambda n: types.SimpleNamespace(pw_uid=uid),
            getpwuid=posture.pwd.getpwuid,
            getpwall=posture.pwd.getpwall,
        ),
    )


@pytest.fixture
def serving(site, monkeypatch):
    """The console's socket in its directory, one socket listening at the
    signed bind under the console's user, and a group that holds only the
    kernel's user and the console's."""
    folder = site.tmp_path / "run" / "console"
    folder.mkdir(mode=0o710)
    os.chmod(folder, 0o710)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(folder / "kernel.sock"))
    os.chmod(folder / "kernel.sock", 0o660)
    # The socket unit (root) made the socket; the console process holds it.
    tables(v4=[sock("127.0.0.1", 9443, 0)])
    hold_socket(CONSOLE_UID, monkeypatch)
    names = {posture._user_name(os.geteuid()), posture._user_name(CONSOLE_UID)}
    monkeypatch.setattr(posture, "_group_members", lambda gid: set(names))
    pin_console_account(monkeypatch, CONSOLE_UID)
    yield site
    server.close()


def test_a_check_that_is_not_applicable_is_not_a_failure_for_exit_status():
    one = posture.Check("a", PASS, "x")
    off = posture.Check("b", NOT_APPLICABLE, "x")
    assert posture.NOT_APPLICABLE == "not applicable"
    assert posture.exit_status([one, off]) == 0
    assert posture.exit_status([one, off], strict=True) == 0
    assert posture.exit_status([off]) == 0
    assert posture.exit_status([one, posture.Check("c", FAIL, "x"), off]) == 1
    assert posture.exit_status([off, posture.Check("c", UNVERIFIED, "x")]) == 0
    assert posture.exit_status([off, posture.Check("c", UNVERIFIED, "x")], True) == 1
    found = posture.as_json(Path("/x/sovereign"), [one, off])
    assert (found["ok"], found["passed"], found["not_applicable"]) == (True, 1, 1)
    assert (
        posture.as_json(Path("/x/sovereign"), [off, posture.Check("c", FAIL, "")])["ok"]
        is False
    )
    assert (
        posture.as_json(
            Path("/x/sovereign"), [off, posture.Check("c", UNVERIFIED, "")]
        )["ok"]
        is False
    )


def test_a_check_that_is_not_applicable_is_shown_as_n_slash_a():
    lines = posture.as_text(
        [
            posture.Check("a", PASS, "yes"),
            posture.Check("b", PASS, "yes"),
            posture.Check("c", FAIL, "no"),
            posture.Check("bb", NOT_APPLICABLE, "off"),
        ]
    )
    assert lines[0].startswith("pass        a   yes")
    assert lines[3] == "n/a         bb  off"
    assert lines[-1] == "posture: 2 pass, 1 fail, 0 unverified, 1 n/a of 4 checks"
    assert "unverified:" not in " ".join(lines[2:])


def test_with_nothing_configured_console_passes_off_and_the_others_are_not_applicable(
    master, capsys
):
    _, found, checks = report([], capsys)
    assert [c for c in checks if c.startswith("console")] == CONSOLE_CHECKS
    assert {n: checks[n]["status"] for n in CONSOLE_CHECKS} == {
        "console": PASS,
        "console_trust": NOT_APPLICABLE,
        "console_test_login": PASS,
        "console_admins": NOT_APPLICABLE,
        "console_changes": NOT_APPLICABLE,
    }
    assert checks["console"]["reason"] == "off: no socket listens on port 9443"
    assert checks["console"]["environment"] is None
    assert checks["console_test_login"]["reason"] == "off"
    assert checks["console_trust"]["reason"] == (
        "the console is off in the settings in force"
    )
    assert checks["console_changes"]["reason"] == (
        "the console is off in the settings in force and no version was written"
    )
    assert found["not_applicable"] == 3


def test_a_listener_on_the_signed_port_while_the_console_is_off_fails(master, capsys):
    tables(v4=[sock("127.0.0.1", 9443, 1234)])
    _, _, checks = report([], capsys)
    assert checks["console"]["status"] == FAIL
    assert checks["console"]["reason"] == (
        "the console is off in the settings and a socket listens on port 9443 "
        "(127.0.0.1 of user 1234)"
    )
    tables(v6=[sock("::1", 9443, 77)])
    assert report([], capsys)[2]["console"]["reason"].endswith("(::1 of user 77)")
    tables(v4=[sock("127.0.0.1", 9444, 1234), sock("127.0.0.1", 9443, 1, "01")])
    assert report([], capsys)[2]["console"]["status"] == PASS


def test_a_table_that_cannot_be_read_fails_console_in_either_state(master, capsys):
    (PROC / "net" / "tcp").unlink()
    _, _, checks = report([], capsys)
    assert checks["console"]["status"] == FAIL
    assert checks["console"]["reason"].startswith("not read: the tables of /proc/net")
    (PROC / "net" / "tcp").write_text(TCP_HEAD + "   0: ZZ:24E3 1 0A 0:0 0:0 0 1 0 1\n")
    assert report([], capsys)[2]["console"]["status"] == FAIL


def test_a_console_that_is_on_with_no_listener_is_unverified(site):
    found = console_check(site, posture.check_console)
    assert found.status == UNVERIFIED
    assert found.reason == (
        "on in the settings and no socket listens on 127.0.0.1 port 9443: the "
        "socket unit is not running"
    )


def test_a_console_that_is_on_with_one_listener_at_the_bind_passes(serving):
    found = console_check(serving, posture.check_console)
    assert (found.status, found.environment) == (PASS, "pid 99")
    assert found.reason.startswith("on: one socket listens on 127.0.0.1 port 9443, ")
    assert "made by user 0;" in found.reason
    assert found.reason.endswith("held by process 700 (user 4321)")
    assert "the policy gives user 4321 the console group only" in found.reason
    assert "RSA" not in found.reason and "clock" not in found.reason


def test_the_same_pass_read_from_the_shell_is_unverified(serving):
    found = console_check(serving, posture.check_console, source=posture.SHELL)
    assert (found.status, found.environment) == (UNVERIFIED, "shell")
    assert found.reason.startswith("on: one socket listens")


def test_the_reason_names_the_rsa_card_exception_while_it_is_on(serving):
    serving.change(session={"tls12_for_rsa_cards": True})
    found = console_check(serving, posture.check_console)
    assert found.status == PASS
    assert found.reason.endswith(
        "; the RSA-card exception is on: a client that offers only TLS 1.2 is served it"
    )
    serving.change(session={"tls12_for_rsa_cards": False})
    assert "RSA" not in console_check(serving, posture.check_console).reason


def test_the_reason_names_a_clock_jump_when_one_is_seen(serving, monkeypatch):
    monkeypatch.setattr(posture, "_clock_jumped", lambda *a: True)
    found = console_check(serving, posture.check_console)
    assert found.status == PASS
    assert found.reason.endswith("after a gap of a day: the clock may have jumped")
    monkeypatch.setattr(
        posture, "_clock_jumped", lambda *a: (_ for _ in ()).throw(OSError("x"))
    )
    assert "clock" not in console_check(serving, posture.check_console).reason


@pytest.mark.parametrize(
    ("lines", "words"),
    [
        (
            [("0.0.0.0", 9443, CONSOLE_UID)],
            "a socket listens on every address of port 9443 (user 4321)",
        ),
        (
            [("127.0.0.1", 9443, CONSOLE_UID), ("0.0.0.0", 9443, CONSOLE_UID)],
            "a socket listens on every address of port 9443",
        ),
        (
            [("127.0.0.2", 9443, CONSOLE_UID)],
            "a socket listens on 127.0.0.2 port 9443, not the signed 127.0.0.1 (user 4321)",
        ),
        (
            [("127.0.0.1", 9443, CONSOLE_UID), ("127.0.0.1", 9443, CONSOLE_UID + 1)],
            "2 sockets listen on 127.0.0.1 port 9443",
        ),
    ],
)
def test_a_listener_off_the_signed_bind_or_a_second_one_fails(serving, lines, words):
    tables(v4=[sock(*one) for one in lines])
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and words in found.reason


def test_sockets_are_named_in_the_order_of_their_addresses(serving):
    tables(
        v4=[
            sock("127.0.0.2", 9443, CONSOLE_UID),
            sock("0.0.0.0", 9443, CONSOLE_UID),
            sock("127.0.0.1", 9443, CONSOLE_UID),
        ]
    )
    found = console_check(serving, posture.check_console)
    assert found.reason.index("every address") < found.reason.index("127.0.0.2")


def test_a_line_of_the_table_of_only_eight_fields_is_a_socket(serving):
    line = "   0: 0100007F:24E3 00000000:0000 0A 0:0 00:0 0 4321\n"
    assert len(line.split()) == 8
    (PROC / "net" / "tcp").write_text(TCP_HEAD + line)
    found = console_check(serving, posture.check_console)
    # the line is a socket: it has no inode, so the process that holds it is not found
    assert found.status == UNVERIFIED and "was not found" in found.reason


def test_the_console_settings_are_read_once_for_all_five_checks(site, monkeypatch):
    real, calls = posture.cs.scan, []

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(posture.cs, "scan", counting)
    holder = holder_of(site)
    for check in (
        posture.check_console,
        posture.check_console_trust,
        posture.check_console_test_login,
        posture.check_console_admins,
        posture.check_console_changes,
    ):
        check(holder)
    assert len(calls) == 1


def test_a_listener_on_a_wildcard_of_ipv6_fails(serving):
    tables(v6=[sock("::", 9443, CONSOLE_UID)])
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "every address of port 9443" in found.reason


def test_a_listener_of_another_address_family_than_the_bind_fails(serving):
    tables(v6=[sock("::1", 9443, CONSOLE_UID)])
    found = console_check(serving, posture.check_console)
    assert (
        found.status == FAIL
        and "::1 port 9443, not the signed 127.0.0.1" in found.reason
    )


def test_a_listener_in_a_table_of_ipv6_at_the_ipv4_bind_passes(serving):
    tables(v6=[sock("::ffff:127.0.0.1", 9443, CONSOLE_UID)])
    assert console_check(serving, posture.check_console).status == PASS


def test_a_bind_that_the_settings_move_moves_the_port_looked_at(serving):
    serving.change(bind={"interface": "lo", "address": "127.0.0.1", "port": 9500})
    # the socket is still on the port the first version signed
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert found.reason == (
        "a socket listens on port 9443 (127.0.0.1, user 0), which an earlier "
        "version signed, while the console is bound to port 9500"
    )
    tables(v4=[])
    found = console_check(serving, posture.check_console)
    assert found.status == UNVERIFIED and "port 9500" in found.reason
    tables(v4=[sock("127.0.0.1", 9500, CONSOLE_UID)])
    assert console_check(serving, posture.check_console).status == PASS
    # an old port still listening beside the new one is a second listener
    tables(v4=[sock("127.0.0.1", 9500, 0), sock("127.0.0.1", 9443, 0)])
    assert (
        "which an earlier version signed"
        in console_check(serving, posture.check_console).reason
    )


def test_a_socket_made_by_another_user_than_root_or_the_console_fails(serving):
    tables(v4=[sock("127.0.0.1", 9443, 1000)])
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert (
        "the socket is held by user 1000, not by root (the socket unit) or the "
        "console's user" in found.reason
    )


def test_a_socket_made_by_the_console_user_itself_passes(serving):
    tables(v4=[sock("127.0.0.1", 9443, CONSOLE_UID)])
    found = console_check(serving, posture.check_console)
    assert found.status == PASS and "made by user 4321;" in found.reason


def test_a_socket_made_by_the_kernels_user_fails_when_the_kernel_is_not_root(
    serving, monkeypatch
):
    monkeypatch.setattr(posture, "_kernel_uid", lambda store: 1234)
    tables(v4=[sock("127.0.0.1", 9443, 1234)])
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "the socket is held by user 1234, not by root" in found.reason


def test_a_process_of_another_user_that_holds_the_socket_fails(serving, monkeypatch):
    monkeypatch.setattr(posture, "_process_uid", lambda entry: 999)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert (
        "a process of user 999 (pid 700) holds the socket, which only the "
        "socket unit (root, process 1) and the console's user may" in found.reason
    )


def test_the_socket_unit_alone_holding_the_socket_is_a_pass(serving, monkeypatch):
    shutil.rmtree(PROC / "700")
    hold_socket(0, monkeypatch, pid=1)
    found = console_check(serving, posture.check_console)
    assert found.status == PASS and found.reason.endswith("held by process 1 (user 0)")


def test_a_root_process_that_is_not_the_socket_unit_may_not_hold_the_socket(
    serving, monkeypatch
):
    shutil.rmtree(PROC / "700")
    hold_socket(0, monkeypatch, pid=700)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "a process of user 0 (pid 700) holds the socket" in found.reason


@pytest.mark.parametrize(
    "exe", ["/usr/bin/python3", "/opt/evil/systemd", "/usr/lib/systemd/systemd-evil"]
)
def test_a_root_process_1_that_is_not_the_service_manager_may_not_hold_the_socket(
    serving, monkeypatch, exe
):
    shutil.rmtree(PROC / "700")
    hold_socket(0, monkeypatch, pid=1, exe=exe)  # its command name says systemd
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert (
        f"process 1 holds the socket as root and is {exe}, not the service manager"
        in found.reason
    )


@pytest.mark.parametrize(
    "exe",
    [
        "/usr/lib/systemd/systemd",
        "/lib/systemd/systemd",
        "/usr/lib/systemd/systemd (deleted)",
    ],
)
def test_the_known_paths_of_the_service_manager_pass_with_a_replaced_file_too(
    serving, monkeypatch, exe
):
    shutil.rmtree(PROC / "700")
    hold_socket(0, monkeypatch, pid=1, exe=exe, comm="python3\n")
    assert console_check(serving, posture.check_console).status == PASS


def test_a_command_name_alone_is_not_proof_of_the_service_manager(serving, monkeypatch):
    shutil.rmtree(PROC / "700")
    hold_socket(0, monkeypatch, pid=1, exe=None)  # comm says systemd, the exe is hidden
    found = console_check(serving, posture.check_console)
    assert found.status == UNVERIFIED
    assert found.reason.endswith(
        "the executable of process 1 could not be read, so it is not known to be "
        "the service manager"
    )
    assert posture._init_program(PROC) == ("comm", "systemd")


def test_a_process_1_that_cannot_be_identified_leaves_the_holder_unverified(
    serving, monkeypatch
):
    shutil.rmtree(PROC / "700")
    hold_socket(0, monkeypatch, pid=1, exe=None, comm=None)
    found = console_check(serving, posture.check_console)
    assert found.status == UNVERIFIED
    assert posture._init_program(PROC) is None


def test_process_1_under_another_user_than_root_or_the_console_may_not_hold_it(
    serving, monkeypatch
):
    shutil.rmtree(PROC / "700")
    hold_socket(4242, monkeypatch, pid=1)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "a process of user 4242 (pid 1) holds the socket" in found.reason


def test_the_socket_unit_and_the_console_together_hold_the_socket(serving, monkeypatch):
    hold_socket(0, monkeypatch, pid=1)
    monkeypatch.setattr(
        posture, "_process_uid", lambda e: 0 if e.name == "1" else CONSOLE_UID
    )
    found = console_check(serving, posture.check_console)
    assert found.status == PASS
    assert found.reason.endswith("held by process 1 (user 0), process 700 (user 4321)")


def test_a_holder_in_the_table_of_a_thread_is_found(serving, monkeypatch):
    shutil.rmtree(PROC / "700")
    hold_socket(5555, monkeypatch, pid=800, thread=801)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "a process of user 5555 (pid 800) holds the socket" in found.reason
    assert posture._socket_holders(PROC, 12345) == ({(800, 5555)}, False)


def test_a_thread_table_that_cannot_be_listed_leaves_the_holder_unchecked(
    serving, monkeypatch
):
    shutil.rmtree(PROC / "700")
    (PROC / "800" / "task" / "801" / "fd").mkdir(parents=True)
    real = os.listdir

    def denied(path):
        if str(path).endswith("801/fd") or str(path).endswith("800/task"):
            raise PermissionError(13, "denied")
        return real(path)

    monkeypatch.setattr(posture.os, "listdir", denied)
    assert posture._socket_holders(PROC, 12345) == (set(), True)


def test_a_socket_whose_holder_is_not_found_is_unverified_not_a_pass(
    serving, monkeypatch
):
    shutil.rmtree(PROC / "700")
    found = console_check(serving, posture.check_console)
    assert found.status == UNVERIFIED
    assert found.reason.endswith("was not found, so its user is not checked")
    assert found.environment == "pid 99"


def test_a_process_whose_descriptors_cannot_be_listed_leaves_the_user_unchecked(
    serving, monkeypatch
):
    shutil.rmtree(PROC / "700")
    (PROC / "800" / "fd").mkdir(parents=True)
    real = os.listdir

    def denied(path):
        if str(path).endswith("800/fd"):
            raise PermissionError(13, "denied")
        return real(path)

    monkeypatch.setattr(posture.os, "listdir", denied)
    assert posture._socket_holders(PROC, 12345) == (set(), True)
    assert console_check(serving, posture.check_console).status == UNVERIFIED


def test_the_holders_of_a_socket_are_found_by_its_inode(monkeypatch):
    hold_socket(41, monkeypatch, inode=77, pid=5)
    hold_socket(42, monkeypatch, inode=88, pid=6)
    monkeypatch.setattr(posture, "_process_uid", lambda e: int(e.name) + 100)
    assert posture._socket_holders(PROC, 77) == ({(5, 105)}, False)
    assert posture._socket_holders(PROC, 88) == ({(6, 106)}, False)
    assert posture._socket_holders(PROC, 99) == (set(), False)
    assert posture._socket_holders(PROC / "nope", 1) == (set(), True)


def test_an_account_for_the_console_that_is_root_or_the_kernel_fails(
    serving, monkeypatch
):
    NS = types.SimpleNamespace
    monkeypatch.setattr(posture, "pwd", NS(getpwnam=lambda n: NS(pw_uid=0),
                                           getpwuid=posture.pwd.getpwuid))  # fmt: skip
    found = console_check(serving, posture.check_console)
    assert "the account nsbos-console is user 0, which is root" in found.reason
    monkeypatch.setattr(posture, "_kernel_uid", lambda store: 1234)
    monkeypatch.setattr(posture, "pwd", NS(getpwnam=lambda n: NS(pw_uid=1234),
                                           getpwuid=posture.pwd.getpwuid))  # fmt: skip
    assert (
        "user 1234, which is the kernel"
        in console_check(serving, posture.check_console).reason
    )


def test_an_account_for_the_console_that_the_policy_does_not_name_fails(
    serving, monkeypatch
):
    NS = types.SimpleNamespace
    monkeypatch.setattr(posture, "pwd", NS(getpwnam=lambda n: NS(pw_uid=5555),
                                           getpwuid=posture.pwd.getpwuid))  # fmt: skip
    found = console_check(serving, posture.check_console)
    assert (
        "the account nsbos-console is user 5555 and the policy gives the console "
        "group to another user" in found.reason
    )
    monkeypatch.setattr(posture, "pwd", NS(getpwnam=lambda n: NS(pw_uid=CONSOLE_UID),
                                           getpwuid=posture.pwd.getpwuid))  # fmt: skip
    assert console_check(serving, posture.check_console).status == PASS


def test_a_second_user_holding_the_console_group_in_the_policy_fails(serving):
    _policy(serving, [{"uid": CONSOLE_UID, "groups": ["console"]},
                      {"uid": CONSOLE_UID + 1, "groups": ["console"]}])  # fmt: skip
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert (
        "api_policy.json gives the console group to 2 users (4321, 4322); the "
        "console is one user" in found.reason
    )


def test_a_policy_with_no_console_user_fails(serving):
    _policy(serving, [{"uid": 99, "groups": ["read"]}])
    found = console_check(serving, posture.check_console)
    assert "api_policy.json gives no user the console group" in found.reason


def test_the_kernels_user_is_the_owner_of_its_store(serving):
    assert posture._kernel_uid(serving.store) == os.stat(serving.store).st_uid


def test_a_store_that_cannot_be_looked_at_fails_console(serving, monkeypatch):
    def denied(store):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(posture, "_kernel_uid", denied)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and found.reason.startswith("not read: ")


def test_a_group_with_another_member_fails(serving, monkeypatch):
    monkeypatch.setattr(
        posture, "_group_members", lambda gid: {"root", "uid 4321", "mallory"}
    )
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "the console group has other members: " in found.reason
    assert "mallory" in found.reason
    monkeypatch.setattr(
        posture,
        "_group_members",
        lambda gid: (_ for _ in ()).throw(posture.NotRead("group 5 is not known")),
    )
    assert (
        "group 5 is not known" in console_check(serving, posture.check_console).reason
    )


def test_a_group_that_holds_one_of_the_two_or_none_does_not_fail(serving, monkeypatch):
    monkeypatch.setattr(posture, "_group_members", lambda gid: set())
    assert console_check(serving, posture.check_console).status == PASS


def test_the_members_of_a_group_are_those_it_lists_and_those_with_it_as_primary(
    monkeypatch,
):
    NS = types.SimpleNamespace

    monkeypatch.setattr(
        posture,
        "grp",
        NS(getgrgid=lambda gid: NS(gr_mem=["a", "b"]) if gid == 7 else 1 / 0),
    )
    accounts = [NS(pw_name="c", pw_gid=7), NS(pw_name="d", pw_gid=8)]
    monkeypatch.setattr(posture, "pwd", NS(getpwall=lambda: accounts))
    assert posture._group_members(7) == {"a", "b", "c"}

    def unknown(gid):
        raise KeyError(gid)

    monkeypatch.setattr(posture, "grp", NS(getgrgid=unknown))
    with pytest.raises(posture.NotRead, match="group 7 is not known"):
        posture._group_members(7)


def test_a_user_that_the_database_lacks_is_named_by_its_number(monkeypatch):
    assert posture._user_name(0) == "root"
    assert posture._user_name(4_000_000_123) == "uid 4000000123"


def test_a_socket_directory_or_socket_that_is_not_as_built_fails(serving):
    folder = serving.tmp_path / "run" / "console"
    os.chmod(folder, 0o755)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert (
        "the socket directory or the socket is not as the kernel builds them"
        in found.reason
    )
    os.chmod(folder, 0o710)
    os.chmod(folder / "kernel.sock", 0o666)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and "(socket mode)" in found.reason
    os.chmod(folder / "kernel.sock", 0o660)
    assert console_check(serving, posture.check_console).status == PASS
    (folder / "kernel.sock").unlink()
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert found.reason.endswith(
        "the socket directory or the socket cannot be read (No such file or directory)"
    )


def test_a_socket_directory_of_another_owner_than_the_kernels_fails(
    serving, monkeypatch
):
    real = os.lstat

    def other(path, *a, **k):
        info = real(path, *a, **k)
        if str(path).endswith("run/console"):
            fields = list(info)
            fields[4] = info.st_uid + 1000
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(posture.os, "lstat", other)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and "(directory owner)" in found.reason


def test_a_group_that_is_not_named_or_known_fails(serving, monkeypatch):
    monkeypatch.delenv("NGARI_CONSOLE_GROUP")
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "the console group is not usable (group unset)" in found.reason
    monkeypatch.setenv("NGARI_CONSOLE_GROUP", "no-such-group-here")
    assert "(group unknown)" in console_check(serving, posture.check_console).reason


def test_the_group_comes_from_the_environment_that_is_read(serving):
    env = {k: v for k, v in os.environ.items() if k != "NGARI_CONSOLE_GROUP"}
    found = console_check(serving, posture.check_console, env=env)
    assert found.status == FAIL and "group unset" in found.reason


def _policy(site, clients):
    path = site.store / "api_policy.json"
    path.write_text(json.dumps({"version": 1, "clients": clients}))
    path.chmod(0o600)


def test_a_console_uid_with_another_policy_group_fails_console(serving):
    _policy(serving, [{"uid": CONSOLE_UID, "groups": ["console", "read"]}])
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "api_policy.json is refused: policy console groups" in found.reason


def test_a_policy_that_gives_the_console_to_root_or_the_kernel_fails(serving):
    _policy(serving, [{"uid": CONSOLE_UID, "groups": ["console"]},
                      {"uid": 0, "groups": ["console"]}])  # fmt: skip
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and "policy console uid" in found.reason


def test_a_policy_that_gives_the_console_to_the_kernels_own_user_fails(
    serving, monkeypatch
):
    monkeypatch.setattr(posture, "_kernel_uid", lambda store: 1234)
    _policy(serving, [{"uid": CONSOLE_UID, "groups": ["console"]},
                      {"uid": 1234, "groups": ["console"]}])  # fmt: skip
    found = console_check(serving, posture.check_console)
    assert "api_policy.json is refused: policy console uid" in found.reason


def test_a_policy_that_does_not_name_the_listener_user_fails(serving):
    _policy(serving, [{"uid": CONSOLE_UID + 5, "groups": ["console"]}])
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert "a process of user 4321 (pid 700) holds the socket" in found.reason


def test_a_missing_or_unreadable_policy_fails(serving):
    (serving.store / "api_policy.json").unlink()
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert (
        "api_policy.json is not there, so no user holds the console group"
        in found.reason
    )
    (serving.store / "api_policy.json").write_text("{")
    assert (
        "api_policy.json is refused: policy malformed"
        in console_check(serving, posture.check_console).reason
    )
    (serving.store / "api_policy.json").unlink()
    (serving.store / "api_policy.json").mkdir()
    assert "is not read" in console_check(serving, posture.check_console).reason


def test_every_reason_of_a_failing_console_is_given_up_to_five(serving, monkeypatch):
    monkeypatch.setattr(posture, "_group_members", lambda gid: {"a", "b", "c"})
    tables(v4=[sock("127.0.0.1", 9443, 0)])
    (serving.store / "api_policy.json").unlink()
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert found.reason.count("; ") == 2
    assert posture._some(["a", "b", "c", "d", "e"]) == "a; b; c; d; e"
    assert posture._some(list("abcdefgh")) == "a; b; c; d; e; and 3 more"


def test_a_console_held_after_a_revert_whose_entry_is_not_written_fails(
    serving, monkeypatch
):
    state = types.SimpleNamespace(
        held={"change": "c" * 16, "from": 3, "to": 2, "reason": "audit", "by": "x"}
    )
    facts = posture.ConsoleFacts(None, 3, cs.effective({"console": {"enabled": True}}),
                                 state, True)  # fmt: skip
    monkeypatch.setattr(posture, "console_facts", lambda holder: facts)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL
    assert found.reason == (
        f"the console is held: the revert of change {'c' * 16} to version 2 is "
        "not recorded in the audit log (audit)"
    )


def test_a_hold_file_that_the_entries_support_holds_the_console(serving):
    """The hold file counts only for the revert of the change pending confirm."""
    store = serving.store
    pending = serving.version + 1
    record = {
        "version": 1, "number": pending, "change": None,
        "from_version": serving.version, "applied_at": "2026-01-01T00:00:00Z",
        "confirm_seconds": 60, "settings": {"console": serving.current()},
    }  # fmt: skip
    cs.version_path(store, pending).write_bytes(cs.version_bytes(record))
    serving.kernel._changes_audit(
        "change_applied", "alice", "c" * 16,
        {"to_version": pending, "from_version": serving.version,
         "version_sha256": cs.version_sha256(record),
         "confirm_until": "2999-01-01T00:00:00Z"},
    )  # fmt: skip
    held = {"change": "c" * 16, "from": pending, "to": serving.version,
            "reason": "audit", "by": "alice"}  # fmt: skip
    cs.held_path(store).write_text(json.dumps(held))
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and found.reason.startswith("the console is held")
    cs.held_path(store).write_text(json.dumps({**held, "change": "d" * 16}))
    assert not console_check(serving, posture.check_console).reason.startswith(
        "the console is held"
    )


def test_a_console_whose_settings_do_not_read_fails_every_check_but_names_why(
    site, monkeypatch
):
    path = cs.version_path(site.store, site.version)
    record = json.loads(path.read_bytes())
    record["settings"]["console"]["enabled"] = False
    path.write_bytes(cs.version_bytes(record))
    for check in (
        posture.check_console,
        posture.check_console_trust,
        posture.check_console_test_login,
        posture.check_console_admins,
        posture.check_console_changes,
    ):
        found = console_check(site, check)
        assert found.status == FAIL, check.__name__
        assert found.reason == (
            "not read: version 1 does not match the entry that made it"
        )


def test_a_key_that_cannot_be_read_fails_the_console_checks(site, monkeypatch):
    def refused(self):
        raise posture.NotRead("the key is gone")

    monkeypatch.setattr(posture.Store, "keys", refused)
    for check in (
        posture.check_console,
        posture.check_console_trust,
        posture.check_console_test_login,
        posture.check_console_admins,
        posture.check_console_changes,
    ):
        found = console_check(site, check)
        assert found.status == FAIL
        assert found.reason == "not read: the audit key is not read: the key is gone"


def test_a_store_with_no_console_directory_needs_no_key(master, monkeypatch, capsys):
    def refused(self):
        raise AssertionError("a key was asked for")

    monkeypatch.setattr(posture.Store, "keys", refused)
    holder = posture.Store(master / "sovereign", dict(os.environ), "pid 9", SYS, None,
                           PROC / "net")  # fmt: skip
    assert posture.check_console(holder).status == PASS
    assert posture.check_console_test_login(holder).status == PASS
    assert posture.check_console_trust(holder).status == NOT_APPLICABLE
    assert posture.check_console_admins(holder).status == NOT_APPLICABLE
    assert posture.check_console_changes(holder).status == NOT_APPLICABLE


@pytest.mark.parametrize(
    ("error", "words"),
    [
        (ValueError("x"), "the console's settings do not read"),
        (KeyError("x"), "the console's settings do not read"),
        (PermissionError(13, "Permission denied"), "Permission denied"),
    ],
)
def test_a_scan_that_breaks_fails_the_console_checks_and_says_why(
    site, monkeypatch, error, words
):
    def broken(*args, **kwargs):
        raise error

    monkeypatch.setattr(posture.cs, "scan", broken)
    found = console_check(site, posture.check_console)
    assert found.status == FAIL and words in found.reason


def test_a_console_directory_that_is_not_a_directory_fails(master, capsys):
    folder = master / "sovereign" / "console"
    if folder.exists():
        folder.rmdir()
    folder.write_text("x")
    _, _, checks = report([], capsys)
    assert {checks[n]["status"] for n in CONSOLE_CHECKS} == {FAIL}
    assert checks["console"]["reason"].endswith("console is not a directory")


def test_a_console_directory_that_cannot_be_looked_at_fails(master, monkeypatch):
    real = os.lstat

    def denied(path, *a, **k):
        if str(path).endswith("sovereign/console"):
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **k)

    monkeypatch.setattr(posture.os, "lstat", denied)
    holder = posture.Store(master / "sovereign", dict(os.environ), "pid 9", SYS, None,
                           PROC / "net")  # fmt: skip
    found = posture.check_console(holder)
    assert found.status == FAIL and found.reason.startswith("not read: ")


def test_a_console_directory_with_no_version_is_off(master):
    (master / "sovereign" / "console").mkdir(exist_ok=True)
    holder = posture.Store(master / "sovereign", dict(os.environ), "pid 9", SYS, None,
                           PROC / "net")  # fmt: skip
    assert posture.check_console(holder).reason == "off: no socket listens on port 9443"
    assert posture.check_console_changes(holder).status == NOT_APPLICABLE


# -- console_trust -----------------------------------------------------------------------------


def test_console_trust_is_not_applicable_while_the_console_is_off(site):
    site.change(enabled=False)
    found = console_check(site, posture.check_console_trust)
    assert (found.status, found.reason) == (
        NOT_APPLICABLE,
        "the console is off in the settings in force",
    )


def test_console_trust_passes_with_a_fresh_crl_and_names_the_hours_left(site):
    found = console_check(site, posture.check_console_trust)
    assert found.status == PASS
    assert found.reason == (
        "1 CAs issued the 4 enrolled certificates and each has a fresh CRL; the "
        f"soonest, of CA {site.ca.sha[:16]}, runs out in 72 hours"
    )


def test_the_hours_left_follow_the_age_limit_when_it_comes_first(site):
    site.change(trust={"cas": [site.ca.sha], "crl_max_age_hours": 24})
    found = console_check(site, posture.check_console_trust)
    assert found.status == PASS and found.reason.endswith("runs out in 23 hours")


def test_a_crl_that_is_missing_fails_console_trust(site):
    console_trust.crl_path(site.store, site.ca.sha).unlink()
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert found.reason == f"no CRL is held for CA {site.ca.sha[:16]}"


def test_a_crl_that_is_past_its_next_update_or_age_limit_fails(site):
    path = console_trust.crl_path(site.store, site.ca.sha)
    old = site.ca.crl(
        number=2,
        last=trust_pki.NOW - trust_pki.dt.timedelta(days=9),
        next_=trust_pki.NOW + trust_pki.dt.timedelta(days=1),
    )
    path.write_bytes(old)  # 9 days old, next update ahead: over the 168 hour limit
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert found.reason == f"the CRL of CA {site.ca.sha[:16]} is not fresh"
    gone = site.ca.crl(
        number=3,
        last=trust_pki.NOW - trust_pki.dt.timedelta(days=3),
        next_=trust_pki.NOW - trust_pki.dt.timedelta(days=1),
    )
    path.write_bytes(gone)
    assert console_check(site, posture.check_console_trust).status == FAIL
    site.change(trust={"cas": [site.ca.sha], "crl_max_age_hours": 720})
    path.write_bytes(old)
    assert console_check(site, posture.check_console_trust).status == PASS


def test_a_ca_past_its_end_date_fails_console_trust(site, monkeypatch):
    later = FROZEN + trust_pki.dt.timedelta(days=400)
    monkeypatch.setattr(posture, "_now", lambda: later)
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert f"CA {site.ca.sha[:16]} is past its end date" in found.reason


def test_a_ca_is_past_its_end_date_from_the_second_it_ends(site, monkeypatch):
    ends = console_trust.not_after(site.ca.cert)
    monkeypatch.setattr(posture, "_now", lambda: ends)
    assert (
        "is past its end date"
        in console_check(site, posture.check_console_trust).reason
    )
    monkeypatch.setattr(
        posture, "_now", lambda: ends - trust_pki.dt.timedelta(seconds=1)
    )
    assert (
        "past its end date"
        not in console_check(site, posture.check_console_trust).reason
    )


def test_an_enrolled_certificate_with_no_path_to_a_trusted_ca_fails(site):
    other = trust_pki.CA("Other Root", "p384")
    key = trust_pki.new_key("p256")
    cert = other.issue(key.public_key(), cn="mallory")
    fingerprint = console_trust.sha256_of(cert)
    operators = site.store / "operators"
    (operators / "mallory.pem").write_bytes(trust_pki.pem(cert))
    (operators / "mallory.json").write_bytes(
        identity_bytes("mallory", "Mallory", fingerprint)
    )
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert found.reason == "the certificate of mallory has no path to a trusted CA"


def test_a_ca_the_settings_do_not_trust_leaves_a_path_missing(site):
    site.change(trust={"cas": [], "crl_max_age_hours": 168})
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL and "has no path to a trusted CA" in found.reason


def test_a_store_with_no_enrolled_certificate_passes_console_trust_and_says_so(site):
    for path in (site.store / "operators").iterdir():
        path.unlink()
    found = console_check(site, posture.check_console_trust)
    assert (found.status, found.reason) == (
        PASS,
        "no enrolled certificate has a CA to check",
    )


def test_an_identity_whose_certificate_is_not_pinned_is_left_out_of_console_trust(site):
    (site.store / "operators" / "bob.pem").unlink()
    found = console_check(site, posture.check_console_trust)
    assert found.status == PASS and "the 3 enrolled certificates" in found.reason


def test_a_ca_bundle_that_does_not_read_fails_console_trust(site):
    console_trust.bundle_path(site.store).write_text("not a certificate")
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL and found.reason.startswith("not read: ")


def test_a_certificate_file_that_does_not_read_fails_console_trust(site):
    (site.store / "operators" / "bob.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nxx\n"
    )
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL and found.reason.startswith("not read: ")


def test_an_intermediate_ca_is_checked_too(site, monkeypatch):
    inter = trust_pki.CA("Intermediate", "p384", parent=site.ca)
    key = trust_pki.new_key("p256")
    cert = inter.issue(key.public_key(), cn="erin", days=LONG_LIVED)
    fingerprint = console_trust.sha256_of(cert)
    (site.store / "operators" / "erin.pem").write_bytes(trust_pki.pem(cert))
    (site.store / "operators" / "erin.json").write_bytes(
        identity_bytes("erin", "Erin", fingerprint)
    )
    console_trust.stage_cas(site.store, trust_pki.pem(inter.cert))
    site.change(
        trust={"cas": sorted([site.ca.sha, inter.sha]), "crl_max_age_hours": 168}
    )
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert found.reason == f"no CRL is held for CA {inter.sha[:16]}"
    only_erin = [
        p for p in (site.store / "operators").iterdir() if "erin" not in p.name
    ]
    for path in only_erin:
        path.unlink()
    console_trust.crl_path(site.store, inter.sha).write_bytes(inter.crl())
    console_trust.crl_path(site.store, site.ca.sha).unlink()
    found = console_check(site, posture.check_console_trust)
    assert found.reason == f"no CRL is held for CA {site.ca.sha[:16]}"
    console_trust.crl_path(site.store, site.ca.sha).write_bytes(site.ca.crl())
    soon = trust_pki.NOW + trust_pki.dt.timedelta(days=1)
    console_trust.crl_path(site.store, inter.sha).write_bytes(inter.crl(next_=soon))
    found = console_check(site, posture.check_console_trust)
    assert found.status == PASS and found.reason.startswith("2 CAs issued the 1 ")
    assert found.reason.endswith(f"of CA {inter.sha[:16]}, runs out in 24 hours")


# -- console_test_login ------------------------------------------------------------------------


def test_console_test_login_passes_off(site):
    found = console_check(site, posture.check_console_test_login)
    assert (found.status, found.reason, found.environment) == (PASS, "off", None)


# -- console_admins ----------------------------------------------------------------------------


def test_console_admins_is_not_applicable_while_the_console_is_off(site):
    site.change(enabled=False)
    found = console_check(site, posture.check_console_admins)
    assert found.status == NOT_APPLICABLE


def test_one_admin_fails_console_admins(site):
    found = console_check(site, posture.check_console_admins)
    assert found.status == FAIL
    assert found.reason == "1 persons hold admin with a usable card, fewer than two"


def test_two_persons_holding_admin_with_good_certificates_pass(two_admins):
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == PASS
    assert found.reason == (
        "2 persons hold admin with certificates pinned, not revoked and valid 30 "
        "more days; every identity and admin grant has the record it needs"
    )


def test_posture_fails_when_roles_json_and_the_log_disagree(two_admins, monkeypatch):
    monkeypatch.setattr(posture, "_REASONS_SHOWN", 50)  # every reason
    from core.kernel.data_plane.roles import roles_bytes

    (two_admins.store / "roles.json").write_bytes(
        roles_bytes({"alice": ["admin"], "carol": []})
    )
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "roles.json and the audit log disagree on admin for carol" in found.reason
    assert "disagree on admin for alice" not in found.reason
    (two_admins.store / "roles.json").write_bytes(
        roles_bytes({"alice": ["admin"], "carol": ["admin"], "dave": ["admin"]})
    )
    two_admins.log("roles_changed", "dave", {"from": [], "to": []})
    found = console_check(two_admins, posture.check_console_admins)
    assert "disagree on admin for dave" in found.reason


def test_set_roles_clears_the_disagreement_a_hand_edit_left(two_admins, monkeypatch):
    from core.kernel.data_plane import keys_cli
    from core.kernel.data_plane.roles import roles_bytes

    monkeypatch.setattr(posture, "_REASONS_SHOWN", 50)
    store = two_admins.store
    (store / "roles.json").write_bytes(roles_bytes({"alice": ["admin"]}))
    found = console_check(two_admins, posture.check_console_admins)
    assert "roles.json and the audit log disagree on admin for carol" in found.reason
    env = {"NGARI_DATA_DIR": str(store.parent)}
    entries = keys_cli.CommandEntries.load(store, env)
    keys_cli.set_roles(store, "carol", "none", entries=entries)
    found = console_check(two_admins, posture.check_console_admins)
    assert "disagree on admin" not in found.reason


def test_a_deleted_roles_file_fails_posture_and_set_roles_does_not_mend_it(
    two_admins, monkeypatch
):
    from core.kernel.data_plane import keys_cli

    monkeypatch.setattr(posture, "_REASONS_SHOWN", 50)
    store = two_admins.store
    (store / "roles.json").unlink()
    found = console_check(two_admins, posture.check_console_admins)
    assert "disagree on admin for alice" in found.reason
    entries = keys_cli.CommandEntries.load(store, {"NGARI_DATA_DIR": str(store.parent)})
    with pytest.raises(keys_cli.MigrationError, match="no admin"):
        keys_cli.set_roles(store, "carol", "none", entries=entries)


def test_a_user_the_log_never_names_is_no_disagreement(two_admins, monkeypatch):
    monkeypatch.setattr(posture, "_REASONS_SHOWN", 50)  # every reason
    from core.kernel.data_plane.roles import roles_bytes

    (two_admins.store / "roles.json").write_bytes(
        roles_bytes({"alice": ["admin"], "carol": ["admin"], "erin": ["admin"]})
    )
    found = console_check(two_admins, posture.check_console_admins)
    assert "disagree on admin for erin" not in found.reason


def test_posture_does_not_count_a_keyless_grant_after_the_cut_over(two_admins):
    from core.kernel.data_plane import _last_entry, _write_entry
    from core.kernel.data_plane.roles import roles_bytes

    (two_admins.store / "roles.json").write_bytes(
        roles_bytes({"alice": ["admin"], "carol": ["admin"], "bob": ["admin"]})
    )
    with open(two_admins.store / "audit" / "sovereign_audit.log", "a+b") as f:
        prev = _last_entry(f)[1]
        _write_entry(f, prev, "roles_changed", "local", "bob",
                     {"from": [], "to": ["admin"]}, None)  # fmt: skip
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "bob has no two-admin record that holds" in found.reason


def test_two_admin_ids_of_one_person_count_once(two_admins):
    store = two_admins.store
    (store / "operators" / "carol.json").write_bytes(
        identity_bytes("carol", "Carol", two_admins.fingerprints["carol"], "alice")
    )
    # alice is not carol's person: the person is the id asserted in the file
    (store / "operators" / "alice.json").write_bytes(
        identity_bytes("alice", "Alice", two_admins.fingerprints["alice"], "alice")
    )
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert found.reason.startswith("1 persons hold admin")


def test_an_admin_with_no_roles_file_counts_for_nothing(two_admins):
    (two_admins.store / "roles.json").unlink()
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert found.reason.startswith("0 persons hold admin")


def test_an_admin_whose_certificate_is_revoked_does_not_count(two_admins):
    serial = two_admins.certs["carol"].serial_number
    console_trust.crl_path(two_admins.store, two_admins.ca.sha).write_bytes(
        two_admins.ca.crl(number=2, revoked=[serial])
    )
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "carol's certificate is revoked" in found.reason


def test_an_admin_whose_certificate_ends_within_30_days_does_not_count(
    two_admins, monkeypatch
):
    soon = FROZEN + trust_pki.dt.timedelta(days=LONG_LIVED - 29)
    monkeypatch.setattr(posture, "_now", lambda: soon)
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "alice's certificate is not valid for 30 more days" in found.reason
    just = FROZEN + trust_pki.dt.timedelta(days=LONG_LIVED - 31)
    monkeypatch.setattr(posture, "_now", lambda: just)
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_an_admin_certificate_with_exactly_30_days_left_counts(two_admins, monkeypatch):
    exactly = two_admins.certs["alice"].not_valid_after_utc - trust_pki.dt.timedelta(
        days=30
    )
    carol = two_admins.certs["carol"].not_valid_after_utc - trust_pki.dt.timedelta(
        days=30
    )
    assert exactly == carol  # both certificates were issued in the same second
    monkeypatch.setattr(posture, "_now", lambda: exactly)
    assert console_check(two_admins, posture.check_console_admins).status == PASS
    monkeypatch.setattr(
        posture, "_now", lambda: exactly + trust_pki.dt.timedelta(seconds=1)
    )
    assert console_check(two_admins, posture.check_console_admins).status == FAIL


def test_an_admin_whose_certificate_is_not_valid_yet_does_not_count(
    two_admins, monkeypatch
):
    monkeypatch.setattr(
        posture, "_now", lambda: FROZEN - trust_pki.dt.timedelta(days=3)
    )
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL and "not valid for 30 more days" in found.reason


def test_an_admin_with_no_identity_or_no_pinned_certificate_does_not_count(two_admins):
    (two_admins.store / "operators" / "carol.json").unlink()
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "carol holds admin with no operator identity" in found.reason
    (two_admins.store / "operators" / "carol.json").write_bytes(
        identity_bytes("carol", "Carol", two_admins.fingerprints["carol"])
    )
    (two_admins.store / "operators" / "carol.pem").unlink()
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "carol's certificate is not pinned" in found.reason


def test_an_admin_whose_card_was_not_proved_to_hold_its_key_does_not_count(
    two_admins,
):
    two_admins.log(
        "operator_pinned", "carol",
        {"name": "Carol", "fingerprint": two_admins.fingerprints["carol"],
         "possession": "not checked"},
    )  # fmt: skip
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "carol's card was not proved to hold its key" in found.reason


def test_a_pinned_certificate_with_no_pinning_entry_fails(two_admins):
    key = trust_pki.new_key("p256")
    cert = two_admins.ca.issue(key.public_key(), cn="eve", days=LONG_LIVED)
    (two_admins.store / "operators" / "eve.pem").write_bytes(trust_pki.pem(cert))
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert (
        found.reason
        == (
            f"the pinned certificate {console_trust.sha256_of(cert)[:16]} has no "
            "operator_pinned entry"
        )
        or "1 pinned certificates have no operator_pinned entry" in found.reason
    )
    key2 = trust_pki.new_key("p256")
    cert2 = two_admins.ca.issue(key2.public_key(), cn="eve2", days=LONG_LIVED)
    (two_admins.store / "operators" / "eve2.pem").write_bytes(trust_pki.pem(cert2))
    assert (
        "2 pinned certificates have no operator_pinned entry"
        in console_check(two_admins, posture.check_console_admins).reason
    )


def test_a_certificate_the_kernel_found_with_no_card_check_after_it_fails(two_admins):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": fingerprint})
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert found.reason == (
        f"the kernel found the certificate {fingerprint[:16]} of bob and no card "
        "check follows"
    )
    two_admins.log(
        "operator_card_checked", "bob",
        {"fingerprint": fingerprint, "possession": "not checked"},
    )  # fmt: skip
    assert console_check(two_admins, posture.check_console_admins).status == FAIL
    record_check(two_admins, "bob")
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_a_found_entry_with_no_fingerprint_is_not_a_certificate_to_check(two_admins):
    two_admins.log("operator_certificate_found", "bob", {})
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": 7})
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_a_pinning_with_the_card_checked_answers_a_found_certificate(two_admins):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": fingerprint})
    assert console_check(two_admins, posture.check_console_admins).status == FAIL
    two_admins.log(
        "operator_pinned", "bob",
        {"name": "Bob", "fingerprint": fingerprint, "possession": "checked",
         "proof": two_admins.proof("bob", "enrolment")},
    )  # fmt: skip
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_a_card_check_of_another_certificate_does_not_answer_a_found_one(two_admins):
    found_fp = two_admins.fingerprints["bob"]
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": found_fp})
    two_admins.log(
        "operator_card_checked", "bob",
        {"fingerprint": two_admins.fingerprints["dave"], "possession": "checked",
         "proof": two_admins.proof("dave", "card check", as_user="bob")},
    )  # fmt: skip
    assert console_check(two_admins, posture.check_console_admins).status == FAIL
    two_admins.log(
        "operator_card_checked", "dave",
        {"fingerprint": found_fp, "possession": "checked",
         "proof": two_admins.proof("bob", "card check", as_user="dave")},
    )  # fmt: skip
    # a certificate is known by its fingerprint, whoever the entry names
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_a_card_check_before_the_found_entry_does_not_answer_it(two_admins):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log(
        "operator_card_checked", "bob",
        {"fingerprint": fingerprint, "possession": "checked"},
    )  # fmt: skip
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": fingerprint})
    assert console_check(two_admins, posture.check_console_admins).status == FAIL


def test_an_identity_pinned_after_the_first_console_version_needs_its_record(
    two_admins,
):
    key = trust_pki.new_key("p256")
    cert = two_admins.ca.issue(key.public_key(), cn="frank", days=LONG_LIVED)
    fingerprint = console_trust.sha256_of(cert)
    (two_admins.store / "operators" / "frank.pem").write_bytes(trust_pki.pem(cert))
    (two_admins.store / "operators" / "frank.json").write_bytes(
        identity_bytes("frank", "Frank", fingerprint)
    )
    two_admins.log(
        "operator_pinned", "frank",
        {"name": "Frank", "fingerprint": fingerprint, "possession": "checked"},
    )  # fmt: skip
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert (
        "frank has no two-admin record that holds (there is no record)" in found.reason
    )


def test_an_admin_granted_after_the_first_console_version_needs_its_record(two_admins):
    roles = {"alice": ["admin"], "carol": ["admin"], "dave": ["admin"]}
    two_admins.set_files_roles(roles)
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert "dave has no two-admin record that holds" in found.reason


def test_an_admin_with_no_record_is_not_counted_as_a_person(two_admins):
    two_admins.set_files_roles({"alice": ["admin"], "dave": ["admin"]})
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert found.reason.startswith("1 persons hold admin with a usable card")
    assert "dave has no two-admin record that holds" in found.reason


def test_a_roles_file_that_does_not_read_fails_console_admins(two_admins):
    (two_admins.store / "roles.json").write_text("{")
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL and found.reason.startswith("not read: ")


# -- console_changes ---------------------------------------------------------------------------


def _pending(site, until, number=None):
    """A version a change applied that waits for its confirm until `until`."""
    store = site.store
    number = cs.next_number(store, site.version)
    record = {
        "version": 1, "number": number, "change": None,
        "from_version": site.version, "applied_at": "2026-01-01T00:00:00Z",
        "confirm_seconds": 60, "settings": {"console": site.current()},
    }  # fmt: skip
    cs.version_path(store, number).write_bytes(cs.version_bytes(record))
    site.kernel._changes_audit(
        "change_applied", "alice", "ab" * 8,
        {"to_version": number, "from_version": site.version,
         "version_sha256": cs.version_sha256(record), "confirm_until": until},
    )  # fmt: skip
    cs.write_pointer(store, number)
    site.version = number
    return number


def test_console_changes_passes_when_every_version_has_its_entry(site):
    found = console_check(site, posture.check_console_changes)
    assert found.status == PASS
    assert found.reason == "1 versions, each backed by its entry; version 1 is in force"
    site.change(banner="two")
    found = console_check(site, posture.check_console_changes)
    assert found.reason == "2 versions, each backed by its entry; version 2 is in force"


def test_console_changes_checks_a_console_that_is_off_but_has_versions(site):
    site.change(enabled=False)
    found = console_check(site, posture.check_console_changes)
    assert found.status == PASS and "version 2 is in force" in found.reason


def test_a_version_file_on_a_store_with_no_version_in_force_is_not_a_clean_one(master):
    store = master / "sovereign"
    record = {"version": 1, "number": 1, "change": None, "from_version": 0,
              "applied_at": "x", "confirm_seconds": 0, "settings": {}}  # fmt: skip
    cs.version_path(store, 1).parent.mkdir(parents=True, exist_ok=True)
    cs.version_path(store, 1).write_bytes(cs.version_bytes(record))
    holder = posture.Store(store, dict(os.environ), "pid 9", SYS, None, PROC / "net")
    found = posture.check_console_changes(holder)
    assert found.status == FAIL
    assert found.reason == "version 1 has no entry in the audit log"


def test_a_version_an_entry_backs_with_no_file_and_none_in_force_fails(
    site, monkeypatch
):
    state = types.SimpleNamespace(backed={1: "ab" * 32}, pending=None, held=None)
    facts = posture.ConsoleFacts(None, 0, cs.effective({}), state, True)
    cs.version_path(site.store, 1).unlink()
    monkeypatch.setattr(posture, "console_facts", lambda holder: facts)
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL and found.reason == "version 1 cannot be read"


def test_a_version_file_with_no_entry_fails_console_changes(site):
    record = {"version": 1, "number": 9, "change": None, "from_version": 1,
              "applied_at": "x", "confirm_seconds": 0, "settings": {}}  # fmt: skip
    cs.version_path(site.store, 9).write_bytes(cs.version_bytes(record))
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL
    assert found.reason == "version 9 has no entry in the audit log"


def test_a_version_file_that_differs_from_its_entry_fails_console_changes(site):
    path = cs.version_path(site.store, 1)
    record = json.loads(path.read_bytes())
    record["settings"]["console"]["banner"] = "changed"
    path.write_bytes(cs.version_bytes(record))
    found = console_check(site, posture.check_console)
    assert found.status == FAIL  # the settings in force do not read
    assert found.reason.startswith("not read: version 1 does not match")
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL


def test_a_version_an_entry_names_with_no_file_fails_console_changes(site):
    site.change(banner="two")
    cs.version_path(site.store, 1).unlink()
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL
    assert found.reason == "version 1 cannot be read"


def test_a_stale_version_file_beside_the_one_in_force_fails_console_changes(site):
    site.change(banner="two")
    path = cs.version_path(site.store, 1)
    record = json.loads(path.read_bytes())
    record["settings"]["console"]["banner"] = "other"
    path.write_bytes(cs.version_bytes(record))
    cs.write_pointer(site.store, 2)
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL and found.reason == "version 1 does not match its entry"


def test_a_change_pending_confirm_inside_its_deadline_passes_and_is_named(site):
    _pending(site, "2999-01-01T00:00:00Z")
    found = console_check(site, posture.check_console_changes)
    assert found.status == PASS
    assert found.reason.endswith(
        f"; change {'ab' * 8} awaits its confirm until 2999-01-01T00:00:00Z"
    )


def test_a_deadline_passed_while_the_kernel_was_down_fails_console_changes(site):
    until = (FROZEN - trust_pki.dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _pending(site, until)
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL
    assert found.reason == (
        f"the deadline of change {'ab' * 8} to confirm version 2 passed at {until} "
        "and it is not reverted"
    )


def test_a_deadline_only_just_passed_waits_for_the_kernels_revert(site):
    just = (FROZEN - trust_pki.dt.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _pending(site, just)
    found = console_check(site, posture.check_console_changes)
    assert found.status == PASS
    assert found.reason.endswith(
        f"; change {'ab' * 8} passed its deadline {just}, waiting for the kernel's revert"
    )
    long_ago = (FROZEN - trust_pki.dt.timedelta(seconds=180)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    site.apply({"enabled": True})  # clear: a later version is not pending
    assert posture._CONFIRM_GRACE_SECONDS == 120
    assert console_check(site, posture.check_console_changes).status == PASS
    _pending(site, long_ago)
    assert console_check(site, posture.check_console_changes).status == FAIL


def test_a_deadline_that_does_not_read_fails_console_changes(site):
    _pending(site, "tomorrow")
    found = console_check(site, posture.check_console_changes)
    assert found.status == FAIL
    assert found.reason == "the confirm deadline of a pending change does not read"


# -- what the console checks leave alone ----------------------------------------------------------


def _stamped(moment, action, **details) -> bytes:
    head = f'{{"timestamp": "{moment.isoformat()}", "action": "{action}", '
    return (head + f'"details": {json.dumps(details)}}}\n').encode()


def _acknowledged_jump(site):
    """Lines in the audit log that show a clock that jumped and a clock
    acknowledgement that answers it: counting the acknowledgement would run the
    verifier."""
    day = trust_pki.dt.timedelta(days=1)
    lines = [
        _stamped(FROZEN - 3 * day, "console_started"),
        _stamped(FROZEN + 5 * day, "console_started"),
        _stamped(
            FROZEN + day, "console_clock_acknowledged",
            node="n", nonce="a" * 32, signature="00", user="alice",
        ),
    ]  # fmt: skip
    with open(cs.audit_log_path(site.store), "ab") as f:
        f.write(b"".join(lines))


def test_the_console_checks_write_nothing_connect_to_nothing_and_run_no_program(
    serving, monkeypatch
):
    _acknowledged_jump(serving)
    seen = []
    real_popen, real_connect, real_open = (
        subprocess.Popen.__init__,
        socket.socket.connect,
        os.open,
    )
    writes = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

    def popen(self, *a, **k):
        seen.append(("program", a[:1]))
        return real_popen(self, *a, **k)

    def connect(self, *a):
        seen.append(("connect", a))
        return real_connect(self, *a)

    def opened(path, flags, *a, **k):
        if flags & writes:
            seen.append(("write", str(path)))
        return real_open(path, flags, *a, **k)

    real_builtin = open

    def builtin(file, mode="r", *a, **k):
        if set(mode) & set("wax+"):
            seen.append(("write", str(file)))
        return real_builtin(file, mode, *a, **k)

    monkeypatch.setattr(
        posture.ct, "ack_verifies", lambda *a: seen.append(("verifier", a)) or False
    )
    monkeypatch.setattr(subprocess.Popen, "__init__", popen)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(os, "open", opened)
    monkeypatch.setattr("builtins.open", builtin)
    before = tree(serving.store.parent)
    holder = holder_of(serving)
    found = [
        check(holder)
        for check in (
            posture.check_console,
            posture.check_console_trust,
            posture.check_console_test_login,
            posture.check_console_admins,
            posture.check_console_changes,
        )
    ]
    monkeypatch.undo()
    assert seen == []
    assert [c.name for c in found] == CONSOLE_CHECKS
    assert (
        "the clock may have jumped" in found[0].reason
    )  # the acknowledgement is not honoured
    assert tree(serving.store.parent) == before
    assert before  # the store was there to be changed


def test_a_clock_that_jumped_is_seen_without_counting_an_acknowledgement(site):
    day = trust_pki.dt.timedelta(days=1)
    log = cs.audit_log_path(site.store)
    assert posture._clock_jumped(site.store, FROZEN) is False
    with open(log, "ab") as f:
        f.write(_stamped(FROZEN + day / 2, "console_started"))
    assert posture._clock_jumped(site.store, FROZEN) is False  # no gap of a day
    with open(log, "ab") as f:
        f.write(_stamped(FROZEN + 20 * day, "console_started"))
    assert posture._clock_jumped(site.store, FROZEN) is True
    assert (
        posture._clock_jumped(site.store, FROZEN + 30 * day) is False
    )  # now is past it
    with open(log, "ab") as f:  # a last line a crash cut short is not read
        f.write(_stamped(FROZEN + 90 * day, "console_started")[:-1])
    assert posture._clock_jumped(site.store, FROZEN + 30 * day) is False


def test_a_clock_check_of_a_missing_log_says_no_jump_and_of_a_fifo_is_refused(tmp_path):
    assert posture._clock_jumped(tmp_path, FROZEN) is False
    (tmp_path / "audit").mkdir()
    os.mkfifo(tmp_path / "audit" / "sovereign_audit.log")
    with pytest.raises(OSError):
        posture._clock_jumped(tmp_path, FROZEN)


def test_the_report_runs_the_five_console_checks_after_the_engine_checks(
    master, capsys
):
    _, _, checks = report([], capsys)
    names = list(checks)
    assert names[names.index("engine_uid") + 1 : -1] == CONSOLE_CHECKS


def test_the_page_names_the_console_checks_and_the_state():
    text = " ".join((REPO_ROOT / "docs" / "POSTURE.md").read_text().split())
    for name in CONSOLE_CHECKS:
        assert f"| `{name}` |" in text, name
    for words in (
        "`unverified` or `not applicable` (printed `n/a`)",
        "the exit status ignores it",
        "`not_applicable`",
        "On with no listener is `unverified`",
        "`not applicable` while the console is off",
    ):
        assert words in text, words


# -- the console directory, the ports a version signed, and the lock -----------------------------

FIVE = (
    posture.check_console,
    posture.check_console_trust,
    posture.check_console_test_login,
    posture.check_console_admins,
    posture.check_console_changes,
)


def test_a_console_directory_moved_aside_while_the_log_records_a_version_fails_all_five(
    site,
):
    tables(v4=[sock("0.0.0.0", 9443, 0)])
    (site.store / "console").rename(site.store / ".console-aside")
    for check in FIVE:
        found = console_check(site, check)
        assert found.status == FAIL, check.__name__
        assert found.reason == (
            "not read: the console directory is absent and the audit log records "
            "version 1"
        )


def test_the_version_the_log_records_is_the_newest_it_backs(site):
    site.change(banner="two")
    (site.store / "console").rename(site.store / ".console-aside")
    assert console_check(site, posture.check_console).reason.endswith("version 2")


def test_an_absent_console_directory_and_a_log_with_no_version_is_off(master):
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    assert posture.check_console(holder).status == PASS
    assert posture.check_console_changes(holder).status == NOT_APPLICABLE


def test_a_log_that_is_not_a_regular_file_fails_an_absent_console(tmp_path):
    (tmp_path / "sovereign" / "audit").mkdir(parents=True)
    os.mkfifo(tmp_path / "sovereign" / "audit" / "sovereign_audit.log")
    holder = posture.Store(
        tmp_path / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    found = posture.check_console(holder)
    assert found.status == FAIL and "is not a regular file" in found.reason


def test_a_log_that_cannot_be_scanned_fails_an_absent_console(master, monkeypatch):
    monkeypatch.setattr(
        posture.cs, "scan", lambda *a, **k: (_ for _ in ()).throw(OSError(13, "denied"))
    )
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    assert posture.check_console(holder).status == FAIL
    monkeypatch.setattr(
        posture.cs, "scan", lambda *a, **k: (_ for _ in ()).throw(ValueError("x"))
    )
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    assert (
        posture.check_console(holder).reason == "not read: the audit log does not read"
    )


def test_a_listener_on_any_port_a_version_signed_fails_while_the_console_is_off(site):
    site.change(bind={"interface": "lo", "address": "127.0.0.1", "port": 9500})
    site.change(enabled=False)
    for port in (9443, 9500):
        tables(v4=[sock("0.0.0.0", port, 7)])
        found = console_check(site, posture.check_console)
        assert found.status == FAIL, port
        assert "listens on port 9443, 9500 (0.0.0.0 of user 7)" in found.reason
    tables(v4=[sock("0.0.0.0", 9501, 7)])
    found = console_check(site, posture.check_console)
    assert (found.status, found.reason) == (
        PASS,
        "off: no socket listens on port 9443, 9500",
    )


def test_the_version_recorded_is_the_newest_the_log_backs_even_when_in_force_is_0(
    master, monkeypatch
):
    state = types.SimpleNamespace(expected=0, backed={3: "x"})
    monkeypatch.setattr(posture.cs, "scan", lambda *a, **k: state)
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    assert posture.check_console(holder).reason.endswith("records version 3")


def test_a_process_whose_descriptors_cannot_be_listed_beside_a_holder_is_unverified(
    serving, monkeypatch
):
    (PROC / "800" / "fd").mkdir(parents=True)
    real = os.listdir

    def denied(path):
        if str(path).endswith("800/fd"):
            raise PermissionError(13, "denied")
        return real(path)

    monkeypatch.setattr(posture.os, "listdir", denied)
    found = console_check(serving, posture.check_console)
    assert found.status == UNVERIFIED
    assert found.reason.endswith(
        "not every process could be listed, so a holder of another user may be missed"
    )


def test_a_version_file_that_does_not_read_adds_no_port(site):
    site.change(enabled=False)
    cs.version_path(site.store, 1).write_bytes(b"{")
    state = types.SimpleNamespace(backed={1: "x", 2: "y", 3: "z"})
    ok = posture.ConsoleFacts(None, 2, cs.effective({}), state, True)
    assert posture._signed_ports(holder_of(site), ok) == [9443]


def _within(seconds, call):
    """The result of call(), which must come back within seconds: a check that
    waits on a lock without a bound is a hang, and this fails instead."""
    box = []
    assert seconds <= 1.5  # a bound of 0.1 s, not 30 times it
    worker = threading.Thread(target=lambda: box.append(call()), daemon=True)
    worker.start()
    worker.join(seconds)
    assert box, "the check did not return while the audit log's lock was held"
    return box[0]


def test_a_log_whose_lock_is_held_fails_the_checks_as_runaway_trips_does(
    site, monkeypatch
):
    monkeypatch.setattr(posture.cs, "LOG_LOCK_SECONDS", 0.1)
    held = open(cs.audit_log_path(site.store), "rb")  # noqa: SIM115
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        for check in (posture.check_console, posture.check_console_trust,
                      posture.check_console_admins, posture.check_console_changes):  # fmt: skip
            found = _within(1.5, lambda check=check: console_check(site, check))
            assert found.status == FAIL, check.__name__
            assert found.reason == (
                "not read: the audit log's lock is held, so it was not read"
            )
    finally:
        held.close()
    assert console_check(site, posture.check_console_test_login).status == PASS


def test_the_default_wait_for_the_log_is_two_seconds(site):
    held = open(cs.audit_log_path(site.store), "rb")  # noqa: SIM115
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        started = time.monotonic()
        found = console_check(site, posture.check_console_test_login)
        waited = time.monotonic() - started
    finally:
        held.close()
    assert found.status == FAIL
    assert 1.8 <= waited < 3.5


def test_a_kernel_reader_still_waits_for_the_log_and_does_not_fail(site):
    """Only posture and the bill of materials ask for a bound."""
    key = site.kernel.data_plane._audit_mac_key
    for read in (cs.audit_entries, cs.scan):
        held = open(cs.audit_log_path(site.store), "rb")  # noqa: SIM115
        fcntl.flock(held, fcntl.LOCK_EX)
        # held longer than the bound posture asks for: a kernel reader still waits
        threading.Timer(cs.LOG_LOCK_SECONDS + 0.5, held.close).start()
        started = time.monotonic()
        assert read(site.store, key)
        assert time.monotonic() - started >= cs.LOG_LOCK_SECONDS


def test_a_bounded_read_raises_and_an_unbounded_one_does_not(site):
    held = open(cs.audit_log_path(site.store), "rb")  # noqa: SIM115
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        with pytest.raises(OSError) as caught:
            cs.audit_entries(site.store, None, 0.05)
        assert caught.value.errno == errno.EAGAIN
    finally:
        held.close()


def test_a_busy_log_is_not_a_verdict_on_a_clock_acknowledgement(tmp_path, monkeypatch):
    """The scan of the clock floor does not cache a pass in which an
    acknowledgement could not be looked at."""
    store = tmp_path / "sovereign"
    (store / "audit").mkdir(parents=True)
    day = trust_pki.dt.timedelta(days=1)
    lines = [
        _stamped(FROZEN, "console_started"),
        _stamped(FROZEN + 5 * day, "console_started"),
        _stamped(
            FROZEN + day, "console_clock_acknowledged",
            node="n", nonce="a" * 32, signature="00", user="alice",
        ),
    ]  # fmt: skip
    (store / "audit" / "sovereign_audit.log").write_bytes(b"".join(lines))
    busy = OSError(errno.EAGAIN, "the audit log's lock is held")

    def raises(*args, **kwargs):
        raise busy

    monkeypatch.setattr(console_trust, "ack_verifies", raises)
    assert console_trust.clock_problem(store, FROZEN + 10 * day) == "clock"
    monkeypatch.undo()
    # nothing of that pass was kept: the same log reads again, from the start
    assert console_trust._scan_log(store).count == 3


def test_ack_verifies_lets_a_busy_log_through_and_swallows_other_errors(
    site, monkeypatch
):
    entry = {"details": {"user": "alice", "fingerprint": "x"}, "hash": "h"}

    def failing(errno_):
        def fail(path):
            raise OSError(errno_, "x")

        return fail

    monkeypatch.setattr(console_trust, "load_pinned", failing(errno.EAGAIN))
    with pytest.raises(OSError):
        console_trust.ack_verifies(site.store, entry, 0.0)
    monkeypatch.setattr(console_trust, "load_pinned", failing(errno.EIO))
    assert console_trust.ack_verifies(site.store, entry, 0.0) is False


def _append_wait(site, after):
    """How long a writer that asks for the audit log's exclusive lock `after`
    seconds from now waits for it."""
    waited = []

    def write():
        time.sleep(after)
        started = time.monotonic()
        with open(cs.audit_log_path(site.store), "ab") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            waited.append(time.monotonic() - started)

    thread = threading.Thread(target=write, daemon=True)
    thread.start()
    return thread, waited


def test_an_append_does_not_wait_for_the_key_read_or_the_parse_of_a_large_log(
    site, monkeypatch
):
    with open(cs.audit_log_path(site.store), "ab") as f:  # a log of 40 MB
        line = _stamped(FROZEN, "agent_registered", pad="x" * 900)
        f.write(line * 40_000)
    real = posture.Store.keys

    def slow_key(self):
        time.sleep(1.0)  # a passphrase typed, a TPM unsealed
        return real(self)

    monkeypatch.setattr(posture.Store, "keys", slow_key)
    thread, waited = _append_wait(site, 0.3)
    started = time.monotonic()
    found = posture.check_console_admins(holder_of(site))
    call = time.monotonic() - started
    thread.join(10)
    assert found.status in (PASS, FAIL)
    assert call > 1.0  # the key read took the time
    assert waited and waited[0] < 0.5, waited  # and no writer waited for it


def test_a_read_of_the_log_holds_the_lock_only_for_the_raw_read(site, monkeypatch):
    real = posture.cs.scan
    seen = []

    def after_the_read(*args, **kwargs):
        result = real(*args, **kwargs)
        # the lock is free once audit_entries returned: a writer takes it at once
        with open(cs.audit_log_path(site.store), "ab") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            seen.append(1)
        return result

    monkeypatch.setattr(posture.cs, "scan", after_the_read)
    assert posture.check_console_test_login(holder_of(site)).status == PASS
    assert seen == [1]


def test_an_absent_console_and_a_log_whose_lock_is_held_fails(master, monkeypatch):
    monkeypatch.setattr(posture.cs, "LOG_LOCK_SECONDS", 0.1)
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    held = open(holder.audit_log, "rb")  # noqa: SIM115
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        found = _within(1.5, lambda: posture.check_console(holder))
        assert found.status == FAIL
    finally:
        held.close()


def test_the_audit_log_lock_is_let_go_after_the_read(site):
    holder = holder_of(site)
    posture.check_console_admins(holder)
    with open(cs.audit_log_path(site.store), "rb") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)  # nothing of ours holds it


def test_a_relative_run_directory_is_refused_as_the_kernel_refuses_it(serving):
    env = {**os.environ, "NGARI_CONSOLE_RUN_DIR": "run/console"}
    found = console_check(serving, posture.check_console, env=env)
    assert found.status == FAIL
    assert "not as the kernel builds them (directory unusable)" in found.reason


def test_an_applied_change_record_with_no_log_entry_and_no_directory_fails(master):
    folder = master / "sovereign" / "changes" / "applied"
    folder.mkdir(parents=True)
    (folder / ("ab" * 8 + ".json")).write_text(RECORD_TEXT)
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    for check in FIVE:
        found = check(holder)
        assert found.status == FAIL, check.__name__
        assert found.reason == (
            "not read: the console directory is absent and the audit log records "
            "no version, but the change records hold 1 applied change(s)"
        )


def test_an_empty_applied_folder_or_other_files_are_not_a_console_record(master):
    folder = master / "sovereign" / "changes" / "applied"
    folder.mkdir(parents=True)
    (folder / "note.txt").write_text("x")
    (folder / "notes.json").write_text(RECORD_TEXT)  # not named for a change
    (folder / ("cd" * 8 + ".json")).write_text("{}")  # not the record
    (folder / ("ef" * 8 + ".json")).write_text('{"change_sha256": 1, "to_version": 1}')
    (folder / ("01" * 8 + ".json")).write_text("not json")
    (folder / ("23" * 8 + ".json")).write_text(
        '{"change_sha256": "x", "to_version": true}'
    )
    assert posture._applied_changes(master / "sovereign") == 0
    holder = posture.Store(
        master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
    )
    assert posture.check_console(holder).status == PASS


def test_only_records_named_for_a_change_and_read_as_one_are_counted(master):
    folder = master / "sovereign" / "changes" / "applied"
    folder.mkdir(parents=True)
    (folder / ("ab" * 8 + ".json")).write_text(RECORD_TEXT)
    (folder / ("cd" * 8 + ".json")).write_text(RECORD_TEXT)
    (folder / "notes.json").write_text(RECORD_TEXT)
    assert posture._applied_changes(master / "sovereign") == 2


def test_a_check_that_crashes_fails_that_check_and_the_report_is_still_made(
    master, monkeypatch
):
    def crash(holder):
        raise KeyError("secret-key-material")

    monkeypatch.setattr(posture, "check_console_admins", crash)
    monkeypatch.setattr(posture, "check_agent_manifests", lambda holder: 1 / 0)
    checks = {
        c.name: c
        for c in posture.report(
            master / "sovereign", dict(os.environ), "pid 9", SYS, None, PROC / "net"
        )
    }
    assert checks["console_admins"].status == FAIL
    assert checks["console_admins"].reason == (
        "not read: the check stopped on an unexpected KeyError"
    )
    assert "secret" not in checks["console_admins"].reason
    assert checks["agent_manifests"].status == FAIL
    assert checks["console_changes"].status == NOT_APPLICABLE  # the rest still ran


def test_a_crashed_check_gives_exit_status_1_and_not_3(master, monkeypatch, capsys):
    monkeypatch.setattr(posture, "check_console", lambda holder: 1 / 0)
    code, _, checks = report([], capsys)
    assert code == 1 and checks["console"]["status"] == FAIL


def test_a_second_console_socket_parent_that_others_can_write_fails(serving):
    os.chmod(serving.tmp_path / "run", 0o775)
    found = console_check(serving, posture.check_console)
    assert found.status == FAIL and "(directory mode)" in found.reason


def _held_by_a_child(site, monkeypatch, child_user):
    """A listener root made, held after the parent lets go of it by one child
    process only, and the socket's directory: the shape of a socket unit that
    passes its socket on."""
    user = 65534
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    folder = site.tmp_path / "run" / "console"
    folder.mkdir(mode=0o710, exist_ok=True)
    os.chmod(folder, 0o710)
    unix = socket.socket(socket.AF_UNIX)
    unix.bind(str(folder / "kernel.sock"))
    os.chmod(folder / "kernel.sock", 0o660)
    site.change(bind={"interface": "lo", "address": "127.0.0.1", "port": port})
    _policy(site, [{"uid": user, "groups": ["console"]}])
    names = {posture._user_name(os.geteuid()), posture._user_name(user)}
    monkeypatch.setattr(posture, "_group_members", lambda gid: set(names))
    pin_console_account(monkeypatch, user)
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        pass_fds=[listener.fileno()],
        user=child_user,
    )
    listener.close()  # the child is the only holder
    time.sleep(0.2)
    holder = posture.Store(
        site.store, dict(os.environ), "pid 99", SYS, None, Path("/proc/net")
    )
    return child, unix, holder, user


@pytest.mark.skipif(
    os.geteuid() != 0, reason="needs root to run a process as another user"
)
def test_a_root_made_listener_held_by_a_child_under_the_console_user_passes(
    site, monkeypatch
):
    child, unix, holder, user = _held_by_a_child(site, monkeypatch, 65534)
    try:
        found = posture.check_console(holder)
        assert found.status == PASS, found.reason
        assert "made by user 0;" in found.reason
        assert found.reason.endswith(f"held by process {child.pid} (user {user})")
        _policy(site, [{"uid": 4000, "groups": ["console"]}])
        again = posture.check_console(holder)
        assert again.status == FAIL
        assert f"a process of user {user} (pid {child.pid}) holds the socket" in (
            again.reason
        )
    finally:
        child.kill()
        child.wait()
        unix.close()


@pytest.mark.skipif(
    os.geteuid() != 0, reason="needs root to run a process as another user"
)
def test_a_root_child_that_is_not_the_socket_unit_holding_the_socket_fails(
    site, monkeypatch
):
    """A console that runs as root (a unit with no User=) is not the console."""
    child, unix, holder, _ = _held_by_a_child(site, monkeypatch, 0)
    try:
        found = posture.check_console(holder)
        assert found.status == FAIL, found.reason
        assert f"a process of user 0 (pid {child.pid}) holds the socket" in found.reason
    finally:
        child.kill()
        child.wait()
        unix.close()


# -- console_trust: every trusted CA, and whose CRL it is -----------------------------------------


def test_a_trusted_ca_past_its_end_date_fails_though_it_issued_nothing(site):
    old = trust_pki.CA("Old Root", "p384", days=-1)
    console_trust.stage_cas(site.store, trust_pki.pem(old.cert))
    site.change(trust={"cas": sorted([site.ca.sha, old.sha]), "crl_max_age_hours": 168})
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert found.reason == f"CA {old.sha[:16]} is past its end date"


def test_a_crl_that_names_another_issuer_than_its_ca_fails(site):
    other = trust_pki.CA("Other Root", "p384")
    console_trust.crl_path(site.store, site.ca.sha).write_bytes(other.crl())
    found = console_check(site, posture.check_console_trust)
    assert found.status == FAIL
    assert (
        found.reason == f"the CRL held for CA {site.ca.sha[:16]} names another issuer"
    )


# -- console_admins and console_changes: the finer reasons ----------------------------------------


def test_a_certificate_found_by_its_file_name_is_named_and_cleared_by_fingerprint(
    two_admins,
):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log(
        "operator_certificate_found", "bob",
        {"fingerprint": fingerprint, "file": "bob.pem"},
    )  # fmt: skip
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert f"the certificate {fingerprint[:16]} of bob.pem and no card" in found.reason
    two_admins.log(
        "operator_card_checked", "someone",
        {"fingerprint": fingerprint, "possession": "checked",
         "proof": two_admins.proof("bob", "card check", as_user="someone")},
    )  # fmt: skip
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_a_certificate_found_with_the_file_name_in_the_resource_is_named_by_it(
    two_admins,
):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log(
        "operator_certificate_found", "carol.pem", {"fingerprint": fingerprint}
    )
    found = console_check(two_admins, posture.check_console_admins)
    assert "of carol.pem and no card" in found.reason


def test_a_hand_copied_certificate_says_what_clears_it(two_admins):
    key = trust_pki.new_key("p256")
    cert = two_admins.ca.issue(key.public_key(), cn="eve", days=LONG_LIVED)
    (two_admins.store / "operators" / "eve.pem").write_bytes(trust_pki.pem(cert))
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL
    assert found.reason.endswith(
        "a certificate copied in by hand counts for nothing until two admins pin it"
    )


def test_the_admins_check_bounds_its_own_wait_for_the_log(site, monkeypatch):
    monkeypatch.setattr(posture.cs, "LOG_LOCK_SECONDS", 0.1)
    holder = holder_of(site)
    posture.console_facts(holder)  # the settings were read before the writer came
    held = open(cs.audit_log_path(site.store), "rb")  # noqa: SIM115
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        found = _within(1.5, lambda: posture.check_console_admins(holder))
    finally:
        held.close()
    assert found.status == FAIL and "the audit log's lock is held" in found.reason


# -- console_admins and the card's proof -------------------------------------------------------


@pytest.fixture
def legacy_admins(tmp_path, monkeypatch):
    """two_admins whose pins carry no card proof, as in a store upgraded from
    before card proofs."""
    monkeypatch.setattr(console_site_module, "CA", _LongLivedCA)
    monkeypatch.setattr(posture, "_now", lambda: FROZEN)
    made = ConsoleSite(
        tmp_path,
        monkeypatch,
        roles={"alice": ["admin"], "carol": ["admin"]},
        proofs=False,
    )
    yield made
    made.kernel.stop()


def record_check(site, user, proof=True, key=None):
    """What `keys card-check --record` writes for user's card."""
    details = {
        "fingerprint": site.fingerprints[user],
        "possession": "checked",
        "factory_pin": "not accepted",
    }
    if proof:
        details["proof"] = site.proof(user, "card check", key)
    site.log("operator_card_checked", user, details, actor=user)


@pytest.mark.legacy_proofs
def test_posture_fails_while_an_admins_possession_predates_card_proofs(
    legacy_admins, monkeypatch
):
    site = legacy_admins
    monkeypatch.setattr(posture, "_REASONS_SHOWN", 50)  # every reason
    found = console_check(site, posture.check_console_admins)
    assert found.status == FAIL
    for user in ("alice", "carol"):
        assert f"{user}'s card check is from before card proofs" in found.reason
    # the pins still count for possession: nothing else is wrong
    for user in ("alice", "carol"):
        assert pinning.pinning_check(site.store, user, site.fingerprints[user]) is None
    # one admin records a new check, and only that admin is cleared
    record_check(site, "alice")
    found = console_check(site, posture.check_console_admins)
    assert found.status == FAIL
    assert "alice's card check" not in found.reason
    assert "carol's card check is from before card proofs" in found.reason
    record_check(site, "carol")
    found = console_check(site, posture.check_console_admins)
    assert "alice's card check" not in found.reason
    assert "carol's card check" not in found.reason
    for user in ("bob", "dave"):
        record_check(site, user)
    found = console_check(site, posture.check_console_admins)
    assert "from before card proofs" not in found.reason
    assert found.status == PASS, found.reason


@pytest.mark.legacy_proofs
def test_posture_names_every_console_role_holder_whose_card_was_proved_before_proofs(
    legacy_admins, monkeypatch
):
    monkeypatch.setattr(posture, "_REASONS_SHOWN", 50)
    found = console_check(legacy_admins, posture.check_console_admins)
    # bob and dave hold console roles and no admin
    for user in ("bob", "dave"):
        assert f"{user}'s card check is from before card proofs" in found.reason
    record_check(legacy_admins, "bob")
    found = console_check(legacy_admins, posture.check_console_admins)
    assert "bob's card check" not in found.reason
    assert "dave's card check is from before card proofs" in found.reason


@pytest.mark.legacy_proofs
def test_posture_does_not_clear_an_admin_with_a_proof_that_does_not_verify(
    legacy_admins, monkeypatch
):
    site = legacy_admins
    record_check(site, "carol")
    # alice's new check carries carol's key's signature
    record_check(site, "alice", key=site.keys["carol"])
    found = console_check(site, posture.check_console_admins)
    assert found.status == FAIL
    assert "alice's card check is from before card proofs" in found.reason
    assert (
        pinning.pinning_check(site.store, "alice", site.fingerprints["alice"]) is None
    )


def test_a_card_check_whose_proof_fails_does_not_answer_a_found_certificate(two_admins):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": fingerprint})
    assert console_check(two_admins, posture.check_console_admins).status == FAIL
    record_check(two_admins, "bob", key=two_admins.keys["dave"])  # not bob's key
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL and "no card check follows" in found.reason
    record_check(two_admins, "bob")
    assert console_check(two_admins, posture.check_console_admins).status == PASS


def test_a_check_without_the_required_proof_does_not_answer_a_found_certificate(
    two_admins,
):
    fingerprint = two_admins.fingerprints["bob"]
    two_admins.log("operator_certificate_found", "bob", {"fingerprint": fingerprint})
    record_check(two_admins, "bob", proof=False)
    found = console_check(two_admins, posture.check_console_admins)
    assert found.status == FAIL and "no card check follows" in found.reason
    record_check(two_admins, "bob")
    assert console_check(two_admins, posture.check_console_admins).status == PASS


# -- the requirements a check relates to -----------------------------------------------------------

_CHECK_CONSTANTS = re.findall(
    r"\((\w+), check_\w+\)", Path(posture.__file__).read_text()
)
_REQUIREMENT_ID = re.compile(r"3\.(?:[1-9]|1[0-4])\.[1-9][0-9]?")
_controls_spec = importlib.util.spec_from_file_location(
    "controls", REPO_ROOT / "scripts" / "controls.py"
)
_controls = importlib.util.module_from_spec(_controls_spec)
_controls_spec.loader.exec_module(_controls)
_ROW_IDS = {row[0] for row in _controls.ROWS}
_MAP = (REPO_ROOT / "docs" / "NIST_800_171.md").read_text()
_CLAIM_VERBS = re.compile(
    r"\b(meets?|met|satisf\w*|fulfil\w*|demonstrat\w*|prov(e|es|en)|conform\w*"
    r"|compl(y|ies))\b",
    re.IGNORECASE,
)
_BANNED_WORDS = re.compile(
    r"\b(certified|compliant|compliance|validated|FIPS[- ]?140(-[23])?[- ]validated|"
    r"100% offline|tamper[- ]?proof|zero[- ]trust|authenticates agents)\b",
    re.IGNORECASE,
)


def _named_checks() -> set[str]:
    names = {getattr(posture, c) for c in _CHECK_CONSTANTS}
    return names | {posture.AGENT_MANIFESTS}


def test_every_check_has_an_entry_in_the_requirement_table():
    assert len(_CHECK_CONSTANTS) == 16
    assert set(posture.RELATED_REQUIREMENTS) == _named_checks()


def test_every_check_a_report_names_has_an_entry(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch)
    _, found, _ = report([], capsys)
    names = {c["name"] for c in found["checks"]}
    assert "agent_manifest:CEO" in names
    for name in names:
        base = posture.AGENT_MANIFESTS if name.startswith("agent_manifest:") else name
        assert base in posture.RELATED_REQUIREMENTS, name


def test_each_listed_requirement_has_the_revision_2_form_and_a_row_in_the_map():
    for name, ids in posture.RELATED_REQUIREMENTS.items():
        assert list(ids) == sorted(
            set(ids), key=lambda i: tuple(map(int, i.split(".")))
        )
        for requirement in ids:
            assert _REQUIREMENT_ID.fullmatch(requirement), (name, requirement)
            assert requirement in _ROW_IDS, (name, requirement)
            assert re.search(rf"^\| {re.escape(requirement)} ", _MAP, re.MULTILINE), (
                name,
                requirement,
            )


def test_an_empty_requirement_entry_carries_a_reason_and_a_listed_one_none():
    for name, ids in posture.RELATED_REQUIREMENTS.items():
        if ids:
            assert name not in posture.NO_RELATED_REQUIREMENT, name
        else:
            assert posture.NO_RELATED_REQUIREMENT.get(name, "").strip(), name
    assert set(posture.NO_RELATED_REQUIREMENT) <= set(posture.RELATED_REQUIREMENTS)


def test_the_lookup_gives_the_table_and_a_registered_agent_takes_the_registry_entry():
    for name, ids in posture.RELATED_REQUIREMENTS.items():
        assert posture.related_requirements(name) == ids
    assert (
        posture.related_requirements("agent_manifest:CEO")
        == (posture.RELATED_REQUIREMENTS[posture.AGENT_MANIFESTS])
    )
    assert posture.related_requirements("no_such_check") == ()


def test_the_json_of_each_check_carries_the_table_and_the_text_does_not(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch)
    _, out, _ = run(["--json"], capsys)
    found = json.loads(out)["checks"]
    assert found
    for check in found:
        assert check["related_requirements"] == list(
            posture.related_requirements(check["name"])
        )
    assert next(c for c in found if c["name"] == "air_gap")["related_requirements"] == [
        "3.1.3",
        "3.1.20",
        "3.13.1",
        "3.13.6",
    ]
    text = run([], capsys)[1]
    assert "related_requirements" not in text and "3.13.10" not in text


def test_the_requirement_section_of_the_page_uses_no_claim_word():
    page = (REPO_ROOT / "docs" / "POSTURE.md").read_text()
    start = page.index("### Related requirements")
    section = page[start : page.index("\n### ", start + 1)]
    assert "does not mean" in section and "related_requirements" in section
    assert not _BANNED_WORDS.search(section)
    for sentence in re.split(r"(?<=[.!?])\s+", " ".join(section.split())):
        if _CLAIM_VERBS.search(sentence):
            assert re.search(r"\bnot\b", sentence, re.IGNORECASE), sentence


def test_the_claim_verb_pattern_flags_a_pass_that_meets_a_requirement():
    assert _CLAIM_VERBS.search("A pass meets 3.13.10.")
    assert _CLAIM_VERBS.search("Satisfies 3.1.1.")
    assert _CLAIM_VERBS.search("A pass proves it.")
    assert not _CLAIM_VERBS.search("A pointer to a result that bears on it.")


def test_an_empty_requirement_list_carries_its_reason_in_the_json_and_a_listed_one_none(
    tmp_path, soft_card, capsys, monkeypatch
):
    _sponsored(tmp_path, soft_card, monkeypatch)
    reason = "the control map has no row for the subject of this check"
    monkeypatch.setitem(posture.RELATED_REQUIREMENTS, posture.ENGINE_UID, ())
    monkeypatch.setitem(posture.NO_RELATED_REQUIREMENT, posture.ENGINE_UID, reason)
    _, out, _ = run(["--json"], capsys)
    for check in json.loads(out)["checks"]:
        if check["related_requirements"]:
            assert "related_requirements_note" not in check, check["name"]
        else:
            assert (
                check["related_requirements_note"]
                == (posture.NO_RELATED_REQUIREMENT[check["name"]])
            ), check["name"]
    notes = {
        c["name"]: c["related_requirements_note"]
        for c in json.loads(out)["checks"]
        if not c["related_requirements"]
    }
    assert notes == {posture.ENGINE_UID: reason}


def test_each_console_check_runaway_trips_and_engine_uid_name_the_rows_that_describe_them():
    listed = {
        posture.CONSOLE: ("3.1.1", "3.1.5", "3.4.2", "3.4.6", "3.4.7", "3.13.1"),
        posture.CONSOLE_TRUST: ("3.5.2", "3.13.10"),
        posture.CONSOLE_TEST_LOGIN: (
            "3.1.13",
            "3.5.2",
            "3.5.3",
            "3.5.4",
            "3.13.8",
            "3.13.15",
        ),
        posture.CONSOLE_ADMINS: ("3.1.4", "3.5.1"),
        posture.CONSOLE_CHANGES: ("3.4.2", "3.4.3", "3.4.5"),
        posture.RUNAWAY_TRIPS: ("3.14.7",),
        posture.ENGINE_UID: ("3.1.1",),
    }
    for name, ids in listed.items():
        assert posture.related_requirements(name) == ids, name
        assert name not in posture.NO_RELATED_REQUIREMENT, name
        for requirement in ids:
            assert requirement in _ROW_IDS, (name, requirement)
