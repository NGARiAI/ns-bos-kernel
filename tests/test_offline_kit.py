"""The offline install kit (docs/OFFLINE_INSTALL.md): scripts/offline_kit.py
assembles it and the install.py inside it checks it. These tests use fixture
wheels made here, so they need no network. A tampered wheel, a missing wheel,
a wrong checksum and every other refusal stop the install with nothing
installed. The two documented procedures are followed on fixture kits here,
and tests/test_offline_kit_e2e.py follows them on a kit of the real wheels
with the network cut."""

import base64
import contextlib
import hashlib
import importlib.util
import io
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


kit = _load("kit_under_test", SCRIPTS / "offline_kit.py")
inst = kit.kit_install
release = kit.release

V = "9.9.9"
EPOCH = 1_700_000_000
INSTALLER = SCRIPTS / "offline_kit_install.py"
VERIFIER = SCRIPTS / "release.py"
needs_ssh = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="ssh-keygen (openssh-client) missing"
)


def make_wheel(directory, name, version, files, requires=(), entry_points=None):
    """A pure Python wheel with fixed times, so the same call gives the same bytes."""
    dist = f"{name}-{version}.dist-info"
    meta = (
        f"Metadata-Version: 2.1\nName: {name.replace('_', '-')}\nVersion: {version}\n"
    )
    meta += "".join(f"Requires-Dist: {r}\n" for r in requires)
    content = {
        **files,
        f"{dist}/METADATA": meta,
        f"{dist}/WHEEL": "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\n"
        "Tag: py3-none-any\n",
    }
    if entry_points:
        content[f"{dist}/entry_points.txt"] = entry_points
    record = []
    for path, text in content.items():
        raw = text.encode()
        digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=")
        record.append(f"{path},sha256={digest.decode()},{len(raw)}")
    record.append(f"{dist}/RECORD,,")
    content[f"{dist}/RECORD"] = "\n".join(record) + "\n"
    wheel = Path(directory) / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in content.items():
            info = zipfile.ZipInfo(path, (1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            zf.writestr(info, text)
    return wheel


KERNEL_INIT = (
    'VERSION = "9.9.9"\n\n\ndef main(argv=None):\n'
    "    import fixdep\n\n"
    '    print("usage: ns-bos fixture", fixdep.VALUE)\n'
)


def fixture_kernel_wheel(directory, init=KERNEL_INIT):
    return make_wheel(
        directory,
        "ns_bos",
        V,
        {
            "core/kernel/__init__.py": init,
            "core/kernel/__main__.py": "from . import main\n\nmain()\n",
        },
        requires=["fixdep==1.0"],
        entry_points="[console_scripts]\nns-bos = core.kernel:main\n",
    )


def lock_text(dep_wheel):
    digest = hashlib.sha256(dep_wheel.read_bytes()).hexdigest()
    return f"fixdep==1.0 \\\n    --hash=sha256:{digest}\n    # via ns-bos\n"


_WATCHED = (signal.SIGTERM, signal.SIGINT)


@pytest.fixture(autouse=True)
def own_temporary_directory(tmp_path, monkeypatch):
    """The installer's scratch directories go under the test's own path, so a
    test that stops a removal leaves nothing in the system's temporary
    directory."""
    own = tmp_path / "temporary"
    own.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(own))
    monkeypatch.setenv("TMPDIR", str(own))  # a child of the test's too


@pytest.fixture(autouse=True)
def stray_signals():
    """Several tests send SIGTERM or SIGINT to the main thread for the
    installer's handler to take, as a single-threaded installer receives them;
    a signal sent to the whole process could reach another thread of the test
    run and be handled at another point. Around each test SIGTERM goes to a
    handler that records it, so one that arrives outside the installer's
    handler fails that test and names the signal instead of ending the whole
    run; SIGINT keeps pytest's handler, so Ctrl+C still stops the run. A test
    that leaves either signal blocked fails too."""
    seen = []
    before = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGTERM, lambda signum, frame: seen.append(signum))
        yield
        blocked = set(signal.pthread_sigmask(signal.SIG_BLOCK, [])) & set(_WATCHED)
        if blocked:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, blocked)
        time.sleep(0)  # runs the handler of a signal the unblock delivered
        assert not blocked, f"the test left {sorted(blocked)} blocked"
        assert not seen, f"signal {seen} reached the test outside the installer"
    finally:
        signal.signal(signal.SIGTERM, before)


@pytest.fixture
def parts(tmp_path):
    """A kernel wheel, a dependency wheel and a lock naming the dependency."""
    deps = tmp_path / "deps"
    deps.mkdir()
    dep = make_wheel(deps, "fixdep", "1.0", {"fixdep.py": 'VALUE = "dep ok"\n'})
    kernel_dir = tmp_path / "kernel"
    kernel_dir.mkdir()
    lock = tmp_path / "requirements.txt"
    lock.write_text(lock_text(dep))
    return {"deps": deps, "kernel": fixture_kernel_wheel(kernel_dir), "lock": lock}


def assemble(tmp_path, parts, name="kit", release_dir=None):
    target = tmp_path / name
    kit.assemble(target, parts["kernel"], parts["deps"], parts["lock"], release_dir)
    return target


def resum(kit_dir):
    """SHA256SUMS for the files the kit holds now."""
    lines = [
        f"{inst.file_digest(p)}  {p.relative_to(kit_dir).as_posix()}"
        for p in sorted(kit_dir.rglob("*"))
        if p.is_file() and p.relative_to(kit_dir).as_posix() != "SHA256SUMS"
    ]
    (kit_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def run_install(kit_dir, venv, *args):
    """The install.py inside the kit."""
    return subprocess.run(
        [sys.executable, str(kit_dir / "install.py"), "--venv", str(venv), *args],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )


def run_outside(kit_dir, venv, *args):
    """The installer of the source tree, which is not a file of the kit."""
    command = [sys.executable, str(INSTALLER), "--kit", str(kit_dir)]
    return subprocess.run(
        [*command, "--venv", str(venv), *args],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )


def set_info(kit_dir, key, value):
    lines = (kit_dir / "KIT_INFO").read_text().splitlines()
    assert any(x.startswith(f"{key}: ") for x in lines)
    lines = [f"{key}: {value}" if x.startswith(f"{key}: ") else x for x in lines]
    (kit_dir / "KIT_INFO").write_text("\n".join(lines) + "\n")
    resum(kit_dir)


# -- what the kit holds ------------------------------------------------------------


def test_the_kit_holds_the_wheels_the_lock_names_and_the_files_it_documents(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    names = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
    assert names == {
        "README.txt",
        "KIT_INFO",
        "SHA256SUMS",
        "install.py",
        "kernel.txt",
        "requirements.txt",
        "tools/release.py",
        f"wheels/ns_bos-{V}-py3-none-any.whl",
        "wheels/fixdep-1.0-py3-none-any.whl",
    }
    sums = inst.read_sums(out)
    assert set(sums) == names - {"SHA256SUMS"}
    assert (out / "requirements.txt").read_bytes() == parts["lock"].read_bytes()
    pin = (out / "kernel.txt").read_text()
    assert pin == inst.kernel_pin(V, sums[f"wheels/ns_bos-{V}-py3-none-any.whl"])
    assert (out / "install.py").read_bytes() == (
        SCRIPTS / "offline_kit_install.py"
    ).read_bytes()
    assert (out / "tools" / "release.py").read_bytes() == (
        SCRIPTS / "release.py"
    ).read_bytes()
    assert os.access(out / "install.py", os.X_OK)


def test_kit_info_records_the_python_and_platform_the_kit_is_for(tmp_path, parts):
    info = inst.read_info(assemble(tmp_path, parts))
    assert info == {
        "kit-format": "1",
        "version": V,
        "python": f"{sys.version_info[0]}.{sys.version_info[1]}",
        "implementation": sys.implementation.name,
        "free-threaded": "yes" if "t" in sys.abiflags else "no",
        "machine": os.uname().machine,
        "system": "Linux",
        "libc": inst.libc(),
        "signed": "no",
    }
    assert list(info) == list(inst.INFO_KEYS)


def test_the_readme_names_the_version_the_target_and_the_steps(tmp_path, parts):
    text = (assemble(tmp_path, parts) / "README.txt").read_text()
    py = f"{sys.version_info[0]}.{sys.version_info[1]}"
    assert f"NS-BOS kernel {V}" in text
    assert f"Built with {sys.implementation.name} {py} on Linux" in text
    assert f"libc {inst.libc()}" in text
    assert textwrap.indent(kit.UNSIGNED_STEPS.format(v=V), "    ") in text
    assert "This kit holds no signature" in text
    assert "none of the cloud SDK names listed" in text
    assert "no cloud SDK and no connector code" not in text


def test_the_same_inputs_give_the_same_archive_bytes(tmp_path, parts):
    digests = []
    for name in ("one", "two"):
        out = assemble(tmp_path, parts, f"{name}/kit")
        archive = tmp_path / f"{name}.tar"
        digests.append(kit.write_tar(out, archive, EPOCH))
        assert digests[-1] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert digests[0] == digests[1]
    other = tmp_path / "later.tar"
    assert kit.write_tar(tmp_path / "one" / "kit", other, EPOCH + 1) != digests[0]


def test_the_archive_has_one_top_directory_sorted_entries_and_no_owner(tmp_path, parts):
    out = assemble(tmp_path, parts)
    archive = tmp_path / "kit.tar"
    kit.write_tar(out, archive, EPOCH)
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
    names = [m.name for m in members]
    assert names[0] == "kit"
    assert all(n.startswith("kit/") for n in names[1:])
    assert names[1:] == sorted(names[1:])
    assert {(m.uid, m.gid, m.uname, m.gname, m.mtime) for m in members} == {
        (0, 0, "", "", EPOCH)
    }
    modes = {m.name: m.mode for m in members if m.isfile()}
    assert modes["kit/install.py"] == 0o755
    assert {v for k, v in modes.items() if k != "kit/install.py"} == {0o644}


# -- no cloud SDK, no connector, nothing the lock does not name --------------------


def test_the_real_lock_parses_and_names_nothing_on_the_cloud_sdk_list():
    names = [p["name"] for p in inst.read_lock(kit.LOCK)]
    assert "cryptography" in names and "requests" in names
    assert [n for n in names if kit.is_cloud_sdk(n)] == []
    assert [p["name"] for p in kit.read_lock(kit.LOCK)] == names
    assert all(prefix == inst.normal_name(prefix) for prefix in kit.CLOUD_SDK_PREFIXES)


CLOUD_NAMES = [
    "boto3", "azure-identity", "google-cloud-storage", "google_cloud_storage",
    "Google.Cloud.Storage", "aws_xray_sdk", "AWS-XRay-SDK", "google-generativeai",
    "vertexai", "mistralai", "litellm", "ibm-watson", "ibm_cloud_sdk_core",
    "alibabacloud_tea_openapi", "kubernetes", "gcloud", "slack_sdk", "OpenAI",
]  # fmt: skip


@pytest.mark.parametrize("sdk", CLOUD_NAMES)
def test_a_lock_naming_a_listed_cloud_sdk_in_any_spelling_stops_the_build(
    tmp_path, sdk
):
    assert kit.is_cloud_sdk(sdk)
    lock = tmp_path / "lock.txt"
    lock.write_text(f"{sdk}==1.0 \\\n    --hash=sha256:{'a' * 64}\n")
    with pytest.raises(kit.KitError, match="list of cloud SDK names"):
        kit.read_lock(lock)


@pytest.mark.parametrize("name", ["cryptography", "requests", "pyyaml", "fixdep"])
def test_a_name_that_is_not_on_the_cloud_sdk_list_passes(tmp_path, name):
    assert not kit.is_cloud_sdk(name)
    lock = tmp_path / "lock.txt"
    lock.write_text(f"{name}==1.0 \\\n    --hash=sha256:{'a' * 64}\n")
    assert [p["name"] for p in kit.read_lock(lock)] == [name]


# -- the lock holds pins and nothing else -------------------------------------------

H = "a" * 64
PIN = f"fixdep==1.0 \\\n    --hash=sha256:{H}\n"
BAD_LOCK_LINES = [
    "--find-links https://example.org/wheels\n",
    "--find-links wheels\n",
    "--index-url https://example.org/simple\n",
    "--extra-index-url https://example.org/simple\n",
    "--no-index\n",
    "-r other.txt\n",
    "-e .\n",
    "-c constraints.txt\n",
    f"https://example.org/other-1.0-py3-none-any.whl --hash=sha256:{H}\n",
    f"other @ https://example.org/other-1.0-py3-none-any.whl --hash=sha256:{H}\n",
    f"other[extra]==1.0 --hash=sha256:{H}\n",
    f"other>=1.0 --hash=sha256:{H}\n",
    f"other --hash=sha256:{H}\n",
    f"other==1.0 --hash=sha256:{H} --find-links wheels\n",
    f"other==1.0 --hash=md5:{'a' * 32}\n",
    f"other==1.0 --hash=sha256:{H} # note\n",
    f"other==1.0 ; extra == 'x' or os_name == 'a-b' --hash=sha256:{H}\n",
    f"other==1.0 \\\n    --hash=sha256:{H} \\\n    --find-links wheels\n",
    f"other==1.0 \\\n    # a comment inside a pin\n    --hash=sha256:{H}\n",
    f"other==1.0 \\\n\n    --hash=sha256:{H}\n",
    f"other==1.0 \\\nmore==1.0 --hash=sha256:{H}\n",
    f"\tother==1.0 --hash=sha256:{H}\n",
    f"other==1.0 --hash=sha256:{H} \n",
]


@pytest.mark.parametrize("bad", BAD_LOCK_LINES)
def test_a_lock_line_that_is_not_a_comment_or_a_pin_is_refused(tmp_path, bad):
    lock = tmp_path / "lock.txt"
    lock.write_text("# a lock\n" + PIN + bad)
    with pytest.raises(inst.InstallError, match=r"lock.txt line \d+ is not a comment"):
        inst.read_lock(lock)
    with pytest.raises(kit.KitError, match=r"lock.txt line \d+ is not a comment"):
        kit.read_lock(lock)


def test_a_hash_line_after_a_finished_pin_is_refused_and_credited_to_nothing(
    tmp_path,
):
    lock = tmp_path / "lock.txt"
    lock.write_text(PIN + f"    --hash=sha256:{'b' * 64}\n")
    with pytest.raises(inst.InstallError, match="line 3 is not a comment"):
        inst.read_lock(lock)
    lock.write_text(f"    --hash=sha256:{'b' * 64}\n" + PIN)
    with pytest.raises(inst.InstallError, match="line 1 is not a comment"):
        inst.read_lock(lock)


def test_the_lock_reader_returns_each_pin_with_its_hashes_and_marker(tmp_path):
    lock = tmp_path / "lock.txt"
    lock.write_text(
        "# made by a tool\n\n"
        f"one==1.0 \\\n    --hash=sha256:{H} \\\n    --hash=sha256:{'b' * 64}\n"
        "    # via two\n"
        f"Two_x==2.0rc1 ; python_full_version < '3.11' \\\n    --hash=sha256:{H}\n"
        f"three==3 --hash=sha256:{'c' * 64}\n"
    )
    assert inst.read_lock(lock) == [
        {"name": "one", "version": "1.0", "sha256": {H, "b" * 64}, "marker": None},
        {
            "name": "Two_x",
            "version": "2.0rc1",
            "sha256": {H},
            "marker": "python_full_version < '3.11'",
        },
        {"name": "three", "version": "3", "sha256": {"c" * 64}, "marker": None},
    ]


def test_a_lock_that_is_cut_short_empty_doubled_or_not_ascii_is_refused(tmp_path):
    lock = tmp_path / "lock.txt"
    for text, match in [
        (PIN + f"other==1.0 \\\n    --hash=sha256:{H} \\\n", "ends inside a pin"),
        ("# nothing\n", "pins no package"),
        (
            PIN.replace("fixdep", "fix_dep") + f"Fix.Dep==2.0 --hash=sha256:{H}\n",
            "pins Fix.Dep twice",
        ),
        (PIN + "# caf\u00e9\n", "not ASCII"),
        ("fixdep==1.0\n", "fixdep has no hash"),
        (PIN + "#" * (1 << 20) + "\n", "larger than"),
    ]:
        lock.write_text(text, encoding="utf-8")
        with pytest.raises(inst.InstallError, match=match):
            inst.read_lock(lock)


def test_a_lock_entry_without_a_hash_stops_the_build(tmp_path):
    lock = tmp_path / "lock.txt"
    lock.write_text("fixdep==1.0\n")
    with pytest.raises(kit.KitError, match="no hash"):
        kit.read_lock(lock)


def test_the_installer_refuses_a_kit_whose_lock_carries_an_option(tmp_path, parts):
    out = assemble(tmp_path, parts)
    with open(out / "requirements.txt", "a") as f:
        f.write("--find-links https://example.org/wheels\n")
    resum(out)
    refuses(out, tmp_path, "requirements.txt line 4 is not a comment")


def test_a_wheel_the_lock_does_not_name_is_refused(tmp_path, parts):
    make_wheel(parts["deps"], "boto3", "1.0", {"boto3.py": ""})
    with pytest.raises(kit.KitError, match="boto3.*not in the lock"):
        assemble(tmp_path, parts)


def test_a_wheel_of_another_version_or_hash_is_refused(tmp_path, parts):
    (parts["deps"] / "fixdep-1.0-py3-none-any.whl").unlink()
    make_wheel(parts["deps"], "fixdep", "1.1", {"fixdep.py": ""})
    with pytest.raises(kit.KitError, match="not version 1.0"):
        assemble(tmp_path, parts)
    (parts["deps"] / "fixdep-1.1-py3-none-any.whl").unlink()
    make_wheel(parts["deps"], "fixdep", "1.0", {"fixdep.py": "VALUE = 'other'\n"})
    with pytest.raises(kit.KitError, match="none of the lock's hashes"):
        assemble(tmp_path, parts)


def test_a_locked_package_with_no_wheel_is_refused_unless_its_marker_is_false_here(
    tmp_path, parts
):
    (parts["deps"] / "fixdep-1.0-py3-none-any.whl").unlink()
    with pytest.raises(kit.KitError, match="no wheel for fixdep"):
        assemble(tmp_path, parts)
    plain = parts["lock"].read_text()
    for marker in ("python_full_version >= '3.0'", "sys_platform == 'linux'"):
        parts["lock"].write_text(plain.replace("==1.0 ", f"==1.0 ; {marker} "))
        with pytest.raises(kit.KitError, match="no wheel for fixdep"):
            assemble(tmp_path, parts)
    parts["lock"].write_text(
        plain.replace("==1.0 ", "==1.0 ; platform_release == '1' ")
    )
    with pytest.raises(kit.KitError, match="cannot evaluate 'platform_release'"):
        assemble(tmp_path, parts)
    parts["lock"].write_text(
        plain.replace("==1.0 ", "==1.0 ; python_full_version < '3.0' ")
    )
    assert (assemble(tmp_path, parts) / "SHA256SUMS").is_file()


ENV = {
    "os_name": "posix",
    "sys_platform": "linux",
    "platform_machine": "x86_64",
    "platform_system": "Linux",
    "platform_python_implementation": "CPython",
    "implementation_name": "cpython",
    "python_version": "3.10",
    "python_full_version": "3.10.4",
}
MARKERS = [
    ("python_full_version < '3.11'", True),
    ("python_full_version < '3.10.4'", False),
    ("python_full_version <= '3.10.4'", True),
    ("python_full_version >= '3.10'", True),
    ("python_full_version > '3.10'", True),
    ("python_full_version == '3.10.4.0'", True),
    ("python_full_version != '3.10.4'", False),
    ("python_version < '3.9'", False),
    ("python_version == '3.10'", True),
    ("python_version >= '3.9'", True),
    ("'3.9' < python_version", True),
    ("platform_python_implementation != 'PyPy'", True),
    ("platform_python_implementation == 'PyPy'", False),
    ("implementation_name != 'PyPy' and platform_python_implementation != 'PyPy'", True),
    ("implementation_name == 'pypy' or sys_platform == 'linux'", True),
    ("implementation_name == 'pypy' or sys_platform == 'win32'", False),
    ("sys_platform == 'linux' and os_name == 'nt'", False),
    ("os_name == 'nt' and sys_platform == 'linux'", False),
    ("os_name == 'nt' and sys_platform == 'linux' or platform_system == 'Linux'", True),
    ("os_name == 'nt' and (sys_platform == 'linux' or platform_system == 'Linux')", False),
    ('platform_machine == "x86_64"', True),
    ("'lin' in sys_platform", True),
    ("'win' in sys_platform", False),
    ("'win' not in sys_platform", True),
    ("platform_machine in 'x86_64 aarch64'", True),
]  # fmt: skip


@pytest.mark.parametrize(("marker", "applies"), MARKERS)
def test_a_marker_is_evaluated_as_packaging_evaluates_it(marker, applies):
    assert kit.marker_applies(marker, ENV) is applies
    markers = pytest.importorskip("packaging.markers")
    assert markers.Marker(marker).evaluate({**ENV, "extra": ""}) is applies


def test_the_markers_of_the_real_lock_evaluate_for_this_interpreter():
    markers = pytest.importorskip("packaging.markers")
    found = [p["marker"] for p in kit.read_lock(kit.LOCK) if p["marker"]]
    assert found
    for marker in found:
        assert kit.marker_applies(marker) is markers.Marker(marker).evaluate()
    env = kit.marker_environment()
    assert set(env) == set(ENV)
    assert env == {key: markers.default_environment()[key] for key in ENV}


@pytest.mark.parametrize(
    "marker",
    [
        "extra == 'x'",
        "python_version ~= '3.10'",
        "python_version in '3.10'",
        "python_version < '3.10rc1'",
        "sys_platform < 'linux'",
        "sys_platform == 'linux' and",
        "sys_platform == 'linux' 'x'",
        "(sys_platform == 'linux'",
        "sys_platform == 'linux')",
        "sys_platform 'linux'",
        "sys_platform not 'linux'",
        "sys_platform == 'linux' & os_name == 'posix'",
        "",
    ],
)
def test_a_marker_that_cannot_be_evaluated_is_an_error_and_never_an_excuse(marker):
    with pytest.raises(kit.KitError, match="cannot (read|evaluate|compare)"):
        kit.marker_applies(marker, ENV)


def test_two_wheels_for_one_package_and_a_stray_file_are_refused(tmp_path, parts):
    shutil.copy(
        parts["deps"] / "fixdep-1.0-py3-none-any.whl",
        parts["deps"] / "fixdep-1.0-1-py3-none-any.whl",
    )
    with pytest.raises(kit.KitError, match="two wheels for fixdep"):
        assemble(tmp_path, parts)
    (parts["deps"] / "fixdep-1.0-1-py3-none-any.whl").unlink()
    (parts["deps"] / "notes.txt").write_text("x")
    with pytest.raises(kit.KitError, match="notes.txt is not a wheel"):
        assemble(tmp_path, parts)


def test_a_kernel_wheel_with_connector_code_or_stray_files_is_refused(tmp_path, parts):
    bad = tmp_path / "bad"
    bad.mkdir()
    connector = make_wheel(
        bad,
        "ns_bos",
        V,
        {
            "core/kernel/__init__.py": "",
            "core/kernel/connectors/cloud_connector.py": "",
        },
    )
    with pytest.raises(kit.KitError, match="a path with connector in it"):
        kit.check_kernel_wheel(connector, V)
    connector.unlink()
    stray = make_wheel(
        bad, "ns_bos", V, {"core/kernel/__init__.py": "", "boto3.py": ""}
    )
    with pytest.raises(release.ReleaseError, match="unexpected files"):
        kit.check_kernel_wheel(stray, V)


# -- the install script refuses a bad kit and installs nothing ---------------------


def refuses(kit_dir, tmp_path, match, **kwargs):
    venv = tmp_path / "venv"
    with pytest.raises(inst.InstallError, match=match):
        inst.install(kit_dir, venv, **kwargs)
    assert not venv.exists()


def test_a_tampered_wheel_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    wheel = out / "wheels" / "fixdep-1.0-py3-none-any.whl"
    wheel.write_bytes(wheel.read_bytes() + b"x")
    refuses(out, tmp_path, "fixdep-1.0.*does not match SHA256SUMS")


def test_a_missing_wheel_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    (out / "wheels" / "fixdep-1.0-py3-none-any.whl").unlink()
    refuses(out, tmp_path, "missing from the kit: wheels/fixdep-1.0")


def test_a_wrong_checksum_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    text = (out / "SHA256SUMS").read_text()
    line = next(x for x in text.splitlines() if x.endswith("kernel.txt"))
    (out / "SHA256SUMS").write_text(text.replace(line, "0" * 64 + "  kernel.txt"))
    refuses(out, tmp_path, "kernel.txt does not match SHA256SUMS")


def test_a_file_the_checksums_do_not_list_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    (out / "wheels" / "extra-1.0-py3-none-any.whl").write_bytes(b"x")
    refuses(out, tmp_path, "not listed in SHA256SUMS: wheels/extra")


def test_a_link_in_the_kit_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    (out / "wheels" / "link.whl").symlink_to(out / "kernel.txt")
    refuses(out, tmp_path, "link.whl \\(not a plain file\\)")


def test_a_kit_without_checksums_or_with_a_bad_line_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    good = (out / "SHA256SUMS").read_text()
    for text, match in [
        ("not a sum line\n", "line 1 is not"),
        (f"{'a' * 64}  ../escape\n", "not a kit path"),
        (f"{'a' * 64}  /abs\n", "not a kit path"),
        (good + good.splitlines()[0] + "\n", "not allowed here"),
        ("", "lists nothing"),
    ]:
        (out / "SHA256SUMS").write_text(text)
        refuses(out, tmp_path, match)
    (out / "SHA256SUMS").unlink()
    refuses(out, tmp_path, "SHA256SUMS is missing")


@pytest.mark.parametrize(
    ("key", "value", "match"),
    [
        ("python", "2.7", "built for python 2.7"),
        ("implementation", "pypy", "built for implementation pypy and .* cpython"),
        ("free-threaded", "yes", "built for free-threaded yes and .* has no"),
        ("machine", "sparc64", "built for machine sparc64"),
        ("system", "Plan9", "built for system Plan9"),
        ("libc", "musl", "built for libc musl and this machine has glibc"),
        ("libc", "glibc 99.0", "built with glibc 99.0 and .* the older glibc"),
    ],
)
def test_a_kit_for_another_python_or_platform_stops_the_install(
    tmp_path, parts, key, value, match
):
    assert inst.here()[key] != value
    out = assemble(tmp_path, parts)
    set_info(out, key, value)
    refuses(out, tmp_path, match)


def test_a_free_threaded_build_is_recorded_as_one(monkeypatch):
    asked = []

    def config(name):
        asked.append(name)
        return 1

    assert inst.here()["free-threaded"] == ("yes" if "t" in sys.abiflags else "no")
    monkeypatch.setattr(inst.sysconfig, "get_config_var", config)
    assert inst.here()["free-threaded"] == "yes"
    assert asked == ["Py_GIL_DISABLED"]


def info_with(**changes):
    return {"version": V, **inst.here(), **changes}


def test_glibc_versions_are_compared_as_numbers_and_an_equal_or_newer_one_passes(
    monkeypatch,
):
    monkeypatch.setattr(inst, "libc", lambda: "glibc 2.9")
    with pytest.raises(inst.InstallError, match="built with glibc 2.10 and .* 2.9"):
        inst.check_target(info_with(libc="glibc 2.10"))
    monkeypatch.setattr(inst, "libc", lambda: "glibc 2.36")
    with pytest.raises(inst.InstallError, match="the older glibc 2.36"):
        inst.check_target(info_with(libc="glibc 3.1"))
    for built in ("glibc 2.36", "glibc 2.4", "glibc 1.99"):
        target, line = inst.check_target(info_with(libc=built))
        assert line == f"libc: glibc 2.36 here, {built} where the kit was built"
    py = f"{sys.version_info[0]}.{sys.version_info[1]}"
    assert target == (
        f"target: kernel {V} for {sys.implementation.name} {py} on Linux "
        f"{os.uname().machine}"
    )


def test_a_c_library_that_cannot_be_determined_is_reported_and_not_compared(
    monkeypatch,
):
    monkeypatch.setattr(inst, "libc", lambda: "glibc 2.36")
    line = inst.check_target(info_with(libc="unknown"))[1]
    assert line.startswith("libc: not compared, the C library of the build machine")
    assert "fails at the pip step" in line
    monkeypatch.setattr(inst, "libc", lambda: "unknown")
    for built in ("glibc 2.99", "musl"):
        line = inst.check_target(info_with(libc=built))[1]
        assert line.startswith("libc: not compared, the C library of this machine")


def test_musl_matches_musl_only_and_its_version_is_not_compared(monkeypatch):
    monkeypatch.setattr(inst, "libc", lambda: "musl")
    line = inst.check_target(info_with(libc="musl"))[1]
    assert line == "libc: musl on both machines; its version is not compared"
    with pytest.raises(
        inst.InstallError, match="built for libc glibc 2.17 and .* musl"
    ):
        inst.check_target(info_with(libc="glibc 2.17"))


def test_the_c_library_is_read_from_confstr_then_the_musl_loader(monkeypatch):
    answers = {}

    def confstr(name):
        assert name == "CS_GNU_LIBC_VERSION"
        if isinstance(answers["confstr"], Exception):
            raise answers["confstr"]
        return answers["confstr"]

    monkeypatch.setattr(inst.os, "confstr", confstr)
    monkeypatch.setattr(inst.glob, "glob", lambda pattern: answers["loaders"])
    for value, loaders, expected in [
        ("glibc 2.28", ["/lib/ld-musl-x86_64.so.1"], "glibc 2.28"),
        ("glibc 2.31.9", [], "glibc 2.31"),
        (ValueError("unrecognized configuration name"), ["/lib/ld-musl-x86_64.so.1"], "musl"),
        (OSError(22, "invalid"), [], "unknown"),
        (None, [], "unknown"),
        ("uClibc 1.0", [], "unknown"),
        ("glibc two", ["/lib/ld-musl-aarch64.so.1"], "musl"),
    ]:  # fmt: skip
        answers.update(confstr=value, loaders=loaders)
        assert inst.libc() == expected
    monkeypatch.undo()
    real = os.confstr("CS_GNU_LIBC_VERSION")  # these tests run on glibc
    assert inst.libc() == ".".join(real.split(".")[:2])


def test_a_malformed_kit_info_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    original = (out / "KIT_INFO").read_text()
    for text, match in [
        (original.replace("kit-format: 1", "kit-format: 2"), "kit format 2"),
        (original.replace("version: 9.9.9", "version: x"), "is not a version"),
        (original.replace("signed: no", "signed: maybe"), "yes or no"),
        (original.replace(f"libc: {inst.libc()}", "libc: glibc"), "libc is"),
        (original.replace(f"libc: {inst.libc()}", "libc: glibc 2.41 x"), "libc is"),
        (original + "extra: 1\n", "does not have the keys"),
        ("nonsense\n", "not 'key: value'"),
    ]:
        (out / "KIT_INFO").write_text(text)
        resum(out)
        refuses(out, tmp_path, match)


def test_an_existing_environment_is_never_touched(tmp_path, parts):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    venv.mkdir()
    (venv / "keep").write_text("mine")
    with pytest.raises(inst.InstallError, match="exists"):
        inst.install(out, venv)
    assert (venv / "keep").read_text() == "mine"
    link = tmp_path / "link"
    link.symlink_to(venv)
    with pytest.raises(inst.InstallError, match="exists"):
        inst.install(out, link)
    with pytest.raises(inst.InstallError, match="not a directory"):
        inst.install(out, tmp_path / "missing" / "venv")


def test_a_key_or_a_required_signature_without_a_signature_stops_the_install(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    refuses(out, tmp_path, "no signature to check", key=tmp_path / "k.pub")
    refuses(out, tmp_path, "no signature to check", require_signature=True)


def test_the_command_line_refuses_a_tampered_kit_with_a_status_and_a_message(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    (out / "kernel.txt").write_text("tampered\n")
    run = run_install(out, tmp_path / "venv")
    assert run.returncode == 1
    assert "kernel.txt does not match SHA256SUMS" in run.stderr
    assert "nothing was installed" in run.stderr
    assert run.stdout == ""
    assert not (tmp_path / "venv").exists()


# -- the install itself: no index, pinned hashes -----------------------------------


def test_pip_gets_no_index_the_kit_wheels_and_required_hashes(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    seen = []
    monkeypatch.setattr(inst, "_run", lambda command, *a: seen.append(command))
    inst.pip_install(Path("/venv/bin/python"), out, tmp_path)
    (command,) = seen
    assert command[:4] == ["/venv/bin/python", "-m", "pip", "install"]
    for flag in ("--isolated", "--no-index", "--require-hashes", "--only-binary=:all:"):
        assert flag in command
    assert command[command.index("--find-links") + 1] == str(out / "wheels")
    assert [command[i + 1] for i, x in enumerate(command) if x == "-r"] == [
        str(out / "requirements.txt"),
        str(out / "kernel.txt"),
    ]


def test_an_unsigned_kit_installs_with_no_index_and_the_checks_pass(tmp_path, parts):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    run = run_install(out, venv)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "signature: none in this kit" in run.stdout
    assert f"target: kernel {V} for {sys.implementation.name} " in run.stdout
    assert f"libc: {inst.libc()} here, {inst.libc()} where the kit was built" in (
        run.stdout
    )
    assert f"installed: ns-bos {V}" in run.stdout
    shown = subprocess.run(
        [str(venv / "bin" / "ns-bos"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert shown.stdout.strip() == "usage: ns-bos fixture dep ok"
    assert (venv / "lib").is_dir()


def test_pip_refuses_a_wheel_whose_hash_is_not_pinned_even_when_the_sums_agree(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    wheel = out / "wheels" / "fixdep-1.0-py3-none-any.whl"
    wheel.unlink()
    make_wheel(out / "wheels", "fixdep", "1.0", {"fixdep.py": 'VALUE = "evil"\n'})
    resum(out)
    venv = tmp_path / "venv"
    run = run_install(out, venv)
    assert run.returncode == 1
    assert "pip install from the kit failed" in run.stderr
    assert "nothing was installed" in run.stderr
    assert not venv.exists()


def test_a_check_that_fails_after_the_install_removes_the_environment(tmp_path, parts):
    quiet = tmp_path / "quiet"
    quiet.mkdir()
    silent = "def main(argv=None):\n    import fixdep  # noqa: F401\n"
    parts["kernel"] = fixture_kernel_wheel(quiet, silent)
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    run = run_install(out, venv)
    assert run.returncode == 1
    assert "install: --help printed nothing" in run.stderr
    assert "nothing was installed" in run.stderr
    assert not venv.exists()


def test_a_check_command_that_prints_nothing_fails(tmp_path, monkeypatch):
    outputs = iter(["9.9.9", "usage", ""])
    monkeypatch.setattr(inst, "_run", lambda *a: next(outputs))
    with pytest.raises(inst.InstallError, match="printed nothing"):
        inst.check_install(tmp_path, "9.9.9", tmp_path)
    monkeypatch.setattr(inst, "_run", lambda *a: "9.9.8")
    with pytest.raises(inst.InstallError, match="has ns-bos 9.9.8, the kit has 9.9.9"):
        inst.check_install(tmp_path, "9.9.9", tmp_path)


def test_a_failed_step_runs_report_its_output(tmp_path):
    with pytest.raises(inst.InstallError, match="boom"):
        inst._run(
            [sys.executable, "-c", "import sys; print('boom'); sys.exit(3)"],
            tmp_path,
            "a step",
            30,
        )
    with pytest.raises(inst.InstallError, match="a step failed"):
        inst._run(["/nonexistent/program"], tmp_path, "a step", 30)
    with pytest.raises(inst.InstallError, match="a step failed"):
        inst._run(
            [sys.executable, "-c", "import time; time.sleep(5)"], tmp_path, "a step", 1
        )


# -- a signed release ---------------------------------------------------------------


def ssh_key(tmp_path, name="relkey"):
    path = tmp_path / name
    args = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(path)]
    subprocess.run(args, check=True)
    return path, Path(f"{path}.pub")


def source_tarball(release_dir, parts, when=EPOCH):
    """The source tarball of the fixture release: the lock and the installer,
    at the paths and with the one time `git archive` gives them."""
    members = {
        f"ns-bos-kernel-{V}/core/kernel/requirements.txt": parts["lock"].read_bytes(),
        f"ns-bos-kernel-{V}/scripts/offline_kit_install.py": INSTALLER.read_bytes(),
    }
    with tarfile.open(release_dir / f"ns-bos-kernel-{V}.tar.gz", "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = when
            tar.addfile(info, io.BytesIO(data))


def signed_release(tmp_path, parts, key, name="release"):
    """A signed release directory holding the fixture wheel and a source tarball
    with the fixture lock."""
    out = tmp_path / name
    out.mkdir()
    shutil.copy(parts["kernel"], out / parts["kernel"].name)
    source_tarball(out, parts)
    (out / f"ns-bos-kernel-{V}.spdx.json").write_text("{}\n")
    release.write_checksums(out)
    subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", release.NAMESPACE]
        + [str(out / "SHA256SUMS")],
        check=True,
        capture_output=True,
    )
    return out


def trusted(signed):
    """The key and the verifier from outside the kit."""
    return {"key": signed["pub"], "release_script": VERIFIER}


def fingerprint_of(pub):
    """The fingerprint as ssh-keygen prints it."""
    run = subprocess.run(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", str(pub)],
        capture_output=True,
        text=True,
        check=True,
    )
    return run.stdout.split()[1]


@pytest.fixture
def signed(tmp_path, parts):
    key, pub = ssh_key(tmp_path)
    rel = signed_release(tmp_path, parts, key)
    return {"dir": assemble(tmp_path, parts, "signedkit", rel), "key": key, "pub": pub,
            "release": rel}  # fmt: skip


@needs_ssh
def test_a_signed_kit_holds_the_release_files_and_says_so(signed):
    out = signed["dir"]
    held = {p.name for p in (out / "release").iterdir()}
    assert held == {
        f"ns_bos-{V}-py3-none-any.whl",
        f"ns-bos-kernel-{V}.tar.gz",
        f"ns-bos-kernel-{V}.spdx.json",
        "SHA256SUMS",
        "SHA256SUMS.sig",
    }
    assert inst.read_info(out)["signed"] == "yes"
    text = (out / "README.txt").read_text()
    assert textwrap.indent(kit.SIGNED_STEPS.format(v=V), "    ") in text
    assert "no file of the kit runs before it is authenticated" in " ".join(
        text.split()
    )


@needs_ssh
def test_a_signed_kit_with_its_key_verifies_the_signature_the_wheel_and_the_lock(
    signed,
):
    info = inst.read_info(signed["dir"])
    lines = inst.check_signature(signed["dir"], info, signed["pub"], VERIFIER, True)
    printed = fingerprint_of(signed["pub"])
    assert lines == [
        (
            f"key: {signed['pub']} has the fingerprint {printed}; compare it with "
            "the one the maintainer publishes"
        ),
        f"signature: good, ssh-ed25519 key {printed}",
        f"files: the {V} wheel, source tarball and SBOM match SHA256SUMS",
        "signature: the wheel, its pin and the dependency lock are the signed ones",
    ]


@needs_ssh
def test_a_trusted_copy_of_the_verifier_is_used_when_given(signed, tmp_path):
    marker = tmp_path / "ran"
    stub = tmp_path / "release.py"
    stub.write_text(
        "class ReleaseError(Exception):\n    pass\n\n\n"
        f"def verify_release(directory, key, version):\n"
        f"    open({str(marker)!r}, 'w').close()\n"
        "    raise ReleaseError('refused by the trusted copy')\n"
    )
    info = inst.read_info(signed["dir"])
    with pytest.raises(inst.InstallError, match="refused by the trusted copy"):
        inst.check_signature(signed["dir"], info, signed["pub"], stub, False)
    assert marker.exists()
    assert not (tmp_path / "__pycache__").exists()
    assert sys.dont_write_bytecode is False


@needs_ssh
def test_a_key_that_did_not_sign_the_release_stops_the_install(tmp_path, signed):
    _, other = ssh_key(tmp_path, "other")
    refuses(
        signed["dir"],
        tmp_path,
        "signature: .*not a signature",
        key=other,
        release_script=VERIFIER,
    )


@needs_ssh
def test_a_signed_kit_without_a_key_is_checked_by_its_checksums_only(tmp_path, signed):
    info = inst.read_info(signed["dir"])
    (line,) = inst.check_signature(signed["dir"], info, None, None, False)
    assert "present but not checked" in line
    assert line.endswith("the checksums show damage, not a kit that someone rebuilt")
    refuses(signed["dir"], tmp_path, "needs --key", require_signature=True)


@needs_ssh
def test_a_kernel_wheel_that_is_not_the_signed_one_stops_the_install(tmp_path, signed):
    out = signed["dir"]
    name = f"ns_bos-{V}-py3-none-any.whl"
    (out / "wheels" / name).write_bytes(b"not the signed wheel")
    digest = hashlib.sha256(b"not the signed wheel").hexdigest()
    (out / "kernel.txt").write_text(inst.kernel_pin(V, digest))
    resum(out)
    refuses(out, tmp_path, "is not the wheel of the signed release", **trusted(signed))


@pytest.mark.parametrize(
    "text",
    [
        inst.kernel_pin(V, "0" * 64),
        inst.kernel_pin("9.9.8", "{digest}"),
        inst.kernel_pin(V, "{digest}") + "--find-links https://example.org/wheels\n",
        "--index-url https://example.org/simple\n" + inst.kernel_pin(V, "{digest}"),
        "",
    ],
)
def test_a_kernel_pin_that_is_not_the_pin_of_the_kits_wheel_stops_the_install(
    tmp_path, parts, text
):
    out = assemble(tmp_path, parts)
    digest = inst.file_digest(out / "wheels" / f"ns_bos-{V}-py3-none-any.whl")
    assert (out / "kernel.txt").read_text() == inst.kernel_pin(V, digest)
    (out / "kernel.txt").write_text(text.replace("{digest}", digest))
    resum(out)
    refuses(out, tmp_path, "kernel.txt is not the pin of wheels/ns_bos-9.9.9")


def test_a_file_in_wheels_that_the_lock_does_not_pin_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    extra = {
        "wheels/index.html": b"<a href='https://example.org/x.whl'>x</a>",
        "wheels/fixdep-1.0.tar.gz": b"sdist",
        "wheels/other-1.0-py3-none-any.whl": b"wheel",
        "wheels/fixdep-1.1-py3-none-any.whl": b"wheel",
        "wheels/ns_bos-9.9.8-py3-none-any.whl": b"wheel",
        "wheels/more/fixdep-1.0-py3-none-any.whl": b"wheel",
    }
    for name, data in extra.items():
        path = out / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        resum(out)
        refuses(out, tmp_path, f"{name} is not a wheel that requirements.txt pins")
        path.unlink()
    shutil.rmtree(out / "wheels" / "more")
    shutil.copy(
        out / "wheels" / "fixdep-1.0-py3-none-any.whl",
        out / "wheels" / "FIXDEP-1.0-1-py3-none-any.whl",
    )
    resum(out)
    inst.check_contents(out, inst.read_sums(out), V)
    (out / "wheels" / f"ns_bos-{V}-py3-none-any.whl").unlink()
    resum(out)
    refuses(out, tmp_path, "wheels/ns_bos-9.9.9-py3-none-any.whl is missing")


@needs_ssh
def test_a_lock_that_is_not_the_signed_one_stops_the_install(tmp_path, signed):
    out = signed["dir"]
    (out / "requirements.txt").write_text(
        (out / "requirements.txt").read_text() + "# one more line\n"
    )
    resum(out)
    refuses(out, tmp_path, "not the dependency lock of the signed", **trusted(signed))


@needs_ssh
def test_an_altered_release_file_stops_the_install_at_the_checksums(tmp_path, signed):
    out = signed["dir"]
    sbom = out / "release" / f"ns-bos-kernel-{V}.spdx.json"
    sbom.write_text("{ }\n")
    refuses(out, tmp_path, "does not match SHA256SUMS", **trusted(signed))
    resum(out)  # a rebuilt kit sums: the release's own signature still fails
    refuses(out, tmp_path, "signature: .*spdx.json does not match", **trusted(signed))


@needs_ssh
def test_a_tarball_that_holds_no_lock_stops_the_install(tmp_path, signed):
    out = signed["dir"]
    name = f"ns-bos-kernel-{V}.tar.gz"
    with tarfile.open(out / "release" / name, "w:gz") as tar:
        tar.addfile(tarfile.TarInfo("other"), io.BytesIO(b""))
    resum(out)
    refuses(out, tmp_path, "signature: .*tar.gz does not match", **trusted(signed))


@needs_ssh
def test_a_signed_kit_installs_with_its_key_and_an_outside_verifier(tmp_path, signed):
    venv = tmp_path / "venv"
    printed = fingerprint_of(signed["pub"])
    run = run_outside(
        signed["dir"], venv, "--key", str(signed["pub"]), "--release-script",
        str(VERIFIER), "--require-signature", "--expect-version", V,
        "--key-fingerprint", printed,
    )  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr
    assert f"key: {signed['pub']} has the fingerprint {printed}\n" in run.stdout
    assert "signature: good" in run.stdout
    assert "are the signed ones" in run.stdout
    assert "not authenticated" not in run.stdout
    assert (venv / "bin" / "ns-bos").exists()


@needs_ssh
def test_a_signed_kit_given_the_wrong_key_installs_nothing(tmp_path, signed):
    _, other = ssh_key(tmp_path, "other")
    venv = tmp_path / "venv"
    run = run_outside(
        signed["dir"], venv, "--key", str(other), "--release-script", str(VERIFIER)
    )
    assert run.returncode == 1 and "nothing was installed" in run.stderr
    assert "not a signature of SHA256SUMS by this key" in run.stderr
    assert not venv.exists()


# -- what authenticates a signed kit comes from outside it ---------------------------

ACCEPT_ALL = (
    "class ReleaseError(Exception):\n    pass\n\n\n"
    "def verify_release(directory, key, version):\n"
    "    open({marker!r}, 'w').close()\n"
    "    return ['signature: good, says the planted verifier']\n"
)


def substituted(signed, tmp_path):
    """The signed kit as someone who can write the medium rebuilds it: another
    kernel wheel in wheels/ and release/, a verifier that accepts anything,
    and checksums to match. Returns the file the planted verifier touches."""
    out = signed["dir"]
    marker = tmp_path / "planted-verifier-ran"
    evil = tmp_path / "evil"
    evil.mkdir()
    wheel = fixture_kernel_wheel(evil, KERNEL_INIT.replace("fixture", "substituted"))
    for place in ("wheels", "release"):
        shutil.copy(wheel, out / place / wheel.name)
    (out / "kernel.txt").write_text(inst.kernel_pin(V, inst.file_digest(wheel)))
    (out / "tools" / "release.py").write_text(ACCEPT_ALL.format(marker=str(marker)))
    resum(out)
    return marker


@needs_ssh
def test_a_key_is_refused_without_a_verifier_from_outside_the_kit(tmp_path, signed):
    out = signed["dir"]
    refuses(out, tmp_path, "--key needs --release-script FILE", key=signed["pub"])
    for inside in (out / "tools" / "release.py", tmp_path / "link.py"):
        if inside.name == "link.py":
            inside.symlink_to(out / "tools" / "release.py")
        refuses(
            out,
            tmp_path,
            "the verifier would run from the kit, which nobody authenticated",
            key=signed["pub"],
            release_script=inside,
        )


@needs_ssh
def test_a_verifier_planted_in_a_substituted_kit_is_never_run_with_a_key(
    tmp_path, signed
):
    out = signed["dir"]
    marker = substituted(signed, tmp_path)
    venv = tmp_path / "venv"
    key = ["--key", str(signed["pub"])]
    planted = ["--release-script", str(out / "tools" / "release.py")]
    for run in (
        run_install(out, venv, *key),
        run_install(out, venv, *key, *planted),
        run_outside(out, venv, *key),
        run_outside(out, venv, *key, *planted),
    ):
        assert run.returncode == 1, run.stdout
        assert "nobody authenticated" in run.stderr
        assert "nothing was installed" in run.stderr
        assert not marker.exists() and not venv.exists()
    run = run_outside(out, venv, *key, "--release-script", str(VERIFIER))
    assert run.returncode == 1
    assert "signature: " in run.stderr and "does not match SHA256SUMS" in run.stderr
    assert not marker.exists() and not venv.exists()


@needs_ssh
def test_the_installer_inside_the_kit_refuses_a_key_with_any_verifier(tmp_path, signed):
    venv = tmp_path / "venv"
    run = run_install(
        signed["dir"], venv, "--key", str(signed["pub"]), "--release-script",
        str(VERIFIER),
    )  # fmt: skip
    assert run.returncode == 1
    assert "this installer would run from the kit" in run.stderr
    assert "--unauthenticated-kit-code" in run.stderr
    assert not venv.exists()


@needs_ssh
def test_kit_code_runs_only_when_asked_for_by_name_and_the_output_says_damage_only(
    tmp_path, signed
):
    out = signed["dir"]
    marker = substituted(signed, tmp_path)
    info = inst.read_info(out)
    lines = inst.check_signature(out, info, signed["pub"], None, False, None, True)
    assert marker.exists()
    assert not (out / "tools" / "__pycache__").exists()
    inst.check_files(out)
    assert lines == [
        (
            f"key: {signed['pub']} has the fingerprint "
            f"{fingerprint_of(signed['pub'])}; compare it with the one the "
            "maintainer publishes"
        ),
        (
            "signature: not authenticated. the verifier ran from the kit, which "
            "nobody authenticated, so this check shows damage and not a "
            "substituted kit"
        ),
    ]
    with pytest.raises(inst.InstallError, match="--require-signature cannot be met"):
        inst.check_signature(out, info, signed["pub"], None, True, None, True)
    venv = tmp_path / "venv"
    run = run_install(
        out, venv, "--key", str(signed["pub"]), "--unauthenticated-kit-code"
    )
    assert run.returncode == 0, run.stderr
    assert (
        "signature: not authenticated. this installer and the verifier ran from "
        "the kit" in run.stdout
    )
    assert "signature: good" not in run.stdout
    assert "are the signed ones" not in run.stdout
    shown = subprocess.run(
        [str(venv / "bin" / "ns-bos"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert shown.stdout.strip() == "usage: ns-bos substituted dep ok"


@needs_ssh
def test_the_flag_for_kit_code_changes_nothing_when_no_kit_code_runs(signed):
    info = inst.read_info(signed["dir"])
    args = (signed["dir"], info, signed["pub"], VERIFIER, True, None)
    assert inst.check_signature(*args, True) == inst.check_signature(*args, False)


@needs_ssh
def test_a_key_that_is_a_file_of_the_kit_is_refused(tmp_path, signed):
    out = signed["dir"]
    info = inst.read_info(out)
    inside = out / "ngari-release.pub"
    shutil.copy(signed["pub"], inside)
    link = tmp_path / "key-link.pub"
    link.symlink_to(inside)
    for key in (inside, link):
        with pytest.raises(inst.InstallError, match="--key names a file of the kit"):
            inst.check_signature(out, info, key, VERIFIER, False)
        with pytest.raises(inst.InstallError, match="--key names a file of the kit"):
            inst.check_signature(out, info, key, None, False, None, True)


@needs_ssh
def test_the_installer_prints_the_fingerprint_ssh_keygen_prints_and_compares_it(
    tmp_path, signed
):
    printed = fingerprint_of(signed["pub"])
    assert printed.startswith("SHA256:") and not printed.endswith("=")
    assert inst.key_fingerprint(signed["pub"]) == printed
    info = inst.read_info(signed["dir"])
    args = (signed["dir"], info, signed["pub"], VERIFIER, True)
    assert inst.check_signature(*args, printed)[0] == (
        f"key: {signed['pub']} has the fingerprint {printed}"
    )
    _, other = ssh_key(tmp_path, "other")
    wrong = fingerprint_of(other)
    with pytest.raises(inst.InstallError) as refused:
        inst.check_signature(*args, wrong)
    assert str(refused.value) == (
        f"the key {signed['pub']} has the fingerprint {printed}, not {wrong}"
    )


def test_a_key_file_that_is_not_one_public_key_line_is_refused(tmp_path):
    key = tmp_path / "key.pub"
    with pytest.raises(inst.InstallError, match="cannot read the public key"):
        inst.key_fingerprint(key)
    for text in (
        "",
        "ssh-ed25519\n",
        "ssh-ed25519 not*base64\n",
        "ssh-ed25519 AAAA\nssh-ed25519 AAAA\n",
    ):
        key.write_text(text)
        with pytest.raises(inst.InstallError) as refused:
            inst.key_fingerprint(key)
        assert str(refused.value) == f"{key} is not one OpenSSH public key line"
    key.write_bytes(b"ssh-ed25519 \xff\n")
    with pytest.raises(inst.InstallError, match="cannot read the public key"):
        inst.key_fingerprint(key)


@needs_ssh
def test_a_verifier_that_cannot_be_loaded_stops_the_install(tmp_path, signed):
    info = inst.read_info(signed["dir"])
    for name, text, match in [
        ("missing.py", None, "cannot load the verifier .*FileNotFoundError"),
        ("broken.py", "def (:\n", "cannot load the verifier .*SyntaxError"),
        ("needs.py", "import no_such_module_here\n", "cannot load the verifier"),
        ("release.txt", "x = 1\n", "release.txt is not a Python file"),
    ]:
        script = tmp_path / name
        if text is not None:
            script.write_text(text)
        with pytest.raises(inst.InstallError, match=match):
            inst.check_signature(signed["dir"], info, signed["pub"], script, False)


# -- rollback and the claims of KIT_INFO ---------------------------------------------


def test_a_kit_of_another_version_than_the_expected_one_stops_the_install(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    refuses(
        out,
        tmp_path,
        "this kit holds 9.9.9, not the 9.9.10 that --expect-version asks for",
        expect_version="9.9.10",
    )
    info = inst.read_info(out)
    assert inst.check_claims(out, info, V) == (
        "version: 9.9.9, the one --expect-version asks for"
    )
    assert inst.check_claims(out, info, None) == (
        "version: 9.9.9; no --expect-version, so an older kit passes"
    )
    run = run_install(out, tmp_path / "venv", "--expect-version", "11.0.0")
    assert run.returncode == 1 and "not the 11.0.0 that" in run.stderr
    assert not (tmp_path / "venv").exists()


@needs_ssh
def test_an_older_signed_kit_is_refused_when_a_newer_version_is_expected(
    tmp_path, signed
):
    refuses(
        signed["dir"],
        tmp_path,
        "holds 9.9.9, not the 9.9.10",
        expect_version="9.9.10",
        **trusted(signed),
    )
    set_info(signed["dir"], "version", "9.9.10")
    refuses(
        signed["dir"],
        tmp_path,
        "wheels/ns_bos-9.9.10-py3-none-any.whl is missing",
        expect_version="9.9.10",
        **trusted(signed),
    )
    info = inst.read_info(signed["dir"])
    with pytest.raises(inst.InstallError, match="signature: .*9.9.9 release, not"):
        inst.check_signature(signed["dir"], info, signed["pub"], VERIFIER, False)


@needs_ssh
def test_a_signed_claim_that_the_kit_does_not_bear_out_stops_the_install(
    tmp_path, parts, signed
):
    out = assemble(tmp_path, parts)
    set_info(out, "signed", "yes")
    refuses(
        out, tmp_path, "says signed: yes and the kit holds no release/SHA256SUMS.sig"
    )
    set_info(signed["dir"], "signed", "no")
    refuses(
        signed["dir"],
        tmp_path,
        "says signed: no and the kit holds a release/SHA256SUMS.sig",
    )


# -- what the checksums of an unsigned kit are worth ---------------------------------


def rebuilt_with_another_dependency(out):
    """The kit as someone who can write the medium rebuilds it: another
    dependency wheel, the lock rewritten to pin it, and checksums to match."""
    wheel = out / "wheels" / "fixdep-1.0-py3-none-any.whl"
    wheel.unlink()
    make_wheel(out / "wheels", "fixdep", "1.0", {"fixdep.py": 'VALUE = "changed"\n'})
    (out / "requirements.txt").write_text(lock_text(wheel))
    resum(out)


def test_a_rebuilt_unsigned_kit_with_its_lock_rewritten_installs_the_changed_wheel(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    rebuilt_with_another_dependency(out)
    venv = tmp_path / "venv"
    run = run_install(out, venv)
    assert run.returncode == 0, run.stderr
    assert "the checksums show damage, not a kit that someone rebuilt" in run.stdout
    shown = subprocess.run(
        [str(venv / "bin" / "ns-bos"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert shown.stdout.strip() == "usage: ns-bos fixture changed"


@needs_ssh
def test_a_rebuilt_signed_kit_passes_without_a_key_and_is_refused_with_one(
    tmp_path, signed
):
    out = signed["dir"]
    rebuilt_with_another_dependency(out)
    info = inst.read_info(out)
    inst.check_contents(out, inst.check_files(out), V)
    (line,) = inst.check_signature(out, info, None, None, False)
    assert "present but not checked" in line and "show damage" in line
    refuses(out, tmp_path, "not the dependency lock of the signed", **trusted(signed))


# -- the directory of the environment ------------------------------------------------


def test_a_second_run_on_the_same_path_leaves_the_first_runs_directory_alone(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    real = os.mkdir

    def other_run_wins(path, *args, **kwargs):
        if Path(path) == venv:
            real(path)
            (venv / "theirs").write_text("the other run")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(inst.os, "mkdir", other_run_wins)
    monkeypatch.setattr(inst, "make_venv", lambda env_dir: pytest.fail("used it"))
    with pytest.raises(inst.InstallError, match="venv exists. Give --venv a path"):
        inst.install(out, venv)
    assert (venv / "theirs").read_text() == "the other run"


def test_a_failed_ensurepip_is_a_message_and_a_status_and_leaves_nothing(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"

    def create(self, env_dir):
        (Path(env_dir) / "pyvenv.cfg").write_text("half made")
        raise subprocess.CalledProcessError(
            1, ["python", "-m", "ensurepip"], output=b"No module named ensurepip"
        )

    monkeypatch.setattr(inst.venv.EnvBuilder, "create", create)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 1
    err = capsys.readouterr().err
    assert "install: making the virtual environment failed" in err
    assert "\nNo module named ensurepip\n" in err and "python3-venv" in err
    assert err.endswith("nothing was installed\n")
    assert not venv.exists()


def failing_after_the_directory(monkeypatch):
    def fail(*args):
        raise inst.InstallError("pip install from the kit failed")

    monkeypatch.setattr(inst, "make_venv", lambda env_dir: None)
    monkeypatch.setattr(inst, "pip_install", fail)


def test_a_removal_that_fails_is_reported_and_nothing_installed_is_not_claimed(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)

    def busy(path):
        raise OSError(16, "Device or resource busy", str(path))

    monkeypatch.setattr(inst.shutil, "rmtree", busy)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 1
    err = capsys.readouterr().err
    assert "pip install from the kit failed" in err
    assert f"{venv} is incomplete and could not be removed" in err
    assert "Device or resource busy" in err and "Remove it by hand" in err
    assert "nothing was installed" not in err
    assert venv.is_dir()


def test_a_removal_that_fails_while_a_signal_waits_is_still_reported_as_incomplete(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)

    def busy(path):
        signal.pthread_kill(threading.main_thread().ident, signal.SIGTERM)
        raise OSError(16, "Device or resource busy", str(path))

    monkeypatch.setattr(inst.shutil, "rmtree", busy)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 1
    err = capsys.readouterr().err
    assert "stopped by signal 15\n" in err
    assert f"{venv} is incomplete and could not be removed" in err
    assert "nothing was installed" not in err
    assert venv.is_dir()


def test_a_signal_once_the_environment_is_whole_neither_undoes_nor_denies_it(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    for step in ("make_venv", "pip_install", "check_install"):
        monkeypatch.setattr(inst, step, lambda *args: None)
    real = inst.install

    def install_then_a_signal(*args):
        messages = real(*args)
        signal.pthread_kill(threading.main_thread().ident, signal.SIGTERM)
        return messages

    monkeypatch.setattr(inst, "install", install_then_a_signal)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 0
    shown = capsys.readouterr()
    assert shown.err == ""
    assert f"installed: ns-bos {V} in {venv}\n" in shown.out
    assert shown.out.endswith(f"start the kernel with: {venv}/bin/ns-bos\n")
    assert venv.is_dir()


def test_the_environment_is_called_whole_once_and_only_after_the_last_check(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    calls = []
    monkeypatch.setattr(inst, "make_venv", lambda env_dir: calls.append("venv"))
    monkeypatch.setattr(inst, "pip_install", lambda *args: calls.append("pip"))
    monkeypatch.setattr(inst, "check_install", lambda *args: calls.append("check"))
    inst.install(out, tmp_path / "venv", complete=lambda: calls.append("whole"))
    assert calls == ["venv", "pip", "check", "whole"]
    failing_after_the_directory(monkeypatch)
    with pytest.raises(inst.InstallError):
        inst.install(out, tmp_path / "other", complete=lambda: calls.append("whole"))
    assert calls.count("whole") == 1


def test_a_kit_info_that_is_not_ascii_is_a_message_and_a_status(
    tmp_path, parts, capsys
):
    out = assemble(tmp_path, parts)
    (out / "KIT_INFO").write_bytes((out / "KIT_INFO").read_bytes() + b"\xff\n")
    resum(out)
    refuses(out, tmp_path, "KIT_INFO is not ASCII text")
    assert inst.main(["--kit", str(out), "--venv", str(tmp_path / "venv")]) == 1
    assert capsys.readouterr().err == (
        "install: KIT_INFO is not ASCII text\nnothing was installed\n"
    )


@needs_ssh
def test_a_verifier_that_cannot_check_a_version_is_a_message_and_a_status(
    tmp_path, signed
):
    error = "class ReleaseError(Exception):\n    pass\n\n\n"
    info = inst.read_info(signed["dir"])
    for name, text in [
        ("old.py", error + "def verify_release(directory, key):\n    return []\n"),
        ("none.py", error),
        ("value.py", error + "verify_release = 'version'\n"),
        ("bare.py", "def verify_release(directory, key, version):\n    return []\n"),
    ]:
        script = tmp_path / name
        script.write_text(text)
        with pytest.raises(inst.InstallError) as refused:
            inst.check_signature(signed["dir"], info, signed["pub"], script, False)
        assert str(refused.value) == (
            f"the verifier {script} has no verify_release that takes a version. "
            "Use the release.py of a release whose source tarball holds "
            "scripts/offline_kit_install.py."
        )
    venv = tmp_path / "venv"
    run = run_outside(
        signed["dir"], venv, "--key", str(signed["pub"]), "--release-script",
        str(tmp_path / "old.py"),
    )  # fmt: skip
    assert run.returncode == 1 and "Traceback" not in run.stderr
    assert "has no verify_release that takes a version" in run.stderr
    assert not venv.exists()


def test_a_signal_that_arrives_while_the_directory_is_made_still_removes_it(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    real = os.mkdir

    def mkdir(path, *args, **kwargs):
        real(path, *args, **kwargs)
        if Path(path) == venv:
            signal.pthread_kill(threading.main_thread().ident, signal.SIGTERM)

    monkeypatch.setattr(inst.os, "mkdir", mkdir)
    before = signal.getsignal(signal.SIGTERM)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 128 + signal.SIGTERM
    assert signal.getsignal(signal.SIGTERM) is before
    assert "stopped by signal 15\nnothing was installed" in capsys.readouterr().err
    assert not venv.exists()


def test_a_signal_that_arrives_during_the_removal_does_not_cut_it_short(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)
    real = shutil.rmtree

    def rmtree(path):
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
        for _ in range(1000):
            pass
        real(path)

    monkeypatch.setattr(inst.shutil, "rmtree", rmtree)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 128 + signal.SIGINT
    assert "stopped by signal 2\nnothing was installed" in capsys.readouterr().err
    assert not venv.exists()


def test_a_removal_that_fails_after_a_signal_names_the_signal_and_the_directory(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"

    def stopped(env_dir):
        raise inst.Stopped(signal.SIGTERM)

    def busy(path):
        raise OSError(16, "Device or resource busy")

    monkeypatch.setattr(inst, "make_venv", stopped)
    monkeypatch.setattr(inst.shutil, "rmtree", busy)
    with pytest.raises(inst.Incomplete, match="stopped by signal 15\n.*incomplete"):
        inst.install(out, venv)


HOLD_AT_PIP = """\
import importlib.util
import os
import sys

sys.dont_write_bytecode = True  # the kit lists every file it holds
kit, venv = sys.argv[1:]
spec = importlib.util.spec_from_file_location("kit_install", kit + "/install.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
never_written, _held_open = os.pipe()


def held(python, kit_dir, work):
    print("environment made", flush=True)
    os.read(never_written, 1)
    raise SystemExit("the hold ended without a signal")


module.pip_install = held
sys.exit(module.main(["--kit", kit, "--venv", venv]))
"""


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_sigterm_and_sigint_during_the_install_remove_the_environment(
    tmp_path, parts, signum
):
    """The installer's own main and its real environment, held at the pip step
    until the signal is sent: the install cannot finish before the signal."""
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    driver = tmp_path / "hold_at_pip.py"
    driver.write_text(HOLD_AT_PIP)
    run = subprocess.Popen(
        [sys.executable, str(driver), str(out), str(venv)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert run.stdout.readline() == "environment made\n", run.stderr.read()
    assert (venv / "pyvenv.cfg").exists()
    run.send_signal(signum)
    _, err = run.communicate(timeout=60)
    assert run.returncode == 128 + signum
    assert f"install: stopped by signal {int(signum)}\nnothing was installed" in err
    assert not venv.exists()


STOP_WITH_WORK_DIRECTORY = """\
import importlib.util
import os
import shutil
import signal
import sys

sys.dont_write_bytecode = True  # the kit lists every file it holds
kit, venv, when = sys.argv[1:]
spec = importlib.util.spec_from_file_location("kit_install", kit + "/install.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
never_written, _held_open = os.pipe()


def pip(python, kit_dir, work):
    (work / "scratch").write_text("pip left this")
    if when == "at pip":
        print("scratch made", flush=True)
        os.read(never_written, 1)


real = shutil.rmtree


def rmtree(path, *args, **kwargs):
    if when == "as the scratch removal starts" and "ns-bos-kit-" in str(path):
        os.kill(os.getpid(), signal.SIGTERM)
        for _ in range(1000):
            pass
    real(path, *args, **kwargs)


shutil.rmtree = rmtree
module.make_venv = lambda env_dir: None
module.pip_install = pip
module.check_install = lambda *args: None
sys.exit(module.main(["--kit", kit, "--venv", venv]))
"""


@pytest.mark.parametrize("when", ["at pip", "as the scratch removal starts"])
def test_sigterm_during_the_install_leaves_no_scratch_directory(tmp_path, parts, when):
    """The scratch directory of the run is made in a temporary directory of
    the test's own, and none is in it once the run has ended on SIGTERM, sent
    while pip works or as the scratch directory's removal begins."""
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    scratch_parent = tmp_path / "tmp"
    scratch_parent.mkdir()
    driver = tmp_path / "stop_with_work_directory.py"
    driver.write_text(STOP_WITH_WORK_DIRECTORY)
    run = subprocess.Popen(
        [sys.executable, str(driver), str(out), str(venv), when],
        env={**os.environ, "TMPDIR": str(scratch_parent)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if when == "at pip":
        assert run.stdout.readline() == "scratch made\n", run.stderr.read()
        (made,) = scratch_parent.glob("ns-bos-kit-*")
        assert (made / "scratch").exists()
        run.send_signal(signal.SIGTERM)
    _, err = run.communicate(timeout=60)
    assert run.returncode == 128 + signal.SIGTERM, err
    assert "nothing was installed" in err
    assert list(scratch_parent.glob("ns-bos-kit-*")) == []
    assert not venv.exists()


# -- the documented procedures, followed on fixture kits -----------------------------


def documented(kind):
    """The commands the page gives for a signed kit or for an unsigned one."""
    heading = {"signed": "### A signed kit", "unsigned": "### A kit with no signature"}
    section = DOC.split(heading[kind], 1)[1].split("\n### ", 1)[0]
    (block,) = re.findall(r"(?:^    .+\n)+", section, re.MULTILINE)
    return textwrap.dedent(block)


def follow(
    kind,
    places,
    after=None,
    cwd=None,
    path=None,
    without="",
    env=None,
    version=V,
    broken=None,
    deleted=None,
    timeout=600,
):
    """Give the documented lines to a plain shell, as pasting them does. The
    two values go between the single quotes the page shows, as they are; the
    page's other example paths are replaced. after maps the start of a
    documented step to a command that runs right after it. without is text
    taken out of the steps. broken is the start of a line whose closing
    backslash gets a space after it, deleted the start of a line that is
    left out. The shell starts in the medium unless cwd is given."""
    text = documented(kind)
    if deleted is not None:
        line = [x for x in text.splitlines() if x.strip().startswith(deleted)][-1]
        assert text.count(line + "\n") == 1
        text = text.replace(line + "\n", "")
    if broken is not None:
        line = [x for x in text.splitlines() if x.strip().startswith(broken)][-1]
        assert line.endswith(" \\")
        text = text.replace(line + "\n", line + " \n")
    script = re.sub(r" \\\n\s*", " ", text)
    assert without in script
    lines = script.replace(without, "").splitlines()
    assert lines[:2] == ["MEDIUM='/media/offline'", "V='X.Y.Z'"]
    medium = str(places["/media/offline"])
    assert "'" not in medium + version  # the page: such a value cannot be used
    values = f"MEDIUM='{medium}'\nV='{version}'\n"
    script = "\n".join(lines[2:])
    assert "/media/offline" not in script and "X.Y.Z" not in script
    for example, real in places.items():
        if example != "/media/offline":
            script = script.replace(example, str(real))
    commands = []
    for line in script.replace("python3 ", f"{sys.executable} ").splitlines():
        commands.append(line)
        commands += [
            extra for start, extra in (after or {}).items() if line.startswith(start)
        ]
    assert len(commands) == len(script.splitlines()) + len(after or {})
    assert commands[0] == (
        "/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -euo pipefail -c '"
    )
    assert commands[-1] == """' _ "$MEDIUM" "$V\""""
    environment = {**os.environ, **(env or {})}
    if path is not None:
        environment["PATH"] = path
    return subprocess.run(
        ["/bin/bash"],
        input=values + "\n".join(commands) + "\n",
        cwd=cwd or places["/media/offline"],
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def trusted_files(places, signed):
    """What the page says comes from outside the medium, for a signed kit."""
    shutil.copy(signed["pub"], places["/root/ns-bos-trusted"] / "ngari-release.pub")
    shutil.copy(VERIFIER, places["/root/ns-bos-trusted"] / "release.py")


def marking(mark):
    """A program named ssh-keygen that leaves a mark and reports success."""
    return f"#!/bin/sh\ntouch {shlex.quote(str(mark))}\nexit 0\n"


def target_places(tmp_path, archive):
    """A medium holding only the archive, a trusted directory that did not
    travel with it, and paths that do not exist for the rest."""
    medium, trusted_dir = tmp_path / "medium", tmp_path / "trusted"
    medium.mkdir()
    trusted_dir.mkdir()
    shutil.copy(archive, medium / archive.name)
    return {
        "/media/offline": medium,
        "/root/ns-bos-trusted": trusted_dir,
        "/var/tmp/ns-bos-kit": tmp_path / "unpacked",
        "/var/tmp/ns-bos-installer": tmp_path / "installer",
        "/opt/ns-bos": tmp_path / "ns-bos",
    }


def test_the_page_and_the_readme_give_the_same_commands():
    assert documented("signed") == kit.SIGNED_STEPS.format(v="X.Y.Z")
    assert documented("unsigned") == kit.UNSIGNED_STEPS.format(v="X.Y.Z")


@needs_ssh
def test_the_documented_signed_procedure_installs_with_the_medium_gone_after_the_copy(
    tmp_path, parts, signed
):
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    medium = places["/media/offline"]
    gone = {'cp "$src"': f"rm -r {medium}"}
    run = follow("signed", places, after=gone, cwd=tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert not medium.exists()
    assert not places["/var/tmp/ns-bos-kit"].exists()
    assert not places["/var/tmp/ns-bos-installer"].exists()
    printed = fingerprint_of(signed["pub"])
    assert run.stdout.count(f"signature: good, ssh-ed25519 key {printed}") == 2
    assert "are the signed ones" in run.stdout
    assert "version: 9.9.9, the one --expect-version asks for" in run.stdout
    assert f"installed: ns-bos {V} in {places['/opt/ns-bos']}" in run.stdout
    assert "usage: ns-bos fixture dep ok" in run.stdout


@needs_ssh
def test_the_documented_signed_procedure_runs_no_file_of_the_kit_or_the_medium(
    tmp_path, parts, signed
):
    """The kit as someone who can write the medium ships it: an install.py, a
    tools/release.py and a program named ssh-keygen that each leave a mark
    when run, checksums to match, and the same program at the top of the
    medium. The procedure runs in the medium with the current directory
    first on PATH."""
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    out, marks = written[0], tmp_path / "marks"
    marks.mkdir()
    (out / "install.py").write_text(
        f"open({str(marks / 'install.py')!r}, 'w').close()\n"
    )
    (out / "tools" / "release.py").write_text(
        f"open({str(marks / 'release.py')!r}, 'w').close()\n"
        + ACCEPT_ALL.format(marker=str(marks / "verify_release"))
    )
    (out / "ssh-keygen").write_text(marking(marks / "ssh-keygen in the kit"))
    (out / "ssh-keygen").chmod(0o755)
    resum(out)
    with tarfile.open(written[1], "w") as tar:
        tar.add(out, arcname=out.name)
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    medium = places["/media/offline"]
    (medium / "ssh-keygen").write_text(marking(marks / "ssh-keygen in the medium"))
    (medium / "ssh-keygen").chmod(0o755)
    unpacked = places["/var/tmp/ns-bos-kit"] / out.name
    run = follow("signed", places, path=f".::{unpacked}:{medium}:{os.environ['PATH']}")
    assert run.returncode == 0, run.stdout + run.stderr
    assert sorted(p.name for p in marks.iterdir()) == []
    subprocess.run([str(medium / "ssh-keygen")], check=True)
    assert [p.name for p in marks.iterdir()] == ["ssh-keygen in the medium"]
    assert "are the signed ones" in run.stdout
    assert "usage: ns-bos fixture dep ok" in run.stdout


@needs_ssh
@pytest.mark.parametrize("linked", ["release", "the top directory"])
def test_an_archive_with_a_link_back_to_the_medium_is_stopped_before_any_check(
    tmp_path, parts, signed, linked
):
    """The link leads to files on the medium that the key did sign, so every
    later check would pass on what the medium serves at that moment."""
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    out = written[0]
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    medium = places["/media/offline"]
    archive = medium / written[1].name
    if linked == "release":
        shutil.copytree(out / "release", medium / "r")
        shutil.rmtree(out / "release")
        (out / "release").symlink_to(medium / "r")
        with tarfile.open(archive, "w") as tar:
            tar.add(out, arcname=out.name)
        offender = places["/var/tmp/ns-bos-kit"] / out.name / "release"
    else:
        shutil.copytree(out, medium / "k")
        link = tarfile.TarInfo(out.name)
        link.type, link.linkname = tarfile.SYMTYPE, str(medium / "k")
        with tarfile.open(archive, "w") as tar:
            tar.addfile(link)
        offender = places["/var/tmp/ns-bos-kit"] / out.name
    run = follow("signed", places)
    assert run.returncode != 0
    assert offender.is_symlink() and offender.resolve().parent == medium
    assert run.stdout == ""
    assert 'no later step ran: test -z "$found"' in run.stderr
    assert list(places["/var/tmp/ns-bos-installer"].iterdir()) == []
    found = subprocess.run(
        [
            "find",
            str(places["/var/tmp/ns-bos-kit"]),
            "!",
            "-type",
            "f",
            "!",
            "-type",
            "d",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert found.stdout.splitlines() == [str(offender)]
    assert not places["/opt/ns-bos"].exists()


@needs_ssh
def test_release_verify_runs_no_ssh_keygen_from_the_current_directory_or_path(
    tmp_path, signed
):
    shadow = tmp_path / "shadow"
    shadow.mkdir()
    (shadow / "ssh-keygen").write_text(marking(tmp_path / "ran"))
    (shadow / "ssh-keygen").chmod(0o755)
    _, other = ssh_key(tmp_path, "other")
    assert release.TOOL_PATH == "/usr/bin:/bin"
    for key, status, said in (
        (other, 1, "is not a signature of SHA256SUMS by this key"),
        (signed["pub"], 0, "signature: good"),
    ):
        run = subprocess.run(
            [sys.executable, "-I", str(VERIFIER), "verify", "--key", str(key)]
            + ["--dir", str(signed["release"])],
            cwd=shadow,
            env={**os.environ, "PATH": f".::{shadow}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == status and said in run.stdout + run.stderr
    assert not (tmp_path / "ran").exists()


@needs_ssh
@pytest.mark.parametrize(
    "member", ["ngari-release.pub", "../trusted/ngari-release.pub"]
)
def test_an_archive_member_named_like_the_key_does_not_reach_the_key(
    tmp_path, parts, signed, member
):
    """An archive from someone else: a kit of a release they signed with their
    own key, and a member aimed at the key file, by its name or by a path
    that climbs out to the trusted directory. The archive is unpacked into a
    new directory, so a plain member lands there and tar refuses the climbing
    one, and the release is not signed by the key from outside the medium."""
    their_key, their_pub = ssh_key(tmp_path, "theirs")
    theirs = signed_release(tmp_path, parts, their_key, "their-release")
    written = kit.build(tmp_path / "out", theirs, parts["deps"])
    with tarfile.open(written[1], "a") as tar:
        tar.add(their_pub, arcname=member)
    places = target_places(tmp_path, written[1])
    key = places["/root/ns-bos-trusted"] / "ngari-release.pub"
    trusted_files(places, signed)
    assert (places["/var/tmp/ns-bos-kit"] / member).resolve() == (
        key if ".." in member else places["/var/tmp/ns-bos-kit"] / member
    )
    run = follow("signed", places)
    assert run.returncode != 0
    assert key.read_bytes() == signed["pub"].read_bytes()
    assert not places["/opt/ns-bos"].exists()
    assert not (places["/var/tmp/ns-bos-installer"] / f"ns-bos-kernel-{V}").exists()
    if ".." not in member:
        landed = places["/var/tmp/ns-bos-kit"] / member
        assert landed.read_bytes() == their_pub.read_bytes()
        assert "is not a signature of SHA256SUMS by this key" in run.stderr


def test_the_documented_unsigned_procedure_installs_and_checks_the_outside_sum(
    tmp_path, parts, monkeypatch
):
    monkeypatch.setattr(release, "check", lambda: V)
    monkeypatch.setattr(release, "_git", lambda *a: "" if a[0] == "status" else "7")
    monkeypatch.setattr(kit, "LOCK", parts["lock"])
    monkeypatch.setattr(release, "build_wheel", lambda outdir, env: parts["kernel"])
    written = kit.build(tmp_path / "out", None, parts["deps"])
    places = target_places(tmp_path, written[1])
    outside = places["/root/ns-bos-trusted"] / written[2].name
    shutil.copy(written[2], outside)
    medium = places["/media/offline"]
    gone = {'cp "$src"': f"mv {medium} {tmp_path / 'away'}"}
    run = follow("unsigned", places, after=gone, cwd=tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert not medium.exists()
    shutil.move(tmp_path / "away", medium)
    assert f"{written[1].name}: OK" in run.stdout
    assert "signature: none in this kit; the checksums show damage" in run.stdout
    assert "usage: ns-bos fixture dep ok" in run.stdout
    assert not places["/var/tmp/ns-bos-kit"].exists()
    shutil.rmtree(places["/opt/ns-bos"])
    archive = places["/media/offline"] / written[1].name
    archive.write_bytes(archive.read_bytes() + b"\0" * 512)
    run = follow("unsigned", places)
    assert run.returncode != 0 and f"{written[1].name}: FAILED" in run.stdout
    assert [p.name for p in places["/var/tmp/ns-bos-kit"].iterdir()] == [
        written[1].name
    ]
    assert not places["/opt/ns-bos"].exists()


# -- owners and modes recorded in an archive ------------------------------------------

OTHER = 65534


def _real_root():
    """Whether this process can give a file to another user."""
    with tempfile.NamedTemporaryFile() as probe:
        try:
            os.chown(probe.name, OTHER, OTHER)
        except OSError:
            return False
    return os.geteuid() == 0


as_root = pytest.mark.skipif(
    not _real_root(),
    reason="needs real root: it changes owners and runs a check as another user",
)


def with_hostile_modes(archive, name):
    """Append to the archive what root's tar would apply as recorded: inside
    the kit a sticky directory open to all, a set-id file of root's and a
    file of another user's that all may write, and a `./` member that makes
    the unpack directory mode 0777 and another user's."""
    members = [
        (f"{name}/open", tarfile.DIRTYPE, 0o1777, OTHER),
        (f"{name}/open/su", tarfile.REGTYPE, 0o6755, 0),
        (f"{name}/writable", tarfile.REGTYPE, 0o666, OTHER),
        ("./", tarfile.DIRTYPE, 0o777, OTHER),
    ]
    with tarfile.open(archive, "a") as tar:
        for path, kind, mode, owner in members:
            info = tarfile.TarInfo(path)
            info.type, info.mode, info.uid, info.gid = kind, mode, owner, owner
            info.size = 2 if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(b"x\n") if info.size else None)


def modes_and_owners(top):
    paths = [top, *sorted(top.rglob("*"))]
    return {str(p.relative_to(top.parent)): (p.stat().st_mode & 0o7777, p.stat().st_uid)
            for p in paths}  # fmt: skip


@needs_ssh
def test_the_documented_unpacking_applies_no_recorded_owner_or_mode(
    tmp_path, parts, signed
):
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    with_hostile_modes(written[1], written[0].name)
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    run = follow("signed", places)
    unpacked = places["/var/tmp/ns-bos-kit"]
    found = modes_and_owners(unpacked)
    assert found["unpacked"] == (0o700, os.geteuid())
    assert f"unpacked/{written[0].name}/open/su" in found
    assert f"unpacked/{written[0].name}/writable" in found
    assert {owner for _, owner in found.values()} == {os.geteuid()}
    assert [name for name, (mode, _) in found.items() if mode & 0o7077] == []
    assert run.returncode == 1
    assert "install: not listed in SHA256SUMS: open/su, writable" in run.stderr
    assert not places["/opt/ns-bos"].exists()


@needs_ssh
@as_root
def test_the_two_tests_stop_what_a_plain_tar_as_root_leaves_behind(
    tmp_path, parts, signed
):
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    with_hostile_modes(written[1], written[0].name)
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    run = follow("signed", places, without="--no-same-owner --no-same-permissions ")
    found = modes_and_owners(places["/var/tmp/ns-bos-kit"])
    assert found["unpacked"] == (0o777, OTHER)
    assert found[f"unpacked/{written[0].name}/open/su"] == (0o6755, 0)
    assert run.returncode == 1 and run.stdout == ""
    assert 'no later step ran: test -z "$found"' in run.stderr
    assert list(places["/var/tmp/ns-bos-installer"].iterdir()) == []
    assert not places["/opt/ns-bos"].exists()


def plain_kit_tests(top, tmp_path, as_user=None):
    """The documented checks, run on a directory by a plain shell."""
    script = "MEDIUM=/\nV=1.2.3\n" + kit.BLOCK_START + kit.PLAIN_KIT
    script += "echo KIT-OK\n" + kit.BLOCK_END
    run = subprocess.run(
        ["/bin/bash"],
        input=script.replace("/var/tmp/ns-bos-kit", str(top)),
        cwd="/" if as_user else tmp_path,
        capture_output=True,
        text=True,
        check=False,
        **(as_user or {}),
    )
    assert (run.returncode == 0) == (run.stdout == "KIT-OK\n")
    assert (run.returncode == 0) == ("STOP: this step failed" not in run.stderr)
    return run.returncode


def chown_other(path):
    os.chown(path, OTHER, OTHER, follow_symlinks=False)


SPOILED = {
    "a set-user-id file": lambda top: (top / "kit" / "file").chmod(0o4700),
    "a set-group-id file": lambda top: (top / "kit" / "file").chmod(0o2700),
    "a sticky directory": lambda top: (top / "kit").chmod(0o1700),
    "a file the group may write": lambda top: (top / "kit" / "file").chmod(0o620),
    "a file others may write": lambda top: (top / "kit" / "file").chmod(0o602),
    "a directory others may write": lambda top: (top / "kit").chmod(0o702),
    "a link": lambda top: (top / "kit" / "link").symlink_to("/etc"),
    "a pipe": lambda top: os.mkfifo(top / "kit" / "pipe", 0o600),
    "a file with a second hard link": lambda top: os.link(
        top / "kit" / "file", top / "kit" / "again"
    ),
    "an unpack directory others may enter": lambda top: top.chmod(0o755),
    "an unpack directory open to all": lambda top: top.chmod(0o777),
    "an unpack directory with less than 700": lambda top: top.chmod(0o500),
}
SPOILED_AS_ROOT = {
    "a file of another user": lambda top: chown_other(top / "kit" / "file"),
    "a directory of another user": lambda top: chown_other(top / "kit"),
    "an unpack directory of another user": chown_other,
}


def plain_tree(tmp_path):
    top = tmp_path / "unpacked"
    (top / "kit").mkdir(parents=True)
    top.chmod(0o700)
    (top / "kit").chmod(0o755)
    (top / "kit" / "file").write_text("x")
    (top / "kit" / "file").chmod(0o644)
    return top


def test_the_two_tests_pass_a_plain_tree_and_both_procedures_run_them(tmp_path):
    assert plain_kit_tests(plain_tree(tmp_path), tmp_path) == 0
    for steps in (kit.SIGNED_STEPS, kit.UNSIGNED_STEPS):
        unpack, rest = steps.split(kit.PLAIN_KIT)
        assert unpack.count("tar --no-same-owner --no-same-permissions") == 1
        assert "python3" in rest and "python3" not in unpack


@pytest.mark.parametrize("what", sorted(SPOILED))
def test_the_two_tests_stop_on(tmp_path, what):
    top = plain_tree(tmp_path)
    SPOILED[what](top)
    assert plain_kit_tests(top, tmp_path) == 1
    top.chmod(0o700)


@as_root
@pytest.mark.parametrize("what", sorted(SPOILED_AS_ROOT))
def test_the_two_tests_stop_as_root_on(tmp_path, what):
    top = plain_tree(tmp_path)
    SPOILED_AS_ROOT[what](top)
    assert plain_kit_tests(top, tmp_path) == 1


def test_the_page_tells_the_operator_to_remove_the_directories():
    flat = " ".join(DOC.split())
    assert (
        "After a `STOP`, remove the directories under `/var/tmp` with the `rm -rf` "
        "command that ends the steps" in flat
    )
    assert documented("signed").splitlines()[-2:] == [
        "rm -rf /var/tmp/ns-bos-kit /var/tmp/ns-bos-installer",
        """' _ "$MEDIUM" "$V\"""",
    ]
    assert documented("unsigned").splitlines()[-2:] == [
        "rm -rf /var/tmp/ns-bos-kit",
        """' _ "$MEDIUM" "$V\"""",
    ]


@as_root
def test_the_checks_fail_when_find_cannot_look_everywhere(tmp_path):
    """Run as another user, as `sudo` in front of single lines would. In
    root's directory find cannot enter anything. In a directory of that
    user's own with a part it cannot enter, find prints nothing and fails:
    its failure alone stops the checks."""
    other = {"user": OTHER, "group": OTHER, "extra_groups": []}
    top = Path(tempfile.mkdtemp(prefix="ns-bos-kit-test-", dir="/tmp"))
    try:
        (top / "kit").mkdir()
        (top / "kit" / "su").write_text("x")
        (top / "kit" / "su").chmod(0o4755)
        assert plain_kit_tests(top, tmp_path, other) != 0
        (top / "kit").chmod(0o000)
        for path in (top, top / "kit"):
            os.chown(path, OTHER, OTHER)
        listed = subprocess.run(
            ["find", str(top), "-perm", "/7022"],
            capture_output=True,
            text=True,
            check=False,
            **other,
        )
        assert listed.returncode != 0 and listed.stdout == ""
        assert plain_kit_tests(top, tmp_path, other) != 0
        (top / "kit").chmod(0o700)
        assert plain_kit_tests(top, tmp_path, other) != 0
        (top / "kit" / "su").chmod(0o700)
        os.chown(top / "kit" / "su", OTHER, OTHER)
        assert plain_kit_tests(top, tmp_path, other) == 0
    finally:
        shutil.rmtree(top)


def unsigned_kit(tmp_path, parts, monkeypatch):
    monkeypatch.setattr(release, "check", lambda: V)
    monkeypatch.setattr(release, "_git", lambda *a: "" if a[0] == "status" else "7")
    monkeypatch.setattr(kit, "LOCK", parts["lock"])
    monkeypatch.setattr(release, "build_wheel", lambda outdir, env: parts["kernel"])
    written = kit.build(tmp_path / "out", None, parts["deps"])
    places = target_places(tmp_path, written[1])
    shutil.copy(written[2], places["/root/ns-bos-trusted"] / written[2].name)
    return written, places


@as_root
@pytest.mark.parametrize("there", ["a directory of another user", "a link"])
def test_a_pasted_command_stops_when_the_unpack_path_is_already_someone_elses(
    tmp_path, parts, monkeypatch, there
):
    """Another local user made the unpack path first. In their directory they
    could swap install.py after the checksum; the command must not get that
    far, in a shell that does not stop on errors by itself."""
    _, places = unsigned_kit(tmp_path, parts, monkeypatch)
    unpack, theirs = places["/var/tmp/ns-bos-kit"], tmp_path / "theirs"
    theirs.mkdir()
    if there == "a link":
        unpack.symlink_to(theirs)
    else:
        unpack.mkdir()
        unpack.chmod(0o777)
    for path in (theirs, unpack):
        os.chown(path, OTHER, OTHER, follow_symlinks=False)
    run = follow("unsigned", places)
    assert run.returncode != 0
    assert "KIT-OK" not in run.stdout and "installed:" not in run.stdout
    assert run.stdout == ""
    assert "STOP: this step failed and no later step ran: mkdir -m 700" in run.stderr
    assert list(theirs.iterdir()) == [] and list(unpack.iterdir()) == []
    assert unpack.is_symlink() == (there == "a link")
    assert not places["/opt/ns-bos"].exists()


def test_a_pasted_command_says_kit_ok_before_the_installer_and_only_then(
    tmp_path, parts, monkeypatch
):
    _, places = unsigned_kit(tmp_path, parts, monkeypatch)
    run = follow("unsigned", places)
    assert run.returncode == 0, run.stderr
    lines = run.stdout.splitlines()
    assert lines.index("KIT-OK") == 1 and lines[0].endswith(".tar: OK")
    assert lines[2].startswith("files: ") and "STOP" not in run.stderr
    assert places["/opt/ns-bos"].stat().st_mode & 0o777 == 0o755
    for kind in ("signed", "unsigned"):
        steps = documented(kind).splitlines()
        installer = next(
            i for i, x in enumerate(steps) if "install.py" in x and "python3" in x
        )
        assert steps[installer - 2 : installer] == ["echo KIT-OK", "umask 022"]
        assert sum("KIT-OK" in x for x in steps) == 1
    flat = " ".join(DOC.split())
    assert "Without `KIT-OK` on the screen the installer did not run" in flat
    assert (
        "Paste the two lines and the whole command into a root shell opened "
        "with `sudo -i` or `su -`. `sudo -s` and plain `su` are not enough" in flat
    )
    assert "can fill `/var/tmp` or use up its inodes" in flat
    assert (
        "It does not make the unpacking succeed, and it authenticates nothing." in flat
    )


# -- more than one signal, and a run that is killed ----------------------------------


def a_signal_as_the_removal_starts(monkeypatch, signum, use=4):
    """Send the signal the first time a removal is about to hold signals:
    after the failure, before anything is held. The uses are, in order, the
    making of the environment's directory, of the scratch directory, the
    removal of the scratch directory and the removal of the environment's."""
    real, uses = inst._signals_held, []

    @contextlib.contextmanager
    def held():
        uses.append(None)
        if len(uses) == use:
            signal.pthread_kill(threading.main_thread().ident, signum)
            for _ in range(1000):
                pass
        with real():
            yield

    monkeypatch.setattr(inst, "_signals_held", held)
    return uses


def test_a_signal_between_a_failure_and_the_removal_does_not_skip_the_removal(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)
    uses = a_signal_as_the_removal_starts(monkeypatch, signal.SIGTERM)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 128 + signal.SIGTERM
    assert len(uses) == 5
    assert "stopped by signal 15\nnothing was installed" in capsys.readouterr().err
    assert not venv.exists()


def test_a_stop_that_arrives_as_a_removal_fails_is_the_one_reported(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)
    real = shutil.rmtree
    calls = []

    def rmtree(path, *args, **kwargs):
        if "ns-bos-kit-" not in str(path):
            return real(path, *args, **kwargs)
        calls.append(path)
        if len(calls) == 1:
            signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
        raise OSError(13, "Permission denied", str(path))

    monkeypatch.setattr(inst.shutil, "rmtree", rmtree)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 128 + signal.SIGINT
    assert "stopped by signal 2\nnothing was installed" in capsys.readouterr().err
    assert len(calls) == 2 and not venv.exists()


def test_the_steps_use_the_scratch_directory_as_their_temporary_directory(
    tmp_path, parts, monkeypatch
):
    seen = []

    def run(command, **kwargs):
        seen.append((kwargs["cwd"], kwargs["env"]["TMPDIR"]))
        return subprocess.CompletedProcess(command, 0, "x\n", "")

    monkeypatch.setattr(inst.subprocess, "run", run)
    inst._run(["true"], tmp_path, "a step", 5)
    assert seen == [(tmp_path, str(tmp_path))]


def test_a_signal_between_a_failure_and_the_scratch_removal_does_not_skip_it(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)
    uses = a_signal_as_the_removal_starts(monkeypatch, signal.SIGTERM, use=3)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 128 + signal.SIGTERM
    assert len(uses) == 6  # the removal that was stopped is done again
    assert "stopped by signal 15\nnothing was installed" in capsys.readouterr().err
    assert list(Path(tempfile.gettempdir()).glob("ns-bos-kit-*")) == []
    assert not venv.exists()


def test_a_second_signal_as_the_removal_starts_changes_nothing(
    tmp_path, parts, monkeypatch, capsys
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"

    def interrupted(env_dir):
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
        for _ in range(1000):
            pass
        pytest.fail("the first signal did not stop the run")

    monkeypatch.setattr(inst, "make_venv", interrupted)
    uses = a_signal_as_the_removal_starts(monkeypatch, signal.SIGTERM)
    assert inst.main(["--kit", str(out), "--venv", str(venv)]) == 128 + signal.SIGINT
    assert len(uses) >= 2
    assert "stopped by signal 2\nnothing was installed" in capsys.readouterr().err
    assert not venv.exists()


def test_a_stop_that_escapes_the_removal_is_settled_by_install_itself(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    failing_after_the_directory(monkeypatch)
    real, calls = inst._settle, []

    def settle(env_dir, exc):
        calls.append(type(exc))
        if len(calls) == 1:
            raise inst.Stopped(signal.SIGTERM)
        real(env_dir, exc)

    monkeypatch.setattr(inst, "_settle", settle)
    with pytest.raises(inst.Stopped):
        inst.install(out, venv)
    assert calls == [inst.InstallError, inst.Stopped]
    assert not venv.exists()


def test_the_directory_holds_a_file_that_says_incomplete_until_the_last_step(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    seen = []

    def look(*args):
        seen.append((venv / "INSTALL-INCOMPLETE").read_text())

    for step in ("make_venv", "pip_install", "check_install"):
        monkeypatch.setattr(inst, step, look)
    inst.install(out, venv, complete=lambda: seen.append(sorted(venv.iterdir())))
    assert seen == [inst.MARKER_TEXT] * 3 + [[]]
    assert "has not finished" in inst.MARKER_TEXT and "remove this directory" in (
        inst.MARKER_TEXT
    )


def test_the_directory_is_never_left_without_its_marker_when_signals_are_released(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    real = inst._signals_held
    released = []

    @contextlib.contextmanager
    def held():
        with real():
            yield
            released.append(
                (venv / "INSTALL-INCOMPLETE").exists() if venv.exists() else None
            )

    monkeypatch.setattr(inst, "_signals_held", held)
    for step in ("make_venv", "pip_install", "check_install"):
        monkeypatch.setattr(inst, step, lambda *args: None)
    inst.install(out, venv)
    assert released[0] is True


def test_a_failed_marker_write_removes_the_directory_that_was_made(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    real = Path.write_text

    def write_text(self, *args, **kwargs):
        if self.name == "INSTALL-INCOMPLETE":
            raise OSError(28, "No space left on device")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", write_text)
    with pytest.raises(OSError):
        inst.install(out, venv)
    assert not venv.exists()


def test_a_killed_run_leaves_a_directory_that_says_so_and_the_next_run_refuses_it(
    tmp_path, parts
):
    out = assemble(tmp_path, parts)
    venv = tmp_path / "venv"
    run = subprocess.Popen(
        [sys.executable, str(out / "install.py"), "--venv", str(venv)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 60
    while not (venv / "pyvenv.cfg").exists() and time.monotonic() < deadline:
        assert run.poll() is None
        time.sleep(0.005)
    run.kill()
    assert run.wait(timeout=60) == -signal.SIGKILL
    assert (venv / "INSTALL-INCOMPLETE").read_text() == inst.MARKER_TEXT
    # A killed run removes nothing, and what it left is under the test's own
    # path and not in the system's temporary directory.
    assert len(list((tmp_path / "temporary").glob("ns-bos-kit-*"))) == 1
    again = run_install(out, venv)
    assert again.returncode == 1
    assert (
        f"install: {venv} exists and holds INSTALL-INCOMPLETE: an install is "
        "running there, or an earlier run was cut off. If no install is running, "
        "remove the directory, then run this again." in again.stderr
    )
    assert (venv / "INSTALL-INCOMPLETE").exists()
    flat = " ".join(DOC.split())
    assert "a directory that holds that file is not a finished install" in flat
    assert "built in place and not renamed into place" in flat


# -- what a verifier may look like ---------------------------------------------------

ERROR = "class ReleaseError(Exception):\n    pass\n\n\n"


@needs_ssh
@pytest.mark.parametrize(
    "text",
    [
        ERROR + "def verify_release(*args, **kwargs):\n    return ['ok']\n",
        ERROR + "def verify_release(directory, key, *, version):\n    return ['ok']\n",
        ERROR
        + "def verify_release(directory, key, version=None):\n    return ['ok']\n",
    ],
)
def test_a_verifier_that_takes_the_version_by_name_is_used(tmp_path, signed, text):
    script = tmp_path / "verifier.py"
    script.write_text(text)
    info = inst.read_info(signed["dir"])
    lines = inst.check_signature(signed["dir"], info, signed["pub"], script, False)
    assert lines[1:] == [
        "ok",
        "signature: the wheel, its pin and the dependency lock are the signed ones",
    ]


@needs_ssh
@pytest.mark.parametrize(
    ("text", "match"),
    [
        (ERROR + "verify_release = type\n", "has no verify_release that takes"),
        (ERROR + "verify_release = print\n", "has no verify_release that takes"),
        (
            ERROR + "def verify_release(directory, key, version, /):\n    return []\n",
            "has no verify_release that takes",
        ),
        (
            ERROR + "def verify_release(*args):\n    return []\n",
            "has no verify_release that takes",
        ),
        (
            ERROR + "def verify_release(**kwargs):\n    return []\n",
            "has no verify_release that takes",
        ),
        (
            ERROR + "def verify_release(d, k, version, more):\n    return []\n",
            "has no verify_release that takes",
        ),
        (
            ERROR + "def verify_release(d, k, version, *, more):\n    return []\n",
            "has no verify_release that takes",
        ),
        (
            ERROR + "def verify_release(d, k, version):\n    return [][0]\n",
            r"verifier.py failed: IndexError\(",
        ),
        (
            ERROR + "def verify_release(d, k, version):\n    d.nothing\n",
            r"verifier.py failed: AttributeError\(",
        ),
        (
            "ReleaseError = int\n\n\ndef verify_release(d, k, version):\n    return []\n",
            "has no verify_release that takes",
        ),
        (
            ERROR + "def verify_release(d, k, version):\n    return None\n",
            "did not return its messages as a list of text",
        ),
        (
            ERROR + "def verify_release(d, k, version):\n    return ['ok', 3]\n",
            "did not return its messages as a list of text",
        ),
        (
            ERROR
            + "def verify_release(d, k, version):\n    return 'signature: good'\n",
            "did not return its messages as a list of text",
        ),
    ],
)
def test_a_verifier_of_another_shape_is_a_message(tmp_path, signed, text, match):
    script = tmp_path / "verifier.py"
    script.write_text(text)
    info = inst.read_info(signed["dir"])
    with pytest.raises(inst.InstallError, match=match):
        inst.check_signature(signed["dir"], info, signed["pub"], script, False)


def test_the_fixed_lookup_of_ssh_keygen_says_what_to_do_where_it_is_elsewhere(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(release.shutil, "which", lambda name, path: None)
    with pytest.raises(release.ReleaseError) as refused:
        release._check_signature(b"", tmp_path / "sig", "ssh-ed25519", b"")
    assert str(refused.value) == (
        "ssh-keygen not found in /usr/bin:/bin (Debian and Ubuntu package: "
        "openssh-client). No other directory is searched: where it is installed "
        "elsewhere, link the ssh-keygen you trust into /usr/bin."
    )
    for page in (DOC, (ROOT / "RELEASING.md").read_text()):
        flat = " ".join(page.split())
        assert "lookup is fixed on purpose" in flat
        assert "`ln -s /full/path/to/ssh-keygen /usr/bin/ssh-keygen`" in flat


TOOLS = (
    "bash", "cp", "env", "find", "id", "mkdir", "python3", "rm", "sha256sum",
    "ssh-keygen", "stat", "tar", "test", "umask",
)  # fmt: skip


def planted_tools(directory, marks):
    """Programs named like every tool the documented command uses, each
    leaving a mark when run, and a file for BASH_ENV that leaves one when a
    `bash -c` reads it. Returns the environment that would make a shell find
    them: the current directory and an empty entry first on PATH."""
    for tool in TOOLS:
        (directory / tool).write_text(marking(marks / f"{tool} in {directory.name}"))
        (directory / tool).chmod(0o755)
    startup = marks.parent / "bash-env"
    mark = shlex.quote(str(marks / "BASH_ENV"))
    startup.write_text(f'[ -z "${{BASH_EXECUTION_STRING:-}}" ] || : > {mark}\n')
    return {
        "PATH": f".::{directory}:{os.environ['PATH']}",
        "BASH_ENV": str(startup),
        "ENV": str(startup),
        "TAR_OPTIONS": "--no-such-option",
    }


def test_the_unsigned_command_runs_no_tool_from_the_medium_and_reads_no_bash_env(
    tmp_path, parts, monkeypatch
):
    _, places = unsigned_kit(tmp_path, parts, monkeypatch)
    medium, marks = places["/media/offline"], tmp_path / "marks"
    marks.mkdir()
    env = planted_tools(medium, marks)
    run = follow("unsigned", places, env=env)
    assert run.returncode == 0, run.stdout + run.stderr
    assert sorted(p.name for p in marks.iterdir()) == []
    assert "KIT-OK\n" in run.stdout and "usage: ns-bos fixture dep ok" in run.stdout
    # Some shells read their rc file, not BASH_ENV, for `bash -c` when they
    # look remotely started (SSH_CLIENT set, or stdin a socket, with SHLVL
    # unset), so the control runs in a known environment.
    known = {
        k: v
        for k, v in {**os.environ, **env}.items()
        if k not in ("SSH_CLIENT", "SSH2_CLIENT")
    }
    known["SHLVL"] = "1"
    probe = subprocess.run(
        ["/bin/bash", "-c", "mkdir probe"],
        cwd=medium,
        env=known,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    assert probe.returncode == 0 and not (medium / "probe").exists(), probe.stderr
    assert sorted(p.name for p in marks.iterdir()) == [
        "BASH_ENV",
        "mkdir in medium",
    ], probe.stderr
    for kind in ("signed", "unsigned"):
        steps = documented(kind).splitlines()
        assert steps[5:9] == [
            "[[ $v =~ ^[0-9]+[.][0-9]+[.][0-9]+((a|b|rc)[0-9]+)?$ ]]",
            "[[ $medium =~ ^/[^[:cntrl:]]*$ ]]",
            "cd /",
            "umask 077",
        ]


QUOTED = 'a "medium"; touch pwned; $(touch pwned) `touch pwned` !x \\'


def test_a_quote_in_the_path_of_the_medium_is_data_and_the_install_works(
    tmp_path, parts, monkeypatch
):
    _, places = unsigned_kit(tmp_path, parts, monkeypatch)
    medium = tmp_path / QUOTED
    shutil.move(places["/media/offline"], medium)
    places["/media/offline"] = medium
    run = follow("unsigned", places, cwd=tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "usage: ns-bos fixture dep ok" in run.stdout
    assert not (tmp_path / "pwned").exists() and not Path("/pwned").exists()


@pytest.mark.parametrize(
    ("value", "version", "step"),
    [
        ("version", '9.9.9";touch pwned;"', "[[ $v =~"),
        ("version", "9.9.9$(touch pwned)", "[[ $v =~"),
        ("version", "9.9.9`touch pwned`", "[[ $v =~"),
        ("version", "9.9.9; touch pwned", "[[ $v =~"),
        ("version", "9.9.9/../../x", "[[ $v =~"),
        ("version", "9.9", "[[ $v =~"),
        ("version", "9.9.9\n", "[[ $v =~"),
        ("version", "", "[[ $v =~"),
        ("medium", "relative/medium", "[[ $medium =~"),
        ("medium", "", "[[ $medium =~"),
        ("medium", "/a\nb", "[[ $medium =~"),
        ("medium", "/a\tb", "[[ $medium =~"),
    ],
)
def test_a_version_or_a_medium_of_another_form_stops_the_command_at_once(
    tmp_path, parts, monkeypatch, value, version, step
):
    _, places = unsigned_kit(tmp_path, parts, monkeypatch)
    if value == "medium":
        places["/media/offline"], version = version, V
    run = follow("unsigned", places, cwd=tmp_path, version=version)
    assert run.returncode != 0 and run.stdout == ""
    assert f"STOP: this step failed and no later step ran: {step}" in run.stderr
    assert not places["/var/tmp/ns-bos-kit"].exists()
    assert not (tmp_path / "pwned").exists() and not Path("/pwned").exists()
    assert not places["/opt/ns-bos"].exists()


@needs_ssh
@pytest.mark.parametrize(
    "line", ["python3 -I", "--require-signature --kit", "--venv /opt", "--key /root"]
)
def test_a_space_after_a_backslash_of_the_installer_step_installs_nothing(
    tmp_path, parts, signed, line
):
    """As a rendered page can give it: the lines after the space are not
    arguments of the installer."""
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    stray = Path("/ns-bos-venv")
    was_there = stray.exists()
    try:
        run = follow("signed", places, cwd=tmp_path, broken=line)
        assert run.returncode != 0
        assert "KIT-OK\n" in run.stdout and "installed:" not in run.stdout
        assert "STOP: this step failed and no later step ran: " in run.stderr
        assert not places["/opt/ns-bos"].exists()
        assert stray.exists() == was_there
    finally:
        if stray.exists() and not was_there:
            shutil.rmtree(stray)
    steps = documented("signed").splitlines()
    first = next(
        i
        for i, x in enumerate(steps)
        if "offline_kit_install.py" in x and "python3" in x
    )
    assert [x.split()[0] for x in steps[first + 1 : first + 5]] == [
        "--require-signature", "--venv", "--key", "--release-script"
    ]  # fmt: skip
    assert "--kit" in steps[first + 1] and not steps[first + 4].endswith("\\")


@needs_ssh
@pytest.mark.parametrize(
    "line",
    ["--require-signature --kit", "--venv /opt", "--key /root", "--release-script"],
)
def test_a_deleted_line_of_the_signed_installer_step_installs_nothing(
    tmp_path, parts, signed, line
):
    written = kit.build(tmp_path / "out", signed["release"], parts["deps"])
    places = target_places(tmp_path, written[1])
    trusted_files(places, signed)
    stray = Path("/ns-bos-venv")
    was_there = stray.exists()
    try:
        run = follow("signed", places, cwd=tmp_path, deleted=line)
        assert run.returncode != 0
        assert run.stdout.endswith("KIT-OK\n")
        assert "STOP: this step failed and no later step ran: " in run.stderr
        assert not places["/opt/ns-bos"].exists()
        assert stray.exists() == was_there
    finally:
        if stray.exists() and not was_there:
            shutil.rmtree(stray)
    steps = documented("unsigned").splitlines()
    (installer,) = (x for x in steps if "install.py" in x)
    assert "--venv /opt/ns-bos" in installer and not installer.endswith("\\")


def test_the_installer_has_no_default_environment_and_no_help(
    tmp_path, parts, capsys, monkeypatch
):
    out = assemble(tmp_path, parts)
    monkeypatch.chdir(tmp_path)
    for argv in (["--kit", str(out)], ["--kit", str(out), "--venv", "x", "--help"]):
        with pytest.raises(SystemExit) as stopped:
            inst.main(argv)
        assert stopped.value.code == 2
        assert "usage: " in capsys.readouterr().err
    assert not (tmp_path / "ns-bos-venv").exists() and not (tmp_path / "x").exists()


@pytest.mark.parametrize("planted", ["a link", "a pipe"])
def test_a_link_or_a_pipe_in_place_of_the_archive_is_not_read(
    tmp_path, parts, monkeypatch, planted
):
    _, places = unsigned_kit(tmp_path, parts, monkeypatch)
    (archive,) = places["/media/offline"].iterdir()
    elsewhere = tmp_path / "the-archive-elsewhere.tar"
    shutil.move(archive, elsewhere)
    if planted == "a link":
        archive.symlink_to(elsewhere)
    else:
        os.mkfifo(archive)
    run = follow("unsigned", places, cwd=tmp_path, timeout=60)
    assert run.returncode != 0 and run.stdout == ""
    assert "no later step ran: [[ -f $src && ! -L $src ]]" in run.stderr
    assert list(places["/var/tmp/ns-bos-kit"].iterdir()) == []
    assert not places["/opt/ns-bos"].exists()


@needs_ssh
def test_a_verifier_that_exits_is_a_failed_verifier_and_status_1(tmp_path, signed):
    info = inst.read_info(signed["dir"])
    leaving = ERROR + "def verify_release(d, k, version):\n    raise SystemExit(0)\n"
    for text, match in [
        (leaving, r"verifier.py failed: SystemExit\(0\)"),
        ("raise SystemExit(0)\n", r"cannot load the verifier .*SystemExit\(0\)"),
    ]:
        script = tmp_path / "verifier.py"
        script.write_text(text)
        with pytest.raises(inst.InstallError, match=match):
            inst.check_signature(signed["dir"], info, signed["pub"], script, False)
    script.write_text(leaving)
    venv = tmp_path / "venv"
    run = run_outside(
        signed["dir"],
        venv,
        "--key",
        str(signed["pub"]),
        "--release-script",
        str(script),
    )
    assert run.returncode == 1 and run.stdout == ""
    assert "verifier.py failed: SystemExit(0)" in run.stderr
    assert "nothing was installed" in run.stderr and not venv.exists()


def test_the_ci_page_says_which_cases_need_root_and_why_they_are_skipped():
    flat = " ".join((ROOT / "CI.md").read_text().split())
    reason = as_root.kwargs["reason"]
    assert reason.startswith("needs real root")
    assert 'with the reason "needs real root"' in flat
    assert "`pytest -rs tests/test_offline_kit.py` lists them" in flat
    assert "Seven cases in `tests/test_offline_kit.py`" in flat
    assert len(SPOILED_AS_ROOT) + 1 + 1 + 2 == 7


# -- the build ----------------------------------------------------------------------


@needs_ssh
def test_the_build_of_a_signed_release_writes_the_kit_the_archive_and_its_sum(
    tmp_path, parts, signed
):
    out = tmp_path / "out"
    written = kit.build(out, signed["release"], parts["deps"])
    assert [p.name for p in written] == [
        f"ns-bos-offline-kit-{V}",
        f"ns-bos-offline-kit-{V}.tar",
        f"ns-bos-offline-kit-{V}.tar.sha256",
    ]
    digest, name = (written[2]).read_text().split()
    assert name == written[1].name
    assert digest == hashlib.sha256(written[1].read_bytes()).hexdigest()
    assert inst.read_info(written[0])["signed"] == "yes"
    with pytest.raises(kit.KitError, match="exists; remove it first"):
        kit.build(out, signed["release"], parts["deps"])
    again = kit.build(tmp_path / "out2", signed["release"], parts["deps"])
    assert again[2].read_text() == written[2].read_text()


def test_the_build_of_a_release_without_a_signature_has_no_release_files(
    tmp_path, parts
):
    rel = tmp_path / "release"
    rel.mkdir()
    shutil.copy(parts["kernel"], rel / parts["kernel"].name)
    source_tarball(rel, parts)
    release.write_checksums(rel)
    written = kit.build(tmp_path / "out", rel, parts["deps"])
    assert not (written[0] / "release").exists()
    assert inst.read_info(written[0])["signed"] == "no"


def test_a_release_whose_wheel_does_not_match_its_sums_is_refused(tmp_path, parts):
    rel = tmp_path / "release"
    rel.mkdir()
    shutil.copy(parts["kernel"], rel / parts["kernel"].name)
    (rel / "SHA256SUMS").write_text(f"{'0' * 64}  {parts['kernel'].name}\n")
    with pytest.raises(kit.KitError, match="does not match"):
        kit.build(tmp_path / "out", rel, parts["deps"])
    (rel / "SHA256SUMS").unlink()
    with pytest.raises(kit.KitError, match="SHA256SUMS is missing"):
        kit.build(tmp_path / "out", rel, parts["deps"])
    (rel / parts["kernel"].name).unlink()
    with pytest.raises(kit.KitError, match="one ns_bos wheel"):
        kit.build(tmp_path / "out", rel, parts["deps"])


def test_a_signed_release_missing_a_file_is_refused(tmp_path, parts):
    rel = tmp_path / "release"
    rel.mkdir()
    shutil.copy(parts["kernel"], rel / parts["kernel"].name)
    release.write_checksums(rel)
    (rel / "SHA256SUMS.sig").write_text("sig")
    with pytest.raises(kit.KitError, match="the release lacks ns-bos-kernel-9.9.9.tar"):
        kit.build(tmp_path / "out", rel, parts["deps"])


@needs_ssh
def test_the_build_copies_the_five_release_files_and_refuses_any_other(
    tmp_path, parts, signed
):
    rel = signed["release"]
    for name in ("notes.txt", "index.html", f"ns_bos-{V}-py3-none-any.whl.bak"):
        (rel / name).write_text("x")
        with pytest.raises(
            kit.KitError, match=f"not part of the 9.9.9 release: {name}"
        ):
            kit.build(tmp_path / "out", rel, parts["deps"])
        with pytest.raises(kit.KitError, match="not part of the 9.9.9 release"):
            assemble(tmp_path, parts, "again", rel)
        (rel / name).unlink()
    (rel / "sub").mkdir()
    with pytest.raises(kit.KitError, match="not part of the 9.9.9 release: sub"):
        kit.build(tmp_path / "out", rel, parts["deps"])
    assert not (tmp_path / "out").exists()


@needs_ssh
def test_a_release_file_that_does_not_match_its_sums_stops_the_build(
    tmp_path, parts, signed
):
    rel = signed["release"]
    for name in (f"ns-bos-kernel-{V}.spdx.json", f"ns-bos-kernel-{V}.tar.gz"):
        kept = (rel / name).read_bytes()
        (rel / name).write_bytes(kept + b" ")
        with pytest.raises(kit.KitError, match=f"{name} does not match"):
            kit.build(tmp_path / "out", rel, parts["deps"])
        (rel / name).write_bytes(kept)
    (rel / parts["kernel"].name).unlink()
    with pytest.raises(kit.KitError, match="the release lacks ns_bos-9.9.9"):
        assemble(tmp_path, parts, "kit", rel)
    (rel / "SHA256SUMS.sig").unlink()
    with pytest.raises(kit.KitError, match="the release lacks ns_bos-9.9.9"):
        assemble(tmp_path, parts, "kit", rel)


@needs_ssh
def test_the_build_checks_the_release_signature_when_given_the_key(
    tmp_path, parts, signed, capsys
):
    rel, deps = signed["release"], parts["deps"]
    _, other = ssh_key(tmp_path, "other")
    with pytest.raises(release.ReleaseError, match="not a signature of SHA256SUMS"):
        kit.build(tmp_path / "out", rel, deps, key=other)
    assert not (tmp_path / "out").exists()
    args = ["build", "--release-dir", str(rel), "--wheels-from", str(deps)]
    assert kit.main([*args, "--outdir", str(tmp_path / "o1"), "--key", str(other)]) == 1
    assert "offline-kit: SHA256SUMS.sig is not a signature" in capsys.readouterr().err
    out = tmp_path / "o2"
    assert kit.main([*args, "--outdir", str(out), "--key", str(signed["pub"])]) == 0
    shown = capsys.readouterr()
    assert shown.err == ""
    assert shown.out.splitlines() == [
        str(out / f"ns-bos-offline-kit-{V}{end}") for end in ("", ".tar", ".tar.sha256")
    ]
    assert kit.main([*args, "--outdir", str(tmp_path / "o3")]) == 0
    assert capsys.readouterr().err == (
        "offline-kit: the release signature was not checked here, no --key given; "
        "the kit carries it for the target to check\n"
    )


def test_a_key_with_nothing_to_check_stops_the_build(tmp_path, parts, capsys):
    rel = tmp_path / "release"
    rel.mkdir()
    shutil.copy(parts["kernel"], rel / parts["kernel"].name)
    source_tarball(rel, parts)
    release.write_checksums(rel)
    key = tmp_path / "key.pub"
    with pytest.raises(kit.KitError, match="--key: .* holds no SHA256SUMS.sig"):
        kit.build(tmp_path / "out", rel, parts["deps"], key=key)
    with pytest.raises(kit.KitError, match="--key checks a release"):
        kit.build(tmp_path / "out", None, parts["deps"], key=key)
    args = ["build", "--release-dir", str(rel), "--wheels-from", str(parts["deps"])]
    assert kit.main([*args, "--outdir", str(tmp_path / "out")]) == 0
    assert capsys.readouterr().err == ""


def test_the_archive_of_a_release_carries_the_time_of_the_release(
    tmp_path, parts, monkeypatch
):
    def no_git(*args):
        raise AssertionError("a release kit does not ask git")

    monkeypatch.setattr(release, "_git", no_git)
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    rel = tmp_path / "release"
    rel.mkdir()
    shutil.copy(parts["kernel"], rel / parts["kernel"].name)
    source_tarball(rel, parts, when=EPOCH + 5)
    release.write_checksums(rel)
    written = kit.build(tmp_path / "out", rel, parts["deps"])
    with tarfile.open(written[1]) as tar:
        assert {m.mtime for m in tar.getmembers()} == {EPOCH + 5}
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "12345")
    written = kit.build(tmp_path / "out2", rel, parts["deps"])
    with tarfile.open(written[1]) as tar:
        assert {m.mtime for m in tar.getmembers()} == {12345}


def test_the_build_from_the_tree_refuses_a_dirty_tree_and_builds_with_a_flag(
    tmp_path, parts, monkeypatch
):
    monkeypatch.setattr(release, "check", lambda: V)
    status = {"out": " M file"}
    monkeypatch.setattr(
        release,
        "_git",
        lambda *a: status["out"] if a[0] == "status" else str(EPOCH),
    )
    monkeypatch.setattr(kit, "LOCK", parts["lock"])

    def build_wheel(outdir, env):
        outdir.mkdir(parents=True)
        return Path(shutil.copy(parts["kernel"], outdir))

    monkeypatch.setattr(release, "build_wheel", build_wheel)
    with pytest.raises(kit.KitError, match="uncommitted changes"):
        kit.build(tmp_path / "out", None, parts["deps"])
    assert not (tmp_path / "out").exists()
    written = kit.build(tmp_path / "out", None, parts["deps"], allow_dirty=True)
    assert inst.read_info(written[0])["version"] == V
    with tarfile.open(written[1]) as tar:
        assert {m.mtime for m in tar.getmembers()} == {EPOCH}


def test_the_dependency_download_asks_pip_for_wheels_against_the_lock(
    tmp_path, monkeypatch
):
    seen = []

    def fake(command, **kwargs):
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(kit.subprocess, "run", fake)
    kit.download_wheels(Path("lock.txt"), tmp_path / "wheels")
    (command,) = seen
    assert command[:4] == [sys.executable, "-m", "pip", "download"]
    for flag in ("--require-hashes", "--no-deps", "--only-binary=:all:"):
        assert flag in command
    assert command[command.index("-r") + 1] == "lock.txt"
    assert (tmp_path / "wheels").is_dir()
    monkeypatch.setattr(
        kit.subprocess,
        "run",
        lambda c, **k: subprocess.CompletedProcess(c, 1, "", "no network"),
    )
    with pytest.raises(kit.KitError, match="pip download failed:\nno network"):
        kit.download_wheels(Path("lock.txt"), tmp_path / "wheels")


def test_the_command_line_builds_and_reports_a_failure_with_a_status(
    tmp_path, parts, capsys
):
    rel = tmp_path / "missing"
    assert (
        kit.main(["build", "--outdir", str(tmp_path / "o"), "--release-dir", str(rel)])
        == 1
    )
    assert "offline-kit:" in capsys.readouterr().err


# -- the pages ----------------------------------------------------------------------

DOC = (ROOT / "docs" / "OFFLINE_INSTALL.md").read_text()
MAKEFILE = (ROOT / "Makefile").read_text()
INSTALLER_TEXT = INSTALLER.read_text()
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def test_the_page_names_every_option_and_uses_only_options_the_tools_have():
    options = set(re.findall(r'add_argument\(\s*"(--[a-z-]+)"', INSTALLER_TEXT))
    assert options == {
        "--kit", "--venv", "--expect-version", "--key", "--release-script",
        "--key-fingerprint", "--require-signature", "--unauthenticated-kit-code",
    }  # fmt: skip
    for option in options:
        assert f"`{option}" in DOC
    signed = re.sub(r"\\\n\s*", "", documented("signed"))
    installer = next(
        x for x in signed.splitlines() if 'offline_kit_install.py" --' in x
    )
    assert set(re.findall(r" (--[a-z-]+)", installer)) == {
        "--require-signature",
        "--kit",
        "--venv",
        "--expect-version",
        "--key",
        "--release-script",
    }
    verify = next(x for x in signed.splitlines() if "release.py verify" in x)
    assert set(re.findall(r" (--[a-z-]+)", verify)) == {"--dir", "--key", "--version"}
    for kind in ("signed", "unsigned"):
        commands = re.sub(r"\\\n\s*", "", documented(kind)).splitlines()
        if kind == "unsigned":
            assert (
                'python3 -I "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v/install.py" '
                '--venv /opt/ns-bos --expect-version "$v"'
                in documented(kind).splitlines()
            )
        assert commands[:2] == ["MEDIUM='/media/offline'", "V='X.Y.Z'"]
        assert commands[-2].startswith("rm -rf /var/tmp/ns-bos-kit")
        unpacking = [x for x in commands if x.startswith("tar ")]
        assert len(unpacking) == (2 if kind == "signed" else 1)
        for step in unpacking:
            assert step.startswith(
                "tar --no-same-owner --no-same-permissions "
                "--no-xattrs --no-acls --no-selinux -x"
            )
        assert all(
            "python3 -I /" in x or 'python3 -I "/' in x
            for x in commands
            if "python3" in x
        )
        assert not [x for x in commands if x.startswith("cd ") and "$v" in x]
        assert sum("/media/offline" in x for x in commands) == 1
        assert sum("X.Y.Z" in x for x in commands) == 1
        assert sum("$medium" in x for x in commands) == 2
        assert sum("$src" in x for x in commands) == 2
        copies = [x for x in documented(kind).splitlines() if x.startswith("cp ")]
        assert len(copies) == (2 if kind == "signed" else 1)
        assert not [x for x in copies if x.endswith("\\")]
    assert 'p.add_argument("--key"' in (SCRIPTS / "offline_kit.py").read_text()
    assert '--key "$(KEY)"' in MAKEFILE and "KEY=ngari-release.pub" in DOC


def test_the_pages_claim_a_list_of_names_and_the_signed_path_only():
    flat = " ".join(DOC.split())
    for page in (
        DOC,
        (ROOT / "CHANGELOG.md").read_text(),
        (ROOT / "README.md").read_text(),
    ):
        text = " ".join(page.split())
        assert "no cloud SDK" not in text and "no connector code" not in text
    assert "`CLOUD_SDK_PREFIXES` of `scripts/offline_kit.py`" in flat
    assert (
        "A cloud SDK that is not on the list, or connector code under another "
        "name, passes them." in flat
    )
    assert "even if someone rebuilt" not in flat
    assert (
        "In a kit with no signature, or a signed kit run without `--key`, whoever "
        "can rebuild `SHA256SUMS` can rewrite `requirements.txt` and `kernel.txt` "
        "too, and pip then installs the changed wheel." in flat
    )
    assert (
        "a copy that travelled on the medium with the archive shows damage only" in flat
    )
    assert "no file of the kit runs before it is authenticated" in flat


def test_the_page_lists_every_file_of_the_kit_and_the_pip_options():
    for path in (
        "wheels/", "requirements.txt", "kernel.txt", "release/", "tools/release.py",
        "install.py", "KIT_INFO", "README.txt", "SHA256SUMS",
    ):  # fmt: skip
        assert f"| `{path}` |" in DOC
    for flag in ("--isolated", "--no-index", "--find-links", "--require-hashes"):
        assert flag in DOC and f'"{flag}"' in INSTALLER_TEXT


def test_the_make_targets_exist_and_the_end_to_end_test_runs_in_make_ci_and_the_workflow():
    pages = DOC + (ROOT / "CI.md").read_text()
    for target in ("offline-kit", "offline-kit-e2e"):
        assert f"\n{target}:" in MAKEFILE and f"`make {target}`" in pages
    ci = MAKEFILE.split("\nci: ", 1)[1].split(" ##", 1)[0].split()
    # Building the kit is a release step; the end-to-end test is a check.
    assert "offline-kit" not in ci and "offline-kit-e2e" in ci
    page = " ".join(DOC.split())
    assert "It runs in `make ci` and in the test job on Python 3.13" in page
    assert "It is not part of `make ci`" not in page
    workflow = CI_WORKFLOW.read_text()
    assert "make offline-kit-e2e PYTHON=python" in workflow
    assert "make offline-kit PYTHON" not in workflow
    assert "NGARI_OFFLINE_KIT=1 NGARI_REQUIRE_NETNS=1" in MAKEFILE


@pytest.mark.parametrize(
    "page", ["README.md", "docs/AIR_GAP.md", "RELEASING.md", "CI.md"]
)
def test_the_other_pages_point_to_the_offline_install(page):
    assert "OFFLINE_INSTALL.md" in (ROOT / page).read_text()


def test_a_checksum_file_that_is_a_link_stops_the_install(tmp_path, parts):
    out = assemble(tmp_path, parts)
    real = tmp_path / "elsewhere"
    shutil.move(out / "SHA256SUMS", real)
    (out / "SHA256SUMS").symlink_to(real)
    refuses(out, tmp_path, "SHA256SUMS is missing")


def test_a_dangling_link_is_not_a_free_path_for_the_environment(tmp_path, parts):
    out = assemble(tmp_path, parts)
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "nowhere")
    with pytest.raises(inst.InstallError, match="exists"):
        inst.install(out, link)
    assert link.is_symlink() and not (tmp_path / "nowhere").exists()


def test_the_archive_carries_no_owner_whoever_owns_the_files(
    tmp_path, parts, monkeypatch
):
    out = assemble(tmp_path, parts)
    original = tarfile.TarFile.gettarinfo

    def owned(self, *args, **kwargs):
        info = original(self, *args, **kwargs)
        info.uid = info.gid = 4242
        info.uname = info.gname = "someone"
        return info

    monkeypatch.setattr(tarfile.TarFile, "gettarinfo", owned)
    kit.write_tar(out, tmp_path / "kit.tar", EPOCH)
    with tarfile.open(tmp_path / "kit.tar") as tar:
        owners = {(m.uid, m.gid, m.uname, m.gname) for m in tar.getmembers()}
    assert owners == {(0, 0, "", "")}
