#!/usr/bin/env python3
"""Install the NS-BOS kernel from an offline kit. No network is used.

    python3 offline_kit_install.py --kit DIR --venv DIR [--expect-version X.Y.Z]
        [--key ngari-release.pub --release-script release.py]
        [--key-fingerprint SHA256:...] [--require-signature]
        [--unauthenticated-kit-code]

The kit holds the kernel wheel, every locked dependency as a wheel, a
SHA256SUMS over all of it and, for a signed release, the release files and
their signature. A copy of this file is in the kit as install.py, where --kit
defaults to the kit itself. In this order, and before anything is created:

  1. SHA256SUMS must list every file of the kit and only those, and every
     file must match its line.
  2. KIT_INFO must be well formed, name the version --expect-version asks
     for, and say `signed: yes` exactly when the kit holds a signature.
  3. The kit's Python version, implementation, free-threaded flag, machine,
     system and C library family must be those of this machine, and a kit
     built with glibc needs that glibc or a newer one here.
  4. requirements.txt must hold only comments, `name==version` pins and their
     `--hash=sha256:` lines; kernel.txt must be the pin of the kit's kernel
     wheel; wheels/ must hold only that wheel and wheels the lock pins.
  5. With --key and a signature in the kit, the signature must verify with
     `verify_release` of --release-script, the kernel wheel must be the signed
     one, and the lock must be the one inside the signed source tarball.

Step 5 authenticates the kit only when this file, the verifier and the key
all come from outside the kit: every file of the kit, install.py and
tools/release.py included, is content that whoever wrote the medium chose.
So --key refuses to run from inside the kit, without --release-script, or
with a verifier or a key that is a file of the kit.
--unauthenticated-kit-code lifts that refusal, and the output then says that
the check shows damage and not a substituted kit. --key without a signature
in the kit stops the install. A kit with a signature and no --key is checked
by its checksums only, and says so.

Then it makes the directory DIR of --venv, which has no default and must not
exist, makes a virtual environment in it, installs with `pip install
--no-index --find-links wheels --require-hashes`, so pip has no index to reach
and accepts only the pinned hashes, and runs `ns-bos --help` and `python -m
core.kernel --help` from that environment. When a step after the directory is
made fails, or SIGTERM or SIGINT arrives, the directory is removed, and a
removal that fails is reported. Only the first of several signals stops the
run; the removal is not interrupted by a later one. The scratch directory the
run makes under the temporary directory, which the steps use as their own
temporary directory, is removed on every way out the same way. A signal that
arrives once the environment is whole does not undo it: the run prints its
result and ends with status 0.
A run that is killed outright (SIGKILL, loss of power) removes nothing. The
directory then holds the file INSTALL-INCOMPLETE, which is written first and
removed as the last step: remove such a directory by hand. The exit status
is 0 only when every step passed. Stdlib only. Linux.
"""

import argparse
import base64
import binascii
import contextlib
import glob
import hashlib
import importlib.util
import inspect
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import venv
from pathlib import Path

KIT = Path(__file__).resolve().parent
SUMS = "SHA256SUMS"
INFO = "KIT_INFO"
LOCK = "requirements.txt"
KERNEL_PIN = "kernel.txt"
WHEELS = "wheels"
RELEASE_DIR = "release"
SIGNATURE = f"{RELEASE_DIR}/SHA256SUMS.sig"
RELEASE_SCRIPT = "tools/release.py"
KIT_FORMAT = "1"
INFO_KEYS = (
    "kit-format", "version", "python", "implementation", "free-threaded",
    "machine", "system", "libc", "signed",
)  # fmt: skip
SAME_ON_TARGET = ("python", "implementation", "free-threaded", "machine", "system")
LOCK_IN_TARBALL = "ns-bos-kernel-{v}/core/kernel/requirements.txt"
KERNEL_WHEEL = "ns_bos-{v}-py3-none-any.whl"
_SUM_LINE = re.compile(r"([0-9a-f]{64})  (\S.*)")
_VERSION = re.compile(r"\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?")
_LIBC = re.compile(r"glibc \d+\.\d+|musl|unknown")
_PIN = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)==(?P<version>[A-Za-z0-9.!+]+)"
    r"(?: ; (?P<marker>[A-Za-z0-9_.'\"<>=!~() ]+?))?"
    r"(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})*)(?P<more> \\)?"
)
_HASH_LINE = re.compile(r"--hash=sha256:(?P<hash>[0-9a-f]{64})(?P<more> \\)?")
_WHEEL = re.compile(
    r"(?P<name>[^-]+)-(?P<version>[^-]+)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl"
)
_MAX_LOCK_BYTES = 1 << 20
CHECK_TIMEOUT = 120
# The scratch directory of a run; none is left in the temporary directory.
WORK_PREFIX = "ns-bos-kit-"
MARKER = "INSTALL-INCOMPLETE"
MARKER_TEXT = (
    "The offline installer has not finished this environment. If no install "
    "is running, it was cut off: remove this directory.\n"
)
DAMAGE_ONLY = "the checksums show damage, not a kit that someone rebuilt"


class InstallError(Exception):
    pass


class Incomplete(InstallError):
    """A step failed and the environment it left could not be removed."""


class Stopped(BaseException):
    """SIGTERM or SIGINT arrived."""

    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


def kernel_pin(version: str, wheel_sha256: str) -> str:
    """The text of kernel.txt: the kernel wheel as a hash-pinned requirement."""
    return f"ns-bos=={version} \\\n    --hash=sha256:{wheel_sha256}\n"


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def normal_name(name: str) -> str:
    """A distribution name as PEP 503 compares it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def read_sums(kit: Path) -> dict[str, str]:
    """name: sha256 for each line of the kit's SHA256SUMS, or InstallError."""
    path = kit / SUMS
    if not path.is_file() or path.is_symlink():
        raise InstallError(f"{SUMS} is missing from {kit}")
    try:
        text = path.read_bytes().decode("ascii")
    except UnicodeDecodeError:
        raise InstallError(f"{SUMS} is not ASCII text") from None
    listed: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = _SUM_LINE.fullmatch(line)
        if not match:
            raise InstallError(f"{SUMS} line {number} is not '<sha256>  <path>'")
        digest, name = match.groups()
        parts = name.split("/")
        if name.startswith("/") or any(p in ("", ".", "..") for p in parts):
            raise InstallError(f"{SUMS} line {number}: {name!r} is not a kit path")
        if name == SUMS or name in listed:
            raise InstallError(f"{SUMS} line {number}: {name} is not allowed here")
        listed[name] = digest
    if not listed:
        raise InstallError(f"{SUMS} lists nothing")
    return listed


def kit_files(kit: Path) -> set[str]:
    """Every path under the kit but SHA256SUMS. A link or a special file is
    reported as a name that SHA256SUMS can not list, so the check refuses it."""
    found = set()
    for root, dirs, files in os.walk(kit, followlinks=False):
        base = Path(root)
        for name in dirs + files:
            path = base / name
            relative = path.relative_to(kit).as_posix()
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                found.add(f"{relative} (not a plain file)")
            elif path.is_file() and relative != SUMS:
                found.add(relative)
    return found


def check_files(kit: Path) -> dict[str, str]:
    """Fail unless the kit holds exactly the files SHA256SUMS lists, each
    matching its line. Returns the listing."""
    listed = read_sums(kit)
    present = kit_files(kit)
    missing = sorted(set(listed) - present)
    extra = sorted(present - set(listed))
    if missing:
        raise InstallError(f"missing from the kit: {', '.join(missing)}")
    if extra:
        raise InstallError(f"not listed in {SUMS}: {', '.join(extra)}")
    for name in sorted(listed):
        if file_digest(kit / name) != listed[name]:
            raise InstallError(f"{name} does not match {SUMS}. Nothing was installed.")
    return listed


def read_info(kit: Path) -> dict[str, str]:
    info = {}
    try:
        text = (kit / INFO).read_bytes().decode("ascii")
    except UnicodeDecodeError:
        raise InstallError(f"{INFO} is not ASCII text") from None
    for line in text.splitlines():
        key, sep, value = line.partition(": ")
        if not sep or key in info:
            raise InstallError(f"{INFO} has a line that is not 'key: value'")
        info[key] = value
    if tuple(info) != INFO_KEYS:
        raise InstallError(f"{INFO} does not have the keys {', '.join(INFO_KEYS)}")
    if info["kit-format"] != KIT_FORMAT:
        raise InstallError(f"kit format {info['kit-format']} is not {KIT_FORMAT}")
    if not _VERSION.fullmatch(info["version"]):
        raise InstallError(f"{INFO}: {info['version']!r} is not a version")
    if not _LIBC.fullmatch(info["libc"]):
        raise InstallError(f"{INFO}: libc is 'glibc N.M', musl or unknown")
    if info["signed"] not in ("yes", "no"):
        raise InstallError(f"{INFO}: signed is yes or no")
    return info


def check_claims(kit: Path, info: dict[str, str], expect_version: str | None) -> str:
    """KIT_INFO against what the operator asked for and what the kit holds.
    Returns the message about the version."""
    version = info["version"]
    if expect_version is not None and version != expect_version:
        raise InstallError(
            f"this kit holds {version}, not the {expect_version} that "
            "--expect-version asks for"
        )
    holds = (kit / SIGNATURE).is_file()
    if (info["signed"] == "yes") != holds:
        raise InstallError(
            f"{INFO} says signed: {info['signed']} and the kit holds "
            f"{'a' if holds else 'no'} {SIGNATURE}"
        )
    if expect_version is None:
        return f"version: {version}; no --expect-version, so an older kit passes"
    return f"version: {version}, the one --expect-version asks for"


def libc() -> str:
    """'glibc N.M', 'musl', or 'unknown' when neither can be told."""
    try:
        value = os.confstr("CS_GNU_LIBC_VERSION") or ""
    except (AttributeError, ValueError, OSError):
        value = ""
    match = re.fullmatch(r"glibc (\d+\.\d+)(?:\.\d+)*", value)
    if match:
        return f"glibc {match[1]}"
    if glob.glob("/lib/ld-musl-*.so.1"):
        return "musl"
    return "unknown"


def here() -> dict[str, str]:
    """What the wheels of a kit depend on, for the running interpreter."""
    return {
        "python": f"{sys.version_info[0]}.{sys.version_info[1]}",
        "implementation": sys.implementation.name,
        "free-threaded": "yes" if sysconfig.get_config_var("Py_GIL_DISABLED") else "no",
        "machine": platform.machine(),
        "system": platform.system(),
        "libc": libc(),
    }


def _numbers(glibc: str) -> tuple[int, ...]:
    return tuple(int(n) for n in glibc.split()[1].split("."))


def check_target(info: dict[str, str]) -> list[str]:
    """The wheels in the kit were chosen for one interpreter and one platform.
    Returns the messages saying what was compared."""
    now = here()
    advice = "Build a kit on a machine like this one."
    for key in SAME_ON_TARGET:
        if info[key] != now[key]:
            raise InstallError(
                f"this kit was built for {key} {info[key]} and this machine has "
                f"{now[key]}. {advice}"
            )
    target = (
        f"target: kernel {info['version']} for {info['implementation']} "
        f"{info['python']} on {info['system']} {info['machine']}"
    )
    built, host = info["libc"], now["libc"]
    if "unknown" in (built, host):
        where = "the build machine" if built == "unknown" else "this machine"
        return [
            target,
            (
                f"libc: not compared, the C library of {where} could not be "
                "determined; a wheel built for another or a newer C library "
                "fails at the pip step"
            ),
        ]
    if built.split()[0] != host.split()[0]:
        raise InstallError(
            f"this kit was built for libc {built} and this machine has {host}. {advice}"
        )
    if built == "musl":
        return [target, "libc: musl on both machines; its version is not compared"]
    if _numbers(host) < _numbers(built):
        raise InstallError(
            f"this kit was built with {built} and this machine has the older "
            f"{host}. {advice}"
        )
    return [target, f"libc: {host} here, {built} where the kit was built"]


def read_lock(path: Path) -> list[dict]:
    """[{'name', 'version', 'sha256': set, 'marker': str or None}] for each
    pin of a hash-pinned lock. A line that is not a comment, a blank, a
    `name==version` pin or a `--hash=sha256:` line continuing one is refused,
    so the file can carry no option, no URL and no extra."""
    data = path.read_bytes()
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise InstallError(f"{path.name} is not ASCII text") from None
    if len(data) > _MAX_LOCK_BYTES:
        raise InstallError(f"{path.name} is larger than {_MAX_LOCK_BYTES} bytes")
    packages: list[dict] = []
    names: set[str] = set()
    continues = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.lstrip(" ")
        if not continues and (not line or line.startswith("#")):
            continue
        pin = None if continues else _PIN.fullmatch(line)
        more = _HASH_LINE.fullmatch(line) if continues else None
        if pin:
            if normal_name(pin["name"]) in names:
                raise InstallError(f"{path.name} pins {pin['name']} twice")
            names.add(normal_name(pin["name"]))
            packages.append(
                {
                    "name": pin["name"],
                    "version": pin["version"],
                    "sha256": set(re.findall(r"[0-9a-f]{64}", pin["hashes"])),
                    "marker": pin["marker"],
                }
            )
            continues = bool(pin["more"])
        elif more:
            packages[-1]["sha256"].add(more["hash"])
            continues = bool(more["more"])
        else:
            raise InstallError(
                f"{path.name} line {number} is not a comment, a name==version "
                "pin or a --hash=sha256: line of one"
            )
    if continues:
        raise InstallError(f"{path.name} ends inside a pin")
    if not packages:
        raise InstallError(f"{path.name} pins no package")
    for package in packages:
        if not package["sha256"]:
            raise InstallError(f"{package['name']} has no hash in {path.name}")
    return packages


def check_contents(kit: Path, listed: dict[str, str], version: str) -> None:
    """What pip is given: a lock of pins only, the pin of the kit's kernel
    wheel, and a wheels directory with nothing but that wheel and wheels the
    lock pins. pip reads any other file there as a page of links."""
    pins = {normal_name(p["name"]): p["version"] for p in read_lock(kit / LOCK)}
    kernel = KERNEL_WHEEL.format(v=version)
    if f"{WHEELS}/{kernel}" not in listed:
        raise InstallError(f"{WHEELS}/{kernel} is missing from the kit")
    for name in sorted(listed):
        if not name.startswith(f"{WHEELS}/") or name == f"{WHEELS}/{kernel}":
            continue
        match = _WHEEL.fullmatch(name[len(WHEELS) + 1 :])
        pinned = pins.get(normal_name(match["name"])) if match else None
        if pinned is None or match["version"].replace("_", "-") != pinned:
            raise InstallError(f"{name} is not a wheel that {LOCK} pins")
    pin = kernel_pin(version, listed[f"{WHEELS}/{kernel}"])
    if (kit / KERNEL_PIN).read_bytes() != pin.encode("ascii"):
        raise InstallError(f"{KERNEL_PIN} is not the pin of {WHEELS}/{kernel}")


def key_fingerprint(path: Path) -> str:
    """The SHA-256 fingerprint of an OpenSSH public key file, as ssh-keygen -l
    prints it."""
    try:
        text = Path(path).read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise InstallError(f"cannot read the public key {path}: {exc}") from None
    lines = [line for line in text.splitlines() if line.strip()]
    fields = lines[0].split() if len(lines) == 1 else []
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except (IndexError, binascii.Error):
        raise InstallError(f"{path} is not one OpenSSH public key line") from None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def _inside(kit: Path, path: Path) -> bool:
    return Path(path).resolve().is_relative_to(Path(kit).resolve())


def _load_release(path: Path):
    """The verifier as a module. No bytecode is written beside it: a file
    added to the kit would fail the next check of SHA256SUMS."""
    spec = importlib.util.spec_from_file_location("kit_release", path)
    if spec is None:
        raise InstallError(f"the verifier {path} is not a Python file")
    module = importlib.util.module_from_spec(spec)
    cache, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    except (OSError, SyntaxError, ImportError, SystemExit) as exc:
        raise InstallError(f"cannot load the verifier {path}: {exc!r}") from None
    finally:
        sys.dont_write_bytecode = cache
    return module


def _verifier(release, script: Path, *call):
    """verify_release and ReleaseError of a loaded release.py, or InstallError
    when verify_release cannot be called with a directory, a key and the
    version by name, or ReleaseError is not an exception class."""
    verify = getattr(release, "verify_release", None)
    refusal = getattr(release, "ReleaseError", None)
    try:
        inspect.signature(verify).bind(*call[:2], version=call[2])
        fits = isinstance(refusal, type) and issubclass(refusal, Exception)
    except (TypeError, ValueError):
        fits = False
    if not fits:
        raise InstallError(
            f"the verifier {script} has no verify_release that takes a version. "
            "Use the release.py of a release whose source tarball holds "
            "scripts/offline_kit_install.py."
        )
    return verify, refusal


def check_signature(
    kit: Path,
    info: dict[str, str],
    key: Path | None,
    release_script: Path | None,
    require: bool,
    fingerprint: str | None = None,
    kit_code: bool = False,
) -> list[str]:
    """Messages saying what was checked. Raises InstallError on a failure, and
    on a missing check the operator asked for."""
    has_signature = (kit / SIGNATURE).is_file()
    if not has_signature:
        if key is not None or require:
            raise InstallError(
                "this kit has no signature to check. Use a kit made from a signed "
                "release, or leave out --key and --require-signature."
            )
        return [f"signature: none in this kit; {DAMAGE_ONLY}"]
    if key is None:
        if require:
            raise InstallError("--require-signature needs --key")
        return [f"signature: present but not checked, no --key given; {DAMAGE_ONLY}"]
    if _inside(kit, key):
        raise InstallError(
            "--key names a file of the kit. The key must come from the maintainer "
            "apart from the medium that carried the kit."
        )
    found = key_fingerprint(key)
    if fingerprint is not None and found != fingerprint:
        raise InstallError(
            f"the key {key} has the fingerprint {found}, not {fingerprint}"
        )
    key_line = f"key: {key} has the fingerprint {found}"
    if fingerprint is None:
        key_line += "; compare it with the one the maintainer publishes"
    if release_script is None and not kit_code:
        raise InstallError(
            "--key needs --release-script FILE, a release.py from outside the "
            f"kit. {RELEASE_SCRIPT} in the kit is kit content that nobody "
            "authenticated."
        )
    script = Path(release_script or kit / RELEASE_SCRIPT)
    from_kit = [
        what
        for what, path in (("this installer", __file__), ("the verifier", script))
        if _inside(kit, path)
    ]
    if from_kit and not kit_code:
        raise InstallError(
            f"{' and '.join(from_kit)} would run from the kit, which nobody "
            "authenticated. Run a copy of the installer from outside the kit "
            "with --kit and give --release-script a release.py from outside it "
            "(docs/OFFLINE_INSTALL.md), or accept a check that shows damage "
            "only with --unauthenticated-kit-code."
        )
    if from_kit and require:
        raise InstallError(
            "--require-signature cannot be met by code that runs from the kit"
        )
    release = _load_release(script)
    version = info["version"]
    verify, refusal = _verifier(release, script, kit / RELEASE_DIR, key, version)
    try:
        lines = verify(kit / RELEASE_DIR, key, version=version)
    except refusal as exc:
        raise InstallError(f"signature: {exc}") from None
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - any end but a result
        raise InstallError(f"the verifier {script} failed: {exc!r}") from None
    if not isinstance(lines, list) or not all(isinstance(x, str) for x in lines):
        raise InstallError(
            f"the verifier {script} did not return its messages as a list of "
            "text, so its answer is not taken as a pass"
        )
    wheel = KERNEL_WHEEL.format(v=version)
    if file_digest(kit / WHEELS / wheel) != file_digest(kit / RELEASE_DIR / wheel):
        raise InstallError(f"{WHEELS}/{wheel} is not the wheel of the signed release")
    tarball = kit / RELEASE_DIR / f"ns-bos-kernel-{version}.tar.gz"
    try:
        with tarfile.open(tarball) as tar:
            member = tar.extractfile(LOCK_IN_TARBALL.format(v=version))
            if member is None:
                raise InstallError("the signed source tarball holds no lock")
            lock = member.read(_MAX_LOCK_BYTES + 1)
    except (tarfile.TarError, KeyError, OSError) as exc:
        raise InstallError(f"cannot read the lock from the signed tarball: {exc}")
    if lock != (kit / LOCK).read_bytes():
        raise InstallError(
            f"{LOCK} is not the dependency lock of the signed {version} release"
        )
    if from_kit:
        return [
            key_line,
            (
                f"signature: not authenticated. {' and '.join(from_kit)} ran "
                "from the kit, which nobody authenticated, so this check shows "
                "damage and not a substituted kit"
            ),
        ]
    return [
        key_line,
        *lines,
        "signature: the wheel, its pin and the dependency lock are the signed ones",
    ]


def _clean_env() -> dict[str, str]:
    drop = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP")
    return {k: v for k, v in os.environ.items() if k not in drop}


def _run(command: list[str], cwd: Path, what: str, timeout: int) -> str:
    try:
        run = subprocess.run(
            command,
            cwd=cwd,
            env={**_clean_env(), "TMPDIR": str(cwd)},
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallError(f"{what} failed: {exc}") from None
    if run.returncode != 0:
        raise InstallError(f"{what} failed:\n{run.stdout}{run.stderr}".rstrip())
    return run.stdout


def make_venv(env_dir: Path) -> None:
    try:
        venv.EnvBuilder(with_pip=True).create(env_dir)
    except subprocess.CalledProcessError as exc:
        output = exc.output or b""
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        raise InstallError(
            f"making the virtual environment failed: {exc}\n{output}".rstrip()
            + "\nIt needs the venv module with ensurepip (Debian and Ubuntu: "
            "python3-venv)."
        ) from None


def pip_install(python: Path, kit: Path, work: Path) -> None:
    command = [
        str(python), "-m", "pip", "install", "--isolated", "--no-input",
        "--disable-pip-version-check", "--quiet", "--no-index",
        "--find-links", str(kit / WHEELS), "--only-binary=:all:",
        "--require-hashes", "-r", str(kit / LOCK), "-r", str(kit / KERNEL_PIN),
    ]  # fmt: skip
    _run(command, work, "pip install from the kit", 900)


def check_install(env_dir: Path, version: str, work: Path) -> None:
    python = env_dir / "bin" / "python"
    probe = "import importlib.metadata as m; print(m.version('ns-bos'))"
    found = _run(
        [str(python), "-I", "-c", probe],
        work,
        "reading the installed version",
        CHECK_TIMEOUT,
    ).strip()
    if found != version:
        raise InstallError(f"the venv has ns-bos {found}, the kit has {version}")
    for command in (
        [str(env_dir / "bin" / "ns-bos"), "--help"],
        [str(python), "-I", "-m", "core.kernel", "--help"],
    ):
        if not _run(command, work, " ".join(command[1:]), CHECK_TIMEOUT).strip():
            raise InstallError(f"{' '.join(command[1:])} printed nothing")


@contextlib.contextmanager
def _signals_held():
    """SIGTERM and SIGINT wait until the block ends, so a step and the record
    of it are not split."""
    held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, held)


def _remove_work(work: str) -> None:
    """Remove the scratch directory work with SIGTERM and SIGINT held."""
    with _signals_held():
        try:
            shutil.rmtree(work)
        except FileNotFoundError:
            pass


@contextlib.contextmanager
def _work_directory():
    """A scratch directory for pip and the checks, removed on every way out:
    the block ending, a failure in it, or a Stopped. It is made with SIGTERM
    and SIGINT held. A stop that arrives before the removal holds them does
    not skip it: the removal is done again and the stop raised after it, and
    a stop that arrives while a removal fails is raised in place of that
    failure. A removal that fails is raised when the block ended well, and
    otherwise leaves the block's own failure to be reported."""
    work = stopped = failed = None
    ok = False
    try:
        with _signals_held():
            work = tempfile.mkdtemp(prefix=WORK_PREFIX)
        yield Path(work)
        ok = True
    finally:
        if work is not None:
            while True:
                try:
                    _remove_work(work)
                    break
                except Stopped as exc:
                    stopped = stopped or exc
                except OSError as exc:
                    failed = exc
                    break
            if stopped is not None:
                raise stopped
            if failed is not None and ok:
                raise failed


def _exists(env_dir: Path) -> str:
    if (env_dir / MARKER).is_file():
        return (
            f"{env_dir} exists and holds {MARKER}: an install is running "
            "there, or an earlier run was cut off. If no install is running, "
            "remove the directory, then run this again."
        )
    return f"{env_dir} exists. Give --venv a path that does not."


def _settle(env_dir: Path, exc: BaseException) -> None:
    """Remove the directory this run made, with SIGTERM and SIGINT held.
    A directory that is gone already is removed. Raises Incomplete when it
    cannot be removed."""
    left = None
    with _signals_held():
        try:
            shutil.rmtree(env_dir)
        except FileNotFoundError:
            pass
        except OSError as failed:
            left = failed
        if left is not None:
            why = str(exc) or type(exc).__name__
            if isinstance(exc, Stopped):
                why = f"stopped by signal {exc.signum}"
            left = Incomplete(
                f"{why}\n{env_dir} is incomplete and could not be removed: "
                f"{left}. Remove it by hand."
            )
    if left is not None:
        raise left from None


def install(
    kit: Path,
    env_dir: Path,
    key: Path | None = None,
    release_script: Path | None = None,
    require_signature: bool = False,
    expect_version: str | None = None,
    key_fingerprint: str | None = None,
    kit_code: bool = False,
    complete=None,
) -> list[str]:
    """Check the kit, then install it into a new environment at env_dir.
    Returns the messages to show. The directory this call makes is removed
    when a later step fails or a Stopped arrives, and Incomplete is raised
    when that removal fails. A process that is killed outright (SIGKILL, loss
    of power) removes nothing. The file INSTALL-INCOMPLETE is written with the
    directory, in the same hold of SIGTERM and SIGINT, and removed last, so
    the directory then holds it and is to be removed by hand; only a kill
    between the mkdir and the write leaves an empty directory, which a later
    run refuses as well. complete, when given, is called once as the last
    step, when the environment is whole and stays. A caller that turns
    signals into Stopped raises it at most once and not after complete."""
    kit = Path(kit).resolve()
    env_dir = Path(os.path.abspath(env_dir))
    listed = check_files(kit)
    messages = [f"files: {len(listed)} files match {SUMS}"]
    info = read_info(kit)
    messages.append(check_claims(kit, info, expect_version))
    messages += check_target(info)
    check_contents(kit, listed, info["version"])
    messages += check_signature(
        kit, info, key, release_script, require_signature, key_fingerprint, kit_code
    )
    if not env_dir.parent.is_dir():
        raise InstallError(f"{env_dir.parent} is not a directory")
    made = False
    try:
        try:
            with _signals_held():
                try:
                    os.mkdir(env_dir)
                except FileExistsError:
                    raise InstallError(_exists(env_dir)) from None
                made = True
                (env_dir / MARKER).write_text(MARKER_TEXT, encoding="ascii")
            with _work_directory() as work:
                make_venv(env_dir)
                pip_install(env_dir / "bin" / "python", kit, work)
                check_install(env_dir, info["version"], work)
            (env_dir / MARKER).unlink()
            if complete is not None:
                complete()
        except BaseException as exc:
            if made:
                _settle(env_dir, exc)
            raise
    except Stopped as exc:
        # It arrived while the handler above was at work, before or during
        # the removal. The removal is done again here: it does nothing when
        # the directory is gone and fails again when it could not be removed.
        if made:
            _settle(env_dir, exc)
        raise
    messages.append(f"installed: ns-bos {info['version']} in {env_dir}")
    return messages


def main(argv: list[str] | None = None) -> int:
    # No --help: an option that ends the run with status 0 could be picked up
    # from a line that follows a cut command. A wrong option prints the usage.
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], add_help=False)
    ap.add_argument("--kit", type=Path, default=KIT, help="the unpacked kit")
    ap.add_argument("--venv", type=Path, required=True, help="a path that is free")
    ap.add_argument("--expect-version", help="the version you mean to install")
    ap.add_argument("--key", type=Path, help="the release public key (.pub)")
    ap.add_argument(
        "--release-script", type=Path, help="a release.py from outside the kit"
    )
    ap.add_argument("--key-fingerprint", help="SHA256:..., which --key must have")
    ap.add_argument("--require-signature", action="store_true")
    ap.add_argument(
        "--unauthenticated-kit-code",
        action="store_true",
        help="let --key run the installer or verifier of the kit: shows damage only",
    )
    args = ap.parse_args(argv)

    settled = []  # the environment is whole, or a stop is under way

    def stop(signum, frame):
        if not settled:
            settled.append(signum)
            raise Stopped(signum)

    before = {s: signal.signal(s, stop) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        for line in install(
            args.kit,
            args.venv,
            args.key,
            args.release_script,
            args.require_signature,
            args.expect_version,
            args.key_fingerprint,
            args.unauthenticated_kit_code,
            lambda: settled.append(0),
        ):
            print(line)
    except Incomplete as exc:
        print(f"install: {exc}", file=sys.stderr)
        return 1
    except (InstallError, OSError) as exc:
        print(f"install: {exc}\nnothing was installed", file=sys.stderr)
        return 1
    except Stopped as exc:
        print(
            f"install: stopped by signal {exc.signum}\nnothing was installed",
            file=sys.stderr,
        )
        return 128 + exc.signum
    finally:
        for signum, handler in before.items():
            signal.signal(signum, handler)
    print(f"start the kernel with: {os.path.abspath(args.venv)}/bin/ns-bos")
    return 0


if __name__ == "__main__":
    sys.exit(main())
