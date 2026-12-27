"""Assemble the offline install kit for the NS-BOS kernel.

    python scripts/offline_kit.py build [--outdir dist/offline-kit]
                                        [--release-dir DIR [--key FILE]]
                                        [--wheels-from DIR] [--allow-dirty]

Run on a connected build machine. The kit lets a machine with no network
install the kernel from one medium (docs/OFFLINE_INSTALL.md). It holds:

  wheels/            the kernel wheel and every locked dependency as a wheel
  requirements.txt   the hash-pinned lock, byte for byte
  kernel.txt         the kernel wheel as a hash-pinned requirement
  release/           with --release-dir and a signature there: the release
                     files and SHA256SUMS.sig, for `release.py verify`
  tools/release.py   the release verifier
  install.py         the installer (scripts/offline_kit_install.py)
  KIT_INFO, README.txt, SHA256SUMS

The kernel wheel is the reproducible build of scripts/release.py, or, with
--release-dir, the wheel of that release after a check against its
SHA256SUMS. A release directory may hold the release files, SHA256SUMS and
SHA256SUMS.sig and nothing else, and those are the files copied. --key checks
the release signature with `release.py verify` here as well; without it the
signature travels unchecked and the build says so. The dependency wheels come
from `pip download --require-hashes` against the lock, for the Python and
platform that run this script, or from --wheels-from, a directory of wheels
checked against the lock in the same way. Every wheel must match a lock
entry, and a lock entry may be absent only when its environment marker is
false for this interpreter. The build stops when the lock names a
distribution that starts with one of CLOUD_SDK_PREFIXES, compared as PEP 503
names, and when a path in the kernel wheel contains `connector`.

The kit is a directory, a tar archive of it and a .sha256 file for the
archive, all in --outdir. The same inputs give the same bytes: the archive
orders entries by name and carries one time and no owner. The time is
SOURCE_DATE_EPOCH when set; otherwise the time of the lock inside the
release's source tarball, which is the commit time of the release, or without
--release-dir the commit time of this checkout. Stdlib only.
"""

import argparse
import importlib.util
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent
LOCK = REPO_ROOT / "core" / "kernel" / "requirements.txt"
KIT_NAME = "ns-bos-offline-kit-{v}"

# A lock entry stops the build when its name, as PEP 503 compares names,
# starts with one of these. The list is a set of known cloud SDK names; a
# name that is not on it passes.
CLOUD_SDK_PREFIXES = (
    "boto", "aioboto", "s3transfer", "s3fs", "awscli", "aws-", "amazon-",
    "azure", "msal", "adal", "google-cloud", "google-api", "google-auth",
    "google-generativeai", "google-genai", "google-ai-", "googleapis",
    "gcloud", "gcsfs", "vertexai", "oci", "ibm-", "ibmcloud", "alibabacloud",
    "aliyun", "tencentcloud", "huaweicloud", "kubernetes", "openai",
    "anthropic", "cohere", "mistralai", "litellm", "groq", "replicate",
    "snowflake", "databricks", "salesforce", "simple-salesforce", "slack",
    "stripe", "twilio", "pusher", "sendgrid", "digitalocean", "linode",
    "hcloud", "pulumi",
)  # fmt: skip
# The install procedures of docs/OFFLINE_INSTALL.md, which README.txt repeats.
# /media/offline is the medium. /root/ns-bos-trusted is a place that did not
# travel on it. The operator sets MEDIUM and V on two lines of their own; the
# command takes them as arguments, so neither is ever part of its text, and
# checks both before anything else. The command is one bash, started with an
# empty environment and a fixed PATH, that stops at the first step that
# fails, says STOP and which step on stderr, and prints KIT-OK only when
# every step before the installer passed. The steps start in /. The archive
# is copied off the medium once and only the copy is read after that. tar
# gives no member its recorded owner, mode, extended attribute or ACL.
# PLAIN_KIT stops when find fails, on a link, a special file, a set-id,
# sticky, group-writable or other-writable entry, an entry of another owner
# (the unpack directory included), a file with a second hard link, and on an
# unpack directory whose mode is not 700. The archive on the medium must be
# a regular file and not a link before it is read. A step that copies or
# installs is one line or refuses when any of its lines is lost: the
# installer has no default for --venv, takes --kit beside
# --require-signature, and ends with --release-script, which --key needs.
SET_VALUES = """\
MEDIUM='/media/offline'
V='{v}'
"""
BLOCK_START = """\
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -euo pipefail -c '
trap "echo \\"STOP: this step failed and no later step ran: \\$BASH_COMMAND\\" >&2" ERR
medium=$1 v=$2
[[ $v =~ ^[0-9]+[.][0-9]+[.][0-9]+((a|b|rc)[0-9]+)?$ ]]
[[ $medium =~ ^/[^[:cntrl:]]*$ ]]
cd /
umask 077
"""
BLOCK_END = """\
' _ "$MEDIUM" "$V"
"""
TAR = """\
tar --no-same-owner --no-same-permissions --no-xattrs --no-acls --no-selinux \\
"""
PLAIN_KIT = """\
found=$(find /var/tmp/ns-bos-kit \\( ! -type f ! -type d -o -perm /7022 \\
    -o ! -user "$(id -u)" -o -type f -links +1 \\) -print)
test -z "$found"
test "$(stat -c %a /var/tmp/ns-bos-kit)" = 700
"""
SIGNED_STEPS = (
    SET_VALUES
    + BLOCK_START
    + """\
mkdir -m 700 /var/tmp/ns-bos-kit /var/tmp/ns-bos-installer
src="$medium/ns-bos-offline-kit-$v.tar"
[[ -f $src && ! -L $src ]]
cp "$src" /var/tmp/ns-bos-kit/
"""
    + TAR
    + """\
    -xf "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v.tar" -C /var/tmp/ns-bos-kit
"""
    + PLAIN_KIT
    + """\
cp -R "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v/release" /var/tmp/ns-bos-installer/release
python3 -I /root/ns-bos-trusted/release.py verify \\
    --dir /var/tmp/ns-bos-installer/release \\
    --key /root/ns-bos-trusted/ngari-release.pub --version "$v"
"""
    + TAR
    + """\
    -xzf "/var/tmp/ns-bos-installer/release/ns-bos-kernel-$v.tar.gz" \\
    -C /var/tmp/ns-bos-installer "ns-bos-kernel-$v/scripts/offline_kit_install.py"
echo KIT-OK
umask 022
python3 -I "/var/tmp/ns-bos-installer/ns-bos-kernel-$v/scripts/offline_kit_install.py" \\
    --require-signature --kit "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v" \\
    --venv /opt/ns-bos --expect-version "$v" \\
    --key /root/ns-bos-trusted/ngari-release.pub \\
    --release-script /root/ns-bos-trusted/release.py
/opt/ns-bos/bin/ns-bos --help
rm -rf /var/tmp/ns-bos-kit /var/tmp/ns-bos-installer
"""
    + BLOCK_END
)
UNSIGNED_STEPS = (
    SET_VALUES
    + BLOCK_START
    + """\
mkdir -m 700 /var/tmp/ns-bos-kit
src="$medium/ns-bos-offline-kit-$v.tar"
[[ -f $src && ! -L $src ]]
cp "$src" /var/tmp/ns-bos-kit/
cd /var/tmp/ns-bos-kit
sha256sum -c "/root/ns-bos-trusted/ns-bos-offline-kit-$v.tar.sha256"
cd /
"""
    + TAR
    + """\
    -xf "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v.tar" -C /var/tmp/ns-bos-kit
"""
    + PLAIN_KIT
    + """\
echo KIT-OK
umask 022
python3 -I "/var/tmp/ns-bos-kit/ns-bos-offline-kit-$v/install.py" --venv /opt/ns-bos --expect-version "$v"
/opt/ns-bos/bin/ns-bos --help
rm -rf /var/tmp/ns-bos-kit
"""
    + BLOCK_END
)
_MARKER_TOKEN = re.compile(
    r"\s*(?:(?P<text>'[^']*'|\"[^\"]*\")|(?P<op><=|>=|==|!=|<|>|\(|\))"
    r"|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))"
)
_VERSION_NAMES = ("python_version", "python_full_version")
_ORDER = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
}
_TEXT = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "in": lambda a, b: a in b,
    "not in": lambda a, b: a not in b,
}


class KitError(Exception):
    pass


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = _load("kit_build_release", SCRIPTS / "release.py")
kit_install = _load("kit_build_install", SCRIPTS / "offline_kit_install.py")


_norm = kit_install.normal_name


def is_cloud_sdk(name: str) -> bool:
    """Whether the PEP 503 form of the name starts with a listed prefix."""
    return _norm(name).startswith(CLOUD_SDK_PREFIXES)


def read_lock(path: Path) -> list[dict]:
    """The pins of the lock, as the installer reads them, or KitError. A
    listed cloud SDK name stops the build."""
    try:
        packages = kit_install.read_lock(path)
    except kit_install.InstallError as exc:
        raise KitError(str(exc)) from None
    for package in packages:
        if is_cloud_sdk(package["name"]):
            raise KitError(
                f"{package['name']} is on the list of cloud SDK names; a kit "
                "holds none of them"
            )
    return packages


def marker_environment() -> dict[str, str]:
    """The environment marker variables this script evaluates, for the
    interpreter that runs it."""
    return {
        "os_name": os.name,
        "sys_platform": sys.platform,
        "platform_machine": platform.machine(),
        "platform_system": platform.system(),
        "platform_python_implementation": platform.python_implementation(),
        "implementation_name": sys.implementation.name,
        "python_version": ".".join(platform.python_version_tuple()[:2]),
        "python_full_version": platform.python_version(),
    }


def _release_numbers(text: str, marker: str) -> list[int]:
    if not re.fullmatch(r"\d+(?:\.\d+)*", text):
        raise KitError(f"cannot compare the version {text!r} in the marker {marker!r}")
    return [int(n) for n in text.split(".")]


def marker_applies(marker: str, environment: dict[str, str] | None = None) -> bool:
    """Whether an environment marker of the lock is true for this interpreter.
    It reads comparisons of the variables of marker_environment with quoted
    text, joined by `and`, `or` and brackets. Anything else is a KitError, so
    a marker this cannot evaluate never excuses a missing wheel."""
    env = marker_environment() if environment is None else environment
    tokens: list[str] = []
    text, at = marker.strip(), 0
    while at < len(text):
        found = _MARKER_TOKEN.match(text, at)
        if not found:
            raise KitError(f"cannot read the marker {marker!r}")
        tokens.append(found["text"] or found["op"] or found["word"])
        at = found.end()
    tokens.reverse()

    def take() -> str:
        return tokens.pop() if tokens else ""

    def value() -> tuple[str, bool]:
        token = take()
        if token[:1] in ("'", '"'):
            return token[1:-1], False
        if token in env:
            return env[token], token in _VERSION_NAMES
        raise KitError(f"cannot evaluate {token!r} in the marker {marker!r}")

    def comparison() -> bool:
        if tokens and tokens[-1] == "(":
            take()
            inner = any_of()
            if take() != ")":
                raise KitError(f"cannot read the marker {marker!r}")
            return inner
        left, left_is_version = value()
        op = take()
        if op == "not" and tokens and tokens[-1] == "in":
            op = f"not {take()}"
        right, right_is_version = value()
        if left_is_version or right_is_version:
            a, b = _release_numbers(left, marker), _release_numbers(right, marker)
            width = max(len(a), len(b))
            a, b = a + [0] * (width - len(a)), b + [0] * (width - len(b))
            table = _ORDER
        else:
            a, b, table = left, right, _TEXT
        if op not in table:
            raise KitError(f"cannot evaluate {op!r} in the marker {marker!r}")
        return table[op](a, b)

    def all_of() -> bool:
        result = comparison()
        while tokens and tokens[-1] == "and":
            take()
            result = comparison() and result
        return result

    def any_of() -> bool:
        result = all_of()
        while tokens and tokens[-1] == "or":
            take()
            result = all_of() or result
        return result

    result = any_of()
    if tokens:
        raise KitError(f"cannot read the marker {marker!r}")
    return result


def check_wheels(wheel_dir: Path, packages: list[dict]) -> None:
    """Fail unless the directory holds one wheel for each locked package, with
    the locked version and a locked hash, and nothing else. A package may be
    absent only when its environment marker is false for this interpreter:
    pip leaves it out there."""
    by_name = {_norm(p["name"]): p for p in packages}
    seen: set[str] = set()
    problems = []
    for item in sorted(wheel_dir.iterdir()):
        match = kit_install._WHEEL.fullmatch(item.name)
        if not item.is_file() or not match:
            problems.append(f"{item.name} is not a wheel")
            continue
        name = _norm(match["name"])
        package = by_name.get(name)
        if package is None:
            problems.append(f"{item.name} is not in the lock")
        elif name in seen:
            problems.append(f"two wheels for {name}")
        elif match["version"].replace("_", "-") != package["version"]:
            problems.append(f"{item.name} is not version {package['version']}")
        elif kit_install.file_digest(item) not in package["sha256"]:
            problems.append(f"{item.name} matches none of the lock's hashes")
        else:
            seen.add(name)
    for name, package in by_name.items():
        if name in seen:
            continue
        if package["marker"] is None or marker_applies(package["marker"]):
            problems.append(f"no wheel for {package['name']}")
    if problems:
        raise KitError(
            "the dependency wheels do not match the lock: " + "; ".join(problems)
        )


def download_wheels(lock: Path, dest: Path) -> None:
    """The locked wheels for this Python and platform, from the index, with
    every hash checked by pip."""
    dest.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable, "-m", "pip", "download", "--quiet",
        "--disable-pip-version-check", "--require-hashes", "--no-deps",
        "--only-binary=:all:", "-r", str(lock), "-d", str(dest),
    ]  # fmt: skip
    run = subprocess.run(command, capture_output=True, text=True, check=False)
    if run.returncode != 0:
        raise KitError(f"pip download failed:\n{run.stdout}{run.stderr}".rstrip())


def check_kernel_wheel(wheel: Path, version: str) -> None:
    release.check_wheel(wheel, version)
    with zipfile.ZipFile(wheel) as zf:
        odd = [n for n in zf.namelist() if "connector" in n.lower()]
    if odd:
        raise KitError(f"{wheel.name} holds a path with connector in it: {odd[:3]}")


def _release_names(version: str) -> list[str]:
    """The files `release.py verify` expects in a release directory."""
    names = [name.format(v=version) for name in release.RELEASE_FILES]
    return [*names, "SHA256SUMS", release.SIGNATURE]


def _release_files(release_dir: Path, version: str, key: Path | None = None) -> bool:
    """Whether the release directory is signed. Raises when it holds a file
    that is not part of a release, when a file does not match SHA256SUMS,
    when the wheel or a file of a signed release is absent and, with key,
    when `release.py verify` refuses the signature."""
    sums = release_dir / "SHA256SUMS"
    if not sums.is_file():
        raise KitError(f"{sums} is missing")
    *files, _, signature = _release_names(version)
    extra = sorted(
        {p.name for p in release_dir.iterdir()} - {*files, sums.name, signature}
    )
    if extra:
        raise KitError(
            f"{release_dir} holds files that are not part of the {version} "
            f"release: {', '.join(extra)}"
        )
    signed = (release_dir / signature).is_file()
    listed = release._listed(sums.read_bytes())
    for name in files:
        path = release_dir / name
        if not path.is_file():
            if signed or name == files[0]:
                raise KitError(f"the release lacks {name}")
        elif listed.get(name) != release._file_digest(path):
            raise KitError(f"{name} does not match {sums}")
    if key is not None:
        if not signed:
            raise KitError(f"--key: {release_dir} holds no {signature} to check")
        release.verify_release(release_dir, key, version)
    return signed


def _release_version(release_dir: Path) -> str:
    found = sorted(release_dir.glob("ns_bos-*-py3-none-any.whl"))
    if len(found) != 1:
        raise KitError(f"{release_dir} must hold one ns_bos wheel")
    return re.fullmatch(r"ns_bos-(.+)-py3-none-any\.whl", found[0].name).group(1)


def _lock_of_release(release_dir: Path, version: str, dest: Path) -> int:
    """Write the dependency lock inside the release's source tarball to dest.
    Returns the time the tarball gives it, which `git archive` sets to the
    commit time."""
    tarball = release_dir / f"ns-bos-kernel-{version}.tar.gz"
    try:
        with tarfile.open(tarball) as tar:
            info = tar.getmember(kit_install.LOCK_IN_TARBALL.format(v=version))
            member = tar.extractfile(info)
            if member is None:
                raise KitError(f"{tarball.name} holds no lock")
            dest.write_bytes(member.read())
    except (tarfile.TarError, KeyError, OSError) as exc:
        raise KitError(f"cannot read the lock from {tarball}: {exc}") from None
    return int(info.mtime)


def readme(version: str, info: dict, signed: bool) -> str:
    steps = (SIGNED_STEPS if signed else UNSIGNED_STEPS).format(v=version)
    steps = "".join(f"    {line}\n" for line in steps.splitlines())
    if signed:
        trust = (
            "/root/ns-bos-trusted stands for a place that did not travel on this\n"
            "medium. It holds the release public key from the maintainer and a\n"
            "release.py you already trust. The archive is copied off the medium\n"
            "once and only the copy is read after that. tar gives no member its\n"
            "recorded owner or mode, and the checks after it stop on a link, a\n"
            "special file, a set-id or writable entry, another owner or a second\n"
            "hard link, none of which a kit holds.\n"
            "`release.py verify` authenticates a copy of release/, and the\n"
            "installer is taken from the source tarball of that copy and run\n"
            "from outside the kit, so no file of the kit runs before it is\n"
            "authenticated. install.py and tools/release.py in the kit are not\n"
            "used on this path.\n"
        )
    else:
        trust = (
            "This kit holds no signature. The .tar.sha256 in /root/ns-bos-trusted\n"
            "must reach the target apart from this medium: that comparison is all\n"
            "that authenticates the kit, install.py included. It is made on a\n"
            "copy of the archive, and that copy is the one unpacked. The\n"
            "checksums inside the kit show damage and not a kit that someone\n"
            "rebuilt.\n"
        )
    trust += (
        "Mount the medium yourself at a path you type and set MEDIUM to it,\n"
        "in single quotes; do not paste a path that was made from the label\n"
        "of the medium. Paste the two lines and\n"
        "the whole command into a root shell. It stops at the first step that\n"
        "fails and prints a line that starts with STOP. It prints KIT-OK\n"
        "when every step before the installer passed: without that line the\n"
        "installer did not run. After a STOP, remove the directories under\n"
        "/var/tmp with the rm command that ends the steps.\n"
    )
    return f"""NS-BOS kernel {version}: offline install kit

Built with {info["implementation"]} {info["python"]} on {info["system"]} \
{info["machine"]}, libc {info["libc"]}. It installs only on a machine with
that Python minor version and implementation, the same free-threaded setting,
machine, system and C library family, and a glibc at least as new. The
installer says so and stops when they differ.

This file and install.py are files of the kit. Until the kit is authenticated,
take the steps from a copy of docs/OFFLINE_INSTALL.md that you trust and not
from here. They are, with python3 having the venv module (Debian and Ubuntu:
python3-venv) and no network:

{steps}
{trust}
The installer checks every file against SHA256SUMS first. Then it makes the
environment, runs pip install --no-index --find-links wheels
--require-hashes, and runs `ns-bos --help` and
`python -m core.kernel --help` from it. Any failure stops it with a
non-zero status, and the environment it made is removed.

Start the kernel with /opt/ns-bos/bin/ns-bos.

The kit holds no model. Its lock names none of the cloud SDK names listed in
scripts/offline_kit.py, and no path in the kernel wheel contains `connector`.
"""


def _write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def assemble(
    kit_dir: Path,
    kernel_wheel: Path,
    wheel_dir: Path,
    lock: Path,
    release_dir: Path | None = None,
) -> None:
    """Write the kit into the new directory kit_dir."""
    packages = read_lock(lock)
    check_wheels(wheel_dir, packages)
    match = re.fullmatch(r"ns_bos-(.+)-py3-none-any\.whl", kernel_wheel.name)
    if not match:
        raise KitError(f"{kernel_wheel.name} is not an ns_bos wheel")
    version = match.group(1)
    check_kernel_wheel(kernel_wheel, version)
    signed = release_dir is not None and _release_files(release_dir, version)
    kit_dir.mkdir(parents=True)
    for wheel in sorted(wheel_dir.iterdir()):
        _write(kit_dir / "wheels" / wheel.name, wheel.read_bytes())
    _write(kit_dir / "wheels" / kernel_wheel.name, kernel_wheel.read_bytes())
    _write(kit_dir / "requirements.txt", lock.read_bytes())
    wheel_digest = kit_install.file_digest(kernel_wheel)
    _write(
        kit_dir / "kernel.txt",
        kit_install.kernel_pin(version, wheel_digest).encode("ascii"),
    )
    if signed:
        for name in _release_names(version):
            _write(kit_dir / "release" / name, (release_dir / name).read_bytes())
    _write(kit_dir / "tools" / "release.py", (SCRIPTS / "release.py").read_bytes())
    _write(
        kit_dir / "install.py",
        (SCRIPTS / "offline_kit_install.py").read_bytes(),
        0o755,
    )
    info = {
        "kit-format": kit_install.KIT_FORMAT,
        "version": version,
        **kit_install.here(),
        "signed": "yes" if signed else "no",
    }
    assert tuple(info) == kit_install.INFO_KEYS
    _write(
        kit_dir / "KIT_INFO",
        "".join(f"{k}: {v}\n" for k, v in info.items()).encode("ascii"),
    )
    _write(kit_dir / "README.txt", readme(version, info, signed).encode("utf-8"))
    lines = []
    for item in sorted(p for p in kit_dir.rglob("*") if p.is_file()):
        lines.append(
            f"{kit_install.file_digest(item)}  {item.relative_to(kit_dir).as_posix()}"
        )
    _write(kit_dir / "SHA256SUMS", ("\n".join(lines) + "\n").encode("ascii"))
    kit_install.check_files(kit_dir)


def write_tar(kit_dir: Path, tar_path: Path, epoch: int) -> str:
    """A tar of kit_dir, the same bytes for the same files. Returns its sha256."""
    top = kit_dir.name

    def normal(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = epoch
        info.mode = (
            0o755 if info.isdir() or info.name.endswith("/install.py") else 0o644
        )
        return info

    paths = sorted(kit_dir.rglob("*"), key=lambda p: p.relative_to(kit_dir).as_posix())
    with tarfile.open(tar_path, "w", format=tarfile.GNU_FORMAT) as tar:
        tar.add(kit_dir, arcname=top, recursive=False, filter=normal)
        for item in paths:
            arc = f"{top}/{item.relative_to(kit_dir).as_posix()}"
            tar.add(item, arcname=arc, recursive=False, filter=normal)
    return kit_install.file_digest(tar_path)


def build(
    outdir: Path,
    release_dir: Path | None = None,
    wheels_from: Path | None = None,
    allow_dirty: bool = False,
    key: Path | None = None,
) -> list[Path]:
    """Build the kit in outdir. Returns the paths it wrote."""
    outdir = Path(outdir)
    env = os.environ.copy()
    if release_dir is not None:
        version = _release_version(Path(release_dir))
        _release_files(Path(release_dir), version, key)
    else:
        if key is not None:
            raise KitError("--key checks a release: give --release-dir")
        version = release.check()
        if not allow_dirty and release._git("status", "--porcelain"):
            raise KitError(
                "working tree has uncommitted changes; commit or --allow-dirty"
            )
        env.setdefault("SOURCE_DATE_EPOCH", release._git("log", "-1", "--format=%ct"))
    name = KIT_NAME.format(v=version)
    targets = [outdir / name, outdir / f"{name}.tar", outdir / f"{name}.tar.sha256"]
    for target in targets:
        if target.exists():
            raise KitError(f"{target} exists; remove it first")
    outdir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ns-bos-kit-build-") as tmp:
        tmp = Path(tmp)
        if release_dir is not None:
            kernel_wheel = Path(release_dir) / f"ns_bos-{version}-py3-none-any.whl"
        else:
            kernel_wheel = release.build_wheel(tmp / "kernel", env)
        lock = LOCK
        if release_dir is not None:
            lock = tmp / "requirements.txt"
            committed = _lock_of_release(Path(release_dir), version, lock)
            env.setdefault("SOURCE_DATE_EPOCH", str(committed))
        deps = Path(wheels_from) if wheels_from else tmp / "deps"
        if not wheels_from:
            download_wheels(lock, deps)
        assemble(targets[0], kernel_wheel, deps, lock, release_dir)
    digest = write_tar(targets[0], targets[1], int(env["SOURCE_DATE_EPOCH"]))
    targets[2].write_text(f"{digest}  {targets[1].name}\n", encoding="ascii")
    return targets


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build", help="assemble the kit")
    p.add_argument("--outdir", type=Path, default=Path("dist") / "offline-kit")
    p.add_argument("--release-dir", type=Path, help="a downloaded release to use")
    p.add_argument("--key", type=Path, help="check the release signature with this key")
    p.add_argument("--wheels-from", type=Path, help="wheels to use, not pip download")
    p.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args(argv)
    try:
        written = build(
            args.outdir, args.release_dir, args.wheels_from, args.allow_dirty, args.key
        )
        for path in written:
            print(path)
        if args.key is None and (written[0] / kit_install.SIGNATURE).is_file():
            print(
                "offline-kit: the release signature was not checked here, no "
                "--key given; the kit carries it for the target to check",
                file=sys.stderr,
            )
    except (KitError, release.ReleaseError, kit_install.InstallError) as exc:
        print(f"offline-kit: {exc}", file=sys.stderr)
        return 1
    except (subprocess.CalledProcessError, OSError) as exc:
        print(f"offline-kit: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
