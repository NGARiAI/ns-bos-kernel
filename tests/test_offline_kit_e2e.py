"""The documented offline install, followed with the network cut.

The wheels are downloaded first, with the network on, into kits built by
`scripts/offline_kit.py`: one from the tree, with no signature, and one from
a release signed with a throwaway key. Then the commands of the Install
section of docs/OFFLINE_INSTALL.md run inside `unshare --net
--map-root-user`, a network namespace with no interface but loopback. The
kits are the real ones: the reproducible kernel wheel and the locked
dependency wheels. Each medium holds the archive and nothing else, and it is
removed as soon as the documented step has copied the archive off it. What the
page says comes from outside the medium is in another directory: the public
key and a release.py for the signed kit, the archive checksum for the other.

The tests check that the namespace is cut off, that both procedures install
there and the installed `ns-bos` runs, and that the installer refuses a
changed wheel there, with and without rebuilt checksums.

It needs the network to download and a machine that makes the namespace, so
it runs only with NGARI_OFFLINE_KIT=1 (`make offline-kit-e2e`). Where the
namespace is refused it skips, and NGARI_REQUIRE_NETNS=1 turns the skip into
a failure."""

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "OFFLINE_INSTALL.md").read_text()

pytestmark = pytest.mark.skipif(
    os.environ.get("NGARI_OFFLINE_KIT") != "1",
    reason="downloads the wheels: set NGARI_OFFLINE_KIT=1 (make offline-kit-e2e)",
)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


kit = _load("kit_e2e", ROOT / "scripts" / "offline_kit.py")
release = kit.release

CUT = (
    "import errno, socket, sys\n"
    "names = [l.split(':')[0].strip() for l in open('/proc/net/dev').read().splitlines()[2:]]\n"
    "assert names == ['lo'], names\n"
    "try:\n"
    "    socket.create_connection(('192.0.2.1', 9), timeout=2)\n"
    "except OSError as exc:\n"
    "    assert exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH), exc\n"
    "else:\n"
    "    sys.exit('connected')\n"
    "print('network: cut')\n"
)


@pytest.fixture(scope="module")
def namespace():
    try:
        run = subprocess.run(
            ["unshare", "--net", "--map-root-user", "true"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        works = run.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        works = False
    if not works:
        if os.environ.get("NGARI_REQUIRE_NETNS") == "1":
            pytest.fail("a network namespace is required and cannot be made")
        pytest.skip("unshare --net --map-root-user is refused here")


HEADINGS = {"signed": "### A signed kit", "unsigned": "### A kit with no signature"}
RESUM = (
    "import hashlib, pathlib\n"
    "kit = pathlib.Path('.')\n"
    "names = sorted(p.as_posix() for p in kit.rglob('*')"
    " if p.is_file() and p.as_posix() != 'SHA256SUMS')\n"
    "lines = [hashlib.sha256((kit / n).read_bytes()).hexdigest() + '  ' + n"
    " for n in names]\n"
    "(kit / 'SHA256SUMS').write_text('\\n'.join(lines) + '\\n')\n"
)


def procedure(kind: str) -> list[str]:
    """The command the page gives for this kind of kit, one step per item."""
    section = DOC.split(HEADINGS[kind], 1)[1].split("\n### ", 1)[0]
    (block,) = re.findall(r"(?:^    .+\n)+", section, re.MULTILINE)
    joined = re.sub(r" \\\n\s*", " ", textwrap.dedent(block))
    return joined.splitlines()


def follow(medium: dict, tmp: Path, after: dict | None = None) -> str:
    """The documented lines with the two values set as an operator sets them
    and the page's other example paths replaced. after maps the start of a
    documented step to a command that runs right after it; such a command
    holds no single quote."""
    places = {
        "/root/ns-bos-trusted": medium["trusted"],
        "/var/tmp/ns-bos-kit": tmp / "unpacked",
        "/var/tmp/ns-bos-installer": tmp / "installer",
        "/opt/ns-bos": tmp / "ns-bos",
    }
    steps = procedure(medium["kind"])
    assert steps[:2] == ["MEDIUM='/media/offline'", "V='X.Y.Z'"]
    assert "'" not in f"{medium['medium']}{medium['version']}"
    commands = [f"MEDIUM='{medium['medium']}'", f"V='{medium['version']}'"]
    used = set()
    for line in steps[2:]:
        assert "/media/offline" not in line and "X.Y.Z" not in line
        for example, real in places.items():
            line = line.replace(example, str(real))
        commands.append(re.sub(r"^python3 ", f"{sys.executable} ", line))
        for start, extra in (after or {}).items():
            if line.startswith(start):
                assert "'" not in extra
                commands.append(extra)
                used.add(start)
    assert used == set(after or {})
    assert commands[2].startswith("/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin ")
    assert commands[-1] == """' _ "$MEDIUM" "$V\""""
    return "\n".join(commands) + "\n"


def in_the_unpacked_kit(medium: dict, tmp: Path, command: str) -> dict:
    """Run a command in the unpacked kit, after the two documented tests."""
    kit_dir = tmp / "unpacked" / f"ns-bos-offline-kit-{medium['version']}"
    return {'test "$(stat ': f"(cd {kit_dir} && {command})"}


def carried(medium: dict, tmp: Path) -> tuple[dict, dict]:
    """A copy of the medium, and the command that removes it once the
    documented step has copied the archive off it."""
    copy = dict(medium, medium=tmp / "medium")
    shutil.copytree(medium["medium"], copy["medium"])
    return copy, {'cp "$src"': f"rm -r {copy['medium']}"}


def in_the_namespace(script: str, cwd: Path):
    """Give the script to a plain shell in the namespace, as pasting does."""
    return subprocess.run(
        ["unshare", "--net", "--map-root-user", "bash"],
        input=script,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )


def sign(release_dir: Path, tmp: Path) -> Path:
    key = tmp / "relkey"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)],
        check=True,
    )
    subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", release.NAMESPACE]
        + [str(release_dir / "SHA256SUMS")],
        check=True,
        capture_output=True,
    )
    return Path(f"{key}.pub")


@pytest.fixture(scope="module")
def media(tmp_path_factory):
    """Two media, each holding one archive: an unsigned kit, and the kit of a
    release signed with a throwaway key. Beside each, a directory of what
    reaches the target apart from the medium. Built with the network on."""
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen (openssh-client) missing")
    tmp = tmp_path_factory.mktemp("kits")
    rel = tmp / "release"
    release.build(rel, allow_dirty=True)
    pub = sign(rel, tmp)
    built = {
        "unsigned": kit.build(tmp / "built-unsigned", None, None, allow_dirty=True),
        "signed": kit.build(tmp / "built-signed", rel, None, key=pub),
    }
    out = {}
    for kind, (_, archive, checksum) in built.items():
        medium, trusted = tmp / kind / "medium", tmp / kind / "trusted"
        medium.mkdir(parents=True)
        trusted.mkdir()
        shutil.copy(archive, medium / archive.name)
        if kind == "signed":
            shutil.copy(pub, trusted / "ngari-release.pub")
            shutil.copy(ROOT / "scripts" / "release.py", trusted / "release.py")
        else:
            shutil.copy(checksum, trusted / checksum.name)
        version = archive.name[:-4].rsplit("-", 1)[1]
        out[kind] = {
            "kind": kind,
            "medium": medium,
            "trusted": trusted,
            "version": version,
        }
    return out


def test_the_network_namespace_the_install_runs_in_is_cut_off(namespace, tmp_path):
    run = subprocess.run(
        ["unshare", "--net", "--map-root-user", sys.executable, "-c", CUT],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    assert "network: cut" in run.stdout


@pytest.mark.parametrize("kind", ["unsigned", "signed"])
def test_the_documented_install_works_with_the_network_cut(
    namespace, media, tmp_path, kind
):
    version = media[kind]["version"]
    venv = tmp_path / "ns-bos"
    medium, gone = carried(media[kind], tmp_path)
    cut = f"{sys.executable} -c {shlex.quote(CUT)}\n"
    run = in_the_namespace(cut + follow(medium, tmp_path, gone), tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "network: cut" in run.stdout
    assert "KIT-OK\n" in run.stdout and "STOP" not in run.stderr
    assert f"version: {version}, the one --expect-version asks for" in run.stdout
    assert f"installed: ns-bos {version} in {venv}" in run.stdout
    assert "usage: ns-bos" in run.stdout
    if kind == "signed":
        assert run.stdout.count("signature: good, ssh-ed25519 key SHA256:") == 2
        assert "the dependency lock are the signed ones" in run.stdout
        assert "not authenticated" not in run.stdout
    else:
        assert f"ns-bos-offline-kit-{version}.tar: OK" in run.stdout
        assert "signature: none in this kit" in run.stdout
    assert (venv / "bin" / "ns-bos").exists()
    assert not medium["medium"].exists()
    assert not (tmp_path / "unpacked").exists()
    assert not (tmp_path / "installer").exists()
    assert not (venv / "INSTALL-INCOMPLETE").exists()
    assert sorted(p.name for p in media[kind]["medium"].iterdir()) == [
        f"ns-bos-offline-kit-{version}.tar"
    ]


@pytest.mark.parametrize("kind", ["unsigned", "signed"])
def test_the_installer_refuses_a_changed_wheel_with_the_network_cut(
    namespace, media, tmp_path, kind
):
    change = 'for w in wheels/cryptography-*.whl; do printf x >> "$w"; done'
    after = in_the_unpacked_kit(media[kind], tmp_path, change)
    run = in_the_namespace(follow(media[kind], tmp_path, after), tmp_path)
    assert run.returncode == 1, run.stdout + run.stderr
    assert run.stdout.endswith("KIT-OK\n")
    assert "STOP: this step failed and no later step ran: " in run.stderr
    assert "install: wheels/cryptography-" in run.stderr
    assert "does not match SHA256SUMS" in run.stderr
    assert "nothing was installed" in run.stderr
    assert not (tmp_path / "ns-bos").exists()


def test_a_signed_kit_with_a_changed_wheel_and_rebuilt_sums_is_refused_by_pip(
    namespace, media, tmp_path
):
    resum = tmp_path / "resum.py"
    resum.write_text(RESUM)
    change = (
        'for w in wheels/cryptography-*.whl; do printf x >> "$w"; done; '
        f"{sys.executable} -I {resum}"
    )
    after = in_the_unpacked_kit(media["signed"], tmp_path, change)
    run = in_the_namespace(follow(media["signed"], tmp_path, after), tmp_path)
    assert run.returncode == 1, run.stdout + run.stderr
    assert "install: pip install from the kit failed" in run.stderr
    assert "DO NOT MATCH THE HASHES" in run.stderr
    assert "nothing was installed" in run.stderr
    assert not (tmp_path / "ns-bos").exists()


def test_a_changed_unsigned_archive_fails_the_checksum_from_outside_the_medium(
    namespace, media, tmp_path
):
    copy = dict(media["unsigned"], medium=tmp_path / "medium")
    shutil.copytree(media["unsigned"]["medium"], copy["medium"])
    (archive,) = copy["medium"].iterdir()
    archive.write_bytes(archive.read_bytes() + b"\0" * 512)
    run = in_the_namespace(follow(copy, tmp_path), tmp_path)
    assert run.returncode != 0
    assert f"{archive.name}: FAILED" in run.stdout
    assert "KIT-OK" not in run.stdout
    assert "STOP: this step failed and no later step ran: sha256sum -c" in run.stderr
    assert [p.name for p in (tmp_path / "unpacked").iterdir()] == [archive.name]
    assert not (tmp_path / "ns-bos").exists()
