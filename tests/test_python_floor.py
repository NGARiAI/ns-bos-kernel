"""Every module under core/kernel imports on the oldest Python the kernel
supports. GitHub's matrix runs the whole suite on each Python; this test lets a
machine whose default Python is newer check the imports on the oldest one.
NGARI_PYTHON_FLOOR names that interpreter (a venv of it with the runtime lock
installed); NGARI_REQUIRE_PYTHON_FLOOR=1 turns the skip into a failure."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PYTHON_ENV = "NGARI_PYTHON_FLOOR"
REQUIRE_ENV = "NGARI_REQUIRE_PYTHON_FLOOR"
SETUP = ROOT / "core" / "kernel" / "setup.py"

# Modules that are scripts, run for their effect and not imported by anything.
SCRIPTS = {"core.kernel.setup"}
VERSION = "import sys; print(sys.version_info[0], sys.version_info[1])"
IMPORT_ALL = (
    "import importlib, json, os, pkgutil, sys, traceback\n"
    "failed = {}\n"
    "def note(name):\n"
    "    failed[name] = 'the package could not be walked'\n"
    "def refuse(name, error):\n"
    "    where = [\n"
    "        frame for frame in traceback.extract_tb(error.__traceback__)\n"
    "        if frame.filename.startswith(os.getcwd())\n"
    "    ]\n"
    "    at = ''\n"
    "    if where:\n"
    "        at = ' (' + os.path.relpath(where[-1].filename) + ':'\n"
    "        at += str(where[-1].lineno) + ')'\n"
    "    failed[name] = type(error).__name__ + ': ' + str(error) + at\n"
    "try:\n"
    "    import core.kernel as package\n"
    "    path = package.__path__\n"
    "except BaseException as error:\n"
    "    refuse('core.kernel', error)\n"
    "    path = [os.path.join(os.getcwd(), 'core', 'kernel')]\n"
    "names = [\n"
    "    found.name\n"
    "    for found in pkgutil.walk_packages(path, 'core.kernel.', onerror=note)\n"
    "    if found.name not in SCRIPTS\n"
    "]\n"
    "for name in names:\n"
    "    try:\n"
    "        importlib.import_module(name)\n"
    "    except BaseException as error:\n"
    "        refuse(name, error)\n"
    "print(json.dumps({'count': len(names), 'failed': failed}))\n"
)


def floor_version() -> tuple[int, int]:
    """The oldest Python the kernel supports, from python_requires."""
    found = re.search(
        r'python_requires\s*=\s*"\s*>=\s*(\d+)\.(\d+)"', SETUP.read_text()
    )
    assert found, "core/kernel/setup.py names no python_requires of the form >=X.Y"
    return int(found.group(1)), int(found.group(2))


def floor_python() -> str:
    """The interpreter named for the floor check, or a skip, or a failure."""
    python = os.environ.get(PYTHON_ENV)
    if python:
        return python
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(f"{PYTHON_ENV} is not set")
    pytest.skip(f"{PYTHON_ENV} names no interpreter of the oldest supported Python")


def run(python: str, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [python, *argv],
        cwd=ROOT,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def refusal(python: str) -> str | None:
    """Why python is not the floor interpreter, or None when it is."""
    out = run(python, "-c", VERSION)
    assert out.returncode == 0, out.stderr
    major, minor = (int(part) for part in out.stdout.split())
    if (major, minor) == floor_version():
        return None
    return (
        f"{PYTHON_ENV} is Python {major}.{minor}; python_requires names "
        "{}.{}".format(*floor_version())
    )


def test_the_floor_interpreter_is_the_oldest_supported_python():
    assert refusal(floor_python()) is None


def test_only_the_floor_version_is_the_floor():
    is_floor = sys.version_info[:2] == floor_version()
    assert (refusal(sys.executable) is None) == is_floor


def outcome() -> str:
    try:
        return floor_python()
    except pytest.skip.Exception:
        return "skipped"
    except pytest.fail.Exception:
        return "failed"


def test_an_unset_floor_skips_and_a_required_one_fails(monkeypatch):
    monkeypatch.delenv(PYTHON_ENV, raising=False)
    monkeypatch.delenv(REQUIRE_ENV, raising=False)
    assert outcome() == "skipped"
    monkeypatch.setenv(REQUIRE_ENV, "1")
    assert outcome() == "failed"
    monkeypatch.setenv(PYTHON_ENV, sys.executable)
    assert outcome() == sys.executable


def test_every_kernel_module_imports_on_the_oldest_supported_python():
    python = floor_python()
    out = run(python, "-c", f"SCRIPTS = {sorted(SCRIPTS)!r}\n" + IMPORT_ALL)
    assert out.returncode == 0, out.stderr
    report = json.loads(out.stdout.strip().splitlines()[-1])
    assert report["count"] > 1
    assert not report["failed"], (
        "modules that do not import on the floor:\n"
        + "\n".join(
            f"  {name}: {error}" for name, error in sorted(report["failed"].items())
        )
    )


def test_the_floor_is_read_from_the_setup_file():
    assert floor_version() <= sys.version_info[:2]
