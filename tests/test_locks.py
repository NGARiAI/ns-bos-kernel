"""The runtime lock holds every package the kernel's dependencies need on
each supported Python, so `pip install --require-hashes` with the lock
alone works there. A dependency that only an older Python pulls in is easy
to miss on a newer one; this walks the installed packages' own requirement
lists for each version, without the network. The dev lock is checked for
the Python that runs the tests, and for the form an older pip needs."""

import re
from importlib import metadata
from pathlib import Path

import pytest
from packaging.markers import Marker, default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "core" / "kernel" / "requirements.txt"
DEV_LOCK = ROOT / "core" / "kernel" / "requirements-dev.txt"
SUPPORTED = ("3.10", "3.11", "3.12", "3.13")
PIN = re.compile(
    r"^([A-Za-z0-9_.-]+)(?:\[([a-z0-9_,-]+)\])?==(\S+)(?:\s*;\s*(.+?))?\s*\\?$",
    re.MULTILINE,
)


def _pins(text: str) -> dict[str, tuple[str, Marker | None]]:
    """name -> (version, marker) for each pin whose marker, if any, could
    apply; a package pinned at one version per Python keeps the last."""
    return {
        canonicalize_name(name): (version, Marker(marker) if marker else None)
        for name, _extras, version, marker in PIN.findall(text)
    }


def _environment(python: str) -> dict[str, str]:
    """This machine's marker environment, as the given Python would see it."""
    return {
        **default_environment(),
        "python_version": python,
        "python_full_version": f"{python}.0",
        "extra": "",
    }


def _requirements(name: str) -> list[str]:
    """The requirement lines of a pinned package, read from what is
    installed. A package pinned only for another Python is not installed
    here and its lines cannot be read; the test below holds that every pin
    for this Python is."""
    try:
        return metadata.requires(name) or []
    except metadata.PackageNotFoundError:
        return []


def _unpinned(pins, python: str) -> list[str]:
    """What an install of the lock alone would still have to fetch on that
    Python: a requirement of a pinned package with no pin that applies, or
    with a pin outside the versions it accepts."""
    env = _environment(python)
    applies = {
        name: version
        for name, (version, marker) in pins.items()
        if marker is None or marker.evaluate(env)
    }
    missing = []
    for name in applies:
        for line in _requirements(name):
            need = Requirement(line)
            if need.marker is not None and not need.marker.evaluate(env):
                continue
            pinned = applies.get(canonicalize_name(need.name))
            if pinned is None or not need.specifier.contains(pinned, prereleases=True):
                missing.append(f"{name} needs {need.name}{need.specifier}")
    return missing


PINS = _pins(LOCK.read_text())


def test_the_lock_pins_what_the_kernel_asks_for():
    asked = re.findall(
        r"^([A-Za-z0-9_.-]+)==(\S+)$",
        (LOCK.with_suffix(".in")).read_text(),
        re.MULTILINE,
    )
    assert len(asked) == 3
    for name, version in asked:
        assert PINS[canonicalize_name(name)] == (version, None)


@pytest.mark.parametrize("python", SUPPORTED)
def test_the_lock_alone_installs_on_each_supported_python(python):
    assert _unpinned(PINS, python) == []


def test_the_installed_packages_are_the_locked_ones():
    # The walk above reads requirement lists from what is installed here.
    env = _environment(default_environment()["python_version"])
    for name, (version, marker) in PINS.items():
        if marker is None or marker.evaluate(env):
            assert metadata.version(name) == version, name


def test_a_package_only_an_older_python_needs_is_pinned_for_it_alone():
    version, marker = PINS["typing-extensions"]
    assert version and str(marker) == 'python_full_version < "3.11"'
    without = {name: pin for name, pin in PINS.items() if name != "typing-extensions"}
    assert _unpinned(without, "3.10") == [
        "cryptography needs typing-extensions>=4.13.2"
    ]
    assert _unpinned(without, "3.11") == []


def test_a_pin_outside_what_a_package_accepts_is_reported():
    old = {**PINS, "typing-extensions": ("4.0.0", None)}
    assert _unpinned(old, "3.10") == ["cryptography needs typing-extensions>=4.13.2"]


def test_the_supported_versions_are_the_ones_the_package_declares():
    setup = (ROOT / "core" / "kernel" / "setup.py").read_text()
    assert f'python_requires=">={SUPPORTED[0]}"' in setup
    assert "make lock" in (ROOT / "Makefile").read_text()
    assert re.search(
        r"^lock:.*\n\tuv pip compile --universal --python-version 3\.10 --generate-hashes",
        (ROOT / "Makefile").read_text(),
        re.MULTILINE,
    )


# -- the dev lock ----------------------------------------------------------------------


def _dev_pins_here() -> dict[str, tuple[str, set[str]]]:
    """name -> (version, extras in the pin's name) for the dev and runtime
    pins that apply on the Python running the tests."""
    env = _environment(default_environment()["python_version"])
    pins = {}
    for name, extras, version, marker in PIN.findall(
        LOCK.read_text() + DEV_LOCK.read_text()
    ):
        if not marker or Marker(marker).evaluate(env):
            pins[canonicalize_name(name)] = (
                version,
                set(filter(None, extras.split(","))),
            )
    return pins


def test_both_locks_together_install_on_this_python():
    pins = _dev_pins_here()
    env = _environment(default_environment()["python_version"])
    for name, (version, _extras) in pins.items():
        assert metadata.version(name) == version, name
        for line in metadata.requires(name) or []:
            need = Requirement(line)
            if need.marker is None or need.marker.evaluate(env):
                pinned = pins.get(canonicalize_name(need.name))
                assert pinned is not None, f"{name} needs {need.name}"
                assert need.specifier.contains(pinned[0], prereleases=True), line


def test_an_extra_a_tool_asks_for_is_in_the_name_of_its_pin():
    # pip older than 23.3 takes `name[extra]>=1` for unpinned beside a pin
    # of plain `name`, and refuses the install in --require-hashes mode.
    pins = _dev_pins_here()
    env = _environment(default_environment()["python_version"])
    asked = {}
    for name in pins:
        for line in metadata.requires(name) or []:
            need = Requirement(line)
            if need.extras and (need.marker is None or need.marker.evaluate(env)):
                asked.setdefault(canonicalize_name(need.name), set()).update(
                    need.extras
                )
    assert asked  # pip-audit asks for cachecontrol[filecache]
    for name, extras in asked.items():
        assert extras <= pins[name][1], f"{name} is pinned without {sorted(extras)}"
    assert "--no-strip-extras" in (ROOT / "Makefile").read_text()
