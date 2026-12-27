"""What the console's TLS library is, and FIPS mode.

The console's `ssl` module and the kernel's `hashlib` must be one OpenSSL and
one provider, the system's. With `NGARI_FIPS=1` the console starts only when
the libssl and libcrypto this process has loaded are system libraries (not a
copy carried inside an interpreter or a wheel) and its hashlib is restricted
to a FIPS provider that still provides an approved algorithm and refuses an
unapproved one. The probe shows that the library is restricted to a provider;
it cannot show that the provider is a validated module (docs/FIPS.md).
"""

import os
import ssl
from collections.abc import Mapping

FIPS_ENV = "NGARI_FIPS"
SYSTEM_DIRS = ("/usr/lib/", "/lib/", "/usr/lib64/", "/lib64/")
LIBRARIES = ("libssl", "libcrypto")


class FipsError(Exception):
    """The console must not start. `reason` is `library` or `fips`."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def requested(environ: Mapping[str, str]) -> bool:
    return environ.get(FIPS_ENV) == "1"


def loaded_libraries(maps: str | None = None) -> dict[str, list[str]]:
    """The real paths of the libssl and libcrypto files this process has
    mapped, from /proc/self/maps (or the text given)."""
    if maps is None:
        with open("/proc/self/maps", encoding="utf-8") as handle:
            maps = handle.read()
    found: dict[str, set[str]] = {name: set() for name in LIBRARIES}
    for line in maps.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or not parts[5].startswith("/"):
            continue
        path = parts[5].removesuffix(" (deleted)")
        base = os.path.basename(path)
        for name in LIBRARIES:
            if base.startswith((name + ".", name + "-")):
                found[name].add(os.path.realpath(path))
    return {name: sorted(paths) for name, paths in found.items()}


def library_problem(libraries: Mapping[str, list[str]]) -> str | None:
    """Why the loaded libraries are not the system's, or None. Both must be
    mapped from a system directory: a TLS library inside the interpreter's
    own file, or one that is mapped from anywhere else, is a second OpenSSL."""
    for name in LIBRARIES:
        paths = libraries.get(name) or []
        if not paths:
            return f"{name} is not loaded as a library of its own"
        for path in paths:
            if not path.startswith(SYSTEM_DIRS):
                return f"{name} is loaded from outside the system directories"
    return None


def _works(call) -> bool:
    try:
        call()
    except Exception:  # noqa: BLE001 - any refusal counts as not working
        return False
    return True


def hashlib_state() -> dict:
    try:
        import _hashlib
    except ImportError:
        return {"fips_property": False, "approved_works": False,
                "unapproved_refused": False}  # fmt: skip
    mode = getattr(_hashlib, "get_fips_mode", lambda: 0)
    return {
        "fips_property": bool(_works(mode) and mode()),
        "approved_works": _works(lambda: _hashlib.new("sha256", b"")),
        # MD5 is asked for only to see that a FIPS-only library refuses it.
        # nosemgrep: approved-hashes-only
        "unapproved_refused": not _works(lambda: _hashlib.new("md5", b"")),  # nosec B303
    }


def probe(environ: Mapping[str, str]) -> dict:
    """What the library reports now: the OpenSSL version, the libraries
    mapped, whether they are the system's, the hashlib state and `ok`, which
    is true when FIPS mode is not asked for or everything holds."""
    libraries = loaded_libraries()
    state = hashlib_state()
    problem = library_problem(libraries)
    fips_ok = all(state.values())
    required = requested(environ)
    return {
        "required": required,
        "openssl": ssl.OPENSSL_VERSION,
        "libraries": libraries,
        "library_problem": problem,
        "hashlib": state,
        "ok": (problem is None and fips_ok) if required else True,
    }


def providers(report: Mapping) -> list[str]:
    """The provider names the console tells the kernel it runs under."""
    return ["fips", "base"] if report["hashlib"]["fips_property"] else ["default"]


def require(environ: Mapping[str, str]) -> dict:
    """The probe, or FipsError when FIPS mode is asked for and does not hold."""
    report = probe(environ)
    if report["required"]:
        if report["library_problem"]:
            raise FipsError("library", report["library_problem"])
        if not all(report["hashlib"].values()):
            raise FipsError(
                "fips", "the TLS library is not restricted to a FIPS provider"
            )
    return report
