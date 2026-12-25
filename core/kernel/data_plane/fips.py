"""FIPS mode: refuse to run unless the cryptographic libraries are FIPS-only.

With `NGARI_FIPS=1` the kernel and its commands start only when both
libraries they call, Python's hashlib (the system OpenSSL) and
`cryptography` (its own OpenSSL), have the `fips=yes` default property on,
still provide an approved algorithm and refuse one that is not approved.
All three are measured, because the property alone can be on while no
algorithm loads.

The check shows that the libraries are restricted to a FIPS provider. It
cannot show that the provider is a validated module: that is the exact
version and build a CMVP certificate names (docs/FIPS.md).
"""

import ssl
from collections.abc import Mapping

from .keys import KeyProviderError
from .rng import FIPS_ENV, requested

__all__ = ["FIPS_ENV", "FipsError", "probe", "requested", "require"]


class FipsError(KeyProviderError):
    """FIPS mode is required and the libraries are not FIPS-only."""


def _works(call) -> bool:
    try:
        call()
    except Exception:  # noqa: BLE001 - any refusal counts as not working
        return False
    return True


def _hashlib_state() -> dict:
    try:
        import _hashlib
    except ImportError:
        return {"openssl": ssl.OPENSSL_VERSION, "fips_property": False,
                "approved_works": False, "unapproved_refused": False}  # fmt: skip
    mode = getattr(_hashlib, "get_fips_mode", lambda: 0)
    return {
        "openssl": ssl.OPENSSL_VERSION,
        "fips_property": bool(_works(mode) and mode()),
        "approved_works": _works(lambda: _hashlib.new("sha256", b"")),
        "unapproved_refused": not _works(lambda: _hashlib.new("md5", b"")),
    }


def _cryptography_state() -> dict:
    from cryptography.hazmat.backends.openssl.backend import backend
    from cryptography.hazmat.primitives import hashes

    return {
        "openssl": backend.openssl_version_text(),
        "fips_property": getattr(backend, "_fips_enabled", False) is True,
        "approved_works": _works(lambda: hashes.Hash(hashes.SHA256())),
        # A FIPS-only library refuses MD5; one that still provides it is not.
        # MD5 is asked for only to see that refusal, so the scanners pass it.
        # nosemgrep: approved-hashes-only
        "unapproved_refused": not _works(lambda: hashes.Hash(hashes.MD5())),  # nosec B303
    }


_CHECKS = ("fips_property", "approved_works", "unapproved_refused")


def probe(environ: Mapping[str, str]) -> dict:
    """What each library reports now, whether both are FIPS-only (`ok`) and
    whether the mode is required."""
    libraries = {"hashlib": _hashlib_state(), "cryptography": _cryptography_state()}
    ok = all(state[check] for state in libraries.values() for check in _CHECKS)
    return {"required": requested(environ), "ok": ok, **libraries}


def _why(name: str, state: dict) -> str | None:
    if not state["fips_property"]:
        return (
            f"{name} ({state['openssl']}) does not have fips=yes as a default property"
        )
    if not state["approved_works"]:
        return f"{name} ({state['openssl']}) has fips=yes on but cannot provide SHA-256"
    if not state["unapproved_refused"]:
        return f"{name} ({state['openssl']}) still provides MD5"
    return None


def require(environ: Mapping[str, str]) -> dict:
    """The probe. Raises FipsError when the mode is required and a library is
    not FIPS-only."""
    report = probe(environ)
    if report["required"] and not report["ok"]:
        reasons = [_why(n, report[n]) for n in ("hashlib", "cryptography")]
        raise FipsError(
            f"{FIPS_ENV} is set and the cryptographic libraries are not FIPS-only: "
            + "; ".join(r for r in reasons if r)
            + ". See docs/FIPS.md."
        )
    return report
