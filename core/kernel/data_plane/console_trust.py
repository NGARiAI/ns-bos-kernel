"""Console trust material: the CA bundle, offline CRL import, the check of a
client certificate, the verification caches and the clock floor
(docs/CONSOLE_TRUST.md).

Every certificate path and CRL signature is checked by the system `openssl`
program, run by `Openssl` with an absolute, root-owned path, an environment
holding only the kernel's OPENSSL_CONF, a fixed argument list and no shell. It
is asked for the FIPS provider (`-provider fips -provider base -propquery
fips=yes`), a security level of 2, and no CA source other than the bundle. Its
output is read strictly: anything that is not exactly the success line, a
timeout, a failure to run and an unreadable store all refuse.

The bundle file (console/trust/ca-bundle.pem) may hold more certificates than
are trusted: only those whose SHA-256 is in the `cas` setting of the version in
force count, so a certificate placed in the file admits nothing by itself.
"""

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization

from . import console_settings as cs
from . import node_id, pinning, rng
from .agent_manifest import canonical
from .keys import _sync_directory, _write_synced, make_private_dir
from .operator_auth import (
    CardAuthenticator,
    idle_days,
    idle_problem,
    key_problem,
    load_identities,
    load_pinned,
)

OPENSSL_ENV = "NGARI_OPENSSL"
DEFAULT_OPENSSL = "/usr/bin/openssl"
CONF_ENV = "OPENSSL_CONF"
DEFAULT_CONF = "/etc/ns-bos/kernel-openssl.cnf"
FIPS_ARGS = ("-provider", "fips", "-provider", "base", "-propquery", "fips=yes")
# Only the bundle is a source of trust: the program's own default stores are off.
STORE_ARGS = ("-no-CApath", "-no-CAstore")
VERIFY_SECURITY_LEVEL = "2"
RUN_TIMEOUT = 20.0
MAX_OUTPUT = 1 << 20

TRUST_DIR = "trust"
BUNDLE_FILE = "ca-bundle.pem"
CRL_DIR = "crls"
CRL_LOCK = ".lock"
MAX_CRL_BYTES = 32 * 1024 * 1024
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_CHAIN = 6
STRONG_DIGESTS = ("sha256", "sha384", "sha512")
VERIFY_TTL = 60.0
CLOCK_SLACK = 300.0
JUMP_SECONDS = 86400.0
MAX_JUMPS = 4096

_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_VERIFY_ERROR = re.compile(r"error (\d+) at (\d+) depth lookup: ([^\n]*)")

# The verifier's error numbers that decide a refusal, most serious first.
_REASONS = (
    ("revoked", {23}),
    ("weak key", {66, 67, 68}),
    ("certificate dates", {9, 10}),
    ("revocation stale", {11, 12}),
    ("revocation missing", {3}),
)


class TrustError(Exception):
    """A check that cannot be made or a file that is not acceptable. reason is
    one of the short phrases a refusal carries; the message names no content of
    a certificate or a CRL."""

    def __init__(self, message: str, reason: str = "chain"):
        super().__init__(message)
        self.reason = reason


# -- the openssl driver ---------------------------------------------------------


def _owned_and_closed(info: os.stat_result, uid: int, sticky_ok: bool = False) -> bool:
    """Whether a file or directory belongs to uid (or root) and cannot be
    written by group or others; a sticky directory of root's passes when
    sticky_ok."""
    if info.st_uid not in (uid, 0):
        return False
    if not info.st_mode & 0o022:
        return True
    return sticky_ok and info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)


def _trusted_file(path: str, uid: int, what: str) -> str:
    """The real path of path, which must be absolute and a regular file owned
    by uid that neither group nor others can write, under directories that are
    each owned by uid or root and closed to group and others (a sticky
    directory of root's, such as /tmp, passes)."""
    if not isinstance(path, str) or not os.path.isabs(path):
        raise TrustError(f"{what} is not an absolute path", "chain")
    real = os.path.realpath(path)
    try:
        info = os.stat(real)
        ancestors = [os.stat(d) for d in _ancestors(real)]
    except OSError:
        raise TrustError(f"{what} cannot be read", "chain") from None
    if not stat.S_ISREG(info.st_mode):
        raise TrustError(f"{what} is not a regular file", "chain")
    if info.st_uid != uid or info.st_mode & 0o022:
        raise TrustError(
            f"{what} is not owned by the trusted user or is writable by others",
            "chain",
        )
    if not all(_owned_and_closed(a, uid, sticky_ok=True) for a in ancestors):
        raise TrustError(
            f"a directory above {what} is not owned by the trusted user or "
            "is writable by others",
            "chain",
        )
    return real


def _ancestors(real: str) -> list[str]:
    found, current = [], os.path.dirname(real)
    while True:
        found.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            return found
        current = parent


_DIRECTIVE = re.compile(
    r"^\s*(?:(\.include)(?:\s*=\s*|\s+)|(module|dynamic_path)\s*=\s*)(.*?)\s*$"
)
MAX_INCLUDE_DEPTH = 8


def _without_comment(line: str) -> str:
    quote = None
    for index, char in enumerate(line):
        if quote:
            quote = None if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:index]
    return line


def _conf_dependencies(text: str) -> list[tuple[str, str]]:
    """The (kind, path) of each file a configuration names with .include or a
    provider's module. A form this cannot read to the end (a line continued
    with a backslash, a variable in a path, a relative path, a directory
    include) raises TrustError."""
    found = []
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            raise TrustError(
                "the openssl configuration uses line continuation", "chain"
            )
        match = _DIRECTIVE.match(_without_comment(raw))
        if not match:
            continue
        kind, value = (match.group(1) or match.group(2)), match.group(3)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not value or "$" in value or not os.path.isabs(value) or value.endswith("/"):
            raise TrustError(
                "the openssl configuration names a file in a form that is not checked",
                "chain",
            )
        found.append((kind, value))
    return found


def _check_configuration(path: str, uid: int, depth: int = 0) -> tuple[bool, bool]:
    """Check the configuration and every file it names, through nested
    includes. Returns whether any module is named and whether the text
    mentions the FIPS provider."""
    if depth > MAX_INCLUDE_DEPTH:
        raise TrustError("the openssl configuration includes too deeply", "chain")
    what = (
        "the openssl configuration" if depth == 0 else "a file the configuration names"
    )
    real = _trusted_file(path, uid, what)
    try:
        text = Path(real).read_text(errors="replace")
    except OSError:
        raise TrustError("the openssl configuration cannot be read", "chain") from None
    module, fips = False, bool(re.search(r"\bfips\b", text))
    for kind, name in _conf_dependencies(text):
        if kind in ("module", "dynamic_path"):
            module = module or kind == "module"
            _trusted_file(name, uid, "a file the configuration names")
            continue
        if os.path.isdir(name):
            raise TrustError("the openssl configuration includes a directory", "chain")
        inner_module, inner_fips = _check_configuration(name, uid, depth + 1)
        module, fips = module or inner_module, fips or inner_fips
    return module, fips


@dataclass(frozen=True)
class Result:
    code: int
    out: str
    err: str


class Openssl:
    """Runs `openssl SUBCOMMAND ...` with the provider arguments after the
    subcommand. The program and the configuration are checked each time one is
    run. The environment is built here: nothing is inherited."""

    def __init__(
        self,
        environ: Mapping[str, str] | None = None,
        *,
        providers: tuple[str, ...] = FIPS_ARGS,
        trusted_uid: int = 0,
        timeout: float = RUN_TIMEOUT,
    ):
        source = os.environ if environ is None else environ
        self._program = source.get(OPENSSL_ENV) or DEFAULT_OPENSSL
        self._conf = source.get(CONF_ENV) or DEFAULT_CONF
        self._providers = tuple(providers)
        self._uid = trusted_uid
        self._timeout = timeout
        self._module_dir: str | None = None

    def argv(self, subcommand: str, *args: str) -> list[str]:
        program = _trusted_file(self._program, self._uid, "the openssl program")
        return [program, subcommand, *self._providers, *args]

    def _check_default_module(self, program: str) -> None:
        """A configuration that names the FIPS provider and no module loads it
        from the program's own module directory, which is checked too. The
        directory is read with an empty configuration, so that asking loads
        nothing, and kept."""
        if self._module_dir is None:
            self._module_dir = self._read_module_dir(program)
        _trusted_file(
            os.path.join(self._module_dir, "fips.so"), self._uid, "the FIPS module"
        )

    def _read_module_dir(self, program: str) -> str:
        proc = found = None
        try:
            proc = subprocess.run(  # nosec B603
                [program, "version", "-m"],
                env={CONF_ENV: os.devnull},
                cwd="/",
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
            found = re.search(
                r'MODULESDIR: "([^"]+)"', proc.stdout.decode("utf-8", "replace")
            )
        except (OSError, subprocess.TimeoutExpired):
            found = None
        if proc is None or proc.returncode != 0 or not found:
            raise TrustError("the openssl module directory cannot be read", "chain")
        return found.group(1)

    def run(self, subcommand: str, *args: str) -> Result:
        argv = self.argv(subcommand, *args)
        module, fips = _check_configuration(self._conf, self._uid)
        conf = os.path.realpath(self._conf)
        if fips and not module:
            self._check_default_module(argv[0])
        try:
            proc = subprocess.run(  # nosec B603
                argv,
                env={CONF_ENV: conf},
                cwd="/",
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise TrustError("openssl did not finish in time", "chain") from None
        except OSError:
            raise TrustError("openssl could not be run", "chain") from None
        if len(proc.stdout) > MAX_OUTPUT or len(proc.stderr) > MAX_OUTPUT:
            raise TrustError("openssl wrote more than is read", "chain")
        return Result(
            proc.returncode,
            proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"),
        )


def verify_reason(result: Result, name: str) -> str | None:
    """None when the verifier printed exactly the success line for name; else
    the refusal reason its error numbers give, `chain` when none is known."""
    if (
        result.code == 0
        and result.out.splitlines() == [f"{name}: OK"]
        and "error" not in result.err
    ):
        return None
    numbers = {int(n) for n, _, _ in _VERIFY_ERROR.findall(result.out + result.err)}
    for reason, codes in _REASONS:
        if numbers & codes:
            return reason
    return "chain"


# -- certificates and CRLs ------------------------------------------------------


def sha256_of(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def not_after(cert: x509.Certificate) -> datetime:
    return _utc(getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Crl:
    """What the kernel reads of a held CRL."""

    crl: x509.CertificateRevocationList
    der: bytes
    number: int | None
    delta: bool
    this_update: datetime
    next_update: datetime | None
    scoped: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    def revoked(self, serial: int) -> bool:
        return self.crl.get_revoked_certificate_by_serial_number(serial) is not None

    def count(self) -> int:
        return len(self.crl)


def parse_crl(data: bytes) -> Crl:
    """A CRL from DER or PEM bytes, or TrustError `not a CRL`."""
    try:
        if b"-----BEGIN" in data:
            crl = x509.load_pem_x509_crl(data)
        else:
            crl = x509.load_der_x509_crl(data)
        der = crl.public_bytes(serialization.Encoding.DER)
        this = _utc(getattr(crl, "last_update_utc", None) or crl.last_update)
        nxt = getattr(crl, "next_update_utc", None) or crl.next_update
        try:
            number = crl.extensions.get_extension_for_class(
                x509.CRLNumber
            ).value.crl_number
        except x509.ExtensionNotFound:
            number = None
        try:
            crl.extensions.get_extension_for_class(x509.DeltaCRLIndicator)
            delta = True
        except x509.ExtensionNotFound:
            delta = False
        try:
            crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint)
            scoped = True
        except x509.ExtensionNotFound:
            scoped = False
    except (ValueError, TypeError):
        raise TrustError("the file is not a CRL", "not a CRL") from None
    return Crl(crl, der, number, delta, this, _utc(nxt) if nxt else None, scoped)


def parse_bundle(data: bytes) -> list[x509.Certificate]:
    """The certificates in a PEM bundle; ValueError when it holds none."""
    certs = x509.load_pem_x509_certificates(data)
    if not certs:
        raise ValueError("no certificate")
    return certs


def fresh(crl: Crl, now: datetime, max_age_hours: int) -> bool:
    """Whether now is inside the CRL's own dates and no more than the age
    limit after thisUpdate."""
    if crl.next_update is None or not crl.this_update <= now < crl.next_update:
        return False
    return now <= crl.this_update + timedelta(hours=max_age_hours)


def _issued_by(cert: x509.Certificate, ca: x509.Certificate) -> bool:
    """Whether ca is a candidate issuer of cert: the names match and the
    signature does not show otherwise. A signature this library cannot check
    leaves the decision to the verifier, which refuses what it should."""
    if cert.issuer != ca.subject:
        return False
    try:
        cert.verify_directly_issued_by(ca)
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 - not decidable here: the key identifiers decide
        return _key_ids_match(cert, ca)
    return True


def _key_ids_match(cert: x509.Certificate, ca: x509.Certificate) -> bool:
    """Whether the certificate's authority key identifier is the CA's subject
    key identifier; False when either is missing."""
    try:
        aki = cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
        ski = ca.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
    except x509.ExtensionNotFound:
        return False
    return aki is not None and aki == ski


def build_chain(
    leaf: x509.Certificate, cas: Mapping[str, x509.Certificate]
) -> list[tuple[str, x509.Certificate]] | None:
    """The CAs from the leaf's issuer up to a self-issued root, each with its
    SHA-256, or None when the bundle does not reach one."""
    chain: list[tuple[str, x509.Certificate]] = []
    current = leaf
    for _ in range(MAX_CHAIN):
        found = next(
            ((s, c) for s, c in cas.items() if _issued_by(current, c)),
            None,
        )
        if found is None:
            return None
        chain.append(found)
        if found[1].issuer == found[1].subject:
            return chain
        current = found[1]
    return None


# -- the files ------------------------------------------------------------------


def trust_dir(store: Path) -> Path:
    return cs.console_dir(store) / TRUST_DIR


def bundle_path(store: Path) -> Path:
    return trust_dir(store) / BUNDLE_FILE


def crl_dir(store: Path) -> Path:
    return trust_dir(store) / CRL_DIR


def crl_path(store: Path, issuer: str) -> Path:
    return crl_dir(store) / f"{issuer}.crl"


def read_bundle(store: Path) -> dict[str, x509.Certificate]:
    """Every certificate in the bundle file by SHA-256, empty when there is no
    file; TrustError when the file does not read."""
    try:
        data = cs.read_regular(bundle_path(store), MAX_BUNDLE_BYTES)
    except FileNotFoundError:
        return {}
    except OSError:
        raise TrustError("the CA bundle cannot be read", "chain") from None
    try:
        return {sha256_of(c): c for c in parse_bundle(data)}
    except ValueError:
        raise TrustError("the CA bundle holds no certificate", "chain") from None


def stage_cas(store: Path, data: bytes) -> list[str]:
    """Add the certificates in data (PEM) to the bundle file. They admit nothing
    until a signed change names their SHA-256. Returns the SHA-256 of each."""
    try:
        new = parse_bundle(data)
    except ValueError:
        raise TrustError("the file holds no PEM certificate", "chain") from None
    for cert in new:
        try:
            constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        except x509.ExtensionNotFound:
            constraints = None
        if constraints is None or not constraints.value.ca:
            raise TrustError("a certificate in the file is not a CA", "chain")
    make_private_dir(trust_dir(store))
    with _locked(trust_dir(store)):
        held = read_bundle(store)
        for cert in new:
            held.setdefault(sha256_of(cert), cert)
        out = b"".join(_pem(c) for c in held.values())
        cs.write_atomic(bundle_path(store), out)
    return [sha256_of(c) for c in new]


@contextlib.contextmanager
def _locked(directory: Path):
    fd = os.open(directory / CRL_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def held_crls(store: Path) -> dict[str, Crl]:
    """The CRLs held, by the SHA-256 of the issuing CA named in the file. A
    file that does not parse is left out."""
    found: dict[str, Crl] = {}
    try:
        names = os.listdir(crl_dir(store))
    except OSError:
        return found
    for name in sorted(names):
        issuer = name[:-4]
        if not name.endswith(".crl") or not _HEX64.fullmatch(issuer):
            continue
        try:
            found[issuer] = parse_crl(
                cs.read_regular(crl_dir(store) / name, MAX_CRL_BYTES)
            )
        except (OSError, TrustError):
            continue
    return found


def settings_in_force(store: Path, mac_key=None) -> dict:
    """The effective settings of the version in force."""
    try:
        return cs.effective(cs.in_force(store, mac_key).settings)
    except cs.SettingsError:
        raise TrustError("the settings in force do not read", "chain") from None


def enabled_cas(store: Path, settings: Mapping) -> dict[str, x509.Certificate]:
    """The bundle's certificates that the `cas` setting names."""
    wanted = set(settings["cas"])
    return {s: c for s, c in read_bundle(store).items() if s in wanted}


# -- reset tokens ---------------------------------------------------------------


def reset_token(store: Path, issuer: str, mac_key=None) -> str | None:
    """The id of the change whose version put issuer into `crl_reset` and left
    it there up to the version in force; None when the version in force does
    not hold it."""
    state = cs.scan(store, mac_key)
    number = state.expected
    token = None
    for _ in range(len(cs.version_numbers(store)) + 1):
        if number == 0:
            return token
        try:
            record, _sha = cs.read_version_file(store, number)
            settings = record["settings"]["console"]["trust"]["crl_reset"]
        except (cs.SettingsError, KeyError, TypeError):
            return token if token and number != state.expected else None
        if issuer not in settings:
            return token
        token = record.get("change")
        number = record.get("from_version")
        if type(number) is not int:
            return token
    return None


def reset_pending(store: Path, issuer: str, mac_key=None) -> str | None:
    """The change id of a reset for issuer that no import has used yet."""
    try:
        token = reset_token(store, issuer, mac_key)
    except (cs.SettingsError, OSError):
        raise TrustError("the settings in force do not read", "chain") from None
    if token is None:
        return None
    for entry in cs.audit_entries(store, mac_key):
        if (
            entry["action"] == "console_crl_imported"
            and entry["resource"] == issuer
            and entry["details"].get("reset_change") == token
        ):
            return None
    return token


# -- import ---------------------------------------------------------------------


@dataclass(frozen=True)
class Imported:
    issuer: str
    number: int
    this_update: str
    next_update: str
    sha256: str
    revoked: int
    reset_change: str | None


def _check_signature(openssl: Openssl, crl: Crl, ca: x509.Certificate) -> bool:
    with tempfile.TemporaryDirectory(prefix="nsbos-crl-") as tmp:
        root = Path(tmp)
        (root / "crl.der").write_bytes(crl.der)
        (root / "ca.pem").write_bytes(_pem(ca))
        result = openssl.run(
            "crl", "-inform", "DER", "-in", str(root / "crl.der"),
            "-CAfile", str(root / "ca.pem"), *STORE_ARGS, "-noout",
        )  # fmt: skip
    return result.code == 0 and "verify OK" in result.err and "error" not in result.err


def _history(
    store: Path, issuer: str, cas: Mapping[str, x509.Certificate]
) -> Crl | None:
    """The held CRL with the highest number among every held CRL with the
    CA's issuer name and key, whichever certificate of the CA it was imported
    for and whether or not that certificate is still trusted, so a renewed or
    removed certificate does not start the rollback history again."""
    mine = cas[issuer]
    try:
        key_id = mine.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
    except x509.ExtensionNotFound:
        key_id = None
    best = None
    for crl in held_crls(store).values():
        if crl.crl.issuer != mine.subject:
            continue
        try:
            theirs = crl.crl.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value.key_identifier
        except x509.ExtensionNotFound:
            theirs = None
        if key_id is not None and theirs is not None and key_id != theirs:
            continue
        if best is None or (crl.number or -1) > (best.number or -1):
            best = crl
    return best


def check_crl(
    store: Path,
    data: bytes,
    now: datetime,
    openssl: Openssl,
    mac_key=None,
) -> tuple[Crl, str, str | None]:
    """The CRL in data, the SHA-256 of its issuing CA and the id of the reset it
    uses, or TrustError whose reason is one of `not a CRL`, `delta`,
    `no number`, `signature`, `expired`, `not yet valid`, `no next update`,
    `older`. The CRL's signature is checked by the driver against each CA in
    the bundle that is trusted and has the CRL's issuer name."""
    crl = parse_crl(data)
    if crl.delta:
        raise TrustError("a delta CRL is not accepted", "delta")
    if crl.number is None:
        raise TrustError("the CRL has no CRL Number extension", "no number")
    if crl.next_update is None:
        raise TrustError("the CRL has no next update", "no next update")
    if crl.scoped:
        raise TrustError(
            "a CRL scoped by a distribution point is not accepted", "scoped"
        )
    digest = crl.crl.signature_hash_algorithm
    if digest is None or digest.name not in STRONG_DIGESTS:
        raise TrustError(
            "the CRL is not signed with SHA-256, SHA-384 or SHA-512", "weak digest"
        )
    settings = settings_in_force(store, mac_key)
    cas = enabled_cas(store, settings)
    candidates = [(s, c) for s, c in cas.items() if c.subject == crl.crl.issuer]
    issuer = next((s for s, c in candidates if _check_signature(openssl, crl, c)), None)
    if issuer is None:
        raise TrustError("no CA in the bundle signed the CRL", "signature")
    if now >= crl.next_update:
        raise TrustError("the CRL is past its next update", "expired")
    if crl.this_update > now:
        raise TrustError("the CRL is not valid yet", "not yet valid")
    reset = reset_pending(store, issuer, mac_key)
    if reset is None:
        held = _history(store, issuer, cas)
        if (
            held is not None
            and held.der != crl.der
            and (
                held.number is None
                or crl.number <= held.number
                or crl.this_update < held.this_update
            )
        ):
            raise TrustError("the CRL is older than the one held", "older")
    return crl, issuer, reset


def import_crl(
    store: Path,
    data: bytes,
    now: datetime,
    openssl: Openssl,
    mac_key=None,
    record: Callable[["Imported"], None] | None = None,
) -> Imported:
    """Check data and keep it as the CRL of its issuer, under the lock, or
    raise TrustError. record, when given, writes the audit entry; it runs under
    the lock before the file is replaced, so a reset it names is used up before
    any other import can see it, and an entry that cannot be written refuses
    the import."""
    make_private_dir(crl_dir(store))
    with _locked(crl_dir(store)):
        crl, issuer, reset = check_crl(store, data, now, openssl, mac_key)
        done = Imported(
            issuer, crl.number, _stamp(crl.this_update), _stamp(crl.next_update),
            crl.sha256, crl.count(), reset,
        )  # fmt: skip
        path = crl_path(store, issuer)
        tmp = path.with_name(f".{path.name}.{rng.random_hex(8)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            _write_synced(fd, crl.der)
            if record is not None:
                try:
                    record(done)
                except OSError:
                    raise TrustError(
                        "the import could not be recorded", "not recorded"
                    ) from None
            os.replace(tmp, path)
            _sync_directory(path.parent)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise
    return done


def read_crl_file(path: Path) -> bytes:
    try:
        return cs.read_regular(Path(path), MAX_CRL_BYTES)
    except OSError:
        raise TrustError("the file cannot be read", "not a CRL") from None


def issuer_of(store: Path, data: bytes, mac_key=None) -> str:
    """The SHA-256 of the trusted CA whose name is the CRL's issuer, or `-`;
    used to name a refused CRL in the audit log."""
    try:
        crl = parse_crl(data)
        settings = settings_in_force(store, mac_key)
        for sha, ca in enabled_cas(store, settings).items():
            if ca.subject == crl.crl.issuer:
                return sha
    except TrustError:
        pass
    return "-"


# -- the check of a certificate ---------------------------------------------------


class TrustChecker:
    """The chain and revocation check of the kernel, with its caches.

    The result of a path check is kept for VERIFY_TTL seconds per certificate.
    What it was made from is read as a snapshot (the settings in force, the
    bundle, the CRLs, the operators' files, roles.json); the snapshot and the
    results go as soon as any of those files changes, and `drop` ends them at
    once, which an import does."""

    def __init__(
        self,
        store: Path,
        *,
        mac_key=None,
        now: Callable[[], datetime] | None = None,
        openssl: Openssl | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.store = Path(store)
        self._mac_key = mac_key
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._openssl = openssl or Openssl()
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._snapshot: dict | None = None
        # The version in force, with the log's identity, size and time it was
        # read at: the log is read again only when those change.
        self._mark: tuple | None = None

    def _key(self):
        return self._mac_key() if callable(self._mac_key) else self._mac_key

    def _signature(self) -> tuple:
        paths = [
            cs.current_path(self.store),
            bundle_path(self.store),
            self.store / "roles.json",
        ]
        marks = [_mark(p) for p in paths]
        marks.append(self._version_mark())
        for directory in (crl_dir(self.store), self.store / "operators"):
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                names = []
            marks.append(tuple((n, _mark(directory / n)) for n in names))
        return tuple(marks)

    def signature(self) -> tuple:
        """What every cached result here was read from: it changes when the
        version in force, the bundle, a CRL, roles.json or an operator's file
        does."""
        return self._signature()

    def _version_mark(self):
        """The version the log leaves in force and the SHA-256 it is backed
        by, which the pointer file may lag behind."""
        try:
            info = os.stat(cs.audit_log_path(self.store))
            # The log's identity, size and time, and the stamps of the hold file
            # and the versions directory, which a hold or a new version moves
            # without a line in the log.
            stamp = (
                info.st_ino,
                info.st_dev,
                info.st_size,
                info.st_mtime_ns,
                _mark(cs.held_path(self.store)),
                _mark(cs.versions_dir(self.store)),
            )
        except OSError:
            stamp = None
        held = self._mark
        if stamp is not None and held is not None and held[0] == stamp:
            return held[1]
        try:
            state = cs.scan(self.store, self._key())
        except (cs.SettingsError, OSError):
            return None
        mark = (state.expected, state.backed.get(state.expected))
        self._mark = (stamp, mark)
        return mark

    def drop(self) -> None:
        """End every cached result now."""
        with self._lock:
            self._snapshot = None

    def _read(self) -> dict:
        with self._lock:
            sig = self._signature()
            snap = self._snapshot
            if snap is not None and snap["sig"] == sig:
                return snap
        settings = settings_in_force(self.store, self._key())
        snap = {
            "sig": sig,
            "settings": settings,
            "cas": enabled_cas(self.store, settings),
            "crls": held_crls(self.store),
            "results": {},
        }
        try:
            snap["pinned"] = load_pinned(self.store / "operators")
        except Exception:  # noqa: BLE001 - an unreadable pin list pins nobody
            snap["pinned"] = {}
        with self._lock:
            self._snapshot = snap
        return snap

    def configured(self) -> bool:
        """Whether a CA is trusted by the version in force."""
        return bool(self._read()["settings"]["cas"])

    def problem(self, cert: x509.Certificate, reduces: bool = False) -> str | None:
        """Why cert is not accepted now, or None: not revoked on a held CRL,
        every CRL on its path fresh (unless the change reduces exposure), and
        the verifier's path check under the FIPS provider. Any error refuses."""
        try:
            return self._problem(cert, reduces)
        except TrustError as exc:
            return exc.reason
        except Exception:  # noqa: BLE001 - whatever failed, nothing is accepted
            return "chain"

    def _problem(self, cert: x509.Certificate, reduces: bool) -> str | None:
        snap = self._read()
        cas = snap["cas"]
        now = self._now()
        chain = build_chain(cert, cas)
        if chain is None:
            return "chain"
        crls = snap["crls"]
        path = [cert, *(c for _, c in chain[:-1])]
        for member, (issuer, _ca) in zip(path, chain):
            held = crls.get(issuer)
            if held is not None and held.revoked(member.serial_number):
                return "revoked"
        limit = snap["settings"]["crl_max_age_hours"]
        missing = [i for i, _ in chain if i not in crls]
        old = [i for i, _ in chain if i in crls and not fresh(crls[i], now, limit)]
        stale = None
        if missing:
            stale = "revocation missing"
        elif old:
            stale = "revocation stale"
        if stale and not reduces:
            return stale
        ident = (sha256_of(cert), bool(stale))
        results = snap["results"]
        cached = results.get(ident)
        if cached is not None and self._monotonic() < cached[0]:
            return cached[1]
        why = self._verify(
            cert, cas, [crls[i] for i, _ in chain if i in crls], now, bool(stale)
        )
        results[ident] = (self._monotonic() + VERIFY_TTL, why)
        return why

    def _verify(self, cert, cas, held, now, skip_crls: bool) -> str | None:
        with tempfile.TemporaryDirectory(prefix="nsbos-chain-") as tmp:
            root = Path(tmp)
            (root / "leaf.pem").write_bytes(_pem(cert))
            (root / "ca.pem").write_bytes(b"".join(_pem(c) for c in cas.values()))
            args = [
                "-x509_strict", "-purpose", "sslclient",
                "-auth_level", VERIFY_SECURITY_LEVEL,
                "-attime", str(int(now.timestamp())),
            ]  # fmt: skip
            if not skip_crls:
                (root / "crl.pem").write_bytes(
                    b"".join(
                        c.crl.public_bytes(serialization.Encoding.PEM) for c in held
                    )
                )
                args += ["-crl_check_all", "-CRLfile", str(root / "crl.pem")]
            args += [
                "-CAfile",
                str(root / "ca.pem"),
                *STORE_ARGS,
                str(root / "leaf.pem"),
            ]
            result = self._openssl.run("verify", *args)
            return verify_reason(result, str(root / "leaf.pem"))

    def trust_check(self, store, user: str, fingerprint: str, reduces: bool):
        """The hook the change engine calls for each signer: None when no CA is
        trusted yet (nothing is configured to check against), else the reason
        the signer's pinned certificate is refused."""
        try:
            snap = self._read()
            cert = snap["pinned"].get(fingerprint)
            if not snap["settings"]["cas"]:
                # Nothing is trusted to build a path from, so only a held CRL
                # can still refuse the certificate.
                if cert is not None and revoked_by_held(cert, snap["crls"]):
                    return "revoked"
                return None
        except TrustError as exc:
            return exc.reason
        except Exception:  # noqa: BLE001
            return "chain"
        if cert is None:
            return "chain"
        return self.problem(cert, reduces)


def revoked_by_held(cert: x509.Certificate, crls: Mapping[str, Crl]) -> bool:
    """Whether a held CRL whose issuer name is the certificate's issuer lists
    its serial number. Where the authority key identifiers show that the CRL
    is another CA's they are skipped; where they cannot decide, the CRL
    counts."""
    try:
        aki = cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
    except x509.ExtensionNotFound:
        aki = None
    for held in crls.values():
        if held.crl.issuer != cert.issuer:
            continue
        try:
            theirs = held.crl.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value.key_identifier
        except x509.ExtensionNotFound:
            theirs = None
        if aki is not None and theirs is not None and aki != theirs:
            continue
        if held.revoked(cert.serial_number):
            return True
    return False


def _mark(path: Path):
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_ino, info.st_size, info.st_mtime_ns)


# -- the clock floor -------------------------------------------------------------

ACK_LABEL = b"ngari-clock-ack-v1"  # an admin's acknowledgement of the clock
ACK_SKEW = 300.0
# An acknowledgement answers the newest jump only, and only while the entries
# written after that jump span no more than this: an older gap is not a clock
# that jumped and was put right.
ACK_WINDOW = 7 * 86400.0
_STAMP = re.compile(rb'^\{"timestamp": "([^"]+)", "action": "([^"]+)"')
# Keyed by the log file. A caller inside the kernel must never pass a
# request-supplied environment: the scan, and what it decided, is shared.
_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()


@dataclass(frozen=True)
class ClockState:
    newest: datetime | None  # the newest entry since the last acknowledgement
    floor: datetime | None  # what a clock must not read before
    jump: bool  # an entry stamped after a day's gap is later than `now`
    pre_jump: datetime | None  # the newest entry before such a jump
    entries: int
    ackable: bool = False  # the jump is recent enough for an acknowledgement


def ack_body(node, old_floor, user, name, fingerprint, signed_at, nonce) -> dict:
    return {
        "version": 1,
        "kind": "clock acknowledgement",
        "node": node,
        "old_floor": old_floor,
        "user": user,
        "name": name,
        "fingerprint": fingerprint,
        "signed_at": signed_at,
        "nonce": nonce,
    }


def ack_message(body: dict) -> bytes:
    return ACK_LABEL + b"\0" + canonical(body)


def _valid_at(cert: x509.Certificate, moment: datetime) -> bool:
    before = getattr(cert, "not_valid_before_utc", None) or _utc(cert.not_valid_before)
    return before <= moment <= not_after(cert)


def ack_verifies(
    store: Path,
    entry: dict,
    stamp: float,
    environ: Mapping[str, str] | None = None,
    mac_key: bytes | None = None,
) -> bool:
    """Whether an acknowledgement entry carries a card signature that counts.
    It is judged as of its own entry, from the log up to that entry and the
    files the store holds: the signer is pinned and named, the certificate is
    in date and its key accepted at the signed time, not revoked and chained
    to the trusted CAs, not idle, held admin at the signed time on a grant that
    stands (from before the first console version, or with its two-admin
    record), and the log shows the card proved; the node is this one and the
    signed time is within a few minutes of the entry's. With mac_key, the log is read keyed, so the entry and the
    lines it is judged by count only when their MAC checks; without it a line
    that merely carries a `mac` field counts, which can only lower the floor
    the clock is held to. Anything that does not check counts for nothing."""
    try:
        details = entry["details"]
        user, fp = details["user"], details["fingerprint"]
        node = node_id.read_node(store)
        pinned = load_pinned(store / "operators")
        identity = load_identities(store / "operators").get(fp)
        if node is None or details["node"] != node or fp not in pinned:
            return False
        if identity is None or identity["user"] != user:
            return False
        signed = datetime.strptime(details["signed_at"], cs.TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
        if abs(signed.timestamp() - stamp) > ACK_SKEW:
            return False
        cert = pinned[fp]
        if not _valid_at(cert, signed) or key_problem(cert):
            return False
        entries = cs.audit_entries(store, mac_key)
        seen = [e.get("hash") for e in entries]
        view_entries = entries[: seen.index(entry["hash"]) + 1]
        view = pinning.View(store, view_entries)
        if not view.possession_checked(user, fp):
            return False
        pinning._stands(store, user, fp, view, frozenset())
        pinning.admin_stood(
            store, user, fp, view, frozenset(), signed, len(view_entries) - 1
        )
        env = os.environ if environ is None else environ
        if idle_problem(store, user, idle_days(env), signed):
            return False
        checker = TrustChecker(store, now=lambda: signed, openssl=Openssl(env))
        if checker.trust_check(store, user, fp, True) is not None:
            return False
        body = ack_body(
            node, details["old_floor"], user, identity["name"], fp,
            details["signed_at"], details["nonce"],
        )  # fmt: skip
        CardAuthenticator._verify(
            cert, bytes.fromhex(details["signature"]), ack_message(body), fp
        )
    except OSError as exc:
        if exc.errno == errno.EAGAIN:
            raise  # the log was busy: not a verdict on the acknowledgement
        return False
    except Exception:  # noqa: BLE001 - nothing that fails to check counts
        return False
    return True


class _Scan:
    """The log read once, in order: what the floor needs of each entry."""

    def __init__(
        self,
        store: Path | None = None,
        environ: Mapping[str, str] | None = None,
        mac_key: bytes | None = None,
    ):
        self.store = store
        self.environ = environ
        self.mac_key = mac_key
        self.prev = None
        self.newest = None
        self.pre_floor = None
        # The newest jump: its stamp and the newest stamp seen up to it, and
        # the newest stamp written after it.
        self.jump: tuple[float, float] | None = None
        self.after: float | None = None
        self.nonces: set[tuple[str, str]] = set()
        self.count = 0

    def _top(self) -> float | None:
        known = [x for x in (self.newest, self.pre_floor) if x is not None]
        return max(known) if known else None

    def answerable(self, stamp: float) -> bool:
        """Whether an acknowledgement stamped `stamp` answers the newest jump:
        the jump is later than the acknowledgement and what was written after
        it spans no more than ACK_WINDOW."""
        return (
            self.jump is not None
            and self.after is not None
            and self.jump[0] > stamp
            and self.after - self.jump[0] <= ACK_WINDOW
        )

    def add(self, stamp: float, action: str, entry: dict | None = None) -> None:
        self.count += 1
        if (
            action == "console_clock_acknowledged"
            and self.answerable(stamp)
            and self._ack_counts(entry, stamp)
        ):
            # The floor may not fall below the newest stamp seen up to the
            # jump, not just the entry just before it.
            self.pre_floor, self.newest = self.jump[1], stamp
            self.jump = self.after = None
            self.prev = stamp
            return
        if self.prev is not None and stamp - self.prev > JUMP_SECONDS:
            self.jump, self.after = (stamp, self._top()), stamp
        elif self.after is not None and stamp > self.after:
            self.after = stamp
        if self.newest is None or stamp > self.newest:
            self.newest = stamp
        self.prev = stamp

    def _ack_counts(self, entry: dict | None, stamp: float) -> bool:
        if entry is None or self.store is None:
            return False
        details = entry.get("details")
        if not isinstance(details, dict):
            return False
        nonce = (details.get("node"), details.get("nonce"))
        if not all(isinstance(x, str) for x in nonce) or nonce in self.nonces:
            return False
        if not ack_verifies(self.store, entry, stamp, self.environ, self.mac_key):
            return False
        self.nonces.add(nonce)
        return True


def _entry_stamp(line: bytes) -> tuple[float, str, dict | None] | None:
    match = _STAMP.match(line)
    try:
        if match:
            text, action = match.group(1).decode(), match.group(2).decode()
            entry = json.loads(line) if action == "console_clock_acknowledged" else None
        else:
            entry = json.loads(line)
            text, action = entry["timestamp"], entry["action"]
        moment = datetime.fromisoformat(text)
    except (ValueError, KeyError, TypeError, RecursionError, UnicodeDecodeError):
        return None
    return _utc(moment).timestamp(), action, entry


def _scan_log(
    store: Path,
    environ: Mapping[str, str] | None = None,
    mac_key: bytes | None = None,
) -> _Scan:
    """The whole log through `_Scan`, continuing from the last complete line
    read when the file is the same one and only grew. What was read under one
    key is never used for another."""
    log = cs.audit_log_path(store)
    try:
        fd = os.open(log, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return _Scan(store, environ, mac_key)
    try:
        info = os.fstat(fd)
        key = (
            str(log), info.st_ino, info.st_dev,
            None if mac_key is None else hash(bytes(mac_key)),
        )  # fmt: skip
        with _CACHE_LOCK, os.fdopen(os.dup(fd), "rb") as f:
            held = _CACHE.get(key)
            start, scan = 0, _Scan(store, environ, mac_key)
            last_start, last_digest = 0, b""
            if held and held["offset"] <= info.st_size:
                f.seek(held["last_start"])
                last = f.read(held["offset"] - held["last_start"])
                if hashlib.sha256(last).digest() == held["last_digest"]:
                    start, scan = held["offset"], _copy(held["scan"], environ)
                    last_start, last_digest = held["last_start"], held["last_digest"]
            f.seek(start)
            offset = start
            for line in f:
                if not line.endswith(b"\n"):
                    break
                parsed = _entry_stamp(line)
                if parsed is not None:
                    scan.add(*parsed)
                last_start, offset = offset, offset + len(line)
                last_digest = hashlib.sha256(line).digest()
            _CACHE[key] = {
                "offset": offset, "last_start": last_start,
                "last_digest": last_digest, "scan": _copy(scan),
            }  # fmt: skip
            return scan
    finally:
        os.close(fd)


def _copy(scan: _Scan, environ=None) -> _Scan:
    other = _Scan(scan.store, environ or scan.environ, scan.mac_key)
    other.nonces = set(scan.nonces)
    other.prev, other.newest, other.pre_floor = scan.prev, scan.newest, scan.pre_floor
    other.jump, other.after, other.count = scan.jump, scan.after, scan.count
    return other


def _moment(stamp: float | None) -> datetime | None:
    return None if stamp is None else datetime.fromtimestamp(stamp, timezone.utc)


def clock_state(
    store: Path,
    now: datetime,
    environ: Mapping[str, str] | None = None,
    mac_key: bytes | None = None,
) -> ClockState:
    """The newest entry since the last valid acknowledgement, the floor taken
    from it (and never lower than the newest entry before the jump an
    acknowledgement answered), and whether a jump is showing now."""
    scan = _scan_log(store, environ, mac_key)
    top = [x for x in (scan.newest, scan.pre_floor) if x is not None]
    floor = max(top) - CLOCK_SLACK if top else None
    stamp = now.timestamp()
    showing = scan.jump is not None and scan.jump[0] > stamp
    return ClockState(
        _moment(scan.newest), _moment(floor), showing,
        _moment(scan.jump[1]) if showing else None, scan.count,
        scan.answerable(stamp),
    )  # fmt: skip


def clock_problem(
    store: Path,
    now: datetime,
    environ: Mapping[str, str] | None = None,
    mac_key: bytes | None = None,
) -> str | None:
    """`clock` while now is earlier than the floor, or when the log cannot be
    read. mac_key is the audit key; the kernel's callers pass it so that an
    acknowledgement counts only with the MACs of the lines it rests on
    checking."""
    try:
        state = clock_state(store, now, environ, mac_key)
    except Exception:  # noqa: BLE001 - an unreadable log gives no floor to trust
        return "clock"
    if state.floor is not None and now < state.floor:
        return "clock"
    return None


def make_clock_check(
    store: Path,
    environ: Mapping[str, str] | None = None,
    mac_key: Callable[[], bytes] | bytes | None = None,
) -> Callable[[datetime], str | None]:
    """The hook the change engine calls with the time of an apply. mac_key is
    the audit key or a function that gives it; a key that cannot be had
    gives `clock`."""

    def check(moment: datetime) -> str | None:
        try:
            key = mac_key() if callable(mac_key) else mac_key
        except Exception:  # noqa: BLE001 - no key, no verdict that can be trusted
            return "clock"
        return clock_problem(Path(store), moment, environ, key)

    return check
