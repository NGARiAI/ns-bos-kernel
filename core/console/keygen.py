"""`python -m core.console keygen`: the console's own TLS server key, and a
certificate for it.

The key is EC P-384, made by the system `openssl` under the console's own
`OPENSSL_CONF` (so under the FIPS provider where one is configured), mode
0600, and never replaced: a key that exists stops the command. The
certificate is self-signed for a loopback address; for any other address the
command writes a certificate request for the site's CA to sign and no
certificate. Nothing prints the key.
"""

import argparse
import hashlib
import ipaddress
import os
import shutil
import ssl
import subprocess
import tempfile
from collections.abc import Mapping
from datetime import datetime, timezone

DEFAULT_STATE_DIR = "/var/lib/nsbos-console"
CERT_NAME, KEY_NAME, CSR_NAME = "server.pem", "server.key", "server.csr"
OPENSSL_ENV = ("OPENSSL_CONF", "OPENSSL_MODULES")
TIMEOUT_SECONDS = 60


class KeygenError(Exception):
    pass


def state_dir(environ: Mapping[str, str]) -> str:
    return (
        environ.get("NGARI_CONSOLE_STATE_DIR")
        or environ.get("STATE_DIRECTORY", "").split(":", 1)[0]
        or DEFAULT_STATE_DIR
    )


def openssl_program() -> str:
    """The openssl program, from the system directories only."""
    found = shutil.which("openssl", path="/usr/bin:/bin")
    if found is None:
        raise KeygenError("openssl is not installed")
    return found


def run_openssl(arguments: list[str], environ: Mapping[str, str]) -> str:
    env = {name: environ[name] for name in OPENSSL_ENV if name in environ}
    try:
        done = subprocess.run(
            [openssl_program(), *arguments], env=env, capture_output=True, text=True,
            timeout=TIMEOUT_SECONDS, check=False, shell=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        raise KeygenError("openssl did not run") from None
    if done.returncode != 0:
        raise KeygenError("openssl refused")
    return done.stdout


def certificate_sha256(pem_path: str) -> str:
    """The SHA-256 of the first certificate in a PEM file, as the signed
    settings hold it."""
    with open(pem_path, encoding="ascii") as handle:
        der = ssl.PEM_cert_to_DER_cert(_first_block(handle.read()))
    return hashlib.sha256(der).hexdigest()


def _first_block(text: str) -> str:
    end = "-----END CERTIFICATE-----"
    if "-----BEGIN CERTIFICATE-----" not in text or end not in text:
        raise KeygenError("no certificate in the file")
    start = text.index("-----BEGIN CERTIFICATE-----")
    return text[start : text.index(end) + len(end)] + "\n"


def validity_problem(pem_path: str, environ: Mapping[str, str], now=None) -> str | None:
    """`not yet valid` or `expired` when the certificate in pem_path is
    outside its dates, `unreadable` when its dates cannot be had, else None."""
    out = run_openssl(
        ["x509", "-noout", "-startdate", "-enddate", "-in", pem_path], environ
    )
    found = {}
    for line in out.splitlines():
        name, _, value = line.partition("=")
        try:
            found[name] = datetime.strptime(
                value.strip(), "%b %d %H:%M:%S %Y GMT"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            return "unreadable"
    if set(found) != {"notBefore", "notAfter"}:
        return "unreadable"
    now = now or datetime.now(timezone.utc)
    if now < found["notBefore"]:
        return "not yet valid"
    if now >= found["notAfter"]:
        return "expired"
    return None


def _alt_names(address: str, name: str | None) -> str:
    entries = [f"IP:{address}"]
    if name:
        entries.append(f"DNS:{name}")
    if ipaddress.ip_address(address).is_loopback:
        entries += ["IP:127.0.0.1", "IP:::1", "DNS:localhost"]
    return "subjectAltName=" + ",".join(dict.fromkeys(entries))


def generate(
    directory: str, address: str, name: str | None, days: int, environ
) -> dict:
    """Make the key and the certificate (or the request) in directory.
    Returns what was written and, for a certificate, its SHA-256."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise KeygenError("the address is not an IP address") from None
    if not 1 <= days <= 3650:
        raise KeygenError("days is from 1 to 3650")
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
    except OSError as error:
        raise KeygenError(
            f"the directory {directory} cannot be made ({error.strerror}): "
            "make it first, owned by the user that runs keygen"
        ) from None
    key, cert, csr = (
        os.path.join(directory, n) for n in (KEY_NAME, CERT_NAME, CSR_NAME)
    )
    if os.path.lexists(key):
        raise KeygenError("a server key exists and is not replaced")
    old = os.umask(0o077)
    work = None
    try:
        work = tempfile.mkdtemp(dir=directory, prefix=".keygen-")
        os.chmod(work, 0o700)
    except OSError as error:
        os.umask(old)
        if work:
            shutil.rmtree(work, ignore_errors=True)
        raise KeygenError(
            f"the directory {directory} cannot be written ({error.strerror}): "
            "it must be owned by the user that runs keygen"
        ) from None
    try:
        scratch_key = os.path.join(work, KEY_NAME)
        run_openssl(
            ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384",
             "-out", scratch_key], environ,
        )  # fmt: skip
        subject = f"/CN={name or address}"
        sans = _alt_names(address, name)
        if ip.is_loopback:
            scratch = os.path.join(work, CERT_NAME)
            run_openssl(
                ["req", "-new", "-x509", "-key", scratch_key, "-sha384", "-days", str(days),
                 "-subj", subject, "-addext", sans,
                 "-addext", "basicConstraints=critical,CA:FALSE",
                 "-addext", "keyUsage=critical,digitalSignature",
                 "-addext", "extendedKeyUsage=serverAuth", "-out", scratch], environ,
            )  # fmt: skip
            target, written = cert, "certificate"
        else:
            scratch = os.path.join(work, CSR_NAME)
            run_openssl(
                ["req", "-new", "-key", scratch_key, "-sha384", "-subj", subject,
                 "-addext", sans, "-out", scratch], environ,
            )  # fmt: skip
            target, written = csr, "request"
        # link, not rename: a name that appeared meanwhile is never replaced
        try:
            os.link(scratch_key, key)
        except FileExistsError:
            raise KeygenError("a server key exists and is not replaced") from None
        os.chmod(key, 0o600)
        os.chmod(scratch, 0o644)
        try:
            os.link(scratch, target)
        except FileExistsError:
            os.unlink(key)
            raise KeygenError(
                f"a server {written} exists and is not replaced"
            ) from None
    finally:
        os.umask(old)
        shutil.rmtree(work, ignore_errors=True)
    result = {"key": key, written: target}
    if written == "certificate":
        result["sha256"] = certificate_sha256(cert)
    return result


def main(argv: list[str], environ: Mapping[str, str]) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m core.console keygen",
        description="Make the console's TLS server key and certificate.",
    )
    parser.add_argument(
        "--dir",
        help="where the key and certificate go (default: the state directory, tls/)",
    )
    parser.add_argument(
        "--address", default="127.0.0.1", help="the address the console is bound to"
    )
    parser.add_argument("--name", help="a DNS name to put in the certificate")
    parser.add_argument("--days", type=int, default=365)
    args = parser.parse_args(argv)
    directory = args.dir or os.path.join(state_dir(environ), "tls")
    try:
        done = generate(directory, args.address, args.name, args.days, environ)
    except KeygenError as error:
        print(f"keygen: {error}")
        return 2
    print(f"key: {done['key']}")
    if "certificate" in done:
        print(f"certificate: {done['certificate']}")
        print(f"certificate SHA-256: {done['sha256']}")
    else:
        print(f"certificate request: {done['request']}")
        print(
            "Have the site's CA sign it and place the certificate beside the key as server.pem."
        )
    return 0
