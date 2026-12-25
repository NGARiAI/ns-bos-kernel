"""Test certificate authorities, client certificates and CRLs made with
`cryptography`, and a store with named operators whose certificates they
issued, for the console trust tests."""

import datetime as dt
import os
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from core.kernel.data_plane import console_trust as ct
from core.kernel.data_plane.operator_auth import identity_bytes

NOW = dt.datetime.now(dt.timezone.utc)
DEFAULT_PROVIDER = ("-provider", "default")
FIRST_ISSUED = 1000


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def new_key(kind: str):
    if kind == "rsa3072":
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    if kind == "rsa1024":
        return rsa.generate_private_key(public_exponent=65537, key_size=1024)
    curve = ec.SECP384R1() if kind == "p384" else ec.SECP256R1()
    return ec.generate_private_key(curve)


def pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


class CA:
    """A certificate authority: a root, or an intermediate under parent."""

    def __init__(self, cn, kind="p384", parent=None, digest=None, days=300):
        self.key = new_key(kind)
        self.parent = parent
        self.digest = digest or hashes.SHA384()
        self.serial = FIRST_ISSUED
        signer = parent or self
        builder = (
            x509.CertificateBuilder()
            .subject_name(name(cn))
            .issuer_name(signer.cert.subject if parent else name(cn))
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=2))
            .not_valid_after(NOW + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(
                x509.KeyUsage(
                    False, False, False, False, False, True, True, False, False
                ),
                True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), False
            )
        )
        if parent:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    parent.key.public_key()
                ),
                False,
            )
        self.cert = builder.sign(signer.key, signer.digest)
        self.sha = ct.sha256_of(self.cert)

    def renewed(self):
        """The same CA name and key in a new certificate."""
        other = CA.__new__(CA)
        other.key, other.parent, other.digest = self.key, self.parent, self.digest
        other.serial = self.serial
        other.cert = (
            x509.CertificateBuilder()
            .subject_name(self.cert.subject)
            .issuer_name(self.cert.issuer)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1))
            .not_valid_after(NOW + dt.timedelta(days=400))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(
                x509.KeyUsage(
                    False, False, False, False, False, True, True, False, False
                ),
                True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), False
            )
            .sign(self.key, self.digest)
        )
        other.sha = ct.sha256_of(other.cert)
        return other

    def issue(self, public_key, cn="operator", digest=None, days=30, serial=None):
        self.serial += 1
        return (
            x509.CertificateBuilder()
            .subject_name(name(cn))
            .issuer_name(self.cert.subject)
            .public_key(public_key)
            .serial_number(serial or self.serial)
            .not_valid_before(NOW - dt.timedelta(days=1))
            .not_valid_after(NOW + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False
            )
            .add_extension(
                x509.KeyUsage(
                    True, False, False, False, False, False, False, False, False
                ),
                True,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.key.public_key()
                ),
                False,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
            .sign(self.key, digest or self.digest)
        )

    def crl(
        self,
        number=1,
        *,
        last=None,
        next_=None,
        revoked=(),
        with_number=True,
        delta=False,
        signer=None,
        with_aki=True,
        extra=(),
    ) -> bytes:
        last = last or NOW - dt.timedelta(hours=1)
        next_ = next_ or NOW + dt.timedelta(days=3)
        signer = signer or self
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.cert.subject)
            .last_update(last)
            .next_update(next_)
        )
        if with_aki:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    signer.key.public_key()
                ),
                False,
            )
        for extension, critical in extra:
            builder = builder.add_extension(extension, critical)
        if with_number:
            builder = builder.add_extension(x509.CRLNumber(number), False)
        if delta:
            builder = builder.add_extension(
                x509.DeltaCRLIndicator(max(number - 1, 0)), True
            )
        for serial in revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(NOW - dt.timedelta(hours=2))
                .build()
            )
        return builder.sign(signer.key, signer.digest).public_bytes(
            serialization.Encoding.DER
        )


def system_openssl(tmp_path: Path) -> str:
    """A program made in tmp_path that runs the system openssl. The driver
    trusts one user for the program and the configuration alike, and a test
    makes its configuration as the running user, so the program is the
    running user's too; the system file itself belongs to root."""
    if os.geteuid() == 0:
        return "/usr/bin/openssl"  # root's own file is the one trusted
    program = tmp_path / "system-openssl"
    if not program.exists():
        program.write_text('#!/bin/sh\nexec /usr/bin/openssl "$@"\n')
        program.chmod(0o755)
    return str(program)


def driver(tmp_path: Path, **options) -> ct.Openssl:
    """The driver on the system openssl with the default provider, a
    configuration made in tmp_path, and the running user trusted."""
    conf = tmp_path / "openssl.cnf"
    if not conf.exists():
        conf.write_text(
            "openssl_conf = init\n[init]\nproviders = provs\n[provs]\ndefault = d\n[d]\nactivate = 1\n"
        )
        conf.chmod(0o600)
    environ = {ct.OPENSSL_ENV: system_openssl(tmp_path), ct.CONF_ENV: str(conf)}
    options.setdefault("providers", DEFAULT_PROVIDER)
    options.setdefault("trusted_uid", os.geteuid())
    return ct.Openssl(environ, **options)


def fips_conf(tmp_path: Path) -> Path | None:
    """A configuration that loads the FIPS provider by its full path, made from
    the FIPS test environment's module configuration, or None outside it."""
    modules, template = (
        os.environ.get("OPENSSL_MODULES"),
        os.environ.get("OPENSSL_CONF"),
    )
    if not modules or not template:
        return None
    module, include = (
        Path(modules) / "fips.so",
        Path(template).parent / "fipsmodule.cnf",
    )
    if not module.exists() or not include.exists():
        return None
    conf = tmp_path / "fips.cnf"
    conf.write_text(
        f"openssl_conf = openssl_init\n.include {include}\n"
        "[openssl_init]\nproviders = provider_sect\nalg_section = algorithm_sect\n"
        "[provider_sect]\nfips = fips_sect\nbase = base_sect\n"
        f"[fips_sect]\nmodule = {module}\n"
        "[base_sect]\nactivate = 1\n[algorithm_sect]\ndefault_properties = fips=yes\n"
    )
    conf.chmod(0o600)
    return conf


def run(*argv, **kw):
    return subprocess.run(argv, capture_output=True, check=False, **kw)


def pin_operator(site, user, key_id, ca, *, digest=None, serial=None):
    """Replace the operator's certificate on the card, in operators/ and in
    the identity record with one the CA issued for a new key."""
    key = new_key("p256")
    cert = ca.issue(key.public_key(), cn=user, digest=digest, serial=serial)
    card = site.card
    (card.root / "key.der").write_bytes(
        key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (card.root / "cert.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    card._p11("--delete-object", "--type", "privkey", "--id", key_id)
    card._p11("--delete-object", "--type", "cert", "--id", key_id)
    card._p11("--write-object", "key.der", "--type", "privkey", "--id", key_id)
    card._p11("--write-object", "cert.der", "--type", "cert", "--id", key_id)
    (card.root / "key.der").unlink()
    fp = ct.sha256_of(cert)
    operators = site.store / "operators"
    (operators / f"{user}.pem").write_bytes(pem(cert))
    (operators / f"{user}.json").write_bytes(
        identity_bytes(user, user.capitalize(), fp, None)
    )
    site.fingerprints[user] = fp
    return cert
