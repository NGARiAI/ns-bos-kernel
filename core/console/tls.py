"""The console's TLS context: TLS 1.3 only, a client certificate required,
revocation checked on the whole chain, no session tickets.

The cipher suites, groups and signature algorithms of TLS 1.3 are set by the
OpenSSL configuration file the process runs under (`OPENSSL_CONF`; Python has
no call for them), and the file's floor is repeated in code. After each
handshake the connection's protocol and suite are checked again against the
approved set, so a configuration file that allows more than the console does
cannot widen what the console serves.
"""

import ipaddress
import os
import ssl
import tempfile
from collections.abc import Iterable, Sequence

# The suites the console serves: AES-GCM, nothing else.
APPROVED_SUITES = ("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256")
APPROVED_VERSION = "TLSv1.3"
HANDSHAKE_SECONDS = 10.0
ALPN = ["http/1.1"]


def build_context(
    certfile: str, keyfile: str, trustfile: str, *, optional: bool = False
) -> ssl.SSLContext:
    """The server context. `optional` lets a client with no certificate
    finish the handshake (the PIN-only test mode); a certificate that is sent
    is checked either way."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile, keyfile)
    ctx.verify_mode = ssl.CERT_OPTIONAL if optional else ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN | ssl.VERIFY_X509_STRICT
    ctx.options |= ssl.OP_NO_TICKET | ssl.OP_NO_COMPRESSION
    ctx.num_tickets = 0
    ctx.set_alpn_protocols(ALPN)
    ctx.load_verify_locations(cafile=trustfile)
    return ctx


def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def client_cert_optional(test_login: bool, address: str) -> bool:
    """Whether the handshake may finish with no client certificate: only
    while a test login is on and the bind is loopback."""
    return test_login and is_loopback(address)


def write_trust(path: str, cas: Iterable[str], crls: Iterable[str]) -> None:
    """The CA and CRL PEMs in one file at path, mode 0600, replaced whole."""
    parent = os.path.dirname(path)
    handle, name = tempfile.mkstemp(dir=parent, prefix=".trust-")
    try:
        with os.fdopen(handle, "w", encoding="ascii") as out:
            for pem in [*cas, *crls]:
                out.write(pem if pem.endswith("\n") else pem + "\n")
            out.flush()
            os.fsync(out.fileno())
        os.chmod(name, 0o600)
        os.replace(name, path)
    except BaseException:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise


def peer_der(ssl_object) -> bytes | None:
    """The leaf certificate the client presented, as DER, or None. Only the
    leaf is read: the kernel builds the path from its own bundle."""
    if ssl_object is None:
        return None
    try:
        return ssl_object.getpeercert(binary_form=True)
    except (ValueError, ssl.SSLError):
        return None


def connection_ok(ssl_object) -> bool:
    """Whether the finished handshake is TLS 1.3 with an approved suite."""
    if ssl_object is None:
        return False
    cipher = ssl_object.cipher()
    return (
        ssl_object.version() == APPROVED_VERSION
        and cipher is not None
        and cipher[0] in APPROVED_SUITES
    )


def source_key(address: str) -> str:
    """The key a peer is counted under: its address, or for IPv6 its /64
    network, since one host holds a whole /64 and can rotate within it. An
    IPv4-mapped IPv6 address counts as the IPv4 address."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return address
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def source_allowed(address: str, allow: Sequence[str]) -> bool:
    """Whether a peer address may be served: loopback when the allowlist is
    empty, otherwise inside a listed network."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if not allow:
        return ip.is_loopback
    try:
        return any(ip in ipaddress.ip_network(net, strict=False) for net in allow)
    except ValueError:
        return False
