"""A kernel with a console version in force, four enrolled operators holding
certificates from a test CA, a fresh CRL, and a console API service whose
peer is whoever the test says it is, for the console API tests."""

import base64
import contextlib
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from trust_pki import CA, driver, new_key, pem

from core.kernel import NSBOSKernel, console_api
from core.kernel.api_client import connect_under, receive_message, send_message
from core.kernel.data_plane import (
    append_audit,
    console_trust,
    node_id,
    operator_auth,
    rng,
)
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.command_entries import KEYED_COMMAND_ACTIONS
from core.kernel.data_plane.roles import roles_bytes

CONSOLE_UID = 4321
CONSOLE_PID = 777
BANNER = "Authorized use only."
BIND = {"interface": "lo", "address": "127.0.0.1", "port": 9443}
USERS = {
    "alice": ["console-operator"],
    "bob": ["console-viewer"],
    "carol": ["console-approver"],
    "dave": ["console-operator", "console-viewer"],
}


class Clock:
    """The monotonic and wall clocks of the service, moved by the test."""

    def __init__(self):
        self.mono_value = 1000.0
        self.wall_value = time.time()

    def mono(self):
        return self.mono_value

    def wall(self):
        return self.wall_value

    def advance(self, seconds):
        self.mono_value += seconds
        self.wall_value += seconds


class ConsoleSite:
    def __init__(self, tmp_path: Path, monkeypatch, roles=None, proofs=True):
        self.proofs = proofs  # whether a pin carries the card's proof
        self.keys = {}  # each operator's private key
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.clock = Clock()
        monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setenv("NGARI_CONSOLE_RUN_DIR", str(tmp_path / "run" / "console"))
        monkeypatch.setenv("NGARI_CONSOLE_GROUP", str(os.getegid()))
        monkeypatch.setattr(console_api, "FLUSH_POLL_SECONDS", 3600.0)
        (tmp_path / "run").mkdir(mode=0o755)
        self.kernel = NSBOSKernel()
        self.store = Path(self.kernel.data_plane.data_dir)
        self.ca = CA("Test Root", "p384")
        self.certs = {}
        self.fingerprints = {}
        self.peer = (CONSOLE_PID, CONSOLE_UID)
        monkeypatch.setattr(console_api, "peer_credentials", lambda conn: self.peer)
        self.openssl = driver(tmp_path)
        self.kernel._trust = console_trust.TrustChecker(
            self.store,
            mac_key=lambda: self.kernel.data_plane._audit_mac_key,
            openssl=self.openssl,
            now=lambda: datetime.fromtimestamp(self.clock.wall(), timezone.utc),
        )
        operators = self.store / "operators"
        operators.mkdir(exist_ok=True)
        for user in USERS:
            self.enrol(user)
        self.set_files_roles(roles or {"alice": ["admin"]})
        (self.store / "api_policy.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "clients": [{"uid": CONSOLE_UID, "groups": ["console"]}],
                }
            )
        )
        (self.store / "api_policy.json").chmod(0o600)
        self.version = 0
        self.apply(
            {
                "enabled": True,
                "banner": BANNER,
                "marking": "CUI",
                "trust": {"cas": [self.ca.sha]},
                "roles": {u: sorted(r) for u, r in USERS.items()},
            }
        )
        console_trust.stage_cas(self.store, pem(self.ca.cert))
        self.import_crl()
        self.service = None

    # -- the store ------------------------------------------------------------

    def enrol(self, user: str):
        key = new_key("p256")
        cert = self.ca.issue(key.public_key(), cn=user)
        fp = console_trust.sha256_of(cert)
        operators = self.store / "operators"
        (operators / f"{user}.pem").write_bytes(pem(cert))
        (operators / f"{user}.json").write_bytes(
            operator_auth.identity_bytes(user, user.capitalize(), fp, None)
        )
        self.certs[user], self.fingerprints[user] = cert, fp
        self.keys[user] = key
        details = {
            "name": user.capitalize(),
            "fingerprint": fp,
            "possession": "checked",
        }
        if self.proofs:
            details["proof"] = self.proof(user, "enrolment")
        self.log("operator_pinned", user, details)

    def proof(self, user: str, kind: str, key=None, as_user=None) -> dict:
        """What the card of user signs for an entry of this kind, under the
        node's id, now, for an entry whose resource is as_user (user itself
        unless given)."""
        node = node_id.read_node(self.store)
        signed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        nonce = rng.random_hex(16)
        body = operator_auth.proof_body(
            as_user or user, self.fingerprints[user], node, signed_at, nonce, kind
        )
        signature = (key or self.keys[user]).sign(
            operator_auth.proof_message(body), ec.ECDSA(hashes.SHA256())
        )
        return {
            "signed_at": signed_at,
            "nonce": nonce,
            "node": node,
            "signature": signature.hex(),
        }

    def log(self, action, resource, details, actor="local"):
        """Append an entry, under the audit key for the actions the commands
        write keyed."""
        key = self.kernel.data_plane._audit_mac_key
        append_audit(
            self.store / "audit" / "sovereign_audit.log",
            action,
            actor,
            resource,
            details,
            key if action in KEYED_COMMAND_ACTIONS else None,
        )

    def set_files_roles(self, roles):
        (self.store / "roles.json").write_bytes(roles_bytes(roles))
        for user, granted in roles.items():
            self.log("roles_changed", user, {"from": [], "to": granted})

    def apply(self, console: dict) -> int:
        """A version the log backs, as a change that was applied would leave
        it."""
        number = cs.next_number(self.store, self.version)
        record = {
            "version": 1,
            "number": number,
            "change": None,
            "from_version": self.version,
            "applied_at": "2026-01-01T00:00:00Z",
            "confirm_seconds": 0,
            "settings": {"console": console},
        }
        cs.version_path(self.store, number).parent.mkdir(
            parents=True, exist_ok=True, mode=0o700
        )
        cs.version_path(self.store, number).write_bytes(cs.version_bytes(record))
        self.kernel._changes_audit(
            "change_applied",
            "alice",
            f"{number:016x}",
            {
                "to_version": number,
                "from_version": self.version,
                "version_sha256": cs.version_sha256(record),
                "confirm_until": None,
            },
        )
        cs.write_pointer(self.store, number)
        self.version = number
        return number

    def current(self) -> dict:
        held = cs.in_force(self.store, self.kernel.data_plane._audit_mac_key)
        return json.loads(json.dumps(held.settings["console"]))

    def change(self, **changes):
        """A new version that is the one in force with these keys replaced (a
        key set to None is removed)."""
        console = self.current()
        for key, value in changes.items():
            if value is None:
                console.pop(key, None)
            else:
                console[key] = value
        return self.apply(console)

    def import_crl(self, **options):
        console_trust.import_crl(
            self.store,
            self.ca.crl(number=options.pop("number", 1), **options),
            datetime.now(timezone.utc),
            self.openssl,
            self.kernel.data_plane._audit_mac_key,
        )

    # -- the service ----------------------------------------------------------

    def serve(self, start=True):
        self.service = console_api.ConsoleApiService(
            self.kernel, mono=self.clock.mono, wall=self.clock.wall
        )
        if start:
            self.service.start()
            assert self.service.wait_warm(60)
        return self.service

    def stop(self):
        if self.service is not None:
            self.service.stop()
            self.service = None

    def raw(self, method, args=None, peer=None):
        """The decoded reply to one call over the socket."""
        if peer is not None:
            self.peer = peer
        body = json.dumps({"method": method, "args": args or {}}).encode()
        dir_fd = os.open(
            self.tmp_path / "run" / "console", os.O_RDONLY | os.O_DIRECTORY
        )
        try:
            sock = connect_under(dir_fd, console_api.SOCKET_NAME, 10)
        finally:
            os.close(dir_fd)
        with sock:
            # A refusal can come with the request unread, and the send then
            # fails: the reply is still there to be read.
            with contextlib.suppress(OSError):
                send_message(sock, body, 10)
            return json.loads(receive_message(sock, time.monotonic() + 10))

    def call(self, method, **args):
        return self.raw(method, args)

    def ok(self, method, **args):
        reply = self.raw(method, args)
        assert reply.get("ok") is True, reply
        return reply["result"]

    def refused(self, method, **args):
        reply = self.raw(method, args)
        assert reply["ok"] is False, reply
        return reply.get("reason", reply["error"])

    def hello(self):
        return self.ok(
            "console_hello",
            version="1",
            bind=BIND,
            tls={"library": "OpenSSL 3", "providers": ["default"]},
        )

    def der(self, user) -> str:
        return base64.b64encode(
            self.certs[user].public_bytes(serialization.Encoding.DER)
        ).decode()

    def open(self, user, source="127.0.0.1", **over):
        args = {
            "cert_der": self.der(user),
            "source": source,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "banner_sha256": hashlib.sha256(BANNER.encode()).hexdigest(),
            **over,
        }
        return self.raw("session_open", args)

    def login(self, user="alice"):
        reply = self.open(user)
        assert reply.get("ok") is True, reply
        return reply["result"]["sid"]

    def entries(self, *actions):
        log = self.store / "audit" / "sovereign_audit.log"
        found = [json.loads(line) for line in log.read_text().splitlines()]
        return [e for e in found if not actions or e["action"] in actions]
