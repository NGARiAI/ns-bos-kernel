"""A store with named operators on a software card, a keyed audit log and a
change engine, for the console settings and change request tests."""

import contextlib
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes

from core.kernel.data_plane import SovereignDataPlane, changes_cli, console_cli
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.changes import ChangeEngine
from core.kernel.data_plane.node_id import ensure_node
from core.kernel.data_plane.operator_auth import CardAuthenticator, identity_bytes
from core.kernel.data_plane.roles import roles_bytes

CERT_A = "a" * 64
CERT_B = "b" * 64


class Clock:
    """The real clock moved by an offset, so a signature the card dates now is
    inside the windows the tests ask about."""

    def __init__(self):
        self.offset = 0.0
        self.boot_offset = 0.0
        self.boot_base = 1000.0

    def now(self):
        return datetime.now(timezone.utc) + timedelta(seconds=self.offset)

    def boot(self):
        return self.boot_base + self.boot_offset

    def advance(self, seconds, wall=True):
        if wall:
            self.offset += seconds
        self.boot_offset += seconds


class Site:
    OPERATORS = (("alice", "01"), ("bob", "02"), ("carol", "03"))

    def __init__(self, tmp_path: Path, soft_card, monkeypatch, roles=None, plane=None):
        self.tmp_path = tmp_path
        self.card = soft_card
        self.monkeypatch = monkeypatch
        self.data = tmp_path / "data"
        self.plane = plane or SovereignDataPlane(str(self.data / "sovereign"))
        self.store = Path(self.plane.data_dir)
        self.clock = Clock()
        self.fingerprints = {}
        operators = self.store / "operators"
        operators.mkdir(exist_ok=True)
        for user, key_id in self.OPERATORS:
            self.add_operator(user, key_id)
        self.set_roles(roles or {u: ["admin"] for u, _ in self.OPERATORS})
        (tmp_path / "pin").write_text("123456")
        (tmp_path / "pin").chmod(0o600)
        self.engine = self.make_engine()
        ensure_node(self.store)
        monkeypatch.setenv("NGARI_DATA_DIR", str(self.data))

    def add_operator(self, user, key_id, person=None, cn=None):
        cert = self.card.issue(key_id=key_id, cn=cn or user)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        operators = self.store / "operators"
        (operators / f"{user}.pem").write_bytes(self.card.pem())
        (operators / f"{user}.json").write_bytes(
            identity_bytes(user, user.capitalize(), fp, person)
        )
        self.fingerprints[user] = fp
        self.key_ids = {**getattr(self, "key_ids", {}), user: key_id}
        return fp

    def proof(self, user, kind, fingerprint=None):
        """What the card of user signs for an entry of this kind, under this
        node's id: the proof a pin or card check keeps. None when the card in
        its slot has another certificate than fingerprint."""
        auth = CardAuthenticator.from_env(self.store / "operators", self.env(user))
        facts = auth.check(
            self.store,
            b"123456",
            proof_for=(kind, user, ensure_node(self.store)[0]),
        )
        if fingerprint is not None and facts["fingerprint"] != fingerprint:
            return None
        return facts["proof"]

    def set_roles(self, roles):
        (self.store / "roles.json").write_bytes(roles_bytes(roles))

    def make_engine(self, **options):
        defaults = {
            "audit": self.audit,
            "mac_key": lambda: self.plane._audit_mac_key,
            "now": self.clock.now,
            "boot": self.clock.boot,
            "timers": False,
        }
        defaults.update(options)
        return ChangeEngine(self.store, **defaults)

    def audit(self, action, actor, resource, details):
        self.plane.record(action, actor, resource, details)

    def env(self, user):
        return {
            "NGARI_DATA_DIR": str(self.data),
            "NGARI_PKCS11_MODULE": self.card.module,
            "NGARI_PKCS11_TOKEN": self.card.token,
            "NGARI_PKCS11_KEY_ID": self.key_ids[user],
            "NGARI_OPERATOR_AUTH": "card",
        }

    def run(self, module, user, *argv, pin="pin"):
        out, err = io.StringIO(), io.StringIO()
        extra = ["--pin-file", str(self.tmp_path / pin)] if "PIN" in argv else []
        argv = [a for a in argv if a != "PIN"]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = module.cli([*argv, *extra], self.env(user))
        return rc, out.getvalue(), err.getvalue()

    def changes(self, user, *argv):
        return self.run(changes_cli, user, *argv)

    def confirm(self, user, change, code, pin=True):
        """changes confirm with the code in a file of mode 0600, as the command
        asks for it."""
        path = self.tmp_path / "code"
        path.write_text(code + "\n")
        path.chmod(0o600)
        extra = ["PIN"] if pin else []
        return self.changes(user, "confirm", change, "--code-file", str(path), *extra)

    def console(self, user, *argv):
        return self.run(console_cli, user, *argv)

    def draft(self, user, cls, *ops, summary="a change", extra=()):
        rc, out, err = self.changes(
            user, "draft", cls, "--by", user, "--summary", summary, *ops, *extra
        )
        assert rc == 0, err
        return out.splitlines()[0].split()[1]

    def sign(self, user, change, *extra, verb="sign"):
        return self.changes(user, verb, change, "PIN", *extra)

    def entries(self, *actions):
        log = self.store / "audit" / "sovereign_audit.log"
        found = [json.loads(line) for line in log.read_text().splitlines()]
        return [e for e in found if not actions or e["action"] in actions]

    def in_force(self):
        return cs.in_force(self.store, self.plane._audit_mac_key)

    def applied(self, user, cls, *ops, **kw):
        """Draft, sign and apply a change a single signer can make."""
        change = self.draft(user, cls, *ops, **kw)
        rc, _, err = self.sign(user, change)
        assert rc == 0, err
        return change, self.engine.apply(change)


def setop(path, value):
    return ["--set", f"{path}={json.dumps(value)}"]


def addop(path, value):
    return ["--add", f"{path}={json.dumps(value)}"]


def forged_record(
    site, user, request, role, *, after=None, before=None, signed_at=None
):
    """A signature record the card makes for a request without any of the
    command line's checks, filed where the kernel reads it: for the refusals a
    modified command line would meet."""
    from core.kernel.data_plane import changes as ch
    from core.kernel.data_plane.operator_auth import CardAuthenticator

    sha = ch.change_sha256(request)
    now = site.clock.now()
    window = before or ch.stamp(now + timedelta(minutes=30))
    state = {}

    def message_for(u, name, fp, at, nonce):
        state["signed_at"] = signed_at or at
        body = ch.signature_body(
            role,
            sha,
            request["node"],
            u,
            name,
            fp,
            signed_at or at,
            nonce,
            after,
            window,
        )
        state["body"] = body
        return ch.signature_message(body)

    facts = CardAuthenticator.from_env(
        site.store / "operators", site.env(user)
    ).sign_named(message_for, b"123456")
    folder = site.store / "changes" / "signatures" / request["id"]
    folder.mkdir(parents=True, exist_ok=True)
    path = ch.signature_path(site.store, request["id"], role, user)
    path.write_bytes(ch.record_bytes(state["body"], facts["signature"]))
    return path


def filed(site, user, cls, ops, interface_check=None, **overrides):
    """A request as the kernel's code makes it, with fields replaced, filed in
    pending/ (its id and digest change with the fields)."""
    from core.kernel.data_plane import changes as ch

    ident = ch.identities_by_user(site.store)[user]
    grant = overrides.pop("first_grant", None)
    requester = {
        "user": user, "person": ident["person"], "fingerprint": ident["fingerprint"],
    }  # fmt: skip
    try:
        request = ch.make_request(
            site.store, cls, ops, requester, "forged", now=site.clock.now(),
            interface_check=interface_check, first_grant=grant,
        )  # fmt: skip
    except ch.ChangeError:  # a grant on a change that is not a first grant
        request = ch.make_request(
            site.store, cls, ops, requester, "forged", now=site.clock.now(),
            interface_check=interface_check,
        )  # fmt: skip
        request["first_grant"] = grant
    request = {**request, **overrides}
    ch.check_request(request)
    ch.file_request(site.store, request)
    return request
