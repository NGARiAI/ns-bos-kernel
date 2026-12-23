"""Console trust: the openssl driver, CRL import, the chain and revocation
check, its caches, the clock floor and the commands that use them
(docs/CONSOLE_TRUST.md)."""

import datetime as dt
import hashlib
import os
import stat
import subprocess
from datetime import timezone
from pathlib import Path

import pytest
from change_site import Site, addop, setop
from cryptography.hazmat.primitives import hashes, serialization
from tamper import flip_last_byte
from trust_pki import (
    CA,
    NOW,
    driver,
    fips_conf,
    new_key,
    pem,
    pin_operator,
    system_openssl,
)

from core.kernel.data_plane import (
    SovereignDataPlane,
    append_audit,
    console_cli,
    node_id,
    operator_auth,
    pinning,
)
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane import console_trust as ct
from core.kernel.data_plane.pinning import pinning_check

UID = os.geteuid()
HOUR = dt.timedelta(hours=1)
DAY = dt.timedelta(days=1)


def utc_now():
    return dt.datetime.now(timezone.utc)


class Trust:
    """A store directory with trust settings given directly (the version in
    force is not read), the driver on the system openssl and a checker."""

    def __init__(self, tmp_path, monkeypatch, limit=168):
        self.store = tmp_path / "sovereign"
        self.store.mkdir()
        self.tmp = tmp_path
        self.cas: list[str] = []
        self.limit = limit
        self.now = utc_now
        monkeypatch.setattr(ct, "settings_in_force", self._settings)
        self.openssl = driver(tmp_path)
        self.checker = ct.TrustChecker(
            self.store, now=lambda: self.now(), openssl=self.openssl
        )

    def _settings(self, store, mac_key=None):
        return cs.effective(
            {"console": {"trust": {"cas": self.cas, "crl_max_age_hours": self.limit}}}
        )

    def trust(self, *cas):
        for ca in cas:
            ct.stage_cas(self.store, pem(ca.cert))
            self.cas.append(ca.sha)

    def crl(self, data):
        return ct.import_crl(self.store, data, self.now(), self.openssl)

    def refused(self, data):
        with pytest.raises(ct.TrustError) as caught:
            self.crl(data)
        return caught.value.reason

    def leaf(self, ca, cn="operator", **kw):
        return ca.issue(new_key("p256").public_key(), cn=cn, **kw)

    def problem(self, cert, reduces=False):
        return self.checker.problem(cert, reduces)


@pytest.fixture
def trust(tmp_path, monkeypatch):
    return Trust(tmp_path, monkeypatch)


@pytest.fixture(scope="module")
def root():
    return CA("Test Root", "p384")


def import_fresh(trust, *cas):
    for ca in cas:
        trust.crl(ca.crl(number=1))


# -- the driver -------------------------------------------------------------------------------


def test_the_driver_runs_the_absolute_program_with_only_the_conf_in_the_environment(
    tmp_path,
):
    program = tmp_path / "bin" / "openssl"
    program.parent.mkdir()
    program.write_text(
        f'#!/bin/sh\n{{ echo "$0"; echo "$@"; env; }} > {tmp_path}/seen\necho done\n'
    )
    program.chmod(0o755)
    conf = tmp_path / "conf.cnf"
    conf.write_text("")
    conf.chmod(0o600)
    environ = {
        ct.OPENSSL_ENV: str(program),
        ct.CONF_ENV: str(conf),
        "PATH": "/usr/bin",
        "OPENSSL_MODULES": "/elsewhere",
        "LD_PRELOAD": "/x.so",
    }
    result = ct.Openssl(environ, trusted_uid=UID).run("crl", "-noout")
    assert result.out == "done\n"
    lines = (tmp_path / "seen").read_text().splitlines()
    assert lines[0] == str(program)
    assert lines[1] == "crl -provider fips -provider base -propquery fips=yes -noout"
    seen = dict(x.split("=", 1) for x in lines[2:])
    assert seen["PWD"] == "/"
    for added_by_the_shell in ("PWD", "SHLVL", "_", "OLDPWD"):
        seen.pop(added_by_the_shell, None)
    assert seen == {"OPENSSL_CONF": str(conf)}


def test_the_default_provider_arguments_are_the_fips_ones():
    assert ct.FIPS_ARGS == (
        "-provider", "fips", "-provider", "base", "-propquery", "fips=yes"
    )  # fmt: skip
    argv = ct.Openssl({}, trusted_uid=0).argv("verify", "x")
    assert argv[1:] == ["verify", *ct.FIPS_ARGS, "x"]
    assert argv[0] == "/usr/bin/openssl"


@pytest.mark.parametrize(
    "case",
    ["relative", "group", "other", "owner", "directory", "missing", "not a file"],
)
def test_a_program_that_is_not_absolute_or_not_trusted_is_refused(
    tmp_path, monkeypatch, case
):
    folder = tmp_path / "bin"
    folder.mkdir()
    program = folder / "openssl"
    program.write_text("#!/bin/sh\necho ok\n")
    program.chmod(0o755)
    uid = UID
    path = str(program)
    if case == "relative":
        path = "bin/openssl"
        monkeypatch.chdir(tmp_path)  # where the relative name would be found
    elif case == "group":
        program.chmod(0o775)
    elif case == "other":
        program.chmod(0o757)
    elif case == "owner":
        uid = UID + 1
    elif case == "directory":
        folder.chmod(0o777)
    elif case == "missing":
        path = str(folder / "absent")
    elif case == "not a file":
        path = str(folder)
    tool = ct.Openssl({ct.OPENSSL_ENV: path}, trusted_uid=uid)
    with pytest.raises(ct.TrustError):
        tool.argv("version")
    folder.chmod(0o755)
    program.chmod(0o755)
    assert ct.Openssl({ct.OPENSSL_ENV: str(program)}, trusted_uid=UID).argv("version")


def test_a_configuration_that_others_can_write_is_refused(tmp_path):
    conf = tmp_path / "c.cnf"
    conf.write_text("")
    conf.chmod(0o666)
    tmp_path.chmod(0o755)
    with pytest.raises(ct.TrustError, match="the openssl configuration is not owned"):
        ct.Openssl(
            {ct.OPENSSL_ENV: system_openssl(tmp_path), ct.CONF_ENV: str(conf)},
            trusted_uid=UID,
        ).run("version")


def test_the_program_is_checked_each_time_it_runs(tmp_path):
    program = tmp_path / "openssl"
    program.write_text("#!/bin/sh\necho ok\n")
    program.chmod(0o755)
    conf = tmp_path / "c.cnf"
    conf.write_text("")
    conf.chmod(0o600)
    tool = ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)}, trusted_uid=UID
    )
    assert tool.run("x").out == "ok\n"
    program.chmod(0o777)
    with pytest.raises(ct.TrustError):
        tool.run("x")


def test_a_program_that_hangs_or_floods_or_cannot_run_is_refused(tmp_path):
    conf = tmp_path / "c.cnf"
    conf.write_text("")
    conf.chmod(0o600)

    def tool(script, **kw):
        program = tmp_path / "p"
        program.write_text(script)
        program.chmod(0o755)
        return ct.Openssl(
            {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)},
            trusted_uid=UID,
            **kw,
        )

    with pytest.raises(ct.TrustError, match="in time"):
        tool("#!/bin/sh\nexec sleep 5\n", timeout=0.3).run("x")
    with pytest.raises(ct.TrustError, match="more than is read"):
        tool("#!/bin/sh\nhead -c 2000000 /dev/zero\n").run("x")
    with pytest.raises(ct.TrustError, match="more than is read"):
        tool("#!/bin/sh\nhead -c 2000000 /dev/zero >&2\n").run("x")
    with pytest.raises(ct.TrustError, match="could not be run"):
        tool("not a program\n").run("x")


def test_the_default_configuration_is_the_kernels_own_file():
    assert ct.DEFAULT_CONF == "/etc/ns-bos/kernel-openssl.cnf"
    tool = ct.Openssl({}, trusted_uid=0)
    with pytest.raises(ct.TrustError, match="configuration"):
        tool.run("version")  # the file is not there


def test_the_verifier_output_is_read_strictly():
    ok = ct.Result(0, "leaf.pem: OK\n", "")
    assert ct.verify_reason(ok, "leaf.pem") is None
    for bad in (
        ct.Result(0, "leaf.pem: OK\nextra\n", ""),
        ct.Result(0, "other.pem: OK\n", ""),
        ct.Result(1, "leaf.pem: OK\n", ""),
        ct.Result(
            0, "leaf.pem: OK\n", "error 23 at 0 depth lookup: certificate revoked\n"
        ),
        ct.Result(0, "", ""),
        ct.Result(2, "", "garbage"),
    ):
        assert ct.verify_reason(bad, "leaf.pem") is not None
    cases = {
        23: "revoked", 66: "weak key", 67: "weak key", 68: "weak key",
        9: "certificate dates", 10: "certificate dates",
        11: "revocation stale", 12: "revocation stale",
        3: "revocation missing", 20: "chain", 7: "chain",
    }  # fmt: skip
    for number, reason in cases.items():
        text = f"error {number} at 0 depth lookup: x\nerror leaf.pem: verification failed\n"
        assert ct.verify_reason(ct.Result(2, "", text), "leaf.pem") == reason
    both = "error 3 at 0 depth lookup: x\nerror 23 at 1 depth lookup: y\n"
    assert ct.verify_reason(ct.Result(2, "", both), "leaf.pem") == "revoked"


# -- the check of a certificate ---------------------------------------------------------------


@pytest.mark.parametrize("kind,digest", [
    ("rsa3072", hashes.SHA256()), ("p256", hashes.SHA256()), ("p384", hashes.SHA384()),
])  # fmt: skip
def test_a_certificate_that_chains_to_the_bundle_and_is_not_revoked_is_accepted(
    trust, kind, digest
):
    ca = CA(f"Root {kind}", kind, digest=digest)
    trust.trust(ca)
    import_fresh(trust, ca)
    assert trust.problem(trust.leaf(ca)) is None


def test_a_chain_through_an_intermediate_needs_the_crl_of_each_ca(trust, root):
    inter = CA("Intermediate", "p256", parent=root)
    trust.trust(root, inter)
    leaf = trust.leaf(inter)
    assert trust.problem(leaf) == "revocation missing"
    trust.crl(inter.crl(number=1))
    assert trust.problem(leaf) == "revocation missing"  # the root's CRL is not held
    trust.crl(root.crl(number=1))
    assert trust.problem(leaf) is None
    trust.crl(root.crl(number=2, revoked=[inter.cert.serial_number]))
    assert trust.problem(leaf) == "revoked"


def test_a_revoked_leaf_is_refused_and_one_not_on_the_list_is_not(trust, root):
    trust.trust(root)
    bad, good = trust.leaf(root, "bad"), trust.leaf(root, "good")
    trust.crl(root.crl(number=1, revoked=[bad.serial_number]))
    assert trust.problem(bad) == "revoked"
    assert trust.problem(good) is None


def test_a_certificate_from_a_ca_outside_the_bundle_is_refused(trust, root):
    other = CA("Other Root", "p256")
    trust.trust(root)
    import_fresh(trust, root)
    assert trust.problem(trust.leaf(other)) == "chain"


def test_a_ca_that_is_staged_but_not_named_by_the_settings_admits_nothing(trust, root):
    ct.stage_cas(trust.store, pem(root.cert))
    assert set(ct.read_bundle(trust.store)) == {root.sha}
    assert trust.problem(trust.leaf(root)) == "chain"
    trust.cas.append(root.sha)
    trust.crl(root.crl(number=1))
    trust.checker.drop()
    assert trust.problem(trust.leaf(root)) is None


def test_a_leaf_signed_by_a_key_that_is_not_the_cas_is_refused(trust, root):
    impostor = CA("Test Root", "p384")  # the same name, another key
    trust.trust(root)
    import_fresh(trust, root)
    assert trust.problem(trust.leaf(impostor)) == "chain"


def test_a_certificate_outside_its_dates_is_refused(trust, root):
    trust.trust(root)
    import_fresh(trust, root)
    late = trust.leaf(root)
    trust.now = lambda: utc_now() + 40 * DAY
    trust.checker.drop()
    trust.crl(root.crl(number=2, last=trust.now() - HOUR, next_=trust.now() + 3 * DAY))
    assert trust.problem(late) == "certificate dates"


def cli_signed_leaf(trust, ca, digest):
    """A client certificate the system openssl signs with the named digest,
    which the `cryptography` library will not do for SHA-1 or MD5."""
    from cryptography import x509

    work = trust.tmp / f"leaf-{digest}"
    work.mkdir()
    plain = serialization.NoEncryption()
    key = new_key("p256")
    (work / "ca.pem").write_bytes(pem(ca.cert))
    (work / "ca.key").write_bytes(
        ca.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, plain
        )
    )
    (work / "leaf.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, plain
        )
    )
    (work / "ext").write_text(
        "extendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n"
    )
    env = {"OPENSSL_CONF": str(trust.tmp / "openssl.cnf")}
    steps = [
        ["req", "-new", "-key", "leaf.key", "-subj", "/CN=weak", "-out", "leaf.csr"],
        ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", f"-{digest}",
         "-set_serial", "7", "-days", "10", "-extfile", "ext", "-out", "leaf.pem"],
    ]  # fmt: skip
    for step in steps:
        done = subprocess.run(
            ["/usr/bin/openssl", *step],
            cwd=work,
            env=env,
            capture_output=True,
            check=False,
        )
        if done.returncode != 0:
            pytest.skip(f"this openssl will not sign with {digest}")
    leaf = x509.load_pem_x509_certificate((work / "leaf.pem").read_bytes())
    assert leaf.signature_hash_algorithm.name == digest
    return leaf


@pytest.mark.parametrize("digest", ["sha1", "md5"])
def test_a_chain_signed_with_sha1_or_md5_is_refused(trust, digest):
    ca = CA(f"Root For {digest}", "rsa3072")
    trust.trust(ca)
    import_fresh(trust, ca)
    assert trust.problem(trust.leaf(ca)) is None  # the same CA, a SHA-2 leaf
    assert trust.problem(cli_signed_leaf(trust, ca, digest)) == "weak key"


def test_a_key_under_112_bits_is_refused(trust):
    ca = CA("Weak Key Root", "p256")
    trust.trust(ca)
    import_fresh(trust, ca)
    small = ca.issue(new_key("rsa1024").public_key(), cn="small")
    assert trust.problem(small) == "weak key"


def test_a_chain_signed_with_sha1_or_md5_fails_under_the_fips_provider(
    tmp_path, monkeypatch
):
    conf = fips_conf(tmp_path)
    if conf is None:
        pytest.skip("not run in the FIPS test environment")
    trust = Trust(tmp_path, monkeypatch)
    trust.openssl = ct.Openssl(
        {ct.OPENSSL_ENV: system_openssl(tmp_path), ct.CONF_ENV: str(conf)},
        trusted_uid=UID,
    )
    trust.checker = ct.TrustChecker(trust.store, now=utc_now, openssl=trust.openssl)
    good = CA("FIPS Root", "rsa3072")
    trust.trust(good)
    trust.crl(good.crl(number=1))
    assert trust.problem(trust.leaf(good)) is None
    for digest in ("sha1", "md5"):
        assert trust.problem(cli_signed_leaf(trust, good, digest)) == "weak key"


def test_the_chain_check_runs_the_verifier_with_strict_level_2_and_only_the_bundle(
    trust, root, tmp_path
):
    log = tmp_path / "argv"
    program = tmp_path / "bin" / "openssl"
    program.parent.mkdir()
    program.write_text(
        f'#!/bin/sh\necho "$@" >> {log}\nfor a; do last=$a; done\necho "$last: OK"\n'
    )
    program.chmod(0o755)
    environ = {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(tmp_path / "openssl.cnf")}
    trust.checker._openssl = ct.Openssl(environ, trusted_uid=UID)
    trust.trust(root)
    trust.crl(root.crl(number=1))
    assert trust.problem(trust.leaf(root)) is None
    fixed = log.read_text().split()
    assert fixed[:7] == ["verify", *ct.FIPS_ARGS]
    tail = " ".join(fixed[7:])
    assert tail.startswith("-x509_strict -purpose sslclient -auth_level 2 -attime ")
    assert " -crl_check_all -CRLfile " in tail and " -CAfile " in tail
    assert tail.endswith("-no-CApath -no-CAstore " + fixed[-1]) and fixed[-1].endswith(
        "leaf.pem"
    )


# -- freshness ---------------------------------------------------------------------------------


def test_a_crl_past_next_update_refuses_every_session(trust, root):
    trust.trust(root)
    start = utc_now()
    trust.crl(root.crl(number=1, last=start - 2 * DAY, next_=start + 2 * HOUR))
    leaf = trust.leaf(root)
    assert trust.problem(leaf) is None
    trust.now = lambda: start + 3 * HOUR
    assert trust.problem(leaf) == "revocation stale"
    trust.now = lambda: start + 2 * HOUR - dt.timedelta(minutes=1)
    assert trust.problem(leaf) is None


def test_a_crl_older_than_the_age_limit_refuses_every_session(tmp_path, monkeypatch):
    trust = Trust(tmp_path, monkeypatch, limit=24)
    root = CA("Age Root", "p256")
    trust.trust(root)
    trust.crl(root.crl(number=1, last=NOW - 23 * HOUR, next_=NOW + 30 * DAY))
    leaf = trust.leaf(root)
    assert trust.problem(leaf) is None
    trust.now = lambda: utc_now() + 2 * HOUR
    assert trust.problem(leaf) == "revocation stale"


def test_a_crl_that_is_not_valid_yet_is_stale(trust, root):
    trust.trust(root)
    path = ct.crl_path(trust.store, root.sha)
    ct.make_private_dir(path.parent)
    path.write_bytes(root.crl(number=1, last=NOW + 2 * HOUR, next_=NOW + 4 * DAY))
    assert trust.problem(trust.leaf(root)) == "revocation stale"


def test_no_crl_is_revocation_missing(trust, root):
    trust.trust(root)
    assert trust.problem(trust.leaf(root)) == "revocation missing"


def test_exposure_reducing_changes_apply_with_stale_crls(trust, root):
    trust.trust(root)
    trust.crl(root.crl(number=1, last=NOW - 2 * DAY, next_=NOW + 2 * HOUR))
    leaf = trust.leaf(root)
    trust.now = lambda: utc_now() + DAY
    assert trust.problem(leaf) == "revocation stale"
    assert trust.problem(leaf, reduces=True) is None
    trust.checker.drop()
    other = CA("No Crl Root", "p256")
    trust.trust(other)
    assert trust.problem(trust.leaf(other)) == "revocation missing"
    assert trust.problem(trust.leaf(other), reduces=True) is None


def test_a_revoked_certificate_is_refused_even_when_the_crl_is_stale(trust, root):
    trust.trust(root)
    bad = trust.leaf(root)
    trust.crl(
        root.crl(
            number=1,
            last=NOW - 2 * DAY,
            next_=NOW + 2 * HOUR,
            revoked=[bad.serial_number],
        )
    )
    trust.now = lambda: utc_now() + DAY
    assert trust.problem(bad, reduces=True) == "revoked"


def test_any_error_in_the_check_refuses(trust, root, monkeypatch):
    trust.trust(root)
    import_fresh(trust, root)
    leaf = trust.leaf(root)

    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(ct.TrustChecker, "_verify", boom)
    assert trust.problem(leaf) == "chain"


# -- import ------------------------------------------------------------------------------------


def test_an_older_crl_is_refused(trust, root):
    trust.trust(root)
    trust.crl(root.crl(number=5))
    assert trust.refused(root.crl(number=4)) == "older"
    assert trust.refused(root.crl(number=5, last=NOW - 2 * HOUR)) == "older"
    assert trust.refused(root.crl(number=3, last=NOW)) == "older"
    assert trust.refused(root.crl(number=6, last=NOW - 3 * HOUR)) == "older"
    assert trust.crl(root.crl(number=6, last=NOW - HOUR)).number == 6
    held = ct.held_crls(trust.store)[root.sha]
    assert held.number == 6


def test_the_same_crl_can_be_imported_again(trust, root):
    trust.trust(root)
    data = root.crl(number=5)
    trust.crl(data)
    assert trust.crl(data).number == 5


def test_a_crl_with_the_held_number_and_other_content_is_refused(trust, root):
    trust.trust(root)
    trust.crl(root.crl(number=5))
    assert trust.refused(root.crl(number=5, revoked=[99])) == "older"


def test_a_crl_without_a_number_is_refused(trust, root):
    trust.trust(root)
    assert trust.refused(root.crl(with_number=False)) == "no number"
    assert not ct.held_crls(trust.store)


def test_a_delta_crl_is_refused(trust, root):
    trust.trust(root)
    assert trust.refused(root.crl(number=3, delta=True)) == "delta"


def test_a_file_that_is_not_a_crl_is_refused(trust):
    assert trust.refused(b"not a crl") == "not a CRL"
    assert trust.refused(b"") == "not a CRL"


def test_a_crl_not_signed_by_a_bundle_ca_is_refused(trust, root):
    other = CA("Other CA", "p256")
    impostor = CA("Test Root", "p384")
    trust.trust(root)
    assert trust.refused(other.crl(number=1)) == "signature"
    assert trust.refused(impostor.crl(number=1)) == "signature"  # the same name
    forged = root.crl(number=1, signer=impostor)
    assert trust.refused(forged) == "signature"
    assert not ct.held_crls(trust.store)


def test_a_crl_of_a_ca_the_settings_do_not_name_is_refused(trust, root):
    ct.stage_cas(trust.store, pem(root.cert))
    assert trust.refused(root.crl(number=1)) == "signature"


def test_a_crl_past_next_update_is_refused_at_import(trust, root):
    trust.trust(root)
    assert (
        trust.refused(root.crl(number=1, last=NOW - 3 * DAY, next_=NOW - HOUR))
        == "expired"
    )
    assert (
        trust.refused(root.crl(number=1, next_=NOW + DAY, last=NOW + HOUR * 3))
        == "not yet valid"
    )


def test_an_import_with_a_driver_that_cannot_run_keeps_nothing(trust):
    # the import's signature check runs through the driver: a driver that fails
    # to run refuses the import and keeps nothing
    ca = CA("Run Root", "p256")
    trust.trust(ca)
    trust.openssl = ct.Openssl(
        {ct.OPENSSL_ENV: str(trust.tmp / "absent"), ct.CONF_ENV: "/nonexistent"},
        trusted_uid=UID,
    )
    with pytest.raises(ct.TrustError):
        ct.import_crl(trust.store, ca.crl(number=1), utc_now(), trust.openssl)
    assert not ct.held_crls(trust.store)


def test_the_import_writes_a_private_file_named_by_the_issuer(trust, root):
    trust.trust(root)
    done = trust.crl(root.crl(number=9, revoked=[1, 2, 3]))
    assert done.issuer == root.sha and done.number == 9 and done.revoked == 3
    path = ct.crl_path(trust.store, root.sha)
    assert path.read_bytes() and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert done.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_pem_crl_is_kept_as_der(trust, root):
    from cryptography import x509

    trust.trust(root)
    der = root.crl(number=2)
    text = x509.load_der_x509_crl(der).public_bytes(serialization.Encoding.PEM)
    trust.crl(text)
    assert ct.crl_path(trust.store, root.sha).read_bytes() == der


def test_two_cas_with_one_name_are_told_apart_by_the_signature(trust):
    one, two = CA("Twin", "p256"), CA("Twin", "p256")
    trust.trust(one, two)
    assert trust.crl(two.crl(number=1)).issuer == two.sha
    assert trust.crl(one.crl(number=1)).issuer == one.sha


def test_the_bundle_takes_ca_certificates_only_and_keeps_each_once(trust, root):
    leaf = trust.leaf(root)
    with pytest.raises(ct.TrustError, match="not a CA"):
        ct.stage_cas(trust.store, pem(leaf))
    with pytest.raises(ct.TrustError, match="no PEM"):
        ct.stage_cas(trust.store, b"x")
    ct.stage_cas(trust.store, pem(root.cert) + pem(root.cert))
    ct.stage_cas(trust.store, pem(root.cert))
    assert list(ct.read_bundle(trust.store)) == [root.sha]
    bundle = ct.bundle_path(trust.store)
    bundle.write_bytes(b"junk")
    with pytest.raises(ct.TrustError):
        ct.read_bundle(trust.store)


# -- caches ------------------------------------------------------------------------------------


def test_a_revoked_certificate_is_refused_at_the_next_call_after_import(trust, root):
    trust.trust(root)
    trust.crl(root.crl(number=1))
    leaf = trust.leaf(root)
    assert trust.problem(leaf) is None
    trust.crl(root.crl(number=2, revoked=[leaf.serial_number]))
    assert trust.problem(leaf) == "revoked"


def test_the_path_result_is_kept_for_60_seconds_and_ends_when_a_file_changes(
    trust, root, monkeypatch
):
    trust.trust(root)
    trust.crl(root.crl(number=1))
    clock = [1000.0]
    trust.checker._monotonic = lambda: clock[0]
    calls = []
    real = ct.TrustChecker._verify
    monkeypatch.setattr(
        ct.TrustChecker, "_verify", lambda self, *a: calls.append(1) or real(self, *a)
    )
    leaf = trust.leaf(root)
    assert trust.problem(leaf) is None and trust.problem(leaf) is None
    assert len(calls) == 1
    clock[0] += 59
    trust.problem(leaf)
    assert len(calls) == 1
    clock[0] += 1  # the 60th second
    trust.problem(leaf)
    assert len(calls) == 2
    trust.problem(leaf)
    assert len(calls) == 2
    trust.checker.drop()
    trust.problem(leaf)
    assert len(calls) == 3
    trust.crl(root.crl(number=2))  # a changed CRL file
    trust.problem(leaf)
    assert len(calls) == 4
    for touch in (
        trust.store / "roles.json",
        trust.store / "operators" / "a.pem",
        cs.current_path(trust.store),
    ):
        touch.parent.mkdir(parents=True, exist_ok=True)
        touch.write_text("1")
        trust.problem(leaf)
        n = len(calls)
        touch.write_text("22")
        trust.problem(leaf)
        assert len(calls) == n + 1, touch


def test_a_failed_result_is_not_kept_past_a_new_crl(trust, root):
    trust.trust(root)
    leaf = trust.leaf(root)
    assert trust.problem(leaf) == "revocation missing"
    trust.crl(root.crl(number=1))
    assert trust.problem(leaf) is None


def test_the_cache_does_not_hide_a_stale_crl(trust, root):
    trust.trust(root)
    trust.crl(root.crl(number=1, last=NOW - HOUR, next_=NOW + 2 * HOUR))
    leaf = trust.leaf(root)
    assert trust.problem(leaf) is None
    trust.now = lambda: utc_now() + 3 * HOUR
    assert trust.problem(leaf) == "revocation stale"


# -- the engine hook, with the real change flow ---------------------------------------------------


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


def approver_grant(site):
    change = site.draft(
        "alice", "console.roles",
        "--set", '/console/roles/carol=["console-approver"]',
        extra=["--second", "bob", "--witnessed-by", "J. Witness"],
    )  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    assert site.sign("bob", change, verb="approve")[0] == 0
    site.engine.apply(change)


def two_person(site, cls, *ops):
    change = site.draft("alice", cls, *ops)
    assert site.sign("alice", change)[0] == 0
    rc, _, err = site.sign("carol", change, verb="approve")
    assert rc == 0, err
    return change


def one_person(site, cls, *ops):
    change = site.draft("alice", cls, *ops)
    assert site.sign("alice", change)[0] == 0
    return change


def refused_reason(site, change):
    from core.kernel.data_plane import changes as ch

    with pytest.raises(ch.Refusal) as caught:
        site.engine.apply(change)
    return caught.value.reason


class Pki:
    """A site whose operators hold certificates a test CA issued, with the CA
    trusted by the version in force."""

    def __init__(self, site, monkeypatch, tmp_path, kind="p384"):
        self.site, self.ca = site, CA("Site Root", kind)
        self.tmp = tmp_path
        approver_grant(site)
        for user, key_id in site.OPERATORS:
            pin_operator(site, user, key_id, self.ca)
        site.applied("alice", "console.session", "--set", '/console/banner="x"')
        self.openssl = driver(tmp_path)
        system_driver(monkeypatch)
        plain = site.env
        site.env = lambda user: {
            **plain(user),
            ct.OPENSSL_ENV: system_openssl(tmp_path),
            ct.CONF_ENV: str(tmp_path / "openssl.cnf"),
        }
        self.checker = ct.TrustChecker(
            site.store, mac_key=lambda: site.plane._audit_mac_key, openssl=self.openssl
        )
        site.engine = site.make_engine(
            trust_check=self.checker.trust_check,
            clock_check=ct.make_clock_check(site.store),
        )

    def add_ca(self):
        change = two_person(
            self.site, "console.trust", *addop("/console/trust/cas", self.ca.sha)
        )
        ct.stage_cas(self.site.store, pem(self.ca.cert))
        self.site.engine.apply(change)

    def import_crl(self, data):
        """Import through the command, which records the entry."""
        path = self.tmp / f"crl-{len(data)}-{hashlib.sha256(data).hexdigest()[:8]}.crl"
        path.write_bytes(data)
        rc, out, err = self.site.console("alice", "crl", "import", str(path))
        if rc != 0:
            self.last = out + err
            return None
        return self.site.entries("console_crl_imported")[-1]["details"]

    def refusal(self, data):
        """The reason the command gave for a CRL it refused."""
        before = len(self.site.entries("console_crl_refused"))
        assert self.import_crl(data) is None
        found = self.site.entries("console_crl_refused")
        assert len(found) == before + 1
        return found[-1]["details"]["reason"]

    def banner(self, text):
        change = self.site.draft(
            "alice", "console.session", "--set", f'/console/banner="{text}"'
        )
        assert self.site.sign("alice", change)[0] == 0
        return change


@pytest.fixture
def pki(site, monkeypatch, tmp_path):
    made = Pki(site, monkeypatch, tmp_path)
    made.add_ca()
    return made


def test_the_engine_refuses_signers_while_no_crl_is_held_and_accepts_after_the_import(
    pki,
):
    change = pki.banner("one")
    assert refused_reason(pki.site, change) == "revocation missing"
    pki.import_crl(pki.ca.crl(number=1))
    assert pki.site.engine.apply(change)["to_version"] >= 1


def test_a_revoked_signer_is_refused_by_the_engine_at_the_next_apply(pki):
    pki.import_crl(pki.ca.crl(number=1))
    first = pki.banner("one")
    assert pki.site.engine.apply(first)
    second = pki.banner("two")
    revoked = pki.site.fingerprints["alice"]
    pinned = ct.load_pinned(pki.site.store / "operators")
    serial = pinned[revoked].serial_number
    pki.import_crl(pki.ca.crl(number=2, revoked=[serial]))
    assert refused_reason(pki.site, second) == "revoked"


def test_a_pinned_certificate_outside_the_bundle_is_refused(
    site, monkeypatch, tmp_path
):
    made = Pki(site, monkeypatch, tmp_path)
    other = CA("Outside Root", "p256")
    change = two_person(site, "console.trust", *addop("/console/trust/cas", other.sha))
    ct.stage_cas(site.store, pem(other.cert))
    site.engine.apply(change)  # the operators' CA is not in the bundle
    assert (
        made.checker.trust_check(site.store, "alice", site.fingerprints["alice"], False)
        == "chain"
    )


def test_a_trust_check_with_no_ca_named_checks_nothing_and_a_missing_bundle_refuses(
    site, monkeypatch, tmp_path
):
    made = Pki(site, monkeypatch, tmp_path)
    fp = site.fingerprints["alice"]
    assert made.checker.trust_check(site.store, "alice", fp, False) is None
    made.add_ca()
    ct.bundle_path(site.store).unlink()
    assert made.checker.trust_check(site.store, "alice", fp, False) == "chain"


def test_a_new_console_version_ends_the_cached_result(pki):
    start = utc_now()
    pki.import_crl(pki.ca.crl(number=1, last=start - 30 * HOUR, next_=start + 3 * DAY))
    fp = pki.site.fingerprints["alice"]
    assert pki.checker.trust_check(pki.site.store, "alice", fp, False) is None
    change = one_person(
        pki.site, "console.trust", *setop("/console/trust/crl_max_age_hours", 24)
    )
    pki.site.engine.apply(change)
    # the 30 hour old list is over the new limit
    assert pki.checker.trust_check(pki.site.store, "alice", fp, False) == (
        "revocation stale"
    )


def test_the_version_in_force_is_read_from_the_log_not_the_pointer(pki, monkeypatch):
    start = utc_now()
    pki.import_crl(pki.ca.crl(number=1, last=start - 30 * HOUR, next_=start + 3 * DAY))
    fp = pki.site.fingerprints["alice"]
    assert pki.checker.trust_check(pki.site.store, "alice", fp, False) is None
    monkeypatch.setattr(cs, "write_pointer", lambda store, number: None)
    change = one_person(
        pki.site, "console.trust", *setop("/console/trust/crl_max_age_hours", 24)
    )
    pki.site.engine.apply(change)  # the pointer file still names the old version
    assert pki.checker.trust_check(pki.site.store, "alice", fp, False) == (
        "revocation stale"
    )


# -- crl_reset -------------------------------------------------------------------------------------


def test_crl_reset_needs_two_persons_and_then_admits_the_next_import(pki):
    store, key = pki.site.store, pki.site.plane._audit_mac_key
    assert pki.import_crl(pki.ca.crl(number=5))["number"] == 5
    old = pki.ca.crl(number=2)
    assert pki.refusal(old) == "older"
    rc, out, err = pki.site.console(
        "alice", "crl", "reset", pki.ca.sha, "--by", "alice"
    )
    assert rc == 0, err
    change = out.splitlines()[0].split()[1]
    assert "two persons" in out
    assert pki.site.sign("alice", change)[0] == 0
    assert refused_reason(pki.site, change) == "unsigned"  # one signer is not enough
    assert pki.site.sign("carol", change, verb="approve")[0] == 0
    pki.site.engine.apply(change)
    assert ct.reset_pending(store, pki.ca.sha, key) == change
    assert pki.import_crl(old)["reset_change"] == change
    assert ct.reset_pending(store, pki.ca.sha, key) is None
    assert pki.refusal(pki.ca.crl(number=1)) == "older"  # used up


def test_a_reset_for_one_issuer_does_not_admit_another(pki):
    other = CA("Second Root", "p256")
    store, key = pki.site.store, pki.site.plane._audit_mac_key
    pki.import_crl(pki.ca.crl(number=1))
    change = two_person(
        pki.site, "console.trust", *addop("/console/trust/crl_reset", other.sha)
    )
    pki.site.engine.apply(change)
    assert ct.reset_pending(store, other.sha, key) == change
    assert ct.reset_pending(store, pki.ca.sha, key) is None


def test_removing_and_adding_a_reset_again_arms_it_again(pki):
    store, key = pki.site.store, pki.site.plane._audit_mac_key
    pki.import_crl(pki.ca.crl(number=5))
    first = two_person(
        pki.site, "console.trust", *addop("/console/trust/crl_reset", pki.ca.sha)
    )
    pki.site.engine.apply(first)
    assert pki.import_crl(pki.ca.crl(number=3))["reset_change"] == first
    assert ct.reset_pending(store, pki.ca.sha, key) is None
    # a later change leaves the reset where it is, used up
    pki.site.engine.apply(pki.banner("one"))
    assert ct.reset_pending(store, pki.ca.sha, key) is None
    drop = one_person(
        pki.site,
        "console.trust",
        "--remove",
        f'/console/trust/crl_reset="{pki.ca.sha}"',
    )
    pki.site.engine.apply(drop)
    assert ct.reset_pending(store, pki.ca.sha, key) is None
    again = two_person(
        pki.site, "console.trust", *addop("/console/trust/crl_reset", pki.ca.sha)
    )
    pki.site.engine.apply(again)
    assert ct.reset_pending(store, pki.ca.sha, key) == again
    assert pki.import_crl(pki.ca.crl(number=2))["reset_change"] == again


# -- the commands ----------------------------------------------------------------------------------


def run_cli(args, env, tmp_path):
    import contextlib
    import io

    o, e = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        rc = console_cli.cli(args, env)
    return rc, o.getvalue(), e.getvalue()


def system_driver(monkeypatch):
    """Commands build their own driver from the environment; this one asks for
    the default provider, as the host has no FIPS provider installed, and trusts
    the running user."""
    real = ct.Openssl.__init__

    def init(self, environ=None, **kw):
        kw.setdefault("providers", ("-provider", "default"))
        kw.setdefault("trusted_uid", UID)
        real(self, environ, **kw)

    monkeypatch.setattr(ct.Openssl, "__init__", init)


@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    """A store with no card gate, one trusted CA and the driver pointed at the
    system openssl with the default provider (the shipped one asks for the FIPS
    provider)."""
    data = tmp_path / "data"
    plane = SovereignDataPlane(str(data / "sovereign"))
    store = Path(plane.data_dir)
    conf = tmp_path / "openssl.cnf"
    driver(tmp_path)
    system_driver(monkeypatch)
    env = {
        "NGARI_DATA_DIR": str(data),
        ct.OPENSSL_ENV: system_openssl(tmp_path),
        ct.CONF_ENV: str(conf),
    }
    root = CA("Command Root", "p256")
    monkeypatch.setattr(
        ct,
        "settings_in_force",
        lambda store, mac_key=None: cs.effective(
            {"console": {"trust": {"cas": [root.sha]}}}
        ),
    )
    ct.stage_cas(store, pem(root.cert))
    return store, env, root


def actions(store, *names):
    import json

    log = store / "audit" / "sovereign_audit.log"
    if not log.exists():
        return []
    found = [json.loads(x) for x in log.read_text().splitlines()]
    return [e for e in found if e["action"] in names]


def test_crl_import_records_each_file_and_refuses_with_a_status(cli_env, tmp_path):
    store, env, root = cli_env
    good, old, nonum = (tmp_path / n for n in ("good.crl", "old.crl", "nonum.crl"))
    good.write_bytes(root.crl(number=5, revoked=[7, 8]))
    old.write_bytes(root.crl(number=4))
    nonum.write_bytes(root.crl(with_number=False))
    rc, out, _err = run_cli(["crl", "import", str(good)], env, tmp_path)
    assert rc == 0 and "imported" in out and "2 revoked" in out
    (done,) = actions(store, "console_crl_imported")
    assert done["resource"] == root.sha and done["actor"] == "local"
    assert done["details"]["number"] == 5 and done["details"]["revoked"] == 2
    assert set(done["details"]) == {
        "number",
        "this_update",
        "next_update",
        "sha256",
        "revoked",
    }
    rc, out, _err = run_cli(
        ["crl", "import", str(old), str(nonum), str(good)], env, tmp_path
    )
    assert rc == 1 and out.count("refused") == 2 and "imported" in out
    refused = actions(store, "console_crl_refused")
    assert [(e["details"]["reason"], e["resource"]) for e in refused] == [
        ("older", root.sha), ("no number", root.sha),
    ]  # fmt: skip
    assert len(actions(store, "console_crl_imported")) == 2


def test_crl_import_names_a_file_that_is_not_a_crl_and_one_that_is_not_there(
    cli_env, tmp_path
):
    store, env, _ = cli_env
    junk = tmp_path / "junk"
    junk.write_bytes(b"junk")
    rc, out, _ = run_cli(
        ["crl", "import", str(junk), str(tmp_path / "none")], env, tmp_path
    )
    assert rc == 1 and out.count("refused (not a CRL)") == 2
    assert [e["resource"] for e in actions(store, "console_crl_refused")] == ["-", "-"]


def test_the_import_entry_holds_nothing_but_numbers_and_digests(cli_env, tmp_path):
    store, env, root = cli_env
    path = tmp_path / "a.crl"
    path.write_bytes(root.crl(number=3))
    run_cli(["crl", "import", str(path)], env, tmp_path)
    text = (store / "audit" / "sovereign_audit.log").read_text()
    assert str(path) not in text and "BEGIN" not in text


def test_trust_show_lists_cas_crls_and_the_clock_floor(cli_env, tmp_path):
    _store, env, root = cli_env
    rc, out, _ = run_cli(["trust", "show"], env, tmp_path)
    assert rc == 0 and f"CA {root.sha} trusted" in out and "CRL: none held" in out
    assert "clock floor:" in out
    path = tmp_path / "a.crl"
    path.write_bytes(root.crl(number=3, revoked=[1]))
    run_cli(["crl", "import", str(path)], env, tmp_path)
    rc, out, _ = run_cli(["trust", "show"], env, tmp_path)
    assert "CRL number 3" in out and "fresh" in out and "1 revoked" in out
    assert "CRL age limit: 168 hours" in out


def test_trust_stage_adds_cas_that_trust_nothing(cli_env, tmp_path):
    _store, env, _root = cli_env
    extra = CA("Staged Root", "p256")
    path = tmp_path / "ca.pem"
    path.write_bytes(pem(extra.cert))
    rc, out, _ = run_cli(["trust", "stage", str(path)], env, tmp_path)
    assert rc == 0 and f"staged {extra.sha}" in out
    rc, out, _ = run_cli(["trust", "show"], env, tmp_path)
    assert f"CA {extra.sha} staged only" in out
    path.write_bytes(b"x")
    rc, _out, _err = run_cli(["trust", "stage", str(path)], env, tmp_path)
    assert rc == 1


def test_crl_reset_refuses_an_issuer_that_is_not_a_digest(cli_env, tmp_path):
    _store, env, _ = cli_env
    rc, _, err = run_cli(["crl", "reset", "abc", "--by", "alice"], env, tmp_path)
    assert rc == 1 and "SHA-256" in err


def test_crl_import_that_cannot_keep_the_file_says_so_and_records_nothing(
    cli_env, tmp_path, monkeypatch
):
    store, env, root = cli_env
    path = tmp_path / "a.crl"
    path.write_bytes(root.crl(number=3))

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(ct, "import_crl", full)
    rc, out, err = run_cli(["crl", "import", str(path)], env, tmp_path)
    assert rc == 1 and "could not be kept" in err and "nothing was changed" in err
    assert out == ""
    assert not actions(store, "console_crl_imported", "console_crl_refused")


def test_a_refused_crl_whose_entry_cannot_be_written_fails_and_says_so(
    cli_env, tmp_path, monkeypatch
):
    store, env, _root = cli_env
    junk = tmp_path / "junk"
    junk.write_bytes(b"junk")

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(console_cli, "append_audit", full)
    rc, _out, err = run_cli(["crl", "import", str(junk)], env, tmp_path)
    assert rc == 1 and "the audit entry could not be written" in err
    assert not actions(store, "console_crl_refused")


def test_trust_stage_names_a_file_that_cannot_be_read_and_stages_nothing(
    cli_env, tmp_path
):
    store, env, _root = cli_env
    before = ct.read_bundle(store)
    rc, out, err = run_cli(
        ["trust", "stage", str(tmp_path / "none.pem")], env, tmp_path
    )
    assert rc == 1 and "refused (ops)" in err and "the file cannot be read" in err
    assert out == "" and ct.read_bundle(store) == before


def test_trust_show_says_when_the_settings_do_not_check_and_what_is_missing(
    cli_env, tmp_path, monkeypatch
):
    _store, env, root = cli_env
    absent = "e" * 64
    monkeypatch.setattr(
        ct,
        "settings_in_force",
        lambda store, mac_key=None: cs.effective(
            {"console": {"trust": {"cas": [root.sha, absent]}}}
        ),
    )
    rc, out, _ = run_cli(["trust", "show"], env, tmp_path)
    assert rc == 0
    assert f"CA {absent} is named by the settings and is not in the bundle" in out

    def broken(store, mac_key=None):
        raise ct.TrustError("the version in force does not check", "settings")

    monkeypatch.setattr(ct, "settings_in_force", broken)
    rc, out, _ = run_cli(["trust", "show"], env, tmp_path)
    assert rc == 0 and out == "trust: the version in force does not check\n"


def test_status_says_when_the_version_in_force_does_not_check(cli_env, monkeypatch):
    store, _env, _root = cli_env

    def broken(*args, **kwargs):
        raise cs.SettingsError("it does not match its entry")

    monkeypatch.setattr(cs, "load_backed", broken)
    assert console_cli.status(store) == [
        "version 0 does not check: it does not match its entry"
    ]


# -- the clock floor ---------------------------------------------------------------------------------


class Time:
    """Entries stamped with a clock the test sets."""

    def __init__(self, monkeypatch):
        from core.kernel import data_plane

        self.at = utc_now()
        outer = self

        class Fake(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return outer.at.astimezone(tz) if tz else outer.at

        monkeypatch.setattr(data_plane, "datetime", Fake)
        monkeypatch.setattr(operator_auth, "datetime", Fake)
        monkeypatch.setattr(console_cli, "utc_now", lambda: outer.at)

    def write(self, store, at, action="agent_registered", details=None):
        self.at = at
        append_audit(
            store / "audit" / "sovereign_audit.log", action, "x", "r", details or {}
        )


@pytest.fixture
def plain_clock_store(tmp_path, monkeypatch):
    store = tmp_path / "sovereign"
    store.mkdir()
    return store, Time(monkeypatch)


@pytest.fixture
def clock_store(plain_clock_store, monkeypatch):
    """The same, with every acknowledgement's signature taken as good: the
    floor's rules are tested here, the signature in its own tests."""
    monkeypatch.setattr(
        ct,
        "ack_verifies",
        lambda store, details, stamp, environ=None, mac_key=None: True,
    )
    return plain_clock_store


def test_a_clock_before_the_floor_refuses_sessions_and_applies(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    check = ct.make_clock_check(store)
    assert check(base) is None
    assert check(base - dt.timedelta(seconds=299)) is None
    assert check(base - dt.timedelta(seconds=301)) == "clock"
    assert ct.clock_problem(store, base - DAY) == "clock"
    assert check(base + DAY) is None


def test_an_empty_log_has_no_floor(clock_store):
    store, _ = clock_store
    assert ct.clock_problem(store, utc_now() - 400 * DAY) is None
    state = ct.clock_state(store, utc_now())
    assert state.floor is None and state.newest is None and not state.jump


def test_the_floor_is_the_newest_stamp_not_the_last_entry(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base + 2 * HOUR)
    time.write(store, base)  # a later entry on an earlier clock
    assert ct.clock_problem(store, base + HOUR) == "clock"
    assert ct.clock_problem(store, base + 2 * HOUR - dt.timedelta(seconds=299)) is None
    assert (
        ct.clock_problem(store, base + 2 * HOUR - dt.timedelta(seconds=301)) == "clock"
    )


def test_an_unreadable_log_gives_no_clock(clock_store, monkeypatch):
    store, time = clock_store
    time.write(store, utc_now())
    monkeypatch.setattr(ct, "_scan_log", lambda s: (_ for _ in ()).throw(OSError()))
    assert ct.clock_problem(store, utc_now()) == "clock"


def test_a_jump_is_an_entry_a_day_after_its_predecessor_that_the_clock_reads_before(
    clock_store,
):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 10 * DAY)
    assert ct.clock_state(store, base).jump is True
    assert ct.clock_state(store, base + 11 * DAY).jump is False
    other = store.parent / "other"
    other.mkdir()
    time.write(other, base)
    time.write(other, base + 23 * HOUR)
    assert ct.clock_state(other, base).jump is False


def test_the_log_is_read_again_only_for_what_was_added(clock_store, monkeypatch):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    assert ct.clock_state(store, base).entries == 1
    seen = []
    real = ct._entry_stamp
    monkeypatch.setattr(ct, "_entry_stamp", lambda line: seen.append(1) or real(line))
    time.write(store, base + HOUR)
    assert ct.clock_state(store, base).entries == 2
    assert len(seen) == 1
    log = store / "audit" / "sovereign_audit.log"
    data = log.read_bytes()
    log.write_bytes(data.replace(b"agent_registered", b"agent_registerex", 1))
    assert ct.clock_state(store, base).entries == 2  # read again from the start


def test_a_log_that_was_replaced_is_read_from_the_start(clock_store):
    store, time = clock_store
    base = utc_now()
    for n in range(3):
        time.write(store, base + n * HOUR)
    assert ct.clock_state(store, base).entries == 3
    log = store / "audit" / "sovereign_audit.log"
    log.unlink()
    time.write(store, base)
    assert ct.clock_state(store, base).entries == 1


_ACKS = iter(range(10**6))


def write_ack(store, time, at):
    time.write(
        store,
        at,
        "console_clock_acknowledged",
        {"node": "n", "nonce": f"n{next(_ACKS)}"},
    )


def test_an_acknowledgement_after_a_jump_lowers_the_floor_to_the_corrected_clock(
    clock_store,
):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 10 * DAY)  # the jump
    corrected = base + HOUR
    assert ct.clock_problem(store, corrected) == "clock"
    write_ack(store, time, corrected)
    assert ct.clock_problem(store, corrected) is None
    assert ct.clock_problem(store, corrected - dt.timedelta(seconds=301)) == "clock"
    state = ct.clock_state(store, corrected)
    assert abs((state.newest - corrected).total_seconds()) < 1
    assert not state.jump


def test_a_clock_acknowledgement_cannot_set_the_floor_below_the_last_entry_before_the_jump(
    clock_store,
):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 10 * DAY)  # the jump
    early = base - 2 * HOUR  # a clock set to before the entry that preceded the jump
    write_ack(store, time, early)
    assert ct.clock_problem(store, early) == "clock"
    assert ct.clock_problem(store, base - dt.timedelta(seconds=301)) == "clock"
    assert ct.clock_problem(store, base - dt.timedelta(seconds=299)) is None


def test_an_acknowledgement_with_no_jump_before_it_counts_for_nothing(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base + 2 * HOUR)
    write_ack(store, time, base)  # no entry a day apart: no jump
    assert ct.clock_problem(store, base) == "clock"
    # and one written at a time the jump entry is not later than
    other = store.parent / "o2"
    other.mkdir()
    time.write(other, base)
    time.write(other, base + 3 * DAY)
    write_ack(other, time, base + 4 * DAY)
    assert (
        ct.clock_problem(other, base + 4 * DAY - dt.timedelta(seconds=400)) == "clock"
    )


def test_a_second_jump_needs_its_own_acknowledgement(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 10 * DAY)
    write_ack(store, time, base + HOUR)
    assert ct.clock_problem(store, base + HOUR) is None
    time.write(store, base + 20 * DAY)  # another jump
    assert ct.clock_problem(store, base + 2 * HOUR) == "clock"
    write_ack(store, time, base + 2 * HOUR)
    assert ct.clock_problem(store, base + 2 * HOUR) is None


def test_the_bound_is_the_newest_stamp_seen_before_the_newest_jump(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 10 * DAY)
    time.write(store, base + 30 * DAY)  # a second day-long gap
    write_ack(store, time, base + HOUR)
    # the acknowledgement answers the newest jump, and the floor stays at the
    # newest stamp seen before it, which is the first jump's
    assert ct.clock_problem(store, base + HOUR) == "clock"
    floor = ct.clock_state(store, base + HOUR).floor
    assert floor == base + 10 * DAY - dt.timedelta(seconds=ct.CLOCK_SLACK)


def test_a_legitimate_gap_is_not_a_jump_the_clock_is_behind(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base - 5 * DAY)
    time.write(store, base)  # the kernel was off for days
    assert not ct.clock_state(store, base + HOUR).jump


def prove_card(site, user):
    """The entry a card check leaves, so the log shows the card proved."""
    append_audit(
        cs.audit_log_path(site.store), "operator_card_checked", user, user,
        {"fingerprint": site.fingerprints[user], "possession": "checked",
         "proof": site.proof(user, "card check")},
        site.plane._audit_mac_key,
    )  # fmt: skip


def test_a_clock_acknowledgement_needs_an_admin_card_and_resets_the_floor(
    site, monkeypatch
):
    time = Time(monkeypatch)
    store = site.store
    grant_admin(site, "alice")
    prove_card(site, "alice")
    base = utc_now()
    time.write(store, base + 10 * DAY)  # the jump forward, on top of the real entries
    time.at = base
    assert ct.clock_problem(store, base) == "clock"
    rc, out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 0, err
    assert "recorded: console_clock_acknowledged" in out
    (entry,) = site.entries("console_clock_acknowledged")
    assert entry["resource"] == "clock" and entry["actor"] == "alice"
    assert set(entry["details"]) == {
        "old_floor", "now", "fingerprint", "user", "node", "signed_at", "nonce",
        "signature",
    }  # fmt: skip
    assert entry["details"]["fingerprint"] == site.fingerprints["alice"]
    assert ct.clock_problem(store, base) is None
    # a card that holds no admin role is refused and writes no entry
    site.set_roles({"alice": ["admin"], "bob": ["author"], "carol": ["admin"]})
    time.write(store, base + 40 * DAY)
    time.at = base + HOUR
    rc, _out, _err = site.console("bob", "clock-ack", "--yes", "PIN")
    assert rc == 1
    assert len(site.entries("console_clock_acknowledged")) == 1


def _jumped(site, monkeypatch):
    """A log that shows a clock jump forward that was put right, with alice an
    admin whose card proved itself: a clock acknowledgement waits."""
    time = Time(monkeypatch)
    grant_admin(site, "alice")
    prove_card(site, "alice")
    base = utc_now()
    time.write(site.store, base + 10 * DAY)
    time.at = base
    return base


def test_a_clock_acknowledgement_stops_before_the_pin_on_a_final_try(site, monkeypatch):
    from core.kernel.data_plane import card_checks as cc

    _jumped(site, monkeypatch)
    logins = []
    real = operator_auth.CardAuthenticator._tool

    def counting(self, work, *args, **kw):
        if "--login" in args:
            logins.append(args)
        return real(self, work, *args, **kw)

    monkeypatch.setattr(operator_auth.CardAuthenticator, "_tool", counting)

    class Scripted:
        def __call__(self, module, token):
            return self

        def inspect(self):
            return cc.CardState(tries=1, total=3)

    monkeypatch.setattr(cc, "make_inspector", Scripted())
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 1 and "final-try-ok" in err
    assert logins == [] and not site.entries("console_clock_acknowledged")
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "--final-try-ok", "PIN")
    assert rc == 0, err
    assert len(logins) >= 1 and site.entries("console_clock_acknowledged")


def test_a_clock_acknowledgement_with_no_roles_file_is_refused_and_writes_nothing(
    site, monkeypatch
):
    _jumped(site, monkeypatch)
    (site.store / "roles.json").unlink()
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 1 and "refused (no roles)" in err
    assert "there is no roles file" in err
    assert not site.entries("console_clock_acknowledged")


def test_a_clock_acknowledgement_for_a_store_with_no_node_id_is_refused(
    site, monkeypatch
):
    _jumped(site, monkeypatch)
    node_id.node_path(site.store).unlink()
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 1 and "refused (node)" in err and "no node id" in err
    assert not site.entries("console_clock_acknowledged")
    assert not node_id.node_path(site.store).exists()


def test_a_clock_acknowledgement_with_a_card_that_is_not_pinned_is_refused(
    site, monkeypatch, capsys
):
    _jumped(site, monkeypatch)
    (site.store / "operators" / "alice.pem").unlink()  # the card is not pinned
    pin = str(site.tmp_path / "pin")
    assert (
        console_cli.cli(["clock-ack", "--yes", "--pin-file", pin], site.env("alice"))
        == 1
    )
    err = capsys.readouterr().err
    assert "refused (card)" in err and "is not pinned" in err
    assert not site.entries("console_clock_acknowledged")


def stand_for_all(monkeypatch):
    """Every enrolment and admin grant the log shows stands, so the test reaches
    the check it is about."""
    monkeypatch.setattr(pinning, "_stands", lambda *a: None)
    monkeypatch.setattr(pinning, "admin_stood", lambda *a: None)


def backdated_line(site, action, resource, details, stamp):
    """A line appended now that is stamped earlier. A pin, card check, role
    change or reactivation carries the MAC the audit key gives, as the
    commands write it (one with none counts for nothing once the store has
    cut over); any other has none, as a writer who has no key would append
    it."""
    import json

    from core.kernel.data_plane import _entry_mac
    from core.kernel.data_plane.command_entries import KEYED_COMMAND_ACTIONS

    entry = {
        "timestamp": stamp, "action": action, "actor": "x", "resource": resource,
        "details": details, "hash": "0" * 64, "prev_hash": "0" * 64,
    }  # fmt: skip
    if action in KEYED_COMMAND_ACTIONS:
        key = site.plane._audit_mac_key
        if getattr(key, "id", None):
            entry["key"] = key.id
        entry["mac"] = _entry_mac(key, entry)
    with open(cs.audit_log_path(site.store), "a") as f:
        f.write(json.dumps(entry) + "\n")


def grant_admin(site, user):
    """The entry a roles command leaves when it gives user admin."""
    append_audit(
        cs.audit_log_path(site.store), "roles_changed", "local", user,
        {"from": [], "to": ["admin"]}, site.plane._audit_mac_key,
    )  # fmt: skip


def signed_ack(site, monkeypatch, prove=True, admin=True):
    """A real acknowledgement entry, made by alice's card on a clock the test
    holds, and its time."""
    time = Time(monkeypatch)
    if admin:
        grant_admin(site, "alice")
    if prove:
        prove_card(site, "alice")
    base = utc_now()
    time.write(site.store, base + 10 * DAY)
    time.at = base
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 0, err
    (entry,) = site.entries("console_clock_acknowledged")
    return entry, dt.datetime.fromisoformat(entry["timestamp"]).timestamp(), time


def with_details(entry, **fields):
    return {**entry, "details": {**entry["details"], **fields}}


def test_an_acknowledgement_counts_only_with_a_signature_that_checks(site, monkeypatch):
    entry, at, _time = signed_ack(site, monkeypatch)
    details, store = entry["details"], site.store
    assert ct.ack_verifies(store, entry, at)
    altered = {
        "old_floor": "2001-01-01T00:00:00Z",
        "user": "bob",
        "node": "0" * 32,
        "nonce": "0" * 32,
        "signature": flip_last_byte(details["signature"]),
        "fingerprint": site.fingerprints["bob"],
        "signed_at": "2001-01-01T00:00:00Z",
    }
    for field, value in altered.items():
        assert not ct.ack_verifies(store, with_details(entry, **{field: value}), at), (
            field
        )
    missing = {
        **entry,
        "details": {k: v for k, v in details.items() if k != "signature"},
    }
    assert not ct.ack_verifies(store, missing, at)
    assert not ct.ack_verifies(store, entry, at + 301)  # a later entry's time
    assert not ct.ack_verifies(store, entry, at - 301)
    assert not ct.ack_verifies(store, {**entry, "hash": "0" * 64}, at)  # not in the log
    site.set_roles({"alice": ["author"], "bob": ["admin"], "carol": ["admin"]})
    assert ct.ack_verifies(store, entry, at)  # the roles file is not what counts
    (site.store / "operators" / "alice.pem").unlink()
    assert not ct.ack_verifies(store, entry, at)  # not pinned


def test_an_acknowledgement_needs_the_log_to_show_the_signer_admin_at_the_time(
    site, monkeypatch
):
    grant_admin(site, "alice")
    backdated_line(
        site, "roles_changed", "alice", {"from": ["admin"], "to": []},
        "2001-01-01T00:00:00+00:00",
    )  # fmt: skip
    entry, at, _time = signed_ack(site, monkeypatch, admin=False)
    assert not ct.ack_verifies(site.store, entry, at)  # the log's last word then


def test_an_acknowledgement_needs_the_admin_to_hold_it_when_it_was_entered(
    site, monkeypatch
):
    grant_admin(site, "alice")
    removal = utc_now() + dt.timedelta(seconds=60)
    backdated_line(
        site, "roles_changed", "alice", {"from": ["admin"], "to": []},
        removal.isoformat(),
    )  # fmt: skip
    entry, at, _time = signed_ack(site, monkeypatch, admin=False)
    # the removal stands before the acknowledgement in the log, though it is
    # dated after it
    assert not ct.ack_verifies(site.store, entry, at)


def test_an_acknowledgement_stops_counting_when_its_signers_certificate_is_retired(
    site, monkeypatch
):
    """The limit KNOWN_LIMITATIONS.md states: unlike a pinning or a grant record,
    an acknowledgement is judged from the certificates pinned now."""
    entry, at, _time = signed_ack(site, monkeypatch)
    assert ct.ack_verifies(site.store, entry, at)
    site.add_operator("alice2", "06", person="alice")
    retired = site.store / "operators" / "retired"
    retired.mkdir()
    (site.store / "operators" / "alice.pem").rename(retired / "alice.pem")
    assert not ct.ack_verifies(site.store, entry, at)


def test_an_acknowledgement_does_not_rest_on_a_roles_entry_alone(site, monkeypatch):
    """Once a console version exists, an admin grant that has no two-admin
    record does not make a signer an admin, whatever the entry's time or MAC."""
    site.engine = site.make_engine()
    site.applied("alice", "console.session", *setop("/console/banner", "first"))
    entry, at, _time = signed_ack(site, monkeypatch)
    monkeypatch.setattr(pinning, "_stands", lambda *a: None)
    assert not ct.ack_verifies(site.store, entry, at)
    monkeypatch.setattr(pinning, "admin_stood", lambda *a: None)
    assert ct.ack_verifies(site.store, entry, at)


def test_a_card_that_names_another_admin_as_its_user_does_not_count(site, monkeypatch):
    entry, at, _time = signed_ack(site, monkeypatch)
    prove_card(site, "bob")
    forged = with_details(entry, user="bob")
    assert not ct.ack_verifies(site.store, forged, at)


def test_an_acknowledgement_by_a_revoked_certificate_counts_for_nothing(
    site, monkeypatch
):
    from cryptography import x509

    entry, at, _time = signed_ack(site, monkeypatch)
    assert ct.ack_verifies(site.store, entry, at)
    pinned = ct.load_pinned(site.store / "operators")
    cert = pinned[site.fingerprints["alice"]]
    other = CA("Unrelated", "p256")
    revoking = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(NOW - HOUR)
        .next_update(NOW + DAY)
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(cert.serial_number)
            .revocation_date(NOW - HOUR)
            .build()
        )
        .sign(other.key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    ct.make_private_dir(ct.crl_dir(site.store))
    ct.crl_path(site.store, "a" * 64).write_bytes(revoking)
    assert not ct.ack_verifies(site.store, entry, at)


def test_a_card_check_written_after_an_acknowledgement_does_not_make_it_count(
    site, monkeypatch
):
    entry, at, _time = signed_ack(site, monkeypatch, prove=False)
    assert not ct.ack_verifies(site.store, entry, at)
    prove_card(site, "alice")
    assert not ct.ack_verifies(site.store, entry, at)


def test_a_role_taken_away_after_an_acknowledgement_does_not_undo_it(site, monkeypatch):
    time = Time(monkeypatch)
    prove_card(site, "alice")
    log = cs.audit_log_path(site.store)
    append_audit(
        log,
        "roles_changed",
        "local",
        "alice",
        {"from": [], "to": ["admin"]},
        site.plane._audit_mac_key,
    )
    base = utc_now()
    time.write(site.store, base + 20 * DAY)
    time.at = base + HOUR
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 0, err
    entry = site.entries("console_clock_acknowledged")[-1]
    at = dt.datetime.fromisoformat(entry["timestamp"]).timestamp()
    assert ct.ack_verifies(site.store, entry, at)
    append_audit(
        log,
        "roles_changed",
        "local",
        "alice",
        {"from": ["admin"], "to": []},
        site.plane._audit_mac_key,
    )
    assert ct.ack_verifies(site.store, entry, at)


def test_an_acknowledgement_of_a_card_not_shown_proved_counts_for_nothing(
    site, monkeypatch
):
    time = Time(monkeypatch)
    base = utc_now()
    time.write(site.store, base + 10 * DAY)
    time.at = base
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 0, err  # the command signs; the log does not show the card proved
    assert ct.clock_problem(site.store, base) == "clock"


def test_an_acknowledgement_is_counted_once(site, monkeypatch):
    entry, at, _time = signed_ack(site, monkeypatch)
    scan = ct._Scan(site.store)
    assert scan._ack_counts(entry, at)
    assert not scan._ack_counts(entry, at)  # the same node and nonce again


def test_a_hand_written_acknowledgement_counts_for_nothing(plain_clock_store):
    store, time = plain_clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 10 * DAY)
    write_ack(store, time, base + HOUR)
    assert ct.clock_problem(store, base + HOUR) == "clock"


def test_a_back_dated_entry_before_the_jump_does_not_lower_the_floor(clock_store):
    store, time = clock_store
    newest = utc_now()
    time.write(store, newest)
    old = newest - 10 * DAY
    time.write(store, old)  # a keyless entry written on a clock put back
    time.write(store, old + DAY + HOUR)  # a gap from it: a jump
    before = ct.clock_state(store, old + HOUR)
    assert before.jump and before.pre_jump == newest
    write_ack(store, time, old + HOUR)
    floor = ct.clock_state(store, old + HOUR).floor
    assert floor == newest - dt.timedelta(seconds=ct.CLOCK_SLACK)
    assert ct.clock_problem(store, old + HOUR) == "clock"


def test_clock_ack_refuses_with_no_jump_and_when_the_clock_is_still_early(
    site, monkeypatch
):
    time = Time(monkeypatch)
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 1 and "no jump" in err
    base = utc_now()
    time.write(site.store, base + 10 * DAY)
    time.at = base - 3 * DAY
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 1 and "earlier than the newest entry before the jump" in err
    assert not site.entries("console_clock_acknowledged")


def test_clock_ack_asks_for_confirmation(site, monkeypatch):
    time = Time(monkeypatch)
    base = utc_now()
    time.write(site.store, base + 10 * DAY)
    time.at = base
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    rc, out, err = site.console("alice", "clock-ack", "PIN")
    assert rc == 1 and "not confirmed" in err
    assert not site.entries("console_clock_acknowledged")
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    rc, out, err = site.console("alice", "clock-ack", "PIN")
    assert rc == 0, err
    assert "clock now:" in out and "floor after:" in out


def test_the_engine_refuses_an_apply_while_the_clock_is_before_the_floor(
    pki, monkeypatch
):
    pki.import_crl(pki.ca.crl(number=1))
    change = pki.banner("one")
    time = Time(monkeypatch)
    monkeypatch.setattr(
        ct,
        "ack_verifies",
        lambda store, details, stamp, environ=None, mac_key=None: True,
    )
    time.write(pki.site.store, utc_now() + 5 * DAY)
    time.at = utc_now()
    assert refused_reason(pki.site, change) == "clock"
    write_ack(pki.site.store, time, time.at)
    assert pki.site.engine.apply(change)


def test_trust_material_is_not_in_the_changes_the_engine_applies_without_hooks(site):
    change = site.draft("alice", "console.session", "--set", '/console/banner="x"')
    assert site.sign("alice", change)[0] == 0
    assert site.engine.apply(change)["to_version"] == 1


def test_the_kernel_installs_the_trust_and_clock_checks(tmp_path, monkeypatch):
    from core.kernel import NSBOSKernel

    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    kernel = NSBOSKernel()
    try:
        engine = kernel._changes
        assert type(engine._trust_check.__self__).__name__ == "TrustChecker"
        assert engine._trust_check.__self__ is kernel._trust
        assert engine._clock_check(utc_now() - DAY) == "clock"
        assert engine._clock_check(utc_now()) is None
        assert (
            engine._trust_check(kernel.data_plane.data_dir, "a", "f" * 64, False)
            is None
        )
    finally:
        kernel.stop()


def test_the_new_audit_actions_are_keyless_and_the_command_roles_name_clock_ack():
    from core.kernel.data_plane import KEYLESS_ACTIONS
    from core.kernel.data_plane.roles import COMMAND_ROLES

    for action in (
        "console_crl_imported",
        "console_crl_refused",
        "console_clock_acknowledged",
    ):
        assert action in KEYLESS_ACTIONS
    assert COMMAND_ROLES["console clock-ack"] == "admin"


def test_freshness_boundaries():
    base = NOW.replace(microsecond=0)
    crl = ct.Crl(
        crl=None,
        der=b"",
        number=1,
        delta=False,
        this_update=base,
        next_update=base + 3 * DAY,
    )
    assert ct.fresh(crl, base, 24)
    assert not ct.fresh(crl, base - dt.timedelta(seconds=1), 24)
    assert ct.fresh(crl, base + DAY, 24)
    assert not ct.fresh(crl, base + DAY + dt.timedelta(seconds=1), 24)
    assert ct.fresh(crl, base + 3 * DAY - dt.timedelta(seconds=1), 720)
    assert not ct.fresh(crl, base + 3 * DAY, 720)
    undated = ct.Crl(None, b"", 1, False, base, None)
    assert not ct.fresh(undated, base, 720)


def test_a_gap_of_exactly_a_day_is_not_a_jump_and_one_second_more_is(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + DAY)
    assert not ct.clock_state(store, base).jump
    time.write(store, base + 2 * DAY + dt.timedelta(seconds=1))
    assert ct.clock_state(store, base).jump


@pytest.mark.parametrize(
    "code,out,err,ok",
    [
        (0, "", "verify OK\n", True),
        (0, "verify OK\n", "", False),
        (1, "", "verify OK\n", False),
        (0, "", "verify OK\nerror 1\n", False),
        (0, "", "", False),
    ],
)
def test_the_crl_signature_check_reads_the_verifier_strictly(
    tmp_path, root, code, out, err, ok
):
    program = tmp_path / "p"
    program.write_text(f"#!/bin/sh\nprintf '{out}'\nprintf '{err}' >&2\nexit {code}\n")
    program.chmod(0o755)
    conf = tmp_path / "c.cnf"
    conf.write_text("")
    conf.chmod(0o600)
    tool = ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)}, trusted_uid=UID
    )
    crl = ct.parse_crl(root.crl(number=1))
    assert ct._check_signature(tool, crl, root.cert) is ok


def test_two_cas_with_one_name_are_told_apart_by_the_chain_check(trust):
    one, two = CA("Twin", "p256"), CA("Twin", "p256")
    trust.trust(one, two)
    trust.crl(one.crl(number=1))
    leaf = trust.leaf(two)
    bad = trust.leaf(two, "bad")
    assert trust.problem(leaf) == "revocation missing"
    trust.crl(two.crl(number=1, revoked=[bad.serial_number]))
    assert trust.problem(leaf) is None
    assert trust.problem(bad) == "revoked"


def test_a_crl_at_exactly_its_next_update_is_expired(trust, root):
    trust.trust(root)
    next_ = (NOW + DAY).replace(microsecond=0)
    data = root.crl(number=1, last=next_ - 2 * DAY, next_=next_)
    with pytest.raises(ct.TrustError) as caught:
        ct.import_crl(trust.store, data, next_, trust.openssl)
    assert caught.value.reason == "expired"
    done = ct.import_crl(
        trust.store, data, next_ - dt.timedelta(seconds=1), trust.openssl
    )
    assert done.number == 1


def test_a_held_file_with_no_number_is_older_than_any_import(trust, root):
    trust.trust(root)
    path = ct.crl_path(trust.store, root.sha)
    ct.make_private_dir(path.parent)
    path.write_bytes(root.crl(with_number=False))
    # a file with no number is not held as a CRL a number can be compared with
    held = ct.parse_crl(path.read_bytes())
    assert held.number is None
    assert trust.refused(root.crl(number=1)) == "older"


def test_a_missing_crl_is_named_before_a_stale_one_whatever_the_order(trust, root):
    inter = CA("Order Intermediate", "p256", parent=root)
    trust.trust(root, inter)
    leaf = trust.leaf(inter)
    old = {"last": NOW - 2 * DAY, "next_": NOW + 2 * HOUR}

    def put(ca, data):
        path = ct.crl_path(trust.store, ca.sha)
        ct.make_private_dir(path.parent)
        path.write_bytes(data)

    put(root, root.crl(number=1, **old))
    trust.now = lambda: utc_now() + DAY
    assert trust.problem(leaf) == "revocation missing"  # the intermediate's is not held
    put(inter, inter.crl(number=1, **old))
    assert trust.problem(leaf) == "revocation stale"
    (ct.crl_path(trust.store, root.sha)).unlink()
    assert trust.problem(leaf) == "revocation missing"  # the root's, after a stale one


def test_a_result_made_without_the_crls_is_not_used_when_they_count(trust, root):
    trust.trust(root)
    good = root.crl(number=1, last=NOW - HOUR, next_=NOW + 3 * DAY)
    trust.crl(good)
    forged = CA("Test Root", "p384").crl(
        number=2
    )  # the same name, signed by another key
    ct.crl_path(trust.store, root.sha).write_bytes(forged)
    leaf = trust.leaf(root)
    trust.now = lambda: utc_now() + 4 * DAY  # the held list is past its next update
    assert trust.problem(leaf, reduces=True) is None  # nothing is checked against it
    trust.now = utc_now
    assert (
        trust.problem(leaf) == "revocation missing"
    )  # the forged list is no CRL of the CA


def test_a_trust_check_for_a_certificate_that_is_not_pinned_refuses(trust, root):
    trust.trust(root)
    trust.crl(root.crl(number=1))
    assert trust.checker.trust_check(trust.store, "nobody", "e" * 64, False) == "chain"


def test_an_acknowledgement_does_not_count_for_a_gap_the_clock_is_already_past(
    clock_store,
):
    store, time = clock_store
    base = utc_now()
    time.write(store, base - 5 * DAY)
    time.write(store, base)  # the kernel was off for days: a gap, not a jump
    time.write(store, base + 2 * HOUR)
    write_ack(store, time, base + HOUR)
    assert ct.clock_problem(store, base + HOUR) == "clock"


def test_a_clock_exactly_at_the_floor_is_not_before_it(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    floor = base - dt.timedelta(seconds=ct.CLOCK_SLACK)
    assert ct.clock_problem(store, floor) is None
    assert ct.clock_problem(store, floor - dt.timedelta(microseconds=1)) == "clock"


def test_trust_show_marks_a_stale_crl_and_hides_the_crl_of_a_ca_not_trusted(
    cli_env, tmp_path
):
    store, env, root = cli_env
    extra = CA("Not Trusted Root", "p256")
    path = tmp_path / "ca.pem"
    path.write_bytes(pem(extra.cert))
    run_cli(["trust", "stage", str(path)], env, tmp_path)
    ct.make_private_dir(ct.crl_dir(store))
    ct.crl_path(store, extra.sha).write_bytes(extra.crl(number=4))
    ct.crl_path(store, root.sha).write_bytes(
        root.crl(number=2, last=NOW - 200 * HOUR, next_=NOW + DAY)
    )
    rc, out, _err = run_cli(["trust", "show"], env, tmp_path)
    lines = out.splitlines()
    assert rc == 0
    assert any("CRL number 2" in x and " stale," in x for x in lines)
    staged = lines.index(next(x for x in lines if f"CA {extra.sha} staged only" in x))
    assert not lines[staged + 1 :][:1] or not lines[staged + 1].startswith("  CRL")
    assert "CRL number 4" not in out


# -- the driver, the history and the acknowledgements -------------------------------------------------------------------------------


def cli_crl(trust, ca, digest, number=1):
    """A CRL the system openssl signs with the named digest."""
    work = trust.tmp / f"crl-{digest}-{number}"
    work.mkdir()
    (work / "ca.pem").write_bytes(pem(ca.cert))
    (work / "ca.key").write_bytes(
        ca.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (work / "index.txt").write_text("")
    (work / "crlnumber").write_text(f"{number:02x}\n")
    (work / "c.cnf").write_text(
        "[ca]\ndefault_ca = d\n[d]\ndatabase = index.txt\ncrlnumber = crlnumber\n"
        "certificate = ca.pem\nprivate_key = ca.key\n"
        f"default_md = {digest}\ndefault_crl_days = 3\n"
    )
    env = {"OPENSSL_CONF": str(trust.tmp / "openssl.cnf")}
    done = subprocess.run(
        ["/usr/bin/openssl", "ca", "-config", "c.cnf", "-gencrl", "-md", digest,
         "-out", "crl.pem"],
        cwd=work, env=env, capture_output=True, check=False,
    )  # fmt: skip
    if done.returncode != 0:
        pytest.skip(f"this openssl will not make a {digest} CRL")
    return (work / "crl.pem").read_bytes()


def test_a_crl_signed_with_sha1_is_refused_and_one_with_sha256_is_kept(trust):
    ca = CA("Digest Root", "rsa3072")
    trust.trust(ca)
    data = cli_crl(trust, ca, "sha1")
    assert ct.parse_crl(data).crl.signature_hash_algorithm.name == "sha1"
    assert trust.refused(data) == "weak digest"
    assert not ct.held_crls(trust.store)
    assert trust.crl(cli_crl(trust, ca, "sha256", number=2)).number == 2


@pytest.mark.parametrize(
    "digest,ok", [("sha256", True), ("sha384", True), ("sha512", True)]
)
def test_every_sha2_digest_is_accepted_for_a_crl(trust, digest, ok):
    ca = CA(
        f"Strong {digest}",
        "p384",
        digest={
            "sha256": hashes.SHA256(),
            "sha384": hashes.SHA384(),
            "sha512": hashes.SHA512(),
        }[digest],
    )
    trust.trust(ca)
    assert trust.crl(ca.crl(number=1)).number == 1


def test_a_crl_scoped_by_a_distribution_point_is_refused(trust, root):
    from cryptography import x509

    trust.trust(root)
    point = x509.IssuingDistributionPoint(
        full_name=None, relative_name=None, only_contains_user_certs=False,
        only_contains_ca_certs=True, only_some_reasons=None, indirect_crl=False,
        only_contains_attribute_certs=False,
    )  # fmt: skip
    assert trust.refused(root.crl(number=1, extra=[(point, True)])) == "scoped"
    assert not ct.held_crls(trust.store)


def test_a_renewed_ca_certificate_keeps_the_rollback_history(trust):
    ca = CA("Renewed Root", "p256")
    trust.trust(ca)
    trust.crl(ca.crl(number=5))
    renewed = ca.renewed()
    assert renewed.sha != ca.sha
    trust.trust(renewed)
    assert trust.refused(renewed.crl(number=3)) == "older"
    assert trust.crl(renewed.crl(number=6)).number == 6
    other = CA("Renewed Root", "p256")  # the same name and another key starts fresh
    trust.trust(other)
    assert trust.crl(other.crl(number=1)).issuer == other.sha


class _Unverifiable:
    """A certificate whose signature this library cannot check."""

    def __init__(self, cert):
        self._cert = cert
        self.issuer = cert.issuer
        self.extensions = cert.extensions

    def verify_directly_issued_by(self, ca):
        from cryptography.exceptions import UnsupportedAlgorithm

        raise UnsupportedAlgorithm("not here")


def test_a_signature_that_cannot_be_checked_decides_by_key_identifiers(root):
    leaf = root.issue(new_key("p256").public_key())
    assert ct._issued_by(_Unverifiable(leaf), root.cert) is True
    twin = CA("Test Root", "p384")  # the same name, another key
    assert ct._issued_by(_Unverifiable(leaf), twin.cert) is False
    bare = CA("Bare", "p256")
    assert ct._key_ids_match(leaf, bare.cert) is False


def test_a_crl_use_is_recorded_before_the_file_is_replaced_and_a_failed_record_refuses(
    trust, root
):
    trust.trust(root)
    trust.crl(root.crl(number=5))
    path = ct.crl_path(trust.store, root.sha)
    before = path.read_bytes()
    seen = []

    def record(done):
        seen.append(path.read_bytes())

    trust.crl_with = lambda data: ct.import_crl(
        trust.store, data, trust.now(), trust.openssl, record=record
    )
    new = root.crl(number=6)
    trust.crl_with(new)
    assert seen == [before] and path.read_bytes() == new

    def broken(done):
        raise OSError("disk full")

    with pytest.raises(ct.TrustError) as caught:
        ct.import_crl(
            trust.store, root.crl(number=7), trust.now(), trust.openssl, record=broken
        )
    assert caught.value.reason == "not recorded" and path.read_bytes() == new


def test_a_reset_is_not_used_up_when_its_entry_cannot_be_written(pki, monkeypatch):
    store, key = pki.site.store, pki.site.plane._audit_mac_key
    pki.import_crl(pki.ca.crl(number=5))
    change = two_person(
        pki.site, "console.trust", *addop("/console/trust/crl_reset", pki.ca.sha)
    )
    pki.site.engine.apply(change)
    real = console_cli.append_audit

    def failing(log, action, *args, **kwargs):
        if action == "console_crl_imported":
            raise OSError("disk full")
        return real(log, action, *args, **kwargs)

    monkeypatch.setattr(console_cli, "append_audit", failing)
    assert pki.refusal(pki.ca.crl(number=2)) == "not recorded"
    assert ct.reset_pending(store, pki.ca.sha, key) == change
    monkeypatch.setattr(console_cli, "append_audit", real)
    assert pki.import_crl(pki.ca.crl(number=2))["reset_change"] == change


def test_a_reset_is_used_up_only_by_an_entry_for_the_same_issuer(pki):
    store, key = pki.site.store, pki.site.plane._audit_mac_key
    pki.import_crl(pki.ca.crl(number=1))
    change = two_person(
        pki.site, "console.trust", *addop("/console/trust/crl_reset", pki.ca.sha)
    )
    pki.site.engine.apply(change)
    log = cs.audit_log_path(store)
    append_audit(
        log, "console_crl_imported", "local", "9" * 64, {"reset_change": change}
    )
    assert ct.reset_pending(store, pki.ca.sha, key) == change
    append_audit(
        log, "console_crl_imported", "local", pki.ca.sha, {"reset_change": "x"}
    )
    assert ct.reset_pending(store, pki.ca.sha, key) == change
    append_audit(
        log, "console_crl_imported", "local", pki.ca.sha, {"reset_change": change}
    )
    assert ct.reset_pending(store, pki.ca.sha, key) is None


# -- no CA trusted ------------------------------------------------------------------------------


def pin(trust, cert, name="op"):
    operators = trust.store / "operators"
    operators.mkdir(exist_ok=True)
    (operators / f"{name}.pem").write_bytes(pem(cert))
    return ct.sha256_of(cert)


def test_a_revoked_pinned_certificate_is_refused_when_no_ca_is_trusted(trust, root):
    trust.trust(root)
    bad, good = trust.leaf(root, "bad"), trust.leaf(root, "good")
    trust.crl(root.crl(number=1, revoked=[bad.serial_number]))
    bad_fp, good_fp = pin(trust, bad, "bad"), pin(trust, good, "good")
    trust.cas.clear()  # the CA was taken out of the settings; the CRL is still held
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "bad", bad_fp, False) == "revoked"
    assert trust.checker.trust_check(trust.store, "bad", bad_fp, True) == "revoked"
    assert trust.checker.trust_check(trust.store, "good", good_fp, False) is None


def test_with_no_ca_a_crl_of_another_key_is_skipped_and_one_that_cannot_be_told_counts(
    trust, root
):
    twin = CA("Test Root", "p384")  # the same name, another key
    leaf = trust.leaf(root, "op")
    fp = pin(trust, leaf)
    held = ct.crl_dir(trust.store)
    ct.make_private_dir(held)
    (held / f"{twin.sha}.crl").write_bytes(
        twin.crl(number=1, revoked=[leaf.serial_number])
    )
    assert trust.checker.trust_check(trust.store, "op", fp, False) is None
    (held / f"{twin.sha}.crl").write_bytes(
        twin.crl(number=1, revoked=[leaf.serial_number], with_aki=False)
    )
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "op", fp, False) == "revoked"
    other = CA("Another Name", "p256")
    (held / f"{twin.sha}.crl").write_bytes(
        other.crl(number=1, revoked=[leaf.serial_number], with_aki=False)
    )
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "op", fp, False) is None


def test_no_ca_ever_trusted_checks_the_pinned_certificate_alone(trust, root):
    leaf = trust.leaf(root, "op")
    fp = pin(trust, leaf)
    assert trust.cas == []
    assert trust.checker.trust_check(trust.store, "op", fp, False) is None


# -- the check fails closed ----------------------------------------------------------------------


def test_the_trust_check_refuses_when_the_bundle_or_the_settings_cannot_be_read(
    trust, root, monkeypatch
):
    trust.trust(root)
    trust.crl(root.crl(number=1))
    leaf = trust.leaf(root, "op")
    fp = pin(trust, leaf)
    assert trust.checker.trust_check(trust.store, "op", fp, False) is None
    ct.bundle_path(trust.store).write_bytes(b"not a certificate")
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "op", fp, False) == "chain"
    ct.bundle_path(trust.store).write_bytes(pem(root.cert))
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "op", fp, False) is None

    def unreadable(store, mac_key=None):
        raise ct.TrustError("the settings in force do not read", "chain")

    monkeypatch.setattr(ct, "settings_in_force", unreadable)
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "op", fp, False) == "chain"

    def surprising(store, mac_key=None):
        raise RuntimeError("anything")

    monkeypatch.setattr(ct, "settings_in_force", surprising)
    trust.checker.drop()
    assert trust.checker.trust_check(trust.store, "op", fp, False) == "chain"


# -- the driver's files --------------------------------------------------------------------------


def test_a_directory_above_the_program_that_others_can_write_is_refused(tmp_path):
    outer = tmp_path / "outer"
    inner = outer / "bin"
    inner.mkdir(parents=True)
    program = inner / "openssl"
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    outer.chmod(0o777)
    conf = tmp_path / "c.cnf"
    conf.write_text("")
    conf.chmod(0o600)
    tool = ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)}, trusted_uid=UID
    )
    with pytest.raises(ct.TrustError, match="above"):
        tool.argv("version")
    outer.chmod(0o755)
    assert tool.argv("version")


@pytest.mark.parametrize(
    "line", [".include {path}", ".include = {path}", "module = {path}"]
)
def test_a_file_the_configuration_names_must_be_as_trusted_as_the_configuration(
    tmp_path, line
):
    named = tmp_path / "named.cnf"
    named.write_text("")
    named.chmod(0o666)
    conf = tmp_path / "c.cnf"
    conf.write_text(line.format(path=named) + "\n")
    conf.chmod(0o600)
    program = tmp_path / "p"
    program.write_text("#!/bin/sh\necho ok\n")
    program.chmod(0o755)
    tool = ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)}, trusted_uid=UID
    )
    with pytest.raises(ct.TrustError, match="names"):
        tool.run("x")
    named.chmod(0o600)
    assert tool.run("x").out == "ok\n"


def test_a_later_acknowledgement_keeps_the_bound_an_earlier_one_set(clock_store):
    store, time = clock_store
    top = utc_now()
    time.write(store, top)
    time.write(store, top + 10 * DAY)  # the first jump
    early = dt.timedelta(seconds=200)
    write_ack(store, time, top - early)  # inside the slack, so valid
    gap = top - early + 2 * DAY
    time.write(store, gap)  # a second jump, from the acknowledgement
    write_ack(store, time, top - dt.timedelta(seconds=100))
    floor = ct.clock_state(store, top).floor
    assert floor == top - dt.timedelta(seconds=ct.CLOCK_SLACK)


def test_an_old_gap_followed_by_months_of_entries_is_not_answered_by_an_acknowledgement(
    clock_store,
):
    store, time = clock_store
    today = utc_now()
    time.write(store, today - 103 * DAY)
    time.write(store, today - 100 * DAY)  # a gap of three days: the unit was off
    for day in range(99, -1, -1):
        time.write(store, today - day * DAY)
    early = today - 100 * DAY - HOUR
    assert ct.clock_problem(store, early) == "clock"
    write_ack(store, time, early)
    assert ct.clock_problem(store, early) == "clock"
    assert ct.clock_state(store, early).floor == today - dt.timedelta(
        seconds=ct.CLOCK_SLACK
    )
    assert not ct.clock_state(store, early).ackable


def test_a_recent_jump_is_answered_and_what_followed_it_is_dropped(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 3 * DAY)  # the jump
    time.write(store, base + 4 * DAY)
    time.write(store, base + 5 * DAY)
    state = ct.clock_state(store, base + HOUR)
    assert state.jump and state.ackable
    write_ack(store, time, base + HOUR)
    assert ct.clock_problem(store, base + HOUR) is None
    assert ct.clock_problem(store, base + HOUR - dt.timedelta(seconds=301)) == "clock"


def test_an_acknowledgement_answers_a_jump_only_while_the_entries_after_it_span_the_window(
    clock_store,
):
    store, time = clock_store
    base = utc_now()
    window = dt.timedelta(seconds=ct.ACK_WINDOW)
    time.write(store, base)
    jump = base + 2 * DAY
    time.write(store, jump)
    for day in range(1, 8):  # daily, so that none of them is a jump
        time.write(store, jump + day * DAY)
    assert jump + window == jump + 7 * DAY  # exactly the window after it
    assert ct.clock_state(store, base + HOUR).ackable
    time.write(store, jump + window + dt.timedelta(seconds=1))
    assert not ct.clock_state(store, base + HOUR).ackable
    write_ack(store, time, base + HOUR)
    assert ct.clock_problem(store, base + HOUR) == "clock"


def test_the_window_is_seven_days():
    assert ct.ACK_WINDOW == 7 * 86400


def test_an_acknowledgement_later_than_the_jump_answers_nothing(clock_store):
    store, time = clock_store
    base = utc_now()
    time.write(store, base)
    time.write(store, base + 3 * DAY)
    assert not ct.clock_state(store, base + 4 * DAY).jump
    write_ack(store, time, base + 4 * DAY)
    assert (
        ct.clock_problem(store, base + 4 * DAY - dt.timedelta(seconds=400)) == "clock"
    )


def test_clock_ack_refuses_a_jump_whose_entries_span_more_than_the_window(
    site, monkeypatch
):
    time = Time(monkeypatch)
    base = utc_now()
    for day in range(3, 12):
        time.write(site.store, base + day * DAY)
    time.at = base
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 1 and "jump too old" in err
    assert not site.entries("console_clock_acknowledged")


def test_a_removed_ca_certificate_keeps_the_rollback_history(trust):
    ca = CA("Renewal Root", "p256")
    renewed = ca.renewed()
    trust.trust(ca)
    trust.crl(ca.crl(number=5))
    trust.cas.remove(ca.sha)  # the first certificate is not trusted
    trust.trust(renewed)
    assert trust.refused(renewed.crl(number=3)) == "older"
    assert trust.crl(renewed.crl(number=6)).number == 6


def test_a_crl_of_another_key_with_the_same_name_is_not_history(trust):
    first = CA("Same Name", "p256")
    trust.trust(first)
    trust.crl(first.crl(number=9))
    trust.cas.remove(first.sha)
    other = CA("Same Name", "p256")
    trust.trust(other)
    assert trust.crl(other.crl(number=1)).number == 1


def test_a_failed_file_write_leaves_no_entry_and_no_file(trust, root, monkeypatch):
    trust.trust(root)
    seen = []

    def broken(fd, data):
        os.close(fd)
        raise OSError("disk full")

    monkeypatch.setattr(ct, "_write_synced", broken)
    with pytest.raises(OSError):
        ct.import_crl(
            trust.store, root.crl(number=1), trust.now(), trust.openssl,
            record=seen.append,
        )  # fmt: skip
    assert seen == []
    assert not ct.held_crls(trust.store)
    assert not [p for p in ct.crl_dir(trust.store).iterdir() if p.name != ".lock"]


# -- configuration files ---------------------------------------------------------------------------


def fake_tool(tmp_path, conf_text, providers=ct.FIPS_ARGS):
    program = tmp_path / "p"
    program.write_text(
        '#!/bin/sh\nif [ "$1" = version ]; then echo \'MODULESDIR: "'
        + str(tmp_path / "mods")
        + "\"'; exit 0; fi\necho ok\n"
    )
    program.chmod(0o755)
    conf = tmp_path / "c.cnf"
    conf.write_text(conf_text)
    conf.chmod(0o600)
    return ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)},
        trusted_uid=UID,
        providers=providers,
    )


def trusted_file(path, text=""):
    path.write_text(text)
    path.chmod(0o600)
    return path


def test_a_configuration_is_read_through_comments_quotes_and_nested_includes(tmp_path):
    inner = trusted_file(tmp_path / "inner.cnf", "")
    outer = trusted_file(
        tmp_path / "outer.cnf", f".include {inner}  # the inner file\n"
    )
    tool = fake_tool(
        tmp_path, f'.include = "{outer}"\n# .include /nonexistent\nmodule-mac = abc\n'
    )
    assert tool.run("x").out == "ok\n"
    inner.chmod(0o666)  # two files down
    with pytest.raises(ct.TrustError, match="names"):
        tool.run("x")


@pytest.mark.parametrize(
    "line",
    [
        ".include relative.cnf",
        ".include $ENV::HOME/x",
        ".include ${HOME}/x",
        "module = relative.so",
        ".include /tmp/",
        "[sect]\\",
    ],
)
def test_a_configuration_that_cannot_be_read_to_the_end_is_refused(tmp_path, line):
    tool = fake_tool(tmp_path, line + "\n")
    with pytest.raises(ct.TrustError):
        tool.run("x")


def test_an_include_that_is_a_directory_is_refused(tmp_path):
    folder = tmp_path / "inc"
    folder.mkdir()
    tool = fake_tool(tmp_path, f".include {folder}\n")
    with pytest.raises(ct.TrustError, match="directory"):
        tool.run("x")


def test_a_configuration_that_names_the_fips_provider_checks_the_default_module(
    tmp_path,
):
    mods = tmp_path / "mods"
    mods.mkdir()
    tool = fake_tool(tmp_path, "[provider_sect]\nfips = fips_sect\n")
    with pytest.raises(ct.TrustError):
        tool.run("x")  # no module file there
    module = trusted_file(mods / "fips.so")
    assert tool.run("x").out == "ok\n"
    module.chmod(0o666)
    with pytest.raises(ct.TrustError, match="FIPS module"):
        tool.run("x")
    module.chmod(0o600)
    named = trusted_file(tmp_path / "named.so")
    tool = fake_tool(tmp_path, f"fips = fips_sect\n[fips_sect]\nmodule = {named}\n")
    module.chmod(0o666)  # the default module is not used when one is named
    assert tool.run("x").out == "ok\n"


def test_the_module_directory_must_be_readable_from_the_program(tmp_path):
    program = tmp_path / "p"
    program.write_text("#!/bin/sh\necho nothing\n")
    program.chmod(0o755)
    conf = trusted_file(tmp_path / "c.cnf", "fips = fips_sect\n")
    tool = ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)}, trusted_uid=UID
    )
    with pytest.raises(ct.TrustError, match="module directory"):
        tool.run("x")


def _mode(mode, uid):
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


def test_a_sticky_directory_passes_only_when_root_owns_it():
    sticky_open = stat.S_IFDIR | 0o1777
    assert ct._owned_and_closed(_mode(sticky_open, 0), 1000, sticky_ok=True)
    assert not ct._owned_and_closed(_mode(sticky_open, 1000), 1000, sticky_ok=True)
    assert not ct._owned_and_closed(_mode(sticky_open, 0), 1000, sticky_ok=False)
    assert not ct._owned_and_closed(
        _mode(stat.S_IFDIR | 0o777, 0), 1000, sticky_ok=True
    )
    assert ct._owned_and_closed(_mode(stat.S_IFDIR | 0o755, 1000), 1000)
    assert ct._owned_and_closed(_mode(stat.S_IFDIR | 0o755, 0), 1000)
    assert not ct._owned_and_closed(_mode(stat.S_IFDIR | 0o755, 2000), 1000)


def test_an_acknowledgement_needs_a_certificate_in_date_and_a_key_the_kernel_accepts(
    site, monkeypatch
):
    entry, at, _time = signed_ack(site, monkeypatch)
    assert ct.ack_verifies(site.store, entry, at)
    monkeypatch.setattr(ct, "_valid_at", lambda cert, moment: False)
    assert not ct.ack_verifies(site.store, entry, at)
    monkeypatch.undo()
    monkeypatch.setattr(ct, "key_problem", lambda cert: "too weak")
    assert not ct.ack_verifies(site.store, entry, at)


def test_a_certificate_validity_is_judged_at_the_signed_time():
    ca = CA("Dates Root", "p256")
    cert = ca.issue(new_key("p256").public_key(), days=10)
    assert ct._valid_at(cert, NOW)
    assert not ct._valid_at(cert, NOW + 11 * DAY)
    assert not ct._valid_at(cert, NOW - 3 * DAY)


def test_an_acknowledgement_of_an_admin_the_log_shows_without_the_role_does_not_count(
    site, monkeypatch
):
    time = Time(monkeypatch)
    prove_card(site, "alice")
    log = cs.audit_log_path(site.store)
    append_audit(
        log,
        "roles_changed",
        "local",
        "alice",
        {"from": ["admin"], "to": []},
        site.plane._audit_mac_key,
    )
    base = utc_now()
    time.write(site.store, base + 10 * DAY)
    time.at = base
    rc, _out, err = site.console("alice", "clock-ack", "--yes", "PIN")
    assert rc == 0, err  # roles.json still says admin; the log's word is later
    entry = site.entries("console_clock_acknowledged")[-1]
    at = dt.datetime.fromisoformat(entry["timestamp"]).timestamp()
    assert not ct.ack_verifies(site.store, entry, at)


def test_an_acknowledgement_of_an_idle_operator_does_not_count(site, monkeypatch):
    entry, at, _time = signed_ack(site, monkeypatch)
    assert ct.ack_verifies(site.store, entry, at)
    monkeypatch.setenv("NGARI_OPERATOR_IDLE_DAYS", "1")
    monkeypatch.setattr(ct, "idle_problem", lambda *a, **k: "idle")
    assert not ct.ack_verifies(site.store, entry, at)


def test_a_crl_of_another_ca_name_is_not_history(trust, root):
    other = CA("Other Name", "p256")
    trust.trust(root, other)
    ct.make_private_dir(ct.crl_dir(trust.store))
    ct.crl_path(trust.store, other.sha).write_bytes(
        other.crl(number=99, with_aki=False)
    )
    trust.crl(root.crl(number=5))
    assert trust.crl(root.crl(number=6)).number == 6


def test_a_variable_in_an_included_path_is_refused_even_when_the_literal_path_exists(
    tmp_path,
):
    folder = tmp_path / "$dir"
    folder.mkdir()
    included = trusted_file(folder / "inner.cnf")
    tool = fake_tool(tmp_path, f".include {included}\n")
    with pytest.raises(ct.TrustError, match="not checked"):
        tool.run("x")


def test_a_configuration_that_includes_itself_is_refused(tmp_path):
    loop = tmp_path / "loop.cnf"
    trusted_file(loop, f".include {loop}\n")
    tool = fake_tool(tmp_path, f".include {loop}\n")
    with pytest.raises(ct.TrustError, match="too deeply"):
        tool.run("x")


# -- who may sign an acknowledgement ----------------------------------------------------------------


def _pki_ack(pki, monkeypatch, tmp_path):
    """An acknowledgement signed by an operator whose certificate the trusted CA
    issued, with the driver taken from the environment as the kernel takes it."""
    monkeypatch.setenv(ct.OPENSSL_ENV, system_openssl(tmp_path))
    monkeypatch.setenv(ct.CONF_ENV, str(tmp_path / "openssl.cnf"))
    pki.import_crl(pki.ca.crl(number=1))
    return signed_ack(pki.site, monkeypatch)


def test_a_hand_pinned_identity_cannot_sign_a_counted_acknowledgement(
    pki, monkeypatch, tmp_path
):
    entry, at, _time = _pki_ack(pki, monkeypatch, tmp_path)
    # The identity was made after the first console version with no record of
    # two admins, so the change engine refuses it, and so does the kernel here.
    assert pinning_check(pki.site.store, "alice", pki.site.fingerprints["alice"]) == (
        "pinning"
    )
    assert not ct.ack_verifies(pki.site.store, entry, at)
    stand_for_all(monkeypatch)
    assert ct.ack_verifies(pki.site.store, entry, at)


def test_an_acknowledgement_counts_while_a_ca_is_trusted_and_a_stale_crl_does_not_list_it(
    pki, monkeypatch, tmp_path
):
    entry, at, _time = _pki_ack(pki, monkeypatch, tmp_path)
    stand_for_all(monkeypatch)
    assert pki.checker.configured()
    assert ct.ack_verifies(pki.site.store, entry, at)
    cert = ct.load_pinned(pki.site.store / "operators")[pki.site.fingerprints["alice"]]
    stale = {"last": NOW - 200 * HOUR, "next_": NOW + 2 * DAY}
    path = ct.crl_path(pki.site.store, pki.ca.sha)
    path.write_bytes(pki.ca.crl(number=2, **stale))
    assert ct.ack_verifies(pki.site.store, entry, at)  # stale lists are tolerated
    path.write_bytes(pki.ca.crl(number=3, revoked=[cert.serial_number], **stale))
    assert not ct.ack_verifies(
        pki.site.store, entry, at
    )  # but one that lists it is not


def test_the_acknowledgement_check_reads_its_environment_from_the_caller(
    site, monkeypatch
):
    entry, at, _time = signed_ack(site, monkeypatch)
    assert ct.ack_verifies(site.store, entry, at, {})
    seen = []
    real = ct.idle_days

    def watching(environ):
        seen.append(dict(environ))
        return real(environ)

    monkeypatch.setattr(ct, "idle_days", watching)
    ct.ack_verifies(site.store, entry, at, {"NGARI_OPERATOR_IDLE_DAYS": "400"})
    assert seen == [{"NGARI_OPERATOR_IDLE_DAYS": "400"}]


def test_the_module_directory_is_read_with_an_empty_configuration_and_kept(tmp_path):
    mods = tmp_path / "mods"
    mods.mkdir()
    trusted_file(mods / "fips.so")
    log = tmp_path / "log"
    program = tmp_path / "p"
    program.write_text(
        '#!/bin/sh\nif [ "$1" = version ]; then env >> '
        + str(log)
        + "; echo 'MODULESDIR: \""
        + str(mods)
        + "\"'; exit 0; fi\necho ok\n"
    )
    program.chmod(0o755)
    conf = trusted_file(tmp_path / "c.cnf", "fips = fips_sect\n")
    tool = ct.Openssl(
        {ct.OPENSSL_ENV: str(program), ct.CONF_ENV: str(conf)}, trusted_uid=UID
    )
    assert tool.run("x").out == "ok\n" and tool.run("x").out == "ok\n"
    seen = [line for line in log.read_text().splitlines() if line.startswith("OPENSSL")]
    assert seen == [f"OPENSSL_CONF={os.devnull}"]  # once, with no configuration
    others = {line.split("=")[0] for line in log.read_text().splitlines()}
    assert others <= {"OPENSSL_CONF", "PWD", "SHLVL", "_", "OLDPWD"}


@pytest.mark.parametrize("key", ["dynamic_path", "module"])
def test_an_engine_or_module_path_in_the_configuration_is_checked(tmp_path, key):
    named = trusted_file(tmp_path / "engine.so")
    tool = fake_tool(tmp_path, f"[engine_sect]\n{key} = {named}\n")
    assert tool.run("x").out == "ok\n"
    named.chmod(0o666)
    with pytest.raises(ct.TrustError, match="names"):
        tool.run("x")


def test_an_engine_file_is_checked_but_not_read_as_a_configuration(tmp_path):
    engine = trusted_file(tmp_path / "engine.so", "binary\n.include relative.cnf\n")
    tool = fake_tool(tmp_path, f"dynamic_path = {engine}\n")
    assert tool.run("x").out == "ok\n"


def test_a_dynamic_path_is_not_a_module_for_the_fips_provider(tmp_path):
    (tmp_path / "mods").mkdir()
    engine = trusted_file(tmp_path / "engine.so")
    tool = fake_tool(tmp_path, f"fips = fips_sect\ndynamic_path = {engine}\n")
    with pytest.raises(ct.TrustError):
        tool.run("x")  # the FIPS module is still looked for in the program's directory


def test_the_acknowledgement_check_builds_its_driver_from_the_callers_environment(
    pki, monkeypatch, tmp_path
):
    explicit = {
        ct.OPENSSL_ENV: system_openssl(tmp_path),
        ct.CONF_ENV: str(tmp_path / "openssl.cnf"),
    }
    pki.import_crl(pki.ca.crl(number=1))
    entry, at, _time = signed_ack(pki.site, monkeypatch)
    stand_for_all(monkeypatch)
    monkeypatch.delenv(ct.OPENSSL_ENV, raising=False)
    monkeypatch.delenv(ct.CONF_ENV, raising=False)
    assert ct.ack_verifies(pki.site.store, entry, at, explicit)
    assert not ct.ack_verifies(pki.site.store, entry, at, {})  # no driver to run


def test_a_scan_passes_its_environment_to_the_acknowledgement_check(site, monkeypatch):
    entry, at, _time = signed_ack(site, monkeypatch)
    seen = []
    monkeypatch.setattr(
        ct,
        "ack_verifies",
        lambda store, e, stamp, environ=None, mac_key=None: seen.append(
            (environ, mac_key)
        ),
    )
    scan = ct._Scan(site.store, {"NGARI_X": "1"}, b"key")
    scan._ack_counts(entry, at)
    assert seen == [({"NGARI_X": "1"}, b"key")]


def forge_macs(site, *actions):
    """The lines of these actions as they stood, now carrying a MAC that does
    not check."""
    import json

    log = cs.audit_log_path(site.store)
    kept = []
    for text in log.read_text().splitlines():
        entry = json.loads(text)
        if entry["action"] in actions:
            # each its own, as a repeat counts once, and not the length of a
            # MAC, so a reader that kept the line sees it change
            entry["mac"] = f"{len(kept):065x}"
            text = json.dumps(entry)
        kept.append(text)
    log.write_text("\n".join(kept) + "\n")


def test_an_acknowledgement_rests_only_on_lines_whose_mac_checks(site, monkeypatch):
    entry, at, time = signed_ack(site, monkeypatch)
    key = site.plane._audit_mac_key
    store = site.store
    assert ct.ack_verifies(store, entry, at, mac_key=key)
    assert ct.clock_problem(store, time.at, mac_key=key) is None
    forge_macs(site, "operator_pinned", "operator_card_checked")
    assert ct.ack_verifies(
        store, entry, at
    )  # a keyless read takes the lines as they are
    assert not ct.ack_verifies(store, entry, at, mac_key=key)
    assert ct.clock_problem(store, time.at) is None
    assert ct.clock_problem(store, time.at, mac_key=key) == "clock"
    assert ct.make_clock_check(store, mac_key=lambda: key)(time.at) == "clock"
    assert ct.make_clock_check(store, mac_key=key)(time.at) == "clock"
    assert ct.make_clock_check(store)(time.at) is None


def test_the_clock_check_fails_closed_when_the_key_cannot_be_had(site, monkeypatch):
    _entry, _at, time = signed_ack(site, monkeypatch)

    def gone():
        raise RuntimeError("the kernel is gone")

    assert ct.make_clock_check(site.store)(time.at) is None
    assert ct.make_clock_check(site.store, mac_key=gone)(time.at) == "clock"
