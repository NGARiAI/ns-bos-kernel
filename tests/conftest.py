"""Shared fixtures. The software TPM is a swtpm instance in tmp_path, never the
hardware chip. NGARI_REQUIRE_TPM_SIM=1 turns a skip into a failure.

A raw libtpms state file comes up with no PCR banks, so a PCR policy cannot be
tested on it, and two such states can share a seed, so they are not two
distinct TPMs. The state is therefore manufactured with swtpm_setup, which
allocates a sha256 bank and gives each state its own seed, and reached over a
unix socket for as long as the test runs."""

import asyncio
import gc
import os
import shutil
import signal
import subprocess
import sys
import time
import weakref
from pathlib import Path

import pytest


def _start_soft_tpm(directory: Path):
    """(tcti, stop) for a swtpm with a sha256 PCR bank, unique to directory."""
    directory.mkdir(parents=True, exist_ok=True)
    reason = None
    for tool in ("swtpm", "swtpm_setup"):
        if shutil.which(tool) is None:
            reason = f"{tool} not installed (packages swtpm and swtpm-tools)"
            break
    if reason is None:
        setup = subprocess.run(
            [
                "swtpm_setup",
                "--tpm2",
                "--tpmstate",
                str(directory),
                "--pcr-banks",
                "sha256",
            ],
            capture_output=True,
            check=False,
        )
        if setup.returncode != 0:
            reason = (
                f"swtpm_setup failed: {setup.stderr.decode(errors='replace')[-300:]}"
            )
    if reason:
        if os.environ.get("NGARI_REQUIRE_TPM_SIM") == "1":
            pytest.fail(f"software TPM required but {reason}")
        pytest.skip(reason)

    sock = directory / "sock"
    pid_file = directory / "pid"
    start = subprocess.run(
        [
            "swtpm",
            "socket",
            "--tpm2",
            "--tpmstate",
            f"dir={directory}",
            "--ctrl",
            f"type=unixio,path={sock}.ctrl",
            "--server",
            f"type=unixio,path={sock}",
            "--flags",
            "not-need-init,startup-clear",
            "--daemon",
            "--pid",
            f"file={pid_file}",
        ],
        capture_output=True,
        check=False,
    )
    if start.returncode != 0:
        pytest.fail(
            "swtpm did not start: " + start.stderr.decode(errors="replace")[-300:]
        )

    deadline = time.monotonic() + 10
    while not sock.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not sock.exists():
        pytest.fail(f"swtpm socket {sock} did not appear")

    pid = int(pid_file.read_text().strip())

    def stop():
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass

    return f"swtpm:path={sock}", stop


# The meters built while a test runs, as weak references; None between tests.
_built: list | None = None
_METER_MODULES = ("gateway.meter", "core.kernel.gateway.meter")
# The constructor each wrapped meter class had before it was wrapped.
_originals: dict = {}


# The meter modules that were loaded when the test's fixture ran.
_loaded: set = set()


def _track_meters(names=_METER_MODULES) -> list:
    """Make each meter class of the modules in names that is loaded record
    the instances it builds in `_built`, and return the classes wrapped by
    this call. A class is wrapped once until _unwrap_meters restores it; the
    kernel's modules can be loaded under two names, so both are looked for."""
    wrapped = []
    for name in names:
        cls = getattr(sys.modules.get(name), "Meter", None)
        if cls is None or getattr(cls.__init__, "records_meters", False):
            continue
        original = cls.__init__
        _originals[cls] = original

        def init(self, *args, _original=original, **kwargs):
            _original(self, *args, **kwargs)
            if _built is not None:
                _built.append(weakref.ref(self))

        init.records_meters = True
        cls.__init__ = init
        wrapped.append(cls)
    return wrapped


def _unwrap_meters() -> None:
    """Put back the constructor of every class _track_meters wrapped, so
    nothing of the wrapper outlives the test."""
    while _originals:
        cls, original = _originals.popitem()
        cls.__init__ = original


def _open(refs: list) -> list:
    """The references among refs to a meter that still holds the lock of its
    store."""
    return [r for r in refs if r() is not None and r()._lock_fd >= 0]


@pytest.fixture(autouse=True)
def meters_built_by_the_test():
    """Start the record of the meters a test builds."""
    global _built, _loaded
    _loaded = {name for name in _METER_MODULES if name in sys.modules}
    _track_meters()
    _built = []
    yield


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item, nextitem):
    """A test closes every meter it builds. A meter left open is freed by
    the collector inside some later test, where its close runs
    whatever that test has patched. The check runs after every fixture is
    finished, so after the patches are undone. Only meters this test built
    are looked at, and the collector runs only when one of them is still
    open: a meter dropped in a reference cycle is then closed here, with
    nothing patched. One still open after that is closed, and fails the
    test. The constructors are restored last. A test whose fixture never
    ran, such as a skipped one, built nothing that is looked at: its
    teardown only restores the constructors."""
    global _built, _loaded
    try:
        result = yield
        if _built is None:
            return result
        built, _built = _built, None
        # A class first loaded during this test was not recording when the
        # test began, and every instance of it is this test's.
        later = [n for n in _METER_MODULES if n not in _loaded]
        for cls in _track_meters(later):
            built += [weakref.ref(o) for o in gc.get_objects() if type(o) is cls]
        refs = _open(built)
        if refs:
            gc.collect()
            refs = _open(refs)
            left = [r() for r in refs]
            for each in left:
                each.close()
            assert not left, f"{len(left)} meter(s) left open by this test"
    finally:
        _built, _loaded = None, set()
        _unwrap_meters()
    return result


@pytest.fixture(scope="session")
def no_reader_shim(tmp_path_factory):
    """The folder holding an opensc-tool that finds no reader, made once."""
    shim = tmp_path_factory.mktemp("no-reader")
    tool = shim / "opensc-tool"
    tool.write_text("#!/bin/sh\nexit 1\n")
    tool.chmod(0o755)
    return shim


@pytest.fixture(autouse=True)
def no_reader_is_asked(no_reader_shim, monkeypatch):
    """No test runs the host's opensc-tool, which would match a card in a real
    reader and could send it a command: an opensc-tool that finds no reader
    comes first on the path, for this process and for any command it starts. A
    test of the card checks gives them a fake `run` of its own."""
    monkeypatch.setenv(
        "PATH", f"{no_reader_shim}{os.pathsep}{os.environ.get('PATH', '')}"
    )


@pytest.fixture(autouse=True)
def stdin_as_given(monkeypatch):
    """Each test starts with the stdin the run was given: a test that sets
    sys.stdin to a terminal of its own has it put back when it ends, so a later
    test never reads that terminal as a person at the keyboard."""
    monkeypatch.setattr(sys, "stdin", sys.stdin)


@pytest.fixture(autouse=True)
def air_gap_default(monkeypatch):
    """Tests run with the setting unset, as shipped; a test that needs it
    set does so itself."""
    monkeypatch.delenv("NGARI_AIR_GAP", raising=False)


@pytest.fixture(autouse=True)
def unsponsored_agents(request, monkeypatch):
    """Most tests register agents with no manifest, which the kernel refuses
    unless NGARI_ALLOW_UNSPONSORED_AGENTS=1. A test marked `sponsorship` runs
    with the setting unset, as a deployment does."""
    if request.node.get_closest_marker("sponsorship"):
        monkeypatch.delenv("NGARI_ALLOW_UNSPONSORED_AGENTS", raising=False)
    else:
        monkeypatch.setenv("NGARI_ALLOW_UNSPONSORED_AGENTS", "1")


@pytest.fixture(autouse=True)
def log_from_before_card_proofs(request, monkeypatch):
    """A test marked `legacy_proofs` is about lines written before the keyed
    marker that requires card proofs: the kernel's start marker in it does not
    require them. Every other test runs as a fresh install does, with the
    marker the kernel writes now, so a pin or card check that claims possession
    carries the card's proof."""
    if not request.node.get_closest_marker("legacy_proofs"):
        return
    import importlib

    import core.kernel  # noqa: F401 - puts the flat names on the path

    for name in ("core.kernel.data_plane", "data_plane"):
        plane = importlib.import_module(name)
        entries = plane.command_entries
        real = plane.SovereignDataPlane._audit_command_entries_keyed

        def earlier(self, real=real, entries=entries):
            kept = entries.CARD_PROOFS
            entries.CARD_PROOFS = "card_proofs_before"
            try:
                real(self)
            finally:
                entries.CARD_PROOFS = kept

        monkeypatch.setattr(
            plane.SovereignDataPlane, "_audit_command_entries_keyed", earlier
        )


@pytest.fixture
def soft_tpm(tmp_path):
    tcti, stop = _start_soft_tpm(tmp_path / "tpm-a")
    yield tcti
    stop()


@pytest.fixture
def other_tpm(tmp_path):
    tcti, stop = _start_soft_tpm(tmp_path / "tpm-b")
    yield tcti
    stop()


@pytest.fixture
def master_key_sealed(soft_tpm, tmp_path):
    """One master key sealed on the software TPM for the store under
    tmp_path/data, before anything starts it. A start takes such a store as
    it is, on its sealed master key, and makes no keystore for it."""
    from core.kernel.data_plane.tpm import TPMKeyProvider

    keys_dir = tmp_path / "data" / "sovereign" / "keys"
    TPMKeyProvider(keys_dir, tcti=soft_tpm).load_or_create()


SOFTHSM_MODULE = "/usr/lib/softhsm/libsofthsm2.so"


class SoftCard:
    """A SoftHSM token standing in for a PIV card, in tmp_path."""

    pin = "123456"

    def __init__(self, root: Path):
        self.root = root
        self.module = SOFTHSM_MODULE
        self.token = "operator"
        self.cert = None
        self.ids = set()  # key IDs that hold a key and a certificate

    def _p11(self, *args):
        subprocess.run(
            ["pkcs11-tool", "--module", self.module, "--token-label", self.token,
             "--login", "--pin", self.pin, *args],
            cwd=self.root, capture_output=True, check=True,
        )  # fmt: skip

    def issue(
        self,
        kind="ec",
        days=30,
        start_days_ago=1,
        card_key=None,
        cn="Test Operator",
        rsa_bits=2048,
        key_id="01",
    ):
        """Put a key and a certificate on the card. card_key, when given,
        replaces the private key so the card holds a copied certificate."""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID

        def new_key():
            if kind == "ec":
                return ec.generate_private_key(ec.SECP256R1())
            return rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)

        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = datetime.datetime.now(datetime.timezone.utc)
        start = now - datetime.timedelta(days=start_days_ago)
        try:
            key = new_key()
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(start)
                .not_valid_after(start + datetime.timedelta(days=days))
                .sign(key, hashes.SHA256())
            )
        except ValueError:
            from core.kernel.data_plane import fips

            if not fips.probe({fips.FIPS_ENV: "1"})["ok"]:
                raise
            # A FIPS-only library will not make or sign with a key the
            # kernel refuses, so the card for such a test cannot be made.
            pytest.skip("this library refuses the weak key the test needs")
        on_card = new_key() if card_key == "other" else key
        (self.root / "key.der").write_bytes(
            on_card.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (self.root / "cert.der").write_bytes(
            cert.public_bytes(serialization.Encoding.DER)
        )
        if key_id in self.ids:  # one key and one cert per ID, as on a card
            self._p11("--delete-object", "--type", "privkey", "--id", key_id)
            self._p11("--delete-object", "--type", "cert", "--id", key_id)
        self._p11("--write-object", "key.der", "--type", "privkey", "--id", key_id)
        self._p11("--write-object", "cert.der", "--type", "cert", "--id", key_id)
        (self.root / "key.der").unlink()
        self.ids.add(key_id)
        self.cert = cert
        return cert

    def pem(self):
        from cryptography.hazmat.primitives import serialization

        return self.cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def soft_card(tmp_path, monkeypatch):
    reason = None
    if not (shutil.which("softhsm2-util") and shutil.which("pkcs11-tool")):
        reason = "softhsm2 or opensc not installed"
    elif not Path(SOFTHSM_MODULE).exists():
        reason = f"{SOFTHSM_MODULE} missing"
    if reason:
        if os.environ.get("NGARI_REQUIRE_PKCS11_SIM") == "1":
            pytest.fail(f"SoftHSM required but {reason}")
        pytest.skip(reason)
    root = tmp_path / "card"
    (root / "tokens").mkdir(parents=True)
    conf = root / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {root / 'tokens'}\n"
        "objectstore.backend = file\nlog.level = ERROR\n"
    )
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf))
    card = SoftCard(root)
    subprocess.run(
        ["softhsm2-util", "--init-token", "--free", "--label", card.token,
         "--so-pin", "87654321", "--pin", card.pin],
        capture_output=True, check=True,
    )  # fmt: skip
    return card


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "part11(*clauses): the 21 CFR Part 11 clauses a test shows "
        "(docs/validation/TRACE.md, scripts/trace.py)",
    )
    config.addinivalue_line(
        "markers",
        "sponsorship: run with NGARI_ALLOW_UNSPONSORED_AGENTS unset, so an agent "
        "needs a manifest that checks (docs/AGENT_IDENTITY.md)",
    )
    config.addinivalue_line(
        "markers",
        "legacy_proofs: the kernel's start marker does not require card proofs, "
        "as in a log from before it; for tests of lines written before the marker",
    )


@pytest.fixture(autouse=True)
def _no_event_loop_left_running(request):
    """Playwright's sync API keeps an event loop marked as running in the
    thread while its driver lives; outside the browser tests that mark would
    break every asyncio.run, so a test that finds one fails."""
    if not hasattr(request.module, "chromium"):  # the browser fixture lives there
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            pytest.fail("an event loop is marked as running in the test thread")
    yield


@pytest.fixture(autouse=True)
def _umask_is_022_and_left_as_found():
    """Tests that make files and directories for the kernel's checks expect the
    usual umask whatever the session's, and a test that changes the umask
    (main() does) leaves nothing behind for the next one."""
    saved = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(saved)
