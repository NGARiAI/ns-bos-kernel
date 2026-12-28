"""The console under the FIPS provider: it starts with `NGARI_FIPS=1`,
completes handshakes with the approved suites only and refuses the rest.
These tests run in the FIPS-only test environment, where
OPENSSL_CONF and OPENSSL_MODULES name a FIPS provider; elsewhere they skip."""

import os
import shutil
import ssl
import subprocess
from pathlib import Path

import pytest
from console_process import (
    RunningConsole,
    child_env,
    console_python,
    keygen,
    running_fixture,
    site_fixture,
    write_identity,
)

ROOT = Path(__file__).resolve().parent.parent
APPROVED = {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"}


@pytest.fixture
def site(tmp_path, monkeypatch):
    yield from site_fixture(tmp_path, monkeypatch)


@pytest.fixture
def running(site, tmp_path):
    yield from running_fixture(site, tmp_path)


def console_fips_conf(tmp_path: Path) -> Path | None:
    """The shipped console configuration with the FIPS module of the test
    environment included, or None outside it."""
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
    text = (ROOT / "packaging" / "openssl" / "console-openssl.cnf").read_text()
    text = text.replace("/etc/ns-bos/fipsmodule.cnf", str(include))
    conf = tmp_path / "console-fips.cnf"
    conf.write_text(f"{text}\n[fips_sect]\nmodule = {module}\n")
    conf.chmod(0o600)
    return conf


@pytest.fixture
def fips_env(tmp_path):
    conf = console_fips_conf(tmp_path)
    if conf is None:
        if os.environ.get("NGARI_REQUIRE_FIPS_ENV") == "1":
            pytest.fail("NGARI_REQUIRE_FIPS_ENV=1 and no FIPS provider is named")
        pytest.skip("not in the FIPS test environment")
    console_python()
    return {
        "OPENSSL_CONF": str(conf),
        "OPENSSL_MODULES": os.environ["OPENSSL_MODULES"],
        "NGARI_FIPS": "1",
    }


def test_the_key_command_runs_under_the_fips_provider(tmp_path, fips_env):
    done = keygen(tmp_path, child_env(tmp_path, fips_env))
    assert done.returncode == 0, done.stdout + done.stderr
    assert "certificate SHA-256: " in done.stdout


@pytest.mark.parametrize("user", ["alice", "dave"])
def test_handshakes_under_fips_use_approved_suites_with_ec_and_rsa_cards(
    site, tmp_path, fips_env, user
):
    running = RunningConsole(site, tmp_path, extra_env=fips_env).start()
    try:
        assert "providers: fips,base" in running.text()
        page = running.browser(user)
        status, body, _ = page.login()
        assert status == 200, (body, running.text())
        assert page.last_tls[0] == "TLSv1.3" and page.last_tls[1] in APPROVED
        assert page.get("/api/overview")[0] == 200
    finally:
        running.kill()


def test_a_tls_12_client_and_a_chacha20_client_fail_under_fips(
    site, tmp_path, fips_env
):
    running = RunningConsole(site, tmp_path, extra_env=fips_env).start()
    try:
        old = running.browser(
            "alice", minimum=ssl.TLSVersion.TLSv1_2, maximum=ssl.TLSVersion.TLSv1_2
        )
        with pytest.raises(ssl.SSLError):
            old.connect()
        if shutil.which("openssl"):
            cert, key = write_identity(tmp_path, site, "alice")
            done = subprocess.run(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{running.port}", "-tls1_3",
                 "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-cert", cert, "-key", key,
                 "-CAfile", str(running.server_cert), "-quiet"],
                input=f"GET /api/banner HTTP/1.1\r\nHost: {running.hosts}\r\n\r\n",
                capture_output=True, text=True, timeout=30, check=False,
                env={k: v for k, v in os.environ.items() if k not in ("OPENSSL_CONF", "OPENSSL_MODULES")},
            )  # fmt: skip
            assert "HTTP/1.1" not in done.stdout
        assert running.stop() == 0
        assert running.summary()["requests"] == 0
    finally:
        running.kill()


def test_the_pages_their_files_and_the_api_are_served_under_fips(
    site, tmp_path, fips_env
):
    import json

    running = RunningConsole(site, tmp_path, extra_env=fips_env).start()
    try:
        page = running.browser("alice")
        assert page.login()[0] == 200
        manifest = json.loads(
            (ROOT / "packaging/console-ui/asset-manifest.json").read_text()
        )
        files = [
            "/" + f["path"]
            for f in manifest["files"]
            if f["path"].startswith("assets/")
        ]
        for path in ["/", "/audit", "/posture", "/settings", *files]:
            assert page.get(path, raw=True)[0] == 200, path
        for path in ("/api/overview", "/api/posture", "/api/settings", "/api/models"):
            assert page.get(path)[0] == 200, path
    finally:
        running.kill()
