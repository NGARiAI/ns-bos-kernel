"""docs/CONSOLE_PROCESS.md against the code: its numbers, its routes and its
variables, so the page cannot drift from the process."""

import re
from pathlib import Path

from core.console import assets, guard, tls

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "CONSOLE_PROCESS.md").read_text()
FLAT = " ".join(PAGE.split())
MAIN = (ROOT / "core" / "console" / "__main__.py").read_text()
ROUTES = (ROOT / "core" / "console" / "routes.py").read_text()
KEYGEN = (ROOT / "core" / "console" / "keygen.py").read_text()
KERNEL_API = (ROOT / "core" / "kernel" / "console_api.py").read_text()
SERVICE = (ROOT / "packaging" / "systemd" / "nsbos-console.service").read_text()


def constant(name: str) -> float:
    return float(re.search(rf"^{name} = ([0-9.]+)$", MAIN, re.MULTILINE).group(1))


def test_the_numbers_the_page_gives_are_the_codes():
    assert (
        constant("IDLE_SECONDS") == 600
        and "no connection has been open for 600" in FLAT
    )
    assert (
        constant("REFRESH_SECONDS") == 15
        and "Every 15 seconds it says hello again" in FLAT
    )
    assert (
        guard.CONNECTION_AGE_SECONDS == 60
        and "After 60 seconds a connection gets" in FLAT
    )
    assert (
        guard.CONNECTION_HARD_SECONDS == 90
        and "90 seconds a connection at most" in FLAT
    )
    assert guard.BODY_BYTES == 64 * 1024 and "Body | 64 KiB (413)" in FLAT
    assert (
        guard.HEADER_BLOCK_BYTES == 16 * 1024 and "Header block | 16 KiB (431)" in FLAT
    )
    assert guard.REQUEST_SECONDS == 30 and "30 seconds a request (408)" in FLAT
    assert tls.HANDSHAKE_SECONDS == 10 and "10 seconds a handshake" in FLAT
    assert "10 seconds for a request head to arrive" in FLAT
    assert guard.MAX_CONNECTIONS == 64 and "Open connections | 64" in FLAT
    assert guard.MAX_PENDING == 32 and "Pending handshakes | 32" in FLAT
    assert (
        guard.MAX_PER_SOURCE == 16
        and "20 new connections in 10 seconds, 16 open" in FLAT
    )
    limits = guard.Limits()
    assert (limits.connections.count, limits.connections.seconds) == (20, 10)
    assert "20 new connections in 10 seconds" in FLAT
    assert (limits.requests.count, limits.requests.seconds) == (50, 2.5)
    assert "50 requests in 2.5 seconds" in FLAT
    assert (limits.opens_each.count, limits.opens_all.count) == (5, 30)
    assert "5 a minute for one certificate, 30 a minute in all" in FLAT
    assert (limits.test_pin.count, limits.test_pin.seconds) == (1, 2)
    assert (limits.exports.count, limits.jobs.count) == (1, 2)
    assert "1 export a minute, 2 jobs a minute" in FLAT


def test_the_numbers_the_page_adds_for_the_routes_files_and_kernel_are_the_codes():
    assert assets.MAX_FILES == 512 and "1 to 512 entries" in FLAT
    assert assets.MAX_FILE_BYTES == 8 * 1024 * 1024
    assert "up to 8 MiB plus one byte" in FLAT
    assert "at most 200 ASCII characters" in FLAT
    assert "0 < len(path) <= 200" in Path(assets.__file__).read_text()
    assert len(guard.PERMISSIONS.split(", ")) == 27
    assert "denies the 27 features it lists" in FLAT
    assert "1 <= days <= 3650" in KEYGEN
    assert "`--days` (default 365, from 1 to 3650)" in FLAT
    assert '"5" if reason == "busy" else "60"' in ROUTES
    assert "(`Retry-After` 5 and 60 seconds)" in FLAT
    assert "max_num_fields=8" in ROUTES and "len(value) > 256" in ROUTES
    assert "len(value) > 4" in ROUTES and "[:16]" in ROUTES
    assert "a value at most 256 characters" in FLAT and "`limit` at most 4" in FLAT
    assert (
        "an audit query of more than 8 fields" in FLAT and "the node cut to 16" in FLAT
    )
    for name, number, words in (
        ("POSTURE_INTERVAL_SECONDS", 60, "ran one in the last 60 seconds"),
        ("POSTURE_STALE_SECONDS", 600, "older than 600 seconds"),
        ("HELLOS_PER_MINUTE", 6, "limited to 6 a minute"),
        ("EXPORTS_PER_MINUTE", 1, "1 export a minute for a session"),
    ):
        found = re.search(rf"^{name} = ([0-9.]+)$", KERNEL_API, re.MULTILINE)
        assert found and float(found.group(1)) == number, name
        assert words in FLAT, name
    assert "Limiter(1, ATTEMPT_INTERVAL_SECONDS" in KERNEL_API
    assert "limited to 50 requests in 2.5 seconds for each source" in FLAT
    limits = guard.Limits()
    assert (limits.requests.count, limits.requests.seconds) == (50, 2.5)


def test_the_exit_line_holds_the_four_counts_the_page_names():
    names = re.search(r"self\.stats = \{(.*?)\}", ROUTES, re.DOTALL).group(1)
    counts = re.findall(r'"([a-z_]+)":', names)
    assert counts == ["connections", "refused_connections", "requests", "slow_heads"]
    for count in counts:
        assert f"`{count}`" in PAGE, count
    assert "one JSON line" in FLAT and "four counts" in FLAT


def test_the_service_unit_has_the_settings_the_page_names():
    for line in (
        "Restart=on-failure",
        "RestartSec=2",
        "UMask=0077",
        "LimitNOFILE=256",
        "RuntimeDirectoryMode=0700",
        "StateDirectoryMode=0700",
        "After=ns-bos-kernel.service",
        "Environment=NGARI_FIPS=1",
        "Environment=OPENSSL_CONF=/etc/ns-bos/console-openssl.cnf",
        "ExecStart=/opt/ns-bos/console-venv/bin/python -I -m core.console",
        "ReadWritePaths=-/run/ns-bos/console",
    ):
        assert line in SERVICE, line
    assert "NGARI_CONSOLE_KERNEL_USER" not in SERVICE
    assert "`/opt/ns-bos/console-venv/bin/python -I -m core.console`" in PAGE
    assert "sets no `NGARI_CONSOLE_KERNEL_USER`" in FLAT


def test_the_page_lists_every_variable_the_code_reads():
    used = set(re.findall(r'"((?:NGARI_CONSOLE|NGARI_FIPS)[A-Z_]*)"', MAIN))
    used |= {"NGARI_CONSOLE_STATE_DIR", "NGARI_CONSOLE_RUN_DIR"}
    for name in used:
        assert f"`{name}`" in PAGE, name
    for name in ("STATE_DIRECTORY", "RUNTIME_DIRECTORY", "OPENSSL_CONF"):
        assert f"`{name}`" in PAGE


def test_the_page_lists_every_route():
    for path in re.findall(r'Route\("(/[^"]*)"', ROUTES):
        stem = re.sub(r"\{[a-z]+\}", "", path).rstrip("/") or "/"
        if stem.startswith("/api/"):
            assert stem.split("/api/", 1)[1].split("/")[-1] in PAGE, path
    for path, method in re.findall(r'"(/api/[a-z/]+)": "([a-z_]+)"', ROUTES):
        assert path.removeprefix("/api/") in PAGE.replace(
            "`GET /api/overview`", "overview"
        ), path
        if path in ("/api/audit/verify", "/api/posture/run"):
            assert f"`{method}`" in PAGE, method
    assert "Every other path is 404" in FLAT


def test_the_exit_statuses_are_the_codes():
    for code, word in (
        (0, "idle"),
        (1, "expect"),
        (2, "usage"),
        (3, "kernel"),
        (4, "settings"),
        (5, "local"),
    ):
        assert re.search(rf"\| {code} \|.*{word}", PAGE), code
    assert MAIN.count("Stop(5,") >= 5 and "Stop(3," in MAIN and "Stop(4," in MAIN


def test_the_page_follows_the_house_style_and_claims_no_compliance():
    for mark in ("—", "–"):
        assert mark not in PAGE
    for word in (
        "leverage",
        "robust",
        "seamless",
        "harness",
        "unlock",
        "ecosystem",
        "journey",
    ):
        assert not re.search(rf"\b{word}\b", PAGE, re.IGNORECASE), word
    text = FLAT.lower().replace("not that the provider is a validated module", "")
    for claim in ("compliant", "certified", "validated"):
        assert claim not in text.replace(
            "claims no compliance and no fips validation", ""
        )


def test_every_test_the_claim_page_names_exists_and_it_says_what_is_not_done():
    page = (ROOT / "docs" / "CONSOLE_TESTS.md").read_text()
    defined = set()
    for path in (ROOT / "tests").glob("test_*.py"):
        defined |= set(re.findall(r"^def (test_\w+)\(", path.read_text(), re.MULTILINE))
    named = set(re.findall(r"`(test_\w+)`", page))
    assert len(named) > 40
    assert sorted(named - defined) == []
    flat = " ".join(page.split())
    assert "A manual pass with a screen reader, in any browser." in flat
    assert "A full accessibility audit by a person" in flat
    assert "Nothing here states that the console meets WCAG, Section 508" in flat
