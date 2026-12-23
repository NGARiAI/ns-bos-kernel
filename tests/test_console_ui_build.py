"""The console's web UI as built: the files the console serves, the lock that
makes the build repeatable, the font files and their licences, and the rules
the page's policy sets for the build's output (docs: CI.md, Console web UI)."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.console import assets

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "ui" / "console"
OUT = ROOT / "packaging" / "console-ui"
FONTS = UI / "src" / "fonts"
REQUIRE_NODE = "NGARI_REQUIRE_NODE"
sys.path.insert(0, str(ROOT / "scripts"))
import sbom

# Addresses that appear in the bundle as XML namespaces or in an error
# message's help text and are never requested.
NEVER_REQUESTED = {
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/XML/1998/namespace",
    "http://www.w3.org/1998/Math/MathML",
    "https://react.dev/errors/",
}


def tree(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def served() -> dict[str, assets.Asset]:
    files, _ = assets.load(str(OUT))
    return files


# -- the fonts ---------------------------------------------------------------------------------


def test_each_font_file_matches_the_digest_and_source_recorded_beside_it():
    listed = FONTS.joinpath("SOURCES.txt").read_text()
    blocks = [b for b in listed.split("\n\n") if b.startswith("file: ")]
    assert len(blocks) == 4
    for block in blocks:
        fields = dict(line.split(": ", 1) for line in block.splitlines())
        data = (FONTS / fields["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == fields["sha256"], fields["file"]
        assert fields["source"].startswith("https://github.com/googlefonts/")
        if fields["file"].endswith(".woff2"):
            assert data[:4] == b"wOF2"
            assert re.fullmatch(r"[0-9a-f]{40}", fields["commit"])


def test_the_licence_text_of_each_typeface_is_the_open_font_licence():
    for name in ("next", "mono"):
        text = FONTS.joinpath(f"OFL-atkinson-hyperlegible-{name}.txt").read_text()
        assert "SIL Open Font License, Version 1.1" in text
        assert "Atkinson Hyperlegible" in text


def test_the_served_fonts_are_the_recorded_files_and_the_only_font_formats():
    listed = FONTS.joinpath("SOURCES.txt").read_text()
    recorded = set(re.findall(r"^sha256: ([0-9a-f]{64})$", listed, re.MULTILINE))
    fonts = [
        a
        for path, a in served().items()
        if path.startswith("assets/") and "woff" in path
    ]
    assert len(fonts) == 2
    for font in fonts:
        assert font.content_type == "font/woff2"
        assert font.sha256 in recorded


# -- the lock ----------------------------------------------------------------------------------


def test_the_ui_lock_pins_exact_versions_with_integrity_values_and_runs_no_install_script():
    sbom.verify_npm_lock(UI / "package-lock.json")
    npmrc = UI.joinpath(".npmrc").read_text().split()
    assert "ignore-scripts=true" in npmrc and "save-exact=true" in npmrc
    lock = json.loads(UI.joinpath("package-lock.json").read_text())
    scripts = [k for k, v in lock["packages"].items() if v.get("hasInstallScript")]
    assert all(
        lock["packages"][k].get("optional") or lock["packages"][k].get("dev")
        for k in scripts
    )
    package = json.loads(UI.joinpath("package.json").read_text())
    assert {
        "react",
        "react-dom",
        "react-aria-components",
        "@internationalized/date",
    } <= set(package["dependencies"])
    assert "axe-core" in package["devDependencies"]


def test_the_ui_sbom_names_every_shipped_package_with_its_version_and_digest_and_both_fonts():
    packages = json.loads(
        ROOT.joinpath("sbom/ns-bos-console-ui.spdx.json").read_text()
    )["packages"]
    names = {p["name"] for p in packages}
    listed = {
        (p["name"], p["versionInfo"], c["checksumValue"])
        for p in packages
        for c in p["checksums"]
        if c["algorithm"] == "SHA512"
    }
    shipped = {
        (p["name"], p["version"], p["sha512"])
        for p in sbom.parse_npm_lock(UI / "package-lock.json")
    }
    assert shipped == listed
    assert {"react", "react-dom", "react-aria-components"} <= names
    # the stylesheet carries Tailwind's base rules, so it is listed; the plugin
    # that runs it at build time and the other tools are not
    assert "tailwindcss" in names and "@tailwindcss/vite" not in names
    assert "vite" not in names and "typescript" not in names
    # type declarations are installed to check types and are not built in
    assert not [n for n in names if n.startswith("@types/") or n == "csstype"]
    for p in packages:
        assert p["downloadLocation"] != "NOASSERTION", p["name"]
    fonts = [p for p in packages if p["name"].endswith(".woff2")]
    assert len(fonts) == 2
    for font in fonts:
        assert re.fullmatch(r"[0-9a-f]{40}", font["versionInfo"])
    assert {
        "atkinson-hyperlegible-next.woff2",
        "atkinson-hyperlegible-mono.woff2",
    } <= names


# -- the output the console serves ---------------------------------------------------------------


def test_the_manifest_names_every_file_and_the_console_accepts_it():
    files = served()
    on_disk = {k for k in tree(OUT) if k != "asset-manifest.json"}
    assert set(files) == on_disk
    assert {"index.html", "index-test.html"} <= set(files)
    assert not [p for p in files if "placeholder" in p]


@pytest.mark.parametrize("shell", ["index.html", "index-test.html"])
def test_a_shell_has_no_inline_script_no_inline_style_and_no_event_attribute(shell):
    html = OUT.joinpath(shell).read_text()
    for script in re.findall(r"<script\b([^>]*)>(.*?)</script>", html, re.DOTALL):
        assert "src=" in script[0] and script[1].strip() == ""
    assert "<style" not in html
    assert not re.search(r"\sstyle\s*=", html)
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert "javascript:" not in html
    assert not re.search(r"(https?:)?//[a-z0-9.-]+\.[a-z]{2,}", html)


def test_the_test_mode_shell_holds_the_band_outside_the_react_root_and_the_other_does_not():
    plain, test = (
        OUT.joinpath(n).read_text() for n in ("index.html", "index-test.html")
    )
    assert "test-band" not in plain
    assert test.index('id="test-band"') < test.index('id="root"')
    assert "Test login: PIN only, a single factor." in test


def test_the_stylesheet_and_scripts_load_nothing_from_outside_the_console():
    files = served()
    css = files[next(p for p in files if p.endswith(".css"))].body.decode()
    assert "data:" not in css and "@import" not in css
    assert not re.findall(r"url\((?!/assets/)", css)
    seen = set()
    for path, asset in files.items():
        if not path.endswith(".js"):
            continue
        text = asset.body.decode()
        seen |= set(re.findall(r"https?://[A-Za-z0-9._/-]+", text))
        assert not re.search(r"data:[a-z]+/[a-z+.-]+[;,]", text), path
        assert "importScripts" not in text and "serviceWorker" not in text, path
        assert "sourceMappingURL" not in text, path
    assert seen <= NEVER_REQUESTED, seen - NEVER_REQUESTED


def test_the_sources_use_no_api_that_turns_text_into_code_or_markup():
    banned = re.compile(
        r"dangerouslySetInnerHTML|\.innerHTML|insertAdjacentHTML|outerHTML|document\.write"
        r"|\beval\(|new Function|createContextualFragment|trustedTypes|<style"
    )
    for path in sorted((UI / "src").rglob("*")):
        if path.suffix in {".ts", ".tsx", ".js", ".css"}:
            assert not banned.search(path.read_text()), path
    # the theme is the one value kept in the browser, and only these two files touch storage
    keeps = {"theme.ts", "theme-init.js"}
    for path in sorted((UI / "src").rglob("*")):
        if path.suffix in {".ts", ".tsx", ".js"} and path.name not in keeps:
            assert not re.search(
                r"localStorage|sessionStorage|indexedDB|document\.cookie",
                path.read_text(),
            ), path
    # no inline style attribute is set from the sources
    for path in sorted((UI / "src").rglob("*.tsx")):
        assert "style={" not in path.read_text(), path


BANNED_WORDING = re.compile(
    r"\b(certified|compliant|validated|secure|protected|trusted|tamper-proof"
    r"|prevents|eliminates|zero[ -]trust)\b",
    re.IGNORECASE,
)
# The one place a banned word may stand in code: the name of a field the
# kernel returns, read as a property (`ca.trusted`) or declared as a key
# (`trusted: boolean`). A word in text or in a string is still refused.
FIELD_NAME = re.compile(
    r"(?<=[\w\])])\.trusted\b|(?<![\w\"'`])trusted\??(?=: (?:boolean|string|number))"
)


def banned_wording(text: str):
    """The first banned word in a source's text, outside comments and outside a
    kernel field's name used as a property or a type key."""
    text = re.sub(r"//.*|/\*.*?\*/", "", text, flags=re.DOTALL)
    return BANNED_WORDING.search(FIELD_NAME.sub("", text))


def test_the_sources_hold_no_wording_the_console_may_not_use():
    for path in sorted((UI / "src").rglob("*.ts*")):
        # text shown to a person sits in JSX or string literals; the pass wording
        # of the posture notes and the tokens are checked here as a whole
        assert not banned_wording(path.read_text()), path
    for path in sorted((UI / "src").rglob("*.ts*")):
        text = path.read_text()
        assert "\u2014" not in text and "\u2013" not in text, path
    for path in OUT.rglob("*.html"):
        text = path.read_text()
        assert "\u2014" not in text and "\u2013" not in text


INVISIBLE = (
    {0x061C, 0xFEFF}
    | set(range(0x200B, 0x2010))
    | set(range(0x202A, 0x202F))
    | set(range(0x2060, 0x2065))
    | set(range(0x2066, 0x206A))
)


def test_no_source_file_holds_a_raw_bidirectional_or_invisible_formatting_character():
    for path in sorted((UI / "src").rglob("*")):
        if path.suffix in {".ts", ".tsx", ".js", ".css", ".html"}:
            held = {hex(ord(c)) for c in path.read_text(encoding="utf-8")} & {
                hex(c) for c in INVISIBLE
            }
            assert not held, (path, held)


def bundle_scripts() -> dict[str, str]:
    return {
        path: asset.body.decode()
        for path, asset in served().items()
        if path.endswith(".js")
    }


# React DOM's own uses of the banned APIs. Each is a pattern with the number of
# times the bundle holds it; text a kernel sends never reaches any of them,
# because no source sets dangerouslySetInnerHTML (checked above).
REACT_DOM_USES = [
    # sets the markup of a detached div to a constant string, to make a script element
    (r"\w+\.innerHTML=`<script><\\/script>`", 1),
    # applies a dangerouslySetInnerHTML prop, once for each of two code paths
    (r"__html!==\w+&&\(\w+\.innerHTML=\w+\)", 2),
    # the names React treats as reserved props
    (r"case`innerHTML`:", 2),
]
BUNDLE_BANNED = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\b"
)


def test_the_bundle_holds_no_way_to_turn_text_into_markup_or_code_beyond_react_doms_own_uses():
    found = dict.fromkeys((p for p, _ in REACT_DOM_USES), 0)
    for path, text in bundle_scripts().items():
        rest = text
        for pattern, _ in REACT_DOM_USES:
            found[pattern] += len(re.findall(pattern, rest))
            rest = re.sub(pattern, "", rest)
        assert not BUNDLE_BANNED.search(rest), (path, BUNDLE_BANNED.search(rest))
    assert found == dict(REACT_DOM_USES)


def test_the_bundle_adds_no_style_element_to_the_head_at_run_time():
    for path, text in bundle_scripts().items():
        assert "head.prepend(" not in text, path


def test_the_notices_file_holds_the_licence_of_every_shipped_package_and_both_typefaces():
    files = served()
    notices = files["assets/THIRD-PARTY-NOTICES.txt"].body.decode()
    assert files["assets/THIRD-PARTY-NOTICES.txt"].content_type.startswith("text/plain")
    shipped = sbom.parse_npm_lock(UI / "package-lock.json")
    assert len(shipped) >= 15
    for pkg in shipped:
        header = f"{pkg['name']} {pkg['version']} ({pkg['license']})"
        assert header in notices, header
        body = notices.split(header, 1)[1].split("=" * 72)[1]
        assert len(body.strip()) > 20, header
    assert "tailwindcss 4.3.5 (MIT)" in notices
    assert (
        notices.split("tailwindcss 4.3.5 (MIT)")[1].split("=" * 72)[1].count("MIT") >= 1
    )
    assert notices.count("SIL Open Font License, Version 1.1") >= 2
    assert "Atkinson Hyperlegible" in notices


# -- the build ---------------------------------------------------------------------------------


def node_env():
    node = shutil.which("node")
    if node is None or not (UI / "node_modules").is_dir():
        if os.environ.get(REQUIRE_NODE) == "1":
            pytest.fail("node or the UI's installed packages are missing")
        pytest.skip("node or ui/console/node_modules is missing (make ui)")
    return dict(os.environ)


def test_building_the_sources_again_gives_the_committed_files_byte_for_byte(tmp_path):
    env = node_env()
    outputs = []
    for n in (1, 2):
        out = tmp_path / f"out{n}"
        run = subprocess.run(
            ["npm", "run", "build"],
            cwd=UI, env={**env, "NSBOS_UI_OUT": str(out)}, capture_output=True, text=True, timeout=600, check=False,
        )  # fmt: skip
        assert run.returncode == 0, run.stdout + run.stderr
        outputs.append(tree(out))
    assert outputs[0] == outputs[1]
    assert outputs[0] == tree(OUT)


def test_the_wording_scan_allows_a_kernel_field_name_and_nothing_else():
    assert not banned_wording("export type Ca = { trusted: boolean };")
    assert not banned_wording("const on = c.trusted === true;")
    assert banned_wording("<p>This is trusted</p>")
    assert banned_wording('const label = "trusted";')
    assert banned_wording("const secure = 1;")
    assert banned_wording("<p>The card is compliant.</p>")
    assert banned_wording('const k = c["trusted"];')
