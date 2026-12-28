"""SPDX 2.3 SBOM generator for NS-BOS Kernel.

Builds the SBOM from the runtime dependencies declared in a lock
(``core/kernel/requirements.txt`` by default, ``core/console/requirements.txt``
for the console), pinned with ``==`` versions and ``--hash=sha256:``
checksums, so build and development tooling (ruff, bandit, pip-audit, pip
itself) stays out of the package inventory.

Usage:
    python scripts/sbom.py [--requirements PATH] [--output PATH] [--name NAME]
    python scripts/sbom.py --verify-requirements   # exit 1 on any unpinned/missing hash
    python scripts/sbom.py --npm-lock PATH [--output PATH] [--name NAME]
    python scripts/sbom.py --npm-lock PATH --verify-requirements

Runtime deps: stdlib only.
"""

import argparse
import base64
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REQ_DEFAULT = REPO_ROOT / "core" / "kernel" / "requirements.txt"
OUT_DEFAULT = REPO_ROOT / "sbom" / "ns-bos-kernel.spdx.json"

REQ_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[^ \t]+)")
HASH_LINE = re.compile(r"--hash=sha256:(?P<hex>[0-9a-f]{64})\b")


def parse_requirements(path: Path) -> list[dict]:
    """Return [{'name', 'version', 'sha256': set[str]}] for each pinned req."""
    packages: dict[tuple[str, str], dict] = {}
    current: dict | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = REQ_LINE.match(line)
        if m:
            current = {
                "name": m.group("name"),
                "version": m.group("version"),
                "sha256": set(),
            }
            packages[(current["name"].lower(), current["version"])] = current
            continue
        m = HASH_LINE.search(line)
        if m and current is not None:
            current["sha256"].add(m.group("hex").lower())
    return list(packages.values())


def verify_requirements(path: Path) -> None:
    """Fail hard (exit 1) if any declared dep is unpinned or hash-less."""
    errors = []
    for pkg in parse_requirements(path):
        name = pkg["name"]
        if not pkg["version"]:
            errors.append(f"{name}: version must be pinned with ==")
        if not pkg["sha256"]:
            errors.append(f"{name}: missing --hash=sha256 pin")
        if not re.match(r"^[0-9][A-Za-z0-9.!+_~.-]*$", pkg["version"]):
            errors.append(f"{name}: invalid version specifier {pkg['version']!r}")
    if errors:
        print("SBOM require-hashes validation FAILED:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    print(f"requirements OK: {len(parse_requirements(path))} pinned packages")


def generate_sbom(
    requirements_path: Path, output_path: Path, name: str = "ns-bos-kernel"
) -> int:
    pkgs = parse_requirements(requirements_path)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_id = str(uuid.uuid4())

    names = [p["name"].lower() for p in pkgs]
    spdx_packages = []
    for pkg in sorted(pkgs, key=lambda p: (p["name"].lower(), p["version"])):
        # A lock for several Python versions can pin one name twice.
        spdx_id = f"SPDXRef-PACKAGE-{pkg['name']}"
        if names.count(pkg["name"].lower()) > 1:
            spdx_id += f"-{pkg['version']}"
        purl = f"pkg:pypi/{pkg['name']}@{pkg['version']}"
        spdx_packages.append(
            {
                "SPDXID": spdx_id,
                "name": pkg["name"],
                "versionInfo": pkg["version"],
                "supplier": "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "checksums": [
                    {"algorithm": "SHA256", "checksumValue": h}
                    for h in sorted(pkg["sha256"])
                ],
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": purl,
                    }
                ],
            }
        )

    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": f"https://ngari.xyz/{name}/{doc_id}",
        "creationInfo": {
            "created": now,
            "creators": [
                "Tool: scripts/sbom.py",
                "Organization: Bison Venture Partners LLC dba NGARI",
            ],
        },
        "packages": spdx_packages,
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": p["SPDXID"],
            }
            for p in spdx_packages
        ],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"SBOM written: {output_path} ({len(spdx_packages)} runtime packages)")
    return len(spdx_packages)


# Packages of the lock that hold only type declarations: they are installed to
# check types and nothing of them reaches the built files.
TYPE_ONLY = ("@types/", "csstype")
# Development packages whose own code is in the built files: the stylesheet
# carries the base rules of Tailwind CSS, which its MIT licence asks to be
# credited. The plugin that runs it at build time puts nothing of itself in.
BUILD_TIME_SHIPPED = ("tailwindcss",)


def parse_npm_lock(path: Path) -> list[dict]:
    """The packages of an npm lock that ship in the build (not development
    tools other than BUILD_TIME_SHIPPED, not type declarations):
    [{'name', 'version', 'sha512', 'license', 'bundled', 'resolved'}]."""
    lock = json.loads(path.read_text(encoding="utf-8"))
    found = []
    for key, entry in lock.get("packages", {}).items():
        name = key.split("node_modules/")[-1]
        if not key or (entry.get("dev") and name not in BUILD_TIME_SHIPPED):
            continue
        if name.startswith(TYPE_ONLY):
            continue
        integrity = entry.get("integrity", "")
        sha512 = ""
        if integrity.startswith("sha512-"):
            sha512 = base64.b64decode(integrity[7:]).hex()
        found.append(
            {
                "name": key.split("node_modules/")[-1],
                "version": entry["version"],
                "sha512": sha512,
                "license": entry.get("license") or "NOASSERTION",
                "bundled": bool(entry.get("inBundle")),
                "resolved": entry.get("resolved", ""),
            }
        )
    return sorted(found, key=lambda p: (p["name"], p["version"]))


def verify_npm_lock(path: Path) -> None:
    """Fail hard (exit 1) if the lock holds a package without a SHA-512
    integrity value (other than one bundled inside another package, which the
    parent's value covers), one not fetched from the registry over https, or
    if package.json names a range instead of one version."""
    errors = []
    lock = json.loads(path.read_text(encoding="utf-8"))
    for key, entry in lock.get("packages", {}).items():
        if not key:
            continue
        name = key.split("node_modules/")[-1]
        if entry.get("inBundle"):
            continue
        if not str(entry.get("integrity", "")).startswith("sha512-"):
            errors.append(f"{name}: missing sha512 integrity")
        if not str(entry.get("resolved", "")).startswith("https://registry.npmjs.org/"):
            errors.append(f"{name}: not resolved from the registry over https")
    package = json.loads((path.parent / "package.json").read_text(encoding="utf-8"))
    for group in ("dependencies", "devDependencies"):
        for name, version in package.get(group, {}).items():
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                errors.append(f"{name}: {version!r} is not one exact version")
    if errors:
        print("npm lock validation FAILED:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    print(f"npm lock OK: {len(lock['packages']) - 1} packages with integrity values")


def parse_font_sources(path: Path) -> list[dict]:
    """The font files listed in a SOURCES.txt:
    [{'name', 'sha256', 'source', 'commit'}]."""
    found, current = [], {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("file: "):
            current = {"name": line[6:]}
        elif line.startswith("sha256: ") and current:
            current["sha256"] = line[8:]
        elif line.startswith("source: ") and current:
            current["source"] = line[8:]
        elif line.startswith("commit: ") and current:
            current["commit"] = line[8:]
            if current["name"].endswith(".woff2"):
                found.append(current)
    return found


def generate_npm_sbom(lock: Path, output: Path, name: str) -> int:
    """SPDX SBOM of the packages that ship in a front-end build and of the font
    files it serves."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    packages = []
    for pkg in parse_npm_lock(lock):
        spdx_id = "SPDXRef-PACKAGE-" + re.sub(r"[^A-Za-z0-9.-]", "-", pkg["name"])
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": pkg["name"],
                "versionInfo": pkg["version"],
                "supplier": "NOASSERTION",
                "downloadLocation": pkg["resolved"] or "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": pkg["license"],
                "copyrightText": "NOASSERTION",
                "checksums": (
                    [{"algorithm": "SHA512", "checksumValue": pkg["sha512"]}]
                    if pkg["sha512"]
                    else []
                ),
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:npm/{pkg['name'].replace('@', '%40')}@{pkg['version']}",
                    }
                ],
            }
        )
    fonts = lock.parent / "src" / "fonts" / "SOURCES.txt"
    for font in parse_font_sources(fonts):
        packages.append(
            {
                "SPDXID": "SPDXRef-FONT-" + font["name"].removesuffix(".woff2"),
                "name": font["name"],
                "versionInfo": font["commit"],
                "supplier": "NOASSERTION",
                "downloadLocation": f"git+{font['source']}@{font['commit']}",
                "filesAnalyzed": False,
                "licenseConcluded": "OFL-1.1",
                "licenseDeclared": "OFL-1.1",
                "copyrightText": "NOASSERTION",
                "checksums": [{"algorithm": "SHA256", "checksumValue": font["sha256"]}],
            }
        )
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": f"https://ngari.xyz/{name}/{uuid.uuid4()}",
        "creationInfo": {
            "created": now,
            "creators": [
                "Tool: scripts/sbom.py",
                "Organization: Bison Venture Partners LLC dba NGARI",
            ],
        },
        "packages": packages,
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": p["SPDXID"],
            }
            for p in packages
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"SBOM written: {output} ({len(packages)} packages and font files)")
    return len(packages)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--requirements", default=str(REQ_DEFAULT))
    ap.add_argument("--output", default=str(OUT_DEFAULT))
    ap.add_argument("--name", default="ns-bos-kernel")
    ap.add_argument("--verify-requirements", action="store_true")
    ap.add_argument("--npm-lock", default=None)
    args = ap.parse_args()

    req_path = Path(args.requirements)
    if args.npm_lock:
        if args.verify_requirements:
            verify_npm_lock(Path(args.npm_lock))
        else:
            generate_npm_sbom(Path(args.npm_lock), Path(args.output), args.name)
    elif args.verify_requirements:
        verify_requirements(req_path)
    else:
        generate_sbom(req_path, Path(args.output), args.name)
