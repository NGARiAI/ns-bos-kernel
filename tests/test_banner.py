"""The README banners state the release version."""

import re
from pathlib import Path

import pytest

from core.kernel import VERSION

ASSETS = Path(__file__).resolve().parent.parent / "docs" / "assets"
_VERSION_TEXT = re.compile(r'<text\b[^>]*\bid="version"[^>]*>([^<]*)</text>')


@pytest.mark.parametrize("name", ["banner-dark.svg", "banner-light.svg"])
def test_banner_version_matches_package_version(name):
    found = _VERSION_TEXT.findall((ASSETS / name).read_text(encoding="utf-8"))
    assert found == [f"v{VERSION}"]
