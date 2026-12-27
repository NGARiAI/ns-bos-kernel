"""The files the console serves, held in memory.

A manifest (`asset-manifest.json`: a version and a list of path, size and
SHA-256) names every file. The console reads each one at start, refuses to
start on a size or a digest that differs, and answers requests from the
resulting dict by exact path. No request reads a file, and nothing is listed.
"""

import hashlib
import json
import os
import stat

MANIFEST = "asset-manifest.json"
SHELL = "index.html"
TEST_SHELL = "index-test.html"
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_FILES = 512
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".ico": "image/x-icon",
    ".map": "application/json",
    ".webmanifest": "application/manifest+json",
}


class AssetError(Exception):
    """The files do not match their manifest."""


class Asset:
    def __init__(self, body: bytes, content_type: str, sha256: str):
        self.body, self.content_type, self.sha256 = body, content_type, sha256


def _plain_path(path) -> bool:
    return (
        isinstance(path, str)
        and 0 < len(path) <= 200
        and not path.startswith("/")
        and all(part not in ("", ".", "..") for part in path.split("/"))
        and path.isascii()
        and all(c.isalnum() or c in "-_./" for c in path)
    )


def _read(root: str, path: str) -> bytes:
    """The bytes of a regular file under root, opened without following a link."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        parts = path.split("/")
        for part in parts[:-1]:
            nxt = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=fd,
            )
            os.close(fd)
            fd = nxt
        file_fd = os.open(parts[-1], flags, dir_fd=fd)
    finally:
        os.close(fd)
    with os.fdopen(file_fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise AssetError("not a regular file")
        return handle.read(MAX_FILE_BYTES + 1)


def manifest_digest(root: str) -> str | None:
    """The SHA-256 of the manifest file, or None when it cannot be read."""
    try:
        return hashlib.sha256(_read(root, MANIFEST)).hexdigest()
    except (OSError, AssetError):
        return None


def load(
    root: str, expected_manifest_sha256: str | None = None
) -> tuple[dict[str, Asset], str]:
    """(files by served path, SHA-256 of the manifest). Raises AssetError for
    a file that is missing, has another size or digest than the manifest says,
    or a manifest that is not the kind this reads."""
    try:
        raw = _read(root, MANIFEST)
        manifest = json.loads(raw)
    except (OSError, ValueError, AssetError):
        raise AssetError("the manifest cannot be read") from None
    manifest_sha = hashlib.sha256(raw).hexdigest()
    if (
        expected_manifest_sha256 is not None
        and manifest_sha != expected_manifest_sha256
    ):
        raise AssetError("the manifest is not the one the settings name")
    listed = manifest.get("files") if isinstance(manifest, dict) else None
    if (
        manifest.get("version") != 1
        or not isinstance(listed, list)
        or not 0 < len(listed) <= MAX_FILES
    ):
        raise AssetError("the manifest is not valid")
    files: dict[str, Asset] = {}
    for item in listed:
        if not isinstance(item, dict) or set(item) != {"path", "size", "sha256"}:
            raise AssetError("the manifest is not valid")
        path, size, digest = item["path"], item["size"], item["sha256"]
        if not _plain_path(path) or path in files or path == MANIFEST:
            raise AssetError("the manifest is not valid")
        if type(size) is not int or not isinstance(digest, str) or len(digest) != 64:
            raise AssetError("the manifest is not valid")
        suffix = os.path.splitext(path)[1].lower()
        if suffix not in TYPES:
            raise AssetError("the manifest names a type the console does not serve")
        try:
            body = _read(root, path)
        except (OSError, AssetError):
            raise AssetError(f"{path} cannot be read") from None
        if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
            raise AssetError(f"{path} differs from the manifest")
        files[path] = Asset(body, TYPES[suffix], digest)
    if SHELL not in files or TEST_SHELL not in files:
        raise AssetError("the manifest holds no shell, or no test-mode shell")
    return files, manifest_sha


def shell_for(files: dict[str, Asset], test_mode: bool) -> Asset:
    """The page that starts the UI: the test-mode shell while a test login is
    on, and the plain one otherwise."""
    return files[TEST_SHELL if test_mode else SHELL]
