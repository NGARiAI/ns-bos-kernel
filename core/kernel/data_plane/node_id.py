"""The device's own identity: sovereign/node.json holds 16 random bytes, made
once at the first start on the device with O_EXCL and never shipped in an
image. A change request and a confirm name it, so a signature made for one
device does not apply on another. A device cloned from another one's disk
shares its id until node.json is removed.

A file that is there and does not read is an error, never a reason to make a
new id: a new id would void every signature made for the old one."""

import json
import os
import re
from collections.abc import Callable
from pathlib import Path

from . import rng
from .keys import _sync_directory, _write_synced, make_private_dir

NODE_FILE = "node.json"
NODE_VERSION = 1
_NODE_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)


class NodeIdError(Exception):
    """node.json cannot be used. The message names no content of the file."""


def node_path(store: Path) -> Path:
    return Path(store) / NODE_FILE


def valid(node) -> bool:
    return isinstance(node, str) and _NODE_ID.fullmatch(node) is not None


def read_node(store: Path) -> str | None:
    """The node id, or None when there is no node.json. A file that cannot be
    read or is not exactly a version and a 32-digit hex id raises NodeIdError."""
    path = node_path(store)
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise NodeIdError(f"{path} cannot be read ({exc.strerror})") from None
    try:
        record = json.loads(data)
    except (ValueError, RecursionError):
        raise NodeIdError(f"{path} is not JSON") from None
    if (
        not isinstance(record, dict)
        or set(record) != {"version", "node"}
        or type(record["version"]) is not int
        or record["version"] != NODE_VERSION
        or not valid(record["node"])
    ):
        raise NodeIdError(f"{path} must hold exactly a version and a 32-digit node id")
    return record["node"]


def ensure_node(
    store: Path, record: Callable[[str], None] | None = None
) -> tuple[str, bool]:
    """The node id and whether it was made now. A new id is passed to record
    (which writes the audit entry) before the file is made, so an id that
    exists is always one the log names; a record that raises leaves no file."""
    existing = read_node(store)
    if existing is not None:
        return existing, False
    node = rng.random_hex(16)
    if record is not None:
        record(node)
    make_private_dir(Path(store))
    data = (json.dumps({"version": NODE_VERSION, "node": node}) + "\n").encode()
    try:
        fd = os.open(node_path(store), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise NodeIdError("node.json appeared while it was being made") from None
    _write_synced(fd, data)
    _sync_directory(Path(store))
    return node, True
