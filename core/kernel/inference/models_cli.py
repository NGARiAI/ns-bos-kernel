"""Sign, check and pin model manifests, offline (docs/MODEL_SIGNING.md).

    python -m core.kernel.inference.models_cli digest FILE...
    python -m core.kernel.inference.models_cli sign --key KEY --out manifest.json
        [--model NAME=FILE]... [--entry NAME=SHA256:SIZE]...
        [--passphrase-file FILE] [--unencrypted-key]
    python -m core.kernel.inference.models_cli verify --key signer.pub
        --manifest manifest.json [--model NAME=FILE]...
    python -m core.kernel.inference.models_cli pin --key signer.pub
    python -m core.kernel.inference.models_cli status

Nothing here uses the network. Exit codes: 0 done, 1 refused or failed, 2 usage.
"""

import argparse
import contextlib
import getpass
import json
import os
import secrets
import stat
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from .model_manifest import (
    KEY_FILE,
    MANIFEST_FILE,
    MODELS_DIR,
    ModelManifestError,
    ModelPolicy,
    file_digest,
    key_fingerprint,
    load_private_key,
    load_public_key,
    models_dir,
    public_pem,
    read_manifest,
    sign_manifest,
    verify_manifest,
)


def _fail(message: str) -> int:
    print(f"models: {message}", file=sys.stderr)
    return 1


def _sync_directory(fd: int) -> None:
    """Sync the open directory, or ModelManifestError("not synced")."""
    try:
        os.fsync(fd)
    except OSError as exc:
        raise ModelManifestError(
            "the file is in place, but its directory could not be synced "
            f"({exc.strerror}); a power loss now may lose it",
            "not synced",
        ) from None


def _write(
    path: Path, data: bytes, *, replace: bool, dir_fd: int | None = None
) -> None:
    """Write data to path complete or not at all: a synced temporary file,
    then a rename (replace) or a hard link that fails if path exists, then the
    directory synced. Every step names the file relative to one open
    directory: dir_fd when given, else path's parent opened here.
    FileExistsError when path exists and replace is off. When a step fails,
    the temporary file is removed and a failure to remove it does not hide
    the error that came first. ModelManifestError when the file is in place
    and the directory cannot be synced ("not synced") or the temporary file
    cannot be removed ("temporary file")."""
    folder = dir_fd
    if folder is None:
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    tmp = f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if replace:
                os.replace(tmp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
            else:
                os.link(tmp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=folder)
            raise
        left = None
        if not replace:  # a rename leaves no temporary file
            try:
                os.unlink(tmp, dir_fd=folder)
            except OSError as exc:
                left = exc.strerror
        _sync_directory(folder)
        if left:
            raise ModelManifestError(
                f"the file is in place, but the temporary file {tmp} beside it "
                f"could not be removed ({left}); remove it by hand",
                "temporary file",
            )
    finally:
        if dir_fd is None:
            os.close(folder)


def _pair(text: str, what: str) -> tuple[str, str]:
    name, sep, rest = text.partition("=")
    if not sep or not name or not rest:
        raise ModelManifestError(f"{what} takes NAME=VALUE, not {text!r}", "usage")
    return name, rest


def _entries(models: list[str], literals: list[str]) -> list[dict]:
    """Manifest entries: each --model NAME=FILE hashed, each --entry
    NAME=SHA256:SIZE as given."""
    entries = []
    for text in models:
        name, path = _pair(text, "--model")
        digest, size = file_digest(Path(path))
        entries.append({"name": name, "sha256": digest, "size": size})
    for text in literals:
        name, value = _pair(text, "--entry")
        digest, _, size = value.partition(":")
        if not size.isascii() or not size.isdigit():
            raise ModelManifestError(
                f"--entry takes NAME=SHA256:SIZE, not {text!r}", "usage"
            )
        entries.append({"name": name, "sha256": digest, "size": int(size)})
    return entries


def _passphrase_from(path: str) -> bytes:
    """The passphrase in a file, one trailing newline dropped. Never taken from
    argv or the environment."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise ModelManifestError(
            f"cannot read {path}: {exc.strerror}", "passphrase"
        ) from None
    return data.removesuffix(b"\n").removesuffix(b"\r")


def _signing_key(path: str, passphrase_file: str | None, unencrypted: bool):
    """The private key in path; its passphrase comes from the file, else from
    the terminal when the key needs one. A key that is not encrypted loads
    only when unencrypted is set."""
    secret = _passphrase_from(passphrase_file) if passphrase_file else None
    try:
        return load_private_key(Path(path), secret, allow_unencrypted=unencrypted)
    except ModelManifestError as exc:
        if exc.reason != "passphrase" or not sys.stdin.isatty():
            raise
    # Only an encrypted key asks for a passphrase.
    return load_private_key(
        Path(path), getpass.getpass("Signing key passphrase: ").encode()
    )


def _sign(args) -> int:
    key = _signing_key(args.key, args.passphrase_file, args.unencrypted_key)
    manifest = sign_manifest(key, _entries(args.model, args.entry))
    out = Path(args.out)
    try:
        _write(out, (json.dumps(manifest, indent=2) + "\n").encode(), replace=True)
    except OSError as exc:
        return _fail(f"cannot write {out}: {exc.strerror}")
    print(f"signed {len(manifest['models'])} models with key {manifest['key'][:16]}")
    print(f"wrote {out}")
    return 0


def _verify(args) -> int:
    key = load_public_key(Path(args.key))
    entries = verify_manifest(read_manifest(Path(args.manifest)), key)
    for text in args.model:
        name, path = _pair(text, "--model")
        entry = entries.get(name)
        if entry is None:
            return _fail(f"{name!r} is not in the manifest")
        digest, size = file_digest(Path(path))
        if (digest, size) != (entry["sha256"], entry["size"]):
            return _fail(f"{path} does not match the signed entry for {name!r}")
    print(f"manifest checks: {len(entries)} models, key {key_fingerprint(key)[:16]}")
    for name in sorted(entries):
        print(f"  {name}  {entries[name]['sha256'][:16]}  {entries[name]['size']}")
    return 0


def _digest(args) -> int:
    for path in args.files:
        digest, size = file_digest(Path(path))
        print(f"{digest}:{size}  {path}")
    return 0


_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _owner_only(name, dir_fd: int | None, shown: Path) -> int:
    """An open descriptor for the directory name, made with mode 0700 when it
    is missing. name is looked up in dir_fd, or as a path when dir_fd is
    None, and its last part is not followed when it is a link. The directory
    that was opened, found or made here, must be owned by the current user
    and not writable by group or others. ModelManifestError("directory")
    otherwise, naming shown."""
    refused = ModelManifestError(
        f"{shown} must be a directory, not a link, owned by the user who "
        "runs this command and not writable by group or others",
        "directory",
    )
    try:
        try:
            fd = os.open(name, _DIRECTORY, dir_fd=dir_fd)
        except FileNotFoundError:
            # Another process may make it first: what is there is opened
            # and checked like any directory that was found.
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, 0o700, dir_fd=dir_fd)
            fd = os.open(name, _DIRECTORY, dir_fd=dir_fd)
    except OSError:
        raise refused from None
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        os.close(fd)
        raise refused
    return fd


def _owner_only_directory(folder: Path) -> int:
    """An open descriptor for folder, sovereign/models under the data
    directory. The directories above the data directory are made with mode
    0700 when missing and are otherwise taken as the system resolves them.
    The data directory is opened by its path; sovereign and models are each
    opened inside the directory opened before, so a link put in their place
    is not followed, and each of the three passes _owner_only."""
    data = folder.parent.parent
    missing = []
    at = data.parent
    while not os.path.lexists(at):
        missing.append(at)
        at = at.parent
    for part in reversed(missing):
        os.mkdir(part, 0o700)
    fd = _owner_only(data, None, data)
    for part in (folder.parent, folder):
        try:
            inner = _owner_only(part.name, fd, part)
        finally:
            os.close(fd)
        fd = inner
    return fd


def _pin(args, environ: Mapping[str, str]) -> int:
    # One read: the bytes written are the key that passed the check, as one
    # public key block, never the bytes of the input file.
    key = load_public_key(Path(args.key))
    folder = models_dir(environ)
    target = folder / KEY_FILE
    directory = _owner_only_directory(folder)
    try:
        _write(target, public_pem(key), replace=False, dir_fd=directory)
    except FileExistsError:
        # An earlier run may have stopped before the directory was synced.
        _sync_directory(directory)
        return _fail(
            f"a key is already pinned; remove {KEY_FILE} from sovereign/"
            f"{MODELS_DIR} in the data directory by hand to replace it"
        )
    finally:
        os.close(directory)
    print(f"pinned key {key_fingerprint(key)[:16]} at {target}")
    print(f"place the signed manifest at {folder / MANIFEST_FILE}")
    return 0


def _status(environ: Mapping[str, str]) -> int:
    policy = ModelPolicy(models_dir(environ), environ)
    print(json.dumps({**policy.status(), "directory": str(policy.directory)}, indent=2))
    return 0


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos models", description="Sign, check and pin model manifests."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    sign = commands.add_parser("sign", help="sign a list of models")
    sign.add_argument("--key", required=True, help="the owner's PEM private key")
    sign.add_argument("--out", required=True, help="where to write the manifest")
    sign.add_argument("--model", action="append", default=[], metavar="NAME=FILE")
    sign.add_argument(
        "--entry", action="append", default=[], metavar="NAME=SHA256:SIZE"
    )
    sign.add_argument("--passphrase-file", help="file holding the key's passphrase")
    sign.add_argument(
        "--unencrypted-key",
        action="store_true",
        help="accept a private key file that is not encrypted",
    )
    sign.set_defaults(run=_sign)

    verify = commands.add_parser(
        "verify", help="check a manifest and, optionally, files"
    )
    verify.add_argument("--key", required=True, help="the owner's PEM public key")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--model", action="append", default=[], metavar="NAME=FILE")
    verify.set_defaults(run=_verify)

    digest = commands.add_parser("digest", help="print SHA256:SIZE of files")
    digest.add_argument("files", nargs="+")
    digest.set_defaults(run=_digest)

    pin = commands.add_parser("pin", help="pin the owner's public key on this machine")
    pin.add_argument("--key", required=True, help="the owner's PEM public key")
    pin.set_defaults(run=lambda args: _pin(args, env))

    status = commands.add_parser("status", help="whether model checking is on")
    status.set_defaults(run=lambda args: _status(env))

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except ModelManifestError as exc:
        return _fail(f"{exc} ({exc.reason})")
    except OSError as exc:
        return _fail(f"{exc.strerror or type(exc).__name__}")


if __name__ == "__main__":
    raise SystemExit(cli())
