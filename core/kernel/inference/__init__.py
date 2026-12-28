"""
NS-BOS Kernel - Local Inference Engine Interface
Supports Ollama, llama.cpp, and vLLM interfaces.
Model registry and management.
"""

import contextlib
import copy
import errno
import http.client
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import inspect
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import stat
import sys
import threading
import time
import types
import urllib.parse
import uuid
import weakref
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, NamedTuple

try:
    from importlib.resources.abc import TraversableResources as _TraversableResources
except ImportError:  # Python 3.10
    from importlib.abc import TraversableResources as _TraversableResources

import requests
import urllib3

from .model_manifest import (
    KEY_FILE,
    ModelPolicy,
    ModelRefused,
    models_dir,
    name_problem,
)

# The kernel imports this package as `inference` (core/kernel on sys.path)
# and applications import it as `core.kernel.inference`, so each module can
# load twice. schema_check and runaway are each loaded once and shared under
# both names, so that OutputCheckFailed and RunawayTripped are one class
# each: whichever name loads a module first, the other name is pointed at
# that module, once its import has finished and only when it is this
# directory's file of that name. When that cannot be decided, each name
# loads its own copy, and the manager matches the class by name and module
# as well.
_SCHEMA_CHECK_NAMES = ("inference.schema_check", "core.kernel.inference.schema_check")
_RUNAWAY_NAMES = ("inference.runaway", "core.kernel.inference.runaway")


def _same_module(module: Any, stem: str) -> bool:
    """Whether module was loaded from this package's file named stem."""
    where = getattr(module, "__file__", None)
    if not isinstance(where, str):
        return False
    try:
        here = os.path.realpath(os.path.dirname(__file__))
        return (
            os.path.realpath(os.path.dirname(where)) == here
            and os.path.splitext(os.path.basename(where))[0] == stem
        )
    except (OSError, ValueError):
        return False


def _same_schema_check(module: Any) -> bool:
    """Whether module was loaded from this package's schema_check."""
    return _same_module(module, "schema_check")


def _share(names: tuple[str, str], marker: str) -> None:
    """Point this package's name for a module at the copy the other name
    loaded, when that copy is this directory's file and has marker."""
    stem = names[0].rsplit(".", 1)[1]
    if __name__ + "." + stem not in names:
        return
    for name in names:
        if name in sys.modules:
            # Waits for an import of that name another thread has under way;
            # a module that cannot be had, or is not finished, is not shared.
            try:
                loaded = importlib.import_module(name)
            except Exception:  # noqa: BLE001, S112 - not sharing is the safe result
                continue
            if _same_module(loaded, stem) and hasattr(loaded, marker):
                sys.modules.setdefault(__name__ + "." + stem, loaded)
                return


_share(_SCHEMA_CHECK_NAMES, "OutputCheckFailed")
_share(_RUNAWAY_NAMES, "RunawayTripped")
# Bound on the package under either name.
from . import runaway, schema_check  # noqa: F401
from .runaway import (  # noqa: F401
    FAULT,
    MAX_TIMEOUT,
    METHODS,
    Guard,
    RunawayTripped,
    Trip,
    fixed_trip,
    in_task_context,
)
from .schema_check import (
    BUDGET,
    OutputCheckFailed,
    Refusal,
    check_call,
    tool_schemas,
    tools_problem,
)

logger = logging.getLogger(__name__)

# The module loads under two names (core.kernel.inference and the flat
# inference the kernel imports), and each load is a separate copy. The
# dispatcher lives in a holder that sits in sys.modules, so both copies read
# and write one value.
_HOLDER_NAME = "ngari_inference_tool_dispatcher"
_holder = sys.modules.setdefault(_HOLDER_NAME, types.ModuleType(_HOLDER_NAME))
if not hasattr(_holder, "dispatcher"):
    _holder.dispatcher = None


def get_tool_dispatcher() -> Any | None:
    """The dispatcher set_tool_dispatcher registered, or None."""
    return _holder.dispatcher


# A lookup or load of the legacy dispatch file holds this lock, so a second
# caller waits for the first load and gets the finished module. The checks run
# on every call until the file has loaded. A refusal is warned of once for
# each state of the file (device, inode, times and size) and reason, and a
# file that failed to load is tried again only when it changes.
_LEGACY_LOCK = threading.Lock()
_LEGACY_REFUSED: dict[str, tuple] = {}
_LEGACY_MAX_BYTES = 1 << 20
_LEGACY_MAX_ENTRIES = 4096
_LEGACY_MAX_DEPTH = 4
_ABSENT = object()
_LEGACY_TRANSIENT = (errno.EMFILE, errno.ENFILE, errno.ENOMEM)
_LEGACY_WHY = {
    "owner": "is not owned by root or the kernel's user",
    "mode": "can be written by group or others",
}


class _Refused(Exception):
    """The legacy dispatch file is not used. reason is "untrusted" (an
    entry's owner or mode failed) or "unreadable" (it could not be read
    whole)."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _failure(info: os.stat_result, uid: int, sticky_ok: bool) -> str | None:
    """None when info belongs to root or uid and group and others cannot
    write it (a sticky directory of root's passes when sticky_ok), else
    "owner" or "mode"."""
    if info.st_uid not in (0, uid):
        return "owner"
    if not info.st_mode & 0o022:
        return None
    if sticky_ok and info.st_uid == 0 and info.st_mode & stat.S_ISVTX:
        return None
    return "mode"


def _require(info: os.stat_result, uid: int, sticky_ok: bool, where: str) -> None:
    why = _failure(info, uid, sticky_ok)
    if why is not None:
        raise _Refused("untrusted", f"{where} {_LEGACY_WHY[why]}")


class _CheckedSourceLoader(importlib.machinery.SourceFileLoader):
    """A source loader that compiles the bytes it was given for its own file
    and reads and writes no cached bytecode."""

    def __init__(self, fullname: str, path: str, source: bytes) -> None:
        super().__init__(fullname, path)
        self._source = source

    def get_data(self, path: str) -> bytes:
        if path == self.path:
            return self._source
        return super().get_data(path)

    def path_stats(self, path: str) -> dict:
        raise OSError(errno.ENOENT, "no cached bytecode is used")

    def set_data(self, path: str, data: bytes, *, _mode: int = 0o666) -> None:
        return None


def _check_tree(fd: int, uid: int, where: str, depth: int, seen: list[int]) -> None:
    """Require every entry under the directory descriptor fd, and those of
    each directory below it, to belong to root or uid and be closed to group
    and others, and refuse a link anywhere in it. Each entry is stat'd from
    the descriptor without following a link, and a subdirectory is opened
    without following one and checked again on the descriptor opened. seen
    holds the count of entries and the newest change time met."""
    for name in sorted(os.listdir(fd)):
        seen[0] += 1
        if seen[0] > _LEGACY_MAX_ENTRIES:
            raise _Refused("unreadable", f"{where} holds too many entries")
        if depth == 0 and name.startswith("__init__.") and name != "__init__.py":
            raise _Refused(
                "untrusted",
                f"{where}/{name} is an __init__ file that the checked package "
                "would not run",
            )
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        seen[1] = max(seen[1], info.st_ctime_ns)
        if stat.S_ISLNK(info.st_mode):
            raise _Refused("untrusted", f"{where}/{name} is a link")
        _require(info, uid, False, f"{where}/{name}")
        if not stat.S_ISDIR(info.st_mode):
            continue
        if depth >= _LEGACY_MAX_DEPTH:
            raise _Refused("unreadable", f"{where}/{name} is nested too deeply")
        sub = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=fd,
        )
        try:
            opened = os.fstat(sub)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise _Refused("untrusted", f"{where}/{name} changed while checked")
            _require(opened, uid, False, f"{where}/{name}")
            _check_tree(sub, uid, f"{where}/{name}", depth + 1, seen)
        finally:
            os.close(sub)


def _read_regular(fd: int, path: str, uid: int) -> bytes:
    """The whole of the regular file open on fd, which must belong to root or
    uid, be closed to group and others, be at most 1 MiB and not change while
    it is read."""
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise _Refused("untrusted", f"{path} is not a regular file")
    _require(info, uid, False, path)
    if info.st_size > _LEGACY_MAX_BYTES:
        raise _Refused("unreadable", f"{path} is larger than 1 MiB")
    os.set_blocking(fd, True)
    chunks, total = [], 0
    while total <= info.st_size:
        chunk = os.read(fd, info.st_size + 1 - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    after = os.fstat(fd)
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if total != info.st_size or any(
        getattr(info, f) != getattr(after, f) for f in fields
    ):
        raise _Refused("unreadable", f"{path} changed while it was read")
    return b"".join(chunks)


class _Checked(NamedTuple):
    """What a check of the dispatch file found: its source, the source of
    core/tools/__init__.py when there is one, and the newest change time
    among the entries of core/tools."""

    source: bytes
    init: bytes | None
    changed: int


def _read_trusted_source(path: str, uid: int) -> _Checked:
    """The bytes of the regular file at path, and of __init__.py beside it
    when there is one, read through descriptors that were opened without
    following a link, each relative to the one above it from /. The
    directories above the file's own are opened for search only and each
    must belong to root or uid and be closed to group and others; a sticky
    directory of root's passes above the directory that holds core/tools,
    and neither that directory nor core/tools gets the exemption. Every
    entry in core/tools and below it must belong to root or uid and be
    closed to group and others, and none may be a link. Raises _Refused when
    a check fails and OSError when an entry cannot be opened."""
    names = [part for part in path.split("/") if part]
    if (
        not os.path.isabs(path)
        or len(names) < 3
        or any(p in (".", "..") for p in names)
    ):
        raise _Refused("untrusted", f"{path} is not a path that can be checked")
    base = os.O_CLOEXEC | os.O_NOFOLLOW
    held = [os.open("/", base | os.O_PATH | os.O_DIRECTORY)]
    try:
        for index, name in enumerate(names[:-3]):
            where = "/" + "/".join(names[:index])
            _require(os.fstat(held[-1]), uid, True, where)
            held.append(
                os.open(name, base | os.O_PATH | os.O_DIRECTORY, dir_fd=held[-1])
            )
        where = "/" + "/".join(names[:-3])
        _require(os.fstat(held[-1]), uid, True, where)
        held.append(
            os.open(names[-3], base | os.O_PATH | os.O_DIRECTORY, dir_fd=held[-1])
        )
        where = "/" + "/".join(names[:-2])
        _require(os.fstat(held[-1]), uid, False, where)
        held.append(
            os.open(names[-2], base | os.O_RDONLY | os.O_DIRECTORY, dir_fd=held[-1])
        )
        where = "/" + "/".join(names[:-1])
        directory = os.fstat(held[-1])
        _require(directory, uid, False, where)
        seen = [0, max(directory.st_ctime_ns, directory.st_mtime_ns)]
        _check_tree(held[-1], uid, where, 0, seen)
        tools = held[-1]
        flags = base | os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
        held.append(os.open(names[-1], flags, dir_fd=tools))
        source = _read_regular(held[-1], path, uid)
        init = None
        try:
            held.append(os.open("__init__.py", flags, dir_fd=tools))
        except FileNotFoundError:
            pass
        else:
            init = _read_regular(held[-1], f"{where}/__init__.py", uid)
        return _Checked(source, init, seen[1])
    finally:
        for fd in held:
            os.close(fd)


class _ToolsResources(_TraversableResources):
    """The resources of the package core.tools: the files of the checked
    directory."""

    def __init__(self, tools: str) -> None:
        self._tools = tools

    def files(self) -> Any:
        return Path(self._tools)


class _EmptyPackageLoader(importlib.abc.Loader):
    """The loader of core.tools when it has no __init__.py: it makes the
    default module, runs nothing and reads resources from the checked
    directory."""

    def __init__(self, tools: str) -> None:
        self._tools = tools

    def create_module(self, spec: Any) -> None:
        return None

    def exec_module(self, module: Any) -> None:
        return None

    def is_package(self, fullname: str) -> bool:
        return True

    def get_resource_reader(self, fullname: str) -> Any:
        return _ToolsResources(self._tools)


def _checked_package(name: str, tools: str, init: bytes | None) -> Any:
    """The module for the package core.tools whose search path is the checked
    directory alone, a fixed list that does not follow core.__path__: made
    from the checked bytes of its __init__.py when there is one, else an
    empty package. Its code has not run."""
    if init is None:
        spec = importlib.machinery.ModuleSpec(
            name, _EmptyPackageLoader(tools), is_package=True
        )
        spec.submodule_search_locations = [tools]
    else:
        origin = os.path.join(tools, "__init__.py")
        spec = importlib.util.spec_from_file_location(
            name,
            origin,
            loader=_CheckedSourceLoader(name, origin, init),
            submodule_search_locations=[tools],
        )
    return importlib.util.module_from_spec(spec)


def _legacy_refuse(path: str, key: tuple, message: str, remember: bool = True) -> None:
    """Warn of a refusal unless the same one was warned of for this state of
    the file, and remember it when remember is set."""
    if _LEGACY_REFUSED.get(path) != key:
        logger.warning("chat_with_tools: core/tools/dispatch.py %s", message)
    if remember:
        _LEGACY_REFUSED[path] = key


def _legacy_dispatch() -> Any | None:
    """The dispatch_tool_calls of core/tools/dispatch.py in the directory
    that holds this distribution's core/kernel, or None. A file of that name
    on any other path entry, a link, a name that is blocked in sys.modules,
    a file that failed to load, a file that is over 1 MiB and a file or
    directory that is not owned by root or the kernel's user or that group or
    others can write are not used; the check covers the file, the directories
    above it and everything in core/tools, and none of those may be a link.
    The file is run from the bytes read through the descriptor that was
    checked, and the package core.tools it runs in has the checked directory
    as its only search path, so a relative import finds the files that were
    checked. A core.tools already in sys.modules with another search path is
    refused. A file that core/tools imports is read by Python's own import
    after the check."""
    core = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    tools = os.path.join(core, "tools")
    path = os.path.join(tools, "dispatch.py")
    name = "core.tools.dispatch"
    package = "core.tools"
    with _LEGACY_LOCK:
        if name in sys.modules:
            loaded = sys.modules[name]
            if loaded is None:
                return None
            if os.path.realpath(getattr(loaded, "__file__", "") or "") != path:
                return None
            if getattr(_holder, "accepted", None) != path:
                return None
            return getattr(loaded, "dispatch_tool_calls", None)
        try:
            info = os.lstat(path)
        except OSError:
            return None
        seen = (
            info.st_dev,
            info.st_ino,
            info.st_ctime_ns,
            info.st_mtime_ns,
            info.st_size,
        )
        if os.path.islink(path) or os.path.realpath(path) != path:
            _legacy_refuse(path, ("link", *seen), "is a link and is not read")
            return None
        try:
            checked = _read_trusted_source(path, os.geteuid())
        except _Refused as refused:
            _legacy_refuse(
                path,
                (refused.reason, refused.detail, *seen),
                f"is not read: {refused.detail}",
            )
            return None
        except OSError as error:
            _legacy_refuse(
                path,
                ("read", error.errno, *seen),
                f"could not be read: {os.strerror(error.errno or 0)}",
                remember=error.errno not in _LEGACY_TRANSIENT,
            )
            return None
        failed = ("load", *seen, checked.changed)
        if _LEGACY_REFUSED.get(path) == failed:
            return None
        existing = sys.modules.get(package, _ABSENT)
        if existing is None:
            return None
        if existing is not _ABSENT and list(getattr(existing, "__path__", ())) != [
            tools
        ]:
            detail = f"{package} is already loaded from another directory"
            _legacy_refuse(path, ("untrusted", detail, *seen), f"is not read: {detail}")
            return None
        own = existing is _ABSENT
        spec = importlib.util.spec_from_file_location(
            name, path, loader=_CheckedSourceLoader(name, path, checked.source)
        )
        if spec is None or spec.loader is None:
            return None
        loaded = importlib.util.module_from_spec(spec)
        # Listed while it runs, as an import does it, for the code that looks
        # its own module up; only this function reads the names meanwhile, and
        # it holds the lock.
        before = {k for k in sys.modules if k.startswith(package + ".")}
        core_module = parent = None
        try:
            if own:
                parent = _checked_package(package, tools, checked.init)
                sys.modules[package] = parent
                core_module = sys.modules.get("core")
                if core_module is None:
                    try:
                        core_module = importlib.import_module("core")
                    except ImportError:
                        core_module = None
                if core_module is not None:
                    core_module.tools = parent
                if checked.init is not None:
                    parent.__spec__.loader.exec_module(parent)
            sys.modules[name] = loaded
            spec.loader.exec_module(loaded)
            if own:
                parent.dispatch = loaded
        except BaseException as error:
            sys.modules.pop(name, None)
            for key in [k for k in sys.modules if k.startswith(package + ".")]:
                if own or key not in before:
                    del sys.modules[key]
            if own:
                sys.modules.pop(package, None)
                if (
                    core_module is not None
                    and getattr(core_module, "tools", None) is parent
                ):
                    del core_module.tools
            if not isinstance(error, Exception):
                raise
            _legacy_refuse(path, failed, "could not be loaded")
            return None
        _holder.accepted = path
        return getattr(loaded, "dispatch_tool_calls", None)


def set_tool_dispatcher(dispatcher: Any) -> None:
    """Register an application-level tool dispatcher for chat_with_tools.

    The kernel stays independent of application tool registries; applications
    (e.g. the NGARi agent suite) call this to wire in their dispatcher, which
    must accept a list of tool_calls and return a list of result dicts.
    With none set, the loop uses the dispatch_tool_calls of core/tools/dispatch.py
    beside this distribution's core/kernel when that file is there.
    The dispatcher is shared by every copy of this module, so it is the same
    whichever way the module was imported.
    """
    _holder.dispatcher = dispatcher


# Tool calls one chat_with_tools call may dispatch in all, whatever the
# replies ask for: one reply could otherwise carry a thousand calls, each a
# side effect a prompt-injected document chose.
MAX_TOOL_CALLS = 16


# Rounds in a row whose calls may fail their check, after which the loop stops:
# the first refused round and two repairs. A third refused round raises
# OutputCheckFailed and none of its calls run.
MAX_REPAIRS = 2


def _named(call: Any, schemas: dict) -> bool:
    """Whether call names a tool in schemas."""
    fn = call.get("function") if isinstance(call, dict) else None
    name = fn.get("name") if isinstance(fn, dict) else None
    return isinstance(name, str) and name in schemas


def _shown(call: Any, schemas: dict) -> str:
    """The tool name a log line and an audit entry may show: a declared name
    a manifest could list, else "-". A model chooses the name in a call."""
    if not _named(call, schemas):
        return "-"
    name = call["function"]["name"]
    return name if name_problem(name) is None else "-"


_CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
# What a call that fits gets when another call in its reply is refused:
# a reply runs whole or not at all.
NOT_RUN = "[_tool_call_not_run] reason=not_run"


def _call_id(call: Any, used: set) -> str:
    """The call's own id when it is a short plain string no earlier call of
    the loop had, else a new one; the id is added to used."""
    given = call.get("id") if isinstance(call, dict) else None
    if not (isinstance(given, str) and _CALL_ID.fullmatch(given)) or given in used:
        given = f"call_{uuid.uuid4().hex}"
    used.add(given)
    return given


def _tool_message(content: str, call_id: str) -> dict:
    return {"role": "tool", "content": content, "tool_call_id": call_id}


def _refused_text(refusal: Refusal) -> str:
    """The text a refused call gets: the reason word and the schema path,
    nothing from the call."""
    return f'[_tool_call_refused] reason={refusal.reason} path="{refusal.path}"'


def _checked_tools(tools: list[dict]) -> dict:
    """The declared tools' schemas. ValueError, ahead of any request, when a
    tool's parameters are not a schema the check takes: no call to it could
    ever run. The message names the tool only when a manifest could list
    the name."""
    schemas = tool_schemas(tools)
    problem = tools_problem(schemas)
    if problem:
        name, refusal = problem
        shown = name if name_problem(name) is None else "-"
        raise ValueError(
            f"tool {shown} declares parameters the check does not take: "
            f"{refusal.reason}"
        )
    return schemas


# The output tokens a request under a runaway guard asks for, at most, as
# Ollama's num_predict; the guard reserves them ahead of the request.
GUARDED_REPLY_TOKENS = 8192


def _size(value: Any) -> int:
    """Bytes of value as JSON, which is ASCII, or 0 when it does not
    serialise."""
    try:
        return len(json.dumps(value))
    except (TypeError, ValueError, RecursionError):
        return 0


# The most bytes of a reply a guarded request reads, and how many at a time.
MAX_REPLY_BYTES = 32 * 1024 * 1024
_READ_CHUNK = 64 * 1024


def _reported_tokens(data: Any) -> tuple[int | None, int | None]:
    """Ollama's prompt_eval_count and eval_count, each when it is a whole
    number of zero or more, else None."""
    if not isinstance(data, dict):
        return None, None
    counts = [data.get(key) for key in ("prompt_eval_count", "eval_count")]
    prompt, output = (n if type(n) is int and n >= 0 else None for n in counts)
    return prompt, output


def _check_guard(guard: Any) -> None:
    """ValueError, ahead of any request, unless guard has each method the
    tool loop calls."""
    try:
        ok = all(callable(getattr(guard, name, None)) for name in METHODS)
    except Exception:  # noqa: BLE001 - a guard that cannot be asked is none
        ok = False
    if not ok:
        raise ValueError("guard must have the methods of runaway.Guard")


def _asked(guard: Any, method: str, history: list, *args: Any) -> Any:
    """guard.method(*args). Any exception from it stops the loop as the
    trip fault: the loop never goes on unguarded."""
    try:
        return getattr(guard, method)(*args)
    except Exception as exc:  # noqa: BLE001 - the guard is the application's
        kind = type(exc).__name__
    # Raised outside the handler, so the guard's exception, whose text may
    # hold an argument, is in no part of the chain.
    logger.error("Runaway guard failed: %s %s", method, kind)
    raise RunawayTripped(FAULT, history)


def _arriving(response: Any) -> Iterator[bytes]:
    """The body of a streamed response as it arrives: each piece is what
    one read of the socket gave, at most _READ_CHUNK bytes, so a reply that
    trickles in is seen a piece at a time and not held until a chunk is
    full; b"" ends it. Where the raw stream has no read1, the response's own
    chunks."""
    read1 = getattr(response.raw, "read1", None)
    if not callable(read1):
        yield from response.iter_content(chunk_size=_READ_CHUNK)
        return
    while True:  # the caller stops at the empty piece that ends the body
        yield read1(_READ_CHUNK)


def _set_read_timeout(response: Any, seconds: float) -> None:
    """Bound the next read of a streamed response to seconds, on its
    socket, best effort. It shortens how long an abandoned exchange lives;
    the caller's deadline does not depend on it."""
    try:
        response.raw.connection.sock.settimeout(seconds)
    except Exception:  # noqa: BLE001, S110 - the caller's deadline holds
        pass


def _shut_down(response: Any) -> None:
    """Shut a response's socket down, best effort, so a read blocked on it
    ends. It never closes the response: closing waits for the lock a
    blocked read holds, so only the worker that reads closes it."""
    with contextlib.suppress(Exception):
        response.raw.connection.sock.shutdown(socket.SHUT_RDWR)


# A guarded exchange runs in a worker thread, and the loop waits at most
# the time left for it. A worker the loop stopped waiting for is abandoned: it ends when its read ends. Each worker holds a slot from before
# it starts until it ends: at most MAX_EXCHANGES with one engine endpoint
# and MAX_EXCHANGES_IN_ALL in the process, in flight or abandoned; past
# either, no guarded request is started. _POLL is how often, in seconds,
# the loop reads the guard's clock while it waits.
MAX_EXCHANGES = 8
MAX_EXCHANGES_IN_ALL = 32
_POLL = 0.05


class _Slot:
    """One worker's place among the live exchanges."""

    __slots__ = ("abandoned", "endpoint")

    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.abandoned = False


_slots_lock = threading.Lock()
_live: dict[str, int] = {}  # endpoint: live workers; no entry at 0
_slots: set = set()  # the live slots


def _reserve(endpoint: str) -> "_Slot | None":
    """A slot for a new worker with endpoint, or None when the endpoint or
    the process is at its cap. Checked and taken under one lock."""
    with _slots_lock:
        if _live.get(endpoint, 0) >= MAX_EXCHANGES:
            return None
        if len(_slots) >= MAX_EXCHANGES_IN_ALL:
            return None
        slot = _Slot(endpoint)
        _slots.add(slot)
        _live[endpoint] = _live.get(endpoint, 0) + 1
        return slot


def _release(slot: _Slot) -> None:
    """Give a slot back: when its worker ends, or when it does not start.
    Each slot is given back once: the worker's end and a start that failed
    cannot both happen."""
    with _slots_lock:
        _slots.discard(slot)
        left = _live[slot.endpoint] - 1
        if left:
            _live[slot.endpoint] = left
        else:
            del _live[slot.endpoint]


def _abandon(slot: _Slot) -> None:
    with _slots_lock:
        slot.abandoned = True


def live_exchanges(endpoint: str | None = None) -> int:
    """The guarded exchanges whose worker is alive, with endpoint or in all."""
    with _slots_lock:
        return len(_slots) if endpoint is None else _live.get(endpoint, 0)


def abandoned_exchanges(endpoint: str | None = None) -> int:
    """The guarded exchanges abandoned at their deadline whose worker is
    still alive, with endpoint or in all."""
    with _slots_lock:
        return sum(
            1 for slot in _slots
            if slot.abandoned and endpoint in (None, slot.endpoint)
        )  # fmt: skip


# For each guard, the lock its guarded requests take one at a time.
_turns: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_turns_lock = threading.Lock()


# The annotation is quoted: before Python 3.13 threading.Lock is a function,
# not a class.
def _request_lock(guard: Any) -> "threading.Lock | None":
    """The lock guard's guarded requests take, or None for a guard that
    cannot be kept (one with no weak reference)."""
    with _turns_lock:
        try:
            turn = _turns.get(guard)
            if turn is None:
                turn = _turns[guard] = threading.Lock()
        except TypeError:
            return None
        return turn


def _wait_for_turn(turn: threading.Lock, guard: Any, history: list) -> None:
    """Take turn, reading the guard's time left every _POLL seconds while
    another request of the guard is in flight: no time left is the trip it
    gives, and a wait longer than the time left when it began, on the
    machine's monotonic clock, is the trip fault."""
    ends = None
    while not turn.acquire(timeout=_POLL):
        left = _asked(guard, "time_left", history)
        if not isinstance(left, float):
            raise RunawayTripped(fixed_trip(left), history)
        if ends is None:
            ends = time.monotonic() + left + _POLL
        elif time.monotonic() > ends:
            logger.error("Runaway guard: the guard's clock did not move")
            raise RunawayTripped(FAULT, history)


def _failed(result: Any) -> bool:
    """Whether a tool's result is marked as an error: a JSON object whose
    "error" member is true."""
    return isinstance(result, dict) and result.get("error") is True


# A task id as create_task makes one: the resource of a runaway_tripped
# entry, which shows any other id as (not a name).
_TASK_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _in_task() -> tuple[str, Any] | None:
    """The (task id, guard) of the task whose handler runs in this context,
    as the scheduler set it, or None outside any task. Read from the scope
    of each name the runaway module is loaded under, so a scheduler from
    either copy of the kernel's modules is seen."""
    for name in _RUNAWAY_NAMES:
        scope = getattr(sys.modules.get(name), "TASK_SCOPE", None)
        held = scope.get() if scope is not None else None
        if held is not None:
            return held
    return None


def _is_tripped(exc: BaseException) -> bool:
    """Whether exc is RunawayTripped: this package's class, or one of that
    name from either name of the runaway module."""
    return isinstance(exc, RunawayTripped) or (
        type(exc).__name__ == RunawayTripped.__name__
        and type(exc).__module__ in _RUNAWAY_NAMES
    )


class InferenceEngine(Enum):
    OLLAMA = "ollama"
    LLAMA_CPP = "llama_cpp"
    VLLM = "vllm"


@dataclass
class ModelInfo:
    name: str
    engine: InferenceEngine
    size_gb: float
    parameters: str
    context_length: int
    quantization: str
    status: str  # available, loading, loaded, error
    last_used: str = ""
    # What the engine reports: the digest of the model and its size in bytes,
    # None when it reports no whole number.
    digest: str = ""
    size_bytes: int | None = None


def _text(data: Any, *path: str | int) -> str:
    """The string at path in a decoded reply, or "" if the reply has another shape.

    path steps are dict keys (str) or list indexes (int). A server that answers
    200 with an unexpected body gives empty text, the same as a failed call.
    """
    for step in path:
        if isinstance(step, int):
            if not isinstance(data, list) or step >= len(data):
                return ""
        elif not isinstance(data, dict):
            return ""
        data = data[step] if isinstance(step, int) else data.get(step)
    return data if isinstance(data, str) else ""


# What reading an engine's reply can raise: the request failing, a body that
# is not JSON, or one nested too deep for the decoder. A reply is untrusted:
# each gives the empty answer a failed call does, never an exception.
_REPLY_ERRORS = (requests.exceptions.RequestException, ValueError, RecursionError)


def _stream_lines(response) -> Iterator[dict]:
    """The decoded objects of a streamed reply, one per line. A line that is
    not a JSON object, or is nested too deep, is skipped, so it costs that
    line and not the text before or after it."""
    for line in response.iter_lines():
        if not line:
            continue
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(data, dict):
            yield data


def _entries(data: Any, key: str) -> list:
    """The list at data[key], or [] if the reply has another shape.

    Items are not checked here; callers read each one through _text.
    """
    items = data.get(key) if isinstance(data, dict) else None
    return items if isinstance(items, list) else []


def _done(data: Any) -> bool:
    """Whether a decoded stream line marks the end of the stream."""
    return isinstance(data, dict) and bool(data.get("done", False))


def _text_tool_call(item: Any) -> dict | None:
    """One Ollama-format tool call from a decoded {"name", "arguments"} object.

    Arguments given as a JSON string are decoded; anything that is still not
    an object is passed on as its string form. Returns None if item is not a
    call.
    """
    if not isinstance(item, dict) or "name" not in item:
        return None
    args = item.get("arguments", {})
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except (ValueError, RecursionError):  # also too deep, or too many digits
            pass
    return {
        "id": f"call_{uuid.uuid4().hex}",
        "function": {
            "name": item["name"],
            "arguments": args if isinstance(args, dict) else str(args),
        },
    }


AIR_GAP_ENV = "NGARI_AIR_GAP"
_AIR_GAP_OFF = frozenset({"0", "false", "no", "off"})
_AIR_GAP_ON = frozenset({"", "1", "true", "yes", "on"})


def air_gap_enabled(environ=None) -> bool:
    """On unless NGARI_AIR_GAP is 0, false, no or off (case and whitespace
    ignored). Any other value keeps it on and logs one warning naming the
    accepted values."""
    env = os.environ if environ is None else environ
    raw = (env.get(AIR_GAP_ENV) or "").strip().lower()
    if raw in _AIR_GAP_OFF:
        return False
    if raw not in _AIR_GAP_ON:
        logger.warning(
            "%s=%r is not a known value; air gap stays on (0, false, no or off turn it off)",
            AIR_GAP_ENV,
            raw[:32],
        )
    return True


class AirGapError(RuntimeError):
    """A call refused because air-gap mode is on."""


# Explicit None values survive requests' merge with HTTP_PROXY and ALL_PROXY
# and are then dropped, so a loopback call is never sent through a proxy.
_DIRECT = {"http": None, "https": None, "all": None}


def loopback_problem(url: str) -> str | None:
    """Why url may not be called in air-gap mode, or None. Nothing is resolved."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "not a URL"
    if parts.scheme not in ("http", "https"):
        return f"scheme {parts.scheme!r} is not http or https"
    if not host:
        return "no host"
    connects_to = _connection_host(url)
    if connects_to is None:
        return "not a URL the HTTP library can use"
    if connects_to != host:
        # A backslash, for one, ends the authority for urllib3 and not for
        # urlsplit: http://203.0.113.7\\@127.0.0.1/ reads as 127.0.0.1 here and
        # connects to 203.0.113.7.
        return (
            f"host reads as {host!r} here but the HTTP library would connect "
            f"to {connects_to!r}"
        )
    if host == "localhost":
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return (
            f"host {host!r} is a name, not a loopback address, and would need a lookup"
        )
    # Older CPython patch releases do not call ::ffff:127.0.0.1 loopback; the
    # gate decides it so every supported Python agrees.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return None if ip.is_loopback else f"host {host} is not a loopback address"


def _direct_for(url: str) -> dict:
    """Proxies that send a loopback call direct. requests looks up a proxy for
    "<scheme>://<host>" and "all://<host>" before "<scheme>" and "all", and
    reads those keys from variables such as all://127.0.0.1_proxy, so they
    are cleared as well; None keeps the environment's value out."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    return {**_DIRECT, f"{parts.scheme}://{host}": None, f"all://{host}": None}


def _connection_host(url: str) -> str | None:
    """The host requests would connect to for url, read the way requests
    reads it (its own URL preparation, then urllib3's parser), lowercased and
    without brackets; None if requests would refuse the URL."""
    try:
        prepared = requests.models.PreparedRequest()
        prepared.prepare_url(url, None)
        host = urllib3.util.parse_url(prepared.url).host
    except (requests.exceptions.RequestException, ValueError, UnicodeError):
        return None
    return host.strip("[]").lower() if host else None


def _endpoint(url: str) -> str:
    """scheme://host:port only: a URL can carry user:password@, and no secret
    goes into a log line, an exception or an audit entry."""
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return "an unparsable URL"
    if not host:
        return f"{parts.scheme}:// with no host"
    shown = f"[{host}]" if ":" in host else host  # IPv6 keeps its brackets
    return f"{parts.scheme}://{shown}" + (f":{port}" if port else "")


class _Engine:
    """What the three inference clients share: the air-gap gate and the one
    place the kernel makes an HTTP call."""

    label = "engine"
    _url_attr = "base_url"

    def _attach(self, url: str, air_gap: bool | None) -> None:
        wanted = air_gap_enabled()
        self.air_gap = wanted if air_gap is None else bool(air_gap)
        if wanted and not self.air_gap:
            logger.warning(
                "air gap: %s client for %s built with air_gap=False while %s says on; "
                "this client is not gated",
                self.label, _endpoint(url), AIR_GAP_ENV,
            )  # fmt: skip
        self.refused = loopback_problem(url) if self.air_gap else None
        if self.refused:
            logger.error(
                "air gap: refusing %s endpoint %s (%s); set %s=0 to allow it",
                self.label, _endpoint(url), self.refused, AIR_GAP_ENV,
            )  # fmt: skip
            self.available = False
        else:
            self.available = self._check_availability()

    def _refusal(self, problem: str) -> AirGapError:
        return AirGapError(
            f"{self.label} endpoint {_endpoint(getattr(self, self._url_attr))} refused "
            f"in air-gap mode: {problem}; {AIR_GAP_ENV}=0 allows it"
        )

    def _raise_if_refused(self) -> None:
        if self.refused:
            raise self._refusal(self.refused)

    def _require_available(self) -> None:
        self._raise_if_refused()
        if not self.available:
            raise RuntimeError(f"{self.label} is not available")

    def _http(self, method: str, url: str, **kwargs):
        """The one place the kernel makes an HTTP call. Checked on every call,
        so a base_url changed after construction cannot leave loopback.

        Redirects are never followed, in either mode: requests would send the
        request, body included, to whatever a Location names without the
        check above seeing it, and through an environment proxy, since its
        redirect handling puts the proxies back. A process listening on an
        engine's port could move every prompt off the machine that way. A
        redirect reaches the caller as the non-200 reply it is."""
        problem = loopback_problem(url)
        if self.air_gap and problem:
            raise self._refusal(problem)
        if problem is None:
            kwargs.setdefault("proxies", _direct_for(url))
        kwargs["allow_redirects"] = False
        try:
            response = getattr(requests, method)(url, **kwargs)
        except requests.exceptions.RequestException as exc:
            # requests puts the whole URL, user and password included, in its
            # messages, and the clients log them; this keeps scheme://host:port.
            raise type(exc)(
                f"{type(exc).__name__} from {self.label} at {_endpoint(url)}"
            ) from None
        if getattr(response, "is_redirect", False):
            logger.warning(
                "%s endpoint %s answered with a redirect; it is not followed",
                self.label,
                _endpoint(url),
            )
        return response


class OllamaInterface(_Engine):
    """Interface to Ollama local inference engine"""

    label = "Ollama"

    def __init__(
        self, base_url: str = "http://localhost:11434", air_gap: bool | None = None
    ):
        self.base_url = base_url
        self._attach(base_url, air_gap)

    def _check_availability(self) -> bool:
        """Check if Ollama is running"""
        try:
            response = self._http("get", f"{self.base_url}/api/tags", timeout=5)
            return response.status_code == 200
        except requests.exceptions.RequestException:
            return False

    def list_models(self) -> list[ModelInfo]:
        """List available Ollama models"""
        self._raise_if_refused()
        if not self.available:
            return []

        try:
            response = self._http("get", f"{self.base_url}/api/tags", timeout=10)
            if response.status_code == 200:
                models = []
                for model in _entries(response.json(), "models"):
                    if not _text(model, "name"):
                        continue
                    reported = model.get("size")
                    size = reported if isinstance(reported, (int, float)) else 0
                    models.append(
                        ModelInfo(
                            name=model["name"],
                            engine=InferenceEngine.OLLAMA,
                            size_gb=round(size / (1024**3), 2),
                            parameters="unknown",
                            context_length=4096,
                            quantization="unknown",
                            status="available",
                            last_used=_text(model, "modified_at"),
                            digest=_text(model, "digest").removeprefix("sha256:"),
                            size_bytes=reported if type(reported) is int else None,
                        )
                    )
                return models
        except _REPLY_ERRORS as e:
            logger.error(f"Failed to list Ollama models: {e}")

        return []

    def generate(self, model: str, prompt: str, stream: bool = False) -> str:
        """Generate text using Ollama"""
        self._require_available()

        try:
            response = self._http(
                "post",
                f"{self.base_url}/api/generate",
                json={"model": model, "prompt": prompt, "stream": stream},
                timeout=120,
            )
            if response.status_code == 200:
                if stream:
                    full_response = ""
                    for data in _stream_lines(response):
                        full_response += _text(data, "response")
                        if _done(data):
                            break
                    return full_response
                else:
                    return _text(response.json(), "response")
        except _REPLY_ERRORS as e:
            logger.error(f"Ollama generation failed: {e}")

        return ""

    def chat(
        self,
        model: str,
        messages: list[dict],
        stream: bool = False,
        images: list[str] | None = None,
        tools: list[dict] | None = None,
        format: str | None = None,
        temperature: float | None = None,
    ) -> str:
        """Chat with Ollama using chat format"""
        self._require_available()

        msgs = messages
        if images:
            msgs = list(messages)
            if msgs and msgs[-1]["role"] == "user":
                msgs[-1] = {**msgs[-1], "images": images}
        body: dict[str, Any] = {"model": model, "messages": msgs, "stream": stream}
        if tools:
            body["tools"] = tools
        if format:
            body["format"] = format
        if temperature is not None:
            body["options"] = {**body.get("options", {}), "temperature": temperature}

        try:
            response = self._http(
                "post", f"{self.base_url}/api/chat", json=body, timeout=120
            )
            if response.status_code == 200:
                if stream:
                    full_response = ""
                    for data in _stream_lines(response):
                        full_response += _text(data, "message", "content")
                        if _done(data):
                            break
                    return full_response
                else:
                    return _text(response.json(), "message", "content")
        except _REPLY_ERRORS as e:
            logger.error(f"Ollama chat failed: {e}")

        return ""

    def chat_stream(
        self,
        model: str,
        messages: list[dict],
        images: list[str] | None = None,
        tools: list[dict] | None = None,
        format: str | None = None,
        temperature: float | None = None,
    ):
        """Stream chat tokens from Ollama. Yields (token, done) tuples. A
        client refused by the air gap raises here, at the call, as every other
        method does, not at the first token."""
        self._raise_if_refused()
        return self._chat_stream(model, messages, images, tools, format, temperature)

    def _chat_stream(self, model, messages, images, tools, format, temperature):
        self._require_available()

        msgs = messages
        if images:
            msgs = list(messages)
            if msgs and msgs[-1]["role"] == "user":
                msgs[-1] = {**msgs[-1], "images": images}

        body: dict[str, Any] = {
            "model": model,
            "messages": msgs,
            "stream": True,
        }
        if tools:
            body["tools"] = tools
        if format:
            body["format"] = format
        if temperature is not None:
            body["options"] = {**body.get("options", {}), "temperature": temperature}

        try:
            response = self._http(
                "post",
                f"{self.base_url}/api/chat",
                json=body,
                timeout=300,
                stream=True,
            )
            if response.status_code != 200:
                logger.error(
                    f"Ollama chat_stream HTTP {response.status_code}: {response.text[:200]}"
                )
                yield ("", True)
                return

            for data in _stream_lines(response):
                token = _text(data, "message", "content")
                done = _done(data)
                yield (token, done)
                if done:
                    return
        except requests.exceptions.RequestException as e:
            logger.error(f"Ollama chat_stream failed: {e}")
            yield ("", True)

    @staticmethod
    def _extract_tool_calls_from_content(content: str) -> list[dict] | None:
        """Parse JSON tool calls from model text content.

        Models may return tool calls as pure JSON or embedded in markdown:
          {"name":"get_weather","arguments":{"city":"NYC"}}
          ```json\n{"name":"get_weather","arguments":{"city":"NYC"}}\n```
          I'll call get_weather: {"name":"get_weather","arguments":{"city":"NYC"}}

        Returns Ollama-format tool_calls list or None.
        """
        # JSON in a markdown code block is tried first. Two finds, not a
        # regex: a lazy match between fences takes time quadratic in a run
        # of whitespace after an unclosed fence, on every final answer.
        start = content.find("```")
        end = content.find("```", start + 3) if start != -1 else -1
        if end != -1:
            candidate = content[start + 3 : end].removeprefix("json").strip()
        else:
            candidate = content.strip()

        # Try parsing as JSON directly
        for text in [candidate, content.strip()]:
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):  # a reply is untrusted text
                continue
            items = parsed if isinstance(parsed, list) else [parsed]
            calls = [c for c in map(_text_tool_call, items) if c]
            if calls:
                return calls

        # Fallback: decode the object that starts at the first {"name": ...
        # raw_decode reads strings properly, so braces inside an argument
        # value do not end the object early.
        m = re.search(r'\{\s*"name"\s*:\s*"[^"]+"', content)
        if m:
            try:
                parsed, _ = json.JSONDecoder().raw_decode(content, m.start())
            except (ValueError, RecursionError):
                return None
            # The regex matched {"name": "...", so this always decodes to a call.
            return [_text_tool_call(parsed)]

        return None

    def chat_with_tools(
        self,
        model: str,
        messages: list[dict],
        tools: list[dict],
        max_iterations: int = 4,
        images: list[str] | None = None,
        max_tool_calls: int = MAX_TOOL_CALLS,
        *,
        audit: Callable[[str, str, dict], None] | None = None,
        guard: Any = None,
        before_request: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Chat with a tool-calling loop: call, dispatch, call again until done.

        Handles both native Ollama tool_calls and JSON text-format tool calls.
        Tool dispatch is supplied by the application via set_tool_dispatcher
        (or the dispatch_tool_calls of core/tools/dispatch.py beside this
        distribution's core/kernel, when that file is there). At most
        max_tool_calls are dispatched or refused in all; calls past it are
        dropped, and a reply asking for more once none are left ends the loop.

        A tool whose parameters the check does not take raises ValueError
        ahead of any request. Each call is checked against its tool's
        declared parameters (schema_check) ahead of dispatch, and the
        dispatcher gets a call rebuilt from the name and the checked
        arguments only. A reply with a refused call runs none of its calls:
        the model gets a fixed result for each, with the reason word and the
        schema path for a refused one, and audit(action, resource, details)
        gets an output_check_refused event for each refused call. After
        MAX_REPAIRS refused rounds in a row, the next refused round raises
        OutputCheckFailed; a loop whose limits run out while its last round
        was refused raises it with the reason budget.

        before_request, when given, is called ahead of every request the loop
        makes, and what it raises ends the loop there with nothing sent for
        that round.

        With a guard (runaway.Guard), each request asks for at most
        GUARDED_REPLY_TOKENS output tokens and goes out only when
        guard.before_request allows it, with the timeout it gives; its
        tokens are settled after the reply. Each round's checked calls run
        only when guard.before_dispatch allows every one of them; refused
        calls count as errors and results are recorded. A trip raises
        RunawayTripped with the history of the calls that ran. Given no
        guard inside a task the scheduler runs, the loop takes that task's
        guard (runaway.TASK_SCOPE). With no guard the loop is bounded by
        max_iterations and max_tool_calls only.
        Returns a dict of content and tool_calls, a list of {name, arguments, result}.
        """
        schemas = _checked_tools(tools)
        if guard is None:
            guard = (_in_task() or (None, None))[1]
        if guard is not None:
            _check_guard(guard)
        self._require_available()
        record = audit or (lambda action, resource, details: None)

        msgs = list(messages)
        iteration = 0
        tool_calls_history = []
        dispatched = 0
        attempt = 0
        last_reason = ""
        used_ids: set[str] = set()

        while iteration < max_iterations:
            iteration += 1
            if before_request is not None:
                before_request()

            body: dict[str, Any] = {
                "model": model,
                "messages": msgs,
                "tools": tools,
                "stream": False,
            }
            if images and msgs and msgs[-1].get("role") == "user":
                msgs[-1] = {**msgs[-1], "images": images}
            if guard is not None:
                data, failed = self._guarded_chat(
                    body, guard, tool_calls_history, before_request
                )
            else:
                data = None
                try:
                    resp = self._http(
                        "post",
                        f"{self.base_url}/api/chat",
                        json=body,
                        timeout=300,
                    )
                    if resp.status_code != 200:
                        # The status only: the body is the server's text.
                        logger.error("Ollama chat_with_tools HTTP %s", resp.status_code)
                        failed = True
                    else:
                        data = resp.json()
                        failed = False
                except (
                    requests.exceptions.RequestException, ValueError, RecursionError
                ) as e:  # fmt: skip
                    logger.error(f"Ollama chat_with_tools failed: {type(e).__name__}")
                    failed = True
            if failed:
                # A repair that never came is a stop, not an empty answer.
                if attempt:
                    raise OutputCheckFailed(last_reason, tool_calls_history)
                return {"content": "", "tool_calls": tool_calls_history}

            msg = data.get("message") if isinstance(data, dict) else None
            if not isinstance(msg, dict):
                msg = {}
            content = _text(msg, "content")
            tool_calls = msg.get("tool_calls")
            if not isinstance(tool_calls, list):
                tool_calls = None

            # Fallback: extract JSON tool calls from text content
            if not tool_calls:
                # Text is a call only when it names a declared tool: an answer
                # can be any JSON object with a "name" key.
                extracted = [
                    call
                    for call in self._extract_tool_calls_from_content(content) or []
                    if _named(call, schemas)
                ]
                if extracted:
                    tool_calls = extracted
                    logger.info(
                        f"chat_with_tools: extracted {len(tool_calls)} tool call(s) from content"
                    )

            left = max_tool_calls - dispatched
            if tool_calls and len(tool_calls) > left:
                logger.warning(
                    "chat_with_tools: dropping %d of %d tool calls (at most %d in all)",
                    len(tool_calls) - max(left, 0), len(tool_calls), max_tool_calls,
                )  # fmt: skip
                if left <= 0:
                    if attempt:
                        raise OutputCheckFailed(BUDGET, tool_calls_history)
                    return {
                        "content": content + "\n\n[_tool_calls_exceeded]",
                        "tool_calls": tool_calls_history,
                    }
                tool_calls = tool_calls[:left]

            if not tool_calls:
                return {"content": content, "tool_calls": tool_calls_history}

            dispatched += len(tool_calls)
            checks = [check_call(call, schemas) for call in tool_calls]
            ids = [_call_id(call, used_ids) for call in tool_calls]
            if any(refusal for refusal, _ in checks):
                attempt += 1
                for call, (refusal, _) in zip(tool_calls, checks):
                    if refusal:
                        if guard is not None:
                            _asked(guard, "error", tool_calls_history)
                        shown = _shown(call, schemas)
                        logger.warning(
                            "Tool call refused: reason=%s tool=%s attempt=%d",
                            refusal.reason, shown, attempt,
                        )  # fmt: skip
                        record(
                            "output_check_refused",
                            shown,
                            {"reason": refusal.reason, "attempt": attempt},
                        )
                last_reason = next(refusal for refusal, _ in checks if refusal).reason
                if attempt > MAX_REPAIRS:
                    raise OutputCheckFailed(last_reason, tool_calls_history)
                # The reply's native calls are not sent back: a refused one
                # can be anything. Each gets a fixed result under its id.
                msgs.append({"role": "assistant", "content": content})
                msgs.extend(
                    _tool_message(_refused_text(refusal) if refusal else NOT_RUN, i)
                    for (refusal, _), i in zip(checks, ids)
                )
                continue
            attempt = 0
            if before_request is not None:
                # A pause that came while the request was out: none of this
                # round runs, and the guard counts none of it.
                before_request()
            to_run = [
                {"id": i, "function": {"name": call["function"]["name"],
                                       "arguments": arguments}}
                for call, (_, arguments), i in zip(tool_calls, checks, ids)
            ]  # fmt: skip
            if guard is not None:
                # A round runs whole or not at all: a trip runs none of it.
                trip = _asked(guard, "before_round", tool_calls_history, [
                    (c["function"]["name"], c["function"]["arguments"]) for c in to_run
                ])  # fmt: skip
                if trip is not None:
                    raise RunawayTripped(fixed_trip(trip), tool_calls_history)
            msgs.append({"role": "assistant", "content": content, "tool_calls": to_run})

            dispatch_tool_calls = _holder.dispatcher
            if dispatch_tool_calls is None:
                dispatch_tool_calls = _legacy_dispatch()
            if dispatch_tool_calls is None:
                logger.warning(
                    "chat_with_tools: no tool dispatcher available; returning call history"
                )
                return {"content": content, "tool_calls": tool_calls_history}
            try:
                # A copy: what the dispatcher does to it changes neither the
                # next request nor the history.
                tool_results = dispatch_tool_calls(copy.deepcopy(to_run))
                if not isinstance(tool_results, list) or not all(
                    isinstance(r, dict) for r in tool_results
                ):
                    raise TypeError("the dispatcher did not return a list of messages")
            except Exception as exc:  # noqa: BLE001 - the application's tools
                # Earlier rounds' tools have run: the caller gets their history,
                # not an error that reads as "no engine" and invites a retry.
                logger.error(
                    "chat_with_tools: tool dispatch failed: %s", type(exc).__name__
                )
                return {
                    "content": content + "\n\n[_tool_dispatch_failed]",
                    "tool_calls": tool_calls_history,
                }
            results = []
            for tc, tr in zip(to_run, tool_results):
                result_content = tr.get("content", "")
                # The tools have run by now: whatever their output holds, the
                # caller gets the history of what ran.
                try:
                    result_content = (
                        json.loads(result_content)
                        if isinstance(result_content, str)
                        else result_content
                    )
                except (ValueError, RecursionError, TypeError):
                    pass
                tool_calls_history.append(
                    {
                        "name": tc["function"]["name"],
                        "arguments": tc["function"]["arguments"],
                        "result": result_content,
                    }
                )
                results.append(result_content)
            if guard is not None:
                # A call the dispatcher gave no result for is a failure.
                for n, tc in enumerate(to_run):
                    given = n < len(results)
                    result = results[n] if given else None
                    _asked(
                        guard, "after_result", tool_calls_history,
                        tc["function"]["name"], tc["function"]["arguments"],
                        result, _failed(result) or not given,
                    )  # fmt: skip
            msgs.extend(tool_results)

        if attempt:
            raise OutputCheckFailed(BUDGET, tool_calls_history)
        logger.warning(f"chat_with_tools exceeded {max_iterations} iterations")
        return {
            "content": content + "\n\n[_iterations_exceeded]",
            "tool_calls": tool_calls_history,
        }

    def _guarded_chat(
        self, body: dict, guard: Any, history: list, before_request: Any = None
    ) -> tuple[Any, bool]:
        """_guarded_exchange once no other guarded request of guard is in
        flight: the requests of one guard, from any thread, go one at a
        time, and the wait counts against its time left (_wait_for_turn).
        before_request is asked once the turn is had, so a pause that came
        during the wait stops the request."""
        turn = _request_lock(guard)
        if turn is None:
            logger.error("Runaway guard: the guard cannot be held to one request")
            raise RunawayTripped(FAULT, history)
        _wait_for_turn(turn, guard, history)
        try:
            if before_request is not None:
                before_request()
            return self._guarded_exchange(body, guard, history)
        finally:
            turn.release()

    def _guarded_exchange(
        self, body: dict, guard: Any, history: list
    ) -> tuple[Any, bool]:
        """One request under guard: (the reply read as JSON, or None, and
        whether the request failed). The request goes out only when the
        guard allows it and asks for at most GUARDED_REPLY_TOKENS. The whole
        exchange (connection, headers, body) runs in a worker thread, and
        the loop waits at most the guard's time left for it: past
        that, the exchange is shut down and abandoned, and the loop raises
        the seconds trip. A request that fails, or that fails when no time
        is left, is charged its reservation; the latter is the seconds trip
        too. With MAX_EXCHANGES exchanges with this engine, or
        MAX_EXCHANGES_IN_ALL in the process, still alive, or a worker that
        cannot start, no request goes out: the trip is fault."""
        endpoint = _endpoint(self.base_url)
        slot = _reserve(endpoint)
        if slot is None:
            logger.error("Runaway guard: too many guarded requests are alive")
            raise RunawayTripped(FAULT, history)
        try:
            body["options"] = {"num_predict": GUARDED_REPLY_TOKENS}
            allowed = _asked(
                guard, "before_request", history, _size(body), GUARDED_REPLY_TOKENS
            )
            if not isinstance(allowed, float):
                raise RunawayTripped(fixed_trip(allowed), history)
            holder: dict[str, Any] = {}
            stop, done = threading.Event(), threading.Event()
            worker = threading.Thread(
                target=self._exchange, args=(body, allowed, holder, stop, done, slot),
                name="ns-bos-guarded-request", daemon=True,
            )  # fmt: skip
            try:
                worker.start()
                started = True
            except RuntimeError:
                started = False
            if not started:
                # Raised outside the handler: no part of the chain holds it.
                logger.error("Runaway guard: a request thread could not start")
                raise RunawayTripped(FAULT, history)
        except BaseException:
            _release(slot)
            raise
        cut = None
        # A clock that does not move cannot hold the loop: the wait also
        # ends one poll past the time left when the request went out.
        ends = time.monotonic() + max(allowed, 0.0) + _POLL
        try:
            left = allowed
            while not done.wait(max(0.001, min(_POLL, left))):
                left = _asked(guard, "time_left", history)
                if not isinstance(left, float):
                    cut = fixed_trip(left)
                    break
                if time.monotonic() > ends:
                    logger.error("Runaway guard: the guard's clock did not move")
                    cut = FAULT
                    break
        finally:
            # Any way out of the wait but the worker's end leaves it stopped,
            # its socket shut down and counted as abandoned.
            if not done.is_set():
                stop.set()
                if "response" in holder:
                    _shut_down(holder["response"])
                _abandon(slot)
        if cut is not None:
            logger.warning("Runaway guard: a request was cut at its deadline")
            raise RunawayTripped(cut, history)
        failed = "data" not in holder
        if "status" in holder:
            # The status only: the body is the server's text.
            logger.error("Ollama chat_with_tools HTTP %s", holder["status"])
        elif holder.get("error") == "too_large":
            logger.error("Ollama chat_with_tools reply too large")
        elif "error" in holder:
            logger.error("Ollama chat_with_tools failed: %s", holder["error"])
        data = holder.get("data")
        prompt, output = _reported_tokens(data)
        _asked(guard, "after_reply", history, prompt, output, holder.get("size", 0))
        if failed:
            # A request cut short by the time left is a trip, not an answer.
            left = _asked(guard, "time_left", history)
            if not isinstance(left, float):
                raise RunawayTripped(fixed_trip(left), history)
        return data, failed

    def _exchange(self, body, allowed, holder, stop, done, slot) -> None:
        """The worker of a guarded request: send it, and read the reply as
        it arrives, one read of the socket at a time and at most
        MAX_REPLY_BYTES, each read bounded by the time left of allowed. What
        it learns goes into holder, which only this request reads: data, the
        reply as JSON; status, a status other than 200; error, a fixed
        word; size, the bytes read. It stops when stop is set, and when it
        ends it closes the response, sets done and gives its slot back."""
        deadline = time.monotonic() + allowed
        resp = None
        try:
            resp = self._http(
                "post", f"{self.base_url}/api/chat", json=body, timeout=allowed,
                stream=True, headers={"Accept-Encoding": "identity"},
            )  # fmt: skip
            holder["response"] = resp
            if resp.status_code != 200:
                holder["status"] = resp.status_code
                return
            chunks, size, pieces = [], 0, _arriving(resp)
            while not stop.is_set():
                left = deadline - time.monotonic()
                _set_read_timeout(resp, min(MAX_TIMEOUT, max(left, 0.001)))
                chunk = next(pieces, b"")
                if not chunk:
                    holder["data"] = json.loads(b"".join(chunks))
                    return
                size += len(chunk)
                holder["size"] = size
                if size > MAX_REPLY_BYTES:
                    holder["error"] = "too_large"
                    return
                chunks.append(chunk)
        except Exception as exc:  # noqa: BLE001 - every failure is a failed request
            holder["error"] = type(exc).__name__
        finally:
            if resp is not None:
                with contextlib.suppress(Exception):
                    resp.close()
            done.set()
            _release(slot)

    def pull_model(self, model: str) -> bool:
        """Pull a model from Ollama registry"""
        if self.air_gap:
            raise AirGapError(
                "pull_model asks Ollama to fetch a model from its registry; refused "
                f"in air-gap mode ({AIR_GAP_ENV}=0 allows it)"
            )
        self._require_available()

        try:
            response = self._http(
                "post",
                f"{self.base_url}/api/pull",
                json={"name": model, "stream": False},
                timeout=3600,
            )
            return response.status_code == 200
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to pull model {model}: {e}")
            return False

    def delete_model(self, model: str) -> bool:
        """Delete a local model"""
        self._require_available()

        try:
            response = self._http(
                "delete",
                f"{self.base_url}/api/delete",
                json={"name": model},
                timeout=30,
            )
            return response.status_code == 200
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to delete model {model}: {e}")
            return False

    def get_model_info(self, model: str) -> ModelInfo | None:
        """Get detailed model information"""
        models = self.list_models()
        for m in models:
            if m.name == model:
                return m
        return None


class LlamaCppInterface(_Engine):
    """Interface to llama.cpp inference engine"""

    label = "llama.cpp server"
    _url_attr = "server_url"

    def __init__(
        self, server_url: str = "http://localhost:8080", air_gap: bool | None = None
    ):
        self.server_url = server_url
        self._attach(server_url, air_gap)

    def _check_availability(self) -> bool:
        """Check if llama.cpp server is running"""
        try:
            response = self._http("get", f"{self.server_url}/health", timeout=5)
            return response.status_code == 200
        except requests.exceptions.RequestException:
            return False

    def generate(
        self, prompt: str, max_tokens: int = 256, temperature: float = 0.7
    ) -> str:
        """Generate text using llama.cpp"""
        self._require_available()

        try:
            response = self._http(
                "post",
                f"{self.server_url}/completion",
                json={
                    "prompt": prompt,
                    "n_predict": max_tokens,
                    "temperature": temperature,
                },
                timeout=120,
            )
            if response.status_code == 200:
                return _text(response.json(), "content")
        except _REPLY_ERRORS as e:
            logger.error(f"llama.cpp generation failed: {e}")

        return ""


class VLLMInterface(_Engine):
    """Interface to vLLM inference engine"""

    label = "vLLM server"

    def __init__(
        self, base_url: str = "http://localhost:8000", air_gap: bool | None = None
    ):
        self.base_url = base_url
        self._attach(base_url, air_gap)

    def _check_availability(self) -> bool:
        """Check if vLLM server is running"""
        try:
            response = self._http("get", f"{self.base_url}/v1/models", timeout=5)
            return response.status_code == 200
        except requests.exceptions.RequestException:
            return False

    def list_models(self) -> list[str]:
        """List available vLLM models"""
        self._raise_if_refused()
        if not self.available:
            return []

        try:
            response = self._http("get", f"{self.base_url}/v1/models", timeout=10)
            if response.status_code == 200:
                entries = _entries(response.json(), "data")
                return [m["id"] for m in entries if _text(m, "id")]
        except _REPLY_ERRORS as e:
            logger.error(f"Failed to list vLLM models: {e}")

        return []

    def generate(
        self, model: str, prompt: str, max_tokens: int = 256, temperature: float = 0.7
    ) -> str:
        """Generate text using vLLM OpenAI-compatible API"""
        self._require_available()

        try:
            response = self._http(
                "post",
                f"{self.base_url}/v1/completions",
                json={
                    "model": model,
                    "prompt": prompt,
                    "max_tokens": max_tokens,
                    "temperature": temperature,
                },
                timeout=120,
            )
            if response.status_code == 200:
                return _text(response.json(), "choices", 0, "text")
        except _REPLY_ERRORS as e:
            logger.error(f"vLLM generation failed: {e}")

        return ""

    def chat(
        self,
        model: str,
        messages: list[dict],
        max_tokens: int = 256,
        temperature: float = 0.7,
    ) -> str:
        """Chat using vLLM OpenAI-compatible chat API"""
        self._require_available()

        try:
            response = self._http(
                "post",
                f"{self.base_url}/v1/chat/completions",
                json={
                    "model": model,
                    "messages": messages,
                    "max_tokens": max_tokens,
                    "temperature": temperature,
                },
                timeout=120,
            )
            if response.status_code == 200:
                return _text(response.json(), "choices", 0, "message", "content")
        except _REPLY_ERRORS as e:
            logger.error(f"vLLM chat failed: {e}")

        return ""


# Why an exchange the gateway relays to an engine failed: no connection, a
# deadline, a connection that ended or broke or a reply that is not HTTP, and a
# connection whose owner the caller does not allow (nothing was sent on it).
RELAY_REASONS = frozenset({"unreachable", "timeout", "closed", "owner", "not accepted"})
# The most a small reply the gateway asks an engine for (its model list) may be.
RELAY_LIST_BYTES = 4 * 1024 * 1024
# The addresses an engine may have: the two loopback addresses, as literals.
RELAY_HOSTS = ("127.0.0.1", "::1")
_CHUNK_LINE_LIMIT = 65536  # the line that gives a chunk's size


class RelayError(Exception):
    """An exchange with an engine failed. `reason` is one of RELAY_REASONS
    and the message holds nothing from the engine or the URL."""

    def __init__(self, reason: str):
        self.reason = reason


class RelayHold:
    """The connection of one exchange, which any thread may end: abort()
    shuts it down so that a read or a wait for the reply head ends at once.
    An abort made before the connection exists ends it when it is made.

    arm(seconds) sets a deadline that ends the exchange the same way and
    marks it `expired`; disarm() takes it back and says whether it had
    fired. The two are made under one lock, so a deadline that fires as the
    exchange finishes is either seen by disarm() or does nothing."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._timer: threading.Timer | None = None
        self.aborted = False
        self.expired = False  # the abort was the deadline's

    def attach(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock
            late = self.aborted
        if late:
            self._shut(sock)

    def abort(self) -> None:
        with self._lock:
            self.aborted = True
            sock = self._sock
        if sock is not None:
            self._shut(sock)

    def arm(self, seconds: float) -> None:
        timer = threading.Timer(max(seconds, 0.0), self._expire)
        timer.daemon = True
        with self._lock:
            self._timer = timer
        if seconds <= 0:
            self._expire()
        else:
            timer.start()

    def _expire(self) -> None:
        with self._lock:
            if self._timer is None:
                return  # taken back
            self._timer = None
            self.aborted = self.expired = True
            sock = self._sock
        if sock is not None:
            self._shut(sock)

    def disarm(self) -> bool:
        """Take the deadline back; True when it had fired."""
        with self._lock:
            timer, self._timer = self._timer, None
            fired = self.expired
        if timer is not None:
            timer.cancel()
        return fired

    @staticmethod
    def _shut(sock: socket.socket) -> None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)


_CHUNK_SIZE_LINE = re.compile(rb"([0-9A-Fa-f]{1,16})(?:[ \t]*;[^\r\n]*)?\r\n")


class _Response(http.client.HTTPResponse):
    """An HTTP response that reads the size of a chunk only in the form of
    the standard: 1 to 16 hexadecimal digits, an optional extension after a
    semicolon (spaces and tabs may come before it), and a carriage return and
    a line feed. The library reads more
    as a size (a sign, spaces, `0x`, underscores) and takes a bare line feed
    as the end of the line, so a size one party reads one way and another
    reads another way could move the framing."""

    def _read_next_chunk_size(self):
        line = self.fp.readline(_CHUNK_LINE_LIMIT + 1)
        found = (
            _CHUNK_SIZE_LINE.fullmatch(line) if len(line) <= _CHUNK_LINE_LIMIT else None
        )
        if found is None:
            raise http.client.HTTPException("a chunk size that is not one")
        return int(found.group(1), 16)


class Relayed:
    """The reply of an engine to a relayed request: its status, its content
    type, and the body, read a piece at a time. One thread reads and closes
    it; abort() may be called from any thread and ends a read that is
    waiting."""

    def __init__(self, connection, response, sock, hold: RelayHold):
        self._connection, self._response = connection, response
        self._sock, self._hold = sock, hold
        self.status: int = response.status
        self.content_type: str = response.getheader("Content-Type", "") or ""

    def read(self, seconds: float) -> bytes:
        """The next piece of the body, at most 64 KiB, waiting at most
        `seconds` for it; b"" once the body has ended. RelayError("timeout")
        when it does not come, and RelayError("closed") when the connection
        broke, the body ended short or its framing is not HTTP's. A read that
        timed out is not tried again: its partial framing is lost."""
        try:
            self._sock.settimeout(max(seconds, 0.001))
            piece = self._response.read1(_READ_CHUNK)
            if not piece and self._response.length:
                raise ConnectionError("the body ended short")
            return piece
        except TimeoutError:
            raise RelayError("timeout") from None
        except Exception:  # noqa: BLE001 - a reply that cannot be read is a closed one
            raise RelayError("closed") from None

    def abort(self) -> None:
        """Shut the connection down so that a read that is waiting ends."""
        self._hold.abort()

    def close(self) -> None:
        """Close the connection. A body not read to its end is dropped."""
        # The response owns the connection's socket once the engine has said it
        # will close, and the connection owns it otherwise: both are closed.
        with contextlib.suppress(Exception):
            self._response.close()
        with contextlib.suppress(Exception):
            self._connection.close()


class RelayEngine(_Engine):
    """An engine the gateway forwards to: Ollama, llama.cpp's server or vLLM,
    each of which answers the OpenAI chat and completion paths, at a fixed
    loopback address. Building it contacts no engine. The address is an IP
    literal and never a name, and the engine is never reached off this
    machine, whatever NGARI_AIR_GAP says.

    The client makes each connection itself, with no proxy variable, no
    credential file and no redirect: it connects, gives the connected socket to
    the caller's `verify`, and sends the first byte only when verify returns.
    That is how the caller learns who is at the other end before any prompt
    is sent."""

    def __init__(self, kind: InferenceEngine, host: str, port: int):
        if not isinstance(kind, InferenceEngine):
            raise TypeError("not an engine kind")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("not a port")
        if host not in RELAY_HOSTS:
            raise ValueError("the engine host must be 127.0.0.1 or ::1")
        ip = ipaddress.ip_address(host)
        self.kind, self.host, self.port = kind, host, port
        self.label = {
            InferenceEngine.OLLAMA: "Ollama",
            InferenceEngine.LLAMA_CPP: "llama.cpp server",
            InferenceEngine.VLLM: "vLLM server",
        }[kind]
        shown = f"[{self.host}]" if ip.version == 6 else self.host
        self.base_url = f"http://{shown}:{port}"
        # Loopback is held for this engine whatever the air-gap setting.
        self._attach(self.base_url, True)

    def _check_availability(self) -> bool:
        return True

    @staticmethod
    def new_hold() -> RelayHold:
        """A hold to give relay() when another thread may need to end the
        exchange."""
        return RelayHold()

    def _connect(self, connect_seconds: float, verify, hold: RelayHold):
        """A connected socket whose far end `verify` has accepted, or
        RelayError: unreachable when no connection is made (or the socket is
        connected to itself, which an address in the range of the system's own
        ports can be when nothing listens), timeout when it is late, owner
        when verify refuses. Nothing is sent on it."""
        if self.host not in RELAY_HOSTS:
            raise RelayError("unreachable")  # the address is checked again here
        try:
            sock = socket.create_connection((self.host, self.port), connect_seconds)
        except TimeoutError:
            raise RelayError("timeout") from None
        except OSError:
            raise RelayError("unreachable") from None
        hold.attach(sock)
        try:
            if sock.getsockname() == sock.getpeername():
                raise RelayError("unreachable")
            verify(sock)
        except RelayError:
            sock.close()
            raise
        except Exception as exc:  # noqa: BLE001 - a connection that cannot be vouched for is refused
            sock.close()
            # verify says whether nothing had accepted the connection; any
            # other failure is a refusal of its owner.
            raise RelayError(
                "not accepted"
                if getattr(exc, "reason", None) == "not accepted"
                else "owner"
            ) from None
        return sock

    def _exchange(
        self, method, path, body, headers, head_seconds, connect_seconds, verify, hold,
        deadline=None,
    ):  # fmt: skip
        """Send the request on a verified connection and read the reply head:
        (connection, response, socket). The head has `head_seconds` from the
        end of the connection check, or until `deadline` (a time of
        time.monotonic()) if that is sooner, in all and whatever way the engine
        spreads its bytes. RelayError for any failure; the socket is closed
        then."""
        sock = self._connect(connect_seconds, verify, hold)
        budget = head_seconds
        if deadline is not None:
            budget = min(budget, deadline - time.monotonic())
        sock.settimeout(max(budget, 0.001))  # each read; the hold bounds all of them
        hold.arm(budget)
        connection = http.client.HTTPConnection(self.host, self.port)
        connection.response_class = _Response
        connection.sock = sock
        response = None
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
        except Exception as exc:  # noqa: BLE001 - whatever stops the exchange fails it
            late = hold.disarm() or isinstance(exc, TimeoutError)
            if response is not None:
                response.close()
            connection.close()
            raise RelayError("timeout" if late else "closed") from None
        expired = hold.disarm()
        if expired or hold.aborted:
            # A head cut short by an abort reads as a whole one, since the end
            # of the stream ends a head; a head that came as the deadline fell
            # is late.
            response.close()
            connection.close()
            raise RelayError("timeout" if expired else "closed")
        return connection, response, sock

    def relay(
        self,
        path: str,
        body: bytes,
        *,
        accept: str,
        connect_seconds: float,
        head_seconds: float,
        verify,
        hold: RelayHold | None = None,
        deadline: float | None = None,
    ) -> Relayed:
        """POST body, JSON, to path of the engine and give its reply once the
        status line and headers have arrived, the body not yet read. The head
        has `head_seconds` from the end of the connection check (which is
        after the connection, at most `connect_seconds`), or until `deadline`,
        a time of time.monotonic(), if that is sooner.
        RelayError: unreachable, timeout, closed or owner (see RELAY_REASONS).
        No redirect is followed, and the engine's compression is refused so
        that its bytes are read as sent. `hold` lets another thread end the
        exchange."""
        hold = hold or RelayHold()
        headers = {
            "Content-Type": "application/json",
            "Accept": accept,
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        connection, response, sock = self._exchange(
            "POST", path, body, headers, head_seconds, connect_seconds, verify, hold,
            deadline,
        )  # fmt: skip
        return Relayed(connection, response, sock, hold)

    def listing(self, path: str, *, seconds: float, verify) -> bytes | None:
        """The body of a GET of path when the engine answers 200 and the body
        is at most RELAY_LIST_BYTES, all within `seconds` from the call (the
        connection, its check, the head and the body); None for anything else.
        RelayError("owner") or RelayError("not accepted") when verify refuses
        the connection: nothing was sent on it."""
        deadline = time.monotonic() + seconds
        hold = RelayHold()
        headers = {"Accept-Encoding": "identity", "Connection": "close"}
        try:
            connection, response, sock = self._exchange(
                "GET", path, None, headers, seconds, seconds, verify, hold, deadline
            )
        except RelayError as exc:
            if exc.reason in ("owner", "not accepted"):
                raise
            return None
        relayed = Relayed(connection, response, sock, hold)
        hold.arm(deadline - time.monotonic())
        try:
            if relayed.status != 200:
                return None
            body, size = [], 0
            while piece := relayed.read(seconds):
                size += len(piece)
                if size > RELAY_LIST_BYTES:
                    return None
                body.append(piece)
            return b"".join(body)
        except RelayError:
            return None  # no listing is no evidence
        finally:
            hold.disarm()
            relayed.close()


def _write_json(path: Path, data, **dump_kwargs) -> None:
    """Write data as JSON, complete or not at all, and durably: a synced
    temporary file renamed over the old one, then the directory synced, so
    a crash or power loss leaves the old file or the new one, never an empty
    one. Each call has its own temporary name, so threads do not collide."""
    _write_durably(path, json.dumps(data, indent=2, **dump_kwargs).encode())


def _write_durably(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # owner only
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


# errno values for a filesystem that has no hard links (vfat, some FUSE mounts).
_NO_LINKS = frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS})


def _keep_aside(path: Path, kind: str) -> Path:
    """Move path to <name>.<kind>-<UTC time>, never over an existing file: a
    second file kept aside in the same second gets -1, -2 and so on, so no
    earlier copy is lost. A hard link takes the new name or fails, so no
    other process can race it; where the filesystem has no hard links, the
    name is checked first."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(1000):
        aside = path.with_name(f"{path.name}.{kind}-{stamp}" + (f"-{n}" if n else ""))
        try:
            os.link(path, aside)
        except FileExistsError:
            continue
        except OSError as exc:
            if exc.errno not in _NO_LINKS:
                raise
            if os.path.lexists(aside):
                continue
            os.replace(path, aside)
            return aside
        os.unlink(path)
        return aside
    raise FileExistsError(f"no free name to keep {path.name} aside")


def _set_aside(path: Path, exc: Exception, what: str) -> None:
    """Rename an unreadable file to <name>.corrupt-<UTC time>, never delete
    it, and carry on without it."""
    aside = _keep_aside(path, "corrupt")
    logger.error(
        "%s unreadable (%s); kept as %s, skipped", what, type(exc).__name__, aside.name
    )


class ModelRegistry:
    """Central model registry for all inference engines"""

    def __init__(self, registry_dir: str | None = None):
        registry_dir = registry_dir or (
            os.environ.get("NGARI_DATA_DIR")
            or str(Path.home() / ".ngari" / "kernel" / "models")
        )
        self.registry_dir = Path(registry_dir)
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self.registry_file = self.registry_dir / "registry.json"
        self.models: dict[str, ModelInfo] = {}
        self._load_registry()

    def _load_registry(self):
        """Load model registry. An unreadable file is set aside and the
        registry starts empty."""
        if not self.registry_file.exists():
            return
        try:
            data = json.loads(self.registry_file.read_text())
            models = {}
            for name, model_data in data.items():
                model_data = dict(model_data)
                if isinstance(model_data.get("engine"), str):
                    model_data["engine"] = InferenceEngine(model_data["engine"])
                models[name] = ModelInfo(**model_data)
            # Kept only if it can be saved again: asdict gives up long before
            # the decoder does, and every later change saves the registry.
            json.dumps(self._registry_data(models))
        except (ValueError, TypeError, AttributeError, RecursionError) as exc:
            _set_aside(self.registry_file, exc, "Model registry")
            return
        self.models.update(models)

    def save_registry(self):
        """Save model registry"""
        _write_json(self.registry_file, self._registry_data(self.models))

    @staticmethod
    def _registry_data(models: dict) -> dict:
        """models as registry.json holds them."""
        data = {}
        for name, model in models.items():
            d = asdict(model)
            d["engine"] = (
                d["engine"].value if hasattr(d["engine"], "value") else d["engine"]
            )
            data[name] = d
        return data

    def register_model(self, model: ModelInfo):
        """Register a model"""
        self.models[model.name] = model
        self.save_registry()

    def get_model(self, name: str) -> ModelInfo | None:
        """Get model by name"""
        return self.models.get(name)

    def list_models(self) -> list[ModelInfo]:
        """List all registered models"""
        return list(self.models.values())

    def remove_model(self, name: str) -> bool:
        """Remove a model from registry"""
        if name in self.models:
            del self.models[name]
            self.save_registry()
            return True
        return False


def _ollama_name(model: str) -> str:
    """The name Ollama lists model under: a name with no tag is its :latest."""
    return model if ":" in model.rsplit("/", 1)[-1] else f"{model}:latest"


def _unsupported(method, kwargs: dict) -> list[str]:
    """Options in kwargs that method cannot take, sorted."""
    params = inspect.signature(method).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return []
    return sorted(name for name in kwargs if name not in params)


class InferenceEngineManager:
    """
    Manages multiple inference engines and provides a unified interface.
    Automatically selects the best available engine for a given model.
    """

    def __init__(
        self,
        *,
        audit: Callable[[str, str, dict], None] | None = None,
        models_directory: str | Path | None = None,
        model_files: dict[str, str | Path] | None = None,
        paused: Callable[[str], None] | None = None,
    ):
        """audit(action, resource, details) records a refused model and a
        signing key that has gone missing; an application passes a hook that
        writes to the kernel's keyed audit chain. With no hook, the warning
        each of them logs is the only record. models_directory holds the
        pinned signing key and the signed manifest (sovereign/models under
        NGARI_DATA_DIR by default). model_files maps a model name to the file the engine
        serves it from, for engines that do not report a digest. paused(task
        id) is asked before every request made inside a task the scheduler
        runs, and raises to refuse it: the kernel refuses the requests of an
        agent that is suspended or that a runaway trip paused, before any
        engine is asked. It is asked at entry, again before each request to
        an engine, and before each request and each round of a tool loop."""
        self.engines: dict[InferenceEngine, Any] = {}
        self.air_gap = air_gap_enabled()
        self.refused_endpoints: list[str] = []
        self.registry = ModelRegistry()
        self.model_policy = ModelPolicy(
            Path(models_directory) if models_directory else models_dir()
        )
        self.model_files = {
            name: Path(path) for name, path in (model_files or {}).items()
        }
        self._audit_hook = audit or (lambda action, resource, details: None)
        self._paused_hook = paused
        self._missing_key_reported = False
        # The guards whose trip this manager has recorded.
        # The guards whose trip this manager has recorded, each with that trip.
        self._tripped_guards: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()

        self._init_engines()
        if self.model_policy.enforced():
            logger.info("Model signing: on")
        else:
            logger.warning("Model signing: off (no signing key is pinned)")

    def _init_engines(self):
        """Initialize available inference engines"""
        # Ollama
        ollama = OllamaInterface()
        if ollama.refused:
            self.refused_endpoints.append(_endpoint(ollama.base_url))
        if ollama.available:
            self.engines[InferenceEngine.OLLAMA] = ollama
            logger.info("Ollama engine available")

            for model in ollama.list_models():
                self.registry.register_model(model)

        # llama.cpp
        llamacpp = LlamaCppInterface()
        if llamacpp.refused:
            self.refused_endpoints.append(_endpoint(llamacpp.server_url))
        if llamacpp.available:
            self.engines[InferenceEngine.LLAMA_CPP] = llamacpp
            logger.info("llama.cpp engine available")

        # vLLM
        vllm = VLLMInterface()
        if vllm.refused:
            self.refused_endpoints.append(_endpoint(vllm.base_url))
        if vllm.available:
            self.engines[InferenceEngine.VLLM] = vllm
            logger.info("vLLM engine available")

        logger.info(f"Initialized {len(self.engines)} inference engines")

    def register_model_file(self, name: str, path: str | Path) -> None:
        """Name the file an engine serves the model called name from. The
        kernel hashes it when the model is selected on an engine that reports
        no digest (llama.cpp, vLLM)."""
        self.model_files[name] = Path(path)

    def _evidence(self, model: str, engine: InferenceEngine) -> tuple[str, int]:
        """The digest and size of model as far as the kernel can learn them:
        what Ollama reports for it, or the hash of the file registered for it
        on another engine. ModelRefused("unverifiable") if there is neither."""
        if engine is InferenceEngine.OLLAMA:
            try:
                info = self.engines[engine].get_model_info(_ollama_name(model))
            except Exception:  # noqa: BLE001 - any failure to ask means no evidence
                info = None
            if info is None or not info.digest:
                raise ModelRefused(
                    "the engine does not report a digest for the model", "unverifiable"
                )
            # compare() refuses a report that is not a SHA-256 and a size.
            return info.digest.lower(), info.size_bytes
        path = self.model_files.get(model)
        if path is None:
            raise ModelRefused(
                f"the {engine.value} engine reports no digest and no file is "
                "registered for the model",
                "unverifiable",
            )
        return self.model_policy.hash_file(path)

    def _record(self, action: str, resource: str, details: dict) -> None:
        """Pass one event to the audit hook. A hook that fails is logged and
        changes nothing: a refused model stays refused."""
        try:
            self._audit_hook(action, resource, details)
        except Exception:  # noqa: BLE001 - the model stays refused
            logger.error("%s could not be recorded", action)

    def _record_trip(
        self, exc: BaseException, guard: Any = None, task: Any = None
    ) -> None:
        """Record one runaway_tripped entry for a trip: its fixed reason and
        limit words and its two numbers, nothing from a call, with the id of
        the task it ran in as the resource, or - outside a task. The manager
        keeps each guard whose own trip it has recorded with that trip, so a
        call made again with a tripped guard raises again and records
        nothing more, and a later different trip of it is recorded."""
        try:
            held = None if guard is None else getattr(guard, "trip", None)
            done = held is not None and self._tripped_guards.get(guard) is held
        except Exception:  # noqa: BLE001 - a guard that cannot be kept is recorded
            held, done = None, False
        trip = fixed_trip(
            tuple(
                getattr(exc, key, None) for key in ("reason", "limit", "count", "value")
            )
        )
        logger.warning(
            "Runaway guard tripped: reason=%s limit=%s count=%d value=%d", *trip
        )
        if done:
            return
        # The guard is kept with its own trip: a guard that has not tripped
        # is kept with None, which marks nothing, so each fault the loop
        # raised for it is recorded.
        with contextlib.suppress(Exception):
            self._tripped_guards[guard] = held
        resource = (
            task
            if isinstance(task, str) and _TASK_ID.fullmatch(task)
            else "-"
            if task is None
            else "(not a name)"
        )
        self._record(
            "runaway_tripped",
            resource,
            {"reason": trip.reason, "limit": trip.limit, "count": trip.count,
             "value": trip.value},
        )  # fmt: skip

    def _report_missing_key(self) -> None:
        """Log and record, once each time it happens, that checking is on
        only because it was on earlier: the pinned key is gone."""
        held = self.model_policy.held_on()
        if held and not self._missing_key_reported:
            logger.warning(
                "Model signing: the signing key is missing; checking stays on "
                "and every model is refused"
            )
            self._record("model_key_missing", KEY_FILE, {"reason": "key missing"})
        self._missing_key_reported = held

    def _require_signed(self, model: str, engine: InferenceEngine) -> None:
        """Refuse model on engine unless the signed manifest lists it with the
        digest and size the kernel can learn for it. Does nothing while this
        manager has seen no pinned signing key and NGARI_REQUIRE_SIGNED_MODELS
        off; once it has seen checking on, checking stays on. A refusal is
        logged with its reason and engine, passed to the audit hook and
        raised as ModelRefused."""
        if not self.model_policy.enforced():
            return
        self._report_missing_key()
        named = isinstance(model, str)
        # The name is logged and recorded only when it is one a manifest
        # could list.
        shown = model if named and name_problem(model) is None else "-"
        try:
            if not named:
                raise ModelRefused("the model name is not text", "unverifiable")
            name = _ollama_name(model) if engine is InferenceEngine.OLLAMA else model
            entry = self.model_policy.entry(name)
            digest, size = self._evidence(model, engine)
            self.model_policy.compare(entry, digest, size)
        except ModelRefused as exc:
            logger.warning(
                "Model refused: reason=%s engine=%s model=%s",
                exc.reason,
                engine.value,
                shown,
            )
            self._record(
                "model_refused",
                shown,
                {"reason": exc.reason, "engine": engine.value},
            )
            raise

    def _refuse_paused(self) -> None:
        """Ask the paused hook about the task this call runs in; what it
        raises reaches the caller, before any engine request."""
        if self._paused_hook is None:
            return
        task = _in_task()
        if task is not None:
            self._paused_hook(task[0])

    def get_available_engines(self) -> list[InferenceEngine]:
        """Get list of available engines"""
        return list(self.engines.keys())

    def generate(
        self, model: str, prompt: str, engine: InferenceEngine | None = None
    ) -> str:
        """Generate text using the specified or best available engine"""
        self._refuse_paused()
        if engine and engine in self.engines:
            self._require_signed(model, engine)
            self._refuse_paused()
            return self._generate_with(engine, model, prompt)

        # Try engines in order of preference
        for eng_type in [
            InferenceEngine.OLLAMA,
            InferenceEngine.VLLM,
            InferenceEngine.LLAMA_CPP,
        ]:
            if eng_type in self.engines:
                # A refused model is not tried on the next engine.
                self._require_signed(model, eng_type)
                self._refuse_paused()
                try:
                    return self._generate_with(eng_type, model, prompt)
                except Exception as e:  # noqa: BLE001 - engine boundary, try the next
                    logger.warning(f"Engine {eng_type.value} failed: {e}")
                    continue

        raise RuntimeError("No available inference engine")

    def _generate_with(self, engine: InferenceEngine, model: str, prompt: str) -> str:
        eng = self.engines[engine]
        if engine is InferenceEngine.LLAMA_CPP:
            # A llama.cpp server serves the one model it was started with.
            return eng.generate(prompt)
        return eng.generate(model, prompt)

    def chat(
        self,
        model: str,
        messages: list[dict],
        engine: InferenceEngine | None = None,
        images: list[str] | None = None,
        tools: list[dict] | None = None,
        format: str | None = None,
        temperature: float | None = None,
    ) -> str:
        """Chat using the specified or best available engine"""
        self._refuse_paused()
        kwargs = {}
        if images is not None:
            kwargs["images"] = images
        if tools is not None:
            kwargs["tools"] = tools
        if format is not None:
            kwargs["format"] = format
        if temperature is not None:
            kwargs["temperature"] = temperature

        if engine and engine in self.engines:
            eng = self.engines[engine]
            missing = _unsupported(eng.chat, kwargs)
            if missing:
                raise ValueError(
                    f"{engine.value} chat does not support: {', '.join(missing)}"
                )
            self._require_signed(model, engine)
            self._refuse_paused()
            return eng.chat(model, messages, **kwargs)

        skipped = []
        for eng_type in [InferenceEngine.OLLAMA, InferenceEngine.VLLM]:
            if eng_type in self.engines:
                eng = self.engines[eng_type]
                if _unsupported(eng.chat, kwargs):
                    skipped.append(eng_type.value)
                    continue
                self._require_signed(model, eng_type)
                self._refuse_paused()
                try:
                    return eng.chat(model, messages, **kwargs)
                except Exception as e:  # noqa: BLE001 - engine boundary, try the next
                    logger.warning(f"Engine {eng_type.value} failed: {e}")
                    continue

        if skipped:
            raise RuntimeError(
                f"No available inference engine supports chat with "
                f"{', '.join(sorted(kwargs))} (skipped: {', '.join(skipped)})"
            )
        raise RuntimeError("No available inference engine with chat support")

    def chat_with_tools(
        self,
        model: str,
        messages: list[dict],
        tools: list[dict],
        max_iterations: int = 4,
        engine: InferenceEngine | None = None,
        images: list[str] | None = None,
        max_tool_calls: int = MAX_TOOL_CALLS,
        *,
        guard: Any = None,
    ) -> dict[str, Any]:
        """Chat with tool-calling loop through the named engine, else Ollama.

        A named engine that is running but has no tool loop raises ValueError,
        as chat does for an unsupported option; the call is not sent elsewhere.
        A named engine that is not running falls back to Ollama. Tools whose
        parameters the check does not take raise ValueError first, and
        OutputCheckFailed from the loop reaches the caller as it is.

        guard, a runaway.Guard, is passed to the loop (OllamaInterface).
        Given none inside a task the scheduler runs, the loop gets that
        task's guard; a guard given wins. RunawayTripped from it is recorded
        once as runaway_tripped through the audit hook, with the task's id,
        and reaches the caller as it is.
        """
        _checked_tools(tools)
        self._refuse_paused()
        kwargs: dict[str, Any] = {"audit": self._record}
        refused: list[BaseException] = []

        def before_request() -> None:
            try:
                self._refuse_paused()
            except BaseException as exc:
                refused.append(exc)
                raise

        kwargs["before_request"] = before_request
        task, held = _in_task() or (None, None)
        if guard is None:
            guard = held
        if guard is not None:
            _check_guard(guard)
            kwargs["guard"] = guard
        if engine and engine in self.engines:
            eng = self.engines[engine]
            if not hasattr(eng, "chat_with_tools"):
                raise ValueError(f"{engine.value} does not support chat_with_tools")
            self._require_signed(model, engine)
            try:
                return eng.chat_with_tools(
                    model, messages, tools, max_iterations=max_iterations,
                    images=images, max_tool_calls=max_tool_calls, **kwargs,
                )  # fmt: skip
            except Exception as e:
                if _is_tripped(e):
                    self._record_trip(e, guard, task)
                raise

        error = None
        ollama = self.engines.get(InferenceEngine.OLLAMA)
        if ollama is not None:
            self._require_signed(model, InferenceEngine.OLLAMA)
            try:
                return ollama.chat_with_tools(
                    model, messages, tools, max_iterations=max_iterations,
                    images=images, max_tool_calls=max_tool_calls, **kwargs,
                )  # fmt: skip
            except Exception as e:
                # The application's to handle, not an engine failure. Matched
                # by name too: an engine from the other copy of this module.
                if _is_tripped(e):
                    self._record_trip(e, guard, task)
                    raise
                # A pause between rounds ends the loop as one at entry does.
                if any(e is r for r in refused):
                    raise
                if isinstance(e, OutputCheckFailed) or (
                    type(e).__name__ == OutputCheckFailed.__name__
                    and type(e).__module__ in _SCHEMA_CHECK_NAMES
                ):
                    raise
                logger.warning(f"Engine ollama chat_with_tools failed: {e}")
                error = e
        raise RuntimeError(
            "No available inference engine with chat_with_tools"
        ) from error

    def get_status(self) -> dict:
        """Get inference engine status"""
        return {
            "available_engines": [e.value for e in self.engines],
            "registered_models": len(self.registry.models),
            "models": [asdict(m) for m in self.registry.list_models()],
            "air_gap": self.air_gap,
            "refused_endpoints": list(self.refused_endpoints),
            "model_signing": self.model_policy.status(),
        }
