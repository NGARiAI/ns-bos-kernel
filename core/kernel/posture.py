"""ns-bos posture: named checks of how the store and the kernel are set up
(docs/POSTURE.md).

Each check is measured when the command runs, from the files, the environment
and the code the kernel itself uses, and reports pass, fail or unverified with
a one-line reason. A check that would pass on the strength of an environment
variable is unverified unless the environment is a running kernel's, read from
/proc with --pid; the line names the environment that was read. The command
is read-only: it writes no file, makes no audit entry and asks for no card. It
reads the master key or the keystore, as `audit verify` does, because the
audit log and the agent registry cannot be checked without it.
"""

import argparse
import errno
import grp
import ipaddress
import json
import os
import pwd
import re
import stat
import sys
from collections import OrderedDict
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent_runtime import (
    _ENVELOPE_HEAD,
    StateKeyError,
    _is_message_name,
    _open_state,
    _sealed_key_id,
)
from api_service import MAX_POLICY_BYTES, POLICY_NAME, ApiServiceError, parse_policy
from data_plane import (
    _TAIL_FIELDS,
    _WS,
    AIR_GAP_ENV,
    CHECKPOINT_ENTRIES_ENV,
    CHECKPOINT_MINUTES_ENV,
    DEFAULT_CHECKPOINT_ENTRIES,
    DEFAULT_CHECKPOINT_MINUTES,
    FAILED_APPENDS_FILE,
    GENESIS_HASH,
    SovereignDataPlane,
    _parse_entry,
    air_gap_enabled,
    audit_failures,
    audit_reader,
    checkpoint,
    command_entries,
    entry_mac_checks,
    keystore_record_problem,
    pinning,
)
from data_plane import changes as change_engine
from data_plane import console_settings as cs
from data_plane import console_test_login as login_log
from data_plane import console_trust as ct
from data_plane.agent_manifest import (
    MODELS,
    TIME_FORMAT,
    TRIP_ID,
    ManifestError,
    check_agent,
    filed_agents,
    model_lines,
    read_record,
    release_path,
    strict_json,
)
from data_plane.agent_trips import (
    RELEASED,
    TRIPPED,
    log_entries,
    open_trips,
    well_formed,
)
from data_plane.keys import (
    KEYSTORE_NAME,
    PROVIDER_ENV,
    KeyProviderError,
    WorkingKeys,
    keys_of_master,
    provider_from_env,
)
from data_plane.keys_cli import describe_os_error, sovereign_dir
from data_plane.keys_cli import status as keys_status
from data_plane.operator_auth import OperatorAuthError, load_identities, load_pinned
from data_plane.passphrase import PASSPHRASE_FILE_ENV
from data_plane.roles import load_roles
from data_plane.state import StateCipher
from data_plane.tpm import parse_pcrs
from gateway import GATEWAY_ENV, gateway_enabled
from gateway.proxy import (
    ENGINE_UID_ENV,
    ProxyError,
    _ip_of,
    _read_table,
    loopback_listeners,
    owner_uids,
)
from gateway.start import ADDRESS_ENV, GatewayStartError, engine_address
from sandbox import bwrap
from state_cli import _messages as state_messages
from state_cli import status as state_status

# Where the tables of the system's TCP sockets are: a test points it at a
# directory of its own.
NET_DIR = Path("/proc/net")
# The ports the inference engines the gateway knows listen on by default
# (Ollama, llama.cpp's server, vLLM).
ENGINE_PORTS = (11434, 8080, 8000)
BYPASS_NOTE = (
    "a process of this host can reach it directly: until engines are confined "
    "by the operating system, only sandboxed code is held to the gateway, by "
    "the network namespace it runs in"
)


# The names are part of the command's output: scripts match on them.
KEY_PROVIDER = "key_provider"
KEY_HARDWARE_BOUND = "key_hardware_bound"
KEYSTORE = "keystore"
PCR_POLICY = "pcr_policy"
AIR_GAP = "air_gap"
SANDBOX_REQUIRES_BWRAP = "sandbox_requires_bwrap"
AGENT_STATE_ENCRYPTION = "agent_state_encryption"
AUDIT_LOG = "audit_log"
AGENT_MANIFESTS = "agent_manifests"
RUNAWAY_TRIPS = "runaway_trips"
ENGINES_BYPASS = "engines_bypass"
ENGINE_UID = "engine_uid"
CONSOLE = "console"
CONSOLE_TRUST = "console_trust"
CONSOLE_TEST_LOGIN = "console_test_login"
CONSOLE_ADMINS = "console_admins"
CONSOLE_CHANGES = "console_changes"
# One check per registered agent, named AGENT_MANIFEST_PREFIX + the agent's name.
AGENT_MANIFEST_PREFIX = "agent_manifest:"

# The NIST SP 800-171 Revision 2 requirements whose assessment a check's result
# can inform, by check name. A check is listed against a requirement only where
# docs/NIST_800_171.md describes the kernel's part, or what it leaves undone,
# for that requirement in the check's subject. A result does not show that a
# requirement is met or not met; the organization's assessment decides. Every
# check has one entry: a tuple of ids, or an empty tuple with its reason in
# NO_RELATED_REQUIREMENT. A list is not exhaustive.
RELATED_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    KEY_PROVIDER: ("3.13.10", "3.13.16"),
    KEY_HARDWARE_BOUND: ("3.13.10",),
    KEYSTORE: ("3.13.10",),
    PCR_POLICY: ("3.13.10",),
    AIR_GAP: ("3.1.3", "3.1.20", "3.13.1", "3.13.6"),
    SANDBOX_REQUIRES_BWRAP: ("3.1.5", "3.13.4"),
    AGENT_STATE_ENCRYPTION: ("3.13.16",),
    AUDIT_LOG: ("3.3.1", "3.3.4", "3.3.8", "3.14.7"),
    AGENT_MANIFESTS: ("3.1.1", "3.4.8", "3.5.1"),
    RUNAWAY_TRIPS: ("3.14.7",),
    ENGINES_BYPASS: ("3.1.1",),
    ENGINE_UID: ("3.1.1",),
    CONSOLE: ("3.1.1", "3.1.5", "3.4.2", "3.4.6", "3.4.7", "3.13.1"),
    CONSOLE_TRUST: ("3.5.2", "3.13.10"),
    CONSOLE_TEST_LOGIN: ("3.1.13", "3.5.2", "3.5.3", "3.5.4", "3.13.8", "3.13.15"),
    CONSOLE_ADMINS: ("3.1.4", "3.5.1"),
    CONSOLE_CHANGES: ("3.4.2", "3.4.3", "3.4.5"),
}

# The reason for a check whose entry above is empty. Empty: every check lists a
# requirement.
NO_RELATED_REQUIREMENT: dict[str, str] = {}


def related_requirements(name: str) -> tuple[str, ...]:
    """The requirement ids RELATED_REQUIREMENTS lists for a check name; the
    per-agent checks share the entry of AGENT_MANIFESTS. A name with no entry
    gives an empty tuple."""
    return RELATED_REQUIREMENTS.get(_table_name(name), ())


def _table_name(name: str) -> str:
    """The key of a check's entry in the requirement tables."""
    return AGENT_MANIFESTS if name.startswith(AGENT_MANIFEST_PREFIX) else name


def _requirement_fields(name: str) -> dict:
    """related_requirements of a check, and when it is empty the reason in
    related_requirements_note."""
    ids = related_requirements(name)
    found: dict = {"related_requirements": list(ids)}
    if not ids:
        found["related_requirements_note"] = NO_RELATED_REQUIREMENT.get(
            _table_name(name), ""
        )
    return found


PASS = "pass"
FAIL = "fail"
UNVERIFIED = "unverified"
# A check about something that is switched off: neither a pass nor a failure.
# It is shown as n/a.
NOT_APPLICABLE = "not applicable"
# The environment a report reads when it is given no running kernel.
SHELL = "shell"

# How each provider holds the key at rest, as the key_provider line says it.
_AT_REST = {
    "file": "plaintext on disk, protected by file modes only",
    "passphrase": "in a keystore under a key derived from an operator passphrase",
    "tpm2": "sealed to a TPM",
}
_PYTHON = re.compile(r"python(\d+(\.\d+)*)?", re.ASCII)
# An interpreter option that takes no further argument: flags, or -X and -W
# with the value attached. Any other argument before -m is refused.
_INTERPRETER_OPTION = re.compile(r"-[bBdEiIOPqRsSuvx]+|-[XW].+", re.ASCII)
_KERNEL_MODULE = "core.kernel"
_KERNEL_SCRIPT = "ns-bos"
# The first bytes of a message that are read to see an encrypted envelope,
# and the most of one that is parsed when they do not show it.
_HEAD_BYTES = 256
_MESSAGE_MAX = 1024 * 1024
# The most a file under keys/ may hold, and the most a master key file or the
# count of failed appends may. A larger file is not handed to code that reads
# it whole.
_KEYS_FILE_MAX = 1024 * 1024
_SMALL_FILE_MAX = 64 * 1024
# The lock a running kernel holds on its data directory: an exclusive
# flock() on this file, taken by _hold_instance_lock in the kernel's main.
_INSTANCE_LOCK = "kernel.lock"
# A TCTI's name as tpm2-tools take it: bare ("device"), or as the library
# that implements it ("libtss2-tcti-device.so.0").
_TCTI_NAME = re.compile(
    r"(?:libtss2-tcti-)?([A-Za-z0-9_-]+?)(?:\.so(?:\.\d+)*)?", re.ASCII
)
# The largest process id Linux gives out (PID_MAX_LIMIT).
_PID_MAX = 2**22
# Directories the kernel and its commands make in keys/: none. Every key
# file is written directly in keys/, so any directory there was put there
# by hand, and what it holds is not read.
_KERNEL_KEY_DIRECTORIES: frozenset[str] = frozenset()
# A name the commands that write a key give a file while they write it:
# hidden, with the writer's process id and a random part, and ending as
# their temporary files end.
_BEING_WRITTEN = re.compile(r"\..*\.(\d+)\.[0-9a-f]+\.(?:tmp|new)", re.ASCII)
# A posture command's exit status when it is refused before any check runs.
REFUSED = 2
# The group the console API's policy gives the console's user, and nothing else.
_CONSOLE_GROUP = "console"
# The account the console process runs under, as the units name it.
_CONSOLE_USER = "nsbos-console"
# The process that holds the console socket for the socket unit: the service
# manager, which is process 1.
_INIT_PID = 1
# The service manager that passes the socket on: root process 1 must be it, by
# the path of its executable.
_SERVICE_MANAGER_PATHS = frozenset({"/usr/lib/systemd/systemd", "/lib/systemd/systemd"})
# An admin's certificate must stay valid this long to count.
_ADMIN_VALID_DAYS = 30
# How long after its deadline a change pending confirm may wait for the kernel
# to revert it before the check says the deadline was missed.
_CONFIRM_GRACE_SECONDS = 120
# The most reasons one check names; the rest are counted.
_REASONS_SHOWN = 5


class NotRead(Exception):
    """Something a check needs could not be read; the text says why. It never
    carries key material."""


@dataclass(frozen=True)
class Check:
    """One line of the report. environment is the environment the result
    rests on ("shell" or "pid N"), or None when it rests on none."""

    name: str
    status: str
    reason: str
    environment: str | None = None

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "reason": self.reason,
            "environment": self.environment,
        }


def measured(name: str, ok: bool, reason: str) -> Check:
    """A result that rests on no environment variable."""
    return Check(name, PASS if ok else FAIL, reason)


def shown(value) -> str:
    """A string as it is when every character is printable; anything else as
    JSON, which escapes control characters, so what a file holds never moves
    the cursor or adds a line to the output."""
    if isinstance(value, str) and value and value.isprintable():
        return value
    return json.dumps(value)


# -- the environment of a running kernel ------------------------------------------------


def _is_kernel(argv: Sequence[str]) -> bool:
    """Whether a command line is a Python interpreter started as the kernel:
    `python [options] -m core.kernel`, or the `ns-bos` script, with no
    argument after it. A command of the kernel (`keys`, `posture`) is not the
    kernel."""
    if len(argv) < 2 or not _PYTHON.fullmatch(os.path.basename(argv[0])):
        return False
    if len(argv) == 2:
        return os.path.basename(argv[1]) == _KERNEL_SCRIPT
    if argv[-2:] != ["-m", _KERNEL_MODULE]:
        return False
    options = iter(argv[1:-2])
    for option in options:
        if option in ("-X", "-W"):
            if next(options, None) is None:
                return False  # the option takes "-m" as its value
        elif not _INTERPRETER_OPTION.fullmatch(option):
            return False
    return True


def _proc_file(directory: int, name: str, pid: int) -> bytes:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory)
    except OSError as exc:
        raise NotRead(
            f"the {name} of process {pid} cannot be read ({exc.strerror})"
        ) from None
    with os.fdopen(fd, "rb") as f:
        return f.read()


def kernel_environment(pid: int, proc: Path = Path("/proc")) -> dict[str, str]:
    """The environment process pid was started with, when it is a Python
    process running the kernel. NotRead when the process cannot be read or is
    anything else. A variable the process set for itself after it started is
    not in it."""
    try:
        directory = os.open(proc / str(pid), os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise NotRead(f"process {pid} cannot be read ({exc.strerror})") from None
    try:
        command = _proc_file(directory, "cmdline", pid)
        raw = _proc_file(directory, "environ", pid)
    finally:
        os.close(directory)
    argv = [os.fsdecode(part) for part in command.split(b"\0")]
    if argv and argv[-1] == "":
        argv.pop()
    if not _is_kernel(argv):
        raise NotRead(f"process {pid} is not a Python process running {_KERNEL_MODULE}")
    found = {}
    for entry in raw.split(b"\0"):
        name, equals, value = entry.partition(b"=")
        if name and equals:
            found.setdefault(os.fsdecode(name), os.fsdecode(value))
    return found


def kernel_cwd(pid: int, proc: Path = Path("/proc")) -> Path:
    """The working directory of process pid. NotRead when it cannot be read."""
    try:
        return Path(os.readlink(proc / str(pid) / "cwd"))
    except OSError as exc:
        raise NotRead(
            f"the working directory of process {pid} cannot be read ({exc.strerror})"
        ) from None


def holds_instance_lock(pid: int, data_dir: Path, proc: Path = Path("/proc")) -> None:
    """Returns when /proc/locks shows process pid holding the exclusive
    flock() on the data directory's kernel.lock, the lock a running kernel
    takes. NotRead otherwise: no process without that lock is taken for the
    kernel of this data directory. A lock another process waits for does not
    count."""
    lock = Path(data_dir) / _INSTANCE_LOCK
    try:
        held = os.lstat(lock)
        table = (proc / "locks").read_text()
    except OSError as exc:
        raise NotRead(
            f"{exc.filename}: {exc.strerror}: that process {pid} holds {lock} "
            "cannot be confirmed"
        ) from None
    if not stat.S_ISREG(held.st_mode):
        raise NotRead(f"{lock} is not a regular file")
    where = f"{os.major(held.st_dev):02x}:{os.minor(held.st_dev):02x}:{held.st_ino}"
    wanted = ["FLOCK", "ADVISORY", "WRITE", str(pid), where]
    # A line is "<n>: FLOCK ADVISORY WRITE <pid> <major>:<minor>:<inode> ...";
    # one for a process that waits has "->" after the number and never matches.
    if any(line.split()[1:6] == wanted for line in table.splitlines()):
        return
    raise NotRead(
        f"process {pid} does not hold the lock on {lock}, so it is not the "
        "kernel running on that data directory"
    )


def process_start(pid: int, proc: Path = Path("/proc")) -> float | None:
    """When process pid started, in seconds since the epoch: the boot time
    in /proc/stat plus the start time in /proc/<pid>/stat, which is in clock
    ticks since boot. None when either cannot be read. The boot time is in
    whole seconds, rounded down, so the result is the true start or up to a
    second before it, never after."""
    try:
        after_name = (proc / str(pid) / "stat").read_text().rpartition(")")[2]
        ticks = int(after_name.split()[19])
        boot = next(
            int(line.split()[1])
            for line in (proc / "stat").read_text().splitlines()
            if line.startswith("btime ")
        )
    except (OSError, ValueError, IndexError, StopIteration):
        return None
    return boot + ticks / os.sysconf("SC_CLK_TCK")


def _lines_before(f, end: int):
    """The non-blank lines of f from its start up to the offset end."""
    f.seek(0)
    read = 0
    for line in f:
        if read >= end:
            return
        read += len(line)
        if line.strip(_WS):
            yield line


def start_of(
    audit_log: Path, mac_key: bytes, since: float, entry_hash: str | None = None
) -> tuple[dict | None, str | None]:
    """The record the kernel wrote when it started, or None and why there is
    none. It is the first key_provider entry of the log dated at or after
    since, the start of its process. With entry_hash, which a kernel keeps
    of the record it wrote itself, it is the entry with that hash and the
    time is not read. A data plane writes one at every start,
    a command's included, so a later one is some command's and is not looked
    at.

    An entry is a record only when it links to the entry before it, its
    hash is its own and its MAC checks under the audit key. When a
    key_provider entry that is not one comes first, no record is taken: a
    copy of an older record put into the log is not passed over to reach a
    later one.

    The shared lock is held only to find the end of the last whole entry;
    the scan reads up to that end with no lock held, so no append waits for
    it. The log is append-only, so the bytes before that end do not change
    under the scan."""

    def refused(why: str) -> tuple[None, str]:
        return None, f"the first start record in the audit log is not taken: {why}"

    prev_hash, older = GENESIS_HASH, False
    f, end, _trailing = audit_reader._snapshot(audit_log)
    with f:
        for line in _lines_before(f, end):
            tail = _TAIL_FIELDS.search(line.rstrip(_WS))
            before = prev_hash
            prev_hash = tail.group(1).decode() if tail else None
            if b'"key_provider"' not in line:
                continue
            entry = _parse_entry(line)
            if entry is None or entry.get("action") != "key_provider":
                continue
            if tail is None:
                return refused("it is from before the log had links")
            if tail.group(2).decode() != before:
                return refused("its link to the entry before it is broken")
            if entry.get("hash") != SovereignDataPlane._entry_hash(entry):
                return refused("its hash is not its own")
            if not isinstance(entry.get("mac"), str):
                return refused("it has no MAC")
            if not entry_mac_checks(mac_key, entry):
                return refused("its MAC does not check")
            try:
                written = datetime.fromisoformat(entry["timestamp"]).timestamp()
            except (TypeError, KeyError, ValueError):
                return refused("it has no timestamp")
            if entry_hash is not None:
                if entry.get("hash") == entry_hash:
                    return entry, None
                continue
            if written >= since:
                return entry, None
            older = True
    if entry_hash is not None:
        return None, "the kernel's own start record is not in the audit log"
    if older:
        return None, "every start record in the audit log is older than the process"
    return None, "the audit log holds no record of a start"


def kernel_data_dir(env: Mapping[str, str], pid: int) -> Path:
    """The data directory a kernel started with env uses. NotRead when its
    environment does not say."""
    base = env.get("NGARI_DATA_DIR")
    if not base:
        home = env.get("HOME")
        if not home:
            raise NotRead(
                f"the environment of process {pid} names no data directory "
                "(neither NGARI_DATA_DIR nor HOME)"
            )
        base = os.path.join(home, ".ngari", "kernel")
    if not os.path.isabs(base):
        raise NotRead(
            f"the data directory of process {pid} is not an absolute path, so "
            "where it is cannot be told"
        )
    return Path(base)


# -- the store --------------------------------------------------------------------------


def _not_plain(path: Path, limit: int | None = None) -> str | None:
    """Why the file at path is not handed to code that opens it by name, or
    None when it is absent or a regular file within limit. A link is not
    followed: it can lead to a FIFO or a device that never ends."""
    try:
        held = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(held.st_mode):
        return f"{path} is not a regular file"
    if limit is not None and held.st_size > limit:
        return f"{path} is over {limit} bytes"
    return None


def _bounded(path: Path, limit: int) -> bytes:
    """The bytes of the regular file at path. NotRead when it is anything
    else or holds more than limit; FileNotFoundError when it is absent."""
    try:
        data = read_record(path, limit)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise NotRead(f"{path} is not read ({exc.strerror})") from None
    if len(data) > limit:
        raise NotRead(f"{path} is over {limit} bytes")
    return data


class Store:
    """The store a report is about, and the environment it is read with. The
    keys are read once, when a check first needs them, and never changed or
    created."""

    def __init__(
        self,
        store: Path,
        env: Mapping[str, str],
        source: str = SHELL,
        sysfs: Path = Path("/sys"),
        kernel_started: float | None = None,
        net: Path | None = None,
        audit_facts: Callable[[], dict] | None = None,
        start_hash: str | None = None,
    ):
        # The hash of the entry a running kernel wrote when it started, for a
        # report made inside that kernel's process.
        self.start_hash = start_hash
        # What a running kernel gives of its own audit log without a pass over
        # it: {"reason", "entries", "checkpoint"}. With none, the check reads
        # the log itself, to a fixed end and with no lock held.
        self.audit_facts = audit_facts
        self.kernel_started = kernel_started
        self.net = Path(net) if net is not None else NET_DIR
        self.store = Path(store)
        self.env = env
        self.source = source
        self.sysfs = Path(sysfs)
        self.data_dir = self.store.parent
        self.audit_log = self.store / "audit" / "sovereign_audit.log"
        self.selected = (env.get(PROVIDER_ENV) or "file").strip().lower()
        self._provider = None
        self._node_key: bytes | None = None
        self._node_key_read = False
        self._keys: WorkingKeys | None = None
        self._problem: str | None = None
        self._blocked: list[str] | None = None
        self._started: dict | None = None
        self.start_problem: str | None = None
        self._start_read = False
        self._console: ConsoleFacts | None = None

    def by_setting(
        self, name: str, ok: bool, reason: str, started: tuple | None = None
    ) -> Check:
        """A result that rests on an environment variable. One that holds is
        a pass only when the environment is a running kernel's; read from the
        shell it is unverified. One that does not hold fails either way.

        started is (field, value): what the record of the kernel's own
        start must hold for a result read from a running kernel to pass.
        With no record taken the result is unverified and says why, and
        with a record that says otherwise it fails."""
        if not ok:
            return Check(name, FAIL, reason, self.source)
        if self.source == SHELL:
            return Check(name, UNVERIFIED, reason, self.source)
        if started is not None:
            record = self.start_record()
            field, value = started
            if record is None:
                return Check(
                    name,
                    UNVERIFIED,
                    f"{reason}; no record of the kernel's start is compared: "
                    f"{self.start_problem}",
                    self.source,
                )
            if record.get(field) != value:
                return Check(
                    name,
                    FAIL,
                    f"{reason}; the kernel's record of its start has "
                    f"{field} {shown(str(record.get(field)))}, not {shown(str(value))}",
                    self.source,
                )
        return Check(name, PASS, reason, self.source)

    def blocked(self) -> str | None:
        """Why no file under keys/ or audit/ is opened, or None. The code
        that reads the keys, the sealed files, the keystore, the passphrase
        file and the audit log opens them by name and reads them whole, so
        each must be a regular file, not a link, and within its limit before
        any is opened."""
        if self._blocked is None:
            keys_dir = self.store / "keys"
            found = [_not_plain(self.audit_log)]
            found.append(
                _not_plain(
                    self.audit_log.with_name(FAILED_APPENDS_FILE), _SMALL_FILE_MAX
                )
            )
            secret = self.env.get(PASSPHRASE_FILE_ENV, "").strip()
            if secret:
                found.append(_not_plain(Path(secret), _SMALL_FILE_MAX))
            if os.path.islink(keys_dir):
                found.append(f"{keys_dir} is a link")
            elif keys_dir.is_dir():
                with os.scandir(keys_dir) as entries:
                    found += [
                        _not_plain(Path(entry.path), _KEYS_FILE_MAX)
                        for entry in sorted(entries, key=lambda e: e.name)
                        if not entry.is_dir(follow_symlinks=False)
                    ]
            self._blocked = [problem for problem in found if problem]
        return "; ".join(self._blocked) or None

    def facts(self) -> dict:
        """What `keys status` reads from disk. NotRead when a file it would
        open is not a plain file."""
        problem = self.blocked()
        if problem:
            raise NotRead(problem)
        return keys_status(self.store, self.env)

    def keys(self) -> WorkingKeys:
        """The working keys, or NotRead naming why not."""
        if self._keys is None and self._problem is None:
            try:
                self._keys = self._load()
            except (NotRead, KeyProviderError) as exc:
                self._problem = str(exc)
            except OSError as exc:
                self._problem = describe_os_error(exc)
            except EOFError:
                self._problem = "no passphrase was given at the prompt"
            except KeyboardInterrupt:
                self._problem = "interrupted before the key was read"
        if self._keys is None:
            raise NotRead(self._problem)
        return self._keys

    def provider(self):
        """The provider that read the keys; None if none was made."""
        return self._provider

    def node_public_key(self) -> bytes | None:
        """The node's public key from the key provider, as the audit commands
        read it, once for the whole report; None when the provider holds no node
        key or does not give it. The key is public: nothing secret is read."""
        if not self._node_key_read:
            self._node_key_read = True
            try:
                provider = self._provider or provider_from_env(
                    self.store / "keys", self.env
                )
                reader = getattr(provider, "node_public_key", None)
                self._node_key = reader() if callable(reader) else None
            except (KeyProviderError, OSError, NotRead):
                self._node_key = None
        return self._node_key

    def _load(self) -> WorkingKeys:
        problem = self.blocked()
        if problem:
            raise NotRead(problem)
        self._provider = provider_from_env(self.store / "keys", self.env)
        if self._provider.name == "file":
            return _file_keys(self._provider.key_file)
        return self._provider.working_keys(may_create=False)

    def start_record(self) -> dict | None:
        """What the kernel recorded when it started: the provider, and
        whether the air gap was on. None when no record is taken, and
        start_problem then says why."""
        if not self._start_read:
            self._start_read = True
            self._started, self.start_problem = self._read_start()
        return self._started

    def _read_start(self) -> tuple[dict | None, str | None]:
        if self.kernel_started is None and self.start_hash is None:
            return None, "when the process started is not read"
        try:
            entry, why = start_of(
                self.audit_log,
                self.keys().audit,
                self.kernel_started or 0.0,
                self.start_hash,
            )
        except NotRead:
            return None, "the audit key is not read"
        except OSError as exc:
            return None, f"the audit log is not read ({exc.strerror})"
        if entry is None:
            return None, why
        details = entry.get("details")
        if not isinstance(details, dict):
            return None, "the first start record in the audit log holds no details"
        return {**details, "provider": entry.get("resource")}, None


def _file_keys(key_file: Path) -> WorkingKeys:
    """What the file provider gives, read without it: the provider sets the
    mode of the keys directory and tightens the key file when it reads, and
    this command changes nothing."""
    keystore = key_file.with_name(KEYSTORE_NAME)
    if keystore.exists():
        raise NotRead(
            f"this store has a keystore at {keystore}; the file provider does "
            "not read it"
        )
    try:
        key = _bounded(key_file, _SMALL_FILE_MAX)
    except FileNotFoundError:
        raise NotRead(f"no key file at {key_file}") from None
    return keys_of_master(key)


def _open_to_others(key_file: Path) -> list[str]:
    """The key file and its directory when group or others have any access,
    which is what the file provider tightens. A mode stricter than 0600 or
    0700 is no problem."""
    problems = []
    for path in (key_file.parent, key_file):
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            problems.append(
                f"{path.name} has mode {oct(mode)}, open to group or others"
            )
    return problems


def _writer_runs(digits: str) -> bool:
    """Whether the process a temporary file's name gives as its writer
    exists. An id that no process can have (zero, or past the largest the
    system gives out) is a writer that is gone: signal 0 to process 0 would
    reach this command's own process group and succeed."""
    try:
        pid = int(digits)
        if not 0 < pid <= _PID_MAX:
            return False
        os.kill(pid, 0)
    except (ProcessLookupError, OverflowError, ValueError):
        return False
    except OSError:
        return True  # another user's process
    return True


@dataclass(frozen=True)
class KeyCopies:
    """Files in keys/ that can give the store's keys outside the policy the
    provider in use applies, as lists of names.

    unsealed: a name that holds "master.key" or "kek.sealed" and is not a
    sealed blob: a plaintext key, or a copy of one. A temporary file is read
    like any other, so a plaintext key a killed write left is one of these.
    unbound: a sealed blob, under any suffix a migration or a rotation keeps
    it by, that records no PCR selection; it unseals whatever the machine
    booted, whatever its name and whether or not a writer runs. writing: a
    temporary file whose writer is running and that holds nothing yet or a
    sealed blob under a PCR selection. left: a temporary file whose writer
    is gone and that is a sealed blob under a PCR selection. directories: a
    directory in keys/ the kernel does not make; a copy of a key may be in
    it, and it is not walked."""

    unsealed: tuple[str, ...] = ()
    unbound: tuple[str, ...] = ()
    writing: tuple[str, ...] = ()
    left: tuple[str, ...] = ()
    directories: tuple[str, ...] = ()


def key_copies(keys_dir: Path) -> KeyCopies:
    unsealed, unbound, writing, left, directories = [], [], [], [], []
    names = sorted(os.listdir(keys_dir)) if keys_dir.is_dir() else []
    for name in names:
        if (keys_dir / name).is_dir():
            if name not in _KERNEL_KEY_DIRECTORIES:
                directories.append(name)
            continue
        if not ("master.key" in name or "kek.sealed" in name):
            continue
        try:
            raw = _bounded(keys_dir / name, _KEYS_FILE_MAX)
        except (NotRead, OSError):
            unsealed.append(name)  # not shown to be sealed
            continue
        try:
            blob = json.loads(raw)
        except (ValueError, RecursionError):
            blob = None
        sealed = (
            isinstance(blob, dict)
            and isinstance(blob.get("pub"), str)
            and isinstance(blob.get("priv"), str)
        )
        try:
            pcrs = parse_pcrs(blob["pcrs"]) if sealed and "pcrs" in blob else None
        except (KeyProviderError, TypeError, AttributeError):
            pcrs = None
        temporary = _BEING_WRITTEN.fullmatch(name)
        running = bool(temporary) and _writer_runs(temporary.group(1))
        if not sealed:
            # Nothing yet, in a file its writer still holds, is no key.
            (writing if running and not raw else unsealed).append(name)
        elif not pcrs:
            unbound.append(name)
        elif running:
            writing.append(name)
        elif temporary:
            left.append(name)
    return KeyCopies(
        tuple(unsealed),
        tuple(unbound),
        tuple(writing),
        tuple(left),
        tuple(directories),
    )


_LISTED_ALIKE = (
    "; a chip, a firmware TPM and a hypervisor's virtual TPM are listed alike, "
    "and which this is was not read"
)


def _tcti_kind(tcti: str) -> str:
    """The name of a TCTI as tpm2-tools take it, without its library form."""
    name = tcti.partition(":")[0]
    known = _TCTI_NAME.fullmatch(name)
    return known.group(1) if known else name


def tpm_device(tcti: str, sysfs: Path) -> tuple[str, str]:
    """What can be said of the TPM a TCTI names, as a status and a reason.
    It is never a pass: nothing read here tells a chip from a virtual TPM;
    the manufacturer read at the unseal is what the check adds.

    Fail for a TCTI that is not `device`, and for a device that is no
    character device, that /sys/class/tpm (or /sys/class/tpmrm) does not
    list, or that is under /sys/devices/virtual (a vtpm proxy). Unverified
    for `tabrmd`, where the resource manager hides what is behind it, and
    for a listed device: a discrete chip, a firmware TPM and the virtual TPM
    of a hypervisor are all listed as platform devices."""
    name, _, conf = tcti.partition(":")
    known = _TCTI_NAME.fullmatch(name)
    kind = known.group(1) if known else name
    if kind == "tabrmd":
        return UNVERIFIED, (
            "the TPM is reached through tabrmd, a resource manager that hides "
            "whether a hardware device is behind it"
        )
    if kind != "device":
        return FAIL, (
            f"no: the TPM is reached through {shown(kind)}, which is not a "
            "hardware device"
        )
    path = conf.split(",")[0]
    if not os.path.isabs(path):
        return FAIL, "no: the device TCTI names no absolute device path"
    try:
        held = os.lstat(path)
    except OSError as exc:
        return FAIL, f"no: {shown(path)} is not read ({exc.strerror})"
    if stat.S_ISLNK(held.st_mode):
        return FAIL, f"no: {shown(path)} is a link, not a device node"
    if not stat.S_ISCHR(held.st_mode):
        return FAIL, f"no: {shown(path)} is not a character device"
    number = f"{os.major(held.st_rdev)}:{os.minor(held.st_rdev)}"
    listed = None
    for group in ("tpm", "tpmrm"):
        folder = sysfs / "class" / group
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir()):
            try:
                if (entry / "dev").read_text().strip() == number:
                    listed = entry
            except OSError:
                continue
    if listed is None:
        return FAIL, (
            f"no: {shown(path)} is not a TPM device listed under "
            f"{sysfs / 'class' / 'tpm'}"
        )
    virtual = os.path.realpath(sysfs / "devices" / "virtual")
    if os.path.commonpath([os.path.realpath(listed), virtual]) == virtual:
        return FAIL, f"no: {shown(path)} is a virtual device ({listed.name})"
    return UNVERIFIED, (
        f"sealed to the TPM device {shown(path)} ({listed.name}){_LISTED_ALIKE}"
    )


# Manufacturer IDs by what they show of the TPM that reports them. Source:
# TCG TPM Vendor ID Registry, Family 1.2 and 2.0, version 1.08 (2026-07-20),
# https://trustedcomputinggroup.org/resource/vendor-id-registry/ . The IDs are
# chosen by the implementer and are not authenticated. Section 4.1 (Table 2)
# lists product implementations, and says production virtual or software TPMs
# use those values too, so a Table 2 ID alone does not show a chip.
#
# Table 2 IDs whose implementations include software or virtual TPMs, or a
# firmware TPM built on a reference implementation. IBM is the
# ID of the IBM software TPM and of libtpms; MSFT of the TCG reference
# implementation (also Hyper-V's and the firmware TPMs built on it); GOOG of
# Google's virtual TPM; ARM of Arm's firmware TPM.
_MAKER_UNDECIDED = frozenset({"IBM", "MSFT", "GOOG", "ARM"})
# Table 3 (section 4.2, simulator and testing implementations): SIM0 to SIM7
# and TST0 to TST7. The registry says these show the TPM's nature to software.
_MAKER_SIMULATOR = frozenset({f"{p}{n}" for p in ("SIM", "TST") for n in range(8)})
# Table 2 IDs with no software or virtual TPM known to use them: AMD, Ant
# Group, Atmel, Broadcom, Cisco, Flyslice, Fuzhou Rockchip, HPI, HPE, Huawei,
# Infineon, Intel, Lenovo, National Semiconductor, Nationz, NSING, Nuvoton,
# Qualcomm, Samsung, SecEdge, Sinosun, SMSC, STMicroelectronics, Texas
# Instruments, Winbond, Wisekey. The ID is a name the TPM gives itself.
_MAKER_PRODUCT = frozenset(
    {
        "AMD", "ANT", "ATML", "BRCM", "CSCO", "FLYS", "ROCC", "HPI", "HPE",
        "HISI", "IFX", "INTC", "LEN", "NSM", "NTZ", "NSG", "NTC", "QCOM",
        "SMSN", "SECE", "SNS", "SMSC", "STM", "TXN", "WEC", "SEAL",
    }
)  # fmt: skip
# The vendor string the IBM software TPM and libtpms report with the ID IBM.
_SOFTWARE_VENDOR = "SW TPM"


def maker_class(maker: dict | None) -> str:
    """How a TPM's reported manufacturer is classed: "unread", "simulator"
    (a Table 3 ID), "software" (the vendor string of the software TPM, with
    any ID), "undecided" (an ID that software and virtual TPMs use too),
    "product" (a Table 2 ID not in that set) or "unlisted"."""
    if not maker:
        return "unread"
    ident = maker["id"]
    if ident in _MAKER_SIMULATOR:
        return "simulator"
    if " ".join(maker.get("vendor", "").upper().split()) == _SOFTWARE_VENDOR:
        return "software"
    if ident in _MAKER_UNDECIDED:
        return "undecided"
    if ident in _MAKER_PRODUCT:
        return "product"
    return "unlisted"


def maker_status(maker: dict | None) -> tuple[str, str]:
    """What a TPM's reported manufacturer shows, as a status and a reason.
    Never a pass: the manufacturer is what the TPM says of itself and nothing
    authenticates it. Fail for a simulator ID and for the vendor string of
    the software TPM. Unverified for anything else, a product ID included."""
    kind = maker_class(maker)
    if kind == "unread":
        return UNVERIFIED, "the TPM's manufacturer was not read"
    ident = maker["id"]
    vendor = maker.get("vendor", "")
    named = f"manufacturer {shown(ident)}"
    if kind == "simulator":
        return FAIL, f"no: the TPM reports {named}, a simulator or test ID"
    if kind == "software":
        return FAIL, (
            f"no: the TPM reports {named} and vendor string {shown(vendor)}, "
            "the software TPM"
        )
    if kind == "undecided":
        return UNVERIFIED, (
            f"the TPM reports {named}, an ID that software and virtual TPMs "
            "use as well as chips"
        )
    if kind == "product":
        return UNVERIFIED, (
            "the key is sealed by a TPM reached through a platform device that "
            f"reports maker {shown(ident)} (vendor {shown(vendor)}); the maker "
            "is self-reported and not authenticated, so this is not a proof "
            "that the key is bound to hardware"
        )
    return UNVERIFIED, f"the TPM reports {named}, which is not in the registry read"


def _irregular(path: Path) -> bool:
    """Whether something other than a regular file is at path. Such a thing
    is never opened: a FIFO would be waited on."""
    return os.path.lexists(path) and not path.is_file()


def registered_agents(data_dir: Path, holder: Store) -> list[str]:
    """The names of the agents in the registry the kernel keeps under
    agents/registry, sorted. An encrypted registry is opened with the state
    key. NotRead when it cannot be read; nothing is written, and a damaged
    file is not set aside."""
    path = Path(data_dir) / "agents" / "registry" / "registry.json"
    try:
        if _irregular(path):
            raise NotRead(f"{path} is not a regular file")
        raw = path.read_bytes()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise NotRead(describe_os_error(exc)) from None
    try:
        if _sealed_key_id(raw) is not None:
            keys = holder.keys()
            cipher = StateCipher.of(keys.state, keys.state_id, keys.state_older)
            raw = _open_state(path, cipher)[0]
        registry = json.loads(raw)
        names = {entry["config"]["name"] for entry in registry.values()}
        if not all(isinstance(name, str) for name in names):
            raise TypeError
    except NotRead as exc:
        raise NotRead(f"the agent registry is encrypted and the key is not read: {exc}")
    except StateKeyError as exc:
        raise NotRead(str(exc)) from None
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise NotRead(
            f"the agent registry cannot be read ({type(exc).__name__})"
        ) from None
    return sorted(names)


def manifest_line(facts: dict) -> str:
    """The line that says whose sponsorship a manifest that checks holds, until
    when, and which models and limits it names, from the facts of one check."""
    named = model_lines(
        facts["version"], facts["permissions"].get(MODELS), facts["limits"]
    )
    return (
        f"sponsored by {facts['sponsor_name']} ({facts['sponsor']}) "
        f"until {facts['not_after']}; {'; '.join(named)}"
    )


def manifest_check(store: Path, agent: str) -> tuple[dict | None, str]:
    """The facts of the agent's manifest when it checks now, else None, and
    a line saying why. For one that checks the line also names its models
    and limits."""
    try:
        facts = check_agent(store, agent)
    except ManifestError as exc:
        return None, f"{exc.reason}: {exc}"
    return facts, manifest_line(facts)


def manifest_status(store: Path, agent: str) -> tuple[bool, str]:
    """Whether the agent's manifest checks now, and a line saying why."""
    facts, reason = manifest_check(store, agent)
    return facts is not None, reason


# -- the checks ------------------------------------------------------------------------


def _why_not_ok(described: dict) -> str:
    """What a provider's own description shows that is wrong."""
    problems = []
    if described.get("plaintext_key_present"):
        problems.append("a plaintext master.key is also present")
    for field in ("sealed_file_mode", "keystore_file_mode", "salt_file_mode"):
        if field in described and described[field] != "0o600":
            problems.append(
                f"{field.replace('_', ' ')} is {described[field]}, not 0o600"
            )
    if described.get("kek_change_pending"):
        problems.append("a change of the key-encryption key is pending")
    return "; ".join(problems) or "run `keys status` to see what is on disk"


_NOT_SEALED = "files in keys/ named as a key are not sealed blobs"
_NOT_WALKED = (
    "directories are in keys/; what they hold is not read and may be a copy "
    "of a key: move them out of keys/"
)
_BEING_CHANGED = (
    "temporary files of a key change that is running are in keys/: run the "
    "report again when the change is done"
)
_LEFT_BEHIND = (
    "sealed temporary files of a key change that is not running are in keys/; "
    "they are under a PCR policy and are not the key in use: remove them"
)
_UNBOUND = (
    "sealed files in keys/ record no PCR policy; seal the key in use under one, "
    "and take a kept copy that is not needed off the machine"
)


def _promise_not_kept(described: dict) -> str:
    return (
        "the tpm2 provider does not hold the key as it promises: "
        f"{_why_not_ok(described)}"
    )


def _held(holder: Store) -> list[str]:
    """What is wrong with how the provider that read the keys holds them;
    empty when it holds them as it promises."""
    provider = holder.provider()
    if provider.name == "file":
        return _open_to_others(provider.key_file)
    described = provider.describe()
    return [] if described.get("ok") else [_why_not_ok(described)]


def check_key_provider(holder: Store) -> Check:
    try:
        holder.keys()
    except NotRead as exc:
        return holder.by_setting(
            KEY_PROVIDER, False, f"{holder.selected}: key not read: {exc}"
        )
    problems = _held(holder)
    if problems:
        return holder.by_setting(
            KEY_PROVIDER,
            False,
            f"{holder.selected} provider does not hold the key as it promises: "
            f"{'; '.join(problems)}",
        )
    at_rest = _AT_REST.get(holder.selected, "held as the provider describes")
    return holder.by_setting(
        KEY_PROVIDER,
        True,
        f"{holder.selected} provider, key read; {at_rest}",
        started=("provider", holder.selected),
    )


def check_key_hardware_bound(holder: Store) -> Check:
    """Whether the key is bound to hardware. It never passes: nothing read
    proves it. It fails where the key is shown not to be so: another provider,
    a TCTI that is no listed device, a simulator ID or the software TPM's
    vendor string as the TPM's maker. Otherwise it is unverified and names the
    maker the TPM reported in the unseal's session, which is self-reported
    and not authenticated."""

    def result(status: str, reason: str) -> Check:
        return Check(KEY_HARDWARE_BOUND, status, reason, holder.source)

    try:
        holder.keys()
    except NotRead as exc:
        return result(FAIL, f"not shown: the key is not read: {exc}")
    if holder.selected != "tpm2":
        return result(
            FAIL,
            f"no: the {holder.selected} provider keeps the key "
            f"{_AT_REST.get(holder.selected, 'outside any hardware')}",
        )
    described = holder.provider().describe()
    if not described.get("ok"):
        return result(FAIL, _promise_not_kept(described))
    copies = key_copies(holder.store / "keys")
    if copies.unsealed:
        return result(FAIL, "no: " + _count(copies.unsealed, _NOT_SEALED))
    if copies.directories:
        return result(FAIL, "not shown: " + _count(copies.directories, _NOT_WALKED))
    status, reason = tpm_device(str(described.get("tcti", "")), holder.sysfs)
    if status == FAIL:
        return result(FAIL, reason)
    if copies.writing:
        return result(UNVERIFIED, _count(copies.writing, _BEING_CHANGED))
    if _tcti_kind(str(described.get("tcti", ""))) != "device":
        return result(UNVERIFIED, reason)
    maker = getattr(holder.provider(), "tpm_maker", None)
    made, why = maker_status(maker)
    if made == FAIL:
        return result(FAIL, why)
    if maker_class(maker) == "product":
        return result(UNVERIFIED, why)
    return result(UNVERIFIED, f"{reason}; {why}")


def check_keystore(holder: Store) -> Check:
    """The keystore the selected provider opened, when it is the one the
    audit log vouches for: the kernel refuses to start on any other, such as
    an older copy put back."""

    def result(ok: bool, reason: str) -> Check:
        return holder.by_setting(KEYSTORE, ok, reason)

    try:
        held = holder.facts()["keystore"]
    except NotRead as exc:
        return result(False, f"not read: {exc}")
    if not held["present"]:
        return result(
            False,
            "no keystore: the records, state and audit keys derive from one master key",
        )
    contents = held["contents"]
    if contents is None:
        return result(False, "a keystore file is present and cannot be read")
    purposes = ", ".join(sorted({key["purpose"] for key in contents["keys"]}))
    says = (
        f"keystore serial {contents['serial']} holds {len(contents['keys'])} keys "
        f"({purposes})"
    )
    try:
        keys = holder.keys()
    except NotRead:
        return result(
            False,
            f"not opened: the file says {says}, and that is not proven while the "
            "key is not read",
        )
    digest = getattr(holder.provider(), "keystore_sha256", None)
    if digest is None:
        return result(
            False, f"not opened: the {holder.selected} provider read no keystore"
        )
    problem, _ = keystore_record_problem(holder.audit_log, keys.audit, digest)
    if problem:
        return result(
            False,
            f"{says}, opened by the {holder.selected} provider, and the audit log "
            f"does not vouch for this file: {problem}; the kernel refuses to "
            "start on it",
        )
    return result(
        True,
        f"{says}, opened by the {holder.selected} provider and vouched for by the "
        "audit log",
    )


def check_pcr_policy(holder: Store) -> Check:
    """A PCR policy guards the keys only when the tpm2 provider is the one in
    use, it holds the key as it promises, every sealed blob in keys/ records
    a PCR selection, and no unsealed master key lies beside them. A sealed
    master key a migration kept gives the keystore's keys too."""

    def result(ok: bool, reason: str) -> Check:
        return holder.by_setting(PCR_POLICY, ok, reason)

    if holder.selected != "tpm2":
        return result(
            False,
            f"the {holder.selected} provider is in use: no key is unsealed under "
            "a PCR policy",
        )
    try:
        holder.keys()
    except NotRead as exc:
        return result(False, f"not shown: the key is not read: {exc}")
    copies = key_copies(holder.store / "keys")
    if copies.unsealed:
        return result(False, _count(copies.unsealed, _NOT_SEALED))
    if copies.directories:
        return result(False, _count(copies.directories, _NOT_WALKED))
    described = holder.provider().describe()
    if not described.get("ok"):
        return result(False, _promise_not_kept(described))
    if copies.unbound:
        return result(False, _count(copies.unbound, _UNBOUND))
    for found, why in ((copies.writing, _BEING_CHANGED), (copies.left, _LEFT_BEHIND)):
        if found:
            return Check(PCR_POLICY, UNVERIFIED, _count(found, why), holder.source)
    what = (
        "the key-encryption key" if "keystore_file" in described else "the master key"
    )
    return result(
        True, f"{what} is sealed under a policy on {shown(described.get('pcrs'))}"
    )


def check_air_gap(holder: Store) -> Check:
    on = air_gap_enabled(holder.env)
    raw = holder.env.get(AIR_GAP_ENV)
    if on:
        source = f"{AIR_GAP_ENV}={raw!r}" if raw is not None else f"{AIR_GAP_ENV} unset"
        return holder.by_setting(
            AIR_GAP, True, f"on ({source})", started=("air_gap", True)
        )
    return holder.by_setting(
        AIR_GAP,
        False,
        f"off ({AIR_GAP_ENV}={raw!r}): docs/AIR_GAP.md lists what the kernel then allows",
    )


def check_sandbox(holder: Store) -> Check:
    """The rule BwrapSandbox applies when it is not told one: the setting, or
    the air gap."""
    by_setting = holder.env.get(bwrap.REQUIRE_BWRAP_ENV) == "1"
    required = by_setting or air_gap_enabled(holder.env)
    found = bwrap._BWRAP_PATH
    present = (
        f"bubblewrap found at {found} on this command's path"
        if found
        else "bubblewrap not found on this command's path"
    )
    if required:
        why = bwrap.REQUIRE_BWRAP_ENV + "=1" if by_setting else "the air gap is on"
        outcome = "" if found else ", so agent code is refused"
        return holder.by_setting(
            SANDBOX_REQUIRES_BWRAP,
            True,
            f"required ({why}); {present}{outcome}",
            started=None if by_setting else ("air_gap", True),
        )
    return holder.by_setting(
        SANDBOX_REQUIRES_BWRAP,
        False,
        f"not required; {present}; without it agent code runs in a plain "
        "subprocess with no namespaces",
    )


def _is_envelope(path: Path) -> bool:
    """Whether a message file begins as an encrypted envelope. Its first bytes
    are read; a file they do not settle is parsed, up to _MESSAGE_MAX bytes.
    A link, a FIFO or a file that cannot be read is not one."""
    try:
        if _ENVELOPE_HEAD.match(read_record(path, _HEAD_BYTES)):
            return True
        return _sealed_key_id(read_record(path, _MESSAGE_MAX)) is not None
    except OSError:
        return False


def _count(found: Sequence[str], what: str) -> str:
    return f"{len(found)} {what} ({shown(found[0])}{', ...' if len(found) > 1 else ''})"


def _irregular_state(agents: Path) -> list[str]:
    """The state files and message names under agents/ that are not regular
    files."""
    found = [
        path.relative_to(agents).as_posix()
        for path in (
            agents / "registry" / "registry.json",
            agents / "tasks" / "tasks.json",
        )
        if _irregular(path)
    ]
    comm = agents / "comm"
    if comm.is_dir():
        with os.scandir(comm) as entries:
            found += sorted(
                f"comm/{entry.name}"
                for entry in entries
                if _is_message_name(entry.name) and _irregular(Path(entry.path))
            )
    return found


def check_state_encryption(holder: Store) -> Check:
    irregular = _irregular_state(holder.data_dir / "agents")
    if irregular:
        return measured(
            AGENT_STATE_ENCRYPTION,
            False,
            "not read: " + _count(irregular, "agent state files are not regular files"),
        )
    facts = state_status(holder.data_dir, holder.env)
    plaintext = (
        (facts["registry"] == "plaintext")
        + (facts["tasks"] == "plaintext")
        + facts["messages"]["plaintext"]
    )
    encrypted = (
        (facts["registry"] == "encrypted")
        + (facts["tasks"] == "encrypted")
        + facts["messages"]["encrypted"]
    )
    if not (facts["setting"] or facts["encrypted"]):
        return holder.by_setting(
            AGENT_STATE_ENCRYPTION,
            False,
            "off: the setting is off and no agent state file is encrypted",
        )
    problems = []
    if plaintext:
        problems.append(
            f"{plaintext} agent state files are plaintext ({encrypted} encrypted); "
            "`state encrypt` converts them"
        )
    misnamed = [
        path.name
        for path in state_messages(holder.data_dir / "agents" / "comm", True)
        if not _is_envelope(path)
    ]
    if misnamed:
        problems.append(
            _count(misnamed, "messages named as encrypted are not encrypted envelopes")
        )
    if facts["set_aside"]:
        problems.append(
            _count(facts["set_aside"], "set-aside files may hold plaintext state")
        )
    if facts["temp_files"]:
        problems.append(
            _count(facts["temp_files"], "temporary files may hold plaintext state")
        )
    if problems:
        return measured(AGENT_STATE_ENCRYPTION, False, "on, but " + "; ".join(problems))
    reason = f"on: {encrypted} agent state files, none plaintext"
    if facts["encrypted"]:
        # The kernel keeps encrypting a store that holds encrypted state,
        # whatever the setting.
        return measured(AGENT_STATE_ENCRYPTION, True, reason)
    return holder.by_setting(AGENT_STATE_ENCRYPTION, True, reason)


def _has_entries(log: Path) -> bool:
    """Whether the log holds a line that is not blank. It is opened so that
    a link is not followed and a FIFO is not waited on, and read only when
    what was opened is a regular file."""
    try:
        fd = os.open(log, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(log))
        return any(line.strip() for line in f)


def _holdings(holder: Store) -> list[str]:
    """What the store holds that a store nobody has used does not."""
    found = []
    facts = holder.facts()
    kek = facts["keystore"]["sealed_kek"]["present"]
    if facts["master_key"]["present"] or facts["sealed_key"]["present"] or kek:
        found.append("a key")
    if facts["keystore"]["present"]:
        found.append("a keystore")
    if facts["encrypted_files"]:
        found.append("encrypted records")
    registry = holder.data_dir / "agents" / "registry" / "registry.json"
    if registry.exists() or filed_agents(holder.store):
        found.append("agents")
    return found


# A newest checkpoint older than this many checkpoint intervals, with entries
# written since, fails the audit log check.
CHECKPOINT_LATE_FACTOR = 3


def _setting(env: Mapping[str, str], name: str, default: int) -> int:
    try:
        return int(env.get(name, default))
    except ValueError:
        return default


def late_checkpoint(
    minutes: int, newest: str, after: int, now: datetime | None = None
) -> str | None:
    """A sentence when the checkpoint entry made at `newest` is older than
    CHECKPOINT_LATE_FACTOR intervals of `minutes` and `after` entries follow
    it, else None."""
    if after <= 0:
        return None
    try:
        made = datetime.fromisoformat(newest)
    except (TypeError, ValueError):
        return "the newest checkpoint entry has no readable time"
    age = ((now or datetime.now(timezone.utc)) - made).total_seconds()
    if age <= CHECKPOINT_LATE_FACTOR * 60 * minutes:
        return None
    return (
        f"the newest checkpoint is {int(age // 60)} minutes old, over "
        f"{CHECKPOINT_LATE_FACTOR} intervals of {minutes}, and {after} entries "
        "follow it"
    )


def _checkpoint_time(at) -> str | None:
    """A checkpoint's time, as ISO 8601 with its zone, or None."""
    try:
        return (
            datetime.strptime(at, checkpoint.TIME_FORMAT)
            .replace(tzinfo=timezone.utc)
            .isoformat()
        )
    except (TypeError, ValueError):
        return None


def _audit_pass(holder: Store, mac_key) -> dict:
    """What the audit log check needs: the first problem or None, the entries,
    whether the node signs checkpoints, its newest checkpoint as {at, entries}
    or None, and whether that checkpoint's signature was checked. A running
    kernel gives them from its own incremental check and its own signed
    checkpoints; otherwise the log is read to the end it has when the read
    starts, with no lock held, and the newest checkpoint is the newest file
    beside the log, whose signature a command without the node key cannot
    check."""
    if holder.audit_facts is not None:
        return holder.audit_facts()
    reason, _first, _last, count = audit_reader.verify(holder.audit_log, mac_key)
    files, _more = checkpoint.verified(holder.audit_log)
    # A node signs checkpoints when its provider is the TPM's, when files are
    # kept beside the log, or when the log holds a checkpoint entry: deleting
    # every file does not make it one that signs none.
    signs = (
        holder.selected == "tpm2"
        or bool(files)
        or audit_reader.has_checkpoint_entry(holder.audit_log)
    )
    found, key_error = {}, False
    if signs:
        pem = holder.node_public_key()
        if pem is None:
            key_error = True
        else:
            found = checkpoint.judge(
                holder.audit_log,
                pem,
                count,
                reason,
                lambda numbers: audit_reader.entry_hashes_at(holder.audit_log, numbers),
            )
    chosen = found.get("checkpoint")
    return {
        "reason": reason,
        "entries": count,
        "signs": signs,
        "checkpoint": chosen,
        "recorded": (
            audit_reader.recorded_interval(holder.audit_log, chosen, mac_key)
            if chosen is not None and not reason
            else None
        ),
        "set_aside": audit_reader.set_aside_note(
            audit_reader.last_set_aside(holder.audit_log)[1] if not reason else None
        ),
        "signature_checked": True,
        "ahead": found.get("ahead", 0),
        "shorter": found.get("shorter", False),
        "tail_ok": found.get("tail_ok"),
        "more": found.get("more", False),
        "key_error": key_error,
    }


# A checkpoint signed this far ahead of the clock is a failure; less is a clock
# that ran fast and was corrected, which passes when real time catches up.
AHEAD_FAIL_SECONDS = 3600


def _checkpoint_rule(holder: Store, facts: dict, ok_text: str) -> Check:
    """The result when the chain holds: the age of the newest checkpoint
    against the interval the kernel runs with. A node that signs no checkpoint
    is not asked for one; one that signs and has none, or whose newest
    signature was not checked, is not a pass. The interval is the kernel's own
    setting, so from a shell the rule is unverified; checkpoints by time turned
    off are unverified too, and with checkpoints by count off as well they
    fail."""
    if not facts["signs"]:
        return measured(AUDIT_LOG, True, ok_text)
    if facts["key_error"]:
        return Check(
            AUDIT_LOG,
            UNVERIFIED,
            f"{ok_text}; the node's key could not be read, so no checkpoint was "
            "checked",
            holder.source,
        )
    if facts["shorter"]:
        if not facts["signature_checked"]:
            return Check(
                AUDIT_LOG,
                UNVERIFIED,
                f"{ok_text}; a checkpoint file counts more entries than the log has "
                "(possibly cut or restored), and its signature is not checked "
                "without the node's key",
                holder.source,
            )
        return measured(
            AUDIT_LOG,
            False,
            "the log is shorter than a signed checkpoint says: it was cut, "
            "replaced or restored from an older copy",
        )
    if facts["ahead"]:
        minutes = round(facts["ahead"] / 60)
        if not facts["signature_checked"] or facts["ahead"] < AHEAD_FAIL_SECONDS:
            return Check(
                AUDIT_LOG,
                UNVERIFIED,
                f"{ok_text}; a checkpoint is signed up to {minutes} minutes ahead "
                "of the clock: a clock that ran fast and was corrected, until "
                "real time passes it",
                holder.source,
            )
        return measured(
            AUDIT_LOG,
            False,
            f"a checkpoint is signed up to {minutes} minutes ahead of the clock: "
            "the clock was set back or the node signed a time that has not come",
        )
    newest = facts["checkpoint"]
    if newest is None:
        return Check(
            AUDIT_LOG,
            UNVERIFIED,
            f"{ok_text}; the node signs checkpoints and none is found"
            + (
                f" among the {checkpoint.VERIFY_LIMIT} with the most entries"
                if facts["more"]
                else ""
            ),
            holder.source,
        )
    if facts["tail_ok"] is False:
        return measured(
            AUDIT_LOG,
            False,
            f"the newest checkpoint's tail is not the hash of entry "
            f"{newest['entries']}: the log is not the one it was made for (cut, "
            "replaced or restored)",
        )
    recorded = facts.get("recorded")
    minutes = _setting(holder.env, CHECKPOINT_MINUTES_ENV, DEFAULT_CHECKPOINT_MINUTES)
    count = _setting(holder.env, CHECKPOINT_ENTRIES_ENV, DEFAULT_CHECKPOINT_ENTRIES)
    if recorded is not None:
        if holder.source == SHELL:
            # The kernel's own settings when it made the checkpoint, read from
            # its keyed entry.
            minutes, count = recorded
        elif minutes > 0:
            # A running kernel allows the longer of the interval recorded and
            # the one it runs with now, so a longer interval set since does not
            # fail a checkpoint made under the shorter.
            minutes = max(minutes, recorded[0])
    if minutes <= 0:
        if count <= 0:
            return measured(
                AUDIT_LOG,
                False,
                f"{ok_text}, but checkpoints by time and by count are both turned "
                "off: nothing anchors the entries written from now on",
            )
        return Check(
            AUDIT_LOG,
            UNVERIFIED,
            f"{ok_text}; checkpoints by time are off, so the age of the newest "
            "is not asked",
            holder.source,
        )
    counted, entries = newest.get("entries"), facts["entries"]
    after = (entries - counted - 1) if isinstance(counted, int) and entries else 1
    late = late_checkpoint(minutes, _checkpoint_time(newest.get("at")), after)
    if late:
        # The interval is the kernel's setting: from a shell the result rests
        # on this shell's environment and is not a failure of the kernel's.
        if recorded is not None:
            return measured(AUDIT_LOG, False, f"the chain holds, but {late}")
        status = UNVERIFIED if holder.source == SHELL else FAIL
        return Check(AUDIT_LOG, status, f"the chain holds, but {late}", holder.source)
    if not facts["signature_checked"]:
        return Check(
            AUDIT_LOG,
            UNVERIFIED,
            f"{ok_text}; the newest checkpoint file is in time, and its signature "
            "and its tail are not checked without the node's key",
            holder.source,
        )
    if facts["tail_ok"] is None:
        return Check(
            AUDIT_LOG,
            UNVERIFIED,
            f"{ok_text}; the newest checkpoint is in time, and the entry its tail "
            "names could not be read to compare",
            holder.source,
        )
    if recorded is not None and holder.source == SHELL:
        return measured(
            AUDIT_LOG,
            True,
            f"{ok_text}; the newest checkpoint is in time by the interval of "
            f"{minutes:g} minutes the kernel recorded in its entry",
        )
    if holder.source == SHELL:
        # The signatures, the tails and the log's length are checked with the
        # node's public key; only the interval is this shell's setting.
        return Check(
            AUDIT_LOG,
            PASS,
            f"{ok_text}; the newest checkpoint is in time by this shell's interval "
            f"of {minutes:g} minutes; the kernel's interval was not read",
            holder.source,
        )
    return holder.by_setting(
        AUDIT_LOG, True, f"{ok_text}; the newest checkpoint is in time"
    )


def check_audit_log(holder: Store) -> Check:
    log = holder.audit_log
    problem = holder.blocked()
    if problem:
        return measured(AUDIT_LOG, False, f"not verified: {problem}")
    try:
        if not _has_entries(log):
            held = _holdings(holder)
            if held:
                return measured(
                    AUDIT_LOG,
                    False,
                    f"the audit log is {'empty' if log.exists() else 'absent'} and "
                    f"the store holds {', '.join(held)}: what made them is not on "
                    "record",
                )
            return measured(
                AUDIT_LOG,
                True,
                "no entries yet: the store holds no key, no keystore and no agent",
            )
    except OSError as exc:
        return measured(AUDIT_LOG, False, f"not verified: {describe_os_error(exc)}")
    try:
        mac_key = holder.keys().audit
    except NotRead as exc:
        return measured(
            AUDIT_LOG, False, f"not verified: the audit key is not read: {exc}"
        )
    try:
        facts = _audit_pass(holder, mac_key)
        if facts["reason"]:
            return measured(AUDIT_LOG, False, f"fails its check: {facts['reason']}")
        lost = audit_failures(log)
    except OSError as exc:
        return measured(AUDIT_LOG, False, f"not verified: {describe_os_error(exc)}")
    if lost["count"]:
        return measured(
            AUDIT_LOG,
            False,
            f"the chain holds, and {lost['count']} entries could not be written "
            "and are not in it",
        )
    ok_text = f"{facts['entries']} entries verified: hashes, chain and MACs"
    aside = facts.get("set_aside")
    if aside:
        ok_text += (
            f"; checkpoint files were set aside at {aside['at']} by {aside['actor']} "
            f"({aside['count']} files)"
        )
    return _checkpoint_rule(holder, facts, ok_text)


def check_agent_manifests(holder: Store) -> list[Check]:
    try:
        names = registered_agents(holder.data_dir, holder)
    except NotRead as exc:
        return [
            measured(
                AGENT_MANIFESTS, False, f"the registered agents are not read: {exc}"
            )
        ]
    if not names:
        return [measured(AGENT_MANIFESTS, True, "no agent is registered")]
    checks = []
    for name in names:
        ok, reason = manifest_status(holder.store, name)
        checks.append(measured(AGENT_MANIFEST_PREFIX + name, ok, reason))
    return checks


# The trips of one agent the check keeps, newest last: older ones are not
# compared, so a log of any length is read in bounded memory per agent.
TRIPS_KEPT = 1000


def _logged_trips(audit_log: Path) -> dict:
    """For each agent the log's runaway_tripped entries name (None for one
    that names none as text), its last TRIPS_KEPT trip ids, each with
    whether a runaway_released entry of that agent names it."""
    kept: dict = {}
    for entry in log_entries(audit_log, (TRIPPED, RELEASED)):
        details = entry.get("details")
        details = details if isinstance(details, dict) else {}
        trip, agent = details.get("trip"), details.get("agent")
        if not isinstance(trip, str):
            continue
        agent = agent if isinstance(agent, str) else None
        trips = kept.setdefault(agent, OrderedDict())
        if entry["action"] == RELEASED:
            if trip in trips:
                trips[trip] = True
            continue
        trips.pop(trip, None)
        trips[trip] = False
        if len(trips) > TRIPS_KEPT:
            trips.popitem(last=False)
    return kept


def _released_on_disk(store: Path, trip: str, agent) -> bool:
    """Whether paused/released/<trip>.json reads as the release of that trip
    of that agent, with an outcome: an empty or forged file, or the record
    of another trip or agent, is no release."""
    if not TRIP_ID.fullmatch(trip) or not isinstance(agent, str):
        return False
    try:
        record = strict_json(read_record(release_path(store, trip)))
    except (OSError, ValueError, RecursionError):
        return False
    return (
        isinstance(record, dict)
        and record.get("trip") == trip
        and record.get("agent") == agent
        and record.get("outcome") in ("resumed", "ended")
    )


def check_runaway_trips(holder: Store) -> Check:
    """Fails while a runaway trip pauses an agent, naming each, a pause
    record with no runaway_tripped entry included, and for a trip the audit
    log records whose pause record is gone with neither a release entry nor
    a release record: the record was removed by hand. A trip released with
    a release record whose entry could not be written passes, named in the
    reason. Anything that cannot be read fails the check, and nothing in the
    files or the log raises out of it."""
    try:
        found = open_trips(holder.store)
        kept = _logged_trips(holder.audit_log)
        logged = {trip for trips in kept.values() for trip in trips}
        problems, notes, open_now = [], [], set()
        for agent, record in found:
            if not well_formed(record):
                problems.append(
                    f"{shown(agent)} is paused by a record that does not read"
                )
                continue
            open_now.add(record["trip"])
            unrecorded = (
                "" if record["trip"] in logged else " with no runaway_tripped entry"
            )
            problems.append(
                f"{shown(agent)} is paused by trip {record['trip']} "
                f"({record['reason']}){unrecorded}"
            )
        for agent, trips in kept.items():
            for trip, released in trips.items():
                if trip in open_now or released:
                    continue
                if _released_on_disk(holder.store, trip, agent):
                    notes.append(
                        f"trip {trip} of {shown(agent)} is released with no "
                        "runaway_released entry"
                    )
                    continue
                problems.append(
                    f"trip {trip} of {shown(agent)} has no pause record and no "
                    "release entry"
                )
    except ManifestError as exc:
        return measured(RUNAWAY_TRIPS, False, f"not read: {exc.reason}")
    except OSError as exc:
        return measured(RUNAWAY_TRIPS, False, f"not read: {describe_os_error(exc)}")
    except Exception as exc:  # noqa: BLE001 - what the files hold never raises out
        return measured(
            RUNAWAY_TRIPS, False, f"not read: failed with {type(exc).__name__}"
        )
    if problems:
        return measured(
            RUNAWAY_TRIPS, False, "; ".join(problems) + "; see `agents trips`"
        )
    return measured(RUNAWAY_TRIPS, True, "; ".join(["no runaway trip is open", *notes]))


def _engine_ports(env: Mapping[str, str]) -> list[int]:
    """The ports to look at: the default ones and the configured engine's."""
    ports = list(ENGINE_PORTS)
    try:
        configured = engine_address(env)[1]
    except GatewayStartError:
        return ports
    return ports if configured in ports else [*ports, configured]


def _engine_listeners(env: Mapping[str, str], net: Path) -> list[tuple[int, int]]:
    """(port, user id) of each socket listening on an engine port where a
    connection to loopback would go. OSError when the table of IPv4 sockets
    cannot be read as a regular file (the table of IPv6 sockets is not there
    on a machine with no IPv6). Nothing is connected to."""
    # A table that is missing is an error here; below it would read as no listener.
    os.stat(net / "tcp")
    return sorted(loopback_listeners(_engine_ports(env), str(net)))


def check_engines_bypass(holder: Store) -> Check:
    """Whether an inference engine is reachable on its loopback port by any
    user of this host, read from /proc/net and never by connecting. Nothing
    listening passes. A listener fails the check when the gateway is on in the
    environment read, and is unverified when it is not: no gateway then
    claims the calls. A table that cannot be read fails."""
    try:
        listeners = _engine_listeners(holder.env, holder.net)
    except (OSError, ValueError):
        return measured(
            ENGINES_BYPASS,
            False,
            "not read: the tables of /proc/net could not be read, so no engine "
            "is known to be out of reach",
        )
    if not listeners:
        return measured(
            ENGINES_BYPASS,
            True,
            "no socket listens on a port of an engine "
            f"({', '.join(str(p) for p in _engine_ports(holder.env))}) on loopback",
        )
    named = ", ".join(f"port {port} of user {uid}" for port, uid in listeners)
    reason = f"an engine listens on loopback ({named}); {BYPASS_NOTE}"
    if gateway_enabled(holder.env):
        return Check(ENGINES_BYPASS, FAIL, reason, holder.source)
    return Check(
        ENGINES_BYPASS,
        UNVERIFIED,
        f"{reason}; the gateway is not on in this environment ({GATEWAY_ENV} is "
        "not 1), so the check holds for a kernel that runs it",
        holder.source,
    )


def check_engine_uid(holder: Store) -> Check:
    """The user that may own the engine's port, as the gateway checks it.
    With the gateway off there is no engine to check. With it on and
    NGARI_ENGINE_UID unset, the kernel's own user and root are taken for the
    engine, which is unverified: the setting names the user that runs the
    engine. A value that is not a list of user ids fails, as the gateway does
    not start with it."""
    if not gateway_enabled(holder.env):
        return holder.by_setting(
            ENGINE_UID,
            True,
            f"the gateway is off ({GATEWAY_ENV} is not 1): no engine is called",
        )
    if not holder.env.get(ENGINE_UID_ENV, "").strip():
        return Check(
            ENGINE_UID,
            UNVERIFIED,
            f"{ENGINE_UID_ENV} is unset: the kernel's own user and root are taken "
            "for the owner of the engine's port; set it to the user that runs "
            "the engine",
            holder.source,
        )
    try:
        users = sorted(owner_uids(holder.env))
    except ProxyError:
        return Check(
            ENGINE_UID,
            FAIL,
            f"{ENGINE_UID_ENV} is not a list of user ids: the gateway does not start",
            holder.source,
        )
    return holder.by_setting(
        ENGINE_UID,
        True,
        "the engine's port must be owned by user "
        + ", ".join(str(user) for user in users)
        + f" ({ADDRESS_ENV} and {ENGINE_UID_ENV})",
    )


# -- the console -------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class ConsoleFacts:
    """What the settings in force say of the console, read as the kernel reads
    them: through the audit log's entries and the version files they back.
    `present` is whether the console's directory exists. Without one the
    console is off at version 0 only when the audit log records no version;
    a log that records one is a problem, since the files that say what is in
    force are gone."""

    problem: str | None
    version: int
    settings: dict
    state: object | None
    present: bool

    @property
    def enabled(self) -> bool:
        return self.settings["enabled"] is True


def _held_log(exc: OSError) -> str:
    if exc.errno == errno.EAGAIN:
        return "the audit log's lock is held, so it was not read"
    return describe_os_error(exc)


def _applied_changes(store: Path) -> int:
    """How many applied changes the change engine's records hold: files named
    for a change id that read as the record the engine writes."""
    folder = store / "changes" / "applied"
    try:
        names = os.listdir(folder)
    except FileNotFoundError:
        return 0
    found = 0
    for name in names:
        if not name.endswith(".json") or not change_engine.id_ok(name[:-5]):
            continue
        try:
            record = strict_json(cs.read_regular(folder / name, 4096))
        except (OSError, ValueError, RecursionError):
            continue
        if (
            isinstance(record, dict)
            and isinstance(record.get("change_sha256"), str)
            and type(record.get("to_version")) is int
        ):
            found += 1
    return found


def _read_absent(holder: "Store", off: dict) -> ConsoleFacts:
    """A store with no console directory: off at version 0 when the audit log
    records no console version and the change engine holds no applied change,
    read without the key."""
    irregular = _not_plain(holder.audit_log)
    if irregular:
        return ConsoleFacts(irregular, 0, off, None, False)
    try:
        state = cs.scan(holder.store, wait=cs.LOG_LOCK_SECONDS)
        applied = _applied_changes(holder.store)
    except OSError as exc:
        return ConsoleFacts(_held_log(exc), 0, off, None, False)
    except (cs.SettingsError, ValueError, KeyError, TypeError, RecursionError):
        return ConsoleFacts("the audit log does not read", 0, off, None, False)
    recorded = max([state.expected, *state.backed])
    if recorded:
        return ConsoleFacts(
            "the console directory is absent and the audit log records version "
            f"{recorded}",
            0,
            off,
            None,
            False,
        )
    if applied:
        return ConsoleFacts(
            "the console directory is absent and the audit log records no "
            f"version, but the change records hold {applied} applied change(s)",
            0,
            off,
            None,
            False,
        )
    return ConsoleFacts(None, 0, off, None, False)


def _read_console(holder: "Store") -> ConsoleFacts:
    off = cs.effective({})
    folder = cs.console_dir(holder.store)
    try:
        info = os.lstat(folder)
    except FileNotFoundError:
        return _read_absent(holder, off)
    except OSError as exc:
        return ConsoleFacts(describe_os_error(exc), 0, off, None, False)
    if not stat.S_ISDIR(info.st_mode):
        return ConsoleFacts(f"{folder} is not a directory", 0, off, None, True)
    try:
        state = cs.scan(holder.store, holder.keys().audit, cs.LOG_LOCK_SECONDS)
        held = cs.load_backed(holder.store, state, state.expected)
        settings = cs.effective(held.settings)
    except NotRead as exc:
        return ConsoleFacts(f"the audit key is not read: {exc}", 0, off, None, True)
    except cs.SettingsError as exc:
        return ConsoleFacts(str(exc), 0, off, None, True)
    except OSError as exc:
        return ConsoleFacts(_held_log(exc), 0, off, None, True)
    except (ValueError, KeyError, TypeError, RecursionError):
        return ConsoleFacts("the console's settings do not read", 0, off, None, True)
    return ConsoleFacts(None, state.expected, settings, state, True)


def console_facts(holder: "Store") -> ConsoleFacts:
    """The console's settings in force, read once for a report."""
    if holder._console is None:
        holder._console = _read_console(holder)
    return holder._console


def _some(found: Sequence[str]) -> str:
    """The first reasons of a list, and a count of the rest."""
    shown_now = "; ".join(found[:_REASONS_SHOWN])
    rest = len(found) - _REASONS_SHOWN
    return f"{shown_now}; and {rest} more" if rest > 0 else shown_now


def _not_read(name: str, facts: ConsoleFacts) -> Check:
    """A check that could not read the settings fails: what it cannot read is
    not known to be in order."""
    return measured(name, False, f"not read: {shown(facts.problem)}")


def _off(name: str) -> Check:
    return Check(name, NOT_APPLICABLE, "the console is off in the settings in force")


def _tcp_listeners(
    net: Path, ports: Collection[int]
) -> list[tuple[ipaddress._BaseAddress, int, int, int]]:
    """(address, user id, inode, port) of each socket in LISTEN on one of ports, from
    the tables of IPv4 and IPv6 sockets. Nothing is connected to. OSError when
    the table of IPv4 sockets is missing or a table cannot be read as a regular
    file, ValueError when a line is not in the form."""
    os.stat(net / "tcp")
    found = []
    for table in ("tcp", "tcp6"):
        for line in _read_table(str(net / table)):
            fields = line.split()
            if len(fields) < 8 or fields[3] != "0A":
                continue
            address, _, number = fields[1].rpartition(":")
            if int(number, 16) in ports:
                inode = int(fields[9]) if len(fields) > 9 else 0
                found.append((_ip_of(address), int(fields[7]), inode, int(number, 16)))
    return sorted(found, key=lambda one: (str(one[0]), one[1], one[2], one[3]))


def _signed_ports(holder: "Store", facts: ConsoleFacts) -> list[int]:
    """The port in force and every port a version the log backs has signed as
    a bind, so a listener left on an old port is still seen."""
    ports = {facts.settings["bind"]["port"]}
    for number in sorted(getattr(facts.state, "backed", {})):
        try:
            record, _ = cs.read_version_file(holder.store, number)
            ports.add(cs.effective(record["settings"])["bind"]["port"])
        except (cs.SettingsError, KeyError, TypeError, AttributeError):
            continue
    return sorted(ports)


def _kernel_uid(store: Path) -> int:
    """The user the kernel runs as: the owner of its store, which only that
    user may open."""
    return os.stat(store).st_uid


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid {uid}"


def _group_members(gid: int) -> set[str]:
    """The names of the users in a group, those it lists and those whose
    primary group it is. NotRead when the group is not known."""
    try:
        group = grp.getgrgid(gid)
    except KeyError:
        raise NotRead(f"group {gid} is not known") from None
    names = set(group.gr_mem)
    names.update(a.pw_name for a in pwd.getpwall() if a.pw_gid == gid)
    return names


class _NoAcknowledgement(ct._Scan):
    """The audit log's timestamps as the kernel's clock floor reads them, with
    no acknowledgement counted: counting one runs the verifier, and a posture
    report runs nothing."""

    def _ack_counts(self, entry, stamp) -> bool:
        return False


def _clock_jumped(store: Path, now: datetime) -> bool:
    """Whether an entry of the audit log is stamped later than `now` after a
    gap of a day (the mark of a clock that jumped). An acknowledgement of the
    jump is not honoured, so the answer is conservative. OSError when the log
    cannot be read."""
    scan = _NoAcknowledgement(None, None)
    try:
        fd = os.open(
            cs.audit_log_path(store), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        for line in f:
            if not line.endswith(b"\n"):
                break
            parsed = ct._entry_stamp(line)
            if parsed is not None:
                scan.add(*parsed)
    return scan.jump is not None and scan.jump[0] > now.timestamp()


def _console_notes(holder: "Store", facts: ConsoleFacts) -> str:
    """What a line about a console that is on adds when it holds: the
    exception that serves TLS 1.2 to a client that offers only it, and a clock
    that reads earlier than an entry of the log after a gap of a day."""
    notes = []
    if facts.settings["tls12_for_rsa_cards"] is True:
        notes.append(
            "the RSA-card exception is on: a client that offers only TLS 1.2 "
            "is served it"
        )
    try:
        jumped = _clock_jumped(holder.store, _now())
    except OSError:
        jumped = False  # a log that does not read adds no note
    if jumped:
        notes.append(
            "an entry of the audit log is stamped later than the clock reads "
            "after a gap of a day: the clock may have jumped"
        )
    return "".join(f"; {note}" for note in notes)


def _console_policy(holder: "Store", kernel_uid: int) -> tuple[set[int], list[str]]:
    """(the users the policy file gives the console group, why the file does
    not give it to one user and no other group, or []). The file is parsed as
    the API service parses it."""
    try:
        data = _bounded(holder.store / POLICY_NAME, MAX_POLICY_BYTES)
    except FileNotFoundError:
        return set(), [
            f"{POLICY_NAME} is not there, so no user holds the console group"
        ]
    except NotRead as exc:
        return set(), [str(exc)]
    try:
        policy = parse_policy(data, kernel_uid)
    except ApiServiceError as exc:
        return set(), [f"{POLICY_NAME} is refused: {exc.reason}"]
    users = {uid for uid, groups in policy.items() if _CONSOLE_GROUP in groups}
    if not users:
        return users, [f"{POLICY_NAME} gives no user the {_CONSOLE_GROUP} group"]
    if len(users) > 1:
        named = ", ".join(str(uid) for uid in sorted(users))
        return users, [
            (
                f"{POLICY_NAME} gives the {_CONSOLE_GROUP} group to {len(users)} "
                f"users ({named}); the console is one user"
            )
        ]
    return users, []


def _console_account(kernel_uid: int, policy_users: set[int]) -> list[str]:
    """Why the console's account in the account database is not the user the
    policy names, or []. A machine with no such account says nothing."""
    try:
        uid = pwd.getpwnam(_CONSOLE_USER).pw_uid
    except KeyError:
        return []
    if uid in (0, kernel_uid):
        return [
            (
                f"the account {_CONSOLE_USER} is user {uid}, which is "
                f"{'root' if uid == 0 else 'the kernel'}"
            )
        ]
    if policy_users and uid not in policy_users:
        return [
            (
                f"the account {_CONSOLE_USER} is user {uid} and the policy gives "
                f"the {_CONSOLE_GROUP} group to another user"
            )
        ]
    return []


def _init_program(proc: Path) -> tuple[str, str] | None:
    """What process 1 is: ("exe", the path of its executable, with the mark a
    replaced file carries removed) or, where the executable cannot be read,
    ("comm", its command name, which a process can set for itself); None when
    neither can be read."""
    try:
        path = os.readlink(proc / "1" / "exe")
    except OSError:
        pass
    else:
        return "exe", path.removesuffix(" (deleted)")
    try:
        name = _bounded(proc / "1" / "comm", 64).decode("ascii", "replace").strip()
    except (OSError, NotRead):
        return None
    return "comm", name


def _process_uid(proc_entry: Path) -> int:
    """The user a process runs as: the owner of its /proc directory."""
    return os.stat(proc_entry).st_uid


def _socket_holders(proc: Path, inode: int) -> tuple[set[tuple[int, int]], bool]:
    """((process id, user) of each process that holds the socket with this
    inode, whether some descriptor table could not be listed). The tables of a
    process and of each of its threads are read: a thread can have a table of
    its own."""
    holders: set[tuple[int, int]] = set()
    unreadable = False
    try:
        names = os.listdir(proc)
    except OSError:
        return holders, True
    for name in names:
        if not name.isdigit():
            continue
        tables = [proc / name / "fd"]
        try:
            tables += [
                proc / name / "task" / t / "fd"
                for t in os.listdir(proc / name / "task")
            ]
        except FileNotFoundError:
            pass
        except OSError:
            unreadable = True
        for fds in tables:
            try:
                entries = os.listdir(fds)
            except FileNotFoundError:
                continue
            except OSError:
                unreadable = True
                continue
            if _holds(fds, entries, inode):
                try:
                    holders.add((int(name), _process_uid(proc / name)))
                except OSError:
                    unreadable = True
                break
    return holders, unreadable


def _holds(fds: Path, entries: Sequence[str], inode: int) -> bool:
    for entry in entries:
        try:
            if os.readlink(fds / entry) == f"socket:[{inode}]":
                return True
        except OSError:
            continue
    return False


def _console_socket(
    holder: "Store", kernel_uid: int, console_uid: int | None
) -> list[str]:
    """Why the socket directory, its parents, the socket or the group is not as
    the console API builds them, or []."""
    import console_api as api

    try:
        gid = api.console_group(holder.env)
    except api.ConsoleApiError as exc:
        return [f"the console group is not usable ({exc.reason})"]
    problems = []
    folder = api.run_dir(holder.env)
    try:
        api._components(folder)
        for parent in reversed(Path(folder).parents):
            api.check_parent(os.lstat(parent), kernel_uid)
        api.check_directory(os.lstat(folder), kernel_uid, gid)
        api.check_socket(
            os.lstat(os.path.join(folder, api.SOCKET_NAME)), kernel_uid, gid
        )
    except api.ConsoleApiError as exc:
        problems.append(
            f"the socket directory or the socket is not as the kernel builds "
            f"them ({exc.reason})"
        )
    except OSError as exc:
        problems.append(
            f"the socket directory or the socket cannot be read ({exc.strerror})"
        )
    expected = {_user_name(kernel_uid)}
    if console_uid is not None:
        expected.add(_user_name(console_uid))
    try:
        extra = _group_members(gid) - expected
    except NotRead as exc:
        return [*problems, str(exc)]
    if extra:
        problems.append(
            "the console group has other members: "
            + ", ".join(shown(name) for name in sorted(extra))
        )
    return problems


def _bad_listeners(listeners, want, port: int) -> list[str]:
    problems = []
    for address, uid, _, _ in listeners:
        if address.is_unspecified:
            problems.append(
                f"a socket listens on every address of port {port} (user {uid})"
            )
        elif address != want:
            problems.append(
                f"a socket listens on {address} port {port}, not the signed {want} "
                f"(user {uid})"
            )
    at_bind = [one for one in listeners if one[0] == want]
    if len(at_bind) > 1:
        problems.append(f"{len(at_bind)} sockets listen on {want} port {port}")
    return problems


def check_console(holder: "Store") -> Check:
    """The console's listener, user, socket, group and policy against the
    settings in force. Read from /proc/net/tcp and tcp6, /proc/*/fd, the file
    system and the account database; nothing is connected to. Off with no
    listener on any port a version signed passes, and any listener there
    fails. On with no listener is unverified: the settings say on and the
    socket unit is not running. The socket is held by root (the socket unit
    that passes it on) or by the console's user, which the policy names."""
    facts = console_facts(holder)
    if facts.problem:
        return _not_read(CONSOLE, facts)
    bind = facts.settings["bind"]
    port = bind["port"]
    held = getattr(facts.state, "held", None)
    if held is not None:
        return measured(
            CONSOLE,
            False,
            f"the console is held: the revert of change {shown(held['change'])} to "
            f"version {held['to']} is not recorded in the audit log "
            f"({shown(held['reason'])})",
        )
    ports = _signed_ports(holder, facts)
    try:
        listeners = _tcp_listeners(holder.net, ports)
        want = ipaddress.ip_address(bind["address"])
    except (OSError, ValueError):
        return measured(
            CONSOLE,
            False,
            "not read: the tables of /proc/net could not be read, so no listener "
            f"on port {port} is known to be absent",
        )
    where = ", ".join(str(p) for p in ports)
    if not facts.enabled:
        if listeners:
            named = ", ".join(f"{a} of user {u}" for a, u, _, _ in listeners)
            return measured(
                CONSOLE,
                False,
                f"the console is off in the settings and a socket listens on port "
                f"{where} ({named})",
            )
        return measured(CONSOLE, True, f"off: no socket listens on port {where}")
    notes = _console_notes(holder, facts)
    current = [one for one in listeners if one[3] == port]
    problems = [
        f"a socket listens on port {one[3]} ({one[0]}, user {one[1]}), which an "
        f"earlier version signed, while the console is bound to port {port}"
        for one in listeners
        if one[3] != port
    ]
    if not current and not problems:
        return Check(
            CONSOLE,
            UNVERIFIED,
            f"on in the settings and no socket listens on {want} port {port}: "
            f"the socket unit is not running{notes}",
        )
    problems += _bad_listeners(current, want, port)
    if problems:
        return holder.by_setting(CONSOLE, False, _some(problems) + notes)
    listener_uid, inode = current[0][1], current[0][2]
    try:
        kernel_uid = _kernel_uid(holder.store)
    except OSError as exc:
        return measured(CONSOLE, False, f"not read: {describe_os_error(exc)}")
    users, problems = _console_policy(holder, kernel_uid)
    console_uid = next(iter(users)) if len(users) == 1 else None
    problems += _console_account(kernel_uid, users)
    allowed = {0} | ({console_uid} if console_uid is not None else set())
    if listener_uid not in allowed:
        problems.append(
            f"the socket is held by user {listener_uid}, not by root (the socket "
            "unit) or the console's user"
        )
    problems += _console_socket(holder, kernel_uid, console_uid)
    holders, unreadable = _socket_holders(holder.net.parent, inode)
    unknown_init = False
    for pid, uid in sorted(holders):
        if uid == console_uid:
            continue
        if uid == 0 and pid == _INIT_PID:
            found = _init_program(holder.net.parent)
            if found is None or found[0] == "comm":
                unknown_init = True  # a command name proves nothing
            elif found[1] not in _SERVICE_MANAGER_PATHS:
                problems.append(
                    f"process 1 holds the socket as root and is {shown(found[1])}, "
                    "not the service manager"
                )
            continue
        problems.append(
            f"a process of user {uid} (pid {pid}) holds the socket, which only "
            "the socket unit (root, process 1) and the console's user may"
        )
    if problems:
        return holder.by_setting(CONSOLE, False, _some(problems) + notes)
    held_by = "held by " + ", ".join(
        f"process {pid} (user {uid})" for pid, uid in sorted(holders)
    )
    reason = (
        f"on: one socket listens on {want} port {port}, made by user {listener_uid}"
        "; the socket directory, its parents and the socket are as the kernel "
        "builds them; the console group holds only the kernel's user and the "
        f"console's; the policy gives user {console_uid} the console group only"
    )
    if not holders or unreadable or unknown_init:
        why = (
            "the process that holds the socket was not found, so its user is "
            "not checked"
            if not holders
            else "not every process could be listed, so a holder of another user "
            "may be missed"
            if unreadable
            else "the executable of process 1 could not be read, so it is not known to be the service manager"
        )
        return Check(CONSOLE, UNVERIFIED, f"{reason}; {why}{notes}", holder.source)
    return holder.by_setting(CONSOLE, True, f"{reason}; {held_by}{notes}")


def _enrolled(holder: "Store") -> tuple[dict, dict]:
    """(identities by fingerprint, pinned certificates by fingerprint)."""
    return (
        load_identities(holder.store / "operators"),
        load_pinned(holder.store / "operators"),
    )


def check_console_trust(holder: "Store") -> Check:
    """Every CA on the path of an enrolled certificate has a CRL that is
    fresh by the setting in force, and none is past its own end date. Only the
    dates are read: no path is verified and no program is run."""
    facts = console_facts(holder)
    if facts.problem:
        return _not_read(CONSOLE_TRUST, facts)
    if not facts.enabled:
        return _off(CONSOLE_TRUST)
    now = _now()
    limit = facts.settings["crl_max_age_hours"]
    try:
        identities, pinned = _enrolled(holder)
        cas = ct.enabled_cas(holder.store, facts.settings)
        held = ct.held_crls(holder.store)
    except (OperatorAuthError, ct.TrustError, OSError, ValueError) as exc:
        return measured(CONSOLE_TRUST, False, f"not read: {shown(str(exc))}")
    problems, issuers, count = [], set(), 0
    for fingerprint, record in sorted(identities.items()):
        cert = pinned.get(fingerprint)
        if cert is None:
            continue
        count += 1
        chain = ct.build_chain(cert, cas)
        if chain is None:
            problems.append(
                f"the certificate of {shown(record['user'])} has no path to a "
                "trusted CA"
            )
            continue
        issuers.update(sha for sha, _ in chain)
    soonest = None
    for sha in sorted(cas):
        if ct.not_after(cas[sha]) <= now:
            problems.append(f"CA {sha[:16]} is past its end date")
    for sha in sorted(issuers):
        name = f"CA {sha[:16]}"
        crl = held.get(sha)
        if crl is None:
            problems.append(f"no CRL is held for {name}")
        elif crl.crl.issuer != cas[sha].subject:
            problems.append(f"the CRL held for {name} names another issuer")
        elif not ct.fresh(crl, now, limit):
            problems.append(f"the CRL of {name} is not fresh")
        elif crl.next_update is not None:
            runs_out = min(crl.next_update, crl.this_update + timedelta(hours=limit))
            if soonest is None or runs_out < soonest[0]:
                soonest = (runs_out, name)
    if problems:
        return measured(CONSOLE_TRUST, False, _some(problems))
    if soonest is None:
        return measured(
            CONSOLE_TRUST, True, "no enrolled certificate has a CA to check"
        )
    hours = int((soonest[0] - now).total_seconds() // 3600)
    return measured(
        CONSOLE_TRUST,
        True,
        f"{len(issuers)} CAs issued the {count} enrolled certificates and each has "
        f"a fresh CRL; the soonest, of {soonest[1]}, runs out in {hours} hours",
    )


def login_in_force(facts: ConsoleFacts) -> bool:
    """Whether the test login in the settings is on as the audit log shows it:
    its enabling entry is there, no entry turned it off and its end time has
    not come. A login a version still holds after it ended, was locked or was
    switched off is not in force. Nothing is written."""
    login = facts.settings["test_login"]
    return (
        facts.problem is None
        and login is not None
        and facts.state is not None
        and login_log.in_force(login, facts.state, _now())
    )


def check_console_test_login(holder: "Store") -> Check:
    """Whether a test login, which admits an operator on a PIN alone, is in
    force. The setting and the log's entries are read, as for the other console
    checks; the state file is not."""
    facts = console_facts(holder)
    if facts.problem:
        return _not_read(CONSOLE_TEST_LOGIN, facts)
    login = facts.settings["test_login"]
    if login is None:
        return measured(CONSOLE_TEST_LOGIN, True, "off")
    if not login_in_force(facts):
        return measured(
            CONSOLE_TEST_LOGIN,
            True,
            "off: the version holds a test login for "
            f"{shown(str(login.get('user')))} that has ended or been turned off",
        )
    return measured(
        CONSOLE_TEST_LOGIN,
        False,
        "the test login is on: a single factor, a PIN with no card, admits "
        f"{shown(str(login.get('user')))} until {shown(str(login.get('expires_at')))}",
    )


def _unchecked_cards(entries: Sequence[dict], view) -> list[tuple[str, str]]:
    """(name, fingerprint) of each certificate the log says the kernel found
    that no later entry that counts shows a card proved to hold. A certificate is known by
    its fingerprint; the entry names it by the file it was found in or by the
    user, whichever it gives. A check whose proof does not verify, or that
    lacks the proof the settings require, shows nothing."""
    waiting: dict[str, str] = {}
    for index, entry in command_entries.counted_at(entries):
        details = entry["details"]
        fingerprint = details.get("fingerprint")
        if not isinstance(fingerprint, str):
            continue
        if entry["action"] == "operator_certificate_found":
            file = details.get("file")
            waiting[fingerprint] = file if isinstance(file, str) else entry["resource"]
        elif (
            entry["action"] in ("operator_card_checked", "operator_pinned")
            and details.get("possession") == "checked"
            and view.proof_verdicts.get(index)
            not in (pinning.PROOF_FAILS, pinning.PROOF_REQUIRED)
        ):
            waiting.pop(fingerprint, None)
    return sorted((name, fingerprint) for fingerprint, name in waiting.items())


def _admin_unfit(user: str, fingerprint: str, cert, view, crls, now) -> str | None:
    """Why user's admin does not count, or None."""
    if cert is None:
        return f"{shown(user)}'s certificate is not pinned"
    if ct.revoked_by_held(cert, crls):
        return f"{shown(user)}'s certificate is revoked"
    valid_to = cert.not_valid_after_utc - timedelta(days=_ADMIN_VALID_DAYS)
    if not cert.not_valid_before_utc <= now <= valid_to:
        return (
            f"{shown(user)}'s certificate is not valid for {_ADMIN_VALID_DAYS} "
            "more days"
        )
    if not view.possession_checked(user, fingerprint):
        return f"{shown(user)}'s card was not proved to hold its key"
    return None


def _records(holder: "Store", identities: Mapping[str, dict], view) -> dict[str, str]:
    """For each user whose identity, or admin grant, made after the first
    console version has no two-admin record that verifies, why not."""
    missing = {}
    for fingerprint, record in sorted(identities.items()):
        try:
            pinning._stands(
                holder.store, record["user"], fingerprint, view, frozenset()
            )
        except pinning.PinningError as exc:
            missing[record["user"]] = (
                f"{shown(record['user'])} has no two-admin record that holds ({exc})"
            )
    return missing


def check_console_admins(holder: "Store") -> Check:
    """Two persons hold admin with certificates that are pinned, not revoked
    and valid 30 more days; every pinned certificate has its pinning entry;
    every identity and admin grant made after the first console version has its
    two-admin record; no certificate the kernel found waits for a card check
    (one whose proof fails does not answer it); and no holder of admin or of a
    console role has, as the latest line that gave their card possession, a pin
    or card check with no proof."""
    facts = console_facts(holder)
    if facts.problem:
        return _not_read(CONSOLE_ADMINS, facts)
    if not facts.enabled:
        return _off(CONSOLE_ADMINS)
    now = _now()
    try:
        identities, pinned = _enrolled(holder)
        roles = load_roles(holder.store) or {}
        crls = ct.held_crls(holder.store)
        entries = cs.audit_entries(
            holder.store, holder.keys().audit, cs.LOG_LOCK_SECONDS
        )
        view = pinning.View(holder.store, entries)
        missing = _records(holder, identities, view)
    except (OperatorAuthError, NotRead, OSError, ValueError, cs.SettingsError) as exc:
        return measured(CONSOLE_ADMINS, False, f"not read: {shown(str(exc))}")
    by_user = {record["user"]: (fp, record) for fp, record in identities.items()}
    persons, problems = set(), list(missing.values())
    for user in sorted(u for u, granted in roles.items() if "admin" in granted):
        found = by_user.get(user)
        if found is None:
            problems.append(f"{shown(user)} holds admin with no operator identity")
            continue
        fingerprint, record = found
        why = _admin_unfit(user, fingerprint, pinned.get(fingerprint), view, crls, now)
        if why is not None:
            problems.append(why)
        elif user not in missing:
            persons.add(record.get("person", user))
    if len(persons) < 2:
        problems.insert(
            0, f"{len(persons)} persons hold admin with a usable card, fewer than two"
        )
    recorded = {fingerprint for _, fingerprint in view.pins}
    bare = sorted(fp for fp in pinned if fp not in recorded)
    if bare:
        problems.append(
            f"{len(bare)} pinned certificates have no operator_pinned entry, "
            f"{bare[0][:16]} among them: a certificate copied in by hand counts for "
            "nothing until two admins pin it"
        )
    for user in sorted(set(view.roles) | set(roles)):
        if user in view.roles and (view.admin_since(user) is not None) != (
            "admin" in roles.get(user, [])
        ):
            problems.append(
                f"roles.json and the audit log disagree on admin for {shown(user)}"
            )
    for user in sorted(set(facts.settings["roles"]) | set(roles)):
        found = by_user.get(user)
        held = user in facts.settings["roles"] and facts.settings["roles"][user]
        if (
            found is not None
            and (held or "admin" in roles.get(user, []))
            and view.card_proof.get((user, found[0])) is False
        ):
            problems.append(
                f"{shown(user)}'s card check is from before card proofs: run "
                "keys card-check --record"
            )
    for user, fingerprint in _unchecked_cards(entries, view):
        problems.append(
            f"the kernel found the certificate {fingerprint[:16]} of {shown(user)} "
            "and no card check follows"
        )
    if problems:
        return measured(CONSOLE_ADMINS, False, _some(problems))
    return measured(
        CONSOLE_ADMINS,
        True,
        f"{len(persons)} persons hold admin with certificates pinned, not "
        f"revoked and valid {_ADMIN_VALID_DAYS} more days; every identity and "
        "admin grant has the record it needs",
    )


def check_console_changes(holder: "Store") -> Check:
    """Every version file is backed by the entry that made it, and no change
    pending confirm is past its deadline."""
    facts = console_facts(holder)
    if facts.problem:
        return _not_read(CONSOLE_CHANGES, facts)
    state = facts.state
    try:
        numbers = cs.version_numbers(holder.store) if facts.present else []
    except OSError as exc:
        return measured(CONSOLE_CHANGES, False, f"not read: {describe_os_error(exc)}")
    backed = state.backed if state is not None else {}
    if not numbers and not backed:
        return Check(
            CONSOLE_CHANGES,
            NOT_APPLICABLE,
            "the console is off in the settings in force and no version was written",
        )
    problems = []
    for number in sorted(set(numbers) | set(backed)):
        try:
            _, sha = cs.read_version_file(holder.store, number)
        except cs.SettingsError as exc:
            problems.append(str(exc))
            continue
        if number not in backed:
            problems.append(f"version {number} has no entry in the audit log")
        elif backed[number] != sha:
            problems.append(f"version {number} does not match its entry")
    pending = state.pending if state is not None else None
    late = False
    if pending is not None:
        try:
            until = datetime.strptime(pending["confirm_until"], TIME_FORMAT).replace(
                tzinfo=timezone.utc
            )
        except (ValueError, TypeError):
            problems.append("the confirm deadline of a pending change does not read")
        else:
            late = _now() > until
            if _now() > until + timedelta(seconds=_CONFIRM_GRACE_SECONDS):
                problems.append(
                    f"the deadline of change {shown(pending['id'])} to confirm "
                    f"version {pending['to_version']} passed at {pending['confirm_until']} "
                    "and it is not reverted"
                )
    if problems:
        return measured(CONSOLE_CHANGES, False, _some(problems))
    waiting = ""
    if pending is not None:
        waiting = (
            f"; change {shown(pending['id'])} awaits its confirm until "
            f"{pending['confirm_until']}"
        )
        if late:
            waiting = (
                f"; change {shown(pending['id'])} passed its deadline "
                f"{pending['confirm_until']}, waiting for the kernel's revert"
            )
    return measured(
        CONSOLE_CHANGES,
        True,
        f"{len(numbers)} versions, each backed by its entry; version "
        f"{facts.version} is in force{waiting}",
    )


def _crashed(name: str, exc: Exception) -> Check:
    """A check that raised what it does not expect: it fails, naming the kind
    of error and nothing it held."""
    return measured(
        name,
        False,
        f"not read: the check stopped on an unexpected {type(exc).__name__}",
    )


def report(
    store: Path,
    env: Mapping[str, str],
    source: str = SHELL,
    sysfs: Path = Path("/sys"),
    kernel_started: float | None = None,
    net: Path | None = None,
    audit_facts: Callable[[], dict] | None = None,
    start_hash: str | None = None,
) -> list[Check]:
    """Every check, in a fixed order. A check that cannot read what it needs
    fails and says so; none raises. source names the environment env is:
    "shell", or "pid N" for a running kernel's, started at kernel_started.
    net is the directory of the system's socket tables (/proc/net)."""
    holder = Store(
        store, env, source, sysfs, kernel_started, net, audit_facts, start_hash
    )
    single: list[tuple[str, Callable[[Store], Check]]] = [
        (KEY_PROVIDER, check_key_provider),
        (KEY_HARDWARE_BOUND, check_key_hardware_bound),
        (KEYSTORE, check_keystore),
        (PCR_POLICY, check_pcr_policy),
        (AIR_GAP, check_air_gap),
        (SANDBOX_REQUIRES_BWRAP, check_sandbox),
        (AGENT_STATE_ENCRYPTION, check_state_encryption),
        (AUDIT_LOG, check_audit_log),
        (RUNAWAY_TRIPS, check_runaway_trips),
        (ENGINES_BYPASS, check_engines_bypass),
        (ENGINE_UID, check_engine_uid),
        (CONSOLE, check_console),
        (CONSOLE_TRUST, check_console_trust),
        (CONSOLE_TEST_LOGIN, check_console_test_login),
        (CONSOLE_ADMINS, check_console_admins),
        (CONSOLE_CHANGES, check_console_changes),
    ]
    checks = []
    for name, check in single:
        try:
            checks.append(check(holder))
        except OSError as exc:
            checks.append(measured(name, False, describe_os_error(exc)))
        except Exception as exc:  # noqa: BLE001 - one check's crash is that check's failure
            checks.append(_crashed(name, exc))
    try:
        checks += check_agent_manifests(holder)
    except OSError as exc:
        checks.append(measured(AGENT_MANIFESTS, False, describe_os_error(exc)))
    except Exception as exc:  # noqa: BLE001
        checks.append(_crashed(AGENT_MANIFESTS, exc))
    return checks


def _counts(checks: Sequence[Check]) -> dict[str, int]:
    return {
        status: sum(c.status == status for c in checks)
        for status in (PASS, FAIL, UNVERIFIED, NOT_APPLICABLE)
    }


def exit_status(checks: Sequence[Check], strict: bool = False) -> int:
    """1 when any check fails, and under strict when any is unverified; else
    0. An unverified check is never counted as a pass, and a check that is not
    applicable is neither a failure nor a pass."""
    counts = _counts(checks)
    return 1 if counts[FAIL] or (strict and counts[UNVERIFIED]) else 0


def as_json(store: Path, checks: Sequence[Check], source: str = SHELL) -> dict:
    counts = _counts(checks)
    return {
        "data_directory": str(store.parent),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": source,
        "ok": counts[PASS] + counts[NOT_APPLICABLE] == len(checks),
        "passed": counts[PASS],
        "failed": counts[FAIL],
        "unverified": counts[UNVERIFIED],
        "not_applicable": counts[NOT_APPLICABLE],
        "checks": [{**c.as_dict(), **_requirement_fields(c.name)} for c in checks],
    }


_LABEL = {PASS: "pass", FAIL: "FAIL", UNVERIFIED: "unverified", NOT_APPLICABLE: "n/a"}


def as_text(checks: Sequence[Check]) -> list[str]:
    width = max(len(shown(c.name)) for c in checks)
    lines = []
    for c in checks:
        read = f" [environment: {c.environment}]" if c.environment else ""
        lines.append(
            f"{_LABEL[c.status]:<10}  {shown(c.name):<{width}}  {shown(c.reason)}{read}"
        )
    counts = _counts(checks)
    lines.append(
        f"posture: {counts[PASS]} pass, {counts[FAIL]} fail, "
        f"{counts[UNVERIFIED]} unverified, {counts[NOT_APPLICABLE]} n/a of "
        f"{len(checks)} checks"
    )
    if any(c.status == UNVERIFIED and c.environment == SHELL for c in checks):
        lines.append(
            "unverified: the result rests on this shell's environment, which may "
            "not be the kernel's; --pid N reads a running kernel's"
        )
    return lines


def _same_directory(a: Path, b: Path) -> bool:
    return os.path.realpath(a) == os.path.realpath(b)


def cli(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    proc: Path = Path("/proc"),
    sysfs: Path = Path("/sys"),
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos posture", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    parser.add_argument(
        "--json", action="store_true", help="the checks as one JSON object"
    )
    parser.add_argument(
        "--pid",
        type=int,
        metavar="N",
        help="read the environment of the running kernel with this process id "
        "from /proc, in place of this shell's",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 1 when any check is unverified",
    )
    args = parser.parse_args(argv)
    source, data_dir, started = SHELL, args.data_dir, None
    if args.pid is not None:
        try:
            if args.pid <= 0:
                raise NotRead(f"{args.pid} is not a process id")
            env = kernel_environment(args.pid, proc)
            used = kernel_data_dir(env, args.pid)
            if data_dir and not _same_directory(Path(data_dir), used):
                raise NotRead(
                    f"process {args.pid} runs on the data directory {shown(str(used))}, "
                    "not the one given with --data-dir"
                )
            holds_instance_lock(args.pid, used, proc)
            started = process_start(args.pid, proc)
            secret = env.get(PASSPHRASE_FILE_ENV, "").strip()
            if secret and not os.path.isabs(secret):
                # The kernel opens it from its own working directory.
                env[PASSPHRASE_FILE_ENV] = str(kernel_cwd(args.pid, proc) / secret)
        except NotRead as exc:
            print(f"ns-bos posture: {exc}; no report is made", file=sys.stderr)
            return REFUSED
        source, data_dir = f"pid {args.pid}", str(used)
    store = sovereign_dir(env, data_dir)
    checks = report(store, env, source, sysfs, started, Path(proc) / "net")
    if args.json:
        print(json.dumps(as_json(store, checks, source), sort_keys=True))
    else:
        for line in as_text(checks):
            print(line)
    return exit_status(checks, args.strict)


if __name__ == "__main__":
    sys.exit(cli())
