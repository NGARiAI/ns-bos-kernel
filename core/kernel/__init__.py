"""
NS-BOS Kernel - Main Entry Point
NGARi Sovereign Business Operating System

This is the core kernel that provides:
- Hardware Abstraction Layer (HAL)
- Local Inference Engine Interface
- Agent Runtime Framework
- Sovereign Data Plane
- Network Synchronization
- Generative UI Engine

License: Apache 2.0
"""

import contextlib
import contextvars
import fcntl
import logging
import os
import secrets
import signal
import sys
import threading
import time
import weakref
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

# The subsystems are imported by top-level name (hal, data_plane, ...).
sys.path.insert(0, str(Path(__file__).parent))

from agent_runtime import (
    AgentConfig,
    AgentPaused,
    AgentRuntime,
    KernelRefusal,
    StateKeyError,
    TaskPriority,
    encrypt_state_enabled,
    retention_days,
    sealed_state,
)
from api_service import (
    API_SERVICE_ENV,
    ApiService,
    ApiServiceError,
    CallLock,
    api_service_enabled,
)
from console_api import ConsoleHost
from data_plane import KeyProviderError, SovereignDataPlane
from data_plane.agent_manifest import (
    CEILINGS,
    PAUSE_VERSION,
    PAUSED,
    TASK_ID,
    TASK_LIMITS,
    TIME_FORMAT,
    TRIP_ID,
    ManifestError,
    agent_name_problem,
    check_agent,
    ended_record,
    file_pause,
    pause,
    plainly_absent,
    read_record,
    release_path,
    strict_json,
    suspension,
    task_limits,
)
from data_plane.agent_requests import (
    file_request,
    request_id,
    set_aside_grant,
    use_grant,
)
from data_plane.changes import ChangeEngine, KernelGone, changes_dir
from data_plane.console_sessions import settings_in_force
from data_plane.console_settings import console_dir
from data_plane.console_test_login import PinLogin
from data_plane.console_trust import TrustChecker, make_clock_check
from data_plane.node_id import NodeIdError, ensure_node
from data_plane.operator_auth import OperatorAuthError
from data_plane.pinning import pinning_check
from data_plane.redact import RedactingFormatter
from gateway import GATEWAY_ENV, gateway_enabled, gateway_setting_valid
from hal import HardwareAbstractionLayer, PlatformType, create_hal
from network_sync import NetworkSynchronization, SyncMode

__all__ = [
    "VERSION",
    "AgentConfig",
    "AgentRuntime",
    "HardwareAbstractionLayer",
    "NSBOSKernel",
    "NetworkSynchronization",
    "PermissionDeniedError",
    "PlatformType",
    "SovereignDataPlane",
    "SyncMode",
    "TaskPriority",
    "UnknownAgentError",
    "UnsponsoredAgentError",
    "create_hal",
]

logger = logging.getLogger("ns_bos_kernel")

VERSION = "0.3.0"
# What tick() and stop() say when they are refused inside a call of the API
# service.
INSIDE_A_CALL = "tick() and stop() are refused inside a call of the API service"
# What tick() says when the call lock is not free within CALL_LOCK_SECONDS.
TICK_WAITED = "tick() did nothing: the call lock is not free"


class CallLockBusy(TimeoutError):
    """tick() did not take the call lock within CALL_LOCK_SECONDS and did
    nothing. The run loop goes on past this error and no other."""


KERNEL_NAME = "NS-BOS"
KERNEL_FULL_NAME = "NGARi Sovereign Business Operating System"
LOG_FORMAT = "%(asctime)s [NSBOS] %(message)s"
# 0, false, no or off keep PII in the kernel's log lines (for debugging). The
# audit log is redacted whatever this says.
REDACT_ENV = "NGARI_REDACT_PII"
# Only "1" registers an agent whose manifest does not check. It is for an
# application that has not sponsored its agents yet; every start with it on
# is recorded and warned about.
ALLOW_UNSPONSORED_ENV = "NGARI_ALLOW_UNSPONSORED_AGENTS"
AGENT_ENFORCEMENT_ENV = "NGARI_AGENT_ENFORCEMENT"
# What turning the air gap off allows, as the start warning says it. Each part
# matches a gate: inference, network_sync and sandbox.bwrap.
AIR_GAP_OFF_ALLOWS = (
    "inference endpoints outside loopback, environment proxies for those calls, "
    "model pulls, sync modes other than local_only, and agent code run in a plain "
    "subprocess with the host's network when bubblewrap is missing"
)
# Who the audit log names for what the kernel does. It is the kernel acting on
# a caller's request; nothing here authenticates the caller.
KERNEL_ACTOR = "kernel"
# The audit actor of an agent is this prefix and its name. No operator's user
# id can hold a colon, so the two cannot be mistaken for each other.
AGENT_ACTOR = "agent:"
# What each public method of NSBOSKernel needs. A manifest permission names
# the list the method's target must be in; "sponsor" is a manifest that
# checks; "host" is whoever runs the process, which the kernel cannot tell
# apart. tests/test_agent_permissions.py fails when a public method has no
# entry here.
KERNEL_POLICY = {
    "start": "host",
    "tick": "host",
    "stop": "host",
    "get_status": "host",
    "inference_manager": "host",
    "register_agent": "sponsor",
    "create_task": "tasks_for",
    "publish_event": "publish",
    "subscribe_event": "subscribe",
    "read_events": "subscribe",
    "store_data": "data",
    "read_data": "data",
    "delete_data": "data",
    "permit_tool": "tools",
}
# The reason recorded when the manifest check raised an error that is not a
# manifest problem: the check could not run, and the action is refused in
# every mode.
CHECK_FAILED = "check failed"
# Manifest problems that say a file the check reads cannot be read or is not
# what it must be: the manifest, the pinned certificates, the operator files,
# the roles file, the suspension record or the kept copies of replaced
# manifests. Each is a check that could not run, not a problem of the
# agent's manifest that a setting can excuse.
_CANNOT_RUN = (
    "unreadable", "error", "bad pinned certificate", "bad operator file",
    "bad roles file",
)  # fmt: skip
# Refusals of a registration, of an agent that may not act and of a call that
# names no agent are recorded one by one the first time each is made. Each
# minute, for each list, at most REFUSALS_PER_MINUTE are recorded one by one
# for names and ids no registered agent has, and at most
# AGENT_REFUSALS_PER_MINUTE for each registered agent, so a flood of the first
# kind leaves the budget of registered agents alone. A refusal already
# recorded is not recorded again while it is among the last REFUSALS_KEPT and
# younger than REFUSAL_MEMORY_SECONDS. Those not recorded one by one are
# counted, and the count is recorded at most once a minute for each list, at
# each tick and at the stop. Every such call is refused all the same.
REFUSALS_KEPT = 1024
REFUSALS_PER_MINUTE = 100
AGENT_REFUSALS_PER_MINUTE = 10
REFUSAL_MEMORY_SECONDS = 60 * 60
SUMMARY_SECONDS = 60
# The target an audit entry gives for a name or id a caller passed: the name
# as it is when it could name an agent, this word otherwise.
NOT_A_NAME = "(not a name)"
# What _audit and the permit hooks see while the kernel stores its own state:
# the kernel's name, nothing to add, and no manifest to be held to.
_OWN = (KERNEL_ACTOR, {}, None)


class UnsponsoredAgentError(KernelRefusal):
    """An agent with no manifest that checks was not registered, or may not
    act."""


class UnknownAgentError(LookupError):
    """No agent with that id is registered."""


class PermissionDeniedError(KernelRefusal):
    """A call the acting agent's manifest does not allow, or one that names
    no agent."""


def allow_unsponsored_agents(environ=None) -> bool:
    """True only when NGARI_ALLOW_UNSPONSORED_AGENTS is exactly 1."""
    env = os.environ if environ is None else environ
    return env.get(ALLOW_UNSPONSORED_ENV, "").strip() == "1"


def agent_enforcement(environ=None) -> str:
    """ "monitor" only when NGARI_AGENT_ENFORCEMENT is monitor, in any case
    and with spaces around it; "enforce" for anything else, so a misspelling
    keeps the refusals."""
    env = os.environ if environ is None else environ
    value = env.get(AGENT_ENFORCEMENT_ENV, "").strip().lower()
    return "monitor" if value == "monitor" else "enforce"


class NSBOSKernel:
    """
    Main NS-BOS Kernel class.
    Initializes and coordinates all kernel subsystems.
    """

    def __init__(self, data_dir: str | None = None):
        # Set but empty counts as unset, as in the keys, audit, state and
        # records commands: "" would otherwise be the current directory.
        data_dir = (
            data_dir
            or os.environ.get("NGARI_DATA_DIR")
            or str(Path.home() / ".ngari" / "kernel")
        )
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Owner only, as the data plane makes sovereign/: tasks, messages,
        # the registry and the twin are kept under it in plaintext unless
        # agent state encryption is on.
        _owner_only(self.data_dir)

        self.version = VERSION
        self.start_time = datetime.now(timezone.utc)
        self.running = False
        # How many entries of each kind this process has written; the log
        # itself is the record, this is a count since the process started.
        self.audited_actions: dict[str, int] = {}
        self._audited_lock = threading.Lock()
        # Monotonic, so uptime survives the wall clock moving: a board with no
        # real-time clock can boot at an old time and be set later.
        self._running_since: float | None = None
        # Message retention: None keeps every message (NGARI_RETENTION_DAYS).
        self.retention_days = retention_days()
        self.allow_unsponsored = allow_unsponsored_agents()
        self.monitor = agent_enforcement() == "monitor"
        # The agent a call is made for, as (actor, sponsor facts), while that
        # call runs: what _audit records it under.
        self._acting: contextvars.ContextVar = contextvars.ContextVar(
            "ngari_acting_agent", default=None
        )
        # The id of that agent, for a subscription to be held to it later,
        # and whether the call makes one: a subscription lasts, so an
        # approval of one call does not cover it.
        self._acting_id: contextvars.ContextVar = contextvars.ContextVar(
            "ngari_acting_agent_id", default=None
        )
        self._subscribing: contextvars.ContextVar = contextvars.ContextVar(
            "ngari_subscribing", default=False
        )
        # The ids of the agents the task whose handler is running is
        # delegated by: what an agent asks for inside it is held to them too.
        self._delegators: contextvars.ContextVar = contextvars.ContextVar(
            "ngari_delegators", default=()
        )
        # (agent id, topic, reason) of each subscription a message was last
        # held back from, so the refusal is recorded once and not per message.
        self._held_back: set[tuple] = set()
        # (list, target) of each refusal last recorded one by one, with its
        # reason and when, oldest first; for each list and budget (a
        # registered agent's name, or None for the others) the start of the
        # minute and how many were recorded one by one in it; for each list
        # how many were not since the last count, and when the last count
        # was claimed.
        self._refused: OrderedDict = OrderedDict()
        self._refusal_window: dict[str, tuple[float, int]] = {}
        self._unrecorded: dict[str, int] = {}
        self._counted_at: dict[str, float] = {}
        # Lock order: the call lock (around a call, a tick and the stop), then
        # _count_lock (one count written at a time, held while it is
        # written), then _refusal_lock (guards the four above; a leaf, held
        # only to decide, mark or subtract and never while an entry is
        # written), and the audit lock last, inside _audit. Neither is held
        # while the call lock is taken, and _skip_lock is never held with
        # either.
        self._count_lock = threading.Lock()
        self._refusal_lock = threading.Lock()
        # For each agent name, the signing time of the newest manifest this
        # kernel has accepted, in TIME_FORMAT, which sorts as time does.
        self._newest_manifest: dict[str, str] = {}
        self._last_sweep: float | None = None
        # Ticks skipped in a row because the call lock was not free, and
        # when the last tick that ran began (monotonic): recorded as one
        # tick_skipped entry when a tick next runs.
        self._ticks_skipped = 0
        self._skip_lock = threading.Lock()
        self._last_tick = time.monotonic()
        # The API service of this kernel, while one is bound (api_service),
        # and the lock its calls and tick() run under, one at a time.
        self._api_service = None
        # The gateway of this kernel, while one is built (gateway/start.py).
        self._gateway = None
        # Builds the console's socket while the settings in force say the
        # console is enabled, and ends it when they say it is not.
        self._console = ConsoleHost(self)
        self._call_lock = CallLock()
        # Applies, confirms and reverts console changes (data_plane/changes.py).
        self._changes = None
        # The PIN-only test login: whether it is on, its attempts and entries.
        self._pin_login = None

        # Initialize subsystems
        logger.info(f"Initializing {KERNEL_FULL_NAME} v{VERSION}")

        # 1. Hardware Abstraction Layer
        self.hal = create_hal()
        hw_info = self.hal.get_hardware_info()
        logger.info(f"Platform detected: {hw_info.platform.value}")
        logger.info(f"CPU: {hw_info.cpu_model} ({hw_info.cpu_cores} cores)")
        logger.info(f"Memory: {hw_info.total_memory_gb} GB")
        logger.info(f"GPU: {hw_info.gpu_model} ({hw_info.gpu_memory_gb} GB)")

        # 2. Sovereign Data Plane. Agent state encrypted under the master key
        # is counted first, so the plane never mints a key over it and stops on
        # a key that is not the one it was written under.
        agents_dir = os.path.join(data_dir, "agents")
        try:
            found = sealed_state(agents_dir, strict=True)
        except OSError as exc:
            raise KeyProviderError(
                f"cannot read the agent state: {exc.strerror}. Refusing to start: "
                "state that cannot be read may be encrypted, and no key is made "
                "while that is not known."
            ) from None
        self.data_plane = SovereignDataPlane(
            os.path.join(data_dir, "sovereign"),
            sealed_state=found["files"],
            state_key_ids=found["key_ids"],
            permit=self._permit_data,
        )
        if self.data_plane.air_gap:
            logger.info("Air gap: on")
        else:
            logger.warning(
                "Air gap: OFF (NGARI_AIR_GAP is set): %s", AIR_GAP_OFF_ALLOWS
            )
        logger.info("Sovereign Data Plane initialized")
        # The engine holds the kernel weakly, so it does not keep a dropped
        # kernel alive. Other references between the kernel's parts still do,
        # so the kernel is freed when the cycle collector runs; after that the
        # engine refuses a call before it takes the console lock, so it creates
        # nothing and reads no key, and its timer is stopped. A kernel that is
        # freed after that check is refused at the engine's first audit or key
        # read.
        audit_ref = weakref.WeakMethod(self._changes_audit)
        kernel_ref = weakref.ref(self)

        def engine_audit(action: str, actor: str, resource: str, details: dict):
            hook = audit_ref()
            if hook is None:
                raise KernelGone("the kernel is gone", "busy")
            hook(action, actor, resource, details)

        def engine_mac_key():
            kernel = kernel_ref()
            if kernel is None:
                raise KernelGone("the kernel is gone", "busy")
            return kernel.data_plane._audit_mac_key

        def engine_pinning_check(store, user, fingerprint):
            try:
                key = engine_mac_key()
            except Exception:  # noqa: BLE001 - no key, no enrolment that counts
                return "pinning"
            return pinning_check(store, user, fingerprint, key)

        self._trust = TrustChecker(self.data_plane.data_dir, mac_key=engine_mac_key)
        console_store = self.data_plane.data_dir
        self._pin_login = PinLogin(
            console_store,
            audit=engine_audit,
            mac_key=engine_mac_key,
            settings=lambda: settings_in_force(console_store, engine_mac_key()),
        )
        weakref.finalize(self, self._pin_login.close)
        self._changes = ChangeEngine(
            self.data_plane.data_dir,
            audit=engine_audit,
            alive=lambda: kernel_ref() is not None,
            mac_key=engine_mac_key,
            call_lock=self._call_lock,
            pinning_check=engine_pinning_check,
            trust_check=self._trust.trust_check,
            clock_check=make_clock_check(
                self.data_plane.data_dir, mac_key=engine_mac_key
            ),
            on_test_login=self._pin_login.enabled,
        )
        weakref.finalize(self, self._changes.close)

        # 3. Agent Runtime
        wanted = encrypt_state_enabled()
        self.agent_runtime = AgentRuntime(
            agents_dir,
            audit=self._audit,
            cipher=self.data_plane.state_cipher,
            encrypt=wanted,
            sponsor=self._sponsorship,
            permit=self._permit_for_the_runtime,
            deliver=self._deliver,
            delegation=self._delegation,
            scope=self._task_scope,
            limits=self._task_limits,
            creator=self._task_creator,
            refused=self._task_refused,
            creator_limits=self._creator_limits,
            tripped=self._task_tripped,
            release=self._task_release,
            ended=self._task_ended,
        )
        if self.allow_unsponsored:
            logger.warning(
                "%s=1: agents without a valid manifest are registered. Sponsor "
                "each agent (python -m core.kernel agents sponsor) and unset it.",
                ALLOW_UNSPONSORED_ENV,
            )
        raw = os.environ.get(AGENT_ENFORCEMENT_ENV, "").strip().lower()
        if raw not in ("", "enforce", "monitor"):
            logger.warning(
                "%s=%r is neither enforce nor monitor: calls outside an agent's "
                "manifest are refused",
                AGENT_ENFORCEMENT_ENV,
                os.environ[AGENT_ENFORCEMENT_ENV],
            )
        if self.monitor:
            logger.warning(
                "%s=monitor: a call outside an agent's manifest is recorded as "
                "agent_would_deny and let through. A suspension still holds. Unset "
                "it to refuse.",
                AGENT_ENFORCEMENT_ENV,
            )
        if self.agent_runtime.state_encryption:
            logger.info("Agent state encryption: on")
            if not wanted:
                logger.warning(
                    "NGARI_ENCRYPT_STATE is off, but agent state is already "
                    "encrypted; it stays encrypted"
                )
        logger.info("Agent Runtime initialized")

        # 4. Network Synchronization
        self.network_sync = NetworkSynchronization(os.path.join(data_dir, "sync"))
        logger.info("Network Synchronization initialized")

        token = self._acting.set(_OWN)
        try:
            self.data_plane.store_encrypted(
                "kernel_state",
                {
                    "version": VERSION,
                    "platform": hw_info.platform.value,
                    "started_at": self.start_time.isoformat(),
                    "data_dir": str(self.data_dir),
                },
            )
        finally:
            self._acting.reset(token)

    def _audit(self, action: str, resource: str, details: dict) -> None:
        """Write one keyed entry for something the kernel did, after the state
        it describes is on disk. Nothing in details is a payload, a result,
        an error text, a description or a twin value. The actor is the agent
        the caller named, or the agent whose task changed state, with its
        sponsor in the details; otherwise the kernel. A runaway trip in a task
        of a registered agent pauses the agent first (_paused_by_trip)."""
        if action == "runaway_tripped":
            details = self._paused_by_trip(resource, details)
            if details is None:
                return  # an open trip pauses the agent: no second entry
        self._record_entry(action, resource, details)

    def _audited_copy(self) -> dict:
        with self._audited_lock:
            return dict(self.audited_actions)

    def _count_action(self, action: str) -> None:
        with self._audited_lock:
            self.audited_actions[action] = self.audited_actions.get(action, 0) + 1

    def _changes_audit(
        self, action: str, actor: str, resource: str, details: dict
    ) -> None:
        """A keyed entry the change engine writes, under the actor it names."""
        self.data_plane.record(action, actor, resource, details)
        self._count_action(action)

    def _make_node_id(self) -> bool:
        """The device's node id, made at the first start and recorded. False,
        with an error logged, when node.json cannot be used: the kernel goes
        on, and no console change applies without a node id."""
        try:
            ensure_node(
                self.data_plane.data_dir,
                lambda node: self._changes_audit("node_id_created", "kernel", node, {}),
            )
        except NodeIdError:
            logger.error("node.json cannot be used: no console change applies")
            return False
        return True

    def _recover_console_changes(self) -> None:
        """What a start settles for the console's change engine: versions no
        entry backs, a pointer or hold the entries do not support, a change
        that was pending confirm. A failure is logged and the kernel goes on:
        the engine then refuses every apply."""
        store = self.data_plane.data_dir
        if console_dir(store).exists() or changes_dir(store).exists():
            try:
                self._changes.recover()
            except Exception as exc:  # noqa: BLE001 - the kernel goes on
                logger.error("Console change recovery failed: %s", type(exc).__name__)

    def _tick_console_changes(self) -> None:
        """One pass of the change engine, outside the call lock: it takes the
        console's lock first and the call lock inside it."""
        store = self.data_plane.data_dir
        if not (console_dir(store).exists() or changes_dir(store).exists()):
            return
        try:
            self._changes.tick()
        except Exception as exc:  # noqa: BLE001 - the next tick tries again
            logger.error("Console change tick failed: %s", type(exc).__name__)

    def _tick_test_login(self) -> None:
        """Turn off a test login that has ended, been switched off or is
        absent from the version in force. A failure is logged; the next tick
        tries again."""
        store = self.data_plane.data_dir
        if not console_dir(store).exists():
            return
        try:
            self._pin_login.tick()
        except Exception as exc:  # noqa: BLE001 - the next tick tries again
            logger.error("Test login tick failed: %s", type(exc).__name__)

    def _start_test_login(self) -> None:
        """At a start: a warning line and an entry while a test login is on."""
        store = self.data_plane.data_dir
        if not console_dir(store).exists():
            return
        try:
            self._pin_login.start()
        except Exception as exc:  # noqa: BLE001 - the kernel goes on
            logger.error("Test login start failed: %s", type(exc).__name__)

    def _test_login_status(self) -> dict:
        """What get_status says of the test login."""
        try:
            _number, settings = settings_in_force(
                self.data_plane.data_dir, self.data_plane._audit_mac_key
            )
            state = self._pin_login.refresh(settings)
        except Exception:  # noqa: BLE001 - settings that do not read show it off
            return {"on": False, "user": None, "expires_at": None}
        return {k: state[k] for k in ("on", "user", "expires_at")}

    def _tick_console_socket(self) -> None:
        """The console's socket, built or ended as the settings in force say,
        outside the call lock. A socket that cannot be built is logged and
        tried again later; the kernel goes on."""
        try:
            self._console.tick()
        except Exception as exc:  # noqa: BLE001 - the next tick tries again
            logger.error("Console socket tick failed: %s", type(exc).__name__)

    def _record_entry(self, action: str, resource: str, details: dict) -> None:
        if action == "task_state_changed":
            acting = self._task_owner(resource)
        else:
            acting = self._acting.get()
        actor, who = acting[:2] if acting else (KERNEL_ACTOR, {})
        self.data_plane.record(action, actor, resource, {**details, **who})
        self._count_action(action)

    def _manifest(self, config) -> tuple[dict, dict | None, Exception | None]:
        """Who answers for the agent in config, as the audit entry holds it
        (the sponsor's user id and the manifest's SHA-256), and what the
        manifest allows. When the manifest does not check, or names another
        agent type, the sponsor and manifest are None, `unsponsored` gives
        the reason, nothing is allowed, and the problem is returned too. A
        file the check cannot read (_CANNOT_RUN) and any other error in the
        check are the problem CHECK_FAILED, logged by the reason or the
        error's type alone: the text can hold a path."""
        try:
            facts = check_agent(self.data_plane.data_dir, config.name)
            if facts["agent_type"] != config.agent_type:
                raise ManifestError(
                    f"the manifest is for agent type {facts['agent_type']!r}",
                    "wrong type",
                )
            # This kernel does not go back: a manifest signed before one it
            # has already accepted for the agent is an earlier one put back.
            newest = self._newest_manifest.get(config.name, "")
            if facts["signed_at"] < newest:
                raise ManifestError(
                    f"the manifest was signed at {facts['signed_at']}, before the "
                    f"one accepted last ({newest})",
                    "superseded",
                )
            self._newest_manifest[config.name] = facts["signed_at"]
            who = {"sponsor": facts["sponsor"], "manifest": facts["sha256"]}
            return who, facts["permissions"], None
        except (ManifestError, OperatorAuthError) as exc:
            problem = exc
            if exc.reason in _CANNOT_RUN:
                logger.error("The manifest check could not run: %s", exc.reason)
                problem = ManifestError(
                    "the manifest check could not run", CHECK_FAILED
                )
        except Exception as exc:  # noqa: BLE001 - a check that cannot run refuses
            logger.error("The manifest check could not run: %s", type(exc).__name__)
            problem = ManifestError("the manifest check could not run", CHECK_FAILED)
        who = {"sponsor": None, "manifest": None, "unsponsored": problem.reason}
        return who, None, problem

    def _sponsor_facts(self, config) -> tuple[dict, Exception | None]:
        """_manifest without what the manifest allows."""
        who, _allowed, problem = self._manifest(config)
        return who, problem

    def _refuses(self, problem: Exception, config) -> bool:
        """Whether the agent in config, whose manifest does not check, is
        refused. While unsponsored agents are allowed, an agent with no
        manifest filed under its name passes: the manifest file is plainly
        not there, or the name cannot be a file name. One that has a
        manifest is held to it: a manifest that stopped checking, or could
        not be read, stops the agent, as a suspension and a check that could
        not run do. A pause refuses as any problem of an agent with a file
        name does: an agent whose name is no file name is never paused."""
        reason = getattr(problem, "reason", None)
        if not self.allow_unsponsored or reason in ("suspended", CHECK_FAILED):
            return True
        return agent_name_problem(config.name) is None and reason != "missing"

    def _sponsorship(self, config) -> dict:
        """The registry's sponsor hook: the facts for the registration's audit
        entry. An agent whose manifest does not check is refused with
        UnsponsoredAgentError, unless unsponsored agents are allowed. The
        refusal is recorded under the kernel with the problem's reason, and
        the error names the reason alone: the problem's text can hold a
        path."""
        facts, problem = self._sponsor_facts(config)
        target = _audit_name(config.name)
        if (
            problem is not None
            and self._refuses(problem, config)
            and not self._monitored("register", target, problem.reason)
        ):
            registered = self.agent_runtime.registry.find_by_name(config.name)
            self._deny_once(
                "register", target, problem.reason, agent=registered is not None
            )
            if problem.reason == "suspended":
                how = (
                    "An operator lifts a suspension with "
                    "`python -m core.kernel agents resume`."
                )
            else:
                how = (
                    "Sponsor it with "
                    "`python -m core.kernel agents sponsor`, or set "
                    f"{ALLOW_UNSPONSORED_ENV}=1 to register agents without a "
                    "manifest."
                )
            raise UnsponsoredAgentError(
                f"agent {target!r} is not registered ({problem.reason}). {how}"
            )
        with self._refusal_lock:
            self._refused.pop(("register", target), None)
        return facts

    def _acting_as(self, agent_id: str) -> tuple[str, dict]:
        """The audit actor and sponsor facts for an agent that acts: the
        caller named it with `by`. An id that is not registered is refused,
        and so is an agent whose manifest does not check, unless
        unsponsored agents are allowed; that refusal, and in monitor mode the
        entry that lets it through, is recorded under the agent, and the
        error names the reason alone. An unknown id is recorded under the
        kernel, and the error does not repeat it."""
        state = (
            self.agent_runtime.registry.get_agent(agent_id)
            if isinstance(agent_id, str)
            else None
        )
        if state is None:
            self._deny_once("act", _audit_name(agent_id), "unknown agent")
            raise UnknownAgentError("no agent with that id is registered")
        name = state.config.name
        facts, allowed, problem = self._manifest(state.config)
        if problem is not None and self._refuses(problem, state.config):
            token = self._acting.set((f"{AGENT_ACTOR}{name}", facts, None))
            try:
                let_through = self._monitored("act", name, problem.reason)
                if not let_through:
                    self._deny_once("act", name, _refusal(facts), agent=True)
            finally:
                self._acting.reset(token)
            if not let_through:
                if problem.reason == "suspended":
                    how = "An operator lifts a suspension with `agents resume`."
                elif problem.reason == PAUSED:
                    how = "A person releases a runaway trip with `agents release`."
                else:
                    how = "Sponsor it with `python -m core.kernel agents sponsor`."
                raise UnsponsoredAgentError(
                    f"agent {_audit_name(name)!r} may not act ({problem.reason}). {how}"
                )
        else:
            with self._refusal_lock:
                self._refused.pop(("act", name), None)
        return f"{AGENT_ACTOR}{name}", facts, allowed

    def _permit(self, kind: str, target) -> None:
        """The runtime's permit hook: refuse, and record the refusal, unless
        the agent that acts may do this. Its manifest must list the target
        under kind: the topic for publish and subscribe, the name of the
        agent a task is for under tasks_for. A call that names no agent, and
        an agent with no manifest, pass only while unsponsored agents are
        allowed; the agents a task is delegated by hold the agent to what
        they hold either way."""
        if kind == "run":
            self._permit_run(target)
            return
        acting = self._acting.get()
        # First: a call let through with no agent named or no manifest is
        # still held to the agents its task is delegated by.
        reason = self._delegators_refuse(kind, target)
        if reason is not None and not self._monitored(kind, target, reason):
            self._deny(kind, target, reason)
            raise PermissionDeniedError(
                f"{acting[0] if acting else KERNEL_ACTOR} may not do this: the task "
                f"it runs for is delegated by an agent that does not hold it ({reason})"
            )
        if acting is None:
            if self.allow_unsponsored or self._monitored(
                kind, target, "no agent named"
            ):
                return
            self._deny_once(kind, str(target)[:256], "no agent named")
            raise PermissionDeniedError(
                f"this call needs the agent that acts (by=AGENT_ID) and its "
                f"{kind} permission"
            )
        actor, who, allowed = acting
        if allowed is None:
            return  # no manifest, and unsponsored agents are allowed
        if kind == "data":
            if not any(target.startswith(prefix) for prefix in allowed[kind]):
                if self._granted(actor, who, kind, target) or self._monitored(
                    kind, target, "not listed"
                ):
                    return
                self._deny_unlisted(actor, who, kind, target)
                raise PermissionDeniedError(
                    f"{actor} may not do this: no prefix in its manifest's data "
                    f"covers {_audit_name(target)!r}"
                )
            return
        name = target
        if kind == "tasks_for":
            state = self.agent_runtime.registry.get_agent(target)
            if state is None:
                if self._monitored(kind, target, "unknown agent"):
                    return
                self._deny(kind, target, "unknown agent")
                raise PermissionDeniedError(
                    f"{actor} may not create a task for {_audit_name(target)!r}: no agent with "
                    "that id is registered"
                )
            name = state.config.name
        if not isinstance(name, str) or name not in allowed[kind]:
            if self._granted(actor, who, kind, name) or self._monitored(
                kind, name, "not listed"
            ):
                return
            self._deny_unlisted(actor, who, kind, name)
            raise PermissionDeniedError(
                f"{actor} may not do this: {_audit_name(name)!r} is not in its manifest's {kind}"
            )

    def _permit_for_the_runtime(self, kind: str, target):
        """The runtime's permit hook: _permit, and for a subscription the id
        of the agent that made it, which the bus hands back with every
        message (_deliver)."""
        self._permit(kind, target)
        return self._acting_id.get() if kind == "subscribe" else None

    def _granted(self, actor: str, who: dict, kind: str, target) -> bool:
        """Whether an operator approved this one call: a grant for exactly
        this agent, list and target under its present manifest is used up
        and recorded. The agent acts under the grant, not under its
        manifest. A grant the audit log shows as used lets nothing through,
        whatever files say: the log's entries are keyed, the files are not.
        An error while the grant is looked at refuses the call and records
        it as CHECK_FAILED."""
        if self._subscribing.get():
            return False
        try:
            return self._use_grant(actor, who, kind, target)
        except Exception as exc:  # noqa: BLE001 - a grant that cannot be checked refuses
            logger.error("The grant check could not run: %s", type(exc).__name__)
        self._deny(kind, target, CHECK_FAILED)
        raise PermissionDeniedError(f"{actor} may not do this: the grant check failed")

    def _use_grant(self, actor: str, who: dict, kind: str, target) -> bool:
        name, manifest = actor[len(AGENT_ACTOR) :], who.get("manifest")
        if isinstance(target, str) and isinstance(manifest, str):
            rid = request_id(name, kind, target, manifest)
            if self.data_plane.audit_holds("agent_grant_used", "request", rid):
                set_aside_grant(self.data_plane.data_dir, rid)
                return False
        grant = use_grant(self.data_plane.data_dir, name, kind, target, manifest)
        if grant is None:
            return False
        self._audit("agent_grant_used", kind, {"target": target, **grant})
        return True

    def _deny_unlisted(self, actor: str, who: dict, kind: str, target) -> None:
        """Record a call the manifest does not list, and file it as a request
        an operator can approve; the entry names the request when one was
        filed."""
        request = file_request(
            self.data_plane.data_dir, actor[len(AGENT_ACTOR) :], kind, target,
            who.get("manifest"),
        )  # fmt: skip
        details = {"target": str(target)[:256], "reason": "not listed"}
        if request:
            details["request"] = request
        self._audit("agent_denied", kind, details)

    def _permit_run(self, agent_id) -> None:
        """Refuse, and record, the run of a task whose agent may not act: an
        id that is not registered, or an agent whose manifest does not check.
        Both pass while unsponsored agents are allowed, except an agent a
        person suspended."""
        known = isinstance(agent_id, str)
        state = self.agent_runtime.registry.get_agent(agent_id) if known else None
        if state is None:
            if self.allow_unsponsored or self._monitored(
                "run", agent_id, "unknown agent"
            ):
                self._permit_run_delegated(
                    _audit_name(agent_id) if known else "-",
                    {"sponsor": None, "manifest": None, "unsponsored": None},
                    registered=False,
                )
                return
            self._deny("run", agent_id, "unknown agent")
            raise PermissionDeniedError("the task is for no registered agent")
        who, _allowed, problem = self._manifest(state.config)
        if problem is None or not self._refuses(problem, state.config):
            self._permit_run_delegated(state.config.name, who)
            return
        reason = _refusal(who)
        if reason == PAUSED:
            # Recorded as a refusal of the agent that may not act, folded
            # into one count a minute when repeated (_deny_once).
            token = self._acting.set((f"{AGENT_ACTOR}{state.config.name}", who, None))
            try:
                self._deny_once("run", state.config.name, PAUSED, agent=True)
            finally:
                self._acting.reset(token)
            raise AgentPaused(
                f"agent {_audit_name(state.config.name)!r} is paused by a runaway trip"
            )
        if self._monitored("run", state.config.name, reason):
            self._permit_run_delegated(state.config.name, who)
            return
        self._deny_as(state.config.name, who, "run", state.config.name, reason)
        raise PermissionDeniedError(
            f"agent {_audit_name(state.config.name)!r} may not act"
        )

    def _permit_run_delegated(
        self, name: str, who: dict, registered: bool = True
    ) -> None:
        """Refuse, and record, the run of a task whose agent may act when an
        agent the task is delegated by is stopped (_delegator_stopped): a
        paused delegator leaves the task pending, as the agent's own pause
        does (AgentPaused); a suspended or unknown one, or a check that could
        not run, refuses it. The run of a task for an agent that is not
        registered is recorded under the kernel, as every refusal of an
        unknown agent is."""
        stopped = self._delegator_stopped(self._delegators.get())
        if stopped is None:
            return
        reason, delegator = stopped
        if reason == "delegator unknown" and self._monitored("run", name, reason):
            return
        if reason == "delegator paused":
            if registered:
                token = self._acting.set((f"{AGENT_ACTOR}{name}", who, None))
                try:
                    self._deny_once("run", name, reason, agent=True)
                finally:
                    self._acting.reset(token)
            else:
                token = self._acting.set(None)  # recorded under the kernel
                try:
                    self._deny_once("run", name, reason)
                finally:
                    self._acting.reset(token)
            raise AgentPaused(
                f"agent {_audit_name(name)!r} waits: the agent {delegator!r} that "
                "delegated its task is paused by a runaway trip"
            )
        if registered:
            self._deny_as(name, who, "run", name, reason)
        else:
            token = self._acting.set(None)  # recorded under the kernel
            try:
                self._deny("run", name, reason)
            finally:
                self._acting.reset(token)
        raise PermissionDeniedError(f"agent {_audit_name(name)!r} may not act")

    def _permit_data(self, kind: str, key: str) -> tuple[str, dict] | None:
        """The data plane's permit hook: _permit, then the agent and sponsor
        to record the call under, or None for the kernel's own state and for
        a call that named no agent."""
        self._permit(kind, key)
        acting = self._acting.get()
        return None if acting is None or acting is _OWN else acting[:2]

    def _delegation(self) -> list:
        """The agents a task created now is delegated by: those whose
        delegated task this call runs in, then the agent that creates it."""
        chain = list(self._delegators.get())
        acting = self._acting_id.get()
        if isinstance(acting, str) and acting:
            chain.append(acting)
        return chain

    @contextlib.contextmanager
    def _task_scope(self, task):
        """Run a task's handler with the agents it is delegated by in view, so
        that what an agent asks for inside it is held to them as well."""
        token = self._delegators.set(tuple(task.delegated_by))
        try:
            yield
        finally:
            self._delegators.reset(token)

    def _creator_limits(self, agent_id) -> dict:
        """The scheduler's creator_limits hook: _task_limits, with a refusal
        recorded with resource `task`, as create_task refuses."""
        return self._task_limits(agent_id, "task")

    def _task_limits(self, agent_id, kind: str = "run") -> dict:
        """The scheduler's limits hook: the task limits of the agent with
        that id, as its manifest signs them over the kernel defaults. A
        version 1 manifest gives the defaults, and so does an agent with no
        manifest, an id no agent has, or a manifest that does not check,
        which act only while unsponsored agents are allowed or in monitor
        mode: no agent is ever unlimited. A suspension, a manifest the check
        cannot read and an error in the check refuse with
        PermissionDeniedError, recorded under the agent with resource kind:
        a refused run, or a refused task for the agent that creates one."""
        state = (
            self.agent_runtime.registry.get_agent(agent_id)
            if isinstance(agent_id, str)
            else None
        )
        if state is None:
            return {}
        name = state.config.name
        try:
            return task_limits(self.data_plane.data_dir, name)
        except (ManifestError, OperatorAuthError) as exc:
            reason = exc.reason
            if reason in _CANNOT_RUN:
                logger.error("The manifest check could not run: %s", reason)
                reason = CHECK_FAILED
            elif reason == PAUSED:
                raise AgentPaused(
                    f"agent {_audit_name(name)!r} is paused by a runaway trip"
                ) from None
            elif reason != "suspended":
                return {}
        except Exception as exc:  # noqa: BLE001 - a check that cannot run refuses
            logger.error("The manifest check could not run: %s", type(exc).__name__)
            reason = CHECK_FAILED
        who = {"sponsor": None, "manifest": None, "unsponsored": reason}
        self._deny_as(name, who, kind, name, reason)
        raise PermissionDeniedError(f"agent {_audit_name(name)!r} may not act")

    def _task_creator(self) -> str | None:
        """The scheduler's creator hook: the id of the agent the call that
        creates a task names, or None."""
        acting = self._acting_id.get()
        return acting if isinstance(acting, str) and acting else None

    def _task_refused(self, reason: str, kind: str = "task", agent_id=None) -> None:
        """The scheduler's refused hook: record a task create_task refuses,
        resource `task`, under the agent that asked for it and against that
        agent's own budget, or under the kernel with the target - when the
        call named no agent (_deny_once). A refused run (kind run) is
        recorded under the agent the task is for, with its sponsor facts and
        against its own budget whoever asked for the run, or under the kernel
        when no agent has its id."""
        if kind == "run":
            state = (
                self.agent_runtime.registry.get_agent(agent_id)
                if isinstance(agent_id, str)
                else None
            )
            if state is None:
                self._deny_once("run", "-", reason)
                return
            name = state.config.name
            who = self._sponsor_facts(state.config)[0]
            token = self._acting.set((f"{AGENT_ACTOR}{name}", who, None))
            try:
                self._deny_once("run", name, reason, agent=True)
            finally:
                self._acting.reset(token)
            return
        acting = self._acting.get()
        if acting is None or acting is _OWN:
            self._deny_once("task", "-", reason)
        else:
            self._deny_once("task", acting[0][len(AGENT_ACTOR) :], reason, agent=True)

    def _delegators_refuse(self, kind: str, target) -> str | None:
        """Why an action must be refused although the agent that acts may do
        it: one of the agents the task it runs for is delegated by does not
        hold it. The reason is None when each of them holds it, or when there
        are none. An agent that has no manifest and is allowed to have none
        holds everything, as it does when it acts itself."""
        for agent_id in self._delegators.get():
            state = self.agent_runtime.registry.get_agent(agent_id)
            if state is None:
                return "delegator unknown"
            _who, allowed, problem = self._manifest(state.config)
            if problem is not None:
                if problem.reason == "suspended":
                    return "delegator suspended"
                if problem.reason == PAUSED:
                    return "delegator paused"
                if problem.reason == CHECK_FAILED:
                    return CHECK_FAILED
                if self._refuses(problem, state.config):
                    return "delegator not sponsored"
                continue
            if kind == "data":
                held = any(str(target).startswith(p) for p in allowed["data"])
            elif kind == "tasks_for":
                named = self.agent_runtime.registry.get_agent(target)
                held = named is not None and named.config.name in allowed[kind]
            else:
                held = isinstance(target, str) and target in allowed[kind]
            if not held:
                return "not held by delegator"
        return None

    def _monitored(self, kind: str, target, reason: str) -> bool:
        """In monitor mode, record a call that would be refused and say it
        goes on: True. False where it is refused: with enforcement on, and for
        a suspension, which a person decided and monitoring does not lift,
        and for a check that could not run, which says nothing of what the
        manifest allows."""
        if not self._monitor_lets_through(reason):
            return False
        self._audit(
            "agent_would_deny", kind, {"target": str(target)[:256], "reason": reason}
        )
        return True

    def _monitor_lets_through(self, reason: str) -> bool:
        """Whether monitor mode lets a call refused for reason go on."""
        return self.monitor and reason not in (
            "suspended", "delegator suspended", PAUSED, "delegator paused",
            CHECK_FAILED,
        )  # fmt: skip

    def _monitored_once(
        self, kind: str, target: str, reason: str, delegator: str
    ) -> bool:
        """_monitored for a call made again and again: the entry is recorded
        once per REFUSAL_MEMORY_SECONDS for the same kind, target, reason and
        delegator, under the memory _deny_once keeps, and the call goes on
        every time. The memory is marked only once the entry is written."""
        if not self._monitor_lets_through(reason):
            return False
        mark = f"would {reason} {delegator}"
        key = (kind, target)
        now = time.monotonic()
        with self._refusal_lock:
            last = self._refused.get(key)
            if (
                last is not None
                and last[0] == mark
                and now - last[1] < REFUSAL_MEMORY_SECONDS
            ):
                return True
        self._monitored(kind, target, reason)
        with self._refusal_lock:
            self._refused[key] = (mark, now)
            if len(self._refused) > REFUSALS_KEPT:
                self._refused.popitem(last=False)
        return True

    def _deny(self, kind: str, target, reason: str) -> None:
        """Record a refused call under the agent that made it, or the kernel
        when it named none."""
        self._audit(
            "agent_denied", kind, {"target": str(target)[:256], "reason": reason}
        )

    def _deny_once(
        self, kind: str, target: str, reason: str, agent: bool = False
    ) -> None:
        """Record a refusal of a registration, of an agent that may not act
        or of a call that names no agent, under the agent or kernel acting,
        unless the same refusal was recorded last for this list and target
        within REFUSAL_MEMORY_SECONDS, or this minute's budget is used up:
        the target's own when agent is True (a registered agent), the one
        shared by every other target otherwise. Those are counted instead,
        and the count is recorded once a minute (_record_count). A refusal is
        marked recorded only once its entry is written."""
        now = time.monotonic()
        key = (kind, target)
        budget = (kind, target if agent else None)
        limit = AGENT_REFUSALS_PER_MINUTE if agent else REFUSALS_PER_MINUTE
        due = False
        with self._refusal_lock:
            start, written = self._refusal_window.get(budget, (now, 0))
            if now - start >= SUMMARY_SECONDS:
                start, written = now, 0
            last = self._refused.get(key)
            repeat = (
                last is not None
                and last[0] == reason
                and now - last[1] < REFUSAL_MEMORY_SECONDS
            )
            counted = repeat or written >= limit
            if counted:
                self._unrecorded[kind] = self._unrecorded.get(kind, 0) + 1
                at = self._counted_at.get(kind)
                due = at is None or now - at >= SUMMARY_SECONDS
                if due:
                    self._counted_at[kind] = now
            else:
                self._refusal_window[budget] = (start, written + 1)
        if counted:
            if due:
                self._record_count(kind)
            return
        self._deny(kind, target, reason)
        with self._refusal_lock:
            self._refused[key] = (reason, now)
            if len(self._refused) > REFUSALS_KEPT:
                self._refused.popitem(last=False)

    def _record_counts(self) -> None:
        """Record every count not yet recorded: at each tick and at the stop."""
        with self._refusal_lock:
            kinds = list(self._unrecorded)
        for kind in kinds:
            self._record_count(kind)

    def _record_count(self, kind: str) -> None:
        """Record, under the kernel, how many refusals for kind were not
        recorded one by one since the last count, if any, then take that
        many off the count: an entry that is not written raises and leaves
        the count as it was, and a refusal counted meanwhile is kept for the
        next entry."""
        with self._count_lock:
            with self._refusal_lock:
                count = self._unrecorded.get(kind, 0)
            if not count:
                return
            token = self._acting.set(None)
            try:
                self._audit("agent_denied", kind, {"reason": "counted", "count": count})
            finally:
                self._acting.reset(token)
            with self._refusal_lock:
                left = self._unrecorded.pop(kind, 0) - count
                if left > 0:
                    self._unrecorded[kind] = left

    def _deny_as(self, name: str, who: dict, kind: str, target, reason: str) -> None:
        """_deny recorded under the agent with that name and its sponsor
        facts, for a refusal made before the agent acts."""
        token = self._acting.set((f"{AGENT_ACTOR}{name}", who, None))
        try:
            self._deny(kind, target, reason)
        finally:
            self._acting.reset(token)

    def _agent_of(self, task) -> str | None:
        """The name of the registered agent a task is for, or None."""
        agent_id = getattr(task, "agent_id", None)
        if not isinstance(agent_id, str):
            return None
        state = self.agent_runtime.registry.get_agent(agent_id)
        return None if state is None else state.config.name

    def _limit_source(self, task, name: str, limit: str) -> str:
        """Where a task's limit came from: a release that raised it, the
        agent's signed manifest, or the kernel's default, which an agent
        whose manifest does not check runs under."""
        if isinstance(task.extended, dict) and limit in task.extended:
            return "extended"
        try:
            signed = check_agent(self.data_plane.data_dir, name)["limits"] or {}
        except Exception:  # noqa: BLE001 - no signed limit, so the default ran
            return "default"
        return "manifest" if limit in signed else "default"

    def _pause(self, task, name: str, trip: dict) -> tuple[str | None, bool]:
        """Pause the agent with that name for a trip of task: its pause
        record is filed (agent_manifest.file_pause) with a new random trip
        id and the trip's fixed words and numbers. The trip id and True when
        filed now; the id of the open trip that pauses it already, or None
        when that record has none, and False. ValueError for a name that
        cannot be a file name: such an agent cannot be paused."""
        if agent_name_problem(name):
            raise ValueError("the agent's name is not a file name")
        store = self.data_plane.data_dir
        found = pause(store, name)
        if found is None:
            record = {
                "version": PAUSE_VERSION,
                "trip": secrets.token_hex(8),
                "agent": name,
                "task": str(task.task_id),
                "reason": str(trip["reason"]),
                "limit": str(trip["limit"]),
                "count": trip["count"],
                "value": trip["value"],
                "source": self._limit_source(task, name, str(trip["limit"])),
                "paused_at": datetime.now(timezone.utc).strftime(TIME_FORMAT),
            }
            if file_pause(store, record):
                logger.warning(
                    "Runaway trip %s: agent %s is paused (reason=%s limit=%s); a "
                    "person releases it with `agents release`",
                    record["trip"], name, record["reason"], record["limit"],
                )  # fmt: skip
                return record["trip"], True
            found = pause(store, name) or {}
        trip_id = found.get("trip")
        return (trip_id if isinstance(trip_id, str) else None), False

    def _paused_by_trip(self, task_id, details: dict) -> dict | None:
        """The details of a runaway_tripped entry for a trip in task_id. When
        the task is for a registered agent, the agent is paused first, and
        the details gain the trip id and the agent's name: the pause file is
        on disk before the entry. None when an open trip pauses the agent
        already: that trip stands, and no entry is written. A pause that
        cannot be filed is logged by the error's type, and the entry is
        written as it is."""
        tasks = self.agent_runtime.scheduler.tasks
        task = tasks.get(task_id) if isinstance(task_id, str) else None
        name = self._agent_of(task)
        if name is None:
            return details
        try:
            trip, new = self._pause(task, name, details)
        except Exception as exc:  # noqa: BLE001 - the trip is recorded all the same
            logger.error("The agent could not be paused: %s", type(exc).__name__)
            return details
        if not new:
            return None
        return {**details, "trip": trip, "agent": name}

    def _task_tripped(self, task) -> str | None:
        """The scheduler's tripped hook, for a task its guard holds: the id
        of the trip that pauses the task's agent. A trip no manager recorded
        (the handler's own guard, or a manager built without this kernel's
        audit hook) pauses the agent here and is recorded as runaway_tripped,
        file first. None for a task of no registered agent: it is held, and
        there is no agent to pause."""
        name = self._agent_of(task)
        if name is None:
            return None
        trip, new = self._pause(task, name, task.held)
        if new:
            details = {
                key: task.held[key] for key in ("reason", "limit", "count", "value")
            }
            self._record_entry(
                "runaway_tripped",
                str(task.task_id),
                {**details, "trip": trip, "agent": name},
            )
        return trip

    def _task_release(self, task) -> dict | None:
        """The scheduler's release hook: the release a person filed for the
        trip that holds task (`agents release`), or None while there is
        none. The record is read as the other agent records are, and one
        that does not have its shape is ValueError: the task stays held. A
        raised ceiling goes only to the task the record names; another task
        held under the trip resumes without it, and a ceiling it passed
        trips it again."""
        trip = task.held.get("trip")
        if not isinstance(trip, str) or not TRIP_ID.fullmatch(trip):
            return None
        path = release_path(self.data_plane.data_dir, trip)
        if plainly_absent(path):
            return None
        record = strict_json(read_record(path))
        if not isinstance(record, dict) or record.get("trip") != trip:
            raise ValueError("a release record names another trip")
        outcome, key, more = (
            record.get("outcome"), record.get("extend"), record.get("extend_by")
        )  # fmt: skip
        if outcome not in ("resumed", "ended"):
            raise ValueError("a release record gives no outcome")
        if key is not None and (
            outcome != "resumed"
            or key not in CEILINGS
            or type(more) is not int
            or not 1 <= more <= TASK_LIMITS[key][1]
        ):
            raise ValueError("a release record raises no ceiling it may")
        if record.get("task") != str(task.task_id):
            # The operator signed the raise for one task: another task held
            # under the same trip resumes without it.
            key, more = None, None
        return {"outcome": outcome, "extend": key, "extend_by": more}

    def _task_ended(self, task) -> dict | None:
        """The scheduler's ended hook: the end a person filed for task, held
        with no trip (`agents end-held`), as its reason and since, or None
        while there is none. The record is read as the release records are,
        and one that does not have its shape is ValueError: the task stays
        held. It only ends the task: the scheduler gives no way from it to
        pending."""
        task_id = str(task.task_id)
        if not TASK_ID.fullmatch(task_id):
            return None
        return ended_record(self.data_plane.data_dir, task_id)

    def _refuse_paused_task(self, task_id: str) -> None:
        """The inference manager's paused hook: refuse, before any engine
        request, a request made in a task of an agent that is suspended or
        that a runaway trip paused, and record it as the agent's refusal,
        folded into one count a minute when repeated (_deny_once). A
        suspension or a pause that cannot be told refuses as a check that
        could not run."""
        task = self.agent_runtime.scheduler.tasks.get(task_id)
        if task is None:
            return
        name = self._agent_of(task)
        registered = name is not None and not agent_name_problem(name)
        delegator = None
        who = {"sponsor": None, "manifest": None, "unsponsored": None}
        if not registered:
            # No registered agent to check: the agents that delegated the
            # task still stop its requests, recorded under the kernel.
            name = name if name is not None else task.agent_id
            stopped = self._delegator_stopped(getattr(task, "delegated_by", None))
            if stopped is None:
                return
            reason, delegator = stopped
            if reason == "delegator unknown" and self._monitored_once(
                "act", name, reason, str(delegator)
            ):
                return
        else:
            try:
                if suspension(self.data_plane.data_dir, name) is not None:
                    reason = "suspended"
                else:
                    stopped = pause(self.data_plane.data_dir, name)
                    reason = None if stopped is None else PAUSED
            except Exception as exc:  # noqa: BLE001 - a check that cannot run refuses
                logger.error(
                    "The suspension or pause check could not run: %s",
                    type(exc).__name__,
                )
                reason = CHECK_FAILED
            who = {"sponsor": None, "manifest": None, "unsponsored": reason}
            if reason is None:
                stopped = self._delegator_stopped(getattr(task, "delegated_by", None))
                if stopped is None:
                    return
                reason, delegator = stopped
                if reason == "delegator unknown" and self._monitored_once(
                    "act", name, reason, str(delegator)
                ):
                    return
                state = self.agent_runtime.registry.get_agent(task.agent_id)
                if state is not None:
                    who = self._manifest(state.config)[0]
        if registered:
            token = self._acting.set((f"{AGENT_ACTOR}{name}", who, None))
            try:
                self._deny_once("act", name, reason, agent=True)
            finally:
                self._acting.reset(token)
        else:
            token = self._acting.set(None)  # recorded under the kernel
            try:
                self._deny_once("act", _audit_name(name), reason)
            finally:
                self._acting.reset(token)
        if reason in ("suspended", "delegator suspended"):
            how = "an operator lifts a suspension with `agents resume`"
        elif reason in (PAUSED, "delegator paused"):
            how = "a person releases a runaway trip with `agents release`"
        elif reason == "delegator unknown":
            how = "the agent that delegated it is not registered"
        else:
            how = "the check could not run"
        by = f" (the agent {delegator!r} delegated its task)" if delegator else ""
        raise PermissionDeniedError(
            f"agent {_audit_name(name)!r} may not act ({reason}){by}; {how}"
        )

    def _delegator_stopped(self, delegated_by) -> tuple[str, str] | None:
        """(reason, the agent's name) of the first agent in delegated_by that
        is suspended or paused, worded as _delegators_refuse words it, or
        whose state cannot be told; None when none is. The list is
        MAX_DELEGATION ids at most (the task file does not load with more)."""
        if delegated_by and (
            not isinstance(delegated_by, (list, tuple))
            or not all(isinstance(item, str) and item for item in delegated_by)
        ):
            # Not a list of agent ids: a check that cannot run, which
            # monitor mode does not lift.
            return CHECK_FAILED, "-"
        for agent_id in delegated_by or ():
            state = self.agent_runtime.registry.get_agent(agent_id)
            if state is None:
                return "delegator unknown", _audit_name(agent_id)
            _who, _allowed, problem = self._manifest(state.config)
            reason = getattr(problem, "reason", None)
            shown = _audit_name(state.config.name)
            if reason == "suspended":
                return "delegator suspended", shown
            if reason == PAUSED:
                return "delegator paused", shown
            if reason == CHECK_FAILED:
                return CHECK_FAILED, shown
        return None

    def _task_owner(self, task_id: str) -> tuple[str, dict] | None:
        """The actor and sponsor facts of the agent a task belongs to, or None
        when the task or its agent is not known, or while the runtime is
        still being built (a hold the load of tasks.json sets is recorded
        under the kernel). Nothing is refused here: a state change that
        happened is recorded with what is true of the agent now."""
        runtime = getattr(self, "agent_runtime", None)
        if runtime is None:
            return None
        task = runtime.scheduler.tasks.get(task_id)
        if task is None or not isinstance(task.agent_id, str):
            return None
        state = runtime.registry.get_agent(task.agent_id)
        if state is None:
            return None
        return f"{AGENT_ACTOR}{state.config.name}", self._sponsor_facts(state.config)[0]

    def _twin(self, key: str, value) -> None:
        """Set a twin value and record it, unless it already holds that value:
        an unchanged registration or a repeat start changes nothing."""
        if self.network_sync.get_twin_value(key) == value:
            return
        self.network_sync.update_twin(key, value)
        self._audit("twin_updated", key, {})

    def start(self):
        """Start the kernel. A second call while running does nothing: it is
        not another boot to record, and the uptime runs on."""
        if self.running:
            return
        self.running = True
        self._running_since = time.monotonic()
        try:
            self._make_node_id()
            self._audit(
                "kernel_started",
                VERSION,
                {
                    "platform": self.hal.get_hardware_info().platform.value,
                    "agents": len(self.agent_runtime.registry.list_agents()),
                    "agents_sponsored": self._sponsored_agents(),
                    "unsponsored_agents_allowed": self.allow_unsponsored,
                    "agent_enforcement": "monitor" if self.monitor else "enforce",
                },
            )
        except BaseException:
            # Not started until the boot is recorded: a retry, once the disk
            # has room again, starts the kernel instead of doing nothing.
            self.running = False
            self._running_since = None
            raise
        self._recover_console_changes()
        self._start_test_login()
        self._tick_console_socket()
        self.agent_runtime.start()
        logger.info(f"{KERNEL_FULL_NAME} v{VERSION} started")
        self._expire_messages()

        self._twin("kernel.version", VERSION)
        self._twin("kernel.status", "running")

    SWEEP_SECONDS = 24 * 60 * 60
    # How long stop() waits for the call lock once the API service is off.
    CALL_LOCK_SECONDS = 30.0

    def _expire_messages(self) -> None:
        """One retention sweep, if retention is set. A failure is logged and
        the kernel goes on; the next sweep tries again."""
        if self.retention_days is None:
            return
        self._last_sweep = time.monotonic()
        try:
            self.agent_runtime.comm.expire(self.retention_days)
        except (OSError, ValueError) as exc:
            logger.error("Message retention sweep failed: %s", type(exc).__name__)

    def tick(self) -> None:
        """Called from the run loop: a retention sweep once a day, timed on
        the monotonic clock so a wall clock that is set does not trigger one,
        a signed audit checkpoint when one is due, and the rotation of a key
        that has reached its age. It runs under the lock the API service's
        calls run under, so a call and a tick never overlap. In the thread
        that holds that lock it is refused (_refuse_inside_a_call), and a
        lock not taken within CALL_LOCK_SECONDS raises CallLockBusy with
        TICK_WAITED, does nothing and is counted; the next tick that runs
        writes one tick_skipped entry with the count and the seconds since
        the last tick that ran."""
        self._refuse_inside_a_call()
        self._tick_console_changes()
        self._tick_test_login()
        self._tick_console_socket()
        if not self._call_lock.acquire(timeout=self.CALL_LOCK_SECONDS):
            with self._skip_lock:
                self._ticks_skipped += 1
            logger.error(TICK_WAITED)
            raise CallLockBusy(TICK_WAITED)
        try:
            now = time.monotonic()
            self._record_skipped_ticks(now)
            self._last_tick = now
            try:
                self._record_counts()
            except Exception as exc:  # noqa: BLE001 - the tick goes on
                logger.error(
                    "Cannot record the counted refusals: %s", type(exc).__name__
                )
            if self._last_sweep is not None and (
                time.monotonic() - self._last_sweep >= self.SWEEP_SECONDS
            ):
                self._expire_messages()
            self.data_plane.checkpoint_if_due()
            self.data_plane.rotate_keys_if_due()
        finally:
            self._call_lock.release()

    def _record_skipped_ticks(self, now: float) -> None:
        """Write one tick_skipped entry for the ticks skipped since the last
        one was written, if any. The count written is taken off the count,
        so a tick skipped meanwhile is kept for the next entry. An entry
        that is not written raises and leaves the count as it was."""
        with self._skip_lock:
            count = self._ticks_skipped
        if not count:
            return
        self._audit(
            "tick_skipped",
            "tick",
            {"count": count, "seconds": int(now - self._last_tick)},
        )
        with self._skip_lock:
            self._ticks_skipped -= count

    def _refuse_inside_a_call(self) -> None:
        """Refuse tick() and stop() in the thread that holds the call lock,
        as a call of the API service does while it runs: a tick there would
        wait for ever, and a stop would end the service from inside one of
        its own calls. It holds while a stop is under way too."""
        if self._call_lock.held_here():
            logger.error(INSIDE_A_CALL)
            raise RuntimeError(INSIDE_A_CALL)

    def stop(self):
        """Stop the kernel. A kernel that is not running has nothing to stop or
        record. A failing twin write or audit append is logged and shutdown
        goes on: a full disk must not stop the signal handler being put back.
        A gateway built for this kernel is ended first, then an API service
        bound to it, running or not, so no call arrives while the kernel
        stops. A gateway that fails to stop does not stop the rest, and
        leaves no socket or lock on the store. The rest of the stop runs
        under the call lock, so a call still running or a tick ends first; a
        lock not taken within CALL_LOCK_SECONDS is logged and the stop goes
        on. From inside a call of the API service it is refused."""
        self._refuse_inside_a_call()
        gateway, self._gateway = self._gateway, None
        if gateway is not None:
            try:
                gateway.stop()
            except Exception as exc:  # noqa: BLE001 - the stop goes on
                logger.error(
                    "Kernel stop: the gateway failed with %s", type(exc).__name__
                )
        try:
            self._console.stop()
        except Exception as exc:  # noqa: BLE001 - the stop goes on
            logger.error(
                "Kernel stop: the console socket failed with %s", type(exc).__name__
            )
        if self._pin_login is not None:
            self._pin_login.close()
        service, self._api_service = self._api_service, None
        if service is not None:
            service.stop()
        if not self.running:
            return
        locked = self._call_lock.acquire(timeout=self.CALL_LOCK_SECONDS)
        if not locked:
            logger.warning("Kernel stop: a call still holds the call lock")
        try:
            self._stop_locked()
        finally:
            if locked:
                self._call_lock.release()

    def _stop_locked(self) -> None:
        """The part of stop() that runs under the call lock."""
        uptime = (
            0.0
            if self._running_since is None
            else time.monotonic() - self._running_since
        )
        self.running = False
        self._running_since = None
        if self._changes is not None:
            self._changes.close()
        self.agent_runtime.stop()
        try:
            self._twin("kernel.status", "stopped")
        except Exception as exc:  # noqa: BLE001 - shutdown goes on if the twin fails
            logger.error(
                "Cannot record the stopped state in the digital twin: %s",
                type(exc).__name__,
            )
        try:
            # Ticks skipped since the last entry, so a call that held the
            # lock until the stop leaves a record of them.
            self._record_skipped_ticks(time.monotonic())
        except Exception as exc:  # noqa: BLE001 - the stop goes on
            logger.error("Cannot record the skipped ticks: %s", type(exc).__name__)
        try:
            # Then the refusals counted since the last count: both before
            # kernel_stopped, in this order.
            self._record_counts()
        except Exception as exc:  # noqa: BLE001 - the stop goes on
            logger.error("Cannot record the counted refusals: %s", type(exc).__name__)
        try:
            self._audit("kernel_stopped", VERSION, {"uptime_seconds": round(uptime, 3)})
        except OSError as exc:
            logger.error(
                "Cannot record the shutdown in the audit log: %s", type(exc).__name__
            )
        # Last, so the checkpoint covers the stop itself.
        self.data_plane.checkpoint_if_due(at_stop=True)
        logger.info(f"{KERNEL_FULL_NAME} stopped")

    def get_status(self) -> dict:
        """Get comprehensive kernel status"""
        hw_info = self.hal.get_hardware_info()

        return {
            "kernel": {
                "name": KERNEL_FULL_NAME,
                "version": VERSION,
                "status": "running" if self.running else "stopped",
                "uptime_seconds": (
                    0.0
                    if self._running_since is None
                    else time.monotonic() - self._running_since
                ),
                "audited_actions": self._audited_copy(),
                "retention_days": self.retention_days,
                "agent_enforcement": "monitor" if self.monitor else "enforce",
            },
            "hardware": {
                "platform": hw_info.platform.value,
                "cpu": hw_info.cpu_model,
                "cpu_cores": hw_info.cpu_cores,
                "memory_gb": hw_info.total_memory_gb,
                "gpu": hw_info.gpu_model,
                "gpu_memory_gb": hw_info.gpu_memory_gb,
                "storage_available_gb": hw_info.storage_available_gb,
                "storage_total_gb": hw_info.storage_total_gb,
                "gpu_utilization": self.hal.get_gpu_utilization(),
                "memory_utilization": self.hal.get_memory_utilization(),
                "cpu_utilization": self.hal.get_cpu_utilization(),
                "temperature": self.hal.get_temperature(),
                "power_watts": self.hal.get_power_consumption(),
            },
            "agents": {
                **self.agent_runtime.get_status(),
                "sponsored": self._sponsored_agents(),
            },
            "fleet": self.network_sync.get_fleet_status(),
            "data_sovereignty": self.data_plane.export_compliance_report(),
            "console": {"test_login": self._test_login_status()},
        }

    def _sponsored_agents(self) -> int:
        """How many registered agents have a manifest that checks now. A
        registered agent without one is refused when it acts under
        enforcement, so this is the number allowed to act."""
        return sum(
            self._manifest(state.config)[2] is None
            for state in self.agent_runtime.registry.list_agents()
        )

    def inference_manager(self, **options):
        """An InferenceEngineManager that records into this kernel's keyed
        audit chain: a refused model is written as model_refused and a signing
        key that has gone missing as model_key_missing. The pinned signing key
        and the signed manifest are read from this kernel's data directory
        (sovereign/models) unless models_directory is given. Other options
        (model_files) go to the manager unchanged."""
        from inference import InferenceEngineManager

        options.setdefault("models_directory", self.data_dir / "sovereign" / "models")
        paused = self._refuse_paused_task
        return InferenceEngineManager(audit=self._audit, paused=paused, **options)

    def register_agent(self, name: str, agent_type: str, description: str = "") -> str:
        """Register a new agent with the kernel"""
        config = AgentConfig(name=name, agent_type=agent_type, description=description)
        agent_id = self.agent_runtime.register_agent(config)

        self._twin(
            f"agent.{name}",
            {"agent_id": agent_id, "type": agent_type, "status": "registered"},
        )

        return agent_id

    def create_task(
        self,
        agent_id: str,
        action: str,
        payload: dict,
        priority: TaskPriority = TaskPriority.NORMAL,
        *,
        by: str | None = None,
    ) -> str:
        """Create a task for an agent. `by` is the id of the agent that asks
        for it: the audit entry is then recorded under that agent and its
        sponsor, not under the kernel."""
        with self._as(by):
            return self.agent_runtime.create_task(agent_id, action, payload, priority)

    def publish_event(self, topic: str, message: dict, *, by: str | None = None):
        """Publish an inter-agent event. `by` is the id of the agent that
        publishes it, recorded as for create_task."""
        with self._as(by):
            self.agent_runtime.publish_event(topic, message)

    @contextlib.contextmanager
    def _as(self, agent_id: str | None):
        """Record what the kernel does inside the block under the agent with
        that id, or under the kernel for None. A call made from inside the
        block, by a subscriber for example, is recorded on its own terms."""
        acting = None if agent_id is None else self._acting_as(agent_id)
        token = self._acting.set(acting)
        id_token = self._acting_id.set(agent_id)
        try:
            yield
        finally:
            self._acting_id.reset(id_token)
            self._acting.reset(token)

    def _deliver(self, callback, message: dict, topic: str, owner) -> None:
        """The runtime's deliver hook: run a subscriber as a call of its own.
        It runs inside the publisher's call, and what it does without naming
        an agent is not the publisher's doing. The subscriber gets a copy of
        the context with no agent acting; the publisher's is untouched. A
        message is held back from an agent that may not receive it now."""

        def as_its_own_call():
            self._acting.set(None)
            self._acting_id.set(None)
            if owner is None or self._may_receive(owner, topic):
                callback(message)

        contextvars.copy_context().run(as_its_own_call)

    def _may_receive(self, agent_id: str, topic: str) -> bool:
        """Whether the agent that subscribed may have a message on topic now:
        it is registered, may act, and its manifest lists the topic under
        subscribe. Checked at every message, so a suspension, a lapsed
        sponsorship or a renewed manifest takes effect at the next one. A
        refusal is recorded once, until a message gets through again."""
        state = self.agent_runtime.registry.get_agent(agent_id)
        if state is None:
            return False
        who, allowed, problem = self._manifest(state.config)
        if problem is not None and self._refuses(problem, state.config):
            reason = _refusal(who)
        elif allowed is not None and topic not in allowed["subscribe"]:
            reason = "not listed"
        else:
            self._held_back -= {
                held for held in self._held_back if held[:2] == (agent_id, topic)
            }
            return True
        if (agent_id, topic, reason) not in self._held_back:
            self._acting.set((f"{AGENT_ACTOR}{state.config.name}", who, allowed))
            self._deny("subscribe", topic, reason)
            # Only once recorded: a refusal whose entry failed is recorded
            # at the next message.
            self._held_back.add((agent_id, topic, reason))
        return False

    def subscribe_event(self, topic: str, callback, *, by: str | None = None):
        """Subscribe to an inter-agent event. `by` is the id of the agent
        that subscribes, and its manifest must list the topic: a subscription
        lasts, so an approval of one call does not make one. The callback
        gets a message only while the agent may still receive it."""
        with self._as(by):
            token = self._subscribing.set(True)
            try:
                self.agent_runtime.subscribe_event(topic, callback)
            finally:
                self._subscribing.reset(token)

    def store_data(self, key: str, value, *, by: str | None = None) -> None:
        """Store a value encrypted under key. `by` is the id of the agent
        that stores it, which needs a prefix of the key in its `data` list."""
        with self._as(by):
            self.data_plane.store_encrypted(key, value)

    def read_data(self, key: str, *, by: str | None = None):
        """The value stored under key, or None. `by` as for store_data."""
        with self._as(by):
            return self.data_plane.retrieve_decrypted(key)

    def delete_data(self, key: str, *, by: str | None = None) -> bool:
        """Delete the value under key; False if there was none. `by` as for
        store_data."""
        with self._as(by):
            return self.data_plane.delete(key)

    def permit_tool(self, tool: str, *, by: str | None = None) -> None:
        """Check that an agent may call a tool, and record that it was let
        through. An application's tool dispatcher calls this before it runs
        the tool: the kernel does not run tools itself. `by` is the id of the
        agent, which needs the tool's name in its `tools` list."""
        if not isinstance(tool, str) or not tool:
            raise TypeError("tool must be a non-empty string")
        with self._as(by):
            self._permit("tools", tool)
            self._audit("tool_permitted", tool[:256], {})

    def read_events(
        self, topic: str, limit: int = 10, *, by: str | None = None
    ) -> list[dict]:
        """Recent messages on a topic, newest first. `by` is the id of the
        agent that reads them, which needs the topic in its `subscribe`
        list."""
        with self._as(by):
            return self.agent_runtime.comm.get_messages(topic, limit)


def _audit_name(value) -> str:
    """value as the target of an audit entry: a name or id a caller passed,
    as it is when it could name an agent (agent_name_problem), NOT_A_NAME
    otherwise, so an entry never holds a caller's arbitrary text."""
    return value if agent_name_problem(value) is None else NOT_A_NAME


def _refusal(who: dict) -> str:
    """The reason a refusal of an agent whose manifest does not check is
    recorded with: a suspension and a check that could not run by name,
    any other manifest problem as not sponsored."""
    reason = who.get("unsponsored")
    return reason if reason in ("suspended", PAUSED, CHECK_FAILED) else "not sponsored"


INSTANCE_LOCK = "kernel.lock"


def _hold_instance_lock(data_dir: Path):
    """The open, exclusively locked kernel.lock with this pid in it, or None
    if another process holds it."""
    fd = os.open(data_dir / INSTANCE_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    lock = os.fdopen(fd, "r+")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        return None
    lock.truncate(0)
    lock.write(f"{os.getpid()}\n")
    lock.flush()
    return lock


def _lock_holder(data_dir: Path) -> str | None:
    """The pid the running kernel wrote into kernel.lock, if readable."""
    try:
        text = (data_dir / INSTANCE_LOCK).read_text().strip()
    except OSError:
        return None
    return text if text.isdigit() else None


def _unusable(exc: OSError) -> str:
    """One line for a data directory the kernel cannot use."""
    where = f"{exc.filename}: " if exc.filename else ""
    return (
        f"{where}{exc.strerror or exc}. Check that NGARI_DATA_DIR is a directory "
        "this user owns, on a disk that is writable and not full"
    )


def _owner_only(path: Path) -> None:
    """Leave path readable and writable by its owner alone (mode bits for
    the group and others cleared)."""
    mode = path.stat().st_mode
    if mode & 0o077:
        os.chmod(path, mode & 0o700)


def _interrupt(signum, frame):
    """The first SIGINT or SIGTERM: from here on both are ignored, so a
    second one cannot cut the shutdown short before main's finally ignores
    them itself, then the run loop is left as Ctrl+C leaves it."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


USAGE = """usage: ns-bos [keys | audit | state | records | agents | gateway | models | posture | aibom | intake | changes | console] ...

With no arguments, start the kernel; it is configured through the environment
(NGARI_DATA_DIR and the other NGARI_ variables). Commands:

  keys    where the master key is held, migrate, recovery bundles (docs/KEY_PROVIDERS.md)
  audit   verify the audit log, keep an anchor, check an exported copy (docs/AUDIT_LOG.md)
  state   agent state encryption (docs/AGENT_STATE.md)
  records sign a file with the operator's card, check its signatures (docs/ESIGNATURES.md)
  agents  sponsor an AI agent with your card, check its manifest (docs/AGENT_IDENTITY.md)
  gateway agent keys for the local AI gateway (docs/AGENT_IDENTITY.md); each agent's usage for the day (docs/GATEWAY.md)
  models  sign, check and pin the owner's model manifest (docs/MODEL_SIGNING.md)
  posture named checks of the key, air gap, sandbox, state, manifests and console: pass, fail, unverified or n/a (docs/POSTURE.md)
  aibom   models with their SHA-256, agents with their sponsors, tools in manifests (docs/POSTURE.md)
  intake  rebuild a file as text in the sandbox, report hidden characters (docs/CONTENT_INTAKE.md)
  changes draft, sign, approve, apply, confirm, revert and withdraw change requests for the console's settings (docs/CHANGE_REQUESTS.md)
  console the console's settings and trust material: status, disable, crl, clock-ack, trust (docs/CHANGE_REQUESTS.md, docs/CONSOLE_TRUST.md)

Each command takes --help."""


# The exit status of a report command that met an error it does not expect:
# apart from 1, a check that fails, and 2, a command line that is refused.
REPORT_ERROR = 3


def _run_report(name: str, cli, args) -> int:
    """The exit status of a report command. An error the command does not
    expect gives one fixed line, with no detail of what was being read, and
    REPORT_ERROR."""
    try:
        return cli(args)
    except Exception:  # noqa: BLE001 - any error is reported the same way
        print(
            f"ns-bos {name}: internal error; the report is not complete",
            file=sys.stderr,
        )
        return REPORT_ERROR


def _stop_unhurried(kernel) -> None:
    """kernel.stop() with SIGINT and SIGTERM ignored for its length, as the
    stop at the end of main() is: a second Ctrl+C cannot cut it short. The
    handlers are put back when it is done."""
    previous = [(sig, signal.getsignal(sig)) for sig in (signal.SIGINT, signal.SIGTERM)]
    try:
        for sig, _handler in previous:
            signal.signal(sig, signal.SIG_IGN)
        kernel.stop()
    finally:
        for sig, handler in previous:
            signal.signal(sig, handler)


def main(argv=None):
    """Main entry point for NS-BOS Kernel: no arguments start the kernel;
    `keys`, `audit`, `state`, `records`, `agents`, `gateway`, `models`,
    `posture`, `aibom`, `intake`, `changes` and `console` run their commands. Any
    other argument is refused, so a mistyped command never starts the kernel."""
    # Group and other write are dropped from the umask for the whole run, so a
    # file the run makes (a cache beside application code, a log) is not
    # writable by them; stricter bits the operator set stay.
    os.umask(os.umask(0o077) | 0o022)
    args = sys.argv[1:] if argv is None else list(argv)
    if args[:1] == ["keys"]:
        from data_plane.keys_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["audit"]:
        from data_plane.audit_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["state"]:
        from state_cli import cli

        raise SystemExit(cli(args[1:], hold_lock=_hold_instance_lock))
    if args[:1] == ["records"]:
        from data_plane.records_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["agents"]:
        from data_plane.agents_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["gateway"]:
        from data_plane.gateway_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["models"]:
        from inference.models_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["posture"]:
        from posture import cli

        raise SystemExit(_run_report("posture", cli, args[1:]))
    if args[:1] == ["aibom"]:
        from aibom import cli

        raise SystemExit(_run_report("aibom", cli, args[1:]))
    if args[:1] == ["intake"]:
        from intake_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["changes"]:
        from data_plane.changes_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] == ["console"]:
        from data_plane.console_cli import cli

        raise SystemExit(cli(args[1:]))
    if args[:1] in (["-h"], ["--help"], ["help"]):
        print(USAGE)
        raise SystemExit(0)
    if args:
        print(f"ns-bos: unknown command {args[0]!r}\n\n{USAGE}", file=sys.stderr)
        raise SystemExit(2)

    # The data and log directories exist before the FileHandler is made:
    # `logging.FileHandler` does not create its parent directory.
    data_dir = Path(
        os.environ.get("NGARI_DATA_DIR") or str(Path.home() / ".ngari" / "kernel")
    )
    try:
        data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        (data_dir / "logs").mkdir(mode=0o700, exist_ok=True)
        log_path = data_dir / "logs" / "kernel.log"
        # Created 0600 before the handler opens it, whatever the umask: log
        # lines can carry what agents and callers pass in.
        os.close(os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))
        for path in (data_dir, data_dir / "logs", log_path):
            _owner_only(path)
        log_file = logging.FileHandler(str(log_path))
    except OSError as exc:
        print(f"Cannot start: {_unusable(exc)}", file=sys.stderr)
        raise SystemExit(2) from None

    handlers = [log_file, logging.StreamHandler()]
    if os.environ.get(REDACT_ENV, "").strip().lower() not in (
        "0",
        "false",
        "no",
        "off",
    ):
        # Log lines can carry what agents and callers pass in; PII in them is
        # replaced by its kind (docs/PII_REDACTION.md).
        for handler in handlers:
            handler.setFormatter(RedactingFormatter(LOG_FORMAT))
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, handlers=handlers)

    logger.info(f"Starting {KERNEL_FULL_NAME} v{VERSION}")

    # A value meant to turn the API service on that is not `1` stops the
    # start: a kernel runs without the service only when nobody asked.
    if os.environ.get(API_SERVICE_ENV, "").strip() not in ("", "0", "1"):
        logger.error("Cannot start: %s must be 1, 0 or unset", API_SERVICE_ENV)
        raise SystemExit(2)
    if not gateway_setting_valid():
        logger.error("Cannot start: %s must be 1, 0 or unset", GATEWAY_ENV)
        raise SystemExit(2)

    # One kernel per data directory. Held until this process exits; the OS
    # drops an flock when the process ends, so a crash leaves no stale lock.
    try:
        instance = _hold_instance_lock(data_dir)
    except OSError as exc:
        logger.error("Cannot start: %s", _unusable(exc))
        raise SystemExit(2) from None
    if instance is None:
        holder = _lock_holder(data_dir)
        logger.error(
            "Cannot start: another kernel is running on %s%s; stop it first",
            data_dir,
            f" (pid {holder})" if holder else "",
        )
        raise SystemExit(2)

    try:
        kernel = NSBOSKernel()
    except (KeyProviderError, StateKeyError) as exc:
        logger.error("Cannot start: %s", exc)
        raise SystemExit(2) from None
    except OSError as exc:
        logger.error("Cannot start: %s", _unusable(exc))
        raise SystemExit(2) from None
    except KeyboardInterrupt:
        logger.info("Startup interrupted")
        raise SystemExit(130) from None

    # The API service is asked for by the environment and nothing else. A
    # kernel asked to offer it does not run without it: a policy or a socket
    # that does not check stops the start.
    service = None
    if api_service_enabled():
        try:
            service = ApiService(kernel)
        except ApiServiceError as exc:
            logger.error(
                "Cannot start: %s=1 and the API service cannot be offered (%s)",
                API_SERVICE_ENV,
                exc,
            )
            raise SystemExit(2) from None

    # The gateway is asked for by the environment and nothing else, and a
    # kernel asked to offer it does not run without it: a gateway that cannot
    # be built stops the start, and what was bound before it is let go.
    gateway = None
    if gateway_enabled():
        from gateway.start import GatewayStartError, build_gateway

        try:
            gateway = build_gateway(kernel)
        except GatewayStartError as exc:
            logger.error(
                "Cannot start: %s=1 and the gateway cannot be started (%s)",
                GATEWAY_ENV,
                exc.text,
            )
            _stop_unhurried(kernel)
            raise SystemExit(2) from None
        except BaseException:
            # A Ctrl+C here comes before the handlers are installed: the API
            # service's socket is let go, not left for the next start.
            _stop_unhurried(kernel)
            raise

    # The handlers are installed before start(): from there on, Ctrl+C or SIGTERM
    # (what systemd sends) always reaches stop().
    previous = signal.getsignal(signal.SIGTERM)
    interrupt = signal.getsignal(signal.SIGINT)
    try:
        # Inside the try: a signal as they are installed still reaches the
        # finally, which puts the caller's handlers back.
        signal.signal(signal.SIGTERM, _interrupt)
        signal.signal(signal.SIGINT, _interrupt)
        kernel.start()

        # Register the 6 core agents
        agents = [
            ("CEO", "strategic", "Revenue monitoring and strategic oversight"),
            ("CRO", "sales", "Sales pipeline analysis and outreach strategy"),
            ("Engineer", "system", "System health monitoring and diagnostics"),
            ("Worker", "execution", "Task execution and order queue monitoring"),
            (
                "Email",
                "communication",
                "Automated order confirmations and provisioning",
            ),
            (
                "Communications",
                "messaging",
                "Matrix-based customer messaging and support",
            ),
        ]

        agent_ids = {}
        for name, agent_type, description in agents:
            try:
                agent_id = kernel.register_agent(name, agent_type, description)
            except UnsponsoredAgentError as exc:
                logger.warning("%s", exc)
                continue
            agent_ids[name] = agent_id
            logger.info(f"Registered agent: {name} ({agent_id})")

        status = kernel.get_status()
        print(f"\n{'=' * 60}")
        print(f"  {KERNEL_FULL_NAME} v{VERSION}")
        print(f"{'=' * 60}")
        print(f"  Platform: {status['hardware']['platform']}")
        print(
            f"  CPU: {status['hardware']['cpu']} ({status['hardware']['cpu_cores']} cores)"
        )
        print(f"  Memory: {status['hardware']['memory_gb']} GB")
        print(
            f"  GPU: {status['hardware']['gpu']} ({status['hardware']['gpu_memory_gb']} GB)"
        )
        print(
            f"  Storage: {status['hardware']['storage_available_gb']:.1f} GB available"
        )
        print(
            f"  Agents: {status['agents']['agents']} registered, "
            f"{status['agents']['sponsored']} with a manifest that checks"
        )
        print(f"  Fleet: {status['fleet']['total_nodes']} nodes")
        print(f"  Data Sovereignty: {status['data_sovereignty']['data_sovereignty']}")
        print(f"{'=' * 60}\n")

        if service is not None:
            service.start()
        if gateway is not None:
            try:
                gateway.start()
            except GatewayStartError as exc:
                logger.error(
                    "Cannot start: %s=1 and the gateway cannot serve (%s)",
                    GATEWAY_ENV,
                    exc.text,
                )
                raise SystemExit(2) from None
        while kernel.running:
            time.sleep(60)
            # A tick that cannot take the call lock has logged it; the next
            # one tries again.
            with contextlib.suppress(CallLockBusy):
                kernel.tick()
    except KeyboardInterrupt:
        logger.info("Kernel shutdown requested")
    finally:
        # A second SIGTERM or Ctrl+C during stop() would cut it short: no
        # kernel_stopped entry, the handler not put back, a traceback. The
        # stop is under way, so both are ignored until it is done.
        while True:
            try:
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                break
            except KeyboardInterrupt:
                # A first signal as a shutdown that began another way (the
                # loop ended, start() raised) reached here: it asks for the
                # stop already under way.
                continue
        try:
            kernel.stop()
            logger.info("Kernel stopped")
        finally:
            signal.signal(signal.SIGTERM, previous)
            signal.signal(signal.SIGINT, interrupt)


if __name__ == "__main__":
    main()
