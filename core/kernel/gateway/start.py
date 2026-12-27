"""Starting the local AI gateway from the kernel (docs/GATEWAY.md, Starting
the gateway).

The kernel builds the gateway only when NGARI_GATEWAY is 1. Everything it
needs comes from the store and the environment: the signed model manifest, the
API service's policy file, NGARI_ENGINE_ADDRESS, NGARI_ENGINE_UID,
NGARI_GATEWAY_GROUP and NGARI_GATEWAY_MIN_TOKENS_PER_SECOND. A gateway that
cannot be built is not started and leaves nothing behind: no socket, no lock
on the store, no thread. `build_gateway` raises GatewayStartError with one
fixed reason, and the kernel then does not start.

The service, the proxy and the meter are built in the process that holds the
audit key, once for a kernel. They are stopped in one order, service,
proxy, meter, and every step runs whatever the one before it did.
"""

import logging
import os
import re
from pathlib import Path

from api_service import POLICY_NAME
from gateway.launch import GatewayLauncher
from gateway.meter import Meter, MeterError
from gateway.proxy import Proxy, ProxyError, min_rate, owner_uids
from gateway.service import GatewayError, GatewayService
from inference import InferenceEngine, RelayEngine
from inference.model_manifest import ModelPolicy

logger = logging.getLogger("ns_bos_kernel")

ADDRESS_ENV = "NGARI_ENGINE_ADDRESS"
DEFAULT_ADDRESS = "127.0.0.1:11434"
_ADDRESS = re.compile(r"(127\.0\.0\.1|\[::1\]):([0-9]{1,5})", re.ASCII)

# What each reason says, for the line the kernel logs when it does not
# start. A reason of the service (docs/GATEWAY.md, The socket and who may
# connect) is given as it is.
REASONS = {
    "already started": "this kernel has a gateway already",
    "signing off": (
        "no model signing key is pinned and signing is not required, so no "
        "model would be served: pin a key (docs/MODEL_SIGNING.md)"
    ),
    "policy missing": (
        "the API service's policy file (api_policy.json) is not in the store"
    ),
    "engine address": f"{ADDRESS_ENV} is not 127.0.0.1:PORT or [::1]:PORT",
    "engine uid": "NGARI_ENGINE_UID is not a list of user ids",
    "min rate": "NGARI_GATEWAY_MIN_TOKENS_PER_SECOND is not a number from 0.1 to 100",
    "clock": "the clock is not set; set the clock first, then start the gateway",
    "meter": "the meter cannot be built",
    "run keys": (
        "the keys of runs an earlier kernel left cannot be revoked: the audit "
        "log cannot be read"
    ),
    "not recorded": "the start cannot be written to the audit log",
}


class GatewayStartError(Exception):
    """The gateway cannot be started. `reason` is one fixed phrase; it names
    no path and holds nothing read from a file or the environment."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

    @property
    def text(self) -> str:
        """The reason in words, for a log line."""
        return REASONS.get(self.reason, self.reason)


def engine_address(environ=None) -> tuple[str, int]:
    """The host and port NGARI_ENGINE_ADDRESS gives, 127.0.0.1:11434 when it
    is unset or empty: the IP literal 127.0.0.1, or [::1], and a port from 1
    to 65535 in ASCII digits. GatewayStartError("engine address") for anything
    else: a name, another address, no port."""
    env = os.environ if environ is None else environ
    text = env.get(ADDRESS_ENV, "").strip() or DEFAULT_ADDRESS
    found = _ADDRESS.fullmatch(text)
    if found is None or not 1 <= int(found.group(2)) <= 65535:
        raise GatewayStartError("engine address")
    return found.group(1).strip("[]"), int(found.group(2))


def _policy_present(store: Path) -> None:
    """GatewayStartError("policy missing") unless the API service's policy
    file is in the store: with none, no user id may connect to the socket,
    which is a gateway nobody asked for."""
    try:
        os.lstat(store / POLICY_NAME)
    except FileNotFoundError:
        raise GatewayStartError("policy missing") from None
    except OSError:
        pass  # the service reports a file it cannot use


class Gateway:
    """The gateway of one kernel: its service, proxy, meter and launcher.
    `launcher.run(agent, code)` runs agent code with a connection to it."""

    def __init__(self, kernel, service, proxy, meter, launcher):
        self._kernel = kernel
        self.service, self.proxy, self.meter = service, proxy, meter
        self.launcher = launcher

    def start(self) -> None:
        """Serve. GatewayStartError when the start cannot be recorded; the
        gateway is then stopped."""
        try:
            self.service.start()
        except GatewayError as exc:
            self.stop()
            raise GatewayStartError(exc.reason) from None

    def stop(self) -> None:
        """End the runs' links, then the service (its connections and its
        socket), the proxy and the meter's lock on the store, each step
        whatever the one before it did. A second call does nothing more. In a
        thread that holds the kernel's call lock it is a RuntimeError, as the
        service's stop is."""
        held_here = getattr(self._kernel._call_lock, "held_here", None)
        if held_here is not None and held_here():
            raise RuntimeError("stop() is called inside a call of the kernel")
        for name, step in (
            ("launcher", self.launcher.stop),
            ("service", self.service.stop),
            ("proxy", self.proxy.close),
            ("meter", self.meter.close),
        ):
            try:
                step()
            except Exception as exc:  # noqa: BLE001 - the other steps still run
                logger.error(
                    "Gateway: the %s did not stop: %s", name, type(exc).__name__
                )


def build_gateway(kernel, environ=None, *, sandbox=None) -> Gateway:
    """The gateway of kernel, built and bound but not serving (start()
    serves). The kernel's `_gateway` is set to it, so that kernel.stop() ends
    it. GatewayStartError with one reason when it cannot be built:

    - `already started`: the kernel has a gateway
    - `signing off`: no signing key is pinned and signing is not required
    - `policy missing`: no api_policy.json in the store
    - `engine address`, `engine uid`, `min rate`: a setting is not valid
    - `clock`: the meter will not start on a clock that is not set
    - `meter`, `not recorded`: the meter or the proxy cannot be built
    - `run keys`: the run keys an earlier kernel left cannot be revoked
    - a reason of the service (docs/GATEWAY.md): its socket, its directory

    Whatever was built before a failure is stopped: no socket, no lock on
    the store and no thread is left."""
    env = os.environ if environ is None else environ
    if getattr(kernel, "_gateway", None) is not None:
        raise GatewayStartError("already started")
    store = Path(kernel.data_plane.data_dir)
    host, port = engine_address(env)
    try:
        # The proxy reads both again; they are checked here before anything is bound.
        owner_uids(env)
        min_rate(env)
    except ProxyError as exc:
        raise GatewayStartError(exc.reason) from None
    models = ModelPolicy(store / "models")
    if not models.enforced():
        raise GatewayStartError("signing off")
    _policy_present(store)
    service = meter = None
    try:
        service = GatewayService(kernel, environ=env)
        meter = Meter(service.store)
        # The keys of runs a killed kernel left are ended before anything
        # serves, with the lock of the store held, so that two gateways started
        # together do not both revoke.
        try:
            ended = service.end_stale_run_keys()
        except Exception as exc:  # noqa: BLE001 - keys that are not ended stop the start
            logger.error("Gateway: stale run keys: %s", type(exc).__name__)
            raise GatewayStartError("run keys") from None
        if ended:
            logger.warning(
                "Gateway: %d run key(s) of an earlier kernel ended", len(ended)
            )
        proxy = Proxy(
            service,
            RelayEngine(InferenceEngine.OLLAMA, host, port),
            meter=meter,
            environ=env,
        )
        # After the proxy's own: the service ends the proxy, then the meter.
        service.on_stop(meter.close)
        launcher = GatewayLauncher(service, sandbox=sandbox)
    except BaseException as exc:
        if service is not None:
            service.stop()
        if meter is not None:
            meter.close()
        if isinstance(exc, GatewayError | ProxyError):
            raise GatewayStartError(exc.reason) from None
        if isinstance(exc, MeterError):
            raise GatewayStartError(
                "clock" if exc.reason == "clock" else "meter"
            ) from None
        raise
    gateway = Gateway(kernel, service, proxy, meter, launcher)
    kernel._gateway = gateway
    return gateway
