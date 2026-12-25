"""The local AI gateway (docs/GATEWAY.md): the one endpoint on this machine
through which agents reach the inference engines.

gateway.http holds the request parser and the fixed replies; gateway.service
holds the socket service; gateway.proxy and gateway.meter serve and count the
requests; gateway.start builds and stops all of it for the kernel and
gateway.launch runs agent code with a connection to it; gateway.client is the
client that agent code uses. The gateway listens on no network port; its proxy connects to an inference
engine on loopback.
"""

import os

GATEWAY_ENV = "NGARI_GATEWAY"


def gateway_enabled(environ=None) -> bool:
    """True only when NGARI_GATEWAY is exactly 1."""
    env = os.environ if environ is None else environ
    return env.get(GATEWAY_ENV, "").strip() == "1"


def gateway_setting_valid(environ=None) -> bool:
    """Whether NGARI_GATEWAY is unset, 0 or 1: any other value is a mistake
    that stops the start, so a kernel runs without the gateway only when
    nobody asked for it."""
    env = os.environ if environ is None else environ
    return env.get(GATEWAY_ENV, "").strip() in ("", "0", "1")
