"""Starting the gateway from the kernel (docs/GATEWAY.md, Starting the gateway):
what NGARI_GATEWAY=1 builds, each reason it does not start with nothing left
behind, the order and the failures of the stop, a request served end to end
through the kernel, and the one socket a kernel that serves holds."""

import ast
import gc
import importlib
import logging
import os
import re
import shutil
import signal
import stat
import sys
import threading
import time
from pathlib import Path

import pytest
import test_gateway_proxy as base
from test_api_service_main import STARTED, Running, audit_actions, zero_egress
from test_gateway_service import ME, get, log_entries

import core.kernel as kernel_mod
import core.kernel.gateway.start as start_mod
from core.kernel import NSBOSKernel
from core.kernel.gateway import GATEWAY_ENV, gateway_enabled, gateway_setting_valid
from core.kernel.gateway.meter import Meter
from core.kernel.gateway.service import gateway_socket_path
from core.kernel.gateway.start import GatewayStartError, build_gateway, engine_address
from core.kernel.sandbox import BwrapSandbox

pytestmark = pytest.mark.sponsorship
site, template, engines = base.site, base.template, base.engines
never_hangs = base.never_hangs
ROOT = Path(__file__).resolve().parent.parent
# main() imports the start module by its flat name, which is not this module's.
flat = importlib.import_module("gateway.start")
BWRAP = shutil.which("bwrap") is not None
requires_bwrap = pytest.mark.skipif(
    not BWRAP and os.environ.get("NGARI_REQUIRE_BWRAP") != "1",
    reason="bubblewrap not installed; namespace tests skipped "
    "(set NGARI_REQUIRE_BWRAP=1 to fail instead)",
)
MESSAGES = [{"role": "user", "content": "hi"}]


def nothing_left(site) -> None:
    """No socket, no lock on the store, no thread of a gateway."""
    assert not gateway_socket_path(site.data).exists()
    Meter(site.store).close()  # the lock of the store is free
    names = [t.name for t in threading.enumerate()]
    assert not [name for name in names if name.startswith("ngari-gateway")]
    assert site.kernel._gateway is None


def refused_for(site, env=None, **options) -> str:
    with pytest.raises(GatewayStartError) as caught:
        build_gateway(site.kernel, env or {}, **options)
    return caught.value.reason


# -- the setting ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "on", "valid"),
    [
        (None, False, True),
        ("", False, True),
        ("0", False, True),
        (" 0 ", False, True),
        ("1", True, True),
        (" 1 ", True, True),
        ("true", False, False),
        ("2", False, False),
        ("11", False, False),
        ("yes", False, False),
    ],
)
def test_the_gateway_is_on_only_for_1_and_a_mistyped_value_is_not_valid(
    value, on, valid
):
    env = {} if value is None else {GATEWAY_ENV: value}
    assert (gateway_enabled(env), gateway_setting_valid(env)) == (on, valid)
    assert GATEWAY_ENV == "NGARI_GATEWAY"


@pytest.mark.parametrize(
    ("text", "want"),
    [
        (None, ("127.0.0.1", 11434)),
        ("", ("127.0.0.1", 11434)),
        ("   ", ("127.0.0.1", 11434)),
        ("127.0.0.1:8080", ("127.0.0.1", 8080)),
        (" 127.0.0.1:1 ", ("127.0.0.1", 1)),
        ("127.0.0.1:65535", ("127.0.0.1", 65535)),
        ("[::1]:8000", ("::1", 8000)),
    ],
)
def test_the_engine_address_is_a_loopback_literal_and_a_port(text, want):
    env = {} if text is None else {start_mod.ADDRESS_ENV: text}
    assert engine_address(env) == want


@pytest.mark.parametrize(
    "text",
    [
        "localhost:11434", "0.0.0.0:11434", "127.0.0.2:11434", "127.0.0.1",
        "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:٣", "[::1]", "::1:11434",
        "127.0.0.1:11434/x", "http://127.0.0.1:11434", "192.0.2.1:11434",
        "[::]:11434", "[::ffff:127.0.0.1]:11434", "127.0.0.1:-1", "127.0.0.1:1e3",
        "127.0.0.1 :11434", "127.0.0.1:11434 x", "127.1:11434", "[::1]:",
    ],
)  # fmt: skip
def test_an_engine_address_that_is_not_one_is_refused(text):
    with pytest.raises(GatewayStartError) as caught:
        engine_address({start_mod.ADDRESS_ENV: text})
    assert caught.value.reason == "engine address"
    assert str(caught.value) == "engine address"  # no part of the setting


def test_the_words_of_a_refused_address_hold_nothing_of_the_setting():
    with pytest.raises(GatewayStartError) as caught:
        engine_address({start_mod.ADDRESS_ENV: "marker-in-the-setting:1"})
    assert "marker" not in caught.value.text and "marker" not in str(caught.value)


def test_every_reason_has_its_words_and_an_unknown_one_is_given_as_it_is():
    assert GatewayStartError("clock").text == start_mod.REASONS["clock"]
    assert "set the clock first" in start_mod.REASONS["clock"]
    assert GatewayStartError("socket in use").text == "socket in use"
    assert str(GatewayStartError("x")) == "x"


# -- what is built ---------------------------------------------------------------------------


def test_the_gateway_is_bound_when_built_and_serves_once_started_and_goes_when_stopped(
    site,
):
    gateway = build_gateway(site.kernel, {})
    assert site.kernel._gateway is gateway
    path = gateway_socket_path(site.data)
    assert stat.S_ISSOCK(os.lstat(path).st_mode)
    assert log_entries(site, "gateway_started") == []
    gateway.start()
    assert [e["details"] for e in log_entries(site, "gateway_started")] == [
        {"socket": "unix", "access": "owner"}
    ]
    assert get(site, key=site.key)[0] == 200
    gateway.stop()
    assert [e["resource"] for e in log_entries(site, "gateway_stopped")] == ["gateway"]
    assert not path.exists()
    Meter(site.store).close()
    gateway.stop()  # a second stop does nothing
    assert len(log_entries(site, "gateway_stopped")) == 1


def test_the_proxy_the_meter_and_the_launcher_are_those_the_settings_give(site):
    env = {
        start_mod.ADDRESS_ENV: "127.0.0.1:8123",
        "NGARI_ENGINE_UID": "0, 4000",
        "NGARI_GATEWAY_MIN_TOKENS_PER_SECOND": "5",
    }
    gateway = build_gateway(site.kernel, env)
    proxy = gateway.proxy
    assert (proxy.engine.host, proxy.engine.port) == ("127.0.0.1", 8123)
    assert proxy.engine.kind.value == "ollama"
    assert proxy.engine_uids == frozenset({0, 4000})
    assert proxy.min_rate == 5.0
    assert proxy.meter is gateway.meter and not proxy._owns_meter
    assert (
        proxy.service is gateway.service
        and gateway.launcher._service is gateway.service
    )
    assert gateway.service.models.enforced() and gateway.service._group is None
    gateway.stop()


def test_the_default_settings_are_ollamas_port_and_the_kernels_user_and_root(site):
    gateway = build_gateway(site.kernel, {})
    engine = gateway.proxy.engine
    assert (engine.host, engine.port) == ("127.0.0.1", 11434)
    assert gateway.proxy.engine_uids == frozenset({ME, 0})
    assert gateway.proxy.min_rate == 2.0
    gateway.stop()


def test_a_group_is_given_to_the_service_by_the_environment(site):
    env = {"NGARI_GATEWAY_GROUP": str(os.getegid())}
    gateway = build_gateway(site.kernel, env)
    assert gateway.service._group == os.getegid()
    gateway.stop()


def test_the_launcher_is_built_with_the_sandbox_it_is_given(site):
    sandbox = object()
    gateway = build_gateway(site.kernel, {}, sandbox=sandbox)
    assert gateway.launcher._sandbox is sandbox
    gateway.stop()


# -- what stops it -----------------------------------------------------------------------------


def test_a_gateway_is_built_once_for_a_kernel(site, monkeypatch):
    built = []
    for module, name in (("gateway.meter", "Meter"), ("gateway.proxy", "Proxy")):
        owner = getattr(importlib.import_module(module), name)
        real = owner.__init__

        def counting(self, *args, _real=real, _name=name, **kwargs):
            built.append(_name)
            _real(self, *args, **kwargs)

        monkeypatch.setattr(owner, "__init__", counting)
    gateway = build_gateway(site.kernel, {})
    assert refused_for(site) == "already started"
    assert refused_for(site) == "already started"
    assert sorted(built) == ["Meter", "Proxy"]  # the second and third built nothing
    assert os.listdir(site.store / "run" / "gateway") == ["gateway.sock"]
    assert site.kernel._gateway is gateway
    gateway.start()
    assert get(site, key=site.key)[0] == 200  # the first goes on
    gateway.stop()


def test_without_signing_no_gateway_is_built(site):
    shutil.rmtree(site.store / "models")
    assert refused_for(site) == "signing off"
    nothing_left(site)


def test_a_missing_policy_file_stops_the_build(site):
    (site.store / "api_policy.json").unlink()
    assert refused_for(site) == "policy missing"
    nothing_left(site)


def test_a_policy_that_does_not_check_stops_the_build_with_the_services_reason(site):
    (site.store / "api_policy.json").write_text('{"version": 1, "clients": "x"}')
    (site.store / "api_policy.json").chmod(0o600)
    assert refused_for(site) == "policy malformed"
    nothing_left(site)


@pytest.mark.parametrize(
    ("env", "reason"),
    [
        ({start_mod.ADDRESS_ENV: "localhost:11434"}, "engine address"),
        ({start_mod.ADDRESS_ENV: "203.0.113.5:11434"}, "engine address"),
        ({"NGARI_ENGINE_UID": "abc"}, "engine uid"),
        ({"NGARI_ENGINE_UID": "1,,2"}, "engine uid"),
        ({"NGARI_GATEWAY_MIN_TOKENS_PER_SECOND": "0"}, "min rate"),
        ({"NGARI_GATEWAY_MIN_TOKENS_PER_SECOND": "fast"}, "min rate"),
        ({"NGARI_GATEWAY_GROUP": "no-such-group-here"}, "group unknown"),
    ],
)
def test_a_setting_that_is_not_valid_stops_the_build(site, env, reason):
    assert refused_for(site, env) == reason
    nothing_left(site)


def test_a_setting_is_checked_before_anything_is_bound(site, monkeypatch):
    built = []
    flat_service = importlib.import_module("gateway.service")
    real = flat_service.GatewayService.__init__

    def spy(self, *args, **kwargs):
        built.append(1)
        real(self, *args, **kwargs)

    monkeypatch.setattr(flat_service.GatewayService, "__init__", spy)
    assert refused_for(site, {start_mod.ADDRESS_ENV: "x"}) == "engine address"
    assert refused_for(site, {"NGARI_ENGINE_UID": "x"}) == "engine uid"
    assert refused_for(site, {"NGARI_GATEWAY_MIN_TOKENS_PER_SECOND": "x"}) == "min rate"
    assert built == []


def test_a_build_ends_the_keys_of_runs_an_earlier_kernel_left_and_logs_how_many(
    site, caplog
):
    first = build_gateway(site.kernel, {})
    first.start()
    left = [first.service.mint_run_key("CEO", 600)[1] for _ in range(2)]
    first.stop()  # nothing ended them, as when the kernel is killed
    site.kernel._gateway = None
    with caplog.at_level(logging.WARNING, logger="ns_bos_kernel"):
        second = build_gateway(site.kernel, {})
    assert "2 run key(s) of an earlier kernel ended" in caplog.text
    revoked = [e["details"] for e in log_entries(site, "gateway_key_revoked")]
    assert sorted(d["key"] for d in revoked) == sorted(left)
    assert {d["reason"] for d in revoked} == {"run"}
    second.stop()


def test_keys_that_cannot_be_revoked_stop_the_build_and_leave_nothing(
    site, monkeypatch
):
    flat_service = importlib.import_module("gateway.service")

    def unreadable(self):
        raise OSError("secret /path")

    monkeypatch.setattr(flat_service.GatewayService, "end_stale_run_keys", unreadable)
    assert refused_for(site) == "run keys"
    nothing_left(site)


def test_the_stale_keys_are_ended_while_the_lock_of_the_store_is_held(
    site, monkeypatch
):
    flat_service = importlib.import_module("gateway.service")
    real = flat_service.GatewayService.end_stale_run_keys
    seen = []

    def sweeping(self):
        with pytest.raises(Exception) as busy:  # another gateway cannot take the store
            Meter(site.store)
        seen.append(busy.value.reason)
        return real(self)

    monkeypatch.setattr(flat_service.GatewayService, "end_stale_run_keys", sweeping)
    gateway = build_gateway(site.kernel, {})
    assert seen == ["store unusable"]
    gateway.stop()


def test_a_sweep_that_fails_lets_go_of_the_lock_the_socket_and_the_meter(
    site, monkeypatch
):
    flat_service = importlib.import_module("gateway.service")

    def unreadable(self):
        raise OSError("x")

    monkeypatch.setattr(flat_service.GatewayService, "end_stale_run_keys", unreadable)
    assert refused_for(site) == "run keys"
    nothing_left(site)  # the socket, the store's lock and the threads


def test_a_clock_that_is_not_set_stops_the_build_and_says_to_set_it(site, monkeypatch):
    monkeypatch.setattr(sys.modules["gateway.meter"], "CLOCK_FLOOR", 2**60)
    assert refused_for(site) == "clock"
    nothing_left(site)
    assert "set the clock first" in GatewayStartError("clock").text


def test_a_store_a_meter_holds_stops_the_build_and_leaves_that_meter_alone(site):
    holder = Meter(site.store)
    try:
        assert refused_for(site) == "meter"
        assert not gateway_socket_path(site.data).exists()
        assert site.kernel._gateway is None
        assert not [
            t for t in threading.enumerate() if t.name.startswith("ngari-gateway")
        ]
    finally:
        holder.close()
    Meter(site.store).close()


def test_a_second_gateway_on_the_store_is_refused_and_the_first_goes_on(site):
    first = build_gateway(site.kernel, {})
    first.start()
    second = NSBOSKernel()
    try:
        with pytest.raises(GatewayStartError) as caught:
            build_gateway(second, {})
        assert caught.value.reason == "socket in use"
        assert second._gateway is None
        assert get(site, key=site.key)[0] == 200
        with pytest.raises(Exception) as busy:  # the first holds the store's lock
            Meter(site.store)
        assert busy.value.reason == "store unusable"
    finally:
        second.stop()
        site.kernel.stop()  # ends the first
    nothing_left(site)


def test_a_start_that_cannot_be_recorded_serves_nothing_and_leaves_nothing(
    site, monkeypatch
):
    gateway = build_gateway(site.kernel, {})
    real = site.kernel._audit

    def full(action, resource, details):
        if action == "gateway_started":
            raise OSError("no space left")
        return real(action, resource, details)

    monkeypatch.setattr(site.kernel, "_audit", full)
    with pytest.raises(GatewayStartError) as caught:
        gateway.start()
    assert caught.value.reason == "not recorded"
    assert (
        gateway.launcher._closed
    )  # the whole gateway is stopped, not the service alone
    assert not gateway_socket_path(site.data).exists()
    Meter(site.store).close()
    site.kernel._gateway = None


@pytest.mark.parametrize("kind", [KeyboardInterrupt, RuntimeError])
def test_a_build_that_fails_in_a_way_nothing_names_is_undone_and_raised(
    site, monkeypatch, kind
):
    def broken(*args, **kwargs):
        raise kind("x")

    monkeypatch.setattr(start_mod, "Proxy", broken)
    with pytest.raises(kind):
        build_gateway(site.kernel, {})
    nothing_left(site)


def test_a_policy_file_that_cannot_be_looked_at_is_left_to_the_service(
    site, monkeypatch
):
    real = os.lstat

    def refuse(path, *args, **kwargs):
        if str(path).endswith("api_policy.json"):
            raise PermissionError("not for this user")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(start_mod.os, "lstat", refuse)
    gateway = build_gateway(site.kernel, {})
    assert site.kernel._gateway is gateway
    gateway.stop()


@pytest.mark.parametrize("reason", ["meter", "not recorded", "engine uid"])
def test_a_reason_of_the_proxy_is_the_reason_of_the_start(site, monkeypatch, reason):
    flat_proxy = importlib.import_module("gateway.proxy")

    def refuses(*args, **kwargs):
        raise flat_proxy.ProxyError(reason)

    monkeypatch.setattr(start_mod, "Proxy", refuses)
    assert refused_for(site) == reason
    nothing_left(site)


# -- the stop ------------------------------------------------------------------------------------


def order_of(monkeypatch) -> tuple[list[str], list, list]:
    """Every step of a stop records itself, in the classes the gateway is
    built from, before it is built. Only the objects put in the second list
    record: a step run on any other instance (an object the collector frees
    while the test runs) is not part of the stop under test, and is counted
    in the third."""
    order, mine, strays = [], [], []

    def spy(owner, name, label):
        real = getattr(owner, name)

        def wrapper(self, *args):
            if not any(self is each for each in mine):
                strays.append(label)
                return real(self, *args)
            if label == "service":
                order.append("service>")
            else:
                order.append(label)
            try:
                return real(self, *args)
            finally:
                if label == "service":
                    order.append("service<")

        monkeypatch.setattr(owner, name, wrapper)

    spy(importlib.import_module("gateway.launch").GatewayLauncher, "stop", "launcher")
    spy(importlib.import_module("gateway.service").GatewayService, "stop", "service")
    spy(importlib.import_module("gateway.proxy").Proxy, "close", "proxy")
    spy(importlib.import_module("gateway.meter").Meter, "close", "meter")
    return order, mine, strays


def stop_order(site, monkeypatch, between=lambda: None) -> tuple[list[str], list]:
    """Build, start and stop a gateway; the steps of that gateway, in order,
    and the steps run on other instances. `between` runs after the start and
    before the stop."""
    order, mine, strays = order_of(monkeypatch)
    gateway = build_gateway(site.kernel, {})
    mine.extend([gateway.launcher, gateway.service, gateway.proxy, gateway.meter])
    gateway.start()
    between()
    gateway.stop()
    return order, strays


def test_the_stop_is_the_launcher_then_the_service_then_the_proxy_then_the_meter(
    site, monkeypatch
):
    order, _ = stop_order(site, monkeypatch)
    assert order[:5] == ["launcher", "service>", "proxy", "meter", "service<"]
    assert set(order[5:]) <= {"proxy", "meter"}  # run again, as no step trusts another
    Meter(site.store).close()  # the lock of the store is free


def test_a_meter_the_collector_frees_during_the_stop_is_not_a_step_of_it(
    site, monkeypatch
):
    """A meter dropped in a reference cycle is closed by the collector at a
    time nothing controls; its close must not be recorded as a step."""
    (site.data / "stray").mkdir(mode=0o700)
    stray = importlib.import_module("gateway.meter").Meter(site.data / "stray")
    stray.cycle = stray
    del stray  # only the collector can free it now
    order, strays = stop_order(site, monkeypatch, between=gc.collect)
    assert "meter" in strays  # its close went through the spy, and was not recorded
    assert order[:5] == ["launcher", "service>", "proxy", "meter", "service<"]
    assert set(order[5:]) <= {"proxy", "meter"}
    Meter(site.store).close()


def test_the_kernel_stops_the_gateway_before_it_takes_its_lock_and_then_itself(
    site, monkeypatch
):
    held = []
    flat_service = importlib.import_module("gateway.service")
    real = flat_service.GatewayService.stop

    def stop(self):
        held.append(site.kernel._call_lock.locked())
        return real(self)

    monkeypatch.setattr(flat_service.GatewayService, "stop", stop)
    site.kernel.start()
    gateway = build_gateway(site.kernel, {})
    gateway.start()
    site.kernel.stop()
    assert held == [False]
    actions = [
        e["action"] for e in log_entries(site, "gateway_stopped", "kernel_stopped")
    ]
    assert actions == ["gateway_stopped", "kernel_stopped"]
    assert site.kernel._gateway is None
    nothing_left(site)


def test_a_stop_in_a_call_of_the_kernel_is_refused_and_the_gateway_goes_on(site):
    gateway = build_gateway(site.kernel, {})
    gateway.start()
    with site.kernel._call_lock, pytest.raises(RuntimeError):
        gateway.stop()
    assert get(site, key=site.key)[0] == 200
    with site.kernel._call_lock, pytest.raises(RuntimeError):
        site.kernel.stop()
    assert site.kernel._gateway is gateway
    gateway.stop()


def test_a_kernel_that_never_started_still_ends_its_gateway(site):
    gateway = build_gateway(site.kernel, {})
    site.kernel.stop()
    assert site.kernel._gateway is None
    assert not gateway_socket_path(site.data).exists()
    Meter(site.store).close()
    assert gateway.service._dir_fd is None


@pytest.mark.parametrize(
    ("module", "owner", "name"),
    [
        ("gateway.launch", "GatewayLauncher", "stop"),
        ("gateway.proxy", "Proxy", "close"),
        ("gateway.meter", "Meter", "close"),
    ],
)
def test_a_step_that_fails_does_not_stop_the_others_or_leave_a_socket_or_a_lock(
    site, monkeypatch, caplog, module, owner, name
):
    target = getattr(importlib.import_module(module), owner)
    real = getattr(target, name)
    calls = []
    stopping = []
    mine, strays = [], []

    def broken(self, *args):
        # Only the stop of the gateway under test fails, once. Any other
        # instance (a dropped object closed by the collector) runs as built.
        if not any(self is each for each in mine):
            strays.append(1)
        if stopping and not calls and any(self is each for each in mine):
            calls.append(1)
            raise OSError("secret detail /path")
        return real(self, *args)

    monkeypatch.setattr(target, name, broken)
    gateway = build_gateway(site.kernel, {})
    mine.append(
        {"GatewayLauncher": gateway.launcher, "Proxy": gateway.proxy,
         "Meter": gateway.meter}[owner]
    )  # fmt: skip
    gateway.start()
    (site.data / "stray").mkdir(mode=0o700)
    stray = importlib.import_module("gateway.meter").Meter(site.data / "stray")
    stray.cycle = stray
    del stray  # only the collector can free it now
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        stopping.append(1)
        gc.collect()  # the stray meter is closed here, with the failure armed
        if owner == "Meter":
            assert strays  # its close went through the patched method
        gateway.stop()
    assert calls == [1]
    assert not gateway_socket_path(site.data).exists()
    Meter(site.store).close()
    assert [e["resource"] for e in log_entries(site, "gateway_stopped")] == ["gateway"]
    assert "secret detail" not in caplog.text and "/path" not in caplog.text
    assert "did not stop: OSError" in caplog.text or (
        "a stop callback failed" in caplog.text
    )
    site.kernel._gateway = None


def test_a_failing_gateway_stop_does_not_stop_the_kernels_own(
    site, monkeypatch, caplog
):
    def broken(self):
        raise RuntimeError("secret detail")

    real = start_mod.Gateway.stop
    monkeypatch.setattr(start_mod.Gateway, "stop", broken)
    site.kernel.start()
    gateway = build_gateway(site.kernel, {})
    gateway.start()
    with caplog.at_level(logging.ERROR, logger="ns_bos_kernel"):
        site.kernel.stop()
    assert site.kernel.running is False and site.kernel._gateway is None
    assert len(log_entries(site, "kernel_stopped")) == 1
    assert "secret detail" not in caplog.text and "RuntimeError" in caplog.text
    monkeypatch.undo()
    real(gateway)


def test_a_gateway_that_fails_to_stop_does_not_keep_the_api_service_from_stopping(
    site, monkeypatch
):
    ended = []

    class Service:
        def stop(self):
            ended.append("api service")

    def broken(self):
        raise RuntimeError("x")

    real = start_mod.Gateway.stop
    monkeypatch.setattr(start_mod.Gateway, "stop", broken)
    gateway = build_gateway(site.kernel, {})
    site.kernel._api_service = Service()
    site.kernel.stop()
    assert ended == ["api service"] and site.kernel._api_service is None
    real(gateway)  # the socket and the lock the failed stop left are let go here


# -- a request through the kernel ----------------------------------------------------------------

CHAT_CODE = """
import ngari_gateway
reply = ngari_gateway.chat("llama3.1:8b", [{"role": "user", "content": "hi"}])
print(reply["choices"][0]["message"]["content"])
"""


class Acts:
    """A sandbox that acts as the run in this process."""

    timeout = 30

    def execute_python(
        self, code, timeout=None, seccomp_level=None, *, inherit_fds=(), env=None,
        bind_files=(),
    ):  # fmt: skip
        from core.kernel.gateway.client import Client

        client = Client(int(env["NGARI_GATEWAY_FD"]), env["NGARI_GATEWAY_KEY"])
        reply = client.chat("llama3.1:8b", MESSAGES)
        return reply["choices"][0]["message"]["content"]


def served_end_to_end(site, engine, sandbox):
    env = {start_mod.ADDRESS_ENV: f"127.0.0.1:{engine.port}"}
    site.kernel.start()
    gateway = build_gateway(site.kernel, env, sandbox=sandbox)
    gateway.start()
    return gateway


def order_in_log(site) -> list[str]:
    names = (
        "gateway_started", "gateway_key_minted", "gateway_request", "gateway_call",
        "gateway_key_revoked", "gateway_stopped", "kernel_stopped",
    )  # fmt: skip
    return [e["action"] for e in log_entries(site, *names)]


EXPECTED = [
    "gateway_started", "gateway_key_minted", "gateway_request", "gateway_call",
    "gateway_key_revoked", "gateway_stopped", "kernel_stopped",
]  # fmt: skip


def test_the_kernel_serves_a_request_of_an_agent_run_end_to_end(site, engines):
    engine = engines()
    gateway = served_end_to_end(site, engine, Acts())
    assert gateway.launcher.run("CEO", "code") == "Hello!"
    site.kernel.stop()
    # The site's own key was minted before the gateway started, so it is not
    # in the order: the entries of the run and of the gateway are.
    assert order_in_log(site)[-len(EXPECTED) :] == EXPECTED
    assert [e["actor"] for e in log_entries(site, "gateway_request")] == ["agent:CEO"]
    nothing_left(site)
    assert len([r for r in engine.requests if r.path != "/api/tags"]) == 1


@requires_bwrap
def test_the_kernel_serves_a_request_of_a_sandboxed_run_end_to_end(site, engines):
    engine = engines()
    gateway = served_end_to_end(site, engine, BwrapSandbox(timeout=30))
    result = gateway.launcher.run("CEO", CHAT_CODE, seccomp_level="strict")
    assert (result.stdout, result.exit_code, result.error) == ("Hello!\n", 0, "")
    site.kernel.stop()
    assert order_in_log(site)[-len(EXPECTED) :] == EXPECTED
    nothing_left(site)


# -- main ----------------------------------------------------------------------------------------


EVENTS = []
STOPPED_WITH = []


class FakeKernel:
    def __init__(self):
        self.running = False
        self._gateway = None

    def start(self):
        EVENTS.append("kernel started")
        self.running = True

    def stop(self):
        EVENTS.append("kernel stopped")
        STOPPED_WITH.append(
            (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
        )
        self.running = False

    def register_agent(self, name, agent_type, description):
        EVENTS.append("agent registered")
        return name

    def get_status(self):
        hw = {
            "platform": "x", "cpu": "x", "cpu_cores": 1, "memory_gb": 1, "gpu": "x",
            "gpu_memory_gb": 0, "storage_available_gb": 1.0,
        }  # fmt: skip
        return {
            "hardware": hw,
            "agents": {"agents": 6, "sponsored": 4},
            "fleet": {"total_nodes": 1},
            "data_sovereignty": {"data_sovereignty": "enforced"},
        }


class FakeGateway:
    start_reason = None

    def start(self):
        EVENTS.append("gateway started")
        if self.start_reason:
            raise flat.GatewayStartError(self.start_reason)


@pytest.fixture
def main(monkeypatch, tmp_path, caplog):
    """Run main() to the first sleep of its loop, with a kernel and a
    gateway that only say what was done to them."""
    EVENTS.clear()
    STOPPED_WITH.clear()
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("NGARI_API_SERVICE", raising=False)
    monkeypatch.setattr(kernel_mod, "NSBOSKernel", FakeKernel)
    monkeypatch.setattr(FakeGateway, "start_reason", None)
    state = {"reason": None}

    def build(kernel, environ=None, *, sandbox=None):
        assert isinstance(kernel, FakeKernel)
        EVENTS.append("gateway built")
        if state["reason"]:
            raise flat.GatewayStartError(state["reason"])
        return FakeGateway()

    monkeypatch.setattr(flat, "build_gateway", build)

    def sleep(seconds):
        EVENTS.append("loop")
        raise KeyboardInterrupt

    monkeypatch.setattr(kernel_mod.time, "sleep", sleep)

    def run(value, reason=None):
        state["reason"] = reason
        if value is None:
            monkeypatch.delenv(GATEWAY_ENV, raising=False)
        else:
            monkeypatch.setenv(GATEWAY_ENV, value)
        with caplog.at_level(logging.INFO, logger="ns_bos_kernel"):
            kernel_mod.main([])
        return [r.getMessage() for r in caplog.records]

    return run


def test_main_builds_the_gateway_first_and_serves_once_the_kernel_has_started(main):
    main("1")
    assert EVENTS == [
        "gateway built",
        "kernel started",
        *["agent registered"] * 6,
        "gateway started",
        "loop",
        "kernel stopped",
    ]


@pytest.mark.parametrize("value", [None, "", "0", " 0 "])
def test_main_offers_no_gateway_unasked_and_says_nothing(main, value):
    lines = main(value)
    assert "gateway built" not in EVENTS and "gateway started" not in EVENTS
    assert EVENTS[0] == "kernel started" and EVENTS[-1] == "kernel stopped"
    assert [line for line in lines if "ateway" in line] == []


@pytest.mark.parametrize("value", ["true", "yes", "2", "11", "1x", "on"])
def test_a_value_other_than_1_or_0_stops_the_start_before_a_kernel_is_built(
    main, monkeypatch, value, caplog
):
    def built():
        raise AssertionError("a kernel is built")

    monkeypatch.setattr(kernel_mod, "NSBOSKernel", built)
    with pytest.raises(SystemExit) as caught:
        main(value)
    assert caught.value.code == 2 and EVENTS == []
    assert caplog.records[-1].getMessage() == (
        "Cannot start: NGARI_GATEWAY must be 1, 0 or unset"
    )


def test_a_gateway_that_cannot_be_built_stops_the_start_and_lets_go_of_the_kernel(
    main, caplog
):
    before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
    with pytest.raises(SystemExit) as caught:
        main("1", reason="clock")
    assert caught.value.code == 2
    assert EVENTS == ["gateway built", "kernel stopped"]  # never started
    assert STOPPED_WITH == [(signal.SIG_IGN, signal.SIG_IGN)]
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before
    said = [(r.levelname, r.getMessage()) for r in caplog.records]
    words = "NGARI_GATEWAY=1 and the gateway cannot be started"
    assert said[-1] == (
        "ERROR",
        (
            f"Cannot start: {words} (the clock is not set; set the clock first, "
            "then start the gateway)"
        ),
    )


@pytest.mark.parametrize("kind", [KeyboardInterrupt, RuntimeError])
def test_an_interrupt_while_the_gateway_is_built_lets_go_of_the_kernel_and_goes_on(
    main, monkeypatch, kind
):
    def interrupted(kernel, environ=None, *, sandbox=None):
        EVENTS.append("gateway built")
        raise kind()

    monkeypatch.setattr(flat, "build_gateway", interrupted)
    before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
    with pytest.raises(kind):
        main("1")
    assert EVENTS == ["gateway built", "kernel stopped"]  # never started, let go
    # The stop ran with both signals ignored, and they are put back.
    assert STOPPED_WITH == [(signal.SIG_IGN, signal.SIG_IGN)]
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before


def test_a_gateway_that_cannot_serve_stops_the_kernel_with_status_2(
    main, monkeypatch, caplog
):
    monkeypatch.setattr(FakeGateway, "start_reason", "not recorded")
    with pytest.raises(SystemExit) as caught:
        main("1")
    assert caught.value.code == 2
    assert EVENTS[-2:] == ["gateway started", "kernel stopped"] and "loop" not in EVENTS
    said = [r.getMessage() for r in caplog.records if "cannot serve" in r.getMessage()]
    words = "Cannot start: NGARI_GATEWAY=1 and the gateway cannot serve"
    assert said == [f"{words} ({start_mod.REASONS['not recorded']})"]


def test_main_uses_the_setting_of_the_gateway_package():
    import gateway

    assert kernel_mod.GATEWAY_ENV is gateway.GATEWAY_ENV
    assert kernel_mod.gateway_enabled is gateway.gateway_enabled


# -- the real kernel ----------------------------------------------------------------------------------


def unix_listeners(pid: int) -> list[str]:
    """The paths of the Unix sockets in LISTEN that the process holds."""
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[len("socket:[") : -1])
    found = []
    for line in Path(f"/proc/{pid}/net/unix").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 7 and fields[6] in inodes and int(fields[3], 16) & 0x10000:
            found.append(fields[7] if len(fields) > 7 else "")
    return sorted(found)


@pytest.fixture
def home(site, monkeypatch):
    """The data directory of the site, for a kernel in a process of its own."""
    site.kernel.stop()
    monkeypatch.delenv(GATEWAY_ENV, raising=False)
    return site.data


def test_a_kernel_that_is_not_asked_holds_no_gateway_socket_and_no_network_one(home):
    kernel = Running(home)
    try:
        kernel.wait_for(STARTED)
        time.sleep(0.5)
        listening = unix_listeners(kernel.proc.pid)
        found = zero_egress.sockets_off_the_machine(kernel.proc.pid)
    finally:
        status = kernel.end()
    assert status == 0, kernel.output
    assert listening == [] and found == []
    assert not (home / "sovereign" / "run" / "gateway").exists()
    assert "Gateway" not in kernel.output


def test_a_kernel_asked_to_serve_holds_one_unix_socket_and_no_network_one_and_removes_it(
    home,
):
    kernel = Running(home, NGARI_GATEWAY="1")
    path = str(gateway_socket_path(home))
    try:
        kernel.wait_for("Gateway: on, 1 uid(s) allowed")
        seen = []
        for _ in range(5):
            seen.append(unix_listeners(kernel.proc.pid))
            assert zero_egress.sockets_off_the_machine(kernel.proc.pid) == []
            time.sleep(0.1)
        assert os.path.exists(path)
    finally:
        status = kernel.end()
    assert status == 0, kernel.output
    assert [len(found) for found in seen] == [1] * 5
    assert all(found[0].endswith("/gateway.sock") for found in seen)
    assert "Gateway: off" in kernel.output
    assert kernel.seen[-1].rstrip().endswith("Kernel stopped")
    assert not os.path.exists(path)
    Meter(home / "sovereign").close()
    actions = audit_actions(home)
    assert actions.index("kernel_started") < actions.index("gateway_started")
    assert actions.index("gateway_stopped") < actions.index("kernel_stopped")


def test_a_kernel_asked_to_serve_without_a_policy_file_exits_with_2_and_binds_nothing(
    home,
):
    (home / "sovereign" / "api_policy.json").unlink()
    kernel = Running(home, NGARI_GATEWAY="1")
    status = kernel.end(sig=None)
    assert status == 2, kernel.output
    assert (
        kernel.seen[-1]
        .rstrip()
        .endswith(
            "Cannot start: NGARI_GATEWAY=1 and the gateway cannot be started "
            f"({start_mod.REASONS['policy missing']})"
        )
    )
    assert STARTED not in kernel.output
    assert "kernel_started" not in audit_actions(home)
    assert not (home / "sovereign" / "run" / "gateway" / "gateway.sock").exists()
    Meter(home / "sovereign").close()


def test_a_kernel_given_a_mistyped_gateway_value_exits_with_2(home):
    kernel = Running(home, NGARI_GATEWAY="true")
    status = kernel.end(sig=None)
    assert status == 2, kernel.output
    assert (
        kernel.seen[-1]
        .rstrip()
        .endswith("Cannot start: NGARI_GATEWAY must be 1, 0 or unset")
    )
    assert STARTED not in kernel.output


def test_a_kernel_that_is_killed_leaves_a_socket_the_next_start_replaces(home):
    kernel = Running(home, NGARI_GATEWAY="1")
    path = gateway_socket_path(home)
    try:
        kernel.wait_for("Gateway: on, 1 uid(s) allowed")
    finally:
        kernel.end(sig=signal.SIGKILL)
    assert path.exists()  # nothing ran its stop
    again = Running(home, NGARI_GATEWAY="1")
    try:
        again.wait_for("Gateway: on, 1 uid(s) allowed")
    finally:
        assert again.end() == 0, again.output
    assert not path.exists()
    Meter(home / "sovereign").close()


# -- what the page says -----------------------------------------------------------------------


PAGE = " ".join((ROOT / "docs" / "GATEWAY.md").read_text().split())


def section(heading: str) -> str:
    """The text of the page from a heading to the next one of its level."""
    text = (ROOT / "docs" / "GATEWAY.md").read_text()
    level = heading.split(" ", 1)[0]
    body = text.split(f"\n{heading}\n", 1)[1]
    end = [i for i in (body.find(f"\n{level} "),) if i >= 0]
    return body[: end[0]] if end else body


def table_words(text: str) -> set[str]:
    """The first backticked word of each row of the tables in text."""
    import re

    return set(re.findall(r"^\| `([^`]+)` \|", text, re.MULTILINE))


def test_the_page_names_each_setting_and_each_reason_the_gateway_does_not_start():
    settings = section("### The settings")
    for name in (
        GATEWAY_ENV,
        start_mod.ADDRESS_ENV,
        "NGARI_ENGINE_UID",
        "NGARI_GATEWAY_GROUP",
        "NGARI_GATEWAY_MIN_TOKENS_PER_SECOND",
    ):
        assert f"| `{name}` |" in settings, name
    assert start_mod.DEFAULT_ADDRESS == "127.0.0.1:11434"
    assert "`127.0.0.1:11434`" in settings
    reasons = table_words(section("### Why the gateway does not start"))
    assert reasons == set(start_mod.REASONS)
    raised = {
        node.args[0].value
        for node in ast.walk(
            ast.parse((ROOT / "core/kernel/gateway/start.py").read_text())
        )
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", None) == "GatewayStartError"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    }
    assert raised <= reasons | {"clock", "meter"}
    assert {"clock", "meter"} <= reasons


def test_the_page_states_the_numbers_of_the_runs_and_the_client():
    from core.kernel.gateway import client, launch

    runs = " ".join(section("### Runs of agent code").split())
    assert f"no more than {launch.MAX_RUNS} runs at a time" in runs
    assert f"does not read what it is sent for {launch.WRITE_SECONDS:g} seconds" in runs
    assert f"within {launch.REQUEST_SECONDS:g} seconds ends the link" in runs
    assert (
        f"more than {launch.CARRY_LIMIT} bytes ahead of the reply it waits for" in runs
    )
    assert "`/ngari/ngari_gateway.py`" in runs and "`PYTHONPATH=/ngari`" in runs
    assert launch.CLIENT_MODULE == "ngari_gateway"
    assert (client.FD_ENV, client.KEY_ENV) == ("NGARI_GATEWAY_FD", "NGARI_GATEWAY_KEY")
    page = " ".join(section("### The client").split())
    assert "timeout=3600" in page and client.DEFAULT_SECONDS == 3600
    assert f"over {client.MAX_REQUEST_BYTES // 2**20} MiB" in page
    assert (
        f"over {client.MAX_REPLY_BYTES // 2**20} MiB (a stream, {client.MAX_STREAM_BYTES // 2**20} MiB)"
        in page
    )


def test_the_page_names_each_reason_a_run_is_not_started_and_each_a_call_fails():
    from core.kernel.gateway import client, launch

    runs = section("### Runs of agent code")
    for word in (
        launch.NOT_SERVING, launch.TOO_MANY, launch.NO_SANDBOX, launch.AGENT, launch.KEY,
    ):  # fmt: skip
        assert word in runs.replace("\n", " "), word
    found = table_words(section("### The client")) - {"reason"}
    words = {
        client.NO_GATEWAY, client.TOO_LARGE, client.CLOSED, client.TIMEOUT,
        client.BAD_REPLY, client.BUSY, client.BROKEN, client.STATUS, client.STREAM,
    }  # fmt: skip
    assert found - {"chat(model, messages, *, timeout=3600, **options)",
                    "complete(model, prompt, *, timeout=3600, **options)",
                    "models(*, timeout=3600)", "Client(fd, key)"} == words  # fmt: skip


def test_the_audit_page_names_the_entries_of_a_run():
    audit = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
    assert "`run` (true) for the key of a sandboxed run" in audit
    assert "`reason`: `operator`, `reuse`, `file` or `run`" in audit
    from core.kernel.data_plane import gateway_keys

    assert gateway_keys.RUN_ENDED == "run"
    identity = " ".join((ROOT / "docs" / "AGENT_IDENTITY.md").read_text().split())
    assert "the reason `operator`, `reuse`, `file` or `run`" in identity


def test_the_page_says_what_the_code_does_of_who_starts_a_run():
    page = " ".join((ROOT / "docs" / "GATEWAY.md").read_text().split())
    air = " ".join((ROOT / "docs" / "AIR_GAP.md").read_text().split())
    assert (
        "An application that holds the `Gateway` starts a run of agent code through "
        "`Gateway.launcher.run`, and that run has a connection to the gateway"
    ) in page
    assert "the kernel's own start runs no agent code" in page
    assert (
        "an application that holds the `Gateway` starts agent code through "
        "`Gateway.launcher.run`, and that run has one way to a model"
    ) in air
    assert "The kernel's own start runs no agent code" in air
    for text in (page, air):
        assert "gives each sandboxed run" not in text
        assert "the kernel runs agent code" not in text
    # Nothing in the kernel calls the launcher, as the pages say.
    for path in (ROOT / "core" / "kernel").rglob("*.py"):
        if path.name in ("launch.py",):
            continue
        assert ".launcher.run(" not in path.read_text(), path
    assert "launcher.run(" not in (ROOT / "core/kernel/__init__.py").read_text()


def test_the_page_says_how_long_a_run_key_lives_and_when_a_stale_one_is_ended():
    page = " ".join(section("### Runs of agent code").split())
    assert "good for the run's timeout and 60 seconds more" in page
    assert (
        "the next start of the gateway revokes every run key that is still alive"
        in page
    )
    assert "a key an operator minted is left alone" in page
    assert "on the socket's path for any process of that user id" in page


def test_the_stop_order_on_the_page_is_the_order_of_the_code():
    stopping = " ".join(section("### Stopping").split())
    assert (
        "The order is the runs' connections, the service (its connections, its "
        "socket, the refusals not yet written and `gateway_stopped`), the proxy "
        "and then the meter"
    ) in stopping
    source = (ROOT / "core/kernel/gateway/start.py").read_text()
    steps = re.findall(r'\("(launcher|service|proxy|meter)", self\.', source)
    assert steps == ["launcher", "service", "proxy", "meter"]


def test_a_kernel_asked_for_the_gateway_and_the_api_service_holds_two_unix_sockets(
    home,
):
    kernel = Running(home, NGARI_GATEWAY="1", NGARI_API_SERVICE="1")
    try:
        kernel.wait_for("Gateway: on, 1 uid(s) allowed")
        kernel.wait_for("API service: on, 1 uid(s) in its policy")
        listening = unix_listeners(kernel.proc.pid)
        assert zero_egress.sockets_off_the_machine(kernel.proc.pid) == []
    finally:
        status = kernel.end()
    assert status == 0, kernel.output
    assert sorted(path.rsplit("/", 1)[1] for path in listening) == [
        "api.sock",
        "gateway.sock",
    ]
    assert os.listdir(home / "sovereign" / "run" / "gateway") == []
    assert [p for p in os.listdir(home / "sovereign" / "run") if p != "gateway"] == []


def test_no_page_says_the_kernel_does_not_start_the_gateway_and_each_says_when_it_does():
    pages = [
        ROOT / "README.md",
        ROOT / "SECURITY.md",
        ROOT / "CHANGELOG.md",
        ROOT / "KNOWN_LIMITATIONS.md",
        ROOT / "scripts" / "controls.py",
        *(ROOT / "docs").rglob("*.md"),
    ]
    for page in pages:
        text = " ".join(page.read_text().split())
        for stale in (
            "not started by the kernel",
            "kernel does not start the gateway",
            "kernel does not start the service",
            "are not started by the kernel yet",
            "not start the gateway service or its proxy",
        ):
            assert stale not in text, (page.name, stale)
    security = " ".join((ROOT / "SECURITY.md").read_text().split())
    assert (
        "The gateway service, which the kernel starts only when `NGARI_GATEWAY=1` is "
        "set (with it unset nothing is started)"
    ) in security
    changelog = " ".join((ROOT / "CHANGELOG.md").read_text().split())
    assert (
        "Gateway service, started by the kernel only when `NGARI_GATEWAY=1`"
        in changelog
    )
    wording = (
        "The kernel starts the gateway service and its proxy only when "
        "NGARI_GATEWAY=1 is set, and with it unset nothing is started; "
        "python -m core.kernel starts no agent run, an application calls "
        "Gateway.launcher.run; inference engines stay reachable by host "
        "processes until the operating system confines them."
    )
    for page in (
        ROOT / "scripts" / "controls.py",
        ROOT / "docs" / "NIST_800_171.md",
        ROOT / "docs" / "validation" / "CMMC_TRACE.md",
    ):
        text = " ".join(page.read_text().replace('"\n            "', "").split())
        assert wording in text, page.name
