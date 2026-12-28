"""An apply, a revert and an emergency disable stopped at each durable step
leave settings the kernel starts on.

Each operation runs once to count its durable steps: the calls to os.replace,
os.link, os.rename and os.fsync. Then, on a copy of the store each time, it is
stopped before and after each step, as a killed process stops it. The next
start must leave a version in force that its audit entry backs, a pointer that
names it, no version file that no entry backs, and an audit chain that
verifies. With NGARI_CRASH_POINTS=1 every step is stopped; otherwise every
fourth, which keeps the check short.
"""

import os
import shutil

import pytest
from change_site import CERT_A, CERT_B, Site, setop

from core.kernel.data_plane import SovereignDataPlane, check_audit_chain
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.changes import ChangeEngine

STRIDE = 1 if os.environ.get("NGARI_CRASH_POINTS") == "1" else 4
DURABLE = ("replace", "link", "rename", "fsync")


class _Stopped(BaseException):
    """An operation stopped where nothing in the kernel can catch it."""


class _Steps:
    def __init__(self, monkeypatch):
        self.count = 0
        self.stop_at = None
        self.after = False
        for name in DURABLE:
            real = getattr(os, name)
            monkeypatch.setattr(os, name, self._wrap(real))

    def _wrap(self, real):
        def step(*args, **kwargs):
            self.count += 1
            if self.stop_at == self.count and not self.after:
                raise _Stopped
            result = real(*args, **kwargs)
            if self.stop_at == self.count and self.after:
                raise _Stopped
            return result

        return step


def _engine(store, plane):
    return ChangeEngine(
        store,
        audit=lambda action, actor, resource, details: plane.record(
            action, actor, resource, details
        ),
        mac_key=lambda: plane._audit_mac_key,
        timers=False,
    )


def _check(store, expect_numbers):
    """The settings a start leaves: the checks the docstring names."""
    plane = SovereignDataPlane(str(store))
    engine = _engine(plane.data_dir, plane)
    engine.recover()
    state = cs.scan(plane.data_dir, plane._audit_mac_key)
    base = cs.in_force(plane.data_dir, plane._audit_mac_key, state)
    assert base.number in expect_numbers
    assert cs.read_pointer(plane.data_dir) == base.number or base.number == 0
    assert cs.unbacked_versions(plane.data_dir, state) == []
    assert check_audit_chain(plane.audit_log, plane._audit_mac_key, None) is None
    return plane, engine, base


def _each_step(
    site, monkeypatch, tmp_path, operation, expect_numbers, after_check=None
):
    """operation(plane, engine, store) once to count, then stopped at each step."""
    steps = _Steps(monkeypatch)
    scratch = tmp_path / "pristine"
    shutil.copytree(site.data, scratch, symlinks=True)

    def run(label, stop_at, after):
        target = tmp_path / f"run-{label}"
        shutil.copytree(scratch, target, symlinks=True)
        plane = SovereignDataPlane(str(target / "sovereign"))
        engine = _engine(plane.data_dir, plane)
        steps.count, steps.stop_at, steps.after = 0, stop_at, after
        try:
            operation(plane, engine, plane.data_dir)
            stopped = False
        except _Stopped:
            stopped = True
        steps.stop_at = None
        return target, stopped

    target, stopped = run("count", None, False)
    assert not stopped
    total = steps.count
    assert total > 4
    shutil.rmtree(target)
    for stop in range(1, total + 1, STRIDE):
        for after in (False, True):
            target, stopped = run(f"{stop}-{after}", stop, after)
            assert stopped
            plane, engine, base = _check(target / "sovereign", expect_numbers)
            if after_check:
                after_check(plane, engine, base)
            shutil.rmtree(target)
    return total


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


def _signed(site, *ops, extra=()):
    change = site.draft("alice", "console.access", *ops, extra=extra)
    assert site.sign("alice", change)[0] == 0
    return change


def test_an_apply_stopped_at_each_durable_step_leaves_settings_the_kernel_starts_on(
    site, monkeypatch, tmp_path
):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    change = _signed(site, *setop("/console/server_cert_sha256", CERT_B))

    def operation(plane, engine, store):
        engine.apply(change)

    def after(plane, engine, base):
        # in force and unconfirmed, or not applied and still applicable, or
        # applied and then reverted by the start (an unconfirmed change is never
        # rolled forward)
        state = cs.scan(plane.data_dir, plane._audit_mac_key)
        if base.number == 1 and change not in state.consumed:
            result = engine.apply(change)
            assert result["to_version"] == 2
        elif base.number == 1:
            with pytest.raises(Exception, match="used|withdrawn"):
                engine.apply(change)
        else:
            assert cs.effective(base.settings)["server_cert_sha256"] == CERT_B
            with pytest.raises(Exception, match="used|withdrawn"):
                engine.apply(change)

    _each_step(site, monkeypatch, tmp_path, operation, {1, 2}, after)


def test_a_revert_stopped_at_each_durable_step_leaves_settings_the_kernel_starts_on(
    site, monkeypatch, tmp_path
):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    change = _signed(
        site,
        *setop("/console/server_cert_sha256", CERT_B),
        extra=["--confirm-seconds", "600"],
    )
    site.engine.apply(change)

    def operation(plane, engine, store):
        engine.recover()  # a start with the window still open
        engine.revert(change, "operator", "alice")

    def after(plane, engine, base):
        state = cs.scan(plane.data_dir, plane._audit_mac_key)
        if state.pending is None:
            assert base.number == 1
        else:
            assert state.pending["id"] == change and base.number == 2

    _each_step(site, monkeypatch, tmp_path, operation, {1, 2}, after)


def test_an_emergency_disable_stopped_at_each_durable_step_leaves_settings_the_kernel_starts_on(
    site, monkeypatch, tmp_path
):
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    site.applied(
        "alice", "console.session", *setop("/console/banner", "Authorized use only")
    )
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A),
        *setop("/console/enabled", True),
    )  # fmt: skip

    def operation(plane, engine, store):
        from core.kernel.data_plane import append_audit

        def record(details):
            append_audit(
                store / "audit" / "sovereign_audit.log", "console_emergency_disabled",
                "alice", "console", {**details, "fingerprint": "-"},
            )  # fmt: skip

        cs.emergency_disable(
            store, record, "2026-12-09T00:00:00Z", plane._audit_mac_key
        )

    def after(plane, engine, base):
        enabled = cs.effective(base.settings)["enabled"]
        assert enabled is (base.number == 3)

    _each_step(site, monkeypatch, tmp_path, operation, {3, 4}, after)
