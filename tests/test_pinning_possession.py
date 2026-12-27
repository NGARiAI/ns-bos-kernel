"""A console role, a change signature, an approval and a confirm each need an
identity whose card the log shows proved to hold its key (the entry that pinned
the operator or a later card check says possession checked). An operator pinned
with `--without-card` has neither, so the kernel refuses all four."""

import pytest

from core.kernel.data_plane import changes as ch
from core.kernel.data_plane import pinning
from tests.change_site import CERT_A, CERT_B, Site, setop
from tests.test_pinning_records import log, proved


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    site = Site(tmp_path, soft_card, monkeypatch)
    site.engine = site.make_engine(pinning_check=pinning.pinning_check)
    return site


def pinned(site, user, possession=True):
    """What `keys pin-operator` and `keys set-roles` wrote for user."""
    details = {"name": user.capitalize(), "fingerprint": site.fingerprints[user]}
    if possession:
        details["possession"] = "checked"
    log(site, "operator_pinned", user, details)
    log(site, "roles_changed", user, {"from": [], "to": ["admin"]})


def refused(site, change):
    with pytest.raises(ch.Refusal) as caught:
        site.engine.apply(change)
    return caught.value.reason


def test_a_console_role_goes_only_to_a_card_that_was_proved(site):
    pinned(site, "alice")
    pinned(site, "bob", possession=False)
    change = site.draft(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    assert site.sign("alice", change)[0] == 0
    assert refused(site, change) == "pinning"
    assert not site.entries("change_applied")
    proved(site, "bob", site.fingerprints["bob"])
    assert site.engine.apply(change)["to_version"] == 1


def test_a_role_that_is_removed_or_kept_needs_no_proof_of_the_holder(site):
    pinned(site, "alice")
    pinned(site, "bob")
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    log(
        site,
        "operator_pinned",
        "bob",
        {"name": "Bob", "fingerprint": site.fingerprints["bob"]},
    )
    change = site.draft(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    assert site.sign("alice", change)[0] == 0
    assert site.engine.apply(change)  # nothing is granted that bob did not hold


def test_a_change_signature_needs_a_card_that_was_proved(site):
    pinned(site, "alice")
    pinned(site, "carol", possession=False)
    change = site.draft("carol", "console.session", *setop("/console/banner", "x"))
    assert site.sign("carol", change)[0] == 0
    assert refused(site, change) == "pinning"
    proved(site, "carol", site.fingerprints["carol"])
    assert site.engine.apply(change)["to_version"] == 1


def test_an_approval_needs_a_card_that_was_proved(site):
    pinned(site, "alice")
    pinned(site, "bob", possession=False)
    pinned(site, "carol")
    change = site.draft(
        "alice", "console.roles", *setop("/console/roles/carol", ["console-approver"]),
        extra=["--second", "bob", "--witnessed-by", "W"],
    )  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    assert site.sign("bob", change, verb="approve")[0] == 0
    assert refused(site, change) == "pinning"
    proved(site, "bob", site.fingerprints["bob"])
    assert site.engine.apply(change)["to_version"] == 1


def test_a_confirm_needs_a_card_that_was_proved(site):
    pinned(site, "alice")
    site.applied(
        "alice", "console.roles", *setop("/console/roles/alice", ["console-viewer"])
    )
    site.applied(
        "alice", "console.session", *setop("/console/banner", "Authorized use only")
    )
    site.applied("alice", "console.access", *setop("/console/server_cert_sha256", CERT_A),
                 *setop("/console/enabled", True))  # fmt: skip
    change = site.draft("alice", "console.access", *setop("/console/server_cert_sha256", CERT_B),
                        extra=["--confirm-seconds", "600"])  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    assert site.engine.apply(change)["confirm_until"]
    # the log's latest word on alice is now a pin with no proof
    log(
        site,
        "operator_pinned",
        "alice",
        {"name": "Alice", "fingerprint": site.fingerprints["alice"]},
    )
    code = site.engine.confirm_code(change)
    assert site.confirm("alice", change, code)[0] == 0
    site.engine.tick()
    assert not site.entries("change_confirmed")
    assert site.entries("change_confirm_refused")[0]["details"]["reason"] == "signer"
    assert site.engine._signer_problem("alice", site.fingerprints["alice"]) == "pinning"


def test_a_card_check_after_the_pin_is_the_proof(site):
    log(
        site,
        "operator_pinned",
        "alice",
        {"name": "Alice", "fingerprint": site.fingerprints["alice"]},
    )
    log(site, "roles_changed", "alice", {"from": [], "to": ["admin"]})
    assert (
        pinning.pinning_check(site.store, "alice", site.fingerprints["alice"])
        == "pinning"
    )
    proved(site, "alice", site.fingerprints["alice"])
    assert (
        pinning.pinning_check(site.store, "alice", site.fingerprints["alice"]) is None
    )


def test_a_hand_copied_identity_has_no_proof(site):
    assert (
        pinning.pinning_check(site.store, "alice", site.fingerprints["alice"])
        == "pinning"
    )


def test_versions_on_disk_with_no_log_count_as_a_console(site, tmp_path):
    pinned(site, "alice")
    site.applied("alice", "console.session", *setop("/console/banner", "x"))
    (site.store / "audit" / "sovereign_audit.log").unlink()
    assert pinning.console_exists(site.store)
    assert (
        pinning.pinning_check(site.store, "alice", site.fingerprints["alice"])
        == "pinning"
    )
