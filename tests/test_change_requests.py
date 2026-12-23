"""Change requests: drafting, signing, approving and applying
(docs/CHANGE_REQUESTS.md)."""

import hashlib
import json
import os
from datetime import timedelta

import pytest
from change_site import CERT_A, CERT_B, Site, filed, forged_record, setop
from pin_login_values import stored

from core.kernel.data_plane import changes as ch
from core.kernel.data_plane import changes_cli, node_id
from core.kernel.data_plane import console_settings as cs
from core.kernel.data_plane.agent_manifest import canonical
from core.kernel.data_plane.operator_auth import (
    APPROVAL_LABEL,
    CHALLENGE_LABEL,
    CHANGE_LABEL,
    CONFIRM_LABEL,
    ESIGN_LABEL,
    MANIFEST_LABEL,
    SUSPENSION_LABEL,
    challenge,
)


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    return Site(tmp_path, soft_card, monkeypatch)


def refusal(site, change, via="mark"):
    with pytest.raises(ch.Refusal) as caught:
        site.engine.apply(change, via)
    return caught.value.reason


def request_of(site, change):
    return ch.read_request(site.store, change)


# -- the request and its digest -----------------------------------------------------------------


def test_the_digest_is_sha256_of_the_canonical_request(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    path = ch.request_path(site.store, change)
    request = json.loads(path.read_text())
    assert path.read_bytes() == canonical(request) + b"\n"
    sha = hashlib.sha256(canonical(request)).hexdigest()
    assert ch.change_sha256(request) == sha
    _rc, out, _err = site.changes("alice", "show", change)
    assert out.splitlines()[-1] == f"digest: {sha}"
    assert path.stat().st_mode & 0o777 == 0o600


def test_a_request_is_filed_once_and_its_fields_are_checked(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    request = request_of(site, change)
    with pytest.raises(FileExistsError):
        ch.file_request(site.store, request)
    for bad in (
        {**request, "extra": 1},
        {**request, "id": "XYZ"},
        {**request, "summary": "a\nb"},
        {**request, "summary": "x" * 201},
        {**request, "declared": {**request["declared"], "approvals": True}},
        {**request, "class": "agent.release"},
        {**request, "expires_at": "2099-01-01T00:00:00Z"},
        {**request, "base_version": 1.5},
    ):
        with pytest.raises(ch.ChangeError):
            ch.check_request(bad)


def test_a_request_that_is_not_canonical_or_repeats_a_key_is_not_read(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    path = ch.request_path(site.store, change)
    request = json.loads(path.read_text())
    path.write_text(json.dumps(request, indent=2))
    with pytest.raises(ch.Refusal) as caught:
        ch.read_request(site.store, change)
    assert caught.value.reason == "digest"
    path.write_bytes(
        path.read_bytes().replace(b'"version":1', b'"version":1,"version":1')
    )
    with pytest.raises(ch.Refusal):
        ch.read_request(site.store, change)


def test_the_change_labels_are_distinct_from_every_other_label():
    labels = [CHANGE_LABEL, CONFIRM_LABEL, CHALLENGE_LABEL, ESIGN_LABEL, MANIFEST_LABEL,
              SUSPENSION_LABEL, APPROVAL_LABEL]  # fmt: skip
    assert len(set(labels)) == len(labels)
    assert (
        CHANGE_LABEL == b"ngari-change-signature-v1"
        and CONFIRM_LABEL == b"ngari-change-confirm-v1"
    )


def test_a_change_signature_does_not_verify_as_a_gate_challenge_or_an_approval(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    assert site.sign("alice", change)[0] == 0
    (record,) = ch.read_signatures(site.store, change)
    request = request_of(site, change)
    ident = ch.identities_by_user(site.store)["alice"]
    body = ch.signature_body("requester", ch.change_sha256(request), request["node"], "alice",
                             ident["name"], ident["fingerprint"], record.record["signed_at"], record.nonce,
                             record.record["apply_after"], record.record["apply_before"])  # fmt: skip
    from cryptography import x509

    from core.kernel.data_plane.operator_auth import (
        CardAuthenticator,
        OperatorAuthError,
    )

    cert = x509.load_pem_x509_certificate(
        (site.store / "operators" / "alice.pem").read_bytes()
    )
    sig = bytes.fromhex(record.signature)
    CardAuthenticator._verify(
        cert, sig, ch.signature_message(body), ident["fingerprint"]
    )
    for other in (
        challenge("keys migrate", site.store, ident["fingerprint"], b"n" * 32),
        APPROVAL_LABEL + b"\0" + canonical(body),
        SUSPENSION_LABEL + b"\0" + canonical(body),
        MANIFEST_LABEL + b"\0" + canonical(body),
        CONFIRM_LABEL + b"\0" + canonical(body),
        ESIGN_LABEL + b"\0" + canonical(body),
    ):
        with pytest.raises(OperatorAuthError):
            CardAuthenticator._verify(cert, sig, other, ident["fingerprint"])


def test_the_gate_challenge_names_the_stores_real_path(site, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(site.store)
    assert challenge("keys migrate", link, "f" * 64, b"n") == challenge(
        "keys migrate", site.store, "f" * 64, b"n"
    )


# -- the signing path: the command line ----------------------------------------------------------------


def test_the_cli_signs_the_stores_copy_and_not_a_given_file(site, tmp_path, capsys):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    elsewhere = tmp_path / "other.json"
    elsewhere.write_text("{}")
    with pytest.raises(SystemExit):
        site.changes("alice", "sign", str(elsewhere), "--file", str(elsewhere))
    assert site.changes("alice", "sign", str(elsewhere), "PIN")[0] == 1  # not an id
    sha = ch.change_sha256(request_of(site, change))
    rc, out, _err = site.sign("alice", change)
    assert rc == 0 and f"digest: {sha}" in out


def test_the_cli_prints_control_characters_escaped_and_the_digest_last(site):
    change = site.draft(
        "alice", "console.session", *setop("/console/banner", "ok"), summary="plain"
    )
    request = request_of(site, change)
    request["summary"] = (
        "a\x1b[31mred\x07"  # a request written by hand, as a shell could
    )
    with pytest.raises(ch.ChangeError):
        ch.check_request(request)  # the schema refuses it first
    # a bidi control is not printable text: the schema refuses it at the draft
    rc, out, err = site.changes("alice", "draft", "console.session", "--by", "alice",
                                *setop("/console/banner", "caf\u00e9 \u202e"))  # fmt: skip
    assert rc == 1 and "printable" in err
    # non-ASCII text that passes the schema is shown escaped
    change2 = site.draft("alice", "console.session", *setop("/console/banner", "caf\u00e9"),
                         summary="r\u00e9sum\u00e9")  # fmt: skip
    rc, out, err = site.sign("alice", change2)
    assert rc == 0, err
    assert "\u00e9" not in out and "\\u00e9" in out and "\\xe9" in out
    printed = out.split("signed ")[0].splitlines()
    assert printed[-1].startswith("digest: ")
    assert [i for i, line in enumerate(printed) if line.startswith("digest: ")] == [
        len(printed) - 1
    ]


def test_the_cli_refuses_a_preview_that_does_not_match(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    path = ch.request_path(site.store, change)
    request = json.loads(path.read_text())
    request["preview_sha256"] = "0" * 64
    path.write_bytes(ch.request_bytes(request))
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "preview" in err
    assert not (site.store / "changes" / "signatures" / change).exists()
    (entry,) = site.entries("change_sign_refused")
    assert entry["details"]["reason"] == "preview" and entry["resource"] == change


def test_a_request_with_lowered_danger_fields_is_refused_understated(site):
    request = filed(site, "alice", "console.session", [{"op": "set", "path": "/console/session/idle_seconds", "value": 600}],
                    declared={"dangerous": False, "approvals": 0, "confirm_seconds": 0, "reduces_exposure": False})  # fmt: skip
    forged_record(site, "alice", request, "requester")
    assert refusal(site, request["id"]) == "understated"
    refused = site.entries("change_apply_refused")
    assert refused[-1]["details"]["reason"] == "understated"


def test_the_cli_refuses_to_sign_an_understated_request(site):
    request = filed(site, "alice", "console.session", [{"op": "set", "path": "/console/session/idle_seconds", "value": 600}],
                    declared={"dangerous": False, "approvals": 0, "confirm_seconds": 0, "reduces_exposure": False})  # fmt: skip
    rc, _out, err = site.sign("alice", request["id"])
    assert rc == 1 and "understated" in err
    assert not (site.store / "changes" / "signatures" / request["id"]).exists()


def test_a_declared_reduction_that_is_not_one_is_understated(site):
    request = filed(site, "alice", "console.session", [{"op": "set", "path": "/console/banner", "value": "x"}],
                    declared={"dangerous": False, "approvals": 0, "confirm_seconds": 0, "reduces_exposure": True})  # fmt: skip
    assert site.sign("alice", request["id"])[2].count("understated") == 1


def test_a_single_signer_timer_above_600_seconds_is_refused_timer(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    rc, _out, err = site.changes("alice", "draft", "console.access", "--by", "alice",
                                *setop("/console/server_cert_sha256", CERT_B), "--confirm-seconds", "601")  # fmt: skip
    assert rc == 1 and "timer" in err
    request = filed(site, "alice", "console.access", [{"op": "set", "path": "/console/server_cert_sha256", "value": CERT_B}],
                    declared={"dangerous": False, "approvals": 0, "confirm_seconds": 601, "reduces_exposure": False})  # fmt: skip
    forged_record(site, "alice", request, "requester")
    assert refusal(site, request["id"]) == "timer"


def test_a_change_with_no_timer_declares_none(site):
    rc, _out, err = site.changes("alice", "draft", "console.session", "--by", "alice",
                                *setop("/console/banner", "x"), "--confirm-seconds", "60")  # fmt: skip
    assert rc == 1 and "timer" in err


# -- who may sign --------------------------------------------------------------------------------------


def test_the_cli_refuses_to_sign_when_roles_json_is_absent(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    os.unlink(site.store / "roles.json")
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "no roles" in err
    assert site.entries("change_sign_refused")[-1]["details"]["reason"] == "no roles"


def test_no_change_applies_when_roles_json_is_absent(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    assert site.sign("alice", change)[0] == 0
    os.unlink(site.store / "roles.json")
    assert refusal(site, change) == "no roles"
    assert cs.scan(site.store).expected == 0


def test_each_command_is_checked_against_the_merged_role_mapping(site):
    site.set_roles({"alice": ["admin"], "bob": ["author"], "carol": ["admin"]})
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    rc, _out, err = site.sign("bob", change)
    assert rc == 1 and "drafter" in err
    own = site.draft("bob", "console.session", *setop("/console/banner", "y"))
    rc, _out, err = site.sign("bob", own)
    assert rc == 1 and "does not hold the admin role" in err
    merged = ch.merged_roles(
        site.store, {"console": {"roles": {"bob": ["console-approver"]}}}
    )
    assert merged["bob"] == ["author", "console-approver"] and merged["alice"] == [
        "admin"
    ]
    assert ch.merged_roles(site.store, {}) == {
        "alice": ["admin"],
        "bob": ["author"],
        "carol": ["admin"],
    }


def test_the_requester_signs_only_as_the_drafters_person(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    rc, _out, err = site.sign("bob", change)
    assert rc == 1 and "drafter" in err
    assert not (site.store / "changes" / "signatures" / change).exists()


def test_a_requester_without_the_class_role_cannot_sign(site):
    site.set_roles({"alice": ["author"], "bob": ["admin"]})
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "admin" in err


def _approver_grant(site):
    """Version 1 with carol an approver, through the first grant."""
    change = site.draft(
        "alice", "console.roles", *setop("/console/roles/carol", ["console-approver"]),
        extra=["--second", "bob", "--witnessed-by", "J. Witness, site security officer"],
    )  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.sign("bob", change, verb="approve")
    assert rc == 0, err
    return change, site.engine.apply(change)


def test_a_dangerous_change_needs_a_second_person(site):
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("alice", change)[0] == 0
    assert refusal(site, change) == "unsigned"
    rc, _out, err = site.sign("bob", change, verb="approve")
    assert rc == 1 and "role" in err  # bob holds no console-approver role yet
    _, _ = site, None


def test_the_first_approver_grant_needs_a_second_admin_and_names_both(site):
    change = site.draft("alice", "console.roles", *setop("/console/roles/carol", ["console-approver"]),
                        extra=["--second", "bob", "--witnessed-by", "J. Witness"])  # fmt: skip
    request = request_of(site, change)
    assert request["first_grant"] == {
        "first": {"user": "alice", "fingerprint": site.fingerprints["alice"]},
        "second": {"user": "bob", "fingerprint": site.fingerprints["bob"]},
        "witnessed_by": "J. Witness",
    }
    assert site.sign("alice", change)[0] == 0
    assert refusal(site, change) == "unsigned"
    assert site.sign("bob", change, verb="approve")[0] == 0
    done = site.engine.apply(change)
    assert done["to_version"] == 1
    (ack,) = site.entries("console_first_grant_acknowledged")
    assert (
        ack["details"]["first"]["user"] == "alice"
        and ack["details"]["second"]["user"] == "bob"
    )
    assert ack["details"]["witnessed_by"] == "J. Witness"
    (applied,) = site.entries("change_applied")
    assert [s["user"] for s in applied["details"]["signers"]] == ["alice", "bob"]


def test_a_first_grant_without_its_statement_is_not_drafted(site):
    rc, _out, err = site.changes("alice", "draft", "console.roles", "--by", "alice",
                                *setop("/console/roles/carol", ["console-approver"]))  # fmt: skip
    assert rc == 1 and "first" in err


def test_the_first_grant_names_both_signers_and_refuses_any_other_signer(site):
    change = site.draft("alice", "console.roles", *setop("/console/roles/dave", ["console-operator"]),
                        extra=["--second", "bob", "--witnessed-by", "W"])  # fmt: skip
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.sign("carol", change, verb="approve")
    assert rc == 1 and "second signer" in err
    # a carol approval the command line would refuse, forged: the kernel refuses it too
    forged_record(site, "carol", request_of(site, change), "approver")
    assert refusal(site, change) == "first grant"


def test_a_first_grant_statement_on_another_change_is_refused(site):
    request = filed(site, "alice", "console.session", [{"op": "set", "path": "/console/banner", "value": "x"}],
                    first_grant={"first": {"user": "alice", "fingerprint": site.fingerprints["alice"]},
                                 "second": {"user": "bob", "fingerprint": site.fingerprints["bob"]},
                                 "witnessed_by": "W"})  # fmt: skip
    forged_record(site, "alice", request, "requester")
    assert refusal(site, request["id"]) == "first grant"


def test_an_approver_after_the_first_grant_holds_console_approver(site):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.sign("bob", change, verb="approve")
    assert (
        rc == 1 and "console-approver" in err
    )  # admin is not enough once an approver exists
    assert site.sign("carol", change, verb="approve")[0] == 0
    assert site.engine.apply(change)["to_version"] == 2
    assert cs.effective(site.in_force().settings)["idle_seconds"] == 600


def test_self_approval_is_refused(site):
    _approver_grant(site)
    change = site.draft(
        "carol", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    site.set_roles({"alice": ["admin"], "bob": ["admin"], "carol": ["admin"]})
    assert site.sign("carol", change)[0] == 0
    rc, _out, _err = site.sign("carol", change, verb="approve")
    assert rc == 1


def test_a_reissued_card_of_the_requester_cannot_approve(site):
    _approver_grant(site)
    site.add_operator("carol2", "04", person="carol", cn="carol reissued")
    site.set_roles(
        {"alice": ["admin"], "bob": ["admin"], "carol": ["admin"], "carol2": ["admin"]}
    )
    # carol2 holds console-approver through a signed change
    change = site.draft(
        "alice", "console.roles", *setop("/console/roles/carol2", ["console-approver"])
    )
    assert site.sign("alice", change)[0] == 0
    assert site.sign("carol", change, verb="approve")[0] == 0
    site.engine.apply(change)
    change = site.draft(
        "carol", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("carol", change)[0] == 0
    rc, _out, err = site.sign("carol2", change, verb="approve")
    assert rc == 1 and "own request" in err
    forged_record(site, "carol2", request_of(site, change), "approver")
    assert refusal(site, change) == "self approval"


def test_the_requester_needs_the_drafters_person_at_apply_too(site):
    request = filed(
        site,
        "alice",
        "console.session",
        [{"op": "set", "path": "/console/banner", "value": "x"}],
    )
    forged_record(site, "bob", request, "requester")
    assert refusal(site, request["id"]) == "not drafter"


# -- apply: the checks in order ---------------------------------------------------------------------------


def test_a_stale_base_version_is_refused(site):
    first = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    second = site.draft("alice", "console.session", *setop("/console/banner", "two"))
    for change in (first, second):
        assert site.sign("alice", change)[0] == 0
    site.engine.apply(first)
    assert refusal(site, second) == "stale"
    rc, _out, _err = site.sign("bob", second)
    assert rc == 1


def test_an_applied_reverted_or_cancelled_id_is_never_applied_again(site):
    change, _ = site.applied(
        "alice", "console.session", *setop("/console/banner", "one")
    )
    assert refusal(site, change) == "consumed"
    cancelled = site.draft("alice", "console.session", *setop("/console/banner", "two"))
    site.engine.cancel(cancelled, "alice")
    assert refusal(site, cancelled) == "consumed"
    rc, _out, err = site.sign("alice", cancelled)
    assert rc == 1 and "used or withdrawn" in err


def test_a_signed_request_cannot_be_cancelled_from_the_console(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    with pytest.raises(ch.Refusal) as caught:
        site.engine.cancel(change, "alice")
    assert caught.value.reason == "signed"
    assert not site.entries("change_cancelled")


def test_a_request_not_found_or_expired_is_refused(site):
    assert refusal(site, "0" * 16) == "not found"
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    site.clock.advance(25 * 3600)
    assert refusal(site, change) == "expired"
    site.engine.tick()
    (entry,) = site.entries("change_expired")
    assert entry["resource"] == change


def test_a_signature_for_another_node_is_refused(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    node = json.loads((site.store / "node.json").read_text())
    node["node"] = "1" * 32
    (site.store / "node.json").write_text(json.dumps(node))
    assert refusal(site, change) == "node"
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "another node" in err


def test_the_stored_request_changed_after_signing_is_refused_digest(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    path = ch.request_path(site.store, change)
    request = json.loads(path.read_text())
    request["summary"] = "something else"
    path.write_bytes(ch.request_bytes(request))
    assert refusal(site, change) == "digest"
    path.write_text("not json")
    assert refusal(site, change) == "digest"


def test_the_signature_is_checked_against_kernel_held_identity_not_the_files_fields(
    site,
):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    path = ch.signature_path(site.store, change, "requester", "alice")
    record = json.loads(path.read_text())
    # a record claiming bob's name and certificate, signed by alice's card
    bad = dict(record, name="Bob", fingerprint=site.fingerprints["bob"])
    path.write_bytes(canonical(bad) + b"\n")
    # the kernel rebuilds name and fingerprint from alice's operator file
    assert site.engine.apply(change)["to_version"] == 1


def test_a_signature_record_whose_time_was_changed_does_not_verify(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    path = ch.signature_path(site.store, change, "requester", "alice")
    record = json.loads(path.read_text())
    record["apply_before"] = ch.stamp(
        ch.parse_time(record["apply_before"]) + timedelta(minutes=5)
    )
    path.write_bytes(canonical(record) + b"\n")
    assert refusal(site, change) == "signature"


def test_a_signature_made_for_other_content_is_refused(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    path = ch.signature_path(site.store, change, "requester", "alice")
    record = json.loads(path.read_text())
    record["nonce"] = "0" * 32
    path.write_bytes(canonical(record) + b"\n")
    assert refusal(site, change) == "signature"
    record["signature"] = "zz"
    path.write_bytes(canonical(record) + b"\n")
    assert refusal(site, change) == "signature"
    path.write_text("[]")
    assert refusal(site, change) == "signature"


def test_a_signature_outside_created_at_and_expires_at_is_refused(site):
    request = filed(
        site,
        "alice",
        "console.session",
        [{"op": "set", "path": "/console/banner", "value": "x"}],
    )
    created = ch.parse_time(request["created_at"])
    forged_record(site, "alice", request, "requester", signed_at=ch.stamp(created - timedelta(hours=1)),
                  before=ch.stamp(created + timedelta(minutes=30)))  # fmt: skip
    assert refusal(site, request["id"]) == "signature time"


def test_a_window_longer_than_a_day_or_past_expiry_is_refused(site):
    request = filed(
        site,
        "alice",
        "console.session",
        [{"op": "set", "path": "/console/banner", "value": "x"}],
    )
    expires = ch.parse_time(request["expires_at"])
    forged_record(
        site,
        "alice",
        request,
        "requester",
        before=ch.stamp(expires + timedelta(hours=1)),
    )
    assert refusal(site, request["id"]) == "signature time"


def test_an_apply_outside_the_last_signers_window_is_refused(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change, "--apply-within", "10m")[0] == 0
    site.clock.advance(11 * 60)
    assert refusal(site, change) == "window"
    later = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert (
        site.sign("alice", later, "--apply-after", "1h", "--apply-within", "2h")[0] == 0
    )
    assert refusal(site, later) == "window"
    site.clock.advance(3600 + 5)
    assert site.engine.apply(later)["to_version"] == 1


def test_the_governing_window_is_the_intersection_of_every_signers_window(site):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("alice", change, "--apply-within", "5h")[0] == 0
    assert site.sign("carol", change, "--apply-within", "10m", verb="approve")[0] == 0
    records = ch.read_signatures(site.store, change)
    start, end = ch.governing_window(records)
    carol = next(r for r in records if r.user == "carol")
    assert end == carol.apply_before and start >= max(r.signed_at for r in records)
    site.clock.advance(11 * 60)
    assert refusal(site, change) == "window"


def test_a_signer_cannot_widen_an_earlier_signers_window(site):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("alice", change, "--apply-within", "20m")[0] == 0
    rc, _out, err = site.sign("carol", change, "--apply-within", "5h", verb="approve")
    assert rc == 0, err
    site.clock.advance(21 * 60)
    assert refusal(site, change) == "window"


def test_an_empty_window_is_refused_by_the_cli(site):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert (
        site.sign("alice", change, "--apply-after", "2h", "--apply-within", "3h")[0]
        == 0
    )
    rc, _out, err = site.sign("carol", change, "--apply-within", "30m", verb="approve")
    assert rc == 1 and "window" in err
    assert not ch.signature_path(site.store, change, "approver", "carol").exists()


def test_a_wrong_pin_signs_nothing_and_is_recorded(site, tmp_path):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    (tmp_path / "wrong").write_text("999999")
    (tmp_path / "wrong").chmod(0o600)
    rc, _out, _err = site.run(changes_cli, "alice", "sign", change, "PIN", pin="wrong")
    assert rc == 1
    assert not (site.store / "changes" / "signatures" / change).exists()
    assert site.entries("change_sign_refused")[-1]["details"]["reason"] in (
        "pin",
        "card",
    )


def test_a_signature_is_recorded_without_the_pin_or_signature_bytes(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    (entry,) = site.entries("change_signed")
    assert entry["actor"] == "alice" and entry["details"]["role"] == "requester"
    assert "123456" not in json.dumps(entry) and "signature" not in entry["details"]
    log = (site.store / "audit" / "sovereign_audit.log").read_text()
    assert "123456" not in log


def test_signing_twice_is_refused(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.sign("alice", change)
    assert rc == 1 and "already" in err


# -- policy tests and preview -------------------------------------------------------------------------------------


def test_policy_tests_and_the_preview_run_again_at_apply(site):
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    change = site.draft("alice", "console.access", *setop("/console/enabled", True))
    request = request_of(site, change)
    preview = ch.build_preview(
        site.store, "console.access", request["ops"], site.in_force().settings
    )
    assert any(
        t["name"] == "banner is set" and t["result"] == "fail" for t in preview["tests"]
    )
    assert site.sign("alice", change)[0] == 0
    assert refusal(site, change) == "tests"
    # a state change since the signers looked: the preview does not match
    other = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    assert site.sign("alice", other)[0] == 0
    # who holds admin only changes a warning, which no digest covers
    site.set_roles({"alice": ["admin"]})
    site.set_roles({"alice": ["admin"], "bob": ["admin"], "carol": ["admin"]})
    # a test that now gives another result is a changed preview
    site.engine = site.make_engine(
        extra_tests=(
            lambda store, before, after: [
                {"name": "site rule", "result": "pass", "detail": ""}
            ],
        )
    )
    assert refusal(site, other) == "preview"


def test_a_bind_on_a_wildcard_is_refused(site):
    from core.kernel.data_plane.console_settings import bind_problem

    assert (
        bind_problem({"interface": "mgmt0", "address": "0.0.0.0", "port": 443}) is None
    )
    tests = ch.policy_tests(
        site.store,
        {},
        {
            "console": {
                "bind": {"interface": "mgmt0", "address": "0.0.0.0", "port": 443}
            }
        },
    )
    assert [t["result"] for t in tests if t["name"] == "bind is not a wildcard"] == [
        "fail"
    ]
    tests = ch.policy_tests(
        site.store,
        {},
        {"console": {"bind": {"interface": "mgmt0", "address": "::", "port": 443}}},
    )
    assert [t["result"] for t in tests if t["name"] == "bind is not a wildcard"] == [
        "fail"
    ]


def test_a_bind_off_loopback_fails_until_an_interface_check_is_installed(site):
    bind = {"interface": "mgmt0", "address": "192.0.2.10", "port": 443}
    after = {"console": {"bind": bind, "allow": ["192.0.2.32/28"]}}
    tests = ch.policy_tests(site.store, {}, after)
    assert [t["result"] for t in tests if "named interface" in t["name"]] == ["fail"]
    ok = lambda b: {
        "name": "bind is loopback or an address of a named interface",
        "result": "pass",
        "detail": "",
    }
    tests = ch.policy_tests(site.store, {}, after, interface_check=ok)
    assert not [t for t in tests if t["result"] == "fail"]
    tests = ch.policy_tests(
        site.store, {}, {"console": {"bind": bind}}, interface_check=ok
    )
    assert [t["name"] for t in tests if t["result"] == "fail"] == [
        "allowlist is not empty off loopback"
    ]


def test_a_test_login_on_refuses_a_bind_off_loopback(site):
    def ok(bind):
        return {
            "name": "bind is loopback or an address of a named interface",
            "result": "pass",
            "detail": "",
        }

    site.engine = site.make_engine(interface_check=ok)
    _backed_login(site)
    request = filed(site, "alice", "console.access", [
        {"op": "set", "path": "/console/bind", "value": {"interface": "mgmt0", "address": "192.0.2.10", "port": 443}},
        {"op": "set", "path": "/console/allow", "value": ["192.0.2.32/28"]},
    ], interface_check=ok, declared={"dangerous": True, "approvals": 1, "confirm_seconds": 600, "reduces_exposure": False})  # fmt: skip
    forged_record(site, "alice", request, "requester")
    forged_record(site, "bob", request, "approver")
    assert refusal(site, request["id"]) == "test login on"


def _backed_login(site):
    """A version that holds a test login the log says is on: its enabling entry
    is written and its end is far off."""
    base = site.in_force()
    number = cs.next_number(site.store, base.number)
    login = stored(user="bob")
    settings = {"console": {"enabled": True, "banner": "b", "server_cert_sha256": CERT_A,
                            "roles": {"bob": ["console-approver"]}, "test_login": login}}  # fmt: skip
    record = {"version": 1, "number": number, "change": None, "from_version": base.number,
              "applied_at": "2026-01-01T00:00:00Z", "confirm_seconds": 0, "settings": settings}  # fmt: skip
    cs.make_private_dir(cs.versions_dir(site.store))
    cs.version_path(site.store, number).write_bytes(cs.version_bytes(record))
    site.audit("change_applied", "alice", "e" * 16, {"to_version": number, "from_version": base.number,
                                                     "version_sha256": cs.version_sha256(record), "confirm_until": None})  # fmt: skip
    site.audit("console_test_login_enabled", "alice", "bob",
               {"change": login["change"], "expires_at": login["expires_at"]})  # fmt: skip
    cs.write_pointer(site.store, number)


# -- hooks left for later stages ------------------------------------------------------------------------------------


def test_a_ca_bundle_with_no_revocation_check_refuses_every_signature(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    trust = site.store / "console" / "trust"
    trust.mkdir(parents=True)
    (trust / "ca-bundle.pem").write_text("x")
    assert refusal(site, change) == "revocation stale"
    (trust / "ca-bundle.pem").unlink()
    assert site.engine.apply(change)["to_version"] == 1


def test_a_trust_check_can_refuse_a_revoked_signer(site):
    seen = []

    def check(store, user, fingerprint, reduces):
        seen.append((user, reduces))
        return "revoked"

    site.engine = site.make_engine(trust_check=check)
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    assert refusal(site, change) == "revoked"
    assert set(seen) == {("alice", False)}


def test_a_pinning_check_and_a_clock_check_can_refuse(site):
    site.engine = site.make_engine(pinning_check=lambda s, u, f: "unrecorded")
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    assert refusal(site, change) == "pinning"
    site.engine = site.make_engine(clock_check=lambda now: "early")
    assert refusal(site, change) == "clock"


def test_an_operator_disabled_as_idle_is_refused(site, monkeypatch):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    site.engine = site.make_engine(environ={"NGARI_OPERATOR_IDLE_DAYS": "30"})
    assert site.engine.apply(change)["to_version"] == 1  # a signature counts as use
    other = site.draft("alice", "console.session", *setop("/console/marking", "CUI"))
    assert site.sign("alice", other)[0] == 0
    site.clock.advance(31 * 86400)
    request = ch.read_request(site.store, other)
    # the window of a signature is a day at most, so the idle check is asked
    # directly: 31 days after the last use alice is disabled, and one day after not
    assert site.engine._idle("alice", 30) is True
    assert site.engine._idle("alice", None) is False
    del request


def test_who_was_last_seen_is_read_once_until_the_log_grows(site, monkeypatch):
    calls = []
    real = ch.last_seen
    monkeypatch.setattr(ch, "last_seen", lambda store: calls.append(1) or real(store))
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    for _ in range(5):
        site.engine._idle("alice", 30)
    assert len(calls) == 1
    site.draft("alice", "console.session", *setop("/console/marking", "x"))
    site.engine._idle("alice", 30)
    assert len(calls) == 2


def test_a_request_nobody_asks_to_withdraw_costs_no_signature_work(site, monkeypatch):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    request = ch.read_request(site.store, change)
    monkeypatch.setattr(ch, "identities_by_user", lambda store: pytest.fail("read"))
    assert (
        site.engine.withdrawal(request, ch.read_signatures(site.store, change)) is None
    )


def test_a_signature_and_a_confirm_count_as_use_of_the_card(site):
    from core.kernel.data_plane.operator_auth import last_seen

    assert "alice" not in last_seen(site.store)
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    assert "alice" in last_seen(site.store)


# -- what is checked at apply, not only when signing ---------------------------------------------------------


def _signed_change(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    return change


def test_a_signer_whose_certificate_is_not_pinned_is_refused(site):
    change = _signed_change(site)
    os.unlink(site.store / "operators" / "alice.pem")
    assert refusal(site, change) == "not pinned"


def test_a_signer_with_no_operator_file_is_refused_not_named(site):
    change = _signed_change(site)
    os.unlink(site.store / "operators" / "alice.json")
    assert refusal(site, change) == "not named"


def test_a_signer_whose_certificate_is_out_of_date_now_is_refused(site, monkeypatch):
    from core.kernel.data_plane.operator_auth import OperatorAuthError

    change = _signed_change(site)

    def expired(cert, fingerprint):
        raise OperatorAuthError("expired", "expired", fingerprint)

    monkeypatch.setattr(ch, "_check_validity", expired)
    assert refusal(site, change) == "certificate dates"


def test_a_signer_whose_key_is_not_accepted_now_is_refused(site, monkeypatch):
    change = _signed_change(site)
    monkeypatch.setattr(ch, "key_problem", lambda cert: "a key the kernel refuses")
    assert refusal(site, change) == "weak key"


def test_a_requester_who_lost_the_role_since_signing_is_refused(site):
    change = _signed_change(site)
    site.set_roles({"alice": ["author"], "bob": ["admin"]})
    assert refusal(site, change) == "role"


def test_an_unreadable_operator_file_refuses_the_apply(site):
    change = _signed_change(site)
    (site.store / "operators" / "bob.json").write_text("{not json")
    assert refusal(site, change) == "not named"


def test_an_unreadable_idle_setting_refuses_the_apply(site):
    change = _signed_change(site)
    site.engine = site.make_engine(environ={"NGARI_OPERATOR_IDLE_DAYS": "soon"})
    assert refusal(site, change) == "idle operator"


# -- the audit trail ----------------------------------------------------------------------------------------------------


def test_the_cli_entries_are_keyless_and_the_log_verifies(site):
    from core.kernel.data_plane import check_audit_chain

    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    site.engine.apply(change)
    for action in ("change_filed", "change_signed"):
        (entry,) = site.entries(action)
        assert "mac" not in entry
    assert "mac" in site.entries("change_applied")[0]
    assert (
        check_audit_chain(site.plane.audit_log, site.plane._audit_mac_key, None) is None
    )


def test_the_kernel_refuses_to_write_a_cli_action(site):
    for action in ("change_filed", "change_signed", "change_sign_refused", "change_confirm_signed",
                   "change_withdraw_signed", "change_abort_requested", "console_emergency_disabled"):  # fmt: skip
        with pytest.raises(ValueError):
            site.plane.record(action, "x", "y", {})


def test_a_refused_apply_is_recorded_with_its_reason_and_nothing_else(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert refusal(site, change) == "unsigned"
    (entry,) = site.entries("change_apply_refused")
    assert entry["resource"] == change and entry["details"] == {
        "reason": "unsigned",
        "via": "mark",
    }


def test_show_says_whether_each_signature_verifies(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    rc, _out, err = site.sign("alice", change)
    assert rc == 0, err
    line = [x for x in site.changes("alice", "show", change)[1].splitlines()
            if x.startswith("signed: ")]  # fmt: skip
    assert len(line) == 1 and line[0].endswith(", signature verifies")
    path = ch.signature_path(site.store, change, "requester", "alice")
    record = json.loads(path.read_text())
    record["signature"] = record["signature"][:-2] + (
        "00" if record["signature"][-2:] != "00" else "01"
    )
    path.write_bytes(canonical(record) + b"\n")
    shown = site.changes("alice", "show", change)[1]
    assert "signature does not verify (signature)" in shown
    record["change_sha256"] = "1" * 64
    path.write_bytes(canonical(record) + b"\n")
    shown = site.changes("alice", "show", change)[1]
    assert "signature does not verify (digest)" in shown


def test_show_says_when_the_request_is_for_another_node(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert site.sign("alice", change)[0] == 0
    path = node_id.node_path(site.store)
    path.write_text(json.dumps({"version": 1, "node": "1" * 32}))
    shown = site.changes("alice", "show", change)[1]
    assert "node: the request is for another node than this one" in shown
    assert "signature does not verify" in shown
    path.unlink()
    shown = site.changes("alice", "show", change)[1]
    assert "signature does not verify (node)" in shown


def test_sign_prints_the_verdict_and_approve_needs_a_requester_signature_that_verifies(
    site,
):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("alice", change)[0] == 0
    path = ch.signature_path(site.store, change, "requester", "alice")
    good = path.read_text()
    record = json.loads(good)
    record["signature"] = "00"
    path.write_bytes(canonical(record) + b"\n")
    rc, out, err = site.sign("carol", change, verb="approve")
    assert rc == 1 and "does not verify ('alice')" in err
    assert "signature does not verify (signature)" not in out
    assert not ch.signature_path(site.store, change, "approver", "carol").exists()
    path.write_text(good)
    rc, out, err = site.sign("carol", change, verb="approve")
    assert rc == 0, err
    assert "signed: requester 'alice'" in out and ", signature verifies" in out


def test_approve_refuses_when_any_signature_on_the_request_does_not_verify(site):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert site.sign("alice", change)[0] == 0
    request = request_of(site, change)
    body = ch.signature_body(
        "requester", ch.change_sha256(request), request["node"], "dave", "Dave",
        "d" * 64, ch.stamp(site.clock.now()), "cd" * 16, None,
        ch.stamp(site.clock.now() + timedelta(minutes=30)),
    )  # fmt: skip
    planted = ch.signature_path(site.store, change, "requester", "dave")
    ch.publish(planted, ch.record_bytes(body, "00"))
    rc, _out, err = site.sign("carol", change, verb="approve")
    assert rc == 1 and "('dave')" in err and "(unverified)" in err
    assert not ch.signature_path(site.store, change, "approver", "carol").exists()
    planted.unlink()
    bad = ch.signature_body(
        "approver", ch.change_sha256(request), request["node"], "bob", "Bob",
        site.fingerprints["bob"], ch.stamp(site.clock.now()), "ab" * 16, None,
        ch.stamp(site.clock.now() + timedelta(minutes=30)),
    )  # fmt: skip
    planted = ch.signature_path(site.store, change, "approver", "bob")
    ch.publish(planted, ch.record_bytes(bad, "00"))
    rc, _out, err = site.sign("carol", change, verb="approve")
    assert rc == 1 and "('bob')" in err
    planted.unlink()
    assert site.sign("carol", change, verb="approve")[0] == 0


def test_a_signature_record_with_no_end_to_its_window_is_not_a_record(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    rc, _out, err = site.sign("alice", change)
    assert rc == 0, err
    path = ch.signature_path(site.store, change, "requester", "alice")
    record = json.loads(path.read_text())
    record["apply_before"] = None
    path.write_bytes(canonical(record) + b"\n")
    with pytest.raises(ch.Refusal) as caught:
        ch.read_signatures(site.store, change)
    assert caught.value.reason == "signature"
    rc, _out, err = site.changes("alice", "show", change)
    assert rc != 0 and "Traceback" not in err and "TypeError" not in err
    assert refusal(site, change) == "signature"


def test_the_listing_and_status_of_a_request(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    assert (
        site.changes("alice", "list")[1].strip() == f"{change}  console.session  draft"
    )
    site.sign("alice", change)
    assert "signed: requester" in site.changes("alice", "list")[1]
    site.engine.apply(change)
    assert "closed" in site.changes("alice", "list")[1]


def test_the_cli_refuses_a_class_it_does_not_change(site):
    with pytest.raises(SystemExit):
        site.changes("alice", "draft", "agent.release", "--by", "alice")


# -- refusals that each need their own request ---------------------------------------------------------------


def _idle_ops():
    return [{"op": "set", "path": "/console/session/idle_seconds", "value": 600}]


def test_a_request_from_the_same_version_number_with_another_digest_is_stale(site):
    request = filed(
        site, "alice", "console.session",
        [{"op": "set", "path": "/console/banner", "value": "x"}],
        base_sha256="1" * 64,
    )  # fmt: skip
    forged_record(site, "alice", request, "requester")
    assert refusal(site, request["id"]) == "stale"


def test_a_window_that_ends_after_the_request_expires_is_refused(site):
    request = filed(
        site, "alice", "console.session",
        [{"op": "set", "path": "/console/banner", "value": "x"}],
    )  # fmt: skip
    created = ch.parse_time(request["created_at"])
    # created two hours ago: a 23 hour window ends after the 24 hour expiry
    old = filed(
        site, "alice", "console.session",
        [{"op": "set", "path": "/console/marking", "value": "x"}],
        created_at=ch.stamp(created - timedelta(hours=2)),
        expires_at=ch.stamp(created + timedelta(hours=22)),
    )  # fmt: skip
    forged_record(
        site, "alice", old, "requester", before=ch.stamp(created + timedelta(hours=23))
    )
    assert refusal(site, old["id"]) == "signature time"


def test_a_window_that_opens_after_it_closes_is_refused(site):
    request = filed(
        site, "alice", "console.session",
        [{"op": "set", "path": "/console/banner", "value": "x"}],
    )  # fmt: skip
    now = site.clock.now()
    forged_record(
        site, "alice", request, "requester", after=ch.stamp(now + timedelta(hours=2))
    )
    assert refusal(site, request["id"]) == "signature time"


def test_a_first_grant_approver_must_hold_admin(site):
    site.set_roles({"alice": ["admin"], "bob": ["author"], "carol": ["admin"]})
    grant = {
        "first": {"user": "alice", "fingerprint": site.fingerprints["alice"]},
        "second": {"user": "bob", "fingerprint": site.fingerprints["bob"]},
        "witnessed_by": "W",
    }
    request = filed(
        site, "alice", "console.roles",
        [{"op": "set", "path": "/console/roles/dave", "value": ["console-operator"]}],
        first_grant=grant,
    )  # fmt: skip
    forged_record(site, "alice", request, "requester")
    forged_record(site, "bob", request, "approver")
    assert refusal(site, request["id"]) == "role"


def test_a_first_grant_must_name_the_requester_as_the_first_signer(site):
    grant = {
        "first": {"user": "carol", "fingerprint": site.fingerprints["carol"]},
        "second": {"user": "bob", "fingerprint": site.fingerprints["bob"]},
        "witnessed_by": "W",
    }
    request = filed(
        site, "alice", "console.roles",
        [{"op": "set", "path": "/console/roles/dave", "value": ["console-operator"]}],
        first_grant=grant,
    )  # fmt: skip
    forged_record(site, "alice", request, "requester")
    forged_record(site, "bob", request, "approver")
    assert refusal(site, request["id"]) == "first grant"


def test_an_approver_without_console_approver_is_refused_once_one_exists(site):
    _approver_grant(site)
    request = filed(site, "alice", "console.session", _idle_ops())
    forged_record(site, "alice", request, "requester")
    forged_record(site, "bob", request, "approver")  # admin, but no console-approver
    assert refusal(site, request["id"]) == "role"


def test_each_lowered_danger_field_alone_is_understated(site):
    _approver_grant(site)
    for declared in (
        {
            "dangerous": False,
            "approvals": 1,
            "confirm_seconds": 0,
            "reduces_exposure": False,
        },
        {
            "dangerous": True,
            "approvals": 0,
            "confirm_seconds": 0,
            "reduces_exposure": False,
        },
    ):
        request = filed(
            site, "alice", "console.session", _idle_ops(), declared=declared
        )
        forged_record(site, "alice", request, "requester")
        if declared["approvals"]:
            forged_record(site, "carol", request, "approver")
        assert refusal(site, request["id"]) == "understated"


# -- the command line's own refusals ---------------------------------------------------------------------------------


def test_a_card_that_changes_while_the_pin_is_typed_signs_nothing(site, monkeypatch):
    from core.kernel.data_plane.operator_auth import CardAuthenticator

    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    real = CardAuthenticator.presented

    def alice_in_the_reader(self):
        facts = real(
            CardAuthenticator.from_env(site.store / "operators", site.env("alice"))
        )
        return facts

    monkeypatch.setattr(CardAuthenticator, "presented", alice_in_the_reader)
    rc, _out, err = site.sign("bob", change)  # bob's card signs while alice's was shown
    assert rc == 1 and "not the one that was checked" in err
    assert not (site.store / "changes" / "signatures" / change).exists()


@pytest.mark.parametrize("bad", ["25h", "abc", "1.5h", "100000s"])
def test_a_window_option_is_a_whole_number_of_seconds_minutes_hours_or_days_up_to_a_day(
    site, bad
):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    rc, _out, err = site.sign("alice", change, "--apply-within", bad)
    assert rc == 1 and "refused" in err
    assert site.sign("alice", change, "--apply-within", "24h")[0] == 0


def test_the_cli_refuses_an_expired_stale_or_used_request(site):
    now = site.clock.now()
    old = filed(
        site, "alice", "console.session", [{"op": "set", "path": "/console/banner", "value": "x"}],
        created_at=ch.stamp(now - timedelta(hours=25)), expires_at=ch.stamp(now - timedelta(hours=1)),
    )  # fmt: skip
    rc, _out, err = site.sign("alice", old["id"])
    assert rc == 1 and "expired" in err
    stale = site.draft("alice", "console.session", *setop("/console/marking", "x"))
    site.applied("alice", "console.session", *setop("/console/banner", "y"))
    rc, _out, err = site.sign("alice", stale)
    assert rc == 1 and "another version" in err


def test_a_draft_names_a_named_operator_and_a_witnessed_second(site):
    rc, _out, err = site.changes(
        "alice",
        "draft",
        "console.session",
        "--by",
        "nobody",
        *setop("/console/banner", "x"),
    )
    assert rc == 1 and "not a named operator" in err
    for extra in (
        ["--second", "nobody", "--witnessed-by", "W"],
        ["--second", "bob"],
        ["--witnessed-by", "W"],
    ):
        rc, _out, err = site.changes("alice", "draft", "console.roles", "--by", "alice",
                                    *setop("/console/roles/dave", ["console-operator"]), *extra)  # fmt: skip
        assert rc == 1 and ("second" in err or "witness" in err)
    with pytest.raises(SystemExit):
        site.changes("alice", "draft", "console.session", "--by", "alice")


def test_a_draft_that_cannot_apply_says_so(site):
    change_lines = site.changes(
        "alice",
        "draft",
        "console.access",
        "--by",
        "alice",
        *setop("/console/enabled", True),
    )[1]
    assert "policy test(s) fail now" in change_lines


def test_withdrawing_twice_or_after_apply_is_refused(site):
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )
    change = site.draft("alice", "console.session", *setop("/console/marking", "x"))
    assert site.sign("alice", change)[0] == 0
    assert site.changes("bob", "withdraw", change, "PIN")[0] == 0
    assert site.changes("bob", "withdraw", change, "PIN")[0] == 1
    done, _ = site.applied("alice", "console.session", *setop("/console/banner", "y"))
    assert site.changes("bob", "withdraw", done, "PIN")[0] == 1


def test_a_revert_or_confirm_names_a_change_that_is_pending(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.changes("alice", "revert", change, "PIN")[0] == 1
    assert site.confirm("alice", change, ch.new_code())[0] == 1
    assert site.confirm("alice", "zz", ch.new_code())[0] == 1
    os.unlink(site.store / "roles.json")
    assert site.confirm("alice", change, ch.new_code())[0] == 1
    assert site.changes("alice", "revert", change, "PIN")[0] == 1


def test_a_confirm_is_signed_only_by_the_requester_or_an_approver(site):
    from test_change_confirm import pending

    change = pending(site)
    rc, _out, err = site.confirm("bob", change, site.engine.confirm_code(change))
    assert rc == 1 and "only the requester or an approver" in err
    site.set_roles({"alice": ["author"], "bob": ["admin"]})
    rc, _out, err = site.confirm("alice", change, site.engine.confirm_code(change))
    assert rc == 1 and "admin role" in err


def test_the_cli_refuses_a_declared_timer_outside_the_range(site):
    site.applied(
        "alice", "console.access", *setop("/console/server_cert_sha256", CERT_A)
    )
    request = filed(
        site, "alice", "console.access",
        [{"op": "set", "path": "/console/server_cert_sha256", "value": CERT_B}],
        declared={"dangerous": False, "approvals": 0, "confirm_seconds": 601, "reduces_exposure": False},
    )  # fmt: skip
    rc, _out, err = site.sign("alice", request["id"])
    assert rc == 1 and "timer" in err


def test_a_card_whose_certificate_is_not_pinned_is_refused_before_the_pin(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    os.unlink(site.store / "operators" / "alice.pem")
    rc, _out, err = site.changes(
        "alice", "sign", change
    )  # no PIN file: it is never asked for
    assert rc == 1 and "not pinned" in err


def test_a_second_card_of_the_requester_cannot_sign_as_requester_again(site):
    site.add_operator("alice2", "04", person="alice", cn="alice reissued")
    site.set_roles(
        {"alice": ["admin"], "alice2": ["admin"], "bob": ["admin"], "carol": ["admin"]}
    )
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.sign("alice2", change)
    assert rc == 1 and "its requester's signature already" in err


def test_an_approval_of_a_change_that_needs_none_or_before_the_requester_is_refused_by_name(
    site,
):
    change = site.draft("alice", "console.session", *setop("/console/banner", "x"))
    assert site.sign("alice", change)[0] == 0
    rc, _out, err = site.sign("bob", change, verb="approve")
    assert rc == 1 and "needs no approval" in err
    grant = site.draft("alice", "console.roles", *setop("/console/roles/dave", ["console-operator"]),
                       extra=["--second", "bob", "--witnessed-by", "W"])  # fmt: skip
    rc, _out, err = site.sign("bob", grant, verb="approve")
    assert rc == 1 and "has not signed yet" in err


def test_an_empty_window_is_refused_before_the_pin_is_asked_for(site):
    _approver_grant(site)
    change = site.draft(
        "alice", "console.session", *setop("/console/session/idle_seconds", 600)
    )
    assert (
        site.sign("alice", change, "--apply-after", "2h", "--apply-within", "3h")[0]
        == 0
    )
    rc, _out, err = site.changes(
        "carol", "approve", change, "--apply-within", "30m"
    )  # no PIN file
    assert rc == 1 and "window would be empty" in err


# -- the confirm code file -------------------------------------------------------------------------------------


def test_a_confirm_code_file_must_be_a_small_private_regular_file_of_ones_own(tmp_path):
    from core.kernel.data_plane.changes_cli import read_code

    good = tmp_path / "code"
    good.write_text("ABCDEFGH0\n")
    good.chmod(0o600)
    assert read_code(str(good)) == "ABCDEFGH0"
    good.chmod(0o644)
    with pytest.raises(ch.ChangeError, match="confirm code file.*mode 0600"):
        read_code(str(good))
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ch.ChangeError, match="confirm code file.*not a regular file"):
        read_code(str(fifo))
    good.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(good)
    assert read_code(str(good)) == "ABCDEFGH0"  # what the link names is acceptable
    with pytest.raises(ch.ChangeError, match="confirm code file"):
        read_code(str(link))
    big = tmp_path / "big"
    big.write_text("A" * 100)
    big.chmod(0o600)
    with pytest.raises(ch.ChangeError, match="too large"):
        read_code(str(big))
    with pytest.raises(ch.ChangeError, match="confirm code file"):
        read_code(str(tmp_path / "missing"))


def test_with_no_file_and_no_terminal_the_confirm_code_is_refused_by_name(monkeypatch):
    import io

    from core.kernel.data_plane.changes_cli import read_code

    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(ch.ChangeError, match="--code-file"):
        read_code(None)


# -- a request built to get past the field checks -------------------------------------------------------


def _good_request(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "hello"))
    return request_of(site, change)


def _refused_request(request, message):
    with pytest.raises(ch.ChangeError) as caught:
        ch.check_request(request)
    assert str(caught.value) == message
    assert caught.value.reason == "malformed"


def test_attack_a_time_that_is_not_text_or_not_a_time_is_not_read():
    with pytest.raises(ch.ChangeError) as caught:
        ch.parse_time(5)
    assert str(caught.value) == "a time is not text"
    for text in ("2026-01-01", "2026-01-01T00:00:00+00:00", ""):
        with pytest.raises(ch.ChangeError) as caught:
            ch.parse_time(text)
        assert str(caught.value) == (f"{text!r} is not a time as YYYY-MM-DDTHH:MM:SSZ")
    with pytest.raises(ch.ChangeError) as caught:
        ch.parse_time("9" * 60)
    assert str(caught.value) == f"{'9' * 40!r} is not a time as YYYY-MM-DDTHH:MM:SSZ"


def test_attack_a_request_with_a_time_that_is_not_text_is_refused(site):
    request = _good_request(site)
    _refused_request({**request, "created_at": 5}, "a time is not text")
    _refused_request(
        {**request, "expires_at": "tomorrow"},
        "'tomorrow' is not a time as YYYY-MM-DDTHH:MM:SSZ",
    )


def test_attack_a_request_with_the_wrong_ops_shape_is_refused(site):
    request = _good_request(site)
    one = {"op": "set", "path": "/console/banner", "value": "x"}
    count = f"ops must be a list of 1 to {ch.MAX_OPS}"
    for ops in ([], "ops", {"op": "set"}, [one] * (ch.MAX_OPS + 1)):
        _refused_request({**request, "ops": ops}, count)
    kind = "an op must be set, add or remove"
    for ops in (["set"], [{**one, "op": "replace"}], [{"path": "/console/banner"}]):
        _refused_request({**request, "ops": ops}, kind)
    field = "an op names an unexpected field"
    for ops in (
        [{**one, "extra": 1}],
        [{"op": "set", "path": "/console/banner"}],
        [{"op": "add", "path": "/console/allow"}],
        [{"op": "remove", "path": "/console/banner", "value": 1, "extra": 1}],
        [{"op": "remove", "value": 1}],
    ):
        _refused_request({**request, "ops": ops}, field)
    path = "an op names a path that is not a setting"
    for ops in (
        [{**one, "path": "/console/nothing"}],
        [{**one, "path": 7}],
        [{"op": "remove", "path": "/console/roles/"}],
    ):
        _refused_request({**request, "ops": ops}, path)
    for ops in (
        [one],
        [{"op": "remove", "path": "/console/banner"}],
        [{"op": "remove", "path": "/console/banner", "value": "x"}],
    ):
        assert ch.check_request({**request, "ops": ops})["ops"] == ops


def test_attack_a_request_of_another_version_or_kind_or_node_is_refused(site):
    request = _good_request(site)
    version = "the request has another version"
    for value in (2, 0, True, 1.0, "1", None):
        _refused_request({**request, "version": value}, version)
    for value in ("signature", "", None, 1):
        _refused_request(
            {**request, "kind": value}, "the request is not a change request"
        )
    for value in ("", "x" * 32, "A" * 32, None, 5, request["node"][:-1]):
        _refused_request(
            {**request, "node": value}, "the request's node is not a node id"
        )


def test_attack_a_request_with_a_digest_that_is_not_hex_is_refused(site):
    request = _good_request(site)
    message = "a digest is not 64 hex digits"
    for field in ("base_sha256", "preview_sha256"):
        for value in ("a" * 63, "A" * 64, "g" * 64, 5, None, "a" * 65):
            _refused_request({**request, field: value}, message)


def test_attack_a_request_whose_declared_facts_are_not_the_four_is_refused(site):
    request = _good_request(site)
    declared = request["declared"]
    message = "declared does not hold exactly the four facts"
    missing = {k: v for k, v in declared.items() if k != "reduces_exposure"}
    for value in (missing, {**declared, "extra": 1}, [], None, "declared", {}):
        _refused_request({**request, "declared": value}, message)
    wrong = "declared holds a value that is not one of the allowed"
    for change in (
        {"dangerous": 1},
        {"reduces_exposure": "no"},
        {"approvals": 2},
        {"approvals": -1},
        {"approvals": 1.0},
        {"confirm_seconds": -1},
        {"confirm_seconds": ch.TIMER_MAX_WITH_SECOND + 1},
        {"confirm_seconds": True},
        {"confirm_seconds": 60.0},
    ):
        _refused_request({**request, "declared": {**declared, **change}}, wrong)


def test_attack_a_request_with_a_requester_that_is_not_one_is_refused(site):
    request = _good_request(site)
    by = request["requested_by"]
    message = "requested_by is not a requester"
    bad_by = [
        None,
        [],
        {k: v for k, v in by.items() if k != "person"},
        {k: v for k, v in by.items() if k != "via"},
        {**by, "extra": 1},
        {**by, "user": "no spaces"},
        {**by, "user": 5},
        {**by, "person": ""},
        {**by, "person": None},
        {**by, "fingerprint": "f" * 63},
        {**by, "fingerprint": "F" * 64},
        {**by, "via": "web"},
        {**by, "via": None},
        {**by, "source": "a\nb"},
        {**by, "source": "x" * 65},
        {**by, "session": 5},
        {**by, "session": "x" * 65},
    ]
    for value in bad_by:
        _refused_request({**request, "requested_by": value}, message)
    for via in ("cli", "console", "console-test"):
        good = {**by, "via": via, "source": "s" * 64, "session": "t" * 64}
        assert ch.check_request({**request, "requested_by": good})


def test_attack_a_request_that_never_expires_or_expires_before_it_began_is_refused(
    site,
):
    request = _good_request(site)
    message = "the request expires at once or after more than 24 hours"
    created = ch.parse_time(request["created_at"])
    for expires in (
        created,
        created - timedelta(seconds=1),
        created + timedelta(hours=24, seconds=1),
    ):
        _refused_request({**request, "expires_at": ch.stamp(expires)}, message)
    day = ch.stamp(created + timedelta(hours=24))
    assert ch.check_request({**request, "expires_at": day})


def _grant(site):
    return {
        "first": {"user": "alice", "fingerprint": site.fingerprints["alice"]},
        "second": {"user": "bob", "fingerprint": site.fingerprints["bob"]},
        "witnessed_by": "J. Witness",
    }


def test_attack_a_first_grant_statement_that_is_not_one_is_refused(site):
    request = _good_request(site)
    grant = _grant(site)
    assert ch.check_request({**request, "first_grant": grant})
    shape = "first_grant is not the statement of a first grant"
    without = {k: v for k, v in grant.items() if k != "witnessed_by"}
    for value in (None, [], "grant", without, {**grant, "extra": 1}, {}):
        _refused_request({**request, "first_grant": value}, shape)
    signer = "first_grant names a signer that is not valid"
    for who in ("first", "second"):
        side = grant[who]
        for value in (
            None,
            "alice",
            {"user": "alice"},
            {**side, "extra": 1},
            {**side, "user": "no spaces"},
            {**side, "user": 5},
            {**side, "fingerprint": "f" * 63},
            {**side, "fingerprint": "F" * 64},
        ):
            _refused_request({**request, "first_grant": {**grant, who: value}}, signer)
    witness = "first_grant needs the name of who witnessed it"
    for value in ("", "a\nb", "w" * 129, None, 5):
        _refused_request(
            {**request, "first_grant": {**grant, "witnessed_by": value}}, witness
        )


def test_attack_a_stored_request_under_another_id_or_a_bad_id_is_not_found(site):
    change = site.draft("alice", "console.session", *setop("/console/banner", "one"))
    for bad in ("../../etc/passwd", "ABCDEF0123456789", "short", "", 5):
        with pytest.raises(ch.Refusal) as caught:
            ch.read_request(site.store, bad)
        assert str(caught.value) == "not a change id"
        assert caught.value.reason == "not found"
    other = "0123456789abcdef"
    assert other != change
    ch.request_path(site.store, other).write_bytes(
        ch.request_path(site.store, change).read_bytes()
    )
    with pytest.raises(ch.Refusal) as caught:
        ch.read_request(site.store, other)
    assert str(caught.value) == "the stored request names another id"
    assert caught.value.reason == "digest"
    assert refusal(site, other) == "digest"


def test_attack_a_list_setting_holding_a_bad_item_or_too_many_is_not_applied():
    def problem(ops):
        with pytest.raises(ch.ChangeError) as caught:
            ch.apply_ops({}, "console.access", ops)
        assert caught.value.reason == "ops"
        return str(caught.value)

    bad = {"op": "set", "path": "/console/allow", "value": ["not-a-network"]}
    assert problem([bad]) == "/console/allow holds an item that is not valid"
    mixed = {
        "op": "set",
        "path": "/console/allow",
        "value": ["198.51.100.0/24", "198.51.100.1"],
    }
    assert problem([mixed]) == "/console/allow holds an item that is not valid"
    many = [f"11.{i}.0.0/16" for i in range(cs.LIST_MAX + 1)]
    message = problem([{"op": "set", "path": "/console/allow", "value": many}])
    assert message == (
        f"/console/allow: /console/allow must be a list of at most {cs.LIST_MAX}"
    )
    fits = {"op": "set", "path": "/console/allow", "value": many[: cs.LIST_MAX]}
    out = ch.apply_ops({}, "console.access", [fits])
    assert len(out["console"]["allow"]) == cs.LIST_MAX


def test_attack_a_class_this_kernel_does_not_change_derives_nothing():
    for cls in ("agent.release", "", None, "console"):
        with pytest.raises(ch.ChangeError) as caught:
            ch.derive(cls, [], {})
        assert str(caught.value) == "not a class this kernel changes"
        assert caught.value.reason == "ops"


def _facts(cls, base, *ops):
    derived = ch.derive(
        cls, [{"op": "set", "path": p, "value": v} for p, v in ops], base
    )
    return (
        derived["dangerous"],
        derived["confirm_needed"],
        derived["reduces_exposure"],
    )


_WIDE = {"interface": "eth0", "address": "192.0.2.1", "port": 9443}
_OTHER = {"interface": "eth1", "address": "192.0.2.2", "port": 9443}


def test_attack_a_change_that_leaves_a_value_where_it_was_reduces_nothing():
    on = {"console": {"enabled": True}}
    assert _facts("console.access", on, ("/console/enabled", True)) == (
        False,
        False,
        False,
    )
    wide = {"console": {"bind": _WIDE}}
    assert _facts("console.access", wide, ("/console/bind", _WIDE)) == (
        False,
        False,
        False,
    )
    allow = {"console": {"allow": ["198.51.100.0/24"]}}
    assert _facts("console.access", allow, ("/console/allow", ["198.51.100.0/24"])) == (
        False,
        False,
        False,
    )
    session = {"console": {"session": {"idle_seconds": 600}}}
    path = "/console/session/idle_seconds"
    assert _facts("console.session", session, (path, 600)) == (False, False, False)
    rsa = {"console": {"session": {"tls12_for_rsa_cards": True}}}
    path = "/console/session/tls12_for_rsa_cards"
    assert _facts("console.session", rsa, (path, True)) == (False, False, False)
    assert _facts("console.session", rsa, (path, False)) == (False, False, True)
    assert _facts("console.session", {}, (path, True)) == (True, False, False)


def test_attack_a_bind_back_to_loopback_reduces_exposure_only_from_a_wide_one():
    loop = {"interface": "lo", "address": "127.0.0.1", "port": 9443}
    wide = {"console": {"bind": _WIDE}}
    assert _facts("console.access", wide, ("/console/bind", loop)) == (
        False,
        False,
        True,
    )
    on_loop = {"console": {"bind": loop}}
    assert _facts("console.access", on_loop, ("/console/bind", loop)) == (
        False,
        False,
        False,
    )
    assert _facts("console.access", wide, ("/console/bind", _OTHER)) == (
        True,
        True,
        False,
    )


def test_attack_a_change_whose_base_version_does_not_load_reduces_nothing(
    site, monkeypatch
):
    site.applied("alice", "console.session", *setop("/console/banner", "one"))
    request = {
        "class": "console.session",
        "ops": [{"op": "set", "path": "/console/banner", "value": "two"}],
        "base_version": 1,
    }
    monkeypatch.setattr(ch, "derive", lambda *a: {"reduces_exposure": True})
    state = site.engine._scan()
    assert site.engine._reduces(request, state) is True  # the base loads
    # a base no entry names
    assert site.engine._reduces({**request, "base_version": 99}, state) is False
    # a base whose file differs from its entry
    path = cs.version_path(site.store, 1)
    held = json.loads(path.read_text())
    held["settings"]["console"]["banner"] = "forged"
    path.write_text(json.dumps(held))
    assert site.engine._reduces(request, site.engine._scan()) is False
    path.unlink()  # a base file that is gone
    assert site.engine._reduces(request, site.engine._scan()) is False


# -- the gates of an apply, met with damaged or forged state ------------------------------------------


def _refused(site, change):
    with pytest.raises(ch.Refusal) as caught:
        site.engine.apply(change)
    return caught.value.reason, str(caught.value)


def _forged_banner(site, **overrides):
    """A request for a banner change, signed as the requester by a card with
    nothing written to the audit log."""
    request = filed(
        site, "alice", "console.session",
        [{"op": "set", "path": "/console/banner", "value": "one"}], **overrides,
    )  # fmt: skip
    forged_record(site, "alice", request, "requester")
    return request


def _viewer(site):
    site.applied(
        "alice", "console.roles", *setop("/console/roles/bob", ["console-viewer"])
    )


def test_attack_a_version_in_force_that_does_not_match_its_entry_holds_every_apply(
    site,
):
    _viewer(site)
    change = _signed_change(site)
    path = cs.version_path(site.store, 1)
    path.write_bytes(path.read_bytes().replace(b"console-viewer", b"console-admin"))
    assert _refused(site, change) == (
        "held",
        "the version in force does not check",
    )
    path.write_bytes(b"{}")
    assert _refused(site, change) == ("held", "the version in force does not check")
    os.unlink(path)
    assert _refused(site, change) == ("held", "the version in force does not check")
    assert not site.entries("change_applied")[1:]


def test_attack_a_roles_file_that_does_not_read_refuses_every_apply(site):
    change = _signed_change(site)
    for damaged in (b"{not json", b"[]", b'{"version":1}', b""):
        (site.store / "roles.json").write_bytes(damaged)
        assert _refused(site, change) == ("no roles", "there is no roles file")
    (site.store / "roles.json").unlink()
    assert _refused(site, change) == ("no roles", "there is no roles file")


def test_attack_a_node_file_that_does_not_read_refuses_every_apply(site):
    change = _signed_change(site)
    for damaged in (b"{not json", b"[]", b'{"version":1,"node":"x"}'):
        (site.store / "node.json").write_bytes(damaged)
        assert _refused(site, change) == (
            "node",
            "the request is for another node",
        )
    (site.store / "node.json").unlink()
    assert _refused(site, change) == ("node", "the request is for another node")


def test_attack_operations_that_do_not_apply_to_the_version_in_force_are_refused(
    site,
):
    _viewer(site)
    drop = {"op": "remove", "path": "/console/roles/bob", "value": "console-viewer"}
    request = filed(site, "alice", "console.roles", [drop])
    site.applied("alice", "console.roles", *setop("/console/roles/bob", []))
    assert _refused(site, request["id"]) == (
        "digest",
        "the operations do not apply",
    )


def test_attack_a_signer_nobody_has_seen_is_disabled_as_idle(site):
    request = _forged_banner(site)
    site.engine = site.make_engine(environ={"NGARI_OPERATOR_IDLE_DAYS": "30"})
    assert _refused(site, request["id"]) == (
        "idle operator",
        "a signer is disabled as idle",
    )
    site.engine = site.make_engine(environ={})
    assert site.engine.apply(request["id"])["to_version"] == 1


def test_attack_approvals_that_cannot_be_read_at_the_last_check_refuse(site):
    request = _forged_banner(site)
    stray = ch.folder(site.store, ch.SIGNATURES) / request["id"] / "stray.txt"

    def trust(store, user, fingerprint, reduces):
        stray.write_bytes(b"x")

    site.engine = site.make_engine(trust_check=trust)
    assert _refused(site, request["id"]) == (
        "approvals",
        "the approvals cannot be read",
    )
    stray.unlink()
    operators = site.store / "operators" / "bob.json"
    kept = operators.read_bytes()

    def trust_operator(store, user, fingerprint, reduces):
        operators.write_bytes(b"{not json")

    site.engine = site.make_engine(trust_check=trust_operator)
    assert _refused(site, request["id"]) == (
        "approvals",
        "the approvals cannot be read",
    )
    operators.write_bytes(kept)
    site.engine = site.make_engine()
    assert site.engine.apply(request["id"])["to_version"] == 1


def test_attack_fewer_persons_approved_than_the_kernel_derives_are_refused(site):
    _approver_grant(site)
    request = filed(site, "alice", "console.session", _idle_ops())
    forged_record(site, "alice", request, "requester")
    approval = forged_record(site, "carol", request, "approver")

    def trust(store, user, fingerprint, reduces):
        if approval.exists():
            approval.unlink()  # the approval goes while the apply is checking

    site.engine = site.make_engine(trust_check=trust)
    assert _refused(site, request["id"]) == (
        "approvals",
        "fewer persons approved than the kernel derives",
    )
    forged_record(site, "carol", request, "approver")
    site.engine = site.make_engine()
    assert site.engine.apply(request["id"])["to_version"] == 2


def test_attack_a_folder_that_cannot_hold_signatures_is_not_listed(site):
    change = _signed_change(site)
    directory = ch.folder(site.store, ch.SIGNATURES) / change
    for name in os.listdir(directory):
        os.unlink(directory / name)
    os.rmdir(directory)
    directory.write_bytes(b"a file where the signatures go")
    with pytest.raises(ch.Refusal) as caught:
        ch.read_signatures(site.store, change)
    assert str(caught.value) == "the signatures cannot be listed"
    assert caught.value.reason == "signature"
    assert _refused(site, change) == ("signature", "the signatures cannot be listed")


def test_attack_a_file_that_is_not_a_signature_record_refuses_the_apply(site):
    change = _signed_change(site)
    directory = ch.folder(site.store, ch.SIGNATURES) / change
    (directory / ".incoming.tmp").write_bytes(b"a write in flight")
    (record,) = ch.read_signatures(site.store, change)
    assert (record.role, record.user) == ("requester", "alice")
    assert site.engine.apply(change)["to_version"] == 1
    other = _signed_change(site)
    directory = ch.folder(site.store, ch.SIGNATURES) / other
    for name in ("notes.txt", "requester.json", "x-alice.json", "requester-a.txt"):
        (directory / name).write_bytes(b"{}")
        assert _refused(site, other) == (
            "signature",
            "a file in the signatures is not a record",
        )
        (directory / name).unlink()


def test_attack_a_request_is_not_drafted_from_a_node_or_a_version_that_does_not_read(
    site,
):
    requester = {
        "user": "alice",
        "person": "alice",
        "fingerprint": site.fingerprints["alice"],
    }
    ops = [{"op": "set", "path": "/console/banner", "value": "one"}]

    def drafted(**extra):
        with pytest.raises(ch.ChangeError) as caught:
            ch.make_request(
                site.store, "console.session", ops, requester, "s",
                mac_key=site.plane._audit_mac_key, **extra,
            )  # fmt: skip
        return caught.value.reason, str(caught.value)

    node = site.store / "node.json"
    kept = node.read_bytes()
    node.write_bytes(b"{not json")
    assert drafted() == ("node", "node.json cannot be used")
    node.unlink()
    assert drafted() == (
        "node",
        "this device has no node id yet: start the kernel once",
    )
    node.write_bytes(kept)
    _viewer(site)
    path = cs.version_path(site.store, 1)
    good = path.read_bytes()
    path.write_bytes(good.replace(b"console-viewer", b"console-admin"))
    assert drafted() == ("held", "version 1 does not match the entry that made it")
    path.write_bytes(good)
    assert ch.make_request(
        site.store, "console.session", ops, requester, "s",
        mac_key=site.plane._audit_mac_key,
    )["base_version"] == 1  # fmt: skip


def test_attack_a_mark_that_is_not_one_the_kernel_acts_on_is_not_read():
    change = "0123456789abcdef"
    for good in (
        {"kind": "apply", "change": change},
        {"kind": "revert", "change": change, "user": "alice"},
        {"kind": "abort", "change": change, "user": "alice"},
    ):
        assert ch.parse_mark(canonical(good)) == good
    for bad in (
        b"not json",
        b"[]",
        b'"apply"',
        canonical({"kind": "delete", "change": change}),
        canonical({"change": change}),
        canonical({"kind": "apply"}),
        canonical({"kind": "apply", "change": change, "user": "alice"}),
        canonical({"kind": "revert", "change": change}),
        canonical({"kind": "apply", "change": "../../x"}),
        canonical({"kind": "apply", "change": change.upper()}),
        canonical({"kind": "revert", "change": change, "user": "no spaces"}),
        canonical({"kind": "abort", "change": change, "user": ""}),
    ):
        assert ch.parse_mark(bad) is None


def test_attack_a_preview_warns_when_who_holds_admin_cannot_be_read(site):
    def titles(store=None):
        tests = ch.policy_tests(store or site.store, {}, {})
        return [t for t in tests if t["name"] == "two persons hold admin"]

    assert titles() == []
    roles = site.store / "roles.json"
    good = roles.read_bytes()
    only_one = {"alice": ["admin"], "bob": ["author"], "carol": ["author"]}
    site.set_roles(only_one)
    warn = {
        "name": "two persons hold admin",
        "result": "warn",
        "detail": "fewer than two persons hold admin",
    }
    assert titles() == [warn]
    roles.write_bytes(b"{not json")
    assert titles() == [warn]
    roles.unlink()
    assert titles() == [warn]
    roles.write_bytes(good)
    assert titles() == []
    (site.store / "operators" / "carol.json").write_bytes(b"{not json")
    assert titles() == [warn]


def test_attack_a_version_that_cannot_be_written_or_recorded_is_not_in_force(
    site, monkeypatch
):
    import errno

    request = _forged_banner(site)
    real = cs.write_atomic

    def full_disk(path, data, **kw):
        if path.parent == cs.versions_dir(site.store):
            raise OSError(errno.ENOSPC, "no space left on device")
        return real(path, data, **kw)

    with monkeypatch.context() as patch:
        patch.setattr(cs, "write_atomic", full_disk)
        assert _refused(site, request["id"]) == (
            "not recorded",
            "the version cannot be written",
        )
    assert cs.version_numbers(site.store) == []
    assert not site.entries("change_applied")

    def refuses(action, actor, resource, details):
        if action == "change_applied":
            raise OSError("the log is full")
        site.audit(action, actor, resource, details)

    site.engine = site.make_engine(audit=refuses)
    assert _refused(site, request["id"]) == (
        "not recorded",
        "the audit entry cannot be written",
    )
    assert cs.version_numbers(site.store) == []
    assert not site.entries("change_applied")
    site.engine = site.make_engine()
    assert site.engine.apply(request["id"])["to_version"] == 1
