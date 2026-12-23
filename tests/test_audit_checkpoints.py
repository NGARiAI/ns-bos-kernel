"""Signed audit checkpoints (docs/AUDIT_LOG.md): an anchor with the time,
the node and the signature of the node's TPM-held key. A copy kept off the
machine shows a log that was cut short, replaced with an older copy or
rewritten, and cannot itself be edited or made up. Every TPM here is a
software one."""

import hashlib
import json
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from tamper import flip_last_byte

from core.kernel import NSBOSKernel, data_plane
from core.kernel.data_plane import SovereignDataPlane, audit_cli, checkpoint
from core.kernel.data_plane.checkpoint import CheckpointError
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.tpm import TPMKeyProvider


@pytest.fixture
def node(soft_tpm, master_key_sealed, tmp_path, monkeypatch):
    """(plane, env, store): a data plane on the tpm2 provider of a software
    TPM, with three records stored."""
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    return plane, env, store


def _entries(plane, action):
    return [e for e in plane.get_audit_log(10**6) if e["action"] == action]


def _saved(tmp_path, name, value) -> str:
    path = tmp_path / name
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    return str(path)


def _verify(env, *argv):
    return audit_cli.cli(["verify", *argv], env)


# -- the node's key --------------------------------------------------------------------


def test_the_node_key_is_the_same_each_time_and_another_tpms_is_another(
    soft_tpm, other_tpm, tmp_path
):
    first = TPMKeyProvider(tmp_path / "a", tcti=soft_tpm)
    again = TPMKeyProvider(tmp_path / "b", tcti=soft_tpm)
    other = TPMKeyProvider(tmp_path / "c", tcti=other_tpm)
    pem = first.node_public_key()
    assert pem == again.node_public_key() != other.node_public_key()
    key = serialization.load_pem_public_key(pem)
    assert isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"
    assert len(checkpoint.node_id(pem)) == 64
    assert checkpoint.node_id(pem) != checkpoint.node_id(other.node_public_key())
    # Nothing is kept: no file appears, and the TPM holds no object after.
    assert not (tmp_path / "a").exists() or list((tmp_path / "a").iterdir()) == []


def test_the_node_key_signs_a_digest_and_nothing_else(soft_tpm, tmp_path):
    provider = TPMKeyProvider(tmp_path / "keys", tcti=soft_tpm)
    digest = bytes(range(32))
    signature = provider.node_sign(digest)
    key = serialization.load_pem_public_key(provider.node_public_key())
    key.verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    assert provider.node_sign(digest) != signature  # ECDSA: a new one each time
    for not_a_digest in (b"", b"x" * 31, b"x" * 33, "x" * 32, None):
        with pytest.raises(ValueError, match="32-byte SHA-256 digest"):
            provider.node_sign(not_a_digest)


def test_the_node_key_is_not_the_key_that_seals(soft_tpm, tmp_path):
    provider = TPMKeyProvider(tmp_path / "keys", tcti=soft_tpm)
    (tmp_path / "keys").mkdir()
    master = provider.load_or_create()
    assert master.decode() not in provider.node_public_key().decode()
    assert provider.load_or_create(may_create=False) == master  # and still unseals


# -- making and checking a checkpoint --------------------------------------------------


def test_a_checkpoint_holds_the_anchor_the_time_the_node_and_a_signature(node):
    plane, _env, store = node
    anchor = data_plane.audit_anchor(plane.audit_log)
    made = plane.checkpoint()
    pem = plane.key_provider.node_public_key()
    assert set(made) == checkpoint.FIELDS
    assert (made["version"], made["entries"], made["tail"]) == (1, 5, anchor["tail"])
    assert made["node"] == checkpoint.node_id(pem)
    assert (
        abs(
            datetime.strptime(made["at"], checkpoint.TIME_FORMAT).replace(
                tzinfo=timezone.utc
            )
            - datetime.now(timezone.utc)
        ).total_seconds()
        < 60
    )
    assert checkpoint.verify(made, pem) == anchor
    # Kept beside the log, owner-only, and recorded in it.
    (kept,) = (store / "audit" / "checkpoints").iterdir()
    assert json.loads(kept.read_text()) == made and kept.stat().st_mode & 0o777 == 0o600
    (entry,) = _entries(plane, "audit_checkpoint")
    assert (entry["actor"], entry["resource"]) == ("system", kept.name)
    assert entry["details"] == {
        **{k: made[k] for k in ("entries", "tail", "node")},
        "interval_minutes": plane.checkpoint_minutes,
        "interval_entries": plane.checkpoint_entries,
    }
    assert "mac" in entry and plane.verify_audit_integrity()


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c.update(entries=c["entries"] - 1),
        lambda c: c.update(entries=c["entries"] + 1),
        lambda c: c.update(tail="0" * 64),
        lambda c: c.update(at="2020-01-01T00:00:00Z"),
        lambda c: c.update(signature=flip_last_byte(c["signature"])),
    ],
    ids=["fewer entries", "more entries", "another tail", "another time", "signature"],
)
def test_a_checkpoint_changed_after_signing_does_not_check(node, change):
    plane, _env, _store = node
    made = plane.checkpoint()
    change(made)
    with pytest.raises(CheckpointError, match="signature does not check"):
        checkpoint.verify(made, plane.key_provider.node_public_key())


def test_a_checkpoint_is_checked_against_the_key_on_record_not_its_own_word(
    node, other_tpm, tmp_path
):
    plane, _env, _store = node
    made = plane.checkpoint()
    stranger = TPMKeyProvider(tmp_path / "other", tcti=other_tpm)
    # Another node's key, though the checkpoint's signature is a good one.
    with pytest.raises(CheckpointError, match="not by the node whose key was given"):
        checkpoint.verify(made, stranger.node_public_key())
    # A checkpoint made up by someone else and relabelled as this node's.
    forged = checkpoint.make(
        {"entries": 2, "tail": "a" * 64}, stranger.node_public_key(), stranger.node_sign
    )
    forged["node"] = made["node"]
    with pytest.raises(CheckpointError, match="signature does not check"):
        checkpoint.verify(forged, plane.key_provider.node_public_key())


@pytest.mark.parametrize(
    "record",
    [
        [],
        {"entries": 1, "tail": "a" * 64},
        {"version": 2},
        {"version": True},
        {"entries": -1},
        {"entries": "4"},
        {"tail": "A" * 64},
        {"node": "short"},
        {"at": "yesterday"},
        {"signature": "zz"},
        {"signature": 5},
        {"extra": 1},
    ],
)
def test_what_is_not_a_checkpoint_is_refused(node, record):
    plane, _env, _store = node
    good = plane.checkpoint()
    candidate = (
        {**good, **record} if isinstance(record, dict) and len(record) == 1 else record
    )
    checkpoint.check_shape(good)
    with pytest.raises(CheckpointError):
        checkpoint.check_shape(candidate)  # refused for its shape, before any key
    with pytest.raises(CheckpointError):
        checkpoint.verify(candidate, plane.key_provider.node_public_key())


def test_what_the_node_signs_carries_the_checkpoints_own_label(node):
    import hashlib

    plane, _env, _store = node
    made = plane.checkpoint()
    pem = plane.key_provider.node_public_key()
    body = {k: v for k, v in made.items() if k != "signature"}
    assert (
        checkpoint._digest(body)
        == hashlib.sha256(
            b"ngari-audit-checkpoint-v1\0" + checkpoint.canonical(body)
        ).digest()
    )
    # The node's signature over the same fields without the label, as it
    # might have given for some other purpose, is not a checkpoint.
    bare = plane.key_provider.node_sign(
        hashlib.sha256(checkpoint.canonical(body)).digest()
    )
    with pytest.raises(CheckpointError, match="signature does not check"):
        checkpoint.verify({**body, "signature": bare.hex()}, pem)


def test_a_checkpoint_that_would_not_check_is_never_handed_out(
    node, other_tpm, tmp_path
):
    plane, _env, _store = node
    stranger = TPMKeyProvider(tmp_path / "other", tcti=other_tpm)
    with pytest.raises(CheckpointError, match="signature does not check"):
        checkpoint.make(
            {"entries": 1, "tail": "a" * 64},
            plane.key_provider.node_public_key(),
            stranger.node_sign,  # signs, but is not the key named
        )


def test_only_a_p256_key_can_be_a_node_key(node):
    plane, _env, _store = node
    made = plane.checkpoint()

    def pem(key):
        return key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    for key in (
        ec.generate_private_key(ec.SECP384R1()),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ):
        with pytest.raises(CheckpointError, match="not an EC key on P-256"):
            checkpoint.verify(made, pem(key))
    with pytest.raises(CheckpointError, match="not a PEM public key"):
        checkpoint.verify(made, b"not a key")


def test_a_checkpoint_is_made_only_for_a_log_that_verifies(node):
    plane, _env, store = node
    log = plane.audit_log
    lines = log.read_bytes().split(b"\n")
    lines[2] = lines[2].replace(b"record0", b"recordX")
    log.write_bytes(b"\n".join(lines))
    with pytest.raises(CheckpointError, match="does not verify"):
        plane.checkpoint()
    assert not (store / "audit" / "checkpoints").exists()


# -- what a kept copy catches ----------------------------------------------------------


@pytest.fixture
def recorded(node, tmp_path):
    """The node with its public key and one checkpoint saved off the machine,
    and two more entries written since. (plane, env, checkpoint, key path)."""
    plane, env, _store = node
    key = _saved(tmp_path, "node.pem", plane.key_provider.node_public_key().decode())
    made = plane.checkpoint()
    plane.store_encrypted("later", {"n": 9})
    plane.store_encrypted("latest", {"n": 10})
    return plane, env, _saved(tmp_path, "checkpoint.json", made), key


def test_a_log_that_went_on_from_a_checkpoint_matches_it(recorded, capsys):
    _plane, env, saved, key = recorded
    assert _verify(env, "--anchor", saved, "--node-key", key) == 0
    assert "8 entries verified and matches the anchor" in capsys.readouterr().out


def test_a_log_cut_short_fails_against_the_checkpoint(recorded, capsys):
    plane, env, saved, key = recorded
    lines = plane.audit_log.read_bytes().splitlines(keepends=True)
    plane.audit_log.write_bytes(b"".join(lines[:3]))  # the first three entries only
    assert _verify(env) == 0  # a shorter log still verifies on its own
    capsys.readouterr()
    assert _verify(env, "--anchor", saved, "--node-key", key) == 1
    assert "log has 3 entries, the anchor recorded 5" in capsys.readouterr().err


def test_an_older_copy_of_the_log_fails_against_the_latest_checkpoint(
    node, tmp_path, capsys
):
    plane, env, _store = node
    key = _saved(tmp_path, "node.pem", plane.key_provider.node_public_key().decode())
    older = tmp_path / "older.log"
    shutil.copy(plane.audit_log, older)  # the log as it was: five entries
    plane.store_encrypted("later", {"n": 9})
    latest = _saved(tmp_path, "latest.json", plane.checkpoint())
    assert _verify(env, "--anchor", latest, "--node-key", key) == 0
    shutil.copy(older, plane.audit_log)  # put back in place of the log
    capsys.readouterr()
    assert _verify(env, "--anchor", latest, "--node-key", key) == 1
    assert "log has 5 entries, the anchor recorded 6" in capsys.readouterr().err


def test_a_checkpoint_is_not_taken_without_the_key_on_record(recorded, capsys):
    _plane, env, saved, _key = recorded
    assert _verify(env, "--anchor", saved) == 1
    err = capsys.readouterr().err
    assert "is a signed checkpoint; give --node-key" in err


def test_an_edited_checkpoint_file_is_refused_by_the_command(
    recorded, tmp_path, capsys
):
    _plane, env, saved, key = recorded
    made = json.loads(Path(saved).read_text())
    lower = _saved(tmp_path, "lower.json", {**made, "entries": 2})
    assert _verify(env, "--anchor", lower, "--node-key", key) == 1
    assert "signature does not check" in capsys.readouterr().err


def test_a_plain_anchor_has_no_signature_to_check(recorded, tmp_path, capsys):
    plane, env, _saved_checkpoint, key = recorded
    plain = _saved(tmp_path, "anchor.json", data_plane.audit_anchor(plane.audit_log))
    assert _verify(env, "--anchor", plain) == 0
    capsys.readouterr()
    assert _verify(env, "--anchor", plain, "--node-key", key) == 1
    assert "is not signed: --node-key has nothing to check" in capsys.readouterr().err
    assert _verify(env, "--anchor", plain, "--node-key", str(tmp_path / "none")) == 1


def test_a_node_key_file_that_cannot_be_read_is_said(recorded, tmp_path, capsys):
    _plane, env, saved, _key = recorded
    assert (
        _verify(env, "--anchor", saved, "--node-key", str(tmp_path / "none.pem")) == 1
    )
    assert "cannot read the node key" in capsys.readouterr().err


def test_show_checks_a_checkpoint_the_same_way(recorded, capsys):
    _plane, env, saved, key = recorded
    assert audit_cli.cli(["show", "--anchor", saved, "--node-key", key], env) == 0
    assert "matches the anchor" in capsys.readouterr().out
    assert audit_cli.cli(["show", "--anchor", saved], env) == 1


# -- the commands ----------------------------------------------------------------------


def test_node_key_prints_the_key_and_its_identity(node, capsys):
    plane, env, _store = node
    assert audit_cli.cli(["node-key"], env) == 0
    out = capsys.readouterr().out
    pem = plane.key_provider.node_public_key()
    assert out.startswith(pem.decode()) and "-----BEGIN PUBLIC KEY-----" in out
    assert out.splitlines()[-1] == f"node {checkpoint.node_id(pem)}"


def test_the_checkpoint_command_signs_keeps_and_prints_one(node, tmp_path, capsys):
    plane, env, store = node
    key = _saved(tmp_path, "node.pem", plane.key_provider.node_public_key().decode())
    assert audit_cli.cli(["checkpoint"], env) == 0
    printed = json.loads(capsys.readouterr().out)
    assert (
        checkpoint.verify(printed, plane.key_provider.node_public_key())["entries"] == 5
    )
    (kept,) = (store / "audit" / "checkpoints").iterdir()
    assert json.loads(kept.read_text()) == printed
    (entry,) = _entries(plane, "audit_checkpoint")
    assert entry["resource"] == kept.name and "mac" in entry
    assert (
        _verify(env, "--anchor", _saved(tmp_path, "c.json", printed), "--node-key", key)
        == 0
    )


def test_the_checkpoint_command_signs_nothing_for_a_log_that_fails(node, capsys):
    plane, env, store = node
    lines = plane.audit_log.read_bytes().split(b"\n")
    lines[2] = lines[2].replace(b"record0", b"recordX")
    plane.audit_log.write_bytes(b"\n".join(lines))
    assert audit_cli.cli(["checkpoint"], env) == 1
    assert "FAILED" in capsys.readouterr().err
    assert not (store / "audit" / "checkpoints").exists()


def test_without_a_tpm_there_is_no_node_key_and_no_signed_checkpoint(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    plane = SovereignDataPlane(str(tmp_path / "data" / "sovereign"))
    plane.store_encrypted("k", {"v": 1})
    assert plane.signs_checkpoints() is False and plane.checkpoint() is None
    assert plane.checkpoint_if_due(at_stop=True) is None
    report = plane.export_compliance_report()["audit_checkpoints"]
    assert report == {
        "signed": False, "failed": 0, "skipped": 0, "last": None,
        "last_age_seconds": None,
    }  # fmt: skip
    for command in ("node-key", "checkpoint"):
        assert audit_cli.cli([command], env) == 1
        assert "holds no node signing key" in capsys.readouterr().err
    assert _entries(plane, "audit_checkpoint") == []


# -- when the kernel makes one ---------------------------------------------------------


def test_a_checkpoint_is_made_after_the_set_number_of_entries(node, monkeypatch):
    _plane, _env, store = node
    monkeypatch.setenv(data_plane.CHECKPOINT_ENTRIES_ENV, "5")
    monkeypatch.setenv(data_plane.CHECKPOINT_MINUTES_ENV, "0")
    plane = SovereignDataPlane(str(store))
    assert (plane.checkpoint_entries, plane.checkpoint_minutes) == (5, 0)
    for n in range(3):  # with the start's own entry: four since the last
        plane.store_encrypted(f"more{n}", {"n": n})
    assert plane.checkpoint_if_due() is None
    plane.store_encrypted("fifth", {"n": 5})
    made = plane.checkpoint_if_due()
    assert made is not None and made["entries"] == 10
    assert plane.checkpoint_if_due() is None  # its own entry does not make one due
    report = plane.export_compliance_report()["audit_checkpoints"]
    assert report["last_age_seconds"] < 60
    del report["last_age_seconds"]
    assert report == {
        "signed": True,
        "failed": 0,
        "skipped": 0,
        "last": {**made, "file": checkpoint.file_name(made)},
    }


def test_a_checkpoint_is_made_after_the_set_minutes_when_anything_was_written(
    node, monkeypatch
):
    plane, _env, _store = node
    plane.checkpoint_entries, plane.checkpoint_minutes = 0, 30
    clock = [1000.0]
    monkeypatch.setattr(data_plane.time, "monotonic", lambda: clock[0])
    plane._last_checkpoint = clock[0]
    clock[0] += 29 * 60
    assert plane.checkpoint_if_due() is None
    clock[0] += 60
    assert plane.checkpoint_if_due()["entries"] == 5
    clock[0] += 3600  # an hour with nothing written but the checkpoint's own entry
    assert plane.checkpoint_if_due() is None


def test_both_triggers_can_be_turned_off_and_a_stop_still_makes_one(node):
    plane, _env, _store = node
    plane.checkpoint_entries = plane.checkpoint_minutes = 0
    plane._last_checkpoint -= 10**6
    assert plane.checkpoint_if_due() is None
    assert plane.checkpoint_if_due(at_stop=True)["entries"] == 5
    assert plane.checkpoint_if_due(at_stop=True) is None  # nothing new since


@pytest.mark.parametrize("value", ["-1", "ten", "1.5", "１０"])
def test_a_setting_that_is_not_a_count_stops_the_start(tmp_path, monkeypatch, value):
    monkeypatch.setenv(data_plane.CHECKPOINT_ENTRIES_ENV, value)
    with pytest.raises(KeyProviderError, match="must be a whole number of 0 or more"):
        SovereignDataPlane(str(tmp_path / "sovereign"))


def test_the_defaults(tmp_path, monkeypatch):
    for name in (data_plane.CHECKPOINT_ENTRIES_ENV, data_plane.CHECKPOINT_MINUTES_ENV):
        monkeypatch.delenv(name, raising=False)
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    assert (plane.checkpoint_entries, plane.checkpoint_minutes) == (1000, 60)
    monkeypatch.setenv(data_plane.CHECKPOINT_MINUTES_ENV, " ")
    assert SovereignDataPlane(str(tmp_path / "sovereign")).checkpoint_minutes == 60


def test_a_checkpoint_that_cannot_be_made_is_recorded_and_the_kernel_goes_on(
    node, monkeypatch, caplog
):
    plane, _env, store = node

    def no_tpm(digest):
        raise KeyProviderError("the TPM did not answer")

    monkeypatch.setattr(plane.key_provider, "node_sign", no_tpm)
    assert plane.checkpoint_if_due(at_stop=True) is None
    assert plane.checkpoint_failures == 1
    (entry,) = _entries(plane, "audit_checkpoint_failed")
    assert entry["details"] == {"reason": "KeyProviderError"}
    assert "No audit checkpoint was made: KeyProviderError" in caplog.text
    assert "did not answer" not in caplog.text
    assert not (store / "audit" / "checkpoints").exists()
    assert plane.export_compliance_report()["audit_checkpoints"]["failed"] == 1
    assert plane.checkpoint_if_due() is None  # not tried again at once
    plane.store_encrypted("after", {"n": 1})
    assert plane.verify_audit_integrity()


def test_the_kernel_makes_one_on_its_tick_and_one_at_stop(node, monkeypatch):
    monkeypatch.setenv(data_plane.CHECKPOINT_ENTRIES_ENV, "1")
    kernel = NSBOSKernel()
    kernel.start()
    kernel.tick()
    first = checkpoint.latest(kernel.data_plane.audit_log)
    assert first is not None
    kernel.register_agent("reader", "core")
    kernel.stop()
    last = checkpoint.latest(kernel.data_plane.audit_log)
    actions = [e["action"] for e in kernel.data_plane.get_audit_log(10**6)]
    # The last checkpoint covers the stop itself: only its own entry follows.
    assert actions[-2:] == ["kernel_stopped", "audit_checkpoint"]
    assert last["entries"] == len(actions) - 1 > first["entries"]
    assert (
        checkpoint.verify(
            {k: v for k, v in last.items() if k != "file"},
            kernel.data_plane.key_provider.node_public_key(),
        )["entries"]
        == last["entries"]
    )


def test_the_newest_kept_checkpoint_is_found_and_damaged_files_are_passed_over(node):
    plane, _env, store = node
    assert checkpoint.latest(plane.audit_log) is None
    first = plane.checkpoint()
    plane.store_encrypted("more", {"n": 1})
    second = plane.checkpoint()
    folder = store / "audit" / "checkpoints"
    (folder / "checkpoint-999999999999-x.json").write_text("not json")
    (folder / "checkpoint-999999999998-x.json").write_text(json.dumps({"entries": 1}))
    (folder / "notes.txt").write_text("x")
    found = checkpoint.latest(plane.audit_log)
    assert found == {**second, "file": checkpoint.file_name(second)}
    assert second["entries"] > first["entries"]


def test_the_report_shows_only_a_checkpoint_this_node_signed(node):
    plane, _env, store = node
    real = plane.checkpoint()
    folder = store / "audit" / "checkpoints"
    planted = {**real, "entries": 10**9, "signature": "30" * 36}
    (folder / checkpoint.file_name(planted)).write_bytes(checkpoint.canonical(planted))
    last = plane.export_compliance_report()["audit_checkpoints"]["last"]
    assert last == {**real, "file": checkpoint.file_name(real)}
    # Without the key, the newest file of the right shape, as before.
    assert checkpoint.latest(plane.audit_log)["entries"] == 10**9


def test_a_report_made_while_the_tpm_does_not_answer_shows_no_checkpoint(
    node, monkeypatch
):
    plane, _env, _store = node
    plane.checkpoint()

    def no_tpm():
        raise KeyProviderError("the TPM did not answer")

    monkeypatch.setattr(plane.key_provider, "node_public_key", no_tpm)
    report = plane.export_compliance_report()["audit_checkpoints"]
    assert report["last"] is None and report["signed"] is True


def test_a_checkpoint_entry_is_the_next_after_the_entries_its_anchor_counts(node):
    import threading

    plane, _env, _store = node
    stop = threading.Event()
    errors = []

    def writer():
        n = 0
        while not stop.is_set():
            try:
                plane.record("noise", "x", f"r{n}", {})
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)
                return
            n += 1
            time.sleep(0.4)

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        for _ in range(6):
            for _attempt in range(40):
                try:
                    assert plane.checkpoint() is not None
                    break
                except checkpoint.CheckpointBusy:
                    continue
            else:
                pytest.fail("no checkpoint was made")
    finally:
        stop.set()
        thread.join()
    assert not errors
    lines = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    found = [
        (index, e)
        for index, e in enumerate(lines, 1)
        if e["action"] == "audit_checkpoint"
    ]
    assert len(found) == 6
    for index, entry in found:
        assert entry["details"]["entries"] == index - 1


def test_appends_from_many_threads_are_each_counted_once(node):
    import threading

    plane, _env, _store = node
    before = plane._since_checkpoint

    def write():
        for n in range(25):
            plane.record("noise", "x", f"r{n}", {})

    threads = [threading.Thread(target=write) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert plane._since_checkpoint == before + 200


def test_a_checkpoint_holds_no_exclusive_lock_on_the_log_while_it_signs(node):
    import fcntl

    plane, _env, _store = node
    seen = []
    real = plane.key_provider.node_sign

    def probing(message):
        with open(plane.audit_log, "ab") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except OSError:
                seen.append("held")
        return real(message)

    plane.key_provider.node_sign = probing
    assert plane.checkpoint() is not None
    assert seen == ["free"]


def test_a_failed_append_waiting_to_be_written_goes_in_ahead_of_the_checkpoint(node):
    from core.kernel.data_plane import _note_failure

    plane, _env, _store = node
    _note_failure(plane.audit_log)
    assert plane.checkpoint() is not None
    lines = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    actions = [e["action"] for e in lines]
    assert "audit_appends_failed" in actions
    index = actions.index("audit_checkpoint") + 1
    assert lines[index - 1]["details"]["entries"] == index - 1


def test_an_entry_added_after_the_check_is_never_signed_over(node):
    from core.kernel.data_plane import SovereignDataPlane

    plane, _env, _store = node
    real = plane.key_provider.node_sign
    state = {"done": False}

    def forging(message):
        if not state["done"]:
            state["done"] = True
            last = json.loads(plane.audit_log.read_text().splitlines()[-1])
            entry = {
                "timestamp": last["timestamp"], "action": "forged", "actor": "x",
                "resource": "r", "details": {}, "hash": "", "prev_hash": last["hash"],
                "mac": "0" * 64,
            }  # fmt: skip
            entry["hash"] = SovereignDataPlane._entry_hash(entry)
            with open(plane.audit_log, "ab") as f:
                f.write(json.dumps(entry).encode() + b"\n")
        return real(message)

    plane.key_provider.node_sign = forging
    with pytest.raises(CheckpointError):
        plane.checkpoint()
    assert not _entries(plane, "audit_checkpoint")


def test_a_log_that_changes_under_every_attempt_skips_the_tick_and_the_next_one_lands(
    node, monkeypatch
):
    plane, _env, _store = node
    monkeypatch.setattr(data_plane, "_moved_since", lambda *a: True)
    plane._since_checkpoint = 5
    failures = plane.checkpoint_failures
    assert plane.checkpoint_if_due(at_stop=True) is None
    assert plane.checkpoint_failures == failures and plane._since_checkpoint >= 5
    assert plane.checkpoint_skips == 1
    assert not _entries(plane, "audit_checkpoint_failed")
    (skipped,) = _entries(plane, "audit_checkpoint_skipped")
    assert skipped["details"]["count"] == 1
    assert set(skipped["details"]) == {"count", "first", "last"}
    report = plane.export_compliance_report()["audit_checkpoints"]
    assert report["skipped"] == 1
    plane._checkpoint_skipped = False
    with pytest.raises(checkpoint.CheckpointBusy):
        plane.checkpoint()
    # the next tick is made under the log's lock end to end, and lands
    assert plane._checkpoint_skipped is True
    assert plane.checkpoint_if_due(at_stop=True) is not None
    assert plane._checkpoint_skipped is False
    assert len(_entries(plane, "audit_checkpoint")) == 1


def _due_tick(plane):
    plane._since_checkpoint = 5
    plane._last_checkpoint -= 4000
    plane._checkpoint_skipped = False
    return plane.checkpoint_if_due()


def test_skips_are_folded_into_one_entry_in_a_window_and_counted_all_the_same(
    node, monkeypatch
):
    plane, _env, _store = node
    monkeypatch.setattr(data_plane, "_moved_since", lambda *a: True)
    for _ in range(3):
        assert _due_tick(plane) is None
    assert plane.checkpoint_skips == 3
    (entry,) = _entries(plane, "audit_checkpoint_skipped")
    assert entry["details"]["count"] == 1 and plane._skips_unrecorded == 2
    monkeypatch.setattr(data_plane, "CHECKPOINT_SKIP_FOLD_SECONDS", 0.0)
    assert _due_tick(plane) is None
    last = _entries(plane, "audit_checkpoint_skipped")[-1]
    assert last["details"]["count"] == 3 and plane.checkpoint_skips == 4


def test_a_damaged_line_stops_the_checkpoint_and_not_the_kernel(node):
    plane, _env, _store = node
    lines = plane.audit_log.read_text().splitlines()
    lines.insert(2, "this is not an entry")
    plane.audit_log.write_text("\n".join(lines) + "\n")
    assert plane.checkpoint_if_due(at_stop=True) is None
    assert plane.checkpoint_failures == 1
    assert '"action": "audit_checkpoint"' not in plane.audit_log.read_text()
    plane.record("x", "a", "r", {})
    assert plane.checkpoint_if_due(at_stop=True) is None
    assert plane.checkpoint_failures == 2


def test_an_append_inside_the_lock_a_checkpoint_holds_raises_and_one_outside_works(
    node,
):
    from core.kernel.data_plane import _exclusive, append_audit

    plane, _env, _store = node
    with _exclusive(plane.audit_log):
        with pytest.raises(RuntimeError):
            append_audit(plane.audit_log, "x", "a", "r", {})
        with pytest.raises(RuntimeError):
            plane.record("x", "a", "r", {})
    plane.record("x", "a", "r", {})
    assert _entries(plane, "x")


def test_a_failed_append_noted_while_the_checkpoint_signs_does_not_come_between(node):
    from core.kernel.data_plane import _note_failure

    plane, _env, _store = node
    real = plane.key_provider.node_sign
    state = {"done": False}

    def noting(message):
        if not state["done"]:
            state["done"] = True
            _note_failure(plane.audit_log)
        return real(message)

    plane.key_provider.node_sign = noting
    assert plane.checkpoint() is not None
    lines = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    actions = [e["action"] for e in lines]
    assert actions.count("audit_appends_failed") == 1
    index = actions.index("audit_checkpoint") + 1
    assert lines[index - 1]["details"]["entries"] == index - 1


def _slow_signer(plane, seconds):
    real = plane.key_provider.node_sign

    def slow(message):
        time.sleep(seconds)
        return real(message)

    plane.key_provider.node_sign = slow


def test_a_steady_writer_in_this_process_cannot_starve_the_checkpoints(node):
    import threading

    plane, _env, _store = node
    _slow_signer(plane, 0.6)
    stop = threading.Event()

    def writer():
        n = 0
        while not stop.is_set():
            plane.record("noise", "x", f"r{n}", {})
            n += 1
            time.sleep(0.05)

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        made = []
        for _tick in range(2):
            plane._since_checkpoint = 5
            made.append(plane.checkpoint_if_due(at_stop=True))
    finally:
        stop.set()
        thread.join()
    assert made[0] is not None and plane.checkpoint_skips == 0
    assert len(_entries(plane, "audit_checkpoint")) == 2


def test_another_process_that_keeps_appending_cannot_starve_them_for_two_ticks(node):
    import threading

    from core.kernel.data_plane import append_audit

    plane, _env, _store = node
    _slow_signer(plane, 0.6)
    stop = threading.Event()
    key = plane._audit_mac_key

    def other_process():
        n = 0
        while not stop.is_set():
            append_audit(plane.audit_log, "noise", "x", f"o{n}", {}, key)
            n += 1
            time.sleep(0.05)

    thread = threading.Thread(target=other_process)
    thread.start()
    try:
        plane._since_checkpoint = 5
        first = plane.checkpoint_if_due(at_stop=True)
        plane._since_checkpoint = 5
        second = plane.checkpoint_if_due(at_stop=True)
    finally:
        stop.set()
        thread.join()
    assert first is None and plane.checkpoint_skips == 1
    assert second is not None
    lines = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    found = [
        (i, e) for i, e in enumerate(lines, 1) if e["action"] == "audit_checkpoint"
    ]
    assert len(found) == 1
    index, entry = found[0]
    assert entry["details"]["entries"] == index - 1
    assert _entries(plane, "audit_checkpoint_skipped")


def test_a_checkpoint_made_under_the_lock_checks_only_what_the_last_check_did_not(node):
    plane, _env, _store = node
    assert plane.verify_audit_integrity()
    mark = plane._audit_mark
    plane.record("noise", "x", "r", {})
    checked = []
    real = data_plane._check_entries

    def counting(lines, chain, key):
        lines = list(lines)
        checked.append(len(lines))
        return real(iter(lines), chain, key)

    data_plane._check_entries = counting
    try:
        record, _mark = data_plane.checkpoint_log(
            plane.audit_log,
            plane._audit_mac_key,
            plane.key_provider.node_public_key(),
            plane.key_provider.node_sign,
            lambda held, *entry: plane._audit(*entry, held=held),
            mark=mark,
            exclusive=True,
        )
    finally:
        data_plane._check_entries = real
    assert checked == [1] and record["entries"] == mark[2].count + 1


def test_a_torn_tail_or_a_missing_newline_after_the_anchor_is_not_signed_over(node):
    plane, _env, _store = node
    real = plane.key_provider.node_sign
    state = {"n": 0}

    def tearing(message):
        state["n"] += 1
        if state["n"] == 1:
            with open(plane.audit_log, "ab") as f:
                f.write(b'{"timestamp": "2026-01-01T00:00:00+00:00", "acti')
        return real(message)

    plane.key_provider.node_sign = tearing
    record = plane.checkpoint()
    lines = plane.audit_log.read_text().splitlines()
    actions = [json.loads(x)["action"] for x in lines]
    assert record is not None and state["n"] == 2
    assert "audit_tail_set_aside" in actions
    index = actions.index("audit_checkpoint") + 1
    assert json.loads(lines[index - 1])["details"]["entries"] == index - 1

    state["n"] = 5
    plane.key_provider.node_sign = real
    text = plane.audit_log.read_bytes()
    assert text.endswith(b"\n")
    calls = {"n": 0}

    def unterminating(message):
        calls["n"] += 1
        if calls["n"] == 1:
            data = plane.audit_log.read_bytes()
            plane.audit_log.write_bytes(data[:-1])
        return real(message)

    plane.key_provider.node_sign = unterminating
    assert plane.checkpoint() is not None and calls["n"] == 2
    assert plane.audit_log.read_bytes().endswith(b"\n")


def test_a_checkpoint_on_a_log_the_prefix_hash_of_which_takes_no_lock(node):
    import fcntl

    plane, _env, _store = node
    assert plane.verify_audit_integrity()
    plane.record("noise", "x", "r", {})
    seen = []
    real = data_plane._check_entries

    def probing(lines, chain, key):
        with open(plane.audit_log, "ab") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except OSError:
                seen.append("held")
        return real(lines, chain, key)

    data_plane._check_entries = probing
    try:
        assert plane.verify_audit_integrity()
    finally:
        data_plane._check_entries = real
    assert seen == ["free"]


def test_a_checkpoint_late_by_three_intervals_with_entries_after_it_is_late():
    from core.kernel import posture

    made = datetime(2026, 1, 1, tzinfo=timezone.utc)
    stamp = made.isoformat()
    from datetime import timedelta

    assert posture.late_checkpoint(10, stamp, 4, made + timedelta(minutes=30)) is None
    text = posture.late_checkpoint(10, stamp, 4, made + timedelta(minutes=31))
    assert text and "4 entries follow it" in text and "3 intervals of 10" in text
    assert posture.late_checkpoint(10, stamp, 0, made + timedelta(days=9)) is None
    assert "no readable time" in posture.late_checkpoint(10, "x", 1)
    assert posture.CHECKPOINT_LATE_FACTOR == 3


def _holder(store, env, source):
    from core.kernel import posture

    return posture.Store(store, env, source)


def _facts(entries, newest, *, signs=True, checked=True, **more):
    return {
        "reason": None,
        "entries": entries,
        "signs": signs,
        "checkpoint": newest,
        "signature_checked": checked,
        "ahead": False,
        "shorter": False,
        "tail_ok": True if newest else None,
        "more": False,
        "key_error": False,
        **more,
    }


def test_the_kernels_facts_give_the_signed_checkpoint_beside_the_log(node):
    plane, _env, _store = node
    assert plane.audit_facts()["signs"] is True
    assert plane.audit_facts()["checkpoint"] is None
    made = plane.checkpoint()
    facts = plane.audit_facts()
    assert facts["reason"] is None and facts["signature_checked"] is True
    assert facts["checkpoint"]["entries"] == made["entries"]
    assert facts["checkpoint"]["at"] == made["at"]
    assert facts["entries"] == made["entries"] + 1


def test_the_age_rule_asks_the_interval_and_is_unverified_from_a_shell_when_late(
    tmp_path,
):
    from core.kernel import posture

    ok = "10 entries verified"
    old = {"at": "2020-01-01T00:00:00Z", "entries": 5}
    now = {
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": 5,
    }
    rule = posture._checkpoint_rule
    ten = {"NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}
    kernel = _holder(tmp_path, ten, "pid 1")
    assert rule(kernel, _facts(10, None, signs=False), ok).status == posture.PASS
    nothing = rule(kernel, _facts(10, None), ok)
    assert nothing.status == posture.UNVERIFIED and "none is found" in nothing.reason
    late = rule(kernel, _facts(10, old), ok)
    assert late.status == posture.FAIL and "newest checkpoint" in late.reason
    assert rule(kernel, _facts(6, old), ok).status == posture.PASS  # nothing follows it
    assert rule(kernel, _facts(10, now), ok).status == posture.PASS
    shell = _holder(tmp_path, ten, "shell")
    in_time = rule(shell, _facts(10, now), ok)
    assert in_time.status == posture.PASS and in_time.environment == "shell"
    assert (
        "this shell's interval of 10 minutes; the kernel's interval was not read"
        in (in_time.reason)
    )
    assert rule(shell, _facts(10, old), ok).status == posture.UNVERIFIED
    unsigned = rule(shell, _facts(10, now, checked=False), ok)
    assert unsigned.status == posture.UNVERIFIED and "not checked" in unsigned.reason
    assert rule(shell, _facts(10, None, signs=False), ok).status == posture.PASS
    unchecked = rule(kernel, _facts(10, now, checked=False), ok)
    assert unchecked.status == posture.UNVERIFIED and "not checked" in unchecked.reason
    assert rule(kernel, _facts(10, old, checked=False), ok).status == posture.FAIL
    off = _holder(tmp_path, {"NGARI_AUDIT_CHECKPOINT_MINUTES": "0"}, "pid 1")
    time_off = rule(off, _facts(10, old), ok)
    assert (
        time_off.status == posture.UNVERIFIED and "by time are off" in time_off.reason
    )
    both = _holder(
        tmp_path,
        {"NGARI_AUDIT_CHECKPOINT_MINUTES": "0", "NGARI_AUDIT_CHECKPOINT_ENTRIES": "0"},
        "pid 1",
    )
    assert rule(both, _facts(10, old), ok).status == posture.FAIL
    assert rule(both, _facts(10, None, signs=False), ok).status == posture.PASS
    odd = _holder(tmp_path, {"NGARI_AUDIT_CHECKPOINT_MINUTES": "x"}, "pid 1")
    assert rule(odd, _facts(10, old), ok).status == posture.FAIL
    assert posture._checkpoint_time("garbage") is None


def test_entries_past_any_window_after_an_old_checkpoint_still_fail_the_rule(
    node, monkeypatch
):
    from core.kernel import posture
    from core.kernel.data_plane import _last_entry, _write_entry, audit_reader

    plane, env, store = node
    plane.checkpoint()
    monkeypatch.setattr(audit_reader, "SCAN_BYTES", 1)
    key = plane._audit_mac_key
    with open(plane.audit_log, "r+b") as f:
        _end, prev, _t = _last_entry(f)
        f.seek(0, 2)
        for n in range(3000):
            prev = _write_entry(f, prev, "noise", "x", f"r{n}", {"pad": "y" * 60}, key)
    assert plane.audit_log.stat().st_size > 3000 * 100

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(days=2)

    monkeypatch.setattr(posture, "datetime", Later)
    kernel = posture.Store(
        store, {**env, "NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "pid 1",
        audit_facts=plane.audit_facts,
    )  # fmt: skip
    check = posture.check_audit_log(kernel)
    assert check.status == posture.FAIL and "3000 entries follow it" in check.reason
    command = posture.Store(
        store, {**env, "NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "pid 1"
    )
    assert posture.check_audit_log(command).status == posture.FAIL
    shell = posture.Store(
        store, {**env, "NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "shell"
    )
    # The kernel recorded its interval in the entry, so a shell fails it too.
    assert posture.check_audit_log(shell).status == posture.FAIL


def test_a_running_kernels_posture_check_reads_only_the_entries_added_since(node):
    from core.kernel import posture

    plane, env, store = node
    plane.checkpoint()
    holder = posture.Store(
        store,
        {**env, "NGARI_KEY_PROVIDER": "tpm2"},
        "pid 1",
        audit_facts=plane.audit_facts,
    )
    assert posture.check_audit_log(holder).status in (posture.PASS, posture.FAIL)
    counted = []
    real = data_plane._check_entries

    def counting(lines, chain, key):
        lines = list(lines)
        counted.append(len(lines))
        return real(iter(lines), chain, key)

    data_plane._check_entries = counting
    try:
        posture.check_audit_log(holder)
        posture.check_audit_log(holder)
        assert sum(counted) == 0
        plane.record("noise", "x", "r", {})
        posture.check_audit_log(holder)
    finally:
        data_plane._check_entries = real
    assert sum(counted) == 1


def test_posture_takes_no_lock_on_the_log_while_it_checks_it(node):
    import fcntl

    from core.kernel import posture

    plane, env, store = node
    seen = []
    real = data_plane._check_entries

    def probing(lines, chain, key):
        with open(plane.audit_log, "ab") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen.append("free")
            except OSError:
                seen.append("held")
        return real(lines, chain, key)

    import data_plane as flat_plane

    flat_real = flat_plane._check_entries
    data_plane._check_entries = probing
    flat_plane._check_entries = probing
    try:
        plane.record("noise", "x", "r", {})
        in_kernel = posture.Store(store, env, "pid 1", audit_facts=plane.audit_facts)
        posture.check_audit_log(in_kernel)
        shell = posture.Store(store, env, "pid 1")
        posture.check_audit_log(shell)
    finally:
        data_plane._check_entries = real
        flat_plane._check_entries = flat_real
    assert len(seen) >= 2 and set(seen) == {"free"}


def test_entries_other_processes_wrote_make_a_checkpoint_due_in_a_quiet_kernel(node):
    plane, _env, _store = node
    plane.checkpoint()
    assert plane._since_checkpoint == 0
    assert plane.checkpoint_if_due() is None
    data_plane.append_audit(
        plane.audit_log, "noise", "x", "r", {}, plane._audit_mac_key
    )
    assert plane.checkpoint_if_due() is None  # not due by time yet
    plane._last_checkpoint -= 3 * 3600
    made = plane.checkpoint_if_due()
    assert made is not None
    assert plane.checkpoint_if_due() is None


def test_every_skip_is_recorded_when_a_checkpoint_is_made_and_when_the_kernel_stops(
    node, monkeypatch
):
    plane, _env, _store = node
    monkeypatch.setattr(data_plane, "_moved_since", lambda *a: True)
    for _ in range(3):
        assert _due_tick(plane) is None
    recorded = lambda: sum(
        e["details"]["count"] for e in _entries(plane, "audit_checkpoint_skipped")
    )
    assert recorded() == 1 and plane._skips_unrecorded == 2
    plane._since_checkpoint = 5
    plane._last_checkpoint -= 4000
    assert plane.checkpoint_if_due() is not None  # the tick after a skip lands
    assert recorded() == 3 and plane._skips_unrecorded == 0
    for _ in range(2):
        assert _due_tick(plane) is None
    assert plane._skips_unrecorded >= 1
    monkeypatch.undo()
    plane.checkpoint_if_due(at_stop=True)
    assert plane._skips_unrecorded == 0 and recorded() == 5


def test_the_checkpoint_after_a_skip_hashes_what_the_last_check_covered_again(node):
    plane, _env, _store = node
    assert plane.verify_audit_integrity()
    mark = plane._audit_mark
    text = plane.audit_log.read_text()
    first = json.loads(text.splitlines()[0])
    edited = text.replace(first["resource"], first["resource"][::-1], 1)
    assert len(edited) == len(text) and edited != text
    plane.audit_log.write_text(edited)
    with pytest.raises(CheckpointError):
        data_plane.checkpoint_log(
            plane.audit_log,
            plane._audit_mac_key,
            plane.key_provider.node_public_key(),
            plane.key_provider.node_sign,
            lambda held, *entry: plane._audit(*entry, held=held),
            mark=mark,
            exclusive=True,
        )
    assert '"action": "audit_checkpoint"' not in plane.audit_log.read_text()


def test_the_failure_count_noted_while_it_is_written_off_is_not_lost(tmp_path):
    import threading

    from core.kernel.data_plane import (
        _forget_failures,
        _note_failure,
        audit_failures,
    )

    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()
    for _ in range(5):
        _note_failure(log)
    written = audit_failures(log)
    assert written["count"] == 5
    for _ in range(3):
        _note_failure(log)
    _forget_failures(log, written)
    assert audit_failures(log)["count"] == 3
    _forget_failures(log, audit_failures(log))
    assert audit_failures(log)["count"] == 0
    # a thread noting failures while others write them off keeps every one
    stop = threading.Event()
    noted = []

    def noting():
        while not stop.is_set():
            _note_failure(log)
            noted.append(1)

    thread = threading.Thread(target=noting)
    thread.start()
    gone = 0
    for _ in range(50):
        seen = audit_failures(log)
        _forget_failures(log, seen)
        gone += seen["count"]
    stop.set()
    thread.join()
    assert gone + audit_failures(log)["count"] == len(noted)


def test_an_append_through_another_spelling_of_the_path_inside_the_lock_raises(node):
    from core.kernel.data_plane import _exclusive, append_audit

    plane, _env, _store = node
    link = plane.audit_log.parent / "link.log"
    link.symlink_to(plane.audit_log)
    with _exclusive(plane.audit_log):
        with pytest.raises(RuntimeError):
            append_audit(link, "x", "a", "r", {})
        with pytest.raises(RuntimeError):
            append_audit(
                plane.audit_log.parent / ".." / "audit" / plane.audit_log.name,
                "x",
                "a",
                "r",
                {},
            )


def _record_many(plane, count):
    for n in range(count):
        plane.record("noise", "x", f"r{n}", {})


def _kernel_check(plane, store, env, monkeypatch=None, days=2):
    from core.kernel import posture

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(days=days)

    if monkeypatch is not None:
        monkeypatch.setattr(posture, "datetime", Later)
    holder = posture.Store(
        store, {**env, "NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "pid 1",
        audit_facts=plane.audit_facts,
    )  # fmt: skip
    return posture.check_audit_log(holder)


def test_a_log_cut_shorter_than_a_signed_checkpoint_fails_even_with_entries_added(
    node, monkeypatch
):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 30)
    made = plane.checkpoint()
    lines = plane.audit_log.read_text().splitlines(keepends=True)
    plane.audit_log.write_text("".join(lines[:10]))  # a valid chain, cut short
    _record_many(plane, 20)
    plane._audit_mark, plane._entry_hashes = None, {}
    assert plane.audit_facts()["entries"] < made["entries"]
    check = _kernel_check(plane, store, env, monkeypatch)
    assert (
        check.status == posture.FAIL
        and "shorter than a signed checkpoint" in check.reason
    )


def test_a_log_cut_and_grown_past_the_checkpoint_fails_on_its_tail(node, monkeypatch):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 30)
    made = plane.checkpoint()
    lines = plane.audit_log.read_text().splitlines(keepends=True)
    plane.audit_log.write_text("".join(lines[:10]))
    _record_many(plane, made["entries"] + 20)
    plane._audit_mark, plane._entry_hashes = None, {}
    facts = plane.audit_facts()
    assert facts["entries"] > made["entries"] and facts["shorter"] is False
    assert facts["tail_ok"] is False
    check = _kernel_check(plane, store, env, monkeypatch)
    assert check.status == posture.FAIL and "is not the hash of entry" in check.reason


def test_a_log_restored_from_an_older_copy_fails_with_the_reason(node, monkeypatch):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 5)
    backup = plane.audit_log.read_bytes()
    _record_many(plane, 30)
    plane.checkpoint()
    plane.audit_log.write_bytes(backup)
    plane._audit_mark = None
    check = _kernel_check(plane, store, env, monkeypatch)
    assert check.status == posture.FAIL
    assert "cut, replaced or restored from an older copy" in check.reason


def test_a_checkpoint_whose_tail_is_not_its_entrys_hash_fails(node, monkeypatch):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 6)
    pem = plane.key_provider.node_public_key()
    forged = checkpoint.make(
        {"entries": 4, "tail": "f" * 64}, pem, plane.key_provider.node_sign
    )
    checkpoint.write(plane.audit_log, forged)
    check = _kernel_check(plane, store, env, monkeypatch)
    assert check.status == posture.FAIL and "is not the hash of entry 4" in check.reason


def test_a_log_that_matches_its_newest_checkpoint_is_in_time(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 6)
    plane.checkpoint()
    _record_many(plane, 3)
    facts = plane.audit_facts()
    assert facts["tail_ok"] is True and facts["shorter"] is False
    assert _kernel_check(plane, store, env).status == posture.PASS


def test_the_newest_checkpoint_is_the_one_with_the_most_entries_within_the_log_and_not_ahead(
    node,
):
    plane, _env, _store = node
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    old = checkpoint.make(
        {"entries": 900, "tail": "a" * 64}, pem, sign,
        now=datetime(2020, 1, 1, tzinfo=timezone.utc),
    )  # fmt: skip
    new = checkpoint.make(
        {"entries": 3, "tail": "b" * 64}, pem, sign,
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )  # fmt: skip
    checkpoint.write(plane.audit_log, old)
    checkpoint.write(plane.audit_log, new)
    records, more = checkpoint.verified(plane.audit_log, pem)
    assert [r["entries"] for r in records] == [900, 3] and more is False
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert checkpoint.newest(records, now)["entries"] == 900
    assert checkpoint.newest(records, now, 100)["entries"] == 3
    assert checkpoint.newest(records, now, 2) is None
    assert checkpoint.newest([], now) is None
    same = {**new, "entries": 3, "at": "2026-02-01T00:00:00Z"}
    assert checkpoint.newest([new, same], now)["at"] == same["at"]
    assert checkpoint.usable(records, now, None) == records


def test_only_so_many_checkpoint_files_are_looked_at_and_the_rest_are_reported(node):
    plane, _env, _store = node
    where = checkpoint.folder(plane.audit_log)
    where.mkdir(parents=True, exist_ok=True)
    for n in range(10):
        (where / f"checkpoint-{n:012d}-x.json").write_text("not a checkpoint")
    records, more = checkpoint.verified(plane.audit_log, None, limit=4)
    assert records == [] and more is True
    assert checkpoint.verified(plane.audit_log, None, limit=10)[1] is False
    assert checkpoint.VERIFY_LIMIT == 64


def test_a_node_with_more_than_the_looked_at_files_and_a_fresh_newest_passes(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 3)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    first = plane.audit_facts()["entries"]
    for n in range(65):  # 65 old checkpoints that count what the log holds
        old = checkpoint.make(
            {"entries": 1, "tail": audit_reader_hash(plane, 1)},
            pem, sign, now=datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=n),
        )  # fmt: skip
        checkpoint.write(plane.audit_log, old)
    plane.checkpoint()
    facts = plane.audit_facts()
    assert (
        facts["more"] is True and facts["tail_ok"] is True and facts["entries"] >= first
    )
    assert _kernel_check(plane, store, env).status == posture.PASS


def test_when_none_of_the_looked_at_files_checks_the_report_says_more_were_left(node):
    from core.kernel import posture

    plane, _env, store = node
    _record_many(plane, 2)
    facts = plane.audit_facts()
    facts.update(checkpoint=None, more=True, tail_ok=None)
    holder = _holder(store, {"NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "pid 1")
    result = posture._checkpoint_rule(holder, facts, "ok")
    assert result.status == posture.UNVERIFIED and "among the 64" in result.reason
    facts["more"] = False
    assert "among the" not in posture._checkpoint_rule(holder, facts, "ok").reason


def test_a_key_that_cannot_be_read_is_said_so_and_not_called_no_checkpoint(node):
    from core.kernel import posture
    from core.kernel.data_plane.keys import KeyProviderError

    plane, _env, store = node
    plane.checkpoint()

    def broken():
        raise KeyProviderError("no tpm")

    plane.key_provider.node_public_key = broken
    facts = plane.audit_facts()
    assert facts["key_error"] is True and facts["checkpoint"] is None
    holder = _holder(store, {"NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "pid 1")
    result = posture._checkpoint_rule(holder, facts, "ok")
    assert result.status == posture.UNVERIFIED
    assert (
        "key could not be read" in result.reason
        and "none is found" not in result.reason
    )


def test_a_node_that_signs_is_not_made_one_that_does_not_by_deleting_its_files(node):
    from core.kernel import posture

    plane, env, store = node
    plane.checkpoint()
    shutil.rmtree(checkpoint.folder(plane.audit_log))
    shell = posture.Store(store, {**env, "NGARI_KEY_PROVIDER": "tpm2"}, "pid 1")
    check = posture.check_audit_log(shell)
    assert check.status == posture.UNVERIFIED and "none is found" in check.reason
    # a file provider whose log holds a checkpoint entry is one that signs too
    other = posture.Store(store, {**env, "NGARI_KEY_PROVIDER": "file"}, "pid 1")
    assert posture._audit_pass(other, plane._audit_mac_key)["signs"] is True
    log = store / "audit" / "sovereign_audit.log"
    lines = [
        x
        for x in log.read_text().splitlines(keepends=True)
        if '"audit_checkpoint"' not in x
    ]
    plain = store.parent / "plain" / "sovereign"
    (plain / "audit").mkdir(parents=True)
    plain_log = plain / "audit" / "sovereign_audit.log"
    data_plane.append_audit(plain_log, "thing", "a", "r", {}, plane._audit_mac_key)
    bare = posture.Store(plain, {"NGARI_KEY_PROVIDER": "file"}, "pid 1")
    assert posture._audit_pass(bare, plane._audit_mac_key)["signs"] is False
    assert lines


def test_the_hash_of_an_entry_by_its_number_and_a_checkpoint_entry_are_found(node):
    from core.kernel.data_plane import audit_reader

    plane, _env, _store = node
    _record_many(plane, 4)
    lines = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    assert audit_reader.entry_hash_at(plane.audit_log, 1) == lines[0]["hash"]
    assert audit_reader.entry_hash_at(plane.audit_log, len(lines)) == lines[-1]["hash"]
    assert audit_reader.entry_hash_at(plane.audit_log, len(lines) + 1) is None
    assert audit_reader.entry_hash_at(plane.audit_log, 0) is None
    assert audit_reader.entry_hash_at(plane.audit_log.parent / "none", 1) is None
    assert audit_reader.has_checkpoint_entry(plane.audit_log) is False
    plane.checkpoint()
    assert audit_reader.has_checkpoint_entry(plane.audit_log) is True
    assert audit_reader.has_checkpoint_entry(plane.audit_log.parent / "none") is False


def test_hashes_noted_from_the_log_are_dropped_when_what_was_checked_changed(node):
    plane, _env, _store = node
    _record_many(plane, 6)
    assert plane.audit_check() is None
    assert plane._hashes_of_entries({3})[3] is not None and plane._entry_hashes
    assert plane._hashes_of_entries({0})[0] == data_plane.GENESIS_HASH
    text = plane.audit_log.read_text()
    first = json.loads(text.splitlines()[0])
    plane.audit_log.write_text(
        text.replace(first["resource"], first["resource"][::-1], 1)
    )
    assert plane.audit_check() is not None
    assert plane._entry_hashes == {}


def test_a_checkpoint_file_alone_makes_a_node_one_that_signs_from_a_shell(node):
    from core.kernel import posture

    plane, _env, store = node
    _record_many(plane, 3)
    pem = plane.key_provider.node_public_key()
    made = checkpoint.make(
        {"entries": 2, "tail": "a" * 64}, pem, plane.key_provider.node_sign
    )
    checkpoint.write(plane.audit_log, made)
    shell = posture.Store(store, {"NGARI_KEY_PROVIDER": "file"}, "pid 1")
    assert posture._audit_pass(shell, plane._audit_mac_key)["signs"] is True


def test_a_checkpoint_signed_ahead_of_the_clock_fails_and_does_not_hide_the_stale_one(
    node, monkeypatch
):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 4)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    real = plane.checkpoint()
    _record_many(plane, 30)
    held = plane.audit_facts()["entries"]
    future = checkpoint.make(
        {"entries": held, "tail": audit_reader_hash(plane, held)}, pem, sign,
        now=datetime.now(timezone.utc) + timedelta(days=365),
    )  # fmt: skip
    checkpoint.write(plane.audit_log, future)
    facts = plane.audit_facts()
    assert facts["ahead"] > 3600 and facts["tail_ok"] is True
    assert facts["checkpoint"]["entries"] == real["entries"] < held
    check = _kernel_check(plane, store, env, monkeypatch, days=30)
    assert check.status == posture.FAIL and "minutes ahead of the clock" in check.reason
    shell = posture.Store(store, {**env, "NGARI_KEY_PROVIDER": "tpm2"})
    assert posture.check_audit_log(shell).status == posture.FAIL
    holder = _holder(store, {}, "shell")
    unsigned = posture._checkpoint_rule(
        holder, _facts(5, None, checked=False, ahead=9000), "ok"
    )
    assert unsigned.status == posture.UNVERIFIED


def test_a_checkpoint_a_little_ahead_of_the_clock_is_within_the_skew(node):
    plane, _env, _store = node
    now = datetime.now(timezone.utc)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    near = checkpoint.make(
        {"entries": 1, "tail": "a" * 64}, pem, sign, now=now + timedelta(seconds=200)
    )
    far = checkpoint.make(
        {"entries": 1, "tail": "a" * 64}, pem, sign, now=now + timedelta(seconds=400)
    )
    assert checkpoint.is_ahead(near, now) is False
    assert checkpoint.is_ahead(far, now) is True
    assert checkpoint.newest([near, far], now) == near
    assert checkpoint.newest([far], now) is None


def audit_reader_hash(plane, number):
    from core.kernel.data_plane import audit_reader

    return audit_reader.entry_hash_at(plane.audit_log, number)


def test_a_checkpoint_counting_an_entry_too_long_to_read_is_unverified_not_failed(
    node, monkeypatch
):
    from core.kernel import posture
    from core.kernel.data_plane import audit_reader

    plane, _env, store = node
    _record_many(plane, 3)
    lines = plane.audit_log.read_text().splitlines(keepends=True)
    big = json.loads(lines[1])
    big["details"] = {"pad": "x" * (audit_reader.LINE_MAX + 10)}
    plane.audit_log.write_text(lines[0] + json.dumps(big) + "\n" + "".join(lines[2:]))
    assert audit_reader.entry_hashes_at(plane.audit_log, [1, 2, 3])[2] is None
    assert audit_reader.entry_hash_at(plane.audit_log, 2) is None
    plane.audit_log.write_text("".join(lines))
    plane._audit_mark = None
    plane._entry_hashes = {}
    pem = plane.key_provider.node_public_key()
    made = checkpoint.make(
        {"entries": 2, "tail": "b" * 64}, pem, plane.key_provider.node_sign
    )
    checkpoint.write(plane.audit_log, made)
    monkeypatch.setattr(
        audit_reader, "entry_hashes_at", lambda _log, numbers: {2: None}
    )
    facts = plane.audit_facts()
    assert facts["checkpoint"]["entries"] == 2 and facts["tail_ok"] is None
    holder = _holder(store, {"NGARI_AUDIT_CHECKPOINT_MINUTES": "10"}, "pid 1")
    result = posture._checkpoint_rule(holder, facts, "ok")
    assert result.status == posture.UNVERIFIED and "could not be read" in result.reason


def test_from_a_shell_a_file_counting_more_entries_than_the_log_is_unverified(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 3)
    pem = plane.key_provider.node_public_key()
    made = checkpoint.make(
        {"entries": 500, "tail": "a" * 64}, pem, plane.key_provider.node_sign
    )
    checkpoint.write(plane.audit_log, made)
    shell = posture.Store(store, {**env, "NGARI_KEY_PROVIDER": "tpm2"})
    facts = posture._audit_pass(shell, plane._audit_mac_key)
    assert facts["shorter"] is True and facts["signature_checked"] is True
    check = posture._checkpoint_rule(shell, facts, "ok")
    assert check.status == posture.FAIL and "shorter than a signed" in check.reason
    holder = _holder(store, {}, "shell")
    unsigned = posture._checkpoint_rule(
        holder, _facts(3, made, checked=False, shorter=True), "ok"
    )
    assert unsigned.status == posture.UNVERIFIED and "possibly cut" in unsigned.reason
    kernel = plane.audit_facts()
    assert kernel["shorter"] is True


def test_any_checkpoint_whose_tail_is_not_its_entry_fails_even_below_a_good_one(
    node, monkeypatch
):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 6)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    checkpoint.write(
        plane.audit_log, checkpoint.make({"entries": 2, "tail": "e" * 64}, pem, sign)
    )
    plane.checkpoint()
    _record_many(plane, 1)
    facts = plane.audit_facts()
    assert facts["tail_ok"] is False and facts["checkpoint"]["entries"] == 2
    assert _kernel_check(plane, store, env).status == posture.FAIL


def test_the_hashes_of_many_entries_are_read_in_one_pass_and_kept(node):
    from core.kernel.data_plane import audit_reader

    plane, _env, _store = node
    _record_many(plane, 8)
    got = audit_reader.entry_hashes_at(plane.audit_log, [1, 4, 8, 99, 0])
    assert sorted(got) == [1, 4, 8]
    assert plane._hashes_of_entries({0, 4}) == {0: data_plane.GENESIS_HASH, 4: got[4]}
    calls = []
    real = audit_reader.entry_hashes_at
    audit_reader.entry_hashes_at = lambda *a: calls.append(a) or real(*a)
    try:
        assert plane._hashes_of_entries({4, 8})[8] == got[8]
        assert len(calls) == 1 and calls[0][1] == [8]
        plane._hashes_of_entries({4, 8})
        assert len(calls) == 1
    finally:
        audit_reader.entry_hashes_at = real


def test_an_entry_whose_hash_is_not_text_gives_no_hash(node):
    from core.kernel.data_plane import audit_reader

    plane, _env, _store = node
    _record_many(plane, 3)
    lines = plane.audit_log.read_text().splitlines(keepends=True)
    odd = json.loads(lines[1])
    odd["hash"] = 5
    plane.audit_log.write_text(lines[0] + json.dumps(odd) + "\n" + lines[2])
    got = audit_reader.entry_hashes_at(plane.audit_log, [1, 2, 3])
    assert got[2] is None and isinstance(got[1], str)


def test_a_checkpoint_a_little_ahead_is_unverified_and_one_far_ahead_fails(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 3)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    held = plane.audit_facts()["entries"]
    tail = audit_reader_hash(plane, held)
    plane.checkpoint()
    for seconds, expected, text in (
        (1800, posture.UNVERIFIED, "up to 30 minutes ahead"),
        (7200, posture.FAIL, "up to 120 minutes ahead"),
    ):
        made = checkpoint.make(
            {"entries": held, "tail": tail}, pem, sign,
            now=datetime.now(timezone.utc) + timedelta(seconds=seconds),
        )  # fmt: skip
        path = checkpoint.write(plane.audit_log, made)
        check = _kernel_check(plane, store, env)
        assert check.status == expected and text in check.reason
        path.unlink()
    assert _kernel_check(plane, store, env).status == posture.PASS


def test_the_shell_chooses_its_newest_checkpoint_as_the_kernel_does(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 5)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    now = datetime.now(timezone.utc)
    for entries, shift in ((2, 0), (4, 0), (4, -60), (900, 0), (3, 4000)):
        checkpoint.write(
            plane.audit_log,
            checkpoint.make(
                {"entries": entries, "tail": "a" * 64}, pem, sign,
                now=now + timedelta(seconds=shift),
            ),
        )  # fmt: skip
    shell = posture.Store(store, {**env, "NGARI_KEY_PROVIDER": "tpm2"})
    facts = posture._audit_pass(shell, plane._audit_mac_key)
    kernel = plane.audit_facts()
    assert facts["checkpoint"]["entries"] == kernel["checkpoint"]["entries"] == 4
    assert facts["checkpoint"]["at"] == kernel["checkpoint"]["at"]
    assert facts["ahead"] > 3600 and kernel["ahead"] > 3600


def test_a_shell_reads_the_node_key_and_passes_a_log_that_matches_its_checkpoints(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 6)
    plane.checkpoint()
    _record_many(plane, 2)
    shell = posture.Store(store, {**env, "NGARI_AUDIT_CHECKPOINT_MINUTES": "10"})
    check = posture.check_audit_log(shell)
    assert check.status == posture.PASS and check.environment is None
    assert "interval of 60 minutes the kernel recorded" in check.reason
    assert shell.node_public_key() == plane.key_provider.node_public_key()
    assert shell.node_public_key() is shell.node_public_key()


def test_a_shell_fails_a_cut_log_and_a_forged_tail_it_can_now_check(node):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 6)
    plane.checkpoint()
    lines = plane.audit_log.read_text().splitlines(keepends=True)
    plane.audit_log.write_text("".join(lines[:3]))
    _record_many(plane, 12)
    check = posture.check_audit_log(posture.Store(store, dict(env)))
    assert check.status == posture.FAIL
    assert "tail is not the hash of entry" in check.reason


def test_a_shell_that_cannot_read_the_node_key_is_unverified_not_a_pass(node):
    from core.kernel import posture

    plane, env, store = node
    plane.checkpoint()
    shell = posture.Store(store, {**env, "NGARI_KEY_PROVIDER": "file"})
    facts = posture._audit_pass(shell, plane._audit_mac_key)
    assert facts["key_error"] is True and facts["signs"] is True
    check = posture._checkpoint_rule(shell, facts, "ok")
    assert (
        check.status == posture.UNVERIFIED and "key could not be read" in check.reason
    )


def _shell_check(store, env, monkeypatch, hours, minutes=None):
    from core.kernel import posture

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(hours=hours)

    monkeypatch.setattr(posture, "datetime", Later)
    settings = dict(env)
    if minutes is not None:
        settings["NGARI_AUDIT_CHECKPOINT_MINUTES"] = str(minutes)
    return posture.check_audit_log(posture.Store(store, settings))


def _checkpoint_entry(plane):
    entries = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    return [e for e in entries if e["action"] == "audit_checkpoint"][-1]


def test_the_kernel_records_the_interval_it_runs_with_in_each_checkpoint_entry(node):
    plane, _env, _store = node
    plane.checkpoint_minutes, plane.checkpoint_entries = 10, 250
    plane.checkpoint()
    details = _checkpoint_entry(plane)["details"]
    assert details["interval_minutes"] == 10 and details["interval_entries"] == 250
    assert data_plane.entry_mac_checks(plane._audit_mac_key, _checkpoint_entry(plane))
    plane.audit_log.write_text(
        plane.audit_log.read_text().replace(
            '"interval_minutes": 10', '"interval_minutes": 99'
        )
    )
    assert not data_plane.entry_mac_checks(
        plane._audit_mac_key, _checkpoint_entry(plane)
    )


def test_a_shell_judges_the_age_by_the_interval_the_kernel_recorded(node, monkeypatch):
    from core.kernel import posture

    plane, env, store = node
    plane.checkpoint_minutes = 10
    _record_many(plane, 3)
    plane.checkpoint()
    _record_many(plane, 4)
    shell = {**env}
    shell.pop("NGARI_AUDIT_CHECKPOINT_MINUTES", None)
    facts = posture._audit_pass(posture.Store(store, shell), plane._audit_mac_key)
    assert facts["recorded"] == (10, plane.checkpoint_entries)
    # two hours later the kernel at 10 minutes is past 3 intervals, this shell at
    # its default of 60 is not
    check = _shell_check(store, shell, monkeypatch, hours=2)
    assert check.status == posture.FAIL and "the chain holds, but" in check.reason
    in_time = _shell_check(store, shell, monkeypatch, hours=0.2)
    assert in_time.status == posture.PASS and in_time.environment is None
    assert "interval of 10 minutes the kernel recorded" in in_time.reason


def test_a_checkpoint_entry_without_a_recorded_interval_is_judged_by_the_shell(
    node, monkeypatch
):
    from core.kernel import posture

    plane, env, store = node
    _record_many(plane, 3)
    audit_cli._checkpoint(plane.audit_log, plane._audit_mac_key, plane.key_provider)
    _record_many(plane, 4)
    assert "interval_minutes" not in _checkpoint_entry(plane)["details"]
    facts = posture._audit_pass(posture.Store(store, dict(env)), plane._audit_mac_key)
    assert facts["recorded"] is None
    check = _shell_check(store, env, monkeypatch, hours=2, minutes=300)
    assert check.status == posture.PASS and check.environment == "shell"
    assert "this shell's interval of 300 minutes" in check.reason
    late = _shell_check(store, env, monkeypatch, hours=2, minutes=10)
    assert late.status == posture.UNVERIFIED


def test_a_recorded_interval_is_only_taken_from_the_checkpoints_own_keyed_entry(node):

    plane, _env, _store = node
    key = plane._audit_mac_key
    plane.checkpoint_minutes = 7
    plane.checkpoint()
    entry = _checkpoint_entry(plane)
    made = checkpoint.latest(plane.audit_log)
    record = {**made, "file": entry["resource"]}
    assert data_plane.audit_reader.recorded_interval(plane.audit_log, record, key) == (
        7, plane.checkpoint_entries,
    )  # fmt: skip
    # another file name, a count or tail that differs, and a wrong key
    assert (
        data_plane.audit_reader.recorded_interval(
            plane.audit_log, {**record, "file": "x.json"}, key
        )
        is None
    )
    assert (
        data_plane.audit_reader.recorded_interval(
            plane.audit_log, {**record, "tail": "0" * 64}, key
        )
        is None
    )
    assert (
        data_plane.audit_reader.recorded_interval(
            plane.audit_log, {**record, "entries": 1}, key
        )
        is None
    )
    assert (
        data_plane.audit_reader.recorded_interval(plane.audit_log, record, b"k" * 32)
        is None
    )
    # an entry that is not the checkpoint's: the one before it
    before = {**record, "entries": record["entries"] - 1}
    assert (
        data_plane.audit_reader.recorded_interval(plane.audit_log, before, key) is None
    )
    assert (
        data_plane.audit_reader.recorded_interval(
            plane.audit_log, {**record, "entries": 99999}, key
        )
        is None
    )


@pytest.mark.parametrize("minutes", [True, -1, "10", 1.5, None])
def test_a_recorded_interval_that_is_not_a_whole_number_is_not_taken(node, minutes):

    plane, _env, _store = node
    plane.checkpoint()
    made = checkpoint.latest(plane.audit_log)
    name = _checkpoint_entry(plane)["resource"]
    entry = dict(_checkpoint_entry(plane))
    del entry["hash"], entry["mac"]
    details = {k: made[k] for k in ("entries", "tail", "node")}
    details.update(interval_minutes=minutes, interval_entries=5)
    log = plane.audit_log.with_name("other.log")
    log.write_text("")
    _record_many(plane, 0)
    for n in range(made["entries"]):
        data_plane.append_audit(log, "filler", "a", f"r{n}", {}, plane._audit_mac_key)
    data_plane.append_audit(
        log, "audit_checkpoint", "system", name, details, plane._audit_mac_key
    )
    record = {**made, "file": name}
    assert (
        data_plane.audit_reader.recorded_interval(log, record, plane._audit_mac_key)
        is None
    )
    details["interval_minutes"] = 10
    log3 = plane.audit_log.with_name("other3.log")
    for n in range(made["entries"]):
        data_plane.append_audit(log3, "filler", "a", f"r{n}", {}, plane._audit_mac_key)
    data_plane.append_audit(
        log3, "something_else", "system", name, details, plane._audit_mac_key
    )
    assert (
        data_plane.audit_reader.recorded_interval(log3, record, plane._audit_mac_key)
        is None
    )
    log2 = plane.audit_log.with_name("other2.log")
    for n in range(made["entries"]):
        data_plane.append_audit(log2, "filler", "a", f"r{n}", {}, plane._audit_mac_key)
    data_plane.append_audit(
        log2, "audit_checkpoint", "system", name, details, plane._audit_mac_key
    )
    assert data_plane.audit_reader.recorded_interval(
        log2, record, plane._audit_mac_key
    ) == (10, 5)


def test_an_entry_is_read_by_its_number_and_a_missing_one_is_none(node):
    from core.kernel.data_plane import audit_reader

    plane, _env, _store = node
    _record_many(plane, 3)
    lines = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    assert audit_reader.entry_at(plane.audit_log, 2) == lines[1]
    assert audit_reader.entry_at(plane.audit_log, len(lines)) == lines[-1]
    assert audit_reader.entry_at(plane.audit_log, len(lines) + 1) is None
    assert audit_reader.entry_at(plane.audit_log, 0) is None
    assert audit_reader.entry_at(plane.audit_log.with_name("none"), 1) is None


def _kernel_at(plane, store, env, monkeypatch, hours, minutes):
    from core.kernel import posture

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(hours=hours)

    monkeypatch.setattr(posture, "datetime", Later)
    holder = posture.Store(
        store, {**env, "NGARI_AUDIT_CHECKPOINT_MINUTES": str(minutes)}, "pid 1",
        audit_facts=plane.audit_facts,
    )  # fmt: skip
    return posture.check_audit_log(holder)


def test_after_a_longer_interval_is_set_the_kernel_allows_the_longer_one(
    node, monkeypatch
):
    from core.kernel import posture

    plane, env, store = node
    plane.checkpoint_minutes = 10  # the interval recorded in the checkpoint
    _record_many(plane, 3)
    plane.checkpoint()
    _record_many(plane, 4)
    assert plane.audit_facts()["recorded"] == (10, plane.checkpoint_entries)
    # now run with 60 minutes: two hours is inside 3 intervals of 60
    assert _kernel_at(plane, store, env, monkeypatch, 2, 60).status == posture.PASS
    # a shell judges by what was recorded
    shell = _shell_check(store, env, monkeypatch, hours=2)
    assert shell.status == posture.FAIL and "recorded" not in shell.reason


def test_after_a_shorter_interval_is_set_the_kernel_allows_the_recorded_one(
    node, monkeypatch
):
    from core.kernel import posture

    plane, env, store = node
    plane.checkpoint_minutes = 60  # recorded
    _record_many(plane, 3)
    plane.checkpoint()
    _record_many(plane, 4)
    # now run with 10 minutes: two hours is past 3 intervals of 10 but not of 60
    assert _kernel_at(plane, store, env, monkeypatch, 2, 10).status == posture.PASS
    assert _shell_check(store, env, monkeypatch, hours=2).status == posture.PASS
    # past 3 intervals of the longer one it fails in both
    assert _kernel_at(plane, store, env, monkeypatch, 4, 10).status == posture.FAIL
    assert _shell_check(store, env, monkeypatch, hours=4).status == posture.FAIL


def test_the_recorded_settings_pass_the_console_readers_scrub_and_the_mapper(node):
    from core.kernel.data_plane import audit_reader, ocsf

    plane, _env, _store = node
    plane.checkpoint()
    entry = _checkpoint_entry(plane)
    assert audit_reader.scrub(entry["details"]) == entry["details"]
    event = ocsf.to_ocsf(entry, sequence=9)
    assert event["class_uid"] == 1008
    assert "interval_minutes" in json.dumps(event)


def _restored(plane):
    """A node whose log was restored from a copy taken before its last
    checkpoints: the files that count more entries than the log holds stay."""
    _record_many(plane, 5)
    backup = plane.audit_log.read_bytes()
    _record_many(plane, 12)
    plane.checkpoint()
    plane.audit_log.write_bytes(backup)
    plane._audit_mark = None
    plane._entry_hashes = {}
    return len(backup.splitlines())


def _shell_status(store, env):
    from core.kernel import posture

    return posture.check_audit_log(posture.Store(store, dict(env)))


def _folders(store):
    return sorted((store / "audit" / "checkpoints").glob("set-aside-*"))


def test_a_restored_log_fails_until_the_newer_checkpoints_are_set_aside(node, capsys):
    from core.kernel import posture

    plane, env, store = node
    held = _restored(plane)
    before = _shell_status(store, env)
    assert before.status == posture.FAIL and "shorter than a signed" in before.reason
    kept = sorted((store / "audit" / "checkpoints").glob("checkpoint-*"))
    assert len(kept) == 1 and json.loads(kept[0].read_text())["entries"] > held
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    out = capsys.readouterr().out
    assert "moved 1 checkpoint files into set-aside-" in out
    (folder,) = _folders(store)
    assert [p.name for p in folder.iterdir()] == [kept[0].name]
    assert not kept[0].exists()
    after = _shell_status(store, env)
    assert after.status == posture.UNVERIFIED and "none is found" in after.reason
    entries = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    entry = entries[-1]
    assert entry["action"] == "audit_checkpoints_set_aside" and "mac" in entry
    assert entry["resource"] == folder.name and entry["actor"] == "operator"
    (item,) = entry["details"]["files"]
    assert item["name"] == kept[0].name
    assert (
        item["sha256"]
        == hashlib.sha256((folder / kept[0].name).read_bytes()).hexdigest()
    )
    assert entry["details"]["count"] == 1
    assert audit_cli.cli(["verify"], env) == 0
    # a new checkpoint is made by the command and the check passes again
    assert audit_cli.cli(["checkpoint"], env) == 0
    assert _shell_status(store, env).status == posture.PASS


def test_the_dry_run_lists_and_moves_nothing_and_writes_nothing(node, capsys):
    plane, env, store = node
    _restored(plane)
    size = plane.audit_log.stat().st_size
    files = sorted((store / "audit" / "checkpoints").iterdir())
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older"], env) == 0
    out = capsys.readouterr().out
    assert "counts more entries than the log holds" in out
    assert "1 files would be moved aside; nothing was changed" in out
    assert plane.audit_log.stat().st_size == size
    assert sorted((store / "audit" / "checkpoints").iterdir()) == files
    assert not _folders(store)


def test_a_file_whose_signature_does_not_check_is_named_and_not_moved(node, capsys):
    plane, env, store = node
    _restored(plane)
    where = store / "audit" / "checkpoints"
    genuine = next(where.glob("checkpoint-*"))
    forged = json.loads(genuine.read_text())
    forged["entries"] += 50
    fake = where / "checkpoint-000000009999-20300101T000000Z.json"
    fake.write_text(json.dumps(forged))
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    out = capsys.readouterr().out
    assert f"{fake.name}  left alone: its signature does not check" in out
    assert fake.exists() and not genuine.exists()


def test_a_checkpoint_signed_an_hour_or_more_ahead_is_set_aside_and_a_near_one_is_not(
    node, capsys
):
    plane, env, _store = node
    _record_many(plane, 4)
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    held = plane.audit_facts()["entries"]
    now = datetime.now(timezone.utc)
    far = checkpoint.write(plane.audit_log, checkpoint.make(
        {"entries": held, "tail": audit_reader_hash(plane, held)}, pem, sign,
        now=now + timedelta(hours=2),
    ))  # fmt: skip
    near = checkpoint.write(plane.audit_log, checkpoint.make(
        {"entries": held - 1, "tail": audit_reader_hash(plane, held - 1)}, pem, sign,
        now=now + timedelta(minutes=30),
    ))  # fmt: skip
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    assert "signed an hour or more ahead of the clock" in capsys.readouterr().out
    assert not far.exists() and near.exists()


def test_nothing_to_set_aside_says_so_and_writes_nothing(node, capsys):
    plane, env, store = node
    plane.checkpoint()
    size = plane.audit_log.stat().st_size
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    assert "no checkpoint file to set aside" in capsys.readouterr().out
    assert plane.audit_log.stat().st_size == size and not _folders(store)


def test_a_failed_entry_write_moves_nothing(node, monkeypatch, capsys):
    plane, env, store = node
    _restored(plane)
    files = sorted((store / "audit" / "checkpoints").iterdir())

    def refuse(*_a, **_k):
        raise OSError(28, "no space left")

    monkeypatch.setattr(audit_cli, "append_audit", refuse)
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 1
    assert "audit checkpoint:" in capsys.readouterr().err
    assert sorted((store / "audit" / "checkpoints").iterdir()) == files
    assert not _folders(store)


def test_the_entry_is_written_before_any_file_is_moved(node, monkeypatch, capsys):
    plane, env, store = node
    _restored(plane)
    where = store / "audit" / "checkpoints"
    seen = []
    real = audit_cli.append_audit

    def watching(*args, **kwargs):
        seen.append(sorted(p.name for p in where.glob("checkpoint-*")))
        return real(*args, **kwargs)

    monkeypatch.setattr(audit_cli, "append_audit", watching)
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    assert len(seen) == 1 and len(seen[0]) == 1
    assert not list(where.glob("checkpoint-*"))


def test_a_log_that_fails_its_check_sets_nothing_aside(node, capsys):
    plane, env, store = node
    _restored(plane)
    lines = plane.audit_log.read_bytes().split(b"\n")
    lines[2] = lines[2].replace(b"record0", b"recordX")
    plane.audit_log.write_bytes(b"\n".join(lines))
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 1
    assert "FAILED" in capsys.readouterr().err
    assert not _folders(store)


def test_the_set_aside_flags_go_together(node, capsys):
    _plane, env, _store = node
    assert audit_cli.cli(["checkpoint", "--apply"], env) == 1
    assert "go with --set-aside-older" in capsys.readouterr().err
    assert (
        audit_cli.cli(["checkpoint", "--set-aside-older", "--pin-file", "x"], env) == 1
    )
    assert "--pin-file goes with --apply" in capsys.readouterr().err


def test_a_file_that_changed_after_it_was_read_is_not_moved(node, capsys, monkeypatch):
    plane, env, store = node
    _restored(plane)
    from core.kernel.data_plane import checkpoint_aside

    real = checkpoint_aside._sha256
    calls = []

    def changing(path):
        calls.append(path)
        if len(calls) > 1:
            return "0" * 64
        return real(path)

    monkeypatch.setattr(checkpoint_aside, "_sha256", changing)
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 1
    assert "changed after it was read" in capsys.readouterr().err
    assert len(list((store / "audit" / "checkpoints").glob("checkpoint-*"))) == 1


def test_a_set_aside_folder_name_is_not_reused_and_many_files_are_limited(
    node, monkeypatch
):
    from core.kernel.data_plane import checkpoint_aside

    plane, _env, _store = node
    where = checkpoint.folder(plane.audit_log)
    where.mkdir(parents=True, exist_ok=True)
    when = datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    (where / "set-aside-20300102T030405Z").mkdir()
    pem = plane.key_provider.node_public_key()
    sign = plane.key_provider.node_sign
    for n in range(3):
        checkpoint.write(
            plane.audit_log,
            checkpoint.make({"entries": 900 + n, "tail": "a" * 64}, pem, sign),
        )
    monkeypatch.setattr(checkpoint_aside, "MOST_FILES", 2)
    chosen = checkpoint_aside.plan(plane.audit_log, pem, 3)
    assert len(chosen.move) == 2 and chosen.more is True
    folder = checkpoint_aside.apply(
        plane.audit_log,
        chosen,
        "operator",
        plane._audit_mac_key,
        data_plane.append_audit,
        now=when,
    )
    assert folder == "set-aside-20300102T030405Z-1"
    assert "run the command again" in "\n".join(checkpoint_aside.describe(chosen))


def test_applying_is_gated_like_a_key_command_and_listing_is_not(node, capsys):
    plane, env, store = node
    _restored(plane)
    from core.kernel.data_plane.roles import roles_path

    roles_path(store).write_text("{}")
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older"], env) == 0
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 1
    assert "needs NGARI_OPERATOR_AUTH=card" in capsys.readouterr().err
    assert not _folders(store)
    assert len(list((store / "audit" / "checkpoints").glob("checkpoint-*"))) == 1


def test_a_restored_log_grown_past_the_old_counts_is_cleared_end_to_end(node, capsys):
    from core.kernel import posture

    plane, env, store = node
    held = _restored(plane)
    _record_many(plane, held + 30)  # past the old checkpoint's count
    plane._audit_mark = None
    fails = _shell_status(store, env)
    assert fails.status == posture.FAIL and "is not the hash of entry" in fails.reason
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older"], env) == 0
    out = capsys.readouterr().out
    assert "its tail is not the hash of entry" in out
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    assert audit_cli.cli(["checkpoint"], env) == 0
    after = _shell_status(store, env)
    assert after.status == posture.PASS
    assert "checkpoint files were set aside at" in after.reason
    assert "by operator (1 files)" in after.reason


def test_a_matching_checkpoint_is_never_listed_for_setting_aside(node, capsys):
    plane, env, store = node
    _record_many(plane, 6)
    plane.checkpoint()
    _record_many(plane, 3)
    capsys.readouterr()
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    assert "no checkpoint file to set aside" in capsys.readouterr().out
    assert len(list((store / "audit" / "checkpoints").glob("checkpoint-*"))) == 1


def test_the_kernel_and_the_shell_both_name_the_latest_set_aside_entry(node, capsys):
    from core.kernel import posture

    plane, env, store = node
    assert plane.audit_facts()["set_aside"] is None
    assert (
        posture._audit_pass(posture.Store(store, dict(env)), plane._audit_mac_key)[
            "set_aside"
        ]
        is None
    )
    _restored(plane)
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    capsys.readouterr()
    plane._audit_mark = None
    note = plane.audit_facts()["set_aside"]
    assert note["actor"] == "operator" and note["count"] == 1 and note["at"]
    again = plane.audit_facts()["set_aside"]
    assert again == note  # read again from where the last read ended
    shell = posture._audit_pass(posture.Store(store, dict(env)), plane._audit_mac_key)
    assert shell["set_aside"] == note
    kernel = posture.Store(store, dict(env), "pid 1", audit_facts=plane.audit_facts)
    assert (
        "checkpoint files were set aside at" in posture.check_audit_log(kernel).reason
    )
    # a second set-aside later is the one named
    _record_many(plane, 2)
    pem = plane.key_provider.node_public_key()
    checkpoint.write(
        plane.audit_log,
        checkpoint.make(
            {"entries": 9000, "tail": "a" * 64}, pem, plane.key_provider.node_sign
        ),
    )
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    newest = plane.audit_facts()["set_aside"]
    entries = [json.loads(x) for x in plane.audit_log.read_text().splitlines()]
    last = [e for e in entries if e["action"] == "audit_checkpoints_set_aside"][-1]
    assert newest["at"] == last["timestamp"]


def test_a_checkpoint_whose_entry_cannot_be_read_is_not_set_aside(node, monkeypatch):
    from core.kernel.data_plane import audit_reader, checkpoint_aside

    plane, _env, _store = node
    _record_many(plane, 6)
    plane.checkpoint()
    _record_many(plane, 3)
    pem = plane.key_provider.node_public_key()
    count = plane.audit_facts()["entries"]
    monkeypatch.setattr(audit_reader, "entry_hashes_at", lambda _log, _n: {})
    assert checkpoint_aside.plan(plane.audit_log, pem, count).move == []
    monkeypatch.setattr(
        audit_reader, "entry_hashes_at", lambda _log, nums: {n: None for n in nums}
    )
    assert checkpoint_aside.plan(plane.audit_log, pem, count).move == []
    monkeypatch.setattr(
        audit_reader, "entry_hashes_at", lambda _log, nums: {n: "0" * 64 for n in nums}
    )
    (item,) = checkpoint_aside.plan(plane.audit_log, pem, count).move
    assert item["why"].startswith("its tail is not the hash of entry")


def test_a_scan_started_past_the_end_of_a_log_reads_it_from_the_start(node, capsys):
    from core.kernel.data_plane import audit_reader

    plane, env, _store = node
    _restored(plane)
    assert audit_cli.cli(["checkpoint", "--set-aside-older", "--apply"], env) == 0
    capsys.readouterr()
    end, found = audit_reader.last_set_aside(plane.audit_log, 0)
    assert found is not None and end == plane.audit_log.stat().st_size
    assert audit_reader.last_set_aside(plane.audit_log, end) == (end, None)
    assert audit_reader.last_set_aside(plane.audit_log, end + 10**6) == (end, found)
    assert audit_reader.last_set_aside(plane.audit_log.with_name("none")) == (0, None)
    assert audit_reader.set_aside_note(None) is None
