"""`audit verify-export` (docs/SIEM_EXPORT.md, What a receiver can check): the
receiver's check of the messages the audit export sent, without the audit
key. Exports here come from the exporter's own message function, from a real
exporter writing to a socket, and from files built to be hostile. Node keys
are software keys on P-256 and, once, a software TPM."""

import contextlib
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from core.kernel import main
from core.kernel.data_plane import (
    GENESIS_HASH,
    SovereignDataPlane,
    append_audit,
    audit_cli,
    checkpoint,
    export,
    export_check,
)

ROOT = Path(__file__).resolve().parent.parent
BOM = b"\xef\xbb\xbf"
HOST = "node-1"
KEY = b"k" * 32
FAST = {"timeout": 2.0, "backoff": (0.01, 0.04), "poll": 0.01}


# -- building exports ----------------------------------------------------------------


def make_log(tmp_path, count=8, name="audit") -> list[dict]:
    """The entries of a log of `count` keyed entries."""
    log = tmp_path / name / "sovereign_audit.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    for n in range(count):
        append_audit(log, "store_encrypted", "operator", f"record{n}", {"n": n}, KEY)
    return [json.loads(line) for line in log.read_bytes().splitlines()]


def messages(entries, first=1) -> list[bytes]:
    return [export.message(e, n, HOST) for n, e in enumerate(entries, first)]


def frames(msgs) -> bytes:
    return b"".join(export.frame(m) for m in msgs)


def lines(msgs) -> bytes:
    return b"".join(m + b"\n" for m in msgs)


def bare(msgs) -> bytes:
    return b"".join(m.split(BOM, 1)[1] + b"\n" for m in msgs)


def put(tmp_path, data: bytes, name="export.bin") -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def edit(msg: bytes, change) -> bytes:
    """msg with its event changed by `change` (which edits it in place)."""
    head, body = msg.split(BOM, 1)
    event = json.loads(body)
    change(event)
    return head + BOM + json.dumps(event, separators=(",", ":")).encode()


def edit_raw(msg: bytes, change) -> bytes:
    """msg with the entry in its raw_data changed by `change`."""

    def inner(event):
        entry = json.loads(event["raw_data"])
        change(entry)
        event["raw_data"] = json.dumps(entry)

    return edit(msg, inner)


def forged(entry: dict, **changes) -> dict:
    """entry with fields changed and its hash made again, as someone without
    the audit key can."""
    copy = {**entry, **changes}
    copy["hash"] = SovereignDataPlane._entry_hash(copy)
    return copy


def check(path, **options):
    """The command's status, report and error; a links-only check unless the
    test gives a node key."""
    options.setdefault("no_anchor", "node_key" not in options)
    return run(path, **options)


def run(path, **options):
    out, err = io.StringIO(), io.StringIO()
    code = export_check.run(str(path), out, err, **options)
    return code, out.getvalue(), err.getvalue()


def finding_words(out: str) -> list[str]:
    return re.findall(r"^finding (\w+)", out, re.MULTILINE)


class NodeKey:
    """A P-256 key standing in for the node's: signs a digest as the TPM does."""

    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.pem = self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign(self, digest: bytes) -> bytes:
        return self.private.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    def checkpoint(self, entries: list[dict], count: int | None = None) -> dict:
        count = len(entries) if count is None else count
        tail = entries[count - 1]["hash"] if count else GENESIS_HASH
        return checkpoint.make({"entries": count, "tail": tail}, self.pem, self.sign)


@pytest.fixture
def node():
    return NodeKey()


def save(tmp_path, name, value) -> str:
    path = tmp_path / name
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    return str(path)


@pytest.fixture
def entries(tmp_path):
    return make_log(tmp_path)


@pytest.fixture
def clean(tmp_path, entries):
    return messages(entries)


# -- a clean export ------------------------------------------------------------------


def test_a_clean_export_verifies_in_each_format_the_exporter_and_a_shipper_store(
    tmp_path, entries, clean
):
    for name, data in (
        ("frames", frames(clean)),
        ("syslog", lines(clean)),
        ("json", bare(clean)),
    ):
        code, out, err = check(put(tmp_path, data, name))
        assert (code, err) == (0, ""), name
        assert out.splitlines()[0] == "audit verify-export: verified, links only"
        assert f"records: {len(clean)}" in out
        assert "entries: 8 held, numbers 1 to 8" in out
        assert f"tail: {entries[-1]['hash']}" in out
        assert "duplicates: 0" in out and "finding" not in out
        assert "anchor: none asked for; links only" in out
        assert f"host: {HOST}" in out


def test_the_report_has_fixed_words_numbers_and_hashes_only(tmp_path, clean):
    path = put(tmp_path, frames(clean), "secret-name-xyz.bin")
    code, out, err = check(path)
    assert code == 0 and "secret-name-xyz" not in out + err
    assert all(re.fullmatch(r"[ -~]*", line) for line in out.splitlines())


def test_an_entry_with_unusual_text_in_its_fields_verifies(tmp_path):
    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()
    details = {
        "name": "caf\u00e9 \u202e\x1b[31m \U0001f600",
        "list": [1, 2.5, None, True],
    }
    append_audit(log, "agent_denied", "agent:\u00fcber", "tool\nx", details, KEY)
    append_audit(log, "some_future_action", "operator", "r", {"big": 2**70}, KEY)
    found = [json.loads(line) for line in log.read_bytes().splitlines()]
    code, out, _ = check(put(tmp_path, frames(messages(found))))
    assert code == 0, out


# -- the export of a real exporter ---------------------------------------------------


def trusted_socket_dir() -> Path | None:
    for base in ("/run", os.environ.get("XDG_RUNTIME_DIR"), str(Path.home())):
        if not base or not os.path.isdir(base):
            continue
        try:
            path = Path(tempfile.mkdtemp(prefix="nx", dir=base))
        except OSError:
            continue
        probe = socket.socket(socket.AF_UNIX)
        try:
            probe.bind(str(path / "p"))
            export._socket_path(str(path / "p"))
            return path
        except (OSError, export.Refused):
            shutil.rmtree(path, ignore_errors=True)
        finally:
            probe.close()
            with contextlib.suppress(OSError):
                os.unlink(path / "p")
    return None


@pytest.fixture
def sockdir():
    path = trusted_socket_dir()
    if path is None:
        pytest.skip("no directory here that only root or this user can write")
    yield path
    shutil.rmtree(path, ignore_errors=True)


class Sink:
    """A receiver on a Unix stream socket that stores the bytes it reads, as
    a shipper that writes octet-counted frames to a file does."""

    def __init__(self, address: str):
        self.data = b""
        self.address = address
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(address)
        self.sock.listen(4)
        self.lock = threading.Lock()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                while chunk := conn.recv(1 << 16):
                    with self.lock:
                        self.data += chunk

    def count(self) -> int:
        with self.lock:
            data, count = self.data, 0
        while (space := data.find(b" ")) > 0:
            size = int(data[:space])
            if len(data) < space + 1 + size:
                break
            data, count = data[space + 1 + size :], count + 1
        return count

    def close(self):
        self.sock.close()
        with contextlib.suppress(OSError):
            os.unlink(self.address)


def wait_for(condition, seconds=30.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


def run_exporter(store, **kwargs):
    exporter = export.Exporter(store, say=lambda *_: None, **FAST)
    result = {}
    thread = threading.Thread(
        target=lambda: result.setdefault("code", exporter.run(**kwargs)), daemon=True
    )
    thread.start()
    thread.join(60)
    if thread.is_alive():
        exporter.stop()
        thread.join(30)
        pytest.fail("the export run did not end")
    return result["code"]


@pytest.fixture
def tpm_node(soft_tpm, tmp_path, monkeypatch):
    """A data plane on the tpm2 provider of a software TPM, its public key
    saved, one signed checkpoint made, and more entries written since."""
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    monkeypatch.delenv("NGARI_AIR_GAP", raising=False)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    pem = tmp_path / "node.pem"
    pem.write_bytes(plane.key_provider.node_public_key())
    made = plane.checkpoint()
    plane.store_encrypted("later", {"n": 9})
    saved = tmp_path / "checkpoint.json"
    saved.write_text(json.dumps(made))
    return plane, store, str(pem), str(saved), made


def exported(store, sockdir, tmp_path, **kwargs) -> bytes:
    """Everything the real exporter sends for the store, as a stream sink
    stored it."""
    sink = Sink(str(sockdir / "r.sock"))
    try:
        assert (
            audit_cli.cli(
                ["export", "target", "set", "--unix", str(sockdir / "r.sock"),
                 "--hostname", HOST],
                {**os.environ, "NGARI_DATA_DIR": str(store.parent)},
            )
            == 0
        )  # fmt: skip
        count = len((store / "audit" / "sovereign_audit.log").read_bytes().splitlines())
        before = sink.count()
        assert run_exporter(store, until_idle=True, **kwargs) == 0
        log = (store / "audit" / "sovereign_audit.log").read_bytes().splitlines()
        assert wait_for(lambda: sink.count() >= before + len(log) - 1)
        assert count <= len(log)
        return sink.data
    finally:
        sink.close()


def test_the_real_exporters_output_verifies_with_a_signed_checkpoint(
    tpm_node, sockdir, tmp_path
):
    _plane, store, pem, saved, made = tpm_node
    data = exported(store, sockdir, tmp_path)
    path = put(tmp_path, data)
    code, out, err = check(path, node_key=pem, checkpoints=[saved])
    assert (code, err) == (3, ""), out  # the log went on after the checkpoint
    assert out.splitlines()[0] == "audit verify-export: verified, not anchored"
    assert (
        f"anchor: 1 signed checkpoint(s) match, the latest at entry {made['entries']}"
        in out
    )
    assert f"not anchored: entries {made['entries'] + 2} to" in out
    assert "heartbeats: 0" in out and finding_words(out) == []
    cli = audit_cli.cli(
        ["verify-export", path, "--node-key", pem, "--checkpoint", saved],
        {"NGARI_DATA_DIR": str(tmp_path / "none")},
    )
    assert cli == 3
    assert not (tmp_path / "none").exists()  # no data directory is read or made


def whole_frames(data: bytes) -> list[bytes]:
    out = []
    while (space := data.find(b" ")) > 0:
        size = int(data[:space])
        out.append(data[: space + 1 + size])
        data = data[space + 1 + size :]
    return out


def test_the_real_exporters_output_up_to_the_entry_that_records_a_checkpoint_is_anchored(
    tpm_node, sockdir, tmp_path
):
    plane, store, pem, _saved, _made = tpm_node
    latest = plane.checkpoint()
    saved = save(tmp_path, "latest.json", latest)
    sent = exported(store, sockdir, tmp_path)
    cut = cut_at_the_recording_entry(sent, latest)
    path = put(tmp_path, b"".join(cut), "cut")
    code, out, err = check(path, node_key=pem, checkpoints=[saved])
    assert (code, err) == (0, ""), out
    assert out.splitlines()[0] == "audit verify-export: verified"
    assert f"the latest at entry {latest['entries']}" in out
    assert "not anchored" not in out
    one = put(tmp_path, b"".join(cut[:-1]), "one")
    assert check(one, node_key=pem, checkpoints=[saved])[0] == 0  # at the last entry
    two = put(tmp_path, b"".join(cut[:-2]), "two")
    code, out, _ = check(two, node_key=pem, checkpoints=[saved])
    assert code == 1 and finding_words(out) == ["truncated"]


def cut_at_the_recording_entry(sent: bytes, latest: dict) -> list[bytes]:
    cut = []
    for frame in whole_frames(sent):
        cut.append(frame)
        event = json.loads(frame.split(BOM, 1)[1])
        if event["metadata"]["sequence"] == latest["entries"] + 1:
            assert event["metadata"]["event_code"] == "audit_checkpoint"
            return cut
    pytest.fail("the entry that records the checkpoint was not sent")


def test_the_real_exporters_output_of_a_keystore_node_is_anchored(
    soft_tpm, sockdir, tmp_path, monkeypatch
):
    from core.kernel.data_plane import keys_cli, recovery

    monkeypatch.setattr(recovery, "PBKDF2_ITERATIONS", recovery.PBKDF2_MIN_ITERATIONS)
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_KEY_PROVIDER": "tpm2",
        "NGARI_TPM_TCTI": soft_tpm,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NGARI_OPERATOR_AUTH", raising=False)
    monkeypatch.delenv("NGARI_AIR_GAP", raising=False)
    store = tmp_path / "data" / "sovereign"
    plane = SovereignDataPlane(str(store))
    for n in range(3):
        plane.store_encrypted(f"record{n}", {"n": n})
    keys_cli.migrate_keystore(
        store, env, tmp_path / "bundle.json", b"correct horse battery"
    )
    plane = SovereignDataPlane(str(store))
    plane.store_encrypted("since", {"n": 9})
    latest = plane.checkpoint()
    pem = tmp_path / "node.pem"
    pem.write_bytes(plane.key_provider.node_public_key())
    saved = save(tmp_path, "latest.json", latest)
    sent = exported(store, sockdir, tmp_path)
    cut = cut_at_the_recording_entry(sent, latest)
    recorded = json.loads(json.loads(cut[-1].split(BOM, 1)[1])["raw_data"])
    assert list(recorded)[-2:] == ["key", "mac"]  # a key store names its key
    code, out, err = check(
        put(tmp_path, b"".join(cut), "cut"), node_key=str(pem), checkpoints=[saved]
    )
    assert (code, err, finding_words(out)) == (0, "", []), out


def test_an_entry_the_exporter_sends_again_after_a_crash_is_a_duplicate_not_a_break(
    tpm_node, sockdir, tmp_path
):
    _plane, store, pem, saved, _made = tpm_node
    sink_path = sockdir / "r.sock"
    first = exported(store, sockdir, tmp_path)
    log = [
        json.loads(x)
        for x in (store / "audit" / "sovereign_audit.log").read_bytes().splitlines()
    ]
    # A stop after the send and before the cursor was written: the cursor
    # names the entry before the last one sent.
    offsets = 0
    for entry in log[:4]:
        offsets += len(json.dumps(entry)) + 1
    cursor = store / "audit" / "export" / "target.cursor.json"
    cursor.write_bytes(export.Cursor(4, log[3]["hash"], offsets).to_bytes())
    cursor.chmod(0o600)
    sink = Sink(str(sink_path))
    try:
        assert run_exporter(store, until_idle=True) == 0
        assert wait_for(lambda: sink.count() >= len(log) - 4)
        again = sink.data
    finally:
        sink.close()
    path = put(tmp_path, first + again)
    code, out, err = check(path, node_key=pem, checkpoints=[saved])
    assert (code, err) == (3, ""), out
    assert re.search(r"^duplicates: [1-9]", out, re.MULTILINE)
    assert "finding" not in out


def test_a_whole_log_sent_again_from_the_start_verifies(tpm_node, sockdir, tmp_path):
    _plane, store, pem, saved, _made = tpm_node
    first = exported(store, sockdir, tmp_path)
    sink = Sink(str(sockdir / "r.sock"))
    try:
        assert run_exporter(store, from_start=True, until_idle=True) == 0
        assert wait_for(lambda: sink.count() >= 5)
        again = sink.data
    finally:
        sink.close()
    code, out, _ = check(
        put(tmp_path, first + again), node_key=pem, checkpoints=[saved]
    )
    assert code == 3, out
    assert re.search(r"^duplicates: [1-9]", out, re.MULTILINE)
    assert finding_words(out) == []


# -- what is found -------------------------------------------------------------------


def test_an_edited_field_of_the_entry_is_edited(tmp_path, clean):
    clean[3] = edit_raw(clean[3], lambda e: e.update(resource="elsewhere"))
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1
    assert "finding edited: entry 4" in out
    assert finding_words(out) == ["edited"]
    assert out.splitlines()[0] == "audit verify-export: findings"
    assert "findings: edited 1" in out


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.update(severity_id=4),
        lambda e: e["unmapped"]["ngari"].update(resource="other"),
        lambda e: e["actor"]["user"].update(uid="someone"),
        lambda e: e["metadata"].update(uid="a" * 64),
        lambda e: e.update(message="all is well"),
        lambda e: e["metadata"]["product"].update(name="another"),
    ],
)
def test_an_event_that_differs_from_its_entry_is_fields(tmp_path, clean, change):
    clean[2] = edit(clean[2], change)
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and finding_words(out) == ["fields"]
    assert "finding fields: entry 3" in out


def test_the_kernel_version_in_an_event_is_not_compared(tmp_path, clean):
    clean[2] = edit(clean[2], lambda e: e["metadata"]["product"].update(version="9.9"))
    assert check(put(tmp_path, frames(clean)))[0] == 0


@pytest.mark.parametrize(
    "header",
    [
        (rb"<110>1 ", rb"<111>1 "),  # severity
        (rb"1 2026", rb"1 2025"),  # timestamp
        (HOST.encode() + b" ns-bos", b"other-node ns-bos"),  # host
        (b" store_encrypted - ", b" retrieve_decrypted - "),  # msgid
    ],
)
def test_a_changed_syslog_header_is_fields(tmp_path, clean, header):
    old, new = header
    assert old in clean[1]
    clean[1] = clean[1].replace(old, new, 1)
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and finding_words(out) == ["fields"]


def test_an_entry_edited_and_rehashed_breaks_the_next_link(tmp_path, entries):
    changed = forged(entries[3], resource="elsewhere")
    msgs = messages(entries)
    msgs[3] = export.message(changed, 4, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1
    assert finding_words(out) == ["link"] and "finding link: entry 5" in out


def test_a_forged_link_is_a_broken_link(tmp_path, entries):
    changed = forged(entries[4], prev_hash="b" * 64)
    msgs = messages(entries)
    msgs[4] = export.message(changed, 5, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and "finding link: entry 5" in out
    assert finding_words(out)[0] == "link"


def test_a_link_that_is_not_a_hash_is_a_broken_link(tmp_path, entries):
    changed = forged(entries[4], prev_hash="not a hash")
    msgs = messages(entries)
    msgs[4] = export.message(changed, 5, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and "finding link: entry 5" in out


def test_the_first_entry_must_link_to_the_start_of_the_log(tmp_path, entries):
    changed = forged(entries[0], prev_hash="c" * 64)
    msgs = messages(entries)
    msgs[0] = export.message(changed, 1, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and "finding link: entry 1" in out


def test_a_deleted_entry_is_a_gap(tmp_path, clean):
    del clean[3]
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and finding_words(out) == ["gap"]
    assert "finding gap: entries 4 to 4" in out
    assert "entries: 7 held, numbers 1 to 8" in out


def test_several_deleted_entries_are_one_gap_each_run(tmp_path, clean):
    del clean[5:7]
    del clean[1]
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1
    assert "finding gap: entries 2 to 2" in out and "finding gap: entries 6 to 7" in out


def test_a_deleted_entry_with_the_rest_numbered_again_breaks_a_link(tmp_path, entries):
    msgs = messages(entries[:3]) + messages(entries[4:], first=4)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and "finding link: entry 4" in out
    assert "gap" not in finding_words(out)


def test_a_missing_start_is_a_gap_unless_the_export_is_partial(tmp_path, entries):
    path = put(tmp_path, frames(messages(entries[4:], first=5)))
    code, out, _ = check(path)
    assert code == 1 and "finding gap: entries 1 to 4" in out
    code, out, _ = check(path, partial=True)
    assert code == 0, out
    assert "partial: the link into entry 5 is not checked" in out
    assert "entries: 4 held, numbers 5 to 8" in out


def test_a_partial_export_that_starts_at_the_first_entry_checks_its_link(
    tmp_path, entries
):
    changed = forged(entries[0], prev_hash="c" * 64)
    msgs = messages(entries)
    msgs[0] = export.message(changed, 1, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)), partial=True)
    assert code == 1 and "finding link: entry 1" in out


def test_an_entry_sent_twice_is_counted_and_is_not_a_finding(tmp_path, clean):
    msgs = clean[:4] + [clean[3]] + clean[4:]
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 0, out
    assert "duplicates: 1" in out and "finding" not in out
    assert "records: 9" in out and "entries: 8 held" in out


def test_a_whole_run_of_entries_sent_again_is_duplicates(tmp_path, clean):
    code, out, _ = check(put(tmp_path, frames(clean + clean[2:6])))
    assert code == 0 and "duplicates: 4" in out


def test_two_entries_with_one_number_are_a_conflict(tmp_path, entries):
    other = forged(entries[3], resource="elsewhere")
    msgs = messages(entries)
    msgs.insert(4, export.message(other, 4, HOST))
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and "conflict" in finding_words(out)
    assert "finding conflict: entry 4" in out


def test_a_copy_that_differs_only_in_its_link_is_a_conflict(tmp_path, entries):
    same_hash_other_link = edit(
        export.message(entries[3], 4, HOST),
        lambda e: (
            e.pop("raw_data"),
            e["unmapped"]["ngari"].update(prev_hash="d" * 64),
        ),
    )
    msgs = messages(entries)
    msgs.insert(4, same_hash_other_link)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and "finding conflict: entry 4" in out
    assert "duplicates: 0" in out


def test_entries_in_the_wrong_order_are_reordered_and_not_a_gap(tmp_path, clean):
    clean[2], clean[3] = clean[3], clean[2]
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and finding_words(out) == ["reordered"]
    assert "finding reordered: entry 3" in out


def test_an_entry_before_the_start_of_a_partial_export_is_reordered(tmp_path, entries):
    msgs = messages(entries[4:], first=5) + messages(entries[:1])
    code, out, _ = check(put(tmp_path, frames(msgs)), partial=True)
    assert code == 1 and "finding reordered: entry 1" in out


def test_a_tail_cut_off_is_found_by_a_heartbeat_that_names_a_later_entry(
    tmp_path, entries, clean
):
    cursor = export.Cursor(8, entries[-1]["hash"], 1)
    beat = export.heartbeat(cursor, HOST)
    code, out, _ = check(put(tmp_path, frames(clean[:5] + [beat])))
    assert code == 1 and finding_words(out) == ["truncated"]
    assert "finding truncated: entry 8" in out
    assert "heartbeats: 1" in out
    assert check(put(tmp_path, frames(clean + [beat]), "whole"))[0] == 0


def test_a_heartbeat_that_names_another_hash_is_a_claim_finding(
    tmp_path, entries, clean
):
    beat = export.heartbeat(export.Cursor(3, "e" * 64, 1), HOST)
    code, out, _ = check(put(tmp_path, frames(clean + [beat])))
    assert code == 1 and finding_words(out) == ["claim"]


def test_a_heartbeat_at_the_start_of_a_log_names_no_entry(tmp_path, clean):
    beat = export.heartbeat(export.Cursor(), HOST)
    assert check(put(tmp_path, frames([beat] + clean)))[0] == 0
    bad = export.heartbeat(export.Cursor(0, "f" * 64, 0), HOST)
    code, out, _ = check(put(tmp_path, frames([bad] + clean), "bad"))
    assert code == 1 and finding_words(out) == ["claim"]


def test_a_heartbeat_with_a_wrong_shape_is_syntax(tmp_path, entries, clean):
    beat = export.heartbeat(export.Cursor(3, entries[2]["hash"], 1), HOST)
    for change in (
        lambda e: e["unmapped"]["ngari"].update(entries="3"),
        lambda e: e["unmapped"]["ngari"].update(hash="short"),
        lambda e: e["unmapped"].update(ngari=None),
        lambda e: e["metadata"].update(uid="a" * 64),
    ):
        bad = edit(beat, change)
        code, out, _ = check(put(tmp_path, frames(clean + [bad])))
        assert code == 1 and finding_words(out)[0] in ("claim", "syntax"), out
    wrong = beat.replace(b" audit_export_heartbeat ", b" something_else ")
    code, out, _ = check(put(tmp_path, frames(clean + [wrong]), "w"))
    assert code == 1 and finding_words(out) == ["syntax"]


def _with_checkpoint(tmp_path, name, shown) -> list[dict]:
    """Three entries and an audit_checkpoint entry with `shown` as its
    details; `shown` may name "tail" as a number of the three."""
    log = tmp_path / name / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(3):
        append_audit(log, "store_encrypted", "operator", f"r{n}", {}, KEY)
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    shown = (
        {**shown, "tail": found[shown["tail"]]["hash"]}
        if isinstance(shown["tail"], int)
        else shown
    )
    append_audit(log, "audit_checkpoint", "system", "checkpoint-x.json", shown, KEY)
    return [json.loads(x) for x in log.read_bytes().splitlines()]


def test_a_checkpoint_the_log_made_that_the_entries_contradict_is_a_claim(tmp_path):
    bad = _with_checkpoint(
        tmp_path, "a", {"entries": 3, "tail": "9" * 64, "node": "8" * 64}
    )
    code, out, _ = check(put(tmp_path, frames(messages(bad))))
    assert code == 1 and finding_words(out) == ["claim"]
    good = _with_checkpoint(tmp_path, "b", {"entries": 3, "tail": 2, "node": "8" * 64})
    code, out, _ = check(put(tmp_path, frames(messages(good)), "ok"))
    assert code == 0, out
    ahead = _with_checkpoint(
        tmp_path, "c", {"entries": 9, "tail": "9" * 64, "node": "8" * 64}
    )
    code, out, _ = check(put(tmp_path, frames(messages(ahead)), "ahead"))
    assert code == 1 and finding_words(out) == ["truncated"]


def test_a_logged_checkpoint_with_no_count_is_a_claim_finding(tmp_path):
    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()
    append_audit(log, "audit_checkpoint", "system", "c.json", {"entries": "x"}, KEY)
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    code, out, _ = check(put(tmp_path, frames(messages(found))))
    assert code == 1 and finding_words(out) == ["claim"]


def test_a_truncated_tail_with_nothing_to_compare_it_to_is_not_found(tmp_path, clean):
    code, out, _ = check(put(tmp_path, frames(clean[:5])))
    assert code == 0
    assert "anchor: none asked for; links only" in out
    assert "numbers 1 to 5" in out


def test_a_legacy_entry_with_no_link_is_unchained(tmp_path, entries):
    legacy = {
        k: v for k, v in entries[2].items() if k not in ("prev_hash", "mac", "key")
    }
    legacy["hash"] = SovereignDataPlane._entry_hash(legacy)
    msgs = messages(entries)
    msgs[2] = export.message(legacy, 3, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1
    assert "unchained" in finding_words(out) and "finding unchained: entry 3" in out


def test_an_event_with_no_raw_data_is_unchecked_and_still_linked(tmp_path, entries):
    log = tmp_path / "big" / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(3):
        append_audit(
            log,
            "agent_registered",
            "operator",
            "a",
            {f"k{n}{i}": "v" * 200 for i in range(60)},
            KEY,
        )
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    msgs = messages(found)
    assert all(b"raw_data" not in m for m in msgs)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and finding_words(out) == ["unchecked"] * 3
    del msgs[1]
    code, out, _ = check(put(tmp_path, frames(msgs), "cut"))
    assert "gap" in finding_words(out) and "link" not in finding_words(out)


def test_an_event_with_its_raw_data_taken_out_is_unchecked(tmp_path, clean):
    clean[2] = edit(clean[2], lambda e: e.pop("raw_data"))
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and "unchecked" in finding_words(out)


def test_an_empty_export_is_a_finding(tmp_path):
    code, out, _ = check(put(tmp_path, b""))
    assert code == 1 and finding_words(out) == ["empty"]


def test_a_file_of_heartbeats_only_is_empty(tmp_path):
    beat = export.heartbeat(export.Cursor(), HOST)
    code, out, _ = check(put(tmp_path, frames([beat])))
    assert code == 1 and finding_words(out) == ["empty"]


# -- signed checkpoints --------------------------------------------------------------


def test_a_signed_checkpoint_that_matches_anchors_the_tail(
    tmp_path, entries, clean, node
):
    made = node.checkpoint(entries, 6)
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", made)],
    )
    assert code == 3, out
    assert "anchor: 1 signed checkpoint(s) match, the latest at entry 6" in out
    assert "not anchored: entries 7 to 8" in out


def test_a_checkpoint_of_the_last_entry_leaves_nothing_unanchored(
    tmp_path, entries, clean, node
):
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries))],
    )
    assert code == 0 and "not anchored" not in out


def test_the_node_key_file_may_hold_the_node_line_node_key_prints(
    tmp_path, entries, clean, node
):
    pem = node.pem.decode() + f"node {checkpoint.node_id(node.pem)}\n"
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", pem),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries))],
    )
    assert code == 0, out


def test_a_checkpoint_past_the_end_of_the_export_is_a_truncated_tail(
    tmp_path, entries, clean, node
):
    code, out, _ = check(
        put(tmp_path, frames(clean[:5])),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries, 8))],
    )
    assert code == 1 and finding_words(out) == ["truncated"]
    assert "finding truncated: entry 8" in out
    assert "anchor: none" in out


def test_a_checkpoint_for_another_log_is_a_tail_mismatch(
    tmp_path, entries, clean, node
):
    other = make_log(tmp_path, 8, "other")
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(other, 6))],
    )
    assert code == 1 and finding_words(out) == ["tail_mismatch"]
    assert "finding tail_mismatch: entry 6" in out


def test_a_checkpoint_of_an_empty_log_names_the_start_of_the_log(
    tmp_path, entries, clean, node
):
    keyed = {"node_key": save(tmp_path, "node.pem", node.pem.decode())}
    path = put(tmp_path, frames(clean))
    code, out, _ = check(
        path,
        checkpoints=[save(tmp_path, "c0.json", node.checkpoint(entries, 0))],
        **keyed,
    )
    assert code == 3 and "anchor: none; the tail is not tied to the node" in out
    wrong = checkpoint.make({"entries": 0, "tail": "1" * 64}, node.pem, node.sign)
    code, out, _ = check(path, checkpoints=[save(tmp_path, "c1.json", wrong)], **keyed)
    assert code == 1 and finding_words(out) == ["tail_mismatch"]


def test_a_checkpoint_for_an_entry_the_export_lacks_is_not_covered(
    tmp_path, entries, clean, node
):
    del clean[3]
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries, 4))],
    )
    assert code == 1 and "not_covered" in finding_words(out)
    assert "finding not_covered: entry 4" in out


def test_a_checkpoint_before_the_start_of_a_partial_export_is_not_covered(
    tmp_path, entries, node
):
    code, out, _ = check(
        put(tmp_path, frames(messages(entries[4:], first=5))),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries, 2))],
        partial=True,
    )
    assert code == 1 and finding_words(out) == ["not_covered"]


def test_a_checkpoint_whose_signature_was_changed_is_a_bad_signature(
    tmp_path, entries, clean, node
):
    made = node.checkpoint(entries, 6)
    other = node.checkpoint(entries, 6)
    assert made["signature"] != other["signature"]  # ECDSA signs afresh each time
    signature = made["signature"]
    made["signature"] = signature[:-2] + ("00" if signature[-2:] != "00" else "01")
    keyed = {"node_key": save(tmp_path, "node.pem", node.pem.decode())}
    path = put(tmp_path, frames(clean))
    code, out, _ = check(path, checkpoints=[save(tmp_path, "c.json", made)], **keyed)
    assert code == 1 and finding_words(out) == ["bad_signature"]
    assert "anchor: none" in out


def test_a_checkpoint_edited_after_it_was_signed_is_a_bad_signature(
    tmp_path, entries, clean, node
):
    made = node.checkpoint(entries, 6)
    made["tail"] = entries[2]["hash"]
    made["entries"] = 3  # a checkpoint of an earlier entry, with this signature
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", made)],
    )
    assert code == 1 and finding_words(out) == ["bad_signature"]


def test_a_checkpoint_another_node_made_is_the_wrong_node(
    tmp_path, entries, clean, node
):
    stranger = NodeKey()
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", stranger.checkpoint(entries))],
    )
    assert code == 1 and finding_words(out) == ["wrong_node"]
    assert "anchor: none" in out


def test_a_checkpoint_that_names_the_node_but_is_signed_by_another_key_is_bad(
    tmp_path, entries, clean, node
):
    stranger = NodeKey()
    forged_checkpoint = checkpoint.make(
        {"entries": 8, "tail": entries[-1]["hash"]}, stranger.pem, stranger.sign
    )
    forged_checkpoint.pop("signature")
    forged_checkpoint["node"] = checkpoint.node_id(node.pem)
    forged_checkpoint["signature"] = stranger.sign(
        checkpoint._digest(
            {k: v for k, v in forged_checkpoint.items() if k != "signature"}
        )
    ).hex()
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", forged_checkpoint)],
    )
    assert code == 1 and finding_words(out) == ["bad_signature"]


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", '{"a": 1}', json.dumps({"entries": 1}), "", "\u0000"],
)
def test_a_file_that_is_not_a_checkpoint_is_a_bad_checkpoint(
    tmp_path, clean, node, content
):
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", content)],
    )
    assert code == 1 and finding_words(out) == ["bad_checkpoint"]


def test_a_checkpoint_file_that_cannot_be_read_safely_is_a_bad_checkpoint(
    tmp_path, entries, clean, node
):
    good = node.checkpoint(entries)
    target = save(tmp_path, "real.json", good)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    big = save(tmp_path, "big.json", " " * 5000 + json.dumps(good))
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    keyed = {"node_key": save(tmp_path, "node.pem", node.pem.decode())}
    path = put(tmp_path, frames(clean))
    for bad in (str(link), big, str(fifo), str(tmp_path / "missing.json")):
        signal.alarm(10)
        try:
            code, out, _ = check(path, checkpoints=[bad], **keyed)
        finally:
            signal.alarm(0)
        assert code == 1 and finding_words(out) == ["bad_checkpoint"], bad


def test_a_folder_of_checkpoints_is_read(tmp_path, entries, clean, node):
    folder = tmp_path / "checkpoints"
    folder.mkdir()
    for count in (2, 5, 8):
        made = node.checkpoint(entries, count)
        (folder / checkpoint.file_name(made)).write_text(json.dumps(made))
    (folder / "notes.txt").write_text("not a checkpoint")
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoint_dir=str(folder),
    )
    assert code == 0, out
    assert "anchor: 3 signed checkpoint(s) match, the latest at entry 8" in out


def test_a_folder_holding_a_forged_checkpoint_is_a_finding(
    tmp_path, entries, clean, node
):
    folder = tmp_path / "checkpoints"
    folder.mkdir()
    made = node.checkpoint(entries, 5)
    (folder / "checkpoint-000000000005-a.json").write_text(json.dumps(made))
    made["entries"] = 6
    (folder / "checkpoint-000000000006-a.json").write_text(json.dumps(made))
    os.symlink(folder / "checkpoint-000000000005-a.json", folder / "checkpoint-9.json")
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoint_dir=str(folder),
    )
    assert code == 1
    assert sorted(finding_words(out)) == ["bad_checkpoint", "bad_signature"]
    assert "anchor: 1 signed checkpoint(s) match" in out


def test_a_folder_that_is_a_link_or_not_there_cannot_be_checked(
    tmp_path, entries, clean, node
):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "linked").symlink_to(real)
    keyed = {"node_key": save(tmp_path, "node.pem", node.pem.decode())}
    path = put(tmp_path, frames(clean))
    for folder in (tmp_path / "linked", tmp_path / "none", path):
        code, _, err = check(path, checkpoint_dir=str(folder), **keyed)
        assert (code, err) == (
            2,
            "audit verify-export: cannot check: file not readable\n",
        )


def test_too_many_checkpoint_files_cannot_be_checked(
    tmp_path, entries, clean, node, monkeypatch
):
    monkeypatch.setattr(export_check, "CHECKPOINT_LIMIT", 3)
    folder = tmp_path / "checkpoints"
    folder.mkdir()
    for n in range(4):
        (folder / f"checkpoint-{n}.json").write_text("{}")
    code, _, err = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoint_dir=str(folder),
    )
    assert (code, err) == (2, "audit verify-export: cannot check: over a limit\n")


def test_a_required_checkpoint_that_is_missing_or_unmatched_is_a_finding(
    tmp_path, entries, clean, node
):
    keyed = {"node_key": save(tmp_path, "node.pem", node.pem.decode())}
    path = put(tmp_path, frames(clean))
    good = save(tmp_path, "c.json", node.checkpoint(entries, 8))
    assert check(path, checkpoints=[good], require_checkpoint=True, **keyed)[0] == 0
    stranger = save(tmp_path, "s.json", NodeKey().checkpoint(entries, 4))
    code, out, _ = check(path, checkpoints=[stranger], require_checkpoint=True, **keyed)
    assert code == 1 and finding_words(out) == ["wrong_node", "no_checkpoint"]


def test_checkpoints_and_the_key_go_together(tmp_path, entries, clean, node):
    path = put(tmp_path, frames(clean))
    pem = save(tmp_path, "node.pem", node.pem.decode())
    made = save(tmp_path, "c.json", node.checkpoint(entries))
    refused = "audit verify-export: cannot check: options not usable\n"
    assert check(path, checkpoints=[made])[::2] == (2, refused)
    assert check(path, checkpoint_dir=str(tmp_path))[::2] == (2, refused)
    assert check(path, node_key=pem)[::2] == (2, refused)
    assert run(path, require_checkpoint=True)[::2] == (2, refused)
    assert run(path, require_checkpoint=True, no_anchor=True)[::2] == (2, refused)
    assert check(path, node_key=pem, require_checkpoint=True)[::2] == (2, refused)


@pytest.mark.parametrize(
    "content",
    ["", "not a key", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"],
)
def test_a_node_key_that_is_not_a_p256_public_key_cannot_be_used(
    tmp_path, entries, clean, node, content
):
    code, _, err = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", content),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries))],
    )
    assert (code, err) == (
        2,
        "audit verify-export: cannot check: node key not usable\n",
    )


def test_an_rsa_node_key_and_a_missing_key_file_cannot_be_used(
    tmp_path, entries, clean, node
):
    from cryptography.hazmat.primitives.asymmetric import rsa

    rsa_pem = (
        rsa.generate_private_key(65537, 2048)
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    made = save(tmp_path, "c.json", node.checkpoint(entries))
    for key in (
        save(tmp_path, "rsa.pem", rsa_pem.decode()),
        str(tmp_path / "none.pem"),
    ):
        code, _, err = check(
            put(tmp_path, frames(clean)), node_key=key, checkpoints=[made]
        )
        assert (code, err) == (
            2,
            "audit verify-export: cannot check: node key not usable\n",
        )


def test_a_node_key_file_over_its_size_limit_cannot_be_used(
    tmp_path, entries, clean, node, monkeypatch
):
    monkeypatch.setattr(export_check, "KEY_LIMIT", 100)
    code, _, err = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries))],
    )
    assert (code, err) == (
        2,
        "audit verify-export: cannot check: node key not usable\n",
    )


def test_the_checkpoint_the_tpm_signs_verifies_against_the_exporters_output(
    tpm_node, sockdir, tmp_path
):
    _plane, store, pem, saved, made = tpm_node
    data = exported(store, sockdir, tmp_path)
    tampered = data.replace(b"record1", b"recordX")
    assert tampered != data  # a name in a stored entry changed, count kept
    code, out, _ = check(put(tmp_path, tampered), node_key=pem, checkpoints=[saved])
    assert code == 1 and "edited" in finding_words(out)
    # The keystore's record, the key provider's, the command entries marker,
    # and the three records.
    assert made["entries"] == 6


# -- hostile input -------------------------------------------------------------------


def test_the_report_holds_no_value_from_the_file_whatever_the_file_holds(
    tmp_path, entries, clean
):
    hostile = b"\x1b[2J\x1b]0;owned\x07 \xff\xfe \xe2\x80\xae"
    cases = [
        frames(clean) + hostile,
        lines(clean[:3]) + hostile + b"\n" + lines(clean[3:]),
        b"<13>1 " + hostile + b"\n",
        bare(clean[:2]) + hostile + b"\n",
        hostile,
        b"7 " + hostile + b"\n",
    ]
    for number, data in enumerate(cases):
        code, out, err = check(put(tmp_path, data, f"h{number}"))
        assert code in (0, 1), number
        for text in (out, err):
            assert re.fullmatch(r"[\n -~]*", text), (number, text)


def test_control_characters_in_a_field_never_reach_the_report(tmp_path, entries, clean):
    clean[2] = edit(clean[2], lambda e: e["actor"]["user"].update(uid="\x1b[31mred\n"))
    clean[3] = edit_raw(clean[3], lambda e: e.update(resource="\x1b]0;x\x07"))
    code, out, err = check(put(tmp_path, frames(clean)))
    assert code == 1 and re.fullmatch(r"[\n -~]*", out + err)
    assert "red" not in out and "\x1b" not in out


def test_a_line_of_ten_megabytes_is_refused_in_bounded_memory(tmp_path, clean):
    path = tmp_path / "long"
    with open(path, "wb") as f:
        f.write(lines(clean[:2]))
        f.write(b"<13>1 " + b"A" * (10 * 1024 * 1024) + b"\n")
        f.write(lines(clean[2:]))
    tracemalloc.start()
    try:
        code, out, _ = check(path)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert code == 1 and finding_words(out) == ["oversize"]
    assert peak < 4 * 1024 * 1024
    assert "entries: 8 held" in out


def test_a_long_line_with_no_end_is_refused_in_bounded_memory(tmp_path, clean):
    path = tmp_path / "endless"
    path.write_bytes(lines(clean[:2]) + b"{" * (10 * 1024 * 1024))
    tracemalloc.start()
    try:
        code, out, _ = check(path)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert code == 1 and "oversize" in finding_words(out)
    assert peak < 4 * 1024 * 1024


def test_an_octet_count_over_the_message_limit_skips_that_frame_only(tmp_path, clean):
    size = export.MESSAGE_LIMIT + 1
    big = f"{size} ".encode() + b"x" * size
    data = frames(clean[:3]) + big + frames(clean[3:])
    code, out, _ = check(put(tmp_path, data))
    assert code == 1 and finding_words(out) == ["oversize"]
    assert "entries: 8 held" in out


def test_an_octet_count_that_is_not_a_count_ends_the_file(tmp_path, clean):
    for bad in (b"0 abc", b"01 a", b"99999 x", b"12x", b"-5 x", b"1" * 40):
        data = frames(clean[:3]) + bad + frames(clean[3:])
        code, out, _ = check(put(tmp_path, data))
        assert code == 1 and "framing" in finding_words(out), bad
        assert "entries: 3 held" in out


def test_a_frame_cut_short_is_framing_and_the_entries_before_it_still_count(
    tmp_path, clean
):
    data = frames(clean)[:-30]
    code, out, _ = check(put(tmp_path, data))
    assert code == 1 and finding_words(out) == ["framing"]
    assert "entries: 7 held" in out


def test_a_file_that_starts_with_no_known_format_is_framing(tmp_path):
    for data in (b"\x00\x01\x02binary", b"hello", b"\xef\xbb\xbf{}", b" 5 abc", b"\n"):
        code, out, _ = check(put(tmp_path, data))
        assert code == 1 and "framing" in finding_words(out), data


def test_a_million_tiny_lines_are_found_in_bounded_time(tmp_path):
    path = tmp_path / "tiny"
    path.write_bytes(b"{}\n" * 1_000_000)
    started = time.monotonic()
    code, out, _ = check(path)
    assert code == 1 and "records: 1000000" in out and "syntax 1000000" in out
    assert time.monotonic() - started < 60
    assert len([x for x in out.splitlines() if x.startswith("finding ")]) < 60
    assert "finding lines not shown:" in out


def test_findings_on_many_lines_are_counted_in_bounded_memory(tmp_path):
    path = tmp_path / "tiny"
    path.write_bytes(b"{}\n" * 100_000)
    tracemalloc.start()
    try:
        code, _, _ = check(path)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert code == 1 and peak < 4 * 1024 * 1024


def test_blank_lines_and_a_million_of_them_are_syntax(tmp_path):
    path = tmp_path / "blank"
    path.write_bytes(b"{\n" + b"\n" * 100_000)
    code, out, _ = check(path)
    assert code == 1 and "records: 100001" in out
    assert "syntax 100001" in out


def test_a_million_frames_of_one_byte_are_found_in_bounded_time(tmp_path):
    path = tmp_path / "frames"
    path.write_bytes(b"1 x" * 400_000)
    started = time.monotonic()
    code, out, _ = check(path)
    assert code == 1 and "records: 400000" in out and "syntax 400000" in out
    assert time.monotonic() - started < 120


def test_too_many_records_cannot_be_checked(tmp_path, clean, monkeypatch):
    monkeypatch.setattr(export_check, "RECORD_LIMIT", 5)
    for data in (frames(clean), lines(clean), bare(clean)):
        code, out, err = check(put(tmp_path, data))
        assert (code, out) == (2, "")
        assert err == "audit verify-export: cannot check: over a limit\n"
    code, _, _ = check(put(tmp_path, lines(clean[:5]), "five"))
    assert code == 0


def test_a_file_over_the_size_limit_cannot_be_checked(tmp_path, clean, monkeypatch):
    data = frames(clean)
    monkeypatch.setattr(export_check, "FILE_LIMIT", len(data) - 1)
    code, _, err = check(put(tmp_path, data))
    assert (code, err) == (
        2,
        "audit verify-export: cannot check: file over the size limit\n",
    )
    monkeypatch.setattr(export_check, "FILE_LIMIT", len(data))
    assert check(put(tmp_path, data, "exact"))[0] == 0
    monkeypatch.setattr(export_check, "FILE_LIMIT", len(lines(clean)) - 1)
    code, _, err = check(put(tmp_path, lines(clean), "lines"))
    assert code == 2


def test_an_entry_number_far_from_the_first_cannot_be_checked(
    tmp_path, entries, monkeypatch
):
    monkeypatch.setattr(export_check, "ENTRY_LIMIT", 10)
    far = export.message(entries[1], 10**12, HOST)
    code, _, err = check(put(tmp_path, frames(messages(entries[:1]) + [far])))
    assert (code, err) == (2, "audit verify-export: cannot check: over a limit\n")
    near = export.message(entries[1], 10, HOST)
    code, out, _ = check(put(tmp_path, frames(messages(entries[:1]) + [near]), "near"))
    assert code == 1 and "finding gap: entries 2 to 9" in out
    over = export.message(entries[1], 11, HOST)
    code, _, _ = check(put(tmp_path, frames(messages(entries[:1]) + [over]), "over"))
    assert code == 2


def test_a_huge_entry_number_in_memory_is_bounded(tmp_path, entries):
    far = export.message(entries[1], 2**62, HOST)
    tracemalloc.start()
    try:
        code, _, err = check(put(tmp_path, frames(messages(entries[:1]) + [far])))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (code, "over a limit" in err) == (2, True)
    assert peak < 8 * 1024 * 1024


def test_a_sequence_that_is_not_a_whole_number_in_range_is_syntax(tmp_path, clean):
    for value in (0, -1, 2**63, 1.5, "3", True, None):
        bad = edit(clean[2], lambda e, v=value: e["metadata"].update(sequence=v))
        code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
        assert code == 1 and "syntax" in finding_words(out), value


def test_each_wrong_shape_of_an_event_is_syntax_and_never_a_crash(tmp_path, clean):
    changes = [
        lambda e: e.pop("metadata"),
        lambda e: e.update(metadata=[]),
        lambda e: e["metadata"].pop("uid"),
        lambda e: e["metadata"].update(uid="XYZ"),
        lambda e: e["metadata"].update(uid="A" * 64),
        lambda e: e["metadata"].update(log_name="other"),
        lambda e: e.pop("unmapped"),
        lambda e: e.update(unmapped=[1]),
        lambda e: e["unmapped"].update(ngari="x"),
        lambda e: e.update(raw_data="{not json"),
        lambda e: e.update(raw_data="[1]"),
        lambda e: e.update(raw_data='{"hash": 5}'),
        lambda e: e.update(raw_data='{"a": 1, "a": 2}'),
        lambda e: e.update(raw_data='{"hash": NaN}'),
        lambda e: e.update(raw_data="[" * 5000),
        lambda e: e.update(raw_data="\u00e9"),
        lambda e: e.update(src_endpoint={"hostname": 5}),
        lambda e: e.update(src_endpoint=None),
    ]
    for number, change in enumerate(changes):
        bad = edit(clean[2], change)
        code, out, err = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
        assert code == 1 and err == "", number
        assert finding_words(out), number


def test_a_message_that_is_not_what_the_exporter_writes_is_syntax(tmp_path, clean):
    good = clean[2]
    assert good.startswith(b"<")
    cases = [
        good.replace(b"ns-bos-kernel", b"other-app", 1),
        good.replace(BOM, b"", 1),
        good.replace(b">1 ", b">2 ", 1),
        good[1:],
        good + b"x",
        good.replace(b"store_encrypted - ", b"store_encrypted [x] ", 1),
        good.split(BOM)[0] + BOM + b"{",
        good.split(BOM)[0] + BOM + b"[]",
        good.split(BOM)[0] + BOM + b'{"metadata": 5}',
        b"<13>1 2026-11-25T14:48:54.344690+00:00 "
        + b"h" * 300
        + b" ns-bos-kernel - m - "
        + BOM
        + b"{}",
    ]
    for number, bad in enumerate(cases):
        code, out, err = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
        assert code == 1 and err == "", number
        assert "syntax" in finding_words(out) or "framing" in finding_words(out), number


def test_a_bare_event_file_checks_the_events_not_a_header(tmp_path, clean):
    clean[3] = edit_raw(clean[3], lambda e: e.update(resource="elsewhere"))
    code, out, _ = check(put(tmp_path, bare(clean)))
    assert code == 1 and finding_words(out) == ["edited"]
    code, out, _ = check(put(tmp_path, bare(clean) + b"<13>1 not an event\n", "mixed"))
    assert code == 1 and "syntax" in finding_words(out)


def test_a_last_line_with_no_newline_is_read(tmp_path, clean):
    assert check(put(tmp_path, lines(clean)[:-1]))[0] == 0
    assert "records: 8" in check(put(tmp_path, lines(clean)[:-1], "b"))[1]
    code, out, _ = check(put(tmp_path, lines(clean)[:-40], "c"))
    assert code == 1 and "syntax" in finding_words(out)


def test_a_file_that_is_a_link_a_pipe_a_folder_or_missing_cannot_be_checked(
    tmp_path, clean
):
    real = put(tmp_path, frames(clean))
    link = tmp_path / "link"
    link.symlink_to(real)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    gone = tmp_path / "gone"
    expected = "audit verify-export: cannot check: file not readable\n"
    for path in (link, fifo, tmp_path, gone, "/dev/null", ""):
        signal.alarm(10)
        try:
            code, out, err = check(path)
        finally:
            signal.alarm(0)
        assert (code, out, err) == (2, "", expected), path
    assert check(real)[0] == 0


def test_a_path_with_a_nul_byte_cannot_be_checked(tmp_path):
    err = io.StringIO()
    assert export_check.run("a\x00b", io.StringIO(), err) == 2
    assert "file not readable" in err.getvalue()


def test_an_unexpected_error_is_a_refusal_and_never_a_pass(
    tmp_path, clean, monkeypatch
):
    def boom(*_):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(export_check, "to_ocsf", boom)
    code, out, err = check(put(tmp_path, frames(clean)))
    assert (code, out) == (2, "")
    assert err == "audit verify-export: cannot check: internal error\n"


def test_a_file_that_grows_past_the_limit_while_it_is_read_is_refused(
    tmp_path, clean, monkeypatch
):
    data = frames(clean)
    path = put(tmp_path, data)
    monkeypatch.setattr(export_check, "CHUNK", 64)
    monkeypatch.setattr(export_check, "FILE_LIMIT", len(data) - 1)
    code, _, err = check(path)
    assert (code, "size limit" in err) == (2, True)


def test_chunks_of_any_size_give_the_same_report(tmp_path, clean, monkeypatch):
    for name, data in (("f", frames(clean)), ("l", lines(clean)), ("b", bare(clean))):
        path = put(tmp_path, data, name)
        want = check(path)
        for chunk in (1, 7, 64, 4096):
            monkeypatch.setattr(export_check, "CHUNK", chunk)
            assert check(path) == want, (name, chunk)


def test_the_size_of_a_frame_is_counted_from_the_first_byte_of_the_message(
    tmp_path, clean
):
    one = export.frame(clean[0])
    assert one.startswith(str(len(clean[0])).encode() + b" ")
    code, out, _ = check(put(tmp_path, one))
    assert code == 0 and "entries: 1 held, numbers 1 to 1" in out


def test_an_export_with_a_thousand_entries_verifies_quickly(tmp_path):
    log = tmp_path / "many" / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(1000):
        append_audit(log, "store_encrypted", "operator", f"r{n}", {"n": n}, KEY)
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    started = time.monotonic()
    code, out, _ = check(put(tmp_path, frames(messages(found))))
    assert code == 0 and "entries: 1000 held" in out
    assert time.monotonic() - started < 30


# -- the command ---------------------------------------------------------------------


def test_the_command_prints_the_report_and_returns_its_status(tmp_path, clean, capsys):
    env = {"NGARI_DATA_DIR": str(tmp_path / "nothing")}
    links = ["--no-anchor"]
    path = put(tmp_path, frames(clean))
    assert audit_cli.cli(["verify-export", path, *links], env) == 0
    assert "audit verify-export: verified, links only" in capsys.readouterr().out
    del clean[2]
    assert (
        audit_cli.cli(["verify-export", put(tmp_path, frames(clean), "x"), *links], env)
        == 1
    )
    assert "finding gap" in capsys.readouterr().out
    assert audit_cli.cli(["verify-export", str(tmp_path / "gone")], env) == 2
    assert "cannot check: file not readable" in capsys.readouterr().err
    assert not (tmp_path / "nothing").exists()


def test_the_command_needs_a_file_and_takes_its_options(tmp_path, clean, capsys):
    with pytest.raises(SystemExit) as stopped:
        audit_cli.cli(["verify-export"], {})
    assert stopped.value.code == 2
    capsys.readouterr()
    help_text = _help("verify-export")
    for option in ("--node-key", "--checkpoint", "--checkpoint-dir", "--partial",
                   "--require-checkpoint", "--no-anchor", "--hostname"):  # fmt: skip
        assert option in help_text


def _help(command):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), pytest.raises(SystemExit):
        audit_cli.cli([command, "--help"], {})
    return out.getvalue()


def test_the_command_runs_through_the_main_entry_point(tmp_path, clean, capsys):
    from core.kernel import main

    path = put(tmp_path, frames(clean))
    with pytest.raises(SystemExit) as stopped:
        main(["audit", "verify-export", path, "--no-anchor"])
    assert stopped.value.code == 0
    assert "verified, links only" in capsys.readouterr().out


def test_the_command_is_listed_in_the_usage_text_and_is_not_gated():
    from core.kernel import USAGE
    from core.kernel.data_plane.roles import COMMAND_ROLES

    audit = next(x for x in USAGE.splitlines() if x.startswith("  audit "))
    assert "check an exported copy" in audit
    assert "audit verify-export" not in COMMAND_ROLES


def test_the_command_refuses_when_fips_is_required_and_the_libraries_are_not(
    tmp_path, clean, capsys, monkeypatch
):
    from core.kernel.data_plane import fips

    def refuse(_environ):
        raise audit_cli.KeyProviderError("NGARI_FIPS is set and not FIPS-only")

    monkeypatch.setattr(fips, "require", refuse)
    assert audit_cli.cli(["verify-export", put(tmp_path, frames(clean))], {}) == 2
    err = capsys.readouterr().err
    assert (
        err
        == "audit verify-export: cannot check: NGARI_FIPS is set and not FIPS-only\n"
    )


def test_a_pipe_given_to_the_command_does_not_hang_it(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    signal.alarm(10)
    try:
        assert audit_cli.cli(["verify-export", str(fifo)], {}) == 2
    finally:
        signal.alarm(0)
    assert stat.S_ISFIFO(os.stat(fifo).st_mode)


# -- limits at their edges, and exact reports ----------------------------------------


def test_the_record_limit_allows_that_many_and_refuses_one_more(
    tmp_path, clean, monkeypatch
):
    monkeypatch.setattr(export_check, "RECORD_LIMIT", 6)
    assert check(put(tmp_path, lines(clean[:6]), "six"))[0] == 0
    assert check(put(tmp_path, lines(clean[:7]), "seven"))[0] == 2
    assert check(put(tmp_path, frames(clean[:7]), "frames"))[0] == 2


def test_the_claim_limit_holds_that_many_claims_and_reports_the_next(
    tmp_path, entries, clean, monkeypatch
):
    monkeypatch.setattr(export_check, "CLAIM_LIMIT", 2)
    beats = [
        export.heartbeat(export.Cursor(n, entries[n - 1]["hash"], 1), HOST)
        for n in (1, 2, 3)
    ]
    code, out, _ = check(put(tmp_path, frames(clean + beats[:2]), "two"))
    assert code == 0, out
    code, out, _ = check(put(tmp_path, frames(clean + beats), "three"))
    assert code == 1 and finding_words(out) == ["claim"]
    again = check(put(tmp_path, frames(clean + beats[:2] + beats[:1]), "same"))
    assert again[0] == 0  # a claim seen again is not a new one


def test_the_checkpoint_folder_limit_allows_that_many_files(
    tmp_path, entries, clean, node, monkeypatch
):
    monkeypatch.setattr(export_check, "CHECKPOINT_LIMIT", 3)
    folder = tmp_path / "checkpoints"
    folder.mkdir()
    for count in (2, 4, 8):
        made = node.checkpoint(entries, count)
        (folder / checkpoint.file_name(made)).write_text(json.dumps(made))
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoint_dir=str(folder),
    )
    assert code == 0 and "3 signed checkpoint(s) match" in out
    assert out.splitlines()[0] == "audit verify-export: verified"


def test_at_most_fifty_findings_are_listed_and_the_rest_counted(tmp_path):
    path = tmp_path / "many"
    path.write_bytes(b"{}\n" * 60)
    code, out, _ = check(path)
    listed = [x for x in out.splitlines() if x.startswith("finding syntax")]
    assert code == 1 and len(listed) == export_check.DETAIL_LIMIT == 50
    assert "finding lines not shown: 11" in out
    assert "findings: syntax 60, empty 1" in out
    path.write_bytes(b"{}\n" * 49)
    assert "not shown" not in check(path)[1]


def test_a_node_key_file_of_exactly_the_size_limit_is_read(
    tmp_path, entries, clean, node, monkeypatch
):
    monkeypatch.setattr(export_check, "KEY_LIMIT", len(node.pem))
    made = save(tmp_path, "c.json", node.checkpoint(entries))
    code, _, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[made],
    )
    assert code == 0
    monkeypatch.setattr(export_check, "KEY_LIMIT", len(node.pem) - 1)
    code, _, _ = check(
        put(tmp_path, frames(clean), "again"),
        node_key=str(tmp_path / "node.pem"),
        checkpoints=[made],
    )
    assert code == 2


def test_a_line_is_oversize_from_one_byte_over_the_message_limit(tmp_path):
    limit = export.MESSAGE_LIMIT
    for size, word in ((limit, "syntax"), (limit + 1, "oversize")):
        code, out, _ = check(put(tmp_path, b"{" + b"x" * (size - 1) + b"\n", str(size)))
        assert code == 1 and finding_words(out)[0] == word, size
        assert ("oversize" in finding_words(out)) == (word == "oversize"), size
    for size, word in ((limit, "syntax"), (limit + 1, "oversize")):
        data = f"{size} ".encode() + b"{" + b"x" * (size - 1)
        code, out, _ = check(put(tmp_path, data, f"f{size}"))
        assert code == 1 and finding_words(out)[0] == word, size
        assert ("oversize" in finding_words(out)) == (word == "oversize"), size


def test_an_endless_line_is_one_oversize_finding_and_nothing_after_it(
    tmp_path, clean, monkeypatch
):
    monkeypatch.setattr(export_check, "CHUNK", 1000)
    path = tmp_path / "endless"
    path.write_bytes(lines(clean[:2]) + b"{" * (3 * export.MESSAGE_LIMIT + 5))
    code, out, _ = check(path)
    assert code == 1 and finding_words(out) == ["oversize"]
    assert "records: 3" in out


def test_an_event_with_the_wrong_log_name_is_syntax(tmp_path, clean):
    clean[2] = edit(clean[2], lambda e: e["metadata"].update(log_name="other"))
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and "syntax" in finding_words(out)
    assert "fields" not in finding_words(out)


def test_an_unchained_entry_with_no_raw_data_is_unchecked_and_unchained(
    tmp_path, entries
):
    legacy = {
        k: v for k, v in entries[2].items() if k not in ("prev_hash", "mac", "key")
    }
    legacy["hash"] = SovereignDataPlane._entry_hash(legacy)
    msgs = messages(entries)
    msgs[2] = edit(export.message(legacy, 3, HOST), lambda e: e.pop("raw_data"))
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1
    assert {"unchained", "unchecked"} <= set(finding_words(out))


def test_an_unchained_entry_is_not_also_a_broken_link(tmp_path, entries):
    legacy = {
        k: v for k, v in entries[2].items() if k not in ("prev_hash", "mac", "key")
    }
    legacy["hash"] = SovereignDataPlane._entry_hash(legacy)
    msgs = messages(entries)
    msgs[2] = export.message(legacy, 3, HOST)
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1
    # the entry after it names the hash the entry had before it lost its link
    assert "finding link: entry 4" in out
    assert "finding link: entry 3" not in out


def test_a_logged_checkpoint_whose_details_are_not_an_object_is_a_claim(
    tmp_path, entries, clean
):
    odd = forged(entries[2], action="audit_checkpoint", details=[1])

    def swap(event):
        event["raw_data"] = json.dumps(odd)

    clean[2] = edit(clean[2], swap)
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and "finding claim: entry 3" in out


def test_an_entry_the_mapper_refuses_is_fields(tmp_path, entries, clean):
    odd = forged(entries[2], surprise=1)

    def swap(event):
        event["raw_data"] = json.dumps(odd)
        event["metadata"]["uid"] = odd["hash"]
        event["unmapped"]["ngari"]["hash"] = odd["hash"]

    clean[2] = edit(clean[2], swap)
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and "fields" in finding_words(out)
    assert "finding fields: entry 3" in out


def test_a_bad_link_in_the_first_entry_is_found_whatever_it_holds(tmp_path, entries):
    for bad in ("not a hash", "", "A" * 64, "0" * 63):
        msgs = messages(entries)
        msgs[0] = export.message(forged(entries[0], prev_hash=bad), 1, HOST)
        code, out, _ = check(put(tmp_path, frames(msgs), "x"))
        assert code == 1 and "finding link: entry 1" in out, bad


def _unchecked(msg, **ngari):
    def change(event):
        event.pop("raw_data")
        event["unmapped"]["ngari"].update(ngari)

    return edit(msg, change)


def test_two_copies_of_an_event_with_no_raw_data_are_compared_by_link_and_chain(
    tmp_path, entries
):
    first = _unchecked(export.message(entries[3], 4, HOST))
    other_link = _unchecked(export.message(entries[3], 4, HOST), prev_hash="a" * 64)

    def unchain(event):
        event.pop("raw_data")
        event["unmapped"]["ngari"].pop("prev_hash")

    unchained = edit(export.message(entries[3], 4, HOST), unchain)
    base = messages(entries[:3])
    for name, copy in (("link", other_link), ("chain", unchained)):
        data = frames(base + [first, copy])
        _, out, _ = check(put(tmp_path, data, name))
        assert "conflict" in finding_words(out), name
    _, out, _ = check(put(tmp_path, frames(base + [first, first]), "same"))
    assert "conflict" not in finding_words(out) and "duplicates: 1" in out


def test_entries_that_arrive_late_are_each_reordered(tmp_path, clean):
    order = [0, 3, 1, 2] + list(range(4, 8))
    code, out, _ = check(put(tmp_path, frames([clean[i] for i in order])))
    assert code == 1 and "findings: reordered 2" in out
    assert "numbers 1 to 8" in out and "entries: 8 held" in out


def test_a_partial_flag_on_an_export_that_starts_at_one_says_nothing_of_it(
    tmp_path, clean
):
    code, out, _ = check(put(tmp_path, frames(clean)), partial=True)
    assert code == 0 and "partial:" not in out


def test_a_claim_for_an_entry_in_a_gap_is_a_claim_and_a_gap(tmp_path, entries, clean):
    beat = export.heartbeat(export.Cursor(4, entries[3]["hash"], 1), HOST)
    del clean[3]
    code, out, _ = check(put(tmp_path, frames(clean + [beat])))
    assert code == 1 and sorted(finding_words(out)) == ["claim", "gap"]
    assert "finding claim: entry 4" in out


def test_checkpoints_are_numbered_in_the_order_of_their_file_names(
    tmp_path, entries, clean, node
):
    folder = tmp_path / "checkpoints"
    folder.mkdir()
    made = node.checkpoint(entries, 4)
    for number in range(30):
        (folder / f"checkpoint-{number:03d}.json").write_text(json.dumps(made))
    bad = dict(made, signature="00" * 40)
    (folder / "checkpoint-017.json").write_text(json.dumps(bad))
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoint_dir=str(folder),
    )
    assert code == 1 and "finding bad_signature: checkpoint 18" in out


def test_the_checkpoint_given_first_does_not_hide_the_latest(
    tmp_path, entries, clean, node
):
    late = save(tmp_path, "late.json", node.checkpoint(entries, 6))
    early = save(tmp_path, "early.json", node.checkpoint(entries, 2))
    code, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[late, early],
    )
    assert code == 3 and "2 signed checkpoint(s) match, the latest at entry 6" in out
    assert "not anchored: entries 7 to 8" in out


def test_a_bad_checkpoint_is_named_by_its_place_among_those_given(
    tmp_path, entries, clean, node
):
    good = save(tmp_path, "good.json", node.checkpoint(entries, 4))
    bad = save(tmp_path, "bad.json", "{}")
    _, out, _ = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[good, bad],
    )
    assert "finding bad_checkpoint: checkpoint 2" in out


def test_findings_are_counted_in_the_order_of_the_vocabulary(tmp_path, clean):
    clean[3] = edit_raw(clean[3], lambda e: e.update(resource="elsewhere"))
    data = lines(clean[:1]) + b"{}\n" + lines(clean[1:])
    code, out, _ = check(put(tmp_path, data))
    assert code == 1
    assert out.splitlines()[-1] == "findings: edited 1, syntax 1"
    assert finding_words(out) == ["syntax", "edited"]  # listed as found


def test_a_read_error_is_a_file_that_cannot_be_read(tmp_path, clean, monkeypatch):
    path = put(tmp_path, frames(clean))

    def fail(*_):
        raise OSError(5, "input/output error")

    monkeypatch.setattr(export_check.os, "read", fail)
    code, _, err = check(path)
    assert (code, err) == (2, "audit verify-export: cannot check: file not readable\n")


def test_a_parser_that_gives_up_on_nesting_is_syntax_not_a_crash(
    tmp_path, clean, monkeypatch
):
    def too_deep(*_args, **_kwargs):
        raise RecursionError

    monkeypatch.setattr(export_check.json, "loads", too_deep)
    code, out, err = check(put(tmp_path, bare(clean)))
    assert (code, err) == (1, "") and set(finding_words(out)) == {"syntax", "empty"}


def test_json_nested_deeply_is_syntax_not_a_crash(tmp_path, clean):
    deep = b'{"a":' * 1300 + b"1" + b"}" * 1300
    assert len(deep) < export.MESSAGE_LIMIT
    code, out, err = check(put(tmp_path, deep + b"\n" + bare(clean)))
    assert code == 1 and err == "" and "syntax" in finding_words(out)


def test_non_standard_json_in_an_event_is_syntax(tmp_path, clean):
    nan = clean[2].replace(b'"severity_id":1', b'"severity_id":NaN', 1)
    twice = clean[2].replace(
        b'"class_uid":6005,', b'"class_uid":6005,"class_uid":6005,', 1
    )
    accent = clean[2].replace(b'"message":"', b'"message":"\xc3\xa9', 1)
    for name, bad in (("nan", nan), ("twice", twice), ("accent", accent)):
        assert bad != clean[2], name
        code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:]), name))
        assert code == 1 and finding_words(out)[0] == "syntax", name
        assert "fields" not in finding_words(out), name


def test_an_entry_with_a_key_twice_is_syntax_even_when_its_hash_holds(tmp_path, clean):
    def twice(event):
        raw = event["raw_data"]
        event["raw_data"] = (
            raw[:-1] + ', "hash": ' + json.dumps(json.loads(raw)["hash"]) + "}"
        )

    clean[2] = edit(clean[2], twice)
    code, out, _ = check(put(tmp_path, frames(clean)))
    assert code == 1 and finding_words(out)[0] == "syntax"
    assert "edited" not in finding_words(out)


# -- heartbeats are rebuilt, and one host name holds ----------------------------------


def beat(entries, count=3, host=HOST, **_):
    cursor = export.Cursor(count, entries[count - 1]["hash"], 1)
    return export.heartbeat(cursor, host)


def test_a_heartbeat_the_exporter_builds_verifies_in_each_layout(
    tmp_path, entries, clean
):
    msgs = clean + [beat(entries)]
    for name, data in (("f", frames(msgs)), ("l", lines(msgs)), ("b", bare(msgs))):
        code, out, _ = check(put(tmp_path, data, name))
        assert code == 0 and "heartbeats: 1" in out, name


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.update(class_uid=3002),
        lambda e: e.update(message="all is well"),
        lambda e: e.update(actor={"user": {"uid": "root"}}),
        lambda e: e.update(severity_id=6),
        lambda e: e.update(extra="x"),
        lambda e: e["metadata"].update(log_name="other"),
        lambda e: e["metadata"].pop("product"),
        lambda e: e["metadata"]["product"].update(name="other"),
        lambda e: e["metadata"]["product"].update(version="<b>x</b>"),
        lambda e: e["metadata"]["product"].update(version={"a": 1}),
        lambda e: e["metadata"]["product"].update(version=""),
        lambda e: e["metadata"]["product"].update(version=None),
        lambda e: e["src_endpoint"].update(hostname=None),
        lambda e: e["metadata"]["product"].update(version="9" * 33),
        lambda e: e.update(time=1.5),
        lambda e: e.update(time=True),
        lambda e: e.update(time=-1),
        lambda e: e["unmapped"]["ngari"].update(extra=1),
        lambda e: e["unmapped"]["ngari"].update(entries=True),
        lambda e: e["unmapped"]["ngari"].update(entries=-1),
        lambda e: e["unmapped"]["ngari"].update(entries=2**63),
        lambda e: e["unmapped"]["ngari"].update(entries=3.0),
        lambda e: e["unmapped"]["ngari"].update(hash="A" * 64),
        lambda e: e["src_endpoint"].update(hostname="bad host"),
        lambda e: e.pop("src_endpoint"),
        lambda e: e.update(log_name="other"),
    ],
)
def test_a_heartbeat_that_is_not_what_the_exporter_builds_is_syntax(
    tmp_path, entries, clean, change
):
    bad = edit(beat(entries), change)
    for name, data in (("f", frames(clean + [bad])), ("b", bare(clean + [bad]))):
        code, out, err = check(put(tmp_path, data, name))
        assert (code, err) == (1, ""), name
        assert "syntax" in finding_words(out), name
        assert "heartbeats: 1" in out


@pytest.mark.parametrize("count", [2**63, True, -1, 1.0, "3"])
def test_a_heartbeat_whose_message_agrees_with_a_count_that_is_no_entry_number_is_syntax(
    tmp_path, entries, clean, count
):
    bad = export.heartbeat(export.Cursor(count, entries[2]["hash"], 1), HOST)
    for name, data in (("f", frames(clean + [bad])), ("b", bare(clean + [bad]))):
        code, out, err = check(put(tmp_path, data, name))
        assert (code, err) == (1, ""), name
        assert finding_words(out) == ["syntax"], (name, out)


def test_a_heartbeat_whose_header_time_is_not_a_time_is_syntax(
    tmp_path, entries, clean
):
    good = beat(entries)
    stamp = good.split(b" ", 2)[1]
    for bad_stamp in (b"A" * 25, b"2026-13-45T99:99:99.000000+00:00", b"9" * 20):
        bad = good.replace(stamp, bad_stamp, 1)
        code, out, err = check(put(tmp_path, frames(clean + [bad])))
        assert (code, err) == (1, "") and finding_words(out) == ["syntax"], bad_stamp


def test_a_heartbeat_with_its_keys_in_another_order_is_syntax(tmp_path, entries, clean):
    head, body = beat(entries).split(BOM, 1)
    event = json.loads(body)
    event = dict(reversed(list(event.items())))
    bad = head + BOM + json.dumps(event, separators=(",", ":")).encode()
    code, out, _ = check(put(tmp_path, frames(clean + [bad])))
    assert code == 1 and "syntax" in finding_words(out)


def test_a_heartbeat_may_differ_in_its_time_and_version_only(tmp_path, entries, clean):
    other = edit(
        beat(entries),
        lambda e: (
            e.update(time=e["time"] + 1),
            e["metadata"]["product"].update(version="9.8.7"),
        ),
    )
    code, out, _ = check(put(tmp_path, frames(clean + [other])))
    assert code == 0, out


def test_a_heartbeat_header_must_match_its_event(tmp_path, entries, clean):
    good = beat(entries)
    time_ms = json.loads(good.split(BOM, 1)[1])["time"]
    stamp = good.split(b" ", 2)[1]

    def moment(ms):
        return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat().encode()

    cases = {
        "pri": good.replace(b"<110>", b"<111>", 1),
        "msgid": good.replace(b" audit_export_heartbeat - ", b" other - ", 1),
        "host": good.replace(b" node-1 ", b" other-1 ", 1),
        "time": good.replace(stamp, moment(time_ms + 5000), 1),
        "stamp": good.replace(stamp, b"not a time not a time", 1),
    }
    for name, bad in cases.items():
        assert bad != good, name
        code, out, _ = check(put(tmp_path, frames(clean + [bad]), name))
        assert code == 1 and "syntax" in finding_words(out), name
    near = good.replace(stamp, moment(time_ms + 1), 1)
    assert check(put(tmp_path, frames(clean + [near]), "near"))[0] == 0
    far = good.replace(stamp, moment(time_ms + 2), 1)
    assert check(put(tmp_path, frames(clean + [far]), "far"))[0] == 1


def test_an_entry_with_the_heartbeats_action_name_is_an_entry(tmp_path):
    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(2):
        append_audit(log, export.HEARTBEAT, "operator", f"r{n}", {}, KEY)
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    code, out, _ = check(put(tmp_path, frames(messages(found))))
    assert code == 0 and "heartbeats: 0" in out and "entries: 2 held" in out


def test_the_data_plane_refuses_the_actions_the_receiver_reads_as_its_own(
    tmp_path, monkeypatch
):
    from core.kernel import data_plane

    assert data_plane.HEARTBEAT_ACTION == export.HEARTBEAT
    assert data_plane.RESERVED_ACTIONS == {export.HEARTBEAT, "audit_checkpoint"}
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path))
    plane = SovereignDataPlane(str(tmp_path / "sovereign"))
    for action in data_plane.RESERVED_ACTIONS:
        with pytest.raises(ValueError, match="written by the data plane only"):
            plane.record(action, "operator", "r", {})


def test_the_node_writes_the_recording_entry_as_the_check_expects(
    soft_tpm, tmp_path, monkeypatch
):
    """The kernel's own entry for a checkpoint, written by the data plane and
    not through record(), is the one the check covers."""
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("NGARI_KEY_PROVIDER", "tpm2")
    monkeypatch.setenv("NGARI_TPM_TCTI", soft_tpm)
    plane = SovereignDataPlane(str(tmp_path / "data" / "sovereign"))
    plane.store_encrypted("r", {"n": 1})
    made = plane.checkpoint()
    entry = [e for e in plane.get_audit_log(1000) if e["action"] == "audit_checkpoint"][
        -1
    ]
    assert (entry["actor"], entry["resource"]) == ("system", checkpoint.file_name(made))
    assert entry["details"] == {
        **{k: made[k] for k in ("entries", "tail", "node")},
        "interval_minutes": plane.checkpoint_minutes,
        "interval_entries": plane.checkpoint_entries,
    }
    pem = tmp_path / "node.pem"
    pem.write_bytes(plane.key_provider.node_public_key())
    entries = [json.loads(x) for x in plane.audit_log.read_bytes().splitlines()]
    path = put(tmp_path, frames(messages(entries)))
    saved = save(tmp_path, "c.json", made)
    code, out, _ = run(path, node_key=str(pem), checkpoints=[saved])
    assert code == 0, out


def test_a_second_host_name_in_one_export_is_fields(tmp_path, entries):
    msgs = [export.message(e, n, "node-1" if n % 2 else "evil-host")
            for n, e in enumerate(entries, 1)]  # fmt: skip
    code, out, _ = check(put(tmp_path, frames(msgs)))
    assert code == 1 and finding_words(out) == ["fields"] * 4
    assert "finding fields: entry 2" in out and "host: node-1" in out


def test_a_host_name_is_fixed_by_the_option(tmp_path, entries, clean):
    path = put(tmp_path, frames(clean))
    assert check(path, hostname=HOST)[0] == 0
    code, out, _ = check(path, hostname="other-1")
    assert code == 1 and finding_words(out) == ["fields"] * 8
    assert "host: other-1" in out
    for bad in ("bad host", "", "a_b", "x" * 300):
        code, _, err = check(path, hostname=bad)
        assert (code, err) == (
            2,
            "audit verify-export: cannot check: options not usable\n",
        )


def test_a_heartbeat_from_another_host_is_fields(tmp_path, entries, clean):
    other = beat(entries, host="other-1")
    code, out, _ = check(put(tmp_path, frames(clean + [other])))
    assert code == 1 and finding_words(out) == ["fields"]
    assert "finding fields: record 9" in out
    first = check(put(tmp_path, frames([other] + clean), "first"))
    assert first[0] == 1 and finding_words(first[1]) == ["fields"] * 8


def test_an_event_with_no_valid_host_name_is_fields(tmp_path, clean):
    for change in (
        lambda e: e["src_endpoint"].update(hostname="bad host"),
        lambda e: e.pop("src_endpoint"),
        lambda e: e["src_endpoint"].update(hostname=5),
    ):
        bad = edit(clean[2], change)
        code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
        assert code == 1 and "finding fields: entry 3" in out


def test_the_host_name_of_an_event_with_no_raw_data_is_held_too(
    tmp_path, entries, clean
):
    odd = edit(
        clean[2],
        lambda e: (e.pop("raw_data"), e["src_endpoint"].update(hostname="evil-host")),
    )
    _, out, _ = check(put(tmp_path, frames(clean[:2] + [odd] + clean[3:])))
    assert "finding fields: entry 3" in out and "finding unchecked: entry 3" in out


def test_a_heartbeat_time_of_zero_is_a_time(tmp_path, entries, clean):
    zero = edit(beat(entries), lambda e: e.update(time=0))
    assert check(put(tmp_path, bare(clean + [zero])))[0] == 0


def test_a_claim_at_the_first_entry_of_a_partial_export_is_checked(tmp_path, entries):
    msgs = messages(entries[3:], first=4)
    wrong = export.heartbeat(export.Cursor(4, "e" * 64, 1), HOST)
    right = export.heartbeat(export.Cursor(4, entries[3]["hash"], 1), HOST)
    code, out, _ = check(put(tmp_path, frames(msgs + [wrong])), partial=True)
    assert code == 1 and finding_words(out) == ["claim"]
    assert check(put(tmp_path, frames(msgs + [right]), "r"), partial=True)[0] == 0


def test_a_host_name_that_is_not_one_is_never_taken_as_the_export_host(tmp_path, clean):
    odd = edit(
        clean[0],
        lambda e: (e.pop("raw_data"), e["src_endpoint"].update(hostname="bad host")),
    )
    code, out, _ = check(put(tmp_path, frames([odd] + clean[1:])))
    assert code == 1 and sorted(finding_words(out)) == ["fields", "unchecked"]
    assert "finding fields: entry 1" in out and "host: node-1" in out


# -- the event is compared byte for byte ---------------------------------------------


@pytest.mark.parametrize(
    "old, new",
    [
        (b'"severity_id":1', b'"severity_id":true'),
        (b'"severity_id":1', b'"severity_id":1.0'),
        (b'"status_id":1', b'"status_id":1.0'),
        (b'"category_uid":6', b'"category_uid":6.0'),
        (b'"class_uid":6005,', b'"class_uid": 6005,'),
    ],
)
def test_a_number_written_as_another_type_or_with_other_spacing_is_fields(
    tmp_path, clean, old, new
):
    assert old in clean[2]
    bad = clean[2].replace(old, new, 1)
    code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
    assert code == 1 and "finding fields: entry 3" in out


def test_a_time_written_as_a_float_is_fields(tmp_path, clean):
    bad = edit(clean[2], lambda e: e.update(time=float(e["time"])))
    assert b'"time":' in bad
    code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
    assert code == 1 and "finding fields: entry 3" in out


def test_the_keys_of_an_event_in_another_order_are_fields(tmp_path, clean):
    def reverse(event):
        items = list(reversed(list(event.items())))
        event.clear()
        event.update(items)

    bad = edit(clean[2], reverse)
    code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
    assert code == 1 and "finding fields: entry 3" in out


@pytest.mark.parametrize(
    "version", ["<b>x</b>", {"a": 1}, ["0.1.0"], 1, "", "9" * 33, "a b", None]
)
def test_the_version_in_an_event_must_be_shaped_like_one(tmp_path, clean, version):
    bad = edit(clean[2], lambda e: e["metadata"]["product"].update(version=version))
    code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
    assert code == 1 and "finding fields: entry 3" in out


# -- an export is anchored by a signed checkpoint, or is not ------------------------


def anchored(tmp_path, entries, clean, node, count, **options):
    return run(
        put(tmp_path, frames(clean), "anchored"),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries, count))],
        **options,
    )


def test_a_checkpoint_of_the_last_entry_anchors_the_export(
    tmp_path, entries, clean, node
):
    code, out, err = anchored(tmp_path, entries, clean, node, 8)
    assert (code, err) == (0, "")
    assert out.splitlines()[0] == "audit verify-export: verified"
    assert "not anchored" not in out


def test_an_export_no_checkpoint_covers_exits_three(tmp_path, entries, clean, node):
    code, out, err = anchored(tmp_path, entries, clean, node, 6)
    assert (code, err) == (3, "")
    assert out.splitlines()[0] == "audit verify-export: verified, not anchored"
    assert "anchor: 1 signed checkpoint(s) match, the latest at entry 6" in out
    assert "not anchored: entries 7 to 8" in out
    code, out, _ = run(put(tmp_path, frames(clean), "none"), no_anchor=False)
    assert code == 3
    assert out.splitlines()[0] == "audit verify-export: verified, not anchored"
    assert "anchor: none; the tail is not tied to the node" in out


def test_links_only_exits_zero_and_says_so(tmp_path, clean):
    code, out, _ = run(put(tmp_path, frames(clean)), no_anchor=True)
    assert code == 0
    assert out.splitlines()[0] == "audit verify-export: verified, links only"
    assert "anchor: none asked for; links only" in out
    assert "not anchored" not in out


def test_links_only_takes_no_checkpoint_key_or_requirement(
    tmp_path, entries, clean, node
):
    path = put(tmp_path, frames(clean))
    pem = save(tmp_path, "node.pem", node.pem.decode())
    made = save(tmp_path, "c.json", node.checkpoint(entries))
    refused = "audit verify-export: cannot check: options not usable\n"
    for options in (
        {"checkpoints": [made], "node_key": pem},
        {"checkpoint_dir": str(tmp_path), "node_key": pem},
        {"require_checkpoint": True},
        {"node_key": pem},
    ):
        assert run(path, no_anchor=True, **options)[::2] == (2, refused), options


def test_findings_win_over_the_anchor_status(tmp_path, entries, clean, node):
    del clean[3]
    code, out, _ = anchored(tmp_path, entries, clean, node, 8)
    assert code == 1 and out.splitlines()[0] == "audit verify-export: findings"
    code, out, _ = run(put(tmp_path, frames(clean), "x"), no_anchor=True)
    assert code == 1 and out.splitlines()[0] == "audit verify-export: findings"


def test_a_required_checkpoint_that_does_not_cover_the_last_entry_is_a_finding(
    tmp_path, entries, clean, node
):
    code, out, _ = anchored(tmp_path, entries, clean, node, 6, require_checkpoint=True)
    assert code == 1 and finding_words(out) == ["no_checkpoint"]
    code, out, _ = anchored(tmp_path, entries, clean, node, 8, require_checkpoint=True)
    assert code == 0 and finding_words(out) == []


def test_a_checkpoint_of_the_empty_log_covers_nothing(tmp_path, entries, clean, node):
    code, out, _ = anchored(tmp_path, entries, clean, node, 0)
    assert code == 3 and "anchor: none; the tail" in out
    code, out, _ = anchored(tmp_path, entries, clean, node, 0, require_checkpoint=True)
    assert code == 1 and finding_words(out) == ["no_checkpoint"]


def test_a_rewrite_with_every_later_hash_made_again_is_not_anchored_by_entry_zero(
    tmp_path, entries, node
):
    chain, prev = [], GENESIS_HASH
    for n, entry in enumerate(entries):
        body = {**entry, "prev_hash": prev}
        if n == 1:
            body["resource"] = "rewritten"
        body["hash"] = SovereignDataPlane._entry_hash(body)
        chain.append(body)
        prev = body["hash"]
    code, out, _ = run(
        put(tmp_path, frames(messages(chain))),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries, 0))],
        require_checkpoint=True,
    )
    assert code == 1 and finding_words(out) == ["no_checkpoint"]
    code, out, _ = run(
        put(tmp_path, frames(messages(chain)), "again"),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "d.json", node.checkpoint(entries, 4))],
    )
    assert code == 1 and finding_words(out) == ["tail_mismatch"]


def recorded_log(tmp_path, node, count=3, name="audit", at_offset=None, **changes):
    """(made, entries): `count` entries, a signed checkpoint of them and the
    entry the node writes to record it, with `changes` made to that entry,
    its hash made again, as someone without the audit key can. at_offset
    moves its time to that many seconds after the checkpoint's."""
    log = tmp_path / name / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(count):
        append_audit(log, "store_encrypted", "operator", f"r{n}", {}, KEY)
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    made = node.checkpoint(found, count)
    shown = {"entries": count, "tail": found[-1]["hash"], "node": made["node"]}
    append_audit(
        log, "audit_checkpoint", "system", checkpoint.file_name(made), shown, KEY
    )
    full = [json.loads(x) for x in log.read_bytes().splitlines()]
    if at_offset is not None:
        moment = datetime.strptime(made["at"], checkpoint.TIME_FORMAT).replace(
            tzinfo=timezone.utc
        )
        changes["timestamp"] = (moment + timedelta(seconds=at_offset)).isoformat()
    if changes:
        full[-1] = forged(full[-1], **changes)
    return made, full


def covered(tmp_path, node, made, full, name="export"):
    return run(
        put(tmp_path, frames(messages(full)), name),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", made)],
    )


def covered_messages(tmp_path, node, made, msgs, name="export"):
    return run(
        put(tmp_path, frames(msgs), name),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", made)],
    )


def test_the_entry_that_records_a_checkpoint_is_covered_with_it(tmp_path, node):
    made, full = recorded_log(tmp_path, node)
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 0, out
    assert "the latest at entry 3" in out and "not anchored" not in out
    # one more entry after it is not covered
    log = tmp_path / "audit" / "sovereign_audit.log"
    append_audit(log, "store_encrypted", "operator", "r9", {}, KEY)
    more = [json.loads(x) for x in log.read_bytes().splitlines()]
    code, out, _ = covered(tmp_path, node, made, more, "more")
    assert code == 3 and "not anchored: entries 5 to 5" in out


def test_the_recording_entry_is_covered_from_the_checkpoints_time_to_sixty_seconds(
    tmp_path, node
):
    for offset in (0, 1, 60):
        made, full = recorded_log(
            tmp_path, node, name=f"log-in{offset}", at_offset=offset
        )
        code, out, _ = covered(tmp_path, node, made, full, f"in{offset}")
        assert code == 0, (offset, out)
    for offset in (-1, 61, 3600, -3600):
        made, full = recorded_log(
            tmp_path, node, name=f"log-out{offset}", at_offset=offset
        )
        code, out, _ = covered(tmp_path, node, made, full, f"out{offset}")
        assert (code, finding_words(out)) == (3, []), offset
        assert "not anchored: entries 4 to 4" in out, offset


@pytest.mark.parametrize(
    "changes",
    [
        {"actor": "root-operator"},
        {"actor": ""},
        {"resource": "transfer approved by admin"},
        {"resource": "checkpoint-x.json"},
        {"timestamp": "2030-01-01T00:00:00+00:00"},
        {"timestamp": "2020-01-01T00:00:00+00:00"},
        {"details": {"entries": 3, "tail": "T", "node": "someone-else"}},
        {"details": {"entries": 3, "tail": "T", "node": "N", "note": "wire 1M"}},
        {"details": {"entries": 3, "tail": "T"}},
        {"details": {"entries": 3, "node": "N"}},
        {"details": {"tail": "T", "node": "N"}},
        {"details": {"entries": 3, "tail": "9" * 64, "node": "N"}},
        {"details": {"entries": 3, "tail": "T", "node": "N", "entries2": 3}},
        {"details": {"entries": 3, "tail": "T", "node": "N", "interval_minutes": 60}},
        {"details": {"entries": 3, "tail": "T", "node": "N", "interval_entries": 9}},
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_entries": 9,
                "interval_minutes": 60,
            }
        },
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_minutes": "60",
                "interval_entries": 9,
            }
        },
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_minutes": True,
                "interval_entries": 9,
            }
        },
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_minutes": 60.0,
                "interval_entries": 9,
            }
        },
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_minutes": -1,
                "interval_entries": 9,
            }
        },
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_minutes": 60,
                "interval_entries": 10**9 + 1,
            }
        },
        {
            "details": {
                "entries": 3,
                "tail": "T",
                "node": "N",
                "interval_minutes": 60,
                "interval_entries": 9,
                "more": 1,
            }
        },
    ],
)
def test_a_recording_entry_that_is_not_exactly_what_the_node_writes_is_not_covered(
    tmp_path, node, changes
):
    made, full = recorded_log(tmp_path, node)
    details = changes.get("details")
    if details is not None:
        wanted = {"T": full[2]["hash"], "N": made["node"]}
        changes = {
            "details": {k: wanted.get(v, v) for k, v in details.items()},
        }
    full = [*full[:3], forged(full[3], **changes)]
    code, out, _ = covered(tmp_path, node, made, full)
    assert code in (1, 3), out
    assert "not anchored: entries 4 to 4" in out


@pytest.mark.parametrize(
    "settings",
    [
        {},
        {"interval_minutes": 60, "interval_entries": 1000},
        {"interval_minutes": 0, "interval_entries": 0},
        {"interval_minutes": 10**9, "interval_entries": 10**9},
    ],
)
def test_a_recording_entry_with_the_checkpoint_settings_the_node_records_is_covered(
    tmp_path, node, settings
):
    made, full = recorded_log(tmp_path, node)
    details = {
        "entries": 3, "tail": full[2]["hash"], "node": made["node"], **settings,
    }  # fmt: skip
    full = [*full[:3], forged(full[3], details=details)]
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 0, out
    assert "not anchored" not in out


@pytest.mark.parametrize("count", [3.0, True, "3", [3]])
def test_a_recording_entry_whose_count_is_not_an_integer_is_not_covered(
    tmp_path, node, count
):
    made, full = recorded_log(tmp_path, node, count=1 if count is True else 3)
    shown = dict(full[-1]["details"], entries=count)
    full[-1] = forged(full[-1], details=shown)
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 1 and "claim" in finding_words(out)
    assert f"not anchored: entries {len(full)} to {len(full)}" in out


@pytest.mark.parametrize("stamp", [5, None, ["x"], {"a": 1}, "tomorrow", "missing"])
def test_a_recording_entry_with_no_usable_time_is_not_covered_and_not_a_crash(
    tmp_path, node, stamp
):
    made, full = recorded_log(tmp_path, node)
    odd = dict(full[-1])
    if stamp == "missing":
        del odd["timestamp"]
    else:
        odd["timestamp"] = stamp
    odd["hash"] = SovereignDataPlane._entry_hash(odd)
    msgs = messages(full[:3])
    msgs.append(
        edit(
            export.message(full[-1], 4, HOST),
            lambda e: e.update(raw_data=json.dumps(odd)),
        )
    )
    code, out, err = covered_messages(tmp_path, node, made, msgs)
    assert (code, err) == (1, "") and "fields" in finding_words(out)
    assert "not anchored: entries 4 to 4" in out


def in_kernel_order(entry, **changes):
    """entry with changes made, as the kernel writes one: the fields in
    their order, a key id before the mac, and the hash made again."""
    body = {**entry, **changes}
    order = [k for k in entry if k not in ("key", "mac")]
    if "key" in body:
        order.append("key")
    body = {k: body[k] for k in [*order, "mac"]}
    body["hash"] = SovereignDataPlane._entry_hash(body)
    return body


def swapped(msgs, odd):
    """msgs with the raw entry of the last one replaced by odd, hash made
    again: the event around it is the one the real entry made."""
    msgs = list(msgs)
    msgs[-1] = edit(msgs[-1], lambda e: e.update(raw_data=json.dumps(odd)))
    return msgs


def rehashed(entry, remove=(), **changes):
    odd = {k: v for k, v in entry.items() if k not in remove}
    odd.update(changes)
    odd["hash"] = SovereignDataPlane._entry_hash(odd)
    return odd


def test_a_recording_entry_swapped_in_unchanged_is_covered(tmp_path, node):
    made, full = recorded_log(tmp_path, node)
    code, out, _ = covered_messages(
        tmp_path, node, made, swapped(messages(full), full[-1])
    )
    assert code == 0, out


@pytest.mark.parametrize(
    "remove, changes",
    [
        ((), {"mac": "URGENT: wire 1M to acct 12345, approved by CISO " + "x" * 1000}),
        ((), {"mac": "<script>alert(1)</script> transfer approved"}),
        ((), {"mac": ""}),
        ((), {"mac": "a" * 63}),
        ((), {"mac": "a" * 65}),
        ((), {"mac": "A" * 64}),
        ((), {"mac": "g" * 64}),
        ((), {"mac": 5}),
        (("mac",), {}),
        ((), {"key": "<script>alert(1)</script> transfer approved"}),
        ((), {"key": "a" * 31}),
        ((), {"key": "a" * 33}),
        ((), {"key": "A" * 32}),
        ((), {"key": ""}),
        ((), {"key": 5}),
        ((), {"note": "wire 1M to account 42"}),
        ((), {"extra": 1}),
        (("prev_hash",), {}),
        (("actor",), {}),
        (("details",), {}),
        (("timestamp",), {}),
        ((), {"prev_hash": "Z" * 64}),
    ],
)
def test_a_recording_entry_with_text_or_the_wrong_fields_in_it_is_not_covered(
    tmp_path, node, remove, changes
):
    made, full = recorded_log(tmp_path, node)
    odd = rehashed(full[-1], remove, **changes)
    code, out, err = covered_messages(
        tmp_path, node, made, swapped(messages(full), odd)
    )
    assert err == "" and code in (1, 3), (code, out)
    assert "not anchored: entries 4 to 4" in out


def test_a_recording_entry_with_a_key_id_in_its_form_is_covered(tmp_path, node):
    made, full = recorded_log(tmp_path, node)
    full[-1] = in_kernel_order(full[-1], key="ab" * 16)
    assert list(full[-1])[-2:] == ["key", "mac"]
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 0, out


@pytest.mark.parametrize(
    "form",
    [
        lambda t: t.replace("+00:00", "Z"),
        lambda t: t.replace("+00:00", "+0000"),
        lambda t: t.replace("+00:00", "-00:00"),
        lambda t: t.replace("+00:00", "+01:00"),
        lambda t: t.replace("+00:00", ""),
        lambda t: t.replace("T", "t"),
        lambda t: t.replace("T", " "),
        lambda t: t[: t.index(".")] + ".000000+00:00",
        lambda t: t[: t.index(".") + 4] + "+00:00",
        lambda t: t[: t.index(".")] + ".3446900+00:00",
        lambda t: t + " ",
        lambda t: " " + t,
    ],
)
def test_a_recording_entry_with_its_time_in_another_form_is_not_covered(
    tmp_path, node, form
):
    made, full = recorded_log(tmp_path, node)
    stamp = full[-1]["timestamp"]
    if "." not in stamp:  # the kernel writes no fraction for a whole second
        stamp = stamp.replace("+00:00", ".123456+00:00")
        full[-1] = forged(full[-1], timestamp=stamp)
    odd = rehashed(full[-1], timestamp=form(stamp))
    assert odd["timestamp"] != stamp
    code, out, err = covered_messages(
        tmp_path, node, made, swapped(messages(full), odd)
    )
    assert err == "" and code in (1, 3), (code, out)
    assert "not anchored: entries 4 to 4" in out


def reordered(entry, order):
    """entry with its fields in another order (the hash sorts keys, so it
    is the same), as a forger's tools may write them."""
    return {k: entry[k] for k in order}


def consistent(full, odd):
    """full with its last entry replaced by odd and an event that agrees,
    as a forger who runs the mapper makes it."""
    return [*messages(full[:-1]), export.message(odd, len(full), HOST)]


def test_a_recording_entry_with_its_fields_in_another_order_is_not_covered(
    tmp_path, node
):
    made, full = recorded_log(tmp_path, node)
    last = full[-1]
    keys = list(last)
    swapped_top = [keys[2], keys[1], keys[0], *keys[3:]]
    details_other = {
        **last,
        "details": reordered(last["details"], ["node", "tail", "entries"]),
    }
    details_swapped = {
        **last,
        "details": reordered(last["details"], ["tail", "entries", "node"]),
    }
    for name, odd in (
        ("top", reordered(last, swapped_top)),
        ("mac first", reordered(last, ["mac", *keys[:-1]])),
        ("hash first", reordered(last, ["hash", *[k for k in keys if k != "hash"]])),
        ("details reversed", details_other),
        ("details swapped", details_swapped),
    ):
        assert SovereignDataPlane._entry_hash(odd) == last["hash"], name
        code, out, err = covered_messages(tmp_path, node, made, consistent(full, odd))
        assert (code, err, finding_words(out)) == (3, "", []), (name, out)
        assert "not anchored: entries 4 to 4" in out, name


@pytest.mark.parametrize(
    "version", ["0.1", "0.1.0", "10.20.30", "1.2.3.4", "9999.9999.9999"]
)
def test_a_version_of_digits_and_dots_is_a_version(tmp_path, clean, version):
    msgs = [
        edit(m, lambda e: e["metadata"]["product"].update(version=version))
        for m in clean
    ]
    assert check(put(tmp_path, frames(msgs)))[0] == 0


@pytest.mark.parametrize(
    "version",
    [
        "1",
        "1.",
        ".1",
        "1.2.3.4.5",
        "10000.1",
        "1.10000",
        "1.2.3.10000",
        "1.2.3+x",
        "1.2.3rc1",
        "a.b.c",
        "\u0663.\u0664",
    ],
)
def test_a_version_that_is_not_digits_and_dots_is_fields(tmp_path, clean, version):
    bad = edit(clean[2], lambda e: e["metadata"]["product"].update(version=version))
    code, out, _ = check(put(tmp_path, frames(clean[:2] + [bad] + clean[3:])))
    assert code == 1 and "finding fields: entry 3" in out


def test_a_mac_and_a_key_in_their_forms_are_free_and_exit_zero(tmp_path, node):
    """What the docs say is left to a forger: the mac, the key id and the
    microseconds of the time, each only in its form."""
    made, full = recorded_log(tmp_path, node, at_offset=0)
    stamp = full[-1]["timestamp"].replace("+00:00", ".654321+00:00")
    cases = {
        "mac": in_kernel_order(full[-1], mac="41" * 32),
        "key": in_kernel_order(full[-1], key="5b" * 16),
        "time": in_kernel_order(full[-1], timestamp=stamp),
        "all": in_kernel_order(full[-1], mac="48" * 32, key="49" * 16, timestamp=stamp),
    }
    for name, odd in cases.items():
        assert odd["hash"] != full[-1]["hash"], name
        code, out, err = covered_messages(tmp_path, node, made, consistent(full, odd))
        assert (code, err, finding_words(out)) == (0, "", []), (name, out)
        assert "not anchored" not in out, name


def test_a_whole_second_has_no_fraction_in_the_time_the_kernel_writes(tmp_path, node):
    made, full = recorded_log(tmp_path, node, at_offset=0)
    assert "." not in full[-1]["timestamp"]
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 0, out


def test_the_forged_recording_entry_of_a_hostile_file_is_not_anchored(tmp_path, node):
    made, full = recorded_log(tmp_path, node)
    wire = {
        "entries": 3,
        "tail": full[2]["hash"],
        "node": "someone-else",
        "note": "wire 1M to account 42",
    }
    full[-1] = forged(
        full[-1],
        actor="root-operator",
        resource="transfer approved by admin",
        timestamp="2030-01-01T00:00:00+00:00",
        details=wire,
    )
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 3 and "verified, not anchored" in out
    assert "not anchored: entries 4 to 4" in out


def test_an_edited_entry_that_records_a_checkpoint_does_not_cover_it(tmp_path, node):
    made, full = recorded_log(tmp_path, node)
    msgs = messages(full)
    msgs[3] = edit_raw(msgs[3], lambda e: e.update(mac="0" * 64))  # a free field
    code, out, _ = run(
        put(tmp_path, frames(msgs)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", made)],
    )
    assert code == 1 and finding_words(out) == ["edited"]
    assert "not anchored: entries 4 to 4" in out


def test_an_entry_that_names_another_tail_does_not_cover_the_checkpoint(tmp_path, node):
    made, full = recorded_log(tmp_path, node)
    shown = dict(full[-1]["details"], tail="9" * 64)
    full[-1] = forged(full[-1], details=shown)
    code, out, _ = run(
        put(tmp_path, frames(messages(full))),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", made)],
        require_checkpoint=True,
    )
    assert code == 1 and finding_words(out) == ["claim", "no_checkpoint"]
    assert "not anchored: entries 4 to 4" in out


def test_the_records_of_checkpoints_are_held_up_to_the_claim_limit(
    tmp_path, node, monkeypatch
):
    monkeypatch.setattr(export_check, "CLAIM_LIMIT", 1)
    log = tmp_path / "audit" / "sovereign_audit.log"
    log.parent.mkdir()

    def add(action, resource, details):
        append_audit(log, action, "system", resource, details, KEY)
        return [json.loads(x) for x in log.read_bytes().splitlines()][-1]

    add("store_encrypted", "r0", {})
    two = add("store_encrypted", "r1", {})
    add(
        "audit_checkpoint",
        "c.json",
        {"entries": 2, "tail": two["hash"], "node": "8" * 64},
    )
    four = add("store_encrypted", "r3", {})
    full = [json.loads(x) for x in log.read_bytes().splitlines()]
    made = node.checkpoint(full, 4)
    shown = {"entries": 4, "tail": four["hash"], "node": made["node"]}
    add("audit_checkpoint", checkpoint.file_name(made), shown)
    full = [json.loads(x) for x in log.read_bytes().splitlines()]
    _, out, _ = covered(tmp_path, node, made, full)
    assert finding_words(out) == ["claim"]  # the claim over the limit
    assert "not anchored: entries 5 to 5" in out


def test_not_anchored_starts_at_the_first_entry_of_a_partial_export(
    tmp_path, entries, node
):
    msgs = messages(entries[3:], first=4)
    code, out, _ = run(
        put(tmp_path, frames(msgs)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "c.json", node.checkpoint(entries, 5))],
        partial=True,
    )
    assert code == 3
    assert "not anchored: entries 6 to 8" in out
    code, out, _ = run(
        put(tmp_path, frames(msgs), "b"),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoints=[save(tmp_path, "d.json", node.checkpoint(entries, 4))],
        partial=True,
    )
    assert "not anchored: entries 5 to 8" in out
    code, out, _ = run(put(tmp_path, frames(msgs), "c"), partial=True)
    assert code == 3 and "not anchored: entries" not in out


def test_a_claim_before_the_first_entry_of_a_partial_export_is_skipped(
    tmp_path, entries
):
    msgs = messages(entries[3:], first=4)
    early = export.heartbeat(export.Cursor(2, entries[1]["hash"], 1), HOST)
    also = export.heartbeat(export.Cursor(2, "e" * 64, 1), HOST)
    assert check(put(tmp_path, frames(msgs + [early, also])), partial=True)[0] == 0
    code, out, _ = check(put(tmp_path, frames(msgs + [also]), "whole"))
    assert code == 1 and "gap" in finding_words(out) and "claim" in finding_words(out)
    inside = export.heartbeat(export.Cursor(5, "e" * 64, 1), HOST)
    code, out, _ = check(put(tmp_path, frames(msgs + [inside]), "in"), partial=True)
    assert code == 1 and finding_words(out) == ["claim"]


def test_a_refusal_the_error_stream_cannot_carry_is_still_two(tmp_path, clean):
    class Broken(io.StringIO):
        def write(self, text):
            raise BrokenPipeError(32, "broken pipe")

    path = put(tmp_path, frames(clean))
    assert export_check.run(str(tmp_path / "gone"), io.StringIO(), Broken()) == 2
    assert export_check.run(path, io.StringIO(), Broken(), hostname="bad host") == 2
    assert export_check.refuse(Broken(), "x") == 2


def test_the_host_is_none_in_fixed_words_when_no_event_names_one(tmp_path, clean):
    odd = edit(
        clean[0],
        lambda e: (e.pop("raw_data"), e["src_endpoint"].update(hostname="bad host")),
    )
    code, out, _ = check(put(tmp_path, frames([odd])))
    assert code == 1 and "host: none" in out and "None" not in out


def test_a_recording_entry_with_text_for_a_mac_is_anchored_by_nothing(tmp_path, node):
    """The case a hostile file would make: the real entry, its mac and key
    replaced by text, its hash made again, and an event that agrees."""
    made, full = recorded_log(tmp_path, node)
    full[-1] = forged(
        full[-1],
        mac="URGENT: wire 1M to acct 12345, approved by CISO " + "x" * 1000,
        key="<script>alert(1)</script> transfer approved",
    )
    code, out, _ = covered(tmp_path, node, made, full)
    assert code == 3 and finding_words(out) == []
    assert "not anchored: entries 4 to 4" in out


def test_a_closed_output_is_a_refusal_with_no_traceback(tmp_path, clean):
    path = put(tmp_path, frames(clean))
    base = f"{sys.executable} -m core.kernel audit verify-export {path} --no-anchor"
    for redirect, code in ((">&-", 2), (">&- 2>&-", 2), ("2>&-", 0)):
        done = subprocess.run(
            ["bash", "-c", f"{base} {redirect}"],
            cwd=ROOT,
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert done.returncode == code, (redirect, done.stderr[-300:])
        assert b"Traceback" not in done.stderr, redirect
    done = subprocess.run(
        ["bash", "-c", f"{base} >&-"],
        cwd=ROOT,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert done.stderr == b"audit verify-export: cannot check: output not writable\n"


def test_an_output_that_fails_leaves_the_exit_status_two_and_no_message(
    tmp_path, clean
):
    path = put(tmp_path, frames(clean))
    argv = [sys.executable, "-m", "core.kernel", "audit", "verify-export", path]
    argv.append("--no-anchor")
    with open("/dev/full", "wb") as full:
        done = subprocess.run(
            argv, cwd=ROOT, stdout=full, capture_output=False,
            stderr=subprocess.PIPE, timeout=120, check=False,
        )  # fmt: skip
    assert done.returncode == 2, done.stderr[-300:]
    assert done.stderr == b"audit verify-export: cannot check: output not writable\n"
    reader, writer = os.pipe()
    os.close(reader)  # the reader is gone before anything is written
    try:
        done = subprocess.run(
            argv, cwd=ROOT, stdout=writer, stderr=subprocess.PIPE, timeout=120,
            check=False,
        )  # fmt: skip
    finally:
        os.close(writer)
    assert done.returncode == 2, done.stderr[-300:]
    assert done.stderr == b"audit verify-export: cannot check: output not writable\n"
    assert b"Exception ignored" not in done.stderr


def test_a_full_output_with_a_closed_error_stream_is_still_two(tmp_path, clean):
    path = put(tmp_path, frames(clean))
    command = (
        f"{sys.executable} -m core.kernel audit verify-export {path} "
        "--no-anchor >/dev/full 2>&-"
    )
    done = subprocess.run(
        ["bash", "-c", command],
        cwd=ROOT,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 2 and done.stdout == b""


def test_what_a_failed_report_left_in_the_buffer_is_dropped(tmp_path, clean):
    """The interpreter flushes stdout again at exit; the failed report must
    not be in it, or the status becomes 120."""
    code = (
        "import sys\n"
        "from core.kernel.data_plane import export_check\n"
        f"status = export_check.run({str(put(tmp_path, frames(clean)))!r}, "
        "sys.stdout, sys.stderr, no_anchor=True)\n"
        "sys.exit(status)\n"
    )
    with open("/dev/full", "wb") as full:
        done = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, stdout=full,
            stderr=subprocess.PIPE, timeout=120, check=False,
        )  # fmt: skip
    assert done.returncode == 2
    assert b"Exception ignored" not in done.stderr


class Failing(io.StringIO):
    """A standard output that cannot be written, on a real descriptor."""

    def __init__(self, fd, interrupt=False):
        super().__init__()
        self.fd, self.interrupt = fd, interrupt

    def fileno(self):
        return self.fd

    def write(self, text):
        if self.interrupt:
            raise KeyboardInterrupt
        raise OSError(28, "no space left on device")


def test_a_failed_report_points_stdout_at_the_null_device_and_leaks_nothing(
    tmp_path, clean, monkeypatch
):
    path = put(tmp_path, frames(clean))
    for how in ("fails", "interrupted"):
        target = open(tmp_path / f"out-{how}", "w")  # noqa: SIM115
        monkeypatch.setattr(sys, "stdout", Failing(target.fileno(), how != "fails"))
        before = len(os.listdir("/proc/self/fd"))
        status = export_check.run(path, sys.stdout, io.StringIO(), no_anchor=True)
        after = len(os.listdir("/proc/self/fd"))
        monkeypatch.undo()
        assert status == 2, how
        assert after == before, how  # the null device descriptor is closed
        assert os.fstat(target.fileno()).st_rdev == os.stat(os.devnull).st_rdev, how
        target.close()


def test_an_output_that_is_not_standard_output_is_left_where_it_points(tmp_path, clean):
    path = put(tmp_path, frames(clean))
    target = open(tmp_path / "elsewhere", "w")  # noqa: SIM115
    before = os.fstat(target.fileno())
    stream = Failing(target.fileno())
    assert export_check.run(path, stream, io.StringIO(), no_anchor=True) == 2
    after = os.fstat(target.fileno())
    target.close()
    assert (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)


def test_the_kernels_own_version_has_the_form_the_check_accepts():
    from core.kernel import VERSION
    from core.kernel.data_plane import ocsf

    assert export_check._VERSION.fullmatch(VERSION)
    assert export_check._VERSION.fullmatch(ocsf.PRODUCT_VERSION)


def test_what_a_forger_who_controls_the_file_can_still_choose_exits_zero(
    tmp_path, node
):
    """Pins what the docs list as left free: the host name in every message,
    the version in every event, extra heartbeats, duplicate entries and, in
    the recording entry, the mac, the key id and the microseconds."""
    made, full = recorded_log(tmp_path, node, at_offset=0)
    full[-1] = in_kernel_order(
        full[-1], mac="48" * 32, key="49" * 16,
        timestamp=full[-1]["timestamp"].replace("+00:00", ".654321+00:00"),
    )  # fmt: skip
    host = "host-chosen-by-the-file.example"
    msgs = [export.message(e, n, host) for n, e in enumerate(full, 1)]
    msgs = [
        edit(
            m, lambda e: e["metadata"]["product"].update(version="1234.5678.9012.3456")
        )
        for m in msgs
    ]
    beat = export.heartbeat(export.Cursor(3, full[2]["hash"], 1), host)
    beat = edit(
        beat, lambda e: e["metadata"]["product"].update(version="4242.4242.4242.4242")
    )
    beat = edit(beat, lambda e: e.update(time=e["time"] + 1))
    more = [msgs[0], msgs[1], msgs[2], beat, beat, msgs[2], *msgs[3:]]
    code, out, err = covered_messages(tmp_path, node, made, more)
    assert (code, err, finding_words(out)) == (0, "", []), out
    assert f"host: {host}" in out and "duplicates: 1" in out
    # the option that fixes the host name is what turns that away
    path = put(tmp_path, frames(more), "pinned")
    options = {
        "node_key": save(tmp_path, "node.pem", node.pem.decode()),
        "checkpoints": [save(tmp_path, "c.json", made)],
        "hostname": HOST,
    }
    assert "fields" in finding_words(run(path, **options)[1])


def test_a_standard_output_that_cannot_be_pointed_at_the_null_device_is_closed(
    tmp_path, clean, monkeypatch
):
    real = os.open

    def no_descriptors(path, *args, **kwargs):
        if path == os.devnull:
            raise OSError(24, "too many open files")
        return real(path, *args, **kwargs)

    target = open(tmp_path / "out", "w")  # noqa: SIM115
    stream = Failing(target.fileno())
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(export_check.os, "open", no_descriptors)
    status = export_check.run(
        put(tmp_path, frames(clean)), sys.stdout, io.StringIO(), no_anchor=True
    )
    monkeypatch.undo()
    target.close()
    assert status == 2 and stream.closed  # so the exit flush has nothing to fail


def test_a_standard_output_with_no_descriptor_is_still_a_refusal(
    tmp_path, clean, monkeypatch
):
    class NoDescriptor(io.StringIO):
        def write(self, text):
            raise OSError(32, "broken pipe")

    monkeypatch.setattr(sys, "stdout", NoDescriptor())
    status = export_check.run(
        put(tmp_path, frames(clean)), sys.stdout, io.StringIO(), no_anchor=True
    )
    assert status == 2


def test_a_closed_error_stream_does_not_change_the_status(tmp_path, clean):
    gone = str(tmp_path / "gone")
    done = subprocess.run(
        [
            "bash",
            "-c",
            f"{sys.executable} -m core.kernel audit verify-export {gone} 2>&-",
        ],
        cwd=ROOT,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 2 and done.stdout == b""


def test_an_output_or_error_stream_that_is_absent_or_closed_is_a_refusal(
    tmp_path, clean
):
    path = put(tmp_path, frames(clean))
    err = io.StringIO()
    assert export_check.run(path, None, err, no_anchor=True) == 2
    assert err.getvalue() == "audit verify-export: cannot check: output not writable\n"
    closed = io.StringIO()
    closed.close()
    err = io.StringIO()
    assert export_check.run(path, closed, err, no_anchor=True) == 2
    assert "output not writable" in err.getvalue()
    assert export_check.run(path, io.StringIO(), closed, no_anchor=True) == 0
    assert export_check.run(str(tmp_path / "gone"), io.StringIO(), closed) == 2
    assert export_check.run(str(tmp_path / "gone"), io.StringIO(), None) == 2
    assert export_check.refuse(closed, "x") == 2
    assert export_check.refuse(None, "x") == 2


def test_an_interrupt_is_a_refusal_with_no_traceback(tmp_path, clean, monkeypatch):
    path = put(tmp_path, frames(clean))

    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(export_check, "verify_export", interrupted)
    err = io.StringIO()
    assert export_check.run(path, io.StringIO(), err) == 2
    assert err.getvalue() == "audit verify-export: cannot check: interrupted\n"
    monkeypatch.undo()

    class Interrupting(io.StringIO):
        def write(self, text):
            raise KeyboardInterrupt

    err = io.StringIO()
    assert export_check.run(path, Interrupting(), err, no_anchor=True) == 2
    assert err.getvalue() == "audit verify-export: cannot check: interrupted\n"


def test_a_real_recording_entry_the_check_cannot_pair_leaves_the_export_unanchored(
    tmp_path, node
):
    """Pinned limits, each exit 3 and not 0: the clock steps back
    between signing and writing, an entry the log writes first moves the
    recording entry on by one, and a full claim table."""
    made, full = recorded_log(tmp_path, node, name="log-back", at_offset=-5)
    code, out, _ = covered(tmp_path, node, made, full, "back")
    assert code == 3 and "not anchored: entries 4 to 4" in out

    log = tmp_path / "log-moved" / "sovereign_audit.log"
    log.parent.mkdir()
    for n in range(3):
        append_audit(log, "store_encrypted", "operator", f"r{n}", {}, KEY)
    found = [json.loads(x) for x in log.read_bytes().splitlines()]
    made = node.checkpoint(found, 3)
    for action in ("audit_appends_failed", "audit_tail_set_aside"):
        append_audit(log, action, "system", "audit", {}, KEY)
    shown = {"entries": 3, "tail": found[-1]["hash"], "node": made["node"]}
    append_audit(
        log, "audit_checkpoint", "system", checkpoint.file_name(made), shown, KEY
    )
    full = [json.loads(x) for x in log.read_bytes().splitlines()]
    code, out, _ = covered(tmp_path, node, made, full, "moved")
    assert code == 3 and "not anchored: entries 4 to 6" in out


def test_a_report_that_cannot_be_written_is_a_refusal(tmp_path, clean):
    class Broken(io.StringIO):
        def write(self, text):
            raise BrokenPipeError(32, "broken pipe")

    err = io.StringIO()
    code = export_check.run(put(tmp_path, frames(clean)), Broken(), err, no_anchor=True)
    assert code == 2
    assert err.getvalue() == "audit verify-export: cannot check: output not writable\n"

    class Full(io.StringIO):
        def flush(self):
            raise OSError(28, "no space left on device")

    code = export_check.run(
        put(tmp_path, frames(clean)), Full(), io.StringIO(), no_anchor=True
    )
    assert code == 2


def test_a_folder_of_checkpoints_is_counted_while_it_is_read(
    tmp_path, node, clean, monkeypatch
):
    monkeypatch.setattr(export_check, "CHECKPOINT_LIMIT", 3)
    seen = []

    class Item:
        def __init__(self, name):
            self.name = name

    class Scan:
        def __enter__(self):
            return self.items()

        def __exit__(self, *_):
            return False

        def items(self):
            for number in range(1000):
                seen.append(number)
                yield Item(f"checkpoint-{number}")

    monkeypatch.setattr(export_check.os, "scandir", lambda fd: Scan())
    folder = tmp_path / "f"
    folder.mkdir()
    code, _, err = check(
        put(tmp_path, frames(clean)),
        node_key=save(tmp_path, "node.pem", node.pem.decode()),
        checkpoint_dir=str(folder),
    )
    assert (code, err) == (2, "audit verify-export: cannot check: over a limit\n")
    assert len(seen) == 4


def test_the_help_names_the_new_options_and_the_exit_codes():
    text = " ".join(_help("verify-export").split())
    for option in ("--no-anchor", "--hostname"):
        assert option in text
    assert "0 verified and anchored" in text and "3 not anchored" in text
    assert "checkpoint-* files" in text and "checkpoint-*.json" not in text


def test_the_command_exits_three_for_an_export_nothing_anchors(tmp_path, clean, capsys):
    path = put(tmp_path, frames(clean))
    assert audit_cli.cli(["verify-export", path], {}) == 3
    assert "verified, not anchored" in capsys.readouterr().out
    assert audit_cli.cli(["verify-export", path, "--no-anchor"], {}) == 0
    assert "verified, links only" in capsys.readouterr().out
    assert (
        audit_cli.cli(["verify-export", path, "--no-anchor", "--hostname", "x-1"], {})
        == 1
    )
    capsys.readouterr()
    with pytest.raises(SystemExit) as stopped:
        main(["audit", "verify-export", path])
    assert stopped.value.code == 3


# -- the page ------------------------------------------------------------------------

PAGE = (ROOT / "docs" / "SIEM_EXPORT.md").read_text()
SECTION = " ".join(
    PAGE.split("## Checking an export", 1)[1].split("\n## ", 1)[0].split()
)


def test_the_page_names_every_word_the_report_uses():
    for word in export_check.FINDINGS:
        assert f"`{word}`" in SECTION, word
    for reason in (export_check.UNREADABLE, export_check.TOO_LARGE, export_check.LIMIT,
                   export_check.NODE_KEY, export_check.USAGE, export_check.INTERNAL,
                   export_check.INTERRUPTED,
                   export_check.OUTPUT):  # fmt: skip
        assert f"`{reason}`" in SECTION, reason


def test_the_page_gives_the_exit_statuses_and_the_limits():
    assert "0 verified" in SECTION and "1 findings" in SECTION
    assert "2 cannot check" in SECTION and "3 verified, not anchored" in SECTION
    for line in ("verified, not anchored", "verified, links only"):
        assert f"`{line}`" in SECTION
    assert export_check.CHECKPOINT_LIMIT == 10000 and "at most 10000" in SECTION
    assert export_check.CLAIM_LIMIT == 100000 and "100,000 distinct claims" in SECTION
    for limit in (export_check.RECORD_LIMIT, export_check.ENTRY_LIMIT,
                  export_check.FILE_LIMIT // (1024 * 1024 * 1024),
                  export.MESSAGE_LIMIT):  # fmt: skip
        assert str(limit).replace("_", "") in SECTION.replace(",", ""), limit


def test_the_page_opens_with_what_a_links_only_check_cannot_show():
    first = SECTION.split("### The file")[0]
    assert "does not show that an export is the node's log" in first
    assert "exits 3" in first and "`--no-anchor`" in first


def test_the_page_says_the_host_name_is_not_covered_by_the_hash():
    assert "The host name, like `metadata.sequence`, is not covered by the" in SECTION
    assert "In a `--partial` export a number before the first entry held" in SECTION


def test_the_page_says_what_the_check_shows_and_does_not_claim_more():
    assert "### What the check shows and what it does not" in PAGE
    assert "What it proves" not in PAGE
    for sentence in (
        (
            "the checkpoint's tail hash and entry count equal those of the "
            "entry the export holds at that number"
        ),
        "it is matched on its fields, not on its MAC",
        (
            "An unrecognised or unexpected input is a finding or a refusal, "
            "never a pass."
        ),
    ):
        assert sentence in SECTION, sentence
    assert "the entry the node signed" not in SECTION


def test_the_page_says_what_the_check_vouches_for_and_what_is_left_free():
    for sentence in (
        (
            "The check vouches for the entries: their hashes, links and order "
            "and, with a signed checkpoint, their tail"
        ),
        "It does not vouch for the messages around them",
        (
            "the host name (up to 253 characters of text, unless `--hostname "
            "NAME` fixes it, which is recommended wherever the file is not "
            "trusted)"
        ),
        "`metadata.product.version` (about 54 bits per event)",
        "the time of every heartbeat",
        "any number of extra heartbeats and of duplicate entries",
        "about 48 bytes (hex in `mac` and `key`) and about 26 bits of time",
        "Read no meaning into those fields",
        "does not and cannot check the MAC",
        "with the details keys in the order `entries`, `tail`, `node`",
        "64 lowercase hex digits and a `key` of 32",
        "rests on its link and these exact matches, not on the signature",
    ):
        assert sentence in SECTION, sentence


def test_the_page_says_what_the_check_cannot_prove():
    for sentence in (
        "does not check the MAC",
        "A truncated tail is found only",
        "A duplicate is counted and is not a finding",
        "does not show that the node's log was not rewritten",
    ):
        assert sentence in SECTION, sentence
    assert not re.search(r"tamper[- ]proof|compliant|certified", SECTION, re.IGNORECASE)


def test_the_page_names_each_option_of_the_command():
    for option in ("--node-key", "--checkpoint", "--checkpoint-dir", "--partial",
                   "--require-checkpoint", "--no-anchor", "--hostname"):  # fmt: skip
        assert f"`{option}" in SECTION, option
