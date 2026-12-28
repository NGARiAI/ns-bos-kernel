"""Gateway keys (docs/AGENT_IDENTITY.md): a key lets one sponsored agent
call, is minted with a sponsor's card, is kept only as a SHA-256, counts
only with its mint entry in the keyed audit log, and is refused with a
reason from a closed list when anything about it or its agent does not hold."""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes

from core.kernel import data_plane
from core.kernel.data_plane import (
    SovereignDataPlane,
    agents_cli,
    append_audit,
    gateway_cli,
    gateway_keys,
)
from core.kernel.data_plane.agent_manifest import (
    TIME_FORMAT,
    ManifestError,
    check_agent,
    check_signer,
    manifest_path,
    suspension_path,
)
from core.kernel.data_plane.gateway_keys import GatewayKeys, KeyRefused
from core.kernel.data_plane.keys import KeyProviderError
from core.kernel.data_plane.keys_cli import MigrationError
from core.kernel.data_plane.operator_auth import identity_bytes

pytestmark = pytest.mark.sponsorship
ME = os.getuid()  # the user id the tests run as, which renew presents
ROOT = Path(__file__).resolve().parent.parent
DOC = " ".join((ROOT / "docs" / "AGENT_IDENTITY.md").read_text().split())
AUDIT_DOC = " ".join((ROOT / "docs" / "AUDIT_LOG.md").read_text().split())
KEY = re.compile(r"ngk_([0-9a-f]{32})_([A-Za-z0-9_-]{43})")
REASONS = {
    "malformed", "bad key", "not recorded", "revoked", "retired", "expired",
    "wrong uid", "suspended", "paused", "not sponsored", "superseded", "store unreadable",
    "log unreadable", "log broken", "clock", "not renewable",
}  # fmt: skip


@pytest.fixture
def site(soft_card, tmp_path, monkeypatch):
    """A file-key store with one named operator, jdoe, and one sponsored
    agent, CEO."""
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "master.key").write_bytes(Fernet.generate_key())
    (store / "keys" / "master.key").chmod(0o600)
    cert = soft_card.issue()
    operators = store / "operators"
    operators.mkdir()
    (operators / "jdoe.pem").write_bytes(soft_card.pem())
    fp = cert.fingerprint(hashes.SHA256()).hex()
    (operators / "jdoe.json").write_bytes(identity_bytes("jdoe", "Jane Doe", fp))
    env = {
        "NGARI_DATA_DIR": str(tmp_path / "data"),
        "NGARI_PKCS11_MODULE": soft_card.module,
        "NGARI_PKCS11_TOKEN": soft_card.token,
    }
    monkeypatch.setenv("NGARI_DATA_DIR", env["NGARI_DATA_DIR"])
    monkeypatch.delenv("NGARI_KEY_PROVIDER", raising=False)
    monkeypatch.delenv("NGARI_FIPS", raising=False)
    (tmp_path / "pin").write_text("123456")
    (tmp_path / "pin").chmod(0o600)
    assert _sponsor(tmp_path, env) == 0
    return store, env


def _sponsor(tmp_path, env, *more):
    return agents_cli.cli(
        ["sponsor", "CEO", "--type", "core", "--pin-file", str(tmp_path / "pin"),
         *more], env,
    )  # fmt: skip


def _gateway(env, *argv):
    return gateway_cli.cli(["keys", *argv], env)


def _mint(tmp_path, env, *more, out="ceo.key", agent="CEO"):
    return _gateway(
        env, "mint", agent, "--out", str(tmp_path / out),
        "--pin-file", str(tmp_path / "pin"), *(more or ("--uid", "1000")),
    )  # fmt: skip


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _time(text) -> datetime:
    return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)


def _keys(store, env) -> GatewayKeys:
    return GatewayKeys(store, gateway_keys.audit_key(store, env))


def _issue(store, env, uids=(ME,), hours=24, renew_days=30, now=None):
    """A key recorded as mint records one, without the card."""
    keys = _keys(store, env)
    facts = check_agent(store, "CEO")
    now = now or _now()
    presented, record = keys.prepare(
        "CEO", facts["sha256"], list(uids), hours, now + timedelta(days=renew_days),
        facts["not_after"], now,
    )  # fmt: skip
    keys.add(record, "jdoe", now, operator="jdoe", fingerprint="ab" * 32)
    return presented, record


def _log(store):
    return store / "audit" / "sovereign_audit.log"


def _entries(store, *actions):
    found = [json.loads(line) for line in _log(store).read_text().splitlines()]
    return [e for e in found if e["action"] in actions]


def _held(store) -> dict:
    return json.loads(gateway_keys.keys_path(store).read_text())


def _rewrite(store, change) -> None:
    """Change the records in keys.json by hand, as someone with the data
    directory can."""
    held = _held(store)
    change(held["keys"])
    gateway_keys.keys_path(store).write_text(json.dumps(held))


def _refusal(store, env, presented, now=None, uid=ME, keys=None) -> KeyRefused:
    with pytest.raises(KeyRefused) as refused:
        (keys or _keys(store, env)).check_key(presented, now, uid=uid)
    assert str(refused.value) == refused.value.reason in REASONS
    return refused.value


@pytest.fixture(autouse=True)
def no_wait():
    """Fail the test instead of hanging when a read waits on a pipe or a
    lock is never let go."""

    def late(signum, frame):
        raise AssertionError("a read or a lock waited")

    signal.signal(signal.SIGALRM, late)
    signal.alarm(30)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, signal.SIG_DFL)


# -- minting ---------------------------------------------------------------------------


def test_a_minted_key_is_in_its_file_only_and_the_store_holds_its_sha256(
    site, tmp_path, capsys
):
    store, env = site
    assert _mint(tmp_path, env, "--uid", "1001", "--uid", "1000") == 0
    out = capsys.readouterr()
    key_file = tmp_path / "ceo.key"
    assert key_file.stat().st_mode & 0o777 == 0o600
    presented = key_file.read_text()
    assert presented.endswith("\n")
    key_id, secret = KEY.fullmatch(presented.strip()).groups()
    path = gateway_keys.keys_path(store)
    assert path == store / "gateway" / "keys.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    (record,) = _held(store)["keys"]
    manifest = check_agent(store, "CEO")
    minted_at = _time(record["minted_at"])
    assert record == {
        "id": key_id,
        "agent": "CEO",
        "manifest_sha256": manifest["sha256"],
        "uids": [1000, 1001],
        "hours": 24,
        "minted_at": record["minted_at"],
        "not_after": (minted_at + timedelta(hours=24)).strftime(TIME_FORMAT),
        "renew_until": (minted_at + timedelta(days=30)).strftime(TIME_FORMAT),
        "verifier": hashlib.sha256(secret.encode()).hexdigest(),
        "renews": None,
        "state": "active",
        "successor": None,
    }
    # The secret is nowhere but the key file: not in the store, the audit
    # log, or what the command printed.
    for held in (path.read_bytes(), _log(store).read_bytes()):
        assert secret.encode() not in held
    assert secret not in out.out + out.err
    assert out.out.splitlines()[0] == (
        f"key {key_id} minted for CEO by Jane Doe (jdoe), good until "
        f"{record['not_after']}, renewable until {record['renew_until']}: {key_file}"
    )
    (entry,) = _entries(store, "gateway_key_minted")
    assert (entry["actor"], entry["resource"]) == ("jdoe", "CEO")
    assert "mac" in entry
    assert entry["details"] == {
        "key": key_id,
        "manifest": manifest["sha256"],
        "uids": [1000, 1001],
        "not_after": record["not_after"],
        "renew_until": record["renew_until"],
        "record_sha256": gateway_keys.record_sha256(record),
        "operator": "jdoe",
        "fingerprint": manifest["fingerprint"],
        "signed_at": entry["details"]["signed_at"],
        "nonce": entry["details"]["nonce"],
        "signature": entry["details"]["signature"],
        "body_sha256": entry["details"]["body_sha256"],
    }
    assert record["verifier"] not in json.dumps(entry)
    # The entry keeps the card's signature over the key's id and verifier:
    # with the record, anyone can check which card minted the key.
    by = {"user": "jdoe", "name": "Jane Doe", "fingerprint": manifest["fingerprint"]}
    signed = {
        "version": 1, "action": "mint", "agent": "CEO",
        "manifest_sha256": manifest["sha256"], "uids": [1000, 1001], "hours": 24,
        "renew_days": 30, "key": key_id, "verifier": record["verifier"], "by": by,
        "signed_at": entry["details"]["signed_at"], "nonce": entry["details"]["nonce"],
    }  # fmt: skip
    signature = entry["details"]["signature"]
    check_signer(store, by, signature, gateway_keys.mint_message(signed))
    # The entry names what was signed: the record and the entry rebuild it.
    assert entry["details"]["body_sha256"] == (
        hashlib.sha256(gateway_keys.mint_message(signed)).hexdigest()
    )
    with pytest.raises(ManifestError):
        check_signer(
            store, by, signature,
            gateway_keys.mint_message({**signed, "verifier": "0" * 64}),
        )  # fmt: skip
    assert _time(entry["details"]["signed_at"]) >= minted_at
    held = _keys(store, env).check_key(presented.strip(), uid=1000)
    assert held["agent"] == "CEO" and held["uids"] == [1000, 1001]
    assert SovereignDataPlane(str(store)).verify_audit_integrity()


def test_the_key_and_its_id_come_from_the_kernels_generator(monkeypatch):
    asked = []

    def spy(count, environ=None):
        asked.append((count, environ))
        return bytes(range(count))

    monkeypatch.setattr(gateway_keys.rng, "random_bytes", spy)
    env = {"NGARI_FIPS": "1"}
    key_id, secret = gateway_keys.new_key(env)
    assert asked == [(16, env), (32, env)]
    assert key_id == bytes(range(16)).hex()
    assert KEY.fullmatch(f"ngk_{key_id}_{secret}")
    assert "=" not in secret and len(secret) == 43


def test_the_user_ids_of_a_key_are_a_list_of_different_whole_numbers():
    assert gateway_keys.uids_problem([0]) is None
    assert gateway_keys.uids_problem([5, 2**32 - 2]) is None
    for bad in (
        (1000,),
        "1000",
        {1000: 1},
        [],
        [1.0],
        [True],
        [-1],
        [2**32 - 1],
        [3, 3],
    ):
        assert "different user ids" in gateway_keys.uids_problem(bad), bad


def test_reading_the_audit_key_never_makes_one(tmp_path):
    store = tmp_path / "data" / "sovereign"
    (store / "keys").mkdir(parents=True, mode=0o700)
    env = {"NGARI_DATA_DIR": str(tmp_path / "data")}
    with pytest.raises(KeyProviderError):
        gateway_keys.listing(store, env)
    assert gateway_cli.cli(["keys", "list"], env) == 1
    assert list((store / "keys").iterdir()) == []


def test_a_mint_the_card_refuses_is_recorded_and_gives_no_key(site, tmp_path, capsys):
    store, env = site
    (tmp_path / "bad").write_text("000000")
    (tmp_path / "bad").chmod(0o600)
    argv = ("mint", "CEO", "--uid", "1", "--out", str(tmp_path / "ceo.key"))
    assert _gateway(env, *argv, "--pin-file", str(tmp_path / "bad")) == 1
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("warning: the tries left on this card are unknown")
    assert lines[-1].startswith("mint: ")
    assert not (tmp_path / "ceo.key").exists()
    assert not gateway_keys.keys_path(store).exists()
    (entry,) = _entries(store, "gateway_key_mint_refused")
    assert entry["resource"] == "CEO" and entry["details"]["reason"]
    assert "mac" not in entry
    assert _entries(store, "gateway_key_minted") == []
    assert _gateway(env, *argv, "--pin-file", str(tmp_path / "pin")) == 0
    assert SovereignDataPlane(str(store)).verify_audit_integrity()


@pytest.mark.parametrize(
    ("argv", "words"),
    [
        (("--uid", "1000", "--hours", "0"), "--hours must be 1 to 168"),
        (("--uid", "1000", "--hours", "169"), "--hours must be 1 to 168"),
        (("--uid", "1000", "--renew-days", "-1"), "--renew-days must be 0 to 90"),
        (("--uid", "1000", "--renew-days", "91"), "--renew-days must be 0 to 90"),
        (("--uid", "-1"), "different user ids"),
        (("--uid", str(2**32 - 1)), "different user ids"),
        (("--uid", "7", "--uid", "7"), "different user ids"),
        (tuple(a for n in range(17) for a in ("--uid", str(n))), "different user ids"),
        (("--uid", "-1", "--hours", "0"), "different user ids"),
        (("--uid", "1", "--hours", "0", "--renew-days", "99"), "--hours must be"),
    ],
)
def test_a_mint_that_asks_for_too_much_is_refused_ahead_of_the_pin(
    site, tmp_path, capsys, argv, words
):
    store, env = site
    (tmp_path / "pin").unlink()  # reading it would be another error
    assert _mint(tmp_path, env, *argv) == 1
    assert words in capsys.readouterr().err
    assert not (tmp_path / "ceo.key").exists()
    assert _entries(store, "gateway_key_mint_refused", "gateway_key_minted") == []


def test_the_limits_of_a_mint_are_accepted_at_their_edges(site, tmp_path):
    store, env = site
    edge = ("--hours", "168", "--renew-days", "90", "--uid", "0", "--uid")
    assert _mint(tmp_path, env, *edge, str(2**32 - 2)) == 0
    assert _mint(tmp_path, env, "--uid", "5", "--hours", "1", "--renew-days", "0",
                 out="b.key") == 0  # fmt: skip
    many = tuple(a for n in range(16) for a in ("--uid", str(n)))
    assert _mint(tmp_path, env, *many, out="c.key") == 0
    first, second, third = _held(store)["keys"]
    assert first["hours"] == 168 and first["uids"] == [0, 2**32 - 2]
    assert second["renew_until"] == second["minted_at"]
    assert len(third["uids"]) == 16


def test_mint_does_not_write_over_a_file(site, tmp_path, capsys):
    _store, env = site
    (tmp_path / "ceo.key").write_text("kept")
    (tmp_path / "pin").unlink()
    assert _mint(tmp_path, env) == 1
    assert "--out names a file that exists" in capsys.readouterr().err
    assert (tmp_path / "ceo.key").read_text() == "kept"
    assert _mint(tmp_path, env, "--uid", "1", "--renew-days", "99") == 1
    assert "--renew-days must be" in capsys.readouterr().err  # the first problem
    (tmp_path / "ceo.key").unlink()
    (tmp_path / "ceo.key").symlink_to(tmp_path / "nowhere")  # a link to nothing
    assert _mint(tmp_path, env) == 1
    assert "--out names a file that exists" in capsys.readouterr().err
    (tmp_path / "ceo.key").unlink()
    (tmp_path / "ceo.key").write_text("kept")
    with pytest.raises(MigrationError, match="--out names a file that exists"):
        gateway_keys._write_key(tmp_path / "ceo.key", "ngk_x", "--out")
    assert (tmp_path / "ceo.key").read_text() == "kept"


def test_no_key_is_minted_for_an_agent_whose_manifest_does_not_check(
    site, tmp_path, capsys
):
    store, env = site
    (tmp_path / "pin").unlink()  # the manifest is checked first
    assert _mint(tmp_path, env, agent="Nobody") == 1
    assert "mint: NOT SPONSORED (missing)" in capsys.readouterr().err
    suspension_path(store, "CEO").parent.mkdir()
    suspension_path(store, "CEO").write_text("{}")
    assert _mint(tmp_path, env) == 1
    assert "mint: NOT SPONSORED (suspended)" in capsys.readouterr().err
    assert _mint(tmp_path, env, agent="../x") == 1
    assert "an agent name is" in capsys.readouterr().err
    assert not gateway_keys.keys_path(store).exists()


def test_a_key_ends_with_its_agents_manifest_at_the_latest(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, "--replace", "--days", "1") == 0
    assert _mint(tmp_path, env, "--uid", "1000", "--hours", "168") == 0
    (record,) = _held(store)["keys"]
    assert record["not_after"] == check_agent(store, "CEO")["not_after"]
    assert record["hours"] == 168


def _fake_card(monkeypatch, then=lambda: None):
    def signed(store, environ, pin_file, body, agent, refused, **how):
        assert refused == "gateway_key_mint_refused" and how["role"] == "sponsor"
        assert how["message"](body).startswith(b"ngari-gateway-key-v1\0")
        then()
        return {
            "user": "jdoe", "name": "Jane Doe", "fingerprint": "ab" * 32,
            "signed_at": "2026-01-01T00:00:00Z", "nonce": "cd" * 16,
            "signature": "30" * 35,
        }  # fmt: skip

    monkeypatch.setattr(agents_cli, "_signed_by_card", signed)


def test_the_card_signs_for_one_agent_manifest_uids_and_lifetime(site, monkeypatch):
    store, env = site
    seen = []

    def signed(store, environ, pin_file, body, agent, refused, **how):
        seen.append((dict(body), agent, how["purpose"], how["message"](body)))
        raise MigrationError("stop here")

    monkeypatch.setattr(agents_cli, "_signed_by_card", signed)
    drawn = []
    real = GatewayKeys.prepare
    monkeypatch.setattr(
        GatewayKeys, "prepare",
        lambda self, *a, **k: drawn.append(real(self, *a, **k)) or drawn[-1],
    )  # fmt: skip
    with pytest.raises(MigrationError, match="stop here"):
        gateway_keys.mint(store, env, "CEO", [9, 3], 5, 7, "/nonexistent/k", None)
    ((_presented, record),) = drawn  # the key is drawn ahead of the card
    body = {
        "version": 1, "action": "mint", "agent": "CEO",
        "manifest_sha256": check_agent(store, "CEO")["sha256"], "uids": [3, 9],
        "hours": 5, "renew_days": 7, "key": record["id"],
        "verifier": record["verifier"],
    }  # fmt: skip
    message = (
        b"ngari-gateway-key-v1\0"
        + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    )
    assert seen == [(body, "CEO", "mint a gateway key for CEO", message)]
    assert not gateway_keys.keys_path(store).exists()


def test_a_manifest_that_changes_while_the_card_signs_gets_no_key(
    site, tmp_path, monkeypatch
):
    store, env = site
    _fake_card(monkeypatch, lambda: _sponsor(tmp_path, env, "--replace", "--tool", "x"))
    with pytest.raises(MigrationError, match="manifest changed while the card signed"):
        gateway_keys.mint(store, env, "CEO", [1], 24, 30, str(tmp_path / "k"), None)
    assert not (tmp_path / "k").exists()
    assert not gateway_keys.keys_path(store).exists()
    assert _entries(store, "gateway_key_minted") == []


def test_an_agent_suspended_while_the_card_signs_gets_no_key(
    site, tmp_path, monkeypatch
):
    store, env = site

    def suspend():
        suspension_path(store, "CEO").parent.mkdir()
        suspension_path(store, "CEO").write_text("{}")

    _fake_card(monkeypatch, suspend)
    assert _gateway(env, "mint", "CEO", "--uid", "1", "--out", str(tmp_path / "k")) == 1
    assert not (tmp_path / "k").exists()
    assert _entries(store, "gateway_key_minted") == []


def test_mint_and_renew_draw_the_key_under_the_commands_settings(
    site, tmp_path, monkeypatch
):
    store, env = site
    _fake_card(monkeypatch)
    drawn = []
    real = gateway_keys.rng.random_bytes

    def spy(count, environ=None):
        drawn.append(environ)
        return real(count, environ)

    monkeypatch.setattr(gateway_keys.rng, "random_bytes", spy)
    key_file = tmp_path / "k"
    assert _gateway(env, "mint", "CEO", "--uid", str(ME), "--out", str(key_file)) == 0
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert len(drawn) == 4 and all(environ is env for environ in drawn)
    assert len(_held(store)["keys"]) == 2


def test_the_mint_entry_is_written_ahead_of_the_record(site, tmp_path, monkeypatch):
    store, env = site
    _fake_card(monkeypatch)

    def full(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(gateway_keys, "_replace_file", full)
    assert _gateway(env, "mint", "CEO", "--uid", "1", "--out", str(tmp_path / "k")) == 1
    # The entry is there, the record is not, and the key file is removed:
    # an entry with no record lets nothing through.
    assert len(_entries(store, "gateway_key_minted")) == 1
    assert not gateway_keys.keys_path(store).exists()
    assert not (tmp_path / "k").exists()


def test_no_record_is_written_when_the_mint_entry_cannot_be(
    site, tmp_path, monkeypatch
):
    store, env = site
    _fake_card(monkeypatch)

    def broken(*args, **kwargs):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(gateway_keys, "append_audit", broken)
    assert _gateway(env, "mint", "CEO", "--uid", "1", "--out", str(tmp_path / "k")) == 1
    assert not gateway_keys.keys_path(store).exists()
    assert not (tmp_path / "k").exists()


def test_a_key_file_that_cannot_be_synced_is_removed(tmp_path, monkeypatch):
    def full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError, match="No space"):
        gateway_keys._write_key(tmp_path / "k", "ngk_x", "--out")
    assert not (tmp_path / "k").exists()


def test_a_key_file_is_synced_with_its_name(tmp_path, monkeypatch):
    synced = []
    real = gateway_keys._sync_directory
    monkeypatch.setattr(
        gateway_keys, "_sync_directory", lambda d: synced.append(d) or real(d)
    )
    gateway_keys._write_key(tmp_path / "k", "ngk_x", "--out")
    assert synced == [tmp_path]
    assert (tmp_path / "k").read_text() == "ngk_x\n"
    assert (tmp_path / "k").stat().st_mode & 0o777 == 0o600


def test_a_key_file_is_not_written_through_a_link(tmp_path):
    (tmp_path / "k").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(MigrationError, match="names a file that exists"):
        gateway_keys._write_key(tmp_path / "k", "ngk_x", "--out")
    assert not (tmp_path / "elsewhere").exists()


def test_a_store_that_is_full_takes_no_more_keys(site, tmp_path, monkeypatch, capsys):
    store, env = site
    _fake_card(monkeypatch)
    _issue(store, env)
    size = len(gateway_keys.keys_path(store).read_bytes())
    monkeypatch.setattr(gateway_keys, "MAX_BYTES", size + 50)
    assert _gateway(env, "mint", "CEO", "--uid", "1", "--out", str(tmp_path / "k")) == 1
    assert "the gateway key store is full" in capsys.readouterr().err
    assert len(_held(store)["keys"]) == 1 and not (tmp_path / "k").exists()
    monkeypatch.setattr(gateway_keys, "MAX_BYTES", size * 2)
    assert _gateway(env, "mint", "CEO", "--uid", "1", "--out", str(tmp_path / "k")) == 0
    assert len(_held(store)["keys"]) == 2


# -- checking a presented key ------------------------------------------------------


def test_a_key_that_holds_gives_its_agent_manifest_and_uids(site):
    store, env = site
    presented, record = _issue(store, env, uids=(1001, 1000))
    manifest = check_agent(store, "CEO")
    assert _keys(store, env).check_key(presented, _now(), uid=1000) == {
        "key": record["id"],
        "agent": "CEO",
        "manifest_sha256": manifest["sha256"],
        "uids": [1000, 1001],
        "not_after": record["not_after"],
        "renew_until": record["renew_until"],
        "sponsored_until": manifest["not_after"],
    }


@pytest.mark.parametrize(
    "change",
    [
        lambda key: None,
        lambda key: "",
        lambda key: key.encode(),
        lambda key: key + "\n",
        lambda key: " " + key,
        lambda key: key + "A",
        lambda key: key[:-1],
        lambda key: "NGK" + key[3:],
        lambda key: key.replace("ngk_", "ngx_"),
        lambda key: key[:4] + key[4:36].upper() + key[36:],
        lambda key: key[:4] + "g" + key[5:],
        lambda key: key[:-1] + "=",
        lambda key: key[:-1] + "é",
        lambda key: [key],
    ],
)
def test_a_string_that_is_not_a_key_is_refused_as_malformed(site, change):
    store, env = site
    presented, _ = _issue(store, env)
    refused = _refusal(store, env, change(presented))
    assert refused.reason == "malformed" and refused.key is None


def test_a_wrong_secret_and_an_unknown_id_are_refused_alike(site):
    store, env = site
    presented, _record = _issue(store, env)
    key_id, secret = KEY.fullmatch(presented).groups()
    other = "A" + secret[1:] if secret[0] != "A" else "B" + secret[1:]
    refused = _refusal(store, env, f"ngk_{key_id}_{other}")
    assert refused.reason == "bad key" and refused.key is None
    unknown = "0" * 32 if key_id != "0" * 32 else "1" * 32
    refused = _refusal(store, env, f"ngk_{unknown}_{secret}")
    assert refused.reason == "bad key" and refused.key is None


def test_the_secret_is_compared_in_constant_time_for_known_and_unknown_ids(
    site, monkeypatch
):
    store, env = site
    presented, record = _issue(store, env)
    key_id, secret = KEY.fullmatch(presented).groups()
    keys = _keys(store, env)
    keys.records()  # read now: checking the log's MACs compares digests too
    real, calls = gateway_keys.hmac.compare_digest, []

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(gateway_keys.hmac, "compare_digest", spy)
    given = hashlib.sha256(secret.encode()).hexdigest()
    assert keys.check_key(presented, uid=ME)["key"] == key_id
    assert calls == [(given, record["verifier"])]
    assert _refusal(store, env, f"ngk_{'0' * 32}_{secret}", keys=keys).key is None
    assert calls[1:] == [(given, "0" * 64)]
    wrong = secret[:-1] + ("A" if secret[-1] != "A" else "B")
    _refusal(store, env, f"ngk_{key_id}_{wrong}", keys=keys)
    assert calls[2:] == [
        (hashlib.sha256(wrong.encode()).hexdigest(), record["verifier"])
    ]
    # A record whose verifier is the stand-in still matches no unknown id.
    monkeypatch.setattr(gateway_keys.hmac, "compare_digest", lambda a, b: True)
    refused = _refusal(store, env, f"ngk_{'0' * 32}_{secret}", keys=keys)
    assert refused.reason == "bad key"


def test_a_key_is_refused_from_the_moment_it_ends(site):
    store, env = site
    presented, record = _issue(store, env, hours=2)
    ends = _time(record["not_after"])
    assert ends - _now() <= timedelta(hours=2)
    keys = _keys(store, env)
    assert keys.check_key(presented, ends - timedelta(seconds=1), uid=ME)["key"]
    for now in (ends, ends + timedelta(days=1)):
        refused = _refusal(store, env, presented, now)
        assert refused.reason == "expired" and refused.key == record["id"]


def test_check_key_takes_the_time_now_when_given_none(site):
    store, env = site
    past = _now() - timedelta(hours=30)
    presented, record = _issue(store, env, now=past)
    assert _refusal(store, env, presented).reason == "expired"
    assert record["not_after"] == (past + timedelta(hours=24)).strftime(TIME_FORMAT)


@pytest.mark.parametrize(
    "now",
    [
        "2026-01-01T00:00:00Z",
        0,
        1.5,
        True,
        [],
        datetime(2026, 1, 1, tzinfo=timezone.utc).replace(tzinfo=None),
        datetime.now(timezone.utc).date(),
    ],
)
def test_a_time_that_is_not_a_moment_is_refused(site, now):
    store, env = site
    presented, _record = _issue(store, env)
    refused = _refusal(store, env, presented, now)
    assert refused.reason == "clock" and refused.key is None


def test_a_clock_set_back_before_the_minting_is_refused(site):
    store, env = site
    presented, record = _issue(store, env)
    minted = _time(record["minted_at"])
    keys = _keys(store, env)
    assert keys.check_key(presented, minted, uid=ME)["key"] == record["id"]
    refused = _refusal(store, env, presented, minted - timedelta(seconds=1))
    assert refused.reason == "clock" and refused.key == record["id"]
    # Another time zone names the same moment.
    east = minted.astimezone(timezone(timedelta(hours=5)))
    assert keys.check_key(presented, east, uid=ME)["key"] == record["id"]
    # A revoked key is refused as revoked whatever the time.
    _rewrite(store, lambda keys: keys[0].update(state="revoked"))
    early = minted - timedelta(days=1)
    assert _refusal(store, env, presented, early).reason == "revoked"


def test_a_key_is_dated_in_utc_whatever_the_time_zone_given(site):
    store, env = site
    facts = check_agent(store, "CEO")
    east = datetime(2026, 1, 1, 5, 0, tzinfo=timezone(timedelta(hours=5)))
    _presented, record = _keys(store, env).prepare(
        "CEO", facts["sha256"], [ME], 2, east + timedelta(days=1),
        facts["not_after"], east,
    )  # fmt: skip
    assert record["minted_at"] == "2026-01-01T00:00:00Z"
    assert record["not_after"] == "2026-01-01T02:00:00Z"
    assert record["renew_until"] == "2026-01-02T00:00:00Z"
    with pytest.raises(ValueError, match="time zone"):
        _keys(store, env).prepare(
            "CEO", facts["sha256"], [ME], 2, east, facts["not_after"],
            east.replace(tzinfo=None),
        )  # fmt: skip
    with pytest.raises(ValueError, match="time zone"):
        _keys(store, env).prepare(
            "CEO", facts["sha256"], [ME], 2, east.replace(tzinfo=None),
            facts["not_after"], east,
        )  # fmt: skip


def test_a_revoked_key_is_refused_and_revoking_needs_no_card_and_no_key(
    site, tmp_path, capsys
):
    store, env = site
    presented, record = _issue(store, env)
    kept, _ = _issue(store, env)
    # No card, no PIN and no master key: only the data directory.
    (store / "keys" / "master.key").rename(tmp_path / "master.key")
    bare = {"NGARI_DATA_DIR": env["NGARI_DATA_DIR"]}
    assert _gateway(bare, "revoke", record["id"]) == 0
    assert f"key {record['id']} of CEO revoked" in capsys.readouterr().out
    (tmp_path / "master.key").rename(store / "keys" / "master.key")
    refused = _refusal(store, env, presented)
    assert refused.reason == "revoked" and refused.key == record["id"]
    assert _keys(store, env).check_key(kept, uid=ME)["agent"] == "CEO"
    (entry,) = _entries(store, "gateway_key_revoked")
    assert (entry["actor"], entry["resource"]) == ("operator", "CEO")
    assert entry["details"] == {"key": record["id"], "reason": "operator"}
    assert "mac" not in entry
    assert "gateway_key_revoked" in data_plane.KEYLESS_ACTIONS
    assert "gateway_key_mint_refused" in data_plane.KEYLESS_ACTIONS
    assert "gateway_key_minted" not in data_plane.KEYLESS_ACTIONS
    assert SovereignDataPlane(str(store)).verify_audit_integrity()
    assert "needs no card" in DOC and "whoever can write the data directory" in DOC


def test_a_revocation_in_the_file_or_in_the_log_alone_is_enough(site):
    store, env = site
    presented, record = _issue(store, env)
    _rewrite(store, lambda keys: keys[0].update(state="revoked"))
    assert _refusal(store, env, presented).reason == "revoked"
    # Read with the audit key, a revocation only the file holds is written
    # to the log, so putting the file back does not bring the key back.
    (entry,) = _entries(store, "gateway_key_revoked")
    assert (entry["actor"], entry["resource"]) == ("kernel", "CEO")
    assert entry["details"] == {"key": record["id"], "reason": "file"}
    assert "mac" in entry
    _rewrite(store, lambda keys: keys[0].update(state="active"))
    assert _refusal(store, env, presented).reason == "revoked"
    assert len(_entries(store, "gateway_key_revoked")) == 1
    assert SovereignDataPlane(str(store)).verify_audit_integrity()
    other, kept = _issue(store, env)
    append_audit(
        _log(store), "gateway_key_revoked", "operator", "CEO",
        {"key": kept["id"], "reason": "operator"},
    )  # fmt: skip
    assert _held(store)["keys"][1]["state"] == "active"
    assert _refusal(store, env, other).reason == "revoked"


def test_a_store_read_without_the_audit_key_writes_nothing(site, tmp_path):
    store, env = site
    first, _record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    _rewrite(
        store,
        lambda keys: keys.append({**keys[0], "id": "c" * 32, "successor": None}),
    )
    size = _log(store).stat().st_size
    for _ in range(2):
        assert GatewayKeys(store, None).records()
    assert _log(store).stat().st_size == size  # no `file` entry for any key
    assert _keys(store, env).check_key(second, uid=ME)["agent"] == "CEO"


def test_a_retired_state_only_the_file_holds_revokes_the_key(site):
    store, env = site
    presented, record = _issue(store, env)
    other, kept = _issue(store, env)
    _rewrite(store, lambda keys: keys[0].update(state="retired", successor=kept["id"]))
    # No keyed entry names that renewal: the key is revoked, and so is the
    # key the file names after it.
    assert _refusal(store, env, presented).reason == "revoked"
    assert _refusal(store, env, other).reason == "revoked"
    (entry,) = _entries(store, "gateway_key_revoked")
    assert entry["details"] == {"key": record["id"], "reason": "file"}
    _rewrite(store, lambda keys: keys[0].update(state="active", successor=None))
    assert _refusal(store, env, presented).reason == "revoked"
    assert _keys(store, env).check_key(other, uid=ME)["key"] == kept["id"]


def test_revoke_says_so_when_there_is_nothing_to_revoke(site, capsys):
    store, env = site
    # An id in no record: its revocation is recorded all the same, so a
    # record put on file later does not count.
    assert _gateway(env, "revoke", "0" * 32) == 0  # a store with no key yet
    shown = f"key {'0' * 32} is in no record; its revocation is recorded\n"
    assert capsys.readouterr().out == shown
    assert not gateway_keys.keys_path(store).exists()
    (entry,) = _entries(store, "gateway_key_revoked")
    assert (entry["actor"], entry["resource"]) == ("operator", "-")
    assert entry["details"] == {"key": "0" * 32, "reason": "operator"}
    presented, record = _issue(store, env)
    assert _gateway(env, "revoke", "1" * 32) == 0
    assert capsys.readouterr().out == shown.replace("0" * 32, "1" * 32)
    _rewrite(store, lambda keys: keys.append({**record, "id": "1" * 32}))
    assert _keys(store, env).records()["1" * 32]["state"] == "revoked"
    _rewrite(store, lambda keys: keys.pop())
    assert len(_entries(store, "gateway_key_revoked")) == 2
    for bad in ("xyz", record["id"].upper(), record["id"] + "0", presented):
        assert _gateway(env, "revoke", bad) == 1
        err = capsys.readouterr().err
        assert "a key id is 32 hex digits" in err and presented not in err
    with pytest.raises(MigrationError, match="a key id is 32 hex digits"):
        gateway_keys.revoke(store, None)
    assert len(_entries(store, "gateway_key_revoked")) == 2
    assert _gateway(env, "revoke", record["id"]) == 0
    written = gateway_keys.keys_path(store).stat()
    assert _gateway(env, "revoke", record["id"]) == 0
    assert f"key {record['id']} is revoked already" in capsys.readouterr().out
    assert len(_entries(store, "gateway_key_revoked")) == 3
    again = gateway_keys.keys_path(store).stat()  # nothing changed: not replaced
    assert (again.st_ino, again.st_mtime_ns) == (written.st_ino, written.st_mtime_ns)


def test_revoke_records_a_revocation_the_log_does_not_hold(site, capsys):
    store, env = site
    _presented, record = _issue(store, env)
    _rewrite(store, lambda keys: keys[0].update(state="revoked"))
    assert _gateway(env, "revoke", record["id"]) == 0
    assert "is revoked already" in capsys.readouterr().out
    (entry,) = _entries(store, "gateway_key_revoked")
    assert entry["details"] == {"key": record["id"], "reason": "operator"}


def test_a_suspended_agents_key_does_not_work_until_it_is_resumed(site):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    suspension_path(store, "CEO").parent.mkdir()
    suspension_path(store, "CEO").write_text("{}")
    refused = _refusal(store, env, presented, keys=keys)
    assert refused.reason == "suspended" and refused.key == record["id"]
    assert _held(store)["keys"][0]["state"] == "active"  # the key is kept
    suspension_path(store, "CEO").unlink()
    assert keys.check_key(presented, uid=ME)["agent"] == "CEO"


def test_a_paused_agents_key_is_refused_as_paused_until_a_person_releases_it(site):
    from core.kernel.data_plane.agent_manifest import pause_path

    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    pause_path(store, "CEO").parent.mkdir(parents=True)
    pause_path(store, "CEO").write_text("{}")
    refused = _refusal(store, env, presented, keys=keys)
    assert refused.reason == "paused" and refused.key == record["id"]
    assert _held(store)["keys"][0]["state"] == "active"  # the key is kept
    pause_path(store, "CEO").unlink()
    assert keys.check_key(presented, uid=ME)["agent"] == "CEO"


def test_a_key_does_not_outlive_the_manifest_it_was_minted_under(
    site, tmp_path, monkeypatch
):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    kept = manifest_path(store, "CEO").read_bytes()
    manifest_path(store, "CEO").unlink()
    refused = _refusal(store, env, presented, keys=keys)
    assert refused.reason == "not sponsored" and refused.key == record["id"]
    manifest_path(store, "CEO").write_bytes(kept)
    assert keys.check_key(presented, uid=ME)["agent"] == "CEO"
    # The manifest's own dates count at the time the key is checked.
    ends = _time(check_agent(store, "CEO")["not_after"])
    _rewrite(
        store,
        lambda held: held[0].update(
            not_after=(ends + timedelta(days=9)).strftime(TIME_FORMAT)
        ),
    )
    append_audit(
        _log(store), "gateway_key_minted", "jdoe", "CEO",
        {"key": record["id"],
         "record_sha256": gateway_keys.record_sha256(_held(store)["keys"][0])},
        gateway_keys.audit_key(store, env),
    )  # fmt: skip
    assert (
        keys.check_key(presented, ends - timedelta(seconds=1), uid=ME)["agent"] == "CEO"
    )
    late = _refusal(store, env, presented, ends + timedelta(seconds=1), keys=keys)
    assert late.reason == "not sponsored"
    # A new manifest for the same agent: the key is for the earlier one.
    assert _sponsor(tmp_path, env, "--replace", "--tool", "search") == 0
    refused = _refusal(store, env, presented, keys=keys)
    assert refused.reason == "superseded" and refused.key == record["id"]

    def broken(store, agent, now=None):
        raise RuntimeError("the check itself failed")

    monkeypatch.setattr(gateway_keys, "check_agent", broken)
    refused = _refusal(store, env, presented, keys=keys)
    assert refused.reason == "not sponsored" and refused.key == record["id"]


def test_a_record_counts_only_with_its_keyed_mint_entry(site, tmp_path):
    store, env = site
    presented, record = _issue(store, env)
    mac_key = gateway_keys.audit_key(store, env)
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    # Without the audit key nothing can be checked, so nothing counts.
    refused = _refusal(store, env, presented, keys=GatewayKeys(store, None))
    assert refused.reason == "not recorded" and refused.key == record["id"]
    # Under another key no MAC in the log checks: the log does not hold.
    other = GatewayKeys(store, b"k" * len(mac_key))
    assert _refusal(store, env, presented, keys=other).reason == "log broken"
    # The record changed in the file: the entry is for other fields.
    _rewrite(store, lambda keys: keys[0].update(uids=[ME, ME + 1]))
    assert _refusal(store, env, presented).reason == "not recorded"
    _rewrite(store, lambda keys: keys[0].update(uids=[ME]))
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    # The log cut short of the entry, and no log at all.
    log = _log(store)
    lines = log.read_bytes().splitlines(keepends=True)
    assert b"gateway_key_minted" in lines[-1]
    log.write_bytes(b"".join(lines[:-1]))
    assert _refusal(store, env, presented).reason == "not recorded"
    log.unlink()
    assert _refusal(store, env, presented).reason == "not recorded"


def test_a_mint_entry_anyone_could_append_vouches_for_no_record(site):
    store, env = site
    facts = check_agent(store, "CEO")
    now = _now()
    presented, record = _keys(store, env).prepare(
        "CEO", facts["sha256"], [ME], 24, now, facts["not_after"], now
    )
    forged = {**record, "id": "f" * 32}
    path = gateway_keys.keys_path(store)
    path.parent.mkdir(mode=0o700)
    path.write_text(json.dumps({"version": 1, "keys": [forged]}))
    # Ahead of any keyed entry, a mint entry without a MAC is history the
    # chain takes, and it vouches for nothing.
    details = {"key": forged["id"], "record_sha256": gateway_keys.record_sha256(forged)}
    append_audit(_log(store), "gateway_key_minted", "jdoe", "CEO", details)
    secret = KEY.fullmatch(presented).group(2)
    refused = _refusal(store, env, f"ngk_{forged['id']}_{secret}")
    assert refused.reason == "not recorded"
    # The same entry under the audit key vouches; one without the record's
    # SHA-256, or under another action, does not.
    mac_key = gateway_keys.audit_key(store, env)
    for action, shown in (
        ("gateway_key_minted", {"key": forged["id"], "record_sha256": ["x"]}),
        ("gateway_key_minted", {"key": forged["id"]}),
        ("gateway_key_other", details),
        ("gateway_key_minted", {**details, "key": 7}),
    ):
        append_audit(_log(store), action, "jdoe", "CEO", shown, mac_key)
        assert _refusal(store, env, f"ngk_{forged['id']}_{secret}").reason == (
            "not recorded"
        )
    append_audit(_log(store), "gateway_key_minted", "jdoe", "CEO", details, mac_key)
    assert (
        _keys(store, env).check_key(f"ngk_{forged['id']}_{secret}", uid=ME)["key"]
        == "f" * 32
    )
    # After a keyed entry, one without a MAC breaks the chain's rules.
    append_audit(_log(store), "gateway_key_minted", "jdoe", "CEO", details)
    refused = _refusal(store, env, f"ngk_{forged['id']}_{secret}")
    assert refused.reason == "log broken" and refused.key is None


def test_a_key_is_refused_from_a_user_id_it_does_not_name(site):
    store, env = site
    presented, record = _issue(store, env, uids=(1000, 1001))
    keys = _keys(store, env)
    held = keys.check_key(presented, uid=1001)
    assert held["uids"] == [1000, 1001]
    held["uids"].append(0)  # the caller's list is its own
    assert keys.check_key(presented, uid=1001)["uids"] == [1000, 1001]
    for uid in (0, 1002, "1000", None, 1000.0, [1000]):
        refused = _refusal(store, env, presented, uid=uid, keys=keys)
        assert refused.reason == "wrong uid" and refused.key == record["id"]
    # The user id is asked for every time: there is no default.
    with pytest.raises(TypeError):
        keys.check_key(presented)
    with pytest.raises(TypeError):
        keys.check_key(presented, None, 1000)
    # Only an int is a user id: True is not 1, nor False 0.
    small, held = _issue(store, env, uids=(0, 1))
    for uid in (True, False, 1.0, 0.0):
        assert _refusal(store, env, small, uid=uid, keys=keys).reason == "wrong uid"
    assert keys.check_key(small, uid=0)["key"] == held["id"]


def test_the_first_thing_that_does_not_hold_is_the_reason(site):
    store, env = site
    presented, _record = _issue(store, env)
    key_id, _secret = KEY.fullmatch(presented).groups()
    late = _now() + timedelta(days=2)
    suspension_path(store, "CEO").parent.mkdir()
    suspension_path(store, "CEO").write_text("{}")
    assert _refusal(store, env, presented, uid=5).reason == "wrong uid"
    assert _refusal(store, env, presented, late, uid=5).reason == "expired"
    _rewrite(store, lambda keys: keys[0].update(state="revoked"))
    assert _refusal(store, env, presented, late, uid=5).reason == "revoked"
    assert _refusal(store, env, presented, keys=GatewayKeys(store, None)).reason == (
        "not recorded"
    )
    assert _refusal(store, env, f"ngk_{key_id}_{'A' * 43}", late).reason == "bad key"
    gateway_keys.keys_path(store).write_text("{")
    assert _refusal(store, env, presented).reason == "store unreadable"
    assert _refusal(store, env, presented + "!").reason == "malformed"


# -- a store that cannot be read -------------------------------------------------------


def _good(store) -> dict:
    return json.loads(json.dumps(_held(store)["keys"][0]))


@pytest.mark.parametrize(
    "damage",
    [
        lambda r: r.pop("renews"),
        lambda r: r.update(extra=1),
        lambda r: r.update(id="g" * 32),
        lambda r: r.update(id=7),
        lambda r: r.update(manifest_sha256="a" * 63),
        lambda r: r.update(verifier="A" * 64),
        lambda r: r.update(verifier=None),
        lambda r: r.update(agent="../x"),
        lambda r: r.update(uids=[]),
        lambda r: r.update(uids="1000"),
        lambda r: r.update(uids=[True]),
        lambda r: r.update(uids=[1.0]),
        lambda r: r.update(uids=[-1]),
        lambda r: r.update(uids=[2**32 - 1]),
        lambda r: r.update(uids=[4, 4]),
        lambda r: r.update(uids=list(range(17))),
        lambda r: r.update(hours=0),
        lambda r: r.update(hours=169),
        lambda r: r.update(hours=24.0),
        lambda r: r.update(hours=True),
        lambda r: r.update(minted_at="yesterday"),
        lambda r: r.update(not_after=None),
        lambda r: r.update(renew_until="2026-13-01T00:00:00Z"),
        lambda r: r.update(state="fine"),
        lambda r: r.update(renews="x"),
        lambda r: r.update(renews=7),
        lambda r: r.update(successor="A" * 32),
    ],
)
def test_one_record_that_is_not_well_formed_stops_every_key(site, damage):
    store, env = site
    presented, _ = _issue(store, env)
    other, _ = _issue(store, env)
    _rewrite(store, lambda keys: damage(keys[1]))
    for key in (presented, other):
        assert _refusal(store, env, key).reason == "store unreadable"


@pytest.mark.parametrize(
    "content",
    [
        b"", b"not json", b"[]", b"7", b'"keys"', b'{"version": 1}',
        b'{"version": 1, "keys": {}}',
        b'{"version": 2, "keys": []}', b'{"version": true, "keys": []}',
        b'{"version": 1, "keys": [], "more": 1}', b'{"version": 1, "keys": [7]}',
        b"[" * 100000,
    ],
)  # fmt: skip
def test_a_file_that_is_not_a_key_store_stops_every_key(site, content):
    store, env = site
    presented, _ = _issue(store, env)
    gateway_keys.keys_path(store).write_bytes(content)
    assert _refusal(store, env, presented).reason == "store unreadable"


def test_the_same_id_twice_and_a_file_too_large_stop_every_key(site, monkeypatch):
    store, env = site
    presented, _ = _issue(store, env)
    _rewrite(store, lambda keys: keys.append(dict(keys[0])))
    assert _refusal(store, env, presented).reason == "store unreadable"
    _rewrite(store, lambda keys: keys.pop())
    assert _keys(store, env).check_key(presented, uid=ME)
    size = gateway_keys.keys_path(store).stat().st_size
    monkeypatch.setattr(gateway_keys, "MAX_BYTES", size)
    assert _keys(store, env).check_key(presented, uid=ME)
    monkeypatch.setattr(gateway_keys, "MAX_BYTES", size - 1)
    assert _refusal(store, env, presented).reason == "store unreadable"
    # Too large by blank bytes alone: what fits would parse.
    path = gateway_keys.keys_path(store)
    path.write_bytes(path.read_bytes() + b" " * 10)
    monkeypatch.setattr(gateway_keys, "MAX_BYTES", size + 5)
    assert _refusal(store, env, presented).reason == "store unreadable"
    assert _gateway(env, "list") == 1
    monkeypatch.setattr(gateway_keys, "MAX_BYTES", size + 10)
    assert _keys(store, env).check_key(presented, uid=ME)


def test_keys_json_as_a_pipe_a_link_or_a_directory_is_refused_at_once(
    site, tmp_path, no_wait
):
    store, env = site
    presented, _ = _issue(store, env)
    path = gateway_keys.keys_path(store)
    kept = path.read_bytes()
    path.unlink()
    os.mkfifo(path)
    open_at_first = len(os.listdir("/proc/self/fd"))
    keys = _keys(store, env)
    for _ in range(3):
        assert _refusal(store, env, presented, keys=keys).reason == "store unreadable"
    assert len(os.listdir("/proc/self/fd")) == open_at_first
    for command in (("list",), ("revoke", "0" * 32)):
        assert _gateway(env, *command) == 1
    (tmp_path / "ceo.key").write_text(presented + "\n")
    assert _gateway(env, "renew", "--key-file", str(tmp_path / "ceo.key")) == 1
    assert stat.S_ISFIFO(path.lstat().st_mode)  # it is not moved or read
    path.unlink()
    (tmp_path / "real.json").write_bytes(kept)
    path.symlink_to(tmp_path / "real.json")
    assert _refusal(store, env, presented).reason == "store unreadable"
    path.unlink()
    path.mkdir()
    assert _refusal(store, env, presented).reason == "store unreadable"
    path.rmdir()
    assert _refusal(store, env, presented).reason == "bad key"  # no file: no keys
    path.write_bytes(kept)
    assert _keys(store, env).check_key(presented, uid=ME)


def test_an_audit_log_that_is_a_pipe_is_refused_at_once(site, tmp_path, no_wait):
    store, env = site
    presented, _record = _issue(store, env)
    log = _log(store)
    log.rename(tmp_path / "log")
    os.mkfifo(log)
    assert _refusal(store, env, presented).reason == "log unreadable"
    with pytest.raises(KeyRefused, match="log unreadable"):
        _keys(store, env)._log_facts()
    log.unlink()
    log.mkdir()
    assert _refusal(store, env, presented).reason == "log unreadable"
    log.rmdir()
    (tmp_path / "log").rename(log)
    assert _keys(store, env).check_key(presented, uid=ME)


def test_a_key_file_that_is_a_pipe_is_refused_at_once(site, tmp_path, no_wait, capsys):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = tmp_path / "ceo.key"
    os.mkfifo(key_file)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert "renew: cannot read --key-file" in capsys.readouterr().err
    key_file.unlink()
    key_file.write_text(presented + "\n")
    os.mkfifo(tmp_path / "ceo.key.next")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert "renew: cannot read the waiting successor" in capsys.readouterr().err
    assert key_file.read_text() == presented + "\n"
    assert _keys(store, env).check_key(presented, uid=ME)


def test_the_log_is_read_on_from_where_it_stopped_and_only_when_it_changed(
    site, monkeypatch
):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    reads = []
    real = gateway_keys._Lines
    monkeypatch.setattr(
        gateway_keys, "_Lines", lambda f, size: reads.append(size) or real(f, size)
    )
    parsed = []
    real_parse = gateway_keys._parse
    monkeypatch.setattr(
        gateway_keys, "_parse", lambda data: parsed.append(1) or real_parse(data)
    )
    for _ in range(3):
        assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    log = _log(store)
    assert reads == [log.stat().st_size]
    assert len(parsed) == 2  # keys.json checked once and its records made once
    # An entry appended: only what was appended is read.
    size = log.stat().st_size
    append_audit(log, "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env))
    assert keys.check_key(presented, uid=ME)
    assert reads[1:] == [log.stat().st_size - size]
    # keys.json written again with the same bytes: the log is not read.
    path = gateway_keys.keys_path(store)
    path.write_bytes(path.read_bytes())
    assert keys.check_key(presented, uid=ME)
    assert len(reads) == 2
    # The log changed in place at the same size: it is read again whole.
    os.utime(log, ns=(log.stat().st_atime_ns, log.stat().st_mtime_ns + 10**9))
    assert keys.check_key(presented, uid=ME)
    assert reads[2:] == [log.stat().st_size]
    # Another file put in the log's place, the same entries and one more:
    # it is read whole.
    copy = log.with_name("copy")
    copy.write_bytes(log.read_bytes())
    append_audit(copy, "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env))
    copy.replace(log)
    assert keys.check_key(presented, uid=ME)
    assert reads[3:] == [log.stat().st_size]
    path.unlink()
    assert _refusal(store, env, presented, keys=keys).reason == "bad key"


def _during_the_next_read(monkeypatch, act):
    """Call act(lines) inside the next reads of the log, after its size was
    taken; act may change the log or give back other lines."""
    real = gateway_keys._check_entries

    def checking(lines, chain, mac_key):
        return real(act(lines) or lines, chain, mac_key)

    monkeypatch.setattr(gateway_keys, "_check_entries", checking)


def test_a_log_that_shrinks_during_a_read_is_read_again_whole(site, monkeypatch):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    log = _log(store)
    assert keys.check_key(presented, uid=ME)
    with log.open("ab") as f:
        f.write(b'{"torn": "' + b"x" * 4000)  # a tail a crash cut short
    calls = []

    def set_aside(lines):
        # As an append does: the tail goes and an entry shorter than it
        # comes; the read ends ahead of the size it took.
        if not calls:
            os.truncate(log, log.stat().st_size - 4010)
            append_audit(log, "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env))
        calls.append(1)

    with monkeypatch.context() as patch:
        _during_the_next_read(patch, set_aside)
        assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    assert len(calls) == 2  # the read, and the read again whole
    # The log grows past the size first taken: the store reads on.
    for _ in range(12):
        append_audit(log, "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env))
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    assert _gateway(env, "revoke", record["id"]) == 0
    assert _refusal(store, env, presented, keys=keys).reason == "revoked"


def test_a_log_cut_at_a_line_during_a_read_is_read_again_whole(site, monkeypatch):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    log = _log(store)
    assert keys.check_key(presented, uid=ME)
    large = {"note": "x" * 20000}  # past what one buffered read holds
    append_audit(log, "agent_sponsored", "jdoe", "CEO", large, _mac(store, env))
    kept = log.read_bytes()
    append_audit(log, "agent_sponsored", "jdoe", "CEO", large, _mac(store, env))
    calls = []

    def cut(lines):
        # The last entry goes whole while the store reads: its read ends
        # at a line, ahead of the size it took.
        if not calls:
            log.write_bytes(kept)
        calls.append(1)

    with monkeypatch.context() as patch:
        _during_the_next_read(patch, cut)
        assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    assert len(calls) == 2
    for _ in range(3):
        append_audit(log, "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env))
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]


def test_a_log_that_keeps_changing_during_reads_is_refused(site, monkeypatch):
    store, env = site
    presented, _record = _issue(store, env)
    log = _log(store)

    def cut(lines):
        os.truncate(log, log.stat().st_size - 5)

    _during_the_next_read(monkeypatch, cut)
    assert _refusal(store, env, presented).reason == "log unreadable"


def test_a_read_that_fails_midway_keeps_nothing_of_it(site, monkeypatch):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    assert keys.check_key(presented, uid=ME)
    for _ in range(3):
        append_audit(
            _log(store), "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env)
        )

    def failing(lines):
        def some():
            for n, line in enumerate(lines):
                if n == 2:
                    raise OSError(5, "Input/output error")
                yield line

        return some()

    with monkeypatch.context() as patch:
        _during_the_next_read(patch, failing)
        assert _refusal(store, env, presented, keys=keys).reason == "log unreadable"
    # The next read starts where the last good one stopped.
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    append_audit(_log(store), "agent_sponsored", "jdoe", "CEO", {}, _mac(store, env))
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]


def test_keyless_renewal_and_mint_entries_after_keyed_ones_break_the_log(site):
    store, env = site
    presented, record = _issue(store, env)
    log = _log(store)
    whole = log.read_bytes()
    assert "gateway_key_renewed" not in data_plane.KEYLESS_ACTIONS
    assert "gateway_key_minted" not in data_plane.KEYLESS_ACTIONS
    for action, details in (
        ("gateway_key_renewed", {"key": record["id"], "successor": "e" * 32}),
        ("gateway_key_minted", {"key": "e" * 32, "record_sha256": "0" * 64}),
    ):
        log.write_bytes(whole)
        append_audit(log, action, "agent:CEO", "CEO", details)
        assert _refusal(store, env, presented).reason == "log broken"


def test_a_read_stops_at_the_size_it_took(tmp_path):
    log = tmp_path / "log"
    log.write_bytes(b"first line\nsecond line\n")
    with log.open("rb") as f:
        lines = gateway_keys._Lines(f, len(b"first line\nsec"))
        assert list(lines) == [b"first line\n", b"sec"]


def test_a_last_entry_without_its_newline_is_read(site):
    store, env = site
    presented, record = _issue(store, env)
    assert _gateway(env, "revoke", record["id"]) == 0
    log = _log(store)
    log.write_bytes(log.read_bytes().rstrip(b"\n"))
    assert _refusal(store, env, presented).reason == "revoked"


def test_an_entry_whose_action_is_not_text_breaks_the_log(site):
    store, env = site
    presented, _record = _issue(store, env)
    log = _log(store)
    lines = log.read_bytes().splitlines(keepends=True)
    entry = json.loads(lines[0])
    entry["action"] = ["gateway_key_revoked"]
    entry["hash"] = SovereignDataPlane._entry_hash(entry)
    lines[0] = json.dumps(entry).encode() + b"\n"
    log.write_bytes(b"".join(lines))
    assert _refusal(store, env, presented).reason == "log broken"


def _mac(store, env):
    return gateway_keys.audit_key(store, env)


def test_key_entries_that_name_no_key_change_nothing(site):
    store, env = site
    presented, record = _issue(store, env)
    other, kept = _issue(store, env)
    mac_key = gateway_keys.audit_key(store, env)
    shown = [
        ("gateway_key_revoked", {"key": 7}),
        ("gateway_key_revoked", {"key": [record["id"]]}),
        ("gateway_key_revoked", {"key": record["id"].upper()}),
        ("gateway_key_renewed", {"key": record["id"]}),
        ("gateway_key_renewed", {"key": record["id"], "successor": 7}),
        ("gateway_key_renewed", {"key": record["id"], "successor": "x"}),
        ("gateway_key_minted", {"key": "f" * 32, "renews": "x"}),
        ("gateway_key_minted", {"key": "f" * 32, "renews": [record["id"]]}),
        ("gateway_key_minted", {"key": "f" * 32, "record_sha256": ["x"]}),
        ("other", {"key": record["id"], "note": "gateway_key_revoked"}),
    ]
    for action, details in shown:
        append_audit(_log(store), action, "kernel", "CEO", details, mac_key)
    keys = _keys(store, env)
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    assert keys.check_key(other, uid=ME)["key"] == kept["id"]
    assert keys.records()[record["id"]]["successor"] is None
    assert SovereignDataPlane(str(store)).verify_audit_integrity()


def test_a_log_whose_chain_does_not_hold_stops_every_key(site):
    store, env = site
    presented, record = _issue(store, env)
    other, kept = _issue(store, env)
    assert _gateway(env, "revoke", record["id"]) == 0
    _issue(store, env)  # a keyed entry after the revocation
    log = _log(store)
    whole = log.read_bytes()
    lines = whole.splitlines(keepends=True)
    (cut,) = [n for n, x in enumerate(lines) if b"gateway_key_revoked" in x]
    # The revocation taken out of the middle and the record set back: the
    # chain breaks, and no key is let through, whatever the file says.
    log.write_bytes(b"".join(lines[:cut] + lines[cut + 1 :]))
    _rewrite(store, lambda keys: keys[0].update(state="active"))
    for key in (presented, other):
        refused = _refusal(store, env, key)
        assert refused.reason == "log broken" and refused.key is None
    assert _gateway(env, "list") == 1
    # So does an entry changed in place, its hash or its MAC.
    entry = json.loads(lines[cut + 1])
    for changed in (
        {**entry, "actor": "someone"},
        {**entry, "hash": "0" * 64},
        {**entry, "mac": "0" * 64},
    ):
        log.write_bytes(
            b"".join(lines[: cut + 1])
            + json.dumps(changed).encode() + b"\n"
            + b"".join(lines[cut + 2 :])
        )  # fmt: skip
        assert _refusal(store, env, other).reason == "log broken"
    # A line in the middle that is no entry.
    log.write_bytes(b"".join(lines[:cut]) + b"not json\n" + b"".join(lines[cut:]))
    assert _refusal(store, env, other).reason == "log broken"
    # The log as it was: the revocation holds and the other key works.
    log.write_bytes(whole)
    assert _refusal(store, env, presented).reason == "revoked"
    assert _keys(store, env).check_key(other, uid=ME)["key"] == kept["id"]


def test_entries_cut_off_the_end_of_the_log_are_not_seen(site):
    store, env = site
    presented, record = _issue(store, env)
    log = _log(store)
    kept = log.read_bytes()
    assert _gateway(env, "revoke", record["id"]) == 0
    assert _refusal(store, env, presented).reason == "revoked"
    # The limit KNOWN_LIMITATIONS.md names: the revocation cut off the end
    # and the record set back, the chain holds and the key works again.
    log.write_bytes(kept)
    _rewrite(store, lambda keys: keys[0].update(state="active"))
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]


def _respelled(store, action, change):
    """Write the log again with the one entry of action changed by change,
    which takes the line's bytes and gives them back: as the chain reads
    it, the entry is the same."""
    log = _log(store)
    lines = log.read_bytes().splitlines(keepends=True)
    (at,) = [n for n, x in enumerate(lines) if json.loads(x)["action"] == action]
    entry = json.loads(lines[at])
    lines[at] = change(lines[at])
    assert json.loads(lines[at]) == entry  # the same entry, spelled otherwise
    log.write_bytes(b"".join(lines))


ESCAPED = [
    lambda x: x.replace(b'"gateway_key_', b'"gateway_key\\u005f', 1),
    lambda x: x.replace(b'"gateway_key_', b'"\\u0067ateway_key_', 1),
    lambda x: (
        x.replace(b'_revoked"', b'_r\\u0065voked"', 1)
        .replace(b'_minted"', b'_m\\u0069nted"', 1)
        .replace(b'_renewed"', b'_r\\u0065newed"', 1)
    ),
]


@pytest.mark.parametrize("change", ESCAPED)
def test_a_revocation_spelled_with_escapes_does_not_hide(site, change):
    store, env = site
    presented, record = _issue(store, env)
    assert _gateway(env, "revoke", record["id"]) == 0
    _issue(store, env)  # a keyed entry after it
    _respelled(store, "gateway_key_revoked", change)
    _rewrite(store, lambda keys: keys[0].update(state="active"))
    assert data_plane.check_audit_chain(_log(store), _mac(store, env)) is None
    refused = _refusal(store, env, presented)
    assert refused.reason == "log broken"


@pytest.mark.parametrize("action", ["gateway_key_minted", "gateway_key_renewed"])
@pytest.mark.parametrize("change", ESCAPED)
def test_a_renewal_spelled_with_escapes_does_not_hide(site, tmp_path, action, change):
    store, env = site
    first, _record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    _issue(store, env)  # a keyed entry after them
    log = _log(store)
    lines = log.read_bytes().splitlines(keepends=True)
    (mint,) = [x for x in lines if b'"renews"' in x]
    others = [x for x in lines if x is not mint]
    if action == "gateway_key_minted":
        lines[lines.index(mint)] = change(mint)
    else:
        (renewed,) = [x for x in others if b"gateway_key_renewed" in x]
        lines[lines.index(renewed)] = change(renewed)
    log.write_bytes(b"".join(lines))
    _rewrite(store, lambda keys: keys[0].update(state="active", successor=None))
    assert data_plane.check_audit_chain(log, _mac(store, env)) is None
    refused = _refusal(store, env, first)
    assert refused.reason == "log broken"


@pytest.mark.parametrize(
    "change",
    [
        lambda x: json.dumps(json.loads(x), separators=(",", ":")).encode() + b"\n",
        lambda x: json.dumps(json.loads(x), sort_keys=True).encode() + b"\n",
        lambda x: json.dumps(json.loads(x), indent=None).encode() + b" \n",
        lambda x: b" " + x,
        lambda x: x.replace(b'"actor": "', b'"actor": "\\u006f', 1).replace(
            b'"\\u006foperator"', b'"\\u006fperator"', 1
        ),
    ],
)
def test_an_entry_the_data_plane_would_not_write_breaks_the_log(site, change):
    store, env = site
    presented, record = _issue(store, env)
    assert _gateway(env, "revoke", record["id"]) == 0
    _issue(store, env)
    _respelled(store, "gateway_key_revoked", change)
    assert data_plane.check_audit_chain(_log(store), _mac(store, env)) is None
    assert _refusal(store, env, presented).reason == "log broken"


def test_an_entry_from_before_the_chain_is_taken_by_its_parsed_action(site):
    store, env = site
    presented, record = _issue(store, env)
    log = _log(store)
    whole = log.read_bytes()
    # An unchained entry, as logs older than the chain hold, may be spelled
    # any way: what counts is the action it parses to.
    early = {
        "timestamp": "2026-01-01T00:00:00+00:00", "action": "gateway_key_revoked",
        "actor": "operator", "resource": "CEO",
        "details": {"key": record["id"], "reason": "operator"},
    }  # fmt: skip
    early["hash"] = SovereignDataPlane._entry_hash(early)
    line = json.dumps(early).replace("gateway_key_", "gateway_key\\u005f", 1)
    log.write_bytes(line.encode() + b"\n")
    for kept in whole.splitlines():
        entry = json.loads(kept)
        append_audit(
            log, entry["action"], entry["actor"], entry["resource"],
            entry["details"], _mac(store, env) if "mac" in entry else None,
        )  # fmt: skip
    assert data_plane.check_audit_chain(log, _mac(store, env)) is None
    assert _refusal(store, env, presented).reason == "revoked"


def test_a_tail_a_crash_cut_short_is_not_read(site):
    store, env = site
    presented, record = _issue(store, env)
    with _log(store).open("ab") as log:
        log.write(b'{"action": "gateway_key_revoked", "details": {"key": "')
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    with _log(store).open("ab") as log:
        log.write(b'\n\n{"half": \n')
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    # The next append sets the tail aside, and the chain holds.
    assert _gateway(env, "revoke", record["id"]) == 0
    assert _refusal(store, env, presented).reason == "revoked"


def test_a_log_too_large_or_with_a_line_too_long_stops_every_key(site, monkeypatch):
    store, env = site
    presented, record = _issue(store, env)
    size = _log(store).stat().st_size
    longest = max(len(x) for x in _log(store).read_bytes().splitlines(keepends=True))
    monkeypatch.setattr(gateway_keys, "LOG_MAX_BYTES", size)
    monkeypatch.setattr(gateway_keys, "LOG_LINE_BYTES", longest)
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    monkeypatch.setattr(gateway_keys, "LOG_MAX_BYTES", size - 1)
    assert _refusal(store, env, presented).reason == "log unreadable"
    monkeypatch.setattr(gateway_keys, "LOG_MAX_BYTES", size)
    monkeypatch.setattr(gateway_keys, "LOG_LINE_BYTES", longest - 1)
    assert _refusal(store, env, presented).reason == "log unreadable"
    # A line read in parts is never put together: one too long refuses.
    monkeypatch.setattr(gateway_keys, "LOG_LINE_BYTES", longest)
    with _log(store).open("ab") as log:
        log.write(b"x" * (longest + 1))
    assert _refusal(store, env, presented).reason == "log unreadable"


def test_a_log_whose_lock_is_held_too_long_stops_every_key(site, monkeypatch):
    store, env = site
    presented, _record = _issue(store, env)
    monkeypatch.setattr(gateway_keys, "LOCK_SECONDS", 0.2)
    writer = os.open(_log(store), os.O_RDWR)
    try:
        fcntl.flock(writer, fcntl.LOCK_EX)
        started = datetime.now(timezone.utc)
        assert _refusal(store, env, presented).reason == "log unreadable"
        waited = datetime.now(timezone.utc) - started
        assert timedelta(seconds=0.2) <= waited < timedelta(seconds=5)
    finally:
        os.close(writer)
    assert _keys(store, env).check_key(presented, uid=ME)
    assert gateway_keys.LOCK_SECONDS < 30  # under the test's own alarm


def test_an_unexpected_error_reading_the_log_stops_every_key(site, monkeypatch):
    store, env = site
    presented, _record = _issue(store, env)

    def failing(*args):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(gateway_keys, "_check_entries", failing)
    assert _refusal(store, env, presented).reason == "log unreadable"


def test_the_log_is_read_under_its_shared_lock(site, no_wait):
    import threading

    store, env = site
    _issue(store, env)
    keys = _keys(store, env)
    done = threading.Event()
    writer = os.open(_log(store), os.O_RDWR)
    try:
        fcntl.flock(writer, fcntl.LOCK_EX)  # as an append holds it
        reader = threading.Thread(
            target=lambda: (keys._log_facts(), done.set()), daemon=True
        )
        reader.start()
        assert not done.wait(0.5)
        fcntl.flock(writer, fcntl.LOCK_UN)
        assert done.wait(10)
    finally:
        os.close(writer)


def test_an_append_during_a_read_neither_waits_nor_is_seen(site, monkeypatch, no_wait):
    store, env = site
    presented, record = _issue(store, env)
    keys = _keys(store, env)
    real = gateway_keys._check_entries
    appended = []

    def appending(lines, chain, mac_key):
        if not appended:
            # An append that waited for the reader would hang here.
            append_audit(
                _log(store), "gateway_key_revoked", "operator", "CEO",
                {"key": record["id"], "reason": "operator"},
            )  # fmt: skip
            appended.append(1)
        return real(lines, chain, mac_key)

    monkeypatch.setattr(gateway_keys, "_check_entries", appending)
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]  # not seen
    assert appended == [1]
    assert _refusal(store, env, presented, keys=keys).reason == "revoked"


def test_readers_share_the_logs_lock(site, monkeypatch, no_wait):
    store, env = site
    presented, record = _issue(store, env)
    monkeypatch.setattr(gateway_keys, "LOCK_SECONDS", 0.2)
    other = os.open(_log(store), os.O_RDONLY)
    try:
        fcntl.flock(other, fcntl.LOCK_SH)  # as another reader holds it
        assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    finally:
        os.close(other)


def test_the_log_is_read_a_bounded_line_at_a_time(site, monkeypatch):
    store, env = site
    presented, _record = _issue(store, env)
    asked = []
    real = os.fdopen

    class Spy:
        def __init__(self, f):
            self.f = f

        def readline(self, size=-1):
            asked.append(size)
            return self.f.readline(size)

        def __getattr__(self, name):
            return getattr(self.f, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self.f.__exit__(*exc)

    monkeypatch.setattr(gateway_keys.os, "fdopen", lambda *a: Spy(real(*a)))
    assert _keys(store, env).check_key(presented, uid=ME)
    assert asked and all(0 < n <= gateway_keys.LOG_LINE_BYTES + 1 for n in asked)


def test_a_store_already_read_sees_a_change_of_the_log_at_once(site):
    store, env = site
    presented, record = _issue(store, env)
    other, kept = _issue(store, env)
    keys = _keys(store, env)
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    # An entry appended by hand, with keys.json as it was: the same store
    # refuses at once.
    append_audit(
        _log(store), "gateway_key_revoked", "operator", "CEO",
        {"key": record["id"], "reason": "operator"},
    )  # fmt: skip
    assert _refusal(store, env, presented, keys=keys).reason == "revoked"
    assert keys.check_key(other, uid=ME)["key"] == kept["id"]
    # A log broken after the store read it refuses every key at once.
    log = _log(store)
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:1] + [b"not json\n"] + lines[1:]))
    refused = _refusal(store, env, other, keys=keys)
    assert refused.reason == "log broken"


def test_no_refusal_and_no_entry_carries_anything_of_the_key(site, tmp_path, capsys):
    store, env = site
    presented, _record = _issue(store, env)
    _key_id, secret = KEY.fullmatch(presented).groups()
    key_file = tmp_path / "ceo.key"
    key_file.write_text(presented + "\n")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    successor = key_file.read_text().strip()
    for key in (presented, successor):  # the retired key, then its revoked successor
        refused = _refusal(store, env, key)
        assert secret not in repr(refused) + str(refused.args)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert _gateway(env, "list") == 0
    out = capsys.readouterr()
    everything = (
        out.out + out.err + _log(store).read_text()
        + gateway_keys.keys_path(store).read_text()
    )  # fmt: skip
    for key in (presented, successor):
        assert KEY.fullmatch(key).group(2) not in everything
    for held in _held(store)["keys"]:
        assert held["verifier"] not in out.out + out.err + _log(store).read_text()


# -- renewing --------------------------------------------------------------------------


def _key_file(tmp_path, presented):
    path = tmp_path / "ceo.key"
    path.write_text(presented + "\n")
    path.chmod(0o600)
    return path


def test_renewing_puts_a_successor_in_the_key_file_and_retires_the_key(
    site, tmp_path, capsys
):
    store, env = site
    start = _now() - timedelta(hours=3)
    presented, record = _issue(store, env, uids=(ME + 8, ME), hours=5, now=start)
    key_file = _key_file(tmp_path, presented)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    out = capsys.readouterr().out
    successor = key_file.read_text().strip()
    new_id = KEY.fullmatch(successor).group(1)
    assert f"key {record['id']} of CEO renewed: its successor {new_id} is" in out
    assert successor not in out and key_file.stat().st_mode & 0o777 == 0o600
    assert not (tmp_path / "ceo.key.next").exists()
    old, new = _held(store)["keys"]
    assert (old["state"], old["successor"]) == ("retired", new_id)
    minted_at = _time(new["minted_at"])
    assert new == {
        **record,
        "id": new_id,
        "minted_at": new["minted_at"],
        "not_after": (minted_at + timedelta(hours=5)).strftime(TIME_FORMAT),
        "verifier": hashlib.sha256(successor.split("_", 2)[2].encode()).hexdigest(),
        "renews": record["id"],
    }
    assert new["renew_until"] == record["renew_until"]
    assert new["uids"] == [ME, ME + 8]
    assert minted_at >= _now() - timedelta(minutes=1)
    held = _keys(store, env).check_key(successor, uid=ME)
    assert held["key"] == new_id and held["agent"] == "CEO"
    first, second = _entries(store, "gateway_key_minted")
    assert second["actor"] == "agent:CEO" and "mac" in second
    assert second["details"] == {
        "key": new_id,
        "manifest": record["manifest_sha256"],
        "uids": [ME, ME + 8],
        "not_after": new["not_after"],
        "renew_until": new["renew_until"],
        "record_sha256": gateway_keys.record_sha256(new),
        "renews": record["id"],
    }
    assert "renews" not in first["details"]
    (renewed,) = _entries(store, "gateway_key_renewed")
    assert (renewed["actor"], renewed["resource"]) == ("agent:CEO", "CEO")
    assert renewed["details"] == {"key": record["id"], "successor": new_id}
    assert "mac" in renewed
    assert SovereignDataPlane(str(store)).verify_audit_integrity()


def test_a_retired_key_presented_again_revokes_every_key_after_it(site, tmp_path):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    third = key_file.read_text().strip()
    unrelated, _ = _issue(store, env)
    keys = _keys(store, env)
    assert keys.check_key(third, uid=ME)["agent"] == "CEO"
    assert _entries(store, "gateway_key_revoked") == []
    refused = _refusal(store, env, first, keys=keys)
    assert refused.reason == "retired" and refused.key == record["id"]
    ids = [KEY.fullmatch(k).group(1) for k in (second, third)]
    revoked = _entries(store, "gateway_key_revoked")
    assert [e["details"] for e in revoked] == [
        {"key": key_id, "reason": "reuse"} for key_id in ids
    ]
    assert all(e["actor"] == "kernel" and "mac" in e for e in revoked)
    assert _refusal(store, env, third, keys=keys).reason == "revoked"
    assert _refusal(store, env, second, keys=keys).reason == "revoked"
    assert [k["state"] for k in _held(store)["keys"]] == [
        "retired", "revoked", "revoked", "active",
    ]  # fmt: skip
    assert keys.check_key(unrelated, uid=ME)["agent"] == "CEO"
    # Presented once more, it revokes nothing twice.
    assert _refusal(store, env, first, keys=keys).reason == "retired"
    assert len(_entries(store, "gateway_key_revoked")) == 2


def test_a_retired_key_whose_successor_is_not_on_file_is_refused_all_the_same(
    site, tmp_path
):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    new_id = KEY.fullmatch(second).group(1)
    successor = _held(store)["keys"][1]
    _rewrite(store, lambda keys: keys.pop())
    refused = _refusal(store, env, first)
    assert refused.reason == "retired" and refused.key == record["id"]
    # The log names the successor: its revocation is recorded although
    # the file holds no record of it.
    (entry,) = _entries(store, "gateway_key_revoked")
    assert (entry["actor"], entry["resource"]) == ("kernel", "-")
    assert entry["details"] == {"key": new_id, "reason": "reuse"}
    assert len(_held(store)["keys"]) == 1
    _rewrite(store, lambda keys: keys.append(successor))  # put back by hand
    assert _refusal(store, env, second).reason == "revoked"


def test_a_retired_key_revokes_the_successor_the_log_names_not_the_files(
    site, tmp_path
):
    store, env = site
    first, _record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    unrelated, kept = _issue(store, env)
    for named in (kept["id"], None):
        _rewrite(store, lambda keys, named=named: keys[0].update(successor=named))
        assert _refusal(store, env, first).reason == "retired"
        assert _refusal(store, env, second).reason == "revoked"
        assert _keys(store, env).check_key(unrelated, uid=ME)["key"] == kept["id"]
    ids = [e["details"]["key"] for e in _entries(store, "gateway_key_revoked")]
    assert ids == [KEY.fullmatch(second).group(1)]


def test_a_mint_entry_that_renews_a_key_retires_it_whatever_the_file_says(
    site, tmp_path
):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    new_id = KEY.fullmatch(second).group(1)
    # Without the renewal entry, as a run stopped after the record leaves
    # it, and with the file set back: the keyed mint entry retires the key.
    log = _log(store)
    whole = log.read_bytes()
    lines = whole.splitlines(keepends=True)
    assert b"gateway_key_renewed" in lines[-1]
    log.write_bytes(b"".join(lines[:-1]))
    _rewrite(store, lambda keys: keys[0].update(state="active", successor=None))
    records = _keys(store, env).records()
    assert (records[record["id"]]["state"], records[record["id"]]["successor"]) == (
        "retired", new_id,
    )  # fmt: skip
    # The log does not say the successor is in place: the retired key may
    # still be in its file, so presenting it revokes nothing.
    assert _refusal(store, env, first).reason == "retired"
    assert _keys(store, env).check_key(second, uid=ME)["key"] == new_id
    assert _entries(store, "gateway_key_revoked") == []
    # With the renewal entry it does.
    log.write_bytes(whole)
    assert _refusal(store, env, first).reason == "retired"
    assert _refusal(store, env, second).reason == "revoked"


def test_a_renewal_entry_without_a_mac_retires_nothing(site):
    store, env = site
    presented, record = _issue(store, env)
    log = _log(store)
    whole = log.read_bytes()
    # Ahead of every keyed entry the chain takes them, and they count for
    # nothing; after one, they break the chain.
    log.write_bytes(b"")
    append_audit(
        log, "gateway_key_renewed", "agent:CEO", "CEO",
        {"key": record["id"], "successor": "e" * 32},
    )  # fmt: skip
    append_audit(
        log, "gateway_key_minted", "agent:CEO", "CEO",
        {"key": "e" * 32, "record_sha256": "0" * 64, "renews": record["id"]},
    )  # fmt: skip
    for line in whole.splitlines(keepends=True):
        entry = json.loads(line)
        details = entry["details"]
        mac_key = gateway_keys.audit_key(store, env) if "mac" in entry else None
        append_audit(
            log, entry["action"], entry["actor"], entry["resource"], details, mac_key
        )
    keys = _keys(store, env)
    assert keys.check_key(presented, uid=ME)["key"] == record["id"]
    assert keys.records()[record["id"]]["state"] == "active"
    append_audit(
        log, "gateway_key_renewed", "agent:CEO", "CEO",
        {"key": record["id"], "successor": "e" * 32},
    )  # fmt: skip
    assert _refusal(store, env, presented).reason == "log broken"


def test_revoking_a_key_revokes_the_keys_that_renewed_it(site, tmp_path, capsys):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    capsys.readouterr()
    assert _gateway(env, "revoke", record["id"]) == 0
    out = capsys.readouterr().out.splitlines()
    new_id = KEY.fullmatch(second).group(1)
    assert out == [f"key {record['id']} of CEO revoked", f"key {new_id} of CEO revoked"]
    assert _refusal(store, env, second).reason == "revoked"
    assert _refusal(store, env, first).reason == "revoked"
    assert [e["details"]["key"] for e in _entries(store, "gateway_key_revoked")] == [
        record["id"], new_id,
    ]  # fmt: skip


def test_revoking_again_records_every_key_of_the_chain_the_log_lacks(
    site, tmp_path, capsys
):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    ids = [k["id"] for k in _held(store)["keys"]]
    # Revoked in the file, as a revocation whose entries could not be
    # written leaves it, and no entry in the log.
    _rewrite(store, lambda keys: [k.update(state="revoked") for k in keys])
    capsys.readouterr()
    assert _gateway(env, "revoke", record["id"]) == 0
    assert f"key {record['id']} is revoked already" in capsys.readouterr().out
    assert [e["details"] for e in _entries(store, "gateway_key_revoked")] == [
        {"key": key_id, "reason": "operator"} for key_id in ids
    ]
    assert _gateway(env, "revoke", record["id"]) == 0
    assert len(_entries(store, "gateway_key_revoked")) == 3


def test_revoking_works_on_a_log_that_does_not_hold(site, tmp_path, capsys):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    ids = [k["id"] for k in _held(store)["keys"]]
    lines = _log(store).read_bytes().splitlines(keepends=True)
    _log(store).write_bytes(b"".join(lines[:1] + [b"not json\n"] + lines[1:]))
    capsys.readouterr()
    assert _gateway(env, "revoke", record["id"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"key {key_id} of CEO revoked" for key_id in ids
    ]
    assert [k["state"] for k in _held(store)["keys"]] == ["revoked", "revoked"]
    assert [e["details"]["key"] for e in _entries_of_lines(store)] == ids


def _entries_of_lines(store):
    """The revocation entries of a log that holds a line that is no entry."""
    found = []
    for line in _log(store).read_text().splitlines():
        with contextlib.suppress(ValueError):
            entry = json.loads(line)
            if entry["action"] == "gateway_key_revoked":
                found.append(entry)
    return found


def test_revoking_ends_on_successors_that_name_each_other(site, no_wait):
    store, env = site
    _presented, record = _issue(store, env)
    _other, kept = _issue(store, env)
    _rewrite(
        store,
        lambda keys: (
            keys[0].update(successor=kept["id"]),
            keys[1].update(successor=record["id"]),
        ),
    )
    assert _gateway(env, "revoke", record["id"]) == 0
    assert [k["state"] for k in _held(store)["keys"]] == ["revoked", "revoked"]
    assert len(_entries(store, "gateway_key_revoked")) == 2
    assert {k: r["state"] for k, r in _keys(store, env).records().items()} == {
        record["id"]: "revoked", kept["id"]: "revoked",
    }  # fmt: skip


def test_a_revocation_in_the_log_carries_down_the_chain(site, tmp_path):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    third = key_file.read_text().strip()
    append_audit(
        _log(store), "gateway_key_revoked", "operator", "CEO",
        {"key": record["id"], "reason": "operator"},
    )  # fmt: skip
    # Only the first key's revocation is in the log, and the file calls
    # the others retired and active: each key after it is revoked.
    assert _refusal(store, env, third).reason == "revoked"
    states = {k: r["state"] for k, r in _keys(store, env).records().items()}
    assert set(states.values()) == {"revoked"} and len(states) == 3
    assert [k["state"] for k in _held(store)["keys"]] == [
        "retired", "retired", "active",
    ]  # fmt: skip
    # The records in the file in another order: the same keys are revoked.
    _rewrite(store, lambda keys: keys.reverse())
    states = {k: r["state"] for k, r in _keys(store, env).records().items()}
    assert set(states.values()) == {"revoked"} and len(states) == 3


def test_revoking_follows_a_successor_only_the_log_names(site, tmp_path, capsys):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()
    new_id = KEY.fullmatch(second).group(1)
    _rewrite(store, lambda keys: keys[0].update(state="active", successor=None))
    capsys.readouterr()
    assert _gateway(env, "revoke", record["id"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == [f"key {record['id']} of CEO revoked", f"key {new_id} of CEO revoked"]
    assert [k["state"] for k in _held(store)["keys"]] == ["revoked", "revoked"]


def test_a_renewal_the_log_holds_retires_a_key_the_file_calls_active(site, tmp_path):
    store, env = site
    first, _record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    second = key_file.read_text().strip()

    def undo(keys):
        keys[0].update(state="active", successor=None)

    _rewrite(store, undo)
    assert _refusal(store, env, first).reason == "retired"
    assert _refusal(store, env, second).reason == "revoked"
    # A renewal entry does not bring back a key the file gives as revoked.
    _rewrite(store, lambda keys: keys[0].update(state="revoked"))
    assert _refusal(store, env, first).reason == "revoked"


def test_a_key_is_renewed_only_until_its_renew_until(site, tmp_path, capsys):
    store, env = site
    presented, record = _issue(store, env, renew_days=1)
    key_file = _key_file(tmp_path, presented)
    ends = _time(record["renew_until"])
    # The key itself would still work: only the renewal is over.
    _rewrite(store, lambda keys: keys[0].update(hours=168))
    with pytest.raises(MigrationError, match=r"refused \(not recorded\)"):
        gateway_keys.renew(store, env, str(key_file), ends)
    _rewrite(store, lambda keys: keys[0].update(hours=24))
    earlier = ends - timedelta(hours=1)
    assert _keys(store, env).check_key(presented, earlier, uid=ME)
    with pytest.raises(MigrationError, match=r"refused \(expired\)"):
        gateway_keys.renew(store, env, str(key_file), ends)
    long, kept = _issue(store, env, hours=48, renew_days=1)
    key_file.write_text(long + "\n")
    ends = _time(kept["renew_until"])
    with pytest.raises(MigrationError, match=r"refused \(not renewable\)"):
        gateway_keys.renew(store, env, str(key_file), ends)
    assert key_file.read_text() == long + "\n"
    assert _keys(store, env).check_key(long, ends, uid=ME)["key"] == kept["id"]
    last = _entries(store, "gateway_refused")[-1]
    assert (last["actor"], last["resource"]) == ("kernel", kept["id"])
    assert last["details"] == {
        "reason": "not renewable", "uid": os.getuid(), "count": 1,
    }  # fmt: skip
    assert "mac" in last
    gateway_keys.renew(store, env, str(key_file), ends - timedelta(seconds=1))
    assert key_file.read_text() != long + "\n"


def test_a_key_that_is_refused_is_not_renewed_and_the_refusal_is_recorded(
    site, tmp_path, capsys, monkeypatch
):
    store, env = site
    presented, record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    assert _gateway(env, "revoke", record["id"]) == 0
    monkeypatch.setattr(os, "getuid", lambda: 4242)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    err = capsys.readouterr().err
    assert "renew: the key is refused (revoked); nothing was renewed" in err
    assert key_file.read_text() == presented + "\n"
    (entry,) = _entries(store, "gateway_refused")
    assert entry["resource"] == record["id"]
    assert entry["details"] == {"reason": "revoked", "uid": 4242, "count": 1}
    for content in (b"not a key\n", b"\xff\xfe\n", presented.encode()[:-1] + b"\xe9"):
        key_file.write_bytes(content)
        assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
        assert "refused (malformed)" in capsys.readouterr().err
    assert _entries(store, "gateway_refused")[-1]["resource"] == "-"
    assert _gateway(env, "renew", "--key-file", str(tmp_path / "none")) == 1
    assert "renew: --key-file names no file" in capsys.readouterr().err
    assert len(_held(store)["keys"]) == 1


def test_a_key_is_renewed_only_by_a_user_id_it_names(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, _record = _issue(store, env, uids=(ME + 1,))
    key_file = _key_file(tmp_path, presented)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert "refused (wrong uid); nothing was renewed" in capsys.readouterr().err
    assert key_file.read_text() == presented + "\n"
    monkeypatch.setattr(os, "getuid", lambda: ME + 1)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert _held(store)["keys"][0]["state"] == "retired"


def test_a_successor_ends_with_the_manifest_at_the_latest(site, tmp_path):
    store, env = site
    assert _sponsor(tmp_path, env, "--replace", "--days", "2") == 0
    presented, _record = _issue(store, env, hours=30)
    key_file = _key_file(tmp_path, presented)
    later = _now() + timedelta(hours=29)
    gateway_keys.renew(store, env, str(key_file), later)
    _old, new = _held(store)["keys"]
    assert new["not_after"] == check_agent(store, "CEO")["not_after"]
    assert new["minted_at"] == later.strftime(TIME_FORMAT)


class _Stop(BaseException):
    pass


def _stop_renew_at(monkeypatch, name, when, store, env, key_file):
    """Run renew and stop it at the first call of gateway_keys.<name> for
    which when(args) is true."""
    real = getattr(gateway_keys, name)

    def stopping(*args, **kwargs):
        if when(args):
            raise _Stop
        return real(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, name, stopping)
        with pytest.raises(_Stop):
            gateway_keys.renew(store, env, str(key_file))


def _stop_before_the_move(monkeypatch, store, env, key_file):
    """Run renew and stop it as it moves the successor over the key file:
    the successor is recorded and waits."""
    real = os.replace

    def stopping(src, dst):
        if str(src).endswith(".next"):
            raise _Stop
        return real(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", stopping)
        with pytest.raises(_Stop):
            gateway_keys.renew(store, env, str(key_file))


def test_a_renewal_stopped_short_of_the_record_leaves_the_old_key_working(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_renew_at(
        monkeypatch, "_replace_file", lambda args: True, store, env, key_file
    )
    staged = tmp_path / "ceo.key.next"
    dead = staged.read_text().strip()
    assert KEY.fullmatch(dead) and staged.stat().st_mode & 0o777 == 0o600
    assert key_file.read_text() == presented + "\n"
    assert _refusal(store, env, dead).reason == "bad key"
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    # The next run removes what waits and renews as usual.
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert "renewed: its successor" in capsys.readouterr().out
    successor = key_file.read_text().strip()
    assert successor not in (presented, dead) and not staged.exists()
    assert _keys(store, env).check_key(successor, uid=ME)["agent"] == "CEO"
    assert len(_held(store)["keys"]) == 2


def test_a_renewal_stopped_after_the_mint_entry_is_finished_by_the_next_run(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    real = gateway_keys.append_audit

    def after_the_mint_entry(*args, **kwargs):
        real(*args, **kwargs)
        if args[1] == "gateway_key_minted":
            raise _Stop

    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, "append_audit", after_the_mint_entry)
        with pytest.raises(_Stop):
            gateway_keys.renew(store, env, str(key_file))
    # The entry retires the key; the file does not yet, and the successor
    # is on file and waits.
    waiting = (tmp_path / "ceo.key.next").read_text().strip()
    assert [k["state"] for k in _held(store)["keys"]] == ["active", "active"]
    assert _keys(store, env).records()[record["id"]]["state"] == "retired"
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    new_id = KEY.fullmatch(waiting).group(1)
    assert capsys.readouterr().out == f"key {new_id} of CEO is in place\n"
    assert key_file.read_text().strip() == waiting
    assert _keys(store, env).check_key(waiting, uid=ME)["key"] == new_id
    assert _entries(store, "gateway_key_revoked") == []


def test_a_waiting_successor_is_put_in_place_for_a_suspended_agent(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_before_the_move(monkeypatch, store, env, key_file)
    staged = tmp_path / "ceo.key.next"
    waiting = staged.read_text().strip()
    suspension_path(store, "CEO").parent.mkdir()
    suspension_path(store, "CEO").write_text("{}")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert "is in place" in capsys.readouterr().out
    assert key_file.read_text().strip() == waiting and not staged.exists()
    assert _entries(store, "gateway_key_revoked") == []
    suspension_path(store, "CEO").unlink()
    assert _keys(store, env).check_key(waiting, uid=ME)["agent"] == "CEO"


def test_a_waiting_successor_stays_when_the_store_cannot_be_read(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_before_the_move(monkeypatch, store, env, key_file)
    staged = tmp_path / "ceo.key.next"
    waiting = staged.read_text()
    path = gateway_keys.keys_path(store)
    kept = path.read_bytes()
    path.write_text("{")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert "refused (store unreadable)" in capsys.readouterr().err
    assert staged.read_text() == waiting
    path.write_bytes(kept)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert key_file.read_text() == waiting
    assert _entries(store, "gateway_key_revoked") == []


@pytest.mark.parametrize("change", ["secret", "not recorded"])
def test_a_waiting_successor_that_is_not_the_record_is_removed(
    site, tmp_path, monkeypatch, change
):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_before_the_move(monkeypatch, store, env, key_file)
    staged = tmp_path / "ceo.key.next"
    waiting = staged.read_text().strip()
    if change == "secret":
        last = "A" if waiting[-1] != "A" else "B"
        staged.write_text(waiting[:-1] + last + "\n")
    else:
        _rewrite(store, lambda keys: keys[1].update(hours=1))
    # What waits is not the successor: it is removed, and the key in the
    # file, retired by now, is refused.
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert not staged.exists()
    assert key_file.read_text() == presented + "\n"


def test_a_store_read_mid_renewal_sees_the_key_retired_when_the_file_is_not(
    site, tmp_path, monkeypatch
):
    store, env = site
    presented, record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    keys = _keys(store, env)  # a process that holds the store open
    real_audit, real_replace = gateway_keys.append_audit, gateway_keys._replace_file

    def read_then_write(*args, **kwargs):
        if args[1] == "gateway_key_minted":
            keys.records()  # read after the successor's record, ahead of its entry
        return real_audit(*args, **kwargs)

    def retiring_fails(path, data):
        if b'"retired"' in data:
            raise OSError(28, "No space left on device")
        real_replace(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, "append_audit", read_then_write)
        patch.setattr(gateway_keys, "_replace_file", retiring_fails)
        assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    waiting = (tmp_path / "ceo.key.next").read_text().strip()
    assert _held(store)["keys"][0]["state"] == "active"
    # The same store reads the mint entry: the old key is retired, the
    # successor counts.
    assert _refusal(store, env, presented, keys=keys).reason == "retired"
    assert keys.check_key(waiting, uid=ME)["key"] == KEY.fullmatch(waiting).group(1)
    # The next run puts the successor in place and retires the key on file.
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert key_file.read_text().strip() == waiting
    old, new = _held(store)["keys"]
    assert (old["state"], old["successor"]) == ("retired", new["id"])
    assert old["id"] == record["id"]


def test_a_renewal_stopped_ahead_of_its_renewal_entry_is_recorded_next_time(
    site, tmp_path, monkeypatch
):
    store, env = site
    first, record = _issue(store, env)
    key_file = _key_file(tmp_path, first)
    real = gateway_keys.append_audit

    def stop_at_the_renewal_entry(*args, **kwargs):
        if args[1] == "gateway_key_renewed":
            raise _Stop
        return real(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, "append_audit", stop_at_the_renewal_entry)
        with pytest.raises(_Stop):
            gateway_keys.renew(store, env, str(key_file))
    second = key_file.read_text().strip()
    assert _entries(store, "gateway_key_renewed") == []
    # A key file that only names the successor's id, or a successor's
    # record changed by hand, gets no entry written.
    wrong = second[:-1] + ("A" if second[-1] != "A" else "B")
    key_file.write_text(wrong + "\n")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    key_file.write_text(second + "\n")
    kept = gateway_keys.keys_path(store).read_bytes()
    _rewrite(store, lambda keys: keys[1].update(uids=[ME, ME + 1]))
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert _entries(store, "gateway_key_renewed") == []
    gateway_keys.keys_path(store).write_bytes(kept)
    # The next renewal writes the missing entry first, then renews.
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    third = key_file.read_text().strip()
    ids = [KEY.fullmatch(k).group(1) for k in (second, third)]
    assert [e["details"] for e in _entries(store, "gateway_key_renewed")] == [
        {"key": record["id"], "successor": ids[0]},
        {"key": ids[0], "successor": ids[1]},
    ]
    # So the first key, presented again, revokes every key after it.
    assert _refusal(store, env, first).reason == "retired"
    assert _refusal(store, env, third).reason == "revoked"


def test_a_retired_key_presented_while_its_successor_waits_revokes_nothing(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_before_the_move(monkeypatch, store, env, key_file)
    waiting = (tmp_path / "ceo.key.next").read_text().strip()
    assert _refusal(store, env, presented).reason == "retired"
    assert _entries(store, "gateway_key_revoked") == []
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert "is in place" in capsys.readouterr().out
    assert _keys(store, env).check_key(waiting, uid=ME)
    # Once the log says it is in place, the old key's reuse revokes it.
    assert _refusal(store, env, presented).reason == "retired"
    assert _refusal(store, env, waiting).reason == "revoked"


def test_a_waiting_successor_that_was_revoked_is_not_put_in_place(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_before_the_move(monkeypatch, store, env, key_file)
    staged = tmp_path / "ceo.key.next"
    new_id = KEY.fullmatch(staged.read_text().strip()).group(1)
    assert _gateway(env, "revoke", new_id) == 0
    capsys.readouterr()
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    out = capsys.readouterr()
    assert "is in place" not in out.out and "refused (retired)" in out.err
    assert not staged.exists() and key_file.read_text() == presented + "\n"


def test_a_successor_that_waits_is_put_in_place_and_not_renewed_again(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    _stop_before_the_move(monkeypatch, store, env, key_file)
    staged = tmp_path / "ceo.key.next"
    waiting = staged.read_text().strip()
    assert key_file.read_text() == presented + "\n"
    assert [k["state"] for k in _held(store)["keys"]] == ["retired", "active"]
    assert _entries(store, "gateway_key_renewed") == []
    written = gateway_keys.keys_path(store).stat()
    synced = []
    real_sync = gateway_keys._sync_directory
    monkeypatch.setattr(
        gateway_keys, "_sync_directory", lambda d: synced.append(d) or real_sync(d)
    )
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert synced == [tmp_path]  # the rename is made durable
    # The file already calls the old key retired: it is not written again.
    again = gateway_keys.keys_path(store).stat()
    assert (again.st_ino, again.st_mtime_ns) == (written.st_ino, written.st_mtime_ns)
    del synced[:]
    new_id = KEY.fullmatch(waiting).group(1)
    assert capsys.readouterr().out == f"key {new_id} of CEO is in place\n"
    assert key_file.read_text().strip() == waiting and not staged.exists()
    assert key_file.stat().st_mode & 0o777 == 0o600
    assert _keys(store, env).check_key(waiting, uid=ME)["key"] == new_id
    assert _entries(store, "gateway_key_revoked") == []  # no reuse was seen
    (renewed,) = _entries(store, "gateway_key_renewed")
    assert renewed["actor"] == "agent:CEO"
    assert renewed["details"] == {"key": record["id"], "successor": new_id}
    assert len(_held(store)["keys"]) == 2
    # The run after that is a renewal like any other: the successor's file
    # and the rename are each made durable.
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert synced.count(tmp_path) == 2
    assert len(_held(store)["keys"]) == 3
    assert len(_entries(store, "gateway_key_renewed")) == 2


def test_finishing_does_not_record_a_renewal_twice(site, tmp_path, monkeypatch):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    successor = key_file.read_text()
    # The key file put back as it was, with the successor waiting again.
    (tmp_path / "ceo.key.next").write_text(successor)
    key_file.write_text(presented + "\n")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert key_file.read_text() == successor
    assert len(_entries(store, "gateway_key_renewed")) == 1


@pytest.mark.parametrize("waiting", ["garbage", "other", "unrelated"])
def test_what_waits_and_is_not_the_keys_successor_is_removed(
    site, tmp_path, waiting, capsys
):
    store, env = site
    presented, _record = _issue(store, env)
    unrelated, _ = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    staged = tmp_path / "ceo.key.next"
    if waiting == "garbage":
        staged.write_text("ngk_nothing\n")
    elif waiting == "unrelated":
        staged.write_text(unrelated + "\n")  # a working key that renews nothing
    else:
        # A working successor of another key.
        (tmp_path / "other").mkdir()
        other = _key_file(tmp_path / "other", unrelated)
        gateway_keys.renew(store, env, str(other))
        staged.write_text(other.read_text())
    left = staged.read_text()
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert "renewed: its successor" in capsys.readouterr().out
    assert key_file.read_text() not in (left, presented + "\n")
    assert not staged.exists()
    assert _keys(store, env).check_key(key_file.read_text().strip(), uid=ME)


def test_a_waiting_successor_is_not_put_under_a_file_that_holds_no_key(site, tmp_path):
    store, env = site
    presented, _record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    (tmp_path / "ceo.key.next").write_text(key_file.read_text())
    key_file.write_text("nothing\n")
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert key_file.read_text() == "nothing\n"
    assert not (tmp_path / "ceo.key.next").exists()


def test_a_renewal_that_fails_at_any_write_is_made_good_by_the_next_run(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    presented, record = _issue(store, env)
    key_file = _key_file(tmp_path, presented)
    real = gateway_keys._replace_file

    def full(path, data):
        raise OSError(28, "No space left on device")

    def written_and_not_synced(path, data):
        real(path, data)
        raise OSError(5, "Input/output error")

    def retiring_fails(path, data):
        if b'"retired"' in data:
            raise OSError(5, "Input/output error")
        real(path, data)

    # The record is not written: the old key stays the working one.
    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, "_replace_file", full)
        assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert "No space left on device" in capsys.readouterr().err
    assert key_file.read_text() == presented + "\n"
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    # The successor's record is written and the step after it fails: it
    # counts for nothing, and the next run removes what waits and renews.
    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, "_replace_file", written_and_not_synced)
        assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert key_file.read_text() == presented + "\n"
    dead = (tmp_path / "ceo.key.next").read_text().strip()
    assert _refusal(store, env, dead).reason == "not recorded"
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    # The mint entry is written and retiring the key in the file fails:
    # the entry retires it, the successor waits, and the next run puts it
    # in place.
    with monkeypatch.context() as patch:
        patch.setattr(gateway_keys, "_replace_file", retiring_fails)
        assert _gateway(env, "renew", "--key-file", str(key_file)) == 1
    assert key_file.read_text() == presented + "\n"
    assert _held(store)["keys"][0]["state"] == "active"
    assert _keys(store, env).records()[record["id"]]["state"] == "retired"
    waiting = (tmp_path / "ceo.key.next").read_text()
    assert waiting.strip() != dead
    assert _gateway(env, "renew", "--key-file", str(key_file)) == 0
    assert "is in place" in capsys.readouterr().out
    assert key_file.read_text() == waiting
    assert _keys(store, env).check_key(waiting.strip(), uid=ME)["agent"] == "CEO"
    assert _entries(store, "gateway_key_revoked") == []


def test_a_key_that_changed_meanwhile_is_not_renewed(site):
    store, env = site
    _presented, record = _issue(store, env)
    keys = _keys(store, env)
    facts = check_agent(store, "CEO")
    now = _now()

    def successor(renews):
        return keys.prepare(
            "CEO", facts["sha256"], [1], 24, now, facts["not_after"], now,
            renews=renews,
        )[1]  # fmt: skip

    with pytest.raises(MigrationError, match="changed while it was renewed"):
        keys.add(successor("0" * 32), "agent:CEO", now)
    keys.add(successor(record["id"]), "agent:CEO", now)
    with pytest.raises(MigrationError, match="changed while it was renewed"):
        keys.add(successor(record["id"]), "agent:CEO", now)  # retired by now
    assert len(_held(store)["keys"]) == 2
    assert len(_entries(store, "gateway_key_minted")) == 2  # none for a refusal


# -- the store's file ------------------------------------------------------------------


def test_a_change_keeps_a_file_that_is_not_a_key_store_aside(site, tmp_path, capsys):
    store, env = site
    presented, record = _issue(store, env)
    path = gateway_keys.keys_path(store)
    path.write_text("{ damaged")
    assert _gateway(env, "revoke", record["id"]) == 0
    assert "is in no record; its revocation is recorded" in capsys.readouterr().out
    (aside,) = path.parent.glob("keys.json.corrupt-*")
    assert aside.read_text() == "{ damaged" and not path.exists()
    assert _refusal(store, env, presented).reason == "bad key"
    other, _ = _issue(store, env)
    assert _keys(store, env).check_key(other, uid=ME)
    assert len(_held(store)["keys"]) == 1
    _rewrite(store, lambda keys: keys.append(record))  # put back by hand
    assert _refusal(store, env, presented).reason == "revoked"


def test_records_are_dropped_thirty_days_after_their_last_date(site):
    store, env = site
    now = _now()
    old, first = _issue(store, env, hours=1, renew_days=1, now=now - timedelta(days=31))
    edge, second = _issue(
        store, env, hours=1, renew_days=1,
        now=now - timedelta(days=31) + timedelta(seconds=1),
    )  # fmt: skip
    _late, third = _issue(store, env, hours=168, renew_days=0,
                         now=now - timedelta(days=37) + timedelta(hours=1))  # fmt: skip
    assert [k["id"] for k in _held(store)["keys"]] == [
        first["id"], second["id"], third["id"],
    ]  # fmt: skip
    keys = _keys(store, env)
    with keys.locked():
        keys._save(keys._held(), now)
    assert [k["id"] for k in _held(store)["keys"]] == [second["id"], third["id"]]
    assert _refusal(store, env, old, now).reason == "bad key"
    assert _refusal(store, env, edge, now).reason == "expired"


def test_a_change_holds_the_stores_lock_and_lets_it_go(site, no_wait):
    store, env = site
    keys = _keys(store, env)
    lock = gateway_keys.keys_path(store).parent / ".lock"

    def free() -> bool:
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        finally:
            os.close(fd)
        return True

    def shared() -> bool:
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        finally:
            os.close(fd)
        return True

    with keys.locked():
        assert lock.stat().st_mode & 0o777 == 0o600
        assert not free() and not shared()
        with keys.locked():  # the same holder is not made to wait for itself
            assert not free()
        assert not free()
    assert free()
    with pytest.raises(RuntimeError), keys.locked():
        raise RuntimeError
    assert free()
    with keys.locked():
        assert not free()
    # Another thread of the same process waits as another process does.
    import threading

    entered = threading.Event()

    def other_thread():
        with keys.locked():
            entered.set()

    with keys.locked():
        thread = threading.Thread(target=other_thread, daemon=True)
        thread.start()
        assert not entered.wait(0.5)
    assert entered.wait(10)
    thread.join(10)
    assert free()
    seen = []
    real = keys._held
    keys._held = lambda: seen.append(free()) or real()
    _presented, record = _issue(store, env)
    keys.add({**record, "id": "e" * 32}, "jdoe", _now())
    keys.revoke_from(record["id"], "operator", "operator", _now())
    assert seen == [False, False]


def test_the_commands_that_change_the_store_hold_its_lock(
    site, tmp_path, monkeypatch, no_wait
):
    store, env = site
    _, record = _issue(store, env)
    other, _ = _issue(store, env)
    lock = gateway_keys.keys_path(store).parent / ".lock"
    seen = []

    def free() -> bool:
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        finally:
            os.close(fd)
        return True

    for name in ("_held", "prepare", "check_key"):
        real = getattr(GatewayKeys, name)

        def watched(self, *args, _real=real, _name=name, **kwargs):
            seen.append((_name, free()))
            return _real(self, *args, **kwargs)

        monkeypatch.setattr(GatewayKeys, name, watched)
    assert _gateway(env, "revoke", record["id"]) == 0
    assert seen == [("_held", False), ("_held", False)]
    del seen[:]
    assert _gateway(env, "renew", "--key-file", str(_key_file(tmp_path, other))) == 0
    assert [name for name, _ in seen] == ["check_key", "prepare", "_held"]
    assert not any(was_free for _, was_free in seen)
    assert free()


def test_the_lock_is_not_taken_through_a_link(site, tmp_path):
    store, env = site
    folder = gateway_keys.keys_path(store).parent
    folder.mkdir()
    (folder / ".lock").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError, match="symbolic link"), _keys(store, env).locked():
        pass
    assert not (tmp_path / "elsewhere").exists()


# -- the listing -----------------------------------------------------------------------


def test_the_listing_gives_each_record_with_its_state_and_never_a_key(
    site, tmp_path, capsys
):
    store, env = site
    assert _gateway(env, "list") == 0
    assert capsys.readouterr().out == "no gateway keys\n"
    now = _now()
    live, a = _issue(store, env, uids=(ME + 1001, ME))
    _, b = _issue(store, env, now=now - timedelta(hours=30))
    _, c = _issue(store, env)
    _, d = _issue(store, env)
    _, e = _issue(store, env)
    _, f = _issue(store, env, now=now - timedelta(hours=40))
    assert _gateway(env, "revoke", f["id"]) == 0
    assert _gateway(env, "revoke", c["id"]) == 0
    gateway_keys.renew(store, env, str(_key_file(tmp_path, live)))
    _rewrite(store, lambda keys: keys[3].update(uids=[5]))
    assert _held(store)["keys"][3]["id"] == d["id"]
    capsys.readouterr()
    assert _gateway(env, "list") == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    successor = _held(store)["keys"][-1]
    states = {line.split("  ")[0]: line.split("  ")[2] for line in lines}
    assert states == {
        a["id"]: "retired", b["id"]: "expired", c["id"]: "revoked",
        d["id"]: "not recorded", e["id"]: "active", successor["id"]: "active",
        f["id"]: "revoked",
    }  # fmt: skip
    assert lines[1] == (
        f"{b['id']}  CEO  expired  uids {ME}  until {b['not_after']}  "
        f"renewable until {b['renew_until']}"
    )
    assert lines[0].startswith(f["id"]) and lines[-1].startswith(successor["id"])
    assert f"{a['id']}  CEO  retired  uids {ME},{ME + 1001}  until " in out
    for held in _held(store)["keys"]:
        assert held["verifier"] not in out
    assert live.split("_", 2)[2] not in out
    # At the moment a key ends the listing calls it expired.
    ends = _time(e["not_after"])
    shown = gateway_keys.listing(store, env, ends)
    assert f"{e['id']}  CEO  expired" in "\n".join(shown)
    shown = gateway_keys.listing(store, env, ends - timedelta(seconds=1))
    assert f"{e['id']}  CEO  active" in "\n".join(shown)
    gateway_keys.keys_path(store).write_text("[]")
    assert _gateway(env, "list") == 1
    assert "list: the gateway key store cannot be read" in capsys.readouterr().err


# -- the command line ------------------------------------------------------------------


def test_the_commands_refuse_outside_fips_mode_when_it_is_asked_for(
    site, tmp_path, monkeypatch, capsys
):
    store, env = site
    _presented, record = _issue(store, env)

    def refuse(environ):
        assert environ is env
        raise KeyProviderError("FIPS mode is asked for and is not on")

    monkeypatch.setattr(gateway_cli.fips, "require", refuse)
    assert _gateway(env, "revoke", record["id"]) == 1
    assert "revoke: FIPS mode is asked for" in capsys.readouterr().err
    assert _held(store)["keys"][0]["state"] == "active"


def test_the_command_line_names_each_command_and_runs_from_main(
    site, tmp_path, capsys, monkeypatch
):
    import core.kernel as kernel_mod

    store, env = site
    with pytest.raises(SystemExit) as left:
        gateway_cli.cli(["keys", "--help"], env)
    assert left.value.code == 0
    shown = capsys.readouterr().out
    for command in ("mint", "list", "revoke", "renew"):
        assert f"    {command} " in shown
    with pytest.raises(SystemExit) as left:
        gateway_cli.cli(["keys", "mint", "CEO", "--out", "x"], env)
    assert left.value.code == 2  # no --uid
    assert "--uid" in capsys.readouterr().err
    with pytest.raises(SystemExit) as left:
        kernel_mod.main(["gateway", "keys", "list"])
    assert left.value.code == 0
    assert capsys.readouterr().out == "no gateway keys\n"
    _, record = _issue(store, env)
    monkeypatch.setenv("NGARI_DATA_DIR", str(tmp_path / "elsewhere"))
    with pytest.raises(SystemExit) as left:
        kernel_mod.main(["gateway", "--data-dir", env["NGARI_DATA_DIR"], "keys",
                         "revoke", record["id"]])  # fmt: skip
    assert left.value.code == 0
    assert f"key {record['id']} of CEO revoked" in capsys.readouterr().out
    with pytest.raises(SystemExit) as left:
        kernel_mod.main(["gateway", "keys", "revoke", record["id"]])
    assert left.value.code == 0  # the other directory holds no record of it
    assert "is in no record" in capsys.readouterr().out
    assert not gateway_keys.keys_path(tmp_path / "elsewhere" / "sovereign").exists()


# -- the pages -------------------------------------------------------------------------


def test_the_page_gives_the_numbers_and_reasons_the_code_has():
    assert gateway_keys.DEFAULT_HOURS == 24 and gateway_keys.MAX_HOURS == 168
    assert gateway_keys.DEFAULT_RENEW_DAYS == 30 and gateway_keys.MAX_RENEW_DAYS == 90
    assert gateway_keys.KEPT_DAYS == 30 and gateway_keys.MAX_UIDS == 16
    assert "lasts 24 hours unless `--hours` says otherwise, and 168 at most" in DOC
    assert "for 30 days (`--renew-days`, 0 to 90)" in DOC
    assert "up to 16 user ids" in DOC
    assert "dropped from the file 30 days after" in DOC
    assert "`ngk_<id>_<secret>`" in DOC and "`sovereign/gateway/keys.json`" in DOC
    assert "The key must name the user id that runs the command." in DOC
    assert "the card signs the key's id and the SHA-256 of its secret" in DOC
    assert (
        "reason `file`" in DOC and "`operator`, `reuse`, `file` or `run`" in AUDIT_DOC
    )
    assert "`signed_at`, `nonce`, `signature`" in AUDIT_DOC
    assert "`body_sha256` (the SHA-256 of the bytes the card signed)" in AUDIT_DOC
    assert "Entries are taken by the action they parse to" in AUDIT_DOC
    assert "presenting it revokes nothing" in DOC
    assert "the next `gateway keys renew` of FILE writes it first" in DOC
    assert "A read that fails keeps nothing of what it checked." in DOC
    assert "a read without the audit key writes nothing" in DOC
    assert "`install -o AGENTUSER -m 0600 FILE DEST`" in DOC
    assert "read up to that size without the lock" in DOC
    assert "a renewal entry without a MAC counts for nothing" in DOC
    assert "`check_key(presented, now, uid=UID)`" in DOC
    reasons = {
        getattr(gateway_keys, name)
        for name in (
            "MALFORMED", "BAD_KEY", "NOT_RECORDED", "KEY_REVOKED", "KEY_RETIRED",
            "EXPIRED", "WRONG_UID", "SUSPENDED", "PAUSED", "NOT_SPONSORED", "SUPERSEDED",
            "UNREADABLE", "LOG_UNREADABLE", "LOG_BROKEN", "CLOCK", "NOT_RENEWABLE",
        )
    }  # fmt: skip
    assert reasons == REASONS
    for reason in REASONS:
        assert f"| `{reason}` |" in DOC, reason
    for action in (
        "gateway_key_minted", "gateway_key_renewed", "gateway_key_revoked",
        "gateway_key_mint_refused", "gateway_refused",
    ):  # fmt: skip
        assert f"`{action}`" in DOC and f"`{action}`" in AUDIT_DOC, action
    assert "## Gateway key entries" in (ROOT / "docs" / "AUDIT_LOG.md").read_text()
    assert "The gateway service reads these keys" in DOC


def test_a_renewal_run_on_a_waiting_successor_file_is_refused(site, tmp_path, capsys):
    store, env = site
    presented, _ = _issue(
        store, env, uids=(ME,), hours=5, now=_now() - timedelta(hours=1)
    )
    waiting = tmp_path / "ceo.key.next"
    waiting.write_text(presented + "\n")
    before = _held(store)
    assert _gateway(env, "renew", "--key-file", str(waiting)) != 0
    err = capsys.readouterr().err
    assert "waiting successor" in err and presented not in err
    assert _held(store) == before
    assert waiting.read_text().strip() == presented
    assert not (tmp_path / "ceo.key.next.next").exists()


def test_a_torn_tail_followed_by_a_line_too_long_stops_every_key(site, monkeypatch):
    store, env = site
    presented, record = _issue(store, env)
    longest = max(len(x) for x in _log(store).read_bytes().splitlines(keepends=True))
    monkeypatch.setattr(gateway_keys, "LOG_LINE_BYTES", longest)
    with _log(store).open("ab") as log:
        log.write(b'{"half": \n')
    # A tail a write cut short is let stand ...
    assert _keys(store, env).check_key(presented, uid=ME)["key"] == record["id"]
    with _log(store).open("ab") as log:
        log.write(b"y" * (longest + 1) + b"\n")
    before = _log(store).read_bytes()
    # ... and a line too long after it is not: no key is let through.
    assert _refusal(store, env, presented).reason == "log unreadable"
    assert _log(store).read_bytes() == before
