"""ns-bos audit: verify the audit chain, print its anchor and show its entries.

`audit verify` checks the chain with its MACs; `audit anchor` prints the
anchor to keep off the machine; `audit show` prints the entries a check has
just verified, for inspection (21 CFR 11.10(b)). `audit adopt-legacy` vouches
for entries written before the log had a key, and `audit export target set`
records the target of the audit export; both are gated by the operator's
card and the admin role like a key command. Each derives the MAC key from
the master key, read through the configured provider, and none constructs
a data plane. `audit export run`, `show` and `status` read no key
(export.py), and neither does `audit verify-export`, which checks a copy the
export sent (export_check.py).
"""

import argparse
import json
import os
import signal
import sys
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, time, timedelta, timezone
from pathlib import Path

from . import (
    _WS,
    LEGACY_HISTORY,
    append_audit,
    audit_anchor,
    audit_failures,
    card_anchor,
    check_audit_chain,
    checked_copy,
    checkpoint,
    checkpoint_aside,
    checkpoint_log,
    export_check,
    fips,
    scan_audit_chain,
)
from . import export as audit_export
from .keys import KeyProviderError, provider_from_env
from .keys_cli import (
    MigrationError,
    describe_os_error,
    operator_actor,
    operator_gate,
    operator_line,
    sovereign_dir,
)
from .operator_auth import AUTH_ENV, CardAuthenticator, OperatorAuthError

CERTIFICATE_HELP = (
    "with an anchor an operator's card signed: the operator's certificate, as "
    "kept off the machine (else the one pinned here)"
)
NODE_KEY_HELP = (
    "the node's public key (PEM, from `audit node-key`), kept off the machine: "
    "checks a signed checkpoint's signature"
)


def _node_signer(store: Path, environ: Mapping[str, str]):
    """The key provider, when it holds a node signing key."""
    provider = provider_from_env(store / "keys", environ)
    if not callable(getattr(provider, "node_sign", None)):
        raise MigrationError(
            f"the {provider.name} key provider holds no node signing key; signed "
            "checkpoints need the tpm2 provider"
        )
    return provider


def _checkpoint(log: Path, mac_key: bytes, signer) -> dict:
    """Sign a checkpoint of the log, keep it beside the log and record it, as
    the running kernel does (checkpoint_log): the anchor is the chain state of
    a check, the entry is the next one after the entries it counts, and nothing
    added after the check is signed over. CheckpointBusy, which says to run the
    command again, when the log keeps changing."""
    try:
        record, _mark = checkpoint_log(
            log,
            mac_key,
            signer.node_public_key(),
            signer.node_sign,
            lambda held, *entry: append_audit(log, *entry, mac_key, held=held),
        )
    except checkpoint.CheckpointBusy as exc:
        raise checkpoint.CheckpointBusy(f"{exc}; run the command again") from None
    return record


def _set_aside_older(store: Path, env: Mapping[str, str], log: Path, args) -> int:
    """`audit checkpoint --set-aside-older`: list, or with --apply move, the
    signed checkpoint files that count more entries than the log holds or are
    signed an hour or more ahead of the clock. Only files whose signature
    checks against the node's key are moved; the move is recorded in a keyed
    entry first."""
    if args.pin_file and not args.apply:
        raise ValueError("--pin-file goes with --apply")
    operator = None
    if args.apply:
        operator = operator_gate(
            "checkpoint-set-aside", store, env, args.pin_file, family="audit"
        )
        if operator:
            print(operator_line(operator))
    mac_key = _mac_key(store, env)
    reason = check_audit_chain(log, mac_key, None)
    if reason:
        print(f"audit checkpoint: FAILED: {reason}", file=sys.stderr)
        return 1
    pem = _node_signer(store, env).node_public_key()
    chosen = checkpoint_aside.plan(log, pem, audit_anchor(log)["entries"])
    for line in checkpoint_aside.describe(chosen):
        print(line)
    if not chosen.move:
        print("no checkpoint file to set aside")
        return 0
    if not args.apply:
        print(
            f"{len(chosen.move)} files would be moved aside; nothing was changed "
            "(--apply moves them)"
        )
        return 0
    actor = operator_actor(operator) if operator else "operator"
    folder = checkpoint_aside.apply(log, chosen, actor, mac_key, append_audit)
    print(f"moved {len(chosen.move)} checkpoint files into {folder}; recorded")
    return 0


def _mac_key(store: Path, environ: Mapping[str, str]) -> bytes:
    provider = provider_from_env(store / "keys", environ)
    return provider.working_keys(may_create=False).audit


def load_anchor(
    path: str,
    node_key: str | None = None,
    certificate: str | None = None,
    operators_dir: Path | None = None,
) -> dict:
    """The anchor in a file: a plain one from `audit anchor`, a signed
    checkpoint, whose signature is checked first against the node's public
    key in the file node_key names, or an anchor an operator's card signed,
    checked against the certificate in the file certificate names, else the
    one pinned or retired in operators_dir. A signed anchor is never taken
    on its own word: one whose signature does not check is refused, not read
    as unsigned. A card-signed anchor's dict also says who signed it and
    what it was checked against, under signed_by."""
    try:
        anchor = json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read anchor {path}: {exc}") from None
    except RecursionError:
        raise ValueError(f"cannot read anchor {path}: nested too deep") from None
    if card_anchor.is_card_anchor(anchor):
        if node_key is not None:
            raise ValueError(
                f"{path} was signed by an operator's card, not by a node: give "
                "--certificate, or nothing, instead of --node-key"
            )
        return card_anchor.check(
            anchor,
            operators_dir or Path("operators"),
            Path(certificate) if certificate else None,
        )
    if certificate is not None:
        raise ValueError(
            f"{path} was not signed by an operator's card: --certificate has "
            "nothing to check"
        )
    if checkpoint.is_checkpoint(anchor):
        if node_key is None:
            raise ValueError(
                f"{path} is a signed checkpoint; give --node-key with the node's "
                "public key, as recorded off the machine, to check its signature"
            )
        try:
            pem = Path(node_key).read_bytes()
        except OSError as exc:
            raise ValueError(f"cannot read the node key {node_key}: {exc}") from None
        return checkpoint.verify(anchor, pem)
    if node_key is not None:
        raise ValueError(f"{path} is not signed: --node-key has nothing to check")
    if not (
        isinstance(anchor, dict)
        and type(anchor.get("entries")) is int
        and anchor["entries"] >= 0
        and isinstance(anchor.get("tail"), str)
        and len(anchor["tail"]) == 64
    ):
        raise ValueError(f"{path} is not an audit anchor")
    return anchor


def adopt_legacy(log: Path, mac_key: bytes, actor: str = "operator") -> int:
    """Append a keyed entry naming the unkeyed history's count and tail hash,
    after checking every hash and link in the log. An operator's decision to
    trust what was there before the key; never done on its own. actor is the
    operator the card gate let through, when it is on."""
    reason, chain = scan_audit_chain(log, mac_key)
    if reason:
        print(f"audit adopt-legacy: FAILED: {reason}", file=sys.stderr)
        return 1
    if not chain.unkeyed:
        print("audit adopt-legacy: no entries from before the key; nothing to adopt")
        return 0
    if chain.attested:
        print("audit adopt-legacy: the history is already attested; nothing to do")
        return 0
    details = {"entries": chain.unkeyed, "tail": chain.unkeyed_tail}
    append_audit(log, LEGACY_HISTORY, actor, "audit", details, mac_key)
    print(
        f"adopted {chain.unkeyed} entries written before the key "
        f"(tail {chain.unkeyed_tail[:16]}); the log now verifies"
    )
    return 0


def _iso(value: str) -> datetime:
    """datetime.fromisoformat, with a trailing Z for UTC, which Python takes
    only from 3.11 on; the kernel runs on 3.10."""
    if value[-1:] in ("Z", "z"):
        # Operator input may spell the Z in lower case; a Z needs a digit
        # before it, as Python 3.11 and up also require.
        if value[-2:-1] not in tuple("0123456789"):
            raise ValueError("not a time")
        value = value[:-1] + "+00:00"
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is None:  # a bare date: the + is read as a separator
            raise ValueError("not a time")
        return moment
    return datetime.fromisoformat(value)


def _day(value: str, end: bool) -> datetime:
    """--since and --until: a UTC date (the whole day) or an ISO 8601 time."""
    try:
        if len(value) == 10:
            day = datetime.combine(datetime.fromisoformat(value), time(), timezone.utc)
            if not end:
                return day
            try:
                return day + timedelta(days=1)
            except OverflowError:  # 9999-12-31: the end of the calendar
                return datetime.max.replace(tzinfo=timezone.utc)
        moment = _iso(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a date (2026-10-31) or a time (2026-10-31T14:05:09Z)"
        ) from None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _value(value) -> str:
    """A string as it is when printable with no space, quote or =; anything
    else as JSON, which escapes control, format and non-ASCII characters.
    So no value an agent wrote can move the cursor, add a line or stop the
    output on a strict UTF-8 terminal."""
    if (
        isinstance(value, str)
        and value
        and value.isprintable()
        and not any(c in value for c in ' "=')
    ):
        return value
    return json.dumps(value, sort_keys=True)


def _readable(number: int, entry: dict) -> str:
    details = entry.get("details")
    if isinstance(details, dict):
        shown = " ".join(f"{_value(k)}={_value(v)}" for k, v in sorted(details.items()))
    else:
        shown = _value(details)
    head = [str(number), entry.get("timestamp"), entry.get("action"),
            entry.get("actor"), entry.get("resource")]  # fmt: skip
    return "  ".join(_value(x) for x in head) + (f"  {shown}" if shown else "")


def _when(entry: dict) -> datetime | None:
    try:
        moment = _iso(entry["timestamp"])
    except (KeyError, TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def show(lines: Iterable[bytes], args) -> tuple[list[str], int, int]:
    """The lines to print for the entries args selects, the number shown
    and the number of entries in the log."""
    out, shown, number = [], 0, 0
    for line in lines:
        if not line.strip(_WS):  # blank exactly as the check counts it
            continue
        number += 1
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict):
                raise TypeError
        except (ValueError, TypeError, RecursionError):
            out.append(f"{number}  unreadable line")
            continue
        when = _when(entry)
        if (
            (args.action and entry.get("action") not in args.action)
            or (args.actor is not None and entry.get("actor") != args.actor)
            or (args.since and (when is None or when < args.since))
            or (args.until and (when is None or when >= args.until))
        ):
            continue
        shown += 1
        out.append(
            line.decode().rstrip("\n") if args.json else _readable(number, entry)
        )
    return out, shown, number


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos audit", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="verify hashes, chain and MACs")
    check.add_argument(
        "--anchor", help="anchor file from `audit anchor`, or a signed checkpoint"
    )
    check.add_argument("--node-key", help=NODE_KEY_HELP)
    check.add_argument("--certificate", help=CERTIFICATE_HELP)
    anchor_cmd = sub.add_parser("anchor", help="verify, then print the anchor as JSON")
    anchor_cmd.add_argument(
        "--sign",
        action="store_true",
        help="have a named operator's card sign it (for a machine with no TPM)",
    )
    anchor_cmd.add_argument(
        "--pin-file", help="with --sign: the card PIN (else the terminal)"
    )
    made_cmd = sub.add_parser(
        "checkpoint",
        help="verify, then sign a checkpoint with the node's TPM key and print it",
    )
    made_cmd.add_argument(
        "--set-aside-older",
        action="store_true",
        help="list the signed checkpoint files that count more entries than the "
        "log holds, or are signed an hour or more ahead of the clock (after a "
        "restore or a clock correction); with --apply, move them aside",
    )
    made_cmd.add_argument(
        "--apply",
        action="store_true",
        help="with --set-aside-older: record and move them (gated like a key "
        "command); nothing is deleted",
    )
    made_cmd.add_argument(
        "--pin-file", help=f"with --apply: card PIN, when {AUTH_ENV}=card"
    )
    sub.add_parser(
        "node-key", help="print the node's public signing key, to record elsewhere"
    )
    adopt = sub.add_parser(
        "adopt-legacy",
        help="vouch for the entries written before the log had a key (an upgrade)",
    )
    adopt.add_argument(
        "--pin-file", help=f"card PIN, when {AUTH_ENV}=card (else the terminal)"
    )
    listing = sub.add_parser(
        "show", help="verify, then print the entries for inspection"
    )
    listing.add_argument(
        "--anchor", help="anchor file from `audit anchor`, or a signed checkpoint"
    )
    listing.add_argument("--node-key", help=NODE_KEY_HELP)
    listing.add_argument("--certificate", help=CERTIFICATE_HELP)
    listing.add_argument(
        "--action", action="append", help="only this action (repeatable)"
    )
    listing.add_argument("--actor", help="only entries by this actor")
    listing.add_argument(
        "--since", type=lambda v: _day(v, False), help="from this UTC date or time"
    )
    listing.add_argument(
        "--until",
        type=lambda v: _day(v, True),
        help="up to this UTC date (inclusive) or time",
    )
    listing.add_argument(
        "--json", action="store_true", help="the entries as stored, one JSON line each"
    )
    listing.add_argument(
        "--unverified",
        action="store_true",
        help="print a log that fails its check, under a NOT VERIFIED line (exit 1)",
    )
    _export_parser(sub)
    received = sub.add_parser(
        "verify-export",
        description="check an exported copy of the log, without the audit key. "
        "Exit status: 0 verified and anchored (the last entry held is a signed "
        "checkpoint's entry or the entry that records it), or links only with "
        "--no-anchor; 1 findings; 2 cannot check; 3 not anchored.",
        help="check an exported copy of the log, without the audit key: exit 0 "
        "verified and anchored, 1 findings, 2 cannot check, 3 not anchored "
        "(docs/SIEM_EXPORT.md)",
    )
    received.add_argument("file", help="the messages the export sent, as stored")
    received.add_argument("--node-key", help=NODE_KEY_HELP)
    received.add_argument(
        "--checkpoint",
        action="append",
        default=[],
        help="a signed checkpoint file from the node (repeatable)",
    )
    received.add_argument(
        "--checkpoint-dir",
        help="a folder of the node's checkpoint-* files (the names `audit "
        "checkpoint` keeps them under)",
    )
    received.add_argument(
        "--partial",
        action="store_true",
        help="the file starts after the first entry: do not expect entry 1",
    )
    received.add_argument(
        "--require-checkpoint",
        action="store_true",
        help="a finding (exit 1) unless a signed checkpoint, or the entry that "
        "records it, is the last entry held",
    )
    received.add_argument(
        "--no-anchor",
        action="store_true",
        help="check hashes and links only: exit 0 says `links only`, not that "
        "the tail is the node's (without it, an export no signed checkpoint "
        "covers exits 3)",
    )
    received.add_argument(
        "--hostname",
        help="the host name every message must carry (else the first one seen)",
    )
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    log = store / "audit" / "sovereign_audit.log"

    try:
        if args.command == "verify-export":
            return _verify_export(args, env)
        fips.require(env)
        if args.command == "export":
            return _export(args, store, env)
        if args.command == "adopt-legacy":
            # The one audit command that writes: gated like a key command,
            # before the master key is read.
            operator = operator_gate(
                "adopt-legacy", store, env, args.pin_file, family="audit"
            )
            if operator:
                print(operator_line(operator))
            actor = operator_actor(operator) if operator else "operator"
            return adopt_legacy(log, _mac_key(store, env), actor)
        if args.command == "node-key":
            pem = _node_signer(store, env).node_public_key()
            print(pem.decode("ascii"), end="")
            print(f"node {checkpoint.node_id(pem)}")
            return 0
        if (
            args.command == "checkpoint"
            and not args.set_aside_older
            and (args.apply or args.pin_file)
        ):
            raise ValueError("--apply and --pin-file go with --set-aside-older")
        if args.command == "checkpoint" and args.set_aside_older:
            return _set_aside_older(store, env, log, args)
        mac_key = _mac_key(store, env)
        operators = store / "operators"
        if args.command == "anchor" and not args.sign and args.pin_file:
            raise ValueError("--pin-file goes with --sign")
        if args.command == "show":
            anchor = (
                load_anchor(args.anchor, args.node_key, args.certificate, operators)
                if args.anchor
                else None
            )
            reason, copy = checked_copy(log, mac_key, anchor)
            if reason and not args.unverified:
                copy.close()
                print(f"audit show: FAILED: {reason}; nothing shown (--unverified "
                      "shows it anyway)", file=sys.stderr)  # fmt: skip
                return 1
            with copy:
                lines, shown, total = show(copy, args)
            if reason:
                print(f"NOT VERIFIED: {reason}")
            elif not args.json:
                against = " and matches the anchor" if anchor else ""
                print(f"audit log verified: {total} entries{against}; {shown} shown")
                if anchor and "signed_by" in anchor:
                    print(f"the anchor was signed by {anchor['signed_by']}")
            for line in lines:
                print(line)
            return 1 if reason else 0
        anchor = None
        if getattr(args, "anchor", None):
            anchor = load_anchor(
                args.anchor,
                getattr(args, "node_key", None),
                getattr(args, "certificate", None),
                operators,
            )
        reason = check_audit_chain(log, mac_key, anchor)
        made = None
        if (
            args.command == "checkpoint"
            and not reason
            and not audit_failures(log)["count"]
        ):
            made = _checkpoint(log, mac_key, _node_signer(store, env))
    except (KeyProviderError, MigrationError, ValueError) as exc:
        print(f"audit {args.command}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"audit {args.command}: {describe_os_error(exc)}", file=sys.stderr)
        return 1
    if reason:
        print(f"audit {args.command}: FAILED: {reason}", file=sys.stderr)
        return 1
    lost = audit_failures(log)
    if lost["count"]:
        # The chain holds, and entries are missing from its end.
        since = f" since {lost['first']}" if lost["first"] else ""
        print(
            f"audit {args.command}: FAILED: {lost['count']} audit entries could "
            f"not be written{since} and are not in the log; the next kernel start "
            "records the gap",
            file=sys.stderr,
        )
        return 1
    if args.command == "anchor" and args.sign:
        try:
            signed = _sign_anchor(store, env, log, mac_key, args.pin_file)
        except (OperatorAuthError, MigrationError) as exc:
            print(f"audit anchor: {exc}", file=sys.stderr)
            return 1
        except OSError as exc:
            print(f"audit anchor: {describe_os_error(exc)}", file=sys.stderr)
            return 1
        print(json.dumps(signed, sort_keys=True))
    elif args.command == "anchor":
        print(json.dumps(audit_anchor(log)))
    elif args.command == "checkpoint":
        print(json.dumps(made, sort_keys=True))
    else:
        entries = audit_anchor(log)["entries"]
        against = " and matches the anchor" if anchor else ""
        print(f"audit log OK: {entries} entries verified{against}")
        if anchor and "signed_by" in anchor:
            print(f"the anchor was signed by {anchor['signed_by']}")
    return 0


def _verify_export(args, env: Mapping[str, str]) -> int:
    """The receiver's check. It runs only where FIPS mode, when required, is
    on; a refusal is "cannot check", status 2, as the check's own are."""
    try:
        fips.require(env)
    except KeyProviderError as exc:
        return export_check.refuse(sys.stderr, str(exc))
    return export_check.run(
        args.file,
        sys.stdout,
        sys.stderr,
        node_key=args.node_key,
        checkpoints=args.checkpoint,
        checkpoint_dir=args.checkpoint_dir,
        partial=args.partial,
        require_checkpoint=args.require_checkpoint,
        no_anchor=args.no_anchor,
        hostname=args.hostname,
    )


def _export_parser(sub) -> None:
    export = sub.add_parser(
        "export",
        help="send the log to a syslog receiver on this machine (docs/SIEM_EXPORT.md)",
    )
    commands = export.add_subparsers(dest="export_command", required=True)
    target = commands.add_parser("target", help="set where the export sends to")
    target_commands = target.add_subparsers(dest="target_command", required=True)
    choose = target_commands.add_parser(
        "set", help="record and set the target: a Unix socket or a loopback TCP port"
    )
    where = choose.add_mutually_exclusive_group(required=True)
    where.add_argument("--unix", metavar="PATH", help="a Unix socket on this machine")
    where.add_argument(
        "--tcp", metavar="ADDRESS:PORT", help="127.0.0.1:PORT, [::1]:PORT"
    )
    where.add_argument(
        "--udp", metavar="ADDRESS:PORT", help="refused: UDP has no delivery"
    )
    choose.add_argument(
        "--hostname", help="the HOSTNAME the messages carry (default this machine's)"
    )
    choose.add_argument(
        "--pin-file", help=f"card PIN, when {AUTH_ENV}=card (else the terminal)"
    )
    commands.add_parser("show", help="print the target and whether it is recorded")
    run = commands.add_parser("run", help="send entries until stopped (a service)")
    run.add_argument(
        "--from-start",
        action="store_true",
        help="set the cursor aside and send from the first entry (duplicates)",
    )
    commands.add_parser("status", help="print the cursor, the lag and the last failure")


def _export(args, store: Path, env: Mapping[str, str]) -> int:
    """The audit export commands. Only `target set` reads the key."""
    what = args.export_command
    if what == "target":
        return _set_target(args, store, env)
    if what == "run":
        exporter = audit_export.Exporter(store)
        signal.signal(signal.SIGTERM, lambda *_: exporter.stop())
        signal.signal(signal.SIGINT, lambda *_: exporter.stop())
        return exporter.run(from_start=args.from_start)
    if what == "status":
        state = audit_export.status(store)
        if state["cursor_problem"]:
            print(f"cursor: {state['cursor_problem']}")
        else:
            print(f"cursor: entry {state['entries']} ({state['hash'][:16]})")
            print(f"lag: {state['lag']} entries")
            print(f"last success: {state['last_success'] or 'none'}")
        failure = state["last_failure"]
        cleared = " (resumed since)" if state["failure_cleared"] else ""
        print(f"last failure: {failure or 'none'}{cleared if failure else ''}")
        return 1 if state["cursor_problem"] else 0
    try:
        target = audit_export.load_target(store)
    except audit_export.Refused as exc:
        print(f"audit export show: {exc.reason}")
        return 0 if exc.reason == audit_export.NO_TARGET else 1
    recorded, _ = audit_export.recorded_target(audit_export.audit_log(store))
    print(f"target: {target.kind} {target.where()}")
    print(f"hostname: {target.hostname}")
    print(f"sha256: {target.sha256}")
    print(f"recorded: {'yes' if recorded == target.sha256 else 'no'}")
    return 0 if recorded == target.sha256 else 1


def _set_target(args, store: Path, env: Mapping[str, str]) -> int:
    """Check the target, pass the card gate, record it keyed, then write
    the file. A target that is not local is refused before the gate."""
    try:
        if args.udp is not None:
            raise audit_export.Refused(audit_export.UDP)
        if args.unix is not None:
            kind, where = "unix", args.unix
        else:
            kind, where = "tcp", audit_export.parse_tcp(args.tcp)
        hostname = args.hostname or audit_export.default_hostname()
        if not audit_export.HOSTNAME.fullmatch(hostname):
            raise audit_export.Refused(audit_export.BAD_HOSTNAME)
        data = audit_export.target_bytes(kind, where, hostname)
        target = audit_export.check_target(data)
    except audit_export.Refused as exc:
        print(f"audit export target set: refused: {exc.reason}", file=sys.stderr)
        return 1
    operator = operator_gate("export-target", store, env, args.pin_file, family="audit")
    if operator:
        print(operator_line(operator))
    actor = operator_actor(operator) if operator else "operator"
    path = audit_export.set_target(store, data, actor, _mac_key(store, env))
    print(
        f"audit export target: {target.kind} {target.where()}, recorded; written to {path}"
    )
    return 0


def _sign_anchor(store: Path, env, log: Path, mac_key: bytes, pin_file) -> dict:
    """An anchor of the log, which the caller has verified, signed by the
    named operator whose card is in the reader. The signature and a refusal
    are both recorded, keyed; no PIN is."""
    from .keys_cli import read_passphrase

    anchor = audit_anchor(log)
    try:
        pin = read_passphrase(
            pin_file, confirm=False, prompt="Card PIN: ", option="--pin-file"
        )
        card = CardAuthenticator.from_env(store / "operators", env)
        signed = card_anchor.sign(card, anchor, pin)
    except OperatorAuthError as exc:
        append_audit(
            log, "audit_anchor_refused", exc.fingerprint, "audit",
            {"reason": exc.reason}, mac_key,
        )  # fmt: skip
        raise
    except MigrationError as exc:  # no PIN to be had
        append_audit(
            log, "audit_anchor_refused", "unknown", "audit", {"reason": "no pin"},
            mac_key,
        )  # fmt: skip
        raise OperatorAuthError(str(exc), "no pin") from None
    append_audit(
        log, "audit_anchor_signed", signed["user"], "audit",
        {k: signed[k] for k in ("entries", "tail", "fingerprint", "signed_at")},
        mac_key,
    )  # fmt: skip
    return signed
