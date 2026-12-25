"""ns-bos console: the console's settings and trust material at the command
line (docs/CHANGE_REQUESTS.md, docs/CONSOLE_TRUST.md).

`console disable` works with the kernel stopped: it takes the lock the kernel
takes, writes a version equal to the one in force with the console off and no
test login, and records it. It needs an admin's card where the card gate is on,
and it is the way back when nothing else is.
"""

import argparse
import contextlib
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import timedelta
from pathlib import Path

from . import append_audit, node_id
from . import console_settings as cs
from . import console_test_login as ctl
from . import console_trust as ct
from .changes import (
    TEST_LOGIN_CLASS,
    ChangeError,
    identities_by_user,
    stamp,
    utc_now,
)
from .changes_cli import (
    _card,
    _log,
    _pin,
    draft,
    draft_request,
    sign,
    try_state_check,
)
from .keys import KeyProviderError
from .keys_cli import MigrationError, describe_os_error, operator_gate, sovereign_dir
from .operator_auth import OperatorAuthError, load_pinned
from .roles import load_roles


def disable(
    store: Path,
    environ: Mapping[str, str],
    pin_file: str | None,
    final_try_ok: bool = False,
) -> list[str]:
    """Turn the console off and clear the test login, under the lock, with the
    kernel running or not."""
    try_state_check(store, environ, final_try_ok)
    facts = operator_gate(
        "disable", store, environ, pin_file, family="console", tries_read=True
    )
    actor = (facts or {}).get("user") or (facts or {}).get("fingerprint") or "local"
    fingerprint = (facts or {}).get("fingerprint", "-")

    def record(details: dict) -> None:
        try:
            append_audit(
                _log(store), "console_emergency_disabled", actor, "console",
                {**details, "fingerprint": fingerprint},
            )  # fmt: skip
        except OSError as exc:
            raise MigrationError(
                f"the audit entry could not be written ({describe_os_error(exc)}); "
                "nothing was changed"
            ) from None

    try:
        done = cs.emergency_disable(store, record, stamp(utc_now()))
    except cs.SettingsError as exc:
        raise ChangeError(
            f"the version in force does not check: {exc}", "held"
        ) from None
    return [
        f"console disabled: version {done['from_version']} -> {done['to_version']}",
        "a change pending confirm is closed by the kernel at its next tick or start",
    ]


def _record(store: Path, action: str, actor: str, resource: str, details: dict) -> None:
    try:
        append_audit(_log(store), action, actor, resource, details)
    except OSError as exc:
        raise MigrationError(
            f"{action.replace('_', ' ')}: done, but the audit entry could not be "
            f"written ({describe_os_error(exc)}). Fix the audit log."
        ) from None


def _crl_record(store: Path):
    """The writer of the import entry, which the import runs under its lock."""

    def record(done: ct.Imported) -> None:
        details = {
            "number": done.number, "this_update": done.this_update,
            "next_update": done.next_update, "sha256": done.sha256,
            "revoked": done.revoked,
        }  # fmt: skip
        if done.reset_change:
            details["reset_change"] = done.reset_change
        append_audit(_log(store), "console_crl_imported", "local", done.issuer, details)

    return record


def crl_import(
    store: Path, environ: Mapping[str, str], files: Sequence[str]
) -> tuple[list[str], bool]:
    """Import each CRL file, offline and with no card: a CRL is signed by its
    CA and can only add revocations or refresh dates. Each file is recorded as
    imported or refused. Returns the lines to show and whether every file was
    imported."""
    openssl = ct.Openssl(environ)
    lines, ok = [], True
    for name in files:
        data = b""
        try:
            data = ct.read_crl_file(Path(name))
            done = ct.import_crl(
                store, data, utc_now(), openssl, record=_crl_record(store)
            )
        except ct.TrustError as exc:
            ok = False
            _record(
                store, "console_crl_refused", "local",
                ct.issuer_of(store, data) if data else "-", {"reason": exc.reason},
            )  # fmt: skip
            lines.append(f"{name}: refused ({exc.reason}): {exc}")
            continue
        except OSError as exc:
            raise MigrationError(
                f"{name}: the CRL could not be kept ({describe_os_error(exc)}); "
                "nothing was changed"
            ) from None
        lines.append(
            f"{name}: imported for CA {done.issuer[:16]}, number {done.number}, "
            f"valid until {done.next_update}, {done.revoked} revoked"
        )
    return lines, ok


def crl_reset(store: Path, issuer: str, by: str, summary: str) -> list[str]:
    """File the two-person change that lets the next CRL of one issuer be
    accepted although it is older than the one held."""
    if not ct._HEX64.fullmatch(issuer):
        raise ChangeError(
            "the issuer is the SHA-256 of the CA in lower-case hex", "ops"
        )
    lines = draft(
        store, "console.trust",
        [{"op": "add", "path": "/console/trust/crl_reset", "value": issuer}],
        by, summary, None, None, None,
    )  # fmt: skip
    return [
        *lines,
        "this change needs two persons: sign it, then have a second admin approve it",
        "the reset admits one CRL older than the one held, then is used up",
    ]


def trust_stage(store: Path, files: Sequence[str]) -> list[str]:
    """Put the CA certificates in PEM files into the bundle file. A CA is
    trusted only once a signed change names its SHA-256."""
    lines = []
    for name in files:
        try:
            data = cs.read_regular(Path(name), ct.MAX_BUNDLE_BYTES)
        except OSError:
            raise ChangeError(f"{name}: the file cannot be read", "ops") from None
        try:
            shas = ct.stage_cas(store, data)
        except ct.TrustError as exc:
            raise ChangeError(f"{name}: {exc}", "ops") from None
        lines += [f"{name}: staged {sha}" for sha in shas]
    lines.append("a staged CA is trusted once a console.trust change adds its SHA-256")
    return lines


def _hours_left(moment, now) -> str:
    return f"{(moment - now).total_seconds() / 3600:.1f}"


def trust_show(store: Path, now) -> list[str]:
    """What the kernel trusts and holds, read-only."""
    try:
        settings = ct.settings_in_force(store)
        bundle = ct.read_bundle(store)
    except ct.TrustError as exc:
        return [f"trust: {exc}"]
    held = ct.held_crls(store)
    limit = settings["crl_max_age_hours"]
    lines = [f"CRL age limit: {limit} hours"]
    for sha, cert in bundle.items():
        on = sha in settings["cas"]
        lines.append(
            f"CA {sha} {'trusted' if on else 'staged only'} "
            f"subject {_esc_text(cert.subject.rfc4514_string())} "
            f"not_after {stamp(ct.not_after(cert))}"
        )
        crl = held.get(sha)
        if not on:
            continue
        if crl is None:
            lines.append("  CRL: none held (revocation missing)")
        else:
            state = "fresh" if ct.fresh(crl, now, limit) else "stale"
            left = _hours_left(crl.next_update, now) if crl.next_update else "-"
            lines.append(
                f"  CRL number {crl.number} this_update {stamp(crl.this_update)} "
                f"next_update {stamp(crl.next_update) if crl.next_update else '-'} "
                f"{state}, {left} hours to next update, {crl.count()} revoked"
            )
        with contextlib.suppress(ct.TrustError):
            if ct.reset_pending(store, sha):
                lines.append("  a CRL reset is pending: the next import may be older")
    for sha in settings["cas"]:
        if sha not in bundle:
            lines.append(f"CA {sha} is named by the settings and is not in the bundle")
    clock = ct.clock_state(store, now)
    lines.append(
        "clock floor: "
        + (stamp(clock.floor) if clock.floor else "none")
        + (f", newest entry {stamp(clock.newest)}" if clock.newest else "")
    )
    return lines


def _esc_text(value: str) -> str:
    return ascii(value)


def clock_ack(
    store: Path,
    environ: Mapping[str, str],
    pin_file: str | None,
    confirm: Callable[[list[str]], bool],
    final_try_ok: bool = False,
) -> list[str]:
    """Record that the clock is right now, after a jump forward that was
    corrected. The kernel counts it only when the log shows such a jump, and
    never lets it set the floor below the newest entry before that jump. The
    state shown is read keyless (this command does not unseal the audit key),
    so a forged line can make a jump look answerable; the kernel reads the log
    under its key, so an acknowledgement it does not accept leaves the floor."""
    now = utc_now()
    state = ct.clock_state(store, now, environ)
    shown = [
        f"clock now: {stamp(now)}",
        f"floor: {stamp(state.floor) if state.floor else 'none'}",
        f"newest entry: {stamp(state.newest) if state.newest else 'none'}",
    ]
    if not state.jump:
        raise ChangeError(
            "the log shows no jump that the clock is now behind", "no jump"
        )
    if not state.ackable:
        raise ChangeError(
            "the entries written since that jump span more than seven days, so "
            "it is not a clock that jumped and was put right",
            "jump too old",
        )
    if state.pre_jump is not None and now < state.pre_jump - timedelta(
        seconds=ct.CLOCK_SLACK
    ):
        raise ChangeError(
            "the clock still reads earlier than the newest entry before the jump",
            "clock early",
        )
    if not confirm(shown):
        raise ChangeError("not confirmed", "not confirmed")
    try_state_check(store, environ, final_try_ok)
    roles = load_roles(store)
    if roles is None:
        raise ChangeError(
            "there is no roles file, so nothing is acknowledged", "no roles"
        )
    node = node_id.read_node(store)
    if node is None:
        raise ChangeError("this store has no node id", "node")
    old_floor = stamp(state.floor) if state.floor else "none"
    card = _card(store, environ).presented()
    if card["problem"]:
        raise ChangeError(card["problem"], "card")
    pin = _pin(pin_file)

    def message_for(user, name, fingerprint, signed_at, nonce):
        return ct.ack_message(
            ct.ack_body(node, old_floor, user, name, fingerprint, signed_at, nonce)
        )

    facts = _card(store, environ).sign_named(
        message_for,
        pin,
        roles,
        "admin",
        purpose="acknowledge the clock",
        expect=card["fingerprint"],
    )
    _record(
        store, "console_clock_acknowledged", facts["user"], "clock",
        {
            "old_floor": old_floor,
            "now": facts["signed_at"],
            "fingerprint": facts["fingerprint"],
            "user": facts["user"],
            "node": node,
            "signed_at": facts["signed_at"],
            "nonce": facts["nonce"],
            "signature": facts["signature"],
        },
    )  # fmt: skip
    after = ct.clock_state(store, utc_now(), environ)
    shown.append(f"floor after: {stamp(after.floor) if after.floor else 'none'}")
    return [*shown, "recorded: console_clock_acknowledged"]


def stdout_is_tty() -> bool:
    """Whether the PIN can be shown where only the operator sees it: a pipe or
    a file would keep it."""
    try:
        return sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def trust_problem(store: Path, environ: Mapping[str, str], user: str) -> str | None:
    """Why a test login cannot be made for user now, or None: a CA must be
    trusted, and the operator's certificate must pass the check a card open is
    held to. A login the console would refuse at every attempt is not made."""
    try:
        cert = load_pinned(store / "operators").get(
            identities_by_user(store)[user]["fingerprint"]
        )
    except (KeyError, OperatorAuthError, OSError):
        return f"{user} has no pinned certificate"
    if cert is None:
        return f"{user} has no pinned certificate"
    checker = ct.TrustChecker(store, openssl=ct.Openssl(environ))
    try:
        if not checker.configured():
            return "no CA is trusted, so a test login cannot be made"
        why = checker.problem(cert)
    except Exception:  # noqa: BLE001 - a check that cannot be made refuses
        return "the trust check cannot be made"
    return (
        None
        if why is None
        else f"the certificate of {user} fails the trust check ({why})"
    )


def test_login_enable(
    store: Path,
    environ: Mapping[str, str],
    user: str,
    hours: int,
    reason: str,
    pin_file: str | None,
    by: str | None = None,
    out: Callable[[str], None] = print,
) -> list[str]:
    """Make a PIN, draft the console.test_login change that carries its
    verifier, sign it with an admin's card and ask the kernel to apply it. The
    PIN is shown once, in the lines returned after the signature is made, and
    is written nowhere: the change holds the salt and the PBKDF2 output, and
    the kernel is told nothing else. It is refused unless standard output is a
    terminal."""
    if not stdout_is_tty():
        raise ChangeError(
            "the PIN is shown once, on a terminal, and standard output is not one",
            "terminal",
        )
    try:
        held = cs.in_force(store)
    except cs.SettingsError as exc:
        raise ChangeError(
            f"the version in force does not check: {exc}", "held"
        ) from None
    now = cs.effective(held.settings)
    if not now["enabled"]:
        raise ChangeError("the console is off: a test login needs it on", "tests")
    if not cs.is_loopback(now["bind"]["address"]):
        raise ChangeError("a test login needs the console bound to loopback", "tests")
    if by is None:
        card = _card(store, environ).presented()
        if card["problem"]:
            raise ChangeError(card["problem"], "card")
        by = card.get("user")
        if by is None:
            raise ChangeError(
                "the card in the reader has no named operator", "not named"
            )
    if identities_by_user(store).get(user) is None:
        raise ChangeError(f"{user} is not a named operator here", "not named")
    problem = trust_problem(store, environ, user)
    if problem is not None:
        raise ChangeError(problem, "chain")
    pin = ctl.mint_pin(environ)
    try:
        value = ctl.make_value(user, hours, reason, pin, environ)
    except ValueError as exc:
        raise ChangeError(str(exc), "ops") from None
    summary = f"PIN-only test login for {user} for {hours} hours"[:200]
    request, lines = draft_request(
        store, TEST_LOGIN_CLASS,
        [{"op": "set", "path": "/console/test_login", "value": value}],
        by, summary, None, None, None,
    )  # fmt: skip
    for line in lines:
        out(line)
    sign(store, environ, request["id"], "requester", pin_file, apply_now=True, out=out)
    return [
        f"test login for {user}: PIN {ctl.display_pin(pin)}",
        (
            "this PIN is shown once and is kept nowhere; the console reads it as "
            "typed, with or without the hyphens"
        ),
        f"the kernel makes it live at its next tick and it ends {hours} hours after that",
        (
            "it admits that one operator to a read-only session from the loopback "
            "address, locks after 3 wrong PINs in 15 minutes, and counts as a "
            "single factor in the posture check"
        ),
    ]


def test_login_disable(store: Path) -> list[str]:
    """Switch the test login in force off. It needs no card and cannot turn
    anything on."""
    return ctl.switch_off(store)


def status(store: Path) -> list[str]:
    state = cs.scan(store)
    try:
        base = cs.load_backed(store, state, state.expected)
    except cs.SettingsError as exc:
        return [f"version {state.expected} does not check: {exc}"]
    now = cs.effective(base.settings)
    lines = [
        f"version: {base.number}",
        f"console: {'on' if now['enabled'] else 'off'}",
    ]
    if state.pending:
        lines.append(
            f"pending confirm: {state.pending['id']} until {state.pending['confirm_until']}"
        )
    if state.held:
        lines.append(f"held: the revert of {state.held['change']} is not recorded yet")
    login = now["test_login"]
    if login is not None and ctl.in_force(login, state, utc_now()):
        lines.append(
            f"test login: on for {login['user']} until {login['expires_at']} "
            "(a PIN alone, from loopback)"
        )
    return lines


def _ask(shown: list[str]) -> bool:
    for line in shown:
        print(line)
    return input("Is the clock right? Type yes to record it: ").strip() == "yes"


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos console", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "status", help="show the version in force and any change pending confirm"
    )
    d = sub.add_parser(
        "disable", help="turn the console off now; works with the kernel stopped"
    )
    d.add_argument("--pin-file")
    d.add_argument(
        "--final-try-ok", action="store_true",
        help="go on although the card has one PIN try left",
    )  # fmt: skip
    crl = sub.add_parser("crl", help="import revocation lists, reset the anti-rollback")
    crl_sub = crl.add_subparsers(dest="crl_command", required=True)
    crl_sub.add_parser(
        "import", help="import CRL files (DER) offline; no card"
    ).add_argument("files", nargs="+", metavar="FILE")
    r = crl_sub.add_parser(
        "reset",
        help="file the two-person change that lets one issuer's next CRL be older",
    )
    r.add_argument("issuer", help="SHA-256 of the CA, lower-case hex")
    r.add_argument("--by", required=True, help="the user id of the requester")
    r.add_argument("--summary", default="", help="what the reset is for")
    tl = sub.add_parser(
        "test-login", help="a time-limited PIN-only login for testing, from loopback"
    )
    tl_sub = tl.add_subparsers(dest="test_command", required=True)
    e = tl_sub.add_parser(
        "enable",
        help="make a PIN, sign the change that carries its verifier with an admin's card",
    )
    e.add_argument("--user", required=True, help="the named operator the PIN admits")
    e.add_argument("--hours", required=True, type=int, help="1 to 24")
    e.add_argument("--reason", required=True, help="why the test login is needed")
    e.add_argument(
        "--by", help="the signer's user id (default: the card in the reader)"
    )
    e.add_argument("--pin-file", help="the card PIN, from a file")
    tl_sub.add_parser(
        "disable",
        help="switch the test login off now; no card, it can only turn it off",
    )
    ack = sub.add_parser(
        "clock-ack", help="record that the clock is right after a corrected jump"
    )
    ack.add_argument("--pin-file")
    ack.add_argument(
        "--yes", action="store_true", help="do not ask to confirm the clock"
    )
    ack.add_argument("--final-try-ok", action="store_true")
    trust = sub.add_parser("trust", help="the CA bundle, CRLs and clock floor")
    trust_sub = trust.add_subparsers(dest="trust_command", required=True)
    trust_sub.add_parser("show", help="show the CAs, the CRLs and the clock floor")
    trust_sub.add_parser(
        "stage", help="add CA certificates (PEM) to the bundle file; trusts none"
    ).add_argument("files", nargs="+", metavar="FILE")
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    code = 0
    try:
        if args.command == "disable":
            lines = disable(store, env, args.pin_file, args.final_try_ok)
        elif args.command == "crl" and args.crl_command == "import":
            lines, ok = crl_import(store, env, args.files)
            code = 0 if ok else 1
        elif args.command == "crl":
            lines = crl_reset(store, args.issuer, args.by, args.summary)
        elif args.command == "clock-ack":
            lines = clock_ack(
                store, env, args.pin_file,
                lambda shown: args.yes or _ask(shown), args.final_try_ok,
            )  # fmt: skip
        elif args.command == "test-login" and args.test_command == "enable":
            lines = test_login_enable(
                store, env, args.user, args.hours, args.reason, args.pin_file, args.by
            )
        elif args.command == "test-login":
            lines = test_login_disable(store)
        elif args.command == "trust" and args.trust_command == "show":
            lines = trust_show(store, utc_now())
        elif args.command == "trust":
            lines = trust_stage(store, args.files)
        else:
            lines = status(store)
    except ChangeError as exc:
        print(f"{args.command}: refused ({exc.reason}): {exc}", file=sys.stderr)
        return 1
    except (MigrationError, KeyProviderError) as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"{args.command}: {describe_os_error(exc)}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return code
