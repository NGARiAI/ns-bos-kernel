"""ns-bos gateway: keys that let a sponsored agent call the local AI gateway
(docs/AGENT_IDENTITY.md)."""

import argparse
import os
import sys
from collections.abc import Mapping, Sequence

from . import fips, gateway_keys
from .agent_manifest import ManifestError
from .keys import KeyProviderError
from .keys_cli import MigrationError, describe_os_error, sovereign_dir


def cli(
    argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None
) -> int:
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="ns-bos gateway", description=__doc__.split("\n")[0]
    )
    parser.add_argument(
        "--data-dir", help="kernel data directory (default $NGARI_DATA_DIR)"
    )
    groups = parser.add_subparsers(dest="group", required=True)
    keys = groups.add_parser("keys", help="mint, list, renew and revoke agent keys")
    sub = keys.add_subparsers(dest="command", required=True)
    minting = sub.add_parser(
        "mint", help="mint a key for a sponsored agent with your card"
    )
    minting.add_argument("agent", help="the agent's name")
    minting.add_argument(
        "--uid", type=int, action="append", required=True,
        help="a user id the key may be presented from (repeat)",
    )  # fmt: skip
    minting.add_argument(
        "--out", required=True, help="new file the key is written to, mode 0600"
    )
    minting.add_argument(
        "--hours", type=int, default=gateway_keys.DEFAULT_HOURS,
        help=f"hours the key lasts (default {gateway_keys.DEFAULT_HOURS}, "
        f"at most {gateway_keys.MAX_HOURS})",
    )  # fmt: skip
    minting.add_argument(
        "--renew-days", type=int, default=gateway_keys.DEFAULT_RENEW_DAYS,
        help="days the key can be renewed without a card (default "
        f"{gateway_keys.DEFAULT_RENEW_DAYS}, at most {gateway_keys.MAX_RENEW_DAYS})",
    )  # fmt: skip
    minting.add_argument(
        "--pin-file", help="file holding the card PIN (else the terminal)"
    )
    minting.add_argument(
        "--final-try-ok", action="store_true",
        help="send the PIN once when the card is on its last tries (never to a "
        "blocked card); without it the card is refused before the PIN",
    )  # fmt: skip
    sub.add_parser("list", help="every key record and its state; never a key")
    revoking = sub.add_parser(
        "revoke", help="revoke a key and its successors; needs no card"
    )
    revoking.add_argument("key", help="the key's id (gateway keys list)")
    renewing = sub.add_parser(
        "renew", help="replace the key in a file with a successor; needs no card"
    )
    renewing.add_argument(
        "--key-file", required=True, help="file holding the key; it gets the successor"
    )
    groups.add_parser(
        "usage",
        help="each agent's tokens and requests for the day, and whether the audit "
        "log agrees; reads files only, needs no key",
    )
    args = parser.parse_args(argv)
    store = sovereign_dir(env, args.data_dir)
    if args.group == "usage":
        return _usage(store, env)
    try:
        fips.require(env)
        if args.command == "mint":
            lines = gateway_keys.mint(
                store, env, args.agent, args.uid, args.hours, args.renew_days,
                args.out, args.pin_file, args.final_try_ok,
            )  # fmt: skip
        elif args.command == "revoke":
            lines = gateway_keys.revoke(store, args.key)
        elif args.command == "renew":
            lines = gateway_keys.renew(store, env, args.key_file)
        else:
            lines = gateway_keys.listing(store, env)
    except ManifestError as exc:
        print(f"{args.command}: NOT SPONSORED ({exc.reason}): {exc}", file=sys.stderr)
        return 1
    except (MigrationError, KeyProviderError) as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"{args.command}: {describe_os_error(exc)}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


def _usage(store, env) -> int:
    """`gateway usage`: what the meter has counted for the day, by agent and
    model, and whether the audit log agrees with the file."""
    from gateway import meter

    try:
        fips.require(env)
        lines = meter.listing(store)
    except meter.MeterError as exc:
        print(f"usage: {exc.reason}", file=sys.stderr)
        return 1
    except KeyProviderError as exc:
        print(f"usage: {exc}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0
