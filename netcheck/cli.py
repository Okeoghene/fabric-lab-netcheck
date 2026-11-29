"""netcheck command line. Exactly four commands: validate, links, run, repair.

How a command flows:
  1. Parse the arguments.
  2. Load and sanity-check intent/ (every command needs it, so a bad
     source of truth stops everything before a single device is touched).
  3. Dispatch to the command. Only `run` is built so far; the others
     report "not built yet" and exit 3.

Exit codes:
  0  success
  1  ran, but at least one device failed           (from run.EXIT_FAILURES)
  2  refused, or bad intent / selection / credentials
  3  command not built yet
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .inventory import IntentError, load_intent

EXIT_NOT_BUILT = 3


def _build_parser() -> argparse.ArgumentParser:
    """Define every command and flag. The help strings are what `netcheck -h` prints."""
    # --- options shared by every command ---------------------------------
    p = argparse.ArgumentParser(prog="netcheck", description="Leaf-spine fabric checks and safe repair.")
    p.add_argument("--version", action="version", version=f"netcheck {__version__}")
    p.add_argument("--intent", default="intent", help="directory with inventory.yaml + cabling.yaml")
    p.add_argument("--workers", type=int, default=5, help="max parallel SSH sessions (default 5)")
    sub = p.add_subparsers(dest="command", required=True)

    # --- placeholders for later stages (S5, S6) --------------------------
    sub.add_parser("validate", help="compare the live fabric against intent (S5)")
    sub.add_parser("links", help="per-link health: healthy / degraded / down (S6)")

    # --- run: the only command built so far ------------------------------
    # Target selection: no --devices and no --role means the whole fabric.
    # The two filters combine (e.g. --devices leaf1 spine1 --role leaf -> leaf1).
    r = sub.add_parser("run", help="run a read-only command across the fleet")
    r.add_argument("cmd", help='e.g. "show ip bgp summary"')
    r.add_argument("--devices", nargs="+", help="target these devices only")
    r.add_argument("--role", choices=["spine", "leaf"], help="target one role only")
    r.add_argument("--dry-run", action="store_true", help="show targets, touch nothing")
    r.add_argument("--max-devices", type=int, help="refuse if more devices than this are targeted")
    r.add_argument("--save", metavar="DIR", help="save each device's output (e.g. tests/fixtures)")

    # --- repair: placeholder for S7 --------------------------------------
    rp = sub.add_parser("repair", help="detect -> drain -> ticket -> RMA -> undrain -> verify (S7)")
    rp.add_argument("--link", help="link id from cabling.yaml, e.g. L5")
    return p


def main(argv: list[str] | None = None) -> int:
    """Entry point (the `netcheck` script in pyproject.toml). Returns the process exit code."""
    args = _build_parser().parse_args(argv)

    # Step 1: load the source of truth. Any inconsistency stops here.
    try:
        intent = load_intent(args.intent)
    except IntentError as exc:
        print(f"intent error: {exc}", file=sys.stderr)
        return 2

    if args.command == "run":
        # Imported here, not at the top, so commands that don't need SSH
        # never load the transport code.
        from .run import EXIT_REFUSED, execute, plan
        from .transport import CredentialError, NetmikoTransport, credentials, load_dotenv

        # Step 2: turn --devices / --role into a concrete device list.
        # A misspelt device name is an error, never silently skipped.
        try:
            devices = intent.select(args.devices, args.role)
        except IntentError as exc:
            print(exc, file=sys.stderr)
            return 2

        # Step 3: safety checks (read-only command? blast radius?).
        # Done before credentials are even read, so a refused run never logs in.
        refusal = plan(devices, args.cmd, args.max_devices)   # safety first, before any credentials
        if refusal:
            print(refusal)
            return EXIT_REFUSED

        # Step 4: build the SSH transport, unless this is a dry run.
        # A dry run needs no credentials and opens no connections.
        transport = None
        if not args.dry_run:
            load_dotenv()                          # pulls NETCHECK_USER / NETCHECK_PASS from .env
            try:
                user, password = credentials(intent)
            except CredentialError as exc:
                print(exc, file=sys.stderr)
                return 2
            transport = NetmikoTransport(intent.platform, user, password)

        # Step 5: run it. execute() repeats the safety checks itself, so it
        # stays safe even when called directly (e.g. from tests).
        return execute(devices, args.cmd, transport, dry_run=args.dry_run,
                       max_devices=args.max_devices, workers=args.workers, save_dir=args.save)

    # validate / links / repair are declared but not implemented yet.
    print(f"'{args.command}' is not built yet (coming in S5/S6/S7).")
    return EXIT_NOT_BUILT


if __name__ == "__main__":
    sys.exit(main())
