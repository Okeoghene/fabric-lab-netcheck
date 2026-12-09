"""netcheck command line. Exactly four commands: validate, links, run, repair."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .inventory import IntentError, load_intent

EXIT_NOT_BUILT = 3


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netcheck", description="Leaf-spine fabric checks and safe repair.")
    p.add_argument("--version", action="version", version=f"netcheck {__version__}")
    p.add_argument("--intent", default="intent", help="directory with inventory.yaml + cabling.yaml")
    p.add_argument("--workers", type=int, default=5, help="max parallel SSH sessions (default 5)")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="compare the live fabric against intent")
    v.add_argument("--from-fixtures", metavar="DIR", help="evaluate saved outputs instead of connecting (offline)")
    v.add_argument("-v", "--verbose", action="store_true", help="show passing checks too")
    lk = sub.add_parser("links", help="per-link health: healthy / degraded / down")
    lk.add_argument("--interval", type=float, default=10.0, help="seconds between counter samples (0 = single snapshot)")
    lk.add_argument("--flap-window", type=int, default=600, help="BGP up less than this many seconds counts as a recent flap")
    lk.add_argument("--from-fixtures", metavar="DIR", help="assess saved outputs instead of connecting (offline, no deltas)")
    lk.add_argument("--report", metavar="FILE", help="also write a Markdown report (faults, actions, open repairs)")
    lk.add_argument("--state-dir", default="var", help="where repair tickets + optic DB live (read-only here)")

    r = sub.add_parser("run", help="run a read-only command across the fleet")
    r.add_argument("cmd", help='e.g. "show ip bgp summary"')
    r.add_argument("--devices", nargs="+", help="target these devices only")
    r.add_argument("--role", choices=["spine", "leaf"], help="target one role only")
    r.add_argument("--dry-run", action="store_true", help="show targets, touch nothing")
    r.add_argument("--max-devices", type=int, help="refuse if more devices than this are targeted")
    r.add_argument("--save", metavar="DIR", help="save each device's output (e.g. tests/fixtures)")

    rp = sub.add_parser("repair", help="detect -> drain -> ticket -> RMA -> undrain -> verify (S7)")
    rp.add_argument("--link", required=True, help="link id from cabling.yaml, e.g. L5")
    rp.add_argument("--execute", action="store_true", help="actually change config (default: dry run)")
    rp.add_argument("--complete", action="store_true", help="after the part is swapped: undrain + verify + close")
    rp.add_argument("--new-serial", help="serial of the replacement optic (with --complete)")
    rp.add_argument("--force", action="store_true", help="drain even if the link looks healthy (planned work)")
    rp.add_argument("--interval", type=float, default=10.0, help="seconds between counter samples")
    rp.add_argument("--timeout", type=float, default=180.0, help="seconds to wait for convergence")
    rp.add_argument("--state-dir", default="var", help="where tickets + the optic database live")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        intent = load_intent(args.intent)
    except IntentError as exc:
        print(f"intent error: {exc}", file=sys.stderr)
        return 2

    if args.command == "run":
        from .run import EXIT_REFUSED, execute, plan
        from .transport import CredentialError, NetmikoTransport, credentials, load_dotenv

        try:
            devices = intent.select(args.devices, args.role)
        except IntentError as exc:
            print(exc, file=sys.stderr)
            return 2
        refusal = plan(devices, args.cmd, args.max_devices)   # safety first, before any credentials
        if refusal:
            print(refusal)
            return EXIT_REFUSED
        transport = None
        if not args.dry_run:
            load_dotenv()
            try:
                user, password = credentials(intent)
            except CredentialError as exc:
                print(exc, file=sys.stderr)
                return 2
            transport = NetmikoTransport(intent.platform, user, password)
        return execute(devices, args.cmd, transport, dry_run=args.dry_run,
                       max_devices=args.max_devices, workers=args.workers, save_dir=args.save)

    if args.command == "validate":
        from .transport import CredentialError, NetmikoTransport, credentials, load_dotenv
        from .validate import collect, evaluate, load_fixtures, report

        if args.from_fixtures:
            outputs, problems = load_fixtures(intent, args.from_fixtures), []
        else:
            load_dotenv()
            try:
                user, password = credentials(intent)
            except CredentialError as exc:
                print(exc, file=sys.stderr)
                return 2
            outputs, problems = collect(intent, NetmikoTransport(intent.platform, user, password), args.workers)
        return report(problems + evaluate(intent, outputs), verbose=args.verbose)

    if args.command == "links":
        from .links import COMMANDS, assess, collect as collect_links, report as report_links

        if args.from_fixtures:
            from .run import fixture_name
            from pathlib import Path
            first = {}
            for d in intent.select():
                base = Path(args.from_fixtures) / d.name
                first[d.name] = {c: (base / fixture_name(c)).read_text(encoding="utf-8")
                                 for c in COMMANDS if (base / fixture_name(c)).exists()}
            second, failed, interval = {}, [], 0.0
        else:
            from .transport import CredentialError, NetmikoTransport, credentials, load_dotenv
            load_dotenv()
            try:
                user, password = credentials(intent)
            except CredentialError as exc:
                print(exc, file=sys.stderr)
                return 2
            interval = args.interval
            if interval > 0:
                print(f"sampling counters twice, {interval:.0f}s apart...")
            first, second, failed = collect_links(intent, NetmikoTransport(intent.platform, user, password),
                                                  interval, args.workers)
        results = assess(intent, first, second, args.flap_window, interval)
        rc = report_links(results, failed)
        if args.report:
            from .report import render, write
            write(args.report, render(intent, results, failed, args.state_dir))
            print(f"report written: {args.report}")
        return rc

    if args.command == "repair":
        from pathlib import Path
        from .repair.optics import RepairStore, load_dom
        from .repair.tickets import JsonTicketer
        from .repair.workflow import Ctx, complete, start
        from .transport import CredentialError, NetmikoTransport, credentials, load_dotenv

        load_dotenv()
        try:
            user, password = credentials(intent)
        except CredentialError as exc:
            print(exc, file=sys.stderr)
            return 2
        state = Path(args.state_dir)
        ctx = Ctx(intent=intent, transport=NetmikoTransport(intent.platform, user, password),
                  store=RepairStore(state / "netcheck.db"), tickets=JsonTicketer(state / "tickets"),
                  interval=args.interval, timeout=args.timeout, workers=args.workers, dom=load_dom(args.intent))
        if args.complete:
            return complete(ctx, args.link, execute=args.execute, new_serial=args.new_serial)
        return start(ctx, args.link, execute=args.execute, force=args.force)

    print(f"unknown command {args.command}")
    return EXIT_NOT_BUILT


if __name__ == "__main__":
    sys.exit(main())
