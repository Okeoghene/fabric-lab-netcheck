"""`netcheck run`: execute a command across the fleet safely.

Safety rails (the point of this command, not decoration):
  * --dry-run shows exactly which devices would be touched, and touches none.
  * --max-devices is a blast-radius cap: refuse if the target set is bigger.
  * Read-only by default: only show/ping/traceroute commands are allowed.

Two functions:
  * plan()    - decides whether the run is allowed. Pure: no I/O, easy to test.
  * execute() - checks plan() again, then either prints the dry run or runs it.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from .inventory import Device
from .transport import Result, Transport, run_parallel

# Allow-list, not a block-list: anything that doesn't *start* with one of these
# words is refused. \b stops "showx" or "shutdown" matching "sh".
READ_ONLY = re.compile(r"^\s*(show|sh|ping|traceroute)\b", re.IGNORECASE)

# Process exit codes returned by execute() (and passed straight out by the CLI).
EXIT_OK, EXIT_FAILURES, EXIT_REFUSED = 0, 1, 2


def fixture_name(command: str) -> str:
    """Filename for saved output, e.g. "show ip bgp summary" -> "show_ip_bgp_summary.txt"."""
    return re.sub(r"[^a-z0-9]+", "_", command.lower()).strip("_") + ".txt"


def plan(devices: list[Device], command: str, max_devices: int | None) -> str | None:
    """Return a refusal reason, or None if the run is allowed."""
    if not READ_ONLY.match(command):
        return f"refused: '{command}' is not read-only (allowed: show, ping, traceroute)"
    if not devices:
        return "refused: no devices matched the selection"
    if max_devices is not None and len(devices) > max_devices:
        return f"refused: {len(devices)} devices targeted, --max-devices is {max_devices}"
    return None


def execute(
    devices: list[Device],
    command: str,
    transport: Transport | None,       # None is fine for a dry run
    *,
    dry_run: bool = False,
    max_devices: int | None = None,
    workers: int = 5,                  # max SSH sessions at once
    save_dir: str | None = None,       # if set, write each device's output here
    out=print,                         # where to print; tests pass a collector instead
) -> int:
    """Run `command` on `devices` and print each result. Returns an EXIT_* code."""
    # Check the rails again here, so execute() is safe even when called without the CLI.
    refusal = plan(devices, command, max_devices)
    if refusal:
        out(refusal)
        return EXIT_REFUSED

    # Dry run: list the targets and stop. No connection is opened.
    names = ", ".join(d.name for d in devices)
    if dry_run:
        out(f"DRY RUN: would run '{command}' on {len(devices)} device(s): {names}")
        for d in devices:
            out(f"  {d.name:<8} {d.role:<6} {d.mgmt_ip}")
        return EXIT_OK

    # Real run: all devices in parallel. Wall-clock time is measured for the summary.
    t0 = time.monotonic()
    results: list[Result] = run_parallel(devices, [command], transport, max_workers=workers)
    wall = time.monotonic() - t0

    # One block per device: header with timing and status, then the output or the error.
    for r in results:
        out(f"===== {r.device} ({r.elapsed:.1f}s) " + ("OK" if r.ok else "FAILED") + " =====")
        out(r.outputs.get(command, "").rstrip() if r.ok else f"  {r.error}")
        # --save writes <save_dir>/<device>/<command>.txt, e.g. for test fixtures.
        if r.ok and save_dir:
            p = Path(save_dir) / r.device
            p.mkdir(parents=True, exist_ok=True)
            (p / fixture_name(command)).write_text(r.outputs[command], encoding="utf-8")

    # Summary. "serial" is the sum of per-device times, i.e. how long it would
    # have taken one device at a time; comparing it with "wall" shows what
    # running in parallel saved.
    failed = [r.device for r in results if not r.ok]
    serial = sum(r.elapsed for r in results)
    out(f"\nSummary: {len(results) - len(failed)}/{len(results)} OK"
        f" | wall {wall:.1f}s vs {serial:.1f}s if run one by one")
    if failed:
        out(f"FAILED: {', '.join(failed)}")
    return EXIT_FAILURES if failed else EXIT_OK
