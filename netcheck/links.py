"""`netcheck links`: per-link health -> healthy / degraded / down, with reasons.

`validate` asks "is it built right?" (cabling, sessions, ECMP).
`links` asks "is each link working right NOW?" using the fast signals:
interface state, BFD, BGP state and uptime, and error-counter DELTAS.

Counters are judged as a rate over a sampling interval, not as lifetime totals:
'1,000 CRC errors since boot' may be old news; '+40 CRC in 10 s' is a live fault.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .inventory import Intent, Link
from .parsers import parse_bfd_neighbors, parse_bgp_summary, parse_interfaces, uptime_seconds
from .transport import Transport, run_parallel

CMD_IF = "show interfaces"
CMD_BGP = "show ip bgp summary"
CMD_BFD = "show bfd neighbors"
COMMANDS = [CMD_IF, CMD_BGP, CMD_BFD]

HEALTHY, DEGRADED, DOWN, UNKNOWN = "healthy", "degraded", "down", "unknown"
RANK = {HEALTHY: 0, DEGRADED: 1, UNKNOWN: 2, DOWN: 3}


@dataclass
class LinkHealth:
    link: str
    a: str
    z: str
    status: str = HEALTHY
    reasons: list[str] = field(default_factory=list)

    def worse(self, status: str, reason: str) -> None:
        if RANK[status] > RANK[self.status]:
            self.status = status
        self.reasons.append(reason)


def collect(intent: Intent, transport: Transport, interval: float = 10.0, workers: int = 5):
    """Two snapshots `interval` seconds apart. Returns (first, second, failed_devices)."""
    devices = intent.select()
    first = {r.device: r.outputs for r in run_parallel(devices, COMMANDS, transport, max_workers=workers) if r.ok}
    second = {}
    if interval > 0:
        time.sleep(interval)
        second = {r.device: r.outputs for r in run_parallel(devices, [CMD_IF], transport, max_workers=workers) if r.ok}
    failed = [d.name for d in devices if d.name not in first]
    return first, second, failed


def assess_link(intent: Intent, link: Link, first: dict, second: dict, flap_window: int, interval: float) -> LinkHealth:
    h = LinkHealth(link.id, f"{link.a.device} {link.a.interface}", f"{link.z.device} {link.z.interface}")
    for end, peer in ((link.a, link.z), (link.z, link.a)):
        dev, tag = end.device, f"{end.device} {end.interface}"
        outs = first.get(dev)
        if outs is None:
            h.worse(UNKNOWN, f"{dev}: not reachable for collection")
            continue

        # 1. interface state
        intf = parse_interfaces(outs.get(CMD_IF, "")).get(end.interface)
        if intf is None:
            h.worse(UNKNOWN, f"{tag}: interface not found in output")
        elif intf["status"] == "administratively down":
            h.worse(DOWN, f"{tag}: administratively down (shutdown)")
        elif intf["status"] != "up" or intf["protocol"] != "up":
            h.worse(DOWN, f"{tag}: {intf['status']}/{intf['protocol']}")
        else:
            # 2. counter deltas (live errors), when we have a second sample
            later = parse_interfaces(second.get(dev, {}).get(CMD_IF, "")).get(end.interface) if second else None
            if later:
                for key, label in (("crc", "CRC"), ("input_errors", "input errors"), ("output_errors", "output errors")):
                    delta = later[key] - intf[key]
                    if delta > 0:
                        h.worse(DEGRADED, f"{tag}: +{delta} {label} in {interval:.0f}s")
                if later["resets"] > intf["resets"]:
                    h.worse(DEGRADED, f"{tag}: interface reset during sampling (flap)")
            elif intf["crc"] or intf["input_errors"]:
                h.worse(DEGRADED, f"{tag}: {intf['crc']} CRC / {intf['input_errors']} input errors since last clear (no delta taken)")

        # 3. BFD to the peer on this link
        bfd = parse_bfd_neighbors(outs.get(CMD_BFD, "")).get(peer.ip)
        if bfd is None:
            h.worse(DOWN, f"{tag}: no BFD session to {peer.ip}")
        elif bfd["state"].lower() != "up":
            h.worse(DOWN, f"{tag}: BFD {bfd['state']}")
        elif bfd["remote_heard"].lower() != "up":
            h.worse(DEGRADED, f"{tag}: BFD up but remote reports {bfd['remote_heard']} (one-way?)")

        # 4. BGP session on this link: state, and recent flap via uptime
        sess = parse_bgp_summary(outs.get(CMD_BGP, "")).get(peer.ip)
        if sess is None:
            h.worse(DOWN, f"{tag}: no BGP session to {peer.ip}")
        elif not sess["established"]:
            h.worse(DOWN, f"{tag}: BGP {sess['state']}")
        else:
            up = uptime_seconds(sess["updown"])
            if up is not None and up < flap_window:
                h.worse(DEGRADED, f"{tag}: BGP re-established {sess['updown']} ago (recent flap)")
    return h


def assess(intent: Intent, first: dict, second: dict, flap_window: int = 600, interval: float = 10.0) -> list[LinkHealth]:
    return [assess_link(intent, l, first, second, flap_window, interval) for l in intent.links]


def report(results: list[LinkHealth], failed: list[str] = (), out=print) -> int:
    icon = {HEALTHY: "OK  ", DEGRADED: "DEGR", DOWN: "DOWN", UNKNOWN: "????"}
    out(f"{'LINK':<5} {'STATUS':<9} {'A END':<20} {'Z END':<20}")
    for r in results:
        out(f"{r.link:<5} {icon[r.status]} {r.status:<4} {r.a:<20} {r.z:<20}")
        for reason in dict.fromkeys(r.reasons):   # de-duplicate, keep order
            out(f"        - {reason}")
    counts = {s: sum(r.status == s for r in results) for s in (HEALTHY, DEGRADED, DOWN, UNKNOWN)}
    if failed:
        out(f"\nNot collected: {', '.join(failed)}")
    out(f"\nLINKS: {counts[HEALTHY]} healthy, {counts[DEGRADED]} degraded, {counts[DOWN]} down, {counts[UNKNOWN]} unknown")
    return 0 if counts[HEALTHY] == len(results) else 1
