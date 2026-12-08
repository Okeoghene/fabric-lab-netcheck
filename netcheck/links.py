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
    signals: set = field(default_factory=set)          # {(signal, device)}: structured evidence for classify()
    flap_ages: list[int] = field(default_factory=list)  # seconds since BGP re-established, per flapped end
    fault: str = ""                                     # set by classify(): physical / config / device-power ...
    evidence: str = ""

    def worse(self, status: str, reason: str, signal: str | None = None, device: str | None = None) -> None:
        if RANK[status] > RANK[self.status]:
            self.status = status
        self.reasons.append(reason)
        if signal:
            self.signals.add((signal, device))

    def has(self, signal: str) -> set[str]:
        """Devices on this link that raised `signal`."""
        return {d for s, d in self.signals if s == signal}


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
            h.worse(UNKNOWN, f"{dev}: not reachable for collection", "unreachable", dev)
            continue

        # 1. interface state
        intf = parse_interfaces(outs.get(CMD_IF, "")).get(end.interface)
        if intf is None:
            h.worse(UNKNOWN, f"{tag}: interface not found in output", "no_intf", dev)
        elif intf["status"] == "administratively down":
            h.worse(DOWN, f"{tag}: administratively down (shutdown)", "admin", dev)
        elif intf["status"] != "up" or intf["protocol"] != "up":
            h.worse(DOWN, f"{tag}: {intf['status']}/{intf['protocol']}", "if_down", dev)
        else:
            # 2. counter deltas (live errors), when we have a second sample
            later = parse_interfaces(second.get(dev, {}).get(CMD_IF, "")).get(end.interface) if second else None
            if later:
                for key, label in (("crc", "CRC"), ("input_errors", "input errors"), ("output_errors", "output errors")):
                    delta = later[key] - intf[key]
                    if delta > 0:
                        h.worse(DEGRADED, f"{tag}: +{delta} {label} in {interval:.0f}s", "errors", dev)
                if later["resets"] > intf["resets"]:
                    h.worse(DEGRADED, f"{tag}: interface reset during sampling (flap)", "resets", dev)
            elif intf["crc"] or intf["input_errors"]:
                h.worse(DEGRADED, f"{tag}: {intf['crc']} CRC / {intf['input_errors']} input errors since last clear (no delta taken)", "errors", dev)

        # 3. BFD to the peer on this link
        bfd = parse_bfd_neighbors(outs.get(CMD_BFD, "")).get(peer.ip)
        if bfd is None:
            h.worse(DOWN, f"{tag}: no BFD session to {peer.ip}", "bfd_down", dev)
        elif bfd["state"].lower() != "up":
            h.worse(DOWN, f"{tag}: BFD {bfd['state']}", "bfd_down", dev)
        elif bfd["remote_heard"].lower() != "up":
            h.worse(DEGRADED, f"{tag}: BFD up but remote reports {bfd['remote_heard']} (one-way?)", "oneway", dev)

        # 4. BGP session on this link: state, and recent flap via uptime
        sess = parse_bgp_summary(outs.get(CMD_BGP, "")).get(peer.ip)
        if sess is None:
            h.worse(DOWN, f"{tag}: no BGP session to {peer.ip}", "bgp_down", dev)
        elif not sess["established"]:
            h.worse(DOWN, f"{tag}: BGP {sess['state']}", "admin" if "Admin" in sess["state"] else "bgp_down", dev)
        else:
            up = uptime_seconds(sess["updown"])
            if up is not None and up < flap_window:
                h.worse(DEGRADED, f"{tag}: BGP re-established {sess['updown']} ago (recent flap)", "flap", dev)
                h.flap_ages.append(up)
            # 5. policy: a spine must receive exactly the prefixes the leaf originates. Only this
            #    direction is checked: it doesn't depend on faults elsewhere in the fabric.
            ldev, pdev = intent.devices[dev], intent.devices[peer.device]
            if ldev.role == "spine" and pdev.role == "leaf":
                want = 1 + (1 if pdev.host_subnet else 0)
                if sess["prefixes"] != want:
                    h.worse(DEGRADED, f"{tag}: receiving {sess['prefixes']} of the {want} prefixes {peer.device} "
                                      f"originates (outbound policy on {peer.device}?)", "prefix", dev)
    return h


def assess(intent: Intent, first: dict, second: dict, flap_window: int = 600, interval: float = 10.0) -> list[LinkHealth]:
    results = [assess_link(intent, l, first, second, flap_window, interval) for l in intent.links]
    classify(intent, results)
    return results


# ---------------- fault classification (S8) ----------------
# Same symptom ("link down") can have very different causes. The class decides the response:
#   physical      -> drain + optic/fibre repair (netcheck repair)
#   config        -> roll back the change; do NOT swap optics
#   device-power  -> device or its power is gone; every link on it is a symptom, not N faults
#   mgmt-only     -> OOB lost, data plane fine; don't drain anything
#   common-cause  -> many devices at once: shared host / power / control-plane event
#   maintenance   -> someone shut it on purpose
#   gray          -> up but unhealthy: errors, one-way, unstable
PHYSICAL, CONFIG, DEVICE_POWER, DEVICE, MGMT_ONLY = "physical", "config", "device-power", "device", "mgmt-only"
COMMON_CAUSE, MAINTENANCE, GRAY = "common-cause", "maintenance", "gray"
COMMON_WINDOW_S = 60      # flaps this close together, on this many links, share a cause
COMMON_MIN_LINKS = 3


def classify(intent: Intent, results: list[LinkHealth]) -> None:
    """Fill in .fault and .evidence on every unhealthy link. Order matters: widest scope first,
    so a dead device is reported as ONE device fault, not as N link faults."""
    links = {l.id: l for l in intent.links}
    unreachable = {d for r in results for d in r.has("unreachable")}
    down_sig = ("bfd_down", "if_down", "bgp_down")

    # devices that answer on OOB but have every fabric link dead at their own end
    dead_dp = set()
    for name in intent.devices:
        mine = [r for r in results if name in (links[r.link].a.device, links[r.link].z.device)]
        if mine and name not in unreachable and all(any(name in r.has(s) for s in down_sig) for r in mine) \
                and not any(name in r.has("admin") for r in mine):
            dead_dp.add(name)

    # many links re-established at nearly the same moment = one shared event
    flapped = [r for r in results if r.flap_ages]
    common = False
    if len(flapped) >= max(COMMON_MIN_LINKS, len(results) // 2):
        ages = [min(r.flap_ages) for r in flapped]
        common = max(ages) - min(ages) <= COMMON_WINDOW_S
        spread = max(ages) - min(ages)

    for r in results:
        if r.status == HEALTHY:
            continue
        link = links[r.link]
        if r.has("unreachable"):
            dev = sorted(r.has("unreachable"))[0]
            peer = link.peer_of(dev).device
            others = f" ({len(unreachable)} devices unreachable: check shared power / host / OOB switch)" if len(unreachable) > 1 else ""
            if peer in unreachable:
                r.fault, r.evidence = DEVICE_POWER, f"both ends unreachable on OOB{others}"
            elif any(peer in r.has(s) for s in down_sig):
                r.fault, r.evidence = DEVICE_POWER, (f"{dev} unreachable on OOB AND {peer} sees the session down: "
                                                     f"{dev} is down or lost power{others}")
            else:
                r.fault, r.evidence = MGMT_ONLY, (f"{dev} unreachable on OOB but {peer} still has BGP/BFD up: "
                                                  f"management plane lost, data plane fine; don't drain")
        elif r.has("admin"):
            who = ", ".join(sorted(r.has("admin")))
            r.fault, r.evidence = MAINTENANCE, f"shut administratively on {who} (drain / planned work), not a fault"
        elif dead_dp & {link.a.device, link.z.device}:
            dev = sorted(dead_dp & {link.a.device, link.z.device})[0]
            n = len(intent.links_for(dev))
            r.fault, r.evidence = DEVICE, (f"all {n} links on {dev} are down while it answers on OOB: "
                                           f"device-level (line card / forwarding / process), not {n} separate faults")
        elif r.has("if_down") or r.has("bfd_down"):
            what = "interface down" if r.has("if_down") else "BFD down"
            ends = ", ".join(sorted(r.has("if_down") | r.has("bfd_down")))
            r.fault, r.evidence = PHYSICAL, f"forwarding broken ({what} on {ends}): optic, fibre or port"
        elif r.has("bgp_down") or r.has("prefix"):
            if r.has("bgp_down"):
                ev = "link forwards (interface up, BFD up) but BGP is not established: config / control plane"
            else:
                ev = "link and session up but routes missing: routing policy (route-map / prefix-list)"
            r.fault, r.evidence = CONFIG, ev
        elif r.has("errors") or r.has("oneway") or r.has("resets"):
            kind = "error counters rising" if r.has("errors") else ("one-way BFD" if r.has("oneway") else "interface resets")
            r.fault, r.evidence = GRAY, f"up but {kind}: likely physical (dirty connector / failing optic); watch, then drain"
        elif r.has("flap") and common:
            devs = {d for x in flapped for d in x.has("flap")}
            r.fault, r.evidence = COMMON_CAUSE, (f"{len(flapped)} links on {len(devs)} devices re-established within "
                                                 f"{spread}s of each other: shared cause (host, power, CPU), not a link fault")
        elif r.has("flap"):
            r.fault, r.evidence = GRAY, "recent flap on this link only: unstable, watch for repeats"
        else:
            r.fault, r.evidence = "unclassified", "no rule matched; read the reasons"


def report(results: list[LinkHealth], failed: list[str] = (), out=print) -> int:
    icon = {HEALTHY: "OK  ", DEGRADED: "DEGR", DOWN: "DOWN", UNKNOWN: "????"}
    out(f"{'LINK':<5} {'STATUS':<9} {'A END':<20} {'Z END':<20}")
    for r in results:
        out(f"{r.link:<5} {icon[r.status]} {r.status:<4} {r.a:<20} {r.z:<20}")
        if r.fault:
            out(f"        class: {r.fault.upper()}: {r.evidence}")
        for reason in dict.fromkeys(r.reasons):   # de-duplicate, keep order
            out(f"        - {reason}")
    counts = {s: sum(r.status == s for r in results) for s in (HEALTHY, DEGRADED, DOWN, UNKNOWN)}
    if failed:
        out(f"\nNot collected: {', '.join(failed)}")
    out(f"\nLINKS: {counts[HEALTHY]} healthy, {counts[DEGRADED]} degraded, {counts[DOWN]} down, {counts[UNKNOWN]} unknown")
    faults = {}
    for r in results:
        if r.fault:
            faults.setdefault(r.fault, []).append(r.link)
    if faults:
        out("FAULTS: " + "; ".join(f"{k} {','.join(v)}" for k, v in faults.items()))
    return 0 if counts[HEALTHY] == len(results) else 1
