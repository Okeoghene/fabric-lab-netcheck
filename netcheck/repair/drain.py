"""Drain / undrain config for ONE leaf uplink, generated from intent + a pre-change snapshot.

Drain happens on the leaf end only (one box touched = small blast radius):

  soft drain  (traffic moves, session stays up so we can still see the link)
    OUT: advertise this leaf's prefixes with AS-path prepend -> remote leaves see a
         longer path via this spine, so ECMP drops it (multipath needs equal AS-path length)
    IN : local-preference 50 on routes learned over this link -> this leaf stops using it
  hard drain  (only after the soft drain is proven): `neighbor X shutdown`

Undrain restores EXACTLY what the snapshot recorded (the route-maps that were on that
neighbour before we touched it), so rollback never depends on guessing the old config.
"""
from __future__ import annotations

import re

from ..inventory import Device

RM_OUT, RM_IN, PL_OUT = "NETCHECK-DRAIN-OUT", "NETCHECK-DRAIN-IN", "NETCHECK-DRAIN-OUT"
SNAPSHOT_CMD = "show running-config | section router bgp"
PREPEND = 3
DRAIN_LOCAL_PREF = 50


def snapshot(text: str, peer_ip: str) -> dict:
    """Parse the BGP section -> {'asn', 'af', 'out', 'in', 'shutdown', 'found'} for one neighbour.
    'af' = the neighbour's policy lines live under 'address-family ipv4'."""
    snap = {"asn": None, "af": False, "out": None, "in": None, "shutdown": False, "found": False}
    in_af = False
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        m = re.match(r"^router bgp (\d+)", line)
        if m:
            snap["asn"] = int(m[1])
            continue
        s = line.strip()
        if s.startswith("address-family ipv4"):
            in_af = True
        elif s == "exit-address-family":
            in_af = False
        if not s.startswith(f"neighbor {peer_ip} "):
            continue
        snap["found"] = True
        rest = s[len(f"neighbor {peer_ip} "):]
        rm = re.match(r"route-map (\S+) (in|out)$", rest)
        if rm:
            snap[rm[2]] = rm[1]
            snap["af"] = snap["af"] or in_af
        elif rest == "shutdown":
            snap["shutdown"] = True
    return snap


def _bgp_ctx(snap: dict) -> list[str]:
    return [f"router bgp {snap['asn']}"] + ([" address-family ipv4"] if snap["af"] else [])


def soft_drain_config(leaf: Device, peer_ip: str, snap: dict) -> list[str]:
    prepend = " ".join([str(leaf.asn)] * PREPEND)
    return [
        f"ip prefix-list {PL_OUT} seq 5 permit {leaf.loopback0}",
        f"ip prefix-list {PL_OUT} seq 10 permit {leaf.host_subnet}",
        f"route-map {RM_OUT} permit 10",
        f" match ip address prefix-list {PL_OUT}",
        f" set as-path prepend {prepend}",
        f"route-map {RM_IN} permit 10",
        f" set local-preference {DRAIN_LOCAL_PREF}",
        *_bgp_ctx(snap),
        f" neighbor {peer_ip} route-map {RM_OUT} out",
        f" neighbor {peer_ip} route-map {RM_IN} in",
    ]


def soft_clear(peer_ip: str) -> str:
    return f"clear ip bgp {peer_ip} soft"     # re-run policy without resetting the session


def hard_drain_config(peer_ip: str, snap: dict) -> list[str]:
    return [f"router bgp {snap['asn']}", f" neighbor {peer_ip} shutdown"]


def undrain_config(peer_ip: str, snap: dict) -> list[str]:
    lines = [f"router bgp {snap['asn']}", f" no neighbor {peer_ip} shutdown"]
    if snap["af"]:
        lines.append(" address-family ipv4")
    for direction, mine in (("out", RM_OUT), ("in", RM_IN)):
        if snap[direction]:
            lines.append(f" neighbor {peer_ip} route-map {snap[direction]} {direction}")   # put the original back
        else:
            lines.append(f" no neighbor {peer_ip} route-map {mine} {direction}")
    lines += [f"no route-map {RM_OUT}", f"no route-map {RM_IN}", f"no ip prefix-list {PL_OUT}"]
    return lines
