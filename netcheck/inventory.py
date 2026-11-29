"""Load and sanity-check the source of truth in intent/.

netcheck only ever compares live state against these files. It never learns
"expected" from the network itself (otherwise a miscabled link would become the truth).

Reading order for this file:
  * Device, LinkEnd, Link, Intent - plain data holders, one per thing in the YAML.
  * load_intent()  - reads the two YAML files and builds those objects.
  * check_intent() - rejects an intent that contradicts itself, listing every problem.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class IntentError(Exception):
    """Raised when the intent files are missing or inconsistent. Lists every problem found."""


# ---------------------------------------------------------------------------
# Data model. frozen=True makes these read-only after loading, so nothing in
# netcheck can quietly change what "expected" means halfway through a run.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Device:
    """One router, from a `devices:` entry in inventory.yaml."""
    name: str                       # the YAML key, e.g. "leaf1"
    role: str                       # "spine" or "leaf"
    asn: int                        # BGP autonomous system number
    mgmt_ip: str                    # address netcheck SSHes to
    loopback0: str                  # router-id / BGP loopback, with prefix length
    host_subnet: str | None = None  # leaves only: the subnet behind this leaf
    host_ip: str | None = None      # leaves only: the address used for ping tests


@dataclass(frozen=True)
class LinkEnd:
    """One side of a cable: which box, which port, which IP, which optic."""
    device: str
    interface: str
    ip: str
    optic_serial: str               # "UNKNOWN" if the cutsheet has no optic data
    optic_type: str


@dataclass(frozen=True)
class Link:
    """One physical cable from cabling.yaml. "a" and "z" are its two ends."""
    id: str                         # stable name, e.g. "L5"
    subnet: str                     # the point-to-point subnet (a /31)
    a: LinkEnd
    z: LinkEnd

    def ends(self) -> tuple[LinkEnd, LinkEnd]:
        """Both ends, for loops that treat them the same."""
        return (self.a, self.z)

    def peer_of(self, device: str) -> LinkEnd:
        """Given one device on this link, return the end at the far side."""
        if self.a.device == device:
            return self.z
        if self.z.device == device:
            return self.a
        raise KeyError(f"{device} is not on link {self.id}")


@dataclass
class Intent:
    """Everything netcheck believes the fabric *should* be."""
    fabric: str
    platform: str                   # Netmiko device_type, e.g. "cisco_ios"
    credentials_env: dict[str, str] # names of the env vars holding user/password (not the values)
    devices: dict[str, Device]      # keyed by device name
    links: list[Link]
    expected: dict = field(default_factory=dict)   # the `expected:` block: ECMP, BFD, ping thresholds

    def select(self, names: list[str] | None = None, role: str | None = None) -> list[Device]:
        """Pick target devices. No filters = whole fabric. Unknown names are an error, never ignored."""
        # Start from the named devices, or from everything if none were named...
        if names:
            unknown = [n for n in names if n not in self.devices]
            if unknown:
                raise IntentError(f"unknown device(s): {', '.join(unknown)}")
            chosen = [self.devices[n] for n in names]
        else:
            chosen = list(self.devices.values())
        # ...then narrow by role if one was given.
        if role:
            chosen = [d for d in chosen if d.role == role]
        return chosen

    def links_for(self, device: str) -> list[Link]:
        """Every link with this device on either end."""
        return [l for l in self.links if device in (l.a.device, l.z.device)]


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _end(raw: dict) -> LinkEnd:
    """Turn one `a:` or `z:` mapping from cabling.yaml into a LinkEnd."""
    optic = raw.get("optic", {}) or {}   # optic block is optional
    return LinkEnd(
        device=raw["device"],
        interface=raw["interface"],
        ip=str(raw["ip"]),               # str(): YAML may hand back non-string types
        optic_serial=optic.get("serial", "UNKNOWN"),
        optic_type=optic.get("type", "UNKNOWN"),
    )


def load_intent(path: str | Path = "intent") -> Intent:
    """Read inventory.yaml + cabling.yaml from `path`, build an Intent, and validate it.

    Raises IntentError if either file is missing or the contents are inconsistent.
    Note: keys in inventory.yaml that aren't read here (e.g. mgmt_vrf) are ignored.
    """
    # Both files must exist; report all missing ones at once.
    path = Path(path)
    inv_file, cab_file = path / "inventory.yaml", path / "cabling.yaml"
    missing = [str(f) for f in (inv_file, cab_file) if not f.exists()]
    if missing:
        raise IntentError(f"intent file(s) not found: {', '.join(missing)}")

    # safe_load: never executes anything embedded in the YAML.
    inv = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    cab = yaml.safe_load(cab_file.read_text(encoding="utf-8"))

    # inventory.yaml `devices:` -> {name: Device}
    devices = {
        name: Device(
            name=name,
            role=d["role"],
            asn=int(d["asn"]),
            mgmt_ip=str(d["mgmt_ip"]),
            loopback0=str(d["loopback0"]),
            host_subnet=d.get("host_subnet"),
            host_ip=d.get("host_ip"),
        )
        for name, d in (inv.get("devices") or {}).items()
    }
    # cabling.yaml `links:` -> [Link]
    links = [
        Link(id=l["id"], subnet=str(l["subnet"]), a=_end(l["a"]), z=_end(l["z"]))
        for l in (cab.get("links") or [])
    ]
    intent = Intent(
        fabric=inv.get("fabric", "unnamed"),
        platform=inv.get("platform", "cisco_ios"),
        credentials_env=inv.get("credentials_env", {}),
        devices=devices,
        links=links,
        expected=inv.get("expected", {}) or {},
    )
    check_intent(intent)    # refuse to hand back an intent that contradicts itself
    return intent


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def check_intent(intent: Intent) -> None:
    """Fail loudly on a bad source of truth. A tool that trusts bad intent gives confident wrong answers."""
    # Collect every problem instead of stopping at the first, so one run shows the full list.
    problems: list[str] = []
    if not intent.devices:
        problems.append("no devices defined")

    # --- per-device checks ---
    mgmt_seen: dict[str, str] = {}      # mgmt_ip -> first device that used it
    for d in intent.devices.values():
        if d.role not in ("spine", "leaf"):
            problems.append(f"{d.name}: unknown role '{d.role}'")
        if d.mgmt_ip in mgmt_seen:      # two devices can't share a management address
            problems.append(f"{d.name}: mgmt_ip {d.mgmt_ip} duplicates {mgmt_seen[d.mgmt_ip]}")
        mgmt_seen[d.mgmt_ip] = d.name
        if d.role == "leaf" and not (d.host_subnet and d.host_ip):   # needed for reachability tests
            problems.append(f"{d.name}: leaf needs host_subnet and host_ip")

    # --- per-link checks ---
    ids, ports = set(), set()           # link ids seen; (device, interface) pairs already cabled
    for l in intent.links:
        if l.id in ids:
            problems.append(f"{l.id}: duplicate link id")
        ids.add(l.id)
        net = ipaddress.ip_network(l.subnet)
        for end in l.ends():
            if end.device not in intent.devices:            # cable to a box that isn't in inventory
                problems.append(f"{l.id}: unknown device '{end.device}'")
            port = (end.device, end.interface)
            if port in ports:                                # one port can hold only one cable
                problems.append(f"{l.id}: {end.device} {end.interface} used by more than one link")
            ports.add(port)
            if ipaddress.ip_address(end.ip) not in net:      # end IP must sit inside the link subnet
                problems.append(f"{l.id}: {end.device} ip {end.ip} not in {l.subnet}")
        if l.a.device == l.z.device:                         # a cable looped back to the same box
            problems.append(f"{l.id}: both ends on {l.a.device}")

    if problems:
        raise IntentError("intent is inconsistent:\n  - " + "\n  - ".join(problems))
