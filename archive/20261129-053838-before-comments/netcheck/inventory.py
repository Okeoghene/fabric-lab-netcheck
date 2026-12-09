"""Load and sanity-check the source of truth in intent/.

netcheck only ever compares live state against these files. It never learns
"expected" from the network itself (otherwise a miscabled link would become the truth).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class IntentError(Exception):
    """Raised when the intent files are missing or inconsistent. Lists every problem found."""


@dataclass(frozen=True)
class Device:
    name: str
    role: str
    asn: int
    mgmt_ip: str
    loopback0: str
    host_subnet: str | None = None
    host_ip: str | None = None


@dataclass(frozen=True)
class LinkEnd:
    device: str
    interface: str
    ip: str
    optic_serial: str
    optic_type: str


@dataclass(frozen=True)
class Link:
    id: str
    subnet: str
    a: LinkEnd
    z: LinkEnd

    def ends(self) -> tuple[LinkEnd, LinkEnd]:
        return (self.a, self.z)

    def peer_of(self, device: str) -> LinkEnd:
        if self.a.device == device:
            return self.z
        if self.z.device == device:
            return self.a
        raise KeyError(f"{device} is not on link {self.id}")


@dataclass
class Intent:
    fabric: str
    platform: str
    credentials_env: dict[str, str]
    devices: dict[str, Device]
    links: list[Link]
    expected: dict = field(default_factory=dict)

    def select(self, names: list[str] | None = None, role: str | None = None) -> list[Device]:
        """Pick target devices. No filters = whole fabric. Unknown names are an error, never ignored."""
        if names:
            unknown = [n for n in names if n not in self.devices]
            if unknown:
                raise IntentError(f"unknown device(s): {', '.join(unknown)}")
            chosen = [self.devices[n] for n in names]
        else:
            chosen = list(self.devices.values())
        if role:
            chosen = [d for d in chosen if d.role == role]
        return chosen

    def links_for(self, device: str) -> list[Link]:
        return [l for l in self.links if device in (l.a.device, l.z.device)]


def _end(raw: dict) -> LinkEnd:
    optic = raw.get("optic", {}) or {}
    return LinkEnd(
        device=raw["device"],
        interface=raw["interface"],
        ip=str(raw["ip"]),
        optic_serial=optic.get("serial", "UNKNOWN"),
        optic_type=optic.get("type", "UNKNOWN"),
    )


def load_intent(path: str | Path = "intent") -> Intent:
    path = Path(path)
    inv_file, cab_file = path / "inventory.yaml", path / "cabling.yaml"
    missing = [str(f) for f in (inv_file, cab_file) if not f.exists()]
    if missing:
        raise IntentError(f"intent file(s) not found: {', '.join(missing)}")

    inv = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    cab = yaml.safe_load(cab_file.read_text(encoding="utf-8"))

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
    check_intent(intent)
    return intent


def check_intent(intent: Intent) -> None:
    """Fail loudly on a bad source of truth. A tool that trusts bad intent gives confident wrong answers."""
    problems: list[str] = []
    if not intent.devices:
        problems.append("no devices defined")

    mgmt_seen: dict[str, str] = {}
    for d in intent.devices.values():
        if d.role not in ("spine", "leaf"):
            problems.append(f"{d.name}: unknown role '{d.role}'")
        if d.mgmt_ip in mgmt_seen:
            problems.append(f"{d.name}: mgmt_ip {d.mgmt_ip} duplicates {mgmt_seen[d.mgmt_ip]}")
        mgmt_seen[d.mgmt_ip] = d.name
        if d.role == "leaf" and not (d.host_subnet and d.host_ip):
            problems.append(f"{d.name}: leaf needs host_subnet and host_ip")

    ids, ports = set(), set()
    for l in intent.links:
        if l.id in ids:
            problems.append(f"{l.id}: duplicate link id")
        ids.add(l.id)
        net = ipaddress.ip_network(l.subnet)
        for end in l.ends():
            if end.device not in intent.devices:
                problems.append(f"{l.id}: unknown device '{end.device}'")
            port = (end.device, end.interface)
            if port in ports:
                problems.append(f"{l.id}: {end.device} {end.interface} used by more than one link")
            ports.add(port)
            if ipaddress.ip_address(end.ip) not in net:
                problems.append(f"{l.id}: {end.device} ip {end.ip} not in {l.subnet}")
        if l.a.device == l.z.device:
            problems.append(f"{l.id}: both ends on {l.a.device}")

    if problems:
        raise IntentError("intent is inconsistent:\n  - " + "\n  - ".join(problems))
