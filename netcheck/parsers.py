"""Parse IOS CLI output into plain data. All parsing lives here, tested against real fixtures.

Rules: tolerate \r\n (Windows), never guess silently. Unparseable lines are skipped,
and callers treat "no data" as a failure to verify, not as success.
"""
from __future__ import annotations

import re

_INTF_PREFIXES = {
    "et": "Ethernet", "eth": "Ethernet",
    "fa": "FastEthernet", "gi": "GigabitEthernet", "te": "TenGigabitEthernet",
    "fo": "FortyGigabitEthernet", "hu": "HundredGigE", "lo": "Loopback",
    "po": "Port-channel", "vl": "Vlan",
}


def norm_intf(name: str) -> str:
    """'Et0/1', 'eth0/1', 'Ethernet0/1' -> 'Ethernet0/1'. LLDP abbreviates; the cutsheet doesn't."""
    m = re.match(r"^([A-Za-z\-]+)\s*([\d/\.:]+)$", name.strip())
    if not m:
        return name.strip()
    word, num = m.group(1), m.group(2)
    full = _INTF_PREFIXES.get(word.lower())
    if full is None:
        # already a full name (or one we don't know): keep the word, fix capitalisation of known ones
        for v in _INTF_PREFIXES.values():
            if v.lower() == word.lower():
                full = v
                break
        else:
            full = word
    return f"{full}{num}"


def norm_host(name: str) -> str:
    """'spine1.lab.local' -> 'spine1'."""
    return name.strip().split(".")[0]


def _lines(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


# ---------- show lldp neighbors ----------
_LLDP_ROW = re.compile(r"^(?P<dev>\S+)\s+(?P<local>\S+)\s+(?P<hold>\d+)\s+(?P<cap>[\w,]*)\s+(?P<port>\S+)\s*$")


def parse_lldp_neighbors(text: str) -> list[dict]:
    """-> [{'local': 'Ethernet0/1', 'neighbor': 'spine1', 'port': 'Ethernet0/1'}]"""
    rows, in_table = [], False
    for line in _lines(text):
        if line.startswith("Device ID"):
            in_table = True
            continue
        if not in_table or not line.strip() or line.startswith("Total entries"):
            continue
        m = _LLDP_ROW.match(line)
        if m:
            rows.append({"local": norm_intf(m["local"]), "neighbor": norm_host(m["dev"]), "port": norm_intf(m["port"])})
    return rows


# ---------- show ip bgp summary ----------
_BGP_ROW = re.compile(
    r"^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\d+\s+(?P<asn>\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(?P<updown>\S+)\s+(?P<state>.+?)\s*$"
)


def parse_bgp_summary(text: str) -> dict[str, dict]:
    """-> {'10.1.1.0': {'asn': 65000, 'established': True, 'state': 'Established', 'prefixes': 5, 'updown': '00:45:54'}}"""
    out: dict[str, dict] = {}
    for line in _lines(text):
        m = _BGP_ROW.match(line)
        if not m:
            continue
        state = m["state"]
        established = state.isdigit()
        out[m["ip"]] = {
            "asn": int(m["asn"]),
            "established": established,
            "state": "Established" if established else state,
            "prefixes": int(state) if established else None,
            "updown": m["updown"],
        }
    return out


# ---------- show ip route bgp ----------
_ROUTE_START = re.compile(r"^B\S*\s+(?P<prefix>\d+\.\d+\.\d+\.\d+/\d+)\s+\[[\d/]+\]\s+via\s+(?P<nh>\d+\.\d+\.\d+\.\d+)")
_ROUTE_CONT = re.compile(r"^\s+\[[\d/]+\]\s+via\s+(?P<nh>\d+\.\d+\.\d+\.\d+)")


def parse_route_bgp(text: str) -> dict[str, list[str]]:
    """-> {'10.2.3.0/24': ['10.1.2.0', '10.1.1.0']} (ECMP = more than one next hop)"""
    routes: dict[str, list[str]] = {}
    current = None
    for line in _lines(text):
        m = _ROUTE_START.match(line)
        if m:
            current = m["prefix"]
            routes[current] = [m["nh"]]
            continue
        c = _ROUTE_CONT.match(line)
        if c and current:
            routes[current].append(c["nh"])
        elif line.strip() and not line.startswith(" "):
            current = None
    return routes


# ---------- ping ----------
_PING = re.compile(r"Success rate is (?P<pct>\d+) percent \((?P<ok>\d+)/(?P<sent>\d+)\)")


def parse_ping(text: str) -> dict | None:
    """-> {'percent': 80, 'received': 4, 'sent': 5} or None if no result line (e.g. bad command)."""
    m = _PING.search(text)
    if not m:
        return None
    return {"percent": int(m["pct"]), "received": int(m["ok"]), "sent": int(m["sent"])}


# ---------- show bfd neighbors (used by `links` in S6) ----------
_BFD_ROW = re.compile(r"^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+(?P<ld>\d+)/(?P<rd>\d+)\s+(?P<rh>\S+)\s+(?P<state>\S+)\s+(?P<intf>\S+)\s*$")


def parse_bfd_neighbors(text: str) -> dict[str, dict]:
    out = {}
    for line in _lines(text):
        m = _BFD_ROW.match(line)
        if m:
            out[m["ip"]] = {"state": m["state"], "remote_heard": m["rh"], "interface": norm_intf(m["intf"])}
    return out


# ---------- show interfaces (used by `links`) ----------
_IF_HEAD = re.compile(r"^(?P<name>\S+) is (?P<status>up|down|administratively down), line protocol is (?P<proto>up|down)")
_IF_IN = re.compile(r"(?P<inerr>\d+) input errors, (?P<crc>\d+) CRC")
_IF_OUT = re.compile(r"(?P<outerr>\d+) output errors,.*?(?P<resets>\d+) interface resets")


def parse_interfaces(text: str) -> dict[str, dict]:
    """-> {'Ethernet0/1': {'status': 'up', 'protocol': 'up', 'input_errors': 0, 'crc': 0, 'output_errors': 0, 'resets': 0}}"""
    out: dict[str, dict] = {}
    cur = None
    for line in _lines(text):
        m = _IF_HEAD.match(line)
        if m:
            cur = norm_intf(m["name"])
            out[cur] = {"status": m["status"], "protocol": m["proto"],
                        "input_errors": 0, "crc": 0, "output_errors": 0, "resets": 0}
            continue
        if cur is None:
            continue
        if (i := _IF_IN.search(line)):
            out[cur]["input_errors"], out[cur]["crc"] = int(i["inerr"]), int(i["crc"])
        if (o := _IF_OUT.search(line)):
            out[cur]["output_errors"], out[cur]["resets"] = int(o["outerr"]), int(o["resets"])
    return out


def uptime_seconds(updown: str) -> int | None:
    """BGP Up/Down column -> seconds. '00:45:54', '1d02h', '2w3d', '5d', 'never' -> None."""
    s = updown.strip().lower()
    if s in ("never", ""):
        return None
    if re.fullmatch(r"\d+:\d+:\d+", s):
        h, m, sec = (int(x) for x in s.split(":"))
        return h * 3600 + m * 60 + sec
    units = {"y": 31536000, "w": 604800, "d": 86400, "h": 3600, "m": 60}
    total, found = 0, False
    for num, unit in re.findall(r"(\d+)([ywdhm])", s):
        total += int(num) * units[unit]
        found = True
    return total if found else None
