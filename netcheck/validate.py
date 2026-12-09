"""`netcheck validate`: compare the live fabric against intent. PASS/FAIL per check, with reasons.

Order matters: physical (LLDP) first, then control plane (BGP), then forwarding (ECMP),
then end-to-end (reachability). A cabling fault explains BGP failures, so it's reported first,
and later failures on the same link are tagged with the link ID so you can see the chain.

Collection (talking to devices) and evaluation (judging the data) are separate:
evaluate() is a pure function, so it's tested offline against real fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .inventory import Device, Intent
from .parsers import parse_bgp_summary, parse_lldp_neighbors, parse_ping, parse_route_bgp
from .run import fixture_name
from .transport import Transport, run_parallel

CMD_LLDP = "show lldp neighbors"
CMD_BGP = "show ip bgp summary"
CMD_ROUTE = "show ip route bgp"

PASS, FAIL, WARN = "PASS", "FAIL", "WARN"
ORDER = {"lldp": 0, "bgp": 1, "ecmp": 2, "reach": 3, "collect": -1}


@dataclass
class Check:
    area: str      # lldp | bgp | ecmp | reach | collect
    status: str    # PASS | FAIL | WARN
    subject: str   # device + port, session, or path
    detail: str
    link: str = ""  # link id from cabling.yaml, when relevant

    def line(self) -> str:
        tag = f"[{self.link}] " if self.link else ""
        return f"{self.status:<4}  {self.area:<5} {tag}{self.subject:<34} {self.detail}"


# ---------------- what to collect ----------------
def ping_cmd(target_ip: str, count: int, source: str) -> str:
    return f"ping {target_ip} source {source} repeat {count}"


def commands_for(intent: Intent, dev: Device) -> list[str]:
    cmds = [CMD_LLDP, CMD_BGP, CMD_ROUTE]
    if dev.role == "leaf":
        p = intent.expected.get("ping", {})
        for other in intent.devices.values():
            if other.role == "leaf" and other.name != dev.name:
                cmds.append(ping_cmd(other.host_ip, p.get("count", 5), p.get("source_interface", "Loopback1")))
    return cmds


def collect(intent: Intent, transport: Transport, workers: int = 5) -> tuple[dict[str, dict[str, str]], list[Check]]:
    devices = intent.select()
    results = run_parallel(devices, lambda d: commands_for(intent, d), transport, max_workers=workers)
    outputs, problems = {}, []
    for r in results:
        if r.ok:
            outputs[r.device] = r.outputs
        else:
            problems.append(Check("collect", FAIL, r.device, f"could not collect: {r.error.splitlines()[0]}"))
    return outputs, problems


def load_fixtures(intent: Intent, directory: str | Path) -> dict[str, dict[str, str]]:
    """Offline mode: read outputs saved by `netcheck run ... --save`."""
    outputs = {}
    for dev in intent.select():
        d = Path(directory) / dev.name
        outputs[dev.name] = {
            cmd: (d / fixture_name(cmd)).read_text(encoding="utf-8")
            for cmd in commands_for(intent, dev)
            if (d / fixture_name(cmd)).exists()
        }
    return outputs


# ---------------- evaluation (pure) ----------------
def _expected_prefixes(intent: Intent, local: Device, peer: Device) -> int:
    """How many prefixes `local` should accept from `peer`, derived from intent."""
    own = lambda d: 1 + (1 if d.host_subnet else 0)  # Lo0 + host subnet
    if peer.role == "leaf":
        return own(peer)
    # peer is a spine: its own Lo0 + every leaf's prefixes except local's own (AS-path loop check)
    return 1 + sum(own(d) for d in intent.devices.values() if d.role == "leaf" and d.name != local.name)


def check_lldp(intent: Intent, outputs: dict) -> list[Check]:
    checks: list[Check] = []
    expected: dict[tuple[str, str], tuple[str, str, str]] = {}  # (dev, port) -> (peer, peer_port, link)
    for l in intent.links:
        expected[(l.a.device, l.a.interface)] = (l.z.device, l.z.interface, l.id)
        expected[(l.z.device, l.z.interface)] = (l.a.device, l.a.interface, l.id)

    seen: dict[tuple[str, str], tuple[str, str]] = {}
    for dev, outs in outputs.items():
        if CMD_LLDP not in outs:
            continue
        for row in parse_lldp_neighbors(outs[CMD_LLDP]):
            seen[(dev, row["local"])] = (row["neighbor"], row["port"])

    mismatched: dict[str, list[tuple[str, str]]] = {}
    for (dev, port), (peer, peer_port, link) in sorted(expected.items(), key=lambda kv: kv[1][2]):
        subject = f"{dev} {port}"
        if dev not in outputs or CMD_LLDP not in outputs[dev]:
            checks.append(Check("lldp", FAIL, subject, "no LLDP data (device not collected)", link))
            continue
        got = seen.get((dev, port))
        if got is None:
            checks.append(Check("lldp", FAIL, subject, f"MISSING: expected {peer} {peer_port}, no neighbour seen", link))
        elif got == (peer, peer_port):
            checks.append(Check("lldp", PASS, subject, f"-> {peer} {peer_port}", link))
        else:
            checks.append(Check("lldp", FAIL, subject, f"MISCABLED: expected {peer} {peer_port}, found {got[0]} {got[1]}", link))
            mismatched.setdefault(dev, []).append((port, link))

    # swap hint: two ports on one device each see the other's expected neighbour
    for dev, ports in mismatched.items():
        for i, (p1, l1) in enumerate(ports):
            for p2, l2 in ports[i + 1:]:
                if seen.get((dev, p1)) == expected[(dev, p2)][:2] and seen.get((dev, p2)) == expected[(dev, p1)][:2]:
                    checks.append(Check("lldp", FAIL, f"{dev} {p1} <-> {p2}", "HINT: cables look SWAPPED; swap them back", f"{l1},{l2}"))

    for (dev, port), (nbr, nport) in sorted(seen.items()):
        if (dev, port) not in expected:
            checks.append(Check("lldp", WARN, f"{dev} {port}", f"UNEXPECTED neighbour {nbr} {nport} (not in cutsheet)"))
    return checks


def check_bgp(intent: Intent, outputs: dict) -> list[Check]:
    checks = []
    for l in intent.links:
        for local, peer in ((l.a, l.z), (l.z, l.a)):
            ldev, pdev = intent.devices[local.device], intent.devices[peer.device]
            subject = f"{ldev.name} -> {pdev.name} ({peer.ip})"
            outs = outputs.get(ldev.name, {})
            if CMD_BGP not in outs:
                checks.append(Check("bgp", FAIL, subject, "no BGP data (device not collected)", l.id))
                continue
            sess = parse_bgp_summary(outs[CMD_BGP]).get(peer.ip)
            want = _expected_prefixes(intent, ldev, pdev)
            if sess is None:
                checks.append(Check("bgp", FAIL, subject, "session NOT CONFIGURED", l.id))
            elif sess["asn"] != pdev.asn:
                checks.append(Check("bgp", FAIL, subject, f"wrong remote AS {sess['asn']}, intent says {pdev.asn}", l.id))
            elif not sess["established"]:
                checks.append(Check("bgp", FAIL, subject, f"NOT ESTABLISHED (state {sess['state']})", l.id))
            elif sess["prefixes"] != want:
                checks.append(Check("bgp", FAIL, subject, f"Established but {sess['prefixes']} prefixes, expected {want}", l.id))
            else:
                checks.append(Check("bgp", PASS, subject, f"Established, {want} prefixes, up {sess['updown']}", l.id))
    return checks


def check_ecmp(intent: Intent, outputs: dict) -> list[Check]:
    checks = []
    want = int(intent.expected.get("ecmp_paths", 2))
    for leaf in intent.select(role="leaf"):
        outs = outputs.get(leaf.name, {})
        if CMD_ROUTE not in outs:
            checks.append(Check("ecmp", FAIL, leaf.name, "no route data (device not collected)"))
            continue
        routes = parse_route_bgp(outs[CMD_ROUTE])
        uplinks = {l.peer_of(leaf.name).ip: l.id for l in intent.links_for(leaf.name)}
        for other in intent.select(role="leaf"):
            if other.name == leaf.name:
                continue
            subject = f"{leaf.name} -> {other.host_subnet}"
            nhs = routes.get(other.host_subnet, [])
            missing = [f"{ip} [{lid}]" for ip, lid in uplinks.items() if ip not in nhs]
            if len(nhs) == want and not missing:
                checks.append(Check("ecmp", PASS, subject, f"{len(nhs)} paths via {', '.join(sorted(nhs))}"))
            elif not nhs:
                checks.append(Check("ecmp", FAIL, subject, "NO ROUTE"))
            else:
                checks.append(Check("ecmp", FAIL, subject, f"{len(nhs)}/{want} paths; missing via {', '.join(missing)}"))
    return checks


def check_reach(intent: Intent, outputs: dict) -> list[Check]:
    checks = []
    p = intent.expected.get("ping", {})
    count, min_ok, src = p.get("count", 5), p.get("min_success", 4), p.get("source_interface", "Loopback1")
    for leaf in intent.select(role="leaf"):
        outs = outputs.get(leaf.name, {})
        for other in intent.select(role="leaf"):
            if other.name == leaf.name:
                continue
            subject = f"{leaf.name} {leaf.host_ip} -> {other.host_ip}"
            cmd = ping_cmd(other.host_ip, count, src)
            if cmd not in outs:
                checks.append(Check("reach", WARN, subject, "not tested (no ping data)"))
                continue
            res = parse_ping(outs[cmd])
            if res is None:
                checks.append(Check("reach", FAIL, subject, "ping gave no result line"))
            elif res["received"] >= min_ok:
                checks.append(Check("reach", PASS, subject, f"{res['received']}/{res['sent']} replies"))
            elif res["received"] > 0:
                checks.append(Check("reach", FAIL, subject, f"DEGRADED: {res['received']}/{res['sent']} replies (need {min_ok})"))
            else:
                checks.append(Check("reach", FAIL, subject, f"UNREACHABLE: 0/{res['sent']} replies"))
    return checks


def evaluate(intent: Intent, outputs: dict) -> list[Check]:
    checks = check_lldp(intent, outputs) + check_bgp(intent, outputs) + check_ecmp(intent, outputs) + check_reach(intent, outputs)
    # link failures on the physical layer explain later ones: annotate the chain.
    # A device we could not collect from says nothing about its links (its data plane may be
    # fine: OOB loss), so "not collected" never counts as LLDP evidence and is never annotated.
    nc = "not collected"
    bad_links = {c.link for c in checks if c.area == "lldp" and c.status == FAIL and c.link and nc not in c.detail}
    for c in checks:
        if c.area == "bgp" and c.status == FAIL and c.link in bad_links and nc not in c.detail:
            c.detail += f"  (likely cause: LLDP failure on {c.link}; suspect the physical link)"
    return checks


# ---------------- presentation ----------------
def report(checks: list[Check], out=print, verbose: bool = False) -> int:
    checks = sorted(checks, key=lambda c: (ORDER.get(c.area, 9), c.status == PASS))
    fails = [c for c in checks if c.status == FAIL]
    warns = [c for c in checks if c.status == WARN]
    for c in checks:
        if verbose or c.status != PASS:
            out(c.line())
    by_area: dict[str, list[Check]] = {}
    for c in checks:
        by_area.setdefault(c.area, []).append(c)
    out("")
    for area in sorted(by_area, key=lambda a: ORDER.get(a, 9)):
        cs = by_area[area]
        ok = sum(c.status == PASS for c in cs)
        out(f"  {area:<7} {ok}/{len(cs)} pass")
    verdict = "FAIL" if fails else "PASS"
    out(f"\nVALIDATE: {verdict}  ({len(checks) - len(fails) - len(warns)} pass, {len(fails)} fail, {len(warns)} warn)")
    return 1 if fails else 0
