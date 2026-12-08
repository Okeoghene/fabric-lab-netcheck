"""`netcheck repair`: detect -> safety -> ticket -> drain -> RMA ... replace ... undrain -> verify -> close.

Two phases, because a human swaps the optic in the middle:
  start     detect, check it is safe, open/dedupe a ticket, soft drain, PROVE traffic moved,
            hard drain, move the optic to rma_requested, stop.
  complete  (after the swap) undrain, poll until BGP + ECMP + link health are back,
            mark the new optic in service, close the ticket. If verify fails: re-drain.

Dry-run is the default: it prints the plan and the exact config, and changes nothing
(no config, no ticket, no state).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from ..inventory import Device, Intent, Link
from ..links import CMD_BFD, CMD_BGP, CMD_IF, DEGRADED, HEALTHY, assess_link
from ..parsers import parse_bgp_summary, parse_ping, parse_route_bgp
from ..transport import ConfigTransport, run_parallel
from ..validate import CMD_ROUTE, check_ecmp, ping_cmd
from . import drain as D
from .optics import DRAINED, IN_SERVICE, REPLACED, RMA_REQUESTED, DEGRADED as OPT_DEGRADED, RepairStore, isolate
from .tickets import Ticketer, fingerprint

OK, FAILED, REFUSED = 0, 1, 2


@dataclass
class Ctx:
    intent: Intent
    transport: ConfigTransport | None        # None in dry-run when we can't/shouldn't connect
    store: RepairStore | None
    tickets: Ticketer | None
    out: Callable[[str], None] = print
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    interval: float = 10.0                   # counter sampling gap (rates, not totals)
    timeout: float = 180.0                   # how long to wait for convergence
    poll: float = 10.0
    flap_window: int = 600
    workers: int = 5
    dom: dict | None = None


# ---------------- helpers ----------------
def leaf_side(intent: Intent, link: Link) -> tuple[Device, str]:
    """-> (leaf device, the spine's IP on this link = the BGP neighbour we drain)."""
    for end in link.ends():
        dev = intent.devices[end.device]
        if dev.role == "leaf":
            return dev, link.peer_of(dev.name).ip
    raise ValueError(f"{link.id} has no leaf end")


def snapshot_fabric(ctx: Ctx, interval: float, extra: list[str] = ()) -> tuple[dict, dict]:
    """One or two samples of the link signals (+ any extra commands) from every device."""
    cmds = [CMD_IF, CMD_BGP, CMD_BFD, *extra]
    devs = ctx.intent.select()
    first = {r.device: r.outputs for r in run_parallel(devs, cmds, ctx.transport, max_workers=ctx.workers) if r.ok}
    second = {}
    if interval > 0:
        ctx.sleep(interval)
        second = {r.device: r.outputs for r in run_parallel(devs, [CMD_IF], ctx.transport, max_workers=ctx.workers) if r.ok}
    return first, second


def health(ctx: Ctx, link: Link, first: dict, second: dict, interval: float):
    return assess_link(ctx.intent, link, first, second, ctx.flap_window, interval)


def wait_for(ctx: Ctx, what: str, check: Callable[[], tuple[bool, str]]) -> tuple[bool, str]:
    """Poll `check` until it passes or ctx.timeout expires. Convergence is never instant."""
    deadline = ctx.clock() + ctx.timeout
    while True:
        ok, detail = check()
        if ok:
            ctx.out(f"  ok: {what}: {detail}")
            return True, detail
        if ctx.clock() >= deadline:
            ctx.out(f"  TIMEOUT: {what}: {detail}")
            return False, detail
        ctx.out(f"  waiting: {what}: {detail}")
        ctx.sleep(ctx.poll)


def traffic_moved(ctx: Ctx, leaf: Device, link: Link) -> tuple[bool, str]:
    """Drained = no leaf uses this link any more, and the drained leaf's host is still reachable."""
    leaves = ctx.intent.select(role="leaf")
    spine = link.peer_of(leaf.name).device
    p = ctx.intent.expected.get("ping", {})
    cmds = lambda d: [CMD_ROUTE] + ([ping_cmd(leaf.host_ip, p.get("count", 5), p.get("source_interface", "Loopback1"))]  # noqa: E731
                                    if d.name != leaf.name else [])
    res = {r.device: r for r in run_parallel(leaves, cmds, ctx.transport, max_workers=ctx.workers)}
    problems = []
    for other in leaves:
        r = res[other.name]
        if not r.ok:
            problems.append(f"{other.name}: not collected")
            continue
        routes = parse_route_bgp(r.outputs.get(CMD_ROUTE, ""))
        # the next hop this leaf would use via the drained spine
        bad_nh = next(l.peer_of(other.name).ip for l in ctx.intent.links_for(other.name)
                      if spine in (l.a.device, l.z.device))
        targets = [leaf.host_subnet] if other.name != leaf.name else \
            [o.host_subnet for o in leaves if o.name != leaf.name]
        for prefix in targets:
            nhs = routes.get(prefix, [])
            if not nhs:
                problems.append(f"{other.name}: NO ROUTE to {prefix}")
            elif bad_nh in nhs:
                problems.append(f"{other.name} -> {prefix} still via {spine} ({len(nhs)} paths)")
        if other.name != leaf.name:
            ping = parse_ping(next((v for k, v in r.outputs.items() if k.startswith("ping")), ""))
            if not ping or ping["received"] < p.get("min_success", 4):
                problems.append(f"{other.name} -> {leaf.host_ip} ping {ping and ping['received']}/{ping and ping['sent']}")
    return (not problems), ("; ".join(problems) if problems else f"all leaves avoid {spine} for {leaf.name}, host reachable")


def back_in_service(ctx: Ctx, leaf: Device, peer_ip: str, link: Link) -> tuple[bool, str]:
    first, second = snapshot_fabric(ctx, ctx.interval, extra=[CMD_ROUTE])
    problems = []
    sess = parse_bgp_summary(first.get(leaf.name, {}).get(CMD_BGP, "")).get(peer_ip)
    if not sess or not sess["established"]:
        problems.append(f"BGP {leaf.name}->{peer_ip} {sess['state'] if sess else 'missing'}")
    ecmp_bad = [c for c in check_ecmp(ctx.intent, first) if c.status != "PASS"]
    problems += [f"ECMP {c.subject}: {c.detail}" for c in ecmp_bad]
    h = health(ctx, link, first, second, ctx.interval)
    only_flap = h.status == DEGRADED and all("recent flap" in r for r in h.reasons)
    if h.status != HEALTHY and not only_flap:
        problems.append(f"{link.id} {h.status}: {'; '.join(dict.fromkeys(h.reasons))}")
    if problems:
        return False, "; ".join(problems)
    return True, f"BGP up, ECMP {ctx.intent.expected.get('ecmp_paths', 2)} everywhere, {link.id} {h.status}" + \
        (" (recent flap only, expected after undrain)" if only_flap else "")


def show_config(ctx: Ctx, title: str, device: Device, lines: list[str]) -> None:
    ctx.out(f"\n  {title} on {device.name}:")
    for line in lines:
        ctx.out(f"    {line}")


# ---------------- phase 1: start ----------------
def start(ctx: Ctx, link_id: str, execute: bool = False, force: bool = False) -> int:
    intent, out = ctx.intent, ctx.out
    link = next((l for l in intent.links if l.id == link_id), None)
    if link is None:
        out(f"REFUSED: unknown link {link_id}")
        return REFUSED
    leaf, peer_ip = leaf_side(intent, link)
    out(f"repair {link.id}: {link.a.device} {link.a.interface} <-> {link.z.device} {link.z.interface}"
        f"  ({'EXECUTE' if execute else 'DRY RUN'})")

    # 0. one drain at a time, fabric-wide (blast radius)
    if ctx.store:
        active = ctx.store.active_repairs()
        mine = [r for r in active if r["link"] == link.id]
        if mine:
            out(f"REFUSED: {link.id} is already drained under {mine[0]['ticket']}; "
                f"replace the part, then run: netcheck repair --link {link.id} --complete --execute")
            return REFUSED
        if active:
            out(f"REFUSED: {active[0]['link']} is already under repair ({active[0]['ticket']}). One drain at a time.")
            return REFUSED

    # 1. detect
    out("\n[1] detect")
    first, second = snapshot_fabric(ctx, ctx.interval, extra=[D.SNAPSHOT_CMD])
    me = health(ctx, link, first, second, ctx.interval)
    out(f"  {link.id}: {me.status}" + "".join(f"\n    - {r}" for r in dict.fromkeys(me.reasons)))
    if me.status == HEALTHY and not force:
        out(f"\nNothing to repair: {link.id} is healthy (use --force for planned maintenance).")
        return OK

    # 2. safety: the leaf's other uplinks must carry the load
    out("\n[2] safety")
    others = [l for l in intent.links_for(leaf.name) if l.id != link.id]
    unsafe = []
    for l in others:
        h = health(ctx, l, first, second, ctx.interval)
        out(f"  {leaf.name} other uplink {l.id}: {h.status}")
        if h.status != HEALTHY:
            unsafe.append(f"{l.id} is {h.status}")
    if not others or unsafe:
        out(f"REFUSED: draining {link.id} would leave {leaf.name} without a healthy path ({', '.join(unsafe) or 'no other uplink'}).")
        return REFUSED
    snap = D.snapshot(first.get(leaf.name, {}).get(D.SNAPSHOT_CMD, ""), peer_ip)
    if not snap["found"] or snap["asn"] != leaf.asn:
        out(f"REFUSED: could not find neighbour {peer_ip} under router bgp {leaf.asn} on {leaf.name}.")
        return REFUSED
    if snap["shutdown"]:
        out(f"REFUSED: neighbour {peer_ip} is already shut down on {leaf.name}; someone else is working on it.")
        return REFUSED
    out(f"  snapshot: neighbour {peer_ip} route-map out={snap['out']} in={snap['in']}"
        f" ({'address-family ipv4' if snap['af'] else 'router bgp'})")

    error_devs = [r.split()[0] for r in me.reasons if "CRC" in r or "input errors" in r]
    suspect, kind, why = isolate(link, ctx.dom or {}, error_devs)
    out(f"\n[3] isolate: {kind}: {why}")

    soft, hard = D.soft_drain_config(leaf, peer_ip, snap), D.hard_drain_config(peer_ip, snap)
    show_config(ctx, "soft drain", leaf, soft + [f"(exec) {D.soft_clear(peer_ip)}"])
    show_config(ctx, "hard drain (after soft drain is proven)", leaf, hard)
    if not execute:
        out("\nDRY RUN: nothing changed. Re-run with --execute to drain.")
        return OK

    # 3. ticket (deduped)
    fp = fingerprint(intent.fabric, link)
    planned = me.status == HEALTHY
    pair = f"{link.id} {leaf.name}<->{link.peer_of(leaf.name).device}"
    if planned:
        title, summary = f"{pair} planned maintenance", "planned maintenance (--force): link healthy at start"
    else:
        title = f"{pair} {kind} fault"
        summary = f"{me.status}: " + "; ".join(dict.fromkeys(me.reasons))
    ticket, new = ctx.tickets.open_or_update(fp, title, summary)
    out(f"\n[4] ticket {ticket.id} ({'opened' if new else 'existing, updated'})")
    for end in link.ends():
        ctx.store.ensure(link, end)
    if suspect:
        ctx.store.move(suspect.optic_serial, OPT_DEGRADED, summary)

    # 4. soft drain and PROVE traffic moved
    out("\n[5] soft drain")
    ctx.transport.configure(leaf, soft)
    ctx.transport.run(leaf, [D.soft_clear(peer_ip)])
    moved, detail = wait_for(ctx, "traffic off the link", lambda: traffic_moved(ctx, leaf, link))
    if not moved:
        out("  rolling back")
        ctx.transport.configure(leaf, D.undrain_config(peer_ip, snap))
        ctx.transport.run(leaf, [D.soft_clear(peer_ip)])
        ctx.tickets.comment(ticket.id, f"soft drain did not move traffic, rolled back: {detail}")
        out(f"FAILED: soft drain not proven; config rolled back. See {ticket.id}.")
        return FAILED

    # 5. hard drain
    out("\n[6] hard drain")
    ctx.transport.configure(leaf, hard)
    still, detail = wait_for(ctx, "host still reachable after shutdown", lambda: traffic_moved(ctx, leaf, link))
    if not still:
        ctx.transport.configure(leaf, D.undrain_config(peer_ip, snap))
        ctx.tickets.comment(ticket.id, f"hard drain broke reachability, rolled back: {detail}")
        out(f"FAILED: reachability lost after shutdown; rolled back. See {ticket.id}.")
        return FAILED

    # 6. optic -> RMA, persist the repair (with the snapshot, for undrain)
    if suspect:
        ctx.store.move(suspect.optic_serial, DRAINED, "hard drained")
        ctx.store.move(suspect.optic_serial, RMA_REQUESTED, ticket.id)
    ctx.store.save_repair(link.id, ticket.id, leaf.name, peer_ip,
                          suspect.optic_serial if suspect else None, kind, snap, "drained")
    action = (f"replace optic {suspect.optic_serial} ({suspect.device} {suspect.interface})" if suspect
              else "clean / inspect / replace the fibre")
    ctx.tickets.comment(ticket.id, f"drained {leaf.name} neighbour {peer_ip}. Action: {action}")
    out(f"\nDRAINED. {link.id} carries no traffic. Next: {action}, then\n"
        f"  netcheck repair --link {link.id} --complete --execute"
        + (" --new-serial <SERIAL>" if suspect else ""))
    return OK


# ---------------- phase 2: complete ----------------
def complete(ctx: Ctx, link_id: str, execute: bool = False, new_serial: str | None = None) -> int:
    intent, out = ctx.intent, ctx.out
    link = next((l for l in intent.links if l.id == link_id), None)
    rep = ctx.store.active_repair(link_id) if (ctx.store and link) else None
    if rep is None:
        out(f"REFUSED: no active repair for {link_id}. Start one with: netcheck repair --link {link_id} --execute")
        return REFUSED
    leaf, peer_ip, snap = intent.devices[rep["leaf"]], rep["peer_ip"], rep["snapshot"]
    if rep["suspect"] and not new_serial:
        out(f"REFUSED: {rep['suspect']} was sent for RMA; give the replacement: --new-serial <SERIAL>")
        return REFUSED
    out(f"complete {link_id} under {rep['ticket']}  ({'EXECUTE' if execute else 'DRY RUN'})")
    undrain = D.undrain_config(peer_ip, snap)
    show_config(ctx, "undrain (restores the pre-change snapshot)", leaf, undrain + [f"(exec) {D.soft_clear(peer_ip)}"])
    if not execute:
        out("\nDRY RUN: nothing changed. Re-run with --execute.")
        return OK

    end = None
    if rep["suspect"]:
        end = next(e for e in link.ends() if e.optic_serial == rep["suspect"])
        ctx.store.move(rep["suspect"], REPLACED, f"replaced by {new_serial}")
        ctx.store.add_new(new_serial, link.id, end.device, end.interface, end.optic_type)

    out("\n[1] undrain")
    ctx.transport.configure(leaf, undrain)
    ctx.transport.run(leaf, [D.soft_clear(peer_ip)])
    out("\n[2] verify (BGP takes a while to come back: fail fast, recover slowly)")
    ok, detail = wait_for(ctx, f"{link_id} back in service", lambda: back_in_service(ctx, leaf, peer_ip, link))
    if not ok:
        out("  re-draining: a link that won't verify must not carry traffic")
        ctx.transport.configure(leaf, D.soft_drain_config(leaf, peer_ip, snap) + D.hard_drain_config(peer_ip, snap))
        ctx.tickets.comment(rep["ticket"], f"verify failed after undrain, re-drained: {detail}")
        out(f"FAILED: verify failed; link re-drained. Ticket {rep['ticket']} stays open.")
        return FAILED

    if new_serial:
        ctx.store.move(new_serial, IN_SERVICE, rep["ticket"])
    ctx.store.set_repair_state(link_id, "closed")
    ctx.tickets.close(rep["ticket"], f"verified: {detail}")
    out(f"\nDONE: {link_id} back in service, {rep['ticket']} closed.")
    if new_serial:
        out(f"Update the cutsheet: intent/cabling.yaml {end.device} {end.interface} serial {rep['suspect']} -> {new_serial}")
    return OK
