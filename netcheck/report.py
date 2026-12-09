"""Markdown fabric report: what is broken, why, and what to do about it.

Written by `netcheck links --report PATH`. Markdown so it reads as plain text in a
terminal or ticket AND renders as tables on GitHub. One file answers the on-call
questions in order: how bad is it -> what kind of fault -> what do I do -> what is
already being worked on.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .inventory import Intent
from .links import (COMMON_CAUSE, CONFIG, DEGRADED, DEVICE, DEVICE_POWER, DOWN, GRAY, HEALTHY, MAINTENANCE,
                    MGMT_ONLY, PHYSICAL, UNKNOWN, LinkHealth)

ACTION = {
    PHYSICAL: "Drain and repair: `netcheck repair --link {links} --execute`; check DOM, clean fibre before any RMA.",
    GRAY: "Watch the error rate; if it keeps rising, drain with `netcheck repair` before it becomes an outage.",
    CONFIG: "Do NOT touch optics. Diff the BGP config / route-maps against the last known good and roll back.",
    DEVICE_POWER: "Treat as ONE device fault: check power / console on the device; its links are symptoms.",
    DEVICE: "Device answers on OOB but forwards nothing: check line card, logs, process health; consider a reload.",
    MGMT_ONLY: "Data plane is fine: fix the OOB path (mgmt switch, VRF, AAA). Do NOT drain anything.",
    COMMON_CAUSE: "Many links at once: look for a shared cause (host, power, control-plane CPU) before touching links.",
    MAINTENANCE: "Planned work: confirm it matches an open repair or change; nothing to fix.",
}
ORDER = [DEVICE_POWER, DEVICE, COMMON_CAUSE, PHYSICAL, CONFIG, GRAY, MGMT_ONLY, MAINTENANCE]


def _open_repairs(state_dir: Path) -> list[dict]:
    db = state_dir / "netcheck.db"
    if not db.exists():
        return []
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)   # read-only: a report never changes state
    try:
        rows = con.execute("SELECT link, ticket, leaf, suspect, kind, state FROM repairs WHERE state != 'closed'").fetchall()
    except sqlite3.Error:
        return []
    finally:
        con.close()
    return [dict(zip(["link", "ticket", "leaf", "suspect", "kind", "state"], r)) for r in rows]


def _open_tickets(state_dir: Path) -> list[dict]:
    out = []
    for p in sorted((state_dir / "tickets").glob("NC-*.json")):
        t = json.loads(p.read_text(encoding="utf-8"))
        if t.get("status") == "open":
            out.append(t)
    return out


def render(intent: Intent, results: list[LinkHealth], failed: list[str] = (), state_dir: str | Path = "var",
           generated: str | None = None) -> str:
    state_dir = Path(state_dir)
    when = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {s: sum(r.status == s for r in results) for s in (HEALTHY, DEGRADED, DOWN, UNKNOWN)}
    verdict = "HEALTHY" if counts[HEALTHY] == len(results) else "ATTENTION NEEDED"
    L = [f"# netcheck report: {intent.fabric}", "",
         f"Generated {when} · {len(intent.devices)} devices · {len(results)} links · **{verdict}**", "",
         "## Summary", "",
         "| healthy | degraded | down | unknown |", "|---|---|---|---|",
         f"| {counts[HEALTHY]} | {counts[DEGRADED]} | {counts[DOWN]} | {counts[UNKNOWN]} |", ""]
    if failed:
        L += [f"Not collected (unreachable on OOB): {', '.join(failed)}", ""]

    faults: dict[str, list[LinkHealth]] = {}
    for r in results:
        if r.fault:
            faults.setdefault(r.fault, []).append(r)
    L += ["## Faults", ""]
    if not faults:
        L += ["None.", ""]
    for cls in sorted(faults, key=lambda c: ORDER.index(c) if c in ORDER else 99):
        rs = faults[cls]
        ids = ",".join(r.link for r in rs)
        L += [f"### {cls.upper()}: {ids}", "",
              f"- **Why:** {rs[0].evidence}",
              f"- **Do:** {ACTION.get(cls, 'Read the reasons below.').format(links=rs[0].link)}", ""]

    L += ["## Links", "", "| Link | Status | Class | A end | Z end |", "|---|---|---|---|---|"]
    for r in results:
        L.append(f"| {r.link} | {r.status} | {r.fault or '-'} | {r.a} | {r.z} |")
    L.append("")

    bad = [r for r in results if r.status != HEALTHY]
    if bad:
        L += ["## Evidence", ""]
        for r in bad:
            L.append(f"**{r.link}** ({r.status})")
            L += [f"- {x}" for x in dict.fromkeys(r.reasons)]
            L.append("")

    repairs, tickets = _open_repairs(state_dir), _open_tickets(state_dir)
    L += ["## Work in progress", ""]
    if not repairs and not tickets:
        L += ["No open repairs or tickets.", ""]
    if repairs:
        L += ["| Link | Ticket | Leaf | State | Suspect optic |", "|---|---|---|---|---|"]
        L += [f"| {p['link']} | {p['ticket']} | {p['leaf']} | {p['state']} | {p['suspect'] or p['kind']} |" for p in repairs]
        L.append("")
    if tickets:
        L += ["| Ticket | Title | Last event |", "|---|---|---|"]
        L += [f"| {t['id']} | {t['title']} | {t['events'][-1]['at']}: {t['events'][-1]['text']} |" for t in tickets]
        L.append("")
    return "\n".join(L)


def write(path: str | Path, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
