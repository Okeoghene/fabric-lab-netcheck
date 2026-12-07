"""Optic lifecycle (SQLite state machine) and DOM-based fault isolation.

Why a state machine: an optic's life is a fixed sequence, and the dangerous bugs
are illegal jumps (e.g. marking an optic in-service that was never replaced, or
RMA-ing one that is still carrying traffic). Encoding the legal transitions means
the tool refuses those jumps instead of trusting whoever typed the command.

DOM is MOCKED in this lab (IOU has no transceivers). Values come from
intent/dom.yaml if present, otherwise every optic reads nominal.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import yaml

from ..inventory import Link, LinkEnd

INSTALLED, IN_SERVICE, DEGRADED, DRAINED = "installed", "in_service", "degraded", "drained"
RMA_REQUESTED, REPLACED = "rma_requested", "replaced"

# state -> states it may move to. Anything else is refused.
TRANSITIONS: dict[str, set[str]] = {
    INSTALLED: {IN_SERVICE},
    IN_SERVICE: {DEGRADED},
    DEGRADED: {DRAINED, IN_SERVICE},          # in_service = cleared before drain (false alarm)
    DRAINED: {RMA_REQUESTED, IN_SERVICE},     # in_service = fixed without RMA (cleaned / reseated)
    RMA_REQUESTED: {REPLACED},
    REPLACED: set(),                          # terminal: the optic has left the fabric
}


class IllegalTransition(Exception):
    pass


class RepairStore:
    """One SQLite file: optic states + history + the active repair (with its pre-change snapshot)."""

    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS optics (
                serial TEXT PRIMARY KEY, link TEXT, device TEXT, interface TEXT,
                type TEXT, state TEXT, updated REAL);
            CREATE TABLE IF NOT EXISTS history (
                serial TEXT, from_state TEXT, to_state TEXT, at REAL, note TEXT);
            CREATE TABLE IF NOT EXISTS repairs (
                link TEXT PRIMARY KEY, ticket TEXT, leaf TEXT, peer_ip TEXT,
                suspect TEXT, kind TEXT, snapshot TEXT, state TEXT, started REAL);
        """)
        self.db.commit()

    # ---- optics ----
    def ensure(self, link: Link, end: LinkEnd) -> str:
        """Register an optic from the cutsheet the first time we see it (assumed in service)."""
        row = self.db.execute("SELECT state FROM optics WHERE serial=?", (end.optic_serial,)).fetchone()
        if row:
            return row[0]
        self.db.execute("INSERT INTO optics VALUES (?,?,?,?,?,?,?)",
                        (end.optic_serial, link.id, end.device, end.interface, end.optic_type, IN_SERVICE, time.time()))
        self.db.commit()
        return IN_SERVICE

    def add_new(self, serial: str, link: str, device: str, interface: str, optic_type: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO optics VALUES (?,?,?,?,?,?,?)",
                        (serial, link, device, interface, optic_type, INSTALLED, time.time()))
        self.db.execute("INSERT INTO history VALUES (?,?,?,?,?)", (serial, None, INSTALLED, time.time(), "fitted"))
        self.db.commit()

    def state(self, serial: str) -> str | None:
        row = self.db.execute("SELECT state FROM optics WHERE serial=?", (serial,)).fetchone()
        return row[0] if row else None

    def move(self, serial: str, to: str, note: str = "") -> None:
        cur = self.state(serial)
        if cur is None:
            raise IllegalTransition(f"{serial}: unknown optic")
        if cur == to:
            return  # idempotent: re-running a step is harmless
        if to not in TRANSITIONS[cur]:
            raise IllegalTransition(f"{serial}: {cur} -> {to} is not allowed "
                                    f"(allowed: {', '.join(sorted(TRANSITIONS[cur])) or 'none'})")
        self.db.execute("UPDATE optics SET state=?, updated=? WHERE serial=?", (to, time.time(), serial))
        self.db.execute("INSERT INTO history VALUES (?,?,?,?,?)", (serial, cur, to, time.time(), note))
        self.db.commit()

    def history(self, serial: str) -> list[tuple[str, str]]:
        return [(f, t) for f, t in self.db.execute(
            "SELECT from_state, to_state FROM history WHERE serial=? ORDER BY rowid", (serial,))]

    # ---- repairs ----
    def active_repairs(self) -> list[dict]:
        cols = ["link", "ticket", "leaf", "peer_ip", "suspect", "kind", "snapshot", "state", "started"]
        rows = self.db.execute("SELECT * FROM repairs WHERE state != 'closed'").fetchall()
        return [dict(zip(cols, r), snapshot=json.loads(r[6])) for r in rows]

    def active_repair(self, link_id: str) -> dict | None:
        return next((r for r in self.active_repairs() if r["link"] == link_id), None)

    def save_repair(self, link, ticket, leaf, peer_ip, suspect, kind, snapshot, state) -> None:
        self.db.execute("INSERT OR REPLACE INTO repairs VALUES (?,?,?,?,?,?,?,?,?)",
                        (link, ticket, leaf, peer_ip, suspect, kind, json.dumps(snapshot), state, time.time()))
        self.db.commit()

    def set_repair_state(self, link_id: str, state: str) -> None:
        self.db.execute("UPDATE repairs SET state=? WHERE link=?", (state, link_id))
        self.db.commit()


# ---------------- DOM isolation (mocked readings) ----------------
TX_MIN_DBM = -7.0    # below this the transmitter is weak          (lab assumption, not a datasheet)
RX_MIN_DBM = -10.0   # below this the receiver is near sensitivity  (lab assumption)
MAX_LOSS_DB = 3.0    # more path loss than this = fibre / dirty connector
NOMINAL = {"tx_dbm": -1.0, "rx_dbm": -2.5}


def load_dom(intent_dir: str | Path = "intent") -> dict[str, dict]:
    p = Path(intent_dir) / "dom.yaml"
    return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}) if p.exists() else {}


def isolate(link: Link, dom: dict[str, dict], error_devices: list[str] = ()) -> tuple[LinkEnd | None, str, str]:
    """Which part of the link is bad? -> (suspect optic end or None, kind, explanation).

    For each direction: far-end Tx minus local Rx = path loss.
      weak Tx at the sender          -> that optic
      Tx fine but loss too high      -> fibre / connector (clean + inspect before any RMA)
      DOM nominal both ways          -> the receiver that is logging CRCs (light is fine, decode isn't)
    """
    read = lambda e: {**NOMINAL, **(dom.get(e.optic_serial) or {})}  # noqa: E731
    for tx_end, rx_end in ((link.a, link.z), (link.z, link.a)):
        tx, rx = read(tx_end)["tx_dbm"], read(rx_end)["rx_dbm"]
        loss = tx - rx
        if tx < TX_MIN_DBM:
            return tx_end, "optic", f"{tx_end.device} {tx_end.optic_serial} Tx {tx:.1f} dBm is below {TX_MIN_DBM} (weak laser)"
        if loss > MAX_LOSS_DB or rx < RX_MIN_DBM:
            return None, "fibre", (f"{tx_end.device}->{rx_end.device}: Tx {tx:.1f} / Rx {rx:.1f} dBm = {loss:.1f} dB loss "
                                   f"(budget {MAX_LOSS_DB}); clean and inspect the fibre before any RMA")
    for end in (link.z, link.a):              # leaf side first when both log errors
        if end.device in error_devices:
            return end, "optic", f"DOM nominal both ways; {end.device} is logging receive errors, suspect its optic"
    leaf_end = link.z if link.z.device.startswith("leaf") else link.a
    return leaf_end, "optic", "DOM nominal and no CRC end identified; defaulting to the leaf-side optic"
