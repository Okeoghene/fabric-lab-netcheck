"""Ticketing behind an adapter, so the workflow never knows which system it talks to.

JsonTicketer writes one JSON file per ticket under var/tickets/. A JiraTicketer or
ServiceNowTicketer would implement the same three methods; nothing else changes.

Dedupe: one OPEN ticket per fault fingerprint. Re-running repair on the same fault
adds a comment to the existing ticket instead of opening ticket #2, #3, #4...
The fingerprint includes the optic serials, so a NEW fault after a replacement
gets a new ticket rather than reopening history.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol


@dataclass
class Ticket:
    id: str
    fingerprint: str
    title: str
    status: str = "open"
    events: list[dict] = field(default_factory=list)


class Ticketer(Protocol):
    def open_or_update(self, fingerprint: str, title: str, text: str) -> tuple[Ticket, bool]: ...
    def comment(self, ticket_id: str, text: str) -> None: ...
    def close(self, ticket_id: str, text: str) -> None: ...


def now() -> str:
    """Readable UTC timestamp for ticket events, e.g. 2026-12-07T13:22:31Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fingerprint(fabric: str, link) -> str:
    return f"{fabric}|{link.id}|{link.a.optic_serial}|{link.z.optic_serial}"


class JsonTicketer:
    def __init__(self, directory: str | Path = "var/tickets"):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _all(self) -> list[Ticket]:
        return [Ticket(**json.loads(p.read_text(encoding="utf-8"))) for p in sorted(self.dir.glob("NC-*.json"))]

    def _save(self, t: Ticket) -> None:
        (self.dir / f"{t.id}.json").write_text(json.dumps(asdict(t), indent=2), encoding="utf-8")

    def get(self, ticket_id: str) -> Ticket:
        return Ticket(**json.loads((self.dir / f"{ticket_id}.json").read_text(encoding="utf-8")))

    def open_or_update(self, fingerprint: str, title: str, text: str) -> tuple[Ticket, bool]:
        existing = next((t for t in self._all() if t.fingerprint == fingerprint and t.status == "open"), None)
        if existing:
            existing.events.append({"at": now(), "text": f"seen again: {text}"})
            self._save(existing)
            return existing, False
        t = Ticket(id=f"NC-{len(self._all()) + 1:04d}", fingerprint=fingerprint, title=title,
                   events=[{"at": now(), "text": text}])
        self._save(t)
        return t, True

    def comment(self, ticket_id: str, text: str) -> None:
        t = self.get(ticket_id)
        t.events.append({"at": now(), "text": text})
        self._save(t)

    def close(self, ticket_id: str, text: str) -> None:
        t = self.get(ticket_id)
        t.events.append({"at": now(), "text": text})
        t.status = "closed"
        self._save(t)
