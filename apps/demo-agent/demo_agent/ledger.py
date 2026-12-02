"""Hash-chained evidence log for the demo (the Team 5 ledger is still a stub on main).

Each event commits to the previous event's hash using the project's own JCS + SHA-256 digest, so
changing any stored event breaks verification at exactly that sequence number.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from mandit.common.hashing import digest

GENESIS = "sha256:" + "0" * 64


class Ledger:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        prev = self.events[-1]["hash"] if self.events else GENESIS
        body = {
            "seq": len(self.events) + 1,
            "type": event_type,
            "at": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "payload": payload,
            "prev_hash": prev,
        }
        event = {**body, "hash": digest(body)}
        self.events.append(event)
        return event

    def verify(self) -> dict[str, Any]:
        prev = GENESIS
        for e in self.events:
            body = {k: e[k] for k in ("seq", "type", "at", "payload", "prev_hash")}
            if e["prev_hash"] != prev:
                return {"ok": False, "broken_at": e["seq"], "why": "prev_hash does not match"}
            if digest(body) != e["hash"]:
                return {"ok": False, "broken_at": e["seq"], "why": "event content was changed"}
            prev = e["hash"]
        return {"ok": True, "events": len(self.events), "head": prev}
