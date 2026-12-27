"""SQLite log. The proxy and the dashboard are separate programs and meet here."""

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time REAL NOT NULL,
    session TEXT NOT NULL,
    tool TEXT NOT NULL,
    args TEXT NOT NULL,
    decision TEXT NOT NULL,      -- ALLOW, ASK or BLOCK
    status TEXT NOT NULL,        -- ALLOWED, BLOCKED, WAITING, APPROVED, DENIED or EXPIRED
    reason TEXT NOT NULL,
    rules TEXT NOT NULL,
    severity TEXT NOT NULL,      -- info, medium, high or critical
    sources TEXT NOT NULL,       -- untrusted content read before this action
    risk INTEGER NOT NULL,
    findings TEXT NOT NULL DEFAULT '[]',
    expires REAL
)
"""
JSON_COLUMNS = ("args", "rules", "sources", "findings")


class Store:
    def __init__(self, path: Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def add(self, **event: Any) -> int:
        event["time"] = time.time()
        for column in JSON_COLUMNS:
            if column in event:
                event[column] = json.dumps(event[column])
        names = ", ".join(event)
        marks = ", ".join("?" for _ in event)
        return self.db.execute(
            f"INSERT INTO events ({names}) VALUES ({marks})", list(event.values())
        ).lastrowid

    def status(self, event_id: int) -> str:
        return self.db.execute("SELECT status FROM events WHERE id = ?", [event_id]).fetchone()[0]

    def answer(self, event_id: int, status: str) -> bool:
        """Approve or deny. One SQL statement, so a late or second answer cannot win."""
        return self.db.execute(
            "UPDATE events SET status = ? WHERE id = ? AND status = 'WAITING' AND expires > ?",
            [status, event_id, time.time()],
        ).rowcount == 1

    def expire(self, event_id: int) -> None:
        self.db.execute(
            "UPDATE events SET status = 'EXPIRED' WHERE id = ? AND status = 'WAITING'", [event_id]
        )

    def block(self, event_id: int, reason: str) -> None:
        self.db.execute(
            "UPDATE events SET status = 'BLOCKED', reason = ? WHERE id = ?", [reason, event_id]
        )

    def set_findings(self, event_id: int, findings: list[str], risk: int) -> None:
        self.db.execute(
            "UPDATE events SET findings = ?, risk = ? WHERE id = ?",
            [json.dumps(findings), risk, event_id],
        )

    def recent(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", [limit]).fetchall()
        events = []
        for row in rows:
            event = dict(row)
            for column in JSON_COLUMNS:
                event[column] = json.loads(event[column])
            # If the proxy was killed while waiting, nobody marked the row as expired.
            if event["status"] == "WAITING" and event["expires"] <= time.time():
                event["status"] = "EXPIRED"
            events.append(event)
        return events
