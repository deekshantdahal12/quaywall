"""SQLite log. The proxy and the dashboard are separate programs and meet here."""

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

VERSION = 2
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time REAL NOT NULL,
    session TEXT NOT NULL,
    tool TEXT NOT NULL,
    args TEXT NOT NULL,
    decision TEXT NOT NULL,      -- ALLOW, ASK or BLOCK
    status TEXT NOT NULL,        -- see STATUS in dashboard/src/words.js
    reason TEXT NOT NULL,
    rules TEXT NOT NULL,
    severity TEXT NOT NULL,      -- info, medium, high or critical
    sources TEXT NOT NULL,       -- untrusted content read before this action
    risk INTEGER NOT NULL,
    findings TEXT NOT NULL DEFAULT '[]',
    expires REAL,
    taint TEXT,                  -- set if this action brought in untrusted content
    cause INTEGER,               -- id of the action that brought in the likely cause
    evidence TEXT NOT NULL DEFAULT '[]'  -- values in this call that also appear in that content
);
CREATE TABLE IF NOT EXISTS tools (
    name TEXT PRIMARY KEY,
    hash TEXT NOT NULL,          -- the version the server offers now
    definition TEXT NOT NULL,
    findings TEXT NOT NULL,
    approved_hash TEXT,          -- the version you accepted, if any
    approved_definition TEXT,
    decision TEXT NOT NULL,      -- REVIEW, APPROVED or REJECTED
    time REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    time REAL NOT NULL,
    mode TEXT NOT NULL,
    rules TEXT NOT NULL,
    servers TEXT NOT NULL
);
"""
JSON_COLUMNS = ("args", "rules", "sources", "findings", "evidence")


class Store:
    def __init__(self, path: Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        old_tables = self.db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
        if old_tables and version != VERSION:
            raise ValueError("this log file is from another Quaywall version, use a new --db file")
        self.db.executescript(f"BEGIN; {SCHEMA} PRAGMA user_version = {VERSION}; COMMIT;")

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

    def set_taint(self, event_id: int, source: str) -> None:
        self.db.execute("UPDATE events SET taint = ? WHERE id = ?", [source, event_id])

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

    def start_session(self, session: str, mode: str, rules: str, servers: list[str]) -> None:
        self.db.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
            [session, time.time(), mode, rules, json.dumps(servers)],
        )

    def last_session(self) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM sessions ORDER BY time DESC, rowid DESC LIMIT 1").fetchone()
        return dict(row) | {"servers": json.loads(row["servers"])} if row else None

    def tool(self, name: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM tools WHERE name = ?", [name]).fetchone()
        return dict(row) if row else None

    def save_tool(self, name: str, hash: str, definition: dict, findings: list[str], approved: bool) -> None:
        """Save the version the server offers now. The approved version is kept."""
        text = json.dumps(definition)
        self.db.execute(
            """INSERT INTO tools VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET hash = excluded.hash, definition = excluded.definition,
            findings = excluded.findings, decision = 'REVIEW', time = excluded.time""",
            [name, hash, text, json.dumps(findings), hash if approved else None,
             text if approved else None, "APPROVED" if approved else "REVIEW", time.time()],
        )

    def review_tool(self, name: str, hash: str, approve: bool) -> bool:
        """The hash must be the one you looked at. If the tool changed again, this fails."""
        if approve:
            change = "decision = 'APPROVED', approved_hash = hash, approved_definition = definition"
        else:
            change = "decision = 'REJECTED'"
        return self.db.execute(
            f"UPDATE tools SET {change} WHERE name = ? AND hash = ?", [name, hash]).rowcount == 1

    def tools(self) -> list[dict[str, Any]]:
        tools = []
        for row in self.db.execute("SELECT * FROM tools ORDER BY name"):
            tool = dict(row)
            for column in ("definition", "findings", "approved_definition"):
                tool[column] = json.loads(tool[column]) if tool[column] else None
            tool["usable"] = tool["hash"] == tool["approved_hash"]
            tools.append(tool)
        return tools
