"""SQLite log. The proxy and the dashboard are separate programs and meet here.

Every change also adds one entry to the journal. Each entry holds a keyed hash of the changed
row and of the entry before it, like links in a chain. Editing, adding or deleting a row by
hand breaks the chain, and verify() finds it. The key is in a file next to the log, so this
does not stop someone who can read that file too. Set QUAYWALL_LOG_KEY_FILE to keep it
somewhere safer.
"""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

VERSION = 3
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
    evidence TEXT NOT NULL DEFAULT '[]', -- values in this call that also appear in that content
    answered_by TEXT             -- who clicked Approve or Deny
);
CREATE TABLE IF NOT EXISTS tools (
    name TEXT PRIMARY KEY,
    hash TEXT NOT NULL,          -- the version the server offers now
    definition TEXT NOT NULL,
    findings TEXT NOT NULL,
    approved_hash TEXT,          -- the version you accepted, if any
    approved_definition TEXT,
    decision TEXT NOT NULL,      -- REVIEW, APPROVED or REJECTED
    time REAL NOT NULL,
    reviewed_by TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    time REAL NOT NULL,
    mode TEXT NOT NULL,
    rules TEXT NOT NULL,
    servers TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY,
    password TEXT NOT NULL,      -- salt and scrypt hash, never the password
    role TEXT NOT NULL           -- viewer, analyst or admin
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,      -- same id as in attacks.build
    status TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    time REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert INTEGER NOT NULL,
    time REAL NOT NULL,
    author TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feed (
    url TEXT PRIMARY KEY,
    position INTEGER NOT NULL    -- the last event that was sent there
);
CREATE TABLE IF NOT EXISTS journal (
    seq INTEGER PRIMARY KEY,
    time REAL NOT NULL,
    tbl TEXT NOT NULL,
    row TEXT NOT NULL,
    row_hash TEXT NOT NULL,
    hash TEXT NOT NULL
)
"""
KEYS = {"events": "id", "tools": "name", "sessions": "id", "users": "name", "alerts": "id",
        "notes": "id", "feed": "url"}
JSON_COLUMNS = ("args", "rules", "sources", "findings", "evidence")


class Store:
    def __init__(self, path: Path):
        self._lock = threading.Lock()
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        # One transaction, because the proxy and the dashboard may start at the same time.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            old_tables = self.db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
            if old_tables and version != VERSION:
                raise ValueError("this log file is from another Quaywall version, use a new --db file")
            for statement in SCHEMA.split(";"):
                self.db.execute(statement)
            self.db.execute(f"PRAGMA user_version = {VERSION}")
            self._key = self._load_key(Path(os.environ.get("QUAYWALL_LOG_KEY_FILE") or f"{path}.key"))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.close()
            raise

    def _load_key(self, file: Path) -> bytes:
        if not file.exists():
            if self.db.execute("SELECT count(*) FROM journal").fetchone()[0]:
                raise ValueError(f"the key file {file} is missing, so this log cannot be trusted")
            file.write_text(secrets.token_hex(32), encoding="ascii")
        key = bytes.fromhex(file.read_text(encoding="ascii"))
        if len(key) != 32:
            raise ValueError(f"the key file {file} is damaged")
        return key

    def _read(self, sql: str, values: list | tuple = ()) -> list[sqlite3.Row]:
        """The dashboard uses this connection from several threads, so take turns."""
        with self._lock:
            return self.db.execute(sql, values).fetchall()

    def _sign(self, *values: Any) -> str:
        return hmac.new(self._key, json.dumps(values).encode(), hashlib.sha256).hexdigest()

    def _write(self, table: str, key: Any, sql: str, values: list) -> int | str | None:
        """Change one row and write the journal entry in the same transaction.

        Return the key of the row, or None if nothing changed. Without a key, it is a new row.
        """
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cursor = self.db.execute(sql, values)
                if not cursor.rowcount:
                    self.db.execute("ROLLBACK")
                    return None
                key = cursor.lastrowid if key is None else key
                row = self.db.execute(f"SELECT * FROM {table} WHERE {KEYS[table]} = ?", [key]).fetchone()
                last = self.db.execute("SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1").fetchone()
                seq, before = (last["seq"] + 1, last["hash"]) if last else (1, "")
                entry = [seq, time.time(), table, str(key), self._sign(*row) if row else "deleted"]
                self.db.execute("INSERT INTO journal VALUES (?, ?, ?, ?, ?, ?)",
                                [*entry, self._sign(*entry, before)])
                self.db.execute("COMMIT")
                return key
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def verify(self, checkpoint: str | None = None) -> dict[str, Any]:
        """Check the whole log. A checkpoint from earlier ("12:ab34...") also shows if the
        newest entries were cut off, which the chain alone cannot show."""
        problems: list[str] = []
        latest: dict[tuple[str, str], str] = {}
        hashes = {0: ""}
        with self._lock:
            self.db.execute("BEGIN")
            try:
                for entry in self.db.execute("SELECT * FROM journal ORDER BY seq"):
                    *values, found = entry
                    if values[0] - 1 not in hashes or found != self._sign(*values, hashes[values[0] - 1]):
                        problems.append(f"The journal was changed at entry {values[0]}.")
                        break
                    hashes[values[0]] = found
                    latest[values[2], values[3]] = values[4]
                else:
                    for table, column in KEYS.items():
                        for row in self.db.execute(f"SELECT * FROM {table}"):
                            if latest.pop((table, str(row[column])), None) != self._sign(*row):
                                problems.append(f"Row {row[column]} in {table} was changed or added by hand.")
                    problems += [f"Row {row} in {table} was deleted by hand."
                                 for (table, row), value in latest.items() if value != "deleted"]
            finally:
                self.db.execute("ROLLBACK")
        if checkpoint and not problems:
            seq, _, value = checkpoint.partition(":")
            if not seq.isdigit() or hashes.get(int(seq)) != value:
                problems.append("The log does not contain the checkpoint. The newest entries were removed.")
        end = max(hashes)
        return {"ok": not problems, "problems": problems[:20], "entries": end,
                "checkpoint": f"{end}:{hashes[end]}"}

    def close(self) -> None:
        self.db.close()

    def add(self, **event: Any) -> int:
        event["time"] = time.time()
        for column in JSON_COLUMNS:
            if column in event:
                event[column] = json.dumps(event[column])
        names = ", ".join(event)
        marks = ", ".join("?" for _ in event)
        return self._write("events", None, f"INSERT INTO events ({names}) VALUES ({marks})", list(event.values()))

    def status(self, event_id: int) -> str:
        return self._read("SELECT status FROM events WHERE id = ?", [event_id])[0][0]

    def answer(self, event_id: int, status: str, user: str = "test") -> bool:
        """Approve or deny. One SQL statement, so a late or second answer cannot win."""
        return self._write("events", event_id, """UPDATE events SET status = ?, answered_by = ?
            WHERE id = ? AND status = 'WAITING' AND expires > ?""",
            [status, user, event_id, time.time()]) is not None

    def expire(self, event_id: int) -> None:
        self._write("events", event_id,
                    "UPDATE events SET status = 'EXPIRED' WHERE id = ? AND status = 'WAITING'", [event_id])

    def block(self, event_id: int, reason: str) -> None:
        self._write("events", event_id,
                    "UPDATE events SET status = 'BLOCKED', reason = ? WHERE id = ?", [reason, event_id])

    def set_taint(self, event_id: int, source: str) -> None:
        self._write("events", event_id, "UPDATE events SET taint = ? WHERE id = ?", [source, event_id])

    def set_findings(self, event_id: int, findings: list[str], risk: int) -> None:
        self._write("events", event_id, "UPDATE events SET findings = ?, risk = ? WHERE id = ?",
                    [json.dumps(findings), risk, event_id])

    def recent(self, limit: int = 200, search: str = "") -> list[dict[str, Any]]:
        """Newest first. Actions that wait for an answer are always included."""
        text = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = self._read(
            """SELECT * FROM events WHERE (status = 'WAITING' AND expires > ?)
            OR tool || ' ' || args || ' ' || status || ' ' || reason || ' ' || rules || ' ' || severity
            || ' ' || sources || ' ' || findings || ' ' || session LIKE ? ESCAPE '\\'
            ORDER BY id DESC LIMIT ?""", [time.time(), f"%{text}%", limit])
        return [self._event(row) for row in rows]

    def _event(self, row: sqlite3.Row) -> dict[str, Any]:
        event = dict(row)
        for column in JSON_COLUMNS:
            event[column] = json.loads(event[column])
        # If the proxy was killed while waiting, nobody marked the row as expired.
        if event["status"] == "WAITING" and event["expires"] <= time.time():
            event["status"] = "EXPIRED"
        return event

    def finished_after(self, position: int, older_than: float) -> list[dict[str, Any]]:
        """Oldest first. Stops at the first action that is new or still waits for an answer."""
        finished = []
        for row in self._read("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT 500", [position]):
            if row["time"] > older_than or (row["status"] == "WAITING" and row["expires"] > time.time()):
                break
            finished.append(self._event(row))
        return finished

    def start_session(self, session: str, mode: str, rules: str, servers: list[str]) -> None:
        self._write(
            "sessions", session, "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
            [session, time.time(), mode, rules, json.dumps(servers)],
        )

    def last_session(self) -> dict[str, Any] | None:
        rows = self._read("SELECT * FROM sessions ORDER BY time DESC, rowid DESC LIMIT 1")
        return dict(rows[0]) | {"servers": json.loads(rows[0]["servers"])} if rows else None

    def tool(self, name: str) -> dict[str, Any] | None:
        rows = self._read("SELECT * FROM tools WHERE name = ?", [name])
        return dict(rows[0]) if rows else None

    def save_tool(self, name: str, hash: str, definition: dict, findings: list[str], approved: bool) -> None:
        """Save the version the server offers now. The approved version is kept."""
        text = json.dumps(definition)
        self._write(
            "tools", name, """INSERT INTO tools VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
            ON CONFLICT(name) DO UPDATE SET hash = excluded.hash, definition = excluded.definition,
            findings = excluded.findings, decision = 'REVIEW',
            time = excluded.time, reviewed_by = NULL""",
            [name, hash, text, json.dumps(findings), hash if approved else None,
             text if approved else None, "APPROVED" if approved else "REVIEW", time.time()],
        )

    def review_tool(self, name: str, hash: str, approve: bool, user: str = "test") -> bool:
        """The hash must be the one you looked at. If the tool changed again, this fails."""
        if approve:
            change = "decision = 'APPROVED', approved_hash = hash, approved_definition = definition"
        else:
            change = "decision = 'REJECTED'"
        return self._write(
            "tools", name, f"UPDATE tools SET {change}, reviewed_by = ? WHERE name = ? AND hash = ?",
            [user, name, hash]) is not None

    def tools(self) -> list[dict[str, Any]]:
        tools = []
        for row in self._read("SELECT * FROM tools ORDER BY name"):
            tool = dict(row)
            for column in ("definition", "findings", "approved_definition"):
                tool[column] = json.loads(tool[column]) if tool[column] else None
            tool["usable"] = tool["hash"] == tool["approved_hash"]
            tools.append(tool)
        return tools

    def users(self) -> dict[str, dict[str, str]]:
        return {row["name"]: dict(row) for row in self._read("SELECT * FROM users ORDER BY name")}

    def save_user(self, name: str, password_hash: str, role: str) -> None:
        self._write("users", name, """INSERT INTO users VALUES (?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET password = excluded.password, role = excluded.role""",
            [name, password_hash, role])

    def remove_user(self, name: str) -> bool:
        return self._write("users", name, "DELETE FROM users WHERE name = ?", [name]) is not None

    def alert_states(self) -> dict[int, dict[str, Any]]:
        return {row["id"]: dict(row) for row in self._read("SELECT * FROM alerts")}

    def set_alert(self, alert: int, status: str, user: str) -> None:
        self._write("alerts", alert, """INSERT INTO alerts VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE
            SET status = excluded.status, changed_by = excluded.changed_by, time = excluded.time""",
            [alert, status, user, time.time()])

    def add_note(self, alert: int, author: str, text: str) -> None:
        self._write("notes", None, "INSERT INTO notes (alert, time, author, text) VALUES (?, ?, ?, ?)",
                    [alert, time.time(), author, text])

    def notes(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self._read("SELECT * FROM notes ORDER BY id")]

    def feed_position(self, url: str) -> int:
        rows = self._read("SELECT position FROM feed WHERE url = ?", [url])
        return rows[0][0] if rows else 0

    def set_feed_position(self, url: str, position: int) -> None:
        self._write("feed", url, """INSERT INTO feed VALUES (?, ?)
            ON CONFLICT(url) DO UPDATE SET position = excluded.position""", [url, position])


def main() -> int:
    """python -m firewall.store FILE [CHECKPOINT]   checks a log file"""
    import sys
    if len(sys.argv) not in (2, 3) or not Path(sys.argv[1]).is_file():
        print(main.__doc__)
        return 2
    result = Store(Path(sys.argv[1])).verify(*sys.argv[2:])
    print("OK: nobody changed this log by hand." if result["ok"] else "CHANGED:")
    print(*result["problems"], f"{result['entries']} entries. Checkpoint: {result['checkpoint']}", sep="\n")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
