"""SQLite access: one connection per thread, WAL mode, numbered migrations."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MIGRATIONS = [
    """
    CREATE TABLE users (
      id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')), disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
    CREATE TABLE accounts (
      id INTEGER PRIMARY KEY, provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp')), name TEXT NOT NULL,
      mode TEXT NOT NULL CHECK (mode IN ('demo','live')), options TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL);
    CREATE TABLE scans (
      id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, duration_ms INTEGER,
      status TEXT NOT NULL CHECK (status IN ('running','complete','partial','failed','interrupted')),
      started_by TEXT NOT NULL, demo_timeline INTEGER NOT NULL DEFAULT 0, score REAL, summary TEXT NOT NULL DEFAULT '{}');
    CREATE TABLE resources (
      account INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, uid TEXT NOT NULL, provider TEXT NOT NULL, type TEXT NOT NULL,
      name TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL, config TEXT NOT NULL, tags TEXT NOT NULL, hash TEXT NOT NULL,
      first_scan INTEGER NOT NULL, last_scan INTEGER NOT NULL, deleted_scan INTEGER, PRIMARY KEY (account, uid));
    CREATE INDEX resources_type ON resources (type, name);
    CREATE TABLE resource_versions (
      id INTEGER PRIMARY KEY, account INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, uid TEXT NOT NULL, scan INTEGER NOT NULL,
      change TEXT NOT NULL CHECK (change IN ('created','modified','deleted')), config TEXT NOT NULL, tags TEXT NOT NULL);
    CREATE INDEX versions_uid ON resource_versions (account, uid, scan);
    CREATE INDEX versions_scan ON resource_versions (scan);
    CREATE TABLE findings (
      id TEXT PRIMARY KEY, account INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, uid TEXT NOT NULL, policy TEXT NOT NULL, severity TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('open','resolved')), evidence TEXT NOT NULL, first_scan INTEGER NOT NULL, last_scan INTEGER NOT NULL,
      opened_at TEXT NOT NULL, resolved_at TEXT, reopened INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX findings_status ON findings (status, severity);
    CREATE INDEX findings_uid ON findings (account, uid);
    CREATE TABLE finding_events (
      id INTEGER PRIMARY KEY, finding TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE, scan INTEGER NOT NULL, at TEXT NOT NULL,
      event TEXT NOT NULL CHECK (event IN ('opened','reopened','resolved')), reason TEXT);
    CREATE INDEX events_scan ON finding_events (scan);
    CREATE INDEX events_finding ON finding_events (finding);
    CREATE TABLE scan_policies (
      scan INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, policy TEXT NOT NULL, passed INTEGER NOT NULL, failed INTEGER NOT NULL,
      suppressed INTEGER NOT NULL, unknown INTEGER NOT NULL, not_applicable INTEGER NOT NULL, PRIMARY KEY (scan, policy)) WITHOUT ROWID;
    CREATE TABLE scan_artifacts (
      scan INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, kind TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (scan, kind));
    CREATE TABLE exceptions (
      id INTEGER PRIMARY KEY, policy TEXT NOT NULL, resource_pattern TEXT NOT NULL, reason TEXT NOT NULL, created_by TEXT NOT NULL,
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT, revoked_by TEXT);
    CREATE TABLE demo_fixes (uid TEXT NOT NULL, policy TEXT NOT NULL, applied_at TEXT NOT NULL, PRIMARY KEY (uid, policy));
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at TEXT NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
    CREATE TABLE outbox (id INTEGER PRIMARY KEY, body TEXT NOT NULL, created_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT);
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    """,
]


def utcnow() -> datetime:
    return datetime.now(UTC)


def stamp(at: datetime | None = None) -> str:
    return (at or utcnow()).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Database:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._local = threading.local()
        self._migrate()
        path.chmod(0o600)

    def connect(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=15)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA synchronous = NORMAL")
            self._local.db = db
        return db

    def _migrate(self) -> None:
        db = self.connect()
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version > len(MIGRATIONS):
            raise SystemExit(f"{self.path} was written by a newer CloudShield (schema {version}, this build knows {len(MIGRATIONS)})")
        for number, script in enumerate(MIGRATIONS[version:], version + 1):
            db.executescript(f"BEGIN; {script}; PRAGMA user_version = {number}; COMMIT;")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Takes the write lock at the start, so a read followed by a write cannot race."""
        db = self.connect()
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.rollback()
            raise
        db.commit()

    def all(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        return [dict(r) for r in self.connect().execute(sql, args)]

    def one(self, sql: str, *args: Any) -> dict[str, Any] | None:
        row = self.connect().execute(sql, args).fetchone()
        return dict(row) if row else None

    def value(self, sql: str, *args: Any) -> Any:
        row = self.connect().execute(sql, args).fetchone()
        return row[0] if row else None

    def run(self, sql: str, *args: Any) -> int:
        with self.transaction() as db:
            cursor = db.execute(sql, args)
        return cursor.lastrowid or 0

    def audit(self, username: str, action: str, detail: str = "") -> None:
        self.run("INSERT INTO audit_log (at, username, action, detail) VALUES (?,?,?,?)", stamp(), username, action, detail[:500])


def loads(row: dict[str, Any], *keys: str) -> dict[str, Any]:
    for key in keys:
        if row.get(key) is not None:
            row[key] = json.loads(row[key])
    return row
