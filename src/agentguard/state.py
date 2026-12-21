"""Shared durable state for the stateful deterministic services.

SQLite keeps the reference implementation dependency-free and lets the gateway
and the CLI (approvers, kill switch) share state through one file. Production
deployments can swap in Postgres/DynamoDB/Cosmos behind the same methods.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    plan_hash TEXT NOT NULL,
    principal TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    tier INTEGER NOT NULL,
    required INTEGER NOT NULL,
    status TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    approvers TEXT NOT NULL DEFAULT '[]',
    rejected_by TEXT,
    note TEXT
);
CREATE INDEX IF NOT EXISTS approvals_plan ON approvals(plan_hash, status);

CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    tool TEXT NOT NULL,
    amount REAL NOT NULL,
    ts REAL NOT NULL,
    state TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS transactions_window ON transactions(principal, tool, ts);

CREATE TABLE IF NOT EXISTS kill_switch (
    scope TEXT NOT NULL,
    target TEXT NOT NULL,
    engaged_at REAL NOT NULL,
    reason TEXT,
    PRIMARY KEY (scope, target)
);

CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    expires REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_events (
    key TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_events_key ON rate_events(key, ts);

CREATE TABLE IF NOT EXISTS bus_messages (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    kind TEXT NOT NULL,
    task TEXT,
    parent_id TEXT,
    chain TEXT NOT NULL,
    classification INTEGER NOT NULL,
    provenance TEXT NOT NULL,
    answered INTEGER NOT NULL DEFAULT 0,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS bus_messages_run ON bus_messages(run_id, kind);

CREATE TABLE IF NOT EXISTS breakers (
    tool TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    opened_until REAL NOT NULL
);
"""


class StateStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self._conn.row_factory = sqlite3.Row
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serializable section: reads and writes inside see a consistent view."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params))

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._lock:
            return self._conn.execute(sql, params).rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()
