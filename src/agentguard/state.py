"""Shared durable state for the stateful deterministic services.

Two backends behind one interface (`transaction()`, `query()`, `execute()`):

* SQLite: single host; the gateway, CLI and approval server share one file.
* PostgreSQL: many replicas on any cloud (Amazon RDS/Aurora, Azure Database
  for PostgreSQL, Cloud SQL, or self-hosted). `transaction()` takes a
  transaction-scoped advisory lock, so guarded sections are serialized across
  all replicas exactly like SQLite's BEGIN IMMEDIATE.

All SQL in the services is written in the common subset of both dialects.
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

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY,
    entry TEXT NOT NULL
);
"""

# advisory lock ids (PostgreSQL); SQLite has a single writer anyway
LOCKS = {"state": 7_341_001, "audit": 7_341_002}


class StateStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._lock = threading.RLock()
        self._depth = 0
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self._conn.row_factory = sqlite3.Row
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)

    backend = "sqlite"

    @contextmanager
    def transaction(self, lock: str = "state") -> Iterator[sqlite3.Connection]:
        """Serializable section: reads and writes inside see a consistent view. Re-entrant: a nested
        call (e.g. an audit append inside a guarded section) joins the outer transaction."""
        with self._lock:
            if self._depth:
                self._depth += 1
                try:
                    yield self._conn
                finally:
                    self._depth -= 1
                return
            self._conn.execute("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")
            finally:
                self._depth = 0

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params))

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._lock:
            return self._conn.execute(sql, params).rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _PgRow(tuple):
    """Row that supports row[0], row["col"] and dict(row), like sqlite3.Row."""

    _keys: tuple[str, ...] = ()

    def __getitem__(self, key: Any) -> Any:  # type: ignore[override]
        if isinstance(key, str):
            return tuple.__getitem__(self, self._keys.index(key))
        return tuple.__getitem__(self, key)

    def keys(self) -> tuple[str, ...]:
        return self._keys


def _row_factory(cursor: Any) -> Any:
    names = tuple(d.name for d in (cursor.description or ()))
    cls = type("Row", (_PgRow,), {"_keys": names})
    return lambda values: cls(values)


def _pg_sql(sql: str) -> str:
    return sql.replace("%", "%%").replace("?", "%s")


class _PgConn:
    """sqlite3.Connection-like facade (execute -> cursor) over a psycopg connection."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        return self._conn.execute(_pg_sql(sql), params)


class PostgresStateStore:
    backend = "postgres"

    def __init__(self, dsn: str, connect_timeout: int = 10) -> None:
        try:
            import psycopg
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("PostgreSQL state needs psycopg: pip install 'agentguard[postgres]'") from exc
        self._psycopg = psycopg
        self._dsn = dsn
        self._timeout = connect_timeout
        self._lock = threading.RLock()
        self._conn = self._connect()
        with self._lock, self._conn.transaction():
            self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCKS["state"],))
            for stmt in _SCHEMA.replace("REAL", "DOUBLE PRECISION").replace(
                    "seq INTEGER PRIMARY KEY", "seq BIGINT PRIMARY KEY").split(";"):
                if stmt.strip():
                    self._conn.execute(stmt)

    def _connect(self) -> Any:
        conn = self._psycopg.connect(self._dsn, autocommit=True, connect_timeout=self._timeout)
        conn.row_factory = _row_factory
        return conn

    def _ready(self) -> Any:
        if self._conn.closed or self._conn.broken:
            self._conn = self._connect()
        return self._conn

    @contextmanager
    def transaction(self, lock: str = "state") -> Iterator[_PgConn]:
        with self._lock:
            conn = self._ready()
            with conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCKS[lock],))
                yield _PgConn(conn)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
        with self._lock:
            return list(self._ready().execute(_pg_sql(sql), params))

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._lock:
            return self._ready().execute(_pg_sql(sql), params).rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()
