"""Tamper-evident audit ledger.

Append-only JSON Lines. Each entry carries the hash of the previous entry, so
editing, deleting or reordering any line breaks the chain and `verify` reports
the first bad sequence number. Secrets are redacted and (optionally) PII masked
before anything is written.

Two storage backends:
* file: several processes on one host (gateways, the approval server, the CLI)
  append to the same file; each append takes an exclusive file lock and
  continues the chain from the last line actually on disk.
* database: the `audit_log` table of the state store (SQLite or PostgreSQL).
  Appends are serialized by the store's audit lock, so every replica on every
  node extends one chain.

Sinks (stdout, CloudWatch, Azure Monitor, Cloud Logging) receive copies for
SIEM and alerting; the ledger itself stays the authoritative record.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..models import canonical_json, sha256_hex

try:
    import fcntl

    def _lock(fh: Any) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)

    def _unlock(fh: Any) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
except ImportError:  # pragma: no cover - Windows
    import msvcrt

    def _lock(fh: Any) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)

    def _unlock(fh: Any) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)


def _last_line(fh: Any) -> str | None:
    """Read the last non-empty line of an open binary file without loading it all."""
    fh.seek(0, os.SEEK_END)
    end = fh.tell()
    chunk, data = 8192, b""
    pos = end
    while pos > 0:
        step = min(chunk, pos)
        pos -= step
        fh.seek(pos)
        data = fh.read(step) + data
        lines = [ln for ln in data.split(b"\n") if ln.strip()]
        if len(lines) >= 2 or (lines and pos == 0):
            return lines[-1].decode("utf-8")
    return None

GENESIS = "0" * 64
_SECRET_KEY = re.compile(r"(secret|token|password|passwd|credential|api[_-]?key|authorization|private[_-]?key)", re.I)


def redact(value: Any, mask: Callable[[str], str] | None = None) -> Any:
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if _SECRET_KEY.search(str(k)) else redact(v, mask)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, mask) for v in value]
    if isinstance(value, str) and mask is not None:
        return mask(value)
    return value


def _entry_hash(entry: dict[str, Any]) -> str:
    return sha256_hex(canonical_json({k: v for k, v in entry.items() if k != "hash"}))


class AuditLedger:
    def __init__(
        self,
        path: str | Path | None = None,
        mask: Callable[[str], str] | None = None,
        clock: Callable[[], float] = time.time,
        sinks: list[Callable[[dict[str, Any]], None]] | None = None,
        store: Any = None,
    ) -> None:
        if path and store is not None:
            raise ValueError("choose a file path or a database store for the audit ledger, not both")
        self.store = store
        self.path = Path(path) if path else None
        self._mask = mask
        self._clock = clock
        self._sinks = sinks or []
        self._lock = threading.Lock()
        self._memory: list[dict[str, Any]] = []
        self._seq = 0
        self._prev = GENESIS

    def _build(self, event: str, data: dict[str, Any], seq: int, prev: str) -> dict[str, Any]:
        entry = {"seq": seq, "ts": self._clock(), "event": event, "data": redact(data, self._mask), "prev": prev}
        entry["hash"] = _entry_hash(entry)
        return entry

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            if self.store is not None:
                with self.store.transaction(lock="audit") as conn:
                    row = conn.execute("SELECT entry FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
                    seq, prev = (0, GENESIS) if row is None else (json.loads(row[0])["seq"], json.loads(row[0])["hash"])
                    entry = self._build(event, data, seq + 1, prev)
                    conn.execute("INSERT INTO audit_log(seq, entry) VALUES (?, ?)", (entry["seq"], canonical_json(entry)))
            elif self.path is None:
                entry = self._build(event, data, self._seq + 1, self._prev)
                self._seq, self._prev = entry["seq"], entry["hash"]
                self._memory.append(entry)
            else:
                with self.path.open("a+b") as fh:
                    _lock(fh)
                    try:
                        last = _last_line(fh)
                        seq, prev = (0, GENESIS) if last is None else (json.loads(last)["seq"], json.loads(last)["hash"])
                        entry = self._build(event, data, seq + 1, prev)
                        fh.seek(0, os.SEEK_END)
                        fh.write((canonical_json(entry) + "\n").encode("utf-8"))
                        fh.flush()
                        os.fsync(fh.fileno())
                    finally:
                        _unlock(fh)
        for sink in self._sinks:  # stdout / CloudWatch / Azure Monitor / Cloud Logging copies
            try:
                sink(entry)
            except Exception:  # noqa: BLE001 - observability must not break enforcement
                pass
        return entry

    def add_sink(self, sink: Callable[[dict[str, Any]], None]) -> None:
        self._sinks.append(sink)

    def entries(self) -> list[dict[str, Any]]:
        if self.store is not None:
            return [json.loads(r[0]) for r in self.store.query("SELECT entry FROM audit_log ORDER BY seq")]
        if self.path:
            return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return list(self._memory)

    @staticmethod
    def verify_entries(entries: list[dict[str, Any]]) -> tuple[bool, int | None]:
        prev = GENESIS
        for i, entry in enumerate(entries, start=1):
            if entry.get("seq") != i or entry.get("prev") != prev or entry.get("hash") != _entry_hash(entry):
                return False, i
            prev = entry["hash"]
        return True, None

    def verify(self) -> tuple[bool, int | None]:
        return self.verify_entries(self.entries())

    def close(self) -> None:
        for sink in self._sinks:
            close = getattr(sink, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass
