"""SQLite-backed episodic memory, partitioned by identity hash.

A single database file may hold rows for multiple agents; every index leads
with identity_hash, so rows never leak across identities. Capacity policy is
FIFO per identity. Write-ahead logging is enabled for restart durability.
Passing db_path=None keeps an in-memory store for low-overhead use.

Appending or pruning episodic rows never touches the IdentityManifest, so the
agent's identity hash stays byte-equal across the entire lifecycle.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import List, Optional, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS episodic (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_hash TEXT    NOT NULL,
    timestamp     TEXT    NOT NULL,
    kind          TEXT    NOT NULL,
    intent_id     TEXT,
    summary       TEXT    NOT NULL,
    payload_json  TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_episodic_lookup
    ON episodic (identity_hash, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_episodic_kind
    ON episodic (identity_hash, kind, timestamp DESC);
"""


class EpisodicMemory:
    """Per-identity append-only event log with FIFO capacity."""

    def __init__(self, identity_hash: str, db_path: Optional[str] = None,
                 capacity: int = 100_000) -> None:
        if not identity_hash:
            raise ValueError("identity_hash must be non-empty")
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        self.identity_hash = identity_hash
        self.capacity = capacity
        self._lock = threading.Lock()
        if db_path is None:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def record(self, timestamp: str, kind: str, summary: str,
               intent_id: Optional[str] = None,
               payload_json: str = "{}") -> None:
        """Append one event for this identity, then enforce FIFO capacity."""
        with self._lock:
            self._conn.execute(
                "INSERT INTO episodic"
                " (identity_hash, timestamp, kind, intent_id, summary,"
                "  payload_json) VALUES (?, ?, ?, ?, ?, ?)",
                (self.identity_hash, timestamp, kind, intent_id, summary,
                 payload_json),
            )
            self._prune_locked()
            self._conn.commit()

    def _prune_locked(self) -> None:
        """Delete oldest excess rows for THIS identity only."""
        row = self._conn.execute(
            "SELECT COUNT(*) FROM episodic WHERE identity_hash = ?",
            (self.identity_hash,),
        ).fetchone()
        excess = row[0] - self.capacity
        if excess > 0:
            self._conn.execute(
                "DELETE FROM episodic WHERE id IN ("
                "  SELECT id FROM episodic WHERE identity_hash = ?"
                "  ORDER BY id ASC LIMIT ?)",
                (self.identity_hash, excess),
            )

    def recent(self, limit: int = 10) -> List[Tuple]:
        """Most recent rows for this identity (newest first)."""
        return self._conn.execute(
            "SELECT timestamp, kind, intent_id, summary, payload_json"
            " FROM episodic WHERE identity_hash = ?"
            " ORDER BY id DESC LIMIT ?",
            (self.identity_hash, limit),
        ).fetchall()

    def count(self) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM episodic WHERE identity_hash = ?",
            (self.identity_hash,),
        ).fetchone()[0]

    def close(self) -> None:
        self._conn.close()
