# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite storage + hash-chained audit (Contract 9).

WAL, synchronous=FULL, STRICT tables (SQLite >= 3.37 checked), audit
pruning only behind a retained checkpoint. Actuator store is a separate
file/object (G9); policy tier must not write it.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

MIN_SQLITE = (3, 37, 0)
GENESIS = "0" * 64


class StorageError(RuntimeError):
    pass


def _connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    version = tuple(int(x) for x in conn.execute("SELECT sqlite_version()").fetchone()[0].split(".")[:3])
    if version < MIN_SQLITE:
        conn.close()
        raise StorageError(f"sqlite_too_old:{version}")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


class Store:
    """Analytics/evidence DB: events, source_state, audit, checkpoints."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.conn = _connect(path)
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS events(
          event_id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
          source_epoch TEXT, source_record_id TEXT,
          observed_at_utc TEXT NOT NULL, envelope_json TEXT NOT NULL,
          digest TEXT NOT NULL,
          UNIQUE(source_id, source_epoch, source_record_id)) STRICT;
        CREATE TABLE IF NOT EXISTS source_state(
          source_id TEXT PRIMARY KEY, state TEXT NOT NULL,
          cursor TEXT, health_generation INTEGER NOT NULL DEFAULT 0,
          loss_code TEXT, last_probe_utc TEXT) STRICT;
        CREATE TABLE IF NOT EXISTS audit(
          seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL,
          actor TEXT NOT NULL, event_type TEXT NOT NULL,
          payload_json TEXT NOT NULL, prev_hash TEXT NOT NULL,
          entry_hash TEXT NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS audit_checkpoints(
          id INTEGER PRIMARY KEY AUTOINCREMENT, upto_seq INTEGER NOT NULL,
          head_hash TEXT NOT NULL, record_count INTEGER NOT NULL,
          ts_utc TEXT NOT NULL) STRICT;
        """)
        self.conn.commit()

    def add_event(self, env: Any) -> bool:
        """Insert envelope; duplicate dedupe key returns False (Contract 3)."""
        d = env.data
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?)",
                    (d["event_id"], d["source_id"], d.get("source_epoch"),
                     d.get("source_record_id"), d["observed_at_utc"],
                     json.dumps(d, sort_keys=True), env.digest))
        except sqlite3.IntegrityError:
            return False
        return True

    def audit(self, ts_utc: str, actor: str, event_type: str, payload: dict) -> str:
        row = self.conn.execute(
            "SELECT entry_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row[0] if row else GENESIS
        body = json.dumps({"ts": ts_utc, "actor": actor, "type": event_type,
                           "payload": payload, "prev": prev},
                          sort_keys=True, separators=(",", ":"))
        entry = hashlib.sha256(body.encode()).hexdigest()
        with self.conn:
            self.conn.execute("INSERT INTO audit(ts_utc,actor,event_type,"
                              "payload_json,prev_hash,entry_hash) VALUES (?,?,?,?,?,?)",
                              (ts_utc, actor, event_type,
                               json.dumps(payload, sort_keys=True), prev, entry))
        return entry

    def verify_audit(self) -> bool:
        prev_row = self.conn.execute(
            "SELECT head_hash FROM audit_checkpoints ORDER BY upto_seq DESC LIMIT 1").fetchone()
        prev = prev_row[0] if prev_row else GENESIS
        for ts, actor, etype, payload, p, entry in self.conn.execute(
                "SELECT ts_utc,actor,event_type,payload_json,prev_hash,entry_hash "
                "FROM audit ORDER BY seq"):
            if p != prev:
                return False
            body = json.dumps({"ts": ts, "actor": actor, "type": etype,
                               "payload": json.loads(payload), "prev": p},
                              sort_keys=True, separators=(",", ":"))
            if hashlib.sha256(body.encode()).hexdigest() != entry:
                return False
            prev = entry
        return True

    def checkpoint_and_prune(self, upto_seq: int, ts_utc: str) -> None:
        """Prune only behind a durably retained checkpoint (Contract 9)."""
        row = self.conn.execute(
            "SELECT entry_hash, COUNT(*) FROM audit WHERE seq<=? "
            "ORDER BY seq DESC LIMIT 1", (upto_seq,)).fetchone()
        count = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE seq<=?", (upto_seq,)).fetchone()[0]
        if not row or count == 0:
            raise StorageError("nothing_to_checkpoint")
        head = self.conn.execute(
            "SELECT entry_hash FROM audit WHERE seq=?", (upto_seq,)).fetchone()
        if head is None:
            raise StorageError("checkpoint_seq_absent")
        with self.conn:
            self.conn.execute(
                "INSERT INTO audit_checkpoints(upto_seq,head_hash,record_count,ts_utc)"
                " VALUES (?,?,?,?)", (upto_seq, head[0], count, ts_utc))
            self.conn.execute("DELETE FROM audit WHERE seq<=?", (upto_seq,))


class ActuatorStore:
    """Separate actuator-owned store stub (G9): blocks/budget/receipts.

    Only the actuator identity may write this file in deployment; the
    class exists so policy code has no handle to it.
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.conn = _connect(path)
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS blocks(
          block_id TEXT PRIMARY KEY, peer_ip TEXT NOT NULL,
          state TEXT NOT NULL, wall_deadline_utc TEXT, boot_id TEXT) STRICT;
        CREATE TABLE IF NOT EXISTS ban_budget(
          peer_key TEXT PRIMARY KEY, blocked_seconds INTEGER NOT NULL,
          window_start_utc TEXT NOT NULL, cooldown_until_utc TEXT) STRICT;
        CREATE TABLE IF NOT EXISTS ipc_receipts(
          request_id TEXT PRIMARY KEY, outcome TEXT NOT NULL,
          reason_code TEXT NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS consumed_approvals(
          approval_id TEXT PRIMARY KEY, consumed_utc TEXT NOT NULL) STRICT;
        """)
        self.conn.commit()
