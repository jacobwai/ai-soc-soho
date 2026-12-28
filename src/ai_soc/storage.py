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
    if not isinstance(path, (str, Path)) or not str(path):
        raise StorageError("bad_db_path")
    try:
        conn = sqlite3.connect(str(path), timeout=5.0)
        raw_version = conn.execute("SELECT sqlite_version()").fetchone()[0]
        version = tuple(int(x) for x in str(raw_version).split(".")[:3])
    except (sqlite3.Error, ValueError, TypeError) as e:
        raise StorageError(f"sqlite_connect_failed:{type(e).__name__}") from None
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
        self.migrate()

    # -- schema migration (Linux monitor MVP) -------------------------
    def migrate(self) -> int:
        """Idempotent migration to schema v2: incidents, incident
        evidence links, notification deliveries, quarantine counters,
        and query columns on events.  Safe on existing v1 databases."""
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(events)")}
        with self.conn:
            for col in ("event_type", "outcome"):
                if col not in cols:
                    self.conn.execute(
                        f"ALTER TABLE events ADD COLUMN {col} TEXT")
            self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS schema_migrations(
              version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL) STRICT;
            CREATE TABLE IF NOT EXISTS incidents(
              incident_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
              rule_id TEXT NOT NULL, title TEXT NOT NULL,
              severity TEXT NOT NULL, score INTEGER NOT NULL,
              lane TEXT NOT NULL, lane_reason TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'open',
              group_json TEXT NOT NULL, event_count INTEGER NOT NULL,
              first_seen_utc TEXT NOT NULL, last_seen_utc TEXT NOT NULL,
              created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL,
              block_eligible INTEGER NOT NULL DEFAULT 0,
              acknowledged_utc TEXT, closed_utc TEXT) STRICT;
            CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint
              ON incidents(fingerprint, status, last_seen_utc);
            CREATE TABLE IF NOT EXISTS incident_events(
              incident_id TEXT NOT NULL, event_id TEXT NOT NULL,
              PRIMARY KEY(incident_id, event_id)) STRICT;
            CREATE TABLE IF NOT EXISTS deliveries(
              delivery_id TEXT PRIMARY KEY, incident_id TEXT,
              channel TEXT NOT NULL, destination TEXT NOT NULL,
              status TEXT NOT NULL, detail TEXT NOT NULL,
              created_utc TEXT NOT NULL) STRICT;
            CREATE TABLE IF NOT EXISTS quarantine(
              quarantine_id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
              reason TEXT NOT NULL, line_sha256 TEXT NOT NULL,
              line_bytes INTEGER NOT NULL, seen_utc TEXT NOT NULL) STRICT;
            """)
            # Backfill query columns for pre-v2 rows.
            for event_id, payload in self.conn.execute(
                    "SELECT event_id, envelope_json FROM events "
                    "WHERE event_type IS NULL").fetchall():
                try:
                    data = json.loads(payload)
                except (TypeError, ValueError):
                    continue
                self.conn.execute(
                    "UPDATE events SET event_type=?, outcome=? WHERE event_id=?",
                    (data.get("event_type"), data.get("outcome"), event_id))
            self.conn.execute(
                "INSERT OR IGNORE INTO schema_migrations VALUES (2, ?)",
                ("1970-01-01T00:00:00Z",))
        row = self.conn.execute(
            "SELECT MAX(version) FROM schema_migrations").fetchone()
        return int(row[0] or 0)

    def schema_version(self) -> int:
        try:
            row = self.conn.execute(
                "SELECT MAX(version) FROM schema_migrations").fetchone()
        except sqlite3.Error:
            return 1
        return int(row[0] or 1)

    # -- cursors / source health --------------------------------------
    def get_cursor(self, source_id: str) -> str | None:
        row = self.conn.execute(
            "SELECT cursor FROM source_state WHERE source_id=?",
            (source_id,)).fetchone()
        return row[0] if row else None

    def set_source_state(self, source_id: str, *, state: str,
                         cursor: str | None = None,
                         loss_code: str | None = None,
                         last_probe_utc: str | None = None) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO source_state(source_id,state,cursor,"
                "health_generation,loss_code,last_probe_utc) "
                "VALUES (?,?,?,1,?,?) ON CONFLICT(source_id) DO UPDATE SET "
                "state=excluded.state, "
                "cursor=COALESCE(excluded.cursor, source_state.cursor), "
                "health_generation=source_state.health_generation+1, "
                "loss_code=excluded.loss_code, "
                "last_probe_utc=COALESCE(excluded.last_probe_utc, "
                "source_state.last_probe_utc)",
                (source_id, state, cursor, loss_code, last_probe_utc))

    def add_quarantine(self, source_id: str, reason: str, line: str,
                       seen_utc: str) -> None:
        digest = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO quarantine VALUES (?,?,?,?,?,?)",
                (digest[:32], source_id, reason, digest,
                 len(line.encode("utf-8", "replace")), seen_utc))

    def record_delivery(self, delivery_id: str, incident_id: str | None,
                        channel: str, destination: str, status: str,
                        detail: str, created_utc: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO deliveries VALUES (?,?,?,?,?,?,?)",
                (delivery_id, incident_id, channel, destination, status,
                 detail[:500], created_utc))

    def add_event(self, env: Any) -> bool:
        """Insert envelope; duplicate dedupe key returns False (Contract 3).
        Untrusted/malformed envelopes raise StorageError, never crash
        with KeyError/TypeError from deep in sqlite/json."""
        from ai_soc.envelope import Envelope, EnvelopeError, validate
        if not isinstance(env, Envelope):
            raise StorageError("not_an_envelope")
        try:
            checked = validate(env.data)
            payload = json.dumps(checked.data, sort_keys=True)
            digest = checked.digest
        except (EnvelopeError, TypeError, ValueError) as e:
            raise StorageError(f"bad_envelope:{e}") from None
        d = checked.data
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO events(event_id,source_id,source_epoch,"
                    "source_record_id,observed_at_utc,envelope_json,digest,"
                    "event_type,outcome) VALUES (?,?,?,?,?,?,?,?,?)",
                    (d["event_id"], d["source_id"], d.get("source_epoch"),
                     d.get("source_record_id"), d["observed_at_utc"],
                     payload, digest, d["event_type"], d["outcome"]))
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error as e:
            raise StorageError(f"sqlite_insert_failed:{type(e).__name__}") from None
        return True

    def audit(self, ts_utc: str, actor: str, event_type: str, payload: dict) -> str:
        for v in (ts_utc, actor, event_type):
            if not isinstance(v, str) or not v:
                raise StorageError("bad_audit_field")
        if not isinstance(payload, dict):
            raise StorageError("audit_payload_not_object")
        try:
            payload_json = json.dumps(payload, sort_keys=True,
                                      separators=(",", ":"), allow_nan=False)
            # Round-trip so non-string keys etc. cannot fork verify.
            payload = json.loads(payload_json)
        except (TypeError, ValueError) as e:
            raise StorageError(f"audit_payload_not_json:{type(e).__name__}") from None
        try:
            # BEGIN IMMEDIATE: read-prev + insert is one write txn, so
            # concurrent writers cannot fork the hash chain.
            self.conn.execute("BEGIN IMMEDIATE")
            row = self.conn.execute(
                "SELECT entry_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            body = json.dumps({"ts": ts_utc, "actor": actor, "type": event_type,
                               "payload": payload, "prev": prev},
                              sort_keys=True, separators=(",", ":"))
            entry = hashlib.sha256(body.encode()).hexdigest()
            self.conn.execute("INSERT INTO audit(ts_utc,actor,event_type,"
                              "payload_json,prev_hash,entry_hash) VALUES (?,?,?,?,?,?)",
                              (ts_utc, actor, event_type,
                               payload_json, prev, entry))
            self.conn.commit()
        except sqlite3.Error as e:
            self.conn.rollback()
            raise StorageError(f"sqlite_audit_failed:{type(e).__name__}") from None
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
            try:
                parsed = json.loads(payload)
            except (TypeError, ValueError):
                return False  # corrupt row: chain invalid, not a crash
            if not isinstance(parsed, dict):
                return False
            body = json.dumps({"ts": ts, "actor": actor, "type": etype,
                               "payload": parsed, "prev": p},
                              sort_keys=True, separators=(",", ":"))
            if hashlib.sha256(body.encode()).hexdigest() != entry:
                return False
            prev = entry
        return True

    def checkpoint_and_prune(self, upto_seq: int, ts_utc: str) -> None:
        """Prune only behind a durably retained checkpoint (Contract 9)."""
        if not isinstance(upto_seq, int) or isinstance(upto_seq, bool) \
                or upto_seq < 1 or not isinstance(ts_utc, str) or not ts_utc:
            raise StorageError("bad_checkpoint_args")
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
