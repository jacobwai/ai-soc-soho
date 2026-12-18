# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded store-and-forward spool (Contract 9, Tier 1).

Bounded summaries only, gap reporting on drop, authenticated acks via
injected verifier. Transport detail deferred; no network here.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Callable

from ai_soc.soho.ai_egress import validate_summary
from ai_soc.storage import _connect

MAX_ENTRIES = 1000
MAX_BYTES = 4 * 1024 * 1024
MAX_AGE_DAYS = 7


class OutboxError(RuntimeError):
    pass


class Outbox:
    def __init__(self, path: str | Path = ":memory:", *,
                 max_entries: int = MAX_ENTRIES, max_bytes: int = MAX_BYTES):
        if not isinstance(max_entries, int) or isinstance(max_entries, bool) \
                or not isinstance(max_bytes, int) or isinstance(max_bytes, bool) \
                or not (1 <= max_entries <= MAX_ENTRIES) \
                or not (1024 <= max_bytes <= MAX_BYTES):
            raise OutboxError("spool_bound_widening_refused")
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self.conn = _connect(path)
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS outbox(
          seq INTEGER PRIMARY KEY AUTOINCREMENT, message_id TEXT UNIQUE NOT NULL,
          enqueued_utc TEXT NOT NULL, payload_json TEXT NOT NULL,
          payload_bytes INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0) STRICT;
        CREATE TABLE IF NOT EXISTS outbox_meta(
          key TEXT PRIMARY KEY, value INTEGER NOT NULL) STRICT;
        INSERT OR IGNORE INTO outbox_meta VALUES ('dropped', 0), ('acked', 0);
        """)
        self.conn.commit()

    def _meta(self, key: str) -> int:
        return self.conn.execute(
            "SELECT value FROM outbox_meta WHERE key=?", (key,)).fetchone()[0]

    def _bump(self, key: str, n: int = 1) -> None:
        self.conn.execute("UPDATE outbox_meta SET value=value+? WHERE key=?", (n, key))

    def enqueue(self, summary: dict[str, Any], enqueued_utc: str) -> str:
        if not isinstance(enqueued_utc, str) or not enqueued_utc:
            raise OutboxError("bad_enqueued_utc")
        validate_summary(summary)
        payload = json.dumps(summary, sort_keys=True, separators=(",", ":"))
        message_id = hashlib.sha256(
            f"{enqueued_utc}\0{payload}".encode()).hexdigest()
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO outbox(message_id,enqueued_utc,payload_json,"
                "payload_bytes) VALUES (?,?,?,?)",
                (message_id, enqueued_utc, payload, len(payload.encode())))
            # Bounded: drop oldest, count gaps loudly (G6), never grow.
            while True:
                count, total = self.conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(payload_bytes),0) FROM outbox").fetchone()
                if count <= self.max_entries and total <= self.max_bytes:
                    break
                self.conn.execute(
                    "DELETE FROM outbox WHERE seq=(SELECT MIN(seq) FROM outbox)")
                self._bump("dropped")
        return message_id

    def pending(self, limit: int = 50) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise OutboxError("bad_limit")
        rows = self.conn.execute(
            "SELECT seq,message_id,payload_json FROM outbox ORDER BY seq LIMIT ?",
            (max(1, min(limit, 200)),)).fetchall()
        out = []
        for s, m, p in rows:
            try:
                summary = json.loads(p)
                validate_summary(summary)
            except Exception:
                raise OutboxError("corrupt_outbox_row") from None
            out.append({"seq": s, "message_id": m, "summary": summary})
        return out

    def ack(self, message_id: str, signature: bytes, *,
            verify: Callable[[bytes, bytes], bool]) -> bool:
        """Authenticated ack: injected Ed25519 verifier over canonical
        ack bytes (Contract 11 exception; no hand-rolled crypto)."""
        if not isinstance(message_id, str) or not message_id \
                or not isinstance(signature, (bytes, bytearray)) or not signature:
            raise OutboxError("bad_ack_fields")
        try:
            verified = verify(f"ai-soc/ack/v1\0{message_id}".encode(),
                              bytes(signature))
        except Exception:
            verified = False
        if verified is not True:
            raise OutboxError("ack_signature_invalid")
        with self.conn:
            cur = self.conn.execute(
                "DELETE FROM outbox WHERE message_id=?", (message_id,))
            if cur.rowcount:
                self._bump("acked")
        return cur.rowcount == 1

    def stats(self) -> dict[str, int]:
        count, total = self.conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(payload_bytes),0) FROM outbox").fetchone()
        return {"pending": count, "pending_bytes": total,
                "dropped_gap": self._meta("dropped"), "acked": self._meta("acked")}
