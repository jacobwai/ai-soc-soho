# SPDX-License-Identifier: AGPL-3.0-only
"""Incident persistence: detections become deduplicated incidents.

An open incident with the same fingerprint (rule + group) whose last
evidence is inside the rule cooldown is updated in place -- evidence
links merged, count recomputed from links, last-seen advanced -- so a
continuing burst stays one incident.  Alert-lane incidents always have
``block_eligible`` false in effect: nothing here can authorise a block.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ai_soc.detect.engine import Detection
from ai_soc.envelope import _ts
from ai_soc.storage import Store


@dataclass(frozen=True)
class Incident:
    incident_id: str
    fingerprint: str
    rule_id: str
    title: str
    severity: str
    score: int
    lane: str
    lane_reason: str
    status: str
    group: dict
    event_count: int
    first_seen_utc: str
    last_seen_utc: str
    block_eligible: bool
    created: bool = False   # True only when this call created the row


def _row_to_incident(row, created: bool = False) -> Incident:
    return Incident(
        incident_id=row[0], fingerprint=row[1], rule_id=row[2], title=row[3],
        severity=row[4], score=row[5], lane=row[6], lane_reason=row[7],
        status=row[8], group=json.loads(row[9]), event_count=row[10],
        first_seen_utc=row[11], last_seen_utc=row[12],
        block_eligible=bool(row[13]), created=created)


_COLS = ("incident_id,fingerprint,rule_id,title,severity,score,lane,"
         "lane_reason,status,group_json,event_count,first_seen_utc,"
         "last_seen_utc,block_eligible")


def upsert_incident(store: Store, det: Detection, *, now_utc: str) -> Incident:
    conn = store.conn
    row = conn.execute(
        f"SELECT {_COLS} FROM incidents WHERE fingerprint=? AND status='open' "
        "ORDER BY last_seen_utc DESC LIMIT 1", (det.fingerprint,)).fetchone()
    reuse = False
    if row is not None:
        last = _ts(row[12], "last_seen_utc")
        first_new = _ts(det.first_seen_utc, "first_seen_utc")
        reuse = first_new <= last + timedelta(seconds=det.cooldown_seconds)
    with conn:
        if reuse:
            incident_id = row[0]
            first_seen = min(row[11], det.first_seen_utc)
            last_seen = max(row[12], det.last_seen_utc)
            conn.execute(
                "UPDATE incidents SET severity=?, score=MAX(score,?), lane=?, "
                "lane_reason=?, first_seen_utc=?, last_seen_utc=?, "
                "updated_utc=?, block_eligible=? WHERE incident_id=?",
                (det.severity, det.score, det.lane, det.lane_reason,
                 first_seen, last_seen, now_utc,
                 1 if det.block_eligible else 0, incident_id))
            created = False
        else:
            seed = f"{det.fingerprint}|{det.first_seen_utc}|{det.evidence_event_ids[0]}"
            incident_id = "inc-" + hashlib.sha256(seed.encode()).hexdigest()[:20]
            conn.execute(
                "INSERT OR IGNORE INTO incidents(incident_id,fingerprint,"
                "rule_id,title,severity,score,lane,lane_reason,status,"
                "group_json,event_count,first_seen_utc,last_seen_utc,"
                "created_utc,updated_utc,block_eligible) "
                "VALUES (?,?,?,?,?,?,?,?,'open',?,?,?,?,?,?,?)",
                (incident_id, det.fingerprint, det.rule_id, det.title,
                 det.severity, det.score, det.lane, det.lane_reason,
                 json.dumps(det.group_dict, sort_keys=True), 0,
                 det.first_seen_utc, det.last_seen_utc, now_utc, now_utc,
                 1 if det.block_eligible else 0))
            created = conn.execute(
                "SELECT created_utc FROM incidents WHERE incident_id=?",
                (incident_id,)).fetchone()[0] == now_utc
        for event_id in det.evidence_event_ids:
            conn.execute("INSERT OR IGNORE INTO incident_events VALUES (?,?)",
                         (incident_id, event_id))
        count = conn.execute(
            "SELECT COUNT(*) FROM incident_events WHERE incident_id=?",
            (incident_id,)).fetchone()[0]
        conn.execute("UPDATE incidents SET event_count=? WHERE incident_id=?",
                     (count, incident_id))
    row = conn.execute(f"SELECT {_COLS} FROM incidents WHERE incident_id=?",
                       (incident_id,)).fetchone()
    return _row_to_incident(row, created=created)


def set_incident_status(store: Store, incident_id: str, status: str,
                        *, now_utc: str | None = None) -> bool:
    if status not in ("open", "acknowledged", "closed"):
        raise ValueError(f"bad_incident_status:{status}")
    now_utc = now_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    col = {"acknowledged": "acknowledged_utc", "closed": "closed_utc"}.get(status)
    with store.conn:
        if col:
            cur = store.conn.execute(
                f"UPDATE incidents SET status=?, {col}=?, updated_utc=? "
                "WHERE incident_id=?", (status, now_utc, now_utc, incident_id))
        else:
            cur = store.conn.execute(
                "UPDATE incidents SET status=?, updated_utc=? WHERE incident_id=?",
                (status, now_utc, incident_id))
    return cur.rowcount > 0
