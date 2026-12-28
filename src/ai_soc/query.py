# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only queries behind status/incidents/events/digest/verify."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ai_soc.envelope import Envelope, validate
from ai_soc.incidents import _COLS, _row_to_incident
from ai_soc.storage import Store


def _limit(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("bad_limit")
    return min(value, 1000)


def list_incidents(store: Store, *, status: str | None = None,
                   limit: int = 50) -> list[dict]:
    sql = f"SELECT {_COLS} FROM incidents"
    args: list = []
    if status:
        sql += " WHERE status=?"
        args.append(status)
    sql += " ORDER BY last_seen_utc DESC, incident_id LIMIT ?"
    args.append(_limit(limit))
    out = []
    for row in store.conn.execute(sql, args):
        inc = _row_to_incident(row)
        out.append({
            "incident_id": inc.incident_id, "rule_id": inc.rule_id,
            "title": inc.title, "severity": inc.severity, "score": inc.score,
            "lane": inc.lane, "lane_reason": inc.lane_reason,
            "status": inc.status, "group": inc.group,
            "event_count": inc.event_count,
            "first_seen_utc": inc.first_seen_utc,
            "last_seen_utc": inc.last_seen_utc,
            "block_eligible": inc.block_eligible,
        })
    return out


def list_events(store: Store, *, event_type: str | None = None,
                since_utc: str | None = None, limit: int = 50) -> list[dict]:
    sql = ("SELECT event_id,event_type,outcome,observed_at_utc,source_id,"
           "envelope_json FROM events WHERE 1=1")
    args: list = []
    if event_type:
        sql += " AND event_type=?"
        args.append(event_type)
    if since_utc:
        sql += " AND observed_at_utc>=?"
        args.append(since_utc)
    sql += " ORDER BY observed_at_utc DESC, event_id LIMIT ?"
    args.append(_limit(limit))
    out = []
    for event_id, etype, outcome, observed, source, payload in \
            store.conn.execute(sql, args):
        data = json.loads(payload)
        net = data.get("network") or {}
        out.append({
            "event_id": event_id, "event_type": etype, "outcome": outcome,
            "observed_at_utc": observed, "source_id": source,
            "peer_ip": net.get("peer_ip"), "local_port": net.get("local_port"),
            "target_user": data.get("target_user"),
            "peer_trust_class": data.get("peer_trust_class"),
        })
    return out


def events_since(store: Store, since_utc: str) -> list[Envelope]:
    rows = store.conn.execute(
        "SELECT envelope_json FROM events WHERE observed_at_utc>=? "
        "ORDER BY observed_at_utc, event_id", (since_utc,))
    return [validate(json.loads(r[0])) for r in rows]


def status_summary(store: Store) -> dict:
    conn = store.conn
    def count(sql: str, args: tuple = ()) -> int:
        return int(conn.execute(sql, args).fetchone()[0])
    sources = [
        {"source_id": r[0], "state": r[1], "cursor": r[2],
         "loss_code": r[3], "last_probe_utc": r[4]}
        for r in conn.execute(
            "SELECT source_id,state,cursor,loss_code,last_probe_utc "
            "FROM source_state ORDER BY source_id")]
    return {
        "schema_version": store.schema_version(),
        "events": count("SELECT COUNT(*) FROM events"),
        "incidents_open": count(
            "SELECT COUNT(*) FROM incidents WHERE status='open'"),
        "incidents_total": count("SELECT COUNT(*) FROM incidents"),
        "deliveries": count("SELECT COUNT(*) FROM deliveries"),
        "quarantined": count("SELECT COUNT(*) FROM quarantine"),
        "audit_entries": count("SELECT COUNT(*) FROM audit"),
        "audit_chain_valid": store.verify_audit(),
        "sources": sources,
        "enforce": "NO-GO",
        "mode": "monitor_only",
    }


def digest(store: Store, *, hours: int = 24,
           now: datetime | None = None) -> dict:
    if not isinstance(hours, int) or isinstance(hours, bool) \
            or not 1 <= hours <= 24 * 365:
        raise ValueError("bad_hours")
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = store.conn
    by_type = dict(conn.execute(
        "SELECT event_type, COUNT(*) FROM events WHERE observed_at_utc>=? "
        "GROUP BY event_type ORDER BY event_type", (since,)))
    by_outcome = dict(conn.execute(
        "SELECT outcome, COUNT(*) FROM events WHERE observed_at_utc>=? "
        "GROUP BY outcome ORDER BY outcome", (since,)))
    incidents = [i for i in list_incidents(store, limit=1000)
                 if i["last_seen_utc"] >= since]
    return {"since_utc": since, "hours": hours,
            "event_count": sum(by_type.values()),
            "event_type_counts": by_type, "outcome_counts": by_outcome,
            "incidents": incidents, "incident_count": len(incidents),
            "enforce": "NO-GO"}
