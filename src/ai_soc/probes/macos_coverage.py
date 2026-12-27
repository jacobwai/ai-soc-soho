# SPDX-License-Identifier: AGPL-3.0-only
"""V10/V3 macOS coverage + Endpoint Security readiness (pure).

V10 cap.macos.monitor_coverage: analyse operator-supplied samples and
inventories. Every signal stays ``partial`` or ``unsupported`` here:
Unified Log dynamic strings may be redacted/absent, eslogger is not an
app proof source, persistence is per-user, listener snapshots miss
short-lived sockets, and outbound process attribution is a named gap.
Nothing is block-eligible; macOS has no enforcement path in v1 (no pf).

V3 cap.macos.endpoint_security: validate an evidence checklist for a
signed, entitled Endpoint Security system-extension helper. A complete
checklist only means "ready for human review on the exact build"; it
never flips the flag and never enables blocking.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable

REDACTED = ("<private>", "<redacted>", "<mask.hash:*>")
_SSH = re.compile(r"Failed \S+ for (?:invalid user )?(\S+) from (\S+) port (\d+)")
PERSISTENCE_KINDS = ("launch_agent", "launch_daemon", "login_item",
                     "background_item")
ES_REQUIRED = (
    "entitlement_grant", "team_id", "bundle_id", "signing_identity",
    "notarisation_record", "system_extension", "tcc_fda_consent_flow",
    "helper_source_in_manifest", "macos_builds_tested",
    "event_types", "loss_counters", "revoke_degrades_visibly",
    "uninstall_rollback", "client_connected", "notify_only",
)
# Qwen4-Max must-fix: flag-off inertness. This module is pure analysis:
# it spawns no process, opens no socket and creates no ES client.
INERTNESS = {"pure_analysis": True, "spawns_processes": False,
             "creates_es_client": False, "network_io": False}
_FORBIDDEN_CLAIMS = ("full coverage", "complete coverage", "es active",
                     "endpoint security active", "macos blocked",
                     "traffic blocked on macos")


def lint_macos_claims(text):
    """Wording lint: macOS text must never claim full/ES-active/blocked."""
    low = text.lower() if isinstance(text, str) else ""
    return [c for c in _FORBIDDEN_CLAIMS if c in low]


def _tri(value):
    return value if value is True or value is False else None



def analyze_unified(records: Iterable[Any]) -> dict[str, Any]:
    rows = list(records)
    valid = malformed = auth = peer_present = peer_redacted = 0
    user_redacted = peer_absent = 0
    timestamps: list[str] = []
    auth_events: list[dict[str, Any]] = []
    suppressed = 0
    for rec in rows:
        if not isinstance(rec, dict) or not isinstance(
                rec.get("eventMessage"), str):
            malformed += 1
            continue
        valid += 1
        if isinstance(rec.get("timestamp"), str):
            timestamps.append(rec["timestamp"])
        m = _SSH.search(rec["eventMessage"])
        if m:
            auth += 1
            user, peer, _port = m.groups()
            # Attribution suppression: redacted stays nullable (None),
            # never reconstructed, and PID fields are never joined.
            peer_out = None if peer in REDACTED else peer
            user_out = None if user in REDACTED else user
            if peer_out is None or user_out is None:
                suppressed += 1
            if user in REDACTED:
                user_redacted += 1
            if peer in REDACTED:
                peer_redacted += 1
            elif peer:
                peer_present += 1  # message text: forgeable, never eligible
            else:
                peer_absent += 1
            auth_events.append({"peer_ip": peer_out, "user": user_out,
                                "pid": None, "pid_joined": False,
                                "trust": "forgeable"})
        elif "authentication failed" in rec["eventMessage"].lower() or \
                "login failed" in rec["eventMessage"].lower():
            auth += 1
            peer_absent += 1  # no peer field at all: absent stays absent
            suppressed += 1
            auth_events.append({"peer_ip": None, "user": None,
                                "pid": None, "pid_joined": False,
                                "trust": "forgeable"})
    return {
        "state": "partial", "records": len(rows), "valid": valid,
        "malformed": malformed, "auth_failures": auth,
        "peer_present_forgeable": peer_present,
        "peer_redacted": peer_redacted, "peer_absent": peer_absent,
        "user_redacted": user_redacted,
        "auth_events": auth_events,
        "attribution_suppressed": suppressed, "pid_join": False,
        "timestamps_seen": len(timestamps),
        # Loss signal: malformed/absent timestamps mean gaps cannot be
        # distinguished from quiet; never report missing as zero.
        "loss_signal_visible": bool(rows) and len(timestamps) == valid
        and malformed == 0,
        "block_eligible": 0,
    }


def analyze_eslogger(records: Iterable[Any]) -> dict[str, Any]:
    rows = list(records)
    return {
        "state": "unsupported", "records": len(rows),
        "reason": "eslogger_requires_root_fda_not_for_apps_output_unstable",
        "execution_coverage_claim": False, "block_eligible": 0,
    }


def analyze_persistence(items: Iterable[Any], *,
                        users_expected: Iterable[Any] = ()) -> dict[str, Any]:
    """Per-user (uid-scoped) persistence inventory, names/scopes only.

    Tri-state per item: presence / enabled / loaded /
    execution_observed are True, False or None (unknown) and never
    inferred from each other. A launchd ``Disabled`` true is honoured
    as enabled=False. Canary items are presence probes, never counted
    as execution. Items are isolated by uid; an item with no uid scope
    (system scope excepted) is malformed for per-user completeness.
    """
    seen_kinds: set[str] = set(); users_seen: set[str] = set()
    by_uid: dict[str, int] = {}; malformed = total = 0
    tri = {k: {"true": 0, "false": 0, "unknown": 0} for k in
           ("presence", "enabled", "loaded", "execution_observed")}
    disabled_honoured = canaries = execution = 0
    for item in items:
        if not isinstance(item, dict) or item.get("kind") not in \
                PERSISTENCE_KINDS or not isinstance(item.get("name"), str) \
                or not item["name"]:
            malformed += 1; continue
        scope = item.get("scope"); uid = item.get("uid")
        if isinstance(uid, int) and not isinstance(uid, bool) and uid >= 0:
            uid_key = str(uid)
        elif isinstance(scope, str) and scope.startswith("user:") and len(scope) > 5:
            uid_key = scope[5:]
        elif scope == "system":
            uid_key = "system"
        else:
            malformed += 1; continue  # no uid isolation: cannot attribute
        total += 1; seen_kinds.add(item["kind"]); by_uid[uid_key] = by_uid.get(uid_key, 0) + 1
        if uid_key != "system":
            users_seen.add(uid_key)
        presence = _tri(item.get("presence", True))
        enabled = _tri(item.get("enabled"))
        if item.get("disabled") is True or item.get("Disabled") is True:
            enabled = False; disabled_honoured += 1
        loaded = _tri(item.get("loaded"))
        is_canary = item.get("canary") is True
        if is_canary:
            canaries += 1
        exec_obs = None if is_canary else _tri(item.get("execution_observed"))
        if exec_obs is True:
            execution += 1
        for key, val in (("presence", presence), ("enabled", enabled),
                         ("loaded", loaded), ("execution_observed", exec_obs)):
            tri[key]["true" if val is True else "false" if val is False else "unknown"] += 1
    expected = {str(u) for u in users_expected
                if (isinstance(u, str) and u) or (isinstance(u, int) and not isinstance(u, bool))}
    missing_users = sorted(expected - users_seen)
    return {
        "state": "partial", "items": total, "malformed": malformed,
        "kinds_seen": sorted(seen_kinds),
        "kinds_missing": [k for k in PERSISTENCE_KINDS if k not in seen_kinds],
        "users_seen": sorted(users_seen), "users_missing": missing_users,
        "by_uid": by_uid, "uid_isolated": malformed == 0,
        "tri_state": tri, "disabled_honoured": disabled_honoured,
        "canaries_not_execution": canaries, "execution_observed": execution,
        "per_user_complete": bool(expected) and not missing_users,
        "block_eligible": 0,
    }


def analyze_listeners(items: Iterable[Any]) -> dict[str, Any]:
    rows = [i for i in items if isinstance(i, dict)]
    attributed = sum(1 for i in rows
                     if isinstance(i.get("process"), str) and i["process"])
    return {
        "state": "partial", "listeners": len(rows),
        "process_attributed": attributed,
        "process_unattributed": len(rows) - attributed,
        "reason": "snapshot_misses_short_lived_sockets_no_outbound_attribution",
        "block_eligible": 0,
    }


def validate_es_evidence(evidence: Any) -> dict[str, Any]:
    """V3 checklist validator. Complete != flag flip; human review only."""
    if not isinstance(evidence, dict):
        return {"state": "unsupported", "complete": False,
                "missing": list(ES_REQUIRED), "problems": ["not_an_object"],
                "flag": False}
    problems: list[str] = []
    if evidence.get("source") in ("eslogger", "external", "third_party") or \
            evidence.get("eslogger_only") is True or \
            evidence.get("external_tool") is True:
        problems.append("eslogger_or_external_never_qualifies")
    # Truth gate: entitlement + connected client + notify-only.
    # AUTH (authorisation) subscriptions are rejected outright in v1.
    if evidence.get("client_connected") is not True:
        problems.append("es_client_not_connected")
    if evidence.get("notify_only") is not True:
        problems.append("es_not_notify_only")
    types = evidence.get("event_types")
    if isinstance(types, (list, tuple)) and any(
            isinstance(t, str) and "auth" in t.lower() for t in types):
        problems.append("es_auth_events_rejected")
    missing = []
    for key in ES_REQUIRED:
        val = evidence.get(key)
        ok = (isinstance(val, str) and bool(val.strip())) or \
            (isinstance(val, (list, tuple)) and bool(val)
             and all(isinstance(v, str) and v for v in val)) or \
            val is True
        if not ok:
            missing.append(key)
    for key in ("revoke_degrades_visibly", "client_connected", "notify_only"):
        if evidence.get(key) is not True and key not in missing:
            missing.append(key)
    complete = not missing and not problems
    return {
        "state": "partial" if complete else "unsupported",
        "complete": complete, "missing": missing, "problems": problems,
        "verdict": "ready_for_human_review_exact_build" if complete
        else "insufficient_evidence_flag_stays_off",
        "flag": False, "enables_blocking": False,
        # Even a complete checklist is not app ES coverage while the
        # flag is off and no exact-build human review has flipped it.
        "app_es_coverage": False, "inertness": dict(INERTNESS),
    }


def resolve_es_truth(evidence: Any) -> dict[str, Any]:
    """Single truth gate for any ES coverage claim (always False here)."""
    out = validate_es_evidence(evidence)
    return {"app_es_coverage": False, "flag": False,
            "truth_gate_complete": out["complete"],
            "problems": out["problems"], "missing": out["missing"],
            "inertness": dict(INERTNESS)}


def build_evidence(*, unified_records=(), eslogger_records=(),
                   persistence_items=(), users_expected=(),
                   listener_items=(), es_evidence=None,
                   build_id: str = "unspecified") -> dict[str, Any]:
    signals = {
        "unified_log_auth": analyze_unified(unified_records),
        "eslogger_exec": analyze_eslogger(eslogger_records),
        "persistence": analyze_persistence(
            persistence_items, users_expected=users_expected),
        "listeners": analyze_listeners(listener_items),
        "outbound_attribution": {"state": "unsupported",
                                 "reason": "no_qualified_producer",
                                 "block_eligible": 0},
        "endpoint_security": validate_es_evidence(es_evidence),
    }
    digest = hashlib.sha256(json.dumps(
        {"b": build_id,
         "s": {k: v.get("state") for k, v in signals.items()}},
        sort_keys=True).encode()).hexdigest()
    return {
        "schema": "ai-soc.verify-evidence/v1", "build_id": build_id,
        "evidence_digest": digest,
        "flags": {"cap.macos.monitor_coverage": False,
                  "cap.macos.endpoint_security": False},
        "signals": signals, "block_eligible": 0,
        "inertness": dict(INERTNESS), "app_es_coverage": False,
        "verdict": "insufficient_evidence_flags_stay_off",
        "notes": [
            "macOS partial-monitor only; no pf/blocking path in v1.",
            "Redacted/absent peer or user stays absent, never defaulted.",
            "Flag flip needs exact-build fixtures, redaction matrix, "
            "revoke-degradation and (V3) signed entitled helper evidence.",
        ],
    }
