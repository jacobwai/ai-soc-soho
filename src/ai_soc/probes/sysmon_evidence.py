# SPDX-License-Identifier: AGPL-3.0-only
"""V1 Windows Sysmon evidence validation + XML subset parser (pure).

cap.windows.sysmon_builtin stays OFF. Built-in Sysmon availability by
edition/build/UBR is UNVERIFIED by default (Home and Server included);
a complete checklist only means ready for human review on that exact
edition/build/UBR. No install, no execution, no blocking.
Command lines are never captured, so command-line coverage is
NOT_EVALUABLE from this parser.
"""
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any, Iterable

FLAG = "cap.windows.sysmon_builtin"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PARSER_VERSION = "1.1"
REQUIRED = (
    "edition", "build", "ubr", "architecture", "enablement_mechanism",
    "consent_record", "rollback_record", "licence_terms",
    "coexistence_standalone", "source_attribution",
    "standalone_conflict", "config_hash", "config_hash_algorithm",
    "config_hash_provenance", "expected_config_hash",
    "event_coverage_states", "default_config_claims",
    "channel_present", "channel_max_size_mb", "loss_signal",
    "loss_states_tested", "service_state_signal",
    "benign_fixture_seconds",
)
EVENT_TYPES = {1: "process_created", 3: "outbound_connection",
               11: "file_created", 12: "registry_change",
               13: "registry_change"}
COVERAGE_STATES = ("ALL", "FILTERED", "NONE", "UNKNOWN")
LOSS_STATES = ("BOOKMARK_GAP", "CHANNEL_CLEARED", "ACCESS_DENIED",
               "ACTIVE_QUIET", "CLOCK_REGRESSION", "UNKNOWN")
# Every edition starts UNVERIFIED; evidence for one edition/build/UBR
# never generalises to another row.
EDITION_MATRIX = {e: "UNVERIFIED" for e in (
    "Home", "Pro", "Pro for Workstations", "Enterprise", "Education",
    "Server Standard", "Server Datacenter", "Server Essentials")}
# Source attribution is an exact tuple, not a service-name guess.
ATTRIBUTION_FIELDS = ("provider", "channel", "service_name",
                      "binary_path", "signer", "install_source")
_FIELDS = {
    1: ("Image", "ParentImage", "User", "ProcessId", "ParentProcessId",
        "IntegrityLevel"),
    3: ("Image", "User", "ProcessId", "Protocol", "DestinationIp",
        "DestinationPort", "DestinationHostname", "Initiated"),
    11: ("Image", "User", "ProcessId", "TargetFilename"),
    12: ("Image", "User", "ProcessId", "EventType", "TargetObject"),
    13: ("Image", "User", "ProcessId", "EventType", "TargetObject", "Details"),
}
INERTNESS = {"pure_analysis": True, "installs": False, "executes": False,
             "blocking": False, "captures_command_line": False}
_HASH = re.compile(r"^[0-9a-f]{64}$")


def _local(tag): return tag.rsplit("}", 1)[-1]


def _quarantine(reason):
    return {"status": "quarantined", "quarantine_reason": reason,
            "parser_version": PARSER_VERSION,
            "command_line_captured": False,
            "command_line_state": "NOT_EVALUABLE", "block_eligible": 0}


def parse_sysmon_xml_result(xml_text: Any) -> dict[str, Any]:
    """Parse one event; quarantine is a state with a reason, not silence."""
    if not isinstance(xml_text, str):
        return _quarantine("not_text")
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        return _quarantine("doctype_or_entity")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return _quarantine("malformed_xml")
    system, data, seen = {}, {}, set()
    for el in root.iter():
        name = _local(el.tag)
        if name in ("EventID", "Channel", "Computer", "EventRecordID"):
            if name in seen:
                return _quarantine("duplicate_system_field")
            seen.add(name); system[name] = (el.text or "").strip()
        elif name == "Data":
            key = el.attrib.get("Name", "")
            if not key or key in data:
                return _quarantine("duplicate_or_unnamed_data_field")
            data[key] = el.text or ""
    if system.get("Channel") != CHANNEL:
        return _quarantine("wrong_channel")
    try:
        event_id = int(system.get("EventID", ""))
    except ValueError:
        return _quarantine("bad_event_id")
    if event_id not in EVENT_TYPES:
        return _quarantine("unknown_event_id")
    fields = {k: data[k] for k in _FIELDS[event_id] if k in data}
    return {"status": "parsed", "quarantine_reason": None,
            "parser_version": PARSER_VERSION,
            "event_id": event_id, "event_type": EVENT_TYPES[event_id],
            "channel": CHANNEL, "fields": fields,
            "command_line_captured": False,
            "command_line_state": "NOT_EVALUABLE",
            "block_eligible": 0, "peer_trust_class": "inferred",
            "state": "unsupported_until_v1_evidence"}


def parse_sysmon_xml(xml_text: Any) -> dict[str, Any] | None:
    r = parse_sysmon_xml_result(xml_text)
    return r if r["status"] == "parsed" else None


def analyze_sysmon_events(events: Iterable[Any]) -> dict[str, Any]:
    rows = [parse_sysmon_xml_result(e) for e in events]
    ok = [r for r in rows if r["status"] == "parsed"]
    coverage = {str(i): sum(1 for r in ok if r["event_id"] == i)
                for i in EVENT_TYPES}
    reasons: dict[str, int] = {}
    for r in rows:
        if r["quarantine_reason"]:
            reasons[r["quarantine_reason"]] = \
                reasons.get(r["quarantine_reason"], 0) + 1
    return {"parser_version": PARSER_VERSION,
            "parsed": len(ok), "quarantined": len(rows) - len(ok),
            "quarantine_reasons": reasons,
            "event_coverage": coverage,
            "missing_event_ids": [i for i, c in coverage.items() if not c],
            "command_line_captured": False,
            "command_line_state": "NOT_EVALUABLE", "block_eligible": 0}


def analyze_loss_observations(obs: Any) -> dict[str, Any]:
    """Classify loss; quiet-with-heartbeat is not blindness, gaps are."""
    obs = obs if isinstance(obs, dict) else {}
    states = []
    prev, cur = obs.get("bookmark_record_id"), obs.get("next_record_id")
    if isinstance(prev, int) and isinstance(cur, int) and cur > prev + 1:
        states.append("BOOKMARK_GAP")
    if obs.get("channel_cleared"):
        states.append("CHANNEL_CLEARED")
    if obs.get("access_denied"):
        states.append("ACCESS_DENIED")
    t_prev, t_cur = obs.get("previous_time"), obs.get("current_time")
    if isinstance(t_prev, (int, float)) and isinstance(t_cur, (int, float)) \
            and t_cur < t_prev:
        states.append("CLOCK_REGRESSION")
    if not states and obs.get("heartbeat_active") \
            and not obs.get("events_seen"):
        states.append("ACTIVE_QUIET")
    if not states:
        states.append("UNKNOWN")
    degraded = any(s != "ACTIVE_QUIET" for s in states)
    return {"loss_states": states, "degraded": degraded,
            "quiet_is_not_blindness": states == ["ACTIVE_QUIET"]}


def _attribution(ev):
    raw = ev.get("source_attribution")
    if isinstance(raw, dict):
        tup = tuple(str(raw.get(k, "")).strip() for k in ATTRIBUTION_FIELDS)
    elif isinstance(raw, (list, tuple)):
        tup = tuple(str(x).strip() for x in raw)
    else:
        tup = ()
    return tup if len(tup) == len(ATTRIBUTION_FIELDS) and all(tup) else None


def validate_sysmon_evidence(ev: Any) -> dict[str, Any]:
    """Checklist validator; complete != flag flip, exact build/UBR only."""
    ev = ev if isinstance(ev, dict) else {}
    missing = [k for k in REQUIRED
               if ev.get(k) in (None, "", [], {})]
    problems = []
    matrix = dict(EDITION_MATRIX)
    edition = ev.get("edition")
    if edition and edition not in matrix:
        problems.append("edition_not_in_matrix")
    # Default UNVERIFIED: only exact-build evidence may mark VERIFIED,
    # and only for the submitted edition row.
    if ev.get("edition_matrix_status") == "VERIFIED" and edition in matrix:
        matrix[edition] = "VERIFIED"
    elif edition:
        problems.append("edition_build_ubr_unverified")
    if ev.get("ubr") is not None and not (
            isinstance(ev["ubr"], int) and not isinstance(ev["ubr"], bool)
            and ev["ubr"] >= 0):
        problems.append("ubr_not_nonnegative_int")
    attribution = _attribution(ev)
    if ev.get("source_attribution") and attribution is None:
        problems.append("source_attribution_tuple_incomplete")
    if attribution and attribution[1] != CHANNEL:
        problems.append("source_attribution_channel_mismatch")
    if attribution and attribution[5] != "builtin":
        problems.append("source_not_builtin")
    conflict = ev.get("standalone_conflict")
    if conflict not in ("none", "resolved"):
        problems.append("standalone_conflict_unresolved")
    # Config hash: algorithm + provenance + expected value. Drift with
    # no change record is tamper-suspected, never silently accepted.
    if ev.get("config_hash_algorithm") not in (None, "sha256"):
        problems.append("config_hash_algorithm_not_sha256")
    for k in ("config_hash", "expected_config_hash"):
        if ev.get(k) and not _HASH.match(str(ev[k]).lower()):
            problems.append(f"{k}_not_sha256")
    drift = bool(ev.get("config_hash") and ev.get("expected_config_hash")
                 and str(ev["config_hash"]).lower()
                 != str(ev["expected_config_hash"]).lower())
    tamper = drift and not ev.get("config_change_record")
    if drift:
        problems.append("config_drift")
    if tamper:
        problems.append("config_tamper_suspected")
    if ev.get("config_hash") and not ev.get("config_hash_provenance"):
        problems.append("config_hash_provenance_missing")
    # Per-ID coverage state; default-config claims are claims, not proof.
    states_raw = ev.get("event_coverage_states")
    states = {}
    if isinstance(states_raw, dict):
        for i in EVENT_TYPES:
            s = states_raw.get(str(i), states_raw.get(i, "UNKNOWN"))
            states[str(i)] = s if s in COVERAGE_STATES else "UNKNOWN"
            if states[str(i)] in ("NONE", "UNKNOWN"):
                problems.append(f"event_{i}_coverage_{states[str(i)].lower()}")
            if states[str(i)] == "FILTERED" and not ev.get("filter_record"):
                problems.append(f"event_{i}_filtered_without_filter_record")
    elif states_raw:
        problems.append("event_coverage_states_not_map")
    claims = ev.get("default_config_claims")
    if isinstance(claims, dict):
        for i in EVENT_TYPES:
            c = claims.get(str(i), claims.get(i))
            if c and c not in COVERAGE_STATES:
                problems.append(f"event_{i}_default_claim_invalid")
            if c == "ALL" and states.get(str(i)) != "ALL":
                problems.append(f"event_{i}_default_all_claim_unproven")
    elif claims:
        problems.append("default_config_claims_not_map")
    tested = ev.get("loss_states_tested")
    if isinstance(tested, (list, tuple)):
        for s in LOSS_STATES[:-1]:
            if s not in tested:
                problems.append(f"loss_state_{s.lower()}_untested")
    elif tested:
        problems.append("loss_states_tested_not_list")
    secs = ev.get("benign_fixture_seconds")
    if secs is not None and not (isinstance(secs, (int, float))
                                 and not isinstance(secs, bool)
                                 and 0 < secs <= 60):
        problems.append("benign_fixture_over_60s_or_invalid")
    if ev.get("standalone_download_required"):
        problems.append("not_builtin_download_required")
    complete = not missing and not problems
    return {"flag": FLAG, "flag_enabled": False,
            "state": "unsupported", "parser_version": PARSER_VERSION,
            "complete_for_human_review": complete,
            "missing": missing, "problems": problems,
            "edition_matrix": matrix,
            "source_attribution": attribution,
            "standalone_conflict": conflict,
            "config_drift": drift, "config_tamper_suspected": tamper,
            "event_coverage_states": states,
            "command_line_state": "NOT_EVALUABLE",
            "scope": {"edition": edition, "build": ev.get("build"),
                      "ubr": ev.get("ubr")},
            "verdict": ("ready_for_human_review_exact_edition_build_ubr_only"
                        if complete else
                        "insufficient_evidence_flag_stays_off")}


def config_sha256(config_text: str) -> str:
    return hashlib.sha256(config_text.encode()).hexdigest()
