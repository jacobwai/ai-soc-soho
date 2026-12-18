# SPDX-License-Identifier: AGPL-3.0-only
"""V5/V6 Linux evidence analysis (pure, read-only).

V5 cap.linux.journal_unforgeable: classify journald records by whether
identity fields are trusted (underscore-prefixed, set by journald) vs
sender-controlled (MESSAGE, SYSLOG_IDENTIFIER). Peer IP exists only in
MESSAGE text today, so no record can be block-eligible; this probe
quantifies forgery indicators instead of claiming otherwise.

V6 cap.linux.auditd_coverage: classify audit records by P0 signal,
addr= provenance (producer-reported -> inferred), and lost-counter
visibility from `auditctl -s` text supplied by the operator.

Output is an evidence dict (JSON-serialisable). Flags stay off; a
"candidate" verdict means evidence is ready for human review on the
exact build, never an automatic flag flip.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable

TRUSTED_FIELDS = ("_COMM", "_PID", "_UID", "_GID", "_TRANSPORT",
                  "_BOOT_ID", "_MACHINE_ID", "_SYSTEMD_UNIT")
SENDER_FIELDS = ("MESSAGE", "SYSLOG_IDENTIFIER", "PRIORITY")
P0_AUDIT_TYPES = ("USER_LOGIN", "USER_AUTH", "EXECVE", "CONFIG_CHANGE",
                  "DAEMON_START", "DAEMON_END", "SYSCALL", "PATH")
_SSH_PEER = re.compile(r"from (\S+) port \d+")


def analyze_journal_record(rec: Any) -> dict[str, Any]:
    if not isinstance(rec, dict):
        return {"valid": False, "reason": "not_an_object"}
    trusted = [f for f in TRUSTED_FIELDS if rec.get(f) not in (None, "")]
    indicators: list[str] = []
    comm, ident = rec.get("_COMM"), rec.get("SYSLOG_IDENTIFIER")
    if ident and comm and ident != comm:
        indicators.append("syslog_identifier_mismatch_comm")
    if ident == "sshd" and comm not in (None, "sshd"):
        indicators.append("claims_sshd_but_comm_differs")
    if comm == "sshd" and str(rec.get("_UID", "")) not in ("", "0"):
        indicators.append("sshd_not_root_uid")
    if "_TRANSPORT" not in trusted:
        indicators.append("no_trusted_transport")
    msg = rec.get("MESSAGE")
    peer_in_message = bool(isinstance(msg, str) and _SSH_PEER.search(msg))
    return {
        "valid": True,
        "trusted_fields_present": trusted,
        "sender_fields_present": [f for f in SENDER_FIELDS if f in rec],
        "forgery_indicators": indicators,
        "peer_only_in_message": peer_in_message,
        # Peer provenance is MESSAGE text: never block-eligible (V5 fail
        # state until a trusted peer field is proven on the exact build).
        "block_eligible": False,
        "peer_trust_class": "forgeable" if peer_in_message else None,
    }


def analyze_journal(records: Iterable[Any]) -> dict[str, Any]:
    rows = [analyze_journal_record(r) for r in records]
    valid = [r for r in rows if r["valid"]]
    return {
        "records": len(rows), "valid": len(valid),
        "with_forgery_indicators": sum(bool(r["forgery_indicators"]) for r in valid),
        "peer_only_in_message": sum(r["peer_only_in_message"] for r in valid),
        "block_eligible": 0,
        "rows": rows,
    }


_HEAD = re.compile(r"^type=(\S+) msg=audit\(([0-9.]+):(\d+)\):\s*(.*)$")
_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def analyze_audit_lines(lines: Iterable[str]) -> dict[str, Any]:
    seen: dict[str, int] = {}
    addr_records = malformed = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        m = _HEAD.match(line)
        if not m:
            malformed += 1
            continue
        seen[m.group(1)] = seen.get(m.group(1), 0) + 1
        fields = {k: v.strip('"') for k, v in _KV.findall(m.group(4))}
        if fields.get("addr") not in (None, "", "?", "unknown"):
            addr_records += 1
    return {
        "types_seen": seen, "malformed": malformed,
        "p0_signals_present": [t for t in P0_AUDIT_TYPES if t in seen],
        "p0_signals_missing": [t for t in P0_AUDIT_TYPES if t not in seen],
        "addr_records": addr_records,
        "addr_trust_class": "inferred" if addr_records else None,
        "block_eligible": 0,
    }


def parse_auditctl_status(text: str) -> dict[str, Any]:
    """Parse operator-supplied `auditctl -s` output (never runs it)."""
    out: dict[str, Any] = {"lost": None, "enabled": None, "backlog": None}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in out:
            try:
                out[parts[0]] = int(parts[1])
            except ValueError:
                pass
    out["loss_signal_visible"] = out["lost"] is not None
    return out


def build_evidence(*, journal_records=(), audit_lines=(),
                   auditctl_status_text: str = "",
                   build_id: str = "unspecified") -> dict[str, Any]:
    journal = analyze_journal(journal_records)
    audit = analyze_audit_lines(audit_lines)
    status = parse_auditctl_status(auditctl_status_text)
    digest = hashlib.sha256(json.dumps(
        {"j": journal["records"], "a": audit["types_seen"], "b": build_id},
        sort_keys=True).encode()).hexdigest()
    return {
        "schema": "ai-soc.verify-evidence/v1",
        "build_id": build_id, "evidence_digest": digest,
        "flags": {"cap.linux.journal_unforgeable": False,
                  "cap.linux.auditd_coverage": False},
        "v5_journal": journal, "v6_audit": audit, "auditctl": status,
        "verdict": "insufficient_evidence_flags_stay_off",
        "notes": [
            "Peer IP provenance is MESSAGE text (forgeable) / audit addr= "
            "(inferred); no block eligibility is claimed.",
            "Flag flip requires clean-VM forgery + flood/loss evidence on "
            "the exact distro/systemd/audit build (VERIFY_TEST_PLAN V5/V6).",
        ],
    }
