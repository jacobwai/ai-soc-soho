# SPDX-License-Identifier: AGPL-3.0-only
"""macOS Unified Log / eslogger parsers (pure), partial-monitor only.

G7/B4: no macOS enforcement in v1; eslogger is not a proof source and
execution coverage is unsupported until cap.macos.endpoint_security.
Unified Log may redact peer IP/user: absent stays absent (partial),
never defaulted. All events monitor_only, trust forgeable/inferred.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from ai_soc.envelope import Envelope
from .common import CollectorContext, make_envelope

_SSH_FAIL = re.compile(r"Failed \S+ for (?:invalid user )?(\S+) from (\S+) port (\d+)")


def parse_unified_record(ctx: CollectorContext, rec: dict[str, Any]) -> Envelope | None:
    msg = rec.get("eventMessage")
    if not isinstance(msg, str):
        return None
    ts = rec.get("timestamp") or ctx.ingested_at_utc
    # log show ndjson timestamps carry offset; normalise Z form only.
    observed = ts.replace("+00:00", "Z") if isinstance(ts, str) else ctx.ingested_at_utc
    m = _SSH_FAIL.search(msg)
    if m:
        user, peer, port = m.groups()
        redacted = peer in ("<private>", "<redacted>")
        return make_envelope(
            ctx, platform="macos", source_id="macos.unified.sshd",
            source_record_id=str(rec.get("traceID") or "") or None,
            observed_at_utc=observed, event_type="ssh_auth_failed",
            outcome="failure",
            target_user=None if user in ("<private>",) else user,
            network=None if redacted else {
                "peer_ip": peer, "peer_port": int(port), "local_port": 22,
                "protocol": "tcp", "direction": "inbound", "action": "denied"},
            peer_trust_class=None if redacted else "forgeable",
            tags=("authentication", "partial_monitor", "monitor_only"))
    if "authentication failed" in msg.lower() or "login failed" in msg.lower():
        return make_envelope(
            ctx, platform="macos", source_id="macos.unified.auth",
            source_record_id=str(rec.get("traceID") or "") or None,
            observed_at_utc=observed, event_type="login_failed",
            outcome="failure", tags=("authentication", "partial_monitor",
                                     "monitor_only"))
    return None


def parse_eslogger_record(ctx: CollectorContext, rec: dict[str, Any]) -> Envelope | None:
    """eslogger exec events: parsed for visibility, tagged unsupported
    coverage; must not be claimed as execution coverage (B4)."""
    if rec.get("event_type") not in (9, "exec") and "exec" not in rec:
        return None
    proc = rec.get("process") if isinstance(rec.get("process"), dict) else {}
    exe_obj = proc.get("executable") if isinstance(proc.get("executable"), dict) else {}
    exe = exe_obj.get("path") if isinstance(exe_obj.get("path"), str) else None
    return make_envelope(
        ctx, platform="macos", source_id="macos.eslogger.exec",
        source_record_id=str(rec.get("seq_num") or "") or None,
        observed_at_utc=ctx.ingested_at_utc, event_type="process_exec",
        outcome="unknown",
        process={"name": exe} if exe else None,
        tags=("partial_monitor", "monitor_only", "coverage_unsupported"))


def parse_macos_lines(ctx: CollectorContext, lines: Iterable[str],
                      *, kind: str = "unified") -> list[Envelope]:
    fn = parse_unified_record if kind == "unified" else parse_eslogger_record
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(rec, dict):
            env = fn(ctx, rec)
            if env is not None:
                out.append(env)
    return out
