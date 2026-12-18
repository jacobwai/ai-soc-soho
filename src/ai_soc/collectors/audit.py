# SPDX-License-Identifier: AGPL-3.0-only
"""Linux auditd text parser (pure), explicit record types only.

Coverage claim gated by cap.linux.auditd_coverage (default off).
addr= in USER_LOGIN is producer-reported; trust stays "inferred"
until V6 proves the field on the exact distro.
"""
from __future__ import annotations

import re
from typing import Iterable

from ai_soc.envelope import Envelope
from .common import CollectorContext, iso_utc, make_envelope

_HEAD = re.compile(r"^type=(\S+) msg=audit\(([0-9.]+):(\d+)\):\s*(.*)$")
_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')
_TYPES = {
    "USER_LOGIN": ("login_failed", "linux.audit.login"),
    "USER_AUTH": ("auth_attempt", "linux.audit.auth"),
    "EXECVE": ("process_exec", "linux.audit.exec"),
    "CONFIG_CHANGE": ("audit_config_change", "linux.audit.config"),
    "DAEMON_START": ("audit_daemon_start", "linux.audit.daemon"),
    "DAEMON_END": ("audit_daemon_stop", "linux.audit.daemon"),
}


def _fields(rest: str) -> dict[str, str]:
    return {k: v.strip('"') for k, v in _KV.findall(rest)}


def parse_audit_line(ctx: CollectorContext, line: str) -> Envelope | None:
    m = _HEAD.match(line.strip())
    if not m or m.group(1) not in _TYPES:
        return None
    rtype, ts, serial, rest = m.groups()
    f = _fields(rest)
    etype, source_id = _TYPES[rtype]
    outcome = {"failed": "failure", "success": "success"}.get(
        f.get("res", ""), "unknown")
    if rtype == "USER_LOGIN" and outcome == "success":
        etype = "login_succeeded"
    network = None
    trust = None
    addr = f.get("addr")
    if addr and addr not in ("?", "unknown"):
        network = {"peer_ip": addr, "peer_port": None, "local_port": None,
                   "protocol": "tcp", "direction": "inbound",
                   "action": "denied" if outcome == "failure" else "allowed"}
        trust = "inferred"
    try:
        observed = iso_utc(float(ts))
    except (ValueError, OverflowError, OSError):
        return None
    return make_envelope(
        ctx, platform="linux", source_id=source_id,
        source_record_id=f"audit:{serial}",
        observed_at_utc=observed, event_type=etype,
        outcome=outcome, actor_user=f.get("auid"),
        target_user=f.get("acct"), network=network,
        peer_trust_class=trust, tags=("audit", "monitor_only"))


def parse_audit_lines(ctx: CollectorContext, lines: Iterable[str]) -> list[Envelope]:
    return [e for e in (parse_audit_line(ctx, ln) for ln in lines) if e]
