# SPDX-License-Identifier: AGPL-3.0-only
"""Listening-socket snapshot parsers + diff (pure).

Socket snapshots do not see probes to closed ports: port-scan remains
unsupported (B1); new-listener events are alert-only.
"""
from __future__ import annotations

import re
from typing import Iterable

from ai_soc.envelope import Envelope
from .common import CollectorContext, make_envelope

_SS = re.compile(r"^(tcp|udp)\s+\S+\s+\d+\s+\d+\s+(\S+):(\d+)\s+\S+(?:\s+users:\(\(\"([^\"]+)\")?")
_LSOF = re.compile(r"^(\S+)\s+\d+\s+\S+\s+\S+\s+IPv[46]\s+\S+\s+\S+\s+(TCP|UDP)\s+(\S+):(\d+)\s+\(LISTEN\)")


def parse_ss(lines: Iterable[str]) -> set[tuple[str, str, int, str]]:
    out = set()
    for line in lines:
        m = _SS.match(line.strip())
        if m:
            proto, addr, port, proc = m.groups()
            out.add((proto, addr, int(port), proc or ""))
    return out


def parse_lsof(lines: Iterable[str]) -> set[tuple[str, str, int, str]]:
    out = set()
    for line in lines:
        m = _LSOF.match(line.strip())
        if m:
            proc, proto, addr, port = m.groups()
            out.add((proto.lower(), addr, int(port), proc))
    return out


def diff_listeners(ctx: CollectorContext, platform: str,
                   before: set, after: set,
                   observed_at_utc: str) -> list[Envelope]:
    out = []
    for proto, addr, port, proc in sorted(after - before):
        env = make_envelope(
            ctx, platform=platform, source_id=f"{platform}.listeners",
            source_record_id=f"{proto}:{addr}:{port}:{proc}",
            observed_at_utc=observed_at_utc,
            event_type="new_listener", outcome="unknown", severity="high",
            process={"name": proc} if proc else None,
            network={"peer_ip": None, "peer_port": None,
                     "local_port": port, "protocol": proto,
                     "direction": "inbound", "action": "allowed"},
            peer_trust_class="inferred",
            tags=("listener", "monitor_only"))
        if env is not None:
            out.append(env)
    return out
