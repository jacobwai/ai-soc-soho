# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic detection rules (Contract 4 closed eligibility list)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from .envelope import Envelope

# Exhaustive v1 block-eligible types: completed transport + credential
# verification reached, peer from unforgeable field (Contract 4).
BLOCK_ELIGIBLE_TYPES = frozenset({
    "ssh_auth_failed", "rdp_logon_failed", "vpn_auth_failed",
    "smb_logon_failed", "http_auth_failed", "database_auth_failed",
})
# Banned outright as block evidence (alert-only at most).
BANNED_TYPES = frozenset({
    "port_scan", "connection_denied", "syn_probe", "udp_probe",
    "icmp_probe", "dns_query", "outbound_connection",
    "persistence_created", "audit_log_cleared",
})


def is_block_eligible(env: Envelope) -> bool:
    d = env.data
    net = d.get("network") or {}
    return (
        d["event_type"] in BLOCK_ELIGIBLE_TYPES
        and d.get("peer_trust_class") == "unforgeable"
        and net.get("direction") == "inbound"
        and (net.get("protocol") or "").lower() == "tcp"
        and bool(net.get("peer_ip"))
    )


@dataclass(frozen=True)
class Rule:
    rule_id: str
    event_types: frozenset[str]
    threshold: int
    window_seconds: int

    def __post_init__(self) -> None:
        if self.threshold < 1 or self.window_seconds < 1:
            raise ValueError("rule bounds")


@dataclass(frozen=True)
class Candidate:
    rule_id: str
    peer_ip: str
    local_port: int | None
    evidence_event_ids: tuple[str, ...]


def evaluate(rule: Rule, events: list[Envelope], now: datetime,
             boot_id: str) -> list[Candidate]:
    """Threshold over deduped, eligible events grouped by peer.

    D3: the counting window is event time (observed_at_utc within
    ``window_seconds`` before ``now``).  The 120s apply-time freshness
    gate (Envelope.is_fresh) is deliberately NOT applied here, so a
    600s rule counts 600s; freshness is re-checked before any future
    enforcement.  ``boot_id`` is retained for API compatibility."""
    seen: set[tuple] = set()
    seen_ids: set[str] = set()
    by_peer: dict[tuple[str, int | None], list[Envelope]] = {}
    cutoff = now - timedelta(seconds=rule.window_seconds)
    for env in events:
        if env.event_type not in rule.event_types or not is_block_eligible(env):
            continue
        if env.dedupe_key in seen or env.event_id in seen_ids:
            continue
        from .envelope import _ts, FUTURE_TOLERANCE_SECONDS
        observed = _ts(env.data["observed_at_utc"], "observed_at_utc")
        if observed < cutoff or \
                (observed - now).total_seconds() > FUTURE_TOLERANCE_SECONDS:
            continue
        seen.add(env.dedupe_key)
        seen_ids.add(env.event_id)
        # Group by peer AND implicated service: failures against
        # different local ports must not combine into one candidate (G3).
        port = (env.data.get("network") or {}).get("local_port")
        by_peer.setdefault((env.peer_ip, port), []).append(env)  # type: ignore[arg-type]
    out = []
    for (peer, _port), evs in sorted(by_peer.items(),
                                     key=lambda kv: (kv[0][0], kv[0][1] or 0)):
        if len(evs) >= rule.threshold:
            net = evs[-1].data.get("network") or {}
            out.append(Candidate(rule.rule_id, peer, net.get("local_port"),
                                 tuple(e.event_id for e in evs)))
    return out
