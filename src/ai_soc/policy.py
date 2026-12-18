# SPDX-License-Identifier: AGPL-3.0-only
"""Policy precedence + protected set (Contracts 0, 5). Recommend-only:
this module performs zero firewall writes in every mode (dry-run G2;
enforcement belongs to the actuator, Contract 6/7, not Module 1).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .config import Config
from .rules import Candidate


@dataclass(frozen=True)
class Decision:
    action: str  # "recommend_block" | "refuse"
    reason_code: str
    candidate: Candidate


def _normalise(ip_text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(ip_text, str):
        return None
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped  # normalise before checks (Contract 5)
    return ip


def _in(ip, networks) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)


def decide(cfg: Config, cand: Candidate, *,
           admin_lockout_ips: frozenset[str] = frozenset(),
           own_ips: frozenset[str] = frozenset(),
           source_healthy: bool = True,
           required_capabilities: tuple[str, ...] = ()) -> Decision:
    """Precedence: invariants > protected/allowlist/admin-lockout >
    health > policy. Reason codes per Contract 5.

    VERIFY wiring: an enforce/auto-block config only yields a
    "candidate" when every required capability flag is on; with no
    flag named or any flag off it degrades to recommend-only
    "backend_unqualified" (all flags are off today => enforce NO-GO)."""
    if not isinstance(source_healthy, bool):
        return Decision("refuse", "bad_source_health", cand)
    if not isinstance(cand.peer_ip, str) or not isinstance(cand.rule_id, str) \
            or not cand.rule_id or not isinstance(cand.evidence_event_ids, tuple) \
            or not cand.evidence_event_ids \
            or len(set(cand.evidence_event_ids)) != len(cand.evidence_event_ids) \
            or any(not isinstance(x, str) or not x for x in cand.evidence_event_ids) \
            or (cand.local_port is not None and (not isinstance(cand.local_port, int)
                or isinstance(cand.local_port, bool)
                or not 1 <= cand.local_port <= 65535)):
        return Decision("refuse", "bad_candidate", cand)
    for group in (admin_lockout_ips, own_ips):
        if isinstance(group, (str, bytes)) or not all(
                isinstance(x, str) for x in group):
            return Decision("refuse", "bad_admin_lockout_set", cand)
    ip = _normalise(cand.peer_ip)
    if ip is None:
        return Decision("refuse", "bad_peer_ip", cand)
    if _in(ip, cfg.protected_networks):
        return Decision("refuse", "protected_range", cand)
    # IPv6: candidate /64 overlapping protected/allowlist/admin => refuse.
    if isinstance(ip, ipaddress.IPv6Address):
        net64 = ipaddress.ip_network(f"{ip}/64", strict=False)
        for n in cfg.protected_networks + cfg.allowlist:
            if n.version == 6 and net64.overlaps(n):
                return Decision("refuse", "protected_range", cand)
        # /64 overlapping an admin-lockout/own source also refuses (C5).
        for other in admin_lockout_ips | own_ips:
            o = _normalise(other)
            if isinstance(o, ipaddress.IPv6Address) and o in net64:
                return Decision("refuse", "admin_lockout_protected", cand)
    if _in(ip, cfg.allowlist):
        return Decision("refuse", "allowlisted", cand)
    lockout = {_normalise(x) for x in admin_lockout_ips | own_ips}
    if ip in lockout:
        return Decision("refuse", "admin_lockout_protected", cand)
    if not source_healthy:
        return Decision("refuse", "lossy_source", cand)
    # Recommend only; actuator re-derives + rechecks at apply (Contract 1/6).
    if cfg.mode == "dry_run" or not cfg.auto_block_enabled:
        return Decision("recommend_block", "dry_run", cand)
    from ai_soc.collectors.registry import capability_enabled
    if not required_capabilities or not all(
            isinstance(f, str) and capability_enabled(f)
            for f in required_capabilities):
        return Decision("recommend_block", "backend_unqualified", cand)
    return Decision("recommend_block", "candidate", cand)
