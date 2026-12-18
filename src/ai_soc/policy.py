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
           source_healthy: bool = True) -> Decision:
    """Precedence: invariants > protected/allowlist/admin-lockout >
    health > policy. Reason codes per Contract 5."""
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
    if _in(ip, cfg.allowlist):
        return Decision("refuse", "allowlisted", cand)
    lockout = {_normalise(x) for x in admin_lockout_ips | own_ips}
    if ip in lockout:
        return Decision("refuse", "admin_lockout_protected", cand)
    if not source_healthy:
        return Decision("refuse", "lossy_source", cand)
    # Recommend only; actuator re-derives + rechecks at apply (Contract 1/6).
    return Decision("recommend_block",
                    "dry_run" if cfg.mode == "dry_run" or not cfg.auto_block_enabled
                    else "candidate", cand)
