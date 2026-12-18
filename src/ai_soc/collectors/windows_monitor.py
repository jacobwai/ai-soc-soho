# SPDX-License-Identifier: AGPL-3.0-only
"""Windows monitor-only gate (Contracts 2, 5; D4). Enforce is always False.

CRITICAL CONTRACT FIX vs the Gemini draft: there is deliberately NO
``explicit_block_override``. On Windows an explicit block beats a
conflicting allow rule, which is exactly why allowlisting must be
subtractive -- the candidate is removed before any apply -- and why a
block must never be used to override the allowlist, protected set or
admin-lockout protection. Those always win (Contract 5); allow rules
are not a rescue mechanism, and neither is a block an override.

Windows v1 is monitor-only until independent hard expiry
(``cap.windows.wfp_expiry``) and effective-policy semantics
(``cap.windows.effective_policy``) are proven on the exact build.
WFP dynamic-session objects (die with the owning process) are the
preferred mechanism to prove, not an assumed fact. This module
performs zero firewall writes in every configuration.
"""
from __future__ import annotations

from dataclasses import dataclass

from ai_soc.config import Config
from ai_soc.policy import decide
from ai_soc.rules import Candidate


@dataclass(frozen=True)
class WindowsMonitorDecision:
    action: str  # "monitor_recommend" | "refuse"
    reason_code: str
    candidate: Candidate
    enforce: bool = False  # invariant: Windows monitor-only in v1 (D4)

    def __post_init__(self) -> None:
        if self.enforce:
            raise ValueError("windows_enforce_forbidden_v1")


def evaluate_windows_candidate(
        cfg: Config, cand: Candidate, *,
        admin_lockout_ips: frozenset[str] = frozenset(),
        own_ips: frozenset[str] = frozenset(),
        source_healthy: bool = True) -> WindowsMonitorDecision:
    """Protected/allowlist/admin-lockout first (subtractive), then
    monitor-only recommendation. No override parameter exists."""
    decision = decide(cfg, cand, admin_lockout_ips=admin_lockout_ips,
                      own_ips=own_ips, source_healthy=source_healthy)
    if decision.action == "refuse":
        return WindowsMonitorDecision("refuse", decision.reason_code, cand)
    return WindowsMonitorDecision(
        "monitor_recommend", "backend_unqualified_windows_monitor_only", cand)


def subtract_protected(
        cfg: Config, candidates: list[Candidate], *,
        admin_lockout_ips: frozenset[str] = frozenset(),
        own_ips: frozenset[str] = frozenset(),
        source_healthy: bool = True,
) -> tuple[list[WindowsMonitorDecision], list[WindowsMonitorDecision]]:
    """Split candidates into (monitor recommendations, refusals).

    This is the subtractive allowlist step Contract 5 requires on
    Windows: protected/allowlisted/admin-lockout candidates are
    removed here and never reach any actuator.
    """
    kept, refused = [], []
    for cand in candidates:
        result = evaluate_windows_candidate(
            cfg, cand, admin_lockout_ips=admin_lockout_ips,
            own_ips=own_ips, source_healthy=source_healthy)
        (refused if result.action == "refuse" else kept).append(result)
    return kept, refused
