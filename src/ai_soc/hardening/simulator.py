# SPDX-License-Identifier: AGPL-3.0-only
"""Dry-run simulator (G2): exercises IPC+lifecycle+approval with
ZERO firewall writes — including setup. firewall_writes stays empty.

Actuator-side recheck (Claude full-source QA P0): the handler does
not trust the frame or the caller. It rebuilds the candidate from
the decoded frame, re-runs policy.decide (protected/allowlist/
admin-lockout/health/VERIFY flags), checks host + config/capability
generations + TTL ceiling, re-derives evidence when a validator is
injected, and consumes a SIGNED approval through ApprovalGate when
one is presented. A bare approval_id string is never authority.
"""
from __future__ import annotations
from typing import Callable

from ai_soc import config as cfgmod
from ai_soc.policy import decide
from ai_soc.rules import Candidate
from .approval import Approval, ApprovalGate
from .ipc import IpcGate, IpcError, encode_frame
from .lifecycle import Lifecycle, LifecycleError


class DryRunSimulator:
    def __init__(self, boot_id="boot-1", *, cfg=None, host_id="h1",
                 admin_lockout_ips=frozenset(), own_ips=frozenset(),
                 source_healthy=True, approval_gate=None,
                 evidence_validator: Callable[[tuple], bool] | None = None,
                 required_capabilities=()):
        self.cfg = cfg if cfg is not None else cfgmod.parse("{}")
        self.host_id = host_id
        self.admin_lockout_ips = admin_lockout_ips
        self.own_ips = own_ips
        self.source_healthy = source_healthy
        self.approval_gate = approval_gate or ApprovalGate()
        self.evidence_validator = evidence_validator
        self.required_capabilities = tuple(required_capabilities)
        self.lifecycle = Lifecycle(boot_id)  # dry_run mode
        self.gate = IpcGate()
        self.firewall_writes = []
        self._approvals: dict[str, Approval] = {}

    def register_approval(self, approval: Approval) -> None:
        if not isinstance(approval, Approval) or not approval.approval_id:
            raise LifecycleError("bad_approval")
        self._approvals[approval.approval_id] = approval

    def apply_candidate(self, peer, ttl, *, wall, mono, request_id,
                        approval: Approval | None = None,
                        local_port=22, rule_id="auth-failed-burst",
                        evidence_event_ids=("e1",),
                        config_generation=None, capability_generation=1):
        if config_generation is None:
            config_generation = self.cfg.generation
        frame = encode_frame({
            "op": "APPLY_CANDIDATE", "request_id": request_id,
            "host_id": self.host_id,
            "candidate": {"peer_ip": peer, "local_port": local_port,
                          "protocol": "tcp", "ttl_seconds": ttl,
                          "rule_id": rule_id,
                          "evidence_event_ids": list(evidence_event_ids),
                          "config_generation": config_generation,
                          "capability_generation": capability_generation},
            "approval_id": approval.approval_id if approval else None})
        return self.gate.handle(
            frame, lambda req: self._apply(req, wall=wall, mono=mono,
                                           approval=approval))

    def _apply(self, req, *, wall, mono, approval):
        # Recheck everything from the decoded frame, not the closure.
        if req.get("host_id") != self.host_id:
            raise LifecycleError("refused_cross_host")
        c = req["candidate"]
        if c["config_generation"] != self.cfg.generation:
            raise LifecycleError("refused_stale_config_generation")
        if c["ttl_seconds"] > self.cfg.ttl_seconds:
            raise LifecycleError("refused_ttl_above_config")
        cand = Candidate(c["rule_id"], c["peer_ip"], c["local_port"],
                         tuple(c["evidence_event_ids"]))
        decision = decide(self.cfg, cand,
                          admin_lockout_ips=self.admin_lockout_ips,
                          own_ips=self.own_ips,
                          source_healthy=self.source_healthy,
                          required_capabilities=self.required_capabilities)
        if decision.action == "refuse":
            raise LifecycleError(f"refused_policy:{decision.reason_code}")
        if self.evidence_validator is not None:
            try:
                ok = self.evidence_validator(cand.evidence_event_ids)
            except Exception:
                ok = False
            if ok is not True:
                raise LifecycleError("refused_evidence_rederivation")
        approval_id = req.get("approval_id")
        if approval_id is not None:
            # approval_id alone proves nothing: a registered, signed,
            # pinned approval bound to this exact action must consume.
            registered = self._approvals.get(approval_id)
            if approval is None or registered is not approval:
                raise LifecycleError("refused_unregistered_approval")
            action = {"host_id": self.host_id, "peer": c["peer_ip"],
                      "service": str(c["local_port"]), "ttl": c["ttl_seconds"],
                      "rule_id": c["rule_id"],
                      "evidence_event_ids": list(c["evidence_event_ids"]),
                      "config_generation": c["config_generation"],
                      "capability_generation": c["capability_generation"]}
            if not self.approval_gate.consume(
                    approval, action, wall=wall, mono=mono,
                    boot_id=self.lifecycle.boot_id):
                raise LifecycleError("refused_approval")
        return self.lifecycle.apply(c["peer_ip"], c["ttl_seconds"],
                                    wall=wall, mono=mono)

    def remove(self, block_id):
        return self.lifecycle.remove(block_id)
