# SPDX-License-Identifier: AGPL-3.0-only
"""Approval record (Contract 8): 60s, single-use, dual-clock
(wall+monotonic+boot), bound to canonical action hash, and SIGNED.

An approval_id alone is not authority (Claude full-source QA P0):
minting requires an injected signer, consuming requires an injected
verifier plus a pinned key_id, and an ApprovalGate records consumed
ids so a copied/re-minted record with the same id cannot replay.
Unsigned approvals (sign=None) can never be consumed. Real key
custody (approver tier, Ed25519 pin) remains a VERIFY/deployment
item; this module fails closed without it.
"""
from __future__ import annotations
import hashlib, json, math
from dataclasses import dataclass, field
from typing import Callable

_KEYS = ("host_id", "peer", "service", "ttl", "rule_id",
         "evidence_event_ids", "config_generation", "capability_generation")


class ApprovalError(ValueError):
    pass


def _clock(v, name):
    if not isinstance(v, (int, float)) or isinstance(v, bool) \
            or not math.isfinite(v):
        raise ApprovalError(f"bad_{name}_clock")
    return float(v)


def canonical_action(action: dict) -> bytes:
    if not isinstance(action, dict) or set(action) != set(_KEYS):
        raise ApprovalError("action_not_closed")
    for k in ("host_id", "peer", "service", "rule_id"):
        if not isinstance(action[k], str) or not action[k]:
            raise ApprovalError(f"bad_action_{k}")
    if not isinstance(action["ttl"], int) or isinstance(action["ttl"], bool) \
            or not 1 <= action["ttl"] <= 300:
        raise ApprovalError("bad_action_ttl")
    ev = action["evidence_event_ids"]
    if not isinstance(ev, (list, tuple)) or not ev or len(ev) > 50 \
            or len(set(ev)) != len(ev) \
            or any(not isinstance(x, str) or not x for x in ev):
        raise ApprovalError("bad_action_evidence")
    for k in ("config_generation", "capability_generation"):
        if not isinstance(action[k], int) or isinstance(action[k], bool) \
                or action[k] < 0:
            raise ApprovalError(f"bad_action_{k}")
    canon = {k: (list(action[k]) if k == "evidence_event_ids" else action[k])
             for k in _KEYS}
    return json.dumps(canon, sort_keys=True, separators=(",", ":")).encode()


def action_hash(action: dict) -> str:
    return hashlib.sha256(canonical_action(action)).hexdigest()


@dataclass
class Approval:
    approval_id: str
    hash: str
    issued_wall: float
    mono_deadline: float
    boot_id: str
    signer: str
    key_id: str
    signature: bytes = b""
    consumed: bool = False

    def consume(self, action, *, wall, mono, boot_id,
                verify: Callable[[str, bytes, bytes], bool] | None = None,
                pinned_key_ids: frozenset[str] | None = None) -> bool:
        """Fail closed: no verifier / unpinned key / unsigned => False."""
        try:
            wall = _clock(wall, "wall"); mono = _clock(mono, "mono")
            digest = action_hash(action)
        except ApprovalError:
            return False
        if self.consumed or boot_id != self.boot_id:
            return False
        if not isinstance(self.approval_id, str) or not self.approval_id \
                or not isinstance(self.signer, str) or not self.signer \
                or not isinstance(self.key_id, str) or not self.key_id \
                or not isinstance(self.signature, (bytes, bytearray)) \
                or not self.signature:
            return False
        if verify is None or not pinned_key_ids \
                or self.key_id not in pinned_key_ids:
            return False
        if wall - self.issued_wall > 60 or wall < self.issued_wall \
                or mono > self.mono_deadline:
            return False
        if digest != self.hash:
            return False
        try:
            ok = verify(self.key_id, canonical_action(action),
                        bytes(self.signature))
        except Exception:
            return False
        if ok is not True:
            return False
        self.consumed = True
        return True


def mint_approval(aid, action, *, wall, mono, boot_id, signer, key_id,
                  sign: Callable[[str, bytes], bytes] | None = None):
    """sign(key_id, canonical_bytes) -> signature. Without a signer the
    record is unsigned and consume() will always refuse it."""
    if not isinstance(aid, str) or not aid \
            or not isinstance(boot_id, str) or not boot_id \
            or not isinstance(signer, str) or not signer \
            or not isinstance(key_id, str) or not key_id:
        raise ApprovalError("bad_approval_identity")
    wall = _clock(wall, "wall"); mono = _clock(mono, "mono")
    canon = canonical_action(action)
    signature = b""
    if sign is not None:
        signature = sign(key_id, canon)
        if not isinstance(signature, (bytes, bytearray)) or not signature:
            raise ApprovalError("bad_signature_from_signer")
        signature = bytes(signature)
    return Approval(aid, hashlib.sha256(canon).hexdigest(), wall,
                    mono + 60, boot_id, signer, key_id, signature)


@dataclass
class ApprovalGate:
    """Actuator-side consumed-id registry + pinned verifier.

    In-memory here; deployment persists consumed ids in the actuator
    store (storage.ActuatorStore.consumed_approvals) so restarts do
    not resurrect approvals."""
    verify: Callable[[str, bytes, bytes], bool] | None = None
    pinned_key_ids: frozenset[str] = frozenset()
    _consumed_ids: set = field(default_factory=set)

    def consume(self, approval: Approval, action, *, wall, mono, boot_id) -> bool:
        if not isinstance(approval, Approval):
            return False
        if approval.approval_id in self._consumed_ids:
            return False
        if not approval.consume(action, wall=wall, mono=mono, boot_id=boot_id,
                                verify=self.verify,
                                pinned_key_ids=self.pinned_key_ids):
            return False
        self._consumed_ids.add(approval.approval_id)
        return True
