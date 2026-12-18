# SPDX-License-Identifier: AGPL-3.0-only
"""Approval record (Contract 8): 60s, single-use, dual-clock
(wall+monotonic+boot), bound to canonical action hash."""
from __future__ import annotations
import hashlib,json
from dataclasses import dataclass
def canonical_action(action:dict)->bytes:
    keys=("host_id","peer","service","ttl","rule_id","evidence_event_ids","config_generation","capability_generation")
    return json.dumps({k:action[k] for k in keys},sort_keys=True,separators=(",",":")).encode()
def action_hash(action:dict)->str: return hashlib.sha256(canonical_action(action)).hexdigest()
@dataclass
class Approval:
    approval_id:str; hash:str; issued_wall:float; mono_deadline:float; boot_id:str; signer:str; key_id:str; consumed:bool=False
    def consume(self,action,*,wall,mono,boot_id)->bool:
        if self.consumed or boot_id!=self.boot_id: return False
        if wall-self.issued_wall>60 or wall<self.issued_wall or mono>self.mono_deadline: return False
        if action_hash(action)!=self.hash: return False
        self.consumed=True; return True
def mint_approval(aid,action,*,wall,mono,boot_id,signer,key_id):
    return Approval(aid,action_hash(action),wall,mono+60,boot_id,signer,key_id)
