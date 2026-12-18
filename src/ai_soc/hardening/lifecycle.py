# SPDX-License-Identifier: AGPL-3.0-only
"""Block lifecycle invariants (Contract 7): TTL<=300 no renewal,
max 32 active REJECT-at-cap with alert (never evict — fixes Gemini
evict draft), 600 blocked-seconds/peer (IPv6 /64) per rolling 24h,
then 600s cooldown, dual-clock expiry, removal never gated (G5)."""
from __future__ import annotations
import ipaddress
from dataclasses import dataclass,field
MAX_TTL=300; MAX_ACTIVE=32; BUDGET=600; COOLDOWN=600; WINDOW=86400
class LifecycleError(ValueError): pass
@dataclass
class Block:
    block_id:str; peer:str; wall_deadline:float; mono_deadline:float; boot_id:str; state:str="active"
def peer_key(peer:str)->str:
    ip=ipaddress.ip_address(peer)
    if isinstance(ip,ipaddress.IPv6Address):
        if ip.ipv4_mapped: ip=ip.ipv4_mapped
        else: return str(ipaddress.ip_network(f"{ip}/64",strict=False))
    return str(ip)
class Lifecycle:
    def __init__(self,boot_id="boot-1"):
        self.boot_id=boot_id; self.blocks={}; self.history=[]  # (key,start,end)
        self.cooldown_until={}; self.alerts=[]; self._seq=0; self.audit_down=False
    def _used(self,key,now):
        return sum(max(0,min(e,now)-max(s,now-WINDOW)) for k,s,e in self.history if k==key)
    def apply(self,peer,ttl,*,wall,mono):
        if not isinstance(ttl,int) or not 1<=ttl<=MAX_TTL: raise LifecycleError("bad_ttl")
        key=peer_key(peer)
        if len(self.blocks)>=MAX_ACTIVE:
            self.alerts.append("reject_at_cap_no_evict"); raise LifecycleError("refused_budget_cap")
        if wall<self.cooldown_until.get(key,0): raise LifecycleError("refused_cooldown")
        if self._used(key,wall)+ttl>BUDGET: raise LifecycleError("refused_budget")
        self._seq+=1; bid=f"blk-{self._seq}"
        self.blocks[bid]=Block(bid,peer,wall+ttl,mono+ttl,self.boot_id)
        self.history.append((key,wall,wall+ttl))
        if self._used(key,wall)>=BUDGET: self.cooldown_until[key]=wall+ttl+COOLDOWN
        return bid
    def remove(self,block_id,*,wall=0):
        """Never gated: no audit/storage/approval check (G5)."""
        b=self.blocks.pop(block_id,None)
        return b is not None
    def drain(self):
        n=len(self.blocks); self.blocks.clear(); return n
    def expire_due(self,*,wall,mono,boot_id=None):
        removed=[]
        for bid,b in list(self.blocks.items()):
            if boot_id is not None and boot_id!=b.boot_id or wall>=b.wall_deadline or mono>=b.mono_deadline:
                self.remove(bid); removed.append(bid)
        return removed
