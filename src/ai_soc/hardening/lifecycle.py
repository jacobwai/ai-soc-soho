# SPDX-License-Identifier: AGPL-3.0-only
"""Block lifecycle invariants (Contract 7): TTL<=300 no renewal,
max 32 active REJECT-at-cap with alert (never evict — fixes Gemini
evict draft), 600 blocked-seconds/peer (IPv6 /64) per rolling 24h,
then 600s cooldown, dual-clock expiry, removal never gated (G5)."""
from __future__ import annotations
import ipaddress, math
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
    def __init__(self,boot_id="boot-1",*,mode="dry_run",capability_flag=None):
        if not isinstance(boot_id,str) or not boot_id: raise LifecycleError("bad_boot_id")
        if mode not in ("dry_run","enforce"): raise LifecycleError("bad_mode")
        self.boot_id=boot_id; self.mode=mode; self.capability_flag=capability_flag
        self.blocks={}; self.history=[]  # (key,start,end) committed seconds
        self.cooldown_until={}; self.alerts=[]; self._seq=0; self.audit_down=False
    @staticmethod
    def _clock(v,name):
        if not isinstance(v,(int,float)) or isinstance(v,bool) or not math.isfinite(v):
            raise LifecycleError(f"bad_{name}_clock")
        return float(v)
    def _used(self,key,now):
        # Committed (incl. future) seconds count immediately: overlapping
        # applies cannot each see ~0 used and bypass budget/renew TTL.
        return sum(max(0.0,e-max(s,now-WINDOW)) for k,s,e in self.history if k==key)
    def apply(self,peer,ttl,*,wall,mono):
        wall=self._clock(wall,"wall"); mono=self._clock(mono,"mono")
        if self.mode=="enforce":
            # VERIFY flag wired in: enforce is NO-GO while flag is off.
            from ai_soc.collectors.registry import capability_enabled
            if not self.capability_flag or not capability_enabled(self.capability_flag):
                raise LifecycleError("refused_backend_unqualified")
        if not isinstance(ttl,int) or isinstance(ttl,bool) or not 1<=ttl<=MAX_TTL: raise LifecycleError("bad_ttl")
        if not isinstance(peer,str): raise LifecycleError("bad_peer")
        try: ip=ipaddress.ip_address(peer)
        except ValueError: raise LifecycleError("bad_peer") from None
        # Actuator invariants hold even if policy is compromised (C1/C5):
        # protected ranges (incl. mapped/NAT64/6to4/ULA/CGNAT) refused here.
        from ai_soc.config import PROTECTED_NETWORKS
        norm=ip.ipv4_mapped if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped else ip
        if any(norm.version==n.version and norm in n for n in PROTECTED_NETWORKS):
            raise LifecycleError("refused_protected")
        if isinstance(norm,ipaddress.IPv6Address):
            net64=ipaddress.ip_network(f"{norm}/64",strict=False)
            if any(n.version==6 and net64.overlaps(n) for n in PROTECTED_NETWORKS):
                raise LifecycleError("refused_protected")
        self.expire_due(wall=wall,mono=mono)  # expired blocks never hold cap
        self.history=[h for h in self.history if h[2]>wall-WINDOW]
        key=peer_key(peer)
        if any(peer_key(b.peer)==key for b in self.blocks.values()):
            raise LifecycleError("refused_already_active_no_renewal")
        if len(self.blocks)>=MAX_ACTIVE:
            self.alerts.append("reject_at_cap_no_evict"); raise LifecycleError("refused_budget_cap")
        if wall<self.cooldown_until.get(key,0): raise LifecycleError("refused_cooldown")
        if self._used(key,wall)+ttl>BUDGET:
            # Budget exhausted => 600s cooldown starts now (C7); repeated
            # attempts do not extend it beyond one cooldown from first refusal.
            self.cooldown_until[key]=max(self.cooldown_until.get(key,0),wall+COOLDOWN)
            raise LifecycleError("refused_budget")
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
        wall=self._clock(wall,"wall"); mono=self._clock(mono,"mono")
        if boot_id is not None and not isinstance(boot_id,str): raise LifecycleError("bad_boot_id")
        removed=[]
        for bid,b in list(self.blocks.items()):
            if boot_id is not None and boot_id!=b.boot_id or wall>=b.wall_deadline or mono>=b.mono_deadline:
                self.remove(bid); removed.append(bid)
        return removed
