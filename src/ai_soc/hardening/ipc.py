# SPDX-License-Identifier: AGPL-3.0-only
"""Actuator IPC framing/gate (Contract 6): 4-byte BE length-prefixed
bounded JSON <=16KiB, typed ops only, request_id replay returns the
original receipt and never re-applies. No pickle/native serialisation."""
from __future__ import annotations
import hashlib, ipaddress, json
MAX_FRAME=16*1024
OPS=frozenset({"STATUS","APPLY_CANDIDATE","REMOVE_BLOCK","DISABLE_AND_DRAIN"})
class IpcError(ValueError): pass
def _no_dup(pairs):
    o={}
    for k,v in pairs:
        if k in o: raise IpcError("duplicate_key")
        o[k]=v
    return o
def encode_frame(obj:dict)->bytes:
    if not isinstance(obj,dict): raise IpcError("frame_not_object")
    try: body=json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
    except (TypeError,ValueError) as e: raise IpcError("frame_not_json") from e
    if len(body)>MAX_FRAME: raise IpcError("frame_too_large")
    return len(body).to_bytes(4,"big")+body
def decode_frame(frame:bytes)->dict:
    if not isinstance(frame,(bytes,bytearray,memoryview)): raise IpcError("frame_not_bytes")
    frame=bytes(frame)
    if len(frame)<4: raise IpcError("short_frame")
    n=int.from_bytes(frame[:4],"big")
    if n>MAX_FRAME or len(frame)!=4+n: raise IpcError("bad_length")
    try: obj=json.loads(frame[4:],object_pairs_hook=_no_dup)
    except (ValueError,UnicodeDecodeError) as e: raise IpcError("bad_json") from e
    if not isinstance(obj,dict) or obj.get("op") not in OPS: raise IpcError("bad_op")
    if set(obj)-{"op","request_id","host_id","candidate","approval_id","block_id"}: raise IpcError("unknown_field")
    if not isinstance(obj.get("request_id"),str) or not obj["request_id"] or len(obj["request_id"])>128: raise IpcError("bad_request_id")
    for k in ("host_id","approval_id","block_id"):
        if obj.get(k) is not None and (not isinstance(obj[k],str) or not obj[k] or len(obj[k])>128):
            raise IpcError(f"bad_{k}")
    if obj["op"]=="APPLY_CANDIDATE":
        c=obj.get("candidate")
        if not isinstance(c,dict): raise IpcError("bad_candidate")
        if set(c)-{"peer_ip","local_port","protocol","ttl_seconds","rule_id","evidence_event_ids","config_generation","capability_generation"}: raise IpcError("unknown_candidate_field")
        if not isinstance(c.get("peer_ip"),str): raise IpcError("bad_peer_ip")
        try: ip=ipaddress.ip_address(c["peer_ip"])
        except ValueError as e: raise IpcError("bad_peer_ip") from e  # single IP, CIDR rejected
        if not isinstance(c.get("ttl_seconds"),int) or isinstance(c.get("ttl_seconds"),bool) or not 1<=c["ttl_seconds"]<=300: raise IpcError("bad_ttl")
        if c.get("protocol")!="tcp": raise IpcError("bad_protocol")  # UDP banned evidence (C4)
        lp=c.get("local_port")
        if not isinstance(lp,int) or isinstance(lp,bool) or not 1<=lp<=65535: raise IpcError("bad_local_port")
        ev=c.get("evidence_event_ids")
        if not isinstance(ev,list) or not ev or len(ev)>50 or len(set(ev))!=len(ev) or any(not isinstance(x,str) or not x or len(x)>128 for x in ev): raise IpcError("bad_evidence_ids")
        for k in ("config_generation","capability_generation"):
            if not isinstance(c.get(k),int) or isinstance(c.get(k),bool) or c[k]<0: raise IpcError(f"bad_{k}")
        if not isinstance(c.get("rule_id"),str) or not c["rule_id"]: raise IpcError("bad_rule_id")
    return obj
class IpcGate:
    """Replay/idempotency gate; handler runs at most once per request_id."""
    MAX_RECEIPTS=4096
    def __init__(self): self.receipts={}; self._digests={}
    def handle(self,frame:bytes,handler):
        req=decode_frame(frame); rid=req["request_id"]
        digest=hashlib.sha256(frame).hexdigest()
        if rid in self.receipts:
            if self._digests[rid]!=digest: raise IpcError("request_id_reuse_mismatch")
            return self.receipts[rid]  # replay: original receipt, never re-apply
        # Record intent BEFORE the handler runs: if it applies then
        # raises, a replay must not re-apply (handler runs once).
        receipt={"request_id":rid,"op":req["op"],"outcome":None,"state":"in_progress"}
        self.receipts[rid]=receipt; self._digests[rid]=digest
        while len(self.receipts)>self.MAX_RECEIPTS:  # bounded cache (C6)
            old=next(iter(self.receipts)); del self.receipts[old]; del self._digests[old]
        try:
            receipt["outcome"]=handler(req); receipt["state"]="done"
        except Exception as e:
            receipt["state"]="failed"; receipt["error"]=type(e).__name__
            raise
        return receipt
