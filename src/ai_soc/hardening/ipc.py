# SPDX-License-Identifier: AGPL-3.0-only
"""Actuator IPC framing/gate (Contract 6): 4-byte BE length-prefixed
bounded JSON <=16KiB, typed ops only, request_id replay returns the
original receipt and never re-applies. No pickle/native serialisation."""
from __future__ import annotations
import ipaddress, json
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
    body=json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
    if len(body)>MAX_FRAME: raise IpcError("frame_too_large")
    return len(body).to_bytes(4,"big")+body
def decode_frame(frame:bytes)->dict:
    if len(frame)<4: raise IpcError("short_frame")
    n=int.from_bytes(frame[:4],"big")
    if n>MAX_FRAME or len(frame)!=4+n: raise IpcError("bad_length")
    try: obj=json.loads(frame[4:],object_pairs_hook=_no_dup)
    except (ValueError,UnicodeDecodeError) as e: raise IpcError("bad_json") from e
    if not isinstance(obj,dict) or obj.get("op") not in OPS: raise IpcError("bad_op")
    if not isinstance(obj.get("request_id"),str) or not obj["request_id"]: raise IpcError("bad_request_id")
    if obj["op"]=="APPLY_CANDIDATE":
        c=obj.get("candidate")
        if not isinstance(c,dict): raise IpcError("bad_candidate")
        try: ip=ipaddress.ip_address(c.get("peer_ip",""))
        except ValueError as e: raise IpcError("bad_peer_ip") from e  # single IP, CIDR rejected
        if not isinstance(c.get("ttl_seconds"),int) or not 1<=c["ttl_seconds"]<=300: raise IpcError("bad_ttl")
        if c.get("protocol") not in ("tcp","udp"): raise IpcError("bad_protocol")
    return obj
class IpcGate:
    """Replay/idempotency gate; handler runs at most once per request_id."""
    def __init__(self): self.receipts={}
    def handle(self,frame:bytes,handler):
        req=decode_frame(frame); rid=req["request_id"]
        if rid in self.receipts: return self.receipts[rid]  # replay: original receipt
        receipt={"request_id":rid,"op":req["op"],"outcome":handler(req)}
        self.receipts[rid]=receipt; return receipt
