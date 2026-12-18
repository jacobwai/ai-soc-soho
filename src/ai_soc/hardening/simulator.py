# SPDX-License-Identifier: AGPL-3.0-only
"""Dry-run simulator (G2): exercises IPC+lifecycle+approval with
ZERO firewall writes — including setup. firewall_writes stays empty."""
from __future__ import annotations
from .ipc import IpcGate,encode_frame
from .lifecycle import Lifecycle
class DryRunSimulator:
    def __init__(self,boot_id="boot-1"):
        self.lifecycle=Lifecycle(boot_id); self.gate=IpcGate(); self.firewall_writes=[]
    def apply_candidate(self,peer,ttl,*,wall,mono,request_id):
        frame=encode_frame({"op":"APPLY_CANDIDATE","request_id":request_id,
            "candidate":{"peer_ip":peer,"local_port":22,"protocol":"tcp","ttl_seconds":ttl,
                         "rule_id":"auth-failed-burst","evidence_event_ids":["e1"],
                         "config_generation":1,"capability_generation":1},"approval_id":None})
        return self.gate.handle(frame,lambda req:self.lifecycle.apply(peer,ttl,wall=wall,mono=mono))
    def remove(self,block_id): return self.lifecycle.remove(block_id)
