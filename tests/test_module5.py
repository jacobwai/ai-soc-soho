# SPDX-License-Identifier: AGPL-3.0-only
import hashlib,hmac,json,pathlib,unittest
from ai_soc.hardening import *
from ai_soc.hardening.lifecycle import LifecycleError
from ai_soc.hardening.ipc import IpcError
ACTION={"host_id":"h1","peer":"203.0.113.10","service":"ssh","ttl":300,"rule_id":"r","evidence_event_ids":["e1"],"config_generation":1,"capability_generation":1}
class T(unittest.TestCase):
 def test_dry_run_zero_writes_and_replay(self):
  s=DryRunSimulator(); r1=s.apply_candidate("203.0.113.10",300,wall=1000,mono=100,request_id="r1")
  r2=s.apply_candidate("203.0.113.10",300,wall=1000,mono=100,request_id="r1")
  self.assertEqual(r1,r2); self.assertEqual(len(s.lifecycle.blocks),1); self.assertEqual(s.firewall_writes,[])
 def test_ipc_bounds(self):
  with self.assertRaises(IpcError): decode_frame(encode_frame({"op":"SHELL","request_id":"x"}))
  with self.assertRaises(IpcError): decode_frame((99999).to_bytes(4,"big")+b"{}")
  with self.assertRaises(IpcError): decode_frame(encode_frame({"op":"APPLY_CANDIDATE","request_id":"x","candidate":{"peer_ip":"203.0.113.0/24","ttl_seconds":10,"protocol":"tcp"}}))
 def test_reject_at_32_no_evict(self):
  lc=Lifecycle()
  ids=[lc.apply(f"203.0.113.{i+1}",60,wall=1000,mono=0) for i in range(32)]
  with self.assertRaises(LifecycleError): lc.apply("198.51.100.9",60,wall=1000,mono=0)
  self.assertEqual(set(lc.blocks),set(ids)); self.assertIn("reject_at_cap_no_evict",lc.alerts)
 def test_budget_cooldown_ipv6_64(self):
  lc=Lifecycle(); lc.apply("2001:db8:1::1",300,wall=0,mono=0); lc.apply("2001:db8:1::2",300,wall=300,mono=300)
  with self.assertRaises(LifecycleError): lc.apply("2001:db8:1::3",60,wall=601,mono=601)
 def test_removal_never_gated_and_dual_clock_expiry(self):
  lc=Lifecycle(); b=lc.apply("203.0.113.10",300,wall=1000,mono=100); lc.audit_down=True
  self.assertTrue(lc.remove(b))
  b2=lc.apply("203.0.113.11",300,wall=1000,mono=100)
  self.assertEqual(lc.expire_due(wall=1001,mono=401),[b2])  # mono deadline
 def test_approval(self):
  sign=lambda kid,msg:hmac.new(b"test-key",msg,hashlib.sha256).digest()
  verify=lambda kid,msg,sig:hmac.compare_digest(sign(kid,msg),sig)
  kw=dict(verify=verify,pinned_key_ids=frozenset({"k1"}))
  a=mint_approval("a1",ACTION,wall=1000,mono=100,boot_id="b",signer="admin",key_id="k1",sign=sign)
  self.assertTrue(a.consume(ACTION,wall=1030,mono=130,boot_id="b",**kw))
  self.assertFalse(a.consume(ACTION,wall=1031,mono=131,boot_id="b",**kw))
  a2=mint_approval("a2",ACTION,wall=1000,mono=100,boot_id="b",signer="admin",key_id="k1",sign=sign)
  self.assertFalse(a2.consume(ACTION,wall=1001,mono=161,boot_id="b",**kw))  # mono expiry
  self.assertFalse(a2.consume(dict(ACTION,peer="198.51.100.1"),wall=1001,mono=101,boot_id="b",**kw))
  unsigned=mint_approval("a3",ACTION,wall=1000,mono=100,boot_id="b",signer="admin",key_id="k1")
  self.assertFalse(unsigned.consume(ACTION,wall=1001,mono=101,boot_id="b",**kw))
 def test_manifest_gnu_optional(self):
  entries=[ManifestEntry("ai-soc-soho","v0.5","a"*64,"core","AGPL-3.0-only","ship"),
           ManifestEntry("suricata","7.0.0","b"*64,"eve.json subprocess","GPL-2.0-only","external"),
           ManifestEntry("wazuh","v5.0.0","c"*64,"api","AGPL-3.0-or-later","external"),
           ManifestEntry("fail2ban","1.0","d"*64,"adapter","GPL-3.0-only","external")]
  self.assertTrue(validate_manifest(entries,release_tag="v0.5"))
  with self.assertRaises(ManifestError): validate_manifest([ManifestEntry("TheHive","1","e"*64,"api","AGPL-3.0-only","ship")],release_tag="v0.5")
 def test_acceptance_fixtures_present(self):
  p=pathlib.Path(__file__).parent/"fixtures/module5_acceptance.json"
  self.assertEqual(len(json.loads(p.read_text())["scenarios"]),6)
if __name__=="__main__": unittest.main()
