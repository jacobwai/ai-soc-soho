# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from datetime import datetime, timedelta, timezone

from ai_soc import config as cfgmod
from ai_soc.envelope import EnvelopeError, validate
from ai_soc.health import SourceEntry, SourceHealth
from ai_soc.policy import decide
from ai_soc.rules import Candidate, Rule, evaluate, is_block_eligible
from ai_soc.storage import Store

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
BOOT = "boot-1"


def env(i=1, peer="203.0.113.10", etype="ssh_auth_failed", trust="unforgeable",
        proto="tcp", age_s=10, boot=BOOT, record=None):
    ts = (NOW - timedelta(seconds=age_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return validate({
        "schema_version": "1", "event_id": f"ev-{i}", "host_id": "h1",
        "platform": "linux", "source_id": "linux.journal.sshd",
        "source_record_id": record or f"rec-{i}", "source_epoch": "e1",
        "boot_id": boot, "observed_at_utc": ts, "ingested_at_utc": ts,
        "event_type": etype, "outcome": "failure", "target_user": "root",
        "network": {"peer_ip": peer, "peer_port": 51000, "local_port": 22,
                    "protocol": proto, "direction": "inbound",
                    "action": "denied"},
        "peer_trust_class": trust, "raw_ref": None, "tags": ["authentication"],
    })


class ConfigTests(unittest.TestCase):
    def test_defaults_dry_run(self):
        c = cfgmod.parse("{}")
        self.assertEqual(c.mode, "dry_run")
        self.assertFalse(c.auto_block_enabled)
        self.assertFalse(c.ai_enabled)

    def test_invariant_ttl_rejected(self):
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.parse('{"response":{"auto_block":{"block_minutes":60}}}')

    def test_invariant_max_active_rejected(self):
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.parse('{"response":{"auto_block":{"max_active_blocks":100}}}')

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.parse('{"response":{},"response":{}}')

    def test_unknown_key_rejected(self):
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.parse('{"enforce":true}')

    def test_send_raw_logs_rejected(self):
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.parse('{"ai_triage":{"send_raw_logs":true}}')


class EnvelopeTests(unittest.TestCase):
    def test_unknown_field_quarantined(self):
        d = dict(env().data, evil="x")
        with self.assertRaises(EnvelopeError):
            validate(d)

    def test_bad_outcome_and_trust(self):
        with self.assertRaises(EnvelopeError):
            validate(dict(env().data, outcome="permitted"))
        with self.assertRaises(EnvelopeError):
            validate(dict(env().data, peer_trust_class="os_transport_peer"))

    def test_freshness_and_boot(self):
        self.assertTrue(env(age_s=60).is_fresh(NOW, BOOT))
        self.assertFalse(env(age_s=121).is_fresh(NOW, BOOT))
        self.assertFalse(env(boot="other").is_fresh(NOW, BOOT))
        self.assertFalse(env(age_s=-10).is_fresh(NOW, BOOT))


class RulesPolicyTests(unittest.TestCase):
    def test_spoofable_ineligible(self):
        self.assertFalse(is_block_eligible(env(etype="port_scan")))
        self.assertFalse(is_block_eligible(env(proto="udp")))
        self.assertFalse(is_block_eligible(env(trust="forgeable")))
        self.assertTrue(is_block_eligible(env()))

    def test_threshold_dedupe(self):
        rule = Rule("auth-failed-burst", frozenset({"ssh_auth_failed"}), 3, 600)
        evs = [env(1), env(2), env(3, record="rec-1")]  # dup of first
        self.assertEqual(evaluate(rule, evs, NOW, BOOT), [])
        evs.append(env(4))
        cands = evaluate(rule, evs, NOW, BOOT)
        self.assertEqual(len(cands), 1)
        self.assertEqual(len(cands[0].evidence_event_ids), 3)

    def test_protected_and_admin_never_recommended(self):
        c = cfgmod.parse("{}")
        for peer, reason in [("100.64.1.2", "protected_range"),
                             ("10.0.0.5", "protected_range"),
                             ("::ffff:10.0.0.5", "protected_range"),
                             ("64:ff9b::a00:5", "protected_range")]:
            d = decide(c, Candidate("r", peer, 22, ("ev-1",)))
            self.assertEqual((d.action, d.reason_code), ("refuse", reason), peer)
        d = decide(c, Candidate("r", "203.0.113.10", 22, ("ev-1",)),
                   admin_lockout_ips=frozenset({"203.0.113.10"}))
        self.assertEqual(d.reason_code, "admin_lockout_protected")

    def test_dry_run_recommend_only(self):
        c = cfgmod.parse("{}")
        d = decide(c, Candidate("r", "203.0.113.10", 22, ("ev-1",)))
        self.assertEqual((d.action, d.reason_code), ("recommend_block", "dry_run"))


class StorageHealthTests(unittest.TestCase):
    def test_audit_chain_and_prune_checkpoint(self):
        s = Store()
        s.audit("2026-12-18T12:00:00Z", "policy", "candidate", {"id": 1})
        s.audit("2026-12-18T12:00:01Z", "policy", "candidate", {"id": 2})
        self.assertTrue(s.verify_audit())
        s.checkpoint_and_prune(1, "2026-12-18T12:01:00Z")
        self.assertTrue(s.verify_audit())
        s.audit("2026-12-18T12:02:00Z", "policy", "candidate", {"id": 3})
        self.assertTrue(s.verify_audit())

    def test_event_dedupe(self):
        s = Store()
        self.assertTrue(s.add_event(env(1)))
        self.assertFalse(s.add_event(env(2, record="rec-1")))

    def test_loss_degrades(self):
        h = SourceHealth(SourceEntry(
            "linux.journal.sshd", "linux", "journald sshd", (), (),
            ("peer_ip",), "unforgeable", "benign failed logon <=60s",
            "cursor gap", "monitor"))
        self.assertFalse(h.recommend_only)
        h.record_loss("cursor_gap")
        self.assertTrue(h.recommend_only)
        self.assertEqual(h.state, "lossy")
        self.assertTrue(h.alerts)


if __name__ == "__main__":
    unittest.main()
