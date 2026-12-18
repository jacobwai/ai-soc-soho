# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from ai_soc.probes.linux_evidence import (analyze_audit_lines,
    analyze_journal_record, build_evidence, parse_auditctl_status)
from ai_soc.collectors.registry import CAPABILITY_FLAGS

GENUINE = {"MESSAGE": "Failed password for root from 203.0.113.9 port 22",
           "_COMM": "sshd", "_PID": "1", "_UID": "0",
           "_TRANSPORT": "syslog", "SYSLOG_IDENTIFIER": "sshd"}
FORGED = dict(GENUINE, _COMM="logger", _UID="1000", _TRANSPORT="journal")

class V5JournalTests(unittest.TestCase):
    def test_genuine_still_forgeable_peer(self):
        r = analyze_journal_record(GENUINE)
        self.assertEqual(r["forgery_indicators"], [])
        self.assertTrue(r["peer_only_in_message"])
        self.assertFalse(r["block_eligible"])
        self.assertEqual(r["peer_trust_class"], "forgeable")
    def test_forged_sshd_flagged(self):
        r = analyze_journal_record(FORGED)
        self.assertIn("claims_sshd_but_comm_differs", r["forgery_indicators"])
        self.assertFalse(r["block_eligible"])
    def test_non_object_quarantined(self):
        self.assertFalse(analyze_journal_record("x")["valid"])
        self.assertFalse(analyze_journal_record(None)["valid"])

class V6AuditTests(unittest.TestCase):
    def test_coverage_and_addr_inferred(self):
        r = analyze_audit_lines([
            'type=USER_LOGIN msg=audit(1.0:1): acct="root" addr=203.0.113.9 res=failed',
            "garbage"])
        self.assertEqual(r["addr_trust_class"], "inferred")
        self.assertEqual(r["malformed"], 1)
        self.assertIn("EXECVE", r["p0_signals_missing"])
        self.assertEqual(r["block_eligible"], 0)
    def test_auditctl_lost_visible(self):
        s = parse_auditctl_status("enabled 1\nlost 42\nbacklog 3\n")
        self.assertEqual(s["lost"], 42); self.assertTrue(s["loss_signal_visible"])
    def test_auditctl_missing_lost_not_visible(self):
        self.assertFalse(parse_auditctl_status("enabled 1\n")["loss_signal_visible"])

class EvidenceTests(unittest.TestCase):
    def test_flags_stay_off_and_verdict(self):
        e = build_evidence(journal_records=[GENUINE, FORGED], build_id="vm1")
        self.assertFalse(any(e["flags"].values()))
        self.assertEqual(e["verdict"], "insufficient_evidence_flags_stay_off")
        self.assertFalse(CAPABILITY_FLAGS["cap.linux.journal_unforgeable"])
        self.assertFalse(CAPABILITY_FLAGS["cap.linux.auditd_coverage"])
    def test_digest_stable(self):
        a = build_evidence(build_id="x"); b = build_evidence(build_id="x")
        self.assertEqual(a["evidence_digest"], b["evidence_digest"])

if __name__ == "__main__":
    unittest.main()
