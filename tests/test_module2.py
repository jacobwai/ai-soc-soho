# SPDX-License-Identifier: AGPL-3.0-only
"""Module 2 synthetic-fixture tests. No live logs, no I/O."""
import json
import unittest

from ai_soc.collectors.audit import parse_audit_lines
from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.journal import parse_journal_lines
from ai_soc.collectors.listeners import diff_listeners, parse_lsof, parse_ss
from ai_soc.collectors.macos import parse_macos_lines
from ai_soc.collectors.persistence import diff_persistence
from ai_soc.collectors.registry import CAPABILITY_FLAGS, REGISTRY, capability_enabled
from ai_soc.rules import is_block_eligible

CTX = CollectorContext("h1", "boot-1", "2026-12-18T12:00:05Z")
TS = "2026-12-18T12:00:00Z"


class JournalTests(unittest.TestCase):
    def test_sshd_failure_forgeable_not_block_eligible(self):
        rec = {"__CURSOR": "s=1;i=1", "__REALTIME_TIMESTAMP": "1766059200000000",
               "_COMM": "sshd", "_PID": "1234",
               "MESSAGE": "Failed password for root from 203.0.113.10 port 51000 ssh2"}
        [e] = parse_journal_lines(CTX, [json.dumps(rec), "not json", "{}"])
        self.assertEqual(e.event_type, "ssh_auth_failed")
        self.assertEqual(e.data["peer_trust_class"], "forgeable")
        self.assertEqual(e.peer_ip, "203.0.113.10")
        self.assertFalse(is_block_eligible(e))  # message text never authorises

    def test_sudo(self):
        rec = {"__CURSOR": "s=1;i=2", "_COMM": "sudo",
               "MESSAGE": "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/id"}
        [e] = parse_journal_lines(CTX, [json.dumps(rec)])
        self.assertEqual((e.event_type, e.data["actor_user"]), ("privilege_elevation", "alice"))


class AuditTests(unittest.TestCase):
    def test_user_login_and_config_change(self):
        lines = [
            'type=USER_LOGIN msg=audit(1766059200.000:101): pid=1 uid=0 acct="root" addr=203.0.113.10 res=failed',
            "type=CONFIG_CHANGE msg=audit(1766059201.000:102): audit_enabled=0 res=success",
            "type=SYSCALL msg=audit(1766059202.000:103): arch=c000003e",
        ]
        evs = parse_audit_lines(CTX, lines)
        self.assertEqual([e.event_type for e in evs], ["login_failed", "audit_config_change"])
        self.assertEqual(evs[0].data["peer_trust_class"], "inferred")
        self.assertFalse(is_block_eligible(evs[0]))


class MacosTests(unittest.TestCase):
    def test_unified_redacted_partial(self):
        rec = {"timestamp": TS, "traceID": 7,
               "eventMessage": "Failed password for root from <private> port 51000 ssh2"}
        [e] = parse_macos_lines(CTX, [json.dumps(rec)])
        self.assertIsNone(e.data["network"])  # redaction stays absent
        self.assertIn("partial_monitor", e.data["tags"])

    def test_eslogger_coverage_unsupported(self):
        rec = {"event_type": 9, "seq_num": 3,
               "process": {"executable": {"path": "/bin/ls"}}}
        [e] = parse_macos_lines(CTX, [json.dumps(rec)], kind="eslogger")
        self.assertIn("coverage_unsupported", e.data["tags"])


class SnapshotTests(unittest.TestCase):
    def test_persistence_diff(self):
        evs = diff_persistence(CTX, "linux", {"/etc/cron.d/a": "h1"},
                               {"/etc/cron.d/a": "h2", "/etc/cron.d/b": "h3"}, TS)
        self.assertEqual(len(evs), 2)
        self.assertTrue(all(e.event_type == "persistence_change" for e in evs))

    def test_listeners_ss_lsof_diff(self):
        before = parse_ss(["tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))"])
        after = before | parse_ss(["tcp LISTEN 0 4096 0.0.0.0:4444 0.0.0.0:* users:((\"nc\",pid=2,fd=3))"])
        [e] = diff_listeners(CTX, "linux", before, after, TS)
        self.assertEqual(e.data["network"]["local_port"], 4444)
        mac = parse_lsof(["nc 2 alice 3u IPv4 0x1 0t0 TCP *:4444 (LISTEN)"])
        self.assertEqual(mac, {("tcp", "*", 4444, "nc")})


class RegistryTests(unittest.TestCase):
    def test_flags_default_off_and_no_enforce(self):
        self.assertTrue(all(v is False for v in CAPABILITY_FLAGS.values()))
        self.assertFalse(capability_enabled("cap.macos.endpoint_security"))
        self.assertFalse(capability_enabled("cap.unknown"))
        self.assertTrue(all(e.state != "enforce" for e in REGISTRY))
        mac = [e for e in REGISTRY if e.platform == "macos"]
        self.assertTrue(all(e.state in ("partial", "unsupported") for e in mac))
        ids = [e.source_id for e in REGISTRY]
        self.assertEqual(len(ids), len(set(ids)))  # duplicate-kwarg row fixed, unique


if __name__ == "__main__":
    unittest.main()
