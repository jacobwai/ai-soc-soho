# SPDX-License-Identifier: AGPL-3.0-only
"""Module 3 synthetic-fixture tests. No live logs, no I/O, no firewall."""
import inspect
import unittest

from ai_soc.collectors.registry import CAPABILITY_FLAGS, REGISTRY, capability_enabled
from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.windows_events import parse_windows_event_xml, parse_windows_events
from ai_soc.collectors.windows_monitor import (
    WindowsMonitorDecision, evaluate_windows_candidate, subtract_protected)
from ai_soc.collectors.windows_persistence import diff_windows_persistence
from ai_soc.config import validate
from ai_soc.rules import Candidate, is_block_eligible

CTX = CollectorContext("h1", "boot-1", "2026-12-18T12:00:05Z")
TS = "2026-12-18T12:00:00Z"


def event_xml(event_id, channel="Security", data=None, record=1):
    rows = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in (data or {}).items())
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f"<System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/>"
            f"<EventID>{event_id}</EventID>"
            f'<TimeCreated SystemTime="2026-12-18T12:00:00.1234567Z"/>'
            f"<EventRecordID>{record}</EventRecordID><Channel>{channel}</Channel>"
            f"<Computer>WIN-HOST</Computer></System>"
            f"<EventData>{rows}</EventData></Event>")


class WindowsEventTests(unittest.TestCase):
    def test_rdp_4625_unforgeable_but_monitor_only(self):
        e = parse_windows_event_xml(CTX, event_xml(4625, data={
            "TargetUserName": "administrator", "LogonType": "10",
            "IpAddress": "203.0.113.10", "IpPort": "51000"}))
        self.assertEqual(e.event_type, "rdp_logon_failed")
        self.assertEqual(e.data["peer_trust_class"], "unforgeable")
        self.assertIn("target_user_untrusted", e.data["tags"])
        self.assertIn("monitor_only", e.data["tags"])
        self.assertTrue(is_block_eligible(e))  # eligibility != Windows enforce

    def test_network_logon_not_rdp_type(self):
        e = parse_windows_event_xml(CTX, event_xml(4625, data={
            "TargetUserName": "alice", "LogonType": "3",
            "IpAddress": "203.0.113.10", "IpPort": "51000"}))
        self.assertEqual(e.event_type, "login_failed")
        self.assertFalse(is_block_eligible(e))

    def test_audit_cleared_and_account_and_process_no_cmdline(self):
        evs = parse_windows_events(CTX, [
            event_xml(1102, record=2),
            event_xml(4720, record=3, data={"TargetUserName": "mallory",
                                            "SubjectUserName": "admin"}),
            event_xml(4688, record=4, data={
                "NewProcessName": r"C:\Windows\System32\cmd.exe",
                "NewProcessId": "0x1234", "CommandLine": "cmd /c secret"}),
            event_xml(9999, record=5),  # unknown -> quarantined
            "not xml",
            '<!DOCTYPE x [<!ENTITY e "x">]><Event/>',  # XXE -> quarantined
        ])
        self.assertEqual([e.event_type for e in evs],
                         ["audit_log_cleared", "account_created", "process_created"])
        self.assertIn("loss_signal", evs[0].data["tags"])
        self.assertEqual(evs[2].data["process"]["pid"], 0x1234)
        self.assertNotIn("secret", str(evs[2].data))  # cmdline never captured

    def test_wfp_5157_inferred_banned_and_5156_volume_tag(self):
        e = parse_windows_event_xml(CTX, event_xml(5157, data={
            "Direction": "%%14592", "SourceAddress": "203.0.113.10",
            "SourcePort": "51000", "DestPort": "3389", "Protocol": "6"}))
        self.assertEqual(e.event_type, "connection_denied")
        self.assertEqual(e.data["peer_trust_class"], "inferred")
        self.assertFalse(is_block_eligible(e))
        e6 = parse_windows_event_xml(CTX, event_xml(5156, data={
            "Direction": "%%14593", "DestAddress": "203.0.113.10",
            "DestPort": "443", "SourcePort": "51000", "Protocol": "6"}))
        self.assertIn("high_volume_opt_in_required", e6.data["tags"])

    def test_sysmon_and_defender_and_powershell(self):
        evs = parse_windows_events(CTX, [
            event_xml(3, channel="Microsoft-Windows-Sysmon/Operational", data={
                "DestinationIp": "203.0.113.10", "DestinationPort": "443",
                "SourcePort": "51000", "Protocol": "tcp"}),
            event_xml(1116, channel="Microsoft-Windows-Windows Defender/Operational"),
            event_xml(4104, channel="Microsoft-Windows-PowerShell/Operational",
                      data={"ScriptBlockText": "secret"}),
        ])
        self.assertEqual([e.event_type for e in evs],
                         ["outbound_connection", "malware_detected",
                          "powershell_script_block"])
        self.assertIn("sysmon_unverified_capability", evs[0].data["tags"])
        self.assertFalse(is_block_eligible(evs[0]))
        self.assertNotIn("secret", str(evs[2].data))

    def test_persistence_diff(self):
        evs = diff_windows_persistence(
            CTX, {"run_keys": {"Good": "h1"}, "services": {"Svc": "h2"}},
            {"run_keys": {"Good": "h1", "Evil": "h3"}, "services": {"Svc": "h9"}},
            TS)
        self.assertEqual(len(evs), 2)
        self.assertTrue(all(e.event_type == "persistence_change" for e in evs))


class WindowsMonitorTests(unittest.TestCase):
    def cfg(self, **ab):
        return validate({"response": {"mode": "enforce",
                                      "auto_block": {"enabled": True, **ab}}},
                        protected=True)  # protected-tier config only (C5)

    def cand(self, ip):
        return Candidate("r1", ip, 3389, ("e1",))

    def test_no_explicit_block_override_parameter(self):
        # Critical contract fix: the override must not exist at all.
        params = inspect.signature(evaluate_windows_candidate).parameters
        self.assertNotIn("explicit_block_override", params)
        with self.assertRaises(TypeError):
            evaluate_windows_candidate(self.cfg(), self.cand("203.0.113.10"),
                                       explicit_block_override=True)  # type: ignore

    def test_enforce_always_false_even_enforce_config(self):
        d = evaluate_windows_candidate(self.cfg(), self.cand("203.0.113.10"))
        self.assertEqual(d.action, "monitor_recommend")
        self.assertEqual(d.reason_code, "backend_unqualified_windows_monitor_only")
        self.assertIs(d.enforce, False)
        with self.assertRaises(ValueError):
            WindowsMonitorDecision("monitor_recommend", "x",
                                   self.cand("203.0.113.10"), enforce=True)

    def test_allowlist_protected_admin_always_win(self):
        cfg = self.cfg(allowlist_cidrs=["203.0.113.0/24"])
        cases = [
            (evaluate_windows_candidate(cfg, self.cand("203.0.113.10")),
             "allowlisted"),
            (evaluate_windows_candidate(self.cfg(), self.cand("100.64.1.1")),
             "protected_range"),
            (evaluate_windows_candidate(
                self.cfg(), self.cand("198.51.100.7"),
                admin_lockout_ips=frozenset({"198.51.100.7"})),
             "admin_lockout_protected"),
            (evaluate_windows_candidate(
                self.cfg(), self.cand("198.51.100.8"),
                own_ips=frozenset({"198.51.100.8"})),
             "admin_lockout_protected"),
        ]
        for decision, reason in cases:
            self.assertEqual((decision.action, decision.reason_code),
                             ("refuse", reason))
            self.assertIs(decision.enforce, False)

    def test_subtract_protected(self):
        kept, refused = subtract_protected(
            self.cfg(allowlist_cidrs=["203.0.113.10/32"]),
            [self.cand("203.0.113.10"), self.cand("198.51.100.7")])
        self.assertEqual([d.candidate.peer_ip for d in kept], ["198.51.100.7"])
        self.assertEqual([d.candidate.peer_ip for d in refused], ["203.0.113.10"])


class RegistryTests(unittest.TestCase):
    def test_windows_flags_off_no_enforce_sysmon_unsupported(self):
        for flag in ("cap.windows.sysmon_builtin", "cap.windows.wfp_expiry",
                     "cap.windows.effective_policy"):
            self.assertIs(CAPABILITY_FLAGS[flag], False)
            self.assertFalse(capability_enabled(flag))
        win = [e for e in REGISTRY if e.platform == "windows"]
        self.assertGreaterEqual(len(win), 9)
        self.assertTrue(all(e.state != "enforce" for e in REGISTRY))
        sysmon = [e for e in win if e.source_id == "windows.sysmon"][0]
        self.assertEqual(sysmon.state, "unsupported")
        ids = [e.source_id for e in REGISTRY]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
