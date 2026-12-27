# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from ai_soc.probes.macos_coverage import (
    ES_REQUIRED, analyze_eslogger, analyze_listeners,
    analyze_persistence, analyze_unified, build_evidence,
    lint_macos_claims, resolve_es_truth, validate_es_evidence)


def rec(msg, ts="2026-12-27T00:00:00Z"):
    return {"eventMessage": msg, "timestamp": ts, "traceID": "1"}


class UnifiedTests(unittest.TestCase):
    def test_redacted_peer_user_counted_never_eligible(self):
        out = analyze_unified([rec(
            "Failed password for <private> from <private> port 22")])
        self.assertEqual(out["state"], "partial")
        self.assertEqual(out["peer_redacted"], 1)
        self.assertEqual(out["user_redacted"], 1)
        self.assertEqual(out["block_eligible"], 0)

    def test_present_peer_is_forgeable_only(self):
        out = analyze_unified([rec(
            "Failed password for bob from 203.0.113.9 port 22")])
        self.assertEqual(out["peer_present_forgeable"], 1)
        self.assertEqual(out["block_eligible"], 0)

    def test_absent_peer_and_malformed_loss_signal(self):
        out = analyze_unified([rec("login failed"), {"nope": 1}, "x"])
        self.assertEqual(out["peer_absent"], 1)
        self.assertEqual(out["malformed"], 2)
        self.assertFalse(out["loss_signal_visible"])


class CoverageTests(unittest.TestCase):
    def test_eslogger_always_unsupported(self):
        out = analyze_eslogger([{"event_type": 9}])
        self.assertEqual(out["state"], "unsupported")
        self.assertFalse(out["execution_coverage_claim"])

    def test_persistence_per_user_missing(self):
        out = analyze_persistence(
            [{"kind": "launch_agent", "name": "a", "scope": "user:alice"},
             {"kind": "launch_daemon", "name": "b", "scope": "system"},
             {"kind": "bogus", "name": "c"}],
            users_expected=["alice", "bob"])
        self.assertEqual(out["state"], "partial")
        self.assertEqual(out["users_missing"], ["bob"])
        self.assertFalse(out["per_user_complete"])
        self.assertIn("login_item", out["kinds_missing"])

    def test_listeners_partial_unattributed(self):
        out = analyze_listeners([{"port": 22, "process": "sshd"},
                                 {"port": 80}])
        self.assertEqual(out["state"], "partial")
        self.assertEqual(out["process_unattributed"], 1)


class EsEvidenceTests(unittest.TestCase):
    def full(self):
        ev = {k: "x" for k in ES_REQUIRED}
        ev.update({"macos_builds_tested": ["26.2"],
                   "event_types": ["exec"],
                   "revoke_degrades_visibly": True,
                   "client_connected": True, "notify_only": True,
                   "system_extension": True})
        return ev

    def test_complete_is_review_only_flag_off(self):
        out = validate_es_evidence(self.full())
        self.assertTrue(out["complete"])
        self.assertFalse(out["flag"])
        self.assertFalse(out["enables_blocking"])

    def test_missing_and_eslogger_only_rejected(self):
        self.assertFalse(validate_es_evidence({})["complete"])
        ev = self.full(); ev["eslogger_only"] = True
        out = validate_es_evidence(ev)
        self.assertFalse(out["complete"])
        self.assertIn("eslogger_or_external_never_qualifies", out["problems"])

    def test_wrong_types_missing(self):
        ev = self.full(); ev["team_id"] = 123; ev["event_types"] = []
        out = validate_es_evidence(ev)
        self.assertIn("team_id", out["missing"])
        self.assertIn("event_types", out["missing"])


class EvidenceTests(unittest.TestCase):
    def test_build_evidence_flags_off(self):
        out = build_evidence(unified_records=[rec("login failed")],
                             build_id="macos-26.2-test")
        self.assertFalse(any(out["flags"].values()))
        self.assertEqual(out["block_eligible"], 0)
        self.assertEqual(out["signals"]["outbound_attribution"]["state"],
                         "unsupported")
        self.assertEqual(out["verdict"],
                         "insufficient_evidence_flags_stay_off")


class QwenMustFixTests(unittest.TestCase):
    def full(self):
        return EsEvidenceTests().full()

    def test_es_truth_gate_auth_external_disconnected(self):
        ev = self.full(); ev["event_types"] = ["ES_EVENT_TYPE_AUTH_EXEC"]
        self.assertIn("es_auth_events_rejected",
                      validate_es_evidence(ev)["problems"])
        ev = self.full(); ev["source"] = "external"
        self.assertFalse(validate_es_evidence(ev)["complete"])
        ev = self.full(); ev["client_connected"] = False
        out = resolve_es_truth(ev)
        self.assertFalse(out["truth_gate_complete"])
        self.assertFalse(out["app_es_coverage"])
        self.assertFalse(resolve_es_truth(self.full())["app_es_coverage"])

    def test_flag_off_inertness_no_spawn_client(self):
        import pathlib
        src = pathlib.Path("src/ai_soc/probes/macos_coverage.py").read_text()
        for bad in ("import subprocess", "import socket", "import ctypes",
                    "os.system", "Popen("):
            self.assertNotIn(bad, src)
        out = build_evidence()
        self.assertFalse(out["inertness"]["spawns_processes"])
        self.assertFalse(out["inertness"]["creates_es_client"])

    def test_attribution_nullable_no_pid_join(self):
        r = rec("Failed password for <private> from <private> port 22")
        r["processID"] = 4242
        out = analyze_unified([r])
        ev = out["auth_events"][0]
        self.assertIsNone(ev["peer_ip"]); self.assertIsNone(ev["user"])
        self.assertIsNone(ev["pid"]); self.assertFalse(out["pid_join"])
        self.assertEqual(out["attribution_suppressed"], 1)

    def test_per_user_uid_isolation(self):
        out = analyze_persistence(
            [{"kind": "launch_agent", "name": "a", "uid": 501},
             {"kind": "launch_agent", "name": "b", "uid": 502},
             {"kind": "launch_agent", "name": "c"}],
            users_expected=[501, 502, 503])
        self.assertEqual(out["by_uid"], {"501": 1, "502": 1})
        self.assertEqual(out["users_missing"], ["503"])
        self.assertEqual(out["malformed"], 1)
        self.assertFalse(out["uid_isolated"])

    def test_persistence_tristate_disabled_canary(self):
        out = analyze_persistence([
            {"kind": "launch_agent", "name": "a", "uid": 501,
             "Disabled": True, "loaded": True},
            {"kind": "launch_agent", "name": "canary", "uid": 501,
             "canary": True, "execution_observed": True},
            {"kind": "login_item", "name": "b", "uid": 501,
             "enabled": True, "execution_observed": True}])
        self.assertEqual(out["disabled_honoured"], 1)
        self.assertEqual(out["tri_state"]["enabled"]["false"], 1)
        self.assertEqual(out["tri_state"]["loaded"]["unknown"], 2)
        self.assertEqual(out["canaries_not_execution"], 1)
        self.assertEqual(out["execution_observed"], 1)

    def test_wording_lint(self):
        self.assertTrue(lint_macos_claims("macOS full coverage, ES active"))
        self.assertEqual(lint_macos_claims(
            "macOS partial-monitor only, flags off"), [])


if __name__ == "__main__":
    unittest.main()
