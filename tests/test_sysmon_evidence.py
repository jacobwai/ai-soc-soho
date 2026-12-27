# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from ai_soc.collectors.registry import capability_enabled
from ai_soc.probes.sysmon_evidence import (
    EDITION_MATRIX, analyze_loss_observations, analyze_sysmon_events,
    config_sha256, parse_sysmon_xml, parse_sysmon_xml_result,
    validate_sysmon_evidence)

def xml(eid, data, channel="Microsoft-Windows-Sysmon/Operational"):
    rows = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return (f'<Event><System><EventID>{eid}</EventID>'
            f'<Channel>{channel}</Channel></System>'
            f'<EventData>{rows}</EventData></Event>')

FULL = dict(edition="Pro", build="26100", ubr=2605, architecture="x64",
            edition_matrix_status="VERIFIED",
            enablement_mechanism="documented", consent_record="yes",
            rollback_record="yes", licence_terms="recorded",
            coexistence_standalone="tested",
            source_attribution=dict(provider="Microsoft-Windows-Sysmon",
                channel="Microsoft-Windows-Sysmon/Operational",
                service_name="Sysmon64", binary_path="C:/Windows/Sysmon64.exe",
                signer="Microsoft", install_source="builtin"),
            standalone_conflict="none",
            config_hash="a" * 64, expected_config_hash="a" * 64,
            config_hash_algorithm="sha256",
            config_hash_provenance="operator recorded at enablement",
            channel_present=True, channel_max_size_mb=64,
            event_coverage_states={str(i): "ALL" for i in (1, 3, 11, 12, 13)},
            default_config_claims={str(i): "UNKNOWN" for i in (1, 3, 11, 12, 13)},
            loss_signal="record gap",
            loss_states_tested=["BOOKMARK_GAP", "CHANNEL_CLEARED",
                "ACCESS_DENIED", "ACTIVE_QUIET", "CLOCK_REGRESSION"],
            service_state_signal="stopped",
            benign_fixture_seconds=30)

class SysmonEvidence(unittest.TestCase):
    def test_flag_off(self):
        self.assertFalse(capability_enabled("cap.windows.sysmon_builtin"))

    def test_parse_no_command_line(self):
        r = parse_sysmon_xml(xml(1, {"Image": "a.exe",
            "CommandLine": "secret", "ParentCommandLine": "secret2"}))
        self.assertEqual(r["fields"], {"Image": "a.exe"})
        self.assertNotIn("secret", str(r))
        self.assertEqual(r["block_eligible"], 0)

    def test_network_inferred(self):
        r = parse_sysmon_xml(xml(3, {"DestinationIp": "203.0.113.9",
                                     "DestinationPort": "443"}))
        self.assertEqual(r["peer_trust_class"], "inferred")

    def test_quarantine(self):
        self.assertIsNone(parse_sysmon_xml(xml(1, {}, channel="Security")))
        self.assertIsNone(parse_sysmon_xml(xml(99, {})))
        self.assertIsNone(parse_sysmon_xml("<!DOCTYPE x>" + xml(1, {})))
        dup = xml(1, {"Image": "a"}).replace("</EventData>",
              '<Data Name="Image">b</Data></EventData>')
        self.assertIsNone(parse_sysmon_xml(dup))

    def test_analyze_coverage(self):
        a = analyze_sysmon_events([xml(i, {}) for i in (1, 3, 11, 12, 13)]
                                  + ["junk"])
        self.assertEqual((a["parsed"], a["quarantined"]), (5, 1))
        self.assertEqual(a["missing_event_ids"], [])

    def test_validator_complete_still_off(self):
        v = validate_sysmon_evidence(FULL)
        self.assertTrue(v["complete_for_human_review"])
        self.assertFalse(v["flag_enabled"]); self.assertEqual(v["state"],
                                                              "unsupported")

    def test_validator_gaps(self):
        v = validate_sysmon_evidence({**FULL, "edition": "",
            "config_hash": "xyz", "benign_fixture_seconds": 61,
            "standalone_download_required": True,
            "event_coverage_states": {"1": "ALL"}})
        self.assertFalse(v["complete_for_human_review"])
        self.assertIn("edition", v["missing"])
        self.assertIn("not_builtin_download_required", v["problems"])
        self.assertIn("event_3_coverage_unknown", v["problems"])

    def test_matrix_unverified_default_home_server(self):
        self.assertEqual(EDITION_MATRIX["Home"], "UNVERIFIED")
        self.assertEqual(EDITION_MATRIX["Server Standard"], "UNVERIFIED")
        v = validate_sysmon_evidence({**FULL, "edition": "Home",
            "edition_matrix_status": "UNVERIFIED"})
        self.assertIn("edition_build_ubr_unverified", v["problems"])
        self.assertEqual(v["edition_matrix"]["Pro"], "UNVERIFIED")
        v2 = validate_sysmon_evidence(FULL)
        self.assertEqual(v2["edition_matrix"]["Pro"], "VERIFIED")
        self.assertEqual(v2["edition_matrix"]["Home"], "UNVERIFIED")
        self.assertEqual(v2["scope"]["ubr"], 2605)

    def test_attribution_tuple_and_conflict(self):
        v = validate_sysmon_evidence({**FULL,
            "source_attribution": ("p", "wrong", "s", "b", "sig", "standalone"),
            "standalone_conflict": "present"})
        self.assertIn("source_attribution_channel_mismatch", v["problems"])
        self.assertIn("source_not_builtin", v["problems"])
        self.assertIn("standalone_conflict_unresolved", v["problems"])

    def test_config_drift_tamper(self):
        v = validate_sysmon_evidence({**FULL, "config_hash": "b" * 64})
        self.assertTrue(v["config_drift"])
        self.assertTrue(v["config_tamper_suspected"])
        v2 = validate_sysmon_evidence({**FULL, "config_hash": "b" * 64,
            "config_change_record": "approved change 42"})
        self.assertFalse(v2["config_tamper_suspected"])
        self.assertIn("config_drift", v2["problems"])

    def test_coverage_states_and_default_claims(self):
        v = validate_sysmon_evidence({**FULL,
            "event_coverage_states": {"1": "FILTERED", "3": "NONE",
                "11": "UNKNOWN", "12": "ALL", "13": "ALL"},
            "default_config_claims": {"1": "ALL"}})
        self.assertIn("event_1_filtered_without_filter_record", v["problems"])
        self.assertIn("event_3_coverage_none", v["problems"])
        self.assertIn("event_1_default_all_claim_unproven", v["problems"])

    def test_parser_version_quarantine_commandline(self):
        r = parse_sysmon_xml_result(xml(1, {"CommandLine": "secret"}))
        self.assertEqual(r["parser_version"], "1.1")
        self.assertEqual(r["command_line_state"], "NOT_EVALUABLE")
        self.assertNotIn("secret", str(r))
        q = parse_sysmon_xml_result("junk")
        self.assertEqual((q["status"], q["quarantine_reason"]),
                         ("quarantined", "malformed_xml"))
        a = analyze_sysmon_events(["junk", xml(99, {})])
        self.assertEqual(a["quarantine_reasons"],
                         {"malformed_xml": 1, "unknown_event_id": 1})

    def test_loss_states(self):
        self.assertEqual(analyze_loss_observations(
            {"bookmark_record_id": 10, "next_record_id": 15})["loss_states"],
            ["BOOKMARK_GAP"])
        self.assertIn("CHANNEL_CLEARED", analyze_loss_observations(
            {"channel_cleared": True})["loss_states"])
        self.assertIn("ACCESS_DENIED", analyze_loss_observations(
            {"access_denied": True})["loss_states"])
        q = analyze_loss_observations({"heartbeat_active": True})
        self.assertEqual(q["loss_states"], ["ACTIVE_QUIET"])
        self.assertFalse(q["degraded"])
        self.assertIn("CLOCK_REGRESSION", analyze_loss_observations(
            {"previous_time": 200, "current_time": 100})["loss_states"])

    def test_config_hash(self):
        self.assertEqual(len(config_sha256("<Sysmon/>")), 64)

if __name__ == "__main__":
    unittest.main()
