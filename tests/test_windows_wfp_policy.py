# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from ai_soc.probes.windows_wfp_policy import (
    FLAGS, FAULTS, POLICY_CASES, PersistedIntent, SupervisedLease,
    analyze_effective_policy, analyze_wfp_arbitration,
    canonical_plan_hash, enforce_allowed, protected_subtract_plan,
    reconcile_intents, reconcile_leases, validate_expiry_evidence,
    validate_policy_evidence, validate_v4_v11)

EXP = dict(edition="Pro", build=26200, ubr=1234,
           mechanism="wfp_dynamic_session", deadline_seconds=300,
           deadline_proven=True, faults_tested=list(FAULTS),
           intended_blocked=True, unrelated_reachable=True,
           existing_session_preserved=True, management_intact=True,
           effective_readback=True, persisted_intent_proven=True,
           deterministic_keys_proven=True, dynamic_only_proven=True,
           reaper_reconcile_proven=True, rollback_record="r")
POL = dict(edition="Pro", build=26200, ubr=1234,
           cases_tested=list(POLICY_CASES), allowlist_subtractive=True,
           explicit_block_override_absent=True,
           bypass_nullification_detected=True, merge_accounted=True,
           wfp_arbitration_proven=True,
           protected_subtract_last_proven=True, nla_profile_proven=True,
           enforce_recheck_proven=True,
           plan_hash_deterministic_proven=True, rollback_record="r")

class V4V11(unittest.TestCase):
    def test_complete_both_flags_off_enforce_false(self):
        v = validate_v4_v11(EXP, POL)
        self.assertTrue(v["complete"]); self.assertFalse(v["enforce"])
        self.assertTrue(v["flags_off"])
    def test_supervised_lease_only_not_hard_expiry(self):
        v = validate_expiry_evidence({**EXP, "mechanism": "supervised_lease_only"})
        self.assertFalse(v["complete"])
    def test_session_death_only_rejected(self):
        v = validate_expiry_evidence({**EXP, "session_death_only": True})
        self.assertIn("dynamic_session_death_is_not_a_deadline", v["problems"])
    def test_fault_matrix_and_deadline_bounds(self):
        self.assertFalse(validate_expiry_evidence(
            {**EXP, "faults_tested": ["kill_agent"]})["complete"])
        self.assertFalse(validate_expiry_evidence(
            {**EXP, "deadline_seconds": 301})["complete"])
    def test_policy_matrix_incomplete(self):
        self.assertFalse(validate_policy_evidence(
            {**POL, "cases_tested": []})["complete"])
    def test_scope_mismatch(self):
        self.assertFalse(validate_v4_v11(EXP, {**POL, "ubr": 9})["complete"])
    def test_block_beats_allow_bypass_beats_block(self):
        r = analyze_effective_policy([{"action": "allow"}, {"action": "block"}])
        self.assertEqual(r["winner"], "block"); self.assertTrue(r["allow_overridden"])
        r = analyze_effective_policy([{"action": "block"},
            {"action": "bypass", "authenticated_bypass": True}])
        self.assertEqual(r["winner"], "bypass"); self.assertTrue(r["block_nullified"])
    def test_merge_off_ignores_local_and_profile(self):
        r = analyze_effective_policy([{"action": "block", "source": "local"}],
                                     allow_local_merge=False)
        self.assertEqual(r["winner"], "default")
        r = analyze_effective_policy(
            [{"action": "block", "profile": "public"}], profile="private")
        self.assertEqual(r["winner"], "default")
    def test_protected_subtract_mapped_and_64(self):
        p = protected_subtract_plan(
            ["8.8.8.8", "::ffff:127.0.0.1", "2001:db8:1::5", "bad%eth0"],
            protected=["2001:db8:1::/64"], gateway_dns=["8.8.8.8"])
        self.assertEqual(p["kept"], []); self.assertEqual(len(p["refused"]), 4)
        self.assertFalse(p["executes"])
    def test_lease_reconcile_overdue_removal_ungated(self):
        leases = [SupervisedLease("8.8.4.4", 22, 100.0),
                  SupervisedLease("8.8.8.8", None, 999.0)]
        r = reconcile_leases(leases, now=200.0)
        self.assertEqual(len(r["removals"]), 1); self.assertEqual(len(r["live"]), 1)
        self.assertTrue(r["removal_never_gated"])

def _intent(**kw):
    base = dict(peer="8.8.8.8", port=22, profile_category="public",
                nla_profile_id="nla-net-1", created_wall=1000.0,
                deadline_wall=1300.0, created_monotonic=50.0,
                deadline_monotonic=350.0, boot_id="boot-1")
    return PersistedIntent(**{**base, **kw})

class QwenMustFixes(unittest.TestCase):
    def test_intent_deterministic_keys_dual_clock_boot(self):
        a, b = _intent(), _intent(created_wall=1001.0, deadline_wall=1301.0,
                                  created_monotonic=51.0,
                                  deadline_monotonic=351.0)
        self.assertEqual(a.intent_key, b.intent_key)  # retry dedupes
        self.assertEqual(PersistedIntent.from_record(a.to_record()), a)
        self.assertIn("boot_changed", a.due_reasons(
            now_wall=1001.0, now_monotonic=1.0, boot_id="boot-2"))
        self.assertIn("monotonic_deadline", a.due_reasons(
            now_wall=1001.0, now_monotonic=350.0, boot_id="boot-1"))
        with self.assertRaises(ValueError):
            PersistedIntent.from_record({**a.to_record(), "peer": "8.8.4.4"})
    def test_dynamic_only_rejects_persistent_boottime(self):
        for kw in ({"session_type": "persistent"}, {"persistent": True},
                   {"boottime": True}):
            with self.assertRaises(ValueError):
                _intent(**kw)
        v = validate_expiry_evidence({**EXP, "persistent": True})
        self.assertFalse(v["complete"])
    def test_reaper_missed_deadline_and_expiry_early(self):
        a, b = _intent(), _intent(peer="8.8.4.4")
        r = reconcile_intents(
            [a, b], now_wall=1400.0, now_monotonic=400.0, boot_id="boot-1",
            observed_present={a.intent_key: True, b.intent_key: False})
        self.assertEqual([x["reason"] for x in r["removals"]],
                         ["missed_deadline"])
        self.assertEqual(len(r["expired"]), 1)
        r = reconcile_intents([a], now_wall=1100.0, now_monotonic=150.0,
                              boot_id="boot-1",
                              observed_present={a.intent_key: False})
        self.assertEqual(r["expiry_early"][0]["reason"], "expiry_early")
        self.assertFalse(r["expiry_early"][0]["reapply"])
        self.assertEqual(r["removals"], [])
    def test_wfp_arbitration_sublayer_filter_callout(self):
        block = {"name": "ours", "sublayer_weight": 10,
                 "filter_weight": 100, "action": "block",
                 "terminating": True}
        permit = {"name": "other", "sublayer_weight": 5,
                  "filter_weight": 999, "action": "permit",
                  "terminating": True}
        self.assertEqual(analyze_wfp_arbitration(
            [permit, block])["winner"], "block")
        callout = {"name": "av", "sublayer_weight": 20,
                   "filter_weight": 1, "action": "callout",
                   "terminating": False}
        r = analyze_wfp_arbitration([block, callout])
        self.assertTrue(r["indeterminate"])
        tie = {**permit, "sublayer_weight": 10, "filter_weight": 100}
        self.assertTrue(analyze_wfp_arbitration(
            [block, tie])["indeterminate"])
        low_callout = {**callout, "sublayer_weight": 1}
        self.assertEqual(analyze_wfp_arbitration(
            [block, low_callout])["winner"], "block")
    def test_protected_subtract_last_intersecting_rejected_wholly(self):
        p = protected_subtract_plan(["8.8.8.0/24", "1.1.1.1"],
                                    protected=["8.8.8.8/32"])
        self.assertEqual([k["peer"] for k in p["kept"]], ["1.1.1.1"])
        self.assertEqual(p["subtract_stage"], "last_before_apply")
        q = protected_subtract_plan(["1.1.1.1", "8.8.8.0/24"],
                                    protected=["8.8.8.8"])
        self.assertEqual(p["plan_hash"], q["plan_hash"])  # order-free
    def test_plan_hash_canonical_inputs(self):
        self.assertEqual(
            canonical_plan_hash({"b": ["8.8.8.8/32", "1.1.1.1"], "a": 1}),
            canonical_plan_hash({"a": 1, "b": ["1.1.1.1", "8.8.8.8/32"]}))
        with self.assertRaises(ValueError):
            canonical_plan_hash({"x": float("nan")})
    def _gate(self, **over):
        intent = _intent()
        kw = dict(flags={f: True for f in FLAGS}, expiry_evidence=EXP,
                  policy_evidence=POL, mode="enforce", intent=intent,
                  current_scope={"edition": "Pro", "build": 26200,
                                 "ubr": 1234},
                  current_nla_profile_id="nla-net-1",
                  current_profile_category="public",
                  arbitration=analyze_wfp_arbitration([{
                      "name": "ours", "sublayer_weight": 10,
                      "filter_weight": 1, "action": "block",
                      "terminating": True}]),
                  protected_plan=protected_subtract_plan(
                      ["8.8.8.8"], protected=["10.0.0.0/8"]),
                  now_wall=1100.0, now_monotonic=150.0, boot_id="boot-1")
        return enforce_allowed(**{**kw, **over})
    def test_enforce_allowed_both_flags_validated_recheck(self):
        self.assertTrue(self._gate()["allowed"])
        self.assertFalse(self._gate(
            flags={FLAGS[0]: True, FLAGS[1]: False})["allowed"])
        self.assertFalse(self._gate(mode="dry_run")["allowed"])
        self.assertFalse(self._gate(
            expiry_evidence={**EXP, "deadline_proven": False})["allowed"])
    def test_enforce_recheck_nla_arbitration_protected(self):
        r = self._gate(current_nla_profile_id="nla-other-network")
        self.assertIn("nla_profile_changed", r["reasons"])
        r = self._gate(arbitration={"winner": "indeterminate",
                                    "indeterminate": True})
        self.assertFalse(r["allowed"])
        r = self._gate(protected_plan=protected_subtract_plan(
            ["8.8.8.8"], protected=["8.8.8.8"]))
        self.assertIn("peer_not_kept_after_protected_subtraction",
                      r["reasons"])
        r = self._gate(now_wall=1400.0, now_monotonic=400.0)
        self.assertIn("intent_due_or_boot_changed", r["reasons"])


if __name__ == "__main__":
    unittest.main()
