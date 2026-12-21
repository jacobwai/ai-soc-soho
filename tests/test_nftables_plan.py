# SPDX-License-Identifier: AGPL-3.0-only
import inspect
import unittest

import ai_soc.hardening.nftables_plan as nft
from ai_soc.hardening.nftables_plan import (
    CommandPlan, NftPlanError, apply_plan, check_plan, refresh_plan,
    remove_plan, rollback_plan, setup_plan, verify_plan,
)


class T(unittest.TestCase):
    def test_planner_argv_only_no_execution(self):
        src = inspect.getsource(nft)
        for banned in ("import subprocess", "os.system", "Popen(", "exec(", "eval("):
            self.assertNotIn(banned, src)
        self.assertFalse(hasattr(CommandPlan, "render"))  # no shell string
        for plan in setup_plan() + verify_plan() + rollback_plan():
            self.assertIsInstance(plan.argv, tuple)
            self.assertFalse(plan.executes)
            self.assertTrue(plan.dry_run)
            self.assertEqual(plan.argv[0], "nft")
            self.assertNotIn("flush", plan.argv)
            if plan.stdin_payload:
                self.assertNotIn("flush", plan.stdin_payload.split())

    def test_setup_atomic_separate_interval_timeout_sets(self):
        plans = setup_plan()
        self.assertEqual(len(plans), 1)  # one atomic nft -f transaction
        plan = plans[0]
        self.assertEqual(plan.argv, ("nft", "-f", "-"))
        payload = plan.stdin_payload
        self.assertIn("add table inet ai_soc", payload)
        self.assertIn("blocked4 { type ipv4_addr; flags interval, timeout; }", payload)
        self.assertIn("blocked6 { type ipv6_addr; flags interval, timeout; }", payload)
        self.assertIn("ip saddr @blocked4", payload)
        self.assertIn("ip6 saddr @blocked6", payload)

    def test_apply_atomic_timed_element(self):
        a = apply_plan("203.0.113.9", 300)
        self.assertEqual(a.argv, ("nft", "-f", "-"))
        self.assertIn("blocked4 { 203.0.113.9 timeout 300s }", a.stdin_payload)
        b = apply_plan("2001:db8::1", 60)
        self.assertIn("blocked6 { 2001:db8::1 timeout 60s }", b.stdin_payload)

    def test_protected_refused(self):
        for peer in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1",
                     "::1", "fe80::1", "::ffff:10.0.0.1",
                     "::ffff:203.0.113.9",  # mapped form refused outright
                     "0.0.0.0", "::",  # unspecified / /0 host form
                     "224.0.0.1", "ff02::1",  # multicast
                     "255.255.255.255"):  # broadcast
            with self.assertRaises(NftPlanError, msg=peer):
                apply_plan(peer, 60)

    def test_bad_peer_shapes_refused(self):
        for peer in ("203.0.113.9;rm", "$(id)", "203.0.113.9/32",
                     "0.0.0.0/0", "::/0", "fe80::1%eth0",  # zone
                     "2001:db8::1%1", "-203.0.113.9", "--help",
                     " 203.0.113.9", "203.0.113.9 ", "", None, 123):
            with self.assertRaises(NftPlanError, msg=repr(peer)):
                apply_plan(peer, 60)

    def test_local_gateway_dns_inputs_refused(self):
        local = ("198.51.100.1", "198.51.100.53", "2001:db8::53")
        for peer in local:
            with self.assertRaises(NftPlanError, msg=peer):
                apply_plan(peer, 60, extra_protected=local)
        # Mapped local entry still protects the embedded IPv4.
        with self.assertRaises(NftPlanError):
            apply_plan("198.51.100.1", 60,
                       extra_protected=("::ffff:198.51.100.1",))
        # Malformed protected input fails closed, never silently ignored.
        with self.assertRaises(NftPlanError):
            apply_plan("203.0.113.9", 60, extra_protected=("-x",))
        # Unrelated peer still plans fine with local inputs supplied.
        self.assertIn("203.0.113.9",
                      apply_plan("203.0.113.9", 60,
                                 extra_protected=local).stdin_payload)

    def test_ttl_bounds(self):
        for ttl in (0, 301, True, "60"):
            with self.assertRaises(NftPlanError):
                apply_plan("203.0.113.9", ttl)

    def test_enforce_refused_flag_off(self):
        with self.assertRaises(NftPlanError):
            apply_plan("203.0.113.9", 60, mode="enforce")
        with self.assertRaises(NftPlanError):
            setup_plan(mode="enforce")
        with self.assertRaises(NftPlanError):
            refresh_plan("203.0.113.9", 60, mode="enforce")

    def test_refresh_delete_then_add_enoent_noop(self):
        plans = refresh_plan("203.0.113.9", 120)
        self.assertEqual([p.purpose for p in plans],
                         ["refresh_delete_first", "refresh_add_timed_element"])
        self.assertEqual(plans[0].on_error, "noop_if_enoent")
        self.assertIn("delete element inet ai_soc blocked4 { 203.0.113.9 }",
                      plans[0].stdin_payload)
        self.assertEqual(plans[1].on_error, "fail")
        self.assertIn("timeout 120s", plans[1].stdin_payload)

    def test_remove_never_gated(self):
        plan = remove_plan("203.0.113.9", mode="enforce")
        self.assertEqual(plan.purpose, "remove_element")
        self.assertEqual(plan.on_error, "noop_if_enoent")

    def test_rollback_destroy_own_table_only(self):
        plans = rollback_plan()
        self.assertEqual(len(plans), 1)
        self.assertIn("destroy table inet ai_soc", plans[0].stdin_payload)
        self.assertNotIn("flush", plans[0].stdin_payload.split())
        self.assertNotIn("delete table", plans[0].stdin_payload)

    def test_hardcoded_names_and_flush_forbidden(self):
        # No caller-supplied table/set/chain parameter exists.
        for fn in (setup_plan, apply_plan, remove_plan, rollback_plan):
            params = inspect.signature(fn).parameters
            for name in ("table", "set_name", "chain", "family"):
                self.assertNotIn(name, params)
        with self.assertRaises(NftPlanError):
            CommandPlan("x", ("nft", "flush", "ruleset"))
        with self.assertRaises(NftPlanError):
            CommandPlan("x", ("nft", "-f", "-"),
                        stdin_payload="flush ruleset\nadd table inet ai_soc\n")
        with self.assertRaises(NftPlanError):
            CommandPlan("x", ("sh", "-c", "nft list ruleset"))

    def test_check_plan_syntax_only(self):
        plan = check_plan()
        self.assertEqual(plan.argv, ("nft", "-c", "-f", "-"))
        self.assertIn("interval, timeout", plan.stdin_payload)
        self.assertFalse(plan.executes)


if __name__ == "__main__":
    unittest.main()
