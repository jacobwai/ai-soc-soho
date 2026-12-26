# SPDX-License-Identifier: AGPL-3.0-only
import inspect
import unittest

import ai_soc.hardening.firewalld_plan as fwd
import ai_soc.hardening.ufw_plan as ufw
from ai_soc.hardening.linux_fw_plan import FwCommandPlan, FwPlanError

FORBIDDEN = ("--permanent", "--reload", "--complete-reload",
             "--runtime-to-permanent", "--panic-on", "reset", "disable",
             "enable", "flush", "allow", "--force")
BAD_PEERS = ("127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "::1",
             "fe80::1", "::ffff:203.0.113.9", "0.0.0.0", "::",
             "224.0.0.1", "ff02::1", "255.255.255.255",
             "203.0.113.9/32", "0.0.0.0/0", "::/0", "fe80::1%eth0",
             "-203.0.113.9", "--permanent", "203.0.113.9;rm",
             " 203.0.113.9", "", None, 123,
             # Leading-zero (octal-ambiguous) and non-canonical forms:
             # one peer must have exactly one textual identity.
             "203.000.113.009", "0203.0.113.9", "203.0.113.09",
             "2001:0db8::1", "2001:DB8::1",
             "2001:db8:0000:0000:0000:0000:0000:0001")


class T(unittest.TestCase):
    def test_planners_argv_only_no_execution(self):
        for mod in (fwd, ufw):
            src = inspect.getsource(mod)
            for banned in ("import subprocess", "os.system", "Popen(",
                           "exec(", "eval("):
                self.assertNotIn(banned, src)
        self.assertFalse(hasattr(FwCommandPlan, "render"))
        plans = (fwd.setup_plan() + fwd.verify_plan() + ufw.setup_plan()
                 + ufw.verify_plan()
                 + fwd.rollback_plan(["203.0.113.9"])
                 + ufw.rollback_plan(["203.0.113.9"]))
        for plan in plans:
            self.assertIsInstance(plan.argv, tuple)
            self.assertFalse(plan.executes)
            self.assertTrue(plan.dry_run)
            for token in FORBIDDEN:
                self.assertNotIn(token, plan.argv)

    def test_firewalld_runtime_rich_rule_timeout(self):
        plan = fwd.apply_plan("203.0.113.9", 300)
        self.assertEqual(plan.backend, "firewalld")
        self.assertEqual(plan.argv[0], "firewall-cmd")
        self.assertIn('--add-rich-rule=rule family="ipv4" '
                      'source address="203.0.113.9" drop', plan.argv)
        self.assertIn("--timeout=300", plan.argv)
        self.assertNotIn("--permanent", plan.argv)
        self.assertFalse(plan.requires_supervised_expiry)  # native TTL
        v6 = fwd.apply_plan("2001:db8::1", 60, port=22)
        self.assertIn('family="ipv6"', v6.argv[1])
        self.assertIn('port port="22" protocol="tcp"', v6.argv[1])

    def test_ufw_insert_deny_supervised_expiry_no_native_ttl(self):
        plan = ufw.apply_plan("203.0.113.9", 300)
        self.assertEqual(plan.backend, "ufw")
        self.assertEqual(plan.argv[:3], ("ufw", "insert", "1"))
        self.assertEqual(plan.argv[3:9],
                         ("deny", "in", "from", "203.0.113.9", "to", "any"))
        self.assertEqual(plan.argv[-2:],
                         ("comment", "ai-soc-owned:203.0.113.9:any"))
        # No native TTL: supervised expiry metadata is mandatory.
        self.assertTrue(plan.requires_supervised_expiry)
        self.assertEqual(plan.supervised_expiry_seconds, 300)
        svc = ufw.apply_plan("2001:db8::1", 60, port=22)
        self.assertIn("2001:db8::1", svc.argv)
        self.assertIn("22", svc.argv)
        self.assertEqual(svc.supervised_expiry_seconds, 60)

    def test_protected_and_bad_peers_refused_both_backends(self):
        for peer in BAD_PEERS:
            for mod in (fwd, ufw):
                with self.assertRaises(FwPlanError, msg=f"{mod.__name__} {peer!r}"):
                    mod.apply_plan(peer, 60)

    def test_local_gateway_dns_refused_both_backends(self):
        local = ("198.51.100.1", "198.51.100.53")
        for mod in (fwd, ufw):
            for peer in local:
                with self.assertRaises(FwPlanError):
                    mod.apply_plan(peer, 60, extra_protected=local)
            with self.assertRaises(FwPlanError):  # malformed fails closed
                mod.apply_plan("203.0.113.9", 60, extra_protected=("-x",))

    def test_ttl_and_port_bounds_both_backends(self):
        for mod in (fwd, ufw):
            for ttl in (0, 301, True, "60"):
                with self.assertRaises(FwPlanError):
                    mod.apply_plan("203.0.113.9", ttl)
            for port in (0, 65536, True, "22"):
                with self.assertRaises(FwPlanError):
                    mod.apply_plan("203.0.113.9", 60, port=port)

    def test_enforce_refused_flag_off_both_backends(self):
        for mod in (fwd, ufw):
            with self.assertRaises(FwPlanError):
                mod.apply_plan("203.0.113.9", 60, mode="enforce")
            with self.assertRaises(FwPlanError):
                mod.setup_plan(mode="enforce")
            with self.assertRaises(FwPlanError):
                mod.refresh_plan("203.0.113.9", 60, mode="enforce")
            with self.assertRaises(FwPlanError):
                mod.apply_plan("203.0.113.9", 60, mode="bogus")

    def test_refresh_delete_then_add_both_backends(self):
        for mod in (fwd, ufw):
            plans = mod.refresh_plan("203.0.113.9", 120)
            self.assertEqual(len(plans), 2)
            self.assertEqual(plans[0].on_error, "noop_if_enoent")
            self.assertEqual(plans[1].on_error, "fail")
        self.assertIn("--timeout=120", fwd.refresh_plan("203.0.113.9", 120)[1].argv)
        self.assertEqual(ufw.refresh_plan("203.0.113.9", 120)[1]
                         .supervised_expiry_seconds, 120)

    def test_removal_never_gated_exact_own_rule(self):
        f = fwd.remove_plan("203.0.113.9", mode="enforce")
        self.assertIn('--remove-rich-rule=rule family="ipv4" '
                      'source address="203.0.113.9" drop', f.argv)
        self.assertEqual(f.on_error, "noop_if_enoent")
        u = ufw.remove_plan("203.0.113.9", mode="enforce")
        self.assertEqual(u.argv[:2], ("ufw", "delete"))  # by spec, not number
        self.assertIn("203.0.113.9", u.argv)
        self.assertEqual(u.on_error, "noop_if_enoent")
        self.assertFalse(u.requires_supervised_expiry)

    def test_rollback_own_rules_only_empty_is_noop(self):
        self.assertEqual(fwd.rollback_plan(), [])
        self.assertEqual(ufw.rollback_plan(), [])
        for plan in (fwd.rollback_plan(["203.0.113.9", "2001:db8::1"])
                     + ufw.rollback_plan(["203.0.113.9"])):
            for token in FORBIDDEN:
                self.assertNotIn(token, plan.argv)
            self.assertEqual(plan.on_error, "noop_if_enoent")
        with self.assertRaises(FwPlanError):  # protected in rollback list
            fwd.rollback_plan(["127.0.0.1"])
        with self.assertRaises(FwPlanError):
            ufw.rollback_plan(["--force"])

    def test_forbidden_operations_constructor_enforced(self):
        for backend, argv in (
                ("firewalld", ("firewall-cmd", "--permanent", "--add-rich-rule=x")),
                ("firewalld", ("firewall-cmd", "--reload")),
                ("firewalld", ("firewall-cmd", "--runtime-to-permanent")),
                ("ufw", ("ufw", "reset")),
                ("ufw", ("ufw", "--force", "reset")),
                ("ufw", ("ufw", "disable")),
                ("ufw", ("ufw", "reload")),
                ("ufw", ("ufw", "allow", "22")),
                ("ufw", ("firewall-cmd", "status")),  # wrong binary
                ("firewalld", ("sh", "-c", "firewall-cmd --reload"))):
            with self.assertRaises(FwPlanError, msg=str(argv)):
                FwCommandPlan(backend, "x", argv)
        with self.assertRaises(FwPlanError):  # supervised expiry bounds
            FwCommandPlan("ufw", "x", ("ufw", "status"),
                          supervised_expiry_seconds=301,
                          requires_supervised_expiry=True)
        with self.assertRaises(FwPlanError):  # executes never allowed
            FwCommandPlan("ufw", "x", ("ufw", "status"), executes=True)
        with self.assertRaises(FwPlanError):  # dry-run data only
            FwCommandPlan("ufw", "x", ("ufw", "status"), dry_run=False)

    def test_no_caller_scope_parameters(self):
        for mod in (fwd, ufw):
            for fn in (mod.setup_plan, mod.apply_plan, mod.remove_plan,
                       mod.rollback_plan):
                params = inspect.signature(fn).parameters
                for name in ("zone", "table", "chain", "rule", "comment",
                             "position", "permanent"):
                    self.assertNotIn(name, params,
                                     f"{mod.__name__}.{fn.__name__}")

    def test_backends_separate(self):
        self.assertEqual(fwd.apply_plan("203.0.113.9", 60).backend, "firewalld")
        self.assertEqual(ufw.apply_plan("203.0.113.9", 60).backend, "ufw")
        self.assertTrue(all(p.argv[0] == "firewall-cmd"
                            for p in fwd.setup_plan()))
        self.assertTrue(all(p.argv[0] == "ufw" for p in ufw.setup_plan()))

    def test_ufw_unique_comment_incl_peer_delete_exact_spec_comment(self):
        a = ufw.apply_plan("203.0.113.9", 60)
        b = ufw.apply_plan("203.0.113.10", 60)
        svc = ufw.apply_plan("203.0.113.9", 60, port=22)
        self.assertEqual(ufw.comment_for("203.0.113.9"),
                         "ai-soc-owned:203.0.113.9:any")
        self.assertEqual(ufw.comment_for("2001:db8::1", 22),
                         "ai-soc-owned:2001:db8::1:22")
        comments = {a.argv[-1], b.argv[-1], svc.argv[-1]}
        self.assertEqual(len(comments), 3)  # unique per peer+port
        # Delete/refresh/rollback: exact spec AND exact comment, so an
        # operator's identical uncommented deny is never deleted.
        for plan in (ufw.remove_plan("203.0.113.9"),
                     ufw.refresh_plan("203.0.113.9", 60)[0],
                     ufw.rollback_plan(["203.0.113.9"])[0]):
            self.assertEqual(plan.argv, (
                "ufw", "delete", "deny", "in", "from", "203.0.113.9",
                "to", "any", "comment", "ai-soc-owned:203.0.113.9:any"))
        self.assertEqual(
            ufw.remove_plan("203.0.113.9", port=22).argv[-4:],
            ("proto", "tcp", "comment", "ai-soc-owned:203.0.113.9:22"))

    def test_ufw_lease_record_and_reconcile_overdue_dedupe(self):
        lease = ufw.LeaseRecord.from_apply("203.0.113.9", 300,
                                           now=1_000.0, port=22)
        self.assertEqual(lease.expires_at, 1_300.0)
        self.assertEqual(lease.comment, "ai-soc-owned:203.0.113.9:22")
        self.assertEqual(lease.key,
                         ("203.0.113.9", 22, lease.comment))
        live = ufw.LeaseRecord.from_apply("203.0.113.10", 300, now=1_200.0)
        dup_later = ufw.LeaseRecord(peer="203.0.113.9",
                                    expires_at=9_999.0, port=22)
        # Overdue only; duplicates de-duplicated (earliest wins, so
        # the later duplicate cannot keep the rule alive); live lease
        # produces no plan and is never silently re-applied.
        plans = ufw.reconcile_plan([dup_later, lease, lease, live],
                                   now=1_300.0)
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0].argv, ufw.remove_plan(
            "203.0.113.9", port=22).argv)
        self.assertEqual(plans[0].on_error, "noop_if_enoent")
        self.assertEqual(ufw.reconcile_plan([live], now=1_299.0), [])
        self.assertEqual(ufw.reconcile_plan([], now=1_300.0), [])
        # Tampered/malformed records fail closed.
        with self.assertRaises(FwPlanError):
            ufw.LeaseRecord(peer="203.0.113.9", expires_at=1.0,
                            comment="ai-soc-owned:203.0.113.10:any")
        with self.assertRaises(FwPlanError):
            ufw.LeaseRecord(peer="127.0.0.1", expires_at=1.0)
        with self.assertRaises(FwPlanError):
            ufw.LeaseRecord(peer="203.0.113.9", expires_at=float("inf"))
        with self.assertRaises(FwPlanError):
            ufw.reconcile_plan([{"peer": "203.0.113.9"}], now=1.0)
        with self.assertRaises(FwPlanError):
            ufw.reconcile_plan([lease], now=float("nan"))

    def test_firewalld_exact_argv_timeout_and_zone_queries(self):
        plan = fwd.apply_plan("203.0.113.9", 300, port=22)
        self.assertEqual(plan.argv, (
            "firewall-cmd",
            '--add-rich-rule=rule family="ipv4" '
            'source address="203.0.113.9" '
            'port port="22" protocol="tcp" drop',
            "--timeout=300"))
        self.assertFalse(any(a.startswith("--zone") for a in plan.argv))
        queries = [p.argv for p in fwd.setup_plan()]
        self.assertEqual(queries, [
            ("firewall-cmd", "--state"),
            ("firewall-cmd", "--get-default-zone"),
            ("firewall-cmd", "--get-active-zones"),
            ("firewall-cmd", "--list-rich-rules")])
        self.assertEqual([p.argv for p in fwd.verify_plan()], queries)

    def test_firewalld_query_reconcile_exact_dedupe_no_reapply(self):
        q = fwd.query_plan("203.0.113.9", port=22)
        self.assertEqual(q.argv, (
            "firewall-cmd",
            '--query-rich-rule=rule family="ipv4" '
            'source address="203.0.113.9" '
            'port port="22" protocol="tcp" drop'))
        plans = fwd.reconcile_plan(
            ["203.0.113.9", "203.0.113.9", "2001:db8::1"])
        self.assertEqual(len(plans), 2)  # de-duplicated
        for plan in plans:  # query only: never apply/remove/reload
            self.assertTrue(plan.argv[1].startswith("--query-rich-rule="))
            self.assertFalse(any("add-rich" in a or "remove-rich" in a
                                 for a in plan.argv))
        self.assertEqual(fwd.reconcile_plan(), [])
        with self.assertRaises(FwPlanError):
            fwd.query_plan("127.0.0.1")

    def test_all_plans_dry_run_executes_false(self):
        lease = ufw.LeaseRecord.from_apply("203.0.113.9", 60, now=10.0)
        plans = []
        for mod in (fwd, ufw):
            plans += mod.setup_plan() + mod.verify_plan()
            plans.append(mod.apply_plan("203.0.113.9", 60))
            plans += mod.refresh_plan("203.0.113.9", 60)
            plans.append(mod.remove_plan("203.0.113.9", mode="enforce"))
            plans += mod.rollback_plan(["203.0.113.9", "203.0.113.9"])
        plans.append(fwd.query_plan("203.0.113.9"))
        plans += fwd.reconcile_plan(["203.0.113.9"])
        plans += ufw.reconcile_plan([lease], now=1_000.0)
        self.assertGreater(len(plans), 20)
        for plan in plans:
            self.assertIs(plan.dry_run, True)
            self.assertIs(plan.executes, False)


if __name__ == "__main__":
    unittest.main()
