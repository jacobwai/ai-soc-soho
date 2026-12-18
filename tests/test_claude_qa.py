# SPDX-License-Identifier: AGPL-3.0-only
"""Claude full-source QA reconciliation regressions.

Claude reviewed the public 55-test commit; local 0bb54a7 had already
fixed some items. These tests pin the remaining P0s it named.
"""
import hashlib
import hmac
import unittest

from ai_soc import config as cfgmod
from ai_soc.envelope import EnvelopeError, validate as env_validate
from ai_soc.hardening.approval import ApprovalGate, mint_approval
from ai_soc.hardening.ipc import IpcError, IpcGate, encode_frame
from ai_soc.hardening.lifecycle import Lifecycle, LifecycleError
from ai_soc.hardening.simulator import DryRunSimulator
from ai_soc.policy import decide
from ai_soc.rules import Candidate
from ai_soc.soho.ai_egress import EgressError, validate_summary
from ai_soc.soho.alerts import daily_digest
from ai_soc.soho.outbox import Outbox, OutboxError
from ai_soc.storage import StorageError, Store

SIGN = lambda kid, msg: hmac.new(b"test-key", msg, hashlib.sha256).digest()
VERIFY = lambda kid, msg, sig: hmac.compare_digest(SIGN(kid, msg), sig)
ACTION = {"host_id": "h1", "peer": "203.0.113.10", "service": "22",
          "ttl": 300, "rule_id": "auth-failed-burst",
          "evidence_event_ids": ["e1"], "config_generation": 0,
          "capability_generation": 1}


def signed(aid="a1", **kw):
    return mint_approval(aid, ACTION, wall=1000, mono=100, boot_id="boot-1",
                         signer="admin", key_id="k1", sign=SIGN, **kw)


class TestActuatorRecheck(unittest.TestCase):
    def test_bare_approval_id_is_not_authority(self):
        sim = DryRunSimulator()
        sim.register_approval(signed())
        # Frame carries approval_id but caller presents no signed object
        # via a second simulator sharing the registry shape: use the
        # internal handler path through apply with a forged copy.
        forged = signed()  # same id, different object, not registered
        with self.assertRaises(LifecycleError):
            sim.apply_candidate("203.0.113.10", 300, wall=1000, mono=100,
                                request_id="r1", approval=forged)
        self.assertEqual(sim.lifecycle.blocks, {})

    def test_signed_approval_consumed_once_at_actuator(self):
        gate = ApprovalGate(verify=VERIFY, pinned_key_ids=frozenset({"k1"}))
        sim = DryRunSimulator(approval_gate=gate)
        approval = signed()
        sim.register_approval(approval)
        receipt = sim.apply_candidate("203.0.113.10", 300, wall=1000,
                                      mono=100, request_id="r1",
                                      approval=approval)
        self.assertEqual(receipt["state"], "done")
        # Replay of same request_id: original receipt, no re-apply.
        again = sim.apply_candidate("203.0.113.10", 300, wall=1000,
                                    mono=100, request_id="r1",
                                    approval=approval)
        self.assertEqual(receipt, again)
        self.assertEqual(len(sim.lifecycle.blocks), 1)
        # Same approval under a new request_id cannot replay.
        with self.assertRaises(LifecycleError):
            sim.apply_candidate("203.0.113.10", 300, wall=1001, mono=101,
                                request_id="r2", approval=approval)

    def test_actuator_rechecks_policy_and_generations(self):
        cfg = cfgmod.validate(
            {"response": {"auto_block": {"allowlist_cidrs": ["203.0.113.0/24"]}}},
            generation=3, protected=True)
        sim = DryRunSimulator(cfg=cfg, admin_lockout_ips=frozenset({"198.51.100.7"}))
        with self.assertRaises(LifecycleError):  # allowlisted
            sim.apply_candidate("203.0.113.10", 60, wall=0, mono=0,
                                request_id="r1")
        with self.assertRaises(LifecycleError):  # admin lockout
            sim.apply_candidate("198.51.100.7", 60, wall=0, mono=0,
                                request_id="r2")
        with self.assertRaises(LifecycleError):  # stale generation
            sim.apply_candidate("192.0.2.9", 60, wall=0, mono=0,
                                request_id="r3", config_generation=1)
        sim2 = DryRunSimulator(evidence_validator=lambda ids: False)
        with self.assertRaises(LifecycleError):  # evidence re-derivation
            sim2.apply_candidate("192.0.2.9", 60, wall=0, mono=0,
                                 request_id="r4")
        self.assertEqual(sim.firewall_writes, [])

    def test_unsigned_and_unpinned_approvals_fail_closed(self):
        unsigned = mint_approval("a9", ACTION, wall=1000, mono=100,
                                 boot_id="boot-1", signer="admin", key_id="k1")
        gate = ApprovalGate(verify=VERIFY, pinned_key_ids=frozenset({"k1"}))
        self.assertFalse(gate.consume(unsigned, ACTION, wall=1001, mono=101,
                                      boot_id="boot-1"))
        self.assertFalse(ApprovalGate().consume(
            signed("a10"), ACTION, wall=1001, mono=101, boot_id="boot-1"))


class TestOverlapBudgetCooldown(unittest.TestCase):
    def test_overlapping_applies_cannot_bypass_or_renew(self):
        lc = Lifecycle()
        lc.apply("203.0.113.9", 300, wall=1000, mono=0)
        with self.assertRaises(LifecycleError):  # already active / renewal
            lc.apply("203.0.113.9", 300, wall=1000, mono=0)
        with self.assertRaises(LifecycleError):  # near-expiry renewal
            lc.apply("203.0.113.9", 300, wall=1299, mono=299)
        lc.apply("203.0.113.9", 300, wall=1300, mono=300)
        # Committed budget now 600: next is cooldown/budget refused even
        # though the second block has barely elapsed.
        with self.assertRaises(LifecycleError):
            lc.apply("203.0.113.9", 60, wall=1601, mono=601)
        self.assertGreater(lc.cooldown_until["203.0.113.9"], 1601)

    def test_remove_then_reapply_still_counts_committed_budget(self):
        lc = Lifecycle()
        b = lc.apply("203.0.113.9", 300, wall=0, mono=0)
        lc.remove(b)
        lc.apply("203.0.113.9", 300, wall=10, mono=10)
        lc.remove(next(iter(lc.blocks)))
        with self.assertRaises(LifecycleError):
            lc.apply("203.0.113.9", 60, wall=20, mono=20)

    def test_bad_clocks_rejected_not_crash(self):
        lc = Lifecycle()
        for wall, mono in (("1000", 0), (1000, None), (float("nan"), 0),
                           (True, 0)):
            with self.assertRaises(LifecycleError):
                lc.apply("203.0.113.9", 60, wall=wall, mono=mono)


class TestVerifyFlagWiring(unittest.TestCase):
    def test_enforce_config_degrades_while_flags_off(self):
        cfg = cfgmod.validate(
            {"response": {"mode": "enforce",
                          "auto_block": {"enabled": True}}}, protected=True)
        cand = Candidate("r", "203.0.113.10", 22, ("e1",))
        d = decide(cfg, cand,
                   required_capabilities=("cap.linux.nftables_enforce",))
        self.assertEqual((d.action, d.reason_code),
                         ("recommend_block", "backend_unqualified"))
        d = decide(cfg, cand)  # no flag named: also unqualified
        self.assertEqual(d.reason_code, "backend_unqualified")

    def test_lifecycle_enforce_mode_refuses_while_flag_off(self):
        lc = Lifecycle(mode="enforce",
                       capability_flag="cap.linux.nftables_enforce")
        with self.assertRaises(LifecycleError):
            lc.apply("203.0.113.9", 60, wall=0, mono=0)


class TestConfigWrongTypesFailClosed(unittest.TestCase):
    def test_string_false_and_wrong_section_types(self):
        for data in (
                {"collector": "https://evil.test"},
                {"storage": "x"}, {"privacy": "x"}, {"alerting": []},
                {"storage": {"raw_retention_enabled": "false"}},
                {"ai_triage": {"enabled": "false"}},
                {"ai_triage": {"provider": 123}},
                {"ai_triage": {"mode": "cloud_summary_only"}},
                {"collector": {"url": "https://evil.test"}},
                {"alerting": {"webhook": "https://evil.test"}},
                {"response": {"auto_block": {
                    "require_human_approval_for": []}}},
                {"collectors": {"execution": {
                    "capture_command_line": "full"}}},
                {"host": {"platform": ["linux"]}},
                {"schema_version": 1},
        ):
            with self.assertRaises(cfgmod.ConfigError, msg=str(data)):
                cfgmod.validate(data)
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.validate({"storage": {"raw_retention_enabled": "false"}},
                            protected=True)
        with self.assertRaises(cfgmod.ConfigError):
            cfgmod.parse(b"{}")  # type: ignore[arg-type]


class TestUntrustedJsonNoCrash(unittest.TestCase):
    def test_envelope_unhashable_types_quarantined(self):
        base = {"schema_version": "1", "event_id": "e", "host_id": "h",
                "platform": ["linux"], "source_id": "s", "boot_id": "b",
                "observed_at_utc": "2026-12-18T12:00:00Z",
                "ingested_at_utc": "2026-12-18T12:00:00Z",
                "event_type": "ssh_auth_failed", "outcome": "failure"}
        with self.assertRaises(EnvelopeError):
            env_validate(base)
        with self.assertRaises(EnvelopeError):
            env_validate(dict(base, platform="linux", severity=["high"],
                              network={"peer_ip": "203.0.113.9",
                                       "protocol": 6},
                              peer_trust_class=["unforgeable"]))

    def test_storage_malformed_inputs_raise_storage_error(self):
        store = Store()
        with self.assertRaises(StorageError):
            store.audit("t", "a", "e", {"x": object()})
        with self.assertRaises(StorageError):
            store.audit("t", "a", "e", [])  # type: ignore[arg-type]
        with self.assertRaises(StorageError):
            store.add_event(object())  # type: ignore[arg-type]
        store.audit("2026-12-18T12:00:00Z", "a", "e", {"id": 1})
        store.conn.execute(
            "UPDATE audit SET payload_json='not json' WHERE seq=1")
        store.conn.commit()
        self.assertFalse(store.verify_audit())  # corrupt: False, no crash

    def test_ipc_and_soho_malformed_shapes(self):
        with self.assertRaises(IpcError):
            encode_frame({"x": object()})
        gate = IpcGate()
        calls = []

        def boom(req):
            calls.append(1)
            raise RuntimeError("applied then crashed")

        with self.assertRaises(RuntimeError):
            gate.handle(encode_frame({"op": "STATUS", "request_id": "r1"}), boom)
        receipt = gate.handle(
            encode_frame({"op": "STATUS", "request_id": "r1"}), boom)
        self.assertEqual(receipt["state"], "failed")
        self.assertEqual(len(calls), 1)  # handler never re-runs on replay
        with self.assertRaises(EgressError):
            validate_summary({"user_tokens": 42})
        self.assertIn("unknown", daily_digest({}))  # type: ignore[arg-type]
        outbox = Outbox()
        with self.assertRaises(OutboxError):
            outbox.pending(limit="50")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
