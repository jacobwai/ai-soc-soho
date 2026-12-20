# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from ai_soc.collectors.registry import CAPABILITY_FLAGS
from ai_soc.hardening.peer_auth import (
    AllowlistEntry, PeerAuthError, PeerAuthPolicy, PeerIdentity, PeerSession,
    PeerRateLimiter, UnverifiedPlatformError, linux_peer_from_so_peercred,
    linux_peer_from_socket, macos_peer_identity, windows_peer_identity,
)

POLICY = AllowlistEntry("policy", uid=1001, gid=1001)
REMOVAL = AllowlistEntry("removal", uid=1002, gid=1002)
SID = "S-1-5-21-100-200-300-1001"


def pol(*entries):
    return PeerAuthPolicy(entries or (POLICY, REMOVAL), capability_verified=True)


class PeerAuthPolicyTests(unittest.TestCase):
    def test_flag_off_denies_everything_by_default(self):
        self.assertFalse(CAPABILITY_FLAGS["cap.ipc.peer_auth"])
        p = PeerAuthPolicy((POLICY, REMOVAL))  # capability not verified
        peer = PeerIdentity("linux", uid=1001, gid=1001, pid=42)
        for op in ("STATUS", "APPLY_CANDIDATE", "REMOVE_BLOCK", "DISABLE_AND_DRAIN"):
            d = p.decide(peer, op)
            self.assertFalse(d.allowed, op)
            self.assertEqual(d.reason, "refused_cap_ipc_peer_auth_off")

    def test_exact_uid_gid_required(self):
        p = pol()
        self.assertTrue(p.decide(PeerIdentity("linux", uid=1001, gid=1001), "APPLY_CANDIDATE").allowed)
        for uid, gid in ((1001, 9999), (9999, 1001), (0, 0), (1002, 1002)):
            self.assertFalse(p.decide(PeerIdentity("linux", uid=uid, gid=gid), "APPLY_CANDIDATE").allowed, (uid, gid))

    def test_pid_never_authorises(self):
        p = pol()
        # Same PID as a (hypothetical) policy process, wrong uid/gid.
        d = p.decide(PeerIdentity("linux", uid=6666, gid=6666, pid=1), "APPLY_CANDIDATE")
        self.assertFalse(d.allowed)
        self.assertEqual(d.pid_diagnostic, 1)
        # Allowlisted identity allowed regardless of PID value/reuse.
        for pid in (None, 0, 1, 999999):
            self.assertTrue(p.decide(PeerIdentity("linux", uid=1001, gid=1001, pid=pid), "STATUS").allowed)

    def test_removal_separate_role(self):
        p = pol()
        policy_peer = PeerIdentity("linux", uid=1001, gid=1001)
        removal_peer = PeerIdentity("linux", uid=1002, gid=1002)
        self.assertFalse(p.decide(policy_peer, "REMOVE_BLOCK").allowed)
        self.assertFalse(p.decide(removal_peer, "APPLY_CANDIDATE").allowed)
        self.assertTrue(p.decide(removal_peer, "REMOVE_BLOCK").allowed)
        self.assertTrue(p.decide(removal_peer, "DISABLE_AND_DRAIN").allowed)
        # Unauthenticated removal still denied.
        self.assertFalse(p.decide(PeerIdentity("linux", uid=7, gid=7), "REMOVE_BLOCK").allowed)

    def test_windows_sid_exact(self):
        p = pol(AllowlistEntry("policy", sid=SID))
        self.assertTrue(p.decide(PeerIdentity("windows", sid=SID), "APPLY_CANDIDATE").allowed)
        self.assertFalse(p.decide(PeerIdentity("windows", sid=SID[:-1] + "2"), "APPLY_CANDIDATE").allowed)
        # Unix identity never matches a SID entry and vice versa.
        self.assertFalse(p.decide(PeerIdentity("linux", uid=1001, gid=1001), "APPLY_CANDIDATE").allowed)

    def test_malformed_identities_and_entries_rejected(self):
        for bad in (lambda: PeerIdentity("linux", uid=True, gid=1),
                    lambda: PeerIdentity("linux", uid=-1, gid=1),
                    lambda: PeerIdentity("linux", uid=0xFFFFFFFF, gid=1),
                    lambda: PeerIdentity("windows", sid="S-1-5-"),
                    lambda: PeerIdentity("windows", sid="not-a-sid"),
                    lambda: PeerIdentity("windows", uid=1, gid=1),
                    lambda: AllowlistEntry("policy", uid=1001),          # gid missing
                    lambda: AllowlistEntry("policy", gid=1001),          # uid missing
                    lambda: AllowlistEntry("superuser", uid=0, gid=0),
                    lambda: AllowlistEntry("policy", uid=1, gid=1, sid=SID)):
            with self.assertRaises(PeerAuthError):
                bad()

    def test_unknown_op_and_missing_peer_denied(self):
        p = pol()
        self.assertFalse(p.decide(PeerIdentity("linux", uid=1001, gid=1001), "EXEC").allowed)
        self.assertFalse(p.decide(None, "STATUS").allowed)
        self.assertFalse(p.decide("uid=1001", "STATUS").allowed)

    def test_status_exact_allowlisted_only_and_capability_off(self):
        peer = PeerIdentity("linux", uid=1001, gid=1001)
        stranger = PeerIdentity("linux", uid=1001, gid=9999)  # supplementary-like gid != primary
        self.assertTrue(pol().decide(peer, "STATUS").allowed)
        d = pol().decide(stranger, "STATUS")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "refused_peer_not_allowlisted")
        off = PeerAuthPolicy((POLICY,))
        d = off.decide(peer, "STATUS")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "refused_cap_ipc_peer_auth_off")

    def test_uid0_requires_separate_explicit_opt_in(self):
        with self.assertRaises(PeerAuthError):
            AllowlistEntry("policy", uid=0, gid=0)
        with self.assertRaises(PeerAuthError):
            AllowlistEntry("policy", uid=1001, gid=1001, allow_uid0=True)
        root = AllowlistEntry("policy", uid=0, gid=0, allow_uid0=True)
        self.assertTrue(pol(root).decide(PeerIdentity("linux", uid=0, gid=0), "STATUS").allowed)
        self.assertFalse(pol(root).decide(PeerIdentity("linux", uid=0, gid=1001), "STATUS").allowed)

    def test_windows_only_individual_user_sids(self):
        for sid in ("S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-12",
                    "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544",
                    "S-1-5-21-100-200-300-500", "S-1-5-21-100-200-300-501",
                    "S-1-5-21-100-200-300-999", "S-1-3-0"):
            with self.assertRaises(PeerAuthError, msg=sid):
                PeerIdentity("windows", sid=sid)
            with self.assertRaises(PeerAuthError, msg=sid):
                AllowlistEntry("policy", sid=sid)
        entra = "S-1-12-1-100-200-300-400"
        self.assertTrue(pol(AllowlistEntry("policy", sid=entra)).decide(
            PeerIdentity("windows", sid=entra), "STATUS").allowed)

    def test_session_binding_immutable_and_capability_rechecked(self):
        import dataclasses
        p = pol()
        session = p.bind_session(PeerIdentity("linux", uid=1001, gid=1001), "conn-1")
        self.assertIsInstance(session, PeerSession)
        self.assertTrue(session.authorize("STATUS").allowed)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            session.peer = PeerIdentity("linux", uid=0, gid=0)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            session.connection_id = "conn-2"
        p.capability_verified = False  # revoked after connect
        d = session.authorize("STATUS")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "refused_cap_ipc_peer_auth_off")
        p.capability_verified = True
        p.entries = ()  # allowlist revocation also rechecked
        self.assertFalse(session.authorize("STATUS").allowed)

    def test_unknown_ops_default_deny_including_unhashable(self):
        p = pol()
        peer = PeerIdentity("linux", uid=1001, gid=1001)
        for op in ("EXEC", "status", "", None, 1, ["STATUS"], {"op": "STATUS"}):
            d = p.decide(peer, op)
            self.assertFalse(d.allowed, repr(op))
            self.assertEqual(d.reason, "refused_unknown_op")


class RateLimiterTests(unittest.TestCase):
    def test_connection_cap_and_removal_reserved_lane(self):
        r = PeerRateLimiter()
        for i in range(4):
            self.assertTrue(r.open_connection(f"c{i}", "linux:1:1", "STATUS", 100.0))
        self.assertFalse(r.open_connection("c4", "linux:1:1", "STATUS", 100.0))
        self.assertTrue(r.open_connection("rm", "linux:2:2", "REMOVE_BLOCK", 100.0))

    def test_frame_and_apply_caps_removal_dedicated_bucket(self):
        r = PeerRateLimiter()
        for i in range(20):
            self.assertTrue(r.allow_frame("k", "APPLY_CANDIDATE", 100.0 + i * 0.01))
        self.assertFalse(r.allow_frame("k", "APPLY_CANDIDATE", 101.0))
        self.assertTrue(r.allow_frame("k", "REMOVE_BLOCK", 101.0))
        r2 = PeerRateLimiter()
        for i in range(120):
            self.assertTrue(r2.allow_frame("k", "STATUS", 100.0))
        self.assertFalse(r2.allow_frame("k", "STATUS", 100.0))
        self.assertTrue(r2.allow_frame("k", "DISABLE_AND_DRAIN", 100.0))
        self.assertTrue(r2.allow_frame("k", "STATUS", 161.0))  # window passed

    def test_removal_bucket_finite_but_reserved(self):
        r = PeerRateLimiter()
        for i in range(4):
            self.assertTrue(r.open_connection(f"c{i}", "k", "STATUS", 100.0))
        self.assertTrue(r.open_connection("rm1", "k", "REMOVE_BLOCK", 100.0))
        self.assertTrue(r.open_connection("rm2", "k", "DISABLE_AND_DRAIN", 100.0))
        self.assertFalse(r.open_connection("rm3", "k", "REMOVE_BLOCK", 100.0))
        for _ in range(PeerRateLimiter.MAX_REMOVAL_FRAMES_PER_MIN):
            self.assertTrue(r.allow_frame("k", "REMOVE_BLOCK", 100.0))
        self.assertFalse(r.allow_frame("k", "REMOVE_BLOCK", 100.0))
        self.assertFalse(r.allow_frame("k", "DISABLE_AND_DRAIN", 100.0))
        self.assertTrue(r.allow_frame("k", "REMOVE_BLOCK", 161.0))
        self.assertFalse(r.allow_frame("k", "EXEC", 100.0))
        self.assertFalse(r.open_connection("x", "k", ["STATUS"], 100.0))

    def test_idle_expiry(self):
        r = PeerRateLimiter()
        self.assertTrue(r.open_connection("c", "k", "STATUS", 100.0))
        self.assertEqual(r.expire_idle(104.0), [])
        self.assertEqual(r.expire_idle(106.0), ["c"])


class AdapterTests(unittest.TestCase):
    def test_linux_peercred_decode_validation(self):
        data = struct.pack("=iII", 4242, 1001, 1001)
        peer = linux_peer_from_so_peercred(data, capability_verified=True)
        self.assertEqual((peer.uid, peer.gid, peer.pid), (1001, 1001, 4242))
        for bad in (b"", data[:-1], data + b"x", "nope",
                    struct.pack("=iII", -1, 1001, 1001),
                    struct.pack("=iII", 1, 0xFFFFFFFF, 1001)):
            with self.assertRaises(PeerAuthError):
                linux_peer_from_so_peercred(bad, capability_verified=True)

    def test_adapters_refuse_while_flag_off(self):
        data = struct.pack("=iII", 1, 1001, 1001)
        with self.assertRaises(UnverifiedPlatformError):
            linux_peer_from_so_peercred(data)
        with self.assertRaises(UnverifiedPlatformError):
            linux_peer_from_socket(object())
        with self.assertRaises(UnverifiedPlatformError):
            macos_peer_identity()
        with self.assertRaises(UnverifiedPlatformError):
            windows_peer_identity()
        # macOS/Windows refuse even if caller claims capability.
        with self.assertRaises(UnverifiedPlatformError):
            macos_peer_identity(capability_verified=True)
        with self.assertRaises(UnverifiedPlatformError):
            windows_peer_identity(capability_verified=True)
        for stub in (macos_peer_identity, windows_peer_identity):
            with self.assertRaises(UnverifiedPlatformError):
                stub(object(), capability_verified=True, sid=SID, uid=0, gid=0)


if __name__ == "__main__":
    unittest.main()
