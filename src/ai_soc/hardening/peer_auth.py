# SPDX-License-Identifier: AGPL-3.0-only
"""V7 actuator IPC peer-auth policy (Contract 6), dry-run only.

Pure policy: exact UID+GID (Unix) or exact SID (Windows) allowlists,
deny by default, PID is diagnostic only and never authorises.
Removal/drain use a separate allowlist and a finite dedicated rate
bucket (G5): normal-lane floods cannot starve removal, but removal
is never unlimited and is still authenticated -- "separate" never
means unauthenticated.  STATUS is likewise exact-allowlisted only;
there is no unauthenticated status/health exception.  With the
capability off, STATUS and every other op fail closed.

Capability gate: ``cap.ipc.peer_auth`` is OFF, so by default every
decision denies and every platform adapter refuses.  Passing
``capability_verified=True`` is a test/dry-run simulation seam only;
it does not flip the registry flag and is not real-OS evidence.
macOS/Windows adapters are unverified stubs that always refuse.
No sockets are opened here except via an injected socket-like object
in the Linux adapter, which is itself capability-gated.
"""
from __future__ import annotations

import re
import struct
from collections import deque
from dataclasses import dataclass, field

OPS = frozenset({"STATUS", "APPLY_CANDIDATE", "REMOVE_BLOCK", "DISABLE_AND_DRAIN"})
REMOVAL_OPS = frozenset({"REMOVE_BLOCK", "DISABLE_AND_DRAIN"})
ROLES = frozenset({"policy", "approver", "removal"})
# Which roles may perform each op.  APPLY is policy-only (approver
# authority is the signed approval, not IPC identity); removal/drain
# require the separate removal role.
OP_ROLES = {
    "STATUS": frozenset({"policy", "approver", "removal"}),
    "APPLY_CANDIDATE": frozenset({"policy"}),
    "REMOVE_BLOCK": frozenset({"removal"}),
    "DISABLE_AND_DRAIN": frozenset({"removal"}),
}
_SID_RE = re.compile(r"^S-1-\d{1,10}(?:-\d{1,10}){1,15}$")
_UCRED = struct.Struct("=iII")  # Linux struct ucred {pid_t, uid_t, gid_t}
_OVERFLOW_ID = 0xFFFFFFFF


class PeerAuthError(ValueError):
    """Malformed identity/allowlist/credential bytes."""


class UnverifiedPlatformError(PeerAuthError):
    """Platform peer-auth mechanism not proven; refuse (flag off)."""


def _check_id(value, name):
    if not isinstance(value, int) or isinstance(value, bool):
        raise PeerAuthError(f"bad_{name}")
    if not 0 <= value < _OVERFLOW_ID:
        raise PeerAuthError(f"bad_{name}")
    return value


def _check_sid(sid):
    """Accept individual Windows *user* SIDs only.

    Well-known/group/service/anonymous/restricted SIDs (Everyone,
    Anonymous Logon S-1-5-7, Restricted Code S-1-5-12, Authenticated
    Users, BUILTIN groups, LocalSystem/services, Creator Owner, ...)
    can describe many principals or a token class, not one exact
    user, so they are rejected for both identities and allowlist
    entries.  Accepted forms are domain/local user SIDs
    ``S-1-5-21-<domain...>-<RID>`` with a non-built-in RID (>=1000;
    this also excludes built-in Administrator 500 and Guest 501)
    and Microsoft Entra user SIDs ``S-1-12-1-<...>``.
    """
    if not isinstance(sid, str) or len(sid) > 184 or not _SID_RE.match(sid):
        raise PeerAuthError("bad_sid")
    fields = sid.split("-")
    parts = [int(p) for p in fields[3:]]  # subauthorities
    if any(p > 0xFFFFFFFF for p in parts):
        raise PeerAuthError("bad_sid")
    if fields[1:3] == ["1", "5"] and parts[:1] == [21]:
        # S-1-5-21-A-B-C-RID (domain/local account namespace).
        if len(parts) < 5 or parts[-1] < 1000:
            raise PeerAuthError("sid_not_individual_user")
        return sid
    if fields[1:3] == ["1", "12"] and parts[:1] == [1]:
        # S-1-12-1-... Entra ID user SID; require full subauthority set.
        if len(parts) < 5:
            raise PeerAuthError("sid_not_individual_user")
        return sid
    raise PeerAuthError("sid_not_individual_user")


@dataclass(frozen=True)
class PeerIdentity:
    """Kernel-reported peer identity. ``pid`` is diagnostic only.

    Unix ``uid``/``gid`` are the single kernel-reported credential
    pair captured at connect time (Linux SO_PEERCRED effective UID
    and effective/primary GID).  Supplementary group memberships are
    neither conveyed by that credential nor consulted: an allowlist
    GID matches only if it equals this primary/effective GID exactly,
    never merely because the peer belongs to that group.
    """

    platform: str  # "linux" | "macos" | "windows"
    uid: int | None = None
    gid: int | None = None
    sid: str | None = None
    pid: int | None = None  # NEVER authorises (reuse/race, Contract 6)
    mechanism: str = "unknown"

    def __post_init__(self):
        if self.platform not in ("linux", "macos", "windows"):
            raise PeerAuthError("bad_platform")
        if self.pid is not None and (
            not isinstance(self.pid, int) or isinstance(self.pid, bool) or self.pid < 0
        ):
            raise PeerAuthError("bad_pid")
        if self.platform == "windows":
            if self.uid is not None or self.gid is not None:
                raise PeerAuthError("windows_identity_must_be_sid")
            _check_sid(self.sid)
        else:
            if self.sid is not None:
                raise PeerAuthError("unix_identity_must_be_uid_gid")
            _check_id(self.uid, "uid")
            _check_id(self.gid, "gid")

    @property
    def key(self) -> str:
        """Stable rate-limit/audit key; deliberately excludes PID."""
        if self.platform == "windows":
            return f"windows:{self.sid}"
        return f"{self.platform}:{self.uid}:{self.gid}"


@dataclass(frozen=True)
class AllowlistEntry:
    """One exact identity + role. No wildcards, no implicit root."""

    role: str
    uid: int | None = None
    gid: int | None = None
    sid: str | None = None
    # UID 0 is never implicit and cannot be allowlisted by accident:
    # listing root requires this separate explicit opt-in as well as
    # the exact uid=0/gid pair.
    allow_uid0: bool = False

    def __post_init__(self):
        if self.role not in ROLES:
            raise PeerAuthError("bad_role")
        if self.sid is not None:
            if self.uid is not None or self.gid is not None:
                raise PeerAuthError("entry_must_be_sid_or_uid_gid")
            _check_sid(self.sid)
            if self.allow_uid0:
                raise PeerAuthError("allow_uid0_only_for_uid0")
        else:
            # Both UID and GID must match exactly; UID-only or
            # GID-only entries would widen to a whole group/user set.
            _check_id(self.uid, "uid")
            _check_id(self.gid, "gid")
            if self.allow_uid0 is not True and self.allow_uid0 is not False:
                raise PeerAuthError("bad_allow_uid0")
            if self.uid == 0 and self.allow_uid0 is not True:
                raise PeerAuthError("uid0_requires_explicit_allow_uid0")
            if self.uid != 0 and self.allow_uid0 is True:
                raise PeerAuthError("allow_uid0_only_for_uid0")

    def matches(self, peer: PeerIdentity) -> bool:
        if self.sid is not None:
            return peer.platform == "windows" and peer.sid == self.sid
        return (
            peer.platform in ("linux", "macos")
            and peer.uid == self.uid
            and peer.gid == self.gid
        )


@dataclass(frozen=True)
class PeerDecision:
    allowed: bool
    reason: str  # closed reason codes, safe to audit
    op: str
    peer_key: str | None
    role: str | None = None
    pid_diagnostic: int | None = None


class PeerAuthPolicy:
    """Deny-by-default exact-allowlist policy, capability-gated."""

    def __init__(self, entries=(), *, capability_verified: bool = False):
        entries = tuple(entries)
        if any(not isinstance(e, AllowlistEntry) for e in entries):
            raise PeerAuthError("bad_allowlist_entry")
        if len(set(entries)) != len(entries):
            raise PeerAuthError("duplicate_allowlist_entry")
        self.entries = entries
        # Default False mirrors cap.ipc.peer_auth=off in the registry.
        self.capability_verified = capability_verified is True

    def bind_session(self, peer, connection_id) -> "PeerSession":
        """Bind one immutable peer identity to one connection.

        Binding does not authorise anything by itself: every request
        through the session re-runs ``decide`` (including the
        capability gate), so turning the capability off or revoking
        the allowlist entry after connect takes effect immediately.
        """
        if not isinstance(peer, PeerIdentity):
            raise PeerAuthError("refused_no_peer_identity")
        if not isinstance(connection_id, str) or not connection_id:
            raise PeerAuthError("bad_connection_id")
        return PeerSession(policy=self, peer=peer, connection_id=connection_id)

    def decide(self, peer, op) -> PeerDecision:
        pid = peer.pid if isinstance(peer, PeerIdentity) else None
        key = peer.key if isinstance(peer, PeerIdentity) else None
        # Role matrix is default-deny: unknown/non-string/unhashable
        # ops never fall through to an allowlisted-role check.
        if not isinstance(op, str) or op not in OP_ROLES:
            return PeerDecision(False, "refused_unknown_op", str(op), key, None, pid)
        if not self.capability_verified:
            return PeerDecision(False, "refused_cap_ipc_peer_auth_off", op, key, None, pid)
        if not isinstance(peer, PeerIdentity):
            return PeerDecision(False, "refused_no_peer_identity", op, None, None, None)
        matched = [e.role for e in self.entries if e.matches(peer)]
        if not matched:
            return PeerDecision(False, "refused_peer_not_allowlisted", op, key, None, pid)
        for role in matched:
            if role in OP_ROLES.get(op, frozenset()):
                return PeerDecision(True, "allowed", op, key, role, pid)
        return PeerDecision(False, "refused_role_not_permitted_for_op", op, key, None, pid)


@dataclass(frozen=True)
class PeerSession:
    """Immutable connection binding: one peer, one connection id.

    Frozen: the peer identity/connection cannot be swapped mid-session
    (a new identity requires a new connection and fresh peer-cred
    read).  ``authorize`` rechecks capability + allowlist + role on
    every request; no decision is cached from connect time.
    """

    policy: PeerAuthPolicy
    peer: PeerIdentity
    connection_id: str

    def authorize(self, op) -> PeerDecision:
        return self.policy.decide(self.peer, op)


class PeerRateLimiter:
    """Contract 6 caps: 4 conns, 120 frames/min, 20 APPLY/min, 5s idle.

    REMOVE_BLOCK/DISABLE_AND_DRAIN use a finite dedicated bucket
    (reserved lane, G5): separate connection/frame caps that a
    normal-lane flood cannot consume, but bounded -- removal is not
    exempt from rate limiting altogether.  PeerAuthPolicy still
    authenticates removal first.  Time is caller-supplied monotonic
    seconds.  Unknown ops are denied by the limiter too.
    """

    MAX_CONNECTIONS = 4
    MAX_FRAMES_PER_MIN = 120
    MAX_APPLY_PER_MIN = 20
    MAX_REMOVAL_CONNECTIONS = 2
    MAX_REMOVAL_FRAMES_PER_MIN = 60
    IDLE_TIMEOUT = 5.0
    WINDOW = 60.0

    def __init__(self):
        self._conns = {}  # conn_id -> (peer_key, last_seen, removal_lane)
        self._frames = {}  # peer_key -> deque[float]
        self._applies = {}
        self._removal_frames = {}

    @staticmethod
    def _prune(dq, now):
        while dq and dq[0] <= now - PeerRateLimiter.WINDOW:
            dq.popleft()

    def _check_time(self, now):
        if not isinstance(now, (int, float)) or isinstance(now, bool) or now != now or now in (float("inf"), float("-inf")):
            raise PeerAuthError("bad_clock")

    def open_connection(self, conn_id, peer_key, op, now) -> bool:
        self._check_time(now)
        self.expire_idle(now)
        if conn_id in self._conns:
            return False
        if not isinstance(op, str) or op not in OPS:
            return False
        removal = op in REMOVAL_OPS
        active = sum(1 for _, _, r in self._conns.values() if r is removal)
        cap = self.MAX_REMOVAL_CONNECTIONS if removal else self.MAX_CONNECTIONS
        if active >= cap:
            return False
        self._conns[conn_id] = (peer_key, float(now), removal)
        return True

    def close_connection(self, conn_id):
        self._conns.pop(conn_id, None)

    def expire_idle(self, now):
        self._check_time(now)
        idle = [c for c, (_, seen, r) in self._conns.items()
                if now - seen > self.IDLE_TIMEOUT]
        for c in idle:
            del self._conns[c]
        return idle

    def allow_frame(self, peer_key, op, now) -> bool:
        self._check_time(now)
        if not isinstance(op, str) or op not in OPS:
            return False
        if op in REMOVAL_OPS:
            frames = self._removal_frames.setdefault(peer_key, deque())
            self._prune(frames, now)
            if len(frames) >= self.MAX_REMOVAL_FRAMES_PER_MIN:
                return False
            frames.append(float(now))
            return True
        frames = self._frames.setdefault(peer_key, deque())
        self._prune(frames, now)
        if len(frames) >= self.MAX_FRAMES_PER_MIN:
            return False
        if op == "APPLY_CANDIDATE":
            applies = self._applies.setdefault(peer_key, deque())
            self._prune(applies, now)
            if len(applies) >= self.MAX_APPLY_PER_MIN:
                return False
            applies.append(float(now))
        frames.append(float(now))
        return True


# --- Platform adapters (capability-gated stubs) ---------------------

def linux_peer_from_so_peercred(data, *, capability_verified: bool = False) -> PeerIdentity:
    """Decode Linux SO_PEERCRED ``struct ucred`` bytes (validation only).

    Refuses while cap.ipc.peer_auth is off.  Even when simulated on,
    this proves only byte decoding -- not socket ownership/modes,
    wrong-uid refusal on a live socket, or any exact-build claim.
    """
    if capability_verified is not True:
        raise UnverifiedPlatformError("cap_ipc_peer_auth_off")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise PeerAuthError("peercred_not_bytes")
    data = bytes(data)
    if len(data) != _UCRED.size:
        raise PeerAuthError("peercred_bad_length")
    pid, uid, gid = _UCRED.unpack(data)
    if pid < 0 or uid == _OVERFLOW_ID or gid == _OVERFLOW_ID:
        raise PeerAuthError("peercred_overflow_identity")
    return PeerIdentity("linux", uid=uid, gid=gid, pid=pid, mechanism="SO_PEERCRED")


def linux_peer_from_socket(sock, *, capability_verified: bool = False) -> PeerIdentity:
    """Read SO_PEERCRED from an injected connected Unix socket object."""
    if capability_verified is not True:
        raise UnverifiedPlatformError("cap_ipc_peer_auth_off")
    import socket as _socket

    if not hasattr(_socket, "SO_PEERCRED"):
        raise UnverifiedPlatformError("so_peercred_unavailable")
    try:
        data = sock.getsockopt(_socket.SOL_SOCKET, _socket.SO_PEERCRED, _UCRED.size)
    except (OSError, AttributeError) as e:
        raise PeerAuthError("peercred_read_failed") from e
    return linux_peer_from_so_peercred(data, capability_verified=True)


def macos_peer_identity(*args, **kwargs):
    """Unconditional deny: getpeereid evidence unproven in stdlib.

    No argument (including capability_verified=True) enables this
    stub; only a future proven adapter may replace it.
    """
    raise UnverifiedPlatformError("macos_peer_auth_unverified")


def windows_peer_identity(*args, **kwargs):
    """Unconditional deny: pipe/DACL/remote-reject unproven in stdlib.

    No argument (including capability_verified=True) enables this
    stub; only a future proven adapter may replace it.
    """
    raise UnverifiedPlatformError("windows_peer_auth_unverified")
