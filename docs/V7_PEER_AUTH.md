# V7 — Actuator IPC peer authentication (dry-run)

Status: **policy implemented, capability flag OFF, enforce NO-GO.**
`cap.ipc.peer_auth` remains `False` in the registry; nothing here is
real-OS evidence and no actuator may run on any platform yet.

Design: Copilot (GPT-6.2 Sol, cloud) next-step design, implemented
locally per Jacob's 20 Dec 2026 routing. QA provenance: the GLM QA
call returned an empty response, so Gemini (cloud) was used as the
QA fallback; its must-fixes below are applied. Code:
`src/ai_soc/hardening/peer_auth.py`; tests: `tests/test_peer_auth.py`.

## Policy (pure, no I/O)

- **Deny by default.** With the capability unverified (the default),
  every op denies with `refused_cap_ipc_peer_auth_off` — including
  removal. `capability_verified=True` is a dry-run/test simulation
  seam only; it does not flip the registry flag.
- **Exact identity allowlist.** Unix entries require UID **and** GID
  to match exactly (UID-only/GID-only entries are rejected at
  construction); Windows entries require an exact SID. No wildcards,
  no implicit root/admin. UID 0 additionally requires the separate
  explicit `allow_uid0=True` opt-in on the entry — an exact
  `uid=0` pair alone is rejected, so root cannot be allowlisted by
  accident.
- **GID semantics.** The matched GID is the single kernel-reported
  effective/primary GID captured at connect (Linux `SO_PEERCRED`).
  Supplementary group memberships are neither conveyed nor consulted:
  belonging to a group never matches an entry for that GID unless it
  is the peer's primary/effective GID exactly.
- **Windows user SIDs only.** Anonymous (`S-1-5-7`), restricted
  (`S-1-5-12`), Everyone, Authenticated Users, BUILTIN groups,
  LocalSystem/service and other well-known/group/class SIDs are
  rejected in identities and entries. Accepted: domain/local user
  SIDs `S-1-5-21-...-<RID>=1000+` (built-in Administrator/Guest
  excluded) and Entra user SIDs `S-1-12-1-...`.
- **STATUS is not public.** It requires an exact allowlisted role
  like every other op, and with the capability off it fails closed
  (`refused_cap_ipc_peer_auth_off`). Unknown/non-string ops are
  default-denied by the role matrix.
- **Immutable session binding.** `PeerAuthPolicy.bind_session` binds
  one frozen peer identity to one connection id; identity/connection
  cannot be swapped mid-session. Every `PeerSession.authorize` call
  re-runs the full decision — capability, allowlist and role are
  rechecked per request, so revocation after connect is immediate.
- **PID never authorises** (reuse/race, Contract 6). It is carried
  as `pid_diagnostic` for audit only and excluded from the peer key.
- **Roles per op:** `APPLY_CANDIDATE` = policy role only;
  `REMOVE_BLOCK`/`DISABLE_AND_DRAIN` = separate removal role only;
  `STATUS` = any allowlisted role. Removal being separate does
  **not** mean unauthenticated: an unlisted peer is refused removal.
- Malformed identities/entries (bool/negative/overflow IDs, bad
  SIDs, mixed UID+SID) raise `PeerAuthError` at construction.

## Rate caps (Contract 6 invariants)

`PeerRateLimiter`: max 4 concurrent connections, 120 frames/min per
peer identity, 20 `APPLY_CANDIDATE`/min, 5 s idle timeout.
`REMOVE_BLOCK`/`DISABLE_AND_DRAIN` use a finite dedicated bucket
(reserved lane, G5): max 2 removal connections and 60 removal
frames/min per peer, separate from the normal caps so a normal-lane
flood cannot starve removal — but removal is bounded, not exempt
from rate limiting, and is still authenticated by the policy first.
Idle expiry applies to removal connections too.

## Platform adapters (capability-gated stubs)

- **Linux:** `linux_peer_from_so_peercred` validates/decodes
  `struct ucred` bytes (exact length, no overflow identity);
  `linux_peer_from_socket` reads `SO_PEERCRED` from an injected
  socket object. Both refuse while the flag is off. Decoding proves
  nothing about socket directory ownership/modes (0710/0660),
  wrong-uid refusal on a live socket, or flood behaviour.
- **macOS:** `getpeereid` path unverified in stdlib — stub
  unconditionally denies (`macos_peer_auth_unverified`); no argument,
  including `capability_verified=True`, enables it.
- **Windows:** first-instance named pipe + DACL +
  `PIPE_REJECT_REMOTE_CLIENTS` unverified in stdlib (pywin32/native
  helper would be a Jacob-visible decision) — stub unconditionally
  denies (`windows_peer_auth_unverified`) on the same terms.

## What would flip V7 (per OS, exact build)

Per `docs/VERIFY_TEST_PLAN.md` V7: two-identity harness on the exact
OS/build; wrong-UID/GID/SID refusal; PID-spoof attempt; squatted
pipe name fails startup (Windows); remote pipe client refused;
rate caps with removal succeeding under flood and with DB locked.
Flag flips per OS build + helper version only; rollback = actuator
disabled (monitor-only), socket/pipe removed.

Until then: **enforce NO-GO on every platform.**
