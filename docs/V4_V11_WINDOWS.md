# V4+V11 — Windows WFP expiry + effective policy

Status: dry-run/monitor-only. `cap.windows.wfp_expiry` and
`cap.windows.effective_policy` remain **off**; Windows enforce is
NO-GO. Pure analysis in `src/ai_soc/probes/windows_wfp_policy.py`;
no execution, firewall writes or blocking.

## V4 hard expiry
A block must expire by its deadline (≤300 s) even if the agent is
killed, the host sleeps, the clock jumps, or the host reboots.
WFP dynamic-session death is **not** a per-filter deadline, and a
supervised lease alone is not independent hard expiry — both are
rejected by the evidence validator. Fault matrix: kill-agent,
sleep/resume, clock rollback, clock forward, reboot, each with
intended blocked / unrelated reachable / existing session preserved /
management intact / effective read-back.

Supervised leases (`SupervisedLease`, persist-before-apply,
watchdog + boot cleanup, removal never gated) are the interim
bookkeeping model only.

Qwen4-Max must-fixes: `PersistedIntent` is persisted before apply
with deterministic intent/filter keys (same peer/port/NLA
profile/boot dedupes across crash-retry) and wall + monotonic +
boot deadlines -- due when either clock passes, and every
prior-boot intent is due after reboot. Dynamic session only:
persistent/boottime filters are rejected in the intent and the
evidence validator. The reaper (`reconcile_intents`) removes
missed-deadline filters (removal never gated), confirms expiry
when read-back shows absence, and flags `expiry_early` as an
alert with no silent re-apply when a live block vanishes early.

## V11 effective policy
Explicit block generally beats allow; authenticated bypass can beat
block; GPO merge settings can ignore local rules; profile
(domain/private/public) changes change effective policy. Therefore
allowlisting is **subtractive pre-apply**
(`protected_subtract_plan`: protected/allowlist/admin-lockout/own/
gateway-DNS removed before any apply, IPv6 /64 overlap refused,
mapped addresses unwrapped). Allow rules are never a rescue and no
explicit-block override exists. `analyze_effective_policy` models
bypass > block > allow after merge/profile filtering and flags
block nullification and allow override. `analyze_wfp_arbitration`
models sublayer weight then filter weight: the highest terminating
filter decides, but a non-terminating callout at or above it, or
equal-weight terminating conflict, is indeterminate and must not
be claimed. Protected subtraction runs last before apply and a
candidate merely intersecting a protected network is rejected
wholly, never partially carved. Profile identity is the NLA
profile id, not just domain/private/public category -- a new
network can reuse a category. `enforce_allowed` is rechecked at
apply time (never cached): both flags on, V4+V11 evidence
validated complete for the current exact edition/build/UBR, mode
enforce, intent live on this boot and bound to the current NLA
profile, arbitration deterministically block, peer kept after
protected subtraction with verifiable deterministic `plan_hash`
(SHA-256 over canonical, order-free inputs).

## Evidence / rollback
`scripts/win_wfp_policy_verify.ps1` is disposable-VM fail-closed and
read-only. Complete V4+V11 evidence (same exact edition/build/UBR,
both together) means human-review-ready only; flags stay off pending
review. Rollback: remove only the `ai-soc-owned` rule group, flags
off, monitor-only.

Provenance: Qwen4-Max (Qwen Chat, cloud) QA must-fixes applied
28 Dec 2026 -- persisted intent/deterministic keys/dual clock,
dynamic-only, reaper missed-deadline/expiry-early, WFP arbitration,
protected-subtract-last intersecting reject, NLA profile,
enforce recheck, deterministic plan_hash. Flags remain off;
Windows monitor-only, enforce NO-GO pending exact-build evidence.
