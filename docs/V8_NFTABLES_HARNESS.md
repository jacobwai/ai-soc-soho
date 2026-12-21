# V8 nftables harness (dry-run, flag off)

Status: command-plan builder only. **No execution, no firewall
writes on any host, enforce NO-GO.** `cap.linux.nftables_enforce`
stays off until exact-build VM evidence (VERIFY_TEST_PLAN V8).

## Design (Gemini QA must-fixes applied)
- **Planner is argv-only, never executes.** No subprocess/shell/render
  helper; a plan is an argv tuple plus a separate `stdin_payload`.
  Mutations are one **atomic `nft -f -` transaction** each (setup,
  apply, refresh halves, remove, rollback), payload fed on stdin by a
  future separately-authorised executor — never through a shell.
- Agent-owned `inet ai_soc` table with **separate v4/v6 sets**
  `blocked4`/`blocked6`, each `flags interval, timeout;`,
  `input_guard` chain policy accept, drop rules commented
  `ai-soc-owned`. Table/set/chain names are **hard-coded constants**,
  never caller input; **`flush`/`flush ruleset` is forbidden** in argv
  and payload (constructor-enforced), other tables never touched.
- Single peer element, TTL 1–300s. **TTL refresh is delete-then-add**
  (`refresh_plan`): the delete half carries `on_error=noop_if_enoent`
  (element already expired/absent is success), the add half must
  succeed. The planner does not authorise renewal — budget/cooldown/
  evidence re-derivation stays with lifecycle/policy.
- Peer input is strict and fails closed: protected ranges,
  **IPv4-mapped IPv6 (any), zone ids (`%eth0`), CIDR/prefix incl.
  `/0`, unspecified, multicast, broadcast, leading-dash and
  whitespace/metachar forms refused** in the builder even if policy
  is compromised. Caller-supplied **local/gateway/DNS addresses**
  (`extra_protected=`) are refused as peers too (mapped entries
  protect their embedded IPv4); malformed protected inputs raise
  rather than being ignored.
- `mode="enforce"` plans refused while flag off; removal/rollback
  planning never gated (G5) but still not executed by this module.
  Removal delete is also `noop_if_enoent`.

## VM test script
`scripts/vm_nftables_verify.sh` — **fail-closed**: refuses unless
`AI_SOC_VM_CONFIRMED=disposable-vm`, Linux, `nft`/`python3` present,
run from repo root, and no pre-existing `inet ai_soc` table (unknown
provenance is never adopted or destroyed). It only reads state and
prints argv/payload plans, proves dry-run zero-write by ruleset
byte-compare (mismatch exits non-zero), then lists the manual fault
matrix (atomic setup, refresh ENOENT, kill-after-write,
reboot/sleep/clock, manager flush, Docker hook, protected refusals,
break-glass destroy).

## Rollback plan
1. `destroy table inet ai_soc` via atomic `nft -f -` payload (own
   table only; idempotent teardown — VM VERIFY must confirm destroy
   of an absent table is a no-op on the exact nftables build) —
   works with agent/DB down, via trusted local path.
2. Verify `nft list ruleset` matches pre-install baseline.
3. Flag off, actuator disabled, monitor-only; record evidence.
Rollback never flushes the whole ruleset or other managers' tables.

## Provenance
Copilot design pattern from V7 stage. GLM QA for this stage
**disconnected without a response, then returned empty (HTTP 200, no
content)** on the shorter retry — no verdict, never a pass. Per
Jacob's fallback rule the same packet went to **Gemini (cloud,
Auto)**; its must-fixes (argv-only planner, separate interval/timeout
sets, atomic `nft -f` payload, destroy teardown, protected
mapped/zone/`/0`/multicast/broadcast/local-gateway/DNS inputs,
leading-dash rejection, TTL refresh delete-then-add ENOENT no-op,
hard-coded names + flush ban, VM fail-closed) are applied above.
