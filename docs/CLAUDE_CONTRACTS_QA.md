# Claude Contracts QA — Eleven Contracts

Reviewer: Claude (QA role in the Copilot → Claude → Gemini chain),
18 December 2026.
Provenance caveat (material): this QA ran **summary-only — the file
attachments were rejected**, so Claude reviewed a summary packet, not
the full attached contract/architecture text. The verdict below is
therefore a **provisional** freeze: it freezes the contract text as
reconciled in `docs/CONTRACTS.md`, while every clause depending on an
unverified platform claim stays gated behind a default-off capability
flag (VERIFY V1–V12, marked †) until real-build evidence turns it on.
Nothing here claims Claude read or approved wording it never saw.

Verdict: **FREEZE WITH MUST-FIX**. All eleven must-fixes below are
folded into `docs/CONTRACTS.md`; with them, contracts are **frozen
v0.4 (provisional)** pending real-build VERIFY capability flags.
No backend "enforce" badge and no auto-blocking on any
OS/backend/source cell until that cell's flags are on; macOS v1
remains partial-monitor only.

## Must-fixes and where they landed

| # | Must-fix | Folded into |
|---|---|---|
| 1 | Actuator-owned separate store for budgets/blocks/receipts/consumed approvals; define re-derivation source (protected evidence ingress; policy no write) | G9; Contract 1 (evidence-ingress tier, ACL matrix, re-derivation); Contracts 6–9 |
| 2 | Closed block-eligible event list, completed-transport/authenticated only; ban SYN/UDP/ICMP/port-scan-derived outright | Contract 4 (closed list + banned list); Contract 2 port-scan |
| 3 | Approver key custody/rotation; UI renders actuator canonical action, not AI; approval dual-clock (boot + monotonic) | Contract 8 |
| 4 | Admin-lockout protection: established SSH/RDP peers, recent admin-auth sources, own WAN/local addresses | Contract 5 (dynamic protected set, rechecked at apply) |
| 5 | Dependency/crypto policy: stdlib with sole pinned-Ed25519-library or `ssh-keygen -Y` exception; D10 resolved — defer self-update, v1 manual verified signed tags, TUF later only when specified properly | Contract 11; Deferred list |
| 6 | IPC hardening: first-instance pipe + `PIPE_REJECT_REMOTE_CLIENTS`, root-owned socket directory, uid/gid peer identity (not PID), rate/count caps | Contract 6 |
| 7 | V1–V12 clauses as capability flags, default off, † unverified | G8; Contract 2 flag table |
| 8 | IPv6 /64 granularity vs protected-prefix check; add NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, `::/128` exclusions | Contract 5 (/128 rule; /64 accounting + overlap refusal) |
| 9 | AI tokens per-install keyed HMAC; provider pin rotation signed | Contract 10 |
| 10 | SQLite ≥3.37 STRICT, local filesystem only, macOS fullfsync†, audit prune only behind checkpoint, raw retention only if explicitly enabled | Contract 9 (and Contract 3 `raw_ref`) |
| 11 | Clause-to-test traceability matrix | Contract 11 matrix (G1–G9, C1–C11, D-conditions, V1–V12) |

## Decisions D1–D10 disposition

D1–D9 accepted with Claude's conditions, all in `docs/CONTRACTS.md`:

- D1 TTL max 300 s, no renewal; D2 max 32 active, 600 s/peer per
  **rolling** 24 h + 600 s cooldown — at 32, **reject with alert,
  never evict** an existing block.
- D3 retention v0.3 values kept; raw payload retention only when
  explicitly enabled (must-fix 10).
- D4 Windows monitor-only unless independent hard expiry is proven on
  the exact build (flags `cap.windows.wfp_expiry`† +
  `cap.windows.effective_policy`†).
- D5 evidence freshness ≤120 s, **rechecked at apply time**.
- D6 approval 60 s single-use, dual-clock (wall + boot/monotonic).
- D7 approver/egress (and evidence ingress) as separate tiers.
- D8 IPC 16 KiB frame cap, four typed ops, plus must-fix 6 hardening.
- D9 Tier 1 forwarding bounded summaries only, no raw logs by default.
- Cross-cutting condition: auto-block binds to the **actuator's own
  config generation**; stale-generation candidates are refused and
  re-derived (Contract 6).
- D10 resolved per must-fix 5: self-update deferred out of v1; manual
  verified signed tags; TUF only via a future properly-specified
  amendment.

## Residual state

- Freeze is provisional solely because QA was summary-only
  (attachments rejected) and V1–V12 platform claims are unverified†.
  Each is a default-off capability flag (Contract 2); a flag turns on
  only with exact-build probe/test evidence and reverts on version
  change. Flag off = no corresponding claim anywhere.
- Example configs/schema tightened to the frozen invariants
  (`block_minutes` ≤ 5, `max_active_blocks` ≤ 32, added protected
  prefixes, port-scan rule alert-only/disabled, raw retention off).
- Next gate: real-build VERIFY probes per Contract 2 cell and the
  Contract 11 traceability tests; implementation proceeds behind the
  flags (dry-run/monitor first), enforce badge per backend only after
  its tests pass on that exact build.
