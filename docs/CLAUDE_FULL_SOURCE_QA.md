# Claude Full-Source QA — reconciliation (18 Dec 2026)

Verdict: **PASS WITH MUST-FIX for dry-run/monitor-only; enforce is
NO-GO.** Claude reviewed the public 55-test commit. Local `0bb54a7`
(65 tests, P0-5 full-source audit, `docs/FULL_SOURCE_QA.md`) had
already fixed part of its findings before the verdict arrived; the
remainder is fixed in this pass with regression tests
(`tests/test_claude_qa.py`, 13 tests; suite now **78 tests**).
Nothing here enables enforcement: every VERIFY V1–V12 capability
flag remains off, there is still no real firewall backend, and
macOS/Windows remain monitor-only.

## Claude P0s vs local state

1. **Actuator performed no recheck; `approval_id` was unsigned
   in-memory authority.** Partly open at `0bb54a7` (lifecycle refused
   protected peers, but the simulator handler trusted its closure,
   ignored frame fields, and `mint_approval` had no signer).
   Fixed: `hardening/simulator.py` rebuilds the candidate from the
   decoded frame and re-runs `policy.decide` (protected/allowlist/
   admin-lockout/health/VERIFY), checks host, config generation and
   TTL ceiling, and re-derives evidence when a validator is
   injected. `hardening/approval.py` now requires an injected
   signer to mint a consumable approval and an injected verifier +
   pinned `key_id` to consume it; unsigned approvals always refuse;
   `ApprovalGate` records consumed ids so copied records cannot
   replay. A bare `approval_id` string is never authority — the
   registered signed object must consume. IPC replay after a
   handler crash returns the failed receipt and never re-runs the
   handler (`hardening/ipc.py` records intent before dispatch).
   Still open (deployment, blocks enforce): real approver tier/key
   custody, Ed25519 pin per build, consumed-id persistence in the
   actuator store, peer-authenticated IPC (V7), real backend.
2. **Overlapping applies bypassed budget/cooldown and renewed TTL.**
   Open at `0bb54a7`, probe-confirmed: repeated applies for one peer
   at the same instant each saw ~0 used seconds. Fixed in
   `hardening/lifecycle.py`: budget counts committed (including
   future) blocked-seconds immediately, an already-active peer
   (IPv6 /64 key) is refused with no renewal, remove-then-reapply
   still counts the original committed seconds, cooldown is set on
   budget exhaustion and not extended by attempts during it, and
   wall/mono clocks must be finite numbers.
3. **VERIFY flags were not wired into decide/actuator.** Open at
   `0bb54a7` (flags existed, overrides could not enable them, but
   nothing consulted them). Fixed: `policy.decide` only returns
   reason `candidate` for an enforce/auto-block config when every
   named `required_capabilities` flag is on — no flag named or any
   flag off degrades to recommend-only `backend_unqualified`;
   `Lifecycle(mode="enforce", capability_flag=...)` refuses while
   its flag is off. All flags are off today, so enforce is NO-GO
   in code, not just in prose.
4. **Config wrong types failed open (e.g. string `"false"`).**
   Partly fixed at `0bb54a7` (editable JSON could no longer widen
   invariants), but non-object sections (`"collector": "https://…"`,
   `"privacy": "x"`), string bools in protected config
   (`raw_retention_enabled: "false"`), non-string provider/mode,
   cloud AI mode in editable JSON, empty
   `require_human_approval_for`, and `capture_command_line: "full"`
   were still accepted. Fixed in `config.py`: every section must be
   an object, values must be plain finite JSON, typed field checks
   throughout, approval-required set must be a superset of the
   contract list. Example configs still validate as dry-run.
5. **Untrusted JSON caused TypeError/SQLite crashes.** Partly fixed
   at `0bb54a7` (parser/IPC fuzz, closed envelope/IPC schemas).
   Fixed remainder: envelope unhashable field types quarantine with
   `EnvelopeError`; `storage.Store.add_event` re-validates the
   envelope and raises `StorageError` instead of `KeyError`;
   `audit()` rejects non-JSON payloads, round-trips payloads, and
   appends under `BEGIN IMMEDIATE` so concurrent writers cannot
   fork the chain; `verify_audit()` returns False on corrupt rows
   instead of crashing; IPC encode/decode reject non-JSON/non-bytes
   frames with `IpcError`; soho egress/outbox/recommendation/
   collector/alerts and the licence manifest reject malformed
   shapes with their own error types (or safe fallbacks for
   transport/digest rendering) instead of `TypeError`/`KeyError`.

## Already fixed locally before Claude's verdict (55 → 65)

Windows channel spoofing into unforgeable evidence, editable-JSON
invariant widening, capability-override enablement + missing
V2/V7/V12 flags, envelope closed schema, IPC UDP/bool-TTL/reuse,
lifecycle protected-peer refusal, IPv6 /64 admin overlap, rules
service grouping + duplicate event IDs, AI egress value allowlist,
macOS parser crashes. See `docs/FULL_SOURCE_QA.md` items 1–9.

## MUST-FIX still open before any enforce claim

- Real-OS VERIFY V1–V12 evidence per backend
  (`docs/VERIFY_TEST_PLAN.md`); flags flip only on that evidence.
- Privileged reader/evidence-ingress/actuator/approver/egress tiers
  with peer authentication (V7), protected evidence store +
  re-derivation wired to live sources, actuator-store ACLs and
  consumed-approval persistence, approver key custody.
- Live P0 reader plumbing, probes and loss degradation; storage
  durability per OS/filesystem; Tier 1 enrolment/transport;
  installer consent/rollback; per-tag licence manifest population
  + legal review.

## Bottom line

Dry-run/monitor-only: **PASS WITH MUST-FIX** (the must-fixes above
are the enforce gate, and Claude's code-level P0s are now closed
with tests). Enforce/auto-block on any platform: **NO-GO** until
VERIFY evidence and the privileged tiers exist.
