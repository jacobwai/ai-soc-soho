# Final QA — Modules 1–5 (18 Dec 2026)

Verdict: **MUST-FIX before any enforce claim; dry-run/monitor-only
release is sound.** No auto-block/enforce is enabled anywhere:
`mode: dry_run`, auto-block off, AI off, macOS/Windows monitor-only,
Linux nftables candidate unqualified. Nothing in this QA changes that.

## Provenance / honesty note

- Intended final QA was Claude (Sonnet 5.5, Effort Extra) per the
  standing process. **Claude sign-in was blocked** for this run, so
  per Jacob's rule ("when Claude quota runs out, switch to Gemini
  as QA", 18 Dec 2026) the QA was run by **Gemini (cloud browser
  only, selector Auto)** instead.
- Gemini received a **summary only** — no attachments, no full
  source/CONTRACTS text. This is therefore a summary-level QA, not
  a code audit. Findings below are reconciled by Muse against
  CONTRACTS.md v0.4 and the local test suite; anything Gemini
  asserted about code it did not see is treated as unproven until
  checked locally.
- A Claude (or full-source) QA pass remains outstanding and should
  be run before any capability flag is turned on.

## Proven locally (evidence in repo)

- **55 tests pass** (`PYTHONPATH=src python3 -m unittest discover
  -s tests`): Module 1 shared core 16, Module 2 Linux/macOS
  collectors 8, Module 3 Windows 11, Module 4 SOHO/AI 10,
  Module 5 hardening 8, parser/IPC fuzz 2.
- Parser/IPC fuzzing (`tests/test_fuzz_parsers.py`, seeded
  mutations, >10k parser inputs + 2k IPC frames): found and fixed
  a real crash — malformed peer IPs/timestamps raised out of
  journal/audit parsers instead of quarantining. Parsers now
  quarantine (`make_envelope` returns None on EnvelopeError);
  IPC decoder raises only IpcError; forgeable/inferred fuzzed
  evidence never becomes block-eligible.
- Dry-run simulator: zero firewall writes including setup,
  asserted empty (`hardening/simulator.py`, Contract 7/G2).
- IPC: ≤16 KiB length-prefixed JSON, typed ops only, CIDR
  candidates refused, `request_id` replay returns original
  receipt, handler runs once (Contract 6).
- Lifecycle: TTL ≤300 s no renewal, reject-at-32 never evict,
  600 blocked-seconds/peer (IPv6 /64) per rolling 24 h + 600 s
  cooldown, removal/drain never gated (Contract 7).
- Approval: canonical action hash, 60 s single-use, dual-clock
  (wall+monotonic+boot), tamper invalidates (Contract 8).
- AI egress: closed field+value allowlist, command lines/names
  never egress (wire-tested), keyed-HMAC tokens, pinned provider,
  redirect refused, AI off by default with deterministic fallback
  (Contract 10).
- Windows gate: allowlist/protected/admin always win, enforce
  always False even if config asks, override parameter does not
  exist (tested). macOS partial-monitor/unsupported, no enforce.
- Example configs validate: dry_run, TTL 300, max 32, auto-block
  and AI off; protected prefixes incl. CGNAT/ULA/NAT64/6to4.
- Licence manifest validator allows GNU optional components under
  their own licences; project code AGPL-3.0-only (Contract 11).

All of the above is **synthetic/fake-transport/fake-backend**
evidence. It proves the gate logic, not any real OS behaviour.

## Unproven claims (do not rely on)

- Every VERIFY V1–V12 capability flag (†) remains **off**:
  real firewall expiry/rollback (nftables timed sets, firewalld/
  UFW/Docker interactions), Windows WFP hard expiry and
  effective-policy semantics, macOS Endpoint Security/eslogger
  coverage, peer-auth IPC mechanisms in stdlib (V7), SQLite
  durability per OS/filesystem, unforgeable-field claims per
  source (journald/auditd/Windows XML), Sysmon built-in editions,
  Wazuh per-tag licence split, provider terms per AI pin.
- No real-OS test has shown intended traffic blocked, unrelated
  traffic reachable, or recovery when the agent dies between
  firewall write and result recording. The "enforce" badge has
  not been earned on any platform.
- Collector parsers are tested on synthetic fixtures only; no
  live journal/audit/Unified Log/Event Log read path, reader
  bookmarks, loss counters, or silent-source probes are proven.
- Tier 1 wire protocol/enrolment, Ed25519 implementation per
  build, signed-tag install/update, installer consent/rollback,
  and actuator-store persistence are deferred, not implemented.
- Summary-only QA cannot certify absence of bugs in code it did
  not read; 55 passing tests cover the contracts' happy/gate
  paths, not adversarial fuzzing of parsers/IPC.

## P0 — must-fix before enforce (any platform)

1. Real-OS VERIFY evidence per backend (V1–V12) with capability
   flags turned on only by that evidence, never by config alone.
2. Crash-safe lifecycle on a real backend: persist intent before
   apply, verify effective rules, reconcile ambiguous state,
   supervised expiry independent of agent liveness, break-glass.
3. Privileged reader/actuator separation with peer authentication
   proven per OS (V7); policy tier must not write actuator store.
4. P0 coverage contract live: named producer, benign end-to-end
   probe, measurable loss signal per source; rule losing its
   source stops authorising blocks and degrades visibly.
5. Full-source QA (Claude or equivalent) of Modules 1–5 against
   CONTRACTS.md, plus parser/IPC fuzzing, before flags flip.

## P1 — should-fix before wider release

1. Live reader plumbing (journal/audit/Event Log bookmarks,
   cursor loss, boot_id handling) with loss-degradation tests.
2. Installer/rollback with explicit consent for host changes
   (audit rules, drop-logging rules, log sizes/SACLs).
3. Tier 1 enrolment/transport detail, ack semantics end-to-end,
   outbox age sweeper; Ed25519 pinned implementation per build.
4. Per-tag licence manifest populated with exact
   version/tag/digest/interface for every optional component;
   legal review before any commercial distribution.
5. Operator runbook drills: break-glass removal, clock-jump,
   disk-full, firewall-manager reload — on real machines.
6. Fix stale status lines in module docs when publishing
   (e.g. MODULE4.md "not pushed").

## Bottom line

Modules 1–5 are a contract-faithful, dry-run/monitor-only
foundation with gate logic proven by 55 local tests. They are
**not** a blocking product yet, and no document, README, or
release note may imply macOS/Windows auto-block or Linux enforce
until the P0 list is closed with real-OS evidence.
