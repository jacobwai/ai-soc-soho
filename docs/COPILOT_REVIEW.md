# Copilot Review — Architecture v0.1

Reviewer: Microsoft Copilot, GPT-6.2 Sol (selector and response footer verified in cloud browser)
Date: 18 December 2026
Verdict: **PASS WITH MUST-FIX**

Copilot passed the architecture direction but said not to start production code generation or enable auto-blocking yet. The local-first design, offline detection, and separation of AI advice from deterministic enforcement are sound. The unproved claims are P0 coverage across all three operating systems and temporary blocks remaining temporary when the agent fails.

## Must-fix findings incorporated into v0.2

1. **Crash-safe expiry.** Backend-owned expiry or a separately supervised recovery mechanism; persist intent before mutation, verify effective state afterwards, reconcile ambiguous outcomes after crash, and disable new blocks if ownership/audit/recovery cannot be verified.
2. **Privileged actuator boundary.** Collectors/parsers/reports/AI stay unprivileged. A narrowly privileged actuator accepts authenticated local IPC with typed, bounded operations only — no shell strings, paths, or arbitrary firewall syntax. Invariant safety limits live outside editable JSON; config may tighten, never bypass. Tier 1 recommendations must be authenticated, host-bound, expiring, replay-resistant, and locally revalidated.
3. **P0 coverage contract.** Each signal needs a named producer, prerequisites, expected fields, benign end-to-end probe, and measurable loss signal on a clean supported install. Disabled/inaccessible/lossy/unsupported sources are tracked separately; a rule that loses a required source stops authorising blocks.
4. **AI data boundary.** Cloud export is a field allowlist enforced before provider calls. Log text/enrichment is untrusted input; cited event IDs are validated, output escaped, and generated prose never becomes policy input or executable approval.
5. **Integrity/recovery limits.** A same-host hash chain does not prove integrity against a privileged attacker who can replace database and checkpoint. Define Tier 0 verification honestly, offer optional external checkpoints, surface cursor loss/truncation/corruption/disk pressure, and freeze update trust roots, rotation/revocation, downgrade protection, and known-good recovery without resurrecting expired blocks.
6. **Licence/distribution evidence.** Core licence is AGPL-3.0-only. Every optional integration is gated on exact version, edition, artifact digest, interface, and redistribution decision. Subprocess/API is a default, not a legal safe harbour. Correct records for Wazuh (AGPL engine, dual-licensed shared modules, GPLv2 remainder), osquery (Apache-2.0 OR GPL-2.0-only; record option selected), and remove TheHive from the baseline unless its exact edition/terms are cleared.

## Platform consequences

- **macOS:** monitor-only in the first release unless a supported enforcement path is proven. Do not use `pf` as the broad-release path; evaluate Network Extension. Prove execution/security feed via `eslogger` or a signed Endpoint Security client; socket snapshots are partial.
- **Linux:** explicit kernel audit rules, lost-record counters, process-attributed connect source, resolver-specific DNS blind spots, SELinux/AppArmor denials, journal suppression/reboot gaps. Qualify each firewall backend separately; nftables timed sets are the preferred expiry mechanism.
- **Windows:** add 4719, 4698–4702, targeted 4657 with SACLs, and filtered WFP 5152/5157/5154/5156 with volume budgeting. Prove 4688 and command-line capture separately. An explicit Windows block overrides a conflicting allow, so allow rules are not a rescue mechanism.
- **Auto-block scope:** fresh deduplicated local evidence tied to a transport peer and eligible service; start with new inbound traffic to the implicated service, not host-wide denial; recompute management-path protection before application and after network changes; cumulative ban limit/cooldown; offline break-glass removing only agent-owned rules.

## Contracts to freeze before code generation

Support/capability matrix; event/evidence envelope; config/rules/policy precedence and non-overridable limits; actuator/recovery invariants; storage/audit/forwarding; AI/privacy egress; release/conformance with pinned dependency/licence manifest and real-OS failure-injection tests.

Release rule: no backend gets an “enforce” badge until real-OS tests prove intended traffic is blocked, unrelated traffic remains reachable, and recovery works when the agent dies between firewall write and result recording.

## Next gate

Claude QA on architecture v0.2 completed 18 Dec 2026 (Sonnet 5.5 Extra): FAIL for freezing contracts now, blockers B1–B6 — see `docs/CLAUDE_QA_REVIEW.md`, incorporated in v0.3. Gemini implementation only after the eleven QA contracts are written and frozen. Qwen remains reasoning backup; DeepSeek-Coder specifically remains coding backup.
