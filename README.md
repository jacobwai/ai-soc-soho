# AI-Powered SOC — SOHO / Single Computer

Architecture-first project pack, v0.4 — eleven contracts **frozen (provisional)** pending real-build VERIFY capability flags.

Implementation status: Modules 1–5 are implemented (shared core;
Linux/macOS collectors; Windows collectors + monitor-only gate; SOHO
collector/AI egress/alerts; hardening dry-run simulator/IPC/lifecycle/
approval/licence manifest) with **205 automated tests passing**, plus a Linux monitor MVP running program (`python3 -m ai_soc`: journald/file ingestion, event-time detection with alert lane, incidents, console/file notification, CLI/watch front end; see `docs/CLAUDE_DESIGN.md`).
This remains a dry-run/monitor evaluation codebase: no platform is
enforce-capable yet, and no auto-blocking may be claimed until the
relevant real-OS VERIFY capability flags are proven on the exact build.

Start here:

1. `docs/TARGET_ARCHITECTURE.md` — target architecture, modular design, P0 minimum logs, auto-block safeguards, GNU component strategy.
2. `docs/MINIMUM_LOG_ASSESSMENT.md` — score a host before installation.
3. `docs/LLM_QUOTA_PLAN.md` — Copilot / Claude / Gemini roles, Qwen reasoning backup, DeepSeek-Coder coding backup, day-by-day quota plan.
4. `docs/BUILD_PLAN.md` — phased build for Linux/macOS and Windows.
5. `docs/COPILOT_REVIEW.md` — Copilot GPT-6.2 Sol review (PASS WITH MUST-FIX), incorporated in v0.2.
6. `docs/CLAUDE_QA_REVIEW.md` — Claude Sonnet 5.5 Extra QA (FAIL for freezing contracts now; blockers B1–B6), incorporated in v0.3.
7. `docs/CONTRACTS.md` — eleven contracts, **frozen v0.4 (provisional)**: Copilot GPT-6.2 Sol draft reconciled against v0.3, then Claude QA FREEZE WITH MUST-FIX folded in; unverified platform claims (V1–V12†) gated behind default-off capability flags.
8. `docs/COPILOT_CONTRACTS_REVIEW.md` — contracts provenance, B1–B6 closure mapping, decisions D1–D10, VERIFY list.
9. `docs/CLAUDE_CONTRACTS_QA.md` — Claude QA verdict (FREEZE WITH MUST-FIX, provisional: summary-only, attachments rejected), must-fix mapping and D1–D10 disposition.
10. `docs/OPERATOR_GUIDE.md` — Tier 0 dry-run evaluation for Linux/macOS/Windows, JSON configuration, P0 coverage-report reading, alerts, break-glass/disable-and-drain semantics, non-enforce status, VERIFY gates and licence manifest. `docs/USER_GUIDE.md` — step-by-step guide to running every function/script/test/config/simulator/probe/VM script with expected output and rollback warnings. `docs/PLAIN_ENGLISH_GUIDE.md` — plain-English assessment vs typical open-source SOC topics plus every accessible function/class/script: inputs, logic, output. `docs/TRACEABILITY.md` — complete function → code (`path:line`) → design-requirement map (Contracts 0–11, VERIFY V1–V12, Modules 1–5, invariants G1–G9), generated from an AST inventory of `src/` + `scripts/`. `docs/MISSING_MODULES.md` — prioritised P0/P1/P2 inventory of operational gaps vs Security Onion/Wazuh-class stacks (44 items; enforce NO-GO). `docs/CLAUDE_DESIGN.md` — Claude-designed Linux monitor MVP: D1–D6 fault fixes, running pipeline, Python CLI front end, monitor-only.
11. `docs/FULL_SOURCE_QA.md` — P0-5 full-source audit vs contracts (9 P0 bugs fixed); `docs/CLAUDE_FULL_SOURCE_QA.md` — Claude full-source QA reconciliation (PASS WITH MUST-FIX dry-run, enforce NO-GO, 78 tests); `docs/VERIFY_TEST_PLAN.md` — V1–V12 exact-build evidence, pass/fail, flag-flip and rollback rules. `docs/FINAL_QA.md` — Gemini summary-only QA. `docs/RELEASE_PROCESS.md` + `release/licence-manifest.json` + `scripts/verify_release.py` — V2/V12 release integrity (draft-unsigned manifest, no signed tag yet). `docs/V7_PEER_AUTH.md`, `docs/V8_NFTABLES_HARNESS.md`, `docs/V9_FIREWALLD_UFW_HARNESS.md`, `docs/V10_V3_MACOS.md` — dry-run peer-auth, Linux firewall plan builders and macOS coverage probes (flags off, enforce NO-GO).
12. `docs/MODULE1.md`–`docs/MODULE5.md` — module-by-module implementation notes, provenance, contract reconciliations and deferred work.
13. `config/` — JSON schema, Linux/macOS example, Windows example, and detection-rule example. All examples default to dry-run, auto-block disabled, AI disabled, and no raw-log sending.

Next gate: real-build VERIFY probes (V1–V12† capability flags, default off) and the Contract 11 clause-to-test suite, per OS/backend/source cell. No backend "enforce" badge and no auto-blocking on a cell until its flags are on; macOS is partial-monitor only in v1; v1 installs are manual verified signed tags (self-update deferred).

## Licence

Copyright (C) 2026 Jacob Wai.

This project's own code and documentation are licensed under the GNU Affero General Public License version 3 only (AGPL-3.0-only); the full licence text is in `LICENSE`. Third-party components integrated by this project remain under their own licences; see `docs/TARGET_ARCHITECTURE.md` for the component strategy and per-tag verification requirement.
