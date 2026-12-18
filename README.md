# AI-Powered SOC — SOHO / Single Computer

Architecture-first project pack, v0.3.

Start here:

1. `docs/TARGET_ARCHITECTURE.md` — target architecture, modular design, P0 minimum logs, auto-block safeguards, GNU component strategy.
2. `docs/MINIMUM_LOG_ASSESSMENT.md` — score a host before installation.
3. `docs/LLM_QUOTA_PLAN.md` — Copilot / Claude / Gemini roles, Qwen reasoning backup, DeepSeek-Coder coding backup, day-by-day quota plan.
4. `docs/BUILD_PLAN.md` — phased build for Linux/macOS and Windows.
5. `docs/COPILOT_REVIEW.md` — Copilot GPT-6.2 Sol review (PASS WITH MUST-FIX), incorporated in v0.2.
6. `docs/CLAUDE_QA_REVIEW.md` — Claude Sonnet 5.5 Extra QA (FAIL for freezing contracts now; blockers B1–B6), incorporated in v0.3.
7. `config/` — JSON schema, Linux/macOS example, Windows example, and detection-rule example. All examples default to dry-run, auto-block disabled, AI disabled, and no raw-log sending.

Next gate: write and freeze the eleven contracts listed in `docs/CLAUDE_QA_REVIEW.md` §4 (threat model, capability matrix, envelope v1, source registry, policy precedence, actuator IPC, block lifecycle, approval record, storage/audit, AI egress, release/conformance). No code generation until those contracts are frozen; macOS is partial-monitor only in v1.

## Licence

Copyright (C) 2026 Jacob Wai.

This project's own code and documentation are licensed under the GNU Affero General Public License version 3 only (AGPL-3.0-only); the full licence text is in `LICENSE`. Third-party components integrated by this project remain under their own licences; see `docs/TARGET_ARCHITECTURE.md` for the component strategy and per-tag verification requirement.
