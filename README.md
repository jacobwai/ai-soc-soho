# AI-Powered SOC — SOHO / Single Computer

Architecture-first project pack, v0.1.

Start here:

1. `docs/TARGET_ARCHITECTURE.md` — target architecture, modular design, P0 minimum logs, auto-block safeguards, GNU component strategy.
2. `docs/MINIMUM_LOG_ASSESSMENT.md` — score a host before installation.
3. `docs/LLM_QUOTA_PLAN.md` — Copilot / Claude / Gemini roles, Qwen reasoning backup, DeepSeek-Coder coding backup, day-by-day quota plan.
4. `docs/BUILD_PLAN.md` — phased build for Linux/macOS and Windows.
5. `config/` — JSON schema, Linux/macOS example, Windows example, and detection-rule example. All examples default to dry-run, auto-block disabled, AI disabled, and no raw-log sending.

Next gate: one consolidated Copilot GPT-6.2 Sol architecture review, then Claude QA when quota allows. No code generation until the architecture/config contracts are frozen.

## Licence

Copyright (C) 2026 Jacob Wai.

This project's own code and documentation are licensed under the GNU Affero General Public License version 3 only (AGPL-3.0-only). The full licence text will be included as `LICENSE` before the repository is made public. Third-party components integrated by this project remain under their own licences; see `docs/TARGET_ARCHITECTURE.md` for the component strategy and verification requirement.
