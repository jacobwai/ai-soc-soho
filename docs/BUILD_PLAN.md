# Build Plan

## Phase 0 — Architecture and contracts

- Target architecture, minimum-log assessment, GNU component shortlist.
- JSON config examples and schema.
- Copilot reasoning review; Claude QA gate when quota allows.
- Exit: interfaces, event model, response safeguards, and acceptance tests frozen.

## Phase 1 — Shared core

- JSON config loader/validator, event model, SQLite storage, audit hash chain.
- Rule engine, risk scoring, policy engine, dry-run response.
- Health checks and minimum-log coverage report.
- Exit: fixture events produce deterministic incidents and recommended actions.

## Phase 2 — Linux/macOS version

- Linux journal/auth/audit/firewall/package/systemd collectors.
- macOS Unified Log, launchd/login-item/profile, pf/Application Firewall collectors.
- nftables/firewalld/UFW and macOS pf response adapters with expiry/rollback.
- systemd and launchd packaging.
- Exit: Tier 0 runs on Linux and macOS in dry-run, then controlled enforce test.

## Phase 3 — Windows version

- Security/System/Defender/Firewall/PowerShell/Task Scheduler/WMI/RDP collectors.
- Windows Firewall response adapter with dedicated rule group, expiry, rollback.
- Windows Service/Task Scheduler packaging and least-privilege response helper.
- Exit: Tier 0 runs on Windows in dry-run, then controlled enforce test.

## Phase 4 — SOHO collector and AI triage

- Store-and-forward agent transport, enrolment, mTLS/shared-secret reference.
- Incident clustering, redacted AI summaries, daily digest, webhook/email alerts.
- Optional Suricata/Wazuh/Lynis/ClamAV/Fail2Ban/Velociraptor integrations.
- Exit: multiple agents report to one lightweight collector; AI can be disabled without losing detection/blocking.

## Phase 5 — Hardening and release

- Claude adversarial QA, Copilot resolution of material findings.
- Licence/NOTICE pack for every bundled or integrated component.
- Installer, uninstaller, rollback, backup/export, operator guide.
- Exit: acceptance criteria in TARGET_ARCHITECTURE.md pass on all three platforms.
