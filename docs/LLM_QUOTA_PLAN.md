# LLM Process and Quota Plan

## Roles

| Role | Primary | Backup | Use |
|---|---|---|---|
| Orchestration, memory, verification, integration, tests | Muse | — | Owns the project record, files, safety checks, and final answer |
| Deep reasoning, architecture, threat model, difficult trade-offs | Microsoft Copilot, GPT-6.2 Sol | **Qwen reasoning model** | One consolidated packet per milestone; no drip-feed prompts |
| Independent QA / adversarial review | Claude, Sonnet with Extra effort where available | Qwen reasoning only if Claude is unavailable and the gate cannot wait | Milestone gates only, sparingly, because free quota is limited |
| Implementation generation and long-context drafting | Gemini | **DeepSeek-Coder specifically** | Module-by-module generation from frozen interfaces/config schema |
| Coding overflow | DeepSeek-Coder | Gemini when quota returns | Explicitly request the Coder variant, not general DeepSeek chat |

Rules:

- Do not spend two premium reasoning quotas on the same question unless it is a QA gate.
- Freeze interfaces and JSON schema before asking a coding model to generate modules.
- Send each model a self-contained packet: objective, constraints, relevant files, output format, and acceptance tests.
- Record model, date, packet, verdict, and quota state in the project ledger after every external LLM run.
- If a model runs out mid-task, stop at a module boundary, save the partial output, and resume with the designated backup rather than restarting.
- Muse verifies code locally with tests before accepting any model output.

## Quota-aware sequence

### Day 0 — Architecture freeze

- Muse: project record, research, architecture v0.1, JSON examples, build plan.
- Copilot GPT-6.2 Sol: one consolidated architecture/threat-model review.
- Claude: no spend until quota is available; then one QA packet on the revised architecture only.
- Qwen/DeepSeek: standby only.

### Day 1 — Contracts before code

- Gemini: JSON Schema refinement, event model, config loader and validation tests.
- Copilot or Qwen reasoning backup: only if a schema/security trade-off remains unresolved.
- Claude: hold quota.
- DeepSeek-Coder: only for overflow test fixtures or a bounded module if Gemini quota ends.

### Day 2 — Linux/macOS agent

- Gemini: collectors and pf/nftables/firewalld/UFW response adapters from frozen interfaces.
- DeepSeek-Coder backup: one adapter at a time if Gemini quota ends.
- Muse: local unit/integration tests with sanitised fixtures; dry-run firewall tests only.

### Day 3 — Windows agent

- Gemini: Event Log collectors and Windows Firewall adapter.
- DeepSeek-Coder backup: bounded PowerShell/service wrapper or parser modules.
- Muse: fixture tests, allowlist/rollback tests, installer review.

### Day 4 — Detection, AI triage, reporting

- Copilot GPT-6.2 Sol or Qwen reasoning backup: detection-rule review and false-positive analysis.
- Gemini/DeepSeek-Coder: rule engine, report, alerting modules.
- Claude: reserve for the integrated QA gate.

### Day 5 — QA and hardening gate

- Claude: one adversarial QA packet covering auto-block safety, privacy, licence boundaries, and failure modes.
- Copilot GPT-6.2 Sol: resolve only material disagreements from Claude QA.
- Muse: patch, retest, update docs/config, and prepare the owner decision list.

Dates may slip with quota. The order and module boundaries do not change merely because a model is unavailable; the designated backup takes the next bounded packet.
