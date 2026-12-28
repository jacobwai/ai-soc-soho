# Traceability — Function → Code → Design Requirements

Status: generated from an AST inventory of the actual tree at the V4+V11 state (192 tests). **Update (Linux monitor MVP, 205 tests):** new modules `ai_soc.cli/service/pipeline/incidents/notify/query`, `ai_soc.detect.*`, `ai_soc.ingest.*` and `__main__` were added after this inventory (see `docs/CLAUDE_DESIGN.md`); they are not yet rows in the 353-row table below — regenerate this inventory before claiming complete traceability again. Copilot GPT-6.2 Sol was asked to draft the completion documents but could not inspect the code, so that draft was **not** used as evidence; this document was built by Muse as editor/reviewer from `src/` and `scripts/` directly. Regenerate/extend it whenever a public symbol is added — a symbol absent from this file is a documentation defect.

## How to read this document

- **Contracts** = `docs/CONTRACTS.md` frozen v0.4 provisional, Contracts 0–11 (0 = global invariants G1–G9).
- **VERIFY** = `docs/VERIFY_TEST_PLAN.md` V1–V12. Every capability flag defaults **off**; a row naming a V-item means the code supports that evidence gate, **not** that the capability is proven or enabled.
- **Module/stage** = Modules 1–5 (`docs/MODULE1.md`–`MODULE5.md`) or the later VERIFY stage doc (`docs/V*.md`, `docs/LINUX_EVIDENCE_PROBES.md`, `docs/RELEASE_PROCESS.md`).
- **Invariants** = G1 deterministic policy decides, AI never acts · G2 dry-run defaults, zero firewall writes · G3 one external IP, temporary inbound only, human approval beyond · G4 JSON tightens never widens · G5 removal/expiry never gated · G6 loss visible, silence ≠ zero · G7 macOS partial-monitor, no auto-block · G8 flags default off, exact-build only · G9 actuator store separation.
- **Tests** = test module(s) under `tests/` exercising the row's file (synthetic fixtures; no live logs/firewall). VM/manual matrices are in the `scripts/vm_*`, `scripts/mac_*` and `scripts/win_*` scripts.
- **Coverage rule:** every public (non-underscore) top-level function, class, public method, public module constant/data, Python script, shell/PowerShell script and shell function in `src/` + `scripts/` has exactly one row. Package `__init__.py` modules are rows too. Private helpers are covered through their public callers.
- **Coverage count:** 353 rows = 42 modules, 106 functions, 51 classes, 52 methods, 92 constants, 6 scripts, 4 shell functions, across 42 Python files and 6 shell/PowerShell scripts.

Current claim ceiling for every row: **dry-run / monitor / recommend-only; enforce NO-GO on every platform** until the named VERIFY evidence exists on the exact build and a human flips the flag in protected-tier config.

## Requirement → code (reverse index)

| Requirement | Implementing files |
|---|---|
| Contract 0 — Global invariants | `src/ai_soc/__init__.py`, `src/ai_soc/config.py`, `src/ai_soc/envelope.py`, `src/ai_soc/health.py`, `src/ai_soc/policy.py`, `src/ai_soc/rules.py`, `src/ai_soc/storage.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/audit.py`, `src/ai_soc/collectors/common.py`, `src/ai_soc/collectors/journal.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/persistence.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_events.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/collectors/windows_persistence.py`, `src/ai_soc/soho/__init__.py`, `src/ai_soc/soho/ai_egress.py`, `src/ai_soc/soho/alerts.py`, `src/ai_soc/soho/collector.py`, `src/ai_soc/soho/outbox.py`, `src/ai_soc/soho/recommendation.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/approval.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/ipc.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/manifest.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/peer_auth.py`, `src/ai_soc/hardening/simulator.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/linux_evidence.py`, `src/ai_soc/probes/macos_coverage.py`, `src/ai_soc/probes/sysmon_evidence.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/probe_linux_evidence.py`, `scripts/verify_release.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/mac_macos_verify.sh`, `scripts/win_sysmon_verify.ps1`, `scripts/win_wfp_policy_verify.ps1` |
| Contract 1 — Threat/trust/privilege tiers | `src/ai_soc/storage.py`, `src/ai_soc/soho/ai_egress.py`, `src/ai_soc/soho/alerts.py`, `src/ai_soc/hardening/ipc.py`, `src/ai_soc/hardening/peer_auth.py` |
| Contract 2 — Support/capability matrix | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/audit.py`, `src/ai_soc/collectors/journal.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_events.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/linux_evidence.py`, `src/ai_soc/probes/macos_coverage.py`, `src/ai_soc/probes/sysmon_evidence.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/probe_linux_evidence.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/mac_macos_verify.sh`, `scripts/win_sysmon_verify.ps1`, `scripts/win_wfp_policy_verify.ps1` |
| Contract 3 — Event envelope | `src/ai_soc/envelope.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/audit.py`, `src/ai_soc/collectors/common.py`, `src/ai_soc/collectors/journal.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/persistence.py`, `src/ai_soc/collectors/windows_events.py`, `src/ai_soc/collectors/windows_persistence.py` |
| Contract 4 — P0 source registry | `src/ai_soc/envelope.py`, `src/ai_soc/health.py`, `src/ai_soc/rules.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/audit.py`, `src/ai_soc/collectors/common.py`, `src/ai_soc/collectors/journal.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/persistence.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_events.py`, `src/ai_soc/collectors/windows_persistence.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/linux_evidence.py`, `src/ai_soc/probes/macos_coverage.py`, `src/ai_soc/probes/sysmon_evidence.py`, `scripts/probe_linux_evidence.py`, `scripts/mac_macos_verify.sh`, `scripts/win_sysmon_verify.ps1` |
| Contract 5 — Config/policy/protected set | `src/ai_soc/config.py`, `src/ai_soc/policy.py`, `src/ai_soc/rules.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/simulator.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/win_wfp_policy_verify.ps1` |
| Contract 6 — Actuator IPC | `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/ipc.py`, `src/ai_soc/hardening/peer_auth.py`, `src/ai_soc/hardening/simulator.py` |
| Contract 7 — Block lifecycle | `src/ai_soc/policy.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/simulator.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/win_wfp_policy_verify.ps1` |
| Contract 8 — Approval/recommendation | `src/ai_soc/soho/__init__.py`, `src/ai_soc/soho/collector.py`, `src/ai_soc/soho/recommendation.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/approval.py`, `src/ai_soc/hardening/simulator.py` |
| Contract 9 — Storage/audit/forwarding | `src/ai_soc/storage.py`, `src/ai_soc/soho/__init__.py`, `src/ai_soc/soho/collector.py`, `src/ai_soc/soho/outbox.py` |
| Contract 10 — AI egress | `src/ai_soc/soho/__init__.py`, `src/ai_soc/soho/ai_egress.py`, `src/ai_soc/soho/alerts.py` |
| Contract 11 — Release/conformance | `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/manifest.py`, `src/ai_soc/probes/__init__.py`, `scripts/verify_release.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/mac_macos_verify.sh`, `scripts/win_sysmon_verify.ps1`, `scripts/win_wfp_policy_verify.ps1` |
| VERIFY V1 — `cap.windows.sysmon_builtin` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_events.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/sysmon_evidence.py`, `scripts/win_sysmon_verify.ps1` |
| VERIFY V2 — `cap.release.licence_manifest` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/hardening/manifest.py`, `scripts/verify_release.py` |
| VERIFY V3 — `cap.macos.endpoint_security` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/macos_coverage.py`, `scripts/mac_macos_verify.sh` |
| VERIFY V4 — `cap.windows.wfp_expiry` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/win_wfp_policy_verify.ps1` |
| VERIFY V5 — `cap.linux.journal_unforgeable` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/journal.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/probes/linux_evidence.py`, `scripts/probe_linux_evidence.py` |
| VERIFY V6 — `cap.linux.auditd_coverage` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/audit.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/linux_evidence.py`, `scripts/probe_linux_evidence.py` |
| VERIFY V7 — `cap.ipc.peer_auth` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/ipc.py`, `src/ai_soc/hardening/peer_auth.py`, `src/ai_soc/hardening/simulator.py` |
| VERIFY V8 — `cap.linux.nftables_enforce` (off) | `src/ai_soc/health.py`, `src/ai_soc/policy.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/hardening/nftables_plan.py`, `scripts/vm_nftables_verify.sh` |
| VERIFY V9 — `cap.linux.firewalld_ufw_enforce` (off) | `src/ai_soc/health.py`, `src/ai_soc/policy.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/ufw_plan.py`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh` |
| VERIFY V10 — `cap.macos.monitor_coverage` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/persistence.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/macos_coverage.py`, `scripts/mac_macos_verify.sh` |
| VERIFY V11 — `cap.windows.effective_policy` (off) | `src/ai_soc/health.py`, `src/ai_soc/policy.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/hardening/simulator.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/win_wfp_policy_verify.ps1` |
| VERIFY V12 — `cap.release.signed_tags` (off) | `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/registry.py`, `scripts/verify_release.py` |
| Invariant G1 | `src/ai_soc/__init__.py`, `src/ai_soc/policy.py`, `src/ai_soc/rules.py`, `src/ai_soc/soho/__init__.py`, `src/ai_soc/soho/ai_egress.py`, `src/ai_soc/soho/alerts.py`, `src/ai_soc/soho/collector.py`, `src/ai_soc/soho/recommendation.py`, `src/ai_soc/hardening/approval.py`, `src/ai_soc/hardening/ipc.py`, `src/ai_soc/hardening/peer_auth.py`, `src/ai_soc/hardening/simulator.py` |
| Invariant G2 | `src/ai_soc/__init__.py`, `src/ai_soc/config.py`, `src/ai_soc/policy.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/soho/__init__.py`, `src/ai_soc/soho/ai_egress.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/simulator.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/win_wfp_policy_verify.ps1` |
| Invariant G3 | `src/ai_soc/__init__.py`, `src/ai_soc/policy.py`, `src/ai_soc/rules.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/hardening/approval.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/windows_wfp_policy.py` |
| Invariant G4 | `src/ai_soc/__init__.py`, `src/ai_soc/config.py`, `src/ai_soc/policy.py` |
| Invariant G5 | `src/ai_soc/__init__.py`, `src/ai_soc/storage.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/lifecycle.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/peer_auth.py`, `src/ai_soc/hardening/simulator.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/win_wfp_policy_verify.ps1` |
| Invariant G6 | `src/ai_soc/__init__.py`, `src/ai_soc/envelope.py`, `src/ai_soc/health.py`, `src/ai_soc/rules.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/audit.py`, `src/ai_soc/collectors/common.py`, `src/ai_soc/collectors/journal.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/persistence.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_events.py`, `src/ai_soc/collectors/windows_persistence.py`, `src/ai_soc/soho/collector.py`, `src/ai_soc/soho/outbox.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/linux_evidence.py`, `src/ai_soc/probes/macos_coverage.py`, `src/ai_soc/probes/sysmon_evidence.py`, `scripts/probe_linux_evidence.py`, `scripts/mac_macos_verify.sh`, `scripts/win_sysmon_verify.ps1` |
| Invariant G7 | `src/ai_soc/__init__.py`, `src/ai_soc/collectors/listeners.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/persistence.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/macos_coverage.py`, `scripts/mac_macos_verify.sh` |
| Invariant G8 | `src/ai_soc/__init__.py`, `src/ai_soc/health.py`, `src/ai_soc/collectors/__init__.py`, `src/ai_soc/collectors/macos.py`, `src/ai_soc/collectors/registry.py`, `src/ai_soc/collectors/windows_monitor.py`, `src/ai_soc/hardening/__init__.py`, `src/ai_soc/hardening/firewalld_plan.py`, `src/ai_soc/hardening/linux_fw_plan.py`, `src/ai_soc/hardening/manifest.py`, `src/ai_soc/hardening/nftables_plan.py`, `src/ai_soc/hardening/peer_auth.py`, `src/ai_soc/hardening/ufw_plan.py`, `src/ai_soc/probes/__init__.py`, `src/ai_soc/probes/linux_evidence.py`, `src/ai_soc/probes/macos_coverage.py`, `src/ai_soc/probes/sysmon_evidence.py`, `src/ai_soc/probes/windows_wfp_policy.py`, `scripts/probe_linux_evidence.py`, `scripts/verify_release.py`, `scripts/vm_nftables_verify.sh`, `scripts/vm_firewalld_verify.sh`, `scripts/vm_ufw_verify.sh`, `scripts/mac_macos_verify.sh`, `scripts/win_sysmon_verify.ps1`, `scripts/win_wfp_policy_verify.ps1` |
| Invariant G9 | `src/ai_soc/__init__.py`, `src/ai_soc/storage.py` |

## Symbol → code → requirements (complete inventory)

### `scripts/probe_linux_evidence.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `scripts/probe_linux_evidence.py` | module | `scripts/probe_linux_evidence.py:1` | Read-only V5/V6 probe: analyse operator-supplied files, print evidence | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `SYNTHETIC_JOURNAL` | constant | `scripts/probe_linux_evidence.py:13` | Public constant/data for: Read-only CLI over operator-supplied Linux evidence files | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `SYNTHETIC_AUDIT` | constant | `scripts/probe_linux_evidence.py:21` | Public constant/data for: Read-only CLI over operator-supplied Linux evidence files | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `main` | function | `scripts/probe_linux_evidence.py:27` | Read-only CLI over operator-supplied Linux evidence files | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

### `scripts/verify_release.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `scripts/verify_release.py` | module | `scripts/verify_release.py:1` | Release-integrity check (VERIFY V2/V12), stdlib only, no network. | C11 | V2,V12 | V2/V12 | G8 | test_release_integrity |

| `SECRET_PATTERNS` | constant | `scripts/verify_release.py:31` | Public constant/data for: Release-integrity checker; draft passes, --release fails until signed/verified | C11 | V2,V12 | V2/V12 | G8 | test_release_integrity |

| `SKIP_SUFFIXES` | constant | `scripts/verify_release.py:39` | Public constant/data for: Release-integrity checker; draft passes, --release fails until signed/verified | C11 | V2,V12 | V2/V12 | G8 | test_release_integrity |

| `tracked_files` | function | `scripts/verify_release.py:42` | Release-integrity checker; draft passes, --release fails until signed/verified | C11 | V2,V12 | V2/V12 | G8 | test_release_integrity |

| `check` | function | `scripts/verify_release.py:57` | Release-integrity checker; draft passes, --release fails until signed/verified | C11 | V2,V12 | V2/V12 | G8 | test_release_integrity |

| `main` | function | `scripts/verify_release.py:160` | Release-integrity checker; draft passes, --release fails until signed/verified | C11 | V2,V12 | V2/V12 | G8 | test_release_integrity |

### `src/ai_soc/__init__.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/__init__.py` | module | `src/ai_soc/__init__.py:1` | AI SOC shared core (Module 1). Contracts: docs/CONTRACTS.md v0.4. | C1-C11 | — | M1 | G1-G9 | test_module1 |

### `src/ai_soc/collectors/__init__.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/__init__.py` | module | `src/ai_soc/collectors/__init__.py:1` | Collectors (Modules 2-3): pure parsers, no I/O, no enforcement. | C2,C3,C4 | V1-V12 (flags) | M2-M3 | G6,G8 | test_module2,test_module3 |

### `src/ai_soc/collectors/audit.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/audit.py` | module | `src/ai_soc/collectors/audit.py:1` | Linux auditd text parser (pure), explicit record types only. | C2,C3,C4 | V6 | M2 | G6 | test_module2,test_fuzz_parsers |

| `parse_audit_line` | function | `src/ai_soc/collectors/audit.py:32` | Pure Linux auditd parser; addr= inferred, monitor-only | C2,C3,C4 | V6 | M2 | G6 | test_module2,test_fuzz_parsers |

| `parse_audit_lines` | function | `src/ai_soc/collectors/audit.py:64` | Pure Linux auditd parser; addr= inferred, monitor-only | C2,C3,C4 | V6 | M2 | G6 | test_module2,test_fuzz_parsers |

### `src/ai_soc/collectors/common.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/common.py` | module | `src/ai_soc/collectors/common.py:1` | Shared envelope construction for collectors (Contract 3). | C3,C4 | — | M2 | G6 | test_module2,test_module3 |

| `CollectorContext` | class | `src/ai_soc/collectors/common.py:14` | Shared collector envelope construction | C3,C4 | — | M2 | G6 | test_module2,test_module3 |

| `iso_utc` | function | `src/ai_soc/collectors/common.py:21` | Shared collector envelope construction | C3,C4 | — | M2 | G6 | test_module2,test_module3 |

| `make_envelope` | function | `src/ai_soc/collectors/common.py:26` | Shared collector envelope construction | C3,C4 | — | M2 | G6 | test_module2,test_module3 |

### `src/ai_soc/collectors/journal.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/journal.py` | module | `src/ai_soc/collectors/journal.py:1` | Linux journald JSON parser (pure). Peer IP sits in MESSAGE text, | C2,C3,C4 | V5 | M2 | G6 | test_module2,test_fuzz_parsers |

| `parse_journal_record` | function | `src/ai_soc/collectors/journal.py:23` | Pure journald parser; MESSAGE peer is forgeable | C2,C3,C4 | V5 | M2 | G6 | test_module2,test_fuzz_parsers |

| `parse_journal_lines` | function | `src/ai_soc/collectors/journal.py:62` | Pure journald parser; MESSAGE peer is forgeable | C2,C3,C4 | V5 | M2 | G6 | test_module2,test_fuzz_parsers |

### `src/ai_soc/collectors/listeners.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/listeners.py` | module | `src/ai_soc/collectors/listeners.py:1` | Listening-socket snapshot parsers + diff (pure). | C2,C3,C4 | V10 (partial snapshot) | M2 | G6,G7 | test_module2 |

| `parse_ss` | function | `src/ai_soc/collectors/listeners.py:19` | Listener snapshot parsers/diff; alert-only, no port-scan claim | C2,C3,C4 | V10 (partial snapshot) | M2 | G6,G7 | test_module2 |

| `parse_lsof` | function | `src/ai_soc/collectors/listeners.py:29` | Listener snapshot parsers/diff; alert-only, no port-scan claim | C2,C3,C4 | V10 (partial snapshot) | M2 | G6,G7 | test_module2 |

| `diff_listeners` | function | `src/ai_soc/collectors/listeners.py:39` | Listener snapshot parsers/diff; alert-only, no port-scan claim | C2,C3,C4 | V10 (partial snapshot) | M2 | G6,G7 | test_module2 |

### `src/ai_soc/collectors/macos.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/macos.py` | module | `src/ai_soc/collectors/macos.py:1` | macOS Unified Log / eslogger parsers (pure), partial-monitor only. | C2,C3,C4 | V3,V10 | M2 | G6,G7,G8 | test_module2 |

| `parse_unified_record` | function | `src/ai_soc/collectors/macos.py:21` | macOS Unified Log/eslogger parsers; partial-monitor only | C2,C3,C4 | V3,V10 | M2 | G6,G7,G8 | test_module2 |

| `parse_eslogger_record` | function | `src/ai_soc/collectors/macos.py:53` | eslogger exec events: parsed for visibility, tagged unsupported | C2,C3,C4 | V3,V10 | M2 | G6,G7,G8 | test_module2 |

| `parse_macos_lines` | function | `src/ai_soc/collectors/macos.py:70` | macOS Unified Log/eslogger parsers; partial-monitor only | C2,C3,C4 | V3,V10 | M2 | G6,G7,G8 | test_module2 |

### `src/ai_soc/collectors/persistence.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/persistence.py` | module | `src/ai_soc/collectors/persistence.py:1` | Persistence snapshot diff (pure): cron/systemd/launchd paths. | C3,C4 | V10 (per-user gap) | M2 | G6,G7 | test_module2 |

| `LINUX_PATHS` | constant | `src/ai_soc/collectors/persistence.py:11` | Public constant/data for: Linux/macOS persistence snapshot diff; alert-only | C3,C4 | V10 (per-user gap) | M2 | G6,G7 | test_module2 |

| `MACOS_PATHS` | constant | `src/ai_soc/collectors/persistence.py:14` | Public constant/data for: Linux/macOS persistence snapshot diff; alert-only | C3,C4 | V10 (per-user gap) | M2 | G6,G7 | test_module2 |

| `diff_persistence` | function | `src/ai_soc/collectors/persistence.py:18` | Linux/macOS persistence snapshot diff; alert-only | C3,C4 | V10 (per-user gap) | M2 | G6,G7 | test_module2 |

### `src/ai_soc/collectors/registry.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/registry.py` | module | `src/ai_soc/collectors/registry.py:1` | Source registry + VERIFY capability flags (Contracts 2, 4). | C2,C4 | V1-V12 | M2-M3 | G6,G8 | test_module2,test_module3,test_full_source_qa |

| `CAPABILITY_FLAGS` | constant | `src/ai_soc/collectors/registry.py:14` | Public constant/data for: P0 source registry and default-off capability flags | C2,C4 | V1-V12 | M2-M3 | G6,G8 | test_module2,test_module3,test_full_source_qa |

| `capability_enabled` | function | `src/ai_soc/collectors/registry.py:30` | Default off; unknown flags are off, never assumed (G8) | C2,C4 | V1-V12 | M2-M3 | G6,G8 | test_module2,test_module3,test_full_source_qa |

| `REGISTRY` | constant | `src/ai_soc/collectors/registry.py:42` | Public constant/data for: P0 source registry and default-off capability flags | C2,C4 | V1-V12 | M2-M3 | G6,G8 | test_module2,test_module3,test_full_source_qa |

### `src/ai_soc/collectors/windows_events.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/windows_events.py` | module | `src/ai_soc/collectors/windows_events.py:1` | Windows event XML pure parser (Contracts 2, 3, 4). Monitor-only. | C2,C3,C4 | V1 (adjacent; Sysmon separate) | M3 | G6 | test_module3,test_fuzz_parsers,test_full_source_qa |

| `parse_windows_event_xml` | function | `src/ai_soc/collectors/windows_events.py:120` | One Event XML document -> envelope, or None to quarantine | C2,C3,C4 | V1 (adjacent; Sysmon separate) | M3 | G6 | test_module3,test_fuzz_parsers,test_full_source_qa |

| `parse_windows_events` | function | `src/ai_soc/collectors/windows_events.py:235` | Batch parse; quarantined documents are skipped, never fatal | C2,C3,C4 | V1 (adjacent; Sysmon separate) | M3 | G6 | test_module3,test_fuzz_parsers,test_full_source_qa |

### `src/ai_soc/collectors/windows_monitor.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/windows_monitor.py` | module | `src/ai_soc/collectors/windows_monitor.py:1` | Windows monitor-only gate (Contracts 2, 5; D4). Enforce is always False. | C2,C5 | V4,V11 | M3 | G2,G3,G8 | test_module3 |

| `WindowsMonitorDecision` | class | `src/ai_soc/collectors/windows_monitor.py:29` | Windows monitor-only gate; enforce always False, protected subtract | C2,C5 | V4,V11 | M3 | G2,G3,G8 | test_module3 |

| `evaluate_windows_candidate` | function | `src/ai_soc/collectors/windows_monitor.py:40` | Protected/allowlist/admin-lockout first (subtractive), then | C2,C5 | V4,V11 | M3 | G2,G3,G8 | test_module3 |

| `subtract_protected` | function | `src/ai_soc/collectors/windows_monitor.py:55` | Split candidates into (monitor recommendations, refusals) | C2,C5 | V4,V11 | M3 | G2,G3,G8 | test_module3 |

### `src/ai_soc/collectors/windows_persistence.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/collectors/windows_persistence.py` | module | `src/ai_soc/collectors/windows_persistence.py:1` | Windows persistence snapshot diff, pure/injected (Contracts 3, 4). | C3,C4 | — | M3 | G6 | test_module3 |

| `CATEGORIES` | constant | `src/ai_soc/collectors/windows_persistence.py:16` | Public constant/data for: Windows persistence snapshot diff; values never emitted | C3,C4 | — | M3 | G6 | test_module3 |

| `Snapshot` | constant | `src/ai_soc/collectors/windows_persistence.py:19` | Public constant/data for: Windows persistence snapshot diff; values never emitted | C3,C4 | — | M3 | G6 | test_module3 |

| `diff_windows_persistence` | function | `src/ai_soc/collectors/windows_persistence.py:22` | Windows persistence snapshot diff; values never emitted | C3,C4 | — | M3 | G6 | test_module3 |

### `src/ai_soc/config.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/config.py` | module | `src/ai_soc/config.py:1` | Strict JSON config loader/validator (Contracts 0, 5). | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `MAX_TTL_SECONDS` | constant | `src/ai_soc/config.py:19` | Public constant/data for: Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `MAX_ACTIVE_BLOCKS` | constant | `src/ai_soc/config.py:20` | Public constant/data for: Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `PROTECTED_CIDRS` | constant | `src/ai_soc/config.py:23` | Public constant/data for: Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `PROTECTED_NETWORKS` | constant | `src/ai_soc/config.py:29` | Public constant/data for: Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `ConfigError` | class | `src/ai_soc/config.py:43` | Config rejected; reason code in args[0] prefix | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `Config` | class | `src/ai_soc/config.py:78` | Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `Config.protected_networks` | method | `src/ai_soc/config.py:90` | Method of Config: Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `validate` | function | `src/ai_soc/config.py:143` | Validate parsed JSON against invariants (Contract 5) | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `parse` | function | `src/ai_soc/config.py:307` | Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `ConfigStore` | class | `src/ai_soc/config.py:320` | Atomic reload with last-known-good retention (Contract 5) | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `ConfigStore.reload` | method | `src/ai_soc/config.py:327` | Method of ConfigStore: Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

| `atomic_write` | function | `src/ai_soc/config.py:341` | Strict JSON config, invariants, last-known-good reload | C0,C5 | — | M1 | G2,G4 | test_module1,test_full_source_qa,test_claude_qa |

### `src/ai_soc/envelope.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/envelope.py` | module | `src/ai_soc/envelope.py:1` | Event/evidence envelope v1, closed schema (Contract 3). | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `FIELDS` | constant | `src/ai_soc/envelope.py:17` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `REQUIRED` | constant | `src/ai_soc/envelope.py:22` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `PLATFORMS` | constant | `src/ai_soc/envelope.py:25` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `OUTCOMES` | constant | `src/ai_soc/envelope.py:26` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `PEER_TRUST` | constant | `src/ai_soc/envelope.py:27` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `NETWORK_FIELDS` | constant | `src/ai_soc/envelope.py:28` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `FRESHNESS_SECONDS` | constant | `src/ai_soc/envelope.py:30` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `FUTURE_TOLERANCE_SECONDS` | constant | `src/ai_soc/envelope.py:31` | Public constant/data for: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `EnvelopeError` | class | `src/ai_soc/envelope.py:34` | Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope` | class | `src/ai_soc/envelope.py:51` | Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope.event_id` | method | `src/ai_soc/envelope.py:55` | Method of Envelope: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope.event_type` | method | `src/ai_soc/envelope.py:59` | Method of Envelope: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope.peer_ip` | method | `src/ai_soc/envelope.py:63` | Method of Envelope: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope.dedupe_key` | method | `src/ai_soc/envelope.py:68` | Method of Envelope: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope.digest` | method | `src/ai_soc/envelope.py:73` | Method of Envelope: Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `Envelope.is_fresh` | method | `src/ai_soc/envelope.py:77` | Contract 3/D5: observed <=120s ago, same boot, <=2s future | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

| `validate` | function | `src/ai_soc/envelope.py:85` | Closed event/evidence envelope v1 | C3,C4 | — | M1 | G6 | test_module1,test_full_source_qa |

### `src/ai_soc/hardening/__init__.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/__init__.py` | module | `src/ai_soc/hardening/__init__.py:1` | Module 5 hardening: IPC, lifecycle, approval, manifest, simulator. | C6,C7,C8,C11 | V7,V8,V9 | M5+V7-V9 | G2,G5,G8 | test_module5,test_peer_auth,test_nftables_plan,test_firewalld_ufw_plan |

### `src/ai_soc/hardening/approval.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/approval.py` | module | `src/ai_soc/hardening/approval.py:1` | Approval record (Contract 8): 60s, single-use, dual-clock | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `ApprovalError` | class | `src/ai_soc/hardening/approval.py:22` | 60s single-use dual-clock approvals; unsigned/unpinned refused | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `canonical_action` | function | `src/ai_soc/hardening/approval.py:33` | 60s single-use dual-clock approvals; unsigned/unpinned refused | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `action_hash` | function | `src/ai_soc/hardening/approval.py:56` | 60s single-use dual-clock approvals; unsigned/unpinned refused | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `Approval` | class | `src/ai_soc/hardening/approval.py:61` | 60s single-use dual-clock approvals; unsigned/unpinned refused | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `Approval.consume` | method | `src/ai_soc/hardening/approval.py:72` | Fail closed: no verifier / unpinned key / unsigned => False | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `mint_approval` | function | `src/ai_soc/hardening/approval.py:108` | sign(key_id, canonical_bytes) -> signature. Without a signer the | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `ApprovalGate` | class | `src/ai_soc/hardening/approval.py:130` | Actuator-side consumed-id registry + pinned verifier | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

| `ApprovalGate.consume` | method | `src/ai_soc/hardening/approval.py:140` | Method of ApprovalGate: 60s single-use dual-clock approvals; unsigned/unpinned refused | C8 | — | M5 | G1,G3 | test_module5,test_claude_qa |

### `src/ai_soc/hardening/firewalld_plan.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/firewalld_plan.py` | module | `src/ai_soc/hardening/firewalld_plan.py:1` | V9 firewalld command-plan builder: argv data only, no execution. | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `setup_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:54` | Read-only preconditions only; firewalld needs no agent setup | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `apply_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:63` | firewalld argv plan builder; runtime-only timeout, never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `refresh_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:74` | Refresh = remove-then-add; re-adding may not extend the timeout | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `remove_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:91` | firewalld argv plan builder; runtime-only timeout, never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `verify_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:102` | firewalld argv plan builder; runtime-only timeout, never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `query_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:106` | Exact read-only query for one own rich rule (default zone) | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `reconcile_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:121` | Pure query-reconcile plans for recorded peers, de-duplicated | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `rollback_plan` | function | `src/ai_soc/hardening/firewalld_plan.py:142` | Remove each named own rich rule; never reload/permanent/wipe | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

### `src/ai_soc/hardening/ipc.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/ipc.py` | module | `src/ai_soc/hardening/ipc.py:1` | Actuator IPC framing/gate (Contract 6): 4-byte BE length-prefixed | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `MAX_FRAME` | constant | `src/ai_soc/hardening/ipc.py:7` | Public constant/data for: Bounded length-prefixed JSON IPC framing and replay gate | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `OPS` | constant | `src/ai_soc/hardening/ipc.py:8` | Public constant/data for: Bounded length-prefixed JSON IPC framing and replay gate | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `IpcError` | class | `src/ai_soc/hardening/ipc.py:9` | Bounded length-prefixed JSON IPC framing and replay gate | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `encode_frame` | function | `src/ai_soc/hardening/ipc.py:16` | Bounded length-prefixed JSON IPC framing and replay gate | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `decode_frame` | function | `src/ai_soc/hardening/ipc.py:22` | Bounded length-prefixed JSON IPC framing and replay gate | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `IpcGate` | class | `src/ai_soc/hardening/ipc.py:53` | Replay/idempotency gate; handler runs at most once per request_id | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

| `IpcGate.handle` | method | `src/ai_soc/hardening/ipc.py:57` | Method of IpcGate: Bounded length-prefixed JSON IPC framing and replay gate | C1,C6 | V7 (framing half) | M5 | G1 | test_module5,test_fuzz_parsers |

### `src/ai_soc/hardening/lifecycle.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/lifecycle.py` | module | `src/ai_soc/hardening/lifecycle.py:1` | Block lifecycle invariants (Contract 7): TTL<=300 no renewal, | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `MAX_TTL` | constant | `src/ai_soc/hardening/lifecycle.py:9` | Public constant/data for: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `MAX_ACTIVE` | constant | `src/ai_soc/hardening/lifecycle.py:9` | Public constant/data for: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `BUDGET` | constant | `src/ai_soc/hardening/lifecycle.py:9` | Public constant/data for: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `COOLDOWN` | constant | `src/ai_soc/hardening/lifecycle.py:9` | Public constant/data for: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `WINDOW` | constant | `src/ai_soc/hardening/lifecycle.py:9` | Public constant/data for: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `LifecycleError` | class | `src/ai_soc/hardening/lifecycle.py:10` | Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `Block` | class | `src/ai_soc/hardening/lifecycle.py:12` | Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `peer_key` | function | `src/ai_soc/hardening/lifecycle.py:14` | Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `Lifecycle` | class | `src/ai_soc/hardening/lifecycle.py:20` | Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `Lifecycle.apply` | method | `src/ai_soc/hardening/lifecycle.py:36` | Method of Lifecycle: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `Lifecycle.remove` | method | `src/ai_soc/hardening/lifecycle.py:75` | Never gated: no audit/storage/approval check (G5) | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `Lifecycle.drain` | method | `src/ai_soc/hardening/lifecycle.py:79` | Method of Lifecycle: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

| `Lifecycle.expire_due` | method | `src/ai_soc/hardening/lifecycle.py:81` | Method of Lifecycle: Block lifecycle: TTL/budget/cooldown/cap, removal never gated | C7 | V8,V9,V4 (lifecycle model) | M5 | G3,G5 | test_module5,test_claude_qa |

### `src/ai_soc/hardening/linux_fw_plan.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/linux_fw_plan.py` | module | `src/ai_soc/hardening/linux_fw_plan.py:1` | V9 shared plan type for firewalld/UFW builders: argv data only. | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `MAX_TTL` | constant | `src/ai_soc/hardening/linux_fw_plan.py:24` | Public constant/data for: Shared non-executing firewalld/UFW plan type and validation | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `FLAG` | constant | `src/ai_soc/hardening/linux_fw_plan.py:25` | Public constant/data for: Shared non-executing firewalld/UFW plan type and validation | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `FwPlanError` | class | `src/ai_soc/hardening/linux_fw_plan.py:37` | Shared non-executing firewalld/UFW plan type and validation | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `FwCommandPlan` | class | `src/ai_soc/hardening/linux_fw_plan.py:42` | One non-executing argv plan for exactly one backend | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `peer` | function | `src/ai_soc/hardening/linux_fw_plan.py:89` | V8 strict single-peer validation, re-raised as FwPlanError | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `ttl` | function | `src/ai_soc/hardening/linux_fw_plan.py:97` | Shared non-executing firewalld/UFW plan type and validation | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `port` | function | `src/ai_soc/hardening/linux_fw_plan.py:104` | Shared non-executing firewalld/UFW plan type and validation | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `gate` | function | `src/ai_soc/hardening/linux_fw_plan.py:111` | Enforce plans refused while the V9 flag is off (each backend | C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

### `src/ai_soc/hardening/manifest.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/manifest.py` | module | `src/ai_soc/hardening/manifest.py:1` | Per-tag dependency/licence manifest (Contract 11, VERIFY V2). | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `ALLOWED` | constant | `src/ai_soc/hardening/manifest.py:20` | Public constant/data for: Per-tag licence manifest validation; unverified never ships | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `UNVERIFIED_LICENCES` | constant | `src/ai_soc/hardening/manifest.py:31` | Public constant/data for: Per-tag licence manifest validation; unverified never ships | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `STATUSES` | constant | `src/ai_soc/hardening/manifest.py:32` | Public constant/data for: Per-tag licence manifest validation; unverified never ships | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `ManifestError` | class | `src/ai_soc/hardening/manifest.py:36` | Per-tag licence manifest validation; unverified never ships | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `ManifestEntry` | class | `src/ai_soc/hardening/manifest.py:41` | Per-tag licence manifest validation; unverified never ships | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `validate_manifest` | function | `src/ai_soc/hardening/manifest.py:54` | Per-tag licence manifest validation; unverified never ships | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

| `load_manifest` | function | `src/ai_soc/hardening/manifest.py:120` | Parse manifest JSON strictly. Returns (document, entries) | C11 | V2 | M5+V2 | G8 | test_module5,test_release_integrity |

### `src/ai_soc/hardening/nftables_plan.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/nftables_plan.py` | module | `src/ai_soc/hardening/nftables_plan.py:1` | V8 nftables command-plan builder: argv/payload data only, no execution. | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `FAMILY` | constant | `src/ai_soc/hardening/nftables_plan.py:23` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `TABLE` | constant | `src/ai_soc/hardening/nftables_plan.py:24` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `SET4` | constant | `src/ai_soc/hardening/nftables_plan.py:25` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `SET6` | constant | `src/ai_soc/hardening/nftables_plan.py:26` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `CHAIN` | constant | `src/ai_soc/hardening/nftables_plan.py:27` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `MAX_TTL` | constant | `src/ai_soc/hardening/nftables_plan.py:28` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `NftPlanError` | class | `src/ai_soc/hardening/nftables_plan.py:38` | nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `CommandPlan` | class | `src/ai_soc/hardening/nftables_plan.py:43` | One non-executing plan: argv tuple plus optional stdin payload | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `validate_peer` | constant | `src/ai_soc/hardening/nftables_plan.py:163` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `validate_ttl` | constant | `src/ai_soc/hardening/nftables_plan.py:164` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `validate_port` | constant | `src/ai_soc/hardening/nftables_plan.py:165` | Public constant/data for: nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `setup_plan` | function | `src/ai_soc/hardening/nftables_plan.py:194` | One atomic setup transaction (separate v4/v6 interval+timeout sets) | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `apply_plan` | function | `src/ai_soc/hardening/nftables_plan.py:204` | nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `refresh_plan` | function | `src/ai_soc/hardening/nftables_plan.py:214` | TTL refresh = delete-then-add, delete ENOENT is a no-op | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `remove_plan` | function | `src/ai_soc/hardening/nftables_plan.py:236` | nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `verify_plan` | function | `src/ai_soc/hardening/nftables_plan.py:247` | nftables argv/stdin plan builder; own table, never executes/flushes | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `rollback_plan` | function | `src/ai_soc/hardening/nftables_plan.py:255` | Destroy agent-owned table only; never flush ruleset | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

| `check_plan` | function | `src/ai_soc/hardening/nftables_plan.py:267` | Syntax-check the setup payload without applying it (nft -c -f -) | C2,C5,C7 | V8 | V8 | G2,G3,G5,G8 | test_nftables_plan |

### `src/ai_soc/hardening/peer_auth.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/peer_auth.py` | module | `src/ai_soc/hardening/peer_auth.py:1` | V7 actuator IPC peer-auth policy (Contract 6), dry-run only. | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `OPS` | constant | `src/ai_soc/hardening/peer_auth.py:28` | Public constant/data for: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `REMOVAL_OPS` | constant | `src/ai_soc/hardening/peer_auth.py:29` | Public constant/data for: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `ROLES` | constant | `src/ai_soc/hardening/peer_auth.py:30` | Public constant/data for: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `OP_ROLES` | constant | `src/ai_soc/hardening/peer_auth.py:34` | Public constant/data for: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerAuthError` | class | `src/ai_soc/hardening/peer_auth.py:45` | Malformed identity/allowlist/credential bytes | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `UnverifiedPlatformError` | class | `src/ai_soc/hardening/peer_auth.py:49` | Platform peer-auth mechanism not proven; refuse (flag off) | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerIdentity` | class | `src/ai_soc/hardening/peer_auth.py:94` | Kernel-reported peer identity. ``pid`` is diagnostic only | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerIdentity.key` | method | `src/ai_soc/hardening/peer_auth.py:130` | Stable rate-limit/audit key; deliberately excludes PID | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `AllowlistEntry` | class | `src/ai_soc/hardening/peer_auth.py:138` | One exact identity + role. No wildcards, no implicit root | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `AllowlistEntry.matches` | method | `src/ai_soc/hardening/peer_auth.py:171` | Method of AllowlistEntry: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerDecision` | class | `src/ai_soc/hardening/peer_auth.py:182` | Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerAuthPolicy` | class | `src/ai_soc/hardening/peer_auth.py:191` | Deny-by-default exact-allowlist policy, capability-gated | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerAuthPolicy.bind_session` | method | `src/ai_soc/hardening/peer_auth.py:204` | Bind one immutable peer identity to one connection | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerAuthPolicy.decide` | method | `src/ai_soc/hardening/peer_auth.py:218` | Method of PeerAuthPolicy: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerSession` | class | `src/ai_soc/hardening/peer_auth.py:239` | Immutable connection binding: one peer, one connection id | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerSession.authorize` | method | `src/ai_soc/hardening/peer_auth.py:252` | Method of PeerSession: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerRateLimiter` | class | `src/ai_soc/hardening/peer_auth.py:256` | Contract 6 caps: 4 conns, 120 frames/min, 20 APPLY/min, 5s idle | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerRateLimiter.open_connection` | method | `src/ai_soc/hardening/peer_auth.py:290` | Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerRateLimiter.close_connection` | method | `src/ai_soc/hardening/peer_auth.py:305` | Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerRateLimiter.expire_idle` | method | `src/ai_soc/hardening/peer_auth.py:308` | Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `PeerRateLimiter.allow_frame` | method | `src/ai_soc/hardening/peer_auth.py:316` | Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `linux_peer_from_so_peercred` | function | `src/ai_soc/hardening/peer_auth.py:343` | Decode Linux SO_PEERCRED ``struct ucred`` bytes (validation only) | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `linux_peer_from_socket` | function | `src/ai_soc/hardening/peer_auth.py:363` | Read SO_PEERCRED from an injected connected Unix socket object | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `macos_peer_identity` | function | `src/ai_soc/hardening/peer_auth.py:378` | Unconditional deny: getpeereid evidence unproven in stdlib | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

| `windows_peer_identity` | function | `src/ai_soc/hardening/peer_auth.py:387` | Unconditional deny: pipe/DACL/remote-reject unproven in stdlib | C1,C6 | V7 | V7 | G1,G5,G8 | test_peer_auth |

### `src/ai_soc/hardening/simulator.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/simulator.py` | module | `src/ai_soc/hardening/simulator.py:1` | Dry-run simulator (G2): exercises IPC+lifecycle+approval with | C5,C6,C7,C8 | V7-V11 (gate inputs) | M5 | G1,G2,G5 | test_module5,test_claude_qa |

| `DryRunSimulator` | class | `src/ai_soc/hardening/simulator.py:24` | Dry-run IPC+lifecycle+approval simulator; zero firewall writes | C5,C6,C7,C8 | V7-V11 (gate inputs) | M5 | G1,G2,G5 | test_module5,test_claude_qa |

| `DryRunSimulator.register_approval` | method | `src/ai_soc/hardening/simulator.py:43` | Method of DryRunSimulator: Dry-run IPC+lifecycle+approval simulator; zero firewall writes | C5,C6,C7,C8 | V7-V11 (gate inputs) | M5 | G1,G2,G5 | test_module5,test_claude_qa |

| `DryRunSimulator.apply_candidate` | method | `src/ai_soc/hardening/simulator.py:48` | Method of DryRunSimulator: Dry-run IPC+lifecycle+approval simulator; zero firewall writes | C5,C6,C7,C8 | V7-V11 (gate inputs) | M5 | G1,G2,G5 | test_module5,test_claude_qa |

| `DryRunSimulator.remove` | method | `src/ai_soc/hardening/simulator.py:114` | Method of DryRunSimulator: Dry-run IPC+lifecycle+approval simulator; zero firewall writes | C5,C6,C7,C8 | V7-V11 (gate inputs) | M5 | G1,G2,G5 | test_module5,test_claude_qa |

### `src/ai_soc/hardening/ufw_plan.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/hardening/ufw_plan.py` | module | `src/ai_soc/hardening/ufw_plan.py:1` | V9 UFW command-plan builder: argv data only, no execution. | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `COMMENT` | constant | `src/ai_soc/hardening/ufw_plan.py:51` | Public constant/data for: UFW argv plan builder + supervised-expiry lease; never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `comment_for` | function | `src/ai_soc/hardening/ufw_plan.py:54` | Deterministic unique own-rule comment including the peer | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `setup_plan` | function | `src/ai_soc/hardening/ufw_plan.py:77` | Read-only preconditions only; never enable/disable/reset UFW | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `apply_plan` | function | `src/ai_soc/hardening/ufw_plan.py:84` | UFW argv plan builder + supervised-expiry lease; never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `refresh_plan` | function | `src/ai_soc/hardening/ufw_plan.py:95` | Refresh = delete-then-insert with a new supervised deadline | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `remove_plan` | function | `src/ai_soc/hardening/ufw_plan.py:113` | UFW argv plan builder + supervised-expiry lease; never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `verify_plan` | function | `src/ai_soc/hardening/ufw_plan.py:124` | UFW argv plan builder + supervised-expiry lease; never executes | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `rollback_plan` | function | `src/ai_soc/hardening/ufw_plan.py:128` | Delete each named own deny rule; never reset/disable/reload | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `LeaseRecord` | class | `src/ai_soc/hardening/ufw_plan.py:150` | Persisted supervised-expiry lease for one UFW deny rule | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `LeaseRecord.from_apply` | method | `src/ai_soc/hardening/ufw_plan.py:186` | Lease for an apply plan: deadline = ``now`` + TTL seconds | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `LeaseRecord.key` | method | `src/ai_soc/hardening/ufw_plan.py:198` | De-duplication identity: one lease per peer+port rule | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

| `reconcile_plan` | function | `src/ai_soc/hardening/ufw_plan.py:203` | Pure reconcile planner over persisted leases | C2,C5,C7 | V9 | V9 | G2,G3,G5,G8 | test_firewalld_ufw_plan |

### `src/ai_soc/health.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/health.py` | module | `src/ai_soc/health.py:1` | P0 source registry + health/loss degradation (Contracts 2, 4). | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `STATES` | constant | `src/ai_soc/health.py:7` | Public constant/data for: P0 source health and visible loss degradation | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `SourceEntry` | class | `src/ai_soc/health.py:12` | P0 source health and visible loss degradation | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `SourceHealth` | class | `src/ai_soc/health.py:34` | P0 source health and visible loss degradation | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `SourceHealth.state` | method | `src/ai_soc/health.py:41` | Method of SourceHealth: P0 source health and visible loss degradation | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `SourceHealth.recommend_only` | method | `src/ai_soc/health.py:45` | Loss degrades dependent rules to recommend-only + alert (C4) | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `SourceHealth.record_loss` | method | `src/ai_soc/health.py:49` | Method of SourceHealth: P0 source health and visible loss degradation | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

| `SourceHealth.record_probe_ok` | method | `src/ai_soc/health.py:55` | Method of SourceHealth: P0 source health and visible loss degradation | C2,C4 | V1-V12 (state model) | M1 | G6,G8 | test_module1 |

### `src/ai_soc/policy.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/policy.py` | module | `src/ai_soc/policy.py:1` | Policy precedence + protected set (Contracts 0, 5). Recommend-only: | C0,C5,C7 | V8,V9,V11 (gate input) | M1 | G1,G2,G3,G4 | test_module1,test_claude_qa |

| `Decision` | class | `src/ai_soc/policy.py:16` | Deterministic policy precedence; recommend-only unless qualified | C0,C5,C7 | V8,V9,V11 (gate input) | M1 | G1,G2,G3,G4 | test_module1,test_claude_qa |

| `decide` | function | `src/ai_soc/policy.py:38` | Precedence: invariants > protected/allowlist/admin-lockout > | C0,C5,C7 | V8,V9,V11 (gate input) | M1 | G1,G2,G3,G4 | test_module1,test_claude_qa |

### `src/ai_soc/probes/__init__.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/probes/__init__.py` | module | `src/ai_soc/probes/__init__.py:1` | Read-only VERIFY probe harnesses. Probes gather evidence; they never | C2,C4,C11 | V1,V3-V6,V10,V11 | VERIFY probes | G6,G7,G8 | test_linux_evidence,test_macos_coverage,test_sysmon_evidence,test_windows_wfp_policy |

### `src/ai_soc/probes/linux_evidence.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/probes/linux_evidence.py` | module | `src/ai_soc/probes/linux_evidence.py:1` | V5/V6 Linux evidence analysis (pure, read-only). | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `TRUSTED_FIELDS` | constant | `src/ai_soc/probes/linux_evidence.py:25` | Public constant/data for: Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `SENDER_FIELDS` | constant | `src/ai_soc/probes/linux_evidence.py:27` | Public constant/data for: Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `P0_AUDIT_TYPES` | constant | `src/ai_soc/probes/linux_evidence.py:28` | Public constant/data for: Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `analyze_journal_record` | function | `src/ai_soc/probes/linux_evidence.py:33` | Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `analyze_journal` | function | `src/ai_soc/probes/linux_evidence.py:62` | Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `analyze_audit_lines` | function | `src/ai_soc/probes/linux_evidence.py:78` | Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `parse_auditctl_status` | function | `src/ai_soc/probes/linux_evidence.py:103` | Parse operator-supplied `auditctl -s` output (never runs it) | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

| `build_evidence` | function | `src/ai_soc/probes/linux_evidence.py:117` | Linux journal/audit evidence analysis; flags stay off | C2,C4 | V5,V6 | V5/V6 | G6,G8 | test_linux_evidence |

### `src/ai_soc/probes/macos_coverage.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/probes/macos_coverage.py` | module | `src/ai_soc/probes/macos_coverage.py:1` | V10/V3 macOS coverage + Endpoint Security readiness (pure). | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `REDACTED` | constant | `src/ai_soc/probes/macos_coverage.py:23` | Public constant/data for: macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `PERSISTENCE_KINDS` | constant | `src/ai_soc/probes/macos_coverage.py:25` | Public constant/data for: macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `ES_REQUIRED` | constant | `src/ai_soc/probes/macos_coverage.py:27` | Public constant/data for: macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `INERTNESS` | constant | `src/ai_soc/probes/macos_coverage.py:36` | Public constant/data for: macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `lint_macos_claims` | function | `src/ai_soc/probes/macos_coverage.py:43` | Wording lint: macOS text must never claim full/ES-active/blocked | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `analyze_unified` | function | `src/ai_soc/probes/macos_coverage.py:54` | macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `analyze_eslogger` | function | `src/ai_soc/probes/macos_coverage.py:115` | macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `analyze_persistence` | function | `src/ai_soc/probes/macos_coverage.py:124` | Per-user (uid-scoped) persistence inventory, names/scopes only | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `analyze_listeners` | function | `src/ai_soc/probes/macos_coverage.py:187` | macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `validate_es_evidence` | function | `src/ai_soc/probes/macos_coverage.py:200` | V3 checklist validator. Complete != flag flip; human review only | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `resolve_es_truth` | function | `src/ai_soc/probes/macos_coverage.py:246` | Single truth gate for any ES coverage claim (always False here) | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

| `build_evidence` | function | `src/ai_soc/probes/macos_coverage.py:255` | macOS coverage/ES readiness; partial-monitor, no blocking | C2,C4 | V3,V10 | V10/V3 | G6,G7,G8 | test_macos_coverage |

### `src/ai_soc/probes/sysmon_evidence.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/probes/sysmon_evidence.py` | module | `src/ai_soc/probes/sysmon_evidence.py:1` | V1 Windows Sysmon evidence validation + XML subset parser (pure). | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `FLAG` | constant | `src/ai_soc/probes/sysmon_evidence.py:18` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `CHANNEL` | constant | `src/ai_soc/probes/sysmon_evidence.py:19` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `PARSER_VERSION` | constant | `src/ai_soc/probes/sysmon_evidence.py:20` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `REQUIRED` | constant | `src/ai_soc/probes/sysmon_evidence.py:21` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `EVENT_TYPES` | constant | `src/ai_soc/probes/sysmon_evidence.py:32` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `COVERAGE_STATES` | constant | `src/ai_soc/probes/sysmon_evidence.py:35` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `LOSS_STATES` | constant | `src/ai_soc/probes/sysmon_evidence.py:36` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `EDITION_MATRIX` | constant | `src/ai_soc/probes/sysmon_evidence.py:40` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `ATTRIBUTION_FIELDS` | constant | `src/ai_soc/probes/sysmon_evidence.py:44` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `INERTNESS` | constant | `src/ai_soc/probes/sysmon_evidence.py:55` | Public constant/data for: Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `parse_sysmon_xml_result` | function | `src/ai_soc/probes/sysmon_evidence.py:70` | Parse one event; quarantine is a state with a reason, not silence | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `parse_sysmon_xml` | function | `src/ai_soc/probes/sysmon_evidence.py:111` | Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `analyze_sysmon_events` | function | `src/ai_soc/probes/sysmon_evidence.py:116` | Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `analyze_loss_observations` | function | `src/ai_soc/probes/sysmon_evidence.py:135` | Classify loss; quiet-with-heartbeat is not blindness, gaps are | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `validate_sysmon_evidence` | function | `src/ai_soc/probes/sysmon_evidence.py:171` | Checklist validator; complete != flag flip, exact build/UBR only | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

| `config_sha256` | function | `src/ai_soc/probes/sysmon_evidence.py:273` | Windows Sysmon evidence/XML subset; command lines not captured | C2,C4 | V1 | V1 | G6,G8 | test_sysmon_evidence |

### `src/ai_soc/probes/windows_wfp_policy.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/probes/windows_wfp_policy.py` | module | `src/ai_soc/probes/windows_wfp_policy.py:1` | V4+V11 Windows WFP expiry + effective-policy analysis (pure). | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `FLAGS` | constant | `src/ai_soc/probes/windows_wfp_policy.py:21` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `INERTNESS` | constant | `src/ai_soc/probes/windows_wfp_policy.py:22` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `WARNINGS` | constant | `src/ai_soc/probes/windows_wfp_policy.py:24` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `FAULTS` | constant | `src/ai_soc/probes/windows_wfp_policy.py:31` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `MECHANISMS` | constant | `src/ai_soc/probes/windows_wfp_policy.py:33` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `EXPIRY_REQUIRED` | constant | `src/ai_soc/probes/windows_wfp_policy.py:35` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `POLICY_CASES` | constant | `src/ai_soc/probes/windows_wfp_policy.py:43` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PROFILES` | constant | `src/ai_soc/probes/windows_wfp_policy.py:48` | Public constant/data for: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `validate_expiry_evidence` | function | `src/ai_soc/probes/windows_wfp_policy.py:57` | V4: complete = human-review-ready for exact edition/build/UBR | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `validate_policy_evidence` | function | `src/ai_soc/probes/windows_wfp_policy.py:93` | V11: conflicting-rule/GPO/profile matrix, read back, exact build | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `validate_v4_v11` | function | `src/ai_soc/probes/windows_wfp_policy.py:128` | Both together or neither: enforce stays False regardless | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `analyze_effective_policy` | function | `src/ai_soc/probes/windows_wfp_policy.py:140` | Precedence bypass > explicit block > allow, after merge/profile | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `canonical_plan_hash` | function | `src/ai_soc/probes/windows_wfp_policy.py:208` | Deterministic SHA-256 over canonical inputs (order-free) | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `protected_subtract_plan` | function | `src/ai_soc/probes/windows_wfp_policy.py:229` | Subtract protected sets LAST, immediately before any apply | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `SupervisedLease` | class | `src/ai_soc/probes/windows_wfp_policy.py:306` | Persist-before-apply lease; watchdog/boot cleanup removes it | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `reconcile_leases` | function | `src/ai_soc/probes/windows_wfp_policy.py:324` | Overdue leases -> removal plans (never gated); live kept as-is | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PersistedIntent` | class | `src/ai_soc/probes/windows_wfp_policy.py:350` | Intent persisted BEFORE apply; deterministic keys, dual clock | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PersistedIntent.intent_key` | method | `src/ai_soc/probes/windows_wfp_policy.py:406` | Deterministic: same peer/port/NLA profile/boot, same key, | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PersistedIntent.filter_key` | method | `src/ai_soc/probes/windows_wfp_policy.py:416` | Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PersistedIntent.to_record` | method | `src/ai_soc/probes/windows_wfp_policy.py:419` | Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PersistedIntent.from_record` | method | `src/ai_soc/probes/windows_wfp_policy.py:433` | Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `PersistedIntent.due_reasons` | method | `src/ai_soc/probes/windows_wfp_policy.py:450` | Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `reconcile_intents` | function | `src/ai_soc/probes/windows_wfp_policy.py:462` | Reaper: missed deadlines removed, early expiry flagged | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `analyze_wfp_arbitration` | function | `src/ai_soc/probes/windows_wfp_policy.py:511` | WFP arbitration: sublayer weight, then filter weight | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

| `enforce_allowed` | function | `src/ai_soc/probes/windows_wfp_policy.py:574` | Enforce gate, rechecked at apply time -- never cached | C2,C5,C7 | V4,V11 | V4+V11 | G2,G3,G5,G8 | test_windows_wfp_policy |

### `src/ai_soc/rules.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/rules.py` | module | `src/ai_soc/rules.py:1` | Deterministic detection rules (Contract 4 closed eligibility list). | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

| `BLOCK_ELIGIBLE_TYPES` | constant | `src/ai_soc/rules.py:12` | Public constant/data for: Deterministic detection and closed block-eligibility list | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

| `BANNED_TYPES` | constant | `src/ai_soc/rules.py:17` | Public constant/data for: Deterministic detection and closed block-eligibility list | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

| `is_block_eligible` | function | `src/ai_soc/rules.py:24` | Deterministic detection and closed block-eligibility list | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

| `Rule` | class | `src/ai_soc/rules.py:37` | Deterministic detection and closed block-eligibility list | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

| `Candidate` | class | `src/ai_soc/rules.py:49` | Deterministic detection and closed block-eligibility list | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

| `evaluate` | function | `src/ai_soc/rules.py:56` | Threshold over deduped, fresh, eligible events grouped by peer | C4,C5 | — | M1 | G1,G3,G6 | test_module1,test_full_source_qa |

### `src/ai_soc/soho/__init__.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/soho/__init__.py` | module | `src/ai_soc/soho/__init__.py:1` | Module 4 SOHO/AI: egress, outbox, collector, hints, alerts. | C8,C9,C10 | — | M4 | G1,G2 | test_module4 |

### `src/ai_soc/soho/ai_egress.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/soho/ai_egress.py` | module | `src/ai_soc/soho/ai_egress.py:1` | AI egress closed allowlist + pinned provider client (Contract 10). | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `SUMMARY_FIELDS` | constant | `src/ai_soc/soho/ai_egress.py:23` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `RESPONSE_FIELDS` | constant | `src/ai_soc/soho/ai_egress.py:28` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `RECOMMENDATIONS` | constant | `src/ai_soc/soho/ai_egress.py:29` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `MAX_SUMMARY_BYTES` | constant | `src/ai_soc/soho/ai_egress.py:30` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `MAX_RESPONSE_BYTES` | constant | `src/ai_soc/soho/ai_egress.py:31` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `MAX_CITED` | constant | `src/ai_soc/soho/ai_egress.py:32` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `EgressError` | class | `src/ai_soc/soho/ai_egress.py:37` | Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `tokenise` | function | `src/ai_soc/soho/ai_egress.py:41` | Per-install keyed HMAC token, domain-separated (Contract 10) | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `build_summary` | function | `src/ai_soc/soho/ai_egress.py:50` | Closed field+value allowlist summary. Raw logs, command lines, | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `validate_summary` | function | `src/ai_soc/soho/ai_egress.py:84` | Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `ProviderPin` | class | `src/ai_soc/soho/ai_egress.py:162` | Protected-tier pin; editable JSON must not set URL/model (C10) | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `TransportResponse` | class | `src/ai_soc/soho/ai_egress.py:184` | Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `Transport` | constant | `src/ai_soc/soho/ai_egress.py:191` | Public constant/data for: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `AiTriage` | class | `src/ai_soc/soho/ai_egress.py:200` | Recommend-only triage. enabled=False (default) => deterministic | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

| `AiTriage.triage` | method | `src/ai_soc/soho/ai_egress.py:222` | Method of AiTriage: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage | C1,C10 | — | M4 | G1,G2 | test_module4,test_full_source_qa |

### `src/ai_soc/soho/alerts.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/soho/alerts.py` | module | `src/ai_soc/soho/alerts.py:1` | Escaped alert/digest rendering (Contracts 1, 10). | C1,C10 | — | M4 | G1 | test_module4 |

| `clean_text` | function | `src/ai_soc/soho/alerts.py:18` | Escaped alert/digest rendering; untrusted text inert | C1,C10 | — | M4 | G1 | test_module4 |

| `render_text_alert` | function | `src/ai_soc/soho/alerts.py:24` | Escaped alert/digest rendering; untrusted text inert | C1,C10 | — | M4 | G1 | test_module4 |

| `render_html_alert` | function | `src/ai_soc/soho/alerts.py:31` | Escaped alert/digest rendering; untrusted text inert | C1,C10 | — | M4 | G1 | test_module4 |

| `daily_digest` | function | `src/ai_soc/soho/alerts.py:46` | Escaped alert/digest rendering; untrusted text inert | C1,C10 | — | M4 | G1 | test_module4 |

### `src/ai_soc/soho/collector.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/soho/collector.py` | module | `src/ai_soc/soho/collector.py:1` | SOHO Tier 1 collector client: enrolment, flush, gaps (C8/C9). | C8,C9 | — | M4 | G1,G6 | test_module4 |

| `CollectorError` | class | `src/ai_soc/soho/collector.py:20` | Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport | C8,C9 | — | M4 | G1,G6 | test_module4 |

| `CollectorClient` | class | `src/ai_soc/soho/collector.py:25` | Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport | C8,C9 | — | M4 | G1,G6 | test_module4 |

| `CollectorClient.enrol` | method | `src/ai_soc/soho/collector.py:48` | Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport | C8,C9 | — | M4 | G1,G6 | test_module4 |

| `CollectorClient.revoke` | method | `src/ai_soc/soho/collector.py:53` | Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport | C8,C9 | — | M4 | G1,G6 | test_module4 |

| `CollectorClient.flush` | method | `src/ai_soc/soho/collector.py:56` | Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport | C8,C9 | — | M4 | G1,G6 | test_module4 |

| `CollectorClient.intake_hint` | method | `src/ai_soc/soho/collector.py:85` | Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport | C8,C9 | — | M4 | G1,G6 | test_module4 |

### `src/ai_soc/soho/outbox.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/soho/outbox.py` | module | `src/ai_soc/soho/outbox.py:1` | Bounded store-and-forward spool (Contract 9, Tier 1). | C9 | — | M4 | G6 | test_module4 |

| `MAX_ENTRIES` | constant | `src/ai_soc/soho/outbox.py:18` | Public constant/data for: Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `MAX_BYTES` | constant | `src/ai_soc/soho/outbox.py:19` | Public constant/data for: Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `MAX_AGE_DAYS` | constant | `src/ai_soc/soho/outbox.py:20` | Public constant/data for: Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `OutboxError` | class | `src/ai_soc/soho/outbox.py:23` | Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `Outbox` | class | `src/ai_soc/soho/outbox.py:27` | Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `Outbox.enqueue` | method | `src/ai_soc/soho/outbox.py:55` | Method of Outbox: Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `Outbox.pending` | method | `src/ai_soc/soho/outbox.py:78` | Method of Outbox: Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

| `Outbox.ack` | method | `src/ai_soc/soho/outbox.py:94` | Authenticated ack: injected Ed25519 verifier over canonical | C9 | — | M4 | G6 | test_module4 |

| `Outbox.stats` | method | `src/ai_soc/soho/outbox.py:115` | Method of Outbox: Bounded store-and-forward outbox; authenticated ack, loud gaps | C9 | — | M4 | G6 | test_module4 |

### `src/ai_soc/soho/recommendation.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/soho/recommendation.py` | module | `src/ai_soc/soho/recommendation.py:1` | Tier 1 signed recommendation hints (Contract 8). | C8 | — | M4 | G1 | test_module4 |

| `FIELDS` | constant | `src/ai_soc/soho/recommendation.py:15` | Public constant/data for: Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `MAX_TTL_SECONDS` | constant | `src/ai_soc/soho/recommendation.py:17` | Public constant/data for: Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `MAX_SEEN` | constant | `src/ai_soc/soho/recommendation.py:18` | Public constant/data for: Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `Verifier` | constant | `src/ai_soc/soho/recommendation.py:22` | Public constant/data for: Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `RecommendationError` | class | `src/ai_soc/soho/recommendation.py:25` | Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `canonical_bytes` | function | `src/ai_soc/soho/recommendation.py:29` | Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `RecommendationIntake` | class | `src/ai_soc/soho/recommendation.py:46` | Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

| `RecommendationIntake.accept` | method | `src/ai_soc/soho/recommendation.py:52` | Method of RecommendationIntake: Signed Tier 1 recommendation hints; recommend-only, replay-resistant | C8 | — | M4 | G1 | test_module4 |

### `src/ai_soc/storage.py`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `src/ai_soc/storage.py` | module | `src/ai_soc/storage.py:1` | SQLite storage + hash-chained audit (Contract 9). | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `MIN_SQLITE` | constant | `src/ai_soc/storage.py:16` | Public constant/data for: SQLite events/audit hash chain; separate actuator store stub | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `GENESIS` | constant | `src/ai_soc/storage.py:17` | Public constant/data for: SQLite events/audit hash chain; separate actuator store stub | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `StorageError` | class | `src/ai_soc/storage.py:20` | SQLite events/audit hash chain; separate actuator store stub | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `Store` | class | `src/ai_soc/storage.py:42` | Analytics/evidence DB: events, source_state, audit, checkpoints | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `Store.add_event` | method | `src/ai_soc/storage.py:70` | Insert envelope; duplicate dedupe key returns False (Contract 3) | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `Store.audit` | method | `src/ai_soc/storage.py:97` | Method of Store: SQLite events/audit hash chain; separate actuator store stub | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `Store.verify_audit` | method | `src/ai_soc/storage.py:131` | Method of Store: SQLite events/audit hash chain; separate actuator store stub | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `Store.checkpoint_and_prune` | method | `src/ai_soc/storage.py:154` | Prune only behind a durably retained checkpoint (Contract 9) | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

| `ActuatorStore` | class | `src/ai_soc/storage.py:177` | Separate actuator-owned store stub (G9): blocks/budget/receipts | C1,C9 | — | M1 | G5,G9 | test_module1,test_full_source_qa,test_claude_qa |

### `scripts/vm_nftables_verify.sh`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `(entry point)` | script | `scripts/vm_nftables_verify.sh:1` | Disposable-VM nftables fingerprint + dry-run zero-write byte-compare + manual matrix; applies nothing | C2,C7,C11 | V8 | V8 | G2,G5,G8 | manual VM matrix |

| `fail` | shell function | `scripts/vm_nftables_verify.sh:9` | Fail-closed refusal helper: prints reason to stderr, exits 2 | C2,C7,C11 | V8 | V8 | G2,G5,G8 | manual VM matrix |

### `scripts/vm_firewalld_verify.sh`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `(entry point)` | script | `scripts/vm_firewalld_verify.sh:1` | Disposable-VM firewalld fingerprint + dry-run zero-write check + manual matrix; applies nothing | C2,C7,C11 | V9 | V9 | G2,G5,G8 | manual VM matrix |

| `fail` | shell function | `scripts/vm_firewalld_verify.sh:9` | Fail-closed refusal helper: prints reason to stderr, exits 2 | C2,C7,C11 | V9 | V9 | G2,G5,G8 | manual VM matrix |

### `scripts/vm_ufw_verify.sh`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `(entry point)` | script | `scripts/vm_ufw_verify.sh:1` | Disposable-VM UFW fingerprint + dry-run zero-write check + manual matrix; applies nothing | C2,C7,C11 | V9 | V9 | G2,G5,G8 | manual VM matrix |

| `fail` | shell function | `scripts/vm_ufw_verify.sh:11` | Fail-closed refusal helper: prints reason to stderr, exits 2 | C2,C7,C11 | V9 | V9 | G2,G5,G8 | manual VM matrix |

### `scripts/mac_macos_verify.sh`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `(entry point)` | script | `scripts/mac_macos_verify.sh:1` | Disposable-Mac read-only fingerprint + synthetic probe + manual matrix; installs/grants/loads nothing | C2,C4,C11 | V3,V10 | V10/V3 | G6,G7,G8 | manual VM matrix |

| `fail` | shell function | `scripts/mac_macos_verify.sh:8` | Fail-closed refusal helper: prints reason to stderr, exits 2 | C2,C4,C11 | V3,V10 | V10/V3 | G6,G7,G8 | manual VM matrix |

### `scripts/win_sysmon_verify.ps1`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `(entry point)` | script | `scripts/win_sysmon_verify.ps1:1` | Disposable-VM Windows read-only Sysmon fingerprint + manual matrix; installs/enables nothing | C2,C4,C11 | V1 | V1 | G6,G8 | manual VM matrix |

### `scripts/win_wfp_policy_verify.ps1`

| Symbol | Kind | Code | Purpose | Contracts | VERIFY | Module/stage | Invariants | Tests |
|---|---|---|---|---|---|---|---|---|
| `(entry point)` | script | `scripts/win_wfp_policy_verify.ps1:1` | Disposable-VM Windows read-only WFP/profile fingerprint + manual matrix; creates/removes nothing | C2,C5,C7,C11 | V4,V11 | V4+V11 | G2,G5,G8 | manual VM matrix |

## Known non-coverage (honest gaps, not traceability rows)
- No installer, daemon entry point, privileged reader plumbing, live collector/AI transport, alert delivery, or real firewall backend exists in this tree; therefore no function maps to those future requirements yet (Contracts 1, 6, 9, 10, 11 deferred parts).
- No signed tag exists and the licence manifest is draft-unsigned, so V2/V12 remain off (`scripts/verify_release.py --release` correctly fails).
- Real-OS VERIFY evidence (VM fault matrices, exact edition/build/UBR) has not been collected; all V1–V12 flags remain off and enforce is NO-GO.
