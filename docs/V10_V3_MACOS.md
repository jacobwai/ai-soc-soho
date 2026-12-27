# V10/V3 — macOS monitor coverage + Endpoint Security readiness

Status: dry-run/monitor only. `cap.macos.monitor_coverage` (V10) and
`cap.macos.endpoint_security` (V3) remain **off**; macOS is
partial-monitor only in v1, with no `pf`/blocking path.

Provenance: Qwen Chat (cloud) Qwen4-Max final answer, age confirmed by
the user; its must-fixes below are applied. Qwen3-Coder was not listed
in that selector.

## What is implemented

- `src/ai_soc/probes/macos_coverage.py` — pure analysis, no I/O, no
  execution:
  - **Unified Log auth**: counts present (forgeable message text),
    redacted (`<private>`/`<redacted>`) and absent peer/user separately.
    Absent stays absent, never defaulted; nothing is block-eligible.
    Malformed records / missing timestamps kill the loss signal —
    gaps are never reported as quiet zero.
  - **eslogger**: always `unsupported` (root + Full Disk Access, not
    intended by Apple for applications, output can change). Parsed
    visibility is never an execution-coverage claim.
  - **Persistence**: per-user LaunchAgent/LaunchDaemon/login/background
    inventory by kind+scope; missing expected users or kinds keep the
    state `partial` (system-only inventory misses per-user agents).
  - **Listeners**: snapshot inventory, `partial` — short-lived sockets
    are missed and outbound process attribution has no qualified
    producer (`unsupported`, named gap).
  - **V3 evidence validator**: checklist for a signed, notarised,
    entitled Endpoint Security system-extension helper (entitlement
    grant, team/bundle/signing identity, TCC/FDA consent flow, helper
    source in licence manifest, macOS builds tested, event types,
    loss counters, revoke-degrades-visibly, uninstall rollback).
    `eslogger_only` evidence is rejected outright. A complete
    checklist means only "ready for human review on the exact build";
    it never flips the flag and never enables blocking.
- `scripts/mac_macos_verify.sh` — disposable-Mac/VM only, fail-closed
  (`AI_SOC_MAC_CONFIRMED=disposable-mac`, Darwin, repo root), read-only
  fingerprint + synthetic probe + manual fixture matrix. Installs
  nothing, grants no consent, loads no extension, touches no firewall.

## Qwen4-Max must-fixes applied

- **ES truth gate** (`resolve_es_truth`): entitlement + connected client
  + notify-only required; AUTH event types rejected; eslogger/external
  sources never qualify; `app_es_coverage` stays false while flag off.
- **Flag-off inertness**: pure analysis only — no process spawn, no
  socket, no ES client creation (asserted in tests).
- **Attribution suppression**: redacted/absent peer/user are nullable
  (`None`), never reconstructed, and PID fields are never joined.
- **Per-user isolation**: persistence items are uid-scoped (`by_uid`);
  unscoped items are malformed for completeness.
- **Persistence tri-state**: presence/enabled/loaded/execution_observed
  are true/false/unknown, never inferred from each other; launchd
  `Disabled` is honoured; canaries never count as execution.
- **Wording lint** (`lint_macos_claims`): macOS text must not claim
  total coverage, an active ES client, or macOS blocking.

## Evidence still required (VERIFY_TEST_PLAN V10/V3)

Per exact macOS build: benign fixtures ≤60 s per signal, redaction
matrix across SIP/TCC states, per-user coverage for every user,
log-store gap/loss signal, revoke → visible degradation; for V3 the
signed entitled helper with consent flow, loss counters and uninstall
rollback. Claim exactly what was seen, no more.

## Rollback

Remove any test helper/system extension, registry states back to
partial/unsupported, flags off. There is no blocking state to roll back.
