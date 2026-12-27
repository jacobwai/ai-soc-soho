# SPDX-License-Identifier: AGPL-3.0-only
# V4+V11 Windows DISPOSABLE-VM verification. Read-only fingerprint of
# edition/build, firewall profiles/merge settings and own rule group.
# Creates/removes no rules, changes no policy, blocks nothing.
$ErrorActionPreference = 'Stop'
if ($env:AI_SOC_VM_CONFIRMED -ne 'disposable-vm') {
  Write-Error 'Refusing (fail-closed): set AI_SOC_VM_CONFIRMED=disposable-vm on a disposable VM only'; exit 2 }
if (-not (Test-Path 'src/ai_soc/probes/windows_wfp_policy.py')) {
  Write-Error 'Refusing: run from the ai-soc-soho repo root'; exit 2 }
Write-Output '== fingerprint (read-only) =='
Get-ComputerInfo | Select-Object WindowsProductName, WindowsEditionId,
  OsBuildNumber, OsArchitecture | Format-List
Get-NetFirewallProfile | Select-Object Name, Enabled,
  AllowLocalFirewallRules, AllowLocalIPsecRules,
  DefaultInboundAction, DefaultOutboundAction | Format-Table
Get-NetFirewallRule -Group 'ai-soc-owned' -ErrorAction SilentlyContinue |
  Select-Object DisplayName, Enabled, Direction, Action, Profile |
  Format-Table
Write-Output @'
== manual matrix (exact edition/build/UBR; nothing auto-flips) ==
V4: lab peer one service; intended blocked, unrelated reachable,
existing session preserved, management intact; kill agent, sleep/
resume, clock rollback/forward, reboot separately; block gone by
deadline <=300s in every case. Dynamic-session death alone is not
a deadline. Supervised lease alone is not hard expiry.
V11: allow vs explicit block (block wins), authenticated bypass vs
block (bypass may win, nullification detected), GPO merge on/off,
domain/private/public profile changes, effective read-back after
each step, protected/admin candidates subtracted before apply.
Rollback: remove only ai-soc-owned group, flags off, monitor-only.
Also prove: persisted intent deterministic keys wall+monotonic+boot,
dynamic-only (no persistent/boottime), reaper missed-deadline and
expiry-early, WFP sublayer/filter arbitration with callouts,
protected-subtract-last intersecting reject, NLA profile identity,
enforce recheck, deterministic plan_hash.
Provenance: Qwen4-Max QA must-fixes applied 28 Dec 2026.
'@
