# SPDX-License-Identifier: AGPL-3.0-only
# V1 Windows DISPOSABLE-VM Sysmon verification. Read-only: fingerprints
# edition/build and channel/service presence. Installs/enables nothing,
# changes no config, captures no command lines, blocks nothing.
$ErrorActionPreference = 'Stop'
if ($env:AI_SOC_VM_CONFIRMED -ne 'disposable-vm') {
  Write-Error 'Refusing (fail-closed): set AI_SOC_VM_CONFIRMED=disposable-vm on a disposable VM only'; exit 2 }
if (-not (Test-Path 'src/ai_soc/probes/sysmon_evidence.py')) {
  Write-Error 'Refusing: run from the ai-soc-soho repo root'; exit 2 }
Write-Output '== fingerprint (read-only) =='
Get-ComputerInfo | Select-Object WindowsProductName, WindowsEditionId,
  OsBuildNumber, OsArchitecture | Format-List
Get-Service -Name Sysmon, Sysmon64 -ErrorAction SilentlyContinue |
  Select-Object Name, Status, StartType | Format-Table
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' `
  -ErrorAction SilentlyContinue |
  Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount |
  Format-List
Write-Output @'
== manual matrix (per exact edition/build; nothing auto-flips) ==
Home vs Pro vs Server separately; documented enablement only (a separate
proprietary download fails built-in claim); consent + rollback record;
licence terms; coexistence with standalone Sysmon; config SHA-256;
benign process/outbound/file/registry fixtures (events 1/3/11/12/13)
end-to-end <=60s; channel size/loss + service-stopped signals;
disable/rollback clean. Flag stays off pending human review.
'@
