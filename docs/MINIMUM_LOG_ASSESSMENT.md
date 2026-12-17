# Minimum Log Assessment — SOHO / Single Computer

Use this before installation. Score each item: **2 = collected and alertable, 1 = exists but not collected/reviewed, 0 = missing/disabled, N/A = not present in this environment**.

A P0 score below 2 is a finding, not a reason to buy a SIEM. Fix the source, collection, retention, or alert path first.

## P0 checklist

| # | Domain | Minimum check | Linux | macOS | Windows |
|---|---|---|---|---|---|
| 1 | Identity | Successful and failed logons retained | journal/PAM, `auth.log`/`secure`, SSH | Unified Log auth/sudo | Security 4624/4625 |
| 2 | Privilege | Elevation and admin use visible | sudo/su, auditd | sudo, admin authentication | 4672, privileged logon, UAC where available |
| 3 | Accounts | Create/delete/disable and group changes | auditd/PAM/user tools | Directory Services/Unified Log | 4720/4722/4725/4726, 4732/4735 |
| 4 | Execution | Shell/script/installer/remote-tool process creation | auditd execve narrow rules, journal | Unified Log process/launch events, snapshots | 4688 + command line policy, PowerShell 4103/4104 |
| 5 | Persistence | Services/tasks/startup changes | systemd, cron, shell profiles | LaunchAgents/Daemons, login items, profiles | Services, Task Scheduler, Run keys, WMI |
| 6 | Network inbound | Firewall denies and listening ports | nftables/firewalld/UFW, socket snapshot | pf/Application Firewall, socket snapshot | Firewall log, listening-port snapshot |
| 7 | Network outbound | Process-to-destination connections | socket snapshot, Suricata optional | socket snapshot, pf optional | Firewall/Defender/network snapshot, Sysmon optional |
| 8 | DNS | Query/failure visibility proportionate to privacy | resolver/router log if enabled | resolver/router log if enabled | DNS Client operational/router log |
| 9 | Remote access | SSH/RDP/VPN/remote-support sessions | SSH/VPN logs | SSH/screen sharing/VPN logs | RDP, WinRM, VPN, remote-support app logs |
| 10 | Security controls | AV/firewall/audit tampering and detections | ClamAV/Fail2Ban/firewall/audit health | XProtect/MRT/Gatekeeper/TCC | Defender, Firewall, 1102 audit cleared |
| 11 | Change | Updates, installs, reboot, time change | package history, journal | softwareupdate, Unified Log | Windows Update, System, installer events |
| 12 | File integrity | Security config, keys, hosts, startup files | AIDE or built-in hash checks | built-in hash checks | built-in hash/registry checks |
| 13 | Agent health | Collector heartbeat and silent-source alert | agent health module | agent health module | agent health module |
| 14 | Response audit | Blocks, expiry, rollback, approvals recorded | agent audit store | agent audit store | agent audit store |

## Retention starting point

Configure in JSON; do not hardcode.

- Hot/searchable events: 90 days for SOHO where disk allows; 30 days minimum for a constrained single computer.
- Incident evidence and response audit: 1 year.
- Raw high-volume network/DNS metadata: 30–90 days, then aggregate or delete.
- Back up incident exports separately from the monitored computer. Local-only logs can be erased by the attacker they describe.

## Assessment output

The agent report must show, per host:

1. P0 coverage percentage and missing sources.
2. Whether each source is merely enabled or actually received in the last 24 hours.
3. Clock synchronisation status.
4. Log volume and projected disk use at configured retention.
5. Whether automatic blocking is in dry-run or enforce mode.
6. Protected addresses that will never be auto-blocked.
7. AI mode: off, local, or cloud summary-only, with redaction status.
