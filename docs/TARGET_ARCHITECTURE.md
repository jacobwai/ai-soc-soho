# AI-Powered SOC for SOHO and Single Computers

Version: 0.3 architecture draft, 18 December 2026
Status: Copilot GPT-6.2 Sol PASS WITH MUST-FIX incorporated in v0.2; Claude Sonnet 5.5 Extra QA verdict FAIL for freezing contracts now, blockers B1–B6 incorporated in v0.3 (see `docs/CLAUDE_QA_REVIEW.md`). No production code generation or auto-blocking until the eleven QA contracts are written and frozen and backend enforcement is proven.

## 1. Purpose

Build a practical security operations capability for:

1. A single computer with no server, SIEM, or sophisticated network setup.
2. A small office/home office (SOHO) with a few computers, a consumer router, and optionally one always-on mini-PC, NAS, or Raspberry Pi-class collector.

The system must detect suspicious activity, explain it in plain language, preserve evidence, and automatically block clearly malicious traffic without locking the owner out or depending on a cloud LLM for safety-critical decisions.

Two agent variants share one core:

- Linux/macOS agent
- Windows agent

## 2. Non-negotiable design principles

1. **Deterministic safety, AI assistance.** Rules and policy decide whether to block. AI correlates, prioritises, explains, and recommends. An LLM never directly runs firewall, account, process, or file actions.
2. **Local-first.** Detection and blocking work offline. Cloud AI is optional, disabled by default for raw logs, and receives only redacted summaries if the owner enables it.
3. **JSON-configurable within protected bounds.** Log sources, thresholds, allowlists, response actions, retention, and platform adapters are JSON; config may tighten, never bypass, invariant limits. Provider endpoints/hosts, the enforce flag, protected set and approval minting are NOT writable by the unprivileged policy process (B3); provider hosts are pinned in the protected tier.
4. **Safe automation.** Dry-run first, blocks expire, every action is auditable and reversible, and management/DNS/gateway addresses are protected by default. Allowlist semantics are per-backend (subtractive on Windows, where an explicit block beats a conflicting allow and authenticated-bypass beats blocks; merge policy can stop local rules applying, so verify effective policy).
5. **Minimum viable telemetry.** Collect the smallest log set that answers: who logged in, what ran, what changed, what connected where, and what was blocked.
6. **GNU components where suitable.** Prefer GPL/AGPL/LGPL components, integrate through documented interfaces or subprocesses, preserve notices, and verify the exact licence of the pinned version before bundling or redistribution.
7. **No sophisticated setup assumed.** SQLite, local files, OS-native firewall/logging, and Python standard library first. Wazuh/OpenSearch-class infrastructure is an upgrade path, not a prerequisite.
8. **Privacy by design.** No keystroke, screen, message-content, password, or full packet-content collection. DNS and process command lines are configurable because they can reveal sensitive activity.

## 2A. Copilot must-fix amendments (v0.2)

1. **Crash-safe expiry:** backend-owned expiry or separately supervised recovery; persist intent before mutation, verify effective state, reconcile after crash, disable new blocks if ownership/audit/recovery is unverifiable.
2. **Privileged actuator:** unprivileged collectors/parsers/AI; narrowly privileged actuator with authenticated IPC and typed bounded operations only. Invariant safety limits sit outside editable JSON — config may tighten, never bypass.
3. **P0 coverage contract:** named producer, prerequisites, expected fields, benign end-to-end probe and loss signal per signal on clean supported installs. Missing/lossy required sources disable block authorisation for affected rules.
4. **AI egress allowlist:** field-level allowlist before any provider call; log text is untrusted; validate cited event IDs; generated prose never becomes policy input.
5. **Honest integrity limits:** same-host hash chain is tamper-evidence, not proof against a privileged attacker. Optional external checkpoints; surface cursor loss, truncation, corruption and disk pressure.
6. **Licence evidence:** exact version/edition/digest/interface/redistribution decision per optional component. TheHive is removed from the baseline unless its exact edition and terms are cleared.
7. **macOS monitor-only first release** unless a supported Network Extension enforcement path is proven; `pf` is not the broad-release path.
8. **Backend enforce badge:** only after real-OS tests prove intended traffic blocked, unrelated traffic reachable, and recovery after agent death between firewall write and result recording.

See `docs/COPILOT_REVIEW.md` for the full finding set.

## 2B. Claude QA amendments (v0.3, blockers B1–B6)

1. **Per-platform acceptance (B1).** Acceptance is per OS × backend × source. Port-scan detection needs a named producer per platform; socket snapshots/outbound attribution do not see probes to closed ports. Installing a Linux inbound-drop log rule is a firewall mutation with its own consent, ownership and rollback contract.
2. **Privileged read-only reader tier (B2).** Some P0 sources need elevated read (`eslogger` root + Full Disk Access; Windows Security log; auditd logs). Readers are a separate narrowly privileged, read-only tier; parsers/policy/AI stay unprivileged.
3. **Config/approval ownership (B3).** File-ownership/ACL matrix defines who may write config; the unprivileged policy process cannot write the enforce flag, allowlist or protected set, nor mint approvals. Approvals are single-use records bound to action hash, host and expiry, verified by the actuator; Tier 1 recommendations are re-derived from local evidence, not merely schema-checked.
4. **macOS partial monitor (B4).** `eslogger` is not a proof source (not intended for applications; output may change). macOS execution coverage is **unsupported** until a signed Endpoint Security client (entitlement + native helper, breaking Python-stdlib-first) is proven; the matrix says "partial monitor" with named gaps and no document implies auto-block.
5. **Envelope v1 (B5).** Adds `schema_version`, source record ID/cursor, `boot_id`, observed vs ingest time, outcome, target user, and a trust class for the peer-identifying field — required to support "fresh deduplicated evidence".
6. **Clock model and Windows expiry (B6).** Store wall-clock and monotonic/`boot_id` deadlines; remove on disagreement. Removal is never gated on audit/ownership checks. Windows prefers WFP dynamic-session objects (deleted when the owning process terminates — fail-open, no cleanup task); if Firewall rules are kept, expiry lives in the rule itself with boot cleanup, and effective policy is read back.
7. **Actuator IPC hardening.** Length-prefixed bounded JSON only; pickle banned. Peer-identity mechanism named per OS. Actuator enforces invariants itself (protected set, max TTL, cumulative cap, rate, management-path recomputation) assuming a compromised policy process. Protected set is enumerated explicitly — including 100.64.0.0/10, IPv6 ULA/link-local/mapped addresses, gateway, DNS and collector — never derived from `ipaddress.is_private`.
8. **Evidence trust.** Block-authorising evidence only from sender-unforgeable, canonicalised fields (journald trusted fields, Windows event XML); forgeable syslog text and attacker-controlled usernames never authorise blocks. Lossy sources degrade visibly to recommend-only with an alert (flooding must not silently switch a rule off).
9. **AI egress value rules.** Field allowlist plus value rules: command lines dropped from cloud export by default, users/hosts tokenised, provider hosts pinned, cross-host redirects refused, approval screen shows raw evidence and deterministic reason first with AI prose labelled untrusted and off the approval path.
10. **Threat model and licence manifest.** A threat model (including framing a third-party IP) is a freeze item. The dependency/licence manifest keys on exact tag/edition/digest and also covers content licences, bundled Python, any native macOS helper, and AGPL §13 for a modified Tier 1 collector.

See `docs/CLAUDE_QA_REVIEW.md` for blockers, residuals, the eleven contracts to freeze, and deferrals.

## 3. Deployment tiers

### Tier 0 — Single computer

```text
OS logs + firewall + process/network snapshots
                    |
             Local agent
   collect -> normalise -> detect -> risk-score
                    |              |
              SQLite evidence   policy engine
                    |              |
          local report/alerts   OS firewall block
```

- One agent, local SQLite database, local HTML/CLI report.
- No collector, no inbound management port, no cloud dependency.
- Suitable for a home laptop, workstation, or small server.

### Tier 1 — SOHO

```text
Linux/macOS agents ----\
Windows agents --------> Lightweight collector -> SQLite/PostgreSQL
Router/firewall logs --/        |                    |
Optional Suricata -----/   correlation/AI triage   dashboard/alerts
                                |
                    signed response instructions
                                |
                         agents enforce locally
```

- Collector runs on an always-on mini-PC/NAS/small server.
- Agents store and forward when the collector is unavailable.
- The collector recommends; the local agent's policy engine authorises enforcement.
- mTLS or a pre-shared enrolment secret protects agent-to-collector traffic. Secrets are referenced by environment/credential-store name in JSON, never stored as plaintext in config.

### Tier 2 — Growth path

Optional Wazuh manager/indexer/dashboard, Suricata network sensor, MISP threat intelligence, Grafana/Loki visualisation, and Velociraptor for incident-response collection. Tier 2 must not be required for Tier 0/1 operation.

## 4. Modular design

| Module | Responsibility | Platform-specific part |
|---|---|---|
| `config` | Load, merge, validate JSON; reject unsafe or unknown settings | Config path only |
| `collectors` | Read OS, firewall, auth, process, network, persistence, update, and optional tool logs | Linux/macOS and Windows collector adapters |
| `normaliser` | Convert records to one event schema based on ECS-style field names | Parser mappings in JSON |
| `enrichment` | Asset/user context, GeoIP/reputation/threat-intel lookup, allowlist tagging | None |
| `detection` | Deterministic JSON rules, thresholds, sequences, baselines, anomaly scoring | Rule packs may be OS-specific |
| `ai_triage` | Summarise incidents, group related events, explain risk, suggest next steps | Provider adapters: local, Copilot/Claude/Gemini/Qwen/DeepSeek only if explicitly configured by owner |
| `policy` | Decide alert, watch, temporary block, or human approval from score + confidence + safeguards | None |
| `response` | Execute approved actions and rollback | nftables/firewalld/UFW, Windows WFP/Firewall adapters; macOS monitor-only in v1 (no pf adapter) |
| `storage` | SQLite event/incident/action store, retention, export, integrity hashes | File paths only |
| `alerting` | Local notification, email/webhook adapters, daily digest | OS notification adapter |
| `health` | Collector/agent heartbeat, log-source coverage, clock drift, disk, rule/config version | Service checks |
| `audit` | Tamper-evident record of config changes, detections, AI advice, actions, approvals, rollbacks | None |
| `updater` | Signed rule/config/component updates with rollback | Package/service adapter |
| `report` | Daily/weekly posture, minimum-log assessment, incidents, blocked traffic | None |

### Proposed repository layout

```text
ai-soc/
  config/
    soc.schema.json
    soc.linux-macos.example.json
    soc.windows.example.json
    rules.example.json
  docs/
    TARGET_ARCHITECTURE.md
    MINIMUM_LOG_ASSESSMENT.md
    LLM_QUOTA_PLAN.md
    BUILD_PLAN.md
  src/
    core/                 # config, schema, storage, detection, policy, audit
    collectors/
      linux_macos/
      windows/
    response/
      linux_macos/
      windows/
    ai/                   # provider-neutral triage interface
    reporting/
  tests/
    fixtures/             # sanitised sample logs per OS
    unit/
    integration/
  packaging/
    linux/                # systemd
    macos/                # launchd
    windows/              # Windows Service / Task Scheduler wrapper
```

Language choice for v1: Python 3.11+ using the standard library wherever practical. It is readable, scriptable, cross-platform, and suitable for LLM-assisted module generation. Platform installers may use shell/PowerShell wrappers, but detection and policy logic stays in the shared Python core.

## 5. Event model

Every collector emits the same JSON event shape:

```json
{
  "schema_version": "1",
  "event_id": "uuid",
  "source_record_id": "producer-native id or cursor position",
  "boot_id": "host boot identifier",
  "observed_at_utc": "2026-12-18T00:00:00Z",
  "ingested_at_utc": "2026-12-18T00:00:01Z",
  "outcome": "success|failure|denied|unknown",
  "peer_trust_class": "unforgeable|forgeable|inferred",
  "host_id": "configured-host-id",
  "platform": "linux|macos|windows",
  "source": "auth|firewall|process|dns|persistence|update|ids|agent",
  "event_type": "login_failed",
  "severity": "info|low|medium|high|critical",
  "user": {"name": "example", "target_name": "account acted on, if different"},
  "process": {"name": "sshd", "pid": 1234, "command_line_redacted": "..."},
  "network": {"src_ip": "203.0.113.10", "dst_ip": "192.0.2.5", "dst_port": 22, "protocol": "tcp", "direction": "inbound", "action": "denied"},
  "file": {"path": "/example", "hash_sha256": "..."},
  "raw_ref": "local-evidence-pointer",
  "tags": ["external", "authentication"]
}
```

Raw records stay local by default. `raw_ref` points to the protected local evidence store rather than copying sensitive content into every alert.

## 6. Minimum log assessment

### P0 — Must have, even on one computer

| Domain | Minimum evidence | Why |
|---|---|---|
| Identity | Successful/failed logons, logoff/lock where available, privilege elevation, account/group changes, password changes | Credential attacks and privilege escalation |
| Execution | Process creation for shells, scripting hosts, installers, remote-access tools; parent process where available | Malware and living-off-the-land activity |
| Persistence | New services, scheduled tasks/cron/launch agents, startup items, WMI/registry Run changes on Windows | Attacker survives reboot |
| Network | Firewall allow/deny, listening ports, outbound connections by process, DNS queries or resolver failures, VPN/remote-access sessions | Command-and-control, scanning, exfiltration |
| Security controls | Antivirus/EDR detections and tampering, firewall changes, audit-log clearing, agent health | Defence evasion |
| System change | OS/software updates, driver/service installs, time changes, reboot/shutdown | Patch gaps and timeline integrity |
| File integrity | Changes to security config, startup locations, SSH keys/authorised keys, hosts file, critical binaries | Tampering and persistence |
| Agent audit | Config/rule version, detections, blocks, expiries, rollbacks, approvals, AI advice used | Accountability |

### P1 — Should have for SOHO

- Router/firewall/NAT/VPN logs and DHCP leases.
- DNS resolver logs, mail security alerts, Microsoft 365/Google Workspace sign-in and admin audit logs.
- Browser download/extension changes where the OS/browser exposes them safely.
- USB/removable-media insertion and executable launch from removable media.
- Backup success/failure and unexpected backup deletion.
- Cloud storage sharing/permission changes.
- Vulnerability/package inventory and end-of-life software.

### P2 — Optional, only where justified

- Suricata IDS alerts and protocol metadata.
- NetFlow/IPFIX, TLS metadata, passive DNS.
- Full packet capture for short, explicitly triggered incident windows only.
- Velociraptor hunts, memory/disk forensics, YARA scans.
- Wazuh central rules, file-integrity monitoring, and vulnerability detection.

### Platform P0 sources

**Linux**

- systemd journal / `auth.log` or `secure`: SSH, sudo, su, PAM failures and successes.
- auditd where available: execve for privileged users, identity files, sudoers, SSH config, audit config changes. Keep rules narrow to avoid volume.
- Firewall: nftables/firewalld/UFW deny logs; listening sockets and outbound process connections via periodic snapshots.
- systemd service creation/changes, cron changes, package manager history, kernel/module load events.
- ClamAV/Fail2Ban/Suricata logs only if those optional components are installed.

**macOS**

- Unified Log predicates for authentication, `sudo`, Gatekeeper, XProtect/MRT, TCC prompts/denials, launchd service changes, and application firewall decisions.
- Application Firewall decisions where exposed; listening sockets and outbound process connections via snapshots (partial: no closed-port probe visibility). `eslogger` is not a proof source; execution coverage is unsupported until a signed Endpoint Security client is proven. Unified Log may redact dynamic strings (peer IP/user absent) — mark unsupported unless verified.
- LaunchAgents/LaunchDaemons, login items, profiles/MDM changes, software update history.
- File-integrity checks for SSH keys, shell profiles, hosts file, and security configuration.
- Endpoint Security framework is not assumed; it needs Apple entitlements and is not a SOHO-script prerequisite.

**Windows**

- Security: 4624/4625 logon, 4634/4647 logoff, 4672 special logon, 4688 process creation with command line where policy allows, 4720/4722/4725/4726 account changes, 4732/4735 group changes, 1102 audit log cleared.
- System: service install/start/stop/failure, driver load, time change, unexpected shutdown.
- Microsoft Defender Operational: detections, remediation, tamper/disable events.
- Windows Firewall with Advanced Security: dropped/allowed connections where logging is enabled; rule-change auditing.
- PowerShell Operational 4103/4104, Task Scheduler Operational, WMI-Activity Operational, TerminalServices/RDP, WinRM, SMB client/server security events.
- Sysmon is optional only and not a core GNU dependency; Claude QA reports a built-in optional Sysmon on Windows 11 / Server 2025 — verify edition (incl. Home) availability at pinning time before relying on it. WFP connection auditing defaults to failure-only 5157 (5152 is per-packet/very high volume; 5156 only with raised log size, measured events/s budget and loss signal). Add 4697, System 7045, 104, 4740, 1100/1101/1104 loss indicators; Task Scheduler Operational is off by default and 4104 depends on script-block policy; audit subcategories are referenced by GUID, not localised name.

## 7. Detection and AI triage

Detection layers, in order:

1. **Known-bad:** threat-intel/reputation matches, malware detections, IDS high-severity alerts.
2. **Deterministic rules:** JSON thresholds and sequences, e.g. repeated failed logons, password spraying, port scan, new persistence + outbound connection, audit clearing, security-tool tampering.
3. **Baseline anomaly:** new listening port, rare process making outbound connections, unusual logon hour/source, DNS volume/domain rarity, data-transfer spike.
4. **AI triage:** cluster events into an incident, explain likely intent and business impact, identify missing evidence, and recommend containment. AI output must cite event IDs and state uncertainty.
5. **Human decision:** required for disruptive actions beyond temporary external IP blocking.

MITRE ATT&CK tactic/technique tags should be attached to rules and incidents where the mapping is defensible; do not force a mapping for weak signals.

## 8. Automatic blocking policy

Default posture: **observe first, block narrowly, expire automatically.**

Auto-block is permitted only when all conditions hold:

- Source is external and not allowlisted, private, loopback, link-local, multicast, gateway, DNS, DHCP, management host, or the collector.
- Evidence meets a JSON rule threshold, e.g. repeated authentication failures, clear port scan, or high-confidence IDS/reputation match.
- Action is a temporary inbound block for one IP (or a narrow prefix only if explicitly configured), with expiry and rollback.
- Rate limits prevent firewall-rule exhaustion and collateral damage.
- The action, evidence, rule version, and expiry are written to the audit log before enforcement where possible.

Human approval is required by default for:

- Blocking outbound destinations, whole subnets/countries, cloud/provider ranges, or known business services.
- Killing processes, disabling accounts, isolating the host, deleting/quarantining files, or changing security policy.
- Any block affecting private/LAN addresses or remote-management paths.

Adapters:

- Linux: nftables preferred; firewalld/UFW adapters where already in use.
- macOS: monitor-only in v1 unless a supported Network Extension enforcement path is proven; `pf` is not the broad-release enforcement path.
- Windows: WFP dynamic-session objects preferred (fail-open on agent death); otherwise Firewall rules in a dedicated group with expiry in the rule itself, boot cleanup, and effective-policy read-back (merge policy / authenticated-bypass can change effective state). Linux: periodic effective-state checks (other managers can wipe the table), delete-and-add semantics for extending timed sets unless in-place update is version-gated, and a contractual hook choice covering Docker-published ports.

Fail2Ban may be integrated on Linux for SSH/service bans, but the SOC policy engine remains authoritative so Windows/macOS behaviour is consistent.

## 9. GNU-licensed component strategy

Verify licence and maintenance again at pinning time. Integration by subprocess/API is preferred to copying code.

| Component | Licence to verify | Role | Adoption |
|---|---|---|---|
| Wazuh | Per exact tag — verify (QA: 5.x record differs from main/4.x) | Central SIEM/XDR, agents, FIM, vulnerability detection | Optional Tier 1/2 collector, not required on single host |
| Suricata | GPL-2.0 | Network IDS/IPS and protocol metadata | Optional sensor; consume `eve.json` |
| Fail2Ban | GPL-2.0-or-later | Linux brute-force banning | Optional Linux adapter/input |
| Velociraptor | AGPL-3.0 | Endpoint hunt/DFIR collection | Optional incident-response tool |
| Lynis | GPL-3.0 | Linux/macOS hardening audit | Periodic posture scan input |
| ClamAV | GPL-2.0 | Malware scanning | Optional scanner; does not replace Defender/XProtect |
| AIDE | GPL-2.0 | Linux file-integrity database | Optional Linux FIM |
| osquery | Apache-2.0/GPL-2.0 dual terms to verify | OS state queries | Optional collector; do not assume GPL-only |
| Grafana + Loki | AGPL-3.0 | Dashboard/log visualisation | Optional Tier 1/2 |
| MISP | AGPL-3.0 | Threat-intelligence sharing | Optional Tier 2; too heavy for Tier 0 |
| TheHive/Cortex | Edition-specific; verify exact terms | Case management/analysers | Excluded from baseline until exact edition/terms cleared |

Not core dependencies by preference (not a licence barrier for permissive licences): Zeek (BSD), CrowdSec (MIT), Sysmon (Microsoft proprietary/optional built-in — verify edition), Security Onion distribution terms (Elastic License for the distribution, even though bundled tools vary). They may be documented as owner-chosen alternatives, but the default build must work without them. "GNU components" here means the GPL family, not necessarily the GNU project.

Licence caution: GPL/AGPL obligations depend on how components are combined, modified, conveyed, or offered over a network. Keep component boundaries clean, ship licence texts/notices, publish corresponding source where required, and obtain legal advice before commercial distribution. This architecture is not legal advice.

## 10. Security of the SOC itself

- Agent runs with least privilege in tiers: privileged read-only readers for P0 sources that require it, unprivileged parsers/policy/AI, and only the narrow actuator holds firewall rights and enforces invariants itself.
- Config and rules are schema-validated, versioned, and optionally signed.
- Local database and evidence files are owner-only; encrypt exports; hash-chain audit entries.
- No inbound listening port in Tier 0. Tier 1 collector binds only to configured LAN/VPN interfaces.
- AI provider keys live in OS credential stores/environment, referenced by name in JSON.
- Redaction rules remove passwords, tokens, cookies, private keys, and configurable personal data before AI or webhook use.
- Update channel verifies signatures and supports rollback; a failed update leaves the last known-good rules running.
- Health alerts fire when a P0 log source goes silent, because missing logs must not look like safety.

## 11. Acceptance criteria for v1

Acceptance is per platform (OS × backend × source, state enforce/monitor/unsupported); macOS v1 is partial-monitor only and is never required to block.

1. Installs on one Linux, one macOS, and one Windows machine without a server.
2. Produces a minimum-log coverage report showing P0 present/missing/unsupported per platform, with named producers and loss signals.
3. Detects simulated failed-logon burst, new persistence item, suspicious outbound connection, and audit-log clearing using sanitised fixtures/live-safe tests; port-scan detection only where a named producer exists on that platform.
4. In dry-run, recommends blocks without changing the firewall.
5. On enforce-badge backends only, temporarily blocks a test external IP, expires it (including agent death between firewall write and result recording), and proves rollback in the audit log.
6. Never auto-blocks protected/allowlisted/management addresses in tests, under per-backend allowlist semantics.
7. Works with AI disabled; with AI enabled, summaries cite event IDs, are labelled untrusted, and cannot trigger actions or approvals directly.
8. Thresholds, sources, actions and retention are changed through JSON without code edits; provider endpoints, enforce flag and protected set require protected-tier change.
