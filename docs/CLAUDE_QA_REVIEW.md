# Claude QA Review — Architecture v0.2

Reviewer: Claude, Sonnet 5.5 with Extra effort (selector verified in cloud browser)
Date: 18 December 2026
Route: Continue on the quota-paused QA chat; no second packet sent.
Verdict: **FAIL for freezing contracts now.** The direction holds, but v0.2 was a list of intentions, not contract text. Fixing blockers B1–B6 in contract text moves this to PASS WITH MUST-FIX. Implementation (Gemini) starts only after the contracts in §4 below are written. Qwen remains reasoning backup only; DeepSeek-Coder specifically remains coding backup only.

Items Claude marked † were from its own knowledge, not checked in that pass; they are recorded below as claims to verify, not as established facts. Version/licence claims (built-in Sysmon availability, Wazuh per-tag licences and release dates) must be verified at the pinned tag/edition before adoption.

## Blockers B1–B6

- **B1 Acceptance vs macOS monitor-only.** Per-platform acceptance is required. Port-scan detection has no named producer on Linux/macOS: outbound-connect attribution and socket snapshots do not see probes to closed ports. Linux inbound-drop logging means installing a log rule — a firewall mutation needing its own consent, ownership and rollback contract.
- **B2 Privileged readers.** "Collectors unprivileged" cannot hold for named P0 sources: `eslogger` must run as root and needs Full Disk Access; Windows Security log and auditd logs need elevated read†. A privileged read-only reader tier needs its own contract.
- **B3 Config and approval ownership.** Authenticated IPC is theatre if the unprivileged policy process can write the enforce flag, allowlist or protected set, or mint approvals. Approvals must be records bound to action hash, host, expiry and single use, verified by the actuator. "Locally revalidated" must mean re-derived from local evidence, not schema-checked.
- **B4 `eslogger` as macOS proof source.** Apple says it is not intended for applications and output can change in updates. A signed Endpoint Security client needs an entitlement and native helper, breaking "Python stdlib first". Until then the matrix marks macOS execution coverage unsupported.
- **B5 Envelope cannot support "fresh deduplicated evidence".** It lacked source record ID/cursor, `boot_id`, observed-vs-ingest time, `schema_version`, outcome, target user, and a trust class for the peer-identifying field.
- **B6 Expiry clock model / Windows.** Expiry had no clock model, and the Windows design was weaker than an available option (WFP dynamic-session objects; see residuals).

## Corrections to Copilot findings

- Sysmon: Claude reports built-in Sysmon as an optional feature on Windows 11 / Server 2025 (since February 2026), off by default, not coexisting with standalone — verify edition (incl. Home) availability before relying on it; it would be the cheapest process-attributed connection / command-line source.
- Wazuh licence record is right for 5.x only per Claude; verify at the exact tag — the manifest keys on tag, not product.
- WFP 5152 is per-packet / very high volume; prefer 5157 for blocked connections.
- "Block overrides allow" is incomplete: authenticated-bypass rules beat blocks, and merge policies can stop locally created rules applying — verification must read effective policy.
- "Non-GNU, not core" (Zeek BSD, CrowdSec MIT) is a preference, not a licence barrier†; "GNU components" conflates the GPL family with the GNU project.
- Missing: a threat model, including an attacker who frames a third-party IP, as a freeze item.

## Residual critical risks folded into v0.3

- **Expiry:** other managers (firewalld/ufw/nftables flush†) can wipe the agent table — periodic effective-state checks; freeze delete-and-add semantics for extending timed-set elements or version-gate in-place update; Docker published ports divert before INPUT, so hook choice is contractual; Windows WFP dynamic-session objects die with the owning process (fail-open, no cleanup task), otherwise expiry in the rule itself plus boot cleanup; store wall-clock and monotonic/`boot_id` deadlines, remove on disagreement; removal never gated on audit/ownership checks; persist-before-mutate needs synchronous durability†.
- **Actuator IPC:** ban pickle (`multiprocessing` recv unpickling); length-prefixed bounded JSON; name peer-identity mechanism per OS (Windows named-pipe DACLs / remote-client rejection are not stdlib-friendly†); actuator enforces invariants itself assuming a compromised policy process; protected set enumerated explicitly — never derived from `ipaddress.is_private` (100.64.0.0/10 CGNAT/Tailscale is neither private nor global in Python), including IPv6 ULA, link-local, mapped addresses, gateway, DNS, collector; absolute binary paths, argv arrays, isolated interpreter, non-user-writable install path†.
- **P0 coverage:** block-authorising evidence only from sender-unforgeable fields (journald trusted fields†, Windows event XML), canonicalised — syslog/auth.log lines and failed-login usernames are forgeable/attacker-controlled†; add Windows 4697, System 7045, 104, 4740, Task Scheduler Operational (off by default), 4104 policy dependence, audit subcategories by GUID, 1100/1101/1104 loss indicators†; loss signals are an attacker lever — degrade visibly to recommend-only and alert, do not silently switch off; installer host changes (auditd/audit policy) need consent and rollback definition; macOS Unified Log redacts dynamic strings by default† — peer IP/user may be absent, mark unsupported unless verified.
- **macOS:** monitor-only decision sound; matrix says "partial monitor" with named gaps; no document may imply auto-block.
- **Windows WFP volume:** default 20 MB log can be evicted in minutes at high connection rates; default failure-only (5157); 5156 only with raised log size, measured events/s budget and loss signal, or Sysmon Event 3.
- **AI egress:** a field allowlist does not make values safe — drop command lines from cloud export by default, tokenise users/hosts; provider URL/model in editable JSON is an exfiltration redirect — pin hosts in the protected tier, refuse cross-host redirects†; validated event IDs prove existence, not support — approval screen shows raw evidence and deterministic rule reason first, AI prose off the approval path and labelled untrusted; escape reports/terminals, no remote image loads†.
- **Licence boundaries:** verify Suricata, Fail2Ban, Velociraptor, Lynis, ClamAV, AIDE, Grafana/Loki, MISP, Zeek, CrowdSec, Security Onion at pinned tags; manifest also covers content licences (GeoIP, threat-intel feeds, Sigma/Suricata rulesets†), bundled Python, any native macOS helper, and AGPL §13 for a modified Tier 1 collector†.

## Contracts that must freeze before code generation

1. Threat model, trust boundaries, privilege tiers, file-ownership/ACL matrix (including who may write config).
2. Support/capability matrix: OS × backend × source, state (enforce / monitor / unsupported), prerequisites.
3. Event/evidence envelope v1 with the B5 fields.
4. P0 source-registry schema: producer, prerequisites, fields, probe, loss signal, trust class.
5. Config/rules/policy precedence, non-overridable invariants, protected-range set, per-backend allowlist semantics (subtractive on Windows).
6. Actuator IPC: wire format, peer authentication, typed ops, bounds, error codes, idempotency, replay protection.
7. Block lifecycle/recovery state machine: intent → apply → verify → record → expire → reconcile; fail direction, clock model, ownership markers.
8. Approval/recommendation record: action hash, host binding, expiry, single use, signer, local re-derivation.
9. Storage/audit/forwarding: SQLite schema, durability, "removal never gated", honest Tier 0 integrity statement.
10. AI egress: field and value rules, provider/endpoint pinning, output handling.
11. Release/conformance: per-tag dependency/licence manifest, update trust roots, failure-injection tests (agent killed between firewall write and result record).

## Safe to defer

Tier 1 transport/enrolment detail (reserve envelope/recommendation fields); all Tier 2 integrations (keep licence gate); macOS Network Extension enforcement; cloud provider implementations (freeze egress contract only); external checkpoint anchoring (reserve hook); auto-update (manual verified install first); baseline/sequence detections beyond the five acceptance scenarios; subnet/country/provider blocks (human-approved only); dashboards/Grafana/Loki; Windows enforce badge lagging Linux.

## Sources cited by Claude

eslogger(1) man page; Apple WWDC22 Endpoint Security; Microsoft Learn Sysmon command/overview/enable pages, WFP object management, Audit Filtering Platform Connection/Packet Drop, Windows Firewall rules, FW_RULE_ACTION; Wazuh GitHub README and release notes; Apple TN3165 (pf is not API); Docker packet filtering docs; Python `ipaddress` docs; osquery LICENSE; nftables element-timeout wiki and kernel in-place-update patch thread.
