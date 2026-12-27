# Operator Guide — Tier 0 Dry-Run Evaluation

Step-by-step running instructions: `docs/USER_GUIDE.md`.
Function → code → requirement map: `docs/TRACEABILITY.md`.

## Read this first: current status

Modules 1–5 are implemented as a Python 3.11+ standard-library codebase
with 192 automated tests. This is **not yet a packaged, installable SOC
agent**:

- there is no service installer, daemon entry point, privileged reader
  plumbing, or real firewall backend in the current tree;
- collectors are pure parsers that accept caller-supplied records or
  snapshots;
- Module 5 is a dry-run IPC/lifecycle simulator and makes **zero
  firewall writes**, including setup writes;
- no platform is enforce-capable yet. Do not set
  `response.mode` to `enforce`, enable auto-block, or describe this
  checkout as protecting a host.

The supported operator activity today is a local Tier 0 (single-host)
dry-run evaluation: inspect the contracts, validate a JSON
configuration, run the tests, and assess P0 log coverage before any
future packaged install. Tier 1 SOHO collection and AI triage are
recommend-only designs in this codebase; neither authorises a block.

Safe defaults are contractual, not preferences: `mode: dry_run`,
auto-block off, AI off, and `send_raw_logs: false`. Editable JSON may
tighten invariant limits, never widen them.

## 1. Prerequisites

- Python 3.11 or newer. No third-party Python packages are required.
- A local checkout of this repository, obtained through your normal
  trusted source-control process.
- Administrator knowledge of which logs exist on the host. Do not run
  the evaluation as root/Administrator merely to make tests pass; the
  current code needs no elevated privilege.
- For a future packaged release: verify the signed release tag and
  per-tag licence manifest before installation (see §9). Self-update
  is deferred; v1 installs/upgrades are manual.

Optional tools such as Suricata, Wazuh, Fail2Ban, Lynis, ClamAV and
Velociraptor are **not bundled or installed by this guide**. They remain
separate, licence-gated integrations.

## 2. Install the dry-run evaluation checkout

These steps install only source files in a directory you choose. They
do not create a service, change audit policy, enable log channels, add
firewall rules, or start monitoring.

### Linux

```bash
git clone https://github.com/jacobwai/ai-soc-soho.git
cd ai-soc-soho
python3 --version
cp config/soc.linux-macos.example.json config/soc.local.json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### macOS

macOS is **partial-monitor only in v1**. There is no macOS auto-block
path, and `pf` must not be treated as the broad-release enforcement
mechanism.

```bash
git clone https://github.com/jacobwai/ai-soc-soho.git
cd ai-soc-soho
python3 --version
cp config/soc.linux-macos.example.json config/soc.local.json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### Windows

Windows is **monitor-only in v1** unless independent hard expiry and
effective-policy behaviour are later proven on the exact build.
Windows examples do not enable enforcement.

```powershell
git clone https://github.com/jacobwai/ai-soc-soho.git
Set-Location ai-soc-soho
py -3 --version
Copy-Item config\soc.windows.example.json config\soc.local.json
$env:PYTHONPATH = "src"
py -3 -m unittest discover -s tests -v
```

Expected result at the current state: **192 tests, OK**. If the count
differs, record the checkout revision and test output before relying on
the evaluation; do not silently treat a different tree as this release
state.

Keep `config/soc.local.json` private and do not commit it. It may
contain host names, paths, allowlists and credential-store references,
even though it must never contain secret values.

## 3. JSON configuration

Start from the platform example:

- Linux/macOS: `config/soc.linux-macos.example.json`
- Windows: `config/soc.windows.example.json`
- Schema reference: `config/soc.schema.json`
- Detection-rule example: `config/rules.example.json`

Edit only your local copy. The minimum operator review is:

| Area | What to check |
|---|---|
| `host` | Stable `host_id`, display name, platform and timezone. Replace the example host ID. |
| `response.mode` | Keep `dry_run`. |
| `response.auto_block.enabled` | Keep `false`. |
| `response.auto_block.block_minutes` | At most 5 (TTL ceiling 300 seconds); lower is allowed. |
| `response.auto_block.max_active_blocks` | At most 32; lower is allowed. At the cap, new candidates are rejected, never evicted to make room. |
| `allowlist_cidrs` | Only addresses that must never be auto-blocked. Use exact CIDRs; an allowlist is not a substitute for protected ranges. |
| `protected_cidrs` | Keep the shipped private/loopback/link-local/CGNAT/ULA/NAT64/6to4/multicast exclusions. JSON cannot remove the built-in protected set. |
| `require_human_approval_for` | Keep outbound/subnet blocks, process kill, account disable, host isolation and file quarantine approval-gated. |
| `collectors` | Enable only sources that actually exist on the host. Enabling a name in JSON does not create the underlying OS log. |
| `storage` | Review database/evidence paths, disk ceiling and retention. Raw retention is off by default. |
| `ai_triage` | Keep `enabled: false`, `mode: "off"` and `send_raw_logs: false` for evaluation. |
| `collector` | Keep disabled unless a separately deployed, authenticated Tier 1 collector exists. |
| `alerting` | Review digest time and destinations, but note that delivery transports are not implemented in the current tree. |
| `privacy` | Keep message-content and screen/keystroke collection `false`; keep secret redaction on. |

Credential fields are references only, for example
`api_key_reference`, `secret_reference` and
`enrolment_secret_reference`. Never paste an API key, password, token
or private key into JSON.

Unknown keys and duplicate JSON keys are rejected. An invalid reload
must retain the last-known-good configuration rather than partially
applying the new one. Provider URLs/models, enforce flags, capability
flags and protected-set removals do not belong in editable JSON.

### Validate the local configuration

Linux/macOS:

```bash
PYTHONPATH=src python3 -c "from pathlib import Path; from ai_soc.config import parse; c = parse(Path('config/soc.local.json').read_text(encoding='utf-8')); print(c.mode, c.auto_block_enabled, c.ai_enabled, c.ttl_seconds, c.max_active_blocks)"
```

Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
py -3 -c "from pathlib import Path; from ai_soc.config import parse; c = parse(Path('config/soc.local.json').read_text(encoding='utf-8')); print(c.mode, c.auto_block_enabled, c.ai_enabled, c.ttl_seconds, c.max_active_blocks)"
```

For the shipped examples the result begins:

```text
dry_run False False 300 32
```

A validation error is a stop condition. Fix the named key/value; do
not bypass the loader or widen an invariant to make the file load.

## 4. P0 coverage assessment and report reading

Before any future install, complete
`docs/MINIMUM_LOG_ASSESSMENT.md`. Score each P0 domain:

- **2** — collected and alertable;
- **1** — exists but not collected/reviewed;
- **0** — missing or disabled;
- **N/A** — genuinely not present in the environment.

The P0 domains are identity, privilege, account changes, execution,
persistence, inbound network/listening ports, outbound connections,
proportionate DNS visibility, remote access, security-control health,
system change, file integrity, agent health/silent-source detection,
and response audit.

There is not yet a report-generator command. When a coverage report is
produced by a future reader/reporting layer, read it in this order:

1. **Mode and capability first.** Confirm dry-run/monitor status before
   looking at event counts. A green event count never implies enforce
   capability.
2. **Coverage state per source.** States are `enforce`, `monitor`,
   `partial`, `unsupported`, `disabled`, `inaccessible` and `lossy`.
   At the current state, expect monitor/partial/unsupported—not
   enforce.
3. **Probe result.** A source is not covered merely because it is
   enabled. Its benign end-to-end probe must appear, and the report
   should distinguish “enabled” from “actually received recently”.
4. **Loss signal and freshness.** Cursor gaps, disabled channels, log
   clearing, eviction, suppression and silent sources are findings.
   Missing events mean **unknown**, not zero activity.
5. **Peer trust.** `unforgeable` peer fields are the only possible
   block-authorising class, and only for the closed eligible event
   list. `forgeable` text and `inferred` fields are monitor/alert
   evidence at most.
6. **Platform gaps.** Examples: Linux/macOS port-scan has no qualified
   producer; macOS execution coverage is unsupported/partial until a
   signed Endpoint Security path is proven; Windows Sysmon is
   unsupported until built-in availability is proven per exact
   edition/build.
7. **Clock, volume and retention.** Check clock synchronisation, log
   volume, projected disk use and whether retention matches the JSON
   configuration.
8. **Protected addresses and AI state.** Confirm protected ranges,
   allowlist, admin-lockout protection, AI off/local/cloud-summary
   state and redaction status.

If a required source becomes lossy, dependent rules must degrade
visibly to recommend-only and alert. Flooding or disabling a source
must not silently switch protection off, and existing temporary blocks
in a future enforce build must still expire normally.

## 5. Alerts and daily digest

Alert rendering is implemented; alert **delivery** is not. Setting
`alerting.local_notification`, email or webhook fields in JSON does not
by itself send anything in the current tree.

Rendered alerts are defensive by design:

- HTML is escaped;
- ANSI/control sequences are stripped;
- attacker-supplied URLs are removed;
- remote images are not loaded;
- AI-generated text is labelled untrusted and recommend-only.

Treat usernames, hostnames, paths, process names and log text in an
alert as attacker-controlled until corroborated. An alert, AI summary,
Tier 1 recommendation or collector hint never authorises a firewall,
account, process or file action. Deterministic local policy and, where
required, a valid human approval remain the decision path.

For evaluation, review the alert content and digest shape only. Do not
enter live webhook secrets or SMTP passwords into JSON; future delivery
must use credential-store references.

## 6. Break-glass, remove-block and disable-and-drain

There are no real blocks to remove in the current dry-run simulator.
The controls below are the contractual operating model for a future
qualified enforce build and the semantics exercised by Module 5 tests.

- `REMOVE_BLOCK` removes one agent-owned temporary block.
- `DISABLE_AND_DRAIN` stops new applies and drains active agent-owned
  blocks.
- Removal/expiry must never be gated on audit availability, database
  health, approval, ownership-check success, budget, cooldown, clock
  disagreement or IPC rate caps. Failure direction is always towards
  removing blocks and refusing new ones.
- Break-glass is offline and local-admin only. It removes agent-owned
  artefacts only, must work with the agent/database/collector down,
  and is audited when storage returns.
- A human approval must not override protected ranges, allowlist or
  admin-lockout protection in v1. If an administrator is locked out by
  a future backend fault, use the local console/break-glass path rather
  than widening allowlists remotely.
- Do not delete the evidence/audit database to “fix” a block. Preserve
  it for reconciliation and incident review.

Until a packaged actuator and backend exist, do not improvise these
operations with ad-hoc `nft`, `pf`, UFW, firewalld or Windows Firewall
commands and call them AI SOC blocks. They would be outside the
ownership, expiry, audit and rollback contract.

## 7. What is not enforce-capable

| Platform/backend | Current operator claim |
|---|---|
| Linux nftables | Candidate only. No backend implementation or enforce badge. |
| Linux firewalld/UFW | Candidate only, each backend separately qualified later. Reload/expiry semantics unproven. |
| macOS | Partial-monitor only in v1. No auto-block claim. |
| Windows WFP/Firewall | Monitor-only. Hard expiry and effective-policy semantics unproven. |
| Tier 1 SOHO collector | Recommend-only; wire/enrolment detail deferred. |
| AI triage | Off by default; recommend/explain only, never policy or approval input. |

Also not yet delivered as operator features: privileged readers,
service packaging, installer/rollback, signed-tag install tooling,
live AI/collector transports, alert delivery, Ed25519 implementation
choice per build, actuator-store persistence, and real-OS acceptance
evidence.

## 8. VERIFY gates V1–V12

Capability flags default **off**, live in protected-tier configuration,
and are keyed to the exact OS build plus backend/source version. They
must not be enabled by editable JSON, a rule, a Tier 1 recommendation
or AI output. A version change reverts the flag to off until re-probed.

| VERIFY | Flag | Capability gated |
|---|---|---|
| V1 | `cap.windows.sysmon_builtin` | Built-in Sysmon as a P0 producer |
| V2 | `cap.release.licence_manifest` | Shipping any optional component/content |
| V3 | `cap.macos.endpoint_security` | macOS execution-coverage claim |
| V4 | `cap.windows.wfp_expiry` | Windows enforce via independent hard expiry |
| V5 | `cap.linux.journal_unforgeable` | journald fields as block-authorising |
| V6 | `cap.linux.auditd_coverage` | auditd P0 coverage claim per distro |
| V7 | `cap.ipc.peer_auth` | Actuator IPC peer authentication per OS |
| V8 | `cap.linux.nftables_enforce` | Linux nftables enforce badge |
| V9 | `cap.linux.firewalld_ufw_enforce` | firewalld/UFW enforce badge, separately |
| V10 | `cap.macos.monitor_coverage` | macOS claims beyond partial-monitor |
| V11 | `cap.windows.effective_policy` | Windows allowlist/effective-policy semantics |
| V12 | `cap.release.signed_tags` | Manual verified signed-tag installs |

No flag on means no corresponding claim in UI, reports or
documentation. Turning a flag on requires the exact-build probe,
contract clause-to-test evidence, failure-injection results and, for
enforcement, proof that intended traffic is blocked, unrelated traffic
remains reachable, and the block disappears by deadline even if the
agent dies after the firewall write.

## 9. Licence and per-tag manifest

This project's own code and documentation are **AGPL-3.0-only**. See
`LICENSE` and `NOTICE`.

Optional components keep their own licences. A release manifest is
per exact tag, not per product name. Each shipped optional component
or content item needs:

- name and exact version/tag;
- edition, where editions have different terms;
- 64-hex artifact digest;
- interface used (for example separate program, published API or file
  format);
- SPDX licence identifier;
- redistribution decision: `ship`, `external` or `exclude`;
- clearance evidence where terms are ambiguous.

The manifest must also cover content such as GeoIP data, threat-intel
feeds and Sigma/Suricata rulesets, bundled Python, any native helper,
the Ed25519 exception if used, and the AGPL §13 assessment for a
modified Tier 1 collector. TheHive is excluded unless its exact
edition/terms are cleared. A subprocess/API boundary is a design
default, not a legal safe harbour.

If the manifest is missing, incomplete, mismatched to the tag/digest,
or `cap.release.licence_manifest` is off, do not ship the optional
component/content.

## 10. Routine operator checks

For each evaluation checkout:

1. Record revision, Python version, platform/build and test result.
2. Re-validate `config/soc.local.json` after every edit.
3. Confirm dry-run, auto-block off, AI off and raw-log sending off.
4. Review P0 scores and named gaps; do not average away a missing
   identity, persistence, security-control or agent-health source.
5. Check clock synchronisation and projected log/disk growth.
6. Confirm no secret values were added to JSON or committed.
7. Re-run tests after updating the checkout. Do not carry capability
   assumptions across OS/backend/source version changes.

## 11. Troubleshooting

- **`unknown_key` / `duplicate_key`** — remove or correct the named
  JSON key. Unknown keys are rejected deliberately.
- **`invariant_ttl` / `invariant_max_active`** — lower the value to the
  contractual ceiling or below; JSON cannot widen it.
- **`invariant_send_raw_logs`** — set `send_raw_logs` back to `false`.
- **Tests cannot import `ai_soc`** — run from the repository root and
  set `PYTHONPATH=src` as shown for your shell.
- **A source shows no events** — treat it as unknown/lossy until its
  producer, prerequisites, probe and loss signal are checked. Do not
  report “no attacks” from silence.
- **A platform feature is absent** — check the VERIFY table. Absence is
  the safe state until exact-build evidence turns the flag on.
