# Missing Modules — What Stops This Being Operational

Status at HEAD `f417292`: **192 tests, dry-run / monitor / recommend-only,
enforce NO-GO, all VERIFY V1–V12 flags off.** This inventory is the local
cross-check list for an independent review (e.g. Claude Code). It is based on
the actual tree (`src/`, `scripts/`, `config/`), the honest non-coverage in
`docs/TRACEABILITY.md`, and the topic assessment in
`docs/PLAIN_ENGLISH_GUIDE.md`. It is **not** a claim that any item below exists.

## Independent review provenance — Claude (Sonnet), 28 Dec 2026

- **GitHub was NOT connected to Claude.** Connecting Claude / Claude Code to
  the GitHub repository still requires an **OAuth authorize step by Jacob**
  (the repository owner); it cannot be completed by an agent. Claude Code
  access is additionally **Pro-plan-gated**, so no Claude Code session ran
  against a connected checkout.
- What Claude (Sonnet) actually did: read the **public** repository
  `github.com/jacobwai/ai-soc-soho` at commit **`030f0d9`** (plain-English
  guide, **192 tests**, enforce NO-GO) and produced an analysis comparing the
  project with competitors (Security Onion and peers) plus a P0/P1/P2
  missing-module list and a shortest-route-to-operational proposal.
- That analysis is merged below (priorities, D1–D3, shortest Linux route).
  Claude's three claimed detection faults were **reproduced locally against
  the actual code before being recorded** — all three are **CONFIRMED**
  (see next section). Nothing from Claude's review is recorded here as fact
  on Claude's say-so alone; competitor characterisations remain shorthand,
  and every "missing" claim was already grounded in the local tree.

## How to read the priorities

- **P0-M — blocks an operational monitor.** Without these, a user cannot
  install it, leave it running, feed it real logs, or be told anything.
  A monitor-only v1 could ship once P0-M is done and proven.
- **P0-E — blocks enforcement.** Without these, auto-blocking must stay off
  even if monitoring works. These are the VERIFY V1–V12 evidence gates plus
  the live actuator path.
- **P1 — blocks a credible SOHO SOC.** Needed to be useful day-to-day for a
  small office / multi-host user, comparable in shape (not scale) to
  Wazuh / Security Onion.
- **P2 — competitor parity / scale.** Case management depth, threat intel,
  hunting, dashboards, SOAR breadth. Valuable, but not required for a safe
  single-computer / SOHO monitor.

Competitor shorthand: **SO** = Security Onion (Suricata/Zeek/Elastic/osquery
bundle + SOC console), **Wazuh** = agent SIEM/XDR (FIM, SCA, vuln, active
response), **Velo** = Velociraptor (DFIR/hunting), **MISP/OpenCTI** = threat
intel, **TheHive** = case management, **Shuffle** = SOAR, **Grafana/OpenSearch**
= dashboards/search, **Sigma** = detection content.

## What already exists (so it is not re-listed as missing)

Strict JSON config + invariants (`src/ai_soc/config.py`), closed event
envelope (`envelope.py`), one deterministic threshold rule type (`rules.py`),
policy with protected-set subtraction (`policy.py`), SQLite events +
hash-chained audit (`storage.py`), source registry/health (`health.py`,
`collectors/registry.py`), pure parsers for journald/auditd/macOS/Windows/
Sysmon/listeners/persistence (`collectors/`, `probes/`), closed AI-egress
allowlist + tokenisation + deterministic fallback (`soho/ai_egress.py`),
bounded outbox + signed-hint intake models (`soho/outbox.py`,
`soho/collector.py`, `soho/recommendation.py`), safe alert rendering
(`soho/alerts.py`), IPC framing + peer-auth policy (`hardening/ipc.py`,
`peer_auth.py`), block lifecycle + signed single-use approvals
(`hardening/lifecycle.py`, `approval.py`), nftables/firewalld/UFW **plan
builders** (`hardening/*_plan.py`), zero-firewall-write simulator
(`hardening/simulator.py`), evidence validators for V1/V3/V4/V5/V6/V10/V11
(`probes/`), licence-manifest validator + release checker
(`hardening/manifest.py`, `scripts/verify_release.py`), and fail-closed
disposable-machine verify scripts (`scripts/vm_*`, `mac_*`, `win_*`).
Everything below is the gap between that safety core and a running product.

---

## Claude's three detection faults — locally verified (all CONFIRMED)

Reproduced 28 Dec 2026 against the local tree at `f417292` with synthetic
fixtures only (no live logs). These are P0-M: even a monitor-only v1 would
be silent or misconfigured until they are fixed, quite apart from the
missing runtime modules below.

| # | Fault (Claude's claim) | Verdict | Local reproduction | Fix required |
|---|---|---|---|---|
| D1 | 50 SSH failures produce zero candidates because journal peer IP is forgeable | **CONFIRMED** (by design for blocking; a fault for monitoring) | 50 journald `Failed password … from 203.0.113.10` records (all within freshness) parsed to 50 `ssh_auth_failed`, all `peer_trust_class="forgeable"`, `is_block_eligible` count **0**, `evaluate(Rule(threshold=10, window=600))` → **[]**. Correct per Contract 4 (message text never authorises a block, V5 off) — but there is also **no alert-only/recommend path** consuming forgeable evidence, so the operator is told nothing | Alert/recommend-only detection lane for forgeable/inferred evidence, clearly labelled untrusted-peer; block lane unchanged until V5/V6 exact-build evidence. Acceptance: the 50-failure fixture raises one deduped alert, still zero block candidates |
| D2 | `config/rules.example.json` is never loaded | **CONFIRMED** | `detection.rules_path` is only type-checked as a string (`config.py:281`); nothing in `src/` opens it and nothing constructs a `Rule(`. The example also does not match the code: its burst rule matches `event_type="login_failed"` (not in `BLOCK_ELIGIBLE_TYPES`, which has `ssh_auth_failed`/`rdp_logon_failed`/…), uses `window_minutes`/`match`/`score` fields `rules.Rule` does not have, and two rules are sequence/alert types the single threshold evaluator cannot express | A rules loader: strict schema, `rules_path` actually opened, example rewritten to eligible event types (or explicitly alert-only), unknown fields/event types rejected loudly at startup. Acceptance: shipped example loads, validates, and its burst rule fires on the D1/D3 fixtures in the correct lane |
| D3 | 120 s freshness truncates the 10-minute detection window | **CONFIRMED** | `envelope.FRESHNESS_SECONDS=120` and `rules.evaluate` drops every event failing `is_fresh` before window counting. 10 unforgeable `ssh_auth_failed` spread evenly over 600 s: eligible 10, fresh **3**, candidates (threshold 10, window 600) **[]**; same 10 within 120 s → 1 candidate with 10 evidence IDs; slow drip (1 per 119 s) → fresh 2, no candidate. So any rule with `window_seconds > 120` silently behaves as a 120 s window, and the example's 10-in-10-minutes rule can only fire on a 10-in-2-minutes burst | Separate **counting window** from **apply-time freshness**: count deduped evidence across the full rule window; require only the newest evidence (and re-derivation at apply, Contract 3/D5) to be ≤120 s fresh. Acceptance: 10-over-600 s fixture fires; stale-only evidence (newest >120 s) still cannot authorise; contract text amended to match |

## P0-M — Blocks an operational monitor

| # | Missing module | Competitor reference | Evidence of absence today | Acceptance sketch |
|---|---|---|---|---|
| M1 | **Installer / packaging** per OS (Linux deb/rpm/tarball+systemd unit, macOS pkg/launchd, Windows MSI/service), uninstall + rollback, consent for every host change | Wazuh agent, SO grid install | TRACEABILITY non-coverage: "No installer, daemon entry point…" | Clean-VM install → running monitor → uninstall leaves host as found; no firewall/audit-policy change without explicit consent; signed artefacts (see E9) |
| M2 | **Daemon / agent runtime + supervisor**: entry point, service lifecycle, restart/backoff, signal handling, single-instance guard, watchdog, graceful drain | Wazuh agent, Velo client | No `__main__`, service unit, or long-running loop in `src/`; only library + probe scripts | Survives reboot/sleep/clock jump; kill -9 recovers cursors without duplicate/lost-silent events; health heartbeat emitted |
| M3 | **Privileged reader tier — Linux**: live journald + auditd readers, cursor/bookmark persistence, boot_id, rotation/reboot gaps, loss counters wired to health | Wazuh logcollector, SO host logs | `collectors/journal.py`/`audit.py` are pure parsers over supplied records; V5/V6 flags off | Benign probe events end-to-end on clean distro(s); flood/rotation shows measured loss, rule degrades to recommend-only visibly (Contract 4) |
| M4 | **Privileged reader tier — Windows**: Event Log subscription/bookmarks (Security/System/Defender/Firewall/PowerShell/Task Scheduler/RDP/WinRM/SMB), audit-policy prerequisite checker, channel ACL/size checks | Wazuh Windows agent, Sysmon | `collectors/windows_events.py` parses supplied XML; no EVT subscription, bookmark, or policy setup; V1 off | Exact edition/build/UBR matrix proven; 4625 etc. arrive live; channel clear/overwrite detected as loss/tamper, never as quiet |
| M5 | **Privileged reader tier — macOS**: Unified Log live reader with redaction handling, per-user LaunchAgent/login/background inventory, TCC/Full Disk Access consent flow | Wazuh macOS agent, osquery | `collectors/macos.py` + `probes/macos_coverage.py` are analysis only; execution coverage unsupported; V3/V10 off | Partial-monitor claims only, proven per macOS build; redacted/absent peer never attributed; missing permission = visible degraded state |
| M6 | **Ingestion plumbing**: bounded queues/backpressure, dedupe window, freshness checks, quarantine store + operator view, parser-error metrics | Wazuh decoders, SO ingest pipeline | Parsers quarantine by returning `None`; nothing queues, retries, or surfaces quarantine | Sustained eps budget measured per source; overload sheds loudly with gap markers, never silently; malformed flood cannot crash/OOM the agent |
| M7 | **Protected-tier config provisioning**: where enforce/AI/provider/collector settings live, file ownership/permissions, first-run wizard, config signing/approval | Wazuh manager config, SO setup | `config.py` validates `protected=True` input but nothing provisions or protects that tier on disk | Editable JSON provably cannot widen invariants on a real install; protected config writable only by admin/approver identity |
| M8 | **Storage operations**: DB location/permissions/encryption-at-rest decision, retention sweeper (hot/incident/raw), backup/restore, corruption recovery, disk-full behaviour, query API for UI/CLI | OpenSearch indexer, Wazuh indexer | `storage.py` is a library Store; no retention job, backup, or query surface; durability unverified | Disk-full and corrupt-DB drills degrade visibly without losing audit chain; restore from backup verified; retention honoured per config |
| M9 | **Alert delivery**: at least one real channel (email/webhook/local notification), retry/queue, dedupe/rate-limit, test-alert, delivery-failure visibility | Wazuh integrations, SO alerts, Shuffle | `soho/alerts.py` renders strings only; no transport | Test alert delivered end-to-end; channel down = queued + health warning, not silent drop; attacker text escaped in every channel |
| M10 | **Operator CLI / status surface**: `status`, `sources`, `alerts`, `explain <id>`, `disable-and-drain`, `remove-block`, config validate — the break-glass path a human actually runs | `wazuh-control`, SO `so-*` tools | Only `scripts/probe_linux_evidence.py` + `verify_release.py` are runnable; rest is library calls | Every USER_GUIDE library snippet has a CLI equivalent; break-glass works with agent unhealthy and flags off |
| M11 | **Self-monitoring**: agent metrics/logs, heartbeat, silent-source alerting wired to delivery, version/build fingerprint in every report | Wazuh agent keepalive, SO grid health | `health.py` models states; nothing emits or alerts on them live | Kill a source → operator told within a bounded time; "quiet" vs "blind" distinguishable in status output |
| M12 | **Real-OS CI / evidence runs for monitor claims**: clean-VM matrices per OS/build, benign end-to-end probes per P0 source | Wazuh/SO release testing | Tests are synthetic fixtures; VM scripts print manual matrices and apply nothing | Published evidence bundle per exact build; claims in README match evidence, flags flipped only per VERIFY plan |

## P0-E — Blocks enforcement (auto-block stays NO-GO until done)

| # | Missing module | Competitor reference | Evidence of absence today | Acceptance sketch |
|---|---|---|---|---|
| E1 | **Live actuator executor — Linux nftables**: runs the existing plans, read-back verification, reconcile after manager flush/Docker hook/reload | Wazuh active response, Fail2Ban | `nftables_plan.py` builds argv/payload, `executes=False`; V8 off; no subprocess path in `src/` | VM proof: intended peer blocked, unrelated reachable, expiry/rollback, kill-after-write recovery, protected never blocked (VERIFY V8) |
| E2 | **Live actuator executor — firewalld/UFW** (each backend separately): runtime-only rich rules / supervised UFW expiry, lease persistence, boot cleanup | Fail2Ban backends | Plan builders + lease model only; V9 off | Per-backend VM matrices incl. reload loss, reboot persistence, supervised-expiry kill-after-write (VERIFY V9) |
| E3 | **Live actuator executor — Windows WFP** + effective-policy read-back (GPO merge, profiles, authenticated bypass) | Windows Firewall / WFP tooling | `probes/windows_wfp_policy.py` is analysis; `windows_monitor.py` enforce always False; V4/V11 off | Independent hard expiry proven per edition/build/UBR or Windows stays monitor-only permanently (VERIFY V4+V11) |
| E4 | **macOS response decision**: signed Endpoint Security / Network Extension helper, or a permanent documented monitor-only stance | macOS EDR agents | No native helper, entitlement, or signing identity; V3/V10 off; `pf` broad-release explicitly rejected | Either notarised helper with TCC consent flow proven, or product copy never implies macOS blocking |
| E5 | **Live IPC transport + peer authentication**: Unix socket server/client (Linux SO_PEERCRED, macOS getpeereid), Windows named pipe + token binding, squat/first-instance handling | Wazuh agent↔manager auth | `peer_auth.py` is policy + byte decoding; macOS/Windows adapters unconditionally refuse; V7 off | Wrong-uid/SID, squatted endpoint, remote pipe client, and flood tests pass per OS (VERIFY V7) |
| E6 | **Approver tier**: key generation/custody/rotation, canonical approval UI showing raw evidence first (AI summary labelled untrusted), consumed-approval persistence | SO case actions, Shuffle approvals | `approval.py` needs injected signer/verifier; no key custody, UI, or persistent consumed registry | Approval cannot be minted by policy tier; replay after restart refused; key compromise revocation drill documented |
| E7 | **Actuator-owned persistent store**: intent/budget/receipts surviving crash/reboot, separate from analytics DB permissions | Fail2Ban persistent bans | `ActuatorStore` is a stub; lifecycle state is in-memory | Kill between firewall write and result recording reconciles to a known state; budget/cooldown survive restart |
| E8 | **Break-glass / rollback tooling as shipped product**: remove own rules only, disable-and-drain, recovery when agent/IPC/audit is down | SO/Wazuh recovery docs | Semantics modelled in simulator/plans; no shipped tool | Operator drill on VM: blocks removed with agent dead, flags off, quotas exhausted; never flushes foreign rules |
| E9 | **Signed release chain**: dedicated signing key (owner-held), signed tags/packages, populated per-tag licence manifest with digests, SBOM, downgrade refusal | Wazuh/SO signed packages | Manifest draft-unsigned, no tag, `verify_release.py --release` correctly fails; V2/V12 off | Clean-clone verify of a signed tag; manifest entries verified with exact tag+digest+interface; legal review before commercial distribution |
| E10 | **Enforce evidence programme**: fault matrices executed (kill/sleep/clock/reboot/reload/Docker/profile change) per backend/build, results published | — (own VERIFY plan) | Scripts describe matrices; no results collected; all flags off | Flag flips only with exact-build evidence bundle + human decision, per `docs/VERIFY_TEST_PLAN.md` |

## P1 — Blocks a credible SOHO SOC

| # | Missing module | Competitor reference | Evidence of absence today | Acceptance sketch |
|---|---|---|---|---|
| S1 | **Tier 1 collector server**: enrolment with host-bound identity, mTLS (or equivalent) transport, authenticated ack, revocation, multi-host registry | Wazuh manager, SO manager node | `soho/collector.py`/`outbox.py` are client models with injected verifier; no server, transport, or enrolment ceremony | Two agents → one collector; revoked host refused; flush ≠ ack honoured; collector hint still recommend-only with local re-derivation |
| S2 | **Detection content**: rule library beyond one threshold type, Sigma import/compile, correlation across sources, MITRE ATT&CK tagging, rule testing/replay | Sigma, Wazuh ruleset, SO detections | `rules.py` single threshold rule over closed eligibility list; `config/rules.example.json` only | Versioned ruleset with fixture replay; forgeable evidence still cannot authorise; false-positive tuning workflow |
| S3 | **Network visibility integration**: Suricata `eve.json` and/or Zeek log ingestion, port-scan producer, DNS visibility with encrypted-DNS blind-spot reporting | SO (Suricata/Zeek), Wazuh network | No network sensor ingestion; port-scan has no producer (Contract 2) | Sensor alerts normalised into envelope with trust class; scan evidence eligibility decided explicitly, not assumed |
| S4 | **Asset + identity inventory**: hosts, users, services/listeners baseline, owner/contact, criticality — context for triage and protected-set derivation | Wazuh inventory, SO asset view | Listener/persistence snapshots only; no inventory store | Alert shows which host/user/service and whether management path is affected; inventory drift reported |
| S5 | **File integrity / config assessment / vulnerability checks**: FIM on security config + SSH keys, CIS-style checks, package→CVE matching | Wazuh FIM/SCA/vuln | Persistence diff only; no FIM, SCA, or CVE feed | Tamper with authorised_keys → alert; known-vuln package → finding with feed provenance and staleness shown |
| S6 | **Live AI triage transport**: pinned provider client (cloud opt-in) and/or local model adapter, budget enforcement, output evaluation set | AI features in modern SIEM/SOAR | `ai_egress.py` default transport refuses (`network_disabled_no_transport_injected`); no provider wired | Egress allowlist wire-tested against real provider; AI-off path fully functional; cited event IDs validated; cost/latency caps enforced |
| S7 | **Enrichment**: GeoIP/ASN, reverse DNS, reputation lookups — with licence-manifest entries and privacy rules | MISP/Cortex analysers, SO enrichment | No enrichment; manifest lists content licences as unverified | Enrichment labelled untrusted, never enforcement evidence alone; offline mode degrades gracefully |
| S8 | **Web UI / dashboard (local-first)**: status, sources/health, alerts, evidence drill-down, approvals, config view; authenticated, no inbound port by default on Tier 0 | SO SOC console, Wazuh dashboard, Grafana | No UI; digest is a string | Operator can answer "am I blind, what fired, why, what happens next" without reading JSON; UI cannot bypass approval/protected invariants |
| S9 | **Search / hunt**: query over stored events (time, host, user, peer, type), export (JSON/CSV), saved hunts | OpenSearch Discover, Velo hunting | SQLite store has no query API/UI | Hunt across retained window within stated performance; exports redact per privacy config |
| S10 | **Multi-user access control**: roles (viewer/operator/approver/admin), SSO/OIDC for Tier 1, audit of operator actions | Wazuh RBAC, SO users | Single-operator assumption; approver separation modelled only | Viewer cannot approve; approver cannot edit protected config silently; every action in hash-chained audit |
| S11 | **Connectors**: syslog receiver, email/cloud audit logs (M365/Google), router/firewall logs, webhook intake — each with trust class | Wazuh integrations, SO data sources | Host parsers only | Each connector ships with P0-style coverage contract: producer, fields, loss signal, trust class |
| S12 | **Performance / scale envelope**: measured eps, CPU/RAM/disk budgets per tier, soak tests, log-volume guardrails (e.g. WFP 5156, Sysmon high-volume IDs) | SO hardware sizing, Wazuh benchmarks | No benchmarks; volume risks noted in docs only | Published sizing for single computer and SOHO collector; overload behaviour proven, not asserted |

## P2 — Competitor parity / scale

| # | Missing module | Competitor reference | Evidence of absence today | Acceptance sketch |
|---|---|---|---|---|
| X1 | **Case management**: cases, tasks, observables, timeline, assignment, SLA, closure reasons | TheHive, SO cases | Absent; alerts/digest only | Alert → case with evidence links; analyst actions audited; export for handover |
| X2 | **Threat intelligence**: MISP/OpenCTI/STIX-TAXII ingestion, IOC matching, feed staleness/false-positive handling | MISP, OpenCTI | Absent by design in v1; manifest entries only | IOC hit is enrichment/recommendation, never sole block evidence; feed provenance + expiry shown |
| X3 | **SOAR playbooks**: bounded automation beyond IP block (isolate host, disable account, quarantine file) — each human-approved per Contract 0 | Shuffle, Wazuh active response | Only temporary inbound IP block designed; other actions approval-gated in policy text, not implemented | Each playbook has dry-run, approval, rollback, and per-backend VERIFY evidence before enablement |
| X4 | **DFIR / endpoint hunting**: on-demand artefact collection, osquery/Velociraptor integration, YARA scanning | Velociraptor, osquery, SO | Absent; snapshots only | Collection is consent-gated, scoped, and audited; results join the case timeline |
| X5 | **Full packet / session analysis**: Arkime-style PCAP search, Zeek session metadata at scale | SO + Arkime | Absent; no packet capture (privacy stance) | Only with explicit owner opt-in, retention limits, and legal/privacy review |
| X6 | **Anomaly / UEBA / ML detection**: baselines, peer-group analytics, model evaluation harness | Elastic/Wazuh ML features | Deterministic rules only; AI is triage, not detection | Models evaluated on labelled fixtures; anomaly alone never authorises blocking |
| X7 | **Compliance reporting**: control mapping, scheduled reports, evidence export for auditors/insurers | Wazuh compliance dashboards | Audit chain exists; no reporting layer | Report states coverage and gaps honestly per exact build; no compliance claim without evidence |
| X8 | **HA / clustering / multi-site**: collector redundancy, indexer scale-out, store-and-forward across sites | SO grid, Wazuh cluster | Tier 1 is a model; Tier 0 single-host focus | Failure of one collector loses no acknowledged events; split-brain cannot double-authorise |
| X9 | **Plugin / decoder ecosystem**: third-party parser/rule packs with signing and licence gates | Wazuh decoders, Sigma packs | Closed in-tree parsers only | Signed packs, sandboxing, per-pack licence manifest; plugin cannot widen invariants |
| X10 | **Localisation, accessibility, support operations**: UI languages, docs localisation, support/update channels, telemetry opt-in | Commercial SOC products | English docs only; no support channel | Only after P0/P1; telemetry strictly opt-in and redacted per Contract 10 |

## Claude P0/P1/P2 merged — shortest route to operational (Linux first)

Claude's priority list maps onto the inventory above without new items:
**P0** = D1–D3 + M1–M3, M6–M11 (Linux monitor) and E1/E5–E8/E10 (Linux
enforcement); **P1** = S1–S5, S8–S10 (SOHO tier); **P2** = S6/S7/S11/S12 +
X1–X10 (parity). The shortest credible route is Linux-only and
monitor-first — Windows/macOS readers (M4/M5) and their enforcement gates
(E3/E4) are explicitly **off** this route, so they cannot delay a working
Linux monitor. Security Onion parity (network sensor, console, cases) is
P1/P2, not a precondition.

1. **Fix detection semantics (D1–D3).** Alert-only lane for forgeable
   evidence, a real rules loader with a corrected example, counting window
   separated from apply-time freshness. No new privileges, no host changes;
   proven by fixtures. Without this, everything downstream monitors a
   detector that cannot fire as configured.
2. **Linux monitor MVP (M2, M3, M6, M7, M8).** Daemon entry point +
   systemd unit, live journald/auditd readers with cursors/boot_id/loss
   counters, bounded ingestion with quarantine visibility, protected-tier
   config provisioning, storage retention/backup/disk-full behaviour.
3. **Operator surface (M9, M10, M11).** One real alert channel with
   retry/dedupe, CLI (`status`/`sources`/`alerts`/`explain`/
   `disable-and-drain`), self-monitoring heartbeat and silent-source
   alerting. This is the first point a user can install, leave running,
   and be told something — monitor/recommend-only, enforce still NO-GO.
4. **Package + prove it (M1, M12, E9).** Linux package with consent-gated
   host changes, uninstall/rollback, signed release chain, clean-VM
   evidence bundle per exact distro/build. Ship monitor-only v1 here.
5. **Linux enforcement, nftables only (E5, E6, E7, E1, E8, E10).** Live
   IPC peer-auth (V7), approver tier, actuator-owned persistent store,
   nftables executor with read-back/reconcile, shipped break-glass, fault
   matrix executed in a VM; flip `cap.linux.nftables_enforce` only for the
   exact proven build. firewalld/UFW (E2) follow as separate backends,
   each independently gated.
6. **SOHO tier (P1).** Tier 1 collector (S1), detection content/Sigma
   (S2), network ingestion (S3), inventory (S4), FIM/SCA/vuln (S5), web
   UI (S8), hunt (S9), RBAC (S10). Windows/macOS monitor readers (M4/M5)
   slot in here, still monitor-only.
7. **Parity (P2).** AI transport (S6), enrichment (S7), connectors (S11),
   sizing (S12), then cases/intel/SOAR/DFIR/ML/compliance/HA/plugins
   (X1–X10) as demand and privacy review allow. Windows WFP (E3) and
   macOS response (E4) remain evidence-gated decisions, not roadmap
   commitments.

## Suggested sequence (dependency order)

1. **Monitor MVP**: M1 installer → M2 daemon → M3/M4/M5 readers (Linux first,
   then Windows, macOS partial) → M6 plumbing → M7 protected config →
   M8 storage ops → M9 alert delivery → M10 CLI → M11 self-monitoring →
   M12 evidence. Ship as monitor/recommend-only; enforce still NO-GO.
2. **SOHO tier**: S1 collector → S8 UI → S2 detection content → S4 inventory →
   S9 hunt → S10 RBAC → S3 network ingestion → S5 FIM/SCA/vuln → S6 AI
   transport → S7 enrichment → S11 connectors → S12 sizing.
3. **Enforcement, per backend, only with evidence**: E5 IPC peer-auth →
   E6 approver → E7 actuator store → E1 nftables → E8 break-glass →
   E10 evidence → flag flip for that exact build; then E2, E3, E4 in that
   order, each independently gated. E9 signed releases before any
   distribution beyond source checkout.
4. **Parity**: X1 cases → X2 intel → X3 playbooks → X4 DFIR → X6 ML →
   X7 compliance → X5 PCAP / X8 HA / X9 plugins / X10 localisation as demand
   and privacy review allow.

## Cross-check prompts for the independent reviewer

- Confirm no P0-M/P0-E item is actually present under another name in `src/`
  or `scripts/` (search for entry points, subprocess/socket/HTTP execution,
  service units, UI code).
- Confirm every VERIFY V1–V12 flag is still off and no document overclaims
  macOS/Windows enforcement.
- Challenge the priority order: is anything in P1 actually P0 for a SOHO
  user, and is anything in P0 safely deferrable for a monitor-only v1?
- Name competitor capabilities missing from this list entirely
  (Security Onion, Wazuh, Velociraptor, MISP, TheHive, Shuffle, Sigma,
  Grafana/OpenSearch) and assign each a priority.
