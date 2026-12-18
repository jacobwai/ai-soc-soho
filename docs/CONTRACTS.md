# AI SOC Contracts — Frozen v0.4 (provisional)

Version: 0.4 frozen, 18 December 2026
Status: **FROZEN v0.4, provisional**, pending real-build VERIFY
capability flags. Copilot GPT-6.2 Sol drafted the eleven contracts
(verdict then: NOT READY, `docs/COPILOT_CONTRACTS_REVIEW.md`); Claude QA
then returned **FREEZE WITH MUST-FIX** on a summary-only packet — its
attachments were rejected, so Claude did not review the full attached
text (`docs/CLAUDE_CONTRACTS_QA.md`). All eleven Claude must-fixes and
the D1–D9 conditions are folded into this text; D10 is resolved below.
The freeze is therefore provisional in exactly one sense: every clause
that depends on an unverified platform claim (VERIFY V1–V12, marked †)
is gated behind a capability flag that defaults **off** and may be
enabled only on the exact build where its probe/tests pass (Contract 2).
No backend "enforce" badge, and no auto-blocking on a given
OS/backend/source, until that cell's flags are on. macOS v1 remains
partial-monitor only.

Normative language: MUST / MUST NOT / SHOULD / MAY per RFC 2119.
This frozen text supersedes v0.3/Copilot proposals where they conflict
(decisions D1–D10, `docs/CLAUDE_CONTRACTS_QA.md`); superseded text is
noted as resolved, not left as a live `CONFLICT:`.

## 0. Global invariants (all contracts)

- G1. Deterministic rules/policy decide blocking. AI MUST NOT execute
  firewall, account, process or file actions, mint approvals, or supply
  policy input. Generated prose is inert, untrusted data.
- G2. Defaults: `mode=dry_run`, auto-block off, AI off,
  `send_raw_logs=false`. Dry-run MUST make zero firewall writes,
  including setup/log-rule writes.
- G3. Auto-block scope ceiling: one external IP, new inbound traffic to
  the implicated local service only, temporary, expiring, auditable.
  Outbound/subnet/country/provider blocks, process kill, account
  disable, host isolation and file quarantine MUST require human
  approval (Contract 8) and are out of v1 auto scope.
- G4. Config JSON may tighten, never widen, invariant limits in this
  document. Invariants live in protected-tier code/config, not editable
  JSON. Unknown JSON keys MUST be rejected, not ignored.
- G5. Removal/expiry of a block MUST NEVER be gated on audit,
  ownership, approval or storage checks. Fail direction is always
  towards removing blocks and refusing new ones.
- G6. Missing/lossy evidence MUST be visible (alert + coverage state);
  absence of events MUST NOT be read as zero activity.
- G7. macOS v1 is partial-monitor only. No document, UI or report may
  imply macOS auto-block. `pf` MUST NOT be the broad-release path.
- G8. Capability flags: each VERIFY item V1–V12 gates a named
  capability flag († = unverified claim). Flags live in protected-tier
  config, default **off**, are keyed to exact OS build + backend/source
  version, and MUST NOT be enabled by editable JSON, a rule, a Tier 1
  recommendation or AI output. Flag off = that capability is
  `unsupported`/`monitor` in Contract 2 terms, never silently assumed.
- G9. The actuator owns a separate store (Contract 1/9) for budgets,
  blocks, receipts and consumed approvals. The policy tier MUST NOT
  write it, and candidate evidence is re-derived from protected
  evidence ingress (Contract 1), never trusted from policy-supplied
  event bodies.

## 1. Threat model, trust boundaries, privilege tiers

Actors: (a) external network attacker; (b) credential attacker;
(c) local unprivileged malware/user; (d) local privileged attacker
(out of scope for prevention; tamper-evidence only, Contract 9);
(e) IP-framing attacker who spoofs/forges evidence to get a third
party blocked; (f) compromised policy/parser/AI process; (g) malicious
or compromised Tier 1 collector / recommendation signer; (h) malicious
log content (prompt injection, terminal/report injection);
(i) supply-chain attacker (updates, rules, optional components).

Trust boundaries and tiers (separate OS identities wherever the OS
allows; a tier MUST NOT hold another tier's rights):

| Tier | Rights | MUST NOT |
|---|---|---|
| reader | read-only access to named P0 sources (B2) | write config, firewall, DB policy tables; parse untrusted content beyond framing |
| parser/normaliser | unprivileged; emits envelope v1 | hold credentials, firewall or config-write rights |
| policy/detection | unprivileged; proposes candidates (hints: rule + evidence IDs) | write enforce flag/allowlist/protected set; mint approvals; talk to firewall directly; write actuator store or protected evidence store |
| evidence ingress | protected tier; validates framing/provenance of reader records and appends immutable envelope records to the protected evidence store | accept writes from policy/AI/collector; mutate or delete appended records outside retention |
| actuator | only tier with firewall rights; enforces invariants itself assuming policy is compromised; sole writer of its own store | accept shell strings, paths, arbitrary firewall syntax, pickle |
| approver | mints single-use approval records (Contract 8) after local re-derivation | be writable/callable by policy or AI |
| egress | only tier with outbound AI/collector network + secret references | receive raw logs; be redirected by editable JSON |
| updater | verifies signed artefacts, known-good rollback | resurrect expired blocks; downgrade silently |

File-ownership/ACL matrix (normative; exact paths per packaging):

| Object | Owner (write) | Policy | Reader | Actuator |
|---|---|---|---|---|
| protected config (enforce flag, allowlist, protected set, provider pins, invariants) | admin/approver tier | read-only | none | read-only |
| editable JSON (thresholds, sources, retention within bounds) | admin | read-only | none | none |
| rules | admin (signed if remote) | read-only | none | none |
| protected evidence store | evidence ingress (append-only) | read-only query/copy | append via ingress only | read-only (re-derivation) |
| analytics/evidence DB / audit | storage tier | append via API | append via API | append action results |
| actuator store (budgets, blocks, receipts, consumed approvals) | actuator only | **none (no write; no direct read)** | none | sole writer |
| approval records | approver | none | none | verify + consume (tombstone in actuator store) |
| secrets | OS credential store, referenced by name | none | none | none (egress only) |
| install tree / binaries | admin, non-user-writable | execute | execute | execute |

- Absolute binary paths, argv arrays (no shell), isolated interpreter
  flags; install path MUST NOT be user-writable.
- Installer host changes (audit rules/policy, log enablement, firewall
  log rule) require explicit consent, are recorded, and have a defined
  rollback/uninstall that removes only agent-owned artefacts.
- Re-derivation source (normative): readers hand framed records to
  protected evidence ingress, which checks source identity, envelope
  schema, dedupe key and peer_trust_class, then appends the record
  immutably with its ingest cursor. Policy receives a read-only copy
  and proposes candidates by evidence ID only. Before any apply, the
  actuator (and the approver, Contract 8) MUST re-derive the candidate
  by reading those IDs back from the protected evidence store itself —
  verifying event type eligibility (Contract 4), unforgeable peer
  field, freshness, dedupe, source state and threshold/window under the
  cited rule version — and MUST refuse if ingress/store is unavailable,
  the IDs are absent/altered, or re-derivation does not reproduce the
  candidate. Policy-supplied event bodies, scores and generations are
  hints, never evidence.
- Actuator store separation: budgets, active/intent blocks, receipts
  and consumed-approval tombstones live in a store only the actuator
  identity can write (separate file/ACLs from analytics DB and
  protected evidence store). Policy compromise therefore cannot reset
  a budget, erase a block, forge a receipt or un-consume an approval.
- Framing defence: block-authorising evidence only from
  sender-unforgeable fields (Contract 4); forwarded headers, relays,
  shared NAT/VPN exits and enrichment MUST NOT authorise blocks.
- Tests: policy process cannot write protected config, actuator store
  or protected evidence store, or mint approval (attempt fails +
  audited); candidate citing forged/absent evidence IDs refused on
  re-derivation; compromised-policy harness sending out-of-invariant
  candidates is refused by actuator; log-injection fixture renders
  escaped in report/terminal/AI prompt. (T1.1–T1.4, Contract 11.)
- Closes: B2, B3 (ownership half). VERIFY: per-OS identity/ACL
  feasibility for reader/actuator separation on clean installs.

## 2. Support / capability matrix

State per OS × backend × source is exactly one of
`enforce | monitor | partial | unsupported | disabled | inaccessible | lossy`,
keyed to exact OS build + backend version + source producer version.
A capability MUST NOT be claimed from documentation alone: it requires
the Contract 4 probe passing on that exact build.

| Platform | Enforcement | Monitor | Explicitly unsupported until proven |
|---|---|---|---|
| Linux nftables | candidate enforce (timed set elements) | P0 sources with producers | port-scan unless a qualified producer exists |
| Linux firewalld/UFW | candidate, separately qualified per backend | as above | expiry/reload semantics until tested |
| macOS | **none in v1** | partial-monitor, named gaps | execution coverage (eslogger not a proof source, B4); port-scan; process-attributed outbound |
| Windows WFP/Firewall | candidate only if independent hard expiry proven (Contract 7); otherwise monitor-only | P0 sources with producers | enforce badge until expiry + effective-policy tests pass |

- VERIFY capability flags (G8; † = claim unverified at freeze). Each
  flag defaults off, is enabled per exact build only after its probe
  and Contract 11 tests pass there, and auto-reverts to off on OS/
  backend/source version change until re-probed:

  | Flag | Gates | VERIFY |
  |---|---|---|
  | `cap.windows.sysmon_builtin`† | built-in Sysmon as a P0 producer | V1 |
  | `cap.release.licence_manifest`† | shipping any optional component/content | V2 |
  | `cap.macos.endpoint_security`† | macOS execution coverage claim | V3 |
  | `cap.windows.wfp_expiry`† | Windows enforce (independent hard expiry) | V4 |
  | `cap.linux.journal_unforgeable`† | journald fields as block-authorising | V5 |
  | `cap.linux.auditd_coverage`† | auditd P0 coverage claim per distro | V6 |
  | `cap.ipc.peer_auth`† | actuator IPC peer authentication per OS | V7 |
  | `cap.linux.nftables_enforce`† | Linux nftables enforce badge | V8 |
  | `cap.linux.firewalld_ufw_enforce`† | firewalld/UFW enforce badge (each separately) | V9 |
  | `cap.macos.monitor_coverage`† | macOS monitor coverage claims beyond partial | V10 |
  | `cap.windows.effective_policy`† | Windows allowlist/effective-policy semantics | V11 |
  | `cap.release.signed_tags`† | v1 manual verified signed-tag installs (Contract 11) | V12 |

  No flag on = no corresponding claim, in UI, reports or docs.
- Port-scan detection: `unsupported` on every platform unless a named
  producer is qualified, and port-scan-derived evidence MUST NEVER
  authorise a block even then (Contract 4 closed list). Socket
  snapshots and outbound attribution do not see probes to closed ports
  (B1). A Linux inbound-drop log rule is
  a firewall mutation needing consent/ownership/rollback, and MUST NOT
  be installed in dry-run.
- Acceptance is per platform; macOS acceptance never requires blocking.
- D4 resolved (Claude conditions): Windows is monitor-only unless
  independent hard expiry is proven on the exact build
  (`cap.windows.wfp_expiry`† + `cap.windows.effective_policy`† on);
  WFP dynamic-session objects are the preferred mechanism to prove,
  not an assumed fact.
- Tests: matrix generated from probe results, not hand-edited claims;
  unsupported source renders as unsupported, never as zero events.
- Closes: B1, B4. VERIFY: V1, V3, V4, V8, V9, V10, V11.

## 3. Event / evidence envelope v1 (closed schema)

Closed: unknown fields MUST be rejected at ingest (quarantine + count),
not passed through. All timestamps UTC RFC 3339; `*_mono_ms` is
monotonic milliseconds within `boot_id`.

```json
{
  "schema_version": "1",
  "event_id": "uuid",
  "host_id": "stable-host-id",
  "platform": "linux",
  "source_id": "linux.journal.sshd",
  "source_record_id": "producer-native id or cursor",
  "source_epoch": "producer restart/rotation epoch id",
  "boot_id": "host boot identifier",
  "observed_at_utc": "2026-12-18T00:00:00Z",
  "ingested_at_utc": "2026-12-18T00:00:01Z",
  "observed_mono_ms": 123456,
  "event_type": "login_failed",
  "outcome": "failure",
  "severity": "medium",
  "actor_user": null,
  "target_user": "account acted on or null",
  "process": {"name": "sshd", "pid": 1234, "start_mono_ms": 1000},
  "network": {"peer_ip": "203.0.113.10", "peer_port": 51000,
              "local_port": 22, "protocol": "tcp",
              "direction": "inbound", "action": "denied"},
  "peer_trust_class": "unforgeable",
  "raw_ref": "local-evidence-pointer",
  "tags": ["external", "authentication"]
}
```

- `outcome` ∈ `success|failure|denied|unknown`; `peer_trust_class` ∈
  `unforgeable|forgeable|inferred`; `platform` ∈ `linux|macos|windows`.
- Missing field semantics: explicit `null` = producer does not supply;
  absent optional field = not applicable; neither may be defaulted to a
  value that authorises action. Required: schema_version, event_id,
  host_id, platform, source_id, boot_id, observed/ingested times,
  event_type, outcome, peer_trust_class (when network present).
- Process identity is (pid, start_mono_ms, boot_id), never pid alone.
- Dedupe key: (`source_id`, `source_epoch`, `source_record_id`);
  duplicates MUST NOT count twice toward thresholds. Records without a
  native ID get a cursor position; cursor loss is a loss signal.
- Freshness for block authorisation (D5 accepted): evidence observed
  ≤120 s before candidate creation, same boot_id, ingest lag bounded
  and recorded — and freshness MUST be rechecked at apply time against
  the actuator's own clocks (Contract 7); evidence that has aged past
  120 s, or whose boot_id no longer matches, MUST NOT be applied.
  Stale/replayed evidence may alert, MUST NOT authorise a block.
- Command lines, if captured locally, live only behind `raw_ref` in
  the local evidence store, redacted, and only when raw retention is
  explicitly enabled (Contract 9; default off, in which case `raw_ref`
  is null and no raw payload is retained). They are not envelope
  fields and never egress (Contract 10).
- Tests: golden fixtures per OS; duplicate replay does not re-trigger;
  stale evidence refused; unknown field quarantined; clock rollback
  fixture does not extend freshness.
- Closes: B5. VERIFY: V5, V6 (which fields are truly unforgeable).

## 4. P0 source registry

Each P0 signal MUST have a registry entry; no entry, no claim.

```json
{
  "source_id": "windows.security.logon",
  "platform": "windows",
  "producer": "Security event log 4625 (audit subcategory by GUID)",
  "prerequisites": ["audit policy enabled", "reader tier granted"],
  "install_changes": ["enable subcategory; consent + rollback recorded"],
  "fields": ["peer_ip", "target_user", "outcome"],
  "peer_trust_class": "unforgeable",
  "probe": "benign failed logon fixture appears end-to-end <=60s",
  "loss_signal": "1100/1101/1104, cursor gap, channel disabled",
  "state": "monitor"
}
```

- Registry fields (all required): source_id, platform, producer,
  prerequisites, install_changes + consent/rollback, expected fields,
  peer_trust_class, benign probe, measurable loss signal, state
  (Contract 2 enum), volume budget (events/s) where high-volume.
- Block-authorising evidence MUST come only from `unforgeable` fields,
  canonicalised (journald trusted fields; Windows event XML). Forgeable
  syslog text and attacker-controlled usernames MUST NOT authorise.
- Closed block-eligible event list (exhaustive for v1 auto-block;
  additions require a contract amendment plus source qualification):
  an event is eligible only if it records a **completed transport**
  (TCP connection established, plus TLS handshake where the service
  uses TLS) **and an authentication attempt that reached credential
  verification**, with `peer_ip` the transport peer from an
  unforgeable field, for exactly these event types:
  `ssh_auth_failed`, `rdp_logon_failed` (TCP/TLS + NLA),
  `vpn_auth_failed` (TCP/TLS-based only), `smb_logon_failed`,
  `http_auth_failed` (direct listener only; no reverse-proxy/forwarded
  identity), `database_auth_failed`. Every threshold-counted event
  MUST individually satisfy this; one ineligible event does not count.
- Banned outright as block evidence (alert-only at most): SYN-only /
  half-open probes, all UDP (including UDP VPN/RDP), ICMP,
  port-scan-derived events, firewall drop/deny logs, connection
  attempts that never completed transport or never reached credential
  verification, DNS events, outbound connections, persistence/file/
  process events, enrichment, and collector/AI assertions. No rule,
  score or approval may convert banned evidence into eligibility.
- Loss behaviour: on loss signal, dependent rules degrade visibly to
  recommend-only, alert fires, and any pending (not yet applied)
  candidate from that source is revoked. Flooding a source MUST NOT
  silently switch protection off — degradation is loud, and existing
  blocks still expire normally (G5).
- Windows specifics carried from v0.3: 5157 failure-only by default;
  5156 only with raised log size + measured volume budget + loss
  signal, or Sysmon Event 3; 4688 and command-line capture proven
  separately; Task Scheduler Operational off by default; 4104 policy
  dependence; subcategories by GUID.
- Linux specifics: explicit audit rules (not "auditd" generically),
  lost-record counters, journal suppression/reboot gaps, resolver DNS
  blind spots named per resolver.
- macOS specifics: Unified Log redaction may remove peer IP/user —
  such sources are `partial/unsupported`, never assumed complete.
- Tests: probe passes/fails honestly on clean install; induced loss
  degrades rule + alerts + revokes pending candidate.
- Closes: B1/B2 (producer half), residual loss-lever risk.
  VERIFY: V1, V3, V5, V6, V10.

## 5. Config, rules, policy precedence, protected set

Precedence (highest first): (1) global invariants (Contract 0);
(2) protected set + allowlist semantics; (3) protected-tier config;
(4) editable JSON; (5) rules; (6) Tier 1 recommendation (hint only);
(7) AI output (never policy input).

- Protected exclusions (explicit enumeration; MUST NOT derive from
  `ipaddress.is_private`): 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10,
  127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
  224.0.0.0/4, ::/128 (unspecified), ::1/128, fc00::/7 (ULA),
  fe80::/10, ff00::/8, 64:ff9b::/96 (NAT64 well-known prefix),
  2002::/16 (6to4), plus dynamically recomputed gateway, DNS, DHCP,
  collector, management hosts and the host's own addresses — including
  its own WAN/public address(es) and every local interface address.
  Recompute immediately before apply and after route/interface/VPN/
  profile change. NAT64/6to4-embedded IPv4 MUST NOT be unwrapped to
  manufacture an eligible target; such candidates are refused.
- IPv4-mapped/compatible IPv6 MUST be normalised to IPv4 before checks
  or rejected; ambiguous forms MUST be rejected, never guessed.
- IPv6 granularity: an auto-block rule targets exactly one address
  (/128), never a /64 (G3; subnet blocks remain human-approved only).
  The containing /64 is the accounting and protection granularity:
  budget/rate/framing counters aggregate per /64 (address rotation
  inside a /64 does not reset them), and if the candidate's /64
  overlaps any protected prefix, allowlist entry or admin-lockout
  source (below), the candidate MUST be refused outright.
- Admin-lockout protection (dynamic protected set, rechecked at apply
  time): auto-block MUST NOT target (a) a peer with a currently
  established SSH or RDP admin session to this host, (b) a source
  address of a successful privileged/admin authentication to this
  host within the previous 24 h (rolling), or (c) the host's own
  WAN/public or local addresses. A human approval record MUST NOT
  override this in v1; recovery is local console / break-glass
  (Contract 7). Refusals use reason code `admin_lockout_protected`
  and alert, since they may indicate framing of the admin's address.
- Allowlist semantics per backend: on Windows an explicit block beats
  a conflicting allow and authenticated-bypass beats blocks, so
  allowlisting is subtractive (candidate removed before apply) and
  effective policy MUST be read back; allow rules are not a rescue
  mechanism. Linux backends MUST state and test their semantics.
- Validation: schema-validated, unknown keys rejected, atomic reload,
  last-known-good retained on invalid reload (alert, no partial apply),
  migrations versioned and reversible, rule windows/thresholds bounded
  by invariants, reason codes on every decision
  (`protected_range`, `allowlisted`, `stale_evidence`, `lossy_source`,
  `budget_exhausted`, `backend_unqualified`, …).
- JSON controls policy values only — no executable extension points,
  no provider URLs/hosts, no enforce flag, no protected-set edits.
- D1–D2 accepted: TTL max 300 s, max 32 active blocks (Contract 7).
  The shipped example configs and schema are tightened to these
  invariants (`block_minutes` ≤ 5, `max_active_blocks` ≤ 32); editable
  JSON may only lower them further.
- Tests: config attempting to widen any invariant is rejected/clamped
  with reason code; mapped/NAT64/6to4/`::` candidates refused; IPv6
  candidate whose /64 overlaps a protected prefix refused while a
  clean /128 is service-scoped only; established-SSH-peer, recent
  admin-auth source and own-WAN candidates refused at apply time;
  allowlisted candidate never reaches actuator. (T5.1–T5.5.)
- Closes: B3 (config half). VERIFY: V11.

## 6. Actuator IPC

- Wire format: length-prefixed (4-byte big-endian) bounded JSON,
  max frame 16 KiB; pickle and any native-object serialisation banned.
  Oversized/malformed frames: drop connection, audit, no state change.
- Peer authentication named per OS (`cap.ipc.peer_auth`†, V7);
  unauthenticated or wrong-identity peers MUST be refused:
  - Unix: socket in a root/admin-owned directory that is not
    user-writable (mode 0710 or stricter; socket 0660, group = policy
    identity only). Peer identity is uid/gid from socket peer
    credentials (SO_PEERCRED / getpeereid or platform equivalent),
    checked against the policy/approver uid/gid allowlist. PID MUST
    NOT be used for authorisation (reuse/race); it may be logged only.
  - Windows: named pipe created first-instance only
    (FILE_FLAG_FIRST_PIPE_INSTANCE — if the name already exists,
    startup MUST fail rather than attach to a squatted pipe), DACL
    granting only the policy/approver SIDs, and
    PIPE_REJECT_REMOTE_CLIENTS so remote pipe clients are refused.
  Mechanism feasibility in Python stdlib is VERIFY V7 — if stdlib
  cannot do it, a native helper is a Jacob-visible decision, not a
  silent dependency, and the flag stays off until proven.
- Rate/count caps (actuator-enforced invariants; JSON may only lower):
  max 4 concurrent IPC connections, 120 frames/min per peer identity,
  20 `APPLY_CANDIDATE`/min, 5 s idle timeout, bounded request_id
  receipt cache. Excess: drop + audit + alert, no state change.
  `REMOVE_BLOCK` / `DISABLE_AND_DRAIN` MUST NOT be refused by these
  caps (reserved capacity; G5).
- Typed ops only: `STATUS`, `APPLY_CANDIDATE`, `REMOVE_BLOCK`,
  `DISABLE_AND_DRAIN`. No other op, no free-form fields.

```json
{"op": "APPLY_CANDIDATE", "request_id": "uuid", "host_id": "h1",
 "candidate": {"peer_ip": "203.0.113.10", "local_port": 22,
               "protocol": "tcp", "ttl_seconds": 300,
               "rule_id": "auth-failed-burst",
               "evidence_event_ids": ["uuid"],
               "config_generation": 7, "capability_generation": 3},
 "approval_id": null}
```

- Bounds enforced by actuator itself: single IP (no CIDR; IPv6 /128
  only), inbound service-scoped, ttl ≤ invariant max, evidence IDs
  re-derived from protected evidence ingress and fresh at apply
  (Contracts 1/3/4), protected/allowlist/admin-lockout rechecked at
  apply, and the candidate's config/capability generations equal to
  the actuator's **own** current generations — a candidate minted
  under a superseded generation MUST be refused and re-derived, never
  applied on policy's say-so (D-condition: auto-block binds to the
  actuator's own config generation).
- Idempotency: `request_id` deduplicated; replay returns the original
  receipt, never re-applies or extends. Receipts are signed/recorded
  with outcome + reason code. Error codes are a closed enum
  (`refused_protected`, `refused_stale`, `refused_budget`,
  `refused_unqualified_backend`, `refused_bad_approval`,
  `ambiguous_backend`, …).
- `REMOVE_BLOCK` and `DISABLE_AND_DRAIN` MUST succeed without approval
  and without audit/storage availability (G5).
- Tests: fuzzed frames, replay, wrong uid/gid/SID, PID-spoofed peer,
  squatted Windows pipe name, remote pipe client, rate/count-cap
  flood, stale-generation candidate, compromised-policy candidate set
  — all refused safely; removal works with DB locked and under IPC
  flood. (T6.1–T6.5.)
- Closes: B3 (IPC half), residual IPC risks. VERIFY: V7.

## 7. Block lifecycle / recovery state machine

States: `candidate → intent_persisted → applied → verified → active →
expired|removed|reconciled`. Any ambiguous outcome → `reconciled`
before any new block is authorised.

- Persist intent synchronously (Contract 9 durability) BEFORE firewall
  mutation; verify effective state after; record receipt. Crash
  between write and record MUST reconcile on restart: adopt-and-expire
  or remove, never silently keep, never resurrect expired blocks.
- Expiry is backend-owned where possible (nftables timed elements) or
  independently supervised; agent death MUST NOT make a block
  permanent. Windows: WFP dynamic-session (dies with process) or
  expiry in the rule + boot cleanup; if neither is proven on the exact
  build, Windows is monitor-only (Contract 2).
- Clock model (B6): store wall-clock deadline + monotonic deadline +
  boot_id. On disagreement, sleep/resume jump, clock rollback or boot
  change: remove the block. Removal never gated (G5).
- Invariant bounds (D1–D2 accepted with Claude conditions):
  TTL max 300 s, no renewal/extension (new evidence = new candidate),
  max 32 active blocks — at 32, new candidates are **rejected with an
  alert; existing blocks MUST NOT be evicted** to make room —
  cumulative budget 600 blocked-seconds per peer (IPv6: per /64) per
  **rolling** 24 h window, then 600 s cooldown, new-block rate limit,
  freshness + protected/admin-lockout rechecked at apply time
  (Contracts 3/5), ownership
  markers on every agent-owned artefact, periodic effective-state
  check (other managers may flush tables), delete-and-add semantics
  for extending timed sets unless in-place update is version-gated,
  contractual hook choice covering Docker-published ports.
- Preserve existing sessions/reply traffic where the backend allows;
  block new inbound to the implicated service only.
- Break-glass: offline, local-admin-only removal of agent-owned rules
  only, works with agent/DB/collector down, itself audited when
  storage returns.
- Dry-run: zero firewall writes including setup (G2).
- Budget/block/receipt state for all of the above lives only in the
  actuator-owned store (G9); policy cannot reset it.
- Tests (failure injection): kill agent between firewall write and
  record; reboot; sleep/resume; clock rollback; firewall reload/flush
  by another manager; concurrent admin edit; full disk; duplicate
  candidate. Pass = intended traffic blocked, unrelated reachable,
  block gone by deadline in every case.
- Closes: B6, Copilot must-fix 1. VERIFY: V4, V8, V9, V11.

## 8. Approval / recommendation record

- Tier 1 recommendation = signed hint only. It MUST be authenticated,
  host-bound, expiring and replay-resistant, and the local agent MUST
  re-derive the candidate from local evidence (not schema-check the
  hint). A hint alone never authorises a block.
- Human approval record: single-use, expiry 60 s (D6 accepted),
  bound to action hash over (host_id, peer, service, ttl, rule_id,
  evidence_event_ids, actuator config_generation,
  capability_generation), signer identity + key_id recorded, verified
  and consumed by the actuator (consumed tombstone in the actuator
  store, written before apply). Any field change invalidates it.
- Dual-clock expiry: the record carries issued wall-clock UTC,
  boot_id and a monotonic deadline. It is valid only in the same
  boot, within 60 s by **both** wall clock and monotonic clock;
  clock rollback/jump, sleep/resume disagreement or boot change
  invalidates it. The actuator checks all three at consume time.
- Approver key custody/rotation: the approver private key MUST be
  non-exportable in the OS credential store / TPM / Secure Enclave
  where the exact build supports it (†, capability-flagged); the
  fallback is an admin-owned key file (0600, protected directory,
  passphrase or OS admin authentication required to mint). The key
  MUST NOT be readable by policy, AI, egress or collector, and MUST
  NOT be stored in JSON. The actuator pins approver public key(s) by
  key_id in protected config. Rotation: new key_id pinned via signed
  protected-config change, bounded dual-key overlap (old key verifies
  only approvals issued before rotation, max 24 h), then old key
  revoked; lost/compromised key = approvals fail closed until
  re-pinned by local admin. Every mint/rotate/revoke is audited.
- Approval UI renders the **actuator's canonical action**: the
  actuator produces the canonical byte encoding, its hash, and the
  human-readable rendering from the same parsed fields; the UI MUST
  display that rendering (plus raw evidence + deterministic rule
  reason) and the approver signs exactly that hash. Policy/AI text is
  shown separately, labelled untrusted, is never part of the signed
  payload, and cannot alter the rendering. Validated event IDs prove
  existence, not support; re-derivation (Contract 1) precedes minting.
- Tests: replayed/expired (either clock)/cross-host/field-tampered/
  rotated-out-key approval refused; UI rendering byte-identical to
  signed canonical action; collector hint without local evidence
  produces no candidate. (T8.1–T8.4.)
- Closes: B3 (approval half). VERIFY: key-store support per OS (†).

## 9. Storage, audit, forwarding

- SQLite ≥ 3.37 with STRICT tables (checked at startup via
  `sqlite_version()`; below floor or non-STRICT schema = refuse new
  blocks/approvals, still remove existing). WAL,
  `synchronous=FULL` for intent/audit writes (persist-before-mutate
  durability); on macOS also `PRAGMA fullfsync=ON` where supported†
  and verified read-back. Schema versioned with migrations; cursors
  committed atomically with the events they cover.
- Local filesystem only: every store (actuator, protected evidence,
  analytics/audit) MUST live on a local filesystem — never NFS/SMB,
  cloud-synced folders or other network/remote filesystems. Detected
  remote placement = refuse new blocks/approvals + alert.
- The actuator store (G9) is a separate database/file with
  actuator-only ACLs; the protected evidence store is append-only to
  evidence ingress. Neither is writable by policy.
- Hash-chained audit of config changes, detections, candidates,
  approvals, actions, expiries, rollbacks, AI advice used. Honest
  Tier 0 statement: same-host chain is tamper-evidence, NOT proof
  against a privileged attacker who replaces DB + checkpoint.
  Optional external checkpoint hook reserved (deferred).
- Surface cursor loss, truncation, corruption, disk pressure as health
  alerts; on storage failure refuse new blocks, still remove existing.
- Retention (D3 accepted, v0.3 values): hot (normalised) events
  90 days (30 minimum constrained), incident evidence/response audit
  1 year, JSON-configurable within invariant storage bounds. **Raw
  payload retention is off by default and only when explicitly
  enabled** in protected config (`raw_retention_enabled`), bounded by
  days and bytes; raw high-volume network/DNS metadata then retains
  30–90 days max. With raw retention off, no raw payload/command line
  is persisted (`raw_ref` null, Contract 3).
- Audit pruning only behind a checkpoint: records may be pruned only
  after a checkpoint covering them (hash, record count, sequence
  range, wall/monotonic time) is durably written and retained;
  uncheckpointed audit MUST NOT be pruned, and pruning never removes
  checkpoints or consumed-approval tombstones inside their retention.
- Forwarding (Tier 1): bounded spool, bounded summaries only (no raw
  logs by default), gap reporting, authenticated acknowledgements,
  enrolment/revocation, recommendation freshness (Contract 8).
  Transport detail deferred per Claude safe-to-defer list; envelope
  and recommendation fields reserved now.
- Tests: kill -9 during intent write; full disk; corrupted DB;
  SQLite <3.37 / non-STRICT / remote-filesystem placement refused;
  macOS fullfsync read-back†; prune-without-checkpoint refused;
  raw payload absent when raw retention off; spool bound under
  collector outage; audit chain verification and its documented
  limits. (T9.1–T9.5.)
- Closes: Copilot must-fix 5. VERIFY: durability on each OS/filesystem.

## 10. AI egress

- Closed field AND value allowlist enforced by the egress tier before
  any provider call: incident summary fields only; command lines
  dropped; users/hosts tokenised with **per-install keyed HMAC**
  (HMAC-SHA256, domain-separated per field type, key generated at
  install and held in the OS credential store / protected tier —
  never a bare hash of the username/hostname, never a shared/global
  key; tokens carry a key epoch, and key rotation invalidates prior
  tokens); peer IPs included only if owner
  enables; no raw logs, no secrets, no message/screen/keystroke data.
- Provider endpoint/host pinned in protected tier; editable JSON MUST
  NOT set provider URL/model; cross-host redirects refused. Pin
  rotation only via a **signed** protected-config change (approver/
  release key, Contract 8/11 custody), with bounded overlap and old
  pin expiry; an unsigned or expired pin change is refused and
  alerted. Secret by
  credential-store reference only; per-provider opt-in, budgets
  (calls/day, bytes), timeout, and no-AI fallback (full function with
  AI off).
- Log/enrichment text is untrusted input (prompt injection): delimited,
  never instructions; output schema-validated, cited event IDs checked
  for existence, prose labelled untrusted, escaped in reports/
  terminals, no remote image loads, never policy/approval input (G1).
- Tests: egress fixture proves dropped fields/values absent on the
  wire; tokens differ across installs and after key rotation and are
  not bare hashes; unsigned pin rotation refused; redirect refused;
  injected log line cannot alter output schema or trigger action;
  AI-off acceptance passes. (T10.1–T10.4.)
- Closes: residual AI-egress risks. VERIFY: provider terms per pin.

## 11. Release / conformance

- Per-tag dependency/licence manifest: exact version/tag, edition,
  artifact digest, interface, licence, redistribution decision for
  every optional component AND content (GeoIP, threat-intel feeds,
  Sigma/Suricata rulesets), bundled Python, any native helper, and
  AGPL §13 assessment for a modified Tier 1 collector. Manifest keys
  on tag, not product (Wazuh). TheHive excluded unless cleared.
  Subprocess/API boundary is a default, not a legal safe harbour.
- Dependency/crypto policy: Python 3.11+ standard library only, with
  exactly one permitted exception for Ed25519 signing/verification —
  either (a) a single pinned Ed25519 library (exact version, artifact
  digest and licence in the per-tag manifest), or (b) the system
  OpenSSH `ssh-keygen -Y sign/verify` invoked by absolute path with
  argv arrays, a fixed namespace and pinned allowed-signers. No
  hand-rolled cryptography; hashing/HMAC use stdlib. If neither
  option is available on the exact build, signed approvals/
  recommendations/installs fail closed (capability off). Any other
  third-party runtime dependency requires a contract amendment.
- Update trust (D10 resolved): **self-update is deferred out of v1.**
  V1 installs/upgrades are manual and verified against signed release
  tags (`cap.release.signed_tags`†): signature verified before
  install, digest pinned in the manifest, downgrade refused unless
  local admin explicitly overrides with audit, known-good recovery
  retained, failed install leaves last-known-good running and never
  resurrects expired blocks. A TUF-based updater may be adopted later
  only when specified properly (roles, thresholds, root rotation/
  revocation, freshness) in a contract amendment — "TUF-like" is not
  a v1 claim.
- Conformance: golden fixtures per OS, real-OS test matrix per
  Contract 2 cell, failure-injection suite (Contract 7 list plus
  duplicate recommendations, lossy source, compromised policy,
  framing attempt) with explicit pass criteria. Enforce badge per
  backend only after all pass on that exact build, with the cell's
  capability flags (Contract 2) turned on by that evidence — never
  before.
- Clause-to-test traceability matrix (normative): every clause below
  MUST map to an automated or real-OS test with the stated pass
  criterion before the corresponding capability flag may turn on.
  A clause with no passing test = capability off.

  | Clause | Test(s) | Pass criterion |
  |---|---|---|
  | G1 AI inert | T10.3, T8.4 | injected/AI text cannot trigger, approve or alter an action |
  | G2 dry-run zero writes | T7.1 | firewall state byte-identical after dry-run incl. setup |
  | G3 scope ceiling | T5.1, T6.1 | CIDR/outbound/subnet candidates refused by actuator |
  | G4 JSON tighten-only | T5.2 | widening config rejected/clamped with reason code |
  | G5 removal never gated | T6.5, T7.2 | removal/expiry succeeds with DB locked, IPC flooded, audit down |
  | G6 loss visible | T4.1 | induced loss degrades rule, alerts, revokes pending candidate |
  | G7/G8 macOS + flags | T2.1 | flag off renders unsupported/monitor; no macOS block claim |
  | G9/C1 actuator store + re-derivation | T1.1–T1.4 | policy cannot write stores; forged/absent evidence IDs refused |
  | C2 matrix/probes | T2.1, T4.2 | matrix generated from probe results on exact build |
  | C3 envelope/freshness | T3.1–T3.3 | dedupe, stale-at-apply, unknown-field quarantine, clock rollback |
  | C4 closed eligible list | T4.3 | SYN/UDP/ICMP/port-scan/drop-log evidence never authorises |
  | C5 protected/IPv6/lockout | T5.1–T5.5 | mapped/NAT64/6to4/`::`, /64-overlap, admin-lockout refusals |
  | C6 IPC hardening | T6.1–T6.5 | peer uid/gid/SID, first-instance pipe, remote-client, caps, replay |
  | C7 lifecycle/budgets | T7.1–T7.4 | kill/reboot/sleep/clock/flush injection; 32-reject-no-evict; rolling-24 h budget |
  | C8 approval/key/UI | T8.1–T8.4 | dual-clock, single-use, rotation/revocation, canonical rendering |
  | C9 storage/audit | T9.1–T9.5 | STRICT/≥3.37, local-FS, fullfsync†, checkpoint-before-prune, raw-off |
  | C10 AI egress | T10.1–T10.4 | wire fixture, HMAC tokens/rotation, signed pin rotation, AI-off |
  | C11 release/crypto | T11.1–T11.3 | manifest per tag; Ed25519 exception only; signed-tag manual install, no self-update |
  | D1–D9 conditions | T3.2, T5.2, T7.3, T7.4, T8.1, T9.4, T6.4 | freshness-at-apply; rolling 24 h; reject-at-32 alert; own-generation binding |
  | V1–V12 flags† | T2.1 + per-flag probe | flag on only with exact-build evidence; version change reverts to off |

- Closes: Copilot must-fix 6/8; Claude must-fixes 5, 7, 11.
  VERIFY: V2, V12 († flags in Contract 2).

## Deferred (Claude safe-to-defer, unchanged)

Tier 1 transport/enrolment detail; Tier 2 integrations; macOS Network
Extension enforcement; cloud provider implementations; external
checkpoint anchoring; self-update (D10: manual verified signed tags in
v1, TUF only when specified properly by amendment); baseline/sequence
detections beyond acceptance scenarios; subnet/country/provider blocks
(human-approved only); dashboards; Windows enforce badge lagging Linux.
