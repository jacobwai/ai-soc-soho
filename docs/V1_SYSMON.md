# V1 — Windows Sysmon (`cap.windows.sysmon_builtin`, flag OFF)

Status: evidence validator + XML subset parser only. No install,
enablement, execution or blocking. Windows stays monitor-only;
Sysmon source state remains `unsupported` until exact
edition/build/UBR evidence passes human review.

Provenance: Qwen4-Max (Qwen Chat, cloud) QA must-fixes applied
27 Dec 2026 — edition/build/UBR matrix, source-attribution tuple,
config-hash provenance/drift, per-ID coverage states, parser
version/quarantine reasons, and loss-state classification below.

## Claim to prove (per edition/build/UBR, never generalised)
Sysmon is available built-in (no separate proprietary download) on
the exact Windows edition/build/UBR (Update Build Revision), can be
enabled with consent, and its channel/events are stable enough to be
a named P0 producer. The edition matrix (Home, Pro, Pro for
Workstations, Enterprise, Education, Server Standard/Datacenter/
Essentials) defaults every row to `UNVERIFIED` — Home and Server
included. Evidence may mark only the submitted edition row
`VERIFIED`; it never generalises to another edition, build or UBR.

## Evidence checklist (`validate_sysmon_evidence`)
Edition, build, UBR, architecture; documented enablement mechanism;
consent and rollback records; licence terms for the built-in
component (per-tag manifest, V2); coexistence with a standalone
Sysmon install; channel present with maximum size; benign fixture
end-to-end ≤60 s. A required standalone download fails the built-in
claim. Complete = ready for human review on that exact
edition/build/UBR only; it never flips the flag.

- **Source attribution tuple:** provider, channel, service name,
  binary path, signer and install source must all be present and
  exact; channel must be `Microsoft-Windows-Sysmon/Operational` and
  install source `builtin`. `standalone_conflict` must be `none` or
  `resolved` — a present/unresolved standalone install blocks review.
- **Config hash provenance:** algorithm must be `sha256`, with the
  recorded provenance and the expected hash. A hash differing from
  expected is `config_drift`; drift with no change record is
  `config_tamper_suspected`, never silently accepted.
- **Per-ID coverage states:** events 1/3/11/12/13 each carry
  `ALL` / `FILTERED` / `NONE` / `UNKNOWN`. `NONE`/`UNKNOWN` are
  unproven; `FILTERED` needs a filter record. Default-config claims
  are recorded per ID as claims, not proof — a default `ALL` claim
  without proven `ALL` coverage is a problem.
- **Loss states tested:** `BOOKMARK_GAP`, `CHANNEL_CLEARED`,
  `ACCESS_DENIED`, `ACTIVE_QUIET` and `CLOCK_REGRESSION` must each
  be exercised. `analyze_loss_observations` classifies them; quiet
  with an active heartbeat is not blindness, every other state
  degrades visibly. Service-stopped signal also required.

## Parser (`parse_sysmon_xml`, parser version 1.1)
Allowlisted fields only for events 1 (process), 3 (network),
11 (file), 12/13 (registry). CommandLine/ParentCommandLine are
never captured, so command-line coverage state is `NOT_EVALUABLE`.
`parse_sysmon_xml_result` returns quarantine as a state with a
reason (`malformed_xml`, `wrong_channel`, `unknown_event_id`,
`doctype_or_entity`, duplicate fields, …); analysis counts reasons.
Peer fields stay `inferred`, `block_eligible=0`.

## Verify script
`scripts/win_sysmon_verify.ps1` — disposable VM only
(`AI_SOC_VM_CONFIRMED=disposable-vm`), read-only edition/build,
service and channel fingerprint plus the manual matrix. It
installs/enables nothing.

## Rollback
Disable the component, remove agent config, flag off — recorded
as a test step per edition, not assumed.
