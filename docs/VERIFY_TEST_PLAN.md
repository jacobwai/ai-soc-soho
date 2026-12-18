# VERIFY Test Plan — V1–V12 (Contracts v0.4, G8)

Date: 18 Dec 2026. Status: **plan only — no flag is on, no test in
this plan has been run on a real OS build yet.** Every capability flag
defaults off (`src/ai_soc/collectors/registry.py:14`) and stays off
until the evidence below exists for the exact build.

## Rules applying to every V-item

- **Exact-build keying.** Evidence is recorded against: OS name +
  build/version + kernel (Linux) / edition (Windows) / macOS version,
  backend name + version, source producer name + version, agent git
  commit, config generation, capability generation, tester, date,
  machine/VM image digest. A claim from documentation, another build,
  or a synthetic fixture is not evidence (Contract 2).
- **Flag-flip rule (all V).** A flag may be turned on only in
  protected-tier config (never editable JSON, a rule, a Tier 1 hint or
  AI output — G8), only for the exact build key above, only after
  every pass criterion for that V-item passes, and only with the
  evidence bundle (commands, raw outputs, packet/traffic captures,
  screenshots where UI) archived with the release tag. Any OS /
  backend / producer version change auto-reverts the flag to off
  until re-probed. Turning a flag on never by itself enables
  auto-block: mode, auto-block and the backend enforce badge are
  separate protected decisions.
- **Fail rule (all V).** Any failed, skipped, flaky or
  "works-on-my-machine" step = flag stays off, capability renders
  `unsupported`/`monitor`/`partial` honestly, and the failure is
  recorded — never silently retried until green.
- **Safety (all V).** Enforce tests run in a disposable VM/snapshot
  first, with a second host as traffic peer, console/out-of-band
  access, a pre-written rollback (below), and test peer IPs that are
  documentation-range or lab addresses — never a production admin
  path. Dry-run must be proven zero-write (G2) on the same build
  before any enforce test.
- **Rollback (all V).** Snapshot revert, or: disable-and-drain,
  remove only agent-owned artefacts (ownership markers), restore
  prior audit/firewall/log policy from the install record, verify
  unrelated traffic reachable and the management path intact, then
  flag off. Rollback itself is a test step, not an assumption.

---

## V1 — `cap.windows.sysmon_builtin` (built-in Sysmon as P0 producer)

- **Claim:** Sysmon is available built-in (no separate proprietary
  download) on the exact Windows edition/build, can be enabled with
  consent, and its channel/events are stable enough to be a named P0
  producer.
- **Evidence needed:** edition/build matrix incl. Home vs Pro vs
  Server; enablement mechanism + consent/rollback record; licence
  terms for the built-in component; coexistence with a standalone
  Sysmon install; event IDs/fields for process (1), network (3),
  file (11), registry (12/13) from a benign fixture.
- **Steps:** clean VM per edition → record `winver`/build → attempt
  documented enablement → generate benign process + outbound
  connection → read channel via reader tier → disable/rollback →
  repeat with standalone Sysmon present.
- **Pass:** producer appears end-to-end ≤60 s on that edition, fields
  match registry entry, rollback clean, licence recorded in per-tag
  manifest (V2). **Fail:** any edition silently lacks it, enablement
  needs an unrecorded download, or fields differ → `unsupported` on
  that edition.
- **Flag flip / rollback:** per-edition only; rollback = disable
  component, remove agent config, flag off.

## V2 — `cap.release.licence_manifest` (shipping optional components)

- **Claim:** every optional component/content in a release tag is
  identified by exact version/tag, edition, artifact digest,
  interface, licence and redistribution decision (Contract 11),
  including GeoIP/feeds/rulesets, bundled Python, native helpers,
  and the AGPL §13 assessment for a modified Tier 1 collector.
- **Evidence needed:** populated manifest for the tag (validator:
  `src/ai_soc/hardening/manifest.py:13`); licence texts/notices;
  source-availability record; compatibility note (e.g. GPL-2.0-only
  component vs AGPL-3.0 project — separate-program interface, not
  linking); TheHive excluded unless separately cleared in writing.
- **Steps:** build release candidate → enumerate every shipped or
  downloaded artefact → digest each → validate manifest → legal
  review sign-off before any commercial distribution.
- **Pass:** zero unlisted artefacts, digests match shipped bytes,
  redistribution decision per entry. **Fail:** any "latest",
  unpinned or licence-unknown entry → do not ship that component.
- **Flag flip / rollback:** per release tag; rollback = withdraw tag,
  ship without the component.

## V3 — `cap.macos.endpoint_security` (macOS execution coverage)

- **Claim:** a signed, entitled Endpoint Security client (not
  `eslogger`) provides execution coverage on the exact macOS build.
- **Evidence needed:** Apple entitlement grant, signing/notarisation
  record, user-consent (TCC/Full Disk Access) flow, native helper
  source + licence in manifest, event schema stability across the
  tested macOS point releases, loss/drop counters.
- **Steps:** clean Mac/VM → install signed helper → grant consent →
  benign exec fixture appears ≤60 s with process identity
  (pid, start time, boot) → revoke consent → coverage degrades
  visibly to `partial/unsupported`, never silent zero → uninstall.
- **Pass:** all of the above on that build. **Fail:** entitlement
  refused, eslogger-only path, or silent gaps → execution stays
  `unsupported`, macOS remains partial-monitor (G7).
- **Flag flip / rollback:** per macOS build + helper version;
  rollback = remove system extension/helper, flag off. This flag
  never enables macOS blocking.

## V4 — `cap.windows.wfp_expiry` (Windows independent hard expiry)

- **Claim:** a Windows block expires by its deadline even if the
  agent is killed, the host sleeps, or the clock jumps — via WFP
  dynamic-session objects or rule expiry + boot cleanup, proven, not
  assumed (D4).
- **Evidence needed:** mechanism design note; timed test matrix on
  the exact build: apply test block (lab peer, one service) →
  intended traffic blocked, unrelated reachable, existing session
  preserved → kill agent → sleep/resume → clock rollback/forward →
  reboot → in every case block gone by deadline (≤300 s) and
  management path intact.
- **Steps:** as above, each fault injected separately, effective
  policy read back after each step (with V11).
- **Pass:** expiry independent of agent liveness in every case.
  **Fail:** any case leaves a permanent or over-long block → Windows
  stays monitor-only, no exceptions.
- **Flag flip / rollback:** only together with V11; rollback =
  remove agent-owned rules/filters, flag off, monitor-only.

## V5 — `cap.linux.journal_unforgeable` (journald trusted fields)

- **Claim:** named journald fields (e.g. `_COMM`, `_PID`, `_UID`,
  transport peer where present) are sender-unforgeable on the exact
  distro/systemd version, and a block-eligible event can be derived
  from trusted fields only — never MESSAGE text.
- **Evidence needed:** field-by-field provenance (who can set each
  field; test an unprivileged local user forging sshd-like messages
  via `logger`/journal socket); cursor/rotation/suppression loss
  behaviour; reboot-gap signal.
- **Steps:** clean VM → benign failed SSH logon → inspect trusted vs
  message fields → forgery attempts from unprivileged account and
  from a renamed binary → flood/rotation → loss signal fires.
- **Pass:** forged records cannot produce an eligible
  `ssh_auth_failed` with attacker-chosen peer; genuine record can;
  loss is visible. **Fail:** peer only in MESSAGE (current state) →
  trust stays `forgeable`, monitor-only for blocking.
- **Flag flip / rollback:** per distro + systemd version; rollback =
  trust class back to `forgeable` in registry, flag off.

## V6 — `cap.linux.auditd_coverage` (auditd P0 coverage per distro)

- **Claim:** the explicit audit rules (not "auditd" generically)
  deliver the registry's P0 signals on the exact distro, with
  measurable loss (lost-record counters) and consent/rollback for
  rule installation.
- **Evidence needed:** rule file + digest, install/rollback record,
  `auditctl -s` lost counter before/after flood, USER_LOGIN/USER_AUTH
  field provenance (is `addr=` unforgeable on this distro?),
  EXECVE/authorized-keys/sudoers/systemd-unit write coverage,
  performance/volume budget.
- **Steps:** clean VM → install rules with consent → benign failed
  logon, sudo, exec, key-file write fixtures ≤60 s → flood →
  lost counter moves and rule degrades visibly → remove rules,
  verify prior audit state restored.
- **Pass:** every claimed signal + loss signal proven. **Fail:** any
  claimed signal absent or loss silent → that signal `partial/
  unsupported`, trust stays `inferred`.
- **Flag flip / rollback:** per distro + audit version + rule digest;
  rollback = remove agent rules only, flag off.

## V7 — `cap.ipc.peer_auth` (actuator IPC peer authentication)

- **Claim:** per-OS peer authentication works in the shipped build:
  Unix socket in root-owned 0710 dir, socket 0660, SO_PEERCRED/
  getpeereid uid/gid allowlist (PID never authorises); Windows
  first-instance named pipe, DACL for policy/approver SIDs only,
  `PIPE_REJECT_REMOTE_CLIENTS`. If Python stdlib cannot do it, a
  native helper is an explicit decision, not a silent dependency.
- **Evidence needed:** mechanism per OS with code path; wrong-uid/
  gid/SID refusal; PID-spoof attempt; squatted pipe name → startup
  fails; remote pipe client refused; rate caps (4 conns, 120
  frames/min, 20 APPLY/min, 5 s idle) with REMOVE/DRAIN exempt
  under flood; replay returns original receipt.
- **Steps:** two-identity test harness per OS → each attack above →
  removal succeeds with DB locked and IPC flooded (G5).
- **Pass:** all refusals + removal-under-flood on that OS.
  **Fail:** any unauthenticated peer reaches APPLY → no actuator on
  that OS, flag off.
- **Flag flip / rollback:** per OS build + helper version; rollback =
  actuator disabled (monitor-only), socket/pipe removed.

## V8 — `cap.linux.nftables_enforce` (Linux nftables enforce badge)

- **Claim:** nftables timed set elements give crash-safe,
  service-scoped, expiring blocks on the exact distro/kernel/
  nftables version, including Docker-published-port hook choice.
- **Evidence needed:** ruleset design + ownership markers; dry-run
  zero-write proof (ruleset byte-identical); apply/verify/read-back;
  kill agent between firewall write and record → reconcile
  adopt-and-expire or remove; reboot/sleep/clock faults; another
  manager flushing tables → effective-state check detects; timed-set
  extend semantics (delete-and-add unless version-gated); intended
  blocked / unrelated reachable / existing session preserved;
  protected/allowlist/admin-lockout refusals at apply.
- **Steps:** VM + peer host, fault matrix as V4 plus flush/Docker
  cases, break-glass removal with agent/DB down.
- **Pass:** every case ends with block gone by deadline and no
  collateral block. **Fail:** any permanent/over-broad block → no
  enforce badge.
- **Flag flip / rollback:** per distro/kernel/nftables; rollback =
  delete agent table/set only, flag off.

## V9 — `cap.linux.firewalld_ufw_enforce` (firewalld / UFW, separately)

- **Claim:** each backend separately (never "Linux firewall"
  generically) meets the V8 bar despite reload/expiry semantics:
  firewalld reload must not silently drop or resurrect agent rules;
  UFW expiry mechanism proven; interaction with Docker hooks stated.
- **Evidence/steps/pass/fail:** V8 matrix repeated per backend, plus
  `firewall-cmd --reload` / UFW enable-disable during an active
  block, and coexistence with the distro default ruleset.
- **Flag flip / rollback:** per backend + version; one backend
  passing never qualifies the other. Rollback as V8.

## V10 — `cap.macos.monitor_coverage` (macOS claims beyond partial)

- **Claim:** named macOS monitor signals beyond partial-monitor are
  complete on the exact build: Unified Log predicates, redaction
  behaviour (peer/user present or honestly absent), per-user
  LaunchAgent/Daemon + login/background items, listener inventory,
  process-attributed outbound (or named gap).
- **Evidence needed:** per-signal benign fixture ≤60 s or honest
  `partial`; redaction matrix (SIP/TCC states); log-store gap/loss
  signal; schema stability across point releases.
- **Steps:** clean Mac/VM per signal → fixture → revoke access →
  degradation visible.
- **Pass:** claim exactly what was seen, no more. **Fail:** redacted
  or missing fields claimed as complete → back to `partial`.
- **Flag flip / rollback:** per macOS build; never enables blocking
  (G7). Rollback = registry states back to partial, flag off.

## V11 — `cap.windows.effective_policy` (allowlist/effective policy)

- **Claim:** Windows effective-policy semantics are understood and
  read back on the exact build: explicit block beats allow,
  authenticated-bypass beats block, merge policies
  (local/group) accounted for; allowlisting is subtractive
  pre-apply, never a rescue rule.
- **Evidence needed:** test matrix with conflicting allow/block/
  bypass rules, GPO merge on/off, profile changes
  (domain/private/public), read-back of effective policy after
  apply, protected/admin-lockout candidate subtracted before apply.
- **Steps:** VM + peer, each conflict case, verify intended/
  unrelated/management traffic.
- **Pass:** no allowlisted/protected/admin peer ever blocked; no
  block silently nullified without detection. **Fail:** any
  surprise → Windows monitor-only (with V4).
- **Flag flip / rollback:** only with V4 for enforce; rollback =
  remove agent rule group, flag off.

## V12 — `cap.release.signed_tags` (manual verified signed-tag installs)

- **Claim:** v1 install/upgrade is manual against signed release
  tags: signature verified before install, digest pinned in
  manifest (V2), downgrade refused without audited local-admin
  override, known-good recovery retained, failed install leaves
  last-known-good running and never resurrects expired blocks.
  Self-update remains deferred (D10).
- **Evidence needed:** signing key custody/rotation record
  (Contract 8/11), Ed25519 mechanism per build (pinned library or
  `ssh-keygen -Y`, absolute path, fixed namespace, pinned
  allowed-signers), tampered-tag and downgrade refusal tests,
  interrupted-install recovery test.
- **Steps:** clean VM → install signed tag → tamper artefact →
  refusal → downgrade attempt → refusal/audited override → kill
  mid-install → last-known-good runs, no expired block resurrected.
- **Pass:** all refusals + recovery. **Fail:** unsigned/tampered
  install possible → no release claim.
- **Flag flip / rollback:** per release process + key; rollback =
  reinstall last-known-good signed tag, revoke compromised key.

---

## Order of work (recommended)

1. V2 + V12 (release integrity; no machine risk).
2. V5 + V6 (Linux evidence provenance) → V7 (IPC) → V8 (nftables),
   then V9 per backend.
3. V10 (macOS monitor honesty); V3 only if entitlement pursued.
4. V1, then V4 + V11 together (Windows enforce last, D4).

Until a V-item passes on an exact build, the corresponding
capability is `unsupported`/`monitor`/`partial` in every UI, report
and document — including this one.
