# Full-Source QA — Modules 1–5 vs CONTRACTS.md v0.4 (18 Dec 2026)

Scope: every file under `src/ai_soc/` (core, collectors, soho,
hardening), `config/` examples+schema, and the test suite, read
against `docs/CONTRACTS.md`. This is the P0-5 full-source pass
FINAL_QA.md called for. It is a code audit, not a real-OS test:
all VERIFY V1–V12 flags remain off (see `docs/VERIFY_TEST_PLAN.md`).

Verdict: **dry-run/monitor-only foundation stands; no enforce claim.**
Updated after Claude full-source QA reconciliation
(`docs/CLAUDE_FULL_SOURCE_QA.md`): PASS WITH MUST-FIX dry-run,
enforce NO-GO; suite now **78 tests**.
No firewall/subprocess/socket/network call exists anywhere in `src/`
(grep-verified: no `subprocess`, `os.system`, `socket`, HTTP client,
`pickle`, `eval`/`exec`; only `urllib.parse` for pin validation).
AI output cannot reach policy/actuator code paths. Nine P0 code
bugs were found by probe and fixed with regression tests
(`tests/test_full_source_qa.py`, 10 tests; suite then 65 tests,
now 78 after the Claude QA pass).
Remaining P0 items are architectural (not yet implemented tiers),
listed below — they block enforce, not dry-run.

## P0 — fixed in this pass (probe-confirmed before fix)

1. **Windows channel spoofing → unforgeable RDP evidence.**
   `collectors/windows_events.py` matched channels by substring /
   not at all: an `Application`-channel 4625 LogonType-10 XML parsed
   as `rdp_logon_failed` with `peer_trust_class="unforgeable"` —
   block-eligible framing evidence (Contract 4). Duplicate `<Data>`
   names also silently last-won. Fix: exact channel names
   (`Security`, Sysmon/Defender/PowerShell Operational), duplicate
   field → quarantine (`windows_events.py:144-173`).
2. **Editable JSON could widen invariants.** `config.validate`
   accepted `mode:"enforce"`, `auto_block.enabled:true`,
   `external_inbound_only:false`, allowlist `0.0.0.0/0`, AI provider
   URL, collector/webhook URLs, `redact_before_send:false`,
   `raw_retention_enabled:true`, privacy constants off, and
   `block_minutes:true` (bool-as-int) — all Contract 5/10
   violations (G4: JSON may only tighten). Fix: `protected=False`
   default rejects each; protected-tier config opts in explicitly
   (`config.py:101-160`). Examples still validate as dry-run.
3. **Capability-flag override bypass + missing flags.**
   `capability_enabled(flag, {flag: True})` returned True — a
   caller dict could enable a VERIFY capability (G8). Registry also
   lacked V2/V7/V12 flags (9 of 12). Fix: overrides may only force
   off; all 12 flags present, all off (`registry.py:14-37`).
4. **Envelope schema not closed in values/types.** `process` accepted
   arbitrary keys incl. `command_line` (Contract 3: never an envelope
   field); `peer_ip` accepted an int (`2130706433`); severity/tags/
   ports/protocol/direction/action unchecked; ingested-before-observed
   accepted. Fix: closed process keys, typed fields, enum/port checks
   (`envelope.py:100-160` approx).
5. **IPC gate accepted banned/ambiguous candidates.**
   `hardening/ipc.py` allowed `protocol:"udp"` (banned evidence,
   C4), `ttl_seconds:true`, unknown top/candidate fields, unchecked
   port/evidence/generations, unbounded receipt cache, and
   request_id reuse with a different payload silently returning the
   original receipt. Fix: closed schema, TCP-only, bool rejection,
   bounded receipts (4096) with digest-mismatch refusal.
6. **Lifecycle actuator invariants missing.** `Lifecycle.apply`
   accepted protected peers (`127.0.0.1`, CGNAT, mapped, NAT64),
   bool TTL, never expired blocks before the cap check, and the
   600 s cooldown was dead code (budget refusal never set it).
   Fix: protected//64-overlap refusal in the actuator itself,
   expire-before-cap, cooldown set on budget exhaustion
   (`hardening/lifecycle.py:26-55` approx).
7. **Policy IPv6 /64 admin-lockout gap.** Contract 5 requires
   refusal when the candidate /64 overlaps an admin-lockout source;
   only exact-IP was checked. Fixed (`policy.py:48-60` approx).
8. **Rules combined services + duplicate event IDs.** Threshold
   grouping was by peer only (SSH + other-port failures combined
   into one service candidate, G3) and the same `event_id` under
   two record IDs counted twice. Fix: group by (peer, local_port),
   dedupe by event_id too (`rules.py:56-85` approx).
9. **AI egress value allowlist incomplete.** `validate_summary`
   checked field names but count-map keys, `peer_ips`,
   `cited_event_ids`, windows and `event_count` were free values —
   log text could egress as a count key (Contract 10 closed field
   AND value allowlist). Fix: enum/registry key rules, IP/timestamp/
   ID format checks, count consistency (`soho/ai_egress.py`
   `validate_summary`). Also: macOS parsers crashed on non-string
   `eventMessage`/malformed eslogger shapes; now quarantine/tag
   (`collectors/macos.py:21-65`).

## P0 — architectural, still open (block enforce, not dry-run)

10. **No privileged tiers exist yet.** Reader/evidence-ingress/
    actuator/approver/egress separation (Contract 1), protected
    evidence store + re-derivation, actuator-store ACLs (G9) are
    design + stubs: `ActuatorStore` has schema only; IPC has
    framing only, no peer auth (V7). Approvals are now signed/
    pinned-verifier gated with a consumed-id gate and the dry-run
    actuator rechecks policy/generations/evidence (Claude QA pass),
    but approver key custody, consumed-id persistence and the real
    tiers do not exist. Nothing may enforce until these exist
    and V7 passes.
11. **No live reader plumbing / P0 probe / loss contract.**
    Collectors are pure parsers; no journal/audit/Event Log reader,
    bookmarks, cursor-loss, silent-source probe, or rule degradation
    wiring (Contract 4). `health.py:12` `SourceEntry` also lacks the
    required volume-budget field and permits `state="enforce"`.
12. **Storage durability unverified.** `storage.py:24-33` does not
    check local-filesystem placement, WAL/synchronous read-back,
    macOS `fullfsync`, pre-existing non-STRICT schema, or schema
    version; audit append is a read-then-insert race (concurrent
    writers can fork the chain); checkpoint `record_count` is
    per-prune, not cumulative. Contract 9 tests T9.1–T9.5 pending.
13. **Collector enrolment is self-asserted.** `soho/collector.py:39`
    `enrol()` flips a bool with no authentication; flush sends raw
    `host_id` (`collector.py:53`) beside tokenised summaries; URL
    check is a prefix test (`collector.py:36`, userinfo/fragment
    pass). Tier 1 transport is deferred by contract, but enrolment
    must not ship in this form.
14. **Recommendation replay window.** `soho/recommendation.py:74`
    evicts seen IDs after 4096, so a hint replayed after 4096 newer
    hints within its 300 s TTL is accepted again. Seen-set must be
    TTL-bound, not count-evicted, before hints are wired to anything.

## P1 — should-fix before wider release

15. `config/soc.schema.json:1` diverges from code: schema allows
    `mode:"observe"` (code rejects), nested objects lack
    `additionalProperties:false`, `ttl_seconds` absent,
    `max_new_blocks_per_hour` unbounded, `raw_retention_enabled`
    present in editable schema. One source of truth needed.
16. `config/rules.example.json:1` auth rule matches
    `event_type:"login_failed"`, which is not on the Contract 4
    closed eligible list — as shipped it can never legitimately
    authorise; rename to eligible types or mark alert-only.
17. `soho/outbox.py:20` `MAX_AGE_DAYS` unused (no age sweeper);
    single payload larger than spool bound drops oldest incl.
    possibly itself and still returns an ID; `attempts` never
    incremented. `soho/ai_egress.py` budgets are in-memory and never
    reset per day; transport exceptions propagate instead of
    fallback; pin URL query/fragment accepted.
18. `hardening/manifest.py:8-13`: digest is any 64 chars (not hex),
    edition may be empty, release tag not bound to entries, licence
    compatibility (GPL-2.0-only vs AGPL) not assessed, `cleared`
    self-asserted for TheHive. Validator is a floor, not V2 evidence.
19. `soho/alerts.py` text alerts keep attacker URLs and bidi/CSI
    controls (HTML path strips URLs); `daily_digest` KeyErrors on
    malformed summary. `collectors/journal.py` sudo success assumed;
    empty `_COMM` accepted as sshd (forgeable, so monitor-only —
    acceptable, noted). `collectors/audit.py` duplicate KV last-wins.
20. Test gaps: no storage concurrency/durability tests, no
    config-schema-vs-code conformance test, acceptance fixtures are
    presence-only, fuzzing covers parsers/IPC but not envelope/
    egress/outbox. Clause-to-test matrix (Contract 11) not yet
    mapped to test IDs in-repo.

## Confirmed sound (checked, no change)

- Defaults everywhere: dry_run, auto-block off, AI off,
  `send_raw_logs=false`, peer IPs excluded from egress unless
  opt-in, default transports refuse, hint `authorises_block=False`.
- Windows monitor-only gate: enforce always False, no override
  parameter (signature-tested); subtractive protected/allowlist.
- Closed eligible list + banned types; forgeable/inferred evidence
  never eligible; freshness 120 s + same-boot; dedupe.
- Outbox bounds cannot be widened by constructor args; deletion only
  on authenticated ack; redirect refusal in egress + collector.
- Alerts HTML-escaped, ANSI/control stripped, AI labelled untrusted.
- AGPL-3.0-only SPDX header on every source/test file checked.

## Bottom line

P0 code bugs 1–9 fixed; Claude QA P0s then fixed, 78/78 tests
pass. P0 architectural items
10–14 plus VERIFY V1–V12 (`docs/VERIFY_TEST_PLAN.md`) are the gate
to any enforce claim. Until then: dry-run/monitor-only, exactly as
README/operator guide state.
