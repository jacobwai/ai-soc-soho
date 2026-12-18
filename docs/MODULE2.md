# Module 2 — Linux/macOS Collectors (pure parsers)

Status: integrated locally, **not pushed**. Python 3.11+ stdlib only.
Parsers only: no filesystem/network/process I/O, no firewall, no
enforcement. Callers (privileged reader tier, later module) supply
records/snapshots. macOS is partial-monitor only (G7); all VERIFY
capability flags default off (G8); no registry source claims `enforce`.

## Provenance

- Gemini (cloud browser only, selector **Auto**, one prompt,
  18 Dec 2026) generated Module 2 collectors (journal/audit/macOS/
  persistence/listeners/registry + tests) from the embedded spec;
  attachments were not included.
- Gemini's draft used brief shorthand envelope fields
  (`host`/`boot`/`event.schema1`/`trust` etc.) and had a duplicate-
  kwargs bug in the registry `linux_audit` row. Integration reconciled
  everything to the actual Module 1 envelope API
  (`src/ai_soc/envelope.py`, Contract 3 exact fields,
  `peer_trust_class` ∈ `unforgeable|forgeable|inferred`,
  `network.peer_ip`) and fixed the registry row to a single
  `SourceEntry` call. As with Module 1, the exact Gemini text was not
  in the integrating agent's context, so this is a reconstruction from
  the spec reconciled against CONTRACTS.md — not verbatim Gemini output.
- Licence headers: `AGPL-3.0-only`.

## Trust decisions (Contract 4)

- journald sshd peer IP lives in MESSAGE text → `forgeable`,
  monitor-only, never block-eligible (tested).
- auditd `addr=` → `inferred` until V6/`cap.linux.auditd_coverage`
  proves it per distro; audit coverage claim flag-gated.
- macOS Unified Log redaction: peer/user absent stays absent
  (`partial`); eslogger exec tagged `coverage_unsupported` (B4),
  registry state `unsupported` until `cap.macos.endpoint_security`.
- Persistence/listener diffs alert-only; socket snapshots do not see
  closed-port probes, port-scan remains unsupported (B1).

## Files

`src/ai_soc/collectors/{__init__,common,journal,audit,macos,
persistence,listeners,registry}.py`, `tests/test_module2.py`
(synthetic fixtures only). Run:
`PYTHONPATH=src python3 -m unittest discover -s tests -v` — 24 tests OK
(16 Module 1 + 8 Module 2) at integration.

## Ambiguities / deferred

- Reader-tier plumbing (journal cursor following, audit log tailing,
  snapshot scheduling, loss-signal wiring into `SourceHealth`) is a
  later module; parsers expose records/diffs only.
- auditd EXECVE arguments/command lines are not captured (raw_ref
  stays null; Contract 3/9 raw-retention default off).
- macOS timestamp normalisation handles `Z`/`+00:00` forms only;
  other offsets must be converted by the reader before ingest.
- Capability-flag overrides are in-memory only; protected-tier flag
  storage/generation (Contract 2) is not yet represented.
