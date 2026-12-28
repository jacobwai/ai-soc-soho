# Claude Design — Linux Monitor MVP (running program + Python front end)

Status: **implemented locally, monitor-only, enforce NO-GO, 205 tests.**
No network listener is opened. The actuator is a stub that raises.

## Provenance

- Jacob asked Claude to design the missing modules/code needed for a
  running program connecting the existing building blocks, plus a
  Python front-end interface.
- Claude (Sonnet) analysed the **public** repository
  `github.com/jacobwai/ai-soc-soho` (commit `030f0d9`, 192 tests) and
  compared it with Security Onion / Wazuh-class competitors. GitHub
  was **not** connected to Claude (OAuth authorisation by the repo
  owner is still outstanding) and Claude Code is Pro-plan-gated, so no
  Claude Code session ran against a connected checkout.
- Claude's verdict: well-tested building blocks, no running program;
  shortest route = fix detection faults D1–D3, then a Linux monitor
  MVP (daemon, live readers, ingestion, incidents, alert delivery,
  CLI, packaging/evidence), enforcement only later per backend.
- Muse implemented that design against the actual tree, verified each
  fault by local reproduction before fixing it, and extended the
  fault list with D4–D6 found while wiring real Linux log shapes.
  Nothing here is claimed on Claude's say-so alone.

## Faults fixed

| ID | Fault | Fix |
|----|-------|-----|
| D1 | 50 forgeable SSH failures produced zero output: correct for blocking, silent for the operator | Alert lane separate from block lane (`detect/engine.py`). `block_candidate` rules downgrade to `alert` with `downgraded_evidence_not_block_eligible` unless **all** evidence is block-eligible. 50 failures → 1 incident, count 50, no block. |
| D2 | `rules.example.json` never loaded; schema did not match code | Strict versioned ruleset loader (`detect/ruleset.py`): closed schema, duplicate/unknown rejection, shipped examples rewritten to schema v1 (`config/rules.linux-mvp.json`, `config/rules.example.json`), `detection.rules_path` honoured, `--rules` overrides. Bad/missing rules fail loudly at startup. |
| D3 | 120 s freshness truncated 600 s rule windows | Counting windows are event time (`observed_at_utc`) in both the legacy evaluator (`rules.evaluate`) and the new engine. Freshness (`Envelope.is_fresh`) remains an apply-time gate only. Historical replay works. |
| D4 | Modern OpenSSH logs as `sshd-session`, not `sshd` | Journal parser accepts `sshd`, `sshd-session`, and `sshd-session: user [priv]` identifiers; other comms still rejected. |
| D5 | Attacker username that looks like an IP / contains a fake `from … port …` tail could become the peer | Username = first token after `for`; peer = **last** `from <ip> port <n>` tail, validated with `ipaddress`; non-IP peer quarantines the record. |
| D6 | auditd result spellings / nested `msg='… res=failed'` missed | Nested msg fields parsed; `res=failed|success|1|0` and `success=yes|no` normalised; hostname text is never treated as a peer IP. |

## Architecture (stdlib only)

```
journalctl --output=json ─┐
auth.log / audit.log tail ─┼─> ingest ─> pipeline ─> SQLite (schema v2)
replay file ───────────────┘              │            events/incidents/
                                          │            deliveries/quarantine
                                          ├─> detect (ruleset+engine)
                                          ├─> incidents (dedupe/cooldown)
                                          ├─> notify (console/file; webhook
                                          │    explicitly skipped+recorded)
                                          └─> audit hash chain
CLI front end: run/status/incidents/events/watch/rules/config/
               doctor/verify/digest/replay   (python3 -m ai_soc)
Actuator: DisabledActuator stub — apply_block raises EnforcementDisabled.
```

New modules:

- `src/ai_soc/__main__.py`, `cli.py` — Python front end (argparse,
  `--json` machine output, `watch` text dashboard, no listener).
- `src/ai_soc/service.py` — settings from soc config, one-shot and
  continuous runs, cursor advance only after successful processing,
  degraded-source reporting, `doctor` checks.
- `src/ai_soc/pipeline.py` — ingest → store → detect over stored
  history (bursts split across batches still fire once) → incident
  upsert → notify on creation → audit record per detection.
- `src/ai_soc/detect/ruleset.py`, `engine.py` — strict loader;
  event-time sliding windows, grouping, cooldown suppression, burst
  evidence extension, alert/block lane downgrade.
- `src/ai_soc/ingest/journal_reader.py` — argv-built
  `journalctl --output=json`, identifier filters incl. `sshd-session`,
  `--after-cursor` resume, bounded batches.
- `src/ai_soc/ingest/file_tail.py` — (inode, offset) cursor tail with
  rotation detection; journal-JSON / auditd / auth.log syslog parsing;
  whole-file replay.
- `src/ai_soc/incidents.py` — fingerprint dedupe within cooldown,
  evidence-link merging, ack/close lifecycle.
- `src/ai_soc/notify.py` — console/file delivery through the escaped
  alert renderer; webhook/email are explicit recorded skips
  (protected-tier, unimplemented), never silent drops.
- `src/ai_soc/query.py` — status/incidents/events/digest read models.
- `src/ai_soc/storage.py` — idempotent schema-v2 migration
  (incidents, incident_events, deliveries, quarantine,
  schema_migrations, event query columns + backfill), cursor and
  delivery persistence. Existing v1 databases migrate in place.
- `config/rules.linux-mvp.json` — shipped Linux ruleset (SSH burst,
  audit login burst, sudo elevation, audit control change,
  persistence change).

## Safety invariants preserved

- Deterministic rules decide; AI remains off and recommend-only.
- Forgeable/inferred evidence alerts, never blocks.
- Enforce/auto-block config is refused by the MVP service; the
  actuator stub raises; no firewall state is touched.
- No listener, no outbound webhook/email, no shell strings
  (journalctl is an argv list), alert text escaped, quarantine keeps
  only a hash + byte count of unparseable lines.
- Cursors advance only after processing: crash = replay + dedupe,
  not skipped evidence. Missing journalctl/files degrade visibly.

## Run it

```bash
PYTHONPATH=src python3 -m ai_soc doctor
PYTHONPATH=src python3 -m ai_soc run --once            # journald
PYTHONPATH=src python3 -m ai_soc run --once --no-journal --file /var/log/auth.log
PYTHONPATH=src python3 -m ai_soc replay /path/to/auth.log
PYTHONPATH=src python3 -m ai_soc status
PYTHONPATH=src python3 -m ai_soc incidents
PYTHONPATH=src python3 -m ai_soc watch --ingest --iterations 5
PYTHONPATH=src python3 -m ai_soc verify
```

## Known limits / next steps

- No installer/systemd unit, privilege separation, or protected-tier
  provisioning yet; run from a source checkout as the operator.
- File-tail record ids are line-number based (journald cursors are the
  precise path); year-less syslog timestamps use the ingestion year.
- Windows/macOS live readers, Tier-1 collector, web UI, threat intel,
  case management and all enforcement remain missing per
  `docs/MISSING_MODULES.md`; VERIFY V1–V12 flags remain off.
- Real-OS evidence runs (clean VM, attack-to-alert) are still required
  before any monitor coverage claim beyond this host's tests.
