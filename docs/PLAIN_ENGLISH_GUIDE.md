# Plain-English Guide — What Every Accessible Function Does

This guide explains, in ordinary language, every accessible (public)
function, class, method, constant, module and script in
`ai-soc-soho`: what it expects as input, what logic it runs, and what
it outputs. It covers all **353 rows** of the inventory in
`docs/TRACEABILITY.md` (42 modules, 106 functions, 51 classes,
52 methods, 92 constants, 6 scripts, 4 shell functions). If a public
symbol is ever added without an entry here, that is a documentation
defect. For step-by-step commands see `docs/USER_GUIDE.md`; for the
function → code → design-requirement map see `docs/TRACEABILITY.md`.

## The honest headline

This is a **dry-run / monitor / recommend-only evaluation codebase**,
not a running security product. There is no installer, no daemon, no
privileged log reader, no alert delivery, no live AI or collector
transport, and no real firewall backend. **Enforce is NO-GO on every
platform**: all twelve VERIFY capability flags (V1–V12) default off,
and nothing in this guide blocks traffic, changes a firewall, installs
a log source or starts monitoring. What the code does prove — with
205 automated tests (192 at first writing, plus Linux monitor MVP tests) on synthetic fixtures — is the safety logic that
must exist *before* enforcement could ever be switched on: strict
settings, standardised events, deterministic detection, protected
addresses that can never be blocked, bounded temporary blocks,
signed approvals, removal that always works, and evidence gates that
refuse to overclaim.

## Assessment against typical open-source AI SOC / SOC stacks

A typical open-source SOC stack (the topics covered across projects
such as Wazuh, Security Onion with Suricata/Zeek, Sigma detection
content, MISP/OpenCTI threat intelligence, TheHive-style case
management, Velociraptor/osquery endpoint visibility, Shuffle-style
SOAR automation, and Grafana/OpenSearch dashboards) is judged on
roughly these topics. This project, topic by topic:

| SOC topic | Typical open-source reference | This project today |
|---|---|---|
| Ingestion / log collection | Agents, syslog/API collectors, hundreds of decoders (Wazuh, Security Onion) | **Partial, parser-only.** Pure parsers for Linux journald/auditd, macOS Unified Log/eslogger, Windows Event XML/Sysmon, listeners and persistence snapshots. No live reader, bookmarking or transport — you supply the records. |
| Normalisation | Common schema (ECS-style) across sources | **Strong for its size.** One closed event envelope with trust class (unforgeable/forgeable/inferred), freshness, dedupe and quarantine of malformed input. |
| Detection | Large rule libraries, Sigma/YARA content, MITRE ATT&CK mapping, correlation | **Narrow but principled.** One deterministic threshold rule type over a closed eligibility list; no rule library, no ATT&CK mapping, no anomaly/UEBA models. Forgeable evidence can never authorise action. |
| AI triage | LLM summarisation/enrichment, increasingly in SIEM/SOAR | **Safety-first, off by default.** Closed field-and-value egress allowlist, tokenised identities, pinned provider, schema-validated untrusted output, deterministic fallback with AI off. AI can recommend, never act. No live transport is wired. |
| Response / SOAR | Playbooks, active response, host isolation (Shuffle, Wazuh active response, Velociraptor) | **Designed and simulated, not executed.** IPC framing, peer-auth policy, signed single-use approvals, block lifecycle (≤300 s, ≤32, budget/cooldown), nftables/firewalld/UFW plan builders and a zero-firewall-write simulator. Enforce NO-GO pending real-OS evidence. |
| Case management | Cases, tasks, observables, analyst workflow (TheHive, Security Onion SOC) | **Absent.** Alerts/digests render as safe text/HTML only; no cases, ticketing, assignment or timeline UI. |
| Threat intelligence | IOC feeds, STIX/TAXII, sharing and correlation (MISP, OpenCTI) | **Absent by design in v1.** No feed ingestion or IOC matching; optional GNU components (e.g. MISP) are licence-manifest entries, not integrations. |
| Dashboards / search | Indexer + dashboards, hunting query languages (OpenSearch, Grafana) | **Absent.** SQLite storage with hash-chained audit and a daily digest string; no search UI, charts or hunting language. |
| Endpoint / network visibility | EDR/DFIR agents, NDR sensors (Velociraptor, osquery, Suricata, Zeek) | **Honest gaps.** Listener/persistence snapshots are partial; macOS execution coverage is unsupported without a signed Endpoint Security helper; Windows Sysmon/WFP are evidence validators, monitor-only. |
| Health / loss visibility | Pipeline monitoring, agent health | **A genuine strength.** Source registry + health states; silence is never treated as zero, loss degrades rules to recommend-only and is reported. |
| Release / supply chain | Signed packages, SBOM/licence manifests | **Draft-stage.** Per-tag licence manifest + release checker exist; manifest is draft-unsigned, no signed tag yet, `--release` correctly fails. |

**Strengths:** safety invariants are enforced in code, not just
documented (protected-set subtraction with no override, TTL/cap
ceilings JSON cannot widen, removal never gated, flags default off,
AI physically unable to reach policy/actuator); evidence honesty
(every platform claim is gated per exact build); small, stdlib-only,
auditable surface with fuzz + full-source QA regressions.

**Gaps:** everything that makes a SOC operational — live ingestion,
rule content, case management, threat intel, dashboards/search,
alert delivery, installer/service, real firewall execution and
real-OS proof. Treat this as the verified safety core and evidence
harness a future product would be built on, not as protection for a
machine today.

## Verified examples (actually run at this revision)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
# Ran 192 tests ... OK
```

```python
from ai_soc.config import validate
import json, pathlib
c = validate(json.loads(pathlib.Path(
    "config/soc.linux-macos.example.json").read_text()))
print(c.mode, c.auto_block_enabled, c.ai_enabled,
      c.ttl_seconds, c.max_active_blocks)
# dry_run False False 300 32   (same for the Windows example)

from ai_soc.hardening.nftables_plan import apply_plan
p = apply_plan("203.0.113.10", 60, port=22)
print(p.argv, p.dry_run, p.executes)
# ('nft', '-f', '-') True False   <- a plan, nothing executed
apply_plan("203.0.113.10", 60, mode="enforce")
# raises NftPlanError: refused_backend_unqualified

from ai_soc.soho.alerts import render_text_alert
print(render_text_alert("Test", ["hello"]))
# [ai-soc] Test
# - hello
```

```bash
python3 scripts/probe_linux_evidence.py --synthetic
# evidence JSON with "block_eligible": 0 and both Linux flags false
python3 scripts/verify_release.py
# verify_release: OK (draft)   (warnings: unverified/pending-tag)
```

## How to read the entries below

Each entry names the symbol, its kind and its code location, then:
**In plain English** (what it is for), **Expects** (inputs),
**Logic** (what it does with them) and **Output** (what you get
back, including refusals). "Quarantine" means malformed input is
set aside and reported/omitted, never trusted and never fatal.
"Fail closed" means doubt always resolves to refusal, monitor-only
or flags-off — never to permission.


## 1. Start here: settings, events, detection, decisions, storage and health

This is the shared brain every platform uses. Settings are checked strictly, every log record is turned into one standard event shape, deterministic rules look for bursts, policy decides recommend-or-refuse, storage keeps events plus a tamper-evident audit chain, and health tracking makes blindness visible. No AI and no firewall writes live here.


### `src/ai_soc/__init__.py`


#### `src/ai_soc/__init__.py` — module (`src/ai_soc/__init__.py:1`)

- **In plain English:** AI SOC shared core (Module 1). Contracts: docs/CONTRACTS.md v0.4.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** AI SOC shared core (Module 1). Contracts: docs/CONTRACTS.md v0.4.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

### `src/ai_soc/config.py`


#### `src/ai_soc/config.py` — module (`src/ai_soc/config.py:1`)

- **In plain English:** Strict JSON config loader/validator (Contracts 0, 5).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Strict JSON config loader/validator (Contracts 0, 5). Closed objects, duplicate-key rejection, invariant ceilings that editable JSON may only tighten: TTL <= 300s, max_active_blocks <= 32, defaults dry_run / auto-block off / AI off / send_raw_logs false.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `MAX_TTL_SECONDS` — constant (`src/ai_soc/config.py:19`)

- **In plain English:** The fixed max ttl seconds setting/lookup used for: strict JSON config, invariants, last-known-good reload.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/config.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `300`.

#### `MAX_ACTIVE_BLOCKS` — constant (`src/ai_soc/config.py:20`)

- **In plain English:** The fixed max active blocks setting/lookup used for: strict JSON config, invariants, last-known-good reload.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/config.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `32`.

#### `PROTECTED_CIDRS` — constant (`src/ai_soc/config.py:23`)

- **In plain English:** The fixed protected cidrs setting/lookup used for: strict JSON config, invariants, last-known-good reload.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/config.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8', '64:ff9b::/96', '2002::/16', '::ff… (full value in code)`.

#### `PROTECTED_NETWORKS` — constant (`src/ai_soc/config.py:29`)

- **In plain English:** The fixed protected networks setting/lookup used for: strict JSON config, invariants, last-known-good reload.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/config.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'tuple((ipaddress.ip_network(c) for c in PROTECTED_CIDRS))'`.

#### `ConfigError` — class (`src/ai_soc/config.py:43`)

- **In plain English:** Config rejected; reason code in args[0] prefix.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** Config rejected; reason code in args[0] prefix.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `Config` — class (`src/ai_soc/config.py:78`)

- **In plain English:** Strict JSON config, invariants, last-known-good reload.
- **Expects:** Constructor fields: `raw` (dict[str, Any]); `mode` (str), default `'dry_run'`; `auto_block_enabled` (bool), default `False`; `ttl_seconds` (int), default `MAX_TTL_SECONDS`; `max_active_blocks` (int), default `MAX_ACTIVE_BLOCKS`; `allowlist` (tuple), default `()`; `protected_extra` (tuple), default `()`; `ai_enabled` (bool), default `False`; `generation` (int), default `0`.
- **Logic:** Strict JSON config, invariants, last-known-good reload. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Config` holding the validated state, ready for its methods (listed separately below).

#### `Config.protected_networks` — method (`src/ai_soc/config.py:90`)

- **In plain English:** Strict JSON config, invariants, last-known-good reload.
- **Expects:** No arguments.
- **Logic:** Method of Config: Strict JSON config, invariants, last-known-good reload. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `tuple`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate` — function (`src/ai_soc/config.py:143`)

- **In plain English:** Validate parsed JSON against invariants (Contract 5).
- **Expects:** Arguments: `data` (Any); `generation` (int), default `0`; `protected` (keyword-only) (bool), default `False`.
- **Logic:** Validate parsed JSON against invariants (Contract 5). Editable JSON (protected=False, the default) may only tighten: it cannot set mode=enforce, enable auto-block, widen the allowlist, name an AI provider/collector/webhook URL, enable raw retention, or weaken privacy/redaction constants. Those live in protected-tier config (protected=True, admin/approver-owned; Contract 1/5/10).
- **Output:** A value of type `Config`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse` — function (`src/ai_soc/config.py:307`)

- **In plain English:** Strict JSON config, invariants, last-known-good reload.
- **Expects:** Arguments: `text` (str); `generation` (int), default `0`.
- **Logic:** Strict JSON config, invariants, last-known-good reload. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `Config`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `ConfigStore` — class (`src/ai_soc/config.py:320`)

- **In plain English:** Atomic reload with last-known-good retention (Contract 5).
- **Expects:** Constructor fields: `path` (Path); `current` (Config | None), default `None`; `last_error` (str | None), default `None`.
- **Logic:** Atomic reload with last-known-good retention (Contract 5).
- **Output:** An instance of `ConfigStore` holding the validated state, ready for its methods (listed separately below).

#### `ConfigStore.reload` — method (`src/ai_soc/config.py:327`)

- **In plain English:** Strict JSON config, invariants, last-known-good reload.
- **Expects:** No arguments.
- **Logic:** Method of ConfigStore: Strict JSON config, invariants, last-known-good reload. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `Config`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `atomic_write` — function (`src/ai_soc/config.py:341`)

- **In plain English:** Strict JSON config, invariants, last-known-good reload.
- **Expects:** Arguments: `path` (Path); `text` (str).
- **Logic:** It writes to a temporary file and renames it into place, so a crash mid-write cannot leave a half-written config.
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/envelope.py`


#### `src/ai_soc/envelope.py` — module (`src/ai_soc/envelope.py:1`)

- **In plain English:** Event/evidence envelope v1, closed schema (Contract 3).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Event/evidence envelope v1, closed schema (Contract 3). Field names/enums reconciled to CONTRACTS.md v0.4 (not the Gemini brief): peer_trust_class unforgeable|forgeable|inferred, outcome success|failure|denied|unknown, network.peer_ip.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `FIELDS` — constant (`src/ai_soc/envelope.py:17`)

- **In plain English:** The fixed fields setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'boot_id', 'target_user', 'observed_at_utc', 'network', 'raw_ref', 'source_record_id', 'event_type', 'host_id', 'schema_version', 'outcome', 'ingested_at_utc', 'observed_mono_ms', 'actor_user', 'source_epoch', 'platform… (full value in code)`.

#### `REQUIRED` — constant (`src/ai_soc/envelope.py:22`)

- **In plain English:** The fixed required setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'event_type', 'platform', 'boot_id', 'outcome', 'host_id', 'ingested_at_utc', 'event_id', 'schema_version', 'source_id', 'observed_at_utc'}`.

#### `PLATFORMS` — constant (`src/ai_soc/envelope.py:25`)

- **In plain English:** The fixed platforms setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'linux', 'macos', 'windows'}`.

#### `OUTCOMES` — constant (`src/ai_soc/envelope.py:26`)

- **In plain English:** The fixed outcomes setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'denied', 'success', 'unknown', 'failure'}`.

#### `PEER_TRUST` — constant (`src/ai_soc/envelope.py:27`)

- **In plain English:** The fixed peer trust setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'unforgeable', 'inferred', 'forgeable'}`.

#### `NETWORK_FIELDS` — constant (`src/ai_soc/envelope.py:28`)

- **In plain English:** The fixed network fields setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'local_port', 'protocol', 'peer_port', 'action', 'peer_ip', 'direction'}`.

#### `FRESHNESS_SECONDS` — constant (`src/ai_soc/envelope.py:30`)

- **In plain English:** The fixed freshness seconds setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `120`.

#### `FUTURE_TOLERANCE_SECONDS` — constant (`src/ai_soc/envelope.py:31`)

- **In plain English:** The fixed future tolerance seconds setting/lookup used for: closed event/evidence envelope v1.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/envelope.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `2`.

#### `EnvelopeError` — class (`src/ai_soc/envelope.py:34`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `Envelope` — class (`src/ai_soc/envelope.py:51`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** Constructor fields: `data` (dict[str, Any]).
- **Logic:** Closed event/evidence envelope v1. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Envelope` holding the validated state, ready for its methods (listed separately below).

#### `Envelope.event_id` — method (`src/ai_soc/envelope.py:55`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** No arguments.
- **Logic:** Method of Envelope: Closed event/evidence envelope v1. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Envelope.event_type` — method (`src/ai_soc/envelope.py:59`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** No arguments.
- **Logic:** Method of Envelope: Closed event/evidence envelope v1. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Envelope.peer_ip` — method (`src/ai_soc/envelope.py:63`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** No arguments.
- **Logic:** It strictly parses one single peer address and refuses protected, mapped, zoned, CIDR, multicast/broadcast/unspecified or metacharacter input.
- **Output:** A value of type `str | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Envelope.dedupe_key` — method (`src/ai_soc/envelope.py:68`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** No arguments.
- **Logic:** Method of Envelope: Closed event/evidence envelope v1. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `tuple`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Envelope.digest` — method (`src/ai_soc/envelope.py:73`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** No arguments.
- **Logic:** Method of Envelope: Closed event/evidence envelope v1. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Envelope.is_fresh` — method (`src/ai_soc/envelope.py:77`)

- **In plain English:** Contract 3/D5: observed <=120s ago, same boot, <=2s future.
- **Expects:** Arguments: `now` (datetime); `boot_id` (str).
- **Logic:** Contract 3/D5: observed <=120s ago, same boot, <=2s future.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate` — function (`src/ai_soc/envelope.py:85`)

- **In plain English:** Closed event/evidence envelope v1.
- **Expects:** Arguments: `data` (Any).
- **Logic:** Closed event/evidence envelope v1. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `Envelope`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/health.py`


#### `src/ai_soc/health.py` — module (`src/ai_soc/health.py:1`)

- **In plain English:** P0 source registry + health/loss degradation (Contracts 2, 4).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** P0 source registry + health/loss degradation (Contracts 2, 4).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `STATES` — constant (`src/ai_soc/health.py:7`)

- **In plain English:** The fixed states setting/lookup used for: p0 source health and visible loss degradation.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/health.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'inaccessible', 'partial', 'monitor', 'disabled', 'unsupported', 'lossy', 'enforce'}`.

#### `SourceEntry` — class (`src/ai_soc/health.py:12`)

- **In plain English:** P0 source health and visible loss degradation.
- **Expects:** Constructor fields: `source_id` (str); `platform` (str); `producer` (str); `prerequisites` (tuple[str, ...]); `install_changes` (tuple[str, ...]); `fields` (tuple[str, ...]); `peer_trust_class` (str); `probe` (str); `loss_signal` (str); `state` (str), default `'monitor'`.
- **Logic:** P0 source health and visible loss degradation. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `SourceEntry` holding the validated state, ready for its methods (listed separately below).

#### `SourceHealth` — class (`src/ai_soc/health.py:34`)

- **In plain English:** P0 source health and visible loss degradation.
- **Expects:** Constructor fields: `entry` (SourceEntry); `healthy` (bool), default `True`; `health_generation` (int), default `0`; `alerts` (list[str]), default `field(default_factory=list)`.
- **Logic:** P0 source health and visible loss degradation. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `SourceHealth` holding the validated state, ready for its methods (listed separately below).

#### `SourceHealth.state` — method (`src/ai_soc/health.py:41`)

- **In plain English:** P0 source health and visible loss degradation.
- **Expects:** No arguments.
- **Logic:** Method of SourceHealth: P0 source health and visible loss degradation. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `SourceHealth.recommend_only` — method (`src/ai_soc/health.py:45`)

- **In plain English:** Loss degrades dependent rules to recommend-only + alert (C4).
- **Expects:** No arguments.
- **Logic:** Loss degrades dependent rules to recommend-only + alert (C4).
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `SourceHealth.record_loss` — method (`src/ai_soc/health.py:49`)

- **In plain English:** P0 source health and visible loss degradation.
- **Expects:** Arguments: `loss_code` (str).
- **Logic:** Method of SourceHealth: P0 source health and visible loss degradation. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `SourceHealth.record_probe_ok` — method (`src/ai_soc/health.py:55`)

- **In plain English:** P0 source health and visible loss degradation.
- **Expects:** No arguments.
- **Logic:** Method of SourceHealth: P0 source health and visible loss degradation. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/policy.py`


#### `src/ai_soc/policy.py` — module (`src/ai_soc/policy.py:1`)

- **In plain English:** Policy precedence + protected set (Contracts 0, 5). Recommend-only:.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Policy precedence + protected set (Contracts 0, 5). Recommend-only: this module performs zero firewall writes in every mode (dry-run G2; enforcement belongs to the actuator, Contract 6/7, not Module 1).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `Decision` — class (`src/ai_soc/policy.py:16`)

- **In plain English:** Deterministic policy precedence; recommend-only unless qualified.
- **Expects:** Constructor fields: `action` (str); `reason_code` (str); `candidate` (Candidate).
- **Logic:** Deterministic policy precedence; recommend-only unless qualified. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Decision` holding the validated state, ready for its methods (listed separately below).

#### `decide` — function (`src/ai_soc/policy.py:38`)

- **In plain English:** Precedence: invariants > protected/allowlist/admin-lockout >.
- **Expects:** Arguments: `cfg` (Config); `cand` (Candidate); `admin_lockout_ips` (keyword-only) (frozenset[str]), default `frozenset()`; `own_ips` (keyword-only) (frozenset[str]), default `frozenset()`; `source_healthy` (keyword-only) (bool), default `True`; `required_capabilities` (keyword-only) (tuple[str, ...]), default `()`.
- **Logic:** Precedence: invariants > protected/allowlist/admin-lockout > health > policy. Reason codes per Contract 5. VERIFY wiring: an enforce/auto-block config only yields a "candidate" when every required capability flag is on; with no flag named or any flag off it degrades to recommend-only "backend_unqualified" (all flags are off today => enforce NO-GO).
- **Output:** A value of type `Decision`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/rules.py`


#### `src/ai_soc/rules.py` — module (`src/ai_soc/rules.py:1`)

- **In plain English:** Deterministic detection rules (Contract 4 closed eligibility list).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Deterministic detection rules (Contract 4 closed eligibility list).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `BLOCK_ELIGIBLE_TYPES` — constant (`src/ai_soc/rules.py:12`)

- **In plain English:** The fixed block eligible types setting/lookup used for: deterministic detection and closed block-eligibility list.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/rules.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'ssh_auth_failed', 'rdp_logon_failed', 'vpn_auth_failed', 'smb_logon_failed', 'http_auth_failed', 'database_auth_failed'})"`.

#### `BANNED_TYPES` — constant (`src/ai_soc/rules.py:17`)

- **In plain English:** The fixed banned types setting/lookup used for: deterministic detection and closed block-eligibility list.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/rules.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'port_scan', 'connection_denied', 'syn_probe', 'udp_probe', 'icmp_probe', 'dns_query', 'outbound_connection', 'persistence_created', 'audit_log_cleared'})"`.

#### `is_block_eligible` — function (`src/ai_soc/rules.py:24`)

- **In plain English:** Deterministic detection and closed block-eligibility list.
- **Expects:** Arguments: `env` (Envelope).
- **Logic:** It checks the closed eligibility list and trust class; anything forgeable, inferred, stale or unlisted is not eligible.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Rule` — class (`src/ai_soc/rules.py:37`)

- **In plain English:** Deterministic detection and closed block-eligibility list.
- **Expects:** Constructor fields: `rule_id` (str); `event_types` (frozenset[str]); `threshold` (int); `window_seconds` (int).
- **Logic:** Deterministic detection and closed block-eligibility list. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Rule` holding the validated state, ready for its methods (listed separately below).

#### `Candidate` — class (`src/ai_soc/rules.py:49`)

- **In plain English:** Deterministic detection and closed block-eligibility list.
- **Expects:** Constructor fields: `rule_id` (str); `peer_ip` (str); `local_port` (int | None); `evidence_event_ids` (tuple[str, ...]).
- **Logic:** Deterministic detection and closed block-eligibility list. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Candidate` holding the validated state, ready for its methods (listed separately below).

#### `evaluate` — function (`src/ai_soc/rules.py:56`)

- **In plain English:** Threshold over deduped, fresh, eligible events grouped by peer.
- **Expects:** Arguments: `rule` (Rule); `events` (list[Envelope]); `now` (datetime); `boot_id` (str).
- **Logic:** Threshold over deduped, fresh, eligible events grouped by peer.
- **Output:** A value of type `list[Candidate]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/storage.py`


#### `src/ai_soc/storage.py` — module (`src/ai_soc/storage.py:1`)

- **In plain English:** SQLite storage + hash-chained audit (Contract 9).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** SQLite storage + hash-chained audit (Contract 9). WAL, synchronous=FULL, STRICT tables (SQLite >= 3.37 checked), audit pruning only behind a retained checkpoint. Actuator store is a separate file/object (G9); policy tier must not write it.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `MIN_SQLITE` — constant (`src/ai_soc/storage.py:16`)

- **In plain English:** The fixed min sqlite setting/lookup used for: sQLite events/audit hash chain; separate actuator store stub.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/storage.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `(3, 37, 0)`.

#### `GENESIS` — constant (`src/ai_soc/storage.py:17`)

- **In plain English:** The fixed genesis setting/lookup used for: sQLite events/audit hash chain; separate actuator store stub.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/storage.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"'0' * 64"`.

#### `StorageError` — class (`src/ai_soc/storage.py:20`)

- **In plain English:** SQLite events/audit hash chain; separate actuator store stub.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `Store` — class (`src/ai_soc/storage.py:42`)

- **In plain English:** Analytics/evidence DB: events, source_state, audit, checkpoints.
- **Expects:** Constructor fields: `path` (str | Path), default `':memory:'`.
- **Logic:** Analytics/evidence DB: events, source_state, audit, checkpoints.
- **Output:** An instance of `Store` holding the validated state, ready for its methods (listed separately below).

#### `Store.add_event` — method (`src/ai_soc/storage.py:70`)

- **In plain English:** Insert envelope; duplicate dedupe key returns False (Contract 3).
- **Expects:** Arguments: `env` (Any).
- **Logic:** Insert envelope; duplicate dedupe key returns False (Contract 3). Untrusted/malformed envelopes raise StorageError, never crash with KeyError/TypeError from deep in sqlite/json.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Store.audit` — method (`src/ai_soc/storage.py:97`)

- **In plain English:** SQLite events/audit hash chain; separate actuator store stub.
- **Expects:** Arguments: `ts_utc` (str); `actor` (str); `event_type` (str); `payload` (dict).
- **Logic:** Method of Store: SQLite events/audit hash chain; separate actuator store stub. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Store.verify_audit` — method (`src/ai_soc/storage.py:131`)

- **In plain English:** SQLite events/audit hash chain; separate actuator store stub.
- **Expects:** No arguments.
- **Logic:** It returns read-only checks an executor/operator would run to read back live state and compare it with trusted records.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Store.checkpoint_and_prune` — method (`src/ai_soc/storage.py:154`)

- **In plain English:** Prune only behind a durably retained checkpoint (Contract 9).
- **Expects:** Arguments: `upto_seq` (int); `ts_utc` (str).
- **Logic:** Prune only behind a durably retained checkpoint (Contract 9).
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `ActuatorStore` — class (`src/ai_soc/storage.py:177`)

- **In plain English:** Separate actuator-owned store stub (G9): blocks/budget/receipts.
- **Expects:** Constructor fields: `path` (str | Path), default `':memory:'`.
- **Logic:** Separate actuator-owned store stub (G9): blocks/budget/receipts. Only the actuator identity may write this file in deployment; the class exists so policy code has no handle to it.
- **Output:** An instance of `ActuatorStore` holding the validated state, ready for its methods (listed separately below).

## 2. Collectors: turning operating-system logs into standard events

Collectors are pure parsers: you hand them records or snapshots you already obtained, they hand back standard events. They do not read your disk, run commands, install anything or block anything. Weak evidence is labelled weak (forgeable/inferred) so it can never authorise a block.


### `src/ai_soc/collectors/__init__.py`


#### `src/ai_soc/collectors/__init__.py` — module (`src/ai_soc/collectors/__init__.py:1`)

- **In plain English:** Collectors (Modules 2-3): pure parsers, no I/O, no enforcement.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Collectors (Modules 2-3): pure parsers, no I/O, no enforcement. macOS is partial-monitor only and Windows monitor-only in v1 (Contract 2/G7/D4); every VERIFY capability flag defaults off (G8).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

### `src/ai_soc/collectors/audit.py`


#### `src/ai_soc/collectors/audit.py` — module (`src/ai_soc/collectors/audit.py:1`)

- **In plain English:** Linux auditd text parser (pure), explicit record types only.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Linux auditd text parser (pure), explicit record types only. Coverage claim gated by cap.linux.auditd_coverage (default off). addr= in USER_LOGIN is producer-reported; trust stays "inferred" until V6 proves the field on the exact distro.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `parse_audit_line` — function (`src/ai_soc/collectors/audit.py:32`)

- **In plain English:** Pure Linux auditd parser; addr= inferred, monitor-only.
- **Expects:** Arguments: `ctx` (CollectorContext); `line` (str).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `Envelope | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_audit_lines` — function (`src/ai_soc/collectors/audit.py:64`)

- **In plain English:** Pure Linux auditd parser; addr= inferred, monitor-only.
- **Expects:** Arguments: `ctx` (CollectorContext); `lines` (Iterable[str]).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/common.py`


#### `src/ai_soc/collectors/common.py` — module (`src/ai_soc/collectors/common.py:1`)

- **In plain English:** Shared envelope construction for collectors (Contract 3).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Shared envelope construction for collectors (Contract 3).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `CollectorContext` — class (`src/ai_soc/collectors/common.py:14`)

- **In plain English:** Shared collector envelope construction.
- **Expects:** Constructor fields: `host_id` (str); `boot_id` (str); `ingested_at_utc` (str); `source_epoch` (str), default `'epoch-1'`.
- **Logic:** Shared collector envelope construction. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `CollectorContext` holding the validated state, ready for its methods (listed separately below).

#### `iso_utc` — function (`src/ai_soc/collectors/common.py:21`)

- **In plain English:** Shared collector envelope construction.
- **Expects:** Arguments: `epoch_seconds` (float).
- **Logic:** It formats epoch seconds as an ISO-8601 UTC timestamp string.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `make_envelope` — function (`src/ai_soc/collectors/common.py:26`)

- **In plain English:** Shared collector envelope construction.
- **Expects:** Arguments: `ctx` (CollectorContext); `platform` (keyword-only) (str); `source_id` (keyword-only) (str); `source_record_id` (keyword-only) (str | None); `observed_at_utc` (keyword-only) (str); `event_type` (keyword-only) (str); `outcome` (keyword-only) (str); `actor_user` (keyword-only) (str | None), default `None`; `target_user` (keyword-only) (str | None), default `None`; `process` (keyword-only) (dict[str, Any] | None), default `None`; `network` (keyword-only) (dict[str, Any] | None), default `None`; `peer_trust_class` (keyword-only) (str | None), default `None`; `severity` (keyword-only) (str), default `'medium'`; `tags` (keyword-only) (tuple[str, ...]), default `()`.
- **Logic:** It builds one normalised event envelope from the collector context plus the supplied fields, stamping host/boot/source identity consistently.
- **Output:** A value of type `Envelope | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/journal.py`


#### `src/ai_soc/collectors/journal.py` — module (`src/ai_soc/collectors/journal.py:1`)

- **In plain English:** Linux journald JSON parser (pure). Peer IP sits in MESSAGE text,.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Linux journald JSON parser (pure). Peer IP sits in MESSAGE text, which is forgeable, so peer_trust_class is "forgeable" and these events can never authorise a block (Contract 4) until cap.linux.journal_ unforgeable is proven on the exact build -- and even then only trusted fields, never message text, could qualify.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `parse_journal_record` — function (`src/ai_soc/collectors/journal.py:23`)

- **In plain English:** Pure journald parser; MESSAGE peer is forgeable.
- **Expects:** Arguments: `ctx` (CollectorContext); `rec` (dict[str, Any]).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `Envelope | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_journal_lines` — function (`src/ai_soc/collectors/journal.py:62`)

- **In plain English:** Pure journald parser; MESSAGE peer is forgeable.
- **Expects:** Arguments: `ctx` (CollectorContext); `lines` (Iterable[str]).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/listeners.py`


#### `src/ai_soc/collectors/listeners.py` — module (`src/ai_soc/collectors/listeners.py:1`)

- **In plain English:** Listening-socket snapshot parsers + diff (pure).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Listening-socket snapshot parsers + diff (pure). Socket snapshots do not see probes to closed ports: port-scan remains unsupported (B1); new-listener events are alert-only.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `parse_ss` — function (`src/ai_soc/collectors/listeners.py:19`)

- **In plain English:** Listener snapshot parsers/diff; alert-only, no port-scan claim.
- **Expects:** Arguments: `lines` (Iterable[str]).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `set[tuple[str, str, int, str]]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_lsof` — function (`src/ai_soc/collectors/listeners.py:29`)

- **In plain English:** Listener snapshot parsers/diff; alert-only, no port-scan claim.
- **Expects:** Arguments: `lines` (Iterable[str]).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `set[tuple[str, str, int, str]]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `diff_listeners` — function (`src/ai_soc/collectors/listeners.py:39`)

- **In plain English:** Listener snapshot parsers/diff; alert-only, no port-scan claim.
- **Expects:** Arguments: `ctx` (CollectorContext); `platform` (str); `before` (set); `after` (set); `observed_at_utc` (str).
- **Logic:** It compares the before and after snapshots item by item and turns only genuine additions/removals/changes into alert events; unchanged items stay silent.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/macos.py`


#### `src/ai_soc/collectors/macos.py` — module (`src/ai_soc/collectors/macos.py:1`)

- **In plain English:** macOS Unified Log / eslogger parsers (pure), partial-monitor only.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** macOS Unified Log / eslogger parsers (pure), partial-monitor only. G7/B4: no macOS enforcement in v1; eslogger is not a proof source and execution coverage is unsupported until cap.macos.endpoint_security. Unified Log may redact peer IP/user: absent stays absent (partial), never defaulted. All events monitor_only, trust forgeable/inferred.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `parse_unified_record` — function (`src/ai_soc/collectors/macos.py:21`)

- **In plain English:** macOS Unified Log/eslogger parsers; partial-monitor only.
- **Expects:** Arguments: `ctx` (CollectorContext); `rec` (dict[str, Any]).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `Envelope | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_eslogger_record` — function (`src/ai_soc/collectors/macos.py:53`)

- **In plain English:** eslogger exec events: parsed for visibility, tagged unsupported.
- **Expects:** Arguments: `ctx` (CollectorContext); `rec` (dict[str, Any]).
- **Logic:** eslogger exec events: parsed for visibility, tagged unsupported coverage; must not be claimed as execution coverage (B4).
- **Output:** A value of type `Envelope | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_macos_lines` — function (`src/ai_soc/collectors/macos.py:70`)

- **In plain English:** macOS Unified Log/eslogger parsers; partial-monitor only.
- **Expects:** Arguments: `ctx` (CollectorContext); `lines` (Iterable[str]); `kind` (keyword-only) (str), default `'unified'`.
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/persistence.py`


#### `src/ai_soc/collectors/persistence.py` — module (`src/ai_soc/collectors/persistence.py:1`)

- **In plain English:** Persistence snapshot diff (pure): cron/systemd/launchd paths.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Persistence snapshot diff (pure): cron/systemd/launchd paths. Caller supplies {path: hash-or-mtime} snapshots; no filesystem I/O here.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `LINUX_PATHS` — constant (`src/ai_soc/collectors/persistence.py:11`)

- **In plain English:** The fixed linux paths setting/lookup used for: linux/macOS persistence snapshot diff; alert-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/collectors/persistence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('/etc/cron.d', '/etc/crontab', '/var/spool/cron', '/etc/systemd/system', '~/.config/systemd/user', '~/.ssh/authorized_keys', '/etc/sudoers.d')`.

#### `MACOS_PATHS` — constant (`src/ai_soc/collectors/persistence.py:14`)

- **In plain English:** The fixed macos paths setting/lookup used for: linux/macOS persistence snapshot diff; alert-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/collectors/persistence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('~/Library/LaunchAgents', '/Library/LaunchAgents', '/Library/LaunchDaemons', '~/.ssh/authorized_keys')`.

#### `diff_persistence` — function (`src/ai_soc/collectors/persistence.py:18`)

- **In plain English:** Linux/macOS persistence snapshot diff; alert-only.
- **Expects:** Arguments: `ctx` (CollectorContext); `platform` (str); `before` (dict[str, str]); `after` (dict[str, str]); `observed_at_utc` (str).
- **Logic:** It compares the before and after snapshots item by item and turns only genuine additions/removals/changes into alert events; unchanged items stay silent.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/registry.py`


#### `src/ai_soc/collectors/registry.py` — module (`src/ai_soc/collectors/registry.py:1`)

- **In plain English:** Source registry + VERIFY capability flags (Contracts 2, 4).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Source registry + VERIFY capability flags (Contracts 2, 4). Every flag defaults off; no source claims "enforce" (Modules 2-3). macOS entries are partial/unsupported (G7/B4); Windows is monitor-only in v1 (D4), Sysmon unsupported until cap.windows.sysmon_builtin. The linux.audit entry is a single SourceEntry call (Gemini draft had duplicate kwargs here).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `CAPABILITY_FLAGS` — constant (`src/ai_soc/collectors/registry.py:14`)

- **In plain English:** The fixed capability flags setting/lookup used for: p0 source registry and default-off capability flags.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/collectors/registry.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'cap.linux.journal_unforgeable': False, 'cap.linux.auditd_coverage': False, 'cap.linux.nftables_enforce': False, 'cap.linux.firewalld_ufw_enforce': False, 'cap.macos.endpoint_security': False, 'cap.macos.monitor_coverag… (full value in code)`.

#### `capability_enabled` — function (`src/ai_soc/collectors/registry.py:30`)

- **In plain English:** Default off; unknown flags are off, never assumed (G8).
- **Expects:** Arguments: `flag` (str); `overrides` (dict[str, bool] | None), default `None`.
- **Logic:** Default off; unknown flags are off, never assumed (G8). Overrides may only tighten (force off); they can never enable a flag -- enabling requires exact-build VERIFY evidence recorded in protected-tier config, not a caller-supplied dict.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `REGISTRY` — constant (`src/ai_soc/collectors/registry.py:42`)

- **In plain English:** The fixed registry setting/lookup used for: p0 source registry and default-off capability flags.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/collectors/registry.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"(SourceEntry(source_id='linux.journal.sshd', platform='linux', producer='journald sshd records (trusted _COMM/_PID; peer in MESSAGE)', prerequisites=('journal read access for reader tier',), install_changes=(), fields=(… (full value in code)`.

### `src/ai_soc/collectors/windows_events.py`


#### `src/ai_soc/collectors/windows_events.py` — module (`src/ai_soc/collectors/windows_events.py:1`)

- **In plain English:** Windows event XML pure parser (Contracts 2, 3, 4). Monitor-only.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Windows event XML pure parser (Contracts 2, 3, 4). Monitor-only. Parses caller-supplied Windows Event XML (Security / WFP / PowerShell / Defender / Sysmon channels). No I/O, no subprocess, no firewall access. DOCTYPE/ENTITY declarations are rejected (XXE); unknown event IDs are quarantined by returning None. Command lines / script-block text are never captured into the envelope (Contract 3: raw_ref only, default off). Trust: the canonicalised Security-log `IpAddress` field is the Contract 4 example of an unforgeable peer field; the attempted username in 4625 is attacker-controlled and tagged as such. WFP/Sysmon peer fields stay `inferred` until their VERIFY capability flags pass (`cap.windows.effective_policy` / `cap.windows.sysmon_builtin`), and WFP deny/permit events are banned block evidence regardless.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `parse_windows_event_xml` — function (`src/ai_soc/collectors/windows_events.py:120`)

- **In plain English:** One Event XML document -> envelope, or None to quarantine.
- **Expects:** Arguments: `ctx` (CollectorContext); `xml_text` (str).
- **Logic:** One Event XML document -> envelope, or None to quarantine.
- **Output:** A value of type `Envelope | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_windows_events` — function (`src/ai_soc/collectors/windows_events.py:235`)

- **In plain English:** Batch parse; quarantined documents are skipped, never fatal.
- **Expects:** Arguments: `ctx` (CollectorContext); `xml_texts` (list[str]).
- **Logic:** Batch parse; quarantined documents are skipped, never fatal.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/windows_monitor.py`


#### `src/ai_soc/collectors/windows_monitor.py` — module (`src/ai_soc/collectors/windows_monitor.py:1`)

- **In plain English:** Windows monitor-only gate (Contracts 2, 5; D4). Enforce is always False.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Windows monitor-only gate (Contracts 2, 5; D4). Enforce is always False. CRITICAL CONTRACT FIX vs the Gemini draft: there is deliberately NO `explicit_block_override`. On Windows an explicit block beats a conflicting allow rule, which is exactly why allowlisting must be subtractive -- the candidate is removed before any apply -- and why a block must never be used to override the allowlist, protected set or admin-lockout protection. Those always win (Contract 5); allow rules are not a rescue mechanism, and neither is a block an override. Windows v1 is monitor-only until independent hard expiry (`cap.windows.wfp_expiry`) and effective-policy semantics (`cap.windows.effective_policy`) are proven on the exact build. WFP dynamic-session objects (die with the owning process) are the preferred mechanism to prove, not an assumed fact. This module performs zero firewall writes in every configuration.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `WindowsMonitorDecision` — class (`src/ai_soc/collectors/windows_monitor.py:29`)

- **In plain English:** Windows monitor-only gate; enforce always False, protected subtract.
- **Expects:** Constructor fields: `action` (str); `reason_code` (str); `candidate` (Candidate); `enforce` (bool), default `False`.
- **Logic:** Windows monitor-only gate; enforce always False, protected subtract. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `WindowsMonitorDecision` holding the validated state, ready for its methods (listed separately below).

#### `evaluate_windows_candidate` — function (`src/ai_soc/collectors/windows_monitor.py:40`)

- **In plain English:** Protected/allowlist/admin-lockout first (subtractive), then.
- **Expects:** Arguments: `cfg` (Config); `cand` (Candidate); `admin_lockout_ips` (keyword-only) (frozenset[str]), default `frozenset()`; `own_ips` (keyword-only) (frozenset[str]), default `frozenset()`; `source_healthy` (keyword-only) (bool), default `True`.
- **Logic:** Protected/allowlist/admin-lockout first (subtractive), then monitor-only recommendation. No override parameter exists.
- **Output:** A value of type `WindowsMonitorDecision`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `subtract_protected` — function (`src/ai_soc/collectors/windows_monitor.py:55`)

- **In plain English:** Split candidates into (monitor recommendations, refusals).
- **Expects:** Arguments: `cfg` (Config); `candidates` (list[Candidate]); `admin_lockout_ips` (keyword-only) (frozenset[str]), default `frozenset()`; `own_ips` (keyword-only) (frozenset[str]), default `frozenset()`; `source_healthy` (keyword-only) (bool), default `True`.
- **Logic:** Split candidates into (monitor recommendations, refusals). This is the subtractive allowlist step Contract 5 requires on Windows: protected/allowlisted/admin-lockout candidates are removed here and never reach any actuator.
- **Output:** A value of type `tuple[list[WindowsMonitorDecision], list[WindowsMonitorDecision]]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/collectors/windows_persistence.py`


#### `src/ai_soc/collectors/windows_persistence.py` — module (`src/ai_soc/collectors/windows_persistence.py:1`)

- **In plain English:** Windows persistence snapshot diff, pure/injected (Contracts 3, 4).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Windows persistence snapshot diff, pure/injected (Contracts 3, 4). Caller (privileged reader tier, later module) supplies snapshots as `{category: {name: value_hash}}` for services, scheduled tasks, Run/RunOnce keys, WMI subscriptions and startup items. Values themselves are never emitted -- only names and the change kind. Alert-only: persistence events are banned block evidence (Contract 4).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `CATEGORIES` — constant (`src/ai_soc/collectors/windows_persistence.py:16`)

- **In plain English:** The fixed categories setting/lookup used for: windows persistence snapshot diff; values never emitted.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/collectors/windows_persistence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('services', 'scheduled_tasks', 'run_keys', 'wmi_subscriptions', 'startup_items')`.

#### `Snapshot` — constant (`src/ai_soc/collectors/windows_persistence.py:19`)

- **In plain English:** The fixed snapshot setting/lookup used for: windows persistence snapshot diff; values never emitted.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/collectors/windows_persistence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'dict[str, dict[str, str]]'`.

#### `diff_windows_persistence` — function (`src/ai_soc/collectors/windows_persistence.py:22`)

- **In plain English:** Windows persistence snapshot diff; values never emitted.
- **Expects:** Arguments: `ctx` (CollectorContext); `before` (Snapshot); `after` (Snapshot); `observed_at_utc` (str).
- **Logic:** It compares the before and after snapshots item by item and turns only genuine additions/removals/changes into alert events; unchanged items stay silent.
- **Output:** A value of type `list[Envelope]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

## 3. SOHO sharing, AI triage and alerts

For a small office with several machines: bounded store-and-forward summaries to a collector, signed recommendation hints that can never authorise a block by themselves, optional AI triage that is off by default and only ever sees a closed, redacted summary, and alert text that is escaped so hostile log text stays inert.


### `src/ai_soc/soho/__init__.py`


#### `src/ai_soc/soho/__init__.py` — module (`src/ai_soc/soho/__init__.py:1`)

- **In plain English:** Module 4 SOHO/AI: egress, outbox, collector, hints, alerts.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Module 4 SOHO/AI: egress, outbox, collector, hints, alerts.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

### `src/ai_soc/soho/ai_egress.py`


#### `src/ai_soc/soho/ai_egress.py` — module (`src/ai_soc/soho/ai_egress.py:1`)

- **In plain English:** AI egress closed allowlist + pinned provider client (Contract 10).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** AI egress closed allowlist + pinned provider client (Contract 10). AI is off by default and recommend-only (G1): output is schema-validated, labelled untrusted, and can never become policy/approval input. Egress tier is the only tier with outbound network; transport is injected and the default transport refuses (no network in this module/tests).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `SUMMARY_FIELDS` — constant (`src/ai_soc/soho/ai_egress.py:23`)

- **In plain English:** The fixed summary fields setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'window_start_utc', 'source_counts', 'platform', 'key_epoch', 'user_tokens', 'outcome_counts', 'window_end_utc', 'event_type_counts', 'event_count', 'severity_counts', 'cited_event_ids', 'schema_version', 'host_token', … (full value in code)`.

#### `RESPONSE_FIELDS` — constant (`src/ai_soc/soho/ai_egress.py:28`)

- **In plain English:** The fixed response fields setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'recommendation', 'confidence', 'cited_event_ids', 'summary'}`.

#### `RECOMMENDATIONS` — constant (`src/ai_soc/soho/ai_egress.py:29`)

- **In plain English:** The fixed recommendations setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'monitor', 'none', 'recommend_block', 'human_review'}`.

#### `MAX_SUMMARY_BYTES` — constant (`src/ai_soc/soho/ai_egress.py:30`)

- **In plain English:** The fixed max summary bytes setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `16384`.

#### `MAX_RESPONSE_BYTES` — constant (`src/ai_soc/soho/ai_egress.py:31`)

- **In plain English:** The fixed max response bytes setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `16384`.

#### `MAX_CITED` — constant (`src/ai_soc/soho/ai_egress.py:32`)

- **In plain English:** The fixed max cited setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `50`.

#### `EgressError` — class (`src/ai_soc/soho/ai_egress.py:37`)

- **In plain English:** Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `tokenise` — function (`src/ai_soc/soho/ai_egress.py:41`)

- **In plain English:** Per-install keyed HMAC token, domain-separated (Contract 10).
- **Expects:** Arguments: `kind` (str); `value` (str); `key` (bytes); `epoch` (int).
- **Logic:** Per-install keyed HMAC token, domain-separated (Contract 10).
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `build_summary` — function (`src/ai_soc/soho/ai_egress.py:50`)

- **In plain English:** Closed field+value allowlist summary. Raw logs, command lines,.
- **Expects:** Arguments: `events` (list[Envelope]); `token_key` (keyword-only) (bytes); `key_epoch` (keyword-only) (int), default `1`; `include_peer_ips` (keyword-only) (bool), default `False`.
- **Logic:** Closed field+value allowlist summary. Raw logs, command lines, process, tags, raw_ref, actor/target names never egress.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate_summary` — function (`src/ai_soc/soho/ai_egress.py:84`)

- **In plain English:** Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** Arguments: `s` (Any).
- **Logic:** It checks every required item on the checklist, collects each problem it finds (rather than stopping at the first), and treats missing, malformed or contradictory evidence as not proven.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `ProviderPin` — class (`src/ai_soc/soho/ai_egress.py:162`)

- **In plain English:** Protected-tier pin; editable JSON must not set URL/model (C10).
- **Expects:** Constructor fields: `provider_id` (str); `url` (str); `model` (str); `credential_reference` (str), default `''`; `pin_epoch` (int), default `1`.
- **Logic:** Protected-tier pin; editable JSON must not set URL/model (C10). Rotation only via signed protected-config change (caller verifies).
- **Output:** An instance of `ProviderPin` holding the validated state, ready for its methods (listed separately below).

#### `TransportResponse` — class (`src/ai_soc/soho/ai_egress.py:184`)

- **In plain English:** Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** Constructor fields: `status` (int); `body` (bytes); `location` (str | None), default `None`.
- **Logic:** Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `TransportResponse` holding the validated state, ready for its methods (listed separately below).

#### `Transport` — constant (`src/ai_soc/soho/ai_egress.py:191`)

- **In plain English:** The fixed transport setting/lookup used for: closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/ai_egress.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'Callable[[str, bytes, float, str], TransportResponse]'`.

#### `AiTriage` — class (`src/ai_soc/soho/ai_egress.py:200`)

- **In plain English:** Recommend-only triage. enabled=False (default) => deterministic.
- **Expects:** Constructor fields: `pin` (ProviderPin | None), default `None`; `enabled` (bool), default `False`; `transport` (Transport), default `field(default=_refusing_transport)`; `max_calls_per_day` (int), default `20`; `max_bytes_per_day` (int), default `262144`; `timeout_s` (float), default `30.0`.
- **Logic:** Recommend-only triage. enabled=False (default) => deterministic fallback, zero transport calls, full function with AI off.
- **Output:** An instance of `AiTriage` holding the validated state, ready for its methods (listed separately below).

#### `AiTriage.triage` — method (`src/ai_soc/soho/ai_egress.py:222`)

- **In plain English:** Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage.
- **Expects:** Arguments: `summary` (dict[str, Any]).
- **Logic:** Method of AiTriage: Closed AI egress allowlist, tokenisation, pinned provider, recommend-only triage. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/soho/alerts.py`


#### `src/ai_soc/soho/alerts.py` — module (`src/ai_soc/soho/alerts.py:1`)

- **In plain English:** Escaped alert/digest rendering (Contracts 1, 10).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Escaped alert/digest rendering (Contracts 1, 10). Log/AI text is untrusted: HTML-escaped, ANSI/control stripped, no remote images, no clickable attacker URLs in HTML output.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `clean_text` — function (`src/ai_soc/soho/alerts.py:18`)

- **In plain English:** Escaped alert/digest rendering; untrusted text inert.
- **Expects:** Arguments: `text` (Any); `limit` (int), default `2000`.
- **Logic:** It strips control/ANSI characters and truncates to a safe length so untrusted text is safe to display.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `render_text_alert` — function (`src/ai_soc/soho/alerts.py:24`)

- **In plain English:** Escaped alert/digest rendering; untrusted text inert.
- **Expects:** Arguments: `title` (str); `lines` (list[str]).
- **Logic:** It cleans untrusted text first (control characters/ANSI removed, HTML escaped where relevant), then formats it; attacker-controlled text cannot break out of the message.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `render_html_alert` — function (`src/ai_soc/soho/alerts.py:31`)

- **In plain English:** Escaped alert/digest rendering; untrusted text inert.
- **Expects:** Arguments: `title` (str); `lines` (list[str]); `ai_summary` (str | None), default `None`.
- **Logic:** It cleans untrusted text first (control characters/ANSI removed, HTML escaped where relevant), then formats it; attacker-controlled text cannot break out of the message.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `daily_digest` — function (`src/ai_soc/soho/alerts.py:46`)

- **In plain English:** Escaped alert/digest rendering; untrusted text inert.
- **Expects:** Arguments: `summary` (dict[str, Any]); `ai_result` (dict[str, Any] | None), default `None`.
- **Logic:** Escaped alert/digest rendering; untrusted text inert. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/soho/collector.py`


#### `src/ai_soc/soho/collector.py` — module (`src/ai_soc/soho/collector.py:1`)

- **In plain English:** SOHO Tier 1 collector client: enrolment, flush, gaps (C8/C9).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** SOHO Tier 1 collector client: enrolment, flush, gaps (C8/C9). Transport injected; default refuses. Collector recommends only; local policy/actuator authorise. Revoked/unenrolled => no flush, summaries stay in bounded outbox.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `CollectorError` — class (`src/ai_soc/soho/collector.py:20`)

- **In plain English:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `CollectorClient` — class (`src/ai_soc/soho/collector.py:25`)

- **In plain English:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport.
- **Expects:** Constructor fields: `host_id` (str); `collector_url` (str); `outbox` (Outbox); `transport` (Transport), default `field(default=_refusing_transport)`; `credential_reference` (str), default `''`; `enrolled` (bool), default `False`; `revoked` (bool), default `False`; `timeout_s` (float), default `30.0`.
- **Logic:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `CollectorClient` holding the validated state, ready for its methods (listed separately below).

#### `CollectorClient.enrol` — method (`src/ai_soc/soho/collector.py:48`)

- **In plain English:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport.
- **Expects:** No arguments.
- **Logic:** Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `CollectorClient.revoke` — method (`src/ai_soc/soho/collector.py:53`)

- **In plain English:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport.
- **Expects:** No arguments.
- **Logic:** Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `CollectorClient.flush` — method (`src/ai_soc/soho/collector.py:56`)

- **In plain English:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport.
- **Expects:** Arguments: `limit` (int), default `50`.
- **Logic:** Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `CollectorClient.intake_hint` — method (`src/ai_soc/soho/collector.py:85`)

- **In plain English:** Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport.
- **Expects:** Arguments: `intake` (RecommendationIntake); `record` (Any); `signature` (bytes); `now` (keyword-only) (datetime).
- **Logic:** Method of CollectorClient: Tier 1 collector client model; enrol/revoke/flush/hint intake, no live transport. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/soho/outbox.py`


#### `src/ai_soc/soho/outbox.py` — module (`src/ai_soc/soho/outbox.py:1`)

- **In plain English:** Bounded store-and-forward spool (Contract 9, Tier 1).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Bounded store-and-forward spool (Contract 9, Tier 1). Bounded summaries only, gap reporting on drop, authenticated acks via injected verifier. Transport detail deferred; no network here.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `MAX_ENTRIES` — constant (`src/ai_soc/soho/outbox.py:18`)

- **In plain English:** The fixed max entries setting/lookup used for: bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/outbox.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `1000`.

#### `MAX_BYTES` — constant (`src/ai_soc/soho/outbox.py:19`)

- **In plain English:** The fixed max bytes setting/lookup used for: bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/outbox.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'4 * 1024 * 1024'`.

#### `MAX_AGE_DAYS` — constant (`src/ai_soc/soho/outbox.py:20`)

- **In plain English:** The fixed max age days setting/lookup used for: bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/outbox.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `7`.

#### `OutboxError` — class (`src/ai_soc/soho/outbox.py:23`)

- **In plain English:** Bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `Outbox` — class (`src/ai_soc/soho/outbox.py:27`)

- **In plain English:** Bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** Constructor fields: `path` (str | Path), default `':memory:'`; `max_entries` (keyword-only) (int), default `MAX_ENTRIES`; `max_bytes` (keyword-only) (int), default `MAX_BYTES`.
- **Logic:** Bounded store-and-forward outbox; authenticated ack, loud gaps. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Outbox` holding the validated state, ready for its methods (listed separately below).

#### `Outbox.enqueue` — method (`src/ai_soc/soho/outbox.py:55`)

- **In plain English:** Bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** Arguments: `summary` (dict[str, Any]); `enqueued_utc` (str).
- **Logic:** Method of Outbox: Bounded store-and-forward outbox; authenticated ack, loud gaps. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Outbox.pending` — method (`src/ai_soc/soho/outbox.py:78`)

- **In plain English:** Bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** Arguments: `limit` (int), default `50`.
- **Logic:** Method of Outbox: Bounded store-and-forward outbox; authenticated ack, loud gaps. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `list[dict[str, Any]]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Outbox.ack` — method (`src/ai_soc/soho/outbox.py:94`)

- **In plain English:** Authenticated ack: injected Ed25519 verifier over canonical.
- **Expects:** Arguments: `message_id` (str); `signature` (bytes); `verify` (keyword-only) (Callable[[bytes, bytes], bool]).
- **Logic:** Authenticated ack: injected Ed25519 verifier over canonical ack bytes (Contract 11 exception; no hand-rolled crypto).
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Outbox.stats` — method (`src/ai_soc/soho/outbox.py:115`)

- **In plain English:** Bounded store-and-forward outbox; authenticated ack, loud gaps.
- **Expects:** No arguments.
- **Logic:** Method of Outbox: Bounded store-and-forward outbox; authenticated ack, loud gaps. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `dict[str, int]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/soho/recommendation.py`


#### `src/ai_soc/soho/recommendation.py` — module (`src/ai_soc/soho/recommendation.py:1`)

- **In plain English:** Tier 1 signed recommendation hints (Contract 8).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Tier 1 signed recommendation hints (Contract 8). Hint only: authenticated, host-bound, expiring, replay-resistant. Never authorises a block; local re-derivation from evidence is required downstream and is not performed/trusted here.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `FIELDS` — constant (`src/ai_soc/soho/recommendation.py:15`)

- **In plain English:** The fixed fields setting/lookup used for: signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/recommendation.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'rule_id', 'recommendation_id', 'evidence_event_ids', 'issued_at_utc', 'host_id', 'schema_version', 'signer_key_id', 'expires_at_utc'}`.

#### `MAX_TTL_SECONDS` — constant (`src/ai_soc/soho/recommendation.py:17`)

- **In plain English:** The fixed max ttl seconds setting/lookup used for: signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/recommendation.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `300`.

#### `MAX_SEEN` — constant (`src/ai_soc/soho/recommendation.py:18`)

- **In plain English:** The fixed max seen setting/lookup used for: signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/recommendation.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `4096`.

#### `Verifier` — constant (`src/ai_soc/soho/recommendation.py:22`)

- **In plain English:** The fixed verifier setting/lookup used for: signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/soho/recommendation.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'Callable[[str, bytes, bytes], bool]'`.

#### `RecommendationError` — class (`src/ai_soc/soho/recommendation.py:25`)

- **In plain English:** Signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `canonical_bytes` — function (`src/ai_soc/soho/recommendation.py:29`)

- **In plain English:** Signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** Arguments: `record` (dict[str, Any]).
- **Logic:** It serialises the record in one fixed, sorted form so the same content always produces the same bytes/hash, regardless of key order.
- **Output:** A value of type `bytes`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `RecommendationIntake` — class (`src/ai_soc/soho/recommendation.py:46`)

- **In plain English:** Signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** Constructor fields: `host_id` (str); `pinned_key_ids` (frozenset[str]); `verify` (Verifier | None), default `None`.
- **Logic:** Signed Tier 1 recommendation hints; recommend-only, replay-resistant. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `RecommendationIntake` holding the validated state, ready for its methods (listed separately below).

#### `RecommendationIntake.accept` — method (`src/ai_soc/soho/recommendation.py:52`)

- **In plain English:** Signed Tier 1 recommendation hints; recommend-only, replay-resistant.
- **Expects:** Arguments: `record` (Any); `signature` (bytes); `now` (keyword-only) (datetime).
- **Logic:** Method of RecommendationIntake: Signed Tier 1 recommendation hints; recommend-only, replay-resistant. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

## 4. Response safety: IPC, approvals, block lifecycle, peer identity and the dry-run simulator

This layer proves a block request is authentic, approved, bounded and reversible — before any real backend exists. The simulator exercises the whole path with zero firewall writes, including setup.


### `src/ai_soc/hardening/__init__.py`


#### `src/ai_soc/hardening/__init__.py` — module (`src/ai_soc/hardening/__init__.py:1`)

- **In plain English:** Module 5 hardening: IPC, lifecycle, approval, manifest, simulator.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Module 5 hardening: IPC, lifecycle, approval, manifest, simulator. Dry-run only: zero firewall writes (Contract 6/7/8/11).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

### `src/ai_soc/hardening/approval.py`


#### `src/ai_soc/hardening/approval.py` — module (`src/ai_soc/hardening/approval.py:1`)

- **In plain English:** Approval record (Contract 8): 60s, single-use, dual-clock.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Approval record (Contract 8): 60s, single-use, dual-clock (wall+monotonic+boot), bound to canonical action hash, and SIGNED. An approval_id alone is not authority (Claude full-source QA P0): minting requires an injected signer, consuming requires an injected verifier plus a pinned key_id, and an ApprovalGate records consumed ids so a copied/re-minted record with the same id cannot replay. Unsigned approvals (sign=None) can never be consumed. Real key custody (approver tier, Ed25519 pin) remains a VERIFY/deployment item; this module fails closed without it.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `ApprovalError` — class (`src/ai_soc/hardening/approval.py:22`)

- **In plain English:** 60s single-use dual-clock approvals; unsigned/unpinned refused.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `canonical_action` — function (`src/ai_soc/hardening/approval.py:33`)

- **In plain English:** 60s single-use dual-clock approvals; unsigned/unpinned refused.
- **Expects:** Arguments: `action` (dict).
- **Logic:** It serialises the record in one fixed, sorted form so the same content always produces the same bytes/hash, regardless of key order.
- **Output:** A value of type `bytes`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `action_hash` — function (`src/ai_soc/hardening/approval.py:56`)

- **In plain English:** 60s single-use dual-clock approvals; unsigned/unpinned refused.
- **Expects:** Arguments: `action` (dict).
- **Logic:** 60s single-use dual-clock approvals; unsigned/unpinned refused. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Approval` — class (`src/ai_soc/hardening/approval.py:61`)

- **In plain English:** 60s single-use dual-clock approvals; unsigned/unpinned refused.
- **Expects:** Constructor fields: `approval_id` (str); `hash` (str); `issued_wall` (float); `mono_deadline` (float); `boot_id` (str); `signer` (str); `key_id` (str); `signature` (bytes), default `b''`; `consumed` (bool), default `False`.
- **Logic:** 60s single-use dual-clock approvals; unsigned/unpinned refused. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Approval` holding the validated state, ready for its methods (listed separately below).

#### `Approval.consume` — method (`src/ai_soc/hardening/approval.py:72`)

- **In plain English:** Fail closed: no verifier / unpinned key / unsigned => False.
- **Expects:** Arguments: `action`; `wall` (keyword-only); `mono` (keyword-only); `boot_id` (keyword-only); `verify` (keyword-only) (Callable[[str, bytes, bytes], bool] | None), default `None`; `pinned_key_ids` (keyword-only) (frozenset[str] | None), default `None`.
- **Logic:** Fail closed: no verifier / unpinned key / unsigned => False.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `mint_approval` — function (`src/ai_soc/hardening/approval.py:108`)

- **In plain English:** sign(key_id, canonical_bytes) -> signature. Without a signer the.
- **Expects:** Arguments: `aid`; `action`; `wall` (keyword-only); `mono` (keyword-only); `boot_id` (keyword-only); `signer` (keyword-only); `key_id` (keyword-only); `sign` (keyword-only) (Callable[[str, bytes], bytes] | None), default `None`.
- **Logic:** sign(key_id, canonical_bytes) -> signature. Without a signer the record is unsigned and consume() will always refuse it.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `ApprovalGate` — class (`src/ai_soc/hardening/approval.py:130`)

- **In plain English:** Actuator-side consumed-id registry + pinned verifier.
- **Expects:** Constructor fields: `verify` (Callable[[str, bytes, bytes], bool] | None), default `None`; `pinned_key_ids` (frozenset[str]), default `frozenset()`.
- **Logic:** Actuator-side consumed-id registry + pinned verifier. In-memory here; deployment persists consumed ids in the actuator store (storage.ActuatorStore.consumed_approvals) so restarts do not resurrect approvals.
- **Output:** An instance of `ApprovalGate` holding the validated state, ready for its methods (listed separately below).

#### `ApprovalGate.consume` — method (`src/ai_soc/hardening/approval.py:140`)

- **In plain English:** 60s single-use dual-clock approvals; unsigned/unpinned refused.
- **Expects:** Arguments: `approval` (Approval); `action`; `wall` (keyword-only); `mono` (keyword-only); `boot_id` (keyword-only).
- **Logic:** Method of ApprovalGate: 60s single-use dual-clock approvals; unsigned/unpinned refused. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/hardening/ipc.py`


#### `src/ai_soc/hardening/ipc.py` — module (`src/ai_soc/hardening/ipc.py:1`)

- **In plain English:** Actuator IPC framing/gate (Contract 6): 4-byte BE length-prefixed.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Actuator IPC framing/gate (Contract 6): 4-byte BE length-prefixed bounded JSON <=16KiB, typed ops only, request_id replay returns the original receipt and never re-applies. No pickle/native serialisation.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `MAX_FRAME` — constant (`src/ai_soc/hardening/ipc.py:7`)

- **In plain English:** The fixed max frame setting/lookup used for: bounded length-prefixed JSON IPC framing and replay gate.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/ipc.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'16 * 1024'`.

#### `OPS` — constant (`src/ai_soc/hardening/ipc.py:8`)

- **In plain English:** The fixed ops setting/lookup used for: bounded length-prefixed JSON IPC framing and replay gate.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/ipc.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'STATUS', 'APPLY_CANDIDATE', 'REMOVE_BLOCK', 'DISABLE_AND_DRAIN'})"`.

#### `IpcError` — class (`src/ai_soc/hardening/ipc.py:9`)

- **In plain English:** Bounded length-prefixed JSON IPC framing and replay gate.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `encode_frame` — function (`src/ai_soc/hardening/ipc.py:16`)

- **In plain English:** Bounded length-prefixed JSON IPC framing and replay gate.
- **Expects:** Arguments: `obj` (dict).
- **Logic:** Bounded length-prefixed JSON IPC framing and replay gate. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `bytes`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `decode_frame` — function (`src/ai_soc/hardening/ipc.py:22`)

- **In plain English:** Bounded length-prefixed JSON IPC framing and replay gate.
- **Expects:** Arguments: `frame` (bytes).
- **Logic:** Bounded length-prefixed JSON IPC framing and replay gate. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `dict`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `IpcGate` — class (`src/ai_soc/hardening/ipc.py:53`)

- **In plain English:** Replay/idempotency gate; handler runs at most once per request_id.
- **Expects:** Constructor fields: no arguments.
- **Logic:** Replay/idempotency gate; handler runs at most once per request_id.
- **Output:** An instance of `IpcGate` holding the validated state, ready for its methods (listed separately below).

#### `IpcGate.handle` — method (`src/ai_soc/hardening/ipc.py:57`)

- **In plain English:** Bounded length-prefixed JSON IPC framing and replay gate.
- **Expects:** Arguments: `frame` (bytes); `handler`.
- **Logic:** Method of IpcGate: Bounded length-prefixed JSON IPC framing and replay gate. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

### `src/ai_soc/hardening/lifecycle.py`


#### `src/ai_soc/hardening/lifecycle.py` — module (`src/ai_soc/hardening/lifecycle.py:1`)

- **In plain English:** Block lifecycle invariants (Contract 7): TTL<=300 no renewal,.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Block lifecycle invariants (Contract 7): TTL<=300 no renewal, max 32 active REJECT-at-cap with alert (never evict — fixes Gemini evict draft), 600 blocked-seconds/peer (IPv6 /64) per rolling 24h, then 600s cooldown, dual-clock expiry, removal never gated (G5).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `MAX_TTL` — constant (`src/ai_soc/hardening/lifecycle.py:9`)

- **In plain English:** The fixed max ttl setting/lookup used for: block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/lifecycle.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `300`.

#### `MAX_ACTIVE` — constant (`src/ai_soc/hardening/lifecycle.py:9`)

- **In plain English:** The fixed max active setting/lookup used for: block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/lifecycle.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `32`.

#### `BUDGET` — constant (`src/ai_soc/hardening/lifecycle.py:9`)

- **In plain English:** The fixed budget setting/lookup used for: block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/lifecycle.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `600`.

#### `COOLDOWN` — constant (`src/ai_soc/hardening/lifecycle.py:9`)

- **In plain English:** The fixed cooldown setting/lookup used for: block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/lifecycle.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `600`.

#### `WINDOW` — constant (`src/ai_soc/hardening/lifecycle.py:9`)

- **In plain English:** The fixed window setting/lookup used for: block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/lifecycle.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `86400`.

#### `LifecycleError` — class (`src/ai_soc/hardening/lifecycle.py:10`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `Block` — class (`src/ai_soc/hardening/lifecycle.py:12`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** Constructor fields: `block_id` (str); `peer` (str); `wall_deadline` (float); `mono_deadline` (float); `boot_id` (str); `state` (str), default `'active'`.
- **Logic:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Block` holding the validated state, ready for its methods (listed separately below).

#### `peer_key` — function (`src/ai_soc/hardening/lifecycle.py:14`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** Arguments: `peer` (str).
- **Logic:** It strictly parses one single peer address and refuses protected, mapped, zoned, CIDR, multicast/broadcast/unspecified or metacharacter input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `Lifecycle` — class (`src/ai_soc/hardening/lifecycle.py:20`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** Constructor fields: `boot_id`, default `'boot-1'`; `mode` (keyword-only), default `'dry_run'`; `capability_flag` (keyword-only), default `None`.
- **Logic:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `Lifecycle` holding the validated state, ready for its methods (listed separately below).

#### `Lifecycle.apply` — method (`src/ai_soc/hardening/lifecycle.py:36`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** Arguments: `peer`; `ttl`; `wall` (keyword-only); `mono` (keyword-only).
- **Logic:** It validates the peer, lifetime and port strictly (protected/allowlisted/management addresses refused), then builds a dry-run plan object. It executes nothing.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `Lifecycle.remove` — method (`src/ai_soc/hardening/lifecycle.py:75`)

- **In plain English:** Never gated: no audit/storage/approval check (G5).
- **Expects:** Arguments: `block_id`; `wall` (keyword-only), default `0`.
- **Logic:** Never gated: no audit/storage/approval check (G5).
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `Lifecycle.drain` — method (`src/ai_soc/hardening/lifecycle.py:79`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** No arguments.
- **Logic:** Method of Lifecycle: Block lifecycle: TTL/budget/cooldown/cap, removal never gated. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `Lifecycle.expire_due` — method (`src/ai_soc/hardening/lifecycle.py:81`)

- **In plain English:** Block lifecycle: TTL/budget/cooldown/cap, removal never gated.
- **Expects:** Arguments: `wall` (keyword-only); `mono` (keyword-only); `boot_id` (keyword-only), default `None`.
- **Logic:** Method of Lifecycle: Block lifecycle: TTL/budget/cooldown/cap, removal never gated. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

### `src/ai_soc/hardening/manifest.py`


#### `src/ai_soc/hardening/manifest.py` — module (`src/ai_soc/hardening/manifest.py:1`)

- **In plain English:** Per-tag dependency/licence manifest (Contract 11, VERIFY V2).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Per-tag dependency/licence manifest (Contract 11, VERIFY V2). Optional GNU components keep their own licences — the manifest is NOT AGPL-only for everything; project code is AGPL-3.0-only. Entries key on exact tag+digest, not product. TheHive excluded unless cleared. An entry whose exact version/digest/licence has not been pinned against the shipped bytes is `status="unverified"`: it may be recorded as `external` (owner-installed, not redistributed) or `exclude`, but it may never be `ship`. The project itself is `pending-tag` until a signed release tag exists (V12); its digest is the git tree at that tag, recorded in the tag annotation, not self-referentially in this file.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `ALLOWED` — constant (`src/ai_soc/hardening/manifest.py:20`)

- **In plain English:** The fixed allowed setting/lookup used for: per-tag licence manifest validation; unverified never ships.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/manifest.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'AGPL-3.0-only', 'AGPL-3.0-or-later', 'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later', 'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later', 'Apache-2.0', 'BSD-2-C… (full value in code)`.

#### `UNVERIFIED_LICENCES` — constant (`src/ai_soc/hardening/manifest.py:31`)

- **In plain English:** The fixed unverified licences setting/lookup used for: per-tag licence manifest validation; unverified never ships.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/manifest.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'LicenseRef-Unverified'})"`.

#### `STATUSES` — constant (`src/ai_soc/hardening/manifest.py:32`)

- **In plain English:** The fixed statuses setting/lookup used for: per-tag licence manifest validation; unverified never ships.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/manifest.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'verified', 'unverified', 'pending-tag'})"`.

#### `ManifestError` — class (`src/ai_soc/hardening/manifest.py:36`)

- **In plain English:** Per-tag licence manifest validation; unverified never ships.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `ManifestEntry` — class (`src/ai_soc/hardening/manifest.py:41`)

- **In plain English:** Per-tag licence manifest validation; unverified never ships.
- **Expects:** Constructor fields: `name` (str); `tag` (str); `digest` (str); `interface` (str); `licence` (str); `redistribution` (str); `edition` (str), default `''`; `cleared` (bool), default `False`; `status` (str), default `'verified'`; `notes` (str), default `''`.
- **Logic:** Per-tag licence manifest validation; unverified never ships. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `ManifestEntry` holding the validated state, ready for its methods (listed separately below).

#### `validate_manifest` — function (`src/ai_soc/hardening/manifest.py:54`)

- **In plain English:** Per-tag licence manifest validation; unverified never ships.
- **Expects:** Arguments: `entries`; `release_tag` (keyword-only).
- **Logic:** It checks every required item on the checklist, collects each problem it finds (rather than stopping at the first), and treats missing, malformed or contradictory evidence as not proven.
- **Output:** A plain dictionary report (counts, states, problems/reasons and the flag/claim ceiling). Complete/valid here means human-review-ready only — it never flips a capability flag.

#### `load_manifest` — function (`src/ai_soc/hardening/manifest.py:120`)

- **In plain English:** Parse manifest JSON strictly. Returns (document, entries).
- **Expects:** Arguments: `text`.
- **Logic:** Parse manifest JSON strictly. Returns (document, entries).
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

### `src/ai_soc/hardening/peer_auth.py`


#### `src/ai_soc/hardening/peer_auth.py` — module (`src/ai_soc/hardening/peer_auth.py:1`)

- **In plain English:** V7 actuator IPC peer-auth policy (Contract 6), dry-run only.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V7 actuator IPC peer-auth policy (Contract 6), dry-run only. Pure policy: exact UID+GID (Unix) or exact SID (Windows) allowlists, deny by default, PID is diagnostic only and never authorises. Removal/drain use a separate allowlist and a finite dedicated rate bucket (G5): normal-lane floods cannot starve removal, but removal is never unlimited and is still authenticated -- "separate" never means unauthenticated. STATUS is likewise exact-allowlisted only; there is no unauthenticated status/health exception. With the capability off, STATUS and every other op fail closed. Capability gate: `cap.ipc.peer_auth` is OFF, so by default every decision denies and every platform adapter refuses. Passing `capability_verified=True` is a test/dry-run simulation seam only; it does not flip the registry flag and is not real-OS evidence. macOS/Windows adapters are unverified stubs that always refuse. No sockets are opened here except via an injected socket-like object in the Linux adapter, which is itself capability-gated.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `OPS` — constant (`src/ai_soc/hardening/peer_auth.py:28`)

- **In plain English:** The fixed ops setting/lookup used for: actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/peer_auth.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'STATUS', 'APPLY_CANDIDATE', 'REMOVE_BLOCK', 'DISABLE_AND_DRAIN'})"`.

#### `REMOVAL_OPS` — constant (`src/ai_soc/hardening/peer_auth.py:29`)

- **In plain English:** The fixed removal ops setting/lookup used for: actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/peer_auth.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'REMOVE_BLOCK', 'DISABLE_AND_DRAIN'})"`.

#### `ROLES` — constant (`src/ai_soc/hardening/peer_auth.py:30`)

- **In plain English:** The fixed roles setting/lookup used for: actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/peer_auth.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"frozenset({'policy', 'approver', 'removal'})"`.

#### `OP_ROLES` — constant (`src/ai_soc/hardening/peer_auth.py:34`)

- **In plain English:** The fixed op roles setting/lookup used for: actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/peer_auth.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"{'STATUS': frozenset({'policy', 'approver', 'removal'}), 'APPLY_CANDIDATE': frozenset({'policy'}), 'REMOVE_BLOCK': frozenset({'removal'}), 'DISABLE_AND_DRAIN': frozenset({'removal'})}"`.

#### `PeerAuthError` — class (`src/ai_soc/hardening/peer_auth.py:45`)

- **In plain English:** Malformed identity/allowlist/credential bytes.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** Malformed identity/allowlist/credential bytes.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `UnverifiedPlatformError` — class (`src/ai_soc/hardening/peer_auth.py:49`)

- **In plain English:** Platform peer-auth mechanism not proven; refuse (flag off).
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** Platform peer-auth mechanism not proven; refuse (flag off).
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `PeerIdentity` — class (`src/ai_soc/hardening/peer_auth.py:94`)

- **In plain English:** Kernel-reported peer identity. `pid` is diagnostic only.
- **Expects:** Constructor fields: `platform` (str); `uid` (int | None), default `None`; `gid` (int | None), default `None`; `sid` (str | None), default `None`; `pid` (int | None), default `None`; `mechanism` (str), default `'unknown'`.
- **Logic:** Kernel-reported peer identity. `pid` is diagnostic only. Unix `uid`/`gid` are the single kernel-reported credential pair captured at connect time (Linux SO_PEERCRED effective UID and effective/primary GID). Supplementary group memberships are neither conveyed by that credential nor consulted: an allowlist GID matches only if it equals this primary/effective GID exactly, never merely because the peer belongs to that group.
- **Output:** An instance of `PeerIdentity` holding the validated state, ready for its methods (listed separately below).

#### `PeerIdentity.key` — method (`src/ai_soc/hardening/peer_auth.py:130`)

- **In plain English:** Stable rate-limit/audit key; deliberately excludes PID.
- **Expects:** No arguments.
- **Logic:** Stable rate-limit/audit key; deliberately excludes PID.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `AllowlistEntry` — class (`src/ai_soc/hardening/peer_auth.py:138`)

- **In plain English:** One exact identity + role. No wildcards, no implicit root.
- **Expects:** Constructor fields: `role` (str); `uid` (int | None), default `None`; `gid` (int | None), default `None`; `sid` (str | None), default `None`; `allow_uid0` (bool), default `False`.
- **Logic:** One exact identity + role. No wildcards, no implicit root.
- **Output:** An instance of `AllowlistEntry` holding the validated state, ready for its methods (listed separately below).

#### `AllowlistEntry.matches` — method (`src/ai_soc/hardening/peer_auth.py:171`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `peer` (PeerIdentity).
- **Logic:** Method of AllowlistEntry: Actuator IPC peer-auth policy; deny-by-default, flag off. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PeerDecision` — class (`src/ai_soc/hardening/peer_auth.py:182`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Constructor fields: `allowed` (bool); `reason` (str); `op` (str); `peer_key` (str | None); `role` (str | None), default `None`; `pid_diagnostic` (int | None), default `None`.
- **Logic:** Actuator IPC peer-auth policy; deny-by-default, flag off. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `PeerDecision` holding the validated state, ready for its methods (listed separately below).

#### `PeerAuthPolicy` — class (`src/ai_soc/hardening/peer_auth.py:191`)

- **In plain English:** Deny-by-default exact-allowlist policy, capability-gated.
- **Expects:** Constructor fields: `entries`, default `()`; `capability_verified` (keyword-only) (bool), default `False`.
- **Logic:** Deny-by-default exact-allowlist policy, capability-gated.
- **Output:** An instance of `PeerAuthPolicy` holding the validated state, ready for its methods (listed separately below).

#### `PeerAuthPolicy.bind_session` — method (`src/ai_soc/hardening/peer_auth.py:204`)

- **In plain English:** Bind one immutable peer identity to one connection.
- **Expects:** Arguments: `peer`; `connection_id`.
- **Logic:** Bind one immutable peer identity to one connection. Binding does not authorise anything by itself: every request through the session re-runs `decide` (including the capability gate), so turning the capability off or revoking the allowlist entry after connect takes effect immediately.
- **Output:** A value of type `'PeerSession'`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PeerAuthPolicy.decide` — method (`src/ai_soc/hardening/peer_auth.py:218`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `peer`; `op`.
- **Logic:** It applies deny-by-default precedence and returns a decision with a reason; unknown or unproven inputs fail closed.
- **Output:** A value of type `PeerDecision`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PeerSession` — class (`src/ai_soc/hardening/peer_auth.py:239`)

- **In plain English:** Immutable connection binding: one peer, one connection id.
- **Expects:** Constructor fields: `policy` (PeerAuthPolicy); `peer` (PeerIdentity); `connection_id` (str).
- **Logic:** Immutable connection binding: one peer, one connection id. Frozen: the peer identity/connection cannot be swapped mid-session (a new identity requires a new connection and fresh peer-cred read). `authorize` rechecks capability + allowlist + role on every request; no decision is cached from connect time.
- **Output:** An instance of `PeerSession` holding the validated state, ready for its methods (listed separately below).

#### `PeerSession.authorize` — method (`src/ai_soc/hardening/peer_auth.py:252`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `op`.
- **Logic:** Method of PeerSession: Actuator IPC peer-auth policy; deny-by-default, flag off. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `PeerDecision`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PeerRateLimiter` — class (`src/ai_soc/hardening/peer_auth.py:256`)

- **In plain English:** Contract 6 caps: 4 conns, 120 frames/min, 20 APPLY/min, 5s idle.
- **Expects:** Constructor fields: no arguments.
- **Logic:** Contract 6 caps: 4 conns, 120 frames/min, 20 APPLY/min, 5s idle. REMOVE_BLOCK/DISABLE_AND_DRAIN use a finite dedicated bucket (reserved lane, G5): separate connection/frame caps that a normal-lane flood cannot consume, but bounded -- removal is not exempt from rate limiting altogether. PeerAuthPolicy still authenticates removal first. Time is caller-supplied monotonic seconds. Unknown ops are denied by the limiter too.
- **Output:** An instance of `PeerRateLimiter` holding the validated state, ready for its methods (listed separately below).

#### `PeerRateLimiter.open_connection` — method (`src/ai_soc/hardening/peer_auth.py:290`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `conn_id`; `peer_key`; `op`; `now`.
- **Logic:** Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PeerRateLimiter.close_connection` — method (`src/ai_soc/hardening/peer_auth.py:305`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `conn_id`.
- **Logic:** Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `PeerRateLimiter.expire_idle` — method (`src/ai_soc/hardening/peer_auth.py:308`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `now`.
- **Logic:** Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `PeerRateLimiter.allow_frame` — method (`src/ai_soc/hardening/peer_auth.py:316`)

- **In plain English:** Actuator IPC peer-auth policy; deny-by-default, flag off.
- **Expects:** Arguments: `peer_key`; `op`; `now`.
- **Logic:** Method of PeerRateLimiter: Actuator IPC peer-auth policy; deny-by-default, flag off. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `bool`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `linux_peer_from_so_peercred` — function (`src/ai_soc/hardening/peer_auth.py:343`)

- **In plain English:** Decode Linux SO_PEERCRED `struct ucred` bytes (validation only).
- **Expects:** Arguments: `data`; `capability_verified` (keyword-only) (bool), default `False`.
- **Logic:** Decode Linux SO_PEERCRED `struct ucred` bytes (validation only). Refuses while cap.ipc.peer_auth is off. Even when simulated on, this proves only byte decoding -- not socket ownership/modes, wrong-uid refusal on a live socket, or any exact-build claim.
- **Output:** A value of type `PeerIdentity`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `linux_peer_from_socket` — function (`src/ai_soc/hardening/peer_auth.py:363`)

- **In plain English:** Read SO_PEERCRED from an injected connected Unix socket object.
- **Expects:** Arguments: `sock`; `capability_verified` (keyword-only) (bool), default `False`.
- **Logic:** Read SO_PEERCRED from an injected connected Unix socket object.
- **Output:** A value of type `PeerIdentity`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `macos_peer_identity` — function (`src/ai_soc/hardening/peer_auth.py:378`)

- **In plain English:** Unconditional deny: getpeereid evidence unproven in stdlib.
- **Expects:** Arguments: `*args` (extra positional values); `**kwargs` (extra keyword values).
- **Logic:** Unconditional deny: getpeereid evidence unproven in stdlib. No argument (including capability_verified=True) enables this stub; only a future proven adapter may replace it.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `windows_peer_identity` — function (`src/ai_soc/hardening/peer_auth.py:387`)

- **In plain English:** Unconditional deny: pipe/DACL/remote-reject unproven in stdlib.
- **Expects:** Arguments: `*args` (extra positional values); `**kwargs` (extra keyword values).
- **Logic:** Unconditional deny: pipe/DACL/remote-reject unproven in stdlib. No argument (including capability_verified=True) enables this stub; only a future proven adapter may replace it.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

### `src/ai_soc/hardening/simulator.py`


#### `src/ai_soc/hardening/simulator.py` — module (`src/ai_soc/hardening/simulator.py:1`)

- **In plain English:** Dry-run simulator (G2): exercises IPC+lifecycle+approval with.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Dry-run simulator (G2): exercises IPC+lifecycle+approval with ZERO firewall writes — including setup. firewall_writes stays empty. Actuator-side recheck (Claude full-source QA P0): the handler does not trust the frame or the caller. It rebuilds the candidate from the decoded frame, re-runs policy.decide (protected/allowlist/ admin-lockout/health/VERIFY flags), checks host + config/capability generations + TTL ceiling, re-derives evidence when a validator is injected, and consumes a SIGNED approval through ApprovalGate when one is presented. A bare approval_id string is never authority.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `DryRunSimulator` — class (`src/ai_soc/hardening/simulator.py:24`)

- **In plain English:** Dry-run IPC+lifecycle+approval simulator; zero firewall writes.
- **Expects:** Constructor fields: `boot_id`, default `'boot-1'`; `cfg` (keyword-only), default `None`; `host_id` (keyword-only), default `'h1'`; `admin_lockout_ips` (keyword-only), default `frozenset()`; `own_ips` (keyword-only), default `frozenset()`; `source_healthy` (keyword-only), default `True`; `approval_gate` (keyword-only), default `None`; `evidence_validator` (keyword-only) (Callable[[tuple], bool] | None), default `None`; `required_capabilities` (keyword-only), default `()`.
- **Logic:** Dry-run IPC+lifecycle+approval simulator; zero firewall writes. It holds the named state in one validated object so invalid combinations are rejected at construction instead of spreading through the code.
- **Output:** An instance of `DryRunSimulator` holding the validated state, ready for its methods (listed separately below).

#### `DryRunSimulator.register_approval` — method (`src/ai_soc/hardening/simulator.py:43`)

- **In plain English:** Dry-run IPC+lifecycle+approval simulator; zero firewall writes.
- **Expects:** Arguments: `approval` (Approval).
- **Logic:** Method of DryRunSimulator: Dry-run IPC+lifecycle+approval simulator; zero firewall writes. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `DryRunSimulator.apply_candidate` — method (`src/ai_soc/hardening/simulator.py:48`)

- **In plain English:** Dry-run IPC+lifecycle+approval simulator; zero firewall writes.
- **Expects:** Arguments: `peer`; `ttl`; `wall` (keyword-only); `mono` (keyword-only); `request_id` (keyword-only); `approval` (keyword-only) (Approval | None), default `None`; `local_port` (keyword-only), default `22`; `rule_id` (keyword-only), default `'auth-failed-burst'`; `evidence_event_ids` (keyword-only), default `('e1',)`; `config_generation` (keyword-only), default `None`; `capability_generation` (keyword-only), default `1`.
- **Logic:** It validates the peer, lifetime and port strictly (protected/allowlisted/management addresses refused), then builds a dry-run plan object. It executes nothing.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `DryRunSimulator.remove` — method (`src/ai_soc/hardening/simulator.py:114`)

- **In plain English:** Dry-run IPC+lifecycle+approval simulator; zero firewall writes.
- **Expects:** Arguments: `block_id`.
- **Logic:** It plans/performs removal of exactly the named own item. Removal is never gated on capability flags, audit or approval (invariant G5), so rollback always works.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

## 5. Linux firewall plan builders (nftables, firewalld, UFW)

These build command plans as data (argv tuples), never shell strings, and execute nothing. Enforce-mode plans are refused while the backend flag is off. Removal/rollback plans are always available and only ever name this agent's own rules.


### `src/ai_soc/hardening/firewalld_plan.py`


#### `src/ai_soc/hardening/firewalld_plan.py` — module (`src/ai_soc/hardening/firewalld_plan.py:1`)

- **In plain English:** V9 firewalld command-plan builder: argv data only, no execution.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V9 firewalld command-plan builder: argv data only, no execution. Runtime-only by construction: `--permanent` is forbidden in every plan, so agent rules never persist across reboot and a firewalld reload drops (never resurrects) them -- the executor must detect that loss via the query/reconcile plans, not silently re-apply. One single-peer rich rule in the default zone with a native `--timeout` (1-300s), exact argv `firewall-cmd --add-rich-rule=<rule> --timeout=<seconds>` (no `--zone` token: the default zone is implicit, never caller input). Default-zone gate (executor/VM VERIFY, documented here because the pure planner cannot observe host state): before any apply the executor must run the setup queries (`--state`, `--get-default-zone`, `--get-active-zones`, `--list-rich-rules`) and prove the default zone is an active zone carrying the protected service's interface/source traffic. If the default zone is not active, the service sits in another zone, or that cannot be proven, the executor must refuse and this backend stays NO-GO -- it must never guess a `--zone`. Re-check after reload/interface/zone changes; a changed default zone invalidates prior qualification until re-proven. Enforce plans are refused while `cap.linux.firewalld_ufw_enforce` is off (VERIFY V9, firewalld separately from UFW). Removal/rollback planning is never capability-gated (Contract 7; a Gemini QA suggestion to gate removal was rejected), but executes nothing here. Every plan is dry-run data (`executes=False`).
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `setup_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:54`)

- **In plain English:** Read-only preconditions only; firewalld needs no agent setup.
- **Expects:** Arguments: `mode` (keyword-only), default `'dry_run'`.
- **Logic:** Read-only preconditions only; firewalld needs no agent setup.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `apply_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:63`)

- **In plain English:** firewalld argv plan builder; runtime-only timeout, never executes.
- **Expects:** Arguments: `peer_value`; `ttl_value`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** It validates the peer, lifetime and port strictly (protected/allowlisted/management addresses refused), then builds a dry-run plan object. It executes nothing.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `refresh_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:74`)

- **In plain English:** Refresh = remove-then-add; re-adding may not extend the timeout.
- **Expects:** Arguments: `peer_value`; `ttl_value`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** Refresh = remove-then-add; re-adding may not extend the timeout. Planner does not authorise renewal (lifecycle/policy re-derives).
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `remove_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:91`)

- **In plain English:** firewalld argv plan builder; runtime-only timeout, never executes.
- **Expects:** Arguments: `peer_value`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** It plans/performs removal of exactly the named own item. Removal is never gated on capability flags, audit or approval (invariant G5), so rollback always works.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `verify_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:102`)

- **In plain English:** firewalld argv plan builder; runtime-only timeout, never executes.
- **Expects:** No arguments.
- **Logic:** It returns read-only checks an executor/operator would run to read back live state and compare it with trusted records.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `query_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:106`)

- **In plain English:** Exact read-only query for one own rich rule (default zone).
- **Expects:** Arguments: `peer_value`; `port` (keyword-only), default `None`; `extra_protected` (keyword-only), default `()`.
- **Logic:** Exact read-only query for one own rich rule (default zone). `firewall-cmd --query-rich-rule=<exact rule>` -- no timeout, no zone token. The executor uses the exit status to reconcile recorded blocks against live runtime state (e.g. after a reload dropped them); a missing rule is reported, never silently re-applied. Query planning is never capability-gated.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `reconcile_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:121`)

- **In plain English:** Pure query-reconcile plans for recorded peers, de-duplicated.
- **Expects:** Arguments: `peers`, default `()`; `port` (keyword-only), default `None`.
- **Logic:** Pure query-reconcile plans for recorded peers, de-duplicated. One exact :func:`query_plan` per distinct recorded peer, for the executor to compare trusted records with live runtime rules after reload/reboot/zone change. Produces no apply/remove plans: loss detection must surface to lifecycle/policy, which re-derives evidence before any re-apply. Empty record = no plans. Never capability-gated; executes nothing.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `rollback_plan` — function (`src/ai_soc/hardening/firewalld_plan.py:142`)

- **In plain English:** Remove each named own rich rule; never reload/permanent/wipe.
- **Expects:** Arguments: `peers`, default `()`; `port` (keyword-only), default `None`.
- **Logic:** Remove each named own rich rule; never reload/permanent/wipe. `peers` comes from the actuator's trusted records (or exact-form matching of `--list-rich-rules` output), never from log text. Empty means nothing of ours is recorded: no plans, no broad wipe.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

### `src/ai_soc/hardening/linux_fw_plan.py`


#### `src/ai_soc/hardening/linux_fw_plan.py` — module (`src/ai_soc/hardening/linux_fw_plan.py:1`)

- **In plain English:** V9 shared plan type for firewalld/UFW builders: argv data only.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V9 shared plan type for firewalld/UFW builders: argv data only. Neither backend module executes anything. A plan is an argv tuple for a future, separately authorised executor (never a shell string). Peer/TTL/ port validation is reused from the V8 nftables planner so protected, mapped, zone-id, CIDR, multicast/broadcast and leading-dash inputs are refused identically on every Linux backend. Forbidden in every plan (constructor-enforced): permanent/persistent writes, reload/reset/disable/flush/panic operations that could wipe or resurrect rules outside the agent's own single-peer rules.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `MAX_TTL` — constant (`src/ai_soc/hardening/linux_fw_plan.py:24`)

- **In plain English:** The fixed max ttl setting/lookup used for: shared non-executing firewalld/UFW plan type and validation.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/linux_fw_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `300`.

#### `FLAG` — constant (`src/ai_soc/hardening/linux_fw_plan.py:25`)

- **In plain English:** The fixed flag setting/lookup used for: shared non-executing firewalld/UFW plan type and validation.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/linux_fw_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'cap.linux.firewalld_ufw_enforce'`.

#### `FwPlanError` — class (`src/ai_soc/hardening/linux_fw_plan.py:37`)

- **In plain English:** Shared non-executing firewalld/UFW plan type and validation.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `FwCommandPlan` — class (`src/ai_soc/hardening/linux_fw_plan.py:42`)

- **In plain English:** One non-executing argv plan for exactly one backend.
- **Expects:** Constructor fields: `backend` (str); `purpose` (str); `argv` (tuple); `dry_run` (bool), default `True`; `executes` (bool), default `False`; `on_error` (str), default `'fail'`; `supervised_expiry_seconds` (Optional[int]), default `None`; `requires_supervised_expiry` (bool), default `False`.
- **Logic:** One non-executing argv plan for exactly one backend. `supervised_expiry_seconds`/`requires_supervised_expiry` mark backends with no native TTL (UFW): the executor/actuator must persist and supervise removal by that deadline (incl. boot cleanup) before any apply; the planner itself schedules and executes nothing.
- **Output:** An instance of `FwCommandPlan` holding the validated state, ready for its methods (listed separately below).

#### `peer` — function (`src/ai_soc/hardening/linux_fw_plan.py:89`)

- **In plain English:** V8 strict single-peer validation, re-raised as FwPlanError.
- **Expects:** Arguments: `value`; `extra_protected`, default `()`.
- **Logic:** V8 strict single-peer validation, re-raised as FwPlanError.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `ttl` — function (`src/ai_soc/hardening/linux_fw_plan.py:97`)

- **In plain English:** Shared non-executing firewalld/UFW plan type and validation.
- **Expects:** Arguments: `value`.
- **Logic:** It accepts only a whole-number lifetime within the invariant ceiling (1–300 seconds); anything else is refused.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `port` — function (`src/ai_soc/hardening/linux_fw_plan.py:104`)

- **In plain English:** Shared non-executing firewalld/UFW plan type and validation.
- **Expects:** Arguments: `value`.
- **Logic:** It accepts only a valid TCP port (or none, meaning the whole peer); anything else is refused.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `gate` — function (`src/ai_soc/hardening/linux_fw_plan.py:111`)

- **In plain English:** Enforce plans refused while the V9 flag is off (each backend.
- **Expects:** Arguments: `mode`.
- **Logic:** Enforce plans refused while the V9 flag is off (each backend separately; one backend passing never qualifies the other).
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

### `src/ai_soc/hardening/nftables_plan.py`


#### `src/ai_soc/hardening/nftables_plan.py` — module (`src/ai_soc/hardening/nftables_plan.py:1`)

- **In plain English:** V8 nftables command-plan builder: argv/payload data only, no execution.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V8 nftables command-plan builder: argv/payload data only, no execution. The planner never imports subprocess/os execution helpers and never runs nft. Mutating setup/apply/remove/refresh operations are represented as a single atomic `nft -f -` transaction plan: argv is a tuple and the nft syntax is carried separately as `stdin_payload` for a future, separately authorised executor to feed on stdin (never through a shell). Table/set/chain names are hard-coded constants, never caller input. `flush ruleset` (and any `flush` token) is forbidden in every plan. Enforce plans are refused while `cap.linux.nftables_enforce` is off (VERIFY V8); removal/rollback planning is never capability-gated (G5), but this module still executes nothing.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `FAMILY` — constant (`src/ai_soc/hardening/nftables_plan.py:23`)

- **In plain English:** The fixed family setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'inet'`.

#### `TABLE` — constant (`src/ai_soc/hardening/nftables_plan.py:24`)

- **In plain English:** The fixed table setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'ai_soc'`.

#### `SET4` — constant (`src/ai_soc/hardening/nftables_plan.py:25`)

- **In plain English:** The fixed set4 setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'blocked4'`.

#### `SET6` — constant (`src/ai_soc/hardening/nftables_plan.py:26`)

- **In plain English:** The fixed set6 setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'blocked6'`.

#### `CHAIN` — constant (`src/ai_soc/hardening/nftables_plan.py:27`)

- **In plain English:** The fixed chain setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'input_guard'`.

#### `MAX_TTL` — constant (`src/ai_soc/hardening/nftables_plan.py:28`)

- **In plain English:** The fixed max ttl setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `300`.

#### `NftPlanError` — class (`src/ai_soc/hardening/nftables_plan.py:38`)

- **In plain English:** nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** Constructor fields: no public constructor fields (create it, then use its methods).
- **Logic:** It carries a short machine-readable reason code for a refusal, so callers can log/branch on the reason instead of parsing prose.
- **Output:** An exception object carrying the reason code; callers catch it and fail closed.

#### `CommandPlan` — class (`src/ai_soc/hardening/nftables_plan.py:43`)

- **In plain English:** One non-executing plan: argv tuple plus optional stdin payload.
- **Expects:** Constructor fields: `purpose` (str); `argv` (tuple); `stdin_payload` (Optional[str]), default `None`; `dry_run` (bool), default `True`; `executes` (bool), default `False`; `on_error` (str), default `'fail'`.
- **Logic:** One non-executing plan: argv tuple plus optional stdin payload. `executes` is always False; there is intentionally no render-to-shell helper. `on_error` is executor metadata (e.g. ENOENT is a no-op for the delete half of a TTL refresh), not something this module acts on.
- **Output:** An instance of `CommandPlan` holding the validated state, ready for its methods (listed separately below).

#### `validate_peer` — constant (`src/ai_soc/hardening/nftables_plan.py:163`)

- **In plain English:** The fixed validate peer setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'_peer'`.

#### `validate_ttl` — constant (`src/ai_soc/hardening/nftables_plan.py:164`)

- **In plain English:** The fixed validate ttl setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'_ttl'`.

#### `validate_port` — constant (`src/ai_soc/hardening/nftables_plan.py:165`)

- **In plain English:** The fixed validate port setting/lookup used for: nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/nftables_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'_port'`.

#### `setup_plan` — function (`src/ai_soc/hardening/nftables_plan.py:194`)

- **In plain English:** One atomic setup transaction (separate v4/v6 interval+timeout sets).
- **Expects:** Arguments: `mode` (keyword-only), default `'dry_run'`.
- **Logic:** One atomic setup transaction (separate v4/v6 interval+timeout sets).
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `apply_plan` — function (`src/ai_soc/hardening/nftables_plan.py:204`)

- **In plain English:** nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** Arguments: `peer`; `ttl`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** It validates the peer, lifetime and port strictly (protected/allowlisted/management addresses refused), then builds a dry-run plan object. It executes nothing.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `refresh_plan` — function (`src/ai_soc/hardening/nftables_plan.py:214`)

- **In plain English:** TTL refresh = delete-then-add, delete ENOENT is a no-op.
- **Expects:** Arguments: `peer`; `ttl`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** TTL refresh = delete-then-add, delete ENOENT is a no-op. nftables does not reliably extend an existing timed element in place, so refresh is planned as two atomic transactions. This planner does not authorise renewal: budget/cooldown/evidence re-derivation remains the lifecycle/policy layer's job before any executor runs these.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `remove_plan` — function (`src/ai_soc/hardening/nftables_plan.py:236`)

- **In plain English:** nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** Arguments: `peer`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** It plans/performs removal of exactly the named own item. Removal is never gated on capability flags, audit or approval (invariant G5), so rollback always works.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `verify_plan` — function (`src/ai_soc/hardening/nftables_plan.py:247`)

- **In plain English:** nftables argv/stdin plan builder; own table, never executes/flushes.
- **Expects:** No arguments.
- **Logic:** It returns read-only checks an executor/operator would run to read back live state and compare it with trusted records.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `rollback_plan` — function (`src/ai_soc/hardening/nftables_plan.py:255`)

- **In plain English:** Destroy agent-owned table only; never flush ruleset.
- **Expects:** No arguments.
- **Logic:** Destroy agent-owned table only; never flush ruleset. `destroy` is the idempotent teardown (no error if the table is already absent on nftables versions that support it -- VM VERIFY must confirm for the exact build).
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `check_plan` — function (`src/ai_soc/hardening/nftables_plan.py:267`)

- **In plain English:** Syntax-check the setup payload without applying it (nft -c -f -).
- **Expects:** Arguments: `mode` (keyword-only), default `'dry_run'`.
- **Logic:** Syntax-check the setup payload without applying it (nft -c -f -).
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

### `src/ai_soc/hardening/ufw_plan.py`


#### `src/ai_soc/hardening/ufw_plan.py` — module (`src/ai_soc/hardening/ufw_plan.py:1`)

- **In plain English:** V9 UFW command-plan builder: argv data only, no execution.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V9 UFW command-plan builder: argv data only, no execution. UFW has **no native TTL/expiry** and its rules **persist across reboot**. Every apply plan therefore carries `requires_supervised_expiry=True` with the deadline in seconds: a future actuator must persist the removal intent and guarantee supervised expiry (watchdog + boot cleanup before the block can outlive its deadline, incl. agent death) *before* applying, or this backend stays NO-GO. The planner schedules and executes nothing. Persist-before-apply contract for the future actuator: build a :class:`LeaseRecord`, durably persist it (fsync / committed transaction) *before* executing the apply plan, and only then apply. On boot/startup and on every watchdog tick, run :func:`reconcile_plan` over the persisted leases *before* accepting new applies, so an overdue lease left by a crash/reboot is removed first. A lease whose apply may or may not have happened is safe: removal is delete-by-exact-specification with ENOENT as a no-op. Rules are single-peer, inserted at position 1 so an earlier broad allow cannot shadow the deny, tagged with a deterministic unique comment that includes the peer (and service port, or `any`): `ai-soc-owned:<peer>:<port|any>`. Delete/refresh/rollback plans carry the exact rule specification *and* that exact comment, so an operator's own identical deny rule (no/different comment) is never the one deleted. `reset`/`disable`/`reload`/`allow`/ `--force` are forbidden in every plan; removal deletes by exact rule specification (never by shifting rule number). Removal is **never capability-gated** (Contract 7): a Gemini QA suggestion to gate removal behind the enforce flag was rejected -- expiry/rollback/break-glass must keep working with the flag off, the agent degraded, or the backend disqualified. IPv6 peers additionally require UFW IPv6 enabled on the exact build (verify step), else NO-GO for v6.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `COMMENT` — constant (`src/ai_soc/hardening/ufw_plan.py:51`)

- **In plain English:** The fixed comment setting/lookup used for: uFW argv plan builder + supervised-expiry lease; never executes.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/hardening/ufw_plan.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'ai-soc-owned'`.

#### `comment_for` — function (`src/ai_soc/hardening/ufw_plan.py:54`)

- **In plain English:** Deterministic unique own-rule comment including the peer.
- **Expects:** Arguments: `peer_value`; `port`, default `None`.
- **Logic:** Deterministic unique own-rule comment including the peer.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `setup_plan` — function (`src/ai_soc/hardening/ufw_plan.py:77`)

- **In plain English:** Read-only preconditions only; never enable/disable/reset UFW.
- **Expects:** Arguments: `mode` (keyword-only), default `'dry_run'`.
- **Logic:** Read-only preconditions only; never enable/disable/reset UFW.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `apply_plan` — function (`src/ai_soc/hardening/ufw_plan.py:84`)

- **In plain English:** UFW argv plan builder + supervised-expiry lease; never executes.
- **Expects:** Arguments: `peer_value`; `ttl_value`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** It validates the peer, lifetime and port strictly (protected/allowlisted/management addresses refused), then builds a dry-run plan object. It executes nothing.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `refresh_plan` — function (`src/ai_soc/hardening/ufw_plan.py:95`)

- **In plain English:** Refresh = delete-then-insert with a new supervised deadline.
- **Expects:** Arguments: `peer_value`; `ttl_value`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** Refresh = delete-then-insert with a new supervised deadline. Planner does not authorise renewal (lifecycle/policy re-derives). The replacement lease must be persisted before the insert runs.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `remove_plan` — function (`src/ai_soc/hardening/ufw_plan.py:113`)

- **In plain English:** UFW argv plan builder + supervised-expiry lease; never executes.
- **Expects:** Arguments: `peer_value`; `port` (keyword-only), default `None`; `mode` (keyword-only), default `'dry_run'`; `extra_protected` (keyword-only), default `()`.
- **Logic:** It plans/performs removal of exactly the named own item. Removal is never gated on capability flags, audit or approval (invariant G5), so rollback always works.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `verify_plan` — function (`src/ai_soc/hardening/ufw_plan.py:124`)

- **In plain English:** UFW argv plan builder + supervised-expiry lease; never executes.
- **Expects:** No arguments.
- **Logic:** It returns read-only checks an executor/operator would run to read back live state and compare it with trusted records.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `rollback_plan` — function (`src/ai_soc/hardening/ufw_plan.py:128`)

- **In plain English:** Delete each named own deny rule; never reset/disable/reload.
- **Expects:** Arguments: `peers`, default `()`; `port` (keyword-only), default `None`.
- **Logic:** Delete each named own deny rule; never reset/disable/reload. `peers` comes from the actuator's trusted records (or rules carrying an `ai-soc-owned:<peer>:<port>` comment), never from log text. Empty means nothing of ours is recorded: no plans, no broad wipe. Duplicate peers are de-duplicated.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

#### `LeaseRecord` — class (`src/ai_soc/hardening/ufw_plan.py:150`)

- **In plain English:** Persisted supervised-expiry lease for one UFW deny rule.
- **Expects:** Constructor fields: `peer` (str); `expires_at` (float); `port` (Optional[int]), default `None`; `comment` (str), default `''`.
- **Logic:** Persisted supervised-expiry lease for one UFW deny rule. Pure data: the future actuator persists this record durably *before* executing the apply plan (persist-before-apply), so a crash between firewall write and result recording still leaves an overdue lease that boot/watchdog reconciliation removes. `expires_at` is wall-clock epoch seconds (the deadline that must survive reboot); the actuator additionally tracks a monotonic deadline in-process and removes on whichever fires first. Construction validates peer/port/comment consistency, so a tampered or mismatched record fails closed instead of deleting some other rule.
- **Output:** An instance of `LeaseRecord` holding the validated state, ready for its methods (listed separately below).

#### `LeaseRecord.from_apply` — method (`src/ai_soc/hardening/ufw_plan.py:186`)

- **In plain English:** Lease for an apply plan: deadline = `now` + TTL seconds.
- **Expects:** Arguments: `peer_value`; `ttl_value`; `now` (keyword-only); `port` (keyword-only), default `None`; `extra_protected` (keyword-only), default `()`.
- **Logic:** Lease for an apply plan: deadline = `now` + TTL seconds.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `LeaseRecord.key` — method (`src/ai_soc/hardening/ufw_plan.py:198`)

- **In plain English:** De-duplication identity: one lease per peer+port rule.
- **Expects:** No arguments.
- **Logic:** De-duplication identity: one lease per peer+port rule.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `reconcile_plan` — function (`src/ai_soc/hardening/ufw_plan.py:203`)

- **In plain English:** Pure reconcile planner over persisted leases.
- **Expects:** Arguments: `leases`; `now` (keyword-only).
- **Logic:** Pure reconcile planner over persisted leases. Returns delete-by-exact-spec+comment plans for every *overdue* lease (`expires_at <= now`), de-duplicated by peer+port keeping the earliest deadline. Live leases produce no plans (never silently re-applied). Removal planning is never capability-gated, and every returned plan is dry-run data (`executes=False`) for the actuator/watchdog to run first on boot and on each tick. Malformed lease entries fail closed.
- **Output:** One plan object (argv tuple plus metadata, `dry_run=True`, `executes=False`). Nothing is executed; a future separately-authorised executor would be needed to run it.

## 6. Evidence probes: proving (or disproving) platform claims

Probes analyse evidence you supply and say, honestly, whether a capability claim is proven for one exact build. Their answer today is always flags-stay-off / monitor-only; a complete checklist means ready for human review, never an automatic flag flip.


### `src/ai_soc/probes/__init__.py`


#### `src/ai_soc/probes/__init__.py` — module (`src/ai_soc/probes/__init__.py:1`)

- **In plain English:** Read-only VERIFY probe harnesses. Probes gather evidence; they never.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Read-only VERIFY probe harnesses. Probes gather evidence; they never flip capability flags and never change host state.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

### `src/ai_soc/probes/linux_evidence.py`


#### `src/ai_soc/probes/linux_evidence.py` — module (`src/ai_soc/probes/linux_evidence.py:1`)

- **In plain English:** V5/V6 Linux evidence analysis (pure, read-only).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V5/V6 Linux evidence analysis (pure, read-only). V5 cap.linux.journal_unforgeable: classify journald records by whether identity fields are trusted (underscore-prefixed, set by journald) vs sender-controlled (MESSAGE, SYSLOG_IDENTIFIER). Peer IP exists only in MESSAGE text today, so no record can be block-eligible; this probe quantifies forgery indicators instead of claiming otherwise. V6 cap.linux.auditd_coverage: classify audit records by P0 signal, addr= provenance (producer-reported -> inferred), and lost-counter visibility from `auditctl -s` text supplied by the operator. Output is an evidence dict (JSON-serialisable). Flags stay off; a "candidate" verdict means evidence is ready for human review on the exact build, never an automatic flag flip.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `TRUSTED_FIELDS` — constant (`src/ai_soc/probes/linux_evidence.py:25`)

- **In plain English:** The fixed trusted fields setting/lookup used for: linux journal/audit evidence analysis; flags stay off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/linux_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('_COMM', '_PID', '_UID', '_GID', '_TRANSPORT', '_BOOT_ID', '_MACHINE_ID', '_SYSTEMD_UNIT')`.

#### `SENDER_FIELDS` — constant (`src/ai_soc/probes/linux_evidence.py:27`)

- **In plain English:** The fixed sender fields setting/lookup used for: linux journal/audit evidence analysis; flags stay off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/linux_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('MESSAGE', 'SYSLOG_IDENTIFIER', 'PRIORITY')`.

#### `P0_AUDIT_TYPES` — constant (`src/ai_soc/probes/linux_evidence.py:28`)

- **In plain English:** The fixed p0 audit types setting/lookup used for: linux journal/audit evidence analysis; flags stay off.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/linux_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('USER_LOGIN', 'USER_AUTH', 'EXECVE', 'CONFIG_CHANGE', 'DAEMON_START', 'DAEMON_END', 'SYSCALL', 'PATH')`.

#### `analyze_journal_record` — function (`src/ai_soc/probes/linux_evidence.py:33`)

- **In plain English:** Linux journal/audit evidence analysis; flags stay off.
- **Expects:** Arguments: `rec` (Any).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_journal` — function (`src/ai_soc/probes/linux_evidence.py:62`)

- **In plain English:** Linux journal/audit evidence analysis; flags stay off.
- **Expects:** Arguments: `records` (Iterable[Any]).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_audit_lines` — function (`src/ai_soc/probes/linux_evidence.py:78`)

- **In plain English:** Linux journal/audit evidence analysis; flags stay off.
- **Expects:** Arguments: `lines` (Iterable[str]).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_auditctl_status` — function (`src/ai_soc/probes/linux_evidence.py:103`)

- **In plain English:** Parse operator-supplied `auditctl -s` output (never runs it).
- **Expects:** Arguments: `text` (str).
- **Logic:** Parse operator-supplied `auditctl -s` output (never runs it).
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `build_evidence` — function (`src/ai_soc/probes/linux_evidence.py:117`)

- **In plain English:** Linux journal/audit evidence analysis; flags stay off.
- **Expects:** Arguments: `journal_records` (keyword-only), default `()`; `audit_lines` (keyword-only), default `()`; `auditctl_status_text` (keyword-only) (str), default `''`; `build_id` (keyword-only) (str), default `'unspecified'`.
- **Logic:** It assembles the result only from allowlisted/validated pieces, in a fixed shape, so downstream code never has to trust free-form input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/probes/macos_coverage.py`


#### `src/ai_soc/probes/macos_coverage.py` — module (`src/ai_soc/probes/macos_coverage.py:1`)

- **In plain English:** V10/V3 macOS coverage + Endpoint Security readiness (pure).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V10/V3 macOS coverage + Endpoint Security readiness (pure). V10 cap.macos.monitor_coverage: analyse operator-supplied samples and inventories. Every signal stays `partial` or `unsupported` here: Unified Log dynamic strings may be redacted/absent, eslogger is not an app proof source, persistence is per-user, listener snapshots miss short-lived sockets, and outbound process attribution is a named gap. Nothing is block-eligible; macOS has no enforcement path in v1 (no pf). V3 cap.macos.endpoint_security: validate an evidence checklist for a signed, entitled Endpoint Security system-extension helper. A complete checklist only means "ready for human review on the exact build"; it never flips the flag and never enables blocking.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `REDACTED` — constant (`src/ai_soc/probes/macos_coverage.py:23`)

- **In plain English:** The fixed redacted setting/lookup used for: macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/macos_coverage.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('<private>', '<redacted>', '<mask.hash:*>')`.

#### `PERSISTENCE_KINDS` — constant (`src/ai_soc/probes/macos_coverage.py:25`)

- **In plain English:** The fixed persistence kinds setting/lookup used for: macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/macos_coverage.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('launch_agent', 'launch_daemon', 'login_item', 'background_item')`.

#### `ES_REQUIRED` — constant (`src/ai_soc/probes/macos_coverage.py:27`)

- **In plain English:** The fixed es required setting/lookup used for: macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/macos_coverage.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('entitlement_grant', 'team_id', 'bundle_id', 'signing_identity', 'notarisation_record', 'system_extension', 'tcc_fda_consent_flow', 'helper_source_in_manifest', 'macos_builds_tested', 'event_types', 'loss_counters', 're… (full value in code)`.

#### `INERTNESS` — constant (`src/ai_soc/probes/macos_coverage.py:36`)

- **In plain English:** The fixed inertness setting/lookup used for: macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/macos_coverage.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'pure_analysis': True, 'spawns_processes': False, 'creates_es_client': False, 'network_io': False}`.

#### `lint_macos_claims` — function (`src/ai_soc/probes/macos_coverage.py:43`)

- **In plain English:** Wording lint: macOS text must never claim full/ES-active/blocked.
- **Expects:** Arguments: `text`.
- **Logic:** Wording lint: macOS text must never claim full/ES-active/blocked.
- **Output:** A plain dictionary report (counts, states, problems/reasons and the flag/claim ceiling). Complete/valid here means human-review-ready only — it never flips a capability flag.

#### `analyze_unified` — function (`src/ai_soc/probes/macos_coverage.py:54`)

- **In plain English:** macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** Arguments: `records` (Iterable[Any]).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_eslogger` — function (`src/ai_soc/probes/macos_coverage.py:115`)

- **In plain English:** macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** Arguments: `records` (Iterable[Any]).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_persistence` — function (`src/ai_soc/probes/macos_coverage.py:124`)

- **In plain English:** Per-user (uid-scoped) persistence inventory, names/scopes only.
- **Expects:** Arguments: `items` (Iterable[Any]); `users_expected` (keyword-only) (Iterable[Any]), default `()`.
- **Logic:** Per-user (uid-scoped) persistence inventory, names/scopes only. Tri-state per item: presence / enabled / loaded / execution_observed are True, False or None (unknown) and never inferred from each other. A launchd `Disabled` true is honoured as enabled=False. Canary items are presence probes, never counted as execution. Items are isolated by uid; an item with no uid scope (system scope excepted) is malformed for per-user completeness.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_listeners` — function (`src/ai_soc/probes/macos_coverage.py:187`)

- **In plain English:** macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** Arguments: `items` (Iterable[Any]).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate_es_evidence` — function (`src/ai_soc/probes/macos_coverage.py:200`)

- **In plain English:** V3 checklist validator. Complete != flag flip; human review only.
- **Expects:** Arguments: `evidence` (Any).
- **Logic:** V3 checklist validator. Complete != flag flip; human review only.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `resolve_es_truth` — function (`src/ai_soc/probes/macos_coverage.py:246`)

- **In plain English:** Single truth gate for any ES coverage claim (always False here).
- **Expects:** Arguments: `evidence` (Any).
- **Logic:** Single truth gate for any ES coverage claim (always False here).
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `build_evidence` — function (`src/ai_soc/probes/macos_coverage.py:255`)

- **In plain English:** macOS coverage/ES readiness; partial-monitor, no blocking.
- **Expects:** Arguments: `unified_records` (keyword-only), default `()`; `eslogger_records` (keyword-only), default `()`; `persistence_items` (keyword-only), default `()`; `users_expected` (keyword-only), default `()`; `listener_items` (keyword-only), default `()`; `es_evidence` (keyword-only), default `None`; `build_id` (keyword-only) (str), default `'unspecified'`.
- **Logic:** It assembles the result only from allowlisted/validated pieces, in a fixed shape, so downstream code never has to trust free-form input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/probes/sysmon_evidence.py`


#### `src/ai_soc/probes/sysmon_evidence.py` — module (`src/ai_soc/probes/sysmon_evidence.py:1`)

- **In plain English:** V1 Windows Sysmon evidence validation + XML subset parser (pure).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V1 Windows Sysmon evidence validation + XML subset parser (pure). cap.windows.sysmon_builtin stays OFF. Built-in Sysmon availability by edition/build/UBR is UNVERIFIED by default (Home and Server included); a complete checklist only means ready for human review on that exact edition/build/UBR. No install, no execution, no blocking. Command lines are never captured, so command-line coverage is NOT_EVALUABLE from this parser.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `FLAG` — constant (`src/ai_soc/probes/sysmon_evidence.py:18`)

- **In plain English:** The fixed flag setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'cap.windows.sysmon_builtin'`.

#### `CHANNEL` — constant (`src/ai_soc/probes/sysmon_evidence.py:19`)

- **In plain English:** The fixed channel setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'Microsoft-Windows-Sysmon/Operational'`.

#### `PARSER_VERSION` — constant (`src/ai_soc/probes/sysmon_evidence.py:20`)

- **In plain English:** The fixed parser version setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'1.1'`.

#### `REQUIRED` — constant (`src/ai_soc/probes/sysmon_evidence.py:21`)

- **In plain English:** The fixed required setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('edition', 'build', 'ubr', 'architecture', 'enablement_mechanism', 'consent_record', 'rollback_record', 'licence_terms', 'coexistence_standalone', 'source_attribution', 'standalone_conflict', 'config_hash', 'config_hash… (full value in code)`.

#### `EVENT_TYPES` — constant (`src/ai_soc/probes/sysmon_evidence.py:32`)

- **In plain English:** The fixed event types setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{1: 'process_created', 3: 'outbound_connection', 11: 'file_created', 12: 'registry_change', 13: 'registry_change'}`.

#### `COVERAGE_STATES` — constant (`src/ai_soc/probes/sysmon_evidence.py:35`)

- **In plain English:** The fixed coverage states setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('ALL', 'FILTERED', 'NONE', 'UNKNOWN')`.

#### `LOSS_STATES` — constant (`src/ai_soc/probes/sysmon_evidence.py:36`)

- **In plain English:** The fixed loss states setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('BOOKMARK_GAP', 'CHANNEL_CLEARED', 'ACCESS_DENIED', 'ACTIVE_QUIET', 'CLOCK_REGRESSION', 'UNKNOWN')`.

#### `EDITION_MATRIX` — constant (`src/ai_soc/probes/sysmon_evidence.py:40`)

- **In plain English:** The fixed edition matrix setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `"{e: 'UNVERIFIED' for e in ('Home', 'Pro', 'Pro for Workstations', 'Enterprise', 'Education', 'Server Standard', 'Server Datacenter', 'Server Essentials')}"`.

#### `ATTRIBUTION_FIELDS` — constant (`src/ai_soc/probes/sysmon_evidence.py:44`)

- **In plain English:** The fixed attribution fields setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('provider', 'channel', 'service_name', 'binary_path', 'signer', 'install_source')`.

#### `INERTNESS` — constant (`src/ai_soc/probes/sysmon_evidence.py:55`)

- **In plain English:** The fixed inertness setting/lookup used for: windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/sysmon_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'pure_analysis': True, 'installs': False, 'executes': False, 'blocking': False, 'captures_command_line': False}`.

#### `parse_sysmon_xml_result` — function (`src/ai_soc/probes/sysmon_evidence.py:70`)

- **In plain English:** Parse one event; quarantine is a state with a reason, not silence.
- **Expects:** Arguments: `xml_text` (Any).
- **Logic:** Parse one event; quarantine is a state with a reason, not silence.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `parse_sysmon_xml` — function (`src/ai_soc/probes/sysmon_evidence.py:111`)

- **In plain English:** Windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** Arguments: `xml_text` (Any).
- **Logic:** It reads the supplied text/record field by field, keeps only recognised, well-typed values, and quarantines (returns nothing for) malformed, unknown or untrusted-shaped input instead of crashing or guessing.
- **Output:** A value of type `dict[str, Any] | None`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_sysmon_events` — function (`src/ai_soc/probes/sysmon_evidence.py:116`)

- **In plain English:** Windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** Arguments: `events` (Iterable[Any]).
- **Logic:** It counts and classifies what was supplied, separates proven facts from missing/redacted/unknown ones, and never upgrades weak evidence into a stronger claim.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_loss_observations` — function (`src/ai_soc/probes/sysmon_evidence.py:135`)

- **In plain English:** Classify loss; quiet-with-heartbeat is not blindness, gaps are.
- **Expects:** Arguments: `obs` (Any).
- **Logic:** Classify loss; quiet-with-heartbeat is not blindness, gaps are.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate_sysmon_evidence` — function (`src/ai_soc/probes/sysmon_evidence.py:171`)

- **In plain English:** Checklist validator; complete != flag flip, exact build/UBR only.
- **Expects:** Arguments: `ev` (Any).
- **Logic:** Checklist validator; complete != flag flip, exact build/UBR only.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `config_sha256` — function (`src/ai_soc/probes/sysmon_evidence.py:273`)

- **In plain English:** Windows Sysmon evidence/XML subset; command lines not captured.
- **Expects:** Arguments: `config_text` (str).
- **Logic:** Windows Sysmon evidence/XML subset; command lines not captured. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `src/ai_soc/probes/windows_wfp_policy.py`


#### `src/ai_soc/probes/windows_wfp_policy.py` — module (`src/ai_soc/probes/windows_wfp_policy.py:1`)

- **In plain English:** V4+V11 Windows WFP expiry + effective-policy analysis (pure).
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** V4+V11 Windows WFP expiry + effective-policy analysis (pure). cap.windows.wfp_expiry and cap.windows.effective_policy stay OFF; Windows is monitor-only. Explicit block generally beats allow, and authenticated bypass can beat block, so allowlisting is subtractive pre-apply -- an allow rule is never a rescue, and no explicit-block override exists. WFP dynamic-session death is not a per-filter deadline: independent hard expiry must be proven per exact build. No execution, no firewall writes, no blocking.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `FLAGS` — constant (`src/ai_soc/probes/windows_wfp_policy.py:21`)

- **In plain English:** The fixed flags setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('cap.windows.wfp_expiry', 'cap.windows.effective_policy')`.

#### `INERTNESS` — constant (`src/ai_soc/probes/windows_wfp_policy.py:22`)

- **In plain English:** The fixed inertness setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'pure_analysis': True, 'executes': False, 'blocking': False, 'firewall_writes': False, 'enforce': False}`.

#### `WARNINGS` — constant (`src/ai_soc/probes/windows_wfp_policy.py:24`)

- **In plain English:** The fixed warnings setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('explicit_block_beats_allow: allow rules are not a rescue', 'authenticated_bypass_can_beat_block: block may be nullified', 'merge_policy_can_ignore_local_rules: read back effective policy', 'profile_change_can_change_ef… (full value in code)`.

#### `FAULTS` — constant (`src/ai_soc/probes/windows_wfp_policy.py:31`)

- **In plain English:** The fixed faults setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('kill_agent', 'sleep_resume', 'clock_rollback', 'clock_forward', 'reboot')`.

#### `MECHANISMS` — constant (`src/ai_soc/probes/windows_wfp_policy.py:33`)

- **In plain English:** The fixed mechanisms setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('wfp_dynamic_session', 'rule_expiry_boot_cleanup', 'supervised_lease_only')`.

#### `EXPIRY_REQUIRED` — constant (`src/ai_soc/probes/windows_wfp_policy.py:35`)

- **In plain English:** The fixed expiry required setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('edition', 'build', 'ubr', 'mechanism', 'deadline_seconds', 'deadline_proven', 'faults_tested', 'intended_blocked', 'unrelated_reachable', 'existing_session_preserved', 'management_intact', 'effective_readback', 'persis… (full value in code)`.

#### `POLICY_CASES` — constant (`src/ai_soc/probes/windows_wfp_policy.py:43`)

- **In plain English:** The fixed policy cases setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('allow_vs_block', 'authenticated_bypass_vs_block', 'gpo_merge_on', 'gpo_merge_off', 'profile_domain', 'profile_private', 'profile_public', 'protected_subtracted', 'admin_lockout_subtracted', 'effective_readback')`.

#### `PROFILES` — constant (`src/ai_soc/probes/windows_wfp_policy.py:48`)

- **In plain English:** The fixed profiles setting/lookup used for: windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `src/ai_soc/probes/windows_wfp_policy.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `('domain', 'private', 'public')`.

#### `validate_expiry_evidence` — function (`src/ai_soc/probes/windows_wfp_policy.py:57`)

- **In plain English:** V4: complete = human-review-ready for exact edition/build/UBR.
- **Expects:** Arguments: `ev` (Any).
- **Logic:** V4: complete = human-review-ready for exact edition/build/UBR.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate_policy_evidence` — function (`src/ai_soc/probes/windows_wfp_policy.py:93`)

- **In plain English:** V11: conflicting-rule/GPO/profile matrix, read back, exact build.
- **Expects:** Arguments: `ev` (Any).
- **Logic:** V11: conflicting-rule/GPO/profile matrix, read back, exact build.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `validate_v4_v11` — function (`src/ai_soc/probes/windows_wfp_policy.py:128`)

- **In plain English:** Both together or neither: enforce stays False regardless.
- **Expects:** Arguments: `expiry_ev` (Any); `policy_ev` (Any).
- **Logic:** Both together or neither: enforce stays False regardless.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_effective_policy` — function (`src/ai_soc/probes/windows_wfp_policy.py:140`)

- **In plain English:** Precedence bypass > explicit block > allow, after merge/profile.
- **Expects:** Arguments: `rules` (Iterable[dict]); `profile` (keyword-only) (str), default `'private'`; `allow_local_merge` (keyword-only) (bool), default `True`; `allow_local_ipsec_merge` (keyword-only) (bool), default `True`.
- **Logic:** Precedence bypass > explicit block > allow, after merge/profile. Pure analysis of supplied rule dicts {action, source, profile, enabled, authenticated_bypass}. Detects silent nullification.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `canonical_plan_hash` — function (`src/ai_soc/probes/windows_wfp_policy.py:208`)

- **In plain English:** Deterministic SHA-256 over canonical inputs (order-free).
- **Expects:** Arguments: `inputs`.
- **Logic:** Deterministic SHA-256 over canonical inputs (order-free).
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `protected_subtract_plan` — function (`src/ai_soc/probes/windows_wfp_policy.py:229`)

- **In plain English:** Subtract protected sets LAST, immediately before any apply.
- **Expects:** Arguments: `candidates`; `protected` (keyword-only), default `()`; `allowlist` (keyword-only), default `()`; `admin_lockout` (keyword-only), default `()`; `own` (keyword-only), default `()`; `gateway_dns` (keyword-only), default `()`.
- **Logic:** Subtract protected sets LAST, immediately before any apply. A candidate (single peer or CIDR) that merely intersects a protected/allowlist/admin/own/gateway-DNS network is rejected wholly -- never partially carved, so no remainder can slip past an intersecting protected range. IPv6 single peers are checked at /64 granularity. Returns a plan only (executes=False) with a deterministic plan_hash over canonical inputs.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `SupervisedLease` — class (`src/ai_soc/probes/windows_wfp_policy.py:306`)

- **In plain English:** Persist-before-apply lease; watchdog/boot cleanup removes it.
- **Expects:** Constructor fields: `peer` (str); `port` (int | None); `expires_at` (float); `rule_group` (str), default `'ai-soc-owned'`.
- **Logic:** Persist-before-apply lease; watchdog/boot cleanup removes it. Supervised expiry alone never satisfies V4 hard expiry.
- **Output:** An instance of `SupervisedLease` holding the validated state, ready for its methods (listed separately below).

#### `reconcile_leases` — function (`src/ai_soc/probes/windows_wfp_policy.py:324`)

- **In plain English:** Overdue leases -> removal plans (never gated); live kept as-is.
- **Expects:** Arguments: `leases`; `now` (keyword-only) (float).
- **Logic:** Overdue leases -> removal plans (never gated); live kept as-is.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PersistedIntent` — class (`src/ai_soc/probes/windows_wfp_policy.py:350`)

- **In plain English:** Intent persisted BEFORE apply; deterministic keys, dual clock.
- **Expects:** Constructor fields: `peer` (str); `port` (int | None); `profile_category` (str); `nla_profile_id` (str); `created_wall` (float); `deadline_wall` (float); `created_monotonic` (float); `deadline_monotonic` (float); `boot_id` (str); `session_type` (str), default `'dynamic'`; `persistent` (bool), default `False`; `boottime` (bool), default `False`.
- **Logic:** Intent persisted BEFORE apply; deterministic keys, dual clock. Wall + monotonic deadlines and boot_id are all recorded: expiry is due when either clock passes its deadline, and a boot change makes every prior-boot intent due (monotonic readings are not comparable across boots). Dynamic session only -- persistent or boottime filters are rejected outright, since they would survive the deadline/reboot the intent promises.
- **Output:** An instance of `PersistedIntent` holding the validated state, ready for its methods (listed separately below).

#### `PersistedIntent.intent_key` — method (`src/ai_soc/probes/windows_wfp_policy.py:406`)

- **In plain English:** Deterministic: same peer/port/NLA profile/boot, same key,.
- **Expects:** No arguments.
- **Logic:** Deterministic: same peer/port/NLA profile/boot, same key, regardless of retry wall-clock -- crash-retry dedupes.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PersistedIntent.filter_key` — method (`src/ai_soc/probes/windows_wfp_policy.py:416`)

- **In plain English:** Windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No arguments.
- **Logic:** Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `str`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PersistedIntent.to_record` — method (`src/ai_soc/probes/windows_wfp_policy.py:419`)

- **In plain English:** Windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** No arguments.
- **Logic:** Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PersistedIntent.from_record` — method (`src/ai_soc/probes/windows_wfp_policy.py:433`)

- **In plain English:** Windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** Arguments: `record`.
- **Logic:** Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** A value of type `'PersistedIntent'`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `PersistedIntent.due_reasons` — method (`src/ai_soc/probes/windows_wfp_policy.py:450`)

- **In plain English:** Windows WFP expiry/effective-policy analysis; monitor-only.
- **Expects:** Arguments: `now_wall` (keyword-only); `now_monotonic` (keyword-only); `boot_id` (keyword-only).
- **Logic:** Method of PersistedIntent: Windows WFP expiry/effective-policy analysis; monitor-only. It operates only on this object's already-validated state and fails closed on malformed input.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `reconcile_intents` — function (`src/ai_soc/probes/windows_wfp_policy.py:462`)

- **In plain English:** Reaper: missed deadlines removed, early expiry flagged.
- **Expects:** Arguments: `intents`; `now_wall` (keyword-only); `now_monotonic` (keyword-only); `boot_id` (keyword-only); `observed_present` (keyword-only), default `None`.
- **Logic:** Reaper: missed deadlines removed, early expiry flagged. observed_present maps intent_key -> bool (read-back). Due + present/unknown -> removal plan (never gated). Due + absent -> expired_confirmed. Not due + absent -> expiry_early anomaly: alert, never silently re-apply (the block vanishing early is a policy/tamper signal, not a reason to re-block blindly).
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `analyze_wfp_arbitration` — function (`src/ai_soc/probes/windows_wfp_policy.py:511`)

- **In plain English:** WFP arbitration: sublayer weight, then filter weight.
- **Expects:** Arguments: `filters`.
- **Logic:** WFP arbitration: sublayer weight, then filter weight. The highest terminating filter decides -- unless a non-terminating callout sits at or above it (a callout can veto or modify, so the outcome is indeterminate and must not be claimed as block/permit), or equal-weight terminating filters conflict. Malformed filters make the result indeterminate.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

#### `enforce_allowed` — function (`src/ai_soc/probes/windows_wfp_policy.py:574`)

- **In plain English:** Enforce gate, rechecked at apply time -- never cached.
- **Expects:** Arguments: `flags` (keyword-only); `expiry_evidence` (keyword-only); `policy_evidence` (keyword-only); `mode` (keyword-only); `intent` (keyword-only); `current_scope` (keyword-only); `current_nla_profile_id` (keyword-only); `current_profile_category` (keyword-only); `arbitration` (keyword-only); `protected_plan` (keyword-only); `now_wall` (keyword-only); `now_monotonic` (keyword-only); `boot_id` (keyword-only).
- **Logic:** Enforce gate, rechecked at apply time -- never cached. Allowed only when BOTH capability flags are on, V4+V11 evidence validates complete for the current exact edition/build/UBR, mode is enforce, the persisted intent is live on this boot and still bound to the current NLA profile (category alone is not identity: a new network can reuse a category), WFP arbitration deterministically decides block, and protected subtraction (last) kept the peer with a verifiable plan_hash.
- **Output:** A value of type `dict[str, Any]`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

## 7. Scripts: release check, Linux probe CLI and disposable-machine verification

The only runnable entry points. All are read-only or fail-closed; VM/Mac/Windows scripts fingerprint a disposable machine and print a manual matrix — they install, enable, create and remove nothing.


### `scripts/probe_linux_evidence.py`


#### `scripts/probe_linux_evidence.py` — module (`scripts/probe_linux_evidence.py:1`)

- **In plain English:** Read-only V5/V6 probe: analyse operator-supplied files, print evidence.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Read-only V5/V6 probe: analyse operator-supplied files, print evidence JSON. Runs no host commands, changes nothing, flips no flags. Usage: probe_linux_evidence.py [--journal FILE.jsonl] [--audit FILE] [--auditctl-status FILE] [--build-id ID] [--synthetic]
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `SYNTHETIC_JOURNAL` — constant (`scripts/probe_linux_evidence.py:13`)

- **In plain English:** The fixed synthetic journal setting/lookup used for: read-only CLI over operator-supplied Linux evidence files.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `scripts/probe_linux_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `[{'MESSAGE': 'Failed password for root from 203.0.113.9 port 22 ssh2', '_COMM': 'sshd', '_PID': '100', '_UID': '0', '_TRANSPORT': 'syslog', 'SYSLOG_IDENTIFIER': 'sshd'}, {'MESSAGE': 'Failed password for root from 198.51.… (full value in code)`.

#### `SYNTHETIC_AUDIT` — constant (`scripts/probe_linux_evidence.py:21`)

- **In plain English:** The fixed synthetic audit setting/lookup used for: read-only CLI over operator-supplied Linux evidence files.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `scripts/probe_linux_evidence.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `['type=USER_LOGIN msg=audit(1700000000.1:1): pid=1 uid=0 acct="root" addr=203.0.113.9 res=failed', 'type=DAEMON_START msg=audit(1700000000.2:2): op=start res=success']`.

#### `main` — function (`scripts/probe_linux_evidence.py:27`)

- **In plain English:** Read-only CLI over operator-supplied Linux evidence files.
- **Expects:** No arguments.
- **Logic:** It parses command-line arguments, runs the read-only analysis/check, prints the result, and returns a process exit code.
- **Output:** A value of type `int`, as described above; malformed/unproven input is refused or quarantined rather than returned as fact.

### `scripts/verify_release.py`


#### `scripts/verify_release.py` — module (`scripts/verify_release.py:1`)

- **In plain English:** Release-integrity check (VERIFY V2/V12), stdlib only, no network.
- **Expects:** Nothing to call directly — import the module (e.g. in Python with `PYTHONPATH=src`) and use its symbols.
- **Logic:** Release-integrity check (VERIFY V2/V12), stdlib only, no network. Checks, against a repository checkout: 1. release/licence-manifest.json parses and validates (hardening.manifest.load_manifest); unverified entries never ship. 2. LICENSE is the AGPL-3.0 text and NOTICE carries the copyright + AGPL-3.0-only statement. 3. README's "N automated tests passing" claim equals the number of tests unittest discovery finds (counted, not run). 4. No secret-shaped strings in tracked text files (private keys, cloud/GitHub tokens, password assignments). Heuristic, not proof. 5. Capability flags are all off in the registry defaults, so a release cannot silently claim a VERIFY capability. Default mode is a draft check: a draft-unsigned manifest passes with warnings. `--release` additionally requires a final manifest (no pending-tag/unverified shipped entries, status not draft) — it must fail today, because no signed tag exists (V12). Exit 0 = pass (warnings allowed in draft mode), 1 = failure.
- **Output:** Importing it gives access to the symbols listed under it in this guide. Import alone changes nothing on the host.

#### `SECRET_PATTERNS` — constant (`scripts/verify_release.py:31`)

- **In plain English:** The fixed secret patterns setting/lookup used for: release-integrity checker; draft passes, --release fails until signed/verified.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `scripts/verify_release.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `'[(\'private-key\', re.compile(\'-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----\')), (\'aws-access-key\', re.compile(\'\\\\bAKIA[0-9A-Z]{16}\\\\b\')), (\'github-token\', re.compile(\'\\\\bgh[pousr]_[A-Za-z0-9]{36… (full value in code)`.

#### `SKIP_SUFFIXES` — constant (`scripts/verify_release.py:39`)

- **In plain English:** The fixed skip suffixes setting/lookup used for: release-integrity checker; draft passes, --release fails until signed/verified.
- **Expects:** No input. Other code reads it; you do not set it at runtime (changing it means changing the code and re-running tests).
- **Logic:** It is a fixed lookup/limit used by the code in `scripts/verify_release.py` so the rule is stated once, in one place, instead of being re-typed (and possibly changed inconsistently) at each use. Nothing here runs by itself.
- **Output:** The fixed value `{'.pdf', '.db', '.jpg', '.png', '.pyc', '.gif', '.jpeg'}`.

#### `tracked_files` — function (`scripts/verify_release.py:42`)

- **In plain English:** Release-integrity checker; draft passes, --release fails until signed/verified.
- **Expects:** Arguments: `root` (Path).
- **Logic:** Release-integrity checker; draft passes, --release fails until signed/verified. It validates its inputs, applies the stated rule deterministically, and fails closed (refusal/empty result) on anything malformed or unproven.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `check` — function (`scripts/verify_release.py:57`)

- **In plain English:** Release-integrity checker; draft passes, --release fails until signed/verified.
- **Expects:** Arguments: `root` (Path); `release` (bool).
- **Logic:** It runs each integrity check in turn, collects warnings/failures with reasons, and reports an overall pass/fail rather than hiding problems.
- **Output:** The result described above; on malformed or unproven input it refuses/quarantines instead of guessing.

#### `main` — function (`scripts/verify_release.py:160`)

- **In plain English:** Release-integrity checker; draft passes, --release fails until signed/verified.
- **Expects:** Arguments: `argv`, default `None`.
- **Logic:** It parses command-line arguments, runs the read-only analysis/check, prints the result, and returns a process exit code.
- **Output:** An integer process exit code (0 = ok/draft-ok; non-zero = refusal/failure), with the report printed to stdout/stderr.

### `scripts/vm_nftables_verify.sh`


#### `scripts/vm_nftables_verify.sh (entry point)` — script (`scripts/vm_nftables_verify.sh:1`)

- **In plain English:** Disposable-VM nftables fingerprint + dry-run zero-write byte-compare + manual matrix; applies nothing.
- **Expects:** A disposable VM/Mac/Windows machine only, the confirmation environment variable named in the script/`docs/USER_GUIDE.md`, and the read-only tools it fingerprints. Never run it on a production host expecting protection.
- **Logic:** Disposable-VM nftables fingerprint + dry-run zero-write byte-compare + manual matrix; applies nothing. It checks its safety preconditions first and refuses (fail-closed) rather than guessing.
- **Output:** Printed fingerprint/evidence and a manual checklist for a disposable machine; exit status 0 only if preconditions pass, otherwise a fail-closed refusal. It installs, enables, creates and removes nothing.

#### `fail` — shell function (`scripts/vm_nftables_verify.sh:9`)

- **In plain English:** Fail-closed refusal helper: prints reason to stderr, exits 2.
- **Expects:** One argument: the human-readable refusal reason.
- **Logic:** Prints the refusal reason to standard error and exits with status 2, so a missing safety confirmation can never be mistaken for success.
- **Output:** No return value: message on stderr, process exits 2.

### `scripts/vm_firewalld_verify.sh`


#### `scripts/vm_firewalld_verify.sh (entry point)` — script (`scripts/vm_firewalld_verify.sh:1`)

- **In plain English:** Disposable-VM firewalld fingerprint + dry-run zero-write check + manual matrix; applies nothing.
- **Expects:** A disposable VM/Mac/Windows machine only, the confirmation environment variable named in the script/`docs/USER_GUIDE.md`, and the read-only tools it fingerprints. Never run it on a production host expecting protection.
- **Logic:** Disposable-VM firewalld fingerprint + dry-run zero-write check + manual matrix; applies nothing. It checks its safety preconditions first and refuses (fail-closed) rather than guessing.
- **Output:** Printed fingerprint/evidence and a manual checklist for a disposable machine; exit status 0 only if preconditions pass, otherwise a fail-closed refusal. It installs, enables, creates and removes nothing.

#### `fail` — shell function (`scripts/vm_firewalld_verify.sh:9`)

- **In plain English:** Fail-closed refusal helper: prints reason to stderr, exits 2.
- **Expects:** One argument: the human-readable refusal reason.
- **Logic:** Prints the refusal reason to standard error and exits with status 2, so a missing safety confirmation can never be mistaken for success.
- **Output:** No return value: message on stderr, process exits 2.

### `scripts/vm_ufw_verify.sh`


#### `scripts/vm_ufw_verify.sh (entry point)` — script (`scripts/vm_ufw_verify.sh:1`)

- **In plain English:** Disposable-VM UFW fingerprint + dry-run zero-write check + manual matrix; applies nothing.
- **Expects:** A disposable VM/Mac/Windows machine only, the confirmation environment variable named in the script/`docs/USER_GUIDE.md`, and the read-only tools it fingerprints. Never run it on a production host expecting protection.
- **Logic:** Disposable-VM UFW fingerprint + dry-run zero-write check + manual matrix; applies nothing. It checks its safety preconditions first and refuses (fail-closed) rather than guessing.
- **Output:** Printed fingerprint/evidence and a manual checklist for a disposable machine; exit status 0 only if preconditions pass, otherwise a fail-closed refusal. It installs, enables, creates and removes nothing.

#### `fail` — shell function (`scripts/vm_ufw_verify.sh:11`)

- **In plain English:** Fail-closed refusal helper: prints reason to stderr, exits 2.
- **Expects:** One argument: the human-readable refusal reason.
- **Logic:** Prints the refusal reason to standard error and exits with status 2, so a missing safety confirmation can never be mistaken for success.
- **Output:** No return value: message on stderr, process exits 2.

### `scripts/mac_macos_verify.sh`


#### `scripts/mac_macos_verify.sh (entry point)` — script (`scripts/mac_macos_verify.sh:1`)

- **In plain English:** Disposable-Mac read-only fingerprint + synthetic probe + manual matrix; installs/grants/loads nothing.
- **Expects:** A disposable VM/Mac/Windows machine only, the confirmation environment variable named in the script/`docs/USER_GUIDE.md`, and the read-only tools it fingerprints. Never run it on a production host expecting protection.
- **Logic:** Disposable-Mac read-only fingerprint + synthetic probe + manual matrix; installs/grants/loads nothing. It checks its safety preconditions first and refuses (fail-closed) rather than guessing.
- **Output:** Printed fingerprint/evidence and a manual checklist for a disposable machine; exit status 0 only if preconditions pass, otherwise a fail-closed refusal. It installs, enables, creates and removes nothing.

#### `fail` — shell function (`scripts/mac_macos_verify.sh:8`)

- **In plain English:** Fail-closed refusal helper: prints reason to stderr, exits 2.
- **Expects:** One argument: the human-readable refusal reason.
- **Logic:** Prints the refusal reason to standard error and exits with status 2, so a missing safety confirmation can never be mistaken for success.
- **Output:** No return value: message on stderr, process exits 2.

### `scripts/win_sysmon_verify.ps1`


#### `scripts/win_sysmon_verify.ps1 (entry point)` — script (`scripts/win_sysmon_verify.ps1:1`)

- **In plain English:** Disposable-VM Windows read-only Sysmon fingerprint + manual matrix; installs/enables nothing.
- **Expects:** A disposable VM/Mac/Windows machine only, the confirmation environment variable named in the script/`docs/USER_GUIDE.md`, and the read-only tools it fingerprints. Never run it on a production host expecting protection.
- **Logic:** Disposable-VM Windows read-only Sysmon fingerprint + manual matrix; installs/enables nothing. It checks its safety preconditions first and refuses (fail-closed) rather than guessing.
- **Output:** Printed fingerprint/evidence and a manual checklist for a disposable machine; exit status 0 only if preconditions pass, otherwise a fail-closed refusal. It installs, enables, creates and removes nothing.

### `scripts/win_wfp_policy_verify.ps1`


#### `scripts/win_wfp_policy_verify.ps1 (entry point)` — script (`scripts/win_wfp_policy_verify.ps1:1`)

- **In plain English:** Disposable-VM Windows read-only WFP/profile fingerprint + manual matrix; creates/removes nothing.
- **Expects:** A disposable VM/Mac/Windows machine only, the confirmation environment variable named in the script/`docs/USER_GUIDE.md`, and the read-only tools it fingerprints. Never run it on a production host expecting protection.
- **Logic:** Disposable-VM Windows read-only WFP/profile fingerprint + manual matrix; creates/removes nothing. It checks its safety preconditions first and refuses (fail-closed) rather than guessing.
- **Output:** Printed fingerprint/evidence and a manual checklist for a disposable machine; exit status 0 only if preconditions pass, otherwise a fail-closed refusal. It installs, enables, creates and removes nothing.

## Coverage check and limits

- Coverage: every one of the 353 `docs/TRACEABILITY.md` inventory
  rows has exactly one entry above (42 modules, 106 functions,
  51 classes, 52 methods, 92 constants, 6 scripts, 4 shell
  functions). Private (underscore) helpers are explained through
  their public callers.
- Examples in this guide were run at this revision (192 tests OK;
  config examples validate to `dry_run False False 300 32`;
  nftables plan is `dry_run=True, executes=False` and enforce mode
  is refused; synthetic Linux probe reports `block_eligible: 0`
  with flags false; release check is `OK (draft)`).
- Limits that apply to every entry: dry-run/monitor/recommend-only,
  enforce NO-GO, all VERIFY flags off, synthetic-fixture evidence
  only, no installer/daemon/reader/transport/alert delivery/real
  firewall backend. A "complete" evidence checklist means ready for
  human review on one exact build — never an automatic capability.



---

## Update — Linux monitor MVP (205 tests)

A running Linux monitor now connects the building blocks:
`python3 -m ai_soc run --once` reads journald (or `--file` auth/audit
logs), stores events, runs event-time detection rules, creates
deduplicated incidents, and notifies via console/file. Forgeable SSH
evidence now raises an alert incident instead of silence, and still
never blocks. Front-end commands: `status`, `incidents`, `events`,
`watch`, `rules`, `config`, `doctor`, `verify`, `digest`, `replay`.
Plain-English entries for the new MVP symbols are not yet added above;
see `docs/CLAUDE_DESIGN.md`. Monitor-only, enforce NO-GO, no listener.
