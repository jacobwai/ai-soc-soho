# Module 1 — Shared Core

Status: integrated locally, **not pushed**. Python 3.11+ stdlib only.
No firewall/actuator/AI/network code; policy is recommend-only and
dry-run makes zero writes (Contract 0/G2).

## Provenance

- Gemini (cloud browser only, selector **Auto**, one prompt, 18 Dec 2026)
  was asked to implement Module 1 from frozen contracts v0.4.
- Attachments stalled/rejected, so Gemini worked from the embedded spec
  in the prompt, not the attached `CONTRACTS.md`/config files.
- The Gemini code text was not present in the integrating agent's
  inherited context, so this module was written/reconstructed by Muse
  from that embedded spec and reconciled directly against
  `docs/CONTRACTS.md` v0.4 and the shipped example configs. It must not
  be described as verbatim Gemini output.
- Licence headers: `AGPL-3.0-only`, matching the repository licence
  (not or-later).

## Contract reconciliations (Gemini brief → CONTRACTS.md v0.4)

- Envelope fields are the Contract 3 exact names (`host_id`, `boot_id`,
  `source_record_id`, `source_epoch`, `observed_at_utc`,
  `ingested_at_utc`, `observed_mono_ms`, `event_type`, `target_user`,
  `raw_ref`, …), not brief shorthand (`observed_at`, `kind`, …).
- `peer_trust_class` ∈ `unforgeable|forgeable|inferred` (not
  `none|sender_claimed|os_packet|os_transport_peer`).
- `outcome` ∈ `success|failure|denied|unknown` (not `permitted` etc.).
- Peer is `network.peer_ip`/`peer_port`/`local_port`/`protocol`/
  `direction`/`action`, not a `peer{ip,port,trust}` object.
- Block eligibility is the Contract 4 closed list (completed-transport
  + credential-verification auth types, unforgeable peer, inbound TCP);
  SYN/UDP/ICMP/port-scan/firewall-deny evidence is banned outright.
- Protected set is the Contract 5 explicit enumeration incl.
  `100.64.0.0/10`, `fc00::/7`, `fe80::/10`, `64:ff9b::/96`,
  `2002::/16`, `::/128`, `::1/128`; IPv4-mapped IPv6 normalised before
  checks; IPv6 /64 overlap with protected/allowlist refused;
  admin-lockout peers refused with `admin_lockout_protected`.
- Invariants: TTL ≤ 300 s, max 32 active, defaults dry-run/auto-block
  off/AI off/`send_raw_logs=false`; unknown/duplicate JSON keys rejected;
  atomic reload keeps last-known-good.
- Storage: SQLite ≥ 3.37 STRICT, WAL, `synchronous=FULL`, hash-chained
  audit, prune only behind retained checkpoint; actuator store is a
  separate class/file (G9) with blocks/budget/receipts/consumed approvals.

## Files

`src/ai_soc/{__init__,config,envelope,storage,rules,policy,health}.py`,
`tests/test_module1.py` (16 tests).

Run: `PYTHONPATH=src python3 -m unittest discover -s tests -v`

## Ambiguities / deferred

- Config validator closes only top/response/auto_block/ai_triage objects;
  deeper sections (collectors/alerting/privacy/host/storage/detection)
  are accepted as-is pending schema-driven validation against
  `config/soc.schema.json` in a later module.
- `ActuatorStore` is a schema stub only; IPC (Contract 6), lifecycle
  (Contract 7), approvals (Contract 8) and egress (Contract 10) are
  later modules. Capability flags (VERIFY V1–V12) default off and are
  not yet represented in code.
- Example configs validate with the loader (dry_run, TTL 300, max 32);
  `windows_firewall_rule_group` was added to the closed response keys
  after the Windows example exposed it.
