# Module 5 — Hardening (dry-run simulator, IPC, lifecycle, approval, manifest)

Status: integrated locally, **not pushed**. Python 3.11+ stdlib only.
**Zero firewall writes** — this is a dry-run simulator/gate layer;
real backends remain capability-flagged off pending real-OS VERIFY
(Contracts 2/6/7).

## Provenance

- Gemini (cloud browser only, selector Auto, 18 Dec 2026) generated
  Module 5 hardening from the frozen contracts. As with Modules 1–4,
  exact Gemini text was not in the integrating agent's context, so
  this is a reconstruction from the handoff spec reconciled against
  CONTRACTS.md v0.4 — not verbatim Gemini output.
- **Deliberate fix:** Gemini draft evicted existing blocks at the
  32 cap; contract D2/Contract 7 requires **reject-at-cap with
  alert, never evict**. Implemented and tested.
- Licence headers `AGPL-3.0-only` for project code; the manifest
  validator explicitly allows GNU optional-component records under
  their own licences (GPL-2.0/GPL-3.0/LGPL/AGPL etc.) — not
  AGPL-only for everything (Contract 11).

## Design

- `hardening/ipc.py` (Contract 6): 4-byte BE length-prefixed bounded
  JSON ≤16 KiB, duplicate-key rejection, typed ops only
  (STATUS/APPLY_CANDIDATE/REMOVE_BLOCK/DISABLE_AND_DRAIN), single-IP
  candidate bounds (CIDR refused), TTL ≤300; `request_id` replay
  returns original receipt, handler runs once.
- `hardening/lifecycle.py` (Contract 7): TTL max 300 s no renewal,
  max 32 active reject-no-evict + alert, 600 blocked-seconds/peer
  (IPv6 per /64, mapped normalised) per rolling 24 h then 600 s
  cooldown, dual-clock (wall+monotonic+boot) expiry, removal/drain
  never gated on audit/storage/approval (G5).
- `hardening/approval.py` (Contract 8): canonical action bytes/hash,
  60 s single-use approval, valid only same boot within both clocks,
  any field change invalidates.
- `hardening/manifest.py` (Contract 11): per-tag entries keyed on
  exact tag+64-hex digest+interface+redistribution; allowed licence
  set includes GNU optional components; TheHive excluded unless
  cleared; duplicates/incomplete refused.
- `hardening/simulator.py` (G2): dry-run end-to-end (IPC→lifecycle)
  with `firewall_writes` always empty, including setup.
- Acceptance fixtures: `tests/fixtures/module5_acceptance.json`
  (6 scenarios mapped to tests).

Deferred: real nftables/WFP backends, peer-auth mechanisms (V7),
actuator store persistence, installer/rollback, signed-tag install —
all capability-flagged, real-OS VERIFY required before enforce.

## Files / tests

`src/ai_soc/hardening/{__init__,ipc,lifecycle,approval,manifest,simulator}.py`,
`tests/test_module5.py`, `tests/fixtures/module5_acceptance.json`.
Run: `PYTHONPATH=src python3 -m unittest discover -s tests` —
53 tests OK (45 Modules 1–4 + 8 Module 5) at integration.
