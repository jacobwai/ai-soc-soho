# Module 4 — SOHO Collector, AI Egress, Alerts (recommend-only)

Status: integrated and **published** to the public repository.
Python 3.11+ stdlib only.
AI is **off by default**; with AI off there are zero transport calls and
a deterministic fallback summary (Contract 10 no-AI fallback). AI output
is schema-validated, labelled untrusted, recommend-only (G1) — it can
never become policy, approval or actuator input. Tier 1 collector
recommends only; local re-derivation authorises (Contract 8).

## Provenance

- Gemini (cloud browser only, selector **Auto**, 18 Dec 2026) generated
  Module 4 in a **new Gemini chat** — the previous Module 1–3 chat was
  unloadable, so context was re-briefed from the frozen contracts.
- As with Modules 1–3, the exact Gemini text was not in the integrating
  agent's context, so this is a reconstruction from the handoff spec
  reconciled against CONTRACTS.md v0.4 and Module 1–3 APIs — not
  verbatim Gemini output. The handoff's known bug (missing `dataclass`
  import in `ai_egress.py`) is fixed; all dataclasses import correctly.
- Licence headers: `AGPL-3.0-only`.

## Design decisions

- **Closed egress** (`soho/ai_egress.py`): summary is a closed field
  AND value allowlist (counts, window, platform, cited event IDs).
  Command lines, process, tags, `raw_ref`, raw logs and names never
  egress; users/hosts are per-install keyed-HMAC tokens, domain-
  separated, with key epoch (rotation invalidates prior tokens);
  peer IPs only on explicit owner opt-in. Provider pin (URL/model/
  credential *reference*) lives in protected tier — editable JSON
  cannot set it; https-only, any redirect refused, budgets
  (calls/bytes per day) with fallback, response closed-schema with
  cited IDs checked against the summary.
- **No live network**: transport is injected; the default transport
  raises `network_disabled_no_transport_injected`. The pinned client
  exists but tests use fakes only. Secret values never enter the
  module — only credential-store references pass to transport.
- **Bounded outbox** (`soho/outbox.py`): SQLite STRICT/WAL spool,
  entry+byte bounds that JSON/code cannot widen, drop-oldest with a
  loud `dropped_gap` counter (G6), deletion only on authenticated ack
  via injected Ed25519 verifier (Contract 11 exception — pinned
  library or `ssh-keygen -Y`; no hand-rolled crypto).
- **Collector** (`soho/collector.py`): https pin, enrol/revoke state,
  store-and-forward flush (200 ≠ ack; spool retained until ack),
  revoked collector hints refused.
- **Recommendation hints** (`soho/recommendation.py`): signed hint
  only — host-bound, ≤300 s TTL, pinned signer key IDs, replay cache,
  injected verifier, **fail closed with no verifier**. Result is
  `hint_only`/`authorises_block=False`; local re-derivation from
  protected evidence (Contract 1) remains downstream.
- **Alerts** (`soho/alerts.py`): HTML-escaped, ANSI/control stripped,
  attacker URLs removed, no remote images; AI text labelled untrusted.

## Files

`src/ai_soc/soho/{__init__,ai_egress,outbox,collector,recommendation,alerts}.py`,
`tests/test_module4.py` (synthetic fixtures, fake transport/verifier).
Run: `PYTHONPATH=src python3 -m unittest discover -s tests -v` —
45 tests OK (35 Modules 1–3 + 10 Module 4) at integration.

## Ambiguities / deferred

- Tier 1 transport/enrolment wire detail is deferred (Claude
  safe-to-defer); flush/ack/hint shapes here are the reserved contract
  surface, not a claimed interoperable protocol. mTLS/shared-secret
  enrolment ceremony, pin-rotation signed-config plumbing and
  credential-store resolution are egress-tier deployment work.
- Ed25519 verifier implementation is injected only; choosing pinned
  library vs `ssh-keygen -Y` per exact build is a Contract 11 manifest
  decision, capability off until then.
- Optional Tier 2 integrations (Suricata/Wazuh/Lynis/ClamAV/Fail2Ban/
  Velociraptor) remain licence-gated per pinned tag, not implemented.
- Outbox age-based expiry (7-day bound noted in code constants) is not
  yet enforced by a sweeper; entry/byte bounds are enforced on enqueue.
