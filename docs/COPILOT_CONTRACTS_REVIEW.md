# Copilot Contracts Review — Eleven-Contracts Draft

Reviewer/drafter: Microsoft Copilot, GPT-6.2 Sol (selector verified,
cloud browser only, one consolidated prompt, 18 December 2026).
Provenance caveat: Copilot rejected the file attachments, so it drafted
from the brief in the packet, not from the attached v0.3 documents.
Every clause therefore needed reconciliation against v0.3 §2A/§2B,
which Muse did in `docs/CONTRACTS.md`; conflicts are flagged there
and below rather than silently adopted.

Verdict at draft time: **NOT READY** to freeze (Copilot's own verdict,
pending reconciliation). Reasons: (1) drafted without the source
documents, so v0.3 decisions could be missed or contradicted;
(2) numeric bounds (TTL, budgets, freshness, approval expiry) were
proposals where v0.3 was silent; (3) several platform claims depend on
real-build verification (VERIFY list) before any enforce claim;
(4) Claude QA had not yet run.

**Status update (18 December 2026): superseded.** Claude QA returned
**FREEZE WITH MUST-FIX** (provisional — summary-only packet, attachments
rejected; see `docs/CLAUDE_CONTRACTS_QA.md`). All eleven must-fixes and
the D1–D9 conditions are folded into `docs/CONTRACTS.md`, D10 is
resolved (self-update deferred; v1 manual verified signed tags), and
the contracts are **frozen v0.4 (provisional)** pending real-build
VERIFY capability flags: V1–V12† are default-off flags (Contract 2),
and no enforce badge/auto-block applies to a cell until its flags are
on. The draft-time text below is kept as provenance.

## What Copilot proposed (folded into CONTRACTS.md)

Separate reader/actuator/policy/approver/egress trust tiers;
exact-build capability matrix with port-scan unsupported unless a
producer is qualified; closed envelope v1 with 120 s freshness and
dedupe by native ID + epoch; source-registry probes with
loss → recommend-only + revoke pending; explicit protected exclusions
incl. 100.64.0.0/10, ULA, mapped-address normalise/reject, subtractive
Windows allowlist; length-prefixed JSON IPC, 16 KiB cap, typed ops
STATUS / APPLY_CANDIDATE / REMOVE_BLOCK / DISABLE_AND_DRAIN, replay
receipts; block TTL max 300 s, 600 s/24 h per-peer budget + 600 s
cooldown, max 32 active, no renew/restore, removal never gated,
Windows monitor-only if independent hard expiry unproven; signed
recommendation hint vs 60 s single-use approval, action hash binding
evidence + generations, local re-derivation; SQLite WAL +
synchronous=FULL, honest hash-audit limits, bounded summary
forwarding; closed AI-egress value allowlist, no command lines,
pinned endpoint, inert output; per-tag licence manifest, TUF-like
update root, failure-injection matrix.

## B1–B6 closure mapping

| Blocker | Contract(s) | Status in draft |
|---|---|---|
| B1 per-platform acceptance, port-scan producer, Linux log-rule mutation | 2, 4, 7 | Closed in text: exact-build matrix, port-scan unsupported unless qualified, log rule = consent/ownership/rollback, zero writes in dry-run. Needs QA + probes. |
| B2 privileged readers | 1, 4 | Closed in text: separate read-only reader tier, ACL matrix. Needs per-OS feasibility VERIFY. |
| B3 config/approval ownership | 1, 5, 6, 8 | Closed in text: policy cannot write protected config or mint approvals; actuator enforces invariants; approvals single-use/hash-bound; hints re-derived locally. Needs QA. |
| B4 eslogger not a proof source | 2, 4 | Closed in text: macOS partial-monitor, execution unsupported until signed Endpoint Security proven. |
| B5 envelope fields | 3 | Closed in text: closed schema with B5 fields, dedupe, freshness, missing-field semantics. Freshness value needs Jacob decision. |
| B6 expiry clock model / Windows | 7, 2 | Closed in text: wall + monotonic/boot_id, remove on disagreement; Windows conditional monitor-only. Needs real-build VERIFY. |

Residual risks (IPC pickle ban, peer identity, protected-set
enumeration, framing, loss-as-lever, AI value rules, licence manifest,
Docker hook, firewall-manager flush) are each mapped to a contract
clause in CONTRACTS.md; none silently dropped. Deferred items remain
the Claude safe-to-defer list, unchanged.

## Decisions D1–D10 (Copilot choices; disposition in `docs/CLAUDE_CONTRACTS_QA.md` — D1–D9 accepted with Claude conditions, D10 resolved)

| # | Decision | Copilot proposal | Alternative / v0.3 position |
|---|---|---|---|
| D1 | Max block TTL | 300 s, no renewal | Example config 60 min; schema allows up to 7 days. Longer TTL = fewer re-blocks, higher lockout/collateral risk. |
| D2 | Block budgets | max 32 active; 600 s/peer/24 h + 600 s cooldown | Example config max 100 active, 20/hour. |
| D3 | Retention | Copilot proposals differing from v0.3 **not adopted** | v0.3 kept: hot 90 d (30 min), incident/audit 1 yr, raw metadata 30–90 d. Confirm or change. |
| D4 | Windows enforcement | Monitor-only unless independent hard expiry proven on exact build | v0.3 prefers WFP dynamic-session; reconciled as conditional. May delay Windows enforce badge. |
| D5 | Evidence freshness | ≤120 s to authorise a block | v0.3 silent. Tighter = safer vs replay/framing, may miss slow pipelines. |
| D6 | Approval expiry | 60 s single-use | v0.3 silent on value. Shorter = safer, more operator friction. |
| D7 | Approver/egress as separate tiers | Yes, separate trust/identities | Simpler single-agent install vs stronger B3 closure; affects packaging/UX. |
| D8 | IPC frame cap / ops | 16 KiB, four typed ops only | Larger frames/more ops ease implementation, widen attack surface. |
| D9 | Forwarding content | Bounded summaries only, no raw logs by default | Raw forwarding eases Tier 1 correlation, worsens privacy/blast radius. |
| D10 | Update trust | TUF-like signed root, manual verified install first | Simpler signed packages; weaker rotation/revocation/downgrade story. |

## VERIFY list (claims needing real-build checks; not established facts — now default-off capability flags†, Contract 2)

- V1. Built-in Sysmon availability by Windows edition (incl. Home),
  default state, coexistence with standalone Sysmon.
- V2. Wazuh and every optional component's licence at the exact pinned
  tag/edition, incl. content licences (GeoIP, feeds, rulesets).
- V3. `eslogger` root/Full Disk Access limits and output stability;
  signed Endpoint Security entitlement/helper requirements.
- V4. WFP dynamic-session expiry behaviour and Windows Firewall rule
  expiry/boot cleanup on exact builds; 5152/5156/5157 volumes.
- V5. Which journald fields are sender-unforgeable and canonicalisable;
  journal suppression/rotation loss signals.
- V6. auditd rule coverage, lost-record counters, privileged-read
  requirements per distro.
- V7. Actuator peer authentication per OS in Python stdlib (Unix peer
  credentials; Windows named-pipe DACL + remote-client rejection).
- V8. nftables timed-set semantics, delete-and-add vs in-place update
  by kernel version, Docker-published-port hook placement.
- V9. firewalld/UFW reload/flush behaviour and expiry support; other
  managers wiping agent tables.
- V10. macOS Unified Log redaction of peer IP/user; Application
  Firewall decision visibility; Network Extension feasibility.
- V11. Windows effective-policy read-back: block-vs-allow,
  authenticated-bypass, merge policy stopping local rules.
- V12. Update-root (TUF-like) tooling licence/maintenance and
  known-good recovery without resurrecting expired blocks.

Items Claude marked † in its QA remain claims to verify, as do all
Copilot platform assertions above, until checked on real builds.
