# User Guide — Step by Step (Dry-Run / Monitor-Only)

Status at this revision: Modules 1–5 plus VERIFY stages V1–V12 in
dry-run form, **205 automated tests passing**. Copilot GPT-6.2 Sol was
asked to draft the completion documents but could not inspect the
code, so that draft was not used as evidence; Muse, as editor and
reviewer, wrote this guide from the actual tree and ran every command
below (Python 3.12.3) before recording its expected output. For the
function-by-function map see `docs/TRACEABILITY.md`; for operating
policy see `docs/OPERATOR_GUIDE.md`.

## 0. Read this first — what this is and is not

- This is a **source-checkout evaluation codebase**, not a product
  install. There is **no installer, no daemon/service entry point, no
  privileged reader plumbing, no alert delivery, no live AI/collector
  transport, and no real firewall backend** in this tree.
- Every platform is **dry-run / monitor / recommend-only**.
  **Enforce is NO-GO everywhere**: all VERIFY V1–V12 capability flags
  default off, and no command in this guide blocks traffic, changes a
  firewall, installs a log source, or starts monitoring.
- Collectors are **pure parsers**: you supply records/snapshots, they
  return normalised envelopes. Plan builders return **argv data**
  (`executes=False`); nothing executes them. Probes analyse evidence
  you supply and always report flags staying off.
- Safe defaults are contractual: `mode: dry_run`, auto-block off, AI
  off, `send_raw_logs: false`. JSON may tighten invariant limits,
  never widen them (TTL ≤ 300 s, max 32 active blocks).
- Never paste secrets (API keys, passwords, tokens, private keys)
  into JSON. Credential fields are references only.
- Rollback for everything in §§1–9 is trivial: delete the checkout /
  your local config copy. Nothing was installed or changed on the
  host. VM scripts (§10) change nothing either, but must still only
  run on disposable machines.

## 1. Prerequisites and checkout

Prerequisites: Python **3.11+** (standard library only, no third-party
packages), Git. Do **not** run as root/Administrator; nothing here
needs elevation.

```bash
git clone https://github.com/jacobwai/ai-soc-soho.git
cd ai-soc-soho
python3 --version        # expect 3.11 or newer
```

Windows PowerShell: use `py -3 --version` and set
`$env:PYTHONPATH = "src"` wherever this guide shows `PYTHONPATH=src`.

## 2. Run the test suite (all functions, synthetic fixtures)

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Expected (verified): `Ran 205 tests` … `OK`, exit code 0. The 16 test
modules, runnable individually the same way
(`PYTHONPATH=src python3 -m unittest tests.test_module1 -v`, etc.):

| Test module | Tests | Covers |
|---|---:|---|
| `test_module1` | 16 | Config, envelope, rules, policy, storage, health |
| `test_module2` | 8 | Linux/macOS collectors, registry/flags |
| `test_module3` | 11 | Windows collectors, monitor-only gate |
| `test_module4` | 10 | SOHO outbox/collector, AI egress, alerts (fake transport) |
| `test_module5` | 8 | IPC, lifecycle, approval, manifest, simulator |
| `test_full_source_qa` | 10 | Full-source QA P0 regressions |
| `test_claude_qa` | 13 | Claude QA P0 regressions |
| `test_fuzz_parsers` | 2 | Seeded parser/IPC fuzzing |
| `test_release_integrity` | 9 | V2/V12 manifest + `verify_release.py` |
| `test_linux_evidence` | 8 | V5/V6 Linux evidence probe |
| `test_peer_auth` | 18 | V7 peer-auth policy |
| `test_nftables_plan` | 13 | V8 nftables plan builder |
| `test_firewalld_ufw_plan` | 18 | V9 firewalld/UFW plan builders |
| `test_macos_coverage` | 16 | V10/V3 macOS coverage/ES |
| `test_sysmon_evidence` | 14 | V1 Sysmon evidence/parser |
| `test_windows_wfp_policy` | 18 | V4+V11 WFP expiry/effective policy |

If the count differs, record the checkout revision and output; do not
treat a different tree as this state.

## 3. Configuration: copy, edit, validate

Files: `config/soc.linux-macos.example.json`,
`config/soc.windows.example.json`, schema reference
`config/soc.schema.json`, detection rules `config/rules.example.json`.

Step 1 — copy the platform example (never edit the shipped example):

```bash
cp config/soc.linux-macos.example.json config/soc.local.json   # or soc.windows.example.json
```

Step 2 — edit `config/soc.local.json`: replace `host.host_id`, keep
`response.mode: "dry_run"`, `response.auto_block.enabled: false`,
`ai_triage.enabled: false`, `ai_triage.mode: "off"`,
`ai_triage.send_raw_logs: false`, keep the shipped `protected_cidrs`
and `require_human_approval_for` lists, enable only collectors whose
logs actually exist. Keep the file private; do not commit it.

Step 3 — validate (verified against both shipped examples):

```bash
PYTHONPATH=src python3 -c "from pathlib import Path; from ai_soc.config import parse; c = parse(Path('config/soc.local.json').read_text(encoding='utf-8')); print(c.mode, c.auto_block_enabled, c.ai_enabled, c.ttl_seconds, c.max_active_blocks)"
```

Expected for the shipped examples: `dry_run False False 300 32`.
Unknown/duplicate keys, wrong types, string `"false"`, enforce or
capability flags in editable JSON, and widened invariants are
rejected with a reason code — a validation error is a stop condition;
fix the named key, never bypass the loader. In code, the same entry
points are `ai_soc.config.parse(text)`, `validate(data)`,
`ConfigStore` (atomic reload, last-known-good retained) and
`atomic_write(path, text)`.

Step 4 — sanity-check the other JSON files parse:

```bash
python3 -m json.tool config/rules.example.json > /dev/null && echo rules-json-ok
python3 -m json.tool config/soc.schema.json > /dev/null && echo schema-json-ok
python3 -m json.tool release/licence-manifest.json > /dev/null && echo manifest-json-ok
```

Expected: all three `*-ok` lines.

## 4. Core library functions (Module 1)

All snippets assume `PYTHONPATH=src python3` from the repo root.
Full symbol list: `docs/TRACEABILITY.md`.

### 4.1 Envelope, rules, policy

```python
from ai_soc.config import parse
from ai_soc.rules import Candidate, is_block_eligible
from ai_soc.policy import decide

cfg = parse(open("config/soc.linux-macos.example.json").read())
print(decide(cfg, Candidate("r", "203.0.113.10", 22, ("ev-1",))))
print(decide(cfg, Candidate("r", "192.168.1.5", 22, ("ev-1",))))
```

Expected: first `Decision(action='recommend_block',
reason_code='dry_run', …)` — a recommendation, not a block; second
`Decision(action='refuse', reason_code='protected_range', …)`.
Protected/allowlist/admin-lockout always win; there is no override.
`ai_soc.envelope.validate(data)` validates one closed-schema event
dict and returns an `Envelope` (`event_id`, `event_type`, `peer_ip`,
`dedupe_key`, `digest`, `is_fresh(now, boot_id)`); malformed input
raises `EnvelopeError`. `ai_soc.rules.evaluate(rule, events, now,
boot_id)` thresholds deduped, fresh, block-eligible events only —
forgeable/inferred peer evidence is never block-eligible
(`is_block_eligible(env)` is `False` for it, §5).

### 4.2 Storage and audit

```python
from ai_soc.storage import Store
s = Store()                      # in-memory unless a path is given
print(s.add_event(e), s.add_event(e))   # True, then False (dedupe)
s.audit("2026-12-18T12:00:00Z", "policy", "candidate", {"id": 1})
print(s.verify_audit())          # True
```

`checkpoint_and_prune(upto_seq, ts)` prunes only behind a retained
checkpoint; a corrupt audit row makes `verify_audit()` return
`False`. `ActuatorStore` is a separate-store stub (Contract G9), not
a live actuator database.

### 4.3 Source health / loss degradation

```python
from ai_soc.health import SourceEntry, SourceHealth
h = SourceHealth(SourceEntry(
    "linux.journal.sshd", "linux", "journald sshd", (), (),
    ("peer_ip",), "forgeable", "benign failed logon <=60s",
    "cursor gap", "monitor"))
print(h.state, h.recommend_only)        # monitor False
h.record_loss("cursor_gap")
print(h.state, h.recommend_only, h.alerts)
# lossy True ['lossy_source:linux.journal.sshd:cursor_gap']
```

Missing/lossy evidence degrades dependent rules to recommend-only
and alerts; silence is never read as zero activity.
`record_probe_ok()` restores health after a benign probe passes.

## 5. Collectors (Modules 2–3) — pure parsers, you supply records

```python
import json
from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.journal import parse_journal_lines
from ai_soc.collectors.audit import parse_audit_lines
from ai_soc.collectors.macos import parse_macos_lines
from ai_soc.collectors.listeners import parse_ss, parse_lsof, diff_listeners
from ai_soc.collectors.persistence import diff_persistence
from ai_soc.collectors.registry import CAPABILITY_FLAGS, REGISTRY, capability_enabled
from ai_soc.rules import is_block_eligible

ctx = CollectorContext("h1", "boot-1", "2026-12-18T12:00:05Z")
rec = {"__CURSOR": "s=1;i=1", "__REALTIME_TIMESTAMP": "1766059200000000",
       "_COMM": "sshd", "_PID": "1234",
       "MESSAGE": "Failed password for root from 203.0.113.10 port 51000 ssh2"}
[e] = parse_journal_lines(ctx, [json.dumps(rec), "not json"])
print(e.event_type, e.peer_ip, e.data["peer_trust_class"], is_block_eligible(e))
# ssh_auth_failed 203.0.113.10 forgeable False

print([x.event_type for x in parse_audit_lines(ctx, [
  'type=USER_LOGIN msg=audit(1766059200.000:101): pid=1 uid=0 acct="root" addr=203.0.113.10 res=failed'])])
# ['login_failed']  (audit addr= is inferred, monitor-only)

[m] = parse_macos_lines(ctx, [json.dumps({
  "timestamp": "2026-12-18T12:00:00Z", "traceID": 7,
  "eventMessage": "Failed password for root from <private> port 51000 ssh2"})])
print(m.event_type, m.data["network"], m.data["tags"])
# ssh_auth_failed None ['authentication', 'partial_monitor', 'monitor_only']

print(parse_ss(['tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))']))
# {('tcp', '0.0.0.0', 22, 'sshd')}
print(parse_lsof(["nc 2 alice 3u IPv4 0x1 0t0 TCP *:4444 (LISTEN)"]))
# {('tcp', '*', 4444, 'nc')}
print(len(diff_persistence(ctx, "linux", {"/etc/cron.d/a": "h1"},
                           {"/etc/cron.d/a": "h2"}, "2026-12-18T12:00:00Z")))  # 1
print(all(v is False for v in CAPABILITY_FLAGS.values()),
      capability_enabled("cap.unknown"))   # True False
```

Notes: malformed lines are quarantined/skipped, never fatal;
redacted macOS fields stay absent, never defaulted; eslogger records
(`parse_macos_lines(..., kind="eslogger")`) are tagged
`coverage_unsupported`; listener/persistence diffs are alert-only and
prove no port-scan coverage. Windows equivalents:
`collectors.windows_events.parse_windows_event_xml(ctx, xml)` /
`parse_windows_events(ctx, xml_texts)` (exact channels, DOCTYPE/XXE
and duplicate fields quarantined, command lines/script blocks never
captured), `collectors.windows_persistence.diff_windows_persistence`,
and the monitor-only gate:

```python
from ai_soc.config import parse
from ai_soc.rules import Candidate
from ai_soc.collectors.windows_monitor import evaluate_windows_candidate, subtract_protected
cfg = parse(open("config/soc.windows.example.json").read())
print(evaluate_windows_candidate(cfg, Candidate("r", "203.0.113.10", 3389, ("e1",))))
# WindowsMonitorDecision(action='monitor_recommend',
#   reason_code='backend_unqualified_windows_monitor_only', …, enforce=False)
print(subtract_protected(cfg, [Candidate("r", "192.168.1.5", 3389, ("e1",))]))
# ([], [WindowsMonitorDecision(action='refuse', reason_code='protected_range', …)])
```

Windows `enforce` is always `False`; there is no explicit-block
override of allowlist/protected/admin-lockout.

## 6. SOHO / AI / alerts (Module 4) — recommend-only, AI off by default

```python
from ai_soc.envelope import validate
from ai_soc.soho.ai_egress import AiTriage, build_summary, tokenise
from ai_soc.soho.outbox import Outbox
from ai_soc.soho.alerts import render_text_alert, render_html_alert

e = validate({"schema_version": "1", "event_id": "e1", "host_id": "h1",
  "platform": "linux", "source_id": "linux.sshd", "boot_id": "b1",
  "observed_at_utc": "2026-12-18T11:59:00Z",
  "ingested_at_utc": "2026-12-18T11:59:01Z",
  "event_type": "ssh_auth_failed", "outcome": "failure", "severity": "high",
  "target_user": "alice", "process": {"name": "sshd", "pid": 42},
  "network": {"peer_ip": "203.0.113.9", "direction": "inbound"},
  "peer_trust_class": "unforgeable", "raw_ref": "raw/x", "tags": []})
s = build_summary([e], token_key=b"k" * 32)
print(sorted(s), s["peer_ips"])   # closed field list; [] unless owner opt-in
print(AiTriage().triage(s))
# {'summary': "1 events: {'ssh_auth_failed': 1}", 'cited_event_ids': ['e1'],
#  'recommendation': 'human_review', 'confidence': 'low', 'untrusted': True,
#  'ai_used': False, 'fallback_reason': 'ai_disabled', 'recommend_only': True}

box = Outbox(max_entries=2)
ids = [box.enqueue(s, f"2026-12-18T12:0{i}:00Z") for i in range(3)]
print(box.stats())   # {'pending': 2, 'pending_bytes': 872, 'dropped_gap': 1, 'acked': 0}

print(render_text_alert("Test <b>", ["line"]))
print(render_html_alert("Test <b>", ["<script>x</script>"]))
# <h2>Test &lt;b&gt;</h2><ul><li>&lt;script&gt;x&lt;/script&gt;</li></ul>
```

Rules: raw logs, command lines, names and tags never egress; users/
hosts are keyed-HMAC tokens (`tokenise(kind, value, key, epoch)`);
peer IPs only with explicit owner opt-in; a provider must be pinned
in protected-tier config (`ProviderPin`, https only, redirects
refused) and even then output is untrusted, cited-ID-checked and
recommend-only. `Outbox.ack` requires an authenticated ack (injected
verifier); overflow drops oldest with a loud `dropped_gap`, never
silently. `CollectorClient` (enrol/revoke/flush/intake_hint) and
`RecommendationIntake.accept` model Tier 1 with injected
transport/verifier — there is no live network transport, and a
collector hint never authorises a block. Alert rendering escapes
HTML and strips control sequences; alert **delivery** is not
implemented.

## 7. Hardening (Module 5 + V7–V9) — simulator, IPC, lifecycle, plans

### 7.1 Dry-run simulator (zero firewall writes)

```python
from ai_soc.hardening.simulator import DryRunSimulator
s = DryRunSimulator()
r = s.apply_candidate("203.0.113.10", 300, wall=1000, mono=100, request_id="r1")
print(r, s.firewall_writes)
# {'request_id': 'r1', 'op': 'APPLY_CANDIDATE', 'outcome': 'blk-1', 'state': 'done'} []
print(s.apply_candidate("203.0.113.10", 300, wall=1000, mono=100,
                        request_id="r1") == r)   # True: replay, handler ran once
print(s.remove(r["outcome"]))                    # True: removal never gated
```

The simulator re-derives the candidate from the decoded IPC frame,
re-runs policy, checks host/config generation/TTL and any registered
signed approval; `firewall_writes` must stay `[]`.

### 7.2 IPC framing, lifecycle, approval, manifest, peer-auth

```python
from ai_soc.hardening.ipc import encode_frame, decode_frame, IpcGate
f = encode_frame({"op": "STATUS", "request_id": "r1"})
print(len(f), decode_frame(f))        # 37 {'op': 'STATUS', 'request_id': 'r1'}

from ai_soc.hardening.lifecycle import Lifecycle
lc = Lifecycle("boot-1")
b = lc.apply("203.0.113.10", 300, wall=1000, mono=100)
print(b, lc.remove(b))                # blk-1 True

from ai_soc.hardening.manifest import load_manifest, validate_manifest
doc, entries = load_manifest(open("release/licence-manifest.json").read())
print(doc["status"], len(entries),
      validate_manifest(entries, release_tag=doc["release_tag"]))
# draft-unsigned-unverified 20 True
```

IPC frames are 4-byte big-endian length-prefixed JSON, ≤ 16 KiB,
typed ops only (`STATUS`, `APPLY_CANDIDATE`, `REMOVE_BLOCK`,
`DISABLE_AND_DRAIN`), duplicate keys rejected, replay returns the
original receipt. Lifecycle enforces TTL ≤ 300 s with no renewal,
reject-at-32 (never evict), 600 blocked-seconds/peer/rolling-24 h
then 600 s cooldown, dual-clock expiry; `remove`/`drain`/
`expire_due` are never gated. Approvals
(`hardening.approval.mint_approval`, `Approval.consume`,
`ApprovalGate.consume`) are 60 s, single-use, dual-clock and
action-hash-bound; unsigned or unpinned approvals always refuse, and
a bare `approval_id` is never authority. Peer-auth
(`hardening.peer_auth.PeerAuthPolicy(entries).decide(peer, op)`,
`bind_session`, `PeerSession.authorize`, `PeerRateLimiter`) is
deny-by-default with exact UID+GID / SID allowlists, PID diagnostic
only, and `cap.ipc.peer_auth` off — so the default policy refuses
every op; macOS/Windows adapters unconditionally deny until proven.

### 7.3 Linux firewall plan builders (argv data only — never execute)

```python
from ai_soc.hardening import nftables_plan, firewalld_plan, ufw_plan
for mod in (nftables_plan, firewalld_plan, ufw_plan):
    print(mod.apply_plan("203.0.113.10", 300))
    try:
        mod.apply_plan("203.0.113.10", 300, mode="enforce")
    except Exception as exc:
        print("enforce refused", type(exc).__name__, exc)
```

Expected (verified): each returns a plan with `dry_run=True`,
`executes=False` (nftables: `argv=('nft', '-f', '-')` with stdin
payload `add element inet ai_soc blocked4 { 203.0.113.10 timeout
300s }`; firewalld: runtime rich rule with `--timeout=300`, never
`--permanent`/`--reload`; UFW: `insert 1 deny in … comment
ai-soc-owned:203.0.113.10:any` with
`requires_supervised_expiry=True`), and enforce mode raises
`refused_backend_unqualified` for all three. Each builder also has
`setup_plan` / `refresh_plan` (delete-then-add) / `remove_plan` /
`verify_plan` / `rollback_plan` (own artefacts only, never
flush/reset/reload); firewalld adds `query_plan`/`reconcile_plan`,
UFW adds `LeaseRecord`/`reconcile_plan`, nftables adds `check_plan`.
Protected, mapped, zone-id, CIDR, multicast, broadcast, unspecified
and metacharacter peers are refused; pass local/gateway/DNS addresses
via `extra_protected=` so they are refused too. **Warning:** do not
run the printed argv by hand and call it an AI SOC block — ownership,
expiry, audit and rollback would be outside the contract.

## 8. VERIFY probes (V1, V3–V6, V10, V11) — evidence analysis only

### 8.1 Linux V5/V6 CLI

```bash
python3 scripts/probe_linux_evidence.py --synthetic
python3 scripts/probe_linux_evidence.py --help
```

Expected: evidence JSON (`ai-soc.verify-evidence/v1`) ending
`"verdict": "insufficient_evidence_flags_stay_off"`, both
`cap.linux.*` flags `false`, `block_eligible: 0`. Real use:
`--journal FILE.jsonl --audit FILE --auditctl-status FILE
--build-id ID` over operator-supplied files only — it runs no host
commands and changes nothing. Library form:
`ai_soc.probes.linux_evidence.build_evidence(journal_records=…,
audit_lines=…, auditctl_status_text=…, build_id=…)`,
`analyze_journal`, `analyze_audit_lines`, `parse_auditctl_status`.

### 8.2 macOS V10/V3, Windows V1, Windows V4+V11 (library)

```python
from ai_soc.probes.macos_coverage import build_evidence, lint_macos_claims
ev = build_evidence()
print(ev["verdict"], ev["flags"], ev["block_eligible"])
# insufficient_evidence_flags_stay_off
# {'cap.macos.monitor_coverage': False, 'cap.macos.endpoint_security': False} 0
print(lint_macos_claims("macOS partial-monitor only"))   # []

from ai_soc.probes.sysmon_evidence import validate_sysmon_evidence
v = validate_sysmon_evidence({})
print(v["state"], v["flag_enabled"], v["verdict"])
# unsupported False insufficient_evidence_flag_stays_off

from ai_soc.probes.windows_wfp_policy import validate_v4_v11
w = validate_v4_v11({}, {})
print(w["complete"], w["flags_off"], w["enforce"], w["state"])
# False True False monitor_only
```

`analyze_unified` / `analyze_eslogger` / `analyze_persistence` /
`analyze_listeners` / `validate_es_evidence` / `resolve_es_truth`
(macOS), `parse_sysmon_xml_result` / `analyze_sysmon_events` /
`analyze_loss_observations` / `config_sha256` (Sysmon; command lines
never captured, `NOT_EVALUABLE`), and `validate_expiry_evidence` /
`validate_policy_evidence` / `analyze_effective_policy` /
`analyze_wfp_arbitration` / `protected_subtract_plan` /
`canonical_plan_hash` / `SupervisedLease` / `PersistedIntent` /
`reconcile_intents` / `enforce_allowed` (Windows) follow the same
pattern: pure analysis of supplied evidence; a complete checklist is
human-review-ready for that exact edition/build/UBR only and never
flips a flag or enables blocking. macOS remains partial-monitor
only; Windows remains monitor-only.

## 9. Release integrity (V2/V12)

```bash
python3 scripts/verify_release.py            # draft check
python3 scripts/verify_release.py --release  # must FAIL today
```

Expected (verified): draft check prints two `WARN:` lines (19
unverified external/excluded entries; pending-tag `ai-soc-soho`) then
`verify_release: OK (draft)`, exit 0. `--release` prints the same
warnings plus three `FAIL:` lines (draft manifest, pending-tag,
shipped entries not verified) and `verify_release: 3 failure(s)`,
exit 1 — correct, because no signed tag exists and the manifest is
draft-unsigned. Do not “fix” this by editing the manifest to claim
verification; follow `docs/RELEASE_PROCESS.md` (dedicated signing
key held by the owner, never in repo/CI/LLM).

## 10. VM / disposable-machine scripts (manual VERIFY matrices)

These scripts fingerprint the machine, print dry-run plans or a
synthetic probe, byte-compare firewall state before/after where
applicable, and print the manual fault matrix. They **apply
nothing**, but they are still disposable-machine only: never set the
confirmation variable on a real host. Without it each script refuses
fail-closed with exit 2 (verified for the four shell scripts):

```text
Refusing (fail-closed): set AI_SOC_VM_CONFIRMED=disposable-vm in a disposable VM only
```

| Script | Machine | Confirm with | Also requires |
|---|---|---|---|
| `scripts/vm_nftables_verify.sh` (V8) | disposable Linux VM | `AI_SOC_VM_CONFIRMED=disposable-vm` | `nft`, `python3`, `sha256sum`, repo root, no pre-existing `inet ai_soc` table |
| `scripts/vm_firewalld_verify.sh` (V9) | disposable Linux VM | `AI_SOC_VM_CONFIRMED=disposable-vm` | `firewall-cmd`, `python3`, `sha256sum`, repo root |
| `scripts/vm_ufw_verify.sh` (V9) | disposable Linux VM | `AI_SOC_VM_CONFIRMED=disposable-vm` | `ufw`, `python3`, `sha256sum`, repo root |
| `scripts/mac_macos_verify.sh` (V10/V3) | disposable Mac/VM | `AI_SOC_MAC_CONFIRMED=disposable-mac` | macOS, `sw_vers`, `python3`, repo root |
| `scripts/win_sysmon_verify.ps1` (V1) | disposable Windows VM | `$env:AI_SOC_VM_CONFIRMED='disposable-vm'` | PowerShell, repo root |
| `scripts/win_wfp_policy_verify.ps1` (V4+V11) | disposable Windows VM | `$env:AI_SOC_VM_CONFIRMED='disposable-vm'` | PowerShell, repo root |

Example (inside the disposable VM only):

```bash
cd ai-soc-soho
AI_SOC_VM_CONFIRMED=disposable-vm sh scripts/vm_nftables_verify.sh
```

Expected shape: fingerprint, baseline hash, printed argv/payload
plans, `DRY-RUN ZERO-WRITE OK`, then the manual matrix. Record
expected vs observed for every matrix case (intended blocked,
unrelated reachable, session preserved, expiry with agent killed,
reboot/sleep/clock jump, manager reload/flush, Docker hook,
break-glass removal, rollback to baseline). Any failure = flag stays
off. The scripts do not flip flags; evidence goes to human review
per `docs/VERIFY_TEST_PLAN.md`. Rollback if a manual matrix step was
performed by hand in the VM: remove only agent-owned artefacts named
in the matrix (own nftables table / own rich rules / own UFW comment
rules / own Windows rule group), verify the baseline, then discard
or snapshot-reset the VM. Never flush a whole ruleset, reset UFW, or
reload firewalld as “rollback”.

## 11. Troubleshooting

- **`ModuleNotFoundError: ai_soc`** — run from the repo root with
  `PYTHONPATH=src` (PowerShell: `$env:PYTHONPATH = "src"`).
- **Config validation error** — fix the named key; unknown keys,
  duplicate keys, wrong types and widened invariants are rejected
  deliberately. Keep `dry_run`, auto-block/AI off, raw logs off.
- **`refused_backend_unqualified`** — expected: the VERIFY flag for
  that backend is off. This is the safe state, not a bug to bypass.
- **A source shows no events** — treat as unknown/lossy until
  producer, prerequisites, benign probe and loss signal are checked.
  Never report “no attacks” from silence.
- **VM script refuses** — you are not on a confirmed disposable
  machine, a required binary is missing, or own-state already exists.
  Do not work around the refusal on a real host.
- **`verify_release.py --release` fails** — expected until a signed
  tag and verified per-tag manifest exist (V2/V12).

## 12. What to do next / claim ceiling

Supported today: evaluate the contracts, validate config, run tests
and probes, assess P0 coverage (`docs/MINIMUM_LOG_ASSESSMENT.md`),
and collect exact-build VERIFY evidence in disposable VMs. Not
supported: installing a protective agent, auto-blocking on any
platform, macOS blocking, Windows enforcement, shipping optional
components, or claiming any V1–V12 capability. Those require the
evidence, human flag flip in protected-tier config, and the
packaging/reader/actuator work listed as deferred in
`docs/TRACEABILITY.md` and `docs/OPERATOR_GUIDE.md`.


---

## Linux monitor MVP — running program (205 tests)

```bash
PYTHONPATH=src python3 -m ai_soc doctor
PYTHONPATH=src python3 -m ai_soc run --once
PYTHONPATH=src python3 -m ai_soc run --once --no-journal --file /var/log/auth.log
PYTHONPATH=src python3 -m ai_soc replay /path/to/auth.log
PYTHONPATH=src python3 -m ai_soc status
PYTHONPATH=src python3 -m ai_soc incidents
PYTHONPATH=src python3 -m ai_soc events --limit 20
PYTHONPATH=src python3 -m ai_soc watch --ingest --iterations 5
PYTHONPATH=src python3 -m ai_soc rules
PYTHONPATH=src python3 -m ai_soc config
PYTHONPATH=src python3 -m ai_soc verify
PYTHONPATH=src python3 -m ai_soc digest --hours 24
```

Global options `--config`, `--db`, `--rules`, `--json` may precede the
command. Default ruleset: `config/rules.linux-mvp.json`; default DB:
`data/soc.db`; alerts append to `data/alerts.log` and print to stderr.
Expected: 50 forgeable SSH failures replay to **1 open alert incident
(event_count 50, block_eligible false)** and no block is applied.
Monitor-only, enforce NO-GO, no network listener. Design and limits:
`docs/CLAUDE_DESIGN.md`.
