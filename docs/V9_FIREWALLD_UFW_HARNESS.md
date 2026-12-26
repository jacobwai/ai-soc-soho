# V9 firewalld / UFW harness (dry-run, flag off)

Status: command-plan builders only, **each backend separate**. **No
execution, no firewall writes on any host, enforce NO-GO.**
`cap.linux.firewalld_ufw_enforce` stays off until exact-build VM
evidence per backend (VERIFY_TEST_PLAN V9); one backend passing
never qualifies the other.

## Shared design
- **Planners are argv-only, never execute.** No subprocess/shell/
  render helper; a plan is an argv tuple (`FwCommandPlan`) for a
  future separately-authorised executor.
- **V8 validation reused** (`validate_peer/ttl/port` from the
  nftables planner): single peer only; protected ranges, IPv4-mapped
  IPv6 (any), zone ids, CIDR/prefix incl. `/0`, unspecified,
  multicast, broadcast, leading-dash and whitespace/metachar forms
  refused; caller-supplied local/gateway/DNS addresses
  (`extra_protected=`) refused as peers, malformed inputs fail
  closed. TTL 1–300s, optional TCP service port.
- `mode="enforce"` refused while the flag is off; removal/rollback
  planning **never gated** (Contract 7 -- expiry/rollback/
  break-glass must work with the flag off or backend disqualified;
  a Gemini QA suggestion to gate removal was rejected) but executes
  nothing here. Every plan is dry-run data: `dry_run=True`,
  `executes=False`, constructor-enforced.
- **Forbidden in every plan** (constructor-enforced):
  `--permanent`, `--reload`, `--complete-reload`,
  `--runtime-to-permanent`, panic on/off, `reset`, `disable`,
  `enable`, `flush`, `allow`, `route`, `--force`, `default`, `app`.
  Rollback removes only the agent's own recorded rules; an empty
  record means no plans — never a broad wipe.

## firewalld (`firewalld_plan.py`)
- **Runtime-only** single-peer rich rule in the default zone with
  native timeout:
  `firewall-cmd --add-rich-rule='rule family="ipv4" source
  address="<peer>" [port port="<p>" protocol="tcp"] drop'
  --timeout=<1-300>`. No `--permanent`, so rules never persist
  across reboot; a reload drops (never resurrects) them and the
  executor must detect that loss via verify plans, not silently
  re-apply. No zone is caller input — VM VERIFY must prove the
  default zone carries the protected service's traffic, else NO-GO.
- Exact argv: `firewall-cmd --add-rich-rule=<rule> --timeout=<1-300>`
  -- no `--zone` token, the default zone is implicit and never
  caller input. **Default-zone gate:** before any apply the executor
  must run the setup queries (`--state`, `--get-default-zone`,
  `--get-active-zones`, `--list-rich-rules`) and prove the default
  zone is active and carries the protected service's traffic; if
  not proven, refuse (NO-GO) -- never guess a `--zone`. Re-check
  after reload/interface/zone changes.
- Refresh = remove-then-add (re-adding may not extend the timeout);
  remove half is `noop_if_enoent`. Removal/rollback =
  `--remove-rich-rule=<exact own rule>`, ungated.
- Query/reconcile: `query_plan` is exact read-only
  `firewall-cmd --query-rich-rule=<exact rule>`; `reconcile_plan`
  emits one de-duplicated query per recorded peer so the executor
  detects reload/reboot loss against trusted records. It never
  re-applies: loss surfaces to lifecycle/policy for evidence
  re-derivation.

## UFW (`ufw_plan.py`)
- Single-peer deny inserted at position 1 (a pre-existing broad
  allow cannot shadow it), tagged with a deterministic unique
  comment including the peer:
  `ufw insert 1 deny in from <peer> to any [port <p> proto tcp]
  comment ai-soc-owned:<peer>:<p|any>`. Delete/refresh/rollback
  carry the exact specification **and** exact comment, so an
  operator's identical uncommented deny is never deleted.
- **UFW has no native TTL and rules persist across reboot.** Every
  apply/refresh plan carries `requires_supervised_expiry=True` and
  `supervised_expiry_seconds`: a future actuator must persist the
  removal intent and guarantee supervised expiry — watchdog plus
  boot cleanup, incl. agent death between write and recording —
  *before* applying, or this backend stays NO-GO. The planner
  schedules nothing. `LeaseRecord` (frozen dataclass: peer, port,
  deterministic comment, wall-clock `expires_at`) is the persisted
  record: **persist-before-apply** -- the actuator durably commits
  the lease (fsync/transaction) before executing the apply plan, so
  a crash between write and recording still leaves an overdue
  lease. Pure `reconcile_plan(leases, now)` de-duplicates by
  peer+port (earliest deadline wins) and returns
  delete-by-exact-spec+comment plans for overdue leases only; live
  leases are never silently re-applied. Boot/watchdog runs
  reconcile before accepting new applies. Tampered/mismatched
  lease records fail closed.
- Refresh = delete-then-insert with a new supervised deadline
  (replacement lease persisted before the insert).
  Removal/rollback = `ufw delete deny in from <peer> to any [...]
  comment ai-soc-owned:<peer>:<p|any>` by exact specification +
  comment (never by shifting rule number, never
  `reset`/`disable`/`reload`), ungated, `noop_if_enoent`,
  duplicates de-duplicated.
- IPv6 peers require UFW IPv6 enabled on the exact build
  (`IPV6=yes`), else NO-GO for v6.

## VM test scripts
`scripts/vm_firewalld_verify.sh` and `scripts/vm_ufw_verify.sh` —
**fail-closed**: refuse unless `AI_SOC_VM_CONFIRMED=disposable-vm`,
Linux, backend binary present/running, run from repo root, and no
pre-existing own/test-peer rule (unknown provenance is never adopted
or deleted). Each only reads state, prints argv plans, proves
dry-run zero-write by baseline byte-compare, then lists its manual
fault matrix (firewalld: runtime timeout, reload loss detection,
reboot, Docker hooks, break-glass remove; UFW: insert-1 vs broad
allow, supervised expiry with agent killed, reboot persistence +
boot cleanup, disable/enable/reload, delete-by-spec, break-glass
delete).

## Rollback plan
1. firewalld: `--remove-rich-rule=<exact own rule>` per recorded
   peer. UFW: `ufw delete deny in from <peer> to any [...]
   comment ai-soc-owned:<peer>:<p|any>` per recorded peer/lease.
   Both work with agent/DB down via trusted local path and are
   never capability-gated; absent rule is a no-op.
2. Verify state matches the pre-install baseline
   (`firewall-cmd --list-all`/`--list-rich-rules`,
   `ufw status verbose`/`numbered`).
3. Flag off, actuator disabled, monitor-only; record evidence.
Rollback never reloads, resets, disables or flushes anything.

## Provenance
V8 planner pattern and validation reused. QA routing for this
stage: Qwen (AMD Token Lab, main coding/QA LLM) returned empty
twice and GLM (backup) returned empty twice -- no verdict from
either; Gemini (cloud, guest, Auto) was the fallback and its
must-fixes are the ones applied above (unique per-peer UFW comment
+ delete by exact spec+comment, `LeaseRecord` + pure reconcile
planner with persist-before-apply, firewalld exact-argv/timeout +
default-zone gate + query reconcile, leading-zero/non-canonical
peer tests, `executes=False`/`dry_run=True` on all plans). One
Gemini suggestion was **rejected**: gating removal behind the
enforce flag would violate Contract 7 (removal/expiry/rollback is
never gated). 144 tests pass. Flag remains off; enforce NO-GO
pending exact-build VM evidence for each backend separately.
