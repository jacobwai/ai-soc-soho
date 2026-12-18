# Module 3 — Windows Collectors + Monitor-Only Gate (pure parsers)

Status: integrated locally, **not pushed**. Python 3.11+ stdlib only.
Parsers only: no I/O, no subprocess, no network, no firewall writes.
Windows is **monitor-only in v1** (Contract 2/D4); `enforce` is
always `False`, even under an enforce/auto-block config (tested).
All VERIFY capability flags default off (G8); no registry source
claims `enforce`.

## Critical contract fix

The Gemini draft's `windows_monitor` had an
`explicit_block_override` that let an explicit Windows block override
the allowlist/admin-lockout protection. That violates Contract 5 and
was **removed entirely** — the parameter does not exist (tested via
signature inspection and `TypeError` on use). On Windows an explicit
block beats a conflicting allow rule, which is exactly why
allowlisting is **subtractive**: protected/allowlisted/admin-lockout
candidates are removed before any apply (`subtract_protected`), allow
rules are not a rescue mechanism, and a block is never an override.
Protected set, allowlist and admin-lockout (established admin peers,
recent admin-auth sources, own addresses) always win; refusals carry
Contract 5 reason codes. `WindowsMonitorDecision(enforce=True)`
raises.

## Provenance

- Gemini (cloud browser only, selector **Auto**, one prompt,
  18 Dec 2026) generated Module 3 Windows from the embedded spec.
- As with Modules 1–2, the exact Gemini text was not in the
  integrating agent's context, so this is a reconstruction from the
  spec reconciled against CONTRACTS.md v0.4 and the actual
  Module 1/2 APIs — not verbatim Gemini output. The
  `explicit_block_override` removal above is the one deliberate
  deviation from the draft's described behaviour.
- Licence headers: `AGPL-3.0-only`.

## Trust decisions (Contract 4)

- Security 4625 `IpAddress` in canonical event XML is the Contract 4
  unforgeable-peer example; LogonType 10 maps to `rdp_logon_failed`
  (closed block-eligible list), other logon types stay generic
  `login_failed` and ineligible. The attempted username is
  attacker-controlled (`target_user_untrusted` tag). Eligibility
  never implies Windows enforcement — the monitor gate still refuses
  to enforce.
- WFP 5157 (failure-only by default) / 5156 (high-volume, opt-in tag)
  peer fields stay `inferred` until `cap.windows.effective_policy`;
  WFP events are banned block evidence regardless.
- Sysmon events are tagged `sysmon_unverified_capability`, peer
  `inferred`, registry state `unsupported` until
  `cap.windows.sysmon_builtin` proves built-in availability per exact
  Windows edition/build (V1) — standalone Sysmon is proprietary and
  not a core dependency.
- 4688 command lines and 4104 script-block text are never captured
  into the envelope (Contract 3 raw retention default off; 4688
  command-line capture must be proven separately).
- 1100/1101/1102/1104 are loss signals; unknown event IDs, malformed
  XML and DOCTYPE/ENTITY (XXE) documents are quarantined (skipped),
  never guessed.
- Persistence snapshot diff (services/tasks/Run keys/WMI/startup,
  injected name→hash snapshots; values never emitted) is alert-only.

## Sysmon / WFP notes (VERIFY, all flags off)

- `cap.windows.sysmon_builtin`† (V1): built-in Sysmon availability,
  enablement and event schema per edition (incl. Home) and
  coexistence with standalone must be proven on exact builds before
  Sysmon is a P0 producer; Sysmon Event 3 is the alternative to
  high-volume 5156 only after that.
- `cap.windows.wfp_expiry`† (V4): Windows enforce requires
  independent hard expiry proven on the exact build; WFP
  dynamic-session objects (die with owning process) are the
  preferred mechanism to prove, not an assumed fact. A persistent
  firewall rule plus best-effort timer is not a substitute.
- `cap.windows.effective_policy`† (V11): effective-policy read-back
  (explicit block vs allow, authenticated bypass, GPO merge) must be
  proven; until then allowlisting is subtractive-only as above.
- Audit subcategories are enabled by GUID with consent + rollback
  (registry `install_changes`); Task Scheduler Operational is off by
  default, hence `windows.security.persistence` is `partial`.

## Files

`src/ai_soc/collectors/{windows_events,windows_persistence,windows_monitor}.py`,
registry Windows entries + flags in `collectors/registry.py`,
`tests/test_module3.py` (synthetic fixtures only). Run:
`PYTHONPATH=src python3 -m unittest discover -s tests -v` — 35 tests
OK (16 Module 1 + 8 Module 2 + 11 Module 3) at integration.

## Ambiguities / deferred

- Reader-tier plumbing (event-log subscription/bookmarks, registry/
  task/WMI snapshot collection, loss wiring into `SourceHealth`) is a
  later module; parsers take caller-supplied XML/snapshots only.
- LogonType 3 (network) is not mapped to `smb_logon_failed`: it is
  ambiguous (SMB/WinRM/other) and must not manufacture eligibility.
- Targeted 4657 registry SACLs, RDP/WinRM/SMB operational channels
  and Defender ASR events are not yet parsed; registry claims stay
  at the states above until producers + probes exist.
- Capability-flag overrides remain in-memory only (as Module 2).
