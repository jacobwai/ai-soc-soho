# V5/V6 Linux evidence probes (read-only)

`scripts/probe_linux_evidence.py` analyses operator-supplied files only:
journald JSON lines (`journalctl -o json` export), audit.log lines, and
`auditctl -s` text. It runs no host commands, changes nothing, and
flips no flags. `--synthetic` runs embedded fixtures.

- **V5 `cap.linux.journal_unforgeable`**: trusted underscore fields vs
  sender-controlled MESSAGE/SYSLOG_IDENTIFIER; forgery indicators
  (claims sshd but `_COMM` differs, sshd not root uid, no trusted
  transport). Peer IP is MESSAGE-only today ⇒ `forgeable`, never
  block-eligible. Flag flip needs clean-VM forgery/flood evidence on
  the exact distro/systemd build (VERIFY_TEST_PLAN V5).
- **V6 `cap.linux.auditd_coverage`**: P0 audit types present/missing,
  `addr=` provenance stays `inferred`, lost-counter visibility from
  supplied `auditctl -s`. Flip needs rule digest + install/rollback +
  flood/loss evidence per distro (V6).

Evidence JSON schema `ai-soc.verify-evidence/v1`, verdict always
`insufficient_evidence_flags_stay_off` from this harness alone.
