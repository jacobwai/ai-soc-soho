#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only V5/V6 probe: analyse operator-supplied files, print evidence
JSON. Runs no host commands, changes nothing, flips no flags.
Usage: probe_linux_evidence.py [--journal FILE.jsonl] [--audit FILE]
       [--auditctl-status FILE] [--build-id ID] [--synthetic]"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai_soc.probes.linux_evidence import build_evidence  # noqa: E402

SYNTHETIC_JOURNAL = [
    {"MESSAGE": "Failed password for root from 203.0.113.9 port 22 ssh2",
     "_COMM": "sshd", "_PID": "100", "_UID": "0", "_TRANSPORT": "syslog",
     "SYSLOG_IDENTIFIER": "sshd"},
    {"MESSAGE": "Failed password for root from 198.51.100.7 port 22 ssh2",
     "_COMM": "logger", "_PID": "200", "_UID": "1000",
     "_TRANSPORT": "journal", "SYSLOG_IDENTIFIER": "sshd"},
]
SYNTHETIC_AUDIT = [
    'type=USER_LOGIN msg=audit(1700000000.1:1): pid=1 uid=0 acct="root" '
    'addr=203.0.113.9 res=failed',
    'type=DAEMON_START msg=audit(1700000000.2:2): op=start res=success',
]

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--journal"); p.add_argument("--audit")
    p.add_argument("--auditctl-status"); p.add_argument("--build-id", default="unspecified")
    p.add_argument("--synthetic", action="store_true")
    a = p.parse_args()
    journal, audit, status = [], [], ""
    if a.synthetic:
        journal, audit = SYNTHETIC_JOURNAL, SYNTHETIC_AUDIT
        status = "enabled 1\nlost 0\nbacklog 0\n"
    if a.journal:
        journal = [json.loads(x) for x in Path(a.journal).read_text().splitlines() if x.strip()]
    if a.audit:
        audit = Path(a.audit).read_text().splitlines()
    if a.auditctl_status:
        status = Path(a.auditctl_status).read_text()
    print(json.dumps(build_evidence(journal_records=journal, audit_lines=audit,
                                    auditctl_status_text=status,
                                    build_id=a.build_id), indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
