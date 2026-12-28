# SPDX-License-Identifier: AGPL-3.0-only
"""journald reader via `journalctl --output=json` (read-only).

The command is built as an argv list (never a shell string), asks only
for the sshd/sudo identifiers by default, resumes from the persisted
__CURSOR, and is bounded per batch.  No journal state is modified.
On non-systemd hosts the caller falls back to file tail and reports
the source degraded -- absence is visible, never silent.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field

from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.journal import parse_journal_record
from ai_soc.envelope import Envelope

DEFAULT_IDENTIFIERS = ("sshd", "sshd-session", "sudo")


def journalctl_command(*, cursor: str | None = None, lines: int = 1000,
                       identifiers: tuple[str, ...] = DEFAULT_IDENTIFIERS,
                       follow: bool = False) -> list[str]:
    if not isinstance(lines, int) or isinstance(lines, bool) \
            or not 1 <= lines <= 100000:
        raise ValueError("bad_lines")
    cmd = ["journalctl", "--output=json", "--no-pager",
           f"--lines={lines}"]
    for ident in identifiers:
        if not ident or any(c.isspace() for c in ident):
            raise ValueError(f"bad_identifier:{ident!r}")
        cmd.append(f"SYSLOG_IDENTIFIER={ident}")
    if cursor:
        cmd.append(f"--after-cursor={cursor}")
    if follow:
        cmd.append("--follow")
    return cmd


@dataclass
class JournalBatch:
    envelopes: list[Envelope] = field(default_factory=list)
    quarantined: list[str] = field(default_factory=list)
    cursor: str | None = None
    records_seen: int = 0


class JournalReader:
    def __init__(self, ctx: CollectorContext, *,
                 identifiers: tuple[str, ...] = DEFAULT_IDENTIFIERS,
                 executable: str = "journalctl") -> None:
        self.ctx = ctx
        self.identifiers = identifiers
        self.executable = executable

    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def read_batch(self, *, cursor: str | None = None,
                   lines: int = 1000, timeout: float = 15.0) -> JournalBatch:
        cmd = journalctl_command(cursor=cursor, lines=lines,
                                 identifiers=self.identifiers)
        cmd[0] = self.executable
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, check=False)
        if proc.returncode != 0:
            raise OSError(
                f"journalctl_failed:rc={proc.returncode}:"
                f"{(proc.stderr or '').strip()[:200]}")
        batch = JournalBatch(cursor=cursor)
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            batch.records_seen += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                batch.quarantined.append(line)
                continue
            if isinstance(rec, dict) and rec.get("__CURSOR"):
                batch.cursor = str(rec["__CURSOR"])
            env = parse_journal_record(self.ctx, rec) \
                if isinstance(rec, dict) else None
            if env is None:
                # A well-formed journal record we do not model is not
                # quarantine; only unparseable output is.
                continue
            batch.envelopes.append(env)
        return batch
