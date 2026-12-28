# SPDX-License-Identifier: AGPL-3.0-only
"""Plain-file tail and replay for Linux logs (auth.log / audit.log /
journal JSON exports).  Cursor = (inode, offset); rotation or
truncation resets to offset 0 and is reported, never silently skipped.
Parsing reuses the pure collectors; unparseable lines are counted as
quarantine by the caller, with only a hash retained.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from ai_soc.collectors.audit import parse_audit_line
from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.journal import parse_journal_record
from ai_soc.envelope import Envelope

# auth.log / secure syslog prefix: "Dec 28 03:04:05 host sshd[123]: msg"
_SYSLOG = re.compile(
    r"^(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})|(?P<iso>\S+))\s+\S+\s+"
    r"(?P<comm>[A-Za-z0-9_.\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


@dataclass(frozen=True)
class FileCursor:
    inode: int
    offset: int

    def encode(self) -> str:
        return json.dumps({"inode": self.inode, "offset": self.offset},
                          sort_keys=True)

    @classmethod
    def decode(cls, text: str | None) -> "FileCursor | None":
        if not text:
            return None
        try:
            data = json.loads(text)
            return cls(int(data["inode"]), int(data["offset"]))
        except (ValueError, TypeError, KeyError):
            return None


def _syslog_observed(match: re.Match, ctx: CollectorContext) -> str:
    iso = match.group("iso")
    if iso:
        try:
            dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return ctx.ingested_at_utc
    # Year-less syslog stamps: use ingestion year (documented limit;
    # journald JSON with real timestamps is preferred where available).
    try:
        year = int(ctx.ingested_at_utc[:4])
        hh, mm, ss = (int(x) for x in match.group("time").split(":"))
        dt = datetime(year, _MONTHS[match.group("mon")],
                      int(match.group("day")), hh, mm, ss,
                      tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, KeyError):
        return ctx.ingested_at_utc


def parse_linux_line(ctx: CollectorContext, line: str,
                     *, record_id: str | None = None) -> Envelope | None:
    """Parse one line of journal JSON, auditd text, or auth.log syslog."""
    text = line.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            rec = json.loads(text)
        except json.JSONDecodeError:
            return None
        if isinstance(rec, dict):
            if record_id and not rec.get("__CURSOR"):
                rec = dict(rec, __CURSOR=record_id)
            return parse_journal_record(ctx, rec)
        return None
    if text.startswith("type=") and "msg=audit(" in text:
        return parse_audit_line(ctx, text)
    match = _SYSLOG.match(text)
    if match:
        observed = _syslog_observed(match, ctx)
        epoch = str(int(datetime.strptime(
            observed, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc).timestamp() * 1_000_000))
        rec = {"MESSAGE": match.group("msg"),
               "_COMM": match.group("comm"),
               "SYSLOG_IDENTIFIER": match.group("comm"),
               "__REALTIME_TIMESTAMP": epoch,
               "__CURSOR": record_id}
        if match.group("pid"):
            rec["_PID"] = match.group("pid")
        return parse_journal_record(ctx, rec)
    return None


@dataclass
class TailBatch:
    lines: list[str]
    cursor: FileCursor
    rotated: bool = False


class FileTailer:
    """Incremental reader honouring a persisted (inode, offset) cursor."""

    def __init__(self, path: str | Path, cursor: FileCursor | None = None,
                 *, max_lines: int = 10000) -> None:
        self.path = Path(path)
        self.cursor = cursor
        self.max_lines = max_lines

    def read_new(self) -> TailBatch:
        stat = self.path.stat()  # OSError propagates: caller marks degraded
        rotated = False
        offset = 0
        if self.cursor is not None:
            if self.cursor.inode != stat.st_ino or \
                    self.cursor.offset > stat.st_size:
                rotated = True
            else:
                offset = self.cursor.offset
        lines: list[str] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            for line in fh:
                lines.append(line.rstrip("\n"))
                if len(lines) >= self.max_lines:
                    break
            new_offset = fh.tell()
        self.cursor = FileCursor(stat.st_ino, new_offset)
        return TailBatch(lines, self.cursor, rotated)


def replay_file(ctx: CollectorContext, path: str | Path) -> tuple[list[Envelope], int]:
    """Replay a whole file; returns (envelopes, quarantined_line_count)."""
    envelopes: list[Envelope] = []
    quarantined = 0
    with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
        for number, line in enumerate(fh, 1):
            if not line.strip():
                continue
            env = parse_linux_line(ctx, line, record_id=f"replay:{number}")
            if env is None:
                quarantined += 1
            else:
                envelopes.append(env)
    return envelopes, quarantined


def parse_lines(ctx: CollectorContext, lines: Iterable[str],
                *, source_name: str = "file") -> tuple[list[Envelope], list[str]]:
    envelopes, bad = [], []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        env = parse_linux_line(ctx, line,
                               record_id=f"{source_name}:{number}")
        if env is None:
            bad.append(line)
        else:
            envelopes.append(env)
    return envelopes, bad
