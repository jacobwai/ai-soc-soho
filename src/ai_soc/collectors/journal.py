# SPDX-License-Identifier: AGPL-3.0-only
"""Linux journald JSON parser (pure). Peer IP sits in MESSAGE text,
which is forgeable, so peer_trust_class is "forgeable" and these events
can never authorise a block (Contract 4) until cap.linux.journal_
unforgeable is proven on the exact build -- and even then only trusted
fields, never message text, could qualify.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from ai_soc.envelope import Envelope
from .common import CollectorContext, iso_utc, make_envelope

_SSH_FAIL = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
_SSH_OK = re.compile(r"Accepted \S+ for (\S+) from (\S+) port (\d+)")
_SUDO = re.compile(r"(\S+) : TTY=.*USER=(\S+) ; COMMAND=")


def parse_journal_record(ctx: CollectorContext, rec: dict[str, Any]) -> Envelope | None:
    msg = rec.get("MESSAGE")
    if not isinstance(msg, str):
        return None
    ts_raw = rec.get("__REALTIME_TIMESTAMP")
    try:
        observed = iso_utc(int(ts_raw) / 1_000_000)
    except (TypeError, ValueError, OverflowError, OSError):
        observed = ctx.ingested_at_utc
    cursor = rec.get("__CURSOR")
    comm = rec.get("_COMM") or rec.get("SYSLOG_IDENTIFIER") or ""
    proc = {"name": comm, "pid": int(rec["_PID"])} if str(rec.get("_PID", "")).isdigit() else {"name": comm}
    for regex, etype, outcome in ((_SSH_FAIL, "ssh_auth_failed", "failure"),
                                  (_SSH_OK, "login_succeeded", "success")):
        m = regex.search(msg)
        if m and comm in ("sshd", ""):
            user, peer, port = m.groups()
            return make_envelope(
                ctx, platform="linux", source_id="linux.journal.sshd",
                source_record_id=cursor, observed_at_utc=observed,
                event_type=etype, outcome=outcome, target_user=user,
                process=proc,
                network={"peer_ip": peer, "peer_port": int(port),
                         "local_port": 22, "protocol": "tcp",
                         "direction": "inbound",
                         "action": "denied" if outcome == "failure" else "allowed"},
                peer_trust_class="forgeable",
                tags=("authentication", "monitor_only"))
    m = _SUDO.search(msg)
    if m:
        return make_envelope(
            ctx, platform="linux", source_id="linux.journal.sudo",
            source_record_id=cursor, observed_at_utc=observed,
            event_type="privilege_elevation", outcome="success",
            actor_user=m.group(1), target_user=m.group(2), process=proc,
            tags=("privilege",))
    return None


def parse_journal_lines(ctx: CollectorContext, lines: Iterable[str]) -> list[Envelope]:
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue  # quarantine: unparseable producer output, never guess
        if isinstance(rec, dict):
            env = parse_journal_record(ctx, rec)
            if env is not None:
                out.append(env)
    return out
