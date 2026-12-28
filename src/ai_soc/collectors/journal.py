# SPDX-License-Identifier: AGPL-3.0-only
"""Linux journald JSON parser (pure). Peer IP sits in MESSAGE text,
which is forgeable, so peer_trust_class is "forgeable" and these events
can never authorise a block (Contract 4) until cap.linux.journal_
unforgeable is proven on the exact build -- and even then only trusted
fields, never message text, could qualify.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Iterable

from ai_soc.envelope import Envelope
from .common import CollectorContext, iso_utc, make_envelope

# D5: anchor on the LAST "from <ip> port <n>" in the message and
# validate the peer as a real IP.  An attacker-chosen username that
# itself looks like an IP (or contains "from ... port ...") therefore
# cannot become the peer, and a non-IP peer quarantines the record.
_SSH_FAIL = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for "
    r"(?:invalid user )?(\S+)")
_SSH_OK = re.compile(r"Accepted \S+ for (\S+)")
_FROM_PEER = re.compile(r" from (\S+) port (\d+)(?=\s|$)")


def _is_sshd(comm: str) -> bool:
    # D4: modern OpenSSH logs from per-connection "sshd-session"
    # processes (and "sshd-session: user [priv]" identifiers), not
    # only the listener's "sshd" comm.
    base = comm.split(":", 1)[0].strip()
    return base in ("sshd", "sshd-session", "")


def _valid_peer(peer: str, port: str) -> int | None:
    try:
        ipaddress.ip_address(peer)
        value = int(port)
    except (ValueError, TypeError):
        return None
    return value if 0 < value <= 65535 else None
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
        if m and _is_sshd(comm):
            # D5: username is the first token after "for"; the peer is
            # the LAST "from <ip> port <n>" tail, validated as an IP.
            # A crafted username containing a fake tail cannot shadow
            # the real peer, and an IP-looking username stays a user.
            user = m.group(1)
            tails = list(_FROM_PEER.finditer(msg, m.end()))
            if not tails:
                return None
            peer, port = tails[-1].groups()
            peer_port = _valid_peer(peer, port)
            if peer_port is None or not user or len(user) > 128:
                return None  # quarantine: fake peer / implausible user
            return make_envelope(
                ctx, platform="linux", source_id="linux.journal.sshd",
                source_record_id=cursor, observed_at_utc=observed,
                event_type=etype, outcome=outcome, target_user=user,
                process=proc,
                network={"peer_ip": peer, "peer_port": peer_port,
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
