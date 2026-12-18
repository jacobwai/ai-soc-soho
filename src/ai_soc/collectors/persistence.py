# SPDX-License-Identifier: AGPL-3.0-only
"""Persistence snapshot diff (pure): cron/systemd/launchd paths.

Caller supplies {path: hash-or-mtime} snapshots; no filesystem I/O here.
"""
from __future__ import annotations

from ai_soc.envelope import Envelope
from .common import CollectorContext, make_envelope

LINUX_PATHS = ("/etc/cron.d", "/etc/crontab", "/var/spool/cron",
               "/etc/systemd/system", "~/.config/systemd/user",
               "~/.ssh/authorized_keys", "/etc/sudoers.d")
MACOS_PATHS = ("~/Library/LaunchAgents", "/Library/LaunchAgents",
               "/Library/LaunchDaemons", "~/.ssh/authorized_keys")


def diff_persistence(ctx: CollectorContext, platform: str,
                     before: dict[str, str], after: dict[str, str],
                     observed_at_utc: str) -> list[Envelope]:
    out = []
    for path in sorted(set(before) | set(after)):
        if before.get(path) == after.get(path):
            continue
        change = ("added" if path not in before else
                  "removed" if path not in after else "modified")
        env = make_envelope(
            ctx, platform=platform, source_id=f"{platform}.persistence",
            source_record_id=f"{path}:{after.get(path, 'absent')}",
            observed_at_utc=observed_at_utc,
            event_type="persistence_change", outcome="unknown",
            severity="high", tags=("persistence", change, "monitor_only"))
        if env is not None:
            out.append(env)
    return out
