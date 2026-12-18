# SPDX-License-Identifier: AGPL-3.0-only
"""Windows persistence snapshot diff, pure/injected (Contracts 3, 4).

Caller (privileged reader tier, later module) supplies snapshots as
``{category: {name: value_hash}}`` for services, scheduled tasks,
Run/RunOnce keys, WMI subscriptions and startup items. Values
themselves are never emitted -- only names and the change kind.
Alert-only: persistence events are banned block evidence (Contract 4).
"""
from __future__ import annotations

from ai_soc.envelope import Envelope

from .common import CollectorContext, make_envelope

CATEGORIES = ("services", "scheduled_tasks", "run_keys",
              "wmi_subscriptions", "startup_items")

Snapshot = dict[str, dict[str, str]]


def diff_windows_persistence(ctx: CollectorContext, before: Snapshot,
                             after: Snapshot,
                             observed_at_utc: str) -> list[Envelope]:
    out: list[Envelope] = []
    for category in CATEGORIES:
        old, new = before.get(category, {}), after.get(category, {})
        changes = ([(n, "added") for n in sorted(new.keys() - old.keys())]
                   + [(n, "removed") for n in sorted(old.keys() - new.keys())]
                   + [(n, "changed") for n in sorted(old.keys() & new.keys())
                      if old[n] != new[n]])
        for name, change in changes:
            env = make_envelope(
                ctx, platform="windows",
                source_id="windows.persistence",
                source_record_id=f"{category}:{name}:{change}",
                observed_at_utc=observed_at_utc,
                event_type="persistence_change", outcome="unknown",
                process={"name": name, "pid": None},
                peer_trust_class="inferred", severity="high",
                tags=("windows", "monitor_only", "persistence",
                      f"category:{category}", f"change:{change}"))
            if env is not None:
                out.append(env)
    return out
