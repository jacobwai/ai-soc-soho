# SPDX-License-Identifier: AGPL-3.0-only
"""Shared envelope construction for collectors (Contract 3)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ai_soc.envelope import Envelope, EnvelopeError, validate


@dataclass(frozen=True)
class CollectorContext:
    host_id: str
    boot_id: str
    ingested_at_utc: str
    source_epoch: str = "epoch-1"


def iso_utc(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def make_envelope(ctx: CollectorContext, *, platform: str, source_id: str,
                  source_record_id: str | None, observed_at_utc: str,
                  event_type: str, outcome: str,
                  actor_user: str | None = None,
                  target_user: str | None = None,
                  process: dict[str, Any] | None = None,
                  network: dict[str, Any] | None = None,
                  peer_trust_class: str | None = None,
                  severity: str = "medium",
                  tags: tuple[str, ...] = ()) -> Envelope | None:
    seed = "|".join([ctx.host_id, source_id, ctx.source_epoch,
                     source_record_id or "", event_type, observed_at_utc])
    data: dict[str, Any] = {
        "schema_version": "1",
        "event_id": hashlib.sha256(seed.encode()).hexdigest()[:32],
        "host_id": ctx.host_id, "platform": platform,
        "source_id": source_id, "source_record_id": source_record_id,
        "source_epoch": ctx.source_epoch, "boot_id": ctx.boot_id,
        "observed_at_utc": observed_at_utc,
        "ingested_at_utc": ctx.ingested_at_utc,
        "event_type": event_type, "outcome": outcome,
        "severity": severity, "actor_user": actor_user,
        "target_user": target_user, "process": process,
        "network": network, "peer_trust_class": peer_trust_class,
        "raw_ref": None, "tags": list(tags),
    }
    try:
        return validate(data)
    except EnvelopeError:
        return None  # quarantine: malformed producer fields never crash a parser
