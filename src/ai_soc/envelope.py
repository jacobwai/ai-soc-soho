# SPDX-License-Identifier: AGPL-3.0-only
"""Event/evidence envelope v1, closed schema (Contract 3).

Field names/enums reconciled to CONTRACTS.md v0.4 (not the Gemini brief):
peer_trust_class unforgeable|forgeable|inferred, outcome
success|failure|denied|unknown, network.peer_ip.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

FIELDS = {"schema_version", "event_id", "host_id", "platform", "source_id",
          "source_record_id", "source_epoch", "boot_id", "observed_at_utc",
          "ingested_at_utc", "observed_mono_ms", "event_type", "outcome",
          "severity", "actor_user", "target_user", "process", "network",
          "peer_trust_class", "raw_ref", "tags"}
REQUIRED = {"schema_version", "event_id", "host_id", "platform", "source_id",
            "boot_id", "observed_at_utc", "ingested_at_utc", "event_type",
            "outcome"}
PLATFORMS = {"linux", "macos", "windows"}
OUTCOMES = {"success", "failure", "denied", "unknown"}
PEER_TRUST = {"unforgeable", "forgeable", "inferred"}
NETWORK_FIELDS = {"peer_ip", "peer_port", "local_port", "protocol",
                  "direction", "action"}
FRESHNESS_SECONDS = 120
FUTURE_TOLERANCE_SECONDS = 2


class EnvelopeError(ValueError):
    pass


def _ts(value: Any, name: str) -> datetime:
    if not isinstance(value, str):
        raise EnvelopeError(f"bad_timestamp:{name}")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise EnvelopeError(f"bad_timestamp:{name}") from None
    if dt.tzinfo is None:
        raise EnvelopeError(f"naive_timestamp:{name}")
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class Envelope:
    data: dict[str, Any]

    @property
    def event_id(self) -> str:
        return self.data["event_id"]

    @property
    def event_type(self) -> str:
        return self.data["event_type"]

    @property
    def peer_ip(self) -> str | None:
        net = self.data.get("network") or {}
        return net.get("peer_ip")

    @property
    def dedupe_key(self) -> tuple:
        d = self.data
        return (d["source_id"], d.get("source_epoch"), d.get("source_record_id"))

    @property
    def digest(self) -> str:
        canon = json.dumps(self.data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canon.encode()).hexdigest()

    def is_fresh(self, now: datetime, boot_id: str) -> bool:
        """Contract 3/D5: observed <=120s ago, same boot, <=2s future."""
        if self.data["boot_id"] != boot_id:
            return False
        age = (now - _ts(self.data["observed_at_utc"], "observed_at_utc")).total_seconds()
        return -FUTURE_TOLERANCE_SECONDS <= age <= FRESHNESS_SECONDS


def validate(data: Any) -> Envelope:
    if not isinstance(data, dict):
        raise EnvelopeError("not_object")
    unknown = set(data) - FIELDS
    if unknown:
        raise EnvelopeError(f"unknown_field:{sorted(unknown)[0]}")  # quarantine
    missing = REQUIRED - set(data)
    if missing:
        raise EnvelopeError(f"missing_field:{sorted(missing)[0]}")
    if data["schema_version"] != "1":
        raise EnvelopeError("bad_schema_version")
    if data["platform"] not in PLATFORMS:
        raise EnvelopeError("bad_platform")
    if data["outcome"] not in OUTCOMES:
        raise EnvelopeError("bad_outcome")
    _ts(data["observed_at_utc"], "observed_at_utc")
    _ts(data["ingested_at_utc"], "ingested_at_utc")
    net = data.get("network")
    if net is not None:
        if not isinstance(net, dict) or set(net) - NETWORK_FIELDS:
            raise EnvelopeError("bad_network")
        if data.get("peer_trust_class") not in PEER_TRUST:
            raise EnvelopeError("bad_peer_trust_class")
        if net.get("peer_ip") is not None:
            try:
                ipaddress.ip_address(net["peer_ip"])
            except ValueError:
                raise EnvelopeError("bad_peer_ip") from None
    elif data.get("peer_trust_class") is not None \
            and data["peer_trust_class"] not in PEER_TRUST:
        raise EnvelopeError("bad_peer_trust_class")
    return Envelope(dict(data))
