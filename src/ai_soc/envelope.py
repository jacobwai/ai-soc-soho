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
    if any(not isinstance(k, str) for k in data):
        raise EnvelopeError("non_string_field")
    unknown = set(data) - FIELDS
    if unknown:
        raise EnvelopeError(f"unknown_field:{sorted(unknown)[0]}")  # quarantine
    missing = REQUIRED - set(data)
    if missing:
        raise EnvelopeError(f"missing_field:{sorted(missing)[0]}")
    if data["schema_version"] != "1":
        raise EnvelopeError("bad_schema_version")
    if not isinstance(data["platform"], str) or data["platform"] not in PLATFORMS:
        raise EnvelopeError("bad_platform")
    if not isinstance(data["outcome"], str) or data["outcome"] not in OUTCOMES:
        raise EnvelopeError("bad_outcome")
    for name in ("event_id", "host_id", "source_id", "boot_id", "event_type"):
        if not isinstance(data[name], str) or not data[name]:
            raise EnvelopeError(f"bad_string_field:{name}")
    for name in ("source_record_id", "source_epoch", "actor_user",
                 "target_user", "raw_ref"):
        if data.get(name) is not None and not isinstance(data[name], str):
            raise EnvelopeError(f"bad_string_field:{name}")
    if data.get("severity") is not None and (not isinstance(data["severity"], str)
            or data["severity"] not in \
            ("info", "low", "medium", "high", "critical")):
        raise EnvelopeError("bad_severity")
    tags = data.get("tags")
    if tags is not None and (not isinstance(tags, list) or
                             any(not isinstance(x, str) for x in tags)):
        raise EnvelopeError("bad_tags")
    mono = data.get("observed_mono_ms")
    if mono is not None and (not isinstance(mono, int) or
                             isinstance(mono, bool) or mono < 0):
        raise EnvelopeError("bad_observed_mono_ms")
    proc = data.get("process")
    if proc is not None:
        # Closed: command lines are never envelope fields (Contract 3).
        if not isinstance(proc, dict) or \
                any(not isinstance(k, str) for k in proc) or \
                set(proc) - {"name", "pid", "start_mono_ms"}:
            raise EnvelopeError("bad_process")
        if proc.get("name") is not None and not isinstance(proc["name"], str):
            raise EnvelopeError("bad_process_name")
        for k in ("pid", "start_mono_ms"):
            if proc.get(k) is not None and (not isinstance(proc[k], int) or
                                            isinstance(proc[k], bool) or proc[k] < 0):
                raise EnvelopeError(f"bad_process_{k}")
    observed = _ts(data["observed_at_utc"], "observed_at_utc")
    ingested = _ts(data["ingested_at_utc"], "ingested_at_utc")
    if (observed - ingested).total_seconds() > FUTURE_TOLERANCE_SECONDS:
        raise EnvelopeError("ingested_before_observed")
    net = data.get("network")
    if net is not None:
        if not isinstance(net, dict) or \
                any(not isinstance(k, str) for k in net) or \
                set(net) - NETWORK_FIELDS:
            raise EnvelopeError("bad_network")
        if not isinstance(data.get("peer_trust_class"), str) \
                or data.get("peer_trust_class") not in PEER_TRUST:
            raise EnvelopeError("bad_peer_trust_class")
        for k in ("peer_port", "local_port"):
            v = net.get(k)
            if v is not None and (not isinstance(v, int) or
                                  isinstance(v, bool) or not 0 <= v <= 65535):
                raise EnvelopeError(f"bad_port:{k}")
        if net.get("protocol") is not None and \
                (not isinstance(net["protocol"], str)
                 or net["protocol"].lower() not in ("tcp", "udp", "icmp", "icmpv6")):
            raise EnvelopeError("bad_protocol")
        if net.get("direction") is not None and \
                (not isinstance(net["direction"], str)
                 or net["direction"] not in ("inbound", "outbound")):
            raise EnvelopeError("bad_direction")
        if net.get("action") is not None and \
                (not isinstance(net["action"], str)
                 or net["action"] not in ("allowed", "denied", "permitted", "unknown")):
            raise EnvelopeError("bad_action")
        if net.get("peer_ip") is not None:
            if not isinstance(net["peer_ip"], str):
                raise EnvelopeError("bad_peer_ip")
            try:
                ipaddress.ip_address(net["peer_ip"])
            except ValueError:
                raise EnvelopeError("bad_peer_ip") from None
    elif data.get("peer_trust_class") is not None \
            and (not isinstance(data["peer_trust_class"], str)
                 or data["peer_trust_class"] not in PEER_TRUST):
        raise EnvelopeError("bad_peer_trust_class")
    return Envelope(dict(data))
